# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A validator that rotates its key while its node runs.

After the rotation of its key in the block of level H, a validator signs
with its old key up to level H and with the new one from H + 1 (note,
section 6.4): the registry of the state says which key is its key at a
level (docs/api-stability.md, section 9.14), and every node verifies each
signature with that key. Its node holds the two seeds, the old one and the
new one, and signs each level with the identity whose key the registry
names there (kern.bft.Keyring).

What holds it here:

- a node of one validator takes the rotation in the block of level 1,
  signs that block, its proposal and its votes with its old key, and the
  blocks of levels 2 and 3 with the new one, without stopping; each
  signature verifies with the key the registry names for its level, and
  not with the other;
- a node that holds only the old seed signs nothing from level 2 on: no
  block, no vote, no record in its signing journal;
- a node verifies the vote of a peer with the key the registry names for
  its level: after the rotation, the vote of the old key is dropped, and
  so are a forged one and one signed by the key of another validator;
- a node started again after the rotation with the key file of its new
  seed alone signs on: that file names the address of the validator, which
  a rotation does not change (kern.keyfile). The new seed alone, without
  that address, is another account, and signs nothing.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
import kern.node
import node_v1
from kern import keys, schemas
from kern import state as kern_state
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node
from kern.storage import Storage

NETWORK = identities_v1.NETWORK
OLD, NEW = identities_v1.identity(90), identities_v1.identity(91)


def _first() -> dict:
    return chain_v1.genesis(chain_v1.first_state([(OLD, chain_v1.STAKE)], {OLD.address: chain_v1.FUNDS}))


def _node(path: Path, pairs, genesis: dict) -> tuple[Node, Storage]:
    path.mkdir()
    chain = Ledger(genesis)
    storage = Storage(str(path))
    node = Node(str(path), chain, storage, BakerConfig(Keyring(OLD.address, pairs), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: chain.earliest())
    return node, storage


async def _levels(node: Node, count: int) -> None:
    for _ in range(count):
        await node._propose()
        await node._try_finalize()


def _signed_with(final: dict, state: dict) -> list:
    """For the header and for each vote of the certificate of a final block,
    whether its signature verifies with the old key and with the new one."""
    header, certificate = final["block"]["header"], final["certificate"]
    votes = [{"kind": certificate["kind"], "level": certificate["level"], "round": certificate["round"],
              "block_hash": certificate["block_hash"], "validator": validator, "signature": signature}
             for validator, signature in certificate["signatures"].items()]
    return ([(schemas.verify_header(NETWORK, header, OLD.public_key),
              schemas.verify_header(NETWORK, header, NEW.public_key))]
            + [(schemas.verify_message(NETWORK, vote, OLD.public_key),
                schemas.verify_message(NETWORK, vote, NEW.public_key)) for vote in votes])


def test_a_node_holding_both_seeds_signs_each_level_with_the_key_the_registry_names(tmp_path):
    genesis = _first()
    node, storage = _node(tmp_path / "both", [OLD, NEW], genesis)
    rotation = chain_v1.rotation(OLD, 0, NEW)
    assert node.admit_transaction(rotation) is None
    states = [node.chain.state]

    async def run():
        for _ in range(3):
            await _levels(node, 1)
            states.append(node.chain.state)
    asyncio.run(run())

    assert node.chain.height == 3
    finals = [node.storage.get_block_by_level(level) for level in (1, 2, 3)]
    assert finals[0]["block"]["transactions"] == [rotation]
    for level, final in enumerate(finals, 1):
        named = kern_state.current_key(states[level - 1], OLD.address, level)
        assert named == (OLD.public_key if level == 1 else NEW.public_key), level
        expected = (True, False) if level == 1 else (False, True)
        assert set(_signed_with(final, states[level - 1])) == {expected}, level
    proposals = [record for record in node.journal.records if record["kind"] == "propose"]
    assert [record["level"] for record in proposals] == [1, 2, 3]
    storage.close()


def test_a_node_holding_only_the_old_seed_signs_nothing_once_the_key_has_changed(tmp_path):
    genesis = _first()
    source, kept = _node(tmp_path / "source", [OLD, NEW], genesis)
    assert source.admit_transaction(chain_v1.rotation(OLD, 0, NEW)) is None
    asyncio.run(_levels(source, 1))
    final = source.storage.get_block_by_level(1)
    kept.close()

    node, storage = _node(tmp_path / "old", [OLD], genesis)
    node.chain.append(final, node.chain.earliest())
    node._refresh_engine()
    asyncio.run(_levels(node, 2))
    assert node.chain.height == 1
    assert node.baker.keyring.at(node.chain.state, 2) is None
    assert [record for record in node.journal.records if record["level"] >= 2] == []
    assert node._pending == {}
    storage.close()


def test_a_vote_from_a_peer_is_verified_with_the_key_its_level_names(tmp_path):
    """Four validators; the first rotates its key in the block of level 1.
    At level 2 a node takes from a peer the vote that its new key signed,
    and drops the one its old key signed, a forged one, and one signed by
    the key of another validator: none of them is counted or passed on."""
    pairs = [identities_v1.identity(number) for number in (92, 93, 94, 95)]
    rotating, newer = pairs[0], identities_v1.identity(96)
    genesis = chain_v1.genesis(chain_v1.first_state([(pair, chain_v1.STAKE) for pair in pairs],
                                                    {pair.address: chain_v1.FUNDS for pair in pairs}))
    chain = Ledger(genesis)
    named = next(pair for pair in pairs if pair.address == chain.proposer(0))
    one = chain_v1.block(chain.state, chain.head, named, [chain_v1.rotation(rotating, 0, newer)])
    chain.append({"block": one, "certificate": chain_v1.certificate(one, pairs)}, chain.earliest())
    storage = Storage(str(tmp_path))
    node = Node(str(tmp_path), chain, storage, BakerConfig(Keyring(pairs[1].address, [pairs[1]]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: chain.earliest())
    node._refresh_engine()
    relayed = []

    class Net:
        async def broadcast_consensus(self, message):
            relayed.append(message)
    node.network = Net()
    target = "ab" * 48
    good = chain_v1.vote(rotating, "preendorse", 2, 0, target, signer=newer)
    old = chain_v1.vote(rotating, "preendorse", 2, 0, target)
    forged = {**good, "signature": chain_v1.vote(rotating, "preendorse", 2, 0, "cd" * 48, signer=newer)["signature"]}
    elsewhere = chain_v1.vote(rotating, "preendorse", 2, 0, target, signer=pairs[2])      # another validator's key

    async def receive(*votes):
        for vote in votes:
            await node._on_consensus_msg(vote)
        await asyncio.sleep(0)
    asyncio.run(receive(old, forged, elsewhere))
    held = node.bft.states.get((2, 0))
    assert held is None or rotating.address not in held.preendorsements
    assert relayed == []
    asyncio.run(receive(good))
    assert rotating.address in node.bft.states[(2, 0)].preendorsements
    assert [vote["signature"] for vote in relayed] == [good["signature"]]
    storage.close()


def _four_with_a_rotation(tmp_path):
    """Four validators of the same stake; the first rotates its key in the
    block of level 1, which is final. The node of the second is at level 0."""
    pairs = [identities_v1.identity(number) for number in (192, 193, 194, 195)]
    rotating, newer = pairs[0], identities_v1.identity(196)
    genesis = chain_v1.genesis(chain_v1.first_state([(pair, chain_v1.STAKE) for pair in pairs],
                                                    {pair.address: chain_v1.FUNDS for pair in pairs}))
    chain = Ledger(genesis)
    named = next(pair for pair in pairs if pair.address == chain.proposer(0))
    one = chain_v1.block(chain.state, chain.head, named, [chain_v1.rotation(rotating, 0, newer)])
    final_one = {"block": one, "certificate": chain_v1.certificate(one, pairs)}
    storage = Storage(str(tmp_path))
    node = Node(str(tmp_path), chain, storage, BakerConfig(Keyring(pairs[1].address, [pairs[1]]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: chain.earliest())
    node._refresh_engine()
    return pairs, rotating, newer, final_one, node, storage


def test_a_vote_ahead_verified_with_the_old_key_is_forgotten_once_its_level_names_the_new_one(tmp_path):
    """A node verifies a vote of a level it has not reached with the key it
    knows for its validator, and keeps it. Once the block before that level
    is final, the registry names the key of the level: every vote kept for
    it is verified again with that key, and one that does not verify is
    forgotten, as a vote that does not verify is. The vote of the new key
    is then taken, and the certificate of the round forms."""
    pairs, rotating, newer, final_one, node, storage = _four_with_a_rotation(tmp_path)
    target = "ab" * 48

    async def run():
        await node._on_consensus_msg(chain_v1.vote(rotating, "preendorse", 2, 0, target))
        assert rotating.address in node.bft.states[(2, 0)].preendorsements           # the key it knew
        await node._on_block_msg(final_one)
        assert node.chain.height == 1
        assert rotating.address not in node.bft.states[(2, 0)].preendorsements       # the key of the level
        for pair in pairs[1:]:
            await node._on_consensus_msg(chain_v1.vote(pair, "preendorse", 2, 0, target))
        await node._on_consensus_msg(chain_v1.vote(rotating, "preendorse", 2, 0, target, signer=newer))
    asyncio.run(run())
    certificate = node.bft.find_preendorse_qc(2, 0, target)
    assert certificate is not None and set(certificate.signatures) == {pair.address for pair in pairs}
    assert certificate.verify(NETWORK, node.chain.state) == (True, "ok")
    storage.close()


class _Links:
    """What a node sends its peers: to the list of all that was sent, with
    the place of the node among the others."""

    connection_count = 2

    def __init__(self, sent: list, place: int = 0) -> None:
        self.sent, self.place = sent, place

    async def broadcast_consensus(self, message):
        self.sent.append((self.place, message))

    async def broadcast_tx(self, tx):
        self.sent.append((self.place, tx))

    async def broadcast_block(self, final):
        pass


async def _given(node, *votes):
    """Give a node these votes, as its peers do, and let it relay them."""
    for vote in votes:
        await node._on_consensus_msg(vote)
        for _ in range(3):
            await asyncio.sleep(0)


def test_of_the_votes_ahead_of_a_validator_that_rotated_its_key_a_node_takes_two(tmp_path, monkeypatch):
    """A vote of level 3 signed with the old key reaches a node before the
    block of level 1, which holds the rotation; then twelve votes of level 3
    for twelve other blocks, signed with the new key. The node verifies and
    relays the first of the twelve alone, whatever its first vote is worth.
    Once level 3 is the level in progress, what it kept of the old key is
    forgotten, and two votes for two blocks are the report of an offence."""
    pairs, rotating, newer, final_one, node, storage = _four_with_a_rotation(tmp_path)
    sent: list = []
    node.network = _Links(sent)
    checked = []
    real = schemas.verify_message

    def counting(network_id, message, public_key):
        checked.append(message["block_hash"])
        return real(network_id, message, public_key)
    many = [chain_v1.vote(rotating, "preendorse", 3, 0, f"{number:02x}" * 48, signer=newer) for number in range(12)]

    async def run():
        await _given(node, chain_v1.vote(rotating, "preendorse", 3, 0, "ab" * 48))
        await node._on_block_msg(final_one)
        assert node.chain.height == 1
        sent.clear()
        with monkeypatch.context() as patched:
            patched.setattr(schemas, "verify_message", counting)
            await _given(node, *many)
        assert many[0]["block_hash"] in checked
        assert not {vote["block_hash"] for vote in many[1:]} & set(checked)
        assert [message for _, message in sent] == many[:1]

        named = next(pair for pair in pairs if pair.address == node.chain.proposer(0))
        two = chain_v1.block(node.chain.state, node.chain.head, named, [],
                             signer=newer if named is rotating else None)
        await node._on_block_msg({"block": two, "certificate": chain_v1.certificate(
            two, pairs, signers={rotating.address: newer})})
        assert node.chain.height == 2
        assert node.bft.states[(3, 0)].preendorsements[rotating.address].block_hash == many[0]["block_hash"]
        sent.clear()
        await _given(node, *many, *many)
    asyncio.run(run())
    assert [message for _, message in sent if message["kind"] == "preendorse"] == many[1:2]
    [report] = [message for _, message in sent if message["kind"] != "preendorse"]
    assert report["kind"] == "slash_consensus_equivocation"
    assert [report["params"][name] for name in ("msg_a", "msg_b")] == many[:2]
    storage.close()


def test_a_vote_ahead_of_a_validator_that_rotated_its_key_goes_once_between_the_nodes(tmp_path):
    """Three nodes linked to each other hold a vote of level 3 signed with
    the old key; the block of level 1, which holds the rotation, is final.
    One vote of level 3 signed with the new key, for another block, is given
    once to one of them: each relays it once to the two others."""
    sent: list = []
    nodes, stores = [], []
    for place in range(3):
        (tmp_path / str(place)).mkdir()
        _pairs, rotating, newer, final_one, node, storage = _four_with_a_rotation(tmp_path / str(place))
        node.network = _Links(sent, place)
        nodes.append(node)
        stores.append(storage)

    async def relays() -> list:
        """Hand each node what the others send, until nothing travels any
        more, or forty times: who sent, in order."""
        senders = []
        while sent and len(senders) < 40:
            place, message = sent.pop(0)
            senders.append(place)
            for other in range(3):
                if other != place:
                    await _given(nodes[other], message)
        return senders

    async def run():
        await _given(nodes[0], chain_v1.vote(rotating, "preendorse", 3, 0, "ab" * 48))
        assert sorted(await relays()) == [0, 1, 2]
        for node in nodes:
            await node._on_block_msg(final_one)
        await _given(nodes[0], chain_v1.vote(rotating, "preendorse", 3, 0, "cd" * 48, signer=newer))
        assert sorted(await relays()) == [0, 1, 2]
        await _given(nodes[0], chain_v1.vote(rotating, "preendorse", 3, 0, "ef" * 48, signer=newer))
        assert await relays() == []
    asyncio.run(run())
    for storage in stores:
        storage.close()


async def _final_block(node, pairs, signers, transactions=()):
    """Give a node the next block, final, with these transactions."""
    named = next(pair for pair in pairs if pair.address == node.chain.proposer(0))
    block = chain_v1.block(node.chain.state, node.chain.head, named, list(transactions),
                           signer=signers.get(named.address))
    height = node.chain.height
    await node._on_block_msg({"block": block, "certificate": chain_v1.certificate(block, pairs, signers=signers)})
    assert node.chain.height == height + 1
    await asyncio.sleep(0)


@pytest.mark.parametrize("rotates", [False, True], ids=["the same key", "a new key at that level"])
def test_two_votes_ahead_for_two_blocks_are_reported_once_their_level_is_in_progress(tmp_path, rotates):
    """A validator signs two votes of level 3 for two blocks and gives them
    to a node during level 1. A report of a level after the one of its block
    fails: the node files none before level 3 is in progress. It then files
    the report of these two, and the block of level 3 records it: the slash
    waits. When the key of level 3 is a new one, those two are no votes of
    that level and are forgotten, and two votes signed with the new key are
    reported."""
    pairs, rotating, newer, final_one, node, storage = _four_with_a_rotation(tmp_path)
    sent: list = []
    node.network = _Links(sent)
    signers = {rotating.address: newer} if rotates else {}

    def filed() -> list:
        return [message for _, message in sent if message["kind"] == "slash_consensus_equivocation"]

    async def run():
        early = [chain_v1.vote(rotating, "endorse", 3, 0, block_hash * 48) for block_hash in ("aa", "bb")]
        await _given(node, *early)
        if rotates:
            await node._on_block_msg(final_one)
        else:
            await _final_block(node, pairs, {})
        assert node.chain.height == 1 and filed() == []
        await _final_block(node, pairs, signers)
        await node._sync_engine_round()                    # what the consensus loop does at each tick
        late = [chain_v1.vote(rotating, "endorse", 3, 0, block_hash * 48, signer=signers.get(rotating.address))
                for block_hash in ("cc", "dd")]
        await _given(node, *late)
        [report] = filed()
        assert [report["params"][name] for name in ("msg_a", "msg_b")] == (late if rotates else early)
        await _final_block(node, pairs, signers, [report])
        assert [slashed["validator"] for slashed in node.chain.state["consensus_slashes"]] == [rotating.address]
    asyncio.run(run())
    storage.close()


def test_right_after_a_rotation_the_door_of_the_mempool_verifies_with_the_new_key(tmp_path):
    """The rotation in the block of level 1 makes the new key the key of
    level 2, the level of the next block, which charges what the mempool
    holds (section 9.14). Right after that block, the door of the mempool
    refuses a transaction that the old key signs, and takes one that the
    new key signs."""
    pairs, rotating, newer, final_one, node, storage = _four_with_a_rotation(tmp_path)
    asyncio.run(node._on_block_msg(final_one))
    assert node.chain.height == 1
    by_old = chain_v1.sent(rotating, "transfer", 1, recipient=pairs[2].address, amount=1)
    by_new = chain_v1.sent(rotating, "transfer", 1, signer=newer, recipient=pairs[2].address, amount=1)
    refused = node.admit_transaction(by_old)
    assert refused is not None and refused.startswith("wrong_signature"), refused
    assert node.admit_transaction(by_new) is None
    assert [row.hash_hex for row in node.storage.waiting()] == [schemas.transaction_id(NETWORK, by_new).hex()]
    storage.close()


def _key_file(path: Path, number: int, address=None) -> Path:
    """The key file of a numbered identity on the network of the tests: its
    seed, and with `address` the network and the account it signs for."""
    held = {"seed_hex": identities_v1.seed(number).hex()}
    if address is not None:
        held.update(address=address, derivation="KERN-KEY-DERIVATION-V2", network_id=NETWORK.hex())
    path.write_text(json.dumps(held), encoding="utf-8")
    return path


def _started(data_dir: Path, key_files, monkeypatch) -> Node:
    """The node `start` builds on a data directory with these key files,
    with a clock that lets it propose at once."""
    built = []

    class Built(Exception):
        pass

    def node_of(**arguments):
        built.append(arguments)
        raise Built()

    with monkeypatch.context() as patched:
        patched.setattr(kern.node, "Node", node_of)
        with pytest.raises(Built):
            kern.node.cmd_start(argparse.Namespace(
                data_dir=str(data_dir), baker_key=[str(path) for path in key_files], rpc_port=0, p2p_port=0,
                peer=[], block_time=1.0, rpc_bind="127.0.0.1", p2p_bind="127.0.0.1", sign_from_level=None))
    chain = built[0]["chain"]
    return Node(**built[0], clock=lambda: chain.earliest())


@pytest.mark.parametrize("named", [True, False], ids=["its key file names the validator", "a seed alone"])
def test_a_node_started_again_after_the_rotation_signs_on_with_the_key_file_of_its_new_seed_alone(
        tmp_path, monkeypatch, named):
    """A validator rotates its key in the block of level 1, which its node
    signs with the two seeds; the node stops. Started again with the key
    file of its new seed alone, which names the address of the validator,
    it signs the blocks of levels 2 and 3 with its new key. Without that
    address, the new seed alone is the identity of another account: the
    node signs nothing more."""
    genesis_file = tmp_path / "genesis.json"
    genesis_file.write_bytes(keys.canonical_json(_first()))
    data_dir = tmp_path / "node"
    assert node_v1.init(genesis_file, data_dir, 1) == 0
    old_file, new_file = _key_file(tmp_path / "old.json", 90), _key_file(tmp_path / "new.json", 91, OLD.address)
    first = _started(data_dir, [old_file, new_file], monkeypatch)
    assert first.admit_transaction(chain_v1.rotation(OLD, 0, NEW)) is None
    asyncio.run(_levels(first, 1))
    assert first.chain.height == 1
    first.storage.close()

    alone = new_file if named else _key_file(tmp_path / "seed.json", 91)
    node = _started(data_dir, [alone], monkeypatch)
    assert node.baker.keyring.address == (OLD.address if named else NEW.address)
    asyncio.run(_levels(node, 2))
    if named:
        assert node.chain.height == 3
        for level in (2, 3):
            final = node.storage.get_block_by_level(level)
            assert set(_signed_with(final, node.chain.state)) == {(False, True)}, level
    else:
        assert node.chain.height == 1
        assert [record for record in node.journal.records if record["level"] >= 2] == []
    node.storage.close()
