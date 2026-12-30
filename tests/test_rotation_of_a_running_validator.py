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
