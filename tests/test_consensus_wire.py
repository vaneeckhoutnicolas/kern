# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Consensus-on-the-wire tests: strict quorum on the live path.

These tests pin the Phase A hardening contract, on structure version 1:

1. A final block is appended with its certificate, whose signatures are
   verified, each with the key the registry holds for its validator at the
   level of the block, and are worth more than two thirds of the weight
   (docs/api-stability.md, sections 9.6 and 9.14): a lone validator's
   certificate holds with all the weight, a forged signature is refused by
   a rule, and two of three equal weights are not enough. No path appends
   a block without its quorum.
2. The BftEngine round trip (propose, pre-endorse, endorse, certificate)
   produces a certificate that the chain accepts.
3. The Network layer transports consensus messages and serves catch-up
   sync (get_blocks/blocks).
4. load_chain restores the exact head state from a periodic snapshot
   plus deterministic replay.
"""

import asyncio
import socket
import sqlite3
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest

import chain_v1
import identities_v1
import node_v1
from kern import keys, schemas
from kern.bft import BftEngine, ConsensusMessage, Keyring
from kern.ledger import Ledger, Refused as BlockRefused
from kern.network import Network
from kern.node import load_chain
from kern.storage import Storage

NETWORK = identities_v1.NETWORK
LATER = chain_v1.MOMENT + 10**6                 # a clock well after the blocks of these tests


def _pairs(count):
    return [identities_v1.identity(140 + n) for n in range(count)]


def _chain(pairs):
    """A chain at level 0 of these validators, of the same weight."""
    return Ledger(chain_v1.genesis(chain_v1.first_state([(pair, chain_v1.STAKE) for pair in pairs])))


def _next(chain, pairs, round_=0):
    """The block of level 1 of the proposer of `round_`, and that proposer."""
    proposer = next(pair for pair in pairs if pair.address == chain.proposer(round_))
    return chain_v1.block(chain.state, chain.head, proposer, [], round_=round_), proposer


def _refused(chain, final):
    with pytest.raises(BlockRefused) as refused:
        chain.append(final, LATER)
    assert chain.height == 0
    return refused.value.rule


# ---------------------------------------------------------------------------
# 1. Solo mode passes strict quorum; forgeries fail it
# ---------------------------------------------------------------------------

def test_solo_block_passes_strict_quorum():
    pairs = _pairs(1)
    chain = _chain(pairs)
    block, _ = _next(chain, pairs)
    # The certificate of the lone validator holds all the weight.
    chain.append({"block": block, "certificate": chain_v1.certificate(block, pairs)}, LATER)
    assert chain.height == 1


def test_forged_commit_is_hard_rejected():
    """A signature under the address of the validator, made by another key:
    refused by the rule of the signature of a message, before anything is
    counted."""
    pairs, stranger = _pairs(1), identities_v1.identity(150)
    chain = _chain(pairs)
    block, _ = _next(chain, pairs)
    forged = chain_v1.certificate(block, pairs, signers={pairs[0].address: stranger})
    assert _refused(chain, {"block": block, "certificate": forged}) == "wrong_message_signature"


def test_commit_from_non_validator_rejected():
    pairs, outsider = _pairs(1), identities_v1.identity(150)
    chain = _chain(pairs)
    block, _ = _next(chain, pairs)
    certificate = chain_v1.certificate(block, [outsider])
    assert _refused(chain, {"block": block, "certificate": certificate}) == "signer_not_a_validator"


def test_no_path_appends_a_block_without_its_quorum():
    """A final block is a block and its certificate (section 9.8): without
    the certificate it is not of its schema, nor with a certificate that
    holds no signature, which a certificate holds one of at least (section
    9.6). No argument of the chain turns either check off."""
    pairs = _pairs(1)
    chain = _chain(pairs)
    block, _ = _next(chain, pairs)
    assert _refused(chain, {"block": block}) == "missing_field"
    empty = {**chain_v1.certificate(block, pairs), "signatures": {}}
    assert _refused(chain, {"block": block, "certificate": empty}) == "out_of_range"


# ---------------------------------------------------------------------------
# 2. Multi-validator: engine round trip produces a certificate that chains accept
# ---------------------------------------------------------------------------

def _drive_engines_to_qc(engines, level, round_, block_hash, proposal):
    """Deliver the proposal to every engine, then flood all outbound
    messages to all engines until quiescence. Returns the first endorse
    certificate."""
    inbox = []
    for eng in engines:
        inbox.extend(eng.on_proposal(level, round_, block_hash, proposal_msg=proposal))
    while inbox:
        msg, inbox = inbox[0], inbox[1:]
        for eng in engines:
            inbox.extend(eng.on_message(msg))
    for eng in engines:
        qc = eng.get_endorse_qc(level, round_)
        if qc is not None:
            return qc
    return None


def test_three_validator_qc_finalizes_block():
    pairs = _pairs(3)
    chain = _chain(pairs)
    block, proposer = _next(chain, pairs)
    block_hash = chain.block_hash(block["header"])
    proposal = ConsensusMessage.from_dict(chain_v1.proposal(proposer, 1, 0, block_hash), NETWORK)
    engines = [BftEngine(network_id=NETWORK, keyring=Keyring(pair.address, [pair]), state=chain.state)
               for pair in pairs]
    qc = _drive_engines_to_qc(engines, 1, 0, block_hash, proposal)
    assert qc is not None
    ok, reason = qc.verify(NETWORK, chain.state)
    assert ok, reason

    kept = chain.append({"block": block, "certificate": qc.to_dict()}, LATER)
    assert chain.height == 1
    # With three equal weights, every one of the three is needed for the quorum.
    assert set(kept["signatures"]) == {pair.address for pair in pairs}


def test_two_of_three_equal_stake_is_insufficient():
    """Exactly two of three equal weights: two thirds is not strictly
    greater than two thirds, so the block is refused."""
    pairs = _pairs(3)
    chain = _chain(pairs)
    block, proposer = _next(chain, pairs)
    other = next(pair for pair in pairs if pair.address != proposer.address)
    certificate = chain_v1.certificate(block, [proposer, other])
    assert _refused(chain, {"block": block, "certificate": certificate}) == "no_quorum"


def test_duplicate_endorsements_count_once():
    """A certificate names each validator once: its signatures are the
    members of an object. A text that repeats one of them three times is
    not canonical JSON, and is refused before anything of it is read
    (section 9.4); with that one signature, the quorum is not there."""
    pairs = _pairs(3)
    chain = _chain(pairs)
    block, proposer = _next(chain, pairs)
    one = chain_v1.certificate(block, [proposer])
    text = keys.canonical_json({"block": block, "certificate": one})
    member = keys.canonical_json(one["signatures"])[1:-1]
    repeated = text.replace(member, b",".join([member] * 3))
    assert repeated.count(member) == 3
    with pytest.raises(schemas.Refused) as refused:
        schemas.receive("final block", repeated, NETWORK)
    assert refused.value.rule == "not_canonical"
    assert _refused(chain, {"block": block, "certificate": one}) == "no_quorum"


# ---------------------------------------------------------------------------
# 3. Network transport: consensus relay + catch-up sync
# ---------------------------------------------------------------------------

def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_network_consensus_and_sync_roundtrip(tmp_path):
    built = node_v1.stored(tmp_path, 3, count=4)
    texts = {level: keys.canonical_json(final) for level, final in built.finals.items()}
    sizes = {level: len(text) for level, text in texts.items()}
    vote = chain_v1.vote(built.validators[1], "endorse", 4, 0, "ab" * 48)
    built.storage.close()

    async def main():
        received_cons = []
        received_blocks_b = []

        async def nothing(_frame):
            pass

        async def b_on_block(frame):
            received_blocks_b.append(frame)

        async def a_on_consensus(message):
            received_cons.append(message)

        # A: serves the blocks it holds, receives consensus. Head level 3.
        port_a, port_b = _free_port(), _free_port()
        net_a = Network(host="127.0.0.1", port=port_a, network_id=NETWORK,
                        on_block=nothing, on_tx=nothing, get_head_level=lambda: 3,
                        on_consensus=a_on_consensus,
                        blocks_of=lambda first, last: [texts[level] for level in schemas.answer(sizes, first, last)])
        # B: behind at level 0; on hello from A it requests 1..3.
        net_b = Network(host="127.0.0.1", port=port_b, network_id=NETWORK,
                        on_block=b_on_block, on_tx=nothing, get_head_level=lambda: 0,
                        on_peer_level=lambda level: (1, level) if level > 0 else None)
        await net_a.start()
        await net_b.start()
        try:
            await net_b.connect("127.0.0.1", port_a)
            for _ in range(100):
                if len(received_blocks_b) == 3:
                    break
                await asyncio.sleep(0.02)

            # Catch-up sync: B asked for 1..3 after A's hello and got them.
            assert [final["block"]["header"]["level"] for final in received_blocks_b] == [1, 2, 3]
            assert received_blocks_b == [built.finals[level] for level in (1, 2, 3)]

            # Consensus relay: B broadcasts a vote; A receives it.
            await net_b.broadcast_consensus(vote)
            for _ in range(100):
                if received_cons:
                    break
                await asyncio.sleep(0.02)
            assert received_cons == [vote]
        finally:
            await net_b.stop()
            await net_a.stop()

    asyncio.run(asyncio.wait_for(main(), timeout=20))


# ---------------------------------------------------------------------------
# 4. Snapshot + replay restores the exact head state
# ---------------------------------------------------------------------------

def test_load_chain_replays_from_periodic_snapshot(tmp_path):
    # Ten blocks with a transfer each; a snapshot only every 4 levels, so
    # levels 9 and 10 exist only as blocks, not in the snapshot.
    built = node_v1.stored(tmp_path, 10, count=1, interval=4)
    assert built.storage.load_state_level() == 8  # last periodic snapshot
    live_root = node_v1.root(built.chain.state)
    built.storage.close()

    reloaded = load_chain(Storage(str(tmp_path), snapshot_interval=4))
    assert reloaded.height == 10
    assert node_v1.root(reloaded.state) == live_root
    assert reloaded.state["balances"][node_v1.RECIPIENT] == 10 * node_v1.AMOUNT


def test_load_chain_refuses_the_database_of_a_pre_snapshot_node(tmp_path):
    """A database written by a pre-snapshot node has no note of the level
    of its snapshot, and its snapshot was taken for the state of its head.
    It has no format number either: a node of an earlier version wrote it,
    and the storage refuses to open it. With the format number written by
    hand, it is a database that lost two notes."""
    pairs = _pairs(1)
    chain = _chain(pairs)
    genesis = chain_v1.genesis(chain_v1.first_state([(pairs[0], chain_v1.STAKE)]))
    storage = Storage(str(tmp_path))
    storage.save_block(0, chain.head_hash, genesis)
    block, _ = _next(chain, pairs)
    kept = chain.append({"block": block, "certificate": chain_v1.certificate(block, pairs)}, LATER)
    storage.save_block(1, chain.head_hash, {"block": block, "certificate": kept})
    # Legacy write: no level tag.
    storage.conn.execute("INSERT OR REPLACE INTO state(key, json) VALUES ('head', ?)",
                         (keys.canonical_json(dict(chain.state)).decode("utf-8"),))
    storage.close()

    with pytest.raises(RuntimeError, match="has the format number 0, and this node reads the format 2: "
                                           "an earlier version of the node wrote it"):
        Storage(str(tmp_path))
    written_by_hand = sqlite3.connect(str(tmp_path / "kern.sqlite"))
    written_by_hand.execute("PRAGMA user_version = 2")
    written_by_hand.close()
    storage = Storage(str(tmp_path))
    with pytest.raises(RuntimeError, match="does not hold the note of the level of its snapshot, nor of the "
                                           "state root that `init` notes. "):
        load_chain(storage)
    storage.close()
