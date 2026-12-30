# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Phase E, review of part 2 (f24564b): crash recovery of a proposer that
holds the quorum alone, and journal hardening.

P1. A proposer holding more than two thirds of the stake signs its own
endorsement and writes its lock to the signing journal. If it crashed
before the block was safely kept, it restarted locked on a hash whose
block it no longer had: it could not propose that block again, it refused
any other, and nobody else could finalize without it. The block body is
written to disk before anything is signed over it, and restored at start,
so the same payload is finalized.

P2. The journal compared only the block hash; a PROPOSE also signs its
valid_round. The journal refuses a second PROPOSE with another
valid_round.

P2. The two thirds that make a certificate are counted by the engine
itself, and every signature of a certificate, the proposer's own
included, is verified by the chain.

On structure version 1 a block holds no endorsement of its own
(docs/api-stability.md, section 9.7): the endorsement of the proposer is a
vote, which it signs once the certificate of its own pre-endorsement is
there, and its lock is in its journal from then on. The engine counts the
votes it signs, so a proposer of 90 % of the stake makes the certificate
of its block before its endorsement leaves the machine. Here it dies right
after its endorsement and its lock are in its journal, before its block is
final; or when its endorsement leaves the machine, its block final and
stored. Restarted, it holds the block of its lock and finalizes that same
payload, by proposing it again with the certificate of its valid round,
or reads it back from its storage; it never signs another. A validator
that received the proposal and the votes before the proposer died
finalizes the block from them, and verifies it independently."""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import chain_v1
import identities_v1
from kern.bft import BftEngine, ConsensusMessage, Keyring, MsgKind
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.signing_journal import JOURNAL_FILE, SigningJournal

A = "aa" * 48
NETWORK = identities_v1.NETWORK
LATER = chain_v1.MOMENT + 1_000                 # the clock of a node: well after the blocks of these tests


class Crash(Exception):
    """Stands for the process dying at this point."""


def _keys():
    return [identities_v1.identity(140 + i) for i in range(2)]


def _genesis(keys, stakes=(90, 10)):
    return chain_v1.genesis(chain_v1.first_state(list(zip(keys, stakes))))


def _node(path, kp, keys, clock=LATER):
    """A node on the data directory `path`; on one that exists, a restart:
    the chain is what its storage holds, as a node reads it back."""
    from kern.node import Node
    from kern.storage import Storage
    new = not path.exists()
    path.mkdir(parents=True, exist_ok=True)
    storage = Storage(str(path))
    if new:
        storage.note_format()                   # as `init` does
    chain = Ledger(_genesis(keys))
    while (stored := storage.get_block_by_level(chain.height + 1)) is not None:
        chain.append(stored, clock)
    node = Node(str(path), chain, storage, BakerConfig(Keyring(kp.address, [kp]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: clock)
    return node, storage


def _proposer_round(node, kp, after=-1):
    """First round above `after` whose proposer is `kp`; the node moves
    there, as its round timer would make it."""
    r = next(r for r in range(after + 1, 64) if node.chain.proposer(r) == kp.address)
    asyncio.run(node._set_round(r))
    return r


class _Net:
    """Network stub: records what is broadcast, optionally dies when the
    first endorsement of the node leaves it."""

    def __init__(self, crash_on_endorsement=False):
        self.crash_on_endorsement = crash_on_endorsement
        self.proposals = []
        self.votes = []

    async def broadcast_proposal(self, env):
        self.proposals.append(env)

    async def broadcast_consensus(self, msg):
        self.votes.append(msg)
        if self.crash_on_endorsement and msg["kind"] == "endorse":
            raise Crash()

    async def broadcast_block(self, block):
        pass


def _crash_proposer(tmp_path, monkeypatch, where):
    keys = _keys()
    big = keys[0]
    node, storage = _node(tmp_path / "a", big, keys)
    r = _proposer_round(node, big)
    net = _Net(crash_on_endorsement=(where == "broadcast"))
    node.network = net
    if where == "journal":
        # Dies right after its endorsement and its lock are synced to disk,
        # before its block is final.
        def die(*args, **kwargs):
            raise Crash()
        monkeypatch.setattr(node.chain, "append", die)
    with pytest.raises(Crash):
        asyncio.run(node._propose())
    monkeypatch.undo()
    locked = node.journal.restore(1).locked_hash
    assert locked is not None
    assert node.storage.get_block_by_level(1) is None if where == "journal" else node.chain.head_hash == locked
    storage.close()
    return keys, locked, net, r


def _again(node, kp, after):
    """The next round of `kp`, as its round timer brings it there, unless
    its level is already final: it proposes, and the level is finalized
    when its certificate is there."""
    if node.chain.height == 1:
        return
    _proposer_round(node, kp, after)
    asyncio.run(node._propose())
    asyncio.run(node._try_finalize())


@pytest.mark.parametrize("where", ["journal", "broadcast"])
def test_restarted_proposer_finalizes_the_same_payload(tmp_path, monkeypatch, where):
    keys, locked, _, r = _crash_proposer(tmp_path, monkeypatch, where)
    # A real restart takes more than a second: a block rebuilt afterwards
    # would have another timestamp, hence another hash.
    node, storage = _node(tmp_path / "a", keys[0], keys, clock=LATER + 60)      # restart, same data dir
    if where == "journal":
        assert node.bft.level_state(1).locked_hash == locked and (1, locked) in node._pending   # its lock, its block
    else:
        assert node.chain.head_hash == locked                                    # read back from its storage
    asyncio.run(node._recover())
    _again(node, keys[0], r)
    assert node.chain.height == 1
    assert node.chain.head_hash == locked                                        # no new payload
    storage.close()


def test_restarted_proposer_never_signs_a_conflicting_payload(tmp_path, monkeypatch):
    keys, locked, _, r = _crash_proposer(tmp_path, monkeypatch, "journal")
    node, storage = _node(tmp_path / "a", keys[0], keys, clock=LATER + 60)
    _proposer_round(node, keys[0])
    asyncio.run(node._propose())
    asyncio.run(node._recover())
    _again(node, keys[0], r)
    signed = [rec for rec in node.journal.records if rec["level"] == 1 and rec["kind"] != "propose"]
    assert signed and {rec["block_hash"] for rec in signed} == {locked}
    assert {rec["block_hash"] for rec in node.journal.records if rec["level"] == 1} == {locked}
    assert node.chain.head_hash == locked
    storage.close()


def test_receiver_finalizes_from_the_votes_it_holds_when_the_proposer_dies(tmp_path, monkeypatch):
    """The proposal and the votes of the proposer left the machine, then
    the proposer died before the finalized block was gossiped. The 10%
    validator finalizes the block from them, and verifies it
    independently."""
    keys, locked, net, _ = _crash_proposer(tmp_path, monkeypatch, "broadcast")
    small, storage = _node(tmp_path / "b", keys[1], keys)

    async def receive():
        await small._on_proposal_msg(net.proposals[0])
        for vote in net.votes:
            await small._on_consensus_msg(vote)
    asyncio.run(receive())
    assert small.chain.height == 1 and small.chain.head_hash == locked
    final = small.storage.get_block_by_level(1)
    assert final["certificate"]["round"] == final["block"]["header"]["payload_round"]
    fresh = Ledger(_genesis(keys))
    fresh.append(final, LATER)
    assert fresh.head_hash == locked
    storage.close()

    big, storage_a = _node(tmp_path / "a", keys[0], keys)     # and the proposer comes back
    asyncio.run(big._recover())
    asyncio.run(big._on_block_msg(final))
    assert big.chain.head_hash == locked
    storage_a.close()


def _journal(path):
    return SigningJournal(str(path), NETWORK.hex())


def test_journal_refuses_a_second_proposal_with_another_valid_round(tmp_path):
    j = _journal(tmp_path / JOURNAL_FILE)
    j.append("propose", 10, 2, A, locked_round=-1, locked_hash=None, valid_round=-1,
             valid_hash=None, signed_valid_round=0)
    assert not j.conflicts("propose", 10, 2, A, signed_valid_round=0)
    assert j.conflicts("propose", 10, 2, A, signed_valid_round=1)
    reopened = _journal(tmp_path / JOURNAL_FILE)
    assert reopened.conflicts("propose", 10, 2, A, signed_valid_round=1)


def _engine(keys, stakes, current_round=0):
    return BftEngine(network_id=NETWORK, keyring=Keyring(keys[0].address, [keys[0]]),
                     state=chain_v1.first_state(list(zip(keys, stakes))), current_round=current_round)


def test_engine_refuses_to_sign_a_second_proposal_with_another_valid_round(tmp_path):
    keys = _keys()
    e = _engine(keys, (50, 50), current_round=2)
    e.journal = _journal(tmp_path / JOURNAL_FILE)
    assert e.make_proposal(10, 2, A, 0) is not None
    assert e.make_proposal(10, 2, A, 0) is not None            # same message again
    assert e.make_proposal(10, 2, A, 1) is None


def test_its_own_votes_make_a_certificate_only_above_two_thirds():
    keys = _keys()
    for stakes, final in (((60, 40), False), ((2, 1), False), ((90, 10), True)):   # (2, 1): exactly two thirds
        e = _engine(keys, stakes)
        e.min_level = 1
        out = e.on_proposal(1, 0, A)
        for message in list(out):
            out += e.on_message(message)
        assert (e.find_endorse_qc(1, A) is not None) == final, stakes


def test_the_chain_verifies_the_signature_of_its_own_endorsement():
    keys = _keys()
    big = keys[0]
    chain = Ledger(_genesis(keys))
    block = chain_v1.block(chain.state, chain.head, big if chain.proposer(0) == big.address else keys[1], [])
    good = chain_v1.certificate(block, [big])
    other = chain_v1.vote(big, "endorse", 1, 0, "bb" * 48)["signature"]
    forged = {**good, "signatures": {big.address: other}}
    assert chain.judge({"block": block, "certificate": forged}, LATER) == "wrong_message_signature"
    unsigned = {**good, "signatures": {}}
    assert chain.judge({"block": block, "certificate": unsigned}, LATER) == "out_of_range"
    assert chain.judge({"block": block, "certificate": good}, LATER) is None
