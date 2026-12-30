# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Phase E, review of 84cbbcc.

P1. The block file of the signing journal (signing_journal.blocks.jsonl)
skipped a final line cut by a crash but left it in the file. The next
block was appended right after the fragment, on the same line, so it was
lost at the following restart although the node had treated it as kept on
disk before signing. The cut line is now dropped at start, and every
append starts on a fresh line.

P2. A proposer could sign many different valid blocks for its round: the
node validated each one in full, kept it in memory and wrote it to disk
before the engine saw the conflict. Only the first block of a (level,
round) is now validated and kept; a later, different one is checked for
its signature, kept as proposal equivocation evidence, and dropped.

P2. Vote evidence keys were never pruned, and proposal equivocation
evidence grew without bound."""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import chain_v1
import identities_v1
import kern.bft as bft
from kern import schemas
from kern.bft import BftEngine, ConsensusMessage, Keyring, MsgKind, ProposalEquivocation
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.signing_journal import BLOCKS_FILE, JOURNAL_FILE, SigningJournal

A = "aa" * 48
NETWORK = identities_v1.NETWORK
LATER = chain_v1.MOMENT + 120                   # the clock of the node: twenty seconds after the first of these blocks


def _journal(path):
    return SigningJournal(str(path), NETWORK.hex())


# ------------------------------------------------------------------- P1

def test_a_cut_block_line_does_not_swallow_the_next_block(tmp_path):
    j = _journal(tmp_path / JOURNAL_FILE)
    j.record_block(1, "11" * 48, {"n": 1})
    with open(tmp_path / BLOCKS_FILE, "a", encoding="utf-8") as f:
        f.write('{"level": 1, "block_hash": "22')            # crash during the write
    j2 = _journal(tmp_path / JOURNAL_FILE)       # restart
    assert j2.has_block(1, "11" * 48) and not j2.has_block(1, "22" * 48)
    j2.record_block(1, "33" * 48, {"n": 3})                  # kept "on disk" before signing
    j3 = _journal(tmp_path / JOURNAL_FILE)       # next restart
    assert j3.has_block(1, "33" * 48)
    assert j3.has_block(1, "11" * 48)
    assert (tmp_path / BLOCKS_FILE).read_text(encoding="utf-8").endswith("\n")


def test_an_append_always_starts_on_a_fresh_line(tmp_path):
    """Even if the fragment appears after the journal was opened."""
    j = _journal(tmp_path / JOURNAL_FILE)
    j.record_block(1, "11" * 48, {"n": 1})
    with open(tmp_path / BLOCKS_FILE, "a", encoding="utf-8") as f:
        f.write('{"level": 1, "blo')
    j.record_block(1, "33" * 48, {"n": 3})
    assert _journal(tmp_path / JOURNAL_FILE).has_block(1, "33" * 48)


# ------------------------------------------------------------------- P2, proposals

def _keys(n=4):
    return [identities_v1.identity(130 + i) for i in range(n)]


def _state(keys):
    return chain_v1.first_state([(k, 100) for k in keys])


def test_conflicting_proposals_are_not_validated_or_kept(tmp_path, monkeypatch):
    from kern.node import Node
    from kern.storage import Storage

    keys = _keys()
    chain = Ledger(chain_v1.genesis(_state(keys)))
    proposer = next(k for k in keys if k.address == chain.proposer(0))
    me = next(k for k in keys if k.address != proposer.address)
    storage = Storage(str(tmp_path))
    node = Node(str(tmp_path), chain, storage, BakerConfig(Keyring(me.address, [me]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: LATER)

    envelopes = []
    made = chain_v1.block(chain.state, chain.head, proposer, [])
    for i in range(20):                                   # twenty different valid blocks
        header = {name: value for name, value in made["header"].items() if name != "signature"}
        header["timestamp"] = chain_v1.MOMENT + 100 + i
        block = {**made, "header": {**header, "signature": schemas.sign_header(proposer, header)}}
        m = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=0,
                             block_hash=schemas.block_hash(NETWORK, block["header"]).hex(), validator=proposer.address)
        m.sign(proposer)
        envelopes.append(Node._envelope(block, m, None))

    calls = []
    real_validate = node.chain.proposal_rule
    monkeypatch.setattr(node.chain, "proposal_rule", lambda *a, **k: calls.append(1) or real_validate(*a, **k))
    assert len({e["proposal"]["block_hash"] for e in envelopes}) == 20

    async def flood():
        for e in envelopes:
            await node._on_proposal_msg(e)
    asyncio.run(flood())

    assert len(calls) == 1                                 # only the first block is validated
    assert len([k for k in node._pending if k[0] == 1]) == 1
    assert len(node.journal.blocks(1)) == 1                # and kept on disk
    ev = node.bft.proposal_evidence
    assert ev and all(e.offender == proposer.address and e.verify(NETWORK, node.chain.state)[0] for e in ev)
    storage.close()


# ------------------------------------------------------------------- P2, evidence

def _vote(kp, h, level, round_=0, kind=MsgKind.ENDORSE):
    m = ConsensusMessage(kind=kind, level=level, round=round_, block_hash=h, validator=kp.address)
    m.sign(kp)
    return m


def _engine(keys):
    return BftEngine(network_id=NETWORK, keyring=Keyring(keys[0].address, [keys[0]]), state=_state(keys))


def test_vote_evidence_keys_are_pruned_with_their_level():
    keys = _keys()
    e = _engine(keys)
    for level in (1, 2, 3):
        e.take_state({**e.state, "level": level - 1})       # the evidence is made at the level in progress
        e.min_level = level
        e.on_message(_vote(keys[3], "aa" * 48, level))
        e.on_message(_vote(keys[3], "bb" * 48, level))
    assert len(e.take_evidence()) == 3 and len(e._evidence_keys) == 3
    e.prune_below(3)
    assert {k[2] for k in e._evidence_keys} == {3}


def test_vote_evidence_holds_only_with_both_signatures():
    """Two votes of one validator for one (kind, level, round) are evidence
    only when both verify with the key of their level: a forged second one
    makes none, and the genuine one does."""
    keys = _keys()
    e = _engine(keys)
    e.min_level = 1
    e.on_message(_vote(keys[3], "aa" * 48, 1))
    forged = _vote(keys[3], "bb" * 48, 1)
    forged.signature = _vote(keys[3], "cc" * 48, 1).signature
    e.on_message(forged)
    assert e.take_evidence() == []
    e.on_message(_vote(keys[3], "bb" * 48, 1))
    assert [ev.offender for ev in e.take_evidence()] == [keys[3].address]


def test_vote_evidence_verifies_the_two_signatures_it_holds():
    """What the engine reports is evidence only once both votes verify with
    the key of their level: a forged signature, as one that its engine
    would have dropped, makes no evidence."""
    keys = _keys()
    state = _state(keys)
    a, b = _vote(keys[3], "aa" * 48, 1), _vote(keys[3], "bb" * 48, 1)
    assert bft.SlashingEvidence(offender=keys[3].address, msg_a=a, msg_b=b).verify(NETWORK, state)[0]
    forged = _vote(keys[3], "bb" * 48, 1)
    forged.signature = _vote(keys[3], "cc" * 48, 1).signature
    for first, second in ((a, forged), (forged, a)):
        answer = bft.SlashingEvidence(offender=keys[3].address, msg_a=first, msg_b=second).verify(NETWORK, state)
        assert answer == (False, "one or both signatures invalid")


def test_proposal_evidence_is_bounded():
    keys = _keys()
    p = keys[1]
    e = _engine(keys)

    def prop(level, h):
        m = ConsensusMessage(kind=MsgKind.PROPOSE, level=level, round=0, block_hash=h, validator=p.address)
        m.sign(p)
        return m

    for level in range(1, bft.MAX_PROPOSAL_EVIDENCE + 50):
        e.min_level = level
        e.on_proposal(level, 0, "aa" * 48, proposal_msg=prop(level, "aa" * 48))
        e.on_proposal(level, 0, "bb" * 48, proposal_msg=prop(level, "bb" * 48))
        e.prune_below(level)
    assert len(e.proposal_evidence) == bft.MAX_PROPOSAL_EVIDENCE
    assert e.proposal_evidence[-1].msg_a.level == bft.MAX_PROPOSAL_EVIDENCE + 49   # newest kept
