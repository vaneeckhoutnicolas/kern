# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a pre-endorsement signs, and what a validator that endorsed signs next
(docs/api-stability.md, section 9.6; docs/consensus-locking.md, rules 2 and 8).

A pre-endorsement of a block proposed again signs the valid round of the
proposal, and counts for that proposal alone. A validator that endorsed X at
a round pre-endorses another block at a later round, be it locked on it
since, only under a valid round above that one. So no validator that keeps
the rules ever signs these two votes: an endorsement of X at a round, and a
pre-endorsement of another block at a later round whose valid round is
absent or not above the first. Its signing journal gives every endorsement
of the level back to a validator that starts again."""

import asyncio
import itertools
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import bft_sim
import chain_v1
from kern import schemas, transition
from kern.bft import BftEngine, ConsensusMessage, MsgKind, QuorumCertificate, SlashingEvidence
from kern.signing_journal import JOURNAL_FILE
from test_a_vote_for_the_proposal_counts import _One
from test_phase_e_locking import NETWORK, _chain, _engine, _envelope, _journal, _keys, _node, _selected, _state

KEYS = _keys(4)
PRE, END = MsgKind.PREENDORSE, MsgKind.ENDORSE
X, Y, Z = "aa" * 48, "bb" * 48, "cc" * 48


def _vote(pair: Any, kind: MsgKind, h: str, round_: int, valid_round: int = -1) -> ConsensusMessage:
    message = ConsensusMessage(kind=kind, level=1, round=round_, block_hash=h, validator=pair.address,
                               valid_round=valid_round)
    message.sign(pair)
    return message


def _certificate(h: str, round_: int, valid_round: int = -1, who: Sequence[int] = (0, 1, 2)) -> QuorumCertificate:
    return QuorumCertificate(PRE, 1, round_, h, {KEYS[i].address: _vote(KEYS[i], PRE, h, round_, valid_round).signature
                                                 for i in who}, valid_round)


def _pairs(signed: Sequence[Tuple[str, int, str, int]]) -> List[tuple]:
    """Of the votes of one validator, as (kind, round, block, valid round):
    each endorsement of a block with a later pre-endorsement of another one
    whose valid round is absent or not above it."""
    return [(end, pre) for end in signed if end[0] == "endorse" for pre in signed
            if pre[0] == "preendorse" and pre[2] != end[2] and pre[1] > end[1] >= pre[3]]


# ---------------------------------------------------------------------------
# What is signed, and what counts
# ---------------------------------------------------------------------------

def test_a_pre_endorsement_signs_the_valid_round_of_its_proposal_and_an_endorsement_none(tmp_path):
    engine = _engine(KEYS, current_round=2, journal=_journal(tmp_path / JOURNAL_FILE))
    [vote] = engine.on_proposal(1, 2, X, valid_round=1, proof=_certificate(X, 1))
    assert (vote.kind, vote.valid_round) == (PRE, 1) and vote.to_dict()["valid_round"] == 1
    schemas.check("vote", vote.to_dict(), NETWORK)
    assert vote.signed_by(NETWORK, engine.state)
    for other in (-1, 0):
        vote.valid_round, kept = other, vote.valid_round
        assert not vote.signed_by(NETWORK, engine.state)
        vote.valid_round = kept
    [record] = engine.journal.records
    assert (record["kind"], record["signed_valid_round"]) == ("preendorse", 1)
    assert engine.journal.conflicts("preendorse", 1, 2, X) and not engine.journal.conflicts("preendorse", 1, 2, X, 1)
    said = [m for i in (1, 2) for m in engine.on_message(_vote(KEYS[i], PRE, X, 2, 1))]
    assert [(m.kind, m.valid_round) for m in said] == [(END, -1)] and "valid_round" not in said[0].to_dict()
    proof = engine.find_preendorse_qc(1, 2, X)
    assert proof is not None and proof.valid_round == 1 and proof.to_dict()["valid_round"] == 1
    assert QuorumCertificate.from_dict(proof.to_dict(), NETWORK).verify(NETWORK, engine.state)[0]


def test_a_pre_endorsement_of_a_new_block_is_what_it_was_before_valid_rounds_were_signed():
    """Not a byte of its statement, of its message or of its certificate says
    anything of a valid round."""
    engine = _engine(KEYS)
    [vote] = engine.on_proposal(1, 0, X)
    assert schemas.signed_message(vote.to_dict()) == json.dumps(
        {"block_hash": X, "kind": "preendorse", "level": 1, "round": 0, "validator": KEYS[0].address},
        separators=(",", ":")).encode()
    assert set(_certificate(X, 0).to_dict()) == {"kind", "level", "round", "block_hash", "signatures"}


def test_pre_endorsements_under_another_valid_round_do_not_count_for_the_proposal():
    """The proposal of round 3 is X under the valid round 1. Two votes for X
    under 0 or under none make no certificate with the vote of this
    validator, and do not lock it; two votes under 1 do."""
    for wrong in (0, -1, 2):
        engine = _engine(KEYS, current_round=3)
        engine.on_proposal(1, 3, X, valid_round=1, proof=_certificate(X, 1))
        said = [m for i in (1, 2) for m in engine.on_message(_vote(KEYS[i], PRE, X, 3, wrong))]
        assert said == [] and engine.find_preendorse_qc(1, 3, X) is None
        assert engine.level_state(1).locked_round == -1
        said = [m for i in (1, 2) for m in engine.on_message(_vote(KEYS[i], PRE, X, 3, 1))]
        assert [m.kind for m in said] == [END] and engine.level_state(1).locked_round == 3


def test_a_certificate_under_another_valid_round_is_seen_and_not_endorsed():
    """Its proposer signed two proposals of one block. The three others hold
    the certificate of theirs: it moves the valid round of this validator,
    which votes for the proposal it received and for no other."""
    engine = _engine(KEYS, current_round=3)
    engine.on_proposal(1, 3, X, valid_round=1, proof=_certificate(X, 1))
    said = [m for i in (1, 2, 3) for m in engine.on_message(_vote(KEYS[i], PRE, X, 3, 0))]
    lv = engine.level_state(1)
    assert said == [] and (lv.locked_round, lv.valid_round, lv.valid_hash) == (-1, 3, X)
    proof = engine.proposes_again(1, 4, lambda block_hash: True)
    assert proof is not None and (proof.round, proof.valid_round) == (3, 0)


def test_a_vote_for_the_same_block_under_another_valid_round_hides_nothing(tmp_path):
    """On a real node: the first votes of the faulty validator for the block
    proposed again say another valid round, or none; its vote for the
    proposal comes next, and completes the certificate."""
    for n, before in enumerate(([-1], [1], [-1, 1])):
        one = _One(tmp_path / str(n))
        chain, block = one.node.chain, one.envelope["block"]
        asyncio.run(one.node._set_round(2))
        proof = QuorumCertificate(PRE, 1, 0, one.x, {k.address: _vote(k, PRE, one.x, 0).signature for k in KEYS[:3]})
        proposer = _selected(chain, 2, KEYS)
        voters = [k for k in KEYS if k.address != one.node.baker.address]
        again, _ = _envelope(chain, KEYS, 2, valid_round=0, proof=proof, block=block, signer=proposer)
        one.plays(again, _vote(voters[0], PRE, one.x, 2, 0),
                  *(_vote(voters[1], PRE, one.x, 2, valid_round) for valid_round in before))
        assert one.node.bft.find_preendorse_qc(1, 2, one.x) is None and one.node.bft.pending_evidence == []
        one.plays(_vote(voters[1], PRE, one.x, 2, 0))
        certificate = one.node.bft.find_preendorse_qc(1, 2, one.x)
        assert certificate is not None and certificate.valid_round == 0
        assert one.node.bft.level_state(1).locked_round == 2
        assert [m.get("valid_round", -1) for what, m in one.peers.sent if m.get("validator") == voters[1].address
                and what == "preendorse"] == [*before, 0]
        one.storage.close()


def test_two_votes_for_two_blocks_are_reported_whatever_came_before_them():
    """Two pre-endorsements of one block under two valid rounds are kept, and
    are no evidence. The first vote for another block is wanted all the
    same, and is evidence with one of them; nothing more is wanted."""
    engine = _engine(KEYS, current_round=3)
    engine.on_proposal(1, 3, X, valid_round=1, proof=_certificate(X, 1))
    for valid_round in (0, 1):
        message = _vote(KEYS[1], PRE, X, 3, valid_round)
        assert engine.wants(message)
        engine.on_message(message)
    assert engine.pending_evidence == [] and not engine.wants(_vote(KEYS[1], PRE, X, 3, 2))
    other = _vote(KEYS[1], PRE, Y, 3)
    assert engine.wants(other)
    engine.on_message(other)
    [evidence] = engine.take_evidence()
    assert {evidence.msg_a.block_hash, evidence.msg_b.block_hash} == {X, Y}
    assert evidence.verify(NETWORK, engine.state) == (True, "valid equivocation evidence")
    assert not engine.wants(_vote(KEYS[1], PRE, Z, 3)) and not engine.wants(_vote(KEYS[1], PRE, Y, 3, 0))
    assert [m.valid_round for m in engine.states[(1, 3)].kept(PRE, KEYS[1].address)] == [0, 1]


@pytest.mark.parametrize("kind, statements, proposals", [
    (PRE, [(X, -1), (X, 0), (Y, -1), (Z, -1)], [(X, -1), (X, 0), (Y, -1)]),
    (END, [(X, -1), (Y, -1), (Z, -1)], [(X, -1)])], ids=["pre-endorsements", "endorsements"])
def test_a_vote_taken_once_is_not_taken_again_in_any_order(kind, statements, proposals):
    """The votes of one validator for one round of the level in progress, and
    the proposal of the round, come in every order; after each of them,
    every vote that came before comes again, twice. The engine takes none a
    second time, but one: the vote for the proposal that came before the
    proposal, third of its validator, was evidence and was not kept. It
    wants that one once more, to count it, and never again. The same votes,
    of a level it has not reached, are each wanted once at most."""
    twice = 0
    for level, proposal in [(1, proposal) for proposal in proposals] + [(2, None)]:
        made = {}
        for block_hash, valid_round in statements:
            made[block_hash, valid_round] = ConsensusMessage(kind, level, 1, block_hash, KEYS[1].address,
                                                             valid_round=valid_round)
            made[block_hash, valid_round].sign(KEYS[1])
        for order in itertools.permutations([*statements, *([None] if proposal else [])]):
            engine = _engine(KEYS, current_round=1)
            taken: List[Tuple[str, int]] = []
            for place, event in enumerate(order):
                if event is None:
                    engine.judged(level, 1, *proposal)
                before = [statement for statement in order[:place] if statement is not None]
                for statement in ([] if event is None else [event]) + before * 2:
                    if not engine.wants(made[statement]):
                        continue
                    if statement in taken:
                        assert statement == proposal and taken.count(statement) == 1, order
                        assert made[statement] not in engine.states[(level, 1)].kept(kind, KEYS[1].address), order
                        twice += 1
                    engine.on_message(made[statement])
                    taken.append(statement)
    assert twice == (4 if kind == PRE else 0)


def test_what_a_valid_round_changes_of_a_report():
    """Two pre-endorsements of one round for two blocks are an offence, with
    a valid round or without. The same block under two valid rounds is none
    in this version of the rules, and neither are two votes of two rounds."""
    state = {**_state(KEYS), "level": 1}
    before = {**state, "protocol": [],
              "delegation_unbonding_blocks": state["constants"]["delegation_unbonding_blocks"]}
    end, late = _vote(KEYS[1], END, X, 1), _vote(KEYS[1], PRE, Y, 3, 0)
    for one, two, offence in ((_vote(KEYS[1], PRE, X, 3, 1), _vote(KEYS[1], PRE, Y, 3), True),
                              (_vote(KEYS[1], PRE, X, 3, 1), _vote(KEYS[1], PRE, X, 3, 0), False),
                              (end, late, False)):
        report = {"sender": KEYS[0].address, "kind": "slash_consensus_equivocation",
                  "params": {"msg_a": one.to_dict(), "msg_b": two.to_dict()}}
        assert transition.slash(before, [report])["did"] == ["slashed" if offence else "not_an_offence"]
        assert SlashingEvidence(KEYS[1].address, one, two).verify(NETWORK, state)[0] is offence


# ---------------------------------------------------------------------------
# What a validator that endorsed signs next
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("endorsed, block, valid_round, votes", [
    ("", "X", -1, True), ("X1", "X", -1, True), ("X1", "Y", -1, False), ("X1", "Y", 1, False), ("X1", "Y", 2, True),
    ("Y1 X2", "X", 0, False), ("Y1 X2", "X", 1, False), ("Y1 X2", "X", 2, True), ("Y1 X2", "Y", 2, False),
    ("Y1 X2", "Y", 3, True), ("Y1 X2", "Z", 2, False), ("Y1 X2", "Z", 3, True), ("X3 Y1", "X", 2, True),
    ("Y1 Z2 X3", "X", 2, False), ("Y1 Z2 X3", "X", 3, True)])
def test_another_block_is_pre_endorsed_above_the_rounds_of_the_endorsements_alone(endorsed, block, valid_round, votes):
    """At round 4, with the endorsements given, each a block and its round:
    the last one is the lock."""
    of = {"X": X, "Y": Y, "Z": Z}
    endorsed, block = {of[one[0]]: int(one[1]) for one in endorsed.split()}, of[block]
    engine = _engine(KEYS, current_round=4)
    lock = max(endorsed, key=lambda h: endorsed[h], default=None)
    engine.restore_lock(1, endorsed.get(lock, -1), lock, endorsed.get(lock, -1), lock, endorsed=endorsed)
    proof = None if valid_round < 0 else _certificate(block, valid_round)
    said = engine.on_proposal(1, 4, block, valid_round=valid_round, proof=proof)
    assert [(m.kind, m.valid_round) for m in said] == ([(PRE, valid_round)] if votes else [])


def test_a_valid_round_that_nothing_proves_does_not_justify_another_block():
    """Locked on X since round 2, after an endorsement of Y: X under the
    valid round 2, without its certificate, gets no vote."""
    engine = _engine(KEYS, current_round=4)
    engine.restore_lock(1, 2, X, 2, X, endorsed={Y: 1, X: 2})
    assert engine.on_proposal(1, 4, X, valid_round=2) == []


def test_a_certificate_comes_back_from_the_journal_with_its_valid_round(tmp_path):
    """A validator that endorsed X at round 3 under the valid round 1 starts
    again: it holds the certificate of round 3, and can propose X with it."""
    engine = _engine(KEYS, current_round=3, journal=_journal(tmp_path / JOURNAL_FILE))
    engine.on_proposal(1, 3, X, valid_round=1, proof=_certificate(X, 1))
    for i in (1, 2):
        engine.on_message(_vote(KEYS[i], PRE, X, 3, 1))
    rec = _journal(tmp_path / JOURNAL_FILE).restore(1)
    again = _engine(KEYS, current_round=4)
    assert again.restore_lock(1, rec.locked_round, rec.locked_hash, rec.valid_round, rec.valid_hash, rec.valid_qc)
    proof = again.proposes_again(1, 4, lambda block_hash: True)
    assert proof is not None and (proof.round, proof.valid_round) == (3, 1)
    assert proof.verify(NETWORK, again.state)[0]


def _on_a_slow_network(tmp_path: Path, starts_again: bool) -> Tuple[List[tuple], List[tuple]]:
    """Three validators of weights 1, 2 and 2, all of them honest. At round
    0 they pre-endorse X, and the votes come too late. At round 1 they
    pre-endorse Y, and A alone sees the certificate: it endorses Y. The votes
    of round 0 reach B, which proposes X again at round 2: A alone sees that
    certificate too, and endorses X. At round 3, B, which received nothing
    since, proposes X again under the valid round 0. Returns what A signed,
    as (kind, round, block, valid round), and what the two others did."""
    state = chain_v1.first_state(list(zip(KEYS[:3], (1, 2, 2))))
    paths = [tmp_path / f"{n}.jsonl" for n in range(3)]
    made: List[BftEngine] = []
    for n in range(3):
        engine = _engine(KEYS, me=n, journal=_journal(paths[n]))
        engine.take_state(state)
        made.append(engine)
    a, b, c = made
    said: List[ConsensusMessage] = []

    def enter(round_: int) -> None:
        for engine in made:
            said.extend(engine.enter_round(1, round_))

    def offered(round_: int, h: str, valid_round: int = -1, proof: Optional[QuorumCertificate] = None) -> None:
        for engine in made:
            said.extend(engine.on_proposal(1, round_, h, valid_round=valid_round, proof=proof))

    def reach(engine: BftEngine, round_: int, h: str) -> None:
        for message in [m for m in said if (m.kind, m.round, m.block_hash) == (PRE, round_, h)]:
            said.extend(engine.on_message(message))

    offered(0, X)
    enter(1)
    offered(1, Y)
    reach(a, 1, Y)
    assert a.level_state(1).locked_hash == Y
    enter(2)
    reach(b, 0, X)
    proof = b.proposes_again(1, 2, lambda h: h == X)
    assert proof is not None and proof.round == 0
    offered(2, X, 0, proof)
    reach(a, 2, X)
    if starts_again:
        rec = _journal(paths[0]).restore(1)
        a = made[0] = _engine(KEYS, me=0, current_round=2, journal=_journal(paths[0]))
        a.take_state(state)
        a.restore_lock(1, rec.locked_round, rec.locked_hash, rec.valid_round, rec.valid_hash, rec.valid_qc,
                       getattr(rec, "locked_qc", None), *([rec.endorsed] if hasattr(rec, "endorsed") else []))
    enter(3)
    offered(3, X, 0, proof)
    signed = lambda path: [(r["kind"], r["round"], {X: "X", Y: "Y"}[r["block_hash"]], r["signed_valid_round"])
                           for r in _journal(path).records]
    return signed(paths[0]), signed(paths[1]) + signed(paths[2])


@pytest.mark.parametrize("starts_again", [False, True])
def test_an_honest_validator_on_a_slow_network_signs_no_vote_that_a_later_one_belies(tmp_path, starts_again):
    """A endorsed Y at round 1. Whatever it is locked on since, X under the
    valid round 0 is not for it; the others, which endorsed nothing, vote.
    The same after it started again from its journal."""
    mine, theirs = _on_a_slow_network(tmp_path, starts_again)
    assert [vote for vote in mine if vote[0] == "endorse"] == [("endorse", 1, "Y", -1)] + [
        vote for vote in mine if vote[:2] == ("endorse", 2)]
    assert _pairs(mine) == [] and ("preendorse", 3, "X", 0) not in mine
    assert theirs.count(("preendorse", 3, "X", 0)) == 2


def test_the_journal_gives_every_endorsement_of_the_level(tmp_path):
    journal = _journal(tmp_path / JOURNAL_FILE)
    of = lambda h, r: dict(locked_round=r, locked_hash=h, valid_round=r, valid_hash=h)
    for kind, level, round_, h, more in (("endorse", 1, 0, Z, of(Z, 0)), ("endorse", 2, 1, Y, of(Y, 1)),
                                         ("preendorse", 2, 2, X, {**of(Y, 1), "signed_valid_round": 1}),
                                         ("endorse", 2, 2, X, of(X, 2)), ("endorse", 2, 4, Y, of(Y, 4))):
        journal.append(kind, level, round_, h, **more)
    again = _journal(tmp_path / JOURNAL_FILE)
    assert again.restore(2).endorsed == {Y: 4, X: 2} and again.restore(1).endorsed == {Z: 0}
    assert again.restore(3).endorsed == {}


def test_a_node_that_starts_again_reads_its_endorsements_and_does_not_vote_against_them(tmp_path):
    """A real node: it endorsed Y at round 1, then X at round 2, its lock.
    X comes at round 3 under the valid round 0, with its certificate: it
    takes the proposal, relays it and signs nothing. Under the valid round
    2 it votes."""
    chain = _chain(KEYS)
    of_x, block = _envelope(chain, KEYS, 0)
    x = schemas.block_hash(NETWORK, block["header"]).hex()
    me = next(i for i, k in enumerate(KEYS)
              if k.address not in {_selected(chain, r, KEYS).address for r in (3, 4)})
    journal = _journal(tmp_path / JOURNAL_FILE)
    for round_, h in ((1, Y), (2, x)):
        journal.append("endorse", 1, round_, h, locked_round=round_, locked_hash=h, valid_round=round_, valid_hash=h)
    node, storage = _node(tmp_path, KEYS, me=me, chain=_chain(KEYS))
    said: List[ConsensusMessage] = []

    async def keep(messages: List[ConsensusMessage]) -> None:
        said.extend(messages)
    node._emit_consensus = keep                         # type: ignore[method-assign]
    assert node.bft.level_state(1).endorsed == {Y: 1, x: 2} and node._round == 2
    for round_, valid_round, votes in ((3, 0, []), (4, 2, [(PRE, 4, x, 2)])):
        asyncio.run(node._set_round(round_))
        proof = _certificate(x, valid_round, -1 if valid_round == 0 else 0)
        envelope, _ = _envelope(chain, KEYS, round_, valid_round=valid_round, proof=proof, block=block)
        asyncio.run(node._on_proposal_msg(envelope))
        assert node.bft.states[(1, round_)].proposed_block_hash == x
        assert [(m.kind, m.round, m.block_hash, m.valid_round) for m in said] == votes
    storage.close()


@pytest.mark.parametrize("seed", range(12))
def test_no_honest_validator_signs_such_a_pair_and_no_level_forks(tmp_path, seed):
    """Delays and losses until second 8, validators that stop and start
    again, and a faulty one that signs several votes in each round, one block
    under several valid rounds among them. What each honest validator signed
    is in its journal."""
    stakes: List[int] = [[1, 1, 1, 1], [1, 2, 2, 1], [2, 2, 2, 1], [1, 1, 1, 1, 1]][seed % 4]
    policy = bft_sim.random_policy(seed, drop=0.45, max_delay=1.5, gst=8.0)
    sim = bft_sim.Simulation(len(stakes), policy, stakes=stakes, byzantine={len(stakes) - 1: "chooses"},
                             level=1 + seed, timeout=0.6, relays=True, draw=seed, journal_dir=str(tmp_path))
    for n, at in ((0, 2.0 + seed % 3), (1, 4.5)):
        node = sim.nodes[n]
        sim.at(at, node.crash).at(at + 0.7, lambda node=node: node.restart(sim.now))
    sim.run(until=200.0)
    assert sim.all_decided() and not sim.forked()
    signed: Dict[int, list] = {node.idx: [(r["kind"], r["round"], r["block_hash"], r["signed_valid_round"])
                                          for r in _journal(node.journal_path).records] for node in sim.honest}
    assert all(signed.values()) and {idx: _pairs(votes) for idx, votes in signed.items() if _pairs(votes)} == {}
    assert all(not sim.evidence_against(node.idx) for node in sim.honest)
