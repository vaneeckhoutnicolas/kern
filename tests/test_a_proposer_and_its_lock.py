# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a proposer proposes (docs/consensus-locking.md, rule 5).

At its turn, in round r, a validator proposes the first of these it can:
the block of its valid round, the block of its lock, a new block. Of the
first two it holds the block and its certificate of pre-endorsements, of a
round below r, and proposes the block again under that certificate. A
validator that starts again finds both certificates in its signing journal,
and the blocks in the file beside it.

The validator of these tests endorsed X in round 0, and is locked on it. In
round 1 it receives the pre-endorsements of the three others for Y, another
block, which its proposer sent it or not."""

import asyncio
import json
import logging
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import bft_sim
import chain_v1
import test_phase_e_locking
from kern import schemas
from kern.bft import MAX_ROUND_DISTANCE, BftEngine, ConsensusMessage, MsgKind, QuorumCertificate
from kern.signing_journal import BLOCKS_FILE, JOURNAL_FILE
from test_phase_e_locking import (A, NETWORK, _chain, _engine, _envelope, _journal, _keys, _node, _polka, _selected,
                                  _vote)

KEYS = _keys(4)
PRE, END = MsgKind.PREENDORSE, MsgKind.ENDORSE


class _World:
    """A validator locked on X that knows the certificate of Y, on a data
    directory where it can start again."""

    def __init__(self, tmp_path: Path, *, holds_y: bool = False) -> None:
        self.path = tmp_path
        self.chain = _chain(KEYS)
        drawn = [KEYS.index(_selected(self.chain, r, KEYS)) for r in range(64)]
        self.me = next(i for i in drawn[2:] if i not in drawn[:2])
        self.turns = [r for r in range(2, 64) if drawn[r] == self.me]
        self.of_x, block_x = _envelope(self.chain, KEYS, 0)
        self.of_y, block_y = _envelope(self.chain, KEYS, 1)
        self.x, self.y = (schemas.block_hash(NETWORK, b["header"]).hex() for b in (block_x, block_y))
        self.others = [k for i, k in enumerate(KEYS) if i != self.me]
        self.start()
        asyncio.run(self.node._on_proposal_msg(self.of_x))
        for other in self.others[:2]:
            self.said += self.node.bft.on_message(_vote(other, PRE, self.x))
        self.enter(1)
        for other in self.others:
            self.said += self.node.bft.on_message(_vote(other, PRE, self.y, 1, 1))
        if holds_y:                             # it comes once the round is over: nothing is voted for it there
            self.enter(2)
            asyncio.run(self.node._on_proposal_msg(self.of_y))
        lv = self.node.bft.level_state(1)
        assert (lv.locked_round, lv.locked_hash, lv.valid_round, lv.valid_hash) == (0, self.x, 1, self.y)
        assert [(m.kind, m.block_hash) for m in self.said] == [(PRE, self.x), (END, self.x)]

    def start(self) -> None:
        """The node on that data directory, as a new process has it."""
        self.node, self.storage = _node(self.path, KEYS, me=self.me, chain=_chain(KEYS))
        self.said: List[ConsensusMessage] = []

        async def said(messages: List[ConsensusMessage]) -> None:
            self.said += messages
        self.node._emit_consensus = said            # type: ignore[method-assign]

    def again(self) -> None:
        self.storage.close()
        self.start()

    def enter(self, round_: int) -> None:
        asyncio.run(self.node._set_round(round_))

    def name(self, block_hash: str) -> str:
        return {self.x: "X", self.y: "Y"}.get(block_hash, "new")

    def proposes(self, round_: int) -> Tuple[List[Tuple[str, str, int]], List[Tuple[str, str]]]:
        """What it signs at its turn in that round, in its journal, and the
        votes that follow."""
        self.enter(round_)
        before = len(self.node.journal.records)
        self.said.clear()
        asyncio.run(self.node._propose())
        signed = [(rec["kind"], self.name(rec["block_hash"]), rec["signed_valid_round"])
                  for rec in self.node.journal.records[before:] if rec["kind"] == "propose"]
        return signed, [(m.kind.value, self.name(m.block_hash)) for m in self.said]

    def frame(self, round_: int) -> Dict[str, Any]:
        return self.node._round_proposal[(1, round_)][2]


@pytest.fixture
def world(tmp_path):
    made: List[_World] = []

    def make(**named: Any) -> _World:
        made.append(_World(tmp_path / f"node{len(made)}", **named))
        return made[-1]
    yield make
    for one in made:
        one.storage.close()


def test_a_proposer_without_the_block_of_its_valid_round_proposes_the_block_of_its_lock(world):
    """Under the certificate of the round of its lock, in a frame of its
    schema; and it votes for it."""
    w = world()
    turn = w.turns[0]
    assert w.proposes(turn) == ([("propose", "X", 0)], [("preendorse", "X")])
    frame = w.frame(turn)
    schemas.check("frame", {"kind": "proposal", **frame}, NETWORK)
    proof = QuorumCertificate.from_dict(frame["proof"], NETWORK)
    assert (proof.kind, proof.round, proof.block_hash) == (PRE, 0, w.x)
    assert proof.verify(NETWORK, w.chain.state)[0]


def test_a_proposer_that_holds_the_block_of_its_valid_round_proposes_that_one(world):
    w = world(holds_y=True)
    assert w.proposes(w.turns[0]) == ([("propose", "Y", 1)], [("preendorse", "Y")])


@pytest.mark.parametrize("round_, held, again", [
    (5, "XY", (3, "Y")), (5, "X", (1, "X")), (5, "Y", (3, "Y")), (5, "", None),
    (4, "XY", (3, "Y")), (3, "XY", (1, "X")), (3, "Y", None), (2, "XY", (1, "X")), (1, "XY", None)])
def test_a_block_is_proposed_again_in_a_round_above_the_one_of_its_certificate(round_, held, again):
    """Locked on X since round 1, with the certificate of Y at round 3."""
    x, y = A, "bb" * 48
    engine = _engine(KEYS, current_round=round_)
    assert engine.restore_lock(1, 1, x, 3, y, _polka(KEYS, y, round_=3).to_dict(), _polka(KEYS, x, round_=1).to_dict())
    proof = engine.proposes_again(1, round_, [{"X": x, "Y": y}[name] for name in held].__contains__)
    assert (proof and (proof.round, {x: "X", y: "Y"}[proof.block_hash])) == again
    fresh = _engine(KEYS, current_round=round_)
    assert fresh.proposes_again(1, round_, lambda block_hash: True) is None


def _without_the_blocks(path: Path) -> None:
    (path / BLOCKS_FILE).unlink()


def _change_journal(path: Path, change: Any) -> None:
    records = [json.loads(line) for line in (path / JOURNAL_FILE).read_text(encoding="utf-8").splitlines()]
    for record in records:
        if "valid_qc" in record:
            change(record)
    (path / JOURNAL_FILE).write_text("".join(json.dumps(record) + "\n" for record in records), encoding="utf-8")


def _without_certificates(path: Path) -> None:
    _change_journal(path, lambda record: record.update(valid_qc=None))


@pytest.mark.parametrize("lost", [_without_the_blocks, _without_certificates])
def test_a_proposer_that_holds_neither_proposes_a_new_block_and_does_not_vote_for_it(world, lost):
    w = world()
    w.proposes(w.turns[0])
    w.storage.close()
    lost(w.path)
    w.start()
    assert w.proposes(w.turns[1]) == ([("propose", "new", -1)], [])


def test_the_journal_gives_the_certificate_of_the_lock_beside_the_one_of_the_valid_round(tmp_path):
    """That of the endorsement that took the lock, whatever the records after
    it carry: and none when that endorsement holds none."""
    x, y, z = A, "bb" * 48, "cc" * 48
    of = {h: _polka(KEYS, h, round_=r).to_dict() for r, h in ((0, x), (1, y), (3, z))}

    def restored(name: str, *steps: tuple) -> tuple:
        journal = _journal(tmp_path / name)
        for kind, level, round_, h, locked, valid, certificate in steps:
            journal.append(kind, level, round_, h, locked_round=locked[0], locked_hash=locked[1], valid_round=valid[0],
                           valid_hash=valid[1], valid_qc=certificate)
        rec = _journal(tmp_path / name).restore(1)
        return rec.locked_hash, getattr(rec, "locked_qc", "no such field"), rec.valid_hash, rec.valid_qc

    lock_x, lock_z = ("endorse", 1, 0, x, (0, x), (0, x), of[x]), ("endorse", 1, 3, z, (3, z), (3, z), of[z])
    later = ("propose", 1, 2, x, (0, x), (1, y), of[y])
    bare = (*lock_x[:6], None)
    assert restored("one", lock_x) == (x, of[x], x, of[x])
    assert restored("two", lock_x, later) == (x, of[x], y, of[y])
    assert restored("three", lock_x, later, lock_z, ("preendorse", 1, 4, z, (3, z), (3, z), of[z])) == (
        z, of[z], z, of[z])
    assert restored("four", bare, later) == (x, None, y, of[y])
    assert restored("five", ("endorse", 2, 0, x, (0, x), (0, x), of[x]), bare, later) == (x, None, y, of[y])
    assert restored("six", ("preendorse", 1, 0, x, (-1, None), (-1, None), None)) == (None, None, None, None)


def test_a_validator_that_starts_again_proposes_the_block_of_its_lock(world):
    w = world()
    w.proposes(w.turns[0])                      # its last record carries the certificate of Y
    w.again()
    lv = w.node.bft.level_state(1)
    assert (lv.locked_round, lv.locked_hash, lv.valid_round, lv.valid_hash) == (0, w.x, 1, w.y)
    assert w.proposes(w.turns[1]) == ([("propose", "X", 0)], [("preendorse", "X")])


def _under_another_signature(record: Dict[str, Any]) -> None:
    """The certificate of the endorsement, one of its signatures being that
    of another validator."""
    if record["kind"] == "endorse":
        signatures = record["valid_qc"]["signatures"]
        first, second = sorted(signatures)[:2]
        signatures[first] = signatures[second]


def test_a_certificate_of_the_lock_that_does_not_verify_is_left_out_and_the_lock_stays(world):
    w = world()
    w.proposes(w.turns[0])
    w.storage.close()
    _change_journal(w.path, _under_another_signature)
    w.start()
    lv = w.node.bft.level_state(1)
    assert (lv.locked_round, lv.locked_hash, lv.valid_round, lv.valid_hash) == (0, w.x, 1, w.y)
    assert (1, 0) not in w.node.bft.states      # no vote of it is kept, and none could stand in the way of a true one
    assert w.node.bft.find_preendorse_qc(1, 1, w.y) is not None
    assert w.proposes(w.turns[1]) == ([("propose", "new", -1)], [])


def test_a_proposer_that_signed_a_new_block_in_a_round_signs_no_other_there(world):
    w = world()
    turn = w.turns[0]
    w.node.journal.append("propose", 1, turn, A, locked_round=0, locked_hash=w.x, valid_round=1, valid_hash=w.y,
                          valid_qc=w.node.bft.find_preendorse_qc(1, 1, w.y).to_dict())
    w.again()
    assert w.node._round == turn
    assert w.proposes(turn) == ([], []) and (1, turn) not in w.node._round_proposal
    assert w.proposes(w.turns[1])[0] == [("propose", "X", 0)]


def test_a_proposer_that_signed_the_block_of_its_lock_does_not_sign_the_other_in_that_round(world):
    """Y reaches it after it started again."""
    w = world()
    turn = w.turns[0]
    assert w.proposes(turn)[0] == [("propose", "X", 0)]
    w.again()
    asyncio.run(w.node._on_proposal_msg(w.of_y))
    assert (1, w.y) in w.node._pending
    assert w.proposes(turn) == ([], []) and (1, turn) not in w.node._round_proposal
    assert w.proposes(w.turns[1])[0] == [("propose", "Y", 1)]


def test_a_proposer_that_starts_again_says_the_same_proposal_again(world):
    w = world()
    turn = w.turns[0]
    first = w.proposes(turn)
    w.again()
    assert w.proposes(turn) == first == ([("propose", "X", 0)], [("preendorse", "X")])


def test_the_certificate_of_an_old_lock_is_there_and_who_has_nothing_of_its_round_takes_it(world, tmp_path):
    w = world()
    turn = next(r for r in w.turns if r > MAX_ROUND_DISTANCE + 1)
    assert w.proposes(turn) == ([("propose", "X", 0)], [("preendorse", "X")])
    other, storage = _node(tmp_path / "other", KEYS, me=KEYS.index(w.others[0]), chain=_chain(KEYS))
    said: List[ConsensusMessage] = []

    async def capture(messages: List[ConsensusMessage]) -> None:
        said.extend(messages)
    other._emit_consensus = capture                 # type: ignore[method-assign]
    asyncio.run(other._set_round(turn))
    asyncio.run(other._on_proposal_msg(w.frame(turn)))
    storage.close()
    assert [(m.kind, m.round, m.block_hash) for m in said] == [(PRE, turn, w.x)]


def test_a_validator_locked_on_a_block_it_no_longer_holds_says_so_once(world, caplog):
    """When it enters the level; and nothing while it holds the block."""
    w = world()
    w.proposes(w.turns[0])

    def told() -> List[str]:
        return [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]

    w.again()
    assert told() == []
    w.storage.close()
    _without_the_blocks(w.path)
    w.start()
    for turn in w.turns[1:4]:
        assert w.proposes(turn)[0] == [("propose", "new", -1)]
    said = told()
    assert len(said) == 1 and w.x[:12] in said[0]
    assert said[0].startswith("level 1: locked in round 0 on a block that this node no longer holds")


def test_a_block_of_the_lock_that_waits_for_the_clock_is_held(world, caplog, monkeypatch):
    """A machine whose clock went back starts again: the block is dated ahead
    of it, and is taken once the clock has caught up."""
    w = world()
    w.storage.close()
    monkeypatch.setattr(test_phase_e_locking, "LATER", chain_v1.MOMENT - 60)
    w.start()
    assert (1, w.x) not in w.node._pending and w.x in w.node._ahead_kept
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR] == []


# ---------------------------------------------------------------------------
# Four validators: three follow the rules, one votes as it likes, then no more
# ---------------------------------------------------------------------------

def _of_the_valid_round_alone(self: BftEngine, level: int, round_: int, holds: Any) -> Optional[QuorumCertificate]:
    """Rule 5 without its second case."""
    lv = self.level_state(level)
    if lv.valid_hash is None or not 0 <= lv.valid_round < round_ or not holds(lv.valid_hash):
        return None
    return self.find_preendorse_qc(level, lv.valid_round, lv.valid_hash)


class _Four:
    """Round 0: `locked` alone sees the certificate of X, endorses it and is
    locked. Round 1: Y goes to the two others, and its certificate to
    `locked` alone, without Y. From round 2 on every message arrives, and the
    fourth validator says nothing more."""

    def __init__(self, journal_dir: Optional[str] = None, lost: Tuple[int, ...] = ()) -> None:
        self.lost = lost                        # rounds of which no message arrives
        for level in range(1, 200):
            draw = bft_sim.Simulation(4, level=level)
            first, second, *later = [draw.proposer_of(r) for r in range(12)]
            if first not in (second, later[0]) and later.count(first) > 1:
                break
        self.locked = first
        self.faulty = next(i for i in range(4) if i not in (first, second))
        self.at_once = [i for i in range(4) if i not in (self.locked, self.faulty)]
        self.turns = [r for r, i in enumerate(later, 2) if i == self.locked]
        self.sim = bft_sim.Simulation(4, self._policy, level=level, byzantine={self.faulty: "silent"},
                                      journal_dir=journal_dir)
        self.x = self._made(0, first)
        self.y = self._made(1, second)
        for at, round_, h in ((0.5, 0, self.x), (1.6, 1, self.y)):
            self.sim.at(at, lambda round_=round_, h=h: self.sim.nodes[self.locked].deliver(
                _vote(self.sim.nodes[self.faulty].kp, PRE, h, level, round_), self.sim.now))

    def _made(self, round_: int, by: int) -> str:
        node = self.sim.nodes[by]
        return bft_sim.block_hash(node.level, node.parent, round_, node.kp.address)

    def _policy(self, source: int, target: int, now: float, payload: Any) -> Optional[float]:
        if isinstance(payload, bft_sim.Decided) or payload.round > 1:
            return None if payload.round in self.lost else 0.01
        if isinstance(payload, bft_sim.Proposal):
            others = self.at_once if payload.round else [self.at_once[0], self.locked]
            return 0.01 if target in others else None
        return 0.01 if payload.kind == PRE and target == self.locked else None

    def run(self, until: float) -> List[Tuple[int, str]]:
        """What the honest validators made final: the round of the
        certificate, and the block."""
        self.sim.run(until)
        return sorted({(round_, h) for _, _, _, round_, h in self.sim.decisions})


def test_a_level_ends_in_the_round_where_the_locked_validator_proposes():
    four = _Four()
    assert four.run(until=60.0) == [(four.turns[0], four.x)] and four.sim.all_decided()


def test_control_the_same_level_does_not_end_when_a_proposer_looks_at_its_valid_round_alone(monkeypatch):
    monkeypatch.setattr(BftEngine, "proposes_again", _of_the_valid_round_alone, raising=False)
    four = _Four()
    assert four.run(until=60.0) == []
    lv = four.sim.nodes[four.locked].engine.level_state(four.sim.level)
    assert (lv.locked_hash, lv.valid_hash) == (four.x, four.y)
    assert len([one for one in four.sim.proposals_sent if one[0] == four.locked]) > 1


def test_the_simulated_validator_that_starts_again_proposes_the_block_of_its_lock(tmp_path):
    """Nothing of its first turn arrives; it stops in that round, starts
    again, says the same, and says it at its next turn: the simulator follows
    the node (tests/bft_sim.py)."""
    turn, following = _Four().turns[:2]
    four = _Four(str(tmp_path), lost=(turn,))
    node = four.sim.nodes[four.locked]
    ends = [sum(1.0 + r / 2 for r in range(turn + n)) for n in (0, 1)]
    middle = sum(ends) / 2
    four.sim.at(middle, node.crash).at(middle + 0.1, lambda: node.restart(four.sim.now))
    assert four.run(until=90.0) == [(following, four.x)]
    assert [one[2:] for one in four.sim.proposals_sent if one[0] == four.locked][1:] == [
        (turn, 0), (turn, 0), (following, 0)]
