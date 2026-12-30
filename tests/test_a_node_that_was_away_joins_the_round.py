# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The round a node moves to (docs/consensus-locking.md, section 10.2).

A node moves to the highest round such that validators holding more than a
third of the stake have voted in it or in a later one. Of a vote for a round
beyond its window it keeps the round alone, one for each validator, and
looks at one for each validator in the base duration of a round; and it
takes no round that the timeouts of the level cannot have reached since the
date of the block before, and the window. So a validator that was away for
minutes joins the others at once, wherever they are, when they hold more
than a third of the stake; validators under a third of it move nobody, and
one that holds no key costs a node what it costs in the window."""

import asyncio
import sys
from pathlib import Path
from typing import Any, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import bft_sim
import chain_v1
import kern.node
from kern.bft import MAX_ROUND_DISTANCE, ConsensusMessage, MsgKind
from kern.consensus import round_reached, round_timeout
from kern.ledger import Ledger
from test_a_proposer_and_its_lock import _Four
from test_phase_e_locking import _engine, _envelope, _keys, _node, _polka, _selected, _vote

KEYS = _keys(4)
PRE, END = MsgKind.PREENDORSE, MsgKind.ENDORSE
X = "aa" * 48
BASE = 4.0                      # the base duration of a round for a block each second


# ---------------------------------------------------------------------------
# On the simulator: real engines, signed messages, the timers of the node
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("away", [60.0, 430.0])
def test_two_validators_of_four_that_come_back_after_an_outage_end_the_level_at_once(tmp_path, away):
    """The two others went on from round to round meanwhile. The base of a
    round is one second: the level ends within three rounds of theirs."""
    sim = bft_sim.Simulation(4, timeout=1.0, journal_dir=str(tmp_path))
    rounds: List[int] = []

    def back() -> None:
        rounds.extend(node.round for node in sim.nodes)
        for node in sim.nodes[2:]:
            node.restart(sim.now)

    sim.at(0.0, lambda: [node.crash() for node in sim.nodes[2:]]).at(away, back)
    enough = away + 3 * round_timeout(1.0, round_reached(1.0, away))
    sim.run(until=enough)
    assert min(rounds[:2]) > MAX_ROUND_DISTANCE and rounds[2:] == [0, 0]
    assert sim.all_decided() and not sim.forked()


def test_a_locked_validator_that_starts_again_late_ends_the_level_at_its_turn(tmp_path):
    """No quorum without it: it stops in round 0, locked, and comes back three
    hundred seconds later. It joins the round of the two others, and proposes
    the block of its lock at its next turn."""
    four = _Four(str(tmp_path))
    node, came = four.sim.nodes[four.locked], []

    def back() -> None:
        node.restart(four.sim.now)
        came.append((node.round, four.sim.nodes[four.at_once[0]].round))

    four.sim.at(0.9, node.crash).at(300.0, back)
    ended = four.run(until=300.0 + 8 * 18.0)        # eight rounds of theirs: it is drawn in one of them
    assert came[0][0] <= 1 and came[0][1] > 30
    assert [h for _, h in ended] == [four.x] and four.sim.all_decided()


def test_validators_that_come_back_one_after_the_other_do_not_wait_for_the_last(tmp_path):
    sim = bft_sim.Simulation(4, timeout=1.0, journal_dir=str(tmp_path))
    sim.at(0.0, lambda: [node.crash() for node in sim.nodes[2:]])
    sim.at(200.0, lambda: sim.nodes[2].restart(sim.now)).at(430.0, lambda: sim.nodes[3].restart(sim.now))
    sim.run(until=260.0)
    assert [node.done for node in sim.nodes[:3]] == [True] * 3


# ---------------------------------------------------------------------------
# The rule, on one engine
# ---------------------------------------------------------------------------

def _heard(engine: Any, pair: Any, round_: int, now: float = 0.0, farthest: int = 10**6) -> bool:
    """Give an engine a vote as the node does. Returns whether it was taken."""
    message = _vote(pair, PRE, X, 1, round_)
    if engine.wants(message):
        engine.on_message(message)
        return True
    if not engine.wants_from_afar(message, now, BASE, farthest):
        return False
    engine.take_from_afar(message, now)
    return True


@pytest.mark.parametrize("rounds, moves_to", [
    ((3, None, None), None), ((3, 5, None), 3), ((3, 5, 7), 5), ((5, 5, None), 5),         # within the window
    ((40, None, None), None), ((40, 43, None), 40), ((3, 40, None), 3), ((40, 41, 90), 41), ((3, 5, 40), 5)])
def test_the_round_is_the_highest_that_a_third_reached_or_passed(rounds, moves_to):
    """Four validators of one stake: more than a third is two of them."""
    engine = _engine(KEYS)
    for pair, round_ in zip(KEYS[1:], rounds):
        assert round_ is None or _heard(engine, pair, round_)
    assert engine.round_to_skip_to(1) == moves_to
    assert engine.round_to_skip_to(2) is None


def test_the_lock_and_the_valid_round_stay_when_the_node_moves_far():
    engine = _engine(KEYS)
    engine.restore_lock(1, 0, X, 0, X, _polka(KEYS, X).to_dict())
    for pair in KEYS[1:3]:
        _heard(engine, pair, 60)
    engine.enter_round(1, engine.round_to_skip_to(1))
    lv = engine.level_state(1)
    assert engine.current_round == 60 and (lv.locked_round, lv.locked_hash, lv.valid_round) == (0, X, 0)
    assert engine.proposes_again(1, 60, lambda block_hash: True).round == 0


def test_one_validator_under_a_third_moves_nobody_however_far_it_votes():
    """One vote of it is taken in the base duration of a round, and one round
    is kept."""
    engine = _engine(KEYS)
    taken = [n for n in range(400) if _heard(engine, KEYS[1], 1_000 + n, now=n / 100)]
    assert taken == [0]                                             # four seconds, less a hundredth
    assert _heard(engine, KEYS[1], 1_500, now=4.0) and not _heard(engine, KEYS[1], 1_400, now=60.0)
    assert engine.from_afar == {(1, KEYS[1].address): (1_500, 4.0)}
    assert engine.round_to_skip_to(1) is None and engine.states == {}
    engine.prune_below(2)
    assert engine.from_afar == {}


def test_what_is_no_vote_of_the_level_for_a_round_that_can_be_is_not_looked_at():
    engine = _engine(KEYS)
    stranger = _keys(1, base=90)[0]

    def wants(message: ConsensusMessage, farthest: int = 50) -> bool:
        return engine.wants_from_afar(message, 0.0, BASE, farthest)
    assert wants(_vote(KEYS[1], PRE, X, 1, 50)) and wants(_vote(KEYS[1], END, X, 1, MAX_ROUND_DISTANCE + 1))
    assert not wants(_vote(KEYS[1], PRE, X, 1, 51))                 # farther than the timeouts reach
    assert not wants(_vote(KEYS[1], PRE, X, 1, MAX_ROUND_DISTANCE)) # in the window: another door
    assert not wants(_vote(KEYS[1], PRE, X, 2, 50)) and not wants(_vote(stranger, PRE, X, 1, 50))
    propose = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=50, block_hash=X, validator=KEYS[1].address)
    assert not wants(propose)


def test_the_round_that_the_timeouts_reach():
    """Round r begins once the rounds before it have lasted, and no sooner."""
    for base in (2.0, 4.0, 6.0):
        begins = 0.0
        for round_ in range(200):
            assert round_reached(base, begins) == round_
            assert round_ == 0 or round_reached(base, begins - 0.001) == round_ - 1
            begins += round_timeout(base, round_)
    assert round_reached(4.0, -30.0) == 0 and round_reached(4.0, 10_800.0) == 102


# ---------------------------------------------------------------------------
# On a real node
# ---------------------------------------------------------------------------

class _Peers:
    connection_count = 3

    def __init__(self) -> None:
        self.votes: List[Tuple[str, int]] = []

    async def broadcast_consensus(self, message: Any) -> None:
        self.votes.append((message["validator"], message["round"]))

    async def broadcast_proposal(self, envelope: Any) -> None:
        pass


class _Away:
    """A node at round 0 of a level whose block before is `seconds` old, and
    its clocks."""

    def __init__(self, tmp_path: Path, monkeypatch: Any, seconds: int) -> None:
        self.genesis = chain_v1.genesis(chain_v1.first_state([(k, 100) for k in KEYS]))
        self.chain = Ledger(self.genesis)
        self.node, self.storage = _node(tmp_path, KEYS, chain=Ledger(self.genesis))
        self.node.clock = lambda: int(self.chain.head["timestamp"]) + seconds
        self.now = 1_000.0
        monkeypatch.setattr(kern.node.time, "monotonic", lambda: self.now)
        self.node._round_deadline = self.now + 3_600
        self.peers = self.node.network = _Peers()       # type: ignore[assignment]
        self.node._proposed_this_round = True           # it proposes nothing here by itself
        assert self.ticks() == 0                        # the engine knows its round

    def takes(self, *messages: ConsensusMessage) -> List[bool]:
        """What the door of the votes answers to each: whether its signature
        does not hold."""
        async def go() -> List[bool]:
            out = [await self.node._take_vote(message.to_dict()) for message in messages]
            await asyncio.sleep(0)
            return out
        return asyncio.run(go())

    def ticks(self) -> int:
        asyncio.run(self.node._step())
        return self.node._round


@pytest.fixture
def away(tmp_path, monkeypatch):
    made: List[_Away] = []

    def make(seconds: int) -> _Away:
        made.append(_Away(tmp_path, monkeypatch, seconds))
        return made[-1]
    yield make
    for one in made:
        one.storage.close()


def test_a_node_moves_to_the_round_of_two_far_votes_and_votes_in_the_next_one(away):
    """It relays the two votes. The proposal of the round it lands in went by
    while it was away: it takes the one of the round after."""
    node = away(1_800)                                              # half an hour: the timeouts reach round 40
    assert round_reached(BASE, 1_800) == 40
    assert node.takes(_vote(KEYS[1], PRE, X, 1, 38)) == [False] and node.ticks() == 0
    assert node.takes(_vote(KEYS[2], END, X, 1, 39)) == [False] and node.ticks() == 38
    assert node.peers.votes == [(KEYS[1].address, 38), (KEYS[2].address, 39)]
    proposer = _selected(node.chain, 39, KEYS)
    said: List[ConsensusMessage] = []

    async def votes(messages: List[ConsensusMessage]) -> None:
        said.extend(messages)
    node.node._emit_consensus = votes                               # type: ignore[method-assign]
    if proposer is KEYS[0]:
        asyncio.run(node.node._set_round(39))
        asyncio.run(node.node._propose())
    else:
        envelope, _ = _envelope(node.chain, KEYS, 39)
        node.node.clock = lambda: int(envelope["block"]["header"]["timestamp"])
        asyncio.run(node.node._on_proposal_msg(envelope))
        asyncio.run(node.node._set_round(39))
    assert [(m.kind, m.round) for m in said] == [(PRE, 39)]


def test_no_round_is_taken_that_the_timeouts_cannot_have_reached(away):
    """Whatever the stake that votes there: the round of the timeouts and the
    window, 48 after half an hour, is the last."""
    node = away(1_800)
    last = 40 + MAX_ROUND_DISTANCE
    assert node.takes(*(_vote(pair, PRE, X, 1, last + 1) for pair in KEYS[1:])) == [False] * 3
    assert node.ticks() == 0 and node.peers.votes == []
    assert node.takes(*(_vote(pair, PRE, X, 1, last) for pair in KEYS[1:])) == [False] * 3
    assert node.ticks() == last


def test_who_holds_no_key_moves_nobody_and_hides_no_vote(away):
    """Far votes under the name of a validator, signed by another key: each is
    refused, and is the fault of the frame, as it is in the window. The true
    votes are taken after them as before them."""
    node = away(1_800)
    forged = []
    for n in range(20):
        message = ConsensusMessage(kind=PRE, level=1, round=20 + n, block_hash=X, validator=KEYS[1 + n % 2].address)
        message.sign(KEYS[3])
        forged.append(message)
    assert node.takes(*forged) == [True] * 20
    assert node.node.bft.from_afar == {} and node.peers.votes == [] and node.ticks() == 0
    assert node.takes(_vote(KEYS[1], PRE, X, 1, 30), _vote(KEYS[2], PRE, X, 1, 30)) == [False, False]
    assert node.ticks() == 30


def test_a_validator_that_votes_ever_farther_is_looked_at_once_in_the_base_of_a_round(away, monkeypatch):
    """Under a third of the stake: nobody moves, and its votes cost one
    signature in four seconds."""
    node, verified = away(1_800), []
    whole = ConsensusMessage.signed_by
    monkeypatch.setattr(ConsensusMessage, "signed_by",
                        lambda self, *given: verified.append(self.round) or whole(self, *given))
    for second in range(12):
        node.now = 1_000.0 + second
        node.takes(_vote(KEYS[1], PRE, X, 1, 20 + second))
    assert verified == [20, 24, 28] and node.ticks() == 0
