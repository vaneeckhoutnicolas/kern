# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node says that the blocks it applies are dated behind its clock.

A final block is applied whatever its date is behind the clock of the node
(docs/api-stability.md, section 9.7). A node that was following the chain, its
last block applied within its delay, says so when it applies one that is not:
one line when it begins, one line when a block is within its delay again, and
the delay of the head at any time, in `/chain/health` and in the metrics. The
delay of a block is `behind_seconds` and the seconds of the rounds its level
took, as far as they passed since the node applied the block before it. What
holds it here:

- the criterion and the two lines (kern.consensus.HeadWatch), on worlds of
  dates: honest chains, slow levels, stops, a node that lost its peers, a node
  that catches up, a chain that starts again in the past, a clock that is fast,
  a clock that is put forward and put back;
- a node given its clock, by the door of a block received and by the one of a
  block it makes final: every block is applied, the lines are said once, and
  the delay of the head is given."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sys
import types
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
import kern.node
from kern import schemas
from kern.bft import Keyring
from kern.consensus import BakerConfig, HeadWatch, dated_late, round_timeout, rounds_seconds
from kern.ledger import Ledger
from kern.node import Node
from kern.rpc import build_app
from kern.storage import Storage

BEHIND, BASE = 30, 4.0                          # `behind_seconds`, and the first round of a node at one block a second
CONSTANTS = {"behind_seconds": BEHIND}
T0 = 1_000_000                                  # the date of the head when each world starts
HOUR, WEEK = 3_600, 7 * 86_400


# ---------------------------------------------------------------------------
# The criterion and the two lines, on worlds of dates
# ---------------------------------------------------------------------------

def _round_reached(seconds: float) -> int:
    """The round in which a level is after `seconds`, each round lasting as long as its timeout."""
    round_ = 0
    while rounds_seconds(BASE, 0, round_) <= seconds:
        round_ += 1
    return round_


def _steady(first: int, count: int, start: float = T0, late: float = 0.3) -> list:
    """Blocks of an honest chain, one a second, each final at round 0 and applied `late` seconds after its date."""
    return [(int(start) + number, 0, 0, int(start) + number + late) for number in range(first, first + count)]


def _filled(count: int, clock: float, round_: int = 0) -> list:
    """Blocks dated one second apart from the head on, each certified at `round_`, which a node applies from
    `clock` on, five hundred a second."""
    return [(T0 + number, 0, round_, clock + number / 500) for number in range(1, count + 1)]


SLOW = T0 + 1 + rounds_seconds(BASE, 0, 4) + 1.0     # a level proposed at round 0 and final at round 5
# Each world: its blocks, (date, round of the first proposal, round of the certificate, moment it is applied, and how
# far forward the clock of the node is put at that moment, when it is), then whether the node was following the chain,
# and otherwise the moment it started; then what is said, by the place of the block it is said at: a delay at the
# start, and at the end the levels, the seconds of dates and the real seconds.
WORLDS = {
    "an honest chain, a block a second":
        (_steady(1, 600), None, []),
    "an honest slow level, proposed at round 0 and final at round 5":
        ([(T0 + 1, 0, 5, SLOW)] + _steady(1, 60, SLOW), None, []),
    "an honest stop of an hour, the block of round 0 final at the round the timeouts reached":
        ([(T0 + 1, 0, _round_reached(HOUR), T0 + 1 + HOUR)] + _steady(1, 60, T0 + 1 + HOUR), None, []),
    "the same stop, and a new block dated with the clock of its proposer":
        ([(T0 + HOUR, _round_reached(HOUR), _round_reached(HOUR), T0 + HOUR + 0.3)] + _steady(1, 60, T0 + HOUR),
         None, []),
    "a node that restarted an hour behind and catches up":
        (_filled(HOUR, T0 + HOUR), T0 + HOUR, []),
    "a node that follows, without peers for five minutes, then the honest blocks at once":
        (_filled(300, T0 + 300) + _steady(301, 60), None, [(1, 299), (270, (269, 269, 1))]),
    "a stop of seven days filled in the past, certificates at round 0":
        (_filled(WEEK + 9, T0 + WEEK), None, [(1, WEEK - 1)]),
    "the same, each certificate at a round whose timeouts cover the seven days":
        (_filled(WEEK + 9, T0 + WEEK, _round_reached(WEEK) + 1), None, [(2, WEEK - 2)]),
    "the first of the two at a node that restarted a minute before":
        (_filled(WEEK + 9, T0 + WEEK), T0 + WEEK - 60, []),
    "the second of the two at a node that restarted a minute before":
        (_filled(WEEK + 9, T0 + WEEK, _round_reached(WEEK) + 1), T0 + WEEK - 60, []),
    "a stop of twenty five seconds filled in the past":
        (_filled(29, T0 + 25), None, []),
    "an honest chain at a node whose clock is a minute fast":
        (_steady(1, 600, late=60.3), T0 + 60.3, []),
    "an honest chain at a node whose clock is put an hour forward, and back a hundred blocks later":
        (_steady(1, 99) + [(*block, HOUR) for block in _steady(100, 100)] + _steady(200, 60), None,
         [(100, HOUR), (200, (100, 100, 99))]),
}


def _read(line: str) -> int | tuple:
    """What a line says in numbers: the delay of a first line, the three numbers of a last one."""
    if "is dated" in line:
        return int(re.search(r"is dated ([0-9,]+) seconds", line)[1].replace(",", ""))
    said = re.fullmatch(r".*; levels [a-z ]+: ([0-9,]+); seconds [a-z ]+: ([0-9,]+); real [a-z ]+: ([0-9,]+)", line)
    return tuple(int(number.replace(",", "")) for number in said.groups())


@pytest.mark.parametrize("world", list(WORLDS))
def test_what_a_node_says_in_each_world_of_dates(world):
    """A node judges each block it applies with its clock, the round of the
    certificate and the real seconds since the block before it. It says one
    line for a run of blocks that come late to a node that was following
    the chain, and one more when the run ends."""
    blocks, started, expected = WORLDS[world]
    if started is None:                                      # the head, dated T0, was applied within its delay
        watch = HeadWatch(T0 - 1, T0 - 0.7)
        assert watch.applied(CONSTANTS, _dated(T0, 0), 0, T0, T0 + 0.3, BASE) is None and watch.follows
    else:
        watch = HeadWatch(T0, started)
        assert not watch.follows
    said = []
    for place, (date, first, round_, moment, *forward) in enumerate(blocks, 1):
        line = watch.applied(CONSTANTS, _dated(date, first), round_, int(moment) + sum(forward), moment, BASE)
        if line is not None:
            said.append((place, _read(line)))
    assert said == expected
    assert watch.date == blocks[-1][0]
    # What is still behind at the end of each: the seven days are not over, and the fast clock stays a minute ahead.
    delay = int(blocks[-1][3]) - watch.date
    assert (delay > BEHIND) == (not watch.follows) == ("seven days" in world or "of the two" in world
                                                       or "minute fast" in world)


def test_the_first_line_counts_one_second_as_one():
    """A second is written as one, and any other number of them as several."""
    def said(delay: int, elapsed: float) -> str:
        watch = HeadWatch(T0 - 1, T0 - 1.0)
        assert watch.applied({"behind_seconds": 1}, _dated(T0, 0), 0, T0, T0, 0.0) is None
        return watch.applied({"behind_seconds": 1}, _dated(T0 + 1, 0), 0, T0 + 1 + delay, T0 + elapsed, 0.0)

    for elapsed, words in ((0.3, "0 seconds ago"), (1.0, "1 second ago"), (1.4, "1 second ago"), (1.6, "2 seconds ago"),
                           (3_600.0, "3,600 seconds ago")):
        line = said(3_600, elapsed)
        assert f" {words}: " in line and "is dated 3,600 seconds behind" in line, elapsed


def _dated(date: int, first: int) -> dict:
    return {"timestamp": date, "payload_round": first, "level": 1 + date - T0}


def test_the_seconds_of_the_rounds_of_a_level_are_the_sum_of_their_timeouts():
    for base in (2.0, 4.0, 0.5):
        for first in range(0, 12):
            for last in range(first, first + 40):
                assert rounds_seconds(base, first, last) == sum(round_timeout(base, r) for r in range(first, last + 1))
    assert rounds_seconds(4.0, 0, 2**32 - 1) > 2**64          # the last round there is


def test_a_block_is_late_beyond_the_allowance_and_the_rounds_that_really_passed():
    """`behind_seconds`, and the rounds from the first proposal to the
    certificate, both included, which count for no more than the real time
    since the block before."""
    def late(delay: int, elapsed: float, first: int = 0, round_: int = 0) -> bool:
        return dated_late(CONSTANTS, _dated(T0, first), round_, T0 + delay, elapsed, BASE)

    assert not late(BEHIND, 0.0) and late(BEHIND + 1, 0.0)
    assert not late(BEHIND + 4, 100.0) and late(BEHIND + 5, 100.0)                     # round 0 lasts 4 seconds
    assert not late(BEHIND + 54, 100.0, round_=5) and late(BEHIND + 55, 100.0, round_=5)       # rounds 0 to 5
    assert not late(BEHIND + 14, 100.0, 5, 5) and late(BEHIND + 15, 100.0, 5, 5)               # round 5 alone
    assert not late(BEHIND + 7, 7.0, round_=777) and late(BEHIND + 8, 7.0, round_=777)
    assert late(BEHIND + 1, -5.0, round_=777)                          # no real time is never less than none


# ---------------------------------------------------------------------------
# A node, given its clock
# ---------------------------------------------------------------------------

PAIRS = [identities_v1.identity(140 + number) for number in range(4)]
START = chain_v1.MOMENT + 1_000                 # the clock of the node when it starts


class Hand:
    """A clock that a test moves, read by a node as its wall clock and as its count of real seconds."""

    def __init__(self, monkeypatch, moment: float = START) -> None:
        self.moment = moment
        monkeypatch.setattr(kern.node, "time", types.SimpleNamespace(monotonic=lambda: self.moment, time=self))

    def __call__(self) -> int:
        return int(self.moment)


def _node(folder, hand: Hand, pairs, mine=None) -> Node:
    chain = Ledger(chain_v1.genesis(chain_v1.first_state([(pair, chain_v1.STAKE) for pair in pairs])))
    baker = BakerConfig(Keyring(mine.address, [mine]), sign_from_level=1) if mine else None
    return Node(str(folder), chain, Storage(str(folder)), baker, rpc_port=0, p2p_port=0, peers=[], block_time=1.0,
                clock=hand)


def _final(node: Node, date: int, round_: int = 0) -> dict:
    """The next block of the chain of a node, first proposed at round 0, dated `date` and final at `round_`."""
    chain = node.chain
    pair = next(pair for pair in PAIRS if pair.address == chain.proposer(0))
    block = chain_v1.block(chain.state, chain.head, pair, [])
    header = {name: value for name, value in block["header"].items() if name != "signature"} | {"timestamp": date}
    block = {**block, "header": {**header, "signature": schemas.sign_header(pair, header)}}
    return {"block": block, "certificate": chain_v1.certificate(block, PAIRS, round_=round_)}


def _applied(node: Node, hand: Hand, moment: float, date: int, round_: int = 0) -> None:
    """The node receives the next block, dated `date` and final at `round_`, at a moment of its clock."""
    hand.moment = moment
    level = node.chain.height
    asyncio.run(node._take_block(_final(node, date, round_)))
    assert node.chain.height == level + 1 and node.storage.head_level() == level + 1


def _lines(caplog) -> list[str]:
    return [record.getMessage() for record in caplog.records
            if record.levelno == logging.WARNING and "seconds" in record.getMessage()]


def _said_by_the_interface(node: Node) -> tuple[int, float]:
    async def ask() -> tuple:
        async with TestClient(TestServer(build_app(node))) as client:
            health = json.loads(await (await client.get("/chain/health")).text())
            metrics = await (await client.get("/metrics")).text()
        line = next(line for line in metrics.splitlines() if line.startswith("kern_chain_head_behind_seconds "))
        return health["head_behind_seconds"], float(line.split()[1])
    return asyncio.run(ask())


def test_a_node_that_followed_says_once_that_the_blocks_come_late_and_applies_them_all(tmp_path, monkeypatch, caplog):
    """A node applies three blocks in time, sees none for five minutes, then
    the blocks dated in the gap at once, and blocks dated with its clock
    again. It applies every one. It says one line at the first late block,
    with its two readings, and one at the first block that is in time. The
    interface gives the delay of the head at each moment, blocks or none."""
    hand = Hand(monkeypatch)
    node = _node(tmp_path, hand, PAIRS)
    caplog.set_level(logging.INFO, "kern.node")
    assert _said_by_the_interface(node) == (1_000, 1_000.0)                 # the head is the block of the genesis
    hand.moment = chain_v1.MOMENT - 7.5
    assert _said_by_the_interface(node) == (-8, -8.0)                       # a head dated ahead of the clock
    for second in range(1, 4):
        _applied(node, hand, START + second + 0.3, START + second)
    assert _lines(caplog) == [] and _said_by_the_interface(node) == (0, 0.0)
    hand.moment = START + 303.5
    assert _said_by_the_interface(node) == (300, 300.0)                     # no block comes: the delay is said
    for number in range(1, 6):
        _applied(node, hand, START + 303.5 + number / 10, START + 3 + 10 * number)
    assert _lines(caplog) == [
        "block 4 is dated 290 seconds behind the clock of this node, which was following the chain and applied the "
        "block before it 300 seconds ago: either this node lost the chain and catches up with it, or the chain had "
        "stopped and starts again in the past, or the clock of this node is ahead. The block is applied"]
    assert _said_by_the_interface(node) == (251, 251.0)
    _applied(node, hand, START + 306.2, START + 306)
    assert _lines(caplog)[1:] == [
        "block 9 is within its delay again; levels applied late before it: 5; seconds of dates they cover: 50; real "
        "seconds they took: 0"]
    for second in range(307, 310):
        _applied(node, hand, START + second + 0.3, START + second)
    assert len(_lines(caplog)) == 2 and node.chain.height == 12 and _said_by_the_interface(node) == (0, 0.0)
    node.storage.close()


def test_a_node_that_catches_up_after_its_start_says_nothing_of_it(tmp_path, monkeypatch, caplog):
    """A node that starts far behind is not following the chain: the old
    blocks it applies say nothing, until one is applied within its delay.
    The delay of its head is given all the same."""
    hand = Hand(monkeypatch)
    node = _node(tmp_path, hand, PAIRS)
    for number in range(1, 5):
        _applied(node, hand, START + number / 10, START - 900 + number)
    assert _lines(caplog) == [] and _said_by_the_interface(node) == (896, 896.0)
    _applied(node, hand, START + 1.0, START - 5)
    assert _lines(caplog) == []
    _applied(node, hand, START + 100.0, START + 1)
    assert len(_lines(caplog)) == 1 and _lines(caplog)[0].startswith("block 6 is dated 99 seconds behind the clock")
    node.storage.close()


def test_a_slow_level_is_not_late_and_a_round_that_did_not_pass_is_not_counted(tmp_path, monkeypatch, caplog):
    """The block of a level that took five rounds more is 41 seconds behind
    the clock, and the node that waited for it says nothing. A certificate
    of a round that the real time since the block before it does not hold
    gives no allowance: the block after it is said to be late."""
    hand = Hand(monkeypatch)
    node = _node(tmp_path, hand, PAIRS)
    _applied(node, hand, START + 0.3, START)
    _applied(node, hand, START + 42.0, START + 1, round_=5)
    assert _lines(caplog) == [] and _said_by_the_interface(node) == (41, 41.0)
    _applied(node, hand, START + 43.0, START + 42)
    _applied(node, hand, START + 5_000.0, START + 43, round_=777)
    assert _lines(caplog) == []
    _applied(node, hand, START + 5_000.1, START + 44, round_=777)
    assert len(_lines(caplog)) == 1 and _lines(caplog)[0].startswith("block 5 is dated 4,956 seconds behind the clock")
    node.storage.close()


def test_a_block_the_node_makes_final_is_judged_as_one_it_receives(tmp_path, monkeypatch, caplog):
    """The door of the blocks of its own consensus: a validator whose clock
    is five minutes further when its votes make its block final than when it
    dated it. The block is applied, and the line is said."""
    hand = Hand(monkeypatch)
    node = _node(tmp_path, hand, PAIRS[:1], PAIRS[0])

    def level() -> None:
        node._proposed_this_round = False
        asyncio.run(node._propose())
        asyncio.run(node._try_finalize())

    level()
    assert node.chain.height == 1 and _lines(caplog) == []
    hand.moment += 2
    append = node.chain.append

    def appended(final: dict, clock: int) -> dict:
        hand.moment += 300
        return append(final, clock)

    monkeypatch.setattr(node.chain, "append", appended)
    level()
    assert node.chain.height == node.storage.head_level() == 2
    assert len(_lines(caplog)) == 1 and _lines(caplog)[0].startswith("block 2 is dated 300 seconds behind the clock")
    node.storage.close()
