# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A validator does not vote for the block of a first proposal dated more
than `behind_seconds` behind its clock (docs/api-stability.md, section
9.7), a constant that the genesis fixes.

What holds it here, on a validator of the four of
tests/test_a_false_signature_at_every_door.py:

- a first proposal dated `behind_seconds` behind the clock of a validator
  is voted for, and one dated a second more is not; the validator judges
  it and keeps it all the same, so that it takes the block if the others
  make it final;
- the validator relays it, late or not: the others may vote for it;
- a proposer dates its block once it is built: what the build takes is no
  part of how old the block is, and the date is never before the earliest
  moment of the block;
- a block proposed again under a certificate of pre-endorsements keeps the
  moment of its first proposal, and is voted for however far behind it is
  dated; a validator that proposes it again writes it in its file of kept
  blocks before it signs;
- a chain that stopped starts again: the block of its proposer, dated with
  the clock of that proposer (kern.consensus.moment), is voted for;
- after a stop, a block dated just after its parent is not voted for, so
  that the levels of a wait counted in levels are not consumed at once:
  in the minute after a stop of a day, a chain takes at most a minute of
  levels and the two bounds of section 9.7 more.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import test_a_false_signature_at_every_door as door
from kern import consensus, schemas, transition
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger

NETWORK = door.NETWORK
BEHIND = 30                         # the `behind_seconds` of the first states of the tests, and of the genesis program


def _validator(directory: Path, proposer: str, clock: int):
    """A validator of the four that is not `proposer`, its clock at `clock`."""
    me = next(pair for pair in door.VALIDATORS if pair.address != proposer)
    node = door._node(directory, BakerConfig(Keyring(me.address, [me]), sign_from_level=1), clock=lambda: clock)
    return node, me


def _voted(node, me) -> list:
    return [vote["kind"] for vote in node.network.votes if vote["validator"] == me.address]


def _first_proposal(proposer, block, round_: int = 0) -> dict:
    block_hash = schemas.block_hash(NETWORK, block["header"]).hex()
    return {"block": block, "proposal": chain_v1.proposal(proposer, 1, round_, block_hash)}


@pytest.mark.parametrize("late, voted", [(0, True), (BEHIND, True), (BEHIND + 1, False), (86_400, False)],
                         ids=["at the clock", "behind_seconds behind", "a second more", "a day behind"])
def test_a_first_proposal_is_voted_for_only_when_it_is_dated_within_behind_seconds_of_the_clock(tmp_path, late,
                                                                                                 voted):
    proposer, block, _ = door._block(door.SIGNED, dated=door.DATED)
    node, me = _validator(tmp_path / "node", proposer.address, door.DATED + late)
    try:
        sent = _first_proposal(proposer, block)

        async def comes() -> None:
            await node._on_proposal_msg(sent)
            await asyncio.sleep(0)                          # what it relays leaves in a task of its own

        asyncio.run(comes())
        assert _voted(node, me) == (["preendorse"] if voted else [])
        assert node.network.proposals == [sent]
        h = node.chain.block_hash(block["header"])
        assert (1, h) in node._pending and (1, h) not in node._invalid_proposals
        assert node._round_proposal[(1, 0)][0] == h
        assert node.chain.state["constants"]["behind_seconds"] == BEHIND
    finally:
        node.storage.close()


def test_a_validator_that_did_not_vote_for_a_late_block_takes_it_when_the_others_make_it_final(tmp_path):
    """The block of a first proposal dated a day behind the clock of a
    validator, which the three others pre-endorse and endorse, their clocks
    on time: the late validator votes for nothing, and takes the block they
    make final."""
    proposer, block, _ = door._block(door.SIGNED, dated=door.DATED)
    node, me = _validator(tmp_path / "node", proposer.address, door.DATED + 86_400)
    h = schemas.block_hash(NETWORK, block["header"]).hex()
    others = [pair for pair in door.VALIDATORS if pair.address != me.address]

    async def scene():
        await node._on_proposal_msg(_first_proposal(proposer, block))
        for kind in ("preendorse", "endorse"):
            for pair in others:
                await node._on_consensus_msg(chain_v1.vote(pair, kind, 1, 0, h))

    try:
        asyncio.run(scene())
        assert _voted(node, me) == []
        assert (node.chain.height, node.chain.head_hash) == (1, h)
    finally:
        node.storage.close()


def test_a_block_proposed_again_keeps_the_moment_of_its_first_proposal(tmp_path):
    """The block of round 0, pre-endorsed by three of the four, proposed
    again at round 1 by the proposer of that round with its certificate:
    a validator at round 1, which its timeout of round 0 brought it to (a
    proposal of a later round moves no validator), and whose clock says a
    day after the moment of the block, votes for it."""
    _, block, _ = door._block(door.SIGNED, dated=door.DATED)
    again = next(pair for pair in door.VALIDATORS if pair.address == Ledger(door._genesis()).proposer(1))
    block_hash = schemas.block_hash(NETWORK, block["header"]).hex()
    proof = chain_v1.certificate(block, door.VALIDATORS[:3], kind="preendorse", round_=0)
    envelope = {"block": block, "proposal": chain_v1.proposal(again, 1, 1, block_hash, valid_round=0), "proof": proof}
    node, me = _validator(tmp_path / "node", again.address, door.DATED + 86_400)
    try:
        async def at_round_1():
            await node._set_round(1)
            await node._on_proposal_msg(envelope)

        asyncio.run(at_round_1())
        assert _voted(node, me) == ["preendorse"]
        assert transition.behind(node.chain.state["constants"], block["header"], node.clock())
    finally:
        node.storage.close()


def test_the_block_that_starts_a_stopped_chain_again_is_dated_with_the_clock_of_its_proposer_and_voted_for(
        tmp_path):
    """The chain stops a day before its first block: its proposer dates
    the block with its clock (kern.consensus.moment), and a validator whose
    clock says a few seconds later votes for it."""
    chain = Ledger(door._genesis())
    restart = chain.earliest() + 86_400
    assert consensus.moment(chain, restart) == restart
    proposer, block, _ = door._block(door.SIGNED, dated=restart)
    node, me = _validator(tmp_path / "node", proposer.address, restart + 3)
    try:
        asyncio.run(node._on_proposal_msg(_first_proposal(proposer, block)))
        assert _voted(node, me) == ["preendorse"]
    finally:
        node.storage.close()


def test_after_a_stop_a_block_dated_just_after_its_parent_is_not_voted_for_and_levels_are_not_taken_at_once(
        tmp_path):
    """A day after the moment the first block may be dated, the block of
    level 1 dated at that moment, which the rule of cadence takes, is not
    voted for. And the minute after a stop of a day: a proposer that dates
    each block as early as the validators vote for it, ten blocks a second
    if they would, takes at most a minute of levels, `behind_seconds` and
    the ten seconds ahead of the clock more, where without this rule it
    would take one level at each of the six hundred tenths of a second,
    and a day of levels in a day of tenths."""
    chain = Ledger(door._genesis())
    proposer, block, _ = door._block(door.SIGNED, dated=chain.earliest())
    node, me = _validator(tmp_path / "node", proposer.address, chain.earliest() + 86_400)
    try:
        assert transition.cadence(chain.state["constants"], chain.head, block["header"]) is None
        asyncio.run(node._on_proposal_msg(_first_proposal(proposer, block)))
        assert _voted(node, me) == []
    finally:
        node.storage.close()
    constants, spacing = chain.state["constants"], chain.state["constants"]["min_block_seconds"]
    parent, start, levels = chain.head["timestamp"], chain.earliest() + 86_400, 0
    for tick in range(600):
        clock = start + tick // 10
        dated = parent + spacing
        while transition.behind(constants, {"timestamp": dated}, clock):
            dated += 1
        if transition.ahead({"timestamp": dated}, clock):
            continue
        parent, levels = dated, levels + 1
    assert levels <= 60 + BEHIND + transition.CLOCK_SECONDS + 1 < 600


@pytest.mark.parametrize("seconds", [5, 31], ids=["five seconds", "a second more than behind_seconds"])
def test_a_block_is_dated_once_it_is_built_and_has_the_votes_of_the_others(tmp_path, seconds):
    """The build of a block takes seconds of the clock of its proposer. A
    validator whose clock says the same votes for the block, whatever the
    build took."""
    chain = Ledger(door._genesis())
    proposer = next(pair for pair in door.VALIDATORS if pair.address == chain.proposer(0))
    clock = {"now": door.ON_TIME}
    first = door._node(tmp_path / "proposer", BakerConfig(Keyring(proposer.address, [proposer]), sign_from_level=1),
                       clock=lambda: clock["now"])
    second, me = _validator(tmp_path / "other", proposer.address, door.ON_TIME + seconds)
    try:
        begin = transition.begin

        def slow(*given, **named):
            clock["now"] += seconds
            return begin(*given, **named)

        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(transition, "begin", slow)
            asyncio.run(first._propose())
        [envelope] = [entry[2] for entry in first._round_proposal.values()]
        assert envelope["block"]["header"]["timestamp"] == clock["now"] == door.ON_TIME + seconds
        asyncio.run(second._on_proposal_msg(envelope))
        assert _voted(second, me) == ["preendorse"]
    finally:
        first.storage.close()
        second.storage.close()


def test_a_block_is_never_dated_before_its_earliest_moment(tmp_path):
    """The clock of a proposer goes back while it builds: the block carries
    the earliest moment it may have after its parent."""
    chain = Ledger(door._genesis())
    proposer = next(pair for pair in door.VALIDATORS if pair.address == chain.proposer(0))
    reads = iter([chain.earliest()])
    node = door._node(tmp_path / "node", BakerConfig(Keyring(proposer.address, [proposer]), sign_from_level=1),
                      clock=lambda: next(reads, chain.earliest() - 3))
    try:
        asyncio.run(node._propose())
        [envelope] = [entry[2] for entry in node._round_proposal.values()]
        assert envelope["block"]["header"]["timestamp"] == chain.earliest()
    finally:
        node.storage.close()


def test_a_validator_writes_the_block_it_proposes_again_before_it_signs(tmp_path):
    """A validator judges a first proposal dated a day behind its clock,
    does not vote for it, and writes it nowhere. The three others
    pre-endorse it. At the later round where this validator is the
    proposer, it proposes the block again with its certificate: when it
    signs that proposal, the block is in its file of kept blocks."""
    proposer, block, _ = door._block(door.SIGNED, dated=door.DATED)
    chain = Ledger(door._genesis())
    later = next(round_ for round_ in range(1, 9) if chain.proposer(round_) != proposer.address)
    me = next(pair for pair in door.VALIDATORS if pair.address == chain.proposer(later))
    node = door._node(tmp_path / "node", BakerConfig(Keyring(me.address, [me]), sign_from_level=1),
                      clock=lambda: door.DATED + 86_400)
    h = schemas.block_hash(NETWORK, block["header"]).hex()
    kept_when_signed = []
    make = node.bft.make_proposal

    def signing(*given, **named):
        kept_when_signed.append(node.journal.has_block(1, h))
        return make(*given, **named)

    async def scene():
        await node._on_proposal_msg(_first_proposal(proposer, block))
        assert _voted(node, me) == [] and (1, h) in node._pending and not node.journal.has_block(1, h)
        for pair in door.VALIDATORS:
            if pair.address != me.address:
                await node._on_consensus_msg(chain_v1.vote(pair, "preendorse", 1, 0, h))
        await node._set_round(later)
        node.bft.make_proposal = signing
        await node._propose()

    try:
        asyncio.run(scene())
        assert kept_when_signed == [True] and node.journal.has_block(1, h)
        assert node._round_proposal[(1, later)][0] == h and "preendorse" in _voted(node, me)
    finally:
        node.storage.close()
