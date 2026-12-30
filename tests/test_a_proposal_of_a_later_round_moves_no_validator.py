# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A valid proposal of a later round moves no validator to that round.

A validator moves to a later round of a level by its timeout, or by the
votes of that round that weigh more than a third of the stake, each
validator counted once with its weight (kern.bft.BftEngine.round_to_skip_to):
Tendermint's rule (docs/consensus-locking.md, section 10.2). A valid
proposal of a later round is kept as the first proposal of its round and
judged, and the validator votes for it once it is in that round, if its
date is then within `behind_seconds` of the clock. What holds it here:

- a validator at round 0 that receives the valid proposal of a later round,
  dated as the one of round 0 will be, then the one of round 0, stays at
  round 0 and votes for the block of round 0; it kept the later one;
- the same proposal, dated at the earliest moment of the block while the
  clock of the validator is five seconds before it, moves it nowhere, and
  it votes for nothing;
- a validator in a round behind the others catches up: the votes of a
  later round from validators that hold more than a third of the stake
  move it there, and it votes for the proposal of that round it kept;
- the votes are weighed, each validator once: one validator that holds more
  than a third moves it alone, two that hold a third together do not, even
  when one of them has voted twice in the round, its two votes counted once.
"""

import asyncio
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern.bft import BftEngine, ConsensusMessage, Keyring, MsgKind
from kern.consensus import BakerConfig, moment
from kern.node import Node
from kern.storage import Storage
from test_phase_e_invalid_first_proposal import LATER, NETWORK, T0, _block, _chain, _hash, _keys, _Net


def _proposal(chain, pair, round_, ts=T0):
    """The block of level 1 that `pair` proposes first at `round_`, dated `ts`, and the frame of its proposal."""
    block = _block(chain, pair, ts, round_)
    message = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=round_, block_hash=_hash(block),
                               validator=pair.address)
    message.sign(pair)
    return block, Node._envelope(block, message, None)


def _node(tmp_path, chain, me, clock=LATER):
    path = tmp_path / "node"
    path.mkdir(parents=True, exist_ok=True)
    storage = Storage(str(path))
    node = Node(str(path), chain, storage, BakerConfig(Keyring(me.address, [me]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0,
                clock=clock if callable(clock) else lambda: clock)
    node.network = _Net()
    return node, storage


def _cast(chain):
    """The validators of a chain of four, the proposer of round 0, the first
    round from 1 to 8 whose proposer is another one, that proposer, and a
    validator that is neither."""
    keys = _keys()
    by_address = {pair.address: pair for pair in keys}
    first = by_address[chain.proposer(0)]
    later = next(round_ for round_ in range(1, 9) if chain.proposer(round_) != first.address)
    proposer = by_address[chain.proposer(later)]
    me = next(pair for pair in keys if pair.address not in (first.address, proposer.address))
    return keys, first, later, proposer, me


def _own_votes(node, me):
    return [(vote["kind"], vote["round"], vote["block_hash"]) for vote in node.network.votes
            if vote["validator"] == me.address]


def test_a_valid_proposal_of_a_later_round_is_kept_and_the_validator_votes_at_round_0(tmp_path):
    chain = _chain(_keys())
    _, first, later, proposer, me = _cast(chain)
    node, storage = _node(tmp_path, chain, me)
    try:
        block_later, envelope_later = _proposal(chain, proposer, later)
        block_0, envelope_0 = _proposal(chain, first, 0)

        async def both():
            await node._on_proposal_msg(envelope_later)         # it comes first
            await node._on_proposal_msg(envelope_0)             # the one of round 0, right after

        asyncio.run(both())
        votes = _own_votes(node, me)
        assert node._round == 0
        assert ("preendorse", 0, _hash(block_0)) in votes and all(round_ == 0 for _, round_, _ in votes)
        assert node._round_proposal[(1, later)][0] == _hash(block_later) and (1, _hash(block_later)) in node._pending
    finally:
        storage.close()


def test_a_proposal_of_a_later_round_dated_before_round_0_may_propose_moves_no_validator(tmp_path):
    """The block of the later round is dated at the earliest moment of the
    block, and the clock of the validator is five seconds before it: no
    honest proposer proposes yet (kern.consensus.moment), and the block is
    not more than ten seconds ahead of the clock."""
    chain = _chain(_keys())
    _, _, later, proposer, me = _cast(chain)
    earliest = chain.earliest()
    assert moment(chain, earliest - 5) is None
    node, storage = _node(tmp_path, chain, me, clock=earliest - 5)
    try:
        block_later, envelope_later = _proposal(chain, proposer, later, ts=earliest)
        asyncio.run(node._on_proposal_msg(envelope_later))
        assert node._round == 0 and _own_votes(node, me) == []
        assert (1, _hash(block_later)) in node._pending
    finally:
        storage.close()


def test_a_validator_behind_the_others_catches_up_by_their_votes_and_votes_for_the_proposal_it_kept(tmp_path):
    """The others are at a later round, and two of the four validators have
    voted there: half of the stake, more than a third. Its own round 0 has
    not timed out, as in a driver that runs (Node._consensus_loop), so that
    only the votes move it: at its next step the validator moves to that
    round, and votes for the proposal of that round it judged and kept when
    it came."""
    chain = _chain(_keys())
    keys, first, later, proposer, me = _cast(chain)
    node, storage = _node(tmp_path, chain, me)
    try:
        block_later, envelope_later = _proposal(chain, proposer, later)
        voters = [pair for pair in keys if pair.address != me.address][:2]

        async def behind():
            await node._on_proposal_msg(envelope_later)
            assert node._round == 0
            node._round_deadline = time.monotonic() + 600        # its round 0 runs, far from its timeout
            for pair in voters:
                await node._on_consensus_msg(chain_v1.vote(pair, "preendorse", 1, later, _hash(block_later)))
            await node._step()

        asyncio.run(behind())
        assert node._round == later
        assert ("preendorse", later, _hash(block_later)) in _own_votes(node, me)
    finally:
        storage.close()


@pytest.mark.parametrize("late, voted", [(30, True), (31, False), (600, False)],
                         ids=["behind_seconds behind", "a second more", "ten minutes behind"])
def test_the_date_of_a_proposal_that_waits_for_its_round_is_read_when_the_validator_is_there(tmp_path, late, voted):
    """A validator at round 0 receives the first proposal of a later round,
    dated five seconds behind its clock: it keeps it and votes for nothing.
    Its timeouts take it to that round, and its clock has gone on: it votes
    for the block when the block is dated `behind_seconds` behind the clock
    or less, and for nothing when it is dated further (section 9.7)."""
    chain = _chain(_keys())
    _, _, later, proposer, me = _cast(chain)
    clock = {"now": T0 + 5}
    node, storage = _node(tmp_path, chain, me, lambda: clock["now"])
    try:
        assert chain.state["constants"]["behind_seconds"] == 30
        block, envelope = _proposal(chain, proposer, later)

        async def scene() -> None:
            await node._on_proposal_msg(envelope)
            assert node._round == 0 and _own_votes(node, me) == []
            clock["now"] = T0 + late
            await node._set_round(later)

        asyncio.run(scene())
        assert _own_votes(node, me) == ([("preendorse", later, _hash(block))] if voted else [])
        assert (1, _hash(block)) in node._pending and node.journal.has_block(1, _hash(block)) == voted
    finally:
        storage.close()


def test_the_votes_that_move_a_validator_are_weighed_each_validator_once():
    """Weights of 1, 1, 1 and 3, a total of 6: the validator of 3 moves the
    engine alone, half of the stake; two validators of 1 hold a third
    together, which is not more than a third; and so do they when one of
    them votes twice in the round, a pre-endorsement and an endorsement,
    counted once."""
    keys = _keys()
    state = chain_v1.first_state([(pair, weight) for pair, weight in zip(keys, (1, 1, 1, 3))])
    block = "ab" * 48

    def engine():
        made = BftEngine(network_id=NETWORK, keyring=Keyring(keys[0].address, [keys[0]]), state=state,
                         current_round=0)
        made.min_level = 1
        return made

    def heard(made, pair, kind, round_=3):
        message = ConsensusMessage(kind=MsgKind(kind), level=1, round=round_, block_hash=block,
                                   validator=pair.address)
        message.sign(pair)
        made.on_message(message)

    alone = engine()
    heard(alone, keys[3], "preendorse")
    assert alone.round_to_skip_to(1) == 3
    together = engine()
    heard(together, keys[1], "preendorse")
    heard(together, keys[2], "preendorse")
    assert together.round_to_skip_to(1) is None
    twice = engine()
    heard(twice, keys[1], "preendorse")
    heard(twice, keys[1], "endorse")
    heard(twice, keys[2], "preendorse")
    assert twice.round_to_skip_to(1) is None            # 1 + 1 of 6: three votes, two validators, a third
    heard(twice, keys[3], "endorse", round_=5)
    assert twice.round_to_skip_to(1) == 5


def test_the_simulator_moves_no_validator_on_a_proposal_alone():
    """tests/bft_sim.py follows the node, so that the tests of the chain
    judge the rule of the node: a valid proposal of a later round is kept,
    and moves the simulated validator to no round."""
    import bft_sim
    sim = bft_sim.Simulation(n=4)
    first = sim.proposer_of(0)
    later = next(round_ for round_ in range(1, 9) if sim.proposer_of(round_) != first)
    maker = sim.nodes[sim.proposer_of(later)]
    taker = next(node for node in sim.nodes if node.idx not in (first, maker.idx))
    made = bft_sim.block_hash(taker.level, taker.parent, later, maker.kp.address)
    message = maker.engine.make_proposal(taker.level, later, made, -1)
    assert message is not None
    taker.deliver(bft_sim.Proposal(taker.level, later, made, later, maker.kp.address, taker.parent, -1, None,
                                   message), now=0.0)
    assert taker.round == 0 and made in taker.pending
