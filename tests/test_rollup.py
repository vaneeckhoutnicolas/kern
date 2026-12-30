# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Tests for kern.rollup — batch posting, challenges, finality."""

import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern.evm import Op, execute
from kern.rollup import (
    Batch,
    BatchStatus,
    FraudProof,
    Rollup,
    RollupState,
    BRIDGE_SKALD,
    get_bridge_skald_source,
    program_hash,
)

NETWORK = identities_v1.NETWORK                 # the network identifier of the vectors
SEQUENCER, INTRUDER = 30, 31                    # numbered identities of tests/identities_v1.py


def _make_rollup():
    sequencer = identities_v1.identity(SEQUENCER)
    rollup = Rollup(
        rollup_id="kern-evm-1",
        bridge_address=chain_v1.address("the bridge"),
        sequencer_address=sequencer.address,
        sequencer_bond=1_000_000_000,
        challenge_window_seconds=10,  # 10s for fast testing
    )
    state = RollupState(rollup=rollup, network_id=NETWORK)
    return rollup, state, sequencer


def _make_batch(state: RollupState, sequencer, idx: int, state_root: str) -> Batch:
    batch = Batch(
        rollup_id=state.rollup.rollup_id,
        batch_index=idx,
        parent_state_root=state.current_state_root(),
        state_root=state_root,
        tx_hashes=["aa" * 48, "bb" * 48],
        tx_data_hash="cc" * 48,
        timestamp=int(time.time()),
        sequencer=sequencer.address,
    )
    batch.sign(sequencer)
    return batch


def test_post_first_batch():
    rollup, state, sequencer = _make_rollup()
    b = _make_batch(state, sequencer, 0, "11" * 48)
    ok, reason = state.post_batch(b, current_level=10, now=int(time.time()), sequencer_key=sequencer.public_key)
    assert ok, reason
    assert state.current_state_root() == "11" * 48
    assert state.batches[0].batch == b and state.batches[0].status == BatchStatus.PENDING


def test_out_of_order_batch_rejected():
    rollup, state, sequencer = _make_rollup()
    b = Batch(
        rollup_id=state.rollup.rollup_id,
        batch_index=5,  # should be 0
        parent_state_root=state.current_state_root(),
        state_root="11" * 48,
        tx_hashes=[],
        tx_data_hash="00" * 48,
        timestamp=int(time.time()),
        sequencer=sequencer.address,
    )
    b.sign(sequencer)
    ok, reason = state.post_batch(b, 10, int(time.time()), sequencer.public_key)
    assert not ok
    assert "expected 0" in reason


def test_wrong_sequencer_rejected():
    rollup, state, sequencer = _make_rollup()
    intruder = identities_v1.identity(INTRUDER)
    b = Batch(
        rollup_id=state.rollup.rollup_id,
        batch_index=0,
        parent_state_root=state.current_state_root(),
        state_root="11" * 48,
        tx_hashes=[],
        tx_data_hash="00" * 48,
        timestamp=int(time.time()),
        sequencer=intruder.address,
    )
    b.sign(intruder)
    ok, reason = state.post_batch(b, 10, int(time.time()), sequencer.public_key)
    assert not ok
    assert "current sequencer" in reason


def test_challenge_with_valid_proof():
    rollup, state, sequencer = _make_rollup()
    b = _make_batch(state, sequencer, 0, "11" * 48)
    state.post_batch(b, 10, int(time.time()), sequencer.public_key)

    proof = FraudProof(
        rollup_id=state.rollup.rollup_id,
        batch_index=0,
        challenger=chain_v1.address("a challenger"),
        expected_state_root="22" * 48,
        claimed_state_root="11" * 48,
        witness_data={"n_steps": 8},
    )
    ok, reason = state.open_challenge(proof, now=int(time.time()))
    assert ok, reason
    assert state.batches[0].status == BatchStatus.CHALLENGED


def test_challenge_with_matching_roots_rejected():
    rollup, state, sequencer = _make_rollup()
    b = _make_batch(state, sequencer, 0, "11" * 48)
    state.post_batch(b, 10, int(time.time()), sequencer.public_key)

    proof = FraudProof(
        rollup_id=state.rollup.rollup_id,
        batch_index=0,
        challenger=chain_v1.address("a challenger"),
        expected_state_root="11" * 48,
        claimed_state_root="11" * 48,  # same as expected: no fraud
        witness_data={"n_steps": 8},
    )
    ok, reason = state.open_challenge(proof, now=int(time.time()))
    assert not ok


def test_finalization_after_window():
    rollup, state, sequencer = _make_rollup()
    posted_at = int(time.time())
    b = _make_batch(state, sequencer, 0, "11" * 48)
    state.post_batch(b, 10, posted_at, sequencer.public_key)
    # Window is 10s; advance "now" past it.
    finalized = state.finalize_pending(now=posted_at + 20)
    assert finalized == [0]
    assert state.batches[0].status == BatchStatus.FINAL


def test_no_finalization_inside_window():
    rollup, state, sequencer = _make_rollup()
    posted_at = int(time.time())
    b = _make_batch(state, sequencer, 0, "11" * 48)
    state.post_batch(b, 10, posted_at, sequencer.public_key)
    finalized = state.finalize_pending(now=posted_at + 5)
    assert finalized == []
    assert state.batches[0].status == BatchStatus.PENDING


def test_challenge_cannot_be_decided_without_an_executed_step():
    """Audit 2, point 6: opening a challenge with a well-shaped proof no
    longer allows reverting the batch. There is no public revert path;
    resolution requires a finished bisection and a re-executed step."""
    rollup, state, sequencer = _make_rollup()
    b0 = _make_batch(state, sequencer, 0, "11" * 48)
    state.post_batch(b0, 10, int(time.time()), sequencer.public_key)

    proof = FraudProof(
        rollup_id=state.rollup.rollup_id,
        batch_index=0,
        challenger=chain_v1.address("a challenger"),
        expected_state_root="99" * 48,
        claimed_state_root="11" * 48,
        witness_data={"n_steps": 8},
    )
    assert state.open_challenge(proof, int(time.time()))[0]
    assert not hasattr(state, "resolve_challenge_for_challenger")
    ok, reason = state.resolve_challenge(0, b"", None)
    assert not ok and "bisection not finished" in reason
    assert state.batches[0].status == BatchStatus.CHALLENGED


# A program the batches of a rollup run: from the state of the start, it adds 5 and 7 and stops.
PROGRAM = bytes([Op.PUSH1, 5, Op.PUSH1, 7, Op.ADD, Op.STOP])


def _a_rollup_on_the_start_of_the_program():
    sequencer = identities_v1.identity(SEQUENCER)
    start = execute(NETWORK, PROGRAM, gas=100_000).commitments[0].hex()
    rollup = Rollup(rollup_id="kern-evm-1", bridge_address=chain_v1.address("the bridge"),
                    sequencer_address=sequencer.address, sequencer_bond=1_000_000_000,
                    challenge_window_seconds=600, genesis_state_root=start)
    return RollupState(rollup=rollup, network_id=NETWORK), sequencer


def _a_batch_of_the_program(state: RollupState, sequencer, number: int, state_root: str) -> Batch:
    batch = Batch(rollup_id=state.rollup.rollup_id, batch_index=number, parent_state_root=state.current_state_root(),
                  state_root=state_root, tx_hashes=[], tx_data_hash=program_hash(NETWORK, PROGRAM),
                  timestamp=int(time.time()), sequencer=sequencer.address)
    batch.sign(sequencer)
    assert state.post_batch(batch, 10, int(time.time()), sequencer.public_key) == (True, "ok")
    return batch


def _a_batch_challenged(state: RollupState, sequencer, number: int, liar: str):
    """The sequencer posts batch `number`, which runs PROGRAM; the `liar`,
    the sequencer or the challenger, names a false last state. The
    challenger opens a challenge on that number, and both sides bisect down
    to one step. Returns the state both agree on before the disputed step."""
    honest = execute(NETWORK, PROGRAM, gas=100_000)
    truth = [commitment.hex() for commitment in honest.commitments]
    lie = truth[:-1] + ["ee" * 48]
    seq, chal = (lie, truth) if liar == "sequencer" else (truth, lie)
    _a_batch_of_the_program(state, sequencer, number, seq[-1])
    proof = FraudProof(state.rollup.rollup_id, number, chain_v1.address("a challenger"), chal[-1], seq[-1],
                       {"n_steps": honest.n_steps})
    assert state.open_challenge(proof, int(time.time())) == (True, "ok")
    bisection = state.bisections[number]
    while not bisection.is_ready_for_single_step:
        assert state.challenge_round(number, seq[bisection.mid], chal[bisection.mid])[0]
    return honest.states[bisection.lo]


def test_a_challenge_names_a_batch_by_its_number_among_those_not_reverted():
    """A batch a challenge refuted is reverted, and the next batch the
    sequencer posts takes its number again. A challenge names a batch by
    its number: the batch of that number that is not reverted, whatever
    its place among the batches posted. Its outcome is that batch's: it
    returns to pending when the sequencer wins, and it and what is on top
    of it are reverted when the challenger wins."""
    state, sequencer = _a_rollup_on_the_start_of_the_program()
    _a_batch_of_the_program(state, sequencer, 0, state.current_state_root())      # a batch that changes nothing
    agreed = _a_batch_challenged(state, sequencer, 1, liar="sequencer")
    assert state.resolve_challenge(1, PROGRAM, agreed) == (True, "challenger")
    assert [posted.status for posted in state.batches] == [BatchStatus.PENDING, BatchStatus.REVERTED]
    assert state.next_batch_index() == 1
    agreed = _a_batch_challenged(state, sequencer, 1, liar="challenger")            # number 1, third place
    assert state.resolve_challenge(1, PROGRAM, agreed) == (True, "sequencer")
    assert [posted.status for posted in state.batches] == [BatchStatus.PENDING, BatchStatus.REVERTED,
                                                           BatchStatus.PENDING]
    agreed = _a_batch_challenged(state, sequencer, 2, liar="sequencer")             # number 2, fourth place
    assert state.resolve_challenge(2, PROGRAM, agreed) == (True, "challenger")
    assert [posted.status for posted in state.batches] == [BatchStatus.PENDING, BatchStatus.REVERTED,
                                                           BatchStatus.PENDING, BatchStatus.REVERTED]
    assert state.active_challenges == {} and state.bisections == {}


def test_a_challenge_of_a_number_below_zero_names_no_batch():
    rollup, state, sequencer = _make_rollup()
    b0 = _make_batch(state, sequencer, 0, "11" * 48)
    assert state.post_batch(b0, 10, int(time.time()), sequencer.public_key) == (True, "ok")
    proof = FraudProof(
        rollup_id=state.rollup.rollup_id,
        batch_index=-1,
        challenger=chain_v1.address("a challenger"),
        expected_state_root="99" * 48,
        claimed_state_root="11" * 48,
        witness_data={"n_steps": 8},
    )
    assert state.open_challenge(proof, int(time.time())) == (False, "no such batch")
    assert state.active_challenges == {} and state.batches[0].status == BatchStatus.PENDING
    assert state.resolve_challenge(-1, PROGRAM, None) == (False, "no active challenge")


def test_withdrawal_only_claimable_after_finality():
    rollup, state, sequencer = _make_rollup()
    posted_at = int(time.time())
    b = _make_batch(state, sequencer, 0, "11" * 48)
    state.post_batch(b, 10, posted_at, sequencer.public_key)
    state.queue_withdrawal(batch_index=0, recipient=chain_v1.address("a recipient"), amount=500)
    # Inside window: not claimable.
    assert state.claimable_withdrawals() == []
    # After finalization.
    state.finalize_pending(now=posted_at + 20)
    claimable = state.claimable_withdrawals()
    assert len(claimable) == 1
    assert claimable[0]["amount"] == 500


def test_bridge_contract_typechecks():
    """The bridge Skald template must itself type-check."""
    from kern.skald.typecheck import type_check
    errors = type_check(get_bridge_skald_source())
    assert errors == [], f"Bridge contract has type errors: {errors}"


def test_bridge_contract_originates():
    """The bridge Skald template must originate cleanly."""
    from kern.skald import interpret_origination
    storage = interpret_origination(get_bridge_skald_source(), {
        "rollup_id": "kern-evm-1",
        "sequencer": "kn1" + "a" * 33,
        "total_deposited": 0,
        "total_withdrawn": 0,
        "challenge_window": 604800,
    })
    assert storage["total_deposited"] == 0


if __name__ == "__main__":
    test_post_first_batch()
    test_out_of_order_batch_rejected()
    test_wrong_sequencer_rejected()
    test_challenge_with_valid_proof()
    test_challenge_with_matching_roots_rejected()
    test_finalization_after_window()
    test_no_finalization_inside_window()
    test_successful_challenge_reverts_batch()
    test_withdrawal_only_claimable_after_finality()
    test_bridge_contract_typechecks()
    test_bridge_contract_originates()
    print("All rollup tests passed.")
