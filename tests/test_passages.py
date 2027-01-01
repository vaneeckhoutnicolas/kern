# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The passage from an emergency to its exit, in kern.transition.

docs/api-stability.md, section 9.37, says at which level a network leaves
an emergency, and what that passage does to the state: it adds a regime to
the history, and moves no weight. These tests hold it on the network of
tests/emergency_world.py.

The node conducts no emergency: it refuses the blocks of one, and makes none
(tests/test_a_node_refuses_the_blocks_of_an_emergency.py).
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from emergency_world import NETWORK, SHORT, at_level, declared, record, validator
from kern import continuity, transition
from kern import state as kern_state
from test_emergency_hybrid import sent_by
from test_emergency_instance import P_LEVEL, first_block
from test_emergency_regime import FIRST, FIRST_HASH, fault, in_emergency, step, well_formed
from test_exit_vote import DELAY, vote, voted
from test_regimes import by_hash_key

EXIT = FIRST + 1 + DELAY                              # the level of the exit when the first block after the first votes


def before_the_exit(state: dict | None = None) -> dict:
    """The state of the last level of the emergency, whose first block
    after the first carried the three votes."""
    state = voted(in_emergency() if state is None else state, 0, 1, 2)
    while state["level"] < EXIT - 1:
        assert state["regimes"][-1]["regime"] == "emergency"
        state = well_formed(step(state))
    return state


def test_the_exit_opens_at_the_level_its_votes_gave():
    """The block of that level opens the regime, before anything it carries
    is looked at: what the emergency stopped is open to its transactions,
    and a declaration comes too late."""
    state = before_the_exit()
    stopped = by_hash_key(sent_by(1, "undelegate_stake", 0), 1)
    assert state["level"] == EXIT - 1 == state["emergency"]["exit_level"] - 1
    earlier = voted(in_emergency(), 0, 1, 2)
    assert step(earlier, (stopped,)) == {"valid": False, "rule": "not_in_this_regime", "at": 0}
    assert step(earlier, (), (declared(3),))["valid"]
    after = well_formed(step(state, (stopped,)))
    assert after["regimes"] == [*state["regimes"], {"regime": "exit", "level": EXIT, "crisis": 1}]
    assert after["schemes"] == state["schemes"] and after["emergency"] == state["emergency"]
    assert after["nonces"][validator(1)] == 1
    assert step(state, (), (declared(3),)) == {"valid": False, "rule": "after_the_exit", "object": 0}
    assert step(state, (), (vote(0),)) == {"valid": False, "rule": "after_the_exit", "object": 0}
    # It opens once, and an evidence of a fault of the emergency is still taken.
    second = well_formed(step(after, (), (fault(2, FIRST + 1),)))
    assert second["regimes"] == after["regimes"] and len(second["emergency"]["punished"]) == 1
    built = transition.begin(NETWORK, state, validator(1), parent_hash=FIRST_HASH)
    assert built.offer(stopped) == (transition.TAKEN, None) and built.finish()["state"] == after


def on_a_boundary() -> dict:
    """The state after a first emergency block, on a network whose exit is
    at a boundary: account 3 has delegated 700 to validator 2, of which the
    last snapshot counted 500, and the 200 that waited came back to it when
    the emergency started (section 9.35)."""
    assert EXIT % SHORT["weight_period_blocks"] == 0
    state = {**at_level(P_LEVEL, **SHORT), "emergency": record()}
    state["delegations"][validator(3)] = {"validator": validator(2), "amount": 700, "tranches": [
        {"level": 3, "amount": 500}, {"level": P_LEVEL - 1, "amount": 200}]}
    for table in ("consensus_set", "previous_consensus_set", "draw_weights"):
        state[table] = [{**entry, "stake": entry["stake"] + 500 * (entry["address"] == validator(2))}
                        for entry in state[table]]
    state["total_supply"] = kern_state.held(state)
    kern_state.check("state", state, NETWORK)
    return transition.departed(state, first_block())


def test_the_snapshot_of_an_exit_at_a_boundary_moves_no_weight():
    """The block that opens the exit is of the exit: at a boundary, it takes
    the snapshot of the weights as any block of that regime. Nothing waited
    to weigh in the emergency, so each validator keeps its weight; what a
    fault of the emergency took is gone from the weights of the period that
    starts, and stays in those of the one before the emergency until then."""
    departure = on_a_boundary()
    assert departure["delegations"][validator(3)]["amount"] == 500 and departure["balances"][validator(3)] == 200
    voting = voted(departure, 0, 1, 2)
    state = well_formed(step(voting, (), (fault(2, FIRST + 1),)))
    before = departure["previous_consensus_set"]
    while state["level"] < EXIT - 1:
        state = well_formed(step(state))
        assert state["previous_consensus_set"] == before                 # no block of the emergency takes a snapshot
    after = well_formed(step(state))
    assert after["regimes"][-1] == {"regime": "exit", "level": EXIT, "crisis": 1}
    assert after["consensus_set"] == state["consensus_set"] == after["previous_consensus_set"] != before
    assert after["validators"] == state["validators"]
    lost = [then["stake"] - now["stake"] for then, now in zip(before, after["consensus_set"])]
    assert lost == [0, 0, 300_000 + 150, 0]


def test_an_exit_within_a_period_takes_no_snapshot():
    """The next boundary takes it, as in normal operation, and one that the
    network passed while its emergency lasted took none."""
    state = on_a_boundary()
    state["constants"]["exit_delay_blocks"] = DELAY + 3
    state = well_formed(step(voted(state, 0, 1, 2), (), (fault(2, FIRST + 1),)))
    before, weights = state["previous_consensus_set"], state["consensus_set"]
    assert before != weights
    while state["level"] < EXIT + 3:
        assert state["regimes"][-1]["regime"] == "emergency"
        state = well_formed(step(state))
        assert (state["previous_consensus_set"], state["consensus_set"]) == (before, weights)
    assert state["regimes"][-1] == {"regime": "exit", "level": EXIT + 3, "crisis": 1}
    while state["level"] % SHORT["weight_period_blocks"] != SHORT["weight_period_blocks"] - 1:
        state = well_formed(step(state))
        assert state["previous_consensus_set"] == before
    after = well_formed(step(state))
    assert after["previous_consensus_set"] == after["consensus_set"] == weights


def test_the_table_admits_the_exit_of_every_emergency_it_admits():
    """The history has room for the exit of each crisis whose departure it
    took: the passage at its level is never refused."""
    asked = {"regime": continuity.EXIT, "authority": "exit_votes"}
    line, rule = continuity.admissible(before_the_exit(), asked)
    assert rule is None and line == continuity.PASSAGES[1]
    regimes = continuity.first_regimes()
    while True:
        state = {"regimes": regimes, "schemes": continuity.first_schemes()}
        if continuity.admissible(state, {"regime": "emergency", "authority": "final_first_block"})[1] is not None:
            break
        crisis = regimes[-1]["crisis"] + 1
        regimes = [*regimes, {"regime": "emergency", "level": len(regimes), "crisis": crisis}]
        assert continuity.admissible({**state, "regimes": regimes}, asked)[1] is None
        regimes += [{"regime": "exit", "level": len(regimes), "crisis": crisis},
                    {"regime": "normal", "level": len(regimes) + 1, "crisis": crisis}]
    assert len(regimes) == continuity.LIMITS["regimes"]
