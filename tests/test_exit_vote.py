# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The vote by which a validator asks to leave an emergency, in
kern.emergency and kern.transition.

docs/api-stability.md, section 9.37, gives the form of that vote, the rules
it is judged by, how the votes are counted and the level at which the exit
starts. These tests hold the code to the page, on the network of
tests/emergency_world.py: four validators of one weight, three of which
declared in the first emergency block.

Nothing in the node uses kern.emergency or kern.transition yet.
"""

from __future__ import annotations

import functools
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import emergency_world as world
import schema_reference as sch
from emergency_world import NETWORK, OTHER, backup_public_key, backup_seed, declared, validator
from kern import continuity, emergency, keys, schemas, transition
from kern import state as kern_state
from test_emergency_regime import FIRST, ZEROS, body, fault, in_emergency, refused, step, well_formed
from test_emergency_vectors import _returned

MEMBERS = ["kind", "validator", "crisis", "exit_rules", "fingerprint", "signature"]


@functools.lru_cache(maxsize=None)
def _vote(number: int, seed: int, purpose: str, network: bytes, fields: str) -> str:
    unsigned = {"kind": "exit_vote", "validator": validator(number), "crisis": 1, "exit_rules": continuity.EXIT_RULES,
                "fingerprint": continuity.exit_fingerprint(NETWORK), **json.loads(fields)}
    signature = keys.EmergencyKey(backup_seed(seed), network, 3).sign(keys.canonical_json(unsigned), purpose,
                                                                      deterministic=True)
    return json.dumps({**unsigned, "signature": keys.hash_signature_text(3, signature)})


def vote(number: int, seed: int | None = None, purpose: str = "kern.exit", network: bytes = NETWORK, **fields) -> dict:
    """The vote for the exit of validator `number`, signed by the emergency
    key of its backup seed, or of another one: made once, a new copy each
    time."""
    return json.loads(_vote(number, number if seed is None else seed, purpose, network, json.dumps(fields)))


def refusal(state: dict, *objects: dict) -> tuple:
    result = step(state, (), objects)
    assert not result["valid"], result
    return result["rule"], result["object"]


# ---------------------------------------------------------------------------
# The form of a vote for the exit, and what signs it
# ---------------------------------------------------------------------------

def test_the_form_of_an_exit_vote():
    one = vote(0)
    emergency.check("exit vote", one, NETWORK)
    assert [name for name, _, required in emergency.EXIT_VOTE.fields if required] == MEMBERS == list(one)
    for name in MEMBERS:
        assert refused("exit vote", {key: value for key, value in one.items() if key != name}) == (
            "missing_field", name)
    for change, answer in (
            ({"kind": "exit"}, ("bad_text", "kind")), ({"crisis": 0}, ("out_of_range", "crisis")),
            ({"exit_rules": 0}, ("out_of_range", "exit_rules")),
            ({"exit_rules": 2**32}, ("out_of_range", "exit_rules")),
            ({"fingerprint": "ab"}, ("bad_text", "fingerprint")),
            ({"signature": ZEROS[2]}, ("bad_signature", "signature")),
            ({"level": 3}, ("unknown_field", "level"))):
        assert refused("exit vote", {**one, **change}) == answer, change


def test_the_emergency_key_of_a_validator_signs_its_vote_in_a_context_of_its_own():
    made = emergency.exit_vote(backup_seed(0), NETWORK, validator(0), 1, deterministic=True)
    assert made == vote(0)
    assert emergency.signed_exit_vote(made) == keys.canonical_json(
        {name: value for name, value in made.items() if name != "signature"})
    key = keys.emergency_public_key(backup_seed(0), NETWORK, 3)
    signature = keys.hash_signature_from_text(3, made["signature"])
    verified = [purpose for purpose in keys.EMERGENCY_PURPOSES[3]
                if keys.verify_emergency(3, key, emergency.signed_exit_vote(made), signature, purpose, NETWORK)]
    assert verified == ["kern.exit"]


def test_a_block_of_an_emergency_carries_votes_for_the_exit_and_a_block_of_normal_operation_none():
    emergency.check("emergency block", body((), (vote(0), vote(1))), NETWORK)
    with pytest.raises(schemas.Refused):
        emergency.IN_A_BLOCK(vote(0), NETWORK)


# ---------------------------------------------------------------------------
# What a vote for the exit is judged by on a state
# ---------------------------------------------------------------------------

def test_an_exit_vote_of_a_validator_that_declared_is_accepted():
    """The record keeps it with the level of its block, and it costs its
    validator nothing."""
    state = in_emergency()
    after = well_formed(step(state, (), (vote(0),)))
    assert after["emergency"]["exit_votes"] == {validator(0): FIRST + 1}
    assert after["balances"][validator(0)] == state["balances"][validator(0)] and after["nonces"] == {}
    second = well_formed(step(after, (), (vote(2),)))
    assert second["emergency"]["exit_votes"] == {validator(0): FIRST + 1, validator(2): FIRST + 2}


def test_an_exit_vote_whose_fingerprint_differs_is_refused():
    """A validator votes for the rules that its own client holds: their
    number and their fingerprint."""
    state = in_emergency()
    for change in ({"fingerprint": "ab" * 48}, {"exit_rules": continuity.EXIT_RULES + 1},
                   {"fingerprint": continuity.exit_fingerprint(OTHER)}):
        assert refusal(state, vote(0, **change)) == ("not_these_rules", 0)


def test_a_validator_votes_once_per_crisis():
    state = in_emergency()
    assert refusal(state, vote(0), vote(1), vote(0)) == ("voted_already", 2)
    assert refusal(well_formed(step(state, (), (vote(0),))), vote(0)) == ("voted_already", 0)


def test_a_validator_that_has_not_declared_votes_nothing():
    """A late declaration opens the vote as it opens every signature of its
    validator: from the level after its block on."""
    state = in_emergency()
    assert refusal(state, vote(3)) == ("no_emergency_key", 0)
    assert refusal(state, declared(3), vote(3)) == ("no_emergency_key", 1)
    second = well_formed(step(state, (), (declared(3),)))
    assert well_formed(step(second, (), (vote(3),)))["emergency"]["exit_votes"] == {validator(3): FIRST + 2}
    account = {**vote(0), "validator": keys.account_address(NETWORK, world.hybrid(7).public_key,
                                                            backup_public_key(backup_seed(7)))}
    assert refusal(state, account) == ("no_emergency_key", 0)


def test_an_exit_vote_is_of_the_crisis_of_the_record_while_its_emergency_lasts():
    state = in_emergency()
    assert refusal(state, vote(0, crisis=2)) == ("not_this_crisis", 0)
    calm = {**world.at_level(FIRST), "emergency": world.record()}
    assert emergency.exit_vote_rule(NETWORK, calm, calm["emergency"], vote(0)) == "not_this_crisis"
    out = {**state, "regimes": [*state["regimes"], {"regime": "exit", "level": FIRST + 1, "crisis": 1}]}
    assert emergency.exit_vote_rule(NETWORK, out, out["emergency"], vote(0)) == "after_the_exit"


def test_a_silenced_validator_votes_nothing():
    state = in_emergency()
    pair = emergency.declaration_pair(backup_public_key(backup_seed(0)), declared(0), declared(0, tag="b"))
    # In one block the vote goes before the pair: after it, the vote is refused, and the block with it.
    assert refusal(state, pair, vote(0)) == ("silenced", 1)
    assert well_formed(step(state, (), (vote(0), pair)))["emergency"]["exit_votes"] == {validator(0): FIRST + 1}
    state["emergency"]["silenced"].append(world.silence(0))
    assert refusal(state, vote(0)) == ("silenced", 0)


def test_the_signature_of_an_exit_vote_is_looked_at_last():
    state = in_emergency()
    for wrong in (vote(0, seed=1), vote(0, purpose="kern.withdraw"), vote(0, network=OTHER),
                  {**vote(0), "signature": vote(1)["signature"]}):
        assert refusal(state, wrong) == ("wrong_exit_signature", 0)
        # Every other rule refuses it before.
        assert refusal(state, {**wrong, "crisis": 2}) == ("not_this_crisis", 0)
        assert refusal(state, {**wrong, "fingerprint": "ab" * 48}) == ("not_these_rules", 0)
        assert refusal(state, vote(0), wrong) == ("voted_already", 1)


def test_nothing_withdraws_an_exit_vote():
    """Neither a second object, nor the silence of its validator, nor its
    punishment: the record keeps it to the end of the crisis."""
    state = well_formed(step(in_emergency(), (), (vote(0),)))
    pair = emergency.declaration_pair(backup_public_key(backup_seed(0)), declared(0), declared(0, tag="b"))
    after = well_formed(step(state, (), (pair,)))
    assert emergency.is_silenced(after["emergency"], validator(0))
    assert after["emergency"]["exit_votes"] == state["emergency"]["exit_votes"] == {validator(0): FIRST + 1}
    kinds = {name for name in emergency.SCHEMAS if "withdraw" in name}
    assert kinds == {"withdrawal"}


# ---------------------------------------------------------------------------
# The count of the votes, and the level at which the exit starts
# ---------------------------------------------------------------------------

DELAY = chain_v1.CONSTANTS["exit_delay_blocks"]
MILLION = 1_000_000


def weighing(*stakes: int) -> dict:
    """The state after the first emergency block, with these stakes for the
    four validators, and the weights they give."""
    state = in_emergency()
    for table in ("validators", "consensus_set"):
        state[table] = [{**entry, "stake": stakes[number]} for number, entry in enumerate(state[table])]
    assert [entry["address"] for entry in state["validators"]] == [validator(number) for number in range(4)]
    state["total_supply"] = kern_state.held(state)
    kern_state.check("state", state, NETWORK)
    return state


def voted(state: dict, *numbers: int) -> dict:
    return well_formed(step(state, (), tuple(vote(number) for number in numbers)))


def test_the_exit_starts_exit_delay_levels_after_the_block_where_the_votes_pass_two_thirds():
    """Three validators of one weight out of four pass two thirds, in one
    block or in several; the delay is counted from the block of the last
    vote that was needed, and a vote that comes after it moves nothing."""
    together = voted(in_emergency(), 0, 1, 2)
    assert together["emergency"]["exit_level"] == FIRST + 1 + DELAY
    second = voted(in_emergency(), 0)
    third = voted(second, 1)
    fourth = voted(third, 2)
    for state in (second, third):
        assert "exit_level" not in state["emergency"]
    assert fourth["emergency"]["exit_level"] == FIRST + 3 + DELAY
    late = voted(well_formed(step(together, (), (declared(3),))), 3)
    assert late["emergency"]["exit_votes"][validator(3)] == FIRST + 3
    assert late["emergency"]["exit_level"] == together["emergency"]["exit_level"]
    # A constant of the network gives the delay.
    longer = in_emergency()
    longer["constants"]["exit_delay_blocks"] = 2**32 - 1
    assert voted(longer, 0, 1, 2)["emergency"]["exit_level"] == FIRST + 2**32
    built = transition.begin(NETWORK, in_emergency(), validator(1), objects=[vote(0), vote(1), vote(2)],
                             parent_hash="fb" * 48).finish()
    assert built["state"] == together


def test_two_thirds_exactly_are_not_enough():
    for rest, enough in ((MILLION, False), (MILLION - 1, True)):
        state = voted(weighing(MILLION, MILLION, rest // 2, rest - rest // 2), 0, 1)
        assert ("exit_level" in state["emergency"]) is enough, rest


def test_the_threshold_of_the_exit_deducts_the_sanctions_of_the_emergency():
    """The weights are those the emergency started with, less what an
    evidence or a pair has taken since. A sanction of a validator that has
    not voted can be what the votes were short of, and one of a validator
    that has voted takes its part from both sides."""
    state = voted(weighing(MILLION, MILLION, MILLION // 2, MILLION // 2), 0, 1)
    assert "exit_level" not in state["emergency"]
    after = well_formed(step(state, (), (fault(2, FIRST + 1),)))
    assert after["emergency"]["exit_level"] == FIRST + 2 + DELAY
    # The votes of a block are counted once every object of the block has done what it does, in any order. The
    # sanction bites at once, in the weights that they are counted on: no slash waits in an emergency.
    heavy = weighing(MILLION, MILLION, MILLION, 1_400_000)
    votes = tuple(vote(number) for number in range(3))
    assert "exit_level" in well_formed(step(heavy, (), votes))["emergency"]
    for objects in ((*votes, fault(2, FIRST + 1)), (fault(2, FIRST + 1), *votes)):
        assert "exit_level" not in well_formed(step(heavy, (), objects))["emergency"]


def silencing(number: int) -> dict:
    return emergency.declaration_pair(backup_public_key(backup_seed(number)), declared(number),
                                      declared(number, tag="b"))


def test_the_vote_of_a_validator_that_a_pair_silences_afterwards_still_counts():
    """It counts for the weight that the pair left: without it, the two
    other votes would not pass two thirds of what is left."""
    state = voted(weighing(MILLION, MILLION, MILLION, MILLION), 0, 1)
    after = well_formed(step(state, (), (silencing(0),)))
    assert "exit_level" not in after["emergency"]
    assert [entry["stake"] for entry in after["consensus_set"]] == [700_000, MILLION, MILLION, MILLION]
    assert not transition.two_thirds(after, [validator(1), validator(2)])
    assert voted(after, 2)["emergency"]["exit_level"] == FIRST + 3 + DELAY


def test_a_silenced_validator_that_has_not_voted_weighs_in_the_sum():
    """What a pair left it counts against the votes, as what any validator
    that has not voted weighs: they would pass two thirds without it."""
    state = weighing(MILLION, MILLION, 900_000, MILLION)
    after = well_formed(step(state, (), (vote(0), vote(1), silencing(3))))
    assert emergency.is_silenced(after["emergency"], validator(3)) and "exit_level" not in after["emergency"]
    assert 3 * 2 * MILLION > 2 * (2 * MILLION + 900_000)


def test_the_votes_are_counted_on_the_weights_and_not_on_the_stakes():
    """A weight is a stake and what the last snapshot counted of the
    delegations to it (section 9.12)."""
    state = weighing(MILLION, MILLION, 800_000, 1_400_000)
    state["delegations"][validator(3)] = {"validator": validator(2), "amount": 200_000,
                                          "tranches": [{"level": 0, "amount": 200_000}]}
    state["constants"].update(world.SHORT)
    state["consensus_set"][2]["stake"] += 200_000
    state["total_supply"] = kern_state.held(state)
    kern_state.check("state", state, NETWORK)
    after = voted(state, 0, 1, 2)
    assert after["emergency"]["exit_level"] == FIRST + 1 + DELAY
    stakes = [entry["stake"] for entry in state["validators"]]
    assert 3 * sum(stakes[:3]) <= 2 * sum(stakes)


def test_an_exit_never_starts_in_the_block_of_its_votes():
    """Its delay is one level at least: the level it would write otherwise
    would be over at the next block, and the emergency would not end."""
    for delay, answer in ((0, "out_of_range"), (1, None)):
        state = in_emergency()
        state["constants"]["exit_delay_blocks"] = delay
        for check in (kern_state.check, sch.check):
            try:
                check("state", state, NETWORK)
                assert answer is None
            except (schemas.Refused, sch.Refused) as refusal:
                assert (refusal.rule, refusal.where) == (answer, "constants.exit_delay_blocks")
    voting = voted(state, 0, 1, 2)
    assert voting["emergency"]["exit_level"] == FIRST + 2
    assert well_formed(step(voting))["regimes"][-1] == {"regime": "exit", "level": FIRST + 2, "crisis": 1}


def test_the_level_of_the_exit_stays_whatever_the_weights_become():
    state = voted(weighing(MILLION, MILLION, MILLION, 1_400_000), 0, 1, 2)
    after = well_formed(step(state, (), (fault(2, FIRST + 1),)))
    assert after["emergency"]["exit_level"] == state["emergency"]["exit_level"]
    assert not transition.two_thirds(after, after["emergency"]["exit_votes"])


def test_no_exit_starts_above_the_last_level_there_is():
    for over in (0, 1):
        state = in_emergency()
        state["level"] = 2**63 - 2 - DELAY + over
        block = world.formed(state, (), tuple(vote(number) for number in range(3)), timestamp=chain_v1.MOMENT)
        after = transition.transition(NETWORK, state, block)
        assert after["valid"] and len(after["state"]["emergency"]["exit_votes"]) == 3
        assert after["state"]["emergency"].get("exit_level") == (None if over else 2**63 - 1)


# ---------------------------------------------------------------------------
# The vectors: the member `votes` of the member `exit` of the vectors of the profile
# ---------------------------------------------------------------------------

VOTES = world.VECTORS["exit"]["votes"]


def test_the_vectors_name_the_rules_of_the_exit():
    network = bytes.fromhex(world.VECTORS["network_id"])
    assert (VOTES["exit_rules"], VOTES["fingerprint"]) == (continuity.EXIT_RULES, continuity.exit_fingerprint(network))


@pytest.mark.parametrize("case", VOTES["cases"], ids=[case["why"] for case in VOTES["cases"]])
def test_each_vote_of_the_vectors_breaks_the_rule_they_name(case):
    network = bytes.fromhex(world.VECTORS["network_id"])
    emergency.check("exit vote", case["vote"], network)
    state = {**VOTES["state"], **{name: case[name] for name in ("regimes", "schemes", "keys") if name in case}}
    record = {**VOTES["record"], **case.get("record", {})}
    assert emergency.exit_vote_rule(network, state, record, case["vote"], case["level"]) == case["rule"]


def test_every_rule_of_a_vote_is_named_by_a_case():
    assert {case["rule"] for case in VOTES["cases"]} == {None, *emergency.EXIT_VOTE_RULES}


@pytest.mark.parametrize("case", VOTES["counts"], ids=[case["why"] for case in VOTES["counts"]])
def test_each_count_of_the_vectors_gives_the_level_of_the_exit(case):
    record = {**VOTES["record"], **{name: case[name] for name in ("exit_votes", "exit_level") if name in case}}
    state = {name: case[name] for name in ("level", "constants", "consensus_set")}
    transition._count_exit_votes({**state, "emergency": record})
    assert record.get("exit_level") == case["starts"]


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------

PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")
SECTION = PAGE[PAGE.index("\n### 9.37 "):PAGE.index("\n### 9.38 ")]


def test_section_9_37_names_the_rules_of_a_vote_in_the_order_of_the_code():
    named = [line[3:].partition("`")[0] for line in SECTION.splitlines() if line.startswith("- `")]
    assert tuple(named) == emergency.EXIT_VOTE_RULES == tuple(_returned(emergency.exit_vote_rule))
    # The names that are its own are those of no rule of another object.
    own = set(emergency.EXIT_VOTE_RULES) - set(emergency.RULES)
    assert own == {"no_emergency_key", "not_these_rules", "voted_already", "wrong_exit_signature"}


def test_section_9_37_says_what_the_module_does():
    said = " ".join(SECTION.split())
    for sentence in (
            "**Nothing withdraws a vote for the exit.** No object does, and a validator does not vote twice in a "
            "crisis.",
            "two thirds exactly are not enough", "The order of the objects of a block changes nothing in it.",
            "The exit starts `exit_delay_blocks` levels after the block where the votes pass",
            "86,400 levels are 1 day at one second for each, 5 days at five seconds, 10 days at ten and 15 days at "
            "fifteen", "**No weight moves at the exit.** That block is of the exit: when its level is a boundary, it "
            "takes the snapshot of the weights as a block of normal operation does",
            "A client that does not hold that fingerprint refuses the first block that carries a vote for it, and "
            "stops there, before the exit is decided. It is to be updated before the validators vote.",
            "not that its signer read that text, nor that its client does what the text says",
            "A backup seed that is stolen gives its thief the vote of its validator, and no pair takes that vote back.",
            "the vote of a validator goes before the pair that silences it: after it, the vote is refused"):
        assert sentence in said, sentence
    assert f"{(1_048_576 // emergency.LONGEST['exit vote'])} of them in 1,048,576 bytes" in said
    constants = PAGE[PAGE.index("\n#### Constants\n"):PAGE.index("\n#### Regime\n")]
    assert "is 86,400 levels at least, until the times it leaves are measured" in constants
