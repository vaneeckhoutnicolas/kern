# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The history of the regimes and the status of the schemes, in a state.

docs/api-stability.md, sections 9.12, 9.14 and 9.34, says what a state
keeps of the regimes a network goes through, normal operation, an
emergency and the exit from it, which signature counts in which, and which
passages there are between them. kern.continuity reads that history,
kern.state holds its rules, and kern.transition asks both which key signs.

No node of this version conducts an emergency: it judges the objects of one
that a block of every day carries, and makes none.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import continuity_reference as cr
import schema_reference as sch
import schema_vectors as sv
from emergency_world import (NETWORK, VECTORS, at_level, backup_seed, declared, departed, first_state, formed, genesis,
                             hybrid, included, record, validator)
from kern import continuity, keys, schemas, transition
from kern import state as kern_state
from kern.schemas import Refused
from test_emergency_hybrid import block_by, certificate_of, header_by, parent_at, sent_by, vote_by

PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")
BLOCK = hashlib.sha3_384(b"kern tests: a first emergency block").hexdigest()
DEPARTURE, EXIT = 60, 80                        # where the history of these tests starts its emergency and its exit


def in_regime(regime: str, level: int = 100) -> dict:
    """The first state of the network at a level, in a regime: its history
    and the status of its schemes, and nothing else changed."""
    state = at_level(level)
    if regime != "normal":
        state["regimes"].append({"regime": "emergency", "level": DEPARTURE, "crisis": 1, "first_block": BLOCK})
        state["schemes"] = [{"scheme": 1, "status": "retired", "retired_at": DEPARTURE},
                            {"scheme": 2, "status": "active"}, {"scheme": 3, "status": "active"}]
    if regime == "exit":
        state["regimes"].append({"regime": "exit", "level": EXIT, "crisis": 1})
    return state


def said(state: dict, schema: str = "state") -> tuple:
    """What the module says of an object, and that the reference says the same."""
    try:
        kern_state.check(schema, state, NETWORK)
        mine = ("accepted", "")
    except Refused as refusal:
        mine = (refusal.rule, refusal.where)
    try:
        sch.check(schema, state, NETWORK)
        theirs = ("accepted", "")
    except sch.Refused as refusal:
        theirs = (refusal.rule, refusal.where)
    assert mine == theirs
    return mine


# ---------------------------------------------------------------------------
# The history and the statuses, in a state
# ---------------------------------------------------------------------------

def test_a_genesis_holds_one_normal_regime_and_the_status_of_three_schemes():
    state = first_state()
    assert state.get("regimes") == [{"regime": "normal", "level": 0, "crisis": 0}] == continuity.first_regimes()
    assert state["schemes"] == [{"scheme": 1, "status": "active"}, {"scheme": 2, "status": "emergency_only"},
                                {"scheme": 3, "status": "emergency_only"}] == continuity.first_schemes()
    whole = genesis()
    assert said(whole, "genesis") == ("accepted", "")
    for member in ("regimes", "schemes"):
        without = {**whole, "state": {name: item for name, item in whole["state"].items() if name != member}}
        assert said(without, "genesis") == ("missing_field", f"state.{member}")
    # A genesis that has already gone through a crisis is none, though its state would be one.
    later = {**whole, "state": {**in_regime("exit", 0)}}
    later["state"]["regimes"] = [{"regime": "normal", "level": 0, "crisis": 0},
                                 {"regime": "normal", "level": 0, "crisis": 0}]
    assert said(later, "genesis")[0] == "inconsistent"


@pytest.mark.parametrize("regime", ["normal", "emergency", "exit"])
def test_a_state_holds_the_history_of_its_regimes(regime):
    state = in_regime(regime)
    state["emergency"]["crisis"] = 1
    assert said(state) == ("accepted", "")
    assert continuity.regime_at(state, 100) == regime
    assert [continuity.regime_at(state, level) for level in (0, DEPARTURE - 1)] == ["normal", "normal"]
    if regime != "normal":
        assert [continuity.regime_at(state, level) for level in (DEPARTURE, EXIT - 1)] == ["emergency", "emergency"]
        assert continuity.regime_at(state, EXIT) == regime
    assert continuity.departures(state) == ([] if regime == "normal" else [DEPARTURE])
    assert continuity.in_emergency(state) == (regime != "normal")


def test_a_history_that_goes_back_is_refused():
    state = in_regime("exit")
    normal, emergency, leaving = state["regimes"]
    wrong = {
        "an emergency with no normal regime before it": [emergency],
        "an emergency after the exit from it": [normal, emergency, leaving, {**emergency, "level": 90}],
        "an emergency after another": [normal, emergency, {**emergency, "level": 90, "crisis": 2}],
        "a normal regime after an emergency": [normal, emergency, {"regime": "normal", "level": 90, "crisis": 1}],
        "an exit with no emergency": [normal, leaving],
        "a level that does not grow": [normal, emergency, {**leaving, "level": DEPARTURE}],
        "a level that goes back": [normal, emergency, {**leaving, "level": DEPARTURE - 1}],
        "a level above the one of the state": [normal, emergency, {**leaving, "level": 101}],
        "a crisis skipped": [normal, {**emergency, "crisis": 2}],
        "an exit of another crisis": [normal, emergency, {**leaving, "crisis": 2}],
        "a normal regime of level 1": [{**normal, "level": 1}, emergency, leaving],
        "a normal regime of a crisis": [{**normal, "crisis": 1}, emergency, leaving],
        "a first block that is not named": [normal, {"regime": "emergency", "level": DEPARTURE, "crisis": 1}, leaving],
        "an exit that names a first block": [normal, emergency, {**leaving, "first_block": BLOCK}],
    }
    assert said(state) == ("accepted", "")
    for why, history in wrong.items():
        answer = said({**state, "regimes": history})
        assert answer[0] == "inconsistent" and answer[1].startswith("regimes"), (why, answer)
    # The block of the level after the first one names it: at the level of the departure, no state can.
    first = {**in_regime("emergency"), "level": DEPARTURE}
    assert said(first) == ("inconsistent", "regimes.1.first_block")
    del first["regimes"][1]["first_block"]
    assert said(first) == ("accepted", "")


def test_the_history_has_a_bound():
    assert continuity.LIMITS == {"regimes": 3_073} and 3_073 == 1 + 3 * 1_024
    assert sch.LIMITS_OF_CONTINUITY == continuity.LIMITS
    state = at_level(10_000)
    entry = {"regime": "normal", "level": 0, "crisis": 0}
    assert said({**state, "regimes": 3_074 * [entry]}) == ("out_of_range", "regimes")
    assert said({**state, "regimes": []}) == ("out_of_range", "regimes")
    assert said({**state, "regimes": 3_073 * [entry]}) == ("inconsistent", "regimes.1")


def test_a_retired_scheme_never_comes_back():
    state = in_regime("exit")
    one, two, three = state["schemes"]
    wrong = {
        "scheme 1 active again": [{"scheme": 1, "status": "active"}, two, three],
        "scheme 1 kept for an emergency": [{"scheme": 1, "status": "emergency_only"}, two, three],
        "scheme 1 retired at another level": [{**one, "retired_at": DEPARTURE + 1}, two, three],
        "scheme 2 retired": [one, {"scheme": 2, "status": "retired", "retired_at": DEPARTURE}, three],
        "scheme 3 for an emergency only": [one, two, {"scheme": 3, "status": "emergency_only"}],
        "the schemes in another order": [two, one, three],
        "a scheme twice": [one, two, two],
    }
    for why, schemes in wrong.items():
        answer = said({**state, "schemes": schemes})
        assert answer[0] == "inconsistent" and answer[1].startswith("schemes"), (why, answer)
    for schemes in ([one, two], [one, two, three, {"scheme": 4, "status": "active"}]):
        assert said({**state, "schemes": schemes}) == ("out_of_range", "schemes")
    assert said({**state, "schemes": [{"scheme": 1, "status": "retired"}, two, three]}) == (
        "inconsistent", "schemes.0")
    calm = in_regime("normal")
    assert said({**calm, "schemes": state["schemes"]})[0] == "inconsistent"
    # The status of a scheme at a level: retired from the level of its retirement on, and before it what it was.
    assert [continuity.scheme_status(state, 1, level) for level in (0, DEPARTURE - 1, DEPARTURE, 10**9)] == [
        "active", "active", "retired", "retired"]
    for scheme in (2, 3):
        assert [continuity.scheme_status(state, scheme, level) for level in (0, DEPARTURE - 1, DEPARTURE, 10**9)] == [
            "emergency_only", "emergency_only", "active", "active"]
        assert continuity.scheme_status(calm, scheme, 10**9) == "emergency_only"
    assert continuity.scheme_status(calm, 1, 10**9) == "active" and continuity.scheme_status(calm, 4, 0) is None


def test_the_record_of_an_emergency_is_of_the_crisis_the_history_says():
    calm, crisis = in_regime("normal"), in_regime("emergency")
    assert said(calm) == ("accepted", "") == said(crisis) and calm["emergency"]["crisis"] == 1
    for state in (calm, crisis):
        state["emergency"]["crisis"] = 2
        assert said(state) == ("inconsistent", "emergency.crisis")


def test_the_registry_holds_keys_of_the_schemes_that_sign():
    """A key of scheme 1 is recorded up to the level of the departure, that
    of a rotation in the block before it, and a key of scheme 2 or 3 above
    that level: scheme 3 for a validator, scheme 2 for any other address."""
    state, holder = in_regime("exit"), validator(0)
    key = keys.emergency_public_key(backup_seed(0), NETWORK, 3)
    first = state["keys"][holder][0]

    def with_entry(level: int, text: str, **more) -> tuple:
        changed = {**state, "keys": {**state["keys"], holder: [first, {"from": level, "public_key": text, **more}]}}
        return said(changed)

    third, second = keys.emergency_key_text(3, key), keys.emergency_key_text(2, key)
    assert with_entry(DEPARTURE + 1, third) == ("accepted", "") == with_entry(90, third)
    assert with_entry(DEPARTURE, third) == ("inconsistent", f"keys.{holder}.1")
    assert with_entry(DEPARTURE + 1, second) == ("inconsistent", f"keys.{holder}.1")
    everyday = keys.public_key_text(bytes([7]) * keys.PUBLIC_KEY_BYTES)
    backup = keys.backup_key_text(bytes([9]) * 48)
    assert with_entry(DEPARTURE, everyday, backup_key=backup) == ("accepted", "")
    assert with_entry(DEPARTURE + 1, everyday, backup_key=backup) == ("inconsistent", f"keys.{holder}.1")
    calm = in_regime("normal")
    calm["keys"][holder].append({"from": 90, "public_key": third})
    assert said(calm) == ("inconsistent", f"keys.{holder}.1")


# ---------------------------------------------------------------------------
# Which signature counts in which regime
# ---------------------------------------------------------------------------

def funded(level: int) -> dict:
    """The first state at a level, each validator holding what pays the fees of what it sends."""
    state = at_level(level)
    for number in range(4):
        state["balances"][validator(number)] = chain_v1.FUNDS
    state["total_supply"] += 4 * chain_v1.FUNDS
    return state


def with_hash_keys(state: dict, level: int, *numbers: int) -> dict:
    """A state whose registry holds, from a level, the emergency key of scheme 3 of each validator given."""
    registry = {holder: list(entries) for holder, entries in state["keys"].items()}
    for number in numbers:
        key = keys.emergency_public_key(backup_seed(number), NETWORK, 3)
        registry[validator(number)].append({"from": level, "public_key": keys.emergency_key_text(3, key)})
    return {**state, "keys": registry}


def by_hash_key(tx: dict, number: int, scheme: int = 3) -> dict:
    """The same transaction, signed by an emergency key of a validator."""
    unsigned = {name: item for name, item in tx.items() if name != "signature"}
    made = keys.EmergencyKey(backup_seed(number), NETWORK, scheme).sign(schemas.signed_transaction(unsigned), "kern.tx",
                                                                        deterministic=True)
    return {**unsigned, "signature": keys.hash_signature_text(scheme, made)}


def applied(state: dict, *transactions: dict) -> tuple:
    """What a block of the next level with these transactions does: the
    rule that makes it invalid and where, or the positions that fail."""
    result = transition.transition(NETWORK, state, formed(state, transactions))
    return ("valid", result["failed"]) if result["valid"] else (result["rule"], result.get("at"))


def by_its_key(state: dict, tx: dict) -> tuple:
    """What such a block does when nobody looks at its form: the rules of
    the keys alone. A signature of a scheme that signs nothing in the
    regime of the block is refused twice, by the form that this regime
    gives its blocks, and by these rules, which votes and headers have too."""
    with mock.patch.object(transition, "_form", lambda *given: None):
        return applied(state, tx)


def test_a_signature_of_scheme_1_counts_for_nothing_from_the_level_of_its_retirement():
    """The emergency starts at level 31: the block of that level is the
    first that no hybrid signature authorizes anything in."""
    calm, parent = funded(30), parent_at(30)
    tx = sent_by(1, "transfer", 0, recipient=validator(3), amount=1)
    header = header_by(calm, parent, 1)
    vote = vote_by(1, 31, 0, "ab" * 48)
    certificate = certificate_of({"header": header}, (0, 1, 2, 3))
    assert applied(calm, tx) == ("valid", [])
    assert transition.header_rule(NETWORK, calm, parent, header) is None is transition.vote_rule(NETWORK, calm, vote)
    assert transition.certificate_rule(NETWORK, calm, certificate) is None
    # The same objects of level 31, once the history starts an emergency there.
    gone = departed(calm, 31)
    assert applied(gone, tx) == ("bad_signature", 0) and by_its_key(gone, tx) == ("wrong_signature", 0)
    assert transition.header_rule(NETWORK, gone, parent, header) == "wrong_header_signature"
    assert transition.vote_rule(NETWORK, gone, vote) == "wrong_message_signature"
    assert transition.certificate_rule(NETWORK, gone, certificate) == "wrong_message_signature"
    # One level later the scheme signs still at level 31, and no more at level 32.
    assert applied(departed(calm, 32), tx) == ("valid", [])
    # The first transaction of an account, signed by the hybrid key it carries, is one of scheme 1 as well.
    pair = hybrid(9)
    state = {**calm, "balances": {**calm["balances"], pair.address: chain_v1.FUNDS},
             "total_supply": calm["total_supply"] + chain_v1.FUNDS}
    first = chain_v1.sent(pair, "transfer", 0, recipient=validator(3), amount=1, **chain_v1.carried(pair))
    assert applied(state, first) == ("valid", [])
    assert applied(departed(state, 31), first) == ("bad_signature", 0)
    assert by_its_key(departed(state, 31), first) == ("wrong_signature", 0)


def test_a_rollup_batch_counts_under_the_rule_of_every_signature():
    """Section 9.20: no transaction carries a batch, and the function that
    answers for one reads the key `signing_key` gives, the status of its
    scheme and the declarations with it."""
    unsigned = {**next(record["object"] for record in VECTORS["objects"] if record["domain"] == "kern.batch"),
                "sequencer": validator(1)}
    batch = {**unsigned, "signature": keys.signature_text(hybrid(1).sign(schemas.signed_batch(unsigned), "kern.batch"))}
    schemas.check("rollup batch", batch, NETWORK)
    calm = at_level(30)

    def counts(state: dict, level: int = 31, changed: dict = batch, network: bytes = NETWORK) -> bool:
        return transition.batch_signed(network, state, changed, level)

    assert counts(calm) and not counts(calm, network=bytes(32))
    assert not counts(calm, changed={**batch, "batch_index": batch["batch_index"] + 1})
    # Of another sequencer, or of an address the registry does not hold.
    assert not counts(calm, changed={**batch, "sequencer": validator(2)})
    assert not counts(calm, changed={**batch, "sequencer": chain_v1.address("nobody", NETWORK)})
    # From the level of the first emergency block on, its scheme is retired; the level before, it signs still.
    gone = departed(calm, 31)
    assert not counts(gone) and counts(gone, 30)
    # A key built on hash functions verifies no batch, though it signs for that validator then.
    keyed = with_hash_keys(gone, 31, 1)
    assert transition.signing_key(keyed, validator(1), 31)[0] == 3 and not counts(keyed)
    # While a declaration of the sequencer stands, from the level after the block that includes it.
    held = {**calm, "emergency": record(declarations={validator(1): [included(declared(1), 30)]})}
    assert counts(held, 30) and not counts(held)


def test_a_key_of_scheme_3_signs_for_a_validator_from_the_departure_on():
    tx = by_hash_key(sent_by(1, "transfer", 0, recipient=validator(3), amount=1), 1)
    gone = with_hash_keys(departed(funded(30), 31), 31, 1)
    assert applied(gone, tx) == ("valid", [])
    # The hybrid key it replaced signs nothing more, and the key of another scheme or of another validator neither.
    unsigned = {name: item for name, item in tx.items() if name != "signature"}
    hybrid_one = sent_by(1, "transfer", 0, recipient=validator(3), amount=1)
    assert applied(gone, hybrid_one) == ("bad_signature", 0) and by_its_key(gone, hybrid_one) == ("wrong_signature", 0)
    assert applied(gone, by_hash_key(unsigned, 1, 2)) == ("wrong_signature", 0)
    assert applied(gone, by_hash_key(unsigned, 0)) == ("wrong_signature", 0)
    # In normal operation a key of scheme 3 signs nothing, though a registry held it.
    assert applied(with_hash_keys(funded(30), 31, 1), tx) == ("bad_signature", 0)
    assert by_its_key(with_hash_keys(funded(30), 31, 1), tx) == ("wrong_signature", 0)
    # An address that is no validator signs with scheme 2 alone.
    holder = validator(1)
    others = [entry for entry in gone["validators"] if entry["address"] != holder]
    no_validator = {**gone, "validators": others,
                    "consensus_set": [entry for entry in gone["consensus_set"] if entry["address"] != holder]}
    assert applied(no_validator, tx) == ("wrong_signature", 0)


def test_a_vote_of_a_retired_scheme_founds_no_sanction():
    """Two hybrid votes for two blocks of level 30 are a fault, and a
    report of them slashes. Once scheme 1 is retired they are votes that
    anyone may have made: the report fails, though the key of their level
    verifies them."""
    calm = funded(30)
    votes = {"msg_a": vote_by(1, 30, 0, "11" * 48), "msg_b": vote_by(1, 30, 0, "22" * 48)}
    report = sent_by(0, "slash_consensus_equivocation", 0, params=votes)
    assert applied(calm, report) == ("valid", [])
    gone = with_hash_keys(departed(calm, 31), 31, 0)
    assert applied(gone, by_hash_key(report, 0)) == ("valid", [0])


def test_a_rotation_goes_to_no_retired_scheme():
    """The second signature of a rotation is by its new key: one of scheme
    1 counts for nothing once that scheme is retired, whoever signs the
    first. A block of an emergency holds no rotation (section 9.36): the
    network has left the one of these blocks."""
    calm = funded(30)
    rotation = chain_v1.rotation(hybrid(1), 0, hybrid(8))
    rotation = {**{name: item for name, item in rotation.items() if name != "second_signature"},
                "sender": validator(1)}
    unsigned = {name: item for name, item in rotation.items() if name != "signature"}
    rotation = {**unsigned, "signature": schemas.sign_transaction(hybrid(1), unsigned),
                "second_signature": schemas.sign_transaction(hybrid(8), unsigned, "kern.rotate")}
    assert applied(calm, rotation) == ("valid", [])
    gone = with_hash_keys(departed(calm, 25), 26, 1)
    gone["regimes"].append({"regime": "exit", "level": 30, "crisis": 1})
    signed = {**by_hash_key({**unsigned}, 1), "second_signature": rotation["second_signature"]}
    assert applied(gone, signed) == ("bad_key", 0) and by_its_key(gone, signed) == ("wrong_signature", 0)


class _Asked(transition.Verifier):
    """This module's verifier, which keeps the keys it is given for the transactions."""

    def __init__(self) -> None:
        self.keys: list = []

    def transaction(self, network_id, key, tx) -> bool:
        self.keys.append(key)
        return super().transaction(network_id, key, tx)


def test_a_signature_of_another_scheme_than_the_key_is_given_no_key_to_verify_with():
    """Schemes 2 and 3 have keys of one length, and the text of a signature
    names its scheme: it is compared with that of the key of the registry
    before anything is verified, so that a key of scheme 3 is never read
    as one of scheme 2."""
    calm, tx = funded(30), sent_by(1, "transfer", 0, recipient=validator(3), amount=1)
    gone, key = with_hash_keys(departed(calm, 31), 31, 1), keys.emergency_public_key(backup_seed(1), NETWORK, 3)
    for signed, given, rule in ((by_hash_key(tx, 1), key, None), (by_hash_key(tx, 1, 2), None, "wrong_signature"),
                                (tx, None, "wrong_signature")):
        verifier = _Asked()
        with mock.patch.object(transition, "_form", lambda *given: None):               # the rules of the keys alone
            said = transition.transition_verified_by(verifier, NETWORK, gone, formed(gone, (signed,)))
        assert said.get("rule") == rule
        assert verifier.keys == [given]


def test_the_vectors_say_which_key_signs_at_a_level():
    signing = VECTORS["exit"]["signing"]
    assert len(signing["cases"]) == 26 and {case["key"] is None for case in signing["cases"]} == {True, False}
    for case in signing["cases"]:
        given = {name: case[name] for name in ("regimes", "schemes", "keys", "emergency") if name in case}
        key = transition.signing_key({**signing["state"], **given}, case["holder"], case["level"],
                                     case.get("authorizes_at"), case.get("lifted", False))
        assert (None if key is None else keys.SCHEMES[key[0]].key_prefix) == case["key"], case["why"]


# ---------------------------------------------------------------------------
# The closed table of the passages (section 9.34)
# ---------------------------------------------------------------------------

PART = PAGE[PAGE.index("\n### 9.34 "):PAGE.index("\n## Reference")]
HISTORY = [{"regime": "normal", "level": 0, "crisis": 0},
           {"regime": "emergency", "level": 60, "crisis": 1, "first_block": BLOCK},
           {"regime": "exit", "level": 80, "crisis": 1}, {"regime": "normal", "level": 90, "crisis": 1},
           {"regime": "emergency", "level": 95, "crisis": 2, "first_block": BLOCK}]


def after(passages: int) -> dict:
    """The state of level 100 after a number of passages: none, a
    departure, an exit, a normal regime, a second departure."""
    state = at_level(100)
    if passages:
        state = {**departed(state, 60), "regimes": HISTORY[:passages + 1]}
    return state


def asks(state: dict, regime: str, authority: str | None, **more) -> tuple:
    """What the guard answers: the name of the line, or the rule that refuses."""
    line, rule = continuity.admissible(state, {"regime": regime, "authority": authority, **more})
    assert (line is None) != (rule is None)
    return ("line", line.name) if rule is None else ("refused", rule)


def test_the_table_holds_five_passages_and_no_other():
    table = continuity.PASSAGES
    assert [(line.name, line.source, line.target) for line in table] == [
        ("departure", "normal", "emergency"), ("exit", "emergency", "exit"), ("renewal", "exit", "normal"),
        ("replacement", "normal", "normal"), ("later_departure", "normal", "emergency")]
    assert [line.reserved for line in table] == [False, False, True, True, False]
    assert isinstance(table, tuple) and all(isinstance(line, tuple) for line in table)
    # An emergency starts by a final first block and stops by the votes of the exit: no line names anything else.
    assert [line.authority for line in table] == ["final_first_block", "exit_votes", None, None, "final_first_block"]
    # What a line retires is the scheme of every day, never one built on hash functions alone.
    assert [line.retires for line in table] == ["everyday", None, None, "everyday", "everyday"]


def test_the_lines_that_lead_from_each_regime():
    assert asks(after(0), "emergency", "final_first_block", retires=[1]) == ("line", "departure")
    assert asks(after(1), "exit", "exit_votes") == ("line", "exit")
    assert asks(after(3), "emergency", "final_first_block", retires=[]) == ("line", "later_departure")
    assert asks(after(2), "normal", None) == ("refused", "reserved")
    assert asks(after(0), "normal", None) == ("refused", "reserved") == asks(after(3), "normal", None)


@pytest.mark.parametrize("why, passages, asked, rule", [
    ("the regime before, from an emergency", 1, {"regime": "normal", "authority": "exit_votes"}, "not_in_the_table"),
    ("the emergency of the same crisis, from its exit", 2, {"regime": "emergency", "authority": "final_first_block"},
     "not_in_the_table"),
    ("scheme 1 active again, from an exit", 2, {"regime": "normal", "authority": None, "activates": [1]},
     "retired_scheme"),
    ("scheme 1 active again, in an emergency", 1, {"regime": "exit", "authority": "exit_votes", "activates": [1]},
     "retired_scheme"),
    ("a second first block in one crisis", 1, {"regime": "emergency", "authority": "final_first_block"},
     "not_in_the_table"),
    ("an emergency that a vote of the governance starts", 0, {"regime": "emergency", "authority": "governance"},
     "not_in_the_table"),
    ("an emergency that a vote of the governance stops", 1, {"regime": "exit", "authority": "governance"},
     "not_in_the_table"),
    ("a scheme retired by signatures of that scheme", 0, {"regime": "normal", "authority": "everyday_signatures",
                                                          "retires": [1]}, "not_in_the_table"),
    ("two families again, by the votes of the exit", 2, {"regime": "normal", "authority": "exit_votes"},
     "not_in_the_table"),
    ("two families again, on a chain that may not be rearmed", 2, {"regime": "normal", "authority": None}, "reserved"),
    ("a scheme built on hash functions retired", 2, {"regime": "emergency", "authority": "final_first_block",
                                                     "retires": [2]}, "not_in_the_table"),
    ("a scheme built on hash functions retired in a departure", 0,
     {"regime": "emergency", "authority": "final_first_block", "retires": [3]}, "not_in_the_table"),
    ("the exit, before any emergency", 0, {"regime": "exit", "authority": "exit_votes"}, "not_in_the_table"),
    ("a regime of no name", 0, {"regime": "paused", "authority": None}, "not_in_the_table")])
def test_a_passage_the_table_does_not_hold_is_refused(why, passages, asked, rule):
    assert continuity.admissible(after(passages), asked) == (None, rule), why


def test_a_history_that_is_full_admits_no_passage():
    state = after(0)
    full = [{"regime": ("normal", "emergency", "exit")[i % 3], "level": i, "crisis": (i + 2) // 3}
            for i in range(continuity.LIMITS["regimes"])]
    assert full[-1] == {"regime": "normal", "level": 3_072, "crisis": 1_024}
    asked = {"regime": "emergency", "authority": "final_first_block"}
    assert continuity.admissible({**state, "regimes": full}, asked) == (None, "history_full")
    line, rule = continuity.admissible({**state, "regimes": full[:-3]}, asked)
    assert rule is None and line.name == "later_departure"


def test_no_passage_gives_back_what_a_crisis_took():
    """The two lines that are no passage: a declaration is withdrawn before
    a first block is final and never after, and the weight of the
    validators that stay mute comes back by none."""
    assert set(continuity.NO_PASSAGE) == {"withdrawal", "quorum"}
    assert [continuity.in_emergency(after(passages)) for passages in range(5)] == [False, True, True, False, True]


def test_the_page_the_module_and_the_reference_hold_one_table():
    rows = [tuple(cell.strip() for cell in line.strip().strip("|").split("|"))
            for line in PART.splitlines() if line.startswith("| `")]
    named = {"final_first_block": "`final_first_block`", "exit_votes": "`exit_votes`", None: "reserved"}
    assert [row[:4] for row in rows if len(row) == 6] == [
        (f"`{line.name}`", f"`{line.source}`", f"`{line.target}`", named[line.authority])
        for line in continuity.PASSAGES]
    assert [tuple(line) for line in continuity.PASSAGES] == [tuple(line) for line in cr.PASSAGES]
    assert continuity.RULES == cr.ADMISSION_RULES == ("retired_scheme", "not_in_the_table", "reserved", "history_full")
    said = " ".join(PART.split())
    for rule, sentence in cr.ADMISSION_SENTENCES.items():
        assert f"- `{rule}`: {sentence}" in said, rule
    for sentence in continuity.NO_PASSAGE.values():
        assert f"- {sentence}" in said, sentence


def test_the_vectors_hold_a_passage_for_each_line_and_each_refusal():
    lines, rules, objects = set(), set(), sv.Vectors(NETWORK)
    file = json.loads(sv.FILE.read_text(encoding="utf-8"))
    for record in file["accepted"]:
        if record["name"] in {case["from"] for case in file.get("passages", ())}:
            objects.objects[record["name"]] = objects.expand(record["object"])
    assert len(file.get("passages", ())) == 19
    for case in file["passages"]:
        state = objects.objects[case["from"]]
        if "cycles" in case:
            state = {**state, "regimes": cr.cycles(case["cycles"])}
        line, rule = continuity.admissible(state, case["asks"])
        assert (None if line is None else line.name, rule) == (case["line"], case["rule"]), case["why"]
        lines.add(case["line"])
        rules.add(case["rule"])
    assert lines == {None, "departure", "exit", "later_departure"} and rules == {None, *continuity.RULES}
