# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The blocks of an emergency after the first, in kern.emergency and
kern.transition.

docs/api-stability.md, section 9.33, gives the transactions that a key of
an emergency signs, their witness leaves and the body of a block of an
emergency, and section 9.36 what such a block does to the state. These
tests hold both to the page, on the network of tests/emergency_world.py.

No node of this version builds, sends or takes a block of an emergency.
"""

from __future__ import annotations

import functools
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import schema_reference as sch
from emergency_world import (NETWORK, SHORT, at_level, backup_public_key, backup_seed, declared, formed, hybrid,
                             included, record, rotated_since, validator, withdrawn)
from kern import continuity, emergency, keys, schemas, transition
from kern import state as kern_state
from kern.schemas import Refused
from test_departure import naming
from test_emergency_hybrid import sent_by
from test_emergency_instance import P_LEVEL, first_block
from test_regimes import by_hash_key

ZEROS = {scheme: keys.hash_signature_text(scheme, bytes(length)) for scheme, length in
         keys.HASH_SIGNATURE_BYTES.items()}
SCHEMA = "emergency transaction"


def refused(schema: str, value) -> tuple[str, str]:
    with pytest.raises(Refused) as caught:
        emergency.check(schema, value, NETWORK)
    return caught.value.rule, caught.value.where


def filled(tx: dict, scheme: int = 3, **more) -> dict:
    """A transaction with a signature of zero bytes of a scheme."""
    return {**tx, "signature": ZEROS[scheme], **more}


def rotation(scheme: int, new: int, first: int | None = None, second: int | None = None) -> dict:
    """A `rotate_key` whose new public key is of scheme `new`, with two
    signatures of zero bytes of the schemes given, `scheme` by default, and
    that of its new backup key when it is of a validator (section 9.38)."""
    written = keys.emergency_key_text(new, keys.emergency_public_key(backup_seed(9), NETWORK, new))
    params = {"new_public_key": written, "new_backup_key": keys.backup_key_text(backup_public_key(backup_seed(9)))}
    return filled(sent_by(1, "rotate_key", 0, params=params), first or scheme,
                  second_signature=ZEROS[second or scheme], **({"backup_signature": ZEROS[2]} if new == 3 else {}))


# ---------------------------------------------------------------------------
# The form of a transaction, and its witness leaf (section 9.33)
# ---------------------------------------------------------------------------

def test_a_transaction_of_an_emergency_is_that_of_normal_operation_with_a_signature_of_scheme_2_or_3():
    tx = sent_by(1, "transfer", 0, recipient=validator(3), amount=1)
    for scheme in (2, 3):
        emergency.check(SCHEMA, filled(tx, scheme), NETWORK)
        with pytest.raises(Refused):
            schemas.check("transaction", filled(tx, scheme), NETWORK)
    # The hybrid signature of normal operation has no place there, and neither has a member of another kind.
    assert refused(SCHEMA, tx) == ("bad_signature", "signature")
    assert refused(SCHEMA, filled(tx, entry="add")) == ("unknown_field", "entry")
    assert set(emergency.EMERGENCY_KINDS) >= set(schemas.KINDS)
    assert schemas.signed_transaction(filled(tx)) == schemas.signed_transaction(tx)


def test_a_rotation_between_two_keys_built_on_hash_functions_keeps_its_scheme():
    for scheme in (2, 3):
        emergency.check(SCHEMA, rotation(scheme, scheme), NETWORK)
    assert refused(SCHEMA, rotation(2, 3)) == ("inconsistent", "signature")
    assert refused(SCHEMA, rotation(3, 3, second=2)) == ("inconsistent", "second_signature")
    everyday = chain_v1.rotation(hybrid(0), 0, hybrid(8))
    assert refused(SCHEMA, filled(everyday, second_signature=ZEROS[3])) == ("bad_key", "params.new_public_key")
    one = rotation(3, 3)
    del one["second_signature"]
    assert refused(SCHEMA, one) == ("missing_field", "second_signature")


def test_the_witness_leaf_of_a_rotation_holds_its_two_signatures():
    """Bit 1 says that a second signature follows the first, of the same
    parameter set: the leaf has one reading."""
    for scheme, bit in ((2, 4), (3, 8)):
        tx = rotation(scheme, scheme)
        tx.pop("backup_signature", None)                    # tests/test_exit_regime.py holds the leaf with that one
        tx["second_signature"] = keys.hash_signature_text(scheme, b"\x07" * keys.HASH_SIGNATURE_BYTES[scheme])
        first, second = (keys.hash_signature_from_text(scheme, tx[name]) for name in ("signature", "second_signature"))
        assert emergency.emergency_witness_leaf(NETWORK, tx) == keys.H(
            "kern.witness", NETWORK, schemas.transaction_id(NETWORK, tx) + bytes([bit | 2]) + first + second)
    with pytest.raises(ValueError):
        emergency.emergency_witness_leaf(NETWORK, rotation(3, 3, second=2))


# ---------------------------------------------------------------------------
# The body of a block of an emergency (section 9.33)
# ---------------------------------------------------------------------------

def body(transactions: tuple = (), objects: tuple = (), **header) -> dict:
    """A block of an emergency of its form, whose header is signed by zero
    bytes."""
    head = {"version": 1, "level": 32, "payload_round": 0, "timestamp": 1_794_000_200, "parent_hash": "ab" * 48,
            "state_root": "cd" * 48, "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
            "witness_root": emergency.emergency_witness_root(NETWORK, transactions).hex(),
            "draw_salt": "5a" * 16, "proposer": validator(1), "signature": ZEROS[3]}
    carried = {}
    if objects:
        head["emergency_root"] = schemas.emergency_root(NETWORK, objects).hex()
        carried = {"emergency": list(objects)}
    return {"header": {**head, **header}, "transactions": list(transactions), **carried}


def evidence_against(number: int, round_: int = 0) -> dict:
    vote = {"kind": "endorse", "level": 31, "round": round_, "validator": validator(number), "signature": ZEROS[3]}
    return {"kind": "emergency_evidence", "vote_a": {**vote, "block_hash": "11" * 48},
            "vote_b": {**vote, "block_hash": "22" * 48}}


def test_the_body_of_a_block_of_an_emergency():
    tx = filled(sent_by(1, "transfer", 0, recipient=validator(3), amount=1))
    late = declared(3)
    pair = emergency.declaration_pair(backup_public_key(backup_seed(0)), declared(0), declared(0, tag="b"))
    for block in (body(), body((tx,)), body((tx,), (late, pair, evidence_against(1), evidence_against(2)))):
        emergency.check("emergency block", block, NETWORK)
    # It carries no transaction of normal operation, and no withdrawal.
    hybrid = sent_by(1, "transfer", 0, recipient=validator(3), amount=1)
    assert refused("emergency block", {**body((tx,)), "transactions": [hybrid]}) == (
        "bad_signature", "transactions.0.signature")
    gone = {"kind": "withdrawal", "validator": validator(3), "crisis": 1, "sequence": 0, "declaration": late,
            "new_backup_key": keys.backup_key_text(backup_public_key(backup_seed(9))), "signature": ZEROS[3]}
    assert refused("emergency block", {**body((), (late,)), "emergency": [gone]}) == ("bad_text", "emergency.0.kind")
    # One evidence at most against a validator, and the roots are those of what it holds.
    twice = (evidence_against(1), evidence_against(2), evidence_against(1, 1))
    assert refused("emergency block", body((), twice)) == ("inconsistent", "emergency.2")
    assert refused("emergency block", {**body((tx,)), "transactions": []}) == ("inconsistent", "header.txs_root")
    assert refused("emergency block", body((tx,), witness_root="00" * 48)) == ("inconsistent", "header.witness_root")
    assert refused("emergency block", {**body((), (late,)), "emergency": [pair]}) == (
        "inconsistent", "header.emergency_root")


# ---------------------------------------------------------------------------
# What a block of an emergency does to the state (section 9.36)
# ---------------------------------------------------------------------------

FIRST = P_LEVEL + 1                             # the level of the first emergency block
FIRST_HASH = "fb" * 48


@functools.lru_cache(maxsize=None)
def _after_the_first_block(numbers: tuple) -> str:
    state = {**at_level(P_LEVEL), "emergency": record()}
    state["balances"] = {validator(number): chain_v1.FUNDS for number in range(4)}
    state["total_supply"] += 4 * chain_v1.FUNDS
    return json.dumps(transition.departed(state, first_block(numbers)))


def in_emergency(numbers: tuple = (0, 1, 2)) -> dict:
    """The state after the first emergency block of level 21, whose D holds
    the declarations of these validators."""
    return json.loads(_after_the_first_block(numbers))


def step(state: dict, transactions: tuple = (), objects: tuple = ()) -> dict:
    """What the block of the next level does, with its signatures verified."""
    return transition.transition(NETWORK, state, formed(state, transactions, objects, 1, parent_hash=FIRST_HASH))


def well_formed(result: dict) -> dict:
    assert result["valid"], result
    for check in (kern_state.check, sch.check):
        check("state", result["state"], NETWORK)
    assert kern_state.held(result["state"]) == result["state"]["total_supply"]
    return result["state"]


def test_a_hybrid_signature_authorizes_nothing_in_an_emergency():
    state, tx = in_emergency(), sent_by(0, "transfer", 0, recipient=validator(3), amount=5)
    # No form of a block of an emergency has a place for it, and no key of the registry verifies it there.
    assert step(state, (tx,)) == {"valid": False, "rule": "bad_signature", "at": 0}
    assert transition.counted_key(state, validator(0), FIRST + 1, tx["signature"]) is None
    after = well_formed(step(state, (by_hash_key(tx, 0),)))
    assert after["balances"][validator(3)] == state["balances"][validator(3)] + 5
    assert after["nonces"] == {validator(0): 1}
    # A validator that has not declared signs nothing, by any key.
    of_3 = sent_by(3, "transfer", 0, recipient=validator(0), amount=5)
    assert step(state, (of_3,)) == {"valid": False, "rule": "bad_signature", "at": 0}
    assert step(state, (by_hash_key(of_3, 3),)) == {"valid": False, "rule": "wrong_signature", "at": 0}


STOPPED = {
    "delegate_stake": {"amount": 1, "params": {"validator": validator(1)}},
    "undelegate_stake": {},
    "governance_propose": {"params": {"track": "protocol", "salt": 1,
                                      "payload": {"params": {"treasury_share_ppm": 1}}}},
    "governance_vote": {"params": {"track": "protocol", "proposal_id": "ab" * 48, "vote": "yes"}},
    "release_payment": {"params": {"proposal_id": "ab" * 48}},
    "cancel_payment": {"params": {"proposal_id": "ab" * 48}},
}


@pytest.mark.parametrize("kind", [*STOPPED, "rotate_key"])
def test_an_operation_the_emergency_stops_makes_its_block_invalid(kind):
    """Its block is invalid, whoever signs it, and before anything else is
    looked at: no transaction fails for it and pays."""
    tx = rotation(3, 3) if kind == "rotate_key" else filled(sent_by(1, kind, 0, **STOPPED[kind]))
    emergency.check(SCHEMA, tx, NETWORK)
    state = in_emergency()
    good = by_hash_key(sent_by(0, "transfer", 0, recipient=validator(3), amount=5), 0)
    assert step(state, (good, tx)) == {"valid": False, "rule": "not_in_this_regime", "at": 1}
    assert transition.REGIME_RULE == "not_in_this_regime" and kind in transition.STOPPED
    building = transition.begin(NETWORK, state, validator(1), parent_hash=FIRST_HASH)
    assert building.offer(tx) == (transition.EVICTED, "not_in_this_regime")
    # In normal operation and after the exit no kind is refused for the regime.
    calm = {**state, "regimes": state["regimes"][:1]}
    out = {**state, "regimes": [*state["regimes"], {"regime": "exit", "level": FIRST, "crisis": 1}]}
    assert step(calm, (tx,))["rule"] != "not_in_this_regime" != step(out, (tx,))["rule"]


def test_the_kinds_an_emergency_stops_are_named_once():
    assert set(transition.STOPPED) == {*STOPPED, "rotate_key"} and len(transition.STOPPED) == 7
    assert set(transition.STOPPED) < set(schemas.KINDS)


def test_the_block_after_the_first_one_names_it():
    """In the history of the regimes, by the hash of its parent: the
    checkpoint that the crisis after this one reads."""
    state = in_emergency()
    assert "first_block" not in state["regimes"][-1]
    second = well_formed(step(state))
    assert second["regimes"][-1] == {**state["regimes"][-1], "first_block": FIRST_HASH}
    assert step(second)["state"]["regimes"] == second["regimes"]
    # A block that is built is told the hash of its parent there, and nowhere else.
    built = transition.begin(NETWORK, state, validator(1), parent_hash=FIRST_HASH).finish()
    assert built["state"] == second
    with pytest.raises(ValueError):
        transition.begin(NETWORK, state, validator(1))
    transition.begin(NETWORK, second, validator(1))


def test_a_late_declaration_makes_its_validator_sign_from_the_next_level():
    state, late = in_emergency(), declared(3)
    tx = by_hash_key(sent_by(3, "transfer", 0, recipient=validator(0), amount=5), 3)
    assert step(state, (tx,), (late,)) == {"valid": False, "rule": "wrong_signature", "at": 0}
    second = well_formed(step(state, (), (late,)))
    assert second["keys"][validator(3)][-1] == {"from": FIRST + 2, "public_key": late["emergency_key"]}
    assert second["emergency"]["declarations"][validator(3)][0]["level"] == FIRST + 1
    assert emergency.backup_key(second, second["emergency"], validator(3), FIRST + 2) is None
    third = well_formed(step(second, (tx,)))
    assert third["nonces"][validator(3)] == 1
    # It has declared: the same declaration, another one, and that of a validator of D are refused, in that block too.
    for again in (late, declared(3, tag="b"), declared(0)):
        assert step(second, (), (again,)) == {"valid": False, "rule": "declared_already", "object": 0}
        assert step(state, (), (late, again)) == {"valid": False, "rule": "declared_already", "object": 1}


@functools.lru_cache(maxsize=None)
def _late_with_its_withdrawal() -> str:
    """Validator 3 has withdrawn its declaration and declared again with the
    key that its withdrawal names, of seed 8."""
    gone = emergency.withdraw(backup_seed(3), NETWORK, declared(3), backup_public_key(backup_seed(8)),
                              deterministic=True)
    return json.dumps({**declared(3, sequence=1, seed=backup_seed(8)), "withdrawal": gone})


def late_with_its_withdrawal() -> dict:
    return json.loads(_late_with_its_withdrawal())


def without_its_withdrawal(entry: dict) -> dict:
    return {name: value for name, value in entry.items() if name != "withdrawal"}


def before_p(**members) -> dict:
    """The state after a first emergency block whose D holds no declaration
    of validator 3, of which the state after P held these entries."""
    state, kept = in_emergency(), record(**{name: {validator(3): entries} for name, entries in members.items()})
    for name in ("declarations", "withdrawals", "backup_keys"):
        state["emergency"][name].update(kept[name])
    kern_state.check("state", state, NETWORK)
    return state


def test_a_late_declaration_may_join_the_withdrawal_that_names_its_key():
    """As an entry of D does, and judged in the same way: whether the state
    holds the declaration withdrawn or nothing of that validator, it signs
    from the next level on with the key of the new one."""
    entry, holder = late_with_its_withdrawal(), validator(3)
    bare = without_its_withdrawal(entry)
    for state in (in_emergency(), before_p(declarations=[included(declared(3), 12)])):
        assert step(state, (), (bare,)) == {"valid": False, "rule": "wrong_sequence", "object": 0}
        second = well_formed(step(state, (), (entry,)))
        assert second["keys"][holder][-1] == {"from": FIRST + 2, "public_key": entry["emergency_key"]}
        kept = second["emergency"]
        assert [(one["sequence"], one["level"]) for one in kept["withdrawals"][holder]] == [(0, FIRST + 1)]
        assert kept["declarations"][holder][-1] == {"level": FIRST + 1, "declaration": bare,
                                                    "backup_key": entry["withdrawal"]["new_backup_key"]}
        assert emergency.backup_key(second, kept, holder, FIRST + 2) is None
        assert transition.signing_key(second, holder, FIRST + 1) is None
        assert transition.signing_key(second, holder, FIRST + 2)[0] == 3
    # A block before P had included the withdrawal: the declaration alone is taken, and the withdrawal is not again.
    known = before_p(declarations=[included(declared(3), 12)],
                     withdrawals=[withdrawn(0, 15, backup_public_key(backup_seed(8)))])
    assert step(known, (), (entry,)) == {"valid": False, "rule": "withdrawn_already", "object": 0}
    assert well_formed(step(known, (), (bare,)))["keys"][holder][-1]["public_key"] == bare["emergency_key"]


def test_a_validator_declares_late_once_whatever_it_joins():
    """The first one that a block takes closes the door to all the others,
    in that block and after it; and a validator of D has declared."""
    entry, state = late_with_its_withdrawal(), in_emergency()
    given = (declared(3), entry, without_its_withdrawal(entry), declared(3, tag="b"))
    for first in given[:2]:
        second = well_formed(step(state, (), (first,)))
        for again in given:
            assert step(state, (), (first, again)) == {"valid": False, "rule": "declared_already", "object": 1}
            assert step(second, (), (again,)) == {"valid": False, "rule": "declared_already", "object": 0}
    of_d = {**entry, "validator": validator(0)}
    of_d["withdrawal"] = {**entry["withdrawal"], "validator": validator(0), "declaration": declared(0)}
    assert step(state, (), (of_d,)) == {"valid": False, "rule": "declared_already", "object": 0}


def test_what_a_late_declaration_joins_is_judged_by_the_rules_of_a_withdrawal_and_first():
    entry, state = late_with_its_withdrawal(), in_emergency()
    unsigned = {**entry, "withdrawal": {**entry["withdrawal"], "signature": ZEROS[3]}}
    spoiled = {**entry, "signature": ZEROS[2]}
    old = {**entry, "withdrawal": {**entry["withdrawal"], "declaration": {
        **entry["withdrawal"]["declaration"], "signature": ZEROS[2]}}}
    for given, rule in ((unsigned, "wrong_withdrawal_signature"), (spoiled, "wrong_backup_signature"),
                        ({**unsigned, "signature": ZEROS[2]}, "wrong_withdrawal_signature"),
                        (old, "wrong_backup_signature")):
        assert step(state, (), (given,)) == {"valid": False, "rule": rule, "object": 0}
    # After the exit no declaration is taken, with a withdrawal or without it, of a validator of D or not.
    out = {**state, "regimes": [*state["regimes"], {"regime": "exit", "level": FIRST, "crisis": 1}]}
    for given in (entry, declared(3), declared(0)):
        assert step(out, (), (given,)) == {"valid": False, "rule": "after_the_exit", "object": 0}


def test_a_block_of_an_emergency_holds_a_declaration_with_its_withdrawal_and_no_withdrawal_alone():
    entry = late_with_its_withdrawal()
    emergency.check("emergency block", body(objects=(entry,)), NETWORK)
    assert refused("emergency block", body(objects=(entry["withdrawal"],))) == ("bad_text", "emergency.0.kind")
    wrong = {**entry, "withdrawal": {**entry["withdrawal"], "crisis": 2}}
    assert refused("emergency block", body(objects=(wrong,)))[0] == "inconsistent"


def test_a_late_declaration_of_a_validator_that_had_declared_before_p_and_is_not_in_d():
    """The record holds its declaration, and D did not: it signs once a
    block carries that declaration again."""
    state = {**at_level(P_LEVEL), "emergency": record(declarations={validator(3): [included(declared(3), 12)]})}
    gone = transition.departed(state, first_block((0, 1, 2)))
    assert transition.signing_key(gone, validator(3), FIRST + 1) is None
    second = well_formed(step(gone, (), (declared(3),)))
    assert second["emergency"]["declarations"][validator(3)] == gone["emergency"]["declarations"][validator(3)]
    assert transition.signing_key(second, validator(3), FIRST + 2)[0] == 3


def test_a_late_declaration_names_the_key_of_another_validator_and_locks_it_out_of_nothing():
    """Compared with the keys of its own address alone, whether the key it
    copies is in D, or is named by another object of its block."""
    assert well_formed(step(in_emergency(), (), (naming(3, 0),)))["keys"][validator(3)][-1]["public_key"] == (
        declared(0)["emergency_key"])
    state = in_emergency((0, 1))
    first, copied = declared(2), naming(3, 2)
    for given in ((first, copied), (copied, first)):
        second = well_formed(step(state, (), given))
        assert second["keys"][validator(2)][-1] == second["keys"][validator(3)][-1]


def test_a_late_declaration_names_no_key_that_its_validator_has_had():
    """An address has a key once. A validator whose last key is an
    emergency key signs with it, and declares no more; one that has had
    such a key, and whose last one signs nothing, declares with another."""
    state = in_emergency()
    own, entry = json.loads(json.dumps(state)), state["keys"][validator(3)][0]
    own["keys"][validator(3)] = turned = rotated_since(entry, 9, declared(3)["emergency_key"])
    assert step(own, (), (declared(3),)) == {"valid": False, "rule": "declared_already", "object": 0}
    turned.append({"from": 10, "public_key": keys.public_key_text(hybrid(8).public_key),
                   "backup_key": turned[-1]["backup_key"]})
    turned[2]["backup_key"] = keys.backup_key_text(bytes(47) + b"\x01")
    assert step(own, (), (declared(3),)) == {"valid": False, "rule": "known_emergency_key", "object": 0}


def test_a_pair_in_an_emergency_silences_and_takes_at_once():
    """The emergency key of its validator signs nothing any more, in that
    block already, and what the pair takes is burned whole."""
    state = in_emergency()
    pair = emergency.declaration_pair(backup_public_key(backup_seed(0)), declared(0), declared(0, tag="b"))
    tx = by_hash_key(sent_by(0, "transfer", 0, recipient=validator(3), amount=5), 0)
    assert step(state, (tx,), (pair,)) == {"valid": False, "rule": "wrong_signature", "at": 0}
    second = well_formed(step(state, (), (pair,)))
    minted = transition.reward(state, validator(1))["reward"]
    stake = state["validators"][0]["stake"]
    assert second["validators"][0]["stake"] == stake - stake * 30 // 100 == second["consensus_set"][0]["stake"]
    assert second["total_supply"] == state["total_supply"] - stake * 30 // 100 + minted
    assert transition.signing_key(second, validator(0), FIRST + 2) is None
    assert transition.signing_key(second, validator(1), FIRST + 2) is not None


def fault(number: int, level: int = FIRST + 1, crisis: int | None = None) -> dict:
    """The evidence of two endorsements of a validator at one round, for
    two blocks: of a level, or of the instance of a crisis."""
    votes = []
    for hashed in ("11" * 48, "22" * 48):
        place = {"level": level} if crisis is None else {"crisis": crisis}
        vote = {"kind": "endorse", **place, "round": 0, "block_hash": hashed, "validator": validator(number)}
        sign = emergency.sign_emergency_message if crisis is None else emergency.sign_instance_message
        votes.append({**vote, "signature": sign(backup_seed(number), NETWORK, vote, deterministic=True)})
    return emergency.emergency_evidence(*votes)


def test_an_evidence_in_an_emergency_block_bites_at_once_and_burns_its_tenth():
    state = in_emergency()
    state["constants"].update(SHORT)
    holder = validator(2)
    # A delegation that backed the vote answers, and one that stopped weighing before the level of the vote does not.
    state["delegations"][validator(3)] = {"validator": holder, "amount": 100, "tranches": [{"level": 4, "amount": 100}]}
    state["delegation_unbonding"] = [
        {"delegator": validator(0), "validator": holder, "amount": 100, "tranches": [{"level": 4, "amount": 100}],
         "unbonding_from": 14, "release_at": 14 + SHORT["delegation_unbonding_blocks"]}]
    state["total_supply"] += 200
    place = [entry["address"] for entry in state["validators"]].index(holder)
    state["consensus_set"][place]["stake"] += 100
    evidence = fault(2)
    emergency.check("emergency evidence", evidence, NETWORK)
    second = well_formed(step(state, (), (evidence,)))
    stake = state["validators"][place]["stake"]
    minted = transition.reward(second, validator(1))["reward"]
    assert second["validators"][place]["stake"] == stake - stake * 30 // 100
    assert second["consensus_set"][place]["stake"] == second["validators"][place]["stake"] + 70
    assert second["delegations"][validator(3)]["amount"] == 70 and second["delegation_unbonding"][0]["amount"] == 100
    assert second["total_supply"] == state["total_supply"] - stake * 30 // 100 - 30 + minted
    assert second["emergency"]["punished"] == [
        {"validator": holder, "kind": "endorse", "level": FIRST + 1, "round": 0}]
    # A fault is punished once.
    assert step(second, (), (evidence,)) == {"valid": False, "rule": "punished_already", "object": 0}


def test_an_evidence_of_two_votes_of_the_instance_is_carried_as_the_others():
    state = in_emergency()
    second = well_formed(step(state, (), (fault(0, crisis=1),)))
    assert second["emergency"]["punished"] == [{"validator": validator(0), "kind": "endorse", "crisis": 1, "round": 0}]
    assert second["validators"][0]["stake"] < state["validators"][0]["stake"]
    assert step(state, (), (fault(0, crisis=2),)) == {"valid": False, "rule": "not_this_crisis", "object": 0}


def test_an_evidence_is_of_a_level_of_the_emergency_and_signed_by_its_validator():
    state = in_emergency()
    for level, rule in ((FIRST, "not_this_crisis"), (FIRST + 2, "not_this_crisis"), (FIRST + 1, None)):
        assert step(state, (), (fault(0, level),)).get("rule") == rule, level
    forged = fault(0)
    forged["vote_b"]["signature"] = fault(1)["vote_b"]["signature"]
    assert step(state, (), (forged,)) == {"valid": False, "rule": "wrong_instance_signature", "object": 0}
    # The same votes prove nothing before the emergency starts, whatever keys the record knows.
    calm = {**at_level(P_LEVEL), "emergency": state["emergency"]}
    assert emergency.evidence_rule(NETWORK, calm, calm["emergency"], fault(0, 9)) == "not_this_crisis"


def test_a_validator_is_punished_sixteen_times_in_a_crisis_and_keeps_no_other_one_from_it():
    """A validator signs two votes for as many rounds as it wants, and
    none of them needs to have taken place. Its faults fill the share it
    has of the record, and those of the others are punished still."""
    state, bound = in_emergency(), emergency.LIMITS["record_punished_of_one"]

    def after(*given: tuple[int, int]) -> dict:
        return {**state["emergency"], "punished": [
            {"validator": validator(number), "kind": "endorse", "level": FIRST + 1, "round": 1 + round_}
            for number, faults in given for round_ in range(faults)]}

    def said(record: dict, number: int) -> str | None:
        return emergency.evidence_rule(NETWORK, state, record, fault(number))

    assert said(after((0, bound - 1), (1, bound)), 0) is None
    assert said(after((0, bound)), 0) == "faults_full" and said(after((0, bound)), 1) is None
    # An evidence of two votes of the instance counts among them.
    of_the_instance = [{"validator": validator(0), "kind": "endorse", "crisis": 1, "round": 1}]
    kept = after((0, bound - 1))
    assert said({**kept, "punished": kept["punished"] + of_the_instance}, 0) == "faults_full"


def test_the_faults_of_every_validator_fit_in_a_record():
    """The bound of the form of a record refuses no evidence: a network
    has 1,024 validators at most, and each has 16 faults there. After
    them 0.33 parts in 100 of the stake of a validator are left."""
    bound = emergency.LIMITS["record_punished_of_one"]
    assert bound == 16 and kern_state.LIMITS["validators"] * bound == emergency.LIMITS["record_punished"] == 16_384
    stake = 10**12
    for _ in range(bound):
        stake -= stake * 30 // 100
    assert stake * 10_000 // 10**12 == 33


def test_the_form_of_a_punished_fault():
    state = well_formed(step(in_emergency()))

    def said(offence: dict) -> set:
        found = []
        kept = {**state, "emergency": {**state["emergency"], "punished": [offence]}}
        for checked, refusal in ((kern_state.check, Refused), (sch.check, sch.Refused)):
            try:
                checked("state", kept, NETWORK)
                found.append(None)
            except refusal as error:
                found.append((error.rule, error.where))
        return set(found)

    offence = {"validator": validator(0), "kind": "endorse", "round": 0}
    assert said({**offence, "crisis": 1}) == {None} == said({**offence, "level": FIRST + 1})
    assert said(offence) == {("inconsistent", "emergency.punished.0.level")}
    assert said({**offence, "crisis": 1, "level": 22}) == {("inconsistent", "emergency.punished.0.level")}
    assert said({**offence, "level": FIRST + 2}) == {("inconsistent", "emergency.punished.0")}


def test_a_building_takes_one_evidence_against_a_validator():
    state = in_emergency()
    one, two, other = fault(0), fault(0, crisis=1), fault(1)
    building = transition.begin(NETWORK, state, validator(1), objects=[one, two, other], parent_hash=FIRST_HASH)
    assert building.objects == [one, other] and building.left_out == [(two, "inconsistent")]


# ---------------------------------------------------------------------------
# The level at which a regime starts, and the boundaries of each
# ---------------------------------------------------------------------------

def in_the_regimes(level: int) -> dict:
    """A state at a level of a network whose emergency starts at level 13,
    whose exit starts at level 20 and which is back to normal operation at
    level 27: the first two, and the one after, hold a boundary, a multiple
    of 7."""
    history = [{"regime": "emergency", "level": 13, "crisis": 1, "first_block": "ab" * 48},
               {"regime": "exit", "level": 20, "crisis": 1}, {"regime": "normal", "level": 27, "crisis": 1}]
    state = at_level(level, **SHORT)
    state["regimes"] = [*state["regimes"], *history]
    state["schemes"] = [{"scheme": 1, "status": "retired", "retired_at": 13}, {"scheme": 2, "status": "active"},
                        {"scheme": 3, "status": "active"}]
    return state


@pytest.mark.parametrize("level, regime, takes", [
    (7, "normal", True), (14, "emergency", False), (21, "exit", True), (28, "normal", True), (22, "exit", False)])
def test_a_boundary_takes_the_snapshot_of_the_weights_in_every_regime_but_an_emergency(level, regime, takes):
    """The block that takes it keeps what each validator weighed until there
    as the weights of the period that ends (section 9.16, step 1)."""
    state = in_the_regimes(level - 1)
    assert continuity.regime_at(state, level) == regime
    state["consensus_set"][0]["stake"] -= 1
    before, weights = state["previous_consensus_set"], state["consensus_set"]
    assert before != weights
    opened = transition.begin(NETWORK, state, validator(2), parent_hash="ab" * 48).state
    assert opened["previous_consensus_set"] == (weights if takes else before)


@pytest.mark.parametrize("level, everyday", [(20, False), (26, False), (27, True), (28, True)])
def test_the_first_block_of_a_regime_has_the_form_of_that_regime(level, everyday):
    """And not that of the block before it: the first block of normal
    operation after an exit is of the form of every day (section 9.33)."""
    state = in_the_regimes(level - 1)
    block = formed(state)                                   # of the form of the regime of its level
    assert keys.scheme_of_signature(block["header"]["signature"]).number == (1 if everyday else 3)
    assert transition.transition(NETWORK, state, block)["valid"]
    other = schemas.sign_header(hybrid(0), block["header"]) if not everyday else ZEROS[3]
    assert transition.transition(NETWORK, state, {**block, "header": {**block["header"], "signature": other}}) == {
        "valid": False, "rule": "bad_signature"}
