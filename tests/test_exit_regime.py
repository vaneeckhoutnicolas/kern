# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What the exit from an emergency opens again, in kern.emergency and
kern.transition.

docs/api-stability.md, section 9.38, says what the blocks of the exit hold
that those of the emergency did not: the rotation between two keys built on
hash functions, the operations on stakes, on the governance and of the
guardians. These tests hold the code to the page, on the network of
tests/emergency_world.py, whose validators have left their emergency.

The node conducts no emergency: it refuses the blocks of one, and makes none
(tests/test_a_node_refuses_the_blocks_of_an_emergency.py).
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
from emergency_world import (NETWORK, at_level, backup_public_key, backup_seed, declared, hybrid, left, line, signed_once,
                             silence, validator)
from kern import continuity, emergency, keys, schemas, transition
from kern import state as kern_state
from test_emergency_regime import FIRST_HASH, SCHEMA, ZEROS, body, fault, refused, step, well_formed
from test_emergency_vectors import _returned
from test_regimes import by_hash_key
from test_rescue import account, rescue
from test_rescue import in_emergency as with_accounts

LEAVES, NOW = 40, 50                            # the level of the exit, and that of the states of these tests


@functools.lru_cache(maxsize=None)
def _in_exit() -> str:
    state = with_accounts()
    for number in range(4):                     # each validator holds what its transactions cost
        state["balances"][validator(number)] = chain_v1.FUNDS
    state["total_supply"] = kern_state.held(state)
    second = well_formed(step(state, (rescue(10),)))
    return json.dumps(left({**second, "level": NOW}, LEAVES))


def in_exit() -> dict:
    """The state of a level of the exit. Validators 0 to 2 declared in the
    first emergency block, and validator 3 never did; account 10 has been
    rescued, and account 12, which has sent something, has not."""
    return json.loads(_in_exit())


def key_text(number: int, scheme: int) -> str:
    """The emergency key of a scheme of the backup seed of a number."""
    return keys.emergency_key_text(scheme, keys.emergency_public_key(backup_seed(number), NETWORK, scheme))


def backup_text(number: int) -> str:
    return keys.backup_key_text(backup_public_key(backup_seed(number)))


@functools.lru_cache(maxsize=None)
def _signature(number: int, scheme: int | None, message: bytes, purpose: str) -> str:
    seed = backup_seed(number)
    key = keys.BackupKey(seed, NETWORK) if scheme is None else keys.EmergencyKey(seed, NETWORK, scheme)
    return signed_once(key, message, purpose)


def rotation(sender: int, nonce: int, new: int, backup: int, scheme: int | None = None, signer: int | None = None,
             possessed: bool = True) -> dict:
    """The rotation of a validator, of scheme 3, or of an account, of scheme
    2, to the emergency key of the seed `new` and the backup key of the
    seed `backup`: signed by its key, of the seed `signer`, then by the new
    one, then, for a validator, by the new backup key."""
    scheme = (3 if sender < 4 else 2) if scheme is None else scheme
    tx = {"kind": "rotate_key", "sender": validator(sender), "nonce": nonce, "fee": chain_v1.FEE, "gas_limit": 0,
          "chain_id": chain_v1.CHAIN, "params": {"new_public_key": key_text(new, scheme),
                                                 "new_backup_key": backup_text(backup)}}
    message = schemas.signed_transaction(tx)
    tx["signature"] = _signature(sender if signer is None else signer, scheme, message, "kern.tx")
    tx["second_signature"] = _signature(new, scheme, message, "kern.rotate")
    if scheme == 3 and possessed:
        tx["backup_signature"] = _signature(backup, None, message, "kern.possess")
    return tx


def rule_of(state: dict, *transactions: dict) -> tuple:
    """The rule that makes a block of these transactions invalid, and where,
    or nothing and the positions of those that fail. The reference, which
    verifies no signature and looks at no form here, finds every rule but
    those of the two."""
    result = step(state, transactions)
    theirs = sch.transition(NETWORK, state, {"header": {"level": state["level"] + 1, "proposer": validator(1),
                                                        "parent_hash": FIRST_HASH}, "transactions": list(transactions)})
    if result.get("rule") not in ("wrong_signature", *schemas.RULES):
        assert result == theirs
    return (result["rule"], result["at"]) if "rule" in result else (None, result["failed"])


# ---------------------------------------------------------------------------
# The rotation between two keys built on hash functions
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("sender, scheme, nonce", [(10, 2, 2), (0, 3, 0)])
def test_a_rotation_a_hash_key_authorizes_puts_its_backup_key_in_force_at_the_next_level(sender, scheme, nonce):
    """No key that signs there can be forged: the new backup key waits for
    nothing (section 9.14)."""
    state, holder = in_exit(), validator(sender)
    assert state["constants"]["backup_key_delay_blocks"] > 1
    assert emergency.backup_key(state, state["emergency"], holder, NOW + 1) is None
    tx = rotation(sender, nonce, 20, 21)
    emergency.check(SCHEMA, tx, NETWORK)
    after = well_formed(step(state, (tx,)))
    assert rule_of(state, tx) == (None, [])
    assert after["keys"][holder][-1] == {"from": NOW + 2, "public_key": key_text(20, scheme),
                                         "backup_key": backup_text(21)}
    assert emergency.backup_key(after, after["emergency"], holder, NOW + 1) is None
    assert emergency.backup_key(after, after["emergency"], holder, NOW + 2) == backup_public_key(backup_seed(21))
    # The key it replaces signs for the rest of that block, and the new one from the next level on.
    sent = {"kind": "transfer", "sender": holder, "nonce": nonce + 1, "fee": chain_v1.FEE, "gas_limit": 0,
            "chain_id": chain_v1.CHAIN, "recipient": account(13), "amount": 1}
    assert rule_of(state, tx, by_hash_key(sent, sender, scheme)) == (None, [])
    assert rule_of(state, tx, by_hash_key(sent, 20, scheme)) == ("wrong_signature", 1)
    assert rule_of(after, by_hash_key(sent, 20, scheme)) == (None, [])
    assert rule_of(after, by_hash_key(sent, sender, scheme)) == ("wrong_signature", 0)


def test_a_rotation_to_a_retired_scheme_is_refused():
    """Nor to the scheme of the other role: an account keeps scheme 2 and a
    validator scheme 3."""
    state = in_exit()
    back = chain_v1.rotation(hybrid(10), 2, hybrid(30))
    back["sender"] = account(10)
    message = schemas.signed_transaction(back)
    back["signature"] = _signature(10, 2, message, "kern.tx")
    back["second_signature"] = schemas.sign_transaction(hybrid(30), back, "kern.rotate")
    assert rule_of(state, back) == ("bad_key", 0) == (refused(SCHEMA, back)[0], 0)
    assert rule_of(state, rotation(10, 2, 20, 21, scheme=3)) == ("wrong_signature", 0)
    assert rule_of(state, rotation(0, 0, 20, 21, scheme=2)) == ("wrong_signature", 0)


def test_the_rules_of_a_rotation_hold_between_two_keys_built_on_hash_functions():
    """One for an address in a block, no key it has had, public or backup,
    and no public key that another address has proved to hold."""
    state = in_exit()
    fails = (None, [0])
    assert rule_of(state, rotation(0, 0, 0, 21)) == fails                    # its own key
    assert rule_of(state, rotation(0, 0, 20, 0)) == fails                    # its first backup key
    assert rule_of(state, rotation(10, 2, 10, 21)) == fails
    first = rotation(0, 0, 20, 21)
    assert rule_of(state, first, rotation(0, 1, 22, 23)) == (None, [1])
    assert rule_of(state, first, rotation(1, 0, 20, 22)) == (None, [1])      # the key of a rotation before it
    # The key that a declaration names proves nothing: another address may take it.
    assert rule_of(state, rotation(1, 0, 0, 22)) == (None, [])
    # The backup key of another address is not refused (section 9.16).
    assert rule_of(state, rotation(1, 0, 20, 0)) == (None, [])
    late = {**state, "level": 2**63 - 2}
    block = world.formed(late, (first,), proposer=1, parent_hash=FIRST_HASH, timestamp=chain_v1.MOMENT)
    assert transition.transition(NETWORK, late, block)["failed"] == [0]


def test_a_rotation_of_a_validator_without_the_signature_of_its_new_backup_key_is_refused():
    """It proves that its validator holds the key it will declare with: a
    backup key that nobody holds would leave it without a rescue in the
    next crisis, and nothing would say so. No account carries that proof."""
    state, whole = in_exit(), rotation(0, 0, 20, 21)
    bare = {name: value for name, value in whole.items() if name != "backup_signature"}
    assert refused(SCHEMA, bare) == ("missing_field", "backup_signature")
    assert rule_of(state, bare) == ("missing_field", 0)
    assert transition._signed(NETWORK, keys.key_of_text(key_text(0, 3))[1], whole)
    assert not transition._signed(NETWORK, keys.key_of_text(key_text(0, 3))[1], bare)
    message = schemas.signed_transaction(whole)
    for wrong in (ZEROS[2], _signature(22, None, message, "kern.possess"), _signature(21, None, message, "kern.rescue"),
                  _signature(21, None, message + b" ", "kern.possess")):
        assert rule_of(state, {**whole, "backup_signature": wrong}) == ("wrong_signature", 0)
    assert refused(SCHEMA, {**whole, "backup_signature": whole["signature"]}) == ("bad_signature", "backup_signature")
    of_an_account = {**rotation(10, 2, 20, 21), "backup_signature": _signature(21, None, message, "kern.possess")}
    assert refused(SCHEMA, of_an_account) == ("unknown_field", "backup_signature")
    # What is signed does not hold it, as it holds no other witness, and neither does the identifier.
    assert schemas.signed_transaction(whole) == schemas.signed_transaction(bare)
    assert schemas.transaction_id(NETWORK, whole) == schemas.transaction_id(NETWORK, bare)


def test_the_proof_of_possession_does_not_spend_the_new_backup_key():
    state, holder = in_exit(), validator(0)
    after = well_formed(step(state, (rotation(0, 0, 20, 21),)))
    assert after["emergency"]["backup_keys"] == state["emergency"]["backup_keys"]
    assert backup_text(21) not in emergency.backup_keys_had(after["emergency"], holder)
    # In a crisis after this one, that key signs its declaration.
    later = emergency.next_record(after)
    assert emergency.backup_key(after, later, holder, NOW + 2) == backup_public_key(backup_seed(21))
    assert not emergency._has_signed(later, holder, backup_text(21))


def test_the_witness_leaf_of_the_rotation_of_a_validator_holds_its_three_signatures():
    whole = rotation(0, 0, 20, 21)
    parts = [keys.hash_signature_from_text(3, whole[name]) for name in ("signature", "second_signature")]
    proof = keys.hash_signature_from_text(2, whole["backup_signature"])
    assert emergency.emergency_witness_leaf(NETWORK, whole) == keys.H(
        "kern.witness", NETWORK, schemas.transaction_id(NETWORK, whole) + bytes([2 | 8 | 16]) + b"".join(parts) + proof)
    assert len(keys.canonical_json(whole)) < schemas.LIMITS["transaction_bytes"]


# ---------------------------------------------------------------------------
# A new address, whose first pair of keys is of scheme 2
# ---------------------------------------------------------------------------

def opened(number: int) -> str:
    """The address of the emergency key of scheme 2 and of the backup key of
    the seed of a number."""
    return keys.account_address(NETWORK, keys.emergency_public_key(backup_seed(number), NETWORK, 2),
                                backup_public_key(backup_seed(number)), 2)


def first_of(number: int, sender: str | None = None, **more) -> dict:
    """The first transaction of a new address: it carries its two keys."""
    tx = {"kind": "transfer", "sender": sender or opened(number), "nonce": 0, "fee": chain_v1.FEE, "gas_limit": 0,
          "chain_id": chain_v1.CHAIN, "recipient": account(13), "amount": 1, **more}
    return {**tx, "signature": _signature(number, 2, schemas.signed_transaction(tx), "kern.tx"),
            "public_key": key_text(number, 2), "backup_key": backup_text(number)}


def funded(state: dict, *holders: str) -> dict:
    state["balances"].update({holder: 10 * chain_v1.FEE for holder in holders})
    state["total_supply"] = kern_state.held(state)
    return state


def test_a_first_pair_of_scheme_2_opens_an_address_after_the_exit():
    holder, tx = opened(40), first_of(40)
    state = funded(in_exit(), holder, opened(41))
    emergency.check(SCHEMA, tx, NETWORK)
    after = well_formed(step(state, (tx,)))
    assert rule_of(state, tx) == (None, [])
    assert after["keys"][holder] == [{"from": NOW + 1, "public_key": key_text(40, 2), "backup_key": backup_text(40)}]
    assert emergency.backup_key(after, after["emergency"], holder, NOW + 1) == backup_public_key(backup_seed(40))
    assert transition.signing_key(after, holder, NOW + 2)[0] == 2
    # Its two keys are those that its address commits to, with the number of their scheme.
    assert rule_of(state, {**tx, "backup_key": backup_text(41)}) == ("key_of_another", 0)
    assert rule_of(state, first_of(40, opened(41))) == ("key_of_another", 0)
    # A key that another address has proved to hold opens none, and one that a rescue named for another does.
    mixed = keys.account_address(NETWORK, keys.emergency_public_key(backup_seed(40), NETWORK, 2),
                                 backup_public_key(backup_seed(41)), 2)
    twin = {**first_of(40, mixed), "backup_key": backup_text(41)}
    assert rule_of(funded(state, mixed), tx, twin) == ("key_known", 1)
    assert rule_of(funded(in_exit(), opened(10)), first_of(10)) == (None, [])


def test_no_address_of_scheme_2_opens_in_an_emergency_nor_before_it():
    holder, tx = opened(40), first_of(40)
    assert rule_of(funded(with_accounts(), holder), tx) == ("not_in_this_regime", 0)
    calm = funded({**in_exit(), "regimes": in_exit()["regimes"][:1], "schemes": continuity.first_schemes()}, holder)
    assert step(calm, (tx,)) == {"valid": False, "rule": "bad_signature", "at": 0}
    # No first pair is of scheme 3: a validator is one of the genesis.
    assert refused(SCHEMA, {**tx, "public_key": key_text(40, 3)}) == ("bad_key", "public_key")
    saved = {**rescue(11, nonce=0, carried=True), "public_key": key_text(11, 2)}
    assert refused(SCHEMA, saved) == ("bad_key", "public_key")


def test_the_witness_leaf_of_a_first_transaction_says_the_scheme_of_the_key_it_carries():
    tx = first_of(40)
    assert emergency.emergency_witness_leaf(NETWORK, tx) == keys.H(
        "kern.witness", NETWORK, schemas.transaction_id(NETWORK, tx) + bytes([1 | 4 | 32])
        + keys.emergency_public_key(backup_seed(40), NETWORK, 2) + backup_public_key(backup_seed(40))
        + keys.hash_signature_from_text(2, tx["signature"]))


# ---------------------------------------------------------------------------
# The rescue of an account after the exit
# ---------------------------------------------------------------------------

def test_a_rescue_after_the_exit_is_accepted_with_the_key_of_the_departure_and_refused_with_one_that_waited():
    """An account that slept through the emergency has lost nothing: the
    backup key it had at the departure saves it, whenever it comes. The key
    of a rotation that waited then never counts (section 9.31)."""
    state = in_exit()
    after = well_formed(step(state, (rescue(12),)))
    assert after["keys"][account(12)][-1] == {"from": NOW + 2, "public_key": key_text(12, 2)}
    waited = in_exit()
    waited["keys"][account(12)].append({"from": 20, "public_key": keys.public_key_text(hybrid(30).public_key),
                                        "backup_key": backup_text(31)})
    long_after = {**waited, "level": 2_000_000}
    for held in (waited, long_after):
        assert rule_of(held, rescue(12)) == (None, [])
        assert rule_of(held, rescue(12, signer=31)) == ("wrong_signature", 0)


# ---------------------------------------------------------------------------
# The declaration of a validator after the exit
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=None)
def _late(number: int, named: int, signer: int, purpose: str) -> str:
    unsigned = {"kind": "late_declaration", "validator": validator(number), "emergency_key": key_text(named, 3)}
    return json.dumps({**unsigned, "signature": _signature(signer, None, keys.canonical_json(unsigned), purpose)})


def late(number: int, named: int | None = None, signer: int | None = None, purpose: str = "kern.emergency") -> dict:
    """The declaration of a validator after the exit: signed by its backup
    key, or by that of the seed `signer`, it names the emergency key of its
    backup seed, or that of the seed `named`."""
    return json.loads(_late(number, number if named is None else named, number if signer is None else signer, purpose))


def refusal(state: dict, *objects: dict) -> tuple:
    result = step(state, (), objects)
    assert not result["valid"], result
    return result["rule"], result["object"]


def transfer_of(number: int, seed: int, nonce: int = 0) -> dict:
    return by_hash_key({"kind": "transfer", "sender": validator(number), "nonce": nonce, "fee": chain_v1.FEE,
                        "gas_limit": 0, "chain_id": chain_v1.CHAIN, "recipient": account(13), "amount": 1}, seed)


def test_the_form_of_a_declaration_after_the_exit():
    one = late(3)
    emergency.check("exit declaration", one, NETWORK)
    assert emergency.declare_after_the_exit(backup_seed(3), NETWORK, validator(3), deterministic=True) == one
    assert list(one) == ["kind", "validator", "emergency_key", "signature"]
    # It names neither an anchor nor a crisis, and is never taken for a declaration of one.
    assert refused("exit declaration", {**one, "crisis": 1}) == ("unknown_field", "crisis")
    assert refused("exit declaration", {**one, "emergency_key": key_text(3, 2)}) == ("bad_key", "emergency_key")
    assert refused("exit declaration", {**one, "signature": ZEROS[3]}) == ("bad_signature", "signature")
    assert refused("declaration", one) == ("bad_text", "kind")
    emergency.check("emergency block", body((), (one,)), NETWORK)


def test_a_validator_that_did_not_declare_declares_after_the_exit_with_its_backup_key_of_the_departure():
    """It signs with the key it names from the next level on, and its
    backup key has authorized what it can: it declares once."""
    state, holder = in_exit(), validator(3)
    assert rule_of(state, transfer_of(3, 3)) == ("wrong_signature", 0)
    after = well_formed(step(state, (), (late(3),)))
    assert after["keys"][holder][-1] == {"from": NOW + 2, "public_key": key_text(3, 3)}
    assert transition.signing_key(after, holder, NOW + 1) is None
    assert rule_of(after, transfer_of(3, 3)) == (None, [])
    assert after["emergency"]["backup_keys"][holder][-1] == {"level": NOW + 1, "backup_key": backup_text(3),
                                                             "role": "signed"}
    assert emergency.backup_key(after, after["emergency"], holder, NOW + 2) is None
    assert after["emergency"]["declarations"] == state["emergency"]["declarations"]
    # Nothing is lost by waiting, and the key it had at the departure is the one: that of a rotation which waited then
    # never counts.
    waited = in_exit()
    waited["keys"][holder].append({"from": 20, "public_key": keys.public_key_text(hybrid(30).public_key),
                                   "backup_key": backup_text(31)})
    waited["level"] = 2_000_000
    well_formed(step(waited, (), (late(3),)))
    assert refusal(waited, late(3, signer=31)) == ("wrong_backup_signature", 0)


def test_a_declaration_after_the_exit_is_refused_by_the_first_rule_it_breaks():
    state = in_exit()
    assert refusal(state, {**late(3), "validator": account(12)}) == ("outside_the_validators", 0)
    assert refusal(with_accounts(), late(3)) == ("not_in_the_exit", 0)
    calm = {**state, "regimes": state["regimes"][:1]}
    assert emergency.exit_declaration_rule(NETWORK, calm, calm["emergency"], late(3), NOW) == "not_in_the_exit"
    quiet = in_exit()
    quiet["emergency"]["silenced"].append(silence(3))
    assert refusal(quiet, late(3)) == ("silenced", 0)
    # A validator of D has declared, and so has one whose late declaration this block or an earlier one took.
    assert refusal(state, late(0)) == ("declared_already", 0)
    assert refusal(state, late(3), late(3)) == ("declared_already", 1)
    turned = well_formed(step(state, (rotation(0, 0, 20, 21),)))
    assert refusal(turned, late(0, signer=21, named=22)) == ("declared_already", 0)
    bare = in_exit()
    del bare["keys"][validator(3)][0]["backup_key"]
    assert refusal(bare, late(3)) == ("no_backup_key", 0)
    spent = in_exit()
    spent["emergency"]["backup_keys"][validator(3)] = [line(12, backup_text(3), "signed")]
    assert refusal(spent, late(3)) == ("backup_key_spent", 0)
    for wrong in (late(3, signer=2), late(3, purpose="kern.rescue"), {**late(3), "emergency_key": key_text(5, 3)}):
        assert refusal(state, wrong) == ("wrong_backup_signature", 0)
    # A validator whose last key was one of every day, after an emergency key of its own: no state of this version.
    twice = in_exit()
    first = twice["keys"][validator(3)][0]
    twice["keys"][validator(3)] = [first, {"from": 1, "public_key": key_text(3, 3)}, {**first, "from": 2}]
    assert emergency.exit_declaration_rule(NETWORK, twice, twice["emergency"], late(3), NOW + 1) == (
        "known_emergency_key")
    # The key of another validator proves nothing, and each has it.
    well_formed(step(state, (), (late(3, named=0),)))


def test_a_validator_whose_declaration_the_first_block_left_out_declares_after_the_exit():
    """A block of every day took its declaration, and the first emergency
    block did not: its proposer chooses D. Its backup key has signed that
    statement alone, and says the same again: it names the same emergency
    key. Another one is refused, and so is a second time."""
    state, holder = in_exit(), validator(3)
    emergency.record_declaration(state["emergency"], declared(3), 15, backup_public_key(backup_seed(3)))
    kern_state.check("state", state, NETWORK)
    assert refusal(state, late(3, named=5)) == ("backup_key_spent", 0)
    after = well_formed(step(state, (), (late(3),)))
    assert after["keys"][holder][-1] == {"from": NOW + 2, "public_key": key_text(3, 3)}
    assert rule_of(after, transfer_of(3, 3)) == (None, [])
    assert refusal(after, late(3)) == ("declared_already", 0) == refusal(after, late(3, named=5))
    # A key that has signed one more statement, or whose declaration has been withdrawn, is spent.
    more, withdrawn = json.loads(json.dumps(state)), json.loads(json.dumps(state))
    more["emergency"]["backup_keys"][holder].insert(0, line(12, backup_text(3), "signed"))
    assert refusal(more, late(3)) == ("backup_key_spent", 0)
    del withdrawn["emergency"]["declarations"][holder][0]["declaration"]["signature"]
    assert emergency.exit_declaration_rule(NETWORK, withdrawn, withdrawn["emergency"], late(3), NOW + 1) == (
        "backup_key_spent")


def test_two_late_declarations_of_one_backup_key_are_a_fault():
    """The chain does not tell the validator from the thief of its seed: the
    pair silences it for the crisis, and takes what a slash takes, whether
    a block had taken one of the two or none."""
    state, holder = in_exit(), validator(3)
    pair = emergency.declaration_pair(backup_public_key(backup_seed(3)), late(3), late(3, named=5))
    emergency.check("declaration pair", pair, NETWORK)
    declared_since = well_formed(step(state, (), (late(3),)))
    for before in (state, declared_since):
        after = well_formed(step(before, (), (pair,)))
        assert after["emergency"]["silenced"][-1] == {"validator": holder, "crisis": 1}
        assert after["validators"][3]["stake"] == before["validators"][3]["stake"] * 7 // 10
        assert transition.signing_key(after, holder, NOW + 3) is None
        assert refusal(after, pair) == ("silenced_already", 0)
        assert refusal(after, late(3))[0] == "silenced"
    assert refusal(with_accounts(), pair) == ("not_in_the_exit", 0)
    # Two of one kind and of one validator, signed by its own backup key.
    assert refused("declaration pair", {**pair, "first": declared(3)}) == ("inconsistent", "second.kind")
    assert refused("declaration pair", {**pair, "second": late(2)}) == ("inconsistent", "second.validator")
    assert refused("declaration pair", {**pair, "second": pair["first"]}) == ("inconsistent", "second")
    assert refusal(state, {**pair, "backup_key": backup_text(2)}) == ("not_its_backup_key", 0)
    forged = emergency.declaration_pair(backup_public_key(backup_seed(3)), late(3), late(3, named=5, signer=2))
    assert refusal(state, forged) == ("wrong_backup_signature", 0)
    outside = {**pair, **{name: {**pair[name], "validator": account(12)} for name in ("first", "second")}}
    assert refusal(state, outside) == ("outside_the_validators", 0)


def twins(number: int, seed: int) -> dict:
    """Two declarations of the crisis of validator `number`, by one backup key."""
    return emergency.declaration_pair(backup_public_key(backup_seed(seed)), declared(number, seed=backup_seed(seed)),
                                      declared(number, seed=backup_seed(seed), tag="b"))


def late_twins(number: int, seed: int) -> dict:
    """The same two, of those that are made after the exit."""
    return emergency.declaration_pair(backup_public_key(backup_seed(seed)), late(number, signer=seed),
                                      late(number, named=5, signer=seed))


def test_a_backup_key_that_a_rotation_of_the_exit_brought_makes_no_pair():
    """It has nothing to declare in this crisis: whoever steals the new seed,
    kept apart from the machine that signs, takes nothing with it."""
    after = well_formed(step(in_exit(), (rotation(0, 0, 20, 21),)))
    assert emergency.backup_key(after, after["emergency"], validator(0), NOW + 2) == backup_public_key(backup_seed(21))
    for pair in (twins(0, 21), late_twins(0, 21)):
        assert refusal(after, pair) == ("not_its_backup_key", 0)
        assert refusal({**after, "level": 5_000}, pair) == ("not_its_backup_key", 0)


@pytest.mark.parametrize("number, made", [(0, twins), (3, late_twins)], ids=["of the crisis", "after the exit"])
def test_a_backup_key_that_a_rotation_of_the_exit_replaced_makes_a_pair_for_the_window_of_a_report(number, made):
    """Counted from the block of the first rotation, whatever comes after:
    until then its validator can stop a thief that turned in its place, and
    then the seed it left can be thrown away. Before any rotation the pair
    has no age."""
    window, pair, state = 6, made(number, number), in_exit()
    state["constants"].update(report_window_blocks=window)
    if number == 3:
        state = well_formed(step(state, (), (late(3),)))
    assert step({**state, "level": 5_000}, (), (pair,))["valid"]
    turned = well_formed(step(state, (rotation(number, 0, 20, 21),)))
    first = turned["level"]
    again = well_formed(step(turned, (rotation(number, 1, 22, 23, signer=20),)))
    for since in (turned, again):
        last = well_formed(step({**since, "level": first + window - 1}, (), (pair,)))
        assert last["emergency"]["silenced"][-1] == {"validator": validator(number), "crisis": 1}
        assert refusal({**since, "level": first + window}, pair) == ("evidence_too_old", 0)
    # The key of the rotation between the two was brought by the exit: it makes none, at once.
    assert refusal(again, made(number, 21)) == ("not_its_backup_key", 0)


LATE = world.VECTORS["exit"]["declarations"]


@pytest.mark.parametrize("case", LATE["cases"], ids=[case["why"] for case in LATE["cases"]])
def test_each_declaration_of_the_vectors_breaks_the_rule_they_name(case):
    network, judged = bytes.fromhex(world.VECTORS["network_id"]), case["object"]
    pair = judged["kind"] == "declaration_pair"
    emergency.check("declaration pair" if pair else "exit declaration", judged, network)
    state = {**LATE["state"], **{name: case[name] for name in ("regimes", "schemes", "keys") if name in case}}
    record = {**LATE["record"], **case.get("record", {})}
    of_the_crisis = pair and judged["first"]["kind"] == "declaration"
    rule = emergency.pair_rule if of_the_crisis else emergency.exit_pair_rule if pair else \
        emergency.exit_declaration_rule
    assert rule(network, state, record, judged, case["level"]) == case["rule"]


def test_every_rule_of_section_9_38_is_named_by_a_case():
    named: dict = {True: set(), False: set()}
    for case in LATE["cases"]:
        named[case["object"]["kind"] == "declaration_pair"].add(case["rule"])
    assert named == {True: {None, *emergency.EXIT_PAIR_RULES}, False: {None, *emergency.EXIT_DECLARATION_RULES}}


# ---------------------------------------------------------------------------
# The operations that the exit opens again, and the governance without the floor
# ---------------------------------------------------------------------------

HIGHEST = {"fee_floor_enabled": True, "fee_floor_base": kern_state.FEE_FLOOR_CAP, "fee_floor_per_byte": 0}


def by(number: int, kind: str, nonce: int = 0, **fields) -> dict:
    """A transaction of a validator, signed by its key of scheme 3, that
    pays nothing unless a fee is given."""
    return by_hash_key({"kind": kind, "sender": validator(number), "nonce": nonce, "fee": 0, "gas_limit": 0,
                        "chain_id": chain_v1.CHAIN, **fields}, number)


def proposal(number: int, nonce: int = 0, track: str = "protocol", salt: int = 1, fee: int = 0, **changes) -> dict:
    payload = {"params": changes or {"fee_floor_enabled": False}} if track == "protocol" else {
        "recipients": [{"address": account(13), "amount": 1}]}
    return by(number, "governance_propose", nonce, fee=fee, params={"track": track, "salt": salt, "payload": payload})


def poisoned() -> dict:
    """A state of the exit whose floor a proposal activated before the
    departure has set to its cap: no validator holds what a vote would
    cost, but the first one, which holds the bond of a proposal."""
    state = in_exit()
    state["parameters"].update(HIGHEST)
    state["balances"].update({validator(number): chain_v1.FEE for number in range(1, 4)})
    state["balances"][validator(0)] = 2 * state["constants"]["protocol_bond"]
    state["total_supply"] = kern_state.held(state)
    kern_state.check("state", state, NETWORK)
    assert chain_v1.FEE < HIGHEST["fee_floor_base"]
    return state


def test_a_governance_vote_of_a_validator_pays_no_floor():
    """Nor its proposal, which holds its bond: a floor that a forged vote
    has set out of reach is undone by the validators that nobody forges
    any more. Before this rule each of these transactions broke
    `fee_under_floor`, and nothing could change the floor."""
    state, asked = poisoned(), proposal(0)
    identifier = schemas.proposal_id(NETWORK, asked).hex()
    assert rule_of(state, by(0, "transfer", recipient=account(13), amount=1)) == ("fee_under_floor", 0)
    assert rule_of(state, asked) == (None, [])
    state = well_formed(step(state, (asked,)))
    nonces = {0: 1, 1: 0, 2: 0}
    for phase in ("exploration", "adoption"):
        while state["governance"]["protocol"][0]["phase"] != phase:
            state["level"] = kern_state.phase_ends("protocol", state["governance"]["protocol"][0],
                                                              state["constants"])[
                state["governance"]["protocol"][0]["phase"]] - 1
            state = well_formed(step(state))
        votes = tuple(by(number, "governance_vote", nonces[number], params={
            "track": "protocol", "proposal_id": identifier, "vote": "yes"}) for number in range(3))
        assert rule_of(state, *votes) == (None, [])
        state = well_formed(step(state, votes))
        nonces = {number: nonce + 1 for number, nonce in nonces.items()}
    ends = kern_state.phase_ends("protocol", state["governance"]["protocol"][0], state["constants"])
    state = well_formed(step({**state, "level": ends["adoption"] - 1}))
    assert state["governance"]["protocol"][0]["phase"] == "activated" and not state["parameters"]["fee_floor_enabled"]
    assert rule_of(state, by(0, "transfer", nonces[0], recipient=account(13), amount=1)) == (None, [])


def voting(track: str = "protocol") -> tuple[dict, str]:
    """`poisoned`, with a proposal of validator 0 whose vote is open."""
    asked, state = proposal(0, track=track), poisoned()
    state = well_formed(step(state, (asked,)))
    held = state["governance"][track][0]
    state["level"] = kern_state.phase_ends(track, held, state["constants"])["submitted"] - 1
    return well_formed(step(state)), held["proposal_id"]


@pytest.mark.parametrize("track", ["protocol", "treasury"])
def test_a_second_vote_of_a_validator_in_a_phase_pays_the_floor(track):
    """What is free is what counts, once: a second vote, a vote for nothing
    and the vote of an address that is no validator pay what any
    transaction pays, and so does what the governance would refuse."""
    state, identifier = voting(track)

    def vote(number: int, nonce: int, cast: str = "yes", of: str = identifier) -> dict:
        return by(number, "governance_vote", nonce, params={"track": track, "proposal_id": of, "vote": cast})

    assert rule_of(state, vote(1, 0), vote(1, 1, "no")) == ("fee_under_floor", 1)
    after = well_formed(step(state, (vote(1, 0),)))
    for again in (vote(1, 1), vote(1, 1, "no")):
        assert rule_of(after, again) == ("fee_under_floor", 0)
    assert rule_of(after, vote(2, 0)) == (None, [])
    assert rule_of(state, vote(1, 0, of="ab" * 48)) == ("fee_under_floor", 0)
    of_an_account = by_hash_key({**vote(1, 2), "sender": account(10)}, 10, 2)
    assert rule_of(state, of_an_account) == ("fee_under_floor", 0)
    # A vote that is not open yet, or that is over, counts for nothing.
    early = well_formed(step(poisoned(), (proposal(0, track=track),)))
    assert rule_of(early, vote(1, 0)) == ("fee_under_floor", 0)


def test_a_proposal_that_the_governance_refuses_pays_the_floor():
    state, asked = poisoned(), proposal(0)
    assert rule_of(state, asked, proposal(0, 1)) == ("fee_under_floor", 1)                          # known
    assert rule_of(state, proposal(0, i_min_ppm=9, i_max_ppm=8)) == ("fee_under_floor", 0)          # crossed
    poor = poisoned()
    poor["balances"][validator(0)] = poor["constants"]["protocol_bond"]
    poor["total_supply"] = kern_state.held(poor)
    assert rule_of(poor, asked) == (None, [])
    assert rule_of(poor, proposal(0, fee=1)) == ("fee_under_floor", 0)                    # the bond is held once it paid
    # An account that holds the bond proposes to the treasury as before, and pays the floor.
    rich = poisoned()
    rich["balances"][account(10)] = 2 * rich["constants"]["treasury_bond"] + 2 * HIGHEST["fee_floor_base"]
    rich["total_supply"] = kern_state.held(rich)
    for fee, answer in ((0, ("fee_under_floor", 0)), (HIGHEST["fee_floor_base"], (None, []))):
        of_an_account = by_hash_key({**proposal(0, 2, "treasury", fee=fee), "sender": account(10)}, 10, 2)
        assert rule_of(rich, of_an_account) == answer


def test_the_rule_of_the_floor_holds_in_normal_operation_too():
    calm = {**at_level(10), "emergency": world.record()}
    calm["balances"] = {validator(0): 2 * calm["constants"]["protocol_bond"]}
    calm["parameters"].update(HIGHEST)
    calm["total_supply"] = kern_state.held(calm)
    asked = proposal(0)
    signed = {**asked, "signature": schemas.sign_transaction(hybrid(0), {name: value for name, value in asked.items()
                                                                       if name != "signature"})}
    assert rule_of(calm, signed) == (None, [])


def test_the_operations_on_stakes_and_those_of_the_guardians_are_open_again_in_the_exit():
    """Signed by keys built on hash functions: a delegation of an account
    rescued, and the payment that a guardian rescued releases."""
    state = in_exit()
    state["guardians"][0] = account(10)
    kern_state.check("state", state, NETWORK)
    delegated = by_hash_key({"kind": "delegate_stake", "sender": account(10), "nonce": 2, "fee": chain_v1.FEE,
                             "gas_limit": 0, "chain_id": chain_v1.CHAIN, "amount": 7,
                             "params": {"validator": validator(1)}}, 10, 2)
    after = well_formed(step(state, (delegated,)))
    assert rule_of(state, delegated) == (None, []) and after["delegations"][account(10)]["amount"] == 7
    ended = by_hash_key({**{name: value for name, value in delegated.items() if name not in ("amount", "params")},
                         "kind": "undelegate_stake", "nonce": 3}, 10, 2)
    assert rule_of(after, ended) == (None, [])
    asked, voted = voting("treasury")
    asked["guardians"][0] = account(10)
    votes = tuple(by(number, "governance_vote", 1 if number == 0 else 0, params={
        "track": "treasury", "proposal_id": voted, "vote": "yes"}) for number in range(3))
    asked = well_formed(step(asked, votes))
    ends = kern_state.phase_ends("treasury", asked["governance"]["treasury"][0], asked["constants"])
    waiting = well_formed(step({**asked, "level": ends["voting"] - 1}))
    assert waiting["governance"]["treasury"][0]["phase"] == "passed"
    waiting["parameters"]["fee_floor_enabled"] = False
    waiting["balances"][waiting["treasury_address"]] = 5
    waiting["total_supply"] = kern_state.held(waiting)
    released = by_hash_key({"kind": "release_payment", "sender": account(10), "nonce": 2, "fee": 0, "gas_limit": 0,
                            "chain_id": chain_v1.CHAIN, "params": {"proposal_id": voted}}, 10, 2)
    assert rule_of(waiting, released) == (None, [])
    paid = well_formed(step(waiting, (released,)))
    assert paid["governance"]["treasury"][0]["phase"] == "executed"


def test_what_the_exit_asks_of_the_weights_waits_as_in_normal_operation():
    """A delegation and its end, signed by keys built on hash functions,
    wait as those of every day, though the backup key of a rotation there
    does not: nobody moves weight just before a vote. Nothing that waited
    before the emergency comes back."""
    state = in_exit()
    state["constants"].update(world.SHORT)
    wait, period = world.SHORT["backup_key_delay_blocks"], world.SHORT["weight_period_blocks"]
    assert NOW % period == 1 and state["pending_slashes"] == state["delegation_unbonding"] == []

    def by_account(kind: str, nonce: int, **fields) -> dict:
        return by_hash_key({"kind": kind, "sender": account(10), "nonce": nonce, "fee": chain_v1.FEE, "gas_limit": 0,
                            "chain_id": chain_v1.CHAIN, **fields}, 10, 2)

    before = state["consensus_set"][1]["stake"]
    state = well_formed(step(state, (by_account("delegate_stake", 2, amount=700, params={"validator": validator(1)}),)))
    counts = NOW + 1 + wait + -(NOW + 1 + wait) % period                                     # the boundary of its level
    while state["level"] < counts - 1:
        state = well_formed(step(state))
        assert state["consensus_set"][1]["stake"] == before, state["level"]
    state = well_formed(step(state))
    assert state["consensus_set"][1]["stake"] == before + 700
    state = well_formed(step(state, (by_account("undelegate_stake", 3),)))
    ends = state["delegations"][account(10)]["ends_at"]
    assert ends == counts + 1 + wait + -(counts + 1 + wait) % period
    while state["level"] < ends - 1:
        state = well_formed(step(state))
        assert state["consensus_set"][1]["stake"] == before + 700
    after = well_formed(step(state))
    assert after["consensus_set"][1]["stake"] == before and after["delegation_unbonding"][0]["release_at"] == \
        ends + world.SHORT["delegation_unbonding_blocks"]


# ---------------------------------------------------------------------------
# The faults punished, which grow old from the exit on
# ---------------------------------------------------------------------------

def test_a_fault_punished_leaves_the_record_a_window_after_it_with_its_evidence():
    """From the exit on a fault can be shown for `report_window_blocks`
    levels, counted from its own level, or from the first of the exit when
    it is older: until then, and not after. The record drops it at the end
    of the last block that could have shown it, so that it is never
    punished twice, and a validator that filled its share of faults in the
    emergency has none left once they are old."""
    window, state = 6, in_exit()
    state["constants"].update(report_window_blocks=window)
    old, of_the_instance = fault(2, 25), fault(1, crisis=1)
    recent = fault(0, LEAVES + 3)
    state["level"] = LEAVES + 3
    kern_state.check("state", state, NETWORK)
    first = well_formed(step(state, (), (old, of_the_instance, recent)))
    assert len(first["emergency"]["punished"]) == 3
    held = first
    while held["level"] < LEAVES + window - 1:
        held = well_formed(step(held))
        assert len(held["emergency"]["punished"]) == 3
    for each in (old, of_the_instance, recent):
        assert refusal(held, each) == ("punished_already", 0)
    held = well_formed(step(held))                                  # the last block that could show the first two
    assert held["level"] == LEAVES + window
    assert held["emergency"]["punished"] == [{"validator": validator(0), "kind": "endorse", "level": LEAVES + 3,
                                              "round": 0}]
    for each in (old, of_the_instance):
        assert refusal(held, each) == ("evidence_too_old", 0)
    assert refusal(held, recent) == ("punished_already", 0)
    while held["level"] < LEAVES + 3 + window:
        held = well_formed(step(held))
    assert held["emergency"]["punished"] == [] and refusal(held, recent) == ("evidence_too_old", 0)
    # The last block that can show a fault that nobody had shown.
    for level, taken in ((LEAVES + window - 1, True), (LEAVES + window, False)):
        late_shown = {**state, "level": level}
        assert step(late_shown, (), (old,)).get("rule") == (None if taken else "evidence_too_old"), level


def test_no_fault_grows_old_in_an_emergency():
    state = {**with_accounts(), "level": 5_000}
    state["constants"].update(report_window_blocks=6)
    after = well_formed(step(state, (), (fault(2, 22),)))
    assert well_formed(step(after))["emergency"]["punished"] == after["emergency"]["punished"] != []


# ---------------------------------------------------------------------------
# The page
# ---------------------------------------------------------------------------

PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")
SECTION = PAGE[PAGE.index("\n### 9.38 "):PAGE.index("\n## Reference\n")]


def test_section_9_38_names_the_rules_of_a_declaration_and_of_a_pair_in_the_order_of_the_code():
    one, two = SECTION.split("**Two of them by one backup key are a fault**")
    named = [[name for line in part.splitlines() if line.startswith("- `")
              for name in line.partition(":" if ":" in line else ",")[0].split("`")[1::2]] for part in (one, two)]
    named[1] = [name for line in two.splitlines() if line.startswith("- `")
                for name in line.replace(", as for", ":").partition(":")[0].split("`")[1::2]]
    assert named[0] == list(emergency.EXIT_DECLARATION_RULES) == _returned(emergency.exit_declaration_rule)
    assert named[1] == list(emergency.EXIT_PAIR_RULES) == _returned(emergency.exit_pair_rule)
    own = {*emergency.EXIT_DECLARATION_RULES, *emergency.EXIT_PAIR_RULES} - set(emergency.RULES)
    assert own == {"not_in_the_exit"}


def test_the_longest_rotation_of_a_validator_has_room_in_a_transaction():
    longest = {**rotation(0, 0, 20, 21), "nonce": 2**63 - 1, "fee": 2**63 - 1, "gas_limit": 2**63 - 1,
               "chain_id": "k" * 64}
    assert len(keys.canonical_json(longest)) < 118_000 < schemas.LIMITS["transaction_bytes"]
