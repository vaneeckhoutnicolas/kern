# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a block of normal operation does with the objects of an emergency it carries, in kern.transition.

docs/api-stability.md, section 9.16, says that in the first step of a
block the objects of an emergency it carries are judged, in their order,
each on what those before it leave, by the rules of section 9.31, and
recorded in the record of the state. These tests hold kern.transition to
it, on the world of tests/emergency_world.py: the state of these tests at
level 25, and the blocks of level 26 that validator 2 proposes.

- A declaration is recorded with the level of its block and the backup
  key that signed it; from the next level, its validator signs nothing
  with its hybrid key.
- A withdrawal is recorded with its new backup key, current from the next
  level, from which its validator signs again.
- A pair of declarations of one backup key silences the emergency key of
  its validator, and takes 30 parts of 100 of its stake and of the
  tranches that back it: all of it is burned.
- An object that breaks a rule makes its block invalid.

The node applies each block it takes with kern.transition (kern.ledger).
"""

from __future__ import annotations

import copy
import functools
import hashlib
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
from emergency_world import (NETWORK, any_signature, at_level, backup_public_key, backup_seed, declared, formed, hybrid,
                             included, record, silence, unsigned, validator, withdrawn)
from kern import emergency, keys, schemas, transition
from kern import state as kern_state

PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")
NEW_SEED = hashlib.sha256(b"kern tests: the new backup seed of validator 1").digest()


def state_at(level: int = 25, **members: Any) -> dict:
    """The state of these tests at `level`, each validator holding what pays
    its fees, with the record members given."""
    state = at_level(level)
    for number in range(4):
        state["balances"][validator(number)] = chain_v1.FUNDS
    state["total_supply"] += 4 * chain_v1.FUNDS
    state["emergency"] = record(**members)
    return state


def parent_of(state: dict) -> dict:
    level = state["level"]
    digest = lambda tag: hashlib.sha3_384(f"kern tests: {tag} {level}".encode()).hexdigest()   # noqa: E731
    return {"version": 1, "level": level, "payload_round": 0, "timestamp": chain_v1.MOMENT + level,
            "parent_hash": digest("parent"), "state_root": digest("state"), "txs_root": digest("txs"),
            "witness_root": digest("witnesses"), "draw_salt": "5a" * 16, "proposer": validator(0)}


def carrying(state: dict, objects: list, transactions: tuple = ()) -> dict:
    """The block of the next level that validator 2 proposes, with these
    objects of an emergency and these transactions, committing to the
    state they lead to, or to none."""
    parent = parent_of(state)
    header = {"version": 1, "level": state["level"] + 1, "payload_round": 0, "timestamp": parent["timestamp"] + 1,
              "parent_hash": schemas.block_hash(NETWORK, parent).hex(), "state_root": chain_v1.NO_ROOT,
              "txs_root": schemas.txs_root(NETWORK, list(transactions)).hex(),
              "witness_root": schemas.witness_root(NETWORK, list(transactions)).hex(),
              "draw_salt": "5a" * 16, "proposer": validator(2),
              "emergency_root": schemas.emergency_root(NETWORK, objects).hex()}
    block = {"header": header, "transactions": list(transactions), "emergency": objects}
    led = transition.transition(NETWORK, state, {**block, "header": {**header, "signature": any_signature(state)}})
    if led["valid"]:
        header["state_root"] = kern_state.state_root(NETWORK, led["state"]).hex()
    return {**block, "header": {**header, "signature": schemas.sign_header(hybrid(2), header)}}


@functools.lru_cache(maxsize=None)
def _withdrawal() -> str:
    """The withdrawal of the declaration of validator 1, signed once by its emergency key."""
    return json.dumps(emergency.withdraw(backup_seed(1), NETWORK, declared(1), backup_public_key(NEW_SEED),
                                         deterministic=True))


def withdrawal() -> dict:
    return json.loads(_withdrawal())


def test_a_block_records_the_declaration_it_carries():
    state = state_at()
    block = carrying(state, [declared(1)])
    schemas.check("block", block, NETWORK)
    result = transition.apply(NETWORK, state, block)
    assert result["valid"], result
    kept = result["state"]["emergency"]
    assert kept["declarations"] == {validator(1): [included(declared(1), 26, 1)]}
    kern_state.check("state", result["state"], NETWORK)
    assert not emergency.declared(kept, validator(1), 26) and emergency.declared(kept, validator(1), 27)
    # Everything else the block does is what it does without the declaration.
    plain = transition.transition(NETWORK, state, formed(state, parent_hash=block["header"]["parent_hash"]))
    assert {name: item for name, item in result["state"].items() if name != "emergency"} == {
        name: item for name, item in plain["state"].items() if name != "emergency"}


def test_a_declaration_included_again_changes_nothing():
    state = state_at(declarations={validator(1): [included(declared(1), 24, 1)]})
    result = transition.transition(NETWORK, state, carrying(state, [declared(1)]))
    assert result["valid"] and result["state"]["emergency"] == state["emergency"]


@pytest.mark.parametrize("change, rule", [
    ({"sequence": 1}, "wrong_sequence"), ({"crisis": 2}, "not_this_crisis"),
    ({"validator": chain_v1.address("nobody", NETWORK)}, "outside_the_validators"), ({}, "wrong_backup_signature")])
def test_a_block_with_a_declaration_that_breaks_a_rule_is_invalid(change, rule):
    state = state_at()
    objects = [declared(3), unsigned(1, **change)]
    block = carrying(state, objects)
    assert block["header"]["state_root"] == chain_v1.NO_ROOT
    assert transition.transition(NETWORK, state, block) == {"valid": False, "rule": rule, "object": 1}


def test_a_block_leaves_the_record_within_its_bounds():
    """A validator has one declaration that stands (section 9.31): a block
    that carries another is invalid, and the state it leaves always passes
    the form of a state. Here the one that stands is signed by a key before
    the one of today."""
    state = state_at(declarations={validator(1): [included(declared(1, tag="b"), 20, 5)]})
    kern_state.check("state", state, NETWORK)
    assert transition.transition(NETWORK, state, carrying(state, [declared(1)])) == {
        "valid": False, "rule": "declared_already", "object": 0}
    # Once it is withdrawn, the next one is recorded beside it.
    earlier = state_at(declarations={validator(1): [included(declared(1, tag="b"), 20, 5)]},
                       withdrawals={validator(1): [withdrawn(0, 22, backup_public_key(NEW_SEED))]})
    result = transition.apply(NETWORK, earlier, carrying(earlier, [declared(1, sequence=1, seed=NEW_SEED)]))
    assert result["valid"], result
    kern_state.check("state", result["state"], NETWORK)
    assert ["signature" in entry["declaration"] for entry in
            result["state"]["emergency"]["declarations"][validator(1)]] == [False, True]


def test_a_withdrawal_in_a_block_rearms_its_validator():
    state = state_at(declarations={validator(1): [included(declared(1), 20, 1)]})
    result = transition.apply(NETWORK, state, carrying(state, [withdrawal()]))
    assert result["valid"], result
    kept = result["state"]["emergency"]
    named = keys.backup_key_text(backup_public_key(NEW_SEED))
    assert [(entry["level"], entry["sequence"], entry["new_backup_key"])
            for entry in kept["withdrawals"][validator(1)]] == [(26, 0, named)]
    assert emergency.declared(kept, validator(1), 26) and not emergency.declared(kept, validator(1), 27)
    # The new backup key is current from the next level, without the wait of a rotation.
    assert emergency.backup_key(result["state"], kept, validator(1), 26) == backup_public_key(backup_seed(1))
    assert emergency.backup_key(result["state"], kept, validator(1), 27) == backup_public_key(NEW_SEED)


def test_the_declaration_of_the_next_sequence_waits_for_the_level_after_the_withdrawal():
    state = state_at(declarations={validator(1): [included(declared(1), 20, 1)]})
    following = declared(1, sequence=1, seed=NEW_SEED)
    # In the block of the withdrawal the new backup key is not current yet: the key of that level is the one
    # that signed the declaration withdrawn, and it authorizes nothing new.
    assert transition.transition(NETWORK, state, carrying(state, [withdrawal(), following])) == {
        "valid": False, "rule": "backup_key_spent", "object": 1}
    assert transition.transition(NETWORK, state, carrying(state, [following, withdrawal()])) == {
        "valid": False, "rule": "wrong_sequence", "object": 0}
    after = transition.apply(NETWORK, state, carrying(state, [withdrawal()]))["state"]
    result = transition.apply(NETWORK, after, carrying(after, [following]))
    assert result["valid"], result
    assert [entry["declaration"]["sequence"] for entry in result["state"]["emergency"]["declarations"][
        validator(1)]] == [0, 1]
    assert emergency.declared(result["state"]["emergency"], validator(1), 28)


def test_a_pair_of_declarations_silences_and_slashes_its_validator():
    state = state_at()
    pair = emergency.declaration_pair(backup_public_key(backup_seed(1)), declared(1), declared(1, tag="b"))
    stake = next(entry["stake"] for entry in state["validators"] if entry["address"] == validator(1))
    result = transition.apply(NETWORK, state, carrying(state, [pair]))
    assert result["valid"], result
    after = result["state"]
    assert after["emergency"]["silenced"] == [silence(1)]
    taken = stake * 30 // 100
    assert next(entry["stake"] for entry in after["validators"] if entry["address"] == validator(1)) == stake - taken
    # The tenth a report pays its sender is burned too: an object of an emergency has no author to pay. The
    # state still holds what its supply says, and no account but the proposer, whom the block rewards, gains.
    kern_state.check("state", after, NETWORK)
    for number in (0, 1, 3):
        assert after["balances"][validator(number)] == state["balances"][validator(number)], number
    # A second pair of the same validator is a fault punished once.
    again = transition.transition(NETWORK, after, carrying(after, [pair]))
    assert again == {"valid": False, "rule": "silenced_already", "object": 0}


def rotation_by(number: int, nonce: int, newer: keys.Keypair, backup: bytes) -> dict:
    """The `rotate_key` of validator `number` to the hybrid key `newer` and
    to the backup key `backup`: signed by its hybrid key, and by `newer` in
    the context `kern.rotate`."""
    params = {"new_public_key": keys.public_key_text(newer.public_key), "new_backup_key": keys.backup_key_text(backup)}
    tx = {"kind": "rotate_key", "sender": validator(number), "nonce": nonce, "fee": chain_v1.FEE, "gas_limit": 10_000,
          "chain_id": chain_v1.CHAIN, "params": params}
    tx = {**tx, "signature": schemas.sign_transaction(hybrid(number), tx)}
    return {**tx, "second_signature": schemas.sign_transaction(newer, tx, "kern.rotate")}


def with_transactions(state: dict, transactions: list) -> dict:
    """The block of the next level that validator 2 proposes, with these
    transactions and no object of an emergency."""
    proposer = SimpleNamespace(network_id=NETWORK, address=validator(2))
    return chain_v1.block(state, parent_of(state), proposer, transactions, signer=hybrid(2))  # type: ignore[arg-type]


def test_a_rotation_to_the_backup_key_that_a_withdrawal_named_fails():
    """A rotation fails `earlier_backup_key` when its new backup key is one
    that the table of the record holds for its sender, of any crisis
    (section 9.16): its sender has had that key. Validator 1
    declared at level 20, and its withdrawal, at level 22, named a new
    backup key; at level 26 a rotation of validator 1 names it again."""
    named = backup_public_key(NEW_SEED)
    withdrawn_at_22 = {validator(1): [withdrawn(0, 22, named)]}
    state = state_at(25, declarations={validator(1): [included(declared(1), 20, 1)]}, withdrawals=withdrawn_at_22)
    newer = keys.Keypair(hashlib.sha256(b"kern tests: a new hybrid key of validator 1").digest(), NETWORK)
    again = transition.transition(NETWORK, state, with_transactions(state, [rotation_by(1, 0, newer, named)]))
    assert again["valid"] and again["failed"] == [0], again
    assert again["state"]["keys"][validator(1)] == state["keys"][validator(1)]
    later = copy.deepcopy(state)
    later["emergency"]["crisis"] = 2
    assert transition.transition(NETWORK, later, with_transactions(later, [rotation_by(1, 0, newer, named)]))[
        "failed"] == [0]
    fresh = rotation_by(1, 0, newer, backup_public_key(backup_seed(6)))
    done = transition.transition(NETWORK, state, with_transactions(state, [fresh]))
    assert done["valid"] and done["failed"] == [] and len(done["state"]["keys"][validator(1)]) == 2
    # What the rotations of a block do, read alone, holds the same rule when it is given the record.
    before = {"level": 26, "keys": state["keys"], "emergency": state["emergency"]}
    assert transition.rotate(NETWORK, before, [rotation_by(1, 0, newer, named)])["did"] == ["earlier_backup_key"]
    assert transition.rotate(NETWORK, before, [fresh])["did"] == ["rotated"]


def test_no_entry_of_the_key_registry_takes_a_backup_key_that_a_withdrawal_named_before_it():
    """A state holds no entry of `keys` whose backup key the table of its
    record holds for that address, by a block before the entry's `from`
    (section 9.12): the rule of a rotation, read on a state. A rotation
    that recorded the key before the withdrawal named it, which the rule of
    a withdrawal lets through while its wait is not over, is no breach."""
    holder, key = validator(1), backup_public_key(NEW_SEED)
    newer = keys.Keypair(hashlib.sha256(b"kern tests: a new hybrid key of validator 1").digest(), NETWORK)
    entry = {"public_key": keys.public_key_text(newer.public_key), "backup_key": keys.backup_key_text(key)}
    named = {holder: [withdrawn(0, 22, key)]}
    after = state_at(25, declarations={holder: [included(declared(1), 20, 1)]}, withdrawals=named)
    after["keys"][holder].append({"from": 23, **entry})
    after["nonces"][holder] = 1
    with pytest.raises(kern_state.Refused) as caught:
        kern_state.check("state", after, NETWORK)
    assert (caught.value.rule, caught.value.where) == ("inconsistent", f"keys.{holder}.1")
    before = copy.deepcopy(after)
    before["keys"][holder][1]["from"] = 22
    kern_state.check("state", before, NETWORK)


def test_objects_of_an_emergency_and_transactions_share_the_size_the_state_allows():
    state = state_at()
    each = len(keys.canonical_json(declared(1)))
    state["parameters"]["max_block_bytes"] = each + 100
    unsigned_tx = {"kind": "transfer", "sender": validator(3), "nonce": 0, "fee": chain_v1.FEE, "gas_limit": 10_000,
                   "chain_id": chain_v1.CHAIN, "recipient": validator(2), "amount": 1}
    tx = {**unsigned_tx, "signature": schemas.sign_transaction(hybrid(3), unsigned_tx)}
    assert transition.transition(NETWORK, state, carrying(state, [declared(1)]))["valid"]
    assert transition.transition(NETWORK, state, carrying(state, [declared(1)], (tx,))) == {
        "valid": False, "rule": "block_too_large"}


def test_the_page_says_what_a_block_does_with_the_objects_of_an_emergency():
    said = " ".join(PAGE[PAGE.index("\n### 9.16 "):PAGE.index("\n### 9.17 ")].split())
    for sentence in ("Then the objects of an emergency that the block carries are judged and recorded, in their "
                     "order. The transactions of the block see that level, and that record.",
                     "Each object is judged on the state as the objects before it left it, at the level of the block, "
                     "by the rules of section 9.31",
                     "takes at once 30 parts of 100 of the stake of its validator and of the tranches that back it "
                     "(section 9.17)", "All of it is burned, the tenth a report pays its sender included"):
        assert sentence in said, sentence
