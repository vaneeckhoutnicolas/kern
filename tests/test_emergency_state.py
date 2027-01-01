# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a state retains of an emergency, in kern.state.

docs/api-stability.md, section 9.12, gives a state the member `emergency`:
the record of an emergency of section 9.31, which the rules of a state of
section 9.31 read. Section 9.15 gives the record a genesis holds, the one
before the first crisis. These tests hold kern.state to them, on the world
of tests/emergency_world.py.

- The record is a member of every state, under its root, as every other
  member is: no default.
- A genesis holds the record before the first crisis: crisis 1, nothing
  declared, withdrawn, silenced, departed or punished, and no checkpoint
  before it, since the block of level 0 commits to the root of the genesis.

No node of this version conducts an emergency: it judges the objects of one
that a block of every day carries, and makes none.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import schema_reference as sch
from emergency_world import (NETWORK, at_level, declared, first_state, genesis, included, line, record, silence,
                             validator, withdrawn)
from kern import emergency, keys, schemas
from kern import state as kern_state

Refused = schemas.Refused
PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")


def refused(schema: str, value: Any) -> tuple[str, str]:
    with pytest.raises(Refused) as caught:
        kern_state.check(schema, value, NETWORK)
    return caught.value.rule, caught.value.where


def test_a_state_retains_its_record_of_an_emergency():
    state = first_state()
    assert state["emergency"] == emergency.first_record()
    kern_state.check("state", state, NETWORK)
    without = {name: item for name, item in state.items() if name != "emergency"}
    assert refused("state", without) == ("missing_field", "emergency")
    assert refused("state", {**state, "emergency": {**state["emergency"], "crisis": 0}}) == (
        "out_of_range", "emergency.crisis")
    kept = record(declarations={validator(0): [included(declared(0), 12)]})
    assert refused("state", {**state, "emergency": kept}) == (
        "inconsistent", f"emergency.declarations.{validator(0)}.0")
    kern_state.check("state", {**at_level(12), "emergency": kept}, NETWORK)


def _both(value: Any) -> tuple[tuple[str, str], tuple[str, str]]:
    """What kern.state and the reference of the schemas say of a state:
    `accepted`, or the rule that refuses it and the place it names."""
    try:
        kern_state.check("state", value, NETWORK)
        mine = ("accepted", "")
    except Refused as refusal:
        mine = (refusal.rule, refusal.where)
    try:
        sch.check("state", value, NETWORK)
        theirs = ("accepted", "")
    except sch.Refused as refusal:
        theirs = (refusal.rule, refusal.where)
    return mine, theirs


def test_the_module_and_the_reference_read_every_entry_of_the_record_alike():
    """The reference of the schemas reads each entry of the record with the
    form that the chapter of an emergency gives it (section 9.31), and a
    declaration kept under its validator, as kern.state does: the two name
    the same rule at the same place, whatever an entry holds."""
    state, holder, other = at_level(40), validator(0), validator(1)
    entry = included(declared(0), 12)
    gone = record(withdrawals={holder: [withdrawn(0, 30, bytes(range(48)))]})
    withdrawal, lines = gone["withdrawals"][holder][0], gone["backup_keys"][holder]
    signed = entry["declaration"]
    offence = {"validator": holder, "kind": "endorse", "crisis": 1, "round": 0}
    at = f"emergency.declarations.{holder}.0"
    cases = [
        ({"punished": [offence]}, ("accepted", "")),
        ({"punished": [{"proposal_id": "0" * 96}]}, ("unknown_field", "emergency.punished.0.proposal_id")),
        ({"punished": [{**offence, "kind": "propose"}]}, ("bad_text", "emergency.punished.0.kind")),
        ({"punished": [{name: value for name, value in offence.items() if name != "round"}]},
         ("missing_field", "emergency.punished.0.round")),
        ({"declarations": {holder: [entry]}, "backup_keys": {holder: [line(12, entry["backup_key"], "signed")]}},
         ("accepted", "")),
        (gone, ("accepted", "")),
        ({**gone, "withdrawals": {holder: [{**withdrawal, "emergency_key": keys.emergency_key_text(2, bytes(48))}]}},
         ("bad_key", f"emergency.withdrawals.{holder}.0.emergency_key")),
        ({"withdrawals": {holder: [{name: value for name, value in withdrawal.items() if name != "backup_key"}]}},
         ("missing_field", f"emergency.withdrawals.{holder}.0.backup_key")),
        ({"backup_keys": {holder: [{**lines[0], "role": "rotated"}]}},
         ("bad_text", f"emergency.backup_keys.{holder}.0.role")),
        ({"backup_keys": {holder: []}}, ("out_of_range", f"emergency.backup_keys.{holder}")),
        ({"backup_keys": {holder: lines[::-1]}}, ("inconsistent", f"emergency.backup_keys.{holder}.1")),
        ({"crisis": 2, "withdrawals": {holder: [withdrawal]}, "backup_keys": {holder: lines}},
         ("inconsistent", f"emergency.withdrawals.{holder}.0")),
        ({"declarations": {holder: [{**entry, "declaration": {
            name: value for name, value in signed.items() if name != "signature"}}]}},
         ("inconsistent", f"{at}.declaration.signature")),
        ({"declarations": {holder: [entry, entry]}}, ("inconsistent", f"emergency.declarations.{holder}")),
        ({"declarations": {holder: [{"from": 0, **entry}]}}, ("unknown_field", f"{at}.from")),
        ({"declarations": {other: [entry]}},
         ("inconsistent", f"emergency.declarations.{other}.0.declaration.validator")),
        ({"declarations": {holder: [{**entry, "declaration": {**signed, "emergency_key": keys.emergency_key_text(
            2, bytes(48))}}]}}, ("bad_key", f"{at}.declaration.emergency_key")),
        ({"declarations": {holder: [{**entry, "declaration": {**signed, "signature": keys.hash_signature_text(
            3, bytes(keys.HASH_SIGNATURE_BYTES[3]))}}]}}, ("bad_signature", f"{at}.declaration.signature")),
        ({"declarations": {holder: [{**entry, "declaration": {**signed, "anchor": {"level": 1, "round": 0}}}]}},
         ("missing_field", f"{at}.declaration.anchor.block_hash")),
    ]
    for members, expected in cases:
        mine, theirs = _both({**state, "emergency": {**state["emergency"], **members}})
        assert mine == theirs == expected, (expected, mine, theirs)


def test_the_record_before_the_first_crisis_names_no_checkpoint():
    first = emergency.first_record()
    assert first == {"crisis": 1, "checkpoint": "0" * 96, "declarations": {}, "withdrawals": {}, "backup_keys": {},
                     "silenced": [], "punished": [], "exit_votes": {}}
    assert first["checkpoint"] == kern_state.FIRST_PARENT
    # The block of level 0 commits to the root of the genesis, record included: the genesis cannot name it.
    other = copy.deepcopy(genesis())
    other["state"]["emergency"]["silenced"] = [silence(1)]
    assert kern_state.first_block_hash(other) != kern_state.first_block_hash(genesis())


@pytest.mark.parametrize("change", ["declarations", "withdrawals", "backup_keys", "silenced", "punished", "crisis",
                                    "checkpoint"])
def test_a_genesis_holds_the_record_before_the_first_crisis(change):
    kern_state.check("genesis", genesis(), NETWORK)
    changed = copy.deepcopy(genesis())
    members = {
        "declarations": {validator(0): [included(declared(0), 0)]},
        "withdrawals": {validator(1): [withdrawn(0, 0, bytes(range(48)))]},
        "backup_keys": {validator(1): [line(0, bytes(range(48)), "named")]},
        "silenced": [silence(1)],
        "punished": [{"validator": validator(2), "kind": "endorse", "crisis": 1, "round": 0}],
        "crisis": 2, "checkpoint": "ab" * 48}
    changed["state"]["emergency"] = record(**{change: members[change]})
    if change != "crisis":                                             # the history of the state says its crisis
        kern_state.check("state", changed["state"], NETWORK)           # a record a state may hold
    where = "state.emergency.crisis" if change == "crisis" else "state.emergency"
    assert refused("genesis", changed) == ("inconsistent", where)


def test_the_root_of_a_state_covers_its_record_of_an_emergency():
    state = first_state()
    for function in ("json", "trie"):
        before = {**state, "state_root_function": function}
        after = {**before, "emergency": {**state["emergency"], "silenced": [silence(2)]}}
        assert kern_state.state_root(NETWORK, before) != kern_state.state_root(NETWORK, after), function


def test_the_page_and_the_reference_give_the_state_its_record():
    assert [name for name, _, _ in kern_state.STATE.fields][-3:] == ["emergency", "regimes", "schemes"]
    assert [(name, required) for name, _, required in kern_state.STATE.fields] == [
        (name, presence == "required") for name, _, presence in sch.STATE.fields]
    said = " ".join(PAGE[PAGE.index("\n### 9.12 "):PAGE.index("\n### 9.13 ")].split())
    assert "| `emergency` | `emergency record` | required |" in said
    genesis_part = " ".join(PAGE[PAGE.index("\n### 9.15 "):PAGE.index("\n### 9.16 ")].split())
    assert ("`emergency` is the record before the first crisis: crisis 1, no checkpoint before it, and nothing "
            "declared, withdrawn, silenced or punished, and no vote for the exit.") in genesis_part
