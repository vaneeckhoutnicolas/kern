# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The backup key of an address through an emergency, the exit from it and the crisis after it.

docs/api-stability.md, sections 9.14 and 9.31, says which backup key counts
for an address at a level. What these tests hold, beside those of
tests/test_emergency.py, which stop at a first departure:

- a key that waited when the scheme which authorized it was retired never
  counts, in no regime after it;
- a new backup key waits when, and only when, the key that authorizes it
  is of a scheme that an emergency can retire;
- a backup key that has authorized a declaration or a rescue authorizes
  nothing more, by the entry without a backup key that it opened;
- the record of an emergency is of one crisis: its rules read that one,
  and the next crisis starts with a record of its own, which keeps the
  table of backup keys (tests/test_backup_key_table.py).

No node of this version conducts an emergency: it judges the objects of one
that a block of every day carries, and makes none.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import continuity_reference as cr
from emergency_world import (FIRST_BLOCK, NETWORK, VECTORS, anchor, at_level, backup_public_key, backup_seed,
                             declared, departed, fast_declaration, hybrid, included, record, unsigned, validator,
                             withdrawn)
from kern import emergency, keys, transition
from kern import state as kern_state
from test_hash_keys import TESTED, TOY

HOLDER = validator(0)
WAIT = 400                                      # `backup_key_delay_blocks` of the states of these tests


def key_of(number: int) -> bytes:
    """The backup key of the backup seed of a number."""
    return backup_public_key(backup_seed(number))


def hybrid_entry(level: int, key: int, backup: int) -> dict:
    return {"from": level, "public_key": keys.public_key_text(hybrid(key).public_key),
            "backup_key": keys.backup_key_text(key_of(backup))}


def hash_entry(level: int, seed: int, backup: int | None = None, scheme: int = 3) -> dict:
    """An entry whose public key is built on hash functions: a filler, one per number."""
    text = keys.emergency_key_text(scheme, bytes([seed]) * 48)
    return {"from": level, "public_key": text,
            **({} if backup is None else {"backup_key": keys.backup_key_text(key_of(backup))})}


def held(state: dict, *entries: dict) -> dict:
    """The state, with the first entry of validator 0 and those given after it."""
    return {**state, "keys": {**state["keys"], HOLDER: [state["keys"][HOLDER][0], *entries]}}


def backup_at(state: dict, level: int, kept: dict | None = None) -> bytes | None:
    return emergency.backup_key(state, kept or record(), HOLDER, level)


# ---------------------------------------------------------------------------
# A key that waited at a retirement, and what waits
# ---------------------------------------------------------------------------

def test_a_key_that_waited_at_a_departure_counts_in_no_later_regime():
    """A rotation forged at level 1,000,000, a departure at 1,500,000, an
    exit at 2,300,000, then a normal regime and a second departure: the
    forged key counts at none of these levels, and the key of the genesis
    stays the one of the address."""
    state = at_level(5_000_000, backup_key_delay_blocks=1_209_600)
    state = held(departed(state, 1_500_000, 4_000_000), hybrid_entry(1_000_000, 7, 7))
    state["regimes"][2]["level"], state["regimes"][3]["level"] = 2_300_000, 3_000_000
    assert [entry["level"] for entry in state["regimes"]] == [0, 1_500_000, 2_300_000, 3_000_000, 4_000_000]
    for level in (1_499_999, 1_500_000, 2_209_600, 2_209_601, 2_300_000, 3_000_000, 4_000_000, 4_500_000):
        assert backup_at(state, level) == key_of(0), level


def test_a_key_waits_for_the_retirement_of_the_scheme_that_authorized_it(monkeypatch):
    """Two schemes of every day, one after the other: the first emergency
    retires scheme 1, the second the scheme of this test. A key that a
    rotation of the second recorded and that waited at the second
    departure never counts either; a key that a rotation of the second
    recorded after the first departure has nothing to do with the first."""
    monkeypatch.setitem(keys.SCHEMES, TESTED, TOY)
    tested = {"from": 700, "public_key": "kpk4." + "07" * 32, "backup_key": keys.backup_key_text(key_of(5))}
    state = departed(at_level(5_000), 100, 2_000)
    state["schemes"] = state["schemes"] + [{"scheme": TESTED, "status": "retired", "retired_at": 2_000}]
    rotated = {"public_key": "kpk4." + "08" * 32, "backup_key": keys.backup_key_text(key_of(6))}
    for level, counts in ((2_000 - WAIT - 1, True), (2_000 - WAIT, False), (1_999, False), (2_000, False)):
        waiting = held(state, hash_entry(100, 1), tested, {"from": level, **rotated})
        assert backup_at(waiting, 4_000) == key_of(6 if counts else 5), level
        # The key that a hash key authorized has counted since its own level, through both departures.
        assert backup_at(waiting, 700) == key_of(5)


def test_a_rotation_a_hash_key_authorizes_counts_from_the_next_level():
    """The wait protects a backup key from whoever forges the key that
    authorizes the rotation: no emergency retires a key built on hash
    functions alone, and the backup key it records counts with its public key."""
    state = held(departed(at_level(200), 100), hash_entry(100, 1), hash_entry(150, 2, 6))
    assert [backup_at(state, level) for level in (99, 100, 149, 150, 151)] == [
        key_of(0), None, None, key_of(6), key_of(6)]
    assert [kern_state.current_backup_key(state, HOLDER, level) for level in (99, 149, 150)] == [
        key_of(0), None, key_of(6)]
    # The rotation before the departure, that a hybrid key authorizes, waits as ever.
    calm = held(at_level(1_000), hybrid_entry(150, 5, 6))
    for read in (backup_at, lambda state, level: kern_state.current_backup_key(state, HOLDER, level)):
        assert [read(calm, level) for level in (150, 150 + WAIT - 1, 150 + WAIT)] == [key_of(0), key_of(0), key_of(6)]
    # A second rotation of a hash key replaces the first at once.
    twice = held(departed(at_level(200), 100), hash_entry(100, 1), hash_entry(150, 2, 6), hash_entry(151, 3, 5))
    assert [backup_at(twice, level) for level in (150, 151)] == [key_of(6), key_of(5)]


# ---------------------------------------------------------------------------
# A key that has authorized, and an address without a backup key
# ---------------------------------------------------------------------------

def test_a_backup_key_that_signed_stays_spent_after_a_change_of_crisis():
    """The declaration of validator 0 was in a first emergency block of
    level 100: its entry has no backup key. In the second crisis, whose
    record holds nothing of the first, its key of the genesis declares
    nothing: the address has no backup key until a rotation brings one."""
    calm = departed(at_level(600), 100, 700)
    calm = {**calm, "regimes": calm["regimes"][:-1]}
    second = {**emergency.first_record(), "crisis": 2, "checkpoint": FIRST_BLOCK}
    spent = held(calm, hash_entry(100, 1))
    declaration = declared(0, crisis=2)
    assert emergency.declaration_rule(NETWORK, spent, second, declaration, 601) == "no_backup_key"
    # Not even the key of a rotation that waited when the declaration was made.
    waiting = held(calm, hybrid_entry(90, 7, 7), hash_entry(100, 1))
    assert backup_at(waiting, 601, second) is None and backup_at(waiting, 99 + WAIT, second) is None
    # A new backup key declares, and the one before it still does not.
    armed = held(calm, hash_entry(100, 1), hash_entry(300, 2, 6))
    assert emergency.declaration_rule(NETWORK, armed, second, fast_declaration(backup_seed(6), HOLDER, 2), 601) is None
    assert emergency.declaration_rule(NETWORK, armed, second, declaration, 601) == "wrong_backup_signature"


def test_an_address_without_a_backup_key_that_counts_has_none_and_never_another():
    state = held(departed(at_level(600), 100), hash_entry(100, 1))
    assert backup_at(state, 600) is None and backup_at(state, 99) == key_of(0)
    # The key of a withdrawal that a block included before the declaration of the first block has signed it: no more.
    kept = record(withdrawals={HOLDER: [withdrawn(0, 50, key_of(6))]})
    assert backup_at(state, 99, kept) == key_of(6) and backup_at(state, 100, kept) is None
    assert not emergency._counted(state, record(), HOLDER, keys.backup_key_text(key_of(7)), 600)
    assert emergency._counted(state, record(), HOLDER, keys.backup_key_text(key_of(0)), 600)


def test_a_rotation_to_a_backup_key_a_withdrawal_named_is_refused():
    """The registry and the withdrawals of the record are looked at alike,
    whatever crisis the record is of."""
    kept = {**record(withdrawals={HOLDER: [withdrawn(0, 50, key_of(6))]}), "crisis": 2}
    registry = held(at_level(100))["keys"]
    tx = {"kind": "rotate_key", "sender": HOLDER, "params": {
        "new_public_key": keys.public_key_text(hybrid(5).public_key),
        "new_backup_key": keys.backup_key_text(key_of(6))}}
    assert transition.rotate(NETWORK, {"level": 100, "keys": registry, "emergency": kept}, [tx])["did"] == [
        "earlier_backup_key"]
    for spent in (0, 6):
        # One it had before the entry that has none, and one that a hash key authorized since.
        registry = held(at_level(100), hash_entry(20, 1), hash_entry(30, 2, 6))["keys"]
        named = {**tx, "params": {**tx["params"], "new_backup_key": keys.backup_key_text(key_of(spent))}}
        assert transition.rotate(NETWORK, {"level": 100, "keys": registry}, [named])["did"] == ["earlier_backup_key"]


# ---------------------------------------------------------------------------
# The record of one crisis
# ---------------------------------------------------------------------------

def test_a_new_crisis_counts_its_own_declarations_and_its_own_withdrawals():
    state = at_level(600)
    standing = record(declarations={HOLDER: [included(declared(0, tag="b"), 20, 8)]})
    assert emergency.declaration_rule(NETWORK, state, standing, unsigned(0), 601) == "declared_already"
    # That of crisis 2 is judged by its signature: these are zero bytes.
    assert emergency.declaration_rule(NETWORK, state, {**standing, "crisis": 2}, unsigned(0, crisis=2), 601) == (
        "wrong_backup_signature")
    gone = record(withdrawals={HOLDER: [withdrawn(n, 30 + n, bytes([n]) * 48) for n in range(64)]})
    first = {"validator": HOLDER, "crisis": 1, "sequence": 64, "new_backup_key": keys.backup_key_text(key_of(9)),
             "declaration": unsigned(0, sequence=64), "signature": keys.hash_signature_text(3, bytes(35_664))}
    assert emergency.withdrawal_rule(NETWORK, state, gone, first, 601) == "withdrawals_full"
    later = {**first, "crisis": 2, "sequence": 0, "declaration": unsigned(0, crisis=2)}
    assert emergency.withdrawal_rule(NETWORK, state, {**gone, "crisis": 2}, later, 601) == "wrong_backup_signature"


def test_a_declaration_of_an_earlier_crisis_no_longer_mutes_its_validator():
    kept = record(declarations={HOLDER: [included(declared(0), 20)]})
    assert emergency.declared(kept, HOLDER, 21)
    assert not emergency.declared({**kept, "crisis": 2}, HOLDER, 21)
    both = {**record(declarations={HOLDER: [included(declared(0), 20), included(unsigned(0, crisis=2), 50)]}),
            "crisis": 2}
    assert [emergency.declared(both, HOLDER, level) for level in (21, 50, 51)] == [False, False, True]


def test_the_record_of_the_next_crisis():
    """When a network goes back from an exit to a normal regime, the record
    passes to the next crisis and holds, of the one before, the table of
    backup keys alone; its checkpoint is the first emergency block of the
    crisis that is over."""
    state = departed(at_level(200), 100, 300)
    state = {**state, "regimes": state["regimes"][:3]}
    state["emergency"] = record(declarations={HOLDER: [included(declared(0), 20)]},
                                withdrawals={validator(1): [withdrawn(0, 30, key_of(6))]},
                                silenced=[{"validator": validator(2), "crisis": 1}],
                                punished=[{"validator": validator(3), "kind": "endorse", "crisis": 1, "round": 0}],
                                exit_votes={validator(3): 100})
    state["emergency"]["exit_level"] = state["regimes"][-1]["level"]
    assert emergency.next_record(state) == {"crisis": 2, "checkpoint": FIRST_BLOCK, "declarations": {},
                                            "withdrawals": {}, "silenced": [], "punished": [], "exit_votes": {},
                                            "backup_keys": state["emergency"]["backup_keys"]}
    assert set(state["emergency"]["backup_keys"]) == {HOLDER, validator(1)}
    emergency.check("emergency record", emergency.next_record(state), NETWORK)
    after = {**state, "regimes": [*state["regimes"], {"regime": "normal", "level": 150, "crisis": 1}],
             "emergency": emergency.next_record(state)}
    kern_state.check("state", after, NETWORK)
    for passages in (1, 2):
        with pytest.raises(ValueError):
            emergency.next_record({**state, "regimes": state["regimes"][:passages]})


def test_a_declaration_and_a_withdrawal_have_no_place_after_an_exit():
    state = departed(at_level(200), 100, 300)
    out = {**state, "regimes": state["regimes"][:3]}
    assert out["regimes"][-1]["regime"] == "exit"
    assert emergency.declaration_rule(NETWORK, out, record(), declared(0), 201) == "after_the_exit"
    # During the emergency a declaration that comes late is still one.
    broken = {**state, "regimes": state["regimes"][:2]}
    assert emergency.declaration_rule(NETWORK, broken, record(), declared(0), 201) is None
    withdrawal = {"validator": HOLDER, "crisis": 1, "sequence": 0}
    for gone in (out, broken):
        assert emergency.withdrawal_rule(NETWORK, gone, record(), withdrawal, 201) == "in_emergency"


# ---------------------------------------------------------------------------
# The vectors and the page
# ---------------------------------------------------------------------------

def test_the_vectors_give_the_backup_key_of_a_level_through_two_crises():
    family = VECTORS["exit"]["backup_keys"]
    names = {case["key"] for case in family["cases"]}
    assert len(family["cases"]) == 24 and None in names and len(names) >= 5
    for case in family["cases"]:
        state = {**family["state"], "regimes": case["regimes"], "schemes": case["schemes"], "keys": case["keys"]}
        found = emergency.backup_key(state, case["record"], case["holder"], case["level"])
        assert (None if found is None else keys.backup_key_text(found)) == case["key"], case["why"]
    assert json.dumps(family["state"]["constants"]) == json.dumps({"backup_key_delay_blocks": cr.WAIT})


def test_the_page_says_when_a_backup_key_waits():
    page = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")
    registry = " ".join(page[page.index("\n### 9.14 "):page.index("\n### 9.15 ")].split())
    judged = " ".join(page[page.index("\n### 9.31 "):page.index("\n### 9.32 ")].split())
    assert ("A new backup key waits when the key that authorizes its rotation is of a scheme that an emergency can "
            "retire, and only then") in registry
    assert "An entry without a backup key leaves the address without one from its `from`" in registry
    assert "never counts, in any regime after it" in judged
    assert "The record is of one crisis" in judged
