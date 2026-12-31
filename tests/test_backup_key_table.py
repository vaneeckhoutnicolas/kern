# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The table of backup keys that the record of an emergency keeps through every crisis.

docs/api-stability.md, section 9.31, says what the record of an emergency
holds: the declarations and the withdrawals of its crisis, and, for each
address, a table of the backup keys that signed a declaration or that a
withdrawal named, which no change of crisis empties. What these tests hold:

- each declaration a block takes, included or carried by its withdrawal,
  and each withdrawal, writes its line;
- every rule on which backup key counts, has counted or has signed reads
  the table, in the crisis of the record and in those after it;
- a validator can declare after its last withdrawal, and never the
  contrary: it is the withdrawal that the bound refuses;
- the traces of a crisis and the table say the same thing, or the record
  is refused.

No node of this version conducts an emergency: it judges the objects of one
that a block of every day carries, and makes none.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import schema_reference as sch
import test_emergency_in_a_block as in_a_block
from emergency_world import (NETWORK, anchor, at_level, backup_public_key, backup_seed, declared, departed,
                             fast_declaration, hybrid, included, line, lines_of, record, silence, unsigned, validator,
                             withdrawn)
from kern import emergency, keys, transition
from kern import state as kern_state
from kern.schemas import Refused

HOLDER = validator(0)
PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")


def refused(schema: str, value: dict) -> tuple[str, str]:
    """The rule a form refuses a value by, and where."""
    with pytest.raises(Refused) as caught:
        emergency.check(schema, value, NETWORK)
    return caught.value.rule, caught.value.where


def key_of(number: int) -> bytes:
    return backup_public_key(backup_seed(number))


def text_of(number: int) -> str:
    return keys.backup_key_text(key_of(number))


def rotated(state: dict, level: int, number: int) -> dict:
    """The state, with a rotation of validator 0, in the block before a
    level, to the hybrid key and the backup key of a number."""
    entry = {"from": level, "public_key": keys.public_key_text(hybrid(number).public_key),
             "backup_key": text_of(number)}
    return {**state, "keys": {**state["keys"], HOLDER: [state["keys"][HOLDER][0], entry]}}


def after_a_crisis(kept: dict, **constants: int) -> dict:
    """The state of level 600 of a network that left its first emergency,
    of level 100, and came back to a normal regime: its record is the next
    one of `kept`."""
    state = departed(at_level(600, **constants), 100, 700)
    state = {**state, "regimes": state["regimes"][:-1]}
    left = {**state, "regimes": state["regimes"][:3], "emergency": kept}
    return {**state, "emergency": emergency.next_record(left)}


# ---------------------------------------------------------------------------
# Through a change of crisis
# ---------------------------------------------------------------------------

def withdrew() -> dict:
    """The record of the first crisis for validator 0, which declared at
    level 20 and withdrew at level 30, naming the backup key of number 6."""
    return record(declarations={HOLDER: [included(declared(0), 20)]},
                  withdrawals={HOLDER: [withdrawn(0, 30, key_of(6))]})


def test_the_key_a_withdrawal_named_stays_the_key_of_the_address_after_a_change_of_crisis():
    state = after_a_crisis(withdrew())
    assert state["emergency"]["withdrawals"] == {}
    for level in (31, 99, 100, 101, 102, 601):
        assert emergency.backup_key(state, state["emergency"], HOLDER, level) == key_of(6), level


def test_a_key_that_signed_a_declaration_later_withdrawn_declares_in_no_later_crisis():
    state = after_a_crisis(withdrew())
    again = declared(0, crisis=2)
    assert emergency.declaration_rule(NETWORK, state, state["emergency"], again, 601) == "wrong_backup_signature"
    by_the_new_key = fast_declaration(backup_seed(6), HOLDER, 2)
    assert emergency.declaration_rule(NETWORK, state, state["emergency"], by_the_new_key, 601) is None


def test_a_rotation_cut_by_a_declaration_stays_cut_after_a_change_of_crisis():
    """A rotation recorded at level 15 waits 50 levels; a block of level 20
    includes a declaration of its validator, withdrawn at level 30, and the
    wait is over at level 65, before the departure."""
    state = rotated(after_a_crisis(withdrew(), backup_key_delay_blocks=50), 15, 7)
    for level in (64, 65, 99, 601):
        assert emergency.backup_key(state, state["emergency"], HOLDER, level) == key_of(6), level


def test_a_rotation_to_a_key_named_in_an_earlier_crisis_fails():
    state = after_a_crisis(withdrew())
    tx = {"kind": "rotate_key", "sender": HOLDER, "params": {
        "new_public_key": keys.public_key_text(hybrid(5).public_key), "new_backup_key": text_of(6)}}
    before = {"level": 600, "keys": rotated(state, 40, 8)["keys"], "emergency": state["emergency"]}
    assert transition.rotate(NETWORK, before, [tx])["did"] == ["earlier_backup_key"]
    assert emergency._counted(state, state["emergency"], HOLDER, text_of(6), 601)       # and so does a withdrawal


def test_a_key_that_signed_a_declaration_never_withdrawn_is_spent_in_the_next_crisis():
    """The declaration of validator 0 is included at level 20, never
    withdrawn, and absent from the first emergency block: the registry of
    keys says nothing of it, and the table does."""
    state = after_a_crisis(record(declarations={HOLDER: [included(declared(0), 20)]}))
    assert len(state["keys"][HOLDER]) == 1 and state["emergency"]["declarations"] == {}
    assert emergency.declaration_rule(NETWORK, state, state["emergency"], declared(0, crisis=2), 601) == (
        "backup_key_spent")


# ---------------------------------------------------------------------------
# What a block writes
# ---------------------------------------------------------------------------

def test_a_block_writes_the_lines_of_the_declarations_and_the_withdrawals_it_takes():
    holder, one, new = validator(1), text_of(1), keys.backup_key_text(backup_public_key(in_a_block.NEW_SEED))
    state = in_a_block.state_at(25)
    for objects, lines in (([declared(1)], [line(26, one, "signed")]),
                           ([in_a_block.withdrawal()], [line(26, one, "signed"), line(26, new, "named")]),
                           ([declared(1), in_a_block.withdrawal()], [line(26, one, "signed"), line(26, new, "named")]),
                           ([declared(1), declared(1)], [line(26, one, "signed")])):
        result = transition.apply(NETWORK, state, in_a_block.carrying(state, objects))
        assert result["valid"], result
        kept = result["state"]["emergency"]
        assert kept["backup_keys"] == {holder: lines} == lines_of(kept)
        kern_state.check("state", result["state"], NETWORK)
    # Withdrawn in a later block, the key has its line already.
    earlier = in_a_block.state_at(25, declarations={holder: [included(declared(1), 20, 1)]})
    result = transition.apply(NETWORK, earlier, in_a_block.carrying(earlier, [in_a_block.withdrawal()]))
    kept = result["state"]["emergency"]
    assert kept["backup_keys"] == {holder: [line(20, one, "signed"), line(26, new, "named")]}
    # The declaration withdrawn keeps its place without its signature; the withdrawal says who signed it.
    assert kept["declarations"][holder] == [{"level": 20, "backup_key": one, "declaration": {
        name: item for name, item in declared(1).items() if name != "signature"}}]
    assert kept["withdrawals"][holder] == [{
        "level": 26, "crisis": 1, "sequence": 0, "backup_key": one, "new_backup_key": new,
        "emergency_key": declared(1)["emergency_key"]}]


def test_in_the_block_of_a_withdrawal_the_key_that_signed_signs_no_other_declaration():
    """Whether a block had included the declaration withdrawn or not: the
    backup key that counted signed it, and authorizes nothing new."""
    by_the_old_key = declared(1, sequence=1, tag="z")
    for before in (in_a_block.state_at(25),
                   in_a_block.state_at(25, declarations={validator(1): [included(declared(1), 20, 1)]})):
        block = in_a_block.carrying(before, [in_a_block.withdrawal(), by_the_old_key])
        assert transition.transition(NETWORK, before, block) == {
            "valid": False, "rule": "backup_key_spent", "object": 1}


def test_a_rotation_in_the_block_of_a_withdrawal_waited_when_its_declaration_was_taken():
    """The declaration that a withdrawal carries, which no block had
    included, cuts the rotations that wait at the block of the withdrawal:
    one recorded in that block never counts, one recorded in the next block
    follows the rule of a rotation. When a block had included the
    declaration earlier, the cut is at the level of that block."""
    state = at_level(900, backup_key_delay_blocks=400)
    alone = record(withdrawals={HOLDER: [withdrawn(0, 300, key_of(6))]})
    for level, counts in ((301, False), (302, True)):
        found = emergency.backup_key(rotated(state, level, 7), alone, HOLDER, level + 400)
        assert found == key_of(7 if counts else 6), level
    earlier = record(declarations={HOLDER: [included(declared(0), 200)]},
                     withdrawals={HOLDER: [withdrawn(0, 300, key_of(6))]})
    assert emergency.backup_key(rotated(state, 301, 7), earlier, HOLDER, 701) == key_of(7)
    # The key of a rotation recorded before the block of the withdrawal comes after that of the withdrawal either way.
    assert emergency.backup_key(rotated(state, 300, 7), alone, HOLDER, 900) == key_of(6)


# ---------------------------------------------------------------------------
# The bounds
# ---------------------------------------------------------------------------

def spent(count: int) -> dict:
    """The record of validator 0 after a number of declarations included
    and withdrawn, each by the key that the one before named."""
    seeds = [0, *range(100, 100 + count)]
    return record(
        declarations={HOLDER: [{"level": 10 + 2 * n, "backup_key": text_of(seeds[n]),
                                "declaration": unsigned(0, sequence=n)} for n in range(count)]},
        withdrawals={HOLDER: [withdrawn(n, 11 + 2 * n, key_of(seeds[n + 1])) for n in range(count)]})


def test_a_validator_without_a_withdrawal_left_still_declares():
    """The bounds count in one crisis: after 64 withdrawals the declaration
    of the next sequence stands, in a block as in the first block of an
    emergency, and it is its withdrawal that is refused."""
    state = at_level(400)
    state["emergency"] = kept = spent(64)
    following = fast_declaration(backup_seed(163), HOLDER, sequence=64)
    for level in (400, 401, 1_000_000):
        assert emergency.declaration_rule(NETWORK, state, kept, following, level) is None, level
    emergency.check("emergency record", kept, NETWORK)
    late = {"kind": "withdrawal", "validator": HOLDER, "crisis": 1, "sequence": 64, "new_backup_key": text_of(5),
            "declaration": following, "signature": keys.hash_signature_text(3, bytes(keys.HASH_SIGNATURE_BYTES[3]))}
    assert emergency.withdrawal_rule(NETWORK, state, kept, late, 401) == "withdrawals_full"
    taken = copy.deepcopy(kept)
    emergency.record_declaration(taken, following, 401, key_of(163))
    emergency.check("emergency record", taken, NETWORK)
    assert len(taken["declarations"][HOLDER]) == 65 and len(taken["backup_keys"][HOLDER]) == 129
    # One withdrawal less, and the declaration is withdrawn.
    before, last = spent(63), fast_declaration(backup_seed(162), HOLDER, sequence=63)
    withdrawal = emergency.withdraw(backup_seed(162), NETWORK, last, key_of(5), deterministic=True)
    assert emergency.withdrawal_rule(NETWORK, state, before, withdrawal, 401) is None


def test_at_its_bound_the_table_loses_its_oldest_line_and_refuses_nothing():
    """The table of an address holds 256 lines: the one after takes the
    place of the oldest."""
    lines = [line(level, number.to_bytes(48, "big"), role) for number, (level, role) in enumerate(
        (level, role) for level in range(1, 129) for role in ("signed", "named"))]
    kept = {**emergency.first_record(), "backup_keys": {HOLDER: copy.deepcopy(lines)}}
    emergency.check("emergency record", kept, NETWORK)
    assert len(lines) == emergency.LIMITS["record_backup_keys"] == 256
    emergency.record_declaration(kept, declared(0), 400, key_of(0))
    assert kept["backup_keys"][HOLDER] == [*lines[1:], line(400, key_of(0), "signed")]
    emergency.check("emergency record", kept, NETWORK)
    state = at_level(500)
    assert emergency.backup_key(state, kept, HOLDER, 501) == (255).to_bytes(48, "big")
    # What leaves is a key the address has had, which a rotation could then name again.
    had = emergency.backup_keys_had(kept, HOLDER)
    assert lines[0]["backup_key"] not in had and lines[1]["backup_key"] in had
    over = {**kept, "backup_keys": {HOLDER: [*lines, line(400, key_of(0), "signed")]}}
    assert refused("emergency record", {**over, "declarations": {}}) == ("out_of_range", f"backup_keys.{HOLDER}")


# ---------------------------------------------------------------------------
# The traces and the table say one thing
# ---------------------------------------------------------------------------

def test_a_withdrawal_names_no_key_that_has_signed_even_when_no_other_line_says_it_was_had():
    """A key signs once in every crisis. When the lines of the withdrawal
    that named it have left the table, the one that says it signed is the
    last to know it: no withdrawal names it again."""
    state, signed = at_level(40), backup_public_key(backup_seed(9))
    withdrawal = emergency.withdraw(backup_seed(0), NETWORK, declared(0), signed, deterministic=True)
    assert emergency.withdrawal_rule(NETWORK, state, record(), withdrawal, 41) is None
    kept = record(backup_keys={validator(0): [line(12, signed, "signed")]})
    kern_state.check("state", {**state, "emergency": kept}, NETWORK)
    assert emergency.withdrawal_rule(NETWORK, state, kept, withdrawal, 41) == "known_backup_key"


def test_a_state_whose_traces_have_no_line_is_refused():
    kept = withdrew()
    signed, named = kept["backup_keys"][HOLDER]
    declarations, withdrawals = f"emergency.declarations.{HOLDER}.0", f"emergency.withdrawals.{HOLDER}.0"

    def said(record_of: dict, *lines: dict) -> tuple[str, str]:
        """What the module says of a state with these lines, which the reference says too."""
        state = {**at_level(40), "emergency": {**record_of, "backup_keys": {HOLDER: list(lines)} if lines else {}}}
        answers = []
        for module in (kern_state, sch):
            try:
                module.check("state", state, NETWORK)
                answers.append(("accepted", ""))
            except (Refused, sch.Refused) as refusal:
                answers.append((refusal.rule, refusal.where))
        assert answers[0] == answers[1]
        return answers[0]

    assert said(kept, signed, named) == ("accepted", "")
    for lines, where in (([signed], withdrawals), ([named], declarations), ([], declarations),
                         ([{**signed, "level": 19}, named], declarations),
                         ([signed, {**named, "level": 31}], withdrawals),
                         ([{**signed, "backup_key": text_of(1)}, named], declarations),
                         ([signed, {**named, "backup_key": text_of(1)}], withdrawals)):
        assert said(kept, *lines) == ("inconsistent", where)
    # The key that signed a declaration no block included has its line at the block of the withdrawal at the latest.
    alone = record(withdrawals={HOLDER: [withdrawn(0, 30, key_of(6))]})
    assert said(alone, *alone["backup_keys"][HOLDER]) == ("accepted", "")
    for lines in ([line(30, key_of(6), "named")], [line(30, key_of(6), "named"), line(31, key_of(0), "signed")]):
        assert said(alone, *lines) == ("inconsistent", withdrawals)
    # Lines without traces are those of an earlier crisis.
    assert said(emergency.first_record(), signed, named) == ("accepted", "")


def test_the_lines_of_an_address_come_in_the_order_they_are_written():
    """Two keys of one role at one level have no order: no block writes
    them, and no record holds them (section 9.31)."""
    one, other = key_of(5), key_of(6)
    cases: tuple = (([line(3, one, "signed"), line(3, other, "named")], None),
                           ([line(3, other, "named"), line(3, one, "signed")], 1),
                           ([line(3, one, "named"), line(3, other, "named")], 1),
                           ([line(3, one, "signed"), line(3, other, "signed")], 1),
                           ([line(3, one, "signed"), line(4, other, "signed"), line(3, other, "named")], 2))
    for lines, refusal in cases:
        kept = {**emergency.first_record(), "backup_keys": {HOLDER: lines}}
        if refusal is None:
            emergency.check("emergency record", kept, NETWORK)
        else:
            assert refused("emergency record", kept) == ("inconsistent", f"backup_keys.{HOLDER}.{refusal}")


def test_the_traces_are_of_the_crisis_of_the_record_and_signed_while_they_stand():
    kept = withdrew()
    for member in ("declarations", "withdrawals"):
        others = {name: {} for name in ("declarations", "withdrawals") if name != member}
        assert refused("emergency record", {**kept, **others, "crisis": 2}) == (
            "inconsistent", f"{member}.{HOLDER}.0")
    where = f"declarations.{HOLDER}.0.declaration.signature"
    whole = {HOLDER: [included(declared(0), 20)]}
    assert refused("emergency record", {**kept, "declarations": whole}) == ("inconsistent", where)
    twins = {HOLDER: [included(declared(0), 20), included(declared(0, tag="b"), 21)]}
    assert refused("emergency record", {**kept, "withdrawals": {}, "declarations": twins}) == (
        "inconsistent", f"declarations.{HOLDER}")
    bare = {**kept, "withdrawals": {}}
    assert refused("emergency record", bare) == ("inconsistent", where)
    # A silence and an offence are of the crisis they name.
    emergency.check("emergency record", {**emergency.first_record(), "crisis": 2, "silenced": [silence(0)]}, NETWORK)


def test_the_page_says_what_the_table_holds():
    judged = " ".join(PAGE[PAGE.index("\n### 9.31 "):PAGE.index("\n### 9.32 ")].split())
    for sentence in ("The table of backup keys stays through every change of crisis",
                     "Which backup key counts, has counted or has signed is read in this table and in the key "
                     "registry, and nowhere else",
                     "At 256 lines the next one takes the place of the oldest",
                     "it is the withdrawal that the bound refuses, and never the declaration"):
        assert sentence in judged, sentence
