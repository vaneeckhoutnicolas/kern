# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The order of the declarations and the withdrawals that the record of an emergency holds.

docs/api-stability.md, sections 9.12 and 9.31. A state is judged alone, a
copy received from elsewhere included, and the rules of a validator that
has declared read in its record the levels at which a declaration stood.
What these tests hold:

- the withdrawals of a validator are numbered from 0, one of each number,
  each at a level above the one before it;
- its declarations come in the order of their numbers, none above the
  number of its withdrawals;
- a withdrawal is not below the declaration it withdraws, nor a
  declaration below the withdrawal that opens its number;
- no level of the record is above that of the state;
- every record that blocks leave holds to it, and on each one the module
  and the reference read the same levels.
"""

from __future__ import annotations

import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import continuity_reference as cont
import schema_reference as sch
import test_emergency_in_a_block as in_a_block
from emergency_world import (NETWORK, backup_public_key, backup_seed, formed, included, record, unsigned, validator,
                             withdrawn)
from kern import emergency, keys, schemas, transition
from kern import state as kern_state

HOLDER = validator(1)


def state_with(declared: list[tuple[int, int]], gone: list[tuple[int, int]], level: int = 70) -> dict:
    """The state of a level whose record holds, for validator 1, these
    declarations and these withdrawals, each a level and a number, with
    the lines of the table that they write. The key of number 0 is that of
    the validator, and each withdrawal of number n names the key of seed
    8 + n, which signs number n + 1."""
    signer = lambda number: 1 if number == 0 else 7 + number                                  # noqa: E731
    state = in_a_block.state_at(level)
    members = {"declarations": {HOLDER: [included(unsigned(1, sequence=number), at, signer(number))
                                         for at, number in declared]},
               "withdrawals": {HOLDER: [withdrawn(number, at, backup_public_key(backup_seed(8 + number)))
                                        for at, number in gone]}}
    state["emergency"] = record(**{name: entries for name, entries in members.items() if entries[HOLDER]})
    return state


def judged(state: dict) -> list[str]:
    """What the module and the reference say of a state: `accepted`, or the place that each one refuses."""
    out = []
    for module, refused in ((kern_state, schemas.Refused), (sch, sch.Refused)):
        try:
            module.check("state", state, NETWORK)
            out.append("accepted")
        except refused as refusal:
            assert refusal.rule == "inconsistent", refusal
            out.append(str(refusal.where))
    return out


@pytest.mark.parametrize("declared, gone", [
    ([], []), ([(20, 0)], []), ([(20, 0)], [(30, 0)]), ([(20, 0)], [(20, 0)]), ([(20, 0), (31, 1)], [(30, 0)]),
    ([(20, 0), (30, 1)], [(30, 0)]), ([], [(30, 0), (31, 1)]), ([(40, 2)], [(30, 0), (31, 1)]),
    ([(20, 0), (40, 2)], [(30, 0), (31, 1)]), ([(70, 0)], []), ([(20, 0)], [(70, 0)])],
    ids=lambda given: str(given))
def test_a_record_in_its_order_is_accepted(declared, gone):
    """A declaration may have the level of the withdrawal that opens its
    number, and a withdrawal that of its declaration: neither is below."""
    assert judged(state_with(declared, gone)) == ["accepted", "accepted"]


@pytest.mark.parametrize("declared, gone, where", [
    ([(20, 0)], [(30, 0), (60, 0)], "withdrawals.{}.1"),                 # one number, twice
    ([], [(30, 1)], "withdrawals.{}.0"),                                 # the first number is 0
    ([], [(30, 0), (40, 2)], "withdrawals.{}.1"),                        # no number is left out
    ([], [(30, 1), (40, 0)], "withdrawals.{}.0"),                        # in their order
    ([], [(40, 0), (30, 1)], "withdrawals.{}.1"),                        # their levels grow
    ([(40, 0)], [(30, 0)], "declarations.{}.0"),                         # withdrawn before it was included
    ([(20, 0), (25, 1)], [(30, 0)], "declarations.{}.1"),                # included before its number was opened
    ([(30, 1), (20, 0)], [(30, 0), (40, 1)], "declarations.{}.1"),       # in the order of their numbers
    ([(20, 0), (21, 0)], [(30, 0)], "declarations.{}.1"),                # one of each number
    ([(40, 2)], [(30, 0)], "declarations.{}.0")],                        # a number that nothing has opened
    ids=lambda given: str(given))
def test_a_record_out_of_its_order_is_refused(declared, gone, where):
    state = state_with(declared, gone)
    for lines in state["emergency"]["backup_keys"].values():             # the table alone is in its order
        lines.sort(key=lambda line: (line["level"], line["role"] == "named"))
    assert judged(state) == 2 * ["emergency." + where.format(HOLDER)]


def test_two_withdrawals_of_one_level_are_refused_whatever_key_they_name():
    """Two that name one key write one line: the order of the table does not refuse them."""
    state = state_with([], [(30, 0), (40, 1)])
    first, second = state["emergency"]["withdrawals"][HOLDER]
    second.update(level=30, new_backup_key=first["new_backup_key"], backup_key=first["backup_key"])
    state["emergency"]["backup_keys"] = {HOLDER: [{"level": 30, "backup_key": first["backup_key"], "role": "signed"},
                                                  {"level": 30, "backup_key": first["new_backup_key"],
                                                   "role": "named"}]}
    assert judged(state) == 2 * [f"emergency.withdrawals.{HOLDER}.1"]


def test_no_level_of_the_record_is_above_that_of_the_state():
    for declared, gone in (([(20, 0)], []), ([(20, 0)], [(20, 0)])):
        assert judged(state_with(declared, gone, 20)) == ["accepted", "accepted"]
        assert "accepted" not in judged(state_with(declared, gone, 19))
    late = state_with([], [], 19)
    late["emergency"]["backup_keys"] = {HOLDER: [{"level": 20, "role": "signed", "backup_key": keys.backup_key_text(
        backup_public_key(backup_seed(1)))}]}
    assert judged(late) == 2 * [f"emergency.backup_keys.{HOLDER}.0"]
    late["level"] = 20
    assert judged(late) == ["accepted", "accepted"]


def _stood(state: dict, level: int) -> list:
    """The readings of the levels at which a declaration stood: for the
    key that signs, then for the transactions of the block, by the module
    and by the levels that the record keeps."""
    kept = state["emergency"]
    gone = {entry["sequence"]: entry["level"] for entry in kept["withdrawals"].get(HOLDER, ())}
    stood = any(entry["level"] <= level <= gone.get(entry["declaration"]["sequence"], level)
                for entry in kept["declarations"].get(HOLDER, ()))
    signs = transition.signing_key({**state, "level": max(level, state["level"])}, HOLDER, level) is None
    return [signs, cont.signing_scheme(state, HOLDER, level, level) is None, emergency.declared_in(kept, HOLDER, level),
            stood]


def test_the_record_that_blocks_leave_is_in_its_order_and_read_alike(monkeypatch):
    """Histories drawn at random, by whole blocks: declarations, and
    withdrawals that carry one that a block had included or not. Hash
    signatures are taken for made, which leaves to the rules of the
    objects what a chain takes."""
    monkeypatch.setattr(keys, "verify_backup", lambda *given: True)
    monkeypatch.setattr(keys, "verify_emergency", lambda *given: True)
    filler, rng, seen = keys.hash_signature_text(3, bytes(keys.HASH_SIGNATURE_BYTES[3])), random.Random(20261230), []
    for story in range(12):
        state = in_a_block.state_at(25)
        for level in range(26, 40):
            count = len(state["emergency"]["withdrawals"].get(HOLDER, ()))
            declaration, objects = unsigned(1, sequence=count), []
            if rng.random() < 0.5:
                objects.append(declaration)
            if rng.random() < 0.5:
                named = keys.backup_key_text(bytes([story, level]) * 24)
                objects.append({"kind": "withdrawal", "validator": HOLDER, "crisis": 1, "sequence": count,
                                "new_backup_key": named, "declaration": declaration, "signature": filler})
            result = transition.transition(NETWORK, state, formed(state, (), objects))
            state = (result if result["valid"] else transition.transition(NETWORK, state, formed(state)))["state"]
            assert judged(state) == ["accepted", "accepted"], (story, level)
            for at in range(25, level + 1):
                signs, again, stood, once_more = _stood(state, at)
                assert signs is again and stood is once_more, (story, level, at)
        seen.append(len(state["emergency"]["withdrawals"].get(HOLDER, ())))
    assert sum(seen) > 30 and max(seen) > 3


def test_the_page_says_the_order_of_the_record():
    page = " ".join((Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(
        encoding="utf-8").split())
    for sentence in ("The withdrawals of a validator have the sequences 0, 1, 2 and so on, in this order, one of each",
                     "each at a level above the one before it",
                     "no withdrawal is of a level below that of the declaration it withdraws",
                     "the levels that `emergency` keeps of declarations, of withdrawals, of backup keys and "
                     "of punished votes"):
        assert sentence in page, sentence
