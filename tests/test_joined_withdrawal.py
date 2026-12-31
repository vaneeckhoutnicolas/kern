# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A withdrawal joined to the declaration it opens, in the D of a first
emergency block, in kern.emergency and kern.transition.

docs/api-stability.md, section 9.28, says that an entry of D is a
declaration with, when no block that the state after P holds has included
it, the withdrawal that names the backup key which signs it. A validator
that withdrew its declaration in a block that the emergency leaves out
declares again over any P. These tests hold the form of an entry, the
order in which it is judged, what the departure records of it, and what
an evidence says of a validator that has withdrawn. The world is that of
tests/emergency_world.py; validator 1 withdraws, its new backup key is
that of the seed 9, and the one after it that of the seed 7.

No node of this version conducts an emergency: it judges the objects of one
that a block of every day carries, and makes none.
"""

from __future__ import annotations

import functools
import hashlib
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import emergency_reference as er
import schema_reference as sch
from emergency_world import (NETWORK, anchor, at_level, backup_public_key, backup_seed, declared, fast_declaration,
                             formed, included, record, unsigned, validator, withdrawn)
from kern import emergency, keys, schemas, slhdsa, transition
from kern import state as kern_state
from test_emergency_instance import P_LEVEL, block_hash, first_block, message, parent_header, refused

FIRST, HOLDER = P_LEVEL + 1, validator(1)


@functools.lru_cache(maxsize=None)
def _withdrawal(signer: int, sequence: int, new: int) -> str:
    return json.dumps(emergency.withdraw(backup_seed(signer), NETWORK, json.loads(_declaration(signer, sequence)),
                                         backup_public_key(backup_seed(new)), deterministic=True))


@functools.lru_cache(maxsize=None)
def _declaration(signer: int, sequence: int) -> str:
    return json.dumps(fast_declaration(backup_seed(signer), HOLDER, 1, sequence, anchor()))


def withdrawal(signer: int = 1, sequence: int = 0, new: int = 9) -> dict:
    """The withdrawal, by the emergency key of a seed, of the declaration
    of validator 1 that this seed signed: it names the backup key of
    another."""
    return json.loads(_withdrawal(signer, sequence, new))


def declaration(signer: int = 9, sequence: int = 1) -> dict:
    return json.loads(_declaration(signer, sequence))


def joined(entry: dict | None = None, **changes) -> dict:
    """The entry of D of validator 1: its new declaration, with the
    withdrawal that names its key."""
    return {**(entry or declaration()), "withdrawal": {**withdrawal(), **changes}}


def with_entry(entry: dict) -> dict:
    """The first emergency block of round 0 whose D holds the entry given
    with the declarations of validators 0 and 2."""
    return first_block(d=sorted([declared(0), entry, declared(2)], key=lambda one: one["validator"]), round_=0)


PLACE = f"declarations.{sorted(validator(number) for number in range(3)).index(HOLDER)}"


def after_p(**members) -> dict:
    return {**at_level(P_LEVEL), "emergency": record(**members)}


def holding() -> dict:
    """The state after P when a block of level 12 included the first
    declaration of validator 1."""
    return after_p(declarations={HOLDER: [included(declared(1), 12)]})


def judged(entry: dict, state: dict | None = None) -> tuple[str, str] | None:
    state = after_p() if state is None else state
    block = with_entry(entry)
    emergency.check("first emergency block", block, NETWORK)
    return emergency.first_block_rule(NETWORK, state, parent_header(), state["emergency"], block)


# ---------------------------------------------------------------------------
# An entry of D, and how it is judged
# ---------------------------------------------------------------------------

def test_a_validator_that_withdrew_above_p_declares_again_with_its_withdrawal():
    """Its new declaration alone is of a sequence that the state after P
    has not opened. With the withdrawal that opens it, it stands, whether
    that state holds the first declaration or not."""
    for state in (after_p(), holding()):
        assert judged(declaration(), state) == ("wrong_sequence", PLACE)
        assert judged(joined(), state) is None


def test_the_withdrawal_is_judged_first_on_the_state_after_p():
    changed = joined(new_backup_key=keys.backup_key_text(backup_public_key(backup_seed(8))))
    assert judged(changed) == ("wrong_withdrawal_signature", PLACE + ".withdrawal")
    # The state after P holds it already: it is not joined, and the declaration stands without it.
    known = after_p(declarations={HOLDER: [included(declared(1), 12)]},
                    withdrawals={HOLDER: [withdrawn(0, 15, backup_public_key(backup_seed(9)))]})
    assert judged(joined(), known) == ("withdrawn_already", PLACE + ".withdrawal")
    assert judged(declaration(), known) is None
    # A withdrawal that breaks its rules is named before what its declaration breaks.
    assert judged({**changed, "sequence": 5}) == ("wrong_withdrawal_signature", PLACE + ".withdrawal")


def test_the_declaration_has_the_sequence_after_the_one_withdrawn():
    assert judged(joined(declaration(9, 2))) == ("wrong_sequence", PLACE)
    # The old declaration, joined to its own withdrawal, is withdrawn.
    assert judged(joined(declared(1))) == ("wrong_sequence", PLACE)


def test_the_declaration_is_verified_with_the_key_that_its_withdrawal_names():
    """And with no key read again at a level: when block P included a first
    withdrawal of that validator, two withdrawals name a key within one
    level, and the key is that of the one that is joined."""
    assert judged(joined(declaration(7, 1))) == ("wrong_backup_signature", PLACE)
    in_p = after_p(declarations={HOLDER: [included(declared(1), 12)]},
                   withdrawals={HOLDER: [withdrawn(0, P_LEVEL, backup_public_key(backup_seed(9)))]})
    second = {**declaration(7, 2), "withdrawal": withdrawal(9, 1, 7)}
    assert judged(second, in_p) is None
    assert judged({**declaration(9, 2), "withdrawal": withdrawal(9, 1, 7)}, in_p) == ("wrong_backup_signature", PLACE)
    # Two withdrawals that no block has included cannot both be joined: one alone does not open the third sequence.
    assert judged(second) == ("wrong_sequence", PLACE + ".withdrawal")


def test_a_header_that_its_proposer_did_not_sign_has_four_signatures_verified_at_most(monkeypatch):
    """Two validators join their withdrawals to their declarations in the D
    of one first block. Whoever copies the two entries and signs the
    header with another key has verified the withdrawal of the proposer,
    the declaration it withdraws, its declaration and the header, and
    nothing of the other entry."""
    asked, verify = [], slhdsa.verify
    other = {**declared(0, sequence=1, seed=backup_seed(7)), "withdrawal": emergency.withdraw(
        backup_seed(0), NETWORK, declared(0), backup_public_key(backup_seed(7)), deterministic=True)}
    d = sorted([other, joined(), declared(2)], key=lambda one: one["validator"])
    state = after_p()
    monkeypatch.setattr(slhdsa, "verify", lambda *given: asked.append(given[0]) or verify(*given))
    for signer, named, signatures in ((9, None, 8), (1, ("wrong_first_header_signature", "header.signature"), 4)):
        asked.clear()
        block = first_block(d=d, round_=1, signer=signer)
        emergency.check("first emergency block", block, NETWORK)
        assert emergency.first_block_rule(NETWORK, state, parent_header(), state["emergency"], block) == named
        assert len(asked) == signatures


def test_the_form_of_an_entry_of_d():
    block = with_entry(joined())
    position = int(PLACE.partition(".")[2])

    def changed(entry: dict) -> dict:
        d = [*block["declarations"][:position], entry, *block["declarations"][position + 1:]]
        header = {**block["header"], "declarations_root": emergency.declarations_root(NETWORK, d).hex()}
        return {**block, "header": header, "declarations": d}

    assert refused("first emergency block", changed({**joined(), "withdrawal": [withdrawal()]})) == (
        "wrong_type", PLACE + ".withdrawal")
    of_another = withdrawal()
    of_another.update(validator=validator(3), declaration={**of_another["declaration"], "validator": validator(3)})
    assert refused("first emergency block", changed({**joined(), "withdrawal": of_another})) == (
        "inconsistent", PLACE + ".withdrawal.validator")
    # A block of normal operation carries a withdrawal by itself, and no entry of D; nor does a pair hold one.
    assert "withdrawal" not in {name for name, _, _ in emergency.DECLARATION.fields}
    assert refused("declaration", joined()) == ("unknown_field", "withdrawal")
    assert refused("declaration pair", emergency.declaration_pair(backup_public_key(backup_seed(9)), joined(), {
        **declaration(), "anchor": anchor(tag="b")}))[0] == "unknown_field"


def test_the_root_of_d_covers_the_withdrawal():
    """The same declaration with two withdrawals of one declaration, or
    without any, makes three first blocks of three hashes; what its backup
    key signs is the same in the three."""
    entries = [joined(), joined(signature=keys.hash_signature_text(3, bytes(35_664))), declaration()]
    assert len({emergency.signed_declaration(entry) for entry in entries}) == 1
    roots = [emergency.declarations_root(NETWORK, [entry]).hex() for entry in entries]
    assert len(set(roots)) == 3 and roots == [er.root([entry]) for entry in entries]
    block = with_entry(joined())
    moved = {**block, "declarations": with_entry(declaration())["declarations"]}
    assert refused("first emergency block", moved) == ("inconsistent", "header.declarations_root")


# ---------------------------------------------------------------------------
# What the departure records
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("held", [False, True])
def test_the_departure_records_the_withdrawal_then_the_declaration(held):
    """Both at the level of the first emergency block, with their keys. In
    the table of backup keys the lines of that level are the key of the
    first declaration, unless a block had taken it, the key that the
    withdrawal names, and that key again, which signed."""
    state = holding() if held else after_p()
    block = with_entry(joined())
    new = transition.departed(state, block)
    for check in (kern_state.check, sch.check):
        check("state", new, NETWORK)
    assert new == sch.departed(state, block)
    old, fresh = (keys.backup_key_text(backup_public_key(backup_seed(number))) for number in (1, 9))
    kept = new["emergency"]
    assert kept["withdrawals"] == {HOLDER: [{
        "level": FIRST, "crisis": 1, "sequence": 0, "backup_key": old,
        "emergency_key": declared(1)["emergency_key"], "new_backup_key": fresh}]}
    unsigned_ = {name: item for name, item in declared(1).items() if name != "signature"}
    assert kept["declarations"][HOLDER] == [
        *([{"level": 12, "backup_key": old, "declaration": unsigned_}] if held else []),
        {"level": FIRST, "backup_key": fresh, "declaration": declaration()}]
    assert kept["backup_keys"][HOLDER] == [
        {"level": 12 if held else FIRST, "backup_key": old, "role": "signed"},
        {"level": FIRST, "backup_key": fresh, "role": "named"},
        {"level": FIRST, "backup_key": fresh, "role": "signed"}]
    assert new["keys"][HOLDER][-1] == {"from": FIRST + 1, "public_key": declaration()["emergency_key"]}
    assert emergency.backup_key(new, kept, HOLDER, FIRST + 1) is None


def test_the_lines_of_one_level_are_signed_named_signed_and_no_more():
    """The third line is of the key that the line before it names, and it
    is the last of its level: the form of a record, in the module as in the
    reference."""
    one, two, three = (keys.backup_key_text(backup_public_key(backup_seed(number))) for number in (1, 9, 7))

    def line(level: int, key: str, role: str) -> dict:
        return {"level": level, "backup_key": key, "role": role}

    signed, named, again = line(9, one, "signed"), line(9, two, "named"), line(9, two, "signed")
    for lines, place in (
            ([signed, named, again], None), ([named, again], None), ([signed, named], None),
            ([signed, named, again, line(10, three, "named"), line(10, three, "signed")], None),
            ([signed, named, line(9, three, "signed")], 2), ([named, line(9, one, "signed")], 1),
            ([signed, line(9, one, "signed")], 1), ([named, line(9, two, "named")], 1),
            ([signed, named, again, line(9, three, "named")], 3), ([named, again, again], 2),
            ([named, again, line(9, three, "named")], 2), ([signed, line(8, two, "named")], 1)):
        kept = record(backup_keys={HOLDER: lines})
        state = {**at_level(P_LEVEL), "emergency": kept}
        if place is None:
            emergency.check("emergency record", kept, NETWORK)
            sch.check("state", state, NETWORK)
            continue
        where = f"backup_keys.{HOLDER}.{place}"
        assert refused("emergency record", kept) == ("inconsistent", where), lines
        with pytest.raises(sch.Refused) as refusal:
            sch.check("state", state, NETWORK)
        assert refusal.value.rule == "inconsistent"


def test_a_final_first_block_with_a_joined_withdrawal_departs():
    block = with_entry(joined())
    header = block["header"]
    hashed = emergency.first_block_hash(NETWORK, header).hex()
    votes = [emergency.sign_instance_message(backup_seed(signer), NETWORK, {
        "kind": "endorse", "crisis": 1, "round": 0, "block_hash": hashed, "validator": validator(number)},
        deterministic=True) for number, signer in ((0, 0), (1, 9), (2, 2))]
    certificate = {"kind": "endorse", "crisis": 1, "round": 0, "block_hash": hashed,
                   "signatures": {validator(number): vote for number, vote in zip((0, 1, 2), votes)}}
    final = {"block": block, "certificate": certificate}
    emergency.check("final first emergency block", final, NETWORK)
    result = transition.depart(NETWORK, after_p(), parent_header(), final)
    assert result["valid"] and result["state"] == transition.departed(after_p(), block)


# ---------------------------------------------------------------------------
# What an evidence says of a validator that has withdrawn
# ---------------------------------------------------------------------------

def _length(name: str) -> int:
    return {"SLH-DSA-SHAKE-192s": 16_224, "SLH-DSA-SHAKE-192f": 35_664}[name]


@functools.lru_cache(maxsize=None)
def _in_place_of_a_signature(name: str, message: bytes, context: bytes, public_key: bytes) -> bytes:
    """Bytes of the length of a signature that say who signed what: for
    votes that would take minutes to sign."""
    return hashlib.shake_256(b"kern tests: " + name.encode() + public_key + context + message).digest(_length(name))


@pytest.fixture
def quick(monkeypatch):
    """Votes signed and verified by an imprint of who signs what."""
    monkeypatch.setattr(slhdsa, "verify", lambda name, message, context, signature, public_key: (
        signature == _in_place_of_a_signature(name, message, context, public_key)))


def vote_of(seed: int, kind: str, round_: int, tag: str, level: int | None = None) -> dict:
    """A vote of validator 1, of the instance or of a level, by the
    emergency key of a seed."""
    place = {"crisis": 1} if level is None else {"level": level}
    vote = {"kind": kind, **place, "round": round_, "block_hash": block_hash(tag), "validator": HOLDER}
    key = keys.emergency_public_key(backup_seed(seed), NETWORK, 3)
    return {**vote, "signature": keys.hash_signature_text(3, _in_place_of_a_signature(
        "SLH-DSA-SHAKE-192f", emergency.signed_message(vote), keys.signing_context(f"kern.{kind}", NETWORK), key))}


@functools.lru_cache(maxsize=None)
def _in_d_by_its_new_declaration() -> str:
    return json.dumps(transition.departed(after_p(), with_entry(joined())))


def in_d_by_its_new_declaration() -> dict:
    """The state after a first emergency block whose D holds the second
    declaration of validator 1, of seed 9, with the withdrawal of the
    first, of seed 1."""
    return json.loads(_in_d_by_its_new_declaration())


def taken(state: dict, votes: list[tuple[dict, dict]]) -> tuple[int, dict]:
    """How many of these pairs of votes a chain of blocks takes as
    evidence, and the state it leads to."""
    count = 0
    for one, other in votes:
        evidence = emergency.emergency_evidence(one, other)
        emergency.check("emergency evidence", evidence, NETWORK)
        led = transition.transition(NETWORK, state, formed(state, (), [evidence], 0))
        assert led["valid"] or led["rule"] in ("wrong_instance_signature", "faults_full"), led
        count, state = count + led["valid"], led["state"] if led["valid"] else state
    return count, state


def stake_of(state: dict) -> int:
    return next(entry["stake"] for entry in state["validators"] if entry["address"] == HOLDER)


@pytest.mark.parametrize("rounds", [0, 1, 8])
def test_whoever_holds_the_seed_of_a_declaration_withdrawn_has_nobody_punished(quick, rounds):
    """Validator 1 votes once for each kind and round, with the key that D
    names. A thief of the old seed signs two votes for as many rounds as
    it wants, sets one against each true vote of validator 1, and does the
    same with the votes of a level: not one is evidence."""
    state, kinds = in_d_by_its_new_declaration(), ("preendorse", "endorse")
    true = [vote_of(9, kind, round_, "x") for kind in kinds for round_ in range(rounds)]
    alone = [(vote_of(1, kind, round_, "x"), vote_of(1, kind, round_, "y")) for kind in kinds for round_ in range(9)]
    assert block_hash("y") < block_hash("x") < block_hash("d")       # the false vote is the first, or the second
    against = [(vote, vote_of(1, vote["kind"], vote["round"], tag)) for vote in true for tag in ("y", "d")]
    of_levels = [(vote_of(seed, "endorse", 0, "x", FIRST + 1), vote_of(1, "endorse", 0, "y", FIRST + 1))
                 for seed in (1, 9)]
    count, after = taken({**state, "level": FIRST + 100}, [*alone, *against, *of_levels])
    assert count == 0 and stake_of(after) == stake_of(state)


def test_two_votes_of_the_instance_by_the_key_that_d_names_are_punished(quick):
    """The key is that which the registry gives the validator at the level
    after the first emergency block, whatever rotation comes after it."""
    state = in_d_by_its_new_declaration()
    votes = [(vote_of(9, "endorse", round_, "x"), vote_of(9, "endorse", round_, "y")) for round_ in range(17)]
    count, after = taken({**state, "level": FIRST + 100}, votes)
    assert count == 16 and stake_of(after) < stake_of(state) // 100
    turned = {**state, "keys": {**state["keys"], HOLDER: [*state["keys"][HOLDER], {
        "from": FIRST + 2, "public_key": keys.emergency_key_text(3, keys.emergency_public_key(
            backup_seed(7), NETWORK, 3)), "backup_key": keys.backup_key_text(bytes(48))}]}}

    def rule(seed: int, on: dict, level: int | None = None) -> str | None:
        pair = (vote_of(seed, "endorse", 0, tag, level) for tag in "xy")
        return emergency.evidence_rule(NETWORK, on, on["emergency"], emergency.emergency_evidence(*pair), FIRST + 9)

    assert rule(9, turned) is None and rule(7, turned) == "wrong_instance_signature"
    # And of a vote of a level, that of its level: neither the last one, nor that of the first block.
    assert rule(9, turned, FIRST + 1) is None and rule(7, turned, FIRST + 2) is None
    for seed, level in ((7, FIRST + 1), (9, FIRST + 2), (1, FIRST + 1)):
        assert rule(seed, turned, level) == "wrong_instance_signature", (seed, level)
    # In the exit too, and never before the first emergency block is final.
    out = [*state["regimes"], {"regime": "exit", "level": FIRST + 5, "crisis": 1}]
    assert rule(9, {**state, "regimes": out}) is None
    assert rule(9, {**state, "regimes": state["regimes"][:1]}) == "not_this_crisis"


def test_a_validator_that_is_not_in_d_has_no_key_for_a_vote_of_the_instance(quick):
    """Its declaration may come late, and its key counts from the level
    after: a vote of the instance is of the level after the first block."""
    state = transition.departed(after_p(), first_block((0, 2), round_=1, signer=2, proposer=validator(2)))
    late = {**state, "keys": {**state["keys"], HOLDER: [*state["keys"][HOLDER], {
        "from": FIRST + 2, "public_key": declared(1)["emergency_key"]}]}}
    pair = [(vote_of(1, "endorse", 0, "x"), vote_of(1, "endorse", 0, "y"))]
    for given in (state, late):
        assert taken({**given, "level": FIRST + 100}, pair)[0] == 0


def test_an_evidence_carries_two_votes_and_nothing_else(quick):
    evidence = emergency.emergency_evidence(vote_of(9, "endorse", 0, "x"), vote_of(1, "endorse", 0, "y"))
    assert set(evidence) == {"kind", "vote_a", "vote_b"}
    for carried in (joined(), declaration()):
        assert refused("emergency evidence", {**evidence, "declarations": [carried]}) == (
            "unknown_field", "declarations")


# ---------------------------------------------------------------------------
# What it weighs
# ---------------------------------------------------------------------------

def test_what_an_entry_weighs_in_a_frame():
    """The sizes of the real objects, and the entries that a frame of
    16,777,216 bytes holds beside nothing else: the page gives them."""
    size = lambda value: len(keys.canonical_json(value))                                    # noqa: E731
    alone, both = size(declaration()), size(joined())
    assert (alone, size(withdrawal()), both) == (22_021, 69_833, 91_868)
    frame = schemas.LIMITS["frame_bytes"]
    assert (frame // (alone + 1), frame // (both + 1)) == (761, 182)
    assert size(unsigned(1)) == alone
