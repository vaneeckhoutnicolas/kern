# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The objects of an emergency, in kern.emergency.

docs/hybrid-signatures.md, section 6.6, says what the chain does once an
emergency is declared; docs/api-stability.md, sections 9.24 to 9.33, gives
the objects an emergency signs and carries, their forms and the rules a
node judges them by on a state. These tests hold kern.emergency to them:

- the declaration and its anchor, what it signs and in which context, and
  the emergency key it names, which comes from the backup seed that signs;
- which backup key an address has at a level, under the three rules of an
  emergency; the rules of a declaration on a state;
- the withdrawal that rearms, and the pair of declarations of one backup
  key;
- the messages and the certificate of the instance that makes the first
  emergency block final, the order of its proposers and its fault;
- the first emergency block, its declarations, its headers and their
  roots, the final first block and its short fingerprint.

The world of these tests is a network of four validators, each with a
hybrid key and a backup key of its own backup seed, which
tests/emergency_world.py builds: what it signs is signed once for the
whole run. tests/test_emergency_instance.py holds the instance and the
first emergency block.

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

import chain_v1
from emergency_world import (NETWORK, OTHER, S, SEED, VECTORS, anchor, at_level, backup_public_key, backup_seed,
                             declared, departed, fast_declaration, genesis, hybrid, included, of_the_first_seed,
                             line, record, silence, unsigned, validator, withdrawn)
from kern import emergency, keys, schemas, slhdsa
from kern import state as kern_state

ROOT = Path(__file__).resolve().parent.parent
Refused = schemas.Refused


def refused(schema: str, value: Any) -> tuple[str, str]:
    """The rule a form refuses a value by, and where."""
    with pytest.raises(Refused) as caught:
        emergency.check(schema, value, NETWORK)
    return caught.value.rule, caught.value.where


# ---------------------------------------------------------------------------
# The declaration and its anchor (section 9.25)
# ---------------------------------------------------------------------------

def test_the_types_of_an_emergency():
    for good in (1, 2**32 - 1):
        emergency.CRISIS(good, NETWORK)
    for good in (0, 2**32 - 1):
        emergency.SEQUENCE(good, NETWORK)
    for bad, rule in ((0, "out_of_range"), (2**32, "out_of_range"), (-1, "out_of_range"), (True, "wrong_type"),
                      ("1", "wrong_type"), (1.0, "wrong_type")):
        with pytest.raises(Refused) as caught:
            emergency.CRISIS(bad, NETWORK)
        assert caught.value.rule == rule, bad
    with pytest.raises(Refused):
        emergency.SEQUENCE(-1, NETWORK)
    key = keys.emergency_public_key(SEED, NETWORK, 3)
    signature = bytes(keys.HASH_SIGNATURE_BYTES[3])
    emergency.validator_emergency_key(keys.emergency_key_text(3, key), NETWORK)
    emergency.validator_signature(keys.hash_signature_text(3, signature), NETWORK)
    emergency.hash_signature(keys.hash_signature_text(2, bytes(keys.HASH_SIGNATURE_BYTES[2])), NETWORK)
    for bad in (keys.emergency_key_text(2, key), keys.backup_key_text(key), "kpk3.", None, 3):
        with pytest.raises(Refused) as caught:
            emergency.validator_emergency_key(bad, NETWORK)
        assert caught.value.rule == ("wrong_type" if not isinstance(bad, str) else "bad_key"), bad
    for bad in (keys.hash_signature_text(2, bytes(keys.HASH_SIGNATURE_BYTES[2])), "ksig3.", None):
        with pytest.raises(Refused) as caught:
            emergency.validator_signature(bad, NETWORK)
        assert caught.value.rule == ("wrong_type" if bad is None else "bad_signature"), bad
    with pytest.raises(Refused) as caught:
        emergency.hash_signature(keys.hash_signature_text(3, signature), NETWORK)
    assert caught.value.rule == "bad_signature"


def test_a_declaration_names_its_validator_key_anchor_crisis_and_sequence():
    declaration = declared(0)
    emergency.check("declaration", declaration, NETWORK)
    assert [name for name, _, _ in emergency.DECLARATION.fields] == [
        "kind", "validator", "crisis", "sequence", "anchor", "emergency_key", "signature"]
    assert all(required for _, _, required in emergency.DECLARATION.fields)
    assert [name for name, _, _ in emergency.ANCHOR.fields] == ["level", "round", "block_hash"]
    assert declaration["kind"] == "declaration" and declaration["validator"] == validator(0)
    assert (declaration["crisis"], declaration["sequence"], declaration["anchor"]) == (1, 0, anchor())
    assert declaration["emergency_key"].startswith("kpk3.") and declaration["signature"].startswith("ksig2.")
    # It names no fee, no nonce and no end: it is not a transaction.
    assert not {"fee", "nonce", "until", "end"} & set(declaration)


def test_the_form_of_a_declaration_refuses_what_its_table_refuses():
    good = declared(0)

    def changed(**members: Any) -> dict:
        value = copy.deepcopy(good)
        for name, member in members.items():
            if member is None:
                del value[name]
            else:
                value[name] = member
        return value

    key = keys.emergency_public_key(SEED, NETWORK, 3)
    cases = [
        (changed(kind="withdrawal"), ("bad_text", "kind")),
        (changed(fee=0), ("unknown_field", "fee")),
        (changed(anchor=None), ("missing_field", "anchor")),
        (changed(crisis=0), ("out_of_range", "crisis")),
        (changed(sequence=-1), ("out_of_range", "sequence")),
        (changed(validator=good["validator"][:-1] + "1"), ("bad_address", "validator")),
        (changed(emergency_key=keys.emergency_key_text(2, key)), ("bad_key", "emergency_key")),
        (changed(emergency_key=keys.backup_key_text(key)), ("bad_key", "emergency_key")),
        (changed(emergency_key="kpk1." + good["emergency_key"][5:]), ("bad_key", "emergency_key")),
        (changed(signature=keys.hash_signature_text(3, bytes(keys.HASH_SIGNATURE_BYTES[3]))),
         ("bad_signature", "signature")),
        (changed(signature="ksig1." + good["signature"][6:]), ("bad_signature", "signature")),
        (changed(anchor={"level": 20, "block_hash": good["anchor"]["block_hash"]}), ("missing_field", "anchor.round")),
        (changed(anchor={**good["anchor"], "round": 2**32}), ("out_of_range", "anchor.round")),
        (changed(anchor={**good["anchor"], "level": -1}), ("out_of_range", "anchor.level")),
        (changed(anchor={**good["anchor"], "block_hash": good["anchor"]["block_hash"].upper()}),
         ("bad_text", "anchor.block_hash")),
        (changed(anchor={**good["anchor"], "parent": "x"}), ("unknown_field", "anchor.parent")),
        ([good], ("wrong_type", "")),
    ]
    for value, expected in cases:
        assert refused("declaration", value) == expected, expected


def test_what_a_declaration_signs_and_in_which_context():
    declaration = declared(0)
    signed = emergency.signed_declaration(declaration)
    assert signed == keys.canonical_json({name: value for name, value in declaration.items() if name != "signature"})
    signature = keys.hash_signature_from_text(2, declaration["signature"])
    key = backup_public_key(backup_seed(0))
    # By the backup key, in the context kern.emergency on this network, and in no other.
    assert keys.verify_backup(key, signed, signature, "kern.emergency", NETWORK)
    assert slhdsa.verify(S, signed, b"kern.emergency\x00" + NETWORK, signature, key)
    for purpose in keys.PURPOSES:
        if purpose != "kern.emergency":
            assert not keys.verify_backup(key, signed, signature, purpose, NETWORK), purpose
    assert not keys.verify_backup(key, signed, signature, "kern.emergency", OTHER)
    assert emergency.PURPOSES["declaration"] == "kern.emergency"


@pytest.mark.parametrize("field", ["level", "round", "block_hash"])
def test_the_signature_of_a_declaration_covers_each_field_of_its_anchor(field):
    declaration = declared(0)
    key = backup_public_key(backup_seed(0))
    signature = keys.hash_signature_from_text(2, declaration["signature"])
    assert keys.verify_backup(key, emergency.signed_declaration(declaration), signature, "kern.emergency", NETWORK)
    other = {"level": 21, "round": 1, "block_hash": anchor(tag="b")["block_hash"]}[field]
    moved = {**declaration, "anchor": {**declaration["anchor"], field: other}}
    emergency.check("declaration", moved, NETWORK)
    assert emergency.signed_declaration(moved) != emergency.signed_declaration(declaration)
    assert not keys.verify_backup(key, emergency.signed_declaration(moved), signature, "kern.emergency", NETWORK)


def test_the_signature_of_a_declaration_covers_every_other_field():
    declaration = declared(0)
    key = backup_public_key(backup_seed(0))
    signature = keys.hash_signature_from_text(2, declaration["signature"])
    for field, other in (("validator", validator(1)), ("crisis", 2), ("sequence", 1),
                         ("emergency_key", keys.emergency_key_text(3, keys.emergency_public_key(SEED, NETWORK, 3)))):
        moved = {**declaration, field: other}
        emergency.check("declaration", moved, NETWORK)
        assert not keys.verify_backup(key, emergency.signed_declaration(moved), signature, "kern.emergency",
                                      NETWORK), field


def test_a_declaration_names_the_emergency_key_of_its_backup_seed():
    """The tool that declares takes one seed, the backup seed, and draws
    from it both the backup key that signs and the emergency key that the
    declaration names: the key of scheme 3 the vectors of the profile give
    that seed."""
    derivation = VECTORS["derivation"][0]
    assert bytes.fromhex(derivation["seed"]) == SEED and bytes.fromhex(derivation["network_id"]) == NETWORK
    declaration = of_the_first_seed()
    emergency.check("declaration", declaration, NETWORK)
    (validator_key,) = [e for e in derivation["emergency_keys"] if e["scheme"] == 3]
    assert declaration["emergency_key"] == keys.emergency_key_text(3, bytes.fromhex(validator_key["public_key"]))
    assert keys.verify_backup(bytes.fromhex(derivation["backup_public_key"]), emergency.signed_declaration(declaration),
                              keys.hash_signature_from_text(2, declaration["signature"]), "kern.emergency", NETWORK)
    # Made in the deterministic variant: the same bytes as the declaration built here once.
    assert declaration == fast_declaration(SEED, declaration["validator"])


def test_a_declaration_received_alone_is_read_as_its_form_says():
    declaration = declared(0)
    data = keys.canonical_json(declaration)
    assert emergency.receive("declaration", data, NETWORK) == declaration
    with pytest.raises(Refused) as caught:
        emergency.receive("declaration", data.replace(b'"crisis":1', b'"crisis": 1'), NETWORK)
    assert caught.value.rule == "not_canonical"
    with pytest.raises(Refused) as caught:
        emergency.receive("declaration", b"[" * 65 + b"]" * 65, NETWORK)
    assert caught.value.rule == "too_deep"
    with pytest.raises(Refused) as caught:
        emergency.receive("declaration", keys.canonical_json({**declaration, "crisis": 0}), NETWORK)
    assert (caught.value.rule, caught.value.where) == ("out_of_range", "crisis")


# The largest value of each member: the longest text of each schema is a calculation on these.
BIG = 2**32 - 1                                  # the largest crisis, sequence and round
LARGEST_LEVEL = 2**63 - 1


def _listed(item: int, count: int) -> int:
    """The bytes of a list, or of the members of a map, of `count` texts
    of `item` bytes each: two brackets and a comma between two."""
    return 2 + count * item + (count - 1)


def _largest() -> dict:
    """The largest value of each schema of a small size, each of its form,
    and of the parts that the others repeat."""
    holder, block = validator(0), "f" * 96
    declaration = {"kind": "declaration", "validator": holder, "crisis": BIG, "sequence": BIG,
                   "anchor": {"level": LARGEST_LEVEL, "round": BIG, "block_hash": block},
                   "emergency_key": keys.emergency_key_text(3, bytes(48)),
                   "signature": keys.hash_signature_text(2, bytes(16_224))}
    other = {**declaration, "anchor": {**declaration["anchor"], "block_hash": "e" * 96}}
    first, second = sorted((declaration, other), key=emergency.signed_declaration)
    backup, signature = keys.backup_key_text(bytes(48)), keys.hash_signature_text(3, bytes(35_664))

    def vote(kind: str, hashed: str) -> dict:
        return {"kind": kind, "crisis": BIG, "round": BIG, "block_hash": hashed, "validator": holder,
                "valid_round": BIG - 1, "signature": signature}

    def block_vote(kind: str, hashed: str) -> dict:
        return {"kind": kind, "level": LARGEST_LEVEL, "round": BIG, "block_hash": hashed, "validator": holder,
                "valid_round": BIG - 1, "signature": signature}

    body = {"version": 1, "level": LARGEST_LEVEL, "payload_round": BIG, "timestamp": LARGEST_LEVEL,
            "parent_hash": block, "state_root": block, "txs_root": block, "witness_root": block, "draw_salt": "5a" * 16,
            "proposer": holder, "emergency_root": block}
    withdrawal = {"kind": "withdrawal", "validator": holder, "crisis": BIG, "sequence": BIG,
                  "new_backup_key": backup, "declaration": declaration, "signature": signature}
    return {
        "declaration": declaration,
        "withdrawal": withdrawal,
        # An entry of a D, with the withdrawal joined to its declaration.
        "joined declaration": {**declaration, "withdrawal": withdrawal},
        "declaration pair": {"kind": "declaration_pair", "backup_key": backup, "first": first, "second": second},
        "instance vote": vote("preendorse", block),
        "instance propose message": vote("propose", block),
        # Two votes of a block of an emergency, whose level is longer than a crisis.
        "emergency evidence": {"kind": "emergency_evidence", "vote_a": block_vote("preendorse", "e" * 96),
                               "vote_b": block_vote("preendorse", block)},
        "first emergency header": {
            "version": 1, "profile": 8, "network_id": NETWORK.hex(), "crisis": BIG, "previous_checkpoint": block,
            "level": LARGEST_LEVEL, "payload_round": BIG, "timestamp": LARGEST_LEVEL, "parent_hash": block,
            "state_root": block, "declarations_root": block, "headers_root": block,
            "weights": {"levels": list(range(LARGEST_LEVEL - 63, LARGEST_LEVEL + 1)), "root": block},
            "proposer": holder, "signature": signature},
        "header body": body,
        "emergency header": {**body, "signature": signature},
        "emergency vote": block_vote("preendorse", block),
        "emergency propose message": block_vote("propose", block),
        "included declaration": {"level": LARGEST_LEVEL, "backup_key": backup, "declaration": declaration},
        "included withdrawal": {"level": LARGEST_LEVEL, "crisis": BIG, "sequence": BIG, "backup_key": backup,
                                "emergency_key": declaration["emergency_key"], "new_backup_key": backup},
        "backup key line": {"level": LARGEST_LEVEL, "backup_key": backup, "role": "signed"},
        # The offence of two votes of a block, whose level is longer than a crisis.
        "offence": {"validator": holder, "kind": "preendorse", "level": LARGEST_LEVEL, "round": BIG},
        "silence": {"validator": holder, "crisis": BIG},
        "exit vote": {"kind": "exit_vote", "validator": holder, "crisis": BIG, "exit_rules": BIG, "fingerprint": block,
                      "signature": signature},
        "exit declaration": {"kind": "late_declaration", "validator": holder,
                             "emergency_key": declaration["emergency_key"], "signature": declaration["signature"]},
    }


def _longest() -> dict:
    """The longest text of each schema, by a calculation: the largest
    values above, and each list and map at its bound."""
    largest, limits = _largest(), emergency.LIMITS
    size = {name: len(keys.canonical_json(value)) for name, value in largest.items()}
    entry = len(f'"{validator(0)}":"') + len(largest["instance vote"]["signature"]) + 1
    certificate = (len('{"block_hash":"","crisis":,"kind":"","round":,"signatures":}') + 96 + 2 * len(str(BIG))
                   + _listed(entry, limits["instance_certificate_signatures"]))
    block = (len('{"declarations":,"header":,"headers":}') + _listed(size["joined declaration"],
                                                                      limits["first_block_declarations"])
             + size["first emergency header"] + _listed(size["header body"], limits["first_block_headers"]))
    keyed = len(f'"{validator(0)}":')
    # Of the declarations of a validator one stands, and the others have no signature.
    bare = size["included declaration"] - len(',"signature":""') - len(largest["declaration"]["signature"])
    # The sequences of a validator are 0, 1, 2 and so on: they are written there in place of the largest number.
    numbers = [len(str(sequence)) - len(str(BIG)) for sequence in range(limits["record_declarations"])]
    declared_by_one = 2 + (bare + 1) * limits["record_withdrawals"] + size["included declaration"] + sum(numbers)
    record = (len('{"backup_keys":,"checkpoint":"","crisis":,"declarations":,"exit_level":,"exit_votes":,"punished":,'
                  '"silenced":,"withdrawals":}') + 96 + len(str(BIG)) + len(str(LARGEST_LEVEL))
              + _listed(keyed + len(str(LARGEST_LEVEL)), 1_024)
              + _listed(keyed + _listed(size["backup key line"], limits["record_backup_keys"]), 1_024)
              + _listed(keyed + declared_by_one, 1_024)
              + _listed(size["offence"], limits["record_punished"]) + _listed(size["silence"], 1_024)
              + _listed(keyed + _listed(size["included withdrawal"], limits["record_withdrawals"]) + sum(numbers[:-1]),
                        1_024))
    block_certificate = (len('{"block_hash":"","kind":"","level":,"round":,"signatures":}') + 96
                         + len(str(LARGEST_LEVEL)) + len(str(BIG))
                         + _listed(entry, schemas.LIMITS["certificate_signatures"]))
    small = ("declaration", "withdrawal", "declaration pair", "instance vote", "instance propose message",
             "emergency evidence", "first emergency header", "emergency header", "emergency vote",
             "emergency propose message", "exit vote", "exit declaration")
    # A certificate of pre-endorsements of a block proposed again has a valid round, and one of endorsements none.
    again = len("preendorse") + len(f',"valid_round":{BIG - 1}')
    return {**{name: size[name] for name in small}, "instance certificate": certificate + again,
            "first emergency block": block,
            "final first emergency block": len('{"block":,"certificate":}') + block + certificate + len("endorse"),
            "emergency record": record, "emergency certificate": block_certificate + again}


def test_each_object_of_an_emergency_has_a_longest_text():
    """The longest text of each schema is the canonical JSON of its largest
    value (section 9.31): the small ones are of their form here, and the
    sizes of the others are a calculation on their parts, checked on a
    certificate of three signatures and on a record of two validators."""
    largest = _largest()
    # A transaction has the length of every other (section 9.3), whatever its schema.
    assert {**_longest(), "emergency transaction": schemas.LIMITS["transaction_bytes"]} == emergency.LONGEST
    for name in ("declaration", "withdrawal", "declaration pair", "instance vote", "instance propose message",
                 "emergency evidence", "first emergency header", "emergency header", "emergency vote",
                 "emergency propose message", "exit vote", "exit declaration"):
        emergency.check(name, largest[name], NETWORK)
    signature = largest["instance vote"]["signature"]
    three = {"kind": "preendorse", "crisis": BIG, "round": BIG, "block_hash": "f" * 96, "valid_round": BIG - 1,
             "signatures": {validator(n): signature for n in range(3)}}
    emergency.check("instance certificate", three, NETWORK)
    entry = len(f'"{validator(0)}":"') + len(signature) + 1
    assert len(keys.canonical_json(three)) == len(keys.canonical_json({**three, "signatures": {}})) - 2 + _listed(
        entry, 3)
    of_a_block = {"kind": "preendorse", "level": LARGEST_LEVEL, "round": BIG, "block_hash": "f" * 96,
                  "valid_round": BIG - 1,
                  "signatures": {validator(n): signature for n in range(3)}}
    emergency.check("emergency certificate", of_a_block, NETWORK)
    assert len(keys.canonical_json(of_a_block)) == len(keys.canonical_json({**of_a_block, "signatures": {}})) - 2 + (
        _listed(entry, 3))
    # Two validators, each with a declaration withdrawn, which has no signature, and one that stands.
    bare = {name: item for name, item in largest["declaration"].items() if name != "signature"}
    first = largest["included declaration"]
    two = record(crisis=BIG, checkpoint="f" * 96,
                 declarations={validator(n): [
                     *({**first, "level": LARGEST_LEVEL - 1, "declaration": {**bare, "validator": validator(n),
                                                                             "sequence": m}} for m in (0, 1)),
                     {**first, "declaration": {**largest["declaration"], "validator": validator(n), "sequence": 2}}]
                     for n in (0, 1)},
                 withdrawals={validator(n): [{**largest["included withdrawal"], "level": LARGEST_LEVEL - 1 + m,
                                              "sequence": m} for m in (0, 1)] for n in (0, 1)},
                 backup_keys={validator(n): [{**largest["backup key line"], "level": level}
                                             for level in (LARGEST_LEVEL - 1, LARGEST_LEVEL)] for n in (0, 1)},
                 silenced=[{**silence(n), "crisis": BIG} for n in (0, 1)],
                 punished=2 * [largest["offence"]], exit_votes={validator(n): LARGEST_LEVEL - 1 for n in (0, 1)})
    two["exit_level"] = LARGEST_LEVEL
    emergency.check("emergency record", two, NETWORK)
    keyed = len(f'"{validator(0)}":')
    size = {name: len(keys.canonical_json(largest[name])) for name in ("included declaration", "offence", "silence",
                                                                        "included withdrawal", "backup key line")}
    unsigned_one = size["included declaration"] - len(',"signature":""') - len(largest["declaration"]["signature"])
    shorter = len(str(BIG)) - 1                                       # a sequence of one digit
    assert len(keys.canonical_json(two)) == (
        len('{"backup_keys":,"checkpoint":"","crisis":,"declarations":,"exit_level":,"exit_votes":,"punished":,'
            '"silenced":,"withdrawals":}') + 96 + len(str(BIG)) + len(str(LARGEST_LEVEL))
        + _listed(keyed + len(str(LARGEST_LEVEL)), 2)
        + _listed(keyed + _listed(size["backup key line"], 2), 2)
        + _listed(keyed + 4 + 2 * unsigned_one + size["included declaration"] - 3 * shorter, 2)
        + _listed(size["offence"], 2) + _listed(size["silence"], 2)
        + _listed(keyed + _listed(size["included withdrawal"] - shorter, 2), 2))


def test_a_text_longer_than_the_longest_of_its_schema_is_refused_before_it_is_read():
    """Bytes received alone that are more than the longest text of their
    schema are refused `too_long`, before their nesting is measured
    (section 9.31). The longest itself is read: the largest value of a
    small schema is received, and as many bytes of a large one are refused
    for what they are, not for their length."""
    largest = _largest()
    for name, longest in emergency.LONGEST.items():
        if name in largest:
            data = keys.canonical_json(largest[name])
            assert len(data) == longest and emergency.receive(name, data, NETWORK) == largest[name]
        else:
            with pytest.raises(Refused) as caught:
                emergency.receive(name, b" " * longest, NETWORK)
            assert caught.value.rule == "not_canonical", name
        with pytest.raises(Refused) as caught:
            emergency.receive(name, b"[" * (longest + 1), NETWORK)
        assert caught.value.rule == "too_long", name


# ---------------------------------------------------------------------------
# What the state retains of an emergency, and the backup key of an address at a level (section 9.31)
# ---------------------------------------------------------------------------

def test_the_record_of_an_emergency_and_its_form():
    first = emergency.first_record()
    assert first == {"crisis": 1, "checkpoint": "0" * 96, "declarations": {}, "withdrawals": {}, "backup_keys": {},
                     "silenced": [], "punished": [], "exit_votes": {}} == genesis()["state"]["emergency"]
    emergency.check("emergency record", first, NETWORK)
    full = record(declarations={validator(0): [included(declared(0), 12)]},
                  withdrawals={validator(1): [withdrawn(0, 13, backup_public_key(backup_seed(9)))]},
                  silenced=[silence(2)])
    emergency.check("emergency record", full, NETWORK)
    assert refused("emergency record", {**full, "declarations": {validator(1): [included(declared(0), 12)]}}) == (
        "inconsistent", f"declarations.{validator(1)}.0.declaration.validator")
    twice = {**full, "silenced": [silence(2), silence(2)]}
    assert refused("emergency record", twice) == ("inconsistent", "silenced")
    # A validator silenced in two crises is kept twice, once with each.
    emergency.check("emergency record", record(crisis=2, silenced=[silence(2), silence(2, crisis=2)]), NETWORK)
    assert refused("emergency record", {**full, "silenced": [validator(2)]}) == ("wrong_type", "silenced.0")
    # Where an emergency started, and whether a first block is final, are read in the history of the regimes.
    assert refused("emergency record", {**full, "final": True}) == ("unknown_field", "final")
    assert refused("emergency record", {**full, "departures": [30]}) == ("unknown_field", "departures")
    assert refused("emergency record", {**full, "crisis": 0}) == ("out_of_range", "crisis")


def test_the_lists_of_a_record_have_a_bound_each():
    """A record keeps 65 declarations and 64 withdrawals of a validator at
    most, 256 lines of the table of backup keys of an address, and 16,384
    punished offences (section 9.31): each bound is held, and one more is
    refused."""
    assert {name: emergency.LIMITS[name] for name in ("record_declarations", "record_withdrawals",
                                                       "record_backup_keys", "record_punished")} == {
        "record_declarations": 65, "record_withdrawals": 64, "record_backup_keys": 256, "record_punished": 16_384}
    holder, key = validator(0), backup_public_key(backup_seed(9))
    declarations = [included(unsigned(0, sequence=sequence), 12 + sequence) for sequence in range(66)]
    withdrawals = [withdrawn(sequence, 13 + sequence, key) for sequence in range(65)]
    lines = [line(level, key, "signed") for level in range(257)]
    offence = {"validator": holder, "kind": "endorse", "crisis": 1}
    punished = [{**offence, "round": n} for n in range(16_385)]
    for member, value, bound in (("declarations", {holder: declarations}, 65),
                                 ("withdrawals", {holder: withdrawals}, 64),
                                 ("backup_keys", {holder: lines}, 256), ("punished", punished, 16_384)):
        at_bound = value[:bound] if isinstance(value, list) else {holder: value[holder][:bound]}
        others = {"withdrawals": {holder: withdrawals[:64]}} if member == "declarations" else {}
        within = record(**{member: at_bound}, **others)
        if member in ("declarations", "withdrawals"):              # the table is another test, here at its own bound
            within["backup_keys"] = {}
        emergency.check("emergency record", within, NETWORK)
        where = f"{member}.{holder}" if isinstance(value, dict) else member
        assert refused("emergency record", record(**{member: value}, **others)) == ("out_of_range", where), member


def test_a_backup_key_that_waited_at_a_departure_never_counts():
    """A rotation that whoever forges hybrid signatures makes at level
    1,000,000, and a departure at level 1,500,000 before its wait is over
    (section 9.31): the key it records never counts. At level 2,209,601,
    after the wait, the backup key of the address is the one before; the
    registry alone would give the forged one."""
    state = at_level(2_209_600, backup_key_delay_blocks=1_209_600)
    holder, before = validator(0), backup_public_key(backup_seed(0))
    forged = backup_public_key(backup_seed(7))
    state["keys"][holder].append({"from": 1_000_000, "public_key": keys.public_key_text(hybrid(7).public_key),
                                  "backup_key": keys.backup_key_text(forged)})
    assert kern_state.current_backup_key(state, holder, 2_209_601) == forged
    assert emergency.backup_key(departed(state, 1_500_000), record(), holder, 2_209_601) == before
    # Without the departure the wait ends at level 2,209,600, as the registry says.
    assert emergency.backup_key(state, record(), holder, 2_209_599) == before
    assert emergency.backup_key(state, record(), holder, 2_209_600) == forged
    # A departure before the rotation, or after the end of its wait, leaves the key as the registry gives it.
    assert emergency.backup_key(departed(state, 999_999), record(), holder, 2_209_601) == forged
    assert emergency.backup_key(departed(state, 2_209_601), record(), holder, 2_209_601) == forged
    # The first entry of an address replaces nothing, and waits for nothing.
    assert emergency.backup_key(departed(state, 1, 5), record(), holder, 0) == before


def test_a_departure_cuts_a_wait_that_is_not_over_at_p_and_no_other():
    """A departure is in the history at the level of its first emergency block, the
    level after P (section 9.31). A key that a rotation recorded and that
    did not count at P never counts: neither one whose wait ends at the
    level of the departure, nor one recorded at that level. One that
    counted at P, or recorded after the departure, keeps counting."""
    state = at_level(3_000_000, backup_key_delay_blocks=1_209_600)
    holder, before = validator(0), backup_public_key(backup_seed(0))
    forged = backup_public_key(backup_seed(7))
    state["keys"][holder].append({"from": 1_000_000, "public_key": keys.public_key_text(hybrid(7).public_key),
                                  "backup_key": keys.backup_key_text(forged)})
    end_of_wait = 1_000_000 + 1_209_600
    for departure, counts in ((end_of_wait, False), (end_of_wait + 1, True), (1_000_000, False),
                              (999_999, True), (1_000_001, False)):
        found = emergency.backup_key(departed(state, departure), record(), holder, 2_500_000)
        assert found == (forged if counts else before), departure


def test_a_key_that_still_waited_when_a_block_included_a_declaration_never_counts():
    """A key that a rotation recorded, and that did not count yet at the
    level of a block that included a declaration of its validator, never
    counts for it (section 9.31): the declaration says that the everyday
    key is broken. Whoever forges hybrid signatures rotates the keys of
    validator 0 at level 100; validator 0 declares with its backup key,
    and a block of level 200 includes the declaration, during the wait. At
    level 600, after the wait, the backup key is still the one before: the
    honest declaration stands, in D as in a block, and one signed by the
    forged key does not: the key of the address has signed the honest one,
    which is named first."""
    state, forged_seed = at_level(600), backup_seed(7)
    holder, before, forged = validator(0), backup_public_key(backup_seed(0)), backup_public_key(forged_seed)
    state["keys"][holder].append({"from": 101, "public_key": keys.public_key_text(hybrid(7).public_key),
                                  "backup_key": keys.backup_key_text(forged)})
    assert 101 + state["constants"]["backup_key_delay_blocks"] <= 600
    honest = declared(0)
    kept = record(declarations={holder: [included(honest, 200)]})
    assert emergency.backup_key(state, record(), holder, 600) == forged          # the registry alone
    assert emergency.backup_key(state, kept, holder, 600) == before
    assert emergency.declaration_rule(NETWORK, state, kept, honest, 600) is None
    assert emergency.declaration_rule(NETWORK, state, kept, fast_declaration(forged_seed, holder), 600) == (
        "backup_key_spent")


def test_the_rule_of_an_included_declaration_holds_its_bound_on_both_sides():
    """The level after the block that included a declaration bounds the
    rotations of its validator as a departure does (section 9.31): a key
    that a rotation recorded in that block or before it, and whose wait
    ends after that block, never counts; one whose wait ended at the level
    of that block counts; one that a block after it recorded follows the
    rule of a rotation."""
    state = at_level(3_000_000, backup_key_delay_blocks=1_209_600)
    holder, before = validator(0), backup_public_key(backup_seed(0))
    forged = backup_public_key(backup_seed(7))
    state["keys"][holder].append({"from": 1_000_000, "public_key": keys.public_key_text(hybrid(7).public_key),
                                  "backup_key": keys.backup_key_text(forged)})
    end_of_wait = 1_000_000 + 1_209_600
    for block, counts in ((end_of_wait - 1, False), (end_of_wait, True), (1_500_000, False), (999_999, False),
                          (999_998, True)):
        kept = record(declarations={holder: [included(declared(0), block)]})
        assert emergency.backup_key(state, kept, holder, 2_500_000) == (forged if counts else before), block


def test_a_withdrawal_and_a_rotation_that_count_from_one_level_give_the_key_of_the_withdrawal():
    """From one level, the key that a withdrawal names comes before the key
    of a rotation whose wait ends at that level (section 9.31): it is the
    most recent of the two."""
    state = at_level(40, backup_key_delay_blocks=10)
    holder = validator(1)
    state["keys"][holder].append({"from": 31, "public_key": keys.public_key_text(hybrid(7).public_key),
                                  "backup_key": keys.backup_key_text(backup_public_key(backup_seed(7)))})
    named = backup_public_key(backup_seed(8))
    kept = record(withdrawals={holder: [withdrawn(0, 40, named)]})
    assert emergency.backup_key(state, record(), holder, 41) == backup_public_key(backup_seed(7))
    assert emergency.backup_key(state, kept, holder, 41) == named
    assert emergency.backup_key(state, kept, holder, 40) == backup_public_key(backup_seed(1))


def test_the_key_of_a_withdrawal_comes_before_every_rotation_recorded_before_its_block():
    """A key that a withdrawal names comes before every key that a
    rotation recorded before the block of that withdrawal, even once the
    wait of that rotation is over (section 9.31): a key of hashes
    authorized it, and a rotation of the everyday key does not undo it. A
    rotation recorded in that block, after the withdrawal, or later,
    follows the rule of a rotation."""
    state = at_level(900)
    delay = state["constants"]["backup_key_delay_blocks"]
    holder, named = validator(0), backup_public_key(backup_seed(8))
    forged, later_key = backup_public_key(backup_seed(7)), backup_public_key(backup_seed(6))

    def with_rotation(level: int, key: bytes) -> dict:
        changed = copy.deepcopy(state)
        changed["keys"][holder].append({"from": level, "public_key": keys.public_key_text(hybrid(7).public_key),
                                        "backup_key": keys.backup_key_text(key)})
        return changed

    kept = record(declarations={holder: [included(declared(0), 200)]},
                  withdrawals={holder: [withdrawn(0, 300, named)]})
    before = with_rotation(101, forged)
    for level in (301, 101 + delay - 1, 101 + delay, 900):
        assert emergency.backup_key(before, kept, holder, level) == named, level
    for recorded in (301, 302):                    # by the block of the withdrawal, after it, and by the next one
        after = with_rotation(recorded, later_key)
        assert emergency.backup_key(after, kept, holder, recorded + delay - 1) == named, recorded
        assert emergency.backup_key(after, kept, holder, recorded + delay) == later_key, recorded


def test_a_withdrawal_names_a_backup_key_that_counts_at_the_next_level():
    """A withdrawal names a new backup key, current at the level after the
    block that includes it, without the wait of a rotation: a hash-based
    key signs it, and no forger of hybrid signatures can."""
    state = at_level(40)
    holder, before, after = validator(1), backup_public_key(backup_seed(1)), backup_public_key(backup_seed(8))
    kept = record(withdrawals={holder: [withdrawn(0, 30, after)]})
    assert emergency.backup_key(state, kept, holder, 30) == before
    assert emergency.backup_key(state, kept, holder, 31) == after
    # The same key recorded by a rotation in that block would count only after the wait.
    rotated = at_level(40)
    rotated["keys"][holder].append({"from": 31, "public_key": keys.public_key_text(hybrid(8).public_key),
                                    "backup_key": keys.backup_key_text(after)})
    delay = rotated["constants"]["backup_key_delay_blocks"]
    assert emergency.backup_key(rotated, record(), holder, 31) == before
    assert emergency.backup_key(rotated, record(), holder, 31 + delay) == after
    # The most recent of the keys that count: a later withdrawal, then a later rotation.
    later = backup_public_key(backup_seed(6))
    twice = record(withdrawals={holder: [withdrawn(0, 30, after), withdrawn(1, 35, later)]})
    assert [emergency.backup_key(state, twice, holder, level) for level in (30, 31, 35, 36)] == [
        before, after, after, later]


def test_an_address_without_a_backup_key_has_no_rescue():
    state = at_level(40)
    nobody = chain_v1.address("nobody", NETWORK)
    assert emergency.backup_key(state, record(), nobody, 40) is None
    # Never the key of another address, nor the key a withdrawal of another address names.
    other = record(withdrawals={validator(1): [withdrawn(0, 30, backup_public_key(backup_seed(8)))]})
    assert emergency.backup_key(state, other, nobody, 40) is None
    assert emergency.backup_key(state, other, validator(0), 40) == backup_public_key(backup_seed(0))


# ---------------------------------------------------------------------------
# The rules of a declaration on a state
# ---------------------------------------------------------------------------

def test_a_declaration_is_judged_on_a_state_and_its_record():
    state, declaration = at_level(40), declared(0)
    assert emergency.declaration_rule(NETWORK, state, record(), declaration, 41) is None
    assert set(emergency.RULES) >= {"outside_the_validators", "not_this_crisis", "silenced", "wrong_sequence",
                                    "no_backup_key", "backup_key_spent", "wrong_backup_signature"}


def test_a_declaration_of_an_address_that_is_no_validator_is_refused():
    state = at_level(40)
    outsider = keys.account_address(NETWORK, hybrid(5).public_key, backup_public_key(backup_seed(5)))
    state["keys"][outsider] = [{"from": 0, "public_key": keys.public_key_text(hybrid(5).public_key),
                                "backup_key": keys.backup_key_text(backup_public_key(backup_seed(5)))}]
    declaration = {**unsigned(5), "validator": outsider}
    assert emergency.declaration_rule(NETWORK, state, record(), declaration, 41) == "outside_the_validators"


def test_a_declaration_of_another_crisis_is_refused():
    state = at_level(40)
    assert emergency.declaration_rule(NETWORK, state, record(crisis=2), unsigned(0), 41) == "not_this_crisis"


def test_a_declaration_of_a_silenced_validator_is_refused():
    state = at_level(40)
    assert emergency.declaration_rule(NETWORK, state, record(silenced=[silence(0)]), unsigned(0), 41) == "silenced"


def test_a_declaration_whose_sequence_goes_back_is_refused():
    """The number of a declaration is the number of withdrawals of its
    validator in this crisis that the record holds: a lower one is
    withdrawn, a higher one has no key to sign it yet."""
    state = at_level(40)
    holder = validator(0)
    once = record(withdrawals={holder: [withdrawn(0, 30, backup_public_key(backup_seed(8)))]})
    assert emergency.declaration_rule(NETWORK, state, once, unsigned(0), 41) == "wrong_sequence"
    assert emergency.declaration_rule(NETWORK, state, record(), unsigned(0, sequence=1), 41) == "wrong_sequence"
    # The withdrawals of another crisis do not count in this one.
    elsewhere = record(crisis=2, withdrawals={holder: [withdrawn(0, 30, backup_public_key(backup_seed(8)), 1)]})
    assert emergency.declaration_rule(NETWORK, state, elsewhere, unsigned(0, crisis=2), 41) == (
        "wrong_backup_signature")


def test_a_declaration_of_an_address_without_a_backup_key_is_refused():
    state = at_level(40)
    del state["keys"][validator(0)]
    assert emergency.declaration_rule(NETWORK, state, record(), unsigned(0), 41) == "no_backup_key"


def test_a_backup_key_that_signed_an_included_declaration_authorizes_nothing_new():
    """Rule 2: once a backup key has signed a declaration that a block
    included, it authorizes nothing new for the address. The declaration
    it signed stays valid: presented again, it is that declaration."""
    state = at_level(40)
    first, other = declared(0), unsigned(0, anchor=anchor(tag="b"))
    kept = record(declarations={validator(0): [included(first, 25)]})
    assert emergency.declaration_rule(NETWORK, state, kept, first, 41) is None
    assert emergency.declaration_rule(NETWORK, state, kept, other, 41) == "backup_key_spent"
    # A new backup key that a withdrawal named is not spent by what the old one signed.
    renewed = record(declarations={validator(0): [included(first, 25)]},
                     withdrawals={validator(0): [withdrawn(0, 30, backup_public_key(backup_seed(8)))]})
    after = declared(0, sequence=1, seed=backup_seed(8))
    assert emergency.declaration_rule(NETWORK, state, renewed, after, 41) is None


def test_a_declaration_whose_signature_does_not_verify_is_refused():
    state, declaration = at_level(40), declared(0)
    moved = {**declaration, "anchor": {**declaration["anchor"], "round": 3}}
    assert emergency.declaration_rule(NETWORK, state, record(), moved, 41) == "wrong_backup_signature"
    # Signed by the backup key of another validator.
    other = {**declared(1), "validator": validator(0)}
    assert emergency.declaration_rule(NETWORK, state, record(), other, 41) == "wrong_backup_signature"
    # Read at a level where another backup key counts: the one a withdrawal named. The old key signs
    # the declaration of the next sequence, and it does not verify.
    kept = record(withdrawals={validator(0): [withdrawn(0, 30, backup_public_key(backup_seed(8)))]})
    signed_by_the_old = fast_declaration(backup_seed(0), validator(0), sequence=1)
    assert emergency.declaration_rule(NETWORK, state, kept, signed_by_the_old, 41) == "wrong_backup_signature"


def test_a_declaration_that_breaks_several_rules_is_named_by_the_first():
    state = at_level(40)
    both = record(crisis=2, silenced=[silence(0, crisis=2)])
    assert emergency.declaration_rule(NETWORK, state, both, unsigned(0), 41) == "not_this_crisis"
    moved = {**declared(0), "sequence": 1}
    assert emergency.declaration_rule(NETWORK, state, record(), moved, 41) == "wrong_sequence"


# ---------------------------------------------------------------------------
# The withdrawal that rearms (section 9.26)
# ---------------------------------------------------------------------------

NEW_KEY = 9                                     # the backup seed of the new backup key a withdrawal names


def withdrawal_of(number: int, declaration: dict | None = None, new_seed: int = NEW_KEY, signer: int | None = None,
                  purpose: str = "kern.withdraw") -> dict:
    """The withdrawal of the declaration of validator `number`, naming the
    backup key of backup seed `new_seed`, signed by the emergency key of
    backup seed `signer` (that of the validator by default), in
    `purpose`."""
    declaration = declaration or declared(number)
    unsigned_part = {"kind": "withdrawal", "validator": declaration["validator"], "crisis": declaration["crisis"],
                     "sequence": declaration["sequence"],
                     "new_backup_key": keys.backup_key_text(backup_public_key(backup_seed(new_seed)))}
    key = keys.EmergencyKey(backup_seed(number if signer is None else signer), NETWORK, 3)
    signature = key.sign(keys.canonical_json(unsigned_part), purpose, deterministic=True)
    return {**unsigned_part, "declaration": declaration, "signature": keys.hash_signature_text(3, signature)}


def test_a_withdrawal_names_its_declaration_and_a_new_backup_key():
    declaration = declared(1)
    new_key = backup_public_key(backup_seed(NEW_KEY))
    withdrawal = emergency.withdraw(backup_seed(1), NETWORK, declaration, new_key, deterministic=True)
    emergency.check("withdrawal", withdrawal, NETWORK)
    assert withdrawal == withdrawal_of(1)
    assert [name for name, _, _ in emergency.WITHDRAWAL.fields] == [
        "kind", "validator", "crisis", "sequence", "new_backup_key", "declaration", "signature"]
    assert withdrawal["declaration"] == declaration and withdrawal["new_backup_key"] == keys.backup_key_text(new_key)
    # It signs neither its declaration nor its signature: another copy of the declaration is the same withdrawal.
    signed = emergency.signed_withdrawal(withdrawal)
    assert signed == keys.canonical_json({name: value for name, value in withdrawal.items()
                                          if name not in ("declaration", "signature")})
    assert emergency.signed_withdrawal({**withdrawal, "declaration": unsigned(1)}) == signed
    # By the emergency key the declaration names, in kern.withdraw, and in no other context.
    key = keys.emergency_key_from_text(3, declaration["emergency_key"])
    signature = keys.hash_signature_from_text(3, withdrawal["signature"])
    for purpose in keys.PURPOSES:
        assert keys.verify_emergency(3, key, signed, signature, purpose, NETWORK) == (purpose == "kern.withdraw")
    assert emergency.PURPOSES["withdrawal"] == "kern.withdraw"
    # Only the key of the backup seed that the declaration names signs a withdrawal of it.
    with pytest.raises(ValueError):
        emergency.withdraw(backup_seed(2), NETWORK, declaration, new_key)


def test_the_form_of_a_withdrawal_ties_it_to_its_declaration():
    good = withdrawal_of(1)
    emergency.check("withdrawal", good, NETWORK)
    other = {**good, "declaration": {**good["declaration"], "validator": validator(2)}}
    assert refused("withdrawal", other) == ("inconsistent", "declaration.validator")
    assert refused("withdrawal", {**good, "sequence": 1}) == ("inconsistent", "declaration.sequence")
    assert refused("withdrawal", {**good, "crisis": 2}) == ("inconsistent", "declaration.crisis")
    key = keys.emergency_public_key(backup_seed(1), NETWORK, 3)
    assert refused("withdrawal", {**good, "new_backup_key": keys.emergency_key_text(3, key)}) == (
        "bad_key", "new_backup_key")
    assert refused("withdrawal", {**good, "signature": good["declaration"]["signature"]}) == (
        "bad_signature", "signature")
    assert refused("withdrawal", {name: value for name, value in good.items() if name != "declaration"}) == (
        "missing_field", "declaration")
    assert refused("withdrawal", {**good, "kind": "declaration"}) == ("bad_text", "kind")
    assert refused("withdrawal", {**good, "declaration": {**good["declaration"], "crisis": 0}}) == (
        "out_of_range", "declaration.crisis")


def test_a_withdrawal_is_judged_on_a_state_like_a_declaration():
    state, withdrawal = at_level(40), withdrawal_of(1)
    # It travels like a declaration: its declaration need not be in a block.
    assert emergency.withdrawal_rule(NETWORK, state, record(), withdrawal, 41) is None
    kept = record(declarations={validator(1): [included(declared(1), 25)]})
    assert emergency.withdrawal_rule(NETWORK, state, kept, withdrawal, 41) is None
    assert set(emergency.RULES) >= {"in_emergency", "withdrawn_already", "known_backup_key",
                                    "wrong_withdrawal_signature"}


def test_a_withdrawal_is_refused_once_a_first_emergency_block_is_final():
    state, withdrawal = at_level(40), withdrawal_of(1)
    assert emergency.withdrawal_rule(NETWORK, departed(state, 30), record(), withdrawal, 41) == "in_emergency"
    assert emergency.withdrawal_rule(NETWORK, state, record(), withdrawal, 41) is None


def test_a_validator_has_one_declaration_that_stands():
    """A record that holds a declaration of a validator that stands takes no
    other: `declared_already` (section 9.31), once the rules of the key
    that signs hold. That declaration, presented again, is not refused, and
    one that is withdrawn makes room."""
    state, holder = at_level(40), validator(0)
    standing = record(declarations={holder: [included(declared(0, tag="b"), 12, number=6)]})
    assert emergency.declaration_rule(NETWORK, state, standing, declared(0), 41) == "declared_already"
    again = record(declarations={holder: [included(declared(0), 12)]})
    assert emergency.declaration_rule(NETWORK, state, again, declared(0), 41) is None
    assert emergency.declaration_rule(NETWORK, state, again, declared(0, tag="b"), 41) == "backup_key_spent"
    renewed = record(declarations={holder: [included(declared(0), 12)]},
                     withdrawals={holder: [withdrawn(0, 20, backup_public_key(backup_seed(8)))]})
    after = declared(0, sequence=1, seed=backup_seed(8))
    assert emergency.declaration_rule(NETWORK, state, renewed, after, 41) is None


def test_a_record_full_of_withdrawals_of_a_validator_takes_no_new_one():
    """A record that holds 64 withdrawals of a validator takes no other:
    `withdrawals_full` (section 9.31), before the sequence is read."""
    state, holder = at_level(400), validator(1)
    named = [number.to_bytes(48, "big") for number in range(62)] + [backup_public_key(backup_seed(n)) for n in (7, 8)]
    renewed = withdrawal_of(1, declaration=declared(1, sequence=63, seed=backup_seed(7)), signer=7)
    gone = [withdrawn(sequence, 10 + sequence, key) for sequence, key in enumerate(named)]
    before = record(withdrawals={holder: gone[:63]})
    assert emergency.withdrawal_rule(NETWORK, state, before, renewed, 401) is None
    full = record(withdrawals={holder: gone})
    assert emergency.withdrawal_rule(NETWORK, state, full, renewed, 401) == "withdrawals_full"


def test_a_second_withdrawal_of_one_declaration_is_refused_and_is_no_fault():
    state = at_level(40)
    once = record(withdrawals={validator(1): [withdrawn(0, 30, backup_public_key(backup_seed(NEW_KEY)))]})
    assert emergency.withdrawal_rule(NETWORK, state, once, withdrawal_of(1), 41) == "withdrawn_already"
    assert emergency.withdrawal_rule(NETWORK, state, once, withdrawal_of(1, new_seed=8), 41) == "withdrawn_already"
    # No rule makes a fault of it: the record silences nobody for a second withdrawal.
    assert "withdrawn_already" in emergency.RULES and once["silenced"] == []


def test_the_rules_of_a_withdrawal_in_their_order():
    state = at_level(40)
    withdrawal = withdrawal_of(1)
    outsider = keys.account_address(NETWORK, hybrid(5).public_key, backup_public_key(backup_seed(5)))
    stranger = {**withdrawal, "validator": outsider,
                "declaration": {**withdrawal["declaration"], "validator": outsider}}
    assert emergency.withdrawal_rule(NETWORK, state, record(), stranger, 41) == "outside_the_validators"
    assert emergency.withdrawal_rule(NETWORK, state, record(crisis=2), withdrawal, 41) == "not_this_crisis"
    ahead = {**withdrawal, "sequence": 1, "declaration": unsigned(1, sequence=1)}
    assert emergency.withdrawal_rule(NETWORK, state, record(), ahead, 41) == "wrong_sequence"
    # Its new backup key is no key that has counted for the address: the rule of a rotation.
    current = keys.backup_key_text(backup_public_key(backup_seed(1)))
    assert emergency.withdrawal_rule(NETWORK, state, record(), {**withdrawal, "new_backup_key": current}, 41) == (
        "known_backup_key")
    earlier = record(crisis=2, withdrawals={validator(1): [withdrawn(0, 30, backup_public_key(backup_seed(NEW_KEY)))]})
    again = {**withdrawal, "crisis": 2, "declaration": unsigned(1, crisis=2)}
    assert emergency.withdrawal_rule(NETWORK, state, earlier, again, 41) == "known_backup_key"
    # Then its declaration, by the rules of a declaration: here the signature of the backup key.
    moved = {**withdrawal["declaration"], "anchor": anchor(tag="c")}
    assert emergency.withdrawal_rule(NETWORK, state, record(), {**withdrawal, "declaration": moved}, 41) == (
        "wrong_backup_signature")
    assert emergency.withdrawal_rule(NETWORK, state, record(silenced=[silence(1)]), withdrawal, 41) == "silenced"


def test_a_withdrawal_signed_by_another_key_is_refused():
    state = at_level(40)
    assert emergency.withdrawal_rule(NETWORK, state, record(), withdrawal_of(1, signer=2), 41) == (
        "wrong_withdrawal_signature")
    changed = {**withdrawal_of(1), "new_backup_key": keys.backup_key_text(backup_public_key(backup_seed(8)))}
    assert emergency.withdrawal_rule(NETWORK, state, record(), changed, 41) == "wrong_withdrawal_signature"


def test_each_object_is_signed_in_its_own_purpose():
    """A signature made by the right key over the right bytes, but in the
    context of another purpose, is refused: a declaration is signed in
    `kern.emergency`, a withdrawal in `kern.withdraw`."""
    state = at_level(40)
    for purpose in keys.EMERGENCY_PURPOSES[3]:
        if purpose != "kern.withdraw":
            assert emergency.withdrawal_rule(NETWORK, state, record(), withdrawal_of(1, purpose=purpose), 41) == (
                "wrong_withdrawal_signature"), purpose
    declaration = declared(1)
    signature = keys.hash_signature_from_text(2, declaration["signature"])
    key = backup_public_key(backup_seed(1))
    assert keys.verify_backup(key, emergency.signed_declaration(declaration), signature, "kern.emergency", NETWORK)
    assert not keys.verify_backup(key, emergency.signed_declaration(declaration), signature, "kern.rescue", NETWORK)


# ---------------------------------------------------------------------------
# The pair of declarations of one backup key (section 9.26)
# ---------------------------------------------------------------------------

def test_two_declarations_of_one_backup_key_are_a_fault():
    """Two declarations of one backup key take its authority from the
    emergency key of their validator, whatever they name."""
    state = at_level(40)
    one, other = declared(0), declared(0, tag="b")
    key = backup_public_key(backup_seed(0))
    pair = emergency.declaration_pair(key, other, one)
    assert pair == emergency.declaration_pair(key, one, other)                 # one pair has one form
    emergency.check("declaration pair", pair, NETWORK)
    assert pair["kind"] == "declaration_pair" and pair["backup_key"] == keys.backup_key_text(key)
    assert emergency.signed_declaration(pair["first"]) < emergency.signed_declaration(pair["second"])
    assert emergency.pair_rule(NETWORK, state, record(), pair, 41) is None
    # A record that holds one of the two declarations changes nothing: the key that signed both has counted.
    kept = record(declarations={validator(0): [included(one, 25)]})
    assert emergency.pair_rule(NETWORK, state, kept, pair, 41) is None


def test_a_pair_names_the_crisis_of_the_record():
    """A pair holds only when both its declarations name the crisis of the
    record (section 9.31), in normal operation as in an emergency: a pair
    of an earlier crisis, or of two crises, is refused `not_this_crisis`."""
    state, key = at_level(40), backup_public_key(backup_seed(0))
    pair = emergency.declaration_pair(key, declared(0), declared(0, tag="b"))
    assert emergency.pair_rule(NETWORK, state, record(), pair, 41) is None
    assert emergency.pair_rule(NETWORK, state, record(crisis=2), pair, 41) == "not_this_crisis"
    mixed = emergency.declaration_pair(key, declared(0), declared(0, crisis=2))
    emergency.check("declaration pair", mixed, NETWORK)
    for crisis in (1, 2):
        assert emergency.pair_rule(NETWORK, state, record(crisis=crisis), mixed, 41) == "not_this_crisis", crisis


def test_a_pair_silences_its_validator_for_the_crisis_of_the_pair():
    """A pair takes its authority from the emergency key of its validator
    for the crisis of the pair, and not for the crises after it (section
    9.31): the record keeps the silence with that crisis, and a declaration
    of the next crisis by that validator is judged as any other."""
    state = at_level(40)
    assert emergency.declaration_rule(NETWORK, state, record(silenced=[silence(0)]), declared(0), 41) == "silenced"
    later = record(crisis=2, silenced=[silence(0)])
    assert emergency.declaration_rule(NETWORK, state, later, declared(0, crisis=2), 41) is None
    key = backup_public_key(backup_seed(0))
    pair = emergency.declaration_pair(key, declared(0, crisis=2), declared(0, crisis=2, tag="b"))
    assert emergency.pair_rule(NETWORK, state, later, pair, 41) is None
    assert emergency.pair_rule(NETWORK, state, record(crisis=2, silenced=[silence(0, crisis=2)]), pair, 41) == (
        "silenced_already")


def test_the_form_of_a_pair_of_declarations():
    key = backup_public_key(backup_seed(0))
    pair = emergency.declaration_pair(key, declared(0), declared(0, tag="b"))
    assert refused("declaration pair", {**pair, "second": pair["first"]}) == ("inconsistent", "second")
    assert refused("declaration pair", {**pair, "first": pair["second"], "second": pair["first"]}) == (
        "inconsistent", "second")
    assert refused("declaration pair", {**pair, "second": unsigned(1)}) == ("inconsistent", "second.validator")
    assert refused("declaration pair", {**pair, "proof": 1}) == ("unknown_field", "proof")
    with pytest.raises(ValueError):
        emergency.declaration_pair(key, declared(0), declared(0))
    with pytest.raises(ValueError):
        emergency.declaration_pair(key, declared(0), unsigned(1))


def test_the_rules_of_a_pair_in_their_order():
    state = at_level(40)
    key = backup_public_key(backup_seed(0))
    pair = emergency.declaration_pair(key, declared(0), declared(0, tag="b"))
    other_key = keys.backup_key_text(backup_public_key(backup_seed(1)))
    assert emergency.pair_rule(NETWORK, state, record(), {**pair, "backup_key": other_key}, 41) == (
        "not_its_backup_key")
    assert emergency.pair_rule(NETWORK, state, record(silenced=[silence(0)]), pair, 41) == "silenced_already"
    moved = {**pair["second"], "anchor": anchor(tag="z")}
    broken = emergency.declaration_pair(key, pair["first"], moved)
    assert emergency.pair_rule(NETWORK, state, record(), broken, 41) == "wrong_backup_signature"
    outsider = keys.account_address(NETWORK, hybrid(5).public_key, backup_public_key(backup_seed(5)))
    strangers = {**pair, "first": {**pair["first"], "validator": outsider},
                 "second": {**pair["second"], "validator": outsider}}
    assert emergency.pair_rule(NETWORK, state, record(), strangers, 41) == "outside_the_validators"


def _forged_rotation(level: int, rotation_level: int) -> tuple[dict, bytes]:
    """A state at `level` where whoever forges hybrid signatures has
    recorded, by a rotation at `rotation_level`, a backup key of its own
    on the address of validator 0, with the wait of the profile."""
    state = at_level(level, backup_key_delay_blocks=1_209_600)
    forged = backup_public_key(backup_seed(7))
    state["keys"][validator(0)].append({"from": rotation_level, "public_key": keys.public_key_text(
        hybrid(7).public_key), "backup_key": keys.backup_key_text(forged)})
    return state, forged


def test_a_pair_under_the_key_of_a_rotation_that_still_waits_is_refused():
    """A pair holds only for a backup key that has counted for the address
    at a level at most the one it is judged at (section 9.31). The key of
    a rotation that still waits signs no declaration that counts, and
    makes no pair: the honest declaration of the validator still counts."""
    state, forged = _forged_rotation(40, 30)
    holder, before = validator(0), backup_public_key(backup_seed(0))
    assert emergency.backup_key(state, record(), holder, 41) == before
    one = fast_declaration(backup_seed(7), holder, anchored=anchor(tag="f1"))
    other = fast_declaration(backup_seed(7), holder, anchored=anchor(tag="f2"))
    assert emergency.declaration_rule(NETWORK, state, record(), one, 41) == "wrong_backup_signature"
    pair = emergency.declaration_pair(forged, one, other)
    emergency.check("declaration pair", pair, NETWORK)
    assert emergency.pair_rule(NETWORK, state, record(), pair, 41) == "not_its_backup_key"
    assert emergency.declaration_rule(NETWORK, state, record(), declared(0), 41) is None
    # Once its wait is over with no departure in it, the key has counted, and the same pair holds.
    assert emergency.pair_rule(NETWORK, state, record(), pair, 30 + 1_209_600) is None
    assert emergency.pair_rule(NETWORK, state, record(), pair, 30 + 1_209_599) == "not_its_backup_key"


def test_a_pair_under_a_key_that_waited_at_a_departure_is_refused():
    """A departure during the wait of a rotation sets its key aside for
    ever (section 9.31): it never counts, and makes no pair, even
    after the end of its wait."""
    state, forged = _forged_rotation(2_209_600, 1_000_000)
    holder = validator(0)
    gone = departed(state, 1_500_000)
    assert emergency.backup_key(gone, record(), holder, 2_209_601) == backup_public_key(backup_seed(0))
    one = fast_declaration(backup_seed(7), holder, anchored=anchor(tag="f1"))
    other = fast_declaration(backup_seed(7), holder, anchored=anchor(tag="f2"))
    pair = emergency.declaration_pair(forged, one, other)
    assert emergency.pair_rule(NETWORK, gone, record(), pair, 2_209_601) == "not_its_backup_key"


def test_a_pair_under_a_replaced_key_holds_only_in_a_crisis_where_that_key_declared():
    """A key that has counted for the address and counts no more at the
    level of the pair makes a pair only when the record holds, of its
    crisis, a declaration that this key signed (section 9.31). Whoever
    holds a seed left by a rotation silences nobody once its wait is
    over, outside the crisis where the validator declared with it."""
    state = at_level(600, backup_key_delay_blocks=400)
    holder, left = validator(0), backup_public_key(backup_seed(0))
    state["keys"][holder].append({"from": 100, "public_key": keys.public_key_text(hybrid(5).public_key),
                                  "backup_key": keys.backup_key_text(backup_public_key(backup_seed(5)))})
    assert emergency.backup_key(state, record(), holder, 600) == backup_public_key(backup_seed(5))
    pair = emergency.declaration_pair(left, declared(0, tag="t1"), declared(0, tag="t2"))
    assert emergency.pair_rule(NETWORK, state, record(), pair, 600) == "not_its_backup_key"
    # During the wait of the rotation the key still counts: the pair holds.
    assert emergency.backup_key(state, record(), holder, 450) == left
    assert emergency.pair_rule(NETWORK, state, record(), pair, 450) is None
    # The record holds a declaration of the crisis that the key signed: the pair holds.
    kept = record(declarations={holder: [included(declared(0, tag="t1"), 450)]})
    assert emergency.pair_rule(NETWORK, state, kept, pair, 600) is None


def test_a_pair_under_a_key_that_a_withdrawal_replaced_holds_in_its_crisis():
    """A validator that signs two declarations with one backup key, then
    has one of them withdrawn, does not escape by its withdrawal: the
    record holds that withdrawal, of the crisis of the pair, included at a
    level where the key counted (section 9.31)."""
    state, holder, left = at_level(40), validator(0), backup_public_key(backup_seed(0))
    kept = record(withdrawals={holder: [withdrawn(0, 30, backup_public_key(backup_seed(8)))]})
    assert emergency.backup_key(state, kept, holder, 40) == backup_public_key(backup_seed(8))
    assert emergency.backup_key(state, kept, holder, 30) == left
    pair = emergency.declaration_pair(left, declared(0, tag="f1"), declared(0, tag="f2"))
    assert emergency.pair_rule(NETWORK, state, kept, pair, 40) is None
    # Without that withdrawal in the record, the key counts no more and signed nothing the record holds.
    rotated = at_level(40, backup_key_delay_blocks=10)
    rotated["keys"][holder].append({"from": 20, "public_key": keys.public_key_text(hybrid(5).public_key),
                                    "backup_key": keys.backup_key_text(backup_public_key(backup_seed(5)))})
    assert emergency.pair_rule(NETWORK, rotated, record(), pair, 40) == "not_its_backup_key"


def test_a_rotation_to_the_new_key_of_a_withdrawal_leaves_the_withdrawal_valid():
    """The new backup key of a withdrawal is no key that has counted for
    the address (section 9.31): a rotation that records that key and still
    waits has not made it count, and the withdrawal holds."""
    state = at_level(40)
    holder = validator(1)
    withdrawal = withdrawal_of(1)
    assert emergency.withdrawal_rule(NETWORK, state, record(), withdrawal, 41) is None
    state["keys"][holder].append({"from": 39, "public_key": keys.public_key_text(hybrid(7).public_key),
                                  "backup_key": withdrawal["new_backup_key"]})
    assert emergency.backup_key(state, record(), holder, 41) == backup_public_key(backup_seed(1))
    assert emergency.withdrawal_rule(NETWORK, state, record(), withdrawal, 41) is None
    # Once the wait of that rotation is over, the key has counted, and the withdrawal names a known key.
    delay = state["constants"]["backup_key_delay_blocks"]
    assert emergency.withdrawal_rule(NETWORK, state, record(), withdrawal, 39 + delay) == "known_backup_key"


def test_two_declarations_of_two_sequences_are_no_fault():
    """After a withdrawal, the new backup key signs the declaration of the
    next sequence: two declarations of two keys are no pair."""
    state = at_level(40)
    before, after = declared(0), declared(0, sequence=1, seed=backup_seed(8))
    kept = record(withdrawals={validator(0): [withdrawn(0, 30, backup_public_key(backup_seed(8)))]})
    for seed in (0, 8):
        pair = emergency.declaration_pair(backup_public_key(backup_seed(seed)), before, after)
        assert emergency.pair_rule(NETWORK, state, kept, pair, 41) == "wrong_backup_signature", seed
    assert emergency.declaration_rule(NETWORK, state, kept, after, 41) is None
