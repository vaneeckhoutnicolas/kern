# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""kern.keys and kern.emergency against the vectors of an emergency.

The member `emergency` of tests/vectors/kern/profile.json holds the keys,
the signatures and the objects of an emergency (docs/api-stability.md,
sections 9.24 to 9.33), built by tests/emergency_reference.py from the
tables of the page, without kern.emergency, and recomputed by the Go
program with its own verification of FIPS 205. These tests hold the
modules to them: every text form, every signature in its context alone,
the signatures drawn at random and their changes, every object, what it
signs, its root, its hash and its short fingerprint, the proposers of the
instance, and every verdict, of a form and on a state.

No node of this version conducts an emergency: it judges the objects of one
that a block of every day carries, and makes none.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import emergency_reference as er
import emergency_world
import profile_reference as ref
from kern import emergency, keys, schemas, slhdsa, transition

VECTORS = json.loads(ref.VECTORS.read_text(encoding="utf-8"))
E = VECTORS["emergency"]
NETWORK = bytes.fromhex(VECTORS["network_id"])
OTHER = bytes(range(0xC0, 0xE0))
H = bytes.fromhex
MESSAGE = H(E["message"])
WORLD = E["world"]


def resolved(value: Any) -> Any:
    return er.resolve(value, E["objects"])


def made(case: dict) -> Any:
    """The object of a case: its object, with each of its changes."""
    value = copy.deepcopy(resolved(case["object"]))
    for change in case["changes"]:
        place = value
        for step in change["at"][:-1]:
            place = place[step]
        if change.get("gone"):
            del place[change["at"][-1]]
        else:
            place[change["at"][-1]] = resolved(change["value"])
    return value


def _verifies(written_key: str, signature_text: str, message: bytes, purpose: str, network_id: bytes) -> bool:
    """Whether a signature verifies, by the kind its key text says."""
    if written_key.startswith("kbk1."):
        return keys.verify_backup(keys.backup_key_from_text(written_key), message,
                                  keys.hash_signature_from_text(2, signature_text), purpose, network_id)
    scheme = int(written_key[3])
    return keys.verify_emergency(scheme, keys.emergency_key_from_text(scheme, written_key), message,
                                 keys.hash_signature_from_text(scheme, signature_text), purpose, network_id)


# ---------------------------------------------------------------------------
# Keys and signatures
# ---------------------------------------------------------------------------

DECODERS = {"account_emergency_key": lambda text: keys.emergency_key_from_text(2, text),
            "validator_emergency_key": lambda text: keys.emergency_key_from_text(3, text),
            "account_signature": lambda text: keys.hash_signature_from_text(2, text),
            "validator_signature": lambda text: keys.hash_signature_from_text(3, text)}


def test_one_text_per_key_and_per_signature_of_an_emergency():
    forms = E["text_forms"]
    assert {entry["kind"] for entry in forms["accepted"]} == set(DECODERS)
    for entry in forms["accepted"]:
        data = ref.pattern(entry["factor"], entry["offset"], entry["bytes"])
        assert DECODERS[entry["kind"]](entry["text"]) == data
        for kind, decode in DECODERS.items():
            if kind != entry["kind"]:
                with pytest.raises(ValueError):
                    decode(entry["text"])
    assert len(forms["refused"]) == 2 * 12 + 2 * 2
    twin = {"account_emergency_key": "validator_emergency_key", "validator_emergency_key": "account_emergency_key",
            "account_signature": "validator_signature", "validator_signature": "account_signature"}
    for entry in forms["refused"]:
        for kind, decode in DECODERS.items():
            if kind == twin[entry["kind"]] and entry["why"] == "the prefix of the other scheme" and \
                    kind.endswith("_key"):
                decode(entry["text"])                   # the two keys have one size: the text of a key of that scheme
                continue
            with pytest.raises(ValueError):
                decode(entry["text"])


def test_each_signature_holds_for_its_purpose_alone_and_on_one_network():
    assert [(entry["key"], entry["purpose"]) for entry in E["signatures"]] == [
        ("backup", "kern.rescue"), ("account", "kern.tx"), ("validator", "kern.tx"), ("validator", "kern.batch")]
    derivation = VECTORS["derivation"][0]
    assert E["signatures"][0]["public_key"] == keys.backup_key_text(H(derivation["backup_public_key"]))
    for entry in E["signatures"]:
        for purpose in keys.PURPOSES:
            assert _verifies(entry["public_key"], entry["signature"], MESSAGE, purpose, NETWORK) == (
                purpose == entry["purpose"]), (entry["key"], purpose)
        assert not _verifies(entry["public_key"], entry["signature"], MESSAGE, entry["purpose"], OTHER)
        assert not _verifies(entry["public_key"], entry["signature"], MESSAGE + b" ", entry["purpose"], NETWORK)


def test_the_signatures_drawn_at_random_and_their_changes():
    """Test 24 of the note: the verification of the module and that of the
    Go program reach the same verdicts on signatures drawn at random and
    on each of them changed by one byte."""
    drawn = E["random"]
    key = keys.emergency_key_from_text(3, drawn["public_key"])
    other = keys.emergency_key_from_text(3, drawn["other_key"])
    F = keys.EMERGENCY_PARAMETER_SETS[3]
    for entry in drawn["signatures"]:
        assert slhdsa.verify(F, H(entry["message"]), H(entry["context"]),
                             keys.hash_signature_from_text(3, entry["signature"]), key)
    assert len(drawn["changed"]) == 6 * len(drawn["signatures"]) == 24
    for change in drawn["changed"]:
        entry = drawn["signatures"][change["of"]]
        message, context = bytearray(H(entry["message"])), bytearray(H(entry["context"]))
        signature, verifying = bytearray(keys.hash_signature_from_text(3, entry["signature"])), key
        where = {"randomizer": signature, "fors": signature, "hypertree": signature, "message": message,
                 "context": context}.get(change["what"])
        if where is None:
            verifying = other
        else:
            where[change["byte"]] ^= 1
        assert not slhdsa.verify(F, bytes(message), bytes(context), bytes(signature), verifying), change
    # A context of 256 bytes is refused, though the signature is the one of that context and the message.
    long = drawn["long_context"]
    signature = keys.hash_signature_from_text(3, long["signature"])
    assert len(H(long["context"])) == 256
    assert slhdsa.verify(F, H(long["context"]) + H(long["message"]), b"", signature, key)
    assert not slhdsa.verify(F, H(long["message"]), H(long["context"]), signature, key)


# ---------------------------------------------------------------------------
# The objects of the network of the vectors
# ---------------------------------------------------------------------------

def test_the_world_of_the_vectors_is_the_world_of_the_tests():
    """tests/emergency_world.py builds the same four validators, from the
    same seeds: the tests of kern.emergency and these vectors speak of one
    network."""
    assert WORLD["validators"] == [emergency_world.validator(number) for number in range(4)]
    assert [entry["address"] for entry in WORLD["state"]["validators"]] == WORLD["validators"]
    for number in range(4):
        assert keys.backup_key_from_text(WORLD["state"]["keys"][WORLD["validators"][number]][0]["backup_key"]) == (
            emergency_world.backup_public_key(emergency_world.backup_seed(number)))
    emergency.check("emergency record", WORLD["record"], NETWORK)


SIGNED = {"declaration": emergency.signed_declaration, "withdrawal": emergency.signed_withdrawal,
          "exit vote": emergency.signed_exit_vote, "exit declaration": emergency.signed_declaration,
          "instance propose message": emergency.signed_message, "instance vote": emergency.signed_message,
          "first emergency header": emergency.signed_first_header,
          "first emergency block": lambda block: emergency.signed_first_header(block["header"]),
          "emergency propose message": schemas.signed_message, "emergency vote": schemas.signed_message,
          "emergency header": schemas.signed_header, "emergency transaction": schemas.signed_transaction}
MESSAGES = ("instance vote", "instance propose message", "emergency vote", "emergency propose message")


@pytest.mark.parametrize("name", sorted(E["objects"]))
def test_each_object_is_of_its_schema_and_signs_what_the_vectors_say(name):
    entry = E["objects"][name]
    value = resolved(entry["object"])
    emergency.check(entry["schema"], value, NETWORK)
    if "signs" in entry:
        assert SIGNED[entry["schema"]](value).hex() == entry["signs"]
        signature = value["header"]["signature"] if entry["schema"] == "first emergency block" else value["signature"]
        kind = value["kind"] if entry["schema"] in MESSAGES else entry["schema"]
        purposes = {**emergency.PURPOSES, "first emergency block": emergency.PURPOSES["first emergency header"],
                    "emergency transaction": "kern.rescue" if value.get("kind") == "rescue_key" else "kern.tx"}
        assert purposes[kind] == entry["purpose"]
        for purpose in keys.PURPOSES:
            assert _verifies(entry["key"], signature, H(entry["signs"]), purpose, NETWORK) == (
                purpose == entry["purpose"]), (name, purpose)
        assert not _verifies(entry["key"], signature, H(entry["signs"]), entry["purpose"], OTHER)


def test_the_roots_the_hash_and_the_short_fingerprint_of_the_first_block():
    block = resolved(E["objects"]["first block"]["object"])
    values = E["first_block"]
    assert emergency.first_block_hash(NETWORK, block["header"]).hex() == values["hash"]
    assert emergency.fingerprint(NETWORK, block["header"]) == values["fingerprint"]
    assert emergency.declarations_root(NETWORK, block["declarations"]).hex() == values["declarations_root"]
    assert emergency.headers_root(NETWORK, block["headers"]).hex() == values["headers_root"]
    certificate = resolved(E["objects"]["certificate"]["object"])
    assert certificate["block_hash"] == values["hash"]


LATER = ("emergency header", "emergency proposal", "emergency pre endorsement", "emergency certificate")


def test_a_block_of_an_emergency_after_the_first_and_its_messages():
    """The block of level 22, on the first emergency block: its hash is
    the one of section 9.7, and its proposal, its votes and its
    certificate name it by that hash; each vote under an address of the
    certificate verifies with the emergency key the declaration of that
    validator names, in `kern.endorse` (section 9.33)."""
    assert set(LATER) <= set(E["objects"])
    header, proposal, vote, certificate = (resolved(E["objects"][name]["object"]) for name in LATER)
    first = resolved(E["objects"]["first block"]["object"])
    assert header["parent_hash"] == E["first_block"]["hash"] and header["level"] == first["header"]["level"] + 1
    assert schemas.block_hash(NETWORK, header).hex() == E["later_block"]["hash"]
    assert {proposal["block_hash"], vote["block_hash"], certificate["block_hash"]} == {E["later_block"]["hash"]}
    assert {proposal["level"], vote["level"], certificate["level"]} == {header["level"]}
    for holder in certificate["signatures"]:
        under = schemas.vote_of(certificate, holder)
        emergency.check("emergency vote", under, NETWORK)
        key = emergency.emergency_key_of(first["declarations"], holder)
        signature = keys.hash_signature_from_text(3, under["signature"])
        assert key is not None and keys.verify_emergency(3, key, schemas.signed_message(under), signature,
                                                         "kern.endorse", NETWORK)


def test_the_witness_leaves_of_transactions_of_an_emergency():
    """Each transaction of `witnesses` signs what a transaction of section
    9.5 signs, in `kern.tx` alone and on one network, or in `kern.rescue`
    for a rescue, and its witness leaf is the one of section 9.33, with its
    flags: 8 for a signature of scheme 3, 4 for one of scheme 2, 5 when it
    carries the keys of its sender, 37 when the first of them is of scheme
    2, and 26 for the two signatures of scheme 3 of the rotation of a
    validator, whose new key signs in `kern.rotate` alone, and its new
    backup key in `kern.possess` alone."""
    assert set(E.get("witnesses", {})) == {"transactions", "root"}
    witnesses = E["witnesses"]["transactions"]
    assert len(witnesses) == 6
    for entry in witnesses:
        tx = entry["transaction"]
        assert schemas.signed_transaction(tx).hex() == entry["signs"]
        assert emergency.emergency_witness_leaf(NETWORK, tx).hex() == entry["leaf"], entry["why"]
        for purpose in keys.PURPOSES:
            assert _verifies(entry["key"], tx["signature"], H(entry["signs"]), purpose, NETWORK) == (
                purpose == entry["purpose"]), (entry["why"], purpose)
            if tx["kind"] == "rotate_key":
                assert _verifies(tx["params"]["new_public_key"], tx["second_signature"], H(entry["signs"]), purpose,
                                 NETWORK) == (purpose == "kern.rotate"), purpose
                assert _verifies(tx["params"]["new_backup_key"], tx["backup_signature"], H(entry["signs"]), purpose,
                                 NETWORK) == (purpose == "kern.possess"), purpose
        assert entry["purpose"] == ("kern.rescue" if tx["kind"] == "rescue_key" else "kern.tx")
        assert not _verifies(entry["key"], tx["signature"], H(entry["signs"]), entry["purpose"], OTHER)
    assert emergency.emergency_witness_root(NETWORK, [entry["transaction"] for entry in witnesses]).hex() == (
        E["witnesses"]["root"])
    assert [entry["why"].rpartition("flags ")[2] for entry in witnesses] == ["8", "4", "5", "26", "4", "37"]


def test_the_proposers_of_the_instance():
    for entry in E["proposers"]:
        assert emergency.instance_proposer(WORLD["state"], entry["crisis"], entry["round"]) == entry["proposer"]


def test_what_the_tools_make_is_what_the_vectors_hold():
    """Made in the deterministic variant, an object of the module is the
    object of the reference, byte for byte."""
    seed = er.backup_seed
    objects = {name: resolved(entry["object"]) for name, entry in E["objects"].items()}
    declaration = objects["declaration 1"]
    assert emergency.withdraw(seed(1), NETWORK, declaration, keys.backup_key_from_text(
        objects["withdrawal"]["new_backup_key"]), deterministic=True) == objects["withdrawal"]
    proposal = objects["proposal"]
    unsigned = {name: value for name, value in proposal.items() if name != "signature"}
    assert emergency.sign_instance_message(seed(1), NETWORK, unsigned, deterministic=True) == proposal["signature"]
    header = objects["first block"]["header"]
    unsigned = {name: value for name, value in header.items() if name != "signature"}
    assert emergency.sign_first_header(seed(1), NETWORK, unsigned, deterministic=True) == header["signature"]
    first = objects["declaration 0"]
    assert emergency.declare(seed(0), NETWORK, first["validator"], 1, 0, first["anchor"], deterministic=True) == first
    pair = objects["pair"]
    assert emergency.declaration_pair(keys.backup_key_from_text(pair["backup_key"]), pair["second"],
                                      pair["first"]) == pair
    assert emergency.emergency_evidence(objects["vote for y"], objects["vote for x"]) == objects["evidence"]
    assert emergency.emergency_evidence(objects["emergency vote for y"], objects["emergency vote for x"]) == (
        objects["evidence of two emergency votes"])
    later = objects["emergency proposal"]
    unsigned = {name: value for name, value in later.items() if name != "signature"}
    assert emergency.sign_emergency_message(seed(2), NETWORK, unsigned, deterministic=True) == later["signature"]
    header = objects["emergency header"]
    unsigned = {name: value for name, value in header.items() if name != "signature"}
    assert emergency.sign_emergency_header(seed(2), NETWORK, unsigned, deterministic=True) == header["signature"]
    saved = objects["rescue of an account"]
    unsigned = {name: value for name, value in saved.items() if name != "signature"}
    assert emergency.sign_rescue(emergency_world.SEED, NETWORK, unsigned, deterministic=True) == saved["signature"]


# ---------------------------------------------------------------------------
# The verdicts
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("case", E["refused"], ids=[case["why"] for case in E["refused"]])
def test_each_refused_form_is_refused_by_its_rule_and_at_its_place(case):
    with pytest.raises(schemas.Refused) as caught:
        emergency.check(case["schema"], made(case), NETWORK)
    assert (caught.value.rule, caught.value.where) == (case["rule"], case["where"])


def _judge(case: dict) -> Any:
    state, parent = copy.deepcopy(WORLD["state"]), WORLD["parent"]
    state["keys"].update(case.get("keys", {}))
    state.update({member: case[member] for member in ("regimes", "schemes") if member in case})
    kept = {**WORLD["record"], **resolved(case["record"])}
    value = made(case)
    block = resolved(E["objects"]["first block"]["object"])
    return {
        "declaration": lambda: emergency.declaration_rule(NETWORK, state, kept, value, case["level"]),
        "withdrawal": lambda: emergency.withdrawal_rule(NETWORK, state, kept, value, case["level"]),
        "pair": lambda: emergency.pair_rule(NETWORK, state, kept, value, case["level"]),
        "instance message": lambda: emergency.instance_message_rule(NETWORK, state, kept, block, value),
        "evidence": lambda: emergency.evidence_rule(NETWORK, state, kept, value, case.get("level")),
        "first block": lambda: emergency.first_block_rule(NETWORK, state, parent, kept, value),
        "final first block": lambda: emergency.final_first_block_rule(NETWORK, state, parent, kept, value),
    }[case["rule_of"]]()


@pytest.mark.parametrize("case", E["judged"], ids=[case["why"] for case in E["judged"]])
def test_each_object_judged_on_the_state_breaks_the_rule_the_vectors_name(case):
    found = _judge(case)
    if case["rule_of"] in ("first block", "final first block"):
        expected = None if case["rule"] is None else (case["rule"], case["where"])
        assert found == expected
    else:
        assert found == case["rule"]
    if case["rule"] is not None:
        assert case["rule"] in emergency.RULES


@pytest.mark.parametrize("case", E["lifting"], ids=[case["why"] for case in E["lifting"]])
def test_the_validators_a_block_gives_back_are_those_the_vectors_name(case):
    state = {**WORLD["state"], "emergency": {**WORLD["record"], **resolved(case["record"])}}
    assert transition.lifted_by(NETWORK, state, made(case)) == (case["block_hash"], frozenset(case["lifts"]))


def test_every_rule_of_a_state_is_named_by_a_case():
    named = {case["rule"] for case in E["judged"]} - {None}
    # The one rule no case here names: a validator with no backup key at a level, which a state of these
    # vectors cannot hold, every validator having its key from level 0. tests/test_emergency.py holds it.
    beside = {"no_backup_key"}
    assert named | beside == set(emergency.RULES) and not beside & named


def test_the_go_program_reads_the_objects_of_an_emergency_with_its_own_tables():
    """tests/vectors/kern/profile_check.go reads the member `emergency` in
    the command that the continuous integration runs on profile.json: its
    tables name every rule of a state and every schema of the module, with
    their bounds, and it verifies with its own verification of SLH-DSA."""
    program = (ref.VECTORS.parent / "profile_check.go").read_text(encoding="utf-8")
    assert "func checkEmergency(" in program and "checkEmergency(raw, network, other)" in program
    for rule in emergency.RULES:
        assert f'"{rule}"' in program, rule
    for schema in emergency.SCHEMAS:
        assert f'"{schema}":' in program, schema
    assert "listOf(aJoinedDeclaration, 1, 1024)" in program and "listOf(aHeaderBody, 0, 16384)" in program
    assert "mapOf(anAddress, aValidatorSignature, 1, 1024)" in program
    assert emergency.LIMITS == {"instance_certificate_signatures": 1_024, "first_block_declarations": 1_024,
                                "first_block_headers": 16_384, "record_declarations": 65, "record_withdrawals": 64,
                                "record_backup_keys": 256, "record_punished": 16_384, "record_punished_of_one": 16}
    assert "listOf(anIncludedDeclaration, 1, 65)" in program and "listOf(anIncludedWithdrawal, 1, 64)" in program
    assert "listOf(aBackupKeyLine, 1, 256)" in program
    assert "listOf(anOffence, 0, 16384)" in program and "faults >= 16 {" in program
    assert "slhVerify(name, message, signingContext(purpose, network), raw, public)" in program


# ---------------------------------------------------------------------------
# The page: sections 9.24 to 9.33 of docs/api-stability.md
# ---------------------------------------------------------------------------

PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")


def _chapter() -> str:
    return PAGE[PAGE.index("\n### 9.24 "):PAGE.index("\n## Reference\n")]


def _tables() -> dict[str, list[tuple[str, ...]]]:
    """Each table of the chapter, under the heading that names it."""
    found: dict[str, list[tuple[str, ...]]] = {}
    name = None
    for line in _chapter().splitlines():
        if line.startswith("#"):
            name = line.lstrip("#").strip()
        elif line.startswith("|") and name is not None:
            found.setdefault(name, []).append(tuple(cell.strip() for cell in line.strip().strip("|").split("|")))
    return {name: rows[2:] for name, rows in found.items()}


TABLED = {"Anchor": emergency.ANCHOR, "Declaration": emergency.DECLARATION, "Withdrawal": emergency.WITHDRAWAL,
          "Declaration pair": emergency.DECLARATION_PAIR, "Instance vote": emergency.INSTANCE_VOTE,
          "Instance propose message": emergency.INSTANCE_PROPOSE,
          "Instance certificate": emergency.INSTANCE_CERTIFICATE,
          "Weights reference": emergency.WEIGHTS_REFERENCE, "First emergency header": emergency.FIRST_HEADER,
          "First emergency block": emergency.FIRST_BLOCK, "Joined declaration": emergency.JOINED_DECLARATION,
          "Final first emergency block": emergency.FINAL_FIRST_BLOCK,
          "Emergency evidence": emergency.EMERGENCY_EVIDENCE, "Emergency record": emergency.RECORD,
          "Included declaration": emergency.INCLUDED_DECLARATION, "Included withdrawal": emergency.INCLUDED_WITHDRAWAL,
          "Backup key line": emergency.BACKUP_KEY_LINE, "Silence": emergency.SILENCE, "Offence": emergency.OFFENCE,
          "Emergency header": emergency.EMERGENCY_HEADER,
          "Emergency propose message": emergency.EMERGENCY_PROPOSE, "Emergency vote": emergency.EMERGENCY_VOTE,
          "Emergency certificate": emergency.EMERGENCY_CERTIFICATE, "Emergency block": emergency.EMERGENCY_BLOCK,
          "Exit vote": emergency.EXIT_VOTE, "Exit declaration": emergency.EXIT_DECLARATION}


def test_each_table_of_the_chapter_is_the_schema_of_the_module():
    tables = _tables()
    # The table of the passages, of section 9.34, is no schema: tests/test_regimes.py reads it.
    assert set(tables) == set(TABLED) | {"Types of an emergency", "Bounds of an emergency",
                                         "The longest text of each object",
                                         "9.34 The regimes, and the passages between them"}
    for name, check in TABLED.items():
        written = [(row[0].strip("`"), row[2]) for row in tables[name]]
        expected = [(field, "required" if required else "optional") for field, _, required in check.fields]
        assert written == expected, name
    assert [row[0].strip("`") for row in tables["Types of an emergency"]] == [
        "crisis", "sequence", "validator emergency key", "hash signature", "validator signature", "header body",
        "object of an emergency"]
    assert {row[0].strip("`"): int(row[1].replace(",", "")) for row in tables["Bounds of an emergency"]} == (
        emergency.LIMITS)
    assert {row[0].strip("`"): int(row[1].replace(",", ""))
            for row in tables["The longest text of each object"]} == emergency.LONGEST
    # A header body is the header of section 9.7 without its signature.
    assert [field for field, _, _ in emergency.HEADER_BODY.fields] == [
        field for field, _, _ in schemas.HEADER.fields if field != "signature"]


def _returned(function: Any) -> list[str]:
    """The names of rules that a function of the module returns, in the
    order of its code: a text returned alone, or the first of a pair."""
    import ast
    import inspect
    import textwrap

    names = []
    for node in ast.walk(ast.parse(textwrap.dedent(inspect.getsource(function)))):
        if isinstance(node, ast.Return) and node.value is not None:
            value = node.value.elts[0] if isinstance(node.value, ast.Tuple) else node.value
            if isinstance(value, ast.Constant) and isinstance(value.value, str):
                names.append((node.lineno, value.value))
    return list(dict.fromkeys(name for _, name in sorted(names)))


def test_section_9_31_names_each_rule_of_a_state_in_the_order_of_its_function():
    """Each list of section 9.31 is the order in which the code of its
    function returns its rules, read from that code: a rule looked at
    before another in the code comes before it in the page. The rules of
    a declaration that a withdrawal or a first block reads, and those of a
    first block that a final block reads, are said in words there."""
    section = PAGE[PAGE.index("\n### 9.31 "):PAGE.index("\n### 9.32 ")]
    orders = {line[2:].partition(":")[0]: [word.strip("`,;.") for word in line.partition(":")[2].split()
                                           if word.startswith("`")]
              for line in section.splitlines() if line.startswith("- a ") or line.startswith("- an ")}
    functions = {"a declaration": emergency.declaration_rule, "a withdrawal": emergency.withdrawal_rule,
                 "a pair of declarations": emergency.pair_rule,
                 "a message of the instance": emergency.instance_message_rule,
                 "an evidence": emergency.evidence_rule, "a first emergency block": emergency.first_block_rule,
                 "a final first emergency block": emergency.final_first_block_rule}
    assert orders == {name: _returned(function) for name, function in functions.items()}
    for rule in emergency.RULES:
        assert sum(line.startswith(f"- `{rule}`: ") for line in section.splitlines()) == 1, rule
    assert sorted({rule for rules in orders.values() for rule in rules}) == sorted(emergency.RULES)


def test_the_names_of_the_rules_of_an_emergency_are_names_of_no_other_rule():
    """The rules of a state of an emergency are one family (section 9.31):
    none of their names is the name of a rule of a schema, of a block, of
    an operation, of the consensus, or of a family of the vectors of the
    schemas, and none of those names is one of theirs."""
    from kern import transition

    vectors = json.loads((ref.VECTORS.parent / "schemas.json").read_text(encoding="utf-8"))
    families = {name: vectors[name] for name in vectors if name == "rules" or name.endswith("_rules")}
    assert len(families) >= 12                                          # they were all read
    elsewhere = {rule for rules in families.values() for rule in rules} | set(schemas.RULES)
    elsewhere |= {rule for name in dir(transition) if name.endswith("_RULES") for rule in getattr(transition, name)}
    elsewhere |= {transition.SIGNATURE_RULE, transition.EVIDENCE_RULE}
    assert "not_a_validator" in elsewhere and "wrong_signature" in elsewhere and "too_long" in elsewhere
    assert len(set(emergency.RULES)) == len(emergency.RULES) and not set(emergency.RULES) & elsewhere


def test_the_chapter_says_what_the_module_says():
    said = " ".join(_chapter().split())
    for sentence in (
            "The two forms of a header do not have the same members, so they never have the same canonical JSON.",
            "the first 20 bytes of its hash in the base32 alphabet of RFC 4648, in lower case",
            "the validator at place (crisis - 1 + round) modulo their number in `validators`",
            "a second withdrawal of one declaration is refused, and is no fault",
            "Its backup key is read at the level of P",
            "what each signs is what the object of normal operation signs, in the same context",
            "a leaf of normal operation, whose bits 2 and 3 are zero, never has its flags",
            "the node judges the declarations, the withdrawals and the pairs of declarations that a block"):
        assert sentence in said, sentence
    for named in ("`kern/emergency.py`", "`tests/emergency_reference.py`", "`tests/test_emergency_vectors.py`",
                  "`kern/profile.json`", "go run profile_check.go profile.json"):
        assert named in said, named
    # No number of the profile that a constant of the state holds, and no claim it does not make.
    assert "1,209,600" not in said and "quantum" not in said.lower()
    assert emergency.PROFILE == 8 and "`profile` | integer, 8" in _chapter()
