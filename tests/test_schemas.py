# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""kern.schemas against the vectors and the reference of structure version 1.

kern.schemas holds the schemas of the first chapter of section 9 of
docs/api-stability.md, what is signed and what travels: transactions,
consensus messages, certificates, headers, blocks and frames. It is
written apart from tests/schema_reference.py, the section as executable
text, and does not read it. Four things hold the two together here:

- the vectors of tests/vectors/kern/schemas.json: the accepted objects of
  the chapter with what the profile computes from each, the refused ones
  with the rule that refuses each, the mutations the file asks for, the
  texts as a node receives them, the four bytes of a frame, the answers
  to a request for blocks;
- the tables of the reference, compared field by field: the names, their
  order, which ones are required;
- objects drawn at random, a few changes away from an accepted one: the
  module and the reference give the same answer, the rule and the place;
- signatures made here with a key: what verifies, and what does not.

Nothing in the node uses the module (tests/test_crypto_inventory.py).
"""

from __future__ import annotations

import ast
import json
import random
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import profile_reference as ref
import schema_reference as sch
import schema_vectors as sv
from kern import keys, schemas

ROOT = Path(__file__).resolve().parent.parent
FILE = json.loads(sv.FILE.read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(FILE["network_id"])
OTHER = bytes(range(0xC0, 0xE0))                # another network
LATER = {type_.name for type_ in sch.CHAPTER_2 + sch.CHAPTER_3}
CHAPTER_1 = [name for name in sch.SCHEMAS if name not in LATER]


def said(schema: str, value, network_id: bytes = NETWORK) -> tuple[str, str]:
    """What the module says of a value: `accepted`, or the rule that
    refuses it and the place it names."""
    try:
        schemas.check(schema, value, network_id)
    except schemas.Refused as refusal:
        return refusal.rule, refusal.where
    return "accepted", ""


def reference(schema: str, value, network_id: bytes = NETWORK) -> tuple[str, str]:
    """What the reference says of the same value."""
    try:
        sch.check(schema, value, network_id)
    except sch.Refused as refusal:
        return refusal.rule, refusal.where
    return "accepted", ""


@pytest.fixture(scope="module")
def read():
    """The file read as a second program reads it, directives carried out
    in the order of the file, and what the first chapter has in it."""
    vectors = sv.Vectors(NETWORK)
    kinds, accepted = {}, []
    for record in FILE["accepted"]:
        vectors.objects[record["name"]] = vectors.expand(record["object"])
        kinds[record["name"]] = record["schema"]
        if record["schema"] in CHAPTER_1:
            accepted.append((record, vectors.objects[record["name"]]))
    refused = []
    for record in FILE["refused"]:
        if "from" in record:
            schema = kinds[record["from"]]
            value = vectors.edited(vectors.objects[record["from"]], record.get("remove"), record.get("set"))
        else:
            schema, value = record["schema"], vectors.expand(record["object"])
        if schema in CHAPTER_1:
            refused.append((record, schema, value))
    texts = [(record, vectors.expand(record["text"]).encode("utf-8"))
             for record in FILE["accepted_texts"] + FILE["refused_texts"] if record["schema"] in CHAPTER_1]
    return {"accepted": accepted, "refused": refused, "texts": texts, "objects": vectors.objects}


# ---------------------------------------------------------------------------
# What the module holds
# ---------------------------------------------------------------------------

def test_the_module_holds_the_schemas_the_limits_and_the_rules_of_the_first_chapter():
    assert list(schemas.SCHEMAS) == CHAPTER_1 and len(CHAPTER_1) == 9
    # The limits of the chapter are the first eleven of section 9.3, with their values; the rules are the twelve.
    assert list(schemas.LIMITS.items()) == list(sch.LIMITS.items())[:11]
    assert all(FILE["limits"][name] == bound for name, bound in schemas.LIMITS.items())
    assert schemas.RULES == tuple(sch.RULES) == tuple(FILE["rules"]) and len(schemas.RULES) == 12
    assert (schemas.INT_MIN, schemas.INT_MAX, schemas.ROUND_MAX) == (sch.INT_MIN, sch.INT_MAX, sch.ROUND_MAX)
    # The fifteen kinds of transactions and the seven frames, in the order of the section.
    assert tuple(schemas.KINDS) == tuple(sch.KINDS) and len(schemas.KINDS) == 15
    assert schemas.FRAME_KINDS == tuple(sch.FRAMES) and len(schemas.FRAME_KINDS) == 7
    assert schemas.PURPOSES == sch.PURPOSES and schemas.WITNESS_FIELDS == sch.WITNESS_FIELDS
    assert schemas.BLOCKS_FRAME_BYTES == sch.BLOCKS_FRAME_BYTES == 29


def _walk(theirs, mine, where: str, seen: list[str]) -> None:
    """One table of the reference against the same table of the module,
    then the tables it holds."""
    if isinstance(theirs, sch.Named):
        theirs = theirs.inner
    if isinstance(theirs, sch.Variants):
        assert list(theirs.variants) == list(mine.variants), where
        for name, variant in theirs.variants.items():
            _walk(variant, mine.variants[name], f"{where}[{name}]", seen)
    elif isinstance(theirs, sch.Obj):
        assert [(name, presence == "required") for name, _, presence in theirs.fields] == \
            [(name, required) for name, _, required in mine.fields], where
        seen.append(where)
        for (name, type_, _), (_, check, _) in zip(theirs.fields, mine.fields):
            _walk(type_, check, f"{where}.{name}", seen)
    elif isinstance(theirs, sch.List):
        _walk(theirs.item, mine.item, where + "[]", seen)
    elif isinstance(theirs, sch.Map):
        _walk(theirs.value, mine.item, where + "[]", seen)


def test_its_tables_are_the_tables_of_the_reference_field_by_field():
    """The names of the fields, their order and which ones are required.
    What a field may hold is compared by the vectors and by the objects
    drawn at random."""
    seen: list[str] = []
    for name in CHAPTER_1:
        if name != "json":
            _walk(sch.SCHEMAS[name], schemas.SCHEMAS[name], name, seen)
    assert len(seen) == len(set(seen)) == 260
    assert {"transaction[rotate_key]", "frame[proposal].proof", "frame[blocks].blocks[].block.header"} <= set(seen)


def test_the_module_reads_neither_the_reference_nor_a_file():
    source = (ROOT / "kern" / "schemas.py").read_text(encoding="utf-8")
    imported: dict[str, set[str]] = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.setdefault(alias.name, set())
        elif isinstance(node, ast.ImportFrom):
            imported.setdefault("." * node.level + (node.module or ""), set()).update(a.name for a in node.names)
    assert set(imported) == {"__future__", "re", "typing", ".", ".nesting"}
    assert imported["."] == {"keys"} and imported[".nesting"] == {"json_depth", "nests_beyond"}
    assert "open(" not in source and "import_module" not in source and "__import__" not in source
    assert "schema_reference" not in source and "schema_vectors" not in source


# ---------------------------------------------------------------------------
# The vectors
# ---------------------------------------------------------------------------

def test_every_accepted_object_of_the_chapter_is_accepted(read):
    assert len(read["accepted"]) == 79
    assert Counter(record["schema"] for record, _ in read["accepted"]) == {
        "transaction": 42, "frame": 16, "block": 6, "final block": 4, "header": 3, "propose message": 3,
        "certificate": 3, "vote": 2}
    for record, value in read["accepted"]:
        assert said(record["schema"], value) == ("accepted", ""), record["name"]
        # Received as bytes, an object of ordinary size gives the same value.
        if record["bytes"] <= schemas.LIMITS["transaction_bytes"]:
            encoding = ref.canonical_json(value)
            assert len(encoding) == record["bytes"], record["name"]
            assert schemas.receive(record["schema"], encoding, NETWORK) == value, record["name"]
            assert schemas.receive("json", encoding, NETWORK) == value, record["name"]


def test_what_the_profile_computes_from_a_transaction_is_what_the_file_gives(read):
    transactions = [(record, value) for record, value in read["accepted"] if record["schema"] == "transaction"]
    assert len(transactions) == 42 and {value["kind"] for _, value in transactions} == set(schemas.KINDS)
    for record, value in transactions:
        assert schemas.transaction_id(NETWORK, value).hex() == record["id"], record["name"]
        assert schemas.witness_leaf(NETWORK, value).hex() == record["witness_leaf"], record["name"]
        assert schemas.transaction_size(value) == record["bytes"], record["name"]
        # The witness is no part of what is signed: the identifier does not see it, and the witness leaf does.
        bare = {name: item for name, item in value.items()
                if name not in ("signature", "public_key", "backup_key", "second_signature")}
        assert schemas.signed_transaction(value) == ref.canonical_json(bare), record["name"]
        assert schemas.transaction_id(NETWORK, bare) == schemas.transaction_id(NETWORK, value), record["name"]
        assert schemas.transaction_id(OTHER, value) != schemas.transaction_id(NETWORK, value), record["name"]
    signed = [(record, value) for record, value in transactions if "signed" in record]
    assert [record["name"] for record, _ in signed] == ["transfer"]
    assert schemas.signed_transaction(signed[0][1]).decode("utf-8") == signed[0][0]["signed"]
    proposals = [(record, value) for record, value in transactions if "proposal_id" in record]
    assert len(proposals) == 9 and all(value["kind"] == "governance_propose" for _, value in proposals)
    for record, value in proposals:
        assert schemas.proposal_id(NETWORK, value).hex() == record["proposal_id"], record["name"]
    attestations = [(record, value) for record, value in transactions if "attestation_id" in record]
    assert len(attestations) == 4 and all(value["kind"] == "attest" for _, value in attestations)
    for record, value in attestations:
        assert schemas.attestation_id(NETWORK, value).hex() == record["attestation_id"], record["name"]


def test_a_transaction_carries_its_two_keys_or_neither(read):
    """A first transaction carries a public key and a backup key, whose
    hash is its sender; any other one carries neither. One key without
    the other is refused by the module and by the reference, at the same
    place, as a rule that ties two fields. The two keys are not
    interchangeable: each has its text form."""
    first, plain = read["objects"]["transfer_first"], read["objects"]["transfer"]
    for name in ("public_key", "backup_key"):
        alone = {field: item for field, item in first.items() if field != name}
        assert said("transaction", alone) == ("inconsistent", "") == reference("transaction", alone), name
        added = {**plain, name: first[name]}
        assert said("transaction", added) == ("inconsistent", "") == reference("transaction", added), name
    both = {**plain, "public_key": first["public_key"], "backup_key": first["backup_key"]}
    assert said("transaction", both) == ("accepted", "") == reference("transaction", both)
    swapped = {**first, "public_key": first["backup_key"], "backup_key": first["public_key"]}
    assert said("transaction", swapped) == ("bad_key", "public_key") == reference("transaction", swapped)
    for name, text in (("public_key", first["backup_key"]), ("backup_key", first["public_key"])):
        wrong = {**first, name: text}
        assert said("transaction", wrong) == ("bad_key", name) == reference("transaction", wrong), name
    # A form that is wrong is said before the rule that ties the two fields.
    short = {field: item for field, item in first.items() if field != "public_key"}
    short["backup_key"] = first["backup_key"][:-1]
    assert said("transaction", short) == ("bad_key", "backup_key") == reference("transaction", short)


def test_a_change_of_keys_names_a_new_public_key_and_a_new_backup_key(read):
    rotation = read["objects"]["rotate_key"]
    assert set(rotation["params"]) == {"new_public_key", "new_backup_key"}
    for name in ("new_public_key", "new_backup_key"):
        without = sv.copy(rotation)
        del without["params"][name]
        assert said("transaction", without) == ("missing_field", f"params.{name}") == reference("transaction", without)
    wrong = sv.copy(rotation)
    wrong["params"]["new_backup_key"] = rotation["params"]["new_public_key"]
    assert said("transaction", wrong) == ("bad_key", "params.new_backup_key") == reference("transaction", wrong)
    # The witness of a rotation is its two signatures: the new keys are in what is signed, not in the witness.
    assert set(schemas.WITNESS_FIELDS) & set(rotation) == {"signature", "second_signature"}
    assert b"new_backup_key" in schemas.signed_transaction(rotation)


def test_the_witness_leaf_says_what_the_witness_carries(read):
    """Bit 0 of its flags says that the two keys are carried, the public
    key and then the backup key, bit 1 that a second signature is: three
    transactions of the file differ by that."""
    plain, first, rotation = (read["objects"][name] for name in ("transfer", "transfer_first", "rotate_key"))
    assert "public_key" not in plain and "backup_key" not in plain and "second_signature" in rotation
    assert "public_key" in first and "backup_key" in first
    both = {name: first[name] for name in ("public_key", "backup_key")}

    def leaf(tx: dict, flags: int) -> bytes:
        carried = b""
        if "public_key" in tx:
            carried = keys.public_key_from_text(tx["public_key"]) + keys.backup_key_from_text(tx["backup_key"])
        second = keys.signature_from_text(tx["second_signature"]) if "second_signature" in tx else b""
        return keys.H("kern.witness", NETWORK, schemas.transaction_id(NETWORK, tx) + bytes([flags]) + carried
                      + keys.signature_from_text(tx["signature"]) + second)

    for tx, flags in ((plain, 0), (first, 1), (rotation, 2), ({**rotation, **both}, 3)):
        assert schemas.witness_leaf(NETWORK, tx) == leaf(tx, flags)
        assert all(schemas.witness_leaf(NETWORK, tx) != leaf(tx, other) for other in range(4) if other != flags)
    # The leaf holds the backup key as it holds the public key: another one, another leaf, the same identifier.
    moved = {**first, "backup_key": keys.backup_key_text(bytes(keys.BACKUP_KEY_BYTES))}
    assert said("transaction", moved) == ("accepted", "") and moved["backup_key"] != first["backup_key"]
    assert schemas.witness_leaf(NETWORK, moved) != schemas.witness_leaf(NETWORK, first)
    assert schemas.transaction_id(NETWORK, moved) == schemas.transaction_id(NETWORK, first)
    # Another signature under the same transaction: the same identifier, another leaf.
    other = {**plain, "signature": first["signature"]}
    assert plain["signature"] != first["signature"]
    assert schemas.transaction_id(NETWORK, other) == schemas.transaction_id(NETWORK, plain)
    assert schemas.witness_leaf(NETWORK, other) != schemas.witness_leaf(NETWORK, plain)


def test_what_a_validator_signs_and_the_hash_of_a_block_are_what_the_file_gives(read):
    headers = [(record, value) for record, value in read["accepted"] if record["schema"] == "header"]
    assert len(headers) == 3
    for record, value in headers:
        assert schemas.signed_header(value).decode("utf-8") == record["signed"], record["name"]
        assert schemas.block_hash(NETWORK, value).hex() == record["hash"], record["name"]
        assert schemas.block_hash(NETWORK, {**value, "signature": "x"}) == schemas.block_hash(NETWORK, value)
        assert schemas.block_hash(OTHER, value) != schemas.block_hash(NETWORK, value)
    messages = [(record, value) for record, value in read["accepted"] if record["schema"] in ("vote", "propose message")]
    assert len(messages) == 5
    for record, value in messages:
        assert schemas.PURPOSES[value["kind"]] == record["context"], record["name"]
        assert schemas.signed_message(value).decode("utf-8") == record["signed"], record["name"]
    assert {record["context"] for record, _ in messages} == {"kern.propose", "kern.preendorse", "kern.endorse"}


def test_the_two_roots_of_a_block_are_the_roots_of_its_transactions(read):
    blocks = [(record, value) for record, value in read["accepted"] if record["schema"] == "block"]
    assert len(blocks) == 6
    for record, block in blocks:
        transactions = block["transactions"]
        assert schemas.txs_root(NETWORK, transactions).hex() == block["header"]["txs_root"], record["name"]
        assert schemas.witness_root(NETWORK, transactions).hex() == block["header"]["witness_root"], record["name"]
        assert schemas.txs_root(NETWORK, transactions) == ref.merkle_root(
            NETWORK, [sch.transaction_id(NETWORK, tx) for tx in transactions]), record["name"]
        assert schemas.witness_root(NETWORK, transactions) == ref.merkle_root(
            NETWORK, [sch.witness_leaf(NETWORK, tx) for tx in transactions]), record["name"]
    sizes = sorted(len(block["transactions"]) for _, block in blocks)
    assert sizes[0] == 0 and sizes[-1] == 64
    # The order of the transactions is part of both roots.
    several = read["objects"]["block"]["transactions"]
    assert len(several) >= 2
    assert schemas.txs_root(NETWORK, several[::-1]) != schemas.txs_root(NETWORK, several)
    assert schemas.witness_root(NETWORK, several[::-1]) != schemas.witness_root(NETWORK, several)


def test_every_refused_object_of_the_chapter_is_refused_by_the_rule_the_file_names(read):
    assert len(read["refused"]) == 187
    rules: Counter = Counter()
    for record, schema, value in read["refused"]:
        rule, where = said(schema, value)
        assert rule == record["rule"], record["why"]
        assert (rule, where) == reference(schema, value), record["why"]
        rules[rule] += 1
    # Eleven of the twelve rules: the twelfth is about bytes, and a value has none.
    assert set(rules) == set(schemas.RULES) - {"not_canonical"}


def test_every_mutation_the_file_asks_for_gets_the_verdict_and_the_rule_of_the_reference(read):
    """Each member removed, each member replaced by a value of another
    type, a member added: refused, unless an optional member was removed.
    And the module names the rule and the place the reference names."""
    count, objects = 0, 0
    for record, value in read["accepted"]:
        if "mutations" not in record:
            continue
        objects += 1
        asked = record["mutations"]
        for change, path, changed in sv.mutations(value, asked["maps"], asked["free"]):
            rule, where = said(record["schema"], changed)
            expected = change == "remove" and path in asked["optional"]
            assert (rule == "accepted") == expected, (record["name"], change, path, rule)
            assert (rule, where) == reference(record["schema"], changed), (record["name"], change, path)
            count += 1
    assert (objects, count) == (36, 1661)


# ---------------------------------------------------------------------------
# Bytes received from outside
# ---------------------------------------------------------------------------

def _received(module, schema: str, data: bytes) -> tuple[str, str]:
    try:
        module.receive(schema, data, NETWORK)
    except module.Refused as refusal:
        return refusal.rule, refusal.where
    return "accepted", ""


def test_texts_are_received_as_the_file_says(read):
    assert len(read["texts"]) == 24
    answers: Counter = Counter()
    for record, data in read["texts"]:
        rule, where = _received(schemas, record["schema"], data)
        assert rule == record.get("rule", "accepted"), record["why"]
        assert (rule, where) == _received(sch, record["schema"], data), record["why"]
        if rule == "accepted":
            assert schemas.receive(record["schema"], data, NETWORK) == sch.receive(record["schema"], data, NETWORK)
        answers[rule] += 1
    assert answers["accepted"] == len([record for record in FILE["accepted_texts"] if record["schema"] in CHAPTER_1])
    assert {"not_canonical", "too_deep", "too_long"} <= set(answers)


def test_a_text_is_measured_then_decoded_then_checked():
    """Section 9.4: the length, then the nesting, read on the bytes, then
    the canonical encoding, then the schema. A text that breaks two of
    them is refused by the first."""
    limit = schemas.LIMITS["transaction_bytes"]
    cases = [
        ("transaction", b"[" * (limit + 1), "too_long"),              # too long, and too deep
        ("transaction", b"[" * limit, "too_deep"),                    # as long as it may be, and too deep
        ("json", b"[" * 65, "too_deep"),                              # too deep, and not a value
        ("json", b"[" * 64, "not_canonical"),                         # as deep as it may be, and not a value
        ("json", b"[" * 64 + b"]" * 64, "accepted"),
        ("json", b"[" * 65 + b"]" * 65, "too_deep"),
        ("frame", b'{"kind": "hello"}', "not_canonical"),             # a space, and a field is missing
        ("frame", b'{"kind":"hello"}', "missing_field"),
        ("json", b'{"b":1,"a":2}', "not_canonical"),                  # members out of order
        ("json", b'{"a":2,"b":1}', "accepted"),
        ("json", b'"[[[["', "accepted"),                              # brackets in a string are not nesting
        ("json", b"", "not_canonical"),
    ]
    for schema, data, expected in cases:
        assert _received(schemas, schema, data)[0] == expected, (schema, data[:20])
        assert _received(schemas, schema, data) == _received(sch, schema, data), (schema, data[:20])
    # Only a frame and the body of a request that injects a transaction have a length of their own.
    long_list = b"[" + b"0," * limit + b"0]"
    assert len(long_list) > limit and len(schemas.receive("json", long_list, NETWORK)) == limit + 1
    assert _received(schemas, "transaction", long_list) == ("too_long", "") == _received(sch, "transaction", long_list)
    assert _received(schemas, "frame", long_list) == ("wrong_type", "") == _received(sch, "frame", long_list)
    assert _received(schemas, "frame", b" " * (schemas.LIMITS["frame_bytes"] + 1))[0] == "too_long"


def test_the_four_bytes_of_a_frame_are_what_the_file_gives(read):
    frames = [record for record, _ in read["accepted"] if record["schema"] == "frame"]
    assert len(frames) == 16
    for record in frames:
        assert schemas.frame_prefix(record["bytes"]).hex() == record["prefix"], record["name"]
        assert schemas.announced(bytes.fromhex(record["prefix"])) == record["bytes"], record["name"]
    assert len(FILE["prefixes"]) == 8
    refused = 0
    for record in FILE["prefixes"]:
        four = bytes.fromhex(record["prefix"])
        if "rule" in record:
            with pytest.raises(schemas.Refused) as refusal:
                schemas.announced(four)
            assert refusal.value.rule == record["rule"] == "too_long", record["why"]
            refused += 1
        else:
            assert schemas.announced(four) == record["announces"], record["why"]
            assert schemas.frame_prefix(record["announces"]) == four, record["why"]
    assert refused >= 2
    limit = schemas.LIMITS["frame_bytes"]
    assert schemas.announced(schemas.frame_prefix(limit)) == limit
    with pytest.raises(schemas.Refused):
        schemas.announced(schemas.frame_prefix(limit + 1))


# ---------------------------------------------------------------------------
# A request for blocks and its answer
# ---------------------------------------------------------------------------

def test_what_a_node_answers_to_a_request_for_blocks_is_what_the_file_gives():
    assert len(FILE["answers"]) == 11
    for record in FILE["answers"]:
        held = {level: size for level, size in record["held"]}
        first, last, levels = record["from"], record["to"], record["levels"]
        assert schemas.answer(held, first, last) == levels == sch.answer(held, first, last), record["why"]
        assert schemas.answers(first, last, levels) is True, record["why"]
    assert len(FILE["replies"]) == 13
    accepted = 0
    for record in FILE["replies"]:
        first, last, levels = record["from"], record["to"], record["levels"]
        assert schemas.answers(first, last, levels) is ("rule" not in record), record["why"]
        assert (sch.answer_verdict(first, last, levels) == "accepted") is ("rule" not in record), record["why"]
        accepted += "rule" not in record
    assert accepted == 5


def test_an_answer_is_checked_against_its_request_as_the_reference_checks_it(read):
    blocks, none = read["objects"]["frame_blocks"], read["objects"]["frame_blocks_none"]
    levels = [pair["block"]["header"]["level"] for pair in blocks["blocks"]]
    assert len(levels) >= 2 and levels[0] >= 2

    def ask(first: int, last: int) -> dict:
        return {"kind": "get_blocks", "from": first, "to": last}

    def verdict(module, request: dict, reply: dict) -> tuple[str, str]:
        try:
            module.check_answer(request, reply, NETWORK)
        except module.Refused as refusal:
            return refusal.rule, refusal.where
        return "accepted", ""

    fits = ask(levels[0], levels[-1])
    cases = [
        (fits, blocks, ("accepted", "")),
        (ask(levels[0], levels[-1] + 5), blocks, ("accepted", "")),
        (ask(levels[0], schemas.INT_MAX), blocks, ("accepted", "")),
        (ask(1, 9), none, ("accepted", "")),                                  # an empty answer answers any request
        (read["objects"]["frame_get_blocks"], none, ("accepted", "")),
        (ask(levels[0] - 1, levels[-1]), blocks, ("inconsistent", "blocks")),  # the first block is not the one asked for
        (ask(levels[0] + 1, levels[-1]), blocks, ("inconsistent", "blocks")),
        (ask(levels[0], levels[-1] - 1), blocks, ("inconsistent", "blocks")),  # a block above the last one asked for
        (ask(levels[0], levels[0]), blocks, ("inconsistent", "blocks")),
        ({**fits, "more": 0}, blocks, ("unknown_field", "more")),              # each frame is first a frame of its schema
        (fits, {**blocks, "more": 0}, ("unknown_field", "more")),
        (ask(9, 1), blocks, ("inconsistent", "to")),
        (ask(0, 3), blocks, ("out_of_range", "from")),
        (fits, {**blocks, "blocks": blocks["blocks"][::-1]}, ("inconsistent", "blocks")),
        (blocks, blocks, ("inconsistent", "kind")),                            # not a request and its answer
        (fits, fits, ("inconsistent", "kind")),
    ]
    for request, reply, expected in cases:
        assert verdict(schemas, request, reply) == expected, (request if len(request) < 5 else "blocks", expected)
        assert verdict(sch, request, reply) == expected


# ---------------------------------------------------------------------------
# Objects drawn at random
# ---------------------------------------------------------------------------

POOL = [0, 1, -1, 2**63 - 1, 2**63, -(2**63), 2**32 - 1, 2**32, True, False, "", "x", "\xe9", "kn1", "0" * 96,
        "f" * 64, [], {}, [0], {"zz": 0}, "preendorse", "endorse", "propose", "transfer", "call", "yes", "trie",
        1_000_001, 131_072]
MEMBERS = ["zz", "kind", "level", "signature", "public_key", "backup_key", "params", "valid_round", "proof"]


def _paths(value, prefix: str = ""):
    yield prefix
    if isinstance(value, dict):
        for name, item in value.items():
            yield from _paths(item, f"{prefix}.{name}" if prefix else name)
    elif isinstance(value, list):
        for position, item in enumerate(value):
            yield from _paths(item, f"{prefix}.{position}" if prefix else str(position))


def _changed(value, rng: random.Random, small: list):
    """A copy of `value` with one thing changed somewhere: a member
    removed, a value replaced, a number moved, a text altered, a piece of
    another object put in its place."""
    out = sv.copy(value)
    where = rng.choice([path for path in _paths(out) if path])
    holder, step = sv.locate(out, where)
    kind = rng.randrange(6)
    if kind == 0 and isinstance(holder, dict):
        del holder[step]
    elif kind == 1:
        target = holder[step]
        if isinstance(target, dict):
            target[rng.choice(MEMBERS)] = rng.choice(POOL)
        else:
            holder[step] = rng.choice(POOL)
    elif kind == 2 and isinstance(holder[step], int) and not isinstance(holder[step], bool):
        holder[step] = holder[step] + rng.choice([-1, 1, 2**31, -(2**31)])
    elif kind == 3 and isinstance(holder[step], str) and holder[step]:
        text = holder[step]
        cut = rng.randrange(len(text))
        holder[step] = rng.choice([text[:cut] + text[cut + 1:], text[:cut] + "A" + text[cut:], text.upper(),
                                   text[:-1] + "!"])
    elif kind == 4:
        other = rng.choice(small)[1]
        source_holder, source_step = sv.locate(other, rng.choice([path for path in _paths(other) if path]))
        holder[step] = sv.copy(source_holder[source_step])
    else:
        holder[step] = rng.choice(POOL)
    return out


def test_objects_drawn_at_random_get_the_answer_of_the_reference(read):
    """One to three changes away from an accepted object of the chapter,
    with a fixed seed: the module and the reference, written apart, name
    the same rule at the same place, or both accept."""
    rng = random.Random(20261202)
    small = [(record, value) for record, value in read["accepted"] if record["bytes"] <= 200_000]
    assert len(small) == 74                     # all but the five largest
    answers: Counter = Counter()
    for _ in range(4000):
        record, value = rng.choice(small)
        for _ in range(rng.choice([1, 1, 1, 2, 3])):
            value = _changed(value, rng, small)
        theirs = reference(record["schema"], value)
        assert said(record["schema"], value) == theirs, (record["name"], theirs)
        answers[theirs[0]] += 1
    # What was drawn is worth the comparison: one object in nine is still accepted, and eleven rules refuse the others.
    assert answers["accepted"] == 445 and sum(answers.values()) == 4000
    assert set(answers) == {"accepted"} | (set(schemas.RULES) - {"not_canonical"})


ODD = [None, 1.5, float("nan"), float("inf"), 2**63, -(2**63) - 1, "\ud800", {"a": 1.5}, {1: 2}, (1, 2), b"x",
       {1, 2}, [None], {"a": None}, True, 0, "", [], {}]
PLACES = [("call", ["sender"]), ("call", ["params", "x"]), ("call", ["entry"]), ("originate", ["code"]),
          ("originate", ["initial_storage", "f"]), ("attest", ["params", "claim"]), ("attest", ["params", "claim", "k"]),
          ("attest", ["params", "subject"]), ("propose_treasury", ["params", "payload", "memo"]),
          ("propose_treasury", ["params", "payload", "recipients"]), ("certificate", ["signatures"]),
          ("frame_hello", ["level"]), ("frame_hello", ["network_id"]), ("header", ["version"]),
          ("block", ["transactions"]), ("frame_blocks", ["blocks"])]


def test_a_value_no_text_gives_is_refused_by_a_rule_and_as_the_reference_refuses_it(read):
    """A check is given a value in memory, which no decoder has seen: a
    number that is not an integer, a string that is not Unicode, a key
    that is not a string, an object of Python that JSON does not have.
    The module answers with a rule, never with an error of its own, and
    with the rule and the place of the reference."""
    kinds = {record["name"]: record["schema"] for record, _ in read["accepted"]}
    compared, refused = 0, 0
    for schema in schemas.SCHEMAS:
        for value in ODD:
            answer = said(schema, value)
            assert answer == reference(schema, value), (schema, value)
            compared += 1
            refused += answer[0] != "accepted"
    for name, path in PLACES:
        for value in ODD:
            changed = sv.copy(read["objects"][name])
            holder = changed
            for step in path[:-1]:
                holder = holder[step]
            holder[path[-1]] = value
            answer = said(kinds[name], changed)
            assert answer == reference(kinds[name], changed), (name, path, value)
            compared += 1
            refused += answer[0] != "accepted"
    assert compared == len(ODD) * (9 + len(PLACES)) == 475
    # Nineteen of them are what their place may hold: true, 0, the empty string, [] and {} as a value of JSON
    # and inside a claim (ten); true, 0 and the empty string in a contract, twice (six); an empty claim, a
    # level of 0 and an empty list of blocks.
    assert compared - refused == 19


# ---------------------------------------------------------------------------
# A refusal
# ---------------------------------------------------------------------------

def test_a_refusal_names_the_rule_and_the_place(read):
    assert issubclass(schemas.Refused, ValueError)
    block = sv.copy(read["objects"]["block"])
    block["transactions"][1]["fee"] = -1
    assert said("block", block) == ("out_of_range", "transactions.1.fee")
    with pytest.raises(schemas.Refused) as refusal:
        schemas.check("block", block, NETWORK)
    assert str(refusal.value).startswith("out_of_range at transactions.1.fee")
    frame = sv.copy(read["objects"]["frame_blocks"])
    frame["blocks"][1]["certificate"]["signatures"]["x"] = "y"
    assert said("frame", frame) == ("bad_address", "blocks.1.certificate.signatures.x")
    frame = sv.copy(read["objects"]["frame_blocks"])
    del frame["blocks"][0]["block"]["header"]["level"]
    assert said("frame", frame) == ("missing_field", "blocks.0.block.header.level")
    # A rule that ties fields together names the field it is about, or the object itself.
    header = {**read["objects"]["block"]["header"], "txs_root": "0" * 96}
    assert said("block", {**read["objects"]["block"], "header": header}) == ("inconsistent", "header.txs_root")
    again = sv.copy(read["objects"]["propose_again"])
    again["valid_round"] = again["round"]
    assert said("propose message", again) == ("inconsistent", "valid_round")
    assert said("transaction", []) == ("wrong_type", "") and said("frame", {}) == ("missing_field", "kind")
    assert str(schemas.Refused("wrong_type")) == "wrong_type at the value itself"
    assert schemas.Refused("bad_text", "kind").under("msg").where == "msg.kind"
    assert schemas.Refused("wrong_type").under(3).where == "3"
    with pytest.raises(AssertionError):
        schemas.Refused("no_such_rule")
    with pytest.raises(KeyError):
        schemas.check("state", {}, NETWORK)             # a schema of another chapter


def test_a_value_of_another_type_is_not_taken_for_a_bad_address_a_bad_key_or_a_bad_signature(read):
    """A string that is not an address is `bad_address`; a list where an
    address is expected is `wrong_type`. The same for a key and for a
    signature."""
    tx = read["objects"]["transfer_first"]
    for field, rule in (("sender", "bad_address"), ("public_key", "bad_key"), ("backup_key", "bad_key"),
                        ("signature", "bad_signature")):
        assert said("transaction", {**tx, field: "x"}) == (rule, field) == reference("transaction", {**tx, field: "x"})
        for other in ([], {}, 0, True):
            assert said("transaction", {**tx, field: other}) == ("wrong_type", field), (field, other)
            assert reference("transaction", {**tx, field: other}) == ("wrong_type", field), (field, other)


def test_an_address_is_an_address_of_one_network(read):
    for name in ("transfer", "preendorse", "header", "certificate", "frame_consensus"):
        value = read["objects"][name]
        schema = next(record["schema"] for record, _ in read["accepted"] if record["name"] == name)
        assert said(schema, value) == ("accepted", "")
        rule, where = said(schema, value, OTHER)
        assert rule == "bad_address" and where, name
        assert (rule, where) == reference(schema, value, OTHER), name
    # A frame `hello` names its network and holds no address: the schema reads it on any network.
    assert said("frame", read["objects"]["frame_hello"], OTHER) == ("accepted", "")


def test_a_check_changes_nothing_in_the_value_it_reads(read):
    checked = 0
    for record, value in read["accepted"]:
        if record["bytes"] <= 200_000:
            before = sv.copy(value)
            schemas.check(record["schema"], value, NETWORK)
            assert value == before, record["name"]
            checked += 1
    for record, schema, value in read["refused"]:
        if record["bytes"] <= 200_000:
            before = sv.copy(value)
            assert said(schema, value)[0] == record["rule"]
            assert value == before, record["why"]
            checked += 1
    assert checked > 200


# ---------------------------------------------------------------------------
# Signing and verifying with a given key
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def pairs():
    return keys.Keypair(bytes([7]) * 32, NETWORK), keys.Keypair(bytes([8]) * 32, NETWORK)


def test_a_transaction_signed_by_its_sender_verifies_with_its_key_and_no_other(read, pairs):
    pair, other = pairs
    tx = sv.copy(read["objects"]["transfer"])
    tx["sender"] = pair.address
    tx["signature"] = schemas.sign_transaction(pair, tx)
    assert said("transaction", tx) == ("accepted", "")
    assert schemas.verify_transaction(NETWORK, tx, pair.public_key) is True
    assert schemas.verify_transaction(NETWORK, tx, other.public_key) is False
    assert schemas.verify_transaction(OTHER, tx, pair.public_key) is False
    assert schemas.verify_transaction(NETWORK, {**tx, "amount": tx["amount"] + 1}, pair.public_key) is False
    # The witness is not signed: the transaction that carries its two keys verifies with the same signature.
    carried = {**tx, "public_key": keys.public_key_text(pair.public_key),
               "backup_key": keys.backup_key_text(pair.backup_key)}
    assert said("transaction", carried) == ("accepted", "")
    assert schemas.verify_transaction(NETWORK, carried, pair.public_key) is True
    # The signature of the file is written by rule: it has the form of one and is the signature of nothing.
    assert schemas.verify_transaction(NETWORK, read["objects"]["transfer"], pair.public_key) is False


def test_a_vote_a_proposal_and_a_header_each_verify_in_their_own_context(read, pairs):
    pair, other = pairs
    vote = sv.copy(read["objects"]["preendorse"])
    vote["validator"] = pair.address
    vote["signature"] = schemas.sign_message(pair, vote)
    assert said("vote", vote) == ("accepted", "")
    assert schemas.verify_message(NETWORK, vote, pair.public_key) is True
    assert schemas.verify_message(NETWORK, vote, other.public_key) is False
    assert schemas.verify_message(OTHER, vote, pair.public_key) is False
    # A pre-endorsement is not an endorsement of the same block at the same round.
    assert schemas.verify_message(NETWORK, {**vote, "kind": "endorse"}, pair.public_key) is False
    assert schemas.verify_message(NETWORK, {**vote, "round": vote["round"] + 1}, pair.public_key) is False

    proposal = sv.copy(read["objects"]["propose"])
    proposal["validator"] = pair.address
    proposal["signature"] = schemas.sign_message(pair, proposal)
    assert said("propose message", proposal) == ("accepted", "")
    assert schemas.verify_message(NETWORK, proposal, pair.public_key) is True
    # The same fields signed as a vote are not a proposal: the context differs, and so does the kind that is signed.
    as_vote = {**proposal, "kind": "preendorse"}
    assert schemas.verify_message(NETWORK, as_vote, pair.public_key) is False
    as_vote["signature"] = schemas.sign_message(pair, as_vote)
    assert schemas.verify_message(NETWORK, {**proposal, "signature": as_vote["signature"]}, pair.public_key) is False

    header = sv.copy(read["objects"]["header"])
    header["proposer"] = pair.address
    header["signature"] = schemas.sign_header(pair, header)
    assert said("header", header) == ("accepted", "")
    assert schemas.verify_header(NETWORK, header, pair.public_key) is True
    assert schemas.verify_header(NETWORK, header, other.public_key) is False
    assert schemas.verify_header(OTHER, header, pair.public_key) is False
    assert schemas.verify_header(NETWORK, {**header, "level": header["level"] + 1}, pair.public_key) is False
    # The signature of a header is the signature of no transaction, even over the same bytes.
    tx = sv.copy(read["objects"]["transfer"])
    tx["signature"] = keys.signature_text(pair.sign(schemas.signed_transaction(tx), "kern.header"))
    assert schemas.verify_transaction(NETWORK, tx, pair.public_key) is False
    tx["signature"] = schemas.sign_transaction(pair, tx)
    assert schemas.verify_transaction(NETWORK, tx, pair.public_key) is True


def test_a_change_of_key_is_signed_by_the_old_key_and_by_the_new_one(read, pairs):
    pair, other = pairs
    rotation = sv.copy(read["objects"]["rotate_key"])
    rotation["sender"] = pair.address
    rotation["params"]["new_public_key"] = keys.public_key_text(other.public_key)
    rotation["params"]["new_backup_key"] = keys.backup_key_text(other.backup_key)
    rotation["signature"] = schemas.sign_transaction(pair, rotation)
    rotation["second_signature"] = schemas.sign_transaction(other, rotation, "kern.rotate")
    assert said("transaction", rotation) == ("accepted", "")
    assert schemas.verify_transaction(NETWORK, rotation, pair.public_key) is True
    assert schemas.verify_rotation(NETWORK, rotation) is True
    assert schemas.verify_rotation(OTHER, rotation) is False
    # The two signatures are not interchangeable: each is made in its own context.
    swapped = {**rotation, "signature": rotation["second_signature"], "second_signature": rotation["signature"]}
    assert schemas.verify_transaction(NETWORK, swapped, other.public_key) is False
    assert schemas.verify_rotation(NETWORK, swapped) is False
    # The new key signs the transaction that names it, and no other.
    renamed = sv.copy(rotation)
    renamed["params"]["new_public_key"] = keys.public_key_text(pair.public_key)
    assert schemas.verify_rotation(NETWORK, renamed) is False
    # Both signatures cover the new backup key: it is a field of what is signed.
    moved = sv.copy(rotation)
    moved["params"]["new_backup_key"] = keys.backup_key_text(pair.backup_key)
    assert said("transaction", moved) == ("accepted", "")
    assert schemas.verify_transaction(NETWORK, moved, pair.public_key) is False
    assert schemas.verify_rotation(NETWORK, moved) is False
    with pytest.raises(AssertionError):
        schemas.sign_transaction(pair, rotation, "kern.header")


def test_the_signature_under_an_address_in_a_certificate_is_the_signature_of_a_vote(read, pairs):
    """Section 9.6: the vote made of the four fields the certificate
    holds and of that address as `validator`."""
    pair, other = pairs
    for kind, other_kind in (("preendorse", "endorse"), ("endorse", "preendorse")):
        certificate = {**sv.copy(read["objects"]["certificate"]), "kind": kind, "round": 3}
        shared = {name: certificate[name] for name in ("kind", "level", "round", "block_hash")}
        assert certificate["level"] > 0 and certificate["block_hash"] != "0" * 96
        signatures = {}
        for signer in (pair, other):
            vote = {**shared, "validator": signer.address}
            signatures[signer.address] = schemas.sign_message(signer, {**vote, "signature": ""})
        certificate["signatures"] = signatures
        assert said("certificate", certificate) == ("accepted", "")
        for signer, stranger in ((pair, other), (other, pair)):
            vote = schemas.vote_of(certificate, signer.address)
            assert vote == {**shared, "validator": signer.address, "signature": signatures[signer.address]}
            assert said("vote", vote) == ("accepted", "")
            assert schemas.verify_message(NETWORK, vote, signer.public_key) is True
            assert schemas.verify_message(NETWORK, vote, stranger.public_key) is False
        # A signature moved under another address is the signature of another vote.
        moved = {**certificate, "signatures": {pair.address: signatures[other.address],
                                                other.address: signatures[pair.address]}}
        assert said("certificate", moved) == ("accepted", "")                  # a schema verifies no signature
        assert schemas.verify_message(NETWORK, schemas.vote_of(moved, pair.address), pair.public_key) is False
        # And the same signatures in a certificate of the other kind are signatures of no vote of that kind.
        turned = {**certificate, "kind": other_kind}
        assert said("certificate", turned) == ("accepted", "")
        assert schemas.verify_message(NETWORK, schemas.vote_of(turned, pair.address), pair.public_key) is False
    # Every certificate of the file gives a vote of the schema for each of its addresses.
    for name in ("certificate", "certificate_one", "certificate_1024"):
        held = read["objects"][name]
        for address in list(held["signatures"])[:3]:
            assert said("vote", schemas.vote_of(held, address)) == ("accepted", ""), name


# ---------------------------------------------------------------------------
# The pages
# ---------------------------------------------------------------------------

def test_the_pages_say_that_the_module_is_written_and_that_the_node_does_not_use_it():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    lines = readme.splitlines()
    position = next(i for i, line in enumerate(lines) if " schemas.py " in line)
    assert lines[position].endswith("not used by the node yet") and "structure version 1" in lines[position]
    assert " keys.py " in lines[position - 1] and " state.py " in lines[position + 1]
    inventory = (ROOT / "docs" / "cryptographic-inventory.md").read_text(encoding="utf-8")
    section = inventory[inventory.index("\n### 1.7 "):inventory.index("\n## 2. ")]
    assert "Four modules of the release in preparation are in the repository." in section
    assert "- [`kern/schemas.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/schemas.py)" in section
    document = (ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8")
    status = next(line for line in document.splitlines() if line.startswith("> **Status.** Draft for review, in three"))
    assert "`kern/schemas.py`" in status and "Nothing in this section is used by the node" in status
    vectors = (ROOT / "tests" / "vectors" / "README.md").read_text(encoding="utf-8")
    assert "`tests/test_schemas.py`" in vectors and "`kern.schemas`" in vectors
    # The module says it of itself, and the profile it relies on no longer announces it.
    assert "Nothing in the node uses this module yet" in (schemas.__doc__ or "")
    source = (ROOT / "kern" / "keys.py").read_text(encoding="utf-8")
    assert "until the schemas give each object its bound" not in source and "`json_nesting`" in source
