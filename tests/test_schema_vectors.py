# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The schemas of structure version 1 are what the document says.

docs/api-stability.md, section 9, gives every object that is signed, that
travels or that is kept its fields, their types and their bounds. Three
things hold that section, and this file ties them together:

- tests/schema_reference.py, the section as executable text: every table
  and every rule of the document is compared with it here;
- tests/vectors/kern/schemas.json, built by tests/schema_vectors.py:
  objects that are accepted, objects that are refused and the rule that
  refuses each, what a block charges, what proposals decide, what the
  guardians of the treasury do, what each kind of transaction does and
  what two peers exchange, read back here as the Go program reads them;
- tests/vectors/kern/profile_check.go, which checks the same file with
  tables of its own; the continuous integration runs it.

The node does not read these files: it uses kern.schemas, kern.state and
kern.transition, and tests/test_schemas.py, tests/test_state.py and
tests/test_transition.py compare what they answer with what the reference
answers. One test below asks the interpreter of the node what the language
says of the contracts of the vectors: neither the reference nor the Go
program executes a contract.
"""

from __future__ import annotations

import collections
import fractions
import hashlib
import json
import math
import random
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import profile_reference as ref
import schema_reference as sch
import schema_vectors as sv

ROOT = Path(__file__).resolve().parent.parent
DOCUMENT = (ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8")
SECTION = DOCUMENT[DOCUMENT.index("\n## 9. Structure version 1\n"):DOCUMENT.index("\n## Reference\n")]
TEXT = sv.FILE.read_text(encoding="utf-8").replace("\r\n", "\n")       # git may have converted the line endings
FILE = json.loads(TEXT)
NETWORK = bytes.fromhex(FILE["network_id"])
PROFILE = json.loads(ref.VECTORS.read_text(encoding="utf-8"))
FROZEN = {entry["domain"]: entry for entry in PROFILE["objects"]}


@pytest.fixture(scope="module")
def read():
    """The file read as a second program reads it: directives carried out
    in the order of the file, each accepted object kept under its name."""
    vectors = sv.Vectors(NETWORK)
    accepted = []
    for record in FILE["accepted"]:
        vectors.objects[record["name"]] = vectors.expand(record["object"])
        accepted.append((record, vectors.objects[record["name"]]))
    schemas = {record["name"]: record["schema"] for record in FILE["accepted"]}
    refused = []
    for record in FILE["refused"]:
        if "from" in record:
            value = vectors.edited(vectors.objects[record["from"]], record.get("remove"), record.get("set"))
            refused.append((record, schemas[record["from"]], value))
        else:
            refused.append((record, record["schema"], vectors.expand(record["object"])))
    texts = [(record, vectors.expand(record["text"]).encode("utf-8"))
             for record in FILE["accepted_texts"] + FILE["refused_texts"]]
    return {"accepted": accepted, "refused": refused, "texts": texts, "objects": vectors.objects}


def by_name(name: str) -> dict:
    return next(record for record in FILE["accepted"] if record["name"] == name)


# ---------------------------------------------------------------------------
# The file
# ---------------------------------------------------------------------------

def test_the_file_is_what_its_builder_writes():
    """Every vector is checked against the reference when the file is
    built: a file that is what the builder writes holds no vector the
    reference disagrees with."""
    assert sv.render(sv.build()) == TEXT
    assert TEXT.isascii()
    assert sv.pin(b"abc") == {"bytes": 3, "pin": hashlib.sha3_384(b"abc").digest()[:8].hex()}
    assert FILE["limits"] == sch.LIMITS and FILE["rules"] == sch.RULES and FILE["directives"] == sv.DIRECTIVES


def test_every_accepted_object_is_accepted_and_is_the_object_the_file_pins(read):
    assert len(read["accepted"]) == 170
    for record, value in read["accepted"]:
        assert sch.verdict(record["schema"], value, NETWORK) == "accepted", record["name"]
        encoding = ref.canonical_json(value)
        assert sv.pin(encoding) == {"bytes": record["bytes"], "pin": record["pin"]}, record["name"]
        # Received as bytes, an object of ordinary size gives the same value: its encoding is canonical.
        if record["bytes"] <= sch.LIMITS["transaction_bytes"]:
            assert sch.receive(record["schema"], encoding, NETWORK) == value, record["name"]


def test_every_refused_object_is_refused_by_the_rule_the_file_names(read):
    assert len(read["refused"]) == 561                    # 3 of them break the rule of the record of a genesis
    for record, schema, value in read["refused"]:
        assert sch.verdict(schema, value, NETWORK) == record["rule"], record["why"]
        assert sv.pin(ref.canonical_json(value)) == {"bytes": record["bytes"], "pin": record["pin"]}, record["why"]


def test_a_refused_object_is_a_change_or_two_away_from_an_accepted_one(read):
    """So that it is refused for the reason it gives: what it is made
    from is accepted, and it differs by what its vector says."""
    edited = [record for record in FILE["refused"] if "from" in record]
    assert len(edited) == 560
    for record in edited:
        assert 1 <= len(record.get("remove", [])) + len(record.get("set", {})) <= 4, record["why"]
    alone = [record for record in FILE["refused"] if "from" not in record]
    assert [record["why"] for record in alone] == ["the two largest blocks in one frame"]


def test_texts_are_received_as_the_file_says(read):
    assert len(read["texts"]) == 29
    for record, text in read["texts"]:
        assert sv.pin(text) == {"bytes": record["bytes"], "pin": record["pin"]}, record["why"]
        try:
            sch.receive(record["schema"], text, NETWORK)
            answer = "accepted"
        except sch.Refused as refusal:
            answer = refusal.rule
        assert answer == record.get("rule", "accepted"), record["why"]
    hello = FILE["accepted_texts"][0]
    assert hello["schema"] == "frame" and bytes.fromhex(hello["prefix"]) == hello["bytes"].to_bytes(4, "big")


# ---------------------------------------------------------------------------
# The four bytes of a frame
# ---------------------------------------------------------------------------

def test_the_four_bytes_of_a_frame_give_the_length_of_what_follows_and_are_not_counted(read):
    limit = sch.LIMITS["frame_bytes"]
    # Every accepted frame, object or text, comes with its four bytes: the length of its canonical JSON.
    frames = [record for record in FILE["accepted"] + FILE["accepted_texts"] if record["schema"] == "frame"]
    assert len(frames) == 20 and all(len(record["prefix"]) == 8 for record in frames)
    for record in frames:
        assert sch.announced(bytes.fromhex(record["prefix"])) == record["bytes"], record
        assert sch.frame_prefix(record["bytes"]).hex() == record["prefix"]
    # No other accepted record has them: they are not part of a transaction, a block or a certificate.
    others = [record for record in FILE["accepted"] + FILE["accepted_texts"] if record["schema"] != "frame"]
    assert others and not any("prefix" in record for record in others)
    # The largest frame fills the bound without them, and travels four bytes longer.
    largest = by_name("frame_blocks_largest")
    assert (largest["bytes"], largest["prefix"]) == (limit, "01000000")
    assert len(ref.canonical_json(read["objects"]["frame_blocks_largest"])) == limit
    assert sch.verdict("frame", read["objects"]["frame_blocks_largest"], NETWORK) == "accepted"

    assert len(FILE["prefixes"]) == 8
    for record in FILE["prefixes"]:
        four = bytes.fromhex(record["prefix"])
        assert len(four) == 4 and set(record) in ({"prefix", "announces", "why"}, {"prefix", "rule", "why"})
        if "rule" in record:
            with pytest.raises(sch.Refused) as refusal:
                sch.announced(four)
            assert refusal.value.rule == record["rule"] == "too_long"
        else:
            assert sch.announced(four) == record["announces"] <= limit
            assert sch.frame_prefix(record["announces"]) == four
    by_prefix = {record["prefix"]: record for record in FILE["prefixes"]}
    # The bound, to the unit; the order of the bytes; and a number without a sign.
    assert by_prefix["01000000"]["announces"] == limit and by_prefix["01000001"]["rule"] == "too_long"
    assert by_prefix["00000100"]["announces"] == 256 != int.from_bytes(bytes.fromhex("00000100"), "little")
    assert int.from_bytes(bytes.fromhex("80000000"), "big", signed=True) < 0 and "rule" in by_prefix["80000000"]
    assert by_prefix["00000000"]["announces"] == 0 and _text("an empty frame: four bytes that announce nothing, "
                                                           "and nothing")["rule"] == "not_canonical"
    # What the document says of them.
    frames_text = PARTS["9.8 Frames"]
    for sentence in ("The four bytes are a number without a sign, and they give exactly the number of bytes that "
                     "follow them.", "the four bytes are not counted", "after the four bytes `01 00 00 00`",
                     f"travels as {limit + 4:,} bytes", "A node that reads four bytes that announce more reads no further."):
        assert sentence in frames_text, sentence
    assert "the four bytes that announce it not counted" in PARTS["9.4 Receiving a text"]
    assert "without the four bytes that announce its length" in PARTS["Limits"]


# ---------------------------------------------------------------------------
# A request for blocks and its answer
# ---------------------------------------------------------------------------

def _frame_bytes(sizes: list[int]) -> int:
    """The canonical encoding of a `blocks` frame whose blocks have these sizes, counted without building it."""
    return sch.BLOCKS_FRAME_BYTES + sum(sizes) + max(0, len(sizes) - 1)


def test_what_a_node_answers_to_a_request_for_blocks(read):
    limit = sch.LIMITS["frame_bytes"]
    assert sch.BLOCKS_FRAME_BYTES == 29 == by_name("frame_blocks_none")["bytes"]
    # The count of the bytes is the count of a real frame: 29 bytes, the blocks, and a comma between two blocks.
    frame = read["objects"]["frame_blocks"]
    sizes = [len(ref.canonical_json(pair)) for pair in frame["blocks"]]
    assert len(sizes) >= 2 and _frame_bytes(sizes) == by_name("frame_blocks")["bytes"]
    largest = [len(ref.canonical_json(pair)) for pair in read["objects"]["frame_blocks_largest"]["blocks"]]
    assert len(largest) == 3 and _frame_bytes(largest) == limit

    assert len(FILE["answers"]) == 11
    for record in FILE["answers"]:
        held = {level: size for level, size in record["held"]}
        first, last, levels = record["from"], record["to"], record["levels"]
        assert len(held) == len(record["held"]) and 1 <= first <= last <= sch.INT_MAX, record["why"]
        assert sch.answer(held, first, last) == levels, record["why"]
        # The same answer, found another way: of all the runs that start at `from`, the longest one that the node
        # holds whole, that stops at `to`, and that fits.
        runs = [list(range(first, first + n)) for n in range(0, min(last - first + 1, len(held)) + 1)]
        fitting = [run for run in runs if all(level in held for level in run)
                   and _frame_bytes([held[level] for level in run]) <= limit]
        assert max(fitting, key=len) == levels, record["why"]
        # And it is an answer the node that asked accepts.
        assert sch.answer_verdict(first, last, levels) == "accepted", record["why"]
    whys = {record["why"]: record for record in FILE["answers"]}
    full = whys["three blocks that fill a frame of 16,777,216 bytes, to the byte, and a fourth that is held"]
    assert _frame_bytes([size for level, size in full["held"] if level in full["levels"]]) == limit
    over = whys["the same with one byte more in the third block: two blocks"]
    assert _frame_bytes([size for _, size in over["held"][:3]]) == limit + 1 and over["levels"] == [10, 11]
    hole = whys["a level is missing: the answer stops before it, and the blocks after it are not sent"]
    assert {level for level, _ in hole["held"]} > set(hole["levels"]) and 4 not in dict(map(tuple, hole["held"]))
    assert whys["the first level asked for is missing: an empty answer, although the node holds the next ones"][
        "levels"] == []
    assert whys["the two highest levels there are"]["levels"] == [sch.INT_MAX - 1, sch.INT_MAX]
    # No vector asks a node to send a block heavier than a frame: the limits of a block and of a certificate
    # rule it out (test_a_block_and_its_certificate_always_fit_in_a_frame).
    assert all(size <= by_name("frame_proposal_largest")["bytes"] for record in FILE["answers"]
               for _, size in record["held"])


def test_what_the_node_that_asked_accepts_as_an_answer(read):
    assert len(FILE["replies"]) == 13
    verdicts = []
    for record in FILE["replies"]:
        first, last, levels = record["from"], record["to"], record["levels"]
        assert sch.answer_verdict(first, last, levels) == record.get("rule", "accepted"), record["why"]
        verdicts.append(record.get("rule", "accepted"))
    assert verdicts.count("accepted") == 5 and set(verdicts) == {"accepted", "inconsistent"}
    # Each of the two rules, and the rule of the frame, refuses a vector that the two others let through.
    first_rule, second_rule = (holds for _, holds in sch.ANSWER_RULES)
    follow = lambda levels: all(b == a + 1 for a, b in zip(levels, levels[1:]))                     # noqa: E731
    alone = {"first": 0, "second": 0, "frame": 0}
    for record in FILE["replies"]:
        args = (record["from"], record["to"], record["levels"])
        broken = (not first_rule(*args), not second_rule(*args), not follow(record["levels"]))
        if sum(broken) == 1:
            alone[("first", "second", "frame")[broken.index(True)]] += 1
    assert all(alone.values()), alone

    # On frames, as two nodes exchange them.
    blocks = read["objects"]["frame_blocks"]
    levels = [pair["block"]["header"]["level"] for pair in blocks["blocks"]]
    assert len(levels) >= 2 and levels[0] >= 2

    def ask(first: int, last: int) -> dict:
        return {"kind": "get_blocks", "from": first, "to": last}

    for first, last in ((levels[0], levels[-1]), (levels[0], levels[-1] + 5), (levels[0], sch.INT_MAX)):
        sch.check_answer(ask(first, last), blocks, NETWORK)
    about_from, about_to = (sentence for sentence, _ in sch.ANSWER_RULES)
    assert "`from`" in about_from and "`to`" in about_to
    for first, last, sentence in ((levels[0] - 1, levels[-1], about_from), (levels[0] + 1, levels[-1], about_from),
                                  (levels[0], levels[-1] - 1, about_to), (levels[0], levels[0], about_to)):
        with pytest.raises(sch.Refused) as refusal:
            sch.check_answer(ask(first, last), blocks, NETWORK)
        assert refusal.value.rule == "inconsistent" and sentence in str(refusal.value), (first, last)
    # Each of the two frames is first a frame of its schema, whatever the levels say.
    fits = ask(levels[0], levels[-1])
    for request, reply in (({**fits, "more": 0}, blocks), (fits, {**blocks, "more": 0})):
        with pytest.raises(sch.Refused) as refusal:
            sch.check_answer(request, reply, NETWORK)
        assert refusal.value.rule == "unknown_field"
    # An empty answer answers any request, and each frame is first a frame of its schema.
    sch.check_answer(ask(1, 9), read["objects"]["frame_blocks_none"], NETWORK)
    sch.check_answer(read["objects"]["frame_get_blocks"], read["objects"]["frame_blocks_none"], NETWORK)
    for request, reply in ((ask(9, 1), blocks), (ask(0, 3), blocks), (blocks, blocks),
                           (ask(levels[0], levels[-1]), ask(levels[0], levels[-1])),
                           (ask(levels[0], levels[-1]), {**blocks, "blocks": blocks["blocks"][::-1]})):
        with pytest.raises(sch.Refused):
            sch.check_answer(request, reply, NETWORK)


def test_the_document_ties_an_answer_to_its_request():
    part = PARTS["Answering `get_blocks`"]
    assert [line[2:] for line in part.splitlines() if line.startswith("- ")] == sch.rules()["Answering `get_blocks`"]
    assert len(sch.ANSWER_RULES) == len(sch.ANSWERING_RULES) == 2
    for sentence in ("A frame that holds no block is 29 bytes", "each block after the first adds one byte more, a "
                     "comma",
                     "is refused like a frame that is not of its schema",
                     "asks again from the level after the last one it received"):
        assert sentence in part, sentence
    # The frame keeps its one rule, and its text no longer states the answer by halves.
    assert "from the level `from` upward, and none when" not in SECTION
    # What a schema does not decide, and where it is decided.
    schema = PARTS["9.1 What a schema is"]
    for sentence in ("makes the block that holds it invalid too (note, section 6.3)", "it pays no fee",
                     "it stays there and pays its fee", "is a rule of the state: chapter 2 states it"):
        assert sentence in schema, sentence
    assert "neither follows from the other" in PARTS["Limits"]
    assert "is a rule of the state: chapter 2 says which combinations a network refuses" in PARTS["Parameters"]


def test_one_change_away_from_an_accepted_object_is_refused(read):
    """The mutations the file asks for: 3,873 objects, each one change
    away from an accepted one. All are refused but an accepted object
    without one of its optional members."""
    count = 0
    for record, value in read["accepted"]:
        if "mutations" not in record:
            continue
        asked = record["mutations"]
        for change, path, changed in sv.mutations(value, asked["maps"], asked["free"]):
            expected = "accepted" if change == "remove" and path in asked["optional"] else "refused"
            answer = sch.verdict(record["schema"], changed, NETWORK)
            assert (answer == "accepted") == (expected == "accepted"), (record["name"], change, path, answer)
            count += 1
    assert count == 3873                                  # a state holds its record of an emergency and its regimes
    assert f"{count:,} objects" in (test_one_change_away_from_an_accepted_object_is_refused.__doc__ or "")
    optional = {(record["name"], path) for record, _ in read["accepted"] if "mutations" in record
                for path in record["mutations"]["optional"]}
    revoked = [f"attestations.{pair * 48}.revoked_at" for pair in ("a2", "a4")]
    assert optional == {
        ("propose_swap_and_parameter", "params.payload.params"),
        ("propose_treasury", "params.payload.memo"),
        ("propose_again", "valid_round"),
        ("preendorse_again", "valid_round"),
        ("certificate_again", "valid_round"),
        # In a state: the level at which an attestation was revoked, one of two parameters of a proposal, a memo.
        ("state_full", revoked[0]),
        ("state_full", revoked[1]),
        ("state_full", "governance.protocol.3.payload.params.fee_floor_enabled"),
        ("state_full", "governance.protocol.3.payload.params.i_max_ppm"),
        ("state_full", "governance.treasury.1.payload.memo"),
    }
    # `ended_at` and `bond` of a proposal are optional in their table and tied by a rule: neither can be removed.
    assert not any(path.endswith((".ended_at", ".bond")) for _, path in optional)
    # So are the two keys of a first transaction, which go together: one removed leaves a transaction that is refused.
    assert not any(path in ("public_key", "backup_key") for _, path in optional)
    assert {"public_key", "backup_key"} <= set(read["objects"]["transfer_first"])
    # Inside a block or a frame nothing is optional: a public key removed changes the witness root, and a
    # valid round removed leaves a proof without its reason.
    asked = {record["name"]: record["mutations"] for record, _ in read["accepted"] if "mutations" in record}
    removed = [path for change, path, _ in sv.mutations(read["objects"]["block"], [], asked["block"]["free"])
               if change == "remove"]
    assert "transactions.0.public_key" in removed
    assert asked["block"]["optional"] == asked["frame_proposal_again"]["optional"] == []


def test_what_the_vectors_cover():
    kinds = {record["object"]["kind"] for record in FILE["accepted"] if record["schema"] == "transaction"}
    assert kinds == set(sch.KINDS) and len(kinds) == 15
    frames = {record["object"]["kind"] for record in FILE["accepted"] if record["schema"] == "frame"}
    assert frames == set(sch.FRAMES) and len(frames) == 7
    assert {record["schema"] for record in FILE["accepted"]} == set(sch.SCHEMAS) - {"json"}
    texts = FILE["accepted_texts"] + FILE["refused_texts"]
    assert {record["schema"] for record in texts} == {"json", "frame", "transaction", "genesis"}
    # Every rule refuses at least one vector.
    shown = {record["rule"] for record in FILE["refused"] + FILE["refused_texts"]}
    assert shown == set(sch.RULES)
    # Most accepted objects ask for their mutations; the ones that do not are the large ones and the variants.
    assert sum("mutations" in record for record in FILE["accepted"]) == 48


# ---------------------------------------------------------------------------
# The profile: what an accepted object gives
# ---------------------------------------------------------------------------

def test_four_vectors_are_objects_of_the_profile_and_give_back_its_digests(read):
    """The header is one of them once its `draw_salt`, which the note does
    not name, is taken out."""
    objects = read["objects"]
    transfer = objects["transfer"]
    assert json.loads(sch.signed_transaction(transfer)) == FROZEN["kern.tx"]["object"]
    assert sch.signed_transaction(transfer).hex() == FROZEN["kern.tx"]["encoding"]
    assert by_name("transfer")["id"] == FROZEN["kern.tx"]["digest"]
    assert by_name("transfer")["signed"] == sch.signed_transaction(transfer).decode("utf-8")
    nine = {name: value for name, value in objects["header"].items() if name != "draw_salt"}
    assert sch.signed_header(nine).hex() == FROZEN["kern.block"]["encoding"]
    assert ref.H("kern.block", NETWORK, sch.signed_header(nine)).hex() == FROZEN["kern.block"]["digest"]
    assert by_name("header")["hash"] == ref.H("kern.block", NETWORK, sch.signed_header(objects["header"])).hex()
    assert by_name("propose_swap")["proposal_id"] == FROZEN["kern.gov.id"]["digest"]
    assert by_name("attest")["attestation_id"] == FROZEN["kern.attestation.id"]["digest"]


def test_what_the_profile_computes_from_each_accepted_object(read):
    for record, value in read["accepted"]:
        assert {k: record[k] for k in sv.derived(record["name"], record["schema"], value, NETWORK)} == \
            sv.derived(record["name"], record["schema"], value, NETWORK), record["name"]
    # An identifier does not depend on the witness; a witness leaf does, and states what the witness holds.
    first, later = read["objects"]["transfer_first"], read["objects"]["transfer"]
    stripped = {k: v for k, v in first.items() if k not in ("public_key", "backup_key")}
    assert sch.transaction_id(NETWORK, first) == sch.transaction_id(NETWORK, stripped)
    assert sch.witness_leaf(NETWORK, first) != sch.witness_leaf(NETWORK, stripped)
    assert sch.transaction_size(first) - sch.transaction_size(stripped) == \
        len(',"public_key":""') + 2737 + len(',"backup_key":""') + 69
    assert set(first) - set(later) == {"public_key", "backup_key"}
    # The two keys go together: one without the other is no transaction, and the leaf holds both, in that order.
    for name in ("public_key", "backup_key"):
        assert sch.verdict("transaction", {k: v for k, v in first.items() if k != name}, NETWORK) == "inconsistent"
    assert sch.witness_leaf(NETWORK, first) == ref.H(
        "kern.witness", NETWORK, sch.transaction_id(NETWORK, first) + bytes([1])
        + ref.key_from_text(first["public_key"]) + ref.backup_key_from_text(first["backup_key"])
        + ref.signature_from_text(first["signature"]))
    rotate = read["objects"]["rotate_key"]
    assert set(rotate["params"]) == {"new_public_key", "new_backup_key"}
    flags = lambda tx: ("public_key" in tx) | 2 * ("second_signature" in tx)                 # noqa: E731
    assert [flags(tx) for tx in read["objects"]["block"]["transactions"]] == [1, 0, 2] and flags(rotate) == 2
    # The three sizes the document quotes.
    assert (by_name("transfer")["bytes"], by_name("transfer_first")["bytes"], by_name("rotate_key")["bytes"]) == \
        (4843, 7681, 12178)
    for size in ("4,843", "7,681", "12,178"):
        assert size in SECTION


def test_what_a_validator_signs_names_its_kind_and_never_its_signature(read):
    for name, context in (("preendorse", "kern.preendorse"), ("endorse", "kern.endorse"), ("propose", "kern.propose"),
                          ("propose_again", "kern.propose")):
        record = by_name(name)
        assert record["context"] == context and context in ref.PURPOSES
        signed = json.loads(record["signed"])
        assert "signature" not in signed and signed["kind"] == context.split(".")[1]
        assert ("valid_round" in signed) == (name == "propose_again")
    header = json.loads(by_name("header")["signed"])
    assert sorted(header) == sorted(sch.HEADER_FIELDS) and len(header) == 10


# ---------------------------------------------------------------------------
# The limits: each is reached by an accepted object and passed by a refused one
# ---------------------------------------------------------------------------

def _refused(why: str) -> dict:
    return next(record for record in FILE["refused"] + FILE["refused_texts"] if record["why"].startswith(why))


def _text(why: str) -> dict:
    return next(record for record in FILE["accepted_texts"] + FILE["refused_texts"] if record["why"].startswith(why))


def test_every_limit_is_reached_and_passed(read):
    limit, objects = sch.LIMITS, read["objects"]
    assert sch.nesting(objects["attest_deepest"]) == limit["transaction_nesting"] == 32
    assert _refused("a claim that takes the transaction to 33 levels")["rule"] == "too_deep"
    assert _text("64 arrays, one inside the other")["bytes"] == 2 * limit["json_nesting"] + 1
    assert _text("65 arrays, one inside the other")["rule"] == "too_deep"
    assert by_name("frame_blocks_largest")["bytes"] == limit["frame_bytes"]
    assert _refused("the same frame with one more digit in a round")["bytes"] == limit["frame_bytes"] + 1
    for name, what in (("frame_bytes", "a frame"), ("transaction_bytes", "the body of a request")):
        assert _text(f"{what} of {limit[name]:,} spaces")["rule"] == "not_canonical"
        assert _text(f"{what} of {limit[name] + 1:,} spaces")["rule"] == "too_long"
    assert by_name("transaction_largest")["bytes"] == limit["transaction_bytes"]
    assert _refused("a transaction of 131,073 bytes")["bytes"] == limit["transaction_bytes"] + 1
    sizes = [sch.transaction_size(tx) for tx in objects["block_largest"]["transactions"]]
    assert sizes == [limit["transaction_bytes"]] * 64 and sum(sizes) == limit["block_bytes"]
    assert _refused("one more transaction")["rule"] == "too_long"
    assert len(objects["certificate_1024"]["signatures"]) == limit["certificate_signatures"]
    assert _refused("a certificate of 1,025 signatures")["rule"] == "out_of_range"
    assert len(objects["originate_longest_code"]["code"]) == limit["code_bytes"]
    assert _refused("a code of 65,537 bytes")["rule"] == "bad_text"
    assert len(objects["call_values"]["params"]["long"]) == limit["value_bytes"]
    assert _refused("a field that holds a text of 4,097 bytes")["rule"] == "bad_text"
    assert len(objects["call_256_fields"]["params"]) == limit["contract_fields"]
    assert _refused("257 fields")["rule"] == "out_of_range"
    assert len(ref.canonical_json(objects["attest_largest_claim"]["params"]["claim"])) == limit["claim_bytes"]
    assert _refused("a claim of 16,385 bytes")["rule"] == "too_long"
    assert len(objects["propose_treasury_64"]["params"]["payload"]["recipients"]) == limit["recipients"]
    assert _refused("65 recipients")["rule"] == "out_of_range"
    assert sum(r["amount"] for r in objects["propose_treasury_total"]["params"]["payload"]["recipients"]) == sch.INT_MAX
    assert _refused("amounts that add up to 2^63")["rule"] == "out_of_range"
    waiting = collections.Counter(slash["validator"] for slash in objects["state_waiting"]["pending_slashes"])
    assert max(waiting.values()) == limit["pending_slashes_per_validator"] and len(waiting) == 2
    assert _refused("65 pending slashes of one validator")["rule"] == "inconsistent"


def test_both_ends_of_every_range_are_reached(read):
    """A block that holds a transaction outside its schema is invalid, so a
    client that refused what another accepts would split the chain as
    surely as one that accepted too much. For every range of the document
    the vectors hold an accepted object at each end."""
    objects, top = read["objects"], sch.INT_MAX
    low, high = objects["transfer_lowest"], objects["transfer_highest"]
    assert [(low[name], high[name]) for name in ("nonce", "fee", "gas_limit", "amount")] == [(0, top)] * 4
    assert (len(low["chain_id"]), len(high["chain_id"])) == (1, 64) and set("k0-9") == set(high["chain_id"])
    low, high = objects["header_lowest"], objects["header_highest"]
    assert [(low[name], high[name]) for name in ("level", "payload_round", "timestamp")] == \
        [(0, top), (0, sch.ROUND_MAX), (0, top)]
    votes = objects["slash_consensus_equivocation_ends"]["params"]
    assert [(votes[m]["level"], votes[m]["round"]) for m in ("msg_a", "msg_b")] == [(0, 0), (top, sch.ROUND_MAX)]
    assert (objects["propose_highest_round"]["round"], objects["propose"]["round"]) == (sch.ROUND_MAX, 0)
    one = objects["certificate_one"]
    assert (one["level"], one["round"], len(one["signatures"])) == (top, sch.ROUND_MAX, 1)
    assert (objects["frame_hello_genesis"]["level"], objects["frame_hello_highest"]["level"]) == (0, top)
    asked = [objects[name] for name in ("frame_get_one_block", "frame_get_last_block")]
    assert [(frame["from"], frame["to"]) for frame in asked] == [(1, 1), (top, top)]
    # Names: one character and 64, with every kind of character a name may have.
    names = objects["call_longest_names"]
    (parameter,) = names["params"]
    assert (len(names["entry"]), len(parameter), names["entry"][0]) == (64, 64, "_")
    assert objects["call_256_fields"]["entry"] == "f"
    assert {len(name) for name in objects["originate_256_fields"]["initial_storage"]} == {64}
    for holder in (objects["call_values"]["params"], objects["originate_values"]["initial_storage"]):
        assert (holder["low"], holder["high"], holder["open"], holder["shut"], holder["empty"]) == \
            (sch.INT_MIN, top, True, False, "")
        assert len(holder["long"]) == sch.LIMITS["value_bytes"] and not holder["note"].isascii()
    assert (objects["call"]["amount"], objects["call_values"]["amount"]) == (0, top)
    assert (objects["originate_one_byte"]["code"], objects["originate_no_storage"]["initial_storage"]) == ("x", {})
    # An attestation: both ends of its bond, of its names and of its claim.
    largest, smallest = objects["attest_largest_claim"], objects["attest_smallest"]
    assert (smallest["amount"], largest["amount"]) == (0, top)
    assert len(largest["params"]["schema_id"]) == 128 and set("Az09._-") <= set(largest["params"]["schema_id"])
    assert len(largest["params"]["subject"]) == 256 and set(largest["params"]["subject"]) == {" ", "~"}
    assert smallest["params"] == {"schema_id": "s", "subject": " ", "claim": {}}
    assert (objects["delegate_stake"]["amount"], objects["delegate_stake_highest"]["amount"]) == (1, top)
    # Governance: every parameter, both tracks, the three votes, one recipient and 64, a memo of one byte and of 256.
    lowest, highest = (objects[f"propose_parameters_{end}"]["params"] for end in ("low", "high"))
    for name, type_, _ in sch.PARAMETERS.fields:
        if isinstance(type_, sch.Int):
            assert (lowest["payload"]["params"][name], highest["payload"]["params"][name]) == (type_.low, type_.high)
    assert (lowest["payload"]["params"]["fee_floor_enabled"], highest["payload"]["params"]["fee_floor_enabled"]) == \
        (False, True)
    assert (lowest["salt"], highest["salt"]) == (0, top)
    treasury = {name: objects[name]["params"] for name in ("propose_treasury_one", "propose_treasury_total",
                                                           "propose_treasury_64")}
    assert (treasury["propose_treasury_one"]["salt"], treasury["propose_treasury_total"]["salt"]) == (0, top)
    assert [len(treasury[name]["payload"]["recipients"]) for name in treasury] == [1, 2, 64]
    assert treasury["propose_treasury_one"]["payload"]["recipients"][0]["amount"] == top
    assert objects["propose_treasury"]["params"]["payload"]["recipients"][1]["amount"] == 1
    memos = [treasury[name]["payload"]["memo"] for name in ("propose_treasury_total", "propose_treasury_64")]
    assert [len(memo) for memo in memos] == [1, 256]
    cast = [objects[name]["params"] for name in ("governance_vote", "governance_vote_no", "governance_vote_abstain")]
    assert {vote["vote"] for vote in cast} == {"yes", "no", "abstain"}
    assert {vote["track"] for vote in cast} == {"protocol", "treasury"}
    assert {objects[name]["params"]["payload"]["to"] for name in ("propose_swap", "propose_swap_and_parameter")} == \
        {"json", "trie"}
    assert "for every range an object at each of its ends" in PARTS["9.11 Vectors"]


def test_a_block_and_its_certificate_always_fit_in_a_frame(read):
    """The heaviest frame that carries one block: the largest block,
    proposed again a second time, with a proof of as many signatures as a
    certificate can hold, which sign the valid round of the first time."""
    limit, frame = sch.LIMITS, read["objects"]["frame_proposal_largest"]
    again = read["objects"]["frame_proposal_largest_again"]
    for one in (frame, again):
        assert sum(sch.transaction_size(tx) for tx in one["block"]["transactions"]) == limit["block_bytes"]
        assert len(one["proof"]["signatures"]) == limit["certificate_signatures"]
    assert "valid_round" in again["proof"] and "valid_round" not in frame["proof"]
    assert by_name("frame_proposal_largest")["bytes"] == 13_147_252
    assert by_name("frame_proposal_largest_again")["bytes"] == 13_147_268 < limit["frame_bytes"]
    assert max(record["bytes"] for record in FILE["accepted"]
               if record["name"].startswith("frame_proposal")) == 13_147_268
    assert "13,147,268 bytes" in SECTION and "13,147,252" not in SECTION
    # Only a reply that carries several blocks reaches the bound of a frame.
    assert by_name("frame_blocks_largest")["object"]["kind"] == "blocks"
    assert "Only a `blocks` frame can reach the bound" in SECTION
    # A smaller transaction adds a comma to a block for less than its own size, and no transaction is
    # smaller than one signature: the bound on the sizes bounds the block.
    smallest = sch.transaction_size(read["objects"]["undelegate_stake"])
    assert smallest > 4556 and limit["block_bytes"] // smallest < 2000
    # The same block with a certificate, as a `block` frame carries it, is lighter than the proposal.
    final = {"kind": "block", "block": frame["block"], "certificate": {**frame["proof"], "kind": "endorse"}}
    assert len(ref.canonical_json(final)) < by_name("frame_proposal_largest")["bytes"]
    # Two of them do not fit, and the frame is refused on its size before anything else is looked at.
    assert _refused("the two largest blocks in one frame")["bytes"] > limit["frame_bytes"]
    assert sch.verdict("frame", {"kind": "blocks", "blocks": "x" * limit["frame_bytes"]}, NETWORK) == "too_long"
    # The smallest block that a network can allow holds the largest transaction.
    low, high = sch.PARAMETERS.fields[-1][1].low, sch.PARAMETERS.fields[-1][1].high
    assert sch.PARAMETERS.fields[-1][0] == "max_block_bytes"
    assert (low, high) == (limit["transaction_bytes"], limit["block_bytes"])


# ---------------------------------------------------------------------------
# Reception
# ---------------------------------------------------------------------------

def test_a_text_is_measured_before_it_is_decoded():
    deep = b"[" * 65 + b"]" * 65
    with pytest.raises(sch.Refused) as refusal:
        sch.receive("json", deep + b" ", NETWORK)                 # too deep and not canonical: the nesting answers
    assert refusal.value.rule == "too_deep"
    with pytest.raises(sch.Refused) as refusal:
        sch.receive("json", b"[" * 64 + b"]" * 64 + b" ", NETWORK)
    assert refusal.value.rule == "not_canonical"
    with pytest.raises(sch.Refused) as refusal:
        sch.receive("frame", b" " * (sch.LIMITS["frame_bytes"] + 1), NETWORK)
    assert refusal.value.rule == "too_long"
    # The body of a request is one transaction: it is no longer than the largest one.
    with pytest.raises(sch.Refused) as refusal:
        sch.receive("transaction", b" " * (sch.LIMITS["transaction_bytes"] + 1), NETWORK)
    assert refusal.value.rule == "too_long"
    with pytest.raises(sch.Refused) as refusal:
        sch.receive("transaction", b" " * sch.LIMITS["transaction_bytes"], NETWORK)
    assert refusal.value.rule == "not_canonical"


def test_the_nesting_of_a_text_is_the_one_the_node_already_measures():
    """kern.nesting reads the bytes the same way since the correction of
    November 2026: the schemas make its two numbers rules, they do not
    change the measure."""
    from kern import nesting, schemas

    assert (nesting.MAX_JSON_DEPTH, schemas.LIMITS["transaction_nesting"]) == (
        sch.LIMITS["json_nesting"], sch.LIMITS["transaction_nesting"])
    rng = random.Random(1311)

    def text() -> str:                                      # what the measure must not count
        return "".join(rng.choice('[]{}"\\a: ,\n') for _ in range(rng.randrange(0, 12)))

    def value(depth: int):
        kind = rng.randrange(6 if depth < 6 else 4)
        if kind == 0:
            return rng.randrange(-10, 10**6)
        if kind == 1:
            return rng.random() < 0.5
        if kind in (2, 3):
            return text()
        if kind == 4:
            return [value(depth + 1) for _ in range(rng.randrange(0, 4))]
        return {text() + str(i): value(depth + 1) for i in range(rng.randrange(0, 4))}

    deepest = 0
    for _ in range(2000):
        sample = value(0)
        encoding = ref.canonical_json(sample)
        measured = sch.json_nesting(encoding)
        assert measured == sch.nesting(sample) == nesting.json_depth(encoding), encoding
        assert nesting.nests_beyond(sample, measured) is False
        assert measured == 0 or nesting.nests_beyond(sample, measured - 1) is True
        deepest = max(deepest, measured)
    assert deepest >= 5


def test_an_address_is_read_back_from_its_text_and_only_on_its_network():
    rng = random.Random(75)
    other = bytes(range(0xC0, 0xE0))
    for _ in range(200):
        digest = rng.randbytes(48)
        text = ref.address_from_hash(NETWORK, digest)
        assert sch.address_hash(NETWORK, text) == digest
        with pytest.raises(ValueError):
            sch.address_hash(other, text)
        position = rng.randrange(75)
        changed = text[:position] + rng.choice([c for c in ref._B58 if c != text[position]]) + text[position + 1:]
        with pytest.raises(ValueError):
            sch.address_hash(NETWORK, changed)
    assert sch.address_hash(NETWORK, PROFILE["address"]["address"]).hex() == PROFILE["address"]["hash"]
    with pytest.raises(ValueError):
        sch.address_hash(NETWORK, PROFILE["address"]["address_other_network"])
    for text in ("", "kn1", PROFILE["address"]["address"] + "1", "1" * 75, "z" * 75, 75, None):
        with pytest.raises(ValueError):
            sch.address_hash(NETWORK, text)


def test_true_is_not_an_integer_and_one_is_not_a_boolean():
    """In Python `True` is an integer. In a schema it is not."""
    transfer = sv.Vectors(NETWORK).expand(by_name("transfer")["object"])
    for field in ("nonce", "fee", "gas_limit", "amount"):
        assert sch.verdict("transaction", {**transfer, field: True}, NETWORK) == "wrong_type"
    assert sch.verdict("header", {"version": True}, NETWORK) == "wrong_type"
    with pytest.raises(sch.Refused) as refusal:
        sch.PARAMETERS.check({"fee_floor_enabled": 1}, sch.Context(NETWORK), "")
    assert refusal.value.rule == "wrong_type"
    sch.VALUE.check(True, sch.Context(NETWORK), "")                        # a contract holds booleans
    sch.VALUE.check(1, sch.Context(NETWORK), "")


def test_an_integer_outside_64_bits_is_refused_even_when_no_text_carried_it():
    """Canonical JSON has no such integer, so no vector of the file can
    hold one. The schemas refuse it all the same when they are given an
    object directly."""
    call = sv.Vectors(NETWORK).expand(by_name("call_values")["object"])
    assert (call["params"]["low"], call["params"]["high"]) == (sch.INT_MIN, sch.INT_MAX)
    for beyond in (sch.INT_MAX + 1, sch.INT_MIN - 1):
        assert sch.verdict("transaction", {**call, "params": {"n": beyond}}, NETWORK) == "out_of_range"
        assert sch.verdict("transaction", {**call, "amount": beyond}, NETWORK) == "out_of_range"
    assert sch.verdict("vote", {**sv.Vectors(NETWORK).expand(by_name("endorse")["object"]),
                                "round": sch.ROUND_MAX + 1}, NETWORK) == "out_of_range"


# ---------------------------------------------------------------------------
# The document
# ---------------------------------------------------------------------------

def _parts() -> dict[str, str]:
    """The text under each heading of section 9, down to the next heading."""
    parts, name = {}, None
    for line in SECTION.splitlines():
        heading = re.match(r"#{2,4} (.+)", line)
        if heading:
            name = heading.group(1)
            assert name not in parts, f"two headings named {name}"
            parts[name] = ""
        elif name is not None:
            parts[name] += line + "\n"
    return parts


def _table(text: str) -> list[tuple[str, ...]]:
    """The rows of the first table of a text, without its two heading lines."""
    lines = []
    for line in text.splitlines():
        if line.startswith("|"):
            lines.append(line)
        elif lines:
            break
    assert len(lines) >= 3 and set(lines[1]) <= set("|-"), text[:80]
    return [tuple(cell.strip() for cell in line.strip().strip("|").split("|")) for line in lines[2:]]


PARTS = _parts()


def test_the_page_says_of_a_key_and_of_a_signature_what_the_note_decides():
    """Sentences of the page that follow the note: the rule a key passes
    when it is recorded, how long the text of a signature is, what the
    witness leaf is read with, and the wait of a backup key, which is the
    constant of the state and no number of the page."""
    from kern import keys

    assert "does not check that a key passes rule 1 of section 2.6 of the note" in DOCUMENT
    assert "rule 2 of section 2.5" not in DOCUMENT
    lengths = f"{keys.SIGNATURE_TEXT_MIN_CHARACTERS:,} to {keys.SIGNATURE_TEXT_MAX_CHARACTERS:,}"
    assert f"| 98, 64 or 32, and 36 characters | {lengths}, 96 and 75 characters |" in DOCUMENT
    assert "the witness leaf is read with the lengths of schemes 1, 2 and 3" in DOCUMENT and "has fixed lengths" not in DOCUMENT
    assert DOCUMENT.count("1,209,600") == 1 and "The value of the note is 1,209,600" in DOCUMENT
    assert DOCUMENT.count("`backup_key_delay_blocks`") >= 5


def test_the_level_of_an_entry_is_the_level_from_which_its_public_key_is_current():
    """`from` is the level from which the public key of an entry is
    current. Its backup key is current from that level when the entry is
    the first of its address, and `backup_key_delay_blocks` levels later
    when a rotation records it (section 9.14). The table of the page and
    the sentence of the vectors of the note give `from` to the public
    key, and say of no entry that both its keys are current from it."""
    (row,) = [row for row in _table(PARTS["Key entry"]) if row[0] == "`from`"]
    assert row == ("`from`", "`level`", "required", "The level from which the public key is current")
    assert ("`from` is the level from which the public key of the pair is current: the backup key of a pair that a "
            "rotation records is current later (section 6.4).") in PROFILE["state_registry_rule"]


def test_the_section_says_what_it_is():
    opening = SECTION.split("\n### ", 1)[0]
    assert "> **Status.** Draft for review, in three chapters: what is signed and what travels, what is kept, "\
        "and what is hashed outside blocks." in opening
    assert "Structure version 1 migrates nothing." in opening
    # What is written is said, and no more: one module holds the schemas of the first and the third chapters,
    # two others the state and its regimes, a fourth one what a block does to it, and the node runs on them
    # (tests/test_crypto_inventory.py).
    assert "The node runs on this structure version, and no network beyond the devnet does." in opening
    assert "The schemas of the first and the third chapters are written in `kern/schemas.py`, the state, its "\
        "accounts, the key registry and the genesis (sections 9.12 to 9.15) in `kern/state.py`, with the regimes "\
        "and the schemes in `kern/continuity.py`, and what a block "\
        "does to the state (sections 9.16 to 9.18), with the rules on the moment of a block (section 9.7), in "\
        "`kern/transition.py` ([cryptographic inventory](cryptographic-inventory.md), section 1.7)." in opening
    assert "The objects of the third chapter are outside blocks: libraries build them, and no block holds one. "\
        "The objects and the blocks of an emergency (sections 9.24 to 9.36) are written in `kern/emergency.py` and "\
        "`kern/transition.py`, and no node of this version conducts an emergency: it declares none, builds no block "\
        "of one, and has no frame that carries one." in opening
    assert "Nothing in this section is implemented." not in opening
    assert "Structure version 1 is not version 1.0 of the software." in opening
    assert "hybrid-signatures.md" in opening
    # The first sections name the formats, and say where they are given in full.
    for heading in ("### 2.1 Transaction format", "### 2.3 Block format", "### 2.7 Signature scheme"):
        assert heading in DOCUMENT
    frozen = DOCUMENT[DOCUMENT.index("## 2. Frozen surfaces"):DOCUMENT.index("### 2.1 ")]
    assert "section 9 gives them in full, field by field, and is the reference" in frozen
    # The node does not use the references.
    for module in sorted((ROOT / "kern").rglob("*.py")):
        source = module.read_text(encoding="utf-8")
        assert "schema_reference" not in source and "schema_vectors" not in source, module


def test_every_table_of_the_document_is_the_table_of_the_reference():
    tables = sch.tables()
    assert len(tables) == 59
    for name, rows in tables.items():
        assert name in PARTS, f"no heading {name!r} in the document"
        written = _table(PARTS[name])
        assert len(written) == len(rows), name
        for row, expected in zip(written, rows):
            assert row[:len(expected)] == expected, (name, row)
            assert len(row) == len(expected) or row[len(expected)], (name, row)   # a meaning, where there is a column
    # And the document has no other table that states a schema: each table stands under a heading of the reference,
    # the table of nesting and the table of differences excepted, and those of the chapter of an emergency
    # (sections 9.24 to 9.33), which tests/test_emergency_vectors.py holds to kern.emergency.
    with_a_table = {name for name, text in PARTS.items() if "\n|---" in "\n" + text}
    of_an_emergency = set(re.findall(r"^#{3,4} (.+)$", SECTION[SECTION.index("\n### 9.24 "):], re.M))
    others = {"Nesting", "9.9 What changes from the formats of the devnet"}
    assert with_a_table - of_an_emergency == set(tables) | others
    assert not of_an_emergency & set(tables)


def test_every_rule_of_the_reference_is_a_sentence_of_the_document():
    rules = sch.rules()
    # Of the 220, six of them are on the regimes, the schemes and the exit of a state (section 9.12), one ties the
    # record of an emergency to its table of backup keys (section 9.31), two tie the objects of an emergency to the
    # block that carries them (section 9.7), one gives a genesis its record of an emergency (section 9.15), one a key
    # of scheme 1 its backup key (section 9.14).
    assert sum(len(sentences) for sentences in rules.values()) == 220
    for name, sentences in rules.items():
        listed = [line[2:] for line in PARTS[name].splitlines() if line.startswith("- ")]
        assert listed[:len(sentences)] == sentences, name
    # No table of the document is followed by a rule the reference does not have.
    for name in sch.tables():
        if name in ("Types", "Limits", "Fields by kind"):
            continue                                                       # their lists are notes, not rules
        bullets = [line for line in PARTS[name].splitlines() if line.startswith("- ")]
        assert len(bullets) == len(rules.get(name, [])), name


def test_the_table_of_nesting_is_computed_from_the_schemas():
    assert _table(PARTS["Nesting"]) == sch.depths()
    assert sch.TRANSACTION.depth() == sch.LIMITS["transaction_nesting"]
    assert sch.FRAME.depth() == 37 < sch.LIMITS["json_nesting"]
    assert max(sch.TRANSACTION.variants[kind].depth() for kind in sch.KINDS if kind != "attest") == 5
    assert "Only a claim can take a transaction beyond 5 levels" in PARTS["Nesting"]
    assert "adds five levels around a transaction" in PARTS["Nesting"]


def test_the_document_names_every_kind_every_frame_and_every_limit():
    for kind in sch.KINDS:
        assert f"| `{kind}` |" in PARTS["Fields by kind"]
    for kind in sch.FRAMES:
        assert f"Frame `{kind}`" in PARTS
    for name, value in sch.LIMITS.items():
        assert f"| `{name}` | {value:,} |" in PARTS["Limits"]
    # What the node writes today is named where it changes, so that a reader of sections 2.1 to 2.7 finds it.
    differences = PARTS["9.9 What changes from the formats of the devnet"]
    assert len(_table(differences)) == 74
    assert "`release_payment` and `cancel_payment`, two of the fifteen kinds of transactions" in differences
    for gone in ("`commits`", "`endorsements`", "`cert_round`", "`null`", "`valid_round`", "`_current_level`",
                 "`issuance_params`", "`fee_params`", "`withdrawn`", "`equivocations`"):
        assert gone in differences
    for row in _table(differences):
        assert len(row) == 4 and all(row), row


def test_the_document_and_the_ci_name_the_command_that_runs_the_go_program():
    command = "go run profile_check.go -schemas schemas.json"
    assert command in PARTS["9.11 Vectors"]
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert f"run: {command}" in workflow
    program = (sv.FILE.parent / "profile_check.go").read_text(encoding="utf-8")
    assert 'os.Args[1] == "-schemas"' in program and "go run profile_check.go -schemas schemas.json" in program
    # The release guide says what the command prints: one line for each chapter of vectors.
    printed = re.findall(r'fmt\.Printf\("([a-z ]+): [^"]*, as the Python reference\\n"', program.split("func checkSchemas(")[1])
    assert printed == ["schemas", "what is kept", "the arithmetic of a block", "what each kind of transaction does",
                       "what is hashed outside blocks"]
    guide = (ROOT / "docs" / "release-tagging.md").read_text(encoding="utf-8")
    assert f"(cd tests/vectors/kern && {command})\n# Expected: five lines, each ending with \"as the Python reference\"\n" in guide
    # The Go program has the limits of the reference, written out on its side.
    for name, value in sch.LIMITS.items():
        assert re.search(rf"=\s*{value}\b", program), name


# ---------------------------------------------------------------------------
# Chapter 2: what is kept
# ---------------------------------------------------------------------------

KEPT = ("state", "account", "genesis")
OUTSIDE = ("rollup batch", "inclusion request", "Mini-EVM state", "verifier key")


def _kept(read, schema: str) -> dict:
    """The accepted objects of a schema of chapter 2, by name."""
    return {record["name"]: value for record, value in read["accepted"] if record["schema"] == schema}


def test_the_root_of_a_state_is_the_one_of_the_note(read):
    """Section 4.6 of the note, written out a second time: with `json`
    the state is hashed as it is; with `trie` the three tables keyed by
    address leave the object, and one hash stands for them."""
    states = _kept(read, "state")
    assert len(states) == 61
    for name, state in states.items():
        record = by_name(name)
        assert record["accounts_root"] == ref.accounts_root(NETWORK, state).hex(), name
        hashed = dict(state)
        if state["state_root_function"] == "trie":
            for table in ("balances", "nonces", "contracts"):
                del hashed[table]
            hashed["accounts_root"] = record["accounts_root"]
        assert "accounts_root" not in state and len(hashed) == (25 if state["state_root_function"] == "trie" else 27)
        assert record["state_root"] == ref.H("kern.state", NETWORK, ref.canonical_json(hashed)).hex(), name
    # One state under the two functions: the same accounts, and two roots.
    for one, other in (("state_first", "state_first_trie"), ("state_full_json", "state_full")):
        assert {**states[one], "state_root_function": "trie"} == states[other]
        assert by_name(one)["accounts_root"] == by_name(other)["accounts_root"]
        assert by_name(one)["state_root"] != by_name(other)["state_root"]
    # The examples of the note fix the two computations and are not states of this schema.
    for example in PROFILE["state"]:
        assert sch.verdict("state", example["state"], NETWORK) != "accepted"
        assert ref.state_root(NETWORK, example["state"]).hex() == example["root"]
    assert len(PROFILE["state"]) == 9 and {len(example["state"]) for example in PROFILE["state"]} == {6, 7}
    assert any(0 in example["state"]["balances"].values() for example in PROFILE["state"])
    # Their key registry has the shape of the schema: for an address, a list of keys, each with its level.
    registries = [example["state"]["keys"] for example in PROFILE["state"] if "keys" in example["state"]]
    assert len(registries) == 6
    for registry in registries:
        sch.STATE.fields[9][1].check(registry, sch.Context(NETWORK), "")
    assert sch.STATE.fields[9][0] == "keys"
    assert "one of which writes a balance of 0" in PARTS["Account"]


def test_the_accounts_of_a_state_are_what_the_trie_holds(read):
    full, accounts = read["objects"]["state_full"], by_name("state_full")["accounts"]
    assert set(accounts) == set(full["balances"]) | set(full["nonces"]) | set(full["contracts"]) and len(accounts) == 11
    assert [name for name in FILE["accepted"] if "accounts" in name] == [by_name("state_full")]
    for address, account in accounts.items():
        assert sch.verdict("account", account, NETWORK) == "accepted", address
        assert account["balance"] == full["balances"].get(address, 0), address
        assert account["nonce"] == full["nonces"].get(address, 0), address
        assert ("code_hash" in account) == ("storage_root" in account) == (address in full["contracts"])
    (address, contract), = full["contracts"].items()
    assert accounts[address]["code_hash"] == ref.H("kern.code", NETWORK, contract["code"].encode("utf-8")).hex()
    storage = ref.canonical_json(contract["storage"])
    assert accounts[address]["storage_root"] == ref.H("kern.storage", NETWORK, storage).hex()
    # An address with nothing but a balance, one with nothing but a nonce, and a validator that has a key and
    # no account at all: everything it has is staked, and it has sent nothing.
    assert {"balance": 1, "nonce": 0} in accounts.values()
    assert any(account["balance"] == 0 and account["nonce"] > 0 for account in accounts.values())
    idle = [validator["address"] for validator in full["validators"] if validator["address"] not in accounts]
    assert len(idle) == 1 and idle[0] in full["keys"]
    assert "An address can have a key and no account" in PARTS["Account"]


def test_every_rule_of_chapter_2_is_broken_alone_by_a_refused_object(read):
    """A refused state names the sentence it breaks. Without that one
    sentence the reference accepts it: it breaks no other rule, so it is
    refused for the reason it gives."""
    sentences = [sentence for obj in sch.CHAPTER_2 for sentence, _ in obj.rules]
    assert len(sentences) == 64 and len(set(sentences)) == 63          # two tables share the sentence on tranches
    broken: collections.Counter = collections.Counter()
    for record, schema, value in read["refused"]:
        if schema in OUTSIDE:
            continue                                                       # chapter 3 has a test of its own
        if schema not in KEPT or record["rule"] != "inconsistent":
            assert "breaks" not in record, record["why"]
            continue
        assert record["breaks"] in sentences, record["why"]
        assert sch.verdict(schema, value, NETWORK) == "inconsistent"
        with sv.without(record["breaks"]):
            assert sch.verdict(schema, value, NETWORK) == "accepted", record["why"]
        broken[record["breaks"]] += 1
    assert set(broken) == set(sentences) and sum(broken.values()) == 219     # 3 for the record of a genesis
    assert min(broken.values()) >= 1 and broken[sv.the_rule("Nothing happened after `level`")] == 11
    # `without` has put every rule back.
    assert [sentence for obj in sch.CHAPTER_2 for sentence, _ in obj.rules] == sentences
    # The sentence two tables share is broken in each of them.
    shared = sv.the_rule("whose levels grow")
    where = [path for record in FILE["refused"] if record.get("breaks") == shared for path in record["set"]]
    assert any(path.startswith("delegations.") for path in where)
    assert any(path.startswith("delegation_unbonding.") for path in where)
    # And every sentence is a sentence of the document, under the table of its object.
    for obj in sch.CHAPTER_2:
        for sentence, _ in obj.rules:
            assert f"- {sentence}\n" in PARTS[sch.heading(obj)], sentence


def test_a_state_is_refused_for_its_form_before_its_rules(read):
    refused = collections.Counter(record["rule"] for record, schema, _ in read["refused"] if schema in KEPT)
    assert refused == {"inconsistent": 219, "out_of_range": 28, "unknown_field": 10, "bad_text": 8, "missing_field": 15,
                       "bad_address": 5, "wrong_type": 2, "bad_key": 1}
    # The names of today are not names of structure version 1.
    for why in ("the level under its name of today", "the parameters of the issuance under their name of today",
                "an index that can be computed again", "a validator with its key", "a proposal with its history"):
        assert _refused(why)["rule"] == "unknown_field"
    assert _refused("a phase of the devnet")["rule"] == "bad_text"
    # No zero is written, and nothing has a default.
    for why in ("a balance of 0 written out", "a nonce of 0 written out"):
        assert _refused(why)["rule"] == "out_of_range"
    assert _refused("a parameter without a value")["rule"] == _refused("no treasury")["rule"] == "missing_field"
    for name, _, presence in sch.STATE.fields + sch.STATE_PARAMETERS.fields + sch.CONSTANTS.fields:
        assert presence == "required", name
    assert [name for name, _, _ in sch.STATE_PARAMETERS.fields] == [name for name, _, _ in sch.PARAMETERS.fields]
    assert [type_ for _, type_, _ in sch.STATE_PARAMETERS.fields] == [type_ for _, type_, _ in sch.PARAMETERS.fields]
    # With its record of an emergency, its regimes and its schemes.
    assert len(sch.STATE.fields) == 27 and len(sch.CONSTANTS.fields) == 27


def test_a_state_reaches_the_ends_of_its_ranges(read):
    objects, top = read["objects"], sch.INT_MAX
    low, high, staked = (objects[name] for name in ("state_lowest", "state_highest", "state_highest_stake"))
    assert (low["level"], high["level"]) == (0, top)
    assert (low["total_supply"], high["total_supply"], staked["total_supply"]) == (1, top, top)
    assert low["balances"] == {} and list(high["balances"].values()) == [top - 13]
    assert list(high["nonces"].values()) == [top]
    assert [entry["from"] for entries in high["keys"].values() for entry in entries] == [0, top]
    assert (low["validators"][0]["stake"], staked["validators"][0]["stake"], staked["consensus_set"][0]["stake"]) == \
        (1, top, top)
    assert (len(low["chain_id"]), len(high["chain_id"])) == (1, 64)
    assert {low["state_root_function"], high["state_root_function"]} == {"json", "trie"}
    floor = ("fee_floor_base", "fee_floor_per_byte")
    # A period of the weights holds an epoch and a wait, and an epoch and a declaration; a delegation stays held for a
    # period of the weights and a window of reports. With the others at the lowest value, a period is of two blocks and
    # a delegation is held for three; with that hold at the highest value, the others share it.
    tied = ("weight_period_blocks", "delegation_unbonding_blocks", "epoch_blocks", "report_window_blocks",
            "backup_key_delay_blocks", "declaration_blocks")
    assert [low["constants"][name] for name in tied] == [2, 3, 1, 1, 1, 1]
    period, held, epoch, window, wait, declared = (high["constants"][name] for name in tied)
    assert held == sch.ROUND_MAX == period + window and period == epoch + wait == epoch + declared
    assert period % epoch == 0
    for fields, member in ((sch.STATE_PARAMETERS.fields, "parameters"), (sch.CONSTANTS.fields, "constants")):
        for name, type_, _ in fields:
            type_ = type_.inner if isinstance(type_, sch.Named) else type_
            ends = (type_.low, type_.high) if isinstance(type_, sch.Int) else (False, True)
            assert (low[member][name], high[member][name]) == ends or name in floor + tied, name
    # The two values of the fee floor cannot both be at the top of their ranges: the floor of the largest
    # transaction is at its cap, and the part per byte at the most the cap lets.
    assert [low["parameters"][name] for name in floor] == [0, 0]
    assert sch.largest_floor(high["parameters"]) == sch.FEE_FLOOR_CAP == 100_000_000
    assert (high["parameters"]["fee_floor_per_byte"] + 1) * sch.LIMITS["transaction_bytes"] > sch.FEE_FLOOR_CAP
    assert high["constants"]["attestation_unbonding_blocks"] == sch.ROUND_MAX
    assert low["constants"]["attestation_unbonding_blocks"] == 0
    slashed = high["consensus_slashes"][0]
    assert (slashed["level"], slashed["round"]) == (top, sch.ROUND_MAX)
    # As many validators as a network can have, and one more.
    assert len(objects["state_1024_validators"]["validators"]) == sch.LIMITS["validators"] == 1024
    assert len(objects["state_1024_validators"]["keys"]) == 1024
    assert _refused("1,025 validators")["rule"] == _refused("a genesis with 1,025 validators")["rule"] == "out_of_range"
    assert (objects["genesis_earliest"]["timestamp"], objects["genesis_1024_validators"]["timestamp"]) == (0, top)
    assert (objects["account_highest"]["balance"], objects["account_highest"]["nonce"]) == (top, top)
    # What the block of the next level does is not done yet, and what the block of this level did is done.
    edge, constants = objects["state_about_to_change"], objects["state_about_to_change"]["constants"]
    revoked = edge["attestations"]["a2" * 48]
    assert revoked["revoked_at"] + constants["attestation_unbonding_blocks"] == edge["level"] + 1
    assert revoked["bond"] > 0
    assert edge["governance"]["protocol"][0]["ended_at"] + constants["report_window_blocks"] == edge["level"] + 1
    assert edge["consensus_slashes"][0]["level"] + constants["report_window_blocks"] == edge["level"] + 1
    # What waits is due at the next level at the earliest, and at the boundary of this level at the latest. A period and
    # a level before the boundary, less the wait, is the last level whose reports were due a period earlier.
    waits, wait = objects["state_waiting"], constants["backup_key_delay_blocks"]
    period = constants["weight_period_blocks"]
    assert waits["constants"] == constants and waits["level"] + 1 == 1500 == 3 * period
    last = 2000
    assert (last - period - wait) < waits["level"] <= last - wait
    assert waits["delegation_unbonding"][0]["release_at"] == waits["level"] + 1
    assert waits["delegation_unbonding"][0]["unbonding_from"] + constants["delegation_unbonding_blocks"] == 1500
    assert sorted({slash["due"] for slash in waits["pending_slashes"]}) == [1500, last]
    assert sorted(holding["ends_at"] for holding in waits["delegations"].values()) == [1500, last]
    for due in (1500, last):                               # the oldest offence that a report due there could find
        assert min(slash["offence"] for slash in waits["pending_slashes"] if slash["due"] == due) == \
            due - period - wait + 1 - constants["report_window_blocks"]
    assert waits["pending_slashes"][-1]["offence"] == waits["level"]
    for why in ("a bond that should have returned at this level", "a proposal that ended 300 levels ago",
                "a slashed vote 300 levels old", "a delegation that should have been released",
                "a delegation that should have stopped weighing", "a slash that should have bitten"):
        assert _refused(why)["rule"] == "inconsistent"
    # What the block of this level did is done, and is not ahead of the state: every level a state records can
    # be the level of the state itself, and one more is refused.
    done, level = objects["state_just_changed"], objects["state_just_changed"]["level"]
    recorded = [tranche["level"] for delegation in done["delegations"].values() for tranche in delegation["tranches"]]
    recorded += [leaving["unbonding_from"] for leaving in done["delegation_unbonding"]]
    recorded += [done["attestations"]["a4" * 48][name] for name in ("issued_at", "revoked_at")]
    recorded += [vote["level"] for vote in done["consensus_slashes"]]
    recorded += [proposal["ended_at"] for proposal in done["governance"]["protocol"] if "ended_at" in proposal]
    recorded += [double["level"] for proposal in done["governance"]["protocol"] for double in proposal["double_votes"]]
    recorded += [done["governance"]["protocol"][3]["submitted_at"]]
    assert recorded.count(level) == 13 and max(recorded) == level
    assert max(entry["from"] for entries in done["keys"].values() for entry in entries) == level + 1
    constants = done["constants"]
    for track in ("protocol", "treasury"):                     # two proposals of a track submitted at one level
        submitted = [proposal["submitted_at"] for proposal in done["governance"][track]]
        assert submitted == sorted(submitted)
    voting = [proposal for proposal in done["governance"]["treasury"] if proposal["phase"] == "voting"]
    assert len(voting) == 2 and {sch.phase_window("treasury", proposal, constants) for proposal in voting} == \
        {(level, level + constants["treasury_vote_blocks"])}
    # A proposal ends with its second vote whether it is activated or rejected, and a validator can have voted
    # two ways in each of its two phases.
    ended = [(proposal["phase"], proposal["ended_at"] - proposal["submitted_at"])
             for proposal in done["governance"]["protocol"][:2]]
    assert ended == [("activated", 400), ("rejected", 400)]
    twice = done["governance"]["protocol"][0]["double_votes"]
    assert [double["phase"] for double in twice] == ["exploration", "adoption"]
    assert twice[0]["voter"] == twice[1]["voter"]
    assert [leaving["unbonding_from"] for leaving in done["delegation_unbonding"]] == [level, level]
    # Slashed votes that differ by one thing only are four offences.
    first = done["consensus_slashes"][0]
    differ = [sum(vote[name] != first[name] for name in first) for vote in done["consensus_slashes"][1:]]
    assert differ == [1, 1, 1, 1] and len({json.dumps(vote, sort_keys=True) for vote in done["consensus_slashes"]}) == 5
    nothing_ahead = sv.the_rule("Nothing happened after `level`")
    ahead = [record for record in FILE["refused"] if record.get("breaks") == nothing_ahead]
    # The record of an emergency keeps its levels in lists of entries: the level of the first one is read there.
    # The next level, or the next boundary for the end of a weight, which is one.
    assert [record["why"] for record in ahead
            if level + 1 not in [entry[0]["level"] if isinstance(entry, list) else entry
                                 for entry in record["set"].values()]] == \
        ["a delegation that ended after the level of the state"]
    assert 1500 in _refused("a delegation that ended after the level")["set"].values() and len(ahead) == 11


def test_the_wait_of_a_backup_key_is_refused_one_level_past_each_end_of_its_range(read):
    """`backup_key_delay_blocks` is a period, 1 to 2^32 - 1 levels. The
    vectors hold it at the lowest value in an accepted state, and in
    another as high as an epoch and a window of reports, each as long as
    it, leave it under the longest time that a delegation is held. One level
    less than the lowest is no wait at all, which is what the wait rules
    out, and one level more than the range is out of it: each is a refused
    vector. A third refused vector has it one level above what a period of
    the weights leaves to it. Three programs refuse them: the reference in this file, `kern.state` in
    tests/test_state.py, and the Go program with tables of its own."""
    wait, objects = "constants.backup_key_delay_blocks", read["objects"]
    ends = [objects[name]["constants"]["backup_key_delay_blocks"] for name in ("state_lowest", "state_highest")]
    assert ends == [1, sch.ROUND_MAX // 3] == [1, 1_431_655_765]
    past = {"a wait of 0 levels for a new backup key: no wait at all": 0,
            "a wait of 2^32 levels for a new backup key": 2**32}
    late = "a period of the weights one level shorter than an epoch and the wait of a backup key"
    assert [record["why"] for record in FILE["refused"] if wait in record.get("set", {})] == [*past, late]
    constants = objects["state_full"]["constants"]
    assert _refused(late)["set"] == {wait: constants["backup_key_delay_blocks"] + 1}
    assert constants["backup_key_delay_blocks"] + constants["epoch_blocks"] == constants["weight_period_blocks"]
    for why, levels in past.items():
        record = _refused(why)
        assert (record["from"], record["set"], record["rule"]) == ("state_full", {wait: levels}, "out_of_range"), why


def _counted_up_to(state: dict) -> int:
    """The level of the youngest tranche that the last snapshot of a state counted: a wait before the last boundary."""
    constants = state["constants"]
    return state["level"] - state["level"] % constants["weight_period_blocks"] - constants["backup_key_delay_blocks"]


def test_a_weight_is_what_the_last_snapshot_counted(read):
    """The stake of a validator, and the tranches of the delegations to it
    that were bonded a wait before the last snapshot. So the weights of a
    state add up to its supply at most, and no sum a client makes over a
    state leaves 64 bits."""
    young = 0
    for name, state in _kept(read, "state").items():
        counted, all_of_it = collections.Counter(), collections.Counter()
        last = _counted_up_to(state)
        for delegation in state["delegations"].values():
            for tranche in delegation["tranches"]:
                all_of_it[delegation["validator"]] += tranche["amount"]
                counted[delegation["validator"]] += tranche["amount"] if tranche["level"] <= last else 0
        young += counted != all_of_it
        for validator, entry in zip(state["validators"], state["consensus_set"]):
            assert entry == {"address": validator["address"],
                             "stake": validator["stake"] + counted[validator["address"]]}, name
        assert sum(entry["stake"] for entry in state["consensus_set"]) <= state["total_supply"] <= sch.INT_MAX
        assert sch.held(state) == state["total_supply"]
    assert young >= 4                                  # states in which something waits before it weighs
    full = read["objects"]["state_full"]
    weights = [entry["stake"] - validator["stake"]
               for validator, entry in zip(full["validators"], full["consensus_set"])]
    assert weights[0] > 0 == weights[1]                # a weight above the stake, with a delegation, and one without
    sentence = sv.the_rule("The weight of a validator in `consensus_set` is")
    assert len([record for record in FILE["refused"] if record.get("breaks") == sentence]) == 6
    for why in ("a weight one above the stake of a validator", "a weight one below",
                "a weight that counts a delegation that is unbonding", "a weight that leaves out a tranche bonded 400",
                "a weight that counts a tranche bonded one level later",
                "a genesis that gives a validator another weight"):
        assert _refused(why)["breaks"] == sentence
    # Nobody signs for the treasury: it has no key in any state, so it is no validator and has sent nothing. It
    # can be the address of a contract. Its guardians sign: each is an account, once, and no validator.
    for name, state in _kept(read, "state").items():
        treasury, listed = state["treasury_address"], [validator["address"] for validator in state["validators"]]
        assert treasury not in state["keys"] and treasury not in state["nonces"], name
        assert treasury not in listed, name
        guardians = state["guardians"]
        assert 3 <= len(guardians) == len(set(guardians)) <= sch.LIMITS["guardians"] == 8, name
        assert not set(guardians) & ({treasury} | set(listed) | set(state["contracts"])), name
    housed = read["objects"]["state_treasury_contract"]
    assert housed["treasury_address"] in housed["contracts"]
    for why in ("the treasury at the address of an account that has a key",
                "the treasury at the address of a validator",
                "a genesis whose treasury is the address of one of its validators"):
        assert _refused(why)["breaks"] == "`treasury_address` is not in `keys`."
    assert "One thing moves what it holds: a treasury proposal that the validators voted and that a guardian " \
        "released." in PARTS["State"]
    assert "The weights of a state add up to `total_supply` at most" in PARTS["Validator"]


def test_a_genesis_is_its_first_state_and_the_block_of_level_0_is_computed_from_it(read):
    files = _kept(read, "genesis")
    assert len(files) == 6
    nothing = ref.merkle_root(NETWORK, []).hex()
    assert nothing == PROFILE["merkle"][0]["root"] and PROFILE["merkle"][0]["items"] == []
    assert [name.strip("`") for name, _ in sch.FIRST_HEADER] == list(sch.HEADER_FIELDS)
    hashes = set()
    for name, genesis in files.items():
        record, state = by_name(name), genesis["state"]
        assert genesis["state"] == read["objects"][record["object"]["state"]["$ref"]]
        assert sch.verdict("state", state, NETWORK) == "accepted" and state["level"] == 0
        assert sorted(set(genesis) - {"holds_value"}) == ["network_id", "scheme", "state", "timestamp", "version"]
        header = json.loads(record["hashed"])
        assert ref.canonical_json(header).decode("utf-8") == record["hashed"]
        assert header == {
            "version": 1, "level": 0, "payload_round": 0, "timestamp": genesis["timestamp"], "parent_hash": "0" * 96,
            "state_root": by_name(record["object"]["state"]["$ref"])["state_root"], "txs_root": nothing,
            "witness_root": nothing, "draw_salt": "0" * 32, "proposer": state["validators"][0]["address"]}
        # The ten fields a header has without its signature, hashed like the header of any block: with a
        # signature they would be a header, and nobody signs the block of level 0.
        assert sch.verdict("header", header, NETWORK) == "missing_field"
        signed = {**header, "signature": sv.Vectors(NETWORK).expand({"$sig": 1})}
        assert sch.verdict("header", signed, NETWORK) == "accepted"
        assert record["block_hash"] == ref.H("kern.block", NETWORK, record["hashed"].encode("utf-8")).hex()
        assert record["block_hash"] == sch.block_hash(NETWORK, header).hex()
        hashes.add(record["block_hash"])
        # Read on the network it names, whatever network the reader had in mind; its state alone is not.
        assert sch.verdict("genesis", genesis, bytes(32)) == "accepted"
        assert sch.verdict("state", state, bytes(32)) == "bad_address"
        assert sch.nesting(genesis) == 5
    assert len(hashes) == 5                             # another state root or another moment, another block
    # A network that holds value says so in its genesis, and not in the block of level 0: the same block.
    said = files["genesis_holds_value"]
    assert said["holds_value"] is True and {**said, "holds_value": False} != files["genesis"]
    assert {name: value for name, value in said.items() if name != "holds_value"} == files["genesis"]
    assert by_name("genesis_holds_value")["block_hash"] == by_name("genesis")["block_hash"]
    assert [name for name, genesis in files.items() if "holds_value" in genesis] == ["genesis_holds_value"]
    assert _refused("a genesis that says `false` of its network")["rule"] == "out_of_range"
    assert _refused("a genesis that says that its network holds value in a text")["rule"] == "wrong_type"
    assert by_name("genesis")["hashed"] != by_name("genesis_trie")["hashed"]
    # The name of the chain is in the first state: the same genesis on a chain of another name has another
    # state root, hence another block of level 0.
    first, renamed = files["genesis"], files["genesis_other_chain"]
    assert renamed["state"]["chain_id"] != first["state"]["chain_id"]
    assert {**renamed, "state": {**renamed["state"], "chain_id": first["state"]["chain_id"]}} == first
    roots = [json.loads(by_name(name)["hashed"])["state_root"] for name in ("genesis", "genesis_other_chain")]
    assert roots[0] != roots[1] == by_name("state_first_other_chain")["state_root"]
    assert by_name("genesis_other_chain")["block_hash"] != by_name("genesis")["block_hash"]
    assert (sch.STATE.depth(), sch.GENESIS.depth()) == (33, 34)
    assert "A genesis holds no attestation, and nests 5 deep." in PARTS["Nesting"]
    # Refused: what the document names.
    assert _refused("a genesis without its moment")["rule"] == "missing_field"
    assert _refused("the same genesis under the identifier of another network")["rule"] == "bad_address"
    for why in ("another structure version", "another signature scheme"):
        assert _refused(why)["rule"] == "out_of_range"
    for why in ("a genesis whose rates of issuance are crossed", "a genesis whose supply is not the sum",
                "a genesis with a validator that has no key", "a first state of level 1",
                "a first state that holds a contract", "a first state that holds a proposal",
                "a first state in which a validator has already sent"):
        assert _refused(why)["rule"] == "inconsistent"
    # Received as a text: no bound on its length, the nesting first, then the encoding, then the schema.
    written = _text("a genesis as a node reads it")
    assert written["bytes"] == by_name("genesis")["bytes"] and "rule" not in written
    assert _text("the same text with a line feed at its end")["rule"] == "not_canonical"
    spaces = _text("16,777,217 spaces: a frame of that length is too long")
    assert spaces["schema"] == "genesis" and spaces["rule"] == "not_canonical"
    assert _text("a frame of 16,777,217 spaces")["rule"] == "too_long"
    assert _text("65 arrays, one inside the other: the nesting of a genesis")["rule"] == "too_deep"
    assert sch.receive("genesis", ref.canonical_json(files["genesis"]), NETWORK) == files["genesis"]


def test_what_a_block_charges(read):
    """Blocks of transfers on a part of a state: what each one leaves, or
    the rule that makes it invalid and the transaction that breaks it."""
    assert len(FILE["charges"]) == 25 and FILE["block_rules"] == sch.BLOCK_RULES
    vectors, invalid = sv.Vectors(NETWORK), collections.Counter()
    for record in FILE["charges"]:
        state, transactions = record["state"], vectors.expand(record["transactions"])
        assert all(sch.verdict("transaction", tx, NETWORK) == "accepted" and tx["kind"] == "transfer"
                   for tx in transactions), record["why"]
        sch.STATE_PARAMETERS.check(state["parameters"], sch.Context(NETWORK), "")
        result = sch.charge(state, record["proposer"], transactions)
        if "rule" in record:
            assert "then" not in record
            assert result == {"valid": False, **{name: record[name] for name in ("rule", "at") if name in record}}
            invalid[record["rule"]] += 1
            continue
        then = record["then"]
        assert result == {"valid": True, **then}, record["why"]
        # Nothing is created and nothing is lost; no zero is written.
        assert sum(then["balances"].values()) == sum(state["balances"].values())
        assert 0 not in then["balances"].values() and 0 not in then["nonces"].values()
        # Every transaction has paid and has taken a nonce, the ones whose transfer failed included.
        sent = collections.Counter(tx["sender"] for tx in transactions)
        assert then["nonces"] == {address: state["nonces"].get(address, 0) + sent[address]
                                  for address in set(state["nonces"]) | set(sent)}
        assert all(0 <= position < len(transactions) for position in then["failed"])
    assert set(invalid) == set(sch.BLOCK_RULES) and sum(invalid.values()) == 13
    whys = {record["why"]: record for record in FILE["charges"]}
    failed = whys["a transfer whose sender holds the fee and not the amount: it fails, stays in the block and has paid"]
    assert failed["then"]["failed"] == [0] and list(failed["then"]["nonces"].values()) == [1]
    # The whole block is weighed before any transaction is looked at; the other rules name a transaction.
    assert [("at" in record) for record in FILE["charges"] if record.get("rule") == "block_too_large"] == [False, False]
    assert all("at" in record for record in FILE["charges"]
               if record.get("rule", "block_too_large") != "block_too_large")
    # The last nonce: 2^63 - 1 is the highest a state holds, so the last transaction of an account has the nonce
    # before it.
    last = whys["the last transaction an account can send: its nonce becomes 2^63 - 1, the highest a state holds"]
    assert list(last["then"]["nonces"].values()) == [sch.INT_MAX]
    over = whys["a sender whose nonce is 2^63 - 1 sends nothing more: its nonce could not go up"]
    assert (over["rule"], over["at"], list(over["state"]["nonces"].values())) == ("wrong_nonce", 0, [sch.INT_MAX])
    # `max_block_bytes` bounds a block whether the fee floor is on or not, and a block can fill it to the byte.
    large = next(record for record in FILE["charges"] if record.get("rule") == "block_too_large")
    assert large["state"]["parameters"]["fee_floor_enabled"] is False
    filled = whys["28 transfers that fill a block of 135,510 bytes to the byte"]
    sizes = [sch.transaction_size(tx) for tx in vectors.expand(filled["transactions"])]
    assert len(sizes) == 28 and sum(sizes) == filled["state"]["parameters"]["max_block_bytes"] == 135_510
    assert "then" in filled and filled["then"]["failed"] == []
    over_by_one = whys["the same block when `max_block_bytes` is one byte less"]
    assert over_by_one["rule"] == "block_too_large" and over_by_one["transactions"] == filled["transactions"]
    assert over_by_one["state"]["parameters"]["max_block_bytes"] == sum(sizes) - 1
    # Only a vote moves what the treasury holds: no transaction is sent by its address, whatever it holds, and
    # anyone can send to it.
    treasuries = {record["state"]["treasury_address"] for record in FILE["charges"]}
    assert len(treasuries) == 1
    (treasury,) = treasuries
    sent = [record for record in FILE["charges"] if record.get("rule") == "sent_by_treasury"]
    assert [record["at"] for record in sent] == [0, 1]
    for record in sent:
        guilty = vectors.expand(record["transactions"])[record["at"]]
        assert guilty["sender"] == treasury
        assert record["state"]["balances"][treasury] >= guilty["fee"] + guilty["amount"] and guilty["nonce"] == 0
    for record in FILE["charges"]:
        if "then" in record:
            assert all(tx["sender"] != treasury for tx in vectors.expand(record["transactions"])), record["why"]
    given = whys["a transfer to the treasury: anyone can give to it"]
    assert given["then"]["balances"][treasury] - given["state"]["balances"][treasury] == 30
    # The document: the six rules of the vectors, then the two of the note on keys and signatures.
    part = PARTS["What a block charges"]
    listed = [line[2:] for line in part.splitlines() if line.startswith("- ")]
    assert listed == list(sch.BLOCK_RULES.values()) + sch.SIGNATURE_RULES and len(listed) == 8
    for sentence in ("A block that breaks one of them is invalid: this is the rule that section 9.1 announced.",
                     "`max_block_bytes` bounds every block, whether the fee floor is on or not.",
                     "the next part cuts it in five rules, each with its vectors",
                     "a schema verifies no signature, and no signature of these vectors verifies",
                     "`kern/transition.py` names that rule `wrong_signature`, and the vectors whose signatures are "
                     "real hold it, in whole blocks (section 9.11)."):
        assert sentence in part, sentence


def test_proposals_are_decided_one_after_the_other_in_the_order_of_their_lists(read):
    assert len(FILE["decisions"]) == 24
    context = sch.Context(NETWORK)
    for record in FILE["decisions"]:
        before, then = record["before"], record["then"]
        assert sch.decide(before, record["protocol"], record["treasury"]) == then, record["why"]
        sch.STATE_PARAMETERS.check(before["parameters"], context, "")
        sch.STATE_PARAMETERS.check(then["parameters"], context, "")        # the two rates are never left crossed
        for proposal in record["protocol"]:
            sch.PROTOCOL_PAYLOAD.check(proposal["payload"], context, "")
        assert all(set(proposal) in ({"phase", "passes"}, {"phase"}) and proposal["phase"] in ("voting", "passed")
                   and ("passes" in proposal) == (proposal["phase"] == "voting") for proposal in record["treasury"])
        assert (len(then["protocol"]), len(then["treasury"])) == (len(record["protocol"]), len(record["treasury"]))
        # Every mukrn is accounted for: half a lost bond is burned, rounded down, and the rest reaches the
        # treasury. No decision pays anything: what the treasury holds only goes up here.
        lost = [before["protocol_bond"]] * then["protocol"].count("rejected") \
            + [before["treasury_bond"]] * then["treasury"].count("rejected")
        assert then["burned"] == sum(bond // 2 for bond in lost)
        assert then["treasury_holds"] == before["treasury"] + sum(lost) - then["burned"] >= before["treasury"]
        # A protocol proposal whose vote fails is rejected. A treasury proposal whose vote passes waits, and
        # every other one is rejected: a vote that fails, a wait that ends.
        for proposal, phase in zip(record["protocol"], then["protocol"]):
            assert proposal["passes"] or phase == "rejected"
        for proposal, phase in zip(record["treasury"], then["treasury"]):
            assert phase == ("passed" if proposal.get("passes") else "rejected")
            assert "executed" not in then["treasury"]
    # The order of a list is part of the state: the same proposals in the other order, another result.
    def key(record: dict, turned: bool) -> str:
        step = -1 if turned else 1
        return json.dumps([record["before"], record["protocol"][::step], record["treasury"][::step]], sort_keys=True)
    as_written = {key(record, False): record for record in FILE["decisions"]}
    turned = [record for record in FILE["decisions"]
              if key(record, True) in as_written and as_written[key(record, True)]["then"] != record["then"]]
    assert len(turned) == 8                                           # four pairs, all of the protocol track
    assert {len(record["protocol"]) for record in turned} == {2}
    assert {len(record["treasury"]) for record in turned} == {0}
    whys = {record["why"]: record for record in FILE["decisions"]}
    lapsed = whys["a payment that nobody released by the end of its wait: it is rejected, and its bond is lost the "
                  "same way"]
    assert lapsed["treasury"] == [{"phase": "passed"}] and lapsed["then"]["treasury"] == ["rejected"]
    assert (lapsed["then"]["burned"], lapsed["then"]["treasury_holds"]) == (5, 1005)
    odd = whys["a bond of an odd amount: the half that is burned is rounded down"]
    assert (odd["before"]["protocol_bond"], odd["then"]["burned"], odd["then"]["treasury_holds"]) == (101, 50, 1051)
    part = PARTS["Deciding proposals"]
    listed = [line[2:] for line in part.splitlines() if line.startswith("- ")]
    assert listed == sch.DECIDING_RULES and len(listed) == 7
    assert "Decisions are settled one at a time" in part and "No decision pays anything" in part


def test_a_payment_needs_a_vote_and_a_guardian(read):
    """Transactions of guardians in one block: what each one does to a
    payment that waits, or the rule that makes it fail."""
    assert len(FILE["payments"]) == 32 and FILE["guardian_rules"] == sch.GUARDIAN_RULES
    done = ("paid", "recorded", "cancelled")
    seen: collections.Counter = collections.Counter()
    for record in FILE["payments"]:
        before, then = record["before"], record["then"]
        assert sch.guard(before, record["operations"]) == then, record["why"]
        assert set(then["payments"]) == set(before["payments"]) and len(then["did"]) == len(record["operations"])
        seen.update(then["did"])
        first, others = before["guardians"][0], before["guardians"][1:]
        released = {name: payment.get("released_by") for name, payment in before["payments"].items()}
        waits = {name for name, payment in before["payments"].items() if payment["phase"] == "passed"}
        left = cancelled = 0
        for operation, did in zip(record["operations"], then["did"]):
            sender, name = operation["sender"], operation["proposal_id"]
            assert operation["kind"] in ("release_payment", "cancel_payment") and set(operation) == \
                {"sender", "kind", "proposal_id"}
            assert did in done or did in sch.GUARDIAN_RULES, did
            if did not in done:
                continue
            # Only a guardian does anything, and only to a payment that waits.
            payment = before["payments"][name]
            assert sender in before["guardians"] and name in waits, record["why"]
            late = before["level"] >= payment["voted"] + before["guardian_delay_blocks"]
            if did == "cancelled":
                assert sender == first and operation["kind"] == "cancel_payment"
                cancelled += 1
                waits.discard(name)
            elif did == "recorded":
                assert sender in others and late and released[name] is None
                released[name] = sender
            else:
                # Paid by the first guardian alone, or by a second one of the others once the delay has passed.
                assert operation["kind"] == "release_payment"
                assert sender == first or (late and released[name] in others and released[name] != sender)
                left += payment["total"] - payment["to_itself"]
                waits.discard(name)
        # Every mukrn is accounted for, and a payment that does not wait is left as it was.
        bond = before["treasury_bond"]
        assert then["burned"] == cancelled * (bond // 2)
        assert then["treasury_holds"] == before["treasury"] - left + cancelled * (bond - bond // 2) >= 0
        for name, payment in before["payments"].items():
            after = then["payments"][name]
            assert set(after) <= {"phase", "released_by"} and ("released_by" in after) <= (after["phase"] == "passed")
            if payment["phase"] != "passed":
                assert after == {"phase": payment["phase"]}, record["why"]
            assert after["phase"] in ("passed", "executed", "rejected") or after["phase"] == payment["phase"]
    assert set(seen) == set(done) | set(sch.GUARDIAN_RULES) and min(seen.values()) >= 2
    whys = {record["why"]: record for record in FILE["payments"]}
    # The delay of the guardians other than the first, on both sides of its end.
    early = whys["another guardian releases one level before its delay has passed"]
    on_time = whys["another guardian releases at the level at which its delay has passed: its release is recorded, "
                   "and nothing is paid"]
    assert (early["before"]["level"], on_time["before"]["level"]) == (949, 950)
    assert {**early["before"], "level": 950} == on_time["before"]
    assert (early["then"]["did"], on_time["then"]["did"]) == (["too_early"], ["recorded"])
    assert on_time["then"]["treasury_holds"] == on_time["before"]["treasury"]
    # Everything the treasury holds, and one mukrn more.
    whole = whys["a payment of everything the treasury holds"]
    more = whys["one mukrn more than the treasury holds: the release fails, and the payment goes on waiting"]
    assert (whole["then"]["did"], whole["then"]["treasury_holds"]) == (["paid"], 0)
    assert (more["then"]["did"], more["then"]["payments"]) == (["unfunded"], {"p": {"phase": "passed"}})
    assert more["before"]["payments"]["p"]["total"] == more["before"]["treasury"] + 1
    # Who is first is the order of the list.
    order = whys["who is first is the order of the list: with another list, the same address waits like the others"]
    assert order["before"]["guardians"] == ["second", "first", "third"]
    assert order["then"]["did"] == ["too_early", "not_the_first", "paid"]
    # The order of a block is part of what it does: the same operations in the other order, another result.
    def key(record: dict, turned: bool) -> str:
        return json.dumps([record["before"], record["operations"][::-1 if turned else 1]], sort_keys=True)
    as_written = {key(record, False): record for record in FILE["payments"]}
    turned = [record for record in FILE["payments"]
              if key(record, True) in as_written and as_written[key(record, True)]["then"] != record["then"]]
    assert len(turned) == 4                                            # two pairs
    # The checks come in the order of the rules: the sender, the payment, then what the operation asks.
    assert list(sch.GUARDIAN_RULES) == ["not_a_guardian", "not_waiting", "not_the_first", "too_early",
                                        "released_twice", "unfunded"]
    for why, did in (("the sender is looked at first", "not_a_guardian"), ("then the payment", "not_waiting"),
                     ("then the delay", "too_early")):
        record = next(record for record in FILE["payments"] if record["why"].startswith(why))
        assert set(record["then"]["did"]) == {did}
    part = PARTS["What a guardian does"]
    listed = [line[2:] for line in part.splitlines() if line.startswith("- ")]
    assert listed == list(sch.GUARDIAN_RULES.values()) == sch.rules()["What a guardian does"] and len(listed) == 6
    for sentence in ("A payment needs both a vote and a guardian.", "it cannot name another payment",
                     "The first guardian, and no other, cancels a payment that waits.",
                     "That second guardian is not the one recorded in `released_by`",
                     "what the treasury pays to itself included",
                     "the first block in which a guardian can act is the next one"):
        assert sentence in part, sentence


def test_a_state_holds_its_guardians_and_the_payments_that_wait(read):
    objects = read["objects"]
    state = objects["state_payments"]
    level, constants, guardians = state["level"], state["constants"], state["guardians"]
    assert guardians == objects["state_full"]["guardians"] and len(objects["state_8_guardians"]["guardians"]) == 8
    assert _refused("two guardians")["rule"] == _refused("nine guardians")["rule"] == "out_of_range"
    assert _refused("no guardians")["rule"] == "missing_field"
    delay, wait = constants["guardian_delay_blocks"], constants["treasury_release_blocks"]
    assert (delay, wait) == (50, 150)
    payments = state["governance"]["treasury"]
    assert [payment["phase"] for payment in payments] == \
        ["executed"] * 2 + ["rejected"] * 3 + ["passed"] * 5 + ["voting"]
    ends = [sch.phase_ends("treasury", payment, constants) for payment in payments]
    assert all(end["passed"] == end["voting"] + wait for end in ends)
    # A payment is made after its vote, in the last block of its wait at the latest; a proposal is rejected by
    # its vote, by the first guardian afterwards, or by the end of its wait.
    over = [(payment["phase"], payment["ended_at"] - end["voting"]) for payment, end in zip(payments, ends)
            if "ended_at" in payment]
    assert over == [("executed", 1), ("executed", wait), ("rejected", wait), ("rejected", 1), ("rejected", 0)]
    # The five that wait: one whose wait ends at the next level, one a guardian released, one released at the
    # very level at which the delay had passed, one that only the first guardian can release yet, and one
    # whose vote passed at this level.
    waiting = [(payment, end) for payment, end in zip(payments, ends) if payment["phase"] == "passed"]
    assert all(end["voting"] <= level < end["passed"] and "bond" in payment for payment, end in waiting)
    assert [end["passed"] - level for _, end in waiting][0] == 1 and [end["voting"] for _, end in waiting][-1] == level
    released = [(payment["released_by"], level - end["voting"]) for payment, end in waiting if "released_by" in payment]
    assert released == [(guardians[1], 2 * delay), (guardians[2], delay)]
    assert [level - end["voting"] for payment, end in waiting if "released_by" not in payment] == [149, 49, 0]
    assert all("released_by" not in payment for payment in payments if payment["phase"] != "passed")
    for name in ("state_full", "state_just_changed", "state_about_to_change"):
        assert not any(payment["phase"] == "passed" for payment in objects[name]["governance"]["treasury"])
    # The guardians that acted have a key, as any account that has sent a transaction has.
    assert all(guardian in state["keys"] and state["nonces"][guardian] >= 1 for guardian in guardians)
    # Every rule a guardian adds to the state is broken alone by a state, on both sides of its bound.
    for why, words in (
            ("a guardian listed twice", "`guardians` holds an address once"),
            ("the treasury among its own guardians", "A guardian is not `treasury_address`"),
            ("a contract among the guardians", "A guardian is not `treasury_address`"),
            ("a validator as the first guardian", "A guardian is not `treasury_address`"),
            ("a release recorded for the first guardian", "`released_by` is a guardian other than the first"),
            ("a release by an address that is not a guardian", "`released_by` is a guardian other than the first"),
            ("a release by another guardian one level before its delay had passed", "When `released_by` is present"),
            ("a payment that still waits at the level at which its wait ends", "in the phase of its level"),
            ("a payment that waits before its vote has ended", "in the phase of its level"),
            ("a payment made at the level at which its vote ended", "ended when a vote did"),
            ("a payment made one level after its wait ended", "ended when a vote did"),
            ("a payment rejected one level after its wait ended", "ended when a vote did"),
            ("a payment already made that still names who released it", "`released_by` is present only"),
            ("a delay for the other guardians that ends after the wait", "is not above `treasury_release_blocks`")):
        assert _refused(why)["breaks"] == sv.the_rule(words), why
    # The ends of the two periods: a state holds them at their lowest together, and at their highest together.
    for name in ("state_lowest", "state_highest"):
        both = objects[name]["constants"]
        assert both["guardian_delay_blocks"] == both["treasury_release_blocks"]
    # The two kinds of chapter 1 that a guardian sends name a proposal, and nothing else.
    for kind in ("release_payment", "cancel_payment"):
        assert set(objects[kind]["params"]) == {"proposal_id"} and sch.TRANSACTION.variants[kind].depth() == 2
        assert [name for name, _, _ in sch.PARAMS[kind].fields] == ["proposal_id"]
    text = PARTS["State"]
    for sentence in ("**The guardians.** `guardians` lists three to eight accounts, fixed by the genesis",
                     "It holds nothing of the treasury, pays nothing that was not voted, and names no recipient."):
        assert sentence in text, sentence
    assert "The first is not above the second" in PARTS["Constants"]


def test_one_request_for_blocks_waits_on_a_connection_at_a_time():
    assert (len(FILE["exchanges"]), len(FILE["served"])) == (8, 3)
    for record in FILE["exchanges"]:
        verdicts = record["verdicts"]
        assert sch.exchange(record["steps"]) == verdicts and len(verdicts) == len(record["steps"]), record["why"]
        assert all(len(step) == 1 and next(iter(step)) in ("ask", "blocks", "prefix") for step in record["steps"])
        # A connection that is closed stays closed, and only four bytes that announce too much close one.
        if "closed" in verdicts:
            first = verdicts.index("closed")
            assert set(verdicts[first:]) == {"closed"} and verdicts[first - 1] == "refused"
            assert "prefix" in record["steps"][first - 1]
        # One request waits at most: between two requests that are sent, an answer was accepted.
        waiting = False
        for step, verdict in zip(record["steps"], verdicts):
            if "ask" in step:
                assert (verdict == "accepted") is not waiting
                waiting = True
            elif "blocks" in step and verdict == "accepted":
                assert waiting
                waiting = False
            elif "blocks" in step:
                assert verdict in ("refused", "closed")
    seen = {verdict for record in FILE["exchanges"] for verdict in record["verdicts"]}
    assert seen == {"accepted", "refused", "closed"}
    for record in FILE["served"]:
        held = {level: size for level, size in record["held"]}
        requests = [(first, last) for first, last in record["requests"]]
        assert sch.serve(held, requests) == record["answers"] == [sch.answer(held, *request) for request in requests]
        assert len(record["answers"]) == len(requests) >= 2
    part = PARTS["One request at a time"]
    listed = [line[2:] for line in part.splitlines() if line.startswith("- ")]
    assert listed == sch.ASKING_RULES == sch.rules()["One request at a time"]
    assert "neither frame needs an identifier" in part


def test_the_document_says_what_is_kept_and_what_a_block_does():
    """The parts of chapter 2 that no table holds."""
    assert [name for name in PARTS if name.startswith("9.1") and name[3].isdigit()] == [
        "9.10 Another signature scheme, later", "9.11 Vectors", "9.12 The state", "9.13 Accounts and the state trie",
        "9.14 The key registry", "9.15 The genesis and the block of level 0", "9.16 What a block does to the state",
        "9.17 The arithmetic of a block", "9.18 A whole block", "9.19 What is hashed outside blocks"]
    state = PARTS["9.12 The state"]
    assert [line.split("**")[1] for line in state.splitlines() if line.startswith("- **")] == \
        ["No default.", "No derived index, no separate history.", "No zero written."]
    assert "They do not say that a state can be reached" in state
    assert "the execution of a contract takes nothing from what `treasury_address` holds" in PARTS["State"]
    accounts = PARTS["9.13 Accounts and the state trie"]
    assert "the page [merkle-trie.md](merkle-trie.md) describes it" in accounts
    steps = PARTS["9.16 What a block does to the state"]
    assert re.findall(r"^(\d)\. ", steps, flags=re.M) == list("123456789")
    assert "**The ends of the ranges.**" in steps and "No network reaches these numbers." in steps
    registry = PARTS["9.14 The key registry"] + PARTS["Key entry"]
    assert re.findall(r"^(\d)\. ", registry, flags=re.M) == list("12345")
    for sentence in ("records the new public key and the new backup key with the level `H` + 1: the public key is "
                     "current from that level, the backup key from `H` + 1 + `backup_key_delay_blocks` (note, "
                     "section 6.4)",
                     "The backup key that is current at a level is that of the first entry from its `from`, and that "
                     "of a later entry, which a rotation of a key of scheme 1 recorded, only from "
                     "`backup_key_delay_blocks` levels after its `from`, the constant of the state",
                     "when its new backup key is one its sender has had",
                     "no address has the same backup key twice, while two addresses may have the same one",
                     "A `rotate_key` whose second signature does not verify is another matter: the block that holds "
                     "it is invalid (section 9.16)."):
        assert sentence in registry, sentence
    genesis = PARTS["Genesis"] + PARTS["Block of level 0"]
    for sentence in ("**The first state is given, not computed.**", "**Read on the network it names.**",
                     "it never travels: `get_blocks` starts at level 1 (section 9.8)",
                     "nothing takes the time of the machine in its place"):
        assert sentence in genesis, sentence
    # The phases of a proposal end where the table of the document says, and the vectors use those ends.
    constants = sv.CONSTANTS_OF_THE_VECTORS
    proposal = {"submitted_at": 400}
    assert sch.phase_ends("protocol", proposal, constants) == {"submitted": 500, "exploration": 600, "cooldown": 700,
                                                               "adoption": 800}
    assert sch.phase_ends("treasury", proposal, constants) == {"submitted": 600, "voting": 700, "passed": 850}
    assert [(track, phase.strip("`")) for track, phase, _ in sch.tables()["Ends of phases"]] == \
        [(track, phase) for track in ("protocol", "treasury") for phase, _ in sch.PHASES[track]]
    assert "withdrawn" not in sch.PROTOCOL_PHASES + sch.TREASURY_PHASES
    # Section 2 names the same function of the state root, and the same fifteen kinds of transactions.
    root = DOCUMENT[DOCUMENT.index("### 2.4 State-root commitment"):DOCUMENT.index("### 2.5 ")]
    assert 'the genesis of a devnet names `"json"`' in root and "For v1.0 mainnet" not in root
    kinds = DOCUMENT[DOCUMENT.index("### 2.1 Transaction format"):DOCUMENT.index("### 2.2 ")]
    assert sorted(re.findall(r"^- `([a-z_]+)`$", kinds, re.M)) == sorted(sch.KINDS)


# ---------------------------------------------------------------------------
# Chapter 2: the arithmetic of a block, and a whole block
# ---------------------------------------------------------------------------

def _bullets(name: str) -> list[str]:
    return [line[2:] for line in PARTS[name].splitlines() if line.startswith("- ")]


def _floor(fraction: fractions.Fraction) -> int:
    return fraction.numerator // fraction.denominator


def test_the_reward_of_a_block_and_who_receives_it():
    """The reward on parts of states, computed a second time with exact
    fractions: every division of the document is rounded down in its turn,
    and every mukrn that is minted reaches an address."""
    assert len(FILE["rewards"]) == 26
    million, top = 1_000_000, sch.INT_MAX
    ranges = {name: type_ for name, type_, _ in sch.STATE_PARAMETERS.fields}
    seen: collections.Counter = collections.Counter()
    for record in FILE["rewards"]:
        before, then, proposer = record["before"], record["then"], record["proposer"]
        assert sch.reward(before, proposer) == then, record["why"]
        parameters, supply = before["parameters"], before["total_supply"]
        assert set(parameters) == set(sv.REWARD_PARAMETERS) and parameters["i_min_ppm"] <= parameters["i_max_ppm"]
        assert all(ranges[name].low <= value <= ranges[name].high for name, value in parameters.items())
        stakes = {validator["address"]: validator["stake"] for validator in before["validators"]}
        bonded = {delegator: delegation["amount"] for delegator, delegation in before["delegations"].items()
                  if delegation["validator"] == proposer}
        staked = sum(stakes.values()) + sum(delegation["amount"] for delegation in before["delegations"].values())
        assert then["staked"] == staked <= supply <= top
        # The rate, written a second time.
        low, high, target = (parameters[name] for name in ("i_min_ppm", "i_max_ppm", "target_staking_ratio_ppm"))
        ratio = _floor(fractions.Fraction(staked * million, supply))
        rate = low
        if ratio < target:
            d = million - _floor(fractions.Fraction(ratio * million, target))
            c = _floor(fractions.Fraction(d * d * (3 * million - 2 * d), million ** 2))
            rate = low + _floor(fractions.Fraction((high - low) * c, million))
            assert 1 <= d <= million and low <= rate <= high
        assert then["rate"] == rate
        # The reward, and the end of the range of a supply.
        blocks = _floor(fractions.Fraction(31_557_600_000, parameters["target_block_time_ms"]))
        full = _floor(fractions.Fraction(supply * rate, million * blocks))
        assert then["reward"] == min(full, top - supply) and then["total_supply"] == supply + then["reward"] <= top
        # Who receives it: the treasury, the delegators of the proposer, and the proposer for the rest.
        to_treasury = _floor(fractions.Fraction(then["reward"] * parameters["treasury_share_ppm"], million))
        received = then["reward"] - to_treasury
        backing = stakes[proposer] + sum(bonded.values())
        credits: collections.Counter = collections.Counter({"treasury": to_treasury})
        for delegator, amount in bonded.items():
            credits[delegator] += _floor(fractions.Fraction((received - received // 10) * amount, backing))
        credits[proposer] += received - sum(credits[delegator] for delegator in bonded)
        assert then["credits"] == {address: amount for address, amount in credits.items() if amount}
        assert sum(then["credits"].values()) == then["reward"] and before["treasury_address"] == "treasury"
        seen.update(name for name, held in (
            ("lowest rate", rate == low and ratio >= target), ("highest rate", rate == high and high > low),
            ("between", low < rate < high), ("capped", full > top - supply), ("nothing", then["reward"] == 0),
            ("delegators", bool(bonded)), ("ratio beyond 64 bits", staked * million >= 2**64),
            ("reward beyond 64 bits", supply * rate >= 2**64),
            ("share beyond 64 bits", any((received - received // 10) * amount >= 2**64 for amount in bonded.values())),
            ("a share of nothing", any(delegator not in then["credits"] for delegator in bonded)),
            ("staked elsewhere", any(d["validator"] != proposer for d in before["delegations"].values())),
        ) if held)
        seen.update(f"{name} at {value}" for name, value in parameters.items()
                    if value in (ranges[name].low, ranges[name].high))
    for name in ("lowest rate", "highest rate", "between", "capped", "nothing", "delegators", "ratio beyond 64 bits",
                 "reward beyond 64 bits", "share beyond 64 bits", "a share of nothing", "staked elsewhere"):
        assert seen[name], name
    # Each of the five parameters stands at both ends of its range in some vector.
    for name in sv.REWARD_PARAMETERS:
        assert seen[f"{name} at {ranges[name].low}"] and seen[f"{name} at {ranges[name].high}"], name
    whys = {record["why"]: record for record in FILE["rewards"]}
    hour = whys["both rates at 1,000,000 and a block an hour: 8,766 blocks a year share the supply"]
    almost = next(record for record in FILE["rewards"] if record["why"].startswith("a block of 3,599,999 milliseconds"))
    # The blocks of a year are rounded down first: an exact quotient would give another reward.
    assert almost["then"]["reward"] == hour["then"]["reward"] == 100_000_000_000_000 // 8766
    exact = fractions.Fraction(100_000_000_000_000 * 3_599_999, 31_557_600_000)
    assert _floor(exact) != almost["then"]["reward"]
    capped = next(record for record in FILE["rewards"] if record["why"].startswith("a supply 100 mukrn under"))
    assert capped["then"]["reward"] == 100 and capped["then"]["credits"] == {"treasury": 5, "d1": 11, "p": 84}
    # The document: the two conventions, the seven sentences of the reward and the three of its sharing.
    assert _bullets("9.17 The arithmetic of a block") == sch.ARITHMETIC_RULES and len(sch.ARITHMETIC_RULES) == 2
    assert _bullets("The reward of a block") == sch.REWARD_RULES and len(sch.REWARD_RULES) == 7
    assert _bullets("The share of the delegators") == sch.SHARING_RULES and len(sch.SHARING_RULES) == 3
    assert (sch.MILLION, sch.YEAR_MS) == (1_000_000, 31_557_600 * 1000)
    for sentence in ("The proposer is the only validator a block rewards.",
                     "The bound comes first and the sharing second",
                     "the number of its blocks is rounded down before anything is divided by it"):
        assert sentence in PARTS["The reward of a block"], sentence
    assert ("say the same rules in words, for a reader who wants to know what they do: where one of them and this "
            "section differ, this section holds") in PARTS["9.17 The arithmetic of a block"]
    assert "| `proposer_bonus_ppm` |" not in PARTS["Parameters"] + PARTS["State parameters"]
    assert "there is no `proposer_bonus_ppm`" in PARTS["Parameters"]
    assert len(sch.PARAMETERS.fields) == len(sch.STATE_PARAMETERS.fields) == 9
    # The page of the governance names the nine parameters, and that one is not among them.
    governance = (ROOT / "docs" / "governance.md").read_text(encoding="utf-8")
    table = governance.split("| Parameter | Value |\n")[1].split("\n\n")[0]
    assert set(re.findall(r"`(\w+)`", table)) - {"true", "false"} == {name for name, _, _ in sch.PARAMETERS.fields}
    assert "proposer_bonus" not in governance


def test_whether_a_vote_passes():
    """Votes on both tracks: the weights of a snapshot, the quorum and the
    majority, compared as fractions."""
    assert len(FILE["tallies"]) == 21
    seen: collections.Counter = collections.Counter()
    for record in FILE["tallies"]:
        snapshot, ballots, track, then = record["consensus_set"], record["ballots"], record["track"], record["then"]
        assert sch.tally(snapshot, ballots, track) == then, record["why"]
        sch.BALLOTS.check({}, sch.Context(NETWORK), "")
        assert set(ballots) <= {entry["address"] for entry in snapshot} and track in sch.PHASES
        assert set(ballots.values()) <= {"yes", "no", "abstain"}
        weights = {entry["address"]: entry["stake"] for entry in snapshot}
        if track == "treasury":
            weights = {address: math.isqrt(weight) for address, weight in weights.items()}
            assert all(root * root <= entry["stake"] < (root + 1) ** 2
                       for entry, root in zip(snapshot, weights.values()))
        yes = sum(weights[voter] for voter, ballot in ballots.items() if ballot == "yes")
        no = sum(weights[voter] for voter, ballot in ballots.items() if ballot == "no")
        assert (then["yes"], then["no"], then["total"]) == (yes, no, sum(weights.values()))
        assert then["quorum"] == (fractions.Fraction(yes + no, then["total"]) >= fractions.Fraction(1, 4))
        share = fractions.Fraction(yes, yes + no) if yes + no else fractions.Fraction(0)
        needed = share >= fractions.Fraction(4, 5) if track == "protocol" else share > fractions.Fraction(1, 2)
        assert then["passes"] == (then["quorum"] and needed)
        seen.update(name for name, held in (
            (track, True), (f"{track} passes", then["passes"]), (f"{track} fails", not then["passes"]),
            (f"{track} without a quorum", not then["quorum"]),
            (f"{track} with a quorum and no majority", then["quorum"] and not then["passes"]),
            (f"{track} at the quorum", 4 * (yes + no) == then["total"]),
            ("exactly four fifths", track == "protocol" and yes and 5 * yes == 4 * (yes + no)),
            ("a tie", track == "treasury" and yes and yes == no), ("an abstention", "abstain" in ballots.values()),
            ("beyond 64 bits", 5 * yes >= 2**64), ("nobody", not ballots),
        ) if held)
    for name in ("protocol passes", "protocol fails", "protocol without a quorum", "protocol at the quorum",
                 "protocol with a quorum and no majority", "treasury passes", "treasury fails",
                 "treasury without a quorum", "treasury at the quorum", "treasury with a quorum and no majority",
                 "exactly four fifths", "a tie", "an abstention", "beyond 64 bits", "nobody"):
        assert seen[name], name
    # The same weights and the same votes on the two tracks: the square root makes the other outcome.
    by_track: dict[str, dict] = collections.defaultdict(dict)
    for record in FILE["tallies"]:
        by_track[json.dumps([record["consensus_set"], record["ballots"]], sort_keys=True)][record["track"]] = record
    both = [pair for pair in by_track.values() if len(pair) == 2]
    assert len(both) == 1 and both[0]["treasury"]["then"]["passes"] and not both[0]["protocol"]["then"]["passes"]
    # The square root of integers: one less than a square, a number with a fraction gives the root of the square.
    assert math.isqrt(sch.INT_MAX) == 3_037_000_499 and math.isqrt(2**62 - 1) == 2**31 - 1 != int((2**62 - 1) ** 0.5)
    stakes = [entry["stake"] for record in FILE["tallies"] for entry in record["consensus_set"]]
    assert sch.INT_MAX in stakes and 2**62 - 1 in stakes
    assert _bullets("Whether a vote passes") == sch.VOTING_RULES and len(sch.VOTING_RULES) == 5
    for sentence in ("The weights are those of the snapshot (section 9.12)", "a tie fails",
                     "counts its votes before it takes the snapshot again (steps 7 and 9)",
                     "3,037,000,499 for 2^63 - 1"):
        assert sentence in PARTS["Whether a vote passes"], sentence


def _bonded(tables: dict) -> int:
    """What the tables of a slash hold, in mukrn."""
    return (sum(validator["stake"] for validator in tables["validators"])
            + sum(delegation["amount"] for delegation in tables["delegations"].values())
            + sum(leaving["amount"] for leaving in tables["delegation_unbonding"])
            + sum(attestation["bond"] for attestation in tables["attestations"].values()))


def test_what_a_report_does_and_when_it_fails():
    """Reports of offences in one block, on the tables a report reads: a
    report against a validator records a slash that waits, one of two
    attestations takes at once, and a rule makes the others fail."""
    assert len(FILE["slashes"]) == 79 and FILE["slash_rules"] == sch.SLASH_RULES
    kinds = ("slash_equivocation", "slash_consensus_equivocation", "slash_attestation_equivocation")
    did: collections.Counter = collections.Counter()
    for record in FILE["slashes"]:
        before, operations, then = record["before"], record["operations"], record["then"]
        assert sch.slash(before, operations) == then, record["why"]
        assert len(then["did"]) == len(operations) and all(operation["kind"] in kinds for operation in operations)
        assert set(then) == {"did", "credits", "burned"} | set(sch.SLASHED_TABLES)
        did.update((operation["kind"], outcome) for operation, outcome in zip(operations, then["did"]))
        # What leaves the tables is burned or received, to the mukrn; nothing of it reaches a treasury.
        assert _bonded(before) - _bonded(then) == then["burned"] + sum(then["credits"].values()), record["why"]
        assert 0 not in then["credits"].values() and "treasury" not in then["credits"]
        if not {"slashed", "reported"} & set(then["did"]):
            assert {name: then[name] for name in sch.SLASHED_TABLES} == {name: before[name]
                                                                         for name in sch.SLASHED_TABLES}
        # A report against a validator takes nothing: its slash is the last of the list, due a wait later.
        if "slashed" not in then["did"]:
            assert (then["credits"], then["burned"]) == ({}, 0)
        assert all(then[name] == before[name] for name in ("validators", "delegations", "delegation_unbonding"))
        waiting, new = before["pending_slashes"], then["pending_slashes"][len(before["pending_slashes"]):]
        assert then["pending_slashes"][:len(waiting)] == waiting
        assert [(slash["reporter"], slash["due"]) for slash in new] == \
            [(operation["sender"], _boundary(before))
             for operation, outcome in zip(operations, then["did"]) if outcome == "reported"]
        assert all(before["level"] - before["report_window_blocks"] <= slash["offence"] <= before["level"]
                   for slash in new)
        held = collections.Counter(slash["validator"] for slash in then["pending_slashes"])
        assert max(held.values(), default=0) <= sch.LIMITS["pending_slashes_per_validator"] == 64
        # The last two places of a validator, and no other, hold the level that comes a window before the report.
        since = max(0, before["level"] - before["report_window_blocks"])
        for place, slash in enumerate(then["pending_slashes"][len(waiting):], len(waiting)):
            nth = sum(other["validator"] == slash["validator"] for other in then["pending_slashes"][:place + 1])
            assert ("ended_from" in slash) is (nth in (63, 64)), record["why"]
            assert slash.get("ended_from", since) == since, record["why"]
            did["wide"] += nth in (63, 64)
        assert all(attestation["bond"] == 0 for attestation in then["attestations"].values() if attestation["slashed"])
        assert len(then["consensus_slashes"]) - len(before["consensus_slashes"]) == sum(
            1 for operation, outcome in zip(operations, then["did"])
            if operation["kind"] == "slash_consensus_equivocation" and outcome == "reported")
        assert _double_votes(then, True) - _double_votes(before, True) == sum(
            1 for operation, outcome in zip(operations, then["did"])
            if operation["kind"] == "slash_equivocation" and outcome == "reported")
    # Every kind of report succeeds in some vector, and every rule makes one fail.
    assert did[(kinds[0], "reported")] and did[(kinds[1], "reported")] and did[(kinds[2], "slashed")]
    assert not did[(kinds[0], "slashed")] and not did[(kinds[1], "slashed")] and not did[(kinds[2], "reported")]
    assert did.pop("wide") >= 8
    assert {outcome for _, outcome in did} == set(sch.SLASH_RULES) | {"slashed", "reported"} | set(sch.DEPARTURE_RULES)
    # The rule on a departure is of the two reports that quote no vote, and stands apart from the list.
    assert FILE["departure_rules"] == sch.DEPARTURE_RULES and list(sch.DEPARTURE_RULES) == ["before_a_departure"]
    assert {kind for kind, outcome in did if outcome == "before_a_departure"} == {kinds[0], kinds[2]}
    assert "\n> " + sch.DEPARTURE_RULES["before_a_departure"] + "\n" in PARTS["Reporting an offence"]
    assert did[("slash_equivocation", "nothing_to_take")] and did[("slash_consensus_equivocation", "nothing_to_take")]
    assert did[("slash_attestation_equivocation", "nothing_to_take")]
    # A rule is of the kind of report its sentence names, but four: the age of an offence, the level at which a slash
    # is due and the bound of what waits are those of the two kinds that report a validator, and the last rule is that
    # of all three.
    of_kind = {"no_double_vote": kinds[0], "not_an_offence": kinds[1], "not_a_validator": kinds[1], "not_yet": kinds[1],
               "too_old": kinds[:2], "slashed_already": kinds[1], "not_two": kinds[2], "no_contradiction": kinds[2],
               "slashed_before": kinds[2], "not_at_once": kinds[2], "due_out_of_range": kinds[:2],
               "pending_full": kinds[:2]}
    assert list(sch.SLASH_RULES) == list(of_kind) + ["nothing_to_take"]
    assert all(kind == of_kind.get(outcome, kind) or kind in of_kind[outcome] for kind, outcome in did
               if outcome in sch.SLASH_RULES)
    assert did[("slash_equivocation", "pending_full")] and did[("slash_consensus_equivocation", "pending_full")]
    assert did[("slash_equivocation", "due_out_of_range")] and did[("slash_consensus_equivocation", "due_out_of_range")]
    assert did[("slash_equivocation", "too_old")] and did[("slash_consensus_equivocation", "too_old")]
    whys = {record["why"]: record for record in FILE["slashes"]}
    several = next(record for record in FILE["slashes"] if record["why"].startswith("an operation that breaks several"))
    votes = several["operations"][0]["params"]
    assert votes["msg_a"]["level"] + several["before"]["report_window_blocks"] < several["before"]["level"]
    assert several["then"]["did"] == ["not_a_validator"]
    early = whys["and these two are of an address that is not a validator, and of the level after the block"]
    assert early["operations"][0]["params"]["msg_a"]["level"] == early["before"]["level"] + 1
    assert early["then"]["did"] == ["not_a_validator"]
    # Of two double votes of one validator on one proposal, one report punishes the first of the list, and it alone.
    single = next(record for record in FILE["slashes"] if "one in each phase, and one report" in record["why"])
    marked = lambda record: [double["reported"]                                            # noqa: E731
                             for double in record["then"]["protocol"][1]["double_votes"]]
    assert len(single["operations"]) == 1 and marked(single) == [False, True, False]
    # Unless that first one is too old: the report is then of the second.
    hidden = whys["the same two, the first one too old to be reported: it hides nothing, and a report names the second"]
    assert hidden["then"]["did"] == ["reported", "too_old"] and marked(hidden) == [False, False, True]
    assert [slash["offence"] for slash in single["then"]["pending_slashes"]] == [750]
    # A slashed vote is kept with its round: the same validator, kind and level at another round is another offence.
    rounds = next(record for record in FILE["slashes"] if record["why"].startswith("the vote that is kept already"))
    reported = rounds["operations"][0]["params"]["msg_a"]
    kept = {name: reported[name] for name in ("validator", "kind", "level")}
    assert rounds["before"]["consensus_slashes"] == [{**kept, "round": 0}] and reported["round"] == 1
    assert rounds["then"]["did"] == ["reported"]
    assert rounds["then"]["consensus_slashes"] == [{**kept, "round": 0}, {**kept, "round": 1}]
    last = whys["two votes that are `report_window_blocks` levels old: the last block in which they can be "
                "reported"]
    assert last["operations"][0]["params"]["msg_a"]["level"] + 300 == last["before"]["level"] == 1000
    assert whys["two votes one level older: too old"]["then"]["did"] == ["too_old"]
    values = whys["claims that differ only as `true` differs from 1: two values of JSON, and two claims"]
    claims = [attestation["claim"] for attestation in values["before"]["attestations"].values()]
    assert claims[0] == claims[1] and ref.canonical_json(claims[0]) != ref.canonical_json(claims[1])
    assert values["then"]["did"] == ["slashed"]
    assert _bullets("What a slash takes") == sch.SLASHING_RULES and len(sch.SLASHING_RULES) == 11
    assert _bullets("Reporting an offence") == list(sch.SLASH_RULES.values()) and len(sch.SLASH_RULES) == 13
    for sentence in ("30 parts in 100, rounded down, never take the whole", "one offence is punished once",
                     "Each tranche is rounded on its own.",
                     "What a reporter receives enters its balance when the slash bites",
                     "A tranche that a slash reaches in two ways gives its share once."):
        assert sentence in PARTS["What a slash takes"], sentence
    for sentence in ("the vectors name the first one, in the order of the list",
                     "the key of that level, and not the one a rotation has recorded since",
                     "A report whose votes are not signed that way fails, like one that breaks a rule of the list.",
                     "`kern/transition.py` names that rule `votes_not_signed`, and looks at it after the five rules "
                     "of a `slash_consensus_equivocation` and before the last three rules of the list",
                     "the vectors whose signatures are real hold that rule, in whole blocks (section 9.11)",
                     "nothing is marked, nothing waits, and the offence can be reported again"):
        assert sentence in PARTS["Reporting an offence"], sentence


def _double_votes(tables: dict, reported: bool) -> int:
    return sum(double["reported"] is reported for proposal in tables["protocol"] for double in proposal["double_votes"])


def _boundary(before: dict) -> int:
    """The boundary of the level of some tables: the first multiple of the period of the weights, counted from the
    first level on, that comes a wait after it or later."""
    level = 0
    while level < before["level"] + before["backup_key_delay_blocks"]:
        level += before["weight_period_blocks"] * max(1, (before["level"] - level) // before["weight_period_blocks"])
    return level


def _voted(before: dict, leaving: dict) -> bool:
    """Whether a snapshot counted something of a delegation before it stopped weighing, looked for among all of them."""
    return any(leaving["tranches"][0]["level"] <= snapshot - before["backup_key_delay_blocks"]
               for snapshot in range(0, leaving["unbonding_from"], before["weight_period_blocks"]))


def test_what_matures_in_a_block():
    """What is due in a block once its transactions are applied: slashes
    bite, delegations stop weighing, others return. Every mukrn that leaves
    a table is burned or in a balance, and every weight is afterwards the
    stake of its validator and what the last snapshot counted."""
    assert len(FILE["matures"]) == 33
    counted = lambda tables, address, last: sum(                                            # noqa: E731
        tranche["amount"] for holding in tables["delegations"].values() if holding["validator"] == address
        for tranche in holding["tranches"] if tranche["level"] <= last)
    seen: collections.Counter = collections.Counter()
    for record in FILE["matures"]:
        why, before, then = record["why"], record["before"], record["then"]
        level, wait = before["level"], before["backup_key_delay_blocks"]
        assert sch.mature(before) == then, why
        assert set(then) == {"bitten", "burned", "stopped", "released"} | set(sch.MATURING_TABLES)
        worth = lambda tables: sum(tables["balances"].values()) + sum(                      # noqa: E731
            validator["stake"] for validator in tables["validators"]) + sum(
            holding["amount"] for holding in [*tables["delegations"].values(), *tables["delegation_unbonding"]])
        assert worth(before) - worth(then) == then["burned"] == sum(slash["burned"] for slash in then["bitten"]), why
        # What is due leaves its table, and nothing else does.
        bites = [slash for slash in before["pending_slashes"] if slash["due"] == level]
        assert [(slash["validator"], slash["reporter"]) for slash in bites] == \
            [(slash["validator"], slash["reporter"]) for slash in then["bitten"]], why
        assert then["pending_slashes"] == [slash for slash in before["pending_slashes"] if slash["due"] > level]
        ends = sorted(who for who, holding in before["delegations"].items() if holding.get("ends_at") == level)
        assert then["stopped"] == ends and set(then["delegations"]) == set(before["delegations"]) - set(ends), why
        # A delegation past its release is held by the offences it backed, of the slashes that are left in the queue.
        backed = {leaving["delegator"]: range(leaving["tranches"][0]["level"], leaving["unbonding_from"] + 1)
                  for leaving in before["delegation_unbonding"]}
        held = {leaving["delegator"] for leaving in before["delegation_unbonding"] for slash in then["pending_slashes"]
                if slash["validator"] == leaving["validator"] and (
                    slash["offence"] in backed[leaving["delegator"]]
                    or slash.get("ended_from", level + 1) <= leaving["unbonding_from"] and _voted(before, leaving))}
        past = [leaving["delegator"] for leaving in before["delegation_unbonding"] if leaving["release_at"] <= level]
        assert then["released"] == [who for who in past if who not in held], why
        kept = [leaving for leaving in before["delegation_unbonding"] if leaving["delegator"] not in then["released"]]
        assert [leaving["delegator"] for leaving in then["delegation_unbonding"]] == \
            [leaving["delegator"] for leaving in kept] + ends, why
        for leaving in then["delegation_unbonding"][len(kept):]:
            assert (leaving["unbonding_from"], leaving["release_at"]) == \
                (level, level + before["delegation_unbonding_blocks"])
            assert "ends_at" not in leaving
        for holding in [*then["delegations"].values(), *then["delegation_unbonding"]]:
            assert holding["amount"] == sum(tranche["amount"] for tranche in holding["tranches"]) > 0, why
            assert all(tranche["amount"] >= 1 for tranche in holding["tranches"])
        # The last snapshot is the one before this block, at a boundary too.
        last = next(at for at in range(level - 1, -1, -1) if at % before["weight_period_blocks"] == 0) - wait
        for tables in (before, then):
            for validator, entry in zip(tables["validators"], tables["consensus_set"]):
                assert entry == {"address": validator["address"],
                                 "stake": validator["stake"] + counted(tables, validator["address"], last)}, why
        # A reporter receives a tenth of what the stake loses, and a slash alone takes 30 parts in 100 of it.
        if len(bites) == 1:
            ((slash,), (done,)) = bites, then["bitten"]
            stakes = [next(validator["stake"] for validator in tables["validators"]
                           if validator["address"] == slash["validator"]) for tables in (before, then)]
            assert stakes[0] - stakes[1] == stakes[0] * 30 // 100 and done["received"] == stakes[0] * 30 // 100 // 10
        seen.update(bites=bool(bites), several=len(bites) > 1, stops=bool(ends), returns=bool(then["released"]),
                    nothing=not bites + ends + then["released"], boundary=level % before["weight_period_blocks"] == 0,
                    takes_nothing=any(slash["burned"] == 0 for slash in then["bitten"]),
                    all_three=bool(bites and ends), answered=bool(bites and then["released"]),
                    held=bool(held & set(past)), late=any(
                        leaving["release_at"] < level and leaving["delegator"] in then["released"]
                        for leaving in before["delegation_unbonding"]))
    assert all(seen[case] for case in ("bites", "several", "stops", "returns", "nothing", "boundary", "takes_nothing",
                                       "all_three", "answered", "held", "late"))
    assert seen["boundary"] == len(FILE["matures"]) - 4
    # What a slash that holds `ended_from` takes, and what the same one takes without it.
    wide = _why("matures", "a slash that holds `ended_from`, for an")
    two = _why("matures", "two slashes for that offence")
    assert [slash.get("ended_from") for slash in two["before"]["pending_slashes"]] == [None, 350]
    assert wide["then"]["bitten"][0]["burned"] == 270 + 90 and two["then"]["bitten"][0]["burned"] == 270
    # The order of the list is part of what two slashes of one validator do.
    one, other = _why("matures", "two slashes of one validator bite in one"), _why("matures", "the same two in the oth")
    assert one["before"]["pending_slashes"] == other["before"]["pending_slashes"][::-1]
    assert one["then"]["validators"] == other["then"]["validators"]
    assert one["then"]["balances"] != other["then"]["balances"]
    # A delegation that answers for an offence is still there when its slash bites, in the block that releases it.
    late = _why("matures", "a slash that bites in the block that releases a delegation")["before"]
    (slash,), (leaving,) = late["pending_slashes"], late["delegation_unbonding"]
    assert leaving["unbonding_from"] == slash["offence"] and leaving["release_at"] == slash["due"] == late["level"]
    # The last report of its window has this boundary, and so has the one that the block of level 1,100 would hold.
    assert _boundary({**late, "level": slash["offence"] + 300}) == slash["due"] == _boundary({**late, "level": 1100})
    assert _bullets("What matures in a block") == sch.MATURING_RULES == sch.rules()["What matures in a block"]
    for sentence in ("A transaction moves no weight in its own block.",
                     "the votes that this block counts (step 7) read the weights of the period that ends, less what "
                     "has matured",
                     "Nothing here moves `draw_weights`.",
                     "since `delegation_unbonding_blocks` is longer than that window and a slash that waits holds what "
                     "it reaches (section 9.12)"):
        assert sentence in PARTS["What matures in a block"], sentence


# ---------------------------------------------------------------------------
# What each kind of transaction does (section 9.16)
# ---------------------------------------------------------------------------

def _first_broken(breaks: list[str], rules: dict) -> str | None:
    """Of the rules an operation breaks, the first one in the order of the document."""
    return next((rule for rule in rules if rule in breaks), None)


def _alone(seen: dict[str, int], breaks: list[str]) -> None:
    if len(breaks) == 1:
        seen[breaks[0]] = seen.get(breaks[0], 0) + 1


def _why(family: str, start: str) -> dict:
    """The one vector of a family whose `why` starts with these words."""
    (found,) = [record for record in FILE[family] if record["why"].startswith(start)]
    return found


def test_the_key_a_first_transaction_carries():
    """The seventh rule of what a block charges, cut in five, read a second
    time from its sentences: who carries its two keys, which ones, and
    what the registry holds afterwards."""
    import p384_reference as p384
    assert len(FILE["first_transactions"]) == 24 and FILE["key_rules"] == sch.KEY_RULES
    vectors, alone, kinds = sv.Vectors(NETWORK), {}, set()
    for record in FILE["first_transactions"]:
        before, sent = vectors.expand(record["before"]), vectors.expand(record["transactions"])
        assert all(sch.verdict("transaction", tx, NETWORK) == "accepted" for tx in sent), record["why"]
        result = sch.first_keys(NETWORK, before, sent)
        # What a key is compared with: the keys that signed what recorded them, and not the hybrid key a rescue carried.
        gone = [entry["level"] for entry in before.get("regimes", ()) if entry["regime"] == "emergency"]
        had = {address: [entry["public_key"] for entry in entries
                         if "backup_key" in entry and (not gone or entry["from"] <= gone[0])]
               for address, entries in before["keys"].items()}
        expected, new, backups = None, [], {}
        for at, tx in enumerate(sent):
            sender, carried, backup, breaks = tx["sender"], tx.get("public_key"), tx.get("backup_key"), []
            assert (carried is None) == (backup is None)        # a transaction carries both, or neither
            if carried is None:
                breaks += [] if sender in had else ["key_missing"]
            else:
                key = ref.key_from_text(carried)
                pair = ref.account_address(NETWORK, key, ref.backup_key_from_text(backup))
                breaks += ["key_carried_again"] if sender in had else []
                breaks += ["key_of_another"] if pair != sender else []
                breaks += ["not_a_key"] if p384.decode_public_key(key[-97:]) is None else []
                # The public key alone: a backup key that another address has is not looked at.
                breaks += ["key_known"] if any(carried in held for owner, held in had.items() if owner != sender) else []
            rule = _first_broken(breaks, sch.KEY_RULES)
            if rule is not None:
                expected = {"valid": False, "rule": rule, "at": at}
                _alone(alone, breaks)
                break
            if carried is not None:
                had[sender] = [carried]
                backups[sender] = backup
                new.append(sender)
                kinds.add(tx["kind"])
        if expected is not None:
            assert result == expected == {"valid": False, "rule": record["rule"], "at": record["at"]}, record["why"]
            assert "then" not in record
            continue
        then = vectors.expand(record["then"])
        assert result == {"valid": True, "keys": then["keys"]} and "rule" not in record, record["why"]
        # A key is recorded from the level of the block, for its sender, and nothing else moves.
        assert set(then["keys"]) == set(before["keys"]) | set(new)
        for address, entries in then["keys"].items():
            assert entries == ([{"from": before["level"], "public_key": had[address][0],
                                 "backup_key": backups[address]}] if address in new
                               else before["keys"][address]), record["why"]
    assert set(alone) == set(sch.KEY_RULES) and kinds == {"transfer", "undelegate_stake"}
    # The fillers: the ECDSA part of a key of a number from 0 is a point of P-384, the one of a number
    # below 0 is 0x04 and bytes that are no point. The ML-DSA part is filler bytes in both cases.
    part = lambda n: sv.filler_key(n)[ref.MLDSA_PUBLIC_KEY_BYTES:]                         # noqa: E731
    assert all(p384.decode_public_key(part(n)) is not None for n in (300, 338, 356, 359, 422, *range(100, 163)))
    for n in (-301, -305):
        assert part(n)[0] == 0x04 and p384.decode_public_key(part(n)) is None
        assert part(n)[1:] == sv.filler("key point", n, 96)
        assert sv.filler_key(n)[:ref.MLDSA_PUBLIC_KEY_BYTES] == sv.filler("key", n, ref.MLDSA_PUBLIC_KEY_BYTES)
    for n in (0, 300):
        scalar = p384.scalar_from_bytes(sv.filler("key point", n, 56))
        assert part(n) == p384.public_key(scalar)
    assert _why("first_transactions", "the level from which a key is recorded i")["before"]["level"] == sch.INT_MAX
    known, twin = _why("first_transactions", "the key of a new account was recorded be"), _why("first_transactions", "the same block on a registry that does n")
    assert known["transactions"] == twin["transactions"] and (known["rule"], "then" in twin) == ("key_known", True)
    assert _bullets("The key a first transaction carries") == list(sch.KEY_RULES.values()) == \
        sch.rules()["The key a first transaction carries"]
    part_ = PARTS["The key a first transaction carries"]
    for sentence in ("a first transaction whose operation fails has recorded its keys, as it has paid its fee",
                     "A backup key has nothing to check but its length, which its text form fixes.",
                     "It does not look at backup keys: two addresses may have the same one (note, section 6.5).",
                     "a sender that has a key carries none, not even its own", "and verifies no signature",
                     "the vectors name the first one, in the order of the list"):
        assert sentence in part_, sentence
    charges = PARTS["What a block charges"]
    assert "the next part cuts it in five rules, each with its vectors" in charges


def test_what_a_rotation_does():
    """The rotations of one block, read a second time from the five
    sentences of the document: which keys an address may take, and what
    the registry holds afterwards. A rotation whose `before` holds the
    record of an emergency reads the backup keys its withdrawals named."""
    import p384_reference as p384
    assert len(FILE["rotations"]) == 27 and FILE["rotating_rules"] == sch.ROTATING_RULES
    assert list(sch.ROTATING_RULES) == ["key_recorded", "earlier_part", "earlier_backup_key", "rotated_already",
                                        "level_out_of_range"]
    vectors, alone, done = sv.Vectors(NETWORK), {}, collections.Counter()
    cut = ref.MLDSA_PUBLIC_KEY_BYTES
    parts = lambda text: (ref.key_from_text(text)[:cut], ref.key_from_text(text)[cut:])    # noqa: E731
    for record in FILE["rotations"]:
        before, sent = vectors.expand(record["before"]), vectors.expand(record["transactions"])
        then = vectors.expand(record["then"])
        assert set(before) - {"emergency", "regimes"} == {"level", "keys"}, record["why"]
        assert set(then) == {"did", "keys"}, record["why"]
        assert all(sch.verdict("transaction", tx, NETWORK) == "accepted" and tx["kind"] == "rotate_key"
                   for tx in sent), record["why"]
        assert sch.rotate(NETWORK, before, sent) == then, record["why"]
        level, gone = before["level"], [e["level"] for e in before.get("regimes", ()) if e["regime"] == "emergency"]
        registry = {address: list(entries) for address, entries in before["keys"].items()}
        for tx, did in zip(sent, then["did"]):
            sender, new, backup = tx["sender"], tx["params"]["new_public_key"], tx["params"]["new_backup_key"]
            mine = registry[sender]
            named = [line["backup_key"]
                     for line in before.get("emergency", {"backup_keys": {}})["backup_keys"].get(sender, ())]
            # A signature can be verified with the new key: its ECDSA part is a point of the curve. A block holds
            # no rotation to another kind of key, since the second signature of one verifies nothing.
            assert p384.decode_public_key(parts(new)[1]) is not None, record["why"]
            breaks = [rule for rule, broken in (
                ("key_recorded", any(entry["public_key"] == new and (
                    owner == sender or "backup_key" in entry and (not gone or entry["from"] <= gone[0]))
                    for owner, entries in registry.items() for entry in entries)),
                ("earlier_part", any(part == had for entry in mine
                                     if entry["public_key"].startswith("kpk1.")
                                     for part, had in zip(parts(new), parts(entry["public_key"])))),
                ("earlier_backup_key", any(entry.get("backup_key") == backup for entry in mine) or backup in named),
                ("rotated_already", mine[-1]["from"] > level),
                ("level_out_of_range", level + 1 > sch.INT_MAX)) if broken]
            _alone(alone, breaks)
            assert did == (_first_broken(breaks, sch.ROTATING_RULES) or "rotated"), record["why"]
            done[did] += 1
            if did == "rotated":
                registry[sender] = mine + [{"from": level + 1, "public_key": new, "backup_key": backup}]
        assert registry == then["keys"], record["why"]
        # Nothing leaves the registry. A rotation writes one entry, for its sender, and one address gets one
        # entry in a block at most: the key that is current from the next level is never in doubt.
        assert set(then["keys"]) == set(before["keys"])
        senders = {tx["sender"] for tx in sent}
        for address, entries in then["keys"].items():
            was = before["keys"][address]
            assert entries[:len(was)] == was and len(entries) - len(was) in (0, 1), record["why"]
            assert len(entries) == len(was) or address in senders, record["why"]
            assert [entry["from"] for entry in entries] == sorted({entry["from"] for entry in entries})
            assert entries[-1]["from"] <= min(level + 1, sch.INT_MAX)
        # What section 9.12 asks of a registry still holds: a public key that signed what recorded it stands once,
        # an address takes no part of one of its earlier keys, and has no backup key twice.
        every = [entry["public_key"] for entries in then["keys"].values() for entry in entries
                 if not gone or "backup_key" in entry and entry["from"] in (*range(gone[0] + 1), level + 1)]
        assert len(every) == len(set(every)), record["why"]
        for entries in then["keys"].values():
            for half in (0, 1):
                halves = [parts(entry["public_key"])[half] for entry in entries if "backup_key" in entry]
                assert len(halves) == len(set(halves)), record["why"]
            backups = [entry["backup_key"] for entry in entries if "backup_key" in entry]
            assert len(set(backups)) == len(backups), record["why"]
    assert set(alone) == set(sch.ROTATING_RULES) and set(done) == {"rotated"} | set(sch.ROTATING_RULES)
    assert (done["rotated"], done["key_recorded"], done["earlier_part"], done["earlier_backup_key"],
            done["rotated_already"], done["level_out_of_range"]) == (16, 7, 5, 5, 1, 1)
    # One rotation of an address in a block: the first one that succeeds. One that failed does not count.
    twice = _why("rotations", "the second rotation of an address in one block fails")
    assert twice["then"]["did"] == ["rotated", "rotated_already"]
    senders = [tx["sender"] for tx in vectors.expand(twice["transactions"])]
    assert senders[0] == senders[1]
    again = _why("rotations", "a rotation that fails does not count")
    assert again["then"]["did"] == ["key_recorded", "rotated"]
    # What the chain does not refuse: a part of the key of another address, the backup key of another address.
    shared = _why("rotations", "a new key that has a part of the key of another address")
    assert shared["then"]["did"] == ["rotated", "rotated"]
    registry = vectors.expand(shared["then"])["keys"]
    halves = collections.Counter(half for entries in registry.values() for entry in entries
                                 for half in parts(entry["public_key"]))
    assert sorted(halves.values())[-2:] == [2, 2]                        # one ML-DSA part twice, one ECDSA part twice
    lent = _why("rotations", "a new backup key that another address has")
    assert lent["then"]["did"] == ["rotated", "rotated"]
    backups = collections.Counter(entry["backup_key"] for entries in vectors.expand(lent["then"])["keys"].values()
                                  for entry in entries)
    assert max(backups.values()) == 3
    # The last levels: a rotation in the block before the last one is current from the last level there is, and
    # the block of the last level records nothing for a level that does not exist.
    last, beyond = _why("rotations", "a rotation in the block of the level before the last"), \
        _why("rotations", "a rotation in the block of the last level")
    assert (last["before"]["level"], beyond["before"]["level"]) == (sch.INT_MAX - 1, sch.INT_MAX)
    assert last["transactions"] == beyond["transactions"]
    assert (last["then"]["did"], beyond["then"]["did"]) == (["rotated"], ["level_out_of_range"])
    newest = [entries[-1]["from"] for entries in last["then"]["keys"].values()]
    assert max(newest) == sch.INT_MAX
    # What no block holds is refused loudly: a sender that has no key at all, and a new key that passes no
    # check, whose second signature verifies nothing.
    start = vectors.expand(_why("rotations", "a rotation: the two new keys are recorded")["before"])
    sent = vectors.expand(_why("rotations", "a rotation: the two new keys are recorded")["transactions"])
    with pytest.raises(ValueError, match="a sender without a key"):
        sch.rotate(NETWORK, {**start, "keys": {}}, sent)
    not_a_key = vectors.expand({"$key": -301})
    with pytest.raises(ValueError, match="passes no check"):
        sch.rotate(NETWORK, start, [{**sent[0], "params": {**sent[0]["params"], "new_public_key": not_a_key}}])
    assert sch.rotate(NETWORK, start, sent)["did"] == ["rotated"]         # and the engine changed nothing it read
    assert start == vectors.expand(_why("rotations", "a rotation: the two new keys are recorded")["before"])
    # The document.
    assert _bullets("What a rotation does") == list(sch.ROTATING_RULES.values()) == \
        sch.rules()["What a rotation does"]
    part = PARTS["What a rotation does"]
    for sentence in ("`from` is `H` + 1", "the new key signs from level `H` + 1",
                     "a part of the key of another address is not refused",
                     "A rotation that failed does not count",
                     "A new public key that does not pass the check the note makes of a key before it is recorded",
                     "a block holds no rotation to such a key",
                     "A `rotate_key` can be the first transaction of its account",
                     "A validator and a guardian rotate like any account",
                     "the vectors name the first one, in the order of the list"):
        assert sentence in part, sentence
    titles = list(PARTS)
    assert titles[titles.index("The key a first transaction carries") + 1] == "What a rotation does"
    registry_text = PARTS["9.14 The key registry"] + PARTS["Key entry"]
    assert "Section 9.16 states these rules, and one more for the last level there is." in registry_text


def _prefixes(engine, before: dict, operations: list) -> list[dict]:
    """The tables an operation finds when its turn comes: what the ones before it left."""
    return [{**before, **{name: value for name, value in engine(before, operations[:i]).items() if name != "did"}}
            for i in range(len(operations))]


def test_what_a_delegation_does():
    assert len(FILE["delegations"]) == 27 and FILE["delegating_rules"] == sch.DELEGATING_RULES
    alone, done = {}, collections.Counter()
    bonded = lambda tables: sum(tables["balances"].values()) + sum(                          # noqa: E731
        holding["amount"] for holding in tables["delegations"].values())
    for record in FILE["delegations"]:
        before, operations, then = record["before"], record["operations"], record["then"]
        assert sch.delegate(before, operations) == then, record["why"]
        level, period = before["level"], before["delegation_unbonding_blocks"]
        for found, operation, did in zip(_prefixes(sch.delegate, before, operations), operations, then["did"]):
            sender, mine = operation["sender"], found["delegations"].get(operation["sender"])
            stakes = {entry["address"]: entry["stake"] for entry in found["validators"]}
            ending = mine is not None and "ends_at" in mine
            if operation["kind"] == "delegate_stake":
                assert set(operation) == {"sender", "kind", "amount", "params"} and operation["amount"] >= 1
                validator = operation["params"]["validator"]
                breaks = [rule for rule, broken in (
                    ("no_such_validator", validator not in stakes), ("own_validator", validator == sender),
                    ("other_validator", mine is not None and mine["validator"] != validator),
                    ("delegation_ending", ending),
                    ("stake_not_held", found["balances"].get(sender, 0) < operation["amount"])) if broken]
            else:
                assert set(operation) == {"sender", "kind"} and operation["kind"] == "undelegate_stake"
                breaks = [rule for rule, broken in (
                    ("no_delegation", mine is None), ("ending_already", ending),
                    ("release_out_of_range", _boundary(before) + period > sch.INT_MAX)) if broken]
            _alone(alone, breaks)
            assert did == (_first_broken(breaks, sch.DELEGATING_RULES) or
                           ("delegated" if operation["kind"] == "delegate_stake" else "ending")), record["why"]
            done[did] += 1
        # Nothing is minted and nothing is burned: what leaves a balance is bonded, and nothing returns here.
        assert bonded(then) == bonded(before) and then["validators"] == before["validators"]
        assert set(then) == {"did", *sch.DELEGATING_TABLES} and "consensus_set" not in then
        for who, holding in then["delegations"].items():
            levels = [tranche["level"] for tranche in holding["tranches"]]
            assert holding["amount"] == sum(tranche["amount"] for tranche in holding["tranches"]) > 0
            assert levels == sorted(set(levels)) and levels[-1] <= level
            # An end is due at the boundary of the level at which it is asked, and once asked it does not move.
            asked = before["delegations"].get(who, {}).get("ends_at")
            assert holding.get("ends_at") in ((asked,) if asked else (None, _boundary(before))), record["why"]
        # A delegation stands until it stops weighing: none leaves the table here.
        assert set(before["delegations"]) <= set(then["delegations"])
    assert set(alone) == set(sch.DELEGATING_RULES) and (done["delegated"], done["ending"]) == (8, 8)
    last = _why("delegations", "an end asked at the last level")
    beyond = _why("delegations", "one level later: the level of its releas")
    released = last["then"]["delegations"]["d3"]["ends_at"] + last["before"]["delegation_unbonding_blocks"]
    assert released <= sch.INT_MAX < released + last["before"]["weight_period_blocks"]
    assert beyond["before"]["level"] == last["before"]["level"] + 1 and beyond["then"]["did"] == ["release_out_of_range"]
    twice = _why("delegations", "the same sender delegates twice in the b")["then"]["delegations"]["d1"]
    assert twice == {"validator": "v", "amount": 500, "tranches": [{"level": 1000, "amount": 500}]}
    # The order of a block is part of what it does.
    one = _why("delegations", "a delegator adds to its delegation, and asks")
    other = _why("delegations", "the same two transactions in the other o")
    assert one["operations"] == other["operations"][::-1] and one["then"]["did"] == ["delegated", "ending"]
    assert other["then"]["did"] == ["ending", "delegation_ending"]
    assert _bullets("What a delegation does") == list(sch.DELEGATING_RULES.values()) == \
        sch.rules()["What a delegation does"]
    for sentence in ("The weight of the validator in `consensus_set` does not move",
                     "A validator can delegate to another validator.",
                     "The end of a delegation can be asked in the block that makes it",
                     "Nothing takes back an end that was asked.",
                     "An `undelegate_stake` whose sender has no delegation fails"):
        assert sentence in PARTS["What a delegation does"], sentence


def test_proposals_and_votes():
    assert len(FILE["proposals"]) == 28 and FILE["proposing_rules"] == sch.PROPOSING_RULES
    alone, done = {}, collections.Counter()
    engine = lambda before, operations: sch.govern(NETWORK, before, operations)             # noqa: E731
    open_votes = {"protocol": ("exploration", "adoption"), "treasury": ("voting",)}
    for record in FILE["proposals"]:
        before, operations, then = record["before"], record["operations"], record["then"]
        assert engine(before, operations) == then, record["why"]
        validators = {entry["address"] for entry in before["validators"]}
        bonds = {"protocol": before["protocol_bond"], "treasury": before["treasury_bond"]}
        paid = 0
        for found, operation, did in zip(_prefixes(engine, before, operations), operations, then["did"]):
            sender, params = operation["sender"], operation["params"]
            track = params["track"]
            listed = {proposal["proposal_id"]: proposal for proposal in found["governance"][track]}
            if operation["kind"] == "governance_propose":
                identifier = ref.H("kern.gov.id", NETWORK, ref.canonical_json(
                    {"submitter": sender, "payload": params["payload"], "salt": params["salt"]})).hex()
                rates = params["payload"].get("params", {})
                breaks = [rule for rule, broken in (
                    ("not_by_a_validator", track == "protocol" and sender not in validators),
                    ("known_proposal", identifier in listed),
                    ("crossed_rates", rates.get("i_min_ppm", 0) > rates.get("i_max_ppm", 1_000_000)),
                    ("floor_above_its_cap",
                     rates.get("fee_floor_base", 0) + 131_072 * rates.get("fee_floor_per_byte", 0) > 100_000_000),
                    ("bond_not_held", found["balances"].get(sender, 0) < bonds[track])) if broken]
                paid += 0 if breaks else bonds[track]
            else:
                assert operation["kind"] == "governance_vote" and set(params) == {"track", "proposal_id", "vote"}
                named = listed.get(params["proposal_id"])
                breaks = [rule for rule, broken in (
                    ("voter_not_a_validator", sender not in validators), ("unknown_proposal", named is None),
                    ("vote_not_open", named is not None and named["phase"] not in open_votes[track])) if broken]
            _alone(alone, breaks)
            assert did == (_first_broken(breaks, sch.PROPOSING_RULES) or
                           ("submitted" if operation["kind"] == "governance_propose" else "voted")), record["why"]
            done[did] += 1
        # A bond leaves a balance and is held by the proposal: nothing else moves an amount.
        assert sum(before["balances"].values()) - sum(then["balances"].values()) == paid
        for track in ("protocol", "treasury"):
            old, new = before["governance"][track], then["governance"][track]
            assert [proposal["proposal_id"] for proposal in new[:len(old)]] == [p["proposal_id"] for p in old]
            for proposal in new[len(old):]:
                assert (proposal["submitted_at"], proposal["phase"], proposal["bond"]) == \
                    (before["level"], "submitted", bonds[track])
                assert not any(proposal[name] for name in proposal if name.endswith("votes"))
            for was, now in zip(old, new):
                assert {name: value for name, value in now.items() if not name.endswith("votes")} == \
                    {name: value for name, value in was.items() if not name.endswith("votes")}
                if track == "protocol":
                    for phase in ("exploration", "adoption"):
                        first, kept = was[phase + "_votes"], now[phase + "_votes"]
                        assert {voter: kept[voter] for voter in first} == first       # a first vote stands
                    pairs = [(double["voter"], double["phase"]) for double in now["double_votes"]]
                    assert len(pairs) == len(set(pairs)) and now["double_votes"][:len(was["double_votes"])] == \
                        was["double_votes"]
                    assert all(double == {**double, "level": before["level"], "reported": False}
                               for double in now["double_votes"][len(was["double_votes"]):])
    assert set(alone) == set(sch.PROPOSING_RULES) and (done["submitted"], done["voted"]) == (10, 14)
    contrary = _why("proposals", "the same vote again changes nothing; ano")
    assert [operation["params"]["vote"] for operation in contrary["operations"]] == ["yes", "yes", "no", "abstain"]
    after = contrary["then"]["governance"]["protocol"][0]
    assert after["exploration_votes"] == {"v": "yes"} and after["double_votes"] == [
        {"voter": "v", "phase": "exploration", "level": 1000, "reported": False}]
    replaced = _why("proposals", "on the treasury track a vote is recorded")["then"]["governance"]["treasury"][0]
    assert replaced["votes"] == {"v": "no", "w": "abstain"} and "double_votes" not in replaced
    asked = _why("proposals", "an account that is no validator submits a treasury proposal")
    assert asked["operations"][0]["params"]["payload"]["recipients"][0]["amount"] == 1_000_000
    assert asked["then"]["did"] == ["submitted"] and "treasury" not in asked["before"]
    assert "x" in asked["before"]["balances"] and "x" not in asked["then"]["balances"]
    alone_rate = _why("proposals", "two equal rates, and an `i_min_ppm` alon")
    assert [operation["params"]["payload"]["params"] for operation in alone_rate["operations"]] == \
        [{"i_min_ppm": 60_000, "i_max_ppm": 60_000}, {"i_min_ppm": 1_000_000}]
    assert _bullets("Proposals and votes") == list(sch.PROPOSING_RULES.values()) == sch.rules()["Proposals and votes"]
    for sentence in ("A treasury proposal can ask for more than the treasury holds when it is submitted",
                     "A vote that contradicts the first one of its validator is an operation that succeeds",
                     "a vote sent at that level is counted", "a vote sent at that level fails",
                     "only a validator submits to the protocol track, and only validators vote"):
        assert sentence in PARTS["Proposals and votes"], sentence


def test_what_an_attestation_does():
    assert len(FILE["attestations"]) == 11 and FILE["attesting_rules"] == sch.ATTESTING_RULES
    alone, done = {}, collections.Counter()
    engine = lambda before, operations: sch.attest(NETWORK, before, operations)             # noqa: E731
    held = lambda tables: sum(tables["balances"].values()) + sum(                            # noqa: E731
        attestation["bond"] for attestation in tables["attestations"].values())
    for record in FILE["attestations"]:
        before, operations, then = record["before"], record["operations"], record["then"]
        assert engine(before, operations) == then, record["why"]
        recorded = {}
        for found, operation, did in zip(_prefixes(engine, before, operations), operations, then["did"]):
            sender, params = operation["sender"], operation["params"]
            if operation["kind"] == "attest":
                assert set(operation) == {"sender", "kind", "nonce", "amount", "params"}
                breaks = ["amount_not_held"] if found["balances"].get(sender, 0) < operation["amount"] else []
                if not breaks:
                    identifier = ref.H("kern.attestation.id", NETWORK, ref.canonical_json(
                        {"issuer": sender, "schema_id": params["schema_id"], "subject": params["subject"],
                         "claim": params["claim"], "attest_nonce": operation["nonce"]})).hex()
                    recorded[identifier] = {"issuer": sender, **params, "bond": operation["amount"],
                                            "issued_at": before["level"], "slashed": False}
            else:
                assert operation["kind"] == "revoke_attestation" and set(params) == {"attestation_id"}
                named = found["attestations"].get(params["attestation_id"])
                breaks = ["unknown_attestation"] if named is None else [rule for rule, broken in (
                    ("not_the_issuer", named["issuer"] != sender), ("revoked_already", "revoked_at" in named),
                    ("slashed_attestation", named["slashed"])) if broken]
                if not breaks and params["attestation_id"] in recorded:
                    recorded[params["attestation_id"]]["revoked_at"] = before["level"]
            _alone(alone, breaks)
            assert did == (_first_broken(breaks, sch.ATTESTING_RULES) or
                           ("attested" if operation["kind"] == "attest" else "revoked")), record["why"]
            done[did] += 1
        # A bond leaves a balance and is held by its attestation; a revocation returns nothing.
        assert held(then) == held(before) and set(then["attestations"]) == set(before["attestations"]) | set(recorded)
        assert all(then["attestations"][identifier] == attestation for identifier, attestation in recorded.items())
        for identifier, was in before["attestations"].items():
            now = then["attestations"][identifier]
            assert {**now, "revoked_at": 0} == {**was, "revoked_at": 0} and now["bond"] == was["bond"]
            assert now.get("revoked_at") in (was.get("revoked_at"), before["level"])
    assert set(alone) == set(sch.ATTESTING_RULES) and (done["attested"], done["revoked"]) == (4, 3)
    assert _bullets("What an attestation does") == list(sch.ATTESTING_RULES.values()) == \
        sch.rules()["What an attestation does"]
    for sentence in ("The bond does not return then", "an issuer that states one thing twice has two attestations",
                     "An attestation can be recorded and revoked in one block."):
        assert sentence in PARTS["What an attestation does"], sentence


class Interpreted:
    """The language as the interpreter of the node speaks it. The questions
    an engine of the reference asks are put to `kern.skald`, and what it
    answers is kept in the form a vector carries it in (`language`)."""

    def __init__(self) -> None:
        self.language: dict[str, dict] = {}

    def says(self, position: int, question: dict):
        import copy

        import kern.skald as skald
        from kern.skald.typecheck import type_check
        said, asks, code = self.language.setdefault(str(position), {}), question["asks"], question["code"]
        given = question.get("receives")
        if given is not None:
            said["receives"] = copy.deepcopy(given)
        try:
            if asks == "declares":
                if type_check(code):
                    return None
                said[asks] = {field.name: field.type_ for field in skald.parse(code).storage_schema}
            elif asks == "takes":
                entry = skald.parse(code).functions.get(question["entry"])
                if entry is None or entry.kind != "entry":
                    return None
                said[asks] = {parameter.name: parameter.type_ for parameter in entry.params}
            elif asks == "holds":
                said[asks] = False
                kept = skald.interpret_origination(code, copy.deepcopy(given["storage"]), sender=given["sender"],
                                                   self_addr=given["self"], balance=given["balance"])
                assert kept == given["storage"] and given["amount"] == 0
                said[asks] = True
            else:
                said[asks] = skald.interpret_call(
                    code, copy.deepcopy(given["storage"]), question["entry"], copy.deepcopy(question["params"]),
                    sender=given["sender"], amount=given["amount"], self_addr=given["self"], balance=given["balance"])
        except Exception:                               # whatever an operation raises, it fails: the node does so
            return said.get(asks)
        return said[asks]

    def done(self) -> None:
        pass


def test_what_a_contract_does():
    """Originations and calls, around the language. What the vectors say of
    the language is what the interpreter of the node says: the same
    questions are put to it, and its answers are the `language` of each
    vector, to the last member."""
    import kern.skald as skald
    assert len(FILE["contracts"]) == 31 and FILE["contract_rules"] == sch.CONTRACT_RULES
    vectors, alone, done = sv.Vectors(NETWORK), {}, collections.Counter()
    asked: collections.Counter = collections.Counter()

    def is_an_address(value) -> bool:
        try:
            sch.address_hash(NETWORK, value)
        except ValueError:
            return False
        return True

    def weigh(value: dict) -> int:
        return len(ref.canonical_json(value))

    types = {"int": lambda value: type(value) is int, "bool": lambda value: type(value) is bool,
             "string": lambda value: type(value) is str,
             "address": is_an_address}
    for record in FILE["contracts"]:
        before, sent, then = record["before"], vectors.expand(record["transactions"]), record["then"]
        assert all(sch.verdict("transaction", tx, NETWORK) == "accepted" for tx in sent), record["why"]
        assert sch.contract(NETWORK, before, sent, sch.Said(record["language"])) == then, record["why"]
        # The interpreter of the node, asked the same questions, says what the vector says.
        spoken = Interpreted()
        assert sch.contract(NETWORK, before, sent, spoken) == then, record["why"]
        assert spoken.language == record["language"], record["why"]
        tables = {"balances": dict(before["balances"]), "contracts": dict(before["contracts"])}
        for position, (tx, did) in enumerate(zip(sent, then["did"])):
            said, sender = record["language"].get(str(position), {}), tx["sender"]
            asked.update(said.keys())
            if tx["kind"] == "originate":
                named, declared = tx["initial_storage"], said.get("declares")
                address = ref.contract_address(NETWORK, sch.transaction_id(NETWORK, tx))
                breaks = ["code_refused"] if declared is None else [rule for rule, broken in (
                    ("fields_out_of_bounds", len(declared) > 256 or any(len(name) > 64 for name in declared)),
                    ("undeclared_field", any(name not in declared for name in named)),
                    ("wrong_value", any(name in declared and not types[declared[name]](value)
                                        for name, value in named.items())),
                    ("address_not_named", any(type_ == "address" and name not in named
                                              for name, type_ in declared.items())),
                    ("invariant_refused", said.get("holds") is False)) if broken]
                if not breaks:
                    first = {name: named.get(name, {"int": 0, "bool": False, "string": ""}.get(type_))
                             for name, type_ in declared.items()}
                    assert said["receives"] == {"sender": sender, "amount": 0, "self": address,
                                                "balance": tables["balances"].get(address, 0), "storage": first}
                    made = {"code": tx["code"], "storage": first}
                    breaks = ["adds_too_much"] if weigh(made) > before["contract_bytes_per_block"] else []
                    if not breaks:
                        tables["contracts"][address] = made
            else:
                contract, amount = tables["contracts"].get(tx["recipient"]), tx["amount"]
                breaks = [rule for rule, broken in (
                    ("not_a_contract", contract is None),
                    ("payment_not_held", tables["balances"].get(sender, 0) < amount)) if broken]
                if not breaks:
                    takes = said.get("takes")
                    if takes is None or set(takes) != set(tx["params"]) or not all(
                            types[takes[name]](value) for name, value in tx["params"].items()):
                        breaks = ["wrong_parameters"]
                    elif "leaves" not in said:
                        breaks = ["execution_refused"]
                    elif weigh(said["leaves"]) > weigh(contract["storage"]) + before["contract_bytes_per_block"]:
                        breaks = ["adds_too_much"]
                if "receives" in said:
                    # The amount of the call is in the balance the execution is given, and has not moved yet.
                    assert said["receives"] == {
                        "sender": sender, "amount": amount, "self": tx["recipient"],
                        "balance": tables["balances"].get(tx["recipient"], 0) + amount,
                        "storage": contract["storage"]}, record["why"]
                if not breaks:
                    tables["balances"][sender] -= amount
                    tables["balances"][tx["recipient"]] = tables["balances"].get(tx["recipient"], 0) + amount
                    tables["contracts"][tx["recipient"]] = {**contract, "storage": said["leaves"]}
            _alone(alone, breaks)
            assert did == (_first_broken(breaks, sch.CONTRACT_RULES) or
                           ("originated" if tx["kind"] == "originate" else "called")), (record["why"], position)
            done[did] += 1
        tables["balances"] = {address: amount for address, amount in tables["balances"].items() if amount}
        assert tables == {"balances": then["balances"], "contracts": then["contracts"]}, record["why"]
        assert sum(then["balances"].values()) == sum(before["balances"].values())        # an execution pays nobody
    assert set(alone) == set(sch.CONTRACT_RULES) and (done["originated"], done["called"]) == (8, 8)
    assert set(asked) == {"declares", "receives", "holds", "takes", "leaves"}
    # The bounds are those of the interpreter: 256 fields are kept and 257 are not, a name of 64 characters is a
    # name and one of 65 is not, and the deepest statement the language reads is 64 levels deep.
    assert (skald.MAX_STEPS, skald.MAX_DEPTH, skald.MAX_TEXT_BYTES) == (10_000, 64, sch.LIMITS["value_bytes"])
    assert sch.LIMITS["contract_fields"] == 256 and sch.NAME.inner.high == 64
    refused = vectors.expand(_why("contracts", "a code that does not read, a code whose ")["transactions"])
    assert len(refused) == 3 and refused[2]["code"].count("+") == 63          # a sum of 64 terms
    for tx in refused:
        with pytest.raises(skald.SkaldError):
            skald.interpret_origination(tx["code"], None)
    assert skald.interpret_origination(refused[2]["code"].replace("1 + ", "", 1), None) == {"n": 0}
    paid = _why("contracts", "a call that moves 3 mukrn to a contract ")
    assert paid["language"]["0"]["receives"]["balance"] == 8 and paid["language"]["0"]["leaves"]["count"] == 8
    closed = _why("contracts", "a `require` that refuses: the contract i")
    assert closed["then"] == {"did": ["execution_refused"],
                              **{name: closed["before"][name] for name in ("balances", "contracts")}}
    assert vectors.expand(closed["transactions"])[0]["amount"] == 9
    assert _bullets("What a contract does") == list(sch.CONTRACT_RULES.values()) == sch.rules()["What a contract does"]
    part = PARTS["What a contract does"]
    for sentence in ("An execution pays nobody: it leaves a storage, and nothing else.",
                     "The amount of a call that fails does not move.",
                     "A field of the type `address` has no default", "No rule of structure version 1 reads `gas_limit`",
                     "Neither the reference nor the Go program has an interpreter of the language.",
                     "that two clients execute a contract the same way is for the tests of the language to show"):
        assert sentence in part, sentence
    # The reference does not use the interpreter, and neither does the builder of the vectors.
    for name in ("schema_reference.py", "schema_vectors.py"):
        source = (ROOT / "tests" / name).read_text(encoding="utf-8")
        assert "import kern" not in source and "from kern" not in source, name


def test_a_chain_of_eight_blocks_holds_the_kinds_the_document_names(read):
    """Eight blocks from a first state whose periods are a few blocks long.
    The interpreter of the node says of their contracts what the vectors
    say, and each account carries its key once, in its first transaction."""
    vectors, objects = sv.Vectors(NETWORK), dict(read["objects"])
    chain = [record for record in FILE["transitions"] if record["from"] == "state_quick" and "name" in record]
    while True:
        following = [record for record in FILE["transitions"] if record["from"] == chain[-1].get("name")]
        if not following:
            break
        chain += following
    assert [record["from"] for record in chain] == ["state_quick"] + [f"after_quick_{n}" for n in range(1, 8)]
    start, state, kinds, carried = objects["state_quick"], objects["state_quick"], set(), {}
    constants = start["constants"]
    assert [constants[name] for name in ("epoch_blocks", "weight_period_blocks", "protocol_exploration_blocks")] == \
        [2, 4, 2]
    states = [start]
    for record in chain:
        block = vectors.expand(record["block"])
        spoken = Interpreted()
        result = sch.apply(NETWORK, state, block, spoken)
        assert result["valid"] and result["failed"] == record["then"]["failed"], record["why"]
        assert spoken.language == record.get("language", {}), record["why"]
        for tx in block["transactions"]:
            kinds.add(tx["kind"])
            assert ("public_key" in tx) == (tx["sender"] not in state["keys"] and tx["sender"] not in carried)
            assert ("backup_key" in tx) == ("public_key" in tx)
            if "public_key" in tx:
                carried[tx["sender"]] = (block["header"]["level"], tx["public_key"], tx["backup_key"])
        state = result["state"]
        states.append(state)
    # Ten kinds: the eight of the last four parts of section 9.16, and two more. The other five kinds are in
    # the whole blocks that are not of this chain, a `rotate_key` among them.
    stated = {"delegate_stake", "undelegate_stake", "governance_propose", "governance_vote", "attest",
              "revoke_attestation", "originate", "call"}
    assert kinds == stated | {"release_payment", "slash_equivocation"} and len(kinds) == 10
    assert set(sch.KINDS) - kinds == {"transfer", "cancel_payment", "slash_consensus_equivocation",
                                      "slash_attestation_equivocation", "rotate_key"}
    others = [record for record in FILE["transitions"] if record not in chain]
    assert set(sch.KINDS) - kinds <= {tx["kind"] for record in others
                                      for tx in vectors.expand(record["block"])["transactions"]}
    titles = list(PARTS)
    parts_of_916 = titles[titles.index("9.16 What a block does to the state") + 1:
                          titles.index("9.17 The arithmetic of a block")]
    assert parts_of_916[-4:] == ["What a delegation does", "Proposals and votes", "What an attestation does",
                                 "What a contract does"]
    # Every key the chain recorded is the key its account carried, from the level of that block.
    assert len(carried) == 4 and set(state["keys"]) == set(start["keys"]) | set(carried)
    for address, (level, key, backup) in carried.items():
        assert state["keys"][address] == [{"from": level, "public_key": key, "backup_key": backup}]
        assert ref.account_address(NETWORK, ref.key_from_text(key), ref.backup_key_from_text(backup)) == address
    a, b, c = (validator["address"] for validator in start["validators"])
    protocol = [s["governance"]["protocol"][0] if s["governance"]["protocol"] else None for s in states]
    treasury = [s["governance"]["treasury"][0] if s["governance"]["treasury"] else None for s in states]
    assert [p and p["phase"] for p in protocol] == [None, "submitted", "exploration", "exploration", "cooldown",
                                                    "adoption", "adoption", "rejected", "rejected"]
    assert [p and p["phase"] for p in treasury] == [None, None, "submitted", "voting", "voting", "passed", "executed",
                                                    "executed", "executed"]
    # A vote sent at the level at which the vote opens fails, and one sent at its last level is counted.
    assert chain[1]["then"]["failed"] == [0, 1] and protocol[2]["exploration_votes"] == {}
    assert protocol[3]["exploration_votes"] == {a: "yes", b: "no"} and protocol[4]["exploration_votes"][c] == "yes"
    assert not sch.tally(states[3]["consensus_set"], protocol[3]["exploration_votes"], "protocol")["passes"]
    assert sch.tally(states[3]["consensus_set"], protocol[4]["exploration_votes"], "protocol")["passes"]
    # A vote that contradicts the first one is recorded, then reported, and the slash bites at the boundary that comes a
    # wait later: 30 parts in 100 of the stake.
    assert protocol[3]["double_votes"] == [{"voter": b, "phase": "exploration", "level": 3, "reported": False}]
    assert protocol[5]["double_votes"][0]["reported"] is True
    stakes = lambda s: [validator["stake"] for validator in s["validators"]]              # noqa: E731
    weights = lambda s: [entry["stake"] for entry in s["consensus_set"]]                   # noqa: E731
    waits = {"validator": b, "offence": 3, "due": 8,
             "reporter": vectors.expand(chain[4]["block"])["transactions"][2]["sender"]}
    assert [s["pending_slashes"] for s in states] == [[]] * 5 + [[waits]] * 3 + [[]]
    assert stakes(states[7]) == [300_000_000, 100_000_000, 200_000_000] == weights(states[3])
    assert stakes(states[8]) == [300_000_000, 70_000_000, 200_000_000]
    # A delegation weighs from the first boundary that comes a wait after it, two levels here, and until its end is due.
    first, second = (vectors.expand(chain[n]["block"])["transactions"][at]["sender"] for n, at in ((0, 0), (3, 1)))
    assert [[s["delegations"].get(who, {}).get("ends_at") for s in states[1:]] for who in (first, second)] == \
        [[None] * 4 + [8, 8, 8, None], [None] * 6 + [12, 12]]
    assert [first in s["delegations"] for s in states] == [False] + [True] * 7 + [False]
    assert [weights(s)[0] for s in states] == [300_000_000] * 4 + [330_000_000] * 4 + [300_000_000]
    assert [weights(s)[1] for s in states] == [100_000_000] * 8 + [90_000_000]
    # The weights of the period before are those of its last level, from its boundary to the next.
    before = [[entry["stake"] for entry in s["previous_consensus_set"]] for s in states]
    assert before == [weights(start)] * 4 + [weights(states[3])] * 4 + [weights(states[7])]
    # The bond of an attestation returns two levels after its revocation, and the bond of a payment with it.
    (identifier,) = states[1]["attestations"]
    assert [s["attestations"][identifier]["bond"] for s in states[1:5]] == [1_000, 1_000, 1_000, 0]
    assert states[2]["attestations"][identifier]["revoked_at"] == 2 == 4 - constants["attestation_unbonding_blocks"]
    assert (treasury[6]["ended_at"], "bond" in treasury[6], "bond" in treasury[5]) == (6, False, True)
    # The contract: created and called in one block, a call that fails leaves it, a later call finds it.
    (contract,) = states[1]["contracts"]
    assert [s["contracts"][contract]["storage"]["count"] for s in states[1:]] == [7, 7, 7, 7, 7, 10, 10, 10]
    assert states[1]["balances"][contract] == 7 == states[8]["balances"][contract]
    for sentence in ("a chain of eight blocks from a first state whose periods are a few blocks long. That chain holds "
                     "ten kinds of transactions: the eight whose operation section 9.16 states in its last four parts, "
                     "a `release_payment` and a `slash_equivocation`.",
                     "the first transaction of a guardian releases a payment",
                     "Five blocks that a key makes invalid follow, one for each of the five rules of the key a first "
                     "transaction carries (section 9.16), and then the last of them on a state that makes it valid."):
        assert sentence in PARTS["9.18 A whole block"], sentence
    assert "which holds every kind of transaction" not in PARTS["9.18 A whole block"]
    # The six blocks that follow the chain: one for each rule of a key, and the twin of the last one. The six
    # that hold a `rotate_key` come after them, and then the seven blocks on the lowest constants, the last of
    # the file.
    after = FILE["transitions"][FILE["transitions"].index(chain[-1]) + 1:]
    assert [record.get("rule") for record in after[:6]] == list(sch.KEY_RULES) + [None]
    assert after[5]["block"]["transactions"] == after[4]["block"]["transactions"]
    assert len(after) == 19 and all(any(tx["kind"] == "rotate_key" for tx in record["block"]["transactions"])
                                    for record in after[6:12])
    assert [record["from"] for record in after[12:]] == \
        ["state_shortest"] + [f"after_shortest_{n}" for n in range(1, 7)]


def test_a_chain_of_seven_blocks_on_the_lowest_value_of_every_constant(read):
    """Seven blocks from the first state of the chain of eight, with every
    constant at the lowest value of its range. What is due a period later
    is due in the same block, or in one of the next three: the bond of an
    attestation returns in the block of its revocation, the snapshot is
    taken again at every other level, each vote is open at one level, and a
    slashed vote is recorded and forgotten by one block."""
    vectors, objects = sv.Vectors(NETWORK), dict(read["objects"])
    chain = FILE["transitions"][-7:]
    assert [record["from"] for record in chain] == ["state_shortest"] + [f"after_shortest_{n}" for n in range(1, 7)]
    assert [record["name"] for record in chain] == [f"after_shortest_{n}" for n in range(1, 8)]
    assert not any(record["from"].endswith(tuple(record["name"] for record in chain)) or
                   record["from"] == "state_shortest" for record in FILE["transitions"][:-7])
    start, quick = objects["state_shortest"], objects["state_quick"]
    constants = start["constants"]
    # The state of the chain of eight, and the lowest value of the range of every constant: one less is refused.
    assert {name: value for name, value in start.items() if name != "constants"} == \
        {name: value for name, value in quick.items() if name != "constants"}
    assert constants == objects["state_lowest"]["constants"] != quick["constants"]
    longer = ("weight_period_blocks", "delegation_unbonding_blocks")
    for name, type_, _ in sch.CONSTANTS.fields:
        assert sch.verdict("state", {**start, "constants": {**constants, name: constants[name] - 1}}, NETWORK) == \
            ("inconsistent" if name in longer else "out_of_range"), name
    assert {name for name, value in constants.items() if value == 0} == \
        {"attestation_unbonding_blocks", "protocol_bond", "treasury_bond"}
    assert all(value == 1 for name, value in constants.items() if name.endswith(("_blocks", "_seconds"))
               and name not in ("attestation_unbonding_blocks", *longer))
    # An epoch and a wait, and that period and a window of reports.
    assert (constants["weight_period_blocks"], constants["delegation_unbonding_blocks"]) == (2, 3)
    state, states, kinds = start, [start], set()
    for record in chain:
        block = vectors.expand(record["block"])
        result = sch.apply(NETWORK, state, block, sch.Said(None))
        assert result["valid"] and result["failed"] == record["then"]["failed"] and "language" not in record
        kinds |= {tx["kind"] for tx in block["transactions"]}
        assert result["state"] == vectors.edited(state, record["then"]["remove"], record["then"]["set"])
        state = result["state"]
        states.append(state)
        assert state["constants"] == constants and state["level"] == len(states) - 1
    assert kinds == {"attest", "revoke_attestation", "delegate_stake", "undelegate_stake", "governance_propose",
                     "governance_vote", "release_payment", "slash_consensus_equivocation"}
    assert [record["then"]["failed"] for record in chain] == [[], [0], [], [3], [2], [], []]
    a, b, c = (validator["address"] for validator in start["validators"])
    blocks = [vectors.expand(record["block"])["transactions"] for record in chain]
    million = 1_000_000
    stakes = lambda s: [validator["stake"] for validator in s["validators"]]              # noqa: E731
    weights = lambda s: [entry["stake"] for entry in s["consensus_set"]]                   # noqa: E731
    # The bond of an attestation returns in the block of its revocation: it is held 0 block.
    (identifier,) = states[1]["attestations"]
    statement, revocation = blocks[0][:2]
    assert (statement["kind"], statement["amount"], revocation["kind"]) == ("attest", 1_000, "revoke_attestation")
    assert states[1]["attestations"][identifier] == {
        "issuer": statement["sender"], **statement["params"], "bond": 0, "issued_at": 1, "revoked_at": 1,
        "slashed": False}
    assert states[1]["balances"][statement["sender"]] == start["balances"][statement["sender"]] - 2 * 1000
    # The snapshot is taken again at every other level, and counts what waited one level: a delegation weighs from the
    # boundary after the block that makes it, and stops at the one after its end is asked. It returns three levels
    # later.
    delegator = blocks[0][2]["sender"]
    assert weights(start) == stakes(start) == [300 * million, 100 * million, 200 * million]
    assert [weights(s)[1] // million for s in states] == [100, 100, 120, 120, 100, 100, 70, 70]
    assert states[2]["delegations"][delegator]["ends_at"] == 4 and states[4]["delegations"] == {}
    (leaving,) = states[4]["delegation_unbonding"]
    assert (leaving["delegator"], leaving["unbonding_from"], leaving["release_at"]) == (delegator, 4, 7)
    left = {**leaving, "amount": 14 * million, "tranches": [{"level": 1, "amount": 14 * million}]}
    assert [s["delegation_unbonding"] for s in states] == [[]] * 4 + [[leaving], [leaving], [left], []]
    # Each phase is one level long, and each vote is open at one level: a vote sent a level earlier fails.
    protocol = [s["governance"]["protocol"][0] if s["governance"]["protocol"] else None for s in states]
    treasury = [s["governance"]["treasury"][0] if s["governance"]["treasury"] else None for s in states]
    assert [p and p["phase"] for p in protocol] == [None, "submitted", "exploration", "cooldown", "adoption",
                                                    "activated", None, None]
    assert [p and p["phase"] for p in treasury] == [None, "submitted", "voting", "passed", "executed", None, None, None]
    assert (protocol[1]["bond"], treasury[1]["bond"]) == (0, 0)
    assert blocks[1][0]["kind"] == "governance_vote" and protocol[2]["exploration_votes"] == {}
    assert protocol[3]["exploration_votes"] == protocol[5]["adoption_votes"] == treasury[3]["votes"] == \
        {a: "yes", c: "yes"}
    assert protocol[4]["adoption_votes"] == {} and (protocol[5]["ended_at"], treasury[4]["ended_at"]) == (5, 4)
    # The two other guardians release the payment at the one level at which they can: the vote ended at level
    # 3, they wait one level, and the payment waits one level.
    ends = sch.phase_ends("treasury", treasury[3], constants)
    assert ends["voting"] + constants["guardian_delay_blocks"] == 4 == ends["passed"]
    releases = blocks[3][:2]
    assert [tx["sender"] for tx in releases] == start["guardians"][1:] and all(tx["fee"] == 0 for tx in releases)
    payment = {"phase": "passed", "voted": ends["voting"], "total": 5 * million, "to_itself": 0}
    waiting = {"level": 4, "guardians": start["guardians"],
               "treasury": states[3]["balances"][start["treasury_address"]], "treasury_bond": 0,
               "guardian_delay_blocks": 1, "payments": {treasury[3]["proposal_id"]: payment}}
    released = [{"sender": tx["sender"], "kind": tx["kind"], "proposal_id": tx["params"]["proposal_id"]}
                for tx in releases]
    assert sch.guard(waiting, released)["did"] == ["recorded", "paid"]
    assert sch.guard({**waiting, "level": 3}, released)["did"] == ["too_early", "too_early"]
    assert not set(start["guardians"][1:]) & (set(start["keys"]) | set(states[4]["balances"]))
    assert all(states[4]["keys"][guardian][0]["from"] == 4 for guardian in start["guardians"][1:])
    # A slashed vote is recorded and forgotten by one block: the same report finds it later in that block, and
    # in the next block the offence is too old.
    reports = [tx for tx in blocks[3] if tx["kind"] == "slash_consensus_equivocation"]
    vote = {name: reports[0]["params"]["msg_a"][name] for name in ("validator", "kind", "level", "round")}
    assert vote == {"validator": b, "kind": "endorse", "level": 3, "round": 0} and len(reports) == 2
    assert reports[0]["params"] == reports[1]["params"] == blocks[4][2]["params"]

    def reported(found: dict, level: int, operations: list) -> dict:
        tables = {name: found[name] for name in ("validators", "delegations", "delegation_unbonding", "attestations",
                                                 "consensus_slashes", "pending_slashes")}
        return sch.slash({"level": level, "protocol": found["governance"]["protocol"], **tables,
                          **{name: constants[name] for name in ("report_window_blocks", "weight_period_blocks",
                                                                "backup_key_delay_blocks")}},
                         operations)

    said = reported(states[3], 4, reports)
    assert said["did"] == ["reported", "slashed_already"] and said["consensus_slashes"] == [vote]
    assert reported(states[4], 5, blocks[4][2:])["did"] == ["too_old"]
    assert all(s["consensus_slashes"] == [] for s in states)
    # The slash waits one level, then the boundary of level 6. It bites a level before the block that releases the
    # delegation that stopped weighing at the level after the offence.
    assert [s["pending_slashes"] for s in states] == [[]] * 4 + [said["pending_slashes"]] * 2 + [[]] * 2
    assert said["pending_slashes"] == [{"validator": b, "offence": 3, "reporter": reports[0]["sender"], "due": 6}]
    assert stakes(states[5]) == stakes(start) and stakes(states[6]) == [300 * million, 70 * million, 200 * million]
    assert states[7]["balances"][delegator] == states[5]["balances"][delegator] + 14 * million
    assert states[6]["balances"][reports[0]["sender"]] == states[5]["balances"][reports[0]["sender"]] + 3 * million
    # The parameters change once the second vote is counted, after the reward of that block: the block after
    # it shares its reward by the new `treasury_share_ppm`.
    assert states[4]["parameters"] == start["parameters"]
    assert states[5]["parameters"] == {**start["parameters"], "treasury_share_ppm": 100_000} == states[6]["parameters"]
    burned = (0, 27 * million + 6 * million)               # by the slash of level 6: of the stake, and of the tranche
    shared = [(after["total_supply"] - before["total_supply"] + gone,
               after["balances"][start["treasury_address"]] - before["balances"][start["treasury_address"]])
              for gone, before, after in zip(burned, states[4:6], states[5:7])]
    assert [minted * ppm // million for (minted, _), ppm in zip(shared, (50_000, 100_000))] == \
        [share for _, share in shared] == [1_330, 2_661]
    assert states[6]["governance"] == {"protocol": [], "treasury": []} == start["governance"]
    for sentence in ("Seven blocks follow on the first state of that chain with every constant at the lowest value "
                     "of its range (section 9.12): periods and phases of one block, an epoch of one block, a period "
                     "of the weights of two and a delegation held for three, a bond of an attestation that is held no "
                     "block at all, and no bond for a proposal.",
                     "the bond of an attestation returns in the block of its revocation",
                     "a slashed vote is recorded and forgotten by one block"):
        assert sentence in PARTS["9.18 A whole block"], sentence


def test_a_whole_block_leads_to_a_state_that_keeps_every_rule(read):
    """Whole blocks on whole states, read as a second program reads them:
    the state a block leads to is the first state with what the vector
    removes and puts in place, it keeps every rule of section 9.12, and its
    root is in the header of the block."""
    assert len(FILE["transitions"]) == 77 and FILE["whole_block_rules"] == sch.WHOLE_BLOCK_RULES
    vectors, objects = sv.Vectors(NETWORK), dict(read["objects"])
    invalid: collections.Counter = collections.Counter()
    kinds: set[str] = set()
    written: set[str] = set()
    lost: set[str] = set()
    for record in FILE["transitions"]:
        state, block = objects[record["from"]], vectors.expand(record["block"])
        assert sch.verdict("state", state, NETWORK) == "accepted" == sch.verdict("block", block, NETWORK), record["why"]
        header = block["header"]
        assert header["proposer"] in [validator["address"] for validator in state["validators"]]
        result = sch.apply(NETWORK, state, block, sch.Said(record.get("language")))
        if "rule" in record:
            assert "then" not in record and "name" not in record            # an invalid block leads to no state
            assert result == {"valid": False, **{name: record[name] for name in ("rule", "at") if name in record}}
            assert record["rule"] in {**sch.WHOLE_BLOCK_RULES, **sch.BLOCK_RULES, **sch.KEY_RULES}
            invalid[record["rule"]] += 1
            continue
        then = record["then"]
        after = vectors.edited(state, then["remove"], then["set"])
        assert result["valid"] and result["failed"] == then["failed"], record["why"]
        assert ref.canonical_json(result["state"]) == ref.canonical_json(after), record["why"]
        assert sv.pin(ref.canonical_json(after)) == {"bytes": then["bytes"], "pin": then["pin"]}
        assert sv.difference(state, after) == (then["remove"], then["set"])
        # The state the block leads to keeps every rule of section 9.12, the sum of its supply among them, and
        # its root, by the function it names, is the one of the header.
        assert sch.verdict("state", after, NETWORK) == "accepted", record["why"]
        assert sch.state_root(NETWORK, after).hex() == then["state_root"] == header["state_root"]
        assert after["level"] == header["level"] == state["level"] + 1 and after["total_supply"] == sch.held(after)
        kinds |= {tx["kind"] for tx in block["transactions"]}
        # The bits of the draws: one more, the last of the hash of the parent, and the seed is those bits at the end of
        # an epoch.
        bits = [f"{int(found['draw_bits'], 16):0384b}" for found in (state, after)]
        assert bits[1] == bits[0][1:] + str(bytes.fromhex(header["parent_hash"])[-1] & 1), record["why"]
        opens = after["level"] % after["constants"]["epoch_blocks"] == 0
        assert after["draw_seed"] == (after if opens else state)["draw_bits" if opens else "draw_seed"], record["why"]
        written.add(bits[1][-1])
        lost.add(bits[0][0])
        # A sender has a key: the one the state holds, or the one its first transaction carries.
        senders = {tx["sender"] for tx in block["transactions"]}
        assert senders <= set(after["keys"]) and set(after["keys"]) - set(state["keys"]) <= senders
        assert ("language" in record) == any(tx["kind"] in ("originate", "call") and
                                             (tx["kind"] == "originate" or tx["recipient"] in after["contracts"])
                                             for tx in block["transactions"])
        # What is fixed by the genesis does not move, no key leaves the registry, and no contract leaves the state.
        for name in ("chain_id", "treasury_address", "guardians", "constants"):
            assert after[name] == state[name], name
        assert all(after["keys"][address][:len(entries)] == entries for address, entries in state["keys"].items())
        assert all(after["contracts"][address]["code"] == contract["code"]
                   for address, contract in state["contracts"].items())
        assert [v["address"] for v in after["validators"]] == [v["address"] for v in state["validators"]]
        if "name" in record:
            assert record["name"] not in objects
            objects[record["name"]] = after
    assert kinds == set(sch.KINDS) and len(kinds) == 15                  # every kind, a `rotate_key` among them
    assert written == lost == {"0", "1"}                                 # both bits enter, and both fall out
    assert invalid == {"fee_under_floor": 12, "wrong_level": 2, "wrong_state_root": 2, "wrong_nonce": 1,
                       "block_too_large": 3,
                       "too_many_executions": 2, "contracts_grow_too_much": 1,
                       **{rule: 1 for rule in sch.KEY_RULES}, "key_known": 2}
    assert set(sch.WHOLE_BLOCK_RULES) <= set(invalid)
    whys = {record["why"][:60]: record for record in FILE["transitions"]}
    # The change of the function: the root of the header is that of the new function, and the root of the old
    # one makes the same block invalid.
    changed = whys["the block of level 400 activates the change: the state it le"]
    before, after = objects["state_swap"], objects["after_swap"]
    assert (before["state_root_function"], after["state_root_function"]) == ("json", "trie")
    old_root = sch.state_root(NETWORK, {**after, "state_root_function": "json"}).hex()
    assert changed["then"]["state_root"] == ref.state_root(NETWORK, after).hex() != old_root
    twin = whys["the same block with the root that the function of the state "]
    assert twin["rule"] == "wrong_state_root" and vectors.expand(twin["block"])["header"]["state_root"] == old_root
    assert {name: value for name, value in twin["block"]["header"].items() if name != "state_root"} == \
        {name: value for name, value in changed["block"]["header"].items() if name != "state_root"}
    # The block in which every step has something to do.
    due, after = objects["state_due"], objects["after_due"]
    busy = next(record for record in FILE["transitions"] if record.get("name") == "after_due")
    assert busy["then"]["failed"] == [1] and due["level"] + 1 == 1500 == 3 * due["constants"]["weight_period_blocks"]
    # A transfer of all that its sender holds succeeds, and the sender leaves `balances`.
    emptied = vectors.expand(busy["block"])["transactions"][2]
    assert (emptied["kind"], emptied["fee"], emptied["amount"]) == ("transfer", 0, due["balances"][emptied["sender"]])
    assert f"balances.{emptied['sender']}" in busy["then"]["remove"] and emptied["sender"] not in after["balances"]
    assert sum(a["bond"] for a in due["attestations"].values()) - sum(a["bond"] for a in after["attestations"].values()) == 250
    assert [leaving["release_at"] for leaving in due["delegation_unbonding"]] == [1500, 2000]
    assert [(leaving["unbonding_from"], leaving["release_at"]) for leaving in after["delegation_unbonding"]] == \
        [(1000, 2000), (1500, 2500)]
    assert after["previous_consensus_set"] == due["consensus_set"]
    for track, left in (("protocol", 1), ("treasury", 1)):
        assert len(due["governance"][track]) - len(after["governance"][track]) == left
    assert len(due["consensus_slashes"]) - len(after["consensus_slashes"]) == 1
    assert after["parameters"] != due["parameters"] and after["consensus_set"] != due["consensus_set"]
    # What the snapshot counts is as old as the wait: one tranche of the two, at the level of the edge.
    wait, tranches = due["constants"]["backup_key_delay_blocks"], [
        tranche for holding in due["delegations"].values() for tranche in holding["tranches"]]
    assert [tranche["amount"] for tranche in tranches if tranche["level"] == 1500 - wait] == [600_000_000]
    assert [tranche["amount"] for tranche in tranches if tranche["level"] == 1501 - wait] == [400_000_000]
    assert [new["stake"] - old["stake"] for old, new in zip(due["consensus_set"], after["consensus_set"])] == \
        [0, 0, 600_000_000, 0]
    assert [drawn["stake"] - weight["stake"]
            for drawn, weight in zip(after["draw_weights"], after["consensus_set"])] == [300, 0, 0, 0]
    # The same block when a slash bites in it: the vote reads the weight the slash leaves, by the last snapshot.
    bitten, left = objects["state_due_slashes"], objects["after_due_slashes"]
    (slash,) = bitten["pending_slashes"]
    assert slash["due"] == 1500 and left["pending_slashes"] == []
    votes = next(p for p in bitten["governance"]["protocol"] if p["proposal_id"] == "b1" * 48)["exploration_votes"]
    assert votes[slash["validator"]] == "no"
    assert next(p for p in left["governance"]["protocol"] if p["proposal_id"] == "b1" * 48)["phase"] == "cooldown"
    assert not sch.tally(left["consensus_set"], votes, "protocol")["passes"]
    # A first vote that all that backs the validators would have passed, and the snapshot rejects.
    rejected = next(p for p in due["governance"]["protocol"] if p["proposal_id"] == "b3" * 48)
    assert next(p for p in after["governance"]["protocol"] if p["proposal_id"] == "b3" * 48)["phase"] == "rejected"
    of_the_moment = [{"address": v["address"], "stake": v["stake"] + sch._delegated(due, v["address"])}
                     for v in due["validators"]]
    assert sch.tally(of_the_moment, rejected["exploration_votes"], "protocol")["passes"]
    assert not sch.tally(due["consensus_set"], rejected["exploration_votes"], "protocol")["passes"]
    # A first vote that passes with exactly four fifths by the snapshot, and that neither the stakes alone nor
    # all that backs the validators would pass.
    rests = next(p for p in due["governance"]["protocol"] if p["proposal_id"] == "b1" * 48)
    assert next(p for p in after["governance"]["protocol"] if p["proposal_id"] == "b1" * 48)["phase"] == "cooldown"
    exact = sch.tally(due["consensus_set"], rests["exploration_votes"], "protocol")
    assert exact["passes"] and 5 * exact["yes"] == 4 * (exact["yes"] + exact["no"])
    assert not sch.tally(due["validators"], rests["exploration_votes"], "protocol")["passes"]
    assert not sch.tally(of_the_moment, rests["exploration_votes"], "protocol")["passes"]
    # A second vote that fails where the first one passed: the proposal is rejected, and what it proposed is
    # not taken.
    twice = next(p for p in due["governance"]["protocol"] if p["proposal_id"] == "b7" * 48)
    assert twice["phase"] == "adoption" and twice["payload"] == {"params": {"target_block_time_ms": 2000}}
    assert sch.tally(due["consensus_set"], twice["exploration_votes"], "protocol")["passes"]
    assert not sch.tally(due["consensus_set"], twice["adoption_votes"], "protocol")["passes"]
    assert next(p for p in after["governance"]["protocol"] if p["proposal_id"] == "b7" * 48)["phase"] == "rejected"
    assert after["parameters"]["target_block_time_ms"] == due["parameters"]["target_block_time_ms"] == 1000
    # A treasury vote that passes by the square roots, where the weights themselves would tie.
    passed = next(p for p in due["governance"]["treasury"] if p["proposal_id"] == "c1" * 48)
    assert sch.tally(due["consensus_set"], passed["votes"], "treasury")["passes"]
    whole = sch.tally(due["consensus_set"], passed["votes"], "protocol")
    assert whole["yes"] == whole["no"]
    # Guardians in a whole block: the delay of a guardian other than the first runs from the end of the vote, and
    # a payment is funded or not when its release comes, in the order of the block.
    guarded = next(record for record in FILE["transitions"] if record["from"] == "state_release")
    waiting, sent = objects["state_release"], vectors.expand(guarded["block"])["transactions"]
    released = vectors.edited(waiting, guarded["then"]["remove"], guarded["then"]["set"])
    assert guarded["then"]["failed"] == [0, 2] and [tx["kind"] for tx in sent[:3]] == ["release_payment"] * 3
    hasty, funded, unfunded = sent[:3]
    assert hasty["params"] == funded["params"] and funded["sender"] == waiting["guardians"][0]
    assert hasty["sender"] in waiting["guardians"][1:]
    payment = next(p for p in waiting["governance"]["treasury"] if p["proposal_id"] == hasty["params"]["proposal_id"])
    voted = sch.phase_ends("treasury", payment, waiting["constants"])
    assert voted["voting"] == waiting["level"] < voted["voting"] + waiting["constants"]["guardian_delay_blocks"]
    assert voted["submitted"] + waiting["constants"]["guardian_delay_blocks"] <= waiting["level"]
    treasury = waiting["treasury_address"]
    large = next(p for p in waiting["governance"]["treasury"] if p["proposal_id"] == unfunded["params"]["proposal_id"])
    assert [r["amount"] for r in large["payload"]["recipients"]] == [waiting["balances"][treasury]]
    still = next(p for p in released["governance"]["treasury"] if p["proposal_id"] == large["proposal_id"])
    assert still == large and released["balances"][treasury] > waiting["balances"][treasury]
    # The supply at the end of its range: the reward is what is left under it when it is counted, after what the
    # transactions of the block burned and before what its decisions burn.
    assert objects["after_top"]["total_supply"] == sch.INT_MAX == objects["state_top"]["total_supply"] + 100
    tight = whys["the block of level 1,001 on that state, in which the first g"]
    cancelled = vectors.edited(objects["state_tight"], tight["then"]["remove"], tight["then"]["set"])
    assert objects["state_tight"]["total_supply"] == sch.INT_MAX - 100
    assert objects["state_tight"]["constants"]["treasury_bond"] == 10_000_001
    assert cancelled["total_supply"] == sch.INT_MAX - 5_000_000
    # What these vectors do not hold is refused loudly, so that no vector passes for a reason it does not give.
    full = objects["state_full"]
    header = {"level": full["level"] + 1, "proposer": full["validators"][0]["address"], "parent_hash": "ab" * 48}
    sender = next(address for address in full["nonces"] if full["balances"].get(address, 0) >= 1000)
    keyless = next(address for address in full["balances"]
                   if address not in full["keys"] and address != full["treasury_address"])
    paid = {"sender": sender, "nonce": full["nonces"][sender], "fee": 1000, "chain_id": full["chain_id"],
            "gas_limit": 10000, "signature": "s"}
    assert keyless not in full["nonces"]
    unusable = {"new_public_key": vectors.expand({"$key": -301}), "new_backup_key": vectors.expand({"$backup": 301})}
    usable = {**unusable, "new_public_key": vectors.expand({"$key": 301})}
    rotation = {"header": header, "transactions": [{"kind": "rotate_key", **paid, "params": usable}]}
    assert sch.transition(NETWORK, full, rotation)["failed"] == []
    rotation["transactions"][0]["params"] = unusable      # a key no signature verifies with: no block holds it
    with pytest.raises(ValueError, match="passes no check"):
        sch.transition(NETWORK, full, rotation)
    with pytest.raises(ValueError, match="is a validator"):
        sch.transition(NETWORK, full, {"header": {**header, "proposer": keyless}, "transactions": []})
    # The language is never guessed: a block that creates a contract comes with what the language says of it, and
    # says nothing that is not asked.
    creation = {"kind": "originate", **paid, "code": "contract Empty { }", "initial_storage": {}}
    created = {"header": header, "transactions": [creation]}
    address = ref.contract_address(NETWORK, sch.transaction_id(NETWORK, creation))
    given = {"sender": sender, "amount": 0, "self": address, "balance": 0, "storage": {}}
    said = {"declares": {}, "receives": given, "holds": True}
    assert address in sch.transition(NETWORK, full, created, sch.Said({"0": said}))["state"]["contracts"]
    with pytest.raises(ValueError, match="nothing is said of the language"):
        sch.transition(NETWORK, full, created)
    for language in ({"0": {**said, "leaves": {}}}, {"0": said, "1": {}}):
        with pytest.raises(ValueError, match="more is said of the language than is asked"):
            sch.transition(NETWORK, full, created, sch.Said(language))
    with pytest.raises(ValueError, match="not what its execution is said to receive"):
        sch.transition(NETWORK, full, created, sch.Said({"0": {**said, "receives": {**given, "balance": 1}}}))
    with pytest.raises(KeyError):                                         # whether the invariants hold is always said
        sch.transition(NETWORK, full, created, sch.Said({"0": {"declares": {}, "receives": given}}))
    assert _bullets("9.18 A whole block") == list(sch.WHOLE_BLOCK_RULES.values()) and len(sch.WHOLE_BLOCK_RULES) == 4
    for sentence in ("the root of its header is computed by the new function",
                     "what a block mints and what it burns is in that sum, and nowhere else",
                     "they do not check what the consensus checks of a block: its parent, and that its proposer "
                     "is the one the draw names",
                     "Nor do they read its moment, whose rule has vectors of its own (section 9.7).",
                     "Their proposer is a validator."):
        assert sentence in PARTS["9.18 A whole block"], sentence
    # The pages that say these rules in words say where the formulas are.
    for page in ("adaptive-issuance.md", "governance.md", "staking.md", "attestations.md"):
        text = (ROOT / "docs" / page).read_text(encoding="utf-8")
        assert "section 9.17 of [`api-stability.md`](api-stability.md)" in text.split("\n---\n")[0], page
        assert f"[{page}]({page})" in PARTS["9.17 The arithmetic of a block"], page
    for part in ("9.12 The state", "Validator", "Constants", "9.16 What a block does to the state",
                 "Deciding proposals"):
        assert "staking.md" not in PARTS[part] and "governance.md" not in PARTS[part], part
        assert "adaptive-issuance.md" not in PARTS[part], part


def _current(entries: list, level: int):
    """The public key that is current at a level, among the entries of an
    address: that of the last one whose `from` is not above it."""
    found = None
    for entry in entries:
        if entry["from"] <= level:
            found = entry["public_key"]
    return found


def test_a_rotation_in_a_whole_block(read):
    """Whole blocks that hold a `rotate_key`: the registry they leave, the
    key that signs in the block of a rotation, and what a key that a
    rotation recorded does to the account it hashes to."""
    vectors, objects = sv.Vectors(NETWORK), dict(read["objects"])
    held = []
    for record in FILE["transitions"]:
        state, block = objects[record["from"]], vectors.expand(record["block"])
        after = None
        if "then" in record:
            after = vectors.edited(state, record["then"]["remove"], record["then"]["set"])
            if "name" in record:
                objects[record["name"]] = after
        if any(tx["kind"] == "rotate_key" for tx in block["transactions"]):
            held.append((record, state, block, after))
    assert len(held) == 6 and [after is None for _, _, _, after in held] == [False, False, False, True, False, False]
    rotated = 0
    for record, state, block, after in held:
        level = block["header"]["level"]
        result = sch.apply(NETWORK, state, block)
        if after is None:
            assert result == {"valid": False, "rule": record["rule"], "at": record["at"]}, record["why"]
            continue
        assert result["valid"] and result["state"] == after and result["failed"] == record["then"]["failed"]
        for at, tx in enumerate(block["transactions"]):
            if tx["kind"] != "rotate_key":
                continue
            new = {"from": level + 1, "public_key": tx["params"]["new_public_key"],
                   "backup_key": tx["params"]["new_backup_key"]}
            assert (new in after["keys"][tx["sender"]]) == (at not in result["failed"]), (record["why"], at)
            assert set(tx) >= {"second_signature"} and set(tx["params"]) == {"new_public_key", "new_backup_key"}
            rotated += at not in result["failed"]
        for address, entries in after["keys"].items():
            was = state["keys"].get(address, [])
            assert entries[:len(was)] == was and entries[-1]["from"] <= level + 1, record["why"]
            # In the block of a rotation the key that signs for an address is the one it had: the new one is
            # current from the next level.
            if was:
                assert _current(entries, level) == _current(was, level), record["why"]
        # A rotation moves nothing else: stakes, weights and guardians hold addresses, and no key.
        assert after["validators"] == state["validators"] and after["guardians"] == state["guardians"]
        assert after["consensus_set"] == state["consensus_set"]
    assert rotated == 9
    # Seven rotations in one block, three of which fail and have paid.
    record, state, block, after = held[0]
    assert record["why"].startswith("the block of level 1,001 on `state_full`, in which seven transactions change")
    assert record["from"] == "state_full" and record["name"] == "after_rotations"
    assert record["then"]["failed"] == [2, 4, 5]
    senders = [tx["sender"] for tx in block["transactions"]]
    d, e, f, g, c = senders[0], senders[1], senders[2], senders[5], senders[6]
    assert senders[2:5] == [f, f, f] and c == state["validators"][2]["address"]
    froms = lambda address: [entry["from"] for entry in after["keys"][address]]            # noqa: E731
    assert (froms(d), froms(e), froms(f), froms(g), froms(c)) == \
        ([12, 400, 1002], [50, 1001, 1002], [90, 1002], [95], [0, 1002])
    # One of them had a key that became current at the level of this very block: it is the one that signs in
    # it, and a rotation of that block replaces it from the next level.
    assert _current(after["keys"][e], 1000) == state["keys"][e][0]["public_key"]
    assert _current(after["keys"][e], 1001) == state["keys"][e][1]["public_key"]
    assert _current(after["keys"][e], 1002) == block["transactions"][1]["params"]["new_public_key"]
    # The second rotation of an address in the block is the one that is applied, since its first one failed; its
    # third one fails. Each has paid its fee and taken a nonce.
    assert after["keys"][f][-1]["public_key"] == block["transactions"][3]["params"]["new_public_key"]
    assert after["nonces"][f] - state["nonces"][f] == 3
    assert state["balances"][f] - after["balances"][f] == sum(tx["fee"] for tx in block["transactions"][2:5]) == 3000
    for address in (d, e, g, c):
        assert after["nonces"][address] - state["nonces"][address] == 1
    # A key that a rotation of this block gave to an address is the key of an address: another address cannot
    # take it later in the block.
    assert block["transactions"][5]["params"]["new_public_key"] == block["transactions"][0]["params"]["new_public_key"]
    # In the next block the same address rotates again, and the one whose rotation failed succeeds.
    record, state, block, after = held[1]
    assert record["from"] == "after_rotations" and record["then"]["failed"] == []
    assert [tx["sender"] for tx in block["transactions"]] == [d, g]
    assert [entry["from"] for entry in after["keys"][d]] == [12, 400, 1002, 1003]
    assert [entry["from"] for entry in after["keys"][g]] == [95, 1003]
    assert len({entry["public_key"] for entry in after["keys"][d]}) == 4
    # A `rotate_key` as the first transaction of an account: it carries the two keys whose hash is its sender,
    # recorded from the level of the block, and records the two new ones from the next.
    record, state, block, after = held[2]
    first = block["transactions"][0]
    assert record["from"] == "state_quick" and "name" not in record and record["then"]["failed"] == []
    assert first["kind"] == "rotate_key" and first["sender"] not in state["keys"] and first["nonce"] == 0
    assert after["keys"][first["sender"]] == [
        {"from": 1, "public_key": first["public_key"], "backup_key": first["backup_key"]},
        {"from": 2, "public_key": first["params"]["new_public_key"], "backup_key": first["params"]["new_backup_key"]}]
    assert ref.account_address(NETWORK, ref.key_from_text(first["public_key"]),
                               ref.backup_key_from_text(first["backup_key"])) == first["sender"]
    assert "public_key" not in block["transactions"][1] and block["transactions"][1]["sender"] == first["sender"]
    assert block["transactions"][2]["sender"] == state["validators"][0]["address"]
    assert after["nonces"][first["sender"]] == 2
    # The same two transactions in one order and in the other. A rotation gives an address a key, and the
    # account that key hashes to then sends its first transaction with it: the block is invalid. The account
    # first: its key is recorded, and the rotation to that key fails and has paid.
    (record, state, block, _), (twin, _, turned, after) = held[3], held[4]
    assert (record["rule"], record["at"]) == ("key_known", 1) and twin["then"]["failed"] == [1]
    assert block["transactions"] == turned["transactions"][::-1] and record["from"] == twin["from"] == "state_quick"
    rotation, opening = block["transactions"]
    assert rotation["kind"] == "rotate_key" and rotation["params"]["new_public_key"] == opening["public_key"]
    assert rotation["sender"] in state["keys"] and opening["sender"] not in state["keys"]
    assert after["keys"][opening["sender"]] == [{"from": 1, "public_key": opening["public_key"],
                                                 "backup_key": opening["backup_key"]}]
    assert after["keys"][rotation["sender"]] == state["keys"][rotation["sender"]]
    assert after["nonces"][rotation["sender"]] == 1
    # A rotation on a state whose record of an emergency holds a withdrawal of its address, to the backup key that
    # withdrawal named: it fails and has paid (section 9.16), and another rotation of the block is applied.
    record, state, block, after = held[5]
    rotation, other = block["transactions"]
    named = state["emergency"]["withdrawals"][rotation["sender"]][0]["new_backup_key"]
    assert record["from"] == "state_withdrawn" and record["then"]["failed"] == [0]
    assert rotation["params"]["new_backup_key"] == named
    assert named not in {entry["backup_key"] for entry in state["keys"][rotation["sender"]]}
    assert after["keys"][rotation["sender"]] == state["keys"][rotation["sender"]]
    assert after["keys"][other["sender"]][-1]["from"] == block["header"]["level"] + 1
    assert after["nonces"][rotation["sender"]] - state["nonces"][rotation["sender"]] == 1
    assert {name: value for name, value in state.items() if name != "emergency"} == \
        {name: value for name, value in objects["state_full"].items() if name != "emergency"}
    # The document.
    whole = PARTS["9.18 A whole block"]
    for sentence in ("The blocks of these vectors hold every kind of transaction.",
                     "Six blocks hold a `rotate_key`",
                     "a rotation to the backup key that a withdrawal of its address named, on a state whose record "
                     "of an emergency holds that withdrawal, which fails",
                     "the first transaction of an account that is a `rotate_key`"):
        assert sentence in whole, sentence
    assert "every kind of transaction but a `rotate_key`" not in SECTION


def test_the_moment_of_a_block(read):
    """The rule that ties the `timestamp` of a block to that of its parent,
    read on two headers and one constant, what a node does with a block
    that is dated ahead of its clock, and what a validator does with the
    block of a first proposal that is dated behind it."""
    assert (len(FILE["cadences"]), len(FILE["clocks"])) == (21, 18)
    assert FILE["cadence_rules"] == sch.CADENCE_RULES and list(sch.CADENCE_RULES) == ["too_soon"]
    assert sch.CLOCK_SECONDS == 10
    vectors, objects, top = sv.Vectors(NETWORK), read["objects"], sch.INT_MAX
    vectors.objects = dict(objects)
    spacing = next(type_ for name, type_, _ in sch.CONSTANTS.fields if name == "min_block_seconds")
    assert (spacing.low, spacing.high, spacing.cell()) == (1, sch.ROUND_MAX, "integer, 1 to 2^32 - 1, in seconds")
    seen, gaps, constants_seen = collections.Counter(), set(), set()
    for record in FILE["cadences"]:
        header = vectors.expand(record["header"])
        assert sch.verdict("header", header, NETWORK) == "accepted", record["why"]
        if "genesis" in record:
            # The block of level 1: its parent is the block of level 0, which a node computes from its genesis,
            # and the constant is the one of the first state.
            assert set(record) - {"rule"} == {"why", "genesis", "header"}
            genesis = objects[record["genesis"]]
            parent, constants = sch.first_header(genesis), genesis["state"]["constants"]
            assert header["level"] == 1 and header["parent_hash"] == sch.first_block_hash(genesis).hex()
            assert parent["timestamp"] == genesis["timestamp"]
        else:
            assert set(record) - {"rule"} == {"why", "constants", "parent", "header"}
            parent, constants = vectors.expand(record["parent"]), record["constants"]
            assert sch.verdict("header", parent, NETWORK) == "accepted", record["why"]
            assert set(constants) == {"min_block_seconds"}
            spacing.check(constants["min_block_seconds"], sch.Context(NETWORK), "")
            assert header["level"] == parent["level"] + 1, record["why"]
            assert header["parent_hash"] == sch.block_hash(NETWORK, parent).hex(), record["why"]
        gap = header["timestamp"] - parent["timestamp"]
        expected = None if gap >= constants["min_block_seconds"] else "too_soon"
        assert sch.cadence(constants, parent, header) == expected == record.get("rule"), record["why"]
        seen[expected] += 1
        gaps.add(gap - constants["min_block_seconds"])
        constants_seen.add(constants["min_block_seconds"])
    assert seen == {None: 10, "too_soon": 11}
    # Both sides of the bound, to the second, for more than one value of the constant: the rule reads it.
    assert {-1, 0} <= gaps and min(gaps) < -1 and max(gaps) > 0
    assert constants_seen == {1, 5, sch.ROUND_MAX}
    assert sum("genesis" in record for record in FILE["cadences"]) == 5
    # No block follows a block dated at the last second there is, and a sum beyond 64 bits is no reason to
    # accept one: the highest `timestamp` plus the highest constant is far above 2^63 - 1.
    late = _why("cadences", "a parent dated at the last second there is")
    assert vectors.expand(late["parent"])["timestamp"] == vectors.expand(late["header"])["timestamp"] == top
    assert late["rule"] == "too_soon" and top + late["constants"]["min_block_seconds"] > top
    far = _why("cadences", "a parent so late that no block can follow it")
    assert vectors.expand(far["parent"])["timestamp"] + far["constants"]["min_block_seconds"] > top
    assert vectors.expand(far["header"])["timestamp"] == top and far["rule"] == "too_soon"
    # The round at which a block was first proposed is not read.
    rounds = _why("cadences", "a block first proposed at round 3")
    assert vectors.expand(rounds["header"])["payload_round"] == 3 and rounds["rule"] == "too_soon"
    # The clock of a node: a block dated 10 seconds ahead of it is applied, and one dated 11 seconds ahead is not.
    # The clock of a validator: the block of a first proposal dated `behind_seconds` behind it is voted for, and
    # one dated a second more is not.
    lateness = next(type_ for name, type_, _ in sch.CONSTANTS.fields if name == "behind_seconds")
    assert (lateness.low, lateness.high, lateness.cell()) == (1, sch.ROUND_MAX, "integer, 1 to 2^32 - 1, in seconds")
    ahead, behind, allowed = collections.Counter(), collections.Counter(), collections.defaultdict(set)
    for record in FILE["clocks"]:
        assert set(record) == {"why", "header", "clock", "constants", "ahead", "behind"}
        header, constants = vectors.expand(record["header"]), record["constants"]
        assert sch.verdict("header", header, NETWORK) == "accepted", record["why"]
        sch.TIME.check(record["clock"], sch.Context(NETWORK), "")
        assert set(constants) == {"behind_seconds"}
        lateness.check(constants["behind_seconds"], sch.Context(NETWORK), "")
        assert sch.ahead(header, record["clock"]) is record["ahead"] is (header["timestamp"] - record["clock"] > 10)
        late, most = record["clock"] - header["timestamp"], constants["behind_seconds"]
        assert sch.behind(constants, header, record["clock"]) is record["behind"] is (late > most)
        assert not (record["ahead"] and record["behind"]), record["why"]
        ahead[record["ahead"]] += 1
        behind[record["behind"]] += 1
        allowed[constants["behind_seconds"]].add(late - constants["behind_seconds"])
    assert ahead == {False: 14, True: 4} and behind == {False: 13, True: 5}
    by = {vectors.expand(record["header"])["timestamp"] - record["clock"]: record["ahead"] for record in FILE["clocks"]}
    assert (by[10], by[11], by[0]) == (False, True, False) and min(by) < -3000
    assert any(record["clock"] + 10 > top and not record["ahead"] for record in FILE["clocks"])
    # Both sides of the bound, to the second, for the value of the vectors and for the lowest: the rule reads the
    # constant. The highest lets a block of a year ago be voted for.
    assert {0, 1} <= allowed[30] and {0, 1} <= allowed[1] and set(allowed) == {1, 30, sch.ROUND_MAX}
    assert min(allowed[sch.ROUND_MAX]) < 0 < max(allowed[sch.ROUND_MAX])
    # The document: one rule of a block, one thing a node does and one thing a validator does, in that order.
    part = PARTS["The moment of a block"]
    assert _bullets("The moment of a block") == list(sch.CADENCE_RULES.values()) + sch.CLOCK_RULES == \
        sch.rules()["The moment of a block"]
    assert len(_bullets("The moment of a block")) == 3
    for sentence in ("The first is a rule of a block: one that breaks it is invalid",
                     "The second is what a node does",
                     "It reads two headers and one constant of the network",
                     "whose parent is the block of level 0",
                     "a block dated 10 seconds ahead is applied, and one dated 11 seconds ahead is not",
                     "By the second, a node applies no block dated more than 10 seconds ahead of its clock.",
                     "A node that keeps both therefore does not apply the block of level `n` + `k` before its clock "
                     "says the `timestamp` of the block of level `n` plus `k` times `min_block_seconds`, less 10 "
                     "seconds",
                     "The bound is counted from the `timestamp` of the block of level `n`: the date that block "
                     "carries.",
                     "it is 14 days after the date that block carries, less 10 seconds",
                     "A node whose clock is more than 10 seconds late still applies the blocks the others apply, each "
                     "once its own clock says the `timestamp` of that block less 10 seconds",
                     "Its clock does not have to be set right for that: when blocks are dated on time, it follows "
                     "them with a delay of its lateness less 10 seconds.",
                     "The third is what a validator does",
                     "a block dated 30 seconds behind the clock is voted for, and one dated 31 seconds behind is not",
                     "A block proposed again under such a certificate keeps the moment of its first proposal",
                     "the block that starts a chain again after it stopped is dated with the clock of its proposer, "
                     "and the validators vote for it",
                     "the levels that a stop leaves behind are not passed at once when it ends",
                     "at most `T` plus `behind_seconds` plus 10 seconds, divided by `min_block_seconds`, levels, and "
                     "one more"):
        assert sentence in part, sentence
    # The two rules bound a date on a clock, counted from the date a block carries: the document does not turn
    # that bound into the time a number of levels takes.
    changes = PARTS["9.9 What changes from the formats of the devnet"]
    for gone in ("a least duration", "levels last ", "levels lasts ", "until its clock is set right",
                 "holds no block dated"):
        assert gone not in part and gone not in PARTS["Constants"] and gone not in changes, gone
    assert "| The level a node has reached is tied to its clock, from the date a block carries |" in changes
    assert "the block of level `n` + `k` is dated `k` seconds after the block of level `n`, or later (section 9.7)" in \
        PARTS["Constants"]
    titles = list(PARTS)
    assert titles[titles.index("Final block") + 1] == "The moment of a block"
    assert "| `min_block_seconds` | integer, 1 to 2^32 - 1, in seconds | required |" in PARTS["Constants"]
    assert "`min_block_seconds`" in PARTS["Block of level 0"]
    assert "nothing reads the moment of a block" not in PARTS["Constants"]              # the ledger reads it
    # Every state of the vectors has the constant, and the one of a first state is the one its genesis gives.
    for name, state in _kept(read, "state").items():
        assert state["constants"]["min_block_seconds"] >= 1, name
    assert sv.CONSTANTS_OF_THE_VECTORS["min_block_seconds"] == 1
    assert (objects["state_lowest"]["constants"]["min_block_seconds"],
            objects["state_highest"]["constants"]["min_block_seconds"]) == (1, sch.ROUND_MAX)
    assert _refused("a network on which two blocks could be dated at the same second")["rule"] == "out_of_range"


# ---------------------------------------------------------------------------
# Chapter 3: what is hashed outside blocks
# ---------------------------------------------------------------------------

def _outside(read, schema: str) -> dict:
    return {record["name"]: value for record, value in read["accepted"] if record["schema"] == schema}


def test_the_four_objects_of_the_note_are_objects_of_chapter_3_and_give_back_its_digests(read):
    """The note gives each of the four objects one vector. Each is an
    object of its schema, the batch once it is signed, and what the
    profile computes from it is the digest of the note."""
    objects = read["objects"]
    batch = objects["batch"]
    assert {name: value for name, value in batch.items() if name != "signature"} == FROZEN["kern.batch"]["object"]
    assert sch.signed_batch(batch).hex() == FROZEN["kern.batch"]["encoding"]
    assert by_name("batch")["hash"] == sch.batch_hash(NETWORK, batch).hex() == FROZEN["kern.batch"]["digest"]
    assert by_name("batch")["signed"] == sch.signed_batch(batch).decode("utf-8")
    assert by_name("batch")["context"] == "kern.batch" and "kern.batch" in ref.PURPOSES
    # The signature is not hashed: another one gives the same hash.
    assert sch.batch_hash(NETWORK, {**batch, "signature": objects["batch_first"]["signature"]}).hex() == \
        by_name("batch")["hash"]
    for name, domain, key in (("request", "kern.mailbox", "hash"), ("evm_state", "kern.evm", "hash"),
                              ("verifier_key", "kern.zk_claims.vk", "id")):
        assert objects[name] == FROZEN[domain]["object"], name
        assert ref.canonical_json(objects[name]).hex() == FROZEN[domain]["encoding"], name
        assert by_name(name)[key] == FROZEN[domain]["digest"], name
    # Every accepted object of the chapter comes with its hash, or its identifier, of 96 characters.
    for record, _ in read["accepted"]:
        if record["schema"] in OUTSIDE:
            assert len(record["id" if record["schema"] == "verifier key" else "hash"]) == 96, record["name"]
    assert sorted({record["schema"] for record, _ in read["accepted"]} & set(OUTSIDE)) == sorted(OUTSIDE)


def test_every_rule_of_chapter_3_is_broken_alone_by_a_refused_object(read):
    sentences = [sentence for obj in sch.CHAPTER_3 for sentence, _ in obj.rules]
    assert len(sentences) == len(set(sentences)) == 4
    assert [sch.heading(obj) for obj in sch.CHAPTER_3 if obj.rules] == ["Inclusion request", "Mini-EVM state"]
    broken: collections.Counter = collections.Counter()
    for record, schema, value in read["refused"]:
        if schema not in OUTSIDE:
            continue
        if record["rule"] != "inconsistent":
            assert "breaks" not in record, record["why"]
            continue
        assert record["breaks"] in sentences, record["why"]
        with sv.without(record["breaks"]):
            assert sch.verdict(schema, value, NETWORK) == "accepted", record["why"]
        broken[record["breaks"]] += 1
    assert set(broken) == set(sentences) and sum(broken.values()) == 5
    assert broken[sv.the_rule("The level of the deadline")] == 2
    assert [sentence for obj in sch.CHAPTER_3 for sentence, _ in obj.rules] == sentences      # put back
    for obj in sch.CHAPTER_3:
        for sentence, _ in obj.rules:
            assert f"- {sentence}\n" in PARTS[sch.heading(obj)], sentence
    # An object of the chapter is refused for its form before its rules.
    refused = collections.Counter(record["rule"] for record, schema, _ in read["refused"] if schema in OUTSIDE)
    assert refused == {"bad_text": 26, "out_of_range": 15, "wrong_type": 9, "unknown_field": 8, "missing_field": 5,
                       "inconsistent": 5, "bad_address": 2, "bad_signature": 1} and sum(refused.values()) == 71


def test_chapter_3_reaches_both_ends_of_every_range_and_passes_every_limit(read):
    objects, top, limit = read["objects"], sch.INT_MAX, sch.LIMITS
    word, address, p = str(2**256 - 1), str(2**160 - 1), sch.BN254_P

    first, largest = objects["batch_first"], objects["batch_1024"]
    assert [(first[name], largest[name]) for name in ("batch_index", "timestamp")] == [(0, top)] * 2
    assert (len(first["tx_hashes"]), len(largest["tx_hashes"])) == (0, limit["batch_transactions"])
    assert len(set(largest["tx_hashes"])) == 1024
    assert (len(first["rollup_id"]), len(largest["rollup_id"])) == (1, 64) and set(largest["rollup_id"]) == set("k0-9")
    assert _refused("a batch of 1,025 transactions")["rule"] == "out_of_range"
    assert _refused("a name of 65 characters")["rule"] == "bad_text"

    low, high, last = (objects[f"request_{end}"] for end in ("lowest", "highest", "last_level"))
    assert (len(low["l2_tx_payload"]), len(high["l2_tx_payload"])) == (2, 2 * limit["payload_bytes"])
    assert [(low[name], high[name]) for name in ("posted_at_l1_timestamp", "deadline_blocks")] == \
        [(0, top), (1, sch.ROUND_MAX)]
    assert (low["posted_at_l1_level"], last["posted_at_l1_level"]) == (0, top - 1)
    # The sentence at its edge: a deadline that is the last level, reached from both sides.
    assert high["posted_at_l1_level"] + high["deadline_blocks"] == top == last["posted_at_l1_level"] + 1
    assert _refused("a transaction of 32,769 bytes")["rule"] == _refused("a request that carries no transaction")[
        "rule"] == "bad_text"
    assert _refused("a delay of 0 blocks")["rule"] == _refused("a delay of 2^32 blocks")["rule"] == "out_of_range"

    first, largest = objects["evm_state_first"], objects["evm_state_largest"]
    assert [(first[name], largest[name]) for name in ("pc", "gas", "halted", "reverted")] == \
        [(0, top), (0, top), (False, True), (False, True)]
    assert (first["stack"], set(largest["stack"]), len(largest["stack"])) == ([], {word}, limit["evm_stack"])
    for name in ("memory", "output"):
        assert (first[name], len(largest[name])) == ("", 2 * limit["evm_bytes"])
    assert (first["storage"], len(largest["storage"])) == ({}, limit["evm_storage"])
    assert set(largest["storage"].values()) == {word} and {len(slot) for slot in largest["storage"]} == {78}
    context = largest["context"]
    assert first["context"] == {"address": "0", "caller": "0", "value": "0", "calldata": "", "block_number": 0,
                                "block_timestamp": 0}
    assert (context["address"], context["caller"], context["value"]) == (address, address, word)
    assert (len(context["calldata"]), context["block_number"], context["block_timestamp"]) == \
        (2 * limit["evm_bytes"], top, top)
    assert objects["evm_state"]["stack"][1] == word and len(objects["evm_state"]["memory"]) == 64
    for why, rule in (("a stack of 1,025 words", "out_of_range"), ("a memory of 1,048,608 bytes", "bad_text"),
                      ("an output of 1,048,577 bytes", "bad_text"), ("a calldata of 1,048,577 bytes", "bad_text"),
                      ("a storage of 16,385 slots", "out_of_range"), ("a word of 2^256", "bad_text"),
                      ("an address of the machine of 2^160", "bad_text"), ("a memory of 33 bytes", "bad_text")):
        assert _refused(why)["rule"] == rule, why
    # The three states a machine stops in, or not.
    assert [(objects[name]["halted"], objects[name]["reverted"], bool(objects[name]["output"]))
            for name in ("evm_state", "evm_state_returned", "evm_state_failed")] == \
        [(False, False, False), (True, False, True), (True, True, False)]

    lowest, most = objects["verifier_key_lowest"], objects["verifier_key_257"]
    assert (len(lowest["ic"]), len(most["ic"])) == (1, limit["verifier_key_points"])
    assert lowest["alpha1"] == ["0", "0"] and most["alpha1"] == [str(p - 1)] * 2
    assert most["delta2"] == [[str(p - 1)] * 2] * 2 and most["ic"][256] == ["257", str(p - 1)]
    assert len(str(p)) == 77 and len(word) == 78
    for why, rule in (("a key without a point in `ic`", "out_of_range"), ("a key of 258 points", "out_of_range"),
                      ("a coordinate of p", "bad_text"), ("a coordinate written as a number", "wrong_type")):
        assert _refused(why)["rule"] == rule, why


def test_the_sizes_the_document_quotes_for_chapter_3(read):
    limit = sch.LIMITS
    assert by_name("batch_1024")["bytes"] == 106_542 < limit["transaction_bytes"]
    assert by_name("evm_state_largest")["bytes"] == 9_029_047 < limit["frame_bytes"]
    assert "weighs 106,542 bytes: it fits in the size of a transaction" in PARTS["Limits"]
    assert "the largest state weighs 9,029,047 bytes, which fit in a frame" in PARTS["Limits"]
    assert "p = " + str(sch.BN254_P) in PARTS["Types"]
    # No object of the chapter nests deeper than the document says.
    assert max(sch.SCHEMAS[name].depth() for name in OUTSIDE) == 3
    assert "None nests deeper than three levels." in PARTS["9.19 What is hashed outside blocks"]


def test_the_document_says_what_chapter_3_covers_and_what_it_leaves():
    # Chapter 3 ends with section 9.23, and the chapter of an emergency begins after it, at section 9.24
    # (tests/test_emergency_vectors.py holds that chapter).
    assert [name for name in PARTS if name.startswith("9.2") and name[3].isdigit()][:5] == [
        "9.20 Rollup batches", "9.21 Forced inclusion requests", "9.22 States of the Mini-EVM", "9.23 Verifier keys",
        "9.24 What an emergency signs and carries"]
    opening = PARTS["9.19 What is hashed outside blocks"]
    for sentence in ("It states forms and hashes, and nothing of what a rollup does with them.",
                     "no operation of a rollup is one of the fifteen kinds of transactions",
                     "neither hashed nor signed"):
        assert sentence in opening, sentence
    assert len(sch.KINDS) == 15 and not any("rollup" in kind or "batch" in kind for kind in sch.KINDS)
    # Each object says where its hash comes from, by the domain the note gives it.
    for part, domain in (("Rollup batch", "kern.batch"), ("Inclusion request", "kern.mailbox"),
                         ("Mini-EVM context", "kern.evm"), ("Verifier key", "kern.zk_claims.vk")):
        assert f'`H("{domain}", ...)`' in PARTS[part], part
        assert domain in FROZEN
    assert "a batch carries no key" in PARTS["Rollup batch"] and "verifies no signature" in PARTS["Rollup batch"]
    assert "a schema verifies neither" in PARTS["Verifier key"]
    assert "The sizes are the ones the machine applies (section 2.9)" in PARTS["Mini-EVM context"]
    # What the devnet writes is named in the table of differences.
    differences = PARTS["9.9 What changes from the formats of the devnet"]
    for gone in ("`sequencer_pubkey`", "`posted_at_level`", "`included_in_batch`", "`deadline_blocks`",
                 "`l2_tx_payload`", "`kern.zk_claims.vk`"):
        assert gone in differences, gone
    assert "For chapter 3 it holds:" in PARTS["9.11 Vectors"]
