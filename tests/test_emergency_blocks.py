# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The objects of an emergency that a block of normal operation carries, in kern.schemas.

docs/api-stability.md, section 9.7, gives a header the member
`emergency_root` and a block the member `emergency`: the declarations,
the withdrawals and the pairs of declarations that a block carries, each
judged by its own form (sections 9.25 and 9.26), under a root of their
canonical JSON in the header. These tests hold kern.schemas to it, on the
world of tests/emergency_world.py.

- A block that carries nothing of an emergency has neither member: its
  form and its hash are those of a block without them.
- The root and the objects go together, and the root is that of the
  objects, in their order.
- The objects share the size of a block with its transactions.

No node of this version conducts an emergency: it judges the objects of one
that a block of every day carries, and makes none.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import schema_reference as sch
from emergency_world import NETWORK, anchor, hybrid, unsigned, validator
from kern import emergency, keys, schemas

Refused = schemas.Refused
NOTHING = keys.merkle_root(NETWORK, []).hex()
PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")


def header(**members: Any) -> dict:
    """A header of level 21 that validator 0 signs, with the members given."""
    value = {"version": 1, "level": 21, "payload_round": 0, "timestamp": 1_000, "parent_hash": anchor()["block_hash"],
             "state_root": anchor(tag="state")["block_hash"], "txs_root": NOTHING, "witness_root": NOTHING,
             "draw_salt": "5a" * 16, "proposer": validator(0), **members}
    return {**value, "signature": schemas.sign_header(hybrid(0), value)}


def withdrawal(number: int) -> dict:
    """A withdrawal of the declaration of validator `number`, with a
    signature of 35,664 zero bytes: of its form."""
    return {"kind": "withdrawal", "validator": validator(number), "crisis": 1, "sequence": 0,
            "new_backup_key": keys.backup_key_text(bytes(range(48))), "declaration": unsigned(number),
            "signature": keys.hash_signature_text(3, bytes(keys.HASH_SIGNATURE_BYTES[3]))}


def pair(number: int) -> dict:
    """Two declarations of validator `number`, with two anchors."""
    one, other = unsigned(number), unsigned(number, anchor=anchor(level=19, tag="b"))
    first, second = sorted((one, other), key=emergency.signed_declaration)
    return {"kind": "declaration_pair", "backup_key": keys.backup_key_text(bytes(range(48, 96))), "first": first,
            "second": second}


def carrying(objects: list, **members: Any) -> dict:
    """A block without transactions that carries `objects`, under their root."""
    root = schemas.emergency_root(NETWORK, objects).hex()
    return {"header": header(emergency_root=root, **members), "transactions": [], "emergency": objects}


def refused(value: Any, schema: str = "block") -> tuple[str, str]:
    with pytest.raises(Refused) as caught:
        schemas.check(schema, value, NETWORK)
    return caught.value.rule, caught.value.where


def test_a_block_that_carries_nothing_of_an_emergency_keeps_its_form_and_its_hash():
    block = {"header": header(), "transactions": []}
    schemas.check("block", block, NETWORK)
    assert "emergency_root" not in block["header"] and "emergency" not in block
    unsigned_part = {name: item for name, item in block["header"].items() if name != "signature"}
    assert len(unsigned_part) == 10
    assert schemas.block_hash(NETWORK, block["header"]) == keys.H("kern.block", NETWORK,
                                                                   keys.canonical_json(unsigned_part))


def test_a_block_carries_declarations_withdrawals_and_pairs_under_the_root_of_its_header():
    objects = [unsigned(1), withdrawal(2), pair(3)]
    block = carrying(objects)
    schemas.check("block", block, NETWORK)
    assert schemas.receive("block", keys.canonical_json(block), NETWORK) == block
    leaves = [keys.canonical_json(item) for item in objects]
    assert block["header"]["emergency_root"] == keys.merkle_root(NETWORK, leaves).hex()
    # The root is that of the objects in their order: another order is another root.
    assert schemas.emergency_root(NETWORK, objects[::-1]) != schemas.emergency_root(NETWORK, objects)


@pytest.mark.parametrize("change", ["a root without objects", "objects without a root", "the root of another order",
                                    "the root of no object"])
def test_the_root_and_the_objects_of_an_emergency_go_together(change):
    objects = [unsigned(1), withdrawal(2)]
    block = carrying(objects)
    if change == "a root without objects":
        del block["emergency"]
    elif change == "objects without a root":
        block["header"] = header()
    elif change == "the root of another order":
        block["header"] = header(emergency_root=schemas.emergency_root(NETWORK, objects[::-1]).hex())
    else:
        block["header"] = header(emergency_root=NOTHING)
    assert refused(block) == ("inconsistent", "header.emergency_root")


def test_a_block_carries_one_object_of_an_emergency_or_more():
    block = carrying([unsigned(1)])
    block["emergency"] = []
    block["header"] = header(emergency_root=NOTHING)
    assert refused(block) == ("out_of_range", "emergency")


@pytest.mark.parametrize("kind", ["instance vote", "emergency evidence", "first emergency header", "a transaction"])
def test_a_block_carries_no_other_object_of_an_emergency(kind):
    other = {"instance vote": {"kind": "endorse", "crisis": 1, "round": 0, "block_hash": anchor()["block_hash"],
                               "validator": validator(1)},
             "emergency evidence": {"kind": "emergency_evidence"},
             "first emergency header": {"kind": "first emergency header"},
             "a transaction": {"kind": "transfer"}}[kind]
    assert refused(carrying([unsigned(1), other])) == ("bad_text", "emergency.1.kind")


def test_each_object_of_an_emergency_in_a_block_is_judged_by_its_own_form():
    broken = unsigned(1)
    del broken["anchor"]["block_hash"]
    assert refused(carrying([broken])) == ("missing_field", "emergency.0.anchor.block_hash")
    late = withdrawal(2)
    late["declaration"] = unsigned(3)
    assert refused(carrying([late])) == ("inconsistent", "emergency.0.declaration.validator")
    assert refused(carrying([{**pair(1), "second": unsigned(2)}])) == ("inconsistent", "emergency.0.second.validator")


def test_transactions_and_objects_of_an_emergency_share_the_size_of_a_block():
    declaration = unsigned(1)
    each = len(keys.canonical_json(declaration))
    fitting = schemas.LIMITS["block_bytes"] // each
    schemas.check("block", carrying([declaration] * fitting), NETWORK)
    assert refused(carrying([declaration] * (fitting + 1))) == ("too_long", "emergency")


def test_the_hash_of_a_block_covers_its_emergency_root():
    objects = [unsigned(1)]
    with_root = carrying(objects)["header"]
    without = header()
    assert schemas.block_hash(NETWORK, with_root) != schemas.block_hash(NETWORK, without)
    # The headers that a first emergency block carries are headers without their signature: one of a
    # block that carried objects of an emergency names its root, under the hash of that block.
    body = {name: item for name, item in with_root.items() if name != "signature"}
    emergency.HEADER_BODY(body, NETWORK)
    assert schemas.block_hash(NETWORK, body) == schemas.block_hash(NETWORK, with_root)


def test_the_two_members_are_those_of_the_reference_and_of_the_page():
    assert [(name, required) for name, _, required in schemas.HEADER.fields] == [
        (name, presence == "required") for name, _, presence in sch.HEADER.fields]
    assert [(name, required) for name, _, required in schemas.BLOCK.fields] == [
        (name, presence == "required") for name, _, presence in sch.BLOCK.fields]
    assert ("emergency_root", False) in [(name, required) for name, _, required in schemas.HEADER.fields]
    assert [name for name, _, _ in schemas.HEADER.fields][-2:] == ["emergency_root", "signature"]
    said = " ".join(PAGE[PAGE.index("\n### 9.7 "):PAGE.index("\n### 9.8 ")].split())
    for sentence in ("| `emergency_root` | `hash` | optional |",
                     "| `emergency` | list of 1 or more `object of an emergency` | optional |",
                     "`emergency_root` and `emergency` are present together, and the root is a tree of section 4.4 "
                     "of the note over the canonical JSON of each object, in the order of the list."):
        assert sentence in said, sentence


def test_the_schemas_import_the_objects_of_an_emergency_only_to_judge_a_block():
    # kern.emergency is built on the types of kern.schemas, which reads it only while it judges a block.
    source = (Path(schemas.__file__)).read_text(encoding="utf-8")
    assert source.count("from . import emergency") == 1
    assert "import emergency" not in source.split("def _object_of_an_emergency", 1)[0]
    assert emergency.IN_A_BLOCK.variants.keys() == {"declaration", "withdrawal", "declaration_pair"}   # type: ignore
