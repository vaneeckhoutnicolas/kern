# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What kern.transition receives is of its schema, or refused by the rule of the schema.

A block and a transaction are checked against their schema where a node
receives them (kern.schemas). The module checks them again itself, in
`transition`, `apply` and the `offer` of a block that is built, before any
other rule: a block that is not of its schema is invalid for the rule the
schema names, and a transaction that is not of its schema is evicted for
it. Without that check the module applied what the schema refuses: fees
below zero took from the proposer what the sender gained, an amount below
zero took from the recipient it named.

What holds it here:

- six transactions that are not of their schema, written in structure
  version 1, and fees and an amount below zero: each one in a block is
  refused by the rule of its schema, at its position, by `transition`,
  `apply` and the two readings beside them, and no exception leaves the
  module; offered to a block that is built, each one is evicted for that
  rule, and the block goes on and takes what follows;
- the rule of the schema comes before any other: a block of another level
  whose transaction is not of its schema is refused for the schema;
- the header and the two roots are part of the form of a block.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import schema_vectors as sv
from kern import schemas, transition

FILE = json.loads(sv.FILE.read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(FILE["network_id"])


@pytest.fixture(scope="module")
def quick():
    """The first state of the vectors whose periods are a few blocks long,
    the address that sends, the proposer, the one that receives, and the
    filler that stands where a signature stands in the vectors."""
    vectors = sv.Vectors(NETWORK)
    for record in FILE["accepted"]:
        vectors.objects[record["name"]] = vectors.expand(record["object"])
    state = vectors.objects["state_quick"]
    sender, proposer, recipient = (validator["address"] for validator in state["validators"])
    return {"state": state, "sender": sender, "proposer": proposer, "recipient": recipient,
            "filler": vectors.expand({"$sig": 7}), "hash": "ab" * 48}


def _sent(quick: dict, kind: str = "transfer", **changed) -> dict:
    """A transaction of the sender of `quick` that its state can charge."""
    state = quick["state"]
    fields = {"recipient": quick["recipient"], "amount": 5} if kind == "transfer" else {}
    tx = {"kind": kind, "sender": quick["sender"], "nonce": state["nonces"].get(quick["sender"], 0),
          "fee": 400_000, "gas_limit": 10_000, "chain_id": state["chain_id"], **fields,
          "signature": quick["filler"]}
    tx.update(changed)
    return tx


def _block(quick: dict, transactions: list, level: int = 0) -> dict:
    """The block of the next level on the state of `quick`, with the two
    roots of what it holds: only what is said of a transaction can break
    its form."""
    state = quick["state"]
    header = {"version": 1, "level": level or state["level"] + 1, "payload_round": 0, "timestamp": 1_794_000_001,
              "parent_hash": "ab" * 48, "state_root": "00" * 48,
              "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
              "witness_root": schemas.witness_root(NETWORK, transactions).hex(), "draw_salt": "5a" * 16,
              "proposer": quick["proposer"], "signature": quick["filler"]}
    return {"header": header, "transactions": transactions}


def _without(tx: dict, name: str) -> dict:
    return {key: value for key, value in tx.items() if key != name}


def _malformed(quick: dict) -> dict:
    """Six transactions that are not of their schema, written in
    structure version 1, and fees and an amount below zero."""
    call = _sent(quick, "call", recipient=quick["recipient"], amount=0, entry="main", params={})
    originate = _sent(quick, "originate", code="contract C {}", initial_storage={})
    return {
        "a transfer with no recipient": _without(_sent(quick), "recipient"),
        "a call with no entry point": _without(call, "entry"),
        "an origination with no code": _without(originate, "code"),
        "governance parameters given as a list": _sent(quick, "governance_propose", params=[{"track": "protocol"}]),
        "a revocation whose identifier is a list": _sent(quick, "revoke_attestation",
                                                         params={"attestation_id": [quick["hash"]]}),
        "a delegation whose validator is an object": _sent(quick, "delegate_stake", amount=1,
                                                           params={"validator": {"address": quick["proposer"]}}),
        "fees below zero": _sent(quick, fee=-500),
        "an amount below zero": _sent(quick, amount=-500),
    }


def _rule_of(value: object, schema: str = "transaction") -> str:
    """The rule the schema names for a value it refuses."""
    try:
        schemas.check(schema, value, NETWORK)
    except schemas.Refused as refusal:
        return refusal.rule
    raise AssertionError("the schema takes it")


def _readings(state: dict, block: dict) -> list:
    """What `transition` and `apply` answer, and the two readings beside
    them, which ask another verifier: the form comes before any signature."""
    return [transition.transition(NETWORK, state, block), transition.apply(NETWORK, state, block),
            transition.transition_verified_by(sv.FILLERS, NETWORK, state, block),
            transition.apply_verified_by(sv.FILLERS, NETWORK, state, block)]


@pytest.mark.parametrize("what", ["a transfer with no recipient", "a call with no entry point",
                                  "an origination with no code", "governance parameters given as a list",
                                  "a revocation whose identifier is a list",
                                  "a delegation whose validator is an object", "fees below zero",
                                  "an amount below zero"])
def test_a_block_whose_transaction_is_not_of_its_schema_is_refused_by_the_rule_of_the_schema(quick, what):
    tx = _malformed(quick)[what]
    rule = _rule_of(tx)
    assert rule in schemas.RULES
    if what in ("fees below zero", "an amount below zero"):
        assert rule == "out_of_range"
    if what.startswith("a transfer") or what.startswith("a call") or what.startswith("an origination"):
        assert rule == "missing_field"
    first = _sent(quick, amount=7)
    block = _block(quick, [first, {**tx, "nonce": first["nonce"] + 1}])
    given = copy.deepcopy(quick["state"])
    for answer in _readings(quick["state"], block):
        assert answer == {"valid": False, "rule": rule, "at": 1}, what
    assert quick["state"] == given


def test_fees_and_an_amount_below_zero_move_nothing(quick):
    """A block that holds a fee or an amount below zero leads to no
    state: nothing moves from the proposer or from the recipient it
    names to the sender."""
    for tx in (_sent(quick, fee=-500), _sent(quick, amount=-500)):
        answer = transition.transition_verified_by(sv.FILLERS, NETWORK, quick["state"], _block(quick, [tx]))
        assert answer == {"valid": False, "rule": "out_of_range", "at": 0}
        assert "state" not in answer


def test_the_rule_of_the_schema_comes_before_any_other(quick):
    """A block of the level after next, whose proposer is no validator and
    whose transaction is not of its schema, is refused for the schema: no
    other rule is looked at, and nothing is raised."""
    tx = _sent(quick, fee=-500)
    block = _block(quick, [tx], level=quick["state"]["level"] + 2)
    block["header"]["proposer"] = quick["recipient"]
    stranger = sv.Vectors(NETWORK).expand({"$address": 77})
    for proposer in (quick["recipient"], stranger):
        block["header"]["proposer"] = proposer
        for answer in _readings(quick["state"], block):
            assert answer == {"valid": False, "rule": "out_of_range", "at": 0}


def test_the_header_and_the_roots_are_part_of_the_form_of_a_block(quick):
    """What the schema of a block holds besides its transactions: the
    fields of its header and the two roots of what it holds. A block that
    breaks one of them is refused for that rule, with no position, since
    no transaction breaks it."""
    tx = _sent(quick)
    good = _block(quick, [tx])
    cases = {
        "a header of another version": {**good, "header": {**good["header"], "version": 2}},
        "a header that carries commits": {**good, "header": {**good["header"], "commits": []}},
        "a header with no witness root": {**good, "header": _without(good["header"], "witness_root")},
        "another root of the identifiers": {**good, "header": {**good["header"], "txs_root": "00" * 48}},
        "another root of the witness leaves": {**good, "header": {**good["header"], "witness_root": "00" * 48}},
        "a block that is a list": [good["header"], good["transactions"]],
        "a block with endorsements": {**good, "endorsements": []},
    }
    for what, block in cases.items():
        rule = _rule_of(block, "block")
        for answer in _readings(quick["state"], block):
            assert answer == {"valid": False, "rule": rule}, what
    assert _rule_of(cases["another root of the identifiers"], "block") == "inconsistent"
    assert transition.transition_verified_by(sv.FILLERS, NETWORK, quick["state"], good)["valid"] is True


def test_a_transaction_not_of_its_schema_is_evicted_for_that_rule_and_the_block_goes_on(quick):
    """Offered to a block that is built, each of these transactions is
    evicted for the rule of its schema, changes nothing, and raises
    nothing; the transaction that follows is taken, and the block given
    is one `apply` accepts."""
    building = transition.begin_verified_by(sv.FILLERS, NETWORK, quick["state"], quick["proposer"],
                                            parent_hash="ab" * 48)
    before = json.dumps(building.state, sort_keys=True)
    for what, tx in _malformed(quick).items():
        assert building.offer(tx) == (transition.EVICTED, _rule_of(tx)), what
        assert json.dumps(building.state, sort_keys=True) == before, what
    for broken in ([1, 2], "a transfer", None, {"kind": "transfer"}):
        assert building.offer(broken) == (transition.EVICTED, _rule_of(broken)), broken
    honest = _sent(quick)
    assert building.offer(honest) == (transition.TAKEN, None)
    done = building.finish()
    assert done["transactions"] == [honest]
    block = _block(quick, done["transactions"])
    block["header"]["state_root"] = done["state_root"]
    assert transition.apply_verified_by(sv.FILLERS, NETWORK, quick["state"], block) == {
        "valid": True, "state": done["state"], "failed": done["failed"]}
