# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The hybrid signature of a validator that has declared, in kern.transition.

docs/api-stability.md, section 9.14, says that from the level after the
block that includes a declaration of a validator to the block that
includes its withdrawal, no hybrid signature of that validator counts,
whatever key the registry holds for it. These tests hold kern.transition
to it, on the world of tests/emergency_world.py: the state of these
tests at a level, whose record of an emergency names the declaration of
validator 1, included in the block of level 20.

- Its header is refused, and its round passes.
- Its vote is refused, and so is a certificate that holds its signature.
- A block with a transaction of its address is invalid.
- A report that quotes its votes fails.

What the block that includes the withdrawal gives back for itself is held
by tests/test_withdrawal_block.py.

The node applies each block it takes with kern.transition (kern.ledger).
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
from emergency_world import NETWORK, at_level, hybrid, included, record, unsigned, validator, withdrawn
from kern import emergency, schemas, transition

DECLARED_AT = 20                                   # the level of the block that includes the declaration
PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")


def state_at(level: int, withdrawn_at: int | None = None) -> dict:
    """The state of level `level`, whose record names the declaration of
    validator 1 included at level 20, and its withdrawal at `withdrawn_at`.
    Each validator holds what pays the fees of what it sends."""
    state = at_level(level)
    for number in range(4):
        state["balances"][validator(number)] = chain_v1.FUNDS
    state["total_supply"] += 4 * chain_v1.FUNDS
    withdrawals = {} if withdrawn_at is None else {
        validator(1): [withdrawn(0, withdrawn_at, hashlib.sha3_384(b"kern tests: a new backup key").digest())]}
    state["emergency"] = record(declarations={validator(1): [included(unsigned(1), DECLARED_AT)]},
                                withdrawals=withdrawals)
    return state


def parent_at(level: int) -> dict:
    """A header of level `level`: the parent the state of that level stands after."""
    digest = lambda tag: hashlib.sha3_384(f"kern tests: {tag} {level}".encode()).hexdigest()   # noqa: E731
    return {"version": 1, "level": level, "payload_round": 0, "timestamp": chain_v1.MOMENT + level,
            "parent_hash": digest("parent"), "state_root": digest("state"), "txs_root": digest("txs"),
            "witness_root": digest("witnesses"), "draw_salt": "5a" * 16, "proposer": validator(0)}


def header_by(state: dict, parent: dict, number: int) -> dict:
    """The header of the next level that validator `number` proposes, at
    the first round the draw names it for."""
    parent_hash, entry = schemas.block_hash(NETWORK, parent), transition.draw_entry(state)
    round_ = next(r for r in range(200) if transition.proposer(NETWORK, state, entry, r) == validator(number))
    nothing = schemas.txs_root(NETWORK, []).hex()
    header = {"version": 1, "level": state["level"] + 1, "payload_round": round_,
              "timestamp": parent["timestamp"] + 1, "parent_hash": parent_hash.hex(),
              "state_root": chain_v1.NO_ROOT, "txs_root": nothing, "witness_root": nothing,
              "draw_salt": "5a" * 16, "proposer": validator(number)}
    return {**header, "signature": schemas.sign_header(hybrid(number), header)}


def vote_by(number: int, level: int, round_: int, block_hash: str) -> dict:
    message = {"kind": "endorse", "level": level, "round": round_, "block_hash": block_hash,
               "validator": validator(number)}
    return {**message, "signature": schemas.sign_message(hybrid(number), message)}


def certificate_of(block: dict, numbers: tuple[int, ...]) -> dict:
    header = block["header"]
    block_hash = schemas.block_hash(NETWORK, header).hex()
    return {"kind": "endorse", "level": header["level"], "round": 0, "block_hash": block_hash,
            "signatures": {validator(n): vote_by(n, header["level"], 0, block_hash)["signature"] for n in numbers}}


def sent_by(number: int, kind: str, nonce: int, **fields: Any) -> dict:
    tx = {"kind": kind, "sender": validator(number), "nonce": nonce, "fee": chain_v1.FEE, "gas_limit": 10_000,
          "chain_id": chain_v1.CHAIN, **fields}
    return {**tx, "signature": schemas.sign_transaction(hybrid(number), tx)}


def block_by(state: dict, parent: dict, number: int, transactions: list) -> dict:
    """The block of the next level that validator `number` proposes, with these transactions."""
    proposer = SimpleNamespace(network_id=NETWORK, address=validator(number))
    return chain_v1.block(state, parent, proposer, transactions, signer=hybrid(number))   # type: ignore[arg-type]


def test_a_declaration_stands_from_the_level_after_its_block_to_the_block_of_its_withdrawal():
    kept = state_at(30, withdrawn_at=25)["emergency"]
    assert [emergency.declared(kept, validator(1), level) for level in (20, 21, 25, 26, 40)] == [
        False, True, True, False, False]
    assert not emergency.declared(kept, validator(2), 22)
    standing = state_at(30)["emergency"]
    assert emergency.declared(standing, validator(1), 10**9)            # a declaration stands until its withdrawal


@pytest.mark.parametrize("level, withdrawn_at, rule", [
    (25, None, "wrong_header_signature"), (19, None, None), (20, None, "wrong_header_signature"), (25, 23, None),
    (25, 25, None)])
def test_the_header_of_a_validator_that_has_declared_is_refused(level, withdrawn_at, rule):
    state, parent = state_at(level, withdrawn_at), parent_at(level)
    assert transition.header_rule(NETWORK, state, parent, header_by(state, parent, 1)) == rule
    assert transition.header_rule(NETWORK, state, parent, header_by(state, parent, 2)) is None


def test_the_vote_of_a_validator_that_has_declared_is_refused_and_so_is_a_certificate_that_holds_it():
    state, parent = state_at(25), parent_at(25)
    block = {"header": header_by(state, parent, 2), "transactions": []}
    block_hash = schemas.block_hash(NETWORK, block["header"]).hex()
    assert transition.vote_rule(NETWORK, state, vote_by(1, 26, 0, block_hash)) == "wrong_message_signature"
    assert transition.vote_rule(NETWORK, state, vote_by(2, 26, 0, block_hash)) is None
    assert transition.certificate_rule(NETWORK, state, certificate_of(block, (0, 1, 2, 3))) == (
        "wrong_message_signature")
    assert transition.certificate_rule(NETWORK, state, certificate_of(block, (0, 2, 3))) is None
    # Without its weight, two of the four hold no quorum: its signature cannot make one.
    assert transition.certificate_rule(NETWORK, state, certificate_of(block, (0, 2))) == "no_quorum"
    # Its propose message, at a round the draw names it for, is refused for its signature.
    own = header_by(state, parent, 1)
    message = {"kind": "propose", "level": 26, "round": own["payload_round"],
               "block_hash": schemas.block_hash(NETWORK, own).hex(), "validator": validator(1)}
    proposed = {**message, "signature": schemas.sign_message(hybrid(1), message)}
    assert transition.propose_rule(NETWORK, state, parent, proposed) == "wrong_message_signature"


@pytest.mark.parametrize("withdrawn_at, valid", [(None, False), (24, True)])
def test_a_block_with_a_transaction_of_a_validator_that_has_declared_is_invalid(withdrawn_at, valid):
    state, parent = state_at(25, withdrawn_at), parent_at(25)
    tx = sent_by(1, "transfer", 0, recipient=validator(3), amount=1)
    result = transition.transition(NETWORK, state, block_by(state, parent, 2, [tx]))
    assert result["valid"] is valid
    if not valid:
        assert (result["rule"], result["at"]) == ("wrong_signature", 0)
    other = sent_by(3, "transfer", 0, recipient=validator(2), amount=1)
    assert transition.transition(NETWORK, state, block_by(state, parent, 2, [other]))["valid"]


@pytest.mark.parametrize("declared_votes, failed", [(True, [0]), (False, [])])
def test_a_report_that_quotes_the_votes_of_a_validator_that_has_declared_fails(declared_votes, failed):
    state, parent = state_at(25), parent_at(25)
    if not declared_votes:
        state["emergency"] = record()
    a, b = (hashlib.sha3_384(f"kern tests: block {tag}".encode()).hexdigest() for tag in "ab")
    report = sent_by(0, "slash_consensus_equivocation", 0,
                     params={"msg_a": vote_by(1, 24, 0, a), "msg_b": vote_by(1, 24, 0, b)})
    result = transition.transition(NETWORK, state, block_by(state, parent, 2, [report]))
    assert result["valid"] and result["failed"] == failed


def test_the_page_says_that_the_hybrid_signature_of_a_validator_that_has_declared_counts_for_nothing():
    said = " ".join(PAGE[PAGE.index("\n### 9.14 "):PAGE.index("\n### 9.15 ")].split())
    for sentence in ("From the level after the block that includes a declaration of a validator (section 9.25) to "
                     "the block that includes its withdrawal (section 9.26), no hybrid signature of that validator "
                     "counts, whatever key the registry holds for it",
                     "A header of it is refused and its round passes",
                     "a block with a transaction of its address is invalid",
                     "a report that quotes its votes fails"):
        assert sentence in said, sentence
