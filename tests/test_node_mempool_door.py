# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The door of the mempool of a node, on structure version 1.

A transaction that a client or a peer gives a node goes through
kern.ledger.door before anything reads it (docs/api-stability.md, section
9.5): its schema first, so that what is not a transaction of structure
version 1 is refused by the rule of the schema, and never by an
exception; then its chain, what no block built on the head can charge, and
its signature with the key of its sender.

What holds it here:

- the six transactions that are not of their schema, written in structure
  version 1, a fee and an amount below zero, and values that are no
  transaction at all: each one given to a node is refused by the rule of
  its schema, no exception leaves the node, and nothing of it waits;
- the same from a peer, in a frame: refused, nothing waits, nothing is
  remembered;
- a transaction of the treasury is refused whatever its nonce;
- the proposer goes on: after all of them, it takes a good transaction,
  builds its block, and the block is final;
- a transaction whose text holds characters outside ASCII, a code or a
  text a schema lets through, from a client or from a peer: it waits as
  it came, and goes in a final block.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import chain_v1
import identities_v1
from kern import keys, schemas, skald
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node
from kern.storage import Storage

NETWORK = identities_v1.NETWORK
VALIDATOR, SENDER, RECIPIENT = (identities_v1.identity(number) for number in (80, 81, 82))


@pytest.fixture
def node(tmp_path):
    """A node of one validator that also proposes, on a chain whose
    sender and treasury are funded; its clock stands at the earliest
    moment of the next block."""
    first = chain_v1.first_state([(VALIDATOR, chain_v1.STAKE)],
                                 {VALIDATOR.address: chain_v1.FUNDS, SENDER.address: chain_v1.FUNDS,
                                  chain_v1.address("the treasury"): chain_v1.FUNDS})
    chain = Ledger(chain_v1.genesis(first))
    storage = Storage(str(tmp_path))
    made = Node(str(tmp_path), chain, storage, BakerConfig(Keyring(VALIDATOR.address, [VALIDATOR]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: chain.earliest())
    yield made
    storage.close()


def _malformed() -> dict:
    """Six transactions that are not of their schema, written in
    structure version 1, and a fee and an amount below zero. Each one is
    signed: only its form is wrong."""
    base = {"sender": SENDER.address, "nonce": 0, "fee": chain_v1.FEE, "gas_limit": 10_000,
            "chain_id": chain_v1.CHAIN, **chain_v1.carried(SENDER)}
    made = {
        "a transfer with no recipient": {**base, "kind": "transfer", "amount": 1},
        "a call with no entry point": {**base, "kind": "call", "recipient": RECIPIENT.address, "amount": 0,
                                       "params": {}},
        "an origination with no code": {**base, "kind": "originate", "initial_storage": {}},
        "governance parameters given as a list": {**base, "kind": "governance_propose", "params": []},
        "a revocation whose identifier is a list": {**base, "kind": "revoke_attestation",
                                                    "params": {"attestation_id": ["ab" * 48]}},
        "a delegation whose validator is an object": {**base, "kind": "delegate_stake", "amount": 1,
                                                      "params": {"validator": {"address": VALIDATOR.address}}},
        "a fee below zero": {**base, "kind": "transfer", "recipient": RECIPIENT.address, "amount": 1, "fee": -500},
        "an amount below zero": {**base, "kind": "transfer", "recipient": RECIPIENT.address, "amount": -500},
    }
    return {what: {**tx, "signature": schemas.sign_transaction(SENDER, tx)} for what, tx in made.items()}


def _rule(tx: object) -> str:
    try:
        schemas.check("transaction", tx, NETWORK)
    except schemas.Refused as refusal:
        return refusal.rule
    raise AssertionError("it is of its schema")


NOT_A_TRANSACTION = (None, [], "a transfer", 3, {"kind": "transfer"}, {"kind": "nothing"})


def test_what_is_not_of_its_schema_is_refused_by_the_rule_of_the_schema_and_nothing_of_it_waits(node):
    for what, tx in _malformed().items():
        reason = node.admit_transaction(tx)
        assert reason is not None and reason.startswith(_rule(tx) + ": "), (what, reason)
    for value in NOT_A_TRANSACTION:
        reason = node.admit_transaction(value)
        assert reason is not None and reason.startswith(_rule(value) + ": "), (value, reason)
    assert list(node.storage.waiting()) == []


def test_what_a_peer_sends_that_is_not_of_its_schema_is_refused_and_not_remembered(node):
    for tx in [*_malformed().values(), *NOT_A_TRANSACTION[1:]]:
        asyncio.run(node._on_tx_msg(tx))
    assert list(node.storage.waiting()) == [] and node._seen_txs == set()


@pytest.mark.parametrize("nonce", [0, 1, 7, 2**32])
def test_a_transaction_of_the_treasury_is_refused_whatever_its_nonce(node, nonce):
    treasury = node.chain.state["treasury_address"]
    tx = {"kind": "transfer", "sender": treasury, "nonce": nonce, "fee": chain_v1.FEE, "gas_limit": 10_000,
          "chain_id": chain_v1.CHAIN, "recipient": RECIPIENT.address, "amount": 1}
    tx = {**tx, "signature": schemas.sign_transaction(SENDER, tx)}
    reason = node.admit_transaction(tx)
    assert reason is not None and reason.startswith("sent_by_treasury"), reason
    assert list(node.storage.waiting()) == []


def test_the_proposer_goes_on_after_what_it_refused(node):
    for tx in [*_malformed().values(), *NOT_A_TRANSACTION]:
        assert node.admit_transaction(tx) is not None
    good = chain_v1.sent(SENDER, "transfer", 0, recipient=RECIPIENT.address, amount=1, **chain_v1.carried(SENDER))
    assert node.admit_transaction(good) is None

    async def one_level():
        await node._propose()
        await node._try_finalize()
    asyncio.run(one_level())
    assert node.chain.height == 1
    final = node.storage.get_block_by_level(1)
    assert final is not None and final["block"]["transactions"] == [good]
    assert node.chain.state["balances"][RECIPIENT.address] == 1
    assert list(node.storage.waiting()) == []


# A code is any text, counted in bytes of UTF-8 (kern.schemas.CODE): this one ends with a comment written with an
# accent, and its canonical text holds bytes outside ASCII.
WRITTEN = "contract C { storage { n: int, } entry add(by: int) { n = n + by; } }\n// caf\u00e9, \u65e5\u672c\n"


@pytest.mark.parametrize("given_by", ["a client", "a peer"])
def test_a_transaction_whose_text_is_outside_ascii_waits_as_it_came_and_goes_in_a_block(node, given_by):
    tx = chain_v1.sent(SENDER, "originate", 0, code=WRITTEN, initial_storage={}, **chain_v1.carried(SENDER))
    assert not keys.canonical_json(tx).isascii()
    if given_by == "a client":
        assert node.admit_transaction(tx) is None
    else:
        asyncio.run(node._on_tx_msg(tx))
    assert [row.transaction(NETWORK) for row in node.storage.waiting()] == [tx]

    async def one_level():
        await node._propose()
        await node._try_finalize()
    asyncio.run(one_level())
    assert node.chain.height == 1
    final = node.storage.get_block_by_level(1)
    assert final is not None and final["block"]["transactions"] == [tx]
    assert [contract["code"] for contract in node.chain.state["contracts"].values()] == [WRITTEN]
    assert list(node.storage.waiting()) == []


def test_a_transaction_whose_trial_raises_is_left_out_of_the_block_and_out_of_the_mempool(node, monkeypatch):
    """The proposer offers its mempool to the block it builds
    (kern.ledger.Ledger.build): a creation whose trial raises what is no
    error of the language, here a recursion deeper than the stack, is
    evicted, the block is built again from what it held, and the node
    takes the creation out of its mempool. The transfer sent before it is
    in the block, and the chain goes on."""
    good = chain_v1.sent(SENDER, "transfer", 0, recipient=RECIPIENT.address, amount=1, **chain_v1.carried(SENDER))
    creation = chain_v1.sent(SENDER, "originate", 1, code=WRITTEN, initial_storage={})
    assert node.admit_transaction(good) is None and node.admit_transaction(creation) is None

    def raising(*given, **named):
        raise RecursionError("raised by the interpreter")

    monkeypatch.setattr(skald, "interpret_origination", raising)

    async def one_level():
        await node._propose()
        await node._try_finalize()
    asyncio.run(one_level())
    assert node.chain.height == 1
    final = node.storage.get_block_by_level(1)
    assert final is not None and final["block"]["transactions"] == [good]
    assert list(node.storage.waiting()) == [] and node.chain.state["contracts"] == {}
