# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A chain of structure version 1 for the tests of the language Skald.

What a test of the language needs to see a contract in a block: one
validator, two funded accounts, the originations, the calls and the
transfers they send, signed, and blocks that the proposer builds
(kern.ledger.Ledger.build), that the validator certifies, and that a
node which holds them for the first time judges and applies again on its
own (kern.ledger.Ledger.append). What an origination and a call do is
section 9.16 of docs/api-stability.md: an operation that the language
refuses fails, its transaction stays in its block and pays its fee, and
nothing else changes. Applying a block says which of its operations
failed, and keeps no text of what the language said of them: a test that
reads the message reads it of kern.skald.

    Chain()                     a chain at level 0: BAKER validates, ALICE and BOB hold 500 KRN each
    Chain(contracts)            the same, its state at level 0 holding these contracts
    chain.next_block(txs)       the final block of the next level, every transaction taken, appended by both
    chain.built(txs)            the block the proposer builds with these transactions, and nothing appended
    chain.final(built)          that block signed by its proposer, with the certificate of the validator
    chain.append(final)         a final block appended by the proposer and by the node
    chain.offered(tx, state)    a block being built on a state, the head by default, after this one transaction
    originate, call, transfer   a transaction of an identity, signed, its keys carried with its nonce 0
    contract_address(tx)        the address of the contract an origination makes
    rule(tx, before)            what section 9.16 says the operation of a transaction does on two tables
    tables(state)               a state but its level and its keys, which a block being built changes anyway
    charged(state, tx)          those tables once a transaction has paid its fee and taken its nonce, and nothing else
    chain.again()               another node where the chain started, to append its final blocks again
    chain.at(level, state)      a node whose head is the block of that level, holding `state`
    appended(ledger, final)     a final block appended by a ledger, its clock at the moment of the block
    silenced(patch)             the type checker silenced in both places that an origination asks it

A contract the language accepts no more is in a state only when an
earlier version of the language created it: a test writes such a state
by hand (`Chain(contracts)`, `offered`). The first state of a genesis
holds no contract (kern.state), and a node that holds a state for its
head is not asked how the state was reached: such a chain starts from
the head of level 0 with the state the test wrote. That head names the
root of the genesis, and not of the state written: no rule these tests
reach reads the root of the head, and a test that would read it, or
build on `chain.at(0, ...)`, holds a pair that no node holds.
An address field names an address of the network: a contract created
here names each of its own, `NOBODY` when nothing else is meant.

This is no test file, and nothing in the node uses it.
"""

from __future__ import annotations

import copy
import sys
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern import keys, schemas, transition
from kern.ledger import Ledger, Waiting
from kern.skald import typecheck

NETWORK = identities_v1.NETWORK
KRN = 1_000_000
STAKE = 1_000 * KRN
BAKER, ALICE, BOB = (identities_v1.identity(number) for number in (200, 201, 202))
NOBODY = chain_v1.address("nobody")             # an address of the network that nobody holds a key for
HELD_BEFORE = chain_v1.address("held before")   # the address of a contract that a state holds when a chain starts
# What a block being built changes whatever its operations do: its level, and the keys that a first transaction
# carries, which are recorded before its operation is applied (section 9.16).
OUTSIDE = ("level", "keys")


class Chain:
    """A chain of a first state, held twice: by the proposer, which builds
    its blocks, and by a node, which receives each final block, judges
    it and applies it again on its own. `contracts` are contracts that
    the state of level 0 holds, written by hand with the head of level 0.
    The proposer, the node and the genesis share no object."""

    def __init__(self, contracts: Optional[Mapping[str, Any]] = None) -> None:
        state = chain_v1.first_state([(BAKER, STAKE)], {ALICE.address: 500 * KRN, BOB.address: 500 * KRN})
        self.genesis = chain_v1.genesis(state)
        head_state = None if contracts is None else {**self.genesis["state"], "contracts": dict(contracts)}
        self._start = None if head_state is None else copy.deepcopy(dict(head_state))
        self.proposer = self._ledger(self._start)
        self.node = self._ledger(self._start)
        self.finals: list[dict] = []
        self.failed: list[int] = []

    def _ledger(self, state: Optional[Mapping[str, Any]]) -> Ledger:
        if state is None:
            return Ledger(copy.deepcopy(self.genesis))
        first = Ledger(self.genesis)
        return Ledger(self.genesis, head=first.head, state=copy.deepcopy(dict(state)))

    def again(self) -> Ledger:
        """Another node, where this chain started: it has applied none of
        the blocks built since, and holds the rules of this process."""
        return self._ledger(self._start)

    def at(self, level: int, state: Mapping[str, Any]) -> Ledger:
        """A node whose head is the final block of `level` of this chain,
        the header of level 0 for 0, and which holds `state` as the state
        that head left."""
        head = Ledger(self.genesis).head if level == 0 else self.finals[level - 1]["block"]["header"]
        return Ledger(self.genesis, head=head, state=copy.deepcopy(dict(state)))

    @property
    def state(self) -> Mapping[str, Any]:
        return self.node.state

    @property
    def height(self) -> int:
        return self.node.height

    def built(self, transactions: Sequence[Mapping[str, Any]]):
        """The block of the next level as the proposer builds it with
        these transactions, offered in their order (kern.ledger.Built)."""
        return self.proposer.build(BAKER.address, 0, self.proposer.earliest(),
                                   [Waiting.of(NETWORK, tx) for tx in transactions])

    def final(self, built) -> dict:
        """A block the proposer built, signed, with the certificate of the validator."""
        block = built.signed(schemas.sign_header(BAKER, built.header))
        return {"block": block, "certificate": chain_v1.certificate(block, [BAKER])}

    def append(self, final: Mapping[str, Any]) -> None:
        """A final block, appended by the proposer and by the node, which judges it on its own."""
        appended(self.proposer, final)
        appended(self.node, final)
        self.finals.append(dict(final))

    def next_block(self, transactions: Sequence[Mapping[str, Any]]) -> dict:
        """The final block of the next level: the proposer builds it with
        these transactions and takes every one of them, the validator
        certifies it, and the proposer and the node append it. The
        positions of its transactions whose operation failed are kept in
        `failed`."""
        built = self.built(transactions)
        assert [identifier(tx) for tx in built.transactions] == [identifier(tx) for tx in transactions], \
            ("the proposer did not take every transaction", built.evicted)
        final = self.final(built)
        self.append(final)
        self.failed = list(built.failed)
        return final

    def offered(self, tx: Mapping[str, Any], state: Optional[Mapping[str, Any]] = None) -> transition.Building:
        """A block being built on `state`, the head by default, once it has
        taken this one transaction: its working state, and in `failed` the
        position 0 when the operation of the transaction failed."""
        building = transition.begin(NETWORK, self.state if state is None else state, BAKER.address)
        answer = building.offer(tx)
        assert answer == (transition.TAKEN, None), ("the block being built did not take the transaction", answer)
        return building


def appended(ledger: Ledger, final: Mapping[str, Any]) -> None:
    """A final block appended by a ledger whose clock reads the moment of
    the block (kern.ledger.Ledger.append): kern.ledger.Refused names the
    rule of a block it does not take."""
    ledger.append(final, final["block"]["header"]["timestamp"])


def silenced(patch: Any) -> None:
    """The type checker made to accept every code, in the two places an
    origination asks it: section 9.16 (kern.transition) and the
    interpreter (kern.skald). `patch` is pytest's monkeypatch, or one of
    its contexts, which puts both back."""
    patch.setattr(transition, "type_check", lambda code, contract=None: [])
    patch.setattr(typecheck, "type_check", lambda code, contract=None: [])


def identifier(tx: Mapping[str, Any]) -> bytes:
    return schemas.transaction_id(NETWORK, tx)


def _sent(pair: keys.Keypair, kind: str, nonce: int, **fields: Any) -> dict:
    """A transaction of an identity, signed: with its nonce 0, the first
    one of its account, it carries the two keys whose hash is its address
    (section 9.14); the validator has its keys from level 0."""
    carried = chain_v1.carried(pair) if nonce == 0 and pair is not BAKER else {}
    return chain_v1.sent(pair, kind, nonce, **carried, **fields)


def originate(pair: keys.Keypair, code: str, storage: Optional[Mapping[str, Any]] = None, nonce: int = 0) -> dict:
    return _sent(pair, "originate", nonce, code=code, initial_storage=dict(storage or {}))


def call(pair: keys.Keypair, recipient: str, entry: str, params: Optional[Mapping[str, Any]] = None, nonce: int = 0,
         amount: int = 0) -> dict:
    return _sent(pair, "call", nonce, recipient=recipient, amount=amount, entry=entry, params=dict(params or {}))


def transfer(pair: keys.Keypair, recipient: str, amount: int, nonce: int = 0) -> dict:
    return _sent(pair, "transfer", nonce, recipient=recipient, amount=amount)


def contract_address(origination: Mapping[str, Any]) -> str:
    """The address of the contract an origination makes, from the identifier of its transaction (section 9.16)."""
    return keys.contract_address(NETWORK, identifier(origination))


def rule(tx: Mapping[str, Any], before: Mapping[str, Any]) -> str:
    """What section 9.16 says the operation of an origination or a call
    does, on the balances and the contracts of `before`: `originated`,
    `called`, or the rule that makes it fail. A block applies it once the
    fee is paid: for the transactions of these tests, whose senders hold
    far more than their fees and none of which calls the proposer, the
    two say the same."""
    return transition.contract(NETWORK, {**before, "contract_bytes_per_block": 1_073_741_824}, [tx])["did"][0]


def tables(state: Mapping[str, Any]) -> dict:
    """Every table of a state but those of OUTSIDE: what an operation
    that fails leaves as it was, once its fee and its nonce are taken."""
    return copy.deepcopy({name: value for name, value in state.items() if name not in OUTSIDE})


def _moved(balances: dict, holder: str, by: int) -> None:
    now = balances.get(holder, 0) + by
    if now:
        balances[holder] = now
    else:
        balances.pop(holder, None)


def charged(state: Mapping[str, Any], tx: Mapping[str, Any]) -> dict:
    """The tables of `state` once `tx` has paid its fee to the proposer
    and taken its nonce, and nothing else (section 9.16). The keys a first
    transaction records are not compared (OUTSIDE): the next transaction
    of the same sender, which carries none, shows them."""
    after = tables(state)
    _moved(after["balances"], tx["sender"], -tx["fee"])
    _moved(after["balances"], BAKER.address, tx["fee"])
    after["nonces"][tx["sender"]] = tx["nonce"] + 1
    return after
