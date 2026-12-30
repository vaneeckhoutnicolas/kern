# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What judging a block that holds contracts costs a node.

A block applies the creations and the calls it holds, and asks the
interpreter of the node (kern.skald) what the language says of each,
through kern.transition.NodeInterpreter. What holds it here:

- the interpreter of the node keeps nothing of what it says: the memory a
  node holds while it judges a block of a few calls to a contract whose
  storage is wide does not grow with the calls, where the interpreter of
  the vectors, which keeps every answer, holds a copy of each storage;
- the node applies and builds its blocks with that interpreter;
- the code of a contract is read once a block, however many creations and
  calls of the block name it; a code that the language refuses to read is
  refused each time as the first time, and its refusal does not grow;
- a block holds `creations_per_block` creations and `calls_per_block`
  calls at most, two constants of its state (docs/api-stability.md,
  section 9.18): one that holds more is invalid before any of them runs,
  and the proposer leaves those beyond them for the next block, and goes
  on with the transactions after them.
"""

from __future__ import annotations

import sqlite3
import sys
import traceback
import tracemalloc
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
from kern import keys, schemas, skald, transition
from kern.ledger import Ledger, Waiting
from kern.storage import Storage

NETWORK = identities_v1.NETWORK
FIELDS = 255                                    # the fields of a contract whose storage is wide
TEXT = 4096                                     # the bytes of the longest text of the language
# A contract of 255 fields of text, which one call fills with texts of 4,096 bytes, each its own: a storage of about a
# megabyte.
WIDE = ("contract Wide { storage { " + " ".join(f"f{i}: string," for i in range(FIELDS)) + " } "
        "entry fill() { let s: string = \"x\"; " + "s = s + s; " * 11
        + " ".join(f"f{i} = s + s;" for i in range(FIELDS)) + " } }")


def _chain(count: int = 1):
    """A chain of one numbered validator and a funded account that sends
    the contracts, and the two identities."""
    validator, user = identities_v1.identity(30), identities_v1.identity(31)
    state = chain_v1.first_state([(validator, chain_v1.STAKE)], {user.address: chain_v1.FUNDS})
    return Ledger(chain_v1.genesis(state)), validator, user


def _block(calls: int) -> tuple:
    """The block of level 1 that creates the wide contract and calls `fill`
    `calls` times, and the chain it applies to."""
    chain, validator, user = _chain()
    origination = chain_v1.sent(user, "originate", 0, code=WIDE, initial_storage={}, **chain_v1.carried(user))
    address = keys.contract_address(NETWORK, schemas.transaction_id(NETWORK, origination))
    sent = [origination] + [chain_v1.sent(user, "call", 1 + n, recipient=address, amount=0, entry="fill", params={})
                            for n in range(calls)]
    return chain, chain_v1.block(chain.state, chain.head, validator, sent)


def _peak(chain: Ledger, block: dict, language=None) -> tuple:
    """The positions of the operations of the block that fail, and the most
    memory held while the block is applied, in bytes."""
    tracemalloc.start()
    try:
        answer = transition.apply(NETWORK, chain.state, block, language)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert answer["valid"], answer
    return answer["failed"], peak


def test_the_interpreter_of_the_node_keeps_nothing_of_what_it_says():
    """It answers each question, and keeps no answer and nothing a question
    gives: once the block is done it holds nothing at all. The interpreter
    of the vectors keeps every answer, and what each execution received."""
    chain, _, user = _chain()
    empty = {f"f{i}": "" for i in range(FIELDS)}
    receives = {"storage": empty, "sender": user.address, "amount": 0, "self": user.address, "balance": 0}
    questions = [{"asks": "declares", "code": WIDE}, {"asks": "takes", "code": WIDE, "entry": "fill"},
                 {"asks": "leaves", "code": WIDE, "entry": "fill", "params": {}, "receives": receives}]
    node, kept = transition.NodeInterpreter(), transition.Interpreter()
    answers = [[asked.says(position, question) for position, question in enumerate(questions)]
               for asked in (node, kept)]
    assert answers[0] == answers[1] and len(answers[0][2]) == FIELDS
    assert not hasattr(node, "language") and set(vars(node)) == {"_read"}
    node.done()
    assert vars(node) == {"_read": {}}
    assert set(kept.language) == {"0", "1", "2"} and kept.language["2"]["leaves"] == answers[1][2]


def test_the_memory_a_node_holds_while_it_judges_wide_calls_does_not_grow_with_them():
    """A block that creates the wide contract and calls it twice, then the
    same with six calls, each leaving a storage of about a megabyte: the
    node holds about the same at most while it judges either, the storage
    a call finds and the one it leaves. The interpreter of the vectors
    holds each storage a call leaves, until the end of the block."""
    peaks = {}
    for calls in (2, 6):
        chain, block = _block(calls)
        for name, language in (("node", None), ("vectors", transition.Interpreter())):
            failed, peaks[name, calls] = _peak(chain, block, language)
            assert failed == [], (name, calls)
    size = FIELDS * TEXT
    assert peaks["vectors", 6] - peaks["vectors", 2] > 4 * size * 0.9               # a storage a call, kept
    assert peaks["node", 6] - peaks["node", 2] < size // 4                          # none kept
    assert peaks["node", 6] < peaks["vectors", 6] - 3 * size


def test_the_node_applies_and_builds_its_blocks_with_the_interpreter_that_keeps_nothing(monkeypatch):
    """What `apply`, `transition` and a building take when they are given no
    interpreter, and so what the ledger of a node applies and builds with."""
    made: list = []
    original = transition.NodeInterpreter.__init__

    def counted(self) -> None:
        made.append(type(self))
        original(self)

    monkeypatch.setattr(transition.NodeInterpreter, "__init__", counted)
    chain, block = _block(1)
    chain.append({"block": block, "certificate": chain_v1.certificate(block, [identities_v1.identity(30)])},
                 chain_v1.MOMENT + 20)
    assert chain.height == 1 and made == [transition.NodeInterpreter] * len(made) and made
    building = transition.begin(NETWORK, chain.state, identities_v1.identity(30).address)
    assert type(building.language) is transition.NodeInterpreter


def test_the_code_of_a_contract_is_read_once_a_block(monkeypatch):
    """A block that creates a contract and calls it three times: the code is
    read once, for the four, whatever the questions each asks of it. The
    next block reads it again, once."""
    read: list = []
    original = skald._Parser.parse_contract

    def counted(self):
        read.append(1)
        return original(self)

    chain, block = _block(3)
    monkeypatch.setattr(skald._Parser, "parse_contract", counted)
    failed, _ = _peak(chain, block)
    assert failed == [] and len(read) == 1
    read.clear()
    building = transition.begin(NETWORK, chain.state, identities_v1.identity(30).address, parent_hash=chain.head_hash)
    assert [building.offer(tx) for tx in block["transactions"]] == [(transition.TAKEN, None)] * 4
    building.finish()
    assert len(read) == 1


def test_a_code_the_language_refuses_to_read_is_refused_each_time_as_the_first_time():
    """A code that the language refuses to read is read once a block too:
    each question that names it again is refused with the refusal of the
    first. That refusal does not grow from one question to the next: it
    carries the calls of the question that raises it, and nothing of the
    questions before, which it would otherwise hold until the block is
    done."""
    language = transition.NodeInterpreter()
    depths, refusals = [], set()
    for _ in range(4):
        try:
            language.read("contract Broken {")
        except skald.SkaldError as refusal:
            refusals.add(id(refusal))
            depths.append(len(traceback.extract_tb(refusal.__traceback__)))
    assert len(depths) == 4 and len(refusals) == 1 and len(set(depths)) == 1, depths


COUNTER = ("contract Counter { storage { count: int, } invariant kept { count >= 0 } "
           "entry add() { count = count + 1; } }")


def _bounded_chain(creations: int, calls: int):
    """A chain whose blocks hold `creations` creations and `calls` calls at
    most, its validator, and two funded accounts, each with its key."""
    validator, user, other = identities_v1.identity(30), identities_v1.identity(31), identities_v1.identity(32)
    state = chain_v1.first_state([(validator, chain_v1.STAKE)],
                                 {user.address: chain_v1.FUNDS, other.address: chain_v1.FUNDS},
                                 constants={"creations_per_block": creations, "calls_per_block": calls})
    return Ledger(chain_v1.genesis(state)), validator, user, other


def _created(user, nonce: int) -> dict:
    return chain_v1.sent(user, "originate", nonce, code=COUNTER, initial_storage={},
                         **(chain_v1.carried(user) if nonce == 0 else {}))


def _header(chain: Ledger, validator, transactions: list) -> dict:
    """A block of the next level, which leads to no state the test reads: the rules looked at here come first."""
    header = {"version": 1, "level": 1, "payload_round": 0, "timestamp": chain_v1.MOMENT + 1,
              "parent_hash": schemas.block_hash(NETWORK, chain.head).hex(), "state_root": chain_v1.NO_ROOT,
              "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
              "witness_root": schemas.witness_root(NETWORK, transactions).hex(),
              "draw_salt": "5a" * 16, "proposer": validator.address}
    return {"header": {**header, "signature": schemas.sign_header(validator, header)}, "transactions": transactions}


def test_a_block_holds_as_many_creations_and_calls_as_its_constants_allow_and_no_more(monkeypatch):
    """On a chain whose blocks hold one creation and two calls at most: a
    block of one creation and two calls is valid; one of two creations, or
    of one creation and three calls, is invalid by the rule
    `too_many_executions`, and the language runs for none of them. A call
    counts as one whatever it calls, a contract or not."""
    chain, validator, user, _ = _bounded_chain(1, 2)
    creation = _created(user, 0)
    address = keys.contract_address(NETWORK, schemas.transaction_id(NETWORK, creation))
    calls = [chain_v1.sent(user, "call", 1 + n, recipient=address, amount=0, entry="add", params={}) for n in range(3)]
    ran: list = []
    for name in ("interpret_origination", "interpret_call"):
        original = getattr(skald, name)
        monkeypatch.setattr(skald, name, lambda *given, _original=original, **named: (ran.append(1),
                                                                                      _original(*given, **named))[1])
    block = chain_v1.block(chain.state, chain.head, validator, [creation, *calls[:2]])
    ran.clear()
    answer = transition.apply(NETWORK, chain.state, block)
    assert answer["valid"] and answer["failed"] == [] and len(ran) == 3, answer
    assert answer["state"]["contracts"][address]["storage"] == {"count": 2}
    ran.clear()
    for transactions in ([creation, _created(user, 1)], [creation, *calls]):
        answer = transition.apply(NETWORK, chain.state, _header(chain, validator, transactions))
        assert answer == {"valid": False, "rule": "too_many_executions"} and ran == [], answer
    nowhere = chain_v1.address("no contract")
    elsewhere = [chain_v1.sent(user, "call", n, recipient=nowhere, amount=0, entry="add", params={},
                               **(chain_v1.carried(user) if n == 0 else {})) for n in range(3)]
    answer = transition.apply(NETWORK, chain.state, _header(chain, validator, elsewhere))
    assert answer == {"valid": False, "rule": "too_many_executions"}, answer


def test_the_proposer_leaves_what_is_beyond_the_bounds_for_the_next_block_and_goes_on():
    """The proposer of a chain whose blocks hold one creation at most, its
    mempool holding two creations of one account, then a transfer of
    another: the block takes the first creation, leaves the second, and
    takes the transfer after it. The next block takes the second
    creation."""
    chain, validator, user, other = _bounded_chain(1, 2)
    payment = chain_v1.sent(other, "transfer", 0, recipient=user.address, amount=1, **chain_v1.carried(other))
    rows = [Waiting.of(NETWORK, tx) for tx in (_created(user, 0), _created(user, 1), payment)]
    building = transition.begin(NETWORK, chain.state, validator.address)
    assert [building.offer(row.transaction(NETWORK)) for row in rows] == [
        (transition.TAKEN, None), (transition.LEFT, "too_many_executions"), (transition.TAKEN, None)]
    built = chain.build(validator.address, 0, chain_v1.MOMENT + 1, rows)
    assert [tx["kind"] for tx in built.transactions] == ["originate", "transfer"] and built.evicted == []
    block = built.signed(schemas.sign_header(validator, built.header))
    chain.append({"block": block, "certificate": chain_v1.certificate(block, [validator])}, chain_v1.MOMENT + 20)
    again = chain.build(validator.address, 0, chain_v1.MOMENT + 2, rows[1:2])
    assert [tx["nonce"] for tx in again.transactions] == [1]


def _waiting_executions(kind: str) -> tuple:
    """A chain whose blocks hold one creation and one call at most, its
    validator, and what waits in its mempool: six creations of an account,
    or six calls to no contract, then a transfer of another account."""
    validator, *users, other = [identities_v1.identity(30 + n) for n in range(8)]
    state = chain_v1.first_state([(validator, chain_v1.STAKE)],
                                 {user.address: chain_v1.FUNDS for user in (*users, other)},
                                 constants={"creations_per_block": 1, "calls_per_block": 1})
    said = ({"code": COUNTER, "initial_storage": {}} if kind == "originate" else
            {"recipient": chain_v1.address("no contract"), "amount": 0, "entry": "add", "params": {}})
    waiting = [chain_v1.sent(user, kind, 0, **said, **chain_v1.carried(user)) for user in users]
    waiting.append(chain_v1.sent(other, "transfer", 0, recipient=users[0].address, amount=1, **chain_v1.carried(other)))
    return Ledger(chain_v1.genesis(state)), validator, waiting


@pytest.mark.parametrize("kind", ["originate", "call"])
def test_the_proposer_reads_no_execution_its_block_has_no_room_for(tmp_path, monkeypatch, kind):
    """A mempool where six creations, or six calls, wait before a transfer,
    on a chain whose blocks hold one: the proposer reads the text of the
    first and of the transfer, and takes both. The five others are passed by
    the kind their row says: their text is not read from the database, and
    they wait."""
    chain, validator, waiting = _waiting_executions(kind)
    storage, read = Storage(str(tmp_path)), []
    text_of = Storage.get_from_mempool
    try:
        assert all(storage.add_to_mempool(Waiting.of(NETWORK, tx)) for tx in waiting)
        monkeypatch.setattr(Storage, "get_from_mempool",
                            lambda self, tx_hash: (read.append(tx_hash), text_of(self, tx_hash))[1])
        built = chain.build(validator.address, 0, chain_v1.MOMENT + 1, storage.waiting())
        assert built.transactions == [waiting[0], waiting[-1]] and built.evicted == []
        assert read == [schemas.transaction_id(NETWORK, tx).hex() for tx in (waiting[0], waiting[-1])]
        assert [row.kind for row in storage.waiting()] == [kind] * 6 + ["transfer"]
        assert [row.kind for row in storage.drain_mempool()] == [kind] * 6 + ["transfer"]
        assert [row.kind for row in storage.waiting_of(waiting[-1]["sender"])] == ["transfer"]
    finally:
        storage.close()


def test_a_mempool_without_the_kinds_of_its_transactions_is_read_as_it_is(tmp_path):
    """A database whose mempool has no column for the kind of a
    transaction: the node adds it, keeps the rows, and the proposer reads
    the transactions whose row does not say their kind. Its block is the
    same."""
    chain, validator, waiting = _waiting_executions("call")
    conn = sqlite3.connect(str(tmp_path / "kern.sqlite"))
    try:
        conn.execute("CREATE TABLE mempool (hash TEXT PRIMARY KEY, json TEXT NOT NULL, received_at INTEGER NOT NULL, "
                     "sender TEXT NOT NULL DEFAULT '', nonce INTEGER NOT NULL DEFAULT 0, "
                     "fee INTEGER NOT NULL DEFAULT 0, size INTEGER NOT NULL DEFAULT 0)")
        for tx in waiting:
            row = Waiting.of(NETWORK, tx)
            conn.execute("INSERT INTO mempool VALUES (?, ?, 1, ?, ?, ?, ?)",
                         (row.hash_hex, row.text(), row.sender, row.nonce, row.fee, row.size))
        conn.commit()
    finally:
        conn.close()
    storage = Storage(str(tmp_path))
    try:
        assert [row.kind for row in storage.waiting()] == [""] * 7
        built = chain.build(validator.address, 0, chain_v1.MOMENT + 1, storage.waiting())
        assert built.transactions == [waiting[0], waiting[-1]] and built.evicted == []
    finally:
        storage.close()
