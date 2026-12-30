# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a node takes in its mempool.

A node used to take any transaction that was well formed and well signed,
up to 256 for a sender and 50,000 in all. It looked neither at the nonce
nor at what the sender held: transfers signed by keys that held nothing
were stored, passed on to every peer, and tried again at every block.

A node now refuses, from a peer as from a client, what no block built on
its head could charge: a nonce that is consumed or more than 256 above the
account, a sender that cannot pay the fee, a fee under the floor when the
floor is on, a transaction of more than 131,072 bytes, a transaction signed
for another chain. What a proposer would remove is not taken in the first
place (tests/test_proposer_selection.py).

On structure version 1 the door is kern.ledger.door (section 9.5): the
schema of a transaction, its chain, its four facts (kern.ledger.verdict),
then its keys and its signature; each reason begins with the name of the
rule of section 9.16 it stands for. A sender whose key is not in the
registry carries its two keys in its first transaction, and what it sends
after waits for that one.
"""

from __future__ import annotations

import asyncio
import json
import sqlite3
import sys
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from test_proposer_selection import (
    ALICE, BAKER, BOB, CAROL, FLOOR, NETWORK, RICH, _Net, _blocks, _head_transactions, chain_of, hashes, heavy, key,
    rows, sent, tx_id,
)

import chain_v1
import identities_v1
from kern import keys, ledger, schemas, transition
from kern.bft import ConsensusMessage, Keyring, MsgKind, SlashingEvidence
from kern.consensus import BakerConfig
from kern.ledger import DROP, MAX_NONCE_AHEAD, MAX_PROPOSED_BLOCK_BYTES, TAKE, WAIT, Waiting
from kern.node import Node
from kern.rpc import build_app
from kern import state as kern_state
from kern import storage as kern_storage
from kern.storage import MAX_MEMPOOL_PER_SENDER, Storage


def chain_with(balances=None, parameters=None, nonces=None):
    return chain_of(balances, parameters, nonces)


def state_of(balances=None, parameters=None, nonces=None) -> dict:
    return chain_of(balances, parameters, nonces).state


def admission_error(tx, state):
    return ledger.door(NETWORK, state, tx)


def with_chain(tx: dict, pair: keys.Keypair, chain_id: str) -> dict:
    """The same transaction for another chain, signed again."""
    unsigned = {name: value for name, value in tx.items() if name != "signature"}
    unsigned["chain_id"] = chain_id
    return {**unsigned, "signature": schemas.sign_transaction(pair, unsigned)}


def _node(tmp_path, balances, max_txs_per_block=50, keyed=()):
    """A node of the one validator, on a chain of `balances`, whose clock
    reads the earliest moment the next block may be dated. The accounts of
    `keyed` have their key in the registry, at nonce 0."""
    chain = chain_with(balances, nonces={pair: 0 for pair in keyed})
    storage = Storage(str(tmp_path))
    baker = BakerConfig(Keyring(BAKER.address, [BAKER]), max_txs_per_block=max_txs_per_block, sign_from_level=1)
    node = Node(str(tmp_path), chain, storage, baker, rpc_port=0, p2p_port=0, peers=[], block_time=0.0,
                clock=lambda: chain.earliest())
    node.network = _Net()
    node._refresh_engine()
    return node, storage


def row_hashes(waiting) -> list:
    return [row.hash_hex for row in waiting]


# ---------------------------------------------------------------------------
# The rule
# ---------------------------------------------------------------------------

def test_the_limits_are_those_of_the_schemas():
    assert schemas.LIMITS["transaction_bytes"] == 131_072 and MAX_PROPOSED_BLOCK_BYTES == 8_388_608
    # A sender has 256 places in a mempool: a nonce further ahead could not be reached by what waits.
    assert MAX_NONCE_AHEAD == MAX_MEMPOOL_PER_SENDER == 256


def test_a_transaction_the_next_block_can_charge_is_taken():
    state = state_of({ALICE.address: 1_000}, nonces={ALICE: 4})
    assert admission_error(sent(ALICE, 4, fee=1_000), state) is None
    # What its operation will do is not looked at: it pays its fee, that is enough.
    assert admission_error(sent(ALICE, 4, fee=1_000, amount=RICH), state) is None
    assert admission_error(sent(ALICE, 4, fee=0), state) is None


def test_a_nonce_is_neither_consumed_nor_more_than_256_ahead():
    state = state_of({ALICE.address: RICH}, nonces={ALICE: 4})
    answers = {nonce: admission_error(sent(ALICE, nonce, carry=False), state)
               for nonce in (0, 3, 4, 5, 260, 261, 10**18)}
    assert [nonce for nonce, answer in answers.items() if answer is None] == [4, 5, 260]
    assert "consumed" in answers[0] and "consumed" in answers[3]
    assert "more than 256 above" in answers[261] and "more than 256 above" in answers[10**18]
    # An account that never signed is at nonce zero. Its first transaction alone carries its keys, and those after it
    # are verified with them.
    fresh = state_of({CAROL.address: RICH})

    def after_the_first(nonce: int):
        return ledger.door(NETWORK, fresh, sent(CAROL, nonce, carry=False), carried=lambda sender: CAROL.public_key)

    assert after_the_first(256) is None and "more than 256 above" in after_the_first(257)
    assert admission_error(sent(CAROL, 0, carry=True), fresh) is None
    assert admission_error(sent(CAROL, 256, carry=True), fresh).startswith("key_carried_again")


def test_the_sender_holds_the_fee():
    for held, fee, taken in ((1_000, 1_000, True), (999, 1_000, False), (0, 1, False), (0, 0, True)):
        state = state_of({ALICE.address: held})
        answer = admission_error(sent(ALICE, 0, fee=fee), state)
        assert (answer is None) is taken, (held, fee, answer)
    unknown = admission_error(sent(key(7), 0, fee=1), state_of())
    assert "cannot pay the fee" in unknown
    # A nonce that waits is refused too when the sender cannot pay for it.
    assert admission_error(sent(key(7), 3, fee=1, carry=True), state_of()) is not None


def test_a_transaction_is_131072_bytes_at_most():
    state = state_of()
    assert admission_error(heavy(ALICE, 0, 131_072), state) is None
    refused = admission_error(heavy(ALICE, 0, 131_073), state)
    assert refused.startswith("too_long") and "131073 bytes" in refused


def test_a_transaction_is_signed_for_this_chain():
    state = state_of()
    here = sent(ALICE, 0)
    elsewhere = with_chain(sent(ALICE, 0), ALICE, "another-chain")
    nowhere = {name: value for name, value in here.items() if name != "chain_id"}
    assert admission_error(here, state) is None
    assert admission_error(elsewhere, state).startswith("wrong_chain")
    assert admission_error(nowhere, state).startswith("missing_field")
    # The signature binds the network too: the same transaction, signed on another network, is refused.
    other = identities_v1.identity(10, bytes(range(0x50, 0x70)))
    assert other.address != ALICE.address and admission_error(sent(other, 0), state) is not None


def _at_size(fee: int, size: int) -> dict:
    """A transfer of Alice that pays `fee` and is `size` bytes long. Each
    signature is drawn at random, and its length with it: it is signed
    again until it has that length."""
    for _ in range(200):
        tx = sent(ALICE, 0, fee=fee)
        if schemas.transaction_size(tx) == size:
            return tx
    raise AssertionError(f"no transfer of {size} bytes")


def test_with_the_floor_on_the_fee_is_at_the_floor_or_above():
    state = state_of(parameters=FLOOR)
    parameters = state["parameters"]

    def floor(tx):
        return parameters["fee_floor_base"] + parameters["fee_floor_per_byte"] * schemas.transaction_size(tx)
    tx = sent(ALICE, 0, fee=1)
    while floor(tx) != tx["fee"]:
        tx = sent(ALICE, 0, fee=floor(tx))
    size, fee = schemas.transaction_size(tx), tx["fee"]
    below = _at_size(fee - 1, size)
    assert floor(below) == fee
    assert admission_error(tx, state) is None
    assert "below the floor" in admission_error(below, state)
    # The same transfer on a state where the floor is off, or set and not switched on.
    for chosen in (None, {**FLOOR, "fee_floor_enabled": False}):
        assert admission_error(below, state_of(parameters=chosen)) is None


VERDICTS = [
    # nonce, fee, size, held, account nonce -> verdict, a word of the reason
    (4, 10, 300, 10, 4, TAKE, ""),
    (5, 10, 300, 10, 4, WAIT, "ahead"),
    (260, 10, 300, 10, 4, WAIT, "ahead"),
    (261, 10, 300, 10, 4, DROP, "more than 256 above"),
    (3, 10, 300, 10, 4, DROP, "consumed"),
    (4, 11, 300, 10, 4, DROP, "cannot pay"),
    (5, 11, 300, 10, 4, DROP, "cannot pay"),            # it waits for nothing: its sender cannot pay for it
    (3, 11, 300, 10, 4, DROP, "consumed"),
    (4, 10, 131_072, 10, 4, TAKE, ""),
    (4, 10, 131_073, 10, 4, DROP, "bytes at most"),
    (0, 0, 300, 0, 0, TAKE, ""),
]


def _facts_state(held=0, at=0, parameters=None):
    return {"parameters": parameters or {"fee_floor_enabled": False}, "treasury_address": "the treasury",
            "balances": {"someone": held}, "nonces": {"someone": at}}


@pytest.mark.parametrize("nonce, fee, size, held, at, verdict, word", VERDICTS)
def test_the_three_verdicts(nonce, fee, size, held, at, verdict, word):
    got, why = ledger.verdict(_facts_state(held, at), "someone", nonce, fee, size)
    assert got == verdict and word in why and (why == "") is (verdict == TAKE)


def test_the_floor_counts_the_bytes_of_the_transaction():
    state = _facts_state(RICH, 0, FLOOR)
    assert ledger.verdict(state, "someone", 0, 700, 300)[0] == TAKE          # 100 + 2 x 300
    assert ledger.verdict(state, "someone", 0, 699, 300)[0] == DROP
    assert ledger.verdict(state, "someone", 0, 700, 301)[0] == DROP
    assert ledger.verdict(_facts_state(RICH, 0), "someone", 0, 699, 300)[0] == TAKE


def test_a_proposer_fills_what_the_state_allows_and_never_more_than_a_frame_carries():
    def room(**chosen):
        state = state_of(parameters=chosen)
        return transition.begin(NETWORK, state, BAKER.address).room

    assert room() == 1_048_576                                                       # the default of the tests
    assert room(fee_floor_enabled=True, max_block_bytes=131_072) == 131_072
    assert room(fee_floor_enabled=True, max_block_bytes=8_388_607) == 8_388_607
    assert room(fee_floor_enabled=True, max_block_bytes=8_388_608) == 8_388_608
    assert room(fee_floor_enabled=False, max_block_bytes=131_072) == 131_072         # the floor off, the bound kept
    # A genesis cannot say more than a frame carries, nor less than a transaction: its schema refuses it.
    for bad in (2**40, 8_388_609, 0, 131_071):
        genesis = chain_v1.genesis(state_of(parameters={"max_block_bytes": bad}))
        with pytest.raises(ledger.GenesisRefused, match="max_block_bytes"):
            ledger.read_genesis(keys.canonical_json(genesis))


# ---------------------------------------------------------------------------
# From a peer
# ---------------------------------------------------------------------------

def gossip(node, *transactions):
    async def go():
        for tx in transactions:
            await node._on_tx_msg(tx)
        await asyncio.sleep(0)                # let the relay run
    asyncio.run(go())


def test_transfers_signed_by_keys_that_hold_nothing_are_neither_kept_nor_passed_on(tmp_path):
    """The measured case: they used to be stored, sent to every peer, and
    tried at every block."""
    node, storage = _node(tmp_path, {ALICE.address: RICH})
    junk = [sent(key(n // 20), n % 20, carry=True) for n in range(60)]
    honest = sent(ALICE, 0, amount=25)
    gossip(node, *junk, honest)
    assert row_hashes(storage.drain_mempool()) == [tx_id(honest)]
    assert node.network.sent == [honest]
    _blocks(node, 1)
    assert hashes(_head_transactions(node, storage)) == [tx_id(honest)] and storage.mempool_size() == 0
    storage.close()


REFUSED = {
    "a nonce that is consumed": lambda: sent(CAROL, 1),
    "a nonce more than 256 above the account": lambda: sent(CAROL, 259),
    "a sender that cannot pay the fee": lambda: sent(BOB, 0, fee=1_000, recipient=ALICE.address),
    "more than 131,072 bytes": lambda: heavy(ALICE, 0, 131_073),
}


def _refusing_node(tmp_path):
    """Carol has sent two transactions: her key is in the registry."""
    node, storage = _node(tmp_path, {ALICE.address: RICH, BOB.address: 999, CAROL.address: RICH}, keyed=[CAROL])
    node.chain.state["nonces"][CAROL.address] = 2
    return node, storage


@pytest.mark.parametrize("what", list(REFUSED))
def test_what_a_node_refuses_from_a_peer_is_neither_kept_nor_passed_on(tmp_path, what):
    node, storage = _refusing_node(tmp_path)
    gossip(node, REFUSED[what]())
    assert storage.mempool_size() == 0 and node.network.sent == []
    storage.close()


def test_a_transaction_refused_today_is_taken_when_it_comes_again_and_can_be_charged(tmp_path):
    node, storage = _node(tmp_path, {ALICE.address: RICH})
    tx = sent(BOB, 0, fee=1_000, recipient=CAROL.address)
    gossip(node, tx)
    assert storage.mempool_size() == 0                 # Bob holds nothing yet
    node.chain.state["balances"][BOB.address] = 5_000
    gossip(node, tx, tx)
    assert row_hashes(storage.drain_mempool()) == [tx_id(tx)]
    assert node.network.sent == [tx]                   # passed on once
    storage.close()


def test_a_transaction_a_proposer_evicted_is_taken_when_a_peer_brings_it_again(tmp_path):
    """What a block that is built evicts leaves the mempool, and the node
    forgets that it saw it, as it forgets what leaves for any other reason:
    the day its sender can pay, a peer can bring it again."""
    node, storage = _node(tmp_path, {ALICE.address: RICH, BOB.address: 5_000})
    tx = sent(BOB, 0, fee=1_000, recipient=CAROL.address)
    gossip(node, tx)
    assert row_hashes(storage.waiting()) == [tx_id(tx)] and tx_id(tx) in node._seen_txs
    node.chain.state["balances"][BOB.address] = 0            # it can no longer pay: the block evicts it
    _blocks(node, 1)
    assert _head_transactions(node, storage) == [] and storage.mempool_size() == 0
    assert tx_id(tx) not in node._seen_txs
    node.chain.state["balances"][BOB.address] = 5_000
    gossip(node, tx)
    assert row_hashes(storage.waiting()) == [tx_id(tx)]
    storage.close()


def test_what_waits_for_its_nonce_is_taken_and_passed_on(tmp_path):
    node, storage = _node(tmp_path, {ALICE.address: RICH}, keyed=[ALICE])
    later = [sent(ALICE, n, carry=False) for n in (2, 1)]
    gossip(node, *later)
    assert storage.mempool_size() == 2 and len(node.network.sent) == 2
    _blocks(node, 1)
    assert _head_transactions(node, storage) == [] and storage.mempool_size() == 2
    gossip(node, sent(ALICE, 0, carry=False))
    _blocks(node, 3)
    assert node.chain.state["nonces"][ALICE.address] == 3 and storage.mempool_size() == 0
    storage.close()


# ---------------------------------------------------------------------------
# From a client
# ---------------------------------------------------------------------------

def post(node, tx: dict):
    async def go():
        client = TestClient(TestServer(build_app(node)))
        await client.start_server()
        try:
            response = await client.post("/chain/inject_transaction", data=keys.canonical_json(tx))
            answer = await response.json()
            await asyncio.sleep(0)
            return response.status, answer
        finally:
            await client.close()
    return asyncio.run(go())


def test_a_client_is_told_why_its_transaction_is_not_taken(tmp_path):
    node, storage = _refusing_node(tmp_path)
    words = {"a nonce that is consumed": "consumed", "a nonce more than 256 above the account": "more than 256 above",
             "a sender that cannot pay the fee": "cannot pay the fee", "more than 131,072 bytes": "too_long"}
    for what, build in REFUSED.items():
        status, answer = post(node, build())
        assert status == 400 and words[what] in answer["error"], (what, answer)
    good = sent(ALICE, 0)
    damaged = {**good, "signature": sent(ALICE, 0, amount=2)["signature"]}
    status, answer = post(node, damaged)
    assert status == 400 and answer["error"].startswith("wrong_signature")
    assert storage.mempool_size() == 0 and node.network.sent == []
    storage.close()


def test_a_client_whose_transaction_is_taken_gets_its_identifier(tmp_path):
    node, storage = _node(tmp_path, {ALICE.address: RICH})
    tx = sent(ALICE, 0, amount=25)
    assert post(node, tx) == (200, {"hash": tx_id(tx)})
    assert row_hashes(storage.drain_mempool()) == [tx_id(tx)] and node.network.sent == [tx]
    storage.close()


def test_a_full_mempool_is_a_reason_to_come_back_later(tmp_path):
    node, storage = _node(tmp_path, {ALICE.address: RICH, CAROL.address: RICH})
    storage.max_mempool_size = 1
    assert post(node, sent(ALICE, 0))[0] == 200
    status, answer = post(node, sent(CAROL, 0))
    assert status == 429 and answer["error"].startswith("mempool full")
    storage.close()


# ---------------------------------------------------------------------------
# The rows of the mempool
# ---------------------------------------------------------------------------

def _counting_receive(monkeypatch, decoded: list):
    real = schemas.receive

    def counting(name, data, network_id):
        answer = real(name, data, network_id)
        decoded.append(answer["sender"])
        return answer
    monkeypatch.setattr(schemas, "receive", counting)


def test_a_row_carries_the_four_facts_and_gives_its_transaction_when_asked(tmp_path, monkeypatch):
    storage = Storage(str(tmp_path))
    txs = [sent(ALICE, 5, fee=1_234), heavy(CAROL, 2, 5_000, fee=99)]
    for tx in txs:
        assert storage.add_to_mempool(Waiting.of(NETWORK, tx))
    decoded: list = []
    _counting_receive(monkeypatch, decoded)
    waiting = list(storage.waiting())
    assert [(r.hash_hex, r.sender, r.nonce, r.fee, r.size) for r in waiting] == [
        (tx_id(tx), tx["sender"], tx["nonce"], tx["fee"], schemas.transaction_size(tx)) for tx in txs]
    assert decoded == []                               # nothing was decoded to describe them
    assert [r.transaction(NETWORK) for r in waiting] == txs and len(decoded) == 2
    storage.remove_from_mempool([tx_id(txs[0])])
    assert waiting[0].transaction(NETWORK) is None and storage.get_from_mempool("no such hash") is None
    of = Waiting.of(NETWORK, txs[1])
    assert (of.hash_hex, of.sender, of.nonce, of.fee, of.size) == (
        tx_id(txs[1]), CAROL.address, 2, 99, 5_000) and of.transaction(NETWORK) == txs[1]
    storage.close()


def _unsigned(pair, nonce):
    """A transfer as a row holds it: the mempool reads no signature."""
    tx = chain_v1.sent(pair, "transfer", nonce, recipient=BOB.address, amount=1)
    return {**tx, "signature": chain_v1.UNSIGNED}


def test_the_mempool_is_read_in_the_order_of_arrival_a_page_at_a_time(tmp_path, monkeypatch):
    import kern.storage as storage_mod

    storage = Storage(str(tmp_path))
    clock = [1_794_000_000]
    monkeypatch.setattr(storage_mod.time, "time", lambda: clock[0])
    txs = [_unsigned(key(n), 0) for n in range(23)]
    for n, tx in enumerate(txs):
        clock[0] += n % 3 == 0                         # several arrive within the same second
        assert storage.add_to_mempool(Waiting.of(NETWORK, tx))
    for page in (1, 2, 5, 22, 23, 24, 2_000):
        assert row_hashes(storage.waiting(page=page)) == hashes(txs), page
    assert row_hashes(storage.drain_mempool(max_n=7)) == hashes(txs[:7])
    # A proposer that has enough stops reading: the rows that follow are not fetched.
    statements = []
    storage.conn.set_trace_callback(statements.append)
    reader = storage.waiting(page=5)
    assert [next(reader).hash_hex for _ in range(5)] == hashes(txs[:5])
    reader.close()
    storage.conn.set_trace_callback(None)
    assert len(statements) == 1
    storage.close()


def test_a_proposer_decodes_only_what_its_block_takes(tmp_path, monkeypatch):
    """Two hundred transactions that wait for their nonce and three that
    can be charged: three are decoded."""
    node, storage = _node(tmp_path, {ALICE.address: RICH, CAROL.address: RICH}, keyed=[CAROL])
    for n in range(1, 201):
        assert storage.add_to_mempool(Waiting.of(NETWORK, _unsigned(CAROL, n)))
    ready = [sent(ALICE, n) for n in range(3)]
    for tx in ready:
        assert storage.add_to_mempool(Waiting.of(NETWORK, tx))
    decoded: list = []
    _counting_receive(monkeypatch, decoded)
    block_and_evicted = []

    async def go():
        node._refresh_engine()
        await node._sync_engine_round()
        await node._propose()
        block_and_evicted.append(len(decoded))
        await node._try_finalize()
    asyncio.run(go())
    monkeypatch.undo()
    assert block_and_evicted == [3] and set(decoded[:3]) == {ALICE.address}
    assert hashes(_head_transactions(node, storage)) == hashes(ready) and storage.mempool_size() == 200
    storage.close()


@pytest.mark.parametrize("text", ["not json", "[1, 2]", '{"kind": "transfer"}', "[" * 100_000 + "]" * 100_000],
                         ids=["not JSON", "not an object", "not a transaction", "nested without end"])
def test_a_row_that_can_no_longer_be_read_gives_no_transaction_and_leaves_with_the_next_block(tmp_path, text):
    node, storage = _node(tmp_path, {ALICE.address: RICH})
    honest = sent(ALICE, 0, amount=25)
    storage.conn.execute("INSERT INTO mempool(hash, json, received_at, sender, nonce, fee, size) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?)", ("damaged", text, 1, ALICE.address, 0, 1_000, 300))
    assert storage.add_to_mempool(Waiting.of(NETWORK, honest))
    first = next(storage.waiting())
    assert first.hash_hex == "damaged" and first.transaction(NETWORK) is None
    _blocks(node, 1)
    assert hashes(_head_transactions(node, storage)) == [tx_id(honest)] and storage.mempool_size() == 0
    storage.close()


@pytest.mark.parametrize("number", [0, 1], ids=["without a format number", "of format 1"])
@pytest.mark.parametrize("columns", ["hash TEXT PRIMARY KEY, json TEXT NOT NULL, received_at INTEGER NOT NULL",
                                     "hash TEXT PRIMARY KEY, json TEXT NOT NULL, received_at INTEGER NOT NULL, "
                                     "sender TEXT NOT NULL DEFAULT ''"],
                         ids=["the first form of the table", "the form with the sender"])
def test_a_mempool_written_by_an_older_node_is_refused_at_start_and_left_as_it_is(tmp_path, columns, number):
    """A node of an earlier version wrote a database of its own format: its
    blocks, and a mempool in one of its two earlier forms, holding
    transactions of before structure version 1, which no node of this
    version reads (docs/api-stability.md, section 9.9). The database holds a
    block and another format number than 2, or none: it is refused when it
    is opened, with the words of the refusal of another format, and nothing
    is written in it (section 3.4)."""
    conn = sqlite3.connect(tmp_path / "kern.sqlite")
    conn.execute("CREATE TABLE blocks (level INTEGER PRIMARY KEY, hash TEXT NOT NULL UNIQUE, json TEXT NOT NULL)")
    conn.execute("INSERT INTO blocks VALUES (0, ?, ?)", ("0" * 64, '{"header": {"level": 0}, "transactions": []}'))
    conn.execute(f"CREATE TABLE mempool ({columns})")
    with_sender = "sender" in columns
    for at in range(3):
        row = (f"{at:064x}", json.dumps({"kind": "transfer", "nonce": at, "sender_pubkey": "edpk"}),
               1_794_000_000 + at) + (("kn1",) if with_sender else ())
        conn.execute(f"INSERT INTO mempool VALUES ({', '.join('?' for _ in row)})", row)
    conn.execute(f"PRAGMA user_version = {number}")
    conn.commit()
    conn.close()
    before = (tmp_path / "kern.sqlite").read_bytes()

    for _ in range(2):                                 # refused each time, and changed by none
        with pytest.raises(RuntimeError) as refusal:
            Storage(str(tmp_path))
        assert type(refusal.value) is kern_storage.Refusal
        assert str(refusal.value) == kern_storage.other_format(number)
        assert "an earlier version of the node wrote it" in str(refusal.value)
        assert (tmp_path / "kern.sqlite").read_bytes() == before


def test_a_node_puts_in_a_block_the_number_of_transactions_its_operator_set(tmp_path):
    node, storage = _node(tmp_path, {ALICE.address: RICH}, max_txs_per_block=50)
    for nonce in range(60):
        assert storage.add_to_mempool(Waiting.of(NETWORK, sent(ALICE, nonce)))
    _blocks(node, 1)
    assert len(_head_transactions(node, storage)) == 50 and storage.mempool_size() == 10
    _blocks(node, 1)
    assert len(_head_transactions(node, storage)) == 10 and storage.mempool_size() == 0
    storage.close()


def test_thousands_of_transactions_are_removed_from_the_mempool_at_once(tmp_path):
    storage = Storage(str(tmp_path))
    txs = [_unsigned(key(n // 250), n % 250) for n in range(1_201)]
    for tx in txs:
        assert storage.add_to_mempool(Waiting.of(NETWORK, tx))
    storage.remove_from_mempool(hashes(txs[:1_200]) + ["no such hash"])
    assert row_hashes(storage.drain_mempool()) == [tx_id(txs[-1])]
    storage.remove_from_mempool([])
    assert storage.mempool_size() == 1
    storage.close()


def test_a_nonce_or_a_fee_no_row_can_hold_is_not_taken(tmp_path):
    storage = Storage(str(tmp_path))
    top = 2**63 - 1

    def row(nonce, fee):
        return Waiting(f"{nonce:x}{fee:x}", ALICE.address, nonce, fee, 300, "transfer", lambda: None)
    assert storage.add_to_mempool(Waiting.of(NETWORK, {**_unsigned(ALICE, 0), "nonce": top, "fee": top})) is True
    assert storage.add_to_mempool(row(top + 1, 1)) is False
    assert storage.add_to_mempool(row(1, top + 1)) is False
    assert [(r.nonce, r.fee) for r in storage.waiting()] == [(top, top)]
    # Such a transaction is not of its schema: the door refuses it before any row is written.
    for changed in ({"nonce": top + 1}, {"fee": top + 1}):
        assert admission_error({**sent(ALICE, 0), **changed}, state_of()).startswith("out_of_range")
    storage.close()


# ---------------------------------------------------------------------------
# The reports a validator files itself
# ---------------------------------------------------------------------------

def _validator_node(tmp_path, liquid: int):
    """A node of one of four validators, which holds `liquid` outside its stake."""
    pairs = [identities_v1.identity(160 + n) for n in range(4)]
    me = pairs[0]
    state = chain_v1.first_state([(pair, chain_v1.STAKE) for pair in pairs], {me.address: liquid} if liquid else {},
                                 {"fee_floor_enabled": False})
    from kern.ledger import Ledger
    chain = Ledger(chain_v1.genesis(state))
    storage = Storage(str(tmp_path))
    node = Node(str(tmp_path), chain, storage, BakerConfig(Keyring(me.address, [me]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: chain.earliest())
    return node, storage, pairs


def _vote(pair, block_hash, level):
    message = ConsensusMessage(kind=MsgKind.ENDORSE, level=level, round=0, block_hash=block_hash,
                               validator=pair.address)
    message.sign(pair)
    return message


def _two_votes(node, offender, level=1):
    async def feed():
        await node._ingest_consensus(_vote(offender, "aa" * 48, level), from_wire=True)
        await node._ingest_consensus(_vote(offender, "bb" * 48, level), from_wire=True)
    asyncio.run(feed())


def _filed(storage):
    return [row.transaction(NETWORK) for row in storage.drain_mempool()]


def test_the_node_takes_the_conflicting_vote_and_files_a_report_in_its_mempool(tmp_path):
    """Two votes of one validator for two blocks at one level and round,
    received from peers: the node takes both, the second one as the first
    that conflicts with the first, since its key of what it has seen holds
    the block hash, and files in its own mempool one report of them,
    signed by its validator (docs/api-stability.md, section 9.5,
    `slash_consensus_equivocation`)."""
    node, storage, pairs = _validator_node(tmp_path, liquid=10_000)
    me, evil = pairs[0], pairs[3]
    _two_votes(node, evil)
    filed = _filed(storage)
    assert len(filed) == 1
    report = filed[0]
    assert report["kind"] == "slash_consensus_equivocation" and report["sender"] == me.address
    assert {report["params"][name]["validator"] for name in ("msg_a", "msg_b")} == {evil.address}
    assert {report["params"][name]["block_hash"] for name in ("msg_a", "msg_b")} == {"aa" * 48, "bb" * 48}
    assert schemas.verify_transaction(NETWORK, report, me.public_key)
    storage.close()


def test_the_next_nonce_of_a_sender_is_the_first_that_nothing_waiting_has_taken(tmp_path):
    storage = Storage(str(tmp_path))
    assert storage.next_free_nonce(ALICE.address, 0) == 0 and storage.next_free_nonce(ALICE.address, 7) == 7
    for nonce in (0, 1, 2, 4, 9):
        assert storage.add_to_mempool(Waiting.of(NETWORK, _unsigned(ALICE, nonce)))
    assert storage.add_to_mempool(Waiting.of(NETWORK, _unsigned(CAROL, 3)))        # another sender
    free = [storage.next_free_nonce(ALICE.address, at) for at in (0, 1, 2, 3, 4, 5, 9, 10)]
    assert free == [3, 3, 3, 3, 5, 5, 10, 10]
    assert storage.next_free_nonce(CAROL.address, 3) == 4
    storage.close()


def test_a_report_takes_the_first_nonce_that_is_free(tmp_path):
    """The node used to count the nonces it had handed out. A report that
    left the mempool without being charged left its nonce behind, and every
    later report waited for it for ever."""
    node, storage, pairs = _validator_node(tmp_path, liquid=10_000)
    _two_votes(node, pairs[2])
    first, = _filed(storage)
    assert first["nonce"] == 0 and first["kind"] == "slash_consensus_equivocation"
    storage.remove_from_mempool([tx_id(first)])                   # as a proposer removes what cannot be charged
    _two_votes(node, pairs[3])
    second, = _filed(storage)
    assert second["nonce"] == 0 and tx_id(second) != tx_id(first)
    # And one more while the second still waits: the nonce after it.
    _two_votes(node, pairs[1])
    assert sorted(tx["nonce"] for tx in _filed(storage)) == [0, 1]
    storage.close()


def test_a_validator_that_cannot_pay_for_a_report_keeps_its_evidence_until_it_can(tmp_path):
    """Filed at once, the report would wait in a mempool no block could
    take it from, and its nonce would hold back every later one."""
    node, storage, pairs = _validator_node(tmp_path, liquid=999)
    me = pairs[0]
    _two_votes(node, pairs[2])
    assert storage.mempool_size() == 0 and len(node.bft.pending_evidence) == 1
    # It can pay for one: the first report is filed, the second waits in the engine.
    node.chain.state["balances"][me.address] = 1_999
    _two_votes(node, pairs[3])
    assert [tx["nonce"] for tx in _filed(storage)] == [0] and len(node.bft.pending_evidence) == 1
    assert storage.waiting_fees(me.address) == 1_000 and storage.waiting_fees(pairs[1].address) == 0
    node.chain.state["balances"][me.address] = 2_000
    node._submit_evidence()
    filed = _filed(storage)
    assert sorted(tx["nonce"] for tx in filed) == [0, 1] and node.bft.pending_evidence == []
    state = node.chain.state
    assert all(tx["fee"] == 1_000 and tx["sender"] == me.address and ledger.door(NETWORK, state, tx) is None
               for tx in filed)
    offenders = {tx["params"]["msg_a"]["validator"] for tx in filed}
    assert offenders == {pairs[2].address, pairs[3].address}
    node._submit_evidence()                                       # nothing left to file
    assert storage.mempool_size() == 2
    storage.close()


def test_reports_that_wait_in_the_engine_are_filed_together_when_all_can_be_paid(tmp_path):
    node, storage, pairs = _validator_node(tmp_path, liquid=0)
    _two_votes(node, pairs[2])
    _two_votes(node, pairs[3])
    assert storage.mempool_size() == 0 and len(node.bft.pending_evidence) == 2
    node.chain.state["balances"][pairs[0].address] = 1_999        # what pays for one, and two are waiting
    node._submit_evidence()
    assert storage.mempool_size() == 0 and len(node.bft.pending_evidence) == 2
    node.chain.state["balances"][pairs[0].address] = 2_000
    node._submit_evidence()
    assert sorted(tx["nonce"] for tx in _filed(storage)) == [0, 1] and node.bft.pending_evidence == []
    storage.close()


QUEUE = kern_state.LIMITS["pending_slashes_per_validator"]


def _waiting_slashes(node, offender, count):
    """`count` slashes of `offender` wait in the state of the node."""
    node.chain.state["pending_slashes"] = [
        {"validator": offender.address, "offence": 0, "reporter": offender.address, "due": 10_000}] * count


def _evidence(offender, count, level=1):
    """What an engine keeps of a validator that voted twice at `count` rounds of a level."""
    votes = [[ConsensusMessage(kind=MsgKind.ENDORSE, level=level, round=number, block_hash=block * 48,
                               validator=offender.address) for block in ("aa", "bb")] for number in range(count)]
    for vote in (vote for pair in votes for vote in pair):
        vote.sign(offender)
    return [SlashingEvidence(offender=offender.address, msg_a=one, msg_b=two) for one, two in votes]


def test_no_report_is_filed_against_a_validator_that_has_no_place_left_for_a_slash(tmp_path):
    """The chain takes such a report and it fails, `pending_full`: the
    honest validator would pay for nothing, once for each offence. The
    evidence waits in the engine, and holds back no report of another."""
    node, storage, pairs = _validator_node(tmp_path, liquid=1_000)               # it can pay for one report
    _waiting_slashes(node, pairs[2], QUEUE)
    _two_votes(node, pairs[2])
    assert storage.mempool_size() == 0 and [ev.offender for ev in node.bft.pending_evidence] == [pairs[2].address]
    _two_votes(node, pairs[3])
    assert [tx["params"]["msg_a"]["validator"] for tx in _filed(storage)] == [pairs[3].address]
    assert [ev.offender for ev in node.bft.pending_evidence] == [pairs[2].address]
    # A slash has bitten: there is a place, and the report is filed once it can be paid.
    _waiting_slashes(node, pairs[2], QUEUE - 1)
    node.chain.state["balances"][pairs[0].address] = 2_000
    node._submit_evidence()
    assert [tx["params"]["msg_a"]["validator"] for tx in _filed(storage)] == [pairs[3].address, pairs[2].address]
    assert node.bft.pending_evidence == []
    storage.close()


def test_the_reports_of_the_validator_that_wait_here_count_among_the_places(tmp_path):
    node, storage, pairs = _validator_node(tmp_path, liquid=100_000)
    _waiting_slashes(node, pairs[2], QUEUE - 3)
    node.bft.pending_evidence = _evidence(pairs[2], 2)
    node._submit_evidence()
    assert storage.mempool_size() == 2 and node.bft.pending_evidence == []
    node.bft.pending_evidence = _evidence(pairs[2], 5)[2:]
    node._submit_evidence()
    assert [tx["params"]["msg_a"]["round"] for tx in _filed(storage)] == [0, 1, 2]
    assert [ev.msg_a.round for ev in node.bft.pending_evidence] == [3, 4]
    # The chain has slashed two of them, on the report of another: these take their places in the state, not twice.
    votes = [tx["params"]["msg_a"] for tx in _filed(storage)][:2]
    node.chain.state["consensus_slashes"] = [
        {name: vote[name] for name in ("validator", "kind", "level", "round")} for vote in votes]
    _waiting_slashes(node, pairs[2], QUEUE - 3)
    node._submit_evidence()
    assert [tx["params"]["msg_a"]["round"] for tx in _filed(storage)] == [0, 1, 2, 3, 4]
    assert node.bft.pending_evidence == []
    storage.close()


def test_the_report_of_another_validator_takes_no_place_before_its_block(tmp_path):
    """It may never enter one: the places are those of the state, and of
    the reports of this validator."""
    node, storage, pairs = _validator_node(tmp_path, liquid=100_000)
    _waiting_slashes(node, pairs[2], QUEUE - 1)
    [evidence] = _evidence(pairs[2], 1)
    storage.add_to_mempool(Waiting.of(NETWORK, {
        **node._report(evidence.msg_a, evidence.msg_b, 0), "sender": pairs[1].address,
        "signature": evidence.msg_a.signature}))
    node.bft.pending_evidence = [evidence]
    node._submit_evidence()
    assert [tx["sender"] for tx in _filed(storage)] == [pairs[1].address, pairs[0].address]
    storage.close()


def test_a_report_that_waits_is_read_once_however_many_votes_come(tmp_path, monkeypatch):
    """While evidence waits, each vote received looks at the places again."""
    node, storage, pairs = _validator_node(tmp_path, liquid=100_000)
    _waiting_slashes(node, pairs[2], QUEUE - 3)
    node.bft.pending_evidence = _evidence(pairs[2], 5)
    node._submit_evidence()
    assert storage.mempool_size() == 3 and len(node.bft.pending_evidence) == 2
    read, text = [], storage.get_from_mempool
    monkeypatch.setattr(storage, "get_from_mempool", lambda tx_hash: read.append(tx_hash) or text(tx_hash))
    for _ in range(4):
        node._submit_evidence()
    assert len(read) == len(set(read)) == 3 and len(node.bft.pending_evidence) == 2
    storage.close()


def test_the_evidence_that_waits_for_a_place_is_bounded_and_ends_with_its_window(tmp_path):
    """The latest of each validator, as many as it has places: a report of
    an older one would be the first that comes too late."""
    node, storage, pairs = _validator_node(tmp_path, liquid=100_000)
    _waiting_slashes(node, pairs[3], QUEUE)
    node.chain.state["pending_slashes"] = node.chain.state["pending_slashes"] + [
        {**slash, "validator": pairs[2].address} for slash in node.chain.state["pending_slashes"]]
    node.bft.pending_evidence = _evidence(pairs[3], 2) + _evidence(pairs[2], QUEUE + 6)
    node._submit_evidence()
    assert storage.mempool_size() == 0
    assert [ev.offender for ev in node.bft.pending_evidence[:2]] == [pairs[3].address] * 2     # a bound for each
    assert [ev.msg_a.round for ev in node.bft.pending_evidence[2:]] == list(range(6, QUEUE + 6))
    last = 1 + node.chain.state["constants"]["report_window_blocks"]             # the last block that takes them
    node.chain.state["level"] = last - 1
    node._submit_evidence()
    assert len(node.bft.pending_evidence) == QUEUE + 2
    node.chain.state["level"] = last
    node._submit_evidence()
    assert node.bft.pending_evidence == [] and storage.mempool_size() == 0
    storage.close()
