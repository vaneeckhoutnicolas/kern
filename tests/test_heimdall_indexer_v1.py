# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Heimdall reads the blocks of structure version 1 as the node serves them.

For a level, the interface of a node (kern/rpc.py) answers the final block
it holds, its hash, `hash`, and the identifier of each of its transactions,
`transaction_ids`, in their order (docs/api-stability.md, sections 9.5 and
9.7); for level 0, the genesis and the hash of the block of level 0
(section 9.15). The indexer writes a block and its transactions under those
values, and no others:

- each transaction under the identifier the node gives it, at its place in
  its block. An answer that gives none for a transaction, two equal ones,
  or one that is not a hash is no answer of structure version 1: the
  indexer says so, and writes nothing of it;
- nothing is written over what is written: a level and a transaction are
  inserted once, and two transactions of one block are two rows;
- the kinds of the table of kinds of kern/schemas.py, and those alone;
- a block whose parent is not the block the index holds one level below,
  or whose certificate is not that of its hash, is refused as well.

An index holds one network: the indexer notes the identifier the node gives
in its health, and refuses a node of another network. A database of
another format is refused before anything is read from it.

The chains are built by the helpers of the tests, with the code of the node
(tests/chain_v1.py, tests/node_v1.py), stored as a node stores them, and
served by the interface of a node in this process."""

from __future__ import annotations

import ast
import asyncio
import logging
import re
import sqlite3
import sys
import types
from pathlib import Path
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx
import pytest
from aiohttp.test_utils import TestServer

import chain_v1
import identities_v1
import node_v1
from kern import keys, schemas
from kern import state as kern_state
from kern.ledger import Ledger
from kern.node import Node, load_chain
from kern.rpc import build_app
from kern.storage import Storage
from kern_explorer import indexer as indexer_module
from kern_explorer.client import KernRpcClient, KernRpcError
from kern_explorer.db import (INDEX_FORMAT, AnotherIndex, get_block, get_meta, init_schema, latest_indexed_level,
                              open_db, txs_in_block)
from kern_explorer.indexer import AnotherNetwork, Indexer, InvalidAnswer

ROOT = Path(__file__).resolve().parent.parent
NETWORK = identities_v1.NETWORK
OTHER_NETWORK = bytes(range(0x10, 0x30))
LATER = chain_v1.MOMENT + 10**6
NOTHING = "00" * keys.HASH_BYTES                # the hash of nothing that exists
COUNTER = "contract Counter { storage { n: int, } entry bump() { n = n + 1; } }"


def every_kind(state: dict, sender: keys.Keypair, other: keys.Keypair, newer: keys.Keypair,
               network_id: bytes = NETWORK) -> list:
    """One transaction of each of the fifteen kinds of section 9.5, sent by
    `sender` at the next nonces of its account on `state`, signed. A block
    takes all of them: some of their operations fail, and their
    transactions stay in the block, which they pay their fee to. The
    rotation of the key of `sender` to the key of `newer` comes last."""
    nonce = state["nonces"].get(sender.address, 0)
    made: list = []

    def add(kind: str, **fields: Any) -> dict:
        tx = chain_v1.sent(sender, kind, nonce + len(made), **fields)
        made.append(tx)
        return tx

    add("transfer", recipient=node_v1.RECIPIENT, amount=node_v1.AMOUNT)
    origination = add("originate", code=COUNTER, initial_storage={"n": 0})
    contract = keys.contract_address(network_id, schemas.transaction_id(network_id, origination))
    add("call", recipient=contract, amount=0, entry="bump", params={})
    proposal = add("governance_propose", params={
        "track": "protocol", "payload": {"params": {"target_block_time_ms": 2_000}}, "salt": 7})
    add("governance_vote", params={"track": "protocol", "proposal_id": schemas.proposal_id(network_id, proposal).hex(),
                                   "vote": "yes"})
    add("release_payment", params={"proposal_id": NOTHING})
    add("cancel_payment", params={"proposal_id": NOTHING})
    add("slash_equivocation", params={"proposal_id": NOTHING, "equivocator": other.address})
    vote = chain_v1.vote(other, "endorse", state["level"], 0, NOTHING)
    add("slash_consensus_equivocation", params={"msg_a": vote, "msg_b": vote})
    add("delegate_stake", amount=1_000, params={"validator": other.address})
    add("undelegate_stake")
    attestation = add("attest", amount=1_000, params={"schema_id": "kyc.over_18_v1", "subject": "a subject",
                                                       "claim": {"verified": True}})
    add("revoke_attestation", params={"attestation_id": schemas.attestation_id(network_id, attestation).hex()})
    add("slash_attestation_equivocation", params={"attestation_id_1": NOTHING, "attestation_id_2": "11" * 48})
    made.append(chain_v1.rotation(sender, nonce + len(made), newer))
    return made


def two_blocks(pairs: list) -> Callable[[dict], list]:
    """What the two blocks of the stored chain hold: in the first, a
    transfer of each of two validators, both at nonce 0; in the second, one
    transaction of each kind, of the first validator."""
    newer = identities_v1.identity(40)

    def made(state: dict) -> list:
        if state["level"] == 0:
            return [node_v1.transfer(state, pairs[0]), node_v1.transfer(state, pairs[1])]
        return every_kind(state, pairs[0], pairs[1], newer)
    return made


@pytest.fixture(scope="module")
def stored(tmp_path_factory):
    """Two final blocks of four validators, stored as a node stores them."""
    directory = tmp_path_factory.mktemp("stored")
    built = node_v1.stored(directory, 2, count=4, transactions=two_blocks(node_v1.validators(4)))
    built.directory = directory
    yield built
    built.storage.close()


@pytest.fixture(scope="module")
def elsewhere(tmp_path_factory):
    """Five final blocks of another network, with its identifier, its keys
    and its genesis, stored as a node stores them."""
    directory = tmp_path_factory.mktemp("elsewhere")
    pairs = [identities_v1.identity(number, OTHER_NETWORK) for number in range(4)]
    state = chain_v1.first_state([(pair, chain_v1.STAKE) for pair in pairs],
                                 {pair.address: chain_v1.FUNDS for pair in pairs})
    genesis = chain_v1.genesis(state, OTHER_NETWORK)
    chain, storage = Ledger(genesis), Storage(str(directory))
    storage.note_format()
    storage.save_state(dict(chain.state), 0, first_root=kern_state.state_root(OTHER_NETWORK, chain.state).hex())
    storage.save_block(0, chain.head_hash, genesis)
    for link in chain_v1.chain(5, start=genesis):
        kept = chain.append({"block": link["block"], "certificate": link["certificate"]}, LATER)
        storage.save_block(chain.head["level"], chain.head_hash, {"block": link["block"], "certificate": kept})
    yield types.SimpleNamespace(storage=storage, directory=directory, genesis=genesis)
    storage.close()


def _node(built) -> Node:
    """A node without a validator key on the stored chain: its interface
    is what is read, and it is not started."""
    return Node(str(built.directory), load_chain(built.storage), built.storage, None, rpc_port=0, p2p_port=0,
                peers=[], block_time=1.0, clock=lambda: LATER)


class Changed:
    """The client of the explorer, with the answer for one level changed:
    `change` is given the answer, and changes it in place."""

    def __init__(self, client: KernRpcClient, level: int, change: Callable[[dict], None]) -> None:
        self.client, self.level, self.change = client, level, change

    async def head(self) -> dict:
        return await self.client.head()

    async def health(self) -> dict:
        return await self.client.health()

    async def block(self, level: int) -> dict:
        answer = await self.client.block(level)
        if level == self.level:
            self.change(answer)
        return answer


def _serve(node: Node, go: Callable[[str], Any]) -> Any:
    """`go(url)` while the interface of `node` listens on 127.0.0.1."""
    async def serving():
        server = TestServer(build_app(node), host="127.0.0.1")
        await server.start_server()
        try:
            return await go(str(server.make_url("/")).rstrip("/"))
        finally:
            await server.close()
    return asyncio.run(serving())


def _index(node: Node, db_path: Path, wrap: Callable[[KernRpcClient], Any] = lambda client: client) -> None:
    """Indexes what the interface of `node` serves, from what the index
    holds to the head of the node. Raises what the indexer raises."""
    async def go(url: str) -> None:
        conn = open_db(db_path)
        init_schema(conn)
        try:
            async with KernRpcClient(url) as client:
                indexer, rpc = Indexer(str(db_path), url), wrap(client)
                while await indexer.step(conn, rpc):
                    pass
        finally:
            conn.close()
    _serve(node, go)


def _rows(db_path: Path, level: int) -> list[dict]:
    conn = open_db(db_path)
    try:
        return txs_in_block(conn, level)
    finally:
        conn.close()


def _levels(db_path: Path) -> list[int]:
    conn = open_db(db_path)
    try:
        return [row[0] for row in conn.execute("SELECT level FROM blocks ORDER BY level")]
    finally:
        conn.close()


def _ids(final: dict) -> list[str]:
    return [schemas.transaction_id(NETWORK, tx).hex() for tx in final["block"]["transactions"]]


# ---------------------------------------------------------------------------
# What is written
# ---------------------------------------------------------------------------

def test_every_block_and_transaction_is_written_under_what_the_node_gives(stored, tmp_path):
    db_path = tmp_path / "heimdall.sqlite"
    _index(_node(stored), db_path)
    assert _levels(db_path) == [0, 1, 2]
    conn = open_db(db_path)
    try:
        zero = get_block(conn, 0)
        assert zero["hash"] == stored.storage.stored_hash(0) == node_v1.block_hash(
            kern_state.first_header(stored.genesis))
        assert (zero["timestamp"], zero["parent_hash"], zero["proposer"], zero["tx_count"]) == (
            stored.genesis["timestamp"], None, None, 0)
        for level in (1, 2):
            final = stored.finals[level]
            header, certificate = final["block"]["header"], final["certificate"]
            row = get_block(conn, level)
            assert row["hash"] == node_v1.block_hash(header) == stored.storage.stored_hash(level)
            assert row["parent_hash"] == header["parent_hash"] == get_block(conn, level - 1)["hash"]
            assert (row["timestamp"], row["proposer"], row["payload_round"], row["state_root"]) == (
                header["timestamp"], header["proposer"], header["payload_round"], header["state_root"])
            assert (row["certificate_round"], row["certificate_signatures"]) == (
                certificate["round"], len(certificate["signatures"]))
            assert row["tx_count"] == len(final["block"]["transactions"])
            rows = txs_in_block(conn, level)
            assert [r["hash"] for r in rows] == _ids(final)
            for position, (r, tx) in enumerate(zip(rows, final["block"]["transactions"])):
                assert (r["position"], r["block_level"], r["block_ts"]) == (position, level, header["timestamp"])
                assert (r["kind"], r["sender"], r["fee"], r["nonce"], r["gas_limit"]) == (
                    tx["kind"], tx["sender"], tx["fee"], tx["nonce"], tx["gas_limit"])
                assert (r["recipient"], r["amount"], r["entry"], r["code"]) == (
                    tx.get("recipient"), tx.get("amount"), tx.get("entry"), tx.get("code"))
                assert r.get("params") == tx.get("params") and r.get("initial_storage") == tx.get("initial_storage")
        assert conn.execute("SELECT COUNT(*) FROM txs").fetchone()[0] == 17
        assert latest_indexed_level(conn) == 2 and get_meta(conn, "indexer.cursor") == "2"
        assert get_meta(conn, "network_id") == NETWORK.hex()
    finally:
        conn.close()


def test_two_transactions_of_one_block_with_the_same_nonce_are_two_rows(stored, tmp_path):
    db_path = tmp_path / "heimdall.sqlite"
    _index(_node(stored), db_path)
    rows = _rows(db_path, 1)
    assert [r["nonce"] for r in rows] == [0, 0]
    assert len({r["sender"] for r in rows}) == 2
    assert [r["hash"] for r in rows] == _ids(stored.finals[1])


def test_every_kind_of_the_table_of_kinds_is_indexed(stored, tmp_path):
    db_path = tmp_path / "heimdall.sqlite"
    _index(_node(stored), db_path)
    assert {r["kind"] for r in _rows(db_path, 2)} == set(schemas.KINDS)
    assert len(_rows(db_path, 2)) == len(schemas.KINDS) == 15


def test_the_counts_of_an_account_are_those_of_the_blocks(stored, tmp_path):
    """What the index writes of an address, counted again from the stored
    blocks: how many transactions it sent, how many of others name it as
    their recipient, whether it proposed a block, and the last level that
    names it. No other address is in the index."""
    db_path = tmp_path / "heimdall.sqlite"
    _index(_node(stored), db_path)
    counted: dict[str, list] = {}

    def of(address: str, level: int) -> list:
        entry = counted.setdefault(address, [0, 0, 0, None])
        entry[3] = level
        return entry

    for level, final in sorted(stored.finals.items()):
        of(final["block"]["header"]["proposer"], level)[2] = 1
        for tx in final["block"]["transactions"]:
            of(tx["sender"], level)[0] += 1
            if tx.get("recipient") not in (None, tx["sender"]):
                of(tx["recipient"], level)[1] += 1
    conn = open_db(db_path)
    try:
        held = {row["address"]: [row["tx_count_sent"], row["tx_count_recv"], row["is_validator"],
                                 row["last_seen_level"]] for row in conn.execute("SELECT * FROM accounts")}
    finally:
        conn.close()
    assert held == counted
    assert sum(entry[0] for entry in held.values()) == 17 and max(entry[0] for entry in held.values()) > 1
    assert held[node_v1.RECIPIENT][:3] == [0, 3, 0]
    assert 1 <= sum(entry[2] for entry in held.values()) <= 2


def test_the_kinds_the_explorer_reads_are_those_of_kern_schemas():
    assert indexer_module.KINDS == {kind: tuple(name for name, _ in fields) for kind, fields in schemas.KINDS.items()}


def test_the_identifiers_are_those_the_node_gives_in_their_order(stored, tmp_path):
    """The indexer computes no identifier: given in another order, the
    identifiers are written in that order, each at the place the node gives
    it."""
    db_path = tmp_path / "heimdall.sqlite"
    given = list(reversed(_ids(stored.finals[2])))
    _index(_node(stored), db_path, lambda client: Changed(client, 2, lambda a: a.update(transaction_ids=list(given))))
    assert [r["hash"] for r in _rows(db_path, 2)] == given
    assert [r["position"] for r in _rows(db_path, 2)] == list(range(15))


# ---------------------------------------------------------------------------
# What is refused, and nothing written of it
# ---------------------------------------------------------------------------

def _without_ids(answer: dict) -> None:
    del answer["transaction_ids"]


def _one_id_short(answer: dict) -> None:
    answer["transaction_ids"].pop()


def _one_id_more(answer: dict) -> None:
    answer["transaction_ids"].append("ab" * 48)


def _an_id_none(answer: dict) -> None:
    answer["transaction_ids"][3] = None


def _an_id_of_64_digits(answer: dict) -> None:
    answer["transaction_ids"][3] = answer["transaction_ids"][3][:64]


def _an_id_in_capitals(answer: dict) -> None:
    answer["transaction_ids"][3] = answer["transaction_ids"][3].upper()


def _the_same_id_twice(answer: dict) -> None:
    answer["transaction_ids"][4] = answer["transaction_ids"][3]


NOT_ONE_EACH = "not one identifier for each of its transactions, from the node"
NOT_A_HASH = "is not 96 hexadecimal digits"


@pytest.mark.parametrize("change, reason", [
    (_without_ids, NOT_ONE_EACH), (_one_id_short, NOT_ONE_EACH), (_one_id_more, NOT_ONE_EACH),
    (_an_id_none, "the identifier of transaction 3 " + NOT_A_HASH),
    (_an_id_of_64_digits, "the identifier of transaction 3 " + NOT_A_HASH),
    (_an_id_in_capitals, "the identifier of transaction 3 " + NOT_A_HASH),
    (_the_same_id_twice, "two of its transactions under one identifier"),
])
def test_an_answer_without_the_identifier_of_each_transaction_is_refused_and_nothing_of_it_is_written(
        stored, tmp_path, change, reason):
    db_path = tmp_path / "heimdall.sqlite"
    with pytest.raises(InvalidAnswer) as refused:
        _index(_node(stored), db_path, lambda client: Changed(client, 2, change))
    assert str(refused.value) == f"the answer of the node for level 2 is not a block of structure version 1: {reason}"
    assert _levels(db_path) == [0, 1] and _rows(db_path, 2) == []
    conn = open_db(db_path)
    try:
        assert get_meta(conn, "indexer.cursor") == "1"
        assert conn.execute("SELECT COUNT(*) FROM txs").fetchone()[0] == 2
    finally:
        conn.close()


def _header_of_another_level(answer: dict) -> None:
    answer["block"]["header"]["level"] = 3


def _another_parent(answer: dict) -> None:
    answer["block"]["header"]["parent_hash"] = NOTHING


def _certificate_of_another_block(answer: dict) -> None:
    answer["certificate"]["block_hash"] = NOTHING


def _a_hash_of_64_digits(answer: dict) -> None:
    answer["hash"] = answer["hash"][:64]


def _a_proposer_that_is_no_address(answer: dict) -> None:
    answer["block"]["header"]["proposer"] = "kn1QzHmgDwWiCHQaVof4mHVK7qgSmGioGond"


def _a_kind_that_is_not_in_the_table(answer: dict) -> None:
    answer["block"]["transactions"][0]["kind"] = "mint"


def _a_transaction_without_its_fee(answer: dict) -> None:
    del answer["block"]["transactions"][0]["fee"]


def _a_transfer_without_its_recipient(answer: dict) -> None:
    del answer["block"]["transactions"][0]["recipient"]


def _an_amount_written_as_a_text(answer: dict) -> None:
    answer["block"]["transactions"][0]["amount"] = "1000"


def _a_nonce_that_is_a_boolean(answer: dict) -> None:
    answer["block"]["transactions"][0]["nonce"] = True


def _a_sender_that_is_no_address(answer: dict) -> None:
    answer["block"]["transactions"][0]["sender"] = "kn1" + "z" * 72


def _set(*path: Any, to: Any) -> Callable[[dict], None]:
    """A change of one value of an answer, at the end of a path of keys."""
    def change(answer: dict) -> None:
        for key in path[:-1]:
            answer = answer[key]
        answer[path[-1]] = to
    return change


def _set_in(kind: str, name: str, to: Any) -> Callable[[dict], None]:
    """A change of one field of the transaction of a kind."""
    def change(answer: dict) -> None:
        next(tx for tx in answer["block"]["transactions"] if tx["kind"] == kind)[name] = to
    return change


def _no_block(answer: dict) -> None:
    del answer["block"]


def _transactions_that_are_no_list(answer: dict) -> None:
    answer["block"]["transactions"] = {}


CERTIFICATE = "a certificate that is not the certificate of the hash of the block"
MOMENT_OR_ROUND = "a header whose moment or round is not a whole number"
HEADER_HASHES = "a header whose hashes are not 96 hexadecimal digits"


@pytest.mark.parametrize("change, reason", [
    (_header_of_another_level, "the header of another level, 3"),
    (_another_parent, "its parent is not the block the index holds at level 1"),
    (_certificate_of_another_block, "a certificate that is not the certificate of the hash of the block"),
    (_a_hash_of_64_digits, "its hash is not 96 hexadecimal digits"),
    (_a_proposer_that_is_no_address, "a header whose proposer is not an address"),
    (_a_kind_that_is_not_in_the_table, "transaction 0 is of no kind of the table of kinds: 'mint'"),
    (_a_transaction_without_its_fee, "the fee of transaction 0 is not a whole number"),
    (_a_transfer_without_its_recipient, "transaction 0, a transfer, has no recipient that is an address"),
    (_an_amount_written_as_a_text,
     "transaction 0, a transfer, has no amount that is a whole number from 0 to 2^63 - 1"),
    (_a_nonce_that_is_a_boolean, "the nonce of transaction 0 is not a whole number"),
    (_a_sender_that_is_no_address, "transaction 0 has a sender that is not an address"),
    (_no_block, "no final block, a block and its certificate"),
    (_transactions_that_are_no_list, "a block without its header or its list of transactions"),
    (_set("block", "header", to=[]), "a block without its header or its list of transactions"),
    (_set("certificate", to=[]), "no final block, a block and its certificate"),
    (_set("certificate", "signatures", to={}), CERTIFICATE), (_set("certificate", "signatures", to=[1]), CERTIFICATE),
    (_set("certificate", "round", to="0"), CERTIFICATE), (_set("certificate", "round", to=True), CERTIFICATE),
    (_set("certificate", "round", to=2**32), CERTIFICATE),
    (_set("block", "header", "timestamp", to=1.5), MOMENT_OR_ROUND),
    (_set("block", "header", "payload_round", to=-1), MOMENT_OR_ROUND),
    (_set("block", "header", "payload_round", to=2**32), MOMENT_OR_ROUND),
    (_set("block", "header", "parent_hash", to="a" * 95), HEADER_HASHES),
    (_set("block", "header", "state_root", to="a" * 95), HEADER_HASHES),
    (_set("block", "header", "state_root", to="A" * 96), HEADER_HASHES),
    (_set("block", "transactions", 0, to=7), "transaction 0 is not an object"),
    (_set_in("transfer", "gas_limit", -1), "the gas_limit of transaction 0 is not a whole number"),
    (_set_in("call", "params", [1]), "transaction 2, a call, has no params that is an object"),
    (_set_in("call", "entry", 7), "transaction 2, a call, has no entry that is a text"),
    (_set_in("originate", "code", 7), "transaction 1, a originate, has no code that is a text"),
    (_set_in("originate", "initial_storage", [1]),
     "transaction 1, a originate, has no initial_storage that is an object"),
])
def test_an_answer_that_is_not_a_final_block_of_its_level_is_refused_and_nothing_of_it_is_written(
        stored, tmp_path, change, reason):
    db_path = tmp_path / "heimdall.sqlite"
    with pytest.raises(InvalidAnswer) as refused:
        _index(_node(stored), db_path, lambda client: Changed(client, 2, change))
    assert str(refused.value) == f"the answer of the node for level 2 is not a block of structure version 1: {reason}"
    assert _levels(db_path) == [0, 1] and _rows(db_path, 2) == []


def test_a_block_of_level_1_whose_parent_is_not_the_block_of_level_0_is_refused(stored, tmp_path):
    db_path = tmp_path / "heimdall.sqlite"
    with pytest.raises(InvalidAnswer) as refused:
        _index(_node(stored), db_path, lambda client: Changed(client, 1, _another_parent))
    assert str(refused.value) == ("the answer of the node for level 1 is not a block of structure version 1: its "
                                  "parent is not the block the index holds at level 0")
    assert _levels(db_path) == [0] and _rows(db_path, 1) == []


class Said:
    """A node that says of itself what a test gives: its health and its
    head. No block is asked of it."""

    def __init__(self, health: Any, head: Any) -> None:
        self._health, self._head = health, head

    async def health(self) -> Any:
        return self._health

    async def head(self) -> Any:
        return self._head


def _step(db_path: Path, rpc: Any) -> Any:
    """One step of a new indexer on an index, before the node `rpc`."""
    conn = open_db(db_path)
    init_schema(conn)
    try:
        return asyncio.run(Indexer(str(db_path), "unused").step(conn, rpc))
    finally:
        conn.close()


@pytest.mark.parametrize("answer", ["a text", [1], None, 7])
def test_an_answer_that_is_no_object_is_refused(answer, tmp_path):
    with pytest.raises(InvalidAnswer, match="for level 2 is not a block of structure version 1: not an object"):
        indexer_module.read_block(2, answer)
    with pytest.raises(InvalidAnswer, match="for its head is not a head of structure version 1"):
        _step(tmp_path / "heimdall.sqlite", Said({"network_id": NETWORK.hex()}, answer))


@pytest.mark.parametrize("level", ["3", -1, True, 1.0, None, 2**63])
def test_a_head_whose_level_is_not_a_whole_number_is_refused(level, tmp_path):
    with pytest.raises(InvalidAnswer) as refused:
        _step(tmp_path / "heimdall.sqlite", Said({"network_id": NETWORK.hex()}, {"level": level}))
    assert str(refused.value) == ("the answer of the node for its head is not a head of structure version 1: its "
                                  "level is not a whole number")


@pytest.mark.parametrize("health", [{}, [], None, {"network_id": None}, {"network_id": "77" * 31},
                                    {"network_id": "AB" * 32}, {"chain_id": "kern"}])
def test_a_health_without_the_identifier_of_a_network_is_refused(health, tmp_path):
    db_path = tmp_path / "heimdall.sqlite"
    with pytest.raises(AnotherNetwork, match="gives no identifier of a network, 64 hexadecimal digits"):
        _step(db_path, Said(health, {"level": 0}))
    conn = open_db(db_path)
    try:
        assert get_meta(conn, "network_id") is None
    finally:
        conn.close()


@pytest.mark.parametrize("change", [lambda answer: answer.pop("timestamp"),
                                    lambda answer: answer.pop("network_id"),
                                    lambda answer: answer.update(network_id="a" * 63),
                                    lambda answer: answer.update(state=[]),
                                    lambda answer: answer.update(hash="ab" * 32),
                                    lambda answer: answer.update(block={})])
def test_an_answer_for_level_0_that_is_not_a_genesis_is_refused(stored, tmp_path, change):
    db_path = tmp_path / "heimdall.sqlite"
    with pytest.raises(InvalidAnswer, match="the answer of the node for level 0 is not a block of structure "
                                            "version 1"):
        _index(_node(stored), db_path, lambda client: Changed(client, 0, change))
    assert _levels(db_path) == []


def test_a_level_is_written_once(stored, tmp_path):
    """A level the index holds is not written again, nor any of its
    transactions: nothing is written over what is written."""
    db_path = tmp_path / "heimdall.sqlite"
    node = _node(stored)
    _index(node, db_path)
    before = _rows(db_path, 2)

    def again(level: int) -> Callable[[str], Any]:
        async def go(url: str) -> None:
            conn = open_db(db_path)
            try:
                async with KernRpcClient(url) as client:
                    await Indexer(str(db_path), url)._index_block(conn, client, level)
            finally:
                conn.close()
        return go

    for level in (2, 0):                # a block and its transactions; the block of level 0, which has none
        with pytest.raises(InvalidAnswer, match="the index holds already"):
            _serve(node, again(level))
    assert _rows(db_path, 2) == before and _levels(db_path) == [0, 1, 2]


def test_an_identifier_the_index_holds_already_is_refused(stored, tmp_path):
    """The node gives, at level 2, the identifier of a transaction of
    level 1: nothing of level 2 is written, and the row of level 1 stays
    where it is."""
    db_path = tmp_path / "heimdall.sqlite"
    first = _ids(stored.finals[1])[0]
    with pytest.raises(InvalidAnswer, match="the index holds already"):
        _index(_node(stored), db_path,
               lambda client: Changed(client, 2, lambda a: a["transaction_ids"].__setitem__(0, first)))
    assert _levels(db_path) == [0, 1] and _rows(db_path, 2) == []
    assert [r["hash"] for r in _rows(db_path, 1)] == _ids(stored.finals[1])


def test_the_database_refuses_a_hash_or_an_address_of_another_size(tmp_path):
    conn = open_db(tmp_path / "heimdall.sqlite")
    init_schema(conn)
    try:
        insert = ("INSERT INTO blocks(level, hash, timestamp, tx_count, indexed_at) VALUES(?, ?, 0, 0, 0)")
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(insert, (0, "ab" * 32))
        conn.execute(insert, (0, "ab" * 48))
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute("INSERT INTO accounts(address) VALUES(?)", ("kn1alice",))
        conn.execute("INSERT INTO accounts(address) VALUES(?)", (chain_v1.address("alice"),))
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# One network, one format
# ---------------------------------------------------------------------------

def test_a_node_of_another_network_is_refused(stored, tmp_path):
    db_path = tmp_path / "heimdall.sqlite"
    node = _node(stored)
    _index(node, db_path)
    conn = open_db(db_path)
    try:
        conn.execute("DELETE FROM txs WHERE block_level = 2")
        conn.execute("DELETE FROM blocks WHERE level = 2")
    finally:
        conn.close()
    other = "77" * 32

    class Elsewhere(Changed):
        async def health(self) -> dict:
            return {**await self.client.health(), "network_id": other}

    with pytest.raises(AnotherNetwork) as refused:
        _index(node, db_path, lambda client: Elsewhere(client, 2, lambda answer: None))
    assert NETWORK.hex() in str(refused.value) and other in str(refused.value)
    assert "a new network is read with a new database" in str(refused.value)
    assert _levels(db_path) == [0, 1]
    _index(node, db_path)
    assert _levels(db_path) == [0, 1, 2]


@pytest.mark.parametrize("head", [0, 1, 2, 3, 2**63 - 1])
def test_a_node_of_another_network_is_refused_whatever_its_head(stored, tmp_path, head):
    """An index at level 2, and a node of another network whose head is
    below that of the index, at the same level, or above: the network is
    compared first."""
    db_path = tmp_path / "heimdall.sqlite"
    _index(_node(stored), db_path)
    other = "77" * 32
    with pytest.raises(AnotherNetwork) as refused:
        _step(db_path, Said({"network_id": other}, {"level": head}))
    assert NETWORK.hex() in str(refused.value) and other in str(refused.value)
    assert _levels(db_path) == [0, 1, 2]


def test_a_node_that_becomes_another_is_refused_though_the_index_is_at_its_head(stored, tmp_path):
    """The index holds the head of the node, and another network answers
    in its place, with a lower head: the indexer has nothing to write, and
    refuses it at its next look."""
    db_path = tmp_path / "heimdall.sqlite"
    _index(_node(stored), db_path)

    async def go() -> None:
        conn = open_db(db_path)
        try:
            indexer = Indexer(str(db_path), "unused")
            assert await indexer.step(conn, Said({"network_id": NETWORK.hex()}, {"level": 2})) is False
            with pytest.raises(AnotherNetwork):
                await indexer.step(conn, Said({"network_id": "77" * 32}, {"level": 0}))
        finally:
            conn.close()
    asyncio.run(go())


def test_the_genesis_of_another_network_than_the_one_the_index_noted_is_refused(stored, elsewhere, tmp_path):
    """A new index notes the network of the health of a node, and before
    it reads level 0 a node of another network, further on, takes its
    place. No parent says that a genesis is of another chain: its own
    identifier does. Nothing is written, and the index goes on with the
    node of its network."""
    db_path = tmp_path / "heimdall.sqlite"

    async def go(url: str) -> None:
        other = TestServer(build_app(_node(elsewhere)), host="127.0.0.1")
        await other.start_server()
        conn = open_db(db_path)
        init_schema(conn)
        try:
            async with KernRpcClient(url) as first, KernRpcClient(str(other.make_url("/")).rstrip("/")) as then:
                assert (await then.health())["network_id"] == OTHER_NETWORK.hex()
                assert (await then.head())["level"] == 5
                rpc = types.SimpleNamespace(health=first.health, head=then.head, block=then.block)
                indexer = Indexer(str(db_path), url)
                with pytest.raises(AnotherNetwork) as refused:
                    while await indexer.step(conn, rpc):
                        pass
        finally:
            conn.close()
            await other.close()
        assert NETWORK.hex() in str(refused.value) and OTHER_NETWORK.hex() in str(refused.value)

    _serve(_node(stored), go)
    conn = open_db(db_path)
    try:
        assert get_meta(conn, "network_id") == NETWORK.hex() and get_meta(conn, "indexer.cursor") is None
    finally:
        conn.close()
    assert _levels(db_path) == []
    _index(_node(stored), db_path)
    assert _levels(db_path) == [0, 1, 2]


class Waits:
    """The module asyncio as the indexer sees it, whose `sleep` notes the
    delay and gives way without waiting; it stops the indexer after the
    delay number `most`."""

    def __init__(self, indexer: Indexer, most: int) -> None:
        self.asked: list[float] = []
        self._indexer, self._most = indexer, most

    def __getattr__(self, name: str) -> Any:
        return getattr(asyncio, name)

    async def sleep(self, seconds: float) -> None:
        self.asked.append(seconds)
        if len(self.asked) >= self._most:
            self._indexer.stop()
        await asyncio.sleep(0)


def _run(db_path: Path, monkeypatch, rpc: Any, most: int) -> list[float]:
    """The delays the loop of the indexer waits before the node `rpc`, the
    first `most` of them."""
    class Client:
        def __init__(self, _url: str) -> None:
            pass

        async def __aenter__(self) -> Any:
            return rpc

        async def __aexit__(self, *_: Any) -> None:
            pass

    indexer = Indexer(str(db_path), "unused", poll_interval_s=0.25)
    waits = Waits(indexer, most)
    monkeypatch.setattr(indexer_module, "KernRpcClient", Client)
    monkeypatch.setattr(indexer_module, "asyncio", waits)
    asyncio.run(asyncio.wait_for(indexer.run(), timeout=60))
    return waits.asked


class Unreachable:
    async def health(self) -> Any:
        raise KernRpcError(0, "All connection attempts failed", "http://unused/chain/health")

    head = health


def test_the_loop_waits_twice_as_long_after_each_error_up_to_a_bound(tmp_path, monkeypatch):
    assert _run(tmp_path / "heimdall.sqlite", monkeypatch, Unreachable(), 8) == [
        1.0, 2.0, 4.0, 8.0, 16.0, 30.0, 30.0, 30.0]


def _stopped() -> Any:
    raise KernRpcError(0, "the node stopped", "http://unused")


@pytest.mark.parametrize("block, said_first", [(_stopped, "the node stopped"), (dict, "its hash is not 96")])
def test_the_loop_compares_the_network_again_after_an_error_or_a_refusal(stored, tmp_path, monkeypatch, caplog,
                                                                         block, said_first):
    """A node stops answering, or gives a block that is refused, and what
    answers next in its place is of another network: the loop reads its
    network before anything else of it, and says it is another."""
    db_path = tmp_path / "heimdall.sqlite"
    _index(_node(stored), db_path)

    class Restarted:
        def __init__(self) -> None:
            self.asked: list[str] = []

        async def health(self) -> Any:
            self.asked.append("health")
            return {"network_id": NETWORK.hex() if len(self.asked) < 3 else "77" * 32}

        async def head(self) -> Any:
            self.asked.append("head")
            return {"level": 3}

        async def block(self, level: int) -> Any:
            self.asked.append("block")
            return block()

    node = Restarted()
    with caplog.at_level(logging.WARNING, logger="heimdall.indexer"):
        assert _run(db_path, monkeypatch, node, 2) == [1.0, 2.0]
    assert node.asked == ["health", "head", "block", "health"]
    said = [record.getMessage() for record in caplog.records]
    assert len(said) == 2 and said_first in said[0] and "this index holds the network" in said[1]
    assert _levels(db_path) == [0, 1, 2]


def test_an_index_notes_the_network_before_its_first_block(stored, tmp_path):
    db_path = tmp_path / "heimdall.sqlite"
    with pytest.raises(InvalidAnswer):
        _index(_node(stored), db_path, lambda client: Changed(client, 0, _no_timestamp))
    conn = open_db(db_path)
    try:
        assert get_meta(conn, "network_id") == NETWORK.hex() and latest_indexed_level(conn) == -1
    finally:
        conn.close()


def _no_timestamp(answer: dict) -> None:
    del answer["timestamp"]


OLD_SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE blocks (level INTEGER PRIMARY KEY, hash TEXT NOT NULL UNIQUE, parent_hash TEXT,
                     timestamp INTEGER NOT NULL, baker TEXT, tx_count INTEGER NOT NULL DEFAULT 0,
                     indexed_at INTEGER NOT NULL);
"""


def test_a_database_of_another_format_is_refused(tmp_path):
    path = tmp_path / "old.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript(OLD_SCHEMA)
    conn.close()
    conn = open_db(path)
    try:
        with pytest.raises(AnotherIndex, match="a new network is read with a new database"):
            init_schema(conn)
        assert [row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE name = 'txs'")] == []
    finally:
        conn.close()
    conn = open_db(tmp_path / "new.sqlite")
    try:
        init_schema(conn)
        init_schema(conn)
        assert conn.execute("PRAGMA user_version").fetchone()[0] == INDEX_FORMAT
    finally:
        conn.close()


def test_a_database_of_a_later_format_is_refused(tmp_path):
    for name, table in (("empty", ""), ("with a table", "CREATE TABLE blocks (level INTEGER PRIMARY KEY);")):
        path = tmp_path / f"{name}.sqlite"
        conn = sqlite3.connect(path)
        conn.executescript(table + f"PRAGMA user_version = {INDEX_FORMAT + 1};")
        conn.close()
        conn = open_db(path)
        try:
            with pytest.raises(AnotherIndex, match=f"an index of the format {INDEX_FORMAT + 1}, "):
                init_schema(conn)
        finally:
            conn.close()


def _statements_of_a_new_index(path: Path, cut_at: int = -1) -> int:
    """Creates an index, and counts the statements that change its file: a
    table, an index of the database, its format. At number `cut_at` the
    creation stops, as when the process ends there: what comes before is in
    the file, and nothing after."""
    changing = {sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_CREATE_INDEX}
    seen: list[int] = []

    def authorize(action: int, first: Any, second: Any, _database: Any, _by: Any) -> int:
        if action in changing or (action == sqlite3.SQLITE_PRAGMA and first == "user_version" and second is not None):
            seen.append(action)
            if len(seen) - 1 == cut_at:
                return sqlite3.SQLITE_DENY
        return sqlite3.SQLITE_OK

    conn = open_db(path)
    conn.set_authorizer(authorize)
    try:
        init_schema(conn)
        assert cut_at < 0
    except sqlite3.DatabaseError:
        assert cut_at >= 0
    finally:
        conn.close()
    return len(seen)


def test_a_new_index_whose_creation_was_cut_is_created_again(tmp_path):
    """Wherever the creation of a new index stops, the next start ends it."""
    def tables(path: Path) -> tuple:
        conn = open_db(path)
        try:
            init_schema(conn)
            return (conn.execute("PRAGMA user_version").fetchone()[0],
                    [row[0] for row in conn.execute("SELECT sql FROM sqlite_master ORDER BY name")])
        finally:
            conn.close()

    whole = tmp_path / "whole.sqlite"
    statements = _statements_of_a_new_index(whole)
    assert statements > 7                                       # the seven tables, their indexes, the format
    for cut_at in range(statements):
        path = tmp_path / f"cut-{cut_at}.sqlite"
        _statements_of_a_new_index(path, cut_at)
        assert tables(path) == tables(whole), cut_at


def test_the_indexer_says_why_it_writes_nothing_and_goes_on(stored, tmp_path, monkeypatch, caplog):
    """In its loop, the indexer logs an answer it refuses as what it is,
    writes nothing of it, and asks again."""
    db_path = tmp_path / "heimdall.sqlite"
    asked: list[int] = []

    def changed(client: KernRpcClient) -> Changed:
        def change(answer: dict) -> None:
            asked.append(2)
            _one_id_short(answer)
        return Changed(client, 2, change)

    async def go(url: str) -> None:
        indexer = Indexer(str(db_path), url, poll_interval_s=0.01)
        real = indexer_module.KernRpcClient

        class Client(real):                                   # type: ignore[misc, valid-type]
            async def __aenter__(self):
                return changed(self)

        monkeypatch.setattr(indexer_module, "KernRpcClient", Client)
        monkeypatch.setattr(indexer_module, "BACKOFF_FIRST_S", 0.01)
        task = asyncio.create_task(indexer.run())
        for _ in range(3_000):                               # thirty seconds at most, on a loaded machine
            await asyncio.sleep(0.01)
            if len(asked) >= 2:
                break
        indexer.stop()
        await asyncio.wait_for(task, timeout=10)

    with caplog.at_level(logging.ERROR, logger="heimdall.indexer"):
        _serve(_node(stored), go)
    assert len(asked) >= 2
    refusals = [r for r in caplog.records if "not a block of structure version 1" in r.getMessage()]
    assert refusals and refusals[0].levelno == logging.ERROR
    assert _levels(db_path) == [0, 1]


def test_the_explorer_imports_nothing_of_the_node():
    """The explorer reads the interface of the node, and nothing else of
    it: no file of kern_explorer imports the package kern."""
    for path in sorted((ROOT / "kern_explorer").rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                assert not [a.name for a in node.names if a.name.split(".")[0] == "kern"], path
            elif isinstance(node, ast.ImportFrom) and node.level == 0:
                assert (node.module or "").split(".")[0] != "kern", path


# ---------------------------------------------------------------------------
# What the pages read from the node
# ---------------------------------------------------------------------------

def _figures(page: str) -> list[str]:
    """The four figures of the page of an account: its balance, its nonce,
    and how many transactions it sent and received."""
    return re.findall(r'<div class="text-xl font-bold mt-1[^"]*">([^<]*)</div>', page)


def test_the_pages_of_an_account_read_its_balance_and_its_nonce_from_the_node(stored, tmp_path, monkeypatch):
    """The indexer writes neither the balance nor the nonce of an account:
    the page of an account the index holds, its route in the interface of
    the explorer and the search show those the node gives."""
    import kern_explorer.app as app_module

    db_path = tmp_path / "heimdall.sqlite"
    node = _node(stored)
    _index(node, db_path)
    address = stored.validators[0].address
    balance, nonce = node.chain.state["balances"][address], node.chain.state["nonces"][address]
    conn = open_db(db_path)
    try:
        held = dict(conn.execute("SELECT * FROM accounts WHERE address = ?", (address,)).fetchone())
    finally:
        conn.close()
    # What the index holds of the account: its counts, and none of the balance and nonce the node gives.
    assert held["tx_count_sent"] > 0 and (held["balance"], held["nonce"]) == (0, 0)
    assert balance > 0 and nonce > 0

    async def pages(url: str) -> list:
        monkeypatch.setattr(app_module, "DB_PATH", str(db_path))
        monkeypatch.setattr(app_module, "RPC_URL", url)
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_module.app),
                                     base_url="http://heimdall") as client:
            return [await client.get(path) for path in (
                f"/account/{address}", f"/api/account/{address}", f"/search?q={address}")]
    page, route, search = _serve(node, pages)
    shown = f"{app_module._amount_krn(balance)} KRN"
    assert page.status_code == route.status_code == search.status_code == 200
    assert _figures(page.text) == [shown, str(nonce), str(held["tx_count_sent"]), str(held["tx_count_recv"])]
    assert (route.json()["address"], route.json()["balance"], route.json()["nonce"]) == (address, balance, nonce)
    assert f"Balance {shown}" in search.text
