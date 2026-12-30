# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The indexer writes a block, its transactions and its cursor in one
transaction, and reads the block as the node gives it.

`set_meta` writes inside the transaction of its caller when there is one:
the indexer moves its cursor in the transaction of the block, so that the
cursor never moves without the rows of its block, and a block that fails
half way leaves the cursor where it was.

The node answers, for a level, its final block with the hash of the block,
`hash`, and the identifier of each of its transactions, `transaction_ids`
(kern/rpc.py, docs/api-stability.md, section 9.7); for level 0, the
genesis. The indexer reads the header of each block, and writes each block
under its hash, with the hash of its parent and its proposer."""

import asyncio
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest
from aiohttp.test_utils import TestClient, TestServer

import identities_v1
import node_v1
from kern import schemas
from kern import state as kern_state
from kern.rpc import build_app
from kern_explorer.client import KernRpcClient
from kern_explorer.db import get_meta, init_schema, open_db, set_meta, transaction
from kern_explorer.indexer import Indexer

NETWORK = identities_v1.NETWORK


@pytest.fixture
def conn(tmp_path):
    c = open_db(tmp_path / "heimdall.sqlite")
    init_schema(c)
    yield c
    c.close()


def test_set_meta_inside_a_transaction_does_not_end_it(conn):
    with transaction(conn):
        conn.execute("INSERT INTO blocks(level, hash, timestamp, tx_count, indexed_at) VALUES(1, ?, 0, 0, 0)",
                     ("ab" * 48,))
        set_meta(conn, "indexer.cursor", "1")
        assert conn.in_transaction
    assert get_meta(conn, "indexer.cursor") == "1"


def test_a_failed_block_rolls_back_the_cursor_too(conn):
    set_meta(conn, "indexer.cursor", "0")              # outside a transaction: committed
    with pytest.raises(RuntimeError):
        with transaction(conn):
            set_meta(conn, "indexer.cursor", "1")
            raise RuntimeError("block failed half way")
    assert get_meta(conn, "indexer.cursor") == "0"


def _interface(built) -> types.SimpleNamespace:
    """What the interface of a node reads of it, for its blocks: a stored
    chain, its head and how far behind the clock it is dated, and its
    network."""
    return types.SimpleNamespace(chain=built.chain, storage=built.storage, network_id=built.network_id,
                                 network=None, head_behind=lambda: 0)


def test_the_indexer_indexes_consecutive_blocks(conn, tmp_path):
    built = node_v1.stored(tmp_path / "node", 3, transactions=lambda state: [])

    async def go():
        server = TestServer(build_app(_interface(built)), host="127.0.0.1")
        await server.start_server()
        try:
            url = str(server.make_url("/")).rstrip("/")
            async with KernRpcClient(url) as rpc:
                indexer = Indexer("unused", url)
                while await indexer.step(conn, rpc):
                    pass
        finally:
            await server.close()

    try:
        asyncio.run(go())
    finally:
        built.storage.close()
    assert [r[0] for r in conn.execute("SELECT level FROM blocks ORDER BY level")] == [0, 1, 2, 3]
    assert get_meta(conn, "indexer.cursor") == "3"
    header = built.finals[2]["block"]["header"]
    row = conn.execute("SELECT hash, parent_hash, timestamp, proposer FROM blocks WHERE level = 2").fetchone()
    assert tuple(row) == (node_v1.block_hash(header), node_v1.block_hash(built.finals[1]["block"]["header"]),
                          header["timestamp"], header["proposer"])
    assert header["parent_hash"] == row["parent_hash"]


def test_the_node_block_response_carries_its_hash_and_the_identifiers_of_its_transactions(tmp_path):
    built = node_v1.stored(tmp_path / "node", 2)
    final = built.finals[2]
    block_hash = node_v1.block_hash(final["block"]["header"])

    async def go():
        client = TestClient(TestServer(build_app(_interface(built))))
        await client.start_server()
        try:
            return [await (await client.get(path)).json() for path in (
                "/chain/block/0", "/chain/block/2", f"/chain/block/by_hash/{block_hash}")]
        finally:
            await client.close()

    try:
        zero, by_level, by_hash = asyncio.run(go())
        stored_zero = built.storage.stored_hash(0)
    finally:
        built.storage.close()
    assert zero["hash"] == node_v1.block_hash(kern_state.first_header(built.genesis)) == stored_zero
    assert "transaction_ids" not in zero and zero["network_id"] == NETWORK.hex()
    for answer in (by_level, by_hash):
        assert answer["hash"] == block_hash
        assert {name: answer[name] for name in ("block", "certificate")} == final
        assert answer["transaction_ids"] == [schemas.transaction_id(NETWORK, tx).hex()
                                             for tx in final["block"]["transactions"]]
        assert len(answer["transaction_ids"]) == 1
