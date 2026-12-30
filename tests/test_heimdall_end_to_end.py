# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Heimdall indexes the blocks a node makes, and its pages show each
transaction under its identifier.

A real node, `python -m kern.node start`, the one validator of its genesis,
makes the blocks. An account of the genesis sends it, through its
interface, a transaction of each of the fifteen kinds of section 9.5 of
docs/api-stability.md, and the node puts them in its blocks. The explorer
follows that node as it follows any node, through the interface alone: its
client sends the transactions, and is answered the identifier of each one;
its indexer reads the blocks; its pages show each transaction under the
identifier the node gave when it took it, the one the profile computes
(kern/schemas.py). Every hash the pages show is the one the node gives.
While the node runs, the pages show the balance and the nonce it gives of
the account, and its validator with its weight.

The node listens on 127.0.0.1 only, on ports drawn at random outside the
ones the system gives to outgoing connections (node_v1.free_ports), each
one probed before it is given; the test writes them in `ports.txt` beside
the log of the node."""

from __future__ import annotations

import asyncio
import importlib
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import chain_v1  # noqa: E402
import explorer_v1  # noqa: E402
import identities_v1  # noqa: E402
import node_v1  # noqa: E402
from kern import keys, schemas  # noqa: E402
from kern_explorer.client import KernRpcClient  # noqa: E402
from kern_explorer.db import get_block, get_tx, init_schema, open_db, txs_in_block  # noqa: E402
from kern_explorer.indexer import Indexer  # noqa: E402
from test_heimdall_indexer_v1 import every_kind  # noqa: E402

NETWORK = identities_v1.NETWORK
VALIDATOR, USER, NEWER = 0, 41, 42              # numbered identities: the validator, the account that sends
BLOCK_TIME = 0.5
SETTINGS = ("HEIMDALL_DB", "HEIMDALL_INDEXER", "HEIMDALL_PAGE_READS", "KERN_RPC")    # what the explorer reads


@pytest.fixture(autouse=True)
def the_environment_is_put_back():
    """What a test of this file changes of the environment of the process
    is as it was once the test is over."""
    before = {name: os.environ.get(name) for name in SETTINGS}
    yield
    assert {name: os.environ.get(name) for name in SETTINGS} == before


def _get(port: int, path: str):
    with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as answer:
        return json.loads(answer.read())


def _wait(process: subprocess.Popen, log: Path, ready, what: str, timeout: float = 180) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"the node ended with the code {process.returncode} while the test waited for "
                                 f"{what}:\n{log.read_text(errors='replace')[-3000:]}")
        try:
            if ready():
                return
        except OSError:
            pass
        time.sleep(0.25)
    raise AssertionError(f"timed out waiting for {what}:\n{log.read_text(errors='replace')[-3000:]}")


def _genesis(directory: Path) -> tuple[dict, Path, Path]:
    """A genesis of one validator, dated now, which funds the account that
    sends; its file, and the key file of its validator."""
    validator, user = identities_v1.identity(VALIDATOR), identities_v1.identity(USER)
    state = chain_v1.first_state([(validator, chain_v1.STAKE)],
                                 {validator.address: chain_v1.FUNDS, user.address: chain_v1.FUNDS})
    genesis = chain_v1.genesis(state, timestamp=int(time.time()))
    path = directory / "genesis.json"
    path.write_bytes(keys.canonical_json(genesis))
    return genesis, path, node_v1.key_file(directory / "baker0.json", VALIDATOR)


async def _send(port: int, transactions: list) -> list[str]:
    """Each transaction, as the bytes of its canonical JSON, through the
    client of the explorer: the identifiers the node answers."""
    async with KernRpcClient(f"http://127.0.0.1:{port}") as client:
        return [(await client.inject_transaction(keys.canonical_json(tx)))["hash"] for tx in transactions]


async def _index(port: int, db_path: Path) -> None:
    conn = open_db(db_path)
    init_schema(conn)
    try:
        url = f"http://127.0.0.1:{port}"
        async with KernRpcClient(url) as client:
            indexer = Indexer(str(db_path), url)
            while await indexer.step(conn, client):
                pass
    finally:
        conn.close()


@pytest.fixture
def application(tmp_path, monkeypatch):
    """The application of the explorer on a database that does not exist
    yet; the environment and the application are put back after the test."""
    monkeypatch.setenv("HEIMDALL_DB", str(tmp_path / "heimdall.sqlite"))
    monkeypatch.setenv("HEIMDALL_INDEXER", "0")
    monkeypatch.setenv("KERN_RPC", "http://127.0.0.1:9")
    import kern_explorer.app as app_module
    importlib.reload(app_module)
    yield app_module
    monkeypatch.undo()
    importlib.reload(app_module)


def test_the_explorer_indexes_the_blocks_of_a_node_and_shows_each_transaction_under_its_identifier(tmp_path,
                                                                                                   application):
    genesis, genesis_file, key_file = _genesis(tmp_path)
    data_dir = tmp_path / "node"
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONUNBUFFERED="1")
    subprocess.run([sys.executable, "-m", "kern.node", "init", "--genesis", str(genesis_file), "--data-dir",
                    str(data_dir), "--sign-from-level", "1"], check=True, env=env, cwd=ROOT, capture_output=True)
    rpc, p2p = node_v1.free_ports(2)
    (tmp_path / "ports.txt").write_text(f"rpc {rpc}\np2p {p2p}\n")
    log = tmp_path / "node.log"
    user = identities_v1.identity(USER)
    with open(log, "w", encoding="utf-8") as out:
        process = subprocess.Popen(
            [sys.executable, "-m", "kern.node", "start", "--data-dir", str(data_dir), "--rpc-port", str(rpc),
             "--p2p-port", str(p2p), "--rpc-bind", "127.0.0.1", "--p2p-bind", "127.0.0.1",
             "--baker-key", str(key_file), "--block-time", str(BLOCK_TIME)],
            env=env, cwd=ROOT, stdout=out, stderr=subprocess.STDOUT)
        try:
            _wait(process, log, lambda: _get(rpc, "/chain/head")["level"] >= 1, "a first block")
            # The first transaction of the account carries its two keys (section 9.14), and the others wait
            # until a block holds it.
            first = chain_v1.sent(user, "transfer", 0, recipient=node_v1.RECIPIENT, amount=node_v1.AMOUNT,
                                  **chain_v1.carried(user))
            sent = [first]
            given = asyncio.run(_send(rpc, [first]))
            _wait(process, log, lambda: _get(rpc, f"/chain/nonce/{user.address}")["nonce"] == 1,
                  "the first transaction in a block")
            head = _get(rpc, "/chain/head")["level"]
            others = every_kind({"nonces": {user.address: 1}, "level": head}, user,
                                identities_v1.identity(VALIDATOR), identities_v1.identity(NEWER))
            sent += others
            given += asyncio.run(_send(rpc, others))
            _wait(process, log, lambda: _get(rpc, f"/chain/nonce/{user.address}")["nonce"] == len(sent),
                  "every transaction in a block")
            db_path = tmp_path / "heimdall.sqlite"
            asyncio.run(_index(rpc, db_path))
            conn = open_db(db_path)
            try:
                indexed = conn.execute("SELECT MAX(level) FROM blocks").fetchone()[0]
            finally:
                conn.close()
            answers = {level: _get(rpc, f"/chain/block/{level}") for level in range(indexed + 1)}
            held = [_get(rpc, f"/chain/{what}/{user.address}")[what] for what in ("balance", "nonce")]
            account, validators, health = asyncio.run(explorer_v1.pages(
                application, f"http://127.0.0.1:{rpc}", f"/api/account/{user.address}", "/validators", "/health"))
        finally:
            process.terminate()
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()

    # While the node ran, the explorer showed what it gave.
    assert [account.json()["balance"], account.json()["nonce"]] == held and held[1] == len(sent)
    assert account.json()["tx_count_sent"] == len(sent)
    assert identities_v1.identity(VALIDATOR).address in validators.text
    said = health.json()
    assert (said["node_reachable"], said["same_network"], said["node_network_id"]) == (True, True, NETWORK.hex())
    assert 0 <= said["indexer_lag_blocks"] == said["node_head_level"] - indexed

    # The node answered, for each transaction, the identifier the profile computes.
    ids = [schemas.transaction_id(NETWORK, tx).hex() for tx in sent]
    assert given == ids and len(set(ids)) == 16
    assert {tx["kind"] for tx in sent} == set(schemas.KINDS)

    # Every level the index holds is the block the node gives, under its hash, each transaction under the
    # identifier the node gives it, at its place.
    conn = open_db(db_path)
    try:
        for level, answer in answers.items():
            row = get_block(conn, level)
            assert row["hash"] == answer["hash"]
            rows = txs_in_block(conn, level)
            if level == 0:
                assert rows == [] and row["parent_hash"] is None
                continue
            assert row["parent_hash"] == answer["block"]["header"]["parent_hash"] == get_block(conn, level - 1)[
                "hash"]
            assert [r["hash"] for r in rows] == answer["transaction_ids"]
            assert [r["kind"] for r in rows] == [tx["kind"] for tx in answer["block"]["transactions"]]
        holding = {}
        for tx, identifier in zip(sent, ids):
            row = get_tx(conn, identifier)
            assert row is not None, tx["kind"]
            assert (row["kind"], row["sender"], row["nonce"], row["fee"]) == (
                tx["kind"], user.address, tx["nonce"], tx["fee"])
            answer = answers[row["block_level"]]
            assert answer["transaction_ids"][row["position"]] == identifier
            holding[identifier] = row["block_level"]
        assert conn.execute("SELECT COUNT(*) FROM txs").fetchone()[0] == 16
    finally:
        conn.close()

    # The pages show each transaction under its identifier.
    from fastapi.testclient import TestClient
    with TestClient(application.app) as client:
        for tx, identifier in zip(sent, ids):
            page = client.get(f"/tx/{identifier}")
            assert page.status_code == 200 and identifier in page.text and tx["kind"] in page.text
            assert identifier in client.get(f"/block/{holding[identifier]}").text
            assert identifier in client.get("/txs", params={"kind": tx["kind"]}).text
            assert f"/tx/{identifier}" in client.get("/search", params={"q": identifier}).text
            assert identifier in client.get(f"/api/tx/{identifier}").text
        account = client.get(f"/account/{user.address}")
        assert account.status_code == 200 and user.address in account.text
        assert sum(identifier in account.text for identifier in ids) == 16
        for level, answer in answers.items():
            assert answer["hash"] in client.get(f"/block/{level}").text
