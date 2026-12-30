# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What Heimdall asks its node, how often, and what it makes of each answer.

The interface of the node bounds the reads of each client (kern/rpc.py),
and Heimdall is one client of its node: the indexer and the pages read it
from one address. Each has a part of its own, and neither takes from the
part of the other.

The chains are built and served as in tests/test_heimdall_indexer_v1.py:
stored as a node stores them, behind the interface of a node in this
process."""

from __future__ import annotations

import asyncio
import importlib
import json
import math
import os
import re
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx
import pytest
from aiohttp import web

import chain_v1
import explorer_v1
import identities_v1
import node_v1
from kern import keys
from kern.node import Node
from kern import rpc as kern_rpc
from kern.rpc import build_app
from kern_explorer import indexer as indexer_module
from kern_explorer import reads
from kern_explorer.client import KernRpcClient, KernRpcError
from kern_explorer.db import latest_indexed_level, open_db, upsert_account
from kern_explorer.indexer import Indexer

ROOT = Path(__file__).resolve().parent.parent
NETWORK = identities_v1.NETWORK


def _answering(body: str, status: int = 200, headers: Optional[dict] = None,
               content_type: str = "application/json") -> web.Application:
    """What answers every path with one answer."""
    async def answer(_request: web.Request) -> web.Response:
        return web.Response(text=body, status=status, headers=headers or {}, content_type=content_type)
    app = web.Application()
    app.router.add_route("*", "/{path:.*}", answer)
    return app


@pytest.fixture
def one_block(tmp_path):
    """One final block of four validators, stored: a chain of its own for
    a test that sends a transaction."""
    built = node_v1.stored(tmp_path / "stored", 1, count=4)
    built.directory = tmp_path / "stored"
    yield built
    built.storage.close()


# ---------------------------------------------------------------------------
# What the client sends, and what it makes of an answer
# ---------------------------------------------------------------------------

def _spaced(tx: dict) -> bytes:
    return json.dumps(tx, sort_keys=True).encode()


def _in_another_order(tx: dict) -> bytes:
    return json.dumps(dict(sorted(tx.items(), reverse=True)), separators=(",", ":")).encode()


def _a_member_twice(tx: dict) -> bytes:
    return keys.canonical_json(tx)[:-1] + b',"amount":' + str(tx["amount"]).encode() + b"}"


@pytest.mark.parametrize("written", [_spaced, _in_another_order, _a_member_twice])
def test_a_transaction_is_sent_as_the_bytes_its_sender_wrote(one_block, written):
    """The client neither decodes nor encodes what it sends: bytes that are
    not the canonical form of a transaction reach the node as they are, and
    the node refuses them; the canonical bytes of the same transaction are
    taken."""
    node = explorer_v1.node(one_block)
    tx = node_v1.transfer(node.chain.state, one_block.validators[1])
    assert json.loads(written(tx)) == tx and written(tx) != keys.canonical_json(tx)

    async def go(url: str) -> dict:
        async with KernRpcClient(url) as client:
            with pytest.raises(KernRpcError) as refused:
                await client.inject_transaction(written(tx))
            assert refused.value.status == 400 and "not_canonical" in refused.value.body
            assert (await client.mempool())["size"] == 0
            return await client.inject_transaction(keys.canonical_json(tx))
    assert len(explorer_v1.serve(build_app(node), go)["hash"]) == 96
    assert node.storage.mempool_size() == 1


@pytest.mark.parametrize("body", ["<html>a page</html>", "", "{", "[1,", "[" * 200_000])
def test_an_answer_that_is_not_json_is_an_error_of_the_interface(body):
    async def go(url: str) -> list:
        said = []
        async with KernRpcClient(url) as client:
            for ask in (client.head, client.health, client.governance, lambda: client.inject_transaction(b"{}")):
                with pytest.raises(KernRpcError) as error:
                    await ask()
                said.append((error.value.status, error.value.body, error.value.retry_after))
        return said
    said = explorer_v1.serve(_answering(body, content_type="text/html"), go)
    assert said == [(200, "an answer that is not JSON", None)] * 4


@pytest.mark.parametrize("header, delay", [
    ("10", 10.0), ("0", 0.0), (None, None), ("", None), ("-1", None), ("1.5", None), ("\u00b2", None),
    ("Wed, 21 Oct 2026 07:28:00 GMT", None), ("9" * 40, None)])
def test_a_refusal_carries_the_delay_the_node_joins_to_it(header, delay):
    """`Retry-After`, in whole seconds, as kern/rpc.py writes it."""
    headers = {} if header is None else {"Retry-After": header}

    async def go(url: str) -> KernRpcError:
        async with KernRpcClient(url) as client:
            with pytest.raises(KernRpcError) as refused:
                await client.head()
            return refused.value
    refused = explorer_v1.serve(_answering('{"error": "rate limit exceeded"}', 429, headers), go)
    assert (refused.status, refused.retry_after) == (429, delay)


# ---------------------------------------------------------------------------
# How often: a part for the indexer, a part for the pages
# ---------------------------------------------------------------------------

class Clock:
    """A clock a test moves."""

    def __init__(self) -> None:
        self.now = 1_000.0

    def __call__(self) -> float:
        return self.now


def test_a_part_of_the_reads_is_a_number_of_them_within_any_window():
    clock = Clock()
    budget = reads.ReadBudget(3, 10.0, clock)
    assert [budget.take(), budget.take(2), budget.take()] == [True, True, False]
    assert budget.free_in_s() == 10.0
    clock.now += 4.0
    assert not budget.take() and budget.free_in_s() == 6.0
    clock.now += 6.0
    assert budget.take(3) and not budget.take()                 # the three of the first moment are out of the window
    clock.now += 9.999
    assert not budget.take() and 0.0 < budget.free_in_s() <= 0.01
    clock.now += 0.001
    assert budget.take()
    assert not budget.take(3) and budget.free_in_s(2) < budget.free_in_s(3)


def test_the_parts_of_the_explorer_fit_in_the_reads_the_node_gives_one_client():
    """The indexer, the accounts the pages ask for, and the two answers the
    pages keep, the validators and the state of governance, which are read
    once in the time an answer is kept."""
    assert reads.NODE_WINDOW_S == kern_rpc.RATE_LIMIT_WINDOW_S
    assert reads.INDEXER_READS_MAX + reads.PAGE_READS_MAX + _kept_reads() < kern_rpc.READ_RATE_LIMIT_MAX


def _kept_reads() -> int:
    """How many times one process reads the validators and the state of
    governance at most within the window of the node."""
    return 2 * (math.ceil(reads.NODE_WINDOW_S / reads.PAGE_KEPT_S) + 1)


def test_the_guide_shares_the_reads_of_one_client_between_the_processes_of_its_example():
    """Several processes of Heimdall that read one node from one address
    are one client of it. The guide gives the rule, and an indexer with
    read replicas: the part of each is what one process has, divided by
    their number and even, since an account takes two reads. With the part
    each has by itself, they would not fit."""
    text = (ROOT / "docs" / "setup-heimdall-operator.md").read_text(encoding="utf-8")
    guide = " ".join(text.split())
    assert f"| `HEIMDALL_PAGE_READS` | `{reads.PAGE_READS_MAX}` |" in guide
    processes = 1 + len(set(re.findall(r"heimdall-replica@(\d+)", guide)))
    part, kept = reads.PAGE_READS_MAX // processes // 2 * 2, _kept_reads()
    total = reads.INDEXER_READS_MAX + processes * (part + kept)
    assert processes == 4 and total <= kern_rpc.READ_RATE_LIMIT_MAX
    assert reads.INDEXER_READS_MAX + processes * (reads.PAGE_READS_MAX + kept) > kern_rpc.READ_RATE_LIMIT_MAX
    for said in (f"{kern_rpc.READ_RATE_LIMIT_MAX} reads within {kern_rpc.RATE_LIMIT_WINDOW_S:.0f} seconds",
                 f"{reads.INDEXER_READS_MAX} for the process that indexes",
                 f"at most {kept} for each process",
                 f"{reads.INDEXER_READS_MAX} + {processes} \u00d7 ({part} + {kept}) = {total}"):
        assert said in guide.split("**Several processes before one node**")[-1].split("Start with T1.")[0], said
    assert set(re.findall(r"HEIMDALL_PAGE_READS=(\d*)", guide)) == {str(part)}
    replicas = [line for line in text.splitlines() if re.search(r"HEIMDALL_INDEXER=0.* heimdall$", line)]
    assert replicas and all(f"HEIMDALL_PAGE_READS={part}" in line for line in replicas)


def _loop(db_path: Path, url: str, levels: int, meanwhile: Optional[Callable[[], Any]] = None) -> Any:
    """The loop of the indexer before a node, until the index holds
    `levels` levels above level 0: what `meanwhile` gives at each look."""
    async def going() -> list:
        indexer = Indexer(str(db_path), url, poll_interval_s=0.01)
        task = asyncio.create_task(indexer.run())
        seen, ends = [], time.monotonic() + 60
        try:
            while time.monotonic() < ends:
                await asyncio.sleep(0.05)
                conn = open_db(db_path)
                try:
                    head = latest_indexed_level(conn)
                finally:
                    conn.close()
                if meanwhile is not None:
                    seen.append(await meanwhile())
                if head >= levels:
                    return seen
            raise AssertionError(f"the index holds {head} levels of {levels} after 60 seconds")
        finally:
            indexer.stop()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
    return going()


def _counting(node: Node, statuses: dict, **limits: Any) -> web.Application:
    """The interface of a node, which counts its answers by path and
    status; `limits` are those of its reads."""
    app = build_app(node, **limits)

    @web.middleware
    async def count(request: web.Request, handler: Any) -> web.StreamResponse:
        answer = await handler(request)
        kind = "/".join(request.path.split("/")[:3])
        statuses[(kind, answer.status)] = statuses.get((kind, answer.status), 0) + 1
        return answer
    app.middlewares.insert(0, count)
    return app


@pytest.fixture(scope="module")
def long_chain(tmp_path_factory):
    """Ninety final blocks of one validator, stored."""
    directory = tmp_path_factory.mktemp("long")
    built = node_v1.stored(directory, 90, transactions=lambda state: [])
    built.directory = directory
    yield built
    built.storage.close()


def test_the_indexer_waits_the_delay_the_node_joins_to_its_refusal(long_chain, tmp_path, monkeypatch):
    """A node that gives one client 40 reads within two seconds, and says
    to wait two seconds beyond: the indexer, whose own part is made larger
    than that here, waits what the node says and writes every level."""
    monkeypatch.setattr(indexer_module, "INDEXER_READS_MAX", 10_000)
    slept = []

    class Noted:
        def __getattr__(self, name: str) -> Any:
            return getattr(asyncio, name)

        async def sleep(self, seconds: float) -> None:
            slept.append(seconds)
            await asyncio.sleep(seconds)
    monkeypatch.setattr(indexer_module, "asyncio", Noted())
    statuses: dict = {}
    app = _counting(explorer_v1.node(long_chain), statuses, read_rate_limit_max=40, rate_limit_window_s=2.0)
    explorer_v1.serve(app, lambda url: _loop(tmp_path / "heimdall.sqlite", url, 90))
    refused = sum(times for (_, status), times in statuses.items() if status == 429)
    assert refused >= 2 and [seconds for seconds in slept if seconds != 0.01] == [2.0] * refused
    assert statuses[("/chain/block", 200)] == 91


@pytest.mark.parametrize("said, waited", [(10.0, 10.0), (0.0, 1.0), (3600.0, 30.0), (None, None)])
def test_the_delay_of_the_node_is_followed_within_the_bounds_of_the_loop(tmp_path, monkeypatch, said, waited):
    """The same delay each time, where an error without one is waited twice
    as long each time."""
    from test_heimdall_indexer_v1 import _run

    class Bounding:
        async def health(self) -> Any:
            raise KernRpcError(429, "rate limit exceeded", "http://unused", said)
    assert _run(tmp_path / "heimdall.sqlite", monkeypatch, Bounding(), 4) == (
        [waited] * 4 if waited is not None else [1.0, 2.0, 4.0, 8.0])


def test_an_index_that_catches_up_stays_within_its_part(long_chain, tmp_path, monkeypatch):
    """A node that gives one client 60 reads within a second, 40 of them
    the part of the indexer: before ninety levels, the loop goes on by
    itself when its part is spent, and the node refuses nothing, neither
    to the indexer nor to what else the explorer reads."""
    monkeypatch.setattr(indexer_module, "INDEXER_READS_MAX", 40)
    monkeypatch.setattr(indexer_module, "NODE_WINDOW_S", 1.0)
    statuses: dict = {}
    address = long_chain.validators[0].address

    async def go(url: str) -> list:
        async with KernRpcClient(url) as client:
            async def balance() -> int:
                await asyncio.sleep(0.05)
                return (await client.balance(address))["balance"]
            return await _loop(tmp_path / "heimdall.sqlite", url, 90, balance)
    app = _counting(explorer_v1.node(long_chain), statuses, read_rate_limit_max=60, rate_limit_window_s=1.0)
    seen = explorer_v1.serve(app, go)
    assert {status for _, status in statuses} == {200}, statuses
    assert statuses[("/chain/block", 200)] == 91                          # one read for each level
    assert statuses[("/chain/head", 200)] < 60                            # and one of the head for many levels
    assert len(seen) > 5 and len(set(seen)) == 1 and seen[0] > 0


# ---------------------------------------------------------------------------
# What the pages read from the node
# ---------------------------------------------------------------------------

GOOD = chain_v1.address("somebody the index does not hold")
ELSEWHERE = "77" * 32


def _damaged(address: str) -> str:
    """An address whose last character is another one: its form holds, its checksum does not."""
    return address[:-1] + ("2" if address[-1] != "2" else "3")


@pytest.fixture(scope="module")
def two_blocks(tmp_path_factory):
    """Two final blocks of four validators, stored, each with a transfer of the first."""
    directory = tmp_path_factory.mktemp("two")
    built = node_v1.stored(directory, 2, count=4)
    built.directory = directory
    yield built
    built.storage.close()


explorer = pytest.fixture(explorer_v1.loaded)


def _within_one_window(explorer, monkeypatch) -> None:
    """Every page is viewed at the same moment, however long the machine takes to serve them: the part of the pages is
    that of the 10 seconds before, and a slow machine would pass them."""
    monkeypatch.setattr(explorer, "READS", reads.PageReads(Clock(), explorer.READS._budget.most))


def test_the_views_of_pages_leave_the_indexer_its_reads(two_blocks, explorer, monkeypatch):
    """The pages of accounts viewed far beyond what the node gives one
    client within 10 seconds: the node refuses nothing, the indexer goes
    on, the validators are still shown, and `/health` says the node is
    reached. An account beyond the part of the pages has no balance on its
    page, which says why; one that is asked for again is not read again."""
    _within_one_window(explorer, monkeypatch)
    statuses: dict = {}
    held = two_blocks.validators[0].address
    others = [chain_v1.address(f"visitor {number}") for number in range(400)]

    async def go(url: str) -> None:
        await explorer_v1.indexed(explorer, url)
        statuses.clear()
        first, *again = await explorer_v1.pages(explorer, url, *[f"/account/{held}"] * 100)
        assert explorer_v1.figures(first)[0].endswith(" KRN") and {page.text for page in again} == {first.text}
        assert statuses == {("/chain/health", 200): 1, ("/chain/balance", 200): 1, ("/chain/nonce", 200): 1}
        seen = await explorer_v1.pages(explorer, url, *[f"/account/{address}" for address in others])
        shown = [page for page in seen if page.status_code == 200]
        assert len(shown) == reads.PAGE_READS_MAX // 2 - 1
        assert {explorer_v1.figures(page)[0] for page in shown} == {"0 KRN"}
        beyond = [page for page in seen if page.status_code != 200]
        assert {page.status_code for page in beyond} == {503} and reads.BOUNDED in beyond[0].json()["detail"]
        validators, health = await explorer_v1.pages(explorer, url, "/validators", "/health")
        assert validators.text.count('<a href="/account/') == 4 and "Nothing came" not in explorer_v1.said(validators)
        assert health.json()["node_reachable"] is True and health.json()["node_head_level"] == 2
        assert sum(statuses.values()) - statuses[("/chain/health", 200)] == reads.PAGE_READS_MAX + 1
        conn = open_db(explorer.DB_PATH)
        try:
            async with KernRpcClient(url) as client:
                assert await Indexer(explorer.DB_PATH, url).step(conn, client) is False
        finally:
            conn.close()
        assert {status for _, status in statuses} == {200}
    explorer_v1.serve(_counting(explorer_v1.node(two_blocks), statuses), go)


@pytest.mark.parametrize("given, shown, why", [
    (None, reads.PAGE_READS_MAX // 2, "is over the bound for a few seconds"),
    (str(reads.PAGE_READS_MAX), reads.PAGE_READS_MAX // 2, "is over the bound for a few seconds"),
    ("36", 18, "is over the bound for a few seconds"), ("3", 1, "is over the bound for a few seconds"),
    ("1", 0, "is set to read no account from its node"), ("0", 0, "is set to read no account from its node")])
def test_a_process_reads_accounts_within_the_part_it_is_given(explorer, monkeypatch, given, shown, why):
    """HEIMDALL_PAGE_READS is the part of one process: two reads for each
    account, and past it a page says why it has no balance. A part that
    holds no account is not one that will have room in a few seconds."""
    if given is not None:
        monkeypatch.setenv("HEIMDALL_PAGE_READS", given)
        importlib.reload(explorer)
    _within_one_window(explorer, monkeypatch)

    async def go(url: str) -> list:
        return await explorer_v1.pages(explorer, url, *[
            f"/account/{chain_v1.address(f'visitor {number}')}" for number in range(shown + 2)], "/validators")
    *accounts, validators = explorer_v1.serve(_a_node(), go)
    assert [page.status_code for page in accounts] == [200] * shown + [503] * 2
    assert why in accounts[-1].json()["detail"]
    assert GOOD in validators.text


@pytest.mark.parametrize("given", ["", " 36", "-1", str(reads.PAGE_READS_MAX + 1), "1.5", "+5", "1_0", "many",
                                   "\u0663", "9" * 5_000])
def test_a_part_that_is_not_a_whole_number_up_to_the_one_without_it_is_refused(explorer, monkeypatch, given):
    monkeypatch.setenv("HEIMDALL_PAGE_READS", given)
    with pytest.raises(SystemExit) as refused:
        importlib.reload(explorer)
    assert str(refused.value).startswith("Heimdall does not start: HEIMDALL_PAGE_READS is a whole number from 0 to "
                                         f"{reads.PAGE_READS_MAX}, ")


def test_heimdall_says_in_one_sentence_why_it_does_not_start(tmp_path):
    env = {**os.environ, "HEIMDALL_PAGE_READS": "200", "HEIMDALL_DB": str(tmp_path / "heimdall.sqlite"),
           "HEIMDALL_INDEXER": "0", "HEIMDALL_PORT": "0"}
    code = ("import sys, uvicorn; uvicorn.run = lambda *_, **__: print('it runs'); "
            "from kern_explorer.app import main; sys.exit(main())")
    ended = subprocess.run([sys.executable, "-B", "-c", code], env=env, cwd=ROOT, capture_output=True, text=True,
                           timeout=120)
    assert ended.returncode == 1 and ended.stdout == ""
    assert len(ended.stderr.splitlines()) == 1 and "HEIMDALL_PAGE_READS" in ended.stderr and "'200'" in ended.stderr


def test_heimdall_says_in_one_sentence_that_it_does_not_read_an_index_of_another_format(tmp_path):
    """As a node says what it does not start on: one line, the code 1, and
    the file as it was. On a new file the same program runs."""
    path = tmp_path / "heimdall.sqlite"
    conn = sqlite3.connect(path)
    conn.executescript("PRAGMA journal_mode = WAL; CREATE TABLE blocks (level INTEGER PRIMARY KEY);")
    conn.close()
    before = path.read_bytes()
    code = ("import sys, uvicorn; uvicorn.run = lambda *_, **__: print('it runs'); "
            "from kern_explorer.app import main; sys.exit(main())")

    def ended(database):
        env = {**os.environ, "HEIMDALL_DB": str(database), "HEIMDALL_INDEXER": "0", "HEIMDALL_PORT": "0"}
        return subprocess.run([sys.executable, "-B", "-c", code], env=env, cwd=ROOT, capture_output=True, text=True,
                              timeout=120)
    refused = ended(path)
    assert (refused.returncode, refused.stdout, len(refused.stderr.splitlines())) == (1, "", 1), refused
    assert refused.stderr.startswith("Heimdall does not start: this database holds an index of the format 0, ")
    assert refused.stderr.endswith("Start Heimdall on a new file (HEIMDALL_DB)\n")
    assert path.read_bytes() == before and sorted(entry.name for entry in tmp_path.iterdir()) == [path.name]
    runs = ended(tmp_path / "new.sqlite")
    assert (runs.returncode, runs.stdout, runs.stderr) == (0, "it runs\n", "")


def test_a_read_is_kept_for_a_time_and_shared(two_blocks, explorer, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(explorer, "READS", reads.PageReads(clock))
    statuses: dict = {}
    page = f"/account/{two_blocks.validators[0].address}"

    async def go(url: str) -> None:
        for path, kind in ((page, "/chain/balance"), ("/validators", "/chain/validators"),
                           ("/governance", "/chain/governance")):
            await asyncio.gather(*[explorer_v1.pages(explorer, url, path) for _ in range(20)])      # at the same time
            assert statuses[(kind, 200)] == 1, kind
            clock.now += reads.PAGE_KEPT_S - 0.001
            await explorer_v1.pages(explorer, url, path)
            assert statuses[(kind, 200)] == 1, kind
            clock.now += 0.001
            await explorer_v1.pages(explorer, url, path)
            assert statuses[(kind, 200)] == 2, kind
    explorer_v1.serve(_counting(explorer_v1.node(two_blocks), statuses), go)


def test_the_probe_asks_the_node_once_a_second_whoever_asks(two_blocks, explorer, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(explorer, "READS", reads.PageReads(clock))
    statuses: dict = {}

    async def go(url: str) -> None:
        await asyncio.gather(*[explorer_v1.pages(explorer, url, "/health") for _ in range(20)])
        clock.now += reads.HEALTH_KEPT_S - 0.001
        await explorer_v1.pages(explorer, url, "/health")
        assert statuses == {("/chain/health", 200): 1}
        clock.now += 0.001
        await explorer_v1.pages(explorer, url, "/health")
        assert statuses == {("/chain/health", 200): 2}
    explorer_v1.serve(_counting(explorer_v1.node(two_blocks), statuses), go)


def test_what_is_kept_is_bounded(monkeypatch):
    monkeypatch.setattr(reads, "PAGE_KEPT_MOST", 3)
    kept = reads.PageReads()
    asked = []

    async def go() -> None:
        for name in ("a", "b", "c", "d", "d", "a"):
            async def ask(name: str = name) -> str:
                asked.append(name)
                return name
            assert (await kept.read(name, 0, ask)).value == name
    asyncio.run(go())
    assert asked == ["a", "b", "c", "d", "a"] and len(kept._kept) == 3


@pytest.mark.parametrize("leaves", [0, 1], ids=["the first", "the second"])
def test_a_visitor_who_leaves_does_not_end_the_read_of_the_others(leaves):
    """Two visitors wait for one read of the node, and one of them leaves:
    the other has the answer, and it is kept."""
    kept, asked = reads.PageReads(), []

    async def go() -> None:
        answered = asyncio.Event()

        async def ask() -> str:
            asked.append(True)
            await answered.wait()
            return "given"
        visitors = [asyncio.ensure_future(kept.read("a", 2, ask)) for _ in range(2)]
        while not asked:
            await asyncio.sleep(0)
        visitors.pop(leaves).cancel()
        await asyncio.sleep(0)
        answered.set()
        assert await asyncio.gather(*visitors, return_exceptions=True) == [reads.Read("given")]
        assert await kept.read("a", 2, ask) == reads.Read("given") and len(asked) == 1
    asyncio.run(go())


@pytest.mark.parametrize("error, why", [
    (KernRpcError(0, "All connection attempts failed", "http://unused"), "the node cannot be reached"),
    (KernRpcError(429, "rate limit exceeded", "http://unused", 10.0), "the node bounds how often it is read"),
    (reads.NoAnswer(reads.ANOTHER_NETWORK), reads.ANOTHER_NETWORK)])
def test_a_failure_is_kept_as_an_answer_is(error, why):
    """A node that fails is not asked again by each view of a page."""
    clock = Clock()
    kept, asked = reads.PageReads(clock), []

    async def ask() -> None:
        asked.append(clock.now)
        raise error

    async def go() -> None:
        for passed, times in ((0.0, 1), (0.0, 1), (reads.PAGE_KEPT_S - 0.001, 1), (0.001, 2)):
            clock.now += passed
            read = await kept.read("a", 0, ask)
            assert read.value is None and why in read.why and len(asked) == times
    asyncio.run(go())


def test_the_validators_are_those_the_node_gives_in_one_read(two_blocks, explorer):
    """The page of the validators and its route show the validators of the
    next level with the weight the node gives each, the highest first,
    those of equal weight by their address, whatever their order there, and
    the last level of the index that names each, which a transaction of
    anybody moves and which is no sign that a validator is up: one request
    to `/chain/validators`, however many there are."""
    node = explorer_v1.node(two_blocks)
    weights = dict(zip((pair.address for pair in two_blocks.validators), (5, 7_000_000, 7_000_000, 9)))
    ranked = sorted(weights, key=lambda address: (-weights[address], address))
    node.chain.state["consensus_set"] = [{"address": address, "stake": weights[address]}
                                         for address in sorted(weights, reverse=True)]
    statuses: dict = {}

    async def go(url: str) -> list:
        await explorer_v1.indexed(explorer, url)
        statuses.clear()
        return await explorer_v1.pages(explorer, url, "/validators", "/api/validators")
    page, given = explorer_v1.serve(_counting(node, statuses), go)
    assert statuses == {("/chain/health", 200): 1, ("/chain/validators", 200): 1}
    assert page.status_code == given.status_code == 200
    assert re.findall(r'<a href="/account/(kn1\w+)"', page.text) == ranked
    assert re.findall(r'<td class="p-2 text-right font-mono">([^<]*)</td>', page.text) == [
        "7 KRN", "7 KRN", "0.000009 KRN", "0.000005 KRN"]
    conn = open_db(explorer.DB_PATH)
    try:
        last = {row["address"]: row["last_seen_level"] for row in conn.execute("SELECT * FROM accounts")}
    finally:
        conn.close()
    assert given.json() == [{"address": address, "stake": weights[address], "last_named_level": last.get(address)}
                            for address in ranked]
    shown = page.text.split("</main>")[0]
    assert re.findall(r"<th [^>]*>([^<]*)</th>", shown) == ["Address", "Weight", "Last named at level"]
    assert re.findall(r'<td class="p-2 text-right">([^<]*)</td>', page.text) == [
        str(last.get(address, "&mdash;")) for address in ranked]
    assert set(ranked) & set(last) and set(ranked) - set(last)              # some are named, some are not


@pytest.mark.parametrize("body", ['{"validators": []}', "[7]", '[{"address": "kn1", "stake": 1}]',
                                  json.dumps([{"address": GOOD, "stake": -1}]), json.dumps([{"address": GOOD}])])
def test_validators_that_are_not_those_of_a_node_are_not_shown(explorer, body):
    async def go(url: str) -> list:
        return await explorer_v1.pages(explorer, url, "/validators", "/api/validators")
    page, given = explorer_v1.serve(_a_node(validators=body), go)
    assert page.status_code == 200 and reads.NOT_A_NODE in explorer_v1.said(page) and "/account/" not in page.text
    assert given.status_code == 503 and reads.NOT_A_NODE in given.json()["detail"]


def _a_node(network: str = NETWORK.hex(), level: Any = 2, **given: Any) -> web.Application:
    """What answers as the interface of a node, with the answers a test
    gives in place of its own: a text for a path, or a pair of a status
    and a text."""
    answers = {"health": json.dumps({"ok": True, "network_id": network, "level": level}),
               "validators": json.dumps([{"address": GOOD, "stake": 5}]), "governance": '{"parameters": {}}',
               "balance": '{"balance": 5}', "nonce": '{"nonce": 3}', **given}

    async def answer(request: web.Request) -> web.Response:
        said = answers[request.match_info["what"]]
        status, body = said if isinstance(said, tuple) else (200, said)
        return web.Response(text=body, status=status, content_type="application/json")
    app = web.Application()
    app.router.add_get("/chain/{what}", answer)
    app.router.add_get("/chain/{what}/{address}", answer)
    return app


def test_an_account_the_node_knows_and_the_index_does_not_has_its_page_and_its_route(explorer):
    async def go(url: str) -> list:
        return await explorer_v1.pages(explorer, url, f"/account/{GOOD}", f"/api/account/{GOOD}", f"/search?q={GOOD}")
    page, given, search = explorer_v1.serve(_a_node(), go)
    assert (page.status_code, given.status_code, search.status_code) == (200, 200, 200)
    assert explorer_v1.figures(page)[:2] == ["0.000005 KRN", "3"]
    assert (given.json()["address"], given.json()["balance"], given.json()["nonce"]) == (GOOD, 5, 3)
    assert "why" not in given.json()
    assert f'href="/account/{GOOD}"' in search.text and "0.000005 KRN" in search.text


@pytest.mark.parametrize("given, why", [
    ({"balance": '{"balance": -1}'}, reads.NOT_A_NODE), ({"balance": '{"balance": true}'}, reads.NOT_A_NODE),
    ({"balance": '{"balance": 1.5}'}, reads.NOT_A_NODE), ({"balance": '{"balance": "7"}'}, reads.NOT_A_NODE),
    ({"balance": "{}"}, reads.NOT_A_NODE), ({"nonce": '{"nonce": -1}'}, reads.NOT_A_NODE),
    ({"nonce": "[1]"}, reads.NOT_A_NODE), ({"nonce": "<html>"}, reads.NOT_A_NODE),
    ({"balance": (429, "{}")}, "the node bounds how often it is read"),
    ({"nonce": (500, "{}")}, "with the status 500"), ({"network": ELSEWHERE}, reads.ANOTHER_NETWORK),
    ({"network": "no network"}, reads.NOT_A_NODE), ({"health": "[]"}, reads.NOT_A_NODE)])
def test_an_account_shows_nothing_of_a_node_that_gives_no_balance_and_nonce_of_its_network(explorer, given, why):
    """The page of an account the index holds shows a dash for both, and
    says why; its route gives null for both, and why; for an account the
    index does not hold, both answer that nothing is known of it, and why."""
    held = chain_v1.address("somebody the index holds")
    conn = open_db(explorer.DB_PATH)
    try:
        upsert_account(conn, address=held, tx_count_sent=4, last_seen_level=1, balance=20_000_000, nonce=8)
    finally:
        conn.close()

    async def go(url: str) -> list:
        return await explorer_v1.pages(explorer, url, f"/account/{held}", f"/api/account/{held}", f"/search?q={held}",
                            f"/account/{GOOD}", f"/api/account/{GOOD}")
    page, route, search, no_page, no_route = explorer_v1.serve(_a_node(**given), go)
    assert page.status_code == route.status_code == search.status_code == 200
    assert explorer_v1.figures(page)[:3] == ["\u2014", "\u2014", "4"] and why in explorer_v1.said(page)
    assert (route.json()["balance"], route.json()["nonce"], route.json()["tx_count_sent"]) == (None, None, 4)
    assert why in route.json().get("why", "")
    assert "Balance \u2014" in explorer_v1.said(search) and "KRN" not in explorer_v1.said(search)
    assert no_page.status_code == no_route.status_code == 503
    assert why in no_page.json()["detail"] and why in no_route.json()["detail"]


@pytest.mark.parametrize("network, address", [
    (NETWORK, _damaged(GOOD)), (NETWORK, chain_v1.address("somebody", bytes.fromhex(ELSEWHERE))),
    (NETWORK, "kn1alice"), (None, GOOD)], ids=["damaged", "of another network", "of another form", "no network"])
def test_what_is_no_address_of_the_network_of_the_index_has_no_page_of_an_account(explorer, network, address):
    """A damaged address, one of another network, and any address while the
    index holds no network: no page, no route, no match, and nothing asked
    of the node, which would answer a balance of zero."""
    if network is None:
        conn = open_db(explorer.DB_PATH)
        try:
            conn.execute("DELETE FROM meta WHERE key = 'network_id'")
        finally:
            conn.close()

    async def go(url: str) -> list:
        return await explorer_v1.pages(explorer, url, f"/account/{address}", f"/api/account/{address}",
                                       f"/search?q={address}")
    statuses: dict = {}
    app = _a_node()

    @web.middleware
    async def count(request: web.Request, handler: Any) -> web.StreamResponse:
        statuses[request.path] = True
        return await handler(request)
    app.middlewares.append(count)
    page, route, search = explorer_v1.serve(app, go)
    assert page.status_code == route.status_code == 404
    assert "not an address of the network this index holds" in page.json()["detail"] or network is None
    assert search.status_code == 200 and f'href="/account/{address}"' not in search.text
    assert statuses == {}


@pytest.mark.parametrize("node, said", [
    (_a_node, {"node_reachable": True, "node_head_level": 2, "node_network_id": NETWORK.hex(), "same_network": True,
               "indexer_lag_blocks": 3}),
    (lambda: _a_node(network=ELSEWHERE), {"node_reachable": True, "node_head_level": 2, "node_network_id": ELSEWHERE,
                                          "same_network": False, "indexer_lag_blocks": None}),
    (lambda: _answering("{}", 429, {"Retry-After": "10"}), {
        "node_reachable": True, "node_head_level": None, "node_network_id": None, "same_network": None,
        "indexer_lag_blocks": None}),
    (lambda: _answering("<html>a page</html>", content_type="text/html"), {
        "node_reachable": False, "node_head_level": None, "node_network_id": None, "same_network": None}),
    (lambda: _answering("[1]"), {"node_reachable": False, "node_head_level": None, "node_network_id": None}),
    (lambda: _answering("{}", 502), {"node_reachable": False, "node_head_level": None}),
    (lambda: _a_node(level="2"), {"node_reachable": False, "node_head_level": None})])
def test_health_says_what_the_node_is_and_of_which_network(explorer, node, said):
    async def go(url: str) -> list:
        return await explorer_v1.pages(explorer, url, "/health")
    answer = explorer_v1.serve(node(), go)[0]
    assert answer.status_code == 200
    given = answer.json()
    assert given["network_id"] == NETWORK.hex()
    assert {name: given[name] for name in said} == said


def test_health_of_a_node_that_cannot_be_reached(explorer):
    given = asyncio.run(explorer_v1.pages(explorer, "http://127.0.0.1:9", "/health"))[0].json()
    assert (given["node_reachable"], given["node_head_level"], given["node_network_id"], given["same_network"]) == (
        False, None, None, None)


@pytest.mark.parametrize("url", ["http://127.0.0.1:99999", "http://127.0.0.1:-1", "http://127.0.0.1:port",
                                 "http://[::1", "http://127.0.0.1\n", "http://127.0.0.1:9/\udcff", "127.0.0.1:8732",
                                 "http://", ""], ids=ascii)
def test_an_address_that_leads_nowhere_is_a_node_that_cannot_be_reached(explorer, monkeypatch, url):
    """A KERN_RPC that is badly written, a byte that is not UTF-8
    included: the probe says that the node is not reached, and the pages
    why they show nothing of it."""
    conn = open_db(explorer.DB_PATH)
    try:
        upsert_account(conn, address=GOOD, tx_count_sent=4)
    finally:
        conn.close()
    monkeypatch.setenv("KERN_RPC", url)
    importlib.reload(explorer)
    paths = ("/health", "/validators", "/governance", f"/account/{GOOD}", f"/api/account/{GOOD}", f"/search?q={GOOD}",
             "/api/validators")

    async def go() -> list:
        transport = httpx.ASGITransport(app=explorer.app, raise_app_exceptions=False)
        async with httpx.AsyncClient(transport=transport, base_url="http://heimdall") as visitor:
            return [await visitor.get(path) for path in paths]
    given = asyncio.run(go())
    assert [answer.status_code for answer in given] == [200] * 6 + [503]
    assert given[0].json()["node_reachable"] is False
    for path, answer in zip(paths[1:], given[1:]):
        assert "the node cannot be reached" in answer.text or path.startswith("/search"), path


@pytest.mark.parametrize("node, shown", [
    (lambda: _a_node(governance='{"parameters": {"quorum": 41}}'), '"quorum": 41'),
    (lambda: _a_node(governance="<html>"), reads.NOT_A_NODE), (lambda: _answering("<html>"), reads.NOT_A_NODE),
    (lambda: _a_node(governance=(429, "{}")), "the node bounds how often it is read"),
    (lambda: _a_node(network=ELSEWHERE, governance='{"parameters": {"quorum": 41}}'), reads.ANOTHER_NETWORK)])
def test_the_page_of_governance_shows_what_a_node_of_the_network_gives_or_says_why_not(explorer, node, shown):
    async def go(url: str) -> list:
        return await explorer_v1.pages(explorer, url, "/governance")
    page = explorer_v1.serve(node(), go)[0]
    assert page.status_code == 200 and shown in explorer_v1.said(page)
    assert ("quorum" in page.text) == (shown == '"quorum": 41')
