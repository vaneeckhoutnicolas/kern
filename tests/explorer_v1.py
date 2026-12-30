# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Helpers of the tests of Heimdall: the application of the explorer, in
this process, before the interface of a node, in this process too.

`loaded` is made a fixture by the files that use it:
`explorer = pytest.fixture(explorer_v1.loaded)`."""

from __future__ import annotations

import asyncio
import html
import importlib
import re
from pathlib import Path
from typing import Any, Callable, Iterator

import httpx
from aiohttp import web
from aiohttp.test_utils import TestServer

import chain_v1
import identities_v1
from kern.node import Node, load_chain
from kern_explorer.client import KernRpcClient
from kern_explorer.db import init_schema, open_db, set_meta
from kern_explorer.indexer import Indexer


def node(built: Any) -> Node:
    """A node without a validator key on a chain stored in
    `built.directory`: its interface is what is read, and it is not
    started."""
    return Node(str(built.directory), load_chain(built.storage), built.storage, None, rpc_port=0, p2p_port=0,
                peers=[], block_time=1.0, clock=lambda: chain_v1.MOMENT + 10**6)


def serve(app: web.Application, go: Callable[[str], Any]) -> Any:
    """`go(url)` while an application listens on 127.0.0.1."""
    async def serving() -> Any:
        server = TestServer(app, host="127.0.0.1")
        await server.start_server()
        try:
            return await go(str(server.make_url("/")).rstrip("/"))
        finally:
            await server.close()
    return asyncio.run(serving())


def loaded(tmp_path: Path, monkeypatch: Any) -> Iterator[Any]:
    """The application of the explorer, loaded again on a database of its
    own, which holds the network of the tests and no block. What the test
    changes of the environment is put back, and the application with it."""
    monkeypatch.setenv("HEIMDALL_DB", str(tmp_path / "heimdall.sqlite"))
    monkeypatch.setenv("HEIMDALL_INDEXER", "0")
    monkeypatch.setenv("KERN_RPC", "http://127.0.0.1:9")
    monkeypatch.delenv("HEIMDALL_PAGE_READS", raising=False)
    import kern_explorer.app as app_module
    importlib.reload(app_module)
    conn = open_db(app_module.DB_PATH)
    try:
        init_schema(conn)
        set_meta(conn, "network_id", identities_v1.NETWORK.hex())
    finally:
        conn.close()
    yield app_module
    monkeypatch.undo()
    importlib.reload(app_module)


async def pages(app_module: Any, url: str, *paths: str) -> list[httpx.Response]:
    """The answers of the explorer to `paths`, one after the other, before the node at `url`."""
    app_module.RPC_URL = url
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app_module.app), base_url="http://heimdall") as c:
        return [await c.get(path) for path in paths]


async def indexed(app_module: Any, url: str) -> None:
    """Indexes what the node at `url` holds, up to its head."""
    conn = open_db(app_module.DB_PATH)
    try:
        async with KernRpcClient(url) as client:
            indexer = Indexer(app_module.DB_PATH, url)
            while await indexer.step(conn, client):
                pass
    finally:
        conn.close()


def said(page: httpx.Response) -> str:
    """The text of the main part of a page, without its marks."""
    body = page.text.split("<main", 1)[-1].split("</main>", 1)[0]
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", "<main" + body)))


def figures(page: httpx.Response) -> list[str]:
    """The figures of the page of an account: its balance, its nonce, how
    many transactions it sent, and how many name it."""
    return [html.unescape(text)
            for text in re.findall(r'<div class="text-xl font-bold mt-1[^"]*">([^<]*)</div>', page.text)]
