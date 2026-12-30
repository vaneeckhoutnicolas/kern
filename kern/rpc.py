# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.rpc
--------

JSON-over-HTTP RPC for the Kern node. Endpoints use a flat, predictable
`/chain/...` namespace so that wallets, explorers and tooling can target
them without ceremony.

The injection endpoint is write-facing and therefore guarded: a per-client
fixed-window rate limiter sheds abusive request volume, and mempool
admission is bounded per sender and globally (see
`docs/mempool-rpc-hardening.md`). Its body is a text received from outside
(docs/api-stability.md, sections 9.4 and 9.8): one transaction in its
canonical encoding, which kern.schemas.receive reads, its length, its
nesting, its encoding and its schema, before the door of the mempool sees
it. What is not a transaction of structure version 1 is refused by the
rule it breaks.

A body no path reads is read to its end and dropped as it comes, before
anything answers, so that nothing of it is held and nothing of it is read
after the answer. The limiter of the reads comes first, and the injection
reads its body after its own limiter: a client over its budget is refused
429, and its body is dropped. A body that cannot be decoded as its headers
say is answered 400, nothing more of it is read, and the connection ends
with the answer, on every path as on the injection. A body is read within
BODY_SECONDS, and BODY_MAX_BYTES of it at most: past either, the connection
ends at once, and no answer is written. A client that leaves before the end
of its body ends its request as a client that leaves ends a connection.

A node serves its interface through `runner` and `serve`. The head of a
request, its line and its headers, is read within HEAD_SECONDS of the
moment its connection opens or its previous answer is written, or the
connection ends: a request is read within HEAD_SECONDS and BODY_SECONDS.
An answer is written within WRITE_SECONDS, as the network of the peers
writes a frame: past them, the connection ends at once, and what is left
of the answer is dropped.
The interface holds MAX_CLIENT_CONNECTIONS connections at once, and
MAX_CLIENT_CONNECTIONS_PER_ADDRESS of them from one host, as the network
of the peers bounds its own (kern.network): one more is closed at once,
before anything of it is read.

The answers follow the objects of structure version 1 (section 9):

    GET  /chain/head                    the level, the hash and the header of the head
    GET  /chain/block/{level}           the final block stored at a level, its hash and the
                                        identifiers of its transactions; the genesis at level 0
    GET  /chain/block/by_hash/{hash}    the same, by the hash of the block
    GET  /chain/balance/{address}
    GET  /chain/nonce/{address}         the nonce, and whether the registry holds a key of the
                                        address at the next level: a first transaction carries
                                        its keys (section 9.14)
    GET  /chain/contract/{address}      the code and the storage of a contract
    POST /chain/inject_transaction      a transaction; answers its identifier
    GET  /chain/mempool
    GET  /chain/validators              the validators of the next level and their weights
    GET  /chain/health                  with the identifier of the network
    GET  /chain/governance              the proposals of the two tracks, and the parameters
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections import Counter, deque
from typing import TYPE_CHECKING, Deque, Dict, Optional

from aiohttp import web

from . import schemas
from . import state as kern_state
from .storage import NO_ROOM

LOG = logging.getLogger("kern.rpc")

if TYPE_CHECKING:
    from .node import Node


# Default rate-limit budget for write-facing endpoints: at most
# RATE_LIMIT_MAX requests per client identity within a RATE_LIMIT_WINDOW_S
# sliding window. Reads have a budget of their own, READ_RATE_LIMIT_MAX.
RATE_LIMIT_MAX = 100
RATE_LIMIT_WINDOW_S = 10.0

# Read endpoints get their own, more generous budget: legitimate polling
# (block explorers, Prometheus scrapes) must not be throttled, but a GET
# flood — cheaper for an attacker than the write path — should still be shed.
READ_RATE_LIMIT_MAX = 600


class RateLimiter:
    """In-process sliding-window rate limiter keyed by client identity.

    Deliberately dependency-free and per-process: it is a first line of
    defence against trivial flooding of the injection endpoint, not a
    substitute for an edge proxy / WAF in production deployments.
    """

    def __init__(self, max_events: int = RATE_LIMIT_MAX,
                 window_s: float = RATE_LIMIT_WINDOW_S):
        self.max_events = max_events
        self.window_s = window_s
        self._hits: Dict[str, Deque[float]] = {}

    def allow(self, key: str, now: float | None = None) -> bool:
        now = time.monotonic() if now is None else now
        dq = self._hits.setdefault(key, deque())
        cutoff = now - self.window_s
        while dq and dq[0] < cutoff:
            dq.popleft()
        if len(dq) >= self.max_events:
            return False
        dq.append(now)
        return True


def make_read_throttle(read_limiter: "RateLimiter", window_s: float, exempt: set):
    """Build an aiohttp middleware that rate-limits per client every request
    but an injection, before its body is read.

    The injection passes through untouched (the write path does its own,
    stricter limiting inside ``inject_transaction``). Paths in ``exempt`` —
    typically the liveness endpoint — are never throttled, so a ``429`` can
    never be mistaken for an unhealthy node by a load balancer or monitor.
    A request that is refused has its body dropped (`_refused_unread`).
    """
    @web.middleware
    async def throttle_reads(request: web.Request, handler):
        if not _reads_its_body(request) and request.path not in exempt:
            client = request.remote or "unknown"
            if not read_limiter.allow(client):
                return await _refused_unread(request, web.json_response(
                    {"error": "rate limit exceeded"},
                    status=429,
                    headers={"Retry-After": str(int(window_s))},
                ))
        return await handler(request)

    return throttle_reads


def _block_json(network_id: bytes, stored: dict, block_hash: str) -> dict:
    """What a level holds as the RPC returns it, plus "hash", the hash of
    its block, so that a client (Heimdall) need not recompute it: the final
    block, the block and its certificate, with the identifier of each of
    its transactions, in their order; or for level 0 the genesis the block
    of that level is computed from."""
    answer = {**stored, "hash": block_hash}
    block = stored.get("block")
    if isinstance(block, dict):
        answer["transaction_ids"] = [schemas.transaction_id(network_id, tx).hex() for tx in block["transactions"]]
    return answer


# What a body that cannot be decoded as its headers say is answered, on any path.
UNDECODED = "the body of the request cannot be decoded as its headers say"

# The one path that reads the body of a request.
INJECTION = "/chain/inject_transaction"

# The most of a body the interface takes, the body of an injection as the one no path reads (client_max_size).
BODY_MAX_BYTES = 1024 ** 2

# The seconds within which a body is read, from the moment a path or the node reads it.
BODY_SECONDS = 10.0

# The seconds within which the head of a request comes, from the moment its connection opens or its previous
# answer is written (the keep-alive timeout of aiohttp).
HEAD_SECONDS = 30.0

# The connections the interface holds at once, and those one host holds.
MAX_CLIENT_CONNECTIONS = 256
MAX_CLIENT_CONNECTIONS_PER_ADDRESS = 32

# The seconds within which an answer is written to its client, as WRITE_SECONDS of kern.network for a frame.
WRITE_SECONDS = 10.0


def _undecoded() -> web.Response:
    """The answer to a request whose body cannot be decoded as its headers
    say: 400, and the connection ended with the answer."""
    answer = web.json_response({"error": UNDECODED}, status=400)
    answer.force_close()
    return answer


async def _dropped(request: web.Request) -> bool:
    """Reads the body of a request to its end and drops it as it comes, so
    that nothing of it is held and nothing of it is read after the answer.
    False when it cannot be decoded as its headers say, or when its client
    leaves before its end: nothing more of it is read, and the connection
    must end with the answer. Past BODY_MAX_BYTES, or past BODY_SECONDS,
    False too: the connection ends at once, and no answer is written."""
    read = 0
    try:
        async with asyncio.timeout(BODY_SECONDS):
            while True:
                piece = await request.content.readany()
                if not piece:
                    return True
                read += len(piece)
                if read >= BODY_MAX_BYTES:
                    request.protocol.force_close()      # the connection ends at once, and nothing more is read
                    return False
    except TimeoutError:
        request.protocol.force_close()                  # the same: the body did not come in time
        return False
    except (web.RequestPayloadError, ConnectionError):
        request.content.feed_eof()
        return False


async def _body(request: web.Request) -> Optional[bytes]:
    """The body of a request, read whole, within the bound of what the
    interface takes (an answer 413 past it). None when it cannot be decoded
    as its headers say, or when its client leaves before its end: nothing
    more of it is read, and the connection must end with the answer. None
    too past BODY_SECONDS: the connection ends at once, and no answer is
    written."""
    try:
        async with asyncio.timeout(BODY_SECONDS):
            return await request.read()
    except TimeoutError:
        request.protocol.force_close()
        return None
    except (web.RequestPayloadError, ConnectionError):
        request.content.feed_eof()
        return None


def _reads_its_body(request: web.Request) -> bool:
    """Whether the path of a request reads its body: an injection."""
    resource = request.match_info.route.resource
    return request.method == "POST" and resource is not None and resource.canonical == INJECTION


async def _refused_unread(request: web.Request, answer: web.Response) -> web.Response:
    """An answer given before the body of its request is read: the body is
    dropped (`_dropped`), and the connection ends with the answer when the
    body is not read to its end."""
    if request.body_exists and not await _dropped(request):
        answer.force_close()
    return answer


def _ended(request: web.Request) -> None:
    """Ends the connection of a request at once, and drops what waits to be
    written to it: a transport that closes waits for what it holds to be
    written first."""
    transport = request.transport
    if transport is not None:
        transport.abort()
    request.protocol.force_close()


@web.middleware
async def write_the_answer_in_time(request: web.Request, handler):
    """Writes the answer of a request within WRITE_SECONDS, whether its path
    gives it or aiohttp raises it: the answer to a path that does not exist,
    or to a method a path does not take, is an exception that carries it.
    Past them, the connection ends at once (`_ended`); a client that leaves
    meanwhile ends its request as a client that leaves ends a connection."""
    raised: Optional[web.HTTPException] = None
    try:
        answer = await handler(request)
    except web.HTTPException as error:
        answer = raised = error
    if isinstance(answer, web.StreamResponse) and not answer.prepared:
        try:
            async with asyncio.timeout(WRITE_SECONDS):
                await answer.prepare(request)
                await answer.write_eof()
        except TimeoutError:
            _ended(request)
        except ConnectionError:
            pass
    if raised is not None:
        raise raised                    # already written: aiohttp takes an answer it raised as it raised it
    return answer


@web.middleware
async def drop_the_body_no_path_reads(request: web.Request, handler):
    """Drops the body of a request whose path reads none, after the limiter
    of the reads and before anything answers (`_dropped`): one that cannot
    be decoded as its headers say is answered 400, as on the injection."""
    if request.body_exists and not _reads_its_body(request) and not await _dropped(request):
        return _undecoded()
    return await handler(request)


# Typed application keys (aiohttp warns on plain string keys).
RATE_LIMITER_KEY = web.AppKey("rate_limiter", RateLimiter)
READ_RATE_LIMITER_KEY = web.AppKey("read_rate_limiter", RateLimiter)


def build_app(
    node: "Node",
    rate_limit_max: int = RATE_LIMIT_MAX,
    rate_limit_window_s: float = RATE_LIMIT_WINDOW_S,
    read_rate_limit_max: int = READ_RATE_LIMIT_MAX,
) -> web.Application:
    # Write path (transaction injection): a strict budget — see inject_transaction.
    limiter = RateLimiter(rate_limit_max, rate_limit_window_s)
    # Read path (every other request): a separate, more generous budget
    # applied as a middleware, with the liveness endpoint exempt. It comes
    # first, under the delay of the answer; then the body of a request whose
    # path reads none is dropped before anything answers.
    read_limiter = RateLimiter(read_rate_limit_max, rate_limit_window_s)
    app = web.Application(client_max_size=BODY_MAX_BYTES, middlewares=[
        write_the_answer_in_time,
        make_read_throttle(read_limiter, rate_limit_window_s, {"/chain/health"}),
        drop_the_body_no_path_reads,
    ])
    app[RATE_LIMITER_KEY] = limiter
    app[READ_RATE_LIMITER_KEY] = read_limiter

    async def head(_req: web.Request) -> web.Response:
        h = node.chain.head
        stored = node.storage.get_block_by_level(node.chain.height) if node.chain.height > 0 else None
        return web.json_response({
            "level": h["level"],
            "hash": node.chain.head_hash,
            "timestamp": h["timestamp"],
            "proposer": h["proposer"],
            "txs": len(stored["block"]["transactions"]) if stored is not None else 0,
            "header": dict(h),
        })

    async def block_by_level(req: web.Request) -> web.Response:
        level = int(req.match_info["level"])
        if level < 0 or level > node.chain.height:
            return web.json_response({"error": "no such block"}, status=404)
        block = node.storage.get_block_by_level(level)
        stored_hash = node.storage.stored_hash(level)
        if block is None or stored_hash is None:
            return web.json_response({"error": "no such block"}, status=404)
        return web.json_response(_block_json(node.network_id, block, stored_hash))

    async def block_by_hash(req: web.Request) -> web.Response:
        h = req.match_info["hash"]
        block = node.storage.get_block_by_hash(h)
        if block is None:
            return web.json_response({"error": "no such block"}, status=404)
        return web.json_response(_block_json(node.network_id, block, h))

    def not_an_address(text: str) -> Optional[web.Response]:
        """The answer to a text that is not an address of this network: its
        checksum tells a damaged one, or one of another network, from an
        address that holds nothing."""
        try:
            schemas.address(text, node.network_id)
        except schemas.Refused as refusal:
            return web.json_response({"error": f"{refusal.rule}: {refusal.detail}"}, status=400)
        return None

    async def balance(req: web.Request) -> web.Response:
        addr = req.match_info["address"]
        refused = not_an_address(addr)
        if refused is not None:
            return refused
        bal = node.chain.state["balances"].get(addr, 0)
        return web.json_response({"address": addr, "balance": bal})

    async def nonce(req: web.Request) -> web.Response:
        addr = req.match_info["address"]
        refused = not_an_address(addr)
        if refused is not None:
            return refused
        state = node.chain.state
        n = state["nonces"].get(addr, 0)
        # Whether the next transaction of the address carries its keys: it
        # does when the registry holds none for it at the next level.
        has_key = kern_state.current_key(state, addr, state["level"] + 1) is not None
        return web.json_response({"address": addr, "nonce": n, "has_key": has_key})

    async def contract(req: web.Request) -> web.Response:
        addr = req.match_info["address"]
        refused = not_an_address(addr)
        if refused is not None:
            return refused
        c = node.chain.state["contracts"].get(addr)
        if c is None:
            return web.json_response({"error": "no such contract"}, status=404)
        return web.json_response({"address": addr, **c})

    async def inject_transaction(req: web.Request) -> web.Response:
        client = req.remote or "unknown"
        if not limiter.allow(client):
            return await _refused_unread(req, web.json_response(
                {"error": "rate limit exceeded"},
                status=429,
                headers={"Retry-After": str(int(rate_limit_window_s))},
            ))
        # The body is a text received from outside (sections 9.4 and 9.8):
        # its length, its nesting measured before anything is decoded, its
        # canonical encoding, then the schema of a transaction. What is not
        # one is refused by the rule it breaks, and is the client's error.
        # So is a body that cannot be decoded as its headers say: nothing
        # more of it is read, and the connection ends with the answer. A
        # client that leaves before its end, or a body that does not come
        # within BODY_SECONDS, ends the request the same way (`_body`).
        data = await _body(req)
        if data is None:
            return _undecoded()
        try:
            body = schemas.receive("transaction", data, node.network_id)
        except schemas.Refused as refusal:
            return web.json_response({"error": f"{refusal.rule}: {refusal}"}, status=400)
        # One door for clients and peers (Node.admit_transaction): what no
        # block built on the head could charge is the client's to correct, a
        # full mempool, or a full queue of creations or of calls, is a
        # reason to come back later.
        refused = node.admit_transaction(body)
        if refused is not None:
            return web.json_response({"error": refused}, status=429 if refused in NO_ROOM else 400)
        # Broadcast to peers only once the tx is accepted locally.
        if node.network is not None:
            asyncio.create_task(node.network.broadcast_tx(body))
        return web.json_response({"hash": schemas.transaction_id(node.network_id, body).hex()})

    async def mempool(_req: web.Request) -> web.Response:
        # Bound per-request work: report the true mempool size, but serialise
        # only a capped slice of hashes so this read cannot be turned into an
        # amplification vector (previously it drained up to 10,000 rows/call).
        txs = node.storage.drain_mempool(max_n=1000)
        return web.json_response({
            "size": node.storage.mempool_size(),
            "returned": len(txs),
            "hashes": [tx.hash_hex for tx in txs],
        })

    async def validators(_req: web.Request) -> web.Response:
        return web.json_response(node.chain.validators)

    async def health(_req: web.Request) -> web.Response:
        return web.json_response({
            "ok": True,
            # Wallets read this to sign for the right network; the state
            # machine rejects any transaction signed for another chain_id.
            "chain_id": node.chain.state.get("chain_id"),
            # The identifier of the network: a wallet compares it with the
            # one of the genesis it trusts, and signs nothing when the two
            # differ (note, section 3.1).
            "network_id": node.network_id.hex(),
            "level": node.chain.height,
            # How far the date of the head is behind the clock of this node.
            "head_behind_seconds": node.head_behind(),
            "peers": len(node.network.peers) if node.network else 0,
            "mempool": node.storage.mempool_size(),
        })

    async def governance(_req: web.Request) -> web.Response:
        """Return the current governance state: the proposals of each track,
        the parameters and the function of the state root (section 9.12)."""
        state = node.chain.state
        gov = state.get("governance", {})
        return web.json_response({
            "state_root_function": state.get("state_root_function", "json"),
            "parameters": state.get("parameters"),
            "protocol": {"proposals": gov.get("protocol", [])},
            "treasury": {"proposals": gov.get("treasury", [])},
        })

    async def metrics(_req: web.Request) -> web.Response:
        """Prometheus scrape endpoint. v0.9."""
        from .observability import render_metrics
        # Refresh the gauges read from the node's live state.
        node.refresh_metrics()
        return web.Response(text=render_metrics(),
                            content_type="text/plain; version=0.0.4")

    app.router.add_get("/chain/head", head)
    # A level is a number of 19 digits at most (section 9.2): a longer one is no level of the chain.
    app.router.add_get("/chain/block/{level:\\d{1,19}}", block_by_level)
    app.router.add_get("/chain/block/by_hash/{hash}", block_by_hash)
    app.router.add_get("/chain/balance/{address}", balance)
    app.router.add_get("/chain/nonce/{address}", nonce)
    app.router.add_get("/chain/contract/{address}", contract)
    app.router.add_post(INJECTION, inject_transaction)
    app.router.add_get("/chain/mempool", mempool)
    app.router.add_get("/chain/validators", validators)
    app.router.add_get("/chain/health", health)
    app.router.add_get("/chain/governance", governance)
    app.router.add_get("/metrics", metrics)
    return app


class _Bounded:
    """The connections of the interface, counted as the network of the peers
    counts its own: MAX_CLIENT_CONNECTIONS at once, and
    MAX_CLIENT_CONNECTIONS_PER_ADDRESS of them from one host. A connection
    past either bound is closed at the next turn of the loop, before
    anything of it is read: aiohttp starts the task that serves it just
    after it announces it, and under Python 3.11 that task starts at the
    next turn, which a connection closed at once makes it fail with a line
    of error in the log. It takes the place of the two methods of the
    server of aiohttp that each connection calls, when it opens and when it
    ends."""

    def __init__(self, server: web.Server) -> None:
        self._opened, self._ended = server.connection_made, server.connection_lost
        self._hosts: Dict[object, str] = {}
        self._held: Counter = Counter()
        server.connection_made = self.connection_made           # type: ignore[method-assign]
        server.connection_lost = self.connection_lost           # type: ignore[method-assign]

    def connection_made(self, handler, transport) -> None:
        peer = transport.get_extra_info("peername")
        host = str(peer[0]) if isinstance(peer, tuple) and peer else "unknown"
        if len(self._hosts) >= MAX_CLIENT_CONNECTIONS:
            LOG.warning("the interface holds %d connections already; refusing another", MAX_CLIENT_CONNECTIONS)
        elif self._held[host] >= MAX_CLIENT_CONNECTIONS_PER_ADDRESS:
            LOG.warning("the host %s holds %d connections to the interface already; refusing another", host,
                        MAX_CLIENT_CONNECTIONS_PER_ADDRESS)
        else:
            self._hosts[handler] = host
            self._held[host] += 1
            self._opened(handler, transport)
            return
        asyncio.get_running_loop().call_soon(handler.force_close)   # closed once its task has started

    def connection_lost(self, handler, exc=None) -> None:
        host = self._hosts.pop(handler, None)
        if host is not None:
            self._held[host] -= 1
            if not self._held[host]:
                del self._held[host]
        self._ended(handler, exc)


def runner(app: web.Application) -> web.AppRunner:
    """The runner of the interface: the head of a request comes within
    HEAD_SECONDS, the keep-alive timeout of the server of aiohttp, which
    counts from the moment a connection opens or its previous answer is
    written, and closes a connection whose head has not come."""
    return web.AppRunner(app, keepalive_timeout=HEAD_SECONDS)


async def serve(app_runner: web.AppRunner, host: str, port: int) -> None:
    """Serves the interface of `app_runner` (`runner`) on `host` and `port`,
    its connections bounded (`_Bounded`)."""
    await app_runner.setup()
    server = app_runner.server
    assert server is not None
    _Bounded(server)
    await web.TCPSite(app_runner, host, port).start()
