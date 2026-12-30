# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The twelve paths of the interface of a node, on structure version 1.

Each answer follows the objects of structure version 1 (docs/api-stability.md,
section 9): a header, a final block, a genesis, the validators of the next
level and the parameters of the state. A block comes with the identifier of
each of its transactions, the nonce of an address with whether the registry
holds a key of it at the next level (section 9.14), and the health of the
node with the identifier of its network (note, section 3.1).

The body of an injection is a text received from outside (sections 9.4 and
9.8): one transaction in its canonical encoding. What is not one is refused
by the rule it breaks, its length, its nesting, its encoding or its
schema, answered 400 and never by an exception, and nothing of it waits in
the mempool.

What a client can make the interface hold is bounded: the limiter of the
reads comes before a body is read, a body is read within BODY_SECONDS, the
head of a request within HEAD_SECONDS, an answer is written within
WRITE_SECONDS, and the interface holds MAX_CLIENT_CONNECTIONS connections
at most, MAX_CLIENT_CONNECTIONS_PER_ADDRESS of them from one host
(kern.rpc). These are tested on the node as kern.node starts it.
"""

from __future__ import annotations

import asyncio
import functools
import gc
import gzip
import json
import logging
import re
import socket
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

import chain_v1
import identities_v1
import kern.node
import node_v1
from kern import keys, rpc, schemas
from kern.ledger import Ledger, read_genesis
from kern.node import Node, load_chain
from kern.rpc import build_app

NETWORK = identities_v1.NETWORK
LATER = chain_v1.MOMENT + 10**6


def _node(directory: Path, levels: int = 3) -> tuple:
    """A node without a validator key that stores `levels` final blocks of
    a chain of four validators, each holding one transfer."""
    built = node_v1.stored(directory, levels, count=4)
    node = Node(str(directory), load_chain(built.storage), built.storage, None, rpc_port=0, p2p_port=0,
                peers=[], block_time=1.0, clock=lambda: LATER, p2p_host="127.0.0.1")
    return node, built


def _asked(node: Node, *requests: tuple) -> list:
    """The answers of the interface of `node` to requests, each a path, or
    a path and the bytes of a body to post: their status, then their JSON,
    or their text when it is not JSON."""
    async def go():
        client = TestClient(TestServer(build_app(node)))
        await client.start_server()
        answers = []
        try:
            for request in requests:
                if isinstance(request, tuple):
                    response = await client.post(request[0], data=request[1])
                else:
                    response = await client.get(request)
                text = await response.text()
                try:
                    answers.append((response.status, json.loads(text)))
                except ValueError:
                    answers.append((response.status, text))
        finally:
            await client.close()
        return answers
    return asyncio.run(go())


def _check(schema: str, value: object) -> None:
    schemas.check(schema, value, NETWORK)


# ---------------------------------------------------------------------------
# the answers
# ---------------------------------------------------------------------------

PATHS = ("head", "block 2", "block 0", "by hash", "balance", "nonce", "contract", "mempool", "validators",
         "health", "governance", "metrics")


def test_the_twelve_paths_answer_the_objects_of_structure_version_1(tmp_path):
    node, built = _node(tmp_path)
    state = node.chain.state
    head = built.finals[3]["block"]["header"]
    head_hash = schemas.block_hash(NETWORK, head).hex()
    validator = built.validators[0].address
    answers = dict(zip(PATHS, _asked(
        node, "/chain/head", "/chain/block/2", "/chain/block/0", f"/chain/block/by_hash/{head_hash}",
        f"/chain/balance/{node_v1.RECIPIENT}", f"/chain/nonce/{validator}", f"/chain/contract/{validator}",
        "/chain/mempool", "/chain/validators", "/chain/health", "/chain/governance", "/metrics")))
    assert {name: status for name, (status, _) in answers.items()} == {
        name: 404 if name == "contract" else 200 for name in PATHS}

    status, answer = answers["head"]
    assert (answer["level"], answer["hash"], answer["header"]) == (3, head_hash, head)
    _check("header", answer["header"])

    status, answer = answers["block 2"]
    final = built.finals[2]
    assert {name: answer[name] for name in ("block", "certificate")} == final
    _check("final block", {"block": answer["block"], "certificate": answer["certificate"]})
    assert answer["hash"] == schemas.block_hash(NETWORK, final["block"]["header"]).hex()
    assert answer["transaction_ids"] == [schemas.transaction_id(NETWORK, tx).hex()
                                         for tx in final["block"]["transactions"]]
    assert len(answer["transaction_ids"]) == 1

    status, answer = answers["block 0"]
    genesis = {name: value for name, value in answer.items() if name != "hash"}
    assert genesis == built.genesis == read_genesis(keys.canonical_json(genesis))
    assert answer["hash"] == Ledger(built.genesis).head_hash

    status, answer = answers["by hash"]
    assert {name: answer[name] for name in ("block", "certificate")} == built.finals[3]
    assert answer["hash"] == head_hash and len(answer["transaction_ids"]) == 1

    assert answers["balance"][1] == {"address": node_v1.RECIPIENT, "balance": 3 * node_v1.AMOUNT}
    assert answers["nonce"][1] == {"address": validator, "nonce": 3, "has_key": True}
    assert answers["contract"][1] == {"error": "no such contract"}
    assert answers["mempool"][1] == {"size": 0, "returned": 0, "hashes": []}
    assert answers["validators"][1] == [dict(entry) for entry in state["consensus_set"]]
    status, answer = answers["health"]
    assert (answer["network_id"], answer["chain_id"], answer["level"]) == (NETWORK.hex(), state["chain_id"], 3)
    status, answer = answers["governance"]
    assert answer["parameters"] == state["parameters"]
    assert answer["state_root_function"] == state["state_root_function"]
    status, text = answers["metrics"]
    assert "kern_chain_height 3" in text
    built.storage.close()


def test_the_nonce_of_an_address_says_whether_the_registry_holds_a_key_of_it(tmp_path):
    """A validator has a key in the registry from the genesis on, and its
    transactions carry none; an address that received a transfer has
    none, and its first transaction carries its keys (section 9.14). A
    nonce of 0 does not tell the two apart."""
    node, built = _node(tmp_path, 1)
    stranger = identities_v1.identity(301).address
    answers = _asked(node, f"/chain/nonce/{built.validators[1].address}", f"/chain/nonce/{node_v1.RECIPIENT}",
                     f"/chain/nonce/{stranger}")
    assert [answer for _, answer in answers] == [
        {"address": built.validators[1].address, "nonce": 0, "has_key": True},
        {"address": node_v1.RECIPIENT, "nonce": 0, "has_key": False},
        {"address": stranger, "nonce": 0, "has_key": False},
    ]
    built.storage.close()


def test_a_text_that_is_not_an_address_of_the_network_is_refused_on_every_path_that_takes_one(tmp_path):
    """An address whose last character is changed, an address of another
    network and a text that is no address: 400 with the reason, on the paths
    of a balance, of a nonce and of a contract. The address of nobody on this
    network holds nothing: its balance is 0."""
    node, built = _node(tmp_path, 1)
    good = identities_v1.identity(301).address
    damaged = good[:-1] + ("2" if good[-1] != "2" else "3")
    foreign = keys.address_from_hash(bytes.fromhex("77" * 32), bytes(48))
    texts = (damaged, foreign, "nobody")
    paths = [f"/chain/{path}/{text}" for path in ("balance", "nonce", "contract") for text in texts]
    answers = _asked(node, *paths, f"/chain/balance/{good}")
    built.storage.close()
    said = ["bad_address: a damaged address, or the address of another network"] * 2 + [
        "bad_address: an address is 75 characters"]
    assert [status for status, _ in answers] == [400] * 9 + [200]
    assert [answer["error"] for _, answer in answers[:9]] == said * 3
    assert answers[9][1] == {"address": good, "balance": 0}


# ---------------------------------------------------------------------------
# the body of an injection
# ---------------------------------------------------------------------------

def _malformed() -> dict:
    from test_peer_frames import _malformed as made
    return made()


@pytest.mark.parametrize("what", sorted(_malformed()))
def test_an_injected_transaction_not_of_its_schema_is_refused_by_its_rule_and_nothing_waits(tmp_path, what):
    """Six transactions that are not of their schema, a fee and an amount
    below zero, and an attestation one level deeper than a transaction
    nests (tests/test_peer_frames.py, _malformed), each signed and in its
    canonical encoding: each answered 400 with the rule of its schema,
    never by an exception, and nothing waits in the mempool."""
    from test_peer_frames import _rule

    node, built = _node(tmp_path, 1)
    tx = _malformed()[what]
    rule = _rule(tx)
    [(status, answer)] = _asked(node, ("/chain/inject_transaction", keys.canonical_json(tx)))
    assert status == 400 and answer["error"].startswith(f"{rule}: "), answer
    assert node.storage.mempool_size() == 0
    built.storage.close()


def _transfer(node: Node) -> dict:
    validator = identities_v1.identity(0)
    nonce = node.chain.state["nonces"].get(validator.address, 0)
    return chain_v1.sent(validator, "transfer", nonce, recipient=node_v1.RECIPIENT, amount=1)


@pytest.mark.parametrize("body, rule", [
    pytest.param(lambda tx: json.dumps(tx, sort_keys=True).encode(), "not_canonical", id="with spaces"),
    pytest.param(lambda tx: json.dumps(dict(reversed(sorted(tx.items()))), separators=(",", ":")).encode(),
                 "not_canonical", id="members out of order"),
    pytest.param(lambda tx: keys.canonical_json(tx).decode().encode("utf-16"), "not_canonical", id="in UTF-16"),
    pytest.param(lambda tx: b'{"kind":', "not_canonical", id="not JSON"),
    pytest.param(lambda tx: b"[" * 65 + b"]" * 65, "too_deep", id="nested 65 deep"),
    pytest.param(lambda tx: b'"' + b"a" * 131_071 + b'"', "too_long", id="one byte more than a transaction holds"),
    pytest.param(lambda tx: b"[1]", "wrong_type", id="a list"),
])
def test_a_body_that_is_not_a_transaction_in_its_canonical_encoding_is_refused_by_the_rule_it_breaks(
        tmp_path, body, rule):
    node, built = _node(tmp_path, 1)
    [(status, answer)] = _asked(node, ("/chain/inject_transaction", body(_transfer(node))))
    assert status == 400 and answer["error"].startswith(f"{rule}: "), answer
    assert node.storage.mempool_size() == 0
    built.storage.close()


def test_a_transaction_in_its_canonical_encoding_is_taken_and_answered_with_its_identifier(tmp_path):
    node, built = _node(tmp_path, 1)
    tx = _transfer(node)
    [(status, answer)] = _asked(node, ("/chain/inject_transaction", keys.canonical_json(tx)))
    assert (status, answer) == (200, {"hash": schemas.transaction_id(NETWORK, tx).hex()})
    assert node.storage.mempool_size() == 1
    built.storage.close()


def _status(node: Node, method: str, path: str, body: bytes = b"", headers: dict = {}, **budgets) -> tuple:
    """The status and the text of the answer of the interface to one request,
    with its body and its headers, of any method, with the budgets of its
    limiters, if given."""
    async def go():
        client = TestClient(TestServer(build_app(node, **budgets)))
        await client.start_server()
        try:
            response = await client.request(method, path, data=body or None, headers=headers)
            return response.status, await response.text()
        finally:
            await client.close()
    return asyncio.run(go())


@pytest.mark.parametrize("method, path, body, headers, status", [
    pytest.param("GET", "/chain/block/" + "9" * 5_000, b"", {}, 404, id="a level of 5,000 digits"),
    pytest.param("GET", "/chain/block/" + "9" * 30, b"", {}, 404, id="a level of 30 digits"),
    pytest.param("GET", "/chain/block/by_hash/" + "a" * 4_000, b"", {}, 404, id="a hash of 4,000 characters"),
    pytest.param("POST", "/chain/inject_transaction", b"not gzip at all", {"Content-Encoding": "gzip"}, 400,
                 id="a body that says gzip and is not"),
    pytest.param("POST", "/chain/inject_transaction", gzip.compress(b"0" * 2_000_000), {"Content-Encoding": "gzip"},
                 413, id="a body of two megabytes once decoded"),
])
def test_no_request_of_a_client_is_answered_by_an_error_of_the_interpreter(
        tmp_path, caplog, method, path, body, headers, status):
    """A level of more digits than a level has is no level of the chain,
    and is answered 404; a body that cannot be decoded as its headers say
    is answered 400; a body longer than the interface takes, 413. None of
    them is answered 500, and none leaves an error in the log of the node."""
    node, built = _node(tmp_path, 1)
    with caplog.at_level(logging.ERROR):
        answered = _status(node, method, path, body, headers)
    built.storage.close()
    assert answered[0] == status, answered
    assert "Error handling request" not in caplog.text and not [
        record for record in caplog.records if record.levelno >= logging.ERROR]


LYING = {"Content-Encoding": "gzip"}


@pytest.mark.parametrize("method, path, status", [
    pytest.param("GET", "/chain/head", 200, id="the head"),
    pytest.param("GET", "/metrics", 200, id="the metrics"),
    pytest.param("GET", "/chain/validators", 200, id="the validators"),
    pytest.param("GET", "/no/such/path", 404, id="a path that is not one"),
    pytest.param("POST", "/chain/head", 405, id="a method a path does not take"),
])
def test_a_body_that_cannot_be_decoded_is_refused_on_a_path_that_reads_none_and_leaves_no_error(
        tmp_path, caplog, method, path, status):
    """A path that reads no body answers a request whose body cannot be
    decoded as its headers say as the injection does: 400, nothing more of
    it read, the connection ended with the answer, and no error in the log
    of the node. The same body, decoded as it says, is read and dropped,
    and the path answers as it does without one."""
    node, built = _node(tmp_path, 1)
    with caplog.at_level(logging.DEBUG):
        refused = _status(node, method, path, b"not gzip at all" * 10, LYING)
        answered = _status(node, method, path, gzip.compress(b"a body nobody reads"), LYING)
    built.storage.close()
    assert refused[0] == 400 and json.loads(refused[1]) == {
        "error": "the body of the request cannot be decoded as its headers say"}, refused
    assert answered[0] == status, answered
    errors = [record for record in caplog.records if record.levelno >= logging.ERROR]
    assert "Unhandled exception" not in caplog.text and errors == [], [record.getMessage() for record in errors]


def test_a_body_no_path_reads_is_dropped_as_it_comes_and_never_held_whole(tmp_path, monkeypatch):
    """A body no path reads is read to its end and dropped as it comes,
    before the path answers as it does without one: the interface never
    holds it whole. The body of an injection is read whole, within the
    bound of what the interface takes."""
    node, built = _node(tmp_path, 1)
    held = []
    read = web.BaseRequest.read

    async def read_whole(request):
        held.append(request.path)
        return await read(request)

    monkeypatch.setattr(web.BaseRequest, "read", read_whole)
    answered = [_status(node, method, path, b"0" * 900_000)[0] for method, path in (
        ("GET", "/chain/head"), ("GET", "/metrics"), ("GET", "/no/such/path"), ("POST", "/chain/head"))]
    injected = _status(node, "POST", "/chain/inject_transaction", b"[1]")
    built.storage.close()
    assert answered == [200, 200, 404, 405] and injected[0] == 400
    assert held == ["/chain/inject_transaction"]


@pytest.mark.parametrize("method, path", [
    pytest.param("GET", "/chain/head", id="a read"),
    pytest.param("POST", "/chain/head", id="a method a path does not take"),
    pytest.param("POST", "/chain/inject_transaction", id="an injection"),
])
def test_a_client_over_its_budget_is_refused_and_nothing_of_its_body_is_read_after_the_answer(
        tmp_path, caplog, method, path):
    """A client over its budget is refused 429 before its body is read, on
    a path that reads none by the limiter of the reads, on the injection by
    its own limiter, whatever the body. The body is then dropped, and
    nothing of it is held or read after the answer, so that the log of the
    node holds no error."""
    node, built = _node(tmp_path, 1)
    with caplog.at_level(logging.DEBUG):
        answers = [_status(node, method, path, body, headers, rate_limit_max=0, read_rate_limit_max=0)[0]
                   for body, headers in ((b"not gzip at all" * 10, LYING), (gzip.compress(b"a body"), LYING),
                                         (b"0" * 900_000, {}), (b"", {}))]
    built.storage.close()
    assert answers == [429, 429, 429, 429]
    errors = [record for record in caplog.records if record.levelno >= logging.ERROR]
    assert "Unhandled exception" not in caplog.text and errors == [], [record.getMessage() for record in errors]


def _served(node: Node, talk, **budgets) -> None:
    """The node started as kern.node starts it, the limiters of its
    interface with the budgets given, if any, while `talk(port)` speaks to
    its interface on a port of 127.0.0.1; then stopped."""
    async def go():
        started = asyncio.create_task(node.start())
        try:
            while not (node._app_runner is not None and node._app_runner.addresses):
                if started.done():
                    started.result()
                    raise AssertionError("the node stopped before it served its interface")
                await asyncio.sleep(0.01)
            await talk(node._app_runner.addresses[0][1])
        finally:
            await node.stop()
            await started

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(kern.node, "build_app", functools.partial(build_app, **budgets))
        asyncio.run(go())


@pytest.mark.parametrize("method, path, budgets", [
    pytest.param("GET", "/chain/head", {}, id="a path that reads none"),
    pytest.param("POST", "/chain/inject_transaction", {"rate_limit_max": 0}, id="an injection over its budget"),
    pytest.param("POST", "/chain/inject_transaction", {}, id="an injection within its budget"),
])
def test_a_client_that_leaves_before_the_end_of_its_body_leaves_no_error(tmp_path, caplog, method, path, budgets):
    """A client that sends part of a body, one the node drops or the body of
    an injection that the node reads, and leaves, ends its request as a
    client that leaves ends a connection: nothing in the log of the node is
    an error."""
    node, built = _node(tmp_path, 1)

    async def talk(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100000\r\n\r\n".encode()
                     + b"0" * 1_000)
        await writer.drain()
        await asyncio.sleep(0.2)
        writer.close()
        await asyncio.sleep(0.5)

    with caplog.at_level(logging.DEBUG):
        _served(node, talk, **budgets)
    built.storage.close()
    errors = [record for record in caplog.records if record.levelno >= logging.ERROR]
    assert "Error handling request" not in caplog.text and errors == [], [record.getMessage() for record in errors]


def test_a_body_past_the_bound_on_a_path_that_reads_none_ends_its_connection_and_leaves_no_error(tmp_path, caplog):
    """Past BODY_MAX_BYTES, nothing more of a body no path reads is read:
    the connection ends at once, so that the rest of the body, one whose
    end cannot be decoded as its headers say included, is never read, and
    nothing in the log of the node is an error."""
    node, built = _node(tmp_path, 1)
    damaged = bytearray(gzip.compress(b"0" * 1_500_000))      # all but its last 200 bytes give 1,303,160 bytes
    damaged[-8] ^= 0xFF                                       # the check of its data, in its last 8 bytes
    head = (f"GET /chain/head HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Encoding: gzip\r\n"
            f"Content-Length: {len(damaged)}\r\n\r\n")
    answers = []

    async def talk(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(head.encode() + bytes(damaged[:-200]))
        await writer.drain()
        await asyncio.sleep(0.3)
        try:
            writer.write(bytes(damaged[-200:]))
            await writer.drain()
            answers.append(await asyncio.wait_for(reader.read(), 5))
        except ConnectionError:
            answers.append(b"")
        writer.close()
        await asyncio.sleep(0.2)

    with caplog.at_level(logging.DEBUG):
        _served(node, talk)
    built.storage.close()
    errors = [record for record in caplog.records if record.levelno >= logging.ERROR]
    assert "Unhandled exception" not in caplog.text and errors == [], [record.getMessage() for record in errors]
    assert b" 200 " not in answers[0]


# ---------------------------------------------------------------------------
# what a client can make the interface hold
# ---------------------------------------------------------------------------

async def _ended(reader: asyncio.StreamReader, seconds: float = 3.0) -> tuple:
    """What comes on a connection until it ends, and the seconds until then;
    None when it does not end within `seconds`."""
    started = time.monotonic()
    try:
        return await asyncio.wait_for(reader.read(), seconds), time.monotonic() - started
    except asyncio.TimeoutError:
        return None, time.monotonic() - started
    except ConnectionError:
        return b"", time.monotonic() - started


async def _answer(reader: asyncio.StreamReader) -> int | None:
    """The status of the answer that comes on a connection, read to its end,
    or None when the connection ends without one."""
    try:
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 3.0)
        length = re.search(rb"(?i)\r\ncontent-length: *(\d+)", head)
        await reader.readexactly(int(length.group(1)) if length else 0)
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
        return None
    return int(head.split(b" ", 2)[1])


ASKED = b"GET /chain/health HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n"


async def _kept(port: int, host: str) -> tuple | None:
    """A connection of `host` to the interface at `port` that one answer
    came on, and that stays open; None when no answer comes on it."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port, local_addr=(host, 0))
    writer.write(ASKED)
    try:
        await writer.drain()
    except ConnectionError:
        pass
    if await _answer(reader) == 200:
        return reader, writer
    writer.close()
    return None


async def _drip(writer: asyncio.StreamWriter, data: bytes) -> None:
    """Writes `data` a byte every tenth of a second, until its end or until
    its connection ends."""
    try:
        for byte in data:
            await asyncio.sleep(0.1)
            writer.write(bytes([byte]))
            await writer.drain()
    except (ConnectionError, OSError):
        pass


SLOW = [
    pytest.param("GET", "/chain/head", {}, id="a path that reads none"),
    pytest.param("POST", "/chain/head", {}, id="a method a path does not take"),
    pytest.param("GET", "/chain/head", {"read_rate_limit_max": 0}, id="a read over its budget"),
    pytest.param("POST", "/chain/inject_transaction", {}, id="an injection within its budget"),
    pytest.param("POST", "/chain/inject_transaction", {"rate_limit_max": 0}, id="an injection over its budget"),
]


@pytest.mark.parametrize("dripped", [False, True], ids=["then nothing", "then a byte at a time"])
@pytest.mark.parametrize("method, path, budgets", SLOW)
def test_a_body_that_does_not_come_within_its_delay_ends_its_connection_and_leaves_no_error(
        tmp_path, caplog, monkeypatch, method, path, budgets, dripped):
    """A client that announces a body, sends ten bytes of it, then nothing,
    or then a byte every tenth of a second: past BODY_SECONDS of reading,
    on every path and whatever the budget of the client, its connection
    ends at once, no answer is written, and nothing in the log of the node
    is an error."""
    monkeypatch.setattr(rpc, "BODY_SECONDS", 0.5, raising=False)
    node, built = _node(tmp_path, 1)
    seen = []

    async def talk(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(f"{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100000\r\n\r\n".encode()
                     + b"0" * 10)
        await writer.drain()
        dripping = asyncio.create_task(_drip(writer, b"0" * 50)) if dripped else None
        seen.append(await _ended(reader))
        if dripping is not None:
            dripping.cancel()
            await asyncio.gather(dripping, return_exceptions=True)
        writer.close()

    with caplog.at_level(logging.DEBUG):
        _served(node, talk, **budgets)
    built.storage.close()
    [(answer, seconds)] = seen
    assert answer == b"" and seconds < 2, (answer, seconds)
    errors = [record for record in caplog.records if record.levelno >= logging.ERROR]
    assert "Error handling request" not in caplog.text and errors == [], [record.getMessage() for record in errors]


def test_a_read_whose_body_does_not_come_takes_its_place_in_the_budget_of_its_client(tmp_path, monkeypatch):
    """The limiter of the reads comes before the body is read: a read whose
    body does not come within BODY_SECONDS takes its place in the budget of
    its client, whose next read is refused 429."""
    monkeypatch.setattr(rpc, "BODY_SECONDS", 0.5, raising=False)
    node, built = _node(tmp_path, 1)
    seen = []

    async def talk(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET /chain/head HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100000\r\n\r\n")
        await writer.drain()
        seen.append((await _ended(reader))[0])
        writer.close()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write(b"GET /chain/head HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
        await writer.drain()
        seen.append(await _answer(reader))
        writer.close()

    _served(node, talk, read_rate_limit_max=1)
    built.storage.close()
    assert seen == [b"", 429]


@pytest.mark.parametrize("how", ["nothing", "a head that stops", "a head a byte at a time", "an answer, then nothing"])
def test_a_connection_that_brings_no_whole_head_within_its_delay_ends(tmp_path, caplog, monkeypatch, how):
    """The head of a request, its line and its headers, comes within
    HEAD_SECONDS of the moment its connection opens or its previous answer
    is written, or the connection ends: one that sends nothing, one whose
    head stops, one whose head comes a byte at a time, and one that sends
    nothing after an answer. Nothing in the log of the node is an error."""
    monkeypatch.setattr(rpc, "HEAD_SECONDS", 0.5, raising=False)
    node, built = _node(tmp_path, 1)
    seen = []

    async def talk(port):
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        dripping = None
        if how == "a head that stops":
            writer.write(ASKED[:-2])
        elif how == "a head a byte at a time":
            dripping = asyncio.create_task(_drip(writer, ASKED))
        elif how == "an answer, then nothing":
            writer.write(ASKED)
            seen.append(await _answer(reader))
        await writer.drain()
        seen.append(await _ended(reader))
        if dripping is not None:
            dripping.cancel()
            await asyncio.gather(dripping, return_exceptions=True)
        writer.close()

    with caplog.at_level(logging.DEBUG):
        _served(node, talk)
    built.storage.close()
    if how == "an answer, then nothing":
        assert seen[0] == 200
    answer, seconds = seen[-1]
    assert answer == b"" and seconds < 2, (answer, seconds)
    errors = [record for record in caplog.records if record.levelno >= logging.ERROR]
    assert errors == [], [record.getMessage() for record in errors]


def test_the_interface_holds_a_bounded_number_of_connections_in_all_and_from_one_host(tmp_path, monkeypatch):
    """At most MAX_CLIENT_CONNECTIONS_PER_ADDRESS connections from one host,
    and MAX_CLIENT_CONNECTIONS in all, as the peer network bounds its own:
    one more is closed at once, without an answer, and a connection is
    taken again once one of the interface has closed."""
    monkeypatch.setattr(rpc, "MAX_CLIENT_CONNECTIONS", 3, raising=False)
    monkeypatch.setattr(rpc, "MAX_CLIENT_CONNECTIONS_PER_ADDRESS", 2, raising=False)
    node, built = _node(tmp_path, 1)
    seen = {}

    async def taken(host):
        pair = await _kept(port_of[0], host)
        if pair is None:
            return False
        held.append(pair)
        return True

    held: list = []
    port_of: list = []

    async def talk(port):
        port_of.append(port)
        seen["two of one host"] = [await taken("127.0.0.1"), await taken("127.0.0.1")]
        seen["a third of that host"] = await taken("127.0.0.1")
        seen["one of another host"] = await taken("127.0.0.2")
        seen["one past the bound in all"] = await taken("127.0.0.3")
        held.pop(0)[1].close()
        await asyncio.sleep(0.3)
        seen["once one has closed"] = await taken("127.0.0.1")
        for _, writer in held:
            writer.close()

    _served(node, talk)
    built.storage.close()
    assert seen == {"two of one host": [True, True], "a third of that host": False, "one of another host": True,
                    "one past the bound in all": False, "once one has closed": True}


def test_the_connections_the_interface_refuses_leave_no_error_in_the_log(tmp_path, monkeypatch, caplog):
    """Three connections of one host past its bound, then closed: none is
    answered, and once the tasks that served them are collected the log
    holds no line of error, under Python 3.11 as under 3.13. The image of
    docker/Dockerfile runs under 3.11."""
    monkeypatch.setattr(rpc, "MAX_CLIENT_CONNECTIONS_PER_ADDRESS", 2, raising=False)
    node, built = _node(tmp_path, 1)
    seen = {}

    async def talk(port):
        held = [await _kept(port, "127.0.0.1"), await _kept(port, "127.0.0.1")]
        refused = [await asyncio.open_connection("127.0.0.1", port) for _ in range(3)]
        await asyncio.sleep(0.5)
        seen["refused ended"] = [reader.at_eof() or await reader.read() == b"" for reader, _ in refused]
        for _, writer in [*held, *refused]:
            writer.close()
        await asyncio.sleep(0.3)
        gc.collect()
        await asyncio.sleep(0.2)

    with caplog.at_level(logging.WARNING):
        _served(node, talk)
        gc.collect()
    built.storage.close()
    errors = [record.getMessage().splitlines()[0] for record in caplog.records if record.levelno >= logging.ERROR]
    refusals = [record for record in caplog.records if "connections to the interface already" in record.getMessage()]
    assert seen == {"refused ended": [True, True, True]} and len(refusals) == 3
    assert errors == []


@pytest.mark.parametrize("asked, many", [("GET /chain/block/1", 1_000), ("GET /no/such/path", 60_000),
                                         ("PUT /chain/head", 60_000)],
                         ids=["a block", "a path that does not exist", "a method the path does not take"])
def test_an_answer_its_client_does_not_read_ends_its_connection_within_its_delay(tmp_path, monkeypatch, asked, many):
    """A client that asks for a block a thousand times on one connection, or
    sixty thousand times for what is answered 404 or 405, and reads
    nothing: once the buffers of the system and of the node are full, the
    answer being written does not leave within WRITE_SECONDS, and the
    connection ends at once, what is left of the answers dropped. Another
    client is answered all the while."""
    monkeypatch.setattr(rpc, "WRITE_SECONDS", 0.5, raising=False)
    node, built = _node(tmp_path, 1)
    seen = {}

    async def talk(port):
        loop = asyncio.get_running_loop()
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sock.setblocking(False)
        await loop.sock_connect(sock, ("127.0.0.1", port))
        request = f"{asked} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".encode()
        sending = asyncio.create_task(loop.sock_sendall(sock, request * many))
        server = node._app_runner.server
        while not server.connections:
            await asyncio.sleep(0.01)
        transport, held = server.connections[0].transport, server.connection_made.__self__._held
        started = time.monotonic()
        other = await _kept(port, "127.0.0.1")
        seen["another client answered"] = other is not None
        if other is not None:
            other[1].close()
        while len(server.connections) > 0 and time.monotonic() - started < 5:
            await asyncio.sleep(0.05)
        seen["ended"] = len(server.connections) == 0
        seen["within"] = time.monotonic() - started < 3
        # What the connection held is given back: its transport is closed with nothing left in its buffer, and the
        # connection no longer counts for its host.
        seen["buffer"] = (transport.is_closing(), transport.get_write_buffer_size())
        seen["counted for its host"] = held.get("127.0.0.1", 0)
        sending.cancel()
        await asyncio.gather(sending, return_exceptions=True)
        sock.close()

    _served(node, talk, read_rate_limit_max=10**6)
    built.storage.close()
    assert seen == {"another client answered": True, "ended": True, "within": True, "buffer": (True, 0),
                    "counted for its host": 0}


def test_the_health_of_the_node_is_answered_to_a_client_over_its_budget_of_reads(tmp_path):
    """`/chain/health` is outside the limiter of the reads, in the interface
    as the node assembles it: a client over its budget is answered there,
    where another read is refused 429, so that the probe of an operator
    that asks often is not refused."""
    node, built = _node(tmp_path, 1)
    health = _status(node, "GET", "/chain/health", read_rate_limit_max=0)
    head = _status(node, "GET", "/chain/head", read_rate_limit_max=0)
    built.storage.close()
    assert (health[0], head[0]) == (200, 429)
