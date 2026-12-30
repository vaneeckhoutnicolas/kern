# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a node does with the frames of its peers, on structure version 1.

A frame is four bytes that give a length, then the canonical JSON of one
of seven objects (docs/api-stability.md, section 9.8). Every frame a peer
sends is a text received from outside (section 9.4), which kern.network
reads by kern.schemas.receive, on the network of the node.

What holds it here, on real connections:

- a node says hello first, with the identifier of its network and its
  level; it parts with a peer of another network at its hello, and closes
  a connection on which a frame comes before the hello;
- four bytes that announce more than a frame holds close the connection,
  and so does a text that is not canonical JSON; a frame that is not of
  its schema is refused, and the connection is kept;
- the six transactions that are not of their schema, a fee and an amount
  below zero, and an attestation nested one level too deep, in
  transaction frames: each refused by the rule of its schema, nothing
  taken, nothing raised, and the connection kept;
- one request at a time: the vectors `exchanges` and `served` of
  tests/vectors/kern/schemas.json, and the family `answers`, played
  against the code the node runs;
- the answer to a request for blocks passes through kern.schemas: a reply
  that holds a block with one of those transactions is refused by its
  rule, the request still waits, and the true answer is taken;
- a node answers the requests of a connection in their order, with the
  final blocks it stores, as their canonical JSON;
- a node asks its peers for blocks in turn: a peer that announces more
  than it serves does not take every request.
"""

from __future__ import annotations

import asyncio
import copy
import json
import logging
import socket
import sys
import types
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
import node_v1
from kern import keys, network, schemas
from kern.ledger import Ledger
from kern.node import Node, answer_levels, load_chain
from kern.storage import Storage

NETWORK = identities_v1.NETWORK
LATER = chain_v1.MOMENT + 10**6                 # a clock well after the blocks of these tests
FILE = json.loads((Path(__file__).resolve().parent / "vectors" / "kern" / "schemas.json").read_text(encoding="utf-8"))
SENDER, RECIPIENT = identities_v1.identity(300), identities_v1.identity(301)


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _Peer:
    """A peer on a real connection to a node: what it sends is bytes, and
    what it reads is decoded as the canonical JSON a frame is."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader, self.writer = reader, writer

    @classmethod
    async def to(cls, port: int) -> "_Peer":
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        return cls(reader, writer)

    async def send(self, frame: dict) -> None:
        await self.send_raw(network.encode(frame))

    async def send_raw(self, data: bytes) -> None:
        self.writer.write(data)
        await self.writer.drain()

    async def frame(self, timeout: float = 10.0) -> dict:
        prefix = await asyncio.wait_for(self.reader.readexactly(4), timeout)
        payload = await asyncio.wait_for(self.reader.readexactly(int.from_bytes(prefix, "big")), timeout)
        return keys.decode_canonical(payload)

    async def closed(self, timeout: float = 5.0) -> bool:
        """Whether the node closed the connection: nothing more comes."""
        try:
            while await asyncio.wait_for(self.reader.read(1 << 16), timeout):
                pass
        except (ConnectionError, asyncio.TimeoutError) as error:
            return not isinstance(error, asyncio.TimeoutError)
        return True

    def close(self) -> None:
        self.writer.close()


def _hello(level: int = 0, network_id: bytes = NETWORK) -> dict:
    return {"kind": "hello", "network_id": network_id.hex(), "level": level}


def _running(node: Node, during) -> None:
    """Run `node`, its network on a port of its own, and await
    `during(node)`; then stop it."""
    async def go():
        started = asyncio.create_task(node.start())
        for _ in range(500):
            if node.network is not None and node.network._server is not None:
                break
            await asyncio.sleep(0.01)
        try:
            await during(node)
        finally:
            await node.stop()
            await started

    asyncio.run(go())


def _observer(directory: Path, levels: int = 0) -> tuple:
    """A node without a validator key on a chain of four validators,
    `levels` blocks of which it stores. Returns the node and what the
    stored chain was built from."""
    built = node_v1.stored(directory, levels, count=4)
    chain = load_chain(built.storage)
    node = Node(str(directory), chain, built.storage, None, rpc_port=0, p2p_port=_free_port(), peers=[],
                block_time=1.0, p2p_host="127.0.0.1", clock=lambda: LATER)
    return node, built


def _transfer(nonce: int = 0) -> dict:
    """A transfer of the first validator of the chains built here, which is
    funded and has its key in the registry."""
    return chain_v1.sent(identities_v1.identity(0), "transfer", nonce, recipient=RECIPIENT.address, amount=1)


def _malformed() -> dict:
    """Six transactions that are not of their schema, written in structure
    version 1, a fee and an amount below zero (tests/test_node_mempool_door.py),
    and an attestation one level deeper than a transaction nests (section
    9.4): each signed, only its form wrong. The last one is refused by the
    rule `too_deep` of its schema, in a frame that nests far less than 64
    deep."""
    base = {"sender": SENDER.address, "nonce": 0, "fee": chain_v1.FEE, "gas_limit": 10_000,
            "chain_id": chain_v1.CHAIN, **chain_v1.carried(SENDER)}
    made = {
        "a transfer with no recipient": {**base, "kind": "transfer", "amount": 1},
        "a call with no entry point": {**base, "kind": "call", "recipient": RECIPIENT.address, "amount": 0,
                                       "params": {}},
        "an origination with no code": {**base, "kind": "originate", "initial_storage": {}},
        "governance parameters given as a list": {**base, "kind": "governance_propose", "params": []},
        "a revocation whose identifier is a list": {**base, "kind": "revoke_attestation",
                                                    "params": {"attestation_id": ["ab" * 48]}},
        "a delegation whose validator is an object": {**base, "kind": "delegate_stake", "amount": 1,
                                                      "params": {"validator": {"address": RECIPIENT.address}}},
        "a fee below zero": {**base, "kind": "transfer", "recipient": RECIPIENT.address, "amount": 1, "fee": -500},
        "an amount below zero": {**base, "kind": "transfer", "recipient": RECIPIENT.address, "amount": -500},
        "a claim that takes the transaction to 33 levels": {**base, "kind": "attest", "amount": 0, "params": {
            "schema_id": "s", "subject": "x", "claim": {"a": json.loads("[" * 30 + "]" * 30)}}},
    }
    return {what: {**tx, "signature": schemas.sign_transaction(SENDER, tx)} for what, tx in made.items()}


def _rule(value: object, schema: str = "transaction") -> str:
    try:
        schemas.check(schema, value, NETWORK)
    except schemas.Refused as refusal:
        return refusal.rule
    raise AssertionError("it is of its schema")


# ---------------------------------------------------------------------------
# hello, and what closes a connection
# ---------------------------------------------------------------------------

def test_a_node_says_hello_first_with_its_network_and_its_level(tmp_path):
    node, built = _observer(tmp_path, 2)
    said = []

    async def during(node):
        peer = await _Peer.to(node.p2p_port)
        prefix = await asyncio.wait_for(peer.reader.readexactly(4), 10)
        payload = await peer.reader.readexactly(int.from_bytes(prefix, "big"))
        said.append(payload)
        peer.close()

    _running(node, during)
    assert said == [keys.canonical_json(_hello(2))]
    assert schemas.receive("frame", said[0], NETWORK) == _hello(2)
    built.storage.close()


def test_a_peer_of_another_network_is_parted_at_its_hello(tmp_path, caplog):
    node, built = _observer(tmp_path)
    seen = []

    async def during(node):
        peer = await _Peer.to(node.p2p_port)
        assert (await peer.frame())["kind"] == "hello"
        await peer.send(_hello(5, bytes(32)))
        seen.append(await peer.closed())
        seen.append(node.network.connection_count)

    with caplog.at_level(logging.WARNING, logger="kern.network"):
        _running(node, during)
    assert seen == [True, 0]
    assert "a peer of the network 0000000000000000: parting" in caplog.text
    built.storage.close()


def test_a_frame_that_comes_before_the_hello_of_its_peer_closes_the_connection(tmp_path):
    """Nothing in a frame such as `get_blocks` says from which network it
    comes: a node takes nothing from a connection before its hello."""
    node, built = _observer(tmp_path, 3)
    seen = []

    async def during(node):
        peer = await _Peer.to(node.p2p_port)
        assert (await peer.frame())["kind"] == "hello"
        await peer.send({"kind": "get_blocks", "from": 1, "to": 3})
        seen.append(await peer.closed())

    _running(node, during)
    assert seen == [True]
    built.storage.close()


@pytest.mark.parametrize("data", [b"\x01\x00\x00\x01", b"\x7f\xff\xff\xff", b"\xff\xff\xff\xff"],
                         ids=["one byte too many", "2,147,483,647 bytes", "the most four bytes say"])
def test_four_bytes_that_announce_more_than_a_frame_close_the_connection(tmp_path, data):
    node, built = _observer(tmp_path)
    seen = []

    async def during(node):
        peer = await _Peer.to(node.p2p_port)
        await peer.frame()
        await peer.send(_hello())
        await peer.send_raw(data + network.encode(_hello()))       # what follows is not read
        seen.append(await peer.closed())

    _running(node, during)
    assert seen == [True]
    built.storage.close()


@pytest.mark.parametrize("text", [b'{"kind": "hello", "level": 0}', b"{not json", b"[" * 70 + b"]" * 70,
                                  b'{"level":0,"kind":"hello","network_id":"00"}'],
                         ids=["with spaces", "not JSON", "nested 70 deep", "members out of order"])
def test_a_frame_that_is_not_canonical_json_closes_the_connection(tmp_path, text):
    node, built = _observer(tmp_path)
    seen = []

    async def during(node):
        peer = await _Peer.to(node.p2p_port)
        await peer.frame()
        await peer.send(_hello())
        await peer.send_raw(schemas.frame_prefix(len(text)) + text)
        seen.append(await peer.closed())

    _running(node, during)
    assert seen == [True]
    built.storage.close()


def test_the_transactions_not_of_their_schema_are_refused_by_its_rule_and_the_connection_is_kept(tmp_path, caplog):
    """In transaction frames: each one is refused by the rule of the schema
    of a transaction, nothing of it waits, nothing is raised, and the good
    transaction sent after them is taken on the same connection."""
    node, built = _observer(tmp_path)
    malformed = _malformed()
    seen = []

    async def during(node):
        peer = await _Peer.to(node.p2p_port)
        await peer.frame()
        await peer.send(_hello())
        for tx in malformed.values():
            await peer.send({"kind": "transaction", "tx": tx})
        good = _transfer()
        await peer.send({"kind": "transaction", "tx": good})
        for _ in range(200):
            if node.storage.mempool_size():
                break
            await asyncio.sleep(0.02)
        seen.append([row.hash_hex for row in node.storage.waiting()])
        seen.append(schemas.transaction_id(NETWORK, good).hex())
        seen.append(node.network.connection_count)
        peer.close()

    with caplog.at_level(logging.WARNING):
        _running(node, during)
    waiting, good, connections = seen
    assert waiting == [good] and connections == 1
    refusals = [record.getMessage() for record in caplog.records if "rejected frame" in record.getMessage()]
    assert len(refusals) == len(malformed)
    for (what, tx), said in zip(malformed.items(), refusals):
        assert said.startswith(f"rejected frame: {_rule(tx)} at tx"), (what, said)
    assert "Traceback" not in caplog.text and "error handling" not in caplog.text
    built.storage.close()


# ---------------------------------------------------------------------------
# One request at a time: the vectors, against the code the node runs
# ---------------------------------------------------------------------------

class _Recording(asyncio.StreamReader):
    """A reader that keeps how many bytes it is asked for, each time."""

    def __init__(self) -> None:
        super().__init__()
        self.asked: list[int] = []

    async def readexactly(self, n: int) -> bytes:
        self.asked.append(n)
        return await super().readexactly(n)


def _prefix_verdict(prefix: str) -> str:
    """What kern.network.read_frame does with four bytes, read one and then
    three: `accepted` when it goes on to read the first piece of the frame
    they announce, `refused` when it closes the connection there."""
    async def go():
        reader = _Recording()
        reader.feed_data(bytes.fromhex(prefix))
        reader.feed_eof()
        await network.read_frame(reader, NETWORK)
        return reader.asked
    asked = asyncio.run(go())
    return "accepted" if asked == [1, 3, min(int(prefix, 16), network.PIECE_BYTES)] else "refused"


def test_the_exchanges_of_the_vectors_are_those_of_the_node():
    """Each record of `exchanges`, played against kern.network.Asking, the
    state of one connection, and kern.network.read_frame for four bytes."""
    assert len(FILE["exchanges"]) == 8
    for record in FILE["exchanges"]:
        asking, closed, verdicts = network.Asking(), False, []
        for step in record["steps"]:
            if closed:
                verdicts.append("closed")
            elif "ask" in step:
                verdicts.append("accepted" if asking.ask(*step["ask"]) else "refused")
            elif "blocks" in step:
                verdicts.append("accepted" if asking.answered(step["blocks"]) is not None else "refused")
            else:
                verdict = _prefix_verdict(step["prefix"])
                verdicts.append(verdict)
                closed = verdict == "refused"
        assert verdicts == record["verdicts"], record["why"]


class _Sizes:
    """What answer_levels reads of a storage: the size of the block stored
    at each level, here those a vector holds."""

    def __init__(self, held: dict) -> None:
        self.held = held

    def block_size(self, level: int):
        return self.held.get(level)


def test_the_answers_and_the_served_requests_of_the_vectors_are_those_of_the_node():
    """`answers`: the levels the node sends for a request, given the sizes
    of the blocks it holds; `served`: two requests on one connection, each
    answered in its order (kern.node.answer_levels, which the node serves
    from its storage)."""
    assert len(FILE["answers"]) == 11 and len(FILE["served"]) == 3
    for record in FILE["answers"]:
        held = {level: size for level, size in record["held"]}
        assert answer_levels(_Sizes(held), record["from"], record["to"]) == record["levels"], record["why"]
    for record in FILE["served"]:
        held = {level: size for level, size in record["held"]}
        assert [answer_levels(_Sizes(held), first, last) for first, last in record["requests"]] == \
            record["answers"], record["why"]


def test_a_node_answers_the_requests_of_a_connection_in_their_order_with_the_blocks_it_stores(tmp_path):
    """The requests of the record of `served` that holds two of them, on a
    real connection: two answers, in the order of the requests, each the
    canonical JSON of a `blocks` frame of the final blocks as the node
    stores them; and a request it cannot serve answered by an empty list."""
    node, built = _observer(tmp_path, 5)
    answers = []

    async def during(node):
        peer = await _Peer.to(node.p2p_port)
        await peer.frame()
        await peer.send(_hello())
        for first, last in ((4, 5), (1, 2), (2, 3), (2, 3), (7, 9), (5, 9)):
            await peer.send({"kind": "get_blocks", "from": first, "to": last})
        for _ in range(6):
            prefix = await asyncio.wait_for(peer.reader.readexactly(4), 10)
            answers.append(await peer.reader.readexactly(int.from_bytes(prefix, "big")))
        peer.close()

    _running(node, during)
    stored = {level: keys.canonical_json(final) for level, final in built.finals.items()}
    expected = [[4, 5], [1, 2], [2, 3], [2, 3], [], [5]]
    assert answers == [network.blocks_frame([stored[level] for level in levels]) for levels in expected]
    for payload, levels in zip(answers, expected):
        frame = schemas.receive("frame", payload, NETWORK)
        assert [final["block"]["header"]["level"] for final in frame["blocks"]] == levels
    built.storage.close()


def _answered(tmp_path, replies):
    """A node at level 0 on the chain of `stored`, connected to a peer that
    holds three final blocks and announces level 3 in its hello: the node
    asks it for the levels 1 to 3, and the peer sends `replies(finals)`,
    frame after frame. Returns the requests the node sent, the height it
    reached, and what the node logged."""
    built = node_v1.stored(tmp_path / "ahead", 3, count=4)
    built.storage.close()
    finals = [built.finals[level] for level in (1, 2, 3)]
    directory = tmp_path / "behind"
    directory.mkdir()
    storage = Storage(str(directory))
    chain = Ledger(built.genesis)
    storage.note_format()
    storage.save_state(dict(chain.state), 0, first_root=node_v1.root(chain.state))
    storage.save_block(0, chain.head_hash, built.genesis)
    node = Node(str(directory), chain, storage, None, rpc_port=0, p2p_port=_free_port(), peers=[], block_time=1.0,
                p2p_host="127.0.0.1", clock=lambda: LATER)
    asked = []

    async def during(node):
        server = await asyncio.start_server(lambda reader, writer: serve(reader, writer), "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        done = asyncio.Event()

        async def serve(reader, writer):
            peer = _Peer(reader, writer)
            await peer.send(_hello(3))
            assert (await peer.frame())["kind"] == "hello"
            for reply in replies(finals):
                if "kind" not in reply:                        # a request the node is to send first
                    asked.append(await peer.frame())
                    continue
                await peer.send(reply)
            for _ in range(100):
                if node.chain.height == 3:
                    break
                await asyncio.sleep(0.02)
            done.set()

        assert await node.network.connect("127.0.0.1", port)
        await asyncio.wait_for(done.wait(), 20)
        server.close()

    _running(node, during)
    height = node.chain.height
    storage.close()
    return asked, height


@pytest.mark.parametrize("what", sorted(_malformed()))
def test_an_answer_that_holds_a_transaction_not_of_its_schema_is_refused_and_the_request_still_waits(
        tmp_path, caplog, what):
    """The answer to a request for blocks passes through kern.schemas: one
    whose first block holds one of the transactions of `_malformed` in the
    place of its own is not a `blocks` frame of its schema, and is refused
    by the rule of that transaction, nothing of it taken and nothing
    raised. The request still waits: the true answer that follows is
    taken."""
    tx = _malformed()[what]
    rule = _rule(tx)

    def replies(finals):
        damaged = copy.deepcopy(finals[0])
        damaged["block"]["transactions"][0] = tx
        return [{}, {"kind": "blocks", "blocks": [damaged, *finals[1:]]}, {"kind": "blocks", "blocks": finals}]

    with caplog.at_level(logging.WARNING):
        asked, height = _answered(tmp_path, replies)
    assert asked == [{"kind": "get_blocks", "from": 1, "to": 3}] and height == 3
    refusals = [record.getMessage() for record in caplog.records if "rejected frame" in record.getMessage()]
    assert len(refusals) == 1 and refusals[0].startswith(f"rejected frame: {rule} at blocks.0.block.transactions.0")
    assert "Traceback" not in caplog.text and "error handling" not in caplog.text


def test_blocks_nobody_asked_for_and_an_answer_to_another_request_are_refused(tmp_path, caplog):
    """A `blocks` frame is the answer to the request that waits on its
    connection (section 9.8): one that does not start at the first level
    asked for is refused, and the request still waits."""
    def replies(finals):
        return [{}, {"kind": "blocks", "blocks": finals[1:]}, {"kind": "blocks", "blocks": finals}]

    with caplog.at_level(logging.WARNING):
        asked, height = _answered(tmp_path, replies)
    assert asked == [{"kind": "get_blocks", "from": 1, "to": 3}] and height == 3
    assert caplog.text.count("a blocks frame that answers no request waiting on its connection: refused") == 1


def test_a_node_asks_again_from_the_level_after_the_last_one_it_received(tmp_path):
    """An answer that holds fewer blocks than were asked for: the node asks
    again from the level after the last block it received, up to the last
    level it asked for, once the answer has come."""
    def replies(finals):
        return [{}, {"kind": "blocks", "blocks": finals[:1]}, {}, {"kind": "blocks", "blocks": finals[1:]}]

    asked, height = _answered(tmp_path, replies)
    assert asked == [{"kind": "get_blocks", "from": 1, "to": 3}, {"kind": "get_blocks", "from": 2, "to": 3}]
    assert height == 3


class _Kept:
    """A writer that keeps the frames written to one peer, whatever the
    pieces they are written in."""

    def __init__(self) -> None:
        self.frames: list = []
        self.unread = b""

    def write(self, data: bytes) -> None:
        self.unread += data
        while len(self.unread) >= 4 and len(self.unread) >= 4 + schemas.announced(self.unread[:4]):
            size = schemas.announced(self.unread[:4])
            self.frames.append(keys.decode_canonical(self.unread[4:4 + size]))
            self.unread = self.unread[4 + size:]

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass


def test_a_peer_that_connects_again_takes_its_turn_after_those_that_are_there():
    """An honest peer among others that answer each request with no block,
    close, and connect again. A connection that is new has never been asked,
    and waits for its turn all the same behind those that stood before it:
    of as many requests as there are peers, the honest one has one."""
    async def go(others: int) -> list:
        net = network.Network("127.0.0.1", 0, network_id=NETWORK, on_block=None, on_tx=None, get_head_level=lambda: 3)

        def connected() -> "network.Connection":
            connection = net._attach(_Kept())
            connection.greeted, connection.level = True, 1_000
            return connection

        honest, asked = connected(), []
        for _ in range(others):
            connected()
        for _ in range(3 * (others + 1)):
            assert await net.request_blocks(4, 6)
            [connection] = [c for c in net._connections.values() if c.asking.waiting is not None]
            asked.append(connection is honest)
            await net._dispatch({"kind": "blocks", "blocks": []}, connection)
            if connection is not honest:
                net._close(connection)
                connected()
        for connection in list(net._connections.values()):
            net._close(connection)
        return asked

    for others in (1, 3, 8):
        asked = asyncio.run(go(others))
        assert asked == ([True] + [False] * others) * 3, others


@pytest.mark.parametrize("clock", ["the clock of the machine", "a clock that stands still"])
def test_a_peer_whose_answers_bring_nothing_is_not_the_one_asked_each_time(monkeypatch, clock):
    """Two peers: one announced level 1,000 in its hello and answers every
    request with no block, the other announced level 3. A node that asks
    for blocks asks each in turn, the one asked the longest ago first: the
    first one does not take every request of the node, and the node is not
    held at its level by a peer that announces more than it serves. The turn
    is that of the requests, and no clock tells it: one that moves by steps
    gives two requests the same moment."""
    if clock == "a clock that stands still":
        monkeypatch.setattr(network, "time", types.SimpleNamespace(monotonic=lambda: 100.0))

    async def nothing(_frame):
        pass

    async def go():
        net = network.Network("127.0.0.1", 0, network_id=NETWORK, on_block=nothing, on_tx=nothing,
                              get_head_level=lambda: 3)
        far, near = _Kept(), _Kept()
        for writer, level in ((far, 1_000), (near, 3)):
            connection = net._attach(writer)
            connection.greeted, connection.level = True, level
        asked = []
        for _ in range(4):
            assert await net.request_blocks(4, 6)
            writer = next(w for w, c in net._connections.items() if c.asking.waiting is not None)
            asked.append("far" if writer is far else "near")
            await net._dispatch({"kind": "blocks", "blocks": []}, net._connections[writer])
        while any(connection.outbox for connection in net._connections.values()):
            await asyncio.sleep(0)
        return asked, far.frames, near.frames

    asked, to_far, to_near = asyncio.run(go())
    assert asked == ["far", "near", "far", "near"]
    assert to_far == to_near == [{"kind": "get_blocks", "from": 4, "to": 6}] * 2
