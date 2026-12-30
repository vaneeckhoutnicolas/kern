# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a peer can make a node pay, by reading slowly or by sending what
is refused.

A node writes to each connection through a queue of its own, which a task
of that connection empties (kern.network): no broadcast and no answer
waits for a peer, so neither the consensus of the node nor its reading of
the other connections does. What waits to be written is bounded, for each
connection (SEND_QUEUE_BYTES) and for the node as a whole
(SEND_QUEUE_TOTAL_BYTES); a connection whose queue would hold more, or
whose peer does not read what was written within WRITE_SECONDS, is
closed. An answer to a request for blocks is written from the texts the
node stores, without a copy of them, and a queue holds the longest of them
only (tests/test_a_node_that_catches_up_keeps_its_peers.py). A host holds
MAX_CONNECTIONS_PER_ADDRESS incoming connections to a node at most.

A frame is measured once and encoded once as it is read (kern.schemas.receive),
a frame longer than THREAD_BYTES is read in a thread of its own, so that
the loop of the node goes on meanwhile, and a peer whose frames are
refused more than REFUSALS_PER_CONNECTION times is parted with: a frame
that is not of its schema, and one that brings a signature that does not
hold, a vote, a proposal or a final block. A transaction whose signature
does not hold is counted apart, and closes nothing. A connection that its
peer resets ends as one that its peer closes.

An address a node parted with, because its queue overflowed, because its
peer did not take a write in time or because it brought too many refused
frames, does not connect again before PARTED_SECONDS: the node closes an
incoming connection of that host without a hello, and does not open one to
that address.
"""

from __future__ import annotations

import asyncio
import json
import logging
import socket
import struct
import sys
import threading
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
import test_a_false_signature_at_every_door as door
from kern import keys, network, schemas
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node
from kern.storage import Storage

NETWORK = identities_v1.NETWORK


async def _nothing(*_args):
    pass


def _net(**named) -> network.Network:
    return network.Network("127.0.0.1", 0, network_id=NETWORK, on_block=_nothing, on_tx=_nothing,
                           get_head_level=lambda: 0, **named)


class _Stuck:
    """A writer whose peer reads nothing: what is written stays, and a
    drain never ends."""

    def __init__(self) -> None:
        self.written: list = []
        self.closed = False
        self.transport = self

    def write(self, data) -> None:
        self.written.append(data)

    def writelines(self, data) -> None:
        self.written.extend(data)

    async def drain(self) -> None:
        await asyncio.Event().wait()

    def close(self) -> None:
        self.closed = True

    def abort(self) -> None:
        self.closed = True

    def is_closing(self) -> bool:
        return self.closed

    def get_extra_info(self, name, default=None):
        return ("127.0.0.1", 1) if name == "peername" else default


def _connected(net: network.Network, writer) -> "network.Connection":
    connection = network.Connection(writer)
    connection.greeted = True
    net._connections[writer] = connection
    return connection


def _vote() -> dict:
    return chain_v1.vote(identities_v1.identity(0), "endorse", 1, 0, "ab" * 48)


# ---------------------------------------------------------------------------
# no broadcast and no answer waits for a peer
# ---------------------------------------------------------------------------

def test_a_broadcast_returns_before_a_peer_that_reads_nothing_has_read_anything():
    """Three connections, the second of a peer that reads nothing: a vote
    is broadcast to the three without waiting for that peer."""
    async def go():
        net = _net()
        stuck = _Stuck()
        for writer in (_Stuck(), stuck, _Stuck()):
            _connected(net, writer)
        started = time.monotonic()
        await asyncio.wait_for(net.broadcast_consensus(_vote()), 2.0)
        await asyncio.wait_for(net.broadcast_consensus(_vote()), 2.0)
        return time.monotonic() - started
    assert asyncio.run(go()) < 2.0


def test_the_frames_that_wait_for_peers_hold_no_more_than_their_bounds():
    """Six peers that read nothing, each sent frames of a mebibyte until its
    queue is full, after an answer with blocks that fill a frame: the queues
    of the node hold no more than their bound together. The connection
    closed for that bound is one whose queue holds the most, the oldest
    here, where all hold as much, and not the one whose frame comes. A
    second request on a connection whose answer waits closes that
    connection."""
    texts = [b"x" * 23_973] * 700                           # what fills a frame, as stored texts
    async def go():
        net = _net(blocks_of=lambda first, last: texts)
        connections = [_connected(net, _Stuck()) for _ in range(6)]
        for connection in connections:
            await asyncio.wait_for(net._dispatch({"kind": "get_blocks", "from": 1, "to": 700}, connection), 2.0)
            net._send_frame(connection, bytes(network.SEND_QUEUE_BYTES - connection.queued))
            assert net._queued <= network.SEND_QUEUE_TOTAL_BYTES
            assert all(c.queued <= network.SEND_QUEUE_BYTES for c in connections)
        open_ = [c for c in connections if not c.closed]
        again = open_[-1]
        await asyncio.wait_for(net._dispatch({"kind": "get_blocks", "from": 1, "to": 700}, again), 2.0)
        return connections, open_, again
    connections, open_, again = asyncio.run(go())
    assert len(open_) == network.SEND_QUEUE_TOTAL_BYTES // network.SEND_QUEUE_BYTES
    assert again.closed and again.writer.closed
    assert [c.closed for c in connections].count(True) == 6 - len(open_) + 1
    assert [c.closed for c in connections] == [True, True, False, False, False, True]


def test_a_peer_that_does_not_read_within_the_time_of_a_write_is_parted_with(monkeypatch):
    """A connection whose peer does not read what was written: once the
    time of a write is over, the connection is closed, while the node runs."""
    monkeypatch.setattr(network, "WRITE_SECONDS", 0.2, raising=False)

    async def go():
        net = _net()
        stuck = _Stuck()
        connection = net._attach(stuck)
        await asyncio.wait_for(net.broadcast_consensus(_vote()), 2.0)
        for _ in range(100):
            if connection.closed:
                break
            await asyncio.sleep(0.02)
        return connection.closed, stuck.closed, len(stuck.written)
    closed, aborted, written = asyncio.run(go())
    assert closed and aborted
    assert written                                          # it was written, and never read


def test_an_answer_is_written_from_the_stored_texts_themselves():
    """The final blocks of an answer are the texts the node reads from its
    storage, written as they are, between the bytes of the frame around
    them: none of them is copied into a frame of its own."""
    texts = [keys.canonical_json({"n": n}) for n in range(3)]
    async def go():
        net = _net(blocks_of=lambda first, last: texts)
        connection = _connected(net, _Stuck())
        await asyncio.wait_for(net._dispatch({"kind": "get_blocks", "from": 1, "to": 3}, connection), 2.0)
        return connection
    connection = asyncio.run(go())
    [(segments, size)] = list(connection.outbox)
    assert all(any(segment is text for segment in segments) for text in texts)
    frame = b"".join(segments)
    assert frame == schemas.frame_prefix(size - 4) + network.blocks_frame(texts) and len(frame) == size


def test_a_host_holds_a_bounded_number_of_connections_to_a_node():
    """One connection more than the bound, from one address: the node
    closes it without a hello, and keeps the others."""
    bound = network.MAX_CONNECTIONS_PER_ADDRESS

    async def go():
        net = _net()
        await net.start()
        port = net._server.sockets[0].getsockname()[1]
        opened = []
        try:
            for _ in range(bound + 1):
                opened.append(await asyncio.open_connection("127.0.0.1", port))
                await asyncio.sleep(0.05)
            greeted = []
            for reader, _writer in opened:
                try:
                    greeted.append(len(await asyncio.wait_for(reader.read(4), 2.0)) == 4)
                except (asyncio.TimeoutError, ConnectionError):
                    greeted.append(False)
            return greeted, net.connection_count
        finally:
            for _reader, writer in opened:
                writer.close()
            await net.stop()
    greeted, count = asyncio.run(go())
    assert greeted == [True] * bound + [False] and count == bound


def test_a_validator_finalizes_while_a_peer_asks_for_blocks_and_reads_nothing(tmp_path):
    """A validator alone, running: a peer says hello, asks for blocks two
    hundred times, and reads nothing more. The node goes on finalizing
    blocks all the while, and parts with that peer."""
    from test_data_directory import _run, _until, _validator
    from test_start_refusals import _initialised

    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)
    seen = {}

    async def during(node, started):
        await _until(lambda: node.chain.height >= 20)
        sock = socket.socket()
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sock.setblocking(False)
        await asyncio.get_running_loop().sock_connect(sock, ("127.0.0.1", node.p2p_port))
        reader, writer = await asyncio.open_connection(sock=sock)
        size = int.from_bytes(await reader.readexactly(4), "big")
        await reader.readexactly(size)                           # the hello of the node, then nothing
        writer.write(network.encode({"kind": "hello", "network_id": NETWORK.hex(), "level": 0}))
        for _ in range(200):
            writer.write(network.encode({"kind": "get_blocks", "from": 1, "to": 20}))
        await writer.drain()
        before = node.chain.height
        await asyncio.sleep(5)
        seen["levels"] = node.chain.height - before
        seen["connections"] = node.network.connection_count
        sock.close()

    _run(node, during)
    node.storage.close()
    assert seen["levels"] >= 5, seen
    assert seen["connections"] == 0, seen


# ---------------------------------------------------------------------------
# what a refused frame costs
# ---------------------------------------------------------------------------

def test_a_frame_is_measured_once_and_encoded_once_as_it_is_read(monkeypatch):
    """The nesting of a frame is measured on its bytes once, and its value
    is encoded once, to compare it with those bytes: its size is the
    length of the bytes, which the schema of a frame is given."""
    import kern.keys
    import kern.nesting

    measured, encoded = [], []
    depth, canonical = kern.nesting.json_depth, kern.keys.canonical_json

    def counted_depth(data):
        measured.append(len(data))
        return depth(data)

    def counted_encoding(value):
        encoded.append(1)
        return canonical(value)

    for module in (schemas, kern.keys, kern.nesting):
        if hasattr(module, "json_depth"):
            monkeypatch.setattr(module, "json_depth", counted_depth)
    monkeypatch.setattr(kern.keys, "canonical_json", counted_encoding)
    frame = keys.canonical_json({"kind": "get_blocks", "from": 1, "to": 2})
    deep = b"[" * 38 + b"]" * 38
    nested = b'{"blocks":[' + b",".join([deep] * 4) + b'],"kind":"blocks"}'
    for data in (frame, nested):
        measured.clear(), encoded.clear()
        try:
            schemas.receive("frame", data, NETWORK)
        except schemas.Refused:
            pass
        assert (len(measured), len(encoded)) == (1, 1), (data[:40], measured, encoded)


def test_a_frame_longer_than_its_bound_for_the_thread_is_read_in_a_thread_of_its_own(monkeypatch):
    """A long frame is read out of the loop of the node: kern.schemas.receive
    runs in another thread for it, and in the loop for a short one."""
    threads = []
    real = schemas.receive

    def noted(schema, data, network_id):
        threads.append(threading.get_ident())
        return real(schema, data, network_id)

    monkeypatch.setattr(schemas, "receive", noted)
    long_text = keys.canonical_json({"kind": "transaction", "tx": {"x": "a" * (2 << 20)}})
    short_text = keys.canonical_json({"kind": "get_blocks", "from": 1, "to": 2})

    async def go():
        loop_thread = threading.get_ident()
        for text in (long_text, short_text):
            reader = asyncio.StreamReader()
            reader.feed_data(schemas.frame_prefix(len(text)) + text)
            reader.feed_eof()
            await network.read_frame(reader, NETWORK)
        return loop_thread
    loop_thread = asyncio.run(go())
    assert threads[0] != loop_thread and threads[1] == loop_thread


def test_a_peer_whose_frames_are_refused_again_and_again_is_parted_with(tmp_path, caplog):
    """Frames that are canonical JSON and not of their schema are refused
    one by one, the connection kept, up to REFUSALS_PER_CONNECTION; the
    next one closes the connection."""
    bound = network.REFUSALS_PER_CONNECTION
    refused = keys.canonical_json({"kind": "transaction", "tx": {}})

    async def go():
        net = _net()
        await net.start()
        port = net._server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        try:
            size = int.from_bytes(await reader.readexactly(4), "big")
            await reader.readexactly(size)
            writer.write(network.encode({"kind": "hello", "network_id": NETWORK.hex(), "level": 0}))
            await writer.drain()
            open_after = []
            for _ in range(bound + 1):
                writer.write(schemas.frame_prefix(len(refused)) + refused)
                await writer.drain()
                await asyncio.sleep(0.05)
                open_after.append(net.connection_count)
            return open_after
        finally:
            writer.close()
            await net.stop()

    with caplog.at_level(logging.WARNING):
        open_after = asyncio.run(go())
    assert open_after == [1] * bound + [0]
    assert caplog.text.count("rejected frame") == bound + 1


def test_a_connection_its_peer_resets_ends_without_an_error_of_the_interpreter(caplog):
    """A peer that resets its connection while the node waits for the rest
    of a frame: the node ends that connection as one that is closed, and
    writes no error of the interpreter in its log."""
    async def go():
        net = _net()
        await net.start()
        port = net._server.sockets[0].getsockname()[1]
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        size = int.from_bytes(await reader.readexactly(4), "big")
        await reader.readexactly(size)
        writer.write((100).to_bytes(4, "big") + b'{"kind":')
        await writer.drain()
        await asyncio.sleep(0.1)
        writer.get_extra_info("socket").setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        writer.transport.abort()
        await asyncio.sleep(0.3)
        count = net.connection_count
        await net.stop()
        return count

    with caplog.at_level(logging.DEBUG):
        count = asyncio.run(go())
    assert count == 0
    errors = [record for record in caplog.records if record.levelno >= logging.ERROR]
    assert errors == [], [record.getMessage() for record in errors]


# ---------------------------------------------------------------------------
# an address the node parted with waits before it connects again
# ---------------------------------------------------------------------------

async def _greeted(port: int, host: str = "127.0.0.1") -> bool:
    """Whether a new connection of `host` to the node at `port` receives its hello."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port, local_addr=(host, 0))
    try:
        return len(await asyncio.wait_for(reader.read(4), 2.0)) == 4
    except (asyncio.TimeoutError, ConnectionError):
        return False
    finally:
        writer.close()


async def _wait_closed(connection: "network.Connection") -> None:
    for _ in range(200):
        if connection.closed:
            return
        await asyncio.sleep(0.02)
    raise AssertionError("the connection is still open")


async def _part_by_refusals(net: network.Network, port: int, outgoing=None) -> None:
    """A peer that brings one refused frame more than a connection may, on
    a connection it opens to the node, or on one the node opens to it."""
    refused = keys.canonical_json({"kind": "transaction", "tx": {}})
    frames = [network.encode({"kind": "hello", "network_id": NETWORK.hex(), "level": 0})] + [
        schemas.frame_prefix(len(refused)) + refused] * (network.REFUSALS_PER_CONNECTION + 1)

    async def talk(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        size = int.from_bytes(await reader.readexactly(4), "big")
        await reader.readexactly(size)
        for frame in frames:
            writer.write(frame)
            await writer.drain()
        await reader.read()                                 # until the node closes the connection
        writer.close()

    if outgoing is None:
        await talk(*await asyncio.open_connection("127.0.0.1", port))
        return
    server = await asyncio.start_server(talk, "127.0.0.1", 0)
    try:
        peer = server.sockets[0].getsockname()
        assert await net.connect(*peer)
        for _ in range(200):
            if not net.is_connected_to(*peer):
                break
            await asyncio.sleep(0.02)
        assert not net.is_connected_to(*peer)
        outgoing[:] = peer[:2]
    finally:
        server.close()


def _attached(net: network.Network, outgoing) -> "network.Connection":
    """A connection of the node with a peer that reads nothing: an incoming
    one of the host 127.0.0.1, or an outgoing one to an address."""
    if outgoing:
        connection = net._attach(_Stuck(), tuple(outgoing))
    else:
        connection = net._attach(_Stuck(), host="127.0.0.1")
    connection.greeted = True
    return connection


async def _part_by_a_full_queue(net: network.Network, port: int, outgoing=None) -> None:
    """A peer that asks for blocks twice and reads nothing: the second
    answer would hold more than the queue of a connection."""
    net.blocks_of = lambda first, last: [b"x" * 23_973] * 700
    connection = _attached(net, outgoing)
    for _ in range(2):
        await net._dispatch({"kind": "get_blocks", "from": 1, "to": 700}, connection)
    await _wait_closed(connection)


async def _part_by_a_slow_write(net: network.Network, port: int, outgoing=None) -> None:
    """A peer that does not take what was written to it in time."""
    connection = _attached(net, outgoing)
    await net.broadcast_consensus(_vote())
    await _wait_closed(connection)


PARTINGS = [pytest.param(_part_by_refusals, id="too many refused frames"),
            pytest.param(_part_by_a_full_queue, id="a queue that overflows"),
            pytest.param(_part_by_a_slow_write, id="a write too slow")]


@pytest.mark.parametrize("part", PARTINGS)
def test_a_host_the_node_parted_with_does_not_connect_again_before_its_delay(monkeypatch, part):
    """The host of a connection that the node closed for one of the three
    reasons: a new connection of that host is closed without a hello until
    PARTED_SECONDS have passed, and taken again after them. Another host
    is taken meanwhile."""
    monkeypatch.setattr(network, "WRITE_SECONDS", 0.2, raising=False)
    monkeypatch.setattr(network, "PARTED_SECONDS", 1.0, raising=False)

    async def go():
        net = _net()
        await net.start()
        port = net._server.sockets[0].getsockname()[1]
        try:
            assert await _greeted(port)
            await part(net, port)
            started = time.monotonic()
            refused = await _greeted(port)
            other = await _greeted(port, "127.0.0.2")
            while time.monotonic() - started < 1.2:
                await asyncio.sleep(0.05)
            return refused, other, await _greeted(port)
        finally:
            await net.stop()
    refused, other, later = asyncio.run(go())
    assert (refused, other, later) == (False, True, True)


@pytest.mark.parametrize("part", PARTINGS)
def test_an_address_the_node_parted_with_is_not_connected_to_again_before_its_delay(monkeypatch, part):
    """An outgoing connection that the node closed for one of the three
    reasons: the node does not open one to that address until
    PARTED_SECONDS have passed, and opens one after them."""
    monkeypatch.setattr(network, "WRITE_SECONDS", 0.2, raising=False)
    monkeypatch.setattr(network, "PARTED_SECONDS", 1.0, raising=False)

    async def go():
        net, peer = _net(), _net()
        await peer.start()
        address = ["127.0.0.1", peer._server.sockets[0].getsockname()[1]]
        try:
            await part(net, address[1], outgoing=address)
            if part is _part_by_refusals:                   # the peer that refused is gone: one listens there
                await peer.stop()
                peer = network.Network(address[0], address[1], network_id=NETWORK, on_block=_nothing,
                                       on_tx=_nothing, get_head_level=lambda: 0)
                await peer.start()
            started = time.monotonic()
            soon = await net.connect(*address, quiet=True)
            while time.monotonic() - started < 1.2:
                await asyncio.sleep(0.05)
            later = await net.connect(*address, quiet=True)
            return soon, later
        finally:
            await net.stop()
            await peer.stop()
    assert asyncio.run(go()) == (False, True)


# ---------------------------------------------------------------------------
# what a frame whose signature does not hold costs
# ---------------------------------------------------------------------------

def _validator_among_four(directory: Path) -> tuple:
    """A validator of the four of tests/test_a_false_signature_at_every_door.py,
    not the proposer of the first round, alone: it stays at the round 0 of
    the level 1, whose round lasts longer than a test. Returns the node and
    its identity."""
    directory.mkdir(parents=True, exist_ok=True)
    genesis = door._genesis()
    chain, storage = Ledger(genesis), Storage(str(directory))
    door._stored(storage, chain, genesis)
    me = next(pair for pair in door.VALIDATORS if pair.address != chain.proposer(0))
    baker = BakerConfig(Keyring(me.address, [me]), block_time=1_000.0, sign_from_level=1)
    node = Node(str(directory), chain, storage, baker, rpc_port=0, p2p_port=0, peers=[], block_time=1_000.0,
                p2p_host="127.0.0.1", clock=lambda: door.LATER)
    return node, me


def _frame(kind: str, case: str, me) -> bytes:
    """The frame of `kind` for the level 1 and its round 0, whose one flaw,
    with door.FORGED, is a signature that another key made: a transaction,
    a vote, a proposal, or a final block that holds such a transaction."""
    forger = door.FORGER if case == door.FORGED else None
    if kind == "a transaction":
        tx = chain_v1.sent(door.USER, "transfer", 0, signer=forger, recipient=door.PAYEE.address, amount=1,
                           **chain_v1.carried(door.USER))
        return network.encode({"kind": "transaction", "tx": tx})
    if kind == "a final block":
        return network.encode({"kind": "block", **door._block(case)[2]})
    proposer, block, _ = door._block(door.SIGNED)
    block_hash = schemas.block_hash(NETWORK, block["header"]).hex()
    if kind in ("a vote", "a vote of a later level"):
        other = next(pair for pair in door.VALIDATORS if pair.address not in (me.address, proposer.address))
        level = 1 if kind == "a vote" else 2
        return network.encode({"kind": "consensus",
                               "msg": chain_v1.vote(other, "preendorse", level, 0, block_hash, signer=forger)})
    return network.encode({"kind": "proposal", "block": block,
                           "proposal": chain_v1.proposal(proposer, 1, 0, block_hash, signer=forger)})


ASKED = network.encode({"kind": "get_blocks", "from": 1, "to": 1})


async def _answered(reader: asyncio.StreamReader) -> bool:
    """Whether the answer to a request for blocks comes on a connection,
    after the frames the node sends there meanwhile: False when the
    connection ends first."""
    while True:
        try:
            size = int.from_bytes(await asyncio.wait_for(reader.readexactly(4), 60.0), "big")
            frame = json.loads(await asyncio.wait_for(reader.readexactly(size), 60.0))
        except (asyncio.IncompleteReadError, ConnectionError):
            return False
        if frame["kind"] == "blocks":
            return True


@pytest.mark.parametrize("kind", ["a transaction", "a vote", "a proposal", "a final block", "a vote of a later level"])
@pytest.mark.parametrize("case", [door.FORGED, door.SIGNED])
def test_a_peer_whose_frames_bring_a_signature_that_does_not_hold_is_parted_with(tmp_path, case, kind):
    """A validator running, and a peer that sends it the same frame again
    and again. A frame that brings a signature that does not hold is
    counted with the refused frames of its connection, up to
    REFUSALS_PER_CONNECTION, the connection kept; the next one closes the
    connection, and the host of the peer is parted with, as for frames
    that are not of their schema. A frame whose signatures hold is not
    counted: the node takes it once, and what comes again changes nothing.
    Nor is a vote of a level after the next one: a rotation in a block the
    node does not hold yet may have recorded the key that signs it. A
    transaction is counted apart, and the connection answers all the same."""
    bound = network.REFUSALS_PER_CONNECTION
    node, me = _validator_among_four(tmp_path / "node")
    frame = _frame(kind, case, me)
    seen = {}

    async def go():
        started = asyncio.create_task(node.start())
        try:
            while not (node._app_runner is not None and node._app_runner.addresses):
                assert not started.done()
                await asyncio.sleep(0.01)
            port = node.network._server.sockets[0].getsockname()[1]
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
            await reader.readexactly(int.from_bytes(await reader.readexactly(4), "big"))      # its hello
            writer.write(network.encode({"kind": "hello", "network_id": NETWORK.hex(), "level": 0})
                         + frame * bound + ASKED)
            await writer.drain()
            seen["answered after the bound"] = await _answered(reader)
            seen["counted"] = [(c.refusals, c.false_transactions) for c in node.network._connections.values()
                               if c.outgoing is None]
            try:
                writer.write(frame + ASKED)
                await writer.drain()
            except ConnectionError:
                pass
            seen["answered after one more"] = await _answered(reader)
            seen["greeted again"] = await _greeted(port)
            writer.close()
        finally:
            await node.stop()
            await started

    asyncio.run(go())
    apart = case == door.FORGED and kind == "a transaction"
    counted = case == door.FORGED and kind not in ("a transaction", "a vote of a later level")
    assert seen == {"answered after the bound": True, "counted": [(bound * counted, bound * apart)],
                    "answered after one more": not counted, "greeted again": not counted}


# ---------------------------------------------------------------------------
# what a proposal costs the connection that relays it
# ---------------------------------------------------------------------------

class _Relayed(door._Net):
    """What a node sends to its peers, the proposals it relays kept."""

    def __init__(self) -> None:
        super().__init__()
        self.proposals: list = []

    async def broadcast_proposal(self, envelope) -> None:
        self.proposals.append(envelope)


class _Writer:
    """The writer of a connection that nothing is read from."""

    transport = None

    def write(self, data) -> None:
        pass

    async def drain(self) -> None:
        pass

    def close(self) -> None:
        pass


def _counted(node: Node, frames: list) -> list:
    """The frames given, one after the other, to the network of a node on
    one connection of a peer (kern.network.Network._dispatch): the refused
    frames counted on that connection after each, the connection kept."""
    net = network.Network("127.0.0.1", 0, network_id=NETWORK, on_block=node._take_block, on_tx=node._take_transaction,
                          get_head_level=lambda: node.chain.height, on_proposal=node._take_proposal)
    connection = network.Connection(_Writer())
    connection.greeted = True
    net._connections[connection.writer] = connection
    counted = []

    async def go():
        for frame in frames:
            assert await net._dispatch(frame, connection)
            counted.append(connection.refusals)
        await asyncio.sleep(0.05)

    asyncio.run(go())
    return counted


def _proposal(block: dict, proposer, round_: int = 0, **named) -> dict:
    block_hash = schemas.block_hash(NETWORK, block["header"]).hex()
    return {"kind": "proposal", "block": block, "proposal": chain_v1.proposal(proposer, 1, round_, block_hash, **named)}


def test_an_honest_node_that_relays_the_two_contrary_proposals_of_a_round_is_not_counted(tmp_path):
    """The proposer of round 0 sends a proposal whose block holds a
    transaction another key signed, then a whole one of the same round. An
    honest node finds the first invalid and relays the two, as evidence,
    the second without judging it. The node that receives the relay refuses
    the first and keeps the second as evidence: neither is counted against
    the connection of the honest node."""
    (forger, forged, _), (_, whole, _) = door._block(door.FORGED), door._block(door.SIGNED)
    honest, _ = _validator_among_four(tmp_path / "honest")
    honest.network = _Relayed()
    first, second = _proposal(forged, forger), _proposal(whole, forger)

    async def relay():
        said = [await honest._take_proposal({name: value for name, value in frame.items() if name != "kind"})
                for frame in (first, second)]
        await asyncio.sleep(0.05)                          # the relays are tasks
        return said

    try:
        assert asyncio.run(relay()) == [False, False]
        relayed = [{"kind": "proposal", **envelope} for envelope in honest.network.proposals]
        assert [frame["block"] for frame in relayed] == [forged, whole]
    finally:
        honest.storage.close()
    receiving, _ = _validator_among_four(tmp_path / "receiving")
    receiving.network = _Relayed()
    try:
        assert _counted(receiving, relayed) == [0, 0]
        assert (1, receiving.chain.block_hash(forged["header"])) in receiving._invalid_proposals
        assert (1, receiving.chain.block_hash(whole["header"])) not in receiving._pending
    finally:
        receiving.storage.close()


def _flawed(reason: str) -> tuple:
    """A proposal of level 1 whose one flaw is a signature that another key
    made, where `reason` says, and what the node keeps of it when it is
    refused: nothing, or its block among the invalid ones."""
    proposer, block, _ = door._block(door.SIGNED)
    if reason == "its propose message":
        return _proposal(block, proposer, signer=door.FORGER), "nothing"
    if reason == "the header of its block":
        header = {name: value for name, value in block["header"].items() if name != "signature"}
        signed = {**block, "header": {**header, "signature": schemas.sign_header(door.FORGER, header)}}
        return _proposal(signed, proposer), "nothing"
    if reason == "a transaction of its block":
        forger, forged, _ = door._block(door.FORGED)
        return _proposal(forged, forger), "invalid"
    # The block proposed again at round 1 by the proposer of that round, with a certificate of the pre-endorsements
    # of round 0 one of whose signatures another key made.
    again = next(pair for pair in door.VALIDATORS if pair.address == Ledger(door._genesis()).proposer(1))
    proof = chain_v1.certificate(block, door.VALIDATORS[:3], kind="preendorse", round_=0,
                                 signers={door.VALIDATORS[0].address: door.FORGER})
    return {**_proposal(block, again, 1, valid_round=0), "proof": proof}, "nothing"


@pytest.mark.parametrize("reason", ["its propose message", "the header of its block", "a transaction of its block",
                                    "its proof"])
def test_a_proposal_is_counted_for_its_propose_message_and_for_no_other_signature(tmp_path, reason):
    """A relay checks the propose message of a proposal before it relays
    it, and no other signature of it: a proposal whose propose message does
    not hold is counted against its connection. One whose header, one of
    whose transactions or whose proof brings a signature that does not hold
    is refused all the same, and not counted."""
    frame, kept = _flawed(reason)
    node, _ = _validator_among_four(tmp_path / "node")
    node.network = _Relayed()
    try:
        assert _counted(node, [frame]) == [1 if reason == "its propose message" else 0]
        h = node.chain.block_hash(frame["block"]["header"])
        assert (1, h) not in node._pending and node.network.votes == [] and node.network.proposals == []
        assert ((1, h) in node._invalid_proposals) is (kept == "invalid")
    finally:
        node.storage.close()
