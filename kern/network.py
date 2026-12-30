# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.network
------------

Asyncio peer-to-peer network for the reference node.

Each peer connection carries frames (docs/api-stability.md, section 9.8):
four bytes that give a length, most significant byte first, then that many
bytes, the canonical JSON of one of seven objects. Their members:

    {"kind": "hello",       "network_id", "level"}
    {"kind": "proposal",    "block", "proposal", "proof"}   the proof for a block proposed again only
    {"kind": "consensus",   "msg"}                          a vote
    {"kind": "block",       "block", "certificate"}         a final block
    {"kind": "transaction", "tx"}
    {"kind": "get_blocks",  "from", "to"}
    {"kind": "blocks",      "blocks"}                       final blocks, the answer to a `get_blocks`

Every frame a peer sends is a text received from outside (section 9.4).
The four bytes are read first: when they announce more than a frame holds,
the connection is closed, since nothing tells where the next frame would
start. Then the frame is read by kern.schemas.receive, on the network of
the node: its length, its nesting, measured on the bytes before anything
is decoded, its canonical encoding, then its schema. A frame that is not
canonical JSON, or nests more than 64 deep, closes the connection; one
that is not of its schema is refused, and the connection is kept.

`hello` is the first frame a node sends on a connection, with the
identifier of its network: two nodes of two networks part at it, and a
node takes nothing from a connection before its hello.

One request at a time (section 9.8). A node has one `get_blocks` waiting
on a connection at most, and sends no other before its answer comes. A
`blocks` frame is the answer to the request that waits: one that comes
while none waits, or that is not an answer to it, is refused, and the
request still waits. The node that asked asks again from the level after
the last one it received, until it has what it asked for or an answer
brings no block. A node answers the requests of a connection in the order
it receives them, each with the answer of section 9.8, which the node
computes from the sizes of the final blocks it holds (kern.schemas.answer).

No frame a node sends waits for its peer. Each connection has a queue of
the frames to write to it, which a task of that connection empties: a
broadcast and an answer put their frame in the queues and return, so that
neither the consensus of the node nor its reading of the other connections
depends on how fast a peer reads. What the queues hold is bounded, for each
connection (SEND_QUEUE_BYTES, one frame of the largest size and a mebibyte
more) and for the node as a whole (SEND_QUEUE_TOTAL_BYTES): a connection
whose queue would hold more is closed, and when the queues of the node
would hold more together, the connection whose queue holds the most is
closed. A write that the peer does not take within WRITE_SECONDS closes
its connection too. The frame of an answer to `get_blocks` is written from
the texts of the final blocks as the node stores them, a piece at a time,
without a copy of them, and each text is read from the storage as its turn
comes: an answer that waits holds next to nothing of the queue, and what is
read of it at once is counted while it is written. The rest is for what the
node relays. From the moment a peer asks for blocks until its queue has
been empty once, what finds no place there is left out for that peer, and
its connection is kept: it is behind, reads nothing while it applies an
answer, and asks again for the blocks it lacks. The answers that wait on
one connection are as long as one queue at most, together: a connection
that asks for more before it has read them is closed.

A frame longer than THREAD_BYTES is read in a thread of its own, so that
the loop of the node goes on while it is decoded and judged. A frame is
refused when it is not of its schema, and when one of its signatures does
not hold, as the node finds it: a transaction, a vote, a final block, or an
answer to `get_blocks` one of whose blocks brings one, and a proposal whose
propose message does not hold. A proposal whose proof, header or block
brings a false signature is refused by the node without being counted: an
honest node relays the two contrary proposals of a round, the second
without judging it (kern.node). A connection on which more than
REFUSALS_PER_CONNECTION frames were refused is closed.

A transaction whose signature does not hold is counted apart, and closes
nothing: the key that signs one is that of a level, and two honest nodes
whose heads differ can disagree on it, a node that catches up most of all.
When a connection brings more than REFUSALS_PER_CONNECTION of them within
UNHEARD_SECONDS, the node looks at no transaction of that connection for
UNHEARD_SECONDS, not even to decode it, and forgets the count. The blocks,
the proposals and the votes of the connection are taken all the while.

A connection has HELLO_SECONDS to bring its hello. Once a frame has begun,
each PIECE_BYTES of it, or what is left of it, comes within WRITE_SECONDS:
the pace this node asks of a peer that reads. Past one of these the
connection is closed, and its address is not kept away. Between two
frames, a connection that said hello may stay silent. A time that ends is
looked at once more, SECOND_LOOK_SECONDS later: the loop of a node that
judges a block reads and writes nothing meanwhile. Between two blocks of an
answer the loop goes on.

A host holds MAX_CONNECTIONS_PER_ADDRESS incoming connections to a node at
most, and a node MAX_CONNECTIONS in all. A connection that its peer resets
ends as one that its peer closes.

An address a node parted with, because the queue of its connection
overflowed, because its peer did not take a write within WRITE_SECONDS, or
because it brought more refused frames than its bound, does not connect
again before PARTED_SECONDS: an incoming connection of that host is closed
without a hello, and the node opens none to that address. The address of
an incoming connection is the host of its peer, that of an outgoing one
the host and the port the node connected to.

Deduplication and re-gossip policy live in the node (kern.node), which
owns the seen-sets. A production node would additionally use peer scoring
and gossip mesh routing (libp2p / gossipsub style), and a channel that
proves the identity of a peer; this remains the documented production
path.
"""

from __future__ import annotations

import asyncio
import collections
import logging
import time
from typing import (Any, Awaitable, Callable, Coroutine, Deque, Dict, Iterable, Iterator, List, Optional, Sequence,
                    Tuple, TypeVar, Union)

from . import keys, schemas

LOG = logging.getLogger("kern.network")
_Given = TypeVar("_Given")

MAX_MSG_BYTES = schemas.LIMITS["frame_bytes"]
MAX_CONNECTIONS = 128
# The incoming connections one host may hold to a node at once.
MAX_CONNECTIONS_PER_ADDRESS = 8
# What the queue of one connection may hold: a frame of the largest size, its
# four bytes, and a mebibyte of other frames.
SEND_QUEUE_BYTES = MAX_MSG_BYTES + 4 + (1 << 20)
# What an answer that waits holds in a queue: the levels it names, and what reads them.
ANSWER_BYTES = 1 << 10
# What the queues of all the connections of a node may hold together.
SEND_QUEUE_TOTAL_BYTES = 4 * SEND_QUEUE_BYTES
# The seconds within which a peer takes what was written to it.
WRITE_SECONDS = 10.0
# The seconds more it has when that time ends: a node that judges blocks reads and writes nothing meanwhile, and finds
# afterwards what came, and what its peer had taken.
SECOND_LOOK_SECONDS = 1.0
# The bytes written at once: a stored block longer than this is written alone.
PIECE_BYTES = 1 << 18
# A frame longer than this is read in a thread of its own.
THREAD_BYTES = 1 << 20
# The refused frames that one connection may bring: one more closes it.
REFUSALS_PER_CONNECTION = 16
# The seconds within which the transactions of one connection whose signature does not hold are counted together, and
# those during which the node looks at no transaction of a connection that brought more than the bound above.
UNHEARD_SECONDS = 60.0
# The seconds a connection has to bring its hello.
HELLO_SECONDS = 10.0
# The seconds an address the node parted with, for a queue that overflowed, a write too slow or too many refused
# frames, waits before it connects again.
PARTED_SECONDS = 60.0

# What closes a connection when a frame is refused for it: the text itself is
# longer than a frame holds, nests more than 64 deep on its bytes, or is not
# canonical JSON (section 9.4, the first three checks). Such a refusal names
# no place in the frame. A frame that is not of its schema is refused alone,
# whatever its rule: that refusal names the place where the schema finds it.
MALFORMED = ("not_canonical", "too_deep", "too_long")


def encode(frame: dict) -> bytes:
    """The bytes of a frame on the wire: its four bytes of length, then its
    canonical JSON (section 9.8)."""
    payload = keys.canonical_json(frame)
    return schemas.frame_prefix(len(payload)) + payload


_BLOCKS_HEAD, _BLOCKS_TAIL = b'{"blocks":[', b'],"kind":"blocks"}'


def blocks_frame(texts: List[bytes]) -> bytes:
    """The canonical JSON of the `blocks` frame that holds these final
    blocks, given as their canonical JSON, in their order: built from the
    bytes a node stores, without decoding them again. The members of the
    frame are sorted, `blocks` before `kind`."""
    return _BLOCKS_HEAD + b",".join(texts) + _BLOCKS_TAIL


class StoredTexts:
    """The final blocks of an answer, as canonical JSON: the length of each,
    known before any is read, and `text(n)`, which reads one."""

    def __init__(self, sizes: Sequence[int], text: Callable[[int], Optional[bytes]]) -> None:
        self.sizes = list(sizes)
        self.text = text


class AnswerFrame:
    """The `blocks` frame of an answer as it is written, with its four
    bytes: the pieces whose bytes, one after the other, are those of the
    frame, the texts of the blocks among them as they are, each read when
    its turn comes. `size` is the length of it all, and `read` what is read
    of it at once at most, while it is written: the short blocks gathered up
    to PIECE_BYTES, and the longest one (_pieces)."""

    def __init__(self, texts: StoredTexts) -> None:
        self.texts = texts
        self.size = 4 + schemas.BLOCKS_FRAME_BYTES + sum(texts.sizes) + max(0, len(texts.sizes) - 1)
        self.read = min(self.size, PIECE_BYTES + max(texts.sizes, default=0))

    def __iter__(self) -> Iterator[bytes]:
        yield schemas.frame_prefix(self.size - 4)
        yield _BLOCKS_HEAD
        for number, size in enumerate(self.texts.sizes):
            if number:
                yield b","
            text = self.texts.text(number)
            if text is None or len(text) != size:
                raise ValueError(f"the block {number + 1} of an answer is not of the {size} bytes noted for it")
            yield text
        yield _BLOCKS_TAIL


def _pieces(segments: Iterable[bytes]) -> Iterator[bytes]:
    """The bytes of a frame, a piece at a time: the short segments joined up
    to PIECE_BYTES, a longer one alone, as it is."""
    gathered: List[bytes] = []
    size = 0
    for segment in segments:
        if len(segment) >= PIECE_BYTES:
            if gathered:
                yield b"".join(gathered)
                gathered, size = [], 0
            yield segment
            continue
        gathered.append(segment)
        size += len(segment)
        if size >= PIECE_BYTES:
            yield b"".join(gathered)
            gathered, size = [], 0
    if gathered:
        yield b"".join(gathered)


class Asking:
    """What a node asks on one connection, and what it takes there as an
    answer (section 9.8, "One request at a time"): one `get_blocks` waits
    at most, and a `blocks` frame is taken only as the answer to it."""

    def __init__(self) -> None:
        self.waiting: Optional[Tuple[int, int]] = None

    def ask(self, first: int, last: int) -> bool:
        """Whether a request for the levels `first` to `last` may be sent:
        False while another one waits, which still waits."""
        if self.waiting is not None:
            return False
        self.waiting = (first, last)
        return True

    def answered(self, levels: List[int]) -> Optional[Tuple[int, int]]:
        """The request a `blocks` frame of these levels answers, which then
        no longer waits; or None when it answers nothing: no request
        waits, or the levels do not start at the first level asked for,
        do not follow one another, or go beyond the last one
        (kern.schemas.answers). The request then still waits."""
        if self.waiting is None or not schemas.answers(self.waiting[0], self.waiting[1], levels):
            return None
        answered, self.waiting = self.waiting, None
        return answered


class Connection:
    """One connection with a peer: its writer, the address of an outgoing
    one and the host of an incoming one, whether its hello came, the highest
    level its peer announced or relayed, what this node asks there and the turn of its last
    request there, or of the connection itself before the first, the frames
    that wait to be written to it, the bytes the queue holds of them and the
    length of the answers among them, whether its peer asked for blocks
    since the queue was last empty, the frames of its peer that were
    refused, the transactions whose signature did not hold, since when they
    are counted, and until when no transaction of its peer is looked at."""

    def __init__(self, writer: asyncio.StreamWriter, outgoing: Optional[Tuple[str, int]] = None,
                 host: Optional[str] = None) -> None:
        self.writer = writer
        self.outgoing = outgoing
        self.host = host
        self.greeted = False
        self.level = -1
        self.asking = Asking()
        self.asked = 0
        self.outbox: Deque[Tuple[Iterable[bytes], int]] = collections.deque()
        self.queued = 0
        self.answering = 0
        self.behind = False
        self.refusals = 0
        self.false_transactions = 0
        self.counted_since = 0.0
        self.unheard_until = 0.0
        self.closed = False
        self.ready: Optional[asyncio.Event] = None
        self.sender: Optional[asyncio.Task] = None


# What the node does with a frame it received: whether a signature of the frame does not hold.
Taken = Callable[[dict], Awaitable[Optional[bool]]]


class Network:
    """The node's P2P endpoint.

    The `on_*` callbacks are async and receive frames that kern.schemas
    has received, without their member `kind`: `on_proposal` a proposal
    frame, `on_consensus` its vote, `on_block` a final block, `on_tx` its
    transaction. Each answers whether a signature of what it received does
    not hold: the frame is then refused (`_refused`), or the transaction
    counted (`_false_transaction`). `on_answer` receives a final block of
    the answer to a request of this node, as `on_block` one that a peer
    relays, and `on_exchange_over()` is called when such an exchange ends:
    without them, `on_block` receives both and nothing is called.
    `blocks_of(first, last)` gives the final blocks of the answer to a
    request, as the canonical JSON they are stored as, in a list or read
    one at a time (StoredTexts), `on_peer_level(level)` the levels to ask a
    peer that announces `level`, or None, and `may_ask()` whether the node
    can take more blocks now: the rest of an exchange is asked for only
    then."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        network_id: bytes,
        on_block: Taken,
        on_tx: Taken,
        get_head_level: Callable[[], int],
        on_proposal: Optional[Taken] = None,
        on_consensus: Optional[Taken] = None,
        on_answer: Optional[Taken] = None,
        on_exchange_over: Optional[Callable[[], None]] = None,
        blocks_of: Optional[Callable[[int, int], Union[List[bytes], StoredTexts]]] = None,
        on_peer_level: Optional[Callable[[int], Optional[Tuple[int, int]]]] = None,
        may_ask: Optional[Callable[[], bool]] = None,
    ):
        self.host = host
        self.port = port
        self.network_id = network_id
        self.on_block = on_block
        self.on_tx = on_tx
        self.get_head_level = get_head_level
        self.on_proposal = on_proposal
        self.on_consensus = on_consensus
        self.on_answer = on_answer
        self.on_exchange_over = on_exchange_over
        self.blocks_of = blocks_of
        self.on_peer_level = on_peer_level
        self.may_ask = may_ask
        # Outgoing peers this node is connected to now (an entry is removed
        # when its connection closes, so that the node can connect again).
        self.peers: set = set()
        self._connections: Dict[asyncio.StreamWriter, Connection] = {}
        self._server: Optional[asyncio.AbstractServer] = None
        self._queued = 0                    # the bytes all the queues hold
        self._turns = 0                     # the connections and the requests for blocks of this node, in their order
        # The addresses this node parted with, and when: the host of an incoming connection, the host and the
        # port of an outgoing one. An entry older than PARTED_SECONDS is forgotten.
        self._parted: Dict[object, float] = {}

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, self.host, self.port)
        LOG.info("P2P listening on %s:%d", self.host, self.port)

    async def stop(self) -> None:
        # Close connections first: since Python 3.12, Server.wait_closed()
        # waits for every connection handler to return, and our reader
        # loops only return once their transport is closed.
        for connection in list(self._connections.values()):
            self._close(connection)
        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2)
            except asyncio.TimeoutError:
                LOG.warning("server close timed out; continuing shutdown")

    @property
    def connection_count(self) -> int:
        """Open peer connections, incoming and outgoing."""
        return len(self._connections)

    @property
    def _peer_levels(self) -> Dict[asyncio.StreamWriter, int]:
        """The level each peer announced in its hello, while its connection is open."""
        return {w: c.level for w, c in self._connections.items() if c.greeted}

    def is_connected_to(self, peer_host: str, peer_port: int) -> bool:
        return (peer_host, peer_port) in self.peers

    def _hello(self) -> dict:
        return {"kind": "hello", "network_id": self.network_id.hex(), "level": self.get_head_level()}

    def _attach(self, writer: asyncio.StreamWriter, outgoing: Optional[Tuple[str, int]] = None,
                host: Optional[str] = None) -> Connection:
        """A connection of this node, with the task that writes its queue."""
        connection = Connection(writer, outgoing, host)
        self._turns += 1
        connection.asked = self._turns      # after every connection of now: one made again gains nothing by it
        self._connections[writer] = connection
        connection.ready = asyncio.Event()
        connection.sender = asyncio.create_task(self._sender(connection))
        return connection

    @staticmethod
    def _address(connection: Connection) -> object:
        """The address of a connection: the host and the port an outgoing
        one connected to, the host of the peer of an incoming one."""
        return connection.outgoing if connection.outgoing is not None else connection.host

    def _note_parted(self, connection: Connection) -> None:
        """Note the address of a connection this node parts with, for a
        queue that overflowed, a write too slow or too many refused frames."""
        now = time.monotonic()
        for address, at in list(self._parted.items()):
            if now - at >= PARTED_SECONDS:
                del self._parted[address]
        address = self._address(connection)
        if address is not None:
            self._parted[address] = now

    def _part(self, connection: Connection) -> None:
        """Close a connection this node parts with, and note its address."""
        self._note_parted(connection)
        self._close(connection)

    def _parted_lately(self, address: object) -> bool:
        """Whether this node parted with the address less than PARTED_SECONDS ago."""
        at = self._parted.get(address)
        if at is None:
            return False
        if time.monotonic() - at >= PARTED_SECONDS:
            del self._parted[address]
            return False
        return True

    async def connect(self, peer_host: str, peer_port: int, *, quiet: bool = False) -> bool:
        """Open an outgoing connection. Returns False if it failed, or if
        this node parted with that address less than PARTED_SECONDS ago;
        the node retries its configured peers (Node._maintain_peers)."""
        if self._parted_lately((peer_host, peer_port)):
            LOG.debug("parted with %s:%d less than %s seconds ago: not connecting", peer_host, peer_port,
                      PARTED_SECONDS)
            return False
        try:
            reader, writer = await asyncio.open_connection(peer_host, peer_port)
        except OSError as e:
            (LOG.debug if quiet else LOG.warning)(
                "failed to connect to %s:%d: %s", peer_host, peer_port, e)
            return False
        self.peers.add((peer_host, peer_port))
        connection = self._attach(writer, (peer_host, peer_port))
        self._send_frame(connection, encode(self._hello()))
        asyncio.create_task(self._reader_loop(reader, connection))
        return True

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if len(self._connections) >= MAX_CONNECTIONS:
            LOG.warning("connection cap reached (%d); refusing peer", MAX_CONNECTIONS)
            writer.close()
            return
        peer = writer.get_extra_info("peername")
        host = str(peer[0]) if isinstance(peer, tuple) and peer else None
        if host is not None and self._parted_lately(host):
            LOG.debug("parted with the host %s less than %s seconds ago: refusing its connection", host,
                      PARTED_SECONDS)
            writer.close()
            return
        if host is not None and sum(1 for c in self._connections.values()
                                    if c.outgoing is None and c.host == host) >= MAX_CONNECTIONS_PER_ADDRESS:
            LOG.warning("the host %s holds %d connections already; refusing another", host,
                        MAX_CONNECTIONS_PER_ADDRESS)
            writer.close()
            return
        connection = self._attach(writer, host=host)
        self._send_frame(connection, encode(self._hello()))
        await self._reader_loop(reader, connection)

    async def _reader_loop(self, reader: asyncio.StreamReader, connection: Connection) -> None:
        greet_by = asyncio.get_running_loop().time() + HELLO_SECONDS
        try:
            while not connection.closed:
                reading = read_frame(reader, self.network_id, lambda: self._unheard(connection))
                frame = await (reading if connection.greeted else self._until_its_hello(reading, greet_by))
                if frame is None:
                    break                   # closed, cut, too slow, or four bytes that announce too much
                if frame is UNHEARD:
                    continue
                if frame is REFUSED:
                    if self._refused(connection):
                        break
                    continue
                if not connection.greeted and frame["kind"] != "hello":
                    LOG.warning("a peer sent a %s frame before its hello: closing the connection", frame["kind"])
                    break
                try:
                    if not await self._dispatch(frame, connection):
                        break
                except Exception:
                    # A handler error on one frame must not kill the
                    # connection: log and keep reading.
                    LOG.exception("error handling %r frame", frame.get("kind"))
        finally:
            waited = connection.asking.waiting is not None
            self._close(connection)
            if waited and self.on_exchange_over is not None:
                self.on_exchange_over()     # the answer that waited will not come

    @staticmethod
    async def _until_its_hello(reading: Coroutine[Any, Any, Optional[dict]], greet_by: float) -> Optional[dict]:
        """A frame of a connection that has not said hello, or None, which
        closes it, when the time of a hello is over and SECOND_LOOK_SECONDS
        more. The reading is not cut before: it goes on from where it is."""
        task = asyncio.create_task(reading)
        for seconds in (max(0.0, greet_by - asyncio.get_running_loop().time()), SECOND_LOOK_SECONDS):
            await asyncio.wait({task}, timeout=seconds)
            if task.done():
                return task.result()
        task.cancel()
        LOG.info("no hello came on a connection within %s seconds: closing it", HELLO_SECONDS)
        return None

    def _refused(self, connection: Connection) -> bool:
        """One frame more refused on a connection. Returns whether the
        connection is to be closed: it brought more than its bound of them."""
        connection.refusals += 1
        if connection.refusals > REFUSALS_PER_CONNECTION:
            LOG.warning("a peer sent more than %d frames that are refused: closing the connection",
                        REFUSALS_PER_CONNECTION)
            self._note_parted(connection)
            return True
        return False

    @staticmethod
    def _unheard(connection: Connection) -> bool:
        """Whether no transaction of the peer of a connection is looked at now."""
        return time.monotonic() < connection.unheard_until

    @staticmethod
    def _false_transaction(connection: Connection) -> None:
        """One transaction more whose signature does not hold on a
        connection. Beyond the bound of them within UNHEARD_SECONDS, none of
        that connection is looked at for as long, and the count starts again."""
        now = time.monotonic()
        if now - connection.counted_since >= UNHEARD_SECONDS:
            connection.counted_since, connection.false_transactions = now, 0
        connection.false_transactions += 1
        if connection.false_transactions > REFUSALS_PER_CONNECTION:
            LOG.warning("a peer sent more than %d transactions whose signature does not hold: none of its transactions "
                        "is looked at for %s seconds", REFUSALS_PER_CONNECTION, UNHEARD_SECONDS)
            connection.unheard_until, connection.false_transactions = now + UNHEARD_SECONDS, 0

    async def _dispatch(self, frame: dict, connection: Connection) -> bool:
        """What a frame that kern.schemas received does. Returns False when
        the connection is to be closed."""
        kind = frame["kind"]
        body = {name: value for name, value in frame.items() if name != "kind"}
        if kind == "hello":
            if frame["network_id"] != self.network_id.hex():
                LOG.warning("a peer of the network %s: parting", frame["network_id"][:16])
                return False
            connection.greeted, connection.level = True, frame["level"]
            if self.on_peer_level is not None:
                wanted = self.on_peer_level(frame["level"])
                if wanted is not None:
                    await self._ask(connection, *wanted)
        elif kind == "proposal":
            if self.on_proposal is not None and await self.on_proposal(body):
                return not self._refused(connection)
        elif kind == "consensus":
            if self.on_consensus is not None and await self.on_consensus(body["msg"]):
                return not self._refused(connection)
        elif kind == "block":
            if await self.on_block(body):
                return not self._refused(connection)
            await self._ask_who_relayed(connection, body["block"]["header"]["level"])
        elif kind == "transaction":
            if not self._unheard(connection) and await self.on_tx(body["tx"]):
                self._false_transaction(connection)
        elif kind == "get_blocks":
            texts = self.blocks_of(frame["from"], frame["to"]) if self.blocks_of is not None else []
            if isinstance(texts, list):
                texts = StoredTexts([len(text) for text in texts], texts.__getitem__)
            answer = AnswerFrame(texts)
            self._send(connection, answer, answer.size)
        elif kind == "blocks":
            if not await self._answered(connection, frame["blocks"]):
                return not self._refused(connection)
        return not connection.closed

    async def _answered(self, connection: Connection, finals: List[dict]) -> bool:
        """A `blocks` frame on a connection: the answer to the request that
        waits there, or refused, and then False. Its blocks go to the node
        in their order; then the node asks again from the level after the
        last one it received, until it has what it asked for or an answer
        brings no block (section 9.8), and while it can take more blocks. An
        answer that holds the block this node lacked makes it ask that peer
        for all it is known to hold, whatever was asked (_ask_who_relayed).
        When it does not ask again, the exchange is over, and the node is
        told. An answer one of whose blocks brings a signature that does not
        hold is refused too, once."""
        levels = [final["block"]["header"]["level"] for final in finals]
        asked = connection.asking.answered(levels)
        if asked is None:
            LOG.warning("a blocks frame that answers no request waiting on its connection: refused")
            return False
        lacked = self.on_peer_level(connection.level) if self.on_peer_level is not None else None
        last = max(asked[1], connection.level) if lacked is not None and lacked[0] in levels else asked[1]
        false = False
        take = self.on_answer if self.on_answer is not None else self.on_block
        for final in finals:
            false = bool(await take(final)) or false
            await asyncio.sleep(0)          # what the other peers sent, and what waits for them, between two blocks
        again = levels and levels[-1] < last and (self.may_ask is None or self.may_ask())
        if not (again and await self._ask(connection, levels[-1] + 1, last)) and self.on_exchange_over is not None:
            self.on_exchange_over()
        return not false

    async def _ask_who_relayed(self, connection: Connection, level: int) -> None:
        """A peer that relays a final block more than one level ahead of this
        node holds what comes before: it is asked for the first block this
        node lacks, unless a request waits there, and for the rest once it
        gave that one (_answered). No other connection takes its place,
        however many of them wait for their turn (request_blocks). When many
        peers relay one block, each sends the first block, and the first to
        send it is asked for the rest; on a slow link, those that relay the
        next blocks meanwhile are asked for it too."""
        connection.level = max(connection.level, level)
        wanted = self.on_peer_level(level) if self.on_peer_level is not None else None
        if wanted is not None and wanted[0] < level and (self.may_ask is None or self.may_ask()):
            await self._ask(connection, wanted[0], wanted[0])

    async def _ask(self, connection: Connection, first: int, last: int) -> bool:
        """Send a request for blocks on a connection, unless one waits
        there. Returns whether it was sent."""
        if not connection.asking.ask(first, last):
            return False
        self._turns += 1
        connection.asked = self._turns
        return self._send_frame(connection, encode({"kind": "get_blocks", "from": first, "to": last}))

    # ------------------------------------------------------------ outbound

    async def broadcast_block(self, final_block: dict) -> None:
        """A final block: {"block", "certificate"} (section 9.8)."""
        self._broadcast({"kind": "block", **final_block})

    async def broadcast_proposal(self, envelope: dict) -> None:
        """`envelope` is {"block", "proposal"} and, for a block proposed again, "proof"."""
        self._broadcast({"kind": "proposal", **envelope})

    async def broadcast_consensus(self, msg_dict: dict) -> None:
        self._broadcast({"kind": "consensus", "msg": msg_dict})

    async def broadcast_tx(self, tx_dict: dict) -> None:
        self._broadcast({"kind": "transaction", "tx": tx_dict})

    async def request_blocks(self, from_level: int, to_level: int) -> bool:
        """Ask one peer for the levels `from_level` to `to_level`, among
        those on whose connection no request waits: the one that was asked,
        or that connected, the longest ago. A peer whose answers bring
        nothing is not asked again before every other one was, and gains no
        turn when it connects again. Returns whether a request was sent."""
        free = [c for c in self._connections.values()
                if c.greeted and not c.closed and c.asking.waiting is None]
        if not free:
            return False
        return await self._ask(min(free, key=lambda c: c.asked), from_level, to_level)

    def _broadcast(self, frame: dict) -> None:
        """A frame for every connection, encoded once: each queue holds the
        same bytes. A connection whose peer is behind, and whose queue has no
        place left but for the next answer, is not sent it, and is kept."""
        data = encode(frame)
        for connection in list(self._connections.values()):
            if not connection.behind or connection.queued + len(data) + ANSWER_BYTES <= SEND_QUEUE_BYTES:
                self._send_frame(connection, data)

    def _send_frame(self, connection: Connection, data: bytes) -> bool:
        return self._send(connection, [data], len(data))

    def _send(self, connection: Connection, segments: Iterable[bytes], size: int) -> bool:
        """Put a frame, given as its pieces and their length, in the queue
        of a connection, and return at once. A frame holds its length there,
        and an answer ANSWER_BYTES, since its blocks are read as they are
        written. A connection whose queue would hold more
        than SEND_QUEUE_BYTES, or whose answers that wait would be longer
        than that together, is closed, the frame dropped; when the queues of
        the node would hold more than SEND_QUEUE_TOTAL_BYTES together, the
        connections whose queues hold the most are closed first. Returns
        whether the frame is queued."""
        if connection.closed:
            return False
        held, answer = self._weight(segments, size)
        if connection.queued + held > SEND_QUEUE_BYTES or connection.answering + answer > SEND_QUEUE_BYTES:
            LOG.warning("the frames that wait for a peer would hold %d bytes, and its answers be %d bytes long: "
                        "closing the connection", connection.queued + held, connection.answering + answer)
            self._part(connection)
            return False
        while self._queued + held > SEND_QUEUE_TOTAL_BYTES:
            fullest = max(self._connections.values(), key=lambda c: c.queued)
            LOG.warning("the frames that wait for the peers of this node would hold %d bytes: closing the "
                        "connection whose frames hold the most", self._queued + held)
            self._part(fullest)
            if fullest is connection:
                return False
        connection.outbox.append((segments, size))
        connection.queued += held
        connection.answering += answer
        connection.behind = connection.behind or answer > 0
        self._queued += held
        if connection.ready is not None:
            connection.ready.set()
        return True

    @staticmethod
    def _weight(segments: Iterable[bytes], size: int) -> Tuple[int, int]:
        """What a frame of that length holds in a queue, and its length as an answer, 0 when it is none."""
        return (ANSWER_BYTES, size) if isinstance(segments, AnswerFrame) else (size, 0)

    async def _sender(self, connection: Connection) -> None:
        """The task that writes the queue of a connection, frame after frame,
        a piece at a time. A piece the peer does not take within
        WRITE_SECONDS closes the connection, and so do a failed write and a
        stored block that cannot be read: the frame it belongs to has begun."""
        writer = connection.writer
        assert connection.ready is not None
        try:
            while not connection.closed:
                if not connection.outbox:
                    connection.behind = False
                    connection.ready.clear()
                    await connection.ready.wait()
                    continue
                segments, size = connection.outbox[0]
                held, answer = self._weight(segments, size)
                if isinstance(segments, AnswerFrame):
                    held += segments.read
                    connection.queued += segments.read
                    self._queued += segments.read
                for piece in _pieces(segments):
                    writer.write(piece)
                    await _in_time(writer.drain)
                    if connection.closed:
                        return
                connection.outbox.popleft()
                connection.queued -= held
                connection.answering -= answer
                self._queued -= held
        except asyncio.TimeoutError:
            LOG.warning("a peer did not take what was written to it within %s seconds: closing the connection",
                        WRITE_SECONDS)
            self._part(connection)
        except (ConnectionError, OSError, RuntimeError):
            self._close(connection)
        except asyncio.CancelledError:
            self._close(connection)
            raise
        except Exception:
            LOG.exception("an answer that cannot be written to the end: closing the connection")
            self._close(connection)

    def _close(self, connection: Connection) -> None:
        """Close a connection, and forget what waits to be written to it."""
        if connection.closed:
            return
        connection.closed = True
        self._queued -= connection.queued
        connection.queued = connection.answering = 0
        connection.outbox.clear()
        if connection.ready is not None:
            connection.ready.set()
        writer = connection.writer
        try:
            transport = getattr(writer, "transport", None)
            if transport is not None:
                transport.abort()
            else:
                writer.close()
        except Exception:
            pass
        if self._connections.get(writer) is connection:
            del self._connections[writer]
        if connection.outgoing is not None:
            self.peers.discard(connection.outgoing)


async def _in_time(step: Callable[[], Awaitable[_Given]]) -> _Given:
    """What `step()` gives within WRITE_SECONDS, or when it is tried again for
    SECOND_LOOK_SECONDS more: a read that was cut keeps its bytes in the
    reader, and a drain looks at what is left. Raises TimeoutError then."""
    try:
        async with asyncio.timeout(WRITE_SECONDS):
            return await step()
    except TimeoutError:
        async with asyncio.timeout(SECOND_LOOK_SECONDS):
            return await step()


# What read_frame gives for a frame that is refused while its connection is
# kept: it is not of its schema.
REFUSED: dict = {}
# What it gives for a transaction that is not looked at.
UNHEARD: dict = {}
# How the canonical JSON of the frame of a transaction begins: its members are sorted, `kind` before `tx`.
_TRANSACTION_HEAD = b'{"kind":"transaction",'


async def read_frame(reader: asyncio.StreamReader, network_id: bytes,
                     unheard: Optional[Callable[[], bool]] = None) -> Optional[dict]:
    """The next frame of a connection, as kern.schemas.receives it on the
    network `network_id`: the four bytes, then the text they announce.
    Returns None when the connection is to be closed (it ended, was cut
    or reset by its peer, or a frame that had begun did not go on at the
    pace a node asks, PIECE_BYTES or what is left within WRITE_SECONDS, or
    the four bytes announce more than a frame holds, or the text is not
    canonical JSON or nests more than 64 deep), REFUSED for a frame that is
    not of its schema, which is refused alone, and UNHEARD for the frame of
    a transaction while `unheard()` says that none is looked at: it is not
    decoded. A text longer than THREAD_BYTES is received in a thread of its
    own, so that the loop goes on meanwhile."""
    pieces: List[bytes] = []
    try:
        prefix = await reader.readexactly(1)
        prefix += await _in_time(lambda: reader.readexactly(3))
        try:
            size = left = schemas.announced(prefix)
        except schemas.Refused:
            LOG.warning("four bytes that announce more than a frame holds: closing the connection")
            return None
        while left:
            pieces.append(await _in_time(lambda: reader.readexactly(min(left, PIECE_BYTES))))
            left -= len(pieces[-1])
    except (asyncio.IncompleteReadError, ConnectionError):
        return None
    except TimeoutError:
        LOG.warning("a frame that had begun did not go on within %s seconds: closing the connection", WRITE_SECONDS)
        return None
    payload = pieces[0] if len(pieces) == 1 else b"".join(pieces)
    if unheard is not None and payload.startswith(_TRANSACTION_HEAD) and unheard():
        return UNHEARD
    if size > THREAD_BYTES:
        frame, refusal = await asyncio.to_thread(_received, payload, network_id)
    else:
        frame, refusal = _received(payload, network_id)
    if refusal is not None:
        if refusal.rule in MALFORMED and not refusal.steps:
            LOG.warning("a malformed frame (%s): closing the connection", refusal)
            return None
        LOG.warning("rejected frame: %s", refusal)
        return REFUSED
    assert isinstance(frame, dict)
    return frame


def _received(payload: bytes, network_id: bytes) -> Tuple[Optional[dict], Optional[schemas.Refused]]:
    """The frame of these bytes, or the refusal of kern.schemas.receive."""
    try:
        return schemas.receive("frame", payload, network_id), None
    except schemas.Refused as refusal:
        return None, refusal
