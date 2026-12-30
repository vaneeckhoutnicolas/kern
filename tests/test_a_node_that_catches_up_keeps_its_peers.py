# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node that catches up with the chain keeps the peers that serve it.

What holds it here (docs/consensus-wire.md):

- the transactions of an account that rotated its key above the head of a
  node close no connection: beyond a bound the node looks at none of that
  connection for a time, and takes its blocks all the while. The same from
  a node that is behind to one that is not;
- the blocks of an answer are relayed to nobody, but for the last one of the
  exchange, which says to a peer where the node stands, a chain that has
  stopped included;
- what a node relays while a peer reads an answer waits beside it: an answer
  is read from the storage as it is written, and holds next to nothing of
  the queue before. What finds no place there is left out for that peer,
  until its queue has been empty once;
- a connection has a time to say hello, and a frame that has begun a pace to
  go on at. One that said hello may stay silent;
- a node that applies an answer goes on reading and writing between two
  blocks, and a time that ended while it was busy closes nothing when what
  it waited for is there."""

from __future__ import annotations

import asyncio
import logging
import sys
import time
from pathlib import Path

import aiohttp
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
import node_v1
from kern import keys, network, schemas
from kern.ledger import Ledger, door
from kern.node import Node
from kern.storage import Storage
from test_peer_costs import _attached, _net, _Stuck, _wait_closed
from test_peer_frames import _free_port, _hello, _Peer

NETWORK = identities_v1.NETWORK
LATER = chain_v1.MOMENT + 10**6
LEVELS, TURNED = 6, 3                           # the chain, and the level at which the account rotates its key
USER, NEWER = identities_v1.identity(260), identities_v1.identity(261)
PAYEE = chain_v1.address("the payee")
BOUND = network.REFUSALS_PER_CONNECTION


def _rotated(state: dict) -> list:
    """The first transaction of the account at level 1, its rotation at level TURNED."""
    return {1: [chain_v1.sent(USER, "transfer", 0, recipient=PAYEE, amount=5, **chain_v1.carried(USER))],
            TURNED: [chain_v1.rotation(USER, 1, NEWER)]}.get(state["level"] + 1, [])


def _links() -> list:
    return chain_v1.chain(LEVELS, 1, funded={USER.address: chain_v1.FUNDS}, transactions=_rotated)


def _final(link: dict) -> dict:
    return {"block": link["block"], "certificate": link["certificate"]}


def _node(directory: Path, links: list, height: int) -> Node:
    """A node without a validator key that stores the first `height` blocks of a chain."""
    directory.mkdir(parents=True, exist_ok=True)
    genesis = chain_v1.genesis(links[0]["state"])
    storage, chain = Storage(str(directory)), Ledger(genesis)
    storage.note_format()
    storage.save_state(dict(chain.state), 0, first_root=node_v1.root(chain.state))
    storage.save_block(0, chain.head_hash, genesis)
    for link in links[:height]:
        kept = chain.append(_final(link), LATER)
        final = {"block": link["block"], "certificate": kept}
        storage.save_block(link["block"]["header"]["level"], chain.head_hash, final)
    storage.save_state(dict(chain.state), height)
    return Node(str(directory), chain, storage, None, rpc_port=0, p2p_port=_free_port(), peers=[], block_time=1.0,
                p2p_host="127.0.0.1", clock=lambda: LATER)


def _with(nodes: list, during):
    """Run these nodes, await `during()`, stop them, and give what it gave."""
    async def go():
        started = []
        for node in nodes:
            started.append(asyncio.create_task(node.start()))
            await _until(lambda: node.network is not None and node.network._server is not None)
        try:
            return await during()
        finally:
            for node in nodes:
                await node.stop()
            await asyncio.gather(*started)
    return asyncio.run(go())


async def _until(true, seconds: float = 10.0) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if true():
            return True
        await asyncio.sleep(0.01)
    return False


async def _served(peer: _Peer, links: list, asked: dict) -> None:
    """Answer a `get_blocks` with every block it asks for."""
    await peer.send({"kind": "blocks", "blocks": [_final(link) for link in links[asked["from"] - 1:asked["to"]]]})


async def _relay(peer: _Peer, transactions: list) -> bool:
    """Send transactions to a node: False when it closes the connection meanwhile."""
    try:
        for tx in transactions:
            await peer.send({"kind": "transaction", "tx": tx})
            await asyncio.sleep(0.005)
    except ConnectionError:
        return False
    return True


def _transfers(signer, first: int, count: int) -> list:
    return [chain_v1.sent(USER, "transfer", nonce, signer=signer, recipient=PAYEE, amount=1)
            for nonce in range(first, first + count)]


# ---------------------------------------------------------------------------
# The transactions of a key that changed
# ---------------------------------------------------------------------------

def test_a_node_that_is_behind_keeps_the_peer_that_relays_what_a_new_key_signs(tmp_path, monkeypatch, caplog):
    """A node at level 1, and a peer at level 6 that relays transfers a node
    of that level takes: their account rotated its key at level 3. None
    verifies for the node that is behind. It judges as many as its bound and
    one more, decodes none of the others, keeps the connection, and applies
    the blocks that the connection brings then. Once the time is over it
    takes the same transfers from it."""
    monkeypatch.setattr(network, "UNHEARD_SECONDS", 4.0, raising=False)
    links = _links()
    relayed = _transfers(NEWER, 2, 3 * BOUND)
    assert {door(NETWORK, links[-1]["after"], tx) for tx in relayed} == {None}
    node, judged, decoded = _node(tmp_path, links, 1), [], []
    admit, received = node.admit_transaction, network._received
    monkeypatch.setattr(node, "admit_transaction", lambda tx: (judged.append(tx), admit(tx))[1])
    monkeypatch.setattr(network, "_received",
                        lambda payload, of: (decoded.append(payload[:21]), received(payload, of))[1])

    async def during():
        peer = await _Peer.to(node.p2p_port)
        assert (await peer.frame())["level"] == 1
        await peer.send(_hello(LEVELS))
        asked = await peer.frame()
        assert asked == {"kind": "get_blocks", "from": 2, "to": LEVELS}
        assert await _relay(peer, relayed), "the node closed the connection"
        await _served(peer, links, asked)
        assert await _until(lambda: node.chain.height == LEVELS)
        seen = (len(judged), decoded.count(b'{"kind":"transaction"'), node.network.connection_count,
                dict(node.network._parted), node.storage.mempool_size())
        assert await _until(lambda: not any(node.network._unheard(c) for c in node.network._connections.values()))
        assert await _relay(peer, relayed)
        taken = await _until(lambda: node.storage.mempool_size() == len(relayed))
        peer.close()
        return seen, taken

    with caplog.at_level(logging.WARNING):
        seen, taken = _with([node], during)
    assert seen == (BOUND + 1, BOUND + 1, 1, {}, 0) and taken
    assert [r.getMessage() for r in caplog.records if "does not hold" in r.getMessage()] == [
        f"a peer sent more than {BOUND} transactions whose signature does not hold: none of its transactions is looked "
        "at for 4.0 seconds"]


def test_a_node_that_is_not_behind_keeps_the_peer_that_relays_what_an_old_key_signed(tmp_path):
    """The other way: a node at level 1 takes transfers of the key the
    account had there, and relays them. A node at level 6 refuses each,
    keeps the connection, and answers the request it brings."""
    links = _links()
    relayed = _transfers(USER, 1, 3 * BOUND)
    assert {door(NETWORK, links[1]["state"], tx) for tx in relayed} == {None}
    node = _node(tmp_path, links, LEVELS)

    async def during():
        peer = await _Peer.to(node.p2p_port)
        await peer.frame()
        await peer.send(_hello(1))
        assert await _relay(peer, relayed), "the node closed the connection"
        await peer.send({"kind": "get_blocks", "from": 2, "to": LEVELS})
        answer = await peer.frame()
        peer.close()
        return answer["kind"], len(answer["blocks"]), node.network.connection_count, dict(node.network._parted)

    assert _with([node], during) == ("blocks", LEVELS - 1, 1, {})
    assert node.network is not None


def test_what_a_connection_brought_is_forgotten_with_the_time(monkeypatch):
    """The bound counts what comes within UNHEARD_SECONDS: as many again,
    once they are over, are all looked at."""
    monkeypatch.setattr(network, "UNHEARD_SECONDS", 0.5, raising=False)
    seen = []

    async def false_signature(tx):
        seen.append(tx)
        return True

    async def go():
        net = _net()
        net.on_tx = false_signature
        connection = _attached(net, None)
        for _ in range(3):
            for number in range(BOUND):
                assert await net._dispatch({"kind": "transaction", "tx": number}, connection)
            await asyncio.sleep(0.6)
        counted = connection.refusals
        for number in range(2 * BOUND):
            assert await net._dispatch({"kind": "transaction", "tx": number}, connection)
        net._close(connection)
        return counted

    assert asyncio.run(go()) == 0
    assert len(seen) == 3 * BOUND + BOUND + 1


def test_a_transaction_that_was_not_looked_at_comes_with_a_second_sending(tmp_path):
    """Nothing brings back what a node did not look at. Its sender sends it
    again to the node that took it, which holds it and relays it once more."""
    links = _links()
    first, second = (_node(tmp_path / name, links, LEVELS) for name in ("first", "second"))
    [tx] = _transfers(NEWER, 2, 1)
    held = schemas.transaction_id(NETWORK, tx).hex()

    async def during():
        assert await first.network.connect("127.0.0.1", second.p2p_port)
        assert await _until(lambda: second.network._peer_levels and first._app_runner.addresses)
        [connection] = second.network._connections.values()
        url = f"http://127.0.0.1:{first._app_runner.addresses[0][1]}/chain/inject_transaction"
        seen = []
        async with aiohttp.ClientSession() as client:
            for until in (float("inf"), 0.0):
                connection.unheard_until = until
                async with client.post(url, data=keys.canonical_json(tx)) as answer:
                    assert answer.status == 200
                await _until(lambda: second.storage.holds(held), 0.5 if until else 10.0)
                seen.append((first.storage.holds(held), second.storage.holds(held), connection.closed))
        return seen

    assert _with([first, second], during) == [(True, False, False), (True, True, False)]


# ---------------------------------------------------------------------------
# The blocks of an answer
# ---------------------------------------------------------------------------

def test_a_node_that_catches_up_sends_its_peers_its_last_block_and_not_the_chain(tmp_path, monkeypatch):
    """Three answers of two blocks: the peer that serves them receives one
    block from the node, the last, and so does another peer."""
    links = _links()
    _by_twos(monkeypatch, links)
    node = _node(tmp_path, links, 0)

    async def during():
        other = await _Peer.to(node.p2p_port)
        await other.frame()
        await other.send(_hello(0))
        peer = await _Peer.to(node.p2p_port)
        await peer.frame()
        await peer.send(_hello(LEVELS))
        for first in (1, 3, 5):
            assert await peer.frame() == {"kind": "get_blocks", "from": first, "to": LEVELS}
            await _served(peer, links, {"from": first, "to": first + 1})
        received = []
        for one in (peer, other):
            received.append(await asyncio.wait_for(one.frame(), 5))
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(one.frame(), 0.3)
            one.close()
        return [(frame["kind"], frame["block"]["header"]["level"]) for frame in received]

    assert _with([node], during) == [("block", LEVELS)] * 2
    assert node.chain.height == LEVELS


def test_a_node_behind_one_that_catches_up_catches_up_too_on_a_chain_that_has_stopped(tmp_path):
    """No block is made any more. The third node has the second for only
    peer, which was at level 0 when they said hello, and learns from the last
    block of its exchange with the first how far it is behind."""
    links = _links()
    first, second, third = (_node(tmp_path / name, links, height)
                            for name, height in (("first", LEVELS), ("second", 0), ("third", 0)))

    async def during():
        assert await third.network.connect("127.0.0.1", second.p2p_port)
        assert await _until(lambda: third.network._peer_levels and second.network._peer_levels)
        assert await second.network.connect("127.0.0.1", first.p2p_port)
        await _until(lambda: third.chain.height == LEVELS)
        return [node.chain.height for node in (first, second, third)]

    assert _with([first, second, third], during) == [LEVELS] * 3


def test_a_peer_that_relays_a_block_from_ahead_is_asked_whatever_the_turn_of_the_others(tmp_path):
    """Seven peers were there before it and answer with no block. The node
    asks one of them in its turn, and asks the peer that relayed the block
    too, for the first block it lacks, then for the rest."""
    links = _links()
    node = _node(tmp_path, links, 1)

    async def during():
        others = []
        for _ in range(7):
            others.append(await _Peer.to(node.p2p_port))
            await others[-1].frame()
            await others[-1].send(_hello(1))
        assert await _until(lambda: len(node.network._peer_levels) == 7)
        peer = await _Peer.to(node.p2p_port)
        await peer.frame()
        await peer.send(_hello(1))
        await peer.send({"kind": "block", **_final(links[3])})
        asked = []
        try:
            for _ in range(2):
                asked.append(await peer.frame(timeout=3.0))
                await _served(peer, links, asked[-1])
        except asyncio.TimeoutError:
            pass
        await _until(lambda: node.chain.height == 4 or len(asked) < 2)
        for one in (peer, *others):
            one.close()
        return asked, node.chain.height

    assert _with([node], during) == ([{"kind": "get_blocks", "from": 2, "to": 2},
                                      {"kind": "get_blocks", "from": 3, "to": 4}], 4)


def test_peers_that_relay_the_same_block_from_ahead_do_not_all_send_the_same_range(tmp_path):
    """Four peers relay a block from ahead. One of them is asked for the whole
    range, in its turn, and each of the others for the first block of it: the
    one whose answer is the first to bring that block is asked for the rest,
    and the two others for nothing more."""
    links = _links()
    node = _node(tmp_path, links, 1)

    async def during():
        peers = []
        for _ in range(4):
            peers.append(await _Peer.to(node.p2p_port))
            await peers[-1].frame()
            await peers[-1].send(_hello(1))
        assert await _until(lambda: len(node.network._peer_levels) == 4)
        asked = []
        for peer in peers:
            await peer.send({"kind": "block", **_final(links[3])})
            asked.append(await peer.frame())
        await _served(peers[1], links, asked[1])
        asked.append(await peers[1].frame())
        for peer, one in zip(peers[2:], asked[2:]):
            await _served(peer, links, one)
        waits = lambda: sorted(c.asking.waiting for c in node.network._connections.values() if c.asking.waiting)
        await _until(lambda: len(waits()) == 2)
        left = waits()
        await _served(peers[1], links, asked[-1])
        await _until(lambda: node.chain.height == 4)
        for peer in peers:
            peer.close()
        return [(one["from"], one["to"]) for one in asked], left, node.chain.height

    assert _with([node], during) == ([(2, 4), (2, 2), (2, 2), (2, 2), (3, 4)], [(2, 4), (3, 4)], 4)


def _by_twos(monkeypatch, links: list) -> None:
    """An answer holds two blocks of this chain."""
    weights = [len(keys.canonical_json(_final(link))) for link in links]
    monkeypatch.setitem(schemas.LIMITS, "frame_bytes", 2 * max(weights) + 1_000)


@pytest.mark.parametrize("end", ["the peer leaves", "an answer that holds no block"])
def test_an_exchange_that_ends_before_its_last_level_says_where_the_node_stands(tmp_path, monkeypatch, end):
    """Four blocks of six, on a chain that has stopped: the peer that
    serves them leaves, or has no more of them. A node that has this one for
    only peer catches up to there."""
    links = _links()
    _by_twos(monkeypatch, links)
    node, behind = _node(tmp_path / "node", links, 0), _node(tmp_path / "behind", links, 0)

    async def during():
        assert await behind.network.connect("127.0.0.1", node.p2p_port)
        assert await _until(lambda: behind.network._peer_levels and node.network._peer_levels)
        peer = await _Peer.to(node.p2p_port)
        await peer.frame()
        await peer.send(_hello(LEVELS))
        for first in (1, 3):
            assert (await peer.frame())["from"] == first
            await _served(peer, links, {"from": first, "to": first + 1})
        assert (await peer.frame())["from"] == 5
        if end == "the peer leaves":
            peer.close()
        else:
            await peer.send({"kind": "blocks", "blocks": []})
        await _until(lambda: behind.chain.height == 4)
        peer.close()
        return node.chain.height, behind.chain.height

    assert _with([node, behind], during) == (4, 4)


def test_the_last_block_of_an_exchange_is_not_sent_once_another_one_is_the_head(tmp_path, monkeypatch):
    """The third block comes from another peer while the node waits for its
    next answer: it is relayed, and the second one is not when the exchange
    ends."""
    links = _links()
    _by_twos(monkeypatch, links)
    node = _node(tmp_path, links, 0)

    async def during():
        other = await _Peer.to(node.p2p_port)
        await other.frame()
        await other.send(_hello(0))
        peer = await _Peer.to(node.p2p_port)
        await peer.frame()
        await peer.send(_hello(LEVELS))
        assert (await peer.frame())["from"] == 1
        await _served(peer, links, {"from": 1, "to": 2})
        assert (await peer.frame())["from"] == 3
        await other.send({"kind": "block", **_final(links[2])})
        assert await _until(lambda: node.chain.height == 3)
        await peer.send({"kind": "blocks", "blocks": []})
        received = [await other.frame()]
        with pytest.raises(asyncio.TimeoutError):
            received.append(await asyncio.wait_for(other.frame(), 0.5))
        for one in (peer, other):
            one.close()
        return [frame["block"]["header"]["level"] for frame in received]

    assert _with([node], during) == [3]


# ---------------------------------------------------------------------------
# What waits beside an answer
# ---------------------------------------------------------------------------

BLOCK = b"x" * 26_988                           # what the empty block of a network of four validators weighs, stored
MANY = (network.MAX_MSG_BYTES - 29) // (len(BLOCK) + 1)


ASK = {"kind": "get_blocks", "from": 1, "to": MANY}


def test_what_a_node_relays_while_a_peer_reads_an_answer_waits_beside_it():
    """A peer that reads nothing yet, its answer of a full frame in the
    queue: twelve mebibytes of other frames wait behind it, and the queue is
    bounded all the same. A second answer of that length closes the
    connection, as a queue that is full does."""
    async def go():
        net = _net(blocks_of=lambda first, last: [BLOCK] * MANY)
        kept, twice = _attached(net, None), _attached(net, None)
        for connection in (kept, twice):
            await net._dispatch(ASK, connection)
        for _ in range(12):
            net._send_frame(kept, bytes(1 << 20))
        await net._dispatch(ASK, twice)
        after = (kept.closed, twice.closed)
        for _ in range(5):
            net._send_frame(kept, bytes(1 << 20))
        return after, kept.closed, net._queued

    assert asyncio.run(go()) == ((False, True), True, 0)


class _Holds(_Stuck):
    """A writer whose peer reads what is written while `reads` is set, up
    to the end of an answer, and nothing otherwise."""

    def __init__(self) -> None:
        super().__init__()
        self.reads = asyncio.Event()

    async def drain(self) -> None:
        await self.reads.wait()
        if self.written[-1].endswith(b'],"kind":"blocks"}'):
            self.reads.clear()
        self.written.clear()


def test_a_peer_that_catches_up_keeps_its_connection_until_its_queue_has_been_empty_once():
    """What a queue cannot hold is left out for a peer that asked for an
    answer: while the answer waits, once it has left, while the peer applies
    it and reads nothing, and when the peer asks for the next one, which
    finds its place in a queue that is full. A peer that asked for nothing
    is closed as soon as its queue is full; and so is this one, once its
    queue has been empty."""
    piece, crumb = {"kind": "x" * (1 << 20)}, {"kind": "x" * 900}

    async def go():
        net = _net(blocks_of=lambda first, last: [BLOCK] * MANY)
        writer = _Holds()
        slow, other = net._attach(writer, host="127.0.0.1"), _attached(net, None)
        answer = lambda: sum(isinstance(segments, network.AnswerFrame) for segments, _ in slow.outbox)
        await net._dispatch(ASK, slow)
        for _ in range(24):
            net._broadcast(piece)
        seen = [(slow.closed, other.closed, answer(), slow.queued <= network.SEND_QUEUE_BYTES)]
        writer.reads.set()                      # the peer reads the answer, and nothing after it
        assert await _until(lambda: not answer())
        for frame in [piece] * 24 + [crumb] * 1_200:
            net._broadcast(frame)
        seen.append((slow.closed, slow.queued <= network.SEND_QUEUE_BYTES))
        await net._dispatch(ASK, slow)          # it has applied the answer, and asks for the next one
        seen.append((slow.closed, answer(), slow.queued <= network.SEND_QUEUE_BYTES))
        writer.reads.set()                      # it reads what waited before that one, then the answer
        assert await _until(lambda: not slow.outbox)
        for _ in range(24):
            net._broadcast(piece)
        return seen, slow.closed

    seen, closed = asyncio.run(go())
    assert seen == [(False, True, 1, True), (False, True), (False, 1, True)] and closed


def test_twenty_peers_that_read_an_answer_each_keep_their_connections():
    """An answer that waits holds a kibibyte of the queue."""
    async def go():
        net = _net(blocks_of=lambda first, last: [BLOCK] * MANY)
        connections = [_attached(net, ("192.0.2.1", 1 + number)) for number in range(20)]
        for connection in connections:
            await net._dispatch(ASK, connection)
        seen = [connection.closed for connection in connections], net._queued
        for connection in connections:
            net._close(connection)
        return seen

    assert asyncio.run(go()) == ([False] * 20, 20 * 1_024)


class _Reads(_Stuck):
    """A writer whose peer reads what is written, at once."""

    async def drain(self) -> None:
        self.written.clear()


def test_a_peer_that_reads_its_answers_is_given_as_many_as_it_asks_for():
    """What has left is counted no more: three answers of a full frame, one
    after the other, with what the node relays between them."""
    async def go():
        net = _net(blocks_of=lambda first, last: [BLOCK] * MANY)
        connection = net._attach(_Reads(), host="127.0.0.1")
        for _ in range(3):
            await net._dispatch(ASK, connection)
            net._send_frame(connection, bytes(1 << 20))
            assert await _until(lambda: not connection.outbox)
        seen = connection.closed, connection.queued, connection.answering, net._queued
        net._close(connection)
        return seen

    assert asyncio.run(go()) == (False, 0, 0, 0)


def test_an_answer_leaves_the_storage_as_it_is_written(tmp_path):
    """A peer that reads nothing: the node has read of the storage what it
    wrote, ten blocks and not the frame, and counts it in the queue while it
    is written."""
    read = []
    storage = Storage(str(tmp_path))
    with storage.conn:
        storage.conn.executemany("INSERT INTO blocks (level, hash, json, size) VALUES (?, ?, ?, ?)", [
            (level, f"{level:096x}", BLOCK.decode(), len(BLOCK)) for level in range(1, 101)])
    node = Node.__new__(Node)
    node.storage = storage
    text = storage.block_text
    storage.block_text = lambda level: (read.append(level), text(level))[1]

    async def go():
        net = _net(blocks_of=node._stored_texts)
        connection = _attached(net, None)
        await net._dispatch(ASK, connection)
        waiting = connection.answering, connection.queued
        assert await _until(lambda: connection.writer.written)
        written = connection.queued, sum(map(len, connection.writer.written))
        net._close(connection)
        return waiting, written, net._queued

    (size, waits), (counted, written), left = asyncio.run(go())
    assert (size, waits, left) == (4 + 29 + 100 * (len(BLOCK) + 1) - 1, 1_024, 0)
    assert read == list(range(1, 11)) and 10 * len(BLOCK) <= written <= counted - waits == (1 << 18) + len(BLOCK)
    storage.close()


def test_an_answer_is_the_frame_of_its_blocks_and_ends_the_connection_when_one_cannot_be_read(caplog):
    """The bytes written are those of a `blocks` frame. A block that is not
    of the length noted for it, or is not there, ends the connection: the
    frame had begun, and nothing else can follow it."""
    texts = [keys.canonical_json({"n": 10**n}) for n in range(5)]
    whole = network.AnswerFrame(network.StoredTexts([len(text) for text in texts], texts.__getitem__))
    assert b"".join(whole) == schemas.frame_prefix(whole.size - 4) + network.blocks_frame(texts)
    assert len(b"".join(whole)) == whole.size and whole.read == whole.size
    nothing = network.AnswerFrame(network.StoredTexts([], texts.__getitem__))
    assert b"".join(nothing) == schemas.frame_prefix(29) + network.blocks_frame([]) and nothing.read == nothing.size

    async def go(text):
        net = _net(blocks_of=lambda first, last: network.StoredTexts([len(BLOCK)] * 3, lambda n: text if n else BLOCK))
        connection = net._attach(_Reads(), host="127.0.0.1")
        await net._dispatch({"kind": "get_blocks", "from": 1, "to": 3}, connection)
        await _wait_closed(connection)
        return net._queued, dict(net._parted)

    for text in (None, BLOCK[1:]):
        caplog.clear()
        assert asyncio.run(go(text)) == (0, {})
        assert [r.levelname for r in caplog.records] == ["ERROR"] and "cannot be written to the end" in caplog.text


# ---------------------------------------------------------------------------
# A hello, and a frame that has begun
# ---------------------------------------------------------------------------

def test_a_connection_that_does_not_say_hello_in_time_is_closed_and_a_silent_one_that_did_is_kept(monkeypatch):
    """Of the hosts too that the node connects to. None is kept away."""
    monkeypatch.setattr(network, "HELLO_SECONDS", 1.5, raising=False)
    monkeypatch.setattr(network, "SECOND_LOOK_SECONDS", 0.1, raising=False)
    monkeypatch.setattr(network, "WRITE_SECONDS", 0.4)

    async def go():
        net = _net()
        await net.start()
        port = net._server.sockets[0].getsockname()[1]
        held = []
        mute = await asyncio.start_server(lambda *streams: held.append(streams), "127.0.0.1", 0)
        silent = await _Peer.to(port)
        await silent.send(_hello())
        muted = await _Peer.to(port)
        assert await net.connect("127.0.0.1", mute.sockets[0].getsockname()[1])
        assert await _until(lambda: net.connection_count == 3)
        await asyncio.sleep(2.0)
        left = [connection.greeted for connection in net._connections.values()]
        for writer in (silent.writer, muted.writer, *(streams[1] for streams in held)):
            writer.close()
        mute.close()
        await net.stop()
        return left, dict(net._parted)

    assert asyncio.run(go()) == ([True], {})


@pytest.mark.parametrize("begun", [b"\x00", b"\x00\x00\x00\x10", b"\x00\x00\x00\x10{",
                                   b"\x01\x00\x00\x00" + bytes(5_000)])
def test_a_frame_that_has_begun_and_does_not_go_on_closes_its_connection(monkeypatch, begun):
    monkeypatch.setattr(network, "WRITE_SECONDS", 0.3)

    async def go():
        net = _net()
        await net.start()
        peer = await _Peer.to(net._server.sockets[0].getsockname()[1])
        await peer.send(_hello())
        assert await _until(lambda: any(c.greeted for c in net._connections.values()))
        peer.writer.write(begun)
        await peer.writer.drain()
        closed = await _until(lambda: net.connection_count == 0, 5.0)
        peer.close()
        await net.stop()
        return closed, dict(net._parted)

    assert asyncio.run(go()) == (True, {})


def test_a_long_frame_that_goes_on_at_the_pace_of_a_node_is_read_to_its_end(monkeypatch):
    """The time is that of a piece, and not of the frame: a slow link brings
    a long answer all the same."""
    monkeypatch.setattr(network, "WRITE_SECONDS", 1.0)
    monkeypatch.setattr(network, "SECOND_LOOK_SECONDS", 0.1, raising=False)
    monkeypatch.setattr(network, "PIECE_BYTES", 40)
    data = network.encode(_hello(7))

    async def go():
        reader = asyncio.StreamReader()
        reading = asyncio.create_task(network.read_frame(reader, NETWORK))
        started = time.monotonic()
        for at in range(0, len(data), 10):
            reader.feed_data(data[at:at + 10])
            await asyncio.sleep(0.12)
        return await reading, time.monotonic() - started

    frame, took = asyncio.run(go())
    assert frame == _hello(7) and took > 1.1


# ---------------------------------------------------------------------------
# A loop that is held
# ---------------------------------------------------------------------------

def test_the_loop_goes_on_between_two_blocks_of_an_answer():
    """Applying a block holds the loop: between two of them it reads and
    writes for the other peers."""
    seen = []

    async def go():
        async def take(final):
            seen.append("a block")
            return False

        net = _net(on_answer=take)
        connection = _attached(net, None)
        await net._ask(connection, 1, LEVELS)

        async def another():
            while len(seen) < 3 * LEVELS:
                seen.append("another peer")
                await asyncio.sleep(0)

        going = asyncio.create_task(another())
        await net._dispatch({"kind": "blocks", "blocks": [_final(link) for link in _links()]}, connection)
        going.cancel()
        net._close(connection)

    asyncio.run(go())
    blocks = [at for at, what in enumerate(seen) if what == "a block"]
    assert len(blocks) == LEVELS and all(after - before >= 2 for before, after in zip(blocks, blocks[1:])), seen


def test_a_time_that_ends_while_the_loop_is_held_closes_nothing_when_the_bytes_are_there(monkeypatch):
    """The loop of a node is held longer than a piece has to come, or to be
    taken: the rest of the frame came meanwhile, and the peer reads. Neither
    connection is closed. A peer that does not go on is closed all the same
    (above)."""
    monkeypatch.setattr(network, "WRITE_SECONDS", 0.2)
    data = network.encode(_hello(7))

    async def go():
        reader, taken = asyncio.StreamReader(), asyncio.Event()
        reader.feed_data(data[:60])
        reading = asyncio.create_task(network.read_frame(reader, NETWORK))
        writer = _Holds()
        net = _net()
        connection = net._attach(writer, host="127.0.0.1")
        net._send_frame(connection, b"a frame")
        await asyncio.sleep(0.05)
        assert writer.written and not reading.done()

        def held():                             # what a long judgment does: nothing else runs until it is over
            time.sleep(0.5)
            taken.set()

        asyncio.get_running_loop().call_soon(held)
        await taken.wait()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        reader.feed_data(data[60:])             # the bytes that came are given once the loop is free
        writer.reads.set()
        frame = await reading
        gone = await _until(lambda: not connection.outbox)
        seen = frame, gone, connection.closed
        net._close(connection)
        return seen

    assert asyncio.run(go()) == (_hello(7), True, False)


@pytest.mark.parametrize("held", [True, False], ids=["the loop was held", "it came late"])
def test_a_hello_that_is_there_when_its_time_is_looked_at_once_more_is_read(monkeypatch, held):
    monkeypatch.setattr(network, "HELLO_SECONDS", 0.3)
    monkeypatch.setattr(network, "SECOND_LOOK_SECONDS", 10.0)

    async def go():
        net = _net()
        await net.start()
        peer = await _Peer.to(net._server.sockets[0].getsockname()[1])
        assert await _until(lambda: net.connection_count == 1)
        if not held:
            await asyncio.sleep(0.6)
        peer.writer.write(network.encode(_hello()))
        if held:
            time.sleep(0.6)                     # past the time of a hello, which is there
        greeted = await _until(lambda: any(c.greeted for c in net._connections.values()) or not net._connections)
        seen = greeted, net.connection_count
        peer.close()
        await net.stop()
        return seen

    assert asyncio.run(go()) == (True, 1)


@pytest.mark.parametrize("asks", [True, False])
def test_a_connection_that_ends_says_where_the_node_stands_only_when_a_request_waited_there(asks):
    """Another exchange may go on: its last block is not sent before its end."""
    async def go():
        said = []
        net = _net(on_exchange_over=lambda: said.append("over"))
        connection = _attached(net, None)
        if asks:
            await net._ask(connection, 2, 4)
        reader = asyncio.StreamReader()
        reader.feed_eof()
        await net._reader_loop(reader, connection)
        return said, connection.closed

    assert asyncio.run(go()) == (["over"] if asks else [], True)


@pytest.mark.parametrize("lacks, takes, asked", [((3, 5), True, (3, 3)), ((3, 5), False, None), ((5, 5), True, None),
                                                 (None, True, None)])
def test_who_relays_a_block_is_asked_for_what_comes_before_it_while_the_node_takes_blocks(lacks, takes, asked):
    """For the first block the node lacks; and for nothing when that is the
    one relayed, or while the node takes none."""
    async def go():
        net = _net(on_peer_level=lambda level: lacks, may_ask=lambda: takes)
        connection = _attached(net, None)
        await net._dispatch({"kind": "block", "block": {"header": {"level": 5}}, "certificate": None}, connection)
        net._close(connection)
        return connection.asking.waiting

    assert asyncio.run(go()) == asked


# ---------------------------------------------------------------------------
# What the pages say of it
# ---------------------------------------------------------------------------

def _page(name: str) -> str:
    return " ".join((Path(__file__).resolve().parent.parent / "docs" / name).read_text(encoding="utf-8").split())


def test_the_pages_give_the_numbers_of_the_node():
    wire, mempool = _page("consensus-wire.md"), _page("mempool-rpc-hardening.md")
    seconds = f"{network.UNHEARD_SECONDS:.0f} seconds"
    assert (f"A connection that brings more than {BOUND} of them within {seconds} keeps its place, and the node looks "
            f"at none of its transactions for {seconds}, not even to decode them") in wire
    assert f"has about {BOUND + 1} signatures a minute verified for it on a connection." in wire
    assert (f"{network.HELLO_SECONDS:.0f} seconds for a peer to say `hello`, and, once a frame has begun, "
            f"{network.WRITE_SECONDS:.0f} seconds for each {network.PIECE_BYTES:,} bytes of it") in wire
    assert ("in that queue, an answer to `get_blocks` that waits takes next to no place: its blocks are read from the "
            f"disk as they are written, up to {network.PIECE_BYTES:,} bytes of them at once") in wire
    assert ("From the moment a peer asks for blocks until its queue has been empty once, what finds no place there is "
            "not sent to it, and its connection is kept") in wire
    assert (f"When one of these times ends, the node looks once more {network.SECOND_LOOK_SECONDS:.0f} second later"
            in wire)
    assert "The blocks of an answer are relayed to nobody." in wire
    assert (f"When one connection brings more than {BOUND} of them within {seconds}, the node looks at none of its "
            f"transactions for {seconds}") in mempool
    assert ("Nothing brings back a transaction that was relayed by that connection meanwhile: whoever sent it sends it "
            "again, and the node that holds it relays it once more.") in mempool
