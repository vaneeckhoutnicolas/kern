# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A catch-up reply is bounded by its bytes, and a node that is behind
asks again until it has caught up.

A `blocks` reply used to be bounded by a number of blocks only, 512. A peer
drops a frame of more than 16 MiB and closes the connection, so a node
behind by 512 blocks that weigh more than that together received nothing,
at every attempt. On structure version 1 the answer to a `get_blocks` is
the longest run of blocks from the first level asked for that keeps the
frame within its bound, 16,777,216 bytes, and the node that asked asks
again from the level after the last one it received, until it has what it
asked for or an answer brings no block (docs/api-stability.md, section
9.8, "Answering `get_blocks`").

The blocks of the tests that do not judge them are final blocks of their
schema, made of one signed transfer repeated, whose signatures are of
their form only: a node that is behind takes each one whose level follows
its head, as a chain does.
"""

from __future__ import annotations

import asyncio
import socket
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
import node_v1
from kern import keys, schemas
from kern import network as net
from kern.ledger import Ledger

NETWORK = identities_v1.NETWORK
FRAME = schemas.LIMITS["frame_bytes"]
LATER = chain_v1.MOMENT + 10**6
_SENDER = identities_v1.identity(0)
_TRANSFER = chain_v1.sent(_SENDER, "transfer", 0, recipient=chain_v1.address("the recipient"), amount=1)
_EMPTY, _EACH = 9_775, len(keys.canonical_json(_TRANSFER)) + 1     # an empty final block; a transaction more


def a_block(level: int, weight: int) -> dict:
    """A final block of its schema at `level`, of about `weight` bytes as
    canonical JSON: the transfer repeated, and signatures of their form."""
    transactions = [_TRANSFER] * max(0, round((weight - _EMPTY) / _EACH))
    header = {"version": 1, "level": level, "payload_round": 0, "timestamp": chain_v1.MOMENT + level,
              "parent_hash": "00" * keys.HASH_BYTES, "state_root": chain_v1.NO_ROOT,
              "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
              "witness_root": schemas.witness_root(NETWORK, transactions).hex(), "draw_salt": "5a" * 16,
              "proposer": _SENDER.address, "signature": chain_v1.UNSIGNED}
    certificate = {"kind": "endorse", "level": level, "round": 0,
                   "block_hash": schemas.block_hash(NETWORK, header).hex(),
                   "signatures": {_SENDER.address: chain_v1.UNSIGNED}}
    return {"block": {"header": header, "transactions": transactions}, "certificate": certificate}


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


async def nothing(_frame: dict) -> None:
    return None


def level_of(final: dict) -> int:
    return final["block"]["header"]["level"]


class Behind:
    """A node that is behind: it keeps the blocks it receives when each one
    follows its head, as a chain does."""

    def __init__(self) -> None:
        self.levels: list[int] = []
        self.network = net.Network("127.0.0.1", free_port(), network_id=NETWORK, on_block=self.on_block,
                                   on_tx=nothing, get_head_level=lambda: self.height,
                                   on_peer_level=self.on_peer_level)

    @property
    def height(self) -> int:
        return len(self.levels)

    async def on_block(self, final: dict) -> None:
        if level_of(final) == self.height + 1:
            self.levels.append(level_of(final))

    def on_peer_level(self, level: int):
        return (self.height + 1, level) if level > self.height else None


class Ahead:
    """A node that holds a chain, as the canonical JSON of its final blocks,
    answers each request as section 9.8 says, and counts what it serves."""

    def __init__(self, blocks: list[dict]) -> None:
        self.texts = {level_of(b): keys.canonical_json(b) for b in blocks}
        self.sizes = {level: len(text) for level, text in self.texts.items()}
        self.requests: list[tuple[int, int]] = []
        self.network = net.Network("127.0.0.1", free_port(), network_id=NETWORK, on_block=nothing, on_tx=nothing,
                                   get_head_level=lambda: len(self.texts), blocks_of=self.blocks_of)

    def blocks_of(self, first: int, last: int) -> list[bytes]:
        self.requests.append((first, last))
        return [self.texts[level] for level in schemas.answer(self.sizes, first, last)]


async def catch_up(ahead: Ahead, behind: Behind, *, until: int, patience: float = 20.0) -> None:
    await ahead.network.start()
    await behind.network.start()
    try:
        assert await behind.network.connect("127.0.0.1", ahead.network.port)
        waited = 0.0
        while behind.height < until and behind.network.connection_count and waited < patience:
            await asyncio.sleep(0.02)
            waited += 0.02
        await asyncio.sleep(0.1)                      # anything still on its way arrives
        behind.open = behind.network.connection_count == 1     # type: ignore[attr-defined]
    finally:
        await behind.network.stop()
        await ahead.network.stop()


async def one_reply(ahead: Ahead, first: int, last: int) -> tuple[int, list[int]]:
    """The size of the frame a node answers to one request, and the levels in it."""
    await ahead.network.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", ahead.network.port)
        try:
            async def frame() -> tuple[int, dict]:
                length = int.from_bytes(await reader.readexactly(4), "big")
                return length, keys.decode_canonical(await reader.readexactly(length))

            _, hello = await frame()
            assert hello["kind"] == "hello"
            writer.write(net.encode({"kind": "hello", "network_id": NETWORK.hex(), "level": 0}))
            writer.write(net.encode({"kind": "get_blocks", "from": first, "to": last}))
            await writer.drain()
            length, reply = await asyncio.wait_for(frame(), timeout=20)
            assert reply["kind"] == "blocks"
            return length, [level_of(b) for b in reply["blocks"]]
        finally:
            writer.close()
    finally:
        await ahead.network.stop()


def test_512_blocks_that_weigh_more_than_a_frame_are_all_received():
    """The case that was measured: 512 blocks of 41 kB, 20 MiB in all."""
    blocks = [a_block(level, 41_204) for level in range(1, 513)]
    assert sum(len(keys.canonical_json(b)) for b in blocks) > FRAME
    ahead, behind = Ahead(blocks), Behind()
    asyncio.run(catch_up(ahead, behind, until=512))
    assert behind.levels == list(range(1, 513))
    assert behind.open                                # type: ignore[attr-defined]
    assert len(ahead.requests) >= 2                   # more than one answer


def test_a_reply_stays_within_its_budget_and_gives_the_first_levels_asked_for():
    """The budget of an answer is the bound of a frame, 16,777,216 bytes."""
    blocks = [a_block(level, 300_000 + 1_000 * (level % 7)) for level in range(1, 101)]
    ahead = Ahead(blocks)
    length, levels = asyncio.run(one_reply(ahead, 1, 100))
    assert length <= FRAME
    assert levels == list(range(1, len(levels) + 1)) and 20 <= len(levels) < 100
    # One block more would not have fitted: it and its comma.
    assert length + 1 + ahead.sizes[len(levels) + 1] > FRAME
    length, levels = asyncio.run(one_reply(Ahead(blocks), 40, 100))
    assert levels[0] == 40 and length <= FRAME


def test_a_reply_is_filled_to_the_byte():
    """The size that is counted is the size of the frame: 29 bytes for a
    frame that holds no block, the canonical encoding of each block, and a
    comma before each block after the first. An answer that fits exactly
    is sent whole, and one byte less of room is one block less."""
    blocks = [a_block(level, 30_000) for level in range(1, 4)]
    ahead = Ahead(blocks)
    three = len(net.blocks_frame([ahead.texts[level] for level in (1, 2, 3)]))
    assert three == schemas.BLOCKS_FRAME_BYTES + sum(ahead.sizes.values()) + 2 == 29 + sum(ahead.sizes.values()) + 2
    room = FRAME - three                              # the bytes that the three blocks leave in a frame
    for more, expected in ((room, 3), (room + 1, 2), (room - 1, 3)):
        sizes = {1: ahead.sizes[1], 2: ahead.sizes[2], 3: ahead.sizes[3] + more}
        assert schemas.answer(sizes, 1, 7) == list(range(1, expected + 1)), more
    # And light blocks are counted one by one, as many as the frame holds: no number bounds them.
    light = {level: 24_000 for level in range(1, 1_200)}
    assert len(schemas.answer(light, 1, 1_199)) == (FRAME - 29 + 1) // 24_001 == 699
    assert len(schemas.answer(light, 90, 1_199)) == 699


def test_a_block_alone_always_travels(monkeypatch):
    """A block always fits in a frame (section 9.8): the heaviest frame that
    carries one block is a `proposal` of 13,147,268 bytes in the vectors.
    Two such blocks travel one answer each. Below, with the bound of an
    answer at 100,000 bytes, blocks of more than half of it travel one at
    a time, and the node that is behind asks for each next one."""
    assert schemas.answer({1: 13_147_221, 2: 13_147_221, 3: 2_000}, 1, 3) == [1]
    assert schemas.answer({1: 13_147_221, 2: 13_147_221, 3: 2_000}, 2, 3) == [2, 3]
    monkeypatch.setitem(schemas.LIMITS, "frame_bytes", 100_000)
    blocks = [a_block(1, 60_000), a_block(2, 60_000), a_block(3, 30_000), a_block(4, 30_000), a_block(5, 30_000)]
    length, levels = asyncio.run(one_reply(Ahead(blocks), 1, 5))
    assert levels == [1] and length > 50_000
    length, levels = asyncio.run(one_reply(Ahead(blocks), 3, 5))
    assert levels == [3, 4, 5] and length <= 100_000
    ahead, behind = Ahead(blocks), Behind()
    asyncio.run(catch_up(ahead, behind, until=5))
    assert behind.levels == [1, 2, 3, 4, 5]
    assert ahead.requests == [(1, 5), (2, 5), (4, 5)]          # 1 alone, then 2 and 3, then 4 and 5


def test_control_small_blocks_come_as_many_as_a_frame_holds():
    """No number of blocks bounds an answer: 1,200 blocks of 24 kB come in
    two answers, the first one of more than 512 blocks."""
    blocks = [a_block(level, 24_000) for level in range(1, 1201)]
    ahead = Ahead(blocks)
    length, levels = asyncio.run(one_reply(ahead, 1, 1200))
    assert levels == list(range(1, len(levels) + 1)) and len(levels) > 512 and length <= FRAME
    ahead, behind = Ahead(blocks), Behind()
    asyncio.run(catch_up(ahead, behind, until=1200))
    assert behind.levels == list(range(1, 1201))      # two answers, without waiting for anything else
    assert ahead.requests == [(1, 1200), (len(levels) + 1, 1200)]


def test_a_node_asks_again_only_up_to_what_it_asked_for(monkeypatch):
    """A peer that answers with blocks the node cannot use is asked again
    from the level after the last one received (section 9.8), and no level
    is asked for twice: the exchange ends with the last level asked for."""
    monkeypatch.setitem(schemas.LIMITS, "frame_bytes", 60_000)
    blocks = [a_block(level, 25_000) for level in range(1, 21)]
    ahead, behind = Ahead(blocks), Behind()

    async def refuse(_final: dict) -> None:           # the node keeps nothing: every block is refused
        return None

    behind.network.on_block = refuse
    asyncio.run(catch_up(ahead, behind, until=20, patience=2.0))
    assert behind.height == 0
    # Two blocks an answer: ten requests, each from the level after the last one served.
    assert ahead.requests == [(first, 20) for first in range(1, 21, 2)]


def test_a_reply_with_no_block_ends_the_exchange():
    ahead, behind = Ahead([]), Behind()
    ahead.network.get_head_level = lambda: 9           # it says it is at level 9 and holds nothing
    asyncio.run(catch_up(ahead, behind, until=9, patience=1.0))
    assert behind.height == 0 and behind.open         # type: ignore[attr-defined]
    assert ahead.requests == [(1, 9)]                  # asked once, and not again
    # The level a peer announced is forgotten with its connection.
    assert behind.network._peer_levels == {} and ahead.network._peer_levels == {}


@pytest.mark.parametrize("request_", [{"from": 0, "to": 3}, {"from": 5, "to": 2}, {"from": "1", "to": 3},
                                      {"from": 1}, {"from": -1, "to": 3}, {"from": 1, "to": 3}])
def test_control_a_request_that_makes_no_sense_gets_no_reply(request_):
    """A `get_blocks` asks from level 1 on, up to a level not lower than the
    first (section 9.8): the block of level 0 never travels (section 9.15).
    A request that is not of its schema is refused, and gets no reply; a
    request of its schema gets its answer."""
    ahead = Ahead([a_block(level, 10_000) for level in range(1, 6)])

    async def ask() -> list[int] | None:
        await ahead.network.start()
        try:
            reader, writer = await asyncio.open_connection("127.0.0.1", ahead.network.port)
            try:
                length = int.from_bytes(await reader.readexactly(4), "big")
                await reader.readexactly(length)
                writer.write(net.encode({"kind": "hello", "network_id": NETWORK.hex(), "level": 0}))
                payload = keys.canonical_json({"kind": "get_blocks", **request_})
                writer.write(schemas.frame_prefix(len(payload)) + payload)
                await writer.drain()
                try:
                    length = int.from_bytes(await asyncio.wait_for(reader.readexactly(4), timeout=0.3), "big")
                except asyncio.TimeoutError:
                    return None
                reply = keys.decode_canonical(await reader.readexactly(length))
                return [level_of(b) for b in reply["blocks"]]
            finally:
                writer.close()
        finally:
            await ahead.network.stop()

    answer = asyncio.run(ask())
    if request_ == {"from": 1, "to": 3}:
        assert answer == [1, 2, 3]
    else:
        assert answer is None


# ---------------------------------------------------------------------------
# The same with a real chain
# ---------------------------------------------------------------------------

def test_a_real_chain_is_caught_up_over_several_replies(tmp_path, monkeypatch):
    """Twelve blocks of a chain of one validator, each with a transfer,
    judged in full and appended by the chain of the node that is behind,
    three an answer."""
    built = node_v1.stored(tmp_path, 12, count=1)
    built.storage.close()
    texts = {level: keys.canonical_json(final) for level, final in built.finals.items()}
    sizes = {level: len(text) for level, text in texts.items()}
    # Room for three blocks and a half: two blocks differ by a few bytes, the
    # lengths of their signatures, and with room for four a draw decided.
    monkeypatch.setitem(schemas.LIMITS, "frame_bytes", 7 * max(sizes.values()) // 2)
    assert sum(sizes.values()) > 2 * schemas.LIMITS["frame_bytes"]
    late = Ledger(built.genesis)
    served = []

    def blocks_of(first: int, last: int) -> list:
        served.append((first, last))
        return [texts[level] for level in schemas.answer(sizes, first, last)]

    async def on_block(final: dict) -> None:
        if level_of(final) == late.height + 1:
            late.append(final, LATER)                 # judged in full, as a node appends it

    async def run() -> int:
        ahead = net.Network("127.0.0.1", free_port(), network_id=NETWORK, on_block=nothing, on_tx=nothing,
                            get_head_level=lambda: 12, blocks_of=blocks_of)
        behind = net.Network("127.0.0.1", free_port(), network_id=NETWORK, on_block=on_block, on_tx=nothing,
                             get_head_level=lambda: late.height,
                             on_peer_level=lambda level: (late.height + 1, level) if level > late.height else None)
        await ahead.start()
        await behind.start()
        try:
            assert await behind.connect("127.0.0.1", ahead.port)
            for _ in range(500):
                if late.height == 12 or not behind.connection_count:
                    break
                await asyncio.sleep(0.02)
            return behind.connection_count
        finally:
            await behind.stop()
            await ahead.stop()

    connections = asyncio.run(run())
    assert late.height == 12 and connections == 1
    assert late.head_hash == built.chain.head_hash
    assert served == [(1, 12), (4, 12), (7, 12), (10, 12)]
