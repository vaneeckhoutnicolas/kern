# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a node keeps of what waits for its clock, on structure version 1.

A block dated more than ten seconds ahead of the clock of a node is not
invalid: the node keeps it until its clock has caught up
(docs/api-stability.md, section 9.7). What holds it here:

- what waits is judged when it comes, up to the clock: its form, its
  header and its signatures, and for a final block its certificate. While
  it waits, only its date is read again at each tick, and no signature is
  verified; once the clock has caught up it is judged again in full, once;
- the room is bounded: one final block, of the next level, and one
  proposal for each round of the window of the level in progress, for a
  node with an engine and for one without;
- a node without a validator key keeps, of the proposals of the level in
  progress, those of the rounds within MAX_ROUND_DISTANCE of the round it
  follows, and judges none outside them;
- a node without a validator key looks at what waits for its clock on its
  own, and asks no blocks while a final block waits, nor the rest of an
  exchange of blocks.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
import node_v1
from kern import schemas
from kern.bft import MAX_ROUND_DISTANCE, ConsensusMessage, Keyring, MsgKind
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node
from kern.storage import Storage

NETWORK = identities_v1.NETWORK
T0 = chain_v1.MOMENT + 100                      # the moment of the blocks of level 1 of these tests
EARLY = chain_v1.MOMENT                         # a clock 100 seconds before them: they wait
LATER = chain_v1.MOMENT + 1_000                 # a clock well after them
ON_TIME = T0 + 20                               # a clock that has caught up, by less than `behind_seconds`
TICKS = 50


def _keys():
    return [identities_v1.identity(120 + n) for n in range(4)]


def _block(chain: Ledger, pair, round_: int, moment: int) -> dict:
    """The block of level 1 of `pair`, first proposed at `round_` and dated
    `moment`, signed by its proposer."""
    block = chain_v1.block(chain.state, chain.head, pair, [], round_=round_)
    header = {name: value for name, value in block["header"].items() if name != "signature"}
    header["timestamp"] = moment
    return {**block, "header": {**header, "signature": schemas.sign_header(pair, header)}}


def _hash(block: dict) -> str:
    return schemas.block_hash(NETWORK, block["header"]).hex()


def _proposal(chain: Ledger, round_: int, moment: int = T0) -> dict:
    """The proposal frame, without its kind, of the proposer of `round_` at
    level 1: a block of its own for that round, dated `moment`."""
    pair = next(k for k in _keys() if k.address == chain.proposer(round_))
    block = _block(chain, pair, round_, moment + round_)
    return {"block": block, "proposal": chain_v1.proposal(pair, 1, round_, _hash(block))}


class _Net:
    def __init__(self):
        self.votes, self.proposals, self.requests = [], [], []

    async def broadcast_proposal(self, envelope):
        self.proposals.append(envelope)

    async def broadcast_consensus(self, message):
        self.votes.append(message)

    async def broadcast_block(self, final):
        pass

    async def request_blocks(self, first, last):
        self.requests.append((first, last))
        return True


class _Clock:
    def __init__(self, now: int) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


def _node(tmp_path, validator: bool, clock: _Clock):
    """A node on a chain of four validators at level 0: the validator that
    does not propose at round 0, or a node without a validator key."""
    keys = _keys()
    chain = Ledger(chain_v1.genesis(chain_v1.first_state([(k, 100) for k in keys])))
    me = next(k for k in keys if k.address != chain.proposer(0))
    storage = Storage(str(tmp_path))
    baker = BakerConfig(Keyring(me.address, [me]), sign_from_level=1) if validator else None
    node = Node(str(tmp_path), chain, storage, baker, rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=clock)
    node.network = _Net()
    node._refresh_engine()
    return node, chain, storage, me


class _Verified:
    """How many signatures of headers and of messages are verified."""

    def __init__(self, monkeypatch) -> None:
        self.headers = self.messages = 0
        header, message = schemas.verify_header, schemas.verify_message

        def counted_header(*args, **named):
            self.headers += 1
            return header(*args, **named)

        def counted_message(*args, **named):
            self.messages += 1
            return message(*args, **named)

        monkeypatch.setattr(schemas, "verify_header", counted_header)
        monkeypatch.setattr(schemas, "verify_message", counted_message)

    @property
    def total(self) -> int:
        return self.headers + self.messages


def _ticks(node: Node, count: int = TICKS) -> None:
    async def go():
        for _ in range(count):
            await node._retry_ahead()
        await asyncio.sleep(0)
    asyncio.run(go())


def _given(node: Node, *proposals: dict) -> None:
    async def go():
        for envelope in proposals:
            await node._on_proposal_msg(envelope)
        await asyncio.sleep(0)
    asyncio.run(go())


def _own_votes(node: Node, me) -> list:
    votes = [m if isinstance(m, ConsensusMessage) else ConsensusMessage.from_dict(m, NETWORK)
             for m in node.network.votes]
    return [(m.kind, m.round, m.block_hash) for m in votes if m.validator == me.address]


# ---------------------------------------------------------------------------
# what is read at each tick, and what is judged again once
# ---------------------------------------------------------------------------

def test_while_proposals_wait_for_the_clock_no_signature_is_verified_and_each_is_judged_once_when_it_has_caught_up(
        tmp_path, monkeypatch):
    """Three proposals of level 1, at the rounds 0, 1 and 2, dated 100
    seconds ahead of the clock of a validator: each is judged when it
    comes, its two signatures verified, then waits. Fifty ticks verify no
    signature. Once the clock has caught up, one tick judges each once,
    and the validator pre-endorses the block of its round; the ticks
    after it verify nothing again."""
    clock = _Clock(EARLY)
    node, chain, storage, me = _node(tmp_path, True, clock)
    proposals = [_proposal(chain, round_) for round_ in (0, 1, 2)]
    verified = _Verified(monkeypatch)
    _given(node, *proposals)
    assert node._ahead_proposals == {(1, 0), (1, 1), (1, 2)}
    assert (verified.headers, verified.messages) == (3, 3)
    _ticks(node)
    assert (verified.headers, verified.messages) == (3, 3)
    assert node._ahead_proposals == {(1, 0), (1, 1), (1, 2)} and _own_votes(node, me) == []
    clock.now = ON_TIME
    _ticks(node, 1)
    assert node._ahead_proposals == set()
    own = _own_votes(node, me)
    # Each proposal judged once more: its header and its propose message by
    # the rules of the chain; the propose message of the round the node is in
    # by the engine, which is given those of later rounds when the node
    # enters them; and each vote this validator signs, which its engine takes
    # as any other.
    assert (verified.headers, verified.messages) == (3 + 3, 3 + 3 + 1 + len(own))
    assert {key for key in node._pending} == {(1, _hash(p["block"])) for p in proposals}
    assert own[0] == (MsgKind.PREENDORSE, 0, _hash(proposals[0]["block"]))
    before = verified.total
    _ticks(node)
    assert verified.total == before
    storage.close()


@pytest.mark.parametrize("validator", [True, False], ids=["a validator", "a node without a validator key"])
def test_while_a_final_block_waits_for_the_clock_no_signature_is_verified_and_it_is_taken_once_it_has_caught_up(
        tmp_path, monkeypatch, validator):
    """A final block of level 1, dated 100 seconds ahead of the clock, with
    the certificate of three of the four validators: judged when it comes,
    its header and its three votes verified, then kept. Fifty ticks verify
    no signature; once the clock has caught up, one tick judges it again,
    once, and the node appends it."""
    clock = _Clock(EARLY)
    node, chain, storage, me = _node(tmp_path, validator, clock)
    pair = next(k for k in _keys() if k.address == chain.proposer(0))
    block = _block(chain, pair, 0, T0)
    final = {"block": block, "certificate": chain_v1.certificate(block, _keys()[:3])}
    verified = _Verified(monkeypatch)

    async def given():
        await node._on_block_msg(final)
    asyncio.run(given())
    assert node._ahead_block is not None and node.chain.height == 0
    assert (verified.headers, verified.messages) == (1, 3)
    _ticks(node)
    assert (verified.headers, verified.messages) == (1, 3) and node.chain.height == 0
    clock.now = LATER
    _ticks(node, 1)
    assert node.chain.height == 1 and node._ahead_block is None
    assert (verified.headers, verified.messages) == (2, 6)
    storage.close()


# ---------------------------------------------------------------------------
# the bound of the room, and the window of a node without an engine
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("validator", [True, False], ids=["a validator", "a node without a validator key"])
def test_the_room_holds_one_proposal_for_each_round_of_the_window_of_the_level_in_progress(
        tmp_path, monkeypatch, validator):
    """Forty proposals of level 1, at the rounds 0 to 39, all dated ahead of
    the clock, given to a node at round 0: it keeps those of the rounds of
    its window, 0 to MAX_ROUND_DISTANCE, and judges none of the others,
    whose signatures it does not verify."""
    clock = _Clock(EARLY)
    node, chain, storage, me = _node(tmp_path, validator, clock)
    proposals = [_proposal(chain, round_) for round_ in range(40)]
    verified = _Verified(monkeypatch)
    _given(node, *proposals)
    window = {(1, round_) for round_ in range(MAX_ROUND_DISTANCE + 1)}
    assert node._ahead_proposals == window
    assert set(node._round_proposal) == window
    assert verified.headers == len(window)
    _ticks(node)
    assert verified.headers == len(window)
    storage.close()


def test_a_node_without_a_validator_key_keeps_the_proposals_of_the_rounds_of_its_window(tmp_path, monkeypatch):
    """Forty valid proposals of level 1, at the rounds 0 to 39, in their
    order, given to a node without a validator key: each one moves the
    round it follows, within MAX_ROUND_DISTANCE, and it forgets the
    proposals, and their blocks, of the rounds that leave its window. At
    the end it follows round 39 and keeps the rounds 31 to 39 alone. A
    proposal of a round out of its window is not judged: none of its
    signatures is verified, and nothing of it is kept."""
    node, chain, storage, me = _node(tmp_path, False, _Clock(LATER))
    _given(node, *[_proposal(chain, round_) for round_ in range(40)])
    kept = {(1, round_) for round_ in range(39 - MAX_ROUND_DISTANCE, 40)}
    assert node._round == 39
    assert set(node._round_proposal) == kept
    assert {key for key in node._pending} == {(1, entry[0]) for entry in node._round_proposal.values()}
    verified = _Verified(monkeypatch)
    far = _proposal(chain, 39 + MAX_ROUND_DISTANCE + 1)
    _given(node, far)
    assert verified.total == 0 and set(node._round_proposal) == kept
    storage.close()


def test_the_room_forgets_the_proposals_of_the_rounds_that_leave_the_window(tmp_path):
    """The window moves on: a node that waits for nine proposals of the
    rounds 0 to 8 and moves to round 12 keeps those of the rounds 4 to 8,
    and forgets the others, with what waited of them."""
    node, chain, storage, me = _node(tmp_path, False, _Clock(EARLY))
    _given(node, *[_proposal(chain, round_) for round_ in range(MAX_ROUND_DISTANCE + 1)])

    async def move():
        await node._set_round(12)
    asyncio.run(move())
    kept = {(1, round_) for round_ in range(12 - MAX_ROUND_DISTANCE, MAX_ROUND_DISTANCE + 1)}
    assert set(node._round_proposal) == kept and node._ahead_proposals == kept
    storage.close()


# ---------------------------------------------------------------------------
# a node without a validator key, running
# ---------------------------------------------------------------------------

def test_a_node_without_a_validator_key_asks_no_blocks_while_a_final_block_waits_for_its_clock(tmp_path):
    """A final block of level 1 waits for the clock of the node; a final
    block of level 3 that comes then cannot be taken before it: the node
    asks no blocks for it. Once the first block is taken, the same block of
    level 3 makes it ask for the levels 2 and 3."""
    clock = _Clock(EARLY)
    node, chain, storage, me = _node(tmp_path, False, clock)
    pair = next(k for k in _keys() if k.address == chain.proposer(0))
    block = _block(chain, pair, 0, T0)
    final = {"block": block, "certificate": chain_v1.certificate(block, _keys()[:3])}
    header = {name: value for name, value in block["header"].items() if name != "signature"}
    header["level"] = 3
    far = {**block, "header": {**header, "signature": schemas.sign_header(pair, header)}}
    later = {"block": far, "certificate": chain_v1.certificate(far, _keys()[:3])}
    schemas.check("frame", {"kind": "block", **later}, NETWORK)        # a frame of its schema

    async def given(*frames):
        for frame in frames:
            node._last_sync_request = 0.0
            await node._on_block_msg(frame)
    asyncio.run(given(final, later))
    assert node._ahead_block is not None and node.network.requests == []
    clock.now = LATER
    _ticks(node, 1)
    assert node.chain.height == 1
    asyncio.run(given(later))
    assert node.network.requests == [(2, 3)]
    storage.close()


def test_a_running_node_without_a_validator_key_takes_a_final_block_that_waited_once_its_clock_has_caught_up(
        tmp_path):
    """A node without a validator key, running, receives from a peer a final
    block of level 1 dated ahead of its clock, then nothing more. Once its
    clock has caught up, it takes that block on its own."""
    from test_peer_frames import _Peer, _free_port, _hello, _running

    clock = _Clock(EARLY)
    keys = _keys()
    genesis = chain_v1.genesis(chain_v1.first_state([(k, 100) for k in keys]))
    chain = Ledger(genesis)
    storage = Storage(str(tmp_path))
    storage.note_format()
    storage.save_state(dict(chain.state), 0, first_root=node_v1.root(chain.state))
    storage.save_block(0, chain.head_hash, genesis)
    node = Node(str(tmp_path), chain, storage, None, rpc_port=0, p2p_port=_free_port(), peers=[], block_time=1.0,
                p2p_host="127.0.0.1", clock=clock)
    pair = next(k for k in keys if k.address == chain.proposer(0))
    block = _block(chain, pair, 0, T0)
    final = {"block": block, "certificate": chain_v1.certificate(block, keys[:3])}

    async def during(node):
        peer = await _Peer.to(node.p2p_port)
        await peer.send(_hello(0))
        assert (await peer.frame())["kind"] == "hello"
        await peer.send({"kind": "block", **final})
        for _ in range(100):
            if node._ahead_block is not None:
                break
            await asyncio.sleep(0.02)
        assert node._ahead_block is not None and node.chain.height == 0
        await asyncio.sleep(0.5)
        assert node.chain.height == 0
        clock.now = LATER
        for _ in range(100):
            if node.chain.height == 1:
                break
            await asyncio.sleep(0.02)
        peer.close()

    _running(node, during)
    assert node.chain.height == 1
    storage.close()


def _exchange(tmp_path, now):
    """A node without a validator key at level 0, with the clock `now`,
    connected to a peer that announces level 3: the node asks for the
    levels 1 to 3, and the peer answers with the block of level 1 alone.
    Returns the requests the node sent, whether a final block waits for
    its clock, and its height."""
    from test_peer_frames import _Peer, _free_port, _hello, _running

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
                p2p_host="127.0.0.1", clock=lambda: now)
    asked = []

    async def during(node):
        done = asyncio.Event()

        async def serve(reader, writer):
            peer = _Peer(reader, writer)
            await peer.send(_hello(3))
            assert (await peer.frame())["kind"] == "hello"
            asked.append(await peer.frame())
            await peer.send({"kind": "blocks", "blocks": finals[:1]})
            try:
                asked.append(await peer.frame(timeout=3))
            except asyncio.TimeoutError:
                pass
            done.set()

        server = await asyncio.start_server(serve, "127.0.0.1", 0)
        assert await node.network.connect("127.0.0.1", server.sockets[0].getsockname()[1])
        await asyncio.wait_for(done.wait(), 20)
        server.close()

    _running(node, during)
    waiting, height = node._ahead_block is not None, node.chain.height
    storage.close()
    return asked, waiting, height


@pytest.mark.parametrize("behind", [True, False], ids=["the block waits", "control, the clock on time"])
def test_the_rest_of_an_exchange_is_not_asked_for_while_a_final_block_waits_for_the_clock(tmp_path, behind):
    """An answer that brings fewer blocks than were asked for: the node asks
    for the rest from the level after the last one it received (section
    9.8), unless that block waits for its clock, since the blocks after it
    could not be taken. With its clock on time, it takes the block and
    asks for the rest."""
    asked, waiting, height = _exchange(tmp_path, chain_v1.MOMENT - 100 if behind else LATER)
    first = {"kind": "get_blocks", "from": 1, "to": 3}
    if behind:
        assert waiting and height == 0 and asked == [first]
    else:
        assert not waiting and height == 1 and asked == [first, {"kind": "get_blocks", "from": 2, "to": 3}]
