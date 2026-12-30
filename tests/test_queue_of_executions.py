# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The creations and the calls of contracts wait in two bounded queues.

A block holds few creations and few calls (docs/api-stability.md, section
9.18): what waits beyond the next blocks is passed by each proposer at each
block. A node holds as many of each of the two kinds as 64 blocks take, and
of one sender as many as one block takes, and 4 at least: its places share
the queue between the senders. What comes beyond is refused at the door with
a reason of its own. A transfer, or a transaction of any other kind, is
refused by neither bound, and in a full queue an execution that the next
block can charge takes the place of one that waits for its nonce.

An execution waits for its nonce only behind an unbroken run: each nonce
from the one of its account to its own is held by a transaction that waits
too, of whatever kind. It is refused with a reason that names the nonce
that lacks, and when a transaction of the run leaves without being in a
block, the executions behind it leave with it. When a block makes one of
them the next of its account, the node sends it to its peers once more:
one that had refused it before its turn takes it then."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
import kern.node
from kern import keys
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node
from kern.rpc import build_app
from kern.storage import (EXECUTION_QUEUE_BLOCKS, EXECUTIONS_FULL, LEAST_EXECUTIONS_OF_A_SENDER, OWN_EXECUTIONS_FULL,
                          Storage)

VALIDATOR = identities_v1.identity(80)
SENDERS = [identities_v1.identity(200 + number) for number in range(6)]
PAYER, PAYEE = identities_v1.identity(210), identities_v1.identity(211)
NOBODY = chain_v1.address("nobody")
SMALL = "contract Small { storage { n: int, } entry add() { n = n + 1; } }"
WAITING_BLOCKS = 3                              # in the place of 64: the queues these tests fill are short
KINDS = pytest.mark.parametrize("kind", ["originate", "call"])


def _node(folder, monkeypatch, per_block: int = 2, blocks: int = WAITING_BLOCKS) -> Node:
    """A validator whose blocks hold `per_block` creations and as many calls,
    and which holds what `blocks` blocks take of each kind."""
    monkeypatch.setattr(kern.node, "EXECUTION_QUEUE_BLOCKS", blocks)
    funded = {pair.address: chain_v1.FUNDS for pair in [VALIDATOR, PAYER, *SENDERS]}
    first = chain_v1.first_state([(VALIDATOR, chain_v1.STAKE)], funded,
                                 constants={"creations_per_block": per_block, "calls_per_block": per_block})
    chain = Ledger(chain_v1.genesis(first))
    return Node(str(folder), chain, Storage(str(folder), max_mempool_size=50),
                BakerConfig(Keyring(VALIDATOR.address, [VALIDATOR]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=chain.earliest)


def _execution(kind: str, pair, nonce: int, carried: bool = True) -> dict:
    """An execution of an account. Its first one carries its keys, unless the account has them already."""
    said = ({"code": SMALL, "initial_storage": {}} if kind == "originate" else
            {"recipient": NOBODY, "amount": 0, "entry": "add", "params": {}})
    return chain_v1.sent(pair, kind, nonce, **said, **(chain_v1.carried(pair) if nonce == 0 and carried else {}))


def _payment(pair, nonce: int = 0) -> dict:
    return chain_v1.sent(pair, "transfer", nonce, recipient=PAYEE.address, amount=1,
                         **(chain_v1.carried(pair) if nonce == 0 else {}))


def _held(node: Node) -> list:
    return [(row.kind, row.sender, row.nonce) for row in node.storage.waiting()]


def _one_level(node: Node) -> None:
    async def go() -> None:
        node._proposed_this_round = False
        await node._propose()
        await node._try_finalize()
        await asyncio.sleep(0)                  # what the node gave its network to send is sent
    asyncio.run(go())


@KINDS
def test_a_full_queue_refuses_one_more_execution_of_its_kind_and_takes_the_rest(tmp_path, monkeypatch, kind):
    """Six executions of a kind, by six senders, fill the queue of a node
    whose blocks hold two. One more is refused with the reason of its queue.
    An execution of the other kind and a transfer are taken. The node builds
    its blocks in front of the full queue: the first holds two executions of
    each queue at most, and the transfer; the queue then has room again."""
    other = "call" if kind == "originate" else "originate"
    node = _node(tmp_path, monkeypatch)
    try:
        for pair in SENDERS:
            assert node.admit_transaction(_execution(kind, pair, 0)) is None
        late = _execution(kind, PAYER, 0)
        assert node.admit_transaction(late) == EXECUTIONS_FULL[kind]
        assert node.storage.count_of_kind(kind) == WAITING_BLOCKS * 2
        payment = _payment(PAYER)
        assert node.admit_transaction(payment) is None
        assert node.admit_transaction(_execution(other, SENDERS[0], 1)) is None
        _one_level(node)
        taken = node.storage.get_block_by_level(1)["block"]["transactions"]
        assert [tx["kind"] for tx in taken] == [kind, kind, "transfer", other]
        assert node.storage.count_of_kind(kind) == 4 and node.storage.mempool_size() == 4
        assert node.admit_transaction(_execution(kind, PAYER, 1)) is None
    finally:
        node.storage.close()


@KINDS
@pytest.mark.parametrize("per_block, places", [(1, 4), (3, 4), (4, 4), (5, 5), (7, 7)])
def test_a_sender_holds_four_places_of_a_queue_or_as_many_as_a_block_takes(tmp_path, monkeypatch, kind, per_block,
                                                                           places):
    """On a chain whose blocks hold fewer than four executions of a kind, a
    sender has four waiting; on one whose blocks hold more, as many as a
    block holds. One more is refused with a reason of its own, and its
    transfer is taken, as the execution of another sender is."""
    node = _node(tmp_path, monkeypatch, per_block=per_block, blocks=16)
    sender = SENDERS[0]
    try:
        assert [node.admit_transaction(_execution(kind, sender, nonce)) for nonce in range(places + 1)] == [
            *[None] * places, OWN_EXECUTIONS_FULL[kind]]
        assert node.storage.count_of_kind(kind) == places == max(LEAST_EXECUTIONS_OF_A_SENDER, per_block)
        assert node.admit_transaction(_payment(sender, places)) is None
        assert node.admit_transaction(_execution(kind, SENDERS[1], 0)) is None
        assert len(_held(node)) == places + 2
    finally:
        node.storage.close()


@KINDS
def test_the_executions_of_a_sender_are_taken_one_a_block_in_the_order_of_their_nonces(tmp_path, monkeypatch, kind):
    """On a chain whose blocks hold one execution of a kind, the four that a
    sender has waiting are taken by the four blocks that follow."""
    node = _node(tmp_path, monkeypatch, per_block=1, blocks=16)
    sender = SENDERS[0]
    try:
        for nonce in range(LEAST_EXECUTIONS_OF_A_SENDER):
            assert node.admit_transaction(_execution(kind, sender, nonce)) is None
        for nonce in range(LEAST_EXECUTIONS_OF_A_SENDER):
            _one_level(node)
            taken = node.storage.get_block_by_level(nonce + 1)["block"]["transactions"]
            assert [(tx["kind"], tx["nonce"]) for tx in taken] == [(kind, nonce)]
        assert _held(node) == []
    finally:
        node.storage.close()


@KINDS
def test_an_execution_ahead_of_its_account_keeps_no_place_of_a_full_queue(tmp_path, monkeypatch, kind):
    """A full queue holds an execution whose nonce is ahead of its account:
    one more that is ahead is refused, and one that the next block can
    charge takes the place of the one that is ahead. The rest of the
    mempool keeps what it holds, a transfer that is ahead included."""
    node = _node(tmp_path, monkeypatch)
    ahead = SENDERS[0]
    try:
        assert node.admit_transaction(_payment(ahead)) is None
        assert node.admit_transaction(_payment(ahead, 9)) is None
        for tx in [_execution(kind, ahead, 1), *(_execution(kind, pair, 0) for pair in SENDERS[1:])]:
            assert node.admit_transaction(tx) is None
        assert node.admit_transaction(_execution(kind, ahead, 2)) == EXECUTIONS_FULL[kind]
        assert node.admit_transaction(_execution(kind, PAYER, 0)) is None
        assert node.storage.count_of_kind(kind) == WAITING_BLOCKS * 2
        assert (kind, ahead.address, 1) not in _held(node) and (kind, PAYER.address, 0) in _held(node)
        assert ("transfer", ahead.address, 9) in _held(node)
    finally:
        node.storage.close()


@KINDS
def test_a_sender_makes_room_among_its_own_executions(tmp_path, monkeypatch, kind):
    """The four places of a sender are held by executions that wait behind a
    transfer it can no longer pay. An execution takes the nonce of that
    transfer, and the place of the one farthest ahead: the run stays whole.
    A transfer far ahead of the same sender keeps its place."""
    node = _node(tmp_path, monkeypatch)
    sender = SENDERS[0]
    try:
        node.chain.state["keys"][sender.address] = [{"from": 0, **chain_v1.carried(sender)}]

        def sent(nonce: int) -> dict:
            return _execution(kind, sender, nonce, carried=False)

        assert node.admit_transaction(_payment(sender, 9)) is None
        dear = chain_v1.sent(sender, "transfer", 0, recipient=PAYEE.address, amount=1, fee=chain_v1.FUNDS)
        assert node.admit_transaction(dear) is None
        assert [node.admit_transaction(sent(nonce)) for nonce in (1, 2, 3, 4)] == [None] * 4
        assert node.admit_transaction(sent(5)) == OWN_EXECUTIONS_FULL[kind]
        assert node.admit_transaction(sent(0)) == kern.node.NONCE_TAKEN
        node.chain.state["balances"][sender.address] = chain_v1.FUNDS - 1
        assert node.admit_transaction(sent(0)) is None
        assert [nonce for _, _, nonce in _held(node)] == [9, 1, 2, 3, 0]
    finally:
        node.storage.close()


def _lacks(nonce: int, lacking: int, account: int = 0) -> str:
    return (f"wrong_nonce: nonce {nonce} is ahead of the account, at {account}, and nothing waits here with nonce "
            f"{lacking}: a creation or a call of a contract waits behind an unbroken run of its sender")


@KINDS
def test_executions_that_no_block_can_come_to_hold_no_place(tmp_path, monkeypatch, kind):
    """A queue of four places, one execution a block. An account that has a
    key sends four executions above a nonce that it never sends: each is
    refused, at each of the six levels that follow, and it pays nothing. The
    queue is free: another sender has its four executions waiting, and one of
    them is in each block."""
    node = _node(tmp_path, monkeypatch, per_block=1, blocks=4)
    ahead, other = SENDERS[0], SENDERS[1]
    try:
        assert node.admit_transaction(_payment(ahead)) is None
        _one_level(node)
        before = node.chain.state["balances"][ahead.address]
        apart = [_execution(kind, ahead, nonce) for nonce in (2, 3, 4, 5)]
        assert [node.admit_transaction(tx) for tx in apart] == [_lacks(nonce, 1, 1) for nonce in (2, 3, 4, 5)]
        assert [node.admit_transaction(_execution(kind, other, nonce)) for nonce in range(4)] == [None] * 4
        for level in range(4):
            _one_level(node)
            assert all(node.admit_transaction(tx) is not None for tx in apart)
            assert node.chain.state["nonces"][other.address] == level + 1
        assert _held(node) == [] and node.chain.state["balances"][ahead.address] == before
        assert node.chain.state["nonces"][ahead.address] == 1
    finally:
        node.storage.close()


@KINDS
def test_an_execution_waits_behind_a_run_of_any_kinds(tmp_path, monkeypatch, kind):
    """The nonces before the one of an execution are held by a transfer and
    by an execution of the other kind: it waits. One nonce further it is
    refused, and the reason names the nonce that lacks. A transfer waits
    wherever it stands, and an execution then waits behind it."""
    other = "call" if kind == "originate" else "originate"
    node = _node(tmp_path, monkeypatch)
    sender = SENDERS[0]
    try:
        assert node.admit_transaction(_execution(kind, SENDERS[1], 0)) is None                  # nothing before it
        assert node.admit_transaction(_payment(sender)) is None
        assert node.admit_transaction(_execution(kind, sender, 2)) == _lacks(2, 1)
        assert node.admit_transaction(_execution(other, sender, 1)) is None
        assert node.admit_transaction(_execution(kind, sender, 2)) is None
        assert node.admit_transaction(_execution(kind, sender, 5)) == _lacks(5, 3)
        assert node.admit_transaction(_payment(sender, 4)) is None
        assert node.admit_transaction(_execution(kind, sender, 5)) == _lacks(5, 3)
        assert node.admit_transaction(_payment(sender, 3)) is None
        assert node.admit_transaction(_execution(kind, sender, 5)) is None
    finally:
        node.storage.close()


@KINDS
def test_an_execution_a_peer_brings_before_its_turn_is_nothing_against_the_peer(tmp_path, monkeypatch, kind):
    """Two executions of an account come from a peer in the wrong order. The
    later one is not taken, and is no fault of the connection, which counts
    signatures that do not hold. It is not remembered as seen: brought again
    once the first one waits, it is taken."""
    node = _node(tmp_path, monkeypatch)
    node.chain.state["keys"][SENDERS[0].address] = [{"from": 0, **chain_v1.carried(SENDERS[0])}]
    first, later = (_execution(kind, SENDERS[0], nonce, carried=False) for nonce in (0, 1))
    try:
        async def brought(*sent: dict) -> list:
            return [await node._take_transaction(tx) for tx in sent]

        assert asyncio.run(brought(later)) == [False] and _held(node) == []
        assert asyncio.run(brought(first, later)) == [False, False]
        assert _held(node) == [(kind, SENDERS[0].address, 0), (kind, SENDERS[0].address, 1)]
    finally:
        node.storage.close()


@KINDS
def test_the_executions_behind_a_transaction_that_leaves_without_a_block_leave_with_it(tmp_path, monkeypatch, kind):
    """A run of a transfer, two executions and a transfer. Its sender can no
    longer pay the first: the proposer takes it out of its mempool, and the
    two executions with it, which can come again. The last transfer waits, as
    a transfer does. Another run, whose first execution is in the block,
    keeps the ones behind it."""
    node = _node(tmp_path, monkeypatch, per_block=1, blocks=16)
    poor, other = SENDERS[0], SENDERS[1]
    dear = chain_v1.sent(poor, "transfer", 0, recipient=PAYEE.address, amount=1, fee=chain_v1.FUNDS,
                         **chain_v1.carried(poor))
    behind = [_execution(kind, poor, nonce) for nonce in (1, 2)]

    async def bring(*sent: dict) -> None:
        for tx in sent:
            await node._take_transaction(tx)

    try:
        asyncio.run(bring(dear, *behind, _payment(poor, 3), *(_execution(kind, other, nonce) for nonce in range(3))))
        assert node.storage.mempool_size() == 7
        node.chain.state["balances"][poor.address] = chain_v1.FUNDS - 1
        _one_level(node)
        assert _held(node) == [("transfer", poor.address, 3), (kind, other.address, 1), (kind, other.address, 2)]
        node.chain.state["balances"][poor.address] = chain_v1.FUNDS
        asyncio.run(bring(dear, *behind))
        assert [entry[2] for entry in _held(node) if entry[1] == poor.address] == [3, 0, 1, 2]
    finally:
        node.storage.close()


class Peers:
    """A network that keeps the transactions it is given to send, and lets the rest go."""

    def __init__(self) -> None:
        self.peers, self.sent = [], []

    async def broadcast_tx(self, tx: dict) -> None:
        self.sent.append(tx)

    def __getattr__(self, name: str):
        async def nothing(*given) -> None:
            pass
        return nothing


@KINDS
def test_an_execution_that_a_block_makes_ready_is_sent_to_the_peers_once_more(tmp_path, monkeypatch, kind):
    """Three executions of an account and a transfer behind them, one
    execution a block. Each block makes the next execution the one its
    account is at: the node sends that one again, once, and none of the
    others. A peer that refused it before its turn, and follows the same
    chain, takes it. A transfer that a block makes ready is not sent again:
    no peer refuses one before its turn."""
    node, peer = (_node(tmp_path / name, monkeypatch, per_block=1, blocks=16) for name in ("node", "peer"))
    sender, other = SENDERS[:2]

    async def follow(level: int) -> None:
        final = node.storage.get_block_by_level(level)
        await peer._take_block({"block": final["block"], "certificate": final["certificate"]})
        await asyncio.sleep(0)

    try:
        run = [_execution(kind, sender, nonce) for nonce in range(3)]
        assert [node.admit_transaction(tx) for tx in (*run, _payment(sender, 3))] == [None] * 4
        assert [peer.admit_transaction(tx) is None for tx in run[1:]] == [False, False]
        node.network = Peers()
        for level in range(1, 4):
            _one_level(node)
            asyncio.run(follow(level))
            assert node.network.sent == run[1:level + 1] and peer.chain.height == level
            if level < 3:
                asyncio.run(peer._take_transaction(node.network.sent[-1]))
                assert _held(peer) == [(kind, sender.address, level)]
        assert _held(node) == []                                    # the last block took the transfer too
        first = _execution(kind, other, 0)
        assert [peer.admit_transaction(tx) for tx in (first, _payment(other, 1))] == [None, None]
        assert node.admit_transaction(first) is None                # it never hears of the transfer
        peer.network = Peers()
        _one_level(node)
        asyncio.run(follow(4))
        assert _held(peer) == [("transfer", other.address, 1)] and peer.chain.state["nonces"][other.address] == 1
        assert node.network.sent == run[1:] and peer.network.sent == []
    finally:
        node.storage.close()
        peer.storage.close()


def test_a_client_is_told_which_nonce_lacks_before_its_execution(tmp_path, monkeypatch):
    """The interface answers 400: the transaction that lacks is the client's
    to send first."""
    node = _node(tmp_path, monkeypatch)

    async def post(*sent: dict) -> list:
        async with TestClient(TestServer(build_app(node))) as client:
            answers = []
            for tx in sent:
                response = await client.post("/chain/inject_transaction", data=keys.canonical_json(tx))
                answers.append((response.status, (await response.json()).get("error")))
            return answers

    calls = [_execution("call", SENDERS[0], nonce) for nonce in range(3)]
    try:
        assert asyncio.run(post(calls[0], calls[2], calls[1], calls[2])) == [
            (200, None), (400, _lacks(2, 1)), (200, None), (200, None)]
    finally:
        node.storage.close()


def test_a_client_is_told_that_the_queue_is_full_and_that_its_places_are_taken(tmp_path, monkeypatch):
    """The interface answers 429 with the reason of the queue: the same
    transaction can be taken later. A transfer is taken."""
    async def post(node: Node, *sent: dict) -> list:
        async with TestClient(TestServer(build_app(node))) as client:
            answers = []
            for tx in sent:
                response = await client.post("/chain/inject_transaction", data=keys.canonical_json(tx))
                answers.append((response.status, (await response.json()).get("error")))
            return answers

    by_four = [_execution("call", pair, 0) for pair in SENDERS[:4]]
    by_one = [_execution("call", SENDERS[0], nonce) for nonce in range(5)]
    for folder, blocks, calls, reason in (("four", 3, by_four, EXECUTIONS_FULL["call"]),
                                          ("one", 16, by_one, OWN_EXECUTIONS_FULL["call"])):
        node = _node(tmp_path / folder, monkeypatch, per_block=1, blocks=blocks)
        try:
            assert asyncio.run(post(node, *calls, _payment(PAYER))) == [
                *[(200, None)] * (len(calls) - 1), (429, reason), (200, None)]
        finally:
            node.storage.close()


def test_the_queues_hold_what_64_blocks_take_and_four_places_for_a_sender():
    assert EXECUTION_QUEUE_BLOCKS == kern.node.EXECUTION_QUEUE_BLOCKS == 64
    assert LEAST_EXECUTIONS_OF_A_SENDER == kern.node.LEAST_EXECUTIONS_OF_A_SENDER == 4
