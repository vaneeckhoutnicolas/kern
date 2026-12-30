# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A block whose one flaw is a signature is refused at every door a block
enters a node through.

kern/transition.py verifies every signature of a block when it applies it
(docs/api-stability.md, section 9.16, the eighth rule of what a block
charges): a block that holds a transaction whose signature does not verify
with the key of its sender is invalid. Here that block is otherwise whole:
its header commits to the state the block would lead to if its signatures
were not read, its proposer signs the header, and its validators sign its
certificate. A door that reads a block without its signatures takes it.

The doors through which a block enters a node, each with the block whose
signature does not hold, refused, and the same block with its signature,
taken:

1. a proposal from a peer, which a validator votes for once it holds;
2. a final block from a peer, the frame `block`;
3. the answer of a peer to a request for blocks, the frame `blocks`;
4. the disk, where a stored block above the snapshot is replayed at start;
5. the signing journal, whose kept blocks are judged again at start;
6. the waiting room: a final block from a peer, and a block of the signing
   journal at start, dated more than ten seconds ahead of the clock, are
   judged up to the clock when they come, and with their signatures once
   the clock has reached their date (kern.node.Node._retry_ahead).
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
from kern import network, schemas, transition
from kern import state as kern_state
from kern.bft import ConsensusMessage, Keyring, MsgKind
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node, load_chain
from kern.signing_journal import JOURNAL_FILE, SigningJournal
from kern.storage import Refusal, Storage

NETWORK = identities_v1.NETWORK
VALIDATORS = [identities_v1.identity(number) for number in range(160, 164)]
USER, PAYEE, FORGER = (identities_v1.identity(number) for number in (170, 171, 172))
LATER = chain_v1.MOMENT + 10**6                 # the clock of the nodes: well after the block of level 1
ON_TIME = chain_v1.MOMENT + 20                  # the clock of a validator that votes for that block at its proposal
DATED = chain_v1.MOMENT + 1_000                 # the date of a block of level 1 that waits for the clock
BEHIND, CAUGHT_UP = DATED - 100, DATED + 1_000  # a clock before that date, by more than ten seconds, then after it
FORGED, SIGNED = "a signature that does not hold", "its signature"


def _genesis() -> dict:
    funded = {pair.address: chain_v1.FUNDS for pair in VALIDATORS + [USER]}
    return chain_v1.genesis(chain_v1.first_state([(pair, chain_v1.STAKE) for pair in VALIDATORS], funded))


class _Unread:
    """What a door that reads a block without its signatures would ask:
    every signature verifies."""

    def transaction(self, network_id, key, tx) -> bool:
        return True

    def evidence(self, network_id, key, vote) -> bool:
        return True


def _block(case: str, dated: int | None = None):
    """The block of level 1 of the drawn proposer, holding the first
    transaction of an account, dated `dated` when it is given. With FORGED,
    another key signs it: its header commits to the state the block leads
    to when its signatures are not read, and the proposer signs that
    header. Returns the proposer, the block and its final block, with the
    certificate of the four."""
    chain = Ledger(_genesis())
    proposer = next(pair for pair in VALIDATORS if pair.address == chain.proposer(0))
    tx = chain_v1.sent(USER, "transfer", 0, signer=FORGER if case == FORGED else None, recipient=PAYEE.address,
                       amount=1, **chain_v1.carried(USER))
    block = chain_v1.block(chain.state, chain.head, proposer, [tx])
    if dated is not None:
        block = {**block, "header": {**block["header"], "timestamp": dated}}
    unread = transition.transition_verified_by(_Unread(), NETWORK, chain.state, block)
    assert unread["valid"]
    header = {name: value for name, value in block["header"].items() if name != "signature"}
    header["state_root"] = kern_state.state_root(NETWORK, unread["state"]).hex()
    block = {**block, "header": {**header, "signature": schemas.sign_header(proposer, header)}}
    read = transition.transition(NETWORK, chain.state, block)
    assert read == ({"valid": False, "rule": "wrong_signature", "at": 0} if case == FORGED else read)
    assert case == FORGED or read["valid"]
    return proposer, block, {"block": block, "certificate": chain_v1.certificate(block, VALIDATORS)}


class _Net:
    """What a node sends to its peers, kept."""

    def __init__(self) -> None:
        self.votes: list = []
        self.proposals: list = []

    async def broadcast_proposal(self, envelope) -> None:
        self.proposals.append(envelope)

    async def broadcast_consensus(self, message) -> None:
        self.votes.append(message)

    async def broadcast_block(self, final) -> None:
        pass

    async def request_blocks(self, first, last) -> bool:
        return True


def _stored(storage: Storage, chain: Ledger, genesis: dict) -> None:
    """What `init` writes: the format number, the first state and the genesis at level 0."""
    if storage.head_level() < 0:
        storage.note_format()
        storage.save_state(dict(chain.state), 0, first_root=kern_state.state_root(NETWORK, chain.state).hex())
        storage.save_block(0, chain.head_hash, genesis)


def _node(directory: Path, baker=None, clock=lambda: LATER) -> Node:
    directory.mkdir(parents=True, exist_ok=True)
    genesis = _genesis()
    chain, storage = Ledger(genesis), Storage(str(directory))
    _stored(storage, chain, genesis)
    node = Node(str(directory), chain, storage, baker, rpc_port=0, p2p_port=0, peers=[],
                block_time=1.0, clock=clock)
    node.network = _Net()
    return node


CASES = [pytest.param(FORGED, id=FORGED), pytest.param(SIGNED, id=SIGNED)]


@pytest.mark.parametrize("case", CASES)
def test_a_proposal_from_a_peer(tmp_path, case):
    """1. A validator judges a proposal before it votes: one whose
    transaction another key signed is invalid, and it signs nothing."""
    proposer, block, _ = _block(case)
    me = next(pair for pair in VALIDATORS if pair.address != proposer.address)
    node = _node(tmp_path / "node", BakerConfig(Keyring(me.address, [me]), sign_from_level=1), lambda: ON_TIME)
    message = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=0,
                               block_hash=schemas.block_hash(NETWORK, block["header"]).hex(),
                               validator=proposer.address)
    message.sign(proposer)
    try:
        asyncio.run(node._on_proposal_msg(Node._envelope(block, message, None)))
        h = node.chain.block_hash(block["header"])
        own = [vote for vote in node.network.votes if vote["validator"] == me.address]
        if case == FORGED:
            assert (1, h) in node._invalid_proposals and (1, h) not in node._pending and own == []
            assert [record for record in node.journal.records if record["level"] == 1] == []
        else:
            assert (1, h) in node._pending and [vote["kind"] for vote in own] == ["preendorse"]
    finally:
        node.storage.close()


@pytest.mark.parametrize("case", CASES)
def test_a_final_block_from_a_peer(tmp_path, case):
    """2. The frame `block`: the chain of the node judges the final block,
    its certificate and what it does to the state, then appends it."""
    _, _, final = _block(case)
    node = _node(tmp_path / "node")
    try:
        asyncio.run(node._on_block_msg(final))
        assert node.chain.height == (0 if case == FORGED else 1)
        assert node.storage.head_level() == (0 if case == FORGED else 1)
    finally:
        node.storage.close()


@pytest.mark.parametrize("case", CASES)
def test_the_answer_of_a_peer_to_a_request_for_blocks(tmp_path, case):
    """3. The frame `blocks`, the answer to the request that waits on its
    connection (section 9.8): each final block goes to the chain of the
    node, which judges it as it judges a frame `block`. An answer whose
    block brings a signature that does not hold is refused on its
    connection (kern.network)."""
    _, _, final = _block(case)
    node = _node(tmp_path / "node")
    net = network.Network("127.0.0.1", 0, network_id=NETWORK, on_block=node._take_block, on_tx=node._take_transaction,
                          get_head_level=lambda: node.chain.height)

    class _Writer:
        transport = None

        def write(self, data) -> None:
            pass

        async def drain(self) -> None:
            pass

        def close(self) -> None:
            pass

    async def answered() -> bool:
        connection = network.Connection(_Writer())
        connection.greeted = True
        net._connections[connection.writer] = connection
        assert connection.asking.ask(1, 1)
        return await net._answered(connection, [final])

    try:
        assert asyncio.run(answered()) == (case == SIGNED)
        assert node.chain.height == (0 if case == FORGED else 1)
    finally:
        node.storage.close()


@pytest.mark.parametrize("case", CASES)
def test_a_stored_block_replayed_at_start(tmp_path, case):
    """4. The disk: a block stored above the snapshot is replayed when the
    node starts, with every rule of the chain (kern.node.load_chain)."""
    _, block, final = _block(case)
    genesis = _genesis()
    storage = Storage(str(tmp_path))
    _stored(storage, Ledger(genesis), genesis)
    storage.save_block(1, schemas.block_hash(NETWORK, block["header"]).hex(), final)
    try:
        if case == FORGED:
            with pytest.raises(Refusal, match=r"replay of block 1 from the snapshot of level 0 is refused "
                                              r"\(wrong_signature\)"):
                load_chain(storage, clock=lambda: LATER)
        else:
            assert load_chain(storage, clock=lambda: LATER).height == 1
    finally:
        storage.close()


@pytest.mark.parametrize("case", CASES)
def test_a_block_kept_in_the_signing_journal(tmp_path, case):
    """5. The signing journal: a block a validator kept before it signed is
    judged again when the node starts, as a proposal is; one whose
    transaction another key signed is not taken."""
    proposer, block, _ = _block(case)
    me = next(pair for pair in VALIDATORS if pair.address != proposer.address)
    baker = BakerConfig(Keyring(me.address, [me]), sign_from_level=1)
    first = _node(tmp_path / "node", baker)
    h = first.chain.block_hash(block["header"])
    try:
        first.journal.record_block(1, h, block)
    finally:
        first.storage.close()
    assert SigningJournal(str(tmp_path / "node" / JOURNAL_FILE), NETWORK.hex()).has_block(1, h)
    node = _node(tmp_path / "node", baker)
    try:
        assert ((1, h) in node._pending) == (case == SIGNED)
    finally:
        node.storage.close()


@pytest.mark.parametrize("case", CASES)
def test_a_final_block_from_a_peer_dated_ahead_of_the_clock(tmp_path, case):
    """6. The waiting room, for the frame `block`: the final block waits
    for the clock, and once the clock has reached its date it is judged
    again by the door of a final block, its signatures included."""
    _, _, final = _block(case, DATED)
    clock = {"now": BEHIND}
    node = _node(tmp_path / "node", clock=lambda: clock["now"])
    try:
        asyncio.run(node._on_block_msg(final))
        assert node.chain.height == 0 and node._ahead_block is not None
        clock["now"] = CAUGHT_UP
        asyncio.run(node._retry_ahead())
        assert node.chain.height == (0 if case == FORGED else 1) and node._ahead_block is None
        assert node.storage.head_level() == (0 if case == FORGED else 1)
    finally:
        node.storage.close()


@pytest.mark.parametrize("case", CASES)
def test_a_block_kept_in_the_signing_journal_dated_ahead_of_the_clock_at_start(tmp_path, case):
    """6. The waiting room, for the signing journal: a kept block dated
    ahead of the clock when the node starts waits, and once the clock has
    reached its date it is judged again as a proposal is, its signatures
    included."""
    proposer, block, _ = _block(case, DATED)
    me = next(pair for pair in VALIDATORS if pair.address != proposer.address)
    baker = BakerConfig(Keyring(me.address, [me]), sign_from_level=1)
    clock = {"now": CAUGHT_UP}
    first = _node(tmp_path / "node", baker, clock=lambda: clock["now"])
    h = first.chain.block_hash(block["header"])
    try:
        first.journal.record_block(1, h, block)
    finally:
        first.storage.close()
    clock["now"] = BEHIND
    node = _node(tmp_path / "node", baker, clock=lambda: clock["now"])
    try:
        assert h in node._ahead_kept and (1, h) not in node._pending
        clock["now"] = CAUGHT_UP
        asyncio.run(node._retry_ahead())
        assert ((1, h) in node._pending) == (case == SIGNED) and h not in node._ahead_kept
    finally:
        node.storage.close()
