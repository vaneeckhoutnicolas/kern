# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A chain, engines and nodes among whose validators one declares, for the tests.

The four validators are those of tests/emergency_world.py, each with a
backup seed of its own: the declaration and the withdrawal of a validator
are signed once in a run of the tests. From their genesis:

    Chain()                       a chain of whole final blocks, with the objects of an emergency they carry
    vote(...), propose(...)       a message that a validator signs with its hybrid key, whatever it has declared
    engine(number, state)         the consensus engine of a validator
    node(directory, number)       the node of a validator, or of none, with its database
    Table(nodes)                  a network that hands each frame of a node to the others, in order

Nothing here is in the product, and nothing in the node uses it.
"""

from __future__ import annotations

import asyncio
import functools
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
from emergency_world import NETWORK, backup_public_key, backup_seed, declared, first_state, hybrid, validator
from kern import emergency, schemas, transition
from kern import state as kern_state
from kern.bft import BftEngine, ConsensusMessage, Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node, load_chain
from kern.storage import Storage

EVERYONE = (0, 1, 2, 3)
FAR = chain_v1.MOMENT + 10**6                   # a clock ahead of every block of these tests


@functools.lru_cache(maxsize=None)
def _genesis() -> str:
    state = first_state()
    for number in EVERYONE:
        state["balances"][validator(number)] = chain_v1.FUNDS
    state["total_supply"] += len(EVERYONE) * chain_v1.FUNDS
    return json.dumps(chain_v1.genesis(state, NETWORK))


def genesis() -> dict:
    """The genesis of the four validators, each holding what pays its fees."""
    return json.loads(_genesis())


@functools.lru_cache(maxsize=None)
def _withdrawal(number: int) -> str:
    seed = hashlib.sha256(b"kern tests: the next backup seed of validator %d" % number).digest()
    return json.dumps(emergency.withdraw(backup_seed(number), NETWORK, declared(number), backup_public_key(seed),
                                         deterministic=True))


def withdrawal(number: int) -> dict:
    """The withdrawal of the declaration of validator `number`."""
    return json.loads(_withdrawal(number))


def vote(number: int, kind: str, level: int, round_: int, block_hash: str, valid_round: int = -1,
         signer: Optional[int] = None) -> dict:
    """A vote or a propose message of validator `number`, signed by its hybrid key, or by that of `signer`."""
    message = {"kind": kind, "level": level, "round": round_, "block_hash": block_hash, "validator": validator(number),
               **({"valid_round": valid_round} if valid_round >= 0 else {})}
    return {**message, "signature": schemas.sign_message(hybrid(number if signer is None else signer), message)}


def message(number: int, kind: str, level: int, round_: int, block_hash: str, **given: Any) -> ConsensusMessage:
    return ConsensusMessage.from_dict(vote(number, kind, level, round_, block_hash, **given), NETWORK)


def sent(number: int, nonce: int, amount: int = 1, **fields: Any) -> dict:
    """A transfer of validator `number`, signed by its hybrid key."""
    tx = {"kind": "transfer", "sender": validator(number), "nonce": nonce, "fee": chain_v1.FEE, "gas_limit": 10_000,
          "chain_id": chain_v1.CHAIN, "recipient": chain_v1.address("the recipient", NETWORK), "amount": amount,
          **fields}
    return {**tx, "signature": schemas.sign_transaction(hybrid(number), tx)}


def block_hash(block: Mapping[str, Any]) -> str:
    return schemas.block_hash(NETWORK, block["header"]).hex()


def number_of(holder: str) -> int:
    return next(number for number in EVERYONE if validator(number) == holder)


def turn(state: Mapping[str, Any], number: int) -> int:
    """The first round of the next level for which the draw names a validator."""
    entry = transition.draw_entry(state)
    return next(r for r in range(2_000) if transition.proposer(NETWORK, state, entry, r) == validator(number))


def built(state: Mapping[str, Any], parent: Mapping[str, Any], number: Optional[int] = None,
          objects: Sequence[dict] = (), transactions: Sequence[dict] = (), salt: str = "5a" * 16,
          round_: Optional[int] = None) -> dict:
    """The block of the next level that a validator proposes, the one of
    round 0 when none is given, at the first round where the draw names it
    unless one is given, with these objects of an emergency and these
    transactions: the header commits to the state it leads to."""
    if number is None:
        number = number_of(transition.proposer(NETWORK, state, transition.draw_entry(state), 0))
    header = {"version": 1, "level": state["level"] + 1,
              "payload_round": turn(state, number) if round_ is None else round_,
              "timestamp": parent["timestamp"] + state["constants"]["min_block_seconds"],
              "parent_hash": schemas.block_hash(NETWORK, parent).hex(), "state_root": chain_v1.NO_ROOT,
              "txs_root": schemas.txs_root(NETWORK, list(transactions)).hex(),
              "witness_root": schemas.witness_root(NETWORK, list(transactions)).hex(), "draw_salt": salt,
              "proposer": validator(number)}
    block: dict = {"header": header, "transactions": list(transactions)}
    if objects:
        header["emergency_root"] = schemas.emergency_root(NETWORK, objects).hex()
        block["emergency"] = list(objects)
    led = transition.transition(NETWORK, state, {**block, "header": {**header, "signature": chain_v1.UNSIGNED}})
    if led["valid"]:
        header["state_root"] = kern_state.state_root(NETWORK, led["state"]).hex()
    return {**block, "header": {**header, "signature": schemas.sign_header(hybrid(number), header)}}


def certificate(block: Mapping[str, Any], numbers: Sequence[int] = EVERYONE, kind: str = "endorse",
                round_: Optional[int] = None) -> dict:
    header = block["header"]
    at, named = header["payload_round"] if round_ is None else round_, block_hash(block)
    return {"kind": kind, "level": header["level"], "round": at, "block_hash": named,
            "signatures": {validator(n): vote(n, kind, header["level"], at, named)["signature"] for n in numbers}}


def final(block: Mapping[str, Any], numbers: Sequence[int] = EVERYONE) -> dict:
    return {"block": dict(block), "certificate": certificate(block, numbers)}


def envelope(block: Mapping[str, Any], number: Optional[int] = None) -> dict:
    """The proposal frame of a new block, without its kind, sent by its proposer."""
    header = block["header"]
    proposer = number_of(header["proposer"]) if number is None else number
    return {"block": dict(block), "proposal": vote(proposer, "propose", header["level"], header["payload_round"],
                                                   block_hash(block))}


class Chain:
    """A chain of the four validators, block after block, each made final
    by the validators that are given: the objects and the transactions of
    a block are those that are given, and its proposer the one of round 0."""

    def __init__(self) -> None:
        self.ledger = Ledger(genesis())
        self.finals: list[dict] = []

    @property
    def state(self) -> Mapping[str, Any]:
        return self.ledger.state

    def next(self, objects: Sequence[dict] = (), transactions: Sequence[dict] = (), number: Optional[int] = None,
             **given: Any) -> dict:
        return built(self.state, self.ledger.head, number, objects, transactions, **given)

    def add(self, objects: Sequence[dict] = (), transactions: Sequence[dict] = (), by: Sequence[int] = EVERYONE,
            number: Optional[int] = None) -> dict:
        made = final(self.next(objects, transactions, number), by)
        self.ledger.append(made, FAR)
        self.finals.append(made)
        return made


def with_a_declaration(number: int) -> Chain:
    """The chain whose block of level 1 includes the declaration of a validator."""
    chain = Chain()
    chain.add([declared(number)])
    return chain


def engine(number: int, state: Mapping[str, Any], round_: int = 0) -> BftEngine:
    return BftEngine(network_id=NETWORK, keyring=Keyring(validator(number), [hybrid(number)]), state=state,
                     min_level=state["level"] + 1, current_round=round_)


def node(directory: Path, number: Optional[int], clock: Optional[Callable[[], int]] = None, **given: Any) -> Node:
    """The node of a validator, or of none, with its database in a directory
    of its own: at the genesis, as `init` leaves it, the first time, then
    where the node of that directory stopped."""
    directory.mkdir(parents=True, exist_ok=True)
    storage = Storage(str(directory))
    if storage.head_level() < 0:
        chain = Ledger(genesis())
        storage.note_format()
        storage.save_state(dict(chain.state), 0, first_root=kern_state.state_root(NETWORK, chain.state).hex())
        storage.save_block(0, chain.head_hash, chain.genesis)
    baker = None if number is None else BakerConfig(Keyring(validator(number), [hybrid(number)]), sign_from_level=1)
    return Node(str(directory), load_chain(storage, lambda: FAR), storage, baker, rpc_port=0, p2p_port=0, peers=[],
                block_time=0.01, clock=clock or (lambda: FAR), **given)


class Table:
    """The network of some nodes that lies on one table: each frame a node
    sends goes to every other one, in the order it was sent, and `heard`
    says what each node answers of it: whether a signature of the frame
    does not hold, which its connection would count (kern.network). A
    validator without a node, `liar`, answers a proposal with its two
    votes for that block, and every node has them before the proposal."""

    def __init__(self, nodes: Sequence[Node], liar: Optional[int] = None) -> None:
        self.nodes, self.liar, self.moment = list(nodes), liar, chain_v1.MOMENT + 2
        self.waiting: list[tuple[int, str, dict]] = []
        self.heard: list[tuple[str, dict]] = []
        for place, one in enumerate(self.nodes):
            one.network = _Links(self, place)                       # type: ignore[assignment]
            one.clock = lambda: self.moment

    def put(self, place: int, what: str, frame: dict) -> None:
        frame = json.loads(json.dumps(frame))
        if what == "proposal" and self.liar is not None:
            proposal = frame["proposal"]
            for kind in ("preendorse", "endorse"):
                said = _of_the_liar(self.liar, kind, proposal["level"], proposal["round"], proposal["block_hash"])
                if (-1, "vote", said) not in self.waiting:
                    self.waiting.append((-1, "vote", said))
        self.waiting.append((place, what, frame))

    async def give(self, one: Node, what: str, frame: dict) -> bool:
        """What a node answers of a frame of a peer, as kern.network gives it one."""
        take = {"proposal": one._take_proposal, "vote": one._take_vote, "block": one._take_block,
                "transaction": one._take_transaction}[what]
        counted = bool(await take(json.loads(json.dumps(frame))))
        if counted:
            self.heard.append((what, frame))
        for _ in range(4):
            await asyncio.sleep(0)                                  # what it sends the others has left
        return counted

    async def settle(self) -> None:
        while self.waiting:
            place, what, frame = self.waiting.pop(0)
            for other, one in enumerate(self.nodes):
                if other != place:
                    await self.give(one, what, frame)

    async def reach(self, height: int, passes: int = 120) -> None:
        """Let the nodes go through their rounds until each has a chain of
        that height, or as many times as given. A round ends here when
        nothing moves any more, and not after its seconds."""
        for _ in range(passes):
            if all(one.chain.height >= height for one in self.nodes):
                return
            before = [(one.chain.height, one._round) for one in self.nodes]
            for one in self.nodes:
                one._last_block_at = 0.0
                await one._step()
                for _ in range(4):
                    await asyncio.sleep(0)
            await self.settle()
            self.moment += 1
            if before == [(one.chain.height, one._round) for one in self.nodes]:
                for one in self.nodes:
                    one._round_deadline = 0.0


@functools.lru_cache(maxsize=None)
def _said(number: int, kind: str, level: int, round_: int, named: str) -> str:
    return json.dumps(vote(number, kind, level, round_, named))


def _of_the_liar(number: int, kind: str, level: int, round_: int, named: str) -> dict:
    return json.loads(_said(number, kind, level, round_, named))


class _Links:
    """What a node sends its peers: to the table, with its place there."""

    connection_count = 3

    def __init__(self, table: Table, place: int) -> None:
        self.table, self.place = table, place

    async def broadcast_consensus(self, frame: dict) -> None:
        self.table.put(self.place, "vote", frame)

    async def broadcast_proposal(self, frame: dict) -> None:
        self.table.put(self.place, "proposal", frame)

    async def broadcast_block(self, frame: dict) -> None:
        self.table.put(self.place, "block", frame)

    async def broadcast_tx(self, frame: dict) -> None:
        self.table.put(self.place, "transaction", frame)

    async def request_blocks(self, first: int, last: int) -> None:
        pass
