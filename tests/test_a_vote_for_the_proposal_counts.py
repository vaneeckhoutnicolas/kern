# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Which votes of a validator count (docs/consensus-locking.md, rule 8).

A node keeps two votes of a validator at most for each round and each kind:
the first it received, and another one, for another block or under another
valid round. The one that is for the proposal of the round takes the place
of the other, and is relayed: it is for its block and, if it is a
pre-endorsement, it signs its valid round. A certificate counts of each
validator the vote that is for its block and signs its valid round, once.
So a validator that signs two votes, and gives each
node the one it likes, makes no node miss a certificate that others see for
the block of the proposal they share; and two votes that contradict each other are reported as before."""

import asyncio
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import bft_sim
import chain_v1
import identities_v1
from kern import schemas
from kern.bft import BftEngine, ConsensusMessage, Keyring, MsgKind, QuorumCertificate
from kern.ledger import Ledger
from test_a_node_that_catches_up_keeps_its_peers import _free_port, _until, _with
from test_phase_e_locking import NETWORK, _chain, _engine, _envelope, _keys, _node, _selected, _vote

KEYS = _keys(4)
PRE, END = MsgKind.PREENDORSE, MsgKind.ENDORSE
X, Y, Z = "aa" * 48, "bb" * 48, "cc" * 48


class _Peers:
    """The network of a node: what it sends its peers, in order."""

    connection_count = 3

    def __init__(self) -> None:
        self.sent: List[Tuple[str, Any]] = []

    async def broadcast_consensus(self, message: Dict[str, Any]) -> None:
        self.sent.append((message["kind"], message))

    async def broadcast_proposal(self, envelope: Dict[str, Any]) -> None:
        self.sent.append(("proposal", envelope))

    async def broadcast_tx(self, tx: Dict[str, Any]) -> None:
        self.sent.append((tx["kind"], tx))

    async def broadcast_block(self, final: Dict[str, Any]) -> None:
        self.sent.append(("block", final))


class _One:
    """A validator that does not propose in round 0, its peers, the block X of
    that round, and the validator whose votes contradict each other."""

    def __init__(self, tmp_path: Path) -> None:
        genesis = chain_v1.genesis(chain_v1.first_state([(k, 100) for k in KEYS], {k.address: 10**9 for k in KEYS}))
        chain = Ledger(genesis)
        self.proposer = _selected(chain, 0, KEYS)
        me, self.other, self.faulty = (k for k in KEYS if k is not self.proposer)
        self.envelope, block = _envelope(chain, KEYS, 0)
        self.x = schemas.block_hash(NETWORK, block["header"]).hex()
        self.node, self.storage = _node(tmp_path, KEYS, me=KEYS.index(me), chain=Ledger(genesis))
        self.peers = self.node.network = _Peers()       # type: ignore[assignment]

    def plays(self, *frames: Any) -> None:
        """Give it these frames, one after the other: a proposal, or a vote."""
        async def go() -> None:
            for frame in frames:
                if isinstance(frame, ConsensusMessage):
                    await self.node._on_consensus_msg(frame.to_dict())
                else:
                    await self.node._on_proposal_msg(frame)
                for _ in range(3):
                    await asyncio.sleep(0)              # what it sends its peers has left
        asyncio.run(go())

    def relayed(self) -> List[str]:
        """The proposal, and the blocks of the votes of the faulty validator,
        as they went to the peers."""
        return [what if what == "proposal" else {self.x: "X", Y: "Y", Z: "Z"}[message["block_hash"]]
                for what, message in self.peers.sent
                if what == "proposal" or message.get("validator") == self.faulty.address]


@pytest.fixture
def one(tmp_path):
    made = _One(tmp_path)
    yield made
    made.storage.close()


def test_a_node_sees_the_certificate_that_a_second_vote_completes(one):
    """The first vote of the faulty validator is for a block nobody proposed.
    Its vote for X comes next: the node counts it, endorses X, relays the
    two, and files the report of the two."""
    one.plays(one.envelope, _vote(one.proposer, PRE, one.x), _vote(one.faulty, PRE, Y))
    assert one.node.bft.find_preendorse_qc(1, 0, one.x) is None
    one.plays(_vote(one.faulty, PRE, one.x))
    certificate = one.node.bft.find_preendorse_qc(1, 0, one.x)
    assert certificate is not None and one.faulty.address in certificate.signatures
    lv = one.node.bft.level_state(1)
    assert (lv.locked_round, lv.locked_hash) == (0, one.x)
    assert one.relayed() == ["proposal", "Y", "X"]
    reports = [tx["params"] for what, tx in one.peers.sent if what == "slash_consensus_equivocation"]
    assert [{report[name]["block_hash"] for name in ("msg_a", "msg_b")} for report in reports] == [{one.x, Y}]


def test_a_block_is_final_with_the_second_endorsement_of_a_validator(one):
    me = one.node.baker.address
    one.plays(one.envelope, _vote(one.proposer, PRE, one.x), _vote(one.other, PRE, one.x))
    assert [m["validator"] for what, m in one.peers.sent if what == "endorse"] == [me]
    one.plays(_vote(one.faulty, END, Y), _vote(one.proposer, END, one.x))
    assert one.node.chain.height == 0
    one.plays(_vote(one.faulty, END, one.x))
    assert one.node.chain.height == 1 and one.node.chain.head_hash == one.x


def test_two_votes_that_come_before_the_proposal_are_both_kept(one):
    """Whatever their order. The vote for X is relayed as it comes, and once
    more after the proposal."""
    one.plays(_vote(one.faulty, PRE, Y), _vote(one.faulty, PRE, one.x), _vote(one.proposer, PRE, one.x), one.envelope)
    assert one.node.bft.find_preendorse_qc(1, 0, one.x) is not None
    assert one.relayed() == ["Y", "X", "proposal", "X"]


def test_a_third_vote_counts_once_the_proposal_is_known(one):
    """Two votes for blocks nobody proposed came before it, and the vote for
    X between them and the proposal: the node does not keep that one, and
    takes it when a peer sends it again."""
    late = _vote(one.faulty, PRE, one.x)
    one.plays(_vote(one.faulty, PRE, Y), _vote(one.faulty, PRE, Z), late, _vote(one.proposer, PRE, one.x), one.envelope)
    assert one.node.bft.find_preendorse_qc(1, 0, one.x) is None
    one.plays(late)
    assert one.node.bft.find_preendorse_qc(1, 0, one.x) is not None
    assert one.relayed() == ["Y", "Z", "proposal", "X"]


def test_a_node_that_holds_the_two_votes_sends_the_one_for_the_proposal_again(one):
    """A peer may hold two others, received before the proposal: it takes this
    one now, since the proposal goes to it first. Once."""
    good, other = _vote(one.faulty, PRE, one.x), _vote(one.faulty, PRE, Y)
    one.plays(good, one.envelope)
    assert one.relayed() == ["X", "proposal"]
    one.plays(other)
    assert one.relayed() == ["X", "proposal", "Y", "X"]
    one.plays(good, other, _vote(one.faulty, PRE, Z), one.envelope)
    assert one.relayed() == ["X", "proposal", "Y", "X"]


def test_a_proposal_of_a_later_round_tells_its_votes_before_its_round_comes(one):
    """The node judges the proposal of round 1 in round 0: the third vote of
    round 1 is taken from there."""
    chain = one.node.chain
    envelope, block = _envelope(chain, KEYS, 1)
    of_round_1 = schemas.block_hash(NETWORK, block["header"]).hex()
    signer = next(k for k in KEYS if k.address not in (one.node.baker.address, _selected(chain, 1, KEYS).address))
    one.plays(_vote(signer, PRE, Y, 1, 1), _vote(signer, PRE, Z, 1, 1), envelope)
    assert one.node._round == 0 and one.node.bft.states[(1, 1)].proposed_block_hash is None
    good = _vote(signer, PRE, of_round_1, 1, 1)
    assert one.node.bft.wants(good)
    one.plays(good)
    assert set(one.node.bft.states[(1, 1)].votes_for(PRE, of_round_1)) == {signer.address}


def test_a_peer_brings_the_vote_that_a_node_could_not_keep(tmp_path):
    """Two real nodes. The faulty validator gives one of them two votes for
    blocks nobody proposed, then the vote for X, and the other one the vote
    for X alone, all before the proposal, which reaches that other one."""
    chain = _chain(KEYS)
    proposer = _selected(chain, 0, KEYS)
    one, two, faulty = (k for k in KEYS if k is not proposer)
    envelope, block = _envelope(chain, KEYS, 0)
    x = schemas.block_hash(NETWORK, block["header"]).hex()
    good = _vote(faulty, PRE, x)
    opened = [_node(tmp_path / str(n), KEYS, me=KEYS.index(k), chain=_chain(KEYS)) for n, k in enumerate((one, two))]
    first, second = (node for node, _ in opened)
    for node in (first, second):
        node.p2p_host, node.p2p_port = "127.0.0.1", _free_port()

    def counted(node: Any) -> bool:
        state = node.bft.states.get((1, 0))
        return state is not None and faulty.address in state.votes_for(PRE, x)

    async def during() -> Tuple[bool, bool, bool]:
        assert await second.network.connect("127.0.0.1", first.p2p_port)
        assert await _until(lambda: first.network._peer_levels and second.network._peer_levels)
        await second._on_consensus_msg(good.to_dict())
        for vote in (_vote(faulty, PRE, Y), _vote(faulty, PRE, Z), good):
            await first._on_consensus_msg(vote.to_dict())
        before = counted(first), counted(second)
        await second._on_proposal_msg(envelope)
        return (*before, await _until(lambda: counted(first)))

    assert _with([first, second], during) == (False, True, True)


@pytest.mark.parametrize("kind", [PRE, END])
def test_an_engine_keeps_two_votes_of_a_validator_and_relays_no_more(kind):
    """However many it signs: the first, and another one, whose place the vote
    for the block of the proposal takes; then nothing more is wanted."""
    engine = _engine(KEYS)
    engine.on_proposal(1, 0, X)
    wanted = []
    for n in range(12):
        message = _vote(KEYS[1], kind, X if n == 6 else f"{n:02x}" * 48)
        if engine.wants(message):
            wanted.append(n)
            engine.on_message(message)
        assert len(engine.states[(1, 0)].kept(kind, KEYS[1].address)) <= 2
    assert wanted == [0, 1, 6]
    assert [m.block_hash for m in engine.states[(1, 0)].kept(kind, KEYS[1].address)] == ["00" * 48, X]
    assert engine.take_to_relay() == [] and len(engine.take_evidence()) == 1


def test_a_certificate_counts_a_validator_once():
    """Two votes of one validator and one of another are the votes of two, for
    X as for Y: half of the stake."""
    engine = _engine(KEYS)
    engine.on_proposal(1, 0, X)                 # it pre-endorses X
    for h in (Y, X):
        engine.on_message(_vote(KEYS[1], PRE, h))
    engine.on_message(_vote(KEYS[2], PRE, Y))
    state = engine.states[(1, 0)]
    assert set(state.votes_for(PRE, X)) == {KEYS[0].address, KEYS[1].address}
    assert set(state.votes_for(PRE, Y)) == {KEYS[1].address, KEYS[2].address}
    assert engine.find_preendorse_qc(1, 0, X) is None and engine.find_preendorse_qc(1, 0, Y) is None
    engine.on_message(_vote(KEYS[3], PRE, X))
    certificate = engine.find_preendorse_qc(1, 0, X)
    assert certificate is not None and set(certificate.signatures) == {KEYS[i].address for i in (0, 1, 3)}
    assert certificate.verify(NETWORK, engine.state)[0]


def test_a_second_vote_is_verified_again_with_the_key_of_its_level():
    """Votes of a level the engine had not reached: one that does not verify
    with the key of the level goes, and the other one stays, for two blocks
    as for one block under two valid rounds."""
    old, new = KEYS[1], identities_v1.identity(90)
    for order, votes in ((order, votes) for order in ((old, new), (new, old)) for votes in (((X, -1), (Y, -1)),
                                                                                         ((X, 0), (X, 1)))):
        engine = _engine(KEYS)
        state = engine._state(2, 3)
        for pair, (h, valid_round) in zip(order, votes):
            message = ConsensusMessage(kind=PRE, level=2, round=3, block_hash=h, validator=old.address,
                                       valid_round=valid_round)
            message.sign(pair)
            assert engine._record_vote(state, message)
        assert len(state.kept(PRE, old.address)) == 2
        engine.take_state({**engine.state, "level": 1})
        [left] = state.kept(PRE, old.address)
        assert (left.block_hash, left.valid_round) == votes[order.index(old)]
        assert left is state.preendorsements[old.address]


# ---------------------------------------------------------------------------
# A level where one validator of four chooses who receives what
# ---------------------------------------------------------------------------

# Four plans, by the rounds of one level. For each round: the validator that proposes, 3 being the faulty one; what
# the faulty one proposes to each of the three others when its turn comes, as (block, valid round), or nothing; and
# the one it gives its vote for the proposal to, before the others: these receive another vote of it first, then all
# of them receive the two. A block is named by the round and the variant of its first proposal. The other vote is for
# a block that nobody proposed or, from "2 again" on, for the same block under another valid round.
N = None
PLANS = {
    "2": [(3, ("0a", "0a", "0b"), 0), (3, ("1a", "1b", "1b"), 1), (0, N, 2), (0, N, 2), (3, ("1b", 1), 0), (2, N, N),
        (2, N, 2), (1, N, 0), (2, N, 1), (2, N, 1), (2, N, 1), (0, N, 0), (1, N, N), (1, N, 1), (2, N, 1),
        (3, ("1b", 11), 0)],
    "6": [(3, ("0a", "0a", "0b"), 0), (3, ("1a", "1b", "1b"), 2), (1, N, N), (1, N, N), (0, N, 0), (2, N, 2), (1, N, N),
        (3, ("0a", 4), 0), (1, N, N), (3, ("1b", 5), 2), (1, N, N), (3, ("0a", 7), 0), (2, N, N), (1, N, N), (2, N, 1),
        (2, N, 1)],
    "2 again": [(3, N, N), (3, ("1a", "1a", "1b"), 1), (0, N, 2), (0, N, N), (3, ("1a", 1), 0), (2, N, N), (2, N, 2),
                (1, N, 0), (2, N, 1), (2, N, 1), (2, N, 1), (0, N, 0), (1, N, N), (1, N, 1), (2, N, 1),
                (3, ("1a", 11), 0)],
    "6 again": [(3, N, N), (3, ("1a", "1a", "1b"), 0), (1, N, 2), (1, N, N), (0, N, 0), (2, N, 2), (1, N, N),
                (3, ("1a", 4), 0), (1, N, N), (3, ("2a", 5), 2), (1, N, N), (3, ("1a", 7), 0), (2, N, N), (1, N, N),
                (2, N, 1), (2, N, 1)],
}


class _Table:
    """Three engines, and a network that loses nothing: what one signs, and
    each vote that one wants and relays, reaches all of them in the round."""

    def __init__(self, same_block: bool) -> None:
        self.same_block = same_block
        self.pairs = [identities_v1.identity(200 + i) for i in range(4)]
        self.state = chain_v1.first_state([(pair, 1) for pair in self.pairs])
        self.engines = [BftEngine(network_id=NETWORK, keyring=Keyring(pair.address, [pair]), state=self.state,
                                  min_level=1, current_round=0) for pair in self.pairs[:3]]
        self.holds: List[Dict[str, str]] = [{} for _ in self.engines]
        self.certificates: Dict[Tuple[str, int], QuorumCertificate] = {}

    @staticmethod
    def h(name: str) -> str:
        return bft_sim.block_hash(1, "00" * 48, int(name[:-1]), "x", name)

    def vote(self, round_: int, h: str, valid_round: int) -> ConsensusMessage:
        message = ConsensusMessage(kind=PRE, level=1, round=round_, block_hash=h, validator=self.pairs[3].address,
                                   valid_round=valid_round)
        message.sign(self.pairs[3])
        return message

    def spread(self, messages: List[ConsensusMessage]) -> None:
        queue = list(messages)
        while queue:
            message = queue.pop(0)
            for engine, pair in zip(self.engines, self.pairs):
                if message.validator != pair.address and engine.wants(message):
                    queue += [message, *engine.on_message(message), *engine.take_to_relay()]

    def give(self, to: int, message: ConsensusMessage) -> None:
        if self.engines[to].wants(message):
            self.spread([message, *self.engines[to].on_message(message), *self.engines[to].take_to_relay()])

    def honest_proposal(self, by: int, round_: int) -> Tuple[str, int, Optional[QuorumCertificate]]:
        proof = self.engines[by].proposes_again(1, round_, self.holds[by].__contains__)
        if proof is None:
            return f"{round_}a", -1, None
        return self.holds[by][proof.block_hash], proof.round, proof

    def play(self, round_: int, proposer: int, given: Any, first: Optional[int]) -> None:
        said = [m for engine in self.engines for m in engine.enter_round(1, round_)]
        if proposer == 3 and given is None:
            self.spread(said)
            return
        if proposer < 3:
            offers = [self.honest_proposal(proposer, round_)] * 3
        elif isinstance(given[1], int):
            offers = [(given[0], given[1], self.certificates.get(given))] * 3
        else:
            offers = [(name, -1, None) for name in given]
        for engine, holds, (name, valid_round, proof) in zip(self.engines, self.holds, offers):
            holds[self.h(name)] = name
            said += engine.on_proposal(1, round_, self.h(name), valid_round=valid_round, proof=proof)
        name, shown, _ = offers[first if first is not None else 0]
        good = self.vote(round_, self.h(name), shown)
        if first is not None:
            lure = self.vote(round_, "ee" * 48, -1) if not self.same_block else \
                self.vote(round_, self.h(name), next(r for r in range(round_ - 1, -2, -1) if r != shown))
            for i, engine in enumerate(self.engines):
                if i != first:
                    engine.on_message(lure)     # each has the other vote first, and nothing yet to make a certificate
        self.spread(said)
        if first is None:
            return
        self.give(first, good)
        for i in range(3):
            self.give(i, good)
            self.give(i, lure)
        votes = {m.validator: m for e in self.engines for m in e.states[(1, round_)].preendorsements.values()
                 if m.block_hash == good.block_hash and m.valid_round == shown}
        whole = QuorumCertificate(PRE, 1, round_, good.block_hash,
                                  {v: m.signature for v, m in {**votes, good.validator: good}.items()}, shown)
        if whole.verify(NETWORK, self.state)[0]:
            self.certificates[(name, round_)] = whole

    def final(self) -> List[str]:
        return sorted({name for engine, holds in zip(self.engines, self.holds) for h, name in holds.items()
                       if engine.find_endorse_qc(1, h) is not None})


@pytest.mark.parametrize("plan", sorted(PLANS))
def test_a_level_ends_whatever_the_order_in_which_one_validator_gives_two_votes(plan):
    """In the first rounds, on a network that loses nothing. Two votes of a
    round for two blocks are evidence at every node; two votes for one block
    under two valid rounds are none in this version of the rules."""
    table, ends = _Table(plan.endswith("again")), None
    for round_, (proposer, given, first) in enumerate(PLANS[plan]):
        table.play(round_, proposer, given, first)
        if table.final():
            ends = round_
            break
    assert ends is not None and ends <= 3 and len(table.final()) == 1
    for engine in table.engines:
        assert bool(engine.pending_evidence) is not table.same_block
        assert {ev.offender for ev in engine.pending_evidence} <= {table.pairs[3].address}


@pytest.mark.parametrize("seed", range(12))
def test_levels_end_and_never_fork_when_a_validator_chooses_who_receives_what(seed):
    """Delays and losses until second 6, then a network that loses nothing.
    The faulty validator, under a third of the stake, signs for two or three
    blocks in each round, and gives each node those it likes."""
    stakes = [[1, 1, 1, 1], [2, 2, 2, 1], [1, 2, 2, 1], [1, 1, 1, 1, 1]][seed % 4]
    policy = bft_sim.random_policy(seed, drop=0.3, max_delay=1.0, gst=6.0)
    sim = bft_sim.Simulation(len(stakes), policy, stakes=stakes, byzantine={len(stakes) - 1: "chooses"},
                             level=1 + seed, levels=2, timeout=0.6, relays=True, draw=seed)
    sim.run(until=120.0)
    assert sim.all_decided() and not sim.forked()
    assert all(not sim.evidence_against(node.idx) for node in sim.honest)
