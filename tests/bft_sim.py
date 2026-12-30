# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Deterministic network simulator for the BFT engine (Phase E, E1).

Several real `kern.bft.BftEngine` instances exchange messages through a
simulated network that can delay, drop and reorder every message. Each
honest simulated node follows the rules of `kern.node.Node` (Phase E):

- every level starts at round 0; a round timer of `timeout(r) = base +
  r * base / 2` moves the node to the next round; the node also moves to
  a later round when validators holding more than a third of the stake
  already vote there or later, in a round beyond its window too, no
  farther than the timeouts reach since the level began; a valid proposal of a later round is kept and
  judged, and moves it to no round;
- the proposer of a round is the validator the draw names on the entry of
  the level, the seed of the epoch with that level
  (`kern.transition.draw_entry`, note, section 4.1); it proposes a block
  again, with the pre-endorsement certificate as proof, when the engine
  says which (`BftEngine.proposes_again`: the block of its valid round, or
  else of its lock, that it holds), otherwise a new payload;
- a proposal is accepted when the signed PROPOSE message comes from the
  proposer of its round, the payload was produced by the proposer of its
  payload round, and a re-proposal carries a verified certificate for
  `payload_round <= valid_round < round`;
- a node finalizes a payload as soon as its engine holds an endorsement
  certificate for it at any round, broadcasts the decision, and moves to
  the next level. A node adopts a decision it receives for its level
  after checking the certificate (the node's block-gossip path), and
  re-announces its decisions once per base timeout (the node's
  catch-up sync).

The block hash is derived from (level, parent, payload round, producer):
a payload keeps its hash when it is proposed again in a later round. It
is 48 bytes, as the hash of a block of structure version 1 is.

The validators are identities of structure version 1 (tests/identities_v1.py),
with their keys in the registry of a state (tests/chain_v1.py): every
message is signed and verified as the node does it, each with the key of
its level, and every certificate is checked on the state before its
block. No block is applied: the state of a level is the first state at
the level before it.

Adversaries: a byzantine node can be "silent" (sends nothing) or
"equivocate": as proposer it sends two different payloads to the two
halves of the network, and it pre-endorses and endorses every block it
hears of, in every round, ignoring all lock rules. One that "chooses" does
the same, and signs one or two other votes in each round, for a block that
nobody proposed or for the same block under another valid round: it gives
each node the votes it likes, one node the vote for the proposal it heard
of and the others another one first.

With `relays`, a node relays each vote its engine wants, once, and sends
again those its engine says, as `kern.node.Node` does. Without it, a vote
goes from its validator to each node and no further.

A node can crash and restart: while it is down it receives nothing; on
restart its engine is rebuilt from scratch and restored from its signing
journal, as `kern.node.Node.__init__` does, and it holds the proposals it
gave to its engine, as the node keeps on disk every block it may sign for.

Nothing here is used by the node; it exists to judge consensus changes.
"""

from __future__ import annotations

import hashlib
import heapq
import random
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
from kern import keys, transition
from kern.bft import MAX_ROUND_DISTANCE, BftEngine, ConsensusMessage, Keyring, MsgKind, QuorumCertificate
from kern.consensus import round_reached, round_timeout
from kern.signing_journal import SigningJournal

NETWORK = identities_v1.NETWORK
GENESIS_HASH = "00" * 48
PARENT_HASH = GENESIS_HASH          # parent of level 1 (kept for older tests)
# The first numbered identity of the validators of a simulation: seed_base 0x70 gives 0 to n - 1.
FIRST_IDENTITY = 200


def block_hash(level: int, parent: str, payload_round: int, producer: str, salt: str = "") -> str:
    return hashlib.sha3_384(f"{level}|{parent}|{payload_round}|{producer}|{salt}".encode()).hexdigest()


def proposer_of(state: dict, round_: int) -> str:
    """The validator the draw names for a round of the level after a state (note, section 4.1): on the seed of
    the epoch the state holds and that level, as the chain draws it (kern.transition.draw_entry)."""
    return transition.proposer(NETWORK, state, transition.draw_entry(state), round_)


@dataclass(frozen=True)
class Proposal:
    level: int
    round: int
    block_hash: str
    payload_round: int
    producer: str
    parent: str
    valid_round: int
    proof: Optional[QuorumCertificate]
    msg: ConsensusMessage
    salt: str = ""


@dataclass(frozen=True)
class Decided:
    level: int
    round: int                       # cert_round
    block_hash: str
    qc: QuorumCertificate


Payload = object  # ConsensusMessage | Proposal | Decided

# A delivery policy returns the delay of one message, or None to drop it.
# Arguments: (src index, dst index, send time, payload).
Policy = Callable[[int, int, float, Payload], Optional[float]]


def fixed_delay(d: float = 0.01) -> Policy:
    return lambda src, dst, t, p: d


@dataclass(order=True)
class _Envelope:
    deliver_at: float
    seq: int
    src: int = field(compare=False)
    dst: int = field(compare=False)
    payload: Payload = field(compare=False)


class SimNode:
    def __init__(self, sim: "Simulation", idx: int, kp: keys.Keypair, validators: List[dict],
                 *, journal_path: Optional[str] = None):
        self.sim = sim
        self.idx = idx
        self.kp = kp
        self.validators = validators
        self.journal_path = journal_path
        self.down = False
        self.level = sim.first_level
        self.parent = GENESIS_HASH
        self.decisions: Dict[int, Decided] = {}
        self.future: Dict[int, Decided] = {}
        self.next_announce = 0.0
        self.kept: Dict[str, Proposal] = {}     # on its disk, with the journal: the blocks it may have signed for
        self._boot(now=0.0)

    # ------------------------------------------------------------ lifecycle
    @property
    def state(self) -> dict:
        """The state before the block of the level this node is at."""
        return self.sim.state_before(self.level)

    def _boot(self, now: float) -> None:
        self.engine = BftEngine(network_id=NETWORK, keyring=Keyring(self.kp.address, [self.kp]),
                                state=self.state)
        self.engine.min_level = self.level
        self.round = 0
        if self.journal_path is not None:
            j = SigningJournal(self.journal_path, NETWORK.hex())
            rec = j.restore(self.level)
            self.engine.restore_lock(self.level, rec.locked_round, rec.locked_hash,
                                     rec.valid_round, rec.valid_hash, rec.valid_qc, rec.locked_qc, rec.endorsed)
            self.round = max(0, rec.max_round)
            self.engine.journal = j
        self.engine.current_round = self.round
        self.deadline = now + self.timeout()
        self.proposed: Set[Tuple[int, int]] = set()
        self.seen: Set[Tuple[int, int, str, str, int]] = set()
        self.pending: Dict[str, Proposal] = dict(self.kept) if self.journal_path is not None else {}

    def crash(self) -> None:
        self.down = True

    def restart(self, now: float) -> None:
        self.down = False
        self._boot(now)

    @property
    def done(self) -> bool:
        return self.level > self.sim.last_level

    def timeout(self) -> float:
        return round_timeout(self.sim.timeout, self.round)

    # ------------------------------------------------------------- outbound
    def _emit(self, msgs: List[ConsensusMessage]) -> None:
        for m in self.engine.take_to_relay():
            if self.sim.relays:
                self.sim.broadcast(self.idx, m)
        for m in msgs:
            self.sim.broadcast(self.idx, m)
            self._ingest(m)

    def _ingest(self, msg: ConsensusMessage) -> None:
        if self.done:
            return
        self._emit(self.engine.on_message(msg))
        self._try_finalize()

    def _set_round(self, r: int, now: float) -> None:
        self.round = r
        self.deadline = now + self.timeout()
        self._emit(self.engine.enter_round(self.level, r))
        self._try_finalize()

    # --------------------------------------------------------------- events
    def tick(self, now: float) -> None:
        if self.down:
            return
        if now >= self.next_announce and self.decisions:
            self.next_announce = now + self.sim.timeout
            for d in self.decisions.values():
                self.sim.broadcast(self.idx, d)
        if self.done:
            return
        if now >= self.deadline:
            self._set_round(self.round + 1, now)
        else:
            skip = self.engine.round_to_skip_to(self.level)
            if skip is not None:
                self._set_round(skip, now)
        if self.done:
            return
        if proposer_of(self.state, self.round) == self.kp.address \
                and (self.level, self.round) not in self.proposed:
            self.proposed.add((self.level, self.round))
            self._propose(now)

    def _propose(self, now: float) -> None:
        p_round, producer, salt, valid_round = self.round, self.kp.address, "", -1
        proof = self.engine.proposes_again(self.level, self.round, self.pending.__contains__)
        if proof is not None:
            old = self.pending[proof.block_hash]
            h, p_round, producer, salt = old.block_hash, old.payload_round, old.producer, old.salt
            valid_round = proof.round
        else:
            h = block_hash(self.level, self.parent, self.round, self.kp.address)
        msg = self.engine.make_proposal(self.level, self.round, h, valid_round)
        if msg is None:
            return
        p = Proposal(self.level, self.round, h, p_round, producer, self.parent,
                     valid_round, proof, msg, salt)
        self.sim.proposals_sent.append((self.idx, self.level, self.round, valid_round))
        self.sim.broadcast(self.idx, p)
        self._on_proposal(p, now)

    def deliver(self, payload: Payload, now: float) -> None:
        if self.down:
            return
        if isinstance(payload, Proposal):
            self._on_proposal(payload, now)
        elif isinstance(payload, Decided):
            self._on_decided(payload)
        elif isinstance(payload, ConsensusMessage):
            farthest = round_reached(self.sim.timeout, now - self.sim.began[self.level]) + MAX_ROUND_DISTANCE \
                if self.level in self.sim.began else 0
            if self.engine.wants_from_afar(payload, now, self.sim.timeout, farthest):
                if payload.signed_by(NETWORK, self.state):
                    self.engine.take_from_afar(payload, now)
                    if self.sim.relays:
                        self.sim.broadcast(self.idx, payload)
                return
            if self.sim.relays:
                if self.done or not self.engine.wants(payload):
                    return
                self.sim.broadcast(self.idx, payload)
            self._ingest(payload)

    def _valid_proposal(self, p: Proposal) -> bool:
        if p.level != self.level or p.parent != self.parent or p.msg.block_hash != p.block_hash:
            return False
        if p.msg.round != p.round or p.msg.valid_round != p.valid_round \
                or not p.msg.signed_by(NETWORK, self.state):
            return False
        if proposer_of(self.state, p.round) != p.msg.validator:
            return False
        if proposer_of(self.state, p.payload_round) != p.producer:
            return False
        if p.block_hash != block_hash(p.level, p.parent, p.payload_round, p.producer, p.salt):
            return False
        if p.valid_round < 0:
            return p.payload_round == p.round
        q = p.proof
        return (p.payload_round <= p.valid_round < p.round and q is not None
                and q.kind == MsgKind.PREENDORSE and q.level == p.level
                and q.round == p.valid_round and q.block_hash == p.block_hash
                and q.verify(NETWORK, self.state)[0])

    def _on_proposal(self, p: Proposal, now: float) -> None:
        if self.done:
            return
        key = (p.level, p.round, p.block_hash, p.msg.validator, p.valid_round)
        if key in self.seen or not self.engine.in_window(p.level, p.round):
            return
        if not self._valid_proposal(p):
            return
        self.seen.add(key)
        self.pending.setdefault(p.block_hash, p)
        self.kept.setdefault(p.block_hash, p)
        if p.msg.validator != self.kp.address:
            self.sim.broadcast(self.idx, p)       # the node re-gossips proposals
        # As kern.node: a proposal of a later round is kept and judged, and moves the validator to no round.
        self._emit(self.engine.on_proposal(p.level, p.round, p.block_hash,
                                           valid_round=p.valid_round, proof=p.proof,
                                           proposal_msg=p.msg))
        self._try_finalize()

    def _try_finalize(self) -> None:
        if self.done:
            return
        for h in list(self.pending):
            qc = self.engine.find_endorse_qc(self.level, h)
            if qc is not None:
                self._decide(Decided(self.level, qc.round, h, qc), rebroadcast=True)
                return

    def _on_decided(self, d: Decided) -> None:
        if self.done or d.level < self.level:
            return
        if d.level > self.level:
            self.future[d.level] = d
            return
        q = d.qc
        if (q.kind == MsgKind.ENDORSE and q.level == d.level and q.block_hash == d.block_hash
                and q.round == d.round and q.verify(NETWORK, self.state)[0]):
            self._decide(d, rebroadcast=False)

    def _decide(self, d: Decided, *, rebroadcast: bool) -> None:
        self.decisions[d.level] = d
        self.sim.decisions.append((self.sim.now, self.idx, d.level, d.round, d.block_hash))
        if rebroadcast:
            self.sim.broadcast(self.idx, d)
        self.level += 1
        self.sim.began.setdefault(self.level, self.sim.now)
        self.parent = d.block_hash
        self.pending, self.kept = {}, {}
        self.engine.prune_below(self.level)
        self.engine.state = self.state
        self.round = 0
        self.engine.current_round = 0
        self.deadline = self.sim.now + self.timeout()
        if self.journal_path is not None and self.engine.journal is not None:
            self.engine.journal.compact(self.level)  # type: ignore[attr-defined]
        if self.done:
            return
        self._emit(self.engine.enter_round(self.level, 0))
        nxt = self.future.pop(self.level, None)
        if nxt is not None:
            self._on_decided(nxt)


class ByzantineNode(SimNode):
    """A validator that breaks every rule it can without forging signatures."""

    def __init__(self, *args, mode: str = "equivocate", **kwargs):
        self.mode = mode
        super().__init__(*args, **kwargs)
        self.voted: Set[Tuple[str, int, int, str, int]] = set()
        self.heard: Dict[Tuple[int, int], Set[str]] = {}
        self.voted_for: Set[Tuple[int, int, str, int]] = set()

    def _vote(self, kind: MsgKind, level: int, round_: int, h: str, valid_round: int = -1) -> ConsensusMessage:
        m = ConsensusMessage(kind=kind, level=level, round=round_, block_hash=h, validator=self.kp.address,
                             valid_round=valid_round)
        m.sign(self.kp)
        return m

    def _sign_vote(self, kind: MsgKind, level: int, round_: int, h: str, valid_round: int = -1) -> None:
        key = (kind.value, level, round_, h, valid_round)
        if key in self.voted:
            return
        self.voted.add(key)
        self.sim.broadcast(self.idx, self._vote(kind, level, round_, h, valid_round))

    def _give_each_what_it_likes(self, level: int, round_: int, h: str, valid_round: int) -> None:
        if (level, round_, h, valid_round) in self.voted_for:
            return
        self.voted_for.add((level, round_, h, valid_round))
        draw = self.sim.draw
        for kind in (MsgKind.PREENDORSE, MsgKind.ENDORSE):
            shown = valid_round if kind == MsgKind.PREENDORSE else -1
            votes = [self._vote(kind, level, round_, h, shown)]
            for salt in "xy"[:draw.randint(1, 2)]:
                rounds = [r for r in range(-1, round_) if r != shown] if kind == MsgKind.PREENDORSE else []
                votes.append(self._vote(kind, level, round_, h, draw.choice(rounds)) if rounds and draw.random() < 0.5
                             else self._vote(kind, level, round_, block_hash(level, h, round_, self.kp.address, salt)))
            alone = draw.choice([n.idx for n in self.sim.honest]) if draw.random() < 0.8 else None
            for dst in range(len(self.sim.nodes)):
                if dst == self.idx:
                    continue
                given = votes[:1] if dst == alone else votes[1:] if alone is not None else \
                    draw.sample(votes, draw.randint(0, len(votes)))
                for m in given:
                    self.sim.send(self.idx, dst, m)

    def _vote_for_everything(self, level: int, round_: int, h: str, valid_round: Optional[int]) -> None:
        """Vote for a block of a round it hears of, under the valid round it
        was heard with: None when an endorsement, which says none, is what
        brought it."""
        if self.mode == "chooses":
            if valid_round is not None:
                self._give_each_what_it_likes(level, round_, h, valid_round)
            return
        self.heard.setdefault((level, round_), set()).add(h)
        if valid_round is not None:
            self._sign_vote(MsgKind.PREENDORSE, level, round_, h, valid_round)
        self._sign_vote(MsgKind.ENDORSE, level, round_, h)

    def tick(self, now: float) -> None:
        if self.mode == "silent" or self.down:
            return
        # Follow the honest nodes' level through their decisions.
        if now >= self.deadline:
            self.round += 1
            self.deadline = now + self.timeout()
        if proposer_of(self.state, self.round) == self.kp.address \
                and (self.level, self.round) not in self.proposed:
            self.proposed.add((self.level, self.round))
            n = len(self.sim.nodes)
            for salt, targets in (("a", range(0, n, 2)), ("b", range(1, n, 2))):
                h = block_hash(self.level, self.parent, self.round, self.kp.address, salt)
                msg = ConsensusMessage(kind=MsgKind.PROPOSE, level=self.level, round=self.round,
                                       block_hash=h, validator=self.kp.address, valid_round=-1)
                msg.sign(self.kp)
                p = Proposal(self.level, self.round, h, self.round, self.kp.address,
                             self.parent, -1, None, msg, salt)
                for dst in targets:
                    if dst != self.idx:
                        self.sim.send(self.idx, dst, p)
                self._vote_for_everything(self.level, self.round, h, -1)

    def deliver(self, payload: Payload, now: float) -> None:
        if self.mode == "silent" or self.down:
            return
        if isinstance(payload, Proposal) and payload.level == self.level:
            self._vote_for_everything(payload.level, payload.round, payload.block_hash, payload.valid_round)
        elif isinstance(payload, ConsensusMessage) and payload.level == self.level:
            self._vote_for_everything(payload.level, payload.round, payload.block_hash,
                                      None if payload.kind == MsgKind.ENDORSE else payload.valid_round)
        elif isinstance(payload, Decided) and payload.level == self.level:
            self.decisions[payload.level] = payload
            self.level += 1
            self.parent = payload.block_hash
            self.round = 0
            self.deadline = now + self.timeout()


class Simulation:
    """Run n validators of equal stake (or `stakes`) for one or more levels."""

    def __init__(self, n: int = 4, policy: Optional[Policy] = None, *,
                 stakes: Optional[List[int]] = None, timeout: float = 1.0,
                 tick: float = 0.05, level: int = 1, levels: int = 1, seed_base: int = 0x70,
                 byzantine: Optional[Dict[int, str]] = None,
                 journal_dir: Optional[str] = None, relays: bool = False, draw: int = 0):
        self.relays = relays
        self.draw = random.Random(draw)         # what a byzantine node that chooses draws
        self.first_level = level
        self.last_level = level + levels - 1
        self.level = level
        self.began = {level: 0.0}               # when the block before each level was final: its date, for the nodes
        self.timeout = timeout
        self.tick_every = tick
        self.policy = policy or fixed_delay()
        self.now = 0.0
        self._seq = 0
        self._queue: List[_Envelope] = []
        self.decisions: List[Tuple[float, int, int, int, str]] = []
        self.proposals_sent: List[Tuple[int, int, int, int]] = []
        self.messages_sent = 0
        self.events: List[Tuple[float, Callable[[], None]]] = []
        pairs = [identities_v1.identity(FIRST_IDENTITY + seed_base - 0x70 + i) for i in range(n)]
        stakes = stakes or [1] * n
        self.first = chain_v1.first_state(list(zip(pairs, stakes)))
        self.validators = [dict(entry) for entry in self.first["validators"]]
        self._states: Dict[int, dict] = {}
        self.byzantine = dict(byzantine or {})
        self.nodes: List[SimNode] = []
        for i, k in enumerate(pairs):
            jp = f"{journal_dir}/node{i}.jsonl" if journal_dir else None
            if i in self.byzantine:
                self.nodes.append(ByzantineNode(self, i, k, self.validators,
                                                mode=self.byzantine[i]))
            else:
                self.nodes.append(SimNode(self, i, k, self.validators, journal_path=jp))

    def state_before(self, level: int) -> dict:
        """The state before the block of `level`: the first state, at the
        level before it. Its validators, their weights and their keys are
        those of the first state."""
        if level not in self._states:
            self._states[level] = {**self.first, "level": level - 1}
        return self._states[level]

    @property
    def honest(self) -> List[SimNode]:
        return [n for n in self.nodes if n.idx not in self.byzantine]

    def index_of(self, address: str) -> int:
        return next(i for i, v in enumerate(self.validators) if v["address"] == address)

    def proposer_of(self, round_: int, level: Optional[int] = None) -> int:
        state = self.state_before(self.first_level if level is None else level)
        return self.index_of(proposer_of(state, round_))

    def at(self, t: float, action: Callable[[], None]) -> "Simulation":
        """Schedule an action (for instance a crash or a restart) at time t."""
        self.events.append((t, action))
        self.events.sort(key=lambda e: e[0])
        return self

    def send(self, src: int, dst: int, payload: Payload) -> None:
        delay = self.policy(src, dst, self.now, payload)
        self.messages_sent += 1
        if delay is None:
            return
        self._seq += 1
        heapq.heappush(self._queue, _Envelope(self.now + max(0.0, delay), self._seq,
                                              src, dst, payload))

    def broadcast(self, src: int, payload: Payload) -> None:
        for dst in range(len(self.nodes)):
            if dst != src:
                self.send(src, dst, payload)

    def run(self, until: float = 30.0) -> "Simulation":
        next_tick = 0.0
        while self.now <= until:
            if all(n.done for n in self.honest):
                break
            if self.events and self.events[0][0] <= min(
                    next_tick, self._queue[0].deliver_at if self._queue else next_tick):
                t, action = self.events.pop(0)
                self.now = max(self.now, t)
                action()
            elif self._queue and self._queue[0].deliver_at <= next_tick:
                env = heapq.heappop(self._queue)
                self.now = env.deliver_at
                self.nodes[env.dst].deliver(env.payload, self.now)
            else:
                self.now = next_tick
                for node in self.nodes:
                    node.tick(self.now)
                next_tick += self.tick_every
        return self

    # ---------------------------------------------------------- properties
    def decided_hashes(self, level: Optional[int] = None) -> Dict[int, str]:
        lvl = self.first_level if level is None else level
        return {n.idx: n.decisions[lvl].block_hash for n in self.honest if lvl in n.decisions}

    def forked(self) -> bool:
        return any(len(set(self.decided_hashes(lvl).values())) > 1
                   for lvl in range(self.first_level, self.last_level + 1))

    def all_decided(self) -> bool:
        return all(n.done for n in self.honest)

    def evidence_against(self, idx: int) -> list:
        addr = self.validators[idx]["address"]
        out = []
        for n in self.nodes:
            if n.idx in self.byzantine:
                continue
            out += [e for e in n.engine.pending_evidence if e.offender == addr]
        return out


def random_policy(seed: int, *, drop: float = 0.1, max_delay: float = 2.0,
                  gst: float = 15.0, post_gst_delay: float = 0.05) -> Policy:
    """Asynchronous until `gst` (random delays up to `max_delay`, random
    drops), then synchronous (every message delivered within
    `post_gst_delay`). A message sent before GST is delivered no later than
    GST plus the post-GST delay, as in the partial synchrony model."""
    rng = random.Random(seed)

    def policy(src: int, dst: int, t: float, payload: Payload) -> Optional[float]:
        if t >= gst:
            return rng.uniform(0.0, post_gst_delay)
        if rng.random() < drop:
            return None
        return min(rng.uniform(0.0, max_delay), gst + post_gst_delay - t)

    return policy
