# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.bft
========

Multi-validator BFT consensus for Kern. A round has three phases:

    1. PROPOSE      — the round's selected proposer broadcasts a candidate block.
    2. PRE-ENDORSE  — each validator signs a pre-endorsement over the block hash.
    3. ENDORSE      — once a validator sees pre-endorsements from > 2/3 of stake,
                       it signs an endorsement.

A block is final once it has collected > 2/3 of the weight in endorsements
(the "endorsement quorum certificate", or EQC). It waits for no block on top
of it.

This module implements the message types, the per-validator state machine,
the signature verification, and the quorum certificate logic. It is wired
into the node by `kern.node` (which exchanges messages over the P2P layer).

Key types
---------

ConsensusMessage : a signed message of one of three kinds.
ValidatorRound   : per-validator state for a single (level, round).
QuorumCertificate: a collection of signatures proving > 2/3 stake agreement.
BftEngine        : the per-node engine wiring all of this together.

Design notes
------------

- Messages are those of section 9.6 of docs/api-stability.md, signed
  in the context of their kind (kern.schemas). A signature is verified
  with the key of its validator that counts at the level of the message
  (section 9.14, kern.transition.counted_key): no message carries a key,
  and while a declaration of a validator stands no key of it counts, save
  for the block that carries its withdrawal (`lifted`). The state is the
  one before the block of the level in progress, the state the head of
  the node left (docs/consensus-wire.md); for a vote of a
  level the node has not reached, it is the key the node knows, and a
  vote that does not verify with it is dropped. Every certificate is
  checked by `kern.transition.certificate_rule` on that state.
- Pre-endorsement and endorsement are over the *block hash* (the header
  hash), not the block contents. This keeps message size constant.
- A validator may pre-endorse at most one block per (level, round). A
  conflicting pre-endorsement is a slashable offense.
- Same for endorsement.
- The round timer advances rounds when a quorum is not reached in time.

Phase E (E1, docs/consensus-locking.md): locking and valid round.

- A validator votes only in the round its node is in (`current_round`).
  Votes for other rounds are still recorded and count toward
  certificates and evidence, but the engine never signs for them.
- On a pre-endorsement certificate for X in the current round, the
  validator endorses X and LOCKS on (round, X).
- A locked validator pre-endorses only its locked block, or a block X
  proposed with `valid_round > locked_round` and a pre-endorsement
  certificate for X at `valid_round` (this releases the lock).
- A pre-endorsement signs the valid round of the proposal it answers, and
  counts for that proposal alone. A validator that endorsed a block
  pre-endorses another one, be it locked on it since, only when that valid
  round is above the round of the endorsement.
- The engine tracks the most recent pre-endorsement certificate it has
  seen (`valid_round`, `valid_hash`); the proposer of a later round
  proposes that block again instead of a new one.
- Proposals are signed PROPOSE messages carrying `valid_round`. Two
  different proposals signed for one (level, round) are kept as evidence
  (not slashable yet).
- Every signature is first recorded in the persistent signing journal
  when the node has one (kern.signing_journal).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from . import keys, schemas, transition

LOG = logging.getLogger("kern.bft")

# Phase D: bounds on the consensus state an engine keeps. A signed message
# from a validator used to create a RoundState for ANY (level, round), so a
# faulty validator could grow memory without limit (external review,
# November 2026). Messages outside the window are dropped before any state
# is created.
MAX_LEVELS_AHEAD = 2        # accept levels min_level .. min_level + 2
MAX_ROUND_DISTANCE = 8      # accept rounds within +/- 8 of the node's round
MAX_ROUND_STATES = 256      # backstop; prune_rounds keeps far fewer
# Review of 84cbbcc: proposal equivocation evidence is kept (not slashable
# yet) but bounded; the oldest entries are dropped first.
MAX_PROPOSAL_EVIDENCE = 256


# ---------------------------------------------------------------------------
# Messages
# ---------------------------------------------------------------------------

class MsgKind(str, Enum):
    PROPOSE = "propose"
    PREENDORSE = "preendorse"
    ENDORSE = "endorse"


@dataclass
class Keyring:
    """The keys of one validator, and the one it signs with at each level
    (note, section 6.4). After the rotation of its key in the block of
    level H, a validator signs with its old key up to level H and with the
    new one from H + 1: the registry of the state says which key is its
    key at a level (section 9.14), and the keyring signs with the identity
    whose public key that is. A node whose validator rotates holds the two:
    its old seed, and the new one.

    `address` is the address of the validator, the one of its first key,
    which a rotation does not change."""

    address: str
    pairs: Sequence[keys.Keypair]

    def at(self, state: Mapping[str, Any], level: int, lifted: bool = False) -> Optional[keys.Keypair]:
        """The identity that signs for the validator at `level`: the one
        whose public key is the key a signature of its address verifies
        with there (kern.transition.signing_key), or None when it is none of
        them, or when no signature of that address counts: a declaration of
        it stands, and what is signed is not for the block that carries its
        withdrawal (`lifted`)."""
        key = transition.signing_key(state, self.address, level, lifted=lifted)
        return next((pair for pair in self.pairs if (keys.SCHEME, pair.public_key) == key), None)


@dataclass
class ConsensusMessage:
    """A signed consensus message of section 9.6: a vote, `preendorse` or
    `endorse`, or a `propose` message.

    For PROPOSE messages, `block_hash` identifies the proposed block and the
    proposal payload (the block itself) travels with it in a `proposal`
    frame (section 9.8).

    Phase E: a PROPOSE message is signed by the proposer of `round` and
    also covers `valid_round` when the block is proposed again: the round
    of the pre-endorsement certificate that justifies it. A new payload
    has none (-1 here). A pre-endorsement signs the valid round of the
    proposal it answers, and an endorsement never has one."""

    kind: MsgKind
    level: int
    round: int
    block_hash: str          # hex, 96 characters
    validator: str           # address
    signature: Optional[str] = None
    valid_round: int = -1

    def statement(self) -> dict:
        """What the validator signs: every field of the message but its signature."""
        d: Dict[str, Any] = {"kind": self.kind.value, "level": self.level, "round": self.round,
                             "block_hash": self.block_hash, "validator": self.validator}
        if self.kind != MsgKind.ENDORSE and self.valid_round >= 0:
            d["valid_round"] = self.valid_round
        return d

    def same_statement(self, other: "ConsensusMessage") -> bool:
        """True if both messages say the same thing: what is signed is
        equal, whatever the bytes of the two signatures. A statement can
        be signed more than once, and every signature of it stands for the
        same message (review of 12 November 2026): two signatures of the
        same bytes differ, since both parts of a signature are drawn at
        random (kern.composite)."""
        return self.statement() == other.statement()

    def sign(self, pair: keys.Keypair) -> None:
        """Sign the statement with `pair`, the identity of the validator at
        the level of the message (Keyring.at)."""
        self.signature = schemas.sign_message(pair, self.statement())

    def signed_by(self, network_id: bytes, state: Mapping[str, Any],
                  lifted: transition.Lifted = transition.NOBODY) -> bool:
        """Whether the signature verifies, in the context of its kind, with
        the key of the validator that counts on `state` at the level of the
        message (kern.transition.counted_key). An address that has no key at
        that level signed nothing, nor did a validator while a
        declaration of it stands, save for the block that `lifted` names."""
        if self.signature is None:
            return False
        key = transition.counted_key(state, self.validator, self.level, self.signature,
                                     lifted=lifted.counts(self.validator, self.block_hash))
        return key is not None and schemas.verify_message(network_id, self.to_dict(), key)

    def to_dict(self) -> dict:
        assert self.signature is not None, "a message travels once it is signed"
        return {**self.statement(), "signature": self.signature}

    @classmethod
    def from_dict(cls, d: Any, network_id: bytes) -> "ConsensusMessage":
        """A message received: an object of its schema (section 9.6), or
        ValueError, which says the rule it breaks."""
        schema = "propose message" if isinstance(d, dict) and d.get("kind") == "propose" else "vote"
        try:
            schemas.check(schema, d, network_id)
        except schemas.Refused as refusal:
            raise ValueError(f"consensus: {refusal}") from None
        return cls(kind=MsgKind(d["kind"]), level=d["level"], round=d["round"], block_hash=d["block_hash"],
                   validator=d["validator"], signature=d["signature"], valid_round=d.get("valid_round", -1))


# ---------------------------------------------------------------------------
# Quorum certificates
# ---------------------------------------------------------------------------

@dataclass
class QuorumCertificate:
    """The votes of one kind at one round for one block, each as the
    signature under the address of its validator (section 9.6): the
    certificate of pre-endorsements that proves a valid round, or the
    certificate of endorsements that makes a block final."""

    kind: MsgKind  # PREENDORSE or ENDORSE
    level: int
    round: int
    block_hash: str
    signatures: Dict[str, str]  # validator address -> signature text
    valid_round: int = -1       # the one that every pre-endorsement of the certificate signs

    def to_dict(self) -> dict:
        return {
            "kind": self.kind.value,
            "level": self.level,
            "round": self.round,
            "block_hash": self.block_hash,
            **({"valid_round": self.valid_round} if self.valid_round >= 0 else {}),
            "signatures": dict(self.signatures),
        }

    @classmethod
    def from_dict(cls, d: Any, network_id: bytes) -> "QuorumCertificate":
        """A certificate received or read back: an object of its schema, or
        ValueError, which says the rule it breaks."""
        try:
            schemas.check("certificate", d, network_id)
        except schemas.Refused as refusal:
            raise ValueError(f"certificate: {refusal}") from None
        return cls(kind=MsgKind(d["kind"]), level=d["level"], round=d["round"], block_hash=d["block_hash"],
                   signatures=dict(d["signatures"]), valid_round=d.get("valid_round", -1))

    def verify(self, network_id: bytes, state: Mapping[str, Any],
               lifted: transition.Lifted = transition.NOBODY) -> Tuple[bool, str]:
        """What the consensus checks of a certificate on the state before
        its block (kern.transition.certificate_rule): its level, its
        signers, its quorum, every signature with the key of its level.
        `lifted` says for whom the withdrawals of its block count.
        Returns (ok, the rule it breaks)."""
        rule = transition.certificate_rule(network_id, state, self.to_dict(), lifted)
        return (True, "ok") if rule is None else (False, rule)


# ---------------------------------------------------------------------------
# Per-(level, round) validator state
# ---------------------------------------------------------------------------

@dataclass
class RoundState:
    """The state a single validator maintains for a single (level, round)."""

    level: int
    round: int
    # The block of the first proposal of the round and its valid round, once
    # the node judged it (BftEngine.judged); `proposed_block_hash` is that
    # block once the node offers it, and only then may the engine vote for it.
    judged_block_hash: Optional[str] = None
    judged_valid_round: int = -1
    proposed_block_hash: Optional[str] = None
    # Phase E: the signed PROPOSE message (None when the proposal was
    # handed to the engine without one, as in library use), its
    # valid_round, and whether the valid round is proven (a verified
    # pre-endorsement certificate for the block at valid_round).
    proposal_msg: Optional[ConsensusMessage] = None
    proposal_valid_round: int = -1
    proposal_proof_ok: bool = False
    # The first vote received of each validator, and beside it another one of
    # those that signed two: for two blocks, or for one block under two valid
    # rounds (BftEngine._keep).
    preendorsements: Dict[str, ConsensusMessage] = field(default_factory=dict)
    endorsements: Dict[str, ConsensusMessage] = field(default_factory=dict)
    others: Dict[Tuple[MsgKind, str], ConsensusMessage] = field(default_factory=dict)
    # Which votes for the block of the proposal were given to be relayed
    # again (BftEngine.to_relay).
    relayed_again: Set[Tuple[MsgKind, str]] = field(default_factory=set)
    # Has this validator already pre-endorsed / endorsed this round?
    preendorsed: bool = False
    endorsed: bool = False
    # Cached locally-derived QCs. Phase C: only ever set to a certificate
    # that (a) contains votes for `proposed_block_hash` exclusively and
    # (b) passed QuorumCertificate.verify against the validator set.
    preendorse_qc: Optional[QuorumCertificate] = None
    endorse_qc: Optional[QuorumCertificate] = None

    def first(self, kind: MsgKind) -> Dict[str, ConsensusMessage]:
        """The first vote of that kind received of each validator."""
        return self.preendorsements if kind == MsgKind.PREENDORSE else self.endorsements

    def kept(self, kind: MsgKind, validator: str) -> List[ConsensusMessage]:
        """The votes of that kind kept of a validator: two at most."""
        both = (self.first(kind).get(validator), self.others.get((kind, validator)))
        return [msg for msg in both if msg is not None]

    def votes_for(self, kind: MsgKind, block_hash: str, valid_round: int = -1) -> Dict[str, ConsensusMessage]:
        """The votes of that kind for that block that sign that valid round,
        one of each validator that cast it, whatever else it signed."""
        votes = [*self.first(kind).values(), *(msg for (of, _), msg in self.others.items() if of == kind)]
        return {msg.validator: msg for msg in votes
                if msg.block_hash == block_hash and msg.valid_round == valid_round}

    def serves(self, msg: ConsensusMessage) -> bool:
        """Whether a vote is for the proposal of the round, once it is known:
        the one comparison of a vote with a proposal. A vote is for its
        block, and a pre-endorsement signs its valid round."""
        return (self.judged_block_hash is not None and msg.block_hash == self.judged_block_hash
                and (msg.kind == MsgKind.ENDORSE or msg.valid_round == self.judged_valid_round))


@dataclass
class LevelState:
    """Phase E: lock and valid round of one level (Tendermint's
    lockedRound/lockedValue and validRound/validValue)."""

    locked_round: int = -1
    locked_hash: Optional[str] = None
    valid_round: int = -1
    valid_hash: Optional[str] = None
    # The last round at which this validator endorsed each block of the level:
    # its lock is the highest of them.
    endorsed: Dict[str, int] = field(default_factory=dict)


@dataclass
class ProposalEquivocation:
    """Two different PROPOSE messages signed by the same proposer for the
    same (level, round). Phase E keeps them as verifiable evidence; making
    them slashable is a later step (consensus-locking.md section 9.3)."""

    offender: str
    msg_a: ConsensusMessage
    msg_b: ConsensusMessage

    def verify(self, network_id: bytes, state: Mapping[str, Any]) -> Tuple[bool, str]:
        a, b = self.msg_a, self.msg_b
        if a.kind != MsgKind.PROPOSE or b.kind != MsgKind.PROPOSE:
            return False, "not two proposals"
        if a.validator != self.offender or b.validator != self.offender:
            return False, "messages do not come from the named offender"
        if (a.level, a.round) != (b.level, b.round):
            return False, "proposals are not for the same (level, round)"
        if a.block_hash == b.block_hash and a.valid_round == b.valid_round:
            return False, "proposals are not in conflict"
        if not a.signed_by(network_id, state) or not b.signed_by(network_id, state):
            return False, "one or both signatures invalid"
        return True, "valid proposal equivocation evidence"


# ---------------------------------------------------------------------------
# BFT engine
# ---------------------------------------------------------------------------

@dataclass
class BftEngine:
    """The per-node consensus engine.

    Holds the keys of the validator (`keyring`), the state before the
    block of the level in progress (`state`: its `consensus_set` gives the
    validators and their weights, its registry the key of each one at a
    level), and a window of recent (level, round) states. Processes
    inbound messages, decides when to emit outbound messages, and
    produces quorum certificates. The node gives it the state its head
    left after each block.

    Wiring:
    - `on_message(msg)` is called when a ConsensusMessage arrives from the
      network. Returns a list of outbound ConsensusMessages to broadcast.
    - `on_proposal(level, round, hash, ...)` is called when the local node
      has validated a proposal (received, or its own). Returns outbound
      messages.
    - `enter_round(level, round)` is called by the node when its round
      changes (timeout, or the votes of a later round, `round_to_skip_to`).
    - `find_endorse_qc(level, hash)` returns an endorsement certificate
      for a block at any round, once one exists.

    `current_round` is the node's round. When it is None (library use
    without a driver), the engine votes in the round of each event, as
    before Phase E; the node and the simulator always set it.
    """

    network_id: bytes
    keyring: Optional[Keyring]
    state: Mapping[str, Any]  # the state before the block of the level in progress; updated each cycle
    # Window of recent states, keyed by (level, round).
    states: Dict[Tuple[int, int], RoundState] = field(default_factory=dict)
    # Phase E: lock and valid state, per level.
    levels: Dict[int, LevelState] = field(default_factory=dict)
    # Phase C: equivocation evidence observed by this engine, not yet
    # handed to the node for on-chain submission: the node files what it can
    # and leaves the rest here (kern.node, _submit_evidence).
    pending_evidence: List["SlashingEvidence"] = field(default_factory=list)
    _evidence_keys: Set[Tuple[str, str, int, int]] = field(default_factory=set)
    # The level of the state each kept vote was verified on (_vote_key): a
    # vote of a level not reached yet was verified with the key the registry
    # held then, and is verified again by `take_state`.
    _verified_on: Dict[Tuple[str, int, int, str, str, int], int] = field(default_factory=dict)
    # Of each validator, for a level, the highest round beyond the window at
    # which it sent a vote that verifies, and when that vote was taken
    # (take_from_afar): nothing else is kept of such a vote.
    from_afar: Dict[Tuple[int, str], Tuple[int, float]] = field(default_factory=dict)
    # For the blocks of the level in progress that the node judged and that carry
    # withdrawals of declarations: whose hybrid signature counts for each, by its
    # hash (kern.transition.lifted_by, `lift`).
    lifted: Dict[str, transition.Lifted] = field(default_factory=dict)
    # Votes this engine holds that the node sends its peers once more (_relay_again).
    to_relay: List[ConsensusMessage] = field(default_factory=list)
    # Phase E: proposal equivocations, kept (not slashable yet).
    proposal_evidence: List[ProposalEquivocation] = field(default_factory=list)
    # Phase D: acceptance window. min_level is raised by prune_below; the
    # node sets current_round each tick (None disables the round check,
    # for library use without a driver).
    min_level: int = 0
    current_round: Optional[int] = None
    # Phase E: persistent signing journal (kern.signing_journal), and a
    # level up to which this validator must not sign after a restart
    # (Node._open_signing_journal): its database is below its journal, its
    # operator said from which level it signs, or its journal could not be
    # read at genesis.
    journal: Optional[object] = None
    no_signing_through_level: int = -1
    # The node stops (Node._halt): from there this engine signs nothing, at
    # any level, and records nothing in the journal. What it signed before
    # is in the journal, where a restart finds it.
    signing_stopped: bool = False
    # The journal does not say what this validator signed, and its operator
    # has not said from which level it signs (Node._open_signing_journal,
    # review of 690f7b5): this engine signs nothing, at any level, and
    # records nothing. The node says it once, at start.
    signing_withheld: bool = False

    # ---------------------------------------------------------------- helpers

    def _state(self, level: int, round_: int) -> RoundState:
        key = (level, round_)
        if key not in self.states:
            self.states[key] = RoundState(level=level, round=round_)
        return self.states[key]

    def level_state(self, level: int) -> LevelState:
        if level not in self.levels:
            self.levels[level] = LevelState()
        return self.levels[level]

    def take_state(self, state: Mapping[str, Any]) -> None:
        """Take the state before the block of the level in progress. The key
        of a validator at a level is the one the registry of the state before
        that level holds (section 9.14): a vote of a level this engine had
        not reached was verified with the key the registry held then. Every
        such vote kept for the level now in progress is verified again with
        the key of its level, and a vote that does not verify is forgotten,
        with a certificate of its round that holds it: the block before that
        level can hold a rotation of its validator, or its declaration. Two
        votes of a validator that verify, for two blocks, are then the
        evidence of an equivocation (_equivocates)."""
        self.state = state
        level = int(state["level"]) + 1
        for (vote_level, round_), round_state in self.states.items():
            if vote_level != level:
                continue
            for msg in [*round_state.preendorsements.values(), *round_state.endorsements.values(),
                        *round_state.others.values()]:
                key = self._vote_key(msg)
                if self._verified_on.get(key, level - 1) >= level - 1:
                    continue
                if msg.signed_by(self.network_id, state):
                    self._verified_on[key] = level - 1
                    continue
                self._forget(round_state, msg)
            for (kind, validator), second in round_state.others.items():
                self._equivocates(round_state.first(kind)[validator], second)

    def _forget(self, state: RoundState, msg: "ConsensusMessage") -> None:
        """Let go of a vote that does not verify with the key of its level,
        and of a certificate of its round that holds it."""
        validator = msg.validator
        self._verified_on.pop(self._vote_key(msg), None)
        other = state.others.pop((msg.kind, validator), None)
        if other is not msg:                    # the first one goes, and the other one, if there is one, is the first
            del state.first(msg.kind)[validator]
            if other is not None:
                state.first(msg.kind)[validator] = other
        if state.preendorse_qc is not None and validator in state.preendorse_qc.signatures:
            state.preendorse_qc = None
        if state.endorse_qc is not None and validator in state.endorse_qc.signatures:
            state.endorse_qc = None
        LOG.warning("forgot %s of %s at L%d R%d: it does not verify with the key of its level",
                    msg.kind.value, validator, state.level, state.round)

    def lift(self, lifted: transition.Lifted) -> None:
        """The node holds a block of the level in progress, which it judged:
        whose hybrid signature counts for it because it carries their
        withdrawals."""
        if lifted.validators:
            self.lifted[lifted.block_hash] = lifted

    def lifted_for(self, block_hash: str) -> transition.Lifted:
        """Whose hybrid signature counts for a block though a declaration of
        it stands: nobody's, for a block the node has not judged."""
        return self.lifted.get(block_hash, transition.NOBODY)

    def _heard(self, validator: str, level: int, block_hash: str) -> bool:
        """Whether a signature of a validator for a block of a level can
        count (kern.transition.signing_key): none does while a declaration of
        it stands, save for the block that carries its withdrawal."""
        lifted = self.lifted_for(block_hash).counts(validator, block_hash)
        return transition.signing_key(self.state, validator, level, lifted=lifted) is not None

    @property
    def validator_set(self) -> List[dict]:
        """The validators of the level in progress, with their weights: the
        `consensus_set` of the state (section 9.12)."""
        return list(self.state["consensus_set"])

    def _is_validator(self, addr: str) -> bool:
        return any(v["address"] == addr for v in self.validator_set)

    def _own_address(self) -> Optional[str]:
        if self.keyring is None:
            return None
        return self.keyring.address

    def _can_vote(self, state: RoundState) -> bool:
        """Whether a vote of this validator for the proposal of a round can count."""
        own, block_hash = self._own_address(), state.proposed_block_hash
        return (own is not None and block_hash is not None and self._is_validator(own)
                and self._heard(own, state.level, block_hash))

    def _is_current(self, round_: int) -> bool:
        return self.current_round is None or round_ == self.current_round

    def _stake_of(self, addr: str) -> int:
        v = next((v for v in self.validator_set if v["address"] == addr), None)
        return v["stake"] if v else 0

    def _total_stake(self) -> int:
        return sum(v["stake"] for v in self.validator_set)

    def _has_quorum(self, sigs: Dict[str, "ConsensusMessage"],
                    block_hash: Optional[str] = None) -> bool:
        """> 2/3 of stake voted. When `block_hash` is given, only votes for
        that exact hash count (Phase C: a vote for another block is never
        weight towards this one)."""
        if self._total_stake() == 0:
            return False
        signed = sum(
            self._stake_of(addr) for addr, m in sigs.items()
            if block_hash is None or m.block_hash == block_hash
        )
        return signed * 3 > self._total_stake() * 2

    def _qc_for(self, kind: MsgKind, state: RoundState,
                target: Optional[str], valid_round: int = -1) -> Optional[QuorumCertificate]:
        """Build a quorum certificate for `target` from the votes of `kind`
        that are for that exact hash and sign that valid round, and return
        it only if it verifies against the validator set. A certificate that
        holds one signature that does not verify is refused whole: every
        vote kept for the level in progress verifies (on_message,
        take_state), and should one not, it is forgotten here and the quorum
        counted again without it, so that no vote takes with it the
        certificate that the others make. No certificate is stored."""
        if target is None:
            return None
        votes, lifted = state.votes_for(kind, target, valid_round), self.lifted_for(target)
        while self._has_quorum(votes, target):
            qc = QuorumCertificate(
                kind=kind, level=state.level, round=state.round, block_hash=target,
                signatures={a: m.signature for a, m in votes.items() if m.signature is not None},
                valid_round=valid_round,
            )
            ok, reason = qc.verify(self.network_id, self.state, lifted)
            if ok:
                return qc
            LOG.warning("discarded %s QC at L%d R%d: %s",
                        kind.value, state.level, state.round, reason)
            if reason != "wrong_message_signature":
                return None
            false = [m for m in votes.values() if not m.signed_by(self.network_id, self.state, lifted)]
            if not false:
                return None
            for msg in false:
                self._forget(state, msg)
                del votes[msg.validator]
        return None

    def _build_qc(self, kind: MsgKind, state: RoundState) -> Optional[QuorumCertificate]:
        """Certificate for the round's PROPOSED block (Phase C): of the
        pre-endorsements, those that sign the valid round of the proposal."""
        return self._qc_for(kind, state, state.proposed_block_hash,
                            state.proposal_valid_round if kind == MsgKind.PREENDORSE else -1)

    def _any_preendorse_qc(self, state: RoundState, target: Optional[str]) -> Optional[QuorumCertificate]:
        """A pre-endorsement certificate for `target` in this round, whatever
        valid round its votes sign: the same one for all of them."""
        signed = {m.valid_round for m in (*state.preendorsements.values(), *state.others.values())
                  if m.kind == MsgKind.PREENDORSE and m.block_hash == target}
        for valid_round in sorted(signed):
            qc = self._qc_for(MsgKind.PREENDORSE, state, target, valid_round)
            if qc is not None:
                return qc
        return None

    def _polka(self, state: RoundState) -> Optional[QuorumCertificate]:
        """A pre-endorsement certificate for any block in this round."""
        for h in sorted({m.block_hash for m in (*state.preendorsements.values(), *state.others.values())
                         if m.kind == MsgKind.PREENDORSE}):
            qc = self._any_preendorse_qc(state, h)
            if qc is not None:
                return qc
        return None

    @staticmethod
    def _vote_key(msg: "ConsensusMessage") -> Tuple[str, int, int, str, str, int]:
        """What names a vote among those that are kept: everything it signs."""
        return msg.kind.value, msg.level, msg.round, msg.validator, msg.block_hash, msg.valid_round

    @staticmethod
    def _useful(state: RoundState, msg: "ConsensusMessage") -> bool:
        """Whether a vote is one this engine keeps, given those it keeps of its
        validator for that (level, round, kind): the first one, another one,
        for another block or under another valid round, and then the one for
        the proposal, when neither of the two is. A validator that signs two
        votes gives each node those it likes, in the order it likes: every
        node then counts it for the proposal, once it has that vote, and so
        sees the certificates for that block that the others see."""
        kept = state.kept(msg.kind, msg.validator)
        if any(held.same_statement(msg) for held in kept):
            return False
        return len(kept) < 2 or (state.serves(msg) and not any(state.serves(held) for held in kept))

    def _keep(self, state: RoundState, msg: "ConsensusMessage") -> bool:
        """Keep a vote that is useful: beside the first of its validator, in
        the place of the other one if there is one. Returns whether it was
        kept."""
        if not self._useful(state, msg):
            return False
        if msg.validator not in state.first(msg.kind):
            state.first(msg.kind)[msg.validator] = msg
        else:
            state.others[(msg.kind, msg.validator)] = msg
            if state.serves(msg):
                state.relayed_again.add((msg.kind, msg.validator))      # the node relays it as it comes
        self._verified_on[self._vote_key(msg)] = int(self.state["level"])
        return True

    def _contradicts(self, state: RoundState, msg: "ConsensusMessage") -> bool:
        """Whether a vote is the first this engine sees to be for another
        block than the first one of its validator for that (level, round,
        kind): the evidence of an equivocation, wanted whatever is kept. Two
        votes for one block under two valid rounds are no such evidence.

        That holds at the level in progress alone. There, every vote kept
        verifies with the key of its level (take_state): with the first one,
        such a vote always makes the evidence, and is wanted once. For a
        level after it, the key the first vote was verified with may not be
        the one of its level: the two may make no evidence, so this engine
        wants there what it keeps, and nothing else."""
        first = state.first(msg.kind).get(msg.validator)
        return (msg.level == int(self.state["level"]) + 1
                and first is not None and first.block_hash != msg.block_hash
                and (msg.validator, msg.kind.value, msg.level, msg.round) not in self._evidence_keys)

    def _relay_again(self, state: RoundState) -> None:
        """The votes for the proposal, of the validators that signed another
        one too: each goes in `to_relay` once, as soon as
        this engine holds the two votes and knows the proposal. A peer that
        received two other votes of that validator before the proposal kept
        those two, and takes this one now that the proposal went before it."""
        for kind, validator in state.others:
            if (kind, validator) in state.relayed_again:
                continue
            for msg in state.kept(kind, validator):
                if state.serves(msg):
                    state.relayed_again.add((kind, validator))
                    self.to_relay.append(msg)

    def judged(self, level: int, round_: int, block_hash: str, valid_round: int = -1) -> None:
        """The node judged the first proposal of that round, for that block
        under that valid round, and has relayed it. The engine votes for it
        when the node offers it (on_proposal), and knows from here which
        votes are for it."""
        state = self._state(level, round_)
        if state.judged_block_hash is None:
            state.judged_block_hash, state.judged_valid_round = block_hash, valid_round
            self._relay_again(state)

    def take_to_relay(self) -> List["ConsensusMessage"]:
        """Hand over (and clear) the votes to send once more."""
        out, self.to_relay = self.to_relay, []
        return out

    def _record_vote(self, state: RoundState, msg: "ConsensusMessage") -> bool:
        """Keep a vote (_keep), and the evidence of an equivocation: the first
        vote of a validator for this (level, round, kind) and one for a
        DIFFERENT hash, once. Returns True if the vote was newly stored."""
        existing = state.first(msg.kind).get(msg.validator)
        stored = self._keep(state, msg)
        self._relay_again(state)
        if existing is not None and existing.block_hash != msg.block_hash:
            LOG.error("EQUIVOCATION: %s %s both %s and %s at L%d R%d",
                      msg.validator, msg.kind.value, existing.block_hash[:12],
                      msg.block_hash[:12], msg.level, msg.round)
            self._equivocates(existing, msg)
        return stored

    def _equivocates(self, first: "ConsensusMessage", second: "ConsensusMessage") -> None:
        """Keep the evidence of two votes of a validator for two blocks, once
        for each (validator, kind, level, round), at the level in progress.
        For a level after it, the key of the two votes is not settled, and a
        report in the next block would fail: a report names no level after
        the one of its block (section 9.17). take_state brings the votes kept
        for that level here once it is in progress. Two votes that count
        because each is for a block that carries the withdrawal of its
        validator are the evidence too: a report of them holds once a block
        of that level has included it, and the node asks before it files
        (kern.node, _evidence_with_a_place)."""
        key = (first.validator, first.kind.value, first.level, first.round)
        if first.level != int(self.state["level"]) + 1 or key in self._evidence_keys:
            return
        ev = SlashingEvidence(offender=first.validator, msg_a=first, msg_b=second)
        if ev.verify(self.network_id, self.state)[0] or all(
                msg.signed_by(self.network_id, self.state, self.lifted_for(msg.block_hash)) for msg in (first, second)):
            self._evidence_keys.add(key)
            self.pending_evidence.append(ev)

    def take_evidence(self) -> List["SlashingEvidence"]:
        """Hand over (and clear) the equivocation evidence gathered so far."""
        out, self.pending_evidence = self.pending_evidence, []
        return out

    # ---------------------------------------------------------------- signing

    def _sign(self, msg: ConsensusMessage, after: LevelState) -> bool:
        """Sign `msg` with the node's key, after recording it in the signing
        journal together with the level's lock and valid state `after` the
        step. Returns False (and leaves `msg` unsigned) when the journal
        refuses: same (kind, level, round) already signed for another
        block, journal not writable, a level this validator does not sign
        at after a restart, a validator that waits for its operator, or a
        node that stops. And when this node holds no key that the registry
        names for its validator at the level of the message: it signs
        nothing that every node would refuse."""
        assert self.keyring is not None
        if self.signing_stopped or self.signing_withheld:
            return False
        pair = self.keyring.at(self.state, msg.level,
                               self.lifted_for(msg.block_hash).counts(msg.validator, msg.block_hash))
        if pair is None:
            LOG.error("not signing %s at L%d R%d: this node holds no key that the registry names for %s at "
                      "that level", msg.kind.value, msg.level, msg.round, self.keyring.address)
            return False
        if msg.level <= self.no_signing_through_level:
            LOG.warning("not signing %s at L%d R%d: waiting for the level to be "
                        "finalized by others (its signing journal does not let it sign there)",
                        msg.kind.value, msg.level, msg.round)
            return False
        j = self.journal
        if j is not None:
            svr = msg.valid_round if msg.kind != MsgKind.ENDORSE else -1
            if j.conflicts(msg.kind.value, msg.level, msg.round, msg.block_hash,  # type: ignore[attr-defined]
                           svr):
                LOG.error("signing journal: refusing %s at L%d R%d for %s, another "
                          "message was signed there before", msg.kind.value, msg.level,
                          msg.round, msg.block_hash[:12])
                return False
            try:
                j.append(msg.kind.value, msg.level, msg.round, msg.block_hash,  # type: ignore[attr-defined]
                         locked_round=after.locked_round, locked_hash=after.locked_hash,
                         valid_round=after.valid_round, valid_hash=after.valid_hash,
                         signed_valid_round=svr,
                         valid_qc=self._valid_qc_dict(msg.level, after))
            except (OSError, ValueError):
                LOG.exception("signing journal: write failed, not signing")
                return False
        msg.sign(pair)
        return True

    def _vote(self, kind: MsgKind, state: RoundState, after: LevelState) -> Optional[ConsensusMessage]:
        own = self._own_address()
        assert own is not None and state.proposed_block_hash is not None
        msg = ConsensusMessage(
            kind=kind, level=state.level, round=state.round,
            block_hash=state.proposed_block_hash, validator=own,
            valid_round=state.proposal_valid_round if kind == MsgKind.PREENDORSE else -1,
        )
        return msg if self._sign(msg, after) else None

    def _valid_qc_dict(self, level: int, lv: "LevelState") -> Optional[dict]:
        """The pre-endorsement certificate behind a valid round, for the
        journal (review of 3f2b200, P1). None when there is no valid round
        or this engine does not hold its certificate."""
        if lv.valid_round < 0 or lv.valid_hash is None:
            return None
        qc = self.find_preendorse_qc(level, lv.valid_round, lv.valid_hash)
        return qc.to_dict() if qc is not None else None

    def restore_lock(self, level: int, locked_round: int, locked_hash: Optional[str],
                     valid_round: int, valid_hash: Optional[str],
                     valid_qc: Optional[dict] = None, locked_qc: Optional[dict] = None,
                     endorsed: Optional[Mapping[str, int]] = None) -> bool:
        """Restore a level's lock and valid state from the signing journal.

        Review of 3f2b200, P1: the certificate behind the valid round is
        restored too, and the one behind the lock when it is another, each
        after checking it (pre-endorsements for exactly that level, round
        and block, more than two thirds of the current stake, every
        signature valid). Its votes go back into the round's state, so that
        the node can propose that block again with its proof even if no
        other process kept the certificate in memory (proposes_again). A
        certificate that does not check is ignored (the lock stays: losing
        the proof costs liveness, never safety). `endorsed` is the last round
        at which this validator endorsed each block of the level, which rule
        2 reads. Returns True if the certificate of the valid round was
        restored."""
        lv = self.level_state(level)
        lv.endorsed = dict(endorsed or {})
        lv.locked_round, lv.locked_hash = locked_round, locked_hash
        lv.valid_round, lv.valid_hash = valid_round, valid_hash
        if (locked_round, locked_hash) != (valid_round, valid_hash):
            self._restore_certificate(level, locked_round, locked_hash, locked_qc)
        return self._restore_certificate(level, valid_round, valid_hash, valid_qc)

    def _restore_certificate(self, level: int, round_: int, block_hash: Optional[str], given: Optional[dict]) -> bool:
        """Put back the pre-endorsements of a certificate the journal holds
        for that block at (level, round), once it checks. Returns whether it
        did."""
        if given is None or round_ < 0 or block_hash is None:
            return False
        try:
            qc = QuorumCertificate.from_dict(given, self.network_id)
        except ValueError:
            LOG.warning("signing journal: ignoring a malformed certificate at L%d", level)
            return False
        if (qc.kind != MsgKind.PREENDORSE or qc.level != level or qc.round != round_
                or qc.block_hash != block_hash):
            LOG.warning("signing journal: ignoring a certificate for another round or block")
            return False
        ok, reason = qc.verify(self.network_id, self.state, self.lifted_for(block_hash))
        if not ok:
            LOG.warning("signing journal: ignoring a certificate that does not verify: %s", reason)
            return False
        state = self._state(level, round_)
        for addr, sig in qc.signatures.items():
            self._keep(state, ConsensusMessage(kind=MsgKind.PREENDORSE, level=level, round=round_,
                                               block_hash=block_hash, validator=addr, signature=sig,
                                               valid_round=qc.valid_round))
        return True

    # ---------------------------------------------------------------- rules

    def _proof_ok(self, state: RoundState) -> bool:
        """The proposal's valid_round is proven: by the certificate that
        came with it (checked in on_proposal), or by a pre-endorsement
        certificate for the block that this engine has itself seen."""
        vr = state.proposal_valid_round
        if vr < 0 or vr >= state.round:
            return False
        if state.proposal_proof_ok:
            return True
        seen = self.states.get((state.level, vr))
        return seen is not None and self._any_preendorse_qc(seen, state.proposed_block_hash) is not None

    def _may_preendorse(self, state: RoundState) -> bool:
        """Rule 2: pre-endorse the proposal X of the current round if this
        validator is not locked, is locked on X, or the proposal proves a
        pre-endorsement certificate for X more recent than the lock. And in
        every case only if that certificate is more recent than each of its
        endorsements of another block: one locked on X that endorsed Y
        before does not sign for X again under a valid round of before Y."""
        x = state.proposed_block_hash
        lv = self.level_state(state.level)
        others = [endorsed for block_hash, endorsed in lv.endorsed.items() if block_hash != x]
        if others and not (state.proposal_valid_round > max(others) and self._proof_ok(state)):
            return False
        if lv.locked_round < 0 or lv.locked_hash == x:
            return True
        return state.proposal_valid_round > lv.locked_round and self._proof_ok(state)

    def _advance(self, state: RoundState) -> List[ConsensusMessage]:
        """Re-evaluate a round after any new vote, the proposal itself, or a
        change of the node's round. Certificates are only built for a
        definite block, and a round keeps trying until a VALID certificate
        exists, so a stray or hostile vote can delay nothing (Phase C,
        review point A). Phase E: votes are signed only in the current
        round, under the lock rules."""
        outbound: List[ConsensusMessage] = []
        lv = self.level_state(state.level)

        # Rule 4: track the most recent pre-endorsement certificate seen,
        # never above the node's round.
        if state.round > lv.valid_round and (
                self.current_round is None or state.round <= self.current_round):
            polka = (self._build_qc(MsgKind.PREENDORSE, state)
                     if state.proposed_block_hash is not None else None) or self._polka(state)
            if polka is not None:
                lv.valid_round, lv.valid_hash = state.round, polka.block_hash

        if state.proposed_block_hash is None:
            return outbound
        x = state.proposed_block_hash
        current = self._is_current(state.round)

        # Rule 2: pre-endorse.
        if current and self._can_vote(state) and not state.preendorsed and self._may_preendorse(state):
            msg = self._vote(MsgKind.PREENDORSE, state, lv)
            if msg is not None:
                assert msg.validator is not None
                state.preendorsements.setdefault(msg.validator, msg)
                state.preendorsed = True
                outbound.append(msg)
                LOG.debug("emitted PREENDORSE for L%d R%d hash=%s", state.level, state.round, x[:12])

        if state.preendorse_qc is None:
            state.preendorse_qc = self._build_qc(MsgKind.PREENDORSE, state)
            if state.preendorse_qc is not None and state.round > lv.valid_round and (
                    self.current_round is None or state.round <= self.current_round):
                lv.valid_round, lv.valid_hash = state.round, x

        # Rule 3: endorse and lock, once per round, in the current round.
        if state.preendorse_qc is not None and current and self._can_vote(state) and not state.endorsed:
            after = LevelState(locked_round=state.round, locked_hash=x,
                               valid_round=max(lv.valid_round, state.round),
                               valid_hash=x if state.round >= lv.valid_round else lv.valid_hash)
            msg = self._vote(MsgKind.ENDORSE, state, after)
            if msg is not None:
                lv.locked_round, lv.locked_hash = after.locked_round, after.locked_hash
                lv.endorsed[x] = state.round
                lv.valid_round, lv.valid_hash = after.valid_round, after.valid_hash
                state.endorsements.setdefault(msg.validator, msg)
                state.endorsed = True
                outbound.append(msg)
                LOG.debug("emitted ENDORSE for L%d R%d hash=%s", state.level, state.round, x[:12])

        if state.endorse_qc is None:
            state.endorse_qc = self._build_qc(MsgKind.ENDORSE, state)
            if state.endorse_qc is not None:
                LOG.info("ENDORSEMENT QUORUM reached at L%d R%d hash=%s",
                         state.level, state.round, state.endorse_qc.block_hash[:12])
        return outbound

    # ---------------------------------------------------------------- inbound

    def on_proposal(self, level: int, round_: int, block_hash: str, *,
                    valid_round: int = -1,
                    proof: Optional[QuorumCertificate] = None,
                    proposal_msg: Optional[ConsensusMessage] = None) -> List[ConsensusMessage]:
        """Called when this node has validated a proposal for (level, round)
        (received over the network, or its own), and only then: this may
        vote. The node has already checked the block and the proposer; the
        engine checks the signed PROPOSE message when given (and keeps an
        equivocation as evidence)
        and the proof of `valid_round`."""
        if proposal_msg is not None:
            if (proposal_msg.kind != MsgKind.PROPOSE or proposal_msg.level != level
                    or proposal_msg.round != round_ or proposal_msg.block_hash != block_hash
                    or proposal_msg.valid_round != valid_round
                    or not proposal_msg.signed_by(self.network_id, self.state, self.lifted_for(block_hash))):
                LOG.warning("rejected proposal at L%d R%d: PROPOSE message does not match",
                            level, round_)
                return []
        state = self._state(level, round_)
        if (proposal_msg is not None and state.proposal_msg is not None
                and state.proposal_msg.validator == proposal_msg.validator):
            self.record_proposal_equivocation(state.proposal_msg, proposal_msg)
        self.judged(level, round_, block_hash, valid_round)
        if state.proposed_block_hash is None:
            state.proposed_block_hash = block_hash
            state.proposal_msg = proposal_msg
            state.proposal_valid_round = valid_round
            state.proposal_proof_ok = self._check_proof(level, round_, block_hash, valid_round, proof)
        elif state.proposed_block_hash != block_hash:
            LOG.warning(
                "conflicting proposal at L%d R%d: had %s, got %s — ignoring second",
                level, round_, state.proposed_block_hash[:12], block_hash[:12],
            )
            return []
        elif state.proposal_msg is None and proposal_msg is not None:
            state.proposal_msg = proposal_msg
        return self._advance(state)

    def record_proposal_equivocation(self, msg_a: ConsensusMessage,
                                     msg_b: ConsensusMessage) -> bool:
        """Review of e67ed17, P1: keep two conflicting PROPOSE messages of
        one proposer for one (level, round) as evidence. This never touches
        the round state and never votes: the node calls it for a proposal
        it did not validate (the second block of a round, whose first block
        may itself have been invalid). Only `on_proposal`, for a validated
        block, can lead to a vote. True if new evidence was kept."""
        ev = ProposalEquivocation(msg_a.validator, msg_a, msg_b)
        if not ev.verify(self.network_id, self.state)[0]:
            return False
        key = (ev.offender, msg_a.level, msg_a.round)
        if any((e.offender, e.msg_a.level, e.msg_a.round) == key for e in self.proposal_evidence):
            return False
        LOG.error("PROPOSAL EQUIVOCATION: %s at L%d R%d", ev.offender, msg_a.level, msg_a.round)
        self.proposal_evidence.append(ev)
        del self.proposal_evidence[:-MAX_PROPOSAL_EVIDENCE]
        return True

    def _check_proof(self, level: int, round_: int, block_hash: str, valid_round: int,
                     proof: Optional[QuorumCertificate]) -> bool:
        if valid_round < 0 or proof is None:
            return False
        if (proof.kind != MsgKind.PREENDORSE or proof.level != level
                or proof.round != valid_round or valid_round >= round_
                or proof.block_hash != block_hash):
            return False
        return proof.verify(self.network_id, self.state, self.lifted_for(block_hash))[0]

    def enter_round(self, level: int, round_: int) -> List[ConsensusMessage]:
        """The node moved to `round_` at `level`: re-evaluate that round,
        whose proposal and votes may already have arrived."""
        self.current_round = round_
        self.prune_rounds()
        state = self.states.get((level, round_))
        return self._advance(state) if state is not None else []

    def make_proposal(self, level: int, round_: int, block_hash: str,
                      valid_round: int) -> Optional[ConsensusMessage]:
        """Sign this node's PROPOSE message for (level, round), through the
        signing journal. None if the journal refuses (for instance a
        restarted proposer that already proposed another block there)."""
        own = self._own_address()
        if own is None:
            return None
        msg = ConsensusMessage(kind=MsgKind.PROPOSE, level=level, round=round_,
                               block_hash=block_hash, validator=own, valid_round=valid_round)
        return msg if self._sign(msg, self.level_state(level)) else None

    def in_window(self, level: int, round_: int) -> bool:
        """True if (level, round) is close enough to the node's position to
        be worth keeping state for."""
        if level < self.min_level or level > self.min_level + MAX_LEVELS_AHEAD:
            return False
        if self.current_round is not None and abs(round_ - self.current_round) > MAX_ROUND_DISTANCE:
            return False
        if (level, round_) not in self.states and len(self.states) >= MAX_ROUND_STATES:
            return False
        return True

    def wants(self, msg: ConsensusMessage) -> bool:
        """True if `msg`, a vote received from a peer, can still tell this
        engine something: a PREENDORSE or an ENDORSE of a validator of the
        set, for a level and a round inside the window, which is one this
        engine keeps (_useful): the first vote of that validator for that
        (kind, level, round), another one, or after two others the one for
        the proposal; or, at the level in progress, it is the first one for
        another block, the second half of an equivocation (_contradicts).
        And none of a validator while no signature of it counts for that
        block (_heard): a peer that is behind this node, and has not the
        block of its declaration yet, brings such votes and is honest.

        The node asks before it checks the signature of a vote and before
        it relays it. Nothing here vouches for the vote: the answer only
        says whether checking it is worth anything. A vote the engine does
        not want changes nothing in it, so it is dropped unchecked."""
        if msg.kind not in (MsgKind.PREENDORSE, MsgKind.ENDORSE):
            return False
        if not self._is_validator(msg.validator) or not self.in_window(msg.level, msg.round):
            return False
        if not self._heard(msg.validator, msg.level, msg.block_hash):
            return False
        state = self.states.get((msg.level, msg.round))
        if state is None:
            return True
        return self._useful(state, msg) or self._contradicts(state, msg)

    def wants_from_afar(self, msg: ConsensusMessage, now: float, every: float, farthest: int) -> bool:
        """True if `msg`, a vote of the level in progress for a round beyond the
        window, can still tell this engine how far a validator is: its round
        is above the one kept of that validator, and not above `farthest`,
        the last round the validators can have reached; and no such vote of
        that validator was taken in the last `every` seconds; and a signature
        of it counts (_heard). The node asks before it checks the signature,
        as it asks `wants`."""
        if msg.kind not in (MsgKind.PREENDORSE, MsgKind.ENDORSE) or self.current_round is None:
            return False
        if msg.level != int(self.state["level"]) + 1 or not self._is_validator(msg.validator):
            return False
        if not self._heard(msg.validator, msg.level, msg.block_hash):
            return False
        if not self.current_round + MAX_ROUND_DISTANCE < msg.round <= farthest:
            return False
        kept = self.from_afar.get((msg.level, msg.validator))
        return kept is None or (msg.round > kept[0] and now - kept[1] >= every)

    def take_from_afar(self, msg: ConsensusMessage, now: float) -> None:
        """Keep the round of a vote that `wants_from_afar` says is wanted, and
        whose signature the node verified."""
        self.from_afar[(msg.level, msg.validator)] = (msg.round, now)

    def on_message(self, msg: ConsensusMessage) -> List[ConsensusMessage]:
        """Process an incoming consensus message. Returns outbound messages
        to broadcast (typically: an endorsement once preendorse quorum is met)."""
        if not self.in_window(msg.level, msg.round):
            LOG.debug("dropped out-of-window consensus message L%d R%d from %s",
                      msg.level, msg.round, msg.validator)
            return []
        if not msg.signed_by(self.network_id, self.state, self.lifted_for(msg.block_hash)):
            LOG.warning("rejected unsigned/invalid consensus message from %s", msg.validator)
            return []
        if not self._is_validator(msg.validator):
            LOG.warning("rejected message from non-validator %s", msg.validator)
            return []

        if msg.kind == MsgKind.PROPOSE:
            # A bare PROPOSE carries no block: the node only hands proposals
            # to the engine after validating the block (on_proposal).
            return []

        state = self._state(msg.level, msg.round)
        self._record_vote(state, msg)
        out = self._advance(state)
        # A certificate in this round may complete a proof for a later
        # proposal in the current round (rule 2) or move the valid round.
        if self.current_round is not None and msg.round < self.current_round:
            cur = self.states.get((msg.level, self.current_round))
            if cur is not None:
                out += self._advance(cur)
        return out

    # ---------------------------------------------------------------- queries

    def get_endorse_qc(self, level: int, round_: int) -> Optional[QuorumCertificate]:
        state = self.states.get((level, round_))
        return state.endorse_qc if state else None

    def get_preendorse_qc(self, level: int, round_: int) -> Optional[QuorumCertificate]:
        state = self.states.get((level, round_))
        return state.preendorse_qc if state else None

    def find_preendorse_qc(self, level: int, round_: int,
                           block_hash: str) -> Optional[QuorumCertificate]:
        """Pre-endorsement certificate for `block_hash` at (level, round),
        whether or not it was that round's proposal (a proposer's proof)."""
        state = self.states.get((level, round_))
        return self._any_preendorse_qc(state, block_hash) if state else None

    def proposes_again(self, level: int, round_: int, holds: Callable[[str], bool]) -> Optional[QuorumCertificate]:
        """Rule 5: the certificate of pre-endorsements under which the
        proposer of a round proposes a block again, or None when it proposes
        a new one. The block is that of its valid round, or else that of its
        lock: the first that `holds` says is at hand, with its certificate,
        of a round below that one. A validator votes for no block but the one
        of its lock without a later certificate (rule 2): the block of the
        lock is what a proposer that lacks the other can propose and vote
        for."""
        lv = self.level_state(level)
        for known, block_hash in ((lv.valid_round, lv.valid_hash), (lv.locked_round, lv.locked_hash)):
            if block_hash is not None and 0 <= known < round_ and holds(block_hash):
                qc = self.find_preendorse_qc(level, known, block_hash)
                if qc is not None:
                    return qc
        return None

    def find_endorse_qc(self, level: int, block_hash: str) -> Optional[QuorumCertificate]:
        """Endorsement certificate for `block_hash` at `level`, at the lowest
        round where one exists (rule 6: finalize at any round)."""
        for (lvl, _r), state in sorted(self.states.items()):
            if lvl != level:
                continue
            qc = (state.endorse_qc if state.endorse_qc is not None
                  and state.endorse_qc.block_hash == block_hash
                  else self._qc_for(MsgKind.ENDORSE, state, block_hash))
            if qc is not None:
                return qc
        return None

    def round_to_skip_to(self, level: int) -> Optional[int]:
        """Highest round above the current one such that validators holding
        more than one third of the stake have already voted in it or in a
        later one (Tendermint's round skip), the rounds beyond the window
        included (from_afar): after an outage the validators that went on
        are not all in the same round. At least one honest validator is
        there, so the node can move to that round without waiting for its
        own timeouts, and a byzantine minority cannot make it jump. Only the
        number of the round changes: the lock and the valid round stay."""
        if self.current_round is None:
            return None
        seen = [(validator, r) for (lvl, r), state in self.states.items() if lvl == level
                for validator in (*state.preendorsements, *state.endorsements)]
        seen += [(validator, r) for (lvl, validator), (r, _) in self.from_afar.items() if lvl == level]
        highest: Dict[str, int] = {}
        for validator, r in seen:
            if r > self.current_round:
                highest[validator] = max(r, highest.get(validator, r))
        weight, total = 0, self._total_stake()
        for validator, r in sorted(highest.items(), key=lambda entry: -entry[1]):
            weight += self._stake_of(validator)
            if weight * 3 > total:
                return r
        return None

    def kept_rounds(self, level: int) -> Set[int]:
        """Rounds of `level` whose state must outlive the round window: the
        lock and the valid round. The certificate of each is what lets this
        node propose its block again with its proof (rule 5), and what
        proves a later re-proposal of that block (rule 2)."""
        lv = self.levels.get(level)
        if lv is None:
            return set()
        return {r for r in (lv.locked_round, lv.valid_round) if r >= 0}

    def prune_rounds(self) -> None:
        """Review of 0695a80, P2: drop the state of rounds that left the
        window around the node's round, at every level still kept, except
        the lock and the valid round of each level. in_window already
        refuses every message for those rounds, so nothing they hold can
        grow any more; a block finalized in such a round reaches the node
        with its certificate and is checked in full. Without this, the
        state of a level that does not finalize for many rounds filled
        MAX_ROUND_STATES and in_window then refused every new round: the
        level could never finalize again, even on a stable network."""
        if self.current_round is None:
            return
        cur = self.current_round
        kept: Dict[int, Set[int]] = {}
        for key in list(self.states):
            lvl, r = key
            if abs(r - cur) <= MAX_ROUND_DISTANCE:
                continue
            if lvl not in kept:
                kept[lvl] = self.kept_rounds(lvl)
            if r not in kept[lvl]:
                del self.states[key]

    def prune_below(self, level: int) -> None:
        """Drop state for levels strictly below `level` (free memory)."""
        to_drop = [k for k in self.states if k[0] < level]
        for k in to_drop:
            del self.states[k]
        for lvl in [lvl for lvl in self.levels if lvl < level]:
            del self.levels[lvl]
        # Review of 84cbbcc: the deduplication keys of vote evidence below
        # `level` are no longer needed (messages below min_level are dropped
        # before reaching the engine).
        self._evidence_keys = {k for k in self._evidence_keys if k[2] >= level}
        self._verified_on = {k: v for k, v in self._verified_on.items() if k[1] >= level}
        self.from_afar = {k: v for k, v in self.from_afar.items() if k[0] >= level}
        self.min_level = max(self.min_level, level)
        self.lifted.clear()                     # of blocks of the level that is over


# ---------------------------------------------------------------------------
# Slashing evidence
# ---------------------------------------------------------------------------

@dataclass
class SlashingEvidence:
    """Cryptographic proof that a validator equivocated.

    Two messages of the same (kind, level, round) from the same validator
    over distinct block_hashes constitute a slashable offense.
    """

    offender: str
    msg_a: ConsensusMessage
    msg_b: ConsensusMessage

    def verify(self, network_id: bytes, state: Mapping[str, Any]) -> Tuple[bool, str]:
        """Whether the two votes are what a report in the block after
        `state` quotes (section 9.17), each signed with the key of its
        validator that counts at its level (kern.transition.past_key)."""
        if self.msg_a.validator != self.offender or self.msg_b.validator != self.offender:
            return False, "messages do not come from the named offender"
        if self.msg_a.kind != self.msg_b.kind:
            return False, "messages are of different kinds"
        if (self.msg_a.level, self.msg_a.round) != (self.msg_b.level, self.msg_b.round):
            return False, "messages are not at the same (level, round)"
        if self.msg_a.block_hash == self.msg_b.block_hash:
            return False, "messages are not in conflict"
        for msg in (self.msg_a, self.msg_b):
            key = None if msg.signature is None else transition.past_key(
                state, msg.validator, msg.level, msg.signature, int(state["level"]) + 1)
            if key is None or not schemas.verify_message(network_id, msg.to_dict(), key):
                return False, "one or both signatures invalid"
        return True, "valid equivocation evidence"
