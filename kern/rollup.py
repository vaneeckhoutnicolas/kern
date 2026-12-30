# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.rollup
===========

Optimistic Smart Rollup framework for Kern.

This module provides:

1. A `Rollup` data model — a separately-tracked EVM-compatible execution
   layer whose state commitments are posted to Kern.
2. A `Batch` type — a sequence of L2 transactions plus a state-root
   commitment, signed by the sequencer and posted to L1.
3. A fraud-proof framework — challengers can submit `FraudProof` objects
   that point to a specific batch and provide evidence that its committed
   state root does not result from honest execution.
4. A `Bridge` Skald contract template — implements deposit/withdraw
   semantics with declared invariants.
5. The challenge window — a configurable period (default 7 days) during
   which a posted batch can be challenged before its withdrawals become
   spendable on L1.

The reference implementation here is the *data model and control plane*.
The actual EVM execution layer would be a separate process (e.g., a
Reth/Geth-derived node) that consumes L2 transactions and produces the
state roots that the sequencer posts. This module provides the L1-side
view of that L2 — what Kern itself sees, validates, and settles.

Key design points
-----------------

- **Single sequencer per rollup, governance-rotatable.** Each rollup
  has a designated sequencer at any given time. The sequencer's role
  is to order L2 transactions and post batches. Sequencer rotation is
  a governance-amendable operation on the rollup's L1 contract.

- **Permissionless challengers.** Anyone can submit a fraud proof
  against any posted batch within the challenge window. A successful
  challenge slashes the sequencer's bond and reverts the disputed
  batch (and all batches built on top of it).

- **Optimistic by default.** A batch posted at time T becomes final
  at time T + challenge_window. Withdrawals through the bridge are
  only credited to L1 once the batch carrying them is final.

- **State roots, not full state.** Kern stores only the L2 state root,
  the batch metadata, and the L2 transaction hash list. Full L2 state
  reconstruction is the rollup operator's responsibility.

Structure version 1
-------------------

A batch is an object of structure version 1 (docs/api-stability.md,
section 9.20): eight fields that its sequencer signs, in the context
`kern.batch`, and the signature. Its hash, and the hash of the program it
executed, are H with the network identifier, as kern.schemas computes
them. A batch carries no key: the key that verifies it is the one the key
registry holds for its sequencer (section 9.14), which whoever posts the
batch reads and gives. What a rollup notes about a batch, the level at
which it was posted and where it stands, is kept beside the batch
(`PostedBatch`), and is neither hashed nor signed. A rollup lives on one
network, the one its state is given.
"""

from __future__ import annotations

from dataclasses import dataclass, field, fields
from enum import Enum
from typing import Any, Dict, List, Mapping, Optional, Tuple

from . import keys, schemas


# ---------------------------------------------------------------------------
# Rollup descriptor
# ---------------------------------------------------------------------------

@dataclass
class Rollup:
    """Static descriptor of a registered rollup. Its sequencer is an
    address: the key that verifies its batches is in the key registry."""

    rollup_id: str                       # a `rollup` of section 9.2 (e.g. "kern-evm-1")
    bridge_address: str                  # kn1... address of the bridge contract on L1
    sequencer_address: str               # kn1... address authorized to post batches
    sequencer_bond: int                  # mukrn locked as fraud-proof collateral
    challenge_window_seconds: int = 7 * 24 * 3600  # 7 days
    genesis_state_root: str = "0" * (2 * keys.HASH_BYTES)   # a `hash`: the state before the first batch
    # Versioning: which L2 protocol version this rollup runs (EVM-Shanghai,
    # EVM-Cancun, custom-WASM, etc.). Future amendments may upgrade this.
    l2_protocol: str = "evm-shanghai"

    def to_dict(self) -> dict:
        return {
            "rollup_id": self.rollup_id,
            "bridge_address": self.bridge_address,
            "sequencer_address": self.sequencer_address,
            "sequencer_bond": self.sequencer_bond,
            "challenge_window_seconds": self.challenge_window_seconds,
            "genesis_state_root": self.genesis_state_root,
            "l2_protocol": self.l2_protocol,
        }

    @classmethod
    def from_dict(cls, d: dict) -> "Rollup":
        return cls(**d)


# ---------------------------------------------------------------------------
# Batches
# ---------------------------------------------------------------------------

class BatchStatus(str, Enum):
    PENDING = "pending"      # posted, within challenge window
    FINAL = "final"          # challenge window elapsed without successful challenge
    CHALLENGED = "challenged" # under active challenge
    REVERTED = "reverted"    # successfully challenged, removed from rollup history


@dataclass
class Batch:
    """A batch of L2 transactions, with the resulting state-root
    commitment: the nine fields of a rollup batch of structure version 1,
    in the order of section 9.20. `signature` is the text of the signature
    of the sequencer, which a batch has once it is signed."""

    rollup_id: str
    batch_index: int                          # 0, 1, 2, ...
    parent_state_root: str                    # state root before this batch
    state_root: str                           # state root after applying this batch
    tx_hashes: List[str]                      # hashes of the L2 transactions, in order
    tx_data_hash: str                         # H("kern.rollup.program", ...) of the program executed
    timestamp: int                            # the moment the sequencer gives the batch
    sequencer: str                            # kn1...
    signature: Optional[str] = None

    def to_dict(self) -> dict:
        """The batch as an object of section 9.20, without `signature` until
        it is signed: a field without a value is absent."""
        written = {item.name: getattr(self, item.name) for item in fields(self)}
        if isinstance(self.tx_hashes, (list, tuple)):
            written["tx_hashes"] = list(self.tx_hashes)
        if self.signature is None:
            del written["signature"]
        return written

    @classmethod
    def from_dict(cls, batch: Mapping[str, Any]) -> "Batch":
        """A batch from an object that holds its fields and no other.
        Whether it is an object of section 9.20 is for kern.schemas to
        say."""
        given: Dict[str, Any] = dict(batch)
        if isinstance(given.get("tx_hashes"), list):
            given["tx_hashes"] = list(given["tx_hashes"])
        return cls(**given)

    def sign(self, keypair: keys.Keypair) -> None:
        """Sign the batch with `keypair`, in the context `kern.batch`, on the
        network of the key. The key that verifies it is the one the registry
        holds for the sequencer at the level where the batch is posted
        (section 9.14); after a rotation, that key is not the one the
        address was made from. `RollupState.post_batch` verifies with it."""
        self.signature = schemas.sign_batch(keypair, self.to_dict())

    def verify_signature(self, network_id: bytes, public_key: Optional[bytes]) -> bool:
        """Whether the batch is signed by `public_key` on the network
        `network_id`, in the context `kern.batch`: both parts of the
        signature must hold. The key is the one the registry holds for the
        sequencer, which a batch never carries. Never raises: no key, no
        signature, or a signature text that is not one, verify nothing."""
        if public_key is None or self.signature is None:
            return False
        try:
            return schemas.verify_batch(network_id, self.to_dict(), public_key)
        except ValueError:
            return False

    def hash(self, network_id: bytes) -> bytes:
        """H("kern.batch", ...) of the batch without its signature, on the
        network `network_id` (section 9.20)."""
        return schemas.batch_hash(network_id, self.to_dict())

    def hash_hex(self, network_id: bytes) -> str:
        return self.hash(network_id).hex()


@dataclass
class PostedBatch:
    """What a rollup keeps about a batch it took: the batch, the level of
    the chain at which it was posted, and where it stands. Only the batch
    is hashed and signed."""

    batch: Batch
    posted_at_level: int
    status: BatchStatus = BatchStatus.PENDING


# ---------------------------------------------------------------------------
# Fraud proofs
# ---------------------------------------------------------------------------

@dataclass
class FraudProof:
    """Evidence that a posted batch's state root is incorrect.

    A fraud proof identifies a specific batch and provides a witness that
    re-executing its transactions from `parent_state_root` does not yield
    the claimed `state_root`.

    The witness format depends on the L2 protocol. For EVM rollups, it is
    typically an interactive bisection over execution steps (à la
    Arbitrum / Optimism) — the challenger and the rollup operator narrow
    down to a single VM step that can be verified on L1.

    Phase B (audit 2, point 6): a fraud proof is no longer recognised by
    its shape. Opening a challenge starts an interactive bisection
    (kern.evm.bisection) between the sequencer's trace and the
    challenger's; the dispute is decided ONLY by `RollupState.resolve_challenge`,
    which re-executes the single disputed step with
    `single_step_verify`. There is no public path that reverts a batch
    without an executed step.

    Commitment convention for the reference EVM rollup: a batch's
    `parent_state_root` and `state_root` are the mini-EVM state
    commitments (VmState.commitment_hex, on the network of the rollup)
    before and after executing the batch program, and `tx_data_hash` is
    `program_hash(network_id, code)`.

    `witness_data` must carry {"n_steps": int >= 1}, the length of the
    execution trace both parties bisect over.
    """
    rollup_id: str
    batch_index: int
    challenger: str                            # kn1...
    expected_state_root: str                   # what the correct execution would produce
    claimed_state_root: str                    # what the batch claimed
    witness_data: dict                         # protocol-specific evidence

    def verify_shape(self) -> Tuple[bool, str]:
        """Admission checks only. Passing them OPENS a dispute; it never
        decides one."""
        if self.expected_state_root == self.claimed_state_root:
            return False, "expected and claimed state roots agree — not a fraud"
        n = self.witness_data.get("n_steps") if isinstance(self.witness_data, dict) else None
        if not isinstance(n, int) or isinstance(n, bool) or n < 1:
            return False, "witness must declare n_steps (int >= 1) for the bisection"
        return True, "ok"


def program_hash(network_id: bytes, code: bytes) -> str:
    """Binding between a batch and the program executed for it:
    batch.tx_data_hash must equal program_hash(network_id, code), the text
    of H("kern.rollup.program", ...) of the bytes that are run, on the
    network of the rollup (section 9.20)."""
    return schemas.program_hash(network_id, code).hex()


# ---------------------------------------------------------------------------
# Rollup state machine
# ---------------------------------------------------------------------------

@dataclass
class RollupState:
    """L1-side state of one rollup, on the network `network_id`: the
    network of every hash and every signature it checks."""

    rollup: Rollup
    network_id: bytes
    batches: List[PostedBatch] = field(default_factory=list)
    # Active challenge per batch index (only one challenge in flight per batch).
    active_challenges: Dict[int, FraudProof] = field(default_factory=dict)
    # Pending withdrawals: each withdrawal references the batch that authorized
    # it; once that batch is final, the withdrawal can be claimed on L1.
    pending_withdrawals: Dict[int, List[dict]] = field(default_factory=dict)
    # Phase B: the bisection in progress for each active challenge.
    bisections: Dict[int, Any] = field(default_factory=dict)

    # ------------------------------------------------------------ posting

    def post_batch(self, batch: Batch, current_level: int, now: int,
                   sequencer_key: Optional[bytes]) -> Tuple[bool, str]:
        """Accept a new batch from the sequencer.

        The batch is an object of section 9.20, or nothing of it is read.
        `sequencer_key` is the key the key registry holds for the sequencer
        of the rollup, at the level the caller reads it (section 9.14): the
        signature is verified with that key, on the network of the rollup,
        and with no other. What the rollup notes, the level and the status,
        is kept beside the batch."""
        try:
            schemas.check("rollup batch", batch.to_dict(), self.network_id)
        except schemas.Refused as refusal:
            return False, f"not a rollup batch: {refusal}"
        if batch.rollup_id != self.rollup.rollup_id:
            return False, "rollup_id mismatch"
        if batch.sequencer != self.rollup.sequencer_address:
            return False, "batch not signed by current sequencer"
        if not batch.verify_signature(self.network_id, sequencer_key):
            return False, "invalid sequencer signature"
        if batch.batch_index != self.next_batch_index():
            return False, f"out-of-order batch: expected {self.next_batch_index()}"
        if batch.parent_state_root != self.current_state_root():
            return False, "parent_state_root does not match current head"
        if batch.timestamp > now + 300 or batch.timestamp < now - 300:
            return False, "batch timestamp outside acceptable window"

        self.batches.append(PostedBatch(batch=batch, posted_at_level=current_level))
        return True, "ok"

    def next_batch_index(self) -> int:
        # Skip reverted batches when computing next index.
        for i in range(len(self.batches) - 1, -1, -1):
            if self.batches[i].status != BatchStatus.REVERTED:
                return self.batches[i].batch.batch_index + 1
        return 0

    def current_state_root(self) -> str:
        for b in reversed(self.batches):
            if b.status != BatchStatus.REVERTED:
                return b.batch.state_root
        return self.rollup.genesis_state_root

    # ------------------------------------------------------------ challenges

    def _position(self, batch_index: int) -> Optional[int]:
        """Where the batch of number `batch_index` stands among the batches
        posted: the one of that number that is not reverted, since a
        reverted batch gives its number to the next batch posted. A number
        below 0 names no batch."""
        if isinstance(batch_index, int) and batch_index < 0:
            return None
        for position, posted in enumerate(self.batches):
            if posted.status != BatchStatus.REVERTED and posted.batch.batch_index == batch_index:
                return position
        return None

    def open_challenge(self, proof: FraudProof, now: int) -> Tuple[bool, str]:
        """Open a challenge on the batch the proof names by its number."""
        if proof.rollup_id != self.rollup.rollup_id:
            return False, "rollup_id mismatch"
        position = self._position(proof.batch_index)
        if position is None:
            return False, "no such batch"
        posted = self.batches[position]
        batch = posted.batch
        if posted.status not in (BatchStatus.PENDING,):
            return False, f"batch is not challengeable (status={posted.status.value})"
        if now > batch.timestamp + self.rollup.challenge_window_seconds:
            return False, "challenge window expired"
        ok, reason = proof.verify_shape()
        if not ok:
            return False, f"proof rejected: {reason}"
        if proof.claimed_state_root != batch.state_root:
            return False, "claimed state root in proof does not match batch"
        from .evm.bisection import BisectionState
        self.active_challenges[proof.batch_index] = proof
        self.bisections[proof.batch_index] = BisectionState(
            n_steps=proof.witness_data["n_steps"],
            initial_commitment=batch.parent_state_root,
            final_commitment_seq=batch.state_root,
            final_commitment_chal=proof.expected_state_root,
        )
        posted.status = BatchStatus.CHALLENGED
        return True, "ok"

    def challenge_round(self, batch_index: int, seq_commitment_at_mid: str,
                        chal_commitment_at_mid: str) -> Tuple[bool, str]:
        """One bisection round: both parties reveal their commitment at
        the current midpoint (see kern.evm.bisection.bisection_round)."""
        from .evm.bisection import bisection_round
        bis = self.bisections.get(batch_index)
        if bis is None:
            return False, "no active challenge"
        if bis.is_ready_for_single_step:
            return False, "bisection finished; resolve with resolve_challenge"
        bisection_round(bis, seq_commitment_at_mid, chal_commitment_at_mid)
        return True, "ok"

    def resolve_challenge(self, batch_index: int, code: bytes,
                          pre_state: Any) -> Tuple[bool, str]:
        """Decide a challenge by executing the single disputed step.

        Preconditions: the bisection has narrowed the dispute to one step;
        `code` is the batch program (program_hash(network_id, code) ==
        tx_data_hash); `pre_state` is the VM state both parties agreed on at
        step `lo` (its commitment on the network of the rollup must equal
        that agreed commitment). A `pre_state`
        that is not a state of the Mini-EVM (its sizes, the type and the
        range of every field) is turned away before it is hashed, and so
        is a program beyond the limit of the machine: the challenge stays
        open for the state both parties agreed on.

        single_step_verify then executes one instruction. If the result
        matches the sequencer's commitment at step `hi`, the sequencer
        wins and the batch returns to PENDING. Otherwise the sequencer's
        claim is refuted: this batch and every batch built on it are
        REVERTED. Returns (ok, "challenger" | "sequencer") or (False, reason).

        Phase B (audit 2, point 6): this is the only way a challenge ends.
        The former resolve_challenge_for_challenger reverted a batch on the
        word of "an external verifier" without executing anything."""
        from .evm.bisection import single_step_verify
        from .evm.vm import MAX_CODE_BYTES, not_a_state
        bis = self.bisections.get(batch_index)
        if bis is None or batch_index not in self.active_challenges:
            return False, "no active challenge"
        if not bis.is_ready_for_single_step:
            return False, "bisection not finished"
        position = self._position(batch_index)
        if position is None:
            return False, "no active challenge"
        posted = self.batches[position]
        batch = posted.batch
        if isinstance(code, (bytes, bytearray)) and len(code) > MAX_CODE_BYTES:
            return False, "code is beyond the limit of the Mini-EVM"  # its length only: nothing is hashed yet
        if not isinstance(code, (bytes, bytearray)) or program_hash(self.network_id, bytes(code)) != batch.tx_data_hash:
            return False, "code does not match the batch's tx_data_hash"
        agreed = bis.revealed_seq.get(bis.lo)
        if agreed is None or agreed != bis.revealed_chal.get(bis.lo):
            return False, "no agreed commitment at the start of the disputed step"
        reason = not_a_state(pre_state)  # its sizes first, then every field: nothing is hashed yet
        if reason:
            return False, f"pre_state is not a state of the Mini-EVM: {reason}"
        if pre_state.commitment_hex(self.network_id) != agreed:
            return False, "pre_state does not match the agreed commitment"
        result = single_step_verify(
            network_id=self.network_id,
            code=bytes(code),
            pre_state=pre_state,
            claimed_post_commitment_seq=bis.revealed_seq[bis.hi],
            claimed_post_commitment_chal=bis.revealed_chal[bis.hi],
            disputed_step=bis.hi,
        )
        if result.challenger_wins:
            self._revert_from(batch_index)
            return True, "challenger"
        posted.status = BatchStatus.PENDING
        del self.active_challenges[batch_index]
        del self.bisections[batch_index]
        return True, "sequencer"

    def _revert_from(self, batch_index: int) -> None:
        """Revert the batch of number `batch_index` that is not reverted, and
        every batch on top of it. Private: only resolve_challenge calls it,
        after an executed step refuted the sequencer."""
        position = self._position(batch_index)
        for b in self.batches[position:] if position is not None else []:
            if b.status != BatchStatus.REVERTED:
                b.status = BatchStatus.REVERTED
                self.pending_withdrawals.pop(b.batch.batch_index, None)
        self.active_challenges.pop(batch_index, None)
        self.bisections.pop(batch_index, None)

    # ------------------------------------------------------------ finality

    def finalize_pending(self, now: int) -> List[int]:
        """Mark as final all pending batches whose challenge window has
        elapsed without a successful challenge. Returns the indices of
        newly-finalized batches."""
        finalized: List[int] = []
        for b in self.batches:
            if b.status == BatchStatus.PENDING and now > b.batch.timestamp + self.rollup.challenge_window_seconds:
                b.status = BatchStatus.FINAL
                finalized.append(b.batch.batch_index)
        return finalized

    # ------------------------------------------------------------ withdrawals

    def queue_withdrawal(self, batch_index: int, recipient: str, amount: int) -> None:
        """Called when an L2 batch includes a withdrawal-to-L1 operation."""
        self.pending_withdrawals.setdefault(batch_index, []).append({
            "recipient": recipient,
            "amount": amount,
        })

    def claimable_withdrawals(self) -> List[dict]:
        """Return all withdrawals associated with finalized batches."""
        out: List[dict] = []
        for b in self.batches:
            if b.status == BatchStatus.FINAL:
                out.extend(self.pending_withdrawals.get(b.batch.batch_index, []))
        return out


# ---------------------------------------------------------------------------
# Bridge Skald contract template
# ---------------------------------------------------------------------------

BRIDGE_SKALD = """
// bridge.skald — L1-side bridge contract for an EVM rollup.
//
// Manages the locked-on-L1 collateral that backs the rollup's L2 supply.
// Deposits credit the rollup's account. Withdrawals are honored only
// for batches that have been marked final by the rollup state machine.

contract Bridge {
    storage {
        rollup_id: string,
        sequencer: address,
        total_deposited: int,
        total_withdrawn: int,
        challenge_window: int,
    }

    // Invariant: the bridge cannot pay out more than was deposited.
    invariant solvent {
        total_deposited >= total_withdrawn
    }

    // Anyone can deposit value into the rollup; it will be credited on L2
    // by the sequencer at the next batch.
    entry deposit() {
        require amount > 0 with "must attach value";
        total_deposited = total_deposited + amount;
    }

    // Withdrawal is invoked by the rollup state machine on behalf of a user
    // once their L2 withdrawal batch has finalized.
    // `n` is the amount to release; the actual outbound transfer is emitted
    // as a side effect by the runtime.
    entry release(n: int) {
        require sender == sequencer with "only sequencer can release";
        require n > 0 with "amount must be positive";
        require total_deposited - total_withdrawn >= n with "insufficient collateral";
        total_withdrawn = total_withdrawn + n;
    }

    view solvency_margin() -> int {
        total_deposited - total_withdrawn
    }
}
"""


def get_bridge_skald_source() -> str:
    """Return the source code of the standard bridge contract."""
    return BRIDGE_SKALD
