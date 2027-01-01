# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.ledger
-----------

The chain a node holds on structure version 1 (docs/api-stability.md,
section 9): its genesis, the state its head left, and what the node does
with a block or a transaction that comes to it. Every rule is the one of
kern.transition; what is here is what a node does around those rules.

    read_genesis(data)              the genesis of a file, read as a text received from outside
    Ledger(genesis)                 the chain of a genesis, from the block of level 0
    Ledger.judge, Ledger.append     a final block: its form, `final_block_rule`, the clock, then `apply`
    Ledger.proposal_rule            a proposed block: its form, `header_rule`, `cadence_of`, the clock, then `apply`
    Ledger.build                    the block of the next level, built one transaction at a time
    verdict, door                   what a block built on a state can do with a transaction, and what a
                                    mempool takes
    Waiting                         a transaction that waits in a mempool, by its four facts and its kind
    wall_clock                      the clock of the machine, in whole seconds since 1 January 1970

The block of level 0 is computed from the genesis, and nobody signs it
(kern.state.first_header). Every block above it is final: the block and
the certificate of endorsements that makes it so (section 9.7). A block
is applied once by a node: the state that the validation of its proposal
gives is kept under the hash of the block, and it is that state the node
takes when the block becomes final. A node keeps KEPT_STATES of them at
most; the oldest is forgotten first, and a block whose state was
forgotten is applied again when it becomes final.

The clock is given. A node dates the blocks it proposes and judges the
blocks it receives with a clock that reads whole seconds since 1 January
1970, as a `timestamp` is written (section 9.7): `wall_clock` reads the
machine, and a test gives its own. Nothing here reads the machine.

It holds no key and signs nothing: the header of a block that is built is
the proposer's to sign (section 9.7), and the node holds its keys.
"""

from __future__ import annotations

import os
import time
from collections import OrderedDict
from dataclasses import dataclass
from functools import partial
from typing import Any, Callable, Iterable, Mapping, Optional, Union

from . import continuity, emergency, keys, schemas, transition
from . import state as kern_state

Clock = Callable[[], int]


def wall_clock() -> int:
    """The clock of the machine, in whole seconds since 1 January 1970: the
    clock a node judges blocks with when nothing else is given."""
    return int(time.time())


# ---------------------------------------------------------------------------
# Section 9.15: the genesis
# ---------------------------------------------------------------------------

class GenesisRefused(ValueError):
    """A file that holds no genesis a node starts from, and why."""


# The network a genesis is read on before it is read: kern.state reads a
# genesis on the network it names, whatever network is given here.
_UNNAMED_NETWORK = bytes(keys.NETWORK_ID_BYTES)


def read_genesis(data: bytes) -> dict:
    """The genesis a file holds (section 9.15), read as a text received
    from outside: its nesting first, then its canonical encoding, then its
    schema on the network it names (kern.state.receive). Then its keys: a
    key of the registry that no signature could be verified with is
    refused (note, section 4.5, rule 4), as a node looks for them before
    it starts. Raises GenesisRefused, which says why."""
    try:
        genesis = kern_state.receive("genesis", data, _UNNAMED_NETWORK)
    except schemas.Refused as refusal:
        raise GenesisRefused(f"not a genesis of structure version 1: {refusal}") from None
    unusable = kern_state.unusable_keys(genesis["state"])
    if unusable:
        raise GenesisRefused("a key no signature could be verified with, at " + ", ".join(unusable))
    return genesis


# ---------------------------------------------------------------------------
# The chain
# ---------------------------------------------------------------------------

# How many states a node keeps at once, each under the hash of the block
# that leads to it: the blocks it validated at the level in progress, of the
# rounds it went through. A choice of the node, not a rule.
KEPT_STATES = 8

# What a block dated too far ahead of the clock of the node is answered:
# not a rule, since the block is not invalid (section 9.7). The node takes
# it once its clock has caught up.
AHEAD = "ahead_of_the_clock"


def drawn_salt() -> str:
    """The `draw_salt` of a block that is being built: 16 bytes of the
    generator of the system, for that block and for no other, never derived
    from anything. Until it is drawn, nobody knows the hash of the block,
    nor the bit the block writes in the seeds of the draws
    (docs/api-stability.md, sections 9.6 and 9.7)."""
    return os.urandom(schemas.DRAW_SALT_BYTES).hex()


class Ledger:
    """The chain of a genesis, as a node holds it: the header of its head,
    the state that head left, and the states it keeps for blocks it has
    validated and not yet appended.

    `head` is the header of the block at the head: the ten fields of the
    block of level 0 (kern.state.first_header) until a block is appended,
    then the header of the last one. `state` is the state that head left.
    The chain holds no block: what is final is stored by the node."""

    def __init__(self, genesis: Mapping[str, Any], *, kept: int = KEPT_STATES,
                 head: Optional[Mapping[str, Any]] = None, state: Optional[Mapping[str, Any]] = None) -> None:
        """The chain of a genesis the node has read (`read_genesis`): at
        level 0, or at the head a node stored, its header and the state it
        left, given together."""
        if (head is None) != (state is None):
            raise ValueError("a head is given with the state it left")
        if kept < 1:
            raise ValueError("a node keeps one state at least")
        self.genesis = genesis
        self.network_id = bytes.fromhex(genesis["network_id"])
        self.first = kern_state.first_header(genesis)
        self.head: Mapping[str, Any] = self.first if head is None else head
        self.state: Mapping[str, Any] = genesis["state"] if state is None else state
        self.limit = kept
        self._kept: "OrderedDict[str, Mapping[str, Any]]" = OrderedDict()
        # The public keys of the registry of `state` that signed what recorded them, once one was asked for
        # (knows_key).
        self._known_keys: Optional[set[str]] = None
        # The signatures of declarations and of withdrawals this chain has verified: a block that carries one of
        # them again has it verified no more (kern.emergency.remembering).
        self._verified = emergency.Verified()
        # How many times this chain asked `apply` for a block: once for each block it validated, and again for
        # a block whose state it had forgotten.
        self.applied = 0

    # -- what the chain is ----------------------------------------------------

    @property
    def height(self) -> int:
        return int(self.head["level"])

    @property
    def head_hash(self) -> str:
        """The hash of the block at the head, in hexadecimal: the parent of the next block."""
        return schemas.block_hash(self.network_id, self.head).hex()

    @property
    def validators(self) -> list:
        """The validators of the next level and their weights: the
        `consensus_set` of the state at the head (section 9.12)."""
        return [dict(entry) for entry in self.state["consensus_set"]]

    def block_hash(self, header: Mapping[str, Any]) -> str:
        return schemas.block_hash(self.network_id, header).hex()

    def proposer(self, round_: int) -> str:
        """The validator the draw names for a round of the next level (note, section 4.1)."""
        return transition.proposer(self.network_id, self.state, transition.draw_entry(self.state), round_)

    def earliest(self) -> int:
        """The earliest moment the block of the next level may be dated:
        the moment of the head and the interval of the regime of that level
        (section 9.7)."""
        return int(self.head["timestamp"]) + transition.interval_of(self._regime(), self.state["constants"])

    def _regime(self) -> str:
        """The regime of the next level (section 9.12)."""
        return continuity.regime_at(self.state, self.height + 1)

    def knows_key(self, public_key: str) -> bool:
        """Whether an account has had this public key, given by its text:
        whether the registry of the state at the head holds it, an earlier
        key of an account included, among the keys that signed what recorded
        them (_proved_keys). The registry is gone through once, the first
        time a key is asked for, and what each block records is added when
        it is appended."""
        if self._known_keys is None:
            self._known_keys = _proved_keys(self.state, self.state["keys"])
        return public_key in self._known_keys

    # -- the states kept ------------------------------------------------------

    def kept(self, block_hash: str) -> Optional[Mapping[str, Any]]:
        """The state a block this chain validated leads to, while it is kept."""
        return self._kept.get(block_hash)

    def _keep(self, block_hash: str, state: Mapping[str, Any]) -> None:
        self._kept[block_hash] = state
        self._kept.move_to_end(block_hash)
        while len(self._kept) > self.limit:
            self._kept.popitem(last=False)

    def _led_to(self, block: Mapping[str, Any]) -> tuple[Optional[str], Optional[Mapping[str, Any]], int]:
        """The state a block leads to on the head of this chain, and the
        positions of its transactions whose operation failed: the state
        kept for it, or what `apply` gives, which is kept. Or the rule of
        `apply` that makes the block invalid, and its position."""
        block_hash = self.block_hash(block["header"])
        held = self._kept.get(block_hash)
        if held is not None:
            self._kept.move_to_end(block_hash)
            return None, held, -1
        with emergency.remembering(self._verified):
            answer = transition.apply(self.network_id, self.state, block)
        self.applied += 1
        if not answer["valid"]:
            return answer["rule"], None, answer.get("at", -1)
        self._keep(block_hash, answer["state"])
        return None, answer["state"], -1

    # -- a block proposed, a block final --------------------------------------

    def lifted(self, block: Mapping[str, Any]) -> transition.Lifted:
        """The validators whose hybrid signature counts for a block of the
        next level though a declaration of them stands, since it carries
        their withdrawals (section 9.6, kern.transition.lifted_by). Nothing
        is verified when no declaration of theirs stands: the withdrawals
        then change nothing of whose signature counts."""
        level = self.height + 1
        holders = {item["validator"] for item in block.get("emergency", ()) if item["kind"] == "withdrawal"}
        if all(transition.signing_key(self.state, holder, level) is not None for holder in holders):
            return transition.NOBODY
        with emergency.remembering(self._verified):
            return transition.lifted_by(self.network_id, self.state, block)

    def _counts_for(self, block: Mapping[str, Any], holder: str) -> bool:
        """Whether the hybrid signature of a validator, which verifies,
        counts for a block of the next level: no declaration of it stands,
        or the block carries its withdrawal. This is asked once the
        signature verifies, as `final_block_rule` does: the withdrawals of
        a block that its validator did not sign are not verified."""
        return (transition.signing_key(self.state, holder, self.height + 1) is not None
                or holder in self.lifted(block).validators)

    def propose_rule(self, message: Mapping[str, Any], block: Mapping[str, Any]) -> Optional[str]:
        """What the consensus checks of the propose message of a block for
        the next level (kern.transition.propose_rule), the block at hand."""
        holder = message["validator"]
        rule = transition.propose_rule(self.network_id, self.state, self.head, message,
                                       transition.Lifted(message["block_hash"], frozenset((holder,))))
        return rule or (None if self._counts_for(block, holder) else "wrong_message_signature")

    def proposal_rule(self, block: Mapping[str, Any], clock: int) -> Optional[str]:
        """Why this node does not vote for a block proposed for the next
        level, or nothing (sections 9.6 and 9.7): its form, then what the
        consensus checks of its header on the state before it, then its
        moment, then the clock of the node, then what it does to the
        state, which is kept. A block dated more than ten seconds ahead of
        `clock` is answered AHEAD: it is not invalid, and the node looks at
        it again once its clock has caught up. What is checked of the
        message that proposes it and of the proof it travels with is asked
        apart (`propose_rule`, `proof_rule`)."""
        try:
            schemas.check("block", block, self.network_id)
        except schemas.Refused as refusal:
            return refusal.rule
        header, holder = block["header"], block["header"]["proposer"]
        rule = transition.header_rule(self.network_id, self.state, self.head, header,
                                      transition.Lifted(self.block_hash(header), frozenset((holder,))))
        if rule is None and not self._counts_for(block, holder):
            rule = "wrong_header_signature"             # a declaration of its proposer stands: not withdrawn here
        rule = rule or transition.cadence_of(self._regime(), self.state["constants"], self.head, header)
        if rule is not None:
            return rule
        if transition.ahead(header, clock):
            return AHEAD
        rule, _, _ = self._led_to(block)
        return rule

    def judge(self, final_block: Mapping[str, Any], clock: int) -> Optional[str]:
        """Why a final block is not the next block of this chain, or nothing
        (section 9.7): its form, then `final_block_rule` on the state
        before it, then the clock of the node, then what it does to the
        state, kept or applied. The answer is a rule, or AHEAD for a block
        the node takes once its clock has caught up."""
        try:
            schemas.check("final block", final_block, self.network_id)
        except schemas.Refused as refusal:
            return refusal.rule
        with emergency.remembering(self._verified):
            rule = transition.final_block_rule(self.network_id, self.state, self.head, final_block)
        if rule is not None:
            return rule
        if transition.ahead(final_block["block"]["header"], clock):
            return AHEAD
        rule, _, _ = self._led_to(final_block["block"])
        return rule

    def append(self, final_block: Mapping[str, Any], clock: int) -> Mapping[str, Any]:
        """The next block of this chain, once it is judged: its header
        becomes the head and the state it leads to the state of the chain,
        and what was kept for the level it ends is forgotten. Returns the
        smallest certificate that holds its quorum on the state before
        it, the one a node keeps and serves (section 9.6). Raises Refused
        with the rule of `judge`."""
        rule = self.judge(final_block, clock)
        if rule is not None:
            raise Refused(rule)
        block = final_block["block"]
        kept = transition.smallest_certificate(self.state, final_block["certificate"])
        after = self._kept.pop(self.block_hash(block["header"]))
        self.head, self.state = block["header"], after
        if self._known_keys is not None:
            # A block records keys of the senders of its transactions, and of nobody else.
            self._known_keys |= _proved_keys(after, {tx["sender"] for tx in block["transactions"]})
        level = self.height
        for block_hash in [held for held, state in self._kept.items() if state["level"] <= level]:
            del self._kept[block_hash]
        return kept

    # -- a block built ----------------------------------------------------------

    def build(self, proposer: str, round_: int, timestamp: Union[int, Callable[[], int]],
              offered: Iterable["Waiting"], most: Optional[int] = None) -> "Built":
        """The block of the next level, proposed at `round_` by `proposer`,
        built one transaction at a time on the state of the head
        (kern.transition.begin), and dated `timestamp`: a moment, or what
        gives it, asked once the block is built, so that the time a build
        takes is no part of how old the block is. Nothing of a block reads
        its date before.

        The transactions are offered in their order. A row is looked at by
        its four facts first (`verdict`, on the state as the block has made
        it so far), and its transaction is read only when the block may
        take it. A transaction the block takes is in it; one it leaves, its
        nonce ahead of its account, waits; one it evicts, or that cannot be
        read any more, is in `evicted`, for the node to take out of its
        mempool: what is evicted for a rule that a later block could find
        kept is evicted too, and comes back if its sender sends it again.
        The block ends at the first transaction that does not fit in what
        is left of it, or once it holds `most` transactions. A creation or
        a call that the block has no room for, once it holds as many of
        them as the constants of the state allow, waits for a later block,
        and the block goes on with the transactions that follow it: a
        sender that fills that room leaves the rest of the block to the
        others. Its row says its kind, and it is not read. So does one that would have the contracts of the state grow
        by more bytes than its constants allow a block; one that would do
        so alone is taken, fails and has paid.

        A transaction can never stop the production of blocks:
        kern.transition answers every transaction by a rule, and if
        offering one ever raised, the transaction is evicted and the block
        is built again from the state of the head with what it held so
        far, since the working state may be half changed.

        The header is the proposer's to sign: everything but its
        signature is given, and so is the state the block leads to, kept
        under the hash of the block. Raises ValueError on a proposer that
        is not a validator, as `begin` does."""
        building = transition.begin(self.network_id, self.state, proposer, parent_hash=self.head_hash)
        evicted: list[str] = []
        for row in offered:
            if most is not None and len(building.transactions) >= most:
                break
            # Under the floor, what the rule can free goes on to the building, which reads that rule itself.
            said, _ = verdict(building.state, row.sender, row.nonce, row.fee, row.size,
                              partial(transition.may_be_free_of_the_floor, building.state, row.sender, row.kind))
            if said == DROP:
                evicted.append(row.hash_hex)
                continue
            if said == WAIT:
                continue
            if building.executions.get(row.kind) == 0:
                continue                # the block has no room for one more creation, or call: it waits, unread
            tx = row.transaction(self.network_id)
            if tx is None:
                evicted.append(row.hash_hex)
                continue
            try:
                outcome, rule = building.offer(tx)
            except Exception:  # defensive: the module answers every transaction by a rule
                evicted.append(row.hash_hex)
                building = self._again(proposer, building.transactions)
                continue
            if outcome == transition.EVICTED:
                evicted.append(row.hash_hex)
            elif outcome == transition.LEFT and rule == "block_too_large":
                break
        done = building.finish()
        taken = done["transactions"]
        header = {
            "version": 1, "level": done["state"]["level"], "payload_round": round_,
            "timestamp": timestamp() if callable(timestamp) else timestamp,
            "parent_hash": self.head_hash, "state_root": done["state_root"],
            "txs_root": schemas.txs_root(self.network_id, taken).hex(),
            "witness_root": schemas.witness_root(self.network_id, taken).hex(),
            "draw_salt": drawn_salt(), "proposer": proposer,
        }
        self._keep(self.block_hash(header), done["state"])
        return Built(header=header, transactions=taken, evicted=evicted, failed=done["failed"])

    def _again(self, proposer: str, taken: Iterable[Mapping[str, Any]]) -> Any:
        """The block of the next level built again on the state of the head,
        with the transactions it had taken: each one is taken again, as it
        was before."""
        building = transition.begin(self.network_id, self.state, proposer, parent_hash=self.head_hash)
        for tx in list(taken):
            building.offer(tx)
        return building


@dataclass
class Built:
    """A block a proposer built: its header without the signature, its
    transactions, the rows evicted on the way, and the positions of the
    transactions whose operation failed."""

    header: dict
    transactions: list
    evicted: list
    failed: list

    def signed(self, signature: str) -> dict:
        """The block, once its proposer has signed its header."""
        return {"header": {**self.header, "signature": signature}, "transactions": list(self.transactions)}


class Refused(ValueError):
    """A block the chain does not take: the rule it breaks, or AHEAD."""

    def __init__(self, rule: str) -> None:
        self.rule = rule
        super().__init__(f"block refused: {rule}")


# ---------------------------------------------------------------------------
# What the consensus checks of a proposal beyond its block
# ---------------------------------------------------------------------------

def proof_rule(network_id: bytes, state: Mapping[str, Any], message: Mapping[str, Any],
               proof: Mapping[str, Any], lifted: transition.Lifted = transition.NOBODY) -> Optional[str]:
    """Why a certificate is not the proof of the valid round of a propose
    message, or nothing (section 9.6): it is the certificate of the
    pre-endorsements of the block the message proposes, at the level of
    the message and at its valid round, and it holds on the state before
    that block (`certificate_rule`). The form of a frame ties the proof to
    its block as well (section 9.8); it is asked here again, before any
    signature is verified, so that a certificate of another block, of
    another round or of endorsements is never taken for the proof.
    `lifted` says for whom the withdrawals of that block count
    (Ledger.lifted)."""
    if (proof["kind"] != "preendorse" or proof["level"] != message["level"]
            or proof["round"] != message.get("valid_round") or proof["block_hash"] != message["block_hash"]):
        return "not_the_certificate_of_the_block"
    return transition.certificate_rule(network_id, state, proof, lifted)


# ---------------------------------------------------------------------------
# What a mempool takes
# ---------------------------------------------------------------------------
# A block that is built takes a transaction, leaves it for a later block, or
# evicts it (kern.transition). A node can tell most of that from four facts
# of a transaction, its sender, nonce, fee and size, without reading it:
#
#   take   the next block can charge it;
#   wait   its nonce is ahead of its account: a later block may charge it;
#   drop   no block will: its nonce is spent or too far ahead, its sender
#          cannot pay the fee, its fee is under the floor, it is the
#          treasury's, which sends nothing whatever its nonce.
#
# Under the floor, one rule is read of the transaction itself, and only then:
# the one that frees of the floor the proposal of a validator and its first
# vote in a phase (kern.transition.free_of_the_floor), a rule of a block.
#
# A node refuses at the door of its mempool what a proposer would drop, and
# what is not of its schema, of another chain or not signed by the key of
# its sender: what waits there has a chance to be charged. These limits are
# the choices of a node, not rules of consensus; the block that is built has
# the last word.

MAX_NONCE_AHEAD = 256                   # how far above the nonce of its account a nonce can wait
MAX_PROPOSED_BLOCK_BYTES = schemas.LIMITS["block_bytes"]

TAKE, WAIT, DROP = "take", "wait", "drop"


# Why the door does not take a transaction whose signature counts for nothing though the registry holds the key that
# made it: a declaration of its sender stands (section 9.14). A block refuses it by the same name. No signature is
# verified to say so, and who brings it may be honest: a node that has not the block of the declaration yet takes it.
NOT_COUNTED = "wrong_signature: no signature of the sender counts at the next level"


def _proved_keys(state: Mapping[str, Any], holders: Iterable[str]) -> set[str]:
    """The public keys, by their text, that the registry of a state holds
    for these addresses and that signed what recorded them
    (kern.state.proved): the keys no other account may carry (section
    9.14). One that a declaration or a rescue names is not among them:
    whoever saw it could have named it first."""
    departed = continuity.departures(state)
    return {entry["public_key"] for holder in holders for entry in state["keys"].get(holder, ())
            if kern_state.proved(entry, departed)}


def _floor(state: Mapping[str, Any], size: int) -> int:
    """The least fee of a transaction of a size, or 0 while the floor is off."""
    parameters = state["parameters"]
    return parameters["fee_floor_base"] + parameters["fee_floor_per_byte"] * size if parameters["fee_floor_enabled"] \
        else 0


def under_the_floor(state: Mapping[str, Any], row: "Waiting") -> bool:
    """Whether the fee of a transaction is under the floor of a state: one
    that the door took, or that `judged` does not drop, is then free of it."""
    return row.fee < _floor(state, row.size)


def verdict(state: Mapping[str, Any], sender: str, nonce: int, fee: int, size: int,
            free: Callable[[], bool] = lambda: False) -> tuple[str, str]:
    """What a block built on `state` can do with a transaction, from its
    four facts: (TAKE, ""), (WAIT, why) or (DROP, why). Each reason begins
    with the name of the rule of section 9.16 it stands for. Pure and
    cheap: nothing is read of the transaction itself, unless its fee is
    under the floor, and no signature is verified. `free` says then, and
    only then, whether it pays no floor: nothing is free unless it is given.
    What the treasury address would send is dropped whatever its nonce: no
    block charges it."""
    if size > schemas.LIMITS["transaction_bytes"]:
        return DROP, f"too_long: {size} bytes, a transaction is {schemas.LIMITS['transaction_bytes']} bytes at most"
    floor = _floor(state, size)
    if fee < floor and not free():
        return DROP, f"fee_under_floor: fee {fee} below the floor of {floor} for {size} bytes"
    if sender == state["treasury_address"]:
        return DROP, "sent_by_treasury: the treasury address sends no transaction"
    account = state["nonces"].get(sender, 0)
    if nonce < account:
        return DROP, f"wrong_nonce: nonce {nonce} is consumed, the account is at {account}"
    if nonce > account + MAX_NONCE_AHEAD:
        return DROP, f"wrong_nonce: nonce {nonce} is more than {MAX_NONCE_AHEAD} above the account, at {account}"
    if nonce == schemas.INT_MAX:
        return DROP, f"wrong_nonce: nonce {nonce} is the last one there is, and no block takes it"
    if state["balances"].get(sender, 0) < fee:
        return DROP, f"unpaid_fee: the sender cannot pay the fee of {fee}"
    if nonce > account:
        return WAIT, f"wrong_nonce: nonce {nonce} is ahead of the account, at {account}"
    return TAKE, ""


def door(network_id: bytes, state: Mapping[str, Any], tx: Any,
         carried: Callable[[str], Optional[bytes]] = lambda sender: None,
         known: Optional[Callable[[str], bool]] = None) -> Optional[str]:
    """Why a node does not take a transaction in its mempool on top of
    `state`, its head, or nothing when it does. The checks that cost least
    come first. Each rule by which a block refuses one transaction is one
    of them, under the same name: what the door takes at the nonce of its
    account is charged by the next block that has room for it, unless a
    block before it changes what the door read.

    1. Its schema (section 9.5): what is not a transaction of structure
       version 1 is refused by the rule the schema names, and nothing is
       raised, whatever it holds.
    2. Its chain: the `chain_id` of the state.
    3. Its four facts (`verdict`): what no block built on the head could
       charge is refused, and what waits for its nonce is taken. Under the
       floor, the rule of a block says whether it is free of it
       (kern.transition.free_of_the_floor).
    4. Its keys and its signature, with the key of its sender that counts
       at the level after the head (section 9.14,
       kern.transition.sender_key): none does while a declaration of the
       sender stands, and the answer is then NOT_COUNTED. A sender that
       has no key there carries its two keys, whose hash is its address,
       in its first transaction, the one of the nonce its account is at,
       and no account has had that public key, which signed what recorded
       it (`known`, which looks for its text; without it the registry is
       gone through). A later transaction of such a sender, which carries
       none, is verified with the key its first transaction carries while
       that one waits in the mempool (`carried`), and refused otherwise. The second signature of a `rotate_key` is
       verified with the key it brings."""
    try:
        schemas.check("transaction", tx, network_id)
    except schemas.Refused as refusal:
        return f"{refusal.rule}: {refusal}"
    if tx["chain_id"] != state["chain_id"]:
        return f"wrong_chain: the transaction is for {tx['chain_id']!r}, this chain is {state['chain_id']!r}"
    said, reason = verdict(state, tx["sender"], tx["nonce"], tx["fee"], schemas.transaction_size(tx),
                           partial(transition.free_of_the_floor, network_id, state, tx))
    if said == DROP:
        return reason
    account, recorded = state["nonces"].get(tx["sender"], 0), tx["sender"] in state["keys"]
    if "public_key" in tx:
        if recorded:
            return "key_carried_again: the sender has a key, and a transaction of it carries none"
        if tx["nonce"] != account:
            return (f"key_carried_again: nonce {tx['nonce']} is ahead of the account, at {account}, whose transaction "
                    "alone carries the keys of the sender")
        public = keys.public_key_from_text(tx["public_key"])
        if keys.account_address(network_id, public, keys.backup_key_from_text(tx["backup_key"])) != tx["sender"]:
            return "key_of_another: the keys it carries are not those of its sender"
        if not keys.public_key_is_valid(public):
            return "not_a_key: the key it carries verifies no signature"
        had = tx["public_key"] in _proved_keys(state, state["keys"]) if known is None else known(tx["public_key"])
        if had:
            return "key_known: another account has had the public key it carries"
    if recorded or "public_key" in tx:
        key = transition.sender_key(state, state["level"] + 1, tx)
        if key is None:
            return NOT_COUNTED
    else:
        key = carried(tx["sender"]) if tx["nonce"] != account else None
        if key is None:
            return "key_missing: the sender has no key, and its transaction carries none"
    if not schemas.verify_transaction(network_id, tx, key):
        return "wrong_signature: the signature is not the one of the key of its sender"
    if tx["kind"] == "rotate_key" and not (
            keys.public_key_is_valid(keys.public_key_from_text(tx["params"]["new_public_key"]))
            and schemas.verify_rotation(network_id, tx)):
        return "wrong_signature: the second signature is not the one of the key it brings"
    return None


@dataclass
class Waiting:
    """A transaction that waits in a mempool, as its row holds it: its
    identifier, its four facts, its kind, and what reads its text, the
    canonical JSON it was received as. The text is read, and decoded, only
    when asked: a proposer whose block is full stops reading, and one that
    drops a row by its facts, or passes it by its kind, never reads it. The
    kind is empty in a row whose kind was not written: the block then reads
    the transaction to know it. The public key is the text of the one the
    transaction carries, which a mempool writes in its row and does not give
    back with it: it is empty in a row that is read."""

    hash_hex: str
    sender: str
    nonce: int
    fee: int
    size: int
    kind: str
    text: Callable[[], Optional[str]]
    public_key: str = ""

    @classmethod
    def of(cls, network_id: bytes, tx: Mapping[str, Any]) -> "Waiting":
        """The row of a transaction of its schema. Its text is the
        canonical JSON, which is UTF-8: a code or a text of a transaction
        holds any character its schema lets through."""
        written = keys.canonical_json(tx).decode("utf-8")
        return cls(schemas.transaction_id(network_id, tx).hex(), tx["sender"], tx["nonce"], tx["fee"],
                   schemas.transaction_size(tx), tx["kind"], lambda: written, tx.get("public_key", ""))

    def transaction(self, network_id: bytes) -> Optional[dict]:
        """The transaction the row holds, read as a text received from
        outside, or None when it is no longer one: a row that left, a row
        damaged, or one of another form (kern.schemas.receive)."""
        written = self.text()
        if written is None:
            return None
        try:
            tx = schemas.receive("transaction", written.encode("utf-8"), network_id)
        except (schemas.Refused, UnicodeError):
            return None
        if schemas.transaction_id(network_id, tx).hex() != self.hash_hex:
            return None
        return tx


def judged(network_id: bytes, state: Mapping[str, Any], row: Waiting) -> tuple[str, str]:
    """The `verdict` of a row. Its text is read only when its fee is under
    the floor and its sender and its kind are those of what the rule can
    free: a validator holds few of these (kern.storage,
    FREE_PLACES_OF_A_VALIDATOR)."""
    def free() -> bool:
        if not transition.may_be_free_of_the_floor(state, row.sender, row.kind):
            return False
        tx = row.transaction(network_id)
        return tx is not None and transition.free_of_the_floor(network_id, state, tx)
    return verdict(state, row.sender, row.nonce, row.fee, row.size, free)


def mempool_pass(network_id: bytes, rows: Iterable[Waiting],
                 state: Mapping[str, Any]) -> tuple[list[str], list[str], list[str], list[str]]:
    """What a node finds when it goes through rows of its mempool, oldest
    first, on top of `state`: the transactions no block could charge any
    more; those that wait for their nonce under the floor, the one that came
    last first; the others that wait, the one farthest ahead of its account
    first and, among those as far ahead, the one that came last; and those
    under the floor that the next block can take, the one that came last
    first. Each is given by its identifier. What pays the floor and the next
    block can charge is in none of the four."""
    dead: list[str] = []
    free: list[str] = []
    ready: list[str] = []
    ahead: list[tuple[int, int, str]] = []
    for arrival, row in enumerate(rows):
        said, _ = judged(network_id, state, row)
        if said == DROP:
            dead.append(row.hash_hex)
        elif under_the_floor(state, row):
            (free if said == WAIT else ready).append(row.hash_hex)
        elif said == WAIT:
            ahead.append((row.nonce - state["nonces"].get(row.sender, 0), arrival, row.hash_hex))
    ahead.sort(reverse=True)
    return dead, free[::-1], [tx_hash for _distance, _arrival, tx_hash in ahead], ready[::-1]
