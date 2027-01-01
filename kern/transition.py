# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.transition
---------------

What a block does to the state of structure version 1 (docs/api-stability.md,
sections 9.16 to 9.18), and the rule on the moment of a block (section 9.7).
Beside them, what the consensus checks of a block on the state before it:
the proposer the draw names (docs/hybrid-signatures.md, section 4.1), the
header of the block, and the messages and the certificate about it
(sections 9.6 and 9.7).

A state is a value of canonical JSON, as kern.state describes it, and a
block is one of kern.schemas. This module takes a state and a block and
gives the state the block leads to, or the name of the rule that makes the
block invalid. Every function is pure: it changes nothing of what it is
given, keeps nothing between two calls, and reads no clock. A block that
a proposer builds one transaction at a time is the one object that keeps
something: what `begin` gives keeps the block it builds, on a copy of the
state it was given, which it does not change.

    apply(network_id, state, block)        the state a block leads to, when its header commits to it
    transition(network_id, state, block)   the same without the root of the header: the nine steps
    departed(state, block), depart(network_id, state, parent, final)
                                           what the first emergency block does to the state after P
    begin(network_id, state, proposer)     the block of the next level, built one transaction at a time
    Verifier                               what verifies the signatures of a block: the two rules apart
    apply_verified_by, transition_verified_by, begin_verified_by
                                           the same three, with a verifier the caller gives: the vectors
    charge, first_keys, rotate             what a block charges, and the keys it records
    signing_key(state, holder, level)      the key a signature of an address at a level verifies with
    counted_key, past_key, sender_key      that key for the text of a signature, for one that a report or a stored
                                           block holds, and for a transaction
    batch_signed(network_id, state, batch, level)
                                           whether a rollup batch read at a level is signed by its sequencer
    decide, guard, delegate, govern, attest, contract, mature
                                           one part of a block each, on the tables it reads
    departure_cancels(state)               what the start of an emergency cancels of what waits, on a state
    slash_now(state, offender, offence)    a slash that does not wait, on the state of a block that is being done
    reward, tally, slash                   the arithmetic of a block
    reported_next(state, reports)          what the next block would do of reports of two votes: what a node asks
    cadence(constants, parent, header)     the rule that ties the moment of a block to that of its parent
    cadence_of(regime, constants, parent, header)
                                           the same with the interval of a regime
    interval_of(regime, constants)         that interval, which a proposer adds to the moment of the head
    rescue_order(after_p, state, rescues)  the rescues of accounts as an honest proposer offers them
    ahead(header, clock)                   whether a block is dated too far ahead of a clock
    draw_entry(state), proposer(network_id, state, entry, round_)
                                           what the draw of the next level reads, and the validator it names
    lifted_by(network_id, state, block)    the validators whose hybrid signature a block that carries their
                                           withdrawals counts again
    header_rule, propose_rule, vote_rule, certificate_rule
                                           what the consensus checks of each, on the state before the block
    final_block_rule(network_id, state, parent, final_block)
                                           a block and its certificate, judged in one go before it is applied
    weight_held, two_thirds, smallest_certificate
                                           what validators hold together, and the certificate a node keeps

A rule that is broken is answered by its name, the one the vectors give
it. `apply` and `transition` answer `{"valid": False, "rule": ...}`, with
the position of the transaction that breaks the rule where there is one,
under `at`, or of the object of an emergency that breaks one, under
`object` (section 9.16).
An operation that fails is another matter: its transaction stays in the
block, has paid its fee, and its position is in `failed`. What the
consensus checks is answered by the name of the first rule that is
broken, or by nothing: those names, and the order in which each function
looks at its rules, are those of section 9.6 (CONSENSUS_RULES).

Signatures. `apply`, `transition` and `begin` verify every signature of a
block, each with the key the registry holds for its level (kern.state),
and with none when no signature of its scheme counts there for that
address (kern.continuity), or for a validator while a declaration of it
stands, which the record of an emergency of the state says (section 9.14):
the signature of each transaction, the second one of a `rotate_key`, and
those of the two votes a report quotes. No argument turns that off.
`Verifier` is what verifies, and it holds the two rules apart: the
signatures of the transactions, which make a block invalid, and the votes
a report quotes, which make the report fail. The vectors of
tests/vectors/kern/schemas.json hold fillers where signatures stand: they
are read through `apply_verified_by`, `transition_verified_by` and
`begin_verified_by`, which ask a verifier the caller gives, one the tests
define, and which nothing in the node calls (tests/test_crypto_inventory.py).
What the consensus checks takes no such argument either: a signature it is
given to judge is verified. `smallest_certificate` judges nothing, and
verifies no signature.

Contracts. What the language says of a code is asked of the interpreter of
the node, kern.skald, through `NodeInterpreter`, which keeps nothing of
what it says and reads the code of a contract once a block; `Interpreter`
keeps besides what it says, for the vectors. Another answerer can be
given, with the same methods, as the vectors give theirs.

Forms. A block is checked against its schema where a node receives it
(kern.schemas), and checked again here: `apply` and `transition` answer
a block that is not of its schema by the rule the schema names, and a
block that is built evicts a transaction that is not of its schema for
it, before any other rule is looked at. A state is a genesis or what the
block before left (kern.state): its form is not checked here.

What it does not do. `apply` does not check what
the consensus checks of a block: its parent, the signature of its header,
its certificate, and that its proposer is the one the draw names. The
module gives those beside it, as it gives `cadence`: `header_rule` and
`certificate_rule`, each on the state before the block. Nor does
`apply` read the moment of a block: the `timestamp` of a header is no
part of what a block does to a state. The rule of validity that ties
that moment to the one of its parent is held by `cadence_of`: a caller that
judges a block asks `header_rule`, `cadence_of` and `certificate_rule` as
well as `apply`, and `final_block_rule` asks the first three in one go,
once it has found that the certificate is the one of the block. A caller
that asks them one by one gives them what `lifted_by` says of the block:
without it, the block of a withdrawal is refused.

Every rule of what a block does but the two of its signatures is held by
the vectors of tests/vectors/kern/schemas.json and compared, on blocks
drawn at random, with the section as executable text, a reference that is
kept with the tests and that this module does not read. The two rules of
the signatures are held by the vectors whose signatures are real,
tests/vectors/kern/signed.json (section 9.11), in whole blocks; and so is
what the consensus checks: the validator a draw names, the quorum, a
header, a propose message, a vote, a certificate and a final block, each
on the state before its block, and the backup key of a level. Two programs
read that file: this module, through tests/test_signed_vectors.py, and the
Go program kept next to it, with tables of its own.

The node uses this module: every block it takes is judged here, and the
blocks it proposes are built here (kern.ledger).
"""

from __future__ import annotations

import bisect
import copy
import math
from typing import Any, Callable, Iterable, Mapping, NamedTuple, Optional, Sequence

from . import continuity, emergency, keys, schemas, skald
from . import state as kern_state
from .skald.typecheck import type_check

INT_MAX = schemas.INT_MAX

# The rules, under the names the vectors give them and in the order of the
# document. A rule of the first three lists makes a block invalid; a rule
# of the others makes one operation fail.
WHOLE_BLOCK_RULES = ("wrong_level", "too_many_executions", "contracts_grow_too_much", "wrong_state_root")
BLOCK_RULES = ("block_too_large", "fee_under_floor", "wrong_chain", "wrong_nonce", "unpaid_fee", "sent_by_treasury")
KEY_RULES = ("key_missing", "key_carried_again", "key_of_another", "not_a_key", "key_known")
ROTATING_RULES = ("key_recorded", "earlier_part", "earlier_backup_key", "rotated_already", "level_out_of_range")
GUARDIAN_RULES = ("not_a_guardian", "not_waiting", "not_the_first", "too_early", "released_twice", "unfunded")
DELEGATING_RULES = ("no_such_validator", "own_validator", "other_validator", "delegation_ending", "stake_not_held",
                    "no_delegation", "ending_already", "release_out_of_range")
PROPOSING_RULES = ("not_by_a_validator", "known_proposal", "crossed_rates", "floor_above_its_cap", "bond_not_held",
                   "voter_not_a_validator", "unknown_proposal", "vote_not_open")
ATTESTING_RULES = ("amount_not_held", "unknown_attestation", "not_the_issuer", "revoked_already",
                   "slashed_attestation")
CONTRACT_RULES = ("code_refused", "fields_out_of_bounds", "undeclared_field", "wrong_value", "address_not_named",
                  "invariant_refused", "not_a_contract", "payment_not_held", "wrong_parameters", "execution_refused",
                  "adds_too_much")
SLASH_RULES = ("no_double_vote", "not_an_offence", "not_a_validator", "not_yet", "too_old", "slashed_already",
               "not_two", "no_contradiction", "slashed_before", "not_at_once", "due_out_of_range", "pending_full",
               "nothing_to_take")
CADENCE_RULES = ("too_soon",)

# The two rules of the signatures, which no vector of the schemas names,
# since a schema verifies no signature: the vectors whose signatures are
# real name them (section 9.11). The eighth rule of what a block charges:
# every signature verifies, or the block is invalid. And the rule of the
# votes a report quotes: each is signed with the key of its level, or the
# report fails.
SIGNATURE_RULE = "wrong_signature"
EVIDENCE_RULE = "votes_not_signed"

# The rule of the two reports whose proof is the state itself, a double vote of the governance or two attestations,
# after an emergency has started (section 9.17): no signature stops them there, and this rule alone does.
DEPARTURE_RULE = "before_a_departure"

Says = Callable[[dict], Any]                         # one question about the language, and its answer


def _move(table: dict, holder: str, by: int) -> None:
    """Adds `by` to what an address holds in a table of amounts. A balance
    of zero is not written: the address leaves the table."""
    now = table.get(holder, 0) + by
    if now:
        table[holder] = now
    else:
        table.pop(holder, None)


def _validating(tables: Mapping[str, Any], holder: str) -> Optional[dict]:
    """The entry of a validator in `validators`, or nothing when the address is not one."""
    return next((entry for entry in tables["validators"] if entry["address"] == holder), None)


def _backing(tables: Mapping[str, Any], validator: str) -> int:
    """What backs a validator: its stake, and the delegations to it that
    stand. Those that unbond are left out."""
    stake = next(entry["stake"] for entry in tables["validators"] if entry["address"] == validator)
    return stake + sum(delegation["amount"] for delegation in tables["delegations"].values()
                       if delegation["validator"] == validator)


def _weighing(state: Mapping[str, Any]) -> list[dict]:
    """The weights at the level of a state, in the order of `validators`: the
    stake of each validator, and what the last snapshot, the one of that
    level when it is a boundary, counts of each delegation to it that
    stands. A tranche weighs once it has waited (kern.state.matures_at)."""
    constants, delegated = state["constants"], dict[str, int]()
    snapshot = kern_state.last_snapshot(constants, state["level"])
    for delegation in state["delegations"].values():
        delegated[delegation["validator"]] = delegated.get(delegation["validator"], 0) \
            + kern_state.counted(constants, snapshot, delegation["tranches"])
    return [{"address": validator["address"], "stake": validator["stake"] + delegated.get(validator["address"], 0)}
            for validator in state["validators"]]


def _takes_a_snapshot(state: Mapping[str, Any]) -> bool:
    """Whether the block of the level of a state takes the snapshot of the
    weights: it does at a boundary, but for an emergency, where no weight
    moves but by a slash, which writes it itself (section 9.36)."""
    level, constants = state["level"], state["constants"]
    return (level % constants["weight_period_blocks"] == 0
            and continuity.regime_at(state, level) != continuity.EMERGENCY)


def _opened(new: dict) -> None:
    """Step 1 of a block, on the copy of the state before it: `level`
    becomes the level of the block, and the exit from an emergency opens at
    the level its votes gave (`_open_the_exit`). When that level is a boundary, a
    multiple of `weight_period_blocks`, the block takes the snapshot of the
    weights (`_takes_a_snapshot`), and what each validator weighed until
    here is kept as `previous_consensus_set`, the weights of the period
    that ends. When it
    is a multiple of `epoch_blocks`, an epoch opens, and the weights that
    its draws read, `draw_weights`, are taken here: what weighs at that
    level before any transaction of the block, and before what matures in
    it. Nothing else writes the two (section 9.16)."""
    constants = new["constants"]
    new["level"] += 1
    _open_the_exit(new)
    if _takes_a_snapshot(new):
        new["previous_consensus_set"] = new["consensus_set"]
        new["consensus_set"] = copy.deepcopy(new["consensus_set"])
    if new["level"] % constants["epoch_blocks"] == 0:
        new["draw_weights"] = _weighing(new)


def _lightened(tables: dict, validator: str, by: int) -> None:
    """The weight of a validator in `consensus_set` comes down at once, by
    what it has lost of what the last snapshot counted. A weight is the
    stake and what is left of what that snapshot counted (section 9.12), so
    nothing else is read. Nothing raises it before the next snapshot, and
    `draw_weights` does not move."""
    weight = next(entry for entry in tables["consensus_set"] if entry["address"] == validator)
    weight["stake"] -= by


def _under(index: dict, key: Any, item: Any) -> None:
    """Adds an item to the list that an index holds under a key."""
    rows = index.setdefault(key, [])
    rows.append(item)


class _Backers:
    """The delegations of a state by the validator they are bonded to, those
    that stand and those that unbond, how many pending slashes each
    validator has, and for what offences its delegations have something to
    give. They are read off the tables the first time a block looks for one,
    and what the block does afterwards is added: a block looks through the
    delegations that way once at most, and through those of one validator
    once for its reports and once for its slashes, however many reports,
    ends and slashes it holds. This is no part of the state, which holds the
    tables, and the root reads them."""

    def __init__(self, tables: Mapping[str, Any]) -> None:
        self.tables = tables
        self.read = False
        self.standing: dict[str, list[dict]] = {}
        self.leaving: dict[str, list[dict]] = {}
        self.ends: dict[int, list[str]] = {}
        self.pending: Optional[dict[str, int]] = None
        # Of each validator asked for: the oldest tranche that a slash takes something of, among the delegations that
        # stand; then for those that unbond, their oldest ones in order, each with the last level that one of them, or
        # of those before it, answers for.
        self.oldest: dict[str, int] = {}
        self.left: dict[str, tuple[list[int], list[int]]] = {}
        # And the last level at which one of those that unbond stopped, of those whose oldest one weighed; -1 for none.
        self.stopped: dict[str, int] = {}

    def _look(self) -> None:
        if self.read:
            return
        self.read = True
        for delegator, holding in self.tables["delegations"].items():
            _under(self.standing, holding["validator"], holding)
            if "ends_at" in holding:
                _under(self.ends, holding["ends_at"], delegator)
        for holding in self.tables["delegation_unbonding"]:
            _under(self.leaving, holding["validator"], holding)

    def bonded(self, holding: dict, first: bool) -> None:
        """A delegation the block has just made (`first`) or added to: its last tranche is of the level of the block."""
        validator, tranche = holding["validator"], holding["tranches"][-1]
        if self.read and first:
            _under(self.standing, validator, holding)
        if validator in self.oldest and _share(tranche["amount"]):
            self.oldest[validator] = min(self.oldest[validator], tranche["level"])

    def of(self, validator: str) -> tuple[Sequence[dict], Sequence[dict]]:
        """The delegations to a validator that stand, and those that unbond."""
        self._look()
        return self.standing.get(validator, ()), self.leaving.get(validator, ())

    def answer(self, constants: Mapping[str, int], validator: str, slash: Mapping[str, Any]) -> bool:
        """Whether a delegation to a validator answers for an offence, of a
        slash about to be recorded, with something that the slash takes
        (`_bites`). When the slash holds `ended_from`, the snapshot before it
        bites is known already: it counts no tranche of after this block."""
        if validator not in self.oldest:
            standing, leaving = self.of(validator)
            oldest = lambda holding: min((tranche["level"] for tranche in holding["tranches"]     # noqa: E731
                                          if _share(tranche["amount"])), default=INT_MAX + 1)
            self.oldest[validator] = min(map(oldest, standing), default=INT_MAX + 1)
            levels, until = [], list[int]()
            for level, ended in sorted((oldest(holding), holding["unbonding_from"]) for holding in leaving):
                levels.append(level)
                until.append(max(ended, until[-1]) if until else ended)
            self.left[validator] = levels, until
            self.stopped[validator] = max((holding["unbonding_from"] for holding in leaving if any(
                _share(tranche["amount"]) and kern_state.weighed(constants, holding, tranche)
                for tranche in holding["tranches"])), default=-1)
        offence, first, (levels, until) = slash["offence"], self.oldest[validator], self.left[validator]
        before = bisect.bisect_right(levels, offence)
        if first <= offence or before > 0 and until[before - 1] >= offence:
            return True
        return "ended_from" in slash and (
            self.stopped[validator] >= slash["ended_from"]
            or kern_state.weighs(constants, kern_state.last_snapshot(constants, slash["due"] - 1), {"level": first}))

    def bitten(self, validator: str) -> None:
        """A validator that the block has just slashed: its delegations have less to give."""
        self.oldest.pop(validator, None)

    def ending(self, level: int) -> list[str]:
        """The delegators whose delegation ends at the level of the block, in
        the order of their addresses. An end that this block was asked for is
        due at a later level."""
        self._look()
        return sorted(self.ends.get(level, ()))

    def waiting(self, validator: str) -> int:
        """How many pending slashes a validator has."""
        if self.pending is None:
            self.pending = {}
            for entry in self.tables["pending_slashes"]:
                self.pending[entry["validator"]] = self.pending.get(entry["validator"], 0) + 1
        return self.pending.get(validator, 0)

    def reported(self, validator: str) -> None:
        """A pending slash the block has just recorded, once `waiting` was asked."""
        if self.pending is not None:
            self.pending[validator] = self.pending.get(validator, 0) + 1


# ---------------------------------------------------------------------------
# Section 9.16: what a block charges
# ---------------------------------------------------------------------------


def _too_large(parameters: Mapping[str, Any], transactions: Sequence[Mapping[str, Any]],
               objects: Sequence[Mapping[str, Any]] = ()) -> bool:
    """Whether the transactions of a block, with the canonical JSON of the
    objects of an emergency it carries, weigh more than the state allows."""
    size = sum(schemas.transaction_size(tx) for tx in transactions)
    return size + sum(len(keys.canonical_json(item)) for item in objects) > parameters["max_block_bytes"]


# The kinds of transactions that run the language, each with the constant
# that bounds how many of them a block holds (section 9.18).
EXECUTED = {"originate": "creations_per_block", "call": "calls_per_block"}


def _too_many(constants: Mapping[str, Any], transactions: Sequence[Mapping[str, Any]]) -> bool:
    """Whether a block holds more creations, or more calls, than the
    constants of its state allow: counted by their kind, before any of
    them runs, and whatever each does when it runs."""
    kinds = [tx["kind"] for tx in transactions]
    return any(kinds.count(kind) > constants[bound] for kind, bound in EXECUTED.items())


def _touched(network_id: bytes, tx: Mapping[str, Any]) -> str:
    """The one contract whose entry a creation or a call can change: the
    one it creates, whose address its identifier makes, or the one it
    calls."""
    if tx["kind"] == "originate":
        return keys.contract_address(network_id, schemas.transaction_id(network_id, tx))
    return tx["recipient"]


def _weight(entry: Mapping[str, Any]) -> int:
    """What a contract weighs in the state (section 9.18): the bytes of the
    canonical JSON of its entry, its code and its storage."""
    return len(keys.canonical_json({"code": entry["code"], "storage": entry["storage"]}))


class _Growth:
    """How many bytes the creations and the calls of a block have added to
    the contracts of a state so far (`added`, section 9.18): what the
    contracts they changed weigh now, less what those weighed before the
    block. It writes the entry of a contract, so that nothing changes one
    without being weighed. Only that contract is weighed, and what it
    weighs is kept from one call to the next: the rest of the state is not
    read. A contract that shrinks gives its bytes back, so the sum is the
    same in whatever order the block holds its calls."""

    def __init__(self, contracts: dict, bound: int) -> None:
        self.contracts, self.bound = contracts, bound
        self.weights: dict[str, int] = {}
        self.added = 0

    def write(self, address: str, entry: dict) -> bool:
        """The entry that an execution gives a contract, recorded; or
        `False` and nothing changed, when it alone adds more than the bound."""
        if address not in self.weights:
            self.weights[address] = _weight(self.contracts[address]) if address in self.contracts else 0
        weight = _weight(entry)
        by = weight - self.weights[address]
        if by > self.bound:
            return False
        self.contracts[address], self.weights[address] = entry, weight
        self.added += by
        return True

    def back(self, address: str, added: int) -> None:
        """The last execution on a contract is taken back: the block had
        added `added` bytes before it."""
        self.weights[address] -= self.added - added
        self.added = added


def _unpaid(state: Mapping[str, Any], balances: Mapping[str, int], nonces: Mapping[str, int],
            tx: Mapping[str, Any], free: bool = False) -> Optional[str]:
    """The rule of what a block charges that one transaction breaks when
    its turn comes, which makes its block invalid, or nothing: it changes
    nothing, and `_pay` charges it.

    A transaction that breaks several of these rules makes its block
    invalid by each of them, and the document sets no order among them.
    The one named here is the first of this order: the floor, the
    treasury, the chain, the nonce, the fee. The floor is not asked of a
    transaction that is `free` of it (`free_of_the_floor`)."""
    parameters, sender, fee = state["parameters"], tx["sender"], tx["fee"]
    if parameters["fee_floor_enabled"] and not free:
        if fee < parameters["fee_floor_base"] + parameters["fee_floor_per_byte"] * schemas.transaction_size(tx):
            return "fee_under_floor"
    if sender == state["treasury_address"]:
        return "sent_by_treasury"
    if tx["chain_id"] != state["chain_id"]:
        return "wrong_chain"
    # The nonce is the number of transactions of the sender applied so far. The last one a state can hold is
    # 2^63 - 1: a sender that has reached it sends nothing more.
    if tx["nonce"] != nonces.get(sender, 0) or tx["nonce"] == INT_MAX:
        return "wrong_nonce"
    if balances.get(sender, 0) < fee:
        return "unpaid_fee"
    return None


def _pay(balances: dict, nonces: dict, proposer: str, tx: Mapping[str, Any]) -> None:
    """A transaction that `_unpaid` lets through is charged: its fee moves
    to the proposer, and its sender takes its next nonce."""
    _move(balances, tx["sender"], -tx["fee"])
    _move(balances, proposer, tx["fee"])
    nonces[tx["sender"]] = tx["nonce"] + 1


def _charge(state: Mapping[str, Any], balances: dict, nonces: dict, proposer: str,
            tx: Mapping[str, Any]) -> Optional[str]:
    """Charges one transaction when its turn comes: the rule it breaks,
    which makes its block invalid, or nothing once its fee has moved to
    the proposer and its sender has taken its next nonce."""
    rule = _unpaid(state, balances, nonces, tx)
    if rule is None:
        _pay(balances, nonces, proposer, tx)
    return rule


def _transfer(balances: dict, tx: Mapping[str, Any]) -> bool:
    """A transfer that has paid: whether its sender held the amount, which then moved."""
    if balances.get(tx["sender"], 0) < tx["amount"]:
        return False
    _move(balances, tx["sender"], -tx["amount"])
    _move(balances, tx["recipient"], tx["amount"])
    return True


def charge(state: Mapping[str, Any], proposer: str, transactions: Sequence[Mapping[str, Any]]) -> dict:
    """What a block of transfers does to the balances and the nonces of a
    state, or the rule that makes it invalid. `state` holds `chain_id`,
    `treasury_address`, `parameters`, `balances` and `nonces`.

    The whole block is weighed first. Then each transaction pays its fee
    to the proposer and takes the next nonce of its sender, whatever its
    operation does next: a transfer whose sender does not hold the amount
    fails, stays in the block, and has paid."""
    if _too_large(state["parameters"], transactions):
        return {"valid": False, "rule": "block_too_large"}
    balances, nonces = dict(state["balances"]), dict(state["nonces"])
    failed = []
    for position, tx in enumerate(transactions):
        rule = _charge(state, balances, nonces, proposer, tx)
        if rule is not None:
            return {"valid": False, "rule": rule, "at": position}
        if not _transfer(balances, tx):
            failed.append(position)
    return {"valid": True, "balances": balances, "nonces": nonces, "failed": failed}


# ---------------------------------------------------------------------------
# Section 9.16: the key a first transaction carries
# ---------------------------------------------------------------------------


class _Known:
    """The public keys of a key registry that signed what recorded them
    (`kern_state.proved`): those of every address, its earlier keys among
    them. They are read off the registry the first time a block looks for
    one, as the transactions before it left the registry, and each key of
    that sort the block records afterwards is added. A block looks through
    the registry that way once at most, however many keys it looks for,
    and never for a key that it compares with those of one address alone
    (`_has_had`). This is no part of the state: the state holds the
    registry (section 9.14), and the root reads it. `departed` holds the
    levels of the first emergency blocks of the state."""

    def __init__(self, registry: Mapping[str, Any], departed: Sequence[int] = ()) -> None:
        self.registry, self.departed = registry, departed
        self.texts: Optional[set[str]] = None
        self.rescues = 0                              # those the block has taken (section 9.36)

    def holds(self, text: str) -> bool:
        """Whether an address has recorded this public key, given by its
        text, by something that the key signed."""
        if self.texts is None:
            self.texts = {entry["public_key"] for entries in self.registry.values() for entry in entries
                          if kern_state.proved(entry, self.departed)}
        return text in self.texts

    def recorded(self, text: str) -> None:
        """A public key the block has just recorded, by something that it signed."""
        if self.texts is not None:
            self.texts.add(text)

    def forgotten(self, text: str) -> None:
        """A public key the block had just recorded, taken back out of the registry."""
        if self.texts is not None:
            self.texts.discard(text)

    def took(self) -> None:
        """A rescue that the block has just taken."""
        self.rescues += 1


def _has_had(registry: Mapping[str, Any], holder: str, text: str) -> bool:
    """Whether an address has this public key, given by its text, among
    its own. A key that nothing proves its address to hold, one that a
    declaration or a rescue names, is compared with those alone (section
    9.14)."""
    return any(entry["public_key"] == text for entry in registry.get(holder, ()))


def _departed(before: Mapping[str, Any]) -> Sequence[int]:
    """The levels of the first emergency blocks of a state, or of the
    tables of one: none where they hold no history of the regimes."""
    return continuity.departures(before) if "regimes" in before else ()


def _key_rule(network_id: bytes, registry: Mapping[str, Any], tx: Mapping[str, Any],
              known: Optional[_Known]) -> Optional[str]:
    """Looks at the two keys a transaction carries, on the registry as the
    transactions before it left it: the rule it breaks, the first one in
    the order of the document, which makes its block invalid, or nothing.
    It records nothing: `_record` does. `known` is None for a rescue: it
    is signed by the backup key alone, the public key it carries is bound
    to its sender by the address, their hash, and is compared with no key
    of another.

    A text form is the one spelling of its key (note, section 5), so two
    keys of a registry are the same key exactly when their texts are."""
    sender = tx["sender"]
    if "public_key" not in tx:
        return None if sender in registry else "key_missing"
    if sender in registry:
        return "key_carried_again"
    scheme, public_key = keys.key_of_text(tx["public_key"])
    if keys.account_address(network_id, public_key, keys.backup_key_from_text(tx["backup_key"]), scheme) != sender:
        return "key_of_another"
    if not keys.SCHEMES[scheme].key_is_valid(public_key):
        return "not_a_key"
    # The public key alone: two addresses may have the same backup key.
    if known is not None and known.holds(tx["public_key"]):
        return "key_known"
    return None


def _record(registry: dict, level: int, tx: Mapping[str, Any], known: Optional[_Known]) -> None:
    """The two keys a transaction carries, once `_key_rule` lets them
    through, recorded for its sender from the level of the block."""
    if "public_key" in tx:
        registry[tx["sender"]] = [{"from": level, "public_key": tx["public_key"], "backup_key": tx["backup_key"]}]
        if known is not None:
            known.recorded(tx["public_key"])


def _key(network_id: bytes, registry: dict, level: int, tx: Mapping[str, Any], known: _Known) -> Optional[str]:
    """Looks at the two keys a transaction carries: the rule it breaks,
    which makes its block invalid, or nothing once the keys it carries
    are recorded from the level of the block."""
    rule = _key_rule(network_id, registry, tx, known)
    if rule is None:
        _record(registry, level, tx, known)
    return rule


def first_keys(network_id: bytes, before: Mapping[str, Any], transactions: Sequence[Mapping[str, Any]]) -> dict:
    """What the transactions of a block do to the key registry, or the rule
    that makes the block invalid. `before` holds the level of the block
    (`level`) and `keys`, and `regimes` where the network has known an
    emergency. The second transaction of a new account finds the keys its
    first one recorded."""
    registry = copy.deepcopy(before["keys"])
    known = _Known(registry, _departed(before))
    for position, tx in enumerate(transactions):
        rule = _key(network_id, registry, before["level"], tx, known)
        if rule is not None:
            return {"valid": False, "rule": rule, "at": position}
    return {"valid": True, "keys": registry}


def signing_key(state: Mapping[str, Any], holder: str, level: int, authorizes_at: Optional[int] = None,
                lifted: bool = False) -> Optional[tuple[int, bytes]]:
    """The key a signature of `holder` at `level` verifies with, and its
    scheme, or none when no signature of it counts (section 9.14):

    - the key is the one the registry holds for that level;
    - its scheme signs for that address at that level: the status the
      scheme has then says so, and in an emergency or after it a validator
      signs with scheme 3 and any other address with scheme 2;
    - no key built on hash functions of a validator that a pair of
      declarations has silenced in the crisis of the record signs anything
      (section 9.31);
    - it signs still at `authorizes_at`, the level of the block that reads
      the signature, when that is another one: a vote quoted as evidence
      once its scheme is retired authorizes nothing;
    - no hybrid signature of a validator counts while a declaration of it
      stands, from the level after the block that includes the declaration
      to the block that includes its withdrawal, unless it is `lifted`:
      the signature is one for the block that carries the withdrawal,
      which `lifted_by` says."""
    key = kern_state.key_at(state, holder, level)
    if key is None:
        return None
    scheme = key[0]
    if (keys.SCHEMES[scheme].family == keys.EVERYDAY and not lifted
            and emergency.declared(state["emergency"], holder, level)):
        return None
    if keys.SCHEMES[scheme].family == keys.HASH and emergency.is_silenced(state["emergency"], holder):
        return None
    if not all(continuity.signs(state, holder, scheme, at) for at in {level, authorizes_at or level}):
        return None
    return key


def batch_signed(network_id: bytes, state: Mapping[str, Any], batch: Mapping[str, Any], level: int) -> bool:
    """Whether a rollup batch read at `level` is signed by its sequencer
    (section 9.20): its signature verifies with the key a signature of
    that address verifies with at that level (`signing_key`), as that of
    any other object of the profile. So a batch of a sequencer whose scheme
    is retired counts no more, nor one of a validator while a declaration
    of it stands. `batch` has the form of section 9.20, and `state` is the
    state on which the batch is read. No transaction of version 1 carries
    a batch: who takes one asks this function, and `kern.rollup` is given
    the key.

    The signature of a batch is a hybrid one. A sequencer whose key is
    built on hash functions signs none: the form of section 9.20 has no
    place for its signature."""
    key = counted_key(state, batch["sequencer"], level, batch["signature"])
    return key is not None and schemas.verify_batch(network_id, batch, key)


def counted_key(state: Mapping[str, Any], holder: str, level: int, signature: str,
                 authorizes_at: Optional[int] = None, lifted: bool = False) -> Optional[bytes]:
    """The key that `signature`, a text, of `holder` at `level` verifies
    with: that of `signing_key`, when its scheme is the one the text
    names, or none."""
    key = signing_key(state, holder, level, authorizes_at, lifted)
    return None if key is None or not _of_scheme(signature, key[0]) else key[1]


def past_key(state: Mapping[str, Any], holder: str, level: int, signature: str,
             authorizes_at: Optional[int] = None) -> Optional[bytes]:
    """The key that `signature`, a text, of `holder` at `level` verifies
    with, or none, on a state that the block of that level or a later one
    has left (section 9.14). It is that of `counted_key`, and the
    signature of a validator for the level of the block that included its
    withdrawal counts: it is one for that block. `authorizes_at` is the
    level of the block that a report which quotes the signature is in
    (section 9.17), and nothing for a signature that is read as history,
    in a block that is final."""
    lifted = emergency.withdrawn_in(state["emergency"], holder, level)
    return counted_key(state, holder, level, signature, authorizes_at, lifted)


def _of_scheme(signature: str, scheme: int) -> bool:
    try:
        return keys.scheme_of_signature(signature).number == scheme
    except ValueError:
        return False


def sender_key(state: Mapping[str, Any], level: int, tx: Mapping[str, Any]) -> Optional[bytes]:
    """The key of the sender of a transaction at the level of its block,
    once the rules of the keys hold for it: the one it carries, which is
    recorded from that level, or the one the registry holds. A key that a
    rotation of this block recorded is current from the next level: it
    signs nothing here. The rules of `signing_key` hold for both, and one
    more: a declaration of the sender that this block includes, which it
    takes before its transactions, already stands for them, and one whose
    withdrawal it includes stands for them still (section 9.14)."""
    sender = tx["sender"]
    if _of_scheme(tx["signature"], keys.SCHEME) and emergency.declared_in(state["emergency"], sender, level):
        return None
    if "public_key" in tx:
        held = {**state, "keys": {sender: [{"from": level, "public_key": tx["public_key"]}]}}
        return counted_key(held, sender, level, tx["signature"])
    return counted_key(state, sender, level, tx["signature"])


def _goes_to_a_scheme_that_signs(state: Mapping[str, Any], level: int, tx: Mapping[str, Any]) -> bool:
    """Whether the new key of a `rotate_key` is of a scheme that signs for
    its sender at the level of the block: the second signature of a
    rotation to a retired scheme counts for nothing (section 9.14)."""
    if tx["kind"] != "rotate_key":
        return True
    return continuity.signs(state, tx["sender"], keys.scheme_of_key(tx["params"]["new_public_key"]).number, level)


def _signed(network_id: bytes, key: Optional[bytes], tx: Mapping[str, Any]) -> bool:
    """The eighth rule of what a block charges: the signature of a
    transaction verifies with the key of its sender at the level of the
    block, and in a `rotate_key` the second signature verifies with the new
    key, in the context `kern.rotate` (note, sections 6.3 and 6.4), and,
    for a validator between two keys built on hash functions, the new
    backup key proves that it is held (`emergency.proves_possession`). A
    `rescue_key` verifies with the backup key of its sender, in the
    context `kern.rescue` (note, section 6.6)."""
    if tx["kind"] == "rescue_key":
        return key is not None and emergency.verify_rescue(network_id, tx, key)
    if key is None or not schemas.verify_transaction(network_id, tx, key):
        return False
    return tx["kind"] != "rotate_key" or (
        schemas.verify_rotation(network_id, tx) and emergency.proves_possession(network_id, tx))


# ---------------------------------------------------------------------------
# Section 9.16: what a rotation does
# ---------------------------------------------------------------------------


def _named(record: Optional[Mapping[str, Any]], holder: str) -> frozenset[str]:
    """The backup keys, as texts, that the record of an emergency holds in
    its table for an address, of any crisis: keys that address has had
    (section 9.16)."""
    return frozenset() if record is None else emergency.backup_keys_had(record, holder)


def _rotate(registry: dict, level: int, tx: Mapping[str, Any], known: _Known,
            named: frozenset[str] = frozenset()) -> str:
    """A `rotate_key` on the key registry, in the block of a level:
    `rotated`, or the rule that makes it fail, the first one broken in the
    order of the document, in which case nothing has changed. `named` are
    the backup keys that the withdrawals of the record of an emergency
    named for its sender: its sender has had them, as it has had those of
    the registry.

    Raises ValueError on what no block holds: a sender that has no key,
    and a new key that does not pass the check made of a key before it is
    recorded. No signature verifies with such a key, so the block that
    holds a rotation to it is invalid by its second signature."""
    sender, params = tx["sender"], tx["params"]
    mine = registry.get(sender)
    if not mine:
        raise ValueError("a sender without a key: no block applies its rotation")
    fresh, new_key = keys.key_of_text(params["new_public_key"])
    if not keys.SCHEMES[fresh].key_is_valid(new_key):
        raise ValueError("a new key that passes no check: its second signature verifies nothing, and no block holds it")
    if _has_had(registry, sender, params["new_public_key"]) or known.holds(params["new_public_key"]):
        return "key_recorded"
    for entry in mine:
        scheme, earlier = keys.key_of_text(entry["public_key"])
        if scheme != keys.SCHEME or fresh != keys.SCHEME:
            continue                                        # a key built on hash functions has no parts
        new_parts, had = kern_state.key_parts(new_key), kern_state.key_parts(earlier)
        if new_parts[0] == had[0] or new_parts[1] == had[1]:
            return "earlier_part"
    if any(entry.get("backup_key") == params["new_backup_key"] for entry in mine) or params["new_backup_key"] in named:
        return "earlier_backup_key"
    if mine[-1]["from"] > level:
        return "rotated_already"
    if level + 1 > INT_MAX:
        return "level_out_of_range"
    mine.append({"from": level + 1, "public_key": params["new_public_key"], "backup_key": params["new_backup_key"]})
    known.recorded(params["new_public_key"])
    return "rotated"


def rotate(network_id: bytes, before: Mapping[str, Any], transactions: Sequence[Mapping[str, Any]]) -> dict:
    """What the rotations of a block do to the key registry. `before` holds
    the level of the block (`level`) and `keys`, and, when it holds
    `emergency`, the record of an emergency of the state, whose
    withdrawals name backup keys their address has had, and `regimes` its
    history where the network has known an emergency; the transactions
    are whole `rotate_key` transactions. Each one is looked at on the
    registry as those before it left it.

    Returns what each one did, `rotated` or the rule that makes it fail,
    then the registry as they leave it. A rotation that fails stays in its
    block. No signature is verified here."""
    registry, record = copy.deepcopy(before["keys"]), before.get("emergency")
    known = _Known(registry, _departed(before))
    did = [_rotate(registry, before["level"], tx, known, _named(record, tx["sender"])) for tx in transactions]
    return {"did": did, "keys": registry}


# ---------------------------------------------------------------------------
# Section 9.16: deciding proposals
# ---------------------------------------------------------------------------


def decide(before: Mapping[str, Any], protocol: Sequence[Mapping[str, Any]],
           treasury: Sequence[Mapping[str, Any]]) -> dict:
    """What the proposals that are decided at a level do, each one settled
    before the next is looked at: the protocol track first, then the
    treasury track, each list in its order. `before` holds `parameters`,
    `state_root_function`, what the treasury holds (`treasury`) and the two
    bonds. A protocol proposal is its `payload` and whether its vote
    passes; a treasury proposal is the phase that ends, `voting` or
    `passed`, and when its vote ends whether it passes.

    Returns the phase each one is in afterwards and what `before` has
    become, with what was burned. Nothing is paid here: a treasury
    proposal whose vote passes waits for a guardian (`guard`)."""
    parameters = dict(before["parameters"])
    function, held, burned = before["state_root_function"], before["treasury"], 0
    protocol_phases, treasury_phases = [], []
    for proposal in protocol:
        changed = {**parameters, **proposal["payload"].get("params", {})}
        if proposal["passes"] and changed["i_min_ppm"] <= changed["i_max_ppm"] \
                and kern_state.largest_floor(changed) <= kern_state.FEE_FLOOR_CAP:
            parameters, function = changed, proposal["payload"].get("to", function)
            protocol_phases.append("activated")
            continue
        bond = before["protocol_bond"]                  # half of a lost bond is burned, rounded down
        burned += bond // 2
        held += bond - bond // 2
        protocol_phases.append("rejected")
    for proposal in treasury:
        if proposal["phase"] == "voting" and proposal["passes"]:
            treasury_phases.append("passed")
            continue
        bond = before["treasury_bond"]
        burned += bond // 2
        held += bond - bond // 2
        treasury_phases.append("rejected")
    return {"protocol": protocol_phases, "treasury": treasury_phases, "parameters": parameters,
            "state_root_function": function, "treasury_holds": held, "burned": burned}


# ---------------------------------------------------------------------------
# Section 9.16: what a guardian does
# ---------------------------------------------------------------------------


def guard(before: Mapping[str, Any], operations: Sequence[Mapping[str, Any]]) -> dict:
    """What the transactions of guardians in a block do to the payments
    that wait. `before` holds the level of the block (`level`), the
    `guardians`, what the treasury holds (`treasury`), `treasury_bond`,
    `guardian_delay_blocks` and the treasury proposals by identifier
    (`payments`): each one its `phase`, the level at which its vote ended
    (`voted`), the sum of its amounts (`total`), the part of that sum
    whose recipient is the treasury itself (`to_itself`) and `released_by`
    where there is one. An operation is its `sender`, its `kind` and the
    `proposal_id` it names.

    Returns what each operation did, `paid`, `recorded` or `cancelled`, or
    the rule that makes it fail; then what the treasury holds, what was
    burned, and each payment as the operations leave it."""
    guardians, bond = before["guardians"], before["treasury_bond"]
    held, burned = before["treasury"], 0
    payments = {identifier: dict(payment) for identifier, payment in before["payments"].items()}
    did = []
    for operation in operations:
        sender, payment = operation["sender"], payments.get(operation["proposal_id"])
        if sender not in guardians:
            did.append("not_a_guardian")
        elif payment is None or payment["phase"] != "passed":
            did.append("not_waiting")
        elif operation["kind"] == "cancel_payment":
            if sender != guardians[0]:
                did.append("not_the_first")
                continue
            burned += bond // 2
            held += bond - bond // 2
            payment["phase"] = "rejected"
            payment.pop("released_by", None)
            did.append("cancelled")
        elif sender != guardians[0] and before["level"] < payment["voted"] + before["guardian_delay_blocks"]:
            did.append("too_early")
        elif sender != guardians[0] and payment.get("released_by") == sender:
            did.append("released_twice")
        elif sender != guardians[0] and "released_by" not in payment:
            payment["released_by"] = sender             # the first of two: a second guardian makes the payment
            did.append("recorded")
        elif payment["total"] > held:
            did.append("unfunded")
        else:
            held -= payment["total"] - payment["to_itself"]
            payment["phase"] = "executed"
            payment.pop("released_by", None)
            did.append("paid")
    return {"did": did, "treasury_holds": held, "burned": burned,
            "payments": {identifier: {name: payment[name] for name in ("phase", "released_by") if name in payment}
                         for identifier, payment in payments.items()}}


# ---------------------------------------------------------------------------
# Section 9.16: what a delegation does
# ---------------------------------------------------------------------------

DELEGATING_TABLES = ("balances", "validators", "delegations")


def _stake(tables: dict, level: int, constants: Mapping[str, int], tx: Mapping[str, Any],
           backers: Optional[_Backers] = None) -> str:
    """A `delegate_stake` or an `undelegate_stake` on the tables of a
    state, in the block of a level: `delegated`, `ending`, or the rule that
    makes it fail, in which case nothing has changed. `constants` holds what
    times an end: `backup_key_delay_blocks` and `weight_period_blocks`, by
    which the delegation weighs until the first boundary a wait later, and
    `delegation_unbonding_blocks`, how long it stays held after that. No
    weight moves here."""
    sender, balances = tx["sender"], tables["balances"]
    mine = tables["delegations"].get(sender)
    if tx["kind"] == "delegate_stake":
        validator, amount = tx["params"]["validator"], tx["amount"]
        if _validating(tables, validator) is None:
            return "no_such_validator"
        if validator == sender:
            return "own_validator"
        if mine is not None and mine["validator"] != validator:
            return "other_validator"
        if mine is not None and "ends_at" in mine:
            return "delegation_ending"
        if balances.get(sender, 0) < amount:
            return "stake_not_held"
        _move(balances, sender, -amount)
        first = mine is None
        if mine is None:
            mine = tables["delegations"][sender] = {"validator": validator, "amount": 0, "tranches": []}
        mine["amount"] += amount
        if mine["tranches"] and mine["tranches"][-1]["level"] == level:
            mine["tranches"][-1]["amount"] += amount    # one tranche for each level at which the sender delegated
        else:
            mine["tranches"].append({"level": level, "amount": amount})
        if backers is not None:
            backers.bonded(mine, first)
        return "delegated"
    if mine is None:
        return "no_delegation"
    if "ends_at" in mine:
        return "ending_already"
    ends_at = kern_state.matures_at(constants, level)
    if ends_at + constants["delegation_unbonding_blocks"] > INT_MAX:
        return "release_out_of_range"
    mine["ends_at"] = ends_at
    return "ending"


def delegate(before: Mapping[str, Any], operations: Sequence[Mapping[str, Any]]) -> dict:
    """What the delegations of a block do, and what asks for the end of
    one. `before` holds the level of the block (`level`),
    `weight_period_blocks`, `backup_key_delay_blocks`,
    `delegation_unbonding_blocks`, and the tables they read and write:
    `balances`, `validators` and `delegations`. An operation is its
    `sender`, its `kind` and, for a `delegate_stake`, its `amount` and its
    `params`.

    Returns what each operation did, `delegated` or `ending`, or the rule
    that makes it fail; then the tables as the operations leave them. A
    delegation that ends leaves `delegations` later (`mature`)."""
    tables = copy.deepcopy({name: before[name] for name in DELEGATING_TABLES})
    did = [_stake(tables, before["level"], before, operation) for operation in operations]
    return {"did": did, **tables}


# ---------------------------------------------------------------------------
# Section 9.16: what matures in a block, and what is released there
# ---------------------------------------------------------------------------

MATURING_TABLES = ("balances", "validators", "consensus_set", "delegations", "delegation_unbonding",
                   "pending_slashes")


def _share(amount: int) -> int:
    """What a slash takes of an amount: 30 parts in 100, rounded down."""
    return amount * 30 // 100


def _bites(tables: dict, backers: _Backers, offender: str, slashes: Sequence[Mapping[str, Any]], level: int,
           constants: Mapping[str, int]) -> list[tuple[int, int]]:
    """Slashes a validator for the offences of these slashes, one after the
    other, in the block of `level`: for each, what is taken of its stake,
    and of the tranches that answer for the offence, of what the one before
    left. A tranche answers when it was bonded at the level of the offence
    or before, in a delegation to the validator that stands, or in one that
    unbonds and stopped weighing at that level or after. For a slash that
    holds `ended_from`, a tranche answers too when it weighs, in a
    delegation that stands, by the last snapshot; or when it weighed, in one
    that stopped at `ended_from` or after.

    The weight of the validator loses what is taken of its stake, and of the
    tranches that the last snapshot counted in the delegations that stand.
    Each tranche is read once and goes through the slashes it answers for,
    which are independent of the other tranches: what is done is what the
    slashes do one by one. Only the delegations to that validator are read,
    and where the money goes is not said here."""
    snapshot = kern_state.last_snapshot(constants, level - 1)
    validator = next(entry for entry in tables["validators"] if entry["address"] == offender)
    taken, cut_off = [], [0] * len(slashes)
    for _ in slashes:
        taken.append(_share(validator["stake"]))
        validator["stake"] -= taken[-1]
    weighed, levels = sum(taken), sorted({slash["offence"] for slash in slashes})
    wide = [position for position, slash in enumerate(slashes) if "ended_from" in slash]
    answering: dict[tuple, list[int]] = {}                           # the slashes that a tranche goes through, in order
    standing, leaving = backers.of(offender)
    for holdings, stands in ((standing, True), (leaving, False)):
        for holding in holdings:
            ended = INT_MAX if stands else holding["unbonding_from"]
            last = bisect.bisect_right(levels, ended)
            for tranche in holding["tranches"]:
                had = left = tranche["amount"]
                voted = bool(wide) and (kern_state.weighs(constants, snapshot, tranche) if stands
                                        else kern_state.weighed(constants, holding, tranche))
                span = bisect.bisect_left(levels, tranche["level"]), last, voted and ended
                if span not in answering:
                    named = set(levels[span[0]:last])
                    answering[span] = [position for position, slash in enumerate(slashes) if slash["offence"] in named
                                       or voted and slash.get("ended_from", INT_MAX + 1) <= ended]
                for position in answering[span]:
                    cut = _share(left)
                    if cut == 0:                                     # nor do the ones after it take anything
                        break
                    cut_off[position] += cut
                    left -= cut
                if left < had:
                    tranche["amount"] = left
                    holding["amount"] -= had - left
                    if stands and kern_state.weighs(constants, snapshot, tranche):
                        weighed += had - left
    _lightened(tables, offender, weighed)
    backers.bitten(offender)
    return list(zip(taken, cut_off))


def slash_now(state: dict, offender: str, offence: int, backers: Optional[_Backers] = None) -> int:
    """Slashes a validator at once for an offence of a level, in the block
    that `state` is worked out for: a state on which the block is being
    done, already of its level, which this changes. For an offence whose
    proof no one makes with hybrid signatures alone: a slash that such
    signatures prove waits, and goes through `pending_slashes`. A block of an
    emergency calls it for each report it holds, and its first block for each
    fault of the instance (sections 9.33 and 9.35).

    It takes what a slash that bites takes (section 9.17), and the weight of
    the validator comes down the same way. Nobody receives anything: all of
    it is burned, and `total_supply` goes down by it. Gives what was
    burned. `backers` is the index of the block, when it has one."""
    constants, known = state["constants"], _Backers(state) if backers is None else backers
    (taken, cut_off), = _bites(state, known, offender, [{"offence": offence}], state["level"], constants)
    state["total_supply"] -= taken + cut_off
    return taken + cut_off


def _matured(tables: dict, level: int, constants: Mapping[str, int], backers: _Backers) -> dict:
    """Step 3 of a block, once its transactions are applied: what is due at
    its level.

    First the pending slashes bite, in the order of the list, each on what
    the one before left: a tenth of what one takes of the stake goes to its
    reporter, and the rest is burned. Then every delegation whose `ends_at`
    is the level of the block stops weighing, in the order of the addresses
    of the delegators: it leaves `delegations` for the end of
    `delegation_unbonding`, and its `release_at` is
    `delegation_unbonding_blocks` levels later. A slash finds the delegations that stop in its block.

    The weight of a validator loses what the last snapshot counted of what
    is gone. That snapshot is the last one taken: the one of an earlier
    level in the block that takes the next one, which it does later (step
    9). The delegations are looked through once, however much is due, and
    those of a validator once for all its slashes (`_bites`).

    Gives what each slash did (`bitten`), what they burned together
    (`burned`) and the delegators (`stopped`)."""
    snapshot, bitten = kern_state.last_snapshot(constants, level - 1), []
    due = [slash for slash in tables["pending_slashes"] if slash["due"] == level]
    if due:
        tables["pending_slashes"] = [slash for slash in tables["pending_slashes"] if slash["due"] != level]
    # The slashes of one validator read nothing that those of another write: each validator takes its own together.
    biting: dict[str, list] = {}
    for slash in due:
        _under(biting, slash["validator"], slash)
    took = {validator: iter(_bites(tables, backers, validator, slashes, level, constants))
            for validator, slashes in biting.items()}
    for slash in due:
        taken, cut_off = next(took[slash["validator"]])
        _move(tables["balances"], slash["reporter"], taken // 10)
        bitten.append({"validator": slash["validator"], "reporter": slash["reporter"], "received": taken // 10,
                       "burned": taken - taken // 10 + cut_off})
    stopped = backers.ending(level)
    for delegator in stopped:
        holding = tables["delegations"].pop(delegator)
        del holding["ends_at"]
        tables["delegation_unbonding"].append({
            "delegator": delegator, **holding, "unbonding_from": level,
            "release_at": level + constants["delegation_unbonding_blocks"]})
        _lightened(tables, holding["validator"], kern_state.counted(constants, snapshot, holding["tranches"]))
    return {"bitten": bitten, "burned": sum(slash["burned"] for slash in bitten), "stopped": stopped}


def _release(tables: dict, level: int, constants: Mapping[str, int]) -> list[str]:
    """Step 6 of a block: a delegation whose `release_at` has come returns
    to its delegator, unless a pending slash reaches it
    (kern.state.still_held). Gives those delegators, in the order of the
    list.

    Past its `release_at`, a delegation is looked at again at the boundaries
    alone. What reaches it leaves the queue there, and nothing that enters
    the queue after that level reaches it: `delegation_unbonding_blocks` is
    longer than the window of the reports."""
    boundary = level % constants["weight_period_blocks"] == 0
    due = [leaving for leaving in tables["delegation_unbonding"]
           if leaving["release_at"] == level or boundary and leaving["release_at"] < level]
    if not due:
        return []
    back = [leaving for leaving, held in zip(due, kern_state.still_held(constants, tables, due)) if not held]
    for leaving in back:
        _move(tables["balances"], leaving["delegator"], leaving["amount"])
    gone = {id(leaving) for leaving in back}
    tables["delegation_unbonding"] = [leaving for leaving in tables["delegation_unbonding"] if id(leaving) not in gone]
    return [leaving["delegator"] for leaving in back]


def mature(before: Mapping[str, Any]) -> dict:
    """What matures in the block of a level, and then what is released
    there: the steps 3 and 6 of a block, on the tables that its
    transactions left. `before` holds the level of the block (`level`),
    `weight_period_blocks`, `backup_key_delay_blocks`,
    `delegation_unbonding_blocks`, and the tables they read and write:
    `balances`, `validators`, `consensus_set`, `delegations`,
    `delegation_unbonding` and `pending_slashes`.

    Returns what each slash that was due did (`bitten`): its validator, its
    reporter, what the reporter received and what was burned; what they
    burned together (`burned`); the delegators whose delegation stops
    weighing (`stopped`) and those whose delegation returns (`released`),
    each in the order in which it is done; then the tables afterwards."""
    tables = copy.deepcopy({name: before[name] for name in MATURING_TABLES})
    done = _matured(tables, before["level"], before, _Backers(tables))
    released = _release(tables, before["level"], before)
    return {**done, "released": released, **tables}


def departure_cancels(state: Mapping[str, Any]) -> dict:
    """What a state becomes of what hybrid signatures asked for and that
    still waits, when an emergency starts from it (note, section 6.6): the
    first emergency block does this first, on the state after its parent
    (section 9.35).

    Every pending slash falls. A tranche that the last snapshot did not
    count returns to its delegator, and a delegation that keeps none leaves
    `delegations`. A delegation whose end is asked stands, and its end is
    gone. A delegation that a slash held past its `release_at` returns,
    since nothing holds it any longer: no block of an emergency has to look
    for it. Nothing else moves, so that no weight does: what returns was
    counted by no snapshot, and a weight is what the last one counted
    (section 9.12). The state it is given does not change."""
    tables = copy.deepcopy(dict(state))
    constants, balances = tables["constants"], tables["balances"]
    snapshot = kern_state.last_snapshot(constants, tables["level"])
    for delegator in list(tables["delegations"]):
        holding = tables["delegations"][delegator]
        holding.pop("ends_at", None)
        counts = kern_state.counted(constants, snapshot, holding["tranches"])
        _move(balances, delegator, holding["amount"] - counts)
        holding["amount"] = counts
        holding["tranches"] = [tranche for tranche in holding["tranches"]
                               if kern_state.weighs(constants, snapshot, tranche)]
        if counts == 0:
            del tables["delegations"][delegator]
    tables["pending_slashes"] = []
    for leaving in tables["delegation_unbonding"]:
        if leaving["release_at"] <= tables["level"]:
            _move(balances, leaving["delegator"], leaving["amount"])
    tables["delegation_unbonding"] = [leaving for leaving in tables["delegation_unbonding"]
                                      if leaving["release_at"] > tables["level"]]
    return tables


# ---------------------------------------------------------------------------
# Section 9.16: proposals and votes
# ---------------------------------------------------------------------------

OPEN_VOTES = {"protocol": ("exploration", "adoption"), "treasury": ("voting",)}


def _governing_rule(network_id: bytes, tables: Mapping[str, Any], bonds: Mapping[str, Any], held: int,
                    tx: Mapping[str, Any]) -> Optional[str]:
    """The rule that makes a `governance_propose` or a `governance_vote`
    fail on the tables of a state, the first one broken in the order of the
    document, or nothing. `held` is the balance of its sender once it has
    paid. It changes nothing."""
    params, track = tx["params"], tx["params"]["track"]
    proposals = tables["governance"][track]
    validates = _validating(tables, tx["sender"]) is not None
    if tx["kind"] == "governance_propose":
        if track == "protocol" and not validates:
            return "not_by_a_validator"
        identifier = schemas.proposal_id(network_id, tx).hex()
        if any(proposal["proposal_id"] == identifier for proposal in proposals):
            return "known_proposal"
        rates: Mapping[str, Any] = params["payload"].get("params", {})
        if "i_min_ppm" in rates and "i_max_ppm" in rates and rates["i_min_ppm"] > rates["i_max_ppm"]:
            return "crossed_rates"
        if kern_state.largest_floor(rates) > kern_state.FEE_FLOOR_CAP:
            return "floor_above_its_cap"
        return "bond_not_held" if held < bonds[track + "_bond"] else None
    if not validates:
        return "voter_not_a_validator"
    named = next((proposal for proposal in proposals if proposal["proposal_id"] == params["proposal_id"]), None)
    if named is None:
        return "unknown_proposal"
    return "vote_not_open" if named["phase"] not in OPEN_VOTES[track] else None


GOVERNING = ("governance_propose", "governance_vote")


def may_be_free_of_the_floor(state: Mapping[str, Any], sender: str, kind: str) -> bool:
    """What `free_of_the_floor` asks first, and can be asked of a
    transaction that is not read: it is of a kind of the governance, and
    its sender is a validator. No other transaction is free."""
    return kind in GOVERNING and _validating(state, sender) is not None


def free_of_the_floor(network_id: bytes, state: Mapping[str, Any], tx: Mapping[str, Any]) -> bool:
    """Whether a transaction pays no fee floor on a state, when its turn
    comes (section 9.16): the proposal of a validator, whose bond is held,
    and its first vote in a phase of a proposal, when the governance takes
    them. A floor that a vote has set out of reach is then undone by a
    vote. What is free is bounded: a bond for each proposal, and one vote of
    each validator in each phase. Any other transaction pays, a second vote
    and one that would fail among them. The mempool of a node reads this
    rule too (kern.ledger)."""
    if not may_be_free_of_the_floor(state, tx["sender"], tx["kind"]):
        return False
    held, constants = state["balances"].get(tx["sender"], 0) - tx["fee"], state["constants"]
    if _governing_rule(network_id, state, constants, held, tx) is not None:
        return False
    if tx["kind"] == "governance_propose":
        return True
    params = tx["params"]
    named = next(proposal for proposal in state["governance"][params["track"]]
                 if proposal["proposal_id"] == params["proposal_id"])
    return tx["sender"] not in (named["votes"] if params["track"] == "treasury" else named[named["phase"] + "_votes"])


def _govern(network_id: bytes, tables: dict, bonds: Mapping[str, Any], level: int, tx: Mapping[str, Any]) -> str:
    """A `governance_propose` or a `governance_vote` on the tables of a
    state, in the block of a level: `submitted`, `voted`, or the rule that
    makes it fail, in which case nothing has changed. `bonds` holds
    `protocol_bond` and `treasury_bond`."""
    sender, params, balances = tx["sender"], tx["params"], tables["balances"]
    track = params["track"]
    proposals = tables["governance"][track]
    rule = _governing_rule(network_id, tables, bonds, balances.get(sender, 0), tx)
    if rule is not None:
        return rule
    if tx["kind"] == "governance_propose":
        payload, bond = params["payload"], bonds[track + "_bond"]
        identifier = schemas.proposal_id(network_id, tx).hex()
        _move(balances, sender, -bond)
        proposal = {"proposal_id": identifier, "submitter": sender, "payload": copy.deepcopy(payload),
                    "submitted_at": level, "phase": "submitted"}
        if track == "protocol":
            proposal.update(exploration_votes={}, adoption_votes={}, double_votes=[])
        else:
            proposal["votes"] = {}
        proposals.append({**proposal, "bond": bond})
        return "submitted"
    named = next(proposal for proposal in proposals if proposal["proposal_id"] == params["proposal_id"])
    phase = named["phase"]
    if track == "treasury":
        named["votes"][sender] = params["vote"]         # the last vote of a validator replaces its first
        return "voted"
    votes = named[phase + "_votes"]
    if sender not in votes:
        votes[sender] = params["vote"]                  # the first vote of a phase stands
    elif votes[sender] != params["vote"] and not any(double["voter"] == sender and double["phase"] == phase
                                                     for double in named["double_votes"]):
        # A vote that contradicts the first one does not replace it: it is recorded, once, and can be reported.
        named["double_votes"].append({"voter": sender, "phase": phase, "level": level, "reported": False})
    return "voted"


def govern(network_id: bytes, before: Mapping[str, Any], operations: Sequence[Mapping[str, Any]]) -> dict:
    """What the proposals and the votes of a block do. `before` holds the
    level of the block (`level`), `protocol_bond`, `treasury_bond`, and the
    tables they read and write: `balances`, `validators` and `governance`.
    An operation is its `sender`, its `kind` and its `params`.

    Returns what each operation did, `submitted` or `voted`, or the rule
    that makes it fail; then `balances` and `governance` as the operations
    leave them."""
    tables = copy.deepcopy({name: before[name] for name in ("balances", "validators", "governance")})
    did = [_govern(network_id, tables, before, before["level"], operation) for operation in operations]
    return {"did": did, "balances": tables["balances"], "governance": tables["governance"]}


# ---------------------------------------------------------------------------
# Section 9.16: what an attestation does
# ---------------------------------------------------------------------------


def _attest(network_id: bytes, tables: dict, level: int, tx: Mapping[str, Any]) -> str:
    """An `attest` or a `revoke_attestation` on the tables of a state, in
    the block of a level: `attested`, `revoked`, or the rule that makes it
    fail, in which case nothing has changed."""
    sender, params, attestations = tx["sender"], tx["params"], tables["attestations"]
    if tx["kind"] == "attest":
        if tables["balances"].get(sender, 0) < tx["amount"]:
            return "amount_not_held"
        identifier = schemas.attestation_id(network_id, tx).hex()
        if identifier in attestations:
            # The identifier holds the nonce of the transaction: a sender has one transaction under a nonce.
            raise ValueError("two attestations of one sender under one nonce: no block holds them")
        _move(tables["balances"], sender, -tx["amount"])
        attestations[identifier] = {"issuer": sender, "schema_id": params["schema_id"], "subject": params["subject"],
                                    "claim": copy.deepcopy(params["claim"]), "bond": tx["amount"],
                                    "issued_at": level, "slashed": False}
        return "attested"
    named = attestations.get(params["attestation_id"])
    if named is None:
        return "unknown_attestation"
    if named["issuer"] != sender:
        return "not_the_issuer"
    if "revoked_at" in named:
        return "revoked_already"
    if named["slashed"]:
        return "slashed_attestation"
    named["revoked_at"] = level                         # the bond returns later, at step 5 of a block
    return "revoked"


def attest(network_id: bytes, before: Mapping[str, Any], operations: Sequence[Mapping[str, Any]]) -> dict:
    """What the attestations of a block do, and their revocations. `before`
    holds the level of the block (`level`), `balances` and `attestations`.
    An operation is its `sender`, its `kind`, its `params` and, for an
    `attest`, its `nonce` and its `amount`.

    Returns what each operation did, `attested` or `revoked`, or the rule
    that makes it fail; then the two tables as the operations leave them."""
    tables = copy.deepcopy({name: before[name] for name in ("balances", "attestations")})
    did = [_attest(network_id, tables, before["level"], operation) for operation in operations]
    return {"did": did, **tables}


# ---------------------------------------------------------------------------
# Section 9.16: what a contract does. Everything around the language is
# written here; what the language says is asked of its interpreter.
# ---------------------------------------------------------------------------

DEFAULTS = {"int": 0, "bool": False, "string": ""}       # a field of the type `address` has none


Read = Callable[[str], Any]                              # the code of a contract, read by the language


def _declares(question: Mapping[str, Any], read: Read) -> Optional[dict]:
    """The fields a code declares, each with its type, or nothing when the language refuses the code."""
    contract = read(question["code"])
    if type_check(question["code"], contract):
        return None
    return {field.name: field.type_ for field in contract.storage_schema}


def _takes(question: Mapping[str, Any], read: Read) -> Optional[dict]:
    """The parameters of an entry point, each with its type, or nothing
    when the contract has no entry point of that name. A view is not one."""
    entry = read(question["code"]).functions.get(question["entry"])
    if entry is None or entry.kind != "entry":
        return None
    return {parameter.name: parameter.type_ for parameter in entry.params}


def _holds(question: Mapping[str, Any], read: Read) -> bool:
    """Whether the invariants of a contract hold on its first storage."""
    given = question["receives"]
    kept = skald.interpret_origination(question["code"], copy.deepcopy(given["storage"]), sender=given["sender"],
                                       self_addr=given["self"], balance=given["balance"],
                                       contract=read(question["code"]))
    return kept == given["storage"] and given["amount"] == 0


def _leaves(question: Mapping[str, Any], read: Read) -> dict:
    """The storage an execution leaves."""
    given = question["receives"]
    return skald.interpret_call(question["code"], copy.deepcopy(given["storage"]), question["entry"],
                                copy.deepcopy(question["params"]), sender=given["sender"], amount=given["amount"],
                                self_addr=given["self"], balance=given["balance"], contract=read(question["code"]))


_ASKED = {"declares": _declares, "takes": _takes, "holds": _holds, "leaves": _leaves}


class NodeInterpreter:
    """What the language says of the transactions of a block, asked of the
    interpreter of the node (kern.skald), question by question: the
    interpreter that `apply`, `transition` and a `Building` take unless
    they are given another, and the one of the node.

    A question is what an origination or a call asks: `declares`, the
    fields of a code; `holds`, whether its invariants hold on what the
    check is given (`receives`); `takes`, the parameters of an entry
    point; `leaves`, the storage an execution leaves, given what it
    receives. The interpreter answers, or refuses by an error of the
    language (kern.skald.SkaldError), and then the operation fails. Nothing
    else it raises is an answer: a lack of memory, a recursion deeper than
    the stack of the process, a defect, depends on the machine or on the
    node and not on the block. It fails no operation, and goes up to
    whoever applies the block, which does not judge it. Each question is
    answered under the recursion limit of the node
    (kern.skald.hold_the_recursion_limit), whatever a library made of it.

    It keeps no answer and nothing a question gives. It reads the code of
    a contract once for the block, the first time a question names it, and
    forgets every code it read when the block is done: what it holds is
    bounded by the codes of one block. An object of another class can
    answer in its place: it has the methods `says` and `done`, and
    `undone` when a building asks it."""

    def __init__(self) -> None:
        self._read: dict[str, Any] = {}

    def read(self, code: str) -> Any:
        """The code of a contract, read once for the block (kern.skald.parse):
        what the language says of it, a refusal included, is the same each
        time it is asked. A refusal is raised with the calls of the question
        that asks, and none of those before it."""
        if code not in self._read:
            try:
                self._read[code] = skald.parse(code)
            except skald.SkaldError as refusal:
                self._read[code] = refusal
        read = self._read[code]
        if isinstance(read, skald.SkaldError):
            raise read.with_traceback(None)
        return read

    def says(self, position: int, question: Mapping[str, Any]) -> Any:
        skald.hold_the_recursion_limit()
        try:
            answer = _ASKED[question["asks"]](question, self.read)
        except skald.SkaldError:                        # a refusal of the language: the operation fails
            answer = None
        return answer is True if question["asks"] == "holds" else answer

    def undone(self, position: int) -> None:
        """Called when a building takes back the execution it ran at a
        position, which the next transaction it takes will have. What was
        said of it is no part of the block. There is nothing to forget here."""

    def done(self) -> None:
        """Called once every transaction of a block has been looked at: the
        codes read for the block are forgotten."""
        self._read.clear()


class Interpreter(NodeInterpreter):
    """The interpreter of the node, which keeps besides what it says: the
    answers under the position of each transaction, in the form the
    vectors carry them in, and what each execution receives, in copies, so
    that the two can be put side by side (`language`). The vectors and the
    tests take it; the node does not, since it would hold every answer of
    a block until its end."""

    def __init__(self) -> None:
        super().__init__()
        self.language: dict[str, dict] = {}

    def says(self, position: int, question: Mapping[str, Any]) -> Any:
        said, asks = self.language.setdefault(str(position), {}), question["asks"]
        if "receives" in question:
            said["receives"] = copy.deepcopy(question["receives"])
        answer = super().says(position, question)
        if asks == "holds":
            said[asks] = answer
        elif answer is not None:
            said[asks] = copy.deepcopy(answer)
        return answer

    def undone(self, position: int) -> None:
        self.language.pop(str(position), None)


def _asking(language: Any, position: int) -> Says:
    """The questions of the transaction at a position, put to what answers for the language."""
    def says(question: dict) -> Any:
        return language.says(position, question)
    return says


def _of_type(network_id: bytes, value: Any, type_: str) -> bool:
    """Whether a value is of a type of the language: an integer for `int`,
    `true` or `false` for `bool`, a text for `string`, an address of the
    network for `address`."""
    if type_ == "int":
        return type(value) is int
    if type_ == "bool":
        return type(value) is bool
    if type_ == "string":
        return isinstance(value, str)
    try:
        keys.hash_from_address(network_id, value)
    except ValueError:
        return False
    return type_ == "address"


def _is_a_name(text: Any) -> bool:
    try:
        schemas.NAME(text, b"")
    except schemas.Refused:
        return False
    return True


def _contract(network_id: bytes, tables: dict, tx: Mapping[str, Any], says: Says, growth: _Growth) -> str:
    """An `originate` or a `call` on the tables of a state: `originated`,
    `called`, or the rule that makes it fail, in which case nothing has
    changed. `says` answers for the language, and `growth` weighs what the
    operation leaves and records it."""
    sender, balances, contracts = tx["sender"], tables["balances"], tables["contracts"]
    if tx["kind"] == "originate":
        code, named = tx["code"], tx["initial_storage"]
        declared = says({"asks": "declares", "code": code})
        if declared is None:
            return "code_refused"
        if len(declared) > schemas.LIMITS["contract_fields"] or not all(_is_a_name(name) for name in declared):
            return "fields_out_of_bounds"
        if any(name not in declared for name in named):
            return "undeclared_field"
        if any(not _of_type(network_id, value, declared[name]) for name, value in named.items()):
            return "wrong_value"
        if any(type_ == "address" and name not in named for name, type_ in declared.items()):
            return "address_not_named"
        # The address of a contract is made from the identifier of the transaction that originates it.
        address = keys.contract_address(network_id, schemas.transaction_id(network_id, tx))
        storage = {name: named[name] if name in named else DEFAULTS[type_] for name, type_ in declared.items()}
        receives = {"sender": sender, "amount": 0, "self": address, "balance": balances.get(address, 0),
                    "storage": storage}
        if not says({"asks": "holds", "code": code, "receives": receives}):
            return "invariant_refused"
        if not growth.write(address, {"code": code, "storage": copy.deepcopy(storage)}):
            return "adds_too_much"
        return "originated"
    recipient, amount = tx["recipient"], tx["amount"]
    called = contracts.get(recipient)
    if called is None:
        return "not_a_contract"
    if balances.get(sender, 0) < amount:
        return "payment_not_held"
    takes = says({"asks": "takes", "code": called["code"], "entry": tx["entry"]})
    if takes is None or set(tx["params"]) != set(takes) or \
            any(not _of_type(network_id, value, takes[name]) for name, value in tx["params"].items()):
        return "wrong_parameters"
    # The amount of the call is in the balance the execution is given, and has not moved yet.
    receives = {"sender": sender, "amount": amount, "self": recipient, "balance": balances.get(recipient, 0) + amount,
                "storage": copy.deepcopy(called["storage"])}
    left = says({"asks": "leaves", "code": called["code"], "entry": tx["entry"], "params": tx["params"],
                 "receives": receives})
    if left is None:
        return "execution_refused"
    if not growth.write(recipient, {"code": called["code"], "storage": copy.deepcopy(left)}):
        return "adds_too_much"
    _move(balances, sender, -amount)
    _move(balances, recipient, amount)
    return "called"


def contract(network_id: bytes, before: Mapping[str, Any], transactions: Sequence[Mapping[str, Any]],
             language: Any = None) -> dict:
    """What the originations and the calls of a block do. `before` holds
    `balances`, `contracts` and the constant `contract_bytes_per_block`,
    under its name. These are whole transactions: the address
    of a contract comes from the identifier of the transaction that
    originates it. `language` answers for the language, question by
    question (`says`), and is told when everything is asked (`done`): by
    default a `NodeInterpreter`, which asks the interpreter of the node.

    Returns what each transaction did, `originated` or `called`, or the
    rule that makes it fail; then the two tables as they leave them."""
    language = NodeInterpreter() if language is None else language
    tables = copy.deepcopy({name: before[name] for name in ("balances", "contracts")})
    growth = _Growth(tables["contracts"], before["contract_bytes_per_block"])
    did = [_contract(network_id, tables, tx, _asking(language, position), growth)
           for position, tx in enumerate(transactions)]
    language.done()
    return {"did": did, **tables}


# ---------------------------------------------------------------------------
# Section 9.17: the arithmetic of a block. Every number is an integer, and
# no result on the way is cut to 64 bits.
# ---------------------------------------------------------------------------

MILLION = 1_000_000
YEAR_MS = 31_557_600_000                            # the milliseconds of a year of 365.25 days


def reward(before: Mapping[str, Any], proposer: str) -> dict:
    """The reward of a block and who receives it. `before` holds
    `total_supply`, `treasury_address`, `parameters`, `validators` and
    `delegations` once the transactions of the block are applied and what
    matures in it is done: the reward is the step after.

    Returns what is staked, the rate, the reward, what each address
    receives (`credits`) and `total_supply` afterwards. The reward stops at
    the bound of the supply, and what is shared is what is minted."""
    parameters, supply = before["parameters"], before["total_supply"]
    staked = sum(validator["stake"] for validator in before["validators"]) \
        + sum(delegation["amount"] for delegation in before["delegations"].values())
    ratio, target = staked * MILLION // supply, parameters["target_staking_ratio_ppm"]
    rate = parameters["i_min_ppm"]
    if ratio < target:
        d = MILLION - ratio * MILLION // target
        c = d * d * (3 * MILLION - 2 * d) // (MILLION * MILLION)
        rate += (parameters["i_max_ppm"] - parameters["i_min_ppm"]) * c // MILLION
    blocks_a_year = YEAR_MS // parameters["target_block_time_ms"]
    minted = min(supply * rate // (MILLION * blocks_a_year), INT_MAX - supply)
    to_treasury = minted * parameters["treasury_share_ppm"] // MILLION
    received = minted - to_treasury
    credits: dict[str, int] = {}
    _move(credits, before["treasury_address"], to_treasury)
    # The proposer keeps a tenth of what it receives, shares the rest with those who delegate to it by what
    # each has bonded, and keeps what they do not receive.
    backing = _backing(before, proposer)
    shared, kept = received - received // 10, received
    for delegator, delegation in before["delegations"].items():
        if delegation["validator"] == proposer:
            share = shared * delegation["amount"] // backing
            _move(credits, delegator, share)
            kept -= share
    _move(credits, proposer, kept)
    return {"staked": staked, "rate": rate, "reward": minted, "credits": credits, "total_supply": supply + minted}


def tally(consensus_set: Sequence[Mapping[str, Any]], ballots: Mapping[str, str], track: str) -> dict:
    """Whether a vote passes: the weights of its `yes` and of its `no`,
    that of all the validators, whether it reaches its quorum and whether
    it passes. `ballots` gives the vote of each validator that voted. The
    weight of a validator is its weight in the snapshot on the protocol
    track, and the square root of it, rounded down, on the treasury track."""
    weights = {entry["address"]: entry["stake"] if track == "protocol" else math.isqrt(entry["stake"])
               for entry in consensus_set}
    yes = sum(weights[voter] for voter, ballot in ballots.items() if ballot == "yes")
    no = sum(weights[voter] for voter, ballot in ballots.items() if ballot == "no")
    total = sum(weights.values())
    quorum = 4 * (yes + no) >= total
    majority = 5 * yes >= 4 * (yes + no) if track == "protocol" else 2 * yes > yes + no
    return {"yes": yes, "no": no, "total": total, "quorum": quorum, "passes": quorum and majority}


SLASHED_TABLES = ("validators", "delegations", "delegation_unbonding", "attestations", "consensus_slashes",
                  "pending_slashes", "protocol")


def _report(tables: dict, protocol: Sequence[dict], level: int, constants: Mapping[str, int], backers: _Backers,
            operation: Mapping[str, Any], signed: Optional[Callable[[Mapping[str, Any]], bool]] = None) -> Any:
    """What the report of an offence does to the tables of a state, in the
    block of a level: the rule that makes it fail, the first one broken in
    the order of the document, or what it did, what each address receives
    and what is burned. An operation is its `sender`, its `kind` and its
    `params`.

    A report against a validator is `reported`: a pending slash enters the
    end of `pending_slashes`, which bites later (`mature`), and nothing is
    taken, paid or burned here. One of two attestations is `slashed`: it
    touches no weight, and takes from their bonds at once.

    `signed` says of a vote whether its validator signed it with the key
    of its level. When it is given, the two votes of a
    `slash_consensus_equivocation` are asked for it once the rules that
    read them hold, and before anything is written.

    A declaration of the validator that is reported changes nothing here:
    the slash waits as any other, and the start of an emergency has it fall
    (`departure_cancels`).

    Once an emergency has started, a double vote that the state noted
    before it, or two attestations one of which was issued before it, take
    nothing from anyone (`before_a_departure`): what they prove was written
    in the state by signatures that a forger could have made. The history
    of the regimes, when `tables` hold it, says since when."""
    sender, kind, params = operation["sender"], operation["kind"], operation["params"]
    window = constants["report_window_blocks"]
    credits: dict[str, int] = {}
    started = max(continuity.departures(tables), default=0) if "regimes" in tables else 0
    if kind == "slash_attestation_equivocation":
        named = (params["attestation_id_1"], params["attestation_id_2"])
        if named[0] == named[1] or not all(identifier in tables["attestations"] for identifier in named):
            return "not_two"
        one, two = (tables["attestations"][identifier] for identifier in named)
        if any(one[name] != two[name] for name in ("issuer", "schema_id", "subject")) \
                or keys.canonical_json(one["claim"]) == keys.canonical_json(two["claim"]):
            return "no_contradiction"
        if one["slashed"] or two["slashed"]:
            return "slashed_before"
        if any("revoked_at" in first and first["revoked_at"] < second["issued_at"]
               for first, second in ((one, two), (two, one))):
            return "not_at_once"
        if min(one["issued_at"], two["issued_at"]) < started:
            return DEPARTURE_RULE
        taken = _share(max(one["bond"], two["bond"]))
        if taken == 0:
            return "nothing_to_take"
        _move(credits, one["issuer"], one["bond"] + two["bond"] - taken)        # what is left returns to the issuer
        _move(credits, sender, taken // 10)
        for attestation in (one, two):
            attestation.update(bond=0, slashed=True)
        return "slashed", credits, taken - taken // 10
    if kind == "slash_equivocation":
        doubles = [double for proposal in protocol if proposal["proposal_id"] == params["proposal_id"]
                   for double in proposal["double_votes"]
                   if double["voter"] == params["equivocator"] and not double["reported"]]
        if not doubles:
            return "no_double_vote"
        # One double vote for each phase: the first that can still be reported, so that an old one hides no other.
        doubles = [double for double in doubles if double["level"] + window >= level]
        if not doubles:
            return "too_old"
        offender, offence = params["equivocator"], doubles[0]["level"]
        if offence < started:
            return DEPARTURE_RULE
    else:
        one, two = params["msg_a"], params["msg_b"]
        if any(one[name] != two[name] for name in ("validator", "kind", "level", "round")) \
                or one["block_hash"] == two["block_hash"]:
            return "not_an_offence"
        offender, offence = one["validator"], one["level"]
        vote = {"validator": offender, "kind": one["kind"], "level": offence, "round": one["round"]}
        if _validating(tables, offender) is None:
            return "not_a_validator"
        if offence > level:
            return "not_yet"
        if offence + window < level:
            return "too_old"
        if vote in tables["consensus_slashes"]:
            return "slashed_already"
        if signed is not None and not (signed(one) and signed(two)):
            return EVIDENCE_RULE
    due = kern_state.matures_at(constants, level)
    if due > INT_MAX:
        return "due_out_of_range"
    places = kern_state.LIMITS["pending_slashes_per_validator"] - backers.waiting(offender)
    if places <= 0:
        return "pending_full"
    entry = {"validator": offender, "offence": offence, "reporter": sender, "due": due}
    if places <= kern_state.WIDE_PLACES:
        entry["ended_from"] = max(level - window, 0)
    # What a slash can take only shrinks until it bites: one that would take nothing now would take nothing then.
    stake = next(validator["stake"] for validator in tables["validators"] if validator["address"] == offender)
    if not _share(stake) and not backers.answer(constants, offender, entry):
        return "nothing_to_take"
    if kind == "slash_equivocation":
        doubles[0]["reported"] = True
    else:
        tables["consensus_slashes"].append(vote)
    tables["pending_slashes"].append(entry)
    backers.reported(offender)
    return "reported", credits, 0


def slash(before: Mapping[str, Any], operations: Sequence[Mapping[str, Any]]) -> dict:
    """What the reports of offences in a block do. `before` holds the level
    of the block (`level`), `report_window_blocks`,
    `weight_period_blocks`, `backup_key_delay_blocks`, and the tables a
    report reads and writes: `validators`, `delegations`,
    `delegation_unbonding`, `attestations`, `consensus_slashes`,
    `pending_slashes` and, under `protocol`, the proposals of the protocol
    track, each with its `proposal_id` and its `double_votes`; and, once an
    emergency has started, `regimes`, the history of the regimes, which a
    report reads. An operation is its `sender`, its `kind` and its
    `params`.

    Returns what each operation did, `reported` for a validator, whose slash
    waits, `slashed` for two attestations, or the rule that makes it fail;
    then what each address receives (`credits`), what was burned, and the
    tables as the operations leave them. No signature is verified here: the
    votes of these tables carry none."""
    read = tuple(name for name in ("regimes",) if name in before)
    tables = copy.deepcopy({name: before[name] for name in (*SLASHED_TABLES, *read)})
    backers = _Backers(tables)
    credits: dict[str, int] = {}
    burned, did = 0, []
    for operation in operations:
        outcome = _report(tables, tables["protocol"], before["level"], before, backers, operation)
        if isinstance(outcome, str):
            did.append(outcome)
            continue
        for holder, amount in outcome[1].items():
            _move(credits, holder, amount)
        burned += outcome[2]
        did.append(outcome[0])
    left = {name: tables[name] for name in SLASHED_TABLES}
    return {"did": did, "credits": credits, "burned": burned, **left}


def reported_next(state: Mapping[str, Any], reports: Sequence[Mapping[str, Any]]) -> list[str]:
    """What the block after a whole state would do of reports of two votes,
    `slash_consensus_equivocation`, that it holds in this order and in
    front of its other transactions (section 9.17): of each, `reported`, or
    the rule that would make it fail, which is paid all the same. What one
    takes is taken before the ones after it, a place among the pending
    slashes first of all. A report is its `sender`, its `kind` and its
    `params`.

    No signature is verified: a vote is taken for signed when a key of its
    validator counts at its level (`past_key`), and who asks has verified
    it with that key. Nothing is written in the state: of its tables, such
    a report writes the two that are copied here."""
    level, constants = state["level"] + 1, state["constants"]
    tables = {**state, "consensus_slashes": list(state["consensus_slashes"]),
              "pending_slashes": list(state["pending_slashes"])}
    backers = _Backers(tables)

    def signed(vote: Mapping[str, Any]) -> bool:
        return past_key(state, vote["validator"], vote["level"], vote["signature"], level) is not None
    outcomes = [_report(tables, state["governance"]["protocol"], level, constants, backers, report, signed)
                for report in reports]
    return [outcome if isinstance(outcome, str) else outcome[0] for outcome in outcomes]


# ---------------------------------------------------------------------------
# Section 9.16: what a block does with the objects of an emergency it carries
# ---------------------------------------------------------------------------


def _late(new: dict, declaration: Mapping[str, Any]) -> Optional[str]:
    """What a block of an emergency does with a declaration besides
    recording it (section 9.36): its validator signs with the emergency key
    it names from the next level on, by an entry of the key registry
    without a backup key. `late_declaration_rule` has refused the
    declaration of a validator that has such an entry, the same one or
    another. The rule it breaks, `known_emergency_key`, or nothing: an
    address has a key once in the registry."""
    holder, written, level = declaration["validator"], declaration["emergency_key"], new["level"]
    registry = new["keys"]
    if _has_had(registry, holder, written):
        return "known_emergency_key"
    if level < INT_MAX:
        registry[holder].append({"from": level + 1, "public_key": written})
    return None


def _punish(new: dict, evidence: Mapping[str, Any], backers: _Backers) -> None:
    """What the evidence of a fault of an emergency does (section 9.36): the
    record keeps the fault, and its validator loses at once 30 parts of 100
    of its stake and of the tranches that answer for the fault
    (`slash_now`). All of it is burned, the tenth a report pays its sender
    included: an evidence has no author to pay. A vote of the instance has
    no level: it is of the first emergency block."""
    vote, record = evidence["vote_a"], new["emergency"]
    record["punished"].append(emergency.offence_of(evidence))
    slash_now(new, vote["validator"], vote.get("level", max(continuity.departures(new), default=new["level"])), backers)


def _carried(network_id: bytes, new: dict, objects: Sequence[Mapping[str, Any]],
             backers: _Backers) -> Optional[tuple[str, int]]:
    """Step 1 of a block, for the objects of an emergency it carries
    (section 9.16): each is judged on the state as the objects before it
    left it, at the level of the block, by the rules of section 9.31, then
    recorded in the record of the state. The rule the first object that
    breaks one breaks, and its place, or nothing; the state has then
    taken every object of the block.

    - A declaration is recorded with the level of its block and the
      backup key that signed it. The same declaration, carried again,
      changes nothing.
    - A withdrawal is recorded with its new backup key, which is current
      from the next level. The declaration it withdraws keeps its place in
      the record, without its signature.
    - The table of backup keys takes a line for each key that signed a
      declaration the block takes, and for each key a withdrawal names.
    - In an emergency, a declaration opens an entry of the key registry for
      its validator too (`_late`), after the withdrawal it joins is
      recorded, when it joins one; and an evidence of a fault takes from
      the validator it accuses (`_punish`).
    - In the exit from one, a declaration of its own kind opens the same
      entry (section 9.38). The record keeps the line of the backup key
      that signed it, and nothing else of it.
    - A vote for the exit is kept with the level of its block
      (`_count_exit_votes` counts them once the block has taken all).
    - A pair of declarations of one backup key silences the emergency key
      of its validator for the crisis of the pair, which the record keeps
      with the validator, and takes 30 parts of 100 of its stake and of
      the tranches that back it, at once (`slash_now`): two signatures of
      a backup key prove it, and no one makes them with hybrid signatures.
      All of it is burned, the tenth a report pays its sender included,
      since an object of an emergency has no author to pay."""
    record, level = new["emergency"], new["level"]
    for position, item in enumerate(objects):
        holder = item["validator"] if "validator" in item else item["first"]["validator"] if "first" in item else ""
        if item["kind"] == "declaration":
            late = continuity.in_emergency(new)
            judge = emergency.late_declaration_rule if late else emergency.declaration_rule
            rule = judge(network_id, new, record, item, level)
            key = emergency.backup_key(new, record, holder, level)
            if rule is None and late:
                rule = _late(new, item)
            if rule is None and key is not None:                    # one there is: `no_backup_key` holds
                if "withdrawal" in item:
                    emergency.record_withdrawal(record, item["withdrawal"], level, key)
                    key = keys.backup_key_from_text(item["withdrawal"]["new_backup_key"])
                emergency.record_declaration(record, item, level, key)
        elif item["kind"] == "withdrawal":
            rule = emergency.withdrawal_rule(network_id, new, record, item, level)
            key = emergency.backup_key(new, record, holder, level)
            if rule is None and key is not None:
                emergency.record_withdrawal(record, item, level, key)
        elif item["kind"] == "emergency_evidence":
            rule = emergency.evidence_rule(network_id, new, record, item, level)
            if rule is None:
                _punish(new, item, backers)
        elif item["kind"] == "exit_vote":
            rule = emergency.exit_vote_rule(network_id, new, record, item, level)
            if rule is None:
                record["exit_votes"][holder] = level
        elif item["kind"] == "late_declaration":
            rule = emergency.exit_declaration_rule(network_id, new, record, item, level)
            key = emergency.backup_key(new, record, holder, level)
            if rule is None and key is not None:
                _late(new, item)
                emergency.record_signature(record, holder, level, key)
        else:
            of_the_exit = item["first"]["kind"] == "late_declaration"
            pair_judge = emergency.exit_pair_rule if of_the_exit else emergency.pair_rule
            rule = pair_judge(network_id, new, record, item, level)
            if rule is None:
                record["silenced"].append({"validator": holder, "crisis": record["crisis"]})
                slash_now(new, holder, level, backers)
        if rule is not None:
            return rule, position
    return None


def _count_exit_votes(new: dict) -> None:
    """The end of step 1 of a block of an emergency (section 9.37): once
    the block has taken its objects, the votes for the exit that the
    record holds are counted, on the weights as those objects leave them.
    When they pass two thirds, the exit starts `exit_delay_blocks` levels
    after this block, and the record keeps that level: a later block can
    change the weights, and never the level. No exit starts above the last
    level there is."""
    record, constants = new["emergency"], new["constants"]
    reached = new["level"] + constants["exit_delay_blocks"]
    if "exit_level" not in record and record["exit_votes"] and reached <= INT_MAX \
            and two_thirds(new, record["exit_votes"]):
        record["exit_level"] = reached


# ---------------------------------------------------------------------------
# Section 9.18: a whole block. The nine steps of section 9.16 on one
# state: the functions above do the work, and this part puts them in order.
# ---------------------------------------------------------------------------


def _lose(state: dict, bond: int) -> None:
    """A bond that is lost: half of it is burned, rounded down, and the rest goes to the treasury."""
    state["total_supply"] -= bond // 2
    _move(state["balances"], state["treasury_address"], bond - bond // 2)


def _guard(state: dict, tx: Mapping[str, Any]) -> bool:
    """The transaction of a guardian on a whole state: what `guard` says
    of it, done. Whether the operation succeeded."""
    constants, balances, treasury = state["constants"], state["balances"], state["treasury_address"]
    named = [proposal for proposal in state["governance"]["treasury"]
             if proposal["proposal_id"] == tx["params"]["proposal_id"]]
    payments = {}
    for proposal in named:
        recipients = proposal["payload"]["recipients"]
        waiting = {"phase": proposal["phase"],
                   "voted": kern_state.phase_ends("treasury", proposal, constants)["voting"],
                   "total": sum(recipient["amount"] for recipient in recipients),
                   "to_itself": sum(recipient["amount"] for recipient in recipients
                                    if recipient["address"] == treasury)}
        if "released_by" in proposal:
            waiting["released_by"] = proposal["released_by"]
        payments[proposal["proposal_id"]] = waiting
    did = guard({"level": state["level"], "guardians": state["guardians"], "treasury": balances.get(treasury, 0),
                 "treasury_bond": constants["treasury_bond"],
                 "guardian_delay_blocks": constants["guardian_delay_blocks"], "payments": payments},
                [{"sender": tx["sender"], "kind": tx["kind"], "proposal_id": tx["params"]["proposal_id"]}])["did"][0]
    if did == "recorded":
        named[0]["released_by"] = tx["sender"]
        return True
    if did not in ("paid", "cancelled"):
        return False
    proposal = named[0]
    bond = proposal.pop("bond")
    proposal.pop("released_by", None)
    proposal["ended_at"] = state["level"]
    if did == "cancelled":
        proposal["phase"] = "rejected"
        _lose(state, bond)
        return True
    proposal["phase"] = "executed"
    for recipient in proposal["payload"]["recipients"]:
        _move(balances, treasury, -recipient["amount"])
        _move(balances, recipient["address"], recipient["amount"])
    _move(balances, proposal["submitter"], bond)        # the bond of a payment that is made returns
    return True


def _operate(network_id: bytes, state: dict, tx: Mapping[str, Any], says: Says, verifier: Any,
             known: _Known, growth: _Growth, backers: _Backers) -> bool:
    """The operation of a transaction that has paid, on a whole state:
    whether it succeeded. One that fails changes nothing else."""
    kind, level, constants = tx["kind"], state["level"], state["constants"]
    if kind == "transfer":
        return _transfer(state["balances"], tx)
    if kind in ("release_payment", "cancel_payment"):
        return _guard(state, tx)
    if kind in ("delegate_stake", "undelegate_stake"):
        return _stake(state, level, constants, tx, backers) not in DELEGATING_RULES
    if kind in ("governance_propose", "governance_vote"):
        return _govern(network_id, state, constants, level, tx) not in PROPOSING_RULES
    if kind in ("attest", "revoke_attestation"):
        return _attest(network_id, state, level, tx) not in ATTESTING_RULES
    if kind in ("originate", "call"):
        return _contract(network_id, state, tx, says, growth) not in CONTRACT_RULES
    if kind == "rotate_key":
        return _rotate(state["keys"], level, tx, known, _named(state["emergency"], tx["sender"])) not in ROTATING_RULES
    def signed(vote: Mapping[str, Any]) -> bool:
        """A vote quoted as evidence, asked of the verifier with the key the
        registry held at its level (`past_key`)."""
        return verifier.evidence(
            network_id, past_key(state, vote["validator"], vote["level"], vote["signature"], level), vote)
    outcome = _report(state, state["governance"]["protocol"], level, constants, backers, tx, signed)
    if isinstance(outcome, str):
        return False
    for holder, amount in outcome[1].items():
        _move(state["balances"], holder, amount)
    state["total_supply"] -= outcome[2]
    return True


_NEXT = {("protocol", "submitted"): "exploration", ("protocol", "cooldown"): "adoption",
         ("treasury", "submitted"): "voting"}


def _move_on(state: dict) -> None:
    """Step 7: every proposal whose phase ends at the level of the state
    moves on. A vote is counted with the weights the state holds then, and
    the proposals it decides are settled by `decide`, in their order."""
    level, constants, balances = state["level"], state["constants"], state["balances"]
    decided: dict[str, list[tuple[dict, dict]]] = {track: [] for track in kern_state.TRACKS}
    for track in kern_state.TRACKS:
        for proposal in state["governance"][track]:
            phase = proposal["phase"]
            if phase in kern_state.OVER[track] or kern_state.phase_window(track, proposal, constants)[1] != level:
                continue
            if (track, phase) in _NEXT:
                proposal["phase"] = _NEXT[track, phase]
            elif phase == "passed":
                decided[track].append((proposal, {"phase": "passed"}))      # a payment nobody released
            else:
                ballots = proposal["votes"] if track == "treasury" else proposal[phase + "_votes"]
                passes = tally(state["consensus_set"], ballots, track)["passes"]
                if phase == "exploration" and passes:
                    proposal["phase"] = "cooldown"                          # it rests, and its bond stays held
                else:
                    decided[track].append((proposal, {"phase": phase, "payload": proposal["payload"],
                                                      "passes": passes}))
    treasury = state["treasury_address"]
    held = balances.get(treasury, 0)
    settled = decide({"parameters": state["parameters"], "state_root_function": state["state_root_function"],
                      "treasury": held, "protocol_bond": constants["protocol_bond"],
                      "treasury_bond": constants["treasury_bond"]},
                     [entry for _, entry in decided["protocol"]], [entry for _, entry in decided["treasury"]])
    state["parameters"], state["state_root_function"] = settled["parameters"], settled["state_root_function"]
    _move(balances, treasury, settled["treasury_holds"] - held)
    state["total_supply"] -= settled["burned"]
    for track in kern_state.TRACKS:
        for (proposal, _), phase in zip(decided[track], settled[track]):
            proposal["phase"] = phase
            if phase == "passed":
                continue                                                    # it waits for a guardian
            bond = proposal.pop("bond")
            proposal.pop("released_by", None)
            proposal["ended_at"] = level
            if phase == "activated":
                _move(balances, proposal["submitter"], bond)


class Verifier:
    """What says whether the signatures of a block verify: this module's
    own, which verifies each one with the key the registry holds for its
    level (section 9.14). `apply`, `transition` and `begin` ask this one,
    and no other.

    - `transaction` is the eighth rule of what a block charges (section
      9.16): the signature of a transaction verifies with `key`, the key
      of its sender at the level of the block, and in a `rotate_key` the
      second signature verifies with the new key, in the context
      `kern.rotate`. A block that breaks it is invalid.
    - `evidence` is what a report asks of each of the two votes it quotes
      (section 9.17): the vote verifies with `key`, the key the registry
      held for its validator at the level of the vote. A report whose
      votes do not is an operation that fails, and its block stays valid.

    `key` is None for an address that has no key at that level, for one
    whose key is of a scheme that does not sign there, and for a validator
    while a declaration of it stands (section 9.14): nothing verifies
    then. Each method answers for one rule, and neither reads
    what the other answers. Another object with the same two methods can
    be given in its place, to `apply_verified_by` and the two functions
    beside it: the tests give one to read the vectors, whose signatures
    are fillers."""

    def transaction(self, network_id: bytes, key: Optional[bytes], tx: Mapping[str, Any]) -> bool:
        return _signed(network_id, key, tx)

    def evidence(self, network_id: bytes, key: Optional[bytes], vote: Mapping[str, Any]) -> bool:
        return key is not None and schemas.verify_message(network_id, vote, key)


_VERIFIED = Verifier()                  # what `apply`, `transition` and `begin` ask, and what nothing replaces


# What an emergency stops (section 9.36): the operations on stakes, on the governance and of the guardians, and the
# rotation of keys. A block of an emergency that holds one of them is invalid, by a rule of its own.
STOPPED = ("delegate_stake", "undelegate_stake", "governance_propose", "governance_vote", "release_payment",
           "cancel_payment", "rotate_key")
REGIME_RULE = "not_in_this_regime"


def _open_in_the_regime(state: Mapping[str, Any], tx: Mapping[str, Any]) -> bool:
    """Whether a block of the level of the state holds a transaction of
    this kind: every kind of section 9.5 in normal operation, and in an
    emergency those that it does not stop. Neither does an emergency open
    an address whose first public key is of scheme 2: the exit from it does
    (section 9.38). A rescue is for the accounts whose scheme an emergency
    has retired: it is open from the first departure on, without an end."""
    if tx["kind"] == "rescue_key":
        return bool(continuity.departures(state))
    stopped = tx["kind"] in STOPPED or "public_key" in tx and keys.scheme_of_key(tx["public_key"]).family == keys.HASH
    return not stopped or continuity.regime_at(state, state["level"]) != continuity.EMERGENCY


# The rules of a rescue, each of which makes its block invalid, in the order in which `_rescue_rule` looks at them,
# after `wrong_chain`, `wrong_nonce` and the rules of the keys that a transaction carries, and before its signature.
RESCUE_RULES = ("rescue_of_a_validator", "rescue_not_needed", "no_key_for_a_rescue", "rescue_key_recorded",
                "rescue_out_of_range", "wrong_rescue_fee", "too_many_rescues")


def _rescued_for_nothing(state: Mapping[str, Any], sender: str) -> bool:
    """Whether a rescue of an address costs it nothing on a state: it has a
    delegation in force of `rescue_fee` at least. Its balance is not read:
    anyone can send to it, and nobody else touches its delegation."""
    constants, delegation = state["constants"], state["delegations"].get(sender)
    return delegation is not None and delegation["amount"] >= constants["rescue_fee"]


def _rescue_rule(network_id: bytes, state: Mapping[str, Any], tx: Mapping[str, Any], verifier: Any,
                 known: _Known) -> Optional[str]:
    """The rule that a rescue breaks when its turn comes, which makes its
    block invalid, or nothing (section 9.36). It changes nothing.

    - `wrong_chain` and `wrong_nonce`, as for any transaction. The fee
      floor is not asked: a vote could have set it out of reach.
    - `rescue_of_a_validator`: its sender is no validator, whose
      declaration is its rescue.
    - The rules of the two keys: an account that has sent nothing carries
      its public key and its backup key, whose hash is its address, and no
      other account carries any.
    - `rescue_not_needed`: no key of the account signs at the level of the
      block (`signing_key`). One that has sent nothing has no key yet.
    - `no_key_for_a_rescue`: the account has a backup key at the level of
      the block, or the one it carries. It has none once it has been
      rescued, in this block included, where the entry that says so is of
      the next level.
    - `rescue_key_recorded`: its sender has not had the emergency key it
      names. Another address may have it: nothing proves that either holds
      it.
    - `rescue_out_of_range`: there is a level after the one of the block.
    - `wrong_rescue_fee`: its fee is `rescue_fee`, whoever sends it.
    - `unpaid_fee`: the account has a delegation in force of that amount at
      least, and its block takes nothing from it (`_rescued_for_nothing`),
      or its balance holds the fee.
    - `too_many_rescues`: the block holds fewer rescues before it than
      `rescues_per_block`, whatever each one costs. Which ones it takes is
      for its proposer (`rescue_order`).
    - Then the signature, which verifies with that backup key."""
    sender, fee, level, constants = tx["sender"], tx["fee"], state["level"], state["constants"]
    if tx["chain_id"] != state["chain_id"]:
        return "wrong_chain"
    if tx["nonce"] != state["nonces"].get(sender, 0) or tx["nonce"] == INT_MAX:
        return "wrong_nonce"
    if _validating(state, sender) is not None:
        return "rescue_of_a_validator"
    rule = _key_rule(network_id, state["keys"], tx, None)
    if rule is not None:
        return rule
    if signing_key(state, sender, level) is not None:
        return "rescue_not_needed"
    backup = keys.backup_key_from_text(tx["backup_key"]) if "backup_key" in tx \
        else emergency.backup_key(state, state["emergency"], sender, level)
    if backup is None or state["keys"].get(sender, [{"from": level}])[-1]["from"] > level:
        return "no_key_for_a_rescue"
    if _has_had(state["keys"], sender, tx["params"]["emergency_key"]):
        return "rescue_key_recorded"
    if level >= INT_MAX:
        return "rescue_out_of_range"
    if fee != constants["rescue_fee"]:
        return "wrong_rescue_fee"
    if state["balances"].get(sender, 0) < fee and not _rescued_for_nothing(state, sender):
        return "unpaid_fee"
    if known.rescues >= constants["rescues_per_block"]:
        return "too_many_rescues"
    return None if verifier.transaction(network_id, backup, tx) else SIGNATURE_RULE


def _rescue(new: dict, tx: Mapping[str, Any], known: _Known) -> None:
    """A rescue that breaks no rule, taken by its block: its fee is burned,
    unless its account is rescued for nothing, its sender takes its next
    nonce, and the emergency key it names is
    recorded for it from the next level on, without a backup key: the one
    that signed has signed once."""
    sender, registry, nonces = tx["sender"], new["keys"], new["nonces"]
    taken = 0 if _rescued_for_nothing(new, sender) else tx["fee"]
    _move(new["balances"], sender, -taken)
    new["total_supply"] -= taken
    nonces[sender] = tx["nonce"] + 1
    registry[sender].append({"from": new["level"] + 1, "public_key": tx["params"]["emergency_key"]})
    known.took()


def rescue_order(after_p: Mapping[str, Any], state: Mapping[str, Any],
                 rescues: Sequence[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    """The rescues in the order in which an honest proposer offers them to
    its block. It is no rule of validity.

    - Those that pay and those that cost nothing come in turn, one that
      pays first, for as long as there are some of both: whatever the
      number of rescues a block takes, each sort has half of the places,
      and one that it leaves empty is for the other. Which one a rescue is
      of is read on `state`, in the delegation of its account, and never
      in the rescue: each names the same fee.
    - Each sort is ordered by what its address held on `after_p`, the
      state after P, the parent of the first emergency block: the most
      first, its balance, its delegation and what of it is on its way
      back. Then by what it holds on `state`, that of the block, then by
      address. What an address is given once the emergency has started
      does not put it ahead: whoever fills new addresses, or copies the
      key of a rescue that waits, passes after those who had something."""
    def held(value: Mapping[str, Any]) -> dict[str, int]:
        found = dict(value["balances"])
        for item in value["delegation_unbonding"]:
            _move(found, item["delegator"], item["amount"])
        for holder, delegation in value["delegations"].items():
            _move(found, holder, delegation["amount"])
        return found

    before, now = held(after_p), held(state)
    ranked = sorted(rescues, key=lambda tx: (-before.get(tx["sender"], 0), -now.get(tx["sender"], 0), tx["sender"],
                                             tx["nonce"]))
    free = [tx for tx in ranked if _rescued_for_nothing(state, tx["sender"])]
    paid = [tx for tx in ranked if not _rescued_for_nothing(state, tx["sender"])]
    both = min(len(paid), len(free))
    return [tx for pair in zip(paid, free) for tx in pair] + paid[both:] + free[both:]


def _charged(network_id: bytes, new: Mapping[str, Any], tx: Mapping[str, Any], verifier: Any,
             known: _Known) -> Optional[str]:
    """The rule of what a block charges that one transaction breaks, on the
    state as the transactions before it left it (section 9.16): the first
    one in the order of this module, that its kind is open in the regime of
    the block, the six rules of a block, then the five of the keys, then
    the signature; or nothing. Nothing changes
    here, so that a transaction that a block cannot take leaves the state
    as it found it."""
    if not _open_in_the_regime(new, tx):
        return REGIME_RULE
    if tx["kind"] == "rescue_key":
        return _rescue_rule(network_id, new, tx, verifier, known)
    free = free_of_the_floor(network_id, new, tx)
    rule = _unpaid(new, new["balances"], new["nonces"], tx, free) or _key_rule(network_id, new["keys"], tx, known)
    if rule is None and not (_goes_to_a_scheme_that_signs(new, new["level"], tx)
                             and verifier.transaction(network_id, sender_key(new, new["level"], tx), tx)):
        rule = SIGNATURE_RULE
    return rule


def _taken(network_id: bytes, new: dict, proposer: str, tx: Mapping[str, Any], says: Says, verifier: Any,
           known: _Known, growth: _Growth, backers: _Backers) -> bool:
    """A transaction that breaks no rule of what a block charges, taken by
    its block: its fee moves to the proposer, its sender takes its next
    nonce, the keys it carries are recorded from the level of the block,
    and its operation is applied (section 9.16). Whether the operation
    succeeded: one that fails changes nothing else, and its transaction
    stays in the block, having paid. A rescue pays nobody and never fails
    (`_rescue`)."""
    if tx["kind"] == "rescue_key":
        _record(new["keys"], new["level"], tx, None)
        _rescue(new, tx, known)
        return True
    _pay(new["balances"], new["nonces"], proposer, tx)
    _record(new["keys"], new["level"], tx, known)
    return _operate(network_id, new, tx, says, verifier, known, growth, backers)


def _with_its_bit(bits: str, block_hash: str) -> str:
    """The bits of the last blocks, 384 of them in 48 bytes, once a block
    has written its own at the end: the last bit of its hash, and nothing
    else of it. The bit of the oldest one goes (section 9.16, step 9)."""
    window = 1 << 8 * keys.HASH_BYTES
    return format((2 * int(bits, 16) + int(block_hash[-1], 16) % 2) % window, f"0{2 * keys.HASH_BYTES}x")


def _closed(new: dict, proposer: str, parent_hash: Optional[str], backers: _Backers) -> None:
    """Steps 3 to 9 of a block, once its transactions are applied: what
    matures, the reward, the bonds and the delegations that return, the
    proposals that move on, what leaves the state, the bit that the parent
    of the block writes, by its hash, `parent_hash`, the snapshot of the
    weights at a boundary, and at the end of an epoch the seed of its draws,
    which is those bits (section 9.16). Raises ValueError without the hash
    of the parent."""
    level = new["level"]
    balances, constants = new["balances"], new["constants"]
    new["total_supply"] -= _matured(new, level, constants, backers)["burned"]            # step 3
    minted = reward(new, proposer)                                                       # step 4
    for holder, amount in minted["credits"].items():
        _move(balances, holder, amount)
    new["total_supply"] = minted["total_supply"]
    held = constants["attestation_unbonding_blocks"]                                     # step 5
    for attestation in new["attestations"].values():
        if "revoked_at" in attestation and attestation["revoked_at"] + held == level:
            _move(balances, attestation["issuer"], attestation["bond"])
            attestation["bond"] = 0
    _release(new, level, constants)                                                      # step 6
    _move_on(new)                                                                        # step 7
    window = constants["report_window_blocks"]                                           # step 8
    for track in kern_state.TRACKS:
        new["governance"][track] = [proposal for proposal in new["governance"][track]
                                    if "ended_at" not in proposal or proposal["ended_at"] + window != level]
    new["consensus_slashes"] = [vote for vote in new["consensus_slashes"] if vote["level"] + window != level]
    if continuity.regime_at(new, level) == continuity.EXIT:
        record = new["emergency"]
        record["punished"] = [offence for offence in record["punished"]
                              if (emergency.last_shown(new, offence) or 0) > level]
    if parent_hash is None:                                                              # step 9
        raise ValueError("a block writes the last bit of the hash of its parent, and none is given")
    new["draw_bits"] = _with_its_bit(new["draw_bits"], parent_hash)
    if _takes_a_snapshot(new):
        new["consensus_set"] = _weighing(new)
    if level % constants["epoch_blocks"] == 0:
        new["draw_seed"] = new["draw_bits"]


def _checked(network_id: bytes, state: Mapping[str, Any], schema: str, value: Any) -> None:
    """Raises Refused on a block, or on a transaction, that has not the form
    of the regime of the level after `state`: the one of chapter 1 in
    normal operation, and the one of section 9.33 in an emergency and in
    the exit from one."""
    if continuity.regime_at(state, state["level"] + 1) == continuity.NORMAL:
        schemas.check(schema, value, network_id)
    else:
        emergency.check(f"emergency {schema}", value, network_id)


def _form(network_id: bytes, state: Mapping[str, Any], block: Any) -> Optional[dict]:
    """What a block that is not of its schema answers, or nothing for a
    block of its schema: the block is invalid for the rule the schema
    names, with the position of the transaction where the schema finds it,
    as a rule of what a block charges is answered. The header and its roots
    are part of that form; a rule found there has no position. The schema
    is that of the regime (`_checked`).

    A node checks a block against its schema where it receives it
    (kern.schemas). This module checks it again, before any other rule:
    nothing it applies is of another form, whoever gives it the block."""
    try:
        _checked(network_id, state, "block", block)
    except schemas.Refused as refusal:
        steps = refusal.steps
        within = len(steps) > 1 and steps[0] == "transactions" and steps[1].isdigit()
        return {"valid": False, "rule": refusal.rule, **({"at": int(steps[1])} if within else {})}
    return None


def _name_the_first_block(new: dict, parent_hash: Optional[str]) -> None:
    """The block after a first emergency block names it in the history of
    the regimes, by the hash of its parent: no state names a block that
    commits to it (section 9.12). Raises ValueError when the hash is wanted
    and not given."""
    last = new["regimes"][-1]
    if last["regime"] == continuity.EMERGENCY and "first_block" not in last and last["level"] < new["level"]:
        if parent_hash is None:
            raise ValueError("the block after a first emergency block names it: its hash is to be given")
        new["regimes"] = [*new["regimes"][:-1], {**last, "first_block": parent_hash}]


def _open_the_exit(new: dict) -> None:
    """The passage from an emergency to its exit (section 9.37), at the
    start of the block of the level that the votes for the exit gave: the
    history gains the regime `exit`, of the crisis of that emergency. It
    does nothing else, and no scheme changes. That comes before the weights
    are looked at: the block is of the exit, and takes the snapshot of a
    boundary as any block of the exit does. The table of the passages
    admits it, and the history has room for it (`continuity.admissible`)."""
    last = new["regimes"][-1]
    if last["regime"] == continuity.EMERGENCY and new["emergency"].get("exit_level") == new["level"]:
        new["regimes"] = [*new["regimes"],
                          {"regime": continuity.EXIT, "level": new["level"], "crisis": last["crisis"]}]



def transition(network_id: bytes, state: Mapping[str, Any], block: Mapping[str, Any], language: Any = None) -> dict:
    """What a block does to a whole state, by the nine steps of section
    9.16: the state it leads to and the positions of the transactions
    whose operation failed, or the rule that makes the block invalid and
    the position of the transaction that breaks it. The root of that state
    is not looked at here: `apply` does.

    Every signature of the block is verified, each with the key of its
    level, by this module's `Verifier`: no argument turns that off.
    `language` answers for the language where the block creates or calls
    a contract: by default a `NodeInterpreter`.

    A block that is not of its schema (section 9.7) is invalid for the
    rule the schema names, before any other rule is looked at
    (`_form`).

    Raises ValueError on what no block holds: a proposer that is not a
    validator, which the consensus refuses before this is called."""
    return transition_verified_by(_VERIFIED, network_id, state, block, language)


def apply(network_id: bytes, state: Mapping[str, Any], block: Mapping[str, Any], language: Any = None) -> dict:
    """A whole block on a whole state: what `transition` gives, when the
    header of the block commits to the state it leads to, by the function
    that state names."""
    return apply_verified_by(_VERIFIED, network_id, state, block, language)


def transition_verified_by(verifier: Any, network_id: bytes, state: Mapping[str, Any], block: Mapping[str, Any],
                           language: Any = None) -> dict:
    """`transition`, with the signatures of the block verified by
    `verifier` in the place of this module's `Verifier`: an object with
    the same two methods, `transaction` and `evidence`. The vectors of
    tests/vectors/kern/schemas.json are read this way, with a verifier
    the tests define, since their signatures are fillers. Nothing in the
    node calls it: tests/test_crypto_inventory.py reads the code of the
    node, its tools and its networks for a call that names it.

    A block that breaks several rules is named by the first one, in the
    order of section 9.18: its level, its size, its creations and its
    calls, its transactions one by one, then what it adds to the
    contracts.

    Raises ValueError as `transition` does, and, with a verifier that
    lets a rotation through without its second signature, on a rotation
    to a key that passes no check: no block holds one."""
    refused = _form(network_id, state, block)
    if refused is not None:
        return refused
    header, transactions, objects = block["header"], block["transactions"], block.get("emergency", ())
    level, proposer = header["level"], header["proposer"]
    if level != state["level"] + 1:
        return {"valid": False, "rule": "wrong_level"}
    if _too_large(state["parameters"], transactions, objects):
        return {"valid": False, "rule": "block_too_large"}
    constants = state["constants"]
    if _too_many(constants, transactions):
        return {"valid": False, "rule": "too_many_executions"}
    if _validating(state, proposer) is None:
        raise ValueError("the proposer of a block is a validator: the consensus says which one")
    language = NodeInterpreter() if language is None else language
    new = copy.deepcopy(dict(state))                                                     # the one copy
    _opened(new)                                                                         # step 1
    _name_the_first_block(new, header["parent_hash"])
    known, backers = _Known(new["keys"], _departed(new)), _Backers(new)
    growth = _Growth(new["contracts"], constants["contract_bytes_per_block"])
    broken = _carried(network_id, new, objects, backers)
    if broken is not None:
        return {"valid": False, "rule": broken[0], "object": broken[1]}
    _count_exit_votes(new)
    failed = []
    for position, tx in enumerate(transactions):                                         # step 2
        rule = _charged(network_id, new, tx, verifier, known)
        if rule is not None:
            return {"valid": False, "rule": rule, "at": position}
        if not _taken(network_id, new, proposer, tx, _asking(language, position), verifier, known, growth, backers):
            failed.append(position)
    language.done()
    if growth.added > growth.bound:
        return {"valid": False, "rule": "contracts_grow_too_much"}
    _closed(new, proposer, header["parent_hash"], backers)                               # steps 3 to 9
    return {"valid": True, "state": new, "failed": failed}


def apply_verified_by(verifier: Any, network_id: bytes, state: Mapping[str, Any], block: Mapping[str, Any],
                      language: Any = None) -> dict:
    """`apply`, with the signatures of the block verified by `verifier`,
    as `transition_verified_by` says: the reading of the vectors."""
    result = transition_verified_by(verifier, network_id, state, block, language)
    if result["valid"] and block["header"]["state_root"] != kern_state.state_root(network_id, result["state"]).hex():
        return {"valid": False, "rule": "wrong_state_root"}
    return result


# ---------------------------------------------------------------------------
# Section 9.35: what the first emergency block does to the state
# ---------------------------------------------------------------------------

# What `depart` does not look at, by its name: whether the signers of the certificate hold the thresholds of the
# instance, and the root of the state that the header names.
AWAITED = ("quorum", "state_root")


def awaited_quorum(state: Mapping[str, Any], final: Mapping[str, Any]) -> bool:
    """Whether the signers of a final first block hold the thresholds of
    the instance on the state after P. This function waits for that rule,
    which is not written yet: it supposes that they do."""
    return True


def _close(state: dict) -> None:
    """Closes without a decision every proposal of a state that waits for
    one, at the level of the state: a first emergency block does. Its votes
    are signatures of every day, which count for nothing any more. Its bond
    returns whole to its submitter, and nothing is burned: the bond of a
    proposal is lost when a vote rejects it, and no vote did."""
    for track in kern_state.TRACKS:
        for proposal in state["governance"][track]:
            if proposal["phase"] in kern_state.OVER[track]:
                continue
            _move(state["balances"], proposal["submitter"], proposal.pop("bond"))
            proposal.pop("released_by", None)
            proposal.update(phase=kern_state.CLOSED, ended_at=state["level"])


def departed(state: Mapping[str, Any], block: Mapping[str, Any]) -> dict:
    """The state that a first emergency block leads to from the state
    after P (section 9.35). It judges nothing: the block keeps to the rules
    of `emergency.first_block_rule`, and `depart` asks them.

    - What hybrid signatures asked for and that still waits is cancelled
      first (`departure_cancels`): no weight moves by it.
    - The level is the one of the block, and the history gains the
      emergency of the crisis from that level. The block after this one
      gives it the hash of this block: no state names a block that commits
      to it.
    - Every scheme of every day that signs is retired at that level, and
      the schemes built on hash functions alone sign.
    - Each declaration of D is recorded as a block of this level included
      it, with the backup key that signed it, read as
      `emergency.first_block_rule` reads it, and after the withdrawal that
      is joined to it when there is one. Its validator gains an entry in
      the key registry, from the level after, with the emergency key it
      names and no backup key: it has none until a rotation brings one.
    - Every proposal that waits for a decision is closed without one, and
      its bond returns (`_close`).
    - The votes already punished leave the state: they are there so that no
      report of two hybrid votes takes twice, and none takes any more.
    - Then steps 3 to 9 of a block (section 9.16).
    - The draw starts again as at a genesis: its seed and the bits that the
      next seeds are taken from are zeros, and its weights are those of
      `consensus_set`, whatever D holds. Whoever forged the blocks up to P
      chose the bits that those had written, and a root of D is chosen by
      the last one to declare."""
    header, new = block["header"], departure_cancels(state)
    registry, level = new["keys"], header["level"]
    for declaration in block["declarations"]:
        holder = declaration["validator"]
        key = emergency.backup_key(state, state["emergency"], holder,
                                   emergency.level_of_d(state, state["emergency"], declaration))
        if key is None:
            raise ValueError("a declaration of D is signed by the backup key of its validator")
        if "withdrawal" in declaration:
            emergency.record_withdrawal(new["emergency"], declaration["withdrawal"], level, key)
            key = keys.backup_key_from_text(declaration["withdrawal"]["new_backup_key"])
        emergency.record_declaration(new["emergency"], declaration, level, key)
        if level < INT_MAX:                                         # after the last level there is, nothing is signed
            registry[holder].append({"from": level + 1, "public_key": declaration["emergency_key"]})
    new["regimes"] = [*new["regimes"],
                      {"regime": continuity.EMERGENCY, "level": level, "crisis": new["emergency"]["crisis"]}]
    new["schemes"] = continuity.departed_schemes(new["schemes"], level)
    _opened(new)
    _close(new)
    new["consensus_slashes"] = []
    _closed(new, header["proposer"], header["parent_hash"], _Backers(new))
    new["draw_seed"] = new["draw_bits"] = kern_state.FIRST_DRAW_SEED
    new["draw_weights"] = copy.deepcopy(new["consensus_set"])
    return new


def depart(network_id: bytes, state: Mapping[str, Any], parent: Mapping[str, Any],
           final: Mapping[str, Any]) -> dict:
    """What a final first emergency block does to the state after P: the
    state of its departure, or the first rule it breaks and where. `state`
    is the state after P, `parent` the header of P. The table of the
    passages is asked first (`continuity.admissible`), then
    `emergency.final_first_block_rule`.

    An answer names in `awaits` what nobody has looked at (`AWAITED`): it
    is not the whole judgment of a departure, and the caller that takes
    one asks for the rest."""
    everyday = [entry["scheme"] for entry in state["schemes"]
                if entry["status"] == continuity.ACTIVE and keys.SCHEMES[entry["scheme"]].family == keys.EVERYDAY]
    _, refused = continuity.admissible(state, {"regime": continuity.EMERGENCY, "authority": "final_first_block",
                                               "retires": everyday})
    if refused is not None:
        return {"valid": False, "rule": refused}
    broken = emergency.final_first_block_rule(network_id, state, parent, state["emergency"], final)
    if broken is not None:
        return {"valid": False, "rule": broken[0], "where": broken[1]}
    if not awaited_quorum(state, final):
        return {"valid": False, "rule": "quorum", "where": "certificate"}
    return {"valid": True, "state": departed(state, final["block"]), "awaits": AWAITED}


# ---------------------------------------------------------------------------
# Section 9.16: a block built one transaction at a time. The proposer of a
# block chooses what it holds: the steps are those of `transition`, taken
# as each transaction is offered.
# ---------------------------------------------------------------------------

# What a block that is built does with a transaction it is offered.
TAKEN, LEFT, EVICTED = "taken", "left", "evicted"


class Building:
    """The block of the level after a state, built one transaction at a
    time by its proposer, as `begin` opens it: the working state, which is
    the state as the transactions taken so far leave it, and what the
    block holds so far. `offer` says what the block does with one
    transaction, and takes it when it can; `finish` takes the steps that
    follow the transactions of a block and gives the root of the state.

    The state given to `begin` is copied once, there. A transaction that
    is not taken changes nothing of the working state: every rule of what
    a block charges is looked at before anything moves, and a creation or
    a call that has the contracts grow too much is taken back, the few
    entries it can change put back as they were. No copy of the state is
    made to try one. Each transaction is looked at as `transition` looks
    at it, and the block a building gives is one `apply` accepts, leading
    to the same state. What verifies its signatures is given once, by
    `begin` or `begin_verified_by`, and kept as its own: no attribute of a
    building is one a caller sets.

    The objects of an emergency that are offered to the block are given
    with the state, and taken before any transaction, as step 1 takes
    them: every withdrawal first, since withdrawals of one block count
    together for its certificate, then the others, each group in the
    order given. `objects` is what the block took, in its order, and
    `left_out` each object it did not, with the rule it breaks on the
    state as those before it leave it, or `block_too_large` when the
    block has no room left for it. A transaction of a validator whose
    declaration or whose withdrawal the block includes is then evicted,
    save after a withdrawal of a declaration that no block had included."""

    def __init__(self, network_id: bytes, state: Mapping[str, Any], proposer: str, language: Any,
                 verifier: Any, objects: Sequence[Mapping[str, Any]] = (), parent_hash: Optional[str] = None) -> None:
        level = state["level"] + 1
        if level > INT_MAX:
            raise ValueError("a state of the last level there is has no block after it")
        if _validating(state, proposer) is None:
            raise ValueError("the proposer of a block is a validator: the consensus says which one")
        self.network_id, self.proposer, self._verifier = network_id, proposer, verifier          # given once
        self.parent_hash = parent_hash                                  # the block it builds holds it in its header
        self.before = {"level": state["level"], "regimes": state["regimes"]}          # what says the form of its regime
        self.language = NodeInterpreter() if language is None else language
        self.state = copy.deepcopy(dict(state))                                          # the one copy
        _opened(self.state)                                                              # step 1
        _name_the_first_block(self.state, parent_hash)
        self.known, self.backers = _Known(self.state["keys"], _departed(self.state)), _Backers(self.state)
        self.objects: list[Mapping[str, Any]] = []
        self.left_out: list[tuple[Mapping[str, Any], str]] = []
        self.room = state["parameters"]["max_block_bytes"]
        for item in sorted(objects, key=lambda one: one["kind"] != "withdrawal"):       # equal ones keep their order
            size = len(keys.canonical_json(item))
            if item["kind"] == "emergency_evidence" and any(
                    taken["kind"] == item["kind"] and taken["vote_a"]["validator"] == item["vote_a"]["validator"]
                    for taken in self.objects):
                self.left_out.append((item, "inconsistent"))                             # the form of a block takes one
                continue
            broken = ("block_too_large", 0) if size > self.room \
                else _carried(network_id, self.state, [item], self.backers)
            if broken is not None:
                self.left_out.append((item, broken[0]))
                continue
            self.objects.append(item)
            self.room -= size
        # How many more creations and calls the block can hold (section 9.18).
        constants = state["constants"]
        self.executions = {kind: constants[bound] for kind, bound in EXECUTED.items()}
        self.growth = _Growth(self.state["contracts"], constants["contract_bytes_per_block"])
        _count_exit_votes(self.state)
        self.transactions: list[Mapping[str, Any]] = []
        self.failed: list[int] = []
        self.finished = False

    def offer(self, tx: Mapping[str, Any]) -> tuple[str, Optional[str]]:
        """What this block does with a transaction, on the state as the
        transactions it has taken leave it: `(TAKEN, None)` once it is
        applied, as the next transaction of the block (step 2); or `LEFT`
        or `EVICTED` with the rule it breaks, in which case nothing has
        changed.

        A transaction is left when its nonce is ahead of the one of its
        sender, and below the last one there is, when the block has no
        room left for its size, or when it creates or calls a contract and
        the block holds as many creations, or calls, as the constants of
        the state allow, or would have its contracts grow by more bytes
        than they allow (section 9.18): a later block may take it. That
        last bound is known only once the transaction has run: it is run,
        and taken back. It has cost its execution, so it counts against the
        creations or the calls that this block may still run: a building
        never runs more of them than a block holds. A transaction is
        evicted when it breaks any other rule of what a block charges, on
        the state as it stands. Most of those rules read the state; three of
        them read a part of it that can change so that the transaction is
        taken later, by this block or by a later one: `wrong_signature`,
        for one signed by a key that a rotation records, which signs from
        the level after the block of the rotation; `unpaid_fee`, for one
        whose sender does not hold the fee yet, which a later transaction
        can give it; and `fee_under_floor`, for one whose fee is under the
        floor, which a protocol proposal can lower or turn off, from the
        level after the block that decides it. Which of the two a
        transaction that a block cannot take is, is no rule of the
        document: it is this module's, and what a node does with a
        transaction that is evicted is not said here.

        A transaction that is not of the schema of its regime (section
        9.5, or 9.33) is evicted for the rule the schema names, before any
        other rule is looked at: no block of that regime can take it.

        What the block looks at and keeps is a copy of the transaction,
        made here once its schema has bounded how deep it is: what its caller does with the object afterwards changes
        nothing of the block.

        Raises ValueError once the block is finished, and on what no
        block holds, as `transition` raises: the working state is then of
        no use."""
        if self.finished:
            raise ValueError("a block that is finished takes no more transactions")
        try:
            _checked(self.network_id, self.before, "transaction", tx)
        except schemas.Refused as refusal:
            return EVICTED, refusal.rule
        tx = copy.deepcopy(tx)
        size = schemas.transaction_size(tx)
        if size > self.room:
            return LEFT, "block_too_large"
        if self.executions.get(tx["kind"]) == 0:
            return LEFT, "too_many_executions"
        rule = _charged(self.network_id, self.state, tx, self._verifier, self.known)
        if rule is not None:
            ahead = self.state["nonces"].get(tx["sender"], 0) < tx["nonce"] < INT_MAX
            waits = rule == "wrong_nonce" and ahead or rule == "too_many_rescues"
            return (LEFT if waits else EVICTED), rule
        position = len(self.transactions)
        touched = _touched(self.network_id, tx) if tx["kind"] in EXECUTED else None
        before, added = [] if touched is None else self._held(tx, touched), self.growth.added
        if touched is not None:
            self.executions[tx["kind"]] -= 1
        done = _taken(self.network_id, self.state, self.proposer, tx, _asking(self.language, position),
                      self._verifier, self.known, self.growth, self.backers)
        if touched is not None and self.growth.added > max(added, self.growth.bound):
            self.growth.back(touched, added)
            self._put_back(tx, before)
            self.language.undone(position)
            return LEFT, "contracts_grow_too_much"
        if not done:
            self.failed.append(position)
        self.transactions.append(tx)
        self.room -= size
        return TAKEN, None

    def _held(self, tx: Mapping[str, Any], touched: str) -> list:
        """Every entry of the working state that a creation or a call can
        change, as it stands: the balances of its sender, of the proposer
        and of the contract, the nonce and the keys of its sender, and the
        contract. An entry that is absent is None."""
        return [("contracts", touched, self.state["contracts"].get(touched)),
                *(("balances", holder, self.state["balances"].get(holder))
                  for holder in (tx["sender"], self.proposer, touched)),
                *((table, tx["sender"], self.state[table].get(tx["sender"])) for table in ("nonces", "keys"))]

    def _put_back(self, tx: Mapping[str, Any], before: Iterable[tuple]) -> None:
        """The working state as it was before a creation or a call that the block does not take."""
        for table, holder, entry in before:
            if entry is None:
                self.state[table].pop(holder, None)
            else:
                self.state[table][holder] = entry
        if "public_key" in tx:                          # no address had this key: the block has just recorded it
            self.known.forgotten(tx["public_key"])

    def finish(self) -> dict:
        """The block as its transactions leave it, once steps 3 to 9 are
        taken: the transactions it holds, in their order, the state it
        leads to, the positions of the transactions whose operation
        failed, and the root of that state, which its header commits to.
        The header itself is the proposer's to write and sign (section
        9.7). Raises ValueError the second time."""
        if self.finished:
            raise ValueError("a block that is finished takes no more transactions, and ends once")
        self.finished = True
        self.language.done()
        _closed(self.state, self.proposer, self.parent_hash, self.backers)               # steps 3 to 9
        return {"transactions": list(self.transactions), "state": self.state, "failed": list(self.failed),
                **({"emergency": list(self.objects)} if self.objects else {}),
                "state_root": kern_state.state_root(self.network_id, self.state).hex()}


def begin(network_id: bytes, state: Mapping[str, Any], proposer: str, language: Any = None,
          objects: Sequence[Mapping[str, Any]] = (), parent_hash: Optional[str] = None) -> Building:
    """The block of the level after `state`, proposed by `proposer`, to be
    built one transaction at a time (`Building`). Its signatures are
    verified as `transition` verifies them, and `language` answers for the
    language as it does for `transition`. `objects` are the objects of an
    emergency it is offered: it takes those that break no rule, as far as
    it has room, the withdrawals first, and all of them before any
    transaction. `parent_hash` is the hash of the block that left `state`,
    as the header of the block will hold it: a block writes its last bit in
    `draw_bits`, which the seeds of the draws are taken from (section 9.16,
    step 9), and `finish` raises ValueError without it. The block after a
    first emergency block names that one in the history of the regimes too,
    and cannot be begun without it.

    Raises ValueError on a proposer that is not a validator, which the
    consensus names, and on a state of the last level there is."""
    return Building(network_id, state, proposer, language, _VERIFIED, objects, parent_hash)


def begin_verified_by(verifier: Any, network_id: bytes, state: Mapping[str, Any], proposer: str,
                      language: Any = None, objects: Sequence[Mapping[str, Any]] = (),
                      parent_hash: Optional[str] = None) -> Building:
    """`begin`, with the signatures verified by `verifier`, as
    `transition_verified_by` says: the reading of the vectors."""
    return Building(network_id, state, proposer, language, verifier, objects, parent_hash)


# ---------------------------------------------------------------------------
# Section 9.7: the moment of a block
# ---------------------------------------------------------------------------

# How far ahead of its clock a node lets a block be dated, in seconds. It is
# neither a parameter nor a constant of a state: no proposal changes it.
CLOCK_SECONDS = 10


def cadence(constants: Mapping[str, int], parent: Mapping[str, Any], header: Mapping[str, Any]) -> Optional[str]:
    """The rule that ties the moment of a block of normal operation to that
    of its parent: the name of the rule the block breaks, which makes it
    invalid, or nothing. Its `timestamp` is at least that of its parent
    plus `min_block_seconds`.

    `constants` is the table of that name of a state, which the genesis
    fixes: the one thing read in it is `min_block_seconds`. `parent` is the
    header of the block of the level before, the one whose hash is the
    `parent_hash` of `header`: for the block of level 1, the ten fields of
    the block of level 0 (kern.state.first_header). The rule reads no
    state, so it is checked on a whole history without applying a block."""
    if header["timestamp"] < parent["timestamp"] + constants["min_block_seconds"]:
        return "too_soon"
    return None


def behind(constants: Mapping[str, int], header: Mapping[str, Any], clock: int) -> bool:
    """Whether a block is dated more than `behind_seconds` behind a clock.
    A validator does not vote for the block of a first proposal dated so:
    the block is not invalid, and a node applies it, final, whenever it
    comes. A block proposed again under a certificate of pre-endorsements
    keeps the moment of its first proposal, and this rule does not read it.

    `constants` is the table of that name of a state, which the genesis
    fixes: the one thing read in it is `behind_seconds`. `clock` is read as
    for `ahead`."""
    return clock - header["timestamp"] > constants["behind_seconds"]


def cadence_of(regime: str, constants: Mapping[str, int], parent: Mapping[str, Any],
               header: Mapping[str, Any]) -> Optional[str]:
    """`cadence` for a block of a level of `regime` (kern.continuity). In an
    emergency and in the exit from one the interval is
    `emergency_min_block_seconds`: a signature of a key built on hash
    functions is long to make and to carry. The first emergency block
    follows its parent by the interval of normal operation, which
    `emergency.first_block_rule` asks."""
    if regime == continuity.NORMAL:
        return cadence(constants, parent, header)
    return "too_soon" if header["timestamp"] < parent["timestamp"] + interval_of(regime, constants) else None


def interval_of(regime: str, constants: Mapping[str, int]) -> int:
    """The least time between a block of a level of `regime` and its parent,
    in seconds: what a proposer adds to the moment of the head."""
    return constants["min_block_seconds" if regime == continuity.NORMAL else "emergency_min_block_seconds"]


def ahead(header: Mapping[str, Any], clock: int) -> bool:
    """Whether a block is dated more than CLOCK_SECONDS ahead of a clock.
    A node does not apply such a block, and a validator does not vote for
    it. The block is not invalid: the same node applies it once its clock
    has caught up.

    `clock` is the time of the node in whole seconds since 1 January 1970,
    as a `timestamp` is. This module reads no clock: the caller gives its
    own."""
    return header["timestamp"] - clock > CLOCK_SECONDS


# ---------------------------------------------------------------------------
# What the consensus asks of a state: the proposer of a round (note, section
# 4.1), and what is checked of a header, of a propose message, of a vote
# and of a certificate (sections 9.6 and 9.7).
#
# In this part `state` is the state before the block: the one the parent
# of the block left, or the first state for the block of level 1. That is
# where the consensus reads its validators (docs/consensus-wire.md):
# "BFT vote weights, quorum verification and block validation all read it
# from the parent state", and "The certificate of a level is checked against
# the validators of that level, those of the state after the block below
# it". Its `consensus_set` holds the
# validators, each with the weight the consensus counts for it, its
# `draw_weights` the same validators with the weights the draw of the
# proposers reads for the whole epoch (section 9.12), and its registry
# the key of each of them at the level of the block (section 9.14).
# ---------------------------------------------------------------------------

# The rules of this part: one family of names, those section 9.6 gives
# with what each one holds and the order in which each function looks at
# them. The vectors whose signatures are real name them (section 9.11).
# The sentence of section 9.18 on the level has two names: `wrong_level`
# for `apply`, and `not_this_level` here, for a header, a proposal, a vote
# and a certificate.
CONSENSUS_RULES = ("not_this_level", "wrong_parent", "not_the_proposer", "wrong_header_signature",
                   "signer_not_a_validator", "no_quorum", "wrong_message_signature",
                   "not_the_certificate_of_the_block")


class Lifted(NamedTuple):
    """The validators whose hybrid signature counts for one block though a
    declaration of them stands on the state before it: the block carries
    their withdrawals (section 9.14). The hash of the block is part of
    it, so that no message for another block counts by it."""

    block_hash: str
    validators: frozenset[str]

    def counts(self, holder: str, block_hash: str) -> bool:
        return block_hash == self.block_hash and holder in self.validators


# What a caller that holds no block gives: a declaration that stands is then lifted for nobody.
NOBODY = Lifted("", frozenset())


def draw_entry(state: Mapping[str, Any]) -> bytes:
    """What the draw of the proposers of the level after `state` reads, its
    entry (section 9.6): the 48 bytes of the seed of the epoch the state
    holds, `draw_seed`, the last 8 of them XORed with that level,
    written on 8 bytes, most significant byte first. The seed holds one bit
    of each of the 384 blocks before the one that ended the epoch before,
    the latest one last, and is the same for the whole epoch (section 9.16,
    step 9), as the weights are that the draw counts (`proposer`): the
    proposer of a block does not choose who proposes the block after it. The
    level is combined with the bits of the latest blocks, and is meant to
    be: two seeds that differ by these alone name the same proposers in
    another order."""
    seed, level = bytes.fromhex(state["draw_seed"]), (state["level"] + 1).to_bytes(8, "big")
    return seed[:-8] + bytes(byte ^ other for byte, other in zip(seed[-8:], level))


def proposer_draw(network_id: bytes, entry: bytes, round_: int) -> int:
    """The public draw of the proposer of a round (note, section 4.1): the
    first 8 bytes of H("kern.proposer", entry || round), read as a number.
    The entry is 48 bytes, the one of the level of the round (`draw_entry`),
    and the round is written on 4 bytes, most significant byte first.

    Raises ValueError on an entry that is not 48 bytes, and on a round
    outside 0 to 2^32 - 1."""
    if not isinstance(entry, bytes) or len(entry) != keys.HASH_BYTES:
        raise ValueError("the entry of a draw is 48 bytes")
    if not 0 <= round_ <= schemas.ROUND_MAX:
        raise ValueError("a round is a number from 0 to 2^32 - 1")
    return int.from_bytes(keys.H("kern.proposer", network_id, entry + round_.to_bytes(4, "big"))[:8], "big")


def proposer(network_id: bytes, state: Mapping[str, Any], entry: bytes, round_: int) -> str:
    """The validator the draw names for a round on an entry (note, section
    4.1; `draw_entry`): the number is taken modulo the total of the
    weights of `draw_weights`, and the proposer is the first validator, in
    the order of that list, at which the running total of the weights
    exceeds it. Its order is the order of the genesis, and its stakes are
    what backed each validator when the epoch opened (section 9.12).
    Nothing moves them before the next epoch: a validator that is slashed,
    or whose delegations end, is named with the weight it had then, and
    its votes are counted with `consensus_set`. No other rule reads
    `draw_weights`. `state` is the state before the block that is
    proposed, the one its parent left (docs/consensus-wire.md), and the
    entry is `draw_entry` of that state.

    Raises ValueError as `proposer_draw` does, and on weights that add up
    to nothing. A state has from 1 to 1,024 validators, each with a weight
    of 1 at least: its total is never zero, and the draw has no fallback
    for a list that is not the one of a state."""
    weights = state["draw_weights"]
    total = sum(listed["stake"] for listed in weights)
    if total < 1:
        raise ValueError("weights that add up to nothing are not those of a state: the draw names nobody")
    number = proposer_draw(network_id, entry, round_) % total
    # The total exceeds the number, so one running total does: the search ends on a validator of the list.
    place, running = 0, weights[0]["stake"]
    while running <= number:
        place += 1
        running += weights[place]["stake"]
    return weights[place]["address"]


def _weights(state: Mapping[str, Any]) -> dict[str, int]:
    """The weight the consensus counts for each validator, by address, in the order of `consensus_set`."""
    return {entry["address"]: entry["stake"] for entry in state["consensus_set"]}


def lifted_by(network_id: bytes, state: Mapping[str, Any], block: Mapping[str, Any]) -> Lifted:
    """The validators whose hybrid signature counts for this block because
    it carries their withdrawals (section 9.6, and 9.14). `state` is the
    state before the block. The rules of a header, of a message and of a
    certificate take what this gives, and `final_block_rule` asks for it.

    Each withdrawal is judged on that state, at the level of the block, by
    the rule of a withdrawal (`kern.emergency.withdrawal_rule`): an object
    that has the form of one gives nothing. One that is refused makes the
    block invalid, so it is the last one looked at, and nobody counts:
    whoever sends a block does not have the signatures after it verified.
    Two withdrawals of one validator are refused before any signature, as
    every block refuses the second.

    A block that is not of the next level, or whose header does not commit
    to the objects given with it, gives nobody: the hash of a block is
    that of its header, and other objects are those of another block."""
    header, objects, level = block["header"], block.get("emergency", ()), state["level"] + 1
    nobody = Lifted(schemas.block_hash(network_id, header).hex(), frozenset())
    withdrawals = [item for item in objects if item["kind"] == "withdrawal"]
    holders = frozenset(item["validator"] for item in withdrawals)
    if (header["level"] != level or not holders or len(holders) != len(withdrawals)
            or header.get("emergency_root") != schemas.emergency_root(network_id, objects).hex()):
        return nobody
    for item in withdrawals:
        if emergency.withdrawal_rule(network_id, state, state["emergency"], item, level) is not None:
            return nobody
    return Lifted(nobody.block_hash, holders)


def _signed_by_its_validator(network_id: bytes, state: Mapping[str, Any], message: Mapping[str, Any],
                             lifted: Lifted) -> bool:
    """Whether a vote or a propose message is signed by its `validator`:
    its signature verifies, in the context of its kind, with the key the
    registry holds for that address at the level of the message (section
    9.14). An address that has no key at that level signed nothing, and
    neither did a validator while a declaration of it stands, save for the
    block that `lifted` names."""
    holder = message["validator"]
    key = counted_key(state, holder, message["level"], message["signature"],
                       lifted=lifted.counts(holder, message["block_hash"]))
    return key is not None and schemas.verify_message(network_id, message, key)


def _header_but_its_signature(network_id: bytes, state: Mapping[str, Any], parent: Mapping[str, Any],
                              header: Mapping[str, Any]) -> Optional[str]:
    """What `header_rule` asks of a header before its signature:
    `not_this_level`, `wrong_parent` and `not_the_proposer`."""
    if header["level"] != state["level"] + 1:
        return "not_this_level"
    if header["parent_hash"] != schemas.block_hash(network_id, parent).hex():
        return "wrong_parent"
    if header["proposer"] != proposer(network_id, state, draw_entry(state), header["payload_round"]):
        return "not_the_proposer"
    return None


def header_rule(network_id: bytes, state: Mapping[str, Any], parent: Mapping[str, Any],
                header: Mapping[str, Any], lifted: Lifted = NOBODY) -> Optional[str]:
    """What the consensus checks of the header of a block (section 9.7):
    the name of the first rule the header breaks, or nothing. `state` is
    the state before the block, the parent state from which the
    validation of a block reads its validators (docs/consensus-wire.md).
    `parent` is the header of the block that left that state, or for a
    first state the block of level 0 of its genesis
    (kern.state.first_header).

    - `not_this_level`: the header is of the level after the state. Of a
      whole block, `apply` names that rule `wrong_level` (section 9.18).
    - `wrong_parent`: its `parent_hash` is the hash of the block of the
      level before, the hash of `parent`.
    - `not_the_proposer`: its `proposer` is the proposer of the round
      `payload_round`, the validator the draw names for that round at
      that level, on the seed of the epoch (`draw_entry`).
    - `wrong_header_signature`: its signature is the one of its proposer,
      in the context `kern.header`: it verifies with the key of that
      address at the level of the header (section 9.14). While a
      declaration of the proposer stands, no key does: its header is
      refused, and its round passes. The header of the block that carries
      its withdrawal counts: `lifted` is what `lifted_by` gives for that
      block, and names nobody when a caller holds the header alone.

    An object that breaks several rules is answered by the first one, in
    the order of section 9.6, in which the signature is verified last.
    Nothing here ties `parent` to `state`: the caller holds a state
    together with the header of the block that left it. The moment of the
    block is not looked at: `cadence` does."""
    broken = _header_but_its_signature(network_id, state, parent, header)
    if broken is not None:
        return broken
    holder, own = header["proposer"], schemas.block_hash(network_id, header).hex()
    key = counted_key(state, holder, header["level"], header["signature"], lifted=lifted.counts(holder, own))
    if key is None or not schemas.verify_header(network_id, header, key):
        return "wrong_header_signature"
    return None


def propose_rule(network_id: bytes, state: Mapping[str, Any], parent: Mapping[str, Any],
                 message: Mapping[str, Any], lifted: Lifted = NOBODY) -> Optional[str]:
    """What the consensus checks of a propose message (section 9.6): the
    name of the first rule the message breaks, or nothing. `state` is the
    state before the block that is proposed, from which the selection of
    a proposer reads its validators and the seed of its draw
    (docs/consensus-wire.md), and `parent` the header of the block that
    left it, as for `header_rule`: since the draw reads the seed of the
    epoch, nothing of `parent` is read here.

    - `not_this_level`: the message is of the level after the state.
    - `not_the_proposer`: its `validator` is the proposer of its round,
      the round at which the block is proposed: the validator the draw
      names for `round` at that level (`draw_entry`). A block proposed
      again keeps the `payload_round` and the `proposer` of its first
      proposal in its header; the message is the one of the proposer of
      the later round.
    - `wrong_message_signature`: its signature is the one of that
      validator, in the context `kern.propose`: it verifies with the key
      of that address at the level of the message. `lifted` is what
      `lifted_by` gives for the block it names, as for `header_rule`.

    The order is that of section 9.6, the signature last. What ties the
    message to its block and to the proof it travels with is the form of
    the frame that carries them (section 9.8), and is not looked at."""
    if message["level"] != state["level"] + 1:
        return "not_this_level"
    if message["validator"] != proposer(network_id, state, draw_entry(state), message["round"]):
        return "not_the_proposer"
    if not _signed_by_its_validator(network_id, state, message, lifted):
        return "wrong_message_signature"
    return None


def vote_signer_rule(network_id: bytes, state: Mapping[str, Any], vote: Mapping[str, Any],
                     lifted: Lifted = NOBODY) -> Optional[str]:
    """What the consensus checks of who signed a vote (section 9.6): the
    name of the first rule the vote breaks, or nothing.

    - `signer_not_a_validator`: its `validator` is a validator, an address
      of `consensus_set`. The validators of a network are those of its
      first state (section 9.12): every state names the same ones.
    - `wrong_message_signature`: its signature verifies with the key of
      its address at the level of the vote, in the context of its kind.
      `lifted` is what `lifted_by` gives for the block it names: a vote
      whose validator has a declaration that stands counts for the block
      that carries the withdrawal, and is refused without that block.

    The level of the vote is not compared with the one of the state: this
    is what `vote_rule` asks once it has. The key is the one the registry
    of this state holds for the level of the vote. For the level after
    the state that key is settled; for a later level, a rotation in a
    block this state has not seen can still record another. The validator
    is looked at before the signature, in the order of section 9.6."""
    if vote["validator"] not in _weights(state):
        return "signer_not_a_validator"
    if not _signed_by_its_validator(network_id, state, vote, lifted):
        return "wrong_message_signature"
    return None


def vote_rule(network_id: bytes, state: Mapping[str, Any], vote: Mapping[str, Any],
              lifted: Lifted = NOBODY) -> Optional[str]:
    """What the consensus checks of a vote (section 9.6): the name of the
    first rule the vote breaks, or nothing. `state` is the state before
    the block the vote is for: the validators of a level and the weights
    of their votes are read from the parent state (docs/consensus-wire.md).

    - `not_this_level`: the vote is of the level after the state. A state
      judges the votes of the block it comes before; what is done with a
      vote of another level is not said here.
    - `signer_not_a_validator` and `wrong_message_signature`, as
      `vote_signer_rule` says them: the signer is a validator of the
      level, and its signature verifies with the key of its address at
      that level.

    An object that breaks several rules is answered by the first one, in
    the order of section 9.6, in which a signature is verified last. Which
    block the vote is for is not looked at, save to say whether `lifted`
    is of that block."""
    if vote["level"] != state["level"] + 1:
        return "not_this_level"
    return vote_signer_rule(network_id, state, vote, lifted)


def _more_than_two_thirds(held: int, total: int) -> bool:
    """More than two thirds of a total. Nothing is divided, so nothing is
    rounded, and the two products are whole numbers as wide as they need
    to be: with a total near 2^63 - 1, which a state can hold, they pass
    2^64. A client that keeps its amounts in 64 bits computes them in
    wider integers, as it does the formulas of section 9.17."""
    return 3 * held > 2 * total


def weight_held(state: Mapping[str, Any], validators: Iterable[str]) -> tuple[int, int]:
    """The weight these validators hold together, each one counted once
    however often it is given, and the total of the weights: what a
    threshold of the consensus is counted from. The weights are those of
    `consensus_set` (section 9.12).

    Raises ValueError on an address that is not in `consensus_set`."""
    weights = _weights(state)
    signing = frozenset(validators)
    if not signing <= weights.keys():
        raise ValueError("an address that is not a validator holds no weight")
    return sum(weights[address] for address in signing), sum(weights.values())


def two_thirds(state: Mapping[str, Any], validators: Iterable[str]) -> bool:
    """Whether these validators hold the quorum of a certificate (section
    9.6): together they hold more than two thirds of the stake. Two
    thirds exactly are not enough. The count is made in whole numbers as
    wide as it needs, with no division: three times what is held passes
    2^64 when the total nears 2^63 - 1, which a state can hold.

    Raises ValueError, as `weight_held` does, on an address that is not in
    `consensus_set`."""
    return _more_than_two_thirds(*weight_held(state, validators))


def _certificate_but_its_signatures(state: Mapping[str, Any], certificate: Mapping[str, Any]) -> Optional[str]:
    """What `certificate_rule` asks of a certificate before its
    signatures: `not_this_level`, `signer_not_a_validator` and
    `no_quorum`."""
    if certificate["level"] != state["level"] + 1:
        return "not_this_level"
    signed, weights = certificate["signatures"], _weights(state)
    if any(address not in weights for address in signed):
        return "signer_not_a_validator"
    if not two_thirds(state, signed):
        return "no_quorum"
    return None


def certificate_rule(network_id: bytes, state: Mapping[str, Any], certificate: Mapping[str, Any],
                     lifted: Lifted = NOBODY) -> Optional[str]:
    """What the consensus checks of a certificate (section 9.6): the name
    of the first rule the certificate breaks, or nothing. `state` is the
    state before the block the certificate is for: the certificate of a
    level is checked against the validators of that level, those of the
    state after the block below it (docs/consensus-wire.md).

    - `not_this_level`: the certificate is of the level after the state.
    - `signer_not_a_validator`: every address is a validator of the level.
    - `no_quorum`: the validators that signed hold more than two thirds
      of the stake.
    - `wrong_message_signature`: every signature verifies with the key of
      its address at that level. The signature under an address is the
      one of the vote made of the other fields of the certificate and of
      that address (`schemas.vote_of`): that of a pre-endorsement which
      signs another valid round is no signature of the certificate. The
      signature of a validator while a declaration of it stands verifies
      with no key (section 9.14): a certificate that holds one is refused,
      unless it is that of the block which carries the withdrawal, as
      `lifted` says.

    Every signature is verified, and not only those of a quorum: the
    document says every one. The order is that of section 9.6, in which
    the quorum, which costs no verification, is looked at before any
    signature. Which block the certificate is for is not looked at: the
    form of a final block and of a frame ties a certificate to its block
    (sections 9.7 and 9.8), and `final_block_rule` ties it again."""
    broken = _certificate_but_its_signatures(state, certificate)
    if broken is not None:
        return broken
    for address in certificate["signatures"]:
        if not _signed_by_its_validator(network_id, state, schemas.vote_of(certificate, address), lifted):
            return "wrong_message_signature"
    return None


def smallest_certificate(state: Mapping[str, Any], certificate: Mapping[str, Any]) -> dict:
    """The certificate a node keeps and serves (section 9.6): a
    certificate from which no signature can be taken away without losing
    the quorum. Which of the valid signatures a certificate holds is not
    a rule of the document, and two nodes can keep two certificates: the
    choice made here is a choice of this module. It keeps the signatures
    of the largest weights, taken by decreasing weight and, among equal
    weights, in the order of `consensus_set`, until they hold more than
    two thirds of the stake: no shorter part of the signatures it was
    given holds the quorum.

    The fields the votes share are kept as they are, and the
    signatures that are kept stand in the order the certificate gave
    them. Nothing is verified here. This is asked once `certificate_rule`
    has accepted the certificate, on the same state, the one before the
    block: when the block is accepted, and while that state is at hand.

    Raises ValueError on a state that is not the one before the block of
    the certificate, of another level: its weights are not those the
    certificate is judged by. And when the signers do not hold the
    quorum, and as `weight_held` does when one of them is not a
    validator."""
    if certificate["level"] != state["level"] + 1:
        raise ValueError("a certificate is reduced on the state before its block, the one of the level below it")
    signed = certificate["signatures"]
    held, total = weight_held(state, signed)
    if not _more_than_two_thirds(held, total):
        raise ValueError("signers that do not hold the quorum make no certificate to keep")
    weights = _weights(state)
    # A sort keeps what it finds equal in the order it was given: validators of the same weight stay in the
    # order of `consensus_set`.
    heaviest = sorted((address for address in weights if address in signed), key=lambda address: -weights[address])
    count, running = 0, 0
    while not _more_than_two_thirds(running, total):
        running += weights[heaviest[count]]
        count += 1
    kept = frozenset(heaviest[:count])
    return {**certificate,
            "signatures": {address: signature for address, signature in signed.items() if address in kept}}


def final_block_rule(network_id: bytes, state: Mapping[str, Any], parent: Mapping[str, Any],
                     final_block: Mapping[str, Any]) -> Optional[str]:
    """A block and the certificate that makes it final (section 9.7),
    judged in one go before the block is applied: the name of the first
    rule that is broken, or nothing.

    - `not_the_certificate_of_the_block`: the certificate is the one of
      this block: of the kind `endorse`, for the level of its header, at
      its payload round or after it, and for its hash. The form of a final
      block holds the same four points (section 9.7); they are asked here
      again, before any signature is verified, so that a caller that
      judges a block in one go cannot take for final a block that is only
      locked, or another block.

    Then what costs no signature: what `header_rule` asks of the header,
    `cadence_of` its moment, with the constants of the state, and
    `certificate_rule` of the certificate, each on the state before the
    block, where the consensus reads its validators
    (docs/consensus-wire.md), and on the header of the block that left it.
    Then the signatures:

    - `wrong_header_signature`: that of the header, as `header_rule` says;
    - `wrong_message_signature`: those of the certificate, as
      `certificate_rule` says.

    The withdrawals that the block carries are read here, by `lifted_by`,
    for its header and for its certificate alike, and only if they can
    change an answer: if a declaration of its proposer, or of a signer of
    its certificate, stands at its level, and once the header verifies
    with the hybrid key of its proposer, as if they were all valid. A
    block that its proposer did not sign has none of their signatures
    verified, whatever it copies from others.

    That order is the one of section 9.6. It applies nothing and reads no
    clock: `apply` says whether the block leads to the state its header
    commits to, and `ahead` whether a node takes it yet."""
    constants, header = state["constants"], final_block["block"]["header"]
    certificate = final_block["certificate"]
    if (certificate["kind"] != "endorse" or certificate["level"] != header["level"]
            or certificate["round"] < header["payload_round"]
            or certificate["block_hash"] != schemas.block_hash(network_id, header).hex()):
        return "not_the_certificate_of_the_block"
    holder, level, own = header["proposer"], header["level"], certificate["block_hash"]
    broken = (_header_but_its_signature(network_id, state, parent, header)
              or cadence_of(continuity.regime_at(state, level), constants, parent, header)
              or _certificate_but_its_signatures(state, certificate))
    if broken is not None:
        return broken
    key = counted_key(state, holder, level, header["signature"], lifted=True)
    if key is None or not schemas.verify_header(network_id, header, key):
        return "wrong_header_signature"
    silent = any(emergency.declared(state["emergency"], signer, level) for signer in (
        holder, *certificate["signatures"]))
    lifted = lifted_by(network_id, state, final_block["block"]) if silent else NOBODY
    if counted_key(state, holder, level, header["signature"], lifted=lifted.counts(holder, own)) is None:
        return "wrong_header_signature"
    for address in certificate["signatures"]:
        if not _signed_by_its_validator(network_id, state, schemas.vote_of(certificate, address), lifted):
            return "wrong_message_signature"
    return None
