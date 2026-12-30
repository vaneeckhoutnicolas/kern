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
    transition(network_id, state, block)   the same without the root of the header: the eight steps
    begin(network_id, state, proposer)     the block of the next level, built one transaction at a time
    Verifier                               what verifies the signatures of a block: the two rules apart
    apply_verified_by, transition_verified_by, begin_verified_by
                                           the same three, with a verifier the caller gives: the vectors
    charge, first_keys, rotate             what a block charges, and the keys it records
    decide, guard, delegate, govern, attest, contract
                                           one part of a block each, on the tables it reads
    reward, tally, slash                   the arithmetic of a block
    cadence(constants, parent, header)     the rule that ties the moment of a block to that of its parent
    ahead(header, clock)                   whether a block is dated too far ahead of a clock
    draw_entry(state), proposer(network_id, state, entry, round_)
                                           what the draw of the next level reads, and the validator it names
    header_rule, propose_rule, vote_rule, certificate_rule
                                           what the consensus checks of each, on the state before the block
    final_block_rule(network_id, state, parent, final_block)
                                           a block and its certificate, judged in one go before it is applied
    weight_held, two_thirds, smallest_certificate
                                           what validators hold together, and the certificate a node keeps

A rule that is broken is answered by its name, the one the vectors give
it. `apply` and `transition` answer `{"valid": False, "rule": ...}`, with
the position of the transaction that breaks the rule where there is one.
An operation that fails is another matter: its transaction stays in the
block, has paid its fee, and its position is in `failed`. What the
consensus checks is answered by the name of the first rule that is
broken, or by nothing: those names, and the order in which each function
looks at its rules, are those of section 9.6 (CONSENSUS_RULES).

Signatures. `apply`, `transition` and `begin` verify every signature of a
block, each with the key the registry holds for its level (kern.state):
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
that moment to the one of its parent is held by `cadence`: a caller that
judges a block asks `header_rule`, `cadence` and `certificate_rule` as
well as `apply`, and `final_block_rule` asks the first three in one go,
once it has found that the certificate is the one of the block.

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

import copy
import math
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from . import keys, schemas, skald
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
DELEGATING_RULES = ("no_such_validator", "own_validator", "other_validator", "stake_not_held", "no_delegation",
                    "release_out_of_range")
PROPOSING_RULES = ("not_by_a_validator", "known_proposal", "crossed_rates", "floor_above_its_cap", "bond_not_held",
                   "voter_not_a_validator", "unknown_proposal", "vote_not_open")
ATTESTING_RULES = ("amount_not_held", "unknown_attestation", "not_the_issuer", "revoked_already",
                   "slashed_attestation")
CONTRACT_RULES = ("code_refused", "fields_out_of_bounds", "undeclared_field", "wrong_value", "address_not_named",
                  "invariant_refused", "not_a_contract", "payment_not_held", "wrong_parameters", "execution_refused",
                  "adds_too_much")
SLASH_RULES = ("no_double_vote", "not_an_offence", "not_a_validator", "not_yet", "too_old", "slashed_already",
               "not_two", "no_contradiction", "slashed_before", "not_at_once", "nothing_to_take")
CADENCE_RULES = ("too_soon",)

# The two rules of the signatures, which no vector of the schemas names,
# since a schema verifies no signature: the vectors whose signatures are
# real name them (section 9.11). The eighth rule of what a block charges:
# every signature verifies, or the block is invalid. And the rule of the
# votes a report quotes: each is signed with the key of its level, or the
# report fails.
SIGNATURE_RULE = "wrong_signature"
EVIDENCE_RULE = "votes_not_signed"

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


def _backings(state: Mapping[str, Any]) -> list[dict]:
    """What backs each validator now, in the order of `validators`: the
    weights that a snapshot takes."""
    delegated: dict[str, int] = {}
    for delegation in state["delegations"].values():
        delegated[delegation["validator"]] = delegated.get(delegation["validator"], 0) + delegation["amount"]
    return [{"address": validator["address"], "stake": validator["stake"] + delegated.get(validator["address"], 0)}
            for validator in state["validators"]]


def _opened(new: dict) -> None:
    """Step 1 of a block, on the copy of the state before it: `level`
    becomes the level of the block. When that level is a multiple of
    `epoch_blocks`, the block takes the snapshot of an epoch, and the
    weights that the draws of the epoch read, `draw_weights`, are taken
    here: what backs each validator before any transaction of the block.
    Nothing else writes them (section 9.16)."""
    constants = new["constants"]
    new["level"] += 1
    if new["level"] % constants["epoch_blocks"] == 0:
        new["draw_weights"] = _backings(new)


def _backed(tables: dict, validator: str) -> None:
    """The weight of a validator in `consensus_set` comes down to what
    backs it, at once. Nothing raises it before the next snapshot, and
    `draw_weights` does not move."""
    weight = next(entry for entry in tables["consensus_set"] if entry["address"] == validator)
    weight["stake"] = min(weight["stake"], _backing(tables, validator))


# ---------------------------------------------------------------------------
# Section 9.16: what a block charges
# ---------------------------------------------------------------------------


def _too_large(parameters: Mapping[str, Any], transactions: Sequence[Mapping[str, Any]]) -> bool:
    return sum(schemas.transaction_size(tx) for tx in transactions) > parameters["max_block_bytes"]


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
            tx: Mapping[str, Any]) -> Optional[str]:
    """The rule of what a block charges that one transaction breaks when
    its turn comes, which makes its block invalid, or nothing: it changes
    nothing, and `_pay` charges it.

    A transaction that breaks several of these rules makes its block
    invalid by each of them, and the document sets no order among them.
    The one named here is the first of this order: the floor, the
    treasury, the chain, the nonce, the fee."""
    parameters, sender, fee = state["parameters"], tx["sender"], tx["fee"]
    if parameters["fee_floor_enabled"]:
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
    """The public keys of a key registry: every entry of every address,
    the earlier keys of an address among them. They are read off the
    registry the first time a block looks for one, as the transactions
    before it left the registry, and each key the block records afterwards
    is added. A block looks through the registry that way once at most,
    however many keys it looks for. This is no part of the state: the
    state holds the registry (section 9.14), and the root reads it."""

    def __init__(self, registry: Mapping[str, Any]) -> None:
        self.registry = registry
        self.texts: Optional[set[str]] = None

    def holds(self, text: str) -> bool:
        """Whether an address has had this public key, given by its text."""
        if self.texts is None:
            self.texts = {entry["public_key"] for entries in self.registry.values() for entry in entries}
        return text in self.texts

    def recorded(self, text: str) -> None:
        """A public key the block has just recorded in the registry."""
        if self.texts is not None:
            self.texts.add(text)

    def forgotten(self, text: str) -> None:
        """A public key the block had just recorded, taken back out of the registry."""
        if self.texts is not None:
            self.texts.discard(text)


def _key_rule(network_id: bytes, registry: Mapping[str, Any], tx: Mapping[str, Any], known: _Known) -> Optional[str]:
    """Looks at the two keys a transaction carries, on the registry as the
    transactions before it left it: the rule it breaks, the first one in
    the order of the document, which makes its block invalid, or nothing.
    It records nothing: `_record` does.

    A text form is the one spelling of its key (note, section 5), so two
    keys of a registry are the same key exactly when their texts are."""
    sender = tx["sender"]
    if "public_key" not in tx:
        return None if sender in registry else "key_missing"
    if sender in registry:
        return "key_carried_again"
    public_key = keys.public_key_from_text(tx["public_key"])
    if keys.account_address(network_id, public_key, keys.backup_key_from_text(tx["backup_key"])) != sender:
        return "key_of_another"
    if not keys.public_key_is_valid(public_key):
        return "not_a_key"
    # The public key alone: two addresses may have the same backup key.
    if known.holds(tx["public_key"]):
        return "key_known"
    return None


def _record(registry: dict, level: int, tx: Mapping[str, Any], known: _Known) -> None:
    """The two keys a transaction carries, once `_key_rule` lets them
    through, recorded for its sender from the level of the block."""
    if "public_key" in tx:
        registry[tx["sender"]] = [{"from": level, "public_key": tx["public_key"], "backup_key": tx["backup_key"]}]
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
    (`level`) and `keys`. The second transaction of a new account finds
    the keys its first one recorded."""
    registry = copy.deepcopy(before["keys"])
    known = _Known(registry)
    for position, tx in enumerate(transactions):
        rule = _key(network_id, registry, before["level"], tx, known)
        if rule is not None:
            return {"valid": False, "rule": rule, "at": position}
    return {"valid": True, "keys": registry}


def _key_of(state: Mapping[str, Any], level: int, tx: Mapping[str, Any]) -> Optional[bytes]:
    """The key of the sender of a transaction at the level of its block,
    once the rules of the keys hold for it: the one it carries, which is
    recorded from that level, or the one the registry holds. A key that a
    rotation of this block recorded is current from the next level: it
    signs nothing here."""
    if "public_key" in tx:
        return keys.public_key_from_text(tx["public_key"])
    return kern_state.current_key(state, tx["sender"], level)


def _signed(network_id: bytes, key: Optional[bytes], tx: Mapping[str, Any]) -> bool:
    """The eighth rule of what a block charges: the signature of a
    transaction verifies with the key of its sender at the level of the
    block, and in a `rotate_key` the second signature verifies with the new
    key, in the context `kern.rotate` (note, sections 6.3 and 6.4)."""
    if key is None or not schemas.verify_transaction(network_id, tx, key):
        return False
    return tx["kind"] != "rotate_key" or schemas.verify_rotation(network_id, tx)


# ---------------------------------------------------------------------------
# Section 9.16: what a rotation does
# ---------------------------------------------------------------------------


def _rotate(registry: dict, level: int, tx: Mapping[str, Any], known: _Known) -> str:
    """A `rotate_key` on the key registry, in the block of a level:
    `rotated`, or the rule that makes it fail, the first one broken in the
    order of the document, in which case nothing has changed.

    Raises ValueError on what no block holds: a sender that has no key,
    and a new key that does not pass the check made of a key before it is
    recorded. No signature verifies with such a key, so the block that
    holds a rotation to it is invalid by its second signature."""
    sender, params = tx["sender"], tx["params"]
    mine = registry.get(sender)
    if not mine:
        raise ValueError("a sender without a key: no block applies its rotation")
    new_key = keys.public_key_from_text(params["new_public_key"])
    if not keys.public_key_is_valid(new_key):
        raise ValueError("a new key that passes no check: its second signature verifies nothing, and no block holds it")
    if known.holds(params["new_public_key"]):
        return "key_recorded"
    new_parts = kern_state.key_parts(new_key)
    for entry in mine:
        had = kern_state.key_parts(keys.public_key_from_text(entry["public_key"]))
        if new_parts[0] == had[0] or new_parts[1] == had[1]:
            return "earlier_part"
    if any(entry["backup_key"] == params["new_backup_key"] for entry in mine):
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
    the level of the block (`level`) and `keys`; the transactions are whole
    `rotate_key` transactions. Each one is looked at on the registry as
    those before it left it.

    Returns what each one did, `rotated` or the rule that makes it fail,
    then the registry as they leave it. A rotation that fails stays in its
    block. No signature is verified here."""
    registry = copy.deepcopy(before["keys"])
    known = _Known(registry)
    did = [_rotate(registry, before["level"], tx, known) for tx in transactions]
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

DELEGATING_TABLES = ("balances", "validators", "consensus_set", "delegations", "delegation_unbonding")


def _stake(tables: dict, level: int, period: int, tx: Mapping[str, Any]) -> str:
    """A `delegate_stake` or an `undelegate_stake` on the tables of a
    state, in the block of a level: `delegated`, `ended`, or the rule that
    makes it fail, in which case nothing has changed."""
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
        if balances.get(sender, 0) < amount:
            return "stake_not_held"
        _move(balances, sender, -amount)
        if mine is None:
            mine = tables["delegations"][sender] = {"validator": validator, "amount": 0, "tranches": []}
        mine["amount"] += amount
        if mine["tranches"] and mine["tranches"][-1]["level"] == level:
            mine["tranches"][-1]["amount"] += amount    # one tranche for each level at which the sender delegated
        else:
            mine["tranches"].append({"level": level, "amount": amount})
        return "delegated"
    if mine is None:
        return "no_delegation"
    if level + period > INT_MAX:
        return "release_out_of_range"
    del tables["delegations"][sender]
    tables["delegation_unbonding"].append({"delegator": sender, **mine, "unbonding_from": level,
                                           "release_at": level + period})
    _backed(tables, mine["validator"])
    return "ended"


def delegate(before: Mapping[str, Any], operations: Sequence[Mapping[str, Any]]) -> dict:
    """What the delegations of a block do, and the ends of delegations.
    `before` holds the level of the block (`level`),
    `delegation_unbonding_blocks`, and the tables they read and write:
    `balances`, `validators`, `consensus_set`, `delegations` and
    `delegation_unbonding`. An operation is its `sender`, its `kind` and,
    for a `delegate_stake`, its `amount` and its `params`.

    Returns what each operation did, `delegated` or `ended`, or the rule
    that makes it fail; then the tables as the operations leave them."""
    tables = copy.deepcopy({name: before[name] for name in DELEGATING_TABLES})
    did = [_stake(tables, before["level"], before["delegation_unbonding_blocks"], operation)
           for operation in operations]
    return {"did": did, **tables}


# ---------------------------------------------------------------------------
# Section 9.16: proposals and votes
# ---------------------------------------------------------------------------

OPEN_VOTES = {"protocol": ("exploration", "adoption"), "treasury": ("voting",)}


def _govern(network_id: bytes, tables: dict, bonds: Mapping[str, Any], level: int, tx: Mapping[str, Any]) -> str:
    """A `governance_propose` or a `governance_vote` on the tables of a
    state, in the block of a level: `submitted`, `voted`, or the rule that
    makes it fail, in which case nothing has changed. `bonds` holds
    `protocol_bond` and `treasury_bond`."""
    sender, params, balances = tx["sender"], tx["params"], tables["balances"]
    track = params["track"]
    proposals = tables["governance"][track]
    validates = _validating(tables, sender) is not None
    if tx["kind"] == "governance_propose":
        payload, bond = params["payload"], bonds[track + "_bond"]
        identifier = schemas.proposal_id(network_id, tx).hex()
        if track == "protocol" and not validates:
            return "not_by_a_validator"
        if any(proposal["proposal_id"] == identifier for proposal in proposals):
            return "known_proposal"
        rates = payload.get("params", {})
        if "i_min_ppm" in rates and "i_max_ppm" in rates and rates["i_min_ppm"] > rates["i_max_ppm"]:
            return "crossed_rates"
        if kern_state.largest_floor(rates) > kern_state.FEE_FLOOR_CAP:
            return "floor_above_its_cap"
        if balances.get(sender, 0) < bond:
            return "bond_not_held"
        _move(balances, sender, -bond)
        proposal = {"proposal_id": identifier, "submitter": sender, "payload": copy.deepcopy(payload),
                    "submitted_at": level, "phase": "submitted"}
        if track == "protocol":
            proposal.update(exploration_votes={}, adoption_votes={}, double_votes=[])
        else:
            proposal["votes"] = {}
        proposals.append({**proposal, "bond": bond})
        return "submitted"
    if not validates:
        return "voter_not_a_validator"
    named = next((proposal for proposal in proposals if proposal["proposal_id"] == params["proposal_id"]), None)
    if named is None:
        return "unknown_proposal"
    phase = named["phase"]
    if phase not in OPEN_VOTES[track]:
        return "vote_not_open"
    if track == "treasury":
        named["votes"][sender] = params["vote"]         # the last vote of a validator replaces its first
        return "voted"
    votes = named[phase + "_votes"]
    if sender not in votes:
        votes[sender] = params["vote"]                  # the first vote of a phase stands
    elif votes[sender] != params["vote"] and not any(double["voter"] == sender and double["phase"] == phase
                                                     for double in named["double_votes"]):
        # A vote that contradicts the first one does not replace it: it is recorded, once, and can be reported.
        named["double_votes"].append({"voter": sender, "phase": phase, "level": level, "punished": False})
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
    named["revoked_at"] = level                         # the bond returns later, at step 4 of a block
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
    `delegations` as the transactions of the block left them.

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


SLASHED_TABLES = ("validators", "consensus_set", "delegations", "delegation_unbonding", "attestations",
                  "consensus_slashes", "protocol")


def _slash(tables: dict, offender: str, offence: int) -> Optional[tuple[int, int]]:
    """Slashes a validator for an offence of a level: what goes to the
    sender of the report and what is burned, or nothing when the slash
    would take nothing, in which case nothing has changed. A tranche
    answers when it was bonded at the level of the offence or before, in a
    delegation that stands or in one that ended at that level or after."""
    validator = next(entry for entry in tables["validators"] if entry["address"] == offender)
    taken = validator["stake"] * 30 // 100
    exposed = [holding for holding in tables["delegations"].values() if holding["validator"] == offender]
    exposed += [holding for holding in tables["delegation_unbonding"]
                if holding["validator"] == offender and holding["unbonding_from"] >= offence]
    cuts = [(holding, tranche, tranche["amount"] * 30 // 100)
            for holding in exposed for tranche in holding["tranches"] if tranche["level"] <= offence]
    if taken == 0 and not any(cut for _, _, cut in cuts):
        return None
    validator["stake"] -= taken
    burned = taken - taken // 10
    for holding, tranche, cut in cuts:
        tranche["amount"] -= cut
        holding["amount"] -= cut
        burned += cut
    _backed(tables, offender)
    return taken // 10, burned


def _report(tables: dict, protocol: Sequence[dict], level: int, period: int, operation: Mapping[str, Any],
            signed: Optional[Callable[[Mapping[str, Any]], bool]] = None) -> Any:
    """What the report of an offence does to the tables of a state, in the
    block of a level: the rule that makes it fail, the first one broken in
    the order of the document, or what each address receives and what is
    burned. An operation is its `sender`, its `kind` and its `params`.

    `signed` says of a vote whether its validator signed it with the key
    of its level. When it is given, the two votes of a
    `slash_consensus_equivocation` are asked for it once the rules that
    read them hold, and before anything is taken."""
    sender, kind, params = operation["sender"], operation["kind"], operation["params"]
    credits: dict[str, int] = {}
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
        taken = max(one["bond"], two["bond"]) * 30 // 100
        if taken == 0:
            return "nothing_to_take"
        _move(credits, one["issuer"], one["bond"] + two["bond"] - taken)        # what is left returns to the issuer
        _move(credits, sender, taken // 10)
        for attestation in (one, two):
            attestation.update(bond=0, slashed=True)
        return credits, taken - taken // 10
    if kind == "slash_equivocation":
        doubles = [double for proposal in protocol if proposal["proposal_id"] == params["proposal_id"]
                   for double in proposal["double_votes"]
                   if double["voter"] == params["equivocator"] and not double["punished"]]
        if not doubles:
            return "no_double_vote"
        offender, offence = params["equivocator"], doubles[0]["level"]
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
        if offence + period < level:
            return "too_old"
        if vote in tables["consensus_slashes"]:
            return "slashed_already"
        if signed is not None and not (signed(one) and signed(two)):
            return EVIDENCE_RULE
    outcome = _slash(tables, offender, offence)
    if outcome is None:
        return "nothing_to_take"
    if kind == "slash_equivocation":
        doubles[0]["punished"] = True
    else:
        tables["consensus_slashes"].append(vote)
    _move(credits, sender, outcome[0])
    return credits, outcome[1]


def slash(before: Mapping[str, Any], operations: Sequence[Mapping[str, Any]]) -> dict:
    """What the reports of offences in a block do. `before` holds the level
    of the block (`level`), `delegation_unbonding_blocks`, and the tables a
    slash reads and writes: `validators`, `consensus_set`, `delegations`,
    `delegation_unbonding`, `attestations`, `consensus_slashes` and, under
    `protocol`, the proposals of the protocol track, each with its
    `proposal_id` and its `double_votes`. An operation is its `sender`, its
    `kind` and its `params`.

    Returns what each operation did, `slashed` or the rule that makes it
    fail; then what each address receives (`credits`), what was burned,
    and the tables as the operations leave them. No signature is verified
    here: the votes of these tables carry none."""
    tables = copy.deepcopy({name: before[name] for name in SLASHED_TABLES})
    credits: dict[str, int] = {}
    burned, did = 0, []
    for operation in operations:
        outcome = _report(tables, tables["protocol"], before["level"], before["delegation_unbonding_blocks"], operation)
        if isinstance(outcome, str):
            did.append(outcome)
            continue
        for holder, amount in outcome[0].items():
            _move(credits, holder, amount)
        burned += outcome[1]
        did.append("slashed")
    return {"did": did, "credits": credits, "burned": burned, **tables}


# ---------------------------------------------------------------------------
# Section 9.18: a whole block. The eight steps of section 9.16 on one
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
             known: _Known, growth: _Growth) -> bool:
    """The operation of a transaction that has paid, on a whole state:
    whether it succeeded. One that fails changes nothing else."""
    kind, level, constants = tx["kind"], state["level"], state["constants"]
    period = constants["delegation_unbonding_blocks"]
    if kind == "transfer":
        return _transfer(state["balances"], tx)
    if kind in ("release_payment", "cancel_payment"):
        return _guard(state, tx)
    if kind in ("delegate_stake", "undelegate_stake"):
        return _stake(state, level, period, tx) not in DELEGATING_RULES
    if kind in ("governance_propose", "governance_vote"):
        return _govern(network_id, state, constants, level, tx) not in PROPOSING_RULES
    if kind in ("attest", "revoke_attestation"):
        return _attest(network_id, state, level, tx) not in ATTESTING_RULES
    if kind in ("originate", "call"):
        return _contract(network_id, state, tx, says, growth) not in CONTRACT_RULES
    if kind == "rotate_key":
        return _rotate(state["keys"], level, tx, known) not in ROTATING_RULES
    def signed(vote: Mapping[str, Any]) -> bool:
        """A vote quoted as evidence, asked of the verifier with the key the registry held at its level."""
        return verifier.evidence(network_id, kern_state.current_key(state, vote["validator"], vote["level"]), vote)
    outcome = _report(state, state["governance"]["protocol"], level, period, tx, signed)
    if isinstance(outcome, str):
        return False
    for holder, amount in outcome[0].items():
        _move(state["balances"], holder, amount)
    state["total_supply"] -= outcome[1]
    return True


_NEXT = {("protocol", "submitted"): "exploration", ("protocol", "cooldown"): "adoption",
         ("treasury", "submitted"): "voting"}


def _move_on(state: dict) -> None:
    """Step 6: every proposal whose phase ends at the level of the state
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

    `key` is None for an address that has no key at that level: nothing
    verifies then. Each method answers for one rule, and neither reads
    what the other answers. Another object with the same two methods can
    be given in its place, to `apply_verified_by` and the two functions
    beside it: the tests give one to read the vectors, whose signatures
    are fillers."""

    def transaction(self, network_id: bytes, key: Optional[bytes], tx: Mapping[str, Any]) -> bool:
        return _signed(network_id, key, tx)

    def evidence(self, network_id: bytes, key: Optional[bytes], vote: Mapping[str, Any]) -> bool:
        return key is not None and schemas.verify_message(network_id, vote, key)


_VERIFIED = Verifier()                  # what `apply`, `transition` and `begin` ask, and what nothing replaces


def _charged(network_id: bytes, new: Mapping[str, Any], tx: Mapping[str, Any], verifier: Any,
             known: _Known) -> Optional[str]:
    """The rule of what a block charges that one transaction breaks, on the
    state as the transactions before it left it (section 9.16): the first
    one in the order of this module, the six rules of a block, then the
    five of the keys, then the signature; or nothing. Nothing changes
    here, so that a transaction that a block cannot take leaves the state
    as it found it."""
    rule = _unpaid(new, new["balances"], new["nonces"], tx) or _key_rule(network_id, new["keys"], tx, known)
    if rule is None and not verifier.transaction(network_id, _key_of(new, new["level"], tx), tx):
        rule = SIGNATURE_RULE
    return rule


def _taken(network_id: bytes, new: dict, proposer: str, tx: Mapping[str, Any], says: Says, verifier: Any,
           known: _Known, growth: _Growth) -> bool:
    """A transaction that breaks no rule of what a block charges, taken by
    its block: its fee moves to the proposer, its sender takes its next
    nonce, the keys it carries are recorded from the level of the block,
    and its operation is applied (section 9.16). Whether the operation
    succeeded: one that fails changes nothing else, and its transaction
    stays in the block, having paid."""
    _pay(new["balances"], new["nonces"], proposer, tx)
    _record(new["keys"], new["level"], tx, known)
    return _operate(network_id, new, tx, says, verifier, known, growth)


def _closed(new: dict, proposer: str, parent_hash: Optional[str]) -> None:
    """Steps 3 to 8 of a block, once its transactions are applied: the
    reward, the bonds and the delegations that return, the proposals that
    move on, what leaves the state, and the snapshot at the end of an
    epoch with the seed of its draws, the hash of the parent of the block,
    `parent_hash` (section 9.16). Raises ValueError on a block that takes
    the snapshot without the hash of its parent."""
    level = new["level"]
    balances, constants = new["balances"], new["constants"]
    minted = reward(new, proposer)                                                       # step 3
    for holder, amount in minted["credits"].items():
        _move(balances, holder, amount)
    new["total_supply"] = minted["total_supply"]
    held = constants["attestation_unbonding_blocks"]                                     # step 4
    for attestation in new["attestations"].values():
        if "revoked_at" in attestation and attestation["revoked_at"] + held == level:
            _move(balances, attestation["issuer"], attestation["bond"])
            attestation["bond"] = 0
    staying = []                                                                         # step 5
    for leaving in new["delegation_unbonding"]:
        if leaving["release_at"] == level:
            _move(balances, leaving["delegator"], leaving["amount"])
        else:
            staying.append(leaving)
    new["delegation_unbonding"] = staying
    _move_on(new)                                                                        # step 6
    period = constants["delegation_unbonding_blocks"]                                    # step 7
    for track in kern_state.TRACKS:
        new["governance"][track] = [proposal for proposal in new["governance"][track]
                                    if "ended_at" not in proposal or proposal["ended_at"] + period != level]
    new["consensus_slashes"] = [vote for vote in new["consensus_slashes"] if vote["level"] + period != level]
    if level % constants["epoch_blocks"] == 0:                                           # step 8
        new["consensus_set"] = _backings(new)
        if parent_hash is None:
            raise ValueError("the block that takes the snapshot of an epoch writes the hash of its parent")
        new["draw_hash"] = parent_hash


def _form(network_id: bytes, block: Any) -> Optional[dict]:
    """What a block that is not of its schema (section 9.7) answers, or
    nothing for a block of its schema: the block is invalid for the rule
    the schema names, with the position of the transaction where the
    schema finds it, as a rule of what a block charges is answered. The
    header and the two roots are part of that form; a rule found there
    has no position.

    A node checks a block against its schema where it receives it
    (kern.schemas). This module checks it again, before any other rule:
    nothing it applies is of another form, whoever gives it the block."""
    try:
        schemas.check("block", block, network_id)
    except schemas.Refused as refusal:
        steps = refusal.steps
        within = len(steps) > 1 and steps[0] == "transactions" and steps[1].isdigit()
        return {"valid": False, "rule": refusal.rule, **({"at": int(steps[1])} if within else {})}
    return None


def transition(network_id: bytes, state: Mapping[str, Any], block: Mapping[str, Any], language: Any = None) -> dict:
    """What a block does to a whole state, by the eight steps of section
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
    refused = _form(network_id, block)
    if refused is not None:
        return refused
    header, transactions = block["header"], block["transactions"]
    level, proposer = header["level"], header["proposer"]
    if level != state["level"] + 1:
        return {"valid": False, "rule": "wrong_level"}
    if _too_large(state["parameters"], transactions):
        return {"valid": False, "rule": "block_too_large"}
    constants = state["constants"]
    if _too_many(constants, transactions):
        return {"valid": False, "rule": "too_many_executions"}
    if _validating(state, proposer) is None:
        raise ValueError("the proposer of a block is a validator: the consensus says which one")
    language = NodeInterpreter() if language is None else language
    new = copy.deepcopy(dict(state))                                                     # the one copy
    _opened(new)                                                                         # step 1
    known, growth = _Known(new["keys"]), _Growth(new["contracts"], constants["contract_bytes_per_block"])
    failed = []
    for position, tx in enumerate(transactions):                                         # step 2
        rule = _charged(network_id, new, tx, verifier, known)
        if rule is not None:
            return {"valid": False, "rule": rule, "at": position}
        if not _taken(network_id, new, proposer, tx, _asking(language, position), verifier, known, growth):
            failed.append(position)
    language.done()
    if growth.added > growth.bound:
        return {"valid": False, "rule": "contracts_grow_too_much"}
    _closed(new, proposer, header["parent_hash"])                                        # steps 3 to 8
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
    building is one a caller sets."""

    def __init__(self, network_id: bytes, state: Mapping[str, Any], proposer: str, language: Any,
                 verifier: Any, parent_hash: Optional[str] = None) -> None:
        level = state["level"] + 1
        if level > INT_MAX:
            raise ValueError("a state of the last level there is has no block after it")
        if _validating(state, proposer) is None:
            raise ValueError("the proposer of a block is a validator: the consensus says which one")
        self.network_id, self.proposer, self._verifier = network_id, proposer, verifier          # given once
        self.parent_hash = parent_hash                                  # the block it builds holds it in its header
        self.language = NodeInterpreter() if language is None else language
        self.state = copy.deepcopy(dict(state))                                          # the one copy
        _opened(self.state)                                                              # step 1
        self.known = _Known(self.state["keys"])
        self.room = state["parameters"]["max_block_bytes"]
        # How many more creations and calls the block can hold (section 9.18).
        constants = state["constants"]
        self.executions = {kind: constants[bound] for kind, bound in EXECUTED.items()}
        self.growth = _Growth(self.state["contracts"], constants["contract_bytes_per_block"])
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

        A transaction that is not of its schema (section 9.5) is evicted
        for the rule the schema names, before any other rule is looked
        at: no block can take it.

        What the block looks at and keeps is a copy of the transaction,
        made here once its schema has bounded how deep it is: what its caller does with the object afterwards changes
        nothing of the block.

        Raises ValueError once the block is finished, and on what no
        block holds, as `transition` raises: the working state is then of
        no use."""
        if self.finished:
            raise ValueError("a block that is finished takes no more transactions")
        try:
            schemas.check("transaction", tx, self.network_id)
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
            return (LEFT if rule == "wrong_nonce" and ahead else EVICTED), rule
        position = len(self.transactions)
        touched = _touched(self.network_id, tx) if tx["kind"] in EXECUTED else None
        before, added = [] if touched is None else self._held(tx, touched), self.growth.added
        if touched is not None:
            self.executions[tx["kind"]] -= 1
        done = _taken(self.network_id, self.state, self.proposer, tx, _asking(self.language, position),
                      self._verifier, self.known, self.growth)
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
        """The block as its transactions leave it, once steps 3 to 8 are
        taken: the transactions it holds, in their order, the state it
        leads to, the positions of the transactions whose operation
        failed, and the root of that state, which its header commits to.
        The header itself is the proposer's to write and sign (section
        9.7). Raises ValueError the second time."""
        if self.finished:
            raise ValueError("a block that is finished takes no more transactions, and ends once")
        self.finished = True
        self.language.done()
        _closed(self.state, self.proposer, self.parent_hash)                             # steps 3 to 8
        return {"transactions": list(self.transactions), "state": self.state, "failed": list(self.failed),
                "state_root": kern_state.state_root(self.network_id, self.state).hex()}


def begin(network_id: bytes, state: Mapping[str, Any], proposer: str, language: Any = None,
          parent_hash: Optional[str] = None) -> Building:
    """The block of the level after `state`, proposed by `proposer`, to be
    built one transaction at a time (`Building`). Its signatures are
    verified as `transition` verifies them, and `language` answers for the
    language as it does for `transition`. `parent_hash` is the hash of the
    block that left `state`, as the header of the block will hold it: a
    block that takes the snapshot of an epoch writes it, the seed of the
    draws of the next epoch (section 9.16, step 8), and `finish` raises
    ValueError without it.

    Raises ValueError on a proposer that is not a validator, which the
    consensus names, and on a state of the last level there is."""
    return Building(network_id, state, proposer, language, _VERIFIED, parent_hash)


def begin_verified_by(verifier: Any, network_id: bytes, state: Mapping[str, Any], proposer: str,
                      language: Any = None, parent_hash: Optional[str] = None) -> Building:
    """`begin`, with the signatures verified by `verifier`, as
    `transition_verified_by` says: the reading of the vectors."""
    return Building(network_id, state, proposer, language, verifier, parent_hash)


# ---------------------------------------------------------------------------
# Section 9.7: the moment of a block
# ---------------------------------------------------------------------------

# How far ahead of its clock a node lets a block be dated, in seconds. It is
# neither a parameter nor a constant of a state: no proposal changes it.
CLOCK_SECONDS = 10


def cadence(constants: Mapping[str, int], parent: Mapping[str, Any], header: Mapping[str, Any]) -> Optional[str]:
    """The rule that ties the moment of a block to that of its parent: the
    name of the rule the block breaks, which makes it invalid, or nothing.
    Its `timestamp` is at least that of its parent plus `min_block_seconds`.

    `constants` is the table of that name of a state, which the genesis
    fixes: the one thing read in it is `min_block_seconds`. `parent` is the
    header of the block of the level before, the one whose hash is the
    `parent_hash` of `header`: for the block of level 1, the nine fields of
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


def draw_entry(state: Mapping[str, Any]) -> bytes:
    """What the draw of the proposers of the level after `state` reads, its
    entry (section 9.6): the 48 bytes of the seed of the epoch the state
    holds, `draw_hash`, the last 8 of them XORed with that level,
    written on 8 bytes, most significant byte first. The seed is the hash
    of the parent of the block that took the snapshot of the epoch, and the
    same for the whole epoch (section 9.16, step 8), as the weights are
    that the draw counts (`proposer`): the proposer of a block does not
    choose who proposes the block after it."""
    seed, level = bytes.fromhex(state["draw_hash"]), (state["level"] + 1).to_bytes(8, "big")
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


def _signed_by_its_validator(network_id: bytes, state: Mapping[str, Any], message: Mapping[str, Any]) -> bool:
    """Whether a vote or a propose message is signed by its `validator`:
    its signature verifies, in the context of its kind, with the key the
    registry holds for that address at the level of the message (section
    9.14). An address that has no key at that level signed nothing."""
    key = kern_state.current_key(state, message["validator"], message["level"])
    return key is not None and schemas.verify_message(network_id, message, key)


def header_rule(network_id: bytes, state: Mapping[str, Any], parent: Mapping[str, Any],
                header: Mapping[str, Any]) -> Optional[str]:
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
      address at the level of the header (section 9.14).

    An object that breaks several rules is answered by the first one, in
    the order of section 9.6, in which the signature is verified last.
    Nothing here ties `parent` to `state`: the caller holds a state
    together with the header of the block that left it. The moment of the
    block is not looked at: `cadence` does."""
    if header["level"] != state["level"] + 1:
        return "not_this_level"
    parent_hash = schemas.block_hash(network_id, parent)
    if header["parent_hash"] != parent_hash.hex():
        return "wrong_parent"
    if header["proposer"] != proposer(network_id, state, draw_entry(state), header["payload_round"]):
        return "not_the_proposer"
    key = kern_state.current_key(state, header["proposer"], header["level"])
    if key is None or not schemas.verify_header(network_id, header, key):
        return "wrong_header_signature"
    return None


def propose_rule(network_id: bytes, state: Mapping[str, Any], parent: Mapping[str, Any],
                 message: Mapping[str, Any]) -> Optional[str]:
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
      of that address at the level of the message.

    The order is that of section 9.6, the signature last. What ties the
    message to its block and to the proof it travels with is the form of
    the frame that carries them (section 9.8), and is not looked at."""
    if message["level"] != state["level"] + 1:
        return "not_this_level"
    if message["validator"] != proposer(network_id, state, draw_entry(state), message["round"]):
        return "not_the_proposer"
    if not _signed_by_its_validator(network_id, state, message):
        return "wrong_message_signature"
    return None


def vote_signer_rule(network_id: bytes, state: Mapping[str, Any], vote: Mapping[str, Any]) -> Optional[str]:
    """What the consensus checks of who signed a vote (section 9.6): the
    name of the first rule the vote breaks, or nothing.

    - `signer_not_a_validator`: its `validator` is a validator, an address
      of `consensus_set`. The validators of a network are those of its
      first state (section 9.12): every state names the same ones.
    - `wrong_message_signature`: its signature verifies with the key of
      its address at the level of the vote, in the context of its kind.

    The level of the vote is not compared with the one of the state: this
    is what `vote_rule` asks once it has. The key is the one the registry
    of this state holds for the level of the vote. For the level after
    the state that key is settled; for a later level, a rotation in a
    block this state has not seen can still record another. The validator
    is looked at before the signature, in the order of section 9.6."""
    if vote["validator"] not in _weights(state):
        return "signer_not_a_validator"
    if not _signed_by_its_validator(network_id, state, vote):
        return "wrong_message_signature"
    return None


def vote_rule(network_id: bytes, state: Mapping[str, Any], vote: Mapping[str, Any]) -> Optional[str]:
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
    block the vote is for is not looked at."""
    if vote["level"] != state["level"] + 1:
        return "not_this_level"
    return vote_signer_rule(network_id, state, vote)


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


def certificate_rule(network_id: bytes, state: Mapping[str, Any], certificate: Mapping[str, Any]) -> Optional[str]:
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
      one of the vote made of the four fields of the certificate and of
      that address (`schemas.vote_of`).

    Every signature is verified, and not only those of a quorum: the
    document says every one. The order is that of section 9.6, in which
    the quorum, which costs no verification, is looked at before any
    signature. Which block the certificate is for is not looked at: the
    form of a final block and of a frame ties a certificate to its block
    (sections 9.7 and 9.8), and `final_block_rule` ties it again."""
    if certificate["level"] != state["level"] + 1:
        return "not_this_level"
    signed, weights = certificate["signatures"], _weights(state)
    if any(address not in weights for address in signed):
        return "signer_not_a_validator"
    if not two_thirds(state, signed):
        return "no_quorum"
    for address in signed:
        if not _signed_by_its_validator(network_id, state, schemas.vote_of(certificate, address)):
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

    The four fields the votes share are kept as they are, and the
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
    return {"kind": certificate["kind"], "level": certificate["level"], "round": certificate["round"],
            "block_hash": certificate["block_hash"],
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

    Then `header_rule` is asked of the header, then `cadence` of its
    moment, with the constants of the state, then `certificate_rule` of
    the certificate, each on the state before the block, where the
    consensus reads its validators (docs/consensus-wire.md), and on the
    header of the block that left it.

    That order is the one of section 9.6. It applies nothing and reads no
    clock: `apply` says whether the block leads to the state its header
    commits to, and `ahead` whether a node takes it yet."""
    constants, header = state["constants"], final_block["block"]["header"]
    certificate = final_block["certificate"]
    if (certificate["kind"] != "endorse" or certificate["level"] != header["level"]
            or certificate["round"] < header["payload_round"]
            or certificate["block_hash"] != schemas.block_hash(network_id, header).hex()):
        return "not_the_certificate_of_the_block"
    return (header_rule(network_id, state, parent, header) or cadence(constants, parent, header)
            or certificate_rule(network_id, state, certificate))
