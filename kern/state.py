# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.state
----------

The state of structure version 1 (docs/api-stability.md, sections 9.12 to
9.15): what a node keeps from one block to the next, the accounts of the
state trie, the key registry, the genesis, and the block of level 0.

A state is a value of canonical JSON, as the objects of kern.schemas are.
This module says whether a value is a state, an account or a genesis and,
when it is not, which rule refuses it and where. It also computes what the
profile derives from a state: its accounts, the root of their trie, the
root a header commits to, and from a genesis the block of level 0.

    check(schema, value, network_id)     raises Refused unless the value is an object of the schema
    receive(schema, data, network_id)    the same for bytes read from outside, which it decodes
    state_root(network_id, state)        the root of a state, by the function the state names
    key_at(state, address, level)        the key of an address at a level, from the registry, with its scheme
    current_key(state, address, level)   the bytes of that key
    current_backup_key(state, address, level)   its backup key at that level, which waits after a rotation
    unusable_keys(state)                 the keys of the registry that no signature could be verified with
    first_block_hash(genesis)            the hash of the block of level 0, the parent of the block of level 1
    matures_at(constants, level)         the level at which an effect on the weights signed at a level matures
    last_snapshot(constants, level), counted(constants, snapshot, tranches)
                                         the last snapshot of a level, and what a snapshot counts of a delegation
    weighed(constants, leaving, tranche) whether a tranche weighed before its delegation stopped
    still_held(constants, tables, leaving)   the delegations past their level of release that a pending slash reaches
    SCHEMAS, LIMITS                      the three schemas, the limits of a state

It changes no state: what a block does to one is not written here. It
holds no state either, and a check reads the whole value it is given.
What a state retains of an emergency, its member `emergency`, has the
form of the record of kern.emergency (section 9.31); the history of its
regimes and the status of its schemes have the forms of kern.continuity.

Every table here is held by the vectors of tests/vectors/kern/schemas.json
and of tests/vectors/kern/profile.json, and compared with the section as
executable text, a reference that is kept with the tests and that this
module does not read.

The node uses this module: it reads its genesis with it, computes the
block of level 0 from it, and keeps the state of section 9.12.
"""

from __future__ import annotations

import bisect
from typing import Any, Iterator, Mapping, Optional, Sequence

from . import continuity, emergency, keys, schemas
from .nesting import json_depth
from .schemas import (AMOUNT, CHAIN, CODE, FIELDS, HASH, INT_MAX, LEVEL, NETWORK, NONCE, POSITIVE, ROUND,
                          ROUND_MAX, SCHEMA_NAME, SUBJECT, TIME, Check, Refused, address, backup_key, boolean,
                          choice, claim, integer, list_of, map_of, obj, scheme_key)

# The limits of structure version 1 that bound a state.
LIMITS = {
    "validators": 1_024,
    "guardians": 8,
    "pending_slashes_per_validator": 64,
}
# How many of the last places of the pending slashes of one validator give a slash that takes from all that weighed
# (section 9.17). Two, one for each kind of vote: two blocks final at one round of a level take two votes of each kind
# from the same validators.
WIDE_PLACES = 2

PERIOD = integer(1, ROUND_MAX)                       # a number of blocks
STILL_HELD = integer(0, ROUND_MAX)                   # a number of blocks that can be none at all
RESCUES = integer(1, ROUND_MAX)                      # a number of rescues
SPACING = integer(1, ROUND_MAX)                      # a number of seconds between two blocks: never none at all
LATENESS = integer(1, ROUND_MAX)                     # a number of seconds a block may be dated behind a clock
LENGTH_MS = integer(1, ROUND_MAX)                    # a length of time in milliseconds: never none at all
EXECUTIONS = integer(1, ROUND_MAX)                   # a number of executions of the language: never none at all
ADDED_BYTES = integer(1, ROUND_MAX)                  # a number of bytes contracts add to a state: never none at all
BALLOTS = map_of(address, choice("yes", "no", "abstain"), 0, LIMITS["validators"])

# ---------------------------------------------------------------------------
# Section 9.12: what the tables of a state hold
# ---------------------------------------------------------------------------


def _tranches(holding: dict, network_id: bytes) -> None:
    levels = [tranche["level"] for tranche in holding["tranches"]]
    if any(later <= earlier for earlier, later in zip(levels, levels[1:])):
        raise Refused("inconsistent", "tranches", "levels that do not grow")
    if holding["amount"] != sum(tranche["amount"] for tranche in holding["tranches"]):
        raise Refused("inconsistent", "amount", "not the sum of the tranches")


CONTRACT = obj("contract", [("code", CODE, True), ("storage", FIELDS, True)])


def _backup_key_of_every_day(entry: dict, network_id: bytes) -> None:
    """A key of the scheme of every day stands with a backup key: only an
    entry whose key is built on hash functions can have none."""
    if "backup_key" not in entry and keys.scheme_of_key(entry["public_key"]).family == keys.EVERYDAY:
        raise Refused("inconsistent", "backup_key", "a key of every day without its backup key")


KEY_ENTRY = obj("key entry", [("from", LEVEL, True), ("public_key", scheme_key, True),
                              ("backup_key", backup_key, False)], [_backup_key_of_every_day])
VALIDATOR = obj("validator", [("address", address, True), ("stake", POSITIVE, True)])
TRANCHE = obj("tranche", [("level", LEVEL, True), ("amount", POSITIVE, True)])
DELEGATION = obj("delegation", [
    ("validator", address, True),
    ("amount", POSITIVE, True),
    ("tranches", list_of(TRANCHE, 1, None), True),
    ("ends_at", LEVEL, False),
], [_tranches])
UNBONDING = obj("unbonding delegation", [
    ("delegator", address, True),
    ("validator", address, True),
    ("amount", POSITIVE, True),
    ("tranches", list_of(TRANCHE, 1, None), True),
    ("unbonding_from", LEVEL, True),
    ("release_at", LEVEL, True),
], [_tranches])


def _revoked_once_issued(attestation: dict, network_id: bytes) -> None:
    if "revoked_at" in attestation and attestation["revoked_at"] < attestation["issued_at"]:
        raise Refused("inconsistent", "revoked_at", "before issued_at")


def _slashed_holds_nothing(attestation: dict, network_id: bytes) -> None:
    if attestation["slashed"] and attestation["bond"] != 0:
        raise Refused("inconsistent", "bond", "a slashed attestation that holds a bond")


ATTESTATION = obj("attestation", [
    ("issuer", address, True),
    ("schema_id", SCHEMA_NAME, True),
    ("subject", SUBJECT, True),
    ("claim", claim, True),
    ("bond", AMOUNT, True),
    ("issued_at", LEVEL, True),
    ("revoked_at", LEVEL, False),
    ("slashed", boolean, True),
], [_revoked_once_issued, _slashed_holds_nothing])
SLASHED_VOTE = obj("slashed vote", [
    ("validator", address, True),
    ("kind", choice("preendorse", "endorse"), True),
    ("level", LEVEL, True),
    ("round", ROUND, True),
])
DOUBLE_VOTE = obj("double vote", [
    ("voter", address, True),
    ("phase", choice("exploration", "adoption"), True),
    ("level", LEVEL, True),
    ("reported", boolean, True),
])
PENDING_SLASH = obj("pending slash", [
    ("validator", address, True),
    ("offence", LEVEL, True),
    ("reporter", address, True),
    ("due", LEVEL, True),
    ("ended_from", LEVEL, False),
])

# The phases of a proposal, by track, and the three in which it is over: the third is that of a proposal that the
# first emergency block has closed without a decision (section 9.35).
CLOSED = "closed"
PHASES = {
    "protocol": ("submitted", "exploration", "cooldown", "adoption", "activated", "rejected", CLOSED),
    "treasury": ("submitted", "voting", "passed", "executed", "rejected", CLOSED),
}
OVER = {"protocol": ("activated", "rejected", CLOSED), "treasury": ("executed", "rejected", CLOSED)}
# For each phase a proposal goes through before it is over, the constant
# that says how many blocks it lasts.
LENGTHS = {
    "protocol": (("submitted", "protocol_proposal_blocks"), ("exploration", "protocol_exploration_blocks"),
                 ("cooldown", "protocol_cooldown_blocks"), ("adoption", "protocol_adoption_blocks")),
    "treasury": (("submitted", "treasury_proposal_blocks"), ("voting", "treasury_vote_blocks"),
                 ("passed", "treasury_release_blocks")),
}


def _ended_or_bonded(track: str) -> schemas.Rule:
    def rule(proposal: dict, network_id: bytes) -> None:
        over = proposal["phase"] in OVER[track]
        if ("ended_at" in proposal) != over:
            raise Refused("inconsistent", "ended_at", "present exactly when the proposal is over")
        if ("bond" in proposal) == over:
            raise Refused("inconsistent", "bond", "present exactly when the proposal is not over")
    return rule


def _double_votes(proposal: dict, network_id: bytes) -> None:
    seen: set[tuple[str, str]] = set()
    for position, double in enumerate(proposal["double_votes"]):
        once = (double["voter"], double["phase"])
        if once in seen:
            raise Refused("inconsistent", f"double_votes.{position}", "a second double vote of a voter in a phase")
        seen.add(once)
        if double["voter"] not in proposal[double["phase"] + "_votes"]:
            raise Refused("inconsistent", f"double_votes.{position}", "a double vote without a vote")


def _released_while_it_waits(proposal: dict, network_id: bytes) -> None:
    if "released_by" in proposal and proposal["phase"] != "passed":
        raise Refused("inconsistent", "released_by", "on a proposal that does not wait")


PROTOCOL_PROPOSAL = obj("protocol proposal", [
    ("proposal_id", HASH, True),
    ("submitter", address, True),
    ("payload", schemas.PROTOCOL_PAYLOAD, True),
    ("submitted_at", LEVEL, True),
    ("phase", choice(*PHASES["protocol"]), True),
    ("ended_at", LEVEL, False),
    ("exploration_votes", BALLOTS, True),
    ("adoption_votes", BALLOTS, True),
    ("double_votes", list_of(DOUBLE_VOTE, 0, 2 * LIMITS["validators"]), True),
    ("bond", AMOUNT, False),
], [_ended_or_bonded("protocol"), _double_votes])
TREASURY_PROPOSAL = obj("treasury proposal", [
    ("proposal_id", HASH, True),
    ("submitter", address, True),
    ("payload", schemas.TREASURY_PAYLOAD, True),
    ("submitted_at", LEVEL, True),
    ("phase", choice(*PHASES["treasury"]), True),
    ("ended_at", LEVEL, False),
    ("votes", BALLOTS, True),
    ("released_by", address, False),
    ("bond", AMOUNT, False),
], [_ended_or_bonded("treasury"), _released_while_it_waits])
GOVERNANCE = obj("governance", [
    ("protocol", list_of(PROTOCOL_PROPOSAL, 0, None), True),
    ("treasury", list_of(TREASURY_PROPOSAL, 0, None), True),
])


def _rates_in_order(parameters: dict, network_id: bytes) -> None:
    if parameters["i_min_ppm"] > parameters["i_max_ppm"]:
        raise Refused("inconsistent", "i_min_ppm", "above i_max_ppm")


# The most a transaction pays to the fee floor, on any network, in mukrn: 100 KRN. The largest transaction a block
# can carry has LIMITS["transaction_bytes"] bytes, since `max_block_bytes` is never lower.
FEE_FLOOR_CAP = 100_000_000


def largest_floor(values: Mapping[str, Any]) -> int:
    """The floor of the largest transaction a block can carry, by the two
    values of the floor that `values` holds, 0 for one it does not hold:
    the parameters of a state hold both, the `params` of a proposal maybe
    neither. Whether the floor is on is not read."""
    return values.get("fee_floor_base", 0) + values.get("fee_floor_per_byte", 0) * schemas.LIMITS["transaction_bytes"]


def _floor_within_its_cap(parameters: dict, network_id: bytes) -> None:
    if largest_floor(parameters) > FEE_FLOOR_CAP:
        raise Refused("inconsistent", "fee_floor_per_byte", "a floor above 100,000,000 for the largest transaction")


# The parameters a protocol proposal can change, each with the range it has
# there. A proposal names some of them; a state has a value for every one.
_EACH_PARAMETER = [(name, type_, True) for name, type_, _ in schemas.PARAMETERS.fields]    # type: ignore[attr-defined]
STATE_PARAMETERS = obj("state parameters", _EACH_PARAMETER, [_rates_in_order, _floor_within_its_cap])


def _a_period_is_made_of_epochs(constants: dict, network_id: bytes) -> None:
    if constants["weight_period_blocks"] % constants["epoch_blocks"]:
        raise Refused("inconsistent", "weight_period_blocks", "not a multiple of epoch_blocks")


def _a_period_is_longer_than_a_wait(constants: dict, network_id: bytes) -> None:
    """By one epoch at least, for the wait and for the time a declaration
    counts. The two relations are for the emergency, which no rule of this
    module describes. The epoch is a margin, for two branches that part by
    less than one epoch (section 9.12)."""
    for name in ("backup_key_delay_blocks", "declaration_blocks"):
        if constants["weight_period_blocks"] < constants["epoch_blocks"] + constants[name]:
            raise Refused("inconsistent", "weight_period_blocks", f"lower than epoch_blocks plus {name}")


def _unbonding_covers_a_late_report(constants: dict, network_id: bytes) -> None:
    """The weights of the period before count what stopped weighing for one
    period more, and an offence of the level after the last of them is
    reported a window later at the latest: what they count is still held
    then. A period is longer than a wait, so an offence of the last level at
    which a delegation answers is reported long before its release, and the
    release reads the queue from there (`still_held`)."""
    if constants["delegation_unbonding_blocks"] < \
            constants["weight_period_blocks"] + constants["report_window_blocks"]:
        raise Refused("inconsistent", "delegation_unbonding_blocks",
                      "lower than weight_period_blocks plus report_window_blocks")


def _delay_within_the_wait(constants: dict, network_id: bytes) -> None:
    if constants["guardian_delay_blocks"] > constants["treasury_release_blocks"]:
        raise Refused("inconsistent", "guardian_delay_blocks", "above treasury_release_blocks")


CONSTANTS = obj("constants", [
    ("epoch_blocks", PERIOD, True),
    ("weight_period_blocks", PERIOD, True),
    ("delegation_unbonding_blocks", PERIOD, True),
    ("report_window_blocks", PERIOD, True),
    ("attestation_unbonding_blocks", STILL_HELD, True),
    ("protocol_proposal_blocks", PERIOD, True),
    ("protocol_exploration_blocks", PERIOD, True),
    ("protocol_cooldown_blocks", PERIOD, True),
    ("protocol_adoption_blocks", PERIOD, True),
    ("treasury_proposal_blocks", PERIOD, True),
    ("treasury_vote_blocks", PERIOD, True),
    ("guardian_delay_blocks", PERIOD, True),
    ("treasury_release_blocks", PERIOD, True),
    ("protocol_bond", AMOUNT, True),
    ("treasury_bond", AMOUNT, True),
    ("backup_key_delay_blocks", PERIOD, True),
    ("min_block_seconds", SPACING, True),
    ("behind_seconds", LATENESS, True),
    ("declaration_blocks", PERIOD, True),
    ("emergency_round_ms", LENGTH_MS, True),
    ("creations_per_block", EXECUTIONS, True),
    ("calls_per_block", EXECUTIONS, True),
    ("contract_bytes_per_block", ADDED_BYTES, True),
    ("rescue_fee", POSITIVE, True),
    ("rescues_per_block", RESCUES, True),
    ("emergency_min_block_seconds", SPACING, True),
    ("exit_delay_blocks", PERIOD, True),
], [_a_period_is_made_of_epochs, _a_period_is_longer_than_a_wait, _unbonding_covers_a_late_report,
    _delay_within_the_wait])

# ---------------------------------------------------------------------------
# What the levels of a proposal say
# ---------------------------------------------------------------------------


def phase_ends(track: str, proposal: Mapping[str, Any], constants: Mapping[str, int]) -> dict[str, int]:
    """The level at which each phase of a proposal ends. The block of that
    level moves the proposal on."""
    ends, level = {}, proposal["submitted_at"]
    for phase, blocks in LENGTHS[track]:
        level += constants[blocks]
        ends[phase] = level
    return ends


def phase_window(track: str, proposal: Mapping[str, Any], constants: Mapping[str, int]) -> tuple[int, int]:
    """For a proposal that is not over: the level at which its phase
    started, and the level at which it ends."""
    start = proposal["submitted_at"]
    for phase, end in phase_ends(track, proposal, constants).items():
        if phase == proposal["phase"]:
            return start, end
        start = end
    raise ValueError("a proposal that is over has no phase that runs")


def ended_in_time(track: str, proposal: Mapping[str, Any], constants: Mapping[str, int]) -> bool:
    """Whether a proposal that is over, but for one that a departure has
    closed, ended at a level at which it could. A vote ends a protocol proposal. A treasury proposal ends with its vote
    when the vote rejects it; one that passed is paid or dropped by a
    guardian in a later block, or is rejected when its wait ends."""
    ends, ended = phase_ends(track, proposal, constants), proposal["ended_at"]
    if track == "treasury":
        earliest = ends["voting"] + (1 if proposal["phase"] == "executed" else 0)
        return earliest <= ended <= ends["passed"]
    if proposal["phase"] == "activated":
        return ended == ends["adoption"]
    return ended in (ends["exploration"], ends["adoption"])


# ---------------------------------------------------------------------------
# When an effect on the weights matures
# ---------------------------------------------------------------------------

# The signature schemes whose effects on the weights wait: scheme 1, the one of every transaction and of every vote
# of the consensus.
WAITING_SCHEMES = (keys.SCHEME,)


def wait_of(constants: Mapping[str, int], scheme: int = keys.SCHEME) -> int:
    """How many levels an effect on the weights waits, by the scheme of the
    signatures that authorize it: `backup_key_delay_blocks`, the wait of a
    backup key, for a scheme of WAITING_SCHEMES."""
    return constants["backup_key_delay_blocks"] if scheme in WAITING_SCHEMES else 0


def matures_at(constants: Mapping[str, int], level: int, scheme: int = keys.SCHEME) -> int:
    """The level at which an effect on the weights matures, when the block
    of `level` holds the signatures that authorize it: the first boundary,
    a multiple of `weight_period_blocks`, that comes once it has waited. A
    tranche weighs from the snapshot of that level, a delegation whose end
    was asked stops weighing at it, and a slash that was reported bites at
    it. Nothing else adds the wait to a level."""
    waited = level + wait_of(constants, scheme)
    return waited + -waited % constants["weight_period_blocks"]


def last_snapshot(constants: Mapping[str, int], level: int) -> int:
    """The level of the last snapshot of the weights, in the state of a
    level: the last boundary that is not above it. A first state is a
    snapshot, the one of level 0."""
    return level - level % constants["weight_period_blocks"]


def weighs(constants: Mapping[str, int], snapshot: int, tranche: Mapping[str, int]) -> bool:
    """Whether the snapshot of a level counts a tranche: it has waited by then."""
    return matures_at(constants, tranche["level"]) <= snapshot


def counted(constants: Mapping[str, int], snapshot: int, tranches: Sequence[Mapping[str, int]]) -> int:
    """What the snapshot of a level counts of a delegation, by its tranches."""
    return sum(tranche["amount"] for tranche in tranches if weighs(constants, snapshot, tranche))


def weighed(constants: Mapping[str, int], leaving: Mapping[str, Any], tranche: Mapping[str, int]) -> bool:
    """Whether a tranche of a delegation that has stopped weighing weighed
    before it did: the last snapshot of a level under that one counted it."""
    return weighs(constants, last_snapshot(constants, leaving["unbonding_from"] - 1), tranche)


# ---------------------------------------------------------------------------
# Section 9.12: the rules that tie the tables of a state together. Each one
# reads a value whose tables have passed their own checks.
# ---------------------------------------------------------------------------

TRACKS = ("protocol", "treasury")


def _validating(state: Mapping[str, Any]) -> list[str]:
    return [validator["address"] for validator in state["validators"]]


def _validators_once(state: dict, network_id: bytes) -> None:
    validating = _validating(state)
    if len(set(validating)) != len(validating):
        raise Refused("inconsistent", "validators", "an address twice")
    for weights in ("consensus_set", "previous_consensus_set", "draw_weights"):
        if [entry["address"] for entry in state[weights]] != validating:
            raise Refused("inconsistent", weights, "not the addresses of validators, in their order")


def _weights_are_what_was_counted(state: dict, network_id: bytes) -> None:
    """A weight is collateral, and it is read off the state: what the
    consensus counts for a validator is its own stake and what the last
    snapshot counted of the delegations to it that stand, as both are now."""
    constants, snapshot = state["constants"], last_snapshot(state["constants"], state["level"])
    weights = {validator["address"]: validator["stake"] for validator in state["validators"]}
    for delegation in state["delegations"].values():
        if delegation["validator"] in weights:
            weights[delegation["validator"]] += counted(constants, snapshot, delegation["tranches"])
    for position, entry in enumerate(state["consensus_set"]):
        if entry["stake"] != weights[entry["address"]]:
            raise Refused("inconsistent", f"consensus_set.{position}.stake", "not the stake and what was counted")


def _validators_have_keys(state: dict, network_id: bytes) -> None:
    for position, validator in enumerate(_validating(state)):
        if validator not in state["keys"]:
            raise Refused("inconsistent", f"validators.{position}", "a validator without a key")


def _a_contract_has_no_key(state: dict, network_id: bytes) -> None:
    for contract in state["contracts"]:
        if contract in state["keys"]:
            raise Refused("inconsistent", f"contracts.{contract}", "a contract that has a key")


def _the_treasury_has_no_key(state: dict, network_id: bytes) -> None:
    if state["treasury_address"] in state["keys"]:
        raise Refused("inconsistent", "treasury_address", "an address that has a key")


def _guardians_once(state: dict, network_id: bytes) -> None:
    if len(set(state["guardians"])) != len(state["guardians"]):
        raise Refused("inconsistent", "guardians", "an address twice")


def _guardians_only_guard(state: dict, network_id: bytes) -> None:
    validating = set(_validating(state))
    for position, guardian in enumerate(state["guardians"]):
        if guardian == state["treasury_address"] or guardian in state["contracts"] or guardian in validating:
            raise Refused("inconsistent", f"guardians.{position}", "the treasury, a contract or a validator")


def _who_has_a_key(state: dict, network_id: bytes) -> None:
    for sender in state["nonces"]:
        if sender not in state["keys"]:
            raise Refused("inconsistent", f"nonces.{sender}", "a nonce without a key")
    validating = set(_validating(state))
    for holder in state["keys"]:
        if holder not in state["nonces"] and holder not in validating:
            raise Refused("inconsistent", f"keys.{holder}", "a key without a nonce, and not of a validator")


def _levels_of_keys(state: dict, network_id: bytes) -> None:
    for holder, entries in state["keys"].items():
        levels = [entry["from"] for entry in entries]
        if any(later <= earlier for earlier, later in zip(levels, levels[1:])) or levels[-1] > state["level"] + 1:
            raise Refused("inconsistent", f"keys.{holder}", "levels that do not grow, or one too far ahead")


def _opens(network_id: bytes, holder: str, public_key: bytes, backup: bytes, scheme: int) -> bool:
    """Whether a pair of keys is the one whose hash is an address. No pair
    of scheme 3 has an address."""
    try:
        return keys.account_address(network_id, public_key, backup, scheme) == holder
    except ValueError:
        return False


def _first_key(state: dict, network_id: bytes) -> None:
    for holder, entries in state["keys"].items():
        first = entries[0]
        scheme, public_key = keys.key_of_text(first["public_key"])
        if "backup_key" not in first or not _opens(network_id, holder, public_key,
                                                   keys.backup_key_from_text(first["backup_key"]), scheme):
            raise Refused("inconsistent", f"keys.{holder}.0", "not the pair of keys whose hash is the address")


def key_parts(public_key: bytes) -> tuple[bytes, bytes]:
    """The ML-DSA part of a hybrid public key, its first 1,952 bytes, and
    its ECDSA part, the 97 bytes of its point of P-384."""
    cut = keys.MLDSA_PUBLIC_KEY_BYTES
    return public_key[:cut], public_key[cut:]


def proved(entry: Mapping[str, Any], departed: Sequence[int]) -> bool:
    """Whether the key of an entry of the registry signed what recorded it
    (section 9.14): that of a genesis, of a first transaction or of a
    rotation, and neither the emergency key that a declaration or a rescue
    names, whose entry has no backup key, nor the hybrid key that a rescue
    carries. That one is of a block above the first emergency block, where
    no hybrid signature counts: the last rotation that one authorized is of
    the block before it, and its entry `from` its level. `departed` holds
    the levels of the first emergency blocks (`continuity.departures`)."""
    return "backup_key" in entry and (
        not departed or entry["from"] <= departed[0] or keys.scheme_of_key(entry["public_key"]).family != keys.EVERYDAY)


def _keys_once(state: dict, network_id: bytes) -> None:
    """A key that signed what recorded it stands once among those of the
    registry that did. A key that nothing proves its address to hold is
    compared with the keys of that address alone: whoever sees it in a
    waiting object would otherwise record it first, and lock its holder
    out for good."""
    recorded: set[tuple[int, bytes]] = set()
    departed = continuity.departures(state)
    for holder, entries in state["keys"].items():
        had: tuple[set[bytes], set[bytes]] = (set(), set())
        mine: set[tuple[int, bytes]] = set()
        backup_keys: set[bytes] = set()
        # The backup keys that the table of the record of an emergency holds for this address, with their block.
        named = [(keys.backup_key_from_text(line["backup_key"]), line["level"])
                 for line in state["emergency"]["backup_keys"].get(holder, ())]
        for position, entry in enumerate(entries):
            scheme, public_key = keys.key_of_text(entry["public_key"])
            once = proved(entry, departed)
            if (scheme, public_key) in mine or once and (scheme, public_key) in recorded:
                raise Refused("inconsistent", f"keys.{holder}.{position}", "a key recorded twice")
            mine.add((scheme, public_key))
            if once:
                recorded.add((scheme, public_key))
            # A hybrid key has two parts, a key built on hash functions none.
            for earlier, part in zip(had, key_parts(public_key) if scheme == keys.SCHEME else ()):
                if part in earlier:
                    raise Refused("inconsistent", f"keys.{holder}.{position}", "a part of an earlier key")
                earlier.add(part)
            if "backup_key" not in entry:
                continue
            # A backup key is held to no address: only the one that had it may not have it again.
            backup = keys.backup_key_from_text(entry["backup_key"])
            if backup in backup_keys:
                raise Refused("inconsistent", f"keys.{holder}.{position}", "a backup key this address has had")
            if any(key == backup and level < entry["from"] for key, level in named):
                raise Refused("inconsistent", f"keys.{holder}.{position}",
                              "a backup key a withdrawal named for this address before")
            backup_keys.add(backup)


def held(state: Mapping[str, Any]) -> int:
    """Everything that exists in a state, in mukrn: what accounts hold and
    what is bonded."""
    return (sum(state["balances"].values())
            + sum(validator["stake"] for validator in state["validators"])
            + sum(delegation["amount"] for delegation in state["delegations"].values())
            + sum(leaving["amount"] for leaving in state["delegation_unbonding"])
            + sum(attestation["bond"] for attestation in state["attestations"].values())
            + sum(proposal.get("bond", 0) for track in TRACKS for proposal in state["governance"][track]))


def _supply(state: dict, network_id: bytes) -> None:
    if state["total_supply"] != held(state):
        raise Refused("inconsistent", "total_supply", "not the sum of what exists")


def _delegations_name_validators(state: dict, network_id: bytes) -> None:
    validating = set(_validating(state))
    named = [(f"delegations.{delegator}", delegator, delegation["validator"])
             for delegator, delegation in state["delegations"].items()]
    named += [(f"delegation_unbonding.{position}", leaving["delegator"], leaving["validator"])
              for position, leaving in enumerate(state["delegation_unbonding"])]
    for where, delegator, validator in named:
        if validator not in validating or validator == delegator:
            raise Refused("inconsistent", where, "not a validator other than the delegator")


def _dated(state: Mapping[str, Any]) -> Iterator[tuple[str, int]]:
    """Every level a state records for something that happened, with the place that records it."""
    for delegator, delegation in state["delegations"].items():
        for tranche in delegation["tranches"]:
            yield f"delegations.{delegator}", tranche["level"]
    for position, leaving in enumerate(state["delegation_unbonding"]):
        yield f"delegation_unbonding.{position}", leaving["unbonding_from"]
        for tranche in leaving["tranches"]:
            yield f"delegation_unbonding.{position}", tranche["level"]
    for identifier, attestation in state["attestations"].items():
        for name in ("issued_at", "revoked_at"):
            if name in attestation:
                yield f"attestations.{identifier}", attestation[name]
    for position, vote in enumerate(state["consensus_slashes"]):
        yield f"consensus_slashes.{position}", vote["level"]
    for member in ("declarations", "withdrawals", "backup_keys"):
        for holder, entries in state["emergency"][member].items():
            for position, entry in enumerate(entries):
                yield f"emergency.{member}.{holder}.{position}", entry["level"]
    for position, offence in enumerate(state["emergency"]["punished"]):
        if "level" in offence:
            yield f"emergency.punished.{position}", offence["level"]
    for track in TRACKS:
        for position, proposal in enumerate(state["governance"][track]):
            if "ended_at" in proposal:
                yield f"governance.{track}.{position}", proposal["ended_at"]
            for double in proposal.get("double_votes", ()):
                yield f"governance.{track}.{position}", double["level"]


def _nothing_ahead(state: dict, network_id: bytes) -> None:
    for where, level in _dated(state):
        if level > state["level"]:
            raise Refused("inconsistent", where, "a level above the level of the state")


def still_held(constants: Mapping[str, int], tables: Mapping[str, Any],
               leaving: Sequence[Mapping[str, Any]]) -> list[bool]:
    """Of delegations that are unbonding, those that a pending slash of
    `tables` reaches (section 9.17): a slash of their validator for an
    offence of the level at which they stopped weighing or before, and of
    the level of their first tranche or after; or one that holds
    `ended_from`, when they weighed and stopped at that level or after. The
    level of their release does not return them while one waits (section
    9.16, step 6). The slashes are read once, however many delegations are
    asked for."""
    offences: dict[str, list[int]] = {}
    since: dict[str, int] = {}
    for waiting in tables["pending_slashes"]:
        validator = waiting["validator"]
        offences.setdefault(validator, []).append(waiting["offence"])
        if "ended_from" in waiting:
            since[validator] = min(waiting["ended_from"], since.get(validator, INT_MAX))
    for levels in offences.values():
        levels.sort()
    held = []
    for entry in leaving:
        levels = offences.get(entry["validator"], [])
        before, first = bisect.bisect_right(levels, entry["unbonding_from"]), entry["tranches"][0]
        held.append(before > 0 and levels[before - 1] >= first["level"]
                    or since.get(entry["validator"], INT_MAX) <= entry["unbonding_from"]
                    and weighed(constants, entry, first))
    return held


def _unbonding_is_in_order(state: dict, network_id: bytes) -> None:
    period, leaving = state["constants"]["delegation_unbonding_blocks"], state["delegation_unbonding"]
    for position, entry in enumerate(leaving):
        if entry["release_at"] != entry["unbonding_from"] + period:
            raise Refused("inconsistent", f"delegation_unbonding.{position}.release_at", "not the level it is due")
        if entry["unbonding_from"] % state["constants"]["weight_period_blocks"]:
            raise Refused("inconsistent", f"delegation_unbonding.{position}.unbonding_from", "not a boundary")
    order = [(entry["unbonding_from"], entry["delegator"]) for entry in leaving]
    if any(later < earlier for earlier, later in zip(order, order[1:])):
        raise Refused("inconsistent", "delegation_unbonding", "not in the order in which they ended")


def _past_its_release_is_held(state: dict, network_id: bytes) -> None:
    """A delegation that has stopped weighing is held until its level of
    release, and past it for as long as a pending slash reaches it."""
    leaving = state["delegation_unbonding"]
    past = [position for position, entry in enumerate(leaving) if entry["release_at"] <= state["level"]]
    for position, held in zip(past, still_held(state["constants"], state, [leaving[position] for position in past])):
        if not held:
            raise Refused("inconsistent", f"delegation_unbonding.{position}", "past its release, and held by no slash")


def _ends_are_due_later(state: dict, network_id: bytes) -> None:
    """A delegation whose end was asked stops weighing at a boundary later
    than the level of the state, and was asked to at that level or before."""
    level, last = state["level"], matures_at(state["constants"], state["level"])
    for delegator, delegation in state["delegations"].items():
        if "ends_at" in delegation and (not level < delegation["ends_at"] <= last
                                        or delegation["ends_at"] % state["constants"]["weight_period_blocks"]):
            raise Refused("inconsistent", f"delegations.{delegator}.ends_at", "not a level at which it can end")


def _slashes_are_due_later(state: dict, network_id: bytes) -> None:
    """A slash that waits bites at a boundary later than the level of the
    state. It was reported at that level or before, inside the window of its
    offence, at one of the levels that lead to that boundary."""
    level, constants, queue = state["level"], state["constants"], state["pending_slashes"]
    period, window = constants["weight_period_blocks"], constants["report_window_blocks"]
    for position, waiting in enumerate(queue):
        last = waiting["due"] - wait_of(constants)                  # the last level whose reports are due there
        first = max(last - period + 1, 0)
        if waiting["due"] <= level or waiting["due"] % period or first > level:
            raise Refused("inconsistent", f"pending_slashes.{position}.due", "not a level at which it can bite")
        if not first - window <= waiting["offence"] <= min(last, level):
            raise Refused("inconsistent", f"pending_slashes.{position}.offence", "not reported inside its window")
    if any(later["due"] < earlier["due"] for earlier, later in zip(queue, queue[1:])):
        raise Refused("inconsistent", "pending_slashes", "not in the order in which they bite")


def _slashes_that_wait_are_bounded(state: dict, network_id: bytes) -> None:
    waiting: dict[str, int] = {}
    for entry in state["pending_slashes"]:
        waiting[entry["validator"]] = waiting.get(entry["validator"], 0) + 1
    if any(count > LIMITS["pending_slashes_per_validator"] for count in waiting.values()):
        raise Refused("inconsistent", "pending_slashes", "more than one validator can have")


def _the_last_places_are_wide(state: dict, network_id: bytes) -> None:
    """The slashes of a validator leave its list in the order in which they
    entered it, so that one that stands in the last places had as many
    before it when it was reported. One that stands elsewhere may have had
    them too."""
    waiting: dict[str, int] = {}
    for position, entry in enumerate(state["pending_slashes"]):
        waiting[entry["validator"]] = waiting.get(entry["validator"], 0) + 1
        if waiting[entry["validator"]] > LIMITS["pending_slashes_per_validator"] - WIDE_PLACES \
                and "ended_from" not in entry:
            raise Refused("inconsistent", f"pending_slashes.{position}", "one of the last places, and no ended_from")


def _wide_from_a_report(state: dict, network_id: bytes) -> None:
    """`ended_from` is the level of the report less the window, 0 when the
    report came sooner: a level that leads to `due`, inside the window of
    the offence, and not above that of the state."""
    level, constants = state["level"], state["constants"]
    period, window = constants["weight_period_blocks"], constants["report_window_blocks"]
    for position, waiting in enumerate(state["pending_slashes"]):
        if "ended_from" not in waiting:
            continue
        last = min(waiting["due"] - wait_of(constants), level, waiting["offence"] + window)
        first = max(waiting["due"] - wait_of(constants) - period + 1, waiting["offence"])
        if not max(first - window, 0) <= waiting["ended_from"] <= max(last - window, 0):
            raise Refused("inconsistent", f"pending_slashes.{position}.ended_from", "not a window before its report")


def _bonds_are_released(state: dict, network_id: bytes) -> None:
    period = state["constants"]["attestation_unbonding_blocks"]
    for identifier, attestation in state["attestations"].items():
        if ("revoked_at" in attestation and attestation["revoked_at"] + period <= state["level"]
                and attestation["bond"] != 0):
            raise Refused("inconsistent", f"attestations.{identifier}.bond", "a bond that is overdue")


def _slashed_votes(state: dict, network_id: bytes) -> None:
    window = state["constants"]["report_window_blocks"]
    seen: set[tuple[str, str, int, int]] = set()
    for position, vote in enumerate(state["consensus_slashes"]):
        offence = (vote["validator"], vote["kind"], vote["level"], vote["round"])
        if offence in seen:
            raise Refused("inconsistent", f"consensus_slashes.{position}", "the same vote twice")
        seen.add(offence)
        if vote["level"] + window <= state["level"]:
            raise Refused("inconsistent", f"consensus_slashes.{position}", "a vote too old to be kept")


def _slashed_since_the_departure(state: dict, network_id: bytes) -> None:
    """The first emergency block removes the votes that were punished, and
    the votes of an emergency are of the levels after its own."""
    started = max(continuity.departures(state), default=-1)
    for position, vote in enumerate(state["consensus_slashes"]):
        if vote["level"] <= started:
            raise Refused("inconsistent", f"consensus_slashes.{position}", "a vote of before the last departure")


def _proposals_in_order(state: dict, network_id: bytes) -> None:
    for track in TRACKS:
        proposals = state["governance"][track]
        if len({proposal["proposal_id"] for proposal in proposals}) != len(proposals):
            raise Refused("inconsistent", f"governance.{track}", "an identifier twice")
        if any(later["submitted_at"] < earlier["submitted_at"] for earlier, later in zip(proposals, proposals[1:])):
            raise Refused("inconsistent", f"governance.{track}", "not in the order of submission")


def _bonds_of_proposals(state: dict, network_id: bytes) -> None:
    for track in TRACKS:
        for position, proposal in enumerate(state["governance"][track]):
            if "bond" in proposal and proposal["bond"] != state["constants"][track + "_bond"]:
                raise Refused("inconsistent", f"governance.{track}.{position}.bond", "not the bond of its track")


def _phases_are_current(state: dict, network_id: bytes) -> None:
    for track in TRACKS:
        for position, proposal in enumerate(state["governance"][track]):
            if proposal["phase"] in OVER[track]:
                continue
            start, end = phase_window(track, proposal, state["constants"])
            if not start <= state["level"] < end:
                raise Refused("inconsistent", f"governance.{track}.{position}.phase", "not the phase of this level")


def _over(state: Mapping[str, Any]) -> Iterator[tuple[str, str, dict]]:
    """The proposals of a state that are over: the track, the place, the proposal."""
    for track in TRACKS:
        for position, proposal in enumerate(state["governance"][track]):
            if proposal["phase"] in OVER[track] and "ended_at" in proposal:
                yield track, f"governance.{track}.{position}", proposal


def _released(state: Mapping[str, Any]) -> Iterator[tuple[str, dict]]:
    """The payments of a state that a guardian released: the place, the proposal."""
    for position, proposal in enumerate(state["governance"]["treasury"]):
        if "released_by" in proposal:
            yield f"governance.treasury.{position}.released_by", proposal


def _released_by_another_guardian(state: dict, network_id: bytes) -> None:
    for where, proposal in _released(state):
        if proposal["released_by"] not in state["guardians"][1:]:
            raise Refused("inconsistent", where, "not a guardian other than the first")


def _released_after_the_delay(state: dict, network_id: bytes) -> None:
    constants = state["constants"]
    for where, proposal in _released(state):
        voted = phase_ends("treasury", proposal, constants)["voting"]
        if voted + constants["guardian_delay_blocks"] > state["level"]:
            raise Refused("inconsistent", where, "released before the delay had passed")


def _ended_in_time(state: dict, network_id: bytes) -> None:
    for track, where, proposal in _over(state):
        if proposal["phase"] != CLOSED and not ended_in_time(track, proposal, state["constants"]):
            raise Refused("inconsistent", where + ".ended_at", "not a level at which it could end")


def _closed_by_a_departure(state: dict, network_id: bytes) -> None:
    """A closed proposal was in progress in the state before a first
    emergency block, and that block closed it: it was submitted below the
    level of that departure, and its last phase had not ended there."""
    departed = set(continuity.departures(state))
    for track, where, proposal in _over(state):
        if proposal["phase"] != CLOSED:
            continue
        last = LENGTHS[track][-1][0]
        if (proposal["ended_at"] not in departed or not proposal["submitted_at"] < proposal["ended_at"]
                <= phase_ends(track, proposal, state["constants"])[last]):
            raise Refused("inconsistent", where + ".ended_at", "not the level of a departure that could close it")


def _nothing_in_progress_in_an_emergency(state: dict, network_id: bytes) -> None:
    """The first emergency block closes every proposal in progress, and no
    block submits one before the exit."""
    if state["regimes"][-1]["regime"] != continuity.EMERGENCY:
        return
    for track in TRACKS:
        for position, proposal in enumerate(state["governance"][track]):
            if proposal["phase"] not in OVER[track]:
                raise Refused("inconsistent", f"governance.{track}.{position}.phase", "in progress in an emergency")


def _proposals_leave(state: dict, network_id: bytes) -> None:
    window = state["constants"]["report_window_blocks"]
    for _, where, proposal in _over(state):
        if proposal["ended_at"] + window <= state["level"]:
            raise Refused("inconsistent", where, "a proposal over for too long")


def _voters_are_validators(state: dict, network_id: bytes) -> None:
    validating = set(_validating(state))
    voters: list[tuple[str, str]] = []
    for position, proposal in enumerate(state["governance"]["protocol"]):
        voters += [(f"governance.protocol.{position}", voter)
                   for votes in ("exploration_votes", "adoption_votes") for voter in proposal[votes]]
    for position, proposal in enumerate(state["governance"]["treasury"]):
        voters += [(f"governance.treasury.{position}", voter) for voter in proposal["votes"]]
    voters += [(f"consensus_slashes.{position}", vote["validator"])
               for position, vote in enumerate(state["consensus_slashes"])]
    voters += [(f"pending_slashes.{position}", waiting["validator"])
               for position, waiting in enumerate(state["pending_slashes"])]
    for where, voter in voters:
        if voter not in validating:
            raise Refused("inconsistent", where, "not a validator")


# The regime that follows each regime, and how many crises start with it.
_FOLLOWS = {"normal": ("emergency", 1), "emergency": ("exit", 0), "exit": ("normal", 0)}


def _regimes_go_forward(state: dict, network_id: bytes) -> None:
    """The history starts with the genesis and only goes forward: no entry
    comes back to a regime of a crisis that is over."""
    regimes = state["regimes"]
    if regimes[0]["regime"] != "normal" or regimes[0]["level"] != 0 or regimes[0]["crisis"] != 0:
        raise Refused("inconsistent", "regimes.0", "not the normal regime of level 0, before any crisis")
    for position in range(1, len(regimes)):
        earlier, entry = regimes[position - 1], regimes[position]
        follows, crises = _FOLLOWS[earlier["regime"]]
        if (entry["regime"] != follows or entry["crisis"] != earlier["crisis"] + crises
                or not earlier["level"] < entry["level"] <= state["level"]):
            raise Refused("inconsistent", f"regimes.{position}", "not what follows the regime before it")


def _first_blocks_named(state: dict, network_id: bytes) -> None:
    """The first emergency block of a crisis is named by the block after
    it: no state can name the block that commits to it."""
    for position, entry in enumerate(state["regimes"]):
        if ("first_block" in entry) != (entry["regime"] == "emergency" and entry["level"] < state["level"]):
            raise Refused("inconsistent", f"regimes.{position}.first_block",
                          "present for an emergency that started below the level of the state, and only then")


def _schemes_follow_regimes(state: dict, network_id: bytes) -> None:
    departed = continuity.departures(state)
    for position, entry in enumerate(state["schemes"]):
        if entry["scheme"] != position + 1:
            raise Refused("inconsistent", f"schemes.{position}", "not schemes 1, 2 and 3 in their order")
        if keys.SCHEMES[entry["scheme"]].family == keys.EVERYDAY:
            due = {"status": "retired", "retired_at": departed[0]} if departed else {"status": "active"}
        else:
            due = {"status": "active" if departed else "emergency_only"}
        if entry != {"scheme": entry["scheme"], **due}:
            raise Refused("inconsistent", f"schemes.{position}", "not the status the history gives it")


def _record_of_its_crisis(state: dict, network_id: bytes) -> None:
    last = state["regimes"][-1]
    if state["emergency"]["crisis"] != last["crisis"] + (last["regime"] == "normal"):
        raise Refused("inconsistent", "emergency.crisis", "not the crisis the history says")


def _traces_have_their_lines(state: dict, network_id: bytes) -> None:
    """Each declaration and each withdrawal that the record of an emergency
    keeps has its line in the table of backup keys, which the rules of the
    keys read (section 9.31): a state that comes from elsewhere says it."""
    record = state["emergency"]
    for holder in [*record["declarations"], *record["withdrawals"]]:
        lines = record["backup_keys"].get(holder, ())
        written = {(line["level"], line["backup_key"], line["role"]) for line in lines}
        for position, entry in enumerate(record["declarations"].get(holder, ())):
            if (entry["level"], entry["backup_key"], emergency.SIGNED) not in written:
                raise Refused("inconsistent", f"emergency.declarations.{holder}.{position}",
                              "without its line in the table")
        for position, entry in enumerate(record["withdrawals"].get(holder, ())):
            signed = any(line["backup_key"] == entry["backup_key"] and line["role"] == emergency.SIGNED
                         and line["level"] <= entry["level"] for line in lines)
            if not signed or (entry["level"], entry["new_backup_key"], emergency.NAMED) not in written:
                raise Refused("inconsistent", f"emergency.withdrawals.{holder}.{position}",
                              "without its lines in the table")


def _exit_of_its_votes(state: dict, network_id: bytes) -> None:
    """The votes for the exit are of validators, cast since the emergency of
    the crisis started, and the level they give is one to come as long as
    that emergency lasts, then that of the exit: none starts without them."""
    record, last, validating = state["emergency"], state["regimes"][-1], set(_validating(state))
    departed = max(continuity.departures(state), default=state["level"])
    for holder, level in record["exit_votes"].items():
        if last["regime"] == continuity.NORMAL or holder not in validating or not departed < level <= state["level"]:
            raise Refused("inconsistent", f"emergency.exit_votes.{holder}", "not a vote of the emergency")
    for position, offence in enumerate(record["punished"]):
        shown = emergency.last_shown(state, offence)
        if shown is not None and shown <= state["level"]:
            raise Refused("inconsistent", f"emergency.punished.{position}", "a fault that nothing can show any more")
    leaves = record.get("exit_level")
    if last["regime"] == continuity.EXIT and leaves != last["level"] or \
            last["regime"] == continuity.EMERGENCY and leaves is not None and leaves <= state["level"]:
        raise Refused("inconsistent", "emergency.exit_level", "not the level the history says")


def _keys_of_their_scheme(state: dict, network_id: bytes) -> None:
    """A key is recorded for a level at which its scheme signs, or, by a
    rotation in the block before a departure, for the level of that
    departure; and with the scheme of its address. No key built on hash
    functions is recorded for the level of a departure: the first emergency
    block records those of its declarations for the level after its own. A
    rescue of an address that never sent anything records its first pair,
    which its address commits to, whatever that key signs: the entry of the
    rescue follows it at the next level."""
    departed, validating = continuity.departures(state), set(_validating(state))
    for holder, entries in state["keys"].items():
        for position, entry in enumerate(entries):
            scheme = keys.scheme_of_key(entry["public_key"])
            if scheme.family == keys.EVERYDAY:
                rescued = position == 0 and len(entries) > 1 and entries[1]["from"] == entry["from"] + 1 \
                    and keys.scheme_of_key(entries[1]["public_key"]).number == 2
                kept = not departed or entry["from"] <= departed[0] or rescued
            else:
                kept = (bool(departed) and entry["from"] > departed[0]
                        and scheme.number == (3 if holder in validating else 2))
            if not kept:
                raise Refused("inconsistent", f"keys.{holder}.{position}", "a scheme that does not sign there")


STATE = obj("state", [
    ("level", LEVEL, True),
    ("chain_id", CHAIN, True),
    ("state_root_function", choice("json", "trie"), True),
    ("total_supply", AMOUNT, True),
    ("treasury_address", address, True),
    ("guardians", list_of(address, 3, LIMITS["guardians"]), True),
    ("balances", map_of(address, POSITIVE, 0, None), True),
    ("nonces", map_of(address, integer(1, INT_MAX), 0, None), True),
    ("contracts", map_of(address, CONTRACT, 0, None), True),
    ("keys", map_of(address, list_of(KEY_ENTRY, 1, None), 0, None), True),
    ("validators", list_of(VALIDATOR, 1, LIMITS["validators"]), True),
    ("consensus_set", list_of(VALIDATOR, 1, LIMITS["validators"]), True),
    ("previous_consensus_set", list_of(VALIDATOR, 1, LIMITS["validators"]), True),
    ("draw_seed", HASH, True),
    ("draw_bits", HASH, True),
    ("draw_weights", list_of(VALIDATOR, 1, LIMITS["validators"]), True),
    ("delegations", map_of(address, DELEGATION, 0, None), True),
    ("delegation_unbonding", list_of(UNBONDING, 0, None), True),
    ("attestations", map_of(HASH, ATTESTATION, 0, None), True),
    ("consensus_slashes", list_of(SLASHED_VOTE, 0, None), True),
    ("pending_slashes", list_of(PENDING_SLASH, 0, None), True),
    ("governance", GOVERNANCE, True),
    ("parameters", STATE_PARAMETERS, True),
    ("constants", CONSTANTS, True),
    ("emergency", emergency.RECORD, True),
    ("regimes", list_of(continuity.REGIME, 1, continuity.LIMITS["regimes"]), True),
    ("schemes", list_of(continuity.SCHEME, 3, 3), True),
], [
    _validators_once, _weights_are_what_was_counted, _validators_have_keys, _a_contract_has_no_key,
    _the_treasury_has_no_key, _guardians_once, _guardians_only_guard, _who_has_a_key, _levels_of_keys, _first_key,
    _keys_once, _supply, _delegations_name_validators, _nothing_ahead, _unbonding_is_in_order,
    _past_its_release_is_held, _ends_are_due_later, _slashes_are_due_later, _slashes_that_wait_are_bounded,
    _the_last_places_are_wide, _wide_from_a_report,
    _bonds_are_released, _slashed_votes, _slashed_since_the_departure,
    _proposals_in_order, _bonds_of_proposals, _phases_are_current, _released_by_another_guardian,
    _released_after_the_delay, _ended_in_time, _closed_by_a_departure, _nothing_in_progress_in_an_emergency,
    _proposals_leave, _voters_are_validators,
    _regimes_go_forward, _first_blocks_named, _schemes_follow_regimes, _record_of_its_crisis, _exit_of_its_votes,
    _keys_of_their_scheme,
    _traces_have_their_lines,
])

# ---------------------------------------------------------------------------
# Section 9.13: accounts and the state trie (note, section 4.6)
# ---------------------------------------------------------------------------


def _hashes_together(account: dict, network_id: bytes) -> None:
    if ("code_hash" in account) != ("storage_root" in account):
        raise Refused("inconsistent", detail="code_hash and storage_root go together")


ACCOUNT = obj("account", [
    ("balance", AMOUNT, True),
    ("nonce", NONCE, True),
    ("code_hash", HASH, False),
    ("storage_root", HASH, False),
], [_hashes_together])

ACCOUNT_TABLES = ("balances", "nonces", "contracts")       # the tables of a state that are keyed by an account
KEY_BITS = 8 * keys.HASH_BYTES                             # 384: the bits of a position in the trie
EMPTY = bytes(keys.HASH_BYTES)                             # what stands for a subtree that holds nothing


def account(network_id: bytes, state: Mapping[str, Any], holder: str) -> dict:
    """What the trie holds for an address: its balance and its nonce, zero
    when the table does not have it, and for a contract the hash of its
    code and the hash of its storage."""
    out: dict[str, Any] = {"balance": state["balances"].get(holder, 0), "nonce": state["nonces"].get(holder, 0)}
    contract = state["contracts"].get(holder)
    if contract is not None:
        out["code_hash"] = keys.H("kern.code", network_id, contract["code"].encode("utf-8")).hex()
        out["storage_root"] = keys.H("kern.storage", network_id, keys.canonical_json(contract["storage"])).hex()
    return out


def accounts(network_id: bytes, state: Mapping[str, Any]) -> dict[str, dict]:
    """The accounts of a state: one for each address that is in one of the
    three tables, in the order of the addresses."""
    holders = sorted(set().union(*(state[table] for table in ACCOUNT_TABLES)))
    return {holder: account(network_id, state, holder) for holder in holders}


def trie_key(network_id: bytes, holder: str) -> bytes:
    """The position of an address in the trie: 384 bits, read from the top
    bit of the first byte."""
    return keys.H("kern.trie.key", network_id, holder.encode("ascii"))


def trie_leaf(network_id: bytes, position: bytes, depth: int, value: bytes) -> bytes:
    """A leaf at `depth`. It states how many bits of its position the path
    has not used, then those bits, the first one in the top of the first
    byte and zeros to fill the last one, then the length of its value on
    4 bytes, then the value."""
    if len(position) != keys.HASH_BYTES or not 0 <= depth <= KEY_BITS:
        raise ValueError("a position of 48 bytes, and a depth from 0 to 384")
    count = KEY_BITS - depth
    left = (int.from_bytes(position, "big") & ((1 << count) - 1)) << (-count % 8)
    return keys.H("kern.trie.leaf", network_id, count.to_bytes(2, "big") + left.to_bytes((count + 7) // 8, "big")
                  + len(value).to_bytes(4, "big") + value)


def trie_root(network_id: bytes, entries: Mapping[bytes, bytes]) -> bytes:
    """The root of the trie that holds `entries`, values by position. It
    depends on the set of entries alone: a leaf sits at the first depth
    where no other position shares its path."""
    held_ = sorted((int.from_bytes(position, "big"), position, value) for position, value in entries.items())

    def node(start: int, end: int, depth: int) -> bytes:
        """The subtree of the entries from `start` to `end`, whose positions share their first `depth` bits."""
        if start == end:
            return EMPTY
        if end - start == 1:
            return trie_leaf(network_id, held_[start][1], depth, held_[start][2])
        bit = 1 << (KEY_BITS - 1 - depth)
        low, high = start, end                              # in order: the entries whose next bit is 0 come first
        while low < high:
            middle = (low + high) // 2
            if held_[middle][0] & bit:
                high = middle
            else:
                low = middle + 1
        return keys.H("kern.trie.branch", network_id, node(start, low, depth + 1) + node(low, end, depth + 1))

    return node(0, len(held_), 0)


def accounts_root(network_id: bytes, state: Mapping[str, Any]) -> bytes:
    """The root of the trie of the accounts of a state."""
    return trie_root(network_id, {trie_key(network_id, holder): keys.canonical_json(held_by)
                                  for holder, held_by in accounts(network_id, state).items()})


def hashed_state(network_id: bytes, state: Mapping[str, Any]) -> dict:
    """The object whose hash is the root of a state. With the function
    `json` it is the state. With the function `trie`, the three tables of
    accounts leave it and one member stands for them, `accounts_root`:
    every other field is hashed as it is, with both functions."""
    function = state.get("state_root_function")
    if function not in ("json", "trie"):
        raise ValueError("a state names its root function: json or trie")
    if "accounts_root" in state:
        raise ValueError("accounts_root is not a field of a state: the name is reserved for what is hashed")
    if function == "json":
        return dict(state)
    out = {name: item for name, item in state.items() if name not in ACCOUNT_TABLES}
    out["accounts_root"] = accounts_root(network_id, state).hex()
    return out


def state_root(network_id: bytes, state: Mapping[str, Any]) -> bytes:
    """The root of a state, by the function the state names: what the
    header of a block commits to."""
    return keys.H("kern.state", network_id, keys.canonical_json(hashed_state(network_id, state)))


# ---------------------------------------------------------------------------
# Section 9.14: the key registry
# ---------------------------------------------------------------------------

def key_at(state: Mapping[str, Any], holder: str, level: int) -> Optional[tuple[int, bytes]]:
    """The key of an address at a level, with the number of its scheme: the
    last one of its entries whose `from` is not above that level. None
    when the address has no key at that level."""
    current = None
    for entry in state["keys"].get(holder, ()):
        if entry["from"] > level:
            break
        current = entry["public_key"]
    return None if current is None else keys.key_of_text(current)


def current_key(state: Mapping[str, Any], holder: str, level: int) -> Optional[bytes]:
    """The bytes of the key of an address at a level (`key_at`). A
    signature made for a level is verified with the key that was current
    at that level."""
    current = key_at(state, holder, level)
    return None if current is None else current[1]


# A backup key that a rotation records becomes current `backup_key_delay_blocks`
# levels after the public key it comes with (note, section 6.4), when the key
# that authorizes the rotation is of a scheme of every day: without the wait,
# whoever forges its signatures could replace a backup key before an emergency
# is declared. No emergency retires a key built on hash functions alone, and
# the backup key it authorizes is current with its public key. The wait is a
# constant of the state: a network fixes it at its genesis, and no proposal
# changes it.


def current_backup_key(state: Mapping[str, Any], holder: str, level: int) -> Optional[bytes]:
    """The backup key of an address at a level, as its entries give it
    (section 9.14). The first entry of an address gives its backup key from
    its own `from`: it replaces nothing. A later entry, which a rotation
    recorded, gives its backup key `backup_key_delay_blocks` levels after
    its `from`, the constant of the state, when a key of every day
    authorized that rotation, and from its `from` when a key built on hash
    functions alone did; until then the backup key of the entry before is
    still the one that counts, however many rotations come in between. An
    entry without a backup key leaves the address without one from its own
    `from`: the backup key that opened it authorizes nothing more. None
    when the address has no backup key at that level. The function reads
    the registry and nothing else: what an emergency does to a backup key
    that still waits when it starts (note, section 6.6) is not a rule of
    this module."""
    current, delay = None, state["constants"]["backup_key_delay_blocks"]
    entries = state["keys"].get(holder, ())
    for position, entry in enumerate(entries):
        # Of the entries that count at the level, the last one recorded is the one.
        if entry["from"] + (0 if continuity.authorized_by(entries, position) is None else delay) <= level:
            current = entry.get("backup_key")
    return None if current is None else keys.backup_key_from_text(current)


def unusable_keys(state: Mapping[str, Any]) -> list[str]:
    """The places of `keys` that hold a key no signature could be verified
    with: one that does not pass the check made of a key before it is
    recorded (note, section 4.5, rule 4). A schema reads a key as a text,
    so a state can hold such a key: a node looks for them in its genesis
    before it starts."""
    return [f"keys.{holder}.{position}" for holder, entries in state["keys"].items()
            for position, entry in enumerate(entries)
            if not keys.scheme_of_key(entry["public_key"]).key_is_valid(keys.key_of_text(entry["public_key"])[1])]


# ---------------------------------------------------------------------------
# Section 9.15: the genesis, and the block of level 0
# ---------------------------------------------------------------------------

EMPTY_AT_FIRST = ("nonces", "contracts", "delegations", "delegation_unbonding", "attestations", "consensus_slashes",
                  "pending_slashes")


def only_true(value: Any, network_id: bytes) -> None:
    """`true`, and no other value: what a genesis says of its network by a
    member it may leave out, so that one meaning has one sequence of bytes."""
    boolean(value, network_id)
    if value is not True:
        raise Refused("out_of_range", detail="true")


# The seed of the draws in a first state, and the bits the next one is made of (section 9.6): 48 bytes of zeros.
FIRST_DRAW_SEED = "00" * keys.HASH_BYTES


def _starts_at_zero(genesis: dict, network_id: bytes) -> None:
    if genesis["state"]["level"] != 0:
        raise Refused("inconsistent", "state.level", "not 0")


def _nothing_yet(genesis: dict, network_id: bytes) -> None:
    state = genesis["state"]
    for table in EMPTY_AT_FIRST:
        if state[table]:
            raise Refused("inconsistent", f"state.{table}", "not empty")
    for track in TRACKS:
        if state["governance"][track]:
            raise Refused("inconsistent", f"state.governance.{track}", "not empty")


def _no_emergency_yet(genesis: dict, network_id: bytes) -> None:
    if genesis["state"]["emergency"] != emergency.first_record():
        raise Refused("inconsistent", "state.emergency", "not the record before the first crisis")


def _keys_of_validators(genesis: dict, network_id: bytes) -> None:
    state = genesis["state"]
    for validator in _validating(state):
        if any(entry["from"] != 0 for entry in state["keys"].get(validator, ())):
            raise Refused("inconsistent", f"state.keys.{validator}", "not one key, current from level 0")


def _one_set_of_weights(genesis: dict, network_id: bytes) -> None:
    """No period is before the first one, and its draws read its weights."""
    for weights in ("previous_consensus_set", "draw_weights"):
        if genesis["state"][weights] != genesis["state"]["consensus_set"]:
            raise Refused("inconsistent", f"state.{weights}", "not consensus_set")


def _seed_of_zeros(genesis: dict, network_id: bytes) -> None:
    """The seed of the draws of the first epoch: no block is before it, and
    whoever writes a genesis chooses none."""
    if genesis["state"]["draw_seed"] != FIRST_DRAW_SEED:
        raise Refused("inconsistent", "state.draw_seed", "not 48 bytes of zeros")


def _no_bit_yet(genesis: dict, network_id: bytes) -> None:
    """The bits that the next seed is made of: no block has written one."""
    if genesis["state"]["draw_bits"] != FIRST_DRAW_SEED:
        raise Refused("inconsistent", "state.draw_bits", "not 48 bytes of zeros")


_GENESIS = obj("genesis", [
    ("version", integer(1, 1), True),
    ("scheme", integer(1, 1), True),
    ("network_id", NETWORK, True),
    ("timestamp", TIME, True),
    ("state", STATE, True),
    ("holds_value", only_true, False),
], [_starts_at_zero, _nothing_yet, _no_emergency_yet, _keys_of_validators, _seed_of_zeros, _no_bit_yet,
    _one_set_of_weights])


def GENESIS(value: Any, network_id: bytes) -> None:
    """A genesis is read on the network it names: its `network_id` is in
    the checksum of every address it holds, whatever network the reader
    had in mind."""
    if isinstance(value, dict) and "network_id" in value:
        try:
            NETWORK(value["network_id"], network_id)
        except Refused as refusal:
            raise refusal.under("network_id") from None
        network_id = bytes.fromhex(value["network_id"])
    _GENESIS(value, network_id)


GENESIS.fields = _GENESIS.fields                            # type: ignore[attr-defined]
GENESIS.name = _GENESIS.name                                # type: ignore[attr-defined]

FIRST_PARENT = "0" * (2 * keys.HASH_BYTES)                  # the block of level 0 has no parent
FIRST_DRAW_SALT = "00" * schemas.DRAW_SALT_BYTES            # and nobody builds it: every node computes the same one


def first_header(genesis: Mapping[str, Any]) -> dict:
    """The ten fields of the block of level 0. Nobody signs that block
    and it does not travel: every node computes it from its genesis, and
    its hash says which first state, at which moment and on which network
    a chain starts."""
    network_id, state = bytes.fromhex(genesis["network_id"]), genesis["state"]
    nothing = keys.merkle_root(network_id, []).hex()
    return {
        "version": 1,
        "level": 0,
        "payload_round": 0,
        "timestamp": genesis["timestamp"],
        "parent_hash": FIRST_PARENT,
        "state_root": state_root(network_id, state).hex(),
        "txs_root": nothing,
        "witness_root": nothing,
        "draw_salt": FIRST_DRAW_SALT,
        "proposer": state["validators"][0]["address"],
    }


def first_block_hash(genesis: Mapping[str, Any]) -> bytes:
    """The hash of the block of level 0: the parent of the block of level 1."""
    return keys.H("kern.block", bytes.fromhex(genesis["network_id"]), keys.canonical_json(first_header(genesis)))


# ---------------------------------------------------------------------------

SCHEMAS: dict[str, Check] = {"state": STATE, "account": ACCOUNT, "genesis": GENESIS}
TABLES: Sequence[Check] = (STATE, CONTRACT, KEY_ENTRY, VALIDATOR, DELEGATION, TRANCHE, UNBONDING, ATTESTATION,
                           SLASHED_VOTE, PENDING_SLASH, GOVERNANCE, PROTOCOL_PROPOSAL, DOUBLE_VOTE, TREASURY_PROPOSAL,
                           STATE_PARAMETERS, CONSTANTS, continuity.REGIME, continuity.SCHEME, ACCOUNT, GENESIS)


def check(schema: str, value: Any, network_id: bytes) -> None:
    """Raises Refused unless `value` is an object of `schema` on this
    network. A genesis is checked on the network it names."""
    SCHEMAS[schema](value, network_id)


def receive(schema: str, data: bytes, network_id: bytes) -> Any:
    """The value of bytes read from outside, a genesis an operator gives,
    or Refused: their nesting, measured before anything is decoded, then
    the canonical encoding, then the schema."""
    if json_depth(data) > schemas.LIMITS["json_nesting"]:
        raise Refused("too_deep", detail=f"a text nested more than {schemas.LIMITS['json_nesting']} deep")
    try:
        value = keys.decode_canonical(data)
    except ValueError as exc:
        raise Refused("not_canonical", detail=str(exc)) from None
    check(schema, value, network_id)
    return value
