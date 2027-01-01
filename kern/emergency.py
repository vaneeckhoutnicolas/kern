# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.emergency
--------------

The objects an emergency signs and carries (docs/api-stability.md,
sections 9.24 to 9.33 and 9.37, and docs/hybrid-signatures.md, section 6.6): the
declaration of a validator, its withdrawal, the pair of declarations of
one backup key, the messages and the certificate of the instance that
makes the first emergency block final, that block and its short
fingerprint, the evidence of a fault of the instance, the header, the
messages and the certificate of a block of an emergency after the first,
with the witness leaf of its transactions, and the vote for the exit.

    check(schema, value, network_id)     raises Refused unless the value is an object of the schema
    receive(schema, data, network_id)    the same for bytes received from outside, which it decodes
    declare(...), withdraw(...)          what a validator signs with the keys of its backup seed
    declaration_pair(...)                two declarations of one backup key, in their one order
    sign_instance_message(...)           the signature of a message of the instance by an emergency key
    sign_emergency_message(...), sign_emergency_header(...)   the same for a block of an emergency after the first
    sign_rescue(...), verify_rescue(...)   the signature of the rescue of an account, by its backup key
    emergency_witness_leaf(...), emergency_witness_root(...)   the leaf of a witness of an emergency, their root
    instance_proposer(state, crisis, round)   the proposer of a round of the instance of a crisis
    emergency_evidence(one, other)       two votes of one emergency key that are a fault, in their one order
    first_block_hash(network_id, header), fingerprint(network_id, header)   the hash of a first block, its short form
    first_record()                       what a state retains of an emergency before the first crisis
    next_record(state)                   the same before the crisis after the one a network has left
    backup_key(state, record, holder, level)   the backup key of an address at a level
    declared(record, holder, level)      whether a declaration of a validator stands at a level
    declared_in(record, holder, level)   whether it stands for the transactions of the block of a level
    withdrawn_in(record, holder, level)  whether the block of a level included the withdrawal of one
    declaration_rule(...), withdrawal_rule(...), pair_rule(...)   the rule an object breaks on a state
    last_shown(state, offence)           the last level at which the evidence of a fault is taken, from the exit on
    late_declaration_rule(...)           the same for a declaration in a block of an emergency after the first
    exit_vote(...), exit_vote_rule(...)  the vote of a validator for the exit, and the rule it breaks on a state
    declare_after_the_exit(...), exit_declaration_rule(...), exit_pair_rule(...)   the same for a declaration made after
                                         the exit, and for a pair of them
    instance_message_rule(...), evidence_rule(...)   the same for a message of the instance and an evidence
    first_block_rule(...), final_first_block_rule(...)   the rule a first emergency block breaks, and where
    SCHEMAS, LIMITS, RULES               the schemas of an emergency, their bounds, the names of the rules of a state
    LONGEST                              the longest text of each schema, in bytes

A form is judged as kern.schemas judges one, with its types and its rules
of structure version 1, and a refusal names one of its twelve rules. What
a rule that reads a state refuses has a name of its own, in RULES, which
no other family of rules of the structure version bears. Those rules read
a state of kern.state, the state an object is judged on, and what that
state retains of the emergency, the record (section 9.31), which is given
to them.

It changes no state: what a block does with these objects is written in
kern.transition (section 9.16). A block of normal operation carries
declarations, withdrawals and pairs of declarations (section 9.7):
kern.schemas judges each by its form here, IN_A_BLOCK.

No node of this version conducts an emergency: none makes or offers one of
these objects, and none builds or takes a block of an emergency. A node
judges those that a block of normal operation carries: kern.schemas
imports this module while it judges a block, kern.state for the record a
state retains (section 9.12), kern.transition for the validators whose
hybrid signature counts for nothing while a declaration of them stands
(section 9.14), and kern.ledger for the signatures of these objects that
a node has verified, which it does not verify again (`remembering`).
"""

from __future__ import annotations

import base64
import copy
from collections import OrderedDict
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any, Iterator, Mapping, Optional, Sequence

from . import continuity, keys, schemas
from .nesting import json_depth, nests_beyond
from .schemas import (HASH, INT_MAX, LEVEL, NETWORK, ROUND, TIME, Check, Refused, address,
                      backup_key as backup_key_text, choice, integer, list_of, map_of, obj)

# ---------------------------------------------------------------------------
# Section 9.24: the types of an emergency
# ---------------------------------------------------------------------------

CRISIS_MAX = SEQUENCE_MAX = 2**32 - 1
CRISIS = integer(1, CRISIS_MAX)              # the number of a crisis: 1 for the first emergency of a network
SEQUENCE = integer(0, SEQUENCE_MAX)          # the place of a declaration among those of its validator in a crisis


def _hash_text(value: Any, decode: Any, rule: str) -> None:
    if not isinstance(value, str):
        raise Refused("wrong_type", detail="a string")
    try:
        decode(value)
    except ValueError as exc:
        raise Refused(rule, detail=str(exc)) from None


def validator_emergency_key(value: Any, network_id: bytes) -> None:
    """`kpk3.` and 64 characters: the emergency key of a validator, a key
    of scheme 3."""
    _hash_text(value, lambda text: keys.emergency_key_from_text(3, text), "bad_key")


def account_emergency_key(value: Any, network_id: bytes) -> None:
    """`kpk2.` and 64 characters: the public key of an emergency key of
    scheme 2, the one a rescued account signs with."""
    _hash_text(value, lambda text: keys.emergency_key_from_text(2, text), "bad_key")


def hash_signature(value: Any, network_id: bytes) -> None:
    """`ksig2.` and 21,632 characters: a signature of SLH-DSA-SHAKE-192s,
    by a backup key or by an emergency key of scheme 2."""
    _hash_text(value, lambda text: keys.hash_signature_from_text(2, text), "bad_signature")


def validator_signature(value: Any, network_id: bytes) -> None:
    """`ksig3.` and 47,552 characters: a signature of SLH-DSA-SHAKE-192f,
    by an emergency key of scheme 3."""
    _hash_text(value, lambda text: keys.hash_signature_from_text(3, text), "bad_signature")


# ---------------------------------------------------------------------------
# Section 9.25: the declaration and its anchor
# ---------------------------------------------------------------------------

# The purpose each signed object of an emergency is signed in (note, section 6.2). The messages of the
# instance are signed in the purposes of the messages of the consensus, and set apart from them by their
# member `crisis`; the header of the first emergency block in `kern.header`, and the header of a block of an
# emergency after it too (section 9.33).
PURPOSES = {"declaration": "kern.emergency", "withdrawal": "kern.withdraw", **schemas.PURPOSES,
            "first emergency header": "kern.header", "emergency header": "kern.header", "exit vote": "kern.exit",
            "exit declaration": "kern.emergency"}

ANCHOR = obj("anchor", [
    ("level", LEVEL, True),
    ("round", ROUND, True),
    ("block_hash", HASH, True),
])
DECLARATION = obj("declaration", [
    ("kind", choice("declaration"), True),
    ("validator", address, True),
    ("crisis", CRISIS, True),
    ("sequence", SEQUENCE, True),
    ("anchor", ANCHOR, True),
    ("emergency_key", validator_emergency_key, True),
    ("signature", hash_signature, True),
])


def _without(value: Mapping[str, Any], *names: str) -> bytes:
    return keys.canonical_json({name: item for name, item in value.items() if name not in names})


def signed_declaration(declaration: Mapping[str, Any]) -> bytes:
    """What the backup key signs in a declaration: every field but the
    signature, as canonical JSON, in the context `kern.emergency`. The
    withdrawal that an entry of D joins to its declaration is no field of
    it: the declaration is the same with it and without it."""
    return _without(declaration, "signature", "withdrawal")


def declare(backup_seed: bytes, network_id: bytes, validator: str, crisis: int, sequence: int,
            anchor: Mapping[str, Any], deterministic: bool = False) -> dict:
    """The declaration of `validator` that its backup seed signs: the
    backup key of that seed signs it, and it names the emergency key of
    scheme 3 of the same seed. A validator keeps its backup seed apart
    from the machine that signs. The chain sees public keys alone: that
    both keys come from one seed is held here, by the tool that declares.
    Raises ValueError on a seed or a network identifier that is not 32
    bytes; the form of what is given is not judged."""
    emergency_key = keys.emergency_public_key(backup_seed, network_id, 3)
    declaration = {"kind": "declaration", "validator": validator, "crisis": crisis, "sequence": sequence,
                   "anchor": dict(anchor), "emergency_key": keys.emergency_key_text(3, emergency_key)}
    signature = keys.BackupKey(backup_seed, network_id).sign(signed_declaration(declaration), PURPOSES["declaration"],
                                                             deterministic)
    return {**declaration, "signature": keys.hash_signature_text(2, signature)}


# ---------------------------------------------------------------------------
# Section 9.26: the withdrawal that rearms, and the pair of declarations of one backup key
# ---------------------------------------------------------------------------

def _withdraws_its_declaration(withdrawal: dict, network_id: bytes) -> None:
    for name in ("validator", "crisis", "sequence"):
        if withdrawal["declaration"][name] != withdrawal[name]:
            raise Refused("inconsistent", f"declaration.{name}", "not the one of the withdrawal")


WITHDRAWAL = obj("withdrawal", [
    ("kind", choice("withdrawal"), True),
    ("validator", address, True),
    ("crisis", CRISIS, True),
    ("sequence", SEQUENCE, True),
    ("new_backup_key", backup_key_text, True),
    ("declaration", DECLARATION, True),
    ("signature", validator_signature, True),
], [_withdraws_its_declaration])


def signed_withdrawal(withdrawal: Mapping[str, Any]) -> bytes:
    """What the emergency key signs in a withdrawal: every field but its
    two witnesses, the declaration and the signature, as canonical JSON,
    in the context `kern.withdraw`. A withdrawal names its declaration by
    its validator, its crisis and its sequence: it is the same withdrawal
    with any copy of that declaration."""
    return _without(withdrawal, "signature", "declaration")


def withdraw(backup_seed: bytes, network_id: bytes, declaration: Mapping[str, Any], new_backup_key: bytes,
             deterministic: bool = False) -> dict:
    """The withdrawal of a declaration, signed by the emergency key of the
    backup seed that made it: the key of scheme 3 the declaration names.
    It names `new_backup_key`, the public key of a new backup seed, which
    signs the declaration of the next sequence. Raises ValueError when the
    emergency key of that seed is not the one the declaration names."""
    key = keys.EmergencyKey(backup_seed, network_id, 3)
    if keys.emergency_key_text(3, key.public_key) != declaration["emergency_key"]:
        raise ValueError("not the emergency key the declaration names")
    withdrawal = {"kind": "withdrawal", "validator": declaration["validator"], "crisis": declaration["crisis"],
                  "sequence": declaration["sequence"], "new_backup_key": keys.backup_key_text(new_backup_key)}
    signature = key.sign(signed_withdrawal(withdrawal), PURPOSES["withdrawal"], deterministic)
    return {**withdrawal, "declaration": dict(declaration), "signature": keys.hash_signature_text(3, signature)}


# What a validator that has not declared signs once the network has left the emergency (section 9.38).
EXIT_DECLARATION = obj("exit declaration", [
    ("kind", choice("late_declaration"), True),
    ("validator", address, True),
    ("emergency_key", validator_emergency_key, True),
    ("signature", hash_signature, True),
])


def declare_after_the_exit(backup_seed: bytes, network_id: bytes, validator: str, deterministic: bool = False) -> dict:
    """The declaration of a validator that had made none before its network
    left the emergency, signed by the backup key of its backup seed: it
    names the emergency key of scheme 3 of the same seed, and neither an
    anchor nor a crisis."""
    emergency_key = keys.emergency_public_key(backup_seed, network_id, 3)
    declaration = {"kind": "late_declaration", "validator": validator,
                   "emergency_key": keys.emergency_key_text(3, emergency_key)}
    signature = keys.BackupKey(backup_seed, network_id).sign(signed_declaration(declaration), PURPOSES["declaration"],
                                                             deterministic)
    return {**declaration, "signature": keys.hash_signature_text(2, signature)}


def _either_declaration(value: Any, network_id: bytes) -> None:
    late = isinstance(value, dict) and value.get("kind") == "late_declaration"
    (EXIT_DECLARATION if late else DECLARATION)(value, network_id)


def _two_statements_of_one_validator(pair: dict, network_id: bytes) -> None:
    if pair["first"]["kind"] != pair["second"]["kind"]:
        raise Refused("inconsistent", "second.kind", "not the kind of the first")
    if pair["first"]["validator"] != pair["second"]["validator"]:
        raise Refused("inconsistent", "second.validator", "not the validator of the first")
    first, second = signed_declaration(pair["first"]), signed_declaration(pair["second"])
    if not first < second:
        raise Refused("inconsistent", "second", "what it signs does not come after what the first signs")


DECLARATION_PAIR = obj("declaration pair", [
    ("kind", choice("declaration_pair"), True),
    ("backup_key", backup_key_text, True),
    ("first", _either_declaration, True),
    ("second", _either_declaration, True),
], [_two_statements_of_one_validator])


def declaration_pair(backup_key: bytes, one: Mapping[str, Any], other: Mapping[str, Any]) -> dict:
    """The evidence that one backup key signed two declarations: the two,
    the one whose signed bytes come first in front. Two declarations made
    after the exit make a pair as two of a crisis do. Raises ValueError on
    two declarations of two validators or of two kinds, or on twice the
    same statement."""
    if (one["kind"], one["validator"]) != (other["kind"], other["validator"]) or \
            signed_declaration(one) == signed_declaration(other):
        raise ValueError("two statements of one validator make a pair")
    first, second = sorted((dict(one), dict(other)), key=signed_declaration)
    return {"kind": "declaration_pair", "backup_key": keys.backup_key_text(backup_key), "first": first,
            "second": second}


def _joined_to_its_validator(entry: dict, network_id: bytes) -> None:
    if "withdrawal" in entry and entry["withdrawal"]["validator"] != entry["validator"]:
        raise Refused("inconsistent", "withdrawal.validator", "not the validator of the declaration")


# A declaration as a D holds it, and as a later block carries it (sections 9.28 and 9.36): with the withdrawal that
# names the backup key which signs it, when no block that the state holds has included that withdrawal.
JOINED_DECLARATION = obj("joined declaration", [
    *DECLARATION.fields,                     # type: ignore[attr-defined]
    ("withdrawal", WITHDRAWAL, False),
], [_joined_to_its_validator])


# The objects of an emergency that a block of normal operation carries (section 9.7), by their kind.
IN_A_BLOCK = schemas.variants("object of an emergency", "kind", {
    "declaration": DECLARATION, "withdrawal": WITHDRAWAL, "declaration_pair": DECLARATION_PAIR})


# ---------------------------------------------------------------------------
# Section 9.27: the messages and the certificate of the instance
# ---------------------------------------------------------------------------

LIMITS = {
    "instance_certificate_signatures": 1_024,   # the bound of a certificate (kern.schemas.LIMITS)
    "first_block_declarations": 1_024,          # one declaration per validator, of 1,024 at most
    "first_block_headers": 16_384,              # the headers a first emergency block carries
    "record_declarations": 65,                  # the declarations of one validator that a record keeps
    "record_withdrawals": 64,                   # the withdrawals of one validator that a record keeps
    "record_backup_keys": 256,                  # the lines of the table of backup keys of one address
    "record_punished": 16_384,                  # the punished offences that a record keeps
    "record_punished_of_one": 16,               # those of one validator: 1,024 validators never pass that bound
}


def _valid_round_below_round(message: dict, network_id: bytes) -> None:
    if "valid_round" in message and message["valid_round"] >= message["round"]:
        raise Refused("inconsistent", "valid_round", "not lower than the round")


def _no_valid_round_to_endorse(message: dict, network_id: bytes) -> None:
    if message["kind"] == "endorse" and "valid_round" in message:
        raise Refused("inconsistent", "valid_round", "an endorsement has none")


INSTANCE_VOTE = obj("instance vote", [
    ("kind", choice("preendorse", "endorse"), True),
    ("crisis", CRISIS, True),
    ("round", ROUND, True),
    ("block_hash", HASH, True),
    ("validator", address, True),
    ("valid_round", ROUND, False),
    ("signature", validator_signature, True),
], [_no_valid_round_to_endorse, _valid_round_below_round])
INSTANCE_PROPOSE = obj("instance propose message", [
    ("kind", choice("propose"), True),
    ("crisis", CRISIS, True),
    ("round", ROUND, True),
    ("block_hash", HASH, True),
    ("validator", address, True),
    ("valid_round", ROUND, False),
    ("signature", validator_signature, True),
], [_valid_round_below_round])
INSTANCE_CERTIFICATE = obj("instance certificate", [
    ("kind", choice("preendorse", "endorse"), True),
    ("crisis", CRISIS, True),
    ("round", ROUND, True),
    ("block_hash", HASH, True),
    ("valid_round", ROUND, False),
    ("signatures", map_of(address, validator_signature, 1, LIMITS["instance_certificate_signatures"]), True),
], [_no_valid_round_to_endorse, _valid_round_below_round])


def signed_message(message: Mapping[str, Any]) -> bytes:
    """What a validator signs in a message of the instance: every field
    but the signature, as canonical JSON, in the context of its kind, as
    in a message of the consensus. The member `crisis`, where a message of
    the consensus has `level`, sets the two apart: no canonical JSON of one
    is that of the other."""
    return _without(message, "signature")


def sign_instance_message(backup_seed: bytes, network_id: bytes, message: Mapping[str, Any],
                          deterministic: bool = False) -> str:
    """The text of the signature of a message of the instance, by the
    emergency key of scheme 3 of a backup seed, in the context of its
    kind."""
    signature = keys.EmergencyKey(backup_seed, network_id, 3).sign(signed_message(message), PURPOSES[message["kind"]],
                                                                   deterministic)
    return keys.hash_signature_text(3, signature)


def instance_vote_of(certificate: Mapping[str, Any], validator: str) -> dict:
    """The vote that the signature under `validator` in a certificate of
    the instance is the signature of: the fields the votes share,
    `valid_round` among them when the certificate has one, and that
    address."""
    return schemas.vote_of(certificate, validator)


def instance_proposer(state: Mapping[str, Any], crisis: int, round_: int) -> str:
    """The proposer of round `round_` of the instance of crisis `crisis`:
    the validator at place (crisis - 1 + round) modulo their number in
    `validators`, the list of the genesis, which every state names in the
    same order. No weight counts, and no hash: the instance draws nothing
    that a forger of hybrid signatures could have chosen."""
    validators = state["validators"]
    return validators[(crisis - 1 + round_) % len(validators)]["address"]


def emergency_key_of(declarations: Any, validator: str) -> Optional[bytes]:
    """The emergency key that the declaration of `validator` in a D names,
    or None when D holds no declaration of that validator."""
    for declaration in declarations:
        if declaration["validator"] == validator:
            return keys.emergency_key_from_text(3, declaration["emergency_key"])
    return None


# ---------------------------------------------------------------------------
# Section 9.28: the first emergency block, D and its headers
# ---------------------------------------------------------------------------

PROFILE = 8                                  # the version of the signature profile that the objects follow

HEADER_BODY = obj("header body", schemas.HEADER.fields[:-1])        # type: ignore[attr-defined]


def _levels_grow(weights: dict, network_id: bytes) -> None:
    levels = weights["levels"]
    if any(after <= before for before, after in zip(levels, levels[1:])):
        raise Refused("inconsistent", "levels", "levels that do not grow")


WEIGHTS_REFERENCE = obj("weights reference", [
    ("levels", list_of(LEVEL, 1, 64), True),
    ("root", HASH, True),
], [_levels_grow])


def _of_this_network(header: dict, network_id: bytes) -> None:
    if header["network_id"] != network_id.hex():
        raise Refused("inconsistent", "network_id", "not the network it is read on")


FIRST_HEADER = obj("first emergency header", [
    ("version", integer(1, 1), True),
    ("profile", integer(PROFILE, PROFILE), True),
    ("network_id", NETWORK, True),
    ("crisis", CRISIS, True),
    ("previous_checkpoint", HASH, True),
    ("level", integer(1, INT_MAX), True),
    ("payload_round", ROUND, True),
    ("timestamp", TIME, True),
    ("parent_hash", HASH, True),
    ("state_root", HASH, True),
    ("declarations_root", HASH, True),
    ("headers_root", HASH, True),
    ("weights", WEIGHTS_REFERENCE, True),
    ("proposer", address, True),
    ("signature", validator_signature, True),
], [_of_this_network])


def signed_first_header(header: Mapping[str, Any]) -> bytes:
    """What the proposer signs, and what the hash of a first emergency
    block is the hash of: the header without its signature, as canonical
    JSON, signed in the context `kern.header`."""
    return _without(header, "signature")


def first_block_hash(network_id: bytes, header: Mapping[str, Any]) -> bytes:
    """H("kern.block", ...) of the header without its signature: the
    messages of the instance and the block after it name the first
    emergency block by this hash, as any block. The two forms of a header
    do not have the same members, so they never have the same canonical
    JSON."""
    return keys.H("kern.block", network_id, signed_first_header(header))


def declarations_root(network_id: bytes, declarations: Any) -> bytes:
    """The root of D: a tree of section 4.4 of the note over the canonical
    JSON of each declaration, its signature and the withdrawal joined to it
    included, in the order of D. It commits to the bytes the block carries,
    and names nothing."""
    return keys.merkle_root(network_id, [keys.canonical_json(declaration) for declaration in declarations])


def headers_root(network_id: bytes, headers: Any) -> bytes:
    """The root of the headers a first emergency block carries, built as
    the root of D."""
    return keys.merkle_root(network_id, [keys.canonical_json(header) for header in headers])


def sign_first_header(backup_seed: bytes, network_id: bytes, header: Mapping[str, Any],
                      deterministic: bool = False) -> str:
    """The text of the signature of the header of a first emergency block
    by the emergency key of scheme 3 of a backup seed, in `kern.header`."""
    signature = keys.EmergencyKey(backup_seed, network_id, 3).sign(signed_first_header(header),
                                                                   PURPOSES["first emergency header"], deterministic)
    return keys.hash_signature_text(3, signature)


def fingerprint(network_id: bytes, header: Mapping[str, Any]) -> str:
    """The short fingerprint of a first emergency block (section 9.29):
    the first 20 bytes of its hash in the base32 alphabet of RFC 4648, in
    lower case, 32 characters in eight groups of four that a person reads
    aloud. The hash holds the network identifier: one fingerprint is of
    one network."""
    written = base64.b32encode(first_block_hash(network_id, header)[:20]).decode("ascii").lower()
    return " ".join(written[start:start + 4] for start in range(0, 32, 4))


def _declarations_of_the_crisis(block: dict, network_id: bytes) -> None:
    for position, declaration in enumerate(block["declarations"]):
        if declaration["crisis"] != block["header"]["crisis"]:
            raise Refused("inconsistent", steps=("declarations", str(position), "crisis"),
                          detail="not the crisis of the block")


def _declarations_in_order(block: dict, network_id: bytes) -> None:
    declarations = block["declarations"]
    for position in range(1, len(declarations)):
        if not declarations[position - 1]["validator"] < declarations[position]["validator"]:
            raise Refused("inconsistent", steps=("declarations", str(position)),
                          detail="D holds one declaration per validator, in the order of their addresses")


def _headers_in_order(block: dict, network_id: bytes) -> None:
    order = [(header["level"], schemas.block_hash(network_id, header)) for header in block["headers"]]
    for position in range(1, len(order)):
        if not order[position - 1] < order[position]:
            raise Refused("inconsistent", steps=("headers", str(position)),
                          detail="the headers by level, then by hash, none twice")


def _first_roots(block: dict, network_id: bytes) -> None:
    if block["header"]["declarations_root"] != declarations_root(network_id, block["declarations"]).hex():
        raise Refused("inconsistent", "header.declarations_root", "not the root of the declarations")
    if block["header"]["headers_root"] != headers_root(network_id, block["headers"]).hex():
        raise Refused("inconsistent", "header.headers_root", "not the root of the headers")


FIRST_BLOCK = obj("first emergency block", [
    ("header", FIRST_HEADER, True),
    ("declarations", list_of(JOINED_DECLARATION, 1, LIMITS["first_block_declarations"]), True),
    ("headers", list_of(HEADER_BODY, 0, LIMITS["first_block_headers"]), True),
], [_declarations_of_the_crisis, _declarations_in_order, _headers_in_order, _first_roots])


def _certifies(certificate: Mapping[str, Any], header: Mapping[str, Any], network_id: bytes) -> bool:
    return (certificate["kind"] == "endorse" and certificate["crisis"] == header["crisis"]
            and certificate["round"] >= header["payload_round"]
            and certificate["block_hash"] == first_block_hash(network_id, header).hex())


def _certificate_of_the_block(final: dict, network_id: bytes) -> None:
    if not _certifies(final["certificate"], final["block"]["header"], network_id):
        raise Refused("inconsistent", "certificate",
                      "not endorsements of the crisis and the hash of the block, at its payload round or after")


FINAL_FIRST_BLOCK = obj("final first emergency block", [
    ("block", FIRST_BLOCK, True),
    ("certificate", INSTANCE_CERTIFICATE, True),
], [_certificate_of_the_block])


# ---------------------------------------------------------------------------
# Section 9.30: the evidence of a fault of the instance
# ---------------------------------------------------------------------------

def _vote_of_an_emergency(value: Any, network_id: bytes) -> None:
    """A vote of the instance, or a vote of a block of an emergency after
    the first when it names a level (section 9.33)."""
    (EMERGENCY_VOTE if isinstance(value, dict) and "level" in value else INSTANCE_VOTE)(value, network_id)


def _offence(vote: Mapping[str, Any]) -> tuple[str, ...]:
    """What two votes of a fault share: the validator, the kind, the crisis
    and the round of two votes of the instance; the level in place of the
    crisis for two votes of a block of an emergency."""
    return ("validator", "kind", "level" if "level" in vote else "crisis", "round")


def _one_offence(evidence: dict, network_id: bytes) -> None:
    first, second = evidence["vote_a"], evidence["vote_b"]
    if ("level" in first) != ("level" in second):
        raise Refused("inconsistent", "vote_b", "a vote of the instance and a vote of a block of an emergency")
    for name in _offence(first):
        if first[name] != second[name]:
            raise Refused("inconsistent", f"vote_b.{name}", "not the one of the first vote")
    if not first["block_hash"] < second["block_hash"]:
        raise Refused("inconsistent", "vote_b.block_hash", "not a block after the one of the first vote")


EMERGENCY_EVIDENCE = obj("emergency evidence", [
    ("kind", choice("emergency_evidence"), True),
    ("vote_a", _vote_of_an_emergency, True),
    ("vote_b", _vote_of_an_emergency, True),
], [_one_offence])


def emergency_evidence(one: Mapping[str, Any], other: Mapping[str, Any]) -> dict:
    """The evidence of a fault of the instance: two votes of one
    validator, one kind, one crisis and one round, for two blocks, the one
    for the lower hash first. Two votes of a block of an emergency after
    the first, of one level in place of one crisis, make an evidence in
    the same way (section 9.33). Raises ValueError on two
    votes that are no fault: two rounds, two kinds, two crises or two
    levels, two validators, one block, or a vote of the instance and a
    vote of a block."""
    if ("level" in one) != ("level" in other) or any(one[name] != other[name] for name in _offence(one)) or \
            one["block_hash"] == other["block_hash"]:
        raise ValueError("two votes that are no fault of an emergency")
    first, second = sorted((dict(one), dict(other)), key=lambda vote: vote["block_hash"])
    return {"kind": "emergency_evidence", "vote_a": first, "vote_b": second}


# ---------------------------------------------------------------------------
# Section 9.31: what a state retains of an emergency, the record
# ---------------------------------------------------------------------------

VALIDATORS_MAX = 1_024                       # the validators of a state (kern.state.LIMITS)

# A declaration as the record keeps it: with its signature as long as it stands, without it once it is withdrawn.
KEPT_DECLARATION = obj("kept declaration", [
    (name, form, required and name != "signature")
    for name, form, required in DECLARATION.fields])        # type: ignore[attr-defined]
INCLUDED_DECLARATION = obj("included declaration", [
    ("level", LEVEL, True),                  # the level of the block that included it
    ("backup_key", backup_key_text, True),   # the backup key that signed it
    ("declaration", KEPT_DECLARATION, True),
])
INCLUDED_WITHDRAWAL = obj("included withdrawal", [
    ("level", LEVEL, True),                  # the level of the block that included it
    ("crisis", CRISIS, True),
    ("sequence", SEQUENCE, True),            # the sequence of the declaration it withdrew
    ("backup_key", backup_key_text, True),   # the backup key that signed that declaration
    ("emergency_key", validator_emergency_key, True),        # the emergency key that declaration named
    ("new_backup_key", backup_key_text, True),
])
SIGNED, NAMED = BACKUP_KEY_ROLES = ("signed", "named")
BACKUP_KEY_LINE = obj("backup key line", [
    ("level", LEVEL, True),                  # the level of the block that wrote it
    ("backup_key", backup_key_text, True),
    ("role", choice(*BACKUP_KEY_ROLES), True),               # it signed a declaration, or a withdrawal named it
])
SILENCE = obj("silence", [
    ("validator", address, True),
    ("crisis", CRISIS, True),                # the crisis of the pair: the silence holds for it alone
])


def _of_a_crisis_or_of_a_level(offence: dict, network_id: bytes) -> None:
    if ("crisis" in offence) == ("level" in offence):
        raise Refused("inconsistent", "level", "a crisis for two votes of the instance, or a level for two of a block")


OFFENCE = obj("offence", [
    ("validator", address, True),
    ("kind", choice("preendorse", "endorse"), True),
    ("crisis", CRISIS, False),               # of two votes of the instance
    ("level", LEVEL, False),                 # of two votes of a block of an emergency after the first
    ("round", ROUND, True),
], [_of_a_crisis_or_of_a_level])


def _declarations_under_their_validator(record: dict, network_id: bytes) -> None:
    for holder, entries in record["declarations"].items():
        for position, entry in enumerate(entries):
            if entry["declaration"]["validator"] != holder:
                raise Refused("inconsistent", steps=("declarations", holder, str(position), "declaration",
                                                     "validator"), detail="not the validator it is kept under")


def _silenced_once(record: dict, network_id: bytes) -> None:
    kept = [(silence["validator"], silence["crisis"]) for silence in record["silenced"]]
    if len(set(kept)) != len(kept):
        raise Refused("inconsistent", "silenced", "a validator named twice for one crisis")


def _traces_of_the_crisis(record: dict, network_id: bytes) -> None:
    for member in ("declarations", "withdrawals"):
        for holder, entries in record[member].items():
            for position, entry in enumerate(entries):
                crisis = (entry["declaration"] if member == "declarations" else entry)["crisis"]
                if crisis != record["crisis"]:
                    raise Refused("inconsistent", f"{member}.{holder}.{position}", "of another crisis than the record")


def _signed_while_they_stand(record: dict, network_id: bytes) -> None:
    for holder, entries in record["declarations"].items():
        withdrawn = {withdrawal["sequence"] for withdrawal in record["withdrawals"].get(holder, ())}
        for position, entry in enumerate(entries):
            declaration = entry["declaration"]
            if ("signature" in declaration) != (declaration["sequence"] not in withdrawn):
                raise Refused("inconsistent", f"declarations.{holder}.{position}.declaration.signature",
                              "present as long as no withdrawal withdraws the declaration, and only then")
        if sum("signature" in entry["declaration"] for entry in entries) > 1:
            raise Refused("inconsistent", f"declarations.{holder}", "two declarations that stand")


def _numbers_in_order(record: dict, network_id: bytes) -> None:
    """The withdrawals of a validator are numbered from 0, each at a level
    above the one before it. Its declarations follow their numbers: each
    one is at the level of the withdrawal that opens its number or above,
    and at that of the one that withdraws it or below."""
    for holder, entries in record["withdrawals"].items():
        for position, entry in enumerate(entries):
            if entry["sequence"] != position or (position and entry["level"] <= entries[position - 1]["level"]):
                raise Refused("inconsistent", f"withdrawals.{holder}.{position}", "not the next withdrawal")
    for holder, entries in record["declarations"].items():
        levels, before = [entry["level"] for entry in record["withdrawals"].get(holder, ())], -1
        for position, entry in enumerate(entries):
            number, level = entry["declaration"]["sequence"], entry["level"]
            if (not before < number <= len(levels) or any(level < opened for opened in levels[:number])
                    or any(withdrawn < level for withdrawn in levels[number:number + 1])):
                raise Refused("inconsistent", f"declarations.{holder}.{position}", "out of the order of its number")
            before = number


# The lines that one block writes for an address when it writes more than one: a key signed the declaration it
# included, or the one a withdrawal carries, then that withdrawal named another key, then that key signed the
# declaration the withdrawal is joined to, which a first emergency block alone holds.
LINES_OF_A_BLOCK = ((SIGNED, NAMED), (NAMED, SIGNED), (SIGNED, NAMED, SIGNED))


def _lines_in_order(record: dict, network_id: bytes) -> None:
    for holder, lines in record["backup_keys"].items():
        start = 0                            # where the lines of the level begin
        for position in range(1, len(lines)):
            before, line = lines[position - 1], lines[position]
            if line["level"] > before["level"]:
                start = position
                continue
            roles = tuple(one["role"] for one in lines[start:position + 1])
            if (line["level"] < before["level"] or roles not in LINES_OF_A_BLOCK
                    or line["role"] == SIGNED and line["backup_key"] != before["backup_key"]):
                raise Refused("inconsistent", f"backup_keys.{holder}.{position}", "not after the line before it")


def _exit_after_its_votes(record: dict, network_id: bytes) -> None:
    votes = record["exit_votes"].values()
    if "exit_level" in record and not (votes and max(votes) < record["exit_level"]):
        raise Refused("inconsistent", "exit_level", "not above the level of each vote for the exit, one at least")


def is_silenced(record: Mapping[str, Any], holder: str) -> bool:
    """Whether a pair has taken its authority from the emergency key of a
    validator in the crisis of the record (section 9.31): a pair silences
    for its own crisis, not for the ones after it."""
    return any(silence["validator"] == holder and silence["crisis"] == record["crisis"]
               for silence in record["silenced"])


RECORD = obj("emergency record", [
    ("crisis", CRISIS, True),                # the crisis that declarations name
    ("checkpoint", HASH, True),              # the hash of the checkpoint before this crisis
    ("declarations", map_of(address, list_of(INCLUDED_DECLARATION, 1, LIMITS["record_declarations"]), 0,
                            VALIDATORS_MAX), True),
    ("withdrawals", map_of(address, list_of(INCLUDED_WITHDRAWAL, 1, LIMITS["record_withdrawals"]), 0,
                           VALIDATORS_MAX), True),
    ("backup_keys", map_of(address, list_of(BACKUP_KEY_LINE, 1, LIMITS["record_backup_keys"]), 0,
                           VALIDATORS_MAX), True),
    ("silenced", list_of(SILENCE, 0, VALIDATORS_MAX), True),
    ("punished", list_of(OFFENCE, 0, LIMITS["record_punished"]), True),
    ("exit_votes", map_of(address, LEVEL, 0, VALIDATORS_MAX), True),         # the level of the block of each vote
    ("exit_level", LEVEL, False),            # the level at which the exit starts, once they weigh enough
], [_declarations_under_their_validator, _silenced_once, _traces_of_the_crisis, _signed_while_they_stand,
    _numbers_in_order, _lines_in_order, _exit_after_its_votes])


FIRST_CHECKPOINT = "0" * (2 * keys.HASH_BYTES)


def first_record() -> dict:
    """What a state retains of an emergency before its first crisis, the
    record a genesis holds (section 9.15): the crisis that declarations
    name is 1, and no checkpoint stands before it, 96 zeros, as the block
    of level 0 names no parent: that block commits to the root of the
    genesis, and the network identifier names the genesis."""
    return {"crisis": 1, "checkpoint": FIRST_CHECKPOINT, "declarations": {}, "withdrawals": {}, "backup_keys": {},
            "silenced": [], "punished": [], "exit_votes": {}}


def next_record(state: Mapping[str, Any]) -> dict:
    """The record of the crisis after the one a network has left, from the
    level at which it goes back to a normal regime (section 9.31): the
    number of the next crisis, the first emergency block of the crisis
    that is over as the checkpoint before it, and no declaration, no
    withdrawal, no silence and no punished offence, which were of that
    crisis. The table of backup keys stays: what a key has authorized, and
    which key a withdrawal named, hold in every crisis. `state` is in the
    exit from its last emergency: raises ValueError otherwise."""
    regimes = state["regimes"]
    if len(regimes) < 2 or regimes[-1]["regime"] != continuity.EXIT:
        raise ValueError("a record follows the exit from an emergency")
    last = regimes[-2]
    return {**first_record(), "crisis": last["crisis"] + 1, "checkpoint": last["first_block"],
            "backup_keys": copy.deepcopy(state["emergency"]["backup_keys"])}


def _write_line(record: dict, holder: str, level: int, written: str, role: str) -> None:
    """A line of the table of backup keys of an address, after those it
    has. At its bound the oldest line leaves: the table refuses nothing."""
    lines = record["backup_keys"].setdefault(holder, [])
    lines.append({"level": level, "backup_key": written, "role": role})
    del lines[:-LIMITS["record_backup_keys"]]


def record_declaration(record: dict, declaration: Mapping[str, Any], level: int, key: bytes) -> None:
    """Records a declaration that a block of a level included, and the line
    of the backup key that signed it (section 9.31). The declaration keeps
    to the rules of `declaration_rule`, and `key` is the backup key that
    rule verified it with. The same declaration, carried again, changes
    nothing. A withdrawal joined to it is recorded apart, before it
    (`record_withdrawal`)."""
    entries = record["declarations"].setdefault(declaration["validator"], [])
    if any(signed_declaration(entry["declaration"]) == signed_declaration(declaration) for entry in entries):
        return
    written = keys.backup_key_text(key)
    entries.append({"level": level, "backup_key": written, "declaration": copy.deepcopy(
        {name: item for name, item in declaration.items() if name != "withdrawal"})})
    _write_line(record, declaration["validator"], level, written, SIGNED)


def record_signature(record: dict, holder: str, level: int, key: bytes) -> None:
    """Writes in the table that the backup key of an address signed the
    declaration it made after the exit, in the block of a level (section
    9.38): it authorizes nothing new from then on."""
    _write_line(record, holder, level, keys.backup_key_text(key), SIGNED)


def record_withdrawal(record: dict, withdrawal: Mapping[str, Any], level: int, key: bytes) -> None:
    """Records a withdrawal that a block of a level included (section
    9.31): the declaration it withdraws loses its signature, the withdrawal
    keeps the backup key that signed that declaration and the emergency key
    it named, and the table takes the line of the new backup key, after
    that of the key that signed when no block had included the declaration.
    The withdrawal keeps to the rules of `withdrawal_rule`, and `key` is
    the backup key its declaration was verified with."""
    holder, sequence, written = withdrawal["validator"], withdrawal["sequence"], keys.backup_key_text(key)
    for entry in record["declarations"].get(holder, ()):
        if entry["declaration"]["sequence"] == sequence:
            entry["declaration"].pop("signature", None)
    record["withdrawals"].setdefault(holder, []).append({
        "level": level, "crisis": withdrawal["crisis"], "sequence": sequence, "backup_key": written,
        "emergency_key": withdrawal["declaration"]["emergency_key"], "new_backup_key": withdrawal["new_backup_key"]})
    if not _has_signed(record, holder, written):
        _write_line(record, holder, level, written, SIGNED)
    _write_line(record, holder, level, withdrawal["new_backup_key"], NAMED)


def _has_signed(record: Mapping[str, Any], holder: str, written: str) -> bool:
    """Whether a backup key, as a text, has signed a declaration of an
    address that a block took, in any crisis: the table says it."""
    return any(line["backup_key"] == written and line["role"] == SIGNED
               for line in record["backup_keys"].get(holder, ()))


def backup_keys_had(record: Mapping[str, Any], holder: str) -> frozenset[str]:
    """The backup keys, as texts, that the table of the record holds for an
    address: keys that address has had (section 9.16)."""
    return frozenset(line["backup_key"] for line in record["backup_keys"].get(holder, ()))


# The rules of this module that read a state: one family of names, which the vectors give and which section
# 9.31 says with what each one holds. A function looks at them in the order its documentation gives, the one
# section 9.31 lists for its object: the rules of a declaration of D, signature included, come before the turn
# of the proposer of a first block, and the signature of its header before its moment.
RULES = ("outside_the_validators", "not_this_crisis", "after_the_exit", "silenced", "wrong_sequence",
         "no_backup_key", "backup_key_spent", "declared_already", "wrong_backup_signature", "in_emergency",
         "withdrawals_full", "withdrawn_already", "known_backup_key", "wrong_withdrawal_signature",
         "not_its_backup_key", "silenced_already", "not_its_block", "not_its_turn", "not_in_d",
         "wrong_instance_signature", "evidence_too_old", "punished_already", "faults_full", "not_after_p", "not_on_p",
         "wrong_checkpoint", "known_emergency_key", "wrong_first_header_signature", "too_close_to_p",
         "not_its_certificate")


class Verified:
    """The signatures of declarations and of withdrawals that a node has
    verified and that hold, each with all it was verified with: the key,
    the text that is signed, the signature, the purpose and the network.
    Whether a signature holds depends on nothing else, so one that is
    here holds on every state, and any other text is verified. `most` of
    them are kept, about 3 megabytes at the length of the longest ones;
    the one that served the longest ago is forgotten first."""

    def __init__(self, most: int = 96) -> None:
        self._most = most
        self._facts: "OrderedDict[tuple, None]" = OrderedDict()

    def __contains__(self, fact: tuple) -> bool:
        if fact not in self._facts:
            return False
        self._facts.move_to_end(fact)
        return True

    def add(self, fact: tuple) -> None:
        self._facts[fact] = None
        while len(self._facts) > self._most:
            self._facts.popitem(last=False)


_REMEMBERED: "ContextVar[Optional[Verified]]" = ContextVar("the signatures a node has verified", default=None)


@contextmanager
def remembering(kept: Verified) -> Iterator[None]:
    """While a node judges a block: a signature of a declaration or of a
    withdrawal that `kept` holds is not verified again, and one that is
    verified and holds is kept there. The rules answer what they answer
    without it. Without this, nothing is remembered."""
    before = _REMEMBERED.set(kept)
    try:
        yield
    finally:
        _REMEMBERED.reset(before)


def _is_remembered(*fact: Any) -> bool:
    kept = _REMEMBERED.get()
    return kept is not None and fact in kept


def _remember(*fact: Any) -> None:
    kept = _REMEMBERED.get()
    if kept is not None:
        kept.add(fact)


def declared(record: Mapping[str, Any], holder: str, level: int) -> bool:
    """Whether a declaration of `holder` stands at `level` (section 9.14):
    of the crisis of the record, a block of a lower level included it, and
    no block of a lower level included its withdrawal. From the level
    after the block of a declaration to the block of its withdrawal, no
    hybrid signature of its validator counts, save those made for the
    block that carries the withdrawal (kern.transition.lifted_by)."""
    return any(first < level and (last is None or level <= last) for first, last in _windows(record, holder))


def _windows(record: Mapping[str, Any], holder: str) -> list[tuple[int, Optional[int]]]:
    """For each declaration of `holder` that the record holds of its
    crisis, the level of the block that included it and that of the block
    that included its withdrawal, or None for the one that stands."""
    withdrawn = {(entry["crisis"], entry["sequence"]): entry["level"]
                 for entry in record["withdrawals"].get(holder, ())}
    return [(entry["level"], withdrawn.get((entry["declaration"]["crisis"], entry["declaration"]["sequence"])))
            for entry in record["declarations"].get(holder, ()) if entry["declaration"]["crisis"] == record["crisis"]]


def declared_in(record: Mapping[str, Any], holder: str, level: int) -> bool:
    """Whether a declaration of `holder` stands for the transactions of the
    block of `level` (section 9.14): from those of the block that includes
    the declaration, which takes it first, to those of the block that
    includes its withdrawal. A header, a message or a certificate counts
    from the next level: `declared` says it."""
    return any(first <= level and (last is None or level <= last) for first, last in _windows(record, holder))


def withdrawn_in(record: Mapping[str, Any], holder: str, level: int) -> bool:
    """Whether the block of `level` included the withdrawal of a
    declaration of `holder`. The hybrid signature of that validator
    counted for that block, and two of its votes of that level are an
    offence as those of the next one are (sections 9.14 and 9.17)."""
    return any(last == level for _, last in _windows(record, holder))


def backup_key(state: Mapping[str, Any], record: Mapping[str, Any], holder: str, level: int) -> Optional[bytes]:
    """The backup key of an address at a level, in an emergency as before
    it (section 9.31, and the note, sections 6.4 and 6.6):

    - the keys that can count are those the key registry of the state
      gives, and those that the table of backup keys of the record holds
      as named by a withdrawal, each from the level after the block that
      included it, without a wait, in every crisis. A key that a
      rotation recorded counts from the end of its wait when a key of
      every day authorized that rotation, and from its own level when a
      key built on hash functions alone did; the first entry of an
      address counts from its own level;
    - rule 1: a key that a rotation recorded, and that did not count yet
      when the scheme of the key that authorized the rotation was retired,
      never counts, in any regime after it. An emergency retires a scheme
      at the level of its first emergency block, the level after P:
      neither a key whose wait ends at that level or later counts, nor one
      recorded at that level. The same holds of the level of a block that
      took a declaration of the address, included or carried by its
      withdrawal, which the table keeps as the line of the key that
      signed it: the declaration says that the everyday key is broken,
      and a key that this key recorded and that did not count yet at that
      level never counts;
    - of those that count at that level, the one recorded last is the
      one: a rotation records its key in its block, a withdrawal in the
      block that includes it, before the transactions of that block. The
      key of a withdrawal thus comes before every key that a rotation
      recorded before its block, even once the wait of that rotation is
      over;
    - rule 3: when none counts, the address has no backup key, and never
      the key of another address: None. An entry of the registry without
      a backup key is recorded as the others are, and leaves the address
      without one until a later one brings one.

    Rule 2, that a backup key which has authorized something authorizes
    nothing new, has two halves: `declaration_rule` holds it for a
    declaration a block took, by the table, and the entry without a backup
    key that the key opened holds it for what the registry says.
    kern.state.current_backup_key reads the rotations alone; this function
    reads the table of the record as well, and nothing else of it."""
    current = [candidate for candidate in _counting(state, record, holder) if candidate[0] <= level]
    if not current:
        return None
    last = max(current, key=lambda candidate: candidate[1])[2]
    return None if last is None else keys.backup_key_from_text(last)


Moment = tuple[int, int]


def _counting(state: Mapping[str, Any], record: Mapping[str, Any],
              holder: str) -> list[tuple[int, Moment, Optional[str]]]:
    """The keys that can count for an address, as texts, or None for an
    entry of the registry without a backup key, each with the level from
    which it counts and the moment it was recorded, which `backup_key`
    compares: the level of a block, then its step. A withdrawal records
    its key in the first step of its block, 0; the transactions of the
    block before the `from` of an entry record it, 1. The first entry of
    an address, which its block or the genesis records with its own level,
    is given the same moment as the others: it comes before everything the
    address records after it. No two keys of a record have one moment:
    a level has one line of a key that a withdrawal named."""
    delay = state["constants"]["backup_key_delay_blocks"]
    lines = record["backup_keys"].get(holder, ())
    declared_after = [line["level"] + 1 for line in lines if line["role"] == SIGNED]
    counting: list[tuple[int, Moment, Optional[str]]] = []
    entries = state["keys"].get(holder, ())
    for position, entry in enumerate(entries):
        start, scheme = entry["from"], continuity.authorized_by(entries, position)
        if scheme is not None:
            start += delay
            retired = continuity.retired_at(state, scheme)
            cuts = declared_after if retired is None else [*declared_after, retired]
            if any(entry["from"] <= cut <= start for cut in cuts):
                continue
        counting.append((start, (entry["from"] - 1, 1), entry.get("backup_key")))
    counting += [(line["level"] + 1, (line["level"], 0), line["backup_key"]) for line in lines if line["role"] == NAMED]
    return counting


def _counted(state: Mapping[str, Any], record: Mapping[str, Any], holder: str, written: str, level: int) -> bool:
    """Whether a backup key, as a text, has counted for an address at a
    level at most `level`, by the rules of `backup_key` (section 9.31):
    the first entry of the key registry from its own level, a rotation
    whose wait ended with no departure in it and no block that took a
    declaration of the address, a key that a withdrawal names, a key that
    has signed. The key of a rotation that still waits, or that rule 1 of
    `backup_key` sets aside, has not counted; a key that a rotation has
    since replaced has counted all the same."""
    return _has_signed(record, holder, written) or any(
        start <= level and text == written for start, _, text in _counting(state, record, holder))


def _validators(state: Mapping[str, Any]) -> set[str]:
    return {entry["address"] for entry in state["validators"]}


def _withdrawn(record: Mapping[str, Any], holder: str, crisis: int) -> int:
    """How many declarations of a validator a crisis has seen withdrawn:
    the sequence of its next declaration."""
    return sum(1 for withdrawal in record["withdrawals"].get(holder, ()) if withdrawal["crisis"] == crisis)


def declaration_rule(network_id: bytes, state: Mapping[str, Any], record: Mapping[str, Any],
                     declaration: Mapping[str, Any], level: int, named: Optional[bytes] = None) -> Optional[str]:
    """What a node checks of a declaration on a state (section 9.31): the
    name of the first rule it breaks, or nothing. `state` is the state the
    declaration is judged on, `record` what that state retains of the
    emergency, and `level` the level at which its backup key is read: the
    level after the state for a declaration a block of normal operation
    includes or that travels alone, the level of P for a declaration of
    the first emergency block, judged on the state after P. `named` is the
    backup key that a withdrawal joined to the declaration names: it is
    then the key, and none is read at a level.

    - `outside_the_validators`: its validator is one of `validators`.
    - `not_this_crisis`: its crisis is the one of the record.
    - `after_the_exit`: the network has not left the emergency of that
      crisis: once it has, no scheme is left for a declaration to retire.
    - `silenced`: no pair of declarations has taken its authority from the
      emergency key of its validator in the crisis of the record.
    - `wrong_sequence`: its sequence is the number of withdrawals of its
      validator in this crisis that the record holds. Below it, it is
      withdrawn; above it, no key signs it yet.
    - `no_backup_key`: its validator has a backup key at that level
      (`backup_key`).
    - `backup_key_spent`: that key has signed no other declaration that a
      block took, included or carried by its withdrawal, in this crisis or
      in one before it: the table of the record says so. The same
      declaration, presented again, is that declaration, and is not
      refused here.
    - `declared_already`: the record holds no other declaration of its
      validator that stands. A validator with no declaration that stands
      is never refused here, however many it has withdrawn. In an
      emergency `late_declaration_rule` asks one more thing by that name.
    - `wrong_backup_signature`: its signature verifies with that key, in
      the context `kern.emergency`.

    The form of the declaration is not judged: `check` does."""
    holder = declaration["validator"]
    if holder not in _validators(state):
        return "outside_the_validators"
    if declaration["crisis"] != record["crisis"]:
        return "not_this_crisis"
    if state["regimes"][-1]["regime"] == continuity.EXIT:
        return "after_the_exit"
    if is_silenced(record, holder):
        return "silenced"
    if declaration["sequence"] != _withdrawn(record, holder, record["crisis"]):
        return "wrong_sequence"
    signed, entries = signed_declaration(declaration), record["declarations"].get(holder, ())
    held = any(signed_declaration(entry["declaration"]) == signed for entry in entries)
    key = backup_key(state, record, holder, level) if named is None else named
    if key is None:
        return "no_backup_key"
    if not held and _has_signed(record, holder, keys.backup_key_text(key)):
        return "backup_key_spent"
    if not held and any("signature" in entry["declaration"] and entry["declaration"]["crisis"] == record["crisis"]
                        for entry in entries):
        return "declared_already"
    signature = keys.hash_signature_from_text(2, declaration["signature"])
    fact = (key, signed, signature, PURPOSES["declaration"], network_id)
    if _is_remembered(*fact):
        return None
    if not keys.verify_backup(key, signed, signature, PURPOSES["declaration"], network_id):
        return "wrong_backup_signature"
    _remember(*fact)
    return None


def withdrawal_rule(network_id: bytes, state: Mapping[str, Any], record: Mapping[str, Any],
                    withdrawal: Mapping[str, Any], level: int, joined: bool = False) -> Optional[str]:
    """What a node checks of a withdrawal on a state (section 9.31): the
    name of the first rule it breaks, or nothing. `state`, `record` and
    `level` are those `declaration_rule` takes. `joined` says that a
    declaration comes with it: an emergency takes no other one.

    - `outside_the_validators` and `not_this_crisis`, as for a declaration.
    - `in_emergency`: no first emergency block of the crisis is final: the
      state is in its normal regime. It is not asked of a withdrawal that
      is `joined` to a declaration.
    - `withdrawals_full`: the record holds fewer than `record_withdrawals`
      withdrawals of its validator in this crisis. A validator that has
      made them all still declares: that declaration is not withdrawn.
    - `withdrawn_already`: the record holds no withdrawal of that
      declaration. A second withdrawal of one declaration is refused, and
      is no fault.
    - `wrong_sequence`: it withdraws the declaration of the current
      sequence.
    - `known_backup_key`: its new backup key is no backup key that has
      counted for the address at a level at most `level` (`_counted`): the
      rule of a rotation (note, section 6.4).
    - Then its declaration, by the rules of `declaration_rule`, whose name
      it gives.
    - `wrong_withdrawal_signature`: its signature verifies with the
      emergency key that its declaration names, in the context
      `kern.withdraw`.

    The form of the withdrawal is not judged: `check` does."""
    holder, crisis = withdrawal["validator"], withdrawal["crisis"]
    if holder not in _validators(state):
        return "outside_the_validators"
    if crisis != record["crisis"]:
        return "not_this_crisis"
    if continuity.in_emergency(state) and not joined:
        return "in_emergency"
    if _withdrawn(record, holder, crisis) >= LIMITS["record_withdrawals"]:
        return "withdrawals_full"
    if any(earlier["crisis"] == crisis and earlier["sequence"] == withdrawal["sequence"]
           for earlier in record["withdrawals"].get(holder, ())):
        return "withdrawn_already"
    if withdrawal["sequence"] != _withdrawn(record, holder, crisis):
        return "wrong_sequence"
    if _counted(state, record, holder, withdrawal["new_backup_key"], level):
        return "known_backup_key"
    broken = declaration_rule(network_id, state, record, withdrawal["declaration"], level)
    if broken is not None:
        return broken
    key = keys.emergency_key_from_text(3, withdrawal["declaration"]["emergency_key"])
    signature = keys.hash_signature_from_text(3, withdrawal["signature"])
    fact = (key, signed_withdrawal(withdrawal), signature, PURPOSES["withdrawal"], network_id)
    if _is_remembered(*fact):
        return None
    if not keys.verify_emergency(3, key, signed_withdrawal(withdrawal), signature, PURPOSES["withdrawal"], network_id):
        return "wrong_withdrawal_signature"
    _remember(*fact)
    return None


def _declared_with(record: Mapping[str, Any], holder: str, written: str) -> bool:
    """Whether the record holds, of its crisis, a declaration of an address
    that a backup key, as a text, signed (section 9.31): one a block
    included, or one that a withdrawal withdrew."""
    crisis = record["crisis"]
    return any(entry["backup_key"] == written and entry["declaration"]["crisis"] == crisis
               for entry in record["declarations"].get(holder, ())) or any(
        withdrawal["backup_key"] == written and withdrawal["crisis"] == crisis
        for withdrawal in record["withdrawals"].get(holder, ()))


def _turned_in_the_exit(state: Mapping[str, Any], holder: str) -> list[Mapping[str, Any]]:
    """The entries of the key registry that rotations of the exit recorded
    for an address, the first one first (section 9.38), and none in another
    regime. A late declaration brings no backup key, and no rotation of the
    emergency exists: an entry with one, from a level above the first of the
    exit, is of a rotation of the exit."""
    last = state["regimes"][-1]
    if last["regime"] != continuity.EXIT:
        return []
    return [entry for entry in state["keys"].get(holder, ()) if "backup_key" in entry and entry["from"] > last["level"]]


def _brought_by_the_exit(state: Mapping[str, Any], holder: str, written: str) -> bool:
    """Whether a rotation of the exit gave a backup key, as a text, to an
    address: such a key has nothing to declare in this crisis."""
    return any(entry["backup_key"] == written for entry in _turned_in_the_exit(state, holder))


def _replaced_for_a_window(state: Mapping[str, Any], holder: str, level: int) -> bool:
    """Whether the first rotation of an address in the exit is more than
    `report_window_blocks` levels below `level`. The block of a rotation is
    the one before the first level of the key it brings."""
    turned = _turned_in_the_exit(state, holder)
    return bool(turned) and level > turned[0]["from"] - 1 + state["constants"]["report_window_blocks"]


def pair_rule(network_id: bytes, state: Mapping[str, Any], record: Mapping[str, Any],
              pair: Mapping[str, Any], level: int) -> Optional[str]:
    """What a node checks of a pair of declarations of one backup key on a
    state (section 9.31): the name of the first rule it breaks, or
    nothing. `level` is the level the pair is judged at: the level after
    the state, for a pair a block includes or that travels alone.

    - `outside_the_validators`: their validator is one of `validators`.
    - `not_this_crisis`: both declarations name the crisis of the record,
      in normal operation as in an emergency.
    - `not_its_backup_key`: `backup_key` is a backup key that has counted
      for that validator at a level at most `level` (`_counted`). The key
      of a rotation that still waits, or that rule 1 of `backup_key` sets
      aside, makes no pair. A key that counts no more at `level` makes one only when the
      record holds, of its crisis, a declaration that this key signed
      (`_declared_with`). One that a rotation of the exit brought makes
      none (`_brought_by_the_exit`).
    - `evidence_too_old`: once its validator has turned its keys in the
      exit, a pair by a key it had before is taken for the window of a
      report, counted from the first of those rotations
      (`_replaced_for_a_window`).
    - `silenced_already`: no pair has taken its authority from the
      emergency key of that validator in the crisis of the record yet: a
      fault is punished once.
    - `wrong_backup_signature`: each of the two declarations verifies with
      `backup_key`, in the context `kern.emergency`.

    The form of the pair is not judged: `check` does."""
    holder = pair["first"]["validator"]
    if holder not in _validators(state):
        return "outside_the_validators"
    if not pair["first"]["crisis"] == pair["second"]["crisis"] == record["crisis"]:
        return "not_this_crisis"
    if not _counted(state, record, holder, pair["backup_key"], level):
        return "not_its_backup_key"
    current = backup_key(state, record, holder, level)
    if ((current is None or keys.backup_key_text(current) != pair["backup_key"])
            and not _declared_with(record, holder, pair["backup_key"])) or \
            _brought_by_the_exit(state, holder, pair["backup_key"]):
        return "not_its_backup_key"
    if _replaced_for_a_window(state, holder, level):
        return "evidence_too_old"
    if is_silenced(record, holder):
        return "silenced_already"
    key = keys.backup_key_from_text(pair["backup_key"])
    for declaration in (pair["first"], pair["second"]):
        signature = keys.hash_signature_from_text(2, declaration["signature"])
        if not keys.verify_backup(key, signed_declaration(declaration), signature, PURPOSES["declaration"],
                                  network_id):
            return "wrong_backup_signature"
    return None


def instance_message_rule(network_id: bytes, state: Mapping[str, Any], record: Mapping[str, Any],
                          block: Mapping[str, Any], message: Mapping[str, Any]) -> Optional[str]:
    """What a node checks of a message of the instance on the state after
    P (section 9.31): the name of the first rule it breaks, or nothing.
    `block` is the first emergency block the message is for, which the
    caller holds, and D its declarations.

    - `not_this_crisis`: its crisis is the one of the record.
    - `not_its_block`: it names the hash of `block`.
    - `silenced`: no pair has taken its authority from the emergency key
      of its validator in the crisis of the record.
    - `not_its_turn`: a proposal is of the proposer of its round
      (`instance_proposer`).
    - `not_in_d`: its validator has a declaration in D. A proposer absent
      from D proposes nothing: its turn passes.
    - `wrong_instance_signature`: its signature verifies with the emergency
      key that this declaration names, in the context of its kind.

    The form of the message is not judged: `check` does."""
    holder = message["validator"]
    if message["crisis"] != record["crisis"]:
        return "not_this_crisis"
    if message["block_hash"] != first_block_hash(network_id, block["header"]).hex():
        return "not_its_block"
    if is_silenced(record, holder):
        return "silenced"
    if message["kind"] == "propose" and holder != instance_proposer(state, message["crisis"], message["round"]):
        return "not_its_turn"
    key = emergency_key_of(block["declarations"], holder)
    if key is None:
        return "not_in_d"
    signature = keys.hash_signature_from_text(3, message["signature"])
    if not keys.verify_emergency(3, key, signed_message(message), signature, PURPOSES[message["kind"]], network_id):
        return "wrong_instance_signature"
    return None


def _key_of_its_level(state: Mapping[str, Any], validator: str, level: int) -> Optional[bytes]:
    """The emergency key that a vote of a level counts by: the one that the
    registry gives its validator at that level, when it is of scheme 3, or
    none (section 9.31). A vote by any other key, such as that of a
    declaration withdrawn, is no fault: whoever steals an old seed signs as
    many of them as it wants."""
    at = [entry["public_key"] for entry in state["keys"].get(validator, ()) if entry["from"] <= level]
    scheme, key = keys.key_of_text(at[-1]) if at else (0, b"")
    return key if scheme == 3 else None


def offence_of(evidence: Mapping[str, Any]) -> dict:
    """What the record keeps of a fault once it is punished: the validator,
    the kind and the round of the two votes of its evidence, with their
    crisis for two votes of the instance, or their level for two votes of
    a block of an emergency after the first."""
    vote = evidence["vote_a"]
    return {name: vote[name] for name in _offence(vote)}


def last_shown(state: Mapping[str, Any], offence: Mapping[str, Any]) -> Optional[int]:
    """The last level at which a block takes the evidence of a fault of the
    crisis (section 9.38), or None while the emergency lasts: no fault
    grows old in it. From the exit on, a fault can be shown for the time a
    report of two hybrid votes has, `report_window_blocks` levels,
    counted from its level or from the first level of the exit, whichever
    is the highest: what backed its validator then is still held. One of
    the instance is of the first emergency block, below that level."""
    last = state["regimes"][-1]
    if last["regime"] != continuity.EXIT:
        return None
    return max(offence.get("level", 0), last["level"]) + state["constants"]["report_window_blocks"]


def evidence_rule(network_id: bytes, state: Mapping[str, Any], record: Mapping[str, Any],
                  evidence: Mapping[str, Any], level: Optional[int] = None) -> Optional[str]:
    """What a node checks of the evidence of a fault of an emergency on a
    state (section 9.31): the name of the first rule it breaks, or
    nothing. That the two votes are one offence is a rule of its form.
    `level` is the one of the block that carries it: the level after the
    state, unless it is given.

    - `not_this_crisis`: the first emergency block of the crisis of the
      record is final, in the emergency or in the exit from it. Two votes
      of the instance are of that crisis. Two votes of a block of an
      emergency after the first are of a level of it: above the one of its
      first emergency block, and not above `level`.
    - `evidence_too_old`: `level` is not above the last one at which that
      fault can be shown, which the exit from the emergency gives it
      (`last_shown`). The record drops it after that level.
    - `punished_already`: the record holds no punished offence of that
      validator, kind and round, of that crisis or of that level: a fault
      is punished once.
    - `faults_full`: the record holds fewer than `record_punished_of_one`
      of that validator, of that crisis as all it holds. Whoever signs two
      votes for many rounds fills its own share, and no evidence against
      another validator is refused for it: 1,024 validators and 16 faults
      each are the bound of the form, `record_punished`.
    - `wrong_instance_signature`: each vote verifies, in the context of its
      kind, with the one key that the registry gives its validator at the
      level of the vote (`_key_of_its_level`). A vote of the instance is
      read at the level after the first emergency block, where the registry
      gives the key that D names. A validator that votes for two first
      blocks with two keys is not punished: whoever stole the seed of a
      declaration withdrawn makes the same two votes.

    What the evidence does to the state is written in kern.transition
    (section 9.36)."""
    vote = evidence["vote_a"]
    if not continuity.in_emergency(state):
        return "not_this_crisis"
    after_the_first = max(continuity.departures(state)) + 1
    if "level" in vote:
        if not after_the_first <= vote["level"] <= (state["level"] + 1 if level is None else level):
            return "not_this_crisis"
    elif vote["crisis"] != record["crisis"]:
        return "not_this_crisis"
    shown = last_shown(state, vote)
    if shown is not None and (state["level"] + 1 if level is None else level) > shown:
        return "evidence_too_old"
    if offence_of(evidence) in record["punished"]:
        return "punished_already"
    if sum(offence["validator"] == vote["validator"] for offence in record["punished"]) >= \
            LIMITS["record_punished_of_one"]:
        return "faults_full"
    key = _key_of_its_level(state, vote["validator"], vote.get("level", after_the_first))
    for each in (evidence["vote_a"], evidence["vote_b"]):
        signature = keys.hash_signature_from_text(3, each["signature"])
        if key is None or not keys.verify_emergency(3, key, signed_message(each), signature, PURPOSES[each["kind"]],
                                                    network_id):
            return "wrong_instance_signature"
    return None


def level_of_d(state: Mapping[str, Any], record: Mapping[str, Any], declaration: Mapping[str, Any]) -> int:
    """The level at which the backup key of a declaration of D is read, on
    the state after P (section 9.31): the level of P, or the level after
    it for a validator whose withdrawal block P included. The key of that
    withdrawal counts from the level after P, and comes there before every
    key that a rotation recorded before block P."""
    level = state["level"]
    if any(withdrawal["level"] == level for withdrawal in record["withdrawals"].get(declaration["validator"], ())):
        return level + 1
    return level


def _after_its_withdrawal(state: Mapping[str, Any], record: Mapping[str, Any], withdrawal: Mapping[str, Any],
                          level: int, block: int) -> dict:
    """The record once the block of level `block` has included the
    withdrawal joined to a declaration, with the entries of that validator
    alone: what `declaration_rule` reads of it, on a copy. `level` is the
    one at which its backup key is read."""
    holder = withdrawal["validator"]
    own = {name: {holder: copy.deepcopy(record[name][holder])} if holder in record[name] else {}
           for name in ("declarations", "withdrawals", "backup_keys")}
    after = {**record, **own}
    signer = backup_key(state, record, holder, level)
    assert signer is not None                # `withdrawal_rule` has verified a signature with it
    record_withdrawal(after, withdrawal, block, signer)
    return after


def _entry_rule(network_id: bytes, state: Mapping[str, Any], record: Mapping[str, Any], entry: Mapping[str, Any],
                level: int, block: int) -> Optional[tuple[str, str]]:
    """What a node checks of a declaration that may join a withdrawal, an
    entry of D on the state after P or a late one: the first rule it
    breaks, and the member of the entry that breaks it, or an empty text
    for the declaration. `level` is the one at which its backup key is
    read, and `block` that of the block that takes it. A withdrawal joined to the declaration comes
    first, by the rules of `withdrawal_rule`; the declaration is then judged
    on the record that the withdrawal leaves, with the backup key that the
    withdrawal names: a key read again at a level could be another one, when
    block P has included a withdrawal of the same validator."""
    if "withdrawal" not in entry:
        broken = declaration_rule(network_id, state, record, entry, level)
        return None if broken is None else (broken, "")
    withdrawal = entry["withdrawal"]
    broken = withdrawal_rule(network_id, state, record, withdrawal, level, joined=True)
    if broken is not None:
        return broken, ".withdrawal"
    after = _after_its_withdrawal(state, record, withdrawal, level, block)
    broken = declaration_rule(network_id, state, after, entry, level,
                              keys.backup_key_from_text(withdrawal["new_backup_key"]))
    return None if broken is None else (broken, "")


def late_declaration_rule(network_id: bytes, state: Mapping[str, Any], record: Mapping[str, Any],
                          entry: Mapping[str, Any], level: int) -> Optional[str]:
    """What a node checks of a declaration in a block of an emergency after
    the first, the block of `level` (section 9.36): the name of the first
    rule it breaks, or nothing. It may join the withdrawal that names the
    key which signs it, as an entry of D does.

    - `declared_already`: the last key that the registry holds for its
      validator, at that level or from the next one, is no emergency key.
      The declaration that brought it was that of D, or a late one, in this
      block or before it: whoever has declared neither declares nor
      withdraws again.
    - Then the rules of an entry of D (`_entry_rule`), with its backup key
      read at `level`.

    In the exit from an emergency, `after_the_exit` refuses it."""
    entries = state["keys"].get(entry["validator"], ())
    if state["regimes"][-1]["regime"] == continuity.EMERGENCY and entries and \
            keys.key_of_text(entries[-1]["public_key"])[0] == 3:
        return "declared_already"
    broken = _entry_rule(network_id, state, record, entry, level, level)
    return None if broken is None else broken[0]


def first_block_rule(network_id: bytes, state: Mapping[str, Any], parent: Mapping[str, Any],
                     record: Mapping[str, Any], block: Mapping[str, Any]) -> Optional[tuple[str, str]]:
    """What a node checks of a first emergency block on the state after P
    (section 9.31): the first rule it breaks and where, or nothing.
    `state` is the state after P, `parent` the header of P, `record` what
    that state retains of the emergency.

    - `not_after_p`: the block is of the level after P.
    - `not_on_p`: its `parent_hash` is the hash of P.
    - `not_this_crisis`: its crisis is the one of the record.
    - `wrong_checkpoint`: its `previous_checkpoint` is the checkpoint of
      the record.
    - `too_close_to_p`: its moment is at least that of P plus
      `min_block_seconds`, the rule of the cadence (section 9.7).
    - `not_its_turn`: its proposer is the proposer of its payload
      round (`instance_proposer`).
    - `not_in_d`: its proposer has a declaration in D.
    - Then that declaration of its proposer, by the rules of
      `declaration_rule`, with its backup key read at the level of P, and
      named with its place. For a validator whose withdrawal block P
      included, the key is read at the level after P: the new backup key
      of that withdrawal counts from there, and is then the key. An entry
      of D that joins a withdrawal to its declaration is judged on the
      withdrawal first, by the rules of `withdrawal_rule` and under
      `withdrawal`, then on the declaration, with the backup key that the
      withdrawal names. After
      these rules, `known_emergency_key`: its validator has not had the
      emergency key it names. The departure records that key, and
      an address has a key once (section 9.12). Another address may have
      it, in the registry or in D: nothing proves who holds a key that a
      declaration names (section 9.14).
    - `wrong_first_header_signature`: its signature verifies with the emergency
      key that this declaration names, in the context `kern.header`.
    - Then each other declaration of D, in its order, by the same rules.

    What costs no signature comes first, then what the proposer alone can
    have signed: whoever sends a block that its proposer did not sign has
    four signatures verified at most, and none of those of the rest of D.

    The form of the block is not judged: `check` does. Neither the parent
    the declarations of D give, nor the weight they hold, nor the root of
    the state the departure gives is looked at here."""
    header = block["header"]
    if header["level"] != state["level"] + 1:
        return "not_after_p", "header.level"
    if header["parent_hash"] != schemas.block_hash(network_id, parent).hex():
        return "not_on_p", "header.parent_hash"
    if header["crisis"] != record["crisis"]:
        return "not_this_crisis", "header.crisis"
    if header["previous_checkpoint"] != record["checkpoint"]:
        return "wrong_checkpoint", "header.previous_checkpoint"
    if header["timestamp"] < parent["timestamp"] + state["constants"]["min_block_seconds"]:
        return "too_close_to_p", "header.timestamp"
    proposer = header["proposer"]
    if proposer != instance_proposer(state, header["crisis"], header["payload_round"]):
        return "not_its_turn", "header.proposer"
    key = emergency_key_of(block["declarations"], proposer)
    if key is None:
        return "not_in_d", "header.proposer"
    # The entry of the proposer with the header it signs, then the others in their order: the sort keeps it.
    for position, entry in sorted(enumerate(block["declarations"]), key=lambda at: at[1]["validator"] != proposer):
        broken = _entry_rule(network_id, state, record, entry, level_of_d(state, record, entry), state["level"] + 1)
        if broken is not None:
            return broken[0], f"declarations.{position}{broken[1]}"
        if any(line["public_key"] == entry["emergency_key"] for line in state["keys"].get(entry["validator"], ())):
            return "known_emergency_key", f"declarations.{position}"
        if entry["validator"] == proposer and not keys.verify_emergency(
                3, key, signed_first_header(header), keys.hash_signature_from_text(3, header["signature"]),
                PURPOSES["first emergency header"], network_id):
            return "wrong_first_header_signature", "header.signature"
    return None


def final_first_block_rule(network_id: bytes, state: Mapping[str, Any], parent: Mapping[str, Any],
                           record: Mapping[str, Any], final: Mapping[str, Any]) -> Optional[tuple[str, str]]:
    """A first emergency block and the certificate that makes it final,
    the checkpoint of a new node (section 9.29), judged in one go on the
    state after P: the first rule that is broken and where, or nothing.

    - `not_its_certificate`: the certificate is of
      endorsements, of the crisis and the hash of the block, at its
      payload round or after it. The form of a final first block holds
      the same points; they are asked here again, before any signature is
      verified.
    - Then the rules of `first_block_rule`.
    - Then, for each signer of the certificate, `silenced` and `not_in_d`:
      its emergency key has its authority, and its validator a
      declaration in D. Then `wrong_instance_signature` for each signature,
      and not only those of a quorum: each verifies, as the vote made of
      the four fields of the certificate and of its address, with the key
      that its declaration in D names, in `kern.endorse`.

    Whether the signers hold the thresholds of the instance is not looked
    at here."""
    block, certificate = final["block"], final["certificate"]
    if not _certifies(certificate, block["header"], network_id):
        return "not_its_certificate", "certificate"
    broken = first_block_rule(network_id, state, parent, record, block)
    if broken is not None:
        return broken
    for holder in certificate["signatures"]:
        if is_silenced(record, holder):
            return "silenced", f"certificate.signatures.{holder}"
        if emergency_key_of(block["declarations"], holder) is None:
            return "not_in_d", f"certificate.signatures.{holder}"
    for holder in certificate["signatures"]:
        vote = instance_vote_of(certificate, holder)
        key = emergency_key_of(block["declarations"], holder)
        signature = keys.hash_signature_from_text(3, vote["signature"])
        if key is None or not keys.verify_emergency(3, key, signed_message(vote), signature, PURPOSES["endorse"],
                                                    network_id):
            return "wrong_instance_signature", f"certificate.signatures.{holder}"
    return None


# ---------------------------------------------------------------------------
# Section 9.33: the blocks of an emergency after the first
# ---------------------------------------------------------------------------

# The header, the proposals, the votes and the certificates of a block of an emergency after the first are those of
# sections 9.6 and 9.7, with a signature of an emergency key of scheme 3: the same members, in the same order. What
# each signs is what the object of normal operation signs, in the same context (note, section 6.2): the block is
# named by the hash of section 9.7 (`schemas.block_hash`), and a certificate gives the vote under an address as a
# certificate of section 9.6 does (`schemas.vote_of`). Their member `level` sets them apart from the messages of
# the instance, which have `crisis` and no `level`.
EMERGENCY_VOTE = obj("emergency vote", [
    ("kind", choice("preendorse", "endorse"), True),
    ("level", LEVEL, True),
    ("round", ROUND, True),
    ("block_hash", HASH, True),
    ("validator", address, True),
    ("valid_round", ROUND, False),
    ("signature", validator_signature, True),
], [_no_valid_round_to_endorse, _valid_round_below_round])
EMERGENCY_PROPOSE = obj("emergency propose message", [
    ("kind", choice("propose"), True),
    ("level", LEVEL, True),
    ("round", ROUND, True),
    ("block_hash", HASH, True),
    ("validator", address, True),
    ("valid_round", ROUND, False),
    ("signature", validator_signature, True),
], [_valid_round_below_round])
EMERGENCY_CERTIFICATE = obj("emergency certificate", [
    ("kind", choice("preendorse", "endorse"), True),
    ("level", LEVEL, True),
    ("round", ROUND, True),
    ("block_hash", HASH, True),
    ("valid_round", ROUND, False),
    ("signatures", map_of(address, validator_signature, 1, schemas.LIMITS["certificate_signatures"]), True),
], [_no_valid_round_to_endorse, _valid_round_below_round])
EMERGENCY_HEADER = obj("emergency header", [
    *HEADER_BODY.fields,                                               # type: ignore[attr-defined]
    ("signature", validator_signature, True),
])


def sign_emergency_message(backup_seed: bytes, network_id: bytes, message: Mapping[str, Any],
                           deterministic: bool = False) -> str:
    """The text of the signature of a proposal or a vote of a block of an
    emergency by the emergency key of scheme 3 of a backup seed: over what
    a message of section 9.6 signs, the message without its signature, in
    the context of its kind."""
    signature = keys.EmergencyKey(backup_seed, network_id, 3).sign(schemas.signed_message(message),
                                                                   PURPOSES[message["kind"]], deterministic)
    return keys.hash_signature_text(3, signature)


def sign_emergency_header(backup_seed: bytes, network_id: bytes, header: Mapping[str, Any],
                          deterministic: bool = False) -> str:
    """The text of the signature of the header of a block of an emergency
    by the emergency key of scheme 3 of a backup seed: over what a header
    of section 9.7 signs, the header without its signature, in the
    context `kern.header`."""
    signature = keys.EmergencyKey(backup_seed, network_id, 3).sign(schemas.signed_header(header),
                                                                   PURPOSES["emergency header"], deterministic)
    return keys.hash_signature_text(3, signature)


# A transaction that a key of an emergency signs has the kinds of normal operation and their members (section 9.5),
# with signatures of scheme 2 or 3. A `rotate_key` replaces a key built on hash functions by another one.
# A `rescue_key` is of an emergency alone: the backup key of an account signs it, and it names the emergency key of
# scheme 2 that the account signs with from the next level on.
EMERGENCY_KINDS: dict[str, Any] = {
    **schemas.KINDS,
    "rotate_key": [("params", obj("rotate_key", [("new_public_key", schemas.hash_key, True),
                                                 ("new_backup_key", backup_key_text, True)]))],
    "rescue_key": [("params", obj("rescue_key", [("emergency_key", account_emergency_key, True)]))]}


def _first_key(value: Any, network_id: bytes) -> None:
    """The public key that a first transaction carries: a hybrid key, or a
    key of scheme 2, which opens an address in the exit from an emergency
    (section 9.38). A rescue carries the hybrid key of its account."""
    (account_emergency_key if isinstance(value, str) and value.startswith("kpk2.") else schemas.key)(value, network_id)


def _one_scheme(tx: dict, network_id: bytes) -> None:
    """The key in force and the new one of a rotation are of one scheme: an
    account keeps scheme 2, and a validator scheme 3."""
    scheme = keys.scheme_of_key(tx["params"]["new_public_key"]).number
    for name in ("signature", "second_signature"):
        if keys.scheme_of_signature(tx[name]).number != scheme:
            raise Refused("inconsistent", name, "not of the scheme of the new public key")


def _by_a_backup_key(tx: dict, network_id: bytes) -> None:
    if keys.scheme_of_signature(tx["signature"]).number != 2:
        raise Refused("bad_signature", "signature", "not the text of a signature of a backup key")


def _proof_of_a_validator(tx: dict, network_id: bytes) -> None:
    """The rotation of a validator carries the signature of its new backup
    key, and that of an account does not."""
    of_a_validator = keys.scheme_of_key(tx["params"]["new_public_key"]).number == 3
    if ("backup_signature" in tx) != of_a_validator:
        raise Refused("missing_field" if of_a_validator else "unknown_field", "backup_signature")


_OF_A_KIND: dict[str, list] = {"rotate_key": [_one_scheme, _proof_of_a_validator], "rescue_key": [_by_a_backup_key]}
_MORE_OF_A_KIND: dict[str, list] = {"rotate_key": [("backup_signature", hash_signature, False)]}
_EMERGENCY_TRANSACTION_BY_KIND = schemas.variants("emergency transaction", "kind", {
    kind: schemas.transaction_of(kind, EMERGENCY_KINDS, schemas.hash_signature, _OF_A_KIND.get(kind, ()),
                                 _MORE_OF_A_KIND.get(kind, ()), None if kind == "rescue_key" else _first_key)
    for kind in EMERGENCY_KINDS})


def EMERGENCY_TRANSACTION(value: Any, network_id: bytes) -> None:
    """A transaction that a key of an emergency signs, as it travels: that
    of section 9.5 with a signature of scheme 2 or 3. Its nesting is
    measured first."""
    if nests_beyond(value, schemas.LIMITS["transaction_nesting"]):
        raise Refused("too_deep",
                      detail=f"a transaction nested more than {schemas.LIMITS['transaction_nesting']} deep")
    _EMERGENCY_TRANSACTION_BY_KIND(value, network_id)


def sign_rescue(backup_seed: bytes, network_id: bytes, tx: Mapping[str, Any], deterministic: bool = False) -> str:
    """The text of the signature of a `rescue_key` by the backup key of a
    backup seed, in the context `kern.rescue` (section 9.33): over what a
    transaction signs, with no witness."""
    signature = keys.BackupKey(backup_seed, network_id).sign(schemas.signed_transaction(tx), "kern.rescue",
                                                             deterministic)
    return keys.hash_signature_text(2, signature)


def verify_rescue(network_id: bytes, tx: Mapping[str, Any], backup_key: bytes) -> bool:
    """Whether a backup key signed a `rescue_key`, in the context `kern.rescue`."""
    return keys.verify_backup(backup_key, schemas.signed_transaction(tx),
                              keys.hash_signature_from_text(2, tx["signature"]), "kern.rescue", network_id)


def proves_possession(network_id: bytes, tx: Mapping[str, Any]) -> bool:
    """Whether a `rotate_key` proves what it has to (section 9.38): in the
    rotation of a validator between two keys of scheme 3, the new backup
    key signs what the transaction signs, in the context `kern.possess`.
    That signature authorizes nothing, and does not spend the key. Any
    other rotation proves nothing of its backup key, and carries no such
    signature."""
    given = tx.get("backup_signature")
    if keys.scheme_of_key(tx["params"]["new_public_key"]).number != 3:
        return given is None
    return given is not None and keys.verify_backup(
        keys.backup_key_from_text(tx["params"]["new_backup_key"]), schemas.signed_transaction(tx),
        keys.hash_signature_from_text(2, given), "kern.possess", network_id)


# The flags of the witness leaf of a transaction of an emergency, by the prefix of its signature: bit 2 for a
# signature of SLH-DSA-SHAKE-192s, bit 3 for one of SLH-DSA-SHAKE-192f. As in normal operation, bit 0 says that the
# two keys of the sender are carried, and bit 1 that a second signature is, of the same parameter set as the first.
# Bit 4 says that the signature of the new backup key of a validator follows, one of SLH-DSA-SHAKE-192s, and bit 5
# that the public key of the sender, when it is carried, is one of scheme 2, of 48 bytes, and not a hybrid key.
# A leaf of normal operation sets neither bit 2 nor bit 3.
_WITNESS_SCHEMES = {"ksig2.": (2, 4), "ksig3.": (3, 8)}


def emergency_witness_leaf(network_id: bytes, tx: Mapping[str, Any]) -> bytes:
    """H("kern.witness", identifier || flags || [public key || backup key]
    || signature || [second signature] || [signature of the new backup
    key]): the witness leaf of a transaction that a key of FIPS 205 signs in
    an emergency (section 9.33). Its flags say what is present and the
    parameter set of the signatures, whose lengths follow: the leaf has one
    reading, and never the flags of a leaf of normal operation. Raises ValueError for a witness that is no witness
    of an emergency: a signature of normal operation, or a second signature
    of another scheme than the first."""
    written = tx["signature"]
    scheme, flags = _WITNESS_SCHEMES.get(written[:6] if isinstance(written, str) else "", (0, 0))
    if not scheme:
        raise ValueError("not a signature of FIPS 205 of an emergency")
    signatures = keys.hash_signature_from_text(scheme, written)
    if "second_signature" in tx:
        signatures += keys.hash_signature_from_text(scheme, tx["second_signature"])
        flags |= 2
    if "backup_signature" in tx:
        signatures += keys.hash_signature_from_text(2, tx["backup_signature"])
        flags |= 16
    carried = b""
    if "public_key" in tx:
        first, public_key = keys.key_of_text(tx["public_key"])
        carried = public_key + keys.backup_key_from_text(tx["backup_key"])
        flags |= 1 if first == keys.SCHEME else 33
    return keys.H("kern.witness", network_id, schemas.transaction_id(network_id, tx) + bytes([flags]) + carried
                  + signatures)


def emergency_witness_root(network_id: bytes, transactions: Any) -> bytes:
    """The root of the witness leaves of the transactions of a block of an
    emergency, in their order: a tree of section 4.4 of the note, as
    `witness_root` is in a block of normal operation (section 9.7)."""
    return keys.merkle_root(network_id, [emergency_witness_leaf(network_id, tx) for tx in transactions])


# ---------------------------------------------------------------------------
# Section 9.37: the vote for the exit
# ---------------------------------------------------------------------------

EXIT_VOTE = obj("exit vote", [
    ("kind", choice("exit_vote"), True),
    ("validator", address, True),
    ("crisis", CRISIS, True),
    ("exit_rules", integer(1, 2**32 - 1), True),             # the number of the rules of the exit it asks for
    ("fingerprint", HASH, True),                             # and their fingerprint
    ("signature", validator_signature, True),
])


def signed_exit_vote(vote: Mapping[str, Any]) -> bytes:
    """What the emergency key signs in a vote for the exit: every field but
    the signature, as canonical JSON, in the context `kern.exit`."""
    return _without(vote, "signature")


def exit_vote(backup_seed: bytes, network_id: bytes, validator: str, crisis: int, deterministic: bool = False) -> dict:
    """The vote of `validator` for the exit from the emergency of a crisis,
    signed by the emergency key of scheme 3 of its backup seed. It names
    the rules of the exit that this client plays, by their number and
    their fingerprint (`continuity.exit_fingerprint`)."""
    vote = {"kind": "exit_vote", "validator": validator, "crisis": crisis, "exit_rules": continuity.EXIT_RULES,
            "fingerprint": continuity.exit_fingerprint(network_id)}
    signature = keys.EmergencyKey(backup_seed, network_id, 3).sign(signed_exit_vote(vote), PURPOSES["exit vote"],
                                                                   deterministic)
    return {**vote, "signature": keys.hash_signature_text(3, signature)}


# The rules of a vote for the exit, in the order in which `exit_vote_rule` looks at them.
EXIT_VOTE_RULES = ("not_this_crisis", "after_the_exit", "no_emergency_key", "not_these_rules", "voted_already",
                   "silenced", "wrong_exit_signature")


def exit_vote_rule(network_id: bytes, state: Mapping[str, Any], record: Mapping[str, Any],
                   vote: Mapping[str, Any], level: Optional[int] = None) -> Optional[str]:
    """What a node checks of a vote for the exit on a state (section 9.37):
    the name of the first rule it breaks, or nothing. `level` is the one
    of the block that carries it: the level after the state, unless it is
    given.

    - `not_this_crisis`: an emergency has started, and the vote is of the
      crisis of the record.
    - `after_the_exit`: the network has not left that emergency.
    - `no_emergency_key`: the registry gives its validator a key of scheme
      3 at the level of the block, by its declaration in D or by a late
      one (`_key_of_its_level`).
    - `not_these_rules`: it names the rules of the exit that this client
      plays, by their number and their fingerprint.
    - `voted_already`: the record holds no vote of that validator. Nothing
      withdraws a vote for the exit.
    - `silenced`: no pair has taken its authority from that key in this
      crisis.
    - `wrong_exit_signature`: its signature verifies with that key, in the
      context `kern.exit`."""
    holder = vote["validator"]
    if not continuity.in_emergency(state) or vote["crisis"] != record["crisis"]:
        return "not_this_crisis"
    if state["regimes"][-1]["regime"] == continuity.EXIT:
        return "after_the_exit"
    key = _key_of_its_level(state, holder, state["level"] + 1 if level is None else level)
    if key is None:
        return "no_emergency_key"
    if (vote["exit_rules"], vote["fingerprint"]) != (continuity.EXIT_RULES, continuity.exit_fingerprint(network_id)):
        return "not_these_rules"
    if holder in record["exit_votes"]:
        return "voted_already"
    if is_silenced(record, holder):
        return "silenced"
    signature = keys.hash_signature_from_text(3, vote["signature"])
    if not keys.verify_emergency(3, key, signed_exit_vote(vote), signature, PURPOSES["exit vote"], network_id):
        return "wrong_exit_signature"
    return None


# ---------------------------------------------------------------------------
# Section 9.38: the declaration of a validator after the exit
# ---------------------------------------------------------------------------

EXIT_DECLARATION_RULES = ("outside_the_validators", "not_in_the_exit", "silenced", "declared_already", "no_backup_key",
                          "backup_key_spent", "known_emergency_key", "wrong_backup_signature")
EXIT_PAIR_RULES = ("outside_the_validators", "not_in_the_exit", "not_its_backup_key", "evidence_too_old",
                   "silenced_already", "wrong_backup_signature")


def _says_it_again(record: Mapping[str, Any], holder: str, written: str, emergency_key: str) -> bool:
    """Whether the one thing that a backup key, as a text, has signed is a
    declaration of the crisis of the record that stands there, and that
    names this emergency key: a block took it before the departure, and the
    first emergency block left it out."""
    signed = [line for line in record["backup_keys"].get(holder, ())
              if line["backup_key"] == written and line["role"] == SIGNED]
    return len(signed) == 1 and any(
        entry["backup_key"] == written and "signature" in entry["declaration"]
        and entry["declaration"]["crisis"] == record["crisis"]
        and entry["declaration"]["emergency_key"] == emergency_key for entry in record["declarations"].get(holder, ()))


def exit_declaration_rule(network_id: bytes, state: Mapping[str, Any], record: Mapping[str, Any],
                          declaration: Mapping[str, Any], level: int) -> Optional[str]:
    """What a node checks of a declaration made after the exit, in the
    block of `level` (section 9.38): the name of the first rule it breaks,
    or nothing.

    - `outside_the_validators`: its validator is one of `validators`.
    - `not_in_the_exit`: the last regime is an exit. Before it, a validator
      declares by a declaration of the crisis.
    - `silenced`: no pair has silenced its validator in this crisis.
    - `declared_already`: the last key that the registry holds for its
      validator, at that level or from the next one, is no emergency key:
      it declares once, in D, late, or here.
    - `no_backup_key`, `backup_key_spent`: its validator has a backup key
      at `level`, the one it had at the departure (`backup_key`), and that
      key has signed no declaration that a block took, but for one of this
      crisis that stands and names the same emergency key
      (`_says_it_again`).
    - `known_emergency_key`: its validator has not had the key it names.
    - `wrong_backup_signature`: its signature verifies with that backup
      key, in the context `kern.emergency`."""
    holder = declaration["validator"]
    entries: Sequence[Mapping[str, Any]] = state["keys"].get(holder, ())
    if holder not in _validators(state):
        return "outside_the_validators"
    if state["regimes"][-1]["regime"] != continuity.EXIT:
        return "not_in_the_exit"
    if is_silenced(record, holder):
        return "silenced"
    if entries and keys.scheme_of_key(entries[-1]["public_key"]).number == 3:
        return "declared_already"
    key = backup_key(state, record, holder, level)
    if key is None:
        return "no_backup_key"
    written = keys.backup_key_text(key)
    if _has_signed(record, holder, written) and not _says_it_again(record, holder, written,
                                                                   declaration["emergency_key"]):
        return "backup_key_spent"
    if any(entry["public_key"] == declaration["emergency_key"] for entry in entries):
        return "known_emergency_key"
    signature = keys.hash_signature_from_text(2, declaration["signature"])
    if not keys.verify_backup(key, signed_declaration(declaration), signature, PURPOSES["declaration"], network_id):
        return "wrong_backup_signature"
    return None


def exit_pair_rule(network_id: bytes, state: Mapping[str, Any], record: Mapping[str, Any],
                   pair: Mapping[str, Any], level: int) -> Optional[str]:
    """The same for a pair of declarations made after the exit by one backup
    key.

    - `outside_the_validators`, `not_in_the_exit`: as for one of them.
    - `not_its_backup_key`: `backup_key` is the backup key of their
      validator at `level`, or it signed a declaration that a block of this
      exit took, and no rotation of the exit brought it.
    - `evidence_too_old`: as for a pair of the crisis (`pair_rule`). Until
      that window has passed since the first rotation of its validator,
      whoever holds the seed it left can still make such a pair.
    - `silenced_already`: no pair has silenced that validator in this
      crisis.
    - `wrong_backup_signature`: each of the two verifies with that key, in
      the context `kern.emergency`."""
    holder, written = pair["first"]["validator"], pair["backup_key"]
    if holder not in _validators(state):
        return "outside_the_validators"
    last = state["regimes"][-1]
    if last["regime"] != continuity.EXIT:
        return "not_in_the_exit"
    current = backup_key(state, record, holder, level)
    if (current is None or keys.backup_key_text(current) != written) and not any(
            line["backup_key"] == written and line["role"] == SIGNED and line["level"] >= last["level"]
            for line in record["backup_keys"].get(holder, ())) or _brought_by_the_exit(state, holder, written):
        return "not_its_backup_key"
    if _replaced_for_a_window(state, holder, level):
        return "evidence_too_old"
    if is_silenced(record, holder):
        return "silenced_already"
    key = keys.backup_key_from_text(written)
    for declaration in (pair["first"], pair["second"]):
        signature = keys.hash_signature_from_text(2, declaration["signature"])
        if not keys.verify_backup(key, signed_declaration(declaration), signature, PURPOSES["declaration"], network_id):
            return "wrong_backup_signature"
    return None


# The objects that a block of an emergency carries beside its transactions. A withdrawal comes joined to the
# declaration that follows it, and never alone: an emergency refuses it.
IN_AN_EMERGENCY_BLOCK = schemas.variants("object of a block of an emergency", "kind", {
    "declaration": JOINED_DECLARATION, "declaration_pair": DECLARATION_PAIR, "emergency_evidence": EMERGENCY_EVIDENCE,
    "exit_vote": EXIT_VOTE, "late_declaration": EXIT_DECLARATION})


def _emergency_roots(block: dict, network_id: bytes) -> None:
    header, transactions = block["header"], block["transactions"]
    if header["txs_root"] != schemas.txs_root(network_id, transactions).hex():
        raise Refused("inconsistent", "header.txs_root", "not the root of the identifiers")
    if header["witness_root"] != emergency_witness_root(network_id, transactions).hex():
        raise Refused("inconsistent", "header.witness_root", "not the root of the witness leaves")


def _one_evidence_a_validator(block: dict, network_id: bytes) -> None:
    accused = [item["vote_a"]["validator"] if item["kind"] == "emergency_evidence" else None
               for item in block.get("emergency", ())]
    for position, holder in enumerate(accused):
        if holder is not None and holder in accused[:position]:
            raise Refused("inconsistent", f"emergency.{position}", "a second evidence against one validator")


# A block of an emergency after the first. It travels in a frame, as a block of normal operation does, and never
# alone: it has no longest text of its own.
EMERGENCY_BLOCK = obj("emergency block", [
    ("header", EMERGENCY_HEADER, True),
    ("transactions", list_of(EMERGENCY_TRANSACTION, 0, None), True),
    ("emergency", list_of(IN_AN_EMERGENCY_BLOCK, 1, None), False),
], [schemas.weighed, _emergency_roots, schemas.emergency_together, schemas.weighed_with_emergency,
    _one_evidence_a_validator])


# ---------------------------------------------------------------------------
# The schemas, and what a node does with bytes received from outside
# ---------------------------------------------------------------------------

SCHEMAS: dict[str, Check] = {
    "declaration": DECLARATION,
    "withdrawal": WITHDRAWAL,
    "declaration pair": DECLARATION_PAIR,
    "instance vote": INSTANCE_VOTE,
    "instance propose message": INSTANCE_PROPOSE,
    "instance certificate": INSTANCE_CERTIFICATE,
    "emergency evidence": EMERGENCY_EVIDENCE,
    "first emergency header": FIRST_HEADER,
    "first emergency block": FIRST_BLOCK,
    "final first emergency block": FINAL_FIRST_BLOCK,
    "emergency record": RECORD,
    "emergency header": EMERGENCY_HEADER,
    "emergency propose message": EMERGENCY_PROPOSE,
    "emergency vote": EMERGENCY_VOTE,
    "emergency certificate": EMERGENCY_CERTIFICATE,
    "emergency transaction": EMERGENCY_TRANSACTION,
    "exit vote": EXIT_VOTE,
    "exit declaration": EXIT_DECLARATION,
}
IN_A_FRAME: dict[str, Check] = {"emergency block": EMERGENCY_BLOCK}


# The longest text of each schema, in bytes (section 9.31): a calculation on the canonical JSON of its largest
# value, every member at its largest, every list and map at its bound.
LONGEST = {
    "declaration": 22_065,
    "withdrawal": 69_895,
    "declaration pair": 44_261,
    "instance vote": 47_860,
    "instance propose message": 47_857,
    "instance certificate": 48_782_548,
    "emergency evidence": 95_785,
    "first emergency header": 49_862,
    "first emergency block": 107_372_270,
    "final first emergency block": 156_154_815,
    "emergency record": 116_466_944,
    "emergency header": 48_374,
    "emergency propose message": 47_865,
    "emergency vote": 47_868,
    "emergency certificate": 48_782_556,
    "emergency transaction": 131_072,
    "exit vote": 47_840,
    "exit declaration": 21_858,
}


def check(schema: str, value: Any, network_id: bytes) -> None:
    """Raises Refused unless `value` is an object of `schema` on this network."""
    (SCHEMAS.get(schema) or IN_A_FRAME[schema])(value, network_id)


def receive(schema: str, data: bytes, network_id: bytes) -> Any:
    """The value of bytes received from outside, an object of an emergency
    that travels alone, or Refused: their length, at most the longest text
    of the schema (`LONGEST`), then their nesting, both measured before
    anything is decoded, then the canonical encoding, then the schema."""
    if len(data) > LONGEST[schema]:
        raise Refused("too_long", detail=f"{len(data)} bytes, more than the {LONGEST[schema]} of the longest {schema}")
    if json_depth(data) > schemas.LIMITS["json_nesting"]:
        raise Refused("too_deep", detail=f"a text nested more than {schemas.LIMITS['json_nesting']} deep")
    try:
        value = keys.decode_canonical(data)
    except ValueError as exc:
        raise Refused("not_canonical", detail=str(exc)) from None
    check(schema, value, network_id)
    return value
