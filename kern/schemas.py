# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.schemas
------------

The schemas of structure version 1 for what is signed and what travels
(docs/api-stability.md, sections 9.2 to 9.8): transactions, consensus
messages, certificates, headers, blocks and the frames peers exchange. And
for what is hashed outside blocks (sections 9.19 to 9.23): rollup batches,
forced inclusion requests, states of the Mini-EVM and verifier keys.

A schema says, for one kind of object, which members it has, what each one
may hold and which rules tie them together. An object is a value of
canonical JSON: this module says whether it is of its schema and, when it
is not, which rule refuses it and where. It also computes what the profile
derives from an object: what is signed, identifiers, hashes, the two roots
of a block, and the three addresses the Mini-EVM derives (note, section 8).
A block may also carry objects of an emergency, under a third root: their
forms are those of kern.emergency, which this module reads only while it
judges such a block (section 9.7).

    check(schema, value, network_id)     raises Refused unless the value is an object of the schema
    receive(schema, data, network_id)    the same for bytes received from outside, which it decodes
    SCHEMAS, LIMITS, RULES               the thirteen schemas, the seventeen limits, the twelve rules a refusal names

It reads no state. Which key is the key of an address at a level is a
question for the key registry, and whether a certificate carries two
thirds of the stake is one for the consensus: a signature is verified
here only with a key that is given.

Every table here is held by the vectors of tests/vectors/kern/schemas.json
and compared with the section as executable text, a reference that is
kept with the tests and that this module does not read. The addresses of
the Mini-EVM are held by the vectors of the note,
tests/vectors/kern/profile.json.

The node uses this module: every block, vote and transaction it receives
or keeps is one of its schemas. So do kern/rollup.py,
kern/forced_inclusion.py, kern/evm and kern/zk_claims.py, which build what
is hashed outside blocks: its schemas, its hashes, the signature of a
batch and the three addresses of the Mini-EVM. The schemas of what is kept
are in kern.state.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Mapping, Optional, Sequence

from . import keys
from .nesting import json_depth, nests_beyond

INT_MAX = 2**63 - 1
INT_MIN = -(2**63)
ROUND_MAX = 2**32 - 1

# The limits of structure version 1 (section 9.3) that bound what is signed and what travels, then those that
# bound what is hashed outside blocks. The two that bound a state are in kern.state.
LIMITS = {
    "json_nesting": 64,
    "transaction_nesting": 32,
    "frame_bytes": 16_777_216,
    "transaction_bytes": 131_072,
    "block_bytes": 8_388_608,
    "certificate_signatures": 1_024,
    "code_bytes": 65_536,
    "value_bytes": 4_096,
    "contract_fields": 256,
    "claim_bytes": 16_384,
    "recipients": 64,
    "batch_transactions": 1_024,
    "payload_bytes": 32_768,
    "evm_stack": 1_024,
    "evm_bytes": 1_048_576,
    "evm_storage": 16_384,
    "verifier_key_points": 257,
}

# The rule a refusal names, as the vectors name it.
RULES = ("not_canonical", "too_deep", "too_long", "wrong_type", "unknown_field", "missing_field",
         "out_of_range", "bad_text", "bad_address", "bad_key", "bad_signature", "inconsistent")


def _place(steps: Sequence[str]) -> str:
    """The place a path names: its steps joined by dots, from the first one
    that is not empty. The empty string is the name of a member like any
    other, and a step of the path: under `header`, its place is `header.`."""
    place = ""
    for step in steps:
        place = f"{place}.{step}" if place else step
    return place


class Refused(ValueError):
    """A value is not what its schema says: the rule that is broken, and
    where in the value, as a path of member names and positions. `steps`
    is that path, and `where` the place it names: the whole path, joined
    by `_place` as the reference joins it. The constructor takes a place
    as one step, `where`, or the path itself, `steps`, when a step may be
    empty."""

    def __init__(self, rule: str, where: str = "", detail: str = "",
                 steps: Optional[tuple[str, ...]] = None) -> None:
        assert rule in RULES, rule
        self.steps: tuple[str, ...] = ((where,) if where else ()) if steps is None else steps
        self.rule, self.where, self.detail = rule, _place(self.steps), detail
        super().__init__(f"{rule} at {self.where or 'the value itself'}" + (f": {detail}" if detail else ""))

    def under(self, step: object) -> "Refused":
        """The same refusal, seen from the object or the list that holds the value."""
        return Refused(self.rule, detail=self.detail, steps=(str(step), *self.steps))


# ---------------------------------------------------------------------------
# Types. A type checks a value and raises Refused; the path is added by
# whatever holds the value, and only when a value is refused.
# ---------------------------------------------------------------------------

Check = Callable[[Any, bytes], None]                # (value, network identifier)


def _text(value: Any) -> str:
    if not isinstance(value, str):
        raise Refused("wrong_type", detail="a string")
    return value


def integer(low: int, high: int) -> Check:
    def check(value: Any, network_id: bytes) -> None:
        if isinstance(value, bool) or not isinstance(value, int):
            raise Refused("wrong_type", detail="an integer")
        if not low <= value <= high:
            raise Refused("out_of_range", detail=f"{low} to {high}")
    return check


def boolean(value: Any, network_id: bytes) -> None:
    if not isinstance(value, bool):
        raise Refused("wrong_type", detail="true or false")


def choice(*values: str) -> Check:
    def check(value: Any, network_id: bytes) -> None:
        if _text(value) not in values:
            raise Refused("bad_text", detail="one of " + ", ".join(values))
    return check


def text(low: int, high: int, pattern: str) -> Check:
    """A string over an alphabet, with a length in characters."""
    matches = re.compile(pattern).fullmatch

    def check(value: Any, network_id: bytes) -> None:
        if not low <= len(_text(value)) <= high or not matches(value):
            raise Refused("bad_text", detail=f"{low} to {high} characters of {pattern}")
    return check


def free_text(low: int, high: int) -> Check:
    """Any string, with a length in bytes of UTF-8."""
    def check(value: Any, network_id: bytes) -> None:
        try:
            size = len(_text(value).encode("utf-8"))
        except UnicodeEncodeError:
            raise Refused("bad_text", detail="a string that is not valid Unicode") from None
        if not low <= size <= high:
            raise Refused("bad_text", detail=f"{low} to {high} bytes of UTF-8")
    return check


_HEXADECIMAL = re.compile(r"[0-9a-f]*").fullmatch
_DECIMAL = re.compile(r"0|[1-9][0-9]*").fullmatch


def hex_bytes(low: int, high: int, step: int = 1) -> Check:
    """Bytes written in hexadecimal, in lower case, with no prefix: two
    characters for each byte (section 9.2). The bounds count bytes, and
    `step` is 32 where the bytes grow by words of the Mini-EVM. The length
    of a text is read before its characters, so that no text beyond the
    bound is ever read as hexadecimal."""
    def check(value: Any, network_id: bytes) -> None:
        written = _text(value)
        size, odd = divmod(len(written), 2)
        if odd or not low <= size <= high or size % step or not _HEXADECIMAL(written):
            raise Refused("bad_text", detail=f"{low} to {high} bytes in lower-case hexadecimal, by {step}")
    return check


def decimal(high: int) -> Check:
    """A whole number from 0 to `high`, written in decimal, without a sign
    and without a zero in front: one number has one text (section 9.2).
    Its length is read before its digits, so that no text longer than
    `high` is ever read as a number."""
    digits = len(str(high))

    def check(value: Any, network_id: bytes) -> None:
        written = _text(value)
        if len(written) > digits or not _DECIMAL(written) or int(written) > high:
            raise Refused("bad_text", detail=f"1 to {digits} digits, without a zero in front: 0 to {high}")
    return check


def address(value: Any, network_id: bytes) -> None:
    written = _text(value)                           # a refusal of its own, not a ValueError to translate
    try:
        keys.hash_from_address(network_id, written)
    except ValueError as exc:
        raise Refused("bad_address", detail=str(exc)) from None


def _of_the_table(rule: str, scheme_of: Callable[[str], keys.Scheme], read: Callable[[keys.Scheme, str], bytes],
                  families: Sequence[str]) -> Check:
    """The one text form of a key or of a signature, by the table of the
    schemes of the profile (kern.keys.SCHEMES): the prefix names a scheme
    of one of `families`, and that scheme reads the text."""
    def check(value: Any, network_id: bytes) -> None:
        written = _text(value)                       # a refusal of its own, not a ValueError to translate
        try:
            scheme = scheme_of(written)
            if scheme.family not in families:
                raise ValueError(f"a text of scheme {scheme.number}, which has no place here")
            read(scheme, written)
        except ValueError as exc:
            raise Refused(rule, detail=str(exc)) from None
    return check


# A key and a signature of the scheme of every day: those of what normal operation signs and carries.
key = _of_the_table("bad_key", keys.scheme_of_key, lambda scheme, text: scheme.key_from_text(text), (keys.EVERYDAY,))
# A public key of any scheme: what the key registry holds (section 9.14).
scheme_key = _of_the_table("bad_key", keys.scheme_of_key, lambda scheme, text: scheme.key_from_text(text),
                           (keys.EVERYDAY, keys.HASH))
signature = _of_the_table("bad_signature", keys.scheme_of_signature,
                          lambda scheme, text: scheme.signature_from_text(text), (keys.EVERYDAY,))
# A key and a signature of a scheme built on hash functions alone, 2 or 3: those that an emergency signs with
# (section 9.33).
hash_key = _of_the_table("bad_key", keys.scheme_of_key, lambda scheme, text: scheme.key_from_text(text), (keys.HASH,))
hash_signature = _of_the_table("bad_signature", keys.scheme_of_signature,
                               lambda scheme, text: scheme.signature_from_text(text), (keys.HASH,))


def backup_key(value: Any, network_id: bytes) -> None:
    """The text form of a backup key. The rule it breaks is the one a public
    key breaks: a text that is not the form of the key that stands there."""
    written = _text(value)                           # a refusal of its own, not a ValueError to translate
    try:
        keys.backup_key_from_text(written)
    except ValueError as exc:
        raise Refused("bad_key", detail=str(exc)) from None


def list_of(item: Check, low: int, high: Optional[int]) -> Check:
    def check(value: Any, network_id: bytes) -> None:
        if not isinstance(value, list):
            raise Refused("wrong_type", detail="an array")
        if len(value) < low or (high is not None and len(value) > high):
            raise Refused("out_of_range", detail=f"{low} to {high} items")
        for position, element in enumerate(value):
            try:
                item(element, network_id)
            except Refused as refusal:
                raise refusal.under(position) from None
    check.item = item                               # type: ignore[attr-defined]
    return check


def map_of(name: Check, item: Check, low: int, high: Optional[int]) -> Check:
    def check(value: Any, network_id: bytes) -> None:
        if not isinstance(value, dict):
            raise Refused("wrong_type", detail="an object")
        if len(value) < low or (high is not None and len(value) > high):
            raise Refused("out_of_range", detail=f"{low} to {high} entries")
        for member, element in value.items():
            try:
                name(member, network_id)
                item(element, network_id)
            except Refused as refusal:
                raise refusal.under(member) from None
    check.item = item                               # type: ignore[attr-defined]
    return check


_VALUE_INT = integer(INT_MIN, INT_MAX)
_VALUE_TEXT = free_text(0, LIMITS["value_bytes"])


def value(value: Any, network_id: bytes) -> None:
    """What a contract holds in a field or takes as a parameter."""
    if isinstance(value, bool):
        return
    if isinstance(value, int):
        _VALUE_INT(value, network_id)
    elif isinstance(value, str):
        _VALUE_TEXT(value, network_id)
    else:
        raise Refused("wrong_type", detail="an integer, a boolean or a string")


def claim(value: Any, network_id: bytes) -> None:
    """What an attestation states: an object the protocol does not read."""
    if not isinstance(value, dict):
        raise Refused("wrong_type", detail="an object")
    try:
        size = len(keys.canonical_json(value))
    except ValueError as exc:
        raise Refused("wrong_type", detail=str(exc)) from None
    if size > LIMITS["claim_bytes"]:
        raise Refused("too_long", detail=f"a claim of {size} bytes")


Rule = Callable[[dict, bytes], None]
Field = tuple[str, Check, bool]                     # name, type, required


def obj(name: str, fields: Sequence[Field], rules: Sequence[Rule] = ()) -> Check:
    """An object with fixed fields: a member that is not a field is
    refused, and so is a required field that is absent."""
    known = frozenset(field for field, _, _ in fields)

    def check(value: Any, network_id: bytes) -> None:
        if not isinstance(value, dict):
            raise Refused("wrong_type", detail="an object")
        for member in value:
            if member not in known:
                raise Refused("unknown_field", detail=f"not a field of {name}", steps=(str(member),))
        for field, type_, required in fields:
            if field in value:
                try:
                    type_(value[field], network_id)
                except Refused as refusal:
                    raise refusal.under(field) from None
            elif required:
                raise Refused("missing_field", field, f"required in {name}")
        for rule in rules:
            rule(value, network_id)
    check.fields = tuple(fields)                    # type: ignore[attr-defined]
    check.name = name                               # type: ignore[attr-defined]
    return check


def variants(name: str, by: str, each: Mapping[str, Check]) -> Check:
    """An object whose fields depend on one of them."""
    def check(value: Any, network_id: bytes) -> None:
        if not isinstance(value, dict):
            raise Refused("wrong_type", detail="an object")
        if by not in value:
            raise Refused("missing_field", by, f"required in {name}")
        try:
            chosen = each.get(_text(value[by]))
        except Refused as refusal:
            raise refusal.under(by) from None
        if chosen is None:
            raise Refused("bad_text", by, "one of " + ", ".join(each))
        chosen(value, network_id)
    check.variants = dict(each)                     # type: ignore[attr-defined]
    return check


# ---------------------------------------------------------------------------
# The types of section 9.2
# ---------------------------------------------------------------------------

LEVEL = NONCE = AMOUNT = GAS = TIME = integer(0, INT_MAX)
ROUND = integer(0, ROUND_MAX)
POSITIVE = integer(1, INT_MAX)
HASH = text(96, 96, r"[0-9a-f]{96}")
DRAW_SALT_BYTES = 16                                 # what the proposer of a block draws for it
DRAW_SALT = text(2 * DRAW_SALT_BYTES, 2 * DRAW_SALT_BYTES, r"[0-9a-f]{32}")
NETWORK = text(64, 64, r"[0-9a-f]{64}")
CHAIN = text(1, 64, r"[a-z][a-z0-9-]*")
NAME = text(1, 64, r"[A-Za-z_][A-Za-z0-9_]*")
SCHEMA_NAME = text(1, 128, r"[A-Za-z0-9._-]+")
SUBJECT = text(1, 256, r"[\x20-\x7e]+")
CODE = free_text(1, LIMITS["code_bytes"])
MEMO = free_text(1, 256)
FIELDS = map_of(NAME, value, 0, LIMITS["contract_fields"])

# The types of chapter 3, and `period`. A `rollup` names a rollup as a `chain` names a network: the same form, and
# nothing compares one with the other. A `word` is a word of the Mini-EVM, and a `field element` a coordinate of a
# point of the curve BN254, below the prime of its base field; `bytes` are the texts of `hex_bytes`.
ROLLUP = text(1, 64, r"[a-z][a-z0-9-]*")
BN254_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583
WORD = decimal(2**256 - 1)
FIELD_ELEMENT = decimal(BN254_P - 1)
MACHINE_ADDRESS = decimal(2**160 - 1)                # an address inside the Mini-EVM, written like a word
PERIOD = integer(1, ROUND_MAX)                       # a number of blocks

# ---------------------------------------------------------------------------
# Section 9.6: consensus messages and certificates
# ---------------------------------------------------------------------------

PURPOSES = {"propose": "kern.propose", "preendorse": "kern.preendorse", "endorse": "kern.endorse"}


def _valid_round_below_round(message: dict, network_id: bytes) -> None:
    if "valid_round" in message and message["valid_round"] >= message["round"]:
        raise Refused("inconsistent", "valid_round", "not lower than the round")


def _no_valid_round_to_endorse(message: dict, network_id: bytes) -> None:
    if message["kind"] == "endorse" and "valid_round" in message:
        raise Refused("inconsistent", "valid_round", "an endorsement has none")


VOTE = obj("vote", [
    ("kind", choice("preendorse", "endorse"), True),
    ("level", LEVEL, True),
    ("round", ROUND, True),
    ("block_hash", HASH, True),
    ("validator", address, True),
    ("valid_round", ROUND, False),
    ("signature", signature, True),
], [_no_valid_round_to_endorse, _valid_round_below_round])
PROPOSE = obj("propose message", [
    ("kind", choice("propose"), True),
    ("level", LEVEL, True),
    ("round", ROUND, True),
    ("block_hash", HASH, True),
    ("validator", address, True),
    ("valid_round", ROUND, False),
    ("signature", signature, True),
], [_valid_round_below_round])
CERTIFICATE = obj("certificate", [
    ("kind", choice("preendorse", "endorse"), True),
    ("level", LEVEL, True),
    ("round", ROUND, True),
    ("block_hash", HASH, True),
    ("valid_round", ROUND, False),
    ("signatures", map_of(address, signature, 1, LIMITS["certificate_signatures"]), True),
], [_no_valid_round_to_endorse, _valid_round_below_round])


def signed_message(message: Mapping[str, Any]) -> bytes:
    """What a validator signs in a vote or a proposal: every field but the
    signature, as canonical JSON, in the context of its kind."""
    return keys.canonical_json({name: item for name, item in message.items() if name != "signature"})


def vote_of(certificate: Mapping[str, Any], validator: str) -> dict:
    """The vote that the signature under `validator` in a certificate is
    the signature of: the fields the votes share, `valid_round` among them
    when the certificate has one, and that address."""
    return {**{name: item for name, item in certificate.items() if name != "signatures"},
            "validator": validator, "signature": certificate["signatures"][validator]}


# ---------------------------------------------------------------------------
# Section 9.5: transactions
# ---------------------------------------------------------------------------

WITNESS_FIELDS = ("signature", "public_key", "backup_key", "second_signature", "backup_signature")
PPM = integer(0, 1_000_000)


def _a_parameter(parameters: dict, network_id: bytes) -> None:
    if not parameters:
        raise Refused("inconsistent", detail="no parameter")


def _a_change(payload: dict, network_id: bytes) -> None:
    if "params" not in payload and "swap" not in payload:
        raise Refused("inconsistent", detail="neither params nor swap")


def _to_with_swap(payload: dict, network_id: bytes) -> None:
    if ("swap" in payload) != ("to" in payload):
        raise Refused("inconsistent", detail="swap and to go together")


def _total_in_range(payload: dict, network_id: bytes) -> None:
    if sum(recipient["amount"] for recipient in payload["recipients"]) > INT_MAX:
        raise Refused("out_of_range", "recipients", "the amounts add up beyond 2^63 - 1")


PARAMETERS = obj("parameters", [
    ("i_min_ppm", PPM, False),
    ("i_max_ppm", PPM, False),
    ("target_staking_ratio_ppm", PPM, False),
    ("target_block_time_ms", integer(1, 3_600_000), False),
    ("treasury_share_ppm", PPM, False),
    ("fee_floor_enabled", boolean, False),
    ("fee_floor_base", integer(0, 10**12), False),
    ("fee_floor_per_byte", integer(0, 10**9), False),
    ("max_block_bytes", integer(LIMITS["transaction_bytes"], LIMITS["block_bytes"]), False),
], [_a_parameter])
PROTOCOL_PAYLOAD = obj("protocol payload", [
    ("params", PARAMETERS, False),
    ("swap", choice("state_root_function"), False),
    ("to", choice("json", "trie"), False),
], [_a_change, _to_with_swap])
RECIPIENT = obj("recipient", [("address", address, True), ("amount", POSITIVE, True)])
TREASURY_PAYLOAD = obj("treasury payload", [
    ("recipients", list_of(RECIPIENT, 1, LIMITS["recipients"]), True),
    ("memo", MEMO, False),
], [_total_in_range])
_TRACK = choice("protocol", "treasury")
PROPOSAL = variants("proposal", "track", {
    "protocol": obj("proposal", [("track", _TRACK, True), ("payload", PROTOCOL_PAYLOAD, True),
                                 ("salt", integer(0, INT_MAX), True)]),
    "treasury": obj("proposal", [("track", _TRACK, True), ("payload", TREASURY_PAYLOAD, True),
                                 ("salt", integer(0, INT_MAX), True)]),
})

# For each kind, the fields it has besides the common ones.
KINDS: dict[str, list[tuple[str, Check]]] = {
    "transfer": [("recipient", address), ("amount", AMOUNT)],
    "originate": [("code", CODE), ("initial_storage", FIELDS)],
    "call": [("recipient", address), ("amount", AMOUNT), ("entry", NAME), ("params", FIELDS)],
    "governance_propose": [("params", PROPOSAL)],
    "governance_vote": [("params", obj("governance_vote", [
        ("track", _TRACK, True), ("proposal_id", HASH, True), ("vote", choice("yes", "no", "abstain"), True)]))],
    "release_payment": [("params", obj("release_payment", [("proposal_id", HASH, True)]))],
    "cancel_payment": [("params", obj("cancel_payment", [("proposal_id", HASH, True)]))],
    "slash_equivocation": [("params", obj("slash_equivocation", [
        ("proposal_id", HASH, True), ("equivocator", address, True)]))],
    "slash_consensus_equivocation": [("params", obj("slash_consensus_equivocation", [
        ("msg_a", VOTE, True), ("msg_b", VOTE, True)]))],
    "delegate_stake": [("amount", POSITIVE), ("params", obj("delegate_stake", [("validator", address, True)]))],
    "undelegate_stake": [],
    "attest": [("amount", AMOUNT), ("params", obj("attest", [
        ("schema_id", SCHEMA_NAME, True), ("subject", SUBJECT, True), ("claim", claim, True)]))],
    "revoke_attestation": [("params", obj("revoke_attestation", [("attestation_id", HASH, True)]))],
    "slash_attestation_equivocation": [("params", obj("slash_attestation_equivocation", [
        ("attestation_id_1", HASH, True), ("attestation_id_2", HASH, True)]))],
    "rotate_key": [("params", obj("rotate_key", [
        ("new_public_key", key, True), ("new_backup_key", backup_key, True)]))],
}


def _transaction_size(tx: dict, network_id: bytes) -> None:
    size = len(keys.canonical_json(tx))
    if size > LIMITS["transaction_bytes"]:
        raise Refused("too_long", detail=f"a transaction of {size} bytes")


def _both_keys_or_neither(tx: dict, network_id: bytes) -> None:
    """A first transaction carries the two keys whose hash is its sender;
    any other one carries none. One key without the other is neither."""
    if ("public_key" in tx) != ("backup_key" in tx):
        raise Refused("inconsistent", detail="public_key and backup_key go together")


def transaction_of(kind: str, kinds: Mapping[str, Sequence[tuple[str, Check]]], signed: Check,
                   rules: Sequence[Rule] = (), more: Sequence[Field] = (), first: Optional[Check] = None) -> Check:
    """The form of a transaction of a kind: the common fields, those that
    `kinds` gives to it, and its signatures, each of the form `signed`,
    then the fields of its witness that `more` adds. The public key that a
    first transaction carries has the form `first`, a hybrid key unless one
    is given."""
    fields: list[Field] = [
        ("kind", choice(*kinds), True),
        ("sender", address, True),
        ("nonce", NONCE, True),
        ("fee", AMOUNT, True),
        ("gas_limit", GAS, True),
        ("chain_id", CHAIN, True),
    ]
    fields += [(name, type_, True) for name, type_ in kinds[kind]]
    fields += [("signature", signed, True), ("public_key", first or key, False), ("backup_key", backup_key, False)]
    if kind == "rotate_key":
        fields.append(("second_signature", signed, True))
    fields += more
    return obj("transaction", fields, [_transaction_size, _both_keys_or_neither, *rules])


_TRANSACTION_BY_KIND = variants("transaction", "kind",
                                {kind: transaction_of(kind, KINDS, signature) for kind in KINDS})


def TRANSACTION(value: Any, network_id: bytes) -> None:
    """A transaction as it travels: what its sender signs, and its witness.
    Its nesting is measured first, so that nothing deeper than the bound is
    ever walked."""
    if nests_beyond(value, LIMITS["transaction_nesting"]):
        raise Refused("too_deep", detail=f"a transaction nested more than {LIMITS['transaction_nesting']} deep")
    _TRANSACTION_BY_KIND(value, network_id)


TRANSACTION.variants = _TRANSACTION_BY_KIND.variants      # type: ignore[attr-defined]


def signed_transaction(tx: Mapping[str, Any]) -> bytes:
    """What the sender signs, and what the identifier is the hash of: the
    transaction without its witness, as canonical JSON."""
    return keys.canonical_json({name: item for name, item in tx.items() if name not in WITNESS_FIELDS})


def transaction_id(network_id: bytes, tx: Mapping[str, Any]) -> bytes:
    return keys.H("kern.tx", network_id, signed_transaction(tx))


def transaction_size(tx: Mapping[str, Any]) -> int:
    """The bytes of its canonical encoding, witness included: what the fee
    floor and the size of a block count."""
    return len(keys.canonical_json(tx))


def witness_leaf(network_id: bytes, tx: Mapping[str, Any]) -> bytes:
    """H("kern.witness", identifier || flags || [public key || backup key]
    || signature || [second signature]). Bit 0 of the flags says that the
    two keys are carried, bit 1 that a second signature is."""
    carried = b""
    if "public_key" in tx:
        carried = keys.public_key_from_text(tx["public_key"]) + keys.backup_key_from_text(tx["backup_key"])
    second = keys.signature_from_text(tx["second_signature"]) if "second_signature" in tx else b""
    flags = (1 if carried else 0) | (2 if second else 0)
    return keys.H("kern.witness", network_id, transaction_id(network_id, tx) + bytes([flags]) + carried
                  + keys.signature_from_text(tx["signature"]) + second)


def proposal_id(network_id: bytes, tx: Mapping[str, Any]) -> bytes:
    """The identifier of the proposal a `governance_propose` submits."""
    return keys.H("kern.gov.id", network_id, keys.canonical_json(
        {"submitter": tx["sender"], "payload": tx["params"]["payload"], "salt": tx["params"]["salt"]}))


def attestation_id(network_id: bytes, tx: Mapping[str, Any]) -> bytes:
    """The identifier of the attestation an `attest` records."""
    return keys.H("kern.attestation.id", network_id, keys.canonical_json(
        {"issuer": tx["sender"], "schema_id": tx["params"]["schema_id"], "subject": tx["params"]["subject"],
         "claim": tx["params"]["claim"], "attest_nonce": tx["nonce"]}))


# ---------------------------------------------------------------------------
# Section 9.7: headers and blocks
# ---------------------------------------------------------------------------

HEADER = obj("header", [
    ("version", integer(1, 1), True),
    ("level", LEVEL, True),
    ("payload_round", ROUND, True),
    ("timestamp", TIME, True),
    ("parent_hash", HASH, True),
    ("state_root", HASH, True),
    ("txs_root", HASH, True),
    ("witness_root", HASH, True),
    ("draw_salt", DRAW_SALT, True),
    ("proposer", address, True),
    ("emergency_root", HASH, False),
    ("signature", signature, True),
])


def signed_header(header: Mapping[str, Any]) -> bytes:
    """What the proposer signs, and what the hash of the block is the hash
    of: the header without its signature, as canonical JSON."""
    return keys.canonical_json({name: item for name, item in header.items() if name != "signature"})


def block_hash(network_id: bytes, header: Mapping[str, Any]) -> bytes:
    return keys.H("kern.block", network_id, signed_header(header))


def txs_root(network_id: bytes, transactions: Sequence[Mapping[str, Any]]) -> bytes:
    return keys.merkle_root(network_id, [transaction_id(network_id, tx) for tx in transactions])


def witness_root(network_id: bytes, transactions: Sequence[Mapping[str, Any]]) -> bytes:
    return keys.merkle_root(network_id, [witness_leaf(network_id, tx) for tx in transactions])


def weighed(block: dict, network_id: bytes) -> None:
    size = sum(transaction_size(tx) for tx in block["transactions"])
    if size > LIMITS["block_bytes"]:
        raise Refused("too_long", "transactions", f"transactions of {size} bytes")


def _roots(block: dict, network_id: bytes) -> None:
    if block["header"]["txs_root"] != txs_root(network_id, block["transactions"]).hex():
        raise Refused("inconsistent", "header.txs_root", "not the root of the identifiers")
    if block["header"]["witness_root"] != witness_root(network_id, block["transactions"]).hex():
        raise Refused("inconsistent", "header.witness_root", "not the root of the witness leaves")


def _object_of_an_emergency(value: Any, network_id: bytes) -> None:
    """A declaration, a withdrawal or a pair of declarations of one backup
    key (sections 9.25 and 9.26): the objects of an emergency that a block
    carries, each judged by its own form."""
    from . import emergency                     # built on the types of this module, it is read once both are
    emergency.IN_A_BLOCK(value, network_id)


def emergency_root(network_id: bytes, objects: Sequence[Mapping[str, Any]]) -> bytes:
    """The root of the objects of an emergency a block carries: a tree of
    section 4.4 of the note over the canonical JSON of each, in their order."""
    return keys.merkle_root(network_id, [keys.canonical_json(item) for item in objects])


def emergency_together(block: dict, network_id: bytes) -> None:
    if ("emergency" in block) != ("emergency_root" in block["header"]):
        raise Refused("inconsistent", "header.emergency_root", "with the objects of an emergency, and only then")
    if "emergency" in block and block["header"]["emergency_root"] != emergency_root(network_id,
                                                                                   block["emergency"]).hex():
        raise Refused("inconsistent", "header.emergency_root", "not the root of the objects of an emergency")


def weighed_with_emergency(block: dict, network_id: bytes) -> None:
    if "emergency" in block:
        size = sum(transaction_size(tx) for tx in block["transactions"])
        size += sum(len(keys.canonical_json(item)) for item in block["emergency"])
        if size > LIMITS["block_bytes"]:
            raise Refused("too_long", "emergency", f"transactions and objects of an emergency of {size} bytes")


BLOCK = obj("block", [("header", HEADER, True), ("transactions", list_of(TRANSACTION, 0, None), True),
                      ("emergency", list_of(_object_of_an_emergency, 1, None), False)],
            [weighed, _roots, emergency_together, weighed_with_emergency])


def _certificate_of(pair: dict, network_id: bytes) -> None:
    header, certificate = pair["block"]["header"], pair["certificate"]
    if certificate["kind"] != "endorse":
        raise Refused("inconsistent", "certificate", "not a certificate of endorsements")
    if certificate["level"] != header["level"]:
        raise Refused("inconsistent", "certificate", "not the level of the block")
    if certificate["block_hash"] != block_hash(network_id, header).hex():
        raise Refused("inconsistent", "certificate", "not the hash of the block")
    if certificate["round"] < header["payload_round"]:
        raise Refused("inconsistent", "certificate", "a round before the payload round")


FINAL_BLOCK = obj("final block", [("block", BLOCK, True), ("certificate", CERTIFICATE, True)], [_certificate_of])

# ---------------------------------------------------------------------------
# Section 9.8: frames
# ---------------------------------------------------------------------------


def _proposal_names_block(frame: dict, network_id: bytes) -> None:
    header, message = frame["block"]["header"], frame["proposal"]
    if message["level"] != header["level"]:
        raise Refused("inconsistent", "proposal.level", "not the level of the block")
    if message["block_hash"] != block_hash(network_id, header).hex():
        raise Refused("inconsistent", "proposal.block_hash", "not the hash of the block")


def _proof_with_valid_round(frame: dict, network_id: bytes) -> None:
    if ("valid_round" in frame["proposal"]) != ("proof" in frame):
        raise Refused("inconsistent", detail="valid_round and proof go together")


def _new_payload(frame: dict, network_id: bytes) -> None:
    message = frame["proposal"]
    if "valid_round" not in message and frame["block"]["header"]["payload_round"] != message["round"]:
        raise Refused("inconsistent", "proposal.round", "a new payload is proposed at its payload round")


def _payload_proposed_again(frame: dict, network_id: bytes) -> None:
    message = frame["proposal"]
    if "valid_round" not in message:
        return
    if frame["block"]["header"]["payload_round"] > message["valid_round"]:
        raise Refused("inconsistent", "proposal.valid_round", "a valid round before the payload round")
    proof = frame["proof"]
    if (proof["kind"], proof["level"], proof["round"], proof["block_hash"]) != (
            "preendorse", message["level"], message["valid_round"], message["block_hash"]):
        raise Refused("inconsistent", "proof", "not the certificate of pre-endorsements of the valid round")


def _levels_follow(frame: dict, network_id: bytes) -> None:
    levels = [pair["block"]["header"]["level"] for pair in frame["blocks"]]
    if any(after != before + 1 for before, after in zip(levels, levels[1:])):
        raise Refused("inconsistent", "blocks", "levels that do not follow one another")


def _range(frame: dict, network_id: bytes) -> None:
    if frame["to"] < frame["from"]:
        raise Refused("inconsistent", "to", "lower than from")


FRAME_KINDS = ("hello", "proposal", "consensus", "block", "transaction", "get_blocks", "blocks")
_KIND: Field = ("kind", choice(*FRAME_KINDS), True)
_FRAME_BY_KIND = variants("frame", "kind", {
    "hello": obj("hello", [_KIND, ("network_id", NETWORK, True), ("level", LEVEL, True)]),
    "proposal": obj("proposal", [_KIND, ("block", BLOCK, True), ("proposal", PROPOSE, True),
                                 ("proof", CERTIFICATE, False)],
                    [_proposal_names_block, _proof_with_valid_round, _new_payload, _payload_proposed_again]),
    "consensus": obj("consensus", [_KIND, ("msg", VOTE, True)]),
    "block": obj("block", [_KIND, ("block", BLOCK, True), ("certificate", CERTIFICATE, True)], [_certificate_of]),
    "transaction": obj("transaction", [_KIND, ("tx", TRANSACTION, True)]),
    "get_blocks": obj("get_blocks", [_KIND, ("from", POSITIVE, True), ("to", POSITIVE, True)], [_range]),
    "blocks": obj("blocks", [_KIND, ("blocks", list_of(FINAL_BLOCK, 0, None), True)], [_levels_follow]),
})


def FRAME(value: Any, network_id: bytes) -> None:
    """A frame between peers. Its size is that of its canonical encoding,
    checked before anything else is."""
    if isinstance(value, dict):
        try:
            size = len(keys.canonical_json(value))
        except ValueError as exc:
            raise Refused("wrong_type", detail=str(exc)) from None
        if size > LIMITS["frame_bytes"]:
            raise Refused("too_long", detail=f"a frame of {size} bytes")
    _FRAME_BY_KIND(value, network_id)


FRAME.variants = _FRAME_BY_KIND.variants                  # type: ignore[attr-defined]


def ANY_JSON(value: Any, network_id: bytes) -> None:
    try:
        keys.canonical_json(value)
    except ValueError as exc:
        raise Refused("wrong_type", detail=str(exc)) from None


# ---------------------------------------------------------------------------
# Sections 9.19 to 9.23: what is hashed outside blocks. Four objects the note
# gives a hash domain and field names (its section 4.1), which are neither in
# a block nor in the state: their forms and their hashes, and nothing of what
# a rollup does with them. No rule here reads a state, and no member is
# optional (section 9.19).
# ---------------------------------------------------------------------------

BATCH = obj("rollup batch", [
    ("rollup_id", ROLLUP, True),
    ("batch_index", integer(0, INT_MAX), True),
    ("parent_state_root", HASH, True),
    ("state_root", HASH, True),
    ("tx_hashes", list_of(HASH, 0, LIMITS["batch_transactions"]), True),
    ("tx_data_hash", HASH, True),
    ("timestamp", TIME, True),
    ("sequencer", address, True),
    ("signature", signature, True),
])


def signed_batch(batch: Mapping[str, Any]) -> bytes:
    """What the sequencer signs, in the context `kern.batch`, and what the
    hash of a batch is the hash of: the batch without its signature, as
    canonical JSON (section 9.20)."""
    return keys.canonical_json({name: item for name, item in batch.items() if name != "signature"})


def batch_hash(network_id: bytes, batch: Mapping[str, Any]) -> bytes:
    return keys.H("kern.batch", network_id, signed_batch(batch))


def program_hash(network_id: bytes, program: bytes) -> bytes:
    """H("kern.rollup.program", ...) of the program a batch executed, the
    bytes that are run: what `tx_data_hash` holds (section 9.20; note,
    section 4.1). The program is not in the batch."""
    return keys.H("kern.rollup.program", network_id, program)


def _deadline_is_a_level(request: dict, network_id: bytes) -> None:
    """The level of the deadline, `posted_at_l1_level` plus `deadline_blocks`, is at most 2^63 - 1 (section 9.21)."""
    if request["posted_at_l1_level"] + request["deadline_blocks"] > INT_MAX:
        raise Refused("inconsistent", "deadline_blocks", "a deadline beyond the last level")


REQUEST = obj("inclusion request", [
    ("rollup_id", ROLLUP, True),
    ("sender", address, True),
    ("l2_tx_payload", hex_bytes(1, LIMITS["payload_bytes"]), True),
    ("posted_at_l1_level", LEVEL, True),
    ("posted_at_l1_timestamp", TIME, True),
    ("deadline_blocks", PERIOD, True),
], [_deadline_is_a_level])


def request_hash(network_id: bytes, request: Mapping[str, Any]) -> bytes:
    """H("kern.mailbox", ...) of the canonical JSON of a request (section 9.21)."""
    return keys.H("kern.mailbox", network_id, keys.canonical_json(request))


EVM_CONTEXT = obj("Mini-EVM context", [
    ("address", MACHINE_ADDRESS, True),
    ("caller", MACHINE_ADDRESS, True),
    ("value", WORD, True),
    ("calldata", hex_bytes(0, LIMITS["evm_bytes"]), True),
    ("block_number", LEVEL, True),
    ("block_timestamp", TIME, True),
])


def _reverted_is_halted(state: dict, network_id: bytes) -> None:
    """A state that is `reverted` is `halted` (section 9.22)."""
    if state["reverted"] and not state["halted"]:
        raise Refused("inconsistent", "reverted", "reverted and not halted")


def _output_once_halted(state: dict, network_id: bytes) -> None:
    """`output` is empty unless the state is `halted` (section 9.22)."""
    if state["output"] and not state["halted"]:
        raise Refused("inconsistent", "output", "an output before the state is halted")


def _no_zero_slot(state: dict, network_id: bytes) -> None:
    """No slot of `storage` holds "0": one storage has one text (section 9.22)."""
    for slot, held in state["storage"].items():
        if held == "0":
            raise Refused("inconsistent", f"storage.{slot}", "a slot that holds 0")


EVM_STATE = obj("Mini-EVM state", [
    ("pc", integer(0, INT_MAX), True),
    ("stack", list_of(WORD, 0, LIMITS["evm_stack"]), True),
    ("memory", hex_bytes(0, LIMITS["evm_bytes"], 32), True),
    ("gas", GAS, True),
    ("halted", boolean, True),
    ("output", hex_bytes(0, LIMITS["evm_bytes"]), True),
    ("reverted", boolean, True),
    ("storage", map_of(WORD, WORD, 0, LIMITS["evm_storage"]), True),
    ("context", EVM_CONTEXT, True),
], [_reverted_is_halted, _output_once_halted, _no_zero_slot])


def evm_state_hash(network_id: bytes, state: Mapping[str, Any]) -> bytes:
    """H("kern.evm", ...) of the canonical JSON of a state of the Mini-EVM (section 9.22)."""
    return keys.H("kern.evm", network_id, keys.canonical_json(state))


_POINT = list_of(FIELD_ELEMENT, 2, 2)                # a point of the first group: its two coordinates
_POINT_2 = list_of(_POINT, 2, 2)                     # a point of the second group: two pairs of them

VERIFIER_KEY = obj("verifier key", [
    ("alpha1", _POINT, True),
    ("beta2", _POINT_2, True),
    ("gamma2", _POINT_2, True),
    ("delta2", _POINT_2, True),
    ("ic", list_of(_POINT, 1, LIMITS["verifier_key_points"]), True),
])


def verifier_key_id(network_id: bytes, verifier_key: Mapping[str, Any]) -> bytes:
    """The identifier of a verifier key: H("kern.zk_claims.vk", ...) of its
    canonical JSON (section 9.23). Whether its points are on the curve is
    checked where a proof is verified: neither the schema nor this
    identifier asks."""
    return keys.H("kern.zk_claims.vk", network_id, keys.canonical_json(verifier_key))


SCHEMAS: dict[str, Check] = {
    "json": ANY_JSON,
    "transaction": TRANSACTION,
    "vote": VOTE,
    "propose message": PROPOSE,
    "certificate": CERTIFICATE,
    "header": HEADER,
    "block": BLOCK,
    "final block": FINAL_BLOCK,
    "frame": FRAME,
    "rollup batch": BATCH,
    "inclusion request": REQUEST,
    "Mini-EVM state": EVM_STATE,
    "verifier key": VERIFIER_KEY,
}


def check(schema: str, value: Any, network_id: bytes) -> None:
    """Raises Refused unless `value` is an object of `schema` on this network."""
    SCHEMAS[schema](value, network_id)


# Section 9.4: what a node does with bytes received from outside.
_LONGEST = {"frame": LIMITS["frame_bytes"], "transaction": LIMITS["transaction_bytes"]}


def receive(schema: str, data: bytes, network_id: bytes) -> Any:
    """The value of bytes received from outside, a frame or the body of a
    request that injects a transaction, or Refused: their length, then
    their nesting, measured before anything is decoded, then the canonical
    encoding, then the schema. The nesting is measured once, and the value
    encoded once, to be compared with the bytes; the size of a frame is
    then the length of its bytes, which the first check bounds, and the
    value is not encoded again to measure it."""
    longest = _LONGEST.get(schema)
    if longest is not None and len(data) > longest:
        raise Refused("too_long", detail=f"{len(data)} bytes")
    if json_depth(data) > LIMITS["json_nesting"]:
        raise Refused("too_deep", detail=f"a text nested more than {LIMITS['json_nesting']} deep")
    try:
        value = keys.decode_canonical(data, nesting_measured=True)
    except ValueError as exc:
        raise Refused("not_canonical", detail=str(exc)) from None
    if schema == "frame":
        _FRAME_BY_KIND(value, network_id)          # its canonical encoding is `data`, within the bound of a frame
    else:
        check(schema, value, network_id)
    return value


# The four bytes of a frame (section 9.8).

def frame_prefix(size: int) -> bytes:
    """The four bytes that travel before a frame of `size` bytes."""
    return size.to_bytes(4, "big")


def announced(prefix: bytes) -> int:
    """How many bytes follow the four bytes `prefix`, or Refused when they
    announce more than a frame can hold."""
    size = int.from_bytes(prefix, "big")
    if size > LIMITS["frame_bytes"]:
        raise Refused("too_long", detail=f"a frame of {size} bytes")
    return size


# A request for blocks and its answer (section 9.8).
BLOCKS_FRAME_BYTES = len(keys.canonical_json({"kind": "blocks", "blocks": []}))


def answer(held: Mapping[int, int], first: int, last: int) -> list[int]:
    """The levels of the blocks a node sends in answer to a `get_blocks`
    from `first` to `last`, given the bytes of each final block it holds:
    the longest run that starts at `first`, has no gap, goes no further
    than `last` and keeps the frame within its bound."""
    levels: list[int] = []
    size = BLOCKS_FRAME_BYTES
    level = first
    while level <= last and level in held:
        more = held[level] + (1 if levels else 0)
        if size + more > LIMITS["frame_bytes"]:
            break
        levels.append(level)
        size += more
        level += 1
    return levels


def answers(first: int, last: int, levels: Sequence[int]) -> bool:
    """Whether blocks of these levels are an answer to a `get_blocks` from
    `first` to `last`, as the node that asked can tell: the levels follow
    one another, the first one is `first`, and none is above `last`."""
    return (all(after == before + 1 for before, after in zip(levels, levels[1:]))
            and (not levels or levels[0] == first) and all(level <= last for level in levels))


def check_answer(request: dict, reply: dict, network_id: bytes) -> None:
    """Raises Refused unless `reply`, a `blocks` frame, is an answer to
    `request`, a `get_blocks` frame, on this network."""
    check("frame", request, network_id)
    check("frame", reply, network_id)
    if request["kind"] != "get_blocks" or reply["kind"] != "blocks":
        raise Refused("inconsistent", "kind", "not a request for blocks and its answer")
    levels = [pair["block"]["header"]["level"] for pair in reply["blocks"]]
    if not answers(request["from"], request["to"], levels):
        raise Refused("inconsistent", "blocks", "not an answer to that request")


# ---------------------------------------------------------------------------
# Signing and verifying with a given key (note, section 6.2). Which key is
# the key of an address at a level is a question for the key registry.
# ---------------------------------------------------------------------------

def sign_transaction(keypair: keys.Keypair, tx: Mapping[str, Any], purpose: str = "kern.tx") -> str:
    """The text of the signature of what a transaction signs: by its
    sender in the context `kern.tx`, or by the new key of a `rotate_key`
    in the context `kern.rotate`."""
    assert purpose in ("kern.tx", "kern.rotate")
    return keys.signature_text(keypair.sign(signed_transaction(tx), purpose))


# Each verification reads the scheme of the signature in its text (kern.keys.SCHEMES), and a key of another scheme
# verifies nothing.

def verify_transaction(network_id: bytes, tx: Mapping[str, Any], public_key: bytes) -> bool:
    return keys.verify_text(public_key, signed_transaction(tx), tx["signature"], "kern.tx", network_id)


def verify_rotation(network_id: bytes, tx: Mapping[str, Any]) -> bool:
    """Whether the new key of a `rotate_key` signed it, in the context `kern.rotate`."""
    scheme, new_key = keys.key_of_text(tx["params"]["new_public_key"])
    return (keys.scheme_of_signature(tx["second_signature"]).number == scheme
            and keys.verify_text(new_key, signed_transaction(tx), tx["second_signature"], "kern.rotate", network_id))


def sign_message(keypair: keys.Keypair, message: Mapping[str, Any]) -> str:
    return keys.signature_text(keypair.sign(signed_message(message), PURPOSES[message["kind"]]))


def verify_message(network_id: bytes, message: Mapping[str, Any], public_key: bytes) -> bool:
    return keys.verify_text(public_key, signed_message(message), message["signature"], PURPOSES[message["kind"]],
                            network_id)


def sign_header(keypair: keys.Keypair, header: Mapping[str, Any]) -> str:
    return keys.signature_text(keypair.sign(signed_header(header), "kern.header"))


def verify_header(network_id: bytes, header: Mapping[str, Any], public_key: bytes) -> bool:
    return keys.verify_text(public_key, signed_header(header), header["signature"], "kern.header", network_id)


def sign_batch(keypair: keys.Keypair, batch: Mapping[str, Any]) -> str:
    """The text of the signature of a sequencer on a batch, in the context
    `kern.batch` (section 9.20)."""
    return keys.signature_text(keypair.sign(signed_batch(batch), "kern.batch"))


def verify_batch(network_id: bytes, batch: Mapping[str, Any], public_key: bytes) -> bool:
    """Whether a batch is signed by the key that is given: the one the
    registry holds for its `sequencer`, which a batch never carries."""
    return keys.verify_text(public_key, signed_batch(batch), batch["signature"], "kern.batch", network_id)


# ---------------------------------------------------------------------------
# The addresses the Mini-EVM derives (note, sections 4.1 and 8). They are not
# the formulas of Ethereum, and an address inside the machine is 20 bytes: no
# address of the network. Integers are written with their most significant
# byte first, a hash is its 48 bytes, and each field has the length the note
# gives it.
# ---------------------------------------------------------------------------

def _bytes_of(value: Any, length: int, what: str) -> bytes:
    if not isinstance(value, bytes) or len(value) != length:
        raise ValueError(f"{what} is {length} bytes")
    return value


def evm_code_hash(network_id: bytes, creation_code: bytes) -> bytes:
    """H("kern.evm.code", creation code): the hash of the code of a
    contract of the Mini-EVM, 48 bytes, inside its `CREATE2` address."""
    return keys.H("kern.evm.code", network_id, creation_code)


def evm_create_address(network_id: bytes, creator: bytes, nonce: int) -> bytes:
    """`CREATE`: the first 20 bytes of H("kern.evm.create", creator ||
    nonce), the creator on 20 bytes and its nonce on 8. Raises ValueError
    on another length or on a nonce outside 0 to 2^64 - 1."""
    if not 0 <= nonce < 2**64:
        raise ValueError("a nonce is written on 8 bytes")
    return keys.H("kern.evm.create", network_id, _bytes_of(creator, 20, "a creator") + nonce.to_bytes(8, "big"))[:20]


def evm_create2_address(network_id: bytes, creator: bytes, salt: bytes, creation_code: bytes) -> bytes:
    """`CREATE2`: the first 20 bytes of H("kern.evm.create2", creator ||
    salt || code hash), the creator on 20 bytes, the salt on 32 and the
    code hash on 48, the hash `evm_code_hash` gives of the creation code.
    Raises ValueError on another length."""
    return keys.H("kern.evm.create2", network_id, _bytes_of(creator, 20, "a creator") + _bytes_of(salt, 32, "a salt")
                  + evm_code_hash(network_id, creation_code))[:20]


def evm_signer_address(network_id: bytes, public_key: bytes) -> bytes:
    """What precompile 0x01 returns, after 12 zero bytes, for the Ed25519
    public key whose signature it has verified: the first 20 bytes of
    H("kern.evm.signer", public key), the key on 32 bytes. It is not the
    address of an account, whose key is composite. Raises ValueError on
    another length."""
    return keys.H("kern.evm.signer", network_id, _bytes_of(public_key, 32, "an Ed25519 public key"))[:20]
