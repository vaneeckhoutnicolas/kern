# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The schemas of structure version 1, written with the standard library.

Not a test file and not the node. docs/api-stability.md, section 9, gives
every object of structure version 1 its fields, their types and their
bounds. This file is that section as executable text: the tables of the
document are compared with the tables below, and tests/schema_vectors.py
builds tests/vectors/kern/schemas.json with it, which the Go program kept
next to that file checks with tables of its own, written independently.

The three chapters. Chapter 1: what is signed and what travels.
Transactions, block headers, blocks, consensus messages, certificates, the
frames peers exchange and the body of an injection request. Chapter 2:
what is kept. The state and the rules that tie its tables together, the
account of the state trie, the key registry, the genesis and the block of
level 0, and the rules that are not forms: what a block charges, which key
a first transaction carries, what a rotation does, in what order proposals
are decided, what each kind of transaction does, when a block may be dated,
and how a request for blocks finds its answer. Chapter 3: what is hashed
outside blocks. Rollup batches, forced inclusion requests, states of the
Mini-EVM and verifier keys.

The node does not read this file: it uses kern.schemas, kern.state and
kern.transition, and the tests compare what they answer with what this file
answers. The byte rules all schemas share (canonical JSON, the hash
function, Merkle trees, text forms, addresses) are those of
tests/profile_reference.py, the reference of the frozen signature profile,
which this file imports and does not change.
"""

from __future__ import annotations

import copy
import math
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

sys.path.insert(0, str(Path(__file__).resolve().parent))      # the reference of the profile stands next to this file

import continuity_reference as cr                              # noqa: E402
import p384_reference as p384                                 # noqa: E402
import profile_reference as ref                               # noqa: E402

# ---------------------------------------------------------------------------
# The limits of structure version 1
# ---------------------------------------------------------------------------

LIMITS = {
    "json_nesting": 64,                 # arrays and objects in any JSON text received, measured before decoding
    "transaction_nesting": 32,          # arrays and objects in a transaction, itself included
    "frame_bytes": 16_777_216,          # the canonical JSON of a frame, without the four bytes that announce it
    "transaction_bytes": 131_072,       # the size of a transaction: its canonical encoding, witness included
    "block_bytes": 8_388_608,           # the sizes of the transactions of a block, added up
    "certificate_signatures": 1_024,    # the signatures of a certificate
    "code_bytes": 65_536,               # the source of a contract
    "value_bytes": 4_096,               # a text held by a contract
    "contract_fields": 256,             # the entries of `initial_storage`, or of the `params` of a call
    "claim_bytes": 16_384,              # the canonical encoding of a claim
    "recipients": 64,                   # the recipients of a treasury proposal
    "validators": 1_024,                # the validators of a network
    "guardians": 8,                     # the guardians of its treasury
    "pending_slashes_per_validator": 64,    # the entries of `pending_slashes` that name one validator
    "batch_transactions": 1_024,        # the transactions a rollup batch names
    "payload_bytes": 32_768,            # the transaction a forced inclusion request carries
    "evm_stack": 1_024,                 # the words on the stack of the Mini-EVM
    "evm_bytes": 1_048_576,             # its memory, its output and the calldata of its context, each
    "evm_storage": 16_384,              # the slots of its storage
    "verifier_key_points": 257,         # the points of `ic` in a verifier key: one more than its public inputs
}
WIDE = 2                                # how many of the last of them hold `ended_from`: one for each kind of vote

INT_MAX = 2**63 - 1
INT_MIN = -(2**63)
ROUND_MAX = 2**32 - 1

RULES = {
    "not_canonical": "the bytes are not the canonical JSON of a value",
    "too_deep": "arrays and objects are nested beyond the bound",
    "too_long": "the encoding of a frame, a transaction, the transactions of a block or a claim is beyond its bound",
    "wrong_type": "the value is not of the JSON type its schema gives",
    "unknown_field": "the object has a member that its schema does not have",
    "missing_field": "the object lacks a member that its schema requires",
    "out_of_range": "an integer is outside its range, or a list or a map has too few or too many entries",
    "bad_text": "a string is not one of the values allowed, or has a wrong length or a character outside its alphabet",
    "bad_address": "a string is not an address of this network",
    "bad_key": "a string is not the text form of a public key or of a backup key of scheme 1",
    "bad_signature": "a string is not the text form of a signature of scheme 1",
    "inconsistent": "a rule that ties several fields together is broken",
}


class Refused(ValueError):
    """What a validator answers to a value that is not what its schema
    says: the code of the rule that is broken (a key of RULES), and where."""

    def __init__(self, rule: str, where: str, detail: str = ""):
        assert rule in RULES, rule
        super().__init__(f"{rule} at {where or 'the value itself'}: {detail or RULES[rule]}")
        self.rule, self.where = rule, where


def refuse(rule: str, where: str, detail: str = "") -> None:
    raise Refused(rule, where, detail)


@dataclass(frozen=True)
class Context:
    """What a validator knows besides the value: the network, whose
    identifier is in the checksum of every address."""

    network_id: bytes


def number(n: int) -> str:
    """An integer as the document writes it."""
    for power in (256, 160, 63, 32):
        if n == 2**power - 1:
            return f"2^{power} - 1"
        if n == -(2**power):
            return f"-2^{power}"
    return f"{n:,}"


def _join(path: str, member: object) -> str:
    return f"{path}.{member}" if path else str(member)


# ---------------------------------------------------------------------------
# Types. Each one checks a value and says, in the words of the document,
# what it accepts.
# ---------------------------------------------------------------------------

class Type:
    json = ""                                   # the JSON type, as the table of types names it

    def check(self, value: Any, cx: Context, where: str) -> None:
        raise NotImplementedError

    def words(self) -> str:
        """The values, as the table of types says them."""
        raise NotImplementedError

    def cell(self) -> str:
        """How a table of fields names this type."""
        return self.words()

    def depth(self) -> int:
        """How deep arrays and objects can nest in a value of this type."""
        return 0


def _string(value: Any, where: str) -> str:
    if not isinstance(value, str):
        refuse("wrong_type", where, "a string")
    return value


@dataclass(frozen=True)
class Int(Type):
    low: int
    high: int
    unit: str = ""
    json = "integer"

    def check(self, value, cx, where):
        if isinstance(value, bool) or not isinstance(value, int):
            refuse("wrong_type", where, "an integer")
        if not self.low <= value <= self.high:
            refuse("out_of_range", where, f"{number(self.low)} to {number(self.high)}")

    def words(self):
        if self.low == self.high:
            return number(self.low)
        return f"{number(self.low)} to {number(self.high)}" + (f", {self.unit}" if self.unit else "")

    def cell(self):
        return self.words() if self.low == self.high else f"integer, {self.words()}"


@dataclass(frozen=True)
class Bool(Type):
    json = "boolean"

    def check(self, value, cx, where):
        if not isinstance(value, bool):
            refuse("wrong_type", where, "true or false")

    def words(self):
        return "`true` or `false`"


class OnlyTrue(Type):
    """`true`, and no other value: what an object says by a member it may
    leave out, so that one meaning has one sequence of bytes."""

    json = "boolean"

    def check(self, value, cx, where):
        if not isinstance(value, bool):
            refuse("wrong_type", where, "true or false")
        if value is not True:
            refuse("out_of_range", where, "true")

    def words(self):
        return "`true`"


@dataclass(frozen=True)
class Choice(Type):
    """One of a few fixed strings."""

    values: tuple[str, ...]
    json = "string"

    def check(self, value, cx, where):
        if _string(value, where) not in self.values:
            refuse("bad_text", where, f"one of {', '.join(self.values)}")

    def words(self):
        quoted = [f'`"{v}"`' for v in self.values]
        return quoted[0] if len(quoted) == 1 else ", ".join(quoted[:-1]) + " or " + quoted[-1]


@dataclass(frozen=True)
class Text(Type):
    """A string over an alphabet, with a length in characters."""

    low: int
    high: int
    pattern: str                                # a regular expression the whole string matches
    alphabet: str                               # the same thing, in words
    json = "string"

    def check(self, value, cx, where):
        if not low_high(len(_string(value, where)), self.low, self.high) or not re.fullmatch(self.pattern, value):
            refuse("bad_text", where, self.words())

    def words(self):
        length = f"{number(self.low)} characters" if self.low == self.high else \
            f"{number(self.low)} to {number(self.high)} characters"
        return f"{length}: {self.alphabet}"


@dataclass(frozen=True)
class FreeText(Type):
    """Any string, with a length in bytes of UTF-8."""

    low: int
    high: int
    json = "string"

    def check(self, value, cx, where):
        text = _string(value, where)
        try:
            size = len(text.encode("utf-8"))
        except UnicodeEncodeError:
            refuse("bad_text", where, "a string that is not valid Unicode")
        if not low_high(size, self.low, self.high):
            refuse("bad_text", where, self.words())

    def words(self):
        return f"any text of {number(self.low)} to {number(self.high)} bytes in UTF-8"


def low_high(n: int, low: int, high: int) -> bool:
    return low <= n <= high


@dataclass(frozen=True)
class Bytes(Type):
    """Bytes written as hexadecimal text, two characters for each byte.
    The bounds count bytes. `step` is 32 where the bytes go by words of
    the Mini-EVM."""

    low: int
    high: int
    step: int = 1
    name = "bytes"
    json = "string"

    def check(self, value, cx, where):
        text = _string(value, where)
        size, odd = divmod(len(text), 2)
        if odd or not re.fullmatch(r"[0-9a-f]*", text) or not low_high(size, self.low, self.high) \
                or size % self.step:
            refuse("bad_text", where, self.cell())

    def words(self):
        return f"two characters for each byte: {_HEX}"

    def cell(self):
        count = number(self.low) if self.low == self.high else f"{number(self.low)} to {number(self.high)}"
        return f"`bytes`, {count}" + (f", a multiple of {self.step}" if self.step > 1 else "")


@dataclass(frozen=True)
class Decimal(Type):
    """A whole number written as a string of decimal digits, without a
    sign and without a zero in front: one number has one text. `top` is
    how the document writes the highest value, where it has a name."""

    name: str
    high: int
    top: str = ""
    json = "string"

    def check(self, value, cx, where):
        text = _string(value, where)
        if not re.fullmatch(r"0|[1-9][0-9]*", text) or len(text) > len(str(self.high)) or int(text) > self.high:
            refuse("bad_text", where, self.words())

    def words(self):
        return (f"1 to {len(str(self.high))} digits, without a zero in front: "
                f"a number from 0 to {self.top or number(self.high)}")

    def cell(self):
        whole = self.high == HIGHEST[self.name]
        return f"`{self.name}`" if whole else f"`{self.name}`, 0 to {self.top or number(self.high)}"


_B58_VALUES = {c: i for i, c in enumerate(ref._B58)}


def address_hash(network_id: bytes, text: str) -> bytes:
    """The 48 bytes inside an address of this network, or ValueError: 75
    characters of base 58 that are the one spelling of the prefix, a hash
    and the checksum of both on this network (note, section 5)."""
    if not isinstance(text, str) or len(text) != 75 or any(c not in _B58_VALUES for c in text):
        raise ValueError("an address is 75 characters of base 58")
    n = 0
    for c in text:
        n = n * 58 + _B58_VALUES[c]
    if n >= 256**55:
        raise ValueError("an address is 55 bytes")
    raw = n.to_bytes(55, "big")
    if raw[:3] != ref.ADDRESS_PREFIX:
        raise ValueError("not the prefix of an address")
    if ref.address_from_hash(network_id, raw[3:51]) != text:
        raise ValueError("not the checksum of this network")
    return raw[3:51]


@dataclass(frozen=True)
class Address(Type):
    json = "string"

    def check(self, value, cx, where):
        text = _string(value, where)
        try:
            address_hash(cx.network_id, text)
        except ValueError as exc:
            refuse("bad_address", where, str(exc))

    def words(self):
        return "75 characters: an address of this network, with its checksum (note, section 5)"


@dataclass(frozen=True)
class Key(Type):
    json = "string"

    def check(self, value, cx, where):
        text = _string(value, where)
        try:
            ref.key_from_text(text)
        except ValueError as exc:
            refuse("bad_key", where, str(exc))

    def words(self):
        return "`kpk1.` and 2,732 characters: the one text form of a public key (note, section 5)"


@dataclass(frozen=True)
class SchemeKey(Type):
    json = "string"

    def check(self, value, cx, where):
        text = _string(value, where)
        try:
            ref.key_of_text(text)
        except ValueError as exc:
            refuse("bad_key", where, str(exc))

    def words(self):
        return ("`kpk1.` and 2,732 characters, or `kpk2.` or `kpk3.` and 64 characters: the one text form of a public "
                "key of scheme 1, 2 or 3 (note, section 5)")


@dataclass(frozen=True)
class BackupKey(Type):
    json = "string"

    def check(self, value, cx, where):
        text = _string(value, where)
        try:
            ref.backup_key_from_text(text)
        except ValueError as exc:
            refuse("bad_key", where, str(exc))

    def words(self):
        return "`kbk1.` and 64 characters: the one text form of a backup key (note, section 5)"


@dataclass(frozen=True)
class Signature(Type):
    json = "string"

    def check(self, value, cx, where):
        text = _string(value, where)
        try:
            ref.signature_from_text(text)
        except ValueError as exc:
            refuse("bad_signature", where, str(exc))

    def words(self):
        return ("`ksig1.` and 4,423 to 4,550 characters: the one text form of a signature (note, section 5), "
                "framed as section 6.3 of the note says")


@dataclass(frozen=True)
class Named(Type):
    """A type the document defines once, in its table of types, and then
    calls by its name."""

    name: str
    inner: Type

    @property
    def json(self):                             # type: ignore[override]
        return self.inner.json

    def check(self, value, cx, where):
        self.inner.check(value, cx, where)

    def words(self):
        return self.inner.words()

    def cell(self):
        return f"`{self.name}`"

    def depth(self):
        return self.inner.depth()


@dataclass(frozen=True)
class List(Type):
    item: Type
    low: int
    high: int | None                            # None: bounded by the size of what holds the list
    json = "array"

    def check(self, value, cx, where):
        if not isinstance(value, list):
            refuse("wrong_type", where, "an array")
        if len(value) < self.low or (self.high is not None and len(value) > self.high):
            refuse("out_of_range", where, self.cell())
        for i, item in enumerate(value):
            self.item.check(item, cx, _join(where, i))

    def words(self):
        if self.high is None:
            count = "any number of" if self.low == 0 else f"{number(self.low)} or more"
        elif self.low == self.high:
            count = number(self.low)
        else:
            count = f"{number(self.low)} to {number(self.high)}"
        item = self.item.cell()
        if isinstance(self.item, List):
            item = "lists" + item[len("list"):]
        return f"list of {count} {item}"

    def depth(self):
        return 1 + self.item.depth()


@dataclass(frozen=True)
class Map(Type):
    """An object whose keys are data: addresses, or the names a contract
    declares."""

    key: Type
    value: Type
    low: int
    high: int | None                            # None: as many entries as there are things to hold
    json = "object"

    def check(self, value, cx, where):
        if not isinstance(value, dict):
            refuse("wrong_type", where, "an object")
        if len(value) < self.low or (self.high is not None and len(value) > self.high):
            refuse("out_of_range", where, self.cell())
        for key, item in value.items():
            self.key.check(key, cx, _join(where, key))
            self.value.check(item, cx, _join(where, key))

    def words(self):
        count = "any number of" if self.high is None else f"{number(self.low)} to {number(self.high)}"
        return f"map of {self.key.cell()} to {self.value.cell()}, {count} entries"

    def depth(self):
        return 1 + self.value.depth()


@dataclass(frozen=True)
class Value(Type):
    """What a contract holds in a field of its storage or takes as a
    parameter: Skald has four types, and an address is a string."""

    json = "integer, boolean or string"

    def check(self, value, cx, where):
        if isinstance(value, bool):
            return
        if isinstance(value, int):
            Int(INT_MIN, INT_MAX).check(value, cx, where)
        elif isinstance(value, str):
            FreeText(0, LIMITS["value_bytes"]).check(value, cx, where)
        else:
            refuse("wrong_type", where, "an integer, a boolean or a string")

    def words(self):
        return (f"an integer from {number(INT_MIN)} to {number(INT_MAX)}, `true` or `false`, "
                f"or any text of 0 to {number(LIMITS['value_bytes'])} bytes in UTF-8")


@dataclass(frozen=True)
class Claim(Type):
    """What an attestation states: an object the protocol does not read.
    Any value of canonical JSON may stand inside it."""

    json = "object"

    def check(self, value, cx, where):
        if not isinstance(value, dict):
            refuse("wrong_type", where, "an object")
        try:
            size = len(ref.canonical_json(value))
        except ValueError as exc:
            refuse("wrong_type", where, str(exc))
        if size > LIMITS["claim_bytes"]:
            refuse("too_long", where, f"a claim of {number(size)} bytes")

    def words(self):
        return (f"any object of canonical JSON whose encoding is at most {number(LIMITS['claim_bytes'])} bytes "
                "(the protocol does not read it)")

    def depth(self):
        return LIMITS["transaction_nesting"] - 2          # inside `params`, inside the transaction


Rule = tuple[str, Callable[[dict, Context, str], None]]       # the sentence of the document, and its check


class Obj(Type):
    """An object with fixed fields. A field is required or optional; a
    member that is not a field is refused. `rules` tie fields together."""

    json = "object"

    def __init__(self, name: str, fields: list[tuple[str, Type, str]], rules: list[Rule] | None = None):
        self.name, self.fields, self.rules = name, fields, rules or []
        assert all(presence in ("required", "optional") for _, _, presence in fields)

    def check(self, value, cx, where):
        if not isinstance(value, dict):
            refuse("wrong_type", where, "an object")
        known = {name for name, _, _ in self.fields}
        for member in value:
            if member not in known:
                refuse("unknown_field", _join(where, member), f"not a field of {self.name}")
        for name, type_, presence in self.fields:
            if name in value:
                type_.check(value[name], cx, _join(where, name))
            elif presence == "required":
                refuse("missing_field", _join(where, name), f"required in {self.name}")
        for _, rule in self.rules:
            rule(value, cx, where)

    def words(self):
        return f"the object of the table `{self.name}`"

    def cell(self):
        return f"`{self.name}`"

    def rows(self) -> list[tuple[str, str, str]]:
        return [(f"`{name}`", type_.cell(), presence) for name, type_, presence in self.fields]

    def depth(self):
        return 1 + max((type_.depth() for _, type_, _ in self.fields), default=0)


class Variants(Type):
    """An object whose fields depend on one of them."""

    json = "object"

    def __init__(self, name: str, by: str, variants: dict[str, Obj]):
        self.name, self.by, self.variants = name, by, variants

    def pick(self, value: Any, where: str) -> Obj:
        if not isinstance(value, dict):
            refuse("wrong_type", where, "an object")
        if self.by not in value:
            refuse("missing_field", _join(where, self.by), f"required in {self.name}")
        chosen = self.variants.get(_string(value[self.by], _join(where, self.by)))
        if chosen is None:
            refuse("bad_text", _join(where, self.by), f"one of {', '.join(self.variants)}")
        return chosen

    def check(self, value, cx, where):
        self.pick(value, where).check(value, cx, where)

    def words(self):
        return f"the object of the table `{self.name}`"

    def cell(self):
        return f"`{self.name}`"

    def depth(self):
        return max(variant.depth() for variant in self.variants.values())


# ---------------------------------------------------------------------------
# The types of the document
# ---------------------------------------------------------------------------

_HEX = "the digits and the letters a to f"

LEVEL = Named("level", Int(0, INT_MAX))
ROUND = Named("round", Int(0, ROUND_MAX))
NONCE = Named("nonce", Int(0, INT_MAX))
AMOUNT = Named("amount", Int(0, INT_MAX, "in mukrn"))
GAS = Named("gas", Int(0, INT_MAX))
TIME = Named("time", Int(0, INT_MAX, "in seconds since 1 January 1970"))
ADDRESS = Named("address", Address())
HASH = Named("hash", Text(96, 96, r"[0-9a-f]{96}", _HEX))
DRAW_SALT = Named("draw salt", Text(32, 32, r"[0-9a-f]{32}", _HEX))
KEY = Named("key", Key())
SCHEME_KEY = Named("scheme key", SchemeKey())
BACKUP_KEY = Named("backup_key", BackupKey())
SIGNATURE = Named("signature", Signature())
NETWORK = Named("network", Text(64, 64, r"[0-9a-f]{64}", _HEX))
CHAIN = Named("chain", Text(1, 64, r"[a-z][a-z0-9-]*",
                            "the letters a to z, the digits and the hyphen, the first one a letter"))
NAME = Named("name", Text(1, 64, r"[A-Za-z_][A-Za-z0-9_]*",
                          "letters without accent, digits and the underscore, the first one not a digit"))
SCHEMA_NAME = Named("schema name", Text(1, 128, r"[A-Za-z0-9._-]+",
                                        "letters without accent, digits, the full stop, the hyphen and the underscore"))
SUBJECT = Named("subject", Text(1, 256, r"[\x20-\x7e]+", "the printable characters of ASCII, U+0020 to U+007E"))
CODE = Named("code", FreeText(1, LIMITS["code_bytes"]))
MEMO = Named("memo", FreeText(1, 256))
VALUE = Named("value", Value())
CLAIM = Named("claim", Claim())
FIELDS = Named("fields", Map(NAME, VALUE, 0, LIMITS["contract_fields"]))
POSITIVE = Named("positive amount", Int(1, INT_MAX, "in mukrn"))
PERIOD = Named("period", Int(1, ROUND_MAX, "in blocks"))

# Chapter 3. `p` is the prime of the field over which the curve BN254 is defined.
BN254_P = 21888242871839275222246405745257275088696311157297823662689037894645226208583
HIGHEST = {"word": 2**256 - 1, "field element": BN254_P - 1}      # the highest value of each type of digits
ROLLUP = Named("rollup", CHAIN.inner)
WORD = Decimal("word", HIGHEST["word"])
FIELD_ELEMENT = Decimal("field element", HIGHEST["field element"], "p - 1")

NAMED_TYPES = [LEVEL, ROUND, NONCE, AMOUNT, GAS, TIME, ADDRESS, HASH, DRAW_SALT, KEY, SCHEME_KEY, BACKUP_KEY, SIGNATURE,
               NETWORK, CHAIN, NAME, SCHEMA_NAME, SUBJECT, CODE, MEMO, VALUE, CLAIM, FIELDS, POSITIVE, PERIOD,
               ROLLUP, Bytes(0, 0), WORD, FIELD_ELEMENT]


# ---------------------------------------------------------------------------
# Consensus messages and certificates
# ---------------------------------------------------------------------------

def _valid_round_below_round(message, cx, where):
    if "valid_round" in message and message["valid_round"] >= message["round"]:
        refuse("inconsistent", _join(where, "valid_round"), "not lower than the round")


def _valid_round_of_an_endorsement(message, cx, where):
    if message["kind"] == "endorse" and "valid_round" in message:
        refuse("inconsistent", _join(where, "valid_round"), "an endorsement has none")


VOTE_RULES = [
    ("An endorsement has no `valid_round`, and neither has a certificate of endorsements.",
     _valid_round_of_an_endorsement),
    ("`valid_round` is lower than `round`.", _valid_round_below_round),
]

VOTE = Obj("vote", [
    ("kind", Choice(("preendorse", "endorse")), "required"),
    ("level", LEVEL, "required"),
    ("round", ROUND, "required"),
    ("block_hash", HASH, "required"),
    ("validator", ADDRESS, "required"),
    ("valid_round", ROUND, "optional"),
    ("signature", SIGNATURE, "required"),
], VOTE_RULES)

PROPOSE = Obj("propose message", [
    ("kind", Choice(("propose",)), "required"),
    ("level", LEVEL, "required"),
    ("round", ROUND, "required"),
    ("block_hash", HASH, "required"),
    ("validator", ADDRESS, "required"),
    ("valid_round", ROUND, "optional"),
    ("signature", SIGNATURE, "required"),
], [
    ("`valid_round` is lower than `round`.", _valid_round_below_round),
])

CERTIFICATE = Obj("certificate", [
    ("kind", Choice(("preendorse", "endorse")), "required"),
    ("level", LEVEL, "required"),
    ("round", ROUND, "required"),
    ("block_hash", HASH, "required"),
    ("valid_round", ROUND, "optional"),
    ("signatures", Map(ADDRESS, SIGNATURE, 1, LIMITS["certificate_signatures"]), "required"),
], VOTE_RULES)

PURPOSES = {"propose": "kern.propose", "preendorse": "kern.preendorse", "endorse": "kern.endorse"}


def signed_message(message: dict) -> bytes:
    """What the validator signs in a consensus message: every field but
    the signature, as canonical JSON, in the context of its kind."""
    return ref.canonical_json({k: v for k, v in message.items() if k != "signature"})


# ---------------------------------------------------------------------------
# Transactions
# ---------------------------------------------------------------------------

WITNESS_FIELDS = ("signature", "public_key", "backup_key", "second_signature", "backup_signature")
KIND_FIELDS = ("recipient", "amount", "code", "initial_storage", "entry", "params")

PPM = Int(0, 1_000_000)
PARAMETERS = Obj("parameters", [
    ("i_min_ppm", PPM, "optional"),
    ("i_max_ppm", PPM, "optional"),
    ("target_staking_ratio_ppm", PPM, "optional"),
    ("target_block_time_ms", Int(1, 3_600_000), "optional"),
    ("treasury_share_ppm", PPM, "optional"),
    ("fee_floor_enabled", Bool(), "optional"),
    ("fee_floor_base", Int(0, 10**12), "optional"),
    ("fee_floor_per_byte", Int(0, 10**9), "optional"),
    ("max_block_bytes", Int(LIMITS["transaction_bytes"], LIMITS["block_bytes"]), "optional"),
], [
    ("At least one parameter is present.",
     lambda v, cx, where: refuse("inconsistent", where, "no parameter") if not v else None),
])


def _a_change(payload, cx, where):
    if "params" not in payload and "swap" not in payload:
        refuse("inconsistent", where, "neither params nor swap")


def _to_with_swap(payload, cx, where):
    if ("swap" in payload) != ("to" in payload):
        refuse("inconsistent", where, "swap and to go together")


PROTOCOL_PAYLOAD = Obj("protocol payload", [
    ("params", PARAMETERS, "optional"),
    ("swap", Choice(("state_root_function",)), "optional"),
    ("to", Choice(("json", "trie")), "optional"),
], [
    ("`params` or `swap` is present, or both.", _a_change),
    ("`to` is present exactly when `swap` is.", _to_with_swap),
])

RECIPIENT = Obj("recipient", [
    ("address", ADDRESS, "required"),
    ("amount", Int(1, INT_MAX, "in mukrn"), "required"),
])


def _total_in_range(payload, cx, where):
    if sum(r["amount"] for r in payload["recipients"]) > INT_MAX:
        refuse("out_of_range", _join(where, "recipients"), "the amounts add up beyond 2^63 - 1")


TREASURY_PAYLOAD = Obj("treasury payload", [
    ("recipients", List(RECIPIENT, 1, LIMITS["recipients"]), "required"),
    ("memo", MEMO, "optional"),
], [
    (f"The amounts add up to {number(INT_MAX)} at most.", _total_in_range),
])

PROPOSAL = Variants("proposal", "track", {
    "protocol": Obj("proposal", [
        ("track", Choice(("protocol", "treasury")), "required"),
        ("payload", PROTOCOL_PAYLOAD, "required"),
        ("salt", Int(0, INT_MAX), "required"),
    ]),
    "treasury": Obj("proposal", [
        ("track", Choice(("protocol", "treasury")), "required"),
        ("payload", TREASURY_PAYLOAD, "required"),
        ("salt", Int(0, INT_MAX), "required"),
    ]),
})

PARAMS = {                                      # the `params` of the kinds that have fixed ones
    "governance_vote": Obj("governance_vote", [
        ("track", Choice(("protocol", "treasury")), "required"),
        ("proposal_id", HASH, "required"),
        ("vote", Choice(("yes", "no", "abstain")), "required"),
    ]),
    "release_payment": Obj("release_payment", [
        ("proposal_id", HASH, "required"),
    ]),
    "cancel_payment": Obj("cancel_payment", [
        ("proposal_id", HASH, "required"),
    ]),
    "slash_equivocation": Obj("slash_equivocation", [
        ("proposal_id", HASH, "required"),
        ("equivocator", ADDRESS, "required"),
    ]),
    "slash_consensus_equivocation": Obj("slash_consensus_equivocation", [
        ("msg_a", VOTE, "required"),
        ("msg_b", VOTE, "required"),
    ]),
    "delegate_stake": Obj("delegate_stake", [
        ("validator", ADDRESS, "required"),
    ]),
    "attest": Obj("attest", [
        ("schema_id", SCHEMA_NAME, "required"),
        ("subject", SUBJECT, "required"),
        ("claim", CLAIM, "required"),
    ]),
    "revoke_attestation": Obj("revoke_attestation", [
        ("attestation_id", HASH, "required"),
    ]),
    "slash_attestation_equivocation": Obj("slash_attestation_equivocation", [
        ("attestation_id_1", HASH, "required"),
        ("attestation_id_2", HASH, "required"),
    ]),
    "rotate_key": Obj("rotate_key", [
        ("new_public_key", KEY, "required"),
        ("new_backup_key", BACKUP_KEY, "required"),
    ]),
}

# For each kind, the fields it has besides the common ones, each with its type.
KINDS: dict[str, dict[str, Type]] = {
    "transfer": {"recipient": ADDRESS, "amount": AMOUNT},
    "originate": {"code": CODE, "initial_storage": FIELDS},
    "call": {"recipient": ADDRESS, "amount": AMOUNT, "entry": NAME, "params": FIELDS},
    "governance_propose": {"params": PROPOSAL},
    "governance_vote": {"params": PARAMS["governance_vote"]},
    "release_payment": {"params": PARAMS["release_payment"]},
    "cancel_payment": {"params": PARAMS["cancel_payment"]},
    "slash_equivocation": {"params": PARAMS["slash_equivocation"]},
    "slash_consensus_equivocation": {"params": PARAMS["slash_consensus_equivocation"]},
    "delegate_stake": {"amount": Int(1, INT_MAX, "in mukrn"), "params": PARAMS["delegate_stake"]},
    "undelegate_stake": {},
    "attest": {"amount": AMOUNT, "params": PARAMS["attest"]},
    "revoke_attestation": {"params": PARAMS["revoke_attestation"]},
    "slash_attestation_equivocation": {"params": PARAMS["slash_attestation_equivocation"]},
    "rotate_key": {"params": PARAMS["rotate_key"]},
}


def nesting(value: Any) -> int:
    """How deep arrays and objects nest in a value: 0 for a string, a
    number or a boolean, 1 for an array or an object that holds none."""
    if isinstance(value, dict):
        return 1 + max((nesting(v) for v in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((nesting(v) for v in value), default=0)
    return 0


def _transaction_bounds(tx, cx, where):
    size = len(ref.canonical_json(tx))
    if size > LIMITS["transaction_bytes"]:
        refuse("too_long", where, f"a transaction of {number(size)} bytes")


def _both_keys_or_neither(tx, cx, where):
    if ("public_key" in tx) != ("backup_key" in tx):
        refuse("inconsistent", where, "public_key and backup_key go together")


def _transaction_of(kind: str) -> Obj:
    fields: list[tuple[str, Type, str]] = [
        ("kind", Choice(tuple(KINDS)), "required"),
        ("sender", ADDRESS, "required"),
        ("nonce", NONCE, "required"),
        ("fee", AMOUNT, "required"),
        ("gas_limit", GAS, "required"),
        ("chain_id", CHAIN, "required"),
    ]
    fields += [(name, type_, "required") for name, type_ in KINDS[kind].items()]
    fields += [("signature", SIGNATURE, "required"), ("public_key", KEY, "optional"),
               ("backup_key", BACKUP_KEY, "optional")]
    if kind == "rotate_key":
        fields.append(("second_signature", SIGNATURE, "required"))
    return Obj("transaction", fields, [
        (f"Its canonical encoding, which is its size, is at most {number(LIMITS['transaction_bytes'])} bytes.",
         _transaction_bounds),
        ("It carries `public_key` and `backup_key` together, or neither.", _both_keys_or_neither),
    ])


class Transaction(Variants):
    """A transaction as it travels: what its sender signs, and its
    witness. Its nesting is measured first, so that nothing deeper than
    the bound is ever walked."""

    def check(self, value, cx, where):
        if nesting(value) > LIMITS["transaction_nesting"]:
            refuse("too_deep", where, f"a transaction nested more than {LIMITS['transaction_nesting']} deep")
        super().check(value, cx, where)


TRANSACTION = Transaction("transaction", "kind", {kind: _transaction_of(kind) for kind in KINDS})


def signed_transaction(tx: dict) -> bytes:
    """What the sender signs, and what the identifier is the hash of: the
    transaction without its witness, as canonical JSON."""
    return ref.canonical_json({k: v for k, v in tx.items() if k not in WITNESS_FIELDS})


def transaction_id(network_id: bytes, tx: dict) -> bytes:
    return ref.H("kern.tx", network_id, signed_transaction(tx))


def transaction_size(tx: dict) -> int:
    """The size of a transaction, for the fee floor and the size of a
    block: the bytes of its canonical encoding, witness included."""
    return len(ref.canonical_json(tx))


def witness_leaf(network_id: bytes, tx: dict) -> bytes:
    """The leaf of the witness tree for this transaction (note, section 6.3)."""
    return ref.witness_leaf(
        network_id, transaction_id(network_id, tx), ref.signature_from_text(tx["signature"]),
        (ref.key_from_text(tx["public_key"]), ref.backup_key_from_text(tx["backup_key"]))
        if "public_key" in tx else None,
        ref.signature_from_text(tx["second_signature"]) if "second_signature" in tx else None)


def proposal_id(network_id: bytes, tx: dict) -> bytes:
    """The identifier of the proposal a `governance_propose` submits."""
    return ref.H("kern.gov.id", network_id, ref.canonical_json(
        {"submitter": tx["sender"], "payload": tx["params"]["payload"], "salt": tx["params"]["salt"]}))


def attestation_id(network_id: bytes, tx: dict) -> bytes:
    """The identifier of the attestation an `attest` records."""
    return ref.H("kern.attestation.id", network_id, ref.canonical_json(
        {"issuer": tx["sender"], "schema_id": tx["params"]["schema_id"], "subject": tx["params"]["subject"],
         "claim": tx["params"]["claim"], "attest_nonce": tx["nonce"]}))


# ---------------------------------------------------------------------------
# Headers and blocks
# ---------------------------------------------------------------------------

HEADER_FIELDS = ("version", "level", "payload_round", "timestamp", "parent_hash", "state_root", "txs_root",
                 "witness_root", "draw_salt", "proposer")

HEADER = Obj("header", [
    ("version", Int(1, 1), "required"),
    ("level", LEVEL, "required"),
    ("payload_round", ROUND, "required"),
    ("timestamp", TIME, "required"),
    ("parent_hash", HASH, "required"),
    ("state_root", HASH, "required"),
    ("txs_root", HASH, "required"),
    ("witness_root", HASH, "required"),
    ("draw_salt", DRAW_SALT, "required"),
    ("proposer", ADDRESS, "required"),
    ("emergency_root", HASH, "optional"),
    ("signature", SIGNATURE, "required"),
])


def signed_header(header: dict) -> bytes:
    """What the proposer signs, and what the hash of the block is the hash
    of: the nine fields of section 6.3 of the note, `draw_salt`, and
    `emergency_root` when the block carries objects of an emergency, as
    canonical JSON."""
    return ref.canonical_json({k: v for k, v in header.items() if k != "signature"})


def block_hash(network_id: bytes, header: dict) -> bytes:
    return ref.H("kern.block", network_id, signed_header(header))


def _block_size(block, cx, where):
    size = sum(transaction_size(tx) for tx in block["transactions"])
    if size > LIMITS["block_bytes"]:
        refuse("too_long", _join(where, "transactions"), f"transactions of {number(size)} bytes")


def _txs_root(block, cx, where):
    ids = [transaction_id(cx.network_id, tx) for tx in block["transactions"]]
    if block["header"]["txs_root"] != ref.merkle_root(cx.network_id, ids).hex():
        refuse("inconsistent", _join(where, "header.txs_root"), "not the root of the identifiers")


def _witness_root(block, cx, where):
    leaves = [witness_leaf(cx.network_id, tx) for tx in block["transactions"]]
    if block["header"]["witness_root"] != ref.merkle_root(cx.network_id, leaves).hex():
        refuse("inconsistent", _join(where, "header.witness_root"), "not the root of the witness leaves")


class _ObjectOfAnEmergency(Type):
    """A declaration, a withdrawal or a pair of declarations of one backup
    key: what a block carries of an emergency, by its `kind`. Their forms
    are those of the chapter of an emergency, sections 9.25 and 9.26,
    which tests/test_emergency_vectors.py holds to its own module: this
    reference reads their kind, and their bytes for the root and the size."""

    json = "object"
    KINDS = ("declaration", "withdrawal", "declaration_pair")

    def check(self, value, cx, where):
        if not isinstance(value, dict):
            refuse("wrong_type", where, "an object")
        if "kind" not in value:
            refuse("missing_field", _join(where, "kind"), "required in an object of an emergency")
        if value["kind"] not in self.KINDS:
            refuse("bad_text", _join(where, "kind"), "a declaration, a withdrawal or a declaration pair")

    def words(self):
        return "a `declaration`, a `withdrawal` or a `declaration pair`, by its `kind`"

    def depth(self):
        return 3                                # a pair, a declaration in it, and the anchor of that declaration


OBJECT_OF_AN_EMERGENCY = Named("object of an emergency", _ObjectOfAnEmergency())


def emergency_root(network_id: bytes, objects: list) -> bytes:
    return ref.merkle_root(network_id, [ref.canonical_json(item) for item in objects])


def _emergency_together(block, cx, where):
    if ("emergency" in block) != ("emergency_root" in block["header"]):
        refuse("inconsistent", _join(where, "header.emergency_root"), "with the objects of an emergency, and only then")
    if "emergency" in block and block["header"]["emergency_root"] != emergency_root(cx.network_id,
                                                                                   block["emergency"]).hex():
        refuse("inconsistent", _join(where, "header.emergency_root"), "not the root of the objects of an emergency")


def _size_with_emergency(block, cx, where):
    if "emergency" in block:
        size = sum(transaction_size(tx) for tx in block["transactions"])
        size += sum(len(ref.canonical_json(item)) for item in block["emergency"])
        if size > LIMITS["block_bytes"]:
            refuse("too_long", _join(where, "emergency"), f"transactions and objects of {number(size)} bytes")


BLOCK = Obj("block", [
    ("header", HEADER, "required"),
    ("transactions", List(TRANSACTION, 0, None), "required"),
    ("emergency", List(OBJECT_OF_AN_EMERGENCY, 1, None), "optional"),
], [
    (f"The sizes of its transactions add up to {number(LIMITS['block_bytes'])} bytes at most.", _block_size),
    ("`txs_root` is the root of the identifiers of its transactions, in the order of the list.", _txs_root),
    ("`witness_root` is the root of their witness leaves, in the same order.", _witness_root),
    ("`emergency_root` and `emergency` are present together, and the root is a tree of section 4.4 of the note over "
     "the canonical JSON of each object, in the order of the list.", _emergency_together),
    ("With the canonical JSON of its objects of an emergency, the sizes of its transactions still add up to "
     f"{number(LIMITS['block_bytes'])} bytes at most.", _size_with_emergency),
])


def _certificate_of(pair, cx, where):
    header, certificate = pair["block"]["header"], pair["certificate"]
    there = _join(where, "certificate")
    if certificate["kind"] != "endorse":
        refuse("inconsistent", there, "not a certificate of endorsements")
    if certificate["level"] != header["level"]:
        refuse("inconsistent", there, "not the level of the block")
    if certificate["block_hash"] != block_hash(cx.network_id, header).hex():
        refuse("inconsistent", there, "not the hash of the block")
    if certificate["round"] < header["payload_round"]:
        refuse("inconsistent", there, "a round before the payload round")


FINAL_BLOCK = Obj("final block", [
    ("block", BLOCK, "required"),
    ("certificate", CERTIFICATE, "required"),
], [
    ("The certificate is of the kind `endorse`, for the level and the hash of the block, "
     "at a round that is not lower than `payload_round`.", _certificate_of),
])


# ---------------------------------------------------------------------------
# Frames
# ---------------------------------------------------------------------------

def _proposal_names_block(frame, cx, where):
    header, message = frame["block"]["header"], frame["proposal"]
    if message["level"] != header["level"]:
        refuse("inconsistent", _join(where, "proposal.level"), "not the level of the block")
    if message["block_hash"] != block_hash(cx.network_id, header).hex():
        refuse("inconsistent", _join(where, "proposal.block_hash"), "not the hash of the block")


def _proof_with_valid_round(frame, cx, where):
    if ("valid_round" in frame["proposal"]) != ("proof" in frame):
        refuse("inconsistent", where, "valid_round and proof go together")


def _new_payload(frame, cx, where):
    message = frame["proposal"]
    if "valid_round" not in message and frame["block"]["header"]["payload_round"] != message["round"]:
        refuse("inconsistent", _join(where, "proposal.round"), "a new payload is proposed at its payload round")


def _payload_proposed_again(frame, cx, where):
    message = frame["proposal"]
    if "valid_round" not in message:
        return
    if frame["block"]["header"]["payload_round"] > message["valid_round"]:
        refuse("inconsistent", _join(where, "proposal.valid_round"), "a valid round before the payload round")
    proof = frame["proof"]
    if (proof["kind"], proof["level"], proof["round"], proof["block_hash"]) != (
            "preendorse", message["level"], message["valid_round"], message["block_hash"]):
        refuse("inconsistent", _join(where, "proof"), "not the certificate of pre-endorsements of the valid round")


def _blocks_frame(frame, cx, where):
    levels = [pair["block"]["header"]["level"] for pair in frame["blocks"]]
    if any(b != a + 1 for a, b in zip(levels, levels[1:])):
        refuse("inconsistent", _join(where, "blocks"), "levels that do not follow one another")


def _range(frame, cx, where):
    if frame["to"] < frame["from"]:
        refuse("inconsistent", _join(where, "to"), "lower than from")


_FRAME_KINDS = ("hello", "proposal", "consensus", "block", "transaction", "get_blocks", "blocks")
_KIND = ("kind", Choice(_FRAME_KINDS), "required")

FRAMES = {
    "hello": Obj("hello", [
        _KIND,
        ("network_id", NETWORK, "required"),
        ("level", LEVEL, "required"),
    ]),
    "proposal": Obj("proposal", [
        _KIND,
        ("block", BLOCK, "required"),
        ("proposal", PROPOSE, "required"),
        ("proof", CERTIFICATE, "optional"),
    ], [
        ("`proposal` names the level and the hash of the block.", _proposal_names_block),
        ("`proof` is present exactly when `proposal` has a `valid_round`.", _proof_with_valid_round),
        ("Without `valid_round`, `payload_round` is the round of `proposal`.", _new_payload),
        ("With it, `payload_round` is not higher than `valid_round`, and `proof` is of the kind `preendorse`, "
         "for the level and the hash of the block, at the round `valid_round`.", _payload_proposed_again),
    ]),
    "consensus": Obj("consensus", [
        _KIND,
        ("msg", VOTE, "required"),
    ]),
    "block": Obj("block", [
        _KIND,
        ("block", BLOCK, "required"),
        ("certificate", CERTIFICATE, "required"),
    ], FINAL_BLOCK.rules),
    "transaction": Obj("transaction", [
        _KIND,
        ("tx", TRANSACTION, "required"),
    ]),
    "get_blocks": Obj("get_blocks", [
        _KIND,
        ("from", Int(1, INT_MAX), "required"),
        ("to", Int(1, INT_MAX), "required"),
    ], [
        ("`to` is not lower than `from`.", _range),
    ]),
    "blocks": Obj("blocks", [
        _KIND,
        ("blocks", List(FINAL_BLOCK, 0, None), "required"),
    ], [
        ("The levels of the blocks follow one another, each one more than the one before.", _blocks_frame),
    ]),
}


class Frame(Variants):
    """A frame between peers. Its size is that of its canonical encoding,
    checked before anything else is."""

    def check(self, value, cx, where):
        if isinstance(value, dict):
            try:
                size = len(ref.canonical_json(value))
            except ValueError as exc:
                refuse("wrong_type", where, str(exc))
            if size > LIMITS["frame_bytes"]:
                refuse("too_long", where, f"a frame of {number(size)} bytes")
        super().check(value, cx, where)


FRAME = Frame("frame", "kind", FRAMES)


class AnyJson(Type):
    """Any value of canonical JSON: what the reception of a text checks
    before any schema is applied."""

    json = "any"

    def check(self, value, cx, where):
        try:
            ref.canonical_json(value)
        except ValueError as exc:
            refuse("wrong_type", where, str(exc))

    def words(self):
        return "any value of canonical JSON"


SCHEMAS: dict[str, Type] = {
    "json": AnyJson(),
    "transaction": TRANSACTION,
    "vote": VOTE,
    "propose message": PROPOSE,
    "certificate": CERTIFICATE,
    "header": HEADER,
    "block": BLOCK,
    "final block": FINAL_BLOCK,
    "frame": FRAME,
}


# ---------------------------------------------------------------------------
# The four bytes of a frame (section 9.8)
# ---------------------------------------------------------------------------

def frame_prefix(size: int) -> bytes:
    """The four bytes that travel before a frame whose canonical JSON is
    `size` bytes: that number, most significant byte first. They are not
    part of what they count."""
    return size.to_bytes(4, "big")


def announced(prefix: bytes) -> int:
    """How many bytes of canonical JSON follow the four bytes `prefix`, as
    a node reads them: an integer without a sign, most significant byte
    first. Raises Refused when they announce more than a frame can hold:
    the node reads no further. The bound is on what follows, so the four
    bytes themselves are not counted."""
    size = int.from_bytes(prefix, "big")
    if size > LIMITS["frame_bytes"]:
        refuse("too_long", "", f"a frame of {number(size)} bytes")
    return size


# ---------------------------------------------------------------------------
# A request for blocks and its answer (section 9.8)
# ---------------------------------------------------------------------------
# A schema checks one frame. An answer is also the answer to a request: the
# rules below tie the two frames together. Two of them can be checked by the
# node that asked, on the levels it receives; the two others say what the
# node that answers does with the blocks it holds.

BLOCKS_FRAME_BYTES = len(ref.canonical_json({"kind": "blocks", "blocks": []}))     # 29: a frame that holds no block


def _starts_at_from(first: int, last: int, levels: list[int]) -> bool:
    return not levels or levels[0] == first


def _stays_within_to(first: int, last: int, levels: list[int]) -> bool:
    return all(level <= last for level in levels)


ANSWER_RULES: list[tuple[str, Callable[[int, int, list[int]], bool]]] = [
    ("When the answer holds blocks, the first one is the block of level `from`.", _starts_at_from),
    ("It holds no block above `to`.", _stays_within_to),
]
ANSWERING_RULES = [
    "It holds every block the node has from `from` upward, in order, as far as the first of three things: a level "
    "the node does not hold, the level `to`, or a block that would take the frame beyond its bound. A node never "
    "leaves a level out to send a later one.",
    "An empty list says that the node does not hold the block of level `from`. It says nothing of the levels "
    "after it.",
]


def answer(held: Mapping[int, int], first: int, last: int) -> list[int]:
    """The levels of the blocks a node sends in answer to a `get_blocks`
    from `first` to `last`. `held` gives, for each level the node holds,
    the bytes of its final block in canonical JSON, as it stands in the
    frame.

    The longest run of levels that starts at `first`, goes no further than
    `last`, has no gap, and keeps the frame within its bound. A frame that
    holds no block is 29 bytes; each block adds its bytes, and each block
    after the first one byte more, a comma."""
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


def answer_verdict(first: int, last: int, levels: list[int]) -> str:
    """`accepted`, or the code of the rule that refuses a `blocks` frame
    whose blocks are of the levels `levels` as the answer to a `get_blocks`
    from `first` to `last`: the rule of the frame itself, then the rules
    that tie it to the request."""
    follow = all(b == a + 1 for a, b in zip(levels, levels[1:]))
    if follow and all(holds(first, last, levels) for _, holds in ANSWER_RULES):
        return "accepted"
    return "inconsistent"


def check_answer(request: dict, reply: dict, network_id: bytes) -> None:
    """Raises Refused unless `reply`, a `blocks` frame, is an answer to
    `request`, a `get_blocks` frame, on this network. Each frame is checked
    against its schema first."""
    check("frame", request, network_id)
    check("frame", reply, network_id)
    if request["kind"] != "get_blocks" or reply["kind"] != "blocks":
        refuse("inconsistent", "kind", "not a request for blocks and its answer")
    levels = [pair["block"]["header"]["level"] for pair in reply["blocks"]]
    for sentence, holds in ANSWER_RULES:
        if not holds(request["from"], request["to"], levels):
            refuse("inconsistent", "blocks", sentence)


# ---------------------------------------------------------------------------
# Chapter 2: what is kept (sections 9.12 to 9.16)
# ---------------------------------------------------------------------------
# The state, the account of the state trie, the key registry, the genesis.
# A schema of chapter 1 checks one object that travels. A state does not
# travel: its schema says what a state of structure version 1 is, and the
# rules that tie its tables together can all be checked on the state alone.

BALLOT = Choice(("yes", "no", "abstain"))
BALLOTS = Map(ADDRESS, BALLOT, 0, LIMITS["validators"])
STILL_HELD = Int(0, ROUND_MAX, "in blocks")       # a period that can be none at all
SPACING = Int(1, ROUND_MAX, "in seconds")         # the least time between two blocks: never none at all
LATENESS = Int(1, ROUND_MAX, "in seconds")        # how far behind a clock a first proposal may be dated
LENGTH_MS = Int(1, ROUND_MAX, "in milliseconds")  # a length of time: never none at all
EXECUTIONS = Int(1, ROUND_MAX, "in a block")      # executions of the language: never none at all
ADDED_BYTES = Int(1, ROUND_MAX, "in bytes")       # what contracts add to a state: never none at all


def _tranches_add_up(holding, cx, where):
    levels = [tranche["level"] for tranche in holding["tranches"]]
    if any(b <= a for a, b in zip(levels, levels[1:])):
        refuse("inconsistent", _join(where, "tranches"), "levels that do not grow")
    if holding["amount"] != sum(tranche["amount"] for tranche in holding["tranches"]):
        refuse("inconsistent", _join(where, "amount"), "not the sum of the tranches")


_TRANCHES = ("`amount` is the sum of the amounts of `tranches`, whose levels grow.", _tranches_add_up)

CONTRACT = Obj("contract", [
    ("code", CODE, "required"),
    ("storage", FIELDS, "required"),
])



def _with_its_backup_key(entry, cx, where):
    if "backup_key" not in entry and ref.key_of_text(entry["public_key"])[0] == 1:
        refuse("inconsistent", _join(where, "backup_key"), "a key of scheme 1 without its backup key")


KEY_ENTRY = Obj("key entry", [
    ("from", LEVEL, "required"),
    ("public_key", SCHEME_KEY, "required"),
    ("backup_key", BACKUP_KEY, "optional"),
], [
    ("An entry without `backup_key` holds a key of scheme 2 or 3.", _with_its_backup_key),
])

VALIDATOR = Obj("validator", [
    ("address", ADDRESS, "required"),
    ("stake", POSITIVE, "required"),
])

TRANCHE = Obj("tranche", [
    ("level", LEVEL, "required"),
    ("amount", POSITIVE, "required"),
])

DELEGATION = Obj("delegation", [
    ("validator", ADDRESS, "required"),
    ("amount", POSITIVE, "required"),
    ("tranches", List(TRANCHE, 1, None), "required"),
    ("ends_at", LEVEL, "optional"),
], [_TRANCHES])

UNBONDING = Obj("unbonding delegation", [
    ("delegator", ADDRESS, "required"),
    ("validator", ADDRESS, "required"),
    ("amount", POSITIVE, "required"),
    ("tranches", List(TRANCHE, 1, None), "required"),
    ("unbonding_from", LEVEL, "required"),
    ("release_at", LEVEL, "required"),
], [_TRANCHES])


def _revoked_after_issued(attestation, cx, where):
    if "revoked_at" in attestation and attestation["revoked_at"] < attestation["issued_at"]:
        refuse("inconsistent", _join(where, "revoked_at"), "before issued_at")


def _slashed_holds_nothing(attestation, cx, where):
    if attestation["slashed"] and attestation["bond"] != 0:
        refuse("inconsistent", _join(where, "bond"), "a slashed attestation that holds a bond")


ATTESTATION = Obj("attestation", [
    ("issuer", ADDRESS, "required"),
    ("schema_id", SCHEMA_NAME, "required"),
    ("subject", SUBJECT, "required"),
    ("claim", CLAIM, "required"),
    ("bond", AMOUNT, "required"),
    ("issued_at", LEVEL, "required"),
    ("revoked_at", LEVEL, "optional"),
    ("slashed", Bool(), "required"),
], [
    ("`revoked_at` is not lower than `issued_at`.", _revoked_after_issued),
    ("An attestation that is slashed holds no bond.", _slashed_holds_nothing),
])

SLASHED_VOTE = Obj("slashed vote", [
    ("validator", ADDRESS, "required"),
    ("kind", Choice(("preendorse", "endorse")), "required"),
    ("level", LEVEL, "required"),
    ("round", ROUND, "required"),
])

PENDING_SLASH = Obj("pending slash", [
    ("validator", ADDRESS, "required"),
    ("offence", LEVEL, "required"),
    ("reporter", ADDRESS, "required"),
    ("due", LEVEL, "required"),
    ("ended_from", LEVEL, "optional"),
])

DOUBLE_VOTE = Obj("double vote", [
    ("voter", ADDRESS, "required"),
    ("phase", Choice(("exploration", "adoption")), "required"),
    ("level", LEVEL, "required"),
    ("reported", Bool(), "required"),
])

PROTOCOL_PHASES = ("submitted", "exploration", "cooldown", "adoption", "activated", "rejected", "closed")
TREASURY_PHASES = ("submitted", "voting", "passed", "executed", "rejected", "closed")
OVER = {"protocol": ("activated", "rejected", "closed"), "treasury": ("executed", "rejected", "closed")}


def _over_or_bonded(track: str) -> Rule:
    first, second, third = OVER[track]

    def check(proposal, cx, where):
        over = proposal["phase"] in OVER[track]
        if ("ended_at" in proposal) != over:
            refuse("inconsistent", _join(where, "ended_at"), "present exactly when the proposal is over")
        if ("bond" in proposal) == over:
            refuse("inconsistent", _join(where, "bond"), "present exactly when the proposal is not over")

    return (f"`ended_at` is present exactly when `phase` is `{first}`, `{second}` or `{third}`, "
            "and `bond` exactly when it is not.", check)


def _double_votes(proposal, cx, where):
    seen = set()
    for i, double in enumerate(proposal["double_votes"]):
        pair = (double["voter"], double["phase"])
        if pair in seen:
            refuse("inconsistent", _join(where, f"double_votes.{i}"), "a second double vote of a voter in a phase")
        seen.add(pair)
        if double["voter"] not in proposal[double["phase"] + "_votes"]:
            refuse("inconsistent", _join(where, f"double_votes.{i}"), "a double vote without a vote")


PROTOCOL_PROPOSAL = Obj("protocol proposal", [
    ("proposal_id", HASH, "required"),
    ("submitter", ADDRESS, "required"),
    ("payload", PROTOCOL_PAYLOAD, "required"),
    ("submitted_at", LEVEL, "required"),
    ("phase", Choice(PROTOCOL_PHASES), "required"),
    ("ended_at", LEVEL, "optional"),
    ("exploration_votes", BALLOTS, "required"),
    ("adoption_votes", BALLOTS, "required"),
    ("double_votes", List(DOUBLE_VOTE, 0, 2 * LIMITS["validators"]), "required"),
    ("bond", AMOUNT, "optional"),
], [
    _over_or_bonded("protocol"),
    ("A voter has one double vote in a phase at most, and a vote in that phase.", _double_votes),
])

def _released_while_it_waits(proposal, cx, where):
    if "released_by" in proposal and proposal["phase"] != "passed":
        refuse("inconsistent", _join(where, "released_by"), "on a proposal that does not wait")


TREASURY_PROPOSAL = Obj("treasury proposal", [
    ("proposal_id", HASH, "required"),
    ("submitter", ADDRESS, "required"),
    ("payload", TREASURY_PAYLOAD, "required"),
    ("submitted_at", LEVEL, "required"),
    ("phase", Choice(TREASURY_PHASES), "required"),
    ("ended_at", LEVEL, "optional"),
    ("votes", BALLOTS, "required"),
    ("released_by", ADDRESS, "optional"),
    ("bond", AMOUNT, "optional"),
], [
    _over_or_bonded("treasury"),
    ("`released_by` is present only when `phase` is `passed`.", _released_while_it_waits),
])

GOVERNANCE = Obj("governance", [
    ("protocol", List(PROTOCOL_PROPOSAL, 0, None), "required"),
    ("treasury", List(TREASURY_PROPOSAL, 0, None), "required"),
])


def _bounds_in_order(parameters, cx, where):
    if parameters["i_min_ppm"] > parameters["i_max_ppm"]:
        refuse("inconsistent", _join(where, "i_min_ppm"), "above i_max_ppm")


# The most a transaction pays to the fee floor, in mukrn: 100 KRN. The largest transaction a block can carry has
# as many bytes as a transaction may, since `max_block_bytes` is never lower.
FEE_FLOOR_CAP = 100_000_000


def largest_floor(values: Mapping[str, int]) -> int:
    """The floor of the largest transaction a block can carry, by the two
    values of the floor that `values` holds, 0 for one it does not hold."""
    return values.get("fee_floor_base", 0) + values.get("fee_floor_per_byte", 0) * LIMITS["transaction_bytes"]


def _floor_within_its_cap(parameters, cx, where):
    if largest_floor(parameters) > FEE_FLOOR_CAP:
        refuse("inconsistent", _join(where, "fee_floor_per_byte"), "a floor above 100,000,000")


# The nine parameters a protocol proposal can change (section 9.5), each one
# with the range it has there. In the state every one of them has a value.
STATE_PARAMETERS = Obj("state parameters", [(name, type_, "required") for name, type_, _ in PARAMETERS.fields], [
    ("`i_min_ppm` is not above `i_max_ppm`.", _bounds_in_order),
    (f"`fee_floor_base` plus {number(LIMITS['transaction_bytes'])} times `fee_floor_per_byte`, the floor of the "
     f"largest transaction, is not above {number(FEE_FLOOR_CAP)}.", _floor_within_its_cap),
])


def boundary_of(constants: Mapping[str, int], level: int) -> int:
    """The boundary of a level: the first multiple of the period of the
    weights that is not below that level plus the wait. What the block of a
    level asks of the weights is done there."""
    period = constants["weight_period_blocks"]
    periods, over = divmod(level + constants["backup_key_delay_blocks"], period)
    return (periods + 1 if over else periods) * period


def last_boundary(constants: Mapping[str, int], level: int) -> int:
    """The last multiple of the period of the weights that is not above a level: the level of the last snapshot."""
    return level // constants["weight_period_blocks"] * constants["weight_period_blocks"]


def _whole_epochs(constants, cx, where):
    if constants["weight_period_blocks"] % constants["epoch_blocks"] != 0:
        refuse("inconsistent", _join(where, "weight_period_blocks"), "not a number of epochs")


def _one_epoch_longer(constants, cx, where):
    longest = max(constants["backup_key_delay_blocks"], constants["declaration_blocks"])
    if constants["weight_period_blocks"] - longest < constants["epoch_blocks"]:
        refuse("inconsistent", _join(where, "weight_period_blocks"), "less than an epoch above what it is to cover")


def _unbonding_covers_a_late_report(constants, cx, where):
    """What stopped weighing is counted by the weights of the period before
    for a period, and the last offence they back is reported a window after
    that period: the delegation is still there. It is there all the more for
    the report of an offence of the last level at which it weighed, and the
    slash of that report holds it from there."""
    if constants["delegation_unbonding_blocks"] - constants["report_window_blocks"] < \
            constants["weight_period_blocks"]:
        refuse("inconsistent", _join(where, "delegation_unbonding_blocks"), "too short")


def _others_can_release(constants, cx, where):
    """Past this delay a payment that waits can be released without the
    first guardian: the delay ends before the wait does, or with it."""
    if constants["guardian_delay_blocks"] > constants["treasury_release_blocks"]:
        refuse("inconsistent", _join(where, "guardian_delay_blocks"), "above treasury_release_blocks")


CONSTANTS = Obj("constants", [
    ("epoch_blocks", PERIOD, "required"),
    ("weight_period_blocks", PERIOD, "required"),
    ("delegation_unbonding_blocks", PERIOD, "required"),
    ("report_window_blocks", PERIOD, "required"),
    ("attestation_unbonding_blocks", STILL_HELD, "required"),
    ("protocol_proposal_blocks", PERIOD, "required"),
    ("protocol_exploration_blocks", PERIOD, "required"),
    ("protocol_cooldown_blocks", PERIOD, "required"),
    ("protocol_adoption_blocks", PERIOD, "required"),
    ("treasury_proposal_blocks", PERIOD, "required"),
    ("treasury_vote_blocks", PERIOD, "required"),
    ("guardian_delay_blocks", PERIOD, "required"),
    ("treasury_release_blocks", PERIOD, "required"),
    ("protocol_bond", AMOUNT, "required"),
    ("treasury_bond", AMOUNT, "required"),
    ("backup_key_delay_blocks", PERIOD, "required"),
    ("min_block_seconds", SPACING, "required"),
    ("behind_seconds", LATENESS, "required"),
    ("declaration_blocks", PERIOD, "required"),
    ("emergency_round_ms", LENGTH_MS, "required"),
    ("creations_per_block", EXECUTIONS, "required"),
    ("calls_per_block", EXECUTIONS, "required"),
    ("contract_bytes_per_block", ADDED_BYTES, "required"),
    ("rescue_fee", POSITIVE, "required"),
    ("rescues_per_block", Int(1, ROUND_MAX), "required"),
    ("emergency_min_block_seconds", SPACING, "required"),
    ("exit_delay_blocks", PERIOD, "required"),
], [
    ("`weight_period_blocks` is a multiple of `epoch_blocks`.", _whole_epochs),
    ("`weight_period_blocks` is not lower than `epoch_blocks` plus `backup_key_delay_blocks`, nor than `epoch_blocks` "
     "plus `declaration_blocks`.", _one_epoch_longer),
    ("`delegation_unbonding_blocks` is not lower than `weight_period_blocks` plus `report_window_blocks`.",
     _unbonding_covers_a_late_report),
    ("`guardian_delay_blocks` is not above `treasury_release_blocks`.", _others_can_release),
])

# The phases a proposal goes through before it is over, and what each one
# adds to the level at which the one before it ended: `submitted_at` for the
# first one.
PHASES = {
    "protocol": (("submitted", "protocol_proposal_blocks"), ("exploration", "protocol_exploration_blocks"),
                 ("cooldown", "protocol_cooldown_blocks"), ("adoption", "protocol_adoption_blocks")),
    "treasury": (("submitted", "treasury_proposal_blocks"), ("voting", "treasury_vote_blocks"),
                 ("passed", "treasury_release_blocks")),
}


def phase_ends(track: str, proposal: dict, constants: dict) -> dict[str, int]:
    """The level at which each phase of a proposal ends: the block of that
    level moves the proposal on."""
    ends, level = {}, proposal["submitted_at"]
    for phase, blocks in PHASES[track]:
        level += constants[blocks]
        ends[phase] = level
    return ends


def phase_window(track: str, proposal: dict, constants: dict) -> tuple[int, int]:
    """The level at which the phase of a proposal that is not over started,
    and the level at which it ends."""
    start = proposal["submitted_at"]
    for phase, end in phase_ends(track, proposal, constants).items():
        if phase == proposal["phase"]:
            return start, end
        start = end
    raise ValueError("a proposal that is over")


def ended_in_time(track: str, proposal: dict, constants: dict) -> bool:
    """Whether a proposal that a vote or a guardian ended did so at a level at which it could.
    A protocol proposal ends with a vote. A treasury proposal ends with its
    vote when the vote rejects it; one that passed is released or cancelled
    by a guardian in a later block, or is rejected at the end of its wait."""
    ends = phase_ends(track, proposal, constants)
    if track == "treasury":
        first = ends["voting"] + (1 if proposal["phase"] == "executed" else 0)
        return first <= proposal["ended_at"] <= ends["passed"]
    if proposal["phase"] == "activated":
        return proposal["ended_at"] == ends["adoption"]
    return proposal["ended_at"] in (ends["exploration"], ends["adoption"])


# -- the rules of a state ----------------------------------------------------

def _listed(state: dict) -> list[str]:
    return [validator["address"] for validator in state["validators"]]


def _validators_once(state, cx, where):
    listed = _listed(state)
    if len(set(listed)) != len(listed):
        refuse("inconsistent", _join(where, "validators"), "an address twice")
    for name in ("consensus_set", "previous_consensus_set", "draw_weights"):
        if [entry["address"] for entry in state[name]] != listed:
            refuse("inconsistent", _join(where, name), "not the addresses of validators, in their order")


def _validators_have_keys(state, cx, where):
    for i, address in enumerate(_listed(state)):
        if address not in state["keys"]:
            refuse("inconsistent", _join(where, f"validators.{i}"), "a validator without a key")


def weighed(state: dict, snapshot: int, validator: str) -> int:
    """What the snapshot of a level counts of the delegations to a
    validator that stand: each tranche bonded a wait before it, or earlier."""
    last = snapshot - state["constants"]["backup_key_delay_blocks"]
    return sum(tranche["amount"] for delegation in state["delegations"].values()
               if delegation["validator"] == validator
               for tranche in delegation["tranches"] if tranche["level"] <= last)


def _weights_are_what_was_counted(state, cx, where):
    """A weight is collateral, and nothing else: the stake of a validator
    and what the last snapshot counted of the delegations to it. The
    weights of a state therefore add up to its supply at most."""
    snapshot = last_boundary(state["constants"], state["level"])
    stakes: dict[str, int] = {}
    for validator in state["validators"]:
        stakes.setdefault(validator["address"], validator["stake"])
    for i, entry in enumerate(state["consensus_set"]):
        address = entry["address"]
        if address in stakes and entry["stake"] != stakes[address] + weighed(state, snapshot, address):
            refuse("inconsistent", _join(where, f"consensus_set.{i}.stake"), "not the stake and what was counted")


def _one_kind(state, cx, where):
    """An address is an account or a contract, never both: a contract has
    no key. It has no nonce either, since an address that has sent a
    transaction has a key."""
    for address in state["contracts"]:
        if address in state["keys"]:
            refuse("inconsistent", _join(where, f"contracts.{address}"), "a contract that has a key")


def _treasury_has_no_key(state, cx, where):
    """Only a payment that was voted and released moves what the treasury
    holds: nobody signs for its address. It is then no validator, and it
    has sent nothing."""
    if state["treasury_address"] in state["keys"]:
        refuse("inconsistent", _join(where, "treasury_address"), "an address that has a key")


def _guardians_once(state, cx, where):
    if len(set(state["guardians"])) != len(state["guardians"]):
        refuse("inconsistent", _join(where, "guardians"), "an address twice")


def _guardians_only_guard(state, cx, where):
    """A guardian signs: it is an account, and not the treasury, which has
    no key. It is no validator either: the key of a validator is on a
    machine that signs all day, and that of a guardian is not."""
    listed = set(_listed(state))
    for i, guardian in enumerate(state["guardians"]):
        if guardian == state["treasury_address"] or guardian in state["contracts"] or guardian in listed:
            refuse("inconsistent", _join(where, f"guardians.{i}"), "the treasury, a contract or a validator")


def _who_has_a_key(state, cx, where):
    listed = set(_listed(state))
    for address in state["nonces"]:
        if address not in state["keys"]:
            refuse("inconsistent", _join(where, f"nonces.{address}"), "a nonce without a key")
    for address in state["keys"]:
        if address not in state["nonces"] and address not in listed:
            refuse("inconsistent", _join(where, f"keys.{address}"), "a key without a nonce, and not of a validator")


def _levels_of_keys(state, cx, where):
    for address, entries in state["keys"].items():
        levels = [entry["from"] for entry in entries]
        if any(b <= a for a, b in zip(levels, levels[1:])) or levels[-1] > state["level"] + 1:
            refuse("inconsistent", _join(where, f"keys.{address}"), "levels that do not grow, or one too far ahead")


def _first_key(state, cx, where):
    for address, entries in state["keys"].items():
        first = entries[0]
        scheme, public_key = ref.key_of_text(first["public_key"])
        if scheme == 3 or "backup_key" not in first or ref.account_address(
                cx.network_id, public_key, ref.backup_key_from_text(first["backup_key"]), scheme) != address:
            refuse("inconsistent", _join(where, f"keys.{address}.0"), "not the pair of keys whose hash is the address")


def key_parts(public_key: bytes) -> tuple[bytes, bytes]:
    """The two parts of a key of scheme 1: the ML-DSA part, its first 1,952
    bytes, and the ECDSA part, its last 97."""
    return public_key[:ref.MLDSA_PUBLIC_KEY_BYTES], public_key[ref.MLDSA_PUBLIC_KEY_BYTES:]


def bound_by_its_own_signature(entry: dict, started: list[int]) -> bool:
    """Whether the key of an entry signed what recorded it: a genesis, a
    first transaction or a rotation. A declaration and a rescue record a
    key that signs nothing then: an entry without a backup key, and the
    hybrid key that a rescue carries, `from` a level above that of the
    first emergency, whose level the last rotation by a hybrid key is
    `from` at most."""
    if "backup_key" not in entry:
        return False
    return ref.key_of_text(entry["public_key"])[0] != 1 or not started or entry["from"] <= started[0]


def recorded_already(keys: dict, holder: str, text: str, started: list[int]) -> bool:
    """Whether a key that signs what records it for an address is one that
    the address has had, or one that an address has recorded that way."""
    return any(entry["public_key"] == text and (address == holder or bound_by_its_own_signature(entry, started))
               for address, entries in keys.items() for entry in entries)


def _keys_once(state, cx, where):
    recorded: set[str] = set()
    started = departures(state)
    for address, entries in state["keys"].items():
        parts: tuple[set[bytes], set[bytes]] = (set(), set())
        backup_keys: set[bytes] = set()
        for i, entry in enumerate(entries):
            scheme, public_key = ref.key_of_text(entry["public_key"])
            signed = bound_by_its_own_signature(entry, started)
            if entry["public_key"] in [earlier["public_key"] for earlier in entries[:i]] or (
                    signed and entry["public_key"] in recorded):
                refuse("inconsistent", _join(where, f"keys.{address}.{i}"), "a key recorded twice")
            recorded |= {entry["public_key"]} if signed else set()
            for had, part in zip(parts, key_parts(public_key) if scheme == 1 else ()):
                if part in had:
                    refuse("inconsistent", _join(where, f"keys.{address}.{i}"), "a part of an earlier key")
                had.add(part)
            if "backup_key" not in entry:
                continue
            backup_key = ref.backup_key_from_text(entry["backup_key"])
            if backup_key in backup_keys:
                refuse("inconsistent", _join(where, f"keys.{address}.{i}"), "a backup key this address has had")
            if any(ref.backup_key_from_text(line["backup_key"]) == backup_key and line["level"] < entry["from"]
                   for line in state["emergency"]["backup_keys"].get(address, ())):
                refuse("inconsistent", _join(where, f"keys.{address}.{i}"),
                       "a backup key the record holds for this address before")
            backup_keys.add(backup_key)


def held(state: dict) -> int:
    """Everything that exists in a state, in mukrn: what accounts hold, and
    what is bonded."""
    return (sum(state["balances"].values())
            + sum(validator["stake"] for validator in state["validators"])
            + sum(delegation["amount"] for delegation in state["delegations"].values())
            + sum(leaving["amount"] for leaving in state["delegation_unbonding"])
            + sum(attestation["bond"] for attestation in state["attestations"].values())
            + sum(proposal.get("bond", 0) for track in PHASES for proposal in state["governance"][track]))


def _supply(state, cx, where):
    if state["total_supply"] != held(state):
        refuse("inconsistent", _join(where, "total_supply"), f"not the sum of what exists, {number(held(state))}")


def _delegations_name_validators(state, cx, where):
    listed = set(_listed(state))
    pairs = [(f"delegations.{delegator}", delegator, delegation["validator"])
             for delegator, delegation in state["delegations"].items()]
    pairs += [(f"delegation_unbonding.{i}", leaving["delegator"], leaving["validator"])
              for i, leaving in enumerate(state["delegation_unbonding"])]
    for there, delegator, validator in pairs:
        if validator not in listed or validator == delegator:
            refuse("inconsistent", _join(where, there), "not a validator other than the delegator")


def _nothing_ahead(state, cx, where):
    levels: list[tuple[str, int]] = []
    for delegator, delegation in state["delegations"].items():
        levels += [(f"delegations.{delegator}", tranche["level"]) for tranche in delegation["tranches"]]
    for i, leaving in enumerate(state["delegation_unbonding"]):
        levels += [(f"delegation_unbonding.{i}", leaving["unbonding_from"])]
        levels += [(f"delegation_unbonding.{i}", tranche["level"]) for tranche in leaving["tranches"]]
    for identifier, attestation in state["attestations"].items():
        levels += [(f"attestations.{identifier}", attestation[name]) for name in ("issued_at", "revoked_at")
                   if name in attestation]
    levels += [(f"consensus_slashes.{i}", vote["level"]) for i, vote in enumerate(state["consensus_slashes"])]
    for member in ("declarations", "withdrawals", "backup_keys"):
        levels += [(f"emergency.{member}.{holder}.{i}", entry["level"])
                   for holder, entries in state["emergency"][member].items() for i, entry in enumerate(entries)]
    levels += [(f"emergency.punished.{i}", offence["level"])
               for i, offence in enumerate(state["emergency"]["punished"]) if "level" in offence]
    for track in PHASES:
        for i, proposal in enumerate(state["governance"][track]):
            there = f"governance.{track}.{i}"
            levels += [(there, proposal["ended_at"])] if "ended_at" in proposal else []
            levels += [(there, double["level"]) for double in proposal.get("double_votes", [])]
    for there, level in levels:
        if level > state["level"]:
            refuse("inconsistent", _join(where, there), "a level above the level of the state")


def _reaches(constants, slash, holding, tranche):
    """Whether a slash takes from a tranche of a delegation to its
    validator, one that stands or one that is unbonding (section 9.17). A
    tranche has weighed before a level when its boundary is under it: a
    snapshot has counted it."""
    ended = holding.get("unbonding_from")
    if tranche["level"] <= slash["offence"] and (ended is None or slash["offence"] <= ended):
        return True
    if "ended_from" not in slash or ended is not None and ended < slash["ended_from"]:
        return False
    return boundary_of(constants, tranche["level"]) < (slash["due"] if ended is None else ended)


def _held_by_a_slash(constants, tables, leaving):
    """Whether a pending slash of its validator reaches a delegation that is unbonding."""
    return any(waiting["validator"] == leaving["validator"] and _reaches(constants, waiting, leaving, tranche)
               for waiting in tables["pending_slashes"] for tranche in leaving["tranches"])


def _what_is_past_is_held(state, cx, where):
    for i, entry in enumerate(state["delegation_unbonding"]):
        if entry["release_at"] <= state["level"] and not _held_by_a_slash(state["constants"], state, entry):
            refuse("inconsistent", _join(where, f"delegation_unbonding.{i}"), "it should have returned")


def _unbonding_ends(state, cx, where):
    period = state["constants"]["delegation_unbonding_blocks"]
    leaving = state["delegation_unbonding"]
    for i, entry in enumerate(leaving):
        if entry["release_at"] != entry["unbonding_from"] + period:
            refuse("inconsistent", _join(where, f"delegation_unbonding.{i}.release_at"), "not the level it is due")
        if last_boundary(state["constants"], entry["unbonding_from"]) != entry["unbonding_from"]:
            refuse("inconsistent", _join(where, f"delegation_unbonding.{i}.unbonding_from"), "not a boundary")
    if leaving != sorted(leaving, key=lambda entry: (entry["unbonding_from"], entry["delegator"])):
        refuse("inconsistent", _join(where, "delegation_unbonding"), "not in the order in which they ended")


def _ends_are_due_later(state, cx, where):
    for delegator, delegation in state["delegations"].items():
        if "ends_at" not in delegation:
            continue
        ends = delegation["ends_at"]
        if ends <= state["level"] or ends > boundary_of(state["constants"], state["level"]) \
                or last_boundary(state["constants"], ends) != ends:
            refuse("inconsistent", _join(where, f"delegations.{delegator}.ends_at"), "not the end of a delegation")


def _slashes_are_due_later(state, cx, where):
    constants, waits = state["constants"], state["pending_slashes"]
    for i, waiting in enumerate(waits):
        there, due = _join(where, f"pending_slashes.{i}"), waiting["due"]
        if due <= state["level"] or last_boundary(constants, due) != due \
                or due > boundary_of(constants, state["level"]):
            refuse("inconsistent", there + ".due", "not the level of a slash that waits")
        # Of the levels at which it can have been reported, the last one: the boundary of a level only grows with it.
        reported = min(state["level"], waiting["offence"] + constants["report_window_blocks"],
                       due - constants["backup_key_delay_blocks"])
        if reported < waiting["offence"] or boundary_of(constants, reported) != due:
            refuse("inconsistent", there + ".offence", "not an offence of the window of its report")
    if waits != sorted(waits, key=lambda waiting: waiting["due"]):
        refuse("inconsistent", _join(where, "pending_slashes"), "not in the order in which they bite")


def _slashes_that_wait_are_bounded(state, cx, where):
    named = [waiting["validator"] for waiting in state["pending_slashes"]]
    for validator in set(named):
        if named.count(validator) > LIMITS["pending_slashes_per_validator"]:
            refuse("inconsistent", _join(where, "pending_slashes"), f"too many against {validator}")


def _the_last_two_are_wide(state, cx, where):
    for validator in {waiting["validator"] for waiting in state["pending_slashes"]}:
        its_own = [i for i, waiting in enumerate(state["pending_slashes"]) if waiting["validator"] == validator]
        for i in its_own[LIMITS["pending_slashes_per_validator"] - WIDE:]:
            if "ended_from" not in state["pending_slashes"][i]:
                refuse("inconsistent", _join(where, f"pending_slashes.{i}"), "one of the last two, and not wide")


def _ended_from_a_report(state, cx, where):
    constants = state["constants"]
    window = constants["report_window_blocks"]
    for i, waiting in enumerate(state["pending_slashes"]):
        if "ended_from" not in waiting:
            continue
        # The level of its report: the one that gives `ended_from`; or for 0, the first one that leads to `due`, which
        # is then not above the window.
        report = waiting["ended_from"] + window
        if waiting["ended_from"] == 0:
            leads = waiting["due"] - constants["backup_key_delay_blocks"] - constants["weight_period_blocks"] + 1
            report = min(report, max(waiting["offence"], leads))
        if not waiting["offence"] <= report <= min(state["level"], waiting["offence"] + window) \
                or boundary_of(constants, report) != waiting["due"]:
            refuse("inconsistent", _join(where, f"pending_slashes.{i}.ended_from"), "of no report")


def _bonds_are_released(state, cx, where):
    period = state["constants"]["attestation_unbonding_blocks"]
    for identifier, attestation in state["attestations"].items():
        if "revoked_at" in attestation and attestation["revoked_at"] + period <= state["level"] \
                and attestation["bond"] != 0:
            refuse("inconsistent", _join(where, f"attestations.{identifier}.bond"), "a bond that is overdue")


def _slashed_votes(state, cx, where):
    window = state["constants"]["report_window_blocks"]
    seen = set()
    for i, vote in enumerate(state["consensus_slashes"]):
        offence = (vote["validator"], vote["kind"], vote["level"], vote["round"])
        if offence in seen:
            refuse("inconsistent", _join(where, f"consensus_slashes.{i}"), "the same vote twice")
        seen.add(offence)
        if vote["level"] + window <= state["level"]:
            refuse("inconsistent", _join(where, f"consensus_slashes.{i}"), "a vote too old to be kept")


def _slashed_since_the_departure(state, cx, where):
    for i, vote in enumerate(state["consensus_slashes"]):
        if any(vote["level"] <= level for level in departures(state)):
            refuse("inconsistent", _join(where, f"consensus_slashes.{i}"), "a vote of before the last departure")


def _proposals_in_order(state, cx, where):
    for track in PHASES:
        proposals = state["governance"][track]
        identifiers = [proposal["proposal_id"] for proposal in proposals]
        if len(set(identifiers)) != len(identifiers):
            refuse("inconsistent", _join(where, f"governance.{track}"), "an identifier twice")
        if any(b["submitted_at"] < a["submitted_at"] for a, b in zip(proposals, proposals[1:])):
            refuse("inconsistent", _join(where, f"governance.{track}"), "not in the order of submission")


def _bonds_of_proposals(state, cx, where):
    for track in PHASES:
        for i, proposal in enumerate(state["governance"][track]):
            if "bond" in proposal and proposal["bond"] != state["constants"][track + "_bond"]:
                refuse("inconsistent", _join(where, f"governance.{track}.{i}.bond"), "not the bond of its track")


def _phases_are_current(state, cx, where):
    for track in PHASES:
        for i, proposal in enumerate(state["governance"][track]):
            if proposal["phase"] in OVER[track]:
                continue
            start, end = phase_window(track, proposal, state["constants"])
            if not start <= state["level"] < end:
                refuse("inconsistent", _join(where, f"governance.{track}.{i}.phase"), "not the phase of this level")


def _over(state: dict):
    """The proposals of a state that are over, each with its track and where it stands."""
    for track in PHASES:
        for i, proposal in enumerate(state["governance"][track]):
            if proposal["phase"] in OVER[track] and "ended_at" in proposal:
                yield track, f"governance.{track}.{i}", proposal


def _released(state: dict):
    """The payments of a state that a guardian other than the first has released."""
    for i, proposal in enumerate(state["governance"]["treasury"]):
        if "released_by" in proposal:
            yield f"governance.treasury.{i}.released_by", proposal


def _released_by_another_guardian(state, cx, where):
    for there, proposal in _released(state):
        if proposal["released_by"] not in state["guardians"][1:]:
            refuse("inconsistent", _join(where, there), "not a guardian other than the first")


def _released_after_the_delay(state, cx, where):
    constants = state["constants"]
    for there, proposal in _released(state):
        voted = phase_ends("treasury", proposal, constants)["voting"]
        if voted + constants["guardian_delay_blocks"] > state["level"]:
            refuse("inconsistent", _join(where, there), "released before the delay had passed")


def _ended_in_time(state, cx, where):
    for track, there, proposal in _over(state):
        if proposal["phase"] != "closed" and not ended_in_time(track, proposal, state["constants"]):
            refuse("inconsistent", _join(where, there + ".ended_at"), "not a level at which it could end")


def _closed_by_a_departure(state, cx, where):
    for track, there, proposal in _over(state):
        if proposal["phase"] == "closed":
            until = max(phase_ends(track, proposal, state["constants"]).values())
            if not any(proposal["submitted_at"] < level <= until and level == proposal["ended_at"]
                       for level in departures(state)):
                refuse("inconsistent", _join(where, there + ".ended_at"), "no departure closed it there")


def _over_in_an_emergency(state, cx, where):
    if state["regimes"][-1]["regime"] == "emergency":
        for track in PHASES:
            for i, proposal in enumerate(state["governance"][track]):
                if proposal["phase"] not in OVER[track]:
                    refuse("inconsistent", _join(where, f"governance.{track}.{i}.phase"), "in progress in an emergency")


def _proposals_leave(state, cx, where):
    window = state["constants"]["report_window_blocks"]
    for _track, there, proposal in _over(state):
        if proposal["ended_at"] + window <= state["level"]:
            refuse("inconsistent", _join(where, there), "a proposal over for too long")


def _voters_are_validators(state, cx, where):
    """A double vote needs no check of its own: its voter has a vote in
    the same phase, which the table of the proposal requires."""
    listed = set(_listed(state))
    voters: list[tuple[str, str]] = []
    for i, proposal in enumerate(state["governance"]["protocol"]):
        there = f"governance.protocol.{i}"
        voters += [(there, voter) for name in ("exploration_votes", "adoption_votes") for voter in proposal[name]]
    for i, proposal in enumerate(state["governance"]["treasury"]):
        voters += [(f"governance.treasury.{i}", voter) for voter in proposal["votes"]]
    voters += [(f"{name}.{i}", entry["validator"]) for name in ("consensus_slashes", "pending_slashes")
               for i, entry in enumerate(state[name])]
    for there, voter in voters:
        if voter not in listed:
            refuse("inconsistent", _join(where, there), "not a validator")


class _HashText(Type):
    """A key or a signature of FIPS 205 of an emergency in its one text
    form (note, section 5): its prefix, then its bytes in base64url."""

    json = "string"

    def __init__(self, prefix: str, size: int, rule: str) -> None:
        self.prefix, self.size, self.rule = prefix, size, rule

    def check(self, value, cx, where):
        text = _string(value, where)
        try:
            ref._decode_text(text, self.prefix, self.size)
        except ValueError as exc:
            refuse(self.rule, where, str(exc))

    def words(self):
        return f"`{self.prefix}` and {number(self.size)} bytes in base64url"


class _Silence(Type):
    """What the record of an emergency keeps of a pair that silenced a
    validator: the table `silence` of the chapter of an emergency, read
    here as kern.emergency reads it, the validator and the crisis of the
    pair."""

    json = "object"
    NAME = "silence"
    MEMBERS: dict[str, Type] = {"validator": ADDRESS, "crisis": Int(1, 2**32 - 1)}

    def check(self, value, cx, where):
        if not isinstance(value, dict):
            refuse("wrong_type", where, "an object")
        for member in value:
            if member not in self.MEMBERS:
                refuse("unknown_field", _join(where, member), f"not a field of {self.NAME}")
        for member, type_ in self.MEMBERS.items():
            if member not in value:
                refuse("missing_field", _join(where, member), f"required in {self.NAME}")
            type_.check(value[member], cx, _join(where, member))

    def words(self):
        return f"a {self.NAME} of the record of an emergency"


class _IncludedWithdrawal(_Silence):
    """What the record of an emergency keeps of a withdrawal a block
    included: the table `included withdrawal` of the chapter of an
    emergency, read here as kern.emergency reads it."""

    NAME = "included withdrawal"
    MEMBERS = {"level": LEVEL, "crisis": Int(1, 2**32 - 1), "sequence": Int(0, 2**32 - 1), "backup_key": BACKUP_KEY,
               "emergency_key": _HashText("kpk3.", 48, "bad_key"), "new_backup_key": BACKUP_KEY}


class _BackupKeyLine(_Silence):
    """A line of the table of backup keys of an address: the table `backup
    key line` of the chapter of an emergency. The rule of `keys` reads its
    level and its key."""

    NAME = "backup key line"
    ROLES = ("signed", "named")
    MEMBERS = {"level": LEVEL, "backup_key": BACKUP_KEY, "role": Choice(ROLES)}


class _Offence(_Silence):
    """What the record of an emergency keeps of a fault of the instance
    already punished: the table `offence` of the chapter of an emergency."""

    NAME = "offence"
    MEMBERS = {"validator": ADDRESS, "kind": Choice(("preendorse", "endorse")), "crisis": Int(1, 2**32 - 1),
               "level": LEVEL, "round": ROUND}
    EITHER = ("crisis", "level")

    def check(self, value, cx, where):
        given = value if not isinstance(value, dict) else {
            **{name: 1 for name in self.EITHER if name not in value}, **value}
        super().check(given, cx, where)
        if sum(name in value for name in self.EITHER) != 1:
            refuse("inconsistent", _join(where, "level"), "a crisis or a level, and not both")


class _Anchor(_Silence):
    """The anchor of a declaration: the table `anchor` of the chapter of an
    emergency."""

    NAME = "anchor"
    MEMBERS = {"level": LEVEL, "round": ROUND, "block_hash": HASH}


class _Declaration(_Silence):
    """The declaration of a validator: the table `declaration` of the
    chapter of an emergency, its emergency key of scheme 3 and the
    signature of its backup key in their text forms."""

    NAME = "declaration"
    MEMBERS = {"kind": Choice(("declaration",)), "validator": ADDRESS, "crisis": Int(1, 2**32 - 1),
               "sequence": Int(0, 2**32 - 1), "anchor": _Anchor(), "emergency_key": _HashText("kpk3.", 48, "bad_key"),
               "signature": _HashText("ksig2.", 16_224, "bad_signature")}


class _KeptDeclaration(_Declaration):
    """A declaration as the record keeps it: the table `declaration`, whose
    signature leaves once the declaration is withdrawn."""

    NAME = "kept declaration"

    def check(self, value, cx, where):
        withdrawn = isinstance(value, dict) and "signature" not in value
        given = {**value, "signature": "ksig2." + "A" * 21_632} if withdrawn else value
        super().check(given, cx, where)


class _IncludedDeclaration(_Silence):
    """What the record of an emergency keeps of a declaration a block
    included: the table `included declaration` of the chapter of an
    emergency."""

    NAME = "included declaration"
    MEMBERS = {"level": LEVEL, "backup_key": BACKUP_KEY, "declaration": _KeptDeclaration()}


class _EmergencyRecord(Type):
    """What a state retains of an emergency: the record of section 9.31,
    whose tables are those of the chapter of an emergency, which
    tests/test_emergency_vectors.py holds to its own module. This
    reference reads its nine members, each entry of its maps and lists
    with the form that chapter writes, and the rules of that table."""

    json = "object"
    MEMBERS = {"crisis": Int(1, 2**32 - 1), "checkpoint": HASH,
               "declarations": Map(ADDRESS, List(_IncludedDeclaration(), 1, 65), 0, LIMITS["validators"]),
               "withdrawals": Map(ADDRESS, List(_IncludedWithdrawal(), 1, 64), 0, LIMITS["validators"]),
               "backup_keys": Map(ADDRESS, List(_BackupKeyLine(), 1, 256), 0, LIMITS["validators"]),
               "silenced": List(_Silence(), 0, LIMITS["validators"]),
               "punished": List(_Offence(), 0, 16_384),
               "exit_votes": Map(ADDRESS, LEVEL, 0, LIMITS["validators"]), "exit_level": LEVEL}

    def check(self, value, cx, where):
        if not isinstance(value, dict):
            refuse("wrong_type", where, "an object")
        for member in value:
            if member not in self.MEMBERS:
                refuse("unknown_field", _join(where, member), "not a field of emergency record")
        for member, type_ in self.MEMBERS.items():
            if member in value:
                type_.check(value[member], cx, _join(where, member))
            elif member != "exit_level":
                refuse("missing_field", _join(where, member), "required in emergency record")
        for holder, entries in value["declarations"].items():
            for position, entry in enumerate(entries):
                if entry["declaration"]["validator"] != holder:
                    refuse("inconsistent", _join(where, f"declarations.{holder}.{position}.declaration.validator"),
                           "not the validator it is kept under")
        kept = [(silence["validator"], silence["crisis"]) for silence in value["silenced"]]
        if len(set(kept)) != len(kept):
            refuse("inconsistent", _join(where, "silenced"), "a validator named twice for one crisis")
        # The traces of the crisis, then the table.
        for member in ("declarations", "withdrawals"):
            for holder, entries in value[member].items():
                for position, entry in enumerate(entries):
                    if entry.get("declaration", entry)["crisis"] != value["crisis"]:
                        refuse("inconsistent", _join(where, f"{member}.{holder}.{position}"), "of another crisis")
        for holder, entries in value["declarations"].items():
            gone = [withdrawal["sequence"] for withdrawal in value["withdrawals"].get(holder, ())]
            for position, entry in enumerate(entries):
                if ("signature" in entry["declaration"]) == (entry["declaration"]["sequence"] in gone):
                    refuse("inconsistent", _join(where, f"declarations.{holder}.{position}.declaration.signature"),
                           "until the declaration is withdrawn, and no longer")
            if len([entry for entry in entries if "signature" in entry["declaration"]]) > 1:
                refuse("inconsistent", _join(where, f"declarations.{holder}"), "two declarations that stand")
        # The numbers of each validator: the events of its declarations and withdrawals, by level, in one line.
        for holder, gone in value["withdrawals"].items():
            for position, entry in enumerate(gone):
                earlier = [before["level"] for before in gone[:position]]
                if entry["sequence"] != len(earlier) or max(earlier, default=-1) >= entry["level"]:
                    refuse("inconsistent", _join(where, f"withdrawals.{holder}.{position}"),
                           "not the withdrawal of the next number, at a higher level")
        for holder, entries in value["declarations"].items():
            closed = {entry["sequence"]: entry["level"] for entry in value["withdrawals"].get(holder, ())}
            numbers = [entry["declaration"]["sequence"] for entry in entries]
            for position, (number, entry) in enumerate(zip(numbers, entries)):
                if number in numbers[:position] or number < max(numbers[:position], default=0) \
                        or number and closed.get(number - 1, entry["level"] + 1) > entry["level"] \
                        or closed.get(number, entry["level"]) < entry["level"]:
                    refuse("inconsistent", _join(where, f"declarations.{holder}.{position}"),
                           "a declaration that is not between the two withdrawals around its number")
        for holder, lines in value["backup_keys"].items():
            # The lines of one block, read as a word: `s` for a key that signed, `n` for a key that was named.
            word = ""
            for position, line in enumerate(lines):
                before = lines[position - 1] if position else {"level": -1}
                word = (word if before["level"] == line["level"] else "") + line["role"][0]
                named = word.endswith("ns") and before["backup_key"] != line["backup_key"]
                if line["level"] < before["level"] or word not in ("s", "n", "sn", "ns", "sns") or named:
                    refuse("inconsistent", _join(where, f"backup_keys.{holder}.{position}"),
                           "before the line it follows")
        if value.get("exit_level", INT_MAX + 1) <= max(value["exit_votes"].values(), default=INT_MAX):
            refuse("inconsistent", _join(where, "exit_level"), "an exit without a vote, or before one")

    def words(self):
        return "the record of an emergency of section 9.31"

    def depth(self):
        return 6                                # the record, a map, a list, an entry, its declaration, its anchor


EMERGENCY_RECORD = Named("emergency record", _EmergencyRecord())
FIRST_RECORD = {"crisis": 1, "checkpoint": "0" * 96, "declarations": {}, "withdrawals": {}, "backup_keys": {},
                "silenced": [], "punished": [], "exit_votes": {}}

# -- the regimes and the schemes -------------------------------------------

LIMITS_OF_CONTINUITY = {"regimes": 3_073}                 # the genesis, then three passages for each of 1,024 crises
REGIME = Obj("regime", [
    ("regime", Choice(("normal", "emergency", "exit")), "required"),
    ("level", LEVEL, "required"),
    ("crisis", Int(0, 2**32 - 1), "required"),
    ("first_block", HASH, "optional"),
])

SCHEME = Obj("scheme", [
    ("scheme", Int(1, 255), "required"),
    ("status", Choice(("active", "emergency_only", "retired")), "required"),
    ("retired_at", LEVEL, "optional"),
])
FIRST_REGIMES = [{"regime": "normal", "level": 0, "crisis": 0}]
FIRST_SCHEMES = [{"scheme": 1, "status": "active"}, {"scheme": 2, "status": "emergency_only"},
                 {"scheme": 3, "status": "emergency_only"}]


def departures(state: dict) -> list[int]:
    """The levels at which an emergency of the history started."""
    return [entry["level"] for entry in state["regimes"] if entry["regime"] == "emergency"]


def _regimes_go_forward(state, cx, where):
    """One regime after the other, in one order: normal, emergency, exit,
    and normal again; each emergency is a new crisis."""
    order, crisis, last = ("normal", "emergency", "exit"), 0, -1
    for i, entry in enumerate(state["regimes"]):
        regime = order[i % 3]
        crisis += regime == "emergency"
        if entry["regime"] != regime or entry["crisis"] != crisis or entry["level"] <= last or (
                entry["level"] != 0 if i == 0 else entry["level"] > state["level"]):
            refuse("inconsistent", _join(where, f"regimes.{i}"), "not the regime that comes there")
        last = entry["level"]


def _first_blocks_named(state, cx, where):
    for i, entry in enumerate(state["regimes"]):
        known = entry["regime"] == "emergency" and state["level"] > entry["level"]
        if known != ("first_block" in entry):
            refuse("inconsistent", _join(where, f"regimes.{i}.first_block"), "with an emergency of a lower level only")


def _schemes_follow_regimes(state, cx, where):
    started = departures(state)
    if started:
        expected = [{"scheme": 1, "status": "retired", "retired_at": started[0]}, {"scheme": 2, "status": "active"},
                    {"scheme": 3, "status": "active"}]
    else:
        expected = FIRST_SCHEMES
    for i, (entry, due) in enumerate(zip(state["schemes"], expected)):
        if entry != due:
            refuse("inconsistent", _join(where, f"schemes.{i}"), "not what the history says of it")


def _record_of_its_crisis(state, cx, where):
    regime, crisis = state["regimes"][-1]["regime"], state["regimes"][-1]["crisis"]
    if state["emergency"]["crisis"] != (crisis + 1 if regime == "normal" else crisis):
        refuse("inconsistent", _join(where, "emergency.crisis"), "not the crisis the history says")


def _exit_of_its_votes(state, cx, where):
    record, history = state["emergency"], state["regimes"]
    regime, since = history[-1]["regime"], (departures(state) or [None])[-1]
    for holder, level in record["exit_votes"].items():
        if regime == "normal" or holder not in _listed(state) or level <= since or level > state["level"]:
            refuse("inconsistent", _join(where, f"emergency.exit_votes.{holder}"), "not cast in this emergency")
    window = state["constants"]["report_window_blocks"]
    for i, offence in enumerate(record["punished"]):
        if regime == "exit" and state["level"] - max(offence.get("level", 0), history[-1]["level"]) >= window:
            refuse("inconsistent", _join(where, f"emergency.punished.{i}"), "a fault too old to be shown")
    given = record.get("exit_level")
    if given is not None and regime == "emergency" and given <= state["level"] \
            or regime == "exit" and given != history[-1]["level"]:
        refuse("inconsistent", _join(where, "emergency.exit_level"), "not the level of the exit")


def _traces_have_their_lines(state, cx, where):
    record = state["emergency"]
    for holder in [*record["declarations"], *record["withdrawals"]]:
        lines = [(line["role"], line["backup_key"], line["level"]) for line in record["backup_keys"].get(holder, ())]
        for position, entry in enumerate(record["declarations"].get(holder, ())):
            if ("signed", entry["backup_key"], entry["level"]) not in lines:
                refuse("inconsistent", _join(where, f"emergency.declarations.{holder}.{position}"),
                       "a trace without its line")
        for position, entry in enumerate(record["withdrawals"].get(holder, ())):
            if ("named", entry["new_backup_key"], entry["level"]) not in lines or not any(
                    role == "signed" and key == entry["backup_key"] and level <= entry["level"]
                    for role, key, level in lines):
                refuse("inconsistent", _join(where, f"emergency.withdrawals.{holder}.{position}"),
                       "a trace without its lines")


def _keys_of_their_scheme(state, cx, where):
    first = min(departures(state), default=None)
    listed = set(_listed(state))
    for address, entries in state["keys"].items():
        for i, entry in enumerate(entries):
            scheme = ref.key_of_text(entry["public_key"])[0]
            if scheme == 1:
                follows = entries[1:2] if i == 0 else []             # what a rescue records with a first pair
                rescued = [ref.key_of_text(one["public_key"])[0] for one in follows
                           if one["from"] - entry["from"] == 1] == [2]
                wrong = first is not None and entry["from"] > first and not rescued
            else:
                wrong = first is None or entry["from"] <= first or (scheme == 3) != (address in listed)
            if wrong:
                refuse("inconsistent", _join(where, f"keys.{address}.{i}"), "a scheme that does not sign there")


STATE = Obj("state", [
    ("level", LEVEL, "required"),
    ("chain_id", CHAIN, "required"),
    ("state_root_function", Choice(("json", "trie")), "required"),
    ("total_supply", AMOUNT, "required"),
    ("treasury_address", ADDRESS, "required"),
    ("guardians", List(ADDRESS, 3, LIMITS["guardians"]), "required"),
    ("balances", Map(ADDRESS, POSITIVE, 0, None), "required"),
    ("nonces", Map(ADDRESS, Int(1, INT_MAX), 0, None), "required"),
    ("contracts", Map(ADDRESS, CONTRACT, 0, None), "required"),
    ("keys", Map(ADDRESS, List(KEY_ENTRY, 1, None), 0, None), "required"),
    ("validators", List(VALIDATOR, 1, LIMITS["validators"]), "required"),
    ("consensus_set", List(VALIDATOR, 1, LIMITS["validators"]), "required"),
    ("previous_consensus_set", List(VALIDATOR, 1, LIMITS["validators"]), "required"),
    ("draw_seed", HASH, "required"),
    ("draw_bits", HASH, "required"),
    ("draw_weights", List(VALIDATOR, 1, LIMITS["validators"]), "required"),
    ("delegations", Map(ADDRESS, DELEGATION, 0, None), "required"),
    ("delegation_unbonding", List(UNBONDING, 0, None), "required"),
    ("attestations", Map(HASH, ATTESTATION, 0, None), "required"),
    ("consensus_slashes", List(SLASHED_VOTE, 0, None), "required"),
    ("pending_slashes", List(PENDING_SLASH, 0, None), "required"),
    ("governance", GOVERNANCE, "required"),
    ("parameters", STATE_PARAMETERS, "required"),
    ("constants", CONSTANTS, "required"),
    ("emergency", EMERGENCY_RECORD, "required"),
    ("regimes", List(REGIME, 1, LIMITS_OF_CONTINUITY["regimes"]), "required"),
    ("schemes", List(SCHEME, 3, 3), "required"),
], [
    ("`validators` holds an address once, and `consensus_set`, `previous_consensus_set` and `draw_weights` hold the "
     "same addresses in the same order.",
     _validators_once),
    ("The weight of a validator in `consensus_set` is its stake plus, in each delegation to it, the tranches whose "
     "level is not above that of the last snapshot less `backup_key_delay_blocks`. The last snapshot is of the last "
     "boundary that is not above `level`.", _weights_are_what_was_counted),
    ("Every validator has a key in `keys`.", _validators_have_keys),
    ("An address of `contracts` is not in `keys`.", _one_kind),
    ("`treasury_address` is not in `keys`.", _treasury_has_no_key),
    ("`guardians` holds an address once.", _guardians_once),
    ("A guardian is not `treasury_address`, an address of `contracts` or a validator.", _guardians_only_guard),
    ("Every address of `nonces` is in `keys`, and every address of `keys` is in `nonces` or is a validator.",
     _who_has_a_key),
    ("In `keys`, the levels `from` of an address grow, and none is above `level` plus 1.", _levels_of_keys),
    ("The first pair of keys of an address is the pair whose hash is that address.", _first_key),
    ("A public key stands once among the entries of an address, and once among all those of `keys` that have a "
     "`backup_key`, but for those of scheme 1 `from` a level above that of the first `emergency` of `regimes`. No key "
     "of an address has the ML-DSA part or the ECDSA part of an earlier key of that address. No address has the same "
     "backup key twice; two addresses may have the same one. "
     "No entry of `keys` of an address has a backup key that `backup_keys` of `emergency` holds for that address with "
     "a `level` below its `from`.",
     _keys_once),
    ("`total_supply` is the sum of `balances`, of the stakes of `validators`, of the amounts of `delegations` and of "
     "`delegation_unbonding`, of the bonds of `attestations` and of the bonds of the proposals of `governance`.",
     _supply),
    ("A delegation names a validator other than its delegator, and so does a delegation that is unbonding.",
     _delegations_name_validators),
    ("Nothing happened after `level`: the level of a tranche, `unbonding_from`, `issued_at`, `revoked_at`, the level "
     "of a slashed vote, `ended_at`, the level of a double vote and the levels that `emergency` keeps of declarations, "
     "of withdrawals, of backup keys and of punished votes are not above it.", _nothing_ahead),
    ("The level `unbonding_from` of a delegation that is unbonding is a boundary, and its `release_at` is "
     "`delegation_unbonding_blocks` levels after. The list is in the order in which the delegations ended, and of "
     "their delegators where they ended at one level.", _unbonding_ends),
    ("A delegation that is unbonding, and whose `release_at` is not above `level`, is one that a pending slash "
     "reaches: a slash of its `validator` that takes its share of one of its tranches when it bites (section 9.17), "
     "even where that share is rounded down to 0.", _what_is_past_is_held),
    ("The level `ends_at` of a delegation is a boundary above `level`, and not above the boundary of `level`.",
     _ends_are_due_later),
    ("The level `due` of a pending slash is a boundary above `level`: the boundary of the level of its report, which "
     "is not above `level`, nor before the `offence`, nor more than `report_window_blocks` levels after it. The list "
     "is in the order of `due`.", _slashes_are_due_later),
    ("No validator has more than 64 pending slashes.", _slashes_that_wait_are_bounded),
    ("The 63rd and the 64th pending slashes of one validator, in the order of the list, hold `ended_from`.",
     _the_last_two_are_wide),
    ("The `ended_from` of a pending slash is the level of its report less `report_window_blocks`, or 0 where that is "
     "less than 0: the level of a report that the rule of `due` allows.", _ended_from_a_report),
    ("An attestation revoked `attestation_unbonding_blocks` levels before `level`, or earlier, holds no bond.",
     _bonds_are_released),
    ("No two slashed votes are of the same validator, kind, level and round, and none is `report_window_blocks` "
     "levels old or more.", _slashed_votes),
    ("Each slashed vote is of a level above that of the last `emergency` of `regimes`, when there is one.",
     _slashed_since_the_departure),
    ("The proposals of a track are in the order of their submission, and no two have the same `proposal_id`.",
     _proposals_in_order),
    ("The bond of a proposal is `protocol_bond` or `treasury_bond`, as its track says.", _bonds_of_proposals),
    ("A proposal that is not over is in the phase of its level: that phase started at `level` or before, and ends "
     "above it.", _phases_are_current),
    ("`released_by` is a guardian other than the first.", _released_by_another_guardian),
    ("When `released_by` is present, the end of `voting` plus `guardian_delay_blocks` is not above `level`.",
     _released_after_the_delay),
    ("A protocol proposal that is `activated` or `rejected` ended when a vote did: at the end of `adoption` if it is "
     "activated, of `exploration` or of `adoption` if it is rejected. A treasury proposal that is `executed` or "
     "`rejected` ended at the end of `voting` or while it waited: after the end of `voting` if it is executed, and "
     "not after the end of `passed`.", _ended_in_time),
    ("A proposal that is `closed` ended at the level of an `emergency` of `regimes`, above `submitted_at` and not "
     "above the end of its last phase.", _closed_by_a_departure),
    ("Every proposal is over when the last of `regimes` is `emergency`.", _over_in_an_emergency),
    ("A proposal that is over ended less than `report_window_blocks` levels before `level`.",
     _proposals_leave),
    ("A vote, a slashed vote and a pending slash are those of a validator.", _voters_are_validators),
    ("The first of `regimes` is `normal`, of level 0 and of crisis 0. After it, an `emergency` follows a `normal` and "
     "is of the next crisis, an `exit` follows an `emergency` and a `normal` an `exit`, of the same crisis; their "
     "levels grow, and none is above `level`.", _regimes_go_forward),
    ("`first_block` is present in an `emergency` whose `level` is below the `level` of the state, and in no other "
     "regime.", _first_blocks_named),
    ("`schemes` holds schemes 1, 2 and 3, in this order. Before the first `emergency` of `regimes`, scheme 1 is "
     "`active` and schemes 2 and 3 are `emergency_only`; from it on, scheme 1 is `retired` at its level and schemes 2 "
     "and 3 are `active`.", _schemes_follow_regimes),
    ("The `crisis` of `emergency` is the one of the last of `regimes`, plus 1 when that regime is `normal`.",
     _record_of_its_crisis),
    ("Each of `exit_votes` of `emergency` is of a validator and of a level above that of the last `emergency` of "
     "`regimes` and not above `level`, and there is none when the last of `regimes` is `normal`. `exit_level` of "
     "`emergency` is above `level` when the last of `regimes` is `emergency`, if it is present, and is the `level` of "
     "the last of `regimes` when that one is an `exit`. In an `exit`, each of `punished` of `emergency` is less than "
     "`report_window_blocks` levels old, counted from its `level` or from that of the `exit`, the highest.",
     _exit_of_its_votes),
    ("An entry of `keys` of scheme 1 is `from` the level of the first `emergency` of `regimes` at most, or is the "
     "first of its address, followed by one of scheme 2 at the next level; and one of scheme 2 or 3 is `from` a level "
     "above that of the first `emergency`: of scheme 3 for a validator, and of scheme 2 for any other address.",
     _keys_of_their_scheme),
    ("Each of `declarations` of `emergency` has a `signed` line of its `level` and its `backup_key` in the "
     "`backup_keys` of its address there. Each of `withdrawals` has a `named` line of its `level` and its "
     "`new_backup_key`, and a `signed` line of its `backup_key` of that `level` or of one below.",
     _traces_have_their_lines),
])


def _hashes_together(account, cx, where):
    if ("code_hash" in account) != ("storage_root" in account):
        refuse("inconsistent", where, "code_hash and storage_root go together")


ACCOUNT = Obj("account", [
    ("balance", AMOUNT, "required"),
    ("nonce", NONCE, "required"),
    ("code_hash", HASH, "optional"),
    ("storage_root", HASH, "optional"),
], [
    ("`code_hash` and `storage_root` are present together.", _hashes_together),
])


# -- the genesis --------------------------------------------------------------

EMPTY_AT_FIRST = ("nonces", "contracts", "delegations", "delegation_unbonding", "attestations", "consensus_slashes",
                  "pending_slashes")


def _starts_at_zero(genesis, cx, where):
    if genesis["state"]["level"] != 0:
        refuse("inconsistent", _join(where, "state.level"), "not 0")


def _nothing_yet(genesis, cx, where):
    state = genesis["state"]
    for name in EMPTY_AT_FIRST:
        if state[name]:
            refuse("inconsistent", _join(where, f"state.{name}"), "not empty")
    for track in PHASES:
        if state["governance"][track]:
            refuse("inconsistent", _join(where, f"state.governance.{track}"), "not empty")


def _no_emergency_yet(genesis, cx, where):
    if genesis["state"]["emergency"] != FIRST_RECORD:
        refuse("inconsistent", _join(where, "state.emergency"), "not the record before the first crisis")


def _keys_of_validators(genesis, cx, where):
    """Every key of a validator is current from level 0. There is then one
    only, since the levels of the keys of an address grow."""
    state = genesis["state"]
    for address in _listed(state):
        if any(entry["from"] != 0 for entry in state["keys"].get(address, [])):
            refuse("inconsistent", _join(where, f"state.keys.{address}"), "not one key, current from level 0")


def _one_set_of_weights(genesis, cx, where):
    """No period comes before the first one, and its draws read its weights."""
    for name in ("previous_consensus_set", "draw_weights"):
        if genesis["state"][name] != genesis["state"]["consensus_set"]:
            refuse("inconsistent", _join(where, f"state.{name}"), "not consensus_set")


def _seed_of_zeros(genesis, cx, where):
    if set(genesis["state"]["draw_seed"]) != {"0"}:
        refuse("inconsistent", _join(where, "state.draw_seed"), "not 48 bytes of zeros")


def _bits_of_zeros(genesis, cx, where):
    if set(genesis["state"]["draw_bits"]) != {"0"}:
        refuse("inconsistent", _join(where, "state.draw_bits"), "not 48 bytes of zeros")


class Genesis(Obj):
    """A genesis is read on the network it names: its `network_id` is in
    the checksum of every address it holds, whatever network the reader
    had in mind."""

    def check(self, value, cx, where):
        if isinstance(value, dict) and "network_id" in value:
            NETWORK.check(value["network_id"], cx, _join(where, "network_id"))
            cx = Context(bytes.fromhex(value["network_id"]))
        super().check(value, cx, where)


GENESIS = Genesis("genesis", [
    ("version", Int(1, 1), "required"),
    ("scheme", Int(1, 1), "required"),
    ("network_id", NETWORK, "required"),
    ("timestamp", TIME, "required"),
    ("state", STATE, "required"),
    ("holds_value", OnlyTrue(), "optional"),
], [
    ("The `level` of `state` is 0.", _starts_at_zero),
    ("`nonces`, `contracts`, `delegations`, `delegation_unbonding`, `attestations`, `consensus_slashes`, "
     "`pending_slashes` and the two lists of `governance` are empty.", _nothing_yet),
    ("`emergency` is the record before the first crisis: crisis 1, no checkpoint before it, and nothing declared, "
     "withdrawn, silenced or punished, and no vote for the exit.", _no_emergency_yet),
    ("Each validator has one key, current from level 0.", _keys_of_validators),
    ("The `draw_seed` of `state` is 48 bytes of zeros.", _seed_of_zeros),
    ("The `draw_bits` of `state` is 48 bytes of zeros.", _bits_of_zeros),
    ("`previous_consensus_set` and `draw_weights` are `consensus_set`.", _one_set_of_weights),
])

SCHEMAS.update({"state": STATE, "account": ACCOUNT, "genesis": GENESIS})

CHAPTER_2 = (STATE, CONTRACT, KEY_ENTRY, VALIDATOR, DELEGATION, TRANCHE, UNBONDING, ATTESTATION, SLASHED_VOTE,
             PENDING_SLASH, GOVERNANCE, PROTOCOL_PROPOSAL, DOUBLE_VOTE, TREASURY_PROPOSAL, STATE_PARAMETERS,
             CONSTANTS, REGIME, SCHEME, ACCOUNT, GENESIS)


def state_root(network_id: bytes, state: dict) -> bytes:
    """The root of a state, by the function the state names (note, section 4.6)."""
    return ref.state_root(network_id, state)


def accounts(network_id: bytes, state: dict) -> dict[str, dict]:
    """The accounts of a state, as the state trie holds them: one for each
    address of `balances`, `nonces` or `contracts`."""
    addresses = sorted(set().union(*(state[name] for name in ref.ACCOUNT_MAPS)))
    return {address: ref.account_object(network_id, state, address) for address in addresses}


FIRST_PARENT = "0" * 96


def first_header(genesis: dict) -> dict:
    """The ten fields of the block of level 0. Nobody signs it and it does
    not travel: a node computes it from its genesis."""
    network_id, state = bytes.fromhex(genesis["network_id"]), genesis["state"]
    nothing = ref.merkle_root(network_id, []).hex()
    return {"version": 1, "level": 0, "payload_round": 0, "timestamp": genesis["timestamp"],
            "parent_hash": FIRST_PARENT, "state_root": state_root(network_id, state).hex(),
            "txs_root": nothing, "witness_root": nothing, "draw_salt": 32 * "0",
            "proposer": state["validators"][0]["address"]}


# The same ten fields, as the document describes them.
FIRST_HEADER = [
    ("`version`", "1"),
    ("`level`", "0"),
    ("`payload_round`", "0"),
    ("`timestamp`", "the `timestamp` of the genesis"),
    ("`parent_hash`", "96 zeros"),
    ("`state_root`", "the root of the first state"),
    ("`txs_root`", "the root of a tree with no item"),
    ("`witness_root`", "the same root"),
    ("`draw_salt`", "32 zeros"),
    ("`proposer`", "the first address of `validators`"),
]


def first_block_hash(genesis: dict) -> bytes:
    """The hash of the block of level 0: the parent of the block of level 1."""
    return ref.H("kern.block", bytes.fromhex(genesis["network_id"]), ref.canonical_json(first_header(genesis)))


# -- what a block charges (section 9.16) --------------------------------------
# A block holds only transactions it charges. The rules below say when it
# does not: each one makes the block invalid. A schema verifies no signature,
# so the rule of the note on signatures is a sentence of the document only.
# The one on keys is, here, the five rules of KEY_RULES.

BLOCK_RULES = {
    "block_too_large": "The sizes of its transactions add up to `max_block_bytes` at most.",
    "fee_under_floor": "When `fee_floor_enabled` is `true`, the fee of each transaction is at least "
                       "`fee_floor_base` plus `fee_floor_per_byte` times its size, save a proposal of a validator and "
                       "its first vote in a phase, when the governance takes them.",
    "wrong_chain": "The `chain_id` of each transaction is the `chain_id` of the state.",
    "wrong_nonce": "The `nonce` of each transaction is the nonce of its sender when its turn comes: the number of "
                   "transactions of that sender applied before it. A sender whose nonce is 2^63 - 1 sends nothing "
                   "more: its nonce could not go up.",
    "unpaid_fee": "The sender of each transaction holds its `fee` when its turn comes.",
    "sent_by_treasury": "No transaction is sent by `treasury_address`.",
}
SIGNATURE_RULES = [
    "The sender of each transaction has a key: the one `keys` holds for it, in which case the transaction carries "
    "no `public_key` and no `backup_key`, or the pair the transaction carries, whose hash is the sender and whose "
    "`public_key` no genesis, no first transaction and no rotation has recorded.",
    "Every signature verifies: `signature` with the key of the sender, and in a `rotate_key` `second_signature` "
    "with the new key. In the rotation of a validator between two keys built on hash functions, `backup_signature` "
    "verifies with the new backup key (section 9.38).",
]


def _moved(table: dict, address: str, by: int) -> None:
    """A table of amounts after `by` is added to what an address holds. A
    balance of zero is not written."""
    now = table.get(address, 0) + by
    if now:
        table[address] = now
    else:
        table.pop(address, None)


def _too_large(parameters: dict, transactions: list[dict]) -> bool:
    return sum(transaction_size(tx) for tx in transactions) > parameters["max_block_bytes"]


def _too_many(constants: dict, transactions: list[dict]) -> bool:
    """More creations, or more calls, than the constants allow a block: counted by their kind (section 9.18)."""
    kinds = [tx["kind"] for tx in transactions]
    return kinds.count("originate") > constants["creations_per_block"] or \
        kinds.count("call") > constants["calls_per_block"]


def _weighed(state: dict) -> int:
    """What the contracts of a state weigh: the bytes of the canonical JSON of the entry of each (section 9.18)."""
    return sum(len(ref.canonical_json(contract)) for contract in state["contracts"].values())


def _charged(state: dict, balances: dict, nonces: dict, proposer: str, tx: dict, free: bool = False) -> str | None:
    """Charges one transaction when its turn comes: the rule that it
    breaks, which makes its block invalid, or nothing once its fee has
    moved to the proposer and its sender has taken its next nonce. One that
    is `free` pays no floor (`_without_floor`)."""
    parameters = state["parameters"]
    floor = parameters["fee_floor_base"] + parameters["fee_floor_per_byte"] * transaction_size(tx)
    if parameters["fee_floor_enabled"] and tx["fee"] < floor and not free:
        return "fee_under_floor"
    if tx["sender"] == state["treasury_address"]:
        return "sent_by_treasury"
    if tx["chain_id"] != state["chain_id"]:
        return "wrong_chain"
    if tx["nonce"] != nonces.get(tx["sender"], 0) or tx["nonce"] == INT_MAX:
        return "wrong_nonce"
    if balances.get(tx["sender"], 0) < tx["fee"]:
        return "unpaid_fee"
    _moved(balances, tx["sender"], -tx["fee"])
    _moved(balances, proposer, tx["fee"])
    nonces[tx["sender"]] = tx["nonce"] + 1
    return None


def charge(state: dict, proposer: str, transactions: list[dict]) -> dict:
    """What a block of transfers does to the balances and the nonces of a
    state, or the rule that makes it invalid. `state` holds `chain_id`,
    `treasury_address`, `parameters`, `balances` and `nonces`.

    Each transaction pays its fee to the proposer and takes the next nonce
    of its sender, whatever its operation does next. A transfer whose
    sender does not hold the amount fails: it stays in the block, and has
    paid."""
    if _too_large(state["parameters"], transactions):
        return {"valid": False, "rule": "block_too_large"}
    balances, nonces = dict(state["balances"]), dict(state["nonces"])
    failed = []
    for i, tx in enumerate(transactions):
        rule = _charged(state, balances, nonces, proposer, tx)
        if rule is not None:
            return {"valid": False, "rule": rule, "at": i}
        if balances.get(tx["sender"], 0) < tx["amount"]:
            failed.append(i)
            continue
        _moved(balances, tx["sender"], -tx["amount"])
        _moved(balances, tx["recipient"], tx["amount"])
    return {"valid": True, "balances": balances, "nonces": nonces, "failed": failed}


# -- the key a first transaction carries (section 9.16) ------------------------
# The seventh rule of what a block charges, cut in five: each of them makes
# the block invalid. The fourth is the check the note makes of a key before
# it is recorded. It reads the bytes of the key and verifies no signature.

KEY_RULES = {
    "key_missing": "A sender that has no key in `keys` carries its `public_key` and its `backup_key`.",
    "key_carried_again": "A sender that has a key in `keys` carries none.",
    "key_of_another": "The hash of the two keys a transaction carries is the address of its sender.",
    "not_a_key": "Those keys pass the check the note makes of keys before they are recorded (its section 4.5, rule 4).",
    "key_known": "No genesis, no first transaction and no rotation has recorded that `public_key`.",
}


def _keyed(network_id: bytes, keys: dict, level: int, tx: dict, started: list[int] = []) -> str | None:
    """Looks at the key a transaction carries when its turn comes: the rule
    that it breaks, the first one in the order of the document, which makes
    its block invalid, or nothing once the key it carries is recorded from
    the level of the block. The hybrid key that a rescue carries signs
    nothing: the address binds it, and it is compared with no other."""
    sender = tx["sender"]
    if "public_key" not in tx:
        return None if sender in keys else "key_missing"
    if sender in keys:
        return "key_carried_again"
    scheme, public_key = ref.key_of_text(tx["public_key"])
    if ref.account_address(network_id, public_key, ref.backup_key_from_text(tx["backup_key"]), scheme) != sender:
        return "key_of_another"
    if scheme == 1 and p384.decode_public_key(key_parts(public_key)[1]) is None:
        return "not_a_key"
    if tx.get("kind") != "rescue_key" and recorded_already(keys, sender, tx["public_key"], started):
        return "key_known"
    keys[sender] = [{"from": level, "public_key": tx["public_key"], "backup_key": tx["backup_key"]}]
    return None


def first_keys(network_id: bytes, before: dict, transactions: list[dict]) -> dict:
    """What the transactions of a block do to the key registry, or the rule
    that makes the block invalid. `before` holds the level of the block
    (`level`) and `keys`. A transaction is looked at on the registry as the
    transactions before it left it: the second transaction of a new account
    finds the key that the first one recorded."""
    keys = copy.deepcopy(before["keys"])
    for i, tx in enumerate(transactions):
        rule = _keyed(network_id, keys, before["level"], tx, departures({"regimes": [], **before}))
        if rule is not None:
            return {"valid": False, "rule": rule, "at": i}
    return {"valid": True, "keys": keys}


# -- what a rotation does (section 9.16) ---------------------------------------
# A `rotate_key` replaces the two keys of its sender from the level after the
# one of its block. One that breaks a rule of this list fails: it stays in
# its block, has paid its fee, and records nothing. Its two signatures are
# another matter: a schema verifies none, and the one of the new key is what
# shows that the new key is a key.

ROTATING_RULES = {
    "key_recorded": "Its sender has not had its `new_public_key`, and no genesis, no first transaction and no other "
                    "rotation has recorded it.",
    "earlier_part": "That key has neither the ML-DSA part nor the ECDSA part of a key its sender has had.",
    "earlier_backup_key": "Its sender has not had its `new_backup_key`.",
    "rotated_already": "No key of its sender is due at the next level.",
    "level_out_of_range": "The level from which the new keys are current, the level of the block plus 1, is not "
                          "above 2^63 - 1.",
}


def _rotated(keys: dict, level: int, tx: dict, record: dict | None = None, started: list[int] = []) -> str:
    """A `rotate_key` on the key registry, in the block of a level:
    `rotated`, or the rule that makes it fail, the first one broken in the
    order of the document, in which case nothing has changed. The registry
    is the one the transactions before it left: it holds the keys that a
    first transaction or another rotation recorded earlier in the block.
    `record` is the record of an emergency of the state, when there is
    one: the backup keys its withdrawals named for the sender are keys the
    sender has had."""
    sender, params = tx["sender"], tx["params"]
    if sender not in keys:
        raise ValueError("a sender without a key: no block applies its rotation")
    fresh, new_key = ref.key_of_text(params["new_public_key"])
    new_backup = ref.backup_key_from_text(params["new_backup_key"])
    if fresh == 1 and p384.decode_public_key(key_parts(new_key)[1]) is None:
        raise ValueError("a new key that passes no check: its second signature verifies nothing, and no block holds it")
    mine = keys[sender]
    if recorded_already(keys, sender, params["new_public_key"], started):
        return "key_recorded"
    had = [key_parts(key) for scheme, key in (ref.key_of_text(entry["public_key"]) for entry in mine) if scheme == 1]
    if fresh == 1 and any(part == earlier for parts in had for part, earlier in zip(key_parts(new_key), parts)):
        return "earlier_part"
    named = (record or {}).get("backup_keys", {}).get(sender, ())
    if any(entry.get("backup_key") == params["new_backup_key"] for entry in mine) or any(
            ref.backup_key_from_text(line["backup_key"]) == new_backup for line in named):
        return "earlier_backup_key"
    if mine[-1]["from"] > level:
        return "rotated_already"
    if level + 1 > INT_MAX:
        return "level_out_of_range"
    mine.append({"from": level + 1, "public_key": params["new_public_key"], "backup_key": params["new_backup_key"]})
    return "rotated"


def rotate(network_id: bytes, before: dict, transactions: list[dict]) -> dict:
    """What the rotations of a block do to the key registry. `before` holds
    the level of the block (`level`) and `keys`, and, when it holds
    `emergency`, the record of an emergency of the state, whose table holds
    backup keys its addresses have had; the transactions are whole
    `rotate_key` transactions, of which the sender and the two new keys are
    read. Each one is looked at on the registry as those before it left it.

    Returns what each one did, `rotated` or the rule that makes it fail;
    then the registry as they leave it. No signature is verified here: a
    new key that passes no check of the note is refused loudly, since the
    block that holds a rotation to it is invalid."""
    keys = copy.deepcopy(before["keys"])
    did = [_rotated(keys, before["level"], tx, before.get("emergency"), departures({"regimes": [], **before}))
           for tx in transactions]
    return {"did": did, "keys": keys}


# -- deciding proposals (section 9.16) ----------------------------------------

DECIDING_RULES = [
    "The proposals of the protocol track come first, then those of the treasury track; in each track they are "
    "taken in the order of the list.",
    "Each proposal is decided, and everything that follows from the decision is done, before the next one is "
    "looked at.",
    "A proposal whose vote does not pass is rejected.",
    "A protocol proposal whose second vote passes is activated: its `params` replace the parameters of those "
    "names, and its `swap` sets `state_root_function`. It is rejected instead when its `params` would leave "
    "`i_min_ppm` above `i_max_ppm`, or the floor of the largest transaction above 100,000,000.",
    "A treasury proposal whose vote passes is not paid: it waits, in the phase `passed`, and its bond stays held.",
    "A payment that still waits at the end of `passed` is rejected.",
    "The bond of a proposal that is activated returns to its submitter. Half the bond of a proposal that is "
    "rejected is burned, rounded down, and `total_supply` is lowered by it; the rest goes to the treasury.",
]


def decide(before: dict, protocol: list[dict], treasury: list[dict]) -> dict:
    """What the proposals that are decided at a level do, taken in the
    order of their lists. `before` holds `parameters`,
    `state_root_function`, what the treasury holds (`treasury`) and the two
    bonds; a protocol proposal is its `payload` and whether its vote
    passes; a treasury proposal is the phase that ends, `voting` or
    `passed`, and when its vote ends whether it passes. Returns the phases
    the proposals are in afterwards, and what `before` has become, with
    what was burned. Nothing is paid here: a payment is made by the
    transaction of a guardian (`guard`)."""
    parameters = dict(before["parameters"])
    function, held_by_treasury, burned = before["state_root_function"], before["treasury"], 0
    phases: dict[str, list[str]] = {"protocol": [], "treasury": []}

    def lose(bond: int) -> None:
        nonlocal held_by_treasury, burned
        burned += bond // 2
        held_by_treasury += bond - bond // 2

    for proposal in protocol:
        after = {**parameters, **proposal["payload"].get("params", {})}
        if proposal["passes"] and after["i_min_ppm"] <= after["i_max_ppm"] and largest_floor(after) <= FEE_FLOOR_CAP:
            parameters = after
            function = proposal["payload"].get("to", function)
            phases["protocol"].append("activated")
        else:
            lose(before["protocol_bond"])
            phases["protocol"].append("rejected")
    for proposal in treasury:
        if proposal["phase"] == "voting" and proposal["passes"]:
            phases["treasury"].append("passed")
        else:
            lose(before["treasury_bond"])
            phases["treasury"].append("rejected")
    return {"protocol": phases["protocol"], "treasury": phases["treasury"], "parameters": parameters,
            "state_root_function": function, "treasury_holds": held_by_treasury, "burned": burned}


# -- what a guardian does (section 9.16) ---------------------------------------
# A payment that waits is paid or dropped by the transaction of a guardian.
# An operation that breaks one of these rules fails: it stays in its block,
# has paid its fee, and changes nothing else.

GUARDIAN_RULES = {
    "not_a_guardian": "Its sender is a guardian.",
    "not_waiting": "It names a proposal of the treasury track whose `phase` is `passed`.",
    "not_the_first": "Only the first guardian cancels.",
    "too_early": "A guardian other than the first releases a payment in a block whose level is the end of `voting` "
                 "plus `guardian_delay_blocks`, or higher.",
    "released_twice": "A guardian other than the first releases a payment once.",
    "unfunded": "A release that pays finds the sum of the amounts of the payment in the treasury. Otherwise it "
                "fails, and the payment goes on waiting.",
}


def guard(before: dict, operations: list[dict]) -> dict:
    """What the transactions of guardians in a block do to the payments
    that wait. `before` holds the level of the block (`level`), the
    `guardians`, what the treasury holds (`treasury`), `treasury_bond`,
    `guardian_delay_blocks`, and the treasury proposals by identifier
    (`payments`): each one is its `phase` as the block finds it, the level
    at which its vote ended (`voted`), the sum of its amounts (`total`),
    the part of that sum whose recipient is the treasury itself
    (`to_itself`) and, where there is one, `released_by`. An operation is
    its `sender`, its `kind` and the `proposal_id` it names.

    Returns what each operation did, `paid`, `recorded` or `cancelled`, or
    the rule that makes it fail; then what the treasury holds, what was
    burned, and each payment as the operations leave it."""
    guardians = before["guardians"]
    held_by_treasury, burned = before["treasury"], 0
    payments = {identifier: dict(payment) for identifier, payment in before["payments"].items()}
    did: list[str] = []
    for operation in operations:
        sender, payment = operation["sender"], payments.get(operation["proposal_id"])
        if sender not in guardians:
            did.append("not_a_guardian")
            continue
        if payment is None or payment["phase"] != "passed":
            did.append("not_waiting")
            continue
        first = sender == guardians[0]
        if operation["kind"] == "cancel_payment":
            if not first:
                did.append("not_the_first")
                continue
            burned += before["treasury_bond"] // 2
            held_by_treasury += before["treasury_bond"] - before["treasury_bond"] // 2
            payment["phase"] = "rejected"
            payment.pop("released_by", None)
            did.append("cancelled")
            continue
        if not first:
            if before["level"] < payment["voted"] + before["guardian_delay_blocks"]:
                did.append("too_early")
                continue
            if payment.get("released_by") == sender:
                did.append("released_twice")
                continue
            if "released_by" not in payment:
                payment["released_by"] = sender
                did.append("recorded")
                continue
        if payment["total"] > held_by_treasury:
            did.append("unfunded")
            continue
        held_by_treasury -= payment["total"] - payment["to_itself"]
        payment["phase"] = "executed"
        payment.pop("released_by", None)
        did.append("paid")
    return {"did": did, "treasury_holds": held_by_treasury, "burned": burned,
            "payments": {identifier: {name: payment[name] for name in ("phase", "released_by") if name in payment}
                         for identifier, payment in payments.items()}}


# -- what a delegation does (section 9.16) -------------------------------------
# From here to the arithmetic: the operations of the kinds of transactions
# that write a table of the state. An operation that breaks one of its rules
# fails: its transaction stays in its block, has paid its fee, and changes
# nothing else. The engines name the first rule broken, in the order of the
# document.

DELEGATING_RULES = {
    "no_such_validator": "A `delegate_stake` names a validator of the state.",
    "own_validator": "That validator is not its sender.",
    "other_validator": "Its sender has no delegation to another validator.",
    "delegation_ending": "Its sender has no delegation whose end is asked.",
    "stake_not_held": "Its sender holds its `amount`.",
    "no_delegation": "The sender of an `undelegate_stake` has a delegation.",
    "ending_already": "Its end is not asked yet.",
    "release_out_of_range": "The level at which that delegation is released, the boundary of the level of the block "
                            "plus `delegation_unbonding_blocks`, is not above 2^63 - 1.",
}
DELEGATING_TABLES = ("balances", "validators", "delegations")


def _staked(tables: dict, level: int, constants: dict, tx: dict) -> str:
    """A `delegate_stake` or an `undelegate_stake` on the tables of a state,
    in the block of a level: `delegated`, `ending`, or the rule that makes
    it fail, in which case nothing has changed."""
    sender, balances, held = tx["sender"], tables["balances"], tables["delegations"].get(tx["sender"])
    if tx["kind"] == "delegate_stake":
        validator, amount = tx["params"]["validator"], tx["amount"]
        if all(entry["address"] != validator for entry in tables["validators"]):
            return "no_such_validator"
        if validator == sender:
            return "own_validator"
        if held is not None and held["validator"] != validator:
            return "other_validator"
        if held is not None and "ends_at" in held:
            return "delegation_ending"
        if balances.get(sender, 0) < amount:
            return "stake_not_held"
        _moved(balances, sender, -amount)
        if held is None:
            held = tables["delegations"][sender] = {"validator": validator, "amount": 0, "tranches": []}
        held["amount"] += amount
        if held["tranches"] and held["tranches"][-1]["level"] == level:
            held["tranches"][-1]["amount"] += amount
        else:
            held["tranches"].append({"level": level, "amount": amount})
        return "delegated"
    if held is None:
        return "no_delegation"
    if "ends_at" in held:
        return "ending_already"
    if boundary_of(constants, level) + constants["delegation_unbonding_blocks"] > INT_MAX:
        return "release_out_of_range"
    held["ends_at"] = boundary_of(constants, level)
    return "ending"


def delegate(before: dict, operations: list[dict]) -> dict:
    """What the delegations of a block do, and what asks for the end of
    one. `before` holds the level of the block (`level`),
    `weight_period_blocks`, `backup_key_delay_blocks`,
    `delegation_unbonding_blocks`, and the tables they read and write:
    `balances`, `validators` and `delegations`. An operation is its
    `sender`, its `kind` and, for a `delegate_stake`, its `amount` and its
    `params`.

    Returns what each operation did, `delegated` or `ending`, or the rule
    that makes it fail; then the tables as the operations leave them."""
    tables = copy.deepcopy({name: before[name] for name in DELEGATING_TABLES})
    did = [_staked(tables, before["level"], before, operation) for operation in operations]
    return {"did": did, **tables}


# -- what matures in a block, and what is released there (section 9.16) ---------

MATURING_RULES = [
    "The pending slashes whose `due` is the level of the block bite, in the order of the list, and leave it. Each one "
    "takes what a slash of its `validator` for an offence of the level `offence` takes (section 9.17), of what the one "
    "before it left. One that would take nothing changes nothing.",
    "The delegations whose `ends_at` is the level of the block stop weighing, in the order of the addresses of their "
    "delegators. Each one leaves `delegations` for the end of `delegation_unbonding`, with its tranches, "
    "`unbonding_from` at that level and `release_at` at that level plus `delegation_unbonding_blocks`.",
]
MATURING_TABLES = ("balances", "validators", "consensus_set", "delegations", "delegation_unbonding",
                   "pending_slashes")


def _recounted(tables: dict, level: int, constants: dict, validator: str) -> None:
    """The weight of a validator, once something has lowered it in the block
    of a level: its stake and what is left of what the last snapshot
    counted, the one taken before this block."""
    last = last_boundary(constants, level - 1)
    stake = next(entry["stake"] for entry in tables["validators"] if entry["address"] == validator)
    weight = next(entry for entry in tables["consensus_set"] if entry["address"] == validator)
    weight["stake"] = stake + weighed({"constants": constants, "delegations": tables["delegations"]}, last, validator)


def _cut(amount: int) -> int:
    """30 parts in 100 of an amount, rounded down: what a slash takes of a stake, of a tranche or of a bond."""
    return amount * 30 // 100


def _answering(tables: dict, constants: dict, slash: dict) -> list[tuple[dict, dict]]:
    """The tranches that a slash reaches, each with its delegation: `slash`
    is a pending slash, or the `validator` and the `offence` of one."""
    return [(holding, tranche) for holding in [*tables["delegations"].values(), *tables["delegation_unbonding"]]
            if holding["validator"] == slash["validator"] for tranche in holding["tranches"]
            if _reaches(constants, slash, holding, tranche)]


def _slashed(tables: dict, constants: dict, slash: dict) -> tuple[int, int]:
    """What a slash that bites does to the validator it names: what is taken
    from its stake, and what is taken from the tranches it reaches."""
    validator = next(entry for entry in tables["validators"] if entry["address"] == slash["validator"])
    taken, tranches = _cut(validator["stake"]), 0
    validator["stake"] -= taken
    for holding, tranche in _answering(tables, constants, slash):
        cut = _cut(tranche["amount"])
        tranche["amount"] -= cut
        holding["amount"] -= cut
        tranches += cut
    return taken, tranches


def _matured(tables: dict, level: int, constants: dict) -> dict:
    """What matures in the block of a level: what each slash that is due
    does, then the delegators whose delegation stops weighing."""
    bitten = []
    while any(waiting["due"] == level for waiting in tables["pending_slashes"]):
        waiting = tables["pending_slashes"].pop(0)                     # the list is in the order of `due`
        taken, tranches = _slashed(tables, constants, waiting)
        _moved(tables["balances"], waiting["reporter"], taken // 10)
        bitten.append({"validator": waiting["validator"], "reporter": waiting["reporter"], "received": taken // 10,
                       "burned": taken - taken // 10 + tranches})
        _recounted(tables, level, constants, waiting["validator"])
    stopped = [delegator for delegator in sorted(tables["delegations"])
               if tables["delegations"][delegator].get("ends_at") == level]
    for delegator in stopped:
        holding = tables["delegations"].pop(delegator)
        tables["delegation_unbonding"].append({
            "delegator": delegator, "validator": holding["validator"], "amount": holding["amount"],
            "tranches": holding["tranches"], "unbonding_from": level,
            "release_at": level + constants["delegation_unbonding_blocks"]})
        _recounted(tables, level, constants, holding["validator"])
    return {"bitten": bitten, "burned": sum(slash["burned"] for slash in bitten), "stopped": stopped}


def _returned(tables: dict, constants: dict, level: int) -> list[str]:
    """What is released in the block of a level: the delegations whose
    `release_at` is that level or one before it, and that no pending slash
    reaches, in the order of the list."""
    back, stay = [], []
    for leaving in tables["delegation_unbonding"]:
        returns = leaving["release_at"] <= level and not _held_by_a_slash(constants, tables, leaving)
        (back if returns else stay).append(leaving)
    for leaving in back:
        _moved(tables["balances"], leaving["delegator"], leaving["amount"])
    tables["delegation_unbonding"] = stay
    return [leaving["delegator"] for leaving in back]


def mature(before: dict) -> dict:
    """What matures in the block of a level, then what is released there, on
    the tables its transactions left. `before` holds the level of the block
    (`level`), `weight_period_blocks`, `backup_key_delay_blocks`,
    `delegation_unbonding_blocks` and those tables: `balances`,
    `validators`, `consensus_set`, `delegations`, `delegation_unbonding` and
    `pending_slashes`.

    Returns what each slash that is due does (`bitten`), what they burn
    together (`burned`), the delegators whose delegation stops weighing
    (`stopped`) and those whose delegation returns (`released`), then the
    tables."""
    tables = copy.deepcopy({name: before[name] for name in MATURING_TABLES})
    said = _matured(tables, before["level"], before)
    return {**said, "released": _returned(tables, before, before["level"]), **tables}


# -- proposals and votes (section 9.16) ----------------------------------------

PROPOSING_RULES = {
    "not_by_a_validator": "A `governance_propose` of the protocol track is sent by a validator.",
    "known_proposal": "No proposal of its track, in the state, has its identifier.",
    "crossed_rates": "Its `params` do not hold an `i_min_ppm` above their `i_max_ppm`.",
    "floor_above_its_cap": "Its `params` do not put the floor of the largest transaction above 100,000,000, with 0 "
                           "for a value of the floor they do not hold.",
    "bond_not_held": "Its sender holds the bond of its track.",
    "voter_not_a_validator": "A `governance_vote` is sent by a validator.",
    "unknown_proposal": "It names a proposal of its `track`, in the state.",
    "vote_not_open": "A vote of that proposal is open: its `phase` is `exploration` or `adoption` on the protocol "
                     "track, `voting` on the treasury track.",
}
PROPOSING_TABLES = ("balances", "validators", "governance")
OPEN_VOTES = {"protocol": ("exploration", "adoption"), "treasury": ("voting",)}


def _governed(network_id: bytes, tables: dict, bonds: Mapping[str, int], level: int, tx: dict) -> str:
    """A `governance_propose` or a `governance_vote` on the tables of a
    state, in the block of a level: `submitted`, `voted`, or the rule that
    makes it fail, in which case nothing has changed. `bonds` holds
    `protocol_bond` and `treasury_bond`."""
    sender, params, balances = tx["sender"], tx["params"], tables["balances"]
    track = params["track"]
    proposals = tables["governance"][track]
    is_validator = any(entry["address"] == sender for entry in tables["validators"])
    if tx["kind"] == "governance_propose":
        identifier, bond = proposal_id(network_id, tx).hex(), bonds[track + "_bond"]
        rates = params["payload"].get("params", {})
        if track == "protocol" and not is_validator:
            return "not_by_a_validator"
        if any(proposal["proposal_id"] == identifier for proposal in proposals):
            return "known_proposal"
        if "i_min_ppm" in rates and "i_max_ppm" in rates and rates["i_min_ppm"] > rates["i_max_ppm"]:
            return "crossed_rates"
        if largest_floor(rates) > FEE_FLOOR_CAP:
            return "floor_above_its_cap"
        if balances.get(sender, 0) < bond:
            return "bond_not_held"
        _moved(balances, sender, -bond)
        votes = {"exploration_votes": {}, "adoption_votes": {}, "double_votes": []} if track == "protocol" \
            else {"votes": {}}
        proposals.append({"proposal_id": identifier, "submitter": sender, "payload": copy.deepcopy(params["payload"]),
                          "submitted_at": level, "phase": "submitted", **votes, "bond": bond})
        return "submitted"
    if not is_validator:
        return "voter_not_a_validator"
    proposal = next((entry for entry in proposals if entry["proposal_id"] == params["proposal_id"]), None)
    if proposal is None:
        return "unknown_proposal"
    phase = proposal["phase"]
    if phase not in OPEN_VOTES[track]:
        return "vote_not_open"
    if track == "treasury":
        proposal["votes"][sender] = params["vote"]                  # the last vote of a validator replaces its first
        return "voted"
    votes = proposal[phase + "_votes"]
    if sender not in votes:
        votes[sender] = params["vote"]                              # the first vote of a phase stands
    elif votes[sender] != params["vote"] and all((double["voter"], double["phase"]) != (sender, phase)
                                                 for double in proposal["double_votes"]):
        proposal["double_votes"].append({"voter": sender, "phase": phase, "level": level, "reported": False})
    return "voted"


def _without_floor(network_id: bytes, state: dict, tx: dict) -> bool:
    """Whether a transaction pays no floor: it is one of a validator, the
    governance takes it once its fee is paid, and it is a proposal, or the
    vote that adds its sender to those that voted in the phase."""
    if tx["kind"] not in ("governance_propose", "governance_vote") or tx["sender"] not in _listed(state):
        return False

    def voters(tables: dict) -> int:
        return sum(len(votes) for track in PHASES for entry in tables["governance"][track]
                   for name, votes in entry.items() if name.endswith("votes") and isinstance(votes, dict))

    tried = {name: copy.deepcopy(state[name]) for name in PROPOSING_TABLES}
    tried["balances"][tx["sender"]] = tried["balances"].get(tx["sender"], 0) - tx["fee"]
    did = _governed(network_id, tried, state["constants"], state["level"], tx)
    return did == "submitted" or did == "voted" and voters(tried) > voters(state)


def govern(network_id: bytes, before: dict, operations: list[dict]) -> dict:
    """What the proposals and the votes of a block do. `before` holds the
    level of the block (`level`), `protocol_bond`, `treasury_bond`, and the
    tables they read and write: `balances`, `validators` and `governance`.
    An operation is its `sender`, its `kind` and its `params`.

    Returns what each operation did, `submitted` or `voted`, or the rule
    that makes it fail; then `balances` and `governance` as the operations
    leave them."""
    tables = copy.deepcopy({name: before[name] for name in PROPOSING_TABLES})
    did = [_governed(network_id, tables, before, before["level"], operation) for operation in operations]
    return {"did": did, "balances": tables["balances"], "governance": tables["governance"]}


# -- what an attestation does (section 9.16) -----------------------------------

ATTESTING_RULES = {
    "amount_not_held": "The sender of an `attest` holds its `amount`.",
    "unknown_attestation": "A `revoke_attestation` names an attestation of the state.",
    "not_the_issuer": "Its sender is the issuer of that attestation.",
    "revoked_already": "That attestation is not revoked.",
    "slashed_attestation": "It is not slashed.",
}
ATTESTING_TABLES = ("balances", "attestations")


def _attested(network_id: bytes, tables: dict, level: int, tx: dict) -> str:
    """An `attest` or a `revoke_attestation` on the tables of a state, in
    the block of a level: `attested`, `revoked`, or the rule that makes it
    fail, in which case nothing has changed."""
    sender, params, balances, attestations = tx["sender"], tx["params"], tables["balances"], tables["attestations"]
    if tx["kind"] == "attest":
        if balances.get(sender, 0) < tx["amount"]:
            return "amount_not_held"
        identifier = attestation_id(network_id, tx).hex()
        if identifier in attestations:
            raise ValueError("two attestations of one sender under one nonce: no block holds them")
        _moved(balances, sender, -tx["amount"])
        attestations[identifier] = {"issuer": sender, "schema_id": params["schema_id"], "subject": params["subject"],
                                    "claim": copy.deepcopy(params["claim"]), "bond": tx["amount"],
                                    "issued_at": level, "slashed": False}
        return "attested"
    attestation = attestations.get(params["attestation_id"])
    if attestation is None:
        return "unknown_attestation"
    if attestation["issuer"] != sender:
        return "not_the_issuer"
    if "revoked_at" in attestation:
        return "revoked_already"
    if attestation["slashed"]:
        return "slashed_attestation"
    attestation["revoked_at"] = level
    return "revoked"


def attest(network_id: bytes, before: dict, operations: list[dict]) -> dict:
    """What the attestations of a block do, and their revocations. `before`
    holds the level of the block (`level`), `balances` and `attestations`.
    An operation is its `sender`, its `kind`, its `params` and, for an
    `attest`, its `nonce` and its `amount`.

    Returns what each operation did, `attested` or `revoked`, or the rule
    that makes it fail; then the two tables as the operations leave them.
    The bond of a revoked attestation returns later, at step 5 of a block:
    nothing returns here."""
    tables = copy.deepcopy({name: before[name] for name in ATTESTING_TABLES})
    did = [_attested(network_id, tables, before["level"], operation) for operation in operations]
    return {"did": did, **tables}


# -- what a contract does (section 9.16) ---------------------------------------
# This file has no interpreter of the language, and neither has the Go
# program: what the language says of a code is given to them. A vector
# carries it for each of its transactions that asks (`language`), and
# tests/test_schema_vectors.py asks the interpreter of the node the same
# questions and compares. Everything around the language is written here.

CONTRACT_RULES = {
    "code_refused": "The language accepts the `code` of an `originate`: the code reads, none of its statements is "
                    "more than 64 levels deep, and its types are right.",
    "fields_out_of_bounds": "That code declares 256 fields at most, each under a `name`.",
    "undeclared_field": "Every name of `initial_storage` is a field the code declares.",
    "wrong_value": "Every value of `initial_storage` is of the type of its field: an integer for `int`, `true` or "
                   "`false` for `bool`, a text for `string`, an address of the network for `address`.",
    "address_not_named": "`initial_storage` names every field of the type `address`.",
    "invariant_refused": "The invariants of the contract hold on its first storage.",
    "not_a_contract": "The `recipient` of a `call` is the address of a contract.",
    "payment_not_held": "The sender of a `call` holds its `amount`.",
    "wrong_parameters": "`entry` is an entry point of that contract, and `params` names the parameters of that entry "
                        "point, all of them and no other, each with a value of its type.",
    "execution_refused": "The execution succeeds: no `require` refuses, no value leaves the type `value`, the "
                         "execution stays within its 10,000 steps and its 64 levels, and the invariants hold on the "
                         "storage it leaves.",
    "adds_too_much": "What it adds by itself to its contract is `contract_bytes_per_block` bytes at most, in what a "
                     "contract weighs (section 9.18): for an origination, the contract it creates; for a call, its "
                     "storage once it has run, less its storage before.",
}
CONTRACT_TABLES = ("balances", "contracts")
DEFAULTS = {"int": 0, "bool": False, "string": ""}                  # a field of the type `address` has none


class Said:
    """What the language says of the transactions of a vector, by their
    positions (`language`). For an `originate`: `declares`, the fields of
    its code, each with its type, absent when the language refuses the
    code; then `receives`, what the check of its invariants is given, and
    `holds`, whether they hold. For a `call`: `takes`, the parameters of
    its entry point, each with its type, absent when the contract has no
    such entry point; then `receives`, what the execution is given, and
    `leaves`, the storage it leaves, absent when it fails.

    `receives` is not an answer: it is what an engine must have built when
    it asks, and an engine that built something else is told so. A vector
    says nothing that is not asked: `done` checks it."""

    def __init__(self, language: Mapping[str, dict] | None = None) -> None:
        self.language = dict(language or {})
        self.asked: set[tuple[str, str]] = set()

    def says(self, position: int, question: dict) -> Any:
        if str(position) not in self.language:
            raise ValueError(f"nothing is said of the language for the transaction {position}")
        said, asks = self.language[str(position)], question["asks"]
        self.asked.add((str(position), asks))
        if "receives" in question:
            if said.get("receives") != question["receives"]:
                raise ValueError(f"transaction {position}: not what its execution is said to receive")
            self.asked.add((str(position), "receives"))
        return said["holds"] if asks == "holds" else said.get(asks)

    def done(self) -> None:
        for position, said in self.language.items():
            if not any(where == position for where, _ in self.asked) or \
                    any((position, name) not in self.asked for name in said):
                raise ValueError(f"transaction {position}: more is said of the language than is asked")


def _of_type(network_id: bytes, value: Any, type_: str) -> bool:
    """Whether a value is of a type of the language."""
    if type_ == "int":
        return type(value) is int
    if type_ == "bool":
        return type(value) is bool
    if type_ == "string":
        return isinstance(value, str)
    try:
        address_hash(network_id, value)
    except ValueError:
        return False
    return type_ == "address"


def _is_a_name(text: str) -> bool:
    try:
        NAME.check(text, Context(b""), "")
    except Refused:
        return False
    return True


def _contracted(network_id: bytes, tables: dict, bound: int, tx: dict, says: Callable[[dict], Any]) -> str:
    """An `originate` or a `call` on the tables of a state: `originated`,
    `called`, or the rule that makes it fail, in which case nothing has
    changed. `says` answers for the language."""
    sender, balances, contracts = tx["sender"], tables["balances"], tables["contracts"]
    if tx["kind"] == "originate":
        code, named = tx["code"], tx["initial_storage"]
        declared = says({"asks": "declares", "code": code})
        if declared is None:
            return "code_refused"
        if len(declared) > LIMITS["contract_fields"] or not all(_is_a_name(name) for name in declared):
            return "fields_out_of_bounds"
        if any(name not in declared for name in named):
            return "undeclared_field"
        if any(not _of_type(network_id, value, declared[name]) for name, value in named.items()):
            return "wrong_value"
        if any(type_ == "address" and name not in named for name, type_ in declared.items()):
            return "address_not_named"
        address = ref.contract_address(network_id, transaction_id(network_id, tx))
        storage = {name: named[name] if name in named else DEFAULTS[type_] for name, type_ in declared.items()}
        receives = {"sender": sender, "amount": 0, "self": address, "balance": balances.get(address, 0),
                    "storage": storage}
        if not says({"asks": "holds", "code": code, "receives": receives}):
            return "invariant_refused"
        created = {"code": code, "storage": copy.deepcopy(storage)}
        if len(ref.canonical_json(created)) > bound:
            return "adds_too_much"
        contracts[address] = created
        return "originated"
    recipient, amount = tx["recipient"], tx["amount"]
    contract = contracts.get(recipient)
    if contract is None:
        return "not_a_contract"
    if balances.get(sender, 0) < amount:
        return "payment_not_held"
    takes = says({"asks": "takes", "code": contract["code"], "entry": tx["entry"]})
    if takes is None or set(tx["params"]) != set(takes) or \
            any(not _of_type(network_id, value, takes[name]) for name, value in tx["params"].items()):
        return "wrong_parameters"
    receives = {"sender": sender, "amount": amount, "self": recipient, "balance": balances.get(recipient, 0) + amount,
                "storage": copy.deepcopy(contract["storage"])}
    left = says({"asks": "leaves", "code": contract["code"], "entry": tx["entry"], "params": tx["params"],
                 "receives": receives})
    if left is None:
        return "execution_refused"
    # The code stays, so that what the call adds is what its storage grows by.
    if len(ref.canonical_json(left)) - len(ref.canonical_json(contract["storage"])) > bound:
        return "adds_too_much"
    _moved(balances, sender, -amount)
    _moved(balances, recipient, amount)
    contract["storage"] = copy.deepcopy(left)
    return "called"


def contract(network_id: bytes, before: dict, transactions: list[dict], language: Any) -> dict:
    """What the originations and the calls of a block do. `before` holds
    `balances`, `contracts` and the constant `contract_bytes_per_block`,
    under its name. These are whole transactions: the address of a
    contract comes from the identifier of the transaction that originates
    it. `language` answers for the language, question by
    question (`says`), and is told when everything is asked (`done`): a
    `Said`, which reads the answers a vector carries, or anything that has
    these two methods.

    Returns what each transaction did, `originated` or `called`, or the
    rule that makes it fail; then the two tables as they leave them."""
    tables = copy.deepcopy({name: before[name] for name in CONTRACT_TABLES})
    did = [_contracted(network_id, tables, before["contract_bytes_per_block"], tx,
                       lambda question, at=i: language.says(at, question))
           for i, tx in enumerate(transactions)]
    language.done()
    return {"did": did, **tables}


# -- the arithmetic of a block (section 9.17) ---------------------------------
# What chapter 2 left to three pages: the reward of a block and who receives
# it, whether a vote passes, and what a slash takes. Python cuts no integer,
# and a second client must not either.

MILLION = 1_000_000
YEAR_MS = 31_557_600_000                           # the milliseconds of a year of 365.25 days

ARITHMETIC_RULES = [
    "Every number is an integer, and no result on the way is cut to 64 bits.",
    "In a formula `*` is a product and `/` a division rounded down. Products and divisions are done from left to "
    "right, before sums and differences: `a * b / c` is the product of `a` and `b`, divided by `c`.",
]
REWARD_RULES = [
    "What is staked is the sum of the stakes of `validators` and of the amounts of `delegations`.",
    "`ratio` is `staked * 1000000 / total_supply`.",
    "The rate is `i_min_ppm` when `ratio` is `target_staking_ratio_ppm` or more.",
    "Otherwise `d` is `1000000 - ratio * 1000000 / target_staking_ratio_ppm`, `c` is "
    "`d * d * (3000000 - 2 * d) / 1000000000000`, and the rate is `i_min_ppm + (i_max_ppm - i_min_ppm) * c / 1000000`.",
    "The reward is `total_supply * rate / (1000000 * (31557600000 / target_block_time_ms))`, or what is left under "
    "2^63 - 1 where it would take `total_supply` beyond that bound.",
    "The treasury receives `reward * treasury_share_ppm / 1000000`, and the proposer of the block the rest.",
    "`total_supply` goes up by the reward.",
]
SHARING_RULES = [
    "The proposer keeps a commission, `received / 10`, of what it receives.",
    "Each address that has a delegation to the proposer receives `(received - commission) * amount / backing`: "
    "`amount` is the amount of its delegation, and `backing` the stake of the proposer plus the amounts of all the "
    "delegations to it.",
    "The proposer keeps what those addresses do not receive.",
]


def _delegated(state: dict, validator: str) -> int:
    """The amounts of the delegations to a validator, those that are unbonding left out."""
    return sum(delegation["amount"] for delegation in state["delegations"].values()
               if delegation["validator"] == validator)


def reward(before: dict, proposer: str) -> dict:
    """The reward of a block and who receives it. `before` holds
    `total_supply`, `treasury_address`, `parameters`, `validators` and
    `delegations` once the transactions of the block are applied and what
    matures in it is done. Returns what is staked, the rate, the reward, what
    each address receives (`credits`) and `total_supply` afterwards."""
    parameters, supply = before["parameters"], before["total_supply"]
    staked = (sum(validator["stake"] for validator in before["validators"])
              + sum(delegation["amount"] for delegation in before["delegations"].values()))
    ratio, target = staked * MILLION // supply, parameters["target_staking_ratio_ppm"]
    rate = parameters["i_min_ppm"]
    if ratio < target:
        d = MILLION - ratio * MILLION // target
        c = d * d * (3 * MILLION - 2 * d) // MILLION**2
        rate += (parameters["i_max_ppm"] - parameters["i_min_ppm"]) * c // MILLION
    minted = min(supply * rate // (MILLION * (YEAR_MS // parameters["target_block_time_ms"])), INT_MAX - supply)
    to_treasury = minted * parameters["treasury_share_ppm"] // MILLION
    received = minted - to_treasury
    credits: dict[str, int] = {}
    _moved(credits, before["treasury_address"], to_treasury)
    backing = _delegated(before, proposer) + next(validator["stake"] for validator in before["validators"]
                                                  if validator["address"] == proposer)
    kept = received
    for delegator, delegation in before["delegations"].items():
        if delegation["validator"] == proposer:
            share = (received - received // 10) * delegation["amount"] // backing
            _moved(credits, delegator, share)
            kept -= share
    _moved(credits, proposer, kept)
    return {"staked": staked, "rate": rate, "reward": minted, "credits": credits, "total_supply": supply + minted}


VOTING_RULES = [
    "The weight of a validator is its weight in `consensus_set` on the protocol track, and the square root of that "
    "weight, rounded down, on the treasury track.",
    "`yes` is the sum of the weights of the validators whose vote is `yes`, `no` that of those whose vote is `no`, "
    "and `total` that of all the validators. An `abstain` adds to neither.",
    "A vote reaches its quorum when `4 * (yes + no)` is `total` or more.",
    "A vote of the protocol track passes when it reaches its quorum and `5 * yes` is `4 * (yes + no)` or more.",
    "A vote of the treasury track passes when it reaches its quorum and `2 * yes` is more than `yes + no`.",
]


def tally(consensus_set: list[dict], ballots: dict, track: str) -> dict:
    """Whether a vote passes: the weights of its `yes` and of its `no`,
    that of all the validators, whether it reaches its quorum and whether
    it passes. `ballots` gives the vote of each validator that voted."""
    weights = {entry["address"]: entry["stake"] if track == "protocol" else math.isqrt(entry["stake"])
               for entry in consensus_set}
    yes = sum(weights[voter] for voter, ballot in ballots.items() if ballot == "yes")
    no = sum(weights[voter] for voter, ballot in ballots.items() if ballot == "no")
    total = sum(weights.values())
    quorum = 4 * (yes + no) >= total
    majority = 5 * yes >= 4 * (yes + no) if track == "protocol" else 2 * yes > yes + no
    return {"yes": yes, "no": no, "total": total, "quorum": quorum, "passes": quorum and majority}


SLASHING_RULES = [
    "A `slash_equivocation` reports its `equivocator` for an offence of the level of its double vote, the first one "
    "of `double_votes` that is not reported and whose level plus `report_window_blocks` is not below the level of the "
    "block, and marks that double vote `reported`.",
    "A `slash_consensus_equivocation` reports the validator of its two votes for an offence of their level, and adds "
    "the slashed vote to `consensus_slashes`.",
    "Each of the two adds a pending slash at the end of `pending_slashes`: the validator, the level of the offence, "
    "the sender of the transaction as its `reporter`, and `due`, the boundary of the level of the block. It takes "
    "nothing and pays nothing.",
    "When it is the 63rd or the 64th of its validator, it holds `ended_from` too: the level of the block less "
    "`report_window_blocks`, or 0 where that is less than 0.",
    "A slash of a validator for an offence of level `L`, when it bites, takes `stake * 30 / 100` from its stake: a "
    "tenth of that, rounded down, goes to its `reporter`, and the rest is burned.",
    "It takes `amount * 30 / 100` from every tranche bonded at level `L` or before, in each delegation to that "
    "validator, and in each delegation to it that is unbonding and stopped weighing at level `L` or after. What it "
    "takes from a tranche is burned, and the `amount` of the delegation goes down by it.",
    "When it holds `ended_from`, it takes as much from two sets of tranches more, whatever their level: in each "
    "delegation to that validator that stands, those that the last snapshot counted; and in each delegation to it that "
    "is unbonding and stopped weighing at the level `ended_from` or after, those that weighed until it did.",
    "The weight of that validator in `consensus_set` goes down by what is taken from its stake and from the tranches "
    "that the last snapshot counted, in the delegations to it that are not unbonding.",
    "A `slash_attestation_equivocation` takes `bond * 30 / 100` from the larger of the bonds of its two "
    "attestations: a tenth of that, rounded down, goes to the sender of the transaction, and the rest is burned.",
    "What is left of the two bonds returns to their issuer: both bonds become 0, and both attestations become "
    "`slashed`.",
    "`total_supply` goes down by what is burned, and nothing of a slash goes to the treasury.",
]
SLASH_RULES = {
    "no_double_vote": "A `slash_equivocation` names a proposal of the protocol track on which its `equivocator` has "
                      "a double vote that is not reported.",
    "not_an_offence": "The two votes of a `slash_consensus_equivocation` are of one validator, of one kind, of one "
                      "level and of one round, and for two blocks.",
    "not_a_validator": "Their validator is a validator of the state.",
    "not_yet": "Their level is not above the level of the block.",
    "too_old": "The level of the offence plus `report_window_blocks` is not below the level of the block.",
    "slashed_already": "No slashed vote of the state is of that validator, kind, level and round.",
    "not_two": "A `slash_attestation_equivocation` names two attestations of the state, and not one of them twice.",
    "no_contradiction": "They are of one issuer, under one `schema_id` and about one `subject`, and their claims "
                        "differ: their canonical JSON is not the same.",
    "slashed_before": "Neither of them is slashed.",
    "not_at_once": "Neither was revoked before the other was issued.",
    "due_out_of_range": "The level at which the slash of a validator is due, the boundary of the level of the block, "
                        "is not above 2^63 - 1.",
    "pending_full": "The validator that is reported has fewer than 64 pending slashes.",
    "nothing_to_take": "The slash takes something: 1 mukrn at least, from a stake, a tranche or a bond, as they are "
                       "when the operation is applied.",
}
SLASHED_TABLES = ("validators", "delegations", "delegation_unbonding", "attestations", "consensus_slashes",
                  "pending_slashes", "protocol")


# The rule of the two reports whose proof is the state, once an emergency has started. It is no member of the table
# above: it stands in a paragraph of its own.
DEPARTURE_RULES = {
    "before_a_departure": "Neither of the two things that a `slash_equivocation` or a `slash_attestation_equivocation` "
                          "compares dates from before the last departure: the `level` of the double vote, and the "
                          "`issued_at` of both attestations, are not below the level of the last `emergency` of "
                          "`regimes`.",
}


def _reported(tables: dict, protocol: list[dict], level: int, constants: dict,
              operation: dict) -> str | tuple[str, dict[str, int], int]:
    """What the report of an offence does to the tables of a state, in the
    block of a level: the rule that makes it fail, the first one broken in
    the order of the document, or what it did, `reported` or `slashed`,
    what each address receives and what is burned. An operation is its
    `sender`, its `kind` and its `params`."""
    sender, kind, params = operation["sender"], operation["kind"], operation["params"]
    window = constants["report_window_blocks"]
    credits: dict[str, int] = {}
    started = [entry["level"] for entry in tables.get("regimes", ()) if entry["regime"] == "emergency"]
    if kind == "slash_attestation_equivocation":
        named = [params["attestation_id_1"], params["attestation_id_2"]]
        if named[0] == named[1] or any(identifier not in tables["attestations"] for identifier in named):
            return "not_two"
        one, two = (tables["attestations"][identifier] for identifier in named)
        if any(one[name] != two[name] for name in ("issuer", "schema_id", "subject")) \
                or ref.canonical_json(one["claim"]) == ref.canonical_json(two["claim"]):
            return "no_contradiction"
        if one["slashed"] or two["slashed"]:
            return "slashed_before"
        if any("revoked_at" in first and first["revoked_at"] < second["issued_at"]
               for first, second in ((one, two), (two, one))):
            return "not_at_once"
        if any(attestation["issued_at"] < level for attestation in (one, two)
               for level in started):
            return "before_a_departure"
        taken = _cut(max(one["bond"], two["bond"]))
        if taken == 0:
            return "nothing_to_take"
        _moved(credits, one["issuer"], one["bond"] + two["bond"] - taken)
        _moved(credits, sender, taken // 10)
        for attestation in (one, two):
            attestation.update(bond=0, slashed=True)
        return "slashed", credits, taken - taken // 10
    if kind == "slash_equivocation":
        doubles = [double for proposal in protocol if proposal["proposal_id"] == params["proposal_id"]
                   for double in proposal["double_votes"]
                   if double["voter"] == params["equivocator"] and not double["reported"]]
        if not doubles:
            return "no_double_vote"
        doubles = [double for double in doubles if level <= double["level"] + window]
        if not doubles:
            return "too_old"
        offender, offence = params["equivocator"], doubles[0]["level"]
        if any(offence < level for level in started):
            return "before_a_departure"
    else:
        one, two = params["msg_a"], params["msg_b"]
        if any(one[name] != two[name] for name in ("validator", "kind", "level", "round")) \
                or one["block_hash"] == two["block_hash"]:
            return "not_an_offence"
        offender, offence = one["validator"], one["level"]
        vote = {"validator": offender, "kind": one["kind"], "level": offence, "round": one["round"]}
        if all(entry["address"] != offender for entry in tables["validators"]):
            return "not_a_validator"
        if offence > level:
            return "not_yet"
        if offence + window < level:
            return "too_old"
        if vote in tables["consensus_slashes"]:
            return "slashed_already"
    if boundary_of(constants, level) > INT_MAX:
        return "due_out_of_range"
    ahead = sum(waiting["validator"] == offender for waiting in tables["pending_slashes"])
    if ahead >= LIMITS["pending_slashes_per_validator"]:
        return "pending_full"
    waits = {"validator": offender, "offence": offence, "reporter": sender, "due": boundary_of(constants, level)}
    if ahead + WIDE >= LIMITS["pending_slashes_per_validator"]:
        waits["ended_from"] = level - window if level > window else 0
    stake = next(entry["stake"] for entry in tables["validators"] if entry["address"] == offender)
    if not _cut(stake) and not any(_cut(tranche["amount"]) for _, tranche in _answering(tables, constants, waits)):
        return "nothing_to_take"
    if kind == "slash_equivocation":
        doubles[0]["reported"] = True
    else:
        tables["consensus_slashes"].append(vote)
    tables["pending_slashes"].append(waits)
    return "reported", {}, 0


def slash(before: dict, operations: list[dict]) -> dict:
    """What the reports of offences in a block do. `before` holds the level
    of the block (`level`), `report_window_blocks`,
    `weight_period_blocks`, `backup_key_delay_blocks`, and the tables a
    report reads and writes: `validators`, `delegations`,
    `delegation_unbonding`, `attestations`, `consensus_slashes`,
    `pending_slashes` and, under `protocol`, the proposals of the protocol
    track, each with its `proposal_id` and its `double_votes`; and
    `regimes`, the history of the regimes, once an emergency has started.
    An operation is its `sender`, its `kind` and its `params`.

    Returns what each operation did, `reported`, `slashed` for two
    attestations, or the rule that makes it fail; then what each address
    receives (`credits`), what was burned, and the tables as the operations
    leave them."""
    tables = copy.deepcopy({name: before[name] for name in (*SLASHED_TABLES, "regimes") if name in before})
    credits: dict[str, int] = {}
    burned, did = 0, []
    for operation in operations:
        outcome = _reported(tables, tables["protocol"], before["level"], before, operation)
        if isinstance(outcome, str):
            did.append(outcome)
            continue
        for address, amount in outcome[1].items():
            _moved(credits, address, amount)
        burned += outcome[2]
        did.append(outcome[0])
    return {"did": did, "credits": credits, "burned": burned, **{name: tables[name] for name in SLASHED_TABLES}}


# -- a whole block (section 9.18) ----------------------------------------------
# The nine steps of section 9.16 on a whole state. The engines above do the
# work: this one puts them in order, on one state, and the rules of a state
# (section 9.12) judge what it leaves.

WHOLE_BLOCK_RULES = {
    "wrong_level": "The `level` of its header is the `level` of the state plus 1.",
    "too_many_executions": "It holds `creations_per_block` transactions of the kind `originate` at most, and "
                           "`calls_per_block` of the kind `call` at most.",
    "contracts_grow_too_much": "It adds `contract_bytes_per_block` bytes to the contracts of the state at most: what "
                               "they weigh once its transactions are applied, less what they weighed before it. A "
                               "contract weighs the bytes of the canonical JSON of its entry in `contracts`, its "
                               "`code` and its `storage`.",
    "wrong_state_root": "The `state_root` of its header is the root of the state the block leads to, computed by "
                        "the function that state names.",
}


def _lost(state: dict, bond: int) -> None:
    """A bond that is lost: half of it is burned, rounded down, and the rest goes to the treasury."""
    state["total_supply"] -= bond // 2
    _moved(state["balances"], state["treasury_address"], bond - bond // 2)


def _guarded(state: dict, tx: dict) -> bool:
    """The transaction of a guardian on a whole state: what `guard` says of
    it, done. Whether the operation succeeded."""
    constants, balances, treasury = state["constants"], state["balances"], state["treasury_address"]
    named = [proposal for proposal in state["governance"]["treasury"]
             if proposal["proposal_id"] == tx["params"]["proposal_id"]]
    payments = {}
    for proposal in named:
        recipients = proposal["payload"]["recipients"]
        payments[proposal["proposal_id"]] = {
            "phase": proposal["phase"], "voted": phase_ends("treasury", proposal, constants)["voting"],
            "total": sum(recipient["amount"] for recipient in recipients),
            "to_itself": sum(recipient["amount"] for recipient in recipients if recipient["address"] == treasury),
            **({"released_by": proposal["released_by"]} if "released_by" in proposal else {})}
    before = {"level": state["level"], "guardians": state["guardians"], "treasury": balances.get(treasury, 0),
              "treasury_bond": constants["treasury_bond"], "guardian_delay_blocks": constants["guardian_delay_blocks"],
              "payments": payments}
    operation = {"sender": tx["sender"], "kind": tx["kind"], "proposal_id": tx["params"]["proposal_id"]}
    did = guard(before, [operation])["did"][0]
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
        _lost(state, bond)
        return True
    proposal["phase"] = "executed"
    for recipient in proposal["payload"]["recipients"]:
        _moved(balances, treasury, -recipient["amount"])
        _moved(balances, recipient["address"], recipient["amount"])
    _moved(balances, proposal["submitter"], bond)
    return True


def _operated(network_id: bytes, state: dict, tx: dict, says: Callable[[dict], Any]) -> bool:
    """The operation of a transaction that has paid, on a whole state:
    whether it succeeded. One that fails changes nothing else. `says`
    answers for the language, when the transaction creates or calls a
    contract."""
    balances, kind, level, constants = state["balances"], tx["kind"], state["level"], state["constants"]
    if kind == "transfer":
        if balances.get(tx["sender"], 0) < tx["amount"]:
            return False
        _moved(balances, tx["sender"], -tx["amount"])
        _moved(balances, tx["recipient"], tx["amount"])
        return True
    if kind in ("release_payment", "cancel_payment"):
        return _guarded(state, tx)
    if kind in ("delegate_stake", "undelegate_stake"):
        return _staked(state, level, constants, tx) not in DELEGATING_RULES
    if kind in ("governance_propose", "governance_vote"):
        return _governed(network_id, state, constants, level, tx) not in PROPOSING_RULES
    if kind in ("attest", "revoke_attestation"):
        return _attested(network_id, state, level, tx) not in ATTESTING_RULES
    if kind in ("originate", "call"):
        return _contracted(network_id, state, constants["contract_bytes_per_block"], tx, says) not in CONTRACT_RULES
    if kind == "rotate_key":
        return _rotated(state["keys"], level, tx, state["emergency"], departures(state)) not in ROTATING_RULES
    outcome = _reported(state, state["governance"]["protocol"], level, constants, tx)
    if isinstance(outcome, str):
        return False
    for address, amount in outcome[1].items():
        _moved(balances, address, amount)
    state["total_supply"] -= outcome[2]
    return True


def _moved_on(state: dict) -> None:
    """Step 7: every proposal whose phase ends at the level of the state
    moves on. A vote is counted with the weights the state holds then, and
    the proposals it decides are settled by `decide`, in their order."""
    level, constants, balances = state["level"], state["constants"], state["balances"]
    next_phase = {"submitted": {"protocol": "exploration", "treasury": "voting"}, "cooldown": {"protocol": "adoption"}}
    decided: dict[str, list[tuple[dict, dict]]] = {"protocol": [], "treasury": []}
    for track in PHASES:
        for proposal in state["governance"][track]:
            phase = proposal["phase"]
            if phase in OVER[track] or phase_window(track, proposal, constants)[1] != level:
                continue
            if phase in next_phase:
                proposal["phase"] = next_phase[phase][track]
            elif phase == "passed":
                decided[track].append((proposal, {"phase": "passed"}))
            else:
                votes = proposal["votes"] if track == "treasury" else proposal[phase + "_votes"]
                passes = tally(state["consensus_set"], votes, track)["passes"]
                if phase == "exploration" and passes:
                    proposal["phase"] = "cooldown"
                else:
                    decided[track].append((proposal, {"phase": phase, "payload": proposal["payload"],
                                                      "passes": passes}))
    held = balances.get(state["treasury_address"], 0)
    result = decide({"parameters": state["parameters"], "state_root_function": state["state_root_function"],
                     "treasury": held, "protocol_bond": constants["protocol_bond"],
                     "treasury_bond": constants["treasury_bond"]},
                    [entry for _, entry in decided["protocol"]], [entry for _, entry in decided["treasury"]])
    state["parameters"], state["state_root_function"] = result["parameters"], result["state_root_function"]
    _moved(balances, state["treasury_address"], result["treasury_holds"] - held)
    state["total_supply"] -= result["burned"]
    for track in PHASES:
        for (proposal, _), phase in zip(decided[track], result[track]):
            proposal["phase"] = phase
            if phase == "passed":
                continue
            bond = proposal.pop("bond")
            proposal.pop("released_by", None)
            proposal["ended_at"] = level
            if phase == "activated":
                _moved(balances, proposal["submitter"], bond)


def _weights_opened(new: dict) -> None:
    """What step 1 of a block does to the weights, on the state before it,
    whose `level` is already that of the block."""
    constants, level = new["constants"], new["level"]
    snapshot = last_boundary(constants, level)
    if snapshot == level and new["regimes"][-1]["regime"] != "emergency":     # what weighed until the period ends
        new["previous_consensus_set"] = copy.deepcopy(new["consensus_set"])
    if level % constants["epoch_blocks"] == 0:         # what weighs before the block, for the draws of the next epoch
        new["draw_weights"] = [{"address": validator["address"],
                                "stake": validator["stake"] + weighed(new, snapshot, validator["address"])}
                               for validator in new["validators"]]


def _ended(new: dict, proposer: str, parent_hash: str) -> None:
    """Steps 3 to 9 of a block, on the state its transactions left."""
    level, balances, constants = new["level"], new["balances"], new["constants"]
    new["total_supply"] -= _matured(new, level, constants)["burned"]                     # step 3
    minted = reward(new, proposer)                                                       # step 4
    for address, amount in minted["credits"].items():
        _moved(balances, address, amount)
    new["total_supply"] = minted["total_supply"]
    for attestation in new["attestations"].values():                                     # step 5
        if "revoked_at" in attestation \
                and attestation["revoked_at"] + constants["attestation_unbonding_blocks"] == level:
            _moved(balances, attestation["issuer"], attestation["bond"])
            attestation["bond"] = 0
    _returned(new, constants, level)                                                     # step 6
    _moved_on(new)                                                                       # step 7
    window = constants["report_window_blocks"]                                           # step 8
    for track in PHASES:
        new["governance"][track] = [proposal for proposal in new["governance"][track]
                                    if "ended_at" not in proposal or proposal["ended_at"] + window != level]
    new["consensus_slashes"] = [vote for vote in new["consensus_slashes"] if vote["level"] + window != level]
    if new["regimes"][-1]["regime"] == "exit":
        left = new["regimes"][-1]["level"]
        new["emergency"]["punished"] = [fault for fault in new["emergency"]["punished"]
                                        if level < max(left, fault.get("level", 0)) + window]
    # Step 9. A bit of the parent of this block enters at the end of the bits, and the oldest one leaves.
    bits = bin(int(new["draw_bits"], 16))[2:].zfill(384) + bin(int(parent_hash, 16))[-1]
    new["draw_bits"] = f"{int(bits[1:], 2):096x}"
    if last_boundary(constants, level) == level and new["regimes"][-1]["regime"] != "emergency":
        new["consensus_set"] = [{"address": validator["address"],
                                 "stake": validator["stake"] + weighed(new, level, validator["address"])}
                                for validator in new["validators"]]
    if level % constants["epoch_blocks"] == 0:
        new["draw_seed"] = new["draw_bits"]                            # the seed of the draws of the next epoch


# The kinds that no block of an emergency holds (section 9.36).
STOPPED = {"delegate_stake", "undelegate_stake", "governance_propose", "governance_vote", "release_payment",
           "cancel_payment", "rotate_key"}


REGIME_RULES = {
    "not_in_this_regime": "A block of an emergency holds no operation on stakes or on the governance, none of a "
                          "guardian and no rotation of keys, and no block holds a rescue before the first emergency.",
}
RESCUE_RULES = {
    "rescue_of_a_validator": "Its sender is not a validator.",
    "rescue_not_needed": "No key of its sender signs at the level of the block (section 9.14).",
    "no_key_for_a_rescue": "Its sender has a backup key at the level of the block (section 9.31), or carries it, and "
                           "no rescue before it in the block is of its sender.",
    "rescue_key_recorded": "Its sender has not had the emergency key it names.",
    "rescue_out_of_range": "The level after the one of the block is not above 2^63 - 1.",
    "wrong_rescue_fee": "Its `fee` is `rescue_fee`.",
    "too_many_rescues": "The rescues before it in the block are fewer than `rescues_per_block`.",
}


def _rescued(network_id: bytes, state: dict, tx: dict, before: list[dict]) -> str | None:
    """A rescue on the state of its block (section 9.36): the rule it
    breaks, or nothing once it is done. `before` are the rescues that the
    block holds before it. The signature is not looked at."""
    holder, level, minimum = tx["sender"], state["level"], state["constants"]["rescue_fee"]
    named, balance = tx["params"]["emergency_key"], state["balances"].get(tx["sender"], 0)
    if tx["chain_id"] != state["chain_id"]:
        return "wrong_chain"
    if not tx["nonce"] == state["nonces"].get(holder, 0) < INT_MAX:
        return "wrong_nonce"
    if holder in _listed(state):
        return "rescue_of_a_validator"
    registry = copy.deepcopy(state["keys"])
    rule = _keyed(network_id, registry, level, tx)
    if rule is not None:
        return rule
    recorded_here = registry[holder][-1]["from"] == level + 1                    # an earlier rescue of the block
    if cr.signing_scheme(state, holder, level, level) is not None:
        return "rescue_not_needed"
    if recorded_here or cr.backup_key({**state, "keys": registry}, state["emergency"], holder, level) is None:
        return "no_key_for_a_rescue"
    if named in [entry["public_key"] for entry in registry[holder]]:
        return "rescue_key_recorded"
    if level == INT_MAX:
        return "rescue_out_of_range"
    if tx["fee"] != minimum:
        return "wrong_rescue_fee"
    # Who has delegated the price pays nothing, whatever it holds; any other pays it.
    price = 0 if state["delegations"].get(holder, {"amount": 0})["amount"] >= minimum else minimum
    if price > balance:
        return "unpaid_fee"
    if len(before) >= state["constants"]["rescues_per_block"]:
        return "too_many_rescues"
    state["keys"] = registry
    registry[holder].append({"from": level + 1, "public_key": named})
    _moved(state["balances"], holder, -price)
    state["total_supply"] -= price
    state["nonces"][holder] = tx["nonce"] + 1
    return None


def _exit_counted(new: dict) -> None:
    """The votes for the exit that the record holds, counted once the block
    has taken its objects (section 9.37): the level of the exit is written
    once, at the block where they pass two thirds."""
    record, weights = new["emergency"], {entry["address"]: entry["stake"] for entry in new["consensus_set"]}
    if "exit_level" in record or not record["exit_votes"]:
        return
    starts = new["level"] + new["constants"]["exit_delay_blocks"]
    against = sum(weight for address, weight in weights.items() if address not in record["exit_votes"])
    if sum(weights[address] for address in record["exit_votes"]) > 2 * against and starts <= INT_MAX:
        record["exit_level"] = starts


def transition(network_id: bytes, state: dict, block: dict, language: Any = None) -> dict:
    """What a block does to a whole state, by the nine steps of section
    9.16: the state it leads to and the positions of the transactions whose
    operation failed, or the rule that makes the block invalid. The root of
    that state is not looked at here: `apply` does.

    The blocks of these vectors hold every kind of transaction, among them
    the first transaction of an account, which carries its key, and a
    `rotate_key`. Their proposer is a validator: no signature is verified,
    and neither is the draw of the proposer, nor the moment of the block,
    which is a rule of two headers (`cadence`). `language` answers for the
    language where a block creates or calls a contract (`Said`)."""
    header, transactions = block["header"], block["transactions"]
    level, proposer = header["level"], header["proposer"]
    if level != state["level"] + 1:
        return {"valid": False, "rule": "wrong_level"}
    if _too_large(state["parameters"], transactions):
        return {"valid": False, "rule": "block_too_large"}
    if _too_many(state["constants"], transactions):
        return {"valid": False, "rule": "too_many_executions"}
    if proposer not in _listed(state):
        raise ValueError("the proposer of a whole block of these vectors is a validator")
    new = copy.deepcopy(state)
    balances = new["balances"]
    language = Said() if language is None else language
    new["level"] = level                                                                 # step 1
    last = new["regimes"][-1]
    if last["regime"] == "emergency" and last["level"] < level:
        last.setdefault("first_block", header.get("parent_hash"))
        if new["emergency"].get("exit_level") == level:
            last = {"regime": "exit", "level": level, "crisis": last["crisis"]}
            new["regimes"].append(last)
    _weights_opened(new)
    _exit_counted(new)
    failed = []
    for i, tx in enumerate(transactions):                                                # step 2
        opens = tx["kind"] != "rescue_key" and tx.get("public_key", "").startswith("kpk2.")
        rule = "not_in_this_regime" if last["regime"] == "emergency" and (tx["kind"] in STOPPED or opens) else None
        if tx["kind"] == "rescue_key":
            rule = _rescued(network_id, new, tx, [one for one in transactions[:i] if one["kind"] == "rescue_key"]) \
                if departures(new) else "not_in_this_regime"
            if rule is None:
                continue
        rule = rule or _charged(new, balances, new["nonces"], proposer, tx, _without_floor(network_id, new, tx))
        rule = rule or _keyed(network_id, new["keys"], level, tx, departures(new))
        if rule is not None:
            return {"valid": False, "rule": rule, "at": i}
        if not _operated(network_id, new, tx, lambda question, at=i: language.says(at, question)):
            failed.append(i)
    language.done()
    if _weighed(new) - _weighed(state) > state["constants"]["contract_bytes_per_block"]:
        return {"valid": False, "rule": "contracts_grow_too_much"}
    _ended(new, proposer, header["parent_hash"])                                         # steps 3 to 9
    return {"valid": True, "state": new, "failed": failed}


def apply(network_id: bytes, state: dict, block: dict, language: Any = None) -> dict:
    """A whole block on a whole state: what `transition` gives, when the
    header of the block commits to the state it leads to."""
    result = transition(network_id, state, block, language)
    if result["valid"] and block["header"]["state_root"] != state_root(network_id, result["state"]).hex():
        return {"valid": False, "rule": "wrong_state_root"}
    return result


# -- the first emergency block (section 9.35) -----------------------------------

def _cancelled(state: dict) -> dict:
    """The state after P without what hybrid signatures asked for and that
    still waited there: no pending slash, no end of a delegation, no tranche
    that the last snapshot did not count, and no delegation that a slash
    held past its `release_at`."""
    new, last = copy.deepcopy(state), last_boundary(state["constants"], state["level"])
    wait, balances = state["constants"]["backup_key_delay_blocks"], new["balances"]
    new["pending_slashes"] = []
    for delegator, holding in list(new["delegations"].items()):
        kept = [tranche for tranche in holding["tranches"] if tranche["level"] + wait <= last]
        amount = sum(tranche["amount"] for tranche in kept)
        _moved(balances, delegator, holding["amount"] - amount)
        new["delegations"][delegator] = {"validator": holding["validator"], "amount": amount, "tranches": kept}
        if not kept:
            del new["delegations"][delegator]
    for leaving in new["delegation_unbonding"]:
        if leaving["release_at"] <= state["level"]:
            _moved(balances, leaving["delegator"], leaving["amount"])
    new["delegation_unbonding"] = [leaving for leaving in new["delegation_unbonding"]
                                   if leaving["release_at"] > state["level"]]
    return new


def departed(state: dict, block: dict) -> dict:
    """The state that a first emergency block leads to from the state after
    P. Nothing is judged: the block is one that its rules let through."""
    header, record = block["header"], state["emergency"]
    level = header["level"]
    new = {**_cancelled(state), "level": level}
    for declaration in block["declarations"]:
        holder = declaration["validator"]
        in_p = [entry for entry in record["withdrawals"].get(holder, ()) if entry["level"] == state["level"]]
        signer = cr.backup_key(state, record, holder, level if in_p else state["level"])
        kept, lines = (new["emergency"][name].setdefault(holder, []) for name in ("declarations", "backup_keys"))
        joined = declaration.get("withdrawal")
        if joined is not None:                                         # it is recorded first, with its two lines
            for entry in kept:
                if entry["declaration"]["sequence"] == joined["sequence"]:
                    del entry["declaration"]["signature"]
            new["emergency"]["withdrawals"].setdefault(holder, []).append({
                "level": level, "crisis": joined["crisis"], "sequence": joined["sequence"], "backup_key": signer,
                "emergency_key": joined["declaration"]["emergency_key"], "new_backup_key": joined["new_backup_key"]})
            if (signer, "signed") not in [(line["backup_key"], line["role"]) for line in lines]:
                lines.append({"level": level, "backup_key": signer, "role": "signed"})
            signer = joined["new_backup_key"]
            lines.append({"level": level, "backup_key": signer, "role": "named"})
        if all(entry["declaration"]["sequence"] != declaration["sequence"] for entry in kept):
            bare = {name: item for name, item in declaration.items() if name != "withdrawal"}
            kept.append({"level": level, "backup_key": signer, "declaration": copy.deepcopy(bare)})
            lines.append({"level": level, "backup_key": signer, "role": "signed"})
            del lines[:-256]
        if level < INT_MAX:
            new["keys"][holder].append({"from": level + 1, "public_key": declaration["emergency_key"]})
    new["regimes"].append({"regime": "emergency", "level": level, "crisis": record["crisis"]})
    if state["schemes"][0]["status"] == "active":
        new["schemes"][0] = {"scheme": 1, "status": "retired", "retired_at": level}
    new["schemes"][1:] = [{"scheme": 2, "status": "active"}, {"scheme": 3, "status": "active"}]
    for track, proposals in new["governance"].items():
        for i, proposal in enumerate(proposals):
            if "ended_at" not in proposal:
                _moved(new["balances"], proposal["submitter"], proposal["bond"])
                kept = {name: item for name, item in proposal.items() if name not in ("bond", "released_by")}
                proposals[i] = {**kept, "phase": "closed", "ended_at": level}
    new["consensus_slashes"] = []
    _ended(new, header["proposer"], header["parent_hash"])
    new["draw_seed"] = new["draw_bits"] = "0" * 96
    new["draw_weights"] = copy.deepcopy(new["consensus_set"])
    return new


# -- the moment of a block (section 9.7) ---------------------------------------
# One rule of a block, one thing a node does and one thing a validator does.
# The rule reads two headers and a constant of the network, and no state: any
# client checks it on a whole history. The other two read a clock, so they
# say nothing of the block itself.

CADENCE_RULES = {
    "too_soon": "The `timestamp` of a block is at least the `timestamp` of its parent plus `min_block_seconds`, or "
                "plus `emergency_min_block_seconds` in an emergency and in the exit from one.",
}
CLOCK_SECONDS = 10                                 # how far ahead of its clock a node lets a block be dated
CLOCK_RULES = [
    f"A node does not apply a block whose `timestamp` is more than {CLOCK_SECONDS} seconds ahead of its clock, "
    "and a validator does not vote for one.",
    "A validator does not vote for the block of a first proposal whose `timestamp` is more than `behind_seconds` "
    "behind its clock.",
]


def cadence(constants: Mapping[str, int], parent: dict, header: dict) -> str | None:
    """The rule that ties the moment of a block to that of its parent: the
    code of the rule the block breaks, which makes it invalid, or nothing.
    `constants` holds `min_block_seconds`, which the genesis fixes;
    `parent` is the header of the block of the level before, the one whose
    hash is the `parent_hash` of `header`: for the block of level 1, the
    ten fields of the block of level 0 (`first_header`). Nothing else of
    the two headers is read, and no integer is cut to 64 bits."""
    if header["timestamp"] < parent["timestamp"] + constants["min_block_seconds"]:
        return "too_soon"
    return None


def cadence_of(regime: str, constants: dict, parent: dict, header: dict) -> str | None:
    """The same rule with the interval of a regime: that of an emergency
    and of the exit from one is a constant of its own."""
    interval = "min_block_seconds" if regime == "normal" else "emergency_min_block_seconds"
    return cadence({"min_block_seconds": constants[interval]}, parent, header)


def ahead(header: dict, clock: int) -> bool:
    """Whether a block is dated too far ahead of a clock, in which case a
    node does not apply it and a validator does not vote for it. `clock`
    is the time of that node in whole seconds since 1 January 1970, as a
    `timestamp` is. The block is not invalid: the same node applies it
    once its clock has caught up."""
    return header["timestamp"] - clock > CLOCK_SECONDS


def behind(constants: Mapping[str, int], header: dict, clock: int) -> bool:
    """Whether a block is dated too far behind a clock for a validator to
    vote for it as the block of a first proposal: more than
    `behind_seconds`, which `constants` holds and the genesis fixes. A
    block proposed again keeps the moment of its first proposal, and is
    not judged so. The block is not invalid: a node applies it, final,
    whenever it comes. `clock` is read as for `ahead`."""
    return clock - header["timestamp"] > constants["behind_seconds"]


# -- one request for blocks at a time (section 9.8) ---------------------------

ASKING_RULES = [
    "A node has one `get_blocks` waiting on a connection at most: it sends no other before the answer comes.",
    "A `blocks` frame is the answer to the request that waits. A node that receives one while none waits refuses "
    "it, as it refuses an answer that breaks one of the two rules it can check.",
    "A node answers the requests of a connection in the order it receives them.",
    "A node that reads four bytes that announce more than a frame can hold closes the connection: it reads no "
    "further, so it cannot tell where the next frame would start.",
]


def exchange(steps: list[dict]) -> list[str]:
    """What happens on a connection, as the node that asks sees it. A step
    is a request the node sends (`ask`: the first and the last level), a
    `blocks` frame it receives (`blocks`: the levels of its blocks), or the
    four bytes it reads before a frame (`prefix`, in hexadecimal). Each
    step is `accepted` or `refused`; after four bytes that announce too
    much the connection is `closed`, and so is every step that follows."""
    verdicts: list[str] = []
    waiting: tuple[int, int] | None = None
    closed = False
    for step in steps:
        if closed:
            verdicts.append("closed")
        elif "ask" in step:
            verdicts.append("refused" if waiting else "accepted")
            waiting = waiting or (step["ask"][0], step["ask"][1])
        elif "blocks" in step:
            answer_to = waiting and answer_verdict(waiting[0], waiting[1], step["blocks"])
            verdicts.append("accepted" if answer_to == "accepted" else "refused")
            if answer_to == "accepted":
                waiting = None
        else:
            try:
                announced(bytes.fromhex(step["prefix"]))
                verdicts.append("accepted")
            except Refused:
                verdicts.append("refused")
                closed = True
    return verdicts


def serve(held: Mapping[int, int], requests: list[tuple[int, int]]) -> list[list[int]]:
    """What a node sends on a connection on which it received these
    requests: one answer for each, in the order it received them."""
    return [answer(held, first, last) for first, last in requests]


# ---------------------------------------------------------------------------
# Chapter 3: what is hashed outside blocks (sections 9.19 to 9.23)
# ---------------------------------------------------------------------------
# Four objects the note gives a hash domain and field names (its section
# 4.1), and that are neither in a block nor in the state. This chapter gives
# them their types and their bounds, and nothing of what a rollup does with
# them: no rule here reads a state.

BATCH = Obj("rollup batch", [
    ("rollup_id", ROLLUP, "required"),
    ("batch_index", Int(0, INT_MAX), "required"),
    ("parent_state_root", HASH, "required"),
    ("state_root", HASH, "required"),
    ("tx_hashes", List(HASH, 0, LIMITS["batch_transactions"]), "required"),
    ("tx_data_hash", HASH, "required"),
    ("timestamp", TIME, "required"),
    ("sequencer", ADDRESS, "required"),
    ("signature", SIGNATURE, "required"),
])


def signed_batch(batch: dict) -> bytes:
    """What the sequencer signs, in the context `kern.batch`, and what the
    hash of a batch is taken on: every field but the signature."""
    return ref.canonical_json({k: v for k, v in batch.items() if k != "signature"})


def batch_hash(network_id: bytes, batch: dict) -> bytes:
    return ref.H("kern.batch", network_id, signed_batch(batch))


def _deadline_is_a_level(request, cx, where):
    if request["posted_at_l1_level"] + request["deadline_blocks"] > INT_MAX:
        refuse("inconsistent", _join(where, "deadline_blocks"), "a deadline beyond the last level")


REQUEST = Obj("inclusion request", [
    ("rollup_id", ROLLUP, "required"),
    ("sender", ADDRESS, "required"),
    ("l2_tx_payload", Bytes(1, LIMITS["payload_bytes"]), "required"),
    ("posted_at_l1_level", LEVEL, "required"),
    ("posted_at_l1_timestamp", TIME, "required"),
    ("deadline_blocks", PERIOD, "required"),
], [
    ("The level of the deadline, `posted_at_l1_level` plus `deadline_blocks`, is at most 2^63 - 1.",
     _deadline_is_a_level),
])


def request_hash(network_id: bytes, request: dict) -> bytes:
    return ref.H("kern.mailbox", network_id, ref.canonical_json(request))


EVM_ADDRESS = Decimal("word", 2**160 - 1)             # an address inside the Mini-EVM: 160 bits (note, section 8)

EVM_CONTEXT = Obj("Mini-EVM context", [
    ("address", EVM_ADDRESS, "required"),
    ("caller", EVM_ADDRESS, "required"),
    ("value", WORD, "required"),
    ("calldata", Bytes(0, LIMITS["evm_bytes"]), "required"),
    ("block_number", LEVEL, "required"),
    ("block_timestamp", TIME, "required"),
])


def _reverted_is_halted(state, cx, where):
    if state["reverted"] and not state["halted"]:
        refuse("inconsistent", _join(where, "reverted"), "reverted and not halted")


def _output_once_halted(state, cx, where):
    if state["output"] and not state["halted"]:
        refuse("inconsistent", _join(where, "output"), "an output before the state is halted")


def _no_zero_slot(state, cx, where):
    for slot, held_ in state["storage"].items():
        if held_ == "0":
            refuse("inconsistent", _join(_join(where, "storage"), slot), "a slot that holds 0")


EVM_STATE = Obj("Mini-EVM state", [
    ("pc", Int(0, INT_MAX), "required"),
    ("stack", List(WORD, 0, LIMITS["evm_stack"]), "required"),
    ("memory", Bytes(0, LIMITS["evm_bytes"], 32), "required"),
    ("gas", GAS, "required"),
    ("halted", Bool(), "required"),
    ("output", Bytes(0, LIMITS["evm_bytes"]), "required"),
    ("reverted", Bool(), "required"),
    ("storage", Map(WORD, WORD, 0, LIMITS["evm_storage"]), "required"),
    ("context", EVM_CONTEXT, "required"),
], [
    ("A state that is `reverted` is `halted`.", _reverted_is_halted),
    ("`output` is empty unless the state is `halted`.", _output_once_halted),
    ('No slot of `storage` holds `"0"`.', _no_zero_slot),
])


def evm_state_hash(network_id: bytes, state: dict) -> bytes:
    return ref.H("kern.evm", network_id, ref.canonical_json(state))


POINT = List(FIELD_ELEMENT, 2, 2)                     # a point of the first group: its two coordinates
POINT_2 = List(POINT, 2, 2)                           # a point of the second group: two pairs

VERIFIER_KEY = Obj("verifier key", [
    ("alpha1", POINT, "required"),
    ("beta2", POINT_2, "required"),
    ("gamma2", POINT_2, "required"),
    ("delta2", POINT_2, "required"),
    ("ic", List(POINT, 1, LIMITS["verifier_key_points"]), "required"),
])


def verifier_key_id(network_id: bytes, key: dict) -> bytes:
    return ref.H("kern.zk_claims.vk", network_id, ref.canonical_json(key))


SCHEMAS.update({"rollup batch": BATCH, "inclusion request": REQUEST, "Mini-EVM state": EVM_STATE,
                "verifier key": VERIFIER_KEY})

CHAPTER_3 = (BATCH, REQUEST, EVM_STATE, EVM_CONTEXT, VERIFIER_KEY)


# ---------------------------------------------------------------------------
# Reception
# ---------------------------------------------------------------------------

def json_nesting(text: bytes) -> int:
    """How deep arrays and objects nest in a JSON text, read on its bytes:
    `[` and `{` open a level, `]` and `}` close one, and what stands
    between two quotes is a string and opens nothing."""
    depth = deepest = 0
    in_string = escaped = False
    for byte in text:
        if in_string:
            if escaped:
                escaped = False
            elif byte == 0x5C:
                escaped = True
            elif byte == 0x22:
                in_string = False
        elif byte == 0x22:
            in_string = True
        elif byte in (0x5B, 0x7B):
            depth += 1
            deepest = max(deepest, depth)
        elif byte in (0x5D, 0x7D):
            depth -= 1
    return deepest


def receive(schema: str, text: bytes, network_id: bytes) -> Any:
    """What a node does with bytes received from outside, a frame or the
    body of a request that injects a transaction: their length, then the
    nesting, measured before anything is decoded, then the canonical
    encoding, then the schema. Returns the value, or raises Refused."""
    longest = {"frame": LIMITS["frame_bytes"], "transaction": LIMITS["transaction_bytes"]}.get(schema)
    if longest is not None and len(text) > longest:
        refuse("too_long", "", f"{number(len(text))} bytes")
    if json_nesting(text) > LIMITS["json_nesting"]:
        refuse("too_deep", "", f"a text nested more than {LIMITS['json_nesting']} deep")
    try:
        value = ref.decode_canonical(text)
    except ValueError as exc:
        refuse("not_canonical", "", str(exc))
    check(schema, value, network_id)
    return value


def check(schema: str, value: Any, network_id: bytes) -> None:
    """Raises Refused unless `value` is an object of `schema` on this network."""
    SCHEMAS[schema].check(value, Context(network_id), "")


def verdict(schema: str, value: Any, network_id: bytes) -> str:
    """`accepted`, or the code of the rule that refuses the value."""
    try:
        check(schema, value, network_id)
    except Refused as refusal:
        return refusal.rule
    return "accepted"


# ---------------------------------------------------------------------------
# The tables of the document (docs/api-stability.md, section 9)
# ---------------------------------------------------------------------------

def _kind_cell(kind: str, name: str) -> str:
    """A cell of the table of kinds: empty when the kind does not have the
    field, `table below` when its `params` have a table of their own."""
    if name not in KINDS[kind]:
        return ""
    type_ = KINDS[kind][name]
    return "table below" if isinstance(type_, (Obj, Variants)) else type_.cell()


def tables() -> dict[str, list[tuple[str, ...]]]:
    """Every table of the document that states a schema, by the heading it
    stands under, as rows of cells. tests/test_schema_vectors.py compares
    the document with this."""
    out: dict[str, list[tuple[str, ...]]] = {}
    out["Limits"] = [(f"`{name}`", number(value)) for name, value in LIMITS.items()]
    out["Types"] = [(f"`{t.name}`", t.json, t.words()) for t in NAMED_TYPES]
    common = TRANSACTION.variants["transfer"]
    kind_fields = {name for fields in KINDS.values() for name in fields}
    out["Fields of every transaction"] = [
        (f"`{name}`", "one of the fifteen kinds below" if name == "kind" else type_.cell(),
         "signed" if name not in WITNESS_FIELDS else "witness", presence)
        for name, type_, presence in common.fields if name not in kind_fields
    ] + [("`second_signature`", SIGNATURE.cell(), "witness", "required in `rotate_key`, absent elsewhere")]
    out["Fields by kind"] = [
        (f"`{kind}`",) + tuple(_kind_cell(kind, name) for name in KIND_FIELDS)
        for kind in KINDS
    ]
    for kind, params in PARAMS.items():
        out[f"`params` of `{kind}`"] = params.rows()
    out["`params` of `governance_propose`"] = [
        ("`track`", PROPOSAL.variants["protocol"].fields[0][1].cell(), "required"),
        ("`payload`", "`protocol payload` or `treasury payload`, as `track` says", "required"),
        ("`salt`", PROPOSAL.variants["protocol"].fields[2][1].cell(), "required"),
    ]
    for obj in (PROTOCOL_PAYLOAD, PARAMETERS, TREASURY_PAYLOAD, RECIPIENT, VOTE, PROPOSE, CERTIFICATE, HEADER,
                BLOCK, FINAL_BLOCK):
        out[obj.name[0].upper() + obj.name[1:]] = obj.rows()
    for kind, frame in FRAMES.items():
        out[f"Frame `{kind}`"] = [row for row in frame.rows() if row[0] != "`kind`"]
    for obj in CHAPTER_2 + CHAPTER_3:
        out[heading(obj)] = obj.rows()
    out["Block of level 0"] = list(FIRST_HEADER)
    out["Ends of phases"] = [
        (track, f"`{phase}`",
         (f"the end of `{PHASES[track][i - 1][0]}`" if i else "`submitted_at`") + f" plus `{blocks}`")
        for track in PHASES for i, (phase, blocks) in enumerate(PHASES[track])]
    return out


def heading(obj: Obj) -> str:
    """The heading a table stands under in the document: the name of its
    object, with a capital."""
    return obj.name[0].upper() + obj.name[1:]


def depths() -> list[tuple[str, str]]:
    """How deep each object can nest, as the document lists it."""
    rows = [(f"`{kind}`", TRANSACTION.variants[kind].depth()) for kind in KINDS]
    rows += [(name, SCHEMAS[name].depth()) for name in ("vote", "propose message", "certificate", "header", "block",
                                                         "final block")]
    rows += [(f"frame `{kind}`", frame.depth()) for kind, frame in FRAMES.items()]
    rows += [(name, SCHEMAS[name].depth()) for name in ("state", "genesis")]
    return [(name if name.startswith("`") or name.startswith("frame") else f"`{name}`", str(depth))
            for name, depth in rows]


def rules() -> dict[str, list[str]]:
    """The sentences of the document that state a rule tying fields
    together, by the heading they stand under."""
    out = {obj.name[0].upper() + obj.name[1:]: [sentence for sentence, _ in obj.rules]
           for obj in (PROTOCOL_PAYLOAD, PARAMETERS, TREASURY_PAYLOAD, VOTE, PROPOSE, CERTIFICATE, BLOCK, FINAL_BLOCK)}
    out["Fields of every transaction"] = [sentence for sentence, _ in TRANSACTION.variants["transfer"].rules]
    for kind, frame in FRAMES.items():
        if frame.rules:
            out[f"Frame `{kind}`"] = [sentence for sentence, _ in frame.rules]
    out["Answering `get_blocks`"] = [sentence for sentence, _ in ANSWER_RULES] + ANSWERING_RULES
    out["One request at a time"] = list(ASKING_RULES)
    for obj in CHAPTER_2:
        if obj.rules:
            out[heading(obj)] = [sentence for sentence, _ in obj.rules]
    out["What a block charges"] = list(BLOCK_RULES.values()) + SIGNATURE_RULES
    out["The key a first transaction carries"] = list(KEY_RULES.values())
    out["What a rotation does"] = list(ROTATING_RULES.values())
    out["Deciding proposals"] = list(DECIDING_RULES)
    out["What a guardian does"] = list(GUARDIAN_RULES.values())
    out["What matures in a block"] = list(MATURING_RULES)
    out["What a delegation does"] = list(DELEGATING_RULES.values())
    out["Proposals and votes"] = list(PROPOSING_RULES.values())
    out["What an attestation does"] = list(ATTESTING_RULES.values())
    out["What a contract does"] = list(CONTRACT_RULES.values())
    out["9.17 The arithmetic of a block"] = list(ARITHMETIC_RULES)
    out["The reward of a block"] = list(REWARD_RULES)
    out["The share of the delegators"] = list(SHARING_RULES)
    out["Whether a vote passes"] = list(VOTING_RULES)
    out["What a slash takes"] = list(SLASHING_RULES)
    out["Reporting an offence"] = list(SLASH_RULES.values())
    out["The rules of a rescue"] = list(RESCUE_RULES.values())
    out["9.18 A whole block"] = list(WHOLE_BLOCK_RULES.values())
    out["The moment of a block"] = list(CADENCE_RULES.values()) + CLOCK_RULES
    for obj in CHAPTER_3:
        if obj.rules:
            out[heading(obj)] = [sentence for sentence, _ in obj.rules]
    return out

