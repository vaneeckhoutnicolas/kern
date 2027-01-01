# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.keys
---------

The signature profile of Kern (docs/hybrid-signatures.md) over the
mechanism of kern.composite: what binds a hash, a key, a signature and an
address to one network.

- one hash function, SHA3-384 with a domain and the network identifier,
  and the 27 domains of the protocol (section 4.1);
- canonical JSON: one sequence of bytes per value (section 4.3);
- Merkle trees built as in RFC 6962 (section 4.4);
- key derivation: one 32-byte seed gives, for one network, one account
  key, its backup key, one key for contracts and the two keys of an
  emergency, of schemes 2 and 3 (section 3.2);
- signing contexts: a purpose and the network (section 6.2);
- the text forms of public keys, backup keys and signatures, and those of
  the keys and signatures of an emergency (section 5);
- the table of the schemes, by which a text is read and a signature
  verified (section 5);
- addresses of accounts and of contracts (section 5): the address of an
  account commits to its two keys.

Every byte rule here is held by the vectors of tests/vectors/kern, which
tests/profile_reference.py and a Go program reproduce independently.

The node uses this module: every signature it makes or verifies, every hash
of what it receives and keeps, is one of this profile. The schemas of what
is signed and what travels are in kern.schemas, and the state with its key
registry in kern.state.

A component key is never used outside the composite (RFC 10073, sections
3.1 and 9.3). No function here signs with one component, and none returns
a component key or the composite private key.

The backup key of an identity is a public key of SLH-DSA-SHAKE-192s (FIPS
205), which rests on the hash function alone. This module builds it with
kern.slhdsa, and is the only one that imports that module. The two keys of
an emergency are public keys of FIPS 205 too, of SLH-DSA-SHAKE-192s for
scheme 2 and of SLH-DSA-SHAKE-192f for scheme 3: the same seed gives them,
under their scheme numbers. A backup key sleeps while all is well (section
6.5): it authorizes once, a declaration of an emergency or the rescue of an
account, and an emergency key signs in an emergency (section 6.6).
`BackupKey` and `EmergencyKey` make those signatures, each in its own
purposes, and `verify_backup` and `verify_emergency` verify them.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from functools import partial
from typing import Callable, Iterable, NamedTuple

from . import composite, slhdsa
from .nesting import json_depth

SCHEME = 1                      # ML-DSA-65 with ECDSA on P-384, the combination of kern.composite
NETWORK_ID_BYTES = 32
SEED_BYTES = 32
HASH_BYTES = 48                 # every hash of the protocol is 384 bits

PUBLIC_KEY_BYTES = composite.PUBLIC_KEY_BYTES          # 2,049
MLDSA_PUBLIC_KEY_BYTES = composite.MLDSA_PUBLIC_KEY_BYTES   # 1,952: the ML-DSA part, then the 97 of the point
SIGNATURE_MIN_BYTES = composite.SIGNATURE_MIN_BYTES    # 3,317
SIGNATURE_MAX_BYTES = composite.SIGNATURE_MAX_BYTES    # 3,412: the ECDSA part is DER, of variable length
_MLDSA_SIGNATURE_BYTES = composite.MLDSA_SIGNATURE_BYTES
BACKUP_KEY_BYTES = 48                                  # PK.seed and PK.root of SLH-DSA-SHAKE-192s


def _check_network_id(network_id: bytes) -> None:
    if not isinstance(network_id, bytes) or len(network_id) != NETWORK_ID_BYTES:
        raise ValueError("a network identifier is 32 bytes")


# --- Section 4.3: canonical JSON --------------------------------------------

_INT_MIN, _INT_MAX = -(2**63), 2**63 - 1

# Arrays and objects inside one another: 64 levels at most. The note sets no
# bound on nesting, and a decoder needs one of its own: how deep an
# interpreter follows changes with its version and with the state of the
# process, and bytes received must get the same answer everywhere. Structure
# version 1 makes this bound one of its limits, `json_nesting`, and gives a
# transaction a lower one (docs/api-stability.md, section 9.3; kern.schemas).
# It is checked on the bytes before they are decoded, and on a value before
# it is encoded.
MAX_NESTING = 64


def _check_nesting(data: bytes) -> None:
    """Refuse bytes whose arrays and objects are nested more than
    MAX_NESTING deep: the brackets outside strings are counted on the
    bytes (kern.nesting), before any decoder sees them."""
    # No more levels than opening brackets: most texts are settled by counting them.
    if data.count(b"[") + data.count(b"{") > MAX_NESTING and json_depth(data) > MAX_NESTING:
        raise ValueError(f"arrays and objects nested more than {MAX_NESTING} deep")


def _check_value(value: object, depth: int = 0) -> None:
    """Only objects, arrays, strings, integers of 64 bits and booleans,
    nested MAX_NESTING deep at most."""
    if isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        if not _INT_MIN <= value <= _INT_MAX:
            raise ValueError("an integer outside the signed 64-bit range has no canonical form")
        return
    if isinstance(value, (list, dict)):
        if depth >= MAX_NESTING:
            raise ValueError(f"arrays and objects nested more than {MAX_NESTING} deep")
        if isinstance(value, list):
            for item in value:
                _check_value(item, depth + 1)
            return
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError("the keys of an object are strings")
            _check_value(item, depth + 1)
        return
    raise ValueError(f"{type(value).__name__} has no canonical form")     # null, a float, anything else


def canonical_json(value: object) -> bytes:
    """The one encoding of a value: UTF-8, no white space, the members of
    an object sorted by the UTF-8 bytes of their keys, integers in decimal,
    strings with the escapes of section 4.3 and no other.

    Raises ValueError on a value that has no canonical form: null, a
    float, an integer outside the signed 64-bit range, a string that is
    not valid Unicode, arrays and objects nested more than MAX_NESTING
    deep, anything that is not JSON.
    """
    _check_value(value)
    try:
        # Python compares strings by code point, which is the order of their UTF-8 bytes.
        return json.dumps(value, sort_keys=True, separators=(",", ":"),
                          ensure_ascii=False, allow_nan=False).encode("utf-8")
    except UnicodeEncodeError as exc:                 # a lone surrogate
        raise ValueError("a string that is not valid Unicode has no canonical form") from exc


def _refuse_number(literal: str) -> object:
    raise ValueError(f"{literal!r} is not an integer")


def decode_canonical(data: bytes, nesting_measured: bool = False) -> object:
    """Decode bytes that must be the canonical encoding of their value:
    they are decoded, encoded again and compared. Raises ValueError on
    anything else: white space, another key order, a repeated key, a
    float, an exponent, a leading zero, null, another spelling of a
    string, bytes that are not UTF-8, arrays and objects nested more than
    MAX_NESTING deep. With `nesting_measured`, the caller has measured the
    nesting of the bytes already, and it is not measured again.

    This is the check of reception. Whether an object has the fields of
    its schema is another check, made by whoever knows the schema.
    """
    if not isinstance(data, bytes):
        raise ValueError("canonical JSON is a string of bytes")
    if not nesting_measured:
        _check_nesting(data)
    try:
        value = json.loads(data.decode("utf-8"), parse_float=_refuse_number, parse_constant=_refuse_number)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError("not JSON in UTF-8") from exc
    if canonical_json(value) != data:
        raise ValueError("not the canonical encoding of its value")
    return value


# --- Section 4.1: one hash function -----------------------------------------

# The domains whose data is a string of bytes laid out as section 4.1 says.
BYTE_DOMAINS = (
    "kern.merkle.empty", "kern.merkle.leaf", "kern.merkle.node", "kern.witness",
    "kern.addr", "kern.addr.contract", "kern.checksum", "kern.proposer",
    "kern.trie.key", "kern.trie.leaf", "kern.trie.branch", "kern.code", "kern.rollup.program",
    "kern.evm.code", "kern.evm.create", "kern.evm.create2", "kern.evm.signer",
)
# The domains whose data is the canonical JSON of an object.
OBJECT_DOMAINS = (
    "kern.tx", "kern.block", "kern.state", "kern.storage", "kern.batch", "kern.mailbox",
    "kern.gov.id", "kern.attestation.id", "kern.zk_claims.vk", "kern.evm",
)
DOMAINS = frozenset(BYTE_DOMAINS + OBJECT_DOMAINS)


def H(domain: str, network_id: bytes, data: bytes) -> bytes:
    """SHA3-384( len(domain) || domain || network_id || data ), 48 bytes.

    `domain` is one of the 27 names of section 4.1: a hash under another
    name is not a hash of the protocol, and raises ValueError. With the
    network identifier in every preimage, a hash of one network means
    nothing on another.
    """
    if not isinstance(domain, str) or domain not in DOMAINS:
        raise ValueError(f"not a hash domain of the protocol: {domain!r}")
    _check_network_id(network_id)
    if not isinstance(data, bytes):
        raise TypeError("what is hashed is a string of bytes")
    name = domain.encode("ascii")
    return hashlib.sha3_384(bytes([len(name)]) + name + network_id + data).digest()


# --- Section 4.4: Merkle trees ----------------------------------------------

def merkle_root(network_id: bytes, items: Iterable[bytes]) -> bytes:
    """The root of a list of items, each a string of bytes, with the
    structure of RFC 6962, section 2.1: the left subtree of `n` items holds
    the largest power of two strictly below `n`. The order counts, nothing
    is repeated to fill a level, and a leaf is never taken for a node."""
    leaves = list(items)
    for item in leaves:
        if not isinstance(item, bytes):
            raise TypeError("an item of a tree is a string of bytes")
    if not leaves:
        return H("kern.merkle.empty", network_id, b"")

    def root(start: int, end: int) -> bytes:
        n = end - start
        if n == 1:
            return H("kern.merkle.leaf", network_id, leaves[start])
        k = 1 << ((n - 1).bit_length() - 1)
        return H("kern.merkle.node", network_id, root(start, start + k) + root(start + k, end))

    return root(0, len(leaves))


# --- Section 6.2: signing contexts ------------------------------------------

PURPOSES = ("kern.tx", "kern.header", "kern.propose", "kern.preendorse",
            "kern.endorse", "kern.batch", "kern.rotate", "kern.rescue", "kern.emergency",
            "kern.withdraw", "kern.exit", "kern.possess")
# The first seven are those of a hybrid key. The next two, and the last,
# are those of a backup key and of nothing else: a hybrid key never signs in
# them, and a signature of a hybrid key never verifies in them. In the last
# a backup key signs the proof that whoever records it holds it, which
# authorizes nothing. An emergency key signs in the first seven; the
# emergency key of a validator, of scheme 3, signs in the tenth and the
# eleventh as well, the withdrawal of its declaration and its vote for the
# exit, and nothing else does. In which regime a rotation signed by an
# emergency key counts is a rule of the state.
HYBRID_PURPOSES = PURPOSES[:7]
BACKUP_PURPOSES = ("kern.rescue", "kern.emergency", "kern.possess")
EMERGENCY_PURPOSES = {2: PURPOSES[:7], 3: PURPOSES[:7] + ("kern.withdraw", "kern.exit")}


def signing_context(purpose: str, network_id: bytes) -> bytes:
    """The context a signature is made in: the purpose in ASCII, one zero
    byte, the network identifier. Raises ValueError on a purpose that is
    not one of the twelve, or on a network identifier that is not 32 bytes."""
    if not isinstance(purpose, str) or purpose not in PURPOSES:
        raise ValueError(f"not a signing purpose: {purpose!r}")
    _check_network_id(network_id)
    return purpose.encode("ascii") + b"\x00" + network_id


# --- Section 5: text forms of public keys and signatures --------------------

PUBLIC_KEY_TEXT_PREFIX = "kpk1."
SIGNATURE_TEXT_PREFIX = "ksig1."
BACKUP_KEY_TEXT_PREFIX = "kbk1."
PUBLIC_KEY_TEXT_CHARACTERS = 2737
SIGNATURE_TEXT_MIN_CHARACTERS = 4429
SIGNATURE_TEXT_MAX_CHARACTERS = 4556
BACKUP_KEY_TEXT_CHARACTERS = 69

_BASE64URL = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


def _to_text(prefix: str, size: int, data: bytes) -> str:
    if not isinstance(data, bytes) or len(data) != size:
        raise ValueError(f"{size} bytes are written after {prefix}")
    return prefix + base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _from_text(prefix: str, size: int, characters: int, text: str) -> bytes:
    """One text per value: the exact prefix, the exact length, the 64
    characters of base64url and unused bits at zero. Everything else is
    refused: padding, another alphabet, white space, a last character
    whose unused bits are set."""
    if not isinstance(text, str) or len(text) != characters or not text.startswith(prefix):
        raise ValueError(f"not {characters} characters that begin with {prefix}")
    return _decode_body(prefix, size, size, text)


def _decode_body(prefix: str, smallest: int, largest: int, text: str) -> bytes:
    body = text[len(prefix):]
    if not _BASE64URL.issuperset(body):
        raise ValueError("a character that is not one of the 64 of base64url")
    if len(body) % 4 == 1:
        raise ValueError("a length that no number of bytes has in base64url")
    data = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    if not smallest <= len(data) <= largest or _to_text(prefix, len(data), data) != text:
        raise ValueError("unused bits that are not zero")
    return data


def public_key_text(public_key: bytes) -> str:
    """`kpk1.` and the 2,049 bytes in base64url without padding: 2,737
    characters."""
    return _to_text(PUBLIC_KEY_TEXT_PREFIX, PUBLIC_KEY_BYTES, public_key)


def public_key_from_text(text: str) -> bytes:
    """The 2,049 bytes of a public key written as `kpk1.`. Raises
    ValueError on any other spelling. Whether the bytes are a key that can
    be recorded is another question: `public_key_is_valid`."""
    return _from_text(PUBLIC_KEY_TEXT_PREFIX, PUBLIC_KEY_BYTES, PUBLIC_KEY_TEXT_CHARACTERS, text)


def signature_is_framed(signature: bytes) -> bool:
    """What makes the bytes of a signature readable without a length next
    to them (section 6.3): 3,317 to 3,412 bytes, and an ECDSA part that
    begins as DER does, 0x30 and the number of bytes that follow it. The
    ML-DSA part is always 3,309 bytes. Whether the bytes are a signature is
    another question: `verify`. Never raises."""
    return (isinstance(signature, bytes) and SIGNATURE_MIN_BYTES <= len(signature) <= SIGNATURE_MAX_BYTES
            and signature[_MLDSA_SIGNATURE_BYTES] == 0x30
            and signature[_MLDSA_SIGNATURE_BYTES + 1] == len(signature) - _MLDSA_SIGNATURE_BYTES - 2)


def signature_text(signature: bytes) -> str:
    """`ksig1.` and the 3,317 to 3,412 bytes in base64url without padding:
    4,429 to 4,556 characters. The ECDSA part of a signature is DER, whose
    length varies (section 2.6)."""
    if not signature_is_framed(signature):
        raise ValueError(f"{SIGNATURE_MIN_BYTES} to {SIGNATURE_MAX_BYTES} bytes, whose ECDSA part begins with "
                         "0x30 and its length, are written after " + SIGNATURE_TEXT_PREFIX)
    return _to_text(SIGNATURE_TEXT_PREFIX, len(signature), signature)


def signature_from_text(text: str) -> bytes:
    """The 3,317 to 3,412 bytes of a signature written as `ksig1.`. Raises
    ValueError on any other spelling. Whether the bytes are a signature
    is another question: `verify`."""
    if (not isinstance(text, str) or not text.startswith(SIGNATURE_TEXT_PREFIX)
            or not SIGNATURE_TEXT_MIN_CHARACTERS <= len(text) <= SIGNATURE_TEXT_MAX_CHARACTERS):
        raise ValueError(f"not {SIGNATURE_TEXT_MIN_CHARACTERS} to {SIGNATURE_TEXT_MAX_CHARACTERS} characters "
                         f"that begin with {SIGNATURE_TEXT_PREFIX}")
    signature = _decode_body(SIGNATURE_TEXT_PREFIX, SIGNATURE_MIN_BYTES, SIGNATURE_MAX_BYTES, text)
    if not signature_is_framed(signature):
        raise ValueError("an ECDSA part that does not begin with 0x30 and its length")
    return signature


def backup_key_text(backup_key: bytes) -> str:
    """`kbk1.` and the 48 bytes in base64url: 69 characters. 48 bytes fill
    64 characters, so there is no padding to leave out."""
    return _to_text(BACKUP_KEY_TEXT_PREFIX, BACKUP_KEY_BYTES, backup_key)


def backup_key_from_text(text: str) -> bytes:
    """The 48 bytes of a backup key written as `kbk1.`. Raises ValueError
    on any other spelling, the prefix of an emergency key included: the
    two write keys of the same size, and are two things."""
    return _from_text(BACKUP_KEY_TEXT_PREFIX, BACKUP_KEY_BYTES, BACKUP_KEY_TEXT_CHARACTERS, text)


# The keys and the signatures of an emergency (section 5): one prefix per scheme and per kind, the
# construction of the others. A backup key and an emergency key of scheme 2 are both public keys of
# SLH-DSA-SHAKE-192s, and two things: they have two prefixes. The one signature of a backup key is a
# signature of that parameter set, and is written as one, with `ksig2.`.
EMERGENCY_SCHEMES = (2, 3)
EMERGENCY_KEY_BYTES = 48                               # PK.seed and PK.root, for both parameter sets
HASH_SIGNATURE_BYTES = {2: 16_224, 3: 35_664}
EMERGENCY_KEY_TEXT_PREFIXES = {2: "kpk2.", 3: "kpk3."}
HASH_SIGNATURE_TEXT_PREFIXES = {2: "ksig2.", 3: "ksig3."}
EMERGENCY_KEY_TEXT_CHARACTERS = 69
HASH_SIGNATURE_TEXT_CHARACTERS = {2: 21_638, 3: 47_558}


def _emergency_scheme(scheme: object) -> int:
    """2 or 3, the two schemes of an emergency; ValueError on anything
    else, a boolean or a number that only compares equal included."""
    if type(scheme) is not int or scheme not in EMERGENCY_SCHEMES:
        raise ValueError(f"not a scheme of an emergency: {scheme!r}")
    return scheme


def emergency_key_text(scheme: int, emergency_key: bytes) -> str:
    """`kpk2.` or `kpk3.` and the 48 bytes in base64url: 69 characters.
    48 bytes fill 64 characters, so there is no padding to leave out."""
    return _to_text(EMERGENCY_KEY_TEXT_PREFIXES[_emergency_scheme(scheme)], EMERGENCY_KEY_BYTES, emergency_key)


def emergency_key_from_text(scheme: int, text: str) -> bytes:
    """The 48 bytes of an emergency key of `scheme` written as `kpk2.` or
    `kpk3.`. Raises ValueError on any other spelling, the prefix of the
    other scheme and that of a backup key included: keys of the same size
    that are other things."""
    prefix = EMERGENCY_KEY_TEXT_PREFIXES[_emergency_scheme(scheme)]
    return _from_text(prefix, EMERGENCY_KEY_BYTES, EMERGENCY_KEY_TEXT_CHARACTERS, text)


def hash_signature_text(scheme: int, signature: bytes) -> str:
    """`ksig2.` and the 16,224 bytes of a signature of SLH-DSA-SHAKE-192s,
    21,638 characters, or `ksig3.` and the 35,664 bytes of one of
    SLH-DSA-SHAKE-192f, 47,558 characters. Both sizes fill their
    characters: no padding to leave out. The signature of a backup key is
    written `ksig2.`."""
    scheme = _emergency_scheme(scheme)
    return _to_text(HASH_SIGNATURE_TEXT_PREFIXES[scheme], HASH_SIGNATURE_BYTES[scheme], signature)


def hash_signature_from_text(scheme: int, text: str) -> bytes:
    """The bytes of a signature of `scheme` written as `ksig2.` or
    `ksig3.`. Raises ValueError on any other spelling. Whether the bytes
    are a signature is another question: `verify_backup` and
    `verify_emergency`."""
    scheme = _emergency_scheme(scheme)
    return _from_text(HASH_SIGNATURE_TEXT_PREFIXES[scheme], HASH_SIGNATURE_BYTES[scheme],
                      HASH_SIGNATURE_TEXT_CHARACTERS[scheme], text)


def backup_key_is_valid(backup_key: bytes) -> bool:
    """What is checked before a backup key is recorded (section 4.5): its
    length. Any 48 bytes are a public key of SLH-DSA-SHAKE-192s, and the
    registry asks for no proof that someone holds its secret. Never
    raises."""
    return isinstance(backup_key, bytes) and len(backup_key) == BACKUP_KEY_BYTES


# --- Section 5: addresses ---------------------------------------------------

ADDRESS_PREFIX = bytes.fromhex("7b0339")
ADDRESS_CHARACTERS = 75

_CHECKSUM_BYTES = 4
_ADDRESS_BYTES = len(ADDRESS_PREFIX) + HASH_BYTES + _CHECKSUM_BYTES     # 55
_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_VALUES = {character: value for value, character in enumerate(_BASE58)}


def address_from_hash(network_id: bytes, digest: bytes) -> str:
    """prefix || hash || checksum in base 58: 75 characters that begin with
    `kn1`. The checksum is the first four bytes of H("kern.checksum",
    prefix || hash): Kern's own, not the one of Base58Check, and it is of
    one network."""
    if not isinstance(digest, bytes) or len(digest) != HASH_BYTES:
        raise ValueError("an address holds a hash of 48 bytes")
    body = ADDRESS_PREFIX + digest
    n = int.from_bytes(body + H("kern.checksum", network_id, body)[:_CHECKSUM_BYTES], "big")
    digits = []
    while n:
        n, remainder = divmod(n, 58)
        digits.append(_BASE58[remainder])
    return "".join(reversed(digits))                  # the prefix is not zero: no leading zero byte to write


def hash_from_address(network_id: bytes, address: str) -> bytes:
    """The 48-byte hash inside an address of this network. Raises
    ValueError on anything else: another length, a character outside the
    alphabet, another prefix, a checksum that is not the one of this
    network. An address does not say whether it is an account or a
    contract: the two are hashed under two domains (section 4.5)."""
    _check_network_id(network_id)
    if not isinstance(address, str) or len(address) != ADDRESS_CHARACTERS:
        raise ValueError("an address is 75 characters")
    n = 0
    for character in address:
        if character not in _BASE58_VALUES:
            raise ValueError("a character that is not in the alphabet of addresses")
        n = n * 58 + _BASE58_VALUES[character]
    try:
        raw = n.to_bytes(_ADDRESS_BYTES, "big")
    except OverflowError as exc:
        raise ValueError("not an address") from exc
    body, checksum = raw[:-_CHECKSUM_BYTES], raw[-_CHECKSUM_BYTES:]
    # 75 digits and this prefix leave one text per value: the number is at least 58^74,
    # so its first digit is not zero.
    if not body.startswith(ADDRESS_PREFIX):
        raise ValueError("not the prefix of an address")
    if H("kern.checksum", network_id, body)[:_CHECKSUM_BYTES] != checksum:
        raise ValueError("a damaged address, or the address of another network")
    return body[len(ADDRESS_PREFIX):]


# The schemes of a first pair of keys, each with the length of its public key.
_FIRST_KEY_BYTES = {SCHEME: PUBLIC_KEY_BYTES, 2: EMERGENCY_KEY_BYTES}


def account_address(network_id: bytes, public_key: bytes, backup_key: bytes, scheme: int = SCHEME) -> str:
    """The address of the account of an identity: the hash, under
    `kern.addr`, of the scheme number, its public key and the 48 bytes of
    its backup key. The address commits to both: an account that never
    sent anything can still present them, and nobody can present others
    for it. The first pair of an address is of scheme 1, with a public key
    of 2,049 bytes, or of scheme 2, with one of 48; the scheme number says
    which, so the data has one reading. A key of scheme 3 is the one a
    validator declares or rotates to, and opens no address."""
    size = _FIRST_KEY_BYTES.get(scheme) if type(scheme) is int else None
    if size is None:
        raise ValueError(f"no first pair of keys is of scheme {scheme!r}")
    if not isinstance(public_key, bytes) or len(public_key) != size:
        raise ValueError(f"a public key of scheme {scheme} is {size:,} bytes")
    if not isinstance(backup_key, bytes) or len(backup_key) != BACKUP_KEY_BYTES:
        raise ValueError("a backup key is 48 bytes")
    return address_from_hash(network_id, H("kern.addr", network_id, bytes([scheme]) + public_key + backup_key))


def contract_address(network_id: bytes, transaction_id: bytes) -> str:
    """The address of a contract: the hash, under `kern.addr.contract`, of
    the identifier of the transaction that originates it."""
    if not isinstance(transaction_id, bytes) or len(transaction_id) != HASH_BYTES:
        raise ValueError("a transaction identifier is 48 bytes")
    return address_from_hash(network_id, H("kern.addr.contract", network_id, transaction_id))


def public_key_is_valid(public_key: bytes) -> bool:
    """What is checked before a key is recorded (section 4.5, rule 4): the
    right length, and an ECDSA part that is an uncompressed point of P-384
    (section 2.6, rule 1). Any 1,952 bytes are an ML-DSA-65 public key, so
    that part has nothing more to check. Never raises."""
    return (isinstance(public_key, bytes) and len(public_key) == PUBLIC_KEY_BYTES
            and composite.p384_public_key_is_valid(public_key[composite.MLDSA_PUBLIC_KEY_BYTES:]))


# --- Section 3.2: key derivation --------------------------------------------
#
# HKDF (RFC 5869) over SHA-512, written out as the note writes it:
#
#   PRK    = HMAC-SHA-512(salt, seed)             salt: 64 zero bytes
#   info   = "KERN-KEY-DERIVATION-V2" || 0x01 || network_id || component
#   output = the first bytes of HMAC-SHA-512(PRK, info || 0x01): 32 of
#            them, 56 for the scalar of P-384, or 24 for each of the three
#            values of the backup key
#
# The six outputs are six independent expansions of the same PRK. The
# first is the seed of ML-DSA-65; the second gives the private scalar of
# P-384 by the method of extra random bits of FIPS 186-5 (appendix A.2.1),
# d = (c mod (n - 1)) + 1 for the 448 bits c. Both never leave this module.
# The third is another secret, for contracts. The last three are the values
# from which FIPS 205 builds the key pair of the backup key
# (slh_keygen_internal), whose `n` is 24 bytes.
#
# The two keys of an emergency are three more expansions each, of the same
# PRK, with the scheme number 0x02 or 0x03 in place of 0x01 and the
# components of their parameter set.

_DERIVATION_LABEL = b"KERN-KEY-DERIVATION-V2"
_COMPONENTS = ("mldsa65", "ecdsap384", "ed25519-standalone")
_P384_MATERIAL_BYTES = 56
_BACKUP_COMPONENTS = ("slhdsa192s-sk-seed", "slhdsa192s-sk-prf", "slhdsa192s-pk-seed")
_BACKUP_PARAMETER_SET = slhdsa.SLH_DSA_SHAKE_192S
EMERGENCY_PARAMETER_SETS = {2: slhdsa.SLH_DSA_SHAKE_192S, 3: slhdsa.SLH_DSA_SHAKE_192F}
_EMERGENCY_COMPONENTS = {2: _BACKUP_COMPONENTS,
                         3: ("slhdsa192f-sk-seed", "slhdsa192f-sk-prf", "slhdsa192f-pk-seed")}


def _prk(seed: bytes) -> bytes:
    if not isinstance(seed, bytes) or len(seed) != SEED_BYTES:
        raise ValueError("a seed is 32 bytes")
    return hmac.new(bytes(64), seed, hashlib.sha512).digest()


def _info(network_id: bytes, component: str, scheme: int = SCHEME) -> bytes:
    """The info of one expansion: the label, the scheme number, the
    network, the component. Each scheme knows its own components."""
    _check_network_id(network_id)
    known: tuple[str, ...]
    if type(scheme) is int and scheme == SCHEME:
        known = _COMPONENTS + _BACKUP_COMPONENTS
    else:
        known = _EMERGENCY_COMPONENTS[_emergency_scheme(scheme)]
    if component not in known:
        raise ValueError(f"not a component of the derivation under scheme {scheme}: {component!r}")
    return _DERIVATION_LABEL + bytes([scheme]) + network_id + component.encode("ascii")


def _output(prk: bytes, info: bytes, size: int = 32) -> bytes:
    return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:size]


def _p384_scalar(material: bytes) -> int:
    """FIPS 186-5, appendix A.2.1: d = (c mod (n - 1)) + 1, with c the 448
    bits of the output. A bias of the order of 2 to the power -64, and no
    loop."""
    return int.from_bytes(material, "big") % (composite.P384_ORDER - 1) + 1


class Keypair:
    """The account key of one seed on one network.

    A seed is 32 bytes drawn from the generator of the operating system by
    whoever creates the key, and kept by them: this object does not keep
    it. The same seed gives another key pair, and another address, for
    every network identifier.

    The object signs with both components, for one of the seven purposes
    of a hybrid key, and gives no access to a component key.

    The backup key of the identity comes from another seed, the backup
    seed, which is kept apart from this one (note, section 3.2):
    `backup_key` is its public key, and this object knows nothing more of
    it. Without one, the same seed gives the backup key too. Building it
    computes one tree of SLH-DSA-SHAKE-192s, a third of a second in this
    module: it is built the first time the backup key or the address is
    asked for, and kept. The object keeps the three values it is built
    from, and hands out none of them.
    """

    __slots__ = ("_key", "_network_id", "_backup_values", "_backup_key", "_address")

    def __init__(self, seed: bytes, network_id: bytes, backup_key: bytes | None = None) -> None:
        if backup_key is not None and not backup_key_is_valid(backup_key):
            raise ValueError("not a backup key")
        prk = _prk(seed)
        scalar = _p384_scalar(_output(prk, _info(network_id, "ecdsap384"), _P384_MATERIAL_BYTES))
        self._key = composite.CompositePrivateKey(
            _output(prk, _info(network_id, "mldsa65")) + composite.p384_private_key(scalar))
        self._network_id = network_id
        self._backup_values = tuple(_output(prk, _info(network_id, component), 24)
                                    for component in _BACKUP_COMPONENTS) if backup_key is None else ()
        self._backup_key: bytes | None = backup_key
        self._address: str | None = None

    @property
    def network_id(self) -> bytes:
        return self._network_id

    @property
    def public_key(self) -> bytes:
        """The 2,049 bytes: ML-DSA public key, then the point of P-384."""
        return self._key.public_key

    @property
    def backup_key(self) -> bytes:
        """The 48 bytes of the backup key: PK.seed, then PK.root."""
        if self._backup_key is None:
            self._backup_key = slhdsa.keygen(_BACKUP_PARAMETER_SET, *self._backup_values)[1]
        return self._backup_key

    @property
    def address(self) -> str:
        """The address of the account: the hash of both keys."""
        if self._address is None:
            self._address = account_address(self._network_id, self._key.public_key, self.backup_key)
        return self._address

    def sign(self, message: bytes, purpose: str) -> bytes:
        """A composite signature of `message` for `purpose` on the network
        of the key: 3,317 to 3,412 bytes. Raises ValueError on a purpose
        that is not one of the seven of a hybrid key: those of a backup
        key, the one of a withdrawal and the one of a vote for the exit are
        not its own. Two calls return different bytes in the ML-DSA part."""
        if not isinstance(purpose, str) or purpose not in HYBRID_PURPOSES:
            raise ValueError(f"not a purpose of a hybrid key: {purpose!r}")
        return self._key.sign(message, signing_context(purpose, self._network_id))

    def __repr__(self) -> str:
        return f"<Keypair {self.address}>"


def _emergency_values(seed: bytes, network_id: bytes, scheme: int) -> tuple[bytes, ...]:
    """The three values FIPS 205 builds the key pair of an emergency key
    from: SK.seed, SK.prf, PK.seed, 24 bytes each."""
    prk = _prk(seed)
    return tuple(_output(prk, _info(network_id, component, scheme), 24)
                 for component in _EMERGENCY_COMPONENTS[_emergency_scheme(scheme)])


def emergency_public_key(seed: bytes, network_id: bytes, scheme: int) -> bytes:
    """The 48 bytes of the public key of the emergency key of `scheme`
    that a seed gives on one network (section 3.2): a key of
    SLH-DSA-SHAKE-192s for scheme 2, the key of an account in an
    emergency, and of SLH-DSA-SHAKE-192f for scheme 3, the key of a
    validator. Raises ValueError on a scheme that is not 2 or 3, on a seed
    that is not 32 bytes, or on a network identifier that is not 32
    bytes."""
    values = _emergency_values(seed, network_id, scheme)
    return slhdsa.keygen(EMERGENCY_PARAMETER_SETS[scheme], *values)[1]


def contract_key(seed: bytes, network_id: bytes) -> bytes:
    """The 32-byte Ed25519 private key (RFC 8032, section 5.1.5) that a
    seed gives, on one network, for contracts that verify Ed25519
    signatures. It is derived under `ed25519-standalone`: the same
    mechanism as the account key, another secret. It is never part of an
    account key, and an account key is never used in its place."""
    return _output(_prk(seed), _info(network_id, "ed25519-standalone"))


def verify(public_key: bytes, message: bytes, signature: bytes, purpose: str, network_id: bytes) -> bool:
    """True if `signature` is a composite signature of `message` under
    `public_key`, made for `purpose` on the network `network_id`. Both
    components must be valid.

    Never raises: a purpose that is not one of the seven of a hybrid key,
    a network identifier that is not 32 bytes, a key or a signature of
    another length, all of it answers no, like any invalid signature.
    """
    try:
        context = signing_context(purpose, network_id)
    except ValueError:
        return False
    if purpose not in HYBRID_PURPOSES:
        return False                    # those of a backup key, of a withdrawal, of an exit: no hybrid signature
    return composite.verify(public_key, message, signature, context)


# --- Sections 6.5 and 6.6: the signatures of a backup key and of an emergency key ---
#
# A signature of FIPS 205 is made in the pure mode, with the context of its
# purpose (section 6.2). It is made with 24 bytes drawn from the generator
# of the operating system each time, the variant of the standard that adds
# randomness, or, when `deterministic` is asked for, in the deterministic
# variant, which the vectors are made with so that another program makes
# them again to the byte. kern.slhdsa computes each signature twice,
# compares the two and verifies the result before it returns it (section
# 6.6, reinforcement 2).


class _HashKey:
    """A key pair of FIPS 205 that one seed gives on one network, for the
    purposes of one kind of key. It keeps the three values it is built
    from, builds its key pair the first time it is asked for, and hands
    out its public key alone."""

    __slots__ = ("_name", "_values", "_purposes", "_network_id", "_secret_key", "_public_key")

    def __init__(self, name: str, values: tuple[bytes, ...], purposes: tuple[str, ...], network_id: bytes) -> None:
        self._name, self._values, self._purposes, self._network_id = name, values, purposes, network_id
        self._secret_key: bytes | None = None
        self._public_key: bytes | None = None

    def _pair(self) -> tuple[bytes, bytes]:
        if self._secret_key is None or self._public_key is None:
            self._secret_key, self._public_key = slhdsa.keygen(self._name, *self._values)
        return self._secret_key, self._public_key

    @property
    def network_id(self) -> bytes:
        return self._network_id

    @property
    def public_key(self) -> bytes:
        """The 48 bytes of the public key: PK.seed, then PK.root."""
        return self._pair()[1]

    def sign(self, message: bytes, purpose: str, deterministic: bool = False) -> bytes:
        """The signature of `message` for `purpose` on the network of the
        key. Raises ValueError on a purpose that is not one of this key,
        and TypeError on a message that is not bytes."""
        if not isinstance(purpose, str) or purpose not in self._purposes:
            raise ValueError(f"not a purpose of this key: {purpose!r}")
        if not isinstance(message, bytes):
            raise TypeError("what is signed is a string of bytes")
        context = signing_context(purpose, self._network_id)
        randomness = None if deterministic else os.urandom(24)
        return slhdsa.sign(self._name, message, context, self._pair()[0], randomness)


class BackupKey(_HashKey):
    """The backup key of one seed on one network: the backup seed of an
    account, or the one seed of an account that has one for both keys, whose
    `Keypair(seed, network_id).backup_key` is its public key. It signs
    in the three purposes of a backup key, `kern.emergency`, `kern.rescue`
    and `kern.possess`, and in no other: 16,224 bytes, written `ksig2.`
    (section 5). That a backup key authorizes once is a rule of the chain,
    not of this object."""

    __slots__ = ()

    def __init__(self, seed: bytes, network_id: bytes) -> None:
        prk = _prk(seed)
        values = tuple(_output(prk, _info(network_id, component), 24) for component in _BACKUP_COMPONENTS)
        super().__init__(_BACKUP_PARAMETER_SET, values, BACKUP_PURPOSES, network_id)

    def __repr__(self) -> str:
        return f"<BackupKey {backup_key_text(self.public_key)}>"


class EmergencyKey(_HashKey):
    """The emergency key of `scheme` that one seed gives on one network:
    of SLH-DSA-SHAKE-192s for scheme 2, which signs 16,224 bytes, and of
    SLH-DSA-SHAKE-192f for scheme 3, which signs 35,664 bytes, faster. It
    signs in the seven purposes of normal operation; a key of scheme 3 signs
    the withdrawal of a declaration as well, in `kern.withdraw`, and a vote
    for the exit, in `kern.exit`."""

    __slots__ = ("_scheme",)

    def __init__(self, seed: bytes, network_id: bytes, scheme: int) -> None:
        values = _emergency_values(seed, network_id, scheme)
        super().__init__(EMERGENCY_PARAMETER_SETS[scheme], values, EMERGENCY_PURPOSES[scheme], network_id)
        self._scheme = scheme

    @property
    def scheme(self) -> int:
        return self._scheme

    def __repr__(self) -> str:
        return f"<EmergencyKey {emergency_key_text(self._scheme, self.public_key)}>"


def _verify_hash(name: str, purposes: tuple[str, ...], public_key: object, message: object, signature: object,
                 purpose: object, network_id: object) -> bool:
    if not (isinstance(purpose, str) and purpose in purposes and isinstance(public_key, bytes)
            and isinstance(message, bytes) and isinstance(signature, bytes) and isinstance(network_id, bytes)
            and len(network_id) == NETWORK_ID_BYTES):
        return False
    return slhdsa.verify(name, message, signing_context(purpose, network_id), signature, public_key)


def verify_backup(backup_key: bytes, message: bytes, signature: bytes, purpose: str, network_id: bytes) -> bool:
    """True if `signature` is the signature of `message` by the backup key
    `backup_key`, made for `purpose`, one of the three of a backup key, on
    the network `network_id`. Never raises: another purpose, a key or a
    signature of another length, anything that is not bytes, all of it
    answers no."""
    return _verify_hash(_BACKUP_PARAMETER_SET, BACKUP_PURPOSES, backup_key, message, signature, purpose, network_id)


def verify_emergency(scheme: int, emergency_key: bytes, message: bytes, signature: bytes, purpose: str,
                     network_id: bytes) -> bool:
    """True if `signature` is the signature of `message` by the emergency
    key of `scheme` `emergency_key`, made for `purpose`, one of the
    purposes of that scheme, on the network `network_id`. Never raises: a
    scheme that is not 2 or 3, another purpose, a key or a signature of
    another length, anything that is not bytes, all of it answers no."""
    if type(scheme) is not int or scheme not in EMERGENCY_SCHEMES:
        return False
    return _verify_hash(EMERGENCY_PARAMETER_SETS[scheme], EMERGENCY_PURPOSES[scheme], emergency_key, message,
                        signature, purpose, network_id)


# --- Section 5: the schemes, one table ---------------------------------------
#
# What each scheme number says of a key and of a signature: how their texts
# are read, how a signature is verified, and the family of the scheme. The
# types of kern.schemas and every verification of a signature written as a
# text read this table, so a scheme that it does not hold is read nowhere.

EVERYDAY = "everyday"               # a scheme of normal operation: an emergency retires it
HASH = "hash"                       # a scheme built on hash functions alone: no emergency retires it


class Scheme(NamedTuple):
    """One scheme of the profile: its number, its family, the prefix of its
    keys and of its signatures, and the four functions that read a key
    from its text, read a signature from its text, verify a signature and
    check a key before it is recorded."""

    number: int
    family: str
    key_prefix: str
    signature_prefix: str
    key_from_text: Callable[[str], bytes]
    signature_from_text: Callable[[str], bytes]
    verify: Callable[[bytes, bytes, bytes, str, bytes], bool]
    key_is_valid: Callable[[bytes], bool]


def _hash_scheme(number: int) -> Scheme:
    return Scheme(number, HASH, EMERGENCY_KEY_TEXT_PREFIXES[number], HASH_SIGNATURE_TEXT_PREFIXES[number],
                  partial(emergency_key_from_text, number), partial(hash_signature_from_text, number),
                  partial(verify_emergency, number), backup_key_is_valid)


SCHEMES: dict[int, Scheme] = {
    SCHEME: Scheme(SCHEME, EVERYDAY, PUBLIC_KEY_TEXT_PREFIX, SIGNATURE_TEXT_PREFIX, public_key_from_text,
                   signature_from_text, lambda *given: verify(*given), public_key_is_valid),
    2: _hash_scheme(2),
    3: _hash_scheme(3),
}


def _scheme_of(text: object, prefix: Callable[[Scheme], str]) -> Scheme:
    for scheme in SCHEMES.values():
        if isinstance(text, str) and text.startswith(prefix(scheme)):
            return scheme
    raise ValueError("not a text that begins with the prefix of a scheme")


def scheme_of_key(text: str) -> Scheme:
    """The scheme that the text of a public key names by its prefix.
    Raises ValueError when no scheme has it, that of a backup key
    included. The rest of the text is not read."""
    return _scheme_of(text, lambda scheme: scheme.key_prefix)


def scheme_of_signature(text: str) -> Scheme:
    """The scheme that the text of a signature names by its prefix. Raises
    ValueError when no scheme has it. The rest of the text is not read."""
    return _scheme_of(text, lambda scheme: scheme.signature_prefix)


def key_of_text(text: str) -> tuple[int, bytes]:
    """The scheme number and the bytes of a public key of any scheme,
    from its one text form. Raises ValueError on any other spelling."""
    scheme = scheme_of_key(text)
    return scheme.number, scheme.key_from_text(text)


def verify_text(public_key: bytes, message: bytes, signature: str, purpose: str, network_id: bytes) -> bool:
    """True if `signature`, a text, is the signature of `message` under
    `public_key`, made for `purpose` on the network `network_id`, by the
    scheme that the text names. Never raises: a text that is no signature
    of a scheme, and whatever `verify` and `verify_emergency` answer no
    to, answer no."""
    try:
        scheme = scheme_of_signature(signature)
        made = scheme.signature_from_text(signature)
    except ValueError:
        return False
    return scheme.verify(public_key, message, made, purpose, network_id)
