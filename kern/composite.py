# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.composite
--------------

Composite ML-DSA signatures as standardized by the IETF (RFC 10073), in the
one combination Kern uses: ML-DSA-65 with ECDSA on the curve P-384
(id-MLDSA65-ECDSA-P384-SHA512).

A composite signature is an ML-DSA-65 signature followed by an ECDSA
signature with SHA-384 on P-384, both made over the same message
representative M'. It is valid only if both are: there is no mode in which
one component is enough.

This module is the mechanism of the RFC and the rules Kern adds to it,
nothing else. It knows nothing of Kern: no network, no purpose, no key
derivation, no text form, no address. Those belong to the profile
(docs/hybrid-signatures.md), and to kern.keys.

It also keeps the rule of Kern for Ed25519 (section 2.5 of the note). No
composite signature uses Ed25519 any more: that rule is the one of
precompile 0x01.

Nothing in the node uses this module yet: every signature the chain checks
is still Ed25519 (docs/cryptographic-inventory.md).

What a caller must keep in mind (RFC 10073, sections 9.2 and 9.3):
- both components are randomized: two signatures of one message have
  other bytes. The nonce of the ECDSA component mixes the key, the message
  and fresh randomness: a fault provoked while signing leaves nothing to
  compare, and a failed source of randomness falls back on a nonce that
  the key and the message fix (section 2.6 of the note). Every signature
  is verified before it is returned;
- anyone can turn an ECDSA signature (r, s) into another valid one,
  (r, n - s), without the key. Kern accepts the low s only (section 2.6),
  and still never identifies a message by the bytes of its signature;
- whoever breaks ECDSA on P-384 can replace that component of a signature
  he has seen, low s or not;
- a component key is never used alone, and this module offers no way to.
"""

from __future__ import annotations

import hashlib

from typing import Optional

try:
    from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, mldsa
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "Kern requires the `cryptography` package, for ML-DSA and ECDSA. Install "
        "the requirements: `pip install -r requirements.txt`."
    ) from exc

try:
    import nacl.bindings as sodium  # type: ignore
    from nacl.exceptions import CryptoError  # type: ignore
    from nacl.signing import VerifyKey  # type: ignore
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "Kern requires PyNaCl. Install with `pip install pynacl`."
    ) from exc


# --- Parameters of id-MLDSA65-ECDSA-P384-SHA512 -----------------------------

PREFIX = b"CompositeAlgorithmSignatures2025"
LABEL = b"COMPSIG-MLDSA65-ECDSA-P384-SHA512"

MLDSA_SEED_BYTES = 32
ECDSA_PRIVATE_KEY_BYTES = 64            # an ECPrivateKey of RFC 5915, without its public key
PRIVATE_KEY_BYTES = MLDSA_SEED_BYTES + ECDSA_PRIVATE_KEY_BYTES         # 96

MLDSA_PUBLIC_KEY_BYTES = 1952
ECDSA_PUBLIC_KEY_BYTES = 97             # 0x04, then x and y on 48 bytes each
PUBLIC_KEY_BYTES = MLDSA_PUBLIC_KEY_BYTES + ECDSA_PUBLIC_KEY_BYTES     # 2,049

MLDSA_SIGNATURE_BYTES = 3309
ECDSA_SIGNATURE_MIN_BYTES = 8           # DER: r and s of one byte each
ECDSA_SIGNATURE_MAX_BYTES = 103         # DER: r on 49 bytes, s on 48, being low
SIGNATURE_MIN_BYTES = MLDSA_SIGNATURE_BYTES + ECDSA_SIGNATURE_MIN_BYTES   # 3,317
SIGNATURE_MAX_BYTES = MLDSA_SIGNATURE_BYTES + ECDSA_SIGNATURE_MAX_BYTES   # 3,412

ED25519_PUBLIC_KEY_BYTES = 32           # the rule of section 2.5, for precompile 0x01
ED25519_SIGNATURE_BYTES = 64

MAX_CONTEXT_BYTES = 255

try:
    # Version 47 of the package has the module and no ML-DSA behind it, and so
    # does a build of the package over a library that has none. A node that
    # cannot verify must not start, rather than refuse everything.
    mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes(MLDSA_SEED_BYTES))
except UnsupportedAlgorithm as exc:  # pragma: no cover
    raise ImportError(
        "The installed `cryptography` package does not provide ML-DSA-65, "
        "which it has from version 48. Install the requirements: "
        "`pip install -r requirements.txt`."
    ) from exc


def message_representative(message: bytes, context: bytes = b"") -> bytes:
    """M' of RFC 10073, section 2.2: the bytes both components sign.

    `context` is the context of the application, at most 255 bytes. It is
    not the context parameter of ML-DSA, which is always the label.
    """
    if not isinstance(message, bytes) or not isinstance(context, bytes):
        raise TypeError("message and context must be bytes")
    if len(context) > MAX_CONTEXT_BYTES:
        raise ValueError("a context is at most 255 bytes")
    return PREFIX + LABEL + bytes([len(context)]) + context + hashlib.sha512(message).digest()


# --- Ed25519, one verdict ---------------------------------------------------
#
# The rule of precompile 0x01: no composite signature has an Ed25519
# component since the seventh version of the profile. Implementations of
# Ed25519 do not all accept the same signatures: RFC 8032 leaves a choice in
# the verification equation and says nothing of points of small order. Two
# clients that disagreed on one signature would split the chain, so Kern
# fixes one rule (docs/hybrid-signatures.md, section 2.5).
# With B the base point, L the order of the subgroup it generates and
# p = 2^255 - 19:
#
#   1. the public key A is 32 bytes and the signature 64 bytes, R then S;
#   2. A is the canonical encoding of a point of the curve, that point is in
#      the subgroup of prime order ([L]A = O) and is not the identity O;
#   3. R is the canonical encoding of a point of the curve, and is not O;
#   4. S is below L;
#   5. [S]B = R + [k]A holds exactly, not after multiplication by the
#      cofactor, with k = SHA-512(R || A || message) mod L.
#
# The rule is a definition of Kern, not the behaviour of a library:
# libsodium alone accepts a public key of mixed order, which rule 2 refuses.
# tests/ed25519_reference.py computes the same rule as plain arithmetic, and
# tests/vectors/kern/ed25519_edge_cases.json holds the cases on which
# implementations disagree.
#
# libsodium does the arithmetic here: it answers whether A is a point of the
# subgroup (rule 2), and it checks the equation (rule 5). Both answers have
# differed from one library, and from one version, to another. Before its
# correction published as CVE-2025-69277, which PyNaCl ships from version
# 1.6.2, libsodium took a point of prime order plus the point of order 2
# for a point of the subgroup. And a library may check the equation after
# multiplication by the cofactor, as RFC 8032 allows: it then accepts
# signatures that rule 5 refuses. The version of PyNaCl does not settle
# either question: PyNaCl can be built over the libsodium of the system.
# So this module asks the library a few questions whose answers are known,
# once, when it is imported, and refuses to load if one answer is not the
# expected one: a node that would give another verdict than the other
# clients must not start.

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_IDENTITY = (1).to_bytes(32, "little")

# The known answers. All of them are in tests/vectors/kern/ed25519_edge_cases.json,
# where tests/ed25519_reference.py computes their verdicts with no library.
_KNOWN_KEY = bytes.fromhex("1a532ac3aab123c61d37c5e916422f8446069dc637a030ba1a5615cc5894616d")
_KNOWN_NOT_KEYS = (
    # The key above plus a point of order 2, of order 4, of order 8: on the
    # curve, in canonical encoding, and not in the subgroup of prime order.
    bytes.fromhex("d3acd53c554edc39e2c83a16e9bdd07bb9f96239c85fcf45e5a9ea33a76b9e92"),
    bytes.fromhex("b8bd074086377c793e4519880ee48066419410e9e8eba5dfae9c2023c19d7f77"),
    bytes.fromhex("1bad1d43116a7bc3268364dc50420617e512f41f3f6067b2348f4004ae796f60"),
    _IDENTITY,
)
_KNOWN_SIGNATURE = (b"kern", bytes.fromhex(
    "ff657608fc94de147a66ea827a5145e0c3bc3d6a22a50393f7a44574a865f421"
    "178d4a6946b0f1432e99608bc71f3a3910a918237620a040d1dbc66dae39bf0d"))
# By the same key, with a nonce point of mixed order: 8[S]B = 8R + 8[k]A
# holds, [S]B = R + [k]A does not.
_KNOWN_COFACTORED_ONLY = (b"kern mixed R", bytes.fromhex(
    "3deb8ca9e3d031548d729bed3aa7f3840e256888362f1ea239c189f03b281f24"
    "b57dd366f1bdad71189aa8aba2fe4f512fdd782cce3597032f64be36a7a50a07"))


def _libsodium_verifies(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        VerifyKey(public_key).verify(message, signature)
        return True
    except CryptoError:
        return False


def libsodium_shortcomings() -> list[str]:
    """What the installed libsodium answers wrongly, for the rule above:
    an empty list when it can be relied on. Called once at import."""
    if not getattr(sodium, "has_crypto_core_ed25519", False):
        return ["it was built without the operations on points of the curve (a minimal build)"]
    found = []
    if not sodium.crypto_core_ed25519_is_valid_point(_KNOWN_KEY):
        found.append("it refuses a public key of the subgroup of prime order")
    if any(sodium.crypto_core_ed25519_is_valid_point(point) for point in _KNOWN_NOT_KEYS):
        found.append("it takes a point outside the subgroup of prime order for a public key "
                     "(corrected in libsodium as CVE-2025-69277)")
    if not _libsodium_verifies(_KNOWN_KEY, *_KNOWN_SIGNATURE):
        found.append("it refuses an ordinary signature")
    if _libsodium_verifies(_KNOWN_KEY, *_KNOWN_COFACTORED_ONLY):
        found.append("it accepts a signature that only holds after multiplication by the cofactor")
    return found


_shortcomings = libsodium_shortcomings()
if _shortcomings:  # pragma: no cover
    raise ImportError(
        "The installed libsodium does not give the answers the Ed25519 rule of Kern "
        "relies on: " + "; ".join(_shortcomings) + ". Kern requires PyNaCl 1.6.2 or "
        "later, with the libsodium it ships: `pip install -r requirements.txt`."
    )


def ed25519_public_key_is_valid(public_key: bytes) -> bool:
    """Rule 2: 32 bytes that are the canonical encoding of a point of the
    subgroup of prime order, other than the identity. Checked whenever a
    key is recorded and whenever a signature is verified."""
    if not isinstance(public_key, bytes) or len(public_key) != ED25519_PUBLIC_KEY_BYTES:
        return False
    # libsodium: canonical, on the curve, on the main subgroup, not of small order.
    return bool(sodium.crypto_core_ed25519_is_valid_point(public_key))


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature under the rule above. Never raises:
    anything malformed is an invalid signature."""
    try:
        if not (isinstance(message, bytes) and isinstance(signature, bytes)):
            return False
        if len(signature) != ED25519_SIGNATURE_BYTES or not ed25519_public_key_is_valid(public_key):
            return False
        r = signature[:31] + bytes([signature[31] & 0x7F])          # y, without the sign bit
        if int.from_bytes(r, "little") >= _P or r == _IDENTITY:
            return False
        if int.from_bytes(signature[32:], "little") >= _L:
            return False
        # The exact equation. It also refuses an R that is not a point, and,
        # A being in the subgroup of prime order, an R that is not in it.
        VerifyKey(public_key).verify(message, signature)
        return True
    except (CryptoError, ValueError, TypeError):
        return False


# --- ECDSA on P-384, one verdict ---------------------------------------------
#
# Two clients that disagreed on one signature would split the chain, and
# implementations of ECDSA do not all accept the same bytes: an encoding
# that is not DER, a key written compressed, a signature with a high s.
# Kern therefore fixes one rule for the ECDSA component of a composite
# signature (docs/hybrid-signatures.md, section 2.6). With p the prime of
# the curve, n the order of its base point G, and both on 384 bits:
#
#   1. the public key is 97 bytes: 0x04, then x and y, each below p, and
#      (x, y) is a point of the curve. The curve has a cofactor of 1, so
#      that point is in the group of order n;
#   2. the signature is the DER of RFC 3279 and nothing else: 0x30, the
#      number of bytes left on one byte, then an INTEGER r and an INTEGER s,
#      each 0x02, its length on one byte, and the shortest big-endian
#      encoding of a positive number; nothing after s;
#   3. 1 <= r <= n - 1;
#   4. 1 <= s <= (n - 1) / 2: the low s, of the two that make a signature
#      valid, s and n - s;
#   5. the verification of FIPS 186-5 holds, with e the SHA-384 of M'.
#
# Rules 1 to 3 and 5 are those of RFC 10073 and FIPS 186-5. Rule 4 is
# Kern's: without it anyone turns a signature into another valid one, as
# RFC 10073 says (section 9.2.2). A signer that gets a high s from its
# library writes n - s instead: that needs no key.
#
# The rule is a definition of Kern, not the behaviour of a library: the
# library checks the equation (rule 5) after this module has checked the
# rest. tests/p384_reference.py computes the same rule as plain arithmetic,
# and tests/vectors/kern/p384_edge_cases.json holds the cases it decides.

_P384_P = 2**384 - 2**128 - 2**96 + 2**32 - 1
_P384_B = int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f"
              "5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16)
_P384_N = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81"
              "f4372ddf581a0db248b0a77aecec196accc52973", 16)
_P384_HALF_N = _P384_N // 2
P384_ORDER = _P384_N                     # n, for the derivation of a scalar (kern.keys)
_P384_SIZE = 48
_EC_PRIVATE_KEY_HEAD = bytes.fromhex("303e0201010430")           # SEQUENCE, version 1, the scalar on 48 bytes
_EC_PRIVATE_KEY_TAIL = bytes.fromhex("a00706052b81040022")       # [0] the OID of secp384r1, no public key


def p384_public_key_is_valid(public_key: bytes) -> bool:
    """Rule 1: 0x04, x, y, each below p, on the curve. Checked whenever a
    key is recorded and whenever a signature is verified. Never raises."""
    if not isinstance(public_key, bytes) or len(public_key) != ECDSA_PUBLIC_KEY_BYTES or public_key[0] != 0x04:
        return False
    x = int.from_bytes(public_key[1:1 + _P384_SIZE], "big")
    y = int.from_bytes(public_key[1 + _P384_SIZE:], "big")
    if x >= _P384_P or y >= _P384_P:
        return False
    return (y * y - (x * x * x - 3 * x + _P384_B)) % _P384_P == 0


def _der_integer(data: bytes, at: int) -> Optional[tuple[int, int]]:
    """The INTEGER of rule 2 that starts at `at`: (its value, where it ends)."""
    if len(data) < at + 2 or data[at] != 0x02:
        return None
    length = data[at + 1]
    end = at + 2 + length
    if not 1 <= length <= _P384_SIZE + 1 or end > len(data):
        return None
    if data[at + 2] & 0x80:
        return None                                    # a negative number
    if length > 1 and data[at + 2] == 0 and not data[at + 3] & 0x80:
        return None                                    # a zero byte that is not needed
    return int.from_bytes(data[at + 2:end], "big"), end


def p384_signature_values(signature: bytes) -> Optional[tuple[int, int]]:
    """Rules 2 to 4: (r, s) when the bytes are written as the rule says,
    with the low s; None otherwise. Never raises."""
    if not isinstance(signature, bytes):
        return None
    if not ECDSA_SIGNATURE_MIN_BYTES <= len(signature) <= ECDSA_SIGNATURE_MAX_BYTES + 1:
        return None
    if signature[0] != 0x30 or signature[1] != len(signature) - 2:
        return None
    first = _der_integer(signature, 2)
    second = None if first is None else _der_integer(signature, first[1])
    if first is None or second is None or second[1] != len(signature):
        return None
    r, s = first[0], second[0]
    if not (1 <= r <= _P384_N - 1 and 1 <= s <= _P384_HALF_N):
        return None
    return r, s


def p384_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify an ECDSA signature on P-384 with SHA-384 under the rule above.
    Never raises: anything malformed is an invalid signature."""
    try:
        if not isinstance(message, bytes) or not p384_public_key_is_valid(public_key):
            return False
        if p384_signature_values(signature) is None:
            return False
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), public_key).verify(
            signature, message, ec.ECDSA(hashes.SHA384()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def p384_private_key(scalar: int) -> bytes:
    """The ECPrivateKey that RFC 10073 puts in a composite private key for a
    scalar of P-384: 64 bytes, the scalar on 48 of them."""
    if not isinstance(scalar, int) or not 1 <= scalar <= _P384_N - 1:
        raise ValueError("a scalar of P-384 is between 1 and n - 1")
    return _EC_PRIVATE_KEY_HEAD + scalar.to_bytes(_P384_SIZE, "big") + _EC_PRIVATE_KEY_TAIL


def _p384_scalar(private_key: bytes) -> int:
    """The scalar of the ECPrivateKey of a composite private key, written as
    `p384_private_key` writes it, and in no other way."""
    if (len(private_key) != ECDSA_PRIVATE_KEY_BYTES or not private_key.startswith(_EC_PRIVATE_KEY_HEAD)
            or not private_key.endswith(_EC_PRIVATE_KEY_TAIL)):
        raise ValueError("the ECDSA part of a composite private key is an ECPrivateKey of P-384, "
                         "without its public key")
    scalar = int.from_bytes(private_key[len(_EC_PRIVATE_KEY_HEAD):-len(_EC_PRIVATE_KEY_TAIL)], "big")
    if not 1 <= scalar <= _P384_N - 1:
        raise ValueError("a scalar of P-384 is between 1 and n - 1")
    return scalar


def _deterministic() -> Optional[ec.ECDSA]:
    """ECDSA with SHA-384 and the nonce of RFC 6979, or None when the
    library cannot sign that way (OpenSSL before 3.2). Used for one thing:
    the known answer asked at import, which a nonce drawn at random cannot
    give."""
    try:
        return ec.ECDSA(hashes.SHA384(), deterministic_signing=True)
    except UnsupportedAlgorithm:
        return None


_P384_DETERMINISTIC = _deterministic()


def _p384_sign(key: ec.EllipticCurvePrivateKey, message: bytes, deterministic: bool = False) -> bytes:
    """The ECDSA component Kern writes: the low s, the DER of the rule. Its
    nonce is the one the library draws, which OpenSSL computes from the
    private key, the digest of the message and fresh random bytes; with
    `deterministic`, the nonce of RFC 6979, for the known answer."""
    algorithm = _P384_DETERMINISTIC if deterministic else ec.ECDSA(hashes.SHA384())
    if algorithm is None:
        raise UnsupportedAlgorithm("ECDSA with the nonce of RFC 6979")
    r, s = decode_dss_signature(key.sign(message, algorithm))
    if s > _P384_HALF_N:
        s = _P384_N - s
    content = b"".join(b"\x02" + bytes([len(body)]) + body
                       for body in (value.to_bytes(value.bit_length() // 8 + 1, "big") for value in (r, s)))
    return b"\x30" + bytes([len(content)]) + content


# The known answers the library must give, asked once when this module is
# imported, as for libsodium above. A signature with the nonce of RFC 6979
# is the one known answer a signature can have: it checks the arithmetic
# of signing, which the nonce drawn at random shares. All of them are in
# tests/vectors/kern/p384_edge_cases.json, where tests/p384_reference.py
# computes them with no library. Then two signatures of one message: they
# must have two nonces, or the randomness the signing relies on is not
# there.
_KNOWN_P384_KEY = bytes.fromhex(
    "04"
    "0b918885cfc7561bff24d4463cbe095740a8e19c8fbc1e07" "2227b9a3490b5c6a592720f0893a49f26bf8472e4302cdf1"
    "3dc7409644399b1b76a26378683cada375fb4aa8046a71a4" "1abed35d70cf8d0df248842503bd78b8f9e4023ea780b0c6")
_KNOWN_P384_SCALAR = int("526680156eec4a89619f0377e925f75cbe2502eff2b6ebf3"
                         "ca2697c3f24e54c73df4233324dc1f954066805b3f2cd9bf", 16)
_KNOWN_P384_MESSAGE = b"kern p384 edge case"
_KNOWN_P384_SIGNATURE = bytes.fromhex(
    "306402300d1b6e24aa685eb8f76e04d08bd1ab6f20af7b6cc68db7ac46f169f2"
    "a0247bd67ee461c453b2b0b8cf6969e2c75b0f4d023041766b60f2c54520c2e1"
    "ee6f75e763841ed8265d0e8d20a1b4c7f5aba445b894d330e78c5390afa4f3a4"
    "732b0536f92a")


def ecdsa_shortcomings() -> list[str]:
    """What the installed library answers wrongly, for the rule above: an
    empty list when it can be relied on. Called once at import."""
    if _P384_DETERMINISTIC is None:
        return ["it cannot sign deterministically (RFC 6979), which OpenSSL does from version 3.2"]
    found = []
    try:
        key = ec.derive_private_key(_KNOWN_P384_SCALAR, ec.SECP384R1())
        if key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint) != _KNOWN_P384_KEY:
            found.append("it gives another public key for a known scalar")
        if _p384_sign(key, _KNOWN_P384_MESSAGE, deterministic=True) != _KNOWN_P384_SIGNATURE:
            found.append("its deterministic signature is not the one of RFC 6979")
        drawn = [_p384_sign(key, _KNOWN_P384_MESSAGE) for _ in range(2)]
        values = [p384_signature_values(signature) for signature in drawn]
        if values[0] is not None and values[1] is not None and values[0][0] == values[1][0]:
            # One r for two signatures of one message: one nonce.
            found.append("it signs one message twice with the same nonce: the randomness is not there")
        elif not all(p384_verify(_KNOWN_P384_KEY, _KNOWN_P384_MESSAGE, signature) for signature in drawn):
            found.append("a signature it draws does not verify")
    except UnsupportedAlgorithm:
        found.append("it cannot sign deterministically (RFC 6979), which OpenSSL does from version 3.2")
    if not p384_verify(_KNOWN_P384_KEY, _KNOWN_P384_MESSAGE, _KNOWN_P384_SIGNATURE):
        found.append("it refuses an ordinary signature")
    if p384_verify(_KNOWN_P384_KEY, _KNOWN_P384_MESSAGE + b".", _KNOWN_P384_SIGNATURE):
        found.append("it accepts a signature of another message")
    return found


_ecdsa_shortcomings = ecdsa_shortcomings()
if _ecdsa_shortcomings:  # pragma: no cover
    raise ImportError(
        "The installed `cryptography` package does not give the answers the ECDSA rule of Kern "
        "relies on: " + "; ".join(_ecdsa_shortcomings) + ". Install the requirements: "
        "`pip install -r requirements.txt`."
    )


# --- Keys, signing, verification --------------------------------------------

class SignatureFault(Exception):
    """`sign` computed a signature that does not verify under the public
    key computed when the key was loaded, and does not return it. A fault
    provoked while signing, or one that changed the key kept in memory,
    gives such a signature: it never leaves the module."""


class CompositePrivateKey:
    """A composite private key: the ML-DSA seed followed by the ECDSA key as
    an ECPrivateKey without its public key, 96 bytes (RFC 10073, section
    4.2). Both component keys are expanded once, when the object is made.

    The object signs with both components and with nothing less. It gives
    no access to a component key.
    """

    __slots__ = ("_mldsa", "_ecdsa", "public_key")

    def __init__(self, private_key: bytes) -> None:
        if not isinstance(private_key, bytes) or len(private_key) != PRIVATE_KEY_BYTES:
            raise ValueError("a composite private key is 96 bytes")
        scalar = _p384_scalar(private_key[MLDSA_SEED_BYTES:])
        self._mldsa = mldsa.MLDSA65PrivateKey.from_seed_bytes(private_key[:MLDSA_SEED_BYTES])
        self._ecdsa = ec.derive_private_key(scalar, ec.SECP384R1())
        # ML-DSA public key, then the uncompressed point: 2,049 bytes.
        self.public_key: bytes = (self._mldsa.public_key().public_bytes_raw()
                                  + self._ecdsa.public_key().public_bytes(Encoding.X962,
                                                                          PublicFormat.UncompressedPoint))

    def sign(self, message: bytes, context: bytes = b"") -> bytes:
        """Return a composite signature of `message` in `context`: the
        ML-DSA signature followed by the ECDSA signature, 3,317 to 3,412
        bytes. Raises on a context longer than 255 bytes. Two calls return
        different bytes in both components: each draws its randomness.

        As kern.slhdsa does for its signatures, the signature is verified,
        here with the public key computed when the key was loaded, before
        it is returned: when it does not verify, SignatureFault is raised
        and nothing is returned. The nonce of the ECDSA component is drawn
        afresh at each signature, so that a fault that gives a valid
        signature leaves no sound signature with the same nonce to compare
        it with."""
        representative = message_representative(message, context)
        signature = self._mldsa.sign(representative, LABEL) + _p384_sign(self._ecdsa, representative)
        if not verify(self.public_key, message, signature, context):
            raise SignatureFault("the signature that was computed does not verify")
        return signature

    def __repr__(self) -> str:
        return "<CompositePrivateKey>"


def public_key_from_private(private_key: bytes) -> bytes:
    """The public key of a 96-byte composite private key."""
    return CompositePrivateKey(private_key).public_key


def sign(private_key: bytes, message: bytes, context: bytes = b"") -> bytes:
    """Sign with a 96-byte composite private key. Callers that sign more
    than once keep a `CompositePrivateKey`, which expands the key once."""
    return CompositePrivateKey(private_key).sign(message, context)


def verify(public_key: bytes, message: bytes, signature: bytes, context: bytes = b"") -> bool:
    """True if `signature` is a composite signature of `message` in
    `context` under `public_key`, which takes both components to be valid.

    Never raises. A key of another length, a signature shorter or longer
    than a composite signature can be, a context that is too long, a value
    that is not bytes: all of it is an invalid signature. An ECDSA
    signature alone, or an ML-DSA signature alone, has the wrong length and
    is refused like the rest.
    """
    try:
        if not (isinstance(public_key, bytes) and isinstance(signature, bytes)):
            return False
        if len(public_key) != PUBLIC_KEY_BYTES or not SIGNATURE_MIN_BYTES <= len(signature) <= SIGNATURE_MAX_BYTES:
            return False
        representative = message_representative(message, context)
        if not p384_verify(public_key[MLDSA_PUBLIC_KEY_BYTES:], representative,
                           signature[MLDSA_SIGNATURE_BYTES:]):
            return False
        mldsa.MLDSA65PublicKey.from_public_bytes(public_key[:MLDSA_PUBLIC_KEY_BYTES]).verify(
            signature[:MLDSA_SIGNATURE_BYTES], representative, LABEL)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
