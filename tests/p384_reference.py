# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""ECDSA on P-384 as plain arithmetic, with no library.

The rule of Kern for the classical component of a composite signature
(docs/hybrid-signatures.md, section 2.6), computed from the definitions:
the curve of FIPS 186-5 and SP 800-186, the signature of FIPS 186-5,
section 6, the deterministic nonce of RFC 6979, and the encoding of
RFC 10073, which writes a signature as an Ecdsa-Sig-Value in DER
(RFC 3279, section 2.2.3) and a public key as an uncompressed point.

It is a second computation of every verdict, against which kern.composite
and the libraries under it are tested, and it writes the ECDSA part of the
composite signatures of the vectors, with the nonce of RFC 6979. It is
slow, it is not constant time, and it runs in the tests only: nothing in
the node imports it. Running this file rebuilds
tests/vectors/kern/p384_edge_cases.json:

    python tests/p384_reference.py

Every number is read and written most significant byte first
(big-endian), as SEC 1 and DER do.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Optional

# --- The curve (SP 800-186, section 3.2.1.4) --------------------------------

P = 2**384 - 2**128 - 2**96 + 2**32 - 1
A = P - 3
B = int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f"
        "5013875ac656398d8a2ed19d2a85c8edd3ec2aef", 16)
N = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81"
        "f4372ddf581a0db248b0a77aecec196accc52973", 16)
GX = int("aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e0"
         "82542a385502f25dbf55296c3a545e3872760ab7", 16)
GY = int("3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113"
         "b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f", 16)
G = (GX, GY)
HALF_N = N // 2                       # (n - 1) / 2: the highest s Kern accepts
SIZE = 48                             # bytes of a coordinate, of a scalar, of SHA-384
# The x of the point of the curve whose y is 1: the root of x^3 - 3x + b = 1 modulo p, which has one.
# build_edge_cases checks it against the equation of the curve.
X_WHERE_Y_IS_1 = int("2261b2bf605c22f2f3aef6338719b2c486388ad5240719a5257315969ef01ba2"
                     "7f0a104c89704773a81fdabee6ab5c78", 16)

PUBLIC_KEY_BYTES = 1 + 2 * SIZE       # 97: 0x04, x, y
SIGNATURE_MIN_BYTES = 8               # r and s of one byte each
SIGNATURE_MAX_BYTES = 103             # r on 49 bytes, s on 48: s is below 2^383 when it is low

INFINITY = None


# --- Points -----------------------------------------------------------------

def on_curve(x: int, y: int) -> bool:
    return 0 <= x < P and 0 <= y < P and (y * y - (x * x * x + A * x + B)) % P == 0


def _to_jacobian(point):
    return (point[0], point[1], 1)


def _from_jacobian(point):
    x, y, z = point
    if z == 0:
        return INFINITY
    zi = pow(z, -1, P)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 * zi % P)


def _double(point):
    x, y, z = point
    if y == 0 or z == 0:
        return (1, 1, 0)
    # a = -3: M = 3 (X - Z^2)(X + Z^2)
    z2 = z * z % P
    m = 3 * (x - z2) * (x + z2) % P
    y2 = y * y % P
    s = 4 * x * y2 % P
    x3 = (m * m - 2 * s) % P
    y3 = (m * (s - x3) - 8 * y2 * y2) % P
    z3 = 2 * y * z % P
    return (x3, y3, z3)


def _add(p1, p2):
    x1, y1, z1 = p1
    x2, y2, z2 = p2
    if z1 == 0:
        return p2
    if z2 == 0:
        return p1
    z1s, z2s = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2s % P, x2 * z1s % P
    s1, s2 = y1 * z2s * z2 % P, y2 * z1s * z1 % P
    if u1 == u2:
        if s1 != s2:
            return (1, 1, 0)
        return _double(p1)
    h, r = (u2 - u1) % P, (s2 - s1) % P
    h2 = h * h % P
    h3 = h2 * h % P
    x3 = (r * r - h3 - 2 * u1 * h2) % P
    y3 = (r * (u1 * h2 - x3) - s1 * h3) % P
    z3 = h * z1 * z2 % P
    return (x3, y3, z3)


def mul(k: int, point) -> Optional[tuple]:
    """[k]point, with k reduced modulo nothing: the caller gives 0 <= k."""
    result = (1, 1, 0)
    addend = _to_jacobian(point)
    while k:
        if k & 1:
            result = _add(result, addend)
        addend = _double(addend)
        k >>= 1
    return _from_jacobian(result)


def _two_muls(k1: int, p1, k2: int, p2) -> Optional[tuple]:
    """[k1]p1 + [k2]p2, by one pass over the bits of both (Shamir)."""
    j1, j2 = _to_jacobian(p1), _to_jacobian(p2)
    both = _add(j1, j2)
    result = (1, 1, 0)
    for i in range(max(k1.bit_length(), k2.bit_length()) - 1, -1, -1):
        result = _double(result)
        b1, b2 = (k1 >> i) & 1, (k2 >> i) & 1
        if b1 and b2:
            result = _add(result, both)
        elif b1:
            result = _add(result, j1)
        elif b2:
            result = _add(result, j2)
    return _from_jacobian(result)


# --- Encodings --------------------------------------------------------------

def encode_point(point) -> bytes:
    return b"\x04" + point[0].to_bytes(SIZE, "big") + point[1].to_bytes(SIZE, "big")


def decode_public_key(data: bytes) -> Optional[tuple]:
    """A public key under the rule: 97 bytes, 0x04, then x and y, each
    below p, on the curve. P-384 has a cofactor of 1: every point of the
    curve but the point at infinity is in the group of order n, and the
    point at infinity has no such encoding. None for anything else."""
    if not isinstance(data, bytes) or len(data) != PUBLIC_KEY_BYTES or data[0] != 0x04:
        return None
    x = int.from_bytes(data[1:1 + SIZE], "big")
    y = int.from_bytes(data[1 + SIZE:], "big")
    return (x, y) if on_curve(x, y) else None


def _der_integer(value: int) -> bytes:
    body = value.to_bytes((value.bit_length() + 8) // 8, "big")    # one more byte when the top bit is set
    return b"\x02" + bytes([len(body)]) + body


def encode_signature(r: int, s: int) -> bytes:
    """The DER of RFC 3279: SEQUENCE { INTEGER r, INTEGER s }, each integer
    on the fewest bytes that keep it positive."""
    content = _der_integer(r) + _der_integer(s)
    return b"\x30" + bytes([len(content)]) + content


def _read_integer(data: bytes, at: int) -> Optional[tuple[int, int]]:
    """One INTEGER of the grammar of the rule, at `at`: (value, next index)."""
    if at + 2 > len(data) or data[at] != 0x02:
        return None
    length = data[at + 1]
    if not 1 <= length <= SIZE + 1 or at + 2 + length > len(data):
        return None
    body = data[at + 2:at + 2 + length]
    if body[0] & 0x80:
        return None                                   # negative
    if length > 1 and body[0] == 0 and not body[1] & 0x80:
        return None                                   # a zero byte that is not needed
    return int.from_bytes(body, "big"), at + 2 + length


def _decode(data: bytes, highest_s: int) -> Optional[tuple[int, int]]:
    if not isinstance(data, bytes) or not SIGNATURE_MIN_BYTES <= len(data) <= SIGNATURE_MAX_BYTES + 1:
        return None
    if data[0] != 0x30 or data[1] != len(data) - 2 or data[1] >= 0x80:
        return None
    first = _read_integer(data, 2)
    if first is None:
        return None
    r, at = first
    second = _read_integer(data, at)
    if second is None:
        return None
    s, at = second
    if at != len(data):
        return None
    if not (1 <= r <= N - 1 and 1 <= s <= highest_s):
        return None
    return r, s


def decode_signature(data: bytes) -> Optional[tuple[int, int]]:
    """(r, s) when `data` is written as the rule says, None otherwise:

    1. 0x30, then one byte that is the number of bytes left, below 128;
    2. an INTEGER r and an INTEGER s, each 0x02, one byte of length from 1
       to 49, and that many bytes: the shortest big-endian encoding of a
       positive number, with a leading zero byte only when the next byte
       has its top bit set;
    3. nothing after s;
    4. 1 <= r <= n - 1 and 1 <= s <= (n - 1) / 2: the low s.
    """
    return _decode(data, HALF_N)


def decode_signature_as_the_rfc(data: bytes) -> Optional[tuple[int, int]]:
    """The same, with any s from 1 to n - 1, as RFC 10073 and FIPS 186-5
    read a signature."""
    return _decode(data, N - 1)


def twin(data: bytes) -> bytes:
    """The other signature of the same message that anyone can write
    without the key: (r, n - s). Of a signature with the low s, the one
    with the high s, and the other way round."""
    pair = decode_signature_as_the_rfc(data)
    if pair is None:
        raise ValueError("not a signature in DER with r and s in range")
    return encode_signature(pair[0], N - pair[1])


# --- The equation (FIPS 186-5, section 6.4.2) -------------------------------

def _digest(message: bytes) -> int:
    """SHA-384 of the message as a number. Its 384 bits are the bit length
    of n: nothing is cut."""
    return int.from_bytes(hashlib.sha384(message).digest(), "big")


def equation_holds(point, message: bytes, r: int, s: int) -> bool:
    """The verification of FIPS 186-5 for r and s in [1, n - 1], whatever s."""
    w = pow(s, -1, N)
    e = _digest(message)
    x = _two_muls(e * w % N, G, r * w % N, point)
    return x is not INFINITY and x[0] % N == r


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """The rule of Kern: the key, the encoding with the low s, then the
    equation."""
    point = decode_public_key(public_key)
    pair = decode_signature(signature)
    return point is not None and pair is not None and equation_holds(point, message, *pair)


def verify_as_the_rfc(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """What RFC 10073 and FIPS 186-5 accept: the same, except that s may be
    high. Kern refuses those; the vectors of the RFC have one."""
    point = decode_public_key(public_key)
    pair = decode_signature_as_the_rfc(signature)
    return point is not None and pair is not None and equation_holds(point, message, *pair)


# --- Keys and signing -------------------------------------------------------

def scalar_from_bytes(material: bytes) -> int:
    """The private scalar from 56 bytes of key material, by the method of
    extra random bits of FIPS 186-5, appendix A.2.1: d = (c mod (n - 1)) + 1.
    The bias is about 2 to the power -64."""
    if len(material) != SIZE + 8:
        raise ValueError("a P-384 scalar is made from 56 bytes")
    return int.from_bytes(material, "big") % (N - 1) + 1


def public_key(d: int) -> bytes:
    return encode_point(mul(d, G))


_EC_PRIVATE_KEY_HEAD = bytes.fromhex("303e020101" "0430")
_EC_PRIVATE_KEY_TAIL = bytes.fromhex("a007" "06052b81040022")     # [0] the OID of secp384r1


def private_key_der(d: int) -> bytes:
    """The ECPrivateKey of RFC 5915 that RFC 10073 puts in a composite
    private key: version 1, the scalar on 48 bytes, the curve, and no
    public key. 64 bytes."""
    return _EC_PRIVATE_KEY_HEAD + d.to_bytes(SIZE, "big") + _EC_PRIVATE_KEY_TAIL


def scalar_from_private_key_der(data: bytes) -> Optional[int]:
    if (len(data) != 64 or not data.startswith(_EC_PRIVATE_KEY_HEAD)
            or not data.endswith(_EC_PRIVATE_KEY_TAIL)):
        return None
    d = int.from_bytes(data[len(_EC_PRIVATE_KEY_HEAD):len(_EC_PRIVATE_KEY_HEAD) + SIZE], "big")
    return d if 1 <= d <= N - 1 else None


def rfc6979_nonce(d: int, message: bytes) -> int:
    """The deterministic nonce of RFC 6979, section 3.2, with HMAC-SHA-384.
    qlen and hlen are both 384: bits2int takes every bit."""
    x = d.to_bytes(SIZE, "big")
    h1 = (int.from_bytes(hashlib.sha384(message).digest(), "big") % N).to_bytes(SIZE, "big")
    v, k = b"\x01" * SIZE, b"\x00" * SIZE
    k = hmac.new(k, v + b"\x00" + x + h1, hashlib.sha384).digest()
    v = hmac.new(k, v, hashlib.sha384).digest()
    k = hmac.new(k, v + b"\x01" + x + h1, hashlib.sha384).digest()
    v = hmac.new(k, v, hashlib.sha384).digest()
    while True:
        v = hmac.new(k, v, hashlib.sha384).digest()
        candidate = int.from_bytes(v, "big")
        if 1 <= candidate <= N - 1:
            return candidate
        k = hmac.new(k, v + b"\x00", hashlib.sha384).digest()
        v = hmac.new(k, v, hashlib.sha384).digest()


def sign_as_the_rfc(d: int, message: bytes) -> tuple[int, int]:
    """(r, s) with the nonce of RFC 6979, s as it comes: what a library
    gives when asked for a deterministic signature."""
    k = rfc6979_nonce(d, message)
    r = mul(k, G)[0] % N
    s = pow(k, -1, N) * (_digest(message) + r * d) % N
    if r == 0 or s == 0:                      # about 2 to the power -383
        raise ArithmeticError("RFC 6979 asks for another nonce")
    return r, s


def low(s: int) -> int:
    """The low one of s and n - s: the one Kern accepts."""
    return s if s <= HALF_N else N - s


def sign(d: int, message: bytes) -> bytes:
    """The classical component Kern writes: RFC 6979, the low s, DER."""
    r, s = sign_as_the_rfc(d, message)
    return encode_signature(r, low(s))


# --- The cases of tests/vectors/kern/p384_edge_cases.json -------------------

EDGE_CASES = Path(__file__).resolve().parent / "vectors" / "kern" / "p384_edge_cases.json"


def _scalar_of(label: bytes) -> int:
    return scalar_from_bytes(hashlib.shake_256(b"kern p384 edge case " + label).digest(SIZE + 8))


def build_edge_cases() -> dict:
    """The cases of the rule, each with two verdicts: `valid`, that of the
    rule, and `rfc`, that of RFC 10073 and FIPS 186-5, which accept a high
    s; and `rules_1_to_4`, whether the key and the bytes of the signature
    pass rules 1 to 4, which are checked before the equation. The file
    holds what this function returns."""
    cases = []

    def add(name: str, key: bytes, message: bytes, signature: bytes, note: str = "") -> None:
        cases.append({"name": name, "public_key": key.hex(), "message": message.hex(), "signature": signature.hex(),
                      "valid": verify(key, message, signature), "rfc": verify_as_the_rfc(key, message, signature),
                      "rules_1_to_4": decode_public_key(key) is not None and decode_signature(signature) is not None,
                      "note": note})

    # An honest key and its signatures.
    d = _scalar_of(b"honest key")
    key = public_key(d)
    x, y = decode_public_key(key)
    message = b"kern p384 edge case"
    r, s = sign_as_the_rfc(d, message)
    add("honest signature, low s", key, message, encode_signature(r, low(s)))
    add("the twin of the honest signature, high s", key, message, encode_signature(r, N - low(s)),
        "(r, n - s), made without the key: valid for the RFC, refused by Kern")
    add("honest signature, another message", key, message + b".", encode_signature(r, low(s)))

    # r on 49 bytes: the first message whose r has its top bit set.
    i = 0
    while True:
        other = b"kern p384 edge case, r on 49 bytes %d" % i
        r49, s49 = sign_as_the_rfc(d, other)
        if r49.bit_length() == 8 * SIZE:
            add("r with its top bit set, written on 49 bytes", key, other, encode_signature(r49, low(s49)))
            content = b"\x02\x30" + r49.to_bytes(SIZE, "big") + _der_integer(low(s49))
            add("the same r without its zero byte: a negative number", key, other,
                b"\x30" + bytes([len(content)]) + content)
            break
        i += 1

    # s at the bound. With the nonce and r fixed, s = (e + r d) / k: the key follows from s.
    k = _scalar_of(b"nonce at the bound")
    r_bound = mul(k, G)[0] % N
    at_the_bound = b"kern p384 edge case, s at the bound"
    d_bound = (HALF_N * k - _digest(at_the_bound)) * pow(r_bound, -1, N) % N
    key_bound = public_key(d_bound)
    add("s is (n - 1) / 2, the highest low s", key_bound, at_the_bound, encode_signature(r_bound, HALF_N))
    add("s is (n + 1) / 2, the lowest high s: the twin of the case above", key_bound, at_the_bound,
        encode_signature(r_bound, HALF_N + 1))

    # The encoding.
    good = encode_signature(r, low(s))
    add("an empty signature", key, message, b"")
    add("r with a zero byte it does not need", key, message,
        b"\x30" + bytes([good[1] + 1]) + b"\x02" + bytes([good[3] + 1]) + b"\x00" + good[4:])
    add("the length of the sequence in the long form", key, message, b"\x30\x81" + good[1:])
    add("one byte after s", key, message, b"\x30" + bytes([good[1] + 1]) + good[2:] + b"\x00")
    add("the length of the sequence one too short", key, message, b"\x30" + bytes([good[1] - 1]) + good[2:])
    add("r and s swapped", key, message, encode_signature(low(s), r))
    add("r is 0", key, message, encode_signature(0, low(s)))
    add("s is 0", key, message, encode_signature(r, 0))
    add("r and s both 0", key, message, encode_signature(0, 0),
        "what some verifiers took for a signature of any message under any key (CVE-2022-21449)")
    add("r is n", key, message, encode_signature(N, low(s)))
    add("r is r + n", key, message, encode_signature(r + N, low(s)))
    add("s is n", key, message, encode_signature(r, N))
    add("r and s as two raw numbers of 48 bytes, without DER", key, message,
        r.to_bytes(SIZE, "big") + low(s).to_bytes(SIZE, "big"))
    add("an INTEGER tag other than 0x02 for s", key, message, good[:4 + good[3]] + b"\x03" + good[5 + good[3]:])

    # The public key.
    add("the public key compressed", bytes([2 + (y & 1)]) + x.to_bytes(SIZE, "big"), message, good,
        "RFC 10073 writes the key uncompressed; Kern accepts that form only")
    add("the public key in the hybrid form of X9.62",
        bytes([6 + (y & 1)]) + x.to_bytes(SIZE, "big") + y.to_bytes(SIZE, "big"), message, good)
    add("the public key with y replaced by p - y", b"\x04" + x.to_bytes(SIZE, "big") + (P - y).to_bytes(SIZE, "big"),
        message, good, "a point of the curve, another key: the signature does not hold")
    add("a public key whose x is p", b"\x04" + P.to_bytes(SIZE, "big") + y.to_bytes(SIZE, "big"), message, good)
    add("a public key whose y is p", b"\x04" + x.to_bytes(SIZE, "big") + P.to_bytes(SIZE, "big"), message, good)
    # The two keys above are off the curve as well. These two are points of the curve, each with one
    # coordinate small enough for the coordinate plus p to fit on 48 bytes: the equation of the curve,
    # computed modulo p, holds for them, and only the comparison with p refuses them.
    root_of_b = pow(B, (P + 1) // 4, P)
    assert P % 4 == 3 and root_of_b * root_of_b % P == B and on_curve(0, root_of_b)
    assert on_curve(X_WHERE_Y_IS_1, 1)
    add("a point of the curve whose x, 0, is written as p",
        b"\x04" + P.to_bytes(SIZE, "big") + root_of_b.to_bytes(SIZE, "big"), message, good,
        "(0, the square root of b) is a point; x is written as 0 + p, which is not below p")
    add("a point of the curve whose y, 1, is written as p + 1",
        b"\x04" + X_WHERE_Y_IS_1.to_bytes(SIZE, "big") + (P + 1).to_bytes(SIZE, "big"), message, good,
        "(x, 1) is a point; y is written as 1 + p, which is not below p")
    add("a public key off the curve", b"\x04" + x.to_bytes(SIZE, "big") + ((y + 1) % P).to_bytes(SIZE, "big"),
        message, good)
    add("the point at infinity, written as one zero byte", b"\x00", message, good)
    add("the public key one byte short", key[:-1], message, good)

    return {
        "description": "Cases of the rule of Kern for ECDSA on P-384 with SHA-384 (docs/hybrid-signatures.md, "
                       "section 2.6). valid: the verdict of the rule. rfc: the verdict of RFC 10073 and FIPS 186-5, "
                       "which accept a high s. rules_1_to_4: whether the key and the signature pass rules 1 to 4, "
                       "checked before the equation. All computed by tests/p384_reference.py, with no library.",
        "curve": "P-384", "hash": "SHA-384", "cases": cases,
    }


if __name__ == "__main__":
    EDGE_CASES.write_text(json.dumps(build_edge_cases(), indent=1) + "\n", encoding="utf-8", newline="\n")
