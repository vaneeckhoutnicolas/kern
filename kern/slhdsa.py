# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.slhdsa
-----------

The stateless hash-based digital signature of FIPS 205, SLH-DSA, for two of
its parameter sets: SLH-DSA-SHAKE-192s and SLH-DSA-SHAKE-192f.

A public key is 48 bytes and a secret key is 96 bytes. A signature is
16,224 bytes with the first set and 35,664 bytes with the second, which
signs faster.

This module is the standard and nothing else. It knows nothing of Kern: no
network, no purpose, no key derivation, no text form, no address.

Nothing in the node uses this module yet: every signature the chain checks
is still Ed25519 (docs/cryptographic-inventory.md).

What it has, under the names of the standard: slh_keygen_internal,
slh_sign_internal and slh_verify_internal, and over them slh_sign and
slh_verify, the pure mode, with a context of at most 255 bytes. What it
does not have: the ten other parameter sets, and the pre-hash mode.

What a caller must keep in mind:
- the module draws nothing. `keygen` is given the three seeds of a key
  pair. `sign` is given `addrnd`: 24 random bytes, or None for the
  deterministic variant of the standard;
- `sign` computes the signature twice, compares the two results, and
  verifies the result with the public key that the secret key holds. When
  the two results differ, or when the result does not verify, it raises
  SignatureFault and returns no signature. `sign_internal` computes once;
- the module is written in Python over the SHAKE256 of the standard
  library, and it is not constant time;
- every hash of the module goes through one function, `_shake`.
"""

from __future__ import annotations

import hashlib
import hmac

SLH_DSA_SHAKE_192S = "SLH-DSA-SHAKE-192s"
SLH_DSA_SHAKE_192F = "SLH-DSA-SHAKE-192f"

# The values of the standard for each set, in this order: n, h, d, h', a, k, m.
#   n    the bytes of a hash value, and of each of the three seeds
#   h    the height of the hypertree, made of d layers of trees of height h'
#   a    the height of each of the k trees of FORS
#   m    the bytes of the digest of a message
# WOTS+ works in base 16 for both: a hash value has 2n digits, and its checksum 3.
_Values = tuple[int, int, int, int, int, int, int]
_PARAMETERS = (
    (SLH_DSA_SHAKE_192S, (24, 63, 7, 9, 14, 17, 39)),
    (SLH_DSA_SHAKE_192F, (24, 66, 22, 3, 8, 33, 42)),
)

# The types of an address.
_WOTS_HASH, _WOTS_PK, _TREE, _FORS_TREE, _FORS_ROOTS, _WOTS_PRF, _FORS_PRF = 0, 1, 2, 3, 4, 5, 6


class SignatureFault(Exception):
    """`sign` computed a signature and does not return it: its two
    computations differ, or their result does not verify."""


def _shake(data: bytes, length: int) -> bytes:
    """SHAKE256 of `data`, on `length` bytes. Every hash of this module is
    this function: PRF, PRF_msg, H_msg, F, H and T of the standard are, for
    these two sets, SHAKE256 of their inputs one after the other."""
    return hashlib.shake_256(data).digest(length)


def _word(value: int) -> bytes:
    """One word of an address: 4 bytes, the most significant first."""
    return value.to_bytes(4, "big")


_WORDS = tuple(_word(value) for value in range(16))
_ZERO = _WORDS[0]


def _head(layer: int, tree: int, kind: int) -> bytes:
    """The first 20 bytes of the 32 of an address: its layer, its tree and
    its type. Three words follow, whose meaning depends on the type."""
    return _word(layer) + tree.to_bytes(12, "big") + _WORDS[kind]


# --- WOTS+ -------------------------------------------------------------------

def _wots_digits(message: bytes) -> list[int]:
    """The digits in base 16 of a hash value, then the three digits of
    their checksum."""
    digits = []
    for byte in message:
        digits.append(byte >> 4)
        digits.append(byte & 15)
    checksum = sum(15 - digit for digit in digits)
    digits.append(checksum >> 8)
    digits.append((checksum >> 4) & 15)
    digits.append(checksum & 15)
    return digits


def _wots_public_key(n: int, sk_seed: bytes, pk_seed: bytes, layer: int, tree: int, keypair: int) -> bytes:
    """wots_pkGen: the public key of one WOTS+ key pair, compressed to one
    hash value. Each of its chains starts from a secret value and is
    walked to its end, 15 steps away."""
    pair = _word(keypair)
    secret = pk_seed + _head(layer, tree, _WOTS_PRF) + pair
    step = pk_seed + _head(layer, tree, _WOTS_HASH) + pair
    ends = []
    for chain in range(2 * n + 3):
        index = _word(chain)
        value = _shake(secret + index + _ZERO + sk_seed, n)
        prefix = step + index
        for position in _WORDS[:15]:
            value = _shake(prefix + position + value, n)
        ends.append(value)
    return _shake(pk_seed + _head(layer, tree, _WOTS_PK) + pair + _ZERO + _ZERO + b"".join(ends), n)


def _wots_sign(n: int, message: bytes, sk_seed: bytes, pk_seed: bytes, layer: int, tree: int, keypair: int) -> bytes:
    """wots_sign: for each digit of the message, the value that many steps
    along its chain."""
    pair = _word(keypair)
    secret = pk_seed + _head(layer, tree, _WOTS_PRF) + pair
    step = pk_seed + _head(layer, tree, _WOTS_HASH) + pair
    values = []
    for chain, digit in enumerate(_wots_digits(message)):
        index = _word(chain)
        value = _shake(secret + index + _ZERO + sk_seed, n)
        prefix = step + index
        for position in _WORDS[:digit]:
            value = _shake(prefix + position + value, n)
        values.append(value)
    return b"".join(values)


def _wots_public_key_from_signature(n: int, signature: bytes, message: bytes, pk_seed: bytes,
                                    layer: int, tree: int, keypair: int) -> bytes:
    """wots_pkFromSig: each value of a signature walked to the end of its
    chain, which gives the public key when the signature is the one of the
    message."""
    pair = _word(keypair)
    step = pk_seed + _head(layer, tree, _WOTS_HASH) + pair
    ends = []
    for chain, digit in enumerate(_wots_digits(message)):
        value = signature[chain * n:(chain + 1) * n]
        prefix = step + _word(chain)
        for position in _WORDS[digit:15]:
            value = _shake(prefix + position + value, n)
        ends.append(value)
    return _shake(pk_seed + _head(layer, tree, _WOTS_PK) + pair + _ZERO + _ZERO + b"".join(ends), n)


# --- One tree of the hypertree (XMSS) ------------------------------------------

def _xmss_levels(n: int, hp: int, sk_seed: bytes, pk_seed: bytes, layer: int, tree: int) -> list[list[bytes]]:
    """Every node of one tree, level by level, as xmss_node computes them:
    the WOTS+ public keys of its leaves, then each node from its two
    children, up to the root."""
    level = [_wots_public_key(n, sk_seed, pk_seed, layer, tree, leaf) for leaf in range(1 << hp)]
    levels = [level]
    prefix = pk_seed + _head(layer, tree, _TREE) + _ZERO
    for height in range(1, hp + 1):
        at = prefix + _word(height)
        level = [_shake(at + _word(index) + level[2 * index] + level[2 * index + 1], n)
                 for index in range(len(level) // 2)]
        levels.append(level)
    return levels


def _xmss_sign(n: int, hp: int, message: bytes, sk_seed: bytes, pk_seed: bytes,
               layer: int, tree: int, leaf: int) -> tuple[bytes, bytes]:
    """xmss_sign: the WOTS+ signature of the message by one leaf, then the
    siblings on the path from that leaf to the root. The root is returned
    with it: the layer above signs it."""
    levels = _xmss_levels(n, hp, sk_seed, pk_seed, layer, tree)
    path = b"".join(levels[height][(leaf >> height) ^ 1] for height in range(hp))
    return _wots_sign(n, message, sk_seed, pk_seed, layer, tree, leaf) + path, levels[hp][0]


def _xmss_root_from_signature(n: int, hp: int, leaf: int, signature: bytes, message: bytes, pk_seed: bytes,
                              layer: int, tree: int) -> bytes:
    """xmss_pkFromSig: the root that a signature of one tree gives for a
    message."""
    length = 2 * n + 3
    node = _wots_public_key_from_signature(n, signature[:length * n], message, pk_seed, layer, tree, leaf)
    path = signature[length * n:]
    prefix = pk_seed + _head(layer, tree, _TREE) + _ZERO
    index = leaf
    for height in range(hp):
        sibling = path[height * n:(height + 1) * n]
        children = node + sibling if index & 1 == 0 else sibling + node
        index >>= 1
        node = _shake(prefix + _word(height + 1) + _word(index) + children, n)
    return node


# --- The hypertree -------------------------------------------------------------

def _ht_sign(p: _Values, message: bytes, sk_seed: bytes, pk_seed: bytes, tree: int, leaf: int) -> bytes:
    """ht_sign: one signature per layer. The bottom tree signs the message,
    and each tree above signs the root of the tree under it."""
    n, h, d, hp, a, k, m = p
    parts = []
    root = message
    for layer in range(d):
        signature, root = _xmss_sign(n, hp, root, sk_seed, pk_seed, layer, tree, leaf)
        parts.append(signature)
        leaf = tree & ((1 << hp) - 1)
        tree >>= hp
    return b"".join(parts)


def _ht_root(p: _Values, message: bytes, signature: bytes, pk_seed: bytes, tree: int, leaf: int) -> bytes:
    """ht_verify, up to its comparison: the root of the top tree that a
    signature of the hypertree gives for a message."""
    n, h, d, hp, a, k, m = p
    size = (2 * n + 3 + hp) * n
    node = message
    for layer in range(d):
        node = _xmss_root_from_signature(n, hp, leaf, signature[layer * size:(layer + 1) * size], node,
                                         pk_seed, layer, tree)
        leaf = tree & ((1 << hp) - 1)
        tree >>= hp
    return node


# --- FORS ----------------------------------------------------------------------

def _fors_indices(a: int, k: int, digest: bytes) -> list[int]:
    """The k numbers of a bits each that the first bits of a digest give:
    one leaf in each tree of FORS."""
    value = int.from_bytes(digest, "big") >> (8 * len(digest) - k * a)
    mask = (1 << a) - 1
    return [(value >> (a * (k - 1 - tree))) & mask for tree in range(k)]


def _fors_sign(p: _Values, digest: bytes, sk_seed: bytes, pk_seed: bytes,
               tree: int, keypair: int) -> tuple[bytes, bytes]:
    """fors_sign: for each tree of FORS, the secret value of the leaf that
    the digest names, and the siblings on the path from that leaf to the
    root. The FORS public key, made of the k roots, is returned with it:
    the hypertree signs it."""
    n, h, d, hp, a, k, m = p
    pair = _word(keypair)
    secret = pk_seed + _head(0, tree, _FORS_PRF) + pair + _ZERO
    node = pk_seed + _head(0, tree, _FORS_TREE) + pair
    leaf = node + _ZERO
    values, roots = [], []
    for number, index in enumerate(_fors_indices(a, k, digest)):
        first = number << a
        hidden = [_shake(secret + _word(first + position) + sk_seed, n) for position in range(1 << a)]
        level = [_shake(leaf + _word(first + position) + hidden[position], n) for position in range(1 << a)]
        values.append(hidden[index])
        for height in range(1, a + 1):
            values.append(level[(index >> (height - 1)) ^ 1])
            at = node + _word(height)
            start = number << (a - height)
            level = [_shake(at + _word(start + position) + level[2 * position] + level[2 * position + 1], n)
                     for position in range(len(level) // 2)]
        roots.append(level[0])
    public_key = _shake(pk_seed + _head(0, tree, _FORS_ROOTS) + pair + _ZERO + _ZERO + b"".join(roots), n)
    return b"".join(values), public_key


def _fors_public_key_from_signature(p: _Values, signature: bytes, digest: bytes, pk_seed: bytes,
                                    tree: int, keypair: int) -> bytes:
    """fors_pkFromSig: the FORS public key that a signature gives for a
    digest."""
    n, h, d, hp, a, k, m = p
    pair = _word(keypair)
    prefix = pk_seed + _head(0, tree, _FORS_TREE) + pair
    roots = []
    for number, index in enumerate(_fors_indices(a, k, digest)):
        part = signature[number * (a + 1) * n:(number + 1) * (a + 1) * n]
        position = (number << a) + index
        node = _shake(prefix + _ZERO + _word(position) + part[:n], n)
        for height in range(a):
            sibling = part[(height + 1) * n:(height + 2) * n]
            children = node + sibling if position & 1 == 0 else sibling + node
            position >>= 1
            node = _shake(prefix + _word(height + 1) + _word(position) + children, n)
        roots.append(node)
    return _shake(pk_seed + _head(0, tree, _FORS_ROOTS) + pair + _ZERO + _ZERO + b"".join(roots), n)


# --- What is given to the module -------------------------------------------------

def _values(name: object) -> _Values:
    for known, values in _PARAMETERS:
        if isinstance(name, str) and name == known:
            return values
    raise ValueError(f"not a parameter set of this module, which has {SLH_DSA_SHAKE_192S} and {SLH_DSA_SHAKE_192F}")


def _bytes(value: object, what: str) -> None:
    if not isinstance(value, bytes):
        raise TypeError(f"{what} must be bytes")


def _pure(message: bytes, context: bytes) -> bytes:
    """What the internal functions are given for a message and a context,
    in the pure mode: a byte 0, the length of the context on one byte, the
    context, the message."""
    _bytes(message, "a message")
    _bytes(context, "a context")
    if len(context) > 255:
        raise ValueError("a context is at most 255 bytes")
    return b"\x00" + bytes([len(context)]) + context + message


def _message_digest(p: _Values, randomizer: bytes, pk_seed: bytes, pk_root: bytes,
                    message: bytes) -> tuple[bytes, int, int]:
    """H_msg, cut as the standard says: the digest that FORS signs, the
    tree of the bottom layer, and the leaf of that tree."""
    n, h, d, hp, a, k, m = p
    digest = _shake(randomizer + pk_seed + pk_root + message, m)
    first = (k * a + 7) // 8
    second = (h - hp + 7) // 8
    third = (hp + 7) // 8
    tree = int.from_bytes(digest[first:first + second], "big") & ((1 << (h - hp)) - 1)
    leaf = int.from_bytes(digest[first + second:first + second + third], "big") & ((1 << hp) - 1)
    return digest[:first], tree, leaf


# --- The standard: sizes, keys, signature, verification --------------------------

def sizes(name: str) -> tuple[int, int, int]:
    """The bytes of a public key, of a secret key and of a signature of a
    parameter set."""
    n, h, d, hp, a, k, m = _values(name)
    return 2 * n, 4 * n, (1 + k * (1 + a) + h + d * (2 * n + 3)) * n


def keygen(name: str, sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
    """slh_keygen_internal: the secret key, then the public key, of the
    key pair that three values give. Each is 24 bytes, and the caller
    draws them: SK.seed, from which every secret value comes; SK.prf, from
    which the randomizer of a signature comes; PK.seed, which is public.

    The secret key is the three values followed by the root of the top
    tree; the public key is PK.seed and that root."""
    n, h, d, hp, a, k, m = _values(name)
    for value, what in ((sk_seed, "SK.seed"), (sk_prf, "SK.prf"), (pk_seed, "PK.seed")):
        _bytes(value, what)
        if len(value) != n:
            raise ValueError(f"{what} is {n} bytes")
    pk_root = _xmss_levels(n, hp, sk_seed, pk_seed, d - 1, 0)[hp][0]
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def sign_internal(name: str, message: bytes, secret_key: bytes, addrnd: bytes | None) -> bytes:
    """slh_sign_internal: the signature of a message, computed once.

    `addrnd` is 24 random bytes that the caller draws, or None for the
    deterministic variant, where PK.seed takes their place. The signature
    is a randomizer, a FORS signature of the digest of the message, and a
    signature of the FORS public key by the hypertree."""
    p = _values(name)
    n = p[0]
    _bytes(message, "a message")
    _bytes(secret_key, "a secret key")
    if len(secret_key) != 4 * n:
        raise ValueError(f"a secret key is {4 * n} bytes")
    if addrnd is not None:
        _bytes(addrnd, "addrnd")
        if len(addrnd) != n:
            raise ValueError(f"addrnd is {n} bytes, or None")
    sk_seed, sk_prf, pk_seed, pk_root = (secret_key[:n], secret_key[n:2 * n],
                                         secret_key[2 * n:3 * n], secret_key[3 * n:])
    randomizer = _shake(sk_prf + (pk_seed if addrnd is None else addrnd) + message, n)
    digest, tree, leaf = _message_digest(p, randomizer, pk_seed, pk_root, message)
    fors_signature, fors_public_key = _fors_sign(p, digest, sk_seed, pk_seed, tree, leaf)
    return randomizer + fors_signature + _ht_sign(p, fors_public_key, sk_seed, pk_seed, tree, leaf)


def verify_internal(name: str, message: bytes, signature: bytes, public_key: bytes) -> bool:
    """slh_verify_internal: whether a signature is the one of a message
    under a public key. A signature or a public key of another length is
    refused, not an error."""
    p = _values(name)
    n, h, d, hp, a, k, m = p
    _bytes(message, "a message")
    _bytes(signature, "a signature")
    _bytes(public_key, "a public key")
    if len(signature) != sizes(name)[2] or len(public_key) != 2 * n:
        return False
    pk_seed, pk_root = public_key[:n], public_key[n:]
    digest, tree, leaf = _message_digest(p, signature[:n], pk_seed, pk_root, message)
    cut = (1 + k * (1 + a)) * n
    fors_public_key = _fors_public_key_from_signature(p, signature[n:cut], digest, pk_seed, tree, leaf)
    return hmac.compare_digest(_ht_root(p, fors_public_key, signature[cut:], pk_seed, tree, leaf), pk_root)


def sign(name: str, message: bytes, context: bytes, secret_key: bytes, addrnd: bytes | None) -> bytes:
    """slh_sign, the pure mode: the signature of a message under a context
    of at most 255 bytes.

    The signature is computed twice, from the same message, the same key
    and the same `addrnd`. The two results are compared, and the result is
    verified with the public key that the secret key holds. When the two
    differ, or when the result does not verify, SignatureFault is raised
    and no signature is returned."""
    n = _values(name)[0]
    prepared = _pure(message, context)
    first = sign_internal(name, prepared, secret_key, addrnd)
    second = sign_internal(name, prepared, secret_key, addrnd)
    if not hmac.compare_digest(first, second):
        raise SignatureFault("the two computations of the signature differ")
    if not verify_internal(name, prepared, first, secret_key[2 * n:]):
        raise SignatureFault("the signature that was computed does not verify")
    return first


def verify(name: str, message: bytes, context: bytes, signature: bytes, public_key: bytes) -> bool:
    """slh_verify, the pure mode: whether a signature is the one of a
    message under a context and a public key. It answers True or False for
    any strings of bytes, whatever their lengths."""
    _values(name)
    _bytes(message, "a message")
    _bytes(context, "a context")
    if len(context) > 255:
        _bytes(signature, "a signature")
        _bytes(public_key, "a public key")
        return False
    return verify_internal(name, _pure(message, context), signature, public_key)
