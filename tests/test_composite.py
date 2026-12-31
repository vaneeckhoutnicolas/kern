# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""kern.composite against the official vectors, and what it must refuse.

The module implements the signature mechanism of RFC 10073 for one
combination, ML-DSA-65 with ECDSA on P-384, the one rule Kern fixes for
the verification of that ECDSA (docs/hybrid-signatures.md, section 2.6),
and the rule it fixes for Ed25519, which precompile 0x01 verifies
(section 2.5). These tests run it, and the libraries under it, on the
vectors kept whole in tests/vectors: those of the working group that wrote
the RFC, those of NIST for ML-DSA and those of Project Wycheproof for
ML-DSA-65, ECDSA on P-384 with SHA-384, and Ed25519. They compare every
verdict of the ECDSA rule with tests/p384_reference.py, which computes it
with no library. They verify, both halves, the signatures the two
reference programs exchanged. Then they check what no vector says: that
one valid component is never enough, that the twin of a signature is
refused, that the nonce of each signature is drawn afresh and that a
signature a fault changed never leaves the module, and that the module
refuses to load over a library that would give another verdict, another
signature for a known nonce, or the same nonce twice.

The node uses the module.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import inspect
import json
import sys
from collections import Counter
from pathlib import Path

import nacl.bindings as sodium
import pytest
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, mldsa
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

sys.path.insert(0, str(Path(__file__).resolve().parent))

import ed25519_reference as ed
import p384_reference as p
import profile_reference as ref
from kern import composite

VECTORS = Path(__file__).resolve().parent / "vectors"
H = bytes.fromhex
PK, SIG = composite.MLDSA_PUBLIC_KEY_BYTES, composite.MLDSA_SIGNATURE_BYTES
SHORTEST, LONGEST = composite.SIGNATURE_MIN_BYTES, composite.SIGNATURE_MAX_BYTES


def _load(relative: str) -> dict:
    return json.loads((VECTORS / relative).read_text(encoding="utf-8"))


EDGE = _load("kern/ed25519_edge_cases.json")
P384 = _load("kern/p384_edge_cases.json")
SIGNED = _load("kern/composite_signatures.json")
NETWORK = H(SIGNED["network_id"])
OTHER_NETWORK = bytes(range(0xC0, 0xE0))


def _private(seed: int = 7) -> bytes:
    """A composite private key: an ML-DSA seed and the ECPrivateKey of a scalar."""
    return bytes([seed]) * 32 + composite.p384_private_key(p.scalar_from_bytes(bytes([seed]) * 56))


def _key(seed: int = 7) -> composite.CompositePrivateKey:
    return composite.CompositePrivateKey(_private(seed))


def _mldsa_verifies(public_key: bytes, signature: bytes, message: bytes, context: bytes) -> bool:
    try:
        mldsa.MLDSA65PublicKey.from_public_bytes(public_key).verify(signature, message, context)
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _library_verifies(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """What the `cryptography` package answers alone, with no rule before it."""
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), public_key).verify(
            signature, message, ec.ECDSA(hashes.SHA384()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ---------------------------------------------------------------------------
# RFC 10073
# ---------------------------------------------------------------------------

def test_the_parameters_are_those_of_the_combination():
    assert (composite.PREFIX, composite.LABEL) == (ref.PREFIX, ref.LABEL)
    assert composite.PREFIX == b"CompositeAlgorithmSignatures2025"
    assert composite.LABEL == b"COMPSIG-MLDSA65-ECDSA-P384-SHA512"
    assert (composite.PRIVATE_KEY_BYTES, composite.PUBLIC_KEY_BYTES) == (96, 2049)
    assert (SHORTEST, LONGEST) == (3317, 3412) == (ref.SIGNATURE_MIN_BYTES, ref.SIGNATURE_MAX_BYTES)
    assert (composite.MLDSA_PUBLIC_KEY_BYTES, composite.MLDSA_SIGNATURE_BYTES) == (1952, 3309)
    assert (composite.ECDSA_PUBLIC_KEY_BYTES, composite.ECDSA_SIGNATURE_MIN_BYTES,
            composite.ECDSA_SIGNATURE_MAX_BYTES) == (97, 8, 103) == (
        p.PUBLIC_KEY_BYTES, p.SIGNATURE_MIN_BYTES, p.SIGNATURE_MAX_BYTES)
    assert composite.PUBLIC_KEY_BYTES == ref.PUBLIC_KEY_BYTES
    # The longest ECDSA part: r on 49 bytes, s on 48 at most, since a low s is below 2^383.
    assert p.HALF_N.bit_length() == 384 - 1 and 2 + (2 + 49) + (2 + 48) == 103
    for message, context in ((b"", b""), (b"a statement", b"kern.tx\x00" + bytes(32)), (b"x" * 500, bytes(255))):
        assert composite.message_representative(message, context) == ref.message_representative(message, context)


def test_the_vectors_of_rfc_10073_for_this_combination():
    doc = _load("rfc10073/testvectors.json")
    message, context = base64.b64decode(doc["m"]), base64.b64decode(doc["ctx"])
    assert len(doc["tests"]) == 21                      # every combination of the standard; Kern uses one
    (vector,) = [t for t in doc["tests"] if t["tcId"] == "id-MLDSA65-ECDSA-P384-SHA512"]
    public_key, private_key, plain, with_context = (
        base64.b64decode(vector[k]) for k in ("pk", "sk", "s", "sWithContext"))
    # Serialization: the ML-DSA seed, then the ECPrivateKey without its public key; the ML-DSA key,
    # then the point uncompressed; the ML-DSA signature, then the ECDSA signature in DER.
    assert (len(private_key), len(public_key), len(plain), len(with_context)) == (96, 2049, 3411, 3412)
    scalar = p.scalar_from_private_key_der(private_key[32:])
    assert scalar is not None and private_key[32:] == composite.p384_private_key(scalar)
    assert public_key[PK] == 0x04 and public_key[PK:] == p.public_key(scalar)
    assert composite.public_key_from_private(private_key) == public_key
    assert context and composite.verify(public_key, message, plain)
    # The signature made with a context has a high s: the RFC accepts it, Kern does not (section 2.6).
    representative = composite.message_representative(message, context)
    assert _mldsa_verifies(public_key[:PK], with_context[:SIG], representative, composite.LABEL)
    assert p.verify_as_the_rfc(public_key[PK:], representative, with_context[SIG:])
    assert _library_verifies(public_key[PK:], representative, with_context[SIG:])
    assert not p.verify(public_key[PK:], representative, with_context[SIG:])
    assert not composite.verify(public_key, message, with_context, context)
    # Its twin, which anyone can write without the key, has the low s: Kern accepts it.
    twin = with_context[:SIG] + p.twin(with_context[SIG:])
    assert len(twin) == 3411 and composite.verify(public_key, message, twin, context)
    # A signature holds for one context and one message.
    assert not composite.verify(public_key, message, plain, context)
    assert not composite.verify(public_key, message, twin)
    assert not composite.verify(public_key, message + b".", plain)
    # What both components sign (RFC 10073, section 2.2).
    assert representative == (
        b"CompositeAlgorithmSignatures2025" + b"COMPSIG-MLDSA65-ECDSA-P384-SHA512"
        + bytes([len(context)]) + context + hashlib.sha512(message).digest())
    # Our own signatures verify, in their context only. The vectors were signed with nonces
    # drawn at random, and so does the module: its ECDSA part is another one, with the low s.
    key = composite.CompositePrivateKey(private_key)
    ours = key.sign(message, context)
    assert SHORTEST <= len(ours) <= LONGEST and ours[SIG:] != twin[SIG:]
    assert p.decode_signature(ours[SIG:]) is not None
    assert composite.verify(public_key, message, ours, context)
    assert not composite.verify(public_key, message, ours)
    assert composite.verify(public_key, message, composite.sign(private_key, message))


# ---------------------------------------------------------------------------
# NIST (ACVP) and Wycheproof: ML-DSA-65
# ---------------------------------------------------------------------------

def test_nist_key_generation_vectors_for_mldsa65():
    doc = _load("nist-acvp/ML-DSA-keyGen-FIPS204.json")
    (group,) = [g for g in doc["testGroups"] if g["parameterSet"] == "ML-DSA-65"]
    assert len(group["tests"]) == 25
    for t in group["tests"]:
        key = mldsa.MLDSA65PrivateKey.from_seed_bytes(H(t["seed"]))
        assert key.public_key().public_bytes_raw() == H(t["pk"]), t["tcId"]


def test_nist_signature_verification_vectors_for_mldsa65():
    doc = _load("nist-acvp/ML-DSA-sigVer-FIPS204.json")
    (group,) = [g for g in doc["testGroups"]
                if g["parameterSet"] == "ML-DSA-65" and g["signatureInterface"] == "external"
                and g["preHash"] == "pure"]
    verdicts, reasons = Counter(), Counter()
    for t in group["tests"]:
        got = _mldsa_verifies(H(t["pk"]), H(t["signature"]), H(t["message"]), H(t["context"]))
        assert got == t["testPassed"], t["tcId"]
        verdicts[got] += 1
        if not t["testPassed"]:
            reasons[t["reason"]] += 1
    assert verdicts == {True: 3, False: 12}
    assert set(reasons) == {"modified signature - z", "modified signature - hint",
                            "modified signature - commitment", "modified message"}


def test_wycheproof_verification_vectors_for_mldsa65():
    doc = _load("wycheproof/mldsa_65_verify_test.json")
    verdicts, flags = Counter(), Counter()
    for group in doc["testGroups"]:
        for t in group["tests"]:
            got = _mldsa_verifies(H(group["publicKey"]), H(t["sig"]), H(t["msg"]), H(t.get("ctx", "")))
            assert got == (t["result"] == "valid"), (t["tcId"], t["flags"])
            verdicts[t["result"]] += 1
            flags.update(t["flags"])
    assert verdicts == {"valid": 79, "invalid": 131} and doc["numberOfTests"] == 210
    # The malformed encodings that a verifier must refuse are in there.
    for flag in ("InvalidHintsEncoding", "InfinityNormViolation", "IncorrectSignatureLength",
                 "IncorrectPublicKeyLength", "InvalidContext", "ZeroPublicKey"):
        assert flags[flag], flag


def test_wycheproof_seeds_give_the_published_keys_and_signatures_for_mldsa65():
    doc = _load("wycheproof/mldsa_65_sign_seed_test.json")
    keys = refused_seeds = verified = refused_contexts = without_message = 0
    for group in doc["testGroups"]:
        try:
            key = mldsa.MLDSA65PrivateKey.from_seed_bytes(H(group["privateSeed"]))
        except (ValueError, TypeError):
            refused_seeds += 1
            assert all(t["result"] == "invalid" for t in group["tests"])
            continue
        assert key.public_key().public_bytes_raw() == H(group["publicKey"])
        keys += 1
        for t in group["tests"]:
            if "msg" not in t:                      # vectors given as a precomputed digest only
                without_message += 1
                continue
            message, context = H(t["msg"]), H(t.get("ctx", ""))
            if t["result"] == "invalid":
                with pytest.raises((ValueError, TypeError)):
                    key.sign(message, context)
                refused_contexts += 1
                continue
            assert _mldsa_verifies(H(group["publicKey"]), H(t["sig"]), message, context), t["tcId"]
            verified += 1
    assert (keys, refused_seeds, verified, refused_contexts, without_message) == (39, 3, 84, 1, 17)


# ---------------------------------------------------------------------------
# Ed25519: one verdict
# ---------------------------------------------------------------------------

def test_the_ed25519_rule_on_the_cases_where_implementations_disagree():
    cases = EDGE["cases"]
    for c in cases:
        got = composite.ed25519_verify(H(c["public_key"]), H(c["message"]), H(c["signature"]))
        assert got == c["valid"], c["name"]
    assert len(cases) == 31
    assert sum(c["valid"] for c in cases) == 1 and sum(c["lenient"] for c in cases) == 17


def test_the_ed25519_rule_on_the_wycheproof_vectors():
    doc = _load("wycheproof/ed25519_test.json")
    verdicts, left_open = Counter(), Counter()
    for group in doc["testGroups"]:
        public_key = H(group["publicKey"]["pk"])
        for t in group["tests"]:
            got = composite.ed25519_verify(public_key, H(t["msg"]), H(t["sig"]))
            verdicts[(t["result"], got)] += 1
            if t["result"] == "acceptable":
                left_open.update(t["flags"])
    # What the vectors call valid is accepted, what they call invalid is refused, and
    # the cases they leave to the implementation are all refused: a public key of small
    # or mixed order is not a key (section 2.5).
    assert verdicts == {("valid", True): 117, ("invalid", False): 64, ("acceptable", False): 29}
    assert left_open == {"SmallOrderPublicKey": 8, "MixedOrderPublicKey": 21}


def test_the_checks_on_r_and_s_are_made_by_the_module_whatever_the_library_refuses(monkeypatch):
    """What a library answers is a test of conformance, never the
    specification. libsodium refuses by itself an R of small order and an
    S that is not reduced; the rule must not rest on that. Here the
    library is replaced by a verifier that only checks the equation
    [S]B = R + [k]A, on points decoded leniently and with S as it comes:
    the verdicts on the 31 cases do not change."""
    def equation_only(self, smessage, signature=None, *args, **kwargs):
        public_key = bytes(self)
        a, r = ed.decode_leniently(public_key), ed.decode_leniently(signature[:32])
        s, k = int.from_bytes(signature[32:], "little"), ed.challenge(signature[:32], public_key, smessage)
        if a is None or r is None or ed.mul(s, ed.B) != ed.add(r, ed.mul(k, a)):
            raise BadSignatureError("the equation does not hold")
        return smessage

    monkeypatch.setattr(VerifyKey, "verify", equation_only)
    # Such a verifier accepts an S that is not reduced, the identity as R, and an
    # encoding of R that is not canonical: rules 4 and 3 are what refuses them.
    for name in ("S plus the group order", "honest key, R is the identity",
                 "honest key, R is the identity written as p + 1"):
        c = _case(name)
        assert VerifyKey(H(c["public_key"])).verify(H(c["message"]), H(c["signature"])) == H(c["message"]), name
    for c in EDGE["cases"]:
        got = composite.ed25519_verify(H(c["public_key"]), H(c["message"]), H(c["signature"]))
        assert got == c["valid"], c["name"]


def test_public_keys_under_rule_2_alone():
    """The check made when a key is recorded, on the keys added to the
    vectors for it: an ordinary key, and that key plus each point of small
    order. The verdict in the file, the arithmetic and the module agree."""
    keys = EDGE["public_keys"]
    assert [{k: c[k] for k in ("name", "public_key", "comment")} for c in keys] == ed.build_key_cases()
    assert [c["valid"] for c in keys] == [True] + [False] * 7
    for c in keys:
        public_key = H(c["public_key"])
        assert ed.is_a_key(public_key) == c["valid"], c["name"]
        assert composite.ed25519_public_key_is_valid(public_key) == c["valid"], c["name"]
    # Each refused key is on the curve, in canonical encoding, and is the ordinary key
    # plus a point of order 2, 4, 4, 8, 8, 8, 8.
    ordinary = ed.decode_strictly(H(keys[0]["public_key"]))
    assert ordinary is not None
    small_parts = []
    for c in keys[1:]:
        point = ed.decode_strictly(H(c["public_key"]))
        assert point is not None, c["name"]
        small_parts.append(ed.order(ed.add(point, ed.neg(ordinary))))
    assert small_parts == [2, 4, 4, 8, 8, 8, 8]
    # The 31 cases have keys of mixed order with a point of order 8 only: the keys with a
    # point of order 2 or 4 are what this list adds.
    in_the_cases = {c["public_key"] for c in EDGE["cases"]}
    assert [c["public_key"] in in_the_cases for c in keys] == [True, False, False, False, True, False, False, False]


def test_an_ed25519_public_key_is_a_point_of_prime_order():
    """What libsodium answers on a public key is what the arithmetic says:
    on the keys of the 31 cases, and on the keys of the Wycheproof vectors
    whose verdict is left to the implementation."""
    ours = {H(c["public_key"]) for c in EDGE["cases"]}
    groups = _load("wycheproof/ed25519_test.json")["testGroups"]
    left_open = {H(g["publicKey"]["pk"]) for g in groups if any(t["result"] == "acceptable" for t in g["tests"])}
    signing = {H(g["publicKey"]["pk"]) for g in groups if any(t["result"] == "valid" for t in g["tests"])}
    assert (len(ours), len(left_open), len(signing)) == (19, 29, 55)
    assert len({g["publicKey"]["pk"] for g in groups}) == 85
    by_arithmetic = {public_key: ed.is_a_key(public_key) for public_key in sorted(ours | left_open)}
    for public_key, expected in by_arithmetic.items():
        assert composite.ed25519_public_key_is_valid(public_key) == expected, public_key.hex()
    # One key among them is a key: the ordinary one of the 31 cases. None of those the
    # vectors leave open is.
    assert [k for k, is_a_key in by_arithmetic.items() if is_a_key] == [H(EDGE["public_keys"][0]["public_key"])]
    assert not any(by_arithmetic[k] for k in left_open)
    # A key that has a valid signature in the vectors is a key.
    assert not signing & left_open
    assert all(composite.ed25519_public_key_is_valid(k) for k in signing)
    honest = bytes(SigningKey(bytes(range(32))).verify_key)
    assert composite.ed25519_public_key_is_valid(honest)
    for bad in (b"", honest[:31], honest + b"\x00", "text", None, 5, bytearray(honest)):
        assert not composite.ed25519_public_key_is_valid(bad)          # type: ignore[arg-type]




# ---------------------------------------------------------------------------
# ECDSA on P-384: one verdict
# ---------------------------------------------------------------------------

def _p384_case(name: str) -> dict:
    (case,) = [c for c in P384["cases"] if c["name"] == name]
    return case


HIGH_S_TWINS = ["the twin of the honest signature, high s",
                "s is (n + 1) / 2, the lowest high s: the twin of the case above"]


def test_the_p384_cases_are_those_the_reference_builds():
    assert P384 == p.build_edge_cases()
    cases = P384["cases"]
    assert len(cases) == 31 == len({c["name"] for c in cases})
    assert [c["name"] for c in cases if c["valid"]] == [
        "honest signature, low s", "r with its top bit set, written on 49 bytes", "s is (n - 1) / 2, the highest low s"]
    # The RFC accepts two more: the two of a high s. The rule refuses nothing else that the RFC accepts.
    assert [c["name"] for c in cases if c["rfc"] and not c["valid"]] == HIGH_S_TWINS
    assert not any(c["valid"] and not c["rfc"] for c in cases)
    # Rules 1 to 4 let three more through, which the equation refuses: the library is asked about six cases.
    assert [c["name"] for c in cases if c["rules_1_to_4"] and not c["valid"]] == [
        "honest signature, another message", "r and s swapped", "the public key with y replaced by p - y"]
    assert all(c["rules_1_to_4"] for c in cases if c["valid"])
    # The longest and the shortest ECDSA parts of the cases that are valid.
    assert sorted(len(H(c["signature"])) for c in cases if c["valid"]) == [102, 102, 103]


def test_the_p384_rule_on_the_cases_where_implementations_disagree():
    for c in P384["cases"]:
        key, message, signature = H(c["public_key"]), H(c["message"]), H(c["signature"])
        assert composite.p384_verify(key, message, signature) == c["valid"] == p.verify(key, message, signature), \
            c["name"]
        assert p.verify_as_the_rfc(key, message, signature) == c["rfc"], c["name"]
        # Rules 1 to 4 alone, before any equation: the module reads the numbers the reference reads,
        # and refuses what it refuses. An r of 0 or of n never meets the equation; it is refused before.
        assert composite.p384_signature_values(signature) == p.decode_signature(signature), c["name"]
        assert (composite.p384_public_key_is_valid(key) and composite.p384_signature_values(signature) is not None) \
            == c["rules_1_to_4"], c["name"]
    # The library alone: the verdict of the RFC, and a compressed key it decodes as well.
    alone = [c["name"] for c in P384["cases"]
             if _library_verifies(H(c["public_key"]), H(c["message"]), H(c["signature"]))]
    assert alone == ["honest signature, low s", HIGH_S_TWINS[0], "r with its top bit set, written on 49 bytes",
                     "s is (n - 1) / 2, the highest low s", HIGH_S_TWINS[1], "the public key compressed"]


def test_the_p384_rule_on_the_wycheproof_vectors():
    """Two classes of verdicts. The vectors give that of the RFC and of
    FIPS 186-5, which the reference without the bound on s and the library
    both give. The rule of Kern refuses, besides, every valid signature
    whose s is high, and accepts its twin."""
    doc = _load("wycheproof/ecdsa_secp384r1_sha384_test.json")
    assert (doc["algorithm"], doc["numberOfTests"], len(doc["testGroups"])) == ("ECDSA", 504, 105)
    verdicts, flags = Counter(), Counter()
    for group in doc["testGroups"]:
        assert (group["type"], group["sha"], group["publicKey"]["curve"]) == ("EcdsaVerify", "SHA-384", "secp384r1")
        key = H(group["publicKey"]["uncompressed"])
        assert composite.p384_public_key_is_valid(key)
        for t in group["tests"]:
            message, signature = H(t["msg"]), H(t["sig"])
            expected = t["result"] == "valid"
            assert p.verify_as_the_rfc(key, message, signature) == expected == _library_verifies(
                key, message, signature), t["tcId"]
            ours = composite.p384_verify(key, message, signature)
            assert ours == p.verify(key, message, signature), t["tcId"]
            assert composite.p384_signature_values(signature) == p.decode_signature(signature), t["tcId"]
            verdicts[(t["result"], ours)] += 1
            if expected and not ours:
                # Refused for its high s alone: its twin is accepted.
                assert p.decode_signature_as_the_rfc(signature)[1] > p.HALF_N, t["tcId"]
                assert composite.p384_verify(key, message, p.twin(signature)), t["tcId"]
            if not expected:
                flags.update(t["flags"])
    assert verdicts == {("valid", True): 105, ("valid", False): 89, ("invalid", False): 310}
    # The malformed encodings the rule must refuse are in there.
    for flag in ("BerEncodedSignature", "InvalidEncoding", "ModifiedInteger", "RangeCheck", "ModifiedSignature"):
        assert flags[flag], flag


def _lenient_point(key: bytes):
    """A key as a lenient library could read it: compressed, hybrid or
    uncompressed, its coordinates reduced modulo p, on the curve or not."""
    if len(key) == 1 + p.SIZE and key[0] in (2, 3):
        x = int.from_bytes(key[1:], "big") % p.P
        y = pow((x ** 3 - 3 * x + p.B) % p.P, (p.P + 1) // 4, p.P)
        return x, (y if y & 1 == key[0] & 1 else p.P - y)
    if len(key) == p.PUBLIC_KEY_BYTES and key[0] in (4, 6, 7):
        return int.from_bytes(key[1:1 + p.SIZE], "big") % p.P, int.from_bytes(key[1 + p.SIZE:], "big") % p.P
    return None


def _lenient_values(signature: bytes):
    """r and s as a lenient library could read them: 96 raw bytes, or a
    SEQUENCE of two integers with any tag, the length of the sequence in
    any form and not looked at, each integer read as an unsigned number,
    bytes after s ignored; then reduced modulo n."""
    if len(signature) == 2 * p.SIZE:
        values = [int.from_bytes(signature[:p.SIZE], "big"), int.from_bytes(signature[p.SIZE:], "big")]
    else:
        if len(signature) < 2 or signature[0] != 0x30:
            return None
        at = 2 + (signature[1] & 0x7F if signature[1] & 0x80 else 0)
        values = []
        for _ in range(2):
            if at + 2 > len(signature):
                return None
            length = signature[at + 1]
            values.append(int.from_bytes(signature[at + 2:at + 2 + length], "big"))
            at += 2 + length
    r, s = (value % p.N for value in values)
    return (r, s) if r and s else None


class _Lenient:
    """A library that only checks the equation of FIPS 186-5."""

    def __init__(self, key: bytes) -> None:
        self.key = key

    def verify(self, signature: bytes, message: bytes, algorithm) -> None:
        point, values = _lenient_point(self.key), _lenient_values(signature)
        if point is None or values is None or not p.equation_holds(point, message, *values):
            raise InvalidSignature


def test_the_checks_of_the_p384_rule_are_made_by_the_module_whatever_the_library_refuses(monkeypatch):
    """What a library answers is a test of conformance, never the
    specification. Here the library is replaced by a verifier that only
    checks the equation, on a key and on numbers read leniently: the
    verdicts on the 31 cases do not change."""
    accepted_by_it = [c["name"] for c in P384["cases"]
                      if _lenient_point(H(c["public_key"])) is not None
                      and _lenient_values(H(c["signature"])) is not None
                      and p.equation_holds(_lenient_point(H(c["public_key"])), H(c["message"]),
                                           *_lenient_values(H(c["signature"])))]
    # Such a verifier accepts a high s, BER, raw numbers, r plus n, a compressed or a hybrid key:
    # rules 1 to 4 are what refuses them.
    assert accepted_by_it == [
        "honest signature, low s", HIGH_S_TWINS[0], "r with its top bit set, written on 49 bytes",
        "the same r without its zero byte: a negative number", "s is (n - 1) / 2, the highest low s", HIGH_S_TWINS[1],
        "r with a zero byte it does not need", "the length of the sequence in the long form", "one byte after s",
        "the length of the sequence one too short", "r is r + n",
        "r and s as two raw numbers of 48 bytes, without DER", "an INTEGER tag other than 0x02 for s",
        "the public key compressed", "the public key in the hybrid form of X9.62"]
    monkeypatch.setattr(ec.EllipticCurvePublicKey, "from_encoded_point",
                        classmethod(lambda cls, curve, data: _Lenient(data)))
    for c in P384["cases"]:
        assert composite.p384_verify(H(c["public_key"]), H(c["message"]), H(c["signature"])) == c["valid"], c["name"]


def test_rules_1_to_4_refuse_alone_what_they_refuse_even_over_a_library_that_accepts_everything(monkeypatch):
    """The worst library: one that answers yes whatever it is asked, as a
    verifier that takes r and s both 0 for a signature of any message did
    (CVE-2022-21449). Over it, the module accepts what rules 1 to 4 let
    through and nothing else: no refusal of the rule rests on the library."""
    psychic = bytes.fromhex("3006020100020100")
    assert _p384_case("r and s both 0")["signature"] == psychic.hex()

    class _Yes:
        def __init__(self, key: bytes) -> None:
            self.key = key

        def verify(self, signature: bytes, message: bytes, algorithm) -> None:
            return None

    monkeypatch.setattr(ec.EllipticCurvePublicKey, "from_encoded_point",
                        classmethod(lambda cls, curve, data: _Yes(data)))
    for c in P384["cases"]:
        assert composite.p384_verify(H(c["public_key"]), H(c["message"]), H(c["signature"])) == c["rules_1_to_4"], \
            c["name"]
    honest = H(_p384_case("honest signature, low s")["public_key"])
    for message in (b"", b"any message", bytes(1000)):
        assert not composite.p384_verify(honest, message, psychic)
    doc = _load("wycheproof/ecdsa_secp384r1_sha384_test.json")
    for group in doc["testGroups"]:
        key = H(group["publicKey"]["uncompressed"])
        for t in group["tests"]:
            assert composite.p384_verify(key, H(t["msg"]), H(t["sig"])) == (
                p.decode_signature(H(t["sig"])) is not None), t["tcId"]


def test_a_p384_public_key_is_an_uncompressed_point_of_the_curve():
    """The check made when a key is recorded (section 4.5, rule 4), on the
    keys of the cases: the arithmetic and the module agree, and they take
    the uncompressed form alone."""
    keys = sorted({H(c["public_key"]) for c in P384["cases"]})
    verdicts = {key: composite.p384_public_key_is_valid(key) for key in keys}
    assert verdicts == {key: p.decode_public_key(key) is not None for key in keys}
    # Three keys: the honest one, the one of s at the bound, and the honest point negated, which is
    # a point of the curve. Nine are not: the honest point compressed and in the hybrid form, a
    # coordinate equal to p, a point off the curve, the point at infinity, a key one byte short, and
    # two points of the curve written with a coordinate that is not below p, which the comparison
    # with p refuses and nothing else.
    assert sum(verdicts.values()) == 3 and len(keys) == 12
    for name in ("a point of the curve whose x, 0, is written as p",
                 "a point of the curve whose y, 1, is written as p + 1"):
        written = H(_p384_case(name)["public_key"])
        x, y = int.from_bytes(written[1:49], "big") % p.P, int.from_bytes(written[49:], "big") % p.P
        assert p.on_curve(x, y) and not composite.p384_public_key_is_valid(written), name
    honest = H(_p384_case("honest signature, low s")["public_key"])
    for bad in (b"", honest[:-1], honest + b"\x00", "text", None, 5, bytearray(honest), b"\x04" + bytes(96)):
        assert not composite.p384_public_key_is_valid(bad)                  # type: ignore[arg-type]


def test_the_nonce_of_each_signature_is_drawn_afresh_and_the_s_is_low():
    """The module signs with the nonce the library draws, which OpenSSL
    computes from the private key, the digest and fresh random bytes, then
    writes the low s. Forty signatures of one message: forty nonces, as
    many values of r, and every s low."""
    key = composite.CompositePrivateKey(_private(11))
    message, context = b"a statement", b"kern.tx\x00" + bytes(32)
    representative = composite.message_representative(message, context)
    values = [p.decode_signature(key.sign(message, context)[SIG:]) for _ in range(40)]
    assert None not in values
    assert len({r for r, _ in values}) == 40 and all(s <= p.HALF_N for _, s in values)


def test_with_the_nonce_of_rfc_6979_the_module_writes_what_the_reference_writes():
    """The known answer asked at import: with the nonce of RFC 6979, the
    module writes, byte for byte, the ECDSA part the reference computes
    with no library. It checks the arithmetic of signing, and that the
    module writes n - s when the library gives the high s."""
    private_key = _private(11)
    scalar = p.scalar_from_private_key_der(private_key[32:])
    key = composite.CompositePrivateKey(private_key)
    context = b"kern.tx\x00" + bytes(32)
    lengths, high = Counter(), 0
    for i in range(40):
        representative = composite.message_representative(b"statement %d" % i, context)
        written = composite._p384_sign(key._ecdsa, representative, deterministic=True)
        assert written == p.sign(scalar, representative), i
        assert composite.p384_verify(key.public_key[PK:], representative, written), i
        high += p.sign_as_the_rfc(scalar, representative)[1] > p.HALF_N          # n - s was written
        lengths[len(written)] += 1
    # Fifteen times the library gave the high s, and the module wrote n - s. r takes 49 bytes when its
    # top bit is set, about one time in two, and r or s takes one byte less about one time in 128.
    assert high == 15 and dict(lengths) == {101: 1, 102: 15, 103: 24}


def test_the_scalar_of_a_private_key_is_between_1_and_n_minus_1_before_any_library_reads_it():
    """The module reads the scalar of an ECPrivateKey itself and refuses 0,
    n and everything above, whatever the library would say of them."""
    head, tail = composite._EC_PRIVATE_KEY_HEAD, composite._EC_PRIVATE_KEY_TAIL
    for scalar in (0, p.N, p.N + 1, 2**384 - 1):
        with pytest.raises(ValueError, match="between 1 and n - 1"):
            composite._p384_scalar(head + scalar.to_bytes(48, "big") + tail)
        if scalar < 2**384 - 1:
            with pytest.raises(ValueError, match="between 1 and n - 1"):
                composite.p384_private_key(scalar)
    for scalar in (1, p.N - 1):
        assert composite._p384_scalar(head + scalar.to_bytes(48, "big") + tail) == scalar
        assert composite._p384_scalar(composite.p384_private_key(scalar)) == scalar


def test_the_signature_rfc_6979_publishes_for_p384_is_the_one_computed_here():
    """RFC 6979, appendix A.2.6: the key of that appendix, the message
    "sample" and SHA-384 give one r and one s, printed there. The reference
    computes them with no library, and the module, asked for the nonce of
    the RFC, writes the same r with the low s. The arithmetic of signing is
    tied to a published text, and not only to the agreement of the programs
    of this repository."""
    from cryptography.hazmat.primitives.asymmetric import ec

    scalar = int("6B9D3DAD2E1B8C1C05B19875B6659F4DE23C3B667BF297BA9AA47740787137D8"
                 "96D5724E4C70A825F872C9EA60D2EDF5", 16)
    x = "EC3A4E415B4E19A4568618029F427FA5DA9A8BC4AE92E02E06AAE5286B300C64DEF8F0EA9055866064A254515480BC13"
    y = "8015D9B72D7D57244EA8EF9AC0C621896708A59367F9DFB9F54CA84B3F1C9DB1288B231C3AE0D4FE7344FD2533264720"
    r = int("94EDBB92A5ECB8AAD4736E56C691916B3F88140666CE9FA73D64C4EA95AD133C"
            "81A648152E44ACF96E36DD1E80FABE46", 16)
    s = int("99EF4AEB15F178CEA1FE40DB2603138F130E740A19624526203B6351D0A3A94F"
            "A329C145786E679E7B82C71A38628AC8", 16)
    assert p.public_key(scalar) == b"\x04" + bytes.fromhex(x) + bytes.fromhex(y)
    assert p.sign_as_the_rfc(scalar, b"sample") == (r, s)
    # The s of the RFC is the high one: Kern writes n - s, and refuses the signature as printed.
    assert s > p.HALF_N
    written = composite._p384_sign(ec.derive_private_key(scalar, ec.SECP384R1()), b"sample", deterministic=True)
    assert written == p.encode_signature(r, p.N - s) == p.sign(scalar, b"sample")
    key = p.public_key(scalar)
    assert composite.p384_verify(key, b"sample", written)
    assert not composite.p384_verify(key, b"sample", p.encode_signature(r, s))
    assert p.verify_as_the_rfc(key, b"sample", p.encode_signature(r, s))


# ---------------------------------------------------------------------------
# The library under the rule answers as expected, or the module does not load
# ---------------------------------------------------------------------------

def _case(name: str) -> dict:
    (case,) = [c for c in EDGE["cases"] if c["name"] == name]
    return case


def _a_fresh_copy_of_the_module():
    """Execute the source of kern.composite again, under another name: what
    happens when a node starts, without touching the module the other tests
    use."""
    spec = importlib.util.spec_from_file_location("kern_composite_probe", composite.__file__)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_known_answers_asked_at_import_are_those_of_the_vectors():
    honest, mixed = _case("honest"), _case("honest key, R of mixed order")
    keys = EDGE["public_keys"]
    assert composite._KNOWN_KEY == H(keys[0]["public_key"]) == H(honest["public_key"]) == H(mixed["public_key"])
    assert keys[0]["valid"]
    # A key plus a point of order 2, of order 4 and of order 8, then the identity.
    refused = {c["name"]: H(c["public_key"]) for c in keys if not c["valid"]}
    assert composite._KNOWN_NOT_KEYS == (
        refused["ordinary key plus a point of order 2"], refused["ordinary key plus a point of order 4, point 1"],
        refused["ordinary key plus a point of order 8, point 1"], ed.encode(ed.IDENTITY))
    assert not any(ed.is_a_key(point) for point in composite._KNOWN_NOT_KEYS)
    assert composite._KNOWN_SIGNATURE == (H(honest["message"]), H(honest["signature"])) and honest["valid"]
    assert composite._KNOWN_COFACTORED_ONLY == (H(mixed["message"]), H(mixed["signature"])) and not mixed["valid"]
    # The second signature holds after multiplication by the cofactor, and not before.
    message, signature = composite._KNOWN_COFACTORED_ONLY
    a, r = ed.decode_strictly(composite._KNOWN_KEY), ed.decode_strictly(signature[:32])
    assert a is not None and r is not None
    s, k = int.from_bytes(signature[32:], "little"), ed.challenge(signature[:32], composite._KNOWN_KEY, message)
    exact_left, exact_right = ed.mul(s, ed.B), ed.add(r, ed.mul(k, a))
    assert exact_left != exact_right and ed.mul(8, exact_left) == ed.mul(8, exact_right)
    # The constants of the rule.
    assert (composite._P, composite._L, composite._IDENTITY) == (ed.P, ed.L, ed.encode(ed.IDENTITY))


def test_the_installed_libsodium_gives_the_expected_answers():
    assert composite.libsodium_shortcomings() == []
    assert _a_fresh_copy_of_the_module().verify is not composite.verify       # it loads


def test_the_module_does_not_load_over_a_libsodium_that_takes_a_point_of_mixed_order_for_a_key(monkeypatch):
    """libsodium before the correction published as CVE-2025-69277, which
    PyNaCl ships from version 1.6.2: a point of prime order plus the point
    of order 2 passed for a point of the subgroup. A node over it would
    record keys, and accept signatures, that the other clients refuse."""
    plus_order_2 = composite._KNOWN_NOT_KEYS[0]
    real = sodium.crypto_core_ed25519_is_valid_point
    monkeypatch.setattr(sodium, "crypto_core_ed25519_is_valid_point",
                        lambda point: True if point == plus_order_2 else real(point))
    assert composite.ed25519_public_key_is_valid(plus_order_2)                # what such a library answers
    (found,) = composite.libsodium_shortcomings()
    assert "outside the subgroup of prime order" in found and "CVE-2025-69277" in found
    with pytest.raises(ImportError, match="PyNaCl 1.6.2 or later"):
        _a_fresh_copy_of_the_module()


def test_the_module_does_not_load_over_a_libsodium_that_verifies_with_the_cofactor(monkeypatch):
    """RFC 8032 allows a verifier to check the equation after multiplication
    by the cofactor. Such a library accepts signatures that rule 5 refuses."""
    message, signature = composite._KNOWN_COFACTORED_ONLY
    real = VerifyKey.verify

    def with_the_cofactor(self, smessage, signature_=None, *args, **kwargs):
        if (bytes(self), smessage, signature_) == (composite._KNOWN_KEY, message, signature):
            return smessage
        return real(self, smessage, signature_, *args, **kwargs)

    assert not composite.ed25519_verify(composite._KNOWN_KEY, message, signature)
    monkeypatch.setattr(VerifyKey, "verify", with_the_cofactor)
    assert composite.ed25519_verify(composite._KNOWN_KEY, message, signature)  # what such a library answers
    (found,) = composite.libsodium_shortcomings()
    assert "after multiplication by the cofactor" in found
    with pytest.raises(ImportError, match="does not give the answers"):
        _a_fresh_copy_of_the_module()


def test_the_module_does_not_load_over_a_libsodium_without_the_point_operations(monkeypatch):
    monkeypatch.setattr(sodium, "has_crypto_core_ed25519", False)
    (found,) = composite.libsodium_shortcomings()
    assert "minimal build" in found
    with pytest.raises(ImportError, match="minimal build"):
        _a_fresh_copy_of_the_module()


def test_the_known_p384_answers_asked_at_import_are_those_of_the_cases():
    honest = _p384_case("honest signature, low s")
    assert composite._KNOWN_P384_KEY == H(honest["public_key"]) == p.public_key(composite._KNOWN_P384_SCALAR)
    assert composite._KNOWN_P384_SCALAR == p._scalar_of(b"honest key")
    assert (composite._KNOWN_P384_MESSAGE, composite._KNOWN_P384_SIGNATURE) == (
        H(honest["message"]), H(honest["signature"]))
    assert composite._KNOWN_P384_SIGNATURE == p.sign(composite._KNOWN_P384_SCALAR, composite._KNOWN_P384_MESSAGE)
    # The constants of the rule, and the ECPrivateKey the module writes and reads.
    assert (composite._P384_P, composite._P384_B, composite._P384_N, composite._P384_HALF_N) == (
        p.P, p.B, p.N, p.HALF_N)
    assert composite.P384_ORDER == p.N
    assert (composite._EC_PRIVATE_KEY_HEAD, composite._EC_PRIVATE_KEY_TAIL) == (
        p._EC_PRIVATE_KEY_HEAD, p._EC_PRIVATE_KEY_TAIL)
    for scalar in (1, 2, composite._KNOWN_P384_SCALAR, p.N - 1):
        assert composite.p384_private_key(scalar) == p.private_key_der(scalar)
        assert composite._p384_scalar(p.private_key_der(scalar)) == scalar


def test_the_installed_cryptography_gives_the_expected_p384_answers():
    assert composite.ecdsa_shortcomings() == []


def test_the_module_does_not_load_over_a_library_that_signs_with_another_nonce(monkeypatch):
    """A library that ignored the request for RFC 6979 and drew its nonce
    would sign validly, and its signing could not be checked against a
    known answer."""
    real = ec.ECDSA
    monkeypatch.setattr(ec, "ECDSA", lambda algorithm, deterministic_signing=False: real(algorithm))
    monkeypatch.setattr(composite, "_P384_DETERMINISTIC", ec.ECDSA(hashes.SHA384(), deterministic_signing=True))
    assert composite.ecdsa_shortcomings() == ["its deterministic signature is not the one of RFC 6979"]
    with pytest.raises(ImportError, match="not the one of RFC 6979"):
        _a_fresh_copy_of_the_module()


def test_the_module_does_not_load_over_a_library_that_cannot_sign_deterministically(monkeypatch):
    """OpenSSL signs with the nonce of RFC 6979 from version 3.2."""
    real = ec.ECDSA

    def before_3_2(algorithm, deterministic_signing=False):
        if deterministic_signing:
            raise UnsupportedAlgorithm("ECDSA with deterministic signature (RFC 6979) is not supported")
        return real(algorithm)

    monkeypatch.setattr(ec, "ECDSA", before_3_2)
    with pytest.raises(ImportError, match="cannot sign deterministically"):
        _a_fresh_copy_of_the_module()
    # The pages that set up an environment say the version the module needs: ML-DSA is in OpenSSL from version 3.5.
    for page in ("setup-developer.md", "setup-auditor.md", "running-a-node.md", "setup-validator.md"):
        text = (Path(__file__).resolve().parent.parent / "docs" / page).read_text(encoding="utf-8")
        assert "OpenSSL 3.5 or later" in text, page


def test_the_module_does_not_load_over_a_library_whose_nonce_does_not_change(monkeypatch):
    """The nonce the module asks for is drawn afresh at each signature: a
    library, or a source of randomness, that gave the same nonce twice
    would bring back what a fault on a fixed nonce gives away."""
    real = ec.ECDSA
    monkeypatch.setattr(ec, "ECDSA", lambda algorithm, deterministic_signing=False: real(
        algorithm, deterministic_signing=True))
    assert composite.ecdsa_shortcomings() == [
        "it signs one message twice with the same nonce: the randomness is not there"]
    with pytest.raises(ImportError, match="the same nonce"):
        _a_fresh_copy_of_the_module()


@pytest.mark.parametrize("answer, found", [
    (True, ["it accepts a signature of another message"]),
    (False, ["a signature it draws does not verify", "it refuses an ordinary signature"])])
def test_the_module_does_not_load_over_a_library_that_answers_one_way_whatever_the_signature(
        monkeypatch, answer, found):
    class OneWay:
        def verify(self, signature, message, algorithm):
            if not answer:
                raise InvalidSignature

    monkeypatch.setattr(ec.EllipticCurvePublicKey, "from_encoded_point",
                        classmethod(lambda cls, curve, data: OneWay()))
    assert composite.ecdsa_shortcomings() == found
    with pytest.raises(ImportError, match="does not give the answers the ECDSA rule of Kern relies on"):
        _a_fresh_copy_of_the_module()


def test_the_module_does_not_load_over_a_library_that_gives_another_public_key(monkeypatch):
    real = ec.derive_private_key
    monkeypatch.setattr(ec, "derive_private_key", lambda scalar, curve: real(scalar + 1, curve))
    found = composite.ecdsa_shortcomings()
    assert found[0] == "it gives another public key for a known scalar"
    with pytest.raises(ImportError, match="another public key for a known scalar"):
        _a_fresh_copy_of_the_module()


# ---------------------------------------------------------------------------
# Both components, always
# ---------------------------------------------------------------------------

def test_a_signature_needs_both_components():
    key, message, context = _key(), b"a statement", b"kern.tx\x00" + bytes(32)
    signature = key.sign(message, context)
    assert composite.verify(key.public_key, message, signature, context)
    # One flipped bit in either component: in ML-DSA; in the ECDSA part, its header, r and s.
    for position in (0, PK // 2, SIG - 1, SIG, SIG + 1, SIG + 2, SIG + 3, SIG + 10, len(signature) - 1):
        damaged = bytearray(signature)
        damaged[position] ^= 1
        assert not composite.verify(key.public_key, message, bytes(damaged), context), position
    # A valid component of another signature in place of the right one.
    other = key.sign(b"another statement", context)
    assert not composite.verify(key.public_key, message, signature[:SIG] + other[SIG:], context)
    assert not composite.verify(key.public_key, message, other[:SIG] + signature[SIG:], context)
    # Another key, and each half of another key.
    stranger = _key(9)
    assert not composite.verify(stranger.public_key, message, signature, context)
    assert not composite.verify(key.public_key[:PK] + stranger.public_key[PK:], message, signature, context)
    assert not composite.verify(stranger.public_key[:PK] + key.public_key[PK:], message, signature, context)
    # The twin, which anyone writes without the key: the ML-DSA part is right, the s is high.
    twin = signature[:SIG] + p.twin(signature[SIG:])
    assert _library_verifies(key.public_key[PK:], composite.message_representative(message, context), twin[SIG:])
    assert not composite.verify(key.public_key, message, twin, context)


def test_one_component_alone_is_never_a_signature():
    private_key = _private()
    key, message = composite.CompositePrivateKey(private_key), b"a statement"
    representative = composite.message_representative(message)
    scalar = p.scalar_from_private_key_der(private_key[32:])
    mldsa_key = mldsa.MLDSA65PrivateKey.from_seed_bytes(private_key[:32])
    for alone in (p.sign(scalar, message),                               # ECDSA over the message
                  p.sign(scalar, representative),                        # the ECDSA component itself
                  mldsa_key.sign(message),                               # ML-DSA over the message
                  mldsa_key.sign(representative, composite.LABEL)):      # the ML-DSA component itself
        assert not composite.verify(key.public_key, message, alone)
        for size in (SHORTEST, LONGEST):
            assert not composite.verify(key.public_key, message, alone.ljust(size, b"\x00"))
            assert not composite.verify(key.public_key, message, alone.rjust(size, b"\x00"))
    # A valid ECDSA component next to an ML-DSA component made for another context of ML-DSA.
    forged = mldsa_key.sign(representative) + p.sign(scalar, representative)
    assert SHORTEST <= len(forged) <= LONGEST and not composite.verify(key.public_key, message, forged)
    # And the components are not signatures of the message for a plain verifier.
    signature = key.sign(message)
    assert not composite.p384_verify(key.public_key[PK:], message, signature[SIG:])
    assert composite.p384_verify(key.public_key[PK:], representative, signature[SIG:])
    with pytest.raises(InvalidSignature):
        mldsa_key.public_key().verify(signature[:SIG], message)


def test_a_composite_key_signs_only_with_its_point_written_uncompressed():
    """The holder of an account owns both component keys and writes the
    point of P-384 in another form: compressed, or in the hybrid form of
    X9.62, which some libraries read. A signature that holds for the point
    is refused under any key but the one the rule takes, as under a key
    that is no point of the curve."""
    private_key = _private()
    key, message = composite.CompositePrivateKey(private_key), b"a statement"
    signature = key.sign(message)
    point = p.decode_public_key(key.public_key[PK:])
    x, y = (value.to_bytes(p.SIZE, "big") for value in point)
    representative = composite.message_representative(message)
    compressed = bytes([2 + (point[1] & 1)]) + x
    assert _library_verifies(compressed, representative, signature[SIG:])         # the library alone reads it
    for other_form in (compressed, bytes([6 + (point[1] & 1)]) + x + y, b"\x04" + x + y[:-1] + bytes([y[-1] ^ 1]),
                       b"\x04" + bytes(96), b"\x00"):
        assert not composite.verify(key.public_key[:PK] + other_form, message, signature), other_form[:1]
    assert composite.verify(key.public_key[:PK] + b"\x04" + x + y, message, signature)


def test_both_parts_are_drawn_afresh_and_verification_never_raises():
    key, message = _key(), b"a statement"
    first, second = key.sign(message), key.sign(message)
    assert first[:SIG] != second[:SIG] and first[SIG:] != second[SIG:]        # both components randomized
    assert composite.verify(key.public_key, message, first) and composite.verify(key.public_key, message, second)
    # A context is at most 255 bytes: signing raises, verifying answers no.
    assert composite.verify(key.public_key, message, key.sign(message, bytes(255)), bytes(255))
    with pytest.raises(ValueError):
        key.sign(message, bytes(256))
    assert not composite.verify(key.public_key, message, first, bytes(256))
    for bad in (None, "text", 5, bytearray(first), first[:-1], first + b"\x00", b"", first[:SIG]):
        assert not composite.verify(key.public_key, message, bad)                  # type: ignore[arg-type]
        assert not composite.verify(bad, message, first)                           # type: ignore[arg-type]
    assert not composite.verify(key.public_key, "text", first)                     # type: ignore[arg-type]
    assert not composite.verify(key.public_key, message, first, "text")            # type: ignore[arg-type]
    for bad in (None, "text", 5, bytearray(first[SIG:])):
        assert not composite.p384_verify(key.public_key[PK:], message, bad)        # type: ignore[arg-type]
        assert not composite.p384_verify(bad, message, first[SIG:])                # type: ignore[arg-type]
        assert composite.p384_signature_values(bad) is None                        # type: ignore[arg-type]
    # Any 1,952 bytes are an ML-DSA public key: such a key verifies nothing.
    assert not composite.verify(bytes(PK) + key.public_key[PK:], message, first)
    # A private key is the ML-DSA seed and the ECPrivateKey the module writes, and nothing else.
    ecdsa_part, head, tail = _private()[32:], composite._EC_PRIVATE_KEY_HEAD, composite._EC_PRIVATE_KEY_TAIL
    for bad_key in (b"", bytes(95), bytes(97), "text", None, bytes(96),
                    bytes(32) + head + bytes(48) + tail,                            # the scalar 0
                    bytes(32) + head + p.N.to_bytes(48, "big") + tail,              # the scalar n
                    bytes(32) + ecdsa_part[:-1] + b"\x23",                          # the curve P-521
                    bytes(32) + b"\x30\x3f" + ecdsa_part[2:]):                      # another length
        with pytest.raises(ValueError):
            composite.CompositePrivateKey(bad_key)                                  # type: ignore[arg-type]
    for bad_scalar in (0, p.N, -1, "1", 1.0, None):
        with pytest.raises(ValueError):
            composite.p384_private_key(bad_scalar)                                  # type: ignore[arg-type]
    for bad_message in ("text", None, bytearray(message)):
        with pytest.raises(TypeError):
            key.sign(bad_message)                                                   # type: ignore[arg-type]


def test_a_signature_that_a_fault_changed_never_leaves_the_module(monkeypatch):
    """A fault provoked while signing, in either component, or one that
    changed the key kept in memory, gives a signature that does not verify
    under the public key computed when the key was loaded. The module
    verifies every signature before it returns it, as kern.slhdsa does:
    such a signature raises, and nothing is returned. A fault that gives a
    valid signature leaves nothing to compare it with, since the nonce of
    the next signature of the same message is another one."""
    key, message = _key(), b"a statement"
    real_sign = composite._p384_sign

    class Faulty:                                          # one bit flipped in the ML-DSA part
        def __init__(self, inner):
            self.inner = inner

        def sign(self, representative, label):
            signature = bytearray(self.inner.sign(representative, label))
            signature[100] ^= 1
            return bytes(signature)

    faults = {
        "a wrong s": lambda ecdsa_key, representative: p.encode_signature(
            p.decode_signature(real_sign(ecdsa_key, representative))[0], 1),
        "the high s, the twin": lambda ecdsa_key, representative: p.twin(real_sign(ecdsa_key, representative)),
        "another scalar": lambda ecdsa_key, representative: real_sign(
            ec.derive_private_key(composite._p384_scalar(_private()[32:]) + 1, ec.SECP384R1()), representative),
    }
    for why, fault in faults.items():
        monkeypatch.setattr(composite, "_p384_sign", fault)
        with pytest.raises(composite.SignatureFault, match="does not verify"):
            key.sign(message)
    monkeypatch.setattr(composite, "_p384_sign", real_sign)
    sound_mldsa = key._mldsa
    monkeypatch.setattr(key, "_mldsa", Faulty(sound_mldsa))
    with pytest.raises(composite.SignatureFault, match="does not verify"):
        key.sign(message)
    monkeypatch.setattr(key, "_mldsa", sound_mldsa)
    assert composite.verify(key.public_key, message, key.sign(message))


def test_the_module_gives_no_access_to_a_component_key():
    """RFC 10073 forbids using a component key outside the composite, and
    the note says that no function of Kern signs with one component or
    returns one (section 3.3). What the module offers is listed here: a
    function added to it changes this test."""
    key = _key()
    assert "CompositePrivateKey" in repr(key) and bytes([7]).hex() * 8 not in repr(key)
    assert [name for name in dir(key) if not name.startswith("_")] == ["public_key", "sign"]
    assert not hasattr(key, "__dict__")                                 # nothing else can be attached to it
    defined = {name for name, value in vars(composite).items()
               if not name.startswith("_") and (inspect.isfunction(value) or inspect.isclass(value))
               and value.__module__ == composite.__name__}
    assert defined == {"message_representative", "libsodium_shortcomings", "ed25519_public_key_is_valid",
                       "ed25519_verify", "ecdsa_shortcomings", "p384_public_key_is_valid", "p384_signature_values",
                       "p384_verify", "p384_private_key", "SignatureFault", "CompositePrivateKey",
                       "public_key_from_private", "sign", "verify"}
    # The functions about Ed25519 alone and ECDSA alone verify, for precompile 0x01 and for the check
    # of a key that is recorded, and one writes the ECPrivateKey of a scalar its caller has. Nothing
    # signs with ECDSA alone, with Ed25519 alone, or with ML-DSA alone.
    signing = {name for name in defined if name == "sign" or name.startswith("sign_") or name.endswith("_sign")}
    assert signing == {"sign"}


# ---------------------------------------------------------------------------
# The signatures the two reference programs exchanged, both halves
# ---------------------------------------------------------------------------

# The cases of `invalid` in which one half is right: only the other half refuses them.
WRONG_IN_MLDSA_ONLY = {
    "ML-DSA part of another message, ECDSA part right",
    "one bit changed in the ML-DSA part",
    "ML-DSA part signed with an empty ML-DSA context instead of the Label",
}
WRONG_IN_ECDSA_ONLY = {
    "ECDSA part of another message, ML-DSA part right",
    "one bit changed in the ECDSA part, in s",
    "signature one byte short",                 # 3,410 and 3,412 bytes: lengths a signature can have
    "signature one byte long",
    "ECDSA part with the high s, the twin of the right one: valid for the RFC, refused by section 2.6",
    "ECDSA part whose r is written with a zero byte it does not need: BER, not DER",
}


@pytest.mark.parametrize("maker", ["python", "go"])
def test_the_signatures_of_both_programs_verify_whole_in_their_context_only(maker):
    public_key, message = H(SIGNED["public_key"]), H(SIGNED["message"])
    # The seven purposes of a hybrid key. A signature made for one of them holds in none of the
    # other eleven contexts, those of a backup key, of a withdrawal and of an exit included.
    assert [c["purpose"] for c in SIGNED[maker]] == list(ref.HYBRID_PURPOSES) and len(ref.HYBRID_PURPOSES) == 7
    assert len(ref.PURPOSES) == 12
    for c in SIGNED[maker]:
        signature = H(c["signature"])
        assert composite.verify(public_key, message, signature, ref.signing_context(c["purpose"], NETWORK))
        for other in ref.PURPOSES:
            if other != c["purpose"]:
                assert not composite.verify(public_key, message, signature, ref.signing_context(other, NETWORK))
        assert not composite.verify(public_key, message, signature, ref.signing_context(c["purpose"], OTHER_NETWORK))
        assert not composite.verify(public_key, message + b" ", signature, ref.signing_context(c["purpose"], NETWORK))
        assert not composite.verify(public_key, message, signature)                # no context at all


def test_the_two_programs_wrote_the_same_ecdsa_parts_and_other_mldsa_parts():
    """RFC 6979 gives one ECDSA part for one message in one context: the
    two programs wrote the same bytes there, and the reference writes them
    again with no library. Their ML-DSA parts differ: the Python one is
    randomized, the Go one is deterministic."""
    scalar = ref.p384_scalar(H(SIGNED["seed"]), NETWORK)
    for mine, theirs in zip(SIGNED["python"], SIGNED["go"]):
        context = ref.signing_context(mine["purpose"], NETWORK)
        representative = composite.message_representative(H(SIGNED["message"]), context)
        assert H(mine["signature"])[SIG:] == H(theirs["signature"])[SIG:] == p.sign(scalar, representative)
        assert H(mine["signature"])[:SIG] != H(theirs["signature"])[:SIG]


def test_the_signed_key_is_the_one_the_derivation_vectors_give():
    derivation = json.loads(ref.VECTORS.read_text(encoding="utf-8"))["derivation"][0]
    assert (SIGNED["seed"], SIGNED["network_id"]) == (derivation["seed"], derivation["network_id"])
    assert composite.public_key_from_private(H(derivation["composite_private"])) == H(SIGNED["public_key"])


def test_what_a_verifier_must_refuse_is_refused_and_by_which_half():
    public_key, message = H(SIGNED["public_key"]), H(SIGNED["message"])
    context = ref.signing_context("kern.tx", NETWORK)
    representative = composite.message_representative(message, context)
    assert len(SIGNED["invalid"]) == 19 == len({c["why"] for c in SIGNED["invalid"]})
    ecdsa_right, mldsa_right = set(), set()
    for c in SIGNED["invalid"]:
        key, signature = (H(c["public_key"]) if "public_key" in c else public_key), H(c["signature"])
        assert not composite.verify(key, message, signature, context), c["why"]
        if len(key) != composite.PUBLIC_KEY_BYTES or not SHORTEST <= len(signature) <= LONGEST:
            continue
        if composite.p384_verify(key[PK:], representative, signature[SIG:]):
            ecdsa_right.add(c["why"])
        if _mldsa_verifies(key[:PK], signature[:SIG], representative, composite.LABEL):
            mldsa_right.add(c["why"])
    # Either component broken, the other one right: refused both ways.
    assert ecdsa_right == WRONG_IN_MLDSA_ONLY
    assert mldsa_right == WRONG_IN_ECDSA_ONLY
    # Two of them are valid for the RFC and the library alone: a high s, and a compressed key.
    by_why = {c["why"]: c for c in SIGNED["invalid"]}
    twin = by_why["ECDSA part with the high s, the twin of the right one: valid for the RFC, refused by section 2.6"]
    compressed = by_why["ECDSA public key written compressed, with the right signature: a library alone accepts "
                        "that part"]
    assert p.verify_as_the_rfc(public_key[PK:], representative, H(twin["signature"])[SIG:])
    assert _library_verifies(H(compressed["public_key"])[PK:], representative, H(compressed["signature"])[SIG:])


# ---------------------------------------------------------------------------
# The values of the reference vectors that need ML-DSA or the arithmetic of P-384
# ---------------------------------------------------------------------------

def test_the_derivation_vectors_give_the_stated_public_keys_and_addresses():
    for d in json.loads(ref.VECTORS.read_text(encoding="utf-8"))["derivation"]:
        public_key = composite.public_key_from_private(H(d["composite_private"]))
        assert hashlib.sha3_384(public_key[:PK]).hexdigest() == d["mldsa65_public_key_sha3_384"]
        assert public_key[PK:].hex() == d["ecdsap384_public_key"]
        assert hashlib.sha3_384(public_key).hexdigest() == d["composite_public_key_sha3_384"]
        assert ref.account_address(H(d["network_id"]), public_key, H(d["backup_public_key"])) == d["address"]
        # The scalar: the 56 bytes of its component, by FIPS 186-5, appendix A.2.1, in the private key.
        (output,) = [c["output"] for c in d["components"] if c["name"] == "ecdsap384"]
        assert int(d["ecdsap384_scalar"], 16) == p.scalar_from_bytes(H(output)) == composite._p384_scalar(
            H(d["composite_private"])[32:])
