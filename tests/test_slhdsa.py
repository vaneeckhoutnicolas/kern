# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""kern.slhdsa against the official vectors of NIST, and what the module offers.

kern/slhdsa.py is the signature of FIPS 205, SLH-DSA, for two parameter
sets. What says that it is that signature is the vectors of NIST: every
key, every signature and every verdict of the test groups of these two
sets, kept under tests/vectors/nist-acvp as three extracts
(tests/vectors/README.md). A signature is compared byte for byte, through
the function that computes it once.

`sign`, the function a caller uses, computes a signature twice and
verifies it. Its tests replace the one function through which the module
hashes, and change one bit of one of its answers: in the first
computation, in the second, in both, or in the verification.

The set SLH-DSA-SHAKE-192s is slow in Python: its 28 official signatures
take more than a minute, and they are the last tests of this file. What
the two sets share is run first with SLH-DSA-SHAKE-192f, so that a mistake
in it is seen in seconds.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

from kern import slhdsa

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "vectors" / "nist-acvp"
MODULE = ROOT / "kern" / "slhdsa.py"

F, S = slhdsa.SLH_DSA_SHAKE_192F, slhdsa.SLH_DSA_SHAKE_192S
H = bytes.fromhex

sys.path.insert(0, str(ROOT / "scripts"))

import extract_vectors  # noqa: E402


def _groups(mode: str, name: str, **wanted) -> list[dict]:
    """The test groups of one extract for one parameter set, and for the
    interface or the variant that is asked for."""
    document = json.loads((VECTORS / f"SLH-DSA-{mode}-FIPS205.json").read_text(encoding="utf-8"))
    assert (document["algorithm"], document["mode"], document["revision"]) == ("SLH-DSA", mode, "FIPS205")
    return [group for group in document["testGroups"]
            if group["parameterSet"] == name and all(group[key] == value for key, value in wanted.items())]


def _prepared(group: dict, test: dict) -> bytes:
    """The message the internal functions are given. The vectors of the
    internal interface give it; for those of the interface of the standard
    it is the message and the context, put together by the module."""
    if group["signatureInterface"] == "internal":
        assert "context" not in test and group["preHash"] == "none"
        return H(test["message"])
    assert group["preHash"] == "pure" and test["hashAlg"] == "none"
    return slhdsa._pure(H(test["message"]), H(test["context"]))


def _addrnd(group: dict, test: dict) -> bytes | None:
    """The randomness of a signature: absent from a group of the
    deterministic variant, 24 bytes in the others."""
    assert ("additionalRandomness" in test) != group["deterministic"]
    return None if group["deterministic"] else H(test["additionalRandomness"])


# ---------------------------------------------------------------------------
# The two sets, and what the extracts hold for them
# ---------------------------------------------------------------------------

def test_the_two_sets_have_the_sizes_of_the_standard():
    assert (F, S) == ("SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-192s")
    assert slhdsa.sizes(F) == (48, 96, 35664)
    assert slhdsa.sizes(S) == (48, 96, 16224)
    # The vectors have these sizes: the keys, and each signature that is not a refusal about its length.
    for name in (F, S):
        public, secret, signature = slhdsa.sizes(name)
        for group in _groups("keyGen", name):
            assert {(len(H(t["pk"])), len(H(t["sk"]))) for t in group["tests"]} == {(public, secret)}
        for group in _groups("sigGen", name):
            assert {len(H(t["signature"])) for t in group["tests"]} == {signature}
        lengths = {len(H(t["signature"])) for group in _groups("sigVer", name) for t in group["tests"]
                   if "invalid signature" not in t["reason"]}
        assert lengths == {signature}


def test_the_vectors_kept_are_those_of_the_two_sets_of_the_module():
    """The extracts keep the test groups of two parameter sets, and the
    module has two: the same."""
    assert sorted(extract_vectors.KEPT_SETS) == sorted([F, S])
    counted = {}
    for mode in ("keyGen", "sigGen", "sigVer"):
        document = json.loads((VECTORS / f"SLH-DSA-{mode}-FIPS205.json").read_text(encoding="utf-8"))
        assert {group["parameterSet"] for group in document["testGroups"]} == {F, S}
        counted[mode] = [(len(_groups(mode, name)), sum(len(g["tests"]) for g in _groups(mode, name)))
                         for name in (F, S)]
    assert counted == {"keyGen": [(1, 10), (1, 10)], "sigGen": [(4, 28), (4, 28)], "sigVer": [(2, 28), (2, 28)]}
    # Messages from 1 to 8,192 bytes, and contexts from none to 255 bytes, the longest there is.
    for name in (F, S):
        tests = [t for group in _groups("sigGen", name, signatureInterface="external") for t in group["tests"]]
        assert {len(H(t["message"])) for t in tests} >= {1, 8192}
        assert {len(H(t["context"])) for t in tests} >= {0, 255}


# ---------------------------------------------------------------------------
# The official vectors
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", [F, S])
def test_key_generation_gives_the_official_keys(name):
    (group,) = _groups("keyGen", name)
    assert len(group["tests"]) == 10
    for test in group["tests"]:
        seed, prf, public_seed = H(test["skSeed"]), H(test["skPrf"]), H(test["pkSeed"])
        secret_key, public_key = slhdsa.keygen(name, seed, prf, public_seed)
        assert (secret_key, public_key) == (H(test["sk"]), H(test["pk"])), test["tcId"]
        # What a key is made of: the three values, then the root of the top tree.
        assert secret_key == seed + prf + public_key and public_key[:24] == public_seed


@pytest.mark.parametrize("name", [F, S])
def test_verification_gives_the_official_verdicts(name):
    reasons = {}
    for group in _groups("sigVer", name):
        assert len(group["tests"]) == 14
        for test in group["tests"]:
            message, signature, public_key = H(test["message"]), H(test["signature"]), H(test["pk"])
            if group["signatureInterface"] == "external":
                assert group["preHash"] == "pure"
                verdict = slhdsa.verify(name, message, H(test["context"]), signature, public_key)
            else:
                verdict = slhdsa.verify_internal(name, message, signature, public_key)
            assert verdict is test["testPassed"], (test["tcId"], test["reason"])
            reasons.setdefault(group["signatureInterface"], []).append((test["testPassed"], test["reason"]))
    # In each interface: two signatures that verify, and six kinds of refusal, twice each.
    for interface in ("external", "internal"):
        assert sorted(reasons[interface]) == sorted(2 * [
            (False, "invalid signature - too large"), (False, "invalid signature - too small"),
            (False, "modified message"), (False, "modified signature - R"),
            (False, "modified signature - SIGFORS"), (False, "modified signature - SIGHT"),
            (True, "valid signature and message - signature should verify successfully")])


@pytest.mark.parametrize("name", [F, S])
def test_every_official_signature_verifies(name):
    verified = 0
    for group in _groups("sigGen", name):
        for test in group["tests"]:
            message, signature, public_key = H(test["message"]), H(test["signature"]), H(test["pk"])
            assert public_key == H(test["sk"])[48:]                 # the second half of the secret key
            if group["signatureInterface"] == "external":
                context = H(test["context"])
                assert slhdsa.verify(name, message, context, signature, public_key), test["tcId"]
                # Not under another context, and not as a message of the internal interface.
                assert not slhdsa.verify(name, message, context + b"\x00" if len(context) < 255 else context[1:],
                                         signature, public_key), test["tcId"]
                assert not slhdsa.verify_internal(name, message, signature, public_key), test["tcId"]
            else:
                assert slhdsa.verify_internal(name, message, signature, public_key), test["tcId"]
                assert not slhdsa.verify(name, message, b"", signature, public_key), test["tcId"]
            verified += 1
    assert verified == 28


VARIANTS = [("external", True), ("internal", True), ("external", False), ("internal", False)]


def _signs_as_the_vectors(name: str, interface: str, deterministic: bool) -> None:
    """Through `sign_internal`, which computes a signature once. The
    deterministic variant and the one that is given 24 bytes of randomness;
    the interface of the standard, with its context, and the internal one."""
    (group,) = _groups("sigGen", name, signatureInterface=interface, deterministic=deterministic)
    assert len(group["tests"]) == 7
    for test in group["tests"]:
        signature = slhdsa.sign_internal(name, _prepared(group, test), H(test["sk"]), _addrnd(group, test))
        assert signature == H(test["signature"]), test["tcId"]


@pytest.mark.parametrize("interface, deterministic", VARIANTS)
def test_the_official_signatures_of_the_fast_set_are_computed_byte_for_byte(interface, deterministic):
    _signs_as_the_vectors(F, interface, deterministic)


# ---------------------------------------------------------------------------
# `sign`: two computations, compared, and a verification
# ---------------------------------------------------------------------------

def _external(name: str, deterministic: bool) -> list[tuple[bytes, bytes, bytes, bytes | None, bytes]]:
    (group,) = _groups("sigGen", name, signatureInterface="external", deterministic=deterministic)
    return [(H(t["message"]), H(t["context"]), H(t["sk"]), _addrnd(group, t), H(t["signature"]))
            for t in group["tests"]]


def _sign_gives_the_vectors(name: str, kept: int) -> None:
    signed = 0
    for deterministic in (True, False):
        for message, context, secret_key, addrnd, signature in _external(name, deterministic)[:kept]:
            assert slhdsa.sign(name, message, context, secret_key, addrnd) == signature
            signed += 1
    assert signed == 2 * kept


def test_sign_returns_the_official_signatures_of_the_fast_set():
    """Every vector of the interface of the standard: `sign` computes each
    signature twice, and what it returns is the signature of the file."""
    _sign_gives_the_vectors(F, 7)


class _Shake:
    """Stands for `slhdsa._shake`, the one function through which the module
    hashes. It counts the calls, and changes one bit of some answers: those
    of the calls whose number is in `struck`, and the digests of a message
    whose number is in `digests`. A digest of a message is the one value
    that is not 24 bytes; how many calls a signature takes depends on what
    is signed, so a digest is found by its length and not by its number."""

    def __init__(self, struck=(), digests=()):
        self.real = slhdsa._shake
        self.struck = frozenset(struck)
        self.digests = frozenset(digests)
        self.calls = 0
        self.digests_seen = 0

    def __call__(self, data: bytes, length: int) -> bytes:
        self.calls += 1
        answer = self.real(data, length)
        strike = self.calls in self.struck
        if length != 24:
            assert length == 42                                     # the digest of a message, for the fast set
            self.digests_seen += 1
            strike = strike or self.digests_seen in self.digests
        if strike:
            answer = bytes([answer[0] ^ 1]) + answer[1:]
        return answer


def _counted(monkeypatch, struck=(), digests=()) -> _Shake:
    shake = _Shake(struck, digests)
    monkeypatch.setattr(slhdsa, "_shake", shake)
    return shake


def _one_signature():
    """One vector of the fast set, and how many times the module hashes to
    sign it once and to verify it."""
    message, context, secret_key, addrnd, signature = _external(F, True)[0]
    prepared = slhdsa._pure(message, context)
    with pytest.MonkeyPatch.context() as patch:
        shake = _counted(patch)
        assert slhdsa.sign_internal(F, prepared, secret_key, addrnd) == signature
        signing = shake.calls
        assert slhdsa.verify_internal(F, prepared, signature, secret_key[48:])
        verifying = shake.calls - signing
        assert shake.digests_seen == 2                              # one digest to sign, one to verify
    assert signing > verifying > 0
    return (message, context, secret_key, addrnd, signature), signing, verifying


def test_sign_computes_twice_and_verifies_once(monkeypatch):
    (message, context, secret_key, addrnd, signature), signing, verifying = _one_signature()
    shake = _counted(monkeypatch)
    assert slhdsa.sign(F, message, context, secret_key, addrnd) == signature
    assert shake.calls == 2 * signing + verifying and shake.digests_seen == 3


def test_a_fault_in_one_of_the_two_computations_returns_no_signature(monkeypatch):
    """One bit of one hash value, in one computation: the two results
    differ, and the comparison sees it before anything is verified. The
    first hash gives the randomizer and the second the digest of the
    message; the last one is a value of the last WOTS+ signature."""
    (message, context, secret_key, addrnd, _), signing, _ = _one_signature()

    def never(*arguments):
        raise AssertionError("two computations that differ were verified")

    monkeypatch.setattr(slhdsa, "verify_internal", never)
    for place in (1, 2, 3, signing // 3, signing // 2, signing - 1, signing):
        for computation in (0, 1):
            shake = _counted(monkeypatch, {computation * signing + place})
            with pytest.raises(slhdsa.SignatureFault, match="the two computations of the signature differ"):
                slhdsa.sign(F, message, context, secret_key, addrnd)
            assert shake.calls >= signing + place and shake.digests_seen == 2, (place, computation)


def test_the_same_fault_in_both_computations_is_seen_when_the_signature_does_not_verify(monkeypatch):
    """The digest of the message, wrong by one bit in the two computations:
    they agree on a signature of another digest, which does not verify."""
    (message, context, secret_key, addrnd, signature), _, _ = _one_signature()
    shake = _counted(monkeypatch, digests={1, 2})
    with pytest.raises(slhdsa.SignatureFault, match="the signature that was computed does not verify"):
        slhdsa.sign(F, message, context, secret_key, addrnd)
    assert shake.digests_seen == 3                                  # the two agreed, and the result was verified
    # What they agreed on is a signature of another digest: not the official one, and not one that verifies.
    monkeypatch.setattr(slhdsa, "_shake", _Shake(digests={1}))
    wrong = slhdsa.sign_internal(F, slhdsa._pure(message, context), secret_key, addrnd)
    monkeypatch.undo()
    assert wrong != signature and len(wrong) == len(signature) and wrong[:24] == signature[:24]
    assert not slhdsa.verify(F, message, context, wrong, secret_key[48:])


def test_a_fault_in_the_verification_returns_no_signature(monkeypatch):
    """The two computations agree on the right signature, and one bit is
    wrong in what verifies it: no signature is returned. Its first hash is
    the digest of the message; its last one gives the root of the top
    tree."""
    (message, context, secret_key, addrnd, _), signing, verifying = _one_signature()
    for place in (1, 2, verifying):
        shake = _counted(monkeypatch, {2 * signing + place})
        with pytest.raises(slhdsa.SignatureFault, match="the signature that was computed does not verify"):
            slhdsa.sign(F, message, context, secret_key, addrnd)
        assert shake.calls >= 2 * signing + place and shake.digests_seen == 3, place


def test_sign_refuses_a_secret_key_whose_public_half_was_changed():
    """The secret key holds its public key. With one bit of that half
    changed, the two computations agree, and their result does not verify
    under the key the caller holds."""
    message, context, secret_key, addrnd, _ = _external(F, True)[0]
    for position in (48, 71, 72, 95):                               # PK.seed, then the root of the top tree
        changed = secret_key[:position] + bytes([secret_key[position] ^ 1]) + secret_key[position + 1:]
        if position < 72:
            # Another PK.seed is another key pair, with another root: that root is not the one the key holds.
            assert slhdsa.keygen(F, changed[:24], changed[24:48], changed[48:72])[0] != changed
        with pytest.raises(slhdsa.SignatureFault, match="does not verify"):
            slhdsa.sign(F, message, context, changed, addrnd)


# ---------------------------------------------------------------------------
# Signatures made here
# ---------------------------------------------------------------------------

def test_a_signature_is_the_one_of_its_message_its_context_and_its_key():
    secret_key, public_key = slhdsa.keygen(F, bytes(range(24)), bytes(range(24, 48)), bytes(range(48, 72)))
    other_secret, other_public = slhdsa.keygen(F, bytes(range(1, 25)), bytes(range(24, 48)), bytes(range(48, 72)))
    assert public_key != other_public and len(secret_key) == 96
    cases = [(b"", b""), (b"", b"\xff" * 255), (b"kern", b"a context"), (b"\x00" * 300, b"")]
    for message, context in cases:
        signature = slhdsa.sign(F, message, context, secret_key, None)
        assert len(signature) == 35664
        assert slhdsa.verify(F, message, context, signature, public_key)
        assert not slhdsa.verify(F, message + b"\x00", context, signature, public_key)
        assert not slhdsa.verify(F, message, context[:-1] if context else b"\x00", signature, public_key)
        assert not slhdsa.verify(F, message, context, signature, other_public)
        assert not slhdsa.verify(S, message, context, signature, public_key)        # the other set has other sizes
        # The deterministic variant gives the same signature again.
        assert slhdsa.sign(F, message, context, secret_key, None) == signature
    # A message and its context are not interchangeable: the length of the context is signed.
    signature = slhdsa.sign(F, b"bc", b"a", secret_key, None)
    assert slhdsa.verify(F, b"bc", b"a", signature, public_key)
    assert not slhdsa.verify(F, b"c", b"ab", signature, public_key)
    # With randomness: another signature for each value, the same for the same value, and each verifies.
    first = slhdsa.sign(F, b"kern", b"", secret_key, bytes(24))
    second = slhdsa.sign(F, b"kern", b"", secret_key, bytes([1]) + bytes(23))
    plain = slhdsa.sign(F, b"kern", b"", secret_key, None)
    assert len({first, second, plain}) == 3
    assert slhdsa.sign(F, b"kern", b"", secret_key, bytes(24)) == first
    assert all(slhdsa.verify(F, b"kern", b"", signature, public_key) for signature in (first, second, plain))
    # One bit of a signature, anywhere: its randomizer, its FORS part, its hypertree part, its last byte.
    for position in (0, 24, 24 + 33 * 9 * 24, 35663):
        changed = plain[:position] + bytes([plain[position] ^ 1]) + plain[position + 1:]
        assert not slhdsa.verify(F, b"kern", b"", changed, public_key), position
    # The key of another pair signs under its own public key.
    assert slhdsa.verify(F, b"kern", b"", slhdsa.sign(F, b"kern", b"", other_secret, None), other_public)


# ---------------------------------------------------------------------------
# What is refused
# ---------------------------------------------------------------------------

def _refused(error, function, *arguments) -> str:
    with pytest.raises(error) as raised:
        function(*arguments)
    assert type(raised.value) is error
    return str(raised.value)


def test_another_parameter_set_is_refused_by_every_function():
    seed = bytes(24)
    secret_key, public_key = slhdsa.keygen(F, seed, seed, seed)
    signature = bytes(35664)
    for name in ("SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-256f", "SLH-DSA-SHA2-192s", "slh-dsa-shake-192s",
                 "SLH-DSA-SHAKE-192s ", "", None, 192, b"SLH-DSA-SHAKE-192s", ("SLH-DSA-SHAKE-192s",), ["x"]):
        for function, arguments in ((slhdsa.sizes, ()),
                                    (slhdsa.keygen, (seed, seed, seed)),
                                    (slhdsa.sign_internal, (b"m", secret_key, None)),
                                    (slhdsa.sign, (b"m", b"", secret_key, None)),
                                    (slhdsa.verify_internal, (b"m", signature, public_key)),
                                    (slhdsa.verify, (b"m", b"", signature, public_key))):
            said = _refused(ValueError, function, name, *arguments)
            assert said == "not a parameter set of this module, which has SLH-DSA-SHAKE-192s and SLH-DSA-SHAKE-192f"


def test_keys_and_randomness_of_another_length_are_refused():
    seed = bytes(24)
    secret_key, _ = slhdsa.keygen(F, seed, seed, seed)
    for wrong in (b"", bytes(23), bytes(25), bytes(48)):
        assert _refused(ValueError, slhdsa.keygen, F, wrong, seed, seed) == "SK.seed is 24 bytes"
        assert _refused(ValueError, slhdsa.keygen, F, seed, wrong, seed) == "SK.prf is 24 bytes"
        assert _refused(ValueError, slhdsa.keygen, F, seed, seed, wrong) == "PK.seed is 24 bytes"
        assert _refused(ValueError, slhdsa.sign_internal, F, b"m", secret_key, wrong) == "addrnd is 24 bytes, or None"
        assert _refused(ValueError, slhdsa.sign, F, b"m", b"", secret_key, wrong) == "addrnd is 24 bytes, or None"
    for wrong in (b"", secret_key[:95], secret_key + b"\x00", secret_key[:48]):
        assert _refused(ValueError, slhdsa.sign_internal, F, b"m", wrong, None) == "a secret key is 96 bytes"
        assert _refused(ValueError, slhdsa.sign, F, b"m", b"", wrong, None) == "a secret key is 96 bytes"
    # A context is at most 255 bytes: `sign` refuses a longer one, and `verify` answers False.
    assert _refused(ValueError, slhdsa.sign, F, b"m", bytes(256), secret_key, None) == "a context is at most 255 bytes"
    assert len(slhdsa.sign(F, b"m", bytes(255), secret_key, None)) == 35664


def test_what_is_not_a_string_of_bytes_is_refused():
    seed = bytes(24)
    secret_key, public_key = slhdsa.keygen(F, seed, seed, seed)
    signature = slhdsa.sign_internal(F, b"m", secret_key, None)
    for wrong in ("text", None, 5, bytearray(24), memoryview(seed), [0] * 24):
        assert _refused(TypeError, slhdsa.keygen, F, wrong, seed, seed) == "SK.seed must be bytes"
        assert _refused(TypeError, slhdsa.keygen, F, seed, wrong, seed) == "SK.prf must be bytes"
        assert _refused(TypeError, slhdsa.keygen, F, seed, seed, wrong) == "PK.seed must be bytes"
        assert _refused(TypeError, slhdsa.sign_internal, F, wrong, secret_key, None) == "a message must be bytes"
        assert _refused(TypeError, slhdsa.sign_internal, F, b"m", wrong, None) == "a secret key must be bytes"
        assert _refused(TypeError, slhdsa.sign, F, wrong, b"", secret_key, None) == "a message must be bytes"
        assert _refused(TypeError, slhdsa.sign, F, b"m", wrong, secret_key, None) == "a context must be bytes"
        assert _refused(TypeError, slhdsa.sign, F, b"m", b"", wrong, None) == "a secret key must be bytes"
        assert _refused(TypeError, slhdsa.verify_internal, F, wrong, signature, public_key) == "a message must be bytes"
        assert _refused(TypeError, slhdsa.verify_internal, F, b"m", wrong, public_key) == "a signature must be bytes"
        assert _refused(TypeError, slhdsa.verify_internal, F, b"m", signature, wrong) == "a public key must be bytes"
        assert _refused(TypeError, slhdsa.verify, F, wrong, b"", signature, public_key) == "a message must be bytes"
        assert _refused(TypeError, slhdsa.verify, F, b"m", wrong, signature, public_key) == "a context must be bytes"
        assert _refused(TypeError, slhdsa.verify, F, b"m", b"", wrong, public_key) == "a signature must be bytes"
        assert _refused(TypeError, slhdsa.verify, F, b"m", b"", signature, wrong) == "a public key must be bytes"
        # Under a context that is too long as well: what is not bytes is an error before it is a refusal.
        assert _refused(TypeError, slhdsa.verify, F, b"m", bytes(256), wrong, public_key) == "a signature must be bytes"
        assert _refused(TypeError, slhdsa.verify, F, b"m", bytes(256), signature, wrong) == "a public key must be bytes"
        if wrong is not None:                                       # None is the deterministic variant
            assert _refused(TypeError, slhdsa.sign_internal, F, b"m", secret_key, wrong) == "addrnd must be bytes"
            assert _refused(TypeError, slhdsa.sign, F, b"m", b"", secret_key, wrong) == "addrnd must be bytes"


def test_verification_answers_for_any_strings_of_bytes():
    """A verifier is given what a stranger sent: no length makes it raise."""
    seed = bytes(24)
    secret_key, public_key = slhdsa.keygen(F, seed, seed, seed)
    signature = slhdsa.sign_internal(F, slhdsa._pure(b"m", b""), secret_key, None)
    assert slhdsa.verify(F, b"m", b"", signature, public_key)
    for wrong in (b"", signature[:-1], signature + b"\x00", signature[:24], bytes(16224), signature * 2):
        assert slhdsa.verify(F, b"m", b"", wrong, public_key) is False
        assert slhdsa.verify_internal(F, slhdsa._pure(b"m", b""), wrong, public_key) is False
    for wrong in (b"", public_key[:47], public_key + b"\x00", public_key[:24], secret_key):
        assert slhdsa.verify(F, b"m", b"", signature, wrong) is False
        assert slhdsa.verify_internal(F, slhdsa._pure(b"m", b""), signature, wrong) is False
    # A context of 256 bytes cannot have been signed: False, whatever the rest. It is not cut to 255 bytes: the
    # signature of the longest context there is does not verify under that context and one byte more.
    assert slhdsa.verify(F, b"m", bytes(256), signature, public_key) is False
    longest = slhdsa.sign_internal(F, slhdsa._pure(b"m", bytes(255)), secret_key, None)
    assert slhdsa.verify(F, b"m", bytes(255), longest, public_key) is True
    assert slhdsa.verify(F, b"m", bytes(256), longest, public_key) is False
    assert slhdsa.verify(F, b"m", bytes(256), b"", b"") is False
    assert slhdsa.verify(F, b"", b"", b"", b"") is False
    # A signature of the right length for the other set is refused by its length here.
    assert slhdsa.verify(F, b"m", b"", bytes(16224), public_key) is False
    assert slhdsa.verify(S, b"m", b"", signature, public_key) is False


# ---------------------------------------------------------------------------
# What the module is made of
# ---------------------------------------------------------------------------

PUBLIC = {"SLH_DSA_SHAKE_192S", "SLH_DSA_SHAKE_192F", "SignatureFault",
          "sizes", "keygen", "sign_internal", "verify_internal", "sign", "verify"}


def _tree() -> ast.Module:
    return ast.parse(MODULE.read_text(encoding="utf-8"))


def test_the_module_imports_hashlib_and_hmac_and_offers_what_is_listed():
    """Read from its source, not from what it does when it runs. What the
    module offers is listed here: a function added to it changes this
    test."""
    tree = _tree()
    imported = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            imported.append(f"from {node.module}")
    assert sorted(imported) == ["from __future__", "hashlib", "hmac"]
    # At the level of the module: its text, its imports, constants, functions and one class.
    allowed = (ast.Expr, ast.Import, ast.ImportFrom, ast.Assign, ast.FunctionDef, ast.ClassDef)
    assert all(isinstance(node, allowed) for node in tree.body)
    assert [type(node) for node in tree.body if isinstance(node, ast.Expr)] == [ast.Expr]     # the docstring alone
    named = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)):
            named.add(node.name)
        elif isinstance(node, ast.Assign):
            named |= {name.id for target in node.targets for name in ast.walk(target) if isinstance(name, ast.Name)}
    assert {name for name in named if not name.startswith("_")} == PUBLIC
    assert {name for name in vars(slhdsa) if not name.startswith("_")} == PUBLIC | {"annotations", "hashlib", "hmac"}
    assert issubclass(slhdsa.SignatureFault, Exception) and not issubclass(slhdsa.SignatureFault, ValueError)
    # Of the two libraries it takes one function each, and it hashes in one place.
    used = {(node.value.id, node.attr) for node in ast.walk(tree)
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
            and node.value.id in ("hashlib", "hmac")}
    assert used == {("hashlib", "shake_256"), ("hmac", "compare_digest")}
    hashing = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and node.attr == "shake_256"]
    assert len(hashing) == 1
    (owner,) = [node.name for node in tree.body if isinstance(node, ast.FunctionDef) and hashing[0] in ast.walk(node)]
    assert owner == "_shake"


def test_the_module_reads_no_clock_no_randomness_and_no_file_and_keeps_no_state():
    """Every call it makes is to one of its own functions, to a few
    built-in ones that read nothing, or to a method of a value. Nothing in
    it can open a file, read a clock, draw randomness or read the
    environment; and nothing in it writes what it holds once loaded."""
    tree = _tree()
    own = {node.name for node in tree.body if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
    built_in, methods = set(), set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name):
            if node.func.id not in own:
                built_in.add(node.func.id)
        else:
            assert isinstance(node.func, ast.Attribute), ast.dump(node.func)
            methods.add(node.func.attr)
    assert built_in == {"isinstance", "len", "range", "bytes", "sum", "enumerate", "tuple", "ValueError", "TypeError"}
    assert methods == {"shake_256", "digest", "compare_digest", "to_bytes", "from_bytes", "append", "join"}
    # No name of what could reach outside, called or not.
    names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
    assert not names & {"open", "eval", "exec", "compile", "__import__", "input", "print", "globals", "locals",
                        "vars", "getattr", "setattr", "delattr", "os", "sys", "time", "random", "secrets",
                        "datetime"}
    # Nothing is written outside the function that runs: no global name, no item, no attribute.
    for node in ast.walk(tree):
        assert not isinstance(node, (ast.Global, ast.Nonlocal, ast.Delete, ast.With, ast.Try, ast.Lambda,
                                     ast.While)), node
        if isinstance(node, (ast.Subscript, ast.Attribute)):
            assert isinstance(node.ctx, ast.Load), ast.dump(node)
    # What the module holds once loaded cannot be changed in place.
    def fixed(value) -> bool:
        return isinstance(value, (str, bytes, int)) or (isinstance(value, tuple) and all(fixed(item) for item in value))

    held = [name for node in tree.body if isinstance(node, ast.Assign)
            for target in node.targets for name in ast.walk(target) if isinstance(name, ast.Name)]
    assert len(held) == len(set(held)) == 13                         # each is written once
    assert [name.id for name in held if not fixed(getattr(slhdsa, name.id))] == ["_Values"]      # a type, to read
    assert slhdsa._PARAMETERS == (("SLH-DSA-SHAKE-192s", (24, 63, 7, 9, 14, 17, 39)),
                                  ("SLH-DSA-SHAKE-192f", (24, 66, 22, 3, 8, 33, 42)))


# ---------------------------------------------------------------------------
# What the pages say
# ---------------------------------------------------------------------------

def test_the_pages_say_what_the_module_is_and_what_the_node_takes_of_it():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    lines = readme.splitlines()
    position = next(i for i, line in enumerate(lines) if " slhdsa.py " in line)
    assert lines[position].endswith("# SLH-DSA signatures (FIPS 205), two parameter sets, for the backup key")
    assert " composite.py " in lines[position - 1] and " keys.py " in lines[position + 1]
    inventory = (ROOT / "docs" / "cryptographic-inventory.md").read_text(encoding="utf-8")
    section = inventory[inventory.index("\n### 1.7 "):inventory.index("\n## 2. ")]
    assert ("`kern/keys.py` alone imports it, to build the backup key of an identity and to verify what the keys of an "
            "emergency signed; no node of this version calls its `sign`.") in section
    assert "[`kern/slhdsa.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/slhdsa.py)" in section
    for said in ("SLH-DSA-SHAKE-192s and SLH-DSA-SHAKE-192f", "not the pre-hash mode", "SHAKE256",
                 "It draws no randomness and derives no key", "it is not constant time",
                 "computes a signature twice", "it returns no signature",
                 "The Go program runs their twenty keys, their 56 verdicts and their 56 signatures",
                 "a key generation and a verification written with its standard library",
                 "it signs nothing with it", "in three extracts"):
        assert said in section, said
    # What the inventory says of the sizes is what the module answers.
    assert "16,224 bytes" in section and "35,664 bytes" in section
    assert (slhdsa.sizes(S)[2], slhdsa.sizes(F)[2]) == (16224, 35664)
    # The status of the page says that no node signs with a backup key.
    assert "the backup key of an account is recorded by the chain, and no node of this version signs with it" \
        in inventory
    vectors = (ROOT / "tests" / "vectors" / "README.md").read_text(encoding="utf-8")
    assert "`tests/test_slhdsa.py`" in vectors and "`kern.slhdsa`" in vectors and "`kern/slhdsa.py`" in vectors
    said = " ".join(vectors.split())
    assert "The Go program runs their twenty keys, their 56 verdicts and their 56 signatures" in said
    assert "a key generation and a verification written with its standard library" in said
    assert "it signs nothing with it" in said
    # The module says it of itself.
    text = slhdsa.__doc__ or ""
    assert "The node uses this module" in text
    assert "it is not constant time" in text and "the module draws nothing" in text


# ---------------------------------------------------------------------------
# The slow set: its 28 official signatures, last
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("interface, deterministic", VARIANTS)
def test_the_official_signatures_of_the_slow_set_are_computed_byte_for_byte(interface, deterministic):
    _signs_as_the_vectors(S, interface, deterministic)


def test_sign_returns_two_official_signatures_of_the_slow_set():
    """One vector of each variant: `sign` computes each signature twice,
    which takes several seconds with this set."""
    _sign_gives_the_vectors(S, 1)
