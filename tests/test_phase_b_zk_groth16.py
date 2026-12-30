# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Phase B, lot 5: verify_zk_claim performs a real Groth16 check on BN254.

Audit 2, point 3: the verifier used to return True for any well formed
claim. The vectors below are constructed to SATISFY the Groth16 equation

    e(A, B) == e(alpha1, beta2) * e(vk_x, gamma2) * e(C, delta2)

by choosing discrete logs for every point and solving for C, so a valid
proof verifies and every single-field tampering is rejected. No trusted
setup or circuit is involved: this tests the verifier, not a prover.

A verifier key is an object of section 9.23 of docs/api-stability.md:
its coordinates are texts of digits, and its identifier is
H("kern.zk_claims.vk", ...) on the network of the vectors. A claim writes
the numbers of its proof and its public inputs as texts of digits too.

The file also holds the builder of a claim, the reference circuits, the
types a claim holds (S-MED-2 of docs/security-review-v11rc.md), and a
claim carried by an attestation of structure version 1 (section 9.5)."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest


from py_ecc import optimized_bn128 as ob

import chain_v1
import identities_v1
from kern import schemas, transition
from kern import state as kern_state
from kern.zk_claims import (
    REFERENCE_CIRCUITS,
    build_zk_claim,
    check_zk_claim_shape,
    derive_verifier_key_hash,
    describe_circuit,
    is_zk_claim,
    list_reference_circuits,
    verifier_key_bytes,
    verify_zk_claim,
)

N = ob.curve_order
NETWORK = identities_v1.NETWORK                 # the network identifier of the vectors
ISSUER = 50                                     # the numbered identity that issues an attestation


def _g1(k):
    x, y = ob.normalize(ob.multiply(ob.G1, k))
    return [int(x.n), int(y.n)]


def _g2(k):
    x, y = ob.normalize(ob.multiply(ob.G2, k))
    return [[int(x.coeffs[0]), int(x.coeffs[1])], [int(y.coeffs[0]), int(y.coeffs[1])]]


def _written(point):
    """A point as a verifier key of section 9.23 writes it: each coordinate a text of digits."""
    return [_written(part) for part in point] if isinstance(point, list) else str(point)


def _vectors(public_inputs):
    alpha, beta, gamma, delta = 11, 13, 17, 19
    ic_k = [23 + 2 * i for i in range(len(public_inputs) + 1)]
    r, s = 29, 31
    x_scalar = (ic_k[0] + sum(x * k for x, k in zip(public_inputs, ic_k[1:]))) % N
    t = ((r * s - alpha * beta - x_scalar * gamma) * pow(delta, -1, N)) % N
    vk = {
        "alpha1": _written(_g1(alpha)), "beta2": _written(_g2(beta)), "gamma2": _written(_g2(gamma)),
        "delta2": _written(_g2(delta)), "ic": [_written(_g1(k)) for k in ic_k],
    }
    vk_hash = derive_verifier_key_hash(NETWORK, vk)
    claim = build_zk_claim(vk_hash, list(public_inputs), _g1(r), _g2(s), _g1(t),
                           "test predicate")
    return claim, {vk_hash: vk}


@pytest.fixture(scope="module")
def valid():
    return _vectors([42, 7])


def test_valid_proof_verifies(valid):
    claim, registry = valid
    assert verify_zk_claim(NETWORK, claim, registry) is True


def test_tampered_public_input_is_rejected(valid):
    claim, registry = valid
    bad = dict(claim, public_inputs=["43", "7"])
    assert verify_zk_claim(NETWORK, bad, registry) is False


def test_tampered_proof_point_is_rejected(valid):
    claim, registry = valid
    bad = dict(claim, proof=dict(claim["proof"], c=_written(_g1(5))))
    assert verify_zk_claim(NETWORK, bad, registry) is False


def test_point_off_curve_is_rejected(valid):
    claim, registry = valid
    a = claim["proof"]["a"]
    bad = dict(claim, proof=dict(claim["proof"], a=[a[0], str(int(a[1]) + 1)]))
    assert verify_zk_claim(NETWORK, bad, registry) is False


def test_without_registry_nothing_is_verified(valid):
    claim, _ = valid
    assert verify_zk_claim(NETWORK, claim) is False
    assert verify_zk_claim(NETWORK, claim, {}) is False
    # The structural check alone still passes, and is named for what it is.
    assert check_zk_claim_shape(claim) is True


def test_registry_entry_must_hash_to_the_claimed_key(valid):
    claim, registry = valid
    vk = dict(next(iter(registry.values())))
    vk["alpha1"] = _written(_g1(12))            # another circuit's key
    assert verify_zk_claim(NETWORK, claim, {claim["verifier_key_hash"]: vk}) is False


@pytest.mark.parametrize("written", [lambda right: [right], lambda right: {"verifier_key_hash": right},
                                     lambda right: None, lambda right: 7, lambda right: True,
                                     lambda right: bytes.fromhex(right)],
                         ids=["a list holding it", "an object holding it", "null", "an integer", "a boolean",
                              "its 48 bytes"])
def test_a_claim_whose_key_identifier_is_not_a_text_is_refused_and_raises_nothing(valid, written):
    """The identifier of the key of a claim is a text. Written in any other
    way, the right identifier included, the claim has not the shape of a
    claim, and verify_zk_claim refuses it as it refuses any failure, with
    the key in the registry."""
    claim, registry = valid
    other = {**claim, "verifier_key_hash": written(claim["verifier_key_hash"])}
    assert verify_zk_claim(NETWORK, other, registry) is False
    assert check_zk_claim_shape(other) is False


def test_wrong_number_of_public_inputs_is_rejected(valid):
    claim, registry = valid
    assert verify_zk_claim(NETWORK, dict(claim, public_inputs=["42"]), registry) is False


def test_other_proof_systems_are_not_accepted(valid):
    claim, registry = valid
    assert verify_zk_claim(NETWORK, dict(claim, proof_system="plonk-bn254"), registry) is False


# ---------------------------------------------------------------------------
# The builder of a claim, its identifier, and the reference circuits
# ---------------------------------------------------------------------------

def test_zk_claim_builder_basic():
    """build_zk_claim assembles a well-formed payload."""
    claim = build_zk_claim(
        verifier_key_hash="ab" * 48,
        public_inputs=[42, 18],
        proof_a=[1, 2],
        proof_b=[[3, 4], [5, 6]],
        proof_c=[7, 8],
        predicate_summary="age over 18",
    )
    assert claim["proof_system"] == "groth16-bn254"
    assert claim["verifier_key_hash"] == "ab" * 48
    assert claim["public_inputs"] == ["42", "18"]
    assert claim["proof"]["a"] == ["1", "2"]
    assert claim["proof"]["b"] == [["3", "4"], ["5", "6"]]
    assert claim["proof"]["c"] == ["7", "8"]


def test_zk_claim_builder_rejects_malformed_inputs():
    """Malformed proof points are rejected by the builder."""
    with pytest.raises(ValueError):
        build_zk_claim(
            verifier_key_hash="ab" * 48,
            public_inputs=[1],
            proof_a=[1],   # Wrong size
            proof_b=[[1, 2], [3, 4]],
            proof_c=[5, 6],
            predicate_summary="bad",
        )
    with pytest.raises(ValueError):
        build_zk_claim(
            verifier_key_hash="ab" * 48,
            public_inputs=[1],
            proof_a=[1, 2],
            proof_b=[[1, 2]],   # Wrong G2 shape
            proof_c=[5, 6],
            predicate_summary="bad",
        )


def test_is_zk_claim_detection():
    """is_zk_claim correctly identifies ZK payloads."""
    valid = build_zk_claim("ab" * 48, [1], [1, 2], [[3, 4], [5, 6]], [7, 8], "x")
    assert is_zk_claim(valid)
    assert not is_zk_claim({"price": 1000})   # plain price claim
    assert not is_zk_claim("string")
    assert not is_zk_claim(None)
    # Missing fields
    assert not is_zk_claim({"proof_system": "groth16-bn254"})


def _a_key(first: str) -> dict:
    """A verifier key of section 9.23 whose points are not those of a real key."""
    return {"alpha1": [first, "2"], "beta2": [["3", "4"], ["5", "6"]], "gamma2": [["7", "8"], ["9", "10"]],
            "delta2": [["11", "12"], ["13", "14"]], "ic": [["15", "16"]]}


def test_verifier_key_hash_deterministic():
    """Same verifier key always produces the same identifier."""
    h1 = derive_verifier_key_hash(NETWORK, _a_key("1"))
    h2 = derive_verifier_key_hash(NETWORK, _a_key("1"))
    assert h1 == h2
    assert verifier_key_bytes(_a_key("1")) == verifier_key_bytes(_a_key("1"))


def test_verifier_key_hash_differs_with_input():
    """Different keys give different identifiers."""
    h1 = derive_verifier_key_hash(NETWORK, _a_key("1"))
    h2 = derive_verifier_key_hash(NETWORK, _a_key("2"))
    assert h1 != h2


def test_verify_zk_claim_shape_vs_proof():
    """Phase B (audit 2, point 3): a well-formed payload passes the
    STRUCTURAL check, but verify_zk_claim no longer accepts it without a
    registered verifier key and a valid pairing. Real Groth16 vectors are
    at the top of this file."""
    claim = build_zk_claim("ab" * 48, [42], [1, 2], [[3, 4], [5, 6]], [7, 8], "test")
    assert check_zk_claim_shape(claim) is True
    assert verify_zk_claim(NETWORK, claim) is False


def test_verify_zk_claim_rejects_non_zk_claim():
    """Non-ZK claim payloads are rejected."""
    assert verify_zk_claim(NETWORK, {"price": 1000}) is False
    assert verify_zk_claim(NETWORK, "not a dict") is False


def test_verify_zk_claim_with_registry():
    """If a registry is provided, the verifier checks key presence."""
    vk_hash = "ab" * 48
    claim = build_zk_claim(vk_hash, [42], [1, 2], [[3, 4], [5, 6]], [7, 8], "x")

    # Unknown vk in registry: reject
    assert verify_zk_claim(NETWORK, claim, verifier_key_registry={}) is False

    # A registry entry that is not a verifier key matching the hash, or
    # points that do not satisfy the pairing equation, are rejected.
    registry = {vk_hash: b"actual_vk_bytes"}
    assert verify_zk_claim(NETWORK, claim, verifier_key_registry=registry) is False


def test_reference_circuits_complete():
    """The 4 reference circuits are documented."""
    names = list_reference_circuits()
    assert "age_threshold_v1" in names
    assert "value_threshold_v1" in names
    assert "account_ownership_v1" in names
    assert "set_membership_v1" in names


def test_each_circuit_has_required_fields():
    """Every reference circuit has a complete description."""
    for name, desc in REFERENCE_CIRCUITS.items():
        assert "predicate" in desc, f"{name} missing predicate"
        assert "private_inputs" in desc, f"{name} missing private_inputs"
        assert "public_inputs" in desc, f"{name} missing public_inputs"
        assert "use_case" in desc, f"{name} missing use_case"


def test_describe_circuit_returns_record():
    """describe_circuit returns the full record for a known name."""
    desc = describe_circuit("age_threshold_v1")
    assert desc is not None
    assert "date_of_birth" in desc["private_inputs"][0]
    assert describe_circuit("nonexistent") is None


# ---------------------------------------------------------------------------
# S-MED-2 of docs/security-review-v11rc.md: the types of a claim. Each claim
# below names the key of the vectors, which the registry holds: the type of
# a number is the one thing that refuses it.
# ---------------------------------------------------------------------------

def _with(valid, **changes):
    claim, registry = valid
    proof = {**claim["proof"], **{name: value for name, value in changes.items() if name in ("a", "b", "c")}}
    return {**claim, "proof": proof, **{name: value for name, value in changes.items() if name not in proof}}, registry


def test_s_med_2_verify_rejects_a_proof_a_of_other_types(valid):
    """A claim with values in proof_a that are not texts of digits must be rejected."""
    for malicious in (["not_an_int", "neither"], [int(x) for x in valid[0]["proof"]["a"]]):
        bad_claim, registry = _with(valid, a=malicious)
        assert not check_zk_claim_shape(bad_claim)
        assert not verify_zk_claim(NETWORK, bad_claim, registry)


def test_s_med_2_verify_rejects_a_proof_b_of_other_types(valid):
    b = valid[0]["proof"]["b"]
    for malicious in ([["bogus", b[0][1]], b[1]], [[int(b[0][0]), b[0][1]], b[1]]):
        bad_claim, registry = _with(valid, b=malicious)
        assert not check_zk_claim_shape(bad_claim)
        assert not verify_zk_claim(NETWORK, bad_claim, registry)


def test_s_med_2_verify_rejects_a_proof_c_of_other_types(valid):
    for malicious in ([None, "bogus"], [int(x) for x in valid[0]["proof"]["c"]]):
        bad_claim, registry = _with(valid, c=malicious)
        assert not check_zk_claim_shape(bad_claim)
        assert not verify_zk_claim(NETWORK, bad_claim, registry)


def test_s_med_2_verify_rejects_public_inputs_of_other_types(valid):
    for malicious in (["string", "in", "place", "of", "int"], [42, 7], ["42", True]):
        bad_claim, registry = _with(valid, public_inputs=malicious)
        assert not check_zk_claim_shape(bad_claim)
        assert not verify_zk_claim(NETWORK, bad_claim, registry)


def test_s_med_2_verify_accepts_well_formed():
    """The accepted-input path still works (regression check on the fix)."""
    good_claim = build_zk_claim(
        verifier_key_hash="ab" * 48,
        public_inputs=[1, 2, 3],
        proof_a=[10, 20],
        proof_b=[[30, 40], [50, 60]],
        proof_c=[70, 80],
        predicate_summary="ok",
    )
    # The structural check accepts it; the cryptographic verifier rejects this payload (no verifier key).
    assert check_zk_claim_shape(good_claim)
    assert not verify_zk_claim(NETWORK, good_claim)


# ---------------------------------------------------------------------------
# A claim carried by an attestation of structure version 1 (section 9.5)
# ---------------------------------------------------------------------------

def test_zk_claim_can_be_attestation_payload(valid):
    """A claim that build_zk_claim makes, its coordinates beyond 64 bits,
    is the claim of an `attest` of structure version 1: the transaction is
    one of its schema, a block records the attestation, and the claim it
    keeps is the one that was sent, which still verifies."""
    zk_claim, registry = valid
    assert any(int(x) >= 2**64 for x in zk_claim["proof"]["a"])
    issuer = identities_v1.identity(ISSUER)
    state = chain_v1.first_state([(issuer, chain_v1.STAKE)], {issuer.address: chain_v1.FUNDS})
    tx = chain_v1.sent(issuer, "attest", 0, amount=1_000_000,
                       params={"schema_id": "identity.age-over-18", "subject": "a user", "claim": zk_claim})
    schemas.check("transaction", tx, NETWORK)
    parent = kern_state.first_header(chain_v1.genesis(state))
    answer = transition.apply(NETWORK, state, chain_v1.block(state, parent, issuer, [tx]))
    assert answer["valid"] and answer["failed"] == []
    stored = answer["state"]["attestations"][schemas.attestation_id(NETWORK, tx).hex()]
    # Stored verbatim; whether it PROVES anything is a separate question
    # answered by verify_zk_claim against a registered verifier key.
    assert stored["claim"] == zk_claim and is_zk_claim(stored["claim"])
    assert check_zk_claim_shape(stored["claim"]) is True
    assert verify_zk_claim(NETWORK, stored["claim"], registry) is True
