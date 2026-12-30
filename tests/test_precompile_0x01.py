# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Precompile 0x01 verifies Ed25519 under the rule of section 2.5.

docs/hybrid-signatures.md, section 8: precompile 0x01 keeps its Ed25519
interface for contracts, under the verification rule of section 2.5. Its
section 3.3: the precompile verifies Ed25519 signatures of 32-byte
messages. Test 8 of its section 10: the 31 cases of Ed25519 and its
Wycheproof vectors get the verdict of section 2.5, through precompile 0x01.

The input of the precompile is 128 bytes: a message of 32 bytes, a public
key of 32 and a signature of 64. The 31 cases of
tests/vectors/kern/ed25519_edge_cases.json have messages of 4 to 18
bytes, and four of them are about lengths that input cannot hold: a key of
31 or 33 bytes, a signature of 63 or 65. Each of the 27 others has a twin,
which tests/ed25519_reference.py builds: the construction of its case,
with a message of 32 bytes. A twin keeps the two verdicts of its case, the
one of the rule and the one of a lenient verifier, or it is no twin. Three
of the 210 Ed25519 vectors of Project Wycheproof have a message of 32
bytes.

tests/vectors/kern/precompile_0x01.json keeps the twins, two inputs of
another length than 128 bytes, and what the precompile answers to each:
tests/vectors/kern/profile_check.go judges the same file with a rule and
an address of its own.

What is held here: through the precompile, each twin and each of the three
vectors gives 12 zero bytes and the address of its key inside the machine
when its verdict is valid, and 32 zero bytes when it is not, for the gas
every precompile takes; an input of another length gives those 32 zero
bytes for the same gas, on its length alone; the verdict is the one of the
rule when the verification of the library under it checks the equation
alone; and docs/cryptographic-inventory.md says where the verdict comes
from.
tests/test_composite.py runs the 31 cases and the 210 vectors through
kern.composite.ed25519_verify, which computes the rule.
"""

from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path

import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))

import ed25519_reference as ed
from kern import composite, schemas
from kern.evm import execute_precompile

VECTORS = ROOT / "tests" / "vectors"
EDGE = json.loads((VECTORS / "kern" / "ed25519_edge_cases.json").read_text(encoding="utf-8"))
KEPT = json.loads((VECTORS / "kern" / "precompile_0x01.json").read_text(encoding="utf-8"))
WYCHEPROOF = json.loads((VECTORS / "wycheproof" / "ed25519_test.json").read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(json.loads((VECTORS / "kern" / "profile.json").read_text(encoding="utf-8"))["network_id"])
INVENTORY = ROOT / "docs" / "cryptographic-inventory.md"
H = bytes.fromhex
GAS = 10_000
COST = 1_000                                    # what every precompile takes, whatever its input


def held(c: dict) -> bool:
    """Whether the input of the precompile can hold the key and the signature of a case."""
    return len(H(c["public_key"])) == 32 and len(H(c["signature"])) == 64


CASES = {c["name"]: c for c in EDGE["cases"]}
HELD = [c["name"] for c in EDGE["cases"] if held(c)]          # the 27 cases that have a twin
OF_32_BYTES = [(t, group["publicKey"]["pk"]) for group in WYCHEPROOF["testGroups"] for t in group["tests"]
               if len(H(t["msg"])) == 32]


def twins() -> dict[str, dict]:
    """The twins of the kept file, by the name of their case."""
    return {twin["name"]: twin for twin in KEPT["twins"]}


def input_of(message: bytes, public_key: bytes, signature: bytes) -> bytes:
    return message + public_key + signature                   # bytes 0..32, 32..64 and 64..128


def twin_input(name: str) -> bytes:
    twin = twins()[name]
    return input_of(H(twin["message"]), H(twin["public_key"]), H(twin["signature"]))


def answer(public_key: bytes, valid: bool) -> bytes:
    """What the precompile returns: 12 zero bytes and the address of the key
    inside the machine (note, section 8), or 32 zero bytes."""
    return (bytes(12) + schemas.evm_signer_address(NETWORK, public_key)) if valid else bytes(32)


# ---------------------------------------------------------------------------
# The twins
# ---------------------------------------------------------------------------

def test_the_27_cases_the_input_can_hold_have_a_twin_each():
    assert len(EDGE["cases"]) == 31 and len(HELD) == 27
    assert sorted(set(CASES) - set(HELD)) == ["public key of 31 bytes", "public key of 33 bytes",
                                              "signature of 63 bytes", "signature of 65 bytes"]
    # No case has a message of 32 bytes: the shortest has 4, the longest 18.
    lengths = {len(H(c["message"])) for c in EDGE["cases"]}
    assert (min(lengths), max(lengths)) == (4, 18)
    assert list(twins()) == HELD
    assert [name for name in HELD if CASES[name]["valid"]] == ["honest"]
    assert sum(CASES[name]["lenient"] for name in HELD) == 17


def test_the_kept_file_is_what_the_reference_builds():
    """tests/ed25519_reference.py draws nothing at random: it builds the
    file again, to the last value, on the network of the vectors of the
    profile."""
    assert KEPT == ed.build_precompile_document(NETWORK)
    assert KEPT["network_id"] == NETWORK.hex() and len(KEPT["twins"]) == 27
    assert [{name: twin[name] for name in ("name", "public_key", "message", "signature", "comment")}
            for twin in KEPT["twins"]] == ed.build_twins()


def test_a_twin_is_built_as_its_case_is():
    """With its message left as it is, the builder of the twins gives the
    27 cases as build_cases gives them: the construction is the same, and
    only the message changes."""
    assert ed.build_twins(lambda message: message) == [c for c in ed.build_cases() if held(c)]


@pytest.mark.parametrize("name", HELD)
def test_each_twin_keeps_the_two_verdicts_of_its_case(name):
    case, twin = CASES[name], twins()[name]
    assert len(H(twin["message"])) == 32
    assert (twin["public_key"], twin["comment"]) == (case["public_key"], case["comment"])
    public_key, message, signature = H(twin["public_key"]), H(twin["message"]), H(twin["signature"])
    assert ed.strict_verify(public_key, message, signature) == twin["valid"] == case["valid"]
    assert ed.lenient_verify(public_key, message, signature) == twin["lenient"] == case["lenient"]


# ---------------------------------------------------------------------------
# Through the precompile
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", HELD)
def test_precompile_0x01_gives_each_twin_the_verdict_of_its_case(name):
    result = execute_precompile(NETWORK, 0x01, twin_input(name), gas=GAS)
    assert result.success and result.gas_remaining == GAS - COST
    assert result.return_data == answer(H(twins()[name]["public_key"]), CASES[name]["valid"])
    assert result.return_data == H(twins()[name]["answer"])


def test_three_wycheproof_vectors_have_a_message_of_32_bytes():
    assert sum(len(group["tests"]) for group in WYCHEPROOF["testGroups"]) == WYCHEPROOF["numberOfTests"] == 210
    assert [(t["tcId"], t["result"]) for t, _ in OF_32_BYTES] == [(84, "valid"), (85, "invalid"), (99, "valid")]
    assert all(len(H(t["sig"])) == 64 and len(H(public_key)) == 32 for t, public_key in OF_32_BYTES)


@pytest.mark.parametrize("vector, public_key", OF_32_BYTES, ids=[f"tcId {t['tcId']}" for t, _ in OF_32_BYTES])
def test_precompile_0x01_gives_the_wycheproof_vectors_of_32_byte_messages_their_result(vector, public_key):
    key = H(public_key)
    result = execute_precompile(NETWORK, 0x01, input_of(H(vector["msg"]), key, H(vector["sig"])), gas=GAS)
    assert result.success and result.gas_remaining == GAS - COST
    assert result.return_data == answer(key, vector["result"] == "valid")


def equation_only(self, smessage, signature=None, *args, **kwargs):
    """A verification that checks [S]B = R + [k]A and nothing else: the
    points decoded leniently, S as it comes, no order looked at."""
    public_key = bytes(self)
    a, r = ed.decode_leniently(public_key), ed.decode_leniently(signature[:32])
    s, k = int.from_bytes(signature[32:], "little"), ed.challenge(signature[:32], public_key, smessage)
    if a is None or r is None or ed.mul(s, ed.B) != ed.add(r, ed.mul(k, a)):
        raise BadSignatureError("the equation does not hold")
    return smessage


def test_precompile_0x01_gives_the_verdict_of_the_rule_whatever_the_library_answers(monkeypatch):
    """What a library answers is a test of conformance, never the
    specification (note, section 2.5). With a verification that checks the
    equation alone, the verdict of the precompile on each twin is still the
    one of the rule: R and S are checked above the library, and the key
    apart from the verification, as a point of the subgroup of prime
    order."""
    monkeypatch.setattr(VerifyKey, "verify", equation_only)
    accepted = []
    for name in HELD:
        twin = twins()[name]
        try:
            VerifyKey(H(twin["public_key"])).verify(H(twin["message"]), H(twin["signature"]))
            accepted.append(name)
        except BadSignatureError:
            pass
    # Such a library takes 20 of the 27: the 17 a lenient verifier takes, the twin whose S is not
    # reduced, and the two whose R is the identity written another way.
    assert len(accepted) == 20
    assert set(accepted) - {name for name in HELD if CASES[name]["lenient"]} == {
        "S plus the group order", "honest key, R is the identity written as p + 1",
        "honest key, R is the identity with the sign bit set"}
    for name in HELD:
        result = execute_precompile(NETWORK, 0x01, twin_input(name), gas=GAS)
        assert result.return_data == answer(H(twins()[name]["public_key"]), CASES[name]["valid"]), name


def test_the_kept_inputs_of_another_length_begin_or_end_a_valid_one():
    """One byte short of the input of the honest twin, and that input with
    one byte after it: what differs from an input that is answered with an
    address is the length."""
    honest = twin_input("honest")
    assert execute_precompile(NETWORK, 0x01, honest, gas=GAS).return_data != bytes(32)
    assert [H(kept["input"]) for kept in KEPT["lengths"]] == [honest[:127], honest + bytes(1)]
    assert [len(H(kept["input"])) for kept in KEPT["lengths"]] == [127, 129]


@pytest.mark.parametrize("kept", KEPT["lengths"], ids=[kept["name"] for kept in KEPT["lengths"]])
def test_precompile_0x01_answers_an_input_of_another_length_as_a_refused_signature(kept):
    result = execute_precompile(NETWORK, 0x01, H(kept["input"]), gas=GAS)
    assert result.success and result.gas_remaining == GAS - COST
    assert result.return_data == H(kept["answer"]) == bytes(32)


def test_precompile_0x01_judges_an_input_of_another_length_on_its_length_alone(monkeypatch):
    """The rule is asked about an input of 128 bytes, and about no other,
    whatever it begins with; the gas is the same. Every length up to 400
    is tried, and some around 4,096 and far beyond."""
    asked = []
    monkeypatch.setattr(composite, "ed25519_verify", lambda *given: asked.append(given) or True)
    honest = twin_input("honest")
    for length in (*range(401), 4_095, 4_096, 4_097, 4_224, 8_192, 65_536, 131_072):
        asked.clear()
        result = execute_precompile(NETWORK, 0x01, (honest * 1_024)[:length], gas=GAS)
        assert result.success and result.gas_remaining == GAS - COST, length
        assert (result.return_data != bytes(32), len(asked)) == ((True, 1) if length == 128 else (False, 0)), length


# ---------------------------------------------------------------------------
# What the inventory says of it
# ---------------------------------------------------------------------------

def _section(text: str, heading: str) -> str:
    start = text.index("\n" + heading) + 1
    end = text.find("\n### ", start + len(heading))
    return text[start:end if end >= 0 else len(text)]


def _imports_pynacl(path: Path) -> bool:
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import) and any(alias.name.split(".")[0] == "nacl" for alias in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and node.level == 0 and (node.module or "").split(".")[0] == "nacl":
            return True
    return False


def test_the_inventory_says_where_precompile_0x01_takes_its_verdict():
    """docs/cryptographic-inventory.md, section 1.1, says where each
    signature is checked: the precompile asks the function of the rule, in
    kern/composite.py, which section 1.7 says the precompile applies to an
    input of exactly 128 bytes. Its
    section 1.5 names, for PyNaCl, the files that import it, and no other."""
    text = INVENTORY.read_text(encoding="utf-8")
    assert ("a contract of the Mini-EVM can submit an Ed25519 signature to precompile 0x01. "
            "`_precompile_ecrecover`, in `kern/evm/frames.py`, asks `ed25519_verify` in "
            "[`kern/composite.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/composite.py) "
            "for the verdict of the rule of section 2.5 of the "
            "[design note on hybrid signatures](hybrid-signatures.md).") in _section(text, "### 1.1 Signatures")
    assert ("The module also holds the rule for Ed25519, which precompile 0x01 applies (section 2.5 of the same "
            "note) to an input of exactly 128 bytes, and to no other length; Ed25519 comes from PyNaCl."
            ) in _section(text, "### 1.7 ")
    row = next(line for line in _section(text, "### 1.5 Libraries").splitlines() if line.startswith("| PyNaCl"))
    importing = sorted(path.relative_to(ROOT).as_posix()
                       for package in ("kern", "kern_explorer") for path in sorted((ROOT / package).rglob("*.py"))
                       if _imports_pynacl(path))
    assert sorted(re.findall(r"`(kern[\w/]*\.py)`", row)) == importing == ["kern/composite.py"]
