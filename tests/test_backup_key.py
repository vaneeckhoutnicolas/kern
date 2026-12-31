# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The backup key of an identity, in kern.keys.

The seventh version of docs/hybrid-signatures.md gives every identity a
backup key: a public key of SLH-DSA-SHAKE-192s (FIPS 205), which rests on
the hash function alone. One seed gives it, for one network, with the
hybrid key; the address of the account is the hash of both keys.

What these tests hold, beside those of tests/test_keys.py:

- the backup key is the key FIPS 205 builds from three outputs of the
  derivation, and the address commits to it;
- a key pair builds it once, and only when it is asked for;
- kern.keys takes from kern.slhdsa the key generation, for the backup key
  and for the two keys of an emergency, and the signature and the
  verification of the standard, in the purposes of each key alone.

The node uses these modules.
"""

from __future__ import annotations

import ast
import hashlib
import hmac
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import profile_reference as ref
from kern import keys, slhdsa

VECTORS = json.loads(ref.VECTORS.read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(VECTORS["network_id"])
OTHER = bytes(range(0xC0, 0xE0))
SEED = bytes(range(32))
H = bytes.fromhex
S, F = "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f"
NAMES = ("slhdsa192s-sk-seed", "slhdsa192s-sk-prf", "slhdsa192s-pk-seed")


def _counted(monkeypatch) -> list[tuple]:
    """Every call kern.keys makes to the key generation of kern.slhdsa."""
    calls: list[tuple] = []
    real = slhdsa.keygen

    def keygen(*args):
        calls.append(args)
        return real(*args)

    monkeypatch.setattr(keys.slhdsa, "keygen", keygen)
    return calls


# ---------------------------------------------------------------------------
# What the backup key is
# ---------------------------------------------------------------------------

def test_the_backup_key_is_the_public_key_fips_205_builds_from_three_outputs():
    assert [d["network_id"] for d in VECTORS["derivation"]] == [NETWORK.hex(), OTHER.hex()]
    for d in VECTORS["derivation"]:
        seed, network = H(d["seed"]), H(d["network_id"])
        prk = hmac.new(bytes(64), seed, hashlib.sha512).digest()
        values = []
        for name in NAMES:
            info = b"KERN-KEY-DERIVATION-V2" + b"\x01" + network + name.encode()
            values.append(hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:24])
            assert keys._output(prk, keys._info(network, name), 24) == values[-1]
        assert [c["output"] for c in d["components"][3:]] == [value.hex() for value in values]
        secret_key, public_key = slhdsa.keygen(S, *values)
        pair = keys.Keypair(seed, network)
        assert pair.backup_key == public_key == H(d["backup_public_key"])
        assert len(pair.backup_key) == keys.BACKUP_KEY_BYTES == slhdsa.sizes(S)[0] == 48
        # PK.seed, then PK.root: the first half is the third output, the second is the root
        # of the one tree of the top layer, which depends on the three of them.
        assert pair.backup_key[:24] == values[2] and pair.backup_key[24:] not in values
        assert secret_key == values[0] + values[1] + pair.backup_key
        assert pair._backup_values == tuple(values)
        # The key of the other parameter set, from the same three values, is another key.
        assert slhdsa.keygen(F, *values)[1] != pair.backup_key


def test_the_address_of_an_identity_commits_to_its_two_keys():
    for d in VECTORS["derivation"]:
        seed, network = H(d["seed"]), H(d["network_id"])
        pair = keys.Keypair(seed, network)
        digest = hashlib.sha3_384(bytes([len("kern.addr")]) + b"kern.addr" + network
                                  + b"\x01" + pair.public_key + pair.backup_key).digest()
        assert pair.address == d["address"] == keys.address_from_hash(network, digest)
        assert pair.address == ref.account_address(network, pair.public_key, pair.backup_key)
        assert keys.hash_from_address(network, pair.address) == digest
        assert len(pair.public_key + pair.backup_key) == 2049 + 48
    # The same hybrid key with the backup key of another identity: another address.
    here, there = keys.Keypair(SEED, NETWORK), keys.Keypair(bytes(32), NETWORK)
    assert keys.account_address(NETWORK, here.public_key, there.backup_key) not in (here.address, there.address)
    assert keys.account_address(NETWORK, there.public_key, here.backup_key) not in (here.address, there.address)
    # And the address of the hybrid key alone, the one of the sixth version, is not this one.
    sixth = keys.address_from_hash(NETWORK, keys.H("kern.addr", NETWORK, b"\x01" + here.public_key))
    assert sixth != here.address and len(sixth) == len(here.address) == 75


def test_the_two_keys_of_an_emergency_are_those_of_the_vectors():
    """The same seed gives two more keys, for an emergency: the vectors
    fix them, with the scheme numbers 2 and 3 in the info of their
    expansion, and kern.keys derives them under those numbers alone
    (tests/test_emergency_keys.py)."""
    for d in VECTORS["derivation"]:
        network = H(d["network_id"])
        assert [(e["scheme"], e["parameter_set"]) for e in d["emergency_keys"]] == [(2, S), (3, F)]
        account, validator = d["emergency_keys"]
        # Scheme 2 expands the names of the backup key under another scheme number: one
        # byte of the info differs, and every output with it.
        for mine, theirs in zip(d["components"][3:], account["components"]):
            assert mine["name"] == theirs["name"]
            differing = [i for i, (a, b) in enumerate(zip(H(mine["info"]), H(theirs["info"]))) if a != b]
            assert differing == [22] and (H(mine["info"])[22], H(theirs["info"])[22]) == (1, 2)
            assert mine["output"] != theirs["output"]
        assert [c["name"] for c in validator["components"]] == [
            "slhdsa192f-sk-seed", "slhdsa192f-sk-prf", "slhdsa192f-pk-seed"]
        assert all(H(c["info"])[22] == 3 for c in validator["components"])
        public_keys = [d["backup_public_key"], account["public_key"], validator["public_key"]]
        assert len(set(public_keys)) == 3 and all(len(H(key)) == 48 for key in public_keys)
        # Under scheme 1 the module knows the six components of scheme 1, and no other.
        for name in ("slhdsa192f-sk-seed", "slhdsa192f-sk-prf", "slhdsa192f-pk-seed", "slhdsa192s", "slhdsa192s-sk"):
            with pytest.raises(ValueError):
                keys._info(network, name)
        assert all(keys._info(network, c["name"])[22] == keys.SCHEME == 1 for c in d["components"])
        for emergency in (account, validator):
            assert keys.emergency_public_key(H(d["seed"]), network, emergency["scheme"]) == H(emergency["public_key"])


# ---------------------------------------------------------------------------
# When it is built
# ---------------------------------------------------------------------------

def test_a_key_pair_builds_its_backup_key_once_and_only_when_asked(monkeypatch):
    """Building it computes one tree of SLH-DSA-SHAKE-192s. A key pair that
    only signs never pays for it."""
    calls = _counted(monkeypatch)
    pair = keys.Keypair(SEED, NETWORK)
    signature = pair.sign(b"a statement", "kern.tx")
    assert keys.verify(pair.public_key, b"a statement", signature, "kern.tx", pair.network_id)
    assert calls == []                                   # created, asked for its key, signed: nothing built
    backup_key = pair.backup_key
    assert len(calls) == 1 and calls[0][0] == S and [len(value) for value in calls[0][1:]] == [24, 24, 24]
    address = pair.address
    assert (pair.backup_key, pair.address, repr(pair)) == (backup_key, address, f"<Keypair {address}>")
    assert len(calls) == 1                               # kept: the address did not build it again
    # Asked for its address first, a key pair builds its backup key for it, once.
    other = keys.Keypair(SEED, OTHER)
    assert other.address != address and other.backup_key != backup_key and len(calls) == 2
    # Two key pairs of one seed share nothing: each builds its own.
    again = keys.Keypair(SEED, NETWORK)
    assert again.backup_key == backup_key and len(calls) == 3


def test_a_backup_key_that_cannot_be_built_is_an_error_and_not_another_key(monkeypatch):
    pair = keys.Keypair(SEED, NETWORK)

    def fails(*args):
        raise RuntimeError("no key generation")

    monkeypatch.setattr(keys.slhdsa, "keygen", fails)
    for name in ("backup_key", "address"):
        with pytest.raises(RuntimeError):
            getattr(pair, name)
    with pytest.raises(RuntimeError):
        repr(pair)
    monkeypatch.undo()
    assert pair.backup_key == H(VECTORS["derivation"][0]["backup_public_key"])      # nothing wrong was kept
    assert pair.address == VECTORS["derivation"][0]["address"]


# ---------------------------------------------------------------------------
# What kern.keys takes from kern.slhdsa
# ---------------------------------------------------------------------------

def test_the_module_takes_the_functions_of_fips_205_and_signs_in_the_purposes_of_each_key():
    """Read from its source. kern.keys takes from kern.slhdsa its two
    parameter sets, the key generation, the signature and the verification
    of the pure mode, and nothing else. A hybrid key signs in no purpose
    of a backup key, and no hybrid signature verifies there."""
    tree = ast.parse(Path(keys.__file__).read_text(encoding="utf-8"))
    taken = sorted({node.attr for node in ast.walk(tree)
                    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                    and node.value.id == "slhdsa"})
    assert taken == ["SLH_DSA_SHAKE_192F", "SLH_DSA_SHAKE_192S", "keygen", "sign", "verify"]
    assert keys._BACKUP_PARAMETER_SET == slhdsa.SLH_DSA_SHAKE_192S == S == ref.BACKUP_PARAMETER_SET
    assert keys._BACKUP_COMPONENTS == NAMES == ref.BACKUP_COMPONENTS
    # Three places build a key pair: the property that builds the backup key, the public key of an
    # emergency, and the key pair of a key that signs. One signs, and one verifies.
    def callers(name: str) -> list[str]:
        return sorted(function.name for function in ast.walk(tree) if isinstance(function, ast.FunctionDef)
                      for node in ast.walk(function)
                      if isinstance(node, ast.Attribute) and node.attr == name
                      and isinstance(node.value, ast.Name) and node.value.id == "slhdsa")
    assert callers("keygen") == ["_pair", "backup_key", "emergency_public_key"]
    assert callers("sign") == ["sign"] and callers("verify") == ["_verify_hash"]
    # A hybrid key signs in none of the three purposes of a backup key, and the profile
    # verifies no signature there.
    pair = keys.Keypair(SEED, NETWORK)
    for purpose in keys.BACKUP_PURPOSES:
        with pytest.raises(ValueError):
            pair.sign(b"a statement", purpose)
    text = keys.__doc__ or ""
    assert "A backup key sleeps while all is well" in text and "the only one that imports that module" in text
