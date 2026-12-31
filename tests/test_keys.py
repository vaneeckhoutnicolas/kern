# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""kern.keys against the reference vectors of the signature profile.

kern.keys is the profile of docs/hybrid-signatures.md over the mechanism of
kern.composite: one hash function and its domains, canonical JSON, Merkle
trees, key derivation for one network, the backup key of an identity,
signing contexts, the text forms of keys and signatures, addresses. These
tests hold it to the vectors of
tests/vectors/kern, which two reference programs already reproduce
(tests/profile_reference.py, and profile_check.go with the Go standard
library), and to what the note says in words: what is refused, and that no
component key is ever handed out.

The node uses the module.
"""

from __future__ import annotations

import hashlib
import hmac
import inspect
import json
import re
import sys
from pathlib import Path

import pytest
from nacl.signing import SigningKey

sys.path.insert(0, str(Path(__file__).resolve().parent))

import p384_reference as p384
import profile_reference as ref
from kern import composite, keys

ROOT = Path(__file__).resolve().parent.parent
NOTE = (ROOT / "docs" / "hybrid-signatures.md").read_text(encoding="utf-8")
VECTORS = json.loads(ref.VECTORS.read_text(encoding="utf-8"))
SIGNED = json.loads(ref.SIGNATURES.read_text(encoding="utf-8"))
P384 = json.loads((ref.VECTORS.parent / "p384_edge_cases.json").read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(VECTORS["network_id"])
OTHER = bytes(range(0xC0, 0xE0))
SEED = bytes(range(32))
H = bytes.fromhex
MLDSA_KEY = composite.MLDSA_PUBLIC_KEY_BYTES


def _pattern(size: int, factor: int, offset: int) -> bytes:
    return bytes((factor * i + offset) % 256 for i in range(size))


def _refuses(function, *args) -> bool:
    """True if the call raises ValueError: the way these functions refuse."""
    try:
        function(*args)
    except ValueError:
        return True
    return False


def _table_after(sentence: str) -> list[str]:
    """The names in the first column of the table that follows `sentence`
    in the note."""
    names = []
    for line in NOTE.split(sentence, 1)[1].lstrip("\n").split("\n"):
        if not line.startswith("|"):
            break
        names += re.findall(r"^\| `(kern\.[a-z0-9_.]+)` \|", line)
    return names


# ---------------------------------------------------------------------------
# Sizes and names
# ---------------------------------------------------------------------------

def test_the_sizes_and_the_names_are_those_of_the_note():
    assert (keys.SCHEME, keys.NETWORK_ID_BYTES, keys.SEED_BYTES, keys.HASH_BYTES) == (1, 32, 32, 48)
    assert (keys.PUBLIC_KEY_BYTES, keys.SIGNATURE_MIN_BYTES, keys.SIGNATURE_MAX_BYTES) == (2049, 3317, 3412)
    assert (keys.PUBLIC_KEY_TEXT_PREFIX, keys.PUBLIC_KEY_TEXT_CHARACTERS) == ("kpk1.", 2737)
    assert (keys.SIGNATURE_TEXT_PREFIX, keys.SIGNATURE_TEXT_MIN_CHARACTERS,
            keys.SIGNATURE_TEXT_MAX_CHARACTERS) == ("ksig1.", 4429, 4556)
    # The number of characters of base64 without padding, for the sizes of the profile.
    assert ref.text_characters("kpk1.", 2049) == 2737
    assert (ref.text_characters("ksig1.", 3317), ref.text_characters("ksig1.", 3412)) == (4429, 4556)
    assert (keys.ADDRESS_PREFIX, keys.ADDRESS_CHARACTERS) == (bytes.fromhex("7b0339"), 75)
    assert (keys.BACKUP_KEY_BYTES, keys.BACKUP_KEY_TEXT_PREFIX, keys.BACKUP_KEY_TEXT_CHARACTERS) == (48, "kbk1.", 69)
    assert keys.BACKUP_KEY_BYTES == ref.BACKUP_KEY_BYTES
    for stated in ("(2,737 characters)", "(4,429 to 4,556 characters)", "`kpk1.`", "`ksig1.`", "`0x7b0339`",
                   "an address has 75 characters and begins with `kn1`",
                   "| `kbk1.` | The backup key of an identity of scheme 1 | 48 | 69 |"):
        assert stated in NOTE, stated
    # The purposes and the 27 domains, in the order of the tables of the note. The first
    # seven purposes are those of a hybrid key, the next two those of a backup key: the
    # nine of the table of section 6.2. The withdrawal of a declaration, the vote for the
    # exit and the proof of a backup key follow them (tests/test_hash_keys.py).
    assert list(keys.PURPOSES[:9]) == _table_after("| Purpose | Signed object |\n|---|---|") == list(ref.PURPOSES[:9])
    assert keys.PURPOSES == ref.PURPOSES and keys.PURPOSES[9:] == ("kern.withdraw", "kern.exit",
                                                                                  "kern.possess")
    assert len(keys.PURPOSES) == 12 and keys.HYBRID_PURPOSES + keys.BACKUP_PURPOSES[:2] == keys.PURPOSES[:9]
    assert keys.BACKUP_PURPOSES == ("kern.rescue", "kern.emergency", "kern.possess") == tuple(ref.BACKUP_PURPOSES)
    assert keys.HYBRID_PURPOSES == tuple(ref.HYBRID_PURPOSES) and len(keys.HYBRID_PURPOSES) == 7
    assert list(keys.BYTE_DOMAINS) == _table_after("Domains whose data is a string of bytes:\n\n"
                                                   "| Domain | Data | What the hash is |\n|---|---|---|")
    assert list(keys.OBJECT_DOMAINS) == _table_after("Domains whose data is an object:\n\n"
                                                     "| Domain | Object | Fields |\n|---|---|---|")
    assert (len(keys.BYTE_DOMAINS), len(keys.OBJECT_DOMAINS), len(keys.DOMAINS)) == (17, 10, 27)
    assert keys.DOMAINS == set(keys.BYTE_DOMAINS) | set(keys.OBJECT_DOMAINS)
    # Every domain the module itself hashes under is one of them.
    used = set(re.findall(r'H\("(kern\.[a-z0-9_.]+)"', Path(keys.__file__).read_text(encoding="utf-8")))
    assert used == {"kern.merkle.empty", "kern.merkle.leaf", "kern.merkle.node",
                    "kern.addr", "kern.addr.contract", "kern.checksum"}
    assert used <= keys.DOMAINS


# ---------------------------------------------------------------------------
# Canonical JSON
# ---------------------------------------------------------------------------

def test_canonical_json_is_the_one_of_the_vectors():
    for entry in VECTORS["canonical_json"]:
        encoding = H(entry["encoding"])
        assert keys.canonical_json(entry["value"]) == encoding
        assert keys.decode_canonical(encoding) == entry["value"]
    for entry in VECTORS["objects"]:
        assert keys.canonical_json(entry["object"]) == H(entry["encoding"]), entry["domain"]
        assert keys.decode_canonical(H(entry["encoding"])) == entry["object"]
    assert keys.canonical_json({"b": {"d": 1, "c": 2}, "a": "é/"}) == '{"a":"é/","b":{"c":2,"d":1}}'.encode()


def test_bytes_that_are_not_the_canonical_encoding_are_refused():
    assert len(VECTORS["not_canonical"]) == 24
    for entry in VECTORS["not_canonical"]:
        assert _refuses(keys.decode_canonical, H(entry["bytes"])), entry["why"]
    for not_bytes in ('{"a":1}', None, 5, bytearray(b'{"a":1}'), ["a"]):
        assert _refuses(keys.decode_canonical, not_bytes), not_bytes


def _nested(depth: int, opening: bytes = b"[", closing: bytes = b"]", inside: bytes = b"") -> bytes:
    return opening * depth + inside + closing * depth


def test_arrays_and_objects_are_nested_64_deep_at_most(monkeypatch):
    """A limit of the implementation, which the note does not set: the same
    bytes must get the same answer whatever interpreter decodes them, so the
    bound is counted on the bytes and never left to the decoder."""
    assert keys.MAX_NESTING == 64
    shapes = ((b"[", b"]", b""), (b'{"a":', b"}", b"1"), (b'[{"a":', b"}]", b"[]"))
    for opening, closing, inside in shapes:
        levels = opening.count(b"[") + opening.count(b"{")
        extra = inside.count(b"[")
        deepest = _nested((64 - extra) // levels, opening, closing, inside)
        value = keys.decode_canonical(deepest)
        assert keys.canonical_json(value) == deepest
        too_deep = _nested((64 - extra) // levels + 1, opening, closing, inside)
        assert _refuses(keys.decode_canonical, too_deep), opening
    # The same bound when encoding: 64 arrays inside one another, then 65.
    value: list = []
    for _ in range(63):
        value = [value]
    assert keys.canonical_json(value) == _nested(64)
    assert _refuses(keys.canonical_json, [value])
    assert _refuses(keys.canonical_json, {"a": value})
    # Brackets inside a string are not nesting, whatever surrounds them.
    brackets = "[" * 200 + "{" * 200
    for text in (brackets, '"' + brackets, "\\" + brackets, brackets + "\\", '\\"' + brackets + '"'):
        for held in ([text], {text: text}, [[text], {"a": text}]):
            assert keys.decode_canonical(keys.canonical_json(held)) == held
    # Many arrays side by side are not deep either.
    wide = [[[]] for _ in range(500)]
    assert keys.decode_canonical(keys.canonical_json(wide)) == wide
    # A string that ends with a reverse solidus does not hide what follows it.
    assert keys.decode_canonical(b'["\\\\",' + _nested(63) + b"]") == ["\\", keys.decode_canonical(_nested(63))]
    assert _refuses(keys.decode_canonical, b'["\\\\",' + _nested(64) + b"]")

    # A quotation mark that is never closed opens a string that runs to the end: what
    # follows it is not nesting, and the count stays one pass over the bytes.
    keys._check_nesting(b"[" * 60 + b'"' + b"[" * 70)
    keys._check_nesting(b"[" * 60 + b'"' + b'\\"[' * 70 + b"\\")
    assert _refuses(keys.decode_canonical, b"[" * 60 + b'"' + b"[" * 70)        # not JSON, for another reason

    # The decoder of the standard library is never given more than 64 levels: the count
    # is made first, on the bytes, well formed or not.
    def never(*args, **kwargs):
        raise AssertionError("decoded before the nesting was counted")

    monkeypatch.setattr(keys.json, "loads", never)
    for data in (_nested(65), _nested(1000), b"[" * 65, b"{" * 65, b'[{"a":' * 33,
                 b'["\\\\",' + _nested(64) + b"]", b'["[",' + _nested(64) + b"]",
                 b'"' + b"[" * 10 + b'"' + b"[" * 65, b"]" * 10 + b"[" * 75,
                 b"[" * 65 + b'"an open string'):
        assert _refuses(keys.decode_canonical, data), data[:20]


def test_values_without_a_canonical_form_are_refused():
    for value in (None, 1.5, float("nan"), float("inf"), 2**63, -(2**63) - 1, {"a": None}, [1.0], "\ud800",
                  {1: 2}, b"bytes", (1, 2), {"a": {"b": [{1}]}}, {"a": bytearray(b"x")}):
        assert _refuses(keys.canonical_json, value), repr(value)
    assert keys.canonical_json([2**63 - 1, -(2**63), True, False]) == b"[9223372036854775807,-9223372036854775808,true,false]"


# ---------------------------------------------------------------------------
# Hash, Merkle trees
# ---------------------------------------------------------------------------

def test_the_hash_is_the_one_of_the_vectors():
    for entry in VECTORS["hash"]:
        network = H(entry["network_id"]) if "network_id" in entry else NETWORK
        digest = keys.H(entry["domain"], network, H(entry["data"]))
        assert digest.hex() == entry["digest"] and len(digest) == 48
    for entry in VECTORS["objects"]:
        assert keys.H(entry["domain"], NETWORK, keys.canonical_json(entry["object"])).hex() == entry["digest"]
    # SHA3-384( len(domain) || domain || network_id || data ), for every domain.
    for domain in sorted(keys.DOMAINS):
        expected = hashlib.sha3_384(bytes([len(domain)]) + domain.encode() + NETWORK + b"data").digest()
        assert keys.H(domain, NETWORK, b"data") == expected == ref.H(domain, NETWORK, b"data")
        assert keys.H(domain, OTHER, b"data") != expected


def test_a_hash_under_another_name_is_not_a_hash_of_the_protocol():
    for domain in ("kern.other", "kern.tx ", "KERN.TX", "", "tx", b"kern.tx", None, "kern.header", "kern.rotate"):
        with pytest.raises(ValueError):
            keys.H(domain, NETWORK, b"")                                            # type: ignore[arg-type]
    for network in (b"", bytes(31), bytes(33), NETWORK.hex(), None, bytearray(NETWORK)):
        with pytest.raises(ValueError):
            keys.H("kern.tx", network, b"")                                         # type: ignore[arg-type]
    for data in ("text", None, 5, bytearray(b"data"), ["a"]):
        with pytest.raises(TypeError):
            keys.H("kern.tx", NETWORK, data)                                        # type: ignore[arg-type]


def test_the_merkle_tree_is_the_one_of_the_vectors():
    assert [len(entry["items"]) for entry in VECTORS["merkle"]] == list(range(9))
    for entry in VECTORS["merkle"]:
        assert keys.merkle_root(NETWORK, [H(item) for item in entry["items"]]).hex() == entry["root"]
    # Beyond the vectors, the same root as the reference, which is written as the note is.
    items = [bytes([i]) * (i % 5) for i in range(40)]
    for n in (9, 15, 16, 17, 31, 32, 33, 40):
        assert keys.merkle_root(NETWORK, items[:n]) == ref.merkle_root(NETWORK, items[:n])
        assert keys.merkle_root(NETWORK, tuple(items[:n])) == ref.merkle_root(NETWORK, items[:n])
    # The order counts, nothing is repeated to fill a level, and a leaf is never taken for a node.
    a, b, c = (bytes([i]) * 48 for i in range(3))
    assert keys.merkle_root(NETWORK, [a, b]) != keys.merkle_root(NETWORK, [b, a])
    assert keys.merkle_root(NETWORK, [a, b, c]) != keys.merkle_root(NETWORK, [a, b, c, c])
    inner = keys.merkle_root(NETWORK, [a]) + keys.merkle_root(NETWORK, [b])
    assert keys.merkle_root(NETWORK, [inner]) != keys.merkle_root(NETWORK, [a, b])
    assert keys.merkle_root(OTHER, [a, b]) != keys.merkle_root(NETWORK, [a, b])
    for bad in (["text"], [a, None], [bytearray(a)]):
        with pytest.raises(TypeError):
            keys.merkle_root(NETWORK, bad)                                          # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Key derivation
# ---------------------------------------------------------------------------

def test_key_derivation_follows_the_vectors_step_by_step():
    assert [d["network_id"] for d in VECTORS["derivation"]] == [NETWORK.hex(), OTHER.hex()]
    for d in VECTORS["derivation"]:
        seed, network = H(d["seed"]), H(d["network_id"])
        prk = keys._prk(seed)
        assert prk.hex() == d["prk"]
        assert [c["name"] for c in d["components"]] == [
            "mldsa65", "ecdsap384", "ed25519-standalone",
            "slhdsa192s-sk-seed", "slhdsa192s-sk-prf", "slhdsa192s-pk-seed"]
        for c in d["components"]:
            # 32 bytes for the seed of ML-DSA and for contracts, 56 for the scalar of P-384,
            # 24 for each of the three values FIPS 205 builds the backup key from.
            size = 24 if c["name"].startswith("slhdsa192s-") else 56 if c["name"] == "ecdsap384" else 32
            assert keys._info(network, c["name"]).hex() == c["info"]
            assert keys._output(prk, keys._info(network, c["name"]), size).hex() == c["output"]
            # Each is the start of its own expansion: T(1) = HMAC-SHA-512(PRK, info || 0x01).
            expansion = hmac.new(prk, H(c["info"]) + b"\x01", hashlib.sha512).digest()
            assert expansion[:size].hex() == c["output"] and len(H(c["output"])) == size
        info = keys._info(network, "mldsa65")
        assert keys._output(prk, info) == keys._output(prk, info, 32)
        # The scalar of P-384: d = (c mod (n - 1)) + 1, the 56 bytes c read big-endian.
        (material,) = [H(c["output"]) for c in d["components"] if c["name"] == "ecdsap384"]
        scalar = keys._p384_scalar(material)
        assert scalar == int(d["ecdsap384_scalar"], 16) == p384.scalar_from_bytes(material)
        assert scalar == int.from_bytes(material, "big") % (p384.N - 1) + 1 and 1 <= scalar <= p384.N - 1
        assert H(d["composite_private"])[32:] == composite.p384_private_key(scalar)
        # What the module hands out: a key pair, its public key, its backup key and its address.
        pair = keys.Keypair(seed, network)
        assert pair.public_key == composite.public_key_from_private(H(d["composite_private"]))
        assert hashlib.sha3_384(pair.public_key[:MLDSA_KEY]).hexdigest() == d["mldsa65_public_key_sha3_384"]
        assert pair.public_key[MLDSA_KEY:].hex() == d["ecdsap384_public_key"] == p384.public_key(scalar).hex()
        assert hashlib.sha3_384(pair.public_key).hexdigest() == d["composite_public_key_sha3_384"]
        assert pair.backup_key.hex() == d["backup_public_key"] and len(pair.backup_key) == 48
        assert pair.address == d["address"] == keys.account_address(network, pair.public_key, pair.backup_key)
        assert pair.network_id == network and keys.public_key_is_valid(pair.public_key)
        assert keys.backup_key_is_valid(pair.backup_key)


def test_one_seed_gives_another_key_on_another_network():
    here, there = keys.Keypair(SEED, NETWORK), keys.Keypair(SEED, OTHER)
    assert here.public_key != there.public_key and here.address != there.address
    assert here.public_key[:MLDSA_KEY] != there.public_key[:MLDSA_KEY]
    assert here.public_key[MLDSA_KEY:] != there.public_key[MLDSA_KEY:]
    # The backup key too, in both of its halves: PK.seed, then PK.root.
    assert here.backup_key[:24] != there.backup_key[:24] and here.backup_key[24:] != there.backup_key[24:]
    again = keys.Keypair(SEED, NETWORK)
    # Deterministic: the same seed and network give the same three values.
    assert (again.public_key, again.backup_key, again.address) == (here.public_key, here.backup_key, here.address)
    assert keys.Keypair(bytes(32), NETWORK).public_key != here.public_key
    assert keys.Keypair(bytes(32), NETWORK).backup_key != here.backup_key
    for bad_seed in (b"", bytes(31), bytes(33), bytes(64), "text", None, bytearray(SEED)):
        with pytest.raises(ValueError):
            keys.Keypair(bad_seed, NETWORK)                                         # type: ignore[arg-type]
    for bad_network in (b"", bytes(31), bytes(33), NETWORK.hex(), None, "kern-devnet"):
        with pytest.raises(ValueError):
            keys.Keypair(SEED, bad_network)                                         # type: ignore[arg-type]
        with pytest.raises(ValueError):
            keys.contract_key(SEED, bad_network)                                    # type: ignore[arg-type]


def test_the_key_for_contracts_is_another_secret_than_the_account_key():
    for d in VECTORS["derivation"]:
        seed, network = H(d["seed"]), H(d["network_id"])
        outputs = {c["name"]: c["output"] for c in d["components"]}
        contract_seed = keys.contract_key(seed, network)
        assert contract_seed.hex() == outputs["ed25519-standalone"]
        assert bytes(SigningKey(contract_seed).verify_key).hex() == d["ed25519_standalone_public_key"]
        # Not a component of the account key, and not its seed.
        assert contract_seed.hex() not in d["composite_private"]
        assert contract_seed not in (seed, H(outputs["mldsa65"]), H(outputs["ecdsap384"])[:32])
        assert bytes(SigningKey(contract_seed).verify_key) not in keys.Keypair(seed, network).public_key
    assert VECTORS["evm"]["signer_public_key"] == VECTORS["derivation"][0]["ed25519_standalone_public_key"]


# ---------------------------------------------------------------------------
# Contexts and signatures
# ---------------------------------------------------------------------------

def test_a_context_is_purpose_zero_byte_network():
    assert [c["purpose"] for c in VECTORS["contexts"]] == list(keys.PURPOSES)
    for c in VECTORS["contexts"]:
        context = keys.signing_context(c["purpose"], NETWORK)
        assert context.hex() == c["context"] and context == c["purpose"].encode() + b"\x00" + NETWORK
        assert len(context) <= 48
    for bad in ("kern.vote", "kern.tx\x00", "KERN.TX", "", b"kern.tx", None, "kern.block", ["kern.tx"]):
        with pytest.raises(ValueError):
            keys.signing_context(bad, NETWORK)                                      # type: ignore[arg-type]
    for bad in (b"", bytes(31), bytes(33), NETWORK.hex(), None, bytearray(NETWORK)):
        with pytest.raises(ValueError):
            keys.signing_context("kern.tx", bad)                                    # type: ignore[arg-type]


def test_a_signature_holds_for_one_purpose_on_one_network():
    here, there = keys.Keypair(SEED, NETWORK), keys.Keypair(SEED, OTHER)
    message = b'{"kind":"example"}'
    for purpose in keys.HYBRID_PURPOSES:
        signature = here.sign(message, purpose)
        assert keys.SIGNATURE_MIN_BYTES <= len(signature) <= keys.SIGNATURE_MAX_BYTES
        for other in keys.PURPOSES:
            assert keys.verify(here.public_key, message, signature, other, NETWORK) == (other == purpose)
        assert not keys.verify(here.public_key, message, signature, purpose, OTHER)
        assert not keys.verify(there.public_key, message, signature, purpose, OTHER)
        assert not keys.verify(here.public_key, message + b" ", signature, purpose, NETWORK)
        # It is the composite signature of the message in the context of the purpose.
        assert composite.verify(here.public_key, message, signature, ref.signing_context(purpose, NETWORK))
        assert not composite.verify(here.public_key, message, signature)
    # The ML-DSA part is randomized: the bytes of a signature never identify what was signed.
    assert here.sign(message, "kern.tx") != here.sign(message, "kern.tx")
    # Nothing signed for one network is accepted on the other, by either key of the seed.
    elsewhere = there.sign(message, "kern.tx")
    assert keys.verify(there.public_key, message, elsewhere, "kern.tx", OTHER)
    assert not keys.verify(there.public_key, message, elsewhere, "kern.tx", NETWORK)
    assert not keys.verify(here.public_key, message, elsewhere, "kern.tx", NETWORK)
    assert not keys.verify(here.public_key, message, elsewhere, "kern.tx", OTHER)


def test_signing_outside_the_purposes_raises_and_verifying_answers_no():
    pair, message = keys.Keypair(SEED, NETWORK), b"a statement"
    signature = pair.sign(message, "kern.tx")
    for bad in ("kern.vote", "", "kern.tx\x00", b"kern.tx", None, "kern.block", ["kern.tx"]):
        with pytest.raises(ValueError):
            pair.sign(message, bad)                                                 # type: ignore[arg-type]
        assert not keys.verify(pair.public_key, message, signature, bad, NETWORK)   # type: ignore[arg-type]
    # The three purposes of a backup key are contexts of the profile, and not those of a
    # hybrid key: it does not sign in them, and no hybrid signature verifies in them,
    # not even one made in their context with the mechanism under the profile.
    for backup_purpose in keys.BACKUP_PURPOSES:
        context = keys.signing_context(backup_purpose, NETWORK)
        assert context == backup_purpose.encode() + b"\x00" + NETWORK
        with pytest.raises(ValueError):
            pair.sign(message, backup_purpose)
        assert not keys.verify(pair.public_key, message, signature, backup_purpose, NETWORK)
        forged = pair._key.sign(message, context)
        assert composite.verify(pair.public_key, message, forged, context)
        assert not keys.verify(pair.public_key, message, forged, backup_purpose, NETWORK)
    for bad in (b"", bytes(31), bytes(33), NETWORK.hex(), None, bytearray(NETWORK), "kern-devnet"):
        assert not keys.verify(pair.public_key, message, signature, "kern.tx", bad)  # type: ignore[arg-type]
    for bad in (None, "text", 5, bytearray(signature), signature[:-1], signature + b"\x00", b"",
                signature[:composite.MLDSA_SIGNATURE_BYTES], signature[composite.MLDSA_SIGNATURE_BYTES:]):
        assert not keys.verify(pair.public_key, message, bad, "kern.tx", NETWORK)   # type: ignore[arg-type]
        assert not keys.verify(bad, message, signature, "kern.tx", NETWORK)         # type: ignore[arg-type]
    assert not keys.verify(pair.public_key, "a statement", signature, "kern.tx", NETWORK)  # type: ignore[arg-type]
    for bad_message in ("text", None, bytearray(message)):
        with pytest.raises(TypeError):
            pair.sign(bad_message, "kern.tx")                                       # type: ignore[arg-type]
    assert keys.verify(pair.public_key, message, signature, "kern.tx", NETWORK)


@pytest.mark.parametrize("maker", ["python", "go"])
def test_the_signatures_of_both_programs_verify_through_the_profile(maker):
    public_key, message = H(SIGNED["public_key"]), H(SIGNED["message"])
    assert H(SIGNED["network_id"]) == NETWORK and H(SIGNED["seed"]) == SEED
    assert keys.Keypair(SEED, NETWORK).public_key == public_key          # the key of the first derivation
    assert [c["purpose"] for c in SIGNED[maker]] == list(keys.HYBRID_PURPOSES)
    for c in SIGNED[maker]:
        signature = H(c["signature"])
        for purpose in keys.PURPOSES:
            assert keys.verify(public_key, message, signature, purpose, NETWORK) == (purpose == c["purpose"])
        assert not keys.verify(public_key, message, signature, c["purpose"], OTHER)


def test_what_a_verifier_must_refuse_is_refused_through_the_profile():
    public_key, message = H(SIGNED["public_key"]), H(SIGNED["message"])
    assert len(SIGNED["invalid"]) == 19
    for c in SIGNED["invalid"]:
        key = H(c["public_key"]) if "public_key" in c else public_key
        assert not keys.verify(key, message, H(c["signature"]), "kern.tx", NETWORK), c["why"]


# ---------------------------------------------------------------------------
# Text forms
# ---------------------------------------------------------------------------

def _framed(size: int, factor: int, offset: int) -> bytes:
    """The bytes of a pattern, framed as a signature is (section 6.3)."""
    data = bytearray(_pattern(size, factor, offset))
    data[composite.MLDSA_SIGNATURE_BYTES:composite.MLDSA_SIGNATURE_BYTES + 2] = bytes(
        [0x30, size - composite.MLDSA_SIGNATURE_BYTES - 2])
    return bytes(data)


TEXT_KINDS = {
    "public_key": (_pattern, keys.public_key_text, keys.public_key_from_text),
    "signature": (_framed, keys.signature_text, keys.signature_from_text),
    "backup_key": (_pattern, keys.backup_key_text, keys.backup_key_from_text),
}


def test_a_key_and_a_signature_have_one_text():
    forms = VECTORS["text_forms"]
    assert [(e["kind"], e["factor"], e["offset"], e["bytes"]) for e in forms["accepted"]] == [
        (kind, *pattern) for kind in TEXT_KINDS for pattern in ref.TEXT_FORM_PATTERNS[kind]]
    for entry in forms["accepted"]:
        make, encode, decode = TEXT_KINDS[entry["kind"]]
        data = make(entry["bytes"], entry["factor"], entry["offset"])
        assert encode(data) == entry["text"] and decode(entry["text"]) == data
    # A public key: 2,049 bytes, 2,737 characters. A signature: from 4,429 to 4,556 characters.
    assert [len(e["text"]) for e in forms["accepted"][:10]] == [2737] * 4 + [4556] * 4 + [4429, 4554]
    # A backup key: 5 characters of prefix and 64 for 48 bytes, which leave no unused bit.
    assert [len(e["text"]) for e in forms["accepted"][10:]] == [69, 69, 69, 69]
    assert all(e["text"].startswith("kbk1.") and e["kind"] == "backup_key" for e in forms["accepted"][10:])
    # The texts of the key registry in the state vectors are read back the same way.
    registry = [s["state"]["keys"] for s in VECTORS["state"] if "keys" in s["state"]]
    entries = [entry for keys_of in registry for history in keys_of.values() for entry in history]
    assert all(set(entry) == {"from", "public_key", "backup_key"} for entry in entries)
    texts = {entry["public_key"] for entry in entries}
    assert len(texts) == 3
    for text in texts:
        assert keys.public_key_text(keys.public_key_from_text(text)) == text
    backup_texts = {entry["backup_key"] for entry in entries}
    assert len(backup_texts) == 3
    for text in backup_texts:
        assert keys.backup_key_text(keys.backup_key_from_text(text)) == text and len(text) == 69
    # A real key, its backup key and a real signature.
    pair = keys.Keypair(SEED, NETWORK)
    signature = pair.sign(b"a statement", "kern.tx")
    assert keys.public_key_from_text(keys.public_key_text(pair.public_key)) == pair.public_key
    assert keys.backup_key_from_text(keys.backup_key_text(pair.backup_key)) == pair.backup_key
    assert keys.signature_from_text(keys.signature_text(signature)) == signature
    for kind, size in (("public_key", 2049), ("backup_key", 48)):
        encode = TEXT_KINDS[kind][1]
        for bad in (bytes(size - 1), bytes(size + 1), b"", "text", None, bytearray(size)):
            with pytest.raises(ValueError):
                encode(bad)                                                         # type: ignore[arg-type]
    # A signature is written only when it is framed: its length in range, its ECDSA part
    # beginning with 0x30 and the number of bytes after it.
    for size in (3317, 3318, 3411, 3412):
        assert keys.signature_is_framed(_framed(size, 5, 1)) and ref.signature_is_framed(_framed(size, 5, 1))
    for bad in (_framed(3317, 5, 1)[:-1], _framed(3412, 5, 1) + b"\x00", _pattern(3412, 5, 1), bytes(3412),
                _framed(3412, 5, 1)[:3309] + b"\x31" + _framed(3412, 5, 1)[3310:], b"", "text", None,
                bytearray(_framed(3412, 5, 1)), signature[:3309]):
        assert not keys.signature_is_framed(bad)                                    # type: ignore[arg-type]
        with pytest.raises(ValueError):
            keys.signature_text(bad)                                                # type: ignore[arg-type]


def test_every_other_spelling_of_a_key_or_a_signature_is_refused():
    refused = VECTORS["text_forms"]["refused"]
    assert len(refused) == 65 and {e["kind"] for e in refused} == set(TEXT_KINDS)
    assert len({(e["kind"], e["why"]) for e in refused}) == 65
    # A public key of 2,049 bytes fills its characters: it has no spelling with an unused bit set.
    # A signature has six of its own: about its frame, and the lengths one byte out of range.
    assert [sum(e["kind"] == kind for e in refused) for kind in TEXT_KINDS] == [19, 26, 20]
    for entry in refused:
        for kind, (_, _, decode) in TEXT_KINDS.items():       # by the decoder of its kind, and by the two others
            assert _refuses(decode, entry["text"]), (entry["kind"], entry["why"], kind)
    for _, _, decode in TEXT_KINDS.values():
        for bad in (None, 5, b"kpk1.AAAA", ["kpk1."], bytearray(b"ksig1."), b"kbk1." + b"A" * 64):
            assert _refuses(decode, bad), bad
    # A text accepted for one kind is refused for the two others: a backup key is never
    # read as a public key, whatever follows its prefix.
    for entry in VECTORS["text_forms"]["accepted"]:
        for kind, (_, _, decode) in TEXT_KINDS.items():
            assert _refuses(decode, entry["text"]) == (kind != entry["kind"]), (entry["kind"], kind)
    # The prefix of an emergency key writes a key of the same size, and is not a backup key.
    body = keys.backup_key_text(_pattern(48, 7, 0))[len("kbk1."):]
    assert keys.backup_key_from_text("kbk1." + body) == _pattern(48, 7, 0)
    for prefix in ("kpk2.", "kpk3.", "kbk2.", "kbk1", "KBK1.", "kpk1."):
        assert _refuses(keys.backup_key_from_text, prefix + body), prefix


# ---------------------------------------------------------------------------
# Addresses
# ---------------------------------------------------------------------------

def test_an_address_is_75_characters_and_belongs_to_one_network():
    stated, key, backup = VECTORS["address"], _pattern(2049, 7, 3), _pattern(48, 11, 5)
    address = keys.account_address(NETWORK, key, backup)
    assert address == stated["address"] and len(address) == 75 and address.startswith("kn1")
    assert keys.account_address(OTHER, key, backup) == stated["address_other_network"] != address
    assert keys.hash_from_address(NETWORK, address).hex() == stated["hash"]
    assert keys.address_from_hash(NETWORK, H(stated["hash"])) == address
    # An address of another network fails its checksum.
    with pytest.raises(ValueError):
        keys.hash_from_address(NETWORK, stated["address_other_network"])
    with pytest.raises(ValueError):
        keys.hash_from_address(OTHER, address)
    # The hash covers the scheme number, the public key and the backup key, in that order,
    # under the domain of accounts.
    assert stated["hash"] == keys.H("kern.addr", NETWORK, b"\x01" + key + backup).hex()
    assert stated["hash"] != keys.H("kern.addr", NETWORK, b"\x01" + backup + key).hex()
    # The address commits to the backup key: another one, even by one bit, is another address,
    # and the address of the public key alone, the one of the sixth version, is not computed.
    others = (bytes(48), backup[:-1] + bytes([backup[-1] ^ 1]), bytes([backup[0] ^ 0x80]) + backup[1:], backup[::-1])
    for other in others:
        assert keys.account_address(NETWORK, key, other) != address
    assert keys.address_from_hash(NETWORK, keys.H("kern.addr", NETWORK, b"\x01" + key)) != address
    with pytest.raises(TypeError):
        keys.account_address(NETWORK, key)                                          # type: ignore[call-arg]
    for bad in (key[:-1], key + b"\x00", b"", "text", None, bytearray(key)):
        with pytest.raises(ValueError):
            keys.account_address(NETWORK, bad, backup)                              # type: ignore[arg-type]
    for bad in (backup[:-1], backup + b"\x00", b"", bytes(24), bytes(64), "text", None, bytearray(backup), key):
        with pytest.raises(ValueError):
            keys.account_address(NETWORK, key, bad)                                 # type: ignore[arg-type]


def test_the_address_of_a_contract_is_hashed_under_its_own_domain():
    stated = VECTORS["contract_address"]
    transaction_id = H(stated["transaction_id"])
    address = keys.contract_address(NETWORK, transaction_id)
    assert address == stated["address"] and len(address) == 75 and address.startswith("kn1")
    assert keys.hash_from_address(NETWORK, address).hex() == stated["hash"]
    assert stated["hash"] == keys.H("kern.addr.contract", NETWORK, transaction_id).hex()
    assert keys.contract_address(OTHER, transaction_id) != address
    for bad in (transaction_id[:-1], transaction_id + b"\x00", b"", stated["transaction_id"], None):
        with pytest.raises(ValueError):
            keys.contract_address(NETWORK, bad)                                     # type: ignore[arg-type]


def test_what_is_not_an_address_of_this_network_is_refused():
    address = VECTORS["address"]["address"]
    digest = H(VECTORS["address"]["hash"])
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    assert set(address) <= set(alphabet)

    def with_prefix(prefix: bytes) -> str:              # a well-formed text, with its own checksum
        body = prefix + digest
        return ref.base58(body + ref.H("kern.checksum", NETWORK, body)[:4])

    assert with_prefix(keys.ADDRESS_PREFIX) == address
    last = alphabet[(alphabet.index(address[-1]) + 1) % 58]
    middle = alphabet[(alphabet.index(address[40]) + 1) % 58]
    refused = {
        "another last character": address[:-1] + last,
        "another character in the middle": address[:40] + middle + address[41:],
        "one character short": address[:-1],
        "one character long": address + "1",
        "a zero digit in front, the same number on 76 characters": "1" + address,
        "a character that is not in the alphabet": address[:40] + "0" + address[41:],
        "a letter that is not in the alphabet": address[:40] + "l" + address[41:],
        "a space at the end": address + " ",
        "a space at the start": " " + address,
        "a line feed at the end": address + "\n",
        "a letter outside ASCII": address[:40] + "é" + address[41:],
        "another prefix, 75 characters and its own checksum": with_prefix(bytes.fromhex("7b033a")),
        "the prefix of today's addresses": with_prefix(bytes.fromhex("05959b")),
        "75 times the first digit": "1" * 75,
        "the hash in hexadecimal": digest.hex(),
        "an empty text": "",
    }
    assert len(refused["another prefix, 75 characters and its own checksum"]) == 75
    # 75 digits and the prefix of an address leave one text per value: every number with a
    # prefix from 0x7b031f to 0x7b0353 has exactly 75 digits in base 58.
    assert 58**74 <= 0x7B031F << 416 and (0x7B0354 << 416) <= 58**75
    for why, text in refused.items():
        assert text != address and _refuses(keys.hash_from_address, NETWORK, text), why
    for not_text in (None, 5, address.encode(), [address]):
        assert _refuses(keys.hash_from_address, NETWORK, not_text), not_text
    for bad in (digest[:-1], digest + b"\x00", b"", digest.hex(), None):
        with pytest.raises(ValueError):
            keys.address_from_hash(NETWORK, bad)                                    # type: ignore[arg-type]
    with pytest.raises(ValueError):
        keys.hash_from_address(bytes(31), address)


def test_a_text_that_is_not_an_address_costs_nothing_to_refuse():
    """Reading 131,072 characters as a number in base 58 takes seconds: the
    count of the characters is looked at first (note, section 5), and a
    text of the length of the largest transaction is refused at once, two
    hundred times well within a second."""
    import time
    start = time.perf_counter()
    for _ in range(200):
        assert _refuses(keys.hash_from_address, NETWORK, "k" * 131_072)
        assert time.perf_counter() - start < 1


def test_a_seed_gives_no_value_it_gave_under_the_first_label():
    """Section 3.2, "Versioned": the derivation of this version is not the
    one the first label named, so it has a label of its own. A seed gives
    under it none of the values it gave under the first label, the seed of
    ML-DSA-65 included: no component key serves in two combinations
    (section 3.3)."""
    import hashlib
    import hmac

    prk = hmac.new(bytes(64), SEED, hashlib.sha512).digest()

    def under(label: bytes, component: str) -> bytes:
        info = label + b"\x01" + NETWORK + component.encode("ascii")
        return hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:32]

    assert keys._DERIVATION_LABEL == b"KERN-KEY-DERIVATION-V2"
    for component in keys._COMPONENTS + keys._BACKUP_COMPONENTS:
        now = keys._output(keys._prk(SEED), keys._info(NETWORK, component))
        assert now == under(b"KERN-KEY-DERIVATION-V2", component), component
        assert now != under(b"KERN-KEY-DERIVATION-V1", component), component


# ---------------------------------------------------------------------------
# What is checked before a key is recorded
# ---------------------------------------------------------------------------

def test_a_public_key_is_checked_before_it_is_recorded():
    """Section 4.5, rule 4: the right length, and an ECDSA part that passes
    rule 1 of section 2.6, a point of P-384 written uncompressed. Any 1,952
    bytes are an ML-DSA-65 public key, so that part has nothing more to
    check."""
    mldsa_part = keys.Keypair(SEED, NETWORK).public_key[:MLDSA_KEY]
    ecdsa_parts = sorted({H(c["public_key"]) for c in P384["cases"]})
    verdicts = {part: p384.decode_public_key(part) is not None for part in ecdsa_parts}
    assert sum(verdicts.values()) == 3 and len(ecdsa_parts) == 12
    for part, expected in verdicts.items():
        assert keys.public_key_is_valid(mldsa_part + part) == expected, part.hex()
        assert keys.public_key_is_valid(bytes(MLDSA_KEY) + part) == expected, part.hex()
    good = keys.Keypair(SEED, NETWORK).public_key
    for bad in (good[:-1], good + b"\x00", b"", good[MLDSA_KEY:], "text", None, bytearray(good),
                mldsa_part + b"\x04" + bytes(96), mldsa_part + b"\x06" + good[MLDSA_KEY + 1:]):
        assert not keys.public_key_is_valid(bad)                                    # type: ignore[arg-type]
    # The bytes of the address vectors are not a key, and still have an address: the
    # address is computed for any 2,049 bytes, the check is made when a key is recorded.
    assert not keys.public_key_is_valid(_pattern(2049, 7, 3))


def test_a_backup_key_is_48_bytes_and_nothing_else_is_checked():
    """Section 4.5: any 48 bytes are a public key of SLH-DSA-SHAKE-192s. The
    registry checks the length, and asks for no proof that someone holds
    the secret of the key."""
    real = keys.Keypair(SEED, NETWORK).backup_key
    for good in (real, bytes(48), bytes([255]) * 48, _pattern(48, 11, 5)):
        assert keys.backup_key_is_valid(good)
    for bad in (real[:-1], real + b"\x00", b"", bytes(24), bytes(32), bytes(64), real.hex(), None, 48,
                bytearray(real), keys.backup_key_text(real), [real]):
        assert not keys.backup_key_is_valid(bad)                                    # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# No component key
# ---------------------------------------------------------------------------

def test_the_module_gives_no_access_to_a_component_key():
    """Section 3.3: no function of Kern signs with one component, and none
    returns a component key. What the module offers is listed here: a
    function added to it changes this test."""
    pair = keys.Keypair(SEED, NETWORK)
    derivation = VECTORS["derivation"][0]
    assert [name for name in dir(pair) if not name.startswith("_")] == [
        "address", "backup_key", "network_id", "public_key", "sign"]
    assert not hasattr(pair, "__dict__")
    for name in ("address", "backup_key", "network_id", "public_key"):
        with pytest.raises(AttributeError):
            setattr(pair, name, getattr(pair, name))
    assert repr(pair) == f"<Keypair {pair.address}>"
    defined = {name for name, value in vars(keys).items()
               if not name.startswith("_") and (inspect.isfunction(value) or inspect.isclass(value))
               and value.__module__ == keys.__name__}
    assert defined == {
        "canonical_json", "decode_canonical", "H", "merkle_root", "signing_context",
        "public_key_text", "public_key_from_text", "signature_is_framed", "signature_text", "signature_from_text",
        "backup_key_text", "backup_key_from_text", "backup_key_is_valid",
        "emergency_key_text", "emergency_key_from_text", "hash_signature_text", "hash_signature_from_text",
        "emergency_public_key", "BackupKey", "EmergencyKey", "verify_backup", "verify_emergency",
        "address_from_hash", "hash_from_address", "account_address", "contract_address",
        "public_key_is_valid", "contract_key", "Keypair", "verify",
        "Scheme", "scheme_of_key", "scheme_of_signature", "key_of_text", "verify_text"}
    # Nothing a key pair returns is a secret of the derivation: neither the seed, nor a
    # component seed, nor the composite private key, nor the two secret values of the
    # backup key. Its third value, PK.seed, is public: it is the first half of the key.
    names = [c["name"] for c in derivation["components"]]
    assert names[3:] == ["slhdsa192s-sk-seed", "slhdsa192s-sk-prf", "slhdsa192s-pk-seed"]
    secrets = [SEED, H(derivation["composite_private"])] + [H(c["output"]) for c in derivation["components"][:2]]
    secrets += [H(c["output"]) for c in derivation["components"][3:5]]
    secrets.append(int(derivation["ecdsap384_scalar"], 16).to_bytes(48, "big"))      # the scalar of P-384
    assert len(secrets) == 7 and len(set(secrets)) == 7
    assert pair.backup_key[:24] == H(derivation["components"][5]["output"])
    held = [getattr(pair, name) for name in ("address", "backup_key", "network_id", "public_key")]
    held.append(pair.sign(b"a statement", "kern.tx"))
    for value in held:
        raw = value.encode() if isinstance(value, str) else value
        assert not any(secret in raw for secret in secrets)
    # No function signs with a backup key, and the key pair has no secret key of FIPS 205
    # to hand out: what it keeps is the three values, behind a name that starts with `_`.
    assert not any("slh" in name.lower() or "rescue" in name.lower() for name in defined)
    assert len(pair._backup_values) == 3 and [len(value) for value in pair._backup_values] == [24, 24, 24]
    # The one function that returns a secret returns the key for contracts.
    assert keys.contract_key(SEED, NETWORK) == H(derivation["components"][2]["output"])
