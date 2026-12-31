# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The keys of an emergency, in kern.keys.

docs/hybrid-signatures.md gives every identity two keys for an emergency,
beside its hybrid key and its backup key (sections 3.2 and 5): a key of
scheme 2, a public key of SLH-DSA-SHAKE-192s, and a key of scheme 3, a
public key of SLH-DSA-SHAKE-192f. One seed gives both, for one network,
by the derivation of the backup key under another scheme number.

What these tests hold, beside those of tests/test_keys.py and
tests/test_backup_key.py:

- one seed gives, for one network, the two keys the vectors of the profile
  hold, and no other scheme has a key of an emergency;
- the four text forms of section 5, `kpk2.`, `kpk3.`, `ksig2.` and
  `ksig3.`: one text per value, and a text of one kind is no text of
  another.

No node of this version signs with a key built on hash functions alone: it
verifies what signs the objects of an emergency that a block carries.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import profile_reference as ref
from kern import keys, slhdsa

ROOT = Path(__file__).resolve().parent.parent
NOTE = (ROOT / "docs" / "hybrid-signatures.md").read_text(encoding="utf-8")
VECTORS = json.loads(ref.VECTORS.read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(VECTORS["network_id"])
OTHER = bytes(range(0xC0, 0xE0))
SEED = bytes(range(32))
H = bytes.fromhex
S, F = "SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f"


def _pattern(size: int, factor: int, offset: int) -> bytes:
    return bytes((factor * i + offset) % 256 for i in range(size))


def _refuses(function, *args) -> bool:
    """True if the call raises ValueError: the way these functions refuse."""
    try:
        function(*args)
    except ValueError:
        return True
    return False


# ---------------------------------------------------------------------------
# The keys a seed gives
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("position", [0, 1])
def test_a_seed_gives_the_emergency_keys_of_the_profile_vectors(position):
    derivation = VECTORS["derivation"][position]
    seed, network = H(derivation["seed"]), H(derivation["network_id"])
    prk = hmac.new(bytes(64), seed, hashlib.sha512).digest()
    found = {}
    for emergency in derivation["emergency_keys"]:
        scheme = emergency["scheme"]
        assert keys.EMERGENCY_PARAMETER_SETS[scheme] == emergency["parameter_set"]
        values = []
        for component in emergency["components"]:
            info = b"KERN-KEY-DERIVATION-V2" + bytes([scheme]) + network + component["name"].encode()
            assert keys._info(network, component["name"], scheme) == info == H(component["info"])
            values.append(hmac.new(prk, info + b"\x01", hashlib.sha512).digest()[:24])
            assert values[-1] == H(component["output"])
        key = keys.emergency_public_key(seed, network, scheme)
        assert key == slhdsa.keygen(emergency["parameter_set"], *values)[1] == H(emergency["public_key"])
        assert len(key) == keys.EMERGENCY_KEY_BYTES == 48
        found[scheme] = key
    assert sorted(found) == list(keys.EMERGENCY_SCHEMES) == [2, 3]
    # Three keys of one seed and no two alike: the backup key, and the two of an emergency.
    backup_key = H(derivation["backup_public_key"])
    assert len({backup_key, found[2], found[3]}) == 3
    # Another network, other keys.
    elsewhere = OTHER if network != OTHER else NETWORK
    assert keys.emergency_public_key(seed, elsewhere, 3) != found[3]


def test_an_emergency_key_is_of_scheme_2_or_3_and_nothing_else():
    assert keys.EMERGENCY_PARAMETER_SETS == {2: S, 3: F}
    for scheme in (0, 1, 4, -2, True, 2.0, "2", None, b"\x02"):
        assert _refuses(keys.emergency_public_key, SEED, NETWORK, scheme), scheme
    for seed in (b"", bytes(31), bytes(33), SEED.hex(), None, bytearray(SEED)):
        assert _refuses(keys.emergency_public_key, seed, NETWORK, 3), seed
    for network in (b"", bytes(31), bytes(33), NETWORK.hex(), None):
        assert _refuses(keys.emergency_public_key, SEED, network, 3), network
    # The derivation of scheme 1 knows the components of scheme 1, each other scheme its own.
    for scheme, component in ((1, "slhdsa192f-sk-seed"), (2, "slhdsa192f-sk-seed"), (3, "slhdsa192s-sk-seed"),
                              (2, "mldsa65"), (3, "ecdsap384"), (4, "slhdsa192s-sk-seed")):
        assert _refuses(keys._info, NETWORK, component, scheme), (scheme, component)


# ---------------------------------------------------------------------------
# Section 5: the text forms of an emergency
# ---------------------------------------------------------------------------

def _spellings(text: str) -> list[str]:
    """Spellings of the same value, or of none, that a decoder refuses."""
    prefix, body = text[:text.index(".") + 1], text[text.index(".") + 1:]
    return [
        text[:-1],                                      # a character less
        text + "A",                                     # a character more
        text[:-1] + "=",                                # padding in place of a character
        text[:-2] + "==",
        prefix + "+" + body[1:],                        # the alphabet of base64, not of base64url
        prefix + "/" + body[1:],
        prefix + " " + body[1:],                        # white space
        " " + text[:-1],
        prefix.upper() + body,                          # the prefix in capitals
        prefix[:-1] + body + "A",                       # no dot
        "",
    ]


@pytest.mark.parametrize("scheme", [2, 3])
def test_one_text_per_emergency_key_and_per_hash_signature(scheme):
    size = {2: 16_224, 3: 35_664}[scheme]
    assert keys.HASH_SIGNATURE_BYTES[scheme] == size == slhdsa.sizes(keys.EMERGENCY_PARAMETER_SETS[scheme])[2]
    assert keys.EMERGENCY_KEY_TEXT_PREFIXES[scheme] == f"kpk{scheme}."
    assert keys.HASH_SIGNATURE_TEXT_PREFIXES[scheme] == f"ksig{scheme}."
    assert keys.EMERGENCY_KEY_TEXT_CHARACTERS == 69
    assert keys.HASH_SIGNATURE_TEXT_CHARACTERS[scheme] == {2: 21_638, 3: 47_558}[scheme]
    # The rows of the table of section 5.
    rows = {2: ("| `kpk2.` | An emergency key of scheme 2 | 48 | 69 |",
                "| `ksig2.` | A signature of scheme 2 | 16,224 | 21,638 |"),
            3: ("| `kpk3.` | An emergency key of scheme 3 | 48 | 69 |",
                "| `ksig3.` | A signature of scheme 3 | 35,664 | 47,558 |")}
    assert "\n".join(rows[scheme]) in NOTE
    other = 5 - scheme
    for factor, offset in ((7, scheme), (1, 0), (0, 255), (0, 0)):
        key = _pattern(48, factor, offset)
        text = keys.emergency_key_text(scheme, key)
        assert text.startswith(f"kpk{scheme}.") and len(text) == 69 and text.isascii()
        assert keys.emergency_key_from_text(scheme, text) == key
        signature = _pattern(size, factor, offset)
        written = keys.hash_signature_text(scheme, signature)
        assert written.startswith(f"ksig{scheme}.") and len(written) == keys.HASH_SIGNATURE_TEXT_CHARACTERS[scheme]
        assert keys.hash_signature_from_text(scheme, written) == signature
    key, signature = _pattern(48, 7, scheme), _pattern(size, 5, scheme)
    text, written = keys.emergency_key_text(scheme, key), keys.hash_signature_text(scheme, signature)
    for bad in _spellings(text):
        assert _refuses(keys.emergency_key_from_text, scheme, bad), bad
    for bad in _spellings(written):
        assert _refuses(keys.hash_signature_from_text, scheme, bad), bad[:12]
    # A text of one kind is no text of another, even of the same size: two prefixes, two things.
    assert _refuses(keys.emergency_key_from_text, other, text)
    assert _refuses(keys.emergency_key_from_text, other, f"kpk{other}." + text[5:]) is False
    assert _refuses(keys.backup_key_from_text, text) and _refuses(keys.public_key_from_text, text)
    assert _refuses(keys.emergency_key_from_text, scheme, "kbk1." + text[5:])
    assert _refuses(keys.emergency_key_from_text, scheme, "kpk1." + text[5:])
    assert _refuses(keys.hash_signature_from_text, scheme, "ksig1." + written[6:])
    assert _refuses(keys.hash_signature_from_text, scheme, f"kpk{scheme}." + written[6:])
    assert _refuses(keys.signature_from_text, written)
    other_size = keys.HASH_SIGNATURE_BYTES[other]
    assert _refuses(keys.hash_signature_from_text, other, f"ksig{other}." + written[6:])
    assert _refuses(keys.hash_signature_from_text, scheme,
                    keys.hash_signature_text(other, _pattern(other_size, 5, other)))
    # Values of another length, and values that are not bytes, have no text.
    for bad in (key[:-1], key + b"\x00", b"", bytearray(key), key.hex(), None):
        assert _refuses(keys.emergency_key_text, scheme, bad)
    for bad in (signature[:-1], signature + b"\x00", b"", bytearray(signature), None):
        assert _refuses(keys.hash_signature_text, scheme, bad)
    for bad in (text.encode(), None, 5, [text]):
        assert _refuses(keys.emergency_key_from_text, scheme, bad)
        assert _refuses(keys.hash_signature_from_text, scheme, bad)
    # No other scheme has these forms.
    for bad_scheme in (0, 1, 4, True, "2", None):
        assert _refuses(keys.emergency_key_text, bad_scheme, key)
        assert _refuses(keys.emergency_key_from_text, bad_scheme, text)
        assert _refuses(keys.hash_signature_text, bad_scheme, signature)
        assert _refuses(keys.hash_signature_from_text, bad_scheme, written)


def test_the_text_of_an_emergency_key_is_its_bytes_in_base64url():
    """48 bytes fill 64 characters, and 16,224 and 35,664 bytes fill
    theirs: no padding to leave out, and no character with unused bits."""
    for scheme in keys.EMERGENCY_SCHEMES:
        key = keys.emergency_public_key(SEED, NETWORK, scheme)
        assert keys.emergency_key_text(scheme, key) == f"kpk{scheme}." + base64.urlsafe_b64encode(key).decode()
        signature = _pattern(keys.HASH_SIGNATURE_BYTES[scheme], 3, 1)
        assert keys.hash_signature_text(scheme, signature) == (
            f"ksig{scheme}." + base64.urlsafe_b64encode(signature).decode())
        for size in (keys.EMERGENCY_KEY_BYTES, keys.HASH_SIGNATURE_BYTES[scheme]):
            assert size % 3 == 0 and "=" not in base64.urlsafe_b64encode(bytes(size)).decode()


# ---------------------------------------------------------------------------
# Section 6.2: the contexts, and who signs in which
# ---------------------------------------------------------------------------

MESSAGE = b'{"kind":"example","text":"a statement of an emergency"}'


@pytest.fixture(scope="module")
def made() -> dict:
    """The signatures these tests verify, made once: a hash-based signature
    takes seconds in Python. Those of SLH-DSA-SHAKE-192s, of a backup key
    and of an emergency key of scheme 2, are the slow ones."""
    backup, account = keys.BackupKey(SEED, NETWORK), keys.EmergencyKey(SEED, NETWORK, 2)
    validator = keys.EmergencyKey(SEED, NETWORK, 3)
    return {
        "backup": {purpose: backup.sign(MESSAGE, purpose, deterministic=True) for purpose in keys.BACKUP_PURPOSES},
        "account": {"kern.tx": account.sign(MESSAGE, "kern.tx", deterministic=True)},
        "validator": {purpose: validator.sign(MESSAGE, purpose, deterministic=True)
                      for purpose in keys.EMERGENCY_PURPOSES[3]},
    }


def test_the_first_ten_purposes_and_the_keys_that_sign_in_each():
    assert keys.PURPOSES[:10] == ("kern.tx", "kern.header", "kern.propose", "kern.preendorse", "kern.endorse",
                                  "kern.batch", "kern.rotate", "kern.rescue", "kern.emergency", "kern.withdraw")
    assert keys.PURPOSES == ref.PURPOSES
    assert keys.HYBRID_PURPOSES == keys.PURPOSES[:7] == ref.HYBRID_PURPOSES
    assert keys.BACKUP_PURPOSES[:2] == ("kern.rescue", "kern.emergency") == ref.BACKUP_PURPOSES[:2]
    # An emergency key signs in the seven purposes of normal operation; the key of a validator signs a
    # withdrawal as well, and nothing else signs in that purpose.
    assert keys.EMERGENCY_PURPOSES[2] == keys.PURPOSES[:7]
    assert keys.EMERGENCY_PURPOSES[3][:8] == keys.PURPOSES[:7] + ("kern.withdraw",)
    assert set(keys.HYBRID_PURPOSES + keys.BACKUP_PURPOSES + keys.EMERGENCY_PURPOSES[3]) == set(keys.PURPOSES)
    # Every context fits the 48 bytes the note announces, under the 255 of FIPS 205.
    withdraw = keys.signing_context("kern.withdraw", NETWORK)
    assert withdraw == b"kern.withdraw\x00" + NETWORK and len(withdraw) == 46
    assert max(len(keys.signing_context(purpose, NETWORK)) for purpose in keys.PURPOSES) <= 48
    # The vectors of the profile hold them all, in this order.
    assert [c["purpose"] for c in VECTORS["contexts"]] == list(keys.PURPOSES)
    assert VECTORS["contexts"][9]["context"] == withdraw.hex()


def test_each_key_signs_in_its_purposes_and_in_no_other(made):
    backup = keys.BackupKey(SEED, NETWORK)
    assert backup.public_key == keys.Keypair(SEED, NETWORK).backup_key
    assert backup.public_key == H(VECTORS["derivation"][0]["backup_public_key"])
    assert backup.network_id == NETWORK
    keys_of = {"backup": backup.public_key, "account": keys.emergency_public_key(SEED, NETWORK, 2),
               "validator": keys.emergency_public_key(SEED, NETWORK, 3)}
    assert keys.EmergencyKey(SEED, NETWORK, 2).public_key == keys_of["account"]
    assert keys.EmergencyKey(SEED, NETWORK, 3).public_key == keys_of["validator"]
    for kind, signatures in made.items():
        for purpose, signature in signatures.items():
            size = keys.HASH_SIGNATURE_BYTES[3 if kind == "validator" else 2]
            assert len(signature) == size
            for other in keys.PURPOSES + ("kern.vote", "kern.leave"):
                verdicts = (keys.verify_backup(keys_of[kind], MESSAGE, signature, other, NETWORK),
                            keys.verify_emergency(2, keys_of[kind], MESSAGE, signature, other, NETWORK),
                            keys.verify_emergency(3, keys_of[kind], MESSAGE, signature, other, NETWORK))
                expected = {"backup": (other == purpose, False, False),
                            "account": (False, other == purpose, False),
                            "validator": (False, False, other == purpose)}[kind]
                assert verdicts == expected, (kind, purpose, other)
    # A key signs in no purpose but its own: an error, before anything is computed.
    refused = {backup: keys.HYBRID_PURPOSES + ("kern.withdraw",),
               keys.EmergencyKey(SEED, NETWORK, 2): ("kern.rescue", "kern.emergency", "kern.withdraw"),
               keys.EmergencyKey(SEED, NETWORK, 3): ("kern.rescue", "kern.emergency")}
    for key, purposes in refused.items():
        for purpose in purposes + ("kern.vote", "", None, b"kern.tx"):
            with pytest.raises(ValueError):
                key.sign(MESSAGE, purpose)                                  # type: ignore[arg-type]


def test_each_hash_signature_is_refused_in_every_other_purpose_and_on_another_network(made):
    """Rule R12 of the objects of an emergency: a signature holds for one
    object, in one context, on one network."""
    validator = keys.emergency_public_key(SEED, NETWORK, 3)
    elsewhere = keys.emergency_public_key(SEED, OTHER, 3)
    for purpose, signature in made["validator"].items():
        assert keys.verify_emergency(3, validator, MESSAGE, signature, purpose, NETWORK)
        assert not keys.verify_emergency(3, validator, MESSAGE, signature, purpose, OTHER)
        assert not keys.verify_emergency(3, elsewhere, MESSAGE, signature, purpose, OTHER)
        assert not keys.verify_emergency(3, validator, MESSAGE + b" ", signature, purpose, NETWORK)
        changed = signature[:100] + bytes([signature[100] ^ 1]) + signature[101:]
        assert not keys.verify_emergency(3, validator, MESSAGE, changed, purpose, NETWORK)
        # It is the signature of FIPS 205 in its pure mode, with the context of its purpose.
        context = keys.signing_context(purpose, NETWORK)
        assert slhdsa.verify(F, MESSAGE, context, signature, validator)
        assert not slhdsa.verify(F, MESSAGE, b"", signature, validator)
    backup = keys.Keypair(SEED, NETWORK).backup_key
    for purpose, signature in made["backup"].items():
        assert slhdsa.verify(S, MESSAGE, keys.signing_context(purpose, NETWORK), signature, backup)
        assert not keys.verify_backup(backup, MESSAGE, signature, purpose, OTHER)
        assert not keys.verify_backup(keys.Keypair(SEED, OTHER).backup_key, MESSAGE, signature, purpose, OTHER)
        # The text of the signature of a backup key is the one of scheme 2.
        assert keys.hash_signature_from_text(2, keys.hash_signature_text(2, signature)) == signature


def test_a_hybrid_key_never_signs_or_verifies_a_withdrawal():
    pair = keys.Keypair(SEED, NETWORK)
    context = keys.signing_context("kern.withdraw", NETWORK)
    with pytest.raises(ValueError):
        pair.sign(MESSAGE, "kern.withdraw")
    signature = pair.sign(MESSAGE, "kern.tx")
    assert not keys.verify(pair.public_key, MESSAGE, signature, "kern.withdraw", NETWORK)
    # Not even a signature made in that context with the mechanism under the profile.
    forged = pair._key.sign(MESSAGE, context)
    assert not keys.verify(pair.public_key, MESSAGE, forged, "kern.withdraw", NETWORK)
    for purpose in keys.PURPOSES:
        if purpose not in keys.HYBRID_PURPOSES:
            with pytest.raises(ValueError):
                pair.sign(MESSAGE, purpose)
            assert not keys.verify(pair.public_key, MESSAGE, pair._key.sign(MESSAGE, keys.signing_context(
                purpose, NETWORK)), purpose, NETWORK)


def test_a_hash_signature_is_drawn_unless_the_deterministic_one_is_asked_for(made):
    """The variant of FIPS 205 a key signs with: 24 bytes drawn from the
    operating system each time, or the deterministic one, which the vectors
    are made with so that a program makes them again to the byte."""
    validator = keys.EmergencyKey(SEED, NETWORK, 3)
    drawn = [validator.sign(MESSAGE, "kern.endorse") for _ in range(2)]
    assert drawn[0] != drawn[1] and all(keys.verify_emergency(3, validator.public_key, MESSAGE, signature,
                                                              "kern.endorse", NETWORK) for signature in drawn)
    assert validator.sign(MESSAGE, "kern.endorse", deterministic=True) == made["validator"]["kern.endorse"]
    secret_key = slhdsa.keygen(F, *keys._emergency_values(SEED, NETWORK, 3))[0]
    context = keys.signing_context("kern.endorse", NETWORK)
    assert slhdsa.sign(F, MESSAGE, context, secret_key, None) == made["validator"]["kern.endorse"]
    # The randomizer is the first 24 bytes: a drawn signature differs there from the deterministic one.
    assert drawn[0][:24] != made["validator"]["kern.endorse"][:24]


def test_a_verification_answers_true_or_false_and_never_raises(made):
    backup, validator = keys.Keypair(SEED, NETWORK).backup_key, keys.emergency_public_key(SEED, NETWORK, 3)
    good_backup, good = made["backup"]["kern.emergency"], made["validator"]["kern.tx"]
    assert keys.verify_backup(backup, MESSAGE, good_backup, "kern.emergency", NETWORK)
    assert keys.verify_emergency(3, validator, MESSAGE, good, "kern.tx", NETWORK)
    for bad in (None, "text", 5, bytearray(good), good[:-1], good + b"\x00", b""):
        assert keys.verify_emergency(3, validator, MESSAGE, bad, "kern.tx", NETWORK) is False  # type: ignore[arg-type]
        assert keys.verify_emergency(3, bad, MESSAGE, good, "kern.tx", NETWORK) is False      # type: ignore[arg-type]
        assert keys.verify_backup(backup, MESSAGE, bad, "kern.emergency", NETWORK) is False   # type: ignore[arg-type]
        assert keys.verify_backup(bad, MESSAGE, good_backup, "kern.emergency", NETWORK) is False  # type: ignore
    for bad_message in (None, "text", bytearray(MESSAGE)):
        assert keys.verify_emergency(3, validator, bad_message, good, "kern.tx", NETWORK) is False  # type: ignore
        assert keys.verify_backup(backup, bad_message, good_backup, "kern.emergency", NETWORK) is False  # type: ignore
    for bad_network in (None, b"", bytes(31), NETWORK.hex()):
        assert keys.verify_emergency(3, validator, MESSAGE, good, "kern.tx", bad_network) is False  # type: ignore
        assert keys.verify_backup(backup, MESSAGE, good_backup, "kern.emergency", bad_network) is False  # type: ignore
    for bad_scheme in (None, 1, 4, True, "3", 3.0):
        assert keys.verify_emergency(bad_scheme, validator, MESSAGE, good, "kern.tx", NETWORK) is False  # type: ignore
    for bad_purpose in (None, "", "kern.vote", b"kern.tx"):
        assert keys.verify_emergency(3, validator, MESSAGE, good, bad_purpose, NETWORK) is False  # type: ignore
        assert keys.verify_backup(backup, MESSAGE, good_backup, bad_purpose, NETWORK) is False  # type: ignore


def test_the_keys_of_an_emergency_hand_out_no_secret(made):
    """What the two classes offer is listed here: a method added to them
    changes this test. They keep the three values of their key pair, and
    hand out none of them."""
    backup, validator = keys.BackupKey(SEED, NETWORK), keys.EmergencyKey(SEED, NETWORK, 3)
    assert [name for name in dir(backup) if not name.startswith("_")] == ["network_id", "public_key", "sign"]
    assert [name for name in dir(validator) if not name.startswith("_")] == [
        "network_id", "public_key", "scheme", "sign"]
    assert validator.scheme == 3 and keys.EmergencyKey(SEED, NETWORK, 2).scheme == 2
    for key in (backup, validator):
        assert not hasattr(key, "__dict__")
        for name in ("network_id", "public_key"):
            with pytest.raises(AttributeError):
                setattr(key, name, getattr(key, name))
    secrets = list(keys._emergency_values(SEED, NETWORK, 3)[:2])
    secrets += [keys._output(keys._prk(SEED), keys._info(NETWORK, name), 24) for name in keys._BACKUP_COMPONENTS[:2]]
    secrets.append(SEED)
    held = [backup.public_key, validator.public_key, repr(backup).encode(), repr(validator).encode()]
    held += list(made["validator"].values()) + list(made["backup"].values())
    for value in held:
        assert not any(secret in value for secret in secrets)
    for bad in (0, 1, 4, True, "3"):
        with pytest.raises(ValueError):
            keys.EmergencyKey(SEED, NETWORK, bad)                           # type: ignore[arg-type]
    for bad_seed in (b"", bytes(31), None):
        with pytest.raises(ValueError):
            keys.BackupKey(bad_seed, NETWORK)                               # type: ignore[arg-type]
        with pytest.raises(ValueError):
            keys.EmergencyKey(bad_seed, NETWORK, 3)                         # type: ignore[arg-type]
    for bad_message in ("text", None, bytearray(MESSAGE)):
        with pytest.raises(TypeError):
            validator.sign(bad_message, "kern.tx")                          # type: ignore[arg-type]
