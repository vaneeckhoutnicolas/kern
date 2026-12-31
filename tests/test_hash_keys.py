# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The three schemes of the profile, one table: kern.keys.SCHEMES.

docs/hybrid-signatures.md numbers its schemes (section 5): scheme 1, the
hybrid signature of every day, and schemes 2 and 3, the two parameter sets
of FIPS 205. docs/api-stability.md says where a key of each one stands.
What these tests hold:

- the table of the schemes, that the types of kern.schemas and the
  verification of what is signed read, and that nothing else extends;
- the contexts of a signature, and which key signs in which;
- the address of a first pair of scheme 2, and the entry of the key
  registry, which takes a key of each scheme.

No node of this version signs with a key built on hash functions alone: it
verifies what signs the objects of an emergency that a block carries.
"""

from __future__ import annotations

import hashlib
import hmac
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import profile_reference as ref
from emergency_world import NETWORK, OTHER, SEED, VECTORS, at_level, validator
from kern import keys, schemas, slhdsa
from kern import state as kern_state
from kern.schemas import Refused

PAIR = keys.Keypair(SEED, NETWORK)
MESSAGE = b'{"kind":"example","text":"a statement of an exit"}'


def _pattern(size: int, factor: int = 7, offset: int = 3) -> bytes:
    return bytes((factor * i + offset) % 256 for i in range(size))


def _refusal(check, value, network: bytes = NETWORK):
    """The rule and the place a check refuses a value with, or nothing."""
    try:
        check(value, network)
    except Refused as refusal:
        return refusal.rule, refusal.where
    return None


def _refuses(function, *args) -> bool:
    """Whether a call raises ValueError: the way these functions refuse."""
    try:
        function(*args)
    except ValueError:
        return True
    return False


# ---------------------------------------------------------------------------
# The table of the schemes
# ---------------------------------------------------------------------------

TESTED = 4                                      # the number of a scheme that this file alone defines


def _toy_verify(public_key: bytes, message: bytes, signature: bytes, purpose: str, network_id: bytes) -> bool:
    context = keys.signing_context(purpose, network_id)
    return hmac.compare_digest(signature, hmac.new(public_key, context + message, hashlib.sha256).digest())


def _exact(prefix: str, size: int):
    def read(text: str) -> bytes:
        if not text.startswith(prefix) or len(text) != len(prefix) + 2 * size:
            raise ValueError(f"not the text of {size} bytes after {prefix}")
        return bytes.fromhex(text[len(prefix):])
    return read


TOY = keys.Scheme(number=TESTED, family=keys.EVERYDAY, key_prefix="kpk4.", signature_prefix="ksig4.",
                  key_from_text=_exact("kpk4.", 32), signature_from_text=_exact("ksig4.", 32), verify=_toy_verify,
                  key_is_valid=lambda key: len(key) == 32)


def test_the_table_holds_the_three_schemes_of_the_profile():
    assert list(keys.SCHEMES) == [1, 2, 3]
    assert [scheme.number for scheme in keys.SCHEMES.values()] == [1, 2, 3]
    # An emergency can retire the scheme of every day, and not those built on hash functions alone.
    assert [scheme.family for scheme in keys.SCHEMES.values()] == [keys.EVERYDAY, keys.HASH, keys.HASH]
    texts = {1: (keys.public_key_text(PAIR.public_key), PAIR.public_key)}
    for number in keys.EMERGENCY_SCHEMES:
        key = _pattern(48, 7, number)
        texts[number] = (keys.emergency_key_text(number, key), key)
    for number, (text, key) in texts.items():
        scheme = keys.SCHEMES[number]
        assert scheme.key_prefix == f"kpk{number}." and scheme.signature_prefix == f"ksig{number}."
        assert keys.scheme_of_key(text) is scheme and keys.key_of_text(text) == (number, key)
        assert scheme.key_from_text(text) == key and scheme.key_is_valid(key) and not scheme.key_is_valid(key[:-1])
        for other, (another, _) in texts.items():
            if other != number:
                with pytest.raises(ValueError):
                    scheme.key_from_text(another)
    for unknown in ("kbk1." + texts[2][0][5:], "kpk4." + texts[2][0][5:], "", "kpk", None, 5, b"kpk2."):
        with pytest.raises(ValueError):
            keys.scheme_of_key(unknown)
        with pytest.raises(ValueError):
            keys.scheme_of_signature(unknown)


def test_a_signature_verifies_by_the_scheme_its_text_names():
    account, validator = keys.EmergencyKey(SEED, NETWORK, 2), keys.EmergencyKey(SEED, NETWORK, 3)
    made = {
        1: (PAIR.public_key, keys.signature_text(PAIR.sign(MESSAGE, "kern.tx"))),
        2: (account.public_key, keys.hash_signature_text(2, account.sign(MESSAGE, "kern.tx", deterministic=True))),
        3: (validator.public_key, keys.hash_signature_text(3, validator.sign(MESSAGE, "kern.tx", deterministic=True)))}
    for number, (key, text) in made.items():
        assert keys.scheme_of_signature(text) is keys.SCHEMES[number]
        assert keys.verify_text(key, MESSAGE, text, "kern.tx", NETWORK)
        assert not keys.verify_text(key, MESSAGE + b" ", text, "kern.tx", NETWORK)
        assert not keys.verify_text(key, MESSAGE, text, "kern.header", NETWORK)
        assert not keys.verify_text(key, MESSAGE, text, "kern.tx", OTHER)
        for other, (another, _) in made.items():
            if other != number:
                assert not keys.verify_text(another, MESSAGE, text, "kern.tx", NETWORK)
    for unreadable in ("ksig4." + made[2][1][6:], made[2][1][:-1], "", None):
        assert keys.verify_text(made[2][0], MESSAGE, unreadable, "kern.tx", NETWORK) is False


def test_a_transaction_that_a_hash_key_signs_verifies_with_that_key():
    tx = {"kind": "transfer", "sender": ref.account_address(NETWORK, PAIR.public_key, PAIR.backup_key), "nonce": 1,
          "fee": 1, "gas_limit": 0, "chain_id": "kern-devnet", "recipient": ref.address_from_hash(NETWORK, bytes(48)),
          "amount": 5}
    key = keys.EmergencyKey(SEED, NETWORK, 3)
    signed = {**tx, "signature": keys.hash_signature_text(3, key.sign(schemas.signed_transaction(tx), "kern.tx",
                                                                      deterministic=True))}
    assert schemas.verify_transaction(NETWORK, signed, key.public_key)
    assert not schemas.verify_transaction(NETWORK, {**signed, "amount": 6}, key.public_key)
    assert not schemas.verify_transaction(NETWORK, signed, PAIR.public_key)
    # A block of normal operation carries no such transaction: its form is refused.
    assert _refusal(schemas.TRANSACTION, signed) == ("bad_signature", "signature")


def test_a_scheme_a_test_adds_is_read_while_it_stands_and_never_after(monkeypatch):
    key = _pattern(32)
    text, before = "kpk4." + key.hex(), dict(keys.SCHEMES)
    signature = "ksig4." + hmac.new(key, keys.signing_context("kern.tx", NETWORK) + MESSAGE,
                                    hashlib.sha256).hexdigest()

    def read() -> tuple:
        return (_refusal(schemas.key, text), _refusal(schemas.signature, signature),
                keys.verify_text(key, MESSAGE, signature, "kern.tx", NETWORK))

    refused = (("bad_key", ""), ("bad_signature", ""), False)
    assert read() == refused
    with monkeypatch.context() as patch:
        patch.setitem(keys.SCHEMES, TESTED, TOY)
        assert read() == (None, None, True)
        # It is a scheme of every day: the keys built on hash functions stand where they stood.
        assert _refusal(schemas.key, keys.emergency_key_text(2, _pattern(48))) == ("bad_key", "")
    assert read() == refused and keys.SCHEMES == before and list(keys.SCHEMES) == [1, 2, 3]


def test_the_types_of_a_key_and_of_a_signature_take_the_scheme_of_every_day():
    assert _refusal(schemas.key, keys.public_key_text(PAIR.public_key)) is None
    for number in keys.EMERGENCY_SCHEMES:
        size = keys.HASH_SIGNATURE_BYTES[number]
        assert _refusal(schemas.key, keys.emergency_key_text(number, _pattern(48))) == ("bad_key", "")
        assert _refusal(schemas.signature, keys.hash_signature_text(number, _pattern(size))) == ("bad_signature", "")
    assert _refusal(schemas.key, 5) == ("wrong_type", "") == _refusal(schemas.signature, None)


# ---------------------------------------------------------------------------
# The contexts, and which key signs in which
# ---------------------------------------------------------------------------

def test_twelve_purposes_and_the_keys_that_sign_in_each():
    assert len(keys.PURPOSES) == 12 == len(set(keys.PURPOSES)) and keys.PURPOSES == ref.PURPOSES
    assert keys.PURPOSES[10:] == ("kern.exit", "kern.possess")
    everyday = keys.PURPOSES[:7]
    assert everyday[-1] == "kern.rotate"
    assert keys.HYBRID_PURPOSES == everyday == ref.HYBRID_PURPOSES
    # A backup key signs a rescue, a declaration and the proof that its holder has it; an emergency key what a key
    # of every day signs, a rotation included; that of a validator a withdrawal and a vote of the exit as well.
    assert keys.BACKUP_PURPOSES == ("kern.rescue", "kern.emergency", "kern.possess") == ref.BACKUP_PURPOSES
    assert keys.EMERGENCY_PURPOSES == {2: everyday, 3: everyday + ("kern.withdraw", "kern.exit")}
    signers = {purpose: [name for name, purposes in (
        ("hybrid", keys.HYBRID_PURPOSES), ("backup", keys.BACKUP_PURPOSES), ("account", keys.EMERGENCY_PURPOSES[2]),
        ("validator", keys.EMERGENCY_PURPOSES[3])) if purpose in purposes] for purpose in keys.PURPOSES}
    assert signers["kern.exit"] == ["validator"] == signers["kern.withdraw"]
    assert signers["kern.possess"] == ["backup"] == signers["kern.rescue"] == signers["kern.emergency"]
    assert all(signers[purpose] == ["hybrid", "account", "validator"] for purpose in everyday)
    for purpose in keys.PURPOSES:
        context = keys.signing_context(purpose, NETWORK)
        assert context == purpose.encode("ascii") + b"\x00" + NETWORK and len(context) <= 48


def test_a_backup_key_signs_its_proof_of_possession_and_nothing_else_there():
    backup, validator = keys.BackupKey(SEED, NETWORK), keys.EmergencyKey(SEED, NETWORK, 3)
    assert "kern.possess" in keys.PURPOSES
    proof = backup.sign(MESSAGE, "kern.possess", deterministic=True)
    assert [purpose for purpose in keys.PURPOSES
            if keys.verify_backup(backup.public_key, MESSAGE, proof, purpose, NETWORK)] == ["kern.possess"]
    assert not keys.verify_backup(backup.public_key, MESSAGE, proof, "kern.possess", OTHER)
    vote = validator.sign(MESSAGE, "kern.exit", deterministic=True)
    assert [purpose for purpose in keys.PURPOSES
            if keys.verify_emergency(3, validator.public_key, MESSAGE, vote, purpose, NETWORK)] == ["kern.exit"]
    account = keys.EmergencyKey(SEED, NETWORK, 2)
    for key, purpose in ((backup, "kern.exit"), (validator, "kern.possess"), (account, "kern.possess"),
                         (account, "kern.exit"), (PAIR, "kern.exit"), (PAIR, "kern.possess")):
        with pytest.raises(ValueError):
            key.sign(MESSAGE, purpose)
    # Not even a signature made in that context with the mechanism under the profile.
    for scheme, purpose in ((2, "kern.possess"), (3, "kern.possess"), (2, "kern.exit")):
        key = {2: account, 3: validator}[scheme]
        context = keys.signing_context(purpose, NETWORK)
        forged = slhdsa.sign(keys.EMERGENCY_PARAMETER_SETS[scheme], MESSAGE, context, key._pair()[0], None)
        assert slhdsa.verify(keys.EMERGENCY_PARAMETER_SETS[scheme], MESSAGE, context, forged, key.public_key)
        assert not keys.verify_emergency(scheme, key.public_key, MESSAGE, forged, purpose, NETWORK)
    context = keys.signing_context("kern.exit", NETWORK)
    forged = slhdsa.sign(keys.EMERGENCY_PARAMETER_SETS[2], MESSAGE, context, backup._pair()[0], None)
    assert not keys.verify_backup(backup.public_key, MESSAGE, forged, "kern.exit", NETWORK)


def test_the_vectors_of_an_exit_hold_a_signature_of_each_new_purpose():
    written = VECTORS["exit"]
    message = bytes.fromhex(written["message"])
    assert message == MESSAGE

    def verdicts(entry: dict, network: bytes) -> list[str]:
        signature = keys.hash_signature_from_text(3 if entry["key"] == "validator" else 2, entry["signature"])
        if entry["key"] == "backup":
            key = keys.backup_key_from_text(entry["public_key"])
            return [p for p in keys.PURPOSES if keys.verify_backup(key, message, signature, p, network)]
        scheme, key = keys.key_of_text(entry["public_key"])
        return [p for p in keys.PURPOSES if keys.verify_emergency(scheme, key, message, signature, p, network)]

    assert [(entry["key"], entry["purpose"]) for entry in written["signatures"]] == [
        ("backup", "kern.possess"), ("account", "kern.rotate"), ("validator", "kern.rotate"),
        ("validator", "kern.exit")]
    for entry in written["signatures"]:
        assert verdicts(entry, NETWORK) == [entry["purpose"]] and verdicts(entry, OTHER) == []
    assert len(written["out_of_purpose"]) == 4
    for entry in written["out_of_purpose"]:
        assert verdicts(entry, NETWORK) == [], (entry["key"], entry["purpose"])


# ---------------------------------------------------------------------------
# The address of a first pair of scheme 2, and the entry of the key registry
# ---------------------------------------------------------------------------

def test_the_address_of_a_first_pair_of_scheme_2():
    key, backup = _pattern(48, 13, 7), _pattern(48, 11, 5)
    committed = keys.H("kern.addr", NETWORK, b"\x02" + key + backup)
    assert not _refuses(keys.account_address, NETWORK, key, backup, 2)
    address = keys.account_address(NETWORK, key, backup, 2)
    assert address == keys.address_from_hash(NETWORK, committed) == ref.account_address(NETWORK, key, backup, 2)
    assert len(address) == 75 and address.startswith("kn1")
    # The number of the scheme is hashed, and so are the network and each key.
    others = {keys.address_from_hash(NETWORK, keys.H("kern.addr", NETWORK, b"\x01" + key + backup)),
              keys.account_address(OTHER, key, backup, 2), keys.account_address(NETWORK, backup, key, 2),
              keys.account_address(NETWORK, PAIR.public_key, backup)}
    assert len(others) == 4 and address not in others
    assert keys.account_address(NETWORK, PAIR.public_key, PAIR.backup_key, 1) == PAIR.address
    # A key has the length of its scheme, and no address is the one of a first pair of scheme 3.
    for given in ((PAIR.public_key, backup, 2), (key, backup, 1), (key, backup, 3), (key, backup, 4),
                  (key, backup, True), (key, backup, "2"), (key[:-1], backup, 2), (key, backup[:-1], 2)):
        assert _refuses(keys.account_address, NETWORK, *given), given[2]
    written = VECTORS["exit"]["address"]
    assert written["address"] == address and written["hash"] == committed.hex()
    assert written["address_other_network"] == keys.account_address(OTHER, key, backup, 2)


def entry(level: int, scheme: int, key: bytes, backup: bytes | None) -> dict:
    """An entry of the key registry, whose backup key is left out when there is none."""
    text = keys.public_key_text(key) if scheme == 1 else keys.emergency_key_text(scheme, key)
    return {"from": level, "public_key": text,
            **({} if backup is None else {"backup_key": keys.backup_key_text(backup)})}


def test_a_key_of_scheme_2_or_3_stands_in_a_key_entry():
    for scheme in keys.EMERGENCY_SCHEMES:
        for backup in (_pattern(48, 11, 5), None):
            assert _refusal(kern_state.KEY_ENTRY, entry(7, scheme, _pattern(48), backup)) is None
    whole = entry(7, 1, PAIR.public_key, PAIR.backup_key)
    assert _refusal(kern_state.KEY_ENTRY, whole) is None
    # A key of every day comes with its backup key.
    assert _refusal(kern_state.KEY_ENTRY, entry(7, 1, PAIR.public_key, None)) == ("inconsistent", "backup_key")
    for text in ("kpk4." + "A" * 64, "kbk1." + "A" * 64, "kpk2." + "A" * 63, "kpk3." + "A" * 65):
        assert _refusal(kern_state.KEY_ENTRY, {**whole, "public_key": text}) == ("bad_key", "public_key")


def test_the_registry_reads_a_key_by_its_scheme():
    state, holder = at_level(100), validator(0)
    first = state["keys"][holder][0]
    same = _pattern(48, 5, 1)
    state["keys"][holder] = [first, entry(40, 3, same, None), entry(60, 2, same, _pattern(48, 3, 9))]
    everyday = keys.public_key_from_text(first["public_key"])
    assert [kern_state.key_at(state, holder, level) for level in (0, 39, 40, 59, 60, 101)] == [
        (1, everyday), (1, everyday), (3, same), (3, same), (2, same), (2, same)]
    assert kern_state.current_key(state, holder, 45) == same and kern_state.current_key(state, holder, 39) == everyday
    assert kern_state.key_at(state, PAIR.address, 45) is None
    assert kern_state.current_key(state, PAIR.address, 45) is None
    assert kern_state.unusable_keys(state) == []


def test_an_entry_without_a_backup_key_leaves_its_address_without_one():
    state, holder = at_level(100), validator(0)
    first = state["keys"][holder][0]
    wait = state["constants"]["backup_key_delay_blocks"]
    waiting = entry(20, 1, bytes([1]) * keys.PUBLIC_KEY_BYTES, _pattern(48, 3, 9))
    state["keys"][holder] = [first, waiting, entry(40, 3, _pattern(48), None)]
    before = keys.backup_key_from_text(first["backup_key"])
    # The key of the rotation still waited when the entry without a backup key came: it is not read after it.
    assert [kern_state.current_backup_key(state, holder, level) for level in (39, 40, 20 + wait, 10 * wait)] == [
        before, None, None, None]


def test_the_number_of_a_scheme_is_a_whole_number_and_nothing_that_equals_one():
    """`True` equals 1, and 2.0 equals 2: neither is the number of a scheme,
    in an address, in a derivation or in a verification."""
    seed, message = bytes(range(32)), b"kern tests: a message"
    public_key, backup_key = keys.emergency_public_key(seed, NETWORK, 2), keys.BackupKey(seed, NETWORK).public_key
    everyday = keys.Keypair(seed, NETWORK).public_key
    keys.account_address(NETWORK, everyday, backup_key, 1)
    keys.account_address(NETWORK, public_key, backup_key, 2)
    for given, scheme in ((everyday, True), (everyday, 1.0), (public_key, 2.0)):
        assert _refuses(keys.account_address, NETWORK, given, backup_key, scheme), scheme
    for scheme in (True, 2.0, 3.0):
        assert _refuses(keys.emergency_public_key, seed, NETWORK, scheme), scheme
        component = {True: "mldsa65", 2.0: "slhdsa192s-sk-seed", 3.0: "slhdsa192f-sk-seed"}[scheme]
        assert keys._info(NETWORK, component, int(scheme)) and _refuses(keys._info, NETWORK, component, scheme), scheme
    made = keys.EmergencyKey(seed, NETWORK, 2).sign(message, "kern.tx", deterministic=True)
    assert keys.verify_emergency(2, public_key, message, made, "kern.tx", NETWORK)
    assert not keys.verify_emergency(2.0, public_key, message, made, "kern.tx", NETWORK)
