# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The blocks of an emergency after the first, in kern.emergency.

docs/api-stability.md, section 9.33, gives the header, the proposals, the
votes and the certificates of the blocks of an emergency after the first
emergency block. These tests hold kern.emergency to it, on the world of
tests/emergency_world.py.

- They are the objects of sections 9.6 and 9.7 with a signature of an
  emergency key of scheme 3: the same members, and what each signs is
  what the object of normal operation signs, in the same context.
- Their member `level` sets them apart from the messages of the
  instance, which name a crisis and no level.
- A transaction that a key of FIPS 205 signs has a witness leaf whose
  flags name the parameter set of its signature: one reading, and never
  the flags of a leaf of normal operation.
- An evidence holds two votes of a block of an emergency as it holds two
  votes of the instance: of one validator, one kind, one level and one
  round, for two blocks.

Which key signs for a validator at a level, the proposer of a block and
the weight of a certificate are rules of a state that these forms do not
hold. No node of this version builds, sends or takes one of these blocks.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from emergency_world import (NETWORK, OTHER, at_level, backup_public_key, backup_seed, hybrid, record, unsigned,
                             validator)
from kern import emergency, keys, schemas

Refused = schemas.Refused
LEVEL = 22                                       # the level after the first emergency block, over a P of level 20


def refused(schema: str, value: Any) -> tuple[str, str]:
    """The rule a form refuses a value by, and where."""
    with pytest.raises(Refused) as caught:
        emergency.check(schema, value, NETWORK)
    return caught.value.rule, caught.value.where


def accepted(schema: str, value: Any) -> bool:
    try:
        emergency.check(schema, value, NETWORK)
    except Refused:
        return False
    return True


def block_hash(tag: str) -> str:
    return hashlib.sha3_384(f"kern tests: a block of an emergency {tag}".encode()).hexdigest()


def block_message(kind: str, number: int, round_: int = 0, tag: str = "x", level: int = LEVEL,
                  signer: int | None = None, **more: Any) -> dict:
    """A message of a block of an emergency by validator `number`, signed
    by the emergency key of scheme 3 of backup seed `signer`, its own by
    default."""
    unsigned_part = {"kind": kind, "level": level, "round": round_, "block_hash": block_hash(tag),
                     "validator": validator(number), **more}
    seed = backup_seed(number if signer is None else signer)
    return {**unsigned_part, "signature": emergency.sign_emergency_message(seed, NETWORK, unsigned_part,
                                                                           deterministic=True)}


def block_header(proposer: int = 1, **members: Any) -> dict:
    """A header of level 22, on the first emergency block, that the
    emergency key of scheme 3 of validator `proposer` signs."""
    value = {"version": 1, "level": LEVEL, "payload_round": 0, "timestamp": 1_794_000_110,
             "parent_hash": block_hash("first"), "state_root": block_hash("state"), "txs_root": block_hash("txs"),
             "witness_root": block_hash("witnesses"), "draw_salt": "5a" * 16, "proposer": validator(proposer),
             **members}
    return {**value, "signature": emergency.sign_emergency_header(backup_seed(proposer), NETWORK, value,
                                                                  deterministic=True)}


def names(check: Any) -> list[str]:
    return [name for name, _, _ in check.fields]


# ---------------------------------------------------------------------------
# The votes, the proposals and the certificates
# ---------------------------------------------------------------------------

def test_an_emergency_vote_has_the_members_of_a_vote_and_a_signature_of_scheme_3():
    """A vote of a block of an emergency is a vote of section 9.6 whose
    signature is a `validator signature`: the same members, in the same
    order, and each form refuses the signature of the other."""
    assert names(emergency.EMERGENCY_VOTE) == names(schemas.VOTE)
    vote = block_message("endorse", 0, round_=2)
    emergency.check("emergency vote", vote, NETWORK)
    assert refused("emergency vote", {**vote, "kind": "propose"}) == ("bad_text", "kind")
    assert refused("emergency vote", {**vote, "level": -1}) == ("out_of_range", "level")
    assert refused("emergency vote", {**vote, "round": 2**32}) == ("out_of_range", "round")
    assert refused("emergency vote", {**vote, "signature": unsigned(0)["signature"]}) == ("bad_signature", "signature")
    hybrid_vote = {**vote, "signature": schemas.sign_message(hybrid(0), vote)}
    schemas.check("vote", hybrid_vote, NETWORK)
    assert refused("emergency vote", hybrid_vote) == ("bad_signature", "signature")
    with pytest.raises(Refused) as caught:
        schemas.check("vote", vote, NETWORK)
    assert (caught.value.rule, caught.value.where) == ("bad_signature", "signature")


def test_what_a_message_of_an_emergency_block_signs_is_what_a_message_of_the_consensus_signs():
    """What is signed does not change with the scheme (note, section 6.2):
    a message of a block of an emergency signs the message without its
    signature, as a message of section 9.6 does, in the context of its
    kind, and its signature verifies there alone, on one network."""
    key = keys.emergency_public_key(backup_seed(1), NETWORK, 3)
    for kind, more in (("propose", {"valid_round": 0}), ("preendorse", {}), ("endorse", {})):
        message = block_message(kind, 1, round_=1, **more)
        signed = schemas.signed_message(message)
        assert signed == keys.canonical_json({name: value for name, value in message.items() if name != "signature"})
        signature = keys.hash_signature_from_text(3, message["signature"])
        for purpose in keys.PURPOSES:
            assert keys.verify_emergency(3, key, signed, signature, purpose, NETWORK) == (
                purpose == schemas.PURPOSES[kind]), (kind, purpose)
        assert not keys.verify_emergency(3, key, signed, signature, schemas.PURPOSES[kind], OTHER)


def test_the_member_level_sets_the_messages_of_a_block_apart_from_those_of_the_instance():
    """A message of a block of an emergency names a level and no crisis, a
    message of the instance a crisis and no level: each form refuses the
    other, and no canonical JSON of one is that of the other (sections
    9.27 and 9.33)."""
    vote = block_message("endorse", 0)
    assert refused("instance vote", vote) == ("unknown_field", "level")
    instance = {**{name: value for name, value in vote.items() if name != "level"}, "crisis": 1}
    assert refused("emergency vote", instance) == ("unknown_field", "crisis")
    for block_form, instance_form in ((emergency.EMERGENCY_VOTE, emergency.INSTANCE_VOTE),
                                      (emergency.EMERGENCY_PROPOSE, emergency.INSTANCE_PROPOSE),
                                      (emergency.EMERGENCY_CERTIFICATE, emergency.INSTANCE_CERTIFICATE)):
        assert "level" in names(block_form) and "crisis" not in names(block_form)
        assert "crisis" in names(instance_form) and "level" not in names(instance_form)


def test_a_pre_endorsement_of_an_emergency_signs_a_valid_round_and_an_endorsement_has_none():
    """The rule of a vote of section 9.6, on a vote and on a certificate."""
    vote = block_message("preendorse", 0, round_=3, valid_round=1)
    emergency.check("emergency vote", vote, NETWORK)
    lock = {**{name: value for name, value in vote.items() if name not in ("validator", "signature")},
            "signatures": {vote["validator"]: vote["signature"]}}
    emergency.check("emergency certificate", lock, NETWORK)
    for schema, value in (("emergency vote", vote), ("emergency certificate", lock)):
        assert refused(schema, {**value, "kind": "endorse"}) == ("inconsistent", "valid_round"), schema
        assert refused(schema, {**value, "valid_round": 3}) == ("inconsistent", "valid_round"), schema


def test_an_emergency_propose_message_and_its_valid_round():
    assert names(emergency.EMERGENCY_PROPOSE) == names(schemas.PROPOSE)
    proposal = block_message("propose", 2, round_=3, valid_round=1)
    emergency.check("emergency propose message", proposal, NETWORK)
    emergency.check("emergency propose message", block_message("propose", 2, round_=3), NETWORK)
    assert refused("emergency propose message", {**proposal, "valid_round": 3}) == ("inconsistent", "valid_round")
    assert refused("emergency propose message", {**proposal, "kind": "endorse"}) == ("bad_text", "kind")
    assert refused("emergency propose message", {**proposal, "crisis": 1}) == ("unknown_field", "crisis")


def test_an_emergency_certificate_holds_the_vote_of_each_validator_once():
    """A certificate of a block of an emergency is a certificate of
    section 9.6 whose signatures are of scheme 3: the signature under an
    address is the one of the vote made of its four fields and of that
    address, and a validator has one entry, its address."""
    assert names(emergency.EMERGENCY_CERTIFICATE) == names(schemas.CERTIFICATE)
    votes = [block_message("endorse", number, round_=1) for number in (0, 2)]
    certificate = {"kind": "endorse", "level": LEVEL, "round": 1, "block_hash": block_hash("x"),
                   "signatures": {vote["validator"]: vote["signature"] for vote in votes}}
    emergency.check("emergency certificate", certificate, NETWORK)
    for vote in votes:
        assert schemas.vote_of(certificate, vote["validator"]) == vote
    assert refused("emergency certificate", {**certificate, "signatures": {}}) == ("out_of_range", "signatures")
    assert refused("emergency certificate", {**certificate, "crisis": 1}) == ("unknown_field", "crisis")
    hybrid_signature = schemas.sign_message(hybrid(0), votes[0])
    assert refused("emergency certificate", {**certificate, "signatures": {validator(0): hybrid_signature}}) == (
        "bad_signature", f"signatures.{validator(0)}")
    many = {keys.address_from_hash(NETWORK, hashlib.sha3_384(b"kern tests: signer %d" % n).digest()):
            votes[0]["signature"] for n in range(schemas.LIMITS["certificate_signatures"] + 1)}
    assert refused("emergency certificate", {**certificate, "signatures": many}) == ("out_of_range", "signatures")
    assert schemas.LIMITS["certificate_signatures"] == 1_024


# ---------------------------------------------------------------------------
# The header
# ---------------------------------------------------------------------------

def test_an_emergency_header_is_a_header_of_section_9_7_signed_by_a_key_of_scheme_3():
    """The header of a block of an emergency after the first has the
    members of a header of section 9.7, `emergency_root` included when the
    block carries objects of an emergency, and a `validator signature` of
    its proposer in `kern.header`."""
    assert names(emergency.EMERGENCY_HEADER) == names(schemas.HEADER)
    header = block_header()
    emergency.check("emergency header", header, NETWORK)
    emergency.check("emergency header", block_header(emergency_root=block_hash("objects")), NETWORK)
    signed = schemas.signed_header(header)
    key = keys.emergency_public_key(backup_seed(1), NETWORK, 3)
    signature = keys.hash_signature_from_text(3, header["signature"])
    for purpose in keys.PURPOSES:
        assert keys.verify_emergency(3, key, signed, signature, purpose, NETWORK) == (purpose == "kern.header")
    assert not keys.verify_emergency(3, key, signed, signature, "kern.header", OTHER)
    assert refused("emergency header", {**header, "crisis": 1}) == ("unknown_field", "crisis")
    assert refused("emergency header", {**header, "version": 2}) == ("out_of_range", "version")
    hybrid_header = {**header, "signature": schemas.sign_header(hybrid(1), header)}
    schemas.check("header", hybrid_header, NETWORK)
    assert refused("emergency header", hybrid_header) == ("bad_signature", "signature")


def test_a_block_of_an_emergency_is_named_by_its_hash_as_any_block():
    """The hash of a block of an emergency is the one of section 9.7, of
    its header without the signature: its proposals and its votes name it
    so. A first emergency header has members that this header has not:
    the two never have one canonical JSON."""
    header = block_header()
    hashed = schemas.block_hash(NETWORK, header)
    assert hashed == keys.H("kern.block", NETWORK, schemas.signed_header(header))
    assert set(names(emergency.FIRST_HEADER)) - set(names(emergency.EMERGENCY_HEADER)) == {
        "profile", "network_id", "crisis", "previous_checkpoint", "declarations_root", "headers_root", "weights"}
    assert accepted("emergency vote", {**block_message("endorse", 0), "block_hash": hashed.hex()})


# ---------------------------------------------------------------------------
# The witness leaf of a transaction of an emergency
# ---------------------------------------------------------------------------

def transaction(number: int = 0, scheme: int = 3, **carried: Any) -> dict:
    """A transfer of validator `number`, signed in `kern.tx` by its
    emergency key of `scheme`, with the keys `carried`."""
    unsigned_part = {"kind": "transfer", "sender": validator(number), "nonce": 4, "fee": 0, "gas_limit": 0,
                     "chain_id": "kern-devnet", "recipient": validator(3), "amount": 5}
    made = keys.EmergencyKey(backup_seed(number), NETWORK, scheme).sign(schemas.signed_transaction(unsigned_part),
                                                                       "kern.tx", deterministic=True)
    return {**unsigned_part, "signature": keys.hash_signature_text(scheme, made), **carried}


def test_the_witness_leaf_of_a_transaction_signed_by_an_emergency_key():
    """H("kern.witness", identifier || flags || [public key || backup key]
    || signature), where bit 0 of the flags says that the two keys of the
    sender are carried, bit 2 that the signature is one of
    SLH-DSA-SHAKE-192s and bit 3 one of SLH-DSA-SHAKE-192f (section 9.33)."""
    tx = transaction()
    identifier = schemas.transaction_id(NETWORK, tx)
    signature = keys.hash_signature_from_text(3, tx["signature"])
    assert emergency.emergency_witness_leaf(NETWORK, tx) == keys.H("kern.witness", NETWORK,
                                                                   identifier + bytes([8]) + signature)
    of_scheme_2 = {**tx, "signature": keys.hash_signature_text(2, bytes(range(256)) * 63 + bytes(96))}
    shorter = keys.hash_signature_from_text(2, of_scheme_2["signature"])
    assert emergency.emergency_witness_leaf(NETWORK, of_scheme_2) == keys.H("kern.witness", NETWORK,
                                                                            identifier + bytes([4]) + shorter)
    public_key, backup_key = hybrid(0).public_key, backup_public_key(backup_seed(0))
    carrying = {**of_scheme_2, "public_key": keys.public_key_text(public_key),
                "backup_key": keys.backup_key_text(backup_key)}
    assert schemas.transaction_id(NETWORK, carrying) == identifier
    assert emergency.emergency_witness_leaf(NETWORK, carrying) == keys.H(
        "kern.witness", NETWORK, identifier + bytes([5]) + public_key + backup_key + shorter)
    assert emergency.emergency_witness_leaf(NETWORK, {**tx, **{name: carrying[name] for name in (
        "public_key", "backup_key")}}) == keys.H("kern.witness", NETWORK, identifier + bytes([9]) + public_key
                                                  + backup_key + signature)


def test_a_witness_of_an_emergency_is_never_read_as_one_of_normal_operation():
    """The leaf of normal operation reads a hybrid signature and sets bits
    0 and 1 alone; the leaf of an emergency reads a signature of FIPS 205
    and sets bit 2 or 3. Each refuses the witness of the other, and a
    second signature is of the parameter set of the first."""
    tx = transaction()
    hybrid_tx = {**tx, "signature": schemas.sign_transaction(hybrid(0), tx)}
    schemas.witness_leaf(NETWORK, hybrid_tx)
    with pytest.raises(ValueError):
        emergency.emergency_witness_leaf(NETWORK, hybrid_tx)
    with pytest.raises(ValueError):
        schemas.witness_leaf(NETWORK, tx)
    with pytest.raises(ValueError):
        emergency.emergency_witness_leaf(NETWORK, {**tx, "second_signature": hybrid_tx["signature"]})


def test_the_witness_root_of_a_block_of_an_emergency():
    """The root of the witness leaves of its transactions, in their order,
    a tree of section 4.4 of the note, as `witness_root` is in section 9.7."""
    txs = [transaction(0), transaction(2)]
    leaves = [emergency.emergency_witness_leaf(NETWORK, tx) for tx in txs]
    assert emergency.emergency_witness_root(NETWORK, txs) == keys.merkle_root(NETWORK, leaves)
    assert emergency.emergency_witness_root(NETWORK, txs[::-1]) == keys.merkle_root(NETWORK, leaves[::-1])
    assert emergency.emergency_witness_root(NETWORK, []) == keys.merkle_root(NETWORK, [])


# ---------------------------------------------------------------------------
# The evidence of a fault of a block of an emergency
# ---------------------------------------------------------------------------

def in_order(one: dict, other: dict) -> tuple[dict, dict]:
    first, second = sorted((one, other), key=lambda vote: vote["block_hash"])
    return first, second


def test_two_votes_of_one_level_and_round_for_two_blocks_of_an_emergency_are_a_fault():
    """Two votes of a block of an emergency of one validator, one kind,
    one level and one round, for two blocks, are a fault, and an evidence
    holds them as it holds two votes of the instance, the one for the
    lower hash first (sections 9.30 and 9.33)."""
    lower, higher = in_order(block_message("endorse", 0, round_=1, tag="x"),
                             block_message("endorse", 0, round_=1, tag="y"))
    evidence = {"kind": "emergency_evidence", "vote_a": lower, "vote_b": higher}
    assert accepted("emergency evidence", evidence)
    assert emergency.emergency_evidence(higher, lower) == evidence == emergency.emergency_evidence(lower, higher)
    for change, where in (({"level": LEVEL + 1}, "vote_b.level"), ({"round": 2}, "vote_b.round"),
                          ({"kind": "preendorse"}, "vote_b.kind"), ({"validator": validator(1)}, "vote_b.validator")):
        assert refused("emergency evidence", {**evidence, "vote_b": {**higher, **change}}) == ("inconsistent", where)
        with pytest.raises(ValueError):
            emergency.emergency_evidence(lower, {**higher, **change})
    assert refused("emergency evidence", {**evidence, "vote_b": lower}) == ("inconsistent", "vote_b.block_hash")
    assert refused("emergency evidence", {**evidence, "vote_a": higher, "vote_b": lower}) == (
        "inconsistent", "vote_b.block_hash")


def test_an_evidence_holds_two_votes_of_one_form():
    """A vote of the instance and a vote of a block of an emergency are no
    pair: an evidence holds two of one form."""
    block_vote = block_message("endorse", 0, round_=1, tag="y")
    instance_part = {"kind": "endorse", "crisis": 1, "round": 1, "block_hash": block_hash("x"),
                     "validator": validator(0)}
    instance_vote = {**instance_part, "signature": emergency.sign_instance_message(
        backup_seed(0), NETWORK, instance_part, deterministic=True)}
    for one, other in ((instance_vote, block_vote), (block_vote, instance_vote)):
        assert refused("emergency evidence", {"kind": "emergency_evidence", "vote_a": one, "vote_b": other}) == (
            "inconsistent", "vote_b")
        with pytest.raises(ValueError):
            emergency.emergency_evidence(one, other)


def test_an_evidence_of_two_votes_of_a_block_carries_no_declaration():
    """The registry gives the one key that a vote of a level counts by
    (section 9.31): a declaration would bind another one to nobody."""
    lower, higher = in_order(block_message("endorse", 0, round_=1, tag="x"),
                             block_message("endorse", 0, round_=1, tag="y"))
    evidence = {"kind": "emergency_evidence", "vote_a": lower, "vote_b": higher}
    assert accepted("emergency evidence", evidence)
    for number in (0, 1):
        assert refused("emergency evidence", {**evidence, "declarations": [unsigned(number)]}) == (
            "unknown_field", "declarations")


def test_an_evidence_of_two_votes_of_a_block_is_judged_on_a_state_in_an_emergency():
    """The rules of an evidence on a state judge two votes of the instance
    and two votes of a block of an emergency after the first (section 9.31):
    these are of a level that follows the start of the emergency. A state in
    its normal regime knows no such level (tests/test_emergency_regime.py
    has the others)."""
    lower, higher = in_order(block_message("endorse", 0, round_=1, tag="x"),
                             block_message("endorse", 0, round_=1, tag="y"))
    evidence = {"kind": "emergency_evidence", "vote_a": lower, "vote_b": higher}
    assert accepted("emergency evidence", evidence)
    assert emergency.evidence_rule(NETWORK, at_level(40), record(), evidence) == "not_this_crisis"
