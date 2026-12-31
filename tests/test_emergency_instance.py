# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The instance that makes the first emergency block final, in kern.emergency.

docs/api-stability.md, sections 9.27 to 9.30, gives the messages and the
certificate of the instance of a crisis, the order of its proposers, its
fault and its evidence, then the first emergency block, its declarations
and its headers, the final first block and its short fingerprint. These
tests hold kern.emergency to them, on the world of
tests/emergency_world.py: four validators, whose declarations make the D
of a first block.

- A message of the instance names its crisis, its round and the hash of
  the block it is for, and no level: one instance for a crisis, whatever
  the height of the parent of each candidate. It is signed by the
  emergency key that the declaration of its validator in D names.
- A fault of the instance is two votes of one kind, one crisis and one
  round, for two blocks, by one emergency key.

No node of this version conducts an emergency: it judges the objects of one
that a block of every day carries, and makes none.
"""

from __future__ import annotations

import base64
import hashlib
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from emergency_world import (NETWORK, at_level, backup_public_key, backup_seed, declared, departed, included, record,
                             silence, validator, withdrawn)
from kern import emergency, keys, schemas, slhdsa

Refused = schemas.Refused


def refused(schema: str, value: Any) -> tuple[str, str]:
    """The rule a form refuses a value by, and where."""
    with pytest.raises(Refused) as caught:
        emergency.check(schema, value, NETWORK)
    return caught.value.rule, caught.value.where


def block_hash(tag: str) -> str:
    return hashlib.sha3_384(f"kern tests: the first emergency block {tag}".encode()).hexdigest()


def d_of(*numbers: int) -> list[dict]:
    """D: the declarations of these validators, in the order of their
    addresses."""
    return sorted((declared(number) for number in numbers), key=lambda declaration: declaration["validator"])


def message(kind: str, number: int, round_: int = 0, tag: str = "x", crisis: int = 1, signer: int | None = None,
            purpose: str | None = None, **more: Any) -> dict:
    """A message of the instance by validator `number`, signed by the
    emergency key of backup seed `signer` (its own by default), in
    `purpose` (the one of its kind by default)."""
    unsigned_part = {"kind": kind, "crisis": crisis, "round": round_, "block_hash": block_hash(tag),
                     "validator": validator(number), **more}
    if purpose is None:
        signature = emergency.sign_instance_message(backup_seed(number if signer is None else signer), NETWORK,
                                                    unsigned_part, deterministic=True)
    else:
        key = keys.EmergencyKey(backup_seed(number if signer is None else signer), NETWORK, 3)
        made = key.sign(emergency.signed_message(unsigned_part), purpose, deterministic=True)
        signature = keys.hash_signature_text(3, made)
    return {**unsigned_part, "signature": signature}


# ---------------------------------------------------------------------------
# Section 9.27: the messages and the certificate of the instance
# ---------------------------------------------------------------------------

def test_an_instance_vote_names_its_crisis_and_no_level():
    vote = message("endorse", 0, round_=2)
    emergency.check("instance vote", vote, NETWORK)
    assert [name for name, _, _ in emergency.INSTANCE_VOTE.fields] == [
        "kind", "crisis", "round", "block_hash", "validator", "valid_round", "signature"]
    assert "level" not in vote
    assert refused("instance vote", {**vote, "level": 21}) == ("unknown_field", "level")
    # What it signs is never what a vote of a block of normal operation signs: one has `crisis`, the other
    # `level`, and both are refused by the form of the other.
    with pytest.raises(Refused):
        schemas.check("vote", vote, NETWORK)
    signed = emergency.signed_message(vote)
    assert signed == keys.canonical_json({name: value for name, value in vote.items() if name != "signature"})
    assert b'"crisis":1' in signed and b'"level"' not in signed
    key = keys.emergency_public_key(backup_seed(0), NETWORK, 3)
    signature = keys.hash_signature_from_text(3, vote["signature"])
    for purpose in keys.PURPOSES:
        assert keys.verify_emergency(3, key, signed, signature, purpose, NETWORK) == (purpose == "kern.endorse")


def test_the_form_of_the_messages_and_the_certificate_of_the_instance():
    vote, proposal = message("preendorse", 1), message("propose", 1, round_=3, valid_round=1)
    emergency.check("instance vote", vote, NETWORK)
    emergency.check("instance propose message", proposal, NETWORK)
    assert refused("instance vote", {**vote, "kind": "propose"}) == ("bad_text", "kind")
    assert refused("instance vote", {**vote, "crisis": 0}) == ("out_of_range", "crisis")
    assert refused("instance vote", {**vote, "round": 2**32}) == ("out_of_range", "round")
    assert refused("instance vote", {**vote, "signature": declared(1)["signature"]}) == ("bad_signature", "signature")
    assert refused("instance propose message", {**proposal, "valid_round": 3}) == ("inconsistent", "valid_round")
    # A pre-endorsement of a block proposed again signs the valid round of the proposal, and an endorsement none.
    again = message("preendorse", 1, round_=3, valid_round=1)
    emergency.check("instance vote", again, NETWORK)
    assert b'"valid_round":1' in emergency.signed_message(again)
    assert refused("instance vote", {**again, "valid_round": 3}) == ("inconsistent", "valid_round")
    assert refused("instance vote", {**again, "kind": "endorse"}) == ("inconsistent", "valid_round")
    lock = {"kind": "preendorse", "crisis": 1, "round": 3, "block_hash": again["block_hash"], "valid_round": 1,
            "signatures": {validator(1): again["signature"]}}
    emergency.check("instance certificate", lock, NETWORK)
    assert emergency.instance_vote_of(lock, validator(1)) == again
    assert refused("instance certificate", {**lock, "kind": "endorse"}) == ("inconsistent", "valid_round")
    assert refused("instance propose message", {**proposal, "kind": "endorse"}) == ("bad_text", "kind")
    certificate = {"kind": "endorse", "crisis": 1, "round": 0, "block_hash": block_hash("x"),
                   "signatures": {vote["validator"]: vote["signature"]}}
    emergency.check("instance certificate", certificate, NETWORK)
    assert refused("instance certificate", {**certificate, "signatures": {}}) == ("out_of_range", "signatures")
    assert refused("instance certificate", {**certificate, "level": 1}) == ("unknown_field", "level")
    assert emergency.LIMITS["instance_certificate_signatures"] == 1_024


def test_the_signature_under_an_address_is_the_one_of_its_vote():
    votes = [message("endorse", number, round_=1) for number in (0, 2)]
    certificate = {"kind": "endorse", "crisis": 1, "round": 1, "block_hash": block_hash("x"),
                   "signatures": {vote["validator"]: vote["signature"] for vote in votes}}
    for vote in votes:
        assert emergency.instance_vote_of(certificate, vote["validator"]) == vote


def test_the_instance_proposer_follows_the_genesis_list_turned_by_the_crisis():
    """The proposer of round r of crisis c is the validator at place
    (c - 1 + r) modulo their number in `validators`, the list of the
    genesis, without weights."""
    state = at_level(40)
    listed = [entry["address"] for entry in state["validators"]]
    assert listed == [validator(number) for number in range(4)]
    for crisis in (1, 2, 3):
        for round_ in range(6):
            assert emergency.instance_proposer(state, crisis, round_) == listed[(crisis - 1 + round_) % 4]
    # The weights do not count: the heaviest validator proposes in its turn and no more.
    heavier = at_level(40)
    heavier["validators"][3]["stake"] = 10**12
    assert [emergency.instance_proposer(heavier, 1, round_) for round_ in range(4)] == listed


# ---------------------------------------------------------------------------
# The rules of a message of the instance
# ---------------------------------------------------------------------------

def for_the_block(kind: str, number: int, **more: Any) -> dict:
    """A message of the instance for the first block of round 1 over P,
    `first_block()`: it names the hash of that block."""
    return message(kind, number, block_hash=emergency.first_block_hash(NETWORK, first_block()["header"]).hex(),
                   **more)


def test_an_instance_message_is_signed_by_the_emergency_key_its_declaration_names():
    state, block = at_level(40), first_block()
    for kind in ("preendorse", "endorse"):
        assert emergency.instance_message_rule(NETWORK, state, record(), block,
                                               for_the_block(kind, 1, round_=4)) is None
    proposer = emergency.instance_proposer(state, 1, 2)
    number = [validator(n) for n in range(4)].index(proposer)
    assert emergency.instance_message_rule(NETWORK, state, record(), block,
                                           for_the_block("propose", number, round_=2)) is None
    assert emergency.instance_message_rule(NETWORK, state, record(), block,
                                           for_the_block("endorse", 1, signer=2)) == "wrong_instance_signature"
    assert emergency.instance_message_rule(NETWORK, state, record(), block,
                                           for_the_block("endorse", 1, purpose="kern.preendorse")) == (
        "wrong_instance_signature")
    assert set(emergency.RULES) >= {"not_its_turn", "not_in_d", "wrong_instance_signature"}


def test_the_rules_of_a_message_of_the_instance_in_their_order():
    state, block = at_level(40), first_block()
    assert emergency.instance_message_rule(NETWORK, state, record(crisis=2), block, for_the_block("endorse", 1)) == (
        "not_this_crisis")
    assert emergency.instance_message_rule(NETWORK, state, record(silenced=[silence(1)]), block,
                                           for_the_block("endorse", 1)) == "silenced"
    # Round 0 of crisis 1 is the turn of validator 0: validator 1 does not propose then.
    assert emergency.instance_proposer(state, 1, 0) == validator(0)
    assert emergency.instance_message_rule(NETWORK, state, record(), block,
                                           for_the_block("propose", 1, round_=0)) == "not_its_turn"


def test_a_proposal_neither_of_its_turn_nor_in_d_is_named_for_its_turn():
    """The turn of a proposer is read before its place in D (section
    9.31): a proposal of a validator that is neither the proposer of its
    round nor in D breaks `not_its_turn` first."""
    state, block = at_level(40), first_block()
    assert emergency.instance_proposer(state, 1, 1) == validator(1)
    assert emergency.emergency_key_of(block["declarations"], validator(3)) is None
    assert emergency.instance_message_rule(NETWORK, state, record(), block,
                                           for_the_block("propose", 3, round_=1)) == "not_its_turn"


def test_a_message_of_the_instance_names_the_hash_of_its_block():
    """A message of the instance is judged with the first emergency block
    it is for, which the caller holds: it names the hash of that block
    (section 9.31), and a message for another block is refused before its
    signature is verified, its crisis read first."""
    state, block = at_level(40), first_block()
    assert emergency.instance_message_rule(NETWORK, state, record(), block, for_the_block("endorse", 1)) is None
    for other in (message("endorse", 1, tag="another block"), message("preendorse", 2, round_=4),
                  message("propose", 1, round_=1)):
        assert emergency.instance_message_rule(NETWORK, state, record(), block, other) == "not_its_block"
    # The block of another round over the same P has another hash.
    assert emergency.instance_message_rule(NETWORK, state, record(), first_block(round_=2),
                                           for_the_block("endorse", 1)) == "not_its_block"
    assert emergency.instance_message_rule(NETWORK, state, record(crisis=2), block, message("endorse", 1)) == (
        "not_this_crisis")


def test_a_validator_absent_from_d_proposes_nothing():
    """A proposal of a validator that has no declaration in D is refused:
    its turn passes. Its votes count for nothing either."""
    state, block = at_level(40), first_block()
    d = block["declarations"]
    assert emergency.instance_proposer(state, 1, 3) == validator(3)
    assert emergency.instance_message_rule(NETWORK, state, record(), block,
                                           for_the_block("propose", 3, round_=3)) == "not_in_d"
    assert emergency.instance_message_rule(NETWORK, state, record(), block, for_the_block("endorse", 3)) == "not_in_d"
    assert emergency.emergency_key_of(d, validator(3)) is None
    assert emergency.emergency_key_of(d, validator(0)) == keys.emergency_public_key(backup_seed(0), NETWORK, 3)


# ---------------------------------------------------------------------------
# Section 9.30: the fault of the instance, and its evidence
# ---------------------------------------------------------------------------

P_LEVEL = 20


def evidence_of(one: dict, other: dict) -> dict:
    return emergency.emergency_evidence(one, other)


def in_the_emergency(number: int, key: str, level: int = P_LEVEL + 20) -> dict:
    """The state of a level of the emergency that a first block of level 21
    has started, whose registry gives a validator this key, a text, from
    the level after that block."""
    state = departed(at_level(level), P_LEVEL + 1)
    state["keys"][validator(number)].append({"from": P_LEVEL + 2, "public_key": key})
    return state


def test_two_votes_of_one_round_for_two_blocks_are_a_fault():
    state, kept = in_the_emergency(0, declared(0)["emergency_key"]), record()
    one, other = message("endorse", 0, round_=1, tag="x"), message("endorse", 0, round_=1, tag="y")
    evidence = evidence_of(other, one)
    assert evidence == evidence_of(one, other)                                 # one pair of votes, one form
    emergency.check("emergency evidence", evidence, NETWORK)
    assert evidence["vote_a"]["block_hash"] < evidence["vote_b"]["block_hash"]
    assert emergency.evidence_rule(NETWORK, state, kept, evidence) is None
    offence = {"validator": validator(0), "kind": "endorse", "crisis": 1, "round": 1}
    assert emergency.evidence_rule(NETWORK, state, {**kept, "punished": [offence]}, evidence) == "punished_already"
    assert emergency.evidence_rule(NETWORK, state, {**kept, "crisis": 2}, evidence) == "not_this_crisis"
    # Each vote verifies with the emergency key that the registry gives the validator.
    for forged in (evidence_of(one, message("endorse", 0, round_=1, tag="y", signer=1)),
                   evidence_of(message("endorse", 0, round_=1, tag="x", signer=1), other)):
        assert emergency.evidence_rule(NETWORK, state, kept, forged) == "wrong_instance_signature"
    # What the record knows of the validator gives no key: here the declaration that names the key of the votes.
    knows = record(declarations={validator(0): [included(declared(0), 12)]})
    without = departed(at_level(P_LEVEL + 20), P_LEVEL + 1)
    assert emergency.evidence_rule(NETWORK, without, knows, evidence) == "wrong_instance_signature"
    # And no first emergency block is final on a network in its normal operation.
    assert emergency.evidence_rule(NETWORK, at_level(P_LEVEL), knows, evidence) == "not_this_crisis"


def test_two_votes_of_a_round_by_two_emergency_keys_of_one_validator_are_no_evidence():
    """A validator that has withdrawn a declaration and declared again
    holds two emergency keys, and so does whoever stole the seed of the
    first: the registry gives one of them, and a vote by the other proves
    nothing (section 9.30)."""
    renewed = declared(0, sequence=1, seed=backup_seed(8))
    kept = record(declarations={validator(0): [included(renewed, 14, 8)]},
                  withdrawals={validator(0): [withdrawn(0, 12, backup_public_key(backup_seed(8)))]})
    evidence = evidence_of(message("endorse", 0, round_=1, tag="x"), message("endorse", 0, round_=1, tag="y", signer=8))
    for given in (declared(0), renewed):
        state = in_the_emergency(0, given["emergency_key"])
        assert emergency.evidence_rule(NETWORK, state, kept, evidence) == "wrong_instance_signature"


def test_two_endorsements_at_two_rounds_are_no_fault():
    """Two endorsements of one validator at rounds 0 and 2, for two blocks,
    are no fault of the instance: a fault is two votes of one round
    (section 9.30)."""
    at_zero, at_two = message("endorse", 0, round_=0, tag="x"), message("endorse", 0, round_=2, tag="y")
    with pytest.raises(ValueError):
        evidence_of(at_zero, at_two)
    forced = {"kind": "emergency_evidence", "vote_a": at_zero, "vote_b": at_two}
    assert refused("emergency evidence", forced) == ("inconsistent", "vote_b.round")
    # Nor two votes of two kinds, of two validators, or for one block.
    for other, where in ((message("preendorse", 0, round_=0, tag="y"), "vote_b.kind"),
                         (message("endorse", 1, round_=0, tag="y"), "vote_b.validator"),
                         (message("endorse", 0, round_=0, tag="x", crisis=2), "vote_b.crisis")):
        forced = {"kind": "emergency_evidence", "vote_a": at_zero, "vote_b": other}
        assert refused("emergency evidence", forced) == ("inconsistent", where)
    same = {"kind": "emergency_evidence", "vote_a": at_zero, "vote_b": at_zero}
    assert refused("emergency evidence", same) == ("inconsistent", "vote_b.block_hash")


# ---------------------------------------------------------------------------
# Section 9.28: the first emergency block, D and its headers
# ---------------------------------------------------------------------------


def parent_header(level: int = P_LEVEL, timestamp: int = 1_794_000_100) -> dict:
    """The header of P, a block of normal operation: the nine fields its
    hash covers."""
    return {"version": 1, "level": level, "payload_round": 0, "timestamp": timestamp,
            "parent_hash": block_hash(f"parent of {level}"), "state_root": block_hash(f"state {level}"),
            "txs_root": block_hash("no transaction"), "witness_root": block_hash("no witness"),
            "draw_salt": "5a" * 16, "proposer": validator(level % 4)}


def header_body(level: int, tag: str = "h") -> dict:
    """A header of a block above P, without its signature: what a first
    block carries to link an anchor to P."""
    return {**parent_header(level), "parent_hash": block_hash(f"{tag} {level - 1}")}


WEIGHTS = {"levels": [P_LEVEL], "root": block_hash("the weight sets")}


def first_block(numbers: tuple[int, ...] = (0, 1, 2), round_: int = 1, headers: tuple[dict, ...] = (),
                crisis: int = 1, signer: int | None = None, d: list[dict] | None = None, **fields: Any) -> dict:
    """The first emergency block of crisis `crisis` over P: D made of the
    declarations of these validators, or `d`, the headers given in their
    order, the proposer of round `round_`, which signs it unless `signer`
    does."""
    network_id = NETWORK
    state = at_level(P_LEVEL)
    declarations = d_of(*numbers) if d is None else d
    ordered = sorted(headers, key=lambda body: (body["level"], schemas.block_hash(network_id, body)))
    proposer = emergency.instance_proposer(state, crisis, round_)
    header = {
        "version": 1, "profile": 8, "network_id": network_id.hex(), "crisis": crisis,
        "previous_checkpoint": record()["checkpoint"], "level": P_LEVEL + 1, "payload_round": round_,
        "timestamp": parent_header()["timestamp"] + state["constants"]["min_block_seconds"],
        "parent_hash": schemas.block_hash(network_id, parent_header()).hex(),
        "state_root": block_hash("the state the departure gives"),
        "declarations_root": emergency.declarations_root(network_id, declarations).hex(),
        "headers_root": emergency.headers_root(network_id, ordered).hex(),
        "weights": WEIGHTS, "proposer": proposer, **fields,
    }
    number = [validator(n) for n in range(4)].index(proposer) if signer is None else signer
    header["signature"] = emergency.sign_first_header(backup_seed(number), network_id, header, deterministic=True)
    return {"header": header, "declarations": declarations, "headers": list(ordered)}


def test_a_first_block_carries_no_transaction_and_no_rescue():
    block = first_block()
    emergency.check("first emergency block", block, NETWORK)
    assert [name for name, _, _ in emergency.FIRST_BLOCK.fields] == ["header", "declarations", "headers"]
    assert [name for name, _, _ in emergency.FIRST_HEADER.fields] == [
        "version", "profile", "network_id", "crisis", "previous_checkpoint", "level", "payload_round", "timestamp",
        "parent_hash", "state_root", "declarations_root", "headers_root", "weights", "proposer", "signature"]
    assert refused("first emergency block", {**block, "transactions": []}) == ("unknown_field", "transactions")
    for name in ("txs_root", "witness_root"):
        assert refused("first emergency block", {**block, "header": {**block["header"], name: block_hash("x")}}) == (
            "unknown_field", f"header.{name}")


def test_the_header_names_p_the_crisis_the_profile_and_the_network_in_clear():
    block = first_block()
    header = block["header"]
    assert header["level"] == P_LEVEL + 1
    assert header["parent_hash"] == schemas.block_hash(NETWORK, parent_header()).hex()
    assert header["profile"] == emergency.PROFILE == 8
    cases = [
        ({**header, "profile": 7}, ("out_of_range", "header.profile")),
        ({**header, "network_id": bytes(range(0xC0, 0xE0)).hex()}, ("inconsistent", "header.network_id")),
        ({**header, "level": 0}, ("out_of_range", "header.level")),
        ({**header, "version": 2}, ("out_of_range", "header.version")),
        ({**header, "weights": {"levels": [20, 20], "root": WEIGHTS["root"]}},
         ("inconsistent", "header.weights.levels")),
        ({**header, "weights": {"levels": [], "root": WEIGHTS["root"]}}, ("out_of_range", "header.weights.levels")),
        ({**header, "signature": declared(0)["signature"]}, ("bad_signature", "header.signature")),
    ]
    for changed, expected in cases:
        assert refused("first emergency block", {**block, "header": changed}) == expected, expected


def test_a_first_block_holds_one_declaration_per_validator_in_their_order():
    block = first_block()
    d = block["declarations"]
    assert [declaration["validator"] for declaration in d] == sorted(validator(n) for n in (0, 1, 2))

    def with_d(declarations: list[dict]) -> dict:
        header = {**block["header"], "declarations_root": emergency.declarations_root(NETWORK, declarations).hex()}
        return {**block, "header": header, "declarations": declarations}

    assert refused("first emergency block", with_d(list(reversed(d)))) == ("inconsistent", "declarations.1")
    assert refused("first emergency block", with_d([d[0], d[0], d[1]])) == ("inconsistent", "declarations.1")
    other_crisis = [{**d[0], "crisis": 2}] + d[1:]
    assert refused("first emergency block", with_d(other_crisis)) == ("inconsistent", "declarations.0.crisis")
    assert refused("first emergency block", with_d([])) == ("out_of_range", "declarations")
    assert emergency.LIMITS["first_block_declarations"] == 1_024
    assert emergency.LIMITS["first_block_headers"] == 16_384


def test_the_roots_of_d_and_of_the_headers():
    headers = (header_body(22), header_body(21), header_body(21, tag="k"))
    block = first_block(headers=headers)
    emergency.check("first emergency block", block, NETWORK)
    d, carried = block["declarations"], block["headers"]
    # A root of section 4.4 over the canonical JSON of each object, signature included.
    assert emergency.declarations_root(NETWORK, d) == keys.merkle_root(NETWORK, [keys.canonical_json(x) for x in d])
    assert emergency.headers_root(NETWORK, carried) == keys.merkle_root(NETWORK,
                                                                        [keys.canonical_json(x) for x in carried])
    leaf = keys.H("kern.merkle.leaf", NETWORK, keys.canonical_json(d[0]))
    assert emergency.declarations_root(NETWORK, d[:1]) == leaf
    assert emergency.headers_root(NETWORK, []) == keys.H("kern.merkle.empty", NETWORK, b"")
    # The headers by level, then by hash; none twice.
    assert [body["level"] for body in carried] == [21, 21, 22]
    assert schemas.block_hash(NETWORK, carried[0]) < schemas.block_hash(NETWORK, carried[1])
    swapped = [carried[1], carried[0], carried[2]]
    header = {**block["header"], "headers_root": emergency.headers_root(NETWORK, swapped).hex()}
    assert refused("first emergency block", {**block, "header": header, "headers": swapped}) == (
        "inconsistent", "headers.1")
    twice = [carried[0], carried[0]]
    header = {**block["header"], "headers_root": emergency.headers_root(NETWORK, twice).hex()}
    assert refused("first emergency block", {**block, "header": header, "headers": twice}) == (
        "inconsistent", "headers.1")
    # A root that is not the one of what the block carries.
    assert refused("first emergency block", {**block, "headers": carried[:2]}) == (
        "inconsistent", "header.headers_root")
    wrong = {**block["header"], "declarations_root": emergency.headers_root(NETWORK, carried).hex()}
    assert refused("first emergency block", {**block, "header": wrong}) == ("inconsistent", "header.declarations_root")
    assert refused("first emergency block", {**block, "headers": [{**carried[0], "signature": "x"}]}) == (
        "unknown_field", "headers.0.signature")


def test_the_hash_of_a_first_block_and_its_short_fingerprint():
    block = first_block()
    header = block["header"]
    digest = emergency.first_block_hash(NETWORK, header)
    unsigned_part = {name: value for name, value in header.items() if name != "signature"}
    assert digest == keys.H("kern.block", NETWORK, keys.canonical_json(unsigned_part))
    assert emergency.signed_first_header(header) == keys.canonical_json(unsigned_part)
    fingerprint = emergency.fingerprint(NETWORK, header)
    groups = fingerprint.split(" ")
    assert len(groups) == 8 and all(len(group) == 4 for group in groups)
    assert set("".join(groups)) <= set("abcdefghijklmnopqrstuvwxyz234567")
    assert "".join(groups) == base64.b32encode(digest[:20]).decode().lower()
    # Every field counts, and the network with them.
    assert emergency.fingerprint(NETWORK, {**header, "weights": {**WEIGHTS, "root": block_hash("y")}}) != fingerprint
    assert emergency.fingerprint(NETWORK, {**header, "signature": first_block(signer=0)["header"]["signature"]}) == (
        fingerprint)
    assert emergency.fingerprint(bytes(range(0xC0, 0xE0)), header) != fingerprint


# ---------------------------------------------------------------------------
# The rules of a first block on the state after P
# ---------------------------------------------------------------------------

def judged(block: dict, kept: dict | None = None, state: dict | None = None,
           parent: dict | None = None) -> tuple[str, str] | None:
    return emergency.first_block_rule(NETWORK, state or at_level(P_LEVEL), parent or parent_header(),
                                      kept or record(), block)


def test_a_first_block_is_judged_on_the_state_after_p():
    block = first_block()
    assert judged(block) is None
    assert judged(block, state=at_level(P_LEVEL + 1)) == ("not_after_p", "header.level")
    assert judged(block, parent=parent_header(timestamp=1_794_000_101)) == ("not_on_p", "header.parent_hash")
    assert judged(block, kept=record(crisis=2)) == ("not_this_crisis", "header.crisis")
    assert judged(block, kept=record(checkpoint=block_hash("another checkpoint"))) == (
        "wrong_checkpoint", "header.previous_checkpoint")
    # Each declaration of D by the rules of a declaration, named with its place.
    place = [declaration["validator"] for declaration in block["declarations"]].index(validator(1))
    assert judged(block, kept=record(silenced=[silence(1)])) == ("silenced", f"declarations.{place}")
    once = record(withdrawals={validator(1): [{"level": 15, "crisis": 1, "sequence": 0,
                                               "new_backup_key": keys.backup_key_text(bytes(48))}]})
    assert judged(block, kept=once) == ("wrong_sequence", f"declarations.{place}")


def test_the_proposer_of_a_first_block_is_the_one_of_its_round_and_has_a_declaration_in_d():
    assert emergency.instance_proposer(at_level(P_LEVEL), 1, 3) == validator(3)
    absent = first_block(round_=3, signer=0)
    assert judged(absent) == ("not_in_d", "header.proposer")
    other = first_block(round_=1, proposer=validator(2), signer=2)
    assert judged(other) == ("not_its_turn", "header.proposer")
    forged = first_block(round_=1, signer=2)
    assert judged(forged) == ("wrong_first_header_signature", "header.signature")


def test_a_first_block_whose_proposer_is_neither_of_its_turn_nor_in_d_is_named_for_its_turn():
    """In a first emergency block too, the turn of its proposer is read
    before its place in D (section 9.31)."""
    stranger = first_block(round_=1, proposer=validator(3), signer=3)
    assert judged(stranger) == ("not_its_turn", "header.proposer")


def test_a_first_block_is_dated_after_its_parent():
    """The rule of the cadence of section 9.7 holds for the first
    emergency block: its moment is at least that of P plus
    `min_block_seconds`."""
    seconds = at_level(P_LEVEL)["constants"]["min_block_seconds"]
    on_time = first_block()
    assert on_time["header"]["timestamp"] == parent_header()["timestamp"] + seconds and judged(on_time) is None
    early = first_block(timestamp=parent_header()["timestamp"] + seconds - 1)
    assert judged(early) == ("too_close_to_p", "header.timestamp")


def place_in(block: dict, number: int) -> str:
    """The place in D of the declaration of a validator, as a rule names it."""
    return f"declarations.{[entry['validator'] for entry in block['declarations']].index(validator(number))}"


def verified(monkeypatch, block: dict, **on) -> tuple:
    """What a first block is judged, and how many signatures were verified
    for it."""
    asked, verify = [], slhdsa.verify
    with monkeypatch.context() as patch:
        patch.setattr(slhdsa, "verify", lambda *given: asked.append(given[0]) or verify(*given))
        return judged(block, **on), len(asked)


def test_a_first_block_is_judged_first_by_what_costs_no_signature(monkeypatch):
    """The turn of the proposer, its place in D and the moment of the
    block are read before any signature of D is verified: whoever makes up
    a block on declarations it copies has none verified by it."""
    silent = record(silenced=[silence(0)])
    early = parent_header()["timestamp"]
    for block, named in (
            (first_block(round_=1, proposer=validator(2), signer=2), ("not_its_turn", "header.proposer")),
            (first_block(round_=3, signer=0), ("not_in_d", "header.proposer")),
            (first_block(timestamp=early), ("too_close_to_p", "header.timestamp")),
            # The moment before the turn, and the turn before the place in D.
            (first_block(round_=1, proposer=validator(3), signer=3, timestamp=early), (
                "too_close_to_p", "header.timestamp")),
            (first_block(round_=1, proposer=validator(3), signer=3), ("not_its_turn", "header.proposer"))):
        assert verified(monkeypatch, block) == (named, 0)
        assert verified(monkeypatch, block, kept=silent) == (named, 0)


def test_the_entry_of_the_proposer_then_the_header_come_before_the_rest_of_d(monkeypatch):
    """A first block of round 1, of validator 1. Whoever does not hold its
    emergency key has two signatures verified, whatever D holds: the
    declaration of validator 1, which it copies, and a header that this
    key did not sign."""
    block, forged = first_block(), first_block(signer=2)
    assert verified(monkeypatch, block) == (None, 4)
    assert verified(monkeypatch, forged) == (("wrong_first_header_signature", "header.signature"), 2)
    others = record(silenced=[silence(0), silence(2)])
    assert verified(monkeypatch, forged, kept=others) == (("wrong_first_header_signature", "header.signature"), 2)
    # The entry of the proposer is judged by its own rules first, and named with its place.
    assert verified(monkeypatch, forged, kept=record(silenced=[silence(1)])) == (("silenced", place_in(block, 1)), 0)
    assert judged(block, kept=record(silenced=[silence(0), silence(1)])) == ("silenced", place_in(block, 1))
    # A key that the proposer has had is one of those rules.
    state = at_level(P_LEVEL)
    had = {**state, "keys": {**state["keys"], validator(1): [*state["keys"][validator(1)], {
        "from": 3, "public_key": declared(1)["emergency_key"], "backup_key": None}]}}
    assert verified(monkeypatch, forged, state=had) == (("known_emergency_key", place_in(block, 1)), 1)
    # Then the others, in the order of D.
    first = min((0, 2), key=validator)
    assert verified(monkeypatch, block, kept=others) == (("silenced", place_in(block, first)), 2)


def test_the_backup_key_of_a_declaration_of_d_is_read_at_the_level_of_p():
    """A rotation whose new backup key counts from the level after P: the
    declarations of D are judged with the key of the level of P, the one
    that signed them."""
    state = at_level(P_LEVEL, backup_key_delay_blocks=10)
    holder = validator(1)
    state["keys"][holder].append({"from": P_LEVEL + 1 - 10, "public_key": state["keys"][holder][0]["public_key"],
                                  "backup_key": keys.backup_key_text(bytes(48))})
    assert emergency.backup_key(state, record(), holder, P_LEVEL + 1) == bytes(48)
    assert judged(first_block(), state=state) is None


def test_a_declaration_included_during_the_wait_of_a_forged_rotation_stands_in_d():
    """Whoever forges hybrid signatures rotates the keys of validator 1 at
    level 4; validator 1 declares with its backup key, and a block of
    level 12 includes the declaration, during the wait. On the state after
    P, the wait is over, and the key of that rotation never counts for
    validator 1 (section 9.31): its honest declaration is in D."""
    holder = validator(1)
    state = at_level(P_LEVEL, backup_key_delay_blocks=10)
    state["keys"][holder].append({"from": 5, "public_key": state["keys"][holder][0]["public_key"],
                                  "backup_key": keys.backup_key_text(bytes(48))})
    place = [declaration["validator"] for declaration in first_block()["declarations"]].index(holder)
    assert judged(first_block(), state=state) == ("wrong_backup_signature", f"declarations.{place}")
    kept = record(declarations={holder: [included(declared(1), 12, 1)]})
    assert emergency.backup_key(state, kept, holder, P_LEVEL) == backup_public_key(backup_seed(1))
    assert judged(first_block(), kept=kept, state=state) is None


def test_the_new_backup_key_of_a_withdrawal_that_block_p_included_signs_in_d():
    """A withdrawal that block P included has put its new backup key in
    force: the declaration of the next sequence, which that key signs, is
    in D, and the one of the key before is withdrawn (section 9.31). For
    that key alone, the backup key of a declaration of D is read at the
    level after P; a key of a rotation that counts from there still does
    not."""
    holder = validator(1)
    new_key = backup_public_key(backup_seed(8))
    kept = record(withdrawals={holder: [withdrawn(0, P_LEVEL, new_key)]})
    renewed = declared(1, sequence=1, seed=backup_seed(8))
    d = sorted([declared(0), renewed, declared(2)], key=lambda declaration: declaration["validator"])
    place = [declaration["validator"] for declaration in d].index(holder)
    # Validator 1 proposes round 1, and signs with the emergency key of its new declaration.
    block = first_block(d=d, signer=8)
    assert judged(block, kept=kept) is None
    assert judged(first_block(), kept=kept) == ("wrong_sequence", f"declarations.{place}")
    # A withdrawal of a block below P has put its key in force at P already.
    assert judged(block, kept=record(withdrawals={holder: [withdrawn(0, P_LEVEL - 1, new_key)]})) is None
    # A rotation of that validator whose key counts from the level after P gives no key to D.
    state = at_level(P_LEVEL, backup_key_delay_blocks=10)
    state["keys"][holder].append({"from": P_LEVEL + 1 - 10, "public_key": state["keys"][holder][0]["public_key"],
                                  "backup_key": keys.backup_key_text(bytes(48))})
    assert emergency.backup_key(state, kept, holder, P_LEVEL + 1) == new_key
    assert judged(block, kept=kept, state=state) is None


# ---------------------------------------------------------------------------
# Section 9.29: the final first block, the checkpoint of a new node
# ---------------------------------------------------------------------------

def final_of(block: dict, numbers: tuple[int, ...] = (0, 1, 2), round_: int | None = None,
             kind: str = "endorse", **changes: Any) -> dict:
    header = block["header"]
    round_ = header["payload_round"] if round_ is None else round_
    digest = emergency.first_block_hash(NETWORK, header).hex()
    signatures = {}
    for number in numbers:
        vote = {"kind": kind, "crisis": header["crisis"], "round": round_, "block_hash": digest,
                "validator": validator(number)}
        signatures[validator(number)] = emergency.sign_instance_message(backup_seed(number), NETWORK, vote,
                                                                        deterministic=True)
    certificate = {"kind": kind, "crisis": header["crisis"], "round": round_, "block_hash": digest,
                   "signatures": signatures, **changes}
    return {"block": block, "certificate": certificate}


def finally_judged(final: dict, kept: dict | None = None) -> tuple[str, str] | None:
    return emergency.final_first_block_rule(NETWORK, at_level(P_LEVEL), parent_header(), kept or record(), final)


def test_a_final_first_block_is_its_block_and_the_endorsements_that_make_it_final():
    final = final_of(first_block())
    emergency.check("final first emergency block", final, NETWORK)
    assert finally_judged(final) is None
    # Every signature is verified, and not only those of a quorum: whether they hold the thresholds of the
    # instance is not looked at here.
    assert finally_judged(final_of(first_block(), numbers=(0,))) is None
    later = final_of(first_block(), round_=4)
    assert finally_judged(later) is None


def test_a_final_first_block_with_the_certificate_of_another_block_is_refused():
    block = first_block()
    final = final_of(block)
    another = first_block(round_=2)
    cases = [
        final_of(block, kind="preendorse"),
        {**final, "certificate": {**final["certificate"], "crisis": 2}},
        final_of(block, round_=0),
        {**final, "certificate": final_of(another)["certificate"]},
    ]
    for case in cases:
        assert refused("final first emergency block", case)[0] == "inconsistent"
        assert finally_judged(case) == ("not_its_certificate", "certificate")


def test_the_signers_of_a_final_first_block_have_a_declaration_in_d_and_sign_with_its_key():
    block = first_block()
    outsider = final_of(block, numbers=(0, 1, 3))
    assert finally_judged(outsider) == ("not_in_d", f"certificate.signatures.{validator(3)}")
    final = final_of(block)
    signatures = dict(final["certificate"]["signatures"])
    signatures[validator(2)] = signatures[validator(0)]
    forged = {**final, "certificate": {**final["certificate"], "signatures": signatures}}
    assert finally_judged(forged) == ("wrong_instance_signature", f"certificate.signatures.{validator(2)}")
    assert finally_judged(final, kept=record(silenced=[silence(2)]))[0] == "silenced"
    # A signer silenced in the crisis and absent from D is named for its silence, which is read first.
    assert finally_judged(outsider, kept=record(silenced=[silence(3)])) == (
        "silenced", f"certificate.signatures.{validator(3)}")
    # The block itself is judged before its certificate.
    assert finally_judged(final, kept=record(crisis=2)) == ("not_this_crisis", "header.crisis")
