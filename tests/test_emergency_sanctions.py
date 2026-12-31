# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a declaration of a validator does to the reports against it and to its transactions.

docs/api-stability.md, sections 9.14, 9.17 and 9.31. What these tests hold,
on the world of tests/emergency_world.py:

- a report of two hybrid votes against a validator that has declared does
  what it does against any other: its slash waits, within the same time,
  whether a declaration stands or not;
- two votes of a level at which a declaration stood are not signed, and
  those of the level of the block that includes it, or its withdrawal, are;
- a slashed vote stays in the state as long as its offence can be
  reported, so that one offence is punished once;
- a block that includes the declaration of a validator and a transaction
  of its address is invalid, and whoever builds a block leaves it out;
- two votes signed by the keys of twin declarations make no evidence, and
  the declarations make a pair;
- a pair takes from the tranches that back its validator too.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import schema_reference as sch
import test_emergency_hybrid as hyb
import test_emergency_in_a_block as in_a_block
from emergency_world import (NETWORK, at_level, backup_public_key, backup_seed, declared, departed, included, record,
                             unsigned, validator, withdrawn)
from kern import emergency, keys, schemas, transition
from kern import state as kern_state

PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")
WINDOW = 50                                        # `report_window_blocks` of the states of these tests
PERIODS = {"epoch_blocks": 10, "backup_key_delay_blocks": 20, "declaration_blocks": 20, "weight_period_blocks": 30,
           "report_window_blocks": WINDOW, "delegation_unbonding_blocks": 30 + WINDOW}
DECLARED_AT, WITHDRAWN_AT = 20, 60


def state_at(level: int, withdrawn_at: int | None = WITHDRAWN_AT) -> dict:
    """The state of a level, whose record holds the declaration of
    validator 1 of level 20 and, from its block on, its withdrawal."""
    state = in_a_block.state_at(level)
    state["constants"].update(PERIODS)
    if level >= DECLARED_AT:
        gone = {} if withdrawn_at is None or level < withdrawn_at else {
            validator(1): [withdrawn(0, withdrawn_at, backup_public_key(in_a_block.NEW_SEED))]}
        state["emergency"] = record(declarations={validator(1): [included(unsigned(1), DECLARED_AT)]},
                                    withdrawals=gone)
    kern_state.check("state", state, NETWORK)
    return state


def report(offence: int, nonce: int = 0) -> dict:
    """Validator 0 reports two endorsements of validator 1 at a level."""
    a, b = (hashlib.sha3_384(f"kern tests: block {tag}".encode()).hexdigest() for tag in "ab")
    return hyb.sent_by(0, "slash_consensus_equivocation", nonce,
                       params={"msg_a": hyb.vote_by(1, offence, 0, a), "msg_b": hyb.vote_by(1, offence, 0, b)})


def reported(state: dict, tx: dict) -> tuple[bool, dict]:
    """Whether the slash that a report asks for waits after the next block, and the state that block leads to."""
    result = transition.transition(NETWORK, state, hyb.block_by(state, hyb.parent_at(state["level"]), 2, [tx]))
    assert result["valid"], result
    kern_state.check("state", result["state"], NETWORK)
    sch.check("state", result["state"], NETWORK)
    waiting = [len(table["pending_slashes"]) for table in (state, result["state"])]
    assert (result["failed"] == []) is (waiting[1] == waiting[0] + 1)
    return result["failed"] == [], result["state"]


def test_a_declaration_changes_nothing_for_a_report():
    """Validator 1 votes twice at level 18, declares at level 20 and
    withdraws at level 60, or never. A report of the two votes is recorded
    in each block of its window, the block of level 68 the last, and leaves
    the state that it leaves when nobody has declared, its record of an
    emergency apart."""
    for level in (19, 20, 21, 40, 60, 61, 67, 68):
        said = [reported(state, report(18)) for state in (
            state_at(level - 1), state_at(level - 1, None), {**state_at(level - 1), "emergency": record()})]
        assert [waits for waits, _ in said] == [True] * 3, level
        (entry,) = said[0][1]["pending_slashes"]
        assert (entry["offence"], entry["due"]) == (18, {19: 60, 20: 60, 21: 60, 40: 60, 60: 90, 61: 90, 67: 90,
                                                         68: 90}[level])
        left = [{name: item for name, item in after.items() if name != "emergency"} for _, after in said]
        assert left[0] == left[1] == left[2], level
    for withdrawn_at in (WITHDRAWN_AT, None):
        assert not reported(state_at(68, withdrawn_at), report(18))[0]


def test_two_votes_of_a_level_at_which_a_declaration_stood_never_take_anything():
    """They counted in no certificate. Those of the level of the block that
    includes the declaration did, and those of the level of the block that
    includes the withdrawal do again."""
    for offence, slashed in ((19, True), (20, True), (21, False), (40, False), (59, False), (60, True), (61, True)):
        assert reported(state_at(62), report(offence))[0] is slashed, offence


def test_a_slashed_vote_stays_as_long_as_its_offence_can_be_reported():
    slashed, after = reported(state_at(59), report(18))
    assert slashed and len(after["consensus_slashes"]) == 1
    # The block of level 68 is the last one a report has, and the one that takes the slashed vote out.
    again, over = reported({**after, "level": 67}, report(18, 1))
    assert not again and over["consensus_slashes"] == []
    assert not reported(over, report(18, 2))[0]
    for module in (kern_state, sch):
        with pytest.raises((kern_state.Refused, sch.Refused)):
            module.check("state", {**after, "level": 68}, NETWORK)


def test_a_block_with_the_declaration_of_a_validator_and_a_transaction_of_its_address_is_invalid():
    """The block takes the declaration first, and whoever forges hybrid
    signatures records no key of the validator in it."""
    state = in_a_block.state_at(25)
    newer = keys.Keypair(hashlib.sha256(b"kern tests: a new hybrid key of validator 1").digest(), NETWORK)
    rotation = in_a_block.rotation_by(1, 0, newer, backup_public_key(backup_seed(7)))
    transfer = hyb.sent_by(1, "transfer", 0, recipient=validator(3), amount=1)
    other = hyb.sent_by(3, "transfer", 0, recipient=validator(2), amount=1)
    for tx in (rotation, transfer):
        assert transition.transition(NETWORK, state, in_a_block.carrying(state, [declared(1)], (other, tx))) == {
            "valid": False, "rule": "wrong_signature", "at": 1}
        assert transition.transition(NETWORK, state, in_a_block.carrying(state, [declared(3)], (tx,)))["valid"]
    # In the block of a withdrawal alone nothing stands: a withdrawal gives nothing back in its own block, and the
    # one that carries its declaration takes nothing away.
    alone = in_a_block.carrying(state, [in_a_block.withdrawal()], (transfer,))
    assert transition.transition(NETWORK, state, alone)["valid"]
    both = in_a_block.carrying(state, [declared(1), in_a_block.withdrawal()], (transfer,))
    assert transition.transition(NETWORK, state, both) == {"valid": False, "rule": "wrong_signature", "at": 0}


def test_the_header_and_the_certificate_of_the_block_of_a_declaration_count_its_validator():
    state, parent = in_a_block.state_at(25), hyb.parent_at(25)
    header = hyb.header_by(state, parent, 1)
    assert transition.header_rule(NETWORK, state, parent, header) is None
    block = in_a_block.carrying(state, [declared(1)])
    assert transition.certificate_rule(NETWORK, state, hyb.certificate_of(block, (0, 1, 2))) is None
    # On the state it leads to, the votes of the next level of that validator count no more.
    after = transition.transition(NETWORK, state, block)["state"]
    assert transition.vote_signer_rule(NETWORK, after, hyb.vote_by(1, 26, 0, "ab" * 48)) is None
    assert transition.vote_signer_rule(NETWORK, after, hyb.vote_by(1, 27, 0, "ab" * 48)) == "wrong_message_signature"


def test_whoever_builds_a_block_takes_its_objects_first_and_leaves_out_what_they_make_invalid():
    state = in_a_block.state_at(25)
    building = transition.begin(NETWORK, state, validator(2), objects=[declared(1)], parent_hash=schemas.block_hash(
        NETWORK, in_a_block.parent_of(state)).hex())
    transfer = hyb.sent_by(1, "transfer", 0, recipient=validator(3), amount=1)
    other = hyb.sent_by(3, "transfer", 0, recipient=validator(2), amount=1)
    assert building.offer(transfer) == (transition.EVICTED, "wrong_signature")
    assert building.offer(other) == (transition.TAKEN, None)
    done = building.finish()
    assert done["emergency"] == [declared(1)] and done["transactions"] == [other]
    block = in_a_block.carrying(state, [declared(1)], (other,))
    assert transition.transition(NETWORK, state, block)["state"] == done["state"]
    assert block["header"]["state_root"] == done["state_root"]
    # Its objects take their room, and an object that breaks a rule, or that has no room, is left out.
    small = {**state, "parameters": {**state["parameters"], "max_block_bytes": 131_072}}
    room = transition.begin(NETWORK, small, validator(2)).room
    assert transition.begin(NETWORK, small, validator(2), objects=[declared(1)]).room == room - len(
        keys.canonical_json(declared(1)))
    for objects, taken, rules in (
            ([declared(1, sequence=1)], 0, ["wrong_sequence"]),
            ([declared(1), declared(1, tag="b")], 1, ["backup_key_spent"]),
            (6 * [declared(1)], 5, ["block_too_large"])):
        building = transition.begin(NETWORK, small, validator(2), objects=objects)
        assert building.objects == objects[:taken] and building.left_out == list(zip(objects[taken:], rules))


def _twin(number: int, seed: bytes) -> dict:
    """The declaration of validator `number` that names the emergency key
    of another seed, signed by its backup key: a twin of its own."""
    bare = {name: item for name, item in unsigned(number).items() if name != "signature"}
    bare["emergency_key"] = keys.emergency_key_text(3, keys.emergency_public_key(seed, NETWORK, 3))
    key = keys.BackupKey(backup_seed(number), NETWORK)
    signature = key.sign(keys.canonical_json(bare), "kern.emergency", deterministic=True)
    return {**bare, "signature": keys.hash_signature_text(2, signature)}


def test_two_votes_by_the_keys_of_twin_declarations_make_no_evidence_and_the_declarations_make_a_pair():
    """Whichever of the two keys the registry gives, that of the twin in D."""
    seed, state = hashlib.sha256(b"kern tests: another emergency seed").digest(), at_level(40)
    honest, twin = declared(0), _twin(0, seed)
    assert emergency.declaration_rule(NETWORK, state, record(), twin, 41) is None         # alone, it is one

    def vote(signer: bytes, tag: str) -> dict:
        body = {"kind": "endorse", "crisis": 1, "round": 1, "validator": validator(0),
                "block_hash": hashlib.sha3_384(f"kern tests: the first emergency block {tag}".encode()).hexdigest()}
        signature = keys.EmergencyKey(signer, NETWORK, 3).sign(keys.canonical_json(body), "kern.endorse",
                                                               deterministic=True)
        return {**body, "signature": keys.hash_signature_text(3, signature)}

    evidence = emergency.emergency_evidence(vote(backup_seed(0), "x"), vote(seed, "y"))
    emergency.check("emergency evidence", evidence, NETWORK)
    kept = record(declarations={validator(0): [included(honest, 30)]})
    pair = emergency.declaration_pair(backup_public_key(backup_seed(0)), honest, twin)
    for held in (record(), kept):
        for given in (honest, twin):
            in_d = departed(at_level(40), 30)
            in_d["keys"][validator(0)].append({"from": 31, "public_key": given["emergency_key"]})
            assert emergency.evidence_rule(NETWORK, in_d, held, evidence) == "wrong_instance_signature"
        assert emergency.pair_rule(NETWORK, state, held, pair, 41) is None


def test_the_slash_of_a_pair_takes_from_the_tranches_that_back_its_validator():
    """30 parts of 100 of each tranche bonded at the level of the block or
    before, as of the stake, and all of it is burned (section 9.16)."""
    state = in_a_block.state_at(25)
    delegator = chain_v1.address("kern tests: a delegator", NETWORK)
    state["delegations"][delegator] = {"validator": validator(1), "amount": 1_000,
                                       "tranches": [{"level": 10, "amount": 600}, {"level": 25, "amount": 400}]}
    state["total_supply"] += 1_000
    kern_state.check("state", state, NETWORK)
    pair = emergency.declaration_pair(backup_public_key(backup_seed(1)), declared(1), declared(1, tag="b"))
    stake = next(entry["stake"] for entry in state["validators"] if entry["address"] == validator(1))
    plain = transition.transition(NETWORK, state, in_a_block.carrying(state, [declared(3)]))
    result = transition.apply(NETWORK, state, in_a_block.carrying(state, [pair]))
    assert result["valid"] and plain["valid"], result
    kern_state.check("state", result["state"], NETWORK)
    assert result["state"]["delegations"][delegator] == {
        "validator": validator(1), "amount": 700, "tranches": [{"level": 10, "amount": 420},
                                                               {"level": 25, "amount": 280}]}
    assert plain["state"]["total_supply"] - result["state"]["total_supply"] == stake * 30 // 100 + 300


@pytest.mark.parametrize("bonded, waits", ((4, False), (5, True)))
def test_a_report_in_the_block_of_a_pair_reads_what_the_pair_left(bonded, waits):
    """The slash of a pair is taken before the transactions of its block. A
    report of the same validator there finds a stake of 3, of which a slash
    takes nothing, and a delegation that the pair has just taken 1 from:
    with 3 left the report has nothing to take, and with 4 it waits."""
    state = in_a_block.state_at(25)
    state["constants"].update(PERIODS)
    delegator = chain_v1.address("kern tests: a delegator", NETWORK)
    state["delegations"][delegator] = {"validator": validator(1), "amount": bonded,
                                       "tranches": [{"level": 10, "amount": bonded}]}
    entry = next(entry for entry in state["validators"] if entry["address"] == validator(1))
    state["total_supply"] += bonded + 3 - entry["stake"]
    for weights in ("validators", "consensus_set"):
        next(entry for entry in state[weights] if entry["address"] == validator(1))["stake"] = 3
    kern_state.check("state", state, NETWORK)
    pair = emergency.declaration_pair(backup_public_key(backup_seed(1)), declared(1), declared(1, tag="b"))
    alone = transition.transition(NETWORK, state, in_a_block.carrying(state, [declared(3)], (report(18),)))
    both = transition.apply(NETWORK, state, in_a_block.carrying(state, [pair], (report(18),)))
    assert alone["valid"] and alone["failed"] == [] and len(alone["state"]["pending_slashes"]) == 1
    assert both["valid"] and (both["failed"] == []) is waits, both
    assert len(both["state"]["pending_slashes"]) == waits
    assert both["state"]["delegations"][delegator]["amount"] == bonded - 1
    assert next(entry["stake"] for entry in both["state"]["validators"] if entry["address"] == validator(1)) == 3
    kern_state.check("state", both["state"], NETWORK)


def test_a_slash_that_bites_in_the_block_of_a_pair_takes_from_what_the_pair_left():
    """Both take from the same stake and the same delegation, one after
    the other: 30 parts of 100, then 30 parts of 100 of the rest."""
    state = in_a_block.state_at(29)
    state["constants"].update(PERIODS)
    delegator = chain_v1.address("kern tests: a delegator", NETWORK)
    state["delegations"][delegator] = {"validator": validator(1), "amount": 1_000,
                                       "tranches": [{"level": 5, "amount": 1_000}]}
    state["total_supply"] += 1_000
    state["pending_slashes"] = [{"validator": validator(1), "offence": 8, "reporter": validator(0), "due": 30}]
    kern_state.check("state", state, NETWORK)
    stake = next(entry["stake"] for entry in state["validators"] if entry["address"] == validator(1))
    pair = emergency.declaration_pair(backup_public_key(backup_seed(1)), declared(1), declared(1, tag="b"))
    after = transition.apply(NETWORK, state, in_a_block.carrying(state, [pair]))
    assert after["valid"], after
    kern_state.check("state", after["state"], NETWORK)
    assert after["state"]["delegations"][delegator]["amount"] == 1_000 - 300 - 210
    left = stake - stake * 30 // 100
    assert next(entry["stake"] for entry in after["state"]["validators"]
                if entry["address"] == validator(1)) == left - left * 30 // 100
    # The tenth of the second one, on the stake alone, is its reporter's: the pair pays nobody.
    assert after["state"]["balances"][validator(0)] == state["balances"][validator(0)] + left * 30 // 100 // 10


def test_the_page_names_the_two_sorts_of_reports_and_what_a_declaration_does_to_each():
    said = " ".join(PAGE[PAGE.index("\n### 9.14 "):PAGE.index("\n### 9.32 ")].split())
    for sentence in ("A declaration changes nothing for a report.",
                     "its slash waits `backup_key_delay_blocks` levels before it takes anything, and a first emergency "
                     "block has it fall, the true ones with the false ones",
                     "The evidence of two votes signed by an emergency key (section 9.30) is another object, and holds "
                     "whether a declaration stands or not",
                     "a block that includes the declaration of a validator and a transaction of its address is invalid",
                     "make no evidence either. The two declarations are then the fault",
                     "A validator that has made them all and declares once more is silent in normal operation from "
                     "then on, until a first emergency block is final"):
        assert sentence in said, sentence
