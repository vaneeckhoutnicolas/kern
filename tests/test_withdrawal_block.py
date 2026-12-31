# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The block that includes the withdrawal of a declaration: whose hybrid signature counts for it.

docs/api-stability.md, sections 9.6, 9.14, 9.16, 9.17 and 9.26. What these
tests hold, on the world of tests/emergency_world.py: four validators of
one weight, a state of level 25 whose record holds declarations that a
block of level 20 included, and blocks of level 26.

- The hybrid signature of a validator counts for the block that carries
  its valid withdrawal: its header, the messages that name it and its
  certificate, and for no other block of that level.
- The withdrawals that count are those that the rule of a withdrawal
  accepts on the state before the block, not those that have their form.
- The withdrawals of one block count together.
- They are read only for a final block whose proposer, or a signer of whose
  certificate, has a declaration that stands, once all that costs no
  signature holds and the header has the hybrid signature of its
  proposer: whoever invents a block has no signature of a withdrawal
  verified.
- Two hybrid votes of the level of that block are an offence.
- A transaction of the validator waits for the next level.
- Whoever builds a block takes the withdrawals it is given first.

The node applies each block it takes with kern.transition (kern.ledger).
"""

from __future__ import annotations

import functools
import hashlib
import itertools
import json
import random
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import test_emergency_hybrid as hyb
import test_emergency_in_a_block as in_a_block
from emergency_world import (NETWORK, any_signature, backup_public_key, backup_seed, declared, hybrid, included,
                             validator)
from kern import emergency, keys, schemas, slhdsa, transition
from kern import state as kern_state

PAGE = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")
OTHER_SEED = hashlib.sha256(b"kern tests: a seed that is of no validator").digest()


# ---------------------------------------------------------------------------
# The world
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=None)
def _withdrawal_of(number: int) -> str:
    seed = hashlib.sha256(b"kern tests: the next backup seed of validator %d" % number).digest()
    return json.dumps(emergency.withdraw(backup_seed(number), NETWORK, declared(number), backup_public_key(seed),
                                         deterministic=True))


def withdrawal_of(number: int) -> dict:
    """The withdrawal of the declaration of validator `number`, signed by the emergency key it names."""
    return json.loads(_withdrawal_of(number))


@functools.lru_cache(maxsize=None)
def _forged(number: int) -> str:
    """A withdrawal of the declaration of validator `number` that another
    emergency key signs: all that whoever forges hybrid signatures alone
    can write. It has the form of a withdrawal, and no rule accepts it."""
    declaration = declared(number)
    body = {"kind": "withdrawal", "validator": declaration["validator"], "crisis": 1, "sequence": 0,
            "new_backup_key": keys.backup_key_text(backup_public_key(OTHER_SEED))}
    signature = keys.EmergencyKey(OTHER_SEED, NETWORK, 3).sign(emergency.signed_withdrawal(body), "kern.withdraw", True)
    return json.dumps({**body, "declaration": declaration, "signature": keys.hash_signature_text(3, signature)})


def forged_withdrawal_of(number: int) -> dict:
    return json.loads(_forged(number))


def standing(*numbers: int) -> dict:
    """The state of level 25 whose record holds the declarations of these validators, included at level 20."""
    return in_a_block.state_at(25, declarations={validator(n): [included(declared(n), 20)] for n in numbers})


def proposed(state: dict, number: int, objects: tuple = (), transactions: tuple = (), later: int = 1) -> tuple:
    """The block of the next level that validator `number` proposes, at the
    first round the draw names it for, with these objects and these
    transactions; the header of its parent; and what the transition says."""
    parent = in_a_block.parent_of(state)
    parent_hash, entry = schemas.block_hash(NETWORK, parent), transition.draw_entry(state)
    round_ = next(r for r in range(2_000) if transition.proposer(NETWORK, state, entry, r) == validator(number))
    header = {"version": 1, "level": state["level"] + 1, "payload_round": round_,
              "timestamp": parent["timestamp"] + later, "parent_hash": parent_hash.hex(),
              "state_root": chain_v1.NO_ROOT, "txs_root": schemas.txs_root(NETWORK, list(transactions)).hex(),
              "witness_root": schemas.witness_root(NETWORK, list(transactions)).hex(), "draw_salt": "5a" * 16,
              "proposer": validator(number)}
    block = {"header": header, "transactions": list(transactions)}
    if objects:
        header["emergency_root"] = schemas.emergency_root(NETWORK, objects).hex()
        block["emergency"] = list(objects)
    led = transition.transition(NETWORK, state, {**block, "header": {**header, "signature": any_signature(state)}})
    if led["valid"]:
        header["state_root"] = kern_state.state_root(NETWORK, led["state"]).hex()
    return {**block, "header": {**header, "signature": schemas.sign_header(hybrid(number), header)}}, parent, led


def endorsement(number: int, block: dict) -> dict:
    header = block["header"]
    return hyb.vote_by(number, header["level"], header["payload_round"], schemas.block_hash(NETWORK, header).hex())


def certified(block: dict, numbers: tuple) -> dict:
    header = block["header"]
    return {"kind": "endorse", "level": header["level"], "round": header["payload_round"],
            "block_hash": schemas.block_hash(NETWORK, header).hex(),
            "signatures": {validator(n): endorsement(n, block)["signature"] for n in numbers}}


def finals(state: dict, parent: dict, block: dict) -> list[tuple]:
    """The sets of validators whose endorsements make a block final, among the fifteen of four validators."""
    votes = {validator(n): endorsement(n, block)["signature"] for n in range(4)}
    whole, found = certified(block, (0,)), []
    for count in range(1, 5):
        for signers in itertools.combinations(range(4), count):
            final = {"block": block, "certificate": {
                **whole, "signatures": {validator(n): votes[validator(n)] for n in signers}}}
            schemas.check("final block", final, NETWORK)
            if transition.final_block_rule(NETWORK, state, parent, final) is None:
                found.append(signers)
    return found


# ---------------------------------------------------------------------------
# Which blocks become final
# ---------------------------------------------------------------------------

def test_the_block_of_a_withdrawal_becomes_final_when_half_of_the_weights_had_declared():
    """Validators 0 and 1 have declared. No set of endorsements makes a
    block of the next level final, save when it carries the withdrawal of
    validator 1: then 1, 2 and 3 do, and validator 0 still counts for
    nothing."""
    state = standing(0, 1)
    plain, parent, led = proposed(state, 2)
    assert led["valid"] and finals(state, parent, plain) == []
    block, parent, led = proposed(state, 2, (withdrawal_of(1),))
    assert led["valid"] and finals(state, parent, block) == [(1, 2, 3)]


def test_a_validator_proposes_the_block_of_its_own_withdrawal():
    state = standing(0, 1)
    block, parent, led = proposed(state, 1, (withdrawal_of(1),))
    assert led["valid"] and finals(state, parent, block) == [(1, 2, 3)]
    # The withdrawal of another validator does not make its header count.
    other, parent, led = proposed(state, 1, (withdrawal_of(0),))
    assert led["valid"] and finals(state, parent, other) == []


def test_a_withdrawal_that_no_rule_accepts_makes_nobody_count():
    """Its form is that of a withdrawal: read by its form, it would give a
    quorum to whoever forges hybrid signatures."""
    state = standing(0, 1)
    schemas.check("block", proposed(state, 2, (forged_withdrawal_of(0),))[0], NETWORK)
    for objects in ((forged_withdrawal_of(0),), (withdrawal_of(1), forged_withdrawal_of(0)),
                    (forged_withdrawal_of(0), withdrawal_of(1)), (withdrawal_of(1), withdrawal_of(1))):
        block, parent, led = proposed(state, 2, objects)
        assert not led["valid"] and finals(state, parent, block) == []


def test_the_withdrawals_of_one_block_count_together():
    """Validators 0, 1 and 2 have declared: one of four still counts."""
    state = standing(0, 1, 2)
    one, parent, led = proposed(state, 3, (withdrawal_of(1),))
    assert led["valid"] and finals(state, parent, one) == []
    both, parent, led = proposed(state, 3, (withdrawal_of(1), withdrawal_of(2)))
    assert led["valid"] and finals(state, parent, both) == [(1, 2, 3)]


def test_a_transaction_of_the_validator_waits_for_the_level_after_the_block_of_its_withdrawal():
    state = standing(0, 1)
    transfer = hyb.sent_by(1, "transfer", 0, recipient=validator(3), amount=1)
    assert proposed(state, 2, (withdrawal_of(1),), (transfer,))[2] == {
        "valid": False, "rule": "wrong_signature", "at": 0}
    after = proposed(state, 2, (withdrawal_of(1),))[2]["state"]
    assert proposed(after, 2, (), (transfer,))[2]["valid"]


def test_two_blocks_of_one_level_that_carry_the_same_withdrawal_are_two_blocks():
    """Each one has its certificate: a withdrawal gives its validator back to every block that carries it."""
    state = standing(0, 1)
    first, parent, _ = proposed(state, 2, (withdrawal_of(1),))
    second, parent, _ = proposed(state, 2, (withdrawal_of(1),), later=2)
    assert first["header"] != second["header"]
    assert finals(state, parent, first) == finals(state, parent, second) == [(1, 2, 3)]


def test_a_withdrawal_restarts_a_network_that_a_change_of_the_weights_stopped():
    """One validator of four has declared, a quarter of the weights. The
    weights then change, as the snapshot of an epoch changes them: it holds
    two fifths, and no block has included a declaration since."""
    state = standing(1)
    for entry in state["consensus_set"]:
        entry["stake"] *= 2 if entry["address"] == validator(1) else 1
    assert finals(state, *reversed(proposed(state, 2)[:2])) == []
    block, parent, led = proposed(state, 2, (withdrawal_of(1),))
    assert led["valid"]
    assert finals(state, parent, block) == [(0, 1, 2), (0, 1, 3), (1, 2, 3), (0, 1, 2, 3)]


def test_two_final_blocks_have_signers_in_common_that_can_be_punished():
    """Validators 1 and 2 have declared, and both withdraw. Two blocks of
    level 26 carry the two withdrawals; the only validators that sign both
    are the two that withdraw, and their two votes are an offence."""
    state = standing(1, 2)
    pair = (withdrawal_of(1), withdrawal_of(2))
    first, parent, led = proposed(state, 0, pair)
    second, _, _ = proposed(state, 3, pair)
    assert (0, 1, 2) in finals(state, parent, first) and (1, 2, 3) in finals(state, parent, second)
    after, votes = led["state"], []
    for block in (first, second):
        votes.append(hyb.vote_by(1, 26, 9, schemas.block_hash(NETWORK, block["header"]).hex()))
    report = hyb.sent_by(0, "slash_consensus_equivocation", 0, params={"msg_a": votes[0], "msg_b": votes[1]})
    assert proposed(after, 3, (), (report,))[2]["failed"] == []


# ---------------------------------------------------------------------------
# One message at a time
# ---------------------------------------------------------------------------

def test_a_message_counts_for_the_block_it_names_and_for_no_other_one():
    state = standing(0, 1)
    block, parent, _ = proposed(state, 1, (withdrawal_of(1),))
    plain, _, _ = proposed(state, 2)
    lifted, nobody = transition.lifted_by(NETWORK, state, block), transition.lifted_by(NETWORK, state, plain)
    assert lifted == (schemas.block_hash(NETWORK, block["header"]).hex(), frozenset({validator(1)}))
    assert nobody == (schemas.block_hash(NETWORK, plain["header"]).hex(), frozenset())
    for number, judged, given, rule in (
            (1, block, lifted, None), (0, block, lifted, "wrong_message_signature"), (2, block, lifted, None),
            (1, plain, nobody, "wrong_message_signature"), (1, plain, lifted, "wrong_message_signature"),
            (1, block, transition.NOBODY, "wrong_message_signature"), (2, plain, nobody, None)):
        vote = endorsement(number, judged)
        assert transition.vote_rule(NETWORK, state, vote, given) == rule, (number, rule)
        assert transition.vote_signer_rule(NETWORK, state, vote, given) == rule
    # A caller that gives no block gets what the state alone says.
    assert transition.vote_rule(NETWORK, state, endorsement(1, block)) == "wrong_message_signature"
    assert transition.header_rule(NETWORK, state, parent, block["header"]) == "wrong_header_signature"
    assert transition.header_rule(NETWORK, state, parent, block["header"], lifted) is None
    other = hyb.header_by(state, parent, 1)
    assert transition.header_rule(NETWORK, state, parent, other, lifted) == "wrong_header_signature"
    # A pre-endorsement and a propose message, as an endorsement.
    for header, rule in ((block["header"], None), (other, "wrong_message_signature")):
        for kind in ("propose", "preendorse"):
            message = {"kind": kind, "level": 26, "round": header["payload_round"],
                       "block_hash": schemas.block_hash(NETWORK, header).hex(), "validator": validator(1)}
            message = {**message, "signature": schemas.sign_message(hybrid(1), message)}
            judge = transition.vote_rule if kind == "preendorse" else (
                lambda *given: transition.propose_rule(*given[:2], parent, *given[2:]))
            assert judge(NETWORK, state, message, lifted) == rule, kind
    certificate = certified(block, (1, 2, 3))
    assert transition.certificate_rule(NETWORK, state, certificate, lifted) is None
    assert transition.certificate_rule(NETWORK, state, certificate) == "wrong_message_signature"
    assert transition.certificate_rule(NETWORK, state, certified(plain, (1, 2, 3)), lifted) == (
        "wrong_message_signature")


def test_the_validators_a_block_gives_back_are_read_in_what_its_header_commits_to():
    """The hash of a block is that of its header: objects its header does
    not commit to are objects of another block."""
    state = standing(0, 1, 2)
    block, _, _ = proposed(state, 3, (withdrawal_of(1), withdrawal_of(2)))
    assert transition.lifted_by(NETWORK, state, block).validators == {validator(1), validator(2)}
    plain, _, _ = proposed(state, 3)
    for changed in ({**plain, "emergency": block["emergency"]}, {**block, "emergency": block["emergency"][:1]},
                    {**block, "emergency": block["emergency"][::-1]}, {**block, "emergency": []}):
        assert transition.lifted_by(NETWORK, state, changed).validators == frozenset()
    # Nor in a block of another level than the next one, nor in a declaration.
    assert transition.lifted_by(NETWORK, {**state, "level": 24}, block).validators == frozenset()
    declaring, _, led = proposed(state, 3, (declared(3),))
    assert led["valid"] and transition.lifted_by(NETWORK, state, declaring).validators == frozenset()


def test_the_reading_of_a_block_stops_at_the_first_withdrawal_that_is_refused(monkeypatch):
    """A block that holds one is invalid, whatever else it holds: nobody
    counts for it, and no other signature of it is verified. A second
    withdrawal of one validator is refused in every block."""
    state, asked, judge = standing(0, 1, 2), [], emergency.withdrawal_rule

    def counted(network_id, value, record, withdrawal, level):
        asked.append(withdrawal["validator"])
        return judge(network_id, value, record, withdrawal, level)

    monkeypatch.setattr(emergency, "withdrawal_rule", counted)
    for objects, judged in (((withdrawal_of(1), withdrawal_of(2)), (1, 2)),
                            ((forged_withdrawal_of(0), withdrawal_of(1)), (0,)),
                            ((withdrawal_of(1), forged_withdrawal_of(0), withdrawal_of(2)), (1, 0)),
                            (20 * (withdrawal_of(1),), ())):
        block, _, led = proposed(state, 3, objects)
        asked.clear()
        found = transition.lifted_by(NETWORK, state, block).validators
        assert asked == [validator(n) for n in judged]
        assert found == ({validator(n) for n in judged} if led["valid"] else set())


def with_header(final: dict, number: int, **changed) -> dict:
    """The final block with these fields of its header changed, its header
    signed by a validator and its certificate for it: the votes are those
    of the block before the change, which nobody signed again."""
    header = {name: value for name, value in {**final["block"]["header"], **changed}.items() if name != "signature"}
    header["signature"] = schemas.sign_header(hybrid(number), header)
    return {"block": {**final["block"], "header": header},
            "certificate": {**final["certificate"], "round": header["payload_round"],
                            "block_hash": schemas.block_hash(NETWORK, header).hex()}}


@pytest.mark.parametrize("declarers, proposer, signers, verified", [
    ((0, 1, 2), 3, (0, 1, 3), 6),   # two signers have declared: a withdrawal and the declaration it carries for each
    ((0, 1, 2), 2, (0, 2, 3), 6),   # and so has the proposer
    ((0,), 0, (1, 2, 3), 2),        # the proposer alone
    ((0,), 3, (1, 2, 3), 0),        # neither the proposer nor a signer: they change no answer
])
def test_the_withdrawals_of_a_final_block_are_read_only_if_they_can_change_the_answer(
        monkeypatch, declarers, proposer, signers, verified):
    """And only for a block that its proposer signed, which breaks no rule
    that costs no signature. Whoever holds no key copies into a block the
    withdrawals that validators have published, and the names of a quorum:
    not one of their signatures is verified."""
    state, asked, judge = standing(*declarers), [], slhdsa.verify
    block, parent, led = proposed(state, proposer, tuple(withdrawal_of(n) for n in declarers))
    final = {"block": block, "certificate": certified(block, signers)}
    schemas.check("final block", final, NETWORK)
    assert led["valid"]
    monkeypatch.setattr(slhdsa, "verify", lambda *given: asked.append(given[0]) or judge(*given))
    assert transition.final_block_rule(NETWORK, state, parent, final) is None
    assert len(asked) == verified
    # The same block, signed by nobody of its turn or refused before any signature.
    round_ = block["header"]["payload_round"]
    another = next(r for r in range(round_ + 1, 2_000) if transition.proposer(
        NETWORK, state, transition.draw_entry(state), r) != validator(proposer))
    few = {**final["certificate"], "signatures": {validator(n): final["certificate"]["signatures"][validator(n)]
                                                  for n in signers[:2]}}
    asked.clear()
    for broken, rule in (
            (with_header(final, (proposer + 1) % 4), "wrong_header_signature"),
            (with_header(final, proposer, parent_hash="5a" * 48), "wrong_parent"),
            (with_header(final, proposer, payload_round=another), "not_the_proposer"),
            (with_header(final, proposer, timestamp=parent["timestamp"]), "too_soon"),
            ({**final, "certificate": few}, "no_quorum")):
        assert (transition.final_block_rule(NETWORK, state, parent, broken), asked) == (rule, []), rule


def always_read(state: dict, parent: dict, final: dict) -> str | None:
    """The rule of a final block, its withdrawals read whoever signs it, and
    before anything else is: what costs no signature is named first, then
    the signature of the header, then those of the certificate."""
    header, certificate = final["block"]["header"], final["certificate"]
    if (certificate["kind"], certificate["level"], certificate["block_hash"]) != (
            "endorse", header["level"], schemas.block_hash(NETWORK, header).hex()):
        return "not_the_certificate_of_the_block"
    if certificate["round"] < header["payload_round"]:
        return "not_the_certificate_of_the_block"
    lifted = transition.lifted_by(NETWORK, state, final["block"])
    of_header = transition.header_rule(NETWORK, state, parent, header, lifted)
    of_certificate = transition.certificate_rule(NETWORK, state, certificate, lifted)
    named = [of_header, transition.cadence(state["constants"], parent, header), of_certificate]
    free = [rule for rule in named if rule not in (None, "wrong_header_signature", "wrong_message_signature")]
    return free[0] if free else of_header or of_certificate


def test_reading_the_withdrawals_less_often_changes_no_answer():
    """Final blocks drawn at random: who has declared, what the block
    carries, who proposes it, who signs, and what is wrong in it."""
    draw, seen = random.Random(26), Counter()
    for _ in range(160):
        silent = draw.sample(range(4), draw.randrange(4))
        carried = draw.sample(range(4), draw.randrange(3))
        objects = tuple(forged_withdrawal_of(n) if draw.random() < 0.15 else withdrawal_of(n) for n in carried)
        state = standing(*silent)
        block, parent, _ = proposed(state, draw.randrange(4), objects)
        signers = tuple(draw.sample(range(4), draw.choice((2, 3, 3, 4))))
        final = {"block": block, "certificate": certified(block, signers)}
        wrong = draw.choice(("nothing", "nothing", "nothing", "header", "vote", "level", "objects"))
        if wrong == "header":
            block["header"]["signature"] = schemas.sign_header(hybrid(draw.randrange(4)), block["header"])
        elif wrong == "vote":
            signatures = final["certificate"]["signatures"]
            signatures[draw.choice(sorted(signatures))] = endorsement(draw.randrange(4), block)["signature"]
        elif wrong == "level":
            state = {**state, "level": 24}
        elif wrong == "objects" and objects:
            block["emergency"] = block["emergency"][1:]
        rule = transition.final_block_rule(NETWORK, state, parent, final)
        assert rule == always_read(state, parent, final), (silent, carried, wrong)
        seen[rule] += 1
    # The draw reaches a block that becomes final and each rule that a withdrawal can answer for.
    assert min(seen[rule] for rule in (None, "wrong_header_signature", "wrong_message_signature", "no_quorum")) >= 5


# ---------------------------------------------------------------------------
# The reports (section 9.17)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("offence, slashed", [(20, True), (21, False), (24, False), (25, False), (26, True),
                                              (27, True)])
def test_two_votes_of_the_level_of_the_block_of_a_withdrawal_are_an_offence(offence, slashed):
    """The declaration of validator 1 is of level 20 and its withdrawal of
    level 26: its hybrid signature counts for the first block and for the
    last one, and for none between them."""
    state, parent = hyb.state_at(27, withdrawn_at=26), hyb.parent_at(27)
    a, b = (hashlib.sha3_384(f"kern tests: block {tag}".encode()).hexdigest() for tag in "ab")
    report = hyb.sent_by(0, "slash_consensus_equivocation", 0,
                         params={"msg_a": hyb.vote_by(1, offence, 0, a), "msg_b": hyb.vote_by(1, offence, 0, b)})
    result = transition.transition(NETWORK, state, hyb.block_by(state, parent, 2, [report]))
    assert result["valid"] and (result["failed"] == []) is slashed


def test_a_declaration_stands_for_the_transactions_of_both_blocks():
    kept = hyb.state_at(40, withdrawn_at=26)["emergency"]
    assert [emergency.declared_in(kept, validator(1), level) for level in (19, 20, 26, 27)] == [
        False, True, True, False]


# ---------------------------------------------------------------------------
# Building a block (section 9.16)
# ---------------------------------------------------------------------------

def test_whoever_builds_a_block_takes_every_valid_withdrawal_before_anything_else():
    state = standing(0, 1, 2)
    offered = [declared(3), forged_withdrawal_of(0), withdrawal_of(1), withdrawal_of(1), withdrawal_of(2)]
    building = transition.begin(NETWORK, state, validator(3), objects=offered, parent_hash=schemas.block_hash(
        NETWORK, in_a_block.parent_of(state)).hex())
    assert building.objects == [withdrawal_of(1), withdrawal_of(2), declared(3)]
    assert [rule for _, rule in building.left_out] == ["wrong_withdrawal_signature", "withdrawn_already"]
    assert [item for item, _ in building.left_out] == [forged_withdrawal_of(0), withdrawal_of(1)]
    # The transactions of the three validators its objects name are for a later block.
    for number, answer in ((1, (transition.EVICTED, "wrong_signature")), (3, (transition.EVICTED, "wrong_signature"))):
        assert building.offer(hyb.sent_by(number, "transfer", 0, recipient=validator(0), amount=1)) == answer
    done = building.finish()
    block, parent, led = proposed(state, 3, tuple(done["emergency"]))
    assert led["valid"] and led["state"] == done["state"] and block["header"]["state_root"] == done["state_root"]
    assert finals(state, parent, block) == [(1, 2, 3)]


def test_a_block_that_is_built_takes_the_withdrawals_it_has_room_for():
    """One declaration and one withdrawal are more than 131,072 bytes with
    another withdrawal: the withdrawals come first, and what has no room is
    left for a later block."""
    state = standing(0, 1, 2)
    small = {**state, "parameters": {**state["parameters"], "max_block_bytes": 131_072}}
    size = len(keys.canonical_json(withdrawal_of(1)))
    assert size < 131_072 < 2 * size
    building = transition.begin(NETWORK, small, validator(3), objects=[declared(3), withdrawal_of(1), withdrawal_of(2)])
    assert building.objects == [withdrawal_of(1), declared(3)]
    assert building.left_out == [(withdrawal_of(2), "block_too_large")]
    taken = sum(len(keys.canonical_json(item)) for item in building.objects)
    assert building.room == transition.begin(NETWORK, small, validator(3)).room - taken


# ---------------------------------------------------------------------------
# The two other reports against a validator that has declared (section 9.17)
# ---------------------------------------------------------------------------

def _double_voter(kept: dict) -> dict:
    """The state of level 40, whose record is given: validator 1 has a
    double vote and two contradictory attestations, and validator 0 what a
    report costs."""
    holder, state = validator(1), hyb.state_at(40)
    state["emergency"] = kept
    attestation = {"issuer": holder, "schema_id": "kern.tests", "subject": "s", "issued_at": 30, "slashed": False}
    state["attestations"] = {"a1" * 48: {**attestation, "claim": {"over": True}, "bond": 1_000},
                             "a2" * 48: {**attestation, "claim": {"over": False}, "bond": 400}}
    state["governance"]["protocol"] = [{
        "proposal_id": "c1" * 48, "submitter": holder, "payload": {"params": {"treasury_share_ppm": 1}},
        "submitted_at": 1, "phase": "submitted", "exploration_votes": {}, "adoption_votes": {}, "bond": 7,
        "double_votes": [{"voter": holder, "phase": "exploration", "level": 35, "reported": False}]}]
    return state


OTHER_REPORTS = {
    "slash_equivocation": {"proposal_id": "c1" * 48, "equivocator": validator(1)},
    "slash_attestation_equivocation": {"attestation_id_1": "a1" * 48, "attestation_id_2": "a2" * 48}}


@pytest.mark.parametrize("kind", list(OTHER_REPORTS))
def test_the_two_reports_that_quote_no_vote_read_no_declaration(kind):
    """The slash of a double vote waits, and two attestations give their
    bonds at once, whatever their validator has declared: the block leaves
    the same state, but for its record of an emergency."""
    report, left = hyb.sent_by(0, kind, 0, params=OTHER_REPORTS[kind]), []
    for withdrawn_at in (None, 41, 38, 0):
        kept = emergency.first_record() if withdrawn_at == 0 else hyb.state_at(40, withdrawn_at)["emergency"]
        state = _double_voter(kept)
        result = transition.transition(NETWORK, state, hyb.block_by(state, hyb.parent_at(40), 2, [report]))
        assert result["valid"] and result["failed"] == [], result
        left.append({name: item for name, item in result["state"].items() if name != "emergency"})
    assert all(state == left[0] for state in left)
    assert len(left[0]["pending_slashes"]) == (kind == "slash_equivocation")
    assert left[0]["attestations"]["a1" * 48]["slashed"] is (kind == "slash_attestation_equivocation")


# ---------------------------------------------------------------------------
# What the page says
# ---------------------------------------------------------------------------

def test_the_page_says_what_a_withdrawal_gives_back_and_when():
    said = " ".join(PAGE[PAGE.index("\n### 9.6 "):PAGE.index("\n### 9.32 ")].split())
    for sentence in (
            "The hybrid signature of a validator counts for the block that carries its valid withdrawal",
            "for no other block of that level",
            "The withdrawal gives nothing back to a transaction of that block",
            "one withdrawal that is refused makes the block invalid, and nobody counts for it",
            "takes every valid withdrawal it holds first, as far as the block has room",
            "is punished before the departure or never",
            "A withdrawal that is published is not taken back",
            "the network starts again by the emergency alone",
            "A return by withdrawals can itself be undone.",
            "No node of this version votes for a first block of the emergency."):
        assert sentence in said, sentence
