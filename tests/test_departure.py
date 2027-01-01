# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What the first emergency block does to the state, in kern.transition.

docs/api-stability.md, section 9.35, gives what a final first emergency
block makes of the state after P: the history of the regimes and the
status of the schemes, the keys and the record of the validators of D,
what the departure closes, and the steps of a block that it does.
`departed` gives the state it leads to and judges nothing; `depart`
judges the final block first, and names what it does not look at. These
tests hold both to the page, on the network of tests/emergency_world.py.

No node of this version calls these two functions.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import continuity_reference as cr
import emergency_world as world
import schema_reference as sch
import schema_vectors as sv
from emergency_world import NETWORK, at_level, backup_public_key, backup_seed, included, record, validator
from kern import continuity, emergency, keys, transition
from kern import state as kern_state
from test_emergency_hybrid import sent_by
from test_emergency_instance import P_LEVEL, final_of, first_block, parent_header
from test_regimes import applied, by_hash_key

FILE = json.loads(sv.FILE.read_text(encoding="utf-8"))
FIRST = P_LEVEL + 1                             # the level of the first emergency block


def emergency_key(number: int) -> str:
    return keys.emergency_key_text(3, keys.emergency_public_key(backup_seed(number), NETWORK, 3))


def after_p(**members) -> dict:
    """The state after P, with what its record holds of the crisis."""
    return {**at_level(P_LEVEL), "emergency": record(**members)}


def funded(**members) -> dict:
    """The state after P, with a balance of 1,000 for each validator."""
    state = after_p(**members)
    state["balances"].update({validator(number): 1_000 for number in range(4)})
    state["total_supply"] += 4_000
    return state


def left(state: dict, numbers: tuple[int, ...] = (0, 1, 2)) -> dict:
    """The state that a first emergency block with the declarations of
    these validators leads to: a state of its form."""
    new = transition.departed(state, first_block(numbers))
    kern_state.check("state", new, NETWORK)
    return new


# ---------------------------------------------------------------------------
# The history, the schemes, the keys and the record
# ---------------------------------------------------------------------------

def test_the_first_emergency_block_retires_scheme_1_and_opens_the_emergency():
    before = after_p()
    new = left(before)
    assert new["level"] == FIRST and before["level"] == P_LEVEL
    # The block after the first one names it: a state names no block that commits to it.
    assert new["regimes"] == [*before["regimes"], {"regime": "emergency", "level": FIRST, "crisis": 1}]
    assert new["schemes"] == [{"scheme": 1, "status": "retired", "retired_at": FIRST},
                              {"scheme": 2, "status": "active"}, {"scheme": 3, "status": "active"}]
    assert continuity.scheme_status(new, 1, P_LEVEL) == "active" and continuity.in_emergency(new)


def test_a_validator_of_d_signs_with_its_emergency_key_from_the_level_after():
    new = left(after_p())
    for number in range(3):
        holder = validator(number)
        assert new["keys"][holder][1:] == [{"from": FIRST + 1, "public_key": emergency_key(number)}]
        assert transition.signing_key(new, holder, FIRST) is None
        scheme, key = transition.signing_key(new, holder, FIRST + 1)
        assert (scheme, keys.emergency_key_text(3, key)) == (3, emergency_key(number))
        # Its backup key has signed: it has none, until a rotation brings one.
        assert emergency.backup_key(new, new["emergency"], holder, FIRST + 1) is None
    # A validator that is not in D signs nothing any more, and keeps its backup key for a declaration that comes later.
    absent = validator(3)
    assert new["keys"][absent] == at_level(P_LEVEL)["keys"][absent]
    assert transition.signing_key(new, absent, FIRST + 1) is None
    assert emergency.backup_key(new, new["emergency"], absent, FIRST) == backup_public_key(backup_seed(3))


def test_a_rotation_of_block_p_keeps_its_entry_and_signs_nothing():
    """The rotation of block P has its entry at the level of the first
    emergency block, whose scheme is retired there: the key of the
    declaration comes at the level after, and the two never share one."""
    before = after_p()
    rotated = {"from": FIRST, "public_key": keys.public_key_text(world.hybrid(8).public_key),
               "backup_key": keys.backup_key_text(backup_public_key(backup_seed(8)))}
    before["keys"][validator(0)].append(rotated)
    kern_state.check("state", before, NETWORK)
    new = left(before)
    assert new["keys"][validator(0)][1:] == [rotated, {"from": FIRST + 1, "public_key": emergency_key(0)}]
    assert transition.signing_key(new, validator(0), FIRST) is None
    assert transition.signing_key(new, validator(0), FIRST + 1)[0] == 3


def test_the_record_keeps_the_declarations_of_d_at_the_level_of_the_first_block():
    """A declaration that a block of normal operation has included keeps
    the level of that block, and one that D brings has the level of the
    first emergency block: each with the backup key that signed it."""
    before = after_p(declarations={validator(1): [included(world.declared(1), 12)]})
    new = left(before)
    kept = new["emergency"]
    assert kept["crisis"] == 1 and set(kept["declarations"]) == {validator(number) for number in range(3)}
    for number, level in ((0, FIRST), (1, 12), (2, FIRST)):
        written = keys.backup_key_text(backup_public_key(backup_seed(number)))
        assert kept["declarations"][validator(number)] == [
            {"level": level, "backup_key": written, "declaration": world.declared(number)}]
        assert kept["backup_keys"][validator(number)] == [{"level": level, "backup_key": written, "role": "signed"}]
        assert emergency.declared(kept, validator(number), FIRST + 1)


def test_no_share_of_the_weights_moves_at_the_departure():
    """The level of the first emergency block is a boundary here: no
    snapshot is taken all the same, and what the last one did not count
    returns, though it has waited by then. The first tranche was counted at
    level 14, and the second one was bonded a block too late for it."""
    before = funded()
    before["constants"].update(world.SHORT)
    before["delegations"] = {validator(3): {"validator": validator(0), "amount": 12, "tranches": [
        {"level": 8, "amount": 7}, {"level": 9, "amount": 5}]}}
    before["balances"][validator(3)] -= 12
    before["consensus_set"][0]["stake"] += 7
    kern_state.check("state", before, NETWORK)
    # With no emergency, the block of that level counts the second tranche and keeps the weights of the period before.
    calm = transition.begin(NETWORK, before, validator(0), parent_hash="ab" * 48).finish()["state"]
    assert calm["consensus_set"][0]["stake"] == before["consensus_set"][0]["stake"] + 5
    assert calm["previous_consensus_set"] == before["consensus_set"] != before["previous_consensus_set"]
    new = left(before)
    weights = ("consensus_set", "previous_consensus_set", "validators")
    assert [new[name] for name in weights] == [before[name] for name in weights]
    assert new["delegations"] == {validator(3): {"validator": validator(0), "amount": 7,
                                                 "tranches": [{"level": 8, "amount": 7}]}}
    assert new["balances"][validator(3)] == before["balances"][validator(3)] + 5


def test_what_waits_at_p_falls_and_no_block_of_the_emergency_makes_it_bite():
    """A slash reported before P and an end asked before it are due at the
    boundary of level 28: the first emergency block takes both away, and
    the blocks of the emergency pass that boundary with every weight and
    every amount where they stood."""
    before = funded()
    before["constants"].update(world.SHORT)
    before["delegations"] = {validator(3): {"validator": validator(0), "amount": 7, "ends_at": 28,
                                            "tranches": [{"level": 8, "amount": 7}]}}
    before["balances"][validator(3)] -= 7
    before["consensus_set"][0]["stake"] += 7
    before["pending_slashes"] = [{"validator": validator(0), "offence": 19, "reporter": validator(1), "due": 28}]
    kern_state.check("state", before, NETWORK)

    def after(state: dict, blocks: int) -> dict:
        for _ in range(blocks):
            state = transition.begin(NETWORK, state, validator(0), parent_hash="ab" * 48).finish()["state"]
            kern_state.check("state", state, NETWORK)
        return state

    calm = after(before, 8)
    assert calm["validators"][0]["stake"] < before["validators"][0]["stake"] and calm["delegations"] == {}
    new = left(before)
    assert new["pending_slashes"] == [] and "ends_at" not in new["delegations"][validator(3)]
    late = after(new, 8)
    assert late["level"] == 29
    for name in ("consensus_set", "previous_consensus_set", "validators", "delegations", "pending_slashes"):
        assert late[name] == new[name], name


def test_the_draw_starts_again_from_zeros():
    """The bits that the blocks up to P had written, and the seed taken
    from them, are those that a forger of these blocks chose."""
    before = funded()
    before["draw_seed"], before["draw_bits"] = "5e" * 48, "a7" * 48
    new = left(before)
    assert new["draw_seed"] == new["draw_bits"] == kern_state.FIRST_DRAW_SEED == "00" * 48
    # The block after the first writes one bit, and no epoch opens there: the seed stays the one of the departure.
    following = transition.begin(NETWORK, new, validator(0), parent_hash="ab" * 47 + "ad").finish()["state"]
    assert following["draw_bits"] == "00" * 47 + "01" and following["draw_seed"] == "00" * 48


def test_the_draw_reads_the_weights_of_every_validator_whatever_d_holds():
    """The weights of the draws are those of `consensus_set`, though the
    epoch had opened on others, and though D leaves a validator out: who
    declares does not say who proposes."""
    before = funded()
    before["draw_weights"] = [{**entry, "stake": entry["stake"] + 3} for entry in before["draw_weights"]]
    kern_state.check("state", before, NETWORK)
    named = []
    for numbers in ((0, 1, 2), (0, 1, 2, 3)):
        new = left(before, numbers)
        assert new["draw_weights"] == before["consensus_set"] != before["draw_weights"]
        named.append([transition.proposer(NETWORK, new, transition.draw_entry(new), round_) for round_ in range(40)])
    assert named[0] == named[1] and validator(3) in named[0]


def test_the_first_emergency_block_does_the_steps_of_a_block():
    """Its proposer has the reward of the block, a bond of an attestation
    and a delegation return at their level: no transaction asks for it."""
    before = funded()
    issuer, delegator, treasury = validator(2), validator(3), before["treasury_address"]
    before["constants"].update(world.SHORT, attestation_unbonding_blocks=9)
    before["attestations"]["a1" * 48] = {
        "issuer": issuer, "schema_id": "s", "subject": "x", "claim": {}, "bond": 40, "issued_at": 2,
        "revoked_at": FIRST - 9, "slashed": False}
    before["delegation_unbonding"] = [
        {"delegator": delegator, "validator": validator(0), "amount": 7, "tranches": [{"level": 0, "amount": 7}],
         "unbonding_from": 0, "release_at": FIRST}]
    before["balances"][treasury] = 14_000_000_000_000
    before["total_supply"] += 14_000_000_000_047
    kern_state.check("state", before, NETWORK)
    # The validator of the delegation has a declaration that stands: what it answers for returns at its level.
    block = first_block()
    new = left(before)
    minted = transition.reward(before, block["header"]["proposer"])
    assert new["total_supply"] == before["total_supply"] + minted["reward"] and minted["reward"] > 0
    assert new["attestations"]["a1" * 48]["bond"] == 0 and new["delegation_unbonding"] == []
    returned = {issuer: 40, delegator: 7}
    for holder in {issuer, delegator, treasury, block["header"]["proposer"]}:
        assert new["balances"][holder] == before["balances"].get(holder, 0) + minted["credits"].get(holder, 0) \
            + returned.get(holder, 0)


# ---------------------------------------------------------------------------
# What waited for a decision at P
# ---------------------------------------------------------------------------

IN_PROGRESS = [(track, phase) for track, phases in kern_state.LENGTHS.items() for phase, _ in phases]
PAYLOADS = {"protocol": {"params": {"treasury_share_ppm": 40_000}},
            "treasury": {"recipients": [{"address": world.chain_v1.address("a recipient", NETWORK), "amount": 5}]}}


def with_proposals(*asked: tuple[str, str, int]) -> dict:
    """The state after P with proposals in progress: the track of each,
    its phase and the level at which that phase ends. Each phase lasts four
    blocks, the first guardian is not alone after one, and the votes are
    those of three validators of four, all for."""
    state = funded()
    state["constants"].update(world.SHORT, guardian_delay_blocks=1,
                              protocol_bond=300, treasury_bond=70,
                              **{name: 4 for phases in kern_state.LENGTHS.values() for _, name in phases})
    ballots = {validator(number): "yes" for number in range(3)}
    for position, (track, phase, end) in enumerate(asked):
        order = [name for name, _ in kern_state.LENGTHS[track]]
        submitted = end - 4 * (order.index(phase) + 1)
        voted = {"protocol": {"exploration_votes": ballots if phase != "submitted" else {},
                              "adoption_votes": ballots if phase == "adoption" else {}, "double_votes": []},
                 "treasury": {"votes": ballots if phase != "submitted" else {}}}[track]
        state["governance"][track].append({
            "proposal_id": f"{position:02x}" * 48, "submitter": validator(3), "payload": PAYLOADS[track],
            "submitted_at": submitted, "phase": phase, "bond": state["constants"][track + "_bond"], **voted})
        state["total_supply"] += state["constants"][track + "_bond"]
    kern_state.check("state", state, NETWORK)
    return state


@pytest.mark.parametrize("track, phase", IN_PROGRESS)
@pytest.mark.parametrize("end", [FIRST, FIRST + 1])
def test_a_proposal_in_progress_at_p_is_closed_without_decision_and_its_bond_returned(track, phase, end):
    """Whatever its phase, and even when its phase ends at the level of the
    first emergency block: the votes are signatures of every day, which a
    forger could have made, and they decide nothing any more. The bond
    returns whole to its submitter: nothing is burned."""
    before = with_proposals((track, phase, end))
    proposal = before["governance"][track][0]
    new = left(before)
    expected = {name: value for name, value in proposal.items() if name != "bond"}
    assert new["governance"][track] == [{**expected, "phase": "closed", "ended_at": FIRST}]
    assert new["balances"][validator(3)] == before["balances"][validator(3)] + proposal["bond"]
    assert new["total_supply"] == before["total_supply"] and new["parameters"] == before["parameters"]


def test_a_payment_that_waits_for_a_guardian_is_closed_at_p():
    """A guardian other than the first had released it: nothing is paid,
    and no guardian releases it after the departure."""
    before = with_proposals(("treasury", "passed", FIRST + 1))
    treasury, second = before["treasury_address"], before["guardians"][1]
    before["balances"][treasury] = 50
    before["total_supply"] += 50
    before["governance"]["treasury"][0]["released_by"] = second
    kern_state.check("state", before, NETWORK)
    new = left(before)
    closed = new["governance"]["treasury"][0]
    assert (closed["phase"], closed["ended_at"]) == ("closed", FIRST) and "released_by" not in closed
    assert new["balances"][treasury] == 50
    operation = {"sender": before["guardians"][0], "kind": "release_payment", "proposal_id": closed["proposal_id"]}
    payment = {"phase": "closed", "voted": 17, "total": 5, "to_itself": 0}
    assert transition.guard({"level": FIRST + 1, "guardians": before["guardians"], "treasury": 50, "treasury_bond": 70,
                             "guardian_delay_blocks": 1, "payments": {closed["proposal_id"]: payment}},
                            [operation])["did"] == ["not_waiting"]


def test_what_a_vote_or_a_guardian_had_done_stays():
    before = with_proposals()
    over = {"submitter": validator(3), "submitted_at": 1}
    before["governance"]["protocol"] = [
        {**over, "proposal_id": f"{number:02x}" * 48, "payload": PAYLOADS["protocol"], "phase": phase,
         "ended_at": ended, "exploration_votes": {}, "adoption_votes": {}, "double_votes": []}
        for number, (phase, ended) in enumerate((("activated", 17), ("rejected", 17)))]
    before["governance"]["treasury"] = [
        {**over, "proposal_id": "0a" * 48, "payload": PAYLOADS["treasury"], "phase": "executed", "ended_at": 11,
         "submitted_at": 2, "votes": {}},
        {**over, "proposal_id": "0b" * 48, "payload": PAYLOADS["treasury"], "phase": "executed", "ended_at": 12,
         "submitted_at": 2, "votes": {}}]
    kern_state.check("state", before, NETWORK)
    new = left(before)
    assert new["governance"]["protocol"] == before["governance"]["protocol"]
    # What is over leaves the state at its level, in an emergency as before.
    assert new["governance"]["treasury"] == before["governance"]["treasury"][1:]


def test_the_form_of_a_state_says_what_is_closed_and_when():
    """In the module as in the reference: a closed proposal ended with a
    departure, which its last phase had not passed, and no proposal is in
    progress in an emergency."""
    def said(state: dict) -> tuple[str, str] | None:
        found = []
        for checked in (kern_state.check, sch.check):
            try:
                checked("state", state, NETWORK)
                found.append(None)
            except Exception as refusal:
                found.append((refusal.rule, refusal.where))
        assert found[0] == found[1]
        return found[0]

    before = with_proposals(("treasury", "voting", FIRST))
    after = left(before)
    place = "governance.treasury.0"

    def changed(**members) -> dict:
        proposal = {**after["governance"]["treasury"][0], **members}
        return {**after, "governance": {**after["governance"], "treasury": [proposal]}}

    assert said(changed()) is None
    assert said(changed(ended_at=FIRST - 1)) == ("inconsistent", place + ".ended_at")
    assert said(changed(submitted_at=FIRST)) == ("inconsistent", place + ".ended_at")
    assert said(changed(submitted_at=FIRST - 1)) is None
    assert said(changed(submitted_at=FIRST - 12)) is None                 # the last phase ended with the departure
    assert said(changed(submitted_at=FIRST - 13)) == ("inconsistent", place + ".ended_at")
    running = {**before["governance"]["treasury"][0], "submitted_at": FIRST - 5}
    assert said({**after, "governance": {"protocol": [], "treasury": [running]},
                 "balances": {**after["balances"], validator(3): 1_000}}) == ("inconsistent", place + ".phase")


# ---------------------------------------------------------------------------
# What is reported after a departure
# ---------------------------------------------------------------------------

ONE, TWO = "a1" * 48, "a2" * 48
CONTRADICTION = {"attestation_id_1": ONE, "attestation_id_2": TWO}


def attested(issuer: str, claim: str, level: int) -> dict:
    return {"issuer": issuer, "schema_id": "kyc.basic", "subject": "x", "claim": {"country": claim}, "bond": 1_000,
            "issued_at": level, "slashed": False}


def reported(state: dict, reporter: int, params: dict, kind: str = "slash_attestation_equivocation") -> tuple:
    """What the block after a state does with a report that a validator
    signs with its emergency key: `applied` of tests/test_regimes.py."""
    return applied(state, by_hash_key(sent_by(reporter, kind, 0, params=params), reporter))


def rich(state: dict) -> dict:
    for number in range(4):
        state["balances"][validator(number)] = state["balances"].get(validator(number), 0) + world.chain_v1.FUNDS
    state["total_supply"] += 4 * world.chain_v1.FUNDS
    return state


def test_an_attestation_equivocation_across_a_departure_founds_no_sanction():
    """Before the emergency a forger attests in the name of an honest
    issuer what contradicts an attestation of that issuer: both stand in
    the state after P. After the departure the account of the forger, with
    an emergency key of its own, reports them. Nothing in the report is a
    signature of every day that could be refused: the rule on the levels
    is the only gate."""
    issuer = validator(3)
    before = rich(funded())
    before["attestations"] = {ONE: attested(issuer, "BE", 12), TWO: attested(issuer, "FR", 19)}
    before["total_supply"] += 2_000
    calm = {**before, "attestations": dict(before["attestations"])}
    kern_state.check("state", calm, NETWORK)
    report = sent_by(1, "slash_attestation_equivocation", 0, params=CONTRADICTION)
    assert applied(calm, report) == ("valid", [])                         # in normal operation the report takes
    new = left(before)
    assert reported(new, 1, CONTRADICTION) == ("valid", [0])
    # The same for one attestation made before the departure and one made after it, whichever comes first, and for an
    # issuer that has a declaration in D.
    for holder in (issuer, validator(0)):
        for levels in ((12, FIRST + 1), (FIRST + 1, 12), (P_LEVEL, FIRST + 1)):
            across = {**new, "level": FIRST + 3, "attestations": {
                name: attested(holder, claim, level) for name, claim, level in zip((ONE, TWO), ("BE", "FR"), levels)}}
            assert reported(across, 1, CONTRADICTION) == ("valid", [0]), (holder, levels)
    # Two attestations made after it are signed by keys that count: their contradiction is a fault.
    later = {**new, "level": FIRST + 3, "attestations": {ONE: attested(issuer, "BE", FIRST + 1),
                                                          TWO: attested(issuer, "FR", FIRST + 2)}}
    assert reported(later, 1, CONTRADICTION) == ("valid", [])


def test_a_double_vote_of_governance_noted_before_a_departure_founds_no_sanction():
    """The state holds it, on a proposal that the departure closes, and it
    names a validator that has declared or one that has not."""
    for number in (3, 0):
        before = rich(with_proposals(("protocol", "exploration", FIRST + 1)))
        proposal = before["governance"]["protocol"][0]
        proposal["exploration_votes"][validator(3)] = "no"
        proposal["double_votes"] = [{"voter": validator(number), "phase": "exploration", "level": 20,
                                     "reported": False}]
        kern_state.check("state", before, NETWORK)
        params = {"proposal_id": proposal["proposal_id"], "equivocator": validator(number)}
        assert applied(before, sent_by(1, "slash_equivocation", 0, params=params)) == ("valid", [])
        new = left(before)
        assert reported(new, 1, params, "slash_equivocation") == ("valid", [0])
        # In the function that reads the tables alone, the rule has its name.
        tables = {**{name: new[name] for name in transition.SLASHED_TABLES if name != "protocol"},
                  "protocol": new["governance"]["protocol"], "level": FIRST + 1,
                  **{name: world.SHORT[name] for name in ("report_window_blocks", "weight_period_blocks",
                                                          "backup_key_delay_blocks")}}
        operation = {"sender": validator(1), "kind": "slash_equivocation", "params": params}
        across = {**tables, "regimes": new["regimes"]}
        assert transition.slash(across, [operation])["did"] == [transition.DEPARTURE_RULE]
        assert transition.slash(tables, [operation])["did"] == ["reported"]


def test_the_departure_removes_the_votes_that_were_punished():
    """No report of two hybrid votes passes any more: the state keeps
    nothing to refuse a second one, and its form says so."""
    before = funded()
    before["consensus_slashes"] = [{"validator": validator(number), "kind": "endorse", "level": 19, "round": 0}
                                   for number in (0, 3)]
    kern_state.check("state", before, NETWORK)
    new = left(before)
    assert new["consensus_slashes"] == []
    for level, accepted in ((19, False), (FIRST, False), (FIRST + 1, True)):
        held = {**new, "level": FIRST + 1, "regimes": [*new["regimes"][:-1],
                                                       {**new["regimes"][-1], "first_block": "ab" * 48}],
                "consensus_slashes": [{**before["consensus_slashes"][0], "level": level}]}
        for checked in (kern_state.check, sch.check):
            if accepted:
                checked("state", held, NETWORK)
                continue
            with pytest.raises((kern_state.Refused, sch.Refused)) as refusal:
                checked("state", held, NETWORK)
            assert (refusal.value.rule, refusal.value.where) == ("inconsistent", "consensus_slashes.0")


# ---------------------------------------------------------------------------
# The vectors
# ---------------------------------------------------------------------------

@pytest.fixture(scope="module")
def read():
    """The states of the vectors of the schemas, their directives carried out."""
    vectors = sv.Vectors(NETWORK)
    for record_ in FILE["accepted"]:
        if record_["schema"] == "state":
            vectors.objects[record_["name"]] = vectors.expand(record_["object"])
    return vectors


def test_the_vectors_give_the_state_of_each_departure(read):
    """The first emergency blocks of tests/vectors/kern/schemas.json, each
    of its form, on a state after P of its form: the module and the
    reference reach the state the file gives, which has its form."""
    assert len(FILE["departures"]) == 14
    for given in FILE["departures"]:
        before, block = read.objects[given["from"]], read.expand(given["block"])
        emergency.check("first emergency block", block, NETWORK)
        kern_state.check("state", before, NETWORK)
        kept = json.dumps(before)
        after = transition.departed(before, block)
        if "name" in given:
            read.objects[given["name"]] = after
        assert json.dumps(before) == kept, "a state given to a function has changed"
        then = given["then"]
        assert after == read.edited(before, then["remove"], then["set"]) == sch.departed(before, block), given["why"]
        assert sv.pin(keys.canonical_json(after)) == {"bytes": then["bytes"], "pin": then["pin"]}
        kern_state.check("state", after, NETWORK)


class Unread(transition.Verifier):
    """A verifier that takes each signature as it is: those of these
    vectors are bytes of zero."""

    def transaction(self, network_id, key, tx) -> bool:
        return True


def test_the_vectors_give_what_each_block_of_an_emergency_does(read):
    """The blocks that follow a first emergency block (section 9.36), each
    of its form: the state one leads to and its root, or the rule that a
    transaction of it breaks."""
    assert FILE["rescue_rules"] == sch.RESCUE_RULES and tuple(sch.RESCUE_RULES) == transition.RESCUE_RULES
    assert FILE["regime_rules"] == sch.REGIME_RULES and list(sch.REGIME_RULES) == [transition.REGIME_RULE]
    for given in FILE["departures"]:
        if "name" in given:
            read.objects[given["name"]] = transition.departed(read.objects[given["from"]], read.expand(given["block"]))
    broken = set()
    for given in FILE["emergency_blocks"]:
        before, block = read.objects[given["from"]], read.expand(given["block"])
        emergency.check("emergency block", block, NETWORK)
        result = transition.apply_verified_by(Unread(), NETWORK, before, block)
        assert result == sch.apply(NETWORK, before, block), given["why"]
        if "rule" in given:
            assert result == {"valid": False, "rule": given["rule"], "at": given["at"]}, given["why"]
            broken.add(given["rule"])
            continue
        then = given["then"]
        assert result["valid"] and result["failed"] == then["failed"], given["why"]
        after = read.edited(before, then["remove"], then["set"])
        assert result["state"] == after and kern_state.state_root(NETWORK, after).hex() == then["state_root"]
        assert sv.pin(keys.canonical_json(after)) == {"bytes": then["bytes"], "pin": then["pin"]}
        kern_state.check("state", after, NETWORK)
        if "name" in given:
            read.objects[given["name"]] = after
    # An account whose registry holds an emergency key and whose last key signs nothing is of no state of this version,
    # which retires one scheme: tests/test_rescue.py holds that rule.
    assert set(transition.RESCUE_RULES) | {transition.REGIME_RULE, "unpaid_fee"} == broken - {
        "fee_under_floor", "wrong_nonce", "wrong_chain", "key_missing", "key_carried_again", "key_of_another",
        "not_a_key", "key_known"} | {"rescue_key_recorded"}
    stopped = [given["block"]["transactions"][0]["kind"] for given in FILE["emergency_blocks"]
               if given.get("rule") == transition.REGIME_RULE]
    assert sorted(stopped) == sorted(transition.STOPPED)


def test_the_moments_of_the_blocks_of_each_regime():
    """The interval of an emergency and of its exit is a constant of its
    own (section 9.7)."""
    assert len(FILE["regime_cadences"]) == 6
    for given in FILE["regime_cadences"]:
        parent, header = {"timestamp": given["parent"]}, {"timestamp": given["timestamp"]}
        for engine in (transition, sch):
            assert engine.cadence_of(given["regime"], given["constants"], parent, header) == given.get("rule")


# ---------------------------------------------------------------------------
# The emergency keys of D, once each in the registry
# ---------------------------------------------------------------------------

def naming(number: int, named: int) -> dict:
    """A declaration of a validator that names the emergency key of the
    seed of another, signed by its own backup key."""
    unsigned = {**world.unsigned(number), "emergency_key": emergency_key(named)}
    signature = keys.BackupKey(backup_seed(number), NETWORK).sign(emergency.signed_declaration(unsigned),
                                                                  "kern.emergency", deterministic=True)
    return {**unsigned, "signature": keys.hash_signature_text(2, signature)}


def test_a_first_block_names_an_emergency_key_that_another_validator_names_too():
    """Nothing proves that a validator holds the emergency key it names: it
    is compared with the keys of its own address alone. A D holds the one
    that copies a key and the one it copies, a key that the registry holds
    for another address is named all the same, and the departure leads to
    a state of its form. A key that the address has had is refused."""
    state = after_p()
    twice = sorted([world.declared(0), naming(2, 0), world.declared(1)], key=lambda one: one["validator"])
    block = first_block(d=twice)
    assert emergency.first_block_rule(NETWORK, state, parent_header(), record(), block) is None
    after = transition.departed(state, block)
    for checked in (kern_state.check, sch.check):
        checked("state", after, NETWORK)
    assert after["keys"][validator(0)][-1] == after["keys"][validator(2)][-1]
    held = after_p()
    held["keys"][validator(3)].append({"from": 9, "public_key": emergency_key(1)})
    assert emergency.first_block_rule(NETWORK, held, parent_header(), record(), first_block()) is None
    own, (entry,) = after_p(), after_p()["keys"][validator(1)]
    own["keys"][validator(1)] = world.rotated_since(entry, 9, emergency_key(1))
    place = [one["validator"] for one in first_block()["declarations"]].index(validator(1))
    assert emergency.first_block_rule(NETWORK, own, parent_header(), record(), first_block()) == (
        "known_emergency_key", f"declarations.{place}")


# ---------------------------------------------------------------------------
# What `depart` judges, and what it does not
# ---------------------------------------------------------------------------

def test_a_final_first_block_leads_to_the_state_of_its_departure():
    before = after_p()
    final = final_of(first_block())
    result = transition.depart(NETWORK, before, parent_header(), final)
    assert result["valid"] and result["state"] == transition.departed(before, final["block"])
    # The thresholds of the instance and the root of the state are not looked at here: an answer says so, and no caller
    # takes it for the whole judgment.
    assert result["awaits"] == transition.AWAITED == ("quorum", "state_root")


def test_a_final_first_block_that_a_rule_refuses_leads_to_no_state():
    final = final_of(first_block())
    late = {**parent_header(), "timestamp": final["block"]["header"]["timestamp"]}
    assert transition.depart(NETWORK, after_p(), late, final) == {
        "valid": False, "rule": "not_on_p", "where": "header.parent_hash"}


def test_a_departure_beyond_the_bound_of_departures_is_inadmissible():
    """The history has room for 1,024 crises: the table of the passages
    refuses one more, before any signature is verified."""
    final = final_of(first_block())
    full = {**after_p(), "level": 9_999, "regimes": cr.cycles(1_024), "schemes": cr.schemes_of(cr.cycles(1))}
    assert len(full["regimes"]) == continuity.LIMITS["regimes"]
    assert transition.depart(NETWORK, full, parent_header(), final) == {"valid": False, "rule": "history_full"}
    gone = left(after_p())
    assert transition.depart(NETWORK, gone, parent_header(), final) == {"valid": False, "rule": "not_in_the_table"}
