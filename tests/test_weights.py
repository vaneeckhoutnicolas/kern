# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What moves the weight of a validator, and when: whole blocks on small worlds.

A weight is what the consensus counts for a validator (docs/api-stability.md,
section 9.12). These tests hold, on whole blocks, the rules that say when one
moves (sections 9.16 and 9.17). Each world is a first state of a few
validators and a few accounts, with round stakes and periods of a few levels,
so that every number a test compares is worked out by hand.

A world has no issuance and no fee: a block mints nothing, so that a balance,
a stake and the supply move by what is under test alone. Its keys and its
signatures are the fillers of the vectors (tests/schema_vectors.py): what is
judged here reads no signature. Every block is applied by kern.transition and
by the reference, tests/schema_reference.py, which must give the same state,
and every state is checked by kern.state.
"""

from __future__ import annotations

import random
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import schema_reference as sch
import schema_vectors as sv
from kern import emergency, keys, schemas, transition
from kern import state as kern_state
from test_transition import read  # noqa: F401  (the vectors, read once)

UNIT = 1_000_000_000                                    # what a validator of these worlds stakes
FILL = sv.Builder()                                     # the fillers of the vectors, on their network
NETWORK = FILL.network_id
PART = 600_000_000                                      # what an account delegates in most of them
HONEST = ("H1", "H2", "H3")
ACCOUNTS = ("pool", "acc", "dh", "r", "s")
CONSTANTS = {
    **sv.CONSTANTS_OF_THE_VECTORS, "epoch_blocks": 1, "backup_key_delay_blocks": 3, "report_window_blocks": 2,
    "protocol_proposal_blocks": 1, "protocol_exploration_blocks": 2, "protocol_cooldown_blocks": 1,
    "protocol_adoption_blocks": 2, "protocol_bond": 0,
}


def _tied(chosen: dict) -> dict:
    """The constants of a world. Those that a test does not name are those
    above, a declaration counts for the wait, and the period of the weights
    and the time a delegation is held are the least that a state can have:
    in a world that names nothing, boundaries come every four levels, and a
    delegation is held for six."""
    constants = {**CONSTANTS, **chosen}
    epoch, wait = constants["epoch_blocks"], constants["backup_key_delay_blocks"]
    period = chosen.get("weight_period_blocks", (epoch + wait + epoch - 1) // epoch * epoch)
    return {**constants, "declaration_blocks": wait, "weight_period_blocks": period,
            "delegation_unbonding_blocks": chosen.get("delegation_unbonding_blocks",
                                                      period + constants["report_window_blocks"])}


def _cancelled(state: dict) -> dict:
    """What a state becomes when an emergency starts from it, of what hybrid
    signatures asked for and that still waits: the rule of
    kern.transition.departure_cancels, written apart. No page states it."""
    new = sv.copy(state)
    new["pending_slashes"] = []
    last = sch.last_boundary(new["constants"], new["level"])
    for delegator in list(new["delegations"]):
        held = new["delegations"][delegator]
        held.pop("ends_at", None)
        young = [tranche for tranche in held["tranches"]
                 if sch.boundary_of(new["constants"], tranche["level"]) > last]
        for tranche in young:
            new["balances"][delegator] = new["balances"].get(delegator, 0) + tranche["amount"]
            held["amount"] -= tranche["amount"]
        held["tranches"] = [tranche for tranche in held["tranches"] if tranche not in young]
        if not held["tranches"]:
            del new["delegations"][delegator]
    past = [leaving for leaving in new["delegation_unbonding"] if leaving["release_at"] <= new["level"]]
    for leaving in past:
        new["balances"][leaving["delegator"]] = new["balances"].get(leaving["delegator"], 0) + leaving["amount"]
        new["delegation_unbonding"].remove(leaving)
    return new


class World:
    """A first state and the chain that grows on it, with names for its
    addresses. An event is a tuple: what it is, who sends it, and what its
    transaction names."""

    def __init__(self, stakes: dict | None = None, balances: dict | None = None, **constants: int) -> None:
        stakes = {**dict.fromkeys(HONEST, UNIT), "F": UNIT} if stakes is None else stakes
        balances = {"pool": 3 * UNIT, "acc": UNIT, "dh": UNIT} if balances is None else balances
        self.numbers = {name: 100 + n for n, name in enumerate(stakes)}
        self.numbers.update({name: 300 + n for n, name in enumerate(ACCOUNTS)})
        self.address = {name: FILL.account(number) for name, number in self.numbers.items()}
        self.name = {address: name for name, address in self.address.items()}
        self.reports, self.salt = 0, 0
        state = FILL.first_state(len(stakes))
        listed = [{"address": self.address[name], "stake": stake} for name, stake in stakes.items()]
        state.update({
            "validators": listed, "consensus_set": sv.copy(listed), "previous_consensus_set": sv.copy(listed),
            "draw_weights": sv.copy(listed),
            "balances": {self.address[name]: amount for name, amount in balances.items() if amount},
            "constants": _tied(constants),
            "parameters": {**state["parameters"], "i_min_ppm": 0, "i_max_ppm": 0},
        })
        # The accounts have their keys already, as if each had sent one transaction before the world starts.
        state["keys"].update({self.address[name]: [FILL.key_entry(0, self.numbers[name])] for name in ACCOUNTS})
        state["nonces"] = {self.address[name]: 1 for name in ACCOUNTS}
        self.state = FILL.expand(FILL.with_supply(state))
        kern_state.check("state", self.state, NETWORK)

    # -- blocks -----------------------------------------------------------

    def transaction(self, event: tuple, sent: dict) -> dict:
        kind, sender, *named = event
        fields: dict
        if kind == "delegate":
            fields = {"kind": "delegate_stake", "amount": named[1], "params": {"validator": self.address[named[0]]}}
        elif kind == "undelegate":
            fields = {"kind": "undelegate_stake"}
        elif kind == "transfer":
            fields = {"kind": "transfer", "recipient": self.address[named[0]], "amount": named[1]}
        elif kind == "report":                          # two votes of a validator, of a level: a new pair each time
            validator, level, *round_ = named
            self.reports += 1
            vote = {"kind": "endorse", "level": level, "round": round_[0] if round_ else self.reports,
                    "block_hash": "aa" * 48, "validator": self.address[validator], "signature": {"$sig": 801}}
            fields = {"kind": "slash_consensus_equivocation",
                      "params": {"msg_a": vote, "msg_b": {**vote, "block_hash": "bb" * 48}}}
        elif kind == "propose":
            self.salt += 1
            fields = {"kind": "governance_propose", "params": {
                "track": "protocol", "payload": {"params": {"treasury_share_ppm": 1}}, "salt": self.salt}}
        elif kind == "vote":
            fields = {"kind": "governance_vote", "params": {
                "track": "protocol", "proposal_id": self.proposal()["proposal_id"], "vote": named[0]}}
        else:
            assert kind == "report_double", kind
            fields = {"kind": "slash_equivocation", "params": {
                "proposal_id": self.proposal()["proposal_id"], "equivocator": self.address[named[0]]}}
        address = self.address[sender]
        sent[address] = sent.get(address, self.state["nonces"].get(address, 0)) + 1
        return FILL.expand({"sender": address, "nonce": sent[address] - 1, "fee": 0, "gas_limit": 10_000,
                            "chain_id": self.state["chain_id"], **fields, "signature": {"$sig": 7}})

    def block(self, *events: tuple, compared: bool = True) -> list:
        """The block of the next level, made of these events: for each one,
        whether its operation succeeded. A test that draws many blocks asks
        neither the reference nor the rules of a state of all of them
        (`compared`)."""
        sent: dict = {}
        transactions = [self.transaction(event, sent) for event in events]
        level = self.level + 1
        header = {"version": 1, "level": level, "payload_round": 0,
                  "timestamp": min(1_794_000_000 + level, sch.INT_MAX),
                  "parent_hash": "ab" * 48, "state_root": "00" * 48,
                  "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
                  "witness_root": schemas.witness_root(NETWORK, transactions).hex(), "draw_salt": "5a" * 16,
                  "proposer": self.state["validators"][0]["address"], "signature": FILL.expand({"$sig": 900})}
        block = {"header": header, "transactions": transactions}
        answer = transition.transition_verified_by(sv.FILLERS, NETWORK, self.state, block)
        assert answer["valid"], answer
        if compared:
            assert answer == sch.transition(NETWORK, self.state, block), "the reference leads to another state"
            kern_state.check("state", answer["state"], NETWORK)
        self.state = answer["state"]
        return [position not in answer["failed"] for position in range(len(events))]

    def depart(self) -> None:
        """What the start of an emergency cancels, done on the state."""
        given = sv.copy(self.state)
        answer = transition.departure_cancels(self.state)
        assert self.state == given and answer == _cancelled(given), "the same rule, written apart, says otherwise"
        self.state = answer
        kern_state.check("state", self.state, NETWORK)

    def until(self, level: int) -> None:
        """Empty blocks, up to the one of a level."""
        while self.level < level:
            self.block()

    # -- what the state says ------------------------------------------------

    @property
    def level(self) -> int:
        return self.state["level"]

    def proposal(self) -> dict:
        return self.state["governance"]["protocol"][-1]

    def stake(self, name: str) -> int:
        return next(entry["stake"] for entry in self.state["validators"] if entry["address"] == self.address[name])

    def weight(self, name: str) -> int:
        return next(entry["stake"] for entry in self.state["consensus_set"] if entry["address"] == self.address[name])

    def weights(self) -> dict:
        """The weight of each validator, under its name."""
        return {self.name[entry["address"]]: entry["stake"] for entry in self.state["consensus_set"]}

    def share(self, name: str) -> float:
        """The part of all the weights that one validator holds."""
        return self.weight(name) / sum(self.weights().values())

    def waiting(self, name: str) -> list:
        """The pending slashes of a validator, each as the level of its offence, its reporter and its level."""
        return [(slash["offence"], self.name[slash["reporter"]], slash["due"])
                for slash in self.state["pending_slashes"] if slash["validator"] == self.address[name]]

    def delegated(self, name: str) -> dict | None:
        """The delegation of an account that stands."""
        return self.state["delegations"].get(self.address[name])

    def counted(self) -> dict:
        """What a weight is, worked out from the tables: the stake of each
        validator, and the tranches of the delegations to it that were
        bonded a wait before the last boundary, or earlier."""
        constants = self.state["constants"]
        last = self.level - self.level % constants["weight_period_blocks"] - constants["backup_key_delay_blocks"]
        weights = {entry["address"]: entry["stake"] for entry in self.state["validators"]}
        for holding in self.state["delegations"].values():
            weights[holding["validator"]] += sum(tranche["amount"] for tranche in holding["tranches"]
                                                 if tranche["level"] <= last)
        return {self.name[address]: stake for address, stake in weights.items()}

    def balance(self, name: str) -> int:
        return self.state["balances"].get(self.address[name], 0)

    def said(self, event: tuple) -> str:
        """What the module says of one event on the tables the state holds: the
        rule that makes it fail, or what it did. Nothing of the world moves."""
        tx, state, constants = self.transaction(event, {}), self.state, self.state["constants"]
        before = {"level": self.level + 1, **{name: value for name, value in constants.items()}}
        if tx["kind"] in ("delegate_stake", "undelegate_stake"):
            before.update({name: state[name] for name in transition.DELEGATING_TABLES})
            engines = (transition.delegate, sch.delegate)
        else:
            before.update({name: state[name] for name in transition.SLASHED_TABLES if name != "protocol"},
                          protocol=state["governance"]["protocol"])
            engines = (transition.slash, sch.slash)
        (mine,), (theirs,) = (engine(before, [tx])["did"] for engine in engines)
        assert mine == theirs
        return mine


# ---------------------------------------------------------------------------
# How long an offence can be reported, and how long a delegation is held
# ---------------------------------------------------------------------------

def _least_hold(state: dict) -> int:
    """The shortest hold that the rules of a state let it have, the module and the reference together."""
    for held in range(1, 40):
        value, said = {**state, "constants": {**state["constants"], "delegation_unbonding_blocks": held}}, []
        for check, refused in ((kern_state.check, schemas.Refused), (sch.check, sch.Refused)):
            try:
                check("state", value, NETWORK)
                said.append(True)
            except refused as error:
                assert "delegation_unbonding_blocks" in str(error)
                said.append(False)
        assert said[0] is said[1], held
        if said[0]:
            return held
    raise AssertionError("no hold is long enough")


@pytest.mark.parametrize("wait, window, period", [(3, 2, 4), (3, 2, 5), (3, 1, 4), (1, 6, 2), (2, 9, 3)])
def test_a_delegation_is_held_for_a_period_and_a_window_of_reports(wait, window, period):
    """The shortest hold of a state is a period of the weights and a window
    of reports, for the module and for the reference; one level less is
    refused, in a state and in a genesis. A period is longer than a wait: the
    wait and the window together are always shorter than that hold."""
    world = World(backup_key_delay_blocks=wait, report_window_blocks=window, weight_period_blocks=period)
    least = _least_hold(world.state)
    assert least == period + window > wait + window
    for held, accepted in ((least, True), (least - 1, False)):
        value = {**world.state, "constants": {**world.state["constants"], "delegation_unbonding_blocks": held}}
        genesis = {"version": 1, "scheme": 1, "network_id": NETWORK.hex(), "timestamp": 1_794_000_000,
                   "state": {**value, "nonces": {}, "keys": {
                       holder: entries for holder, entries in value["keys"].items()
                       if holder in {entry["address"] for entry in value["validators"]}}}}
        for schema, given in (("state", value), ("genesis", genesis)):
            for check, refused in ((kern_state.check, schemas.Refused), (sch.check, sch.Refused)):
                if accepted:
                    check(schema, given, NETWORK)
                    continue
                with pytest.raises(refused, match="inconsistent.*delegation_unbonding_blocks"):
                    check(schema, given, NETWORK)


@pytest.mark.parametrize("wait, window, period", [(3, 2, 4), (3, 2, 5), (3, 1, 4), (1, 6, 2), (2, 9, 3)])
def test_what_the_weights_of_the_period_before_count_is_held_until_its_last_report(wait, window, period):
    """A delegation stops weighing at the boundary `ended`. The weights of
    the period before count it for a whole period more, in the states of the
    levels up to `ended` + `period` - 1, and the block after the last of them
    is of level `ended` + `period`. Two votes of that level are reported a
    window later at the latest: with the shortest hold there is, the
    delegation is there for the transactions of that block, and returns in
    that block, after them."""
    world = World(backup_key_delay_blocks=wait, report_window_blocks=window, weight_period_blocks=period)
    world.state = {**world.state, "constants": {**world.state["constants"],
                                                "delegation_unbonding_blocks": _least_hold(world.state)}}
    assert world.block(("delegate", "acc", "F", PART)) == [True]
    world.until(sch.boundary_of(world.state["constants"], 1))
    assert world.weight("F") == UNIT + PART and world.block(("undelegate", "acc")) == [True]
    ended = sch.boundary_of(world.state["constants"], world.level)
    world.until(ended + period - 1)
    before = {world.name[entry["address"]]: entry["stake"] for entry in world.state["previous_consensus_set"]}
    assert (before["F"], world.weight("F")) == (UNIT + PART, UNIT)
    world.until(ended + period + window - 1)
    (leaving,) = world.state["delegation_unbonding"]
    assert (leaving["amount"], leaving["unbonding_from"], world.balance("acc")) == (PART, ended, UNIT - PART)
    world.until(ended + period + window)
    assert (world.state["delegation_unbonding"], world.balance("acc")) == ([], UNIT)


def test_the_page_gives_the_days_after_which_a_delegator_has_its_funds_back():
    """With the constants of a network that holds value, at one level per
    second: the end is asked a wait before a boundary at best, and one level
    after that at worst."""
    held, least = {**chain_v1.CONSTANTS, **chain_v1.VALUED}, chain_v1.VALUED["weight_period_blocks"]
    assert held["delegation_unbonding_blocks"] == least + held["report_window_blocks"] == 1_310_400
    best = 2 * least - held["backup_key_delay_blocks"]
    waits = [sch.boundary_of(held, asked) + held["delegation_unbonding_blocks"] - asked for asked in (best, best + 1)]
    assert (waits[0], waits[1] + 1) == ((29 * 24 + 4) * 3_600, (43 * 24 + 8) * 3_600)
    page = (Path(__file__).resolve().parent.parent / "docs" / "api-stability.md").read_text(encoding="utf-8")
    assert "has its funds back from 29 days and 4 hours to 43 days and 8 hours after the block that asks" in page


def test_a_double_vote_on_a_proposal_is_reported_inside_the_window_of_the_reports():
    """The first vote lasts six levels, and the window is of two. A double
    vote of level 3 can be reported at level 5 and not at level 6, though its
    proposal is in the state for a long time still; and a second double vote,
    in the other phase, is not hidden by the first one, which nobody
    reported."""
    world = World(protocol_exploration_blocks=6)
    assert world.block(("propose", "H1")) == [True]
    world.until(2)
    assert world.block(("vote", "H1", "yes"), ("vote", "H2", "yes"), ("vote", "H3", "yes"), ("vote", "F", "yes"),
                       ("vote", "F", "no")) == [True] * 5
    double = world.proposal()["double_votes"][0]
    assert (double["level"], double["reported"]) == (3, False)
    for level, did in ((5, True), (6, False)):
        world.until(level - 1)
        assert (world.said(("report_double", "r", "F")) == "too_old") is not did, level
    world.until(9)                                      # the first vote has passed, and the second one is open
    assert world.proposal()["phase"] == "adoption"
    assert world.block(("vote", "F", "yes"), ("vote", "F", "no")) == [True, True]
    assert [entry["reported"] for entry in world.proposal()["double_votes"]] == [False, False]
    assert world.block(("report_double", "r", "F")) == [True]
    assert [entry["reported"] for entry in world.proposal()["double_votes"]] == [False, True]
    assert world.said(("report_double", "r", "F")) == "too_old"


# ---------------------------------------------------------------------------
# A report moves no weight before the wait
# ---------------------------------------------------------------------------

def _forged(names: tuple, each: int, level: int) -> list:
    """Reports of votes of these validators: a verifier of the vectors takes any vote as signed."""
    return [("report", "r", name, level) for _ in range(each) for name in names]


def test_forged_reports_move_no_weight_before_the_wait():
    """Four validators of one stake. Eight reports of each of three of them,
    in one block, are recorded and wait: the fourth holds a quarter of the
    weights for as long. When they bite, together, it holds 85 parts in 100."""
    world = World()
    assert world.block(*_forged(HONEST, 8, 1)) == [True] * 24
    assert world.waiting("H1") == [(1, "r", 4)] * 8 and len(world.state["pending_slashes"]) == 24
    for level in (1, 2, 3):
        world.until(level)
        assert world.weights() == dict.fromkeys((*HONEST, "F"), UNIT) and world.share("F") == 0.25, level
    world.until(4)
    left = UNIT
    for _ in range(8):
        left -= left * 30 // 100
    assert world.weights() == {**dict.fromkeys(HONEST, left), "F": UNIT} and round(world.share("F"), 4) == 0.8526
    assert world.state["pending_slashes"] == []


def test_ninety_reports_at_one_level_wait_and_none_is_refused():
    """Nine validators, reported ten times each for one level, in two blocks:
    the bound is that of one validator, so all of them wait, and no weight
    moves before the first of them bite."""
    honest = tuple(f"H{n}" for n in range(1, 10))
    world = World(stakes=dict.fromkeys((*honest, "F"), UNIT))
    assert world.block(*_forged(honest, 5, 1)) == [True] * 45 == world.block(*_forged(honest, 5, 1))
    assert all(len(world.waiting(name)) == 10 for name in honest) and world.waiting("F") == []
    world.until(3)
    assert world.weights() == dict.fromkeys((*honest, "F"), UNIT) == world.counted()


@pytest.mark.parametrize("wait, reported, due", [(1, 1, 2), (1, 2, 4), (2, 1, 3), (2, 2, 6), (4, 1, 5), (4, 2, 10)])
def test_a_forged_report_bites_at_the_first_boundary_that_comes_a_wait_after_it(wait, reported, due):
    """Nothing before that level, and everything at it. A period is one level
    longer than the wait here: the block of level 1 is the last one whose
    reports are due at the first boundary."""
    world = World(backup_key_delay_blocks=wait)
    assert world.state["constants"]["weight_period_blocks"] == wait + 1
    world.until(reported - 1)
    assert world.block(*_forged(HONEST, 1, reported)) == [True] * 3
    while world.level < due:
        assert world.weights() == dict.fromkeys((*HONEST, "F"), UNIT), world.level
        world.block()
    assert world.weights() == {**dict.fromkeys(HONEST, 700_000_000), "F": UNIT}


def test_no_premium_before_the_slash_bites():
    """A report pays nothing: the balance of its author and the supply do not
    move until its slash bites. The author then receives a tenth of what the
    slash takes of the stake at that moment, and what is burned leaves the
    supply. The second of two authors is paid on what the first slash left."""
    world = World()
    supply = world.state["total_supply"]
    assert world.block(("report", "r", "F", 1), ("report", "s", "F", 1)) == [True, True]
    for level in (1, 2, 3):
        world.until(level)
        assert (world.balance("r"), world.balance("s"), world.stake("F")) == (0, 0, UNIT), level
        assert world.state["total_supply"] == supply
    world.until(4)
    assert (world.balance("r"), world.balance("s"), world.stake("F")) == (30_000_000, 21_000_000, 490_000_000)
    assert supply - world.state["total_supply"] == 270_000_000 + 189_000_000


# ---------------------------------------------------------------------------
# What answers for an offence is there when its slash bites
# ---------------------------------------------------------------------------

def test_a_delegation_that_asked_to_leave_answers_until_it_is_released():
    """A delegator asks for its end at level 4: its delegation weighs until
    level 8, and its `release_at` is 14, with the shortest hold that a state
    can have. The validator signs twice at that very level 8, and the report
    comes at the last level of its window: the slash bites at level 16. The
    delegation is held until then, two levels past its `release_at`. The
    slash takes 180,000,000, and 420,000,000 return in the same block."""
    world = World()
    assert world.block(("delegate", "acc", "F", PART)) == [True]
    world.until(3)
    assert world.block(("undelegate", "acc")) == [True] and world.weight("F") == UNIT + PART
    assert world.delegated("acc") == {"validator": world.address["F"], "amount": PART, "ends_at": 8,
                                      "tranches": [{"level": 1, "amount": PART}]}
    world.until(7)
    assert world.weight("F") == UNIT + PART
    world.until(8)
    assert world.weight("F") == UNIT and world.delegated("acc") is None
    (leaving,) = world.state["delegation_unbonding"]
    assert (leaving["unbonding_from"], leaving["release_at"]) == (8, 14)
    world.until(9)
    assert world.block(("report", "r", "F", 8)) == [True] and world.waiting("F") == [(8, "r", 16)]
    world.until(15)
    assert world.balance("acc") == UNIT - PART and world.state["delegation_unbonding"] == [leaving]
    world.until(16)
    assert world.balance("acc") == UNIT - PART + 420_000_000 and world.state["delegation_unbonding"] == []


def test_a_release_waits_for_the_slashes_that_reach_the_delegation_and_for_no_other():
    """Three delegations stop weighing at level 4, and their `release_at` is
    10. A slash for an offence of that level 4 waits until level 12: it holds
    the two delegations to its validator, and takes from each. A slash for
    an offence of level 5 waits too, and holds nothing: the delegation to
    that other validator returns at level 10."""
    world = World()
    assert world.block(("delegate", "acc", "F", PART), ("undelegate", "acc"), ("delegate", "dh", "F", 10),
                       ("undelegate", "dh"), ("delegate", "pool", "H1", 7), ("undelegate", "pool")) == [True] * 6
    world.until(5)
    assert world.block(("report", "r", "F", 4), ("report", "r", "H1", 5)) == [True, True]
    assert world.waiting("F") == [(4, "r", 12)] and world.waiting("H1") == [(5, "r", 12)]
    given = [world.balance(name) for name in ("acc", "dh", "pool")]
    world.until(9)
    assert [leaving["release_at"] for leaving in world.state["delegation_unbonding"]] == [10] * 3
    assert [world.balance(name) for name in ("acc", "dh", "pool")] == given
    world.until(10)
    assert world.balance("pool") == given[2] + 7
    world.until(11)
    assert [world.name[leaving["delegator"]] for leaving in world.state["delegation_unbonding"]] == [
        world.name[address] for address in sorted((world.address["acc"], world.address["dh"]))]
    world.until(12)
    assert [world.balance(name) for name in ("acc", "dh")] == [given[0] + 420_000_000, given[1] + 7]
    assert world.state["delegation_unbonding"] == [] == world.state["pending_slashes"]


def test_a_slash_for_an_offence_of_before_a_delegation_takes_nothing_from_it():
    """A window of six levels, longer than a period of four, and a wait of
    one. An offence of level 6 is reported at level 12, the last level of its
    window, and its slash bites at level 16. A delegation of level 6 and one
    of level 7 stop weighing at level 8, and their `release_at` is 18: both
    are there when the slash bites, it takes from the first alone, and both
    return at level 18. An offence of before the end of a delegation was
    asked never holds it past its `release_at`: its slash has bitten."""
    world = World(backup_key_delay_blocks=1, report_window_blocks=6, weight_period_blocks=4)
    assert world.state["constants"]["delegation_unbonding_blocks"] == 10
    world.until(5)
    assert world.block(("delegate", "dh", "F", 10)) == [True]
    assert world.block(("delegate", "acc", "F", 10), ("undelegate", "acc"), ("undelegate", "dh")) == [True] * 3
    world.until(11)
    assert world.block(("report", "r", "F", 6)) == [True] and world.waiting("F") == [(6, "r", 16)]
    assert [leaving["release_at"] for leaving in world.state["delegation_unbonding"]] == [18, 18]
    world.until(17)
    assert (world.balance("acc"), world.balance("dh")) == (UNIT - 10, UNIT - 10)
    assert {world.name[leaving["delegator"]]: leaving["amount"]
            for leaving in world.state["delegation_unbonding"]} == {"acc": 10, "dh": 7}
    world.until(18)
    assert (world.balance("acc"), world.balance("dh")) == (UNIT, UNIT - 3)


def test_the_slash_of_the_last_level_of_a_weight_finds_it_whatever_the_level_of_its_report():
    """An offence of level 4, the last one for which a delegation answers,
    reported at each level of its window. A state that would hold what has
    stopped weighing for the window alone is refused."""
    with pytest.raises(schemas.Refused, match="delegation_unbonding_blocks"):
        World(delegation_unbonding_blocks=2)
    for reported in (4, 5, 6):
        world = World()
        assert world.block(("delegate", "acc", "F", PART), ("undelegate", "acc")) == [True, True]
        world.until(reported - 1)
        assert world.block(("report", "r", "F", 4)) == [True]
        world.until(12)
        assert world.balance("acc") == UNIT - PART + 420_000_000, reported


def test_what_matures_bites_before_what_is_released():
    """A double vote on a proposal, at the level at which a delegation stops
    weighing, reported at the last level of its window: its slash bites at a
    boundary past the `release_at` of the delegation, and finds it."""
    world = World()
    assert world.block(("propose", "H1"), ("delegate", "acc", "F", PART), ("undelegate", "acc")) == [True] * 3
    world.until(3)
    assert world.proposal()["phase"] == "exploration"
    assert world.block(("vote", "F", "yes"), ("vote", "F", "no")) == [True, True]
    (leaving,) = world.state["delegation_unbonding"]
    assert world.proposal()["double_votes"][0]["level"] == 4 == leaving["unbonding_from"] == leaving["release_at"] - 6
    world.until(5)
    assert world.block(("report_double", "r", "F")) == [True] and world.waiting("F") == [(4, "r", 12)]
    world.until(11)
    assert (world.balance("acc"), world.stake("F")) == (UNIT - PART, UNIT)
    world.until(12)
    assert (world.balance("acc"), world.stake("F")) == (UNIT - PART + 420_000_000, 700_000_000)


def test_a_double_vote_of_the_first_phase_finds_the_delegation_that_backed_it():
    """A delegation backs its validator when it votes two ways in the first
    phase of a proposal, and its end is asked just before. Reported at the
    last level of its window, the double vote takes from it; a level later it
    is too old, though the proposal is in the state for long still."""
    world = World()
    assert world.block(("delegate", "acc", "F", PART)) == [True]
    world.until(3)
    assert world.block(("propose", "H1")) == [True]
    assert world.block(("undelegate", "acc")) == [True]
    world.until(6)
    assert world.weight("F") == UNIT + PART
    assert world.block(("vote", "F", "yes"), ("vote", "F", "no")) == [True, True]
    assert world.proposal()["double_votes"][0]["level"] == 7
    world.until(8)
    late = World.__new__(World)
    late.__dict__.update(world.__dict__)
    late.until(9)
    assert late.said(("report_double", "r", "F")) == "too_old"
    assert world.block(("report_double", "r", "F")) == [True] and world.waiting("F") == [(7, "r", 12)]
    world.until(12)
    (leaving,) = world.state["delegation_unbonding"]
    assert (leaving["amount"], leaving["release_at"]) == (420_000_000, 14)
    world.until(14)
    assert world.balance("acc") == UNIT - PART + 420_000_000


def test_every_tranche_that_backed_an_offence_is_found_whenever_its_end_was_asked():
    """One offence of level 4, and every way a delegator and a reporter can
    choose their levels: the end asked at each level from that of the
    delegation, or never, and the report at each level of its window. A slash
    that is recorded bites at its boundary, whatever happens in between, and the
    delegation is there each time: 180,000,000 of its 600,000,000 are taken.
    An end asked so early that the delegation stopped weighing before the
    offence does not answer for it, and that is the one case."""
    found = {}
    for asked in (*range(1, 9), None):
        for reported in (4, 5, 6):
            world = World(backup_key_delay_blocks=2)                     # boundaries at the multiples of 3
            due = {4: 6, 5: 9, 6: 9}[reported]
            assert world.block(("delegate", "acc", "F", PART), *([("undelegate", "acc")] if asked == 1 else [])) == \
                [True] * (2 if asked == 1 else 1)
            for level in range(2, 19):
                events = [("undelegate", "acc")] * (level == asked) + [("report", "r", "F", 4)] * (level == reported)
                assert world.block(*events) == [True] * len(events), (asked, reported, level)
                assert world.weights() == world.counted()
                assert (world.stake("F") < UNIT) is (level >= due)
            held = world.delegated("acc")
            assert (held is None) is (asked is not None)
            back = world.balance("acc") - (UNIT - PART) if held is None else held["amount"]
            found[(asked, reported)] = PART - back
    assert found == {(asked, reported): 0 if asked == 1 else 180_000_000 for asked, reported in found}


@pytest.mark.parametrize("withdrawn", [True, False])
def test_every_tranche_that_backed_an_offence_is_found_though_its_validator_declares_an_emergency(withdrawn):
    """The same offence of level 4, with a declaration of its validator
    included at each level from that of the offence on, and withdrawn two
    levels later or never. The queue reads no declaration: the report enters
    it, the slash bites at its boundary, and the delegation is there."""
    for declared in range(4, 9):
        for asked, reported in ((4, 6), (5, 5), (6, 6), (None, 4)):
            world, due = World(backup_key_delay_blocks=2), {4: 6, 5: 9, 6: 9}[reported]
            assert world.block(("delegate", "acc", "F", PART)) == [True]
            for level in range(2, 15):
                events = [("undelegate", "acc")] * (level == asked) + [("report", "r", "F", 4)] * (level == reported)
                assert world.block(*events) == [True] * len(events), (declared, asked, reported, level)
                assert (world.stake("F") < UNIT) is (level >= due)
                if level == declared:
                    _declares(world, "F", level)
                if withdrawn and level == declared + 2:
                    _withdraws(world, "F", level)
            held = world.delegated("acc")
            back = world.balance("acc") - (UNIT - PART) if held is None else held["amount"]
            assert PART - back == 180_000_000, (declared, asked, reported)


def _declares(world: "World", name: str, level: int) -> None:
    """What the block of a level leaves in the record when it includes a
    declaration of a validator. Its signature is a filler: no rule of a
    report reads the record."""
    holder = world.address[name]
    emergency.record_declaration(world.state["emergency"], {
        "kind": "declaration", "validator": holder, "crisis": 1, "sequence": 0,
        "anchor": {"level": 0, "round": 0, "block_hash": "aa" * 48},
        "emergency_key": keys.emergency_key_text(3, bytes(48)),
        "signature": keys.hash_signature_text(2, bytes(keys.HASH_SIGNATURE_BYTES[2]))}, level, bytes(48))


def _withdraws(world: "World", name: str, level: int) -> None:
    (entry,) = world.state["emergency"]["declarations"][world.address[name]]
    emergency.record_withdrawal(world.state["emergency"], {
        "kind": "withdrawal", "validator": world.address[name], "crisis": 1, "sequence": 0,
        "declaration": entry["declaration"], "new_backup_key": keys.backup_key_text(bytes([1]) * 48)}, level, bytes(48))


# ---------------------------------------------------------------------------
# The queue
# ---------------------------------------------------------------------------

def test_the_queue_of_one_validator_fills_and_another_stays_free():
    """A validator with as many pending slashes as there can be: one more
    report of it fails and keeps nothing of its votes, and a report of
    another validator is recorded. An offence that is reported twice takes
    one place. Once 63 of them have bitten, the first has places again, and
    nothing is left of it that a slash could take."""
    world = World()
    bound = kern_state.LIMITS["pending_slashes_per_validator"]
    assert bound == 64
    assert world.block(*_forged(("H1",), bound - 1, 1)) == [True] * 63
    assert world.block(*_forged(("H1",), 2, 1)) == [True, False] and len(world.waiting("H1")) == bound
    kept = sv.copy(world.state["consensus_slashes"])
    assert world.said(("report", "r", "H1", 2)) == "pending_full"
    assert world.block(("report", "r", "H1", 2), ("report", "s", "F", 3, 7), ("report", "r", "F", 3, 7)) == \
        [False, True, False]
    assert world.said(("report", "r", "F", 3, 7)) == "slashed_already"
    assert world.waiting("F") == [(3, "s", 8)] and len(world.waiting("H1")) == bound
    added = [vote for vote in world.state["consensus_slashes"] if vote not in kept]
    assert [(vote["validator"], vote["level"], vote["round"]) for vote in added] == [(world.address["F"], 3, 7)]
    world.until(4)                                      # the 63 of the first block have bitten
    assert len(world.waiting("H1")) == 1 and world.stake("H1") == 3
    assert world.said(("report", "r", "H1", 4)) == "nothing_to_take"


def _shares(amount: int, slashes: int) -> int:
    """What is left of one amount after several slashes that reach it."""
    for _ in range(slashes):
        amount -= amount * 30 // 100
    return amount


@pytest.mark.parametrize("own", [4, UNIT])
@pytest.mark.parametrize("filled", [True, False])
def test_the_weight_that_voted_at_an_offence_kept_out_by_a_full_list_pays_for_it(own, filled):
    """Periods of eight levels, a wait of six and a window of three. A
    validator signs 64 offences of level 16, before a large delegation of
    level 17, and reports them at level 19, when the delegation asks for its
    end: both are due at level 32. At that level it helps two blocks to be
    final, with two votes of each kind, and in the block that follows 64
    reports of its own come before the honest ones, which find no place. The
    delegation voted at level 32: it pays the price of two double votes of
    one round, 51 parts in 100, for each of the two full lists, and as much
    for these two alone when nothing fills the list. That is the same with a
    stake of 4, of which one slash takes the last unit that can be taken: a
    second delegation, of 40, is what the reports of its own take from."""
    world = World({**dict.fromkeys(HONEST, UNIT), "F": own}, backup_key_delay_blocks=6, report_window_blocks=3,
                  weight_period_blocks=8)
    world.until(16)
    assert world.block(("delegate", "pool", "F", 3 * UNIT), ("delegate", "dh", "F", 40)) == [True, True]
    world.until(18)
    filling = [("report", "r", "F", 16)] * 64 if filled else []
    assert world.block(*filling, ("undelegate", "pool")) == [True] * (len(filling) + 1)
    assert world.delegated("pool")["ends_at"] == 32 and world.weight("F") == own
    world.until(31)
    assert world.weight("F") == own + 3 * UNIT + 40
    world.until(32)
    for level in (33, 34, 35):                                              # the window of the offence
        filling = [("report", "r", "F", level)] * 64 if filled and level == 33 else []
        honest = [("report", "s", "F", 32, 900), ("report", "s", "F", 32, 901)]
        did = world.block(*filling, *honest)
        assert did[len(filling):] == [not filled and level == 33] * 2, level
    world.until(60)
    left = 3 * UNIT
    for _ in range(2 if filled else 1):
        left = _shares(left, 2)
    assert world.balance("pool") == left == (720_300_000 if filled else 1_470_000_000)
    assert world.state["delegation_unbonding"] == [] == world.state["pending_slashes"]


def test_who_arrives_after_a_report_does_not_pay_for_it():
    """A validator reports 64 offences of level 4 against itself in one
    block. A delegation of level 5 did not back them. When they are reported
    at level 6 they bite at level 12, and the snapshot of level 8 has counted
    it: the last two places take from it, 51 parts in 100. When they are
    reported at level 5, in the block that bonds it, they bite at level 8,
    before any snapshot counts it; and one made at level 6 pays for neither."""
    for reported, arrives, left in ((6, 5, _shares(PART, 2)), (6, 6, PART), (5, 5, PART), (5, 6, PART)):
        world = World()
        world.until(4)
        for level in (5, 6):
            did = world.block(*([("delegate", "acc", "F", PART)] if level == arrives else []),
                              *([("report", "r", "F", 4)] * 64 if level == reported else []))
            assert all(did)
        assert [slash.get("ended_from") for slash in world.state["pending_slashes"]] == \
            [None] * 62 + [reported - 2] * 2
        world.until(12)
        assert world.state["pending_slashes"] == [] and world.delegated("acc")["amount"] == left, (reported, arrives)


def test_who_left_answers_for_the_last_two_places_during_one_window_and_no_longer():
    """A delegation weighed and stopped at level 8. The validator fills its
    list with offences of after that: at level 10, a window later, the last
    two still take from it, 51 parts in 100, and hold it past its
    `release_at`, 14, until they bite. At level 11 they do not. A
    delegation that ended at the same level and had never weighed pays for
    none of them."""
    for reported, left, returns in ((9, _shares(PART, 2), 14), (10, _shares(PART, 2), 16), (11, PART, 14)):
        world = World()
        assert world.block(("delegate", "acc", "F", PART)) == [True]
        world.until(4)
        assert world.block(("undelegate", "acc"), ("delegate", "dh", "F", PART), ("undelegate", "dh")) == [True] * 3
        world.until(8)
        assert [leaving["release_at"] for leaving in world.state["delegation_unbonding"]] == [14, 14]
        world.until(reported - 1)
        assert all(world.block(*[("report", "r", "F", reported)] * 64))
        world.until(returns - 1)
        assert world.balance("acc") == UNIT - PART
        world.until(returns)
        assert world.balance("acc") == UNIT - PART + left and world.balance("dh") == UNIT, reported


def test_a_report_that_would_take_nothing_fails_and_takes_no_place():
    """A stake of 3 and no delegation: 30 parts in 100 are nothing. The
    report fails, no slash waits and the votes are not kept. A tranche of 4
    that backs the offence gives 1, and the report is recorded."""
    world = World(stakes={**dict.fromkeys(HONEST, UNIT), "F": 3})
    world.until(1)
    assert world.said(("report", "r", "F", 2)) == "nothing_to_take"
    assert world.block(("report", "r", "F", 2), ("delegate", "acc", "F", 4)) == [False, True]
    assert (world.state["pending_slashes"], world.state["consensus_slashes"]) == ([], [])
    assert world.said(("report", "r", "F", 1)) == "nothing_to_take"         # the tranche is of level 2
    assert world.block(("report", "r", "F", 2)) == [True] and world.waiting("F") == [(2, "r", 8)]
    world.until(8)
    assert (world.stake("F"), world.delegated("acc")["amount"], world.balance("r")) == (3, 3, 0)


def test_a_report_whose_slash_would_be_due_above_the_last_level_fails():
    """No state holds a level above 2^63 - 1. A report made a wait before the
    last boundary there is is recorded, and its slash is due there. In the
    next block the slash would be due a period later, which is too high: the
    report fails, as the end of a delegation does there, and nothing of it is
    kept. The rule is looked at before the places of the validator and what
    there is to take."""
    top, world = sch.INT_MAX - sch.INT_MAX % 4, World()
    world.state = {**world.state, "level": top - 4}
    kern_state.check("state", world.state, NETWORK)
    assert world.said(("report", "r", "F", top - 3)) == "reported"
    assert world.block(("report", "r", "F", top - 3)) == [True] and world.waiting("F") == [(top - 3, "r", top)]
    assert world.said(("report", "r", "F", top - 2)) == "due_out_of_range"
    assert world.said(("report", "r", "F", top - 2)) != world.said(("report", "r", "F", top - 5)) == "too_old"
    kept = sv.copy(world.state["consensus_slashes"])
    assert world.block(("report", "r", "F", top - 2)) == [False]
    assert world.waiting("F") == [(top - 3, "r", top)] and world.state["consensus_slashes"] == kept


def test_two_slashes_due_at_one_level_bite_in_the_order_of_the_queue():
    """Two reports in one block, by two authors and for offences of two
    levels: a tranche of level 1 answers for both, one of level 3 for the
    second alone. In either order the tables are left the same, and each
    author receives the tenth of what its own slash took: the first one
    more than the second."""
    for order in ((("r", 4), ("s", 2)), (("s", 2), ("r", 4))):
        world = World()
        assert world.block(("delegate", "acc", "F", PART)) == [True]
        world.until(2)
        assert world.block(("delegate", "acc", "F", 200_000_000)) == [True]
        assert world.block(*(("report", author, "F", level) for author, level in order)) == [True, True]
        assert world.waiting("F") == [(level, author, 8) for author, level in order]
        world.until(8)
        first, second = (author for author, _ in order)
        assert (world.balance(first), world.balance(second)) == (30_000_000, 21_000_000)
        assert [tranche["amount"] for tranche in world.delegated("acc")["tranches"]] == [294_000_000, 140_000_000]
        assert world.stake("F") == 490_000_000 and world.weight("F") == 490_000_000 + 434_000_000


# ---------------------------------------------------------------------------
# What a weight is
# ---------------------------------------------------------------------------

def _listed(world: World, name: str) -> dict:
    """A list of weights of the state, under the names of the validators."""
    return {world.name[entry["address"]]: entry["stake"] for entry in world.state[name]}


def test_no_weight_moves_between_two_boundaries_and_the_period_before_is_kept():
    """An epoch of two levels, a wait of three and a period of six. What the
    blocks of the levels 1 to 3 ask, a delegation, an end and a report, is
    done at level 6, though the wait of the first is over at level 4: until
    there no weight moves, and the draws of the epochs that open on the way
    read the same weights. What the block of level 4 asks is done at level 12.
    The weights of the period before are what each validator weighed at its
    last level, for six levels, whatever the block of the boundary does."""
    world = World(epoch_blocks=2)
    assert world.state["constants"]["weight_period_blocks"] == 6
    assert world.block(("delegate", "pool", "F", 3 * UNIT), ("delegate", "dh", "H1", 5), ("undelegate", "dh")) == \
        [True] * 3
    world.until(2)
    assert world.block(("report", "r", "F", 1)) == [True]
    assert world.block(("report", "r", "H2", 4), ("undelegate", "pool")) == [True] * 2
    alike = dict.fromkeys((*HONEST, "F"), UNIT)
    for level in (4, 5):
        world.until(level)
        assert world.weights() == _listed(world, "previous_consensus_set") == _listed(world, "draw_weights") == alike
    world.until(6)
    first = {**alike, "F": 700_000_000 + 3 * UNIT * 7 // 10}
    assert world.weights() == first == world.counted() and _listed(world, "previous_consensus_set") == alike
    assert _listed(world, "draw_weights") == {**alike, "H1": UNIT + 5, "F": 4 * UNIT}     # before the block
    for level in range(7, 12):
        world.until(level)
        assert world.weights() == first and _listed(world, "previous_consensus_set") == alike, level
        assert (_listed(world, "draw_weights") == first) is (level >= 8), level
    world.until(12)
    assert world.weights() == {**alike, "H2": 700_000_000, "F": 700_000_000}
    assert _listed(world, "previous_consensus_set") == first == _listed(world, "draw_weights")


@pytest.mark.parametrize("what", ["slash", "end"])
def test_what_matures_in_the_block_of_a_snapshot_is_what_the_snapshot_before_it_counted(what):
    """A period of eight levels and a wait of two. The block of level 16 takes
    a snapshot, and something matures in it. What it takes from the weight is
    what the snapshot of level 8 counted, and the vote that the block counts
    reads the weight that this leaves: three validators of 1,000,000,000 say
    yes, and the fourth says no. The vote passes when that no weighs
    750,000,000 at most. It weighs 800,000,000 before the block, and more
    than that by the snapshot of level 16, which comes after the vote and
    counts the tranche of level 13."""
    world = World(stakes={**dict.fromkeys(HONEST, UNIT), "F": 400_000_000}, epoch_blocks=4, backup_key_delay_blocks=2,
                  protocol_exploration_blocks=3)
    assert world.state["constants"]["weight_period_blocks"] == 8
    assert world.block(("delegate", "acc", "F", 400_000_000)) == [True]     # weighs from the snapshot of level 8
    world.until(11)
    assert world.block(("propose", "H1")) == [True]
    assert world.block(("delegate", "acc", "F", 600_000_000)) == [True] and world.weight("F") == 800_000_000
    assert world.proposal()["phase"] == "exploration"
    votes = [("vote", name, "yes" if name in HONEST else "no") for name in (*HONEST, "F")]
    assert world.block(*votes, ("report", "r", "F", 13) if what == "slash" else ("undelegate", "acc")) == [True] * 5
    world.until(15)
    ballots, before = world.proposal()["exploration_votes"], world.state["consensus_set"]
    passes = lambda weight: transition.tally(                                              # noqa: E731
        [{**entry, "stake": weight} if entry["address"] == world.address["F"] else entry for entry in before],
        ballots, "protocol")["passes"]
    assert world.weight("F") == 800_000_000 and world.proposal()["phase"] == "exploration" and not passes(800_000_000)
    world.until(16)
    # The slash takes 30 parts in 100 of the stake and of the two tranches; the end takes the whole delegation.
    left, after = (560_000_000, 980_000_000) if what == "slash" else (400_000_000, 400_000_000)
    assert world.weight("F") == after == world.counted()["F"]
    assert world.proposal()["phase"] == "cooldown" and passes(left) and (what == "end" or not passes(after))
    drawn = next(entry["stake"] for entry in world.state["draw_weights"] if entry["address"] == world.address["F"])
    assert drawn == 1_400_000_000                                          # what the snapshot counts before the block


def test_a_state_whose_weight_counts_a_tranche_younger_than_the_wait_is_refused():
    """A weight is the stake and what the last snapshot counted, and no other
    number: a state that counts a tranche before its wait is over is refused,
    and so is one that leaves out a tranche that was counted, or that is one
    unit away. The module and the reference say the same."""
    world = World()
    assert world.block(("delegate", "acc", "F", PART)) == [True]
    world.until(3)
    refused = {3: (UNIT + PART, UNIT + 1, UNIT - 1), 4: (UNIT, UNIT + PART - 1, UNIT + PART + 1)}
    for level, right in ((3, UNIT), (4, UNIT + PART)):
        world.until(level)
        assert world.weight("F") == right
        place = [entry["address"] for entry in world.state["consensus_set"]].index(world.address["F"])
        for weight in refused[level]:
            value = sv.copy(world.state)
            value["consensus_set"][place]["stake"] = weight
            for check, error in ((kern_state.check, schemas.Refused), (sch.check, sch.Refused)):
                with pytest.raises(error, match=rf"inconsistent.*consensus_set\.{place}\.stake"):
                    check("state", value, NETWORK)


def test_a_delegation_whose_end_is_asked_takes_nothing_more():
    """Until it stops weighing, a delegation whose end is asked takes no
    other amount and ends once. After that, its delegator can delegate
    again, to another validator too, while the first one is still held."""
    world = World()
    assert world.block(("delegate", "acc", "F", PART)) == [True]
    assert world.block(("undelegate", "acc"), ("delegate", "acc", "F", 1), ("undelegate", "acc")) == \
        [True, False, False]
    for level in (3, 7):
        world.until(level)
        assert world.said(("delegate", "acc", "F", 1)) == "delegation_ending"
        assert world.said(("undelegate", "acc")) == "ending_already"
        assert world.said(("delegate", "acc", "H1", 1)) == "other_validator"
        assert world.delegated("acc")["ends_at"] == 8
    world.until(8)
    assert world.block(("delegate", "acc", "H1", 7)) == [True]
    assert world.delegated("acc") == {"validator": world.address["H1"], "amount": 7,
                                      "tranches": [{"level": 9, "amount": 7}]}
    assert [leaving["release_at"] for leaving in world.state["delegation_unbonding"]] == [14]


# ---------------------------------------------------------------------------
# A slash that does not wait
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("level", [5, 8])
def test_a_proof_of_hash_keys_bites_at_once(level):
    """A slash whose proof no forger of hybrid signatures can make does not
    wait (kern.transition.slash_now): it takes, in the block that holds the
    proof, what a slash for an offence of that level takes, and burns all of
    it. The weight comes down in that block to the stake and what the last
    snapshot counted: the one of level 4, in a block of level 5 and in one of
    level 8, a boundary, which takes the next one later. It leaves the queue
    as it is, and pays nobody."""
    world = World(backup_key_delay_blocks=2, weight_period_blocks=4)
    assert world.block(("delegate", "acc", "F", PART), ("delegate", "dh", "F", 100_000_000), ("undelegate", "dh")) == \
        [True] * 3
    world.until(3)
    assert world.block(("delegate", "acc", "F", 200_000_000), ("report", "r", "F", 4)) == [True, True]
    world.until(level - 1)
    working = sv.copy(world.state)
    working["level"] = level                                                # as the block of that level holds it
    given = sv.copy(working)
    burned = transition.slash_now(working, world.address["F"], level)
    # The stake, the two tranches of the delegation that stands, and the one that stopped weighing at level 4 does
    # not answer for an offence of a later level.
    assert burned == 300_000_000 + 180_000_000 + 60_000_000
    assert given["total_supply"] - working["total_supply"] == burned
    assert (working["balances"], working["pending_slashes"]) == (given["balances"], given["pending_slashes"])
    left = World.__new__(World)
    left.__dict__.update(world.__dict__, state=working)
    assert (left.stake("F"), left.delegated("acc")["amount"]) == (700_000_000, 560_000_000)
    assert left.weight("F") == 700_000_000 + 420_000_000
    assert working["delegation_unbonding"] == given["delegation_unbonding"]
    # What it takes is what the reference takes, and the weight is the one it reads for that block.
    tables = sv.copy(given)
    slash = {"validator": world.address["F"], "offence": level}
    assert sum(sch._slashed(tables, world.state["constants"], slash)) == burned
    sch._recounted(tables, level, given["constants"], world.address["F"])
    tables["total_supply"] -= burned
    assert tables == working
    if level == 5:                                                          # no snapshot is due there
        kern_state.check("state", working, NETWORK)


# ---------------------------------------------------------------------------
# What the start of an emergency cancels
# ---------------------------------------------------------------------------

def test_the_departure_returns_what_the_last_snapshot_did_not_count():
    """A period of four levels and a wait of two. A delegation of level 1 has
    waited at level 3, and no snapshot has counted it: it returns, no weight
    moves, and the snapshots that follow count the same weights. Without
    that, the snapshot of level 4 would count it."""
    for departs in (True, False):
        world = World(epoch_blocks=2, backup_key_delay_blocks=2)
        assert world.state["constants"]["weight_period_blocks"] == 4
        assert world.block(("delegate", "pool", "F", UNIT), ("delegate", "acc", "H1", 5)) == [True, True]
        world.until(3)
        weights = world.weights()
        assert weights == dict.fromkeys((*HONEST, "F"), UNIT)
        if departs:
            world.depart()
            assert (world.balance("pool"), world.balance("acc")) == (3 * UNIT, UNIT) and world.weights() == weights
            assert world.state["delegations"] == {}
        world.until(6)
        assert (world.weights() == weights) is departs and world.weights() == world.counted()


def test_the_departure_keeps_the_tranches_that_a_snapshot_counted():
    """A delegation of two tranches, one of which the last snapshot counted:
    the other one returns, and the amount of the delegation follows."""
    world = World()
    assert world.block(("delegate", "acc", "F", PART)) == [True]
    world.until(3)
    assert world.block(("delegate", "acc", "F", 7)) == [True] and world.weight("F") == UNIT + PART
    world.depart()
    assert world.delegated("acc") == {"validator": world.address["F"], "amount": PART,
                                      "tranches": [{"level": 1, "amount": PART}]}
    assert world.balance("acc") == UNIT - PART and world.weight("F") == UNIT + PART


def test_the_amnesty_reads_after_the_slash_was_due():
    """An offence that was reported and has not bitten: its slash never does.
    Read after the level at which it was due, the stake is whole and the
    author of the report has received nothing."""
    world = World()
    assert world.block(("report", "r", "F", 1), *_forged(HONEST, 2, 1)) == [True] * 7
    world.until(2)
    supply = world.state["total_supply"]
    world.depart()
    assert world.state["pending_slashes"] == []
    world.until(5)
    assert (world.stake("F"), world.balance("r"), world.state["total_supply"]) == (UNIT, 0, supply)
    assert world.weights() == dict.fromkeys((*HONEST, "F"), UNIT)


def test_a_withdrawal_that_still_weighs_is_cancelled_and_one_that_waits_its_release_is_not():
    """Two delegators asked for their end. The delegation of the first still
    weighs: it stands, its end is gone, and its delegator can ask again. That
    of the second has stopped weighing: it is released at its level."""
    world = World()
    assert world.block(("delegate", "acc", "F", PART), ("delegate", "dh", "F", 11), ("undelegate", "dh")) == [True] * 3
    world.until(4)
    assert world.block(("undelegate", "acc")) == [True]
    (leaving,) = world.state["delegation_unbonding"]
    assert world.delegated("acc")["ends_at"] == 8 and leaving["release_at"] == 10
    world.depart()
    assert "ends_at" not in world.delegated("acc") and world.state["delegation_unbonding"] == [leaving]
    assert world.weight("F") == UNIT + PART and world.balance("dh") == UNIT - 11
    world.until(12)
    assert world.weight("F") == UNIT + PART and world.balance("dh") == UNIT
    assert world.block(("undelegate", "acc")) == [True] and world.delegated("acc")["ends_at"] == 16


def test_the_departure_returns_what_a_slash_that_falls_was_holding():
    """A delegation whose `release_at` is 10 is held until level 12 by a slash
    that waits. At level 9 it stays held whatever happens to the slash; from
    level 10 on, the slash falls and nothing holds it: it returns whole, at
    the level of the departure."""
    for level in (9, 10, 11):
        world = World()
        assert world.block(("delegate", "acc", "F", PART), ("undelegate", "acc")) == [True, True]
        world.until(5)
        assert world.block(("report", "r", "F", 4)) == [True] and world.waiting("F") == [(4, "r", 12)]
        world.until(level)
        assert world.balance("acc") == UNIT - PART
        world.depart()
        assert world.balance("acc") == (UNIT if level >= 10 else UNIT - PART)
        assert len(world.state["delegation_unbonding"]) == (level < 10)
        world.until(12)
        assert (world.balance("acc"), world.stake("F")) == (UNIT, UNIT)


def test_the_departure_from_each_state_of_the_vectors(read):  # noqa: F811
    """Every state the vectors hold, and every one their blocks lead to: what
    the module makes of it is what the rule written apart makes of it, a
    state that keeps every rule, with the same weights, and in which nothing
    is left to cancel."""
    states = {name: value for name, value in read["objects"].items() if isinstance(value, dict) and "keys" in value
              and "consensus_set" in value}
    changed = Counter()
    for name, before in states.items():
        given = sv.copy(before)
        after = transition.departure_cancels(before)
        assert before == given and after == _cancelled(before), name
        kern_state.check("state", after, NETWORK)
        moved = {table for table in before if after[table] != before[table]}
        assert set(after) == set(before), name
        assert moved <= {"balances", "delegations", "delegation_unbonding", "pending_slashes"}, name
        assert sch.held(after) == before["total_supply"] and transition.departure_cancels(after) == after, name
        changed.update(moved)
    assert len(states) >= 45 and min(changed[name] for name in ("balances", "delegations", "pending_slashes")) >= 5, (
        len(states), changed)


# ---------------------------------------------------------------------------
# Sequences drawn at random
# ---------------------------------------------------------------------------

SEQUENCES = 1500
JUDGED = 250


def _drawn_events(draw: random.Random, world: World) -> list:
    """What the accounts of a world try in one block: delegations, ends and
    reports, half of these for the last level at which a delegation that is
    unbonding answered; and, for most of those that left a window ago, the
    last report that finds that level. Some of them fail, and stay in the
    block."""
    events: list = []
    level, constants = world.level + 1, world.state["constants"]
    names = list(world.weights())
    for _ in range(draw.choice((0, 1, 1, 2, 3))):
        turn, who = draw.random(), draw.choice(("pool", "acc", "dh"))
        if turn < 0.45:
            held = world.delegated(who)
            to = world.name[held["validator"]] if held and draw.random() < 0.9 else draw.choice(names)
            events.append(("delegate", who, to, draw.choice((1, 7, 100_000_003, 333_333_333, UNIT))))
        elif turn < 0.65:
            events.append(("undelegate", who))
        else:
            validator, offence = draw.choice(names), max(0, level - draw.randint(0, constants["report_window_blocks"]))
            left = [leaving for leaving in world.state["delegation_unbonding"]
                    if leaving["unbonding_from"] >= level - constants["report_window_blocks"]]
            if left and draw.random() < 0.5:
                leaving = draw.choice(left)
                validator, offence = world.name[leaving["validator"]], leaving["unbonding_from"]
            events.append(("report", draw.choice(("r", "s")), validator, offence))
    for leaving in world.state["delegation_unbonding"]:
        if leaving["unbonding_from"] == level - constants["report_window_blocks"] and draw.random() < 0.9:
            events.append(("report", "r", world.name[leaving["validator"]], leaving["unbonding_from"]))
    return events


def test_every_weight_is_what_the_last_snapshot_counted_after_each_block_of_drawn_sequences():
    """1,500 sequences of blocks drawn with a fixed seed, with delegations,
    ends and reports, on waits of 2 and 3 levels, epochs of 1, 2 and 3,
    windows of 1, 2 and 5, the two shortest periods and the shortest hold.
    After each block, the weight of every validator is its stake and what the
    last snapshot counted, to the unit, and what is held past its
    `release_at` is held less than a wait. Then an emergency starts: no
    weight moves when it does, nothing stays held past its `release_at`, and
    the two snapshots that follow count the same weights. Each block of the first 250 is done
    by the reference too, and each state they lead to is judged by every
    rule of a state, in the module and in the reference."""
    draw = random.Random(20261230)
    starts, seen = {}, Counter()
    for sequence in range(SEQUENCES):
        wait, epoch, window, more = (draw.choice(values) for values in ((2, 3), (1, 2, 3), (1, 2, 5, 5), (0, 1)))
        chosen = (wait, epoch, window, more)
        period = (wait + 2 * epoch - 1) // epoch * epoch + more * epoch
        if chosen not in starts:
            starts[chosen] = World(backup_key_delay_blocks=wait, epoch_blocks=epoch, report_window_blocks=window,
                                   weight_period_blocks=period)
        world = World.__new__(World)
        world.__dict__.update(starts[chosen].__dict__)                      # a block leaves the state it was given
        for _ in range(draw.randint(4, 3 * period + 6)):
            before = world.state
            events = _drawn_events(draw, world)
            did = world.block(*events, compared=sequence < JUDGED)
            if sequence < JUDGED:
                sch.check("state", world.state, NETWORK)
            assert world.weights() == world.counted(), (sequence, world.level)
            level = world.level
            late = [leaving for leaving in world.state["delegation_unbonding"] if leaving["release_at"] <= level]
            assert all(level - leaving["release_at"] < wait for leaving in late), (sequence, level)
            bites = [slash for slash in before["pending_slashes"] if slash["due"] == level]
            ends = [held for held in before["delegations"].values() if held.get("ends_at") == level]
            seen.update(blocks=1, judged=sequence < JUDGED, bites=len(bites), ends=len(ends), several=len(bites) > 1,
                        both=bool(bites and ends),
                        boundaries=level % period == 0, epochs=level % epoch == 0 < level % period,
                        late=len(late), **{"late judged": len(late) if sequence < JUDGED else 0},
                        released=len([leaving for leaving in before["delegation_unbonding"]
                                      if leaving["release_at"] <= level]) - len(late))
            seen.update(f"{event[0]} {'done' if done else 'failed'}" for event, done in zip(events, did))
        weights, supply = world.weights(), world.state["total_supply"]
        seen["returned"] += len(world.state["delegations"])
        seen["freed"] += any(leaving["release_at"] <= world.level for leaving in world.state["delegation_unbonding"])
        world.depart()
        assert all(leaving["release_at"] > world.level for leaving in world.state["delegation_unbonding"]), sequence
        seen["returned"] -= len(world.state["delegations"])
        for _ in range(2 * period):
            assert world.weights() == weights == world.counted(), (sequence, world.level)
            world.block(compared=sequence < JUDGED)
        assert world.weights() == weights and world.state["total_supply"] == supply, sequence
    assert len(starts) == 36 and seen["blocks"] >= 12_000 and seen["judged"] >= 2_000, seen
    met = ("bites", "ends", "several", "both", "boundaries", "epochs", "released", "returned")
    assert min(seen[name] for name in met) >= 200 and seen["late"] >= 60 and seen["late judged"] >= 10, seen
    assert seen["freed"] >= 15, seen
    assert all(seen[f"{kind} {outcome}"] >= 200 for kind in ("delegate", "undelegate")
               for outcome in ("done", "failed")) and seen["report done"] >= 5_000, seen


def test_a_short_list_that_fills_and_empties_in_drawn_sequences(monkeypatch):
    """120 sequences of blocks drawn with a fixed seed, with a list of four
    places for each validator, the last two of which are what they are in
    one of 64: it fills, refuses, empties at a boundary and fills again. Each
    block is done by the module and by the reference, which give the same
    state, one that keeps every rule; every weight stays what the last
    snapshot counted; and an emergency that starts there leaves nothing
    held past its `release_at`."""
    for limits in (kern_state.LIMITS, sch.LIMITS):
        monkeypatch.setitem(limits, "pending_slashes_per_validator", 4)
    draw, seen = random.Random(20261233), Counter()
    for _ in range(120):
        wait, window, more = draw.choice((1, 2, 3)), draw.choice((1, 2, 4)), draw.choice((0, 1))
        world = World({**dict.fromkeys(HONEST, UNIT), "F": draw.choice((4, UNIT))}, backup_key_delay_blocks=wait,
                      report_window_blocks=window, weight_period_blocks=wait + 1 + more)
        for _ in range(draw.randint(8, 24)):
            before, level = world.state, world.level + 1
            events = _drawn_events(draw, world)
            events += [("report", "r", "F", max(0, level - draw.randint(0, window)))] * draw.choice((0, 0, 1, 3, 4, 6))
            did = world.block(*events)
            sch.check("state", world.state, NETWORK)
            assert world.weights() == world.counted()
            seen["refused"] += sum(event[0] == "report" and not done for event, done in zip(events, did))
            seen["wide"] += sum(slash["due"] == level and "ended_from" in slash for slash in before["pending_slashes"])
            seen["wide with others"] += any("ended_from" in slash for slash in before["pending_slashes"]) and bool(
                before["delegation_unbonding"])
            seen["held"] += any(leaving["release_at"] <= level for leaving in world.state["delegation_unbonding"])
        world.depart()
    assert seen["refused"] >= 600 and seen["wide"] >= 300 and seen["wide with others"] >= 60, seen
    assert seen["held"] >= 10, seen


# ---------------------------------------------------------------------------
# How many delegations a block reads
# ---------------------------------------------------------------------------

class _Read(dict):
    """A delegation that counts how often it is read: `validator` by whoever looks for the delegations to a validator
    among all of them, and `tranches` by whoever goes through those it has found."""

    asked: Counter = Counter()

    def __getitem__(self, name):
        type(self).asked[name] += 1
        return dict.__getitem__(self, name)


def _reads(do) -> tuple:
    """What a call gives, and how many times it reads the validator and the tranches of a delegation."""
    _Read.asked = Counter()
    done = do()
    return done, (_Read.asked["validator"], _Read.asked["tranches"])


def _crowded(delegations: int, slashes: int, ends: int, one: bool = False) -> tuple[dict, list]:
    """A state in which many delegations stand, `slashes` slashes and `ends` ends mature at the next level, and as
    many are asked for by its block. All the slashes are of one validator (`one`), or they are shared out."""
    world = World(weight_period_blocks=10, delegation_unbonding_blocks=50)
    state, names = world.state, (*HONEST, "F")
    holder = lambda n: f"d{n:06d}"                                                         # noqa: E731
    named = lambda n: world.address["F" if one else names[n % 4]]                          # noqa: E731
    for n in range(delegations):
        state["delegations"][holder(n)] = _Read(
            validator=world.address[names[n % 4]], amount=1_000, tranches=[{"level": 0, "amount": 1_000}],
            **({"ends_at": 10} if n < ends else {}))
    state["level"] = 9
    for entry in state["consensus_set"]:                                    # no snapshot has counted them
        assert entry["stake"] == UNIT
    state["pending_slashes"] = [{"validator": named(n), "offence": 7, "reporter": world.address["r"], "due": 10}
                                for n in range(slashes)]
    sent: dict = {}
    transactions = [world.transaction(("report", "r", "F" if one else names[n % 4], 9), sent) for n in range(slashes)]
    pattern = world.transaction(("undelegate", "acc"), sent)
    for n in range(ends):                                                   # senders that have sent one transaction
        sender = holder(delegations - 1 - n)
        state["nonces"][sender], state["keys"][sender] = 1, state["keys"][world.address["acc"]]
        transactions.append({**pattern, "sender": sender, "nonce": 1})
    return state, transactions


def _of_level(report: dict, level: int) -> dict:
    """The same report, of two votes of another level."""
    params = {name: {**vote, "level": level} for name, vote in report["params"].items()}
    return {**report, "params": params}


def test_a_block_looks_through_the_delegations_a_fixed_number_of_times_whatever_it_holds():
    """The reads are counted, and not the time. A block with a hundred and
    twenty reports and as many ends asked for, in which as many slashes bite
    and as many delegations stop weighing, reads the validator of each
    delegation as often as a block that holds one of each, but for the
    delegations it names itself."""
    reads = {}
    for delegations in (400, 800):
        for many in (1, 120):
            state, transactions = _crowded(delegations, many, many)
            tables = {**state, **state["constants"], "level": 10}
            matured, mature = _reads(lambda: transition.mature(tables))
            assert (len(matured["bitten"]), len(matured["stopped"])) == (many, many)
            asked = [tx for tx in transactions if tx["kind"] == "undelegate_stake"]
            done, ending = _reads(lambda: transition.delegate(tables, asked))
            assert done["did"] == ["ending"] * many
            reported = [tx for tx in transactions if tx["kind"] != "undelegate_stake"]
            done, slashing = _reads(lambda: transition.slash({**tables, "protocol": []}, reported))
            assert done["did"] == ["reported"] * many
            reads[(delegations, many)] = (mature[0], ending[0], slashing[0])
    for delegations in (400, 800):
        few, more = reads[(delegations, 1)], reads[(delegations, 120)]
        assert all(one <= delegations + 10 for one in few), reads
        assert all(two - one <= 5 * 120 for one, two in zip(few, more)), reads
    assert all(two - one == 400 for one, two in zip(reads[(400, 120)], reads[(800, 120)]) if one >= 400), reads


def test_the_slashes_of_one_validator_go_through_its_delegations_once():
    """As many slashes as a validator can have, due in one block, and as
    many reports of it as a block of the greatest size holds: each of the
    two reads the tranches of a delegation as often as when there is one.
    The reports are read on a stake that gives nothing, for offences older
    than any tranche: nothing answers, and all of them have to be seen."""
    reads = {}
    for many in (1, 64):
        state, transactions = _crowded(400, many, 0, one=True)
        tables = {**state, **state["constants"], "level": 10}
        matured, bitten = _reads(lambda: transition.mature(tables))
        assert len(matured["bitten"]) == many
        for entry in state["validators"]:
            entry["stake"] = 3
        for delegation in state["delegations"].values():
            delegation["tranches"][0]["level"] = 9
        old = [_of_level(tx, 8) for tx in transactions]
        done, reported = _reads(lambda: transition.slash({**tables, "protocol": [], "pending_slashes": []}, old))
        assert done["did"] == ["nothing_to_take"] * many
        reads[many] = (bitten[1], reported[1])
    assert reads[1] == reads[64], reads
    assert all(100 <= one <= 205 for one in reads[1]), reads                # a hundred of the four hundred are its own


def _drawn_tables(draw: random.Random) -> dict:
    """The tables of a block of level 20 in which many slashes bite: up to 64 for each of three validators, for
    offences of any level before it, on delegations of a few tranches, some of which unbond. Amounts are small ones,
    on which a slash is rounded, and large ones."""
    amount = lambda: draw.choice((1, 3, 4, 7, 10, 33, draw.randint(1, 1_000), draw.randint(1, 10**12)))   # noqa: E731
    names, period = ("v", "w", "x"), draw.choice((4, 5, 10, 20))
    constants = {"weight_period_blocks": period, "backup_key_delay_blocks": 3}
    held = lambda n: {"validator": draw.choice(names), "tranches": [                                      # noqa: E731
        {"level": level, "amount": amount()} for level in sorted(draw.sample(range(20), draw.randint(1, 3)))]}
    standing, leaving = {f"d{n}": held(n) for n in range(draw.randint(0, 12))}, []
    for n in range(draw.randint(0, 12)):
        gone, since = held(n), draw.randint(12, 19)
        leaving.append({"delegator": f"u{n}", **gone, "unbonding_from": since, "release_at": since + 9})
    for holding in (*standing.values(), *leaving):
        holding["amount"] = sum(tranche["amount"] for tranche in holding["tranches"])
    for holding in standing.values():
        if draw.random() < 0.3:
            holding["ends_at"] = 20
    last = 19 - 19 % period
    stakes = [{"address": name, "stake": amount()} for name in names]
    weights = [{"address": entry["address"], "stake": entry["stake"] + sum(
        tranche["amount"] for holding in standing.values() if holding["validator"] == entry["address"]
        for tranche in holding["tranches"] if tranche["level"] + 3 <= last)} for entry in stakes]
    slashes = [{"validator": name, "offence": draw.randint(8, 19), "reporter": draw.choice(("r", "s", "v")),
                "due": draw.choice((20, 20, 20, 20 + period)),
                **({"ended_from": draw.randint(5, 19)} if draw.random() < 0.3 else {})}
               for name in names for _ in range(draw.choice((0, 1, 2, 5, 64)))]
    draw.shuffle(slashes)
    slashes.sort(key=lambda slash: slash["due"])                            # as a state holds them
    leaving.sort(key=lambda holding: holding["unbonding_from"])
    return {"level": 20, **constants, "delegation_unbonding_blocks": 9, "balances": {}, "validators": stakes,
            "consensus_set": weights, "delegations": standing, "delegation_unbonding": leaving,
            "pending_slashes": slashes}


def test_the_slashes_of_a_block_do_what_they_do_one_after_the_other():
    """2,000 blocks drawn with a fixed seed. The reference lets the slashes
    bite one by one, each on what the one before left; the module takes
    those of a validator together. The two give the same tables, and the
    same amounts for each slash. `slash_now`, called once for each slash of
    a block in the order of the list, leaves the same stakes, delegations
    and weights; a slash that holds `ended_from`, which it does not know,
    goes alone through what the module does for all of them."""
    draw, seen = random.Random(20261231), Counter()
    for _ in range(2_000):
        tables = _drawn_tables(draw)
        given = sv.copy(tables)
        done = transition.mature(tables)
        assert done == sch.mature(given) and tables == given
        due = [slash for slash in tables["pending_slashes"] if slash["due"] == 20]
        state = {**given, "constants": given, "total_supply": 10**18}
        for slash in due:
            if "ended_from" in slash:
                (gone,) = transition._bites(state, transition._Backers(state), slash["validator"], [slash], 20, given)
                state["total_supply"] -= sum(gone)
                continue
            transition.slash_now(state, slash["validator"], slash["offence"])
        assert state["validators"] == done["validators"]
        assert 10**18 - state["total_supply"] == done["burned"] + sum(slash["received"] for slash in done["bitten"])
        assert state["delegation_unbonding"] == done["delegation_unbonding"][:len(state["delegation_unbonding"])]
        most = max(Counter(slash["validator"] for slash in due).values(), default=0)
        seen.update(blocks=1, slashes=len(due), many=most >= 40, gave=done["burned"] > 0,
                    wide=sum("ended_from" in slash for slash in due))
    assert seen["slashes"] >= 20_000 and min(seen.values()) >= 500, seen


def test_what_answers_for_an_offence_is_what_a_slash_would_take():
    """Whether a report has something to take, by the index of a block and
    by looking at every tranche as the reference does, for every level of
    offence, with every `ended_from` and without one, on tables drawn with a
    fixed seed, before and after a delegation is added to."""
    draw = random.Random(20261229)
    for _ in range(500):
        tables = _drawn_tables(draw)
        backers = transition._Backers(tables)

        due = kern_state.matures_at(tables, 20)
        asked = [{"offence": offence, "due": due, **more} for offence in range(21)
                 for more in ({}, *({"ended_from": level} for level in range(offence % 3, 21, 3)))]

        def takes(slash: dict) -> bool:
            return any(tranche["amount"] * 30 // 100 for _, tranche in sch._answering(tables, tables, slash))

        for turn in range(2):
            for validator in ("v", "w", "x"):
                for slash in asked:
                    assert backers.answer(tables, validator, slash) == takes({"validator": validator, **slash}), slash
            tables["balances"]["new"] = 5
            tx = {"sender": "new", "kind": "delegate_stake", "amount": 5, "params": {"validator": "w"}}
            assert transition._stake(tables, 20, tables, tx, backers) == "delegated"
