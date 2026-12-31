# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The rescue of an account in an emergency, in kern.emergency and
kern.transition.

docs/api-stability.md, sections 9.33 and 9.36, gives the form of a
`rescue_key`, its rules and what it does: the backup key of an account
signs it, and it names the emergency key of scheme 2 with which the
account signs from the next level on. These tests hold both modules to
the page, on the network of tests/emergency_world.py and on accounts that
are no validators: 10 has sent a transaction, 11 has sent none, 12 has
delegated what it holds, and 13 holds 1 mukrn.

No node of this version takes a rescue.
"""

from __future__ import annotations

import functools
import json
import sys
from pathlib import Path
from unittest import mock

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import schema_reference as sch
from emergency_world import (NETWORK, SHORT, at_level, backup_public_key, backup_seed, hybrid, rotated_since,
                             signed_once, validator)
from kern import emergency, keys, schemas, transition
from kern import state as kern_state
from test_emergency_instance import P_LEVEL, first_block
from test_emergency_regime import FIRST, FIRST_HASH, SCHEMA, ZEROS, refused, step, well_formed
from test_regimes import by_hash_key

KRN = chain_v1.CONSTANTS["rescue_fee"]
account = validator                             # the address of the pair of keys of a number, a validator or not


@functools.lru_cache(maxsize=None)
def _in_emergency() -> str:
    state = at_level(P_LEVEL, **SHORT)
    for number, balance, sent in ((10, 5 * KRN, 1), (11, 2 * KRN, 0), (12, 7, 1), (13, 1, 1)):
        state["balances"][account(number)] = balance
        state["total_supply"] += balance
        if sent:
            state["nonces"][account(number)] = sent
            state["keys"][account(number)] = [{
                "from": 3, "public_key": keys.public_key_text(hybrid(number).public_key),
                "backup_key": keys.backup_key_text(backup_public_key(backup_seed(number)))}]
    state["balances"][validator(0)] = chain_v1.FUNDS
    state["delegations"][account(12)] = {"validator": validator(0), "amount": KRN,
                                         "tranches": [{"level": 4, "amount": KRN}]}
    state["total_supply"] += chain_v1.FUNDS + KRN
    state["consensus_set"][0]["stake"] += KRN                      # the snapshot of level 14 counted the delegation
    kern_state.check("state", state, NETWORK)
    return json.dumps(transition.departed(state, first_block((0, 1, 2))))


def in_emergency() -> dict:
    return json.loads(_in_emergency())


@functools.lru_cache(maxsize=None)
def _rescue(number: int, fee: int, nonce: int, signer: int, named: int, carried: bool) -> str:
    tx = {"kind": "rescue_key", "sender": account(number), "nonce": nonce, "fee": fee, "gas_limit": 0,
          "chain_id": chain_v1.CHAIN, "params": {"emergency_key": keys.emergency_key_text(
              2, keys.emergency_public_key(backup_seed(named), NETWORK, 2))}}
    tx["signature"] = signed_once(keys.BackupKey(backup_seed(signer), NETWORK), schemas.signed_transaction(tx),
                                  "kern.rescue")
    if carried:
        tx.update(public_key=keys.public_key_text(hybrid(number).public_key),
                  backup_key=keys.backup_key_text(backup_public_key(backup_seed(number))))
    return json.dumps(tx)


def rescue(number: int, fee: int = KRN, nonce: int = 1, signer: int | None = None, named: int | None = None,
           carried: bool = False) -> dict:
    """The rescue of an account by the backup key of its number, or of
    another, which names the emergency key of the same seed, or another."""
    return json.loads(_rescue(number, fee, nonce, number if signer is None else signer,
                              number if named is None else named, carried))


def rule_of(state: dict, *transactions: dict) -> tuple:
    result = step(state, transactions)
    # The reference verifies no signature: it finds every rule but that one.
    theirs = sch.transition(NETWORK, state, {"header": {"level": state["level"] + 1, "proposer": validator(1),
                                                        "parent_hash": FIRST_HASH}, "transactions": list(transactions)})
    if result.get("rule") != "wrong_signature":
        assert result == theirs
    return result.get("rule"), result.get("at")


# ---------------------------------------------------------------------------
# What a rescue does
# ---------------------------------------------------------------------------

def test_an_account_rescued_signs_with_its_emergency_key_from_the_next_level():
    state, saved = in_emergency(), rescue(10)
    emergency.check(SCHEMA, saved, NETWORK)
    tx = by_hash_key({"kind": "transfer", "sender": account(10), "nonce": 2, "fee": 300_000, "gas_limit": 0,
                      "chain_id": chain_v1.CHAIN, "recipient": account(13), "amount": 5}, 10, 2)
    assert rule_of(state, saved, tx) == ("wrong_signature", 1)
    second = well_formed(step(state, (saved,)))
    assert second["keys"][account(10)][-1] == {"from": FIRST + 2, "public_key": saved["params"]["emergency_key"]}
    assert second["nonces"][account(10)] == 2
    assert transition.signing_key(second, account(10), FIRST + 2)[0] == 2
    third = well_formed(step(second, (tx,)))
    assert third["balances"][account(13)] == 6


def test_a_rescue_pays_the_minimum_exactly_and_burns_it():
    """Nobody receives it, the proposer of the block included, and the
    supply goes down by it."""
    state = in_emergency()
    empty, second = well_formed(step(state)), well_formed(step(state, (rescue(10),)))
    assert second["balances"][account(10)] == 4 * KRN
    minted = [transition.reward({**state, "total_supply": supply}, validator(1))["reward"]
              for supply in (state["total_supply"], state["total_supply"] - KRN)]
    assert second["total_supply"] == state["total_supply"] - KRN + minted[1]
    assert second["balances"].get(validator(1), 0) - empty["balances"].get(validator(1), 0) == minted[1] - minted[0]
    for fee in (0, 1, KRN - 1, KRN + 1):
        assert rule_of(state, rescue(10, fee)) == ("wrong_rescue_fee", 0)
    # The floor of the fees is not asked of a rescue, however high a vote has set it.
    state["parameters"].update(fee_floor_enabled=True, fee_floor_base=10**12, fee_floor_per_byte=10**9)
    assert rule_of(state, rescue(10)) == (None, None)


def test_an_account_that_never_sent_anything_joins_its_two_keys():
    state, saved = in_emergency(), rescue(11, nonce=0, carried=True)
    emergency.check(SCHEMA, saved, NETWORK)
    second = well_formed(step(state, (saved,)))
    assert second["keys"][account(11)] == [
        {"from": FIRST + 1, "public_key": saved["public_key"], "backup_key": saved["backup_key"]},
        {"from": FIRST + 2, "public_key": saved["params"]["emergency_key"]}]
    assert second["nonces"][account(11)] == 1
    # The hybrid key it recorded signs nothing, at any level.
    assert [transition.signing_key(second, account(11), level) for level in (FIRST, FIRST + 1)] == [None, None]
    bare = {name: item for name, item in saved.items() if name not in ("public_key", "backup_key")}
    assert rule_of(state, bare) == ("key_missing", 0)
    other = {**saved, "backup_key": keys.backup_key_text(backup_public_key(backup_seed(10)))}
    assert rule_of(state, other) == ("key_of_another", 0)
    assert rule_of(state, rescue(10, carried=True)) == ("key_carried_again", 0)


# ---------------------------------------------------------------------------
# Who is rescued, and how many times
# ---------------------------------------------------------------------------

def test_a_second_rescue_of_an_address_is_refused():
    state = in_emergency()
    assert rule_of(state, rescue(10), rescue(10, nonce=2, named=20)) == ("no_key_for_a_rescue", 1)
    second = well_formed(step(state, (rescue(10),)))
    assert rule_of(second, rescue(10, nonce=2, named=20)) == ("rescue_not_needed", 0)
    assert rule_of(second, rescue(10)) == ("wrong_nonce", 0)


def test_an_account_whose_key_signs_is_not_rescued():
    """The backup key saves an account whose keys sign nothing. In the exit,
    an account that has rotated to a key of scheme 2 has a backup key
    again, and signs: a rescue would cost it nothing as often as it
    rotates, for as long as its delegation is in force."""
    state = in_emergency()
    out = {**state, "level": 90, "regimes": [state["regimes"][0], {**state["regimes"][1], "first_block": FIRST_HASH},
                                             {"regime": "exit", "level": 80, "crisis": 1}]}
    for number in (10, 12):
        holder = account(number)
        assert transition.signing_key(out, holder, 91) is None and rule_of(out, rescue(number)) == (None, None)
        turned = {**out, "keys": {**out["keys"], holder: rotated_since(
            out["keys"][holder][0], 85, keys.emergency_key_text(2, bytes([number]) * 48))}}
        assert emergency.backup_key(turned, turned["emergency"], holder, 91) is not None
        assert rule_of(turned, rescue(number, named=20)) == ("rescue_not_needed", 0)
        # A key that signs from the next level on alone is that of a rescue of this block, or of a rotation.
        later = {**turned, "level": 83}
        assert rule_of(later, rescue(number, named=20)) == ("rescue_not_needed", 0)      # the key before it signs
        # The scheme of its key is retired: it signs nothing any more, and the rescue is open again.
        everyday = {**turned["keys"][holder][-1], "public_key": keys.public_key_text(hybrid(14).public_key)}
        turned["keys"][holder] = [*turned["keys"][holder][:-1], everyday]
        assert rule_of(turned, rescue(number, named=20)) == (None, None)


def test_a_rescue_is_signed_by_the_backup_key_of_its_account():
    state = in_emergency()
    assert rule_of(state, rescue(10, signer=13)) == ("wrong_signature", 0)
    # In the context of a rescue alone: the same key and the same bytes in that of a declaration sign no rescue.
    saved = rescue(10)
    other = signed_once(keys.BackupKey(backup_seed(10), NETWORK), schemas.signed_transaction(saved), "kern.emergency")
    assert rule_of(state, {**saved, "signature": other}) == ("wrong_signature", 0)
    unsigned = {name: item for name, item in saved.items() if name != "signature"}
    assert emergency.sign_rescue(backup_seed(10), NETWORK, unsigned, deterministic=True) == saved["signature"]


def test_a_rescue_signed_by_a_key_that_waited_at_the_departure_is_refused():
    """A rotation of level 15, whose backup key waits 400 levels, was
    still waiting at the departure: the key it recorded never counts, and
    the first one saves the account."""
    state = in_emergency()
    holder = account(10)
    state["keys"][holder].append({"from": 15, "public_key": keys.public_key_text(hybrid(14).public_key),
                                  "backup_key": keys.backup_key_text(backup_public_key(backup_seed(14)))})
    assert rule_of(state, rescue(10, signer=14)) == ("wrong_signature", 0)
    late = {**state, "level": 900, "regimes": [state["regimes"][0], {**state["regimes"][1], "first_block": FIRST_HASH}]}
    assert rule_of(late, rescue(10, signer=14)) == ("wrong_signature", 0)
    assert rule_of(late, rescue(10)) == (None, None)


def test_a_validator_is_rescued_by_its_declaration_alone():
    state = in_emergency()
    for number in (0, 3):
        state["balances"][validator(number)] = 9 * KRN
        assert rule_of(state, rescue(number, nonce=0)) == ("rescue_of_a_validator", 0)


def test_a_rescue_names_no_key_that_its_account_has_had():
    """An account that has rotated has a backup key again, and is rescued
    once the scheme of its key is retired: to no key of its own registry.
    Here the hybrid key it rotated to comes after an emergency key."""
    state, holder = in_emergency(), account(10)
    entry, had = state["keys"][holder][0], rescue(10)["params"]["emergency_key"]
    state["keys"][holder] = [{**entry, "backup_key": keys.backup_key_text(bytes(48))}, {"from": 8, "public_key": had}, {
        "from": 9, "public_key": keys.public_key_text(hybrid(14).public_key), "backup_key": entry["backup_key"]}]
    assert rule_of(state, rescue(10)) == ("rescue_key_recorded", 0)
    assert rule_of(state, rescue(10, named=20)) == (None, None)


# ---------------------------------------------------------------------------
# A key that nothing proves its account to hold (section 9.14)
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=None)
def _rescue_of(everyday: int, seed: int) -> str:
    """The first rescue of the address of a hybrid key and of a backup
    seed, whoever holds them, signed by the backup key of the seed."""
    public, backup = hybrid(everyday).public_key, backup_public_key(backup_seed(seed))
    tx = {"kind": "rescue_key", "sender": keys.account_address(NETWORK, public, backup), "nonce": 0, "fee": KRN,
          "gas_limit": 0, "chain_id": chain_v1.CHAIN, "params": {"emergency_key": keys.emergency_key_text(
              2, keys.emergency_public_key(backup_seed(seed), NETWORK, 2))}}
    tx["signature"] = signed_once(keys.BackupKey(backup_seed(seed), NETWORK), schemas.signed_transaction(tx),
                                  "kern.rescue")
    return json.dumps({**tx, "public_key": keys.public_key_text(public), "backup_key": keys.backup_key_text(backup)})


def rescue_of(everyday: int, seed: int) -> dict:
    return json.loads(_rescue_of(everyday, seed))


def with_funds(state: dict, *rescues: dict) -> dict:
    for tx in rescues:
        if tx["sender"] not in state["balances"]:
            state["balances"][tx["sender"]] = 3 * KRN
            state["total_supply"] += 3 * KRN
    return state


@pytest.mark.parametrize("first, second", [
    ((11, 30), (11, 11)),           # whoever sees the hybrid key of account 11 carries it with a backup key of its own
    ((40, 10), (10, 10)),           # one owner, one backup seed and two addresses: one emergency key
])
def test_two_addresses_that_have_one_key_are_both_rescued(first, second):
    """Whoever comes first locks nobody out, in one block and in two,
    whichever comes first: nothing proves that a key is of the account
    that records it by a rescue, and it is compared with no key of
    another address. The address itself binds the hybrid key a rescue
    carries: it is the hash of that key and of the backup key that signs."""
    one = rescue_of(*first)
    two = rescue(10) if second[0] == 10 else rescue(11, nonce=0, carried=True)
    state = with_funds(in_emergency(), one, two)
    assert one["sender"] != two["sender"]
    for given in ((one, two), (two, one)):
        assert rule_of(state, *given) == (None, None)
        together = well_formed(step(state, given))
        apart = well_formed(step(well_formed(step(state, given[:1])), given[1:]))
        for led in (together, apart):
            assert [led["keys"][tx["sender"]][-1]["public_key"] for tx in given] == [
                tx["params"]["emergency_key"] for tx in given]


def test_a_block_that_takes_a_rescue_reads_the_keys_of_no_other_account(monkeypatch):
    """The registry of a network holds the keys of every account: a block
    of rescues looks through it for none of them."""
    state, read = in_emergency(), []
    monkeypatch.setattr(kern_state, "proved", lambda *given: read.append(given) or True)
    assert step(state, (rescue(10), rescue(11, nonce=0, carried=True)))["valid"] and read == []


def test_there_is_no_rescue_before_an_emergency():
    calm = {**in_emergency(), "regimes": [{"regime": "normal", "level": 0, "crisis": 0}]}
    # The form of a block of normal operation has no such kind, and the rule of the regime refuses it all the same.
    assert step(calm, (rescue(10),)) == {"valid": False, "rule": "bad_text", "at": 0}
    with mock.patch.object(transition, "_form", lambda *given: None):
        assert rule_of(calm, rescue(10)) == ("not_in_this_regime", 0)
    # After the exit it stays open: an account that slept through the emergency has lost nothing.
    state = in_emergency()
    out = {**state, "level": 90, "regimes": [state["regimes"][0], {**state["regimes"][1], "first_block": FIRST_HASH},
                                             {"regime": "exit", "level": 80, "crisis": 1}]}
    assert rule_of(out, rescue(10)) == (None, None)
    # And once the network is back in a normal regime, whose blocks have a form that the version which opens it writes.
    back = {**out, "regimes": [*out["regimes"], {"regime": "normal", "level": 85, "crisis": 1}]}
    with mock.patch.object(transition, "_form", lambda *given: None):
        assert rule_of(back, rescue(10)) == (None, None)


# ---------------------------------------------------------------------------
# What it costs
# ---------------------------------------------------------------------------

def test_an_address_that_holds_one_mukrn_has_no_rescue():
    """A forger can give 1 mukrn to a million addresses of its own: none
    of them is rescued for nothing. The same text is taken once the
    address holds the price."""
    state = in_emergency()
    assert rule_of(state, rescue(13)) == ("unpaid_fee", 0)
    state["balances"][account(13)] = KRN - 1
    assert rule_of(state, rescue(13)) == ("unpaid_fee", 0)
    state["balances"][account(13)] = KRN
    assert rule_of(state, rescue(13)) == (None, None)


def test_a_delegation_in_force_of_the_price_makes_a_rescue_free_whatever_the_balance():
    """The account signs the price, and the state says whether its block
    takes it: nobody else can make it pay, by what it sends to it, nor
    have its rescue refused."""
    state, saved, holder = in_emergency(), rescue(12), account(12)
    minted = transition.reward(state, validator(1))["reward"]
    for balance in (None, 1, 7, 8, KRN - 1, KRN, 40 * KRN):
        now = json.loads(json.dumps(state))
        now["total_supply"] += (balance or 0) - now["balances"].pop(holder)
        if balance is not None:
            now["balances"][holder] = balance
        second = well_formed(step(now, (saved,)))
        assert rule_of(now, saved) == (None, None)
        assert second["balances"].get(holder) == balance and second["nonces"][holder] == 2
        assert second["total_supply"] - now["total_supply"] == transition.reward(now, validator(1))["reward"]
    assert minted > 0
    # A delegation of 1 mukrn less pays nothing: the balance does, or the rescue waits for it.
    less = json.loads(json.dumps(state))
    less["delegations"][holder].update(amount=KRN - 1, tranches=[{"level": 4, "amount": KRN - 1}])
    gone = json.loads(json.dumps(state))
    ended = gone["delegations"].pop(holder)
    gone["delegation_unbonding"] = [{"delegator": holder, **ended, "unbonding_from": 14,
                                     "release_at": 14 + gone["constants"]["delegation_unbonding_blocks"]}]
    for poor in (less, gone):
        assert rule_of(poor, saved) == ("unpaid_fee", 0)
        poor["total_supply"] += KRN
        poor["balances"][holder] += KRN
        assert rule_of(poor, saved) == (None, None) and (
            step(poor, (saved,))["state"]["balances"][holder] == poor["balances"][holder] - KRN)


def crowd(state: dict, numbers: range, free: bool) -> tuple[dict, list[dict]]:
    """Accounts more, each with a rescue of its own, whose signatures are
    zero bytes: for the rules that come before the signature."""
    state, made = json.loads(json.dumps(state)), []
    for number in numbers:
        backup = keys.backup_key_text(number.to_bytes(48, "big"))
        public = keys.public_key_text(hybrid(10).public_key[:-97] + hybrid(number).public_key[-97:])
        holder = f"account {number}"
        state["keys"][holder] = [{"from": 3, "public_key": public, "backup_key": backup}]
        state["nonces"][holder] = 1
        state["balances"][holder] = 1 if free else KRN
        if free:
            state["delegations"][holder] = {"validator": validator(0), "amount": KRN,
                                            "tranches": [{"level": 4, "amount": KRN}]}
        named = keys.emergency_key_text(2, number.to_bytes(48, "big"))
        made.append({"kind": "rescue_key", "sender": holder, "nonce": 1, "fee": KRN, "gas_limit": 0,
                     "chain_id": chain_v1.CHAIN, "params": {"emergency_key": named}, "signature": ZEROS[2]})
    return state, made


class Unread(transition.Verifier):
    """A verifier that takes each signature as it is."""

    def transaction(self, network_id, key, tx) -> bool:
        return True


def test_a_block_holds_no_more_rescues_than_its_bound():
    """Four in all on this network, whatever they cost."""
    state, free = crowd(in_emergency(), range(30, 35), True)
    state, paid = crowd(state, range(40, 45), False)

    def result(*transactions: dict) -> tuple:
        block = {"header": {"level": FIRST + 1, "proposer": validator(1), "parent_hash": FIRST_HASH},
                 "transactions": list(transactions)}
        with mock.patch.object(transition, "_form", lambda *given: None):      # these senders are short names
            mine = transition.transition_verified_by(Unread(), NETWORK, state, block)
        assert mine == sch.transition(NETWORK, state, block)
        return mine.get("rule"), mine.get("at")

    for given in (free, paid, [free[0], *paid[:4]], [paid[0], free[0], paid[1], free[1], free[2]]):
        assert result(*given[:4]) == (None, None) and result(*given) == ("too_many_rescues", 4)
    # A block that is built leaves the one more for a later block.
    building = transition.begin_verified_by(Unread(), NETWORK, state, validator(1), parent_hash=FIRST_HASH)
    with mock.patch.object(transition, "_checked", lambda *given: None):
        assert [building.offer(tx)[0] for tx in (*free[:3], *paid[:2])] == ["taken"] * 4 + ["left"]
        assert building.offer(free[4]) == ("left", "too_many_rescues")
    # One is enough for a network, of either sort.
    state["constants"]["rescues_per_block"] = 1
    assert result(free[0]) == (None, None) == result(paid[0]) and result(paid[0], free[0]) == ("too_many_rescues", 1)
    kept = json.loads(json.dumps(in_emergency()))
    kept["constants"]["rescues_per_block"] = 1
    for checked in (kern_state.check, sch.check):
        checked("state", kept, NETWORK)


def offered(rescues: list[dict], then: dict, now: dict | None = None) -> list[tuple[str, bool]]:
    """The senders in the order of an honest proposer, and whether each
    has a delegation of the price in the state of the block."""
    now = then if now is None else now
    return [(tx["sender"], now["delegations"].get(tx["sender"], {"amount": 0})["amount"] >= KRN)
            for tx in transition.rescue_order(then, now, rescues)]


def test_an_honest_proposer_gives_each_sort_of_rescue_half_of_the_places_and_an_empty_one_to_the_other():
    state, free = crowd(in_emergency(), range(30, 33), True)
    state, paid = crowd(state, range(40, 46), False)
    given = [*free, *paid]
    ordered = offered(given, state)
    assert ordered == offered(given[::-1], state) and len(ordered) == len(given)
    # Whatever the bound of the block, the rescues it takes are the first of this list.
    assert [fee for _, fee in ordered] == [False, True] * 3 + [False] * 3
    for bound in (2, 4, 6):
        assert sum(fee for _, fee in ordered[:bound]) == bound // 2
    assert [fee for _, fee in offered(free, state)] == [True] * 3                 # no place of a block stays empty
    # The state of the block says which sort a rescue is of, and what a third party sends changes nothing of it.
    fed = {**state, "balances": {**state["balances"], **{tx["sender"]: 9 * KRN for tx in free}}}
    assert offered(given, state, fed) == ordered
    slashed = json.loads(json.dumps(state))
    slashed["delegations"][free[0]["sender"]]["amount"] = KRN - 1
    assert [fee for _, fee in offered(given, state, slashed)] == [False, True] * 2 + [False] * 5


def test_rescues_are_ordered_by_what_their_address_held_after_p():
    """Balance, delegation and what is on its way back, together, on the
    state after the parent of the first emergency block, then on the one of
    the block, then by address: what an address is given once the emergency
    has started does not put it ahead of those that had something."""
    state = in_emergency()
    given = [rescue(13), rescue(11, nonce=0, carried=True), rescue(10)]

    def order(now: dict | None = None) -> list[str]:
        found = [holder for holder, _ in offered(given, state, now)]
        assert found == [holder for holder, _ in offered(given[::-1], state, now)]
        return found

    assert order() == [account(10), account(11), account(13)]
    rich = {**state, "balances": {**state["balances"], account(13): 99 * KRN}}
    assert order(rich) == [account(10), account(11), account(13)]
    state["delegation_unbonding"] = [{"delegator": account(13), "validator": validator(0), "amount": 9 * KRN,
                                      "tranches": [], "unbonding_from": 1, "release_at": 99}]
    assert order()[0] == account(13)
    state["delegation_unbonding"] = []
    # A delegation counts among those that a rescue costs nothing: here the three.
    for number, amount in ((10, KRN), (11, KRN), (13, 9 * KRN)):
        state["delegations"][account(number)] = {"validator": validator(0), "amount": amount, "tranches": []}
    assert order() == [account(13), account(10), account(11)]
    for number in (10, 11, 13):
        del state["delegations"][account(number)]
    for number in (10, 11, 13):
        state["balances"].pop(account(number), None)
    assert order() == sorted(tx["sender"] for tx in given)
    assert order(rich) == [account(13), account(10), account(11)]


def test_whoever_copies_a_key_passes_after_its_holder_whatever_it_pours_on_its_address():
    """The address of the copy is new: it held nothing after P."""
    before, copied, victim = in_emergency(), rescue_of(11, 30), rescue(11, nonce=0, carried=True)
    now = json.loads(json.dumps(before))
    now["balances"][copied["sender"]] = 50 * KRN
    assert [holder for holder, _ in offered([copied, victim], before, now)] == [account(11), copied["sender"]]


# ---------------------------------------------------------------------------
# The form
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("change, answer", [
    ({"signature": ZEROS[3]}, ("bad_signature", "signature")),
    ({"params": {}}, ("missing_field", "params.emergency_key")),
    ({"params": {"emergency_key": keys.emergency_key_text(3, bytes(48))}}, ("bad_key", "params.emergency_key")),
    ({"second_signature": ZEROS[2]}, ("unknown_field", "second_signature")),
    ({"backup_key": keys.backup_key_text(bytes(48))}, ("inconsistent", "")),
])
def test_the_form_of_a_rescue(change, answer):
    assert refused(SCHEMA, {**rescue(10), **change}) == answer


def test_a_block_of_normal_operation_has_no_form_for_a_rescue():
    with pytest.raises(schemas.Refused):
        schemas.check("transaction", rescue(10), NETWORK)
    assert "rescue_key" not in schemas.KINDS and "rescue_key" in emergency.EMERGENCY_KINDS
