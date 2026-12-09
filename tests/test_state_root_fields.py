# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Every field of the state is under the state root, whichever function
computes it.

With the function `json` the root is the hash of the whole state. With the
function `trie` it was the root of the trie of `kern/trie.py`, and that trie
holds the accounts and nothing else: `balances`, `nonces` and `contracts`.
The validators, the proposals, the delegations, the attestations, the
parameters and the supply were not under it, and two states with the same
accounts had the same root.

With the function `trie`, the root is the hash of the state in which the
root of that trie stands for the three tables of accounts. Every other field
is hashed as it is, with both functions. A proof of an account is checked
against the root of the accounts, as before.
"""
from __future__ import annotations

import copy
from pathlib import Path

import pytest

from kern.chain import empty_state, state_root_hex
from kern.trie import state_root_trie_hex, trie_from_state, verify_proof

ROOT = Path(__file__).resolve().parent.parent
ALICE = "kn1" + "a" * 33
BOB = "kn1" + "b" * 33
CONTRACT = "kn1" + "c" * 33
ACCOUNTS = ("balances", "nonces", "contracts")
FUNCTIONS = ("json", "trie")
FIELDS = sorted(name for name in empty_state() if name != "state_root_function")


def a_state(function: str) -> dict:
    """A state with two accounts and a contract, under one function."""
    state = empty_state()
    state["state_root_function"] = function
    state["balances"] = {ALICE: 5, BOB: 7}
    state["nonces"] = {ALICE: 1}
    state["contracts"] = {CONTRACT: {"code": "contract C { storage { n: int, } }", "storage": {"n": 0}}}
    return state


def _other(value):
    """A value of the same kind that is not `value`."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        return value + "x"
    if isinstance(value, dict):
        return {**value, "one_more": 1}
    if isinstance(value, list):
        return [*value, "one_more"]
    return 1


def changed(state: dict, field: str) -> dict:
    """A copy of `state` in which `field`, and nothing else, is not the same."""
    other = copy.deepcopy(state)
    if field == "balances":
        other[field][ALICE] += 1
    elif field == "nonces":
        other[field][ALICE] += 1
    elif field == "contracts":
        other[field][CONTRACT]["storage"]["n"] = 1
    else:
        other[field] = _other(other[field])
    return other


# ---------------------------------------------------------------------------
# Every field, with both functions
# ---------------------------------------------------------------------------

def test_control_the_tables_of_accounts_are_fields_of_a_state():
    assert set(ACCOUNTS) < set(FIELDS)
    assert "validators" in FIELDS and "governance" in FIELDS and "total_supply" in FIELDS


@pytest.mark.parametrize("field", FIELDS)
@pytest.mark.parametrize("function", FUNCTIONS)
def test_a_change_of_any_field_changes_the_root(function, field):
    state = a_state(function)
    assert state_root_hex(changed(state, field)) != state_root_hex(state)


@pytest.mark.parametrize("function", FUNCTIONS)
def test_a_field_the_node_does_not_know_yet_is_under_the_root(function):
    state = a_state(function)
    later = copy.deepcopy(state)
    later["a_field_of_tomorrow"] = 1
    assert state_root_hex(later) != state_root_hex(state)


def test_with_the_trie_the_root_of_the_accounts_stands_for_the_three_tables():
    state = a_state("trie")
    other = changed(state, "validators")
    # The same accounts: the same root of the accounts.
    assert state_root_trie_hex(other) == state_root_trie_hex(state)
    # Other validators: another state root.
    assert state_root_hex(other) != state_root_hex(state)
    # And the state root is not the root of the accounts.
    assert state_root_hex(state) != state_root_trie_hex(state)


def test_control_the_two_functions_never_give_the_same_root():
    assert state_root_hex(a_state("json")) != state_root_hex(a_state("trie"))
    # A state of the function `json` that is written like the object the
    # function `trie` hashes still has another root: one object names the
    # function, the other does not.
    state = a_state("trie")
    look_alike = {name: value for name, value in state.items() if name not in ACCOUNTS}
    look_alike["accounts_root"] = state_root_trie_hex(state)
    look_alike["state_root_function"] = "json"
    assert state_root_hex(look_alike) != state_root_hex(state)


def test_control_with_json_the_object_that_is_hashed_does_not_name_its_function():
    # A state of before the two functions has no field that names one: its
    # root is the one of the state that names `json`.
    state = a_state("json")
    unnamed = {name: value for name, value in state.items() if name != "state_root_function"}
    assert state_root_hex(unnamed) == state_root_hex(state)


def test_with_the_trie_a_state_has_no_field_named_accounts_root():
    state = a_state("trie")
    state["accounts_root"] = state_root_trie_hex(state)
    with pytest.raises(ValueError, match="accounts_root"):
        state_root_hex(state)


def test_control_with_json_a_field_named_accounts_root_is_a_field_like_another():
    state = a_state("json")
    named = copy.deepcopy(state)
    named["accounts_root"] = "00" * 32
    assert state_root_hex(named) != state_root_hex(state)


def test_control_with_the_trie_a_zero_that_is_written_is_the_zero_of_an_entry_that_is_absent():
    # An account of the trie has a balance and a nonce, 0 when their table
    # does not hold the address. For an address that is in a table already,
    # a nonce of 0 that is written and a nonce that is absent are the same
    # account: the function `json` tells them apart, the function `trie`
    # does not. A new address is a new account with both functions.
    for function, same in (("json", False), ("trie", True)):
        state = a_state(function)
        written = copy.deepcopy(state)
        written["nonces"][BOB] = 0
        assert (state_root_hex(written) == state_root_hex(state)) is same
        new = copy.deepcopy(state)
        new["nonces"]["kn1" + "d" * 33] = 0
        assert state_root_hex(new) != state_root_hex(state)


# ---------------------------------------------------------------------------
# A proof of an account
# ---------------------------------------------------------------------------

def test_control_a_proof_of_an_account_is_checked_against_the_root_of_the_accounts():
    state = a_state("trie")
    proof, account = trie_from_state(state).prove_account(ALICE)
    assert account["balance"] == 5 and account["nonce"] == 1
    assert verify_proof(state_root_trie_hex(state), proof)


def test_with_the_trie_a_proof_of_an_account_is_not_checked_against_the_state_root():
    state = a_state("trie")
    proof, _ = trie_from_state(state).prove_account(ALICE)
    assert not verify_proof(state_root_hex(state), proof)


# ---------------------------------------------------------------------------
# The pages
# ---------------------------------------------------------------------------

def _page(name: str) -> str:
    return " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())


def test_the_page_of_the_formats_says_what_the_trie_function_hashes():
    page = _page("api-stability.md")
    assert ("With `\"trie\"`, the root of that trie stands for the three tables keyed by address, "
            "`balances`, `nonces` and `contracts`, and the state is hashed with it in their place: "
            "every other field is under the root with both functions.") in page


def test_the_page_of_the_trie_says_what_its_root_is():
    page = _page("merkle-trie.md")
    assert "drop-in replacement" not in page
    assert "drop-in replacement" not in (ROOT / "kern" / "trie.py").read_text(encoding="utf-8").lower()
    assert ("`kern/trie.py::state_root_trie_hex(state)` is the root of the accounts: it holds `balances`, "
            "`nonces` and `contracts`, and nothing else of the state.") in page
    assert ("With the function `trie`, `kern/chain.py::state_root_hex(state)` hashes the state with that root "
            "in the place of the three tables, so that every other field stays under the state root.") in page
    assert "A proof of an account is checked against the root of the accounts." in page


def test_the_page_of_version_0_6_says_what_the_node_does():
    page = _page("v06-changes.md")
    assert ("The governance state is part of the chain state dict, so it's covered by the state-root "
            "commitment (whichever function is active).") in page
    for function in FUNCTIONS:
        state = a_state(function)
        assert state_root_hex(changed(state, "governance")) != state_root_hex(state)
