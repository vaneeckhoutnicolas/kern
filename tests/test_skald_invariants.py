# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""An invariant writes nothing to storage.

An invariant is an expression over the storage. It may call internal
functions and views, and no function it reaches, at any depth of calls,
assigns a storage field. The rule is the one of a view, held in the same
two places.

The type checker follows the calls of an invariant and refuses each call
that reaches a function that assigns a storage field: such a contract is
not created.

The interpreter holds the rule when the invariants are checked, whatever
the type checker saw of the code: after an entry point, and at an
origination. While an invariant is checked, an assignment to a storage
field fails, in whatever function it stands. It fails like a `require`
that refuses: the operation pays its fee, its nonce is taken, and nothing
else changes.

So checking the invariants changes nothing: a contract is created with the
storage its origination gives it, and a call leaves the storage its entry
point wrote.
"""
from __future__ import annotations

import copy
import os
import random
import subprocess
import sys
import time
from pathlib import Path

import pytest

import kern.skald as skald
import kern.skald.typecheck as typecheck
from kern.block import Block, BlockHeader, txs_merkle_root_hex
from kern.chain import Chain, apply_transaction, derive_contract_address, state_root_hex
from kern.consensus import propose_block
from kern.crypto import KernKeypair
from kern.skald import SkaldError, interpret_call, interpret_origination, interpret_view, parse
from kern.skald.typecheck import type_check
from kern.transaction import make_call, make_origination

ROOT = Path(__file__).resolve().parent.parent
SOMEONE, ITSELF = "kn1" + "a" * 33, "kn1" + "c" * 33
EMPTY = {"n": 0, "checks": 0}

COUNTS = "internal count() -> int { checks = checks + 1; return checks; } "     # an internal function that writes
READS = "internal sum() -> int { return n + checks; } "                         # an internal function that reads
REST = "entry rest() { n = n + 1; }"


def contract(body: str) -> str:
    """A contract of two integer fields, `n` and `checks`."""
    return "contract Watched { storage { n: int, checks: int, } " + body + " }"


# The cases, by what an invariant calls.
WATCHED = contract(COUNTS + "invariant counted { count() > 0 } " + REST)
TWO_CALLS_DOWN = contract(COUNTS + "internal step() -> int { return count(); } "
                          "invariant counted { step() > 0 } " + REST)
THROUGH_A_VIEW = contract(COUNTS + "view peek() -> int { return count(); } invariant counted { peek() > 0 } " + REST)
READING = contract(READS + "invariant bounded { sum() >= 0 } " + REST)

CALLS = "invariant cannot mutate storage field 'checks' (assigned in 'count', which it calls)"
REACHES = "invariant cannot mutate storage field 'checks' (assigned in 'count', which it reaches by calling 'step')"
BY_A_VIEW = "invariant cannot mutate storage field 'checks' (assigned in 'count', which it reaches by calling 'peek')"
THE_VIEW = "view function cannot mutate storage field 'checks' (assigned in 'count', which it calls)"
REFUSED = {
    "an invariant calls an internal function that writes":
        (WATCHED, [("invariant counted", CALLS)]),
    "an invariant calls an internal function, which calls one that writes":
        (TWO_CALLS_DOWN, [("invariant counted", REACHES)]),
    "an invariant calls a view, which calls an internal function that writes":
        (THROUGH_A_VIEW, [("invariant counted", BY_A_VIEW), ("view peek", THE_VIEW)]),
}
WHILE_IT_IS_CHECKED = "invariant counted cannot mutate storage field 'checks'"


def errors(code: str) -> list:
    """What the type checker says of `code`: where, and what."""
    return [(error.where, error.detail) for error in type_check(code)]


def call(code: str, storage: dict, entry: str = "rest", params=None, **context) -> dict:
    """The storage after `entry(params)`, called by SOMEONE with no amount.
    The code is given to the interpreter as it is: no type check comes first."""
    return interpret_call(code, storage, entry, params,
                          **{"sender": SOMEONE, "amount": 0, "self_addr": ITSELF, **context})


# ---------------------------------------------------------------------------
# 1. The type checker follows the calls of an invariant
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("code, said", REFUSED.values(), ids=list(REFUSED))
def test_the_type_checker_refuses_an_invariant_that_reaches_a_function_that_writes(code, said):
    """The invariant is named, with the field, the function that assigns it
    and the call that leads there. A view on the way is named after it."""
    assert errors(code) == said


@pytest.mark.parametrize("code, said", REFUSED.values(), ids=list(REFUSED))
def test_a_contract_whose_invariant_reaches_a_function_that_writes_is_not_created(code, said):
    given = {"n": 3}
    with pytest.raises(SkaldError) as refusal:
        interpret_origination(code, given, sender=SOMEONE, self_addr=ITSELF)
    assert str(refusal.value) == "type errors in contract:\n" + "\n".join(
        f"  - [{where}] {detail}" for where, detail in said)
    assert given == {"n": 3}                            # what was given is as it was


CREATED = {
    "an invariant that calls nothing": contract("invariant kept { n >= 0 } " + REST),
    "an invariant that calls an internal function that reads": READING,
    "an invariant that calls a view that reads":
        contract(READS + "view total() -> int { return sum(); } invariant bounded { total() >= 0 } " + REST),
    "two invariants, and an entry that calls a function that writes":
        contract(COUNTS + READS + "invariant bounded { sum() >= 0 } invariant kept { checks >= 0 } "
                 "entry rest() { n = count(); }"),
}


@pytest.mark.parametrize("code", CREATED.values(), ids=list(CREATED))
def test_control_an_invariant_that_reaches_no_function_that_writes_is_accepted(code):
    assert errors(code) == []


def chain_of(functions: int, last: str) -> str:
    """An invariant that calls the first of `functions` internal functions:
    each one calls the next, and the last one runs `last`."""
    lines = [f"internal f{k:04d}() -> int {{ return f{k + 1:04d}(); }}" for k in range(functions - 1)]
    lines.append(f"internal f{functions - 1:04d}() -> int {{ {last} }}")
    return contract(" ".join(lines) + " invariant deep { f0000() > 0 } " + REST)


@pytest.fixture
def the_recursion_limit_python_starts_with():
    """Another test of the run may have imported py_ecc, which sets the
    limit to 100,000."""
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(1000)
    try:
        yield
    finally:
        sys.setrecursionlimit(limit)


@pytest.mark.parametrize("functions", [3, 40, 2000])
def test_the_calls_of_an_invariant_are_followed_to_any_depth(functions, the_recursion_limit_python_starts_with):
    last = f"f{functions - 1:04d}"
    assert errors(chain_of(functions, "checks = checks + 1; return checks;")) == [
        ("invariant deep", f"invariant cannot mutate storage field 'checks' (assigned in '{last}', which it reaches "
                           "by calling 'f0000')")]
    assert errors(chain_of(functions, "return n;")) == []


SAME = "internal same(x: int) -> int { return x; } "
CALL_SITES = {        # the expression of an invariant that calls `count`, which an execution reaches when `n` is 1
    "the left of a comparison": "count() > 0",
    "the right of a comparison": "0 < count()",
    "an operand of a sum": "n + count() > 0",
    "under a negation": "!(count() < 0)",
    "under a minus sign": "-count() < 0",
    "an argument of a call": "same(same(count())) > 0",
    "the right of an and": "n > 0 && count() > 0",
    "the right of an or": "n < 0 || count() > 0",
}


@pytest.mark.parametrize("expression", CALL_SITES.values(), ids=list(CALL_SITES))
def test_a_call_of_an_invariant_is_followed_wherever_it_stands(expression):
    code = contract(COUNTS + SAME + "invariant counted { " + expression + " } " + REST)
    assert errors(code) == [("invariant counted", CALLS)]
    reading = contract(READS + SAME + "invariant counted { " + expression.replace("count()", "sum()") + " } " + REST)
    assert errors(reading) == []


def test_each_call_of_an_invariant_that_reaches_a_function_that_writes_is_named_once():
    """In the alphabetical order of the functions called. Two calls of one
    function are one call to remove."""
    code = contract(COUNTS + READS + "internal tick() -> int { n = n + 1; return n; } "
                    "invariant both { tick() + sum() + count() + tick() > 0 } " + REST)
    assert errors(code) == [
        ("invariant both", CALLS),
        ("invariant both", "invariant cannot mutate storage field 'n' (assigned in 'tick', which it calls)")]


def test_the_invariants_are_named_in_the_order_they_are_declared_and_before_the_views():
    code = contract(COUNTS + "view peek() -> int { return count(); } invariant zeta { count() > 0 } "
                    "invariant kept { n >= 0 } invariant alpha { peek() > 0 && count() > 0 } " + REST)
    assert errors(code) == [
        ("invariant zeta", CALLS),
        ("invariant alpha", CALLS),
        ("invariant alpha", BY_A_VIEW),
        ("view peek", THE_VIEW)]


CHILD = r'''
import sys
sys.path.insert(0, sys.argv[1])
from kern.skald.typecheck import type_check
print("\n".join(str(error) for error in type_check(sys.argv[2])))
'''


def test_the_errors_are_the_same_in_every_process():
    """Each in a process of its own, with another seed for its hash tables:
    the calls of an invariant are kept in a set."""
    names = ["kappa", "beta", "omega", "alpha", "zeta", "gamma", "theta", "delta", "eta", "iota", "mu"]
    code = contract(" ".join(f"internal {name}() -> int {{ n = n + 1; return n; }}" for name in names)
                    + " internal all() -> int { return " + " + ".join(f"{name}()" for name in names) + "; }"
                    + " invariant first { " + " + ".join(f"{name}()" for name in names) + " > 0 }"
                    + " invariant second { all() > 0 } " + REST)
    said = []
    for seed in ("0", "1", "2", "3"):
        done = subprocess.run([sys.executable, "-B", "-c", CHILD, str(ROOT), code], capture_output=True, text=True,
                              timeout=120, env={**os.environ, "PYTHONHASHSEED": seed})
        assert done.returncode == 0, done.stderr[-2000:]
        said.append(done.stdout.splitlines())
    assert said[1:] == [said[0]] * 3 and said[0] == [str(error) for error in type_check(code)]
    assert said[0] == [f"[invariant first] invariant cannot mutate storage field 'n' (assigned in '{name}', which it "
                       "calls)" for name in sorted(names)] + [
        "[invariant second] invariant cannot mutate storage field 'n' (assigned in 'kappa', which it reaches by "
        "calling 'all')"]


def test_an_invariant_is_held_to_the_rule_with_the_other_rules():
    """One that is not a boolean, one that calls an entry point, one that
    calls a function that is not declared: each is refused by its own rule,
    and for what it reaches."""
    whole = contract(COUNTS + "invariant sum { count() } " + REST)
    assert errors(whole) == [("invariant sum", "invariant must be bool, got int"), ("invariant sum", CALLS)]
    entry = contract("invariant moved { rest() > 0 } entry rest() -> int { n = n + 1; return n; }")
    assert errors(entry) == [
        ("invariant moved", "cannot call entry 'rest' from expression"),
        ("invariant moved", "invariant cannot mutate storage field 'n' (assigned in 'rest', which it calls)")]
    missing = contract(COUNTS + "invariant odd { missing() > 0 && count() > 0 } " + REST)
    assert errors(missing) == [("invariant odd", "call to unknown function 'missing'"), ("invariant odd", CALLS)]


def test_the_search_ends_on_functions_that_call_each_other_in_a_circle():
    code = contract("internal a() -> int { checks = checks + 1; return b(); } internal b() -> int { return a(); } "
                    "invariant round { b() > 0 } " + REST)
    said = errors(code)
    assert [where for where, _ in said] == ["contract", "invariant round"]
    assert "call cycle: a -> b -> a" in said[0][1]
    assert said[1][1] == ("invariant cannot mutate storage field 'checks' (assigned in 'a', which it reaches by "
                          "calling 'b')")


# ---------------------------------------------------------------------------
# 2. The interpreter, given a code that the type checker has not seen
# ---------------------------------------------------------------------------

def test_a_call_fails_when_an_invariant_calls_an_internal_function_that_writes():
    """A call reads the code and runs it: it does not check its types."""
    assert errors(WATCHED) != []
    storage = dict(EMPTY)
    with pytest.raises(SkaldError) as refusal:
        call(WATCHED, storage)
    assert str(refusal.value) == WHILE_IT_IS_CHECKED
    assert storage == EMPTY


def test_a_call_fails_when_an_invariant_reaches_a_function_that_writes_two_calls_down():
    assert errors(TWO_CALLS_DOWN) != []
    storage = dict(EMPTY)
    with pytest.raises(SkaldError) as refusal:
        call(TWO_CALLS_DOWN, storage)
    assert str(refusal.value) == WHILE_IT_IS_CHECKED
    assert storage == EMPTY


def test_a_call_fails_when_an_invariant_calls_a_view_that_writes():
    """The refusal names the view: it is what was called last."""
    assert errors(THROUGH_A_VIEW) != []
    storage = dict(EMPTY)
    with pytest.raises(SkaldError) as refusal:
        call(THROUGH_A_VIEW, storage)
    assert str(refusal.value) == "view peek cannot mutate storage field 'checks'"
    assert storage == EMPTY


@pytest.mark.parametrize("expression", CALL_SITES.values(), ids=list(CALL_SITES))
def test_a_call_fails_wherever_the_call_that_writes_stands_in_an_invariant(expression):
    code = contract(COUNTS + SAME + "invariant counted { " + expression + " } " + REST)
    storage = dict(EMPTY)
    with pytest.raises(SkaldError) as refusal:
        call(code, storage)
    assert str(refusal.value) == WHILE_IT_IS_CHECKED
    assert storage == EMPTY
    reading = contract(READS + SAME + "invariant counted { " + expression.replace("count()", "sum()") + " } " + REST)
    assert call(reading, storage) == {"n": 1, "checks": 0}


def test_control_a_call_passes_when_its_invariants_read():
    """They see the storage the entry point leaves, and leave it as it is."""
    storage = {"n": 5, "checks": 2}
    assert call(READING, storage) == {"n": 6, "checks": 2}
    assert storage == {"n": 5, "checks": 2}
    bounded = contract(READS + "invariant low { sum() < 9 } " + REST)
    assert call(bounded, {"n": 5, "checks": 2}) == {"n": 6, "checks": 2}
    with pytest.raises(SkaldError, match="^invariant 'low' violated$"):
        call(bounded, {"n": 6, "checks": 2})


def test_control_an_entry_that_calls_a_function_that_writes_runs_as_before_under_invariants_that_read():
    code = CREATED["two invariants, and an entry that calls a function that writes"]
    assert call(code, {"n": 5, "checks": 2}) == {"n": 3, "checks": 3}
    assert call(code, {"n": 3, "checks": 3}) == {"n": 4, "checks": 4}


def test_an_invariant_is_still_being_checked_when_a_view_it_called_has_returned():
    code = contract(COUNTS + READS + "view peek() -> int { return sum(); } "
                    "invariant counted { peek() >= 0 && count() > 0 } " + REST)
    with pytest.raises(SkaldError) as refusal:
        call(code, EMPTY)
    assert str(refusal.value) == WHILE_IT_IS_CHECKED


def test_an_invariant_is_still_being_checked_when_an_internal_function_it_called_has_returned():
    code = contract(COUNTS + READS + "invariant counted { sum() >= 0 && count() > 0 } " + REST)
    with pytest.raises(SkaldError) as refusal:
        call(code, EMPTY)
    assert str(refusal.value) == WHILE_IT_IS_CHECKED


def test_every_invariant_is_held_and_the_refusal_names_the_one_that_is_checked():
    code = contract(COUNTS + READS + "invariant first { sum() >= 0 } invariant second { count() > 0 } "
                    "invariant third { sum() >= 0 } " + REST)
    with pytest.raises(SkaldError) as refusal:
        call(code, EMPTY)
    assert str(refusal.value) == "invariant second cannot mutate storage field 'checks'"


def test_the_interpreter_refuses_the_assignment_and_not_the_call():
    """The type checker reads the code: it refuses an invariant whose call
    stands behind an `||`. The interpreter refuses what an execution
    reaches: the same invariant lets a call pass as long as its left side
    is true."""
    code = contract(COUNTS + "invariant lazy { n < 5 || count() > 0 } " + REST)
    assert errors(code) == [("invariant lazy", CALLS)]
    assert call(code, {"n": 0, "checks": 0}) == {"n": 1, "checks": 0}
    storage = {"n": 9, "checks": 0}
    with pytest.raises(SkaldError) as refusal:
        call(code, storage)
    assert str(refusal.value) == "invariant lazy cannot mutate storage field 'checks'"
    assert storage == {"n": 9, "checks": 0}


def test_control_a_function_called_from_an_invariant_assigns_what_is_not_storage():
    code = contract("internal next(x: int) -> int { x = x + 1; let y: int = x; y = y + n; return y; } "
                    "invariant kept { next(n) > n } " + REST)
    assert errors(code) == []
    assert call(code, {"n": 5, "checks": 0}) == {"n": 6, "checks": 0}
    assert interpret_origination(code, {"n": 1}) == {"n": 1, "checks": 0}


# The rule is on the assignment of a storage field: whatever the type of
# the field, and whatever the assignment changes. For a view and for an
# invariant, in the type checker and in the interpreter.

TYPES = {            # a field of each other type of the language, an assignment to it, and a value it holds
    "a boolean": ("flag: bool", "flag = !flag;", False),
    "a text": ("note: string", 'note = note + "x";', ""),
    "an address": ("owner: address", "owner = sender;", ITSELF),
}


@pytest.mark.parametrize("declared, assignment, held", TYPES.values(), ids=list(TYPES))
def test_a_field_of_any_type_is_held_in_both_places(declared, assignment, held):
    """The fields of the other tests are integers."""
    field = declared.split(":")[0]
    code = ("contract Typed { storage { n: int, " + declared + ", } "
            "internal write() -> int { " + assignment + " return n; } view peek() -> int { return write(); } "
            "invariant kept { write() >= 0 } " + REST + " }")
    assert errors(code) == [
        ("invariant kept", f"invariant cannot mutate storage field {field!r} (assigned in 'write', which it calls)"),
        ("view peek", f"view function cannot mutate storage field {field!r} (assigned in 'write', which it calls)")]
    storage = {"n": 0, field: held}
    with pytest.raises(SkaldError) as refusal:
        interpret_view(code, storage, "peek", None)
    assert str(refusal.value) == f"view peek cannot mutate storage field {field!r}"
    with pytest.raises(SkaldError) as refusal:
        call(code, storage)
    assert str(refusal.value) == f"invariant kept cannot mutate storage field {field!r}"
    assert storage == {"n": 0, field: held}


def test_an_assignment_that_leaves_its_value_to_the_field_is_refused_like_any_other():
    """The rule is on the assignment, not on what it changes."""
    code = contract("internal same() -> int { checks = checks; return checks; } "
                    "view peek() -> int { return same(); } invariant kept { same() >= 0 } " + REST)
    assert errors(code) == [
        ("invariant kept", "invariant cannot mutate storage field 'checks' (assigned in 'same', which it calls)"),
        ("view peek", "view function cannot mutate storage field 'checks' (assigned in 'same', which it calls)")]
    with pytest.raises(SkaldError) as refusal:
        interpret_view(code, EMPTY, "peek", None)
    assert str(refusal.value) == "view peek cannot mutate storage field 'checks'"
    with pytest.raises(SkaldError) as refusal:
        call(code, EMPTY)
    assert str(refusal.value) == "invariant kept cannot mutate storage field 'checks'"


# ---------------------------------------------------------------------------
# 3. Checking the invariants changes nothing
# ---------------------------------------------------------------------------

def running(code: str, storage: dict):
    """The interpreter at work on `storage` itself, and the functions of `code`."""
    tree = parse(code)
    return skald._Interp(tree, storage, ctx={"sender": SOMEONE, "amount": 0, "self": ITSELF, "balance": 0}), tree


def test_the_refusal_comes_before_the_assignment():
    """On the storage the interpreter works on: the entry point has written
    there, and the invariant has not."""
    for code in (WATCHED, TWO_CALLS_DOWN, THROUGH_A_VIEW):
        storage = dict(EMPTY)
        interpreter, tree = running(code, storage)
        interpreter._call(tree.functions["rest"], [])
        with pytest.raises(SkaldError, match="cannot mutate storage field 'checks'$"):
            interpreter.check_invariants()
        assert storage == {"n": 1, "checks": 0}, code


def test_control_once_the_invariants_are_checked_an_entry_writes_again():
    storage = dict(EMPTY)
    interpreter, tree = running(READING, storage)
    interpreter._call(tree.functions["rest"], [])
    interpreter.check_invariants()
    interpreter._call(tree.functions["rest"], [])
    interpreter.check_invariants()
    assert storage == {"n": 2, "checks": 0}


@pytest.mark.parametrize("code", CREATED.values(), ids=list(CREATED))
def test_control_a_creation_returns_the_storage_it_is_given(code):
    """With the default of each field that the origination does not name."""
    for given in ({"n": 3, "checks": 4}, {"n": 7}, {"checks": 1}, {}, None):
        handed = copy.deepcopy(given)
        assert interpret_origination(code, handed, sender=SOMEONE, self_addr=ITSELF) == {**EMPTY, **(given or {})}
        assert handed == given


def test_the_invariants_of_a_creation_write_nothing_on_the_storage_they_check():
    """What an origination does once the types are checked: the interpreter
    checks the invariants on the first storage."""
    for code in (WATCHED, TWO_CALLS_DOWN, THROUGH_A_VIEW):
        storage = {"n": 3, "checks": 0}
        interpreter, _ = running(code, storage)
        with pytest.raises(SkaldError, match="cannot mutate storage field 'checks'$"):
            interpreter.check_invariants()
        assert storage == {"n": 3, "checks": 0}, code


def test_a_creation_whose_invariant_writes_fails_in_the_interpreter_too(monkeypatch):
    """An origination checks the types first, and the type checker refuses
    such a contract. It is silenced here, to show that the interpreter does
    not lean on it: the contract is not created, and no storage is returned."""
    monkeypatch.setattr(typecheck, "type_check", lambda code: [])
    for code, error in ((WATCHED, WHILE_IT_IS_CHECKED), (TWO_CALLS_DOWN, WHILE_IT_IS_CHECKED),
                        (THROUGH_A_VIEW, "view peek cannot mutate storage field 'checks'")):
        given = {"n": 3, "checks": 0}
        with pytest.raises(SkaldError) as refusal:
            interpret_origination(code, given, sender=SOMEONE, self_addr=ITSELF)
        assert str(refusal.value) == error
        assert given == {"n": 3, "checks": 0}
    assert interpret_origination(READING, {"n": 3}) == {"n": 3, "checks": 0}


def a_random_contract(rng) -> str:
    """Up to five functions, each of which may assign a field and calls
    functions declared after it, and one or two invariants that call them."""
    count = rng.randint(1, 5)
    functions = []
    for index in range(count):
        later = [f"f{k}()" for k in range(index + 1, count)]
        body = rng.choice(["", "", "checks = checks + 1; ", "n = n + 1; "])
        body += "return " + rng.choice(later + ["n", "checks"]) + " + " + rng.choice(later + ["1", "n"]) + ";"
        functions.append(f"{rng.choice(['internal', 'internal', 'view'])} f{index}() -> int {{ {body} }}")
    invariants = [f"invariant i{k} {{ f{rng.randrange(count)}() + n > -1000 }}" for k in range(rng.randint(1, 2))]
    return contract(" ".join(invariants + functions) + " " + REST)


def test_a_creation_never_returns_another_storage_than_the_one_it_is_given(monkeypatch):
    """On random contracts: a creation fails, or it returns the storage it
    was given. With the type checker, and with the type checker silenced."""
    rng = random.Random(2026)
    cases = [(a_random_contract(rng), {"n": rng.randint(-3, 3), "checks": rng.randint(0, 3)}) for _ in range(300)]

    def created(code: str, given: dict) -> bool:
        handed = dict(given)
        try:
            storage = interpret_origination(code, handed, sender=SOMEONE, self_addr=ITSELF)
        except SkaldError:
            return False
        assert storage == given and handed == given, code
        return True

    checked = [created(code, given) for code, given in cases]
    monkeypatch.setattr(typecheck, "type_check", lambda code: [])
    alone = [created(code, given) for code, given in cases]
    # What the type checker accepts, the interpreter creates; and it refuses some of the rest by itself.
    assert all(without for with_, without in zip(checked, alone) if with_)
    assert sum(checked) > 50 and len(cases) - sum(alone) > 50 and sum(alone) > sum(checked)


def test_a_call_whose_invariant_writes_leaves_the_storage_it_was_given():
    code = contract(COUNTS + "invariant counted { count() > 0 } entry rest() { n = n + 1; checks = 7; }")
    storage = dict(EMPTY)
    with pytest.raises(SkaldError) as refusal:
        call(code, storage)
    assert str(refusal.value) == WHILE_IT_IS_CHECKED
    assert storage == EMPTY


# ---------------------------------------------------------------------------
# 4. In a block
# ---------------------------------------------------------------------------

KRN = 1_000_000
BAKER, ALICE, BOB = (KernKeypair.from_seed(bytes([seed]) * 32) for seed in (1, 3, 4))


def new_chain() -> Chain:
    state = {
        "balances": {ALICE.address: 500 * KRN, BOB.address: 500 * KRN},
        "nonces": {},
        "contracts": {},
        "validators": [{"address": BAKER.address, "pubkey": BAKER.public_key_b58, "stake": 1000 * KRN}],
    }
    header = BlockHeader(level=0, payload_round=0, timestamp=int(time.time()), parent_hash="0" * 64,
                         state_root=state_root_hex(state), txs_root=txs_merkle_root_hex([]),
                         proposer=BAKER.address, proposer_pubkey=BAKER.public_key_b58)
    header.sign(BAKER)
    return Chain(Block(header=header, transactions=[], commits=[]), state["validators"], initial_state=state)


def next_block(chain: Chain, transactions) -> Block:
    block = propose_block(parent=chain.head, mempool=list(transactions), proposer_keypair=BAKER,
                          proposer_pubkey_b58=BAKER.public_key_b58, state_before=chain.state, round_=1)
    assert [tx.hash() for tx in block.transactions] == [tx.hash() for tx in transactions]
    chain.append(block)
    return block


def charged(state: dict, tx) -> dict:
    """`state` once `tx` has paid its fee and taken its nonce, and nothing else."""
    after = copy.deepcopy(state)
    after["balances"][tx.sender] -= tx.fee
    after["balances"][BAKER.address] = after["balances"].get(BAKER.address, 0) + tx.fee
    after["nonces"][tx.sender] = tx.nonce + 1
    return after


@pytest.mark.parametrize("code, said", REFUSED.values(), ids=list(REFUSED))
def test_a_creation_whose_invariant_reaches_a_function_that_writes_fails_and_pays_its_fee(code, said):
    chain = new_chain()
    origination = make_origination(ALICE, code, {"n": 3}, 0)
    state = copy.deepcopy(chain.state)
    result = apply_transaction(state, origination, baker=BAKER.address)
    assert not result.ok
    assert result.error == "type errors in contract:\n" + "\n".join(f"  - [{where}] {detail}" for where, detail in said)
    assert state == charged(chain.state, origination) and state["contracts"] == {}

    # The proposer and the node that validates agree.
    next_block(chain, [origination])
    assert chain.height == 1 and chain.state["contracts"] == {}
    assert derive_contract_address(origination.hash()) not in chain.state["balances"]


def test_a_call_whose_invariant_writes_fails_pays_its_fee_and_changes_nothing_else():
    """No origination puts this code in a state: the type checker refuses
    it. The state is written by hand, to show what a call does when the
    interpreter alone holds the rule. The call fails like any other
    operation that fails, and so does the next one: each call checks the
    invariants."""
    chain = new_chain()
    origination = make_origination(ALICE, READING, {"n": 5}, 0)
    next_block(chain, [origination])
    address = derive_contract_address(origination.hash())
    assert errors(WATCHED) == [("invariant counted", CALLS)]
    before = copy.deepcopy(chain.state)
    before["contracts"][address]["code"] = WATCHED

    resting = make_call(BOB, address, "rest", {}, amount=3 * KRN, nonce=0)
    state = copy.deepcopy(before)
    result = apply_transaction(state, resting, baker=BAKER.address)
    assert not result.ok and result.error == WHILE_IT_IS_CHECKED
    assert state == charged(before, resting)                        # the amount of the call has not moved
    assert state["contracts"][address]["storage"] == {"n": 5, "checks": 0}
    assert state["balances"].get(address, 0) == 0

    again = make_call(BOB, address, "rest", {}, nonce=1)
    result = apply_transaction(state, again, baker=BAKER.address)
    assert not result.ok and result.error == WHILE_IT_IS_CHECKED
    assert state["contracts"][address]["storage"] == {"n": 5, "checks": 0}


def test_control_a_contract_whose_invariant_reads_is_created_with_the_storage_given_and_called_in_a_block():
    chain = new_chain()
    origination = make_origination(ALICE, READING, {"n": 5}, 0)
    next_block(chain, [origination])
    address = derive_contract_address(origination.hash())
    assert chain.state["contracts"][address]["storage"] == {"n": 5, "checks": 0}
    next_block(chain, [make_call(BOB, address, "rest", {}, amount=3 * KRN, nonce=0),
                       make_call(BOB, address, "rest", {}, nonce=1)])
    assert chain.height == 2
    assert chain.state["contracts"][address]["storage"] == {"n": 7, "checks": 0}
    assert chain.state["balances"][address] == 3 * KRN


# ---------------------------------------------------------------------------
# 5. The pages and the heads of the two modules say the rule
# ---------------------------------------------------------------------------

def page(name: str) -> str:
    return " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())


def test_the_page_of_the_language_says_that_an_invariant_writes_nothing():
    invariants = page("skald-language.md").split("## Invariants")[1].split("## Bounds")[0]
    for sentence in (
        "Each invariant is a Boolean expression over storage fields.",
        "An invariant writes nothing to storage, whatever function it calls.",
        "The type checker refuses an invariant that calls a function that assigns a storage field, at any depth of "
        "calls ([typecheck.md](typecheck.md)).",
        "An execution holds the rule again, whatever the type checker saw of the code: while an invariant is "
        "checked, an execution that reaches an assignment to a storage field fails like one whose `require` refuses.",
        "A contract is created with the storage its origination gives it, and a call leaves the storage its entry "
        "point wrote: checking the invariants changes neither.",
    ):
        assert sentence in invariants, sentence


def test_the_page_of_the_type_checker_says_what_an_invariant_reaches():
    checker = page("typecheck.md")
    assert "| Invariant bodies are bool | `invariant must be bool, got int` |" in checker
    # The error the page gives is the one the checker gives for an invariant that calls a function that writes.
    assert CALLS == errors(WATCHED)[0][1]
    assert f"| Invariants do not call a function that mutates storage, at any depth of calls | `{CALLS}` |" in checker
    distinction = checker.split("### View and entry distinction")[1].split("## Integration with origination")[0]
    assert ("An invariant is held to the same rule. The checker refuses every call of an invariant to a function "
            "that mutates storage, with the same search and an error of the same form, and the interpreter refuses "
            "an assignment to a storage field while an invariant is checked "
            "([`skald-language.md`](skald-language.md), \"Invariants\").") in distinction
    later = checker.split("## What's not in v0.2")[1].split("## Reference")[0]
    assert ("The checker follows one effect today, for one rule: which functions mutate storage, so that no view "
            "and no invariant calls one.") in later


def test_the_heads_of_the_two_modules_say_the_rule():
    checker = " ".join(typecheck.__doc__.split())
    assert ("13. No invariant calls a function that assigns a storage field, at any depth of calls (the same "
            "search).") in checker
    creation = " ".join(interpret_origination.__doc__.split())
    assert ("They write nothing: the storage returned is the one built from `initial_storage`, or the origination "
            "fails.") in creation
    assert "So does an assignment reached while the invariants are checked." in " ".join(interpret_call.__doc__.split())
