# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A view writes nothing to storage.

A view reads storage. It assigns no storage field, and neither does any
function it calls, at any depth of calls. The rule is held in two places.

The type checker follows the calls of a view and refuses each call that
reaches a function that assigns a storage field: such a contract is not
created. An internal function that assigns a storage field is called from
entry points and from other internal functions, and from no view.

The interpreter holds the rule when a contract runs, whatever the type
checker saw of the code: a call and a view read the code and run it, and
only an origination checks its types. While a view runs, called alone,
from an entry point or from an invariant, an assignment to a storage field
fails, in whatever function it stands. It fails like a `require` that
refuses: the operation pays its fee, its nonce is taken, and nothing else
changes.

Parameters and locals are not storage: a view assigns its own, and so do
the functions it calls.
"""
from __future__ import annotations

import copy
import os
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
EMPTY = {"n": 0, "seen": 0}

WRITES = "internal bump() -> int { n = n + 1; return n; } "     # an internal function that writes
READS = "internal twice() -> int { return n + n; } "            # an internal function that reads


def contract(body: str) -> str:
    """A contract of two integer fields, `n` and `seen`."""
    return "contract Views { storage { n: int, seen: int, } " + body + " }"


# The cases, by what calls what.
VIEW_CALLS_A_WRITER = contract(WRITES + "view peek() -> int { return bump(); }")
VIEW_REACHES_A_WRITER = contract(WRITES + "internal step() -> int { return bump(); } "
                                 "view peek() -> int { return step(); }")
ENTRY_CALLS_THE_VIEW = contract(WRITES + "view peek() -> int { return bump(); } entry look() { seen = peek(); }")
ENTRY_CALLS_A_WRITER = contract(WRITES + "entry go() { seen = bump(); }")
VIEW_CALLS_A_READER = contract(READS + "view peek() -> int { return twice(); }")

CALLS = "view function cannot mutate storage field 'n' (assigned in 'bump', which it calls)"
REACHES = "view function cannot mutate storage field 'n' (assigned in 'bump', which it reaches by calling 'step')"
REFUSED = {
    "a view calls an internal function that writes":
        (VIEW_CALLS_A_WRITER, [("view peek", CALLS)]),
    "a view calls an internal function, which calls one that writes":
        (VIEW_REACHES_A_WRITER, [("view peek", REACHES)]),
    "an entry calls a view, which calls an internal function that writes":
        (ENTRY_CALLS_THE_VIEW, [("view peek", CALLS)]),
}
WHILE_A_VIEW_RUNS = "view peek cannot mutate storage field 'n'"


def errors(code: str) -> list:
    """What the type checker says of `code`: where, and what."""
    return [(error.where, error.detail) for error in type_check(code)]


def call(code: str, storage: dict, entry: str, params=None, **context) -> dict:
    """The storage after `entry(params)`, called by SOMEONE with no amount.
    The code is given to the interpreter as it is: no type check comes first."""
    return interpret_call(code, storage, entry, params,
                          **{"sender": SOMEONE, "amount": 0, "self_addr": ITSELF, **context})


# ---------------------------------------------------------------------------
# 1. The type checker follows the calls of a view
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("code, said", REFUSED.values(), ids=list(REFUSED))
def test_the_type_checker_refuses_a_view_that_reaches_a_function_that_writes(code, said):
    """The view is named, with the field, the function that assigns it and
    the call that leads there. An entry that calls the view is not."""
    assert errors(code) == said


@pytest.mark.parametrize("code, said", REFUSED.values(), ids=list(REFUSED))
def test_a_contract_whose_view_reaches_a_function_that_writes_is_not_created(code, said):
    given = {"n": 3}
    with pytest.raises(SkaldError) as refusal:
        interpret_origination(code, given, sender=SOMEONE, self_addr=ITSELF)
    assert str(refusal.value) == "type errors in contract:\n" + "\n".join(
        f"  - [{where}] {detail}" for where, detail in said)
    assert given == {"n": 3}                            # what was given is as it was


def test_control_an_entry_that_calls_an_internal_function_that_writes_is_accepted_as_before():
    assert errors(ENTRY_CALLS_A_WRITER) == []
    assert interpret_origination(ENTRY_CALLS_A_WRITER, None) == EMPTY
    assert errors(contract(WRITES + "internal step() -> int { return bump(); } entry go() { seen = step(); }")) == []


def test_control_a_view_that_calls_an_internal_function_that_reads_is_accepted():
    assert errors(VIEW_CALLS_A_READER) == []
    assert interpret_origination(VIEW_CALLS_A_READER, {"n": 5}) == {"n": 5, "seen": 0}
    assert errors(contract(READS + "internal again() -> int { return twice() + twice(); } "
                           "view peek() -> int { return again(); }")) == []


def test_control_a_view_that_assigns_a_storage_field_itself_is_refused_as_before():
    code = contract("view peek() -> int { n = n + 1; return n; }")
    assert errors(code) == [("view peek", "view function cannot mutate storage field 'n'")]


def chain_of(functions: int, last: str) -> str:
    """A view that calls the first of `functions` internal functions: each
    one calls the next, and the last one runs `last`."""
    lines = [f"internal f{k:04d}() -> int {{ return f{k + 1:04d}(); }}" for k in range(functions - 1)]
    lines.append(f"internal f{functions - 1:04d}() -> int {{ {last} }}")
    return contract(" ".join(lines) + " view peek() -> int { return f0000(); }")


@pytest.fixture
def the_recursion_limit_python_starts_with():
    """Another test of the session may have imported py_ecc, which sets
    the limit to 100,000."""
    limit = sys.getrecursionlimit()
    sys.setrecursionlimit(1000)
    try:
        yield
    finally:
        sys.setrecursionlimit(limit)


@pytest.mark.parametrize("functions", [3, 40, 2000])
def test_the_calls_of_a_view_are_followed_to_any_depth(functions, the_recursion_limit_python_starts_with):
    """A chain longer than an execution goes, and longer than the Python
    stack: the search keeps its own queue."""
    last = f"f{functions - 1:04d}"
    assert errors(chain_of(functions, "n = n + 1; return n;")) == [
        ("view peek", f"view function cannot mutate storage field 'n' (assigned in '{last}', which it reaches by "
                      "calling 'f0000')")]
    assert errors(chain_of(functions, "return n;")) == []


WRITERS = {
    "two of its statements": ("internal w() { seen = 1; n = 2; }", "seen"),
    "a block of an if": ("internal w() { if (n > 0) { n = 0; } }", "n"),
    "a block of an else": ("internal w() { if (n > 0) { } else { seen = 0; } }", "seen"),
    "a block in a block": ("internal w() { if (n > 0) { if (n > 1) { let x: int = 1; n = x; } } }", "n"),
    "after a return": ("internal w() -> int { return n; seen = 1; }", "seen"),
}


@pytest.mark.parametrize("function, field", WRITERS.values(), ids=list(WRITERS))
def test_a_function_writes_when_any_of_its_statements_assigns_a_storage_field(function, field):
    """Wherever the statement stands, and whether an execution would reach
    it or not. The error names the first field the function assigns."""
    code = contract(function + " view peek() -> int { w(); return n; }")
    assert errors(code) == [
        ("view peek", f"view function cannot mutate storage field {field!r} (assigned in 'w', which it calls)")]


HELPERS = 'internal same(x: int) -> int { return x; } internal label(x: int) -> string { return "no"; } '
CALL_SITES = {       # the body of a view that calls `bump`, and a storage with which an execution reaches the call
    "a let": ("let x: int = bump(); return x;", {"n": 0, "seen": 0}),
    "an assignment to a local": ("let x: int = 0; x = bump(); return x;", {"n": 0, "seen": 0}),
    "a return": ("return bump();", {"n": 0, "seen": 0}),
    "its last expression": ("bump()", {"n": 0, "seen": 0}),
    "an expression that is a statement": ("bump(); return n;", {"n": 0, "seen": 0}),
    "the condition of a require": ("require bump() > 0; return n;", {"n": 0, "seen": 0}),
    "the message of a require": ("require n >= 0 with label(bump()); return n;", {"n": -1, "seen": 0}),
    "the condition of an if": ("if (bump() > 0) { return 1; } return n;", {"n": 0, "seen": 0}),
    "a block of an if": ("if (n > 0) { return bump(); } return n;", {"n": 1, "seen": 0}),
    "a block of an else": ("if (n > 0) { return n; } else { return bump(); } return 0;", {"n": 0, "seen": 0}),
    "an argument of a call": ("return same(same(bump()));", {"n": 0, "seen": 0}),
    "an operand": ("return 1 + -bump();", {"n": 0, "seen": 0}),
    "the operand of a negation": ("if (!(bump() > 0)) { return 0; } return n;", {"n": 0, "seen": 0}),
}


@pytest.mark.parametrize("body, storage", CALL_SITES.values(), ids=list(CALL_SITES))
def test_a_call_of_a_view_is_followed_wherever_it_stands(body, storage):
    code = contract(WRITES + HELPERS + "view peek() -> int { " + body + " }")
    assert errors(code) == [("view peek", CALLS)]
    reading = contract(READS + HELPERS + "view peek() -> int { " + body.replace("bump()", "twice()") + " }")
    assert errors(reading) == []


def test_control_a_function_that_assigns_its_parameters_and_its_locals_does_not_write():
    code = contract("internal next(x: int) -> int { x = x + 1; let y: int = x; y = y + n; return y; } "
                    "view peek(by: int) -> int { let total: int = n; total = total + by; by = next(total); "
                    "if (by > 0) { let more: int = 1; more = more + by; total = more; } return total; }")
    assert errors(code) == []
    assert interpret_view(code, {"n": 5, "seen": 0}, "peek", {"by": 2}) == 14
    assert interpret_origination(code, None) == EMPTY


def test_a_view_that_calls_a_view_that_writes_is_refused_too():
    code = contract("view inner() -> int { n = n + 1; return n; } view outer() -> int { return inner(); }")
    assert errors(code) == [
        ("view inner", "view function cannot mutate storage field 'n'"),
        ("view outer", "view function cannot mutate storage field 'n' (assigned in 'inner', which it calls)")]


def test_every_view_on_the_way_to_a_function_that_writes_is_refused():
    code = contract("view outer() -> int { return inner(); } view inner() -> int { return bump(); } " + WRITES
                    + "view apart() -> int { return n; }")
    assert errors(code) == [
        ("view outer", "view function cannot mutate storage field 'n' (assigned in 'bump', which it reaches by "
                       "calling 'inner')"),
        ("view inner", CALLS)]


def test_each_call_of_a_view_that_reaches_a_function_that_writes_is_named_once():
    """Two calls of one function are one call to remove. A function that
    is reached by two ways is named for each call that leads to it."""
    twice = contract(WRITES + READS + "view peek() -> int { return bump() + twice() + bump(); }")
    assert errors(twice) == [("view peek", CALLS)]
    diamond = contract("internal base() -> int { seen = seen + 1; return seen; } "
                       "internal left() -> int { return base(); } internal right() -> int { return base() + 1; } "
                       "view peek() -> int { return right() + left(); }")
    assert errors(diamond) == [
        ("view peek", "view function cannot mutate storage field 'seen' (assigned in 'base', which it reaches by "
                      "calling 'left')"),
        ("view peek", "view function cannot mutate storage field 'seen' (assigned in 'base', which it reaches by "
                      "calling 'right')")]


def test_the_calls_of_a_view_are_named_in_the_alphabetical_order_of_the_functions_called():
    """Not in the order of a hash table, which changes from one process
    to the next."""
    names = ["kappa", "beta", "omega", "alpha", "zeta", "gamma", "theta", "delta", "eta", "iota", "mu"]
    code = contract(" ".join(f"internal {name}() {{ n = n + 1; }}" for name in names)
                    + " view peek() -> int { " + " ".join(f"{name}();" for name in names) + " return n; }")
    assert errors(code) == [
        ("view peek", f"view function cannot mutate storage field 'n' (assigned in '{name}', which it calls)")
        for name in sorted(names)]


CHILD = r'''
import sys
sys.path.insert(0, sys.argv[1])
from kern.skald.typecheck import type_check
print("\n".join(str(error) for error in type_check(sys.argv[2])))
'''


def test_the_errors_are_the_same_in_every_process():
    """Each in a process of its own, with another seed for its hash tables:
    the calls of a function are kept in a set."""
    names = ["kappa", "beta", "omega", "alpha", "zeta", "gamma", "theta", "delta", "eta", "iota", "mu"]
    code = contract(" ".join(f"internal {name}() {{ n = n + 1; }}" for name in names)
                    + " internal all() { " + " ".join(f"{name}();" for name in names) + " }"
                    + " view first() -> int { " + " ".join(f"{name}();" for name in names) + " return n; }"
                    + " view second() -> int { all(); return n; }")
    said = []
    for seed in ("0", "1", "2", "3"):
        done = subprocess.run([sys.executable, "-B", "-c", CHILD, str(ROOT), code], capture_output=True, text=True,
                              timeout=120, env={**os.environ, "PYTHONHASHSEED": seed})
        assert done.returncode == 0, done.stderr[-2000:]
        said.append(done.stdout.splitlines())
    assert said[0] == [str(error) for error in type_check(code)] and len(said[0]) == len(names) + 1
    assert said[1:] == [said[0]] * 3
    assert said[0][-1] == ("[view second] view function cannot mutate storage field 'n' (assigned in 'kappa', "
                           "which it reaches by calling 'all')")


def test_a_function_that_writes_and_calls_another_that_writes_is_named_for_its_own_field():
    code = contract("internal log() { seen = seen + 1; } internal audit() { log(); n = 0; } "
                    "view peek() -> int { audit(); log(); return n; }")
    assert errors(code) == [
        ("view peek", "view function cannot mutate storage field 'n' (assigned in 'audit', which it calls)"),
        ("view peek", "view function cannot mutate storage field 'seen' (assigned in 'log', which it calls)")]


def test_the_search_starts_from_every_function_that_writes():
    code = contract("internal one() { n = 1; } internal two() { seen = 2; } internal three() { n = 3; } "
                    "internal by_two() { two(); } internal by_three() { three(); } "
                    "view first() -> int { by_two(); return n; } view second() -> int { by_three(); return n; }")
    assert errors(code) == [
        ("view first", "view function cannot mutate storage field 'seen' (assigned in 'two', which it reaches by "
                       "calling 'by_two')"),
        ("view second", "view function cannot mutate storage field 'n' (assigned in 'three', which it reaches by "
                        "calling 'by_three')")]


def test_a_call_to_a_function_that_is_not_declared_is_refused_by_its_own_rule():
    """And the calls to the functions that are declared are still followed."""
    code = contract(WRITES + "view peek() -> int { return missing() + bump(); }")
    assert errors(code) == [("view peek", "call to unknown function 'missing'"), ("view peek", CALLS)]


def test_a_view_that_calls_an_entry_point_is_refused_for_the_call_and_for_what_it_reaches():
    code = contract("entry mutate() { n = n + 1; } view peek() -> int { mutate(); return n; }")
    assert errors(code) == [
        ("view peek", "cannot call entry 'mutate' from expression"),
        ("view peek", "view function cannot mutate storage field 'n' (assigned in 'mutate', which it calls)")]


def test_the_search_ends_on_functions_that_call_each_other_in_a_circle():
    """Recursion is refused by its own rule. The rule on views still says
    what each view reaches, after it."""
    code = contract("view a() -> int { return b(); } internal b() -> int { n = n + 1; return c(); } "
                    "internal c() -> int { return a(); } view d() -> int { return d(); }")
    said = errors(code)
    assert [where for where, _ in said] == ["contract", "contract", "view a"]
    assert "call cycle: a -> b -> c -> a" in said[0][1] and "call cycle: d -> d" in said[1][1]
    assert said[2][1] == "view function cannot mutate storage field 'n' (assigned in 'b', which it calls)"


def test_control_the_rule_is_on_views_and_on_nothing_else():
    """An entry point and an internal function reach what they want."""
    code = contract(WRITES + READS + "internal step() -> int { return bump() + twice(); } "
                    "entry go() { seen = step(); } entry direct() { n = bump(); } "
                    "view peek() -> int { return twice(); } invariant kept { twice() >= 0 }")
    assert errors(code) == []
    assert call(code, {"n": 2, "seen": 0}, "go") == {"n": 3, "seen": 9}


# ---------------------------------------------------------------------------
# 2. The interpreter, given a code that the type checker has not seen
# ---------------------------------------------------------------------------

def test_control_a_call_and_a_view_run_a_code_whose_types_were_not_checked():
    """This is how the tests of this part give a contract to the
    interpreter alone: only an origination checks the types."""
    mistyped = contract('entry set() { n = "x"; } view get() -> int { return n; }')
    assert errors(mistyped) == [("entry set", "cannot assign string to n of type int")]
    with pytest.raises(SkaldError, match="^type errors in contract:"):
        interpret_origination(mistyped, None)
    with pytest.raises(SkaldError, match=r"^storage\.n: expected int, got str$"):     # the execution went that far
        call(mistyped, EMPTY, "set")
    assert interpret_view(mistyped, {"n": 5, "seen": 0}, "get", None) == 5


def test_a_view_that_calls_an_internal_function_that_writes_fails_when_it_runs():
    assert errors(VIEW_CALLS_A_WRITER) != []
    storage = dict(EMPTY)
    with pytest.raises(SkaldError) as refusal:
        interpret_view(VIEW_CALLS_A_WRITER, storage, "peek", None)
    assert str(refusal.value) == WHILE_A_VIEW_RUNS
    assert storage == EMPTY


def test_a_view_that_reaches_a_function_that_writes_two_calls_down_fails_when_it_runs():
    assert errors(VIEW_REACHES_A_WRITER) != []
    storage = dict(EMPTY)
    with pytest.raises(SkaldError) as refusal:
        interpret_view(VIEW_REACHES_A_WRITER, storage, "peek", None)
    assert str(refusal.value) == WHILE_A_VIEW_RUNS
    assert storage == EMPTY


def test_an_entry_that_calls_a_view_that_writes_fails():
    """Called from an entry point, a view is still a view."""
    assert errors(ENTRY_CALLS_THE_VIEW) != []
    storage = dict(EMPTY)
    with pytest.raises(SkaldError) as refusal:
        call(ENTRY_CALLS_THE_VIEW, storage, "look")
    assert str(refusal.value) == WHILE_A_VIEW_RUNS
    assert storage == EMPTY


@pytest.mark.parametrize("body, storage", CALL_SITES.values(), ids=list(CALL_SITES))
def test_a_view_fails_wherever_the_call_that_writes_stands(body, storage):
    code = contract(WRITES + HELPERS + "view peek() -> int { " + body + " }")
    given = dict(storage)
    with pytest.raises(SkaldError) as refusal:
        interpret_view(code, given, "peek", None)
    assert str(refusal.value) == WHILE_A_VIEW_RUNS
    assert given == storage
    reading = contract(READS + HELPERS + "view peek() -> int { " + body.replace("bump()", "twice()") + " }")
    if "with label" in body:                   # the message of a `require` that refuses
        with pytest.raises(SkaldError, match="^require: no$"):
            interpret_view(reading, given, "peek", None)
    elif "require" not in body:
        assert type(interpret_view(reading, given, "peek", None)) is int


def test_control_an_entry_that_calls_an_internal_function_that_writes_runs_as_before():
    storage = dict(EMPTY)
    assert call(ENTRY_CALLS_A_WRITER, storage, "go") == {"n": 1, "seen": 1}
    assert call(ENTRY_CALLS_A_WRITER, {"n": 41, "seen": 0}, "go") == {"n": 42, "seen": 42}
    assert storage == EMPTY


def test_control_a_view_that_calls_an_internal_function_that_reads_runs():
    storage = {"n": 5, "seen": 0}
    assert interpret_view(VIEW_CALLS_A_READER, storage, "peek", None) == 10
    assert storage == {"n": 5, "seen": 0}
    called = contract(READS + "view peek() -> int { return twice(); } entry look() { seen = peek(); }")
    assert call(called, storage, "look") == {"n": 5, "seen": 10}


def test_a_view_that_assigns_a_storage_field_itself_fails_when_it_runs():
    code = contract("view peek() -> int { n = n + 1; return n; } entry look() { seen = peek(); }")
    for run in (lambda: interpret_view(code, EMPTY, "peek", None), lambda: call(code, EMPTY, "look")):
        with pytest.raises(SkaldError) as refusal:
            run()
        assert str(refusal.value) == WHILE_A_VIEW_RUNS


def test_a_view_called_from_an_internal_function_of_an_entry_is_still_a_view():
    code = contract(WRITES + "view peek() -> int { return bump(); } internal relay() -> int { return peek(); } "
                    "entry look() { seen = relay(); }")
    with pytest.raises(SkaldError) as refusal:
        call(code, EMPTY, "look")
    assert str(refusal.value) == WHILE_A_VIEW_RUNS


def test_a_view_called_from_an_invariant_is_still_a_view():
    code = contract(WRITES + "view peek() -> int { return bump(); } invariant watched { peek() > 0 } "
                    "entry rest() { seen = seen + 1; }")
    storage = dict(EMPTY)
    with pytest.raises(SkaldError) as refusal:
        call(code, storage, "rest")
    assert str(refusal.value) == WHILE_A_VIEW_RUNS
    assert storage == EMPTY


def test_control_once_a_view_has_returned_its_caller_writes_as_before():
    code = contract(WRITES + READS + "view peek() -> int { return twice(); } "
                    "entry look() { seen = peek(); n = n + 1; seen = seen + bump(); }")
    assert call(code, {"n": 5, "seen": 0}, "look") == {"n": 7, "seen": 17}
    watched = code.replace("entry look", "invariant kept { peek() >= 0 } entry look")
    assert call(watched, {"n": 5, "seen": 0}, "look") == {"n": 7, "seen": 17}
    assert call(watched, {"n": 7, "seen": 17}, "look") == {"n": 9, "seen": 23}


def test_a_view_is_still_running_when_a_view_it_called_has_returned():
    code = contract(WRITES + "view inner() -> int { return n; } "
                    "view outer() -> int { let before: int = inner(); return before + bump(); }")
    with pytest.raises(SkaldError) as refusal:
        interpret_view(code, EMPTY, "outer", None)
    assert str(refusal.value) == "view outer cannot mutate storage field 'n'"


def test_a_view_is_still_running_when_an_internal_function_it_called_has_returned():
    code = contract(WRITES + READS + "view peek() -> int { let before: int = twice(); return before + bump(); }")
    with pytest.raises(SkaldError) as refusal:
        interpret_view(code, EMPTY, "peek", None)
    assert str(refusal.value) == WHILE_A_VIEW_RUNS


def test_the_refusal_names_the_view_that_was_called_last():
    code = contract(WRITES + "view inner() -> int { return bump(); } view outer() -> int { return inner(); } "
                    "entry look() { seen = outer(); }")
    for run in (lambda: interpret_view(code, EMPTY, "outer", None), lambda: call(code, EMPTY, "look")):
        with pytest.raises(SkaldError) as refusal:
            run()
        assert str(refusal.value) == "view inner cannot mutate storage field 'n'"


def test_the_interpreter_refuses_the_assignment_and_not_the_call():
    """The type checker reads the code: it refuses a view that calls a
    function that assigns a field in a branch. The interpreter refuses
    what an execution reaches: the same function, called from a view, runs
    as long as it does not take that branch."""
    code = contract("internal maybe(really: bool) -> int { if (really) { seen = seen + 1; } return n; } "
                    "view calm() -> int { return maybe(false); } view eager() -> int { return maybe(true); }")
    assert [where for where, _ in errors(code)] == ["view calm", "view eager"]
    storage = {"n": 5, "seen": 0}
    assert interpret_view(code, storage, "calm", None) == 5
    with pytest.raises(SkaldError) as refusal:
        interpret_view(code, storage, "eager", None)
    assert str(refusal.value) == "view eager cannot mutate storage field 'seen'"
    assert storage == {"n": 5, "seen": 0}


def test_the_refusal_comes_before_the_check_of_the_value():
    """A code that no type check has seen assigns a text to an integer
    field. From an entry point, the execution fails for the value. While a
    view runs, it fails for the assignment: the value is not looked at."""
    code = contract('internal wrong() -> int { n = "text"; return 0; } view peek() -> int { return wrong(); } '
                    "entry go() { seen = wrong(); }")
    assert errors(code) != []
    with pytest.raises(SkaldError, match=r"^storage\.n: expected int, got str$"):
        call(code, EMPTY, "go")
    with pytest.raises(SkaldError) as refusal:
        interpret_view(code, EMPTY, "peek", None)
    assert str(refusal.value) == WHILE_A_VIEW_RUNS


def test_control_a_view_assigns_what_is_not_storage():
    """A parameter and a local, in the view and in the functions it calls.
    A code that no type check has seen may give a parameter the name of a
    field: the parameter is what the assignment writes."""
    code = contract("internal next(x: int) -> int { x = x + 1; return x; } "
                    "view peek(by: int) -> int { let total: int = n; total = total + by; by = next(total); "
                    "return total + by; }")
    storage = {"n": 5, "seen": 0}
    assert interpret_view(code, storage, "peek", {"by": 2}) == 15
    shadowed = contract("view peek(n: int) -> int { n = n + 1; return n; } entry look() { seen = peek(41); }")
    assert errors(shadowed) != []
    assert interpret_view(shadowed, storage, "peek", {"n": 41}) == 42
    assert call(shadowed, storage, "look") == {"n": 5, "seen": 42}
    assert storage == {"n": 5, "seen": 0}


# ---------------------------------------------------------------------------
# 3. A refusal leaves nothing in the storage
# ---------------------------------------------------------------------------

def running(code: str, storage: dict):
    """The interpreter at work on `storage` itself, and the functions of `code`."""
    tree = parse(code)
    return skald._Interp(tree, storage, ctx={"sender": SOMEONE, "amount": 0, "self": ITSELF, "balance": 0}), tree


def test_the_refusal_comes_before_the_assignment():
    """On the storage the interpreter works on, where an entry writes in
    place: the execution fails with nothing written there."""
    for code, name in ((VIEW_CALLS_A_WRITER, "peek"), (VIEW_REACHES_A_WRITER, "peek"), (ENTRY_CALLS_THE_VIEW, "look")):
        storage = dict(EMPTY)
        interpreter, tree = running(code, storage)
        with pytest.raises(SkaldError) as refusal:
            interpreter._call(tree.functions[name], [])
        assert str(refusal.value) == WHILE_A_VIEW_RUNS
        assert storage == EMPTY, code


def test_control_an_entry_writes_in_place_the_storage_the_interpreter_works_on():
    storage = dict(EMPTY)
    interpreter, tree = running(ENTRY_CALLS_A_WRITER, storage)
    interpreter._call(tree.functions["go"], [])
    assert storage == {"n": 1, "seen": 1}


def test_a_call_that_fails_in_a_view_leaves_nothing_of_what_its_entry_wrote_before():
    code = contract(WRITES + "view peek() -> int { return bump(); } "
                    "entry look() { seen = 7; n = 7; seen = peek(); }")
    storage = dict(EMPTY)
    with pytest.raises(SkaldError) as refusal:
        call(code, storage, "look")
    assert str(refusal.value) == WHILE_A_VIEW_RUNS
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
def test_a_creation_whose_view_reaches_a_function_that_writes_fails_and_pays_its_fee(code, said):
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


READING = contract(READS + "view peek() -> int { return twice(); } entry look() { seen = peek(); } "
                   "entry rest() { seen = seen + 1; }")
WRITING = contract(WRITES + "view peek() -> int { return bump(); } entry look() { seen = peek(); } "
                   "entry rest() { seen = seen + 1; }")


def test_a_call_that_writes_during_a_view_fails_pays_its_fee_and_changes_nothing_else():
    """No origination puts this code in a state: the type checker refuses
    it. The state is written by hand, to show what a call does when the
    interpreter alone holds the rule. A call that writes during its view
    fails like any other operation that fails, and the contract is still
    called."""
    chain = new_chain()
    origination = make_origination(ALICE, READING, {"n": 5}, 0)
    next_block(chain, [origination])
    address = derive_contract_address(origination.hash())
    assert errors(WRITING) == [("view peek", CALLS)]
    before = copy.deepcopy(chain.state)
    before["contracts"][address]["code"] = WRITING

    looking = make_call(BOB, address, "look", {}, amount=3 * KRN, nonce=0)
    state = copy.deepcopy(before)
    result = apply_transaction(state, looking, baker=BAKER.address)
    assert not result.ok and result.error == WHILE_A_VIEW_RUNS
    assert state == charged(before, looking)                        # the amount of the call has not moved
    assert state["contracts"][address]["storage"] == {"n": 5, "seen": 0}
    assert state["balances"].get(address, 0) == 0

    resting = make_call(BOB, address, "rest", {}, amount=1 * KRN, nonce=1)
    result = apply_transaction(state, resting, baker=BAKER.address)
    assert result.ok and state["contracts"][address]["storage"] == {"n": 5, "seen": 1}
    assert state["balances"][address] == 1 * KRN


def test_control_a_contract_whose_view_reads_is_created_and_called_in_a_block():
    chain = new_chain()
    origination = make_origination(ALICE, READING, {"n": 5}, 0)
    next_block(chain, [origination])
    address = derive_contract_address(origination.hash())
    next_block(chain, [make_call(BOB, address, "look", {}, amount=3 * KRN, nonce=0),
                       make_call(BOB, address, "rest", {}, nonce=1)])
    assert chain.height == 2
    assert chain.state["contracts"][address]["storage"] == {"n": 5, "seen": 11}
    assert chain.state["balances"][address] == 3 * KRN
    assert interpret_view(READING, chain.state["contracts"][address]["storage"], "peek", None,
                          self_addr=address, balance=chain.state["balances"][address]) == 10


# ---------------------------------------------------------------------------
# 5. The pages and the heads of the two modules say the rule
# ---------------------------------------------------------------------------

def page(name: str) -> str:
    return " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())


def test_the_page_of_the_language_says_that_a_view_writes_nothing():
    classes = page("skald-language.md").split("## Function classes")[1].split("## Storage rules")[0]
    assert "externally callable, must not mutate storage, and declares the type of what it returns." in classes
    for sentence in (
        "A view writes nothing to storage, itself or through the functions it calls.",
        "The type checker refuses a view that assigns a storage field, and a view that calls a function that does, "
        "at any depth of calls ([typecheck.md](typecheck.md)): an internal function that assigns a storage field is "
        "called from entry points and from other internal functions, from no view and from no invariant.",
        "An execution holds the rule again, whatever the type checker saw of the code: while a view runs, an "
        "execution that reaches an assignment to a storage field fails like one whose `require` refuses, in "
        "whatever function the assignment stands and wherever the view was called from, alone, from an entry "
        "point or from an invariant.",
        "A view assigns its own parameters and locals, and so do the functions it calls.",
    ):
        assert sentence in classes, sentence


def test_the_page_of_the_type_checker_says_what_a_view_reaches():
    checker = page("typecheck.md")
    assert "| Views do not mutate storage | `view function cannot mutate storage field 'n'` |" in checker
    # The error the page gives is the one the checker gives for a view that calls a function that writes.
    assert CALLS == errors(VIEW_CALLS_A_WRITER)[0][1]
    assert f"| Views do not call a function that mutates storage, at any depth of calls | `{CALLS}` |" in checker
    distinction = checker.split("### View and entry distinction")[1].split("## Integration with origination")[0]
    for sentence in (
        "A `view` function must declare a return type, must not mutate storage, and its body's last expression "
        "must match the return type.",
        "An `internal` function may or may not mutate storage. One that does not can be called from any context "
        "within the same contract; one that does cannot be called from a `view` or from an invariant.",
        "A function mutates storage when one of its statements assigns a storage field, or when it calls a function "
        "that does.",
        "The checker follows the calls of each `view`, at any depth, and refuses every call of a view to such a "
        "function: the error names the field, the function that assigns it, and the function the view calls when "
        "it is another one.",
        "Assigning a parameter or a local is not mutating storage: a view does it, and so do the functions it calls.",
        "The check reads the code, not an execution: a view is refused even when the assignment it reaches stands "
        "in a branch that no call would take.",
        "The interpreter holds the same rule on what an execution reaches: while a view runs, an assignment to a "
        "storage field fails ([`skald-language.md`](skald-language.md), \"Function classes\").",
    ):
        assert sentence in distinction, sentence
    assert "it can be called from any context within the same contract" not in checker
    later = checker.split("## What's not in v0.2")[1].split("## Reference")[0]
    assert ("The checker follows one effect today, for one rule: which functions mutate storage, so that no view "
            "and no invariant calls one.") in later


def test_the_page_of_stability_names_the_third_change(monkeypatch):
    """After the two it names already, in the part of the language: what is
    not accepted any more, what an execution does, and what becomes of a
    contract created before. Then, once for every change the part names,
    what becomes of a block made before."""
    stability = page("api-stability.md").split("### 3.3 Skald language")[1].split("### 3.4")[0]
    assert ("**Stable**: existing contract source code that compiles in v1.0 will continue to compile in all "
            "v1.x.") in stability
    first, second, third, blocks = (stability.index(start) for start in (
        "One bound came to it:", "A second change came to it:", "A third change came to it:",
        "A node applies a block, whenever it was made,"))
    assert first < second < third < blocks
    for sentence in (
        "A third change came to it: a view writes nothing to storage, itself or through the functions it calls, "
        "and neither does an invariant ([`skald-language.md`](skald-language.md), \"Function classes\" and "
        "\"Invariants\").",
        "What is not accepted any more: a view or an invariant that calls a function that assigns a storage field, "
        "at any depth of calls.",
        "Such a contract is not created, even when the assignment stands in a branch that no call would take: the "
        "type checker reads the code, not an execution.",
        "An execution that reaches an assignment to a storage field while a view runs or while an invariant is "
        "checked fails.",
        "A contract created before is still read.",
        "A call to it fails when its execution reaches such an assignment, and each call checks the invariants: a "
        "contract whose invariant reaches one every time it is checked fails at every call, which still pays its "
        "fee, and nothing repairs it.",
    ):
        assert sentence in stability[third:blocks], sentence
    for sentence in (
        "A node applies a block, whenever it was made, with the rules of its own version, and refuses it when it "
        "does not reach the state the block names.",
        "A block made before is refused when one of its transactions did what the four changes above refuse: when "
        "it created a contract that is not created any more, or when it is a call that fails now and that changed "
        "the storage of the contract or paid it.",
        "A chain that holds such a block is not replayed with this version.",
        "A block that follows it is not refused for what its state keeps: when its transactions do with this "
        "version what they did, a node reaches the state it names from the state kept before it, which still keeps "
        "such a contract.",
    ):
        assert sentence in stability[blocks:], sentence
    # What the paragraph names is what the language does, for a view and for an invariant.
    watched = contract(WRITES + "invariant counted { bump() > 0 } entry rest() { seen = seen + 1; }")
    for code, entry in ((ENTRY_CALLS_THE_VIEW, "look"), (watched, "rest")):
        assert errors(code) != []
        with pytest.raises(SkaldError, match="cannot mutate storage field 'n'$"):
            call(code, EMPTY, entry)
    # A contract is refused for what its code reaches: no execution of this one writes.
    never = contract("internal maybe(really: bool) -> int { if (really) { n = n + 1; } return n; } "
                     "view peek() -> int { return maybe(false); }")
    assert interpret_view(never, EMPTY, "peek", None) == 0
    with pytest.raises(SkaldError, match="^type errors in contract:"):
        interpret_origination(never, None)
    # A block whose state keeps a contract that is not created any more. It is made with the type checker
    # silenced, which accepts that contract; a node that checks the types does not apply it.
    made = new_chain()
    genesis, start = made.blocks[0], copy.deepcopy(made.state)
    with monkeypatch.context() as silenced:
        silenced.setattr(typecheck, "type_check", lambda code: [])
        block = next_block(made, [make_origination(ALICE, ENTRY_CALLS_THE_VIEW, {"n": 3}, 0)])
    assert made.height == 1 and len(made.state["contracts"]) == 1
    replayed = Chain(genesis, start["validators"], initial_state=start)
    with pytest.raises(ValueError, match="state_root mismatch"):
        replayed.append(block)
    assert replayed.height == 0 and replayed.state["contracts"] == {}


def test_the_heads_of_the_two_modules_say_the_rule():
    interpreter = " ".join(skald.__doc__.split())
    assert ("A view writes nothing to storage, and neither does an invariant: the type checker refuses a view or "
            "an invariant that reaches an assignment to a storage field, and this interpreter refuses the "
            "assignment while a view runs or an invariant is checked.") in interpreter
    checker = " ".join(typecheck.__doc__.split())
    assert ("12. No `view` function assigns a storage field, and none calls a function that does, at any depth of "
            "calls (see `_check_read_only`).") in checker
    said = " ".join(interpret_view.__doc__.split())
    assert "The view writes nothing to storage" in said and "Storage is not modified." in said
    assert ("A view that the entry calls is still a view: while it runs, an assignment to a storage field fails "
            "the call.") in " ".join(interpret_call.__doc__.split())
