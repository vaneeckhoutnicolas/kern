# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""An operator takes operands of its type, and nothing else.

Two places hold the rule, and neither leans on the other:

- the type checker holds it on the types a code declares, before a contract
  is created. The call of a function that declares no type has no value:
  the checker refuses it wherever the code expects one, and reports it
  where it stands, like the error of any rule;
- the interpreter holds it on the values, in every execution. An operator
  looks at its operands before it computes: an operand that is not of its
  type fails the execution like a `require` that refuses. A boolean is not
  an integer, and nothing is converted.

An execution checks the rest of what it uses the same way: a condition is
a boolean, the message of a `require` that refuses is a text, and a call
names an entry point that the contract has and the parameters that the
entry point declares.

The reader names a word that it does not expect, and an execution a text
that it is given where an address is expected or as the name of an entry
point or of a view, in ASCII and by its first 64 characters.
"""
from __future__ import annotations

import copy
import json
import random
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

import kern.skald as skald
import kern.skald.typecheck as typecheck
from kern import transition
from kern.block import Block, BlockHeader, txs_merkle_root_hex
from kern.chain import Chain, apply_transaction, state_root_hex
from kern.consensus import propose_block
from kern.crypto import KernKeypair
from kern.skald import SkaldError, interpret_call, interpret_origination, interpret_view
from kern.skald.typecheck import type_check
from kern.transaction import make_call, make_origination

ROOT = Path(__file__).resolve().parent.parent
SOMEONE, ITSELF = "kn1" + "a" * 33, "kn1" + "c" * 33
INT_MIN, INT_MAX = -(2 ** 63), 2 ** 63 - 1

# What a value is for an execution: an integer, a boolean, a text, or none
# of them. An address is a text.
INT, BOOL, TEXT, NONE = "int", "bool", "text", "no value"
KIND = {"int": INT, "bool": BOOL, "string": TEXT, "address": TEXT}

# The table of the page, written here by hand: for each operator, the
# operands it takes and what it gives.
ARITHMETIC = {(INT, INT): INT}
ORDER = {(INT, INT): BOOL}
SAME = {(INT, INT): BOOL, (BOOL, BOOL): BOOL, (TEXT, TEXT): BOOL}
TAKES = {
    "+": {(INT, INT): INT, (TEXT, TEXT): TEXT},
    "-": ARITHMETIC, "*": ARITHMETIC, "/": ARITHMETIC, "%": ARITHMETIC,
    "<": ORDER, ">": ORDER, "<=": ORDER, ">=": ORDER,
    "==": SAME, "!=": SAME,
    "&&": {(BOOL, BOOL): BOOL}, "||": {(BOOL, BOOL): BOOL},
}
UNARY = {"-": (INT, INT), "!": (BOOL, BOOL)}
LAZY = ("&&", "||")          # they look at their left operand first


def kind(value) -> str:
    """What `value` is for an execution, said here without the interpreter."""
    if type(value) is bool:
        return BOOL
    if type(value) is int:
        return INT
    if isinstance(value, str):
        return TEXT
    return NONE


def given(expression: str, returns: str = "int", **fields):
    """What a view returns for `expression`, on a storage whose fields hold
    `fields`. The code is given to the interpreter as it is: no type check
    comes first, and a field holds whatever the storage gives it."""
    declared = "".join(f"{name}: int, " for name in fields) or "n: int, "
    code = f"contract C {{ storage {{ {declared}}} view v() -> {returns} {{ return {expression}; }} }}"
    return interpret_view(code, dict(fields), "v", None)


def refusal(action) -> str:
    """The text of the error that `action` fails with."""
    with pytest.raises(SkaldError) as refused:
        action()
    return str(refused.value)


def call(code: str, storage: dict, entry: str = "go", params=None, **context) -> dict:
    """The storage after `entry(params)`, called by SOMEONE with no amount.
    The code is given to the interpreter as it is: no type check comes first."""
    return interpret_call(code, storage, entry, params,
                          **{"sender": SOMEONE, "amount": 0, "self_addr": ITSELF, **context})


def page(name: str) -> str:
    """A page, its spaces made one."""
    return " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())


# ---------------------------------------------------------------------------
# 1. One table, held in two places
# ---------------------------------------------------------------------------

def checked(rules: dict) -> dict:
    """A table of the type checker, said on what its types are for an execution."""
    return {operator: {tuple(KIND[type_] for type_ in row[:-1]): KIND[row[-1]] for row in rows}
            for operator, rows in rules.items()}


def test_the_interpreter_and_the_type_checker_hold_the_table_of_the_page():
    assert {operator: set(pairs) for operator, pairs in skald._OPERANDS.items()} == {
        operator: set(row) for operator, row in TAKES.items()}
    assert skald._UNARY_OPERANDS == {operator: operand for operator, (operand, _) in UNARY.items()}
    assert checked(typecheck._BINOP_RULES) == TAKES
    assert checked(typecheck._UNARY_RULES) == {operator: {(operand,): result}
                                               for operator, (operand, result) in UNARY.items()}
    # Every operator of the reader is in the table, and no other word.
    words = set(skald._Parser._PREC) | {"!"}
    assert words == set(TAKES) | set(UNARY) and set(TAKES) | set(UNARY) <= set(skald.OPERATORS)


def test_control_the_type_checker_tells_a_string_from_an_address():
    """The two are texts for an execution, and two types for the checker:
    it joins two strings, and compares two values of one type."""
    rules = typecheck._BINOP_RULES
    assert [row[:2] for row in rules["+"]] == [("int", "int"), ("string", "string")]
    for operator in ("==", "!="):
        assert [row[:2] for row in rules[operator]] == [(type_, type_) for type_ in ("int", "bool", "string",
                                                                                   "address")]
    wrong = "contract C { storage { n: int, who: address, label: string, same: bool, } entry go() { BODY } }"
    for body, said in (("label = who + label;", "+ not defined on (address, string)"),
                       ("label = who + who;", "+ not defined on (address, address)"),
                       ("same = who == label;", "== not defined on (address, string)"),
                       ("same = label != who;", "!= not defined on (string, address)")):
        assert [error.detail for error in type_check(wrong.replace("BODY", body))] == [said]


WELL_TYPED = ("contract C { storage { n: int, flag: bool, label: string, who: address, } "
              "entry go(a: int, b: int) { n = a + b * 2 - a / 3 % 5; flag = a < b || !(a >= b) && n != 0; "
              "label = label + \"x\"; flag = who == sender; n = -n; } }")
MIXED = "contract C { storage { n: int, } entry go() { n = 1 + true; } }"


def test_neither_place_leans_on_the_other(monkeypatch):
    """The interpreter refuses an operand with the table of the checker
    emptied, and the checker refuses a type with that of the interpreter
    emptied: each one holds the rule with a table of its own."""
    storage = {"n": 0, "flag": False, "label": "", "who": SOMEONE}
    after = call(WELL_TYPED, storage, params={"a": 7, "b": 2})
    with monkeypatch.context() as without:
        without.setattr(typecheck, "_BINOP_RULES", {})
        without.setattr(typecheck, "_UNARY_RULES", {})
        assert type_check(WELL_TYPED) != []
        assert call(WELL_TYPED, storage, params={"a": 7, "b": 2}) == after
        assert refusal(lambda: call(MIXED, {"n": 0})) == "+ not defined on (int, bool)"
    with monkeypatch.context() as without:
        without.setattr(skald, "_OPERANDS", {operator: () for operator in TAKES})
        without.setattr(skald, "_UNARY_OPERANDS", {operator: NONE for operator in UNARY})
        assert type_check(WELL_TYPED) == []
        assert [error.detail for error in type_check(MIXED)] == ["+ not defined on (int, bool)"]
        assert refusal(lambda: call(WELL_TYPED, storage, params={"a": 7, "b": 2})) == "* not defined on (int, int)"
    assert after == {"n": -9, "flag": True, "label": "x", "who": SOMEONE}


# ---------------------------------------------------------------------------
# 2. An operator computes with operands of its type
# ---------------------------------------------------------------------------

COMPUTED = [
    ("a + b", 2, 3, 5), ("a + b", INT_MAX, -1, INT_MAX - 1), ("a + b", "ab", "cd", "abcd"), ("a + b", "", "", ""),
    ("a + b", SOMEONE, "x", SOMEONE + "x"), ("a + b", "\u00e9", "\U0001e030", "\u00e9\U0001e030"),
    ("a - b", 2, 3, -1), ("a - b", INT_MIN, -1, INT_MIN + 1),
    ("a * b", 6, -7, -42), ("a * b", 0, INT_MIN, 0),
    ("a / b", -7, 2, -4), ("a / b", 7, -2, -4), ("a / b", INT_MIN, 1, INT_MIN),
    ("a % b", -7, 2, 1), ("a % b", 7, -2, -1), ("a % b", 7, 7, 0),
    ("a < b", 1, 2, True), ("a < b", 2, 2, False), ("a > b", INT_MAX, INT_MIN, True), ("a > b", 1, 2, False),
    ("a <= b", 2, 2, True), ("a <= b", 3, 2, False), ("a >= b", 2, 2, True), ("a >= b", -3, 2, False),
    ("a == b", 7, 7, True), ("a == b", 7, 8, False), ("a == b", True, True, True), ("a == b", True, False, False),
    ("a == b", "x", "x", True), ("a == b", "x", "X", False), ("a == b", SOMEONE, ITSELF, False),
    ("a != b", 7, 7, False), ("a != b", False, True, True), ("a != b", "", "", False), ("a != b", "\u00e9", "e", True),
    ("a && b", True, True, True), ("a && b", True, False, False), ("a && b", False, True, False),
    ("a || b", False, False, False), ("a || b", False, True, True), ("a || b", True, False, True),
    ("-a", 7, None, -7), ("-a", INT_MAX, None, -INT_MAX), ("-a", 0, None, 0),
    ("!a", True, None, False), ("!a", False, None, True),
]


@pytest.mark.parametrize("expression, a, b, result", COMPUTED, ids=repr)
def test_control_an_operator_computes_with_operands_of_its_type(expression, a, b, result):
    returns = {INT: "int", BOOL: "bool", TEXT: "string"}[kind(result)]
    computed = given(expression, returns, a=a, b=b)
    assert computed == result and type(computed) is type(result)


def test_control_every_row_of_the_table_is_computed():
    """The cases above hold each operator on each pair of operands it takes."""
    seen = {(expression.split()[1], kind(a), kind(b)) for expression, a, b, _ in COMPUTED if b is not None}
    assert seen == {(operator, *pair) for operator, row in TAKES.items() for pair in row}
    assert {(expression[0], kind(a)) for expression, a, b, _ in COMPUTED if b is None} == {
        (operator, operand) for operator, (operand, _) in UNARY.items()}


# ---------------------------------------------------------------------------
# 3. An operand that is not of its type fails the execution
# ---------------------------------------------------------------------------

SAMPLES = [0, 7, INT_MIN, True, False, "", "ab", "%d", SOMEONE, None, 1.5, [1], {"k": 1}]


@pytest.mark.parametrize("operator", [operator for operator in TAKES if operator not in LAZY])
def test_an_operator_refuses_every_pair_of_operands_that_is_not_its_own(operator):
    refused = 0
    for a in SAMPLES:
        for b in SAMPLES:
            if (kind(a), kind(b)) in TAKES[operator]:
                continue
            said = refusal(lambda: given(f"a {operator} b", "bool", a=a, b=b))
            assert said == f"{operator} not defined on ({kind(a)}, {kind(b)})", (a, b)
            refused += 1
    assert refused == len(SAMPLES) ** 2 - sum(
        (kind(a), kind(b)) in TAKES[operator] for a in SAMPLES for b in SAMPLES) > 100


@pytest.mark.parametrize("operator", LAZY)
def test_a_boolean_operator_refuses_what_is_not_a_boolean_and_looks_at_its_left_operand_first(operator):
    """The left operand decides alone when it can. When it is not a
    boolean the right one is not evaluated: the error says so."""
    decides = operator == "||"
    for a in SAMPLES:
        for b in SAMPLES:
            if kind(a) != BOOL:
                said = refusal(lambda: given(f"a {operator} b", "bool", a=a, b=b))
                assert said == f"{operator} not defined on ({kind(a)}, not evaluated)", (a, b)
            elif a is decides:
                assert given(f"a {operator} b", "bool", a=a, b=b) is decides
            elif kind(b) != BOOL:
                said = refusal(lambda: given(f"a {operator} b", "bool", a=a, b=b))
                assert said == f"{operator} not defined on (bool, {kind(b)})", (a, b)
            else:
                assert given(f"a {operator} b", "bool", a=a, b=b) is b
    # What the left operand refuses, the right one never runs: its function is not called.
    code = ("contract C { storage { n: int, a: int, } internal count() -> bool { n = n + 1; return true; } "
            f"entry go() {{ let seen: bool = a {operator} count(); }} }}")
    assert call(code, {"n": 0, "a": not decides}) == {"n": 1, "a": not decides}
    assert call(code, {"n": 0, "a": decides}) == {"n": 0, "a": decides}
    assert refusal(lambda: call(code, {"n": 0, "a": 1})) == f"{operator} not defined on (int, not evaluated)"


@pytest.mark.parametrize("operator", list(UNARY))
def test_a_prefix_operator_refuses_an_operand_that_is_not_its_own(operator):
    refused = 0
    for a in SAMPLES:
        if kind(a) == UNARY[operator][0]:
            continue
        assert refusal(lambda: given(f"{operator}a", "bool", a=a)) == f"unary {operator} not defined on {kind(a)}", a
        refused += 1
    assert refused >= 9


def test_a_boolean_is_not_an_integer_for_an_operator_and_an_integer_is_not_a_boolean():
    """Python counts `True` and `False` among its integers, and takes any
    value for a condition. A contract does neither."""
    for expression, a, b, said in (
            ("a + b", True, 1, "+ not defined on (bool, int)"), ("a + b", 1, True, "+ not defined on (int, bool)"),
            ("a + b", True, True, "+ not defined on (bool, bool)"), ("a * b", False, 7, "* not defined on (bool, int)"),
            ("a < b", False, True, "< not defined on (bool, bool)"),
            ("a == b", True, 1, "== not defined on (bool, int)"),
            ("a == b", 0, False, "== not defined on (int, bool)"), ("a != b", 1, True, "!= not defined on (int, bool)"),
            ("a && b", 1, True, "&& not defined on (int, not evaluated)"),
            ("a || b", 0, True, "|| not defined on (int, not evaluated)"),
            ("a && b", True, 1, "&& not defined on (bool, int)"), ("a || b", False, 0, "|| not defined on (bool, int)"),
            ("-a", True, None, "unary - not defined on bool"), ("!a", 0, None, "unary ! not defined on int"),
            ("!a", 1, None, "unary ! not defined on int"), ("!a", "", None, "unary ! not defined on text")):
        assert refusal(lambda: given(expression, "bool", a=a, b=b)) == said


def test_what_an_operator_says_of_an_operand_is_short_in_ascii_and_does_not_write_the_value():
    """The same text whatever the value holds, and under every version of
    Python: it is written here."""
    long = "\U0001e030" * 1024                          # 4,096 bytes, the longest text an expression gives
    for a in ("%r", "%3000000d", "\U0001e030", "\x00\x1b[2J", long, "true", "1"):
        for expression, b, said in (("a % b", 1, "% not defined on (text, int)"),
                                    ("a % b", "\u2ffc", "% not defined on (text, text)"),
                                    ("a * b", 4096, "* not defined on (text, int)"),
                                    ("b * a", 4096, "* not defined on (int, text)"),
                                    ("a - b", long, "- not defined on (text, text)"),
                                    ("a < b", "b", "< not defined on (text, text)"),
                                    ("a + b", None, "+ not defined on (text, no value)"),
                                    ("-a", None, "unary - not defined on text")):
            text = refusal(lambda: given(expression, "bool", a=a, b=b))
            assert text == said and text.isascii() and len(text) <= 48


def test_a_division_or_a_remainder_by_zero_fails_with_a_text_of_the_language():
    assert refusal(lambda: given("a / b", a=1, b=0)) == "division by zero"
    assert refusal(lambda: given("a % b", a=1, b=0)) == "remainder by zero"
    assert refusal(lambda: given("a / b", a=INT_MIN, b=0)) == "division by zero"
    assert refusal(lambda: given("a % b", a=0, b=0)) == "remainder by zero"
    # The operands are looked at first: what is not an integer is not divided.
    assert refusal(lambda: given("a / b", a="x", b=0)) == "/ not defined on (text, int)"
    assert refusal(lambda: given("a % b", a=1, b=False)) == "% not defined on (int, bool)"


class Word(str):
    """A text, of a class of its own."""


class Count(int):
    """An integer of a class of its own: no value takes the type `int` but an integer itself."""


TAKEN = "contract Taken { storage { n: int, flag: bool, label: string, } " \
        "entry number(a: int) { n = a + a; } entry truth(a: bool) { flag = a == a && a; } " \
        "entry text(a: string) { label = a + a; } }"


def test_what_a_type_takes_is_what_the_operators_of_that_type_take():
    """A value that passes the check of a parameter is an operand for the
    operators of its type, and what that check refuses is no operand."""
    blank = {"n": 0, "flag": False, "label": ""}
    for entry, a, after in (("number", 7, {"n": 14}), ("truth", True, {"flag": True}),
                            ("text", "ab", {"label": "abab"}), ("text", Word("ab"), {"label": "abab"})):
        assert call(TAKEN, dict(blank), entry, {"a": a}) == {**blank, **after}
    assert refusal(lambda: call(TAKEN, dict(blank), "number", {"a": Count(7)})) == "number(a): expected int, got Count"
    assert refusal(lambda: call(TAKEN, dict(blank), "number", {"a": True})) == "number(a): expected int, got bool"
    # The same values, read in a storage that no check has looked at.
    assert given("a + b", "string", a=Word("ab"), b="cd") == "abcd"
    assert refusal(lambda: given("a + b", a=Count(7), b=1)) == "+ not defined on (no value, int)"
    assert refusal(lambda: given("-a", a=Count(7))) == "unary - not defined on no value"


def test_an_operator_that_the_table_does_not_hold_is_refused():
    """No code that the reader reads holds one: the reader knows the
    operators of the table, and no other."""
    assert refusal(lambda: skald._binop("^", 1, 2)) == "unknown binop: ^"
    assert refusal(lambda: skald._unary("~", 1)) == "unknown unary: ~"


def test_control_a_result_that_leaves_its_bound_fails_as_before():
    for expression, a, b in (("a + b", INT_MAX, 1), ("a - b", INT_MIN, 1), ("a * b", INT_MAX, INT_MAX),
                             ("a / b", INT_MIN, -1), ("-a", INT_MIN, None)):
        assert refusal(lambda: given(expression, a=a, b=b)).startswith("an integer is 64 bits")
    half = "x" * 2048
    assert given("a + b", "string", a=half, b=half) == half * 2
    assert refusal(lambda: given("a + b", "string", a=half, b=half + "x")) == (
        "a text is 4096 bytes at most, counted in UTF-8")


READS = """
contract Reads {
    storage { n: int, a: int, b: int, }
    invariant kept { a + b >= 0 }
    entry go() { n = n + 1; n = a * b; }
    entry rest() { n = n + 1; }
    view sum() -> int { return a + b; }
}
"""


def test_a_refused_operand_fails_a_call_a_view_and_the_check_of_the_invariants_and_writes_nothing():
    """Wherever the operator stands: in the entry point, in a view, or in
    an invariant, which every call checks."""
    assert call(READS, {"n": 0, "a": 2, "b": 3}) == {"n": 6, "a": 2, "b": 3}
    storage = {"n": 0, "a": "ab", "b": 3}
    assert refusal(lambda: call(READS, storage)) == "* not defined on (text, int)"
    assert refusal(lambda: call(READS, storage, "rest")) == "+ not defined on (text, int)"       # the invariant
    assert refusal(lambda: interpret_view(READS, storage, "sum", None)) == "+ not defined on (text, int)"
    assert storage == {"n": 0, "a": "ab", "b": 3}


# ---------------------------------------------------------------------------
# 4. The value of a function that declares no type, under an operator
# ---------------------------------------------------------------------------

LOOSE = """
contract Loose {
    storage { n: int, s: string, }
    internal text() { "%r" }
    internal wide() { "%64000000d" }
    internal thousand() { "aaaaaaaaaa" + "aaaaaaaaaa" }
    internal three() { 1 + 2 }
    internal nothing() { n = n; }
    entry format(x: string) { s = text() % x; }
    entry pad() { n = wide() % 1; }
    entry repeat() { s = thousand() * 3200000; }
    entry add() { n = three() + n; }
    entry none() { n = 1 + nothing(); }
}
"""
EMPTY = {"n": 0, "s": ""}


def test_an_execution_refuses_the_value_of_such_a_function_when_it_is_not_of_the_type_of_the_operator():
    """A call runs a code whose types it does not check: the operator is
    the one that looks."""
    for entry, params, said in (("format", {"x": "\U0001e030"}, "% not defined on (text, text)"),
                                ("format", {"x": "x"}, "% not defined on (text, text)"),
                                ("pad", None, "% not defined on (text, int)"),
                                ("repeat", None, "* not defined on (text, int)"),
                                ("none", None, "+ not defined on (int, no value)")):
        storage = dict(EMPTY)
        assert refusal(lambda: call(LOOSE, storage, entry, params)) == said
        assert storage == EMPTY


def test_control_an_execution_computes_with_the_value_of_such_a_function_when_it_is_of_the_type():
    assert call(LOOSE, dict(EMPTY), "add") == {"n": 3, "s": ""}


@pytest.mark.parametrize("written", ["%r", "%a", "%s", "%c", "%x", "%d", "%f", "%5s", "%%", "%(n)s", "{}", "plain"])
def test_a_text_is_never_formatted(written):
    """Whatever the text holds and whatever stands on its right: `%` is the
    remainder of two integers."""
    code = LOOSE.replace('"%r"', '"' + written + '"')
    for x in ("x", "\U0001e030", "\u2ffc", "\u00e9", ""):
        storage = dict(EMPTY)
        assert refusal(lambda: call(code, storage, "format", {"x": x})) == "% not defined on (text, text)"
        assert storage == EMPTY
    for field, said in ((7, "% not defined on (text, int)"), (True, "% not defined on (text, bool)")):
        loose = code.replace("s = text() % x;", "s = text() % n;")
        assert refusal(lambda: call(loose, {"n": field, "s": ""}, "format", {"x": "x"})) == said


BOUNDED = r'''
import json, sys, tracemalloc
sys.path.insert(0, sys.argv[1])
from kern.skald import SkaldError, interpret_call
try:                                        # where the system bounds the memory of a process, as `ulimit -v` does
    import resource
    resource.setrlimit(resource.RLIMIT_AS, (int(sys.argv[2]),) * 2)
    resident = lambda: resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * (1 if sys.platform == "darwin" else 1024)
except (ImportError, ValueError, OSError):
    resident = lambda: 0
before = resident()
tracemalloc.start()
try:
    interpret_call(sys.argv[3], {"n": 0, "s": ""}, sys.argv[4], None, sender="kn1" + "a" * 33, amount=0,
                   self_addr="kn1" + "c" * 33)
    said = "computed"
except SkaldError as error:
    said = str(error)
except MemoryError:
    said = "MemoryError"
print(json.dumps({"said": said[:200], "allocated": tracemalloc.get_traced_memory()[1], "grew": resident() - before}))
'''
MEGABYTE = 2 ** 20
WATCHED = LOOSE.replace("entry add() { n = three() + n; }",
                        "entry add() { n = three() + n; } invariant kept { wide() % 1 == wide() }")


@pytest.mark.parametrize("code, entry, said", [(LOOSE, "pad", "% not defined on (text, int)"),
                                              (LOOSE, "repeat", "* not defined on (text, int)"),
                                              (WATCHED, "add", "% not defined on (text, int)")],
                         ids=["a text on the left of %", "a text on the left of *", "in an invariant"])
def test_an_operator_refuses_an_operand_before_it_computes_anything(code, entry, said):
    """In a process of its own, whose memory is bounded where the system
    bounds it: the refusal is the one of the operator, and the execution
    allocates less than a megabyte, where the code names 64."""
    assert "64000000" in LOOSE and "3200000" in LOOSE            # the code names 64 megabytes, twice
    done = subprocess.run([sys.executable, "-B", "-c", BOUNDED, str(ROOT), str(1024 * MEGABYTE), code, entry],
                          capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr[-2000:]
    measured = json.loads(done.stdout)
    assert measured["said"] == said, measured
    assert measured["allocated"] < MEGABYTE and measured["grew"] < 8 * MEGABYTE, measured


# ---------------------------------------------------------------------------
# 5. Contracts written at random: the two places agree
# ---------------------------------------------------------------------------

ZERO = "kn1" + "0" * 33
FOUR = ("int", "bool", "string", "address")
TYPED = {       # the table of the page, on the types a code declares
    "+": {("int", "int"): "int", ("string", "string"): "string"},
    **{operator: {("int", "int"): "int"} for operator in ("-", "*", "/", "%")},
    **{operator: {("int", "int"): "bool"} for operator in ("<", ">", "<=", ">=")},
    **{operator: {(type_, type_): "bool" for type_ in FOUR} for operator in ("==", "!=")},
    "&&": {("bool", "bool"): "bool"}, "||": {("bool", "bool"): "bool"},
}
UNARY_TYPED = {"-": "int", "!": "bool"}
SILENT = "no type"                                      # what a function that declares none gives its call

HELD = {"i": ("int", 7), "j": ("int", -3), "p": ("bool", True), "q": ("bool", False),
        "s": ("string", "ab"), "t": ("string", "%d"), "w": ("address", SOMEONE)}
SEEN = {"sender": ("address", ZERO), "self": ("address", ITSELF), "amount": ("int", 0), "balance": ("int", 5)}
DECLARE = {"f_int": ("int", "j"), "f_bool": ("bool", "q"), "f_text": ("string", "s"), "f_who": ("address", "w")}
DECLARE_NOTHING = {"u_int": "i", "u_bool": "p", "u_text": "t", "u_who": "w", "u_none": None}
ATOMS = ([("0", "int", 0), ("1", "int", 1), ("2", "int", 2), (str(INT_MAX), "int", INT_MAX), ("true", "bool", True),
          ("false", "bool", False), ('"ab"', "string", "ab"), ('"%d"', "string", "%d"), ('""', "string", "")]
         + [(name, type_, held) for name, (type_, held) in {**HELD, **SEEN}.items()]
         + [(f"{name}()", type_, HELD[field][1]) for name, (type_, field) in DECLARE.items()]
         + [(f"{name}()", SILENT, HELD[field][1] if field else None) for name, field in DECLARE_NOTHING.items()])
DRAWN = ("contract Drawn { storage { " + "".join(f"{name}: {type_}, " for name, (type_, _) in HELD.items()) + "} "
         + " ".join(f"internal {name}() -> {type_} {{ return {field}; }}" for name, (type_, field) in DECLARE.items())
         + " " + " ".join(f"internal {name}() {{ {field or 'let x: int = 1;'} }}"
                          for name, field in DECLARE_NOTHING.items()) + " LAST }")


OPERATIONS = ([("binary", operator, pair, result) for operator, row in TAKES.items() for pair, result in row.items()]
              + [("unary", operator, (operand,), result) for operator, (operand, result) in UNARY.items()])


def drawn(rng: random.Random, depth: int, wanted=None):
    """An expression written at random. `wanted` asks for what an
    execution takes for an integer, a boolean or a text, and one branch in
    six forgets what was asked: the types of an expression are right or
    not, and so are the values under its operators."""
    if rng.randrange(6) == 0:
        wanted = None
    if depth == 0 or rng.randrange(4) == 0:
        return ("atom",) + rng.choice([atom for atom in ATOMS if wanted in (None, kind(atom[2]))])
    shape, operator, operands, _ = rng.choice([operation for operation in OPERATIONS
                                                if wanted in (None, operation[3])])
    if wanted is None and rng.randrange(2):
        operands = (None,) * len(operands)
    return (shape, operator) + tuple(drawn(rng, depth - 1, operand) for operand in operands)


def source(tree) -> str:
    if tree[0] == "atom":
        return tree[1]
    if tree[0] == "unary":
        return f"({tree[1]}{source(tree[2])})"
    return f"({source(tree[2])} {tree[1]} {source(tree[3])})"


class Refused(Exception):
    """An operator is given what it does not take."""


def reported(tree, used: bool = True) -> tuple:
    """What the page says the type checker makes of an expression: its
    type, or `None` once an error is reported for it, and the errors it
    reports, in the order of the code. An operator stands before a type
    that is not its own, or a call that has no value stands where the code
    expects one, which `used` says of the expression itself: each is one
    error, where it stands, and what holds it adds nothing."""
    if tree[0] == "atom":
        if tree[2] == SILENT and used:
            return None, [f"call to '{tree[1][:-2]}' has no value: the function declares no type"]
        return tree[2], []
    operands, said = [], []
    for branch in tree[2:]:
        type_, more = reported(branch)
        operands.append(type_)
        said += more
    if None in operands:
        return None, said
    if tree[0] == "unary":
        if operands[0] != UNARY_TYPED[tree[1]]:
            return None, said + [f"unary {tree[1]} not defined on {operands[0]}"]
        return operands[0], said
    if tuple(operands) not in TYPED[tree[1]]:
        return None, said + [f"{tree[1]} not defined on ({operands[0]}, {operands[1]})"]
    return TYPED[tree[1]][tuple(operands)], said


class Left(Exception):
    """A value leaves its bound, or an integer is divided by zero."""


def bounded(value):
    if kind(value) == INT and not INT_MIN <= value <= INT_MAX:
        raise Left()
    if kind(value) == TEXT and len(value.encode("utf-8")) > 4096:
        raise Left()
    return value


def value_of(tree):
    """What the page says an execution computes: a value, or `Refused`
    with the text of the operator, or `Left`."""
    if tree[0] == "atom":
        return tree[3]
    operator, a = tree[1], value_of(tree[2])
    if tree[0] == "unary":
        if kind(a) != UNARY[operator][0]:
            raise Refused(f"unary {operator} not defined on {kind(a)}")
        return bounded(-a if operator == "-" else not a)
    if operator in LAZY:
        if kind(a) != BOOL:
            raise Refused(f"{operator} not defined on ({kind(a)}, not evaluated)")
        if a is (operator == "||"):
            return a
        b = value_of(tree[3])
        if kind(b) != BOOL:
            raise Refused(f"{operator} not defined on (bool, {kind(b)})")
        return b
    b = value_of(tree[3])
    if (kind(a), kind(b)) not in TAKES[operator]:
        raise Refused(f"{operator} not defined on ({kind(a)}, {kind(b)})")
    if operator in ("/", "%") and b == 0:
        raise Left()
    return bounded({"+": lambda: a + b, "-": lambda: a - b, "*": lambda: a * b, "/": lambda: a // b,
                    "%": lambda: a % b, "<": lambda: a < b, ">": lambda: a > b, "<=": lambda: a <= b,
                    ">=": lambda: a >= b, "==": lambda: a == b, "!=": lambda: a != b}[operator]())


OPERAND = re.compile(r"^(unary )?\S+ not defined on ")
NO_VALUE = re.compile(r"^call to 'u_[a-z]+' has no value: the function declares no type$")
DRAWS = 4000


def test_control_the_table_on_types_is_the_table_on_values():
    assert checked({operator: [(*pair, result) for pair, result in row.items()] for operator, row in TYPED.items()}
                   ) == TAKES
    assert {operator: (KIND[type_], KIND[type_]) for operator, type_ in UNARY_TYPED.items()} == UNARY


def test_on_expressions_written_at_random_the_type_checker_and_the_interpreter_agree(monkeypatch):
    """What the checker accepts, no operator of an execution refuses. What
    an operator computes, the checker accepts of its types. And each of
    the two says what the page says, operator by operator: the checker
    reports each error where it stands in the code, a call that has no
    value like an operand of another type."""
    computed = []
    binop = skald._binop

    def watched(operator, a, b):
        result = binop(operator, a, b)
        computed.append((operator, kind(a), kind(b)))
        return result

    monkeypatch.setattr(skald, "_binop", watched)
    accepts = checked(typecheck._BINOP_RULES)
    rng = random.Random(1223)
    storage = {name: held for name, (_, held) in HELD.items()}
    run = lambda code: interpret_view(code, dict(storage), "v", None, self_addr=ITSELF, balance=5)     # noqa: E731
    accepted = refused = left = alone_and_computed = alone_and_refused = among_others = 0
    for _ in range(DRAWS):
        tree = drawn(rng, 3, rng.choice([None, INT, BOOL, TEXT]))
        written = source(tree)

        # The type checker, on the expression as a statement of an entry point: no value is expected of the
        # statement, and one is expected of each operand in it.
        said = [error.detail for error in type_check(DRAWN.replace("LAST", f"entry go() {{ {written}; }}"))]
        assert said == reported(tree, used=False)[1], written
        assert all(OPERAND.match(text) or NO_VALUE.match(text) for text in said), (written, said)
        right = said == []
        no_value = [text for text in said if NO_VALUE.match(text)]
        alone = no_value if no_value == said else []                    # calls that have no value, and nothing else
        among_others += bool(no_value) and not alone
        accepted += right

        # The interpreter, on the expression as the value of a view. No type check comes first.
        del computed[:]
        code = DRAWN.replace("LAST", f"view v() {{ {written} }}")
        try:
            expected = value_of(tree)
        except Refused as wrong:
            assert not right, written                            # what the checker accepts, no operator refuses
            assert refusal(lambda: run(code)) == str(wrong), written
            refused += 1
            alone_and_refused += bool(alone)
        except Left:
            assert not OPERAND.match(refusal(lambda: run(code))), written
            left += 1
        else:
            result = run(code)
            assert result == expected and type(result) is type(expected), written
            alone_and_computed += bool(alone)
        for operator, a, b in computed:                          # what an operator computes, the checker accepts
            assert (a, b) in accepts[operator], (written, operator, a, b)
    # The draws hold every case: an execution refuses an operand in contracts that only a call that has
    # no value keeps the checker from accepting, and computes in others of them. And the checker reports
    # such calls among the errors of the operators.
    assert accepted > 1000 and refused > 1000 and left > 100
    assert alone_and_refused > 100 and alone_and_computed > 100 and among_others > 100


# ---------------------------------------------------------------------------
# 6. The call of a function that declares no type has no value
# ---------------------------------------------------------------------------

NO_TYPE = "call to 'quiet' has no value: the function declares no type"
TOO_MANY = ("contract", "too many errors: the checker reports the first 64 and stops")


def errors(code: str) -> list:
    """What the type checker says of `code`: where, and what."""
    return [(error.where, error.detail) for error in type_check(code)]


def loose(body: str = "n = 1;", function: str = "entry go()", more: str = "") -> str:
    """A contract whose function `quiet` declares no type, with one more
    function, whose body is `body`, and `more`."""
    return ("contract Loose { storage { n: int, flag: bool, label: string, } internal quiet() { } "
            "internal twice(a: int) -> int { return a + a; } internal log(a: int) { n = a; } "
            f"{more} {function} {{ {body} }} }}")


EXPECTS = {         # where a code expects a value: one call of `quiet` stands there
    "the left operand of an operator": loose("n = quiet() + 1;"),
    "the right operand of an operator": loose("n = 1 + quiet();"),
    "the operand of a minus sign": loose("n = -quiet();"),
    "the operand of a negation": loose("flag = !quiet();"),
    "the left operand of a boolean operator": loose("flag = quiet() && true;"),
    "the right operand of a boolean operator": loose("flag = false || quiet();"),
    "an operand of a comparison": loose("flag = quiet() == 1;"),
    "an argument of a call whose value is used": loose("n = twice(quiet());"),
    "an argument of a call that is a statement": loose("log(quiet());"),
    "the value assigned to a field": loose("n = quiet();"),
    "the value assigned to a local": loose("let x: int = 1; x = quiet();"),
    "the value assigned to a parameter": loose("a = quiet();", "entry go(a: int)"),
    "the value a let starts with": loose("let x: int = quiet();"),
    "the condition of an if": loose("if (quiet()) { n = 1; }"),
    "the condition of a require": loose("require quiet();"),
    "the message of a require": loose("require n >= 0 with quiet();"),
    "a statement in a block of an if": loose("if (n > 0) { n = quiet(); }"),
    "a statement in a block of an else": loose("if (n > 0) { n = 1; } else { n = quiet(); }"),
    "a pair of parentheses": loose("n = (quiet());"),
    "the depth of an expression": loose("n = 1 + 2 * (3 - twice(quiet()));"),
    "an invariant": loose(more="invariant kept { quiet() }"),
    "an operand in an invariant": loose(more="invariant kept { quiet() == 1 }"),
    "what an internal function that declares a type returns": loose("return quiet();", "internal back() -> int"),
    "what a view returns": loose("return quiet();", "view peek() -> int"),
    "what an entry point that declares a type returns": loose("return quiet();", "entry go() -> int"),
    "a return in a block": loose("if (n > 0) { return quiet(); } return 1;", "internal back() -> int"),
    "the last expression of an internal function that declares a type": loose("quiet()", "internal back() -> int"),
    "that last expression with its semicolon": loose("n = 1; quiet();", "internal back() -> int"),
}
STANDS = {
    name: ("invariant kept" if "invariant kept" in code else "view peek" if "view peek" in code
           else "internal back" if "internal back" in code else "entry go") for name, code in EXPECTS.items()}

EXPECTS_NONE = {    # where a code expects no value: the call is a statement, or what such a function returns
    "a statement": loose("quiet();"),
    "two statements": loose("quiet(); quiet();"),
    "a statement of a view": loose("quiet(); return n;", "view peek() -> int"),
    "a statement in the two blocks of an if": loose("if (n > 0) { quiet(); } else { quiet(); }"),
    "the last statement of an entry point, without its semicolon": loose("n = 1; quiet()"),
    "the last statement of a function that declares no type": loose("relay();", more="internal relay() { quiet() }"),
    "a return of an entry point that declares no type": loose("return quiet();"),
    "a return of an internal function that declares no type": loose(
        "relay();", more="internal relay() { return quiet(); }"),
    "the last expression of an entry point, whatever it declares": loose("quiet()", "entry go() -> int"),
    "a call with its arguments": loose("log(1); log(twice(2));"),
}


@pytest.mark.parametrize("place", list(EXPECTS))
def test_the_checker_refuses_a_call_that_has_no_value_wherever_a_code_expects_one(place):
    assert errors(EXPECTS[place]) == [(STANDS[place], NO_TYPE)]


@pytest.mark.parametrize("place", list(EXPECTS))
def test_such_a_contract_is_not_created(place):
    text = f"type errors in contract:\n  - [{STANDS[place]}] {NO_TYPE}"
    assert refusal(lambda: interpret_origination(EXPECTS[place], None)) == text
    assert refusal(lambda: typecheck.assert_type_correct(EXPECTS[place])) == text


@pytest.mark.parametrize("place", list(EXPECTS))
def test_control_a_call_that_has_a_value_stands_wherever_a_code_expects_one(place):
    """The same contracts, where `quiet` declares the type the place asks for."""
    asked = ("bool" if any(word in place for word in ("negation", "boolean", "condition")) or place == "an invariant"
             else "string" if "message" in place else "int")
    value = {"bool": "true", "string": '"no"', "int": "1"}[asked]
    code = EXPECTS[place].replace("internal quiet() { }", f"internal quiet() -> {asked} {{ return {value}; }}")
    assert errors(code) == []
    interpret_origination(code, None)


@pytest.mark.parametrize("place", list(EXPECTS_NONE))
def test_control_a_call_that_has_no_value_stands_where_a_code_expects_none(place):
    code = EXPECTS_NONE[place]
    assert errors(code) == []
    assert interpret_origination(code, None) == {"n": 0, "flag": False, "label": ""}
    if "entry go" in code:
        call(code, {"n": 5, "flag": False, "label": ""})


def test_each_call_that_has_no_value_is_reported_once_in_the_order_of_the_code():
    """The invariants, then each function in the order the code declares
    it, and its statements in their order."""
    code = loose("n = quiet() + quiet(); if (hush()) { n = twice(quiet()); }", more=(
        "internal hush() { } invariant second { hush() } internal first() -> int { return quiet(); } "
        "invariant third { n >= 0 && quiet() }"))
    hush = NO_TYPE.replace("quiet", "hush")
    assert errors(code) == [("invariant second", hush), ("invariant third", NO_TYPE), ("internal first", NO_TYPE),
                            ("entry go", NO_TYPE), ("entry go", NO_TYPE), ("entry go", hush), ("entry go", NO_TYPE)]


@pytest.mark.parametrize("count", [1, 63, 64])
def test_64_calls_that_have_no_value_or_fewer_are_all_reported(count):
    assert errors(loose("n = quiet(); " * count)) == [("entry go", NO_TYPE)] * count


@pytest.mark.parametrize("count", [65, 100, 5000])
def test_the_checker_reports_64_calls_that_have_no_value_and_stops(count):
    assert errors(loose("n = quiet(); " * count)) == [("entry go", NO_TYPE)] * 64 + [TOO_MANY]


def test_the_check_stops_at_the_65th_call_that_has_no_value_and_reads_no_further(monkeypatch):
    """The rule reports through the place that holds the bound, like the
    others: of three functions of which the first holds 65 such calls,
    the check reads one."""
    read = []
    check_function = typecheck.TypeChecker._check_function

    def counted(self, function):
        read.append(function.name)
        return check_function(self, function)

    monkeypatch.setattr(typecheck.TypeChecker, "_check_function", counted)
    three = "contract Three {{ storage {{ n: int, }} entry go() {{ {} }} internal quiet() {{ }} entry last() {{ }} }}"
    assert errors(three.format("n = quiet(); " * 3)) == [("entry go", NO_TYPE)] * 3
    assert read == ["go", "quiet", "last"]
    del read[:]
    assert errors(three.format("n = quiet(); " * 9000)) == [("entry go", NO_TYPE)] * 64 + [TOO_MANY]
    assert read == ["go"]


ONE = ("entry go", "cannot assign string to n of type int")
LOG = NO_TYPE.replace("quiet", "log")
ALSO_WRONG = {      # a call that has no value, in a contract that another rule refuses too: what the checker says
    "a statement of another type": (loose('n = "x"; n = quiet();'), [ONE, ("entry go", NO_TYPE)]),
    "a name that nothing declares": (loose("n = quiet() + missing;"),
                                     [("entry go", NO_TYPE), ("entry go", "undefined identifier 'missing'")]),
    "an operator between two types": (loose("n = quiet(); flag = 1 + true;"),
                                      [("entry go", NO_TYPE), ("entry go", "+ not defined on (int, bool)")]),
    "an argument too many": (loose("n = quiet(1);"),
                             [("entry go", "quiet expects 0 args, got 1"), ("entry go", NO_TYPE)]),
    "a let of a type that does not exist": (loose("let x: nothing = quiet();"),
                                            [("entry go", "unknown type 'nothing' in let"), ("entry go", NO_TYPE)]),
    "a function that calls itself": (
        loose("n = quiet();", more="internal loop() { loop(); }"),
        [("entry go", NO_TYPE),
         ("contract", "recursion is not allowed in Skald (call cycle: loop -> loop); rewrite without recursion so "
                      "execution depth is statically bounded and deterministic across all nodes")]),
    "a view that reaches an assignment": (
        loose("n = quiet(); return log(1) == 1;", "view peek() -> bool"),
        [("view peek", NO_TYPE), ("view peek", "view function cannot mutate storage field 'n'"), ("view peek", LOG),
         ("view peek", "view function cannot mutate storage field 'n' (assigned in 'log', which it calls)")]),
    "an invariant that is no condition": (
        loose("n = 1 + quiet();", more="invariant kept { n } invariant held { quiet() }"),
        [("invariant kept", "invariant must be bool, got int"), ("invariant held", NO_TYPE), ("entry go", NO_TYPE)]),
}


@pytest.mark.parametrize("code, said", ALSO_WRONG.values(), ids=list(ALSO_WRONG))
def test_a_call_that_has_no_value_is_reported_where_it_stands_whatever_the_other_rules_report(code, said):
    """One order for every rule: the invariants, each function in the
    order the code declares it, its statements and the operands of an
    expression in theirs, then the call cycles and what the views reach.
    A call that has no value is one error in that order, whether or not
    another rule refuses the contract."""
    assert errors(code) == said


def test_control_a_view_that_ends_with_a_call_that_has_no_value_is_refused_for_how_it_ends():
    assert errors(loose("quiet()", "view peek() -> int")) == [("view peek", "view body must end with an expression")]


@pytest.mark.parametrize("statements, said", [
    ('n = "x"; ' * 60 + "n = quiet(); " * 10, [ONE] * 60 + [("entry go", NO_TYPE)] * 4),
    ("n = quiet(); " * 10 + 'n = "x"; ' * 60, [("entry go", NO_TYPE)] * 10 + [ONE] * 54),
    ('n = quiet(); n = "x"; ' * 40, [("entry go", NO_TYPE), ONE] * 32),
], ids=["after the errors of another rule", "before them", "among them"])
def test_the_bound_counts_a_call_that_has_no_value_like_any_error(statements, said, monkeypatch):
    """The checker reports the first 64 errors that a check without the
    bound finds, of whatever rule."""
    assert errors(loose(statements)) == said + [TOO_MANY]
    monkeypatch.setattr(typecheck, "MAX_ERRORS", 10 ** 9)
    assert errors(loose(statements))[:64] == said


def test_an_error_of_this_rule_names_two_names_of_the_code():
    wide = lambda tag: (tag + "_" * 64)[:64]                                                 # noqa: E731
    code = loose("n = quiet();").replace("quiet", wide("quiet")).replace("go", wide("go"))
    said = type_check(code)
    assert len(said) == 1 and str(said[0]).count("_" * 32) == 2 and len(str(said[0])) < 2 * 64 + 80


def test_control_a_type_that_a_code_names_unit_is_a_type_that_does_not_exist():
    code = loose("n = unit();", more="internal unit() -> unit { }")
    assert errors(code) == [("internal unit", "unknown return type 'unit'"),
                            ("entry go", "cannot assign unit to n of type int")]


def test_no_name_of_a_code_spells_the_absence_of_a_type():
    """What the checker gives to a call that has no value is no word that
    a code can write where it names a type."""
    assert not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", typecheck.UNIT)
    assert typecheck.UNIT not in typecheck.PRIMITIVES


def test_control_the_examples_of_the_repository_use_no_call_that_has_no_value():
    examples = sorted((ROOT / "kern" / "skald" / "examples").glob("*.skald"))
    assert len(examples) == 10
    for path in examples:
        assert type_check(path.read_text(encoding="utf-8")) == [], path.name


# ---------------------------------------------------------------------------
# 7. What an error writes of a word of a code, or of a value that is a text
# ---------------------------------------------------------------------------

BS = chr(92)        # a reverse solidus
SHOWN = 64          # the characters an error writes of a word or of a text
ASKS = """
contract Asks {
    storage { who: address, }
    internal given(a: address) -> address { return a; }
    internal loose() { "x" }
    entry set(a: address) { who = a; }
    entry pass(a: string) { who = given(a); }
    entry keep(a: string) { let seen: address = a; }
    entry take() { who = loose(); }
}
"""
SETS = "contract Sets { storage { who: address, } entry set(a: address) { who = a; } }"
THERE = {"who": SOMEONE}
AS_IT_IS = [        # a text that is no address, and how an error names it
    ("abc", r"'abc'"), ("", r"''"), ("KN1" + "a" * 33, "'KN1" + "a" * 33 + "'"), (" kn1", r"' kn1'"),
    ("it's", '"it' + "'" + 's"'), ('say "no"', "'say " + '"no"' + "'"), ("a" + BS + "b", "'a" + BS * 2 + "b'"),
    ("\x00\x01\t\n\x7f", r"'\x00\x01\t\n\x7f'"), ("\u00a0\u2028", r"'\xa0\u2028'"),
    ("b" * SHOWN, "'" + "b" * SHOWN + "'"),
]
IN_ASCII = [        # the same, for a text that Python writes according to its version, or a longer one
    ("\u00e9", r"'\xe9'"), ("\u20ac5", r"'\u20ac5'"), ("x\U0001fae8", r"'x\U0001fae8'"),
    ("\U0001e030", r"'\U0001e030'"), ("\u2ffc", r"'\u2ffc'"), ("\u31ef", r"'\u31ef'"), ("\U0001f6dc", r"'\U0001f6dc'"),
    ("b" * (SHOWN + 1), "'" + "b" * SHOWN + "'... (65 characters)"),
    ("\x01" * 129_900, "'" + r"\x01" * SHOWN + "'... (129900 characters)"),
    ("\U0001e030" * 5000, "'" + r"\U0001e030" * SHOWN + "'... (5000 characters)"),
]
NOT_A_TEXT = [(7, "int"), (True, "bool"), (False, "bool"), (None, "NoneType"), (1.5, "float"),
              (["\U0001e030"], "list"), ({"kn1": "\U0001e030"}, "dict")]


def test_the_bound_on_what_an_error_writes_has_a_name():
    assert getattr(skald, "MAX_QUOTED_CHARS", None) == SHOWN


def asked(value) -> dict:
    """Every place where a value takes the type `address`, each with what
    it does when it is given `value`: a parameter, a field of the initial
    storage, an argument, a `let`, and what an execution is given."""
    return {
        "set(a)": lambda: call(ASKS, dict(THERE), "set", {"a": value}),
        "initial_storage.who": lambda: interpret_origination(SETS, {"who": value}),
        "given(a)": lambda: call(ASKS, dict(THERE), "pass", {"a": value}),
        "let seen": lambda: call(ASKS, dict(THERE), "keep", {"a": value}),
        "sender": lambda: call(ASKS, dict(THERE), "set", {"a": SOMEONE}, sender=value),
        "self": lambda: interpret_view(ASKS, dict(THERE), "missing", None, self_addr=value),
    }


@pytest.mark.parametrize("value, named", IN_ASCII, ids=[ascii(value)[:24] for value, _ in IN_ASCII])
def test_a_text_that_is_no_address_is_named_in_ascii_and_by_its_first_64_characters(value, named):
    """Written here, for every version of Python."""
    for said, action in asked(value).items():
        if len(value.encode("utf-8")) > 4096 and said in ("given(a)", "let seen"):
            continue                                    # the parameter that carries it is refused for its size
        text = refusal(action)
        assert text == f"{said}: expected address, got {named}" and text.isascii() and len(text) < 768


@pytest.mark.parametrize("value, named", AS_IT_IS, ids=[ascii(value)[:24] for value, _ in AS_IT_IS])
def test_control_a_short_text_of_ascii_that_is_no_address_is_named_as_it_is(value, named):
    for said, action in asked(value).items():
        assert refusal(action) == f"{said}: expected address, got {named}"
    assert refusal(lambda: interpret_origination(SETS, dict(THERE), sender=value)) == (
        f"sender: expected address, got {named}")
    assert refusal(lambda: call(ASKS, dict(THERE), "set", {"a": SOMEONE}, self_addr=value)) == (
        f"self: expected address, got {named}")


def test_a_text_that_a_field_or_a_function_is_given_is_named_the_same_way():
    assert refusal(lambda: call(ASKS, dict(THERE), "take")) == "storage.who: expected address, got 'x'"
    back = ASKS.replace('internal loose() { "x" }', 'internal loose() -> address { return "\U0001e030"; }')
    assert refusal(lambda: call(back, dict(THERE), "take")) == r"loose(): expected address, got '\U0001e030'"
    field = ASKS.replace('internal loose() { "x" }', 'internal loose() { "' + "\u2ffc" * 70 + '" }')
    assert refusal(lambda: call(field, dict(THERE), "take")) == (
        "storage.who: expected address, got '" + r"\u2ffc" * SHOWN + "'... (70 characters)")


@pytest.mark.parametrize("value, named", NOT_A_TEXT, ids=[named for _, named in NOT_A_TEXT])
def test_what_is_no_text_is_named_by_what_it_is_where_an_address_is_expected(value, named):
    """Like what is no integer where an integer is expected: the error
    does not write the value."""
    for said, action in asked(value).items():
        if said not in ("given(a)", "let seen"):        # a parameter of the type `string` refuses it first
            assert refusal(action) == f"{said}: expected address, got {named}"


def read(code: str) -> str:
    """What the reader says of a code that it refuses."""
    return refusal(lambda: skald.parse(code))


def test_a_word_that_is_not_expected_is_named_by_its_first_64_characters():
    """A text, a number: a word of a code is as long as the code."""
    text = '"' + "\x01" * 129_900 + '"'
    shown = "'" + '"' + r"\x01" * (SHOWN - 1) + "'... (129902 characters)"
    assert read("contract C { " + text + " }") == "unexpected token at pos 13: " + shown
    assert read("contract C { } " + text) == "unexpected token after the contract at pos 15: " + shown
    assert read("contract C { storage { n: int, } entry f() { n = 1 " + text + "; } }") == (
        "expected one of (';',) at pos 51, got STRING " + shown)
    digits = "1234567890" * 500
    assert read("contract C { storage { n: int, } entry f() { n = 1 " + digits + "; } }") == (
        "expected one of (';',) at pos 51, got NUMBER '" + digits[:SHOWN] + "'... (5000 characters)")
    assert read("contract C { " + digits + " }") == (
        "unexpected token at pos 13: '" + digits[:SHOWN] + "'... (5000 characters)")
    for said in (read("contract C { " + text + " }"), read("contract C { " + digits + " }")):
        assert len(said) < 400


def test_a_word_that_is_not_expected_is_named_in_ascii_wherever_it_stands():
    for written, named in (('"\u00e9"', "'" + '"' + r"\xe9" + '"' + "'"),
                           ('"\U0001e030"', "'" + '"' + r"\U0001e030" + '"' + "'"),
                           ('"it' + "'" + 's"', "'" + '"it' + BS + "'" + 's"' + "'"),
                           ('"a' + BS * 2 + 'b"', "'" + '"a' + BS * 4 + 'b"' + "'"),
                           ('"tab\there"', "'" + '"tab' + BS + 't' + 'here"' + "'")):
        assert read("contract C { storage { n: int, } entry f() { n = 1 " + written + "; } }") == (
            "expected one of (';',) at pos 51, got STRING " + named)
        assert read("contract C { " + written + " }") == "unexpected token at pos 13: " + named
        assert read("contract C { } " + written) == "unexpected token after the contract at pos 15: " + named
    assert read("contract C { storage { n: int, } entry f() { n = ; } }") == (
        "unexpected token in expression at pos 49: ';'")
    assert read("contract C { storage { n: int, } entry f() { n = else; } }") == (
        "unexpected token in expression at pos 49: 'else'")


def escape(character: str) -> str:
    """What the reader says of a reverse solidus before `character`, in a text."""
    return read('contract C { storage { n: int, } view v() -> string { return "ab' + BS + character + '"; } }')


@pytest.mark.parametrize("character, point", [
    ("\u00e9", "U+00E9"), ("\U0001fae8", "U+1FAE8"), ("\U0001e030", "U+1E030"), ("\x01", "U+0001"),
    ("\x7f", "U+007F"), ("\u00a0", "U+00A0"), ("\r", "U+000D")])
def test_an_escape_that_is_not_one_of_the_four_is_named_by_a_code_point_when_it_does_not_print_in_ascii(character,
                                                                                                         point):
    said = escape(character)
    assert said == "unknown escape in a text: " + BS + " before " + point and said.isascii()


@pytest.mark.parametrize("character", ["q", "x", "N", "'", " ", "~", "0", "!"])
def test_control_an_escape_that_is_not_one_of_the_four_is_named_by_its_character_when_it_prints_in_ascii(character):
    assert escape(character) == "unknown escape in a text: " + BS + character


def test_what_the_reader_says_of_any_code_is_in_ascii_and_short():
    """Codes written at random from words of every kind: names, numbers
    and texts of any length, characters of every script."""
    rng = random.Random(64)
    words = (["contract", "C", "{", "}", "storage", "n", ":", "int", ",", "entry", "f", "(", ")", "=", ";", "1", "+",
              "view", "->", "internal", "invariant", "if", "else", "require", "with", "let", "return", "true"]
             + ['"' + "\u00e9" * 300 + '"', '"' + "\x02" * 5000 + '"', "7" * 3000, '"\U0001e030"', "x" * 129,
                '"' + BS + '\u00e9"', '"' + BS + 'q"', "\u00e9", "@", '"it' + "'" + 's"', ".", "!", "-"])
    frames = ["contract C { storage { n: int, } SOUP }", "contract C { storage { n: int, } } SOUP",
              "contract C { storage { n: int, } entry f() { n = SOUP; } }",
              "contract C { storage { n: int, } entry f() { SOUP } entry f() { n = 1; } }"]
    seen = set()
    for _ in range(4000):
        soup = " ".join(rng.choice(words) for _ in range(rng.randint(1, 6)))
        try:
            skald.parse(rng.choice(frames).replace("SOUP", soup))
        except SkaldError as error:
            said = str(error)
            assert said.isascii() and len(said) <= 768, said
            seen.add(" ".join(said.split()[:3]))
    assert seen >= {"expected one of", "unexpected token at", "unexpected token in", "unexpected token after",
                    "unknown escape in", "unexpected character at", "duplicate storage block", "a name is",
                    "duplicate function f"}


# ---------------------------------------------------------------------------
# 8. A condition is a boolean, and the message of a require is a text
# ---------------------------------------------------------------------------

CHOOSES = """
contract Chooses {
    storage { c: bool, m: string, n: int, }
    entry branch() { if (c) { n = 1; } else { n = 2; } }
    entry demand() { require c; n = 1; }
    entry say() { require c with m; n = 1; }
    view which() -> int { if (c) { return 1; } return 2; }
    view asked() -> int { require c with m; return 1; }
}
"""
HOLDS = "contract Holds { storage { c: bool, n: int, } invariant kept { c } entry go() { n = n + 1; } }"
NOT_BOOLEANS = [value for value in SAMPLES if kind(value) != BOOL]
NOT_TEXTS = [value for value in SAMPLES if kind(value) != TEXT]


def chooses(c, m="no") -> dict:
    """A storage of `Chooses`: what a state gives its fields, whatever they declare."""
    return {"c": c, "m": m, "n": 0}


def test_control_the_two_contracts_are_well_typed():
    """What follows gives them a storage that the types do not describe, as
    a state can: a call and a view do not check it against the code."""
    assert errors(CHOOSES) == [] and errors(HOLDS) == []


@pytest.mark.parametrize("value", NOT_BOOLEANS, ids=repr)
def test_a_condition_that_is_not_a_boolean_fails_the_execution(value):
    """In an `if`, in a `require`, and as what an invariant gives. No value
    is true or false but `true` and `false`: an integer, a text and what
    is none of them choose nothing."""
    got = kind(value)
    for entry, said in (("branch", "if condition"), ("demand", "require condition"), ("say", "require condition")):
        storage = chooses(value)
        assert refusal(lambda: call(CHOOSES, storage, entry)) == f"{said} must be bool, got {got}"
        assert storage == chooses(value)
    for view, said in (("which", "if condition"), ("asked", "require condition")):
        assert refusal(lambda: interpret_view(CHOOSES, chooses(value), view, None)) == f"{said} must be bool, got {got}"
    assert refusal(lambda: call(HOLDS, {"c": value, "n": 0})) == f"invariant 'kept' must be bool, got {got}"


def test_control_a_condition_that_is_a_boolean_chooses_as_before():
    assert call(CHOOSES, chooses(True), "branch")["n"] == 1 and call(CHOOSES, chooses(False), "branch")["n"] == 2
    assert call(CHOOSES, chooses(True), "demand")["n"] == 1 and call(CHOOSES, chooses(True), "say")["n"] == 1
    assert refusal(lambda: call(CHOOSES, chooses(False), "demand")) == "require: requirement failed"
    assert refusal(lambda: call(CHOOSES, chooses(False), "say")) == "require: no"
    assert interpret_view(CHOOSES, chooses(True), "which", None) == 1
    assert interpret_view(CHOOSES, chooses(False), "which", None) == 2
    assert interpret_view(CHOOSES, chooses(True), "asked", None) == 1
    assert refusal(lambda: interpret_view(CHOOSES, chooses(False), "asked", None)) == "require: no"
    assert call(HOLDS, {"c": True, "n": 0}) == {"c": True, "n": 1}
    assert refusal(lambda: call(HOLDS, {"c": False, "n": 0})) == "invariant 'kept' violated"


def test_an_execution_says_of_a_condition_and_of_a_message_what_the_type_checker_says_of_them():
    """The same words in the two places. The checker names the type that
    the code declares, and an execution what the value is: it names the
    invariant too, which the checker names before its error."""
    code = ("contract Same { storage { n: int, } invariant kept { n } "
            "entry go() { if (n) { } require n; require n > 0 with n; } }")
    assert errors(code) == [("invariant kept", "invariant must be bool, got int"),
                            ("entry go", "if condition must be bool, got int"),
                            ("entry go", "require condition must be bool, got int"),
                            ("entry go", "require message must be string, got int")]
    assert refusal(lambda: call(CHOOSES, chooses(7), "branch")) == "if condition must be bool, got int"
    assert refusal(lambda: call(CHOOSES, chooses(7), "demand")) == "require condition must be bool, got int"
    assert refusal(lambda: call(CHOOSES, chooses(False, 7), "say")) == "require message must be string, got int"
    assert refusal(lambda: call(HOLDS, {"c": 7, "n": 0})) == "invariant 'kept' must be bool, got int"


@pytest.mark.parametrize("value", NOT_TEXTS, ids=repr)
def test_the_message_of_a_require_that_refuses_is_a_text(value):
    """A message of another kind fails the execution too, and the error
    says what the value is instead of writing it."""
    said = f"require message must be string, got {kind(value)}"
    assert refusal(lambda: call(CHOOSES, chooses(False, value), "say")) == said
    assert refusal(lambda: interpret_view(CHOOSES, chooses(False, value), "asked", None)) == said


@pytest.mark.parametrize("message", ["no", "", "%d %r {} " + BS + "n", SOMEONE, "\u00e9t\u00e9 \U0001e030\u2028",
                                     "m" * 4096], ids=lambda message: ascii(message)[:24])
def test_control_a_message_that_is_a_text_is_written_as_it_is(message):
    """It is what the contract says to who calls it."""
    assert refusal(lambda: call(CHOOSES, chooses(False, message), "say")) == "require: " + message


def test_control_the_message_of_a_require_that_holds_is_not_evaluated():
    """An execution checks what it uses: the message of a requirement
    that holds is not read."""
    assert call(CHOOSES, chooses(True, 7), "say")["n"] == 1
    code = "contract Unread { storage { n: int, } entry go() { require n == 0 with 1 / 0; n = 1; } }"
    assert call(code, {"n": 0}) == {"n": 1}
    assert refusal(lambda: call(code, {"n": 5}))


def test_what_an_execution_says_of_a_condition_or_of_a_message_is_short_in_ascii_and_does_not_write_the_value():
    for value in ("\U0001e030" * 3, "\u00e9" * 4000, "true", 2 ** 62 + 12345, [12345] * 50, {"12345": 12345}, 1.2345):
        said = [refusal(lambda: call(CHOOSES, chooses(value), "branch")),
                refusal(lambda: call(CHOOSES, chooses(value), "demand")),
                refusal(lambda: call(HOLDS, {"c": value, "n": 0}))]
        if kind(value) != TEXT:
            said.append(refusal(lambda: call(CHOOSES, chooses(False, value), "say")))
        for text in said:
            assert text.isascii() and len(text) <= 48, text
            assert "12345" not in text and "true" not in text and not text.endswith(("]", "}", "'")), text


CONDITION = {       # where a condition stands: a code around it, and what the two places say of what is no boolean
    "if": ("view v() -> int {{ if ({}) {{ return 1; }} return 2; }}", "if condition must be bool, got {}"),
    "require": ("view v() -> int {{ require {}; return 1; }}", "require condition must be bool, got {}"),
    "invariant": ("invariant kept {{ {} }} entry go() {{ }}", "invariant must be bool, got {}"),
}


def test_on_conditions_written_at_random_the_type_checker_and_the_interpreter_agree():
    """An expression written at random stands as the condition of an `if`,
    as the one of a `require`, or as an invariant. What the checker
    accepts there, an execution takes for a condition. And each of the
    two says what the page says of what is not a boolean: the checker of
    its type, the execution of its value."""
    rng = random.Random(1224)
    storage = {name: held for name, (_, held) in HELD.items()}
    chosen = accepted = not_a_boolean = refused_before = 0
    for _ in range(1500):
        tree = drawn(rng, 3, rng.choice([None, BOOL, BOOL, INT, TEXT]))
        place = rng.choice(list(CONDITION))
        around, says = CONDITION[place]
        code = DRAWN.replace("LAST", around.format(source(tree)))

        # The type checker: the errors of the expression, then the one of the condition when it has a type.
        type_, expected = reported(tree)
        if type_ not in (None, "bool"):
            expected = expected + [says.format(type_)]
        assert [error.detail for error in type_check(code)] == expected, code
        accepted += expected == []

        # The interpreter, on the same code: no type check comes first.
        if place == "invariant":
            run = lambda: interpret_call(code, dict(storage), "go", None, sender=ZERO, amount=0,       # noqa: E731
                                         self_addr=ITSELF, balance=5)
            says, true, false = "invariant 'kept' must be bool, got {}", storage, "invariant 'kept' violated"
        else:
            run = lambda: interpret_view(code, dict(storage), "v", None, self_addr=ITSELF, balance=5)    # noqa: E731
            true, false = 1, "require: requirement failed" if place == "require" else 2
        try:
            value = value_of(tree)
        except Refused as wrong:
            assert expected != [] and refusal(run) == str(wrong), code
            refused_before += 1
            continue
        except Left:
            assert " must be bool, got " not in refusal(run), code
            continue
        if kind(value) != BOOL:
            assert expected != [], code                          # what the checker accepts is a condition
            assert refusal(run) == says.format(kind(value)), code
            not_a_boolean += 1
        elif value or place == "if":
            assert run() == (true if value else false), code
            chosen += 1
        else:
            assert refusal(run) == false, code
            chosen += 1
    assert accepted > 150 and chosen > 200 and not_a_boolean > 200 and refused_before > 400


# ---------------------------------------------------------------------------
# 9. What a call names: an entry point, a view, a parameter
# ---------------------------------------------------------------------------

NAMES = ("contract Names { storage { n: int, } entry add(by: int, times: int) { n = n + by * times; } "
         "view sum(a: int, b: int) -> int { return a + b + n; } internal hidden() { } }")


@pytest.mark.parametrize("name, named", IN_ASCII + AS_IT_IS, ids=[ascii(name)[:24] for name, _ in IN_ASCII + AS_IT_IS])
def test_a_name_that_a_contract_does_not_have_is_named_in_ascii_and_by_its_first_64_characters(name, named):
    """The entry point that a call names, and the view: the name is as
    long as its caller writes it, and the error is short."""
    assert refusal(lambda: call(NAMES, {"n": 0}, name)) == f"no such entry: {named}"
    assert refusal(lambda: interpret_view(NAMES, {"n": 0}, name, None)) == f"no such view: {named}"


@pytest.mark.parametrize("name, named", NOT_A_TEXT, ids=[named for _, named in NOT_A_TEXT])
def test_a_name_that_is_no_text_is_named_by_what_it_is(name, named):
    assert refusal(lambda: call(NAMES, {"n": 0}, name)) == f"no such entry: {named}"
    assert refusal(lambda: interpret_view(NAMES, {"n": 0}, name, None)) == f"no such view: {named}"


def test_control_a_function_of_another_class_is_named_as_the_code_names_it():
    assert refusal(lambda: call(NAMES, {"n": 0}, "sum")) == "sum is a view, not an entry"
    assert refusal(lambda: call(NAMES, {"n": 0}, "hidden")) == "hidden is a internal, not an entry"
    assert refusal(lambda: interpret_view(NAMES, {"n": 0}, "add", None)) == "add is a entry, not a view"


@pytest.mark.parametrize("params, missing", [({}, "by"), ({"by": 1}, "times"), ({"times": 1}, "by"),
                                             ({"BY": 1, "times ": 2, 7: 3, "": 4}, "by"),
                                             ({"by": 1, "time": 2, "times2": 3}, "times")], ids=repr)
def test_a_call_that_does_not_name_a_parameter_fails_with_an_error_of_the_language(params, missing):
    """The first one that the entry point declares and that the call does
    not name."""
    storage = {"n": 0}
    assert refusal(lambda: call(NAMES, storage, "add", params)) == f"add({missing}): parameter not given"
    assert storage == {"n": 0}


def test_a_view_that_is_not_given_a_parameter_fails_the_same_way():
    assert refusal(lambda: interpret_view(NAMES, {"n": 0}, "sum", {"a": 1})) == "sum(b): parameter not given"
    assert refusal(lambda: interpret_view(NAMES, {"n": 0}, "sum", {})) == "sum(a): parameter not given"


def test_control_a_call_that_names_every_parameter_runs_as_before():
    assert call(NAMES, {"n": 1}, "add", {"by": 2, "times": 3}) == {"n": 7}
    assert call(NAMES, {"n": 1}, "add", {"times": 3, "more": "x", "by": 2}) == {"n": 7}
    assert call(NAMES, {"n": 1}, "add", [2, 3]) == {"n": 7}
    assert call(COUNTER, {"n": 1}, "add", 2) == {"n": 3} and call(COUNTER, {"n": 1}, "add", [2]) == {"n": 3}
    assert interpret_view(NAMES, {"n": 1}, "sum", {"a": 2, "b": 3}) == 6
    assert refusal(lambda: call(NAMES, {"n": 1}, "add", None)) == "add: arity mismatch (0 vs 2)"
    assert refusal(lambda: call(NAMES, {"n": 1}, "add", [1])) == "add: arity mismatch (1 vs 2)"
    assert refusal(lambda: call(NAMES, {"n": 1}, "add", {"by": None, "times": 1})) == (
        "add(by): expected int, got NoneType")


# ---------------------------------------------------------------------------
# 10. In a block
# ---------------------------------------------------------------------------

KRN = 1_000_000
BAKER, ALICE, BOB = (KernKeypair.from_seed(bytes([seed]) * 32) for seed in (1, 3, 4))
COUNTER = "contract Counter { storage { n: int, } entry add(by: int) { n = n + by; } }"
HELD_BEFORE = "kn1" + "b" * 33      # the address of a contract that a state holds when a chain starts


def new_chain(contracts=None) -> Chain:
    state = {
        "balances": {ALICE.address: 500 * KRN, BOB.address: 500 * KRN},
        "nonces": {},
        "contracts": copy.deepcopy(contracts or {}),
        "validators": [{"address": BAKER.address, "pubkey": BAKER.public_key_b58, "stake": 1000 * KRN}],
    }
    header = BlockHeader(level=0, payload_round=0, timestamp=int(time.time()), parent_hash="0" * 64,
                         state_root=state_root_hex(state), txs_root=txs_merkle_root_hex([]),
                         proposer=BAKER.address, proposer_pubkey=BAKER.public_key_b58)
    header.sign(BAKER)
    return Chain(Block(header=header, transactions=[], commits=[]), state["validators"], initial_state=state)


def next_block(chain_: Chain, transactions) -> Block:
    block = propose_block(parent=chain_.head, mempool=list(transactions), proposer_keypair=BAKER,
                          proposer_pubkey_b58=BAKER.public_key_b58, state_before=chain_.state, round_=1)
    assert [tx.hash() for tx in block.transactions] == [tx.hash() for tx in transactions]
    chain_.append(block)
    return block


def charged(state: dict, tx) -> dict:
    """`state` once `tx` has paid its fee and taken its nonce, and nothing else."""
    after = copy.deepcopy(state)
    after["balances"][tx.sender] -= tx.fee
    after["balances"][BAKER.address] = after["balances"].get(BAKER.address, 0) + tx.fee
    after["nonces"][tx.sender] = tx.nonce + 1
    return after


def test_a_creation_that_uses_a_call_that_has_no_value_fails_and_pays_its_fee():
    made = new_chain()
    origination = make_origination(ALICE, EXPECTS["the value assigned to a field"], None, 0)
    state = copy.deepcopy(made.state)
    result = apply_transaction(state, origination, baker=BAKER.address)
    assert not result.ok and result.error == f"type errors in contract:\n  - [entry go] {NO_TYPE}"
    assert state == charged(made.state, origination) and state["contracts"] == {}
    # The proposer and the node that validates agree.
    next_block(made, [origination, make_origination(ALICE, EXPECTS_NONE["a statement"], None, 1)])
    assert made.height == 1 and len(made.state["contracts"]) == 1


def test_a_contract_created_before_fails_where_an_operator_refuses_and_runs_where_none_does():
    """A state that a node from before could hold: this contract uses the
    value of a function that declares no type, and it was created. A call
    fails like any other operation that fails when an operator refuses an
    operand, in a block that is valid, and a call that reaches no such
    operator does what it did."""
    assert errors(LOOSE) != []
    made = new_chain({HELD_BEFORE: {"code": LOOSE, "storage": dict(EMPTY)}})
    formatting = make_call(BOB, HELD_BEFORE, "format", {"x": "\U0001e030"}, amount=3 * KRN, nonce=0)
    state = copy.deepcopy(made.state)
    result = apply_transaction(state, formatting, baker=BAKER.address)
    assert not result.ok and result.error == "% not defined on (text, text)"
    assert state == charged(made.state, formatting)                  # the amount of the call has not moved
    assert state["contracts"][HELD_BEFORE]["storage"] == EMPTY

    next_block(made, [formatting, make_call(BOB, HELD_BEFORE, "add", {}, nonce=1),
                      make_call(BOB, HELD_BEFORE, "pad", {}, nonce=2), make_call(ALICE, HELD_BEFORE, "add", {})])
    assert made.height == 1 and made.state["contracts"][HELD_BEFORE]["storage"] == {"n": 6, "s": ""}
    assert made.state["balances"].get(HELD_BEFORE, 0) == 0


def test_a_block_whose_state_keeps_a_contract_that_is_not_created_any_more_is_not_replayed(monkeypatch):
    """The block is made with the type checker silenced, which accepts the
    contract; a node that checks the types does not reach the state the
    block names."""
    made = new_chain()
    genesis, start = made.blocks[0], copy.deepcopy(made.state)
    with monkeypatch.context() as silenced:
        silenced.setattr(typecheck, "type_check", lambda code: [])
        block = next_block(made, [make_origination(ALICE, EXPECTS["the value assigned to a field"], None, 0)])
    assert made.height == 1 and len(made.state["contracts"]) == 1
    replayed = Chain(genesis, start["validators"], initial_state=start)
    with pytest.raises(ValueError, match="state_root mismatch"):
        replayed.append(block)
    assert replayed.height == 0 and replayed.state["contracts"] == {}


def test_a_block_whose_state_keeps_what_a_call_that_fails_now_wrote_is_not_replayed(monkeypatch):
    """A storage that keeps `true` in an integer field, as a state from
    before the check of values could. The block is made with a table that
    takes a boolean for an integer under `+`: the call writes 2. A node
    that holds the table of the page fails the call, and does not reach
    the state the block names."""
    held = {HELD_BEFORE: {"code": COUNTER, "storage": {"n": True}}}
    made = new_chain(held)
    genesis, start = made.blocks[0], copy.deepcopy(made.state)
    adding = make_call(BOB, HELD_BEFORE, "add", {"by": 1}, nonce=0)
    with monkeypatch.context() as lifted:
        lifted.setitem(skald._OPERANDS, "+", skald._OPERANDS["+"] + ((BOOL, INT),))
        block = next_block(made, [adding])
    assert made.state["contracts"][HELD_BEFORE]["storage"] == {"n": 2}
    replayed = Chain(genesis, start["validators"], initial_state=start)
    with pytest.raises(ValueError, match="state_root mismatch"):
        replayed.append(block)
    assert replayed.height == 0 and replayed.state["contracts"] == held
    # The node that holds the rule builds another block with the same call: the call fails in it.
    state = copy.deepcopy(start)
    result = apply_transaction(state, adding, baker=BAKER.address)
    assert not result.ok and result.error == "+ not defined on (bool, int)" and state == charged(start, adding)


def test_a_call_whose_condition_is_no_boolean_fails_in_a_block_and_pays_its_fee():
    """A state that a node from before could hold: `1` in a boolean field,
    which the conditions of this contract read."""
    made = new_chain({HELD_BEFORE: {"code": CHOOSES, "storage": chooses(1)}})
    branching = make_call(BOB, HELD_BEFORE, "branch", {}, amount=3 * KRN, nonce=0)
    state = copy.deepcopy(made.state)
    result = apply_transaction(state, branching, baker=BAKER.address)
    assert not result.ok and result.error == "if condition must be bool, got int"
    assert state == charged(made.state, branching)                   # the amount of the call has not moved
    # The proposer and the node that validates agree.
    next_block(made, [branching, make_call(BOB, HELD_BEFORE, "demand", {}, nonce=1),
                      make_call(ALICE, HELD_BEFORE, "say", {})])
    assert made.height == 1 and made.state["contracts"][HELD_BEFORE]["storage"] == chooses(1)
    assert made.state["balances"].get(HELD_BEFORE, 0) == 0


def test_a_block_whose_state_keeps_what_a_condition_that_is_no_boolean_chose_is_not_replayed(monkeypatch):
    """The block is made with a condition that takes any value for true or
    for false, the way Python does: `1` chooses the first branch, and the
    call writes. A node that holds the rule fails the call, and does not
    reach the state the block names."""
    held = {HELD_BEFORE: {"code": CHOOSES, "storage": chooses(1)}}
    made = new_chain(held)
    genesis, start = made.blocks[0], copy.deepcopy(made.state)
    branching = make_call(BOB, HELD_BEFORE, "branch", {}, nonce=0)
    with monkeypatch.context() as lifted:
        lifted.setattr(skald, "_condition", lambda value, what: bool(value))
        block = next_block(made, [branching])
    assert made.state["contracts"][HELD_BEFORE]["storage"] == {"c": 1, "m": "no", "n": 1}
    replayed = Chain(genesis, start["validators"], initial_state=start)
    with pytest.raises(ValueError, match="state_root mismatch"):
        replayed.append(block)
    assert replayed.height == 0 and replayed.state["contracts"] == held


def test_a_call_that_names_no_entry_point_of_the_contract_or_not_every_parameter_fails_and_pays_its_fee():
    """The result of the transaction keeps the error whole: it is short,
    whatever the call names."""
    made = new_chain({HELD_BEFORE: {"code": COUNTER, "storage": {"n": 0}}})
    for entry, params, said in (("e" * 5000, {}, "no such entry: '" + "e" * SHOWN + "'... (5000 characters)"),
                                ("\U0001e030", {}, "no such entry: '" + BS + "U0001e030'"),
                                ("add", {}, "add(by): parameter not given"),
                                ("add", {"b": 1, "BY": 2}, "add(by): parameter not given")):
        tx, state = make_call(BOB, HELD_BEFORE, entry, params, nonce=0), copy.deepcopy(made.state)
        result = apply_transaction(state, tx, baker=BAKER.address)
        assert not result.ok and result.error == said
        assert state == charged(made.state, tx)


# ---------------------------------------------------------------------------
# 11. Structure version 1 is as it was
# ---------------------------------------------------------------------------

def test_what_the_language_says_to_structure_version_1_is_an_answer_or_a_refusal():
    """Section 9.16 asks the language whether a code is accepted and what
    an execution leaves: a contract that is not created any more is a code
    that the language refuses, and an execution that an operator fails
    leaves nothing. No question is answered by an exception."""
    asked = transition.Interpreter()
    receives = {"storage": dict(EMPTY), "sender": SOMEONE, "amount": 0, "self": ITSELF, "balance": 0}
    assert asked.says(0, {"asks": "declares", "code": EXPECTS["the value assigned to a field"]}) is None
    assert asked.says(1, {"asks": "declares", "code": EXPECTS_NONE["a statement"]}) == {
        "n": "int", "flag": "bool", "label": "string"}
    for position, (entry, params, leaves) in enumerate((("format", {"x": "x"}, None), ("pad", {}, None),
                                                        ("repeat", {}, None), ("none", {}, None),
                                                        ("add", {}, {"n": 3, "s": ""})), start=2):
        question = {"asks": "leaves", "code": LOOSE, "entry": entry, "params": params, "receives": receives}
        assert asked.says(position, question) == leaves
    assert asked.language["2"] == {"receives": receives} and asked.language["6"]["leaves"] == {"n": 3, "s": ""}
    # A condition that is no boolean, an entry point that the contract does not have, a parameter that
    # is not named: a refusal each. And the same questions are answered when nothing is refused.
    for position, (code, storage, entry, params, leaves) in enumerate((
            (CHOOSES, chooses(1), "branch", {}, None), (CHOOSES, chooses("x"), "demand", {}, None),
            (CHOOSES, chooses(False, 7), "say", {}, None),
            (CHOOSES, chooses(True, 7), "say", {}, {"c": True, "m": 7, "n": 1}),
            (CHOOSES, chooses(True), "branch", {}, {"c": True, "m": "no", "n": 1}),
            (HOLDS, {"c": 0, "n": 0}, "go", {}, None), (COUNTER, {"n": 0}, "missing", {}, None),
            (COUNTER, {"n": 0}, "add", {}, None), (COUNTER, {"n": 0}, "add", {"by": 2}, {"n": 2})), start=7):
        question = {"asks": "leaves", "code": code, "entry": entry, "params": params,
                    "receives": {**receives, "storage": storage}}
        assert asked.says(position, question) == leaves, (entry, storage)


# ---------------------------------------------------------------------------
# 12. The pages and the heads of the modules say the rule
# ---------------------------------------------------------------------------

def table(name: str, after: str, before: str) -> list:
    """The rows of the table that stands between two texts of a page: their cells."""
    text = (ROOT / "docs" / name).read_text(encoding="utf-8").split(after)[1].split(before)[0]
    rows = [line.strip().strip("|").split(" | ") for line in text.splitlines() if line.startswith("| ")]
    return [[cell.strip() for cell in row] for row in rows[1:] if not set(row[0]) <= set("-: ")]


def written(cell: str) -> list:
    """The words a cell writes between two grave accents."""
    return [word.replace(BS + "|", "|") for word in re.findall(r"`([^`]+)`", cell)]


def test_the_page_of_the_language_writes_the_table_that_the_two_places_hold():
    binary, unary = {}, {}
    for operators, operands, result in table("skald-language.md", "An operator takes operands of its type",
                                             "Nothing is converted"):
        results = written(result)
        if operators.startswith("unary"):
            assert operands.startswith("one ") and len(written(operands)) == 1
            unary[written(operators)[0]] = (written(operands)[0], results[0])
            continue
        if operands == "two operands of one type, any of the four":
            row = {(type_, type_): results[0] for type_ in FOUR}
        else:
            assert re.fullmatch(r"two `\w+`(, or two `\w+`)?", operands), operands
            row = {(type_, type_): results[position] for position, type_ in enumerate(written(operands))}
        for operator in written(operators):
            assert operator not in binary
            binary[operator] = row
    assert binary == TYPED and unary == {operator: (type_, type_) for operator, type_ in UNARY_TYPED.items()}
    assert binary == {operator: {row[:2]: row[2] for row in rows} for operator, rows in typecheck._BINOP_RULES.items()}
    assert unary == {operator: rows[0] for operator, rows in typecheck._UNARY_RULES.items()}
    assert checked({operator: [(*pair, result) for pair, result in row.items()] for operator, row in binary.items()}
                   ) == {operator: {pair: TAKES[operator][pair] for pair in pairs}
                         for operator, pairs in skald._OPERANDS.items()}


def test_control_the_page_of_the_type_checker_writes_the_same_table():
    binary, unary = {}, {}
    for operators, operands, result in table("typecheck.md", "### Operator typing", "Notably absent"):
        if operators.startswith("unary"):
            unary[written(operators)[0]] = (written(operands)[0], written(result)[0])
            continue
        pairs = ([(type_, type_) for type_ in FOUR] if operands == "`(T, T)` for primitive T"
                 else [tuple(written(operands)[0].strip("()").split(", "))])
        for operator in written(operators):
            binary.setdefault(operator, {}).update({pair: written(result)[0] for pair in pairs})
    assert binary == TYPED and unary == {operator: (type_, type_) for operator, type_ in UNARY_TYPED.items()}


def test_the_page_of_the_language_says_what_an_operator_takes_and_what_an_execution_refuses():
    language = page("skald-language.md")
    operators = language.split("## Operators (lowest to highest precedence)")[1].split("## Conditions and messages")[0]
    for sentence in (
        "An operator takes operands of its type, and nothing else:",
        "Nothing is converted: `true` and `false` are not integers, `1` is not a boolean, and a text is neither.",
        "The rule is held twice.",
        "The type checker holds it on the types a code declares, before a contract is created "
        "([typecheck.md](typecheck.md)).",
        "An execution holds it again on the values, whatever the type checker saw of the code: an operator looks "
        "at its operands before it computes, and an operand that is not of its type fails the execution like a "
        "`require` that refuses, with a text such as `% not defined on (text, int)`.",
        "The error names each operand by what it is: `int`, `bool`, `text`, or `no value` for what is none of "
        "them, such as what a function that has no value gives.",
        "An execution tells an integer, a boolean and a text apart: under an operator, a `string` and an `address` "
        "are both texts for it, and the type checker alone tells one from the other.",
        "`&&` and `||` look at their left operand first.",
        "When it is not a boolean, the right one is not evaluated, and the error says so: `&& not defined on (int, "
        "not evaluated)`.",
        "A division or a remainder by zero fails the execution the same way, with `division by zero` or "
        "`remainder by zero`.",
    ):
        assert sentence in operators, sentence
    # The texts the page gives are those of an execution.
    assert refusal(lambda: given("a % b", a="x", b=1)) == "% not defined on (text, int)"
    assert refusal(lambda: given("a && b", a=1, b=True)) == "&& not defined on (int, not evaluated)"
    assert refusal(lambda: given("a / b", a=1, b=0)) == "division by zero"
    assert refusal(lambda: given("a % b", a=1, b=0)) == "remainder by zero"
    assert {kind(value) for value in SAMPLES} == {"int", "bool", "text", "no value"}
    assert refusal(lambda: call(LOOSE, dict(EMPTY), "none")) == "+ not defined on (int, no value)"
    # What the type checker alone tells apart: an execution joins and compares two texts.
    assert given("a + b", "string", a=SOMEONE, b="x") == SOMEONE + "x"
    assert given("a == b", "bool", a=SOMEONE, b="x") is False

    classes = language.split("## Function classes")[1].split("## Storage rules")[0]
    for sentence in (
        "A function that declares no type is called for what it does, not for a value.",
        "Its call stands as a statement of its own, `log();`, or as what another function that declares no type "
        "returns.",
        "Wherever a code expects a value, the type checker refuses the call ([typecheck.md](typecheck.md)): as an "
        "operand, as an argument, in an assignment, in a `let`, in a condition, in the message of a `require`, in "
        "an invariant, or as what a function that declares a type returns: the expression of a `return`, or the "
        "last expression of a view or of an internal function.",
        "Such a contract is not created.",
    ):
        assert sentence in classes, sentence

    bounds = language.split("## Bounds")[1].split("## Example: Counter")[0]
    for sentence in (
        "A text and a number are as long as the code that writes them.",
        f"The reader names a word that it does not expect by its first {skald.MAX_QUOTED_CHARS} characters, and by "
        "how many it has when it has more.",
        "An execution names the same way a text that it is given where an address is expected, and the name of an "
        "entry point or of a view that the contract does not have.",
        "Both write these characters in ASCII, a character outside it by its code: how Python prints a character "
        "depends on its version, and what the language says of a word or of such a text does not.",
        "Where an address is expected and the value is not a text, the error says what the value is, as it does "
        "for the three other types, and does not write it.",
    ):
        assert sentence in bounds, sentence


def test_the_page_of_the_language_says_what_a_condition_and_a_message_are_and_what_a_call_names():
    language = page("skald-language.md")
    conditions = language.split("## Conditions and messages")[1].split("## Built-in identifiers")[0]
    for sentence in (
        "A condition is a boolean: the condition of an `if`, the condition of a `require`, and what an invariant "
        "gives.",
        "Nothing else is true or false: an integer is not true for being other than zero, nor a text for holding a "
        "character.",
        "The rule is held twice, like the rule of the operators.",
        "The type checker holds it on the types a code declares ([typecheck.md](typecheck.md)).",
        "An execution holds it again on the values, whatever the type checker saw of the code: a condition that is "
        "not a boolean fails the execution like a `require` that refuses, with `if condition must be bool, got "
        "int`, `require condition must be bool, got text` or `invariant 'kept' must be bool, got no value`.",
        "The error says what the value is, in the words of the operators, and does not write it.",
        "The message of a `require` is a text: what the contract says to who calls it.",
        "When the requirement refuses, the execution fails with `require: ` and the message, written as it is, or "
        "with `require: requirement failed` when the code gives none.",
        "A message that is not a text fails the execution with `require message must be string, got int`: the "
        "error says what the value is and does not write it.",
        "The message is evaluated when the requirement refuses, and only then.",
    ):
        assert sentence in conditions, sentence
    # The texts the page gives are those of an execution.
    assert refusal(lambda: call(CHOOSES, chooses(7), "branch")) == "if condition must be bool, got int"
    assert refusal(lambda: call(CHOOSES, chooses("x"), "demand")) == "require condition must be bool, got text"
    assert refusal(lambda: call(HOLDS, {"c": None, "n": 0})) == "invariant 'kept' must be bool, got no value"
    assert refusal(lambda: call(CHOOSES, chooses(False, 7), "say")) == "require message must be string, got int"
    assert refusal(lambda: call(CHOOSES, chooses(False), "demand")) == "require: requirement failed"

    notes = language.split("## Implementation notes")[1]
    for sentence in (
        "`entry` and `view` name a function that the contract has, of that class, and `params` gives its "
        "parameters: a value for each one under its name, a list of the values, one value alone, or nothing.",
        "A name that the contract does not have fails with `no such entry: 'name'` or `no such view: 'name'`, and "
        "a parameter that is not named with `add(by): parameter not given`, for the first that is missing.",
        "Both are errors of the language (`SkaldError`).",
    ):
        assert sentence in notes, sentence
    assert refusal(lambda: call(COUNTER, {"n": 0}, "name")) == "no such entry: 'name'"
    assert refusal(lambda: interpret_view(COUNTER, {"n": 0}, "name", None)) == "no such view: 'name'"
    assert refusal(lambda: call(COUNTER, {"n": 0}, "add", {})) == "add(by): parameter not given"


def test_the_page_of_the_type_checker_says_where_a_call_that_has_no_value_stands():
    checker = page("typecheck.md")
    said = errors(loose("n = log(1);"))
    assert len(said) == 1
    assert ("| The call of a function that declares no type stands where no value is expected | "
            f"`{said[0][1]}` |") in checker
    reports = checker.split("## What the checker reports")[1].split("## Type rules")[0]
    for sentence in (
        "The checker reports its errors in the order it finds them: the storage, the invariants, each function in "
        "the order the code declares it, then the call cycles, then what the invariants and the views reach.",
        "Every rule reports in that one order, where its error stands in the code, whatever the other rules report "
        "of the contract.",
        "A call that has no value is reported like any other error of an expression: once, where it stands, and "
        "the rule that asked for its type adds nothing.",
    ):
        assert sentence in reports, sentence
    assert errors(loose('n = "x"; n = quiet() + 1; flag = 1 + true;')) == [
        ONE, ("entry go", NO_TYPE), ("entry go", "+ not defined on (int, bool)")]
    enforces = checker.split("## What the checker enforces")[1].split("## What the checker reports")[0]
    assert ("An execution holds again, on the values, what the checker holds on the types for the operands of an "
            "operator, for a condition and for the message of a `require` ([`skald-language.md`](skald-language.md), "
            "\"Operators\" and \"Conditions and messages\"): a call runs a code whose types it does not check."
            ) in enforces
    typing = checker.split("### Operator typing")[1].split("### Function call typing")[0]
    assert ("An execution holds the same table on the values, before it computes "
            "([`skald-language.md`](skald-language.md), \"Operators\").") in typing
    assert "The interpreter does not lean on this check: a call runs a code whose types it does not check." in typing
    calls = checker.split("### Function call typing")[1].split("### View and entry distinction")[0]
    for sentence in (
        "The call's result type is `R` (or `unit` if `R` is absent).",
        "A call of type `unit` has no value.",
        "It stands as a statement of its own, or as what another function that declares no type returns.",
        "Wherever a code expects a value, the checker refuses it: as an operand, as an argument, in an "
        "assignment, in a `let`, in a condition, in the message of a `require`, in an invariant, or as what a "
        "function that declares a type returns: the expression of a `return`, or the last expression of a view or "
        "of an internal function.",
        "No code names the type `unit`: a type that a code calls `unit` is a type that does not exist.",
    ):
        assert sentence in calls, sentence


def test_the_page_of_stability_names_the_fifth_change():
    """After the four it names already, in the part of the language: what
    is not accepted any more, what an execution refuses, and what becomes
    of a contract created before. Then, once for the five changes, what
    becomes of a block made before."""
    stability = page("api-stability.md").split("### 3.3 Skald language")[1].split("### 3.4")[0]
    fourth, fifth, blocks = (stability.index(start) for start in (
        "A fourth change came to it:", "A fifth change came to it:", "A node applies a block, whenever it was made,"))
    assert fourth < fifth < blocks
    for sentence in (
        "A fifth change came to it: an execution checks what it uses.",
        "An operator takes operands of its type and nothing else, a condition is a boolean, and the call of a "
        "function that declares no type has no value ([`skald-language.md`](skald-language.md), \"Operators\", "
        "\"Conditions and messages\" and \"Function classes\").",
        "What is not accepted any more: a contract that uses such a call where a code expects a value, as an "
        "operand, as an argument, in an assignment, in a `let`, in a condition, in the message of a `require`, in "
        "an invariant, or as what a function that declares a type returns: the expression of a `return`, or the "
        "last expression of a view or of an internal function.",
        "Such a contract is not created.",
        "An execution that gives an operator an operand that is not of its type fails before the operator "
        "computes: a text or a boolean where an integer is expected, a value of one type compared with a value of "
        "another.",
        "An execution whose condition is not a boolean fails where the condition stands: an integer, a text or no "
        "value as the condition of an `if` or of a `require`, or as what an invariant gives.",
        "A contract created before is still read.",
        "A call to it fails when its execution reaches such an operator or such a condition, and still pays its "
        "fee; a call that reaches none does what it did.",
        "Each call checks the invariants: a contract whose invariant reaches such an operator, or gives no "
        "boolean, every time it is checked fails at every call, which still pays its fee, and what its address "
        "holds stays there.",
        "Nothing repairs it when its code is the cause; when a field of its storage is the cause, only a call that "
        "writes the field again without reading it does.",
        "A storage that keeps `true` or `false` in an integer field, which a contract could be given while an "
        "integer value still took a boolean, is the same case: no operator counts it for 1 or for 0, and each "
        "execution that computes with the field fails.",
        "So is a storage that keeps an integer or a text in a boolean field: no condition takes it for true or for "
        "false, and each execution that chooses by the field, or computes with it, fails.",
        "Some errors are said otherwise, which changes no code that is accepted and nothing that a transaction "
        "does to the state: the words of an error are not stable (section 3.2).",
        "Three of them change for a reason of their own.",
        "The message of a `require` that refuses is a text: of a message of another kind, the error says what it "
        "is and does not write it.",
        "A call that does not name a parameter of its entry point fails with an error of the language that names "
        "the parameter.",
        "The reader names a word that it does not expect, and an execution a text that it is given where an "
        "address is expected or as the name of an entry point or of a view, by its first 64 characters, in ASCII.",
    ):
        assert sentence in stability[fifth:blocks], sentence
    assert stability.count(" change came to it:") == 4 and "A sixth change" not in stability
    results = " ".join(page("api-stability.md").split("### 3.2")[1].split("### 3.3")[0].split())
    assert ("The words of an error are not stable: a version may say an error otherwise, apart from the words "
            "that the pages quote.") in results
    assert "Three more things are said otherwise" not in stability
    assert ("A block made before is refused when one of its transactions did what the five changes above refuse: "
            "when it created a contract that is not created any more, or when it is a call that fails now and that "
            "changed the storage of the contract or paid it.") in stability[blocks:]
    assert "the four changes above" not in stability
    # What the paragraph names is what the language does.
    for place in EXPECTS:
        assert errors(EXPECTS[place]) != [], place
    for expression, a, b in (("a % b", "x", 1), ("a * b", "x", 3), ("a + b", True, 1), ("a - b", 1, False),
                             ("a == b", 1, True), ("a == b", "1", 1), ("a != b", False, "")):
        assert OPERAND.match(refusal(lambda: given(expression, "bool", a=a, b=b)))
    assert refusal(lambda: call(COUNTER, {"n": True}, "add", {"by": 1})) == "+ not defined on (bool, int)"
    assert refusal(lambda: call(COUNTER, {"n": False}, "add", {"by": 1})) == "+ not defined on (bool, int)"
    assert call(LOOSE, dict(EMPTY), "add") == {"n": 3, "s": ""}
    for value in (1, 0, "x", "", None):
        assert refusal(lambda: call(CHOOSES, chooses(value), "branch")).startswith("if condition must be bool, got ")
        assert refusal(lambda: call(CHOOSES, chooses(value), "demand")).startswith("require condition must be bool")
        assert refusal(lambda: call(HOLDS, {"c": value, "n": 0})).startswith("invariant 'kept' must be bool, got ")
        assert call(CHOOSES, chooses(True, value), "say")["n"] == 1         # a call that reaches none does what it did


def test_the_heads_of_the_two_modules_say_the_rule_of_the_operands():
    interpreter = " ".join(skald.__doc__.split())
    for sentence in (
        "It is statically typed: a type checker (kern.skald.typecheck) reads a contract before it is originated, "
        "and this interpreter checks values again at runtime: what an operator takes, what a condition and the "
        "message of a `require` are, what a field, a parameter or a `let` is given, and what a view or an "
        "internal function that declares a type returns.",
        "A condition is a boolean, for an execution as for the type checker: the condition of an `if` or of a "
        "`require`, and what an invariant gives.",
        "The message of a `require` that refuses is a text.",
        "A call names an entry point that the contract has, and each parameter that the entry point declares when "
        "it names them.",
        "What is not so fails the execution by an error of the language (`SkaldError`), with a short text in ASCII.",
        "An operator takes operands of its type and nothing else.",
        "The type checker holds the rule on the types a code declares, and this interpreter holds it on the "
        "values, with a table of its own: an operator looks at its operands before it computes, and a boolean is "
        "not an integer.",
        "Neither leans on the other: a call and a view run a code whose types they do not check.",
    ):
        assert sentence in interpreter, sentence
    checker = " ".join(typecheck.__doc__.split())
    for sentence in (
        "14. No call of a function that declares no type stands where the code expects a value: an operand, an "
        "argument, what is assigned, what a `let` starts with, a condition, a message, an invariant, or what a "
        "function that declares a type returns (see `_valued`).",
        "Every rule reports in that one order, where its error stands in the code, whatever the other rules report "
        "of the contract.",
        "The interpreter holds rule 4 again on the values of an execution, with a table of its own "
        "(`kern.skald._OPERANDS`): neither leans on the other.",
    ):
        assert sentence in checker, sentence


ORDER = ("contract Order { storage { n: int, m: int, k: int, } internal bump() -> int { n = n + 1; return n; } "
         "internal pair(a: int, b: int) -> int { return a * 10 + b; } "
         "entry args() { m = pair(bump(), n); } entry operands() { k = bump() * 10 + n; } }")


def test_an_expression_evaluates_its_operands_and_a_call_its_arguments_from_left_to_right():
    """A function that a code calls in an expression can write a field: the
    order of evaluation is part of what a contract keeps, and the page of
    the language says it."""
    assert type_check(ORDER) == []
    empty = {"n": 0, "m": 0, "k": 0}
    assert call(ORDER, dict(empty), "args") == {"n": 1, "m": 11, "k": 0}       # 10 if the arguments ran last first
    assert call(ORDER, dict(empty), "operands") == {"n": 1, "m": 0, "k": 11}   # 10 if the right operand ran first
    language = " ".join(page("skald-language.md").split())
    for sentence in (
        "An expression evaluates its operands from left to right, and a call evaluates its arguments in the order "
        "they are written.",
        "Two texts are equal when they hold the same characters, one by one, with nothing normalized.",
        "under an operator, a `string` and an `address` are both texts for it",
        "A name that the function does not declare is not read.",
    ):
        assert sentence in language, sentence
