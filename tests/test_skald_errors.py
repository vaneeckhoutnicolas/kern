# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What the language says of a code that it refuses is short.

Four bounds hold, each in one place:

- a name is 64 characters at most, wherever a code writes one: the reader
  does not read a code that writes a longer one;
- the type checker reports 64 errors at most, in the order it finds them,
  which is the same in every process; when a contract has more, the check
  stops, and one more entry says so;
- an error names five names of the code at most, and a call cycle by eight
  of its functions at most;
- the result of a transaction keeps 1,024 characters of the text of an
  error at most, and says so when the text was longer.

The bound on names is a rule of the language: it decides which code is
read, on every node alike. The three others bound a text and nothing else:
whether a contract is created, and what a transaction leaves in the state,
do not depend on them.
"""
from __future__ import annotations

import copy
import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path

import pytest

import kern.chain as chain
import kern.skald as skald
import kern.skald.typecheck as typecheck
from kern import keys, schemas, transition
from kern.block import Block, BlockHeader, txs_merkle_root_hex
from kern.chain import ApplyResult, Chain, apply_block, apply_transaction, derive_contract_address, state_root_hex
from kern.consensus import propose_block
from kern.crypto import KernKeypair
from kern.skald import SkaldError, interpret_call, interpret_origination, interpret_view, parse
from kern.skald.typecheck import assert_type_correct, type_check
from kern.transaction import (
    OpKind, Transaction, make_call, make_delegate_stake, make_governance_propose, make_governance_vote,
    make_origination, make_transfer,
)

ROOT = Path(__file__).resolve().parent.parent
SOMEONE, ITSELF = "kn1" + "a" * 33, "kn1" + "c" * 33

NAME = 64           # the characters of a name
ERRORS = 64         # the errors a check reports
CYCLE = 8           # the functions an error names of a call cycle
KEPT = 1024         # the characters a result keeps of the text of an error

TOO_LONG = r"^a name is 64 characters at most: the one at pos \d+ has {}$"
TOO_MANY = "too many errors: the checker reports the first 64 and stops"
LAST = ("contract", TOO_MANY)


def wide(tag: str, length: int = NAME) -> str:
    """A name of `length` characters that starts with `tag`."""
    assert len(tag) < 24 <= length
    return (tag + "_" * length)[:length]


RUN = "_" * 32      # each name that `wide` makes holds this run once


def errors(code: str) -> list:
    """What the type checker says of `code`: where, and what."""
    return [(error.where, error.detail) for error in type_check(code)]


def call(code: str, storage: dict, entry: str, params=None, **context) -> dict:
    """The storage after `entry(params)`, called by SOMEONE with no amount.
    The code is given to the interpreter as it is: no type check comes first."""
    return interpret_call(code, storage, entry, params,
                          **{"sender": SOMEONE, "amount": 0, "self_addr": ITSELF, **context})


def refused(code: str, message: str) -> None:
    """The three doors refuse `code`, each with `message`."""
    for read in (parse, type_check, lambda source: interpret_origination(source, None)):
        with pytest.raises(SkaldError, match=message):
            read(code)


def page(name: str) -> str:
    """A page, its spaces made one."""
    return " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())


# ---------------------------------------------------------------------------
# 1. The bounds have a name
# ---------------------------------------------------------------------------

def test_the_bounds_are_constants_of_the_modules_that_hold_them():
    assert getattr(skald, "MAX_NAME_CHARS", None) == NAME
    assert getattr(typecheck, "MAX_ERRORS", None) == ERRORS
    assert getattr(typecheck, "MAX_CYCLE_NAMES", None) == CYCLE
    assert getattr(chain, "MAX_ERROR_CHARS", None) == KEPT


# ---------------------------------------------------------------------------
# 2. A name is 64 characters at most
# ---------------------------------------------------------------------------

PLACES = {          # a code that writes the name `NAME` in one place
    "the contract": "contract NAME { storage { n: int, } }",
    "a field": "contract C { storage { n: int, NAME: int, } }",
    "the type of a field": "contract C { storage { n: NAME, } }",
    "an entry point": "contract C { storage { n: int, } entry NAME() { n = 1; } }",
    "a view": "contract C { storage { n: int, } view NAME() -> int { n } }",
    "an internal function": "contract C { storage { n: int, } internal NAME() { n = 1; } }",
    "a parameter": "contract C { storage { n: int, } entry f(NAME: int) { n = NAME; } }",
    "the type of a parameter": "contract C { storage { n: int, } entry f(a: NAME) { n = 1; } }",
    "the type a function returns": "contract C { storage { n: int, } view v() -> NAME { n } }",
    "a local": "contract C { storage { n: int, } entry f() { let NAME: int = 1; n = NAME; } }",
    "the type of a local": "contract C { storage { n: int, } entry f() { let x: NAME = 1; } }",
    "an invariant": "contract C { storage { n: int, } invariant NAME { n >= 0 } }",
    "a name that is read": "contract C { storage { n: int, } entry f() { n = NAME; } }",
    "a name that is assigned": "contract C { storage { n: int, } entry f() { NAME = 1; } }",
    "a function that is called": "contract C { storage { n: int, } entry f() { n = NAME(); } }",
}
DECLARED = ["the contract", "a field", "an entry point", "a view", "an internal function", "a parameter", "a local",
            "an invariant"]


def written(place: str, length: int) -> str:
    """The code of `place`, with a name of `length` characters."""
    return PLACES[place].replace("NAME", wide("long", length))


@pytest.mark.parametrize("place", list(PLACES))
def test_a_code_that_writes_a_name_of_65_characters_is_not_read(place):
    code = written(place, NAME + 1)
    refused(code, TOO_LONG.format(NAME + 1))
    with pytest.raises(SkaldError, match=TOO_LONG.format(NAME + 1)):
        call(code, {"n": 0}, "f")
    with pytest.raises(SkaldError, match=TOO_LONG.format(NAME + 1)):
        interpret_view(code, {"n": 0}, "v", None)


@pytest.mark.parametrize("place", list(PLACES))
def test_control_a_code_that_writes_a_name_of_64_characters_is_read(place):
    code = written(place, NAME)
    parse(code)
    if place in DECLARED:
        assert type_check(code) == []
        assert interpret_origination(code, None)["n"] == 0


def test_a_name_too_long_is_named_by_its_position_and_its_length_and_not_written_again():
    with pytest.raises(SkaldError) as refusal:
        parse("contract " + "a" * 65 + " { }")
    assert str(refusal.value) == "a name is 64 characters at most: the one at pos 9 has 65"
    with pytest.raises(SkaldError) as refusal:
        parse("contract C { storage { n: int, " + "b" * 5000 + ": int, } }")
    assert str(refusal.value) == "a name is 64 characters at most: the one at pos 31 has 5000"


@pytest.mark.parametrize("length", [65, 66, 128, 4096, 60_000])
def test_a_name_of_any_length_beyond_the_bound_is_refused_the_same_way(length):
    refused(written("a field", length), TOO_LONG.format(length))


MISPLACED = {       # a code that writes the name `NAME` where the grammar expects something else
    "where the contract starts": "NAME",
    "where a declaration is expected": "contract C { NAME }",
    "where the storage opens": "contract C { storage NAME { n: int, } }",
    "where a colon is expected": "contract C { storage { n NAME int, } }",
    "where a parameter list opens": "contract C { storage { n: int, } entry f NAME () { n = 1; } }",
    "where a semicolon is expected": "contract C { storage { n: int, } entry f() { n = 1 NAME } }",
    "after the contract": "contract C { storage { n: int, } } NAME",
}


@pytest.mark.parametrize("code", MISPLACED.values(), ids=list(MISPLACED))
def test_a_name_too_long_is_not_written_again_where_the_grammar_expects_something_else(code):
    """The reader holds the bound, before the grammar looks at the name:
    the error says how long the name is, and not what was expected there."""
    for length in (NAME + 1, 5000):
        refused(code.replace("NAME", "a" * length), TOO_LONG.format(length))


def test_control_what_is_not_a_name_is_as_long_as_before():
    """A run of letters in a comment or in a text is not a name, and
    neither is a number."""
    letters = "a" * 500
    code = ("// " + letters + "\ncontract C { storage { n: int, s: string, } entry f() { s = \"" + letters + "\"; "
            "require n >= 0 with \"" + letters + "\"; } entry g() { n = " + "0" * 500 + "7; } } // " + letters)
    assert type_check(code) == []
    assert call(code, {"n": 0, "s": ""}, "f") == {"n": 0, "s": letters}
    assert call(code, {"n": 0, "s": ""}, "g") == {"n": 7, "s": ""}


def test_control_a_contract_whose_names_are_all_64_characters_long_is_created_and_called():
    c, field, twice, by, kept, held, add, get = (
        wide(tag) for tag in ("C", "field", "twice", "by", "kept", "held", "add", "get"))
    code = (f"contract {c} {{ storage {{ {field}: int, }} invariant {held} {{ {field} >= 0 }} "
            f"internal {twice}({by}: int) -> int {{ let {kept}: int = {by} + {by}; return {kept}; }} "
            f"entry {add}({by}: int) {{ {field} = {field} + {twice}({by}); }} view {get}() -> int {{ {field} }} }}")
    assert type_check(code) == []
    assert interpret_origination(code, {field: 1}) == {field: 1}
    assert call(code, {field: 1}, add, {by: 2}) == {field: 5}
    assert interpret_view(code, {field: 5}, get, None) == 5
    with pytest.raises(SkaldError, match=f"^invariant '{held}' violated$"):
        call(code, {field: 1}, add, {by: -2})


# ---------------------------------------------------------------------------
# 3. The type checker reports 64 errors at most
# ---------------------------------------------------------------------------

ONE = ("entry go", "cannot assign string to n of type int")


def wrong(count: int, more: str = "") -> str:
    """A contract with `count` type errors, one for each statement of its
    entry point, and `more`."""
    return "contract Wrong { storage { n: int, } entry go() { " + 'n = "x"; ' * count + "} " + more + "}"


@pytest.mark.parametrize("count", [1, 2, 63, 64])
def test_control_64_errors_or_fewer_are_all_reported(count):
    assert errors(wrong(count)) == [ONE] * count


FOUR_CYCLES = " ".join(f"internal r{k}() {{ r{k}(); }}" for k in range(4)) + " "


def test_control_64_errors_of_two_rules_are_all_reported():
    """60 in the statements of a function and four call cycles."""
    said = errors(wrong(60, FOUR_CYCLES))
    assert said[:60] == [ONE] * 60 and len(said) == 64 and LAST not in said
    assert all(where == "contract" and "call cycle: r" in detail for where, detail in said[60:])


def test_the_bound_counts_the_errors_of_a_check_whatever_rule_reports_them():
    """One more error in the function, and the last call cycle is the
    65th error of the check."""
    cycles = errors(wrong(0, FOUR_CYCLES))
    assert len(cycles) == 4
    assert errors(wrong(61, FOUR_CYCLES)) == [ONE] * 61 + cycles[:3] + [LAST]


def test_the_65th_error_is_not_reported_and_a_last_entry_says_so():
    said = type_check(wrong(65))
    assert [(error.where, error.detail) for error in said] == [ONE] * 64 + [LAST]
    assert str(said[-1]) == "[contract] too many errors: the checker reports the first 64 and stops"


@pytest.mark.parametrize("count", [66, 200, 5000])
def test_a_check_reports_64_errors_whatever_the_code_holds(count):
    assert errors(wrong(count)) == [ONE] * 64 + [LAST]


SEVERAL = 100
EACH = range(SEVERAL)
WRITERS = " ".join(f"internal w{k:03d}() -> int {{ n = {k}; return n; }}" for k in EACH)
ALL = "internal all(" + ", ".join(f"p{k:03d}: int" for k in EACH) + ") -> bool { return true; }"


def family(declarations: str = "", body: str = "n = 1;", function: str = "entry go()", fields: str = "") -> str:
    """A contract of a field `n`, of `declarations`, and of one more function."""
    return f"contract F {{ storage {{ n: int, {fields}}} {declarations} {function} {{ {body} }} }}"


FAMILIES = {        # contracts of 100 errors of one rule, for each rule of the checker
    "fields of a type that does not exist":
        family(fields="".join(f"f{k:03d}: nothing, " for k in EACH)),
    "fields of one name":
        family(fields="n: int, " * SEVERAL),
    "invariants that are not conditions":
        family(" ".join(f"invariant i{k:03d} {{ n }}" for k in EACH)),
    "parameters of one name":
        family(function="entry go(" + ", ".join(["p: int"] * (SEVERAL + 1)) + ")"),
    "parameters of a type that does not exist":
        family(function="entry go(" + ", ".join(f"p{k:03d}: nothing" for k in EACH) + ")"),
    "parameters that bear the name of a field":
        family(fields="".join(f"f{k:03d}: int, " for k in EACH),
               function="entry go(" + ", ".join(f"f{k:03d}: int" for k in EACH) + ")"),
    "functions that return a type that does not exist":
        family(" ".join(f"internal r{k:03d}() -> nothing {{ }}" for k in EACH)),
    "views that declare no type":
        family(" ".join(f"view v{k:03d}() {{ 1 }}" for k in EACH)),
    "views that end with no expression":
        family(" ".join(f"view v{k:03d}() -> int {{ let x: int = 1; }}" for k in EACH)),
    "functions whose last expression is of another type":
        family(" ".join(f"internal r{k:03d}() -> int {{ true }}" for k in EACH)),
    "assignments to names that nothing declares":
        family(body="".join(f"u{k:03d} = 1; " for k in EACH)),
    "assignments of another type":
        family(body="n = true; " * SEVERAL),
    "assignments to a field in a view":
        family(function="view peek() -> int", body="n = 1; " * SEVERAL + "n"),
    "locals that bear the name of a field":
        family(body="let n: int = 1; " * SEVERAL),
    "locals of a type that does not exist":         # and `DECLARED`, below
        family("internal quiet() -> nothing { }", "".join(f"let x{k:03d}: nothing = quiet(); " for k in EACH)),
    "locals that start with a value of another type":
        family(body="".join(f"let x{k:03d}: int = true; " for k in EACH)),
    "conditions of a require that are not conditions":
        family(body="require 1; " * SEVERAL),
    "messages of a require that are not texts":
        family(body="require true with 1; " * SEVERAL),
    "conditions of an if that are not conditions":
        family(body="if (1) { } " * SEVERAL),
    "returns of another type":
        family(function="internal back() -> int", body="return true; " * SEVERAL),
    "names that nothing declares, in one statement":
        family(ALL, "require all(" + ", ".join(f"u{k:03d}" for k in EACH) + ");"),
    "operators before a value of another type":
        family(body="n = -true; " * SEVERAL),
    "operators between values of two types":
        family(body="n = 1 + true; " * SEVERAL),
    "calls of functions that nothing declares":
        family(body="nobody(); " * SEVERAL),
    "calls of an entry point":
        family("entry other() { n = 2; }", "other(); " * SEVERAL),
    "calls with an argument too few":
        family("internal one(a: int) { }", "one(); " * SEVERAL),
    "calls with an argument of another type":
        family("internal one(a: int) { }", "one(true); " * SEVERAL),
    "calls that have no value, where the code expects one":
        family("internal quiet() { }", "n = quiet(); " * SEVERAL),
    "functions that call themselves":
        family(" ".join(f"internal r{k:03d}() {{ r{k:03d}(); }}" for k in EACH)),
    "calls of a view to functions that write":
        family(WRITERS, "".join(f"w{k:03d}(); " for k in EACH) + "n", "view peek() -> int"),
    "calls of an invariant to functions that write":
        family(WRITERS + " " + ALL + " invariant kept { all(" + ", ".join(f"w{k:03d}()" for k in EACH) + ") }"),
    "functions with one error each":
        family(" ".join(f"entry e{k:03d}() {{ n = true; }}" for k in EACH)),
}
TWO_RULES = wrong(60, WRITERS + " view peek() -> int { " + "".join(f"w{k:03d}(); " for k in EACH) + "n } ")
# A `let` of a type that does not exist starts with a value of that type, or its statement holds a second
# error. One function gives such a value in the family of that rule: its declaration is one error more.
DECLARED = ("internal quiet", "unknown return type 'nothing'")


def test_every_rule_reports_through_the_one_place_that_holds_the_bound():
    """Read in the source of the checker: 32 rules report an error, two of
    which no code reaches from the reader, and one of which serves the
    views and the invariants. The 32 families above are those 30 rules,
    one of them twice, and a last one that spreads its errors over as many
    functions."""
    source = Path(typecheck.__file__).read_text(encoding="utf-8")
    assert source.count("self._report(TypeError(") == 32
    assert source.count("self.errors.append(") == 2 and source.count(".errors.append(") == 2
    assert source.count("unknown statement {tag!r}") == source.count("unknown expression tag {tag!r}") == 1
    assert len(FAMILIES) == 32


@pytest.mark.parametrize("code", FAMILIES.values(), ids=list(FAMILIES))
def test_every_rule_of_the_checker_stops_at_64_errors(code):
    said = errors(code)
    assert len(said) == ERRORS + 1 and said[-1] == LAST and LAST not in said[:-1]


@pytest.mark.parametrize("code", [*FAMILIES.values(), TWO_RULES], ids=[*FAMILIES, "errors of two rules"])
def test_the_errors_reported_are_the_first_that_a_check_without_the_bound_finds(code, monkeypatch):
    said = errors(code)
    monkeypatch.setattr(typecheck, "MAX_ERRORS", 10 ** 9)
    every = errors(code)
    assert len(every) == (160 if code is TWO_RULES else SEVERAL + every.count(DECLARED)) and LAST not in every
    assert said == every[:ERRORS] + [LAST]


def test_control_the_families_are_100_errors_of_one_rule_each_and_no_two_of_the_same(monkeypatch):
    monkeypatch.setattr(typecheck, "MAX_ERRORS", 10 ** 9, raising=False)
    rules = {}
    for name, code in FAMILIES.items():
        said = [error for error in errors(code) if error != DECLARED]
        shapes = {re.sub(r"\d+", "0", f"[{where}] {detail}") for where, detail in said}
        assert len(shapes) == 1, name
        rules[name] = shapes.pop()
    assert len(set(rules.values())) == len(FAMILIES)


def test_a_check_that_has_said_its_last_word_reads_no_further(monkeypatch):
    """Three functions, of which the first holds 65 errors: the check
    stops in it."""
    read = []
    check_function = typecheck.TypeChecker._check_function

    def counted(self, function):
        read.append(function.name)
        return check_function(self, function)

    monkeypatch.setattr(typecheck.TypeChecker, "_check_function", counted)
    assert errors(wrong(3, "entry then() { n = 1; } entry last() { n = 2; } ")) == [ONE] * 3
    assert read == ["go", "then", "last"]
    del read[:]
    assert errors(wrong(65, "entry then() { n = 1; } entry last() { n = 2; } "))[-1] == LAST
    assert read == ["go"]


def test_a_creation_is_refused_with_the_errors_that_the_check_reports():
    """One line for each, under a line that says what they are: 66 lines
    at most."""
    for count, lines in ((1, 2), (64, 65), (65, 66), (5000, 66)):
        code = wrong(count)
        text = "type errors in contract:\n" + "\n".join(f"  - {error}" for error in type_check(code))
        for refuse in (lambda: interpret_origination(code, None), lambda: assert_type_correct(code)):
            with pytest.raises(SkaldError) as refusal:
                refuse()
            assert str(refusal.value) == text
        assert len(text.split("\n")) == lines
        assert text.endswith("  - [contract] " + TOO_MANY) == (count > ERRORS)


CHILD = r'''
import sys
sys.path.insert(0, sys.argv[1])
from kern.skald.typecheck import type_check
print("\n".join(str(error) for error in type_check(sys.argv[2])))
'''


def test_the_errors_reported_are_the_same_in_every_process():
    """Each in a process of its own, with another seed for its hash tables:
    the calls of a function are kept in a set, and the bound keeps the
    first errors of an order that no seed changes."""
    names = ["kappa", "beta", "omega", "alpha", "zeta", "gamma", "theta", "delta", "eta", "iota", "mu", "nu"]
    code = ("contract Order { storage { n: int, } "
            + " ".join(f"internal {name}() {{ n = n + 1; {names[(k + 5) % len(names)]}(); {name}(); }}"
                       for k, name in enumerate(names))
            + " ".join(f" view v{k}() -> int {{ " + " ".join(f"{name}();" for name in names) + " return n; }"
                       for k in range(6)) + " }")
    said = []
    for seed in ("0", "1", "2", "3"):
        done = subprocess.run([sys.executable, "-B", "-c", CHILD, str(ROOT), code], capture_output=True, text=True,
                              timeout=120, env={**os.environ, "PYTHONHASHSEED": seed})
        assert done.returncode == 0, done.stderr[-2000:]
        said.append(done.stdout.splitlines())
    assert said[0] == [str(error) for error in type_check(code)]
    assert len(said[0]) == ERRORS + 1 and said[0][-1] == "[contract] " + TOO_MANY
    assert said[1:] == [said[0]] * 3
    assert sum("call cycle: " in line for line in said[0]) > len(names)        # cycles, then what the views reach
    assert sum(line.startswith("[view v") for line in said[0]) > len(names)


# ---------------------------------------------------------------------------
# 4. An error names a few names of the code
# ---------------------------------------------------------------------------

LONGEST = 256 + (CYCLE + 1) * (NAME + 4)        # no error is longer: 868 characters

EVERY_RULE = """
contract Rules {
    storage { n: int, flag: bool, odd: Strange, other: Stranger, n: int, }
    invariant sums { n + 1 }
    invariant watches { poke() > 0 }
    internal poke() -> int { n = n + 1; return n; }
    internal relay() -> int { return poke(); }
    internal takes(first: int, second: Strange) -> int { return first; }
    internal loops() -> int { return loops(); }
    entry stop() { n = 2; }
    entry go(twice: int, twice: int, flag: int, shape: Unknown) -> Nothing {
        missing = 1;
        n = odd;
        let n: int = 1;
        let fresh: Nowhere = 1;
        let kept: Stranger = odd;
        require odd;
        require n > 0 with other;
        if (other) { n = 1; }
        n = absent;
        n = -odd;
        n = odd + other;
        n = nobody();
        n = takes(1);
        n = takes(1, other);
        n = stop();
        return odd;
    }
    view sees() { n = 1; }
    view ends() -> int { let x: int = 1; }
    view yields() -> Stranger { odd }
    view reaches() -> int { relay(); return poke(); }
}
"""
WORDS = skald.KEYWORDS | skald.BUILTINS | {"int", "bool", "string", "address"}


def widened(code: str) -> str:
    """`code`, each of its names made 64 characters long."""
    return re.sub(r"[A-Za-z_][A-Za-z0-9_]*",
                  lambda name: name.group() if name.group() in WORDS else wide(name.group()), code)


def shape(error) -> str:
    """An error, with `N` for each name of the code and `0` for each number."""
    return re.sub(r"\d+", "0", re.sub(r"[A-Za-z0-9]+_{32,}", "N", str(error)))


def test_control_an_error_names_five_names_of_the_code_at_most():
    """Every rule of the checker, on a contract whose names are all 64
    characters long. An error is counted by the names it holds: where it
    stands, and what it says."""
    said = type_check(widened(EVERY_RULE))
    counted = {shape(error): str(error).count(RUN) for error in said}
    assert len(counted) == 34 and len(said) < ERRORS
    assert max(counted.values()) == 5
    assert counted["[entry N] N() arg 0 (N): expected N, got N"] == 5
    assert counted["[invariant N] invariant cannot mutate storage field 'N' (assigned in 'N', which it calls)"] == 3
    assert counted["[view N] view function cannot mutate storage field 'N' (assigned in 'N', which it reaches by "
                   "calling 'N')"] == 4
    assert all(len(str(error)) <= 64 + 5 * (NAME + 16) for error in said)
    # The contract says as much with its names as they are written.
    assert len(type_check(EVERY_RULE)) == len(said)


def ring(functions: int, name=lambda k: f"f{k:04d}") -> str:
    """Functions that call each other in a circle: each one calls the
    next, and the last one calls the first."""
    return ("contract Ring { storage { n: int, } "
            + " ".join(f"internal {name(k)}() {{ {name((k + 1) % functions)}(); }}" for k in range(functions)) + " }")


def cycle(code: str) -> str:
    """How the one error of `code` writes its call cycle."""
    said = type_check(code)
    assert len(said) == 1 and said[0].where == "contract"
    start, end = "recursion is not allowed in Skald (call cycle: ", (
        "); rewrite without recursion so execution depth is statically bounded and deterministic across all nodes")
    assert said[0].detail.startswith(start) and said[0].detail.endswith(end)
    return said[0].detail[len(start):-len(end)]


@pytest.mark.parametrize("functions", [1, 2, 3, 7, 8])
def test_control_a_cycle_of_eight_functions_at_most_is_written_whole(functions):
    assert cycle(ring(functions)) == " -> ".join(f"f{k % functions:04d}" for k in range(functions + 1))


@pytest.mark.parametrize("functions", [9, 10, 64, 3000])
def test_a_longer_cycle_is_written_with_its_first_seven_functions_and_its_last_one(functions):
    assert cycle(ring(functions)) == (
        "f0000 -> f0001 -> f0002 -> f0003 -> f0004 -> f0005 -> f0006 -> ... -> "
        f"f{functions - 1:04d} -> f0000, {functions} functions")


def test_a_cycle_of_any_length_names_nine_names_at_most():
    for functions in (8, 9, 500):
        said = type_check(ring(functions, lambda k: wide(f"f{k:04d}")))
        assert len(said) == 1 and str(said[0]).count(RUN) == 9
        assert 9 * NAME < len(str(said[0])) <= LONGEST


def test_a_long_cycle_that_other_functions_lead_to_is_written_from_its_own_first_function():
    """Three functions lead to a ring of ten: the cycle is the ring, not
    the way to it. Its first seven functions, its last one, and ten."""
    lead = "internal a0() { a1(); } internal a1() { a2(); } internal a2() { r00(); } "
    circle = " ".join(f"internal r{k:02d}() {{ r{(k + 1) % 10:02d}(); }}" for k in range(10))
    assert cycle("contract Led { storage { n: int, } " + lead + circle + " }") == (
        "r00 -> r01 -> r02 -> r03 -> r04 -> r05 -> r06 -> ... -> r09 -> r00, 10 functions")


def test_a_long_cycle_that_closes_in_the_middle_of_a_chain_is_written_from_where_it_closes():
    """Twelve functions in a row, and the last one calls the fourth: a
    cycle of nine functions, which starts at the fourth."""
    row = " ".join(f"internal a{k:02d}() {{ a{k + 1:02d}(); }}" for k in range(11)) + " internal a11() { a03(); }"
    assert cycle("contract Row { storage { n: int, } " + row + " }") == (
        "a03 -> a04 -> a05 -> a06 -> a07 -> a08 -> a09 -> ... -> a11 -> a03, 9 functions")


def test_control_a_short_cycle_that_other_functions_lead_to_is_written_whole():
    lead = "internal a0() { a1(); } internal a1() { r0(); } "
    circle = " ".join(f"internal r{k}() {{ r{(k + 1) % 8}(); }}" for k in range(8))
    assert cycle("contract Led { storage { n: int, } " + lead + circle + " }") == (
        "r0 -> r1 -> r2 -> r3 -> r4 -> r5 -> r6 -> r7 -> r0")


def fan(functions: int) -> str:
    """Functions in a row: each one calls the next, when there is one, and
    the first. Each one closes a cycle of its own."""
    return ("contract Fan { storage { n: int, } "
            + " ".join(f"internal f{k:04d}() {{ " + (f"f{k + 1:04d}(); " if k + 1 < functions else "") + "f0000(); }"
                       for k in range(functions)) + " }")


def test_cycles_that_share_their_functions_are_each_reported_once_and_bounded_like_any_error():
    said = [str(error) for error in type_check(fan(40))]
    assert len(said) == 40 and len(set(said)) == 40
    assert all("call cycle: f0000 -> " in text and len(text) <= LONGEST for text in said)
    said = [str(error) for error in type_check(fan(400))]
    assert len(said) == ERRORS + 1 and said[-1] == "[contract] " + TOO_MANY
    assert all(len(text) <= LONGEST for text in said)


def ragged(rng: random.Random) -> str:
    """A contract written at random, whose names are all 64 characters
    long: fields and parameters of types that exist or not, statements
    that are right or not, functions that call each other or not."""
    types = ["int", "bool", "string", "address", wide("Ta"), wide("Tb")]
    fields = [wide(f"field{k}") for k in range(rng.randint(1, 5))]
    functions = [wide(f"function{k}") for k in range(rng.randint(2, 10))]
    locals_ = [wide(f"local{k}") for k in range(3)]

    def term(depth: int) -> str:
        kind = rng.randrange(6 if depth else 2)
        if kind == 0:
            return rng.choice(fields + locals_ + [wide("nothing")])
        if kind == 1:
            return rng.choice(["1", "true", '""', "sender", "amount"])
        if kind == 2:
            return (rng.choice(functions + [wide("nobody")]) + "("
                    + ", ".join(term(depth - 1) for _ in range(rng.randrange(3))) + ")")
        if kind == 3:
            return rng.choice(["-", "!"]) + rng.choice(fields)
        return rng.choice(fields) + " " + rng.choice(["+", "<", "==", "&&"]) + " " + term(depth - 1)

    def statement() -> str:
        kind = rng.randrange(6)
        if kind == 0:
            return rng.choice(fields + locals_ + [wide("nothing")]) + " = " + term(2) + "; "
        if kind == 1:
            return "let " + rng.choice(locals_ + fields) + ": " + rng.choice(types) + " = " + term(2) + "; "
        if kind == 2:
            return "require " + term(2) + " with " + term(1) + "; "
        if kind == 3:
            return "if (" + term(2) + ") { " + rng.choice(fields) + " = " + term(1) + "; } "
        if kind == 4:
            return "return " + term(2) + "; "
        return term(2) + "; "

    parts = ["storage { " + "".join(f"{name}: {rng.choice(types)}, " for name in fields + fields[:rng.randrange(2)])
             + "}"]
    for k in range(rng.randrange(4)):
        parts.append("invariant " + wide(f"invariant{k}") + " { " + term(2) + " }")
    for name in functions:
        params = ", ".join(rng.choice(locals_ + fields) + ": " + rng.choice(types) for _ in range(rng.randrange(3)))
        returns = rng.choice(["", "", " -> " + rng.choice(types)])
        body = "".join(statement() for _ in range(rng.randint(1, 30)))
        parts.append(rng.choice(["entry", "view", "internal"]) + f" {name}({params}){returns} {{ {body}}}")
    return "contract " + wide("Ragged") + " { " + " ".join(parts) + " }"


def test_what_a_check_says_of_any_code_is_short():
    """Contracts written at random with the longest names: 65 entries at
    most, none longer than 868 characters, and a creation is refused
    with a text that holds them all."""
    rng = random.Random(NAME)
    most = longest = stopped = 0
    for _ in range(150):
        code = ragged(rng)
        said = [str(error) for error in type_check(code)]
        assert said and len(said) <= ERRORS + 1, code
        assert max(len(text) for text in said) <= LONGEST and max(text.count(RUN) for text in said) <= CYCLE + 1
        with pytest.raises(SkaldError) as refusal:
            interpret_origination(code, None)
        assert len(str(refusal.value)) <= (ERRORS + 2) * (LONGEST + 5)
        most, longest = max(most, len(said)), max(longest, max(len(text) for text in said))
        stopped += said[-1] == "[contract] " + TOO_MANY
    assert most == ERRORS + 1 and stopped > 50 and longest > 5 * NAME


# ---------------------------------------------------------------------------
# 5. The result of a transaction keeps 1,024 characters of an error
# ---------------------------------------------------------------------------

def kept(text: str) -> str:
    """What a result keeps of `text`."""
    if len(text) <= KEPT:
        return text
    mark = f" ... (cut: {len(text)} characters in all)"
    return text[:KEPT - len(mark)] + mark


@pytest.mark.parametrize("length", [0, 1, 1023, 1024])
def test_control_a_result_keeps_a_text_of_1024_characters_or_fewer_as_it_is(length):
    assert ApplyResult(ok=False, error="x" * length).error == "x" * length
    assert ApplyResult(ok=True).error is None


@pytest.mark.parametrize("length", [1025, 5000, 1_000_000])
def test_a_result_keeps_the_beginning_of_a_longer_text_and_says_how_long_it_was(length):
    result = ApplyResult(ok=False, error="x" * length, gas_used=7)
    assert len(result.error) == KEPT and result.error == kept("x" * length)
    assert result.error.endswith(f" ... (cut: {length} characters in all)") and result.error.startswith("x" * 900)
    assert (result.ok, result.gas_used, result.new_contract, result.extra) == (False, 7, None, None)


def test_a_result_keeps_what_it_keeps_of_a_text_outside_ascii_too():
    text = "\u00e9\u65e5\U0001fae8" * 2000
    assert ApplyResult(ok=False, error=text).error == kept(text) and len(kept(text)) == KEPT


@pytest.mark.parametrize("bound", [0, 1, 10, 33, 34, 64, KEPT])
def test_a_result_never_keeps_more_than_the_bound_whatever_the_bound_is(bound, monkeypatch):
    """The words that say how long the text was are longer than the lowest
    of these bounds: the result keeps the beginning of those words then,
    and never more characters than the bound."""
    monkeypatch.setattr(chain, "MAX_ERROR_CHARS", bound)
    words = " ... (cut: 5000 characters in all)"
    result = ApplyResult(ok=False, error="x" * 5000)
    assert len(result.error) == bound and result.error == ("x" * max(bound - len(words), 0) + words)[:bound]


def test_a_result_counts_the_characters_of_a_text_and_not_its_bytes():
    """1,024 characters outside ASCII are 2,048 bytes and more: the
    result keeps them as they are, and cuts a text of one character more."""
    for character in ("\u00e9", "\u65e5", "\U0001fae8"):
        assert ApplyResult(ok=False, error=character * KEPT).error == character * KEPT
        cut = ApplyResult(ok=False, error=character * (KEPT + 1)).error
        assert len(cut) == KEPT and cut == kept(character * (KEPT + 1))
        assert cut.endswith(f" ... (cut: {KEPT + 1} characters in all)") and cut.startswith(character * 900)


KRN = 1_000_000
BAKER, ALICE, BOB = (KernKeypair.from_seed(bytes([seed]) * 32) for seed in (1, 3, 4))
COUNTER = "contract Counter { storage { n: int, } entry add(by: int) { n = n + by; } }"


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


def proposed(chain_: Chain, transactions) -> Block:
    block = propose_block(parent=chain_.head, mempool=list(transactions), proposer_keypair=BAKER,
                          proposer_pubkey_b58=BAKER.public_key_b58, state_before=chain_.state, round_=1)
    assert [tx.hash() for tx in block.transactions] == [tx.hash() for tx in transactions]
    return block


def next_block(chain_: Chain, transactions) -> Block:
    block = proposed(chain_, transactions)
    chain_.append(block)
    return block


def charged(state: dict, tx) -> dict:
    """`state` once `tx` has paid its fee and taken its nonce, and nothing else."""
    after = copy.deepcopy(state)
    after["balances"][tx.sender] -= tx.fee
    after["balances"][BAKER.address] = after["balances"].get(BAKER.address, 0) + tx.fee
    after["nonces"][tx.sender] = tx.nonce + 1
    return after


def on_track(tx, track: str):
    """`tx`, a transaction of the governance, signed again for `track`."""
    tx.params["track"] = track
    return tx.sign(BOB)


# The message of a `require` is what a contract says to who calls it: a text, of 4,096 characters here, which
# the error writes as it is. An invariant of this contract meets the `require` when the contract is created.
LOUD = ('contract Loud { storage { n: int, } internal sure() -> bool { require n > 0 with "' + "m" * 4096
        + '"; return true; } invariant kept { sure() } entry go() { n = 1; } }')
LONG_TEXTS = {      # a transaction that fails, and the text of its error before a result keeps it
    "a creation with more errors than the check reports": (
        lambda address: make_origination(ALICE, widened(wrong(200)), None, 0),
        lambda tx: "type errors in contract:\n" + "\n".join(f"  - {error}" for error in type_check(tx.code))),
    "a creation that a require refuses with a message as long as a text can be": (
        lambda address: make_origination(ALICE, LOUD, None, 0),
        lambda tx: "require: " + "m" * 4096),
    "a call to a contract that the state does not hold": (
        lambda address: make_call(BOB, "kn1" + "z" * 5000, "add", {"by": 1}, nonce=0),
        lambda tx: "contract kn1" + "z" * 5000 + " not found"),
    "a delegation to a validator that the state does not have": (
        lambda address: make_delegate_stake(BOB, "kn1" + "z" * 5000, 0, amount=5),
        lambda tx: "validator kn1" + "z" * 5000 + " not in active set"),
    "a proposal on a track that is not one": (
        lambda address: on_track(make_governance_propose(BOB, "protocol", {}, 0), "t" * 5000),
        lambda tx: "invalid track: " + "t" * 5000),
    "a vote on a track that is not one": (
        lambda address: on_track(make_governance_vote(BOB, "protocol", "p", "yes", 0), "t" * 5000),
        lambda tx: "invalid track: " + "t" * 5000),
}


@pytest.mark.parametrize("make, text", LONG_TEXTS.values(), ids=list(LONG_TEXTS))
def test_a_transaction_that_fails_keeps_1024_characters_of_its_error_and_pays_its_fee(make, text):
    made = new_chain()
    origination = make_origination(BOB, COUNTER, None, 0)
    address = derive_contract_address(origination.hash())
    before = copy.deepcopy(made.state)
    before["contracts"][address] = {"code": COUNTER, "storage": {"n": 0}}

    tx, state = make(address), copy.deepcopy(before)
    result = apply_transaction(state, tx, baker=BAKER.address)
    assert not result.ok and len(text(tx)) > 4 * KEPT
    assert result.error == kept(text(tx)) and len(result.error) == KEPT
    assert state == charged(before, tx)


def test_the_results_of_a_block_keep_1024_characters_of_each_error():
    made = new_chain()
    transactions = [make_origination(ALICE, widened(wrong(200)), None, 0),
                    make_origination(ALICE, widened(fan(200)), None, 1),
                    make_call(BOB, "kn1" + "z" * 5000, "add", {"by": 1}, nonce=0),
                    make_transfer(BOB, ALICE.address, 1, 1),
                    make_origination(ALICE, COUNTER, None, 2)]
    block = proposed(made, transactions)
    state, results = apply_block(made.state, block)
    assert [result.ok for result in results] == [False, False, False, True, True]
    assert [len(result.error) for result in results[:3]] == [KEPT] * 3
    assert all(" ... (cut: " in result.error and result.error.endswith(" characters in all)") for result in results[:3])
    assert results[0].error.startswith("type errors in contract:\n  - [entry go")
    assert len(state["contracts"]) == 1 and state_root_hex(state) == block.header.state_root


def test_no_kind_of_transaction_builds_a_result_that_passes_the_bound(monkeypatch):
    """A transaction of each kind, which carries nothing of what its kind
    asks for. The texts of these errors are short: the bound is set below
    them here, and each result that fails keeps that many characters."""
    monkeypatch.setattr(chain, "MAX_ERROR_CHARS", 16)
    made, failed = new_chain(), []
    for kind in OpKind:
        tx = Transaction(kind=kind, sender=BOB.address, sender_pubkey=BOB.public_key_b58, nonce=0, fee=10_000,
                         gas_limit=100_000, params={}).sign(BOB)
        result = apply_transaction(copy.deepcopy(made.state), tx, baker=BAKER.address)
        if not result.ok:
            failed.append(kind)
            assert len(result.error) == 16 and result.error.startswith(" ... (cut: "), kind
    assert len(failed) >= len(OpKind) - 1


def test_control_an_error_shorter_than_the_bound_is_kept_whole():
    made = new_chain()
    result = apply_transaction(copy.deepcopy(made.state), make_origination(ALICE, wrong(3), None, 0),
                               baker=BAKER.address)
    assert result.error == "type errors in contract:\n" + "\n".join(["  - [entry go] " + ONE[1]] * 3)


# ---------------------------------------------------------------------------
# 6. In a block: the bound on names is a rule, the bounds on texts are not
# ---------------------------------------------------------------------------

def test_a_creation_whose_code_writes_a_name_too_long_fails_and_pays_its_fee():
    made = new_chain()
    code = written("a field", NAME + 1)
    origination = make_origination(ALICE, code, None, 0)
    state = copy.deepcopy(made.state)
    result = apply_transaction(state, origination, baker=BAKER.address)
    assert not result.ok
    assert result.error == f"a name is 64 characters at most: the one at pos {code.index('long')} has 65"
    assert state == charged(made.state, origination) and state["contracts"] == {}
    # The proposer and the node that validates agree.
    next_block(made, [origination])
    assert made.height == 1 and made.state["contracts"] == {}


def test_a_contract_created_before_whose_code_writes_a_name_too_long_is_not_called_any_more():
    """A state that a node from before could hold: the code of this contract
    was read when it was created. A call fails like any other operation
    that fails, in a block that is valid."""
    made = new_chain()
    origination = make_origination(ALICE, COUNTER, None, 0)
    next_block(made, [origination])
    address = derive_contract_address(origination.hash())
    longer = COUNTER.replace("by", wide("by", NAME + 1))
    before = copy.deepcopy(made.state)
    before["contracts"][address] = {"code": longer, "storage": {"n": 2}}
    before["balances"][address] = 7

    # The call fails and pays its fee. What it attaches does not move: the
    # storage of the contract and what its address holds are as they were.
    adding = make_call(BOB, address, "add", {wide("by", NAME + 1): 2}, amount=9, nonce=0)
    state = copy.deepcopy(before)
    result = apply_transaction(state, adding, baker=BAKER.address)
    assert not result.ok
    assert result.error == f"a name is 64 characters at most: the one at pos {longer.index('by_')} has 65"
    assert state == charged(before, adding)
    assert state["contracts"][address] == {"code": longer, "storage": {"n": 2}} and state["balances"][address] == 7
    with pytest.raises(SkaldError, match=TOO_LONG.format(NAME + 1)):
        interpret_view(longer, {"n": 2}, "add", None)


def test_a_block_that_creates_a_contract_with_a_longer_name_is_not_replayed(monkeypatch):
    """The block is made with the bound lifted, which reads that contract;
    a node that holds the bound does not reach the state the block names."""
    made = new_chain()
    genesis, start = made.blocks[0], copy.deepcopy(made.state)
    with monkeypatch.context() as lifted:
        lifted.setattr(skald, "MAX_NAME_CHARS", 10 ** 6)
        block = next_block(made, [make_origination(ALICE, written("a field", NAME + 1), None, 0)])
    assert made.height == 1 and len(made.state["contracts"]) == 1
    replayed = Chain(genesis, start["validators"], initial_state=start)
    with pytest.raises(ValueError, match="state_root mismatch"):
        replayed.append(block)
    assert replayed.height == 0 and replayed.state["contracts"] == {}


def test_a_block_is_refused_for_what_its_transactions_do_and_not_for_what_its_state_keeps(monkeypatch):
    """Four blocks made with the bound lifted: the creation of a contract
    with a longer name, a call that pays it and changes its storage, a
    transfer, a call to another contract. A node that holds the bound does
    not replay the chain. From the state kept before each block, it refuses
    the first two, and reaches the state that each of the last two names,
    which still keeps the contract."""
    made = new_chain()
    genesis, states = made.blocks[0], [copy.deepcopy(made.state)]
    longer = COUNTER.replace("by", wide("by", NAME + 1))
    creations = [make_origination(ALICE, longer, None, 0), make_origination(ALICE, COUNTER, None, 1)]
    held, other = (derive_contract_address(creation.hash()) for creation in creations)
    with monkeypatch.context() as lifted:
        lifted.setattr(skald, "MAX_NAME_CHARS", 10 ** 6)
        for transactions in (creations,
                             [make_call(BOB, held, "add", {wide("by", NAME + 1): 2}, amount=7, nonce=0)],
                             [make_transfer(BOB, ALICE.address, 11, 1)],
                             [make_call(BOB, other, "add", {"by": 5}, nonce=2)]):
            next_block(made, transactions)
            states.append(copy.deepcopy(made.state))
    blocks = list(made.blocks)
    assert made.height == 4 and states[4]["contracts"][held]["storage"] == {"n": 2} and states[4]["balances"][held] == 7

    def applied(level: int) -> dict:
        """The state a node reaches with the block of `level`, from the state kept before it."""
        node = Chain(genesis, states[0]["validators"], initial_state=states[level - 1])
        node.blocks = blocks[:level]
        node.append(blocks[level])
        return node.state

    for level in (1, 2):
        with pytest.raises(ValueError, match="state_root mismatch"):
            applied(level)
    for level in (3, 4):
        assert applied(level) == states[level] and states[level]["contracts"][held]["code"] == longer
    replayed = Chain(genesis, states[0]["validators"], initial_state=states[0])
    with pytest.raises(ValueError, match="state_root mismatch"):
        replayed.append(blocks[1])
    assert replayed.height == 0 and replayed.state == states[0]


TEXT_BOUNDS = {
    "the lowest": {"MAX_ERRORS": 1, "MAX_CYCLE_NAMES": 2, "MAX_ERROR_CHARS": 64},
    "as they are": {},
    "none": {"MAX_ERRORS": 10 ** 9, "MAX_CYCLE_NAMES": 10 ** 9, "MAX_ERROR_CHARS": 10 ** 9},
}
APPLIED = [COUNTER, wrong(1), wrong(64), wrong(65), wrong(300), ring(1), ring(40), fan(100), FAMILIES[
    "calls of a view to functions that write"], widened(EVERY_RULE), written("a field", NAME + 1)]


def test_what_a_block_leaves_does_not_depend_on_the_bounds_of_the_texts(monkeypatch):
    """The same transactions, under three sets of bounds on the texts:
    each one succeeds or fails alike, and the blocks reach one state."""
    seen = {}
    for name, bounds in TEXT_BOUNDS.items():
        with monkeypatch.context() as other:
            for constant, value in bounds.items():
                other.setattr(chain if constant == "MAX_ERROR_CHARS" else typecheck, constant, value)
            made = new_chain()
            transactions = [make_origination(ALICE, code, None, nonce) for nonce, code in enumerate(APPLIED)]
            transactions.append(make_call(BOB, derive_contract_address(transactions[0].hash()), "e" * 3000, {}))
            block = proposed(made, transactions)
            state, results = apply_block(made.state, block)
            made.append(block)
            assert state == made.state and made.height == 1
            seen[name] = ([result.ok for result in results], state, [len(result.error or "") for result in results])
    oks, state, lengths = seen["as they are"]
    assert oks == [True] + [False] * (len(APPLIED) - 1) + [False] and len(state["contracts"]) == 1
    for name in ("the lowest", "none"):
        assert seen[name][:2] == (oks, state), name
    # The texts are what the bounds change, and nothing else.
    assert max(seen["the lowest"][2]) == 64 and max(lengths) == KEPT and max(seen["none"][2]) > 20 * KEPT
    assert len({state_root_hex(seen[name][1]) for name in seen}) == 1


# ---------------------------------------------------------------------------
# 7. Structure version 1: a name of the language is a `name`
# ---------------------------------------------------------------------------

def is_a_name(text: str) -> bool:
    """Whether a text is a `name` of structure version 1."""
    try:
        schemas.NAME(text, b"")
    except schemas.Refused:
        return False
    return True


def test_a_name_of_the_language_is_a_name_of_structure_version_1():
    """A `name` of structure version 1 is 64 characters at most, and so is
    a name of the language: the language declares no field that a state
    could not hold."""
    field = lambda length: "contract Long { storage { " + "a" * length + ": bool, } }"       # noqa: E731
    asked = transition.Interpreter()
    assert asked.says(0, {"asks": "declares", "code": field(NAME)}) == {"a" * NAME: "bool"}
    assert asked.says(1, {"asks": "declares", "code": field(NAME + 1)}) is None
    assert is_a_name("a" * NAME) and not is_a_name("a" * (NAME + 1)) and NAME == 64
    # The reader makes a name of the characters a `name` is made of, and of no other.

    def read_as_one_name(text: str) -> bool:
        try:
            return [token.kind for token in skald.tokenize(text)] == ["ID", "EOF"]
        except SkaldError:
            return False

    for name in ("_", "a", "Z9_", "_0", "a" * NAME):
        assert is_a_name(name) and read_as_one_name(name), name
    for text in ("9a", "a-b", "a b", "a.b", "\u00e9", "", "a" * (NAME + 1)):
        assert not is_a_name(text) and not read_as_one_name(text), text
    stability = page("api-stability.md")
    for sentence in (
        "A field stands in the storage under a `name` (section 9.2), and a `call` names an entry point and its "
        "parameters by a `name` too: 64 characters at most, which is also the most that the language reads of a "
        "name, wherever a code writes it.",
        "A code that writes a longer name does not read.",
        "Of the codes that the language reads, the second rule therefore refuses only those that declare more than "
        "256 fields: each field of such a code already stands under a `name`.",
        "| `name` | string | 1 to 64 characters: letters without accent, digits and the underscore, the first one "
        "not a digit |",
    ):
        assert sentence in stability, sentence
    assert "the language reads longer names" not in stability


def vectors_of_structure_version_1() -> tuple:
    """The network of the vectors, the tables of a state they start from,
    and one of their originations, whose sender that state holds."""
    import schema_vectors       # beside this file: the vectors of structure version 1, and who signs them
    file = json.loads(schema_vectors.FILE.read_text(encoding="utf-8"))
    network, record = bytes.fromhex(file["network_id"]), file["contracts"][0]
    model = schema_vectors.Vectors(network).expand(record["transactions"])[0]
    assert model["kind"] == "originate"
    return network, record["before"], model


def test_structure_version_1_calls_every_entry_point_that_the_language_reads():
    """The entry point and the parameters of a `call` are named by a
    `name`, 64 characters at most, which is the most the language reads of
    a name. A contract whose entry point or parameter has the longest name
    is created, and a transaction of its schema calls it. With one
    character more the code is refused, and no contract is created."""
    network, before, model = vectors_of_structure_version_1()

    def did(code: str, entry: str, params: dict) -> tuple:
        """What an origination of `code` does, then what a call to `entry`
        does, and why that call is not a transaction, when it is not."""
        create = {**model, "code": code, "initial_storage": {}}
        calling = {key: value for key, value in model.items() if key not in ("code", "initial_storage")}
        calling.update(kind="call", nonce=model["nonce"] + 1, amount=0, entry=entry, params=params,
                       recipient=keys.contract_address(network, schemas.transaction_id(network, create)))
        schemas.check("transaction", create, network)
        try:
            schemas.check("transaction", calling, network)
            refusal = None
        except schemas.Refused as refused_:
            refusal = str(refused_)
        return (*transition.contract(network, before, [create, calling])["did"], refusal)

    def named(entry: str, parameter: str) -> str:
        return f"contract L {{ storage {{ n: int, }} entry {entry}({parameter}: int) {{ n = n + {parameter}; }} }}"

    form = "1 to 64 characters of [A-Za-z_][A-Za-z0-9_]*"
    longest, longer = "a" * NAME, "a" * (NAME + 1)
    assert did(named(longest, "by"), longest, {"by": 1}) == ("originated", "called", None)
    assert did(named("add", longest), "add", {longest: 1}) == ("originated", "called", None)
    assert did(named(longest, longest), longest, {longest: 1}) == ("originated", "called", None)
    assert did(named(longer, "by"), longer, {"by": 1}) == (
        "code_refused", "not_a_contract", f"bad_text at entry: {form}")
    assert did(named("add", longer), "add", {longer: 1}) == (
        "code_refused", "not_a_contract", f"bad_text at params.{longer}: {form}")


class Declares:
    """A language that says of any code that it declares `fields`, and
    that its invariants hold."""

    def __init__(self, fields: dict) -> None:
        self.fields = fields

    def says(self, position: int, question: dict):
        return dict(self.fields) if question["asks"] == "declares" else True

    def done(self) -> None:
        pass


def test_control_the_rule_on_the_fields_of_a_contract_keeps_its_words_on_names():
    """No code that the language reads declares a field that is not a
    `name`. The rule of section 9.16 keeps its two halves all the same, in
    the node and in the reference: it holds for whatever says what a code
    declares."""
    import schema_reference
    network, before, model = vectors_of_structure_version_1()
    create = {**model, "code": "contract C { storage { n: int, } }", "initial_storage": {}}
    for fields, did in (({"a" * 64: "bool"}, "originated"),
                        ({"a" * 65: "bool"}, "fields_out_of_bounds"),
                        ({"n": "int", "9": "int"}, "fields_out_of_bounds"),
                        ({f"f{n}": "int" for n in range(256)}, "originated"),
                        ({f"f{n}": "int" for n in range(257)}, "fields_out_of_bounds")):
        assert transition.contract(network, before, [create], Declares(fields))["did"] == [did], list(fields)[:2]
        assert schema_reference.contract(network, before, [create], Declares(fields))["did"] == [did], list(fields)[:2]
    assert "That code declares 256 fields at most, each under a `name`." in page("api-stability.md")
    assert schema_reference.CONTRACT_RULES["fields_out_of_bounds"] == (
        "That code declares 256 fields at most, each under a `name`.")


# ---------------------------------------------------------------------------
# 8. The pages and the heads of the modules say the bounds
# ---------------------------------------------------------------------------

def test_the_page_of_the_language_says_how_long_a_name_is():
    language = page("skald-language.md")
    words = language.split("## Words")[1].split("## Grammar")[0]
    for sentence in (
        "A name is 64 characters at most.",
        "A code that writes a longer one is not read, wherever the name stands: the name of the contract, of a "
        "field, of a function, of a parameter, of a local, of a type or of an invariant, where it is declared and "
        "where it is used.",
        "A run of letters in a text or in a comment is not a name, and neither is a number.",
    ):
        assert sentence in words, sentence
    bounds = language.split("## Bounds")[1].split("## Example: Counter")[0]
    assert (f"| A name | {skald.MAX_NAME_CHARS} characters | Every name the code writes, where it declares it and "
            "where it uses it: the contract, its fields, its functions, their parameters and their locals, the "
            "types and the invariants |") in bounds
    assert ("A code nested deeper than 64 levels is not read: its origination is refused. Neither is a code that "
            "writes a name of more than 64 characters.") in bounds
    assert ("The bound on names bounds what the language says of a code that it refuses: an error names a few of "
            "these names, and the type checker reports 64 errors at most, with one more entry that says so when a "
            "contract has more ([typecheck.md](typecheck.md)).") in bounds


def test_the_page_of_the_type_checker_says_what_it_reports():
    checker = page("typecheck.md")
    reports = checker.split("## What the checker reports")[1].split("## Type rules")[0]
    for sentence in (
        "The checker reports its errors in the order it finds them: the storage, the invariants, each function in "
        "the order the code declares it, then the call cycles, then what the invariants and the views reach.",
        "The order is the same in every process.",
        f"It reports {typecheck.MAX_ERRORS} errors at most.",
        "When a contract has more, the check stops there, and one more entry says so: `[contract] " + TOO_MANY
        + "`.",
        "A contract is refused for its first error: the errors that are not reported change nothing to that.",
        "An error is short.",
        "A name is 64 characters at most ([`skald-language.md`](skald-language.md), \"Bounds\"), and an error "
        "names five names of the code at most, or the functions of one call cycle.",
        "A call cycle of eight functions at most is written whole, in the order of the calls; a longer one is "
        "written with its first seven functions, its last one and how many functions it has: `call cycle: a -> b "
        "-> c -> d -> e -> f -> g -> ... -> z -> a, 26 functions`.",
    ):
        assert sentence in reports, sentence
    # The row of the table gives the error of the checker for two functions that call each other.
    said = errors("contract C { storage { n: int, } internal a() { b(); } internal b() { a(); } }")
    assert len(said) == 1
    assert f"| No function calls itself, directly or through other functions | `{said[0][1]}` |" in checker
    alphabet = "abcdefghijklmnopqrstuvwxyz"
    assert cycle(ring(26, lambda k: alphabet[k])) == "a -> b -> c -> d -> e -> f -> g -> ... -> z -> a, 26 functions"
    origination = checker.split("## Integration with origination")[1].split("## Using the checker independently")[0]
    for sentence in (
        "The text of that error holds the errors the checker reports, one on each line.",
        f"The result of the transaction keeps the first {chain.MAX_ERROR_CHARS:,} characters of the text of an "
        "error at most, and says so when the text was longer (`MAX_ERROR_CHARS` in "
        "[`kern/chain.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/chain.py)).",
        "A result is not part of the state: a tool that wants every error the checker reports asks the checker, as "
        "below.",
    ):
        assert sentence in origination, sentence
    reference = checker.split("## Reference")[1]
    assert ("It walks the tree of the contract, collecting type errors as it goes, then searches the graph of the "
            "calls, for the call cycles and for what the views and the invariants reach. There is no formal type "
            "inference: types are explicitly declared on storage, parameters, locals, and view returns.") in reference
    assert "around 250 lines" not in checker and "in a single pass" not in checker
    assert "once" not in reference and "twice" not in reference and reference.isascii()


def test_the_page_of_stability_says_what_a_result_keeps_of_the_text_of_an_error():
    """Among the entry points of the package, since the bound is held by
    the class of the result, whatever kind of transaction fails."""
    entries = page("api-stability.md").split("### 3.2 Python module entry points")[1].split("### 3.3")[0]
    assert ("`apply_transaction` and `apply_block` give a result for each transaction, an `ApplyResult`, whose "
            f"`error` field keeps {chain.MAX_ERROR_CHARS:,} characters at most, for every kind of transaction: the "
            "beginning of a longer text, and how long the text was.") in entries
    # The kinds whose error names what the transaction carries, each with a text longer than the bound.
    assert {make(ITSELF).kind for make, text in LONG_TEXTS.values()} == {
        OpKind.ORIGINATE, OpKind.CALL, OpKind.DELEGATE_STAKE, OpKind.GOVERNANCE_PROPOSE, OpKind.GOVERNANCE_VOTE}


def test_the_page_of_stability_names_the_fourth_change():
    """After the three it names already, in the part of the language: what
    is not accepted any more, and what becomes of a contract created
    before. Then, once for the four changes, what becomes of a block made
    before."""
    stability = page("api-stability.md").split("### 3.3 Skald language")[1].split("### 3.4")[0]
    third, fourth, blocks = (stability.index(start) for start in (
        "A third change came to it:", "A fourth change came to it:", "A node applies a block, whenever it was made,"))
    assert third < fourth < blocks
    for sentence in (
        "A fourth change came to it: a name is 64 characters at most ([`skald-language.md`](skald-language.md), "
        "\"Words\" and \"Bounds\").",
        "What is not accepted any more: a code that writes a longer name, wherever the name stands: that of the "
        "contract, of a field, of a function, of a parameter, of a local, of a type or of an invariant.",
        "Such a contract is not created.",
        "A contract created before, whose code writes a longer name, is not read any more, and is not called any "
        "more: each call reads the code again.",
        "Every call to it fails, which still pays its fee, and nothing repairs it.",
        "Its storage and what its address holds stay in the state, and no call changes them any more.",
        "What is said of a code that is refused is bounded with it: the type checker reports 64 errors at most, "
        "and one more entry says so when a contract has more; the result of a transaction keeps 1,024 characters "
        "of the text of an error at most ([`typecheck.md`](typecheck.md)).",
        "These two bounds change no code that is accepted and nothing that a transaction does to the state.",
    ):
        assert sentence in stability[fourth:blocks], sentence
    for sentence in (
        "A block made before is refused when one of its transactions did what the five changes above refuse: when "
        "it created a contract that is not created any more, or when it is a call that fails now and that changed "
        "the storage of the contract or paid it.",
        "A chain that holds such a block is not replayed with this version.",
        "A block that follows it is not refused for what its state keeps: when its transactions do with this "
        "version what they did, a node reaches the state it names from the state kept before it, which still keeps "
        "such a contract.",
    ):
        assert sentence in stability[blocks:], sentence
    assert "the three changes above" not in stability and "when its state keeps" not in stability


def test_the_heads_of_the_modules_say_the_bounds():
    interpreter = " ".join(skald.__doc__.split())
    assert ("A name is 64 characters at most: the reader does not read a code that writes a longer one."
            ) in interpreter
    checker = " ".join(typecheck.__doc__.split())
    assert ("The checker reports its errors in the order it finds them, which is the same in every process, and 64 "
            "at most (`MAX_ERRORS`): when a contract has more, the check stops, and one more entry says so.") in checker
    assert ("An error names five names of the code at most, and a call cycle by eight of its functions at most "
            "(`MAX_CYCLE_NAMES`).") in checker
    assert "reports the *first* type error" not in checker and "Future versions will accumulate" not in checker
    result = " ".join(ApplyResult.__doc__.split())
    assert ("`error` holds 1,024 characters at most (`MAX_ERROR_CHARS`): the beginning of a longer text, and how "
            "long the text was.") in result


# ---------------------------------------------------------------------------
# 9. The contracts of the repository
# ---------------------------------------------------------------------------

EXAMPLES = sorted((ROOT / "kern" / "skald" / "examples").glob("*.skald"))


def test_control_the_examples_are_read_as_before_and_their_longest_name_is_within_the_bound():
    assert len(EXAMPLES) == 10
    longest = 0
    for path in EXAMPLES:
        code = path.read_text(encoding="utf-8")
        assert type_check(code) == [], path.name
        longest = max(longest, max(len(token.value) for token in skald.tokenize(code) if token.kind == "ID"))
    assert longest == 42 < NAME
