# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The scope of a branch and the field of an assignment, read twice.

The node checks a branch of an `if` on the names in reach where it starts,
and takes back what the branch declared when it ends; an execution finds the
field that an assignment writes by its name. tests/skald_reference.py reads
the same two rules in their plainest form. The two readings give the same
reports, with the same words in the same order, and the same answers and the
same errors:

- on every code that the tests of the language hold, each check and each
  execution they ask compared as they run;
- on the examples of the language and on the codes of the vectors;
- on codes drawn from a seed, written to meet what a branch can do to the
  names in reach: names declared in a branch and read after it, names that
  hide a parameter, a local or a field, branches in branches, an error in
  the middle of a branch, and a type that does not exist.

What the check and the execution cost is counted here too, in what they read
and not in time: neither grows as the names by the branches, nor as the
fields by the assignments."""

from __future__ import annotations

import collections
import json
import os
import random
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))

import kern.skald as skald
import skald_reference as plain
from kern.skald import interpret_call, interpret_origination, interpret_view, parse
from kern.skald.typecheck import TypeChecker, type_check

SOMEONE, ITSELF = "kn1" + "a" * 33, "kn1" + "c" * 33
SUITES = ["test_skald.py", "test_skald_bounds.py", "test_skald_errors.py", "test_skald_invariants.py",
          "test_skald_operands.py", "test_skald_values.py", "test_skald_views.py", "test_skald_reader.py",
          "test_typecheck.py", "test_pgf_templates.py", "test_sto_templates.py", "test_skald_v1.py"]
# These read the head of a function of the node, or count its readings: they see that the run is watched.
SEE_THE_WATCH = ["test_a_check_that_has_said_its_last_word_reads_no_further",
                 "test_the_heads_of_the_two_modules_say_the_rule",
                 "test_the_check_stops_at_the_65th_call_that_has_no_value_and_reads_no_further",
                 "test_balance_is_a_named_argument_of_a_view_and_is_0_when_it_is_left_out"]


def _reports(errors: list) -> list:
    return [(error.where, error.detail) for error in errors]


def _same_check(code: str) -> list:
    """The reports of the two readings of a code, which are the same."""
    contract = parse(code)
    first, second = _reports(type_check(code, contract)), _reports(plain.type_check(code, contract))
    assert first == second, code
    return first


def _same_run(ask) -> tuple:
    """What the two readings answer to `ask`, or the error both raise."""
    first = plain.answered(ask)
    with plain.interpreting():
        second = plain.answered(ask)
    assert first == second
    return first


def _call(code: str, storage: dict, entry: str, params=None):
    return interpret_call(code, storage, entry, params, sender=SOMEONE, amount=0, self_addr=ITSELF)


# ---------------------------------------------------------------------------
# The codes of the repository
# ---------------------------------------------------------------------------

def test_the_two_readings_agree_on_every_code_the_tests_of_the_language_hold(tmp_path):
    """The tests of the language run in a process of their own, where each
    check and each execution is asked twice (skald_reference.watch)."""
    done = subprocess.run(
        [sys.executable, "-B", "-m", "pytest", "-q", "-p", "skald_reference", "-p", "no:cacheprovider", "--basetemp",
         str(tmp_path / "run"), *(f"tests/{name}" for name in SUITES), "-k",
         " and ".join(f"not {name}" for name in SEE_THE_WATCH)],
        cwd=ROOT, capture_output=True, text=True, timeout=600,
        env={**os.environ, "KERN_SKALD_TWO_READINGS": "1",
             "PYTHONPATH": os.pathsep.join([str(ROOT / "tests"), str(ROOT)])})
    said = re.search(r"two readings: (\d+) checks, (\d+) executions, (\d+) codes, (\d+) differences", done.stdout)
    assert said is not None and done.returncode == 0, done.stdout[-3000:]
    checks, executions, codes, differences = map(int, said.groups())
    assert differences == 0, done.stdout[-3000:]
    assert checks > 7_000 and executions > 9_000 and codes > 5_000, said.group()


def _codes_of_the_vectors() -> set:
    """Every text of the vectors that the language reads as a contract."""
    found = set()

    def walk(value) -> None:
        if isinstance(value, dict):
            for each in value.values():
                walk(each)
        elif isinstance(value, list):
            for each in value:
                walk(each)
        elif isinstance(value, str) and "contract" in value and "{" in value:
            try:
                parse(value)
            except skald.SkaldError:
                return
            found.add(value)

    for name in ("schemas.json", "signed.json"):
        walk(json.loads((ROOT / "tests" / "vectors" / "kern" / name).read_text(encoding="utf-8")))
    return found


def test_the_two_readings_agree_on_the_examples_and_on_the_codes_of_the_vectors():
    examples = [path.read_text(encoding="utf-8")
                for path in sorted((ROOT / "kern" / "skald" / "examples").glob("*.skald"))]
    vectors = _codes_of_the_vectors()
    assert len(examples) >= 9 and len(vectors) >= 5
    for code in [*examples, *sorted(vectors)]:
        _same_check(code)
        _same_run(lambda code=code: interpret_origination(code, None))


# ---------------------------------------------------------------------------
# Codes drawn from a seed
# ---------------------------------------------------------------------------

FIELDS = {"n": "int", "s": "string", "ok": "bool", "who": "address"}
PARAMETERS = {"p": "int", "q": "bool"}
NAMES = ["a", "b", "c", "n", "s", "ok", "p", "q"]                  # few names, so that they meet
TYPES = ["int", "int", "bool", "string", "address", "unit", "none", "None"]
DRAWN = 6_000


class Drawn:
    """Codes drawn from a seed, whose branches declare, hide and read the same few names."""

    def __init__(self, seed: int) -> None:
        self.rng = random.Random(seed)

    def value(self, depth: int = 2) -> str:
        rng = self.rng
        if depth == 0 or rng.random() < 0.55:
            return rng.choice([rng.choice(NAMES), rng.choice(NAMES), "1", "true", '"t"', "sender", "missing"])
        shape = rng.randrange(4)
        if shape == 0:
            return f"({self.value(depth - 1)} {rng.choice(['+', '-', '<', '==', '&&'])} {self.value(depth - 1)})"
        if shape == 1:
            return rng.choice(["!", "- "]) + rng.choice(NAMES)
        if shape == 2:
            return f"twice({self.value(depth - 1)})"
        return "note()"

    def statement(self, depth: int) -> str:
        rng = self.rng
        shape = rng.choice(["let", "let", "let", "assign", "assign", "require", "bare", "return"]
                           + ["if", "if", "if", "if else"] * (depth > 0))
        if shape == "let":
            return f"let {rng.choice(NAMES)}: {rng.choice(TYPES)} = {self.value()};"
        if shape == "assign":
            return f"{rng.choice(NAMES)} = {self.value()};"
        if shape == "require":
            return f"require {self.value()} with {self.value(1)};"
        if shape == "bare":
            return f"{self.value()};"
        if shape == "return":
            return f"return {self.value()};"
        inside = f"if ({rng.choice(['q', 'ok', 'true', self.value()])}) {{ {self.block(depth - 1)} }}"
        return inside + (f" else {{ {self.block(depth - 1)} }}" if shape == "if else" else "")

    def block(self, depth: int) -> str:
        return " ".join(self.statement(depth) for _ in range(self.rng.randint(0, 4)))

    def code(self) -> str:
        body = " ".join(self.statement(3) for _ in range(self.rng.randint(1, 6)))
        kind = self.rng.choice(["entry", "entry", "internal", "view"])
        fields = ", ".join(f"{name}: {type_}" for name, type_ in FIELDS.items())
        returns = " -> int" if kind != "entry" and self.rng.random() < 0.7 else ""
        return (f"contract Drawn {{ storage {{ {fields} }} internal twice(x: int) -> int {{ x + x }} "
                f"internal note() {{ ok; }} {kind} go(p: int, q: bool){returns} {{ {body} }} "
                f"entry run(p: int, q: bool) {{ {'go(p, q);' if kind != 'entry' else body} }} }}")


def _met(body: list, reach: dict, met: collections.Counter) -> None:
    """What the branches of a body meet, counted from its tree: `reach` holds each name in reach and where it is
    from, and what a branch declared is kept under `gone` once it ends."""
    for statement in body:
        met[f"a statement `{statement[0]}`"] += 1
        read = {statement[1]} if statement[0] == "assign" else set()
        stack = [part for part in statement[1:] if isinstance(part, tuple)]
        while stack:
            part = stack.pop()
            if part[0] == "id":
                read.add(part[1])
            stack.extend(each for each in part[1:] if isinstance(each, tuple))
            for each in part[1:]:
                if isinstance(each, list):
                    stack.extend(each)
        for name in read:
            if name in reach["gone"]:
                met["a name of a branch, read after it" if name not in reach["here"]
                    else "a name a branch hid, read after it"] += 1
        if statement[0] == "let":
            name, type_ = statement[1], statement[2]
            if type_ not in ("int", "bool", "string", "address"):
                met["a type that does not exist"] += 1
            if reach["depth"] and name in reach["here"]:
                met[f"a branch hides {reach['here'][name]}"] += 1
            reach["here"][name] = "a local"
            reach["declared"].add(name)
        elif statement[0] == "if":
            for branch in (statement[2], statement[3]):
                inside = {"here": dict(reach["here"]), "gone": set(reach["gone"]), "declared": set(),
                          "depth": reach["depth"] + 1}
                if branch and reach["depth"]:
                    met["a branch in a branch"] += 1
                _met(branch, inside, met)
                reach["gone"] |= inside["declared"]


def test_the_two_readings_agree_on_codes_drawn_from_a_seed():
    """6,000 codes: their reports, the words of each and their order, then
    a call that runs them, whatever their types."""
    drawn, met, rules = Drawn(20261229), collections.Counter(), collections.Counter()
    sound = 0
    storage = {"n": 3, "s": "s", "ok": True, "who": SOMEONE}
    for _ in range(DRAWN):
        code = drawn.code()
        reports = _same_check(code)
        sound += not reports
        rules.update(re.sub(r"'[^']*'|\d+", "_", detail)[:28] for _, detail in reports)
        ran = _same_run(lambda code=code: _call(code, storage, "run", {"p": 2, "q": True}))
        met["a call answered" if ran[0] == "answers" else "a call refused"] += 1
        go = parse(code).functions["go"]
        here = {**{name: "a field" for name in FIELDS}, **{name: "a parameter" for name in PARAMETERS}}
        _met(go.body, {"here": here, "gone": set(), "declared": set(), "depth": 0}, met)
    assert set(met) == {
        "a call answered", "a call refused", "a statement `let`", "a statement `assign`", "a statement `require`",
        "a statement `if`", "a statement `expr`", "a statement `return`", "a branch in a branch",
        "a branch hides a parameter", "a branch hides a field", "a branch hides a local",
        "a name of a branch, read after it", "a name a branch hid, read after it", "a type that does not exist"}
    assert min(met.values()) >= 300, met
    assert sound >= 100 and len(rules) >= 12, (sound, rules)


HAND = {
    "a name of a branch is not in reach after it":
        ("if (q) { let a: int = 1; } a = 2;", ["assignment to undeclared 'a'"]),
    "a name of a branch is not in reach in the other":
        ("if (q) { let a: int = 1; } else { a = 2; }", ["assignment to undeclared 'a'"]),
    "a type that does not exist ends with its branch":
        ("if (q) { let a: none = 1; } a;", ["unknown type 'none' in let", "let a: none initialized with int",
                                             "undefined identifier 'a'"]),
    "a type that does not exist stays with a name declared before the branch":
        ("let a: none = 1; if (q) { let a: int = 1; } a = 2;",
         ["unknown type 'none' in let", "let a: none initialized with int", "let 'a' shadows existing binding",
          "cannot assign int to a of type none"]),
    "a branch that hides a parameter gives it back":
        ("if (q) { let p: bool = true; } let r: int = p;", ["let 'p' shadows existing binding"]),
    "a branch that hides a field gives it back":
        ("if (q) { let n: bool = true; } let r: int = n;", ["let 'n' shadows existing binding"]),
    "a branch in a branch gives back what it hid to the one around it":
        ("if (q) { let a: int = 1; if (q) { let a: bool = true; } let r: int = a; } a;",
         ["let 'a' shadows existing binding", "undefined identifier 'a'"]),
    "a name declared twice in a branch is given back as it was before the first":
        ("if (q) { let p: bool = true; let p: string = \"t\"; } let r: int = p;",
         ["let 'p' shadows existing binding", "let 'p' shadows existing binding"]),
    "an error in the middle of a branch leaves the rest of it checked":
        ("if (q) { let a: int = 1; b = 1; let c: bool = a; } c;",
         ["assignment to undeclared 'b'", "let c: bool initialized with int", "undefined identifier 'c'"]),
}


@pytest.mark.parametrize("name", list(HAND))
def test_what_a_branch_declares_ends_with_it(name):
    body, said = HAND[name]
    code = f"contract Hand {{ storage {{ n: int, }} entry go(p: int, q: bool) {{ {body} }} }}"
    assert [detail for _, detail in _same_check(code)] == said


# ---------------------------------------------------------------------------
# The field that an assignment writes
# ---------------------------------------------------------------------------

def test_an_assignment_writes_the_first_field_of_its_name():
    """Two fields of one name: no contract of a chain has them, since an
    origination refuses the code, and an execution asked without one takes
    the type of the first."""
    code = "contract Two { storage { n: int, n: string, } entry go() { n = 1; } entry text() { n = \"t\"; } }"
    assert [detail for _, detail in _same_check(code)][0] == "duplicate field 'n'"
    assert _same_run(lambda: interpret_origination(code, None))[0] == "SkaldError"
    assert _same_run(lambda: _call(code, {"n": 0}, "go")) == ("answers", {"n": 1})
    assert _same_run(lambda: _call(code, {"n": 0}, "text")) == ("SkaldError", "storage.n: expected int, got str")


def test_an_assignment_to_what_the_storage_holds_and_the_code_does_not_declare():
    """A storage that holds a name its code does not declare: no contract of
    a chain has one, since its storage holds the fields of its code. Asked
    of the interpreter alone, both readings raise the same."""
    code = "contract One { storage { n: int, } entry go() { m = 1; } }"
    assert _same_run(lambda: _call(code, {"n": 0, "m": 0}, "go")) == ("StopIteration", "")
    assert _same_run(lambda: _call(code, {"n": 0}, "go")) == ("SkaldError", "cannot assign to undeclared m")
    view = "contract One { storage { n: int, } view look() -> int { n = 1; n } }"
    assert _same_run(lambda: interpret_view(view, {"n": 0}, "look", None)) == (
        "SkaldError", "view look cannot mutate storage field 'n'")


# ---------------------------------------------------------------------------
# What they cost, counted
# ---------------------------------------------------------------------------

class Names(dict):
    """The names in reach, counting each entry that is read, written or walked. A copy walks them all: a dictionary
    made from one that has its own `keys` and `__iter__` takes its entries one by one."""

    touched = 0

    def _count(self, times: int = 1) -> None:
        Names.touched += times

    def __iter__(self):
        for name in super().__iter__():
            self._count()
            yield name

    def keys(self):
        self._count(len(self))
        return super().keys()

    def items(self):
        self._count(len(self))
        return super().items()

    def copy(self):
        self._count(len(self))
        return super().copy()

    def __getitem__(self, name):
        self._count()
        return super().__getitem__(name)

    def __contains__(self, name):
        self._count()
        return super().__contains__(name)

    def get(self, name, default=None):
        self._count()
        return super().get(name, default)

    def pop(self, name, *default):
        self._count()
        return super().pop(name, *default)

    def __setitem__(self, name, value):
        self._count()
        super().__setitem__(name, value)


def _touched(names: int, branches: int) -> int:
    """How many entries of the names in reach the checker touches for one function of so many names and branches."""
    contract = parse("contract Wide { storage { n: int, } entry go(q: bool) { "
                     + "if (q) { let a: int = n; } else { n = 1; } " * branches + "} }")
    checker, go = TypeChecker(contract), contract.functions["go"]
    checker.storage_types = {"n": "int"}
    reach = Names({"q": "bool", **{f"x{number}": "int" for number in range(names)}})
    Names.touched = 0
    for statement in go.body:
        checker._check_stmt(statement, go, reach)
    assert checker.errors == [] and len(reach) == names + 1
    return Names.touched


def test_the_check_of_a_function_does_not_cost_its_names_by_its_branches():
    """Ten times the names cost nothing more, and four times the branches
    cost four times as much."""
    few = _touched(100, 50)
    assert few <= 50 * 20
    assert _touched(1_000, 50) == few
    assert _touched(1_000, 200) == 4 * few


class Declared(list):
    """The fields a code declares, counting each one that is walked."""

    walked = 0

    def __iter__(self):
        for field in super().__iter__():
            Declared.walked += 1
            yield field


def _walked(fields: int, assignments: int) -> int:
    code = ("contract Wide { storage { " + " ".join(f"f{number}: int," for number in range(fields)) + " } entry go() { "
            + f"f{fields - 1} = 1; " * assignments + "} }")
    contract = parse(code)
    contract.storage_schema = Declared(contract.storage_schema)
    Declared.walked = 0
    left = interpret_call(code, {f"f{number}": 0 for number in range(fields)}, "go", None, sender=SOMEONE, amount=0,
                          self_addr=ITSELF, contract=contract)
    assert left[f"f{fields - 1}"] == 1
    return Declared.walked


def test_an_execution_does_not_cost_its_fields_by_its_assignments():
    assert _walked(256, 1) <= 256
    assert _walked(256, 1_000) == _walked(256, 1)
