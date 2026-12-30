# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A second reading of two rules of Skald, to put next to the one of the node.

Two rules of the language are read twice, once in `kern.skald` and once
here, in the plainest form each has:

- the scope of a branch of an `if`: a branch is checked on a copy of the
  names in reach where it starts, so that what it declares ends with it
  (`Checker`, for kern.skald.typecheck.TypeChecker);
- the field that an assignment writes: the first field of that name, in
  the order the storage declares them (`Interp`, for kern.skald._Interp).

Everything else is the code of the node. `type_check` answers as
kern.skald.typecheck.type_check does, and `interpreting` makes the three
functions of the interpreter run with `Interp`. `watch` puts the two
readings side by side at each question that a run asks: pytest takes this
module as a plugin (`-p skald_reference`), and a run of the tests of the
language then compares them on every code those tests hold
(tests/test_skald_two_readings.py)."""

from __future__ import annotations

import contextlib
import copy
import os
from typing import Any, Dict, List, Optional

import kern.skald as skald
import kern.skald.typecheck as typecheck
from kern.skald import _RETURN, Func, SkaldError, parse
from kern.skald.typecheck import PRIMITIVES, Type, TypeChecker, TypeError


def _condition(value: Any, what: str) -> bool:
    return skald._condition(value, what)                # looked up at each call: a test may put another in its place


def _kind(value: Any) -> str:
    return skald._kind(value)


def _typecheck(value: Any, type_: str, *, where: str) -> None:
    skald._typecheck(value, type_, where=where)


class Checker(TypeChecker):
    """The type checker, each branch of an `if` on a copy of its own."""

    def _check_stmt(self, stmt, fn: Func, locals_: Dict[str, Type]) -> Optional[Type]:
        tag = stmt[0]
        where = f"{fn.kind} {fn.name}"

        if tag == "assign":
            name, expr = stmt[1], stmt[2]
            target_type = locals_.get(name) or self.storage_types.get(name)
            if target_type is None:
                self._report(TypeError(
                    where=where, detail=f"assignment to undeclared {name!r}",
                ))
                return None
            t = self._type_of_expr(expr, locals_, where)
            if t is not None and t != target_type:
                self._report(TypeError(
                    where=where,
                    detail=f"cannot assign {t} to {name} of type {target_type}",
                ))
            if name in self.storage_types:
                # The function assigns a storage field: kept for the views
                # and the invariants that reach it through their calls
                # (`_check_read_only`).
                self.assigns.setdefault(fn.name, name)
                # Disallow mutating storage from a `view`.
                if fn.kind == "view":
                    self._report(TypeError(
                        where=where,
                        detail=f"view function cannot mutate storage field {name!r}",
                    ))
            return None

        if tag == "let":
            name, type_, expr = stmt[1], stmt[2], stmt[3]
            if name in locals_ or name in self.storage_types:
                self._report(TypeError(
                    where=where, detail=f"let {name!r} shadows existing binding",
                ))
            if type_ not in PRIMITIVES:
                self._report(TypeError(
                    where=where, detail=f"unknown type {type_!r} in let",
                ))
            t = self._type_of_expr(expr, locals_, where)
            if t is not None and t != type_:
                self._report(TypeError(
                    where=where,
                    detail=f"let {name}: {type_} initialized with {t}",
                ))
            locals_[name] = type_
            return None

        if tag == "require":
            cond, msg = stmt[1], stmt[2]
            tc = self._type_of_expr(cond, locals_, where)
            if tc is not None and tc != "bool":
                self._report(TypeError(
                    where=where, detail=f"require condition must be bool, got {tc}",
                ))
            if msg is not None:
                tm = self._type_of_expr(msg, locals_, where)
                if tm is not None and tm != "string":
                    self._report(TypeError(
                        where=where, detail=f"require message must be string, got {tm}",
                    ))
            return None

        if tag == "if":
            cond, then_s, else_s = stmt[1], stmt[2], stmt[3]
            tc = self._type_of_expr(cond, locals_, where)
            if tc is not None and tc != "bool":
                self._report(TypeError(
                    where=where, detail=f"if condition must be bool, got {tc}",
                ))
            # Each branch gets its own local scope (lets don't leak).
            for branch_name, branch in (("then", then_s), ("else", else_s)):
                branch_locals = dict(locals_)
                for s in branch:
                    self._check_stmt(s, fn, branch_locals)
            return None

        if tag == "return":
            # What a function that declares no type returns goes nowhere.
            typed = self._type_of_expr if fn.return_type else self._type_of
            t = typed(stmt[1], locals_, where)
            if fn.return_type and t is not None and t != fn.return_type:
                self._report(TypeError(
                    where=where,
                    detail=f"return {t} but function returns {fn.return_type}",
                ))
            return t

        if tag == "expr":
            # A statement of its own: no value is expected of it.
            return self._type_of(stmt[1], locals_, where)

        self._report(TypeError(where=where, detail=f"unknown statement {tag!r}"))
        return None


class Interp(skald._Interp):
    """An execution, whose assignments look for their field in the order of the storage."""

    def _exec(self, s) -> Optional[Any]:
        tag = s[0]
        if tag == "assign":
            name, e = s[1], s[2]
            v = self.eval_expr(e)
            if name not in self.storage and name not in self.locals:
                raise SkaldError(f"cannot assign to undeclared {name}")
            if name in self.locals:
                self.locals[name] = v
            else:
                # A view writes nothing to storage, and neither does an
                # invariant, in whatever function the assignment stands and
                # wherever the view is called from. The type checker refuses
                # a view or an invariant that reaches an assignment, and an
                # execution does not lean on it: a call and a view run a
                # code whose types they do not check.
                if self.read_only is not None:
                    raise SkaldError(f"{self.read_only} cannot mutate storage field {name!r}")
                # Storage assignment: type-check against schema.
                schema = next(p for p in self.contract.storage_schema if p.name == name)
                _typecheck(v, schema.type_, where=f"storage.{name}")
                self.storage[name] = v
            return None
        if tag == "let":
            name, type_, e = s[1], s[2], s[3]
            v = self.eval_expr(e)
            _typecheck(v, type_, where=f"let {name}")
            self.locals[name] = v
            return None
        if tag == "require":
            cond, msg = s[1], s[2]
            if not _condition(self.eval_expr(cond), "require condition"):
                # The message is what the contract says to who calls it: a
                # text, written as it is. It is evaluated when the
                # requirement refuses, and looked at before it is written.
                m = self.eval_expr(msg) if msg is not None else "requirement failed"
                if not isinstance(m, str):
                    raise SkaldError(f"require message must be string, got {_kind(m)}")
                raise SkaldError(f"require: {m}")
            return None
        if tag == "if":
            cond, then_s, else_s = s[1], s[2], s[3]
            block = then_s if _condition(self.eval_expr(cond), "if condition") else else_s
            for st in block:
                r = self.exec_stmt(st)
                if r is _RETURN:
                    return r
            return None
        if tag == "expr":
            return self.eval_expr(s[1])
        if tag == "return":
            self._return_value = self.eval_expr(s[1])
            return _RETURN
        raise SkaldError(f"unknown statement tag: {tag}")


def type_check(code: str, contract: Any = None) -> List[TypeError]:
    return Checker(parse(code) if contract is None else contract).check()


@contextlib.contextmanager
def interpreting():
    """The functions of kern.skald run their executions with `Interp`."""
    held, skald._Interp = skald._Interp, Interp
    try:
        yield
    finally:
        skald._Interp = held


def answered(ask) -> tuple:
    """What a question gives, or what it raises: its kind and its words."""
    try:
        return "answers", ask()
    except Exception as error:
        return type(error).__name__, str(error)


# ---------------------------------------------------------------------------
# The two readings side by side, on what a run of pytest asks
# ---------------------------------------------------------------------------

COMPARED = {"checked": 0, "executed": 0}
CODES: set = set()
DIFFERENCES: list = []


def watch() -> None:
    """From here on, each check of a code and each execution runs a second
    time by the reading of this module, on its own copy of what it is
    given, and a difference is kept in DIFFERENCES. An execution that a
    test stops with an interpreter of its own is not compared."""
    check, running = TypeChecker.check, []

    def checked(self: TypeChecker) -> list:
        errors = check(self)
        if type(self) is TypeChecker:
            COMPARED["checked"] += 1
            second = Checker(self.contract).check()
            if [str(error) for error in errors] != [str(error) for error in second]:
                DIFFERENCES.append(("check", [str(error) for error in errors], [str(error) for error in second]))
        return errors

    TypeChecker.check = checked                                     # type: ignore[method-assign]
    for name in ("interpret_origination", "interpret_call", "interpret_view"):
        original = getattr(skald, name)

        def both(code: Any, *given: Any, _original: Any = original, _name: str = name, **named: Any) -> Any:
            if running:
                return _original(code, *given, **named)
            running.append(1)
            try:
                kept = copy.deepcopy((given, {key: value for key, value in named.items() if key != "contract"}))
                with interpreting():
                    second = answered(lambda: _original(code, *kept[0], **kept[1]))
                raised, answer = None, None
                try:
                    answer = _original(code, *given, **named)
                except Exception as error:
                    raised = error
            finally:
                running.clear()
            first = ("answers", answer) if raised is None else (type(raised).__name__, str(raised))
            COMPARED["executed"] += 1
            CODES.add(code if isinstance(code, str) else repr(code))
            if first != second:
                DIFFERENCES.append((_name, first, second))
            if raised is not None:
                raise raised
            return answer

        setattr(skald, name, both)


def pytest_configure(config: Any) -> None:
    """Loaded as a plugin of pytest, this module watches the run."""
    if os.environ.get("KERN_SKALD_TWO_READINGS"):
        watch()


def pytest_terminal_summary(terminalreporter: Any) -> None:
    if os.environ.get("KERN_SKALD_TWO_READINGS"):
        terminalreporter.write_line(f"two readings: {COMPARED['checked']} checks, {COMPARED['executed']} executions, "
                                    f"{len(CODES)} codes, {len(DIFFERENCES)} differences")
        for difference in DIFFERENCES[:5]:
            terminalreporter.write_line(f"difference: {str(difference)[:600]}")
