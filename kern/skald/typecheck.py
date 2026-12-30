# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.skald.typecheck
====================

Static type checker for Skald contracts. Runs *before* origination so
that any type error is caught at deploy time rather than at first call.

The checker walks the AST produced by `kern.skald.parse` and verifies:

1. Every storage field has a declared type, no duplicates.
2. Every function parameter has a declared type.
3. Every variable reference resolves to a known name (storage field,
   parameter, local `let`, or built-in).
4. Every expression has a well-defined type and operators are applied to
   compatible operand types.
5. Every storage assignment matches the declared field type.
6. Every `let` binding's declared type matches the initializer expression.
7. Every `view` function has a return type and its body's final
   expression matches it. The final expression of an `internal` function
   that declares a return type matches it too.
8. Every `require` condition is `bool`.
9. Every `if` condition is `bool`.
10. Every invariant body evaluates to `bool`.
11. No function is directly or mutually recursive (the call graph is
    acyclic), so every call provably terminates with a statically bounded
    depth — a determinism requirement, see `_check_no_recursion`.
12. No `view` function assigns a storage field, and none calls a function
    that does, at any depth of calls (see `_check_read_only`).
13. No invariant calls a function that assigns a storage field, at any
    depth of calls (the same search).
14. No call of a function that declares no type stands where the code
    expects a value: an operand, an argument, what is assigned, what a
    `let` starts with, a condition, a message, an invariant, or what a
    function that declares a type returns (see `_valued`).

The checker reports its errors in the order it finds them, which is the
same in every process, and 64 at most (`MAX_ERRORS`): when a contract has
more, the check stops, and one more entry says so. Every rule reports in
that one order, where its error stands in the code, whatever the other
rules report of the contract. An error names five names of the code at
most, and a call cycle by eight of its functions at most
(`MAX_CYCLE_NAMES`). A name is 64 characters at most, which the reader
holds (`kern.skald.MAX_NAME_CHARS`): what the checker says of a code is
bounded, whatever the code holds.

The interpreter holds rule 4 again on the values of an execution, with a
table of its own (`kern.skald._OPERANDS`): neither leans on the other.

Public API:

    type_check(code: str) -> List[TypeError]   # empty list = ok
    assert_type_correct(code: str)             # raises if not ok
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

from . import BUILTINS, Contract, Func, Invariant, Param, SkaldError, parse


# Types are represented as strings: "int", "bool", "string", "address",
# plus UNIT for what has no value.
Type = str

PRIMITIVES = {"int", "bool", "string", "address"}

# The type of the call of a function that declares none: the call has no
# value. It is not `None`, which says that an error is already reported
# and that the rule that asked has nothing to add. And no code spells it:
# a type that a code names `unit` is a type that does not exist.
UNIT: Type = "<unit>"

# What a check says is bounded, with the length of a name, which the reader
# bounds. The two numbers below bound a text and nothing else: a contract
# is refused for its first error, whatever the check reports after it.
MAX_ERRORS = 64             # the errors a check reports: it stops at the one after, and a
                            # last entry says so
MAX_CYCLE_NAMES = 8         # the functions an error names of a call cycle: a longer cycle
                            # is written with its first ones, its last one and how many
                            # they are


@dataclass
class TypeError(Exception):
    where: str
    detail: str

    def __str__(self) -> str:
        return f"[{self.where}] {self.detail}"


class _Stopped(Exception):
    """A check has reported `MAX_ERRORS` errors and found one more."""


# Operator typing rules: (op, left, right) -> result type.
_BINOP_RULES: Dict[str, List[Tuple[str, str, str]]] = {
    "+":  [("int", "int", "int"), ("string", "string", "string")],
    "-":  [("int", "int", "int")],
    "*":  [("int", "int", "int")],
    "/":  [("int", "int", "int")],
    "%":  [("int", "int", "int")],
    "<":  [("int", "int", "bool")],
    ">":  [("int", "int", "bool")],
    "<=": [("int", "int", "bool")],
    ">=": [("int", "int", "bool")],
    "==": [(t, t, "bool") for t in ("int", "bool", "string", "address")],
    "!=": [(t, t, "bool") for t in ("int", "bool", "string", "address")],
    "&&": [("bool", "bool", "bool")],
    "||": [("bool", "bool", "bool")],
}

_UNARY_RULES: Dict[str, List[Tuple[str, str]]] = {
    "-": [("int", "int")],
    "!": [("bool", "bool")],
}


class TypeChecker:
    def __init__(self, contract: Contract):
        self.contract = contract
        self.storage_types: Dict[str, Type] = {}
        self.errors: List[TypeError] = []
        # The functions whose own body assigns a storage field, each with
        # the first field it assigns: what no view and no invariant may
        # reach.
        self.assigns: Dict[str, str] = {}

    # ----------------------------------------------------------- entry points

    def check(self) -> List[TypeError]:
        try:
            self._check_storage_schema()
            self._check_invariants()
            for fn in self.contract.functions.values():
                self._check_function(fn)
            self._check_no_recursion()
            self._check_read_only()
        except _Stopped:
            pass                    # the last entry says that the check stopped
        return self.errors

    def _report(self, error: TypeError) -> None:
        """Keep `error`: every rule reports through here, in the order
        the check finds its errors. A check reports `MAX_ERRORS` of them.
        The one after is not kept: a last entry says so, and the check
        stops there, so that it reads nothing more of the code."""
        if len(self.errors) >= MAX_ERRORS:
            self.errors.append(TypeError(
                where="contract",
                detail=f"too many errors: the checker reports the first {MAX_ERRORS} and stops",
            ))
            raise _Stopped()
        self.errors.append(error)

    # ----------------------------------------------------------- call graph

    def _call_graph(self) -> Dict[str, set]:
        """The declared functions that each function calls, by name."""
        graph: Dict[str, set] = {}
        for fn in self.contract.functions.values():
            callees: set = set()
            for stmt in fn.body:
                self._collect_calls_stmt(stmt, callees)
            # Only edges to *declared* functions matter; calls to unknown
            # names are reported separately by the expression checker.
            graph[fn.name] = {c for c in callees if c in self.contract.functions}
        return graph

    # ----------------------------------------------------------- termination

    def _check_no_recursion(self) -> None:
        """Reject direct or mutual recursion among declared functions.

        Skald is specified as a *non-recursive*, loop-free language so that
        every call provably terminates and the cost of a call is statically
        bounded. This is not merely a stylistic rule: the reference
        interpreter executes Skald on the host (Python) call stack, so an
        unbounded recursion would terminate only when the host hits its
        own stack limit. That limit differs across machines, OS builds, and
        interpreter versions, which means a recursive contract could succeed
        on one validator and fail on another — producing *divergent state
        roots* and breaking consensus. Forbidding recursion at deploy time
        closes that determinism hole.

        Implementation: build the static call graph among declared functions
        and report every cycle found via depth-first search. The search keeps
        its own stack: a chain of functions as long as a transaction can
        carry is searched like a short one, where a search that recursed
        once for each function raised RecursionError, at a length that
        depended on the Python stack of the caller.

        A call that leads back to a function of `path` closes a cycle: the
        functions of `path` from that one on. The search meets each such
        call once, since it looks once at each function that a function
        calls, and no two of them close the same cycle. An error names the
        functions of its cycle, `MAX_CYCLE_NAMES` at most (`_cycle`).
        """
        graph = self._call_graph()

        color: Dict[str, int] = {}  # 0=unvisited, 1=on-stack, 2=done
        path: List[str] = []

        for root in sorted(graph):
            if color.get(root, 0) != 0:
                continue
            color[root] = 1
            path.append(root)
            # One iterator for each function of `path`: the callees it has
            # not looked at yet.
            pending = [iter(sorted(graph[root]))]
            while pending:
                for nxt in pending[-1]:
                    state = color.get(nxt, 0)
                    if state == 1:  # back-edge -> cycle
                        self._report(TypeError(
                            where="contract",
                            detail=(
                                "recursion is not allowed in Skald (call "
                                f"cycle: {self._cycle(path, path.index(nxt))}); rewrite without "
                                "recursion so execution depth is statically "
                                "bounded and deterministic across all nodes"
                            ),
                        ))
                    elif state == 0:
                        color[nxt] = 1
                        path.append(nxt)
                        pending.append(iter(sorted(graph[nxt])))
                        break
                else:
                    # Every callee of the last function of `path` is done.
                    color[path.pop()] = 2
                    pending.pop()

    @staticmethod
    def _cycle(path: List[str], start: int) -> str:
        """How an error writes the cycle that the functions of `path`
        make from `start` on: in the order of the calls, and the first
        one again. A cycle of more than `MAX_CYCLE_NAMES` functions is
        written with its first ones, its last one, which calls the
        first, and how many functions it has: an error names
        `MAX_CYCLE_NAMES` functions at most, however long the cycle is.
        """
        functions = len(path) - start
        if functions <= MAX_CYCLE_NAMES:
            return " -> ".join(path[start:] + [path[start]])
        shown = path[start:start + MAX_CYCLE_NAMES - 1] + ["...", path[-1], path[start]]
        return " -> ".join(shown) + f", {functions} functions"

    def _collect_calls_stmt(self, stmt, out: set) -> None:
        tag = stmt[0]
        if tag == "assign":
            self._collect_calls_expr(stmt[2], out)
        elif tag == "let":
            self._collect_calls_expr(stmt[3], out)
        elif tag == "require":
            self._collect_calls_expr(stmt[1], out)
            if stmt[2] is not None:
                self._collect_calls_expr(stmt[2], out)
        elif tag == "if":
            self._collect_calls_expr(stmt[1], out)
            for s in stmt[2]:
                self._collect_calls_stmt(s, out)
            for s in stmt[3]:
                self._collect_calls_stmt(s, out)
        elif tag == "return":
            self._collect_calls_expr(stmt[1], out)
        elif tag == "expr":
            self._collect_calls_expr(stmt[1], out)

    def _collect_calls_expr(self, expr, out: set) -> None:
        tag = expr[0]
        if tag == "call":
            out.add(expr[1])
            for a in expr[2]:
                self._collect_calls_expr(a, out)
        elif tag == "bin":
            self._collect_calls_expr(expr[2], out)
            self._collect_calls_expr(expr[3], out)
        elif tag == "unary":
            self._collect_calls_expr(expr[2], out)
        # num / str / bool / id carry no calls

    # ----------------------------------------------------------- views and invariants

    def _check_read_only(self) -> None:
        """Reject a view or an invariant that reaches a function that
        assigns a storage field.

        A view reads storage and writes nothing to it, and neither does
        an invariant. An assignment written in the body of a view is
        refused where it stands (`_check_stmt`), and an invariant is an
        expression: it holds no assignment. This holds the same rule
        through the calls: no function that a view or an invariant calls
        assigns a storage field, and no function that such a function
        calls, at any depth. Whoever reads the word `view`, or an
        invariant, knows that nothing is written, without reading the
        functions that are called.

        `self.assigns` holds the functions whose own body assigns a
        storage field. The search goes from them to their callers, and on
        to the callers of those, once for each function: it is linear in
        the size of the code, and it keeps its own queue, as the search
        for recursion keeps its own stack. Each call of an invariant or
        of a view to a function that the search reached is an error
        (`_refuse_calls`): the invariants first, then the views, each in
        the order they are declared.
        """
        graph = self._call_graph()
        callers: Dict[str, List[str]] = {name: [] for name in graph}
        for name in graph:
            for callee in graph[name]:
                callers[callee].append(name)

        # For each function that reaches an assignment to a storage field:
        # the function that holds the assignment, and the field.
        reaches: Dict[str, Tuple[str, str]] = {
            name: (name, field) for name, field in self.assigns.items()
        }
        queue = deque(reaches)
        while queue:
            name = queue.popleft()
            for caller in callers[name]:
                if caller not in reaches:
                    reaches[caller] = reaches[name]
                    queue.append(caller)

        for inv in self.contract.invariants:
            called: set = set()
            self._collect_calls_expr(inv.expr, called)
            self._refuse_calls(f"invariant {inv.name}", "invariant", called, reaches)
        for fn in self.contract.functions.values():
            if fn.kind == "view":
                self._refuse_calls(f"view {fn.name}", "view function", graph[fn.name], reaches)

    def _refuse_calls(self, where: str, what: str, called: set,
                      reaches: Dict[str, Tuple[str, str]]) -> None:
        """One error for each function of `called` that reaches an
        assignment to a storage field.

        In the alphabetical order of the functions called: the order of a
        set changes from one process to the next. An error names the
        field, the function that assigns it, and the function called when
        it is another one: three names at most, and never the functions
        on the way between them.
        """
        for callee in sorted(called):
            if callee not in reaches:
                continue
            writer, field = reaches[callee]
            how = ("which it calls" if writer == callee
                   else f"which it reaches by calling {callee!r}")
            self._report(TypeError(
                where=where,
                detail=(
                    f"{what} cannot mutate storage field {field!r} "
                    f"(assigned in {writer!r}, {how})"
                ),
            ))

    # ----------------------------------------------------------- schema

    def _check_storage_schema(self) -> None:
        seen: set = set()
        for p in self.contract.storage_schema:
            if p.name in seen:
                self._report(TypeError(
                    where="storage", detail=f"duplicate field {p.name!r}",
                ))
            seen.add(p.name)
            if p.type_ not in PRIMITIVES:
                self._report(TypeError(
                    where=f"storage.{p.name}",
                    detail=f"unknown type {p.type_!r} (allowed: {sorted(PRIMITIVES)})",
                ))
            self.storage_types[p.name] = p.type_

    # ----------------------------------------------------------- invariants

    def _check_invariants(self) -> None:
        for inv in self.contract.invariants:
            t = self._type_of_expr(inv.expr, locals_={}, where=f"invariant {inv.name}")
            if t is not None and t != "bool":
                self._report(TypeError(
                    where=f"invariant {inv.name}",
                    detail=f"invariant must be bool, got {t}",
                ))

    # ----------------------------------------------------------- functions

    def _check_function(self, fn: Func) -> None:
        # Parameter types must be primitives, no name collisions with storage.
        locals_: Dict[str, Type] = {}
        seen: set = set()
        for p in fn.params:
            if p.name in seen:
                self._report(TypeError(
                    where=f"{fn.kind} {fn.name}",
                    detail=f"duplicate parameter {p.name!r}",
                ))
            if p.type_ not in PRIMITIVES:
                self._report(TypeError(
                    where=f"{fn.kind} {fn.name}({p.name})",
                    detail=f"unknown parameter type {p.type_!r}",
                ))
            if p.name in self.storage_types:
                self._report(TypeError(
                    where=f"{fn.kind} {fn.name}",
                    detail=f"parameter {p.name!r} shadows storage field",
                ))
            seen.add(p.name)
            locals_[p.name] = p.type_

        # Return type must be primitive (or absent).
        if fn.return_type and fn.return_type not in PRIMITIVES:
            self._report(TypeError(
                where=f"{fn.kind} {fn.name}",
                detail=f"unknown return type {fn.return_type!r}",
            ))

        # Views must declare a return type. Entries and internals may not.
        if fn.kind == "view" and not fn.return_type:
            self._report(TypeError(
                where=f"view {fn.name}",
                detail="view function must declare a return type",
            ))

        # Walk body. Collect declared `let`s into locals as we go.
        last_expr_type: Optional[Type] = None
        for stmt in fn.body:
            last_expr_type = self._check_stmt(stmt, fn, locals_)

        # For views without an explicit return, the last expression statement
        # must match the declared return type. An internal function that ends
        # with an expression is held to the type it declares in the same way;
        # one that ends otherwise is left as it was read before.
        if fn.kind in ("view", "internal") and fn.return_type:
            # Detect explicit `return` somewhere (validator: every return must match).
            # If no explicit return, the final expression statement is the value.
            has_return = any(s[0] == "return" for s in fn.body)
            if not has_return:
                if last_expr_type is None or last_expr_type == UNIT:
                    if fn.kind == "view":
                        self._report(TypeError(
                            where=f"view {fn.name}",
                            detail="view body must end with an expression",
                        ))
                    elif last_expr_type == UNIT:
                        # The value of the function is the value of its
                        # last statement, a call that has none.
                        self._valued(fn.body[-1][1], UNIT, f"{fn.kind} {fn.name}")
                elif last_expr_type != fn.return_type:
                    self._report(TypeError(
                        where=f"{fn.kind} {fn.name}",
                        detail=f"return type {fn.return_type} but body yields {last_expr_type}",
                    ))

        # Entry functions must not mutate storage in a way that depends on
        # being a view. Sanity: entries should only assign to storage of the
        # declared type. (Storage type-check happens inside _check_stmt.)

    # ----------------------------------------------------------- statements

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
            # What a branch declares ends with it. The branch is checked on
            # the names in reach themselves, and each name it declares is
            # put back as it stood before the branch, or out of reach when
            # it was not there: what a branch costs follows what it holds,
            # and not how many names are in reach.
            #
            # The names a branch declares are read off the `let`s that it
            # holds itself. That supposes that a `let` is the only
            # statement that puts a name in reach, and that an `if` is the
            # only one that holds statements, whose names are taken back
            # by its own check; the parameters are in reach before the
            # first statement. It supposes too that the names in reach are
            # read by their name and kept by nobody
            # (tests/test_skald_statements.py).
            for branch in (then_s, else_s):
                declared = {s[1] for s in branch if s[0] == "let"}
                before = {name: locals_[name] for name in declared if name in locals_}
                for s in branch:
                    self._check_stmt(s, fn, locals_)
                for name in declared:
                    if name in before:
                        locals_[name] = before[name]
                    else:
                        del locals_[name]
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

    # ----------------------------------------------------------- expressions

    def _type_of_expr(self, expr, locals_: Dict[str, Type], where: str) -> Optional[Type]:
        """The type of an expression whose value the code uses: an operand,
        an argument, what is assigned, what a `let` starts with, a
        condition, a message, an invariant, what a function that declares
        a type returns. `None` when an error is reported for it: the rule
        that asked adds nothing. That is the case of a call that has no
        value."""
        return self._valued(expr, self._type_of(expr, locals_, where), where)

    def _valued(self, expr, type_: Optional[Type], where: str) -> Optional[Type]:
        """`type_`, the type of `expr`, where the code expects a value.

        A function that declares no type has no value for the code that
        calls it: its call stands as a statement of its own, or as what
        another function that declares no type returns. Anywhere else the
        code expects a value, of a type that no declaration gives it: the
        call is an error, reported where it stands like the error of any
        rule, and the rule that asked for the type adds nothing to it.
        """
        if type_ != UNIT:
            return type_
        self._report(TypeError(
            where=where,
            detail=f"call to {expr[1]!r} has no value: the function declares no type",
        ))
        return None

    def _type_of(self, expr, locals_: Dict[str, Type], where: str) -> Optional[Type]:
        """The type of an expression, wherever it stands: one of the four,
        `UNIT` for a call that has no value, or `None` when an error is
        reported for it."""
        tag = expr[0]
        if tag == "num":     return "int"
        if tag == "str":     return "string"
        if tag == "bool":    return "bool"

        if tag == "id":
            name = expr[1]
            if name in locals_:
                return locals_[name]
            if name in self.storage_types:
                return self.storage_types[name]
            if name in BUILTINS:
                return {
                    "sender": "address",
                    "amount": "int",
                    "self": "address",
                    "balance": "int",
                }[name]
            self._report(TypeError(
                where=where, detail=f"undefined identifier {name!r}",
            ))
            return None

        if tag == "unary":
            op, sub = expr[1], expr[2]
            ts = self._type_of_expr(sub, locals_, where)
            if ts is None:
                return None
            for in_t, out_t in _UNARY_RULES.get(op, []):
                if in_t == ts:
                    return out_t
            self._report(TypeError(
                where=where, detail=f"unary {op} not defined on {ts}",
            ))
            return None

        if tag == "bin":
            op, l, r = expr[1], expr[2], expr[3]
            tl = self._type_of_expr(l, locals_, where)
            tr = self._type_of_expr(r, locals_, where)
            if tl is None or tr is None:
                return None
            for in_l, in_r, out_t in _BINOP_RULES.get(op, []):
                if in_l == tl and in_r == tr:
                    return out_t
            self._report(TypeError(
                where=where,
                detail=f"{op} not defined on ({tl}, {tr})",
            ))
            return None

        if tag == "call":
            name, args = expr[1], expr[2]
            fn = self.contract.functions.get(name)
            if fn is None:
                self._report(TypeError(
                    where=where, detail=f"call to unknown function {name!r}",
                ))
                return None
            if fn.kind not in ("view", "internal"):
                self._report(TypeError(
                    where=where,
                    detail=f"cannot call {fn.kind} {name!r} from expression",
                ))
                return None
            if len(args) != len(fn.params):
                self._report(TypeError(
                    where=where,
                    detail=f"{name} expects {len(fn.params)} args, got {len(args)}",
                ))
                return fn.return_type or UNIT
            for i, (arg, p) in enumerate(zip(args, fn.params)):
                ta = self._type_of_expr(arg, locals_, where)
                if ta is not None and ta != p.type_:
                    self._report(TypeError(
                        where=where,
                        detail=f"{name}() arg {i} ({p.name}): expected {p.type_}, got {ta}",
                    ))
            return fn.return_type or UNIT

        self._report(TypeError(where=where, detail=f"unknown expression tag {tag!r}"))
        return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def type_check(code: str, contract: Optional[Contract] = None) -> List[TypeError]:
    """Return a list of type errors in `code`. Empty list = the contract
    is well-typed. `contract` is the code already read, by `parse`, when
    the caller holds it: nothing changes what was read."""
    contract = parse(code) if contract is None else contract
    return TypeChecker(contract).check()


def assert_type_correct(code: str) -> None:
    """Raise SkaldError with a summary if `code` is not well-typed."""
    errors = type_check(code)
    if errors:
        lines = [f"  - {e}" for e in errors]
        raise SkaldError("type errors in contract:\n" + "\n".join(lines))
