# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.skald
==========

Skald is the contract language for Kern. It is statically typed: a type
checker (kern.skald.typecheck) reads a contract before it is originated,
and this interpreter checks values again at runtime: what an operator
takes, what a condition and the message of a `require` are, what a field,
a parameter or a `let` is given, and what a view or an internal function
that declares a type returns. It features:

- Resource-typed storage: declared schema, no shadowing, atomic update.
- Declarative invariants: predicates that must hold after every entry call.
- A clean separation between `entry` (state-mutating), `view` (pure read),
  and `internal` (private helper) functions.
- Built-ins for the chain context: `sender`, `amount`, `self`, `balance`.

This module exposes two functions, which the rules of a block call
(docs/api-stability.md, section 9.16):

    interpret_origination(code, initial_storage, *, sender, self_addr, balance)
        -> storage_dict
    interpret_call(code, storage, entry, params, *, sender, amount, self_addr,
                   balance) -> new_storage_dict

What a contract computes is bounded (see "Bounds" below): an integer is 64
bits, a text is 4,096 bytes, an execution is 10,000 steps, and the code and
its execution are 64 levels deep at most. A name is 64 characters at most:
the reader does not read a code that writes a longer one.

A view writes nothing to storage, and neither does an invariant: the type
checker refuses a view or an invariant that reaches an assignment to a
storage field, and this interpreter refuses the assignment while a view
runs or an invariant is checked.

An operator takes operands of its type and nothing else. The type checker
holds the rule on the types a code declares, and this interpreter holds it
on the values, with a table of its own: an operator looks at its operands
before it computes, and a boolean is not an integer. Neither leans on the
other: a call and a view run a code whose types they do not check.

A condition is a boolean, for an execution as for the type checker: the
condition of an `if` or of a `require`, and what an invariant gives. The
message of a `require` that refuses is a text. A call names an entry point
that the contract has, and each parameter that the entry point declares
when it names them. What is not so fails the execution by an error of the
language (`SkaldError`), with a short text in ASCII.

The reader takes the grammar that `docs/skald-language.md` writes, its
words included, and nothing else; see that page for the complete syntax
and semantics.

Example contract
----------------

    contract Counter {
        storage {
            count: int,
            owner: address,
        }

        invariant nonneg {
            count >= 0
        }

        entry increment() {
            count = count + 1;
        }

        entry add(n: int) {
            require n > 0 with "must be positive";
            count = count + n;
        }

        view current() -> int {
            count
        }
    }
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

class SkaldError(Exception):
    """Raised on any Skald-level error: parse, type, runtime, invariant."""


# The reader names a word that it does not expect, and an execution a text
# that it is given where an address is expected, or as the name of an
# entry point or of a view that the contract does not have, in ASCII and by
# its first characters. How Python prints a character depends on its
# version, and a word or a name is as long as whoever writes it makes it.
# The number below bounds a text and nothing else: what is refused is
# refused whatever is said of it.
MAX_QUOTED_CHARS = 64


def _quoted(text: str) -> str:
    """How an error writes `text`: in ASCII, and its first
    `MAX_QUOTED_CHARS` characters, with how many it has when it has more.
    The text is cut before it is written, so that the error is short
    whatever it names."""
    shown = ascii(text[:MAX_QUOTED_CHARS])
    if len(text) <= MAX_QUOTED_CHARS:
        return shown
    return f"{shown}... ({len(text)} characters)"


def _named(value: Any) -> str:
    """How an error names a value that is not what it expects, an address
    or the name of a function: a text as `_quoted` writes it, and anything
    else by what it is, as the errors of the three other types do. What
    Python writes of a value depends on its version."""
    return _quoted(value) if isinstance(value, str) else type(value).__name__


# ---------------------------------------------------------------------------
# Bounds
# ---------------------------------------------------------------------------
#
# What a contract computes is bounded, by the same numbers on every node.
# Without them a few hundred bytes of code made an integer of hundreds of
# megabits, whose state root no longer computed, or ran for an hour. And
# the parser, the type checker and the interpreter all walk the code
# recursively: a code nested deeply enough was read or refused according to
# the Python stack of the node that applied it, which is not the same for
# the proposer of a block and for the node that validates it.
#
# A value that leaves its bound, a step or a level too many: SkaldError.
# The operation fails like one whose `require` refuses.

INT_MIN = -(2 ** 63)        # an integer is 64 bits, at every expression
INT_MAX = 2 ** 63 - 1
MAX_TEXT_BYTES = 4096       # a text, counted in UTF-8, at every expression
MAX_STEPS = 10_000          # an execution, its invariants included: a step is a statement
                            # executed or an expression evaluated
MAX_DEPTH = 64              # a statement or an invariant, when the code is read: a statement,
                            # an expression and a pair of parentheses are one level each.
                            # And an execution, through the functions it calls: a statement
                            # and an expression in progress are one level each
MAX_NAME_CHARS = 64         # a name, when the code is read, wherever it stands: the contract,
                            # a field, a function, a parameter, a local, a type, an invariant,
                            # where the code declares it and where it uses it

_TOO_DEEP = f"a statement is {MAX_DEPTH} levels deep at most"


def _bounded(value: Any) -> Any:
    """`value`, when it is an integer or a text within its bound."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if not INT_MIN <= value <= INT_MAX:
            raise SkaldError(f"an integer is 64 bits, from {INT_MIN} to {INT_MAX}")
    elif isinstance(value, str):
        size = len(value) if value.isascii() else len(value.encode("utf-8", "surrogatepass"))
        if size > MAX_TEXT_BYTES:
            raise SkaldError(f"a text is {MAX_TEXT_BYTES} bytes at most, counted in UTF-8")
    return value


# How deep the calls of the process that runs a node may go. The depth of a contract is a rule of the language, which
# the reader and the interpreter hold: a code at that bound takes fewer than 250 frames above the call that runs it,
# and a node calls it from a few dozen frames. The limit of Python is a guard of the process and never the reason of
# an answer. A library can set its own when it is imported: the node sets this one once its imports are done, and the
# interpreter reads it again each time it is asked.
RECURSION_LIMIT = 1_000


def hold_the_recursion_limit() -> None:
    """Puts the recursion limit of the process at RECURSION_LIMIT, when
    something set another."""
    if sys.getrecursionlimit() != RECURSION_LIMIT:
        sys.setrecursionlimit(RECURSION_LIMIT)


# ---------------------------------------------------------------------------
# Lexer
# ---------------------------------------------------------------------------
#
# Every character of a code belongs to a word, to a space or to a comment
# (docs/skald-language.md, "Words"). Outside a text and a comment the
# alphabet is a part of ASCII: the digits are 0 to 9 and the spaces are the
# space, the tabulation, the carriage return and the line feed, whatever
# the Unicode table of the Python that runs the node calls a digit or a
# space. Two nodes under two versions of Python read the same code.

# The operators, the longest first: `==` is one word, not two.
OPERATORS: Tuple[str, ...] = (
    "==", "!=", "<=", ">=", "&&", "||", "->",
    "+", "-", "*", "/", "%", "<", ">", "=", "!", ",", ";", ":", "{", "}", "(", ")", ".",
)

# What a reverse solidus writes in a text, by the character that follows it.
ESCAPES: Dict[str, str] = {'"': '"', "\\": "\\", "n": "\n", "t": "\t"}

TOKEN_SPEC: List[Tuple[str, str]] = [
    ("COMMENT",  r"//[^\n]*"),
    ("NUMBER",   r"[0-9]+"),
    ("STRING",   r'"(?:\\.|[^"\\])*"'),
    ("ID",       r"[A-Za-z_][A-Za-z0-9_]*"),
    ("OP",       "|".join(re.escape(operator) for operator in OPERATORS)),
    ("WS",       r"[ \t\r\n]+"),
]

_TOKEN_RE = re.compile(
    "|".join(f"(?P<{name}>{pat})" for name, pat in TOKEN_SPEC)
)

KEYWORDS = {
    "contract", "storage", "entry", "view", "internal", "invariant",
    "if", "else", "require", "with", "let", "true", "false", "return",
}


@dataclass
class Token:
    kind: str
    value: str
    pos: int


# A surrogate that stands alone is not a character.
_SURROGATE = re.compile("[%s-%s]" % (chr(0xD800), chr(0xDFFF)))


def _unexpected(src: str, pos: int) -> SkaldError:
    # The code point and not the character: how Python prints a character
    # depends on its version.
    return SkaldError(f"unexpected character at pos {pos}: U+{ord(src[pos]):04X}")


def tokenize(src: str) -> List[Token]:
    # Refused wherever it stands, in a text and in a comment too.
    alone = _SURROGATE.search(src)
    if alone is not None:
        raise _unexpected(src, alone.start())
    tokens: List[Token] = []
    pos = 0
    while pos < len(src):
        m = _TOKEN_RE.match(src, pos)
        if m is None:
            raise _unexpected(src, pos)
        pos = m.end()
        kind = m.lastgroup
        assert kind is not None  # every alternative in _TOKEN_RE is a named group
        val = m.group()
        if kind in ("WS", "COMMENT"):
            continue
        if kind == "ID":
            if val in KEYWORDS:
                kind = "KW"
            elif len(val) > MAX_NAME_CHARS:
                # The error does not write the name again: what the
                # language says of a code stays short.
                raise SkaldError(f"a name is {MAX_NAME_CHARS} characters at most: "
                                 f"the one at pos {m.start()} has {len(val)}")
        tokens.append(Token(kind, val, m.start()))
    tokens.append(Token("EOF", "", len(src)))
    return tokens


# ---------------------------------------------------------------------------
# AST
# ---------------------------------------------------------------------------

@dataclass
class Param:
    name: str
    type_: str  # "int", "address", "string", "bool"


@dataclass
class Func:
    name: str
    kind: str  # "entry", "view", "internal"
    params: List[Param]
    return_type: Optional[str]
    body: list  # list of statements


@dataclass
class Invariant:
    name: str
    expr: Any  # expression AST


@dataclass
class Contract:
    storage_schema: List[Param]
    invariants: List[Invariant]
    functions: Dict[str, Func]


# Statements are tagged tuples for compactness:
#   ("assign", name, expr)
#   ("require", expr, message_expr | None)
#   ("if", cond, then_stmts, else_stmts)
#   ("expr", expr)
#   ("return", expr)
#   ("let", name, type, expr)
#
# Expressions:
#   ("num", n) | ("str", s) | ("bool", b) | ("id", name)
#   ("bin", op, l, r) | ("unary", op, e) | ("call", name, [args])


# ---------------------------------------------------------------------------
# Parser
# ---------------------------------------------------------------------------

class _Parser:
    def __init__(self, tokens: List[Token]):
        self.toks = tokens
        self.i = 0
        # Nesting, see MAX_DEPTH. `_open` counts the statements, the
        # expressions and the prefix operators being read: each of them is
        # a level of the tree they are in, so the parser stops before it
        # goes deeper than a tree is allowed to be. `_depth` is the depth
        # of the tree that the last parse_* call returned.
        self._open = 0
        self._depth = 0
        # The blocks of an `if` being read: in a block, an expression that
        # is a statement always ends with a semicolon.
        self._blocks = 0

    def _down(self) -> None:
        self._open += 1
        if self._open > MAX_DEPTH:
            raise SkaldError(_TOO_DEEP)

    def _up(self, depth: int) -> None:
        """Leave what `_down` entered, with the depth of the tree it made."""
        self._open -= 1
        self._depth = self._level(depth)

    @staticmethod
    def _level(depth: int) -> int:
        if depth > MAX_DEPTH:
            raise SkaldError(_TOO_DEEP)
        return depth

    def peek(self, offset: int = 0) -> Token:
        return self.toks[self.i + offset]

    def eat(self, *kinds_or_values) -> Token:
        t = self.peek()
        if not kinds_or_values:
            # No constraint — just consume and return.
            self.i += 1
            return t
        for k in kinds_or_values:
            if t.kind == k or t.value == k:
                self.i += 1
                return t
        raise SkaldError(
            f"expected one of {kinds_or_values} at pos {t.pos}, got {t.kind} {_quoted(t.value)}"
        )

    def accept(self, *kinds_or_values) -> Optional[Token]:
        t = self.peek()
        for k in kinds_or_values:
            if t.kind == k or t.value == k:
                self.i += 1
                return t
        return None

    # contract := 'contract' ID '{' (storage | invariant | func)* '}'
    def parse_contract(self) -> Contract:
        self.eat("contract")
        self.eat("ID")  # contract name (kept for documentation only)
        self.eat("{")
        storage_schema: List[Param] = []
        invariants: List[Invariant] = []
        functions: Dict[str, Func] = {}
        while not self.accept("}"):
            kw = self.peek().value
            if kw == "storage":
                if storage_schema:
                    raise SkaldError("duplicate storage block")
                storage_schema = self.parse_storage()
            elif kw == "invariant":
                invariants.append(self.parse_invariant())
            elif kw in ("entry", "view", "internal"):
                f = self.parse_func()
                if f.name in functions:
                    raise SkaldError(f"duplicate function {f.name}")
                functions[f.name] = f
            else:
                t = self.peek()
                raise SkaldError(f"unexpected token at pos {t.pos}: {_quoted(t.value)}")
        return Contract(storage_schema, invariants, functions)

    def parse_storage(self) -> List[Param]:
        self.eat("storage")
        self.eat("{")
        params: List[Param] = []
        while not self.accept("}"):
            params.append(self.parse_param())
            # A comma stands between two fields, and one more may follow
            # the last.
            if not self.accept(","):
                self.eat("}")
                break
        return params

    def parse_param(self) -> Param:
        name = self.eat("ID").value
        self.eat(":")
        type_ = self.eat("ID").value
        return Param(name, type_)

    def parse_invariant(self) -> Invariant:
        self.eat("invariant")
        name = self.eat("ID").value
        self.eat("{")
        e = self.parse_expr()
        self.eat("}")
        return Invariant(name, e)

    def parse_func(self) -> Func:
        kind = self.eat("KW").value  # entry | view | internal
        name = self.eat("ID").value
        self.eat("(")
        params: List[Param] = []
        if not self.accept(")"):
            params.append(self.parse_param())
            while self.accept(","):
                params.append(self.parse_param())
            self.eat(")")
        ret = None
        if self.accept("->"):
            ret = self.eat("ID").value
        self.eat("{")
        body: list = []
        while not self.accept("}"):
            body.append(self.parse_stmt())
        return Func(name, kind, params, ret, body)

    # --- statements -------------------------------------------------------

    def parse_stmt(self):
        self._down()
        stmt = self._parse_stmt()
        self._up(self._depth + 1)
        return stmt

    def _parse_stmt(self):
        # Every branch leaves in `_depth` the depth of the deepest thing
        # the statement holds.
        t = self.peek()
        if t.value == "require":
            return self.parse_require()
        if t.value == "if":
            return self.parse_if()
        if t.value == "let":
            return self.parse_let()
        if t.value == "return":
            return self.parse_return()
        # assignment or expression statement
        if t.kind == "ID" and self.peek(1).value == "=":
            name = self.eat("ID").value
            self.eat("=")
            e = self.parse_expr()
            self.eat(";")
            return ("assign", name, e)
        e = self.parse_expr()
        # An expression that is a statement ends with a semicolon. Only the
        # last statement of a function may do without it, and not in a block
        # of an `if`. With or without its semicolon, the last statement of a
        # function gives it its value when it is an expression.
        if self.peek().value != "}" or self._blocks:
            self.eat(";")
        return ("expr", e)

    def parse_require(self):
        self.eat("require")
        cond = self.parse_expr()
        deepest = self._depth
        msg = None
        if self.accept("with"):
            msg = self.parse_expr()
            deepest = max(deepest, self._depth)
        self.eat(";")
        self._depth = deepest
        return ("require", cond, msg)

    def parse_if(self):
        self.eat("if")
        self.eat("(")
        cond = self.parse_expr()
        deepest = self._depth
        self.eat(")")
        self.eat("{")
        self._blocks += 1
        then_stmts: list = []
        while not self.accept("}"):
            then_stmts.append(self.parse_stmt())
            deepest = max(deepest, self._depth)
        else_stmts: list = []
        if self.accept("else"):
            self.eat("{")
            while not self.accept("}"):
                else_stmts.append(self.parse_stmt())
                deepest = max(deepest, self._depth)
        self._blocks -= 1
        self._depth = deepest
        return ("if", cond, then_stmts, else_stmts)

    def parse_let(self):
        self.eat("let")
        name = self.eat("ID").value
        self.eat(":")
        type_ = self.eat("ID").value
        self.eat("=")
        e = self.parse_expr()
        self.eat(";")
        return ("let", name, type_, e)

    def parse_return(self):
        self.eat("return")
        e = self.parse_expr()
        self.eat(";")
        return ("return", e)

    # --- expressions: Pratt-style precedence climbing --------------------

    _PREC = {
        "||": 1, "&&": 2,
        "==": 3, "!=": 3,
        "<": 4, ">": 4, "<=": 4, ">=": 4,
        "+": 5, "-": 5,
        "*": 6, "/": 6, "%": 6,
    }

    def parse_expr(self, min_prec: int = 0):
        self._down()
        left = self.parse_unary()
        depth = self._depth
        while True:
            t = self.peek()
            prec = self._PREC.get(t.value)
            if prec is None or prec < min_prec:
                self._up(depth)
                return left
            op = self.eat().value
            right = self.parse_expr(prec + 1)
            # A chain `a + b + c` is read in this loop, without recursion,
            # and its tree is as deep as it is long.
            depth = self._level(1 + max(depth, self._depth))
            left = ("bin", op, left, right)

    def parse_unary(self):
        if self.peek().value == "-" and self.peek(1).kind == "NUMBER":
            # A minus sign before a number is the sign of that number: the
            # lowest integer is written this way.
            number = self.peek(1)
            self.i += 2
            self._depth = 1
            return ("num", _number("-" + number.value))
        if self.accept("-"):
            return self._prefix("-")
        if self.accept("!"):
            return self._prefix("!")
        return self.parse_atom()

    def _prefix(self, op: str):
        self._down()
        operand = self.parse_unary()
        self._up(self._depth + 1)
        return ("unary", op, operand)

    def parse_atom(self):
        t = self.peek()
        self._depth = 1
        if t.kind == "NUMBER":
            self.i += 1
            return ("num", _number(t.value))
        if t.kind == "STRING":
            self.i += 1
            return ("str", _unescape(t.value[1:-1]))
        if t.value == "true":
            self.i += 1
            return ("bool", True)
        if t.value == "false":
            self.i += 1
            return ("bool", False)
        if t.value == "(":
            self.i += 1
            e = self.parse_expr()
            self.eat(")")
            # The parentheses leave no node in the tree, and are a level.
            self._depth = self._level(self._depth + 1)
            return e
        if t.kind == "ID":
            name = self.eat("ID").value
            if self.accept("("):
                args = []
                deepest = 0
                if not self.accept(")"):
                    args.append(self.parse_expr())
                    deepest = self._depth
                    while self.accept(","):
                        args.append(self.parse_expr())
                        deepest = max(deepest, self._depth)
                    self.eat(")")
                self._depth = self._level(deepest + 1)
                return ("call", name, args)
            return ("id", name)
        raise SkaldError(f"unexpected token in expression at pos {t.pos}: {_quoted(t.value)}")


def _number(text: str) -> int:
    """The integer that `text` writes. A number of more than 19 digits,
    the zeros it starts with aside, leaves 64 bits whatever it is: it is
    read as the first integer beyond the bound, and fails where it is
    evaluated like any other. Converting the text as it is written would
    lean on the limit that Python puts on the digits of an integer, 4,300
    unless the node was started with another."""
    digits = text.lstrip("-").lstrip("0")
    if len(digits) > 19:
        return INT_MAX + 1
    return -int(digits or "0") if text.startswith("-") else int(digits or "0")


_ESCAPE = re.compile(r"\\(.?)", re.DOTALL)


def _escaped(match: "re.Match[str]") -> str:
    character = match.group(1)
    if character not in ESCAPES:
        # Named by the character when it prints in ASCII, and by its code
        # point when it does not.
        if character and not " " <= character <= "~":
            character = f" before U+{ord(character):04X}"
        raise SkaldError(f"unknown escape in a text: \\{character}")
    return ESCAPES[character]


def _unescape(s: str) -> str:
    """The text that `s` writes between its marks: its characters as they
    are written, and what its escapes write. The escapes are the four of
    `ESCAPES`, not those of Python, some of which name a character by a
    name of the Unicode table of the Python that reads them."""
    if "\\" not in s:
        return s
    return _ESCAPE.sub(_escaped, s)


def parse(src: str) -> Contract:
    parser = _Parser(tokenize(src))
    contract = parser.parse_contract()
    # Nothing follows a contract but spaces and comments.
    after = parser.peek()
    if after.kind != "EOF":
        raise SkaldError(
            f"unexpected token after the contract at pos {after.pos}: {_quoted(after.value)}"
        )
    return contract


# ---------------------------------------------------------------------------
# Interpreter
# ---------------------------------------------------------------------------

BUILTINS = {"sender", "amount", "self", "balance"}

# What an operator takes (docs/skald-language.md, "Operators"): operands of
# its type, and nothing else. An execution holds the rule on the values,
# with the table below, and looks at the operands before it computes: what
# Python makes of an operand of another type is no part of the language.
# A call and a view run a code whose types they do not check, so nothing
# here leans on the type checker, which holds the same rule on the types a
# code declares, with a table of its own.
#
# For an execution a value is an integer, a boolean or a text, and an
# address is a text. A boolean is not an integer: Python counts True and
# False among its integers, and a contract does not. What is none of the
# three is no operand of any operator: what a function that has no value
# gives, for instance.

_INT, _BOOL, _TEXT, _NO_VALUE = "int", "bool", "text", "no value"

_INTEGERS = ((_INT, _INT),)
_OF_ONE_TYPE = ((_INT, _INT), (_BOOL, _BOOL), (_TEXT, _TEXT))
_OPERANDS: Dict[str, Tuple[Tuple[str, str], ...]] = {
    "+":  ((_INT, _INT), (_TEXT, _TEXT)),
    "-":  _INTEGERS,
    "*":  _INTEGERS,
    "/":  _INTEGERS,
    "%":  _INTEGERS,
    "<":  _INTEGERS,
    ">":  _INTEGERS,
    "<=": _INTEGERS,
    ">=": _INTEGERS,
    "==": _OF_ONE_TYPE,
    "!=": _OF_ONE_TYPE,
    "&&": ((_BOOL, _BOOL),),
    "||": ((_BOOL, _BOOL),),
}
_UNARY_OPERANDS: Dict[str, str] = {"-": _INT, "!": _BOOL}


def _kind(value: Any) -> str:
    """What `value` is for an operator: an integer, a boolean, a text, or
    none of them."""
    if isinstance(value, bool):
        return _BOOL
    if type(value) is int:
        return _INT
    if isinstance(value, str):
        return _TEXT
    return _NO_VALUE


def _coerce_default(type_: str) -> Any:
    return {
        "int": 0,
        "address": "kn1" + "0" * 33,
        "string": "",
        "bool": False,
    }.get(type_, None)


def _typecheck(value: Any, type_: str, *, where: str) -> None:
    # An integer is an integer and nothing else: Python counts True and
    # False among its integers, and a contract does not.
    if type_ == "int" and type(value) is not int:
        raise SkaldError(f"{where}: expected int, got {type(value).__name__}")
    if type_ == "string" and not isinstance(value, str):
        raise SkaldError(f"{where}: expected string, got {type(value).__name__}")
    if type_ == "bool" and not isinstance(value, bool):
        raise SkaldError(f"{where}: expected bool, got {type(value).__name__}")
    if type_ == "address":
        if not (isinstance(value, str) and value.startswith("kn1")):
            raise SkaldError(f"{where}: expected address, got {_named(value)}")
    # What a contract is given, a parameter or its initial storage, is
    # within the bounds of what it computes.
    try:
        _bounded(value)
    except SkaldError as error:
        raise SkaldError(f"{where}: {error}") from None


class _Interp:
    def __init__(
        self,
        contract: Contract,
        storage: Dict[str, Any],
        ctx: Dict[str, Any],
    ):
        self.contract = contract
        self.storage = storage  # mutated in place
        self.ctx = ctx
        self.locals: Dict[str, Any] = {}
        # The fields the code declares, by name: the first of each name.
        self.fields: Dict[str, Param] = {}
        for p in contract.storage_schema:
            self.fields.setdefault(p.name, p)
        self.steps = 0  # statements executed and expressions evaluated so far
        self.depth = 0  # statements and expressions in progress
        # What is in progress that reads storage and writes nothing to it:
        # a view, the one called last when a view calls another, or else
        # the invariant that is checked. `view peek`, `invariant kept`.
        # It is put back when the view returns and when the invariant is
        # checked, not when the execution fails: nothing runs after a
        # failure, since each origination, call or view has an `_Interp`
        # of its own.
        self.read_only: Optional[str] = None

    def _enter(self) -> None:
        """One step more, and one level deeper until the caller is done."""
        self.steps += 1
        if self.steps > MAX_STEPS:
            raise SkaldError(f"an execution is {MAX_STEPS} steps at most")
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise SkaldError(f"an execution is {MAX_DEPTH} levels deep at most")

    def lookup(self, name: str) -> Any:
        if name in self.locals:
            return self.locals[name]
        if name in self.storage:
            return self.storage[name]
        if name in BUILTINS:
            return self.ctx[name]
        raise SkaldError(f"undefined identifier: {name}")

    def eval_expr(self, e) -> Any:
        """The value of `e`: one step, one level, and a value within its
        bound, whether it was written, read or computed."""
        self._enter()
        value = _bounded(self._eval(e))
        self.depth -= 1
        return value

    def _eval(self, e) -> Any:
        tag = e[0]
        if tag == "num":
            return e[1]
        if tag == "str":
            return e[1]
        if tag == "bool":
            return e[1]
        if tag == "id":
            return self.lookup(e[1])
        if tag == "unary":
            return _unary(e[1], self.eval_expr(e[2]))
        if tag == "bin":
            op, l, r = e[1], e[2], e[3]
            lv = self.eval_expr(l)
            if op in ("&&", "||"):
                # The left operand decides alone when it can: the right
                # one is evaluated, and looked at, when it cannot.
                if not any(_kind(lv) == left for left, _ in _OPERANDS[op]):
                    raise SkaldError(f"{op} not defined on ({_kind(lv)}, not evaluated)")
                if lv is (op == "||"):
                    return lv
                rv = self.eval_expr(r)
                if (_kind(lv), _kind(rv)) not in _OPERANDS[op]:
                    raise SkaldError(f"{op} not defined on ({_kind(lv)}, {_kind(rv)})")
                return rv
            rv = self.eval_expr(r)
            return _binop(op, lv, rv)
        if tag == "call":
            name, args = e[1], e[2]
            arg_values = [self.eval_expr(a) for a in args]
            if name in self.contract.functions:
                fn = self.contract.functions[name]
                if fn.kind not in ("internal", "view"):
                    raise SkaldError(f"cannot call {fn.kind} function from expression: {name}")
                return self._call(fn, arg_values)
            raise SkaldError(f"unknown function: {name}")
        raise SkaldError(f"unknown expression tag: {tag}")

    def exec_stmt(self, s) -> Optional[Any]:
        """Execute `s`: one step, and one level."""
        self._enter()
        result = self._exec(s)
        self.depth -= 1
        return result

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
                # Storage assignment: type-check against schema. A storage that
                # holds a name its code does not declare has no field for it,
                # and `next` raises: an origination makes no such storage.
                schema = next(p for p in (self.fields.get(name),) if p is not None)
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

    def _call(self, fn: Func, args: List[Any]) -> Any:
        if len(args) != len(fn.params):
            raise SkaldError(f"{fn.name}: arity mismatch ({len(args)} vs {len(fn.params)})")
        saved_locals = self.locals
        self.locals = {}
        for p, a in zip(fn.params, args):
            _typecheck(a, p.type_, where=f"{fn.name}({p.name})")
            self.locals[p.name] = a
        # A view is in progress until it returns, through every function
        # it calls. What called it goes on as it was.
        saved_read_only = self.read_only
        if fn.kind == "view":
            self.read_only = f"view {fn.name}"
        self._return_value = None
        last: Any = None
        for st in fn.body:
            r = self.exec_stmt(st)
            if r is _RETURN:
                last = self._return_value
                break
            last = r
        self.locals = saved_locals
        self.read_only = saved_read_only
        # What a view or an internal function returns is of the type it
        # declares. What an entry point returns goes nowhere.
        if fn.return_type is not None and fn.kind != "entry":
            _typecheck(last, fn.return_type, where=f"{fn.name}()")
        return last

    def check_invariants(self) -> None:
        """Each invariant holds on the storage as it is, and checking them
        leaves it as it is: an invariant reads storage and writes nothing
        to it, through every function it calls."""
        saved_read_only = self.read_only
        for inv in self.contract.invariants:
            self.read_only = f"invariant {inv.name}"
            holds = _condition(self.eval_expr(inv.expr), f"invariant '{inv.name}'")
            self.read_only = saved_read_only
            if not holds:
                raise SkaldError(f"invariant '{inv.name}' violated")


_RETURN = object()  # sentinel


def _condition(value: Any, what: str) -> bool:
    """`value`, when it is a boolean: what the condition of an `if` or of
    a `require` gives, or an invariant. Nothing else is true or false: an
    integer chooses nothing for being zero or not, nor a text for being
    empty or not. `what` names the place, in the words of the type
    checker for the same rule on the types."""
    if not isinstance(value, bool):
        raise SkaldError(f"{what} must be bool, got {_kind(value)}")
    return value


def _binop(op: str, a: Any, b: Any) -> Any:
    """`a op b`, for an operator that evaluates its two operands. They are
    looked at first: nothing is computed with an operand that is not of
    the type of the operator, and no integer is divided by zero."""
    if op not in _OPERANDS:
        raise SkaldError(f"unknown binop: {op}")
    if (_kind(a), _kind(b)) not in _OPERANDS[op]:
        raise SkaldError(f"{op} not defined on ({_kind(a)}, {_kind(b)})")
    if op in ("/", "%") and b == 0:
        raise SkaldError("division by zero" if op == "/" else "remainder by zero")
    if op == "+":   return a + b
    if op == "-":   return a - b
    if op == "*":   return a * b
    if op == "/":   return a // b   # integer division
    if op == "%":   return a % b
    if op == "==":  return a == b
    if op == "!=":  return a != b
    if op == "<":   return a < b
    if op == ">":   return a > b
    if op == "<=":  return a <= b
    if op == ">=":  return a >= b
    raise SkaldError(f"unknown binop: {op}")


def _unary(op: str, value: Any) -> Any:
    """`op value`, for a prefix operator. The operand is looked at first."""
    if op not in _UNARY_OPERANDS:
        raise SkaldError(f"unknown unary: {op}")
    if _kind(value) != _UNARY_OPERANDS[op]:
        raise SkaldError(f"unary {op} not defined on {_kind(value)}")
    return -value if op == "-" else not value


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def _arguments(fn: Func, params: Any) -> List[Any]:
    """What `fn` is called with, from what its caller gives: a value for
    each parameter under its name, a list of values, one value, or
    nothing. A caller that names its parameters names each one that the
    function declares: the first that it does not name fails the call."""
    if isinstance(params, dict):
        for p in fn.params:
            if p.name not in params:
                raise SkaldError(f"{fn.name}({p.name}): parameter not given")
        return [params[p.name] for p in fn.params]
    if isinstance(params, list):
        return params
    if params is None:
        return []
    return [params]


def _given(sender: Any, amount: Any, self_addr: Any, balance: Any) -> None:
    """What an execution is given is of its type: an address for `sender`
    and `self`, an integer for `amount` and `balance`.

    The three functions below call this before they read the code, so the
    answer does not depend on what the code reads. An address is what the
    type `address` asks of a value, a text that starts with `kn1`, and an
    integer is an integer and nothing else. The bounds are not checked
    here: they are where an expression reads the value, as before."""
    for name, value in (("sender", sender), ("self", self_addr)):
        if not (isinstance(value, str) and value.startswith("kn1")):
            raise SkaldError(f"{name}: expected address, got {_named(value)}")
    for name, value in (("amount", amount), ("balance", balance)):
        if type(value) is not int:
            raise SkaldError(f"{name}: expected int, got {type(value).__name__}")


def interpret_origination(
    code: str,
    initial_storage: Optional[Dict[str, Any]],
    *,
    sender: Optional[str] = None,
    self_addr: Optional[str] = None,
    balance: int = 0,
    contract: Optional[Contract] = None,
) -> Dict[str, Any]:
    """Parse `code`, type-check it, validate against `initial_storage`, and
    return the initial storage dict. `contract` is the code already read,
    by `parse`, when the caller holds it: it is not read again.

    Type-checking is mandatory at origination — a contract that fails to
    type-check cannot be deployed.

    The invariants are checked on the initial state, in an execution of
    their own. They see `sender`, the account that creates the contract,
    `self_addr`, its address, and `balance`, what that address already
    holds; `amount` is 0. A caller that gives none of them, outside a
    chain, gets the zero address for both and a balance of 0. What is
    given is of its type, or the origination is refused before the code
    is read.

    The invariants read the storage. They write nothing: the storage
    returned is the one built from `initial_storage`, or the origination
    fails."""
    sender = sender if sender is not None else "kn1" + "0" * 33
    self_addr = self_addr if self_addr is not None else "kn1" + "0" * 33
    _given(sender, 0, self_addr, balance)
    # Import here to avoid circular import (typecheck imports from this module).
    from .typecheck import type_check as _type_check
    contract = parse(code) if contract is None else contract
    errors = _type_check(code, contract)
    if errors:
        lines = [f"  - {e}" for e in errors]
        raise SkaldError("type errors in contract:\n" + "\n".join(lines))

    storage: Dict[str, Any] = {}
    initial_storage = initial_storage or {}
    for p in contract.storage_schema:
        if p.name in initial_storage:
            v = initial_storage[p.name]
        else:
            v = _coerce_default(p.type_)
        _typecheck(v, p.type_, where=f"initial_storage.{p.name}")
        storage[p.name] = v
    # Run invariants on the initial state.
    interp = _Interp(contract, storage, ctx={
        "sender": sender,
        "amount": 0,
        "self": self_addr,
        "balance": balance,
    })
    interp.check_invariants()
    return storage


def interpret_call(
    code: str,
    storage: Dict[str, Any],
    entry: str,
    params: Any,
    *,
    sender: str,
    amount: int,
    self_addr: str,
    balance: int = 0,
    contract: Optional[Contract] = None,
) -> Dict[str, Any]:
    """Execute `entry(params)` against a deep-copy of `storage`, check
    invariants, and return the new storage. Raises SkaldError on any
    Skald-level failure. `contract` is the code already read, by `parse`,
    when the caller holds it: it is not read again.

    `balance` is what the contract holds while the entry runs, with the
    `amount` of the call. What is given is of its type, or the call is
    refused before the code is read.

    A view that the entry calls is still a view: while it runs, an
    assignment to a storage field fails the call. So does an assignment
    reached while the invariants are checked."""
    import copy
    _given(sender, amount, self_addr, balance)
    contract = parse(code) if contract is None else contract
    new_storage = copy.deepcopy(storage)
    if not isinstance(entry, str) or entry not in contract.functions:
        raise SkaldError(f"no such entry: {_named(entry)}")
    fn = contract.functions[entry]
    if fn.kind != "entry":
        raise SkaldError(f"{entry} is a {fn.kind}, not an entry")
    args = _arguments(fn, params)

    interp = _Interp(contract, new_storage, ctx={
        "sender": sender,
        "amount": amount,
        "self": self_addr,
        "balance": balance,
    })
    interp._call(fn, args)
    interp.check_invariants()
    return new_storage


def interpret_view(
    code: str,
    storage: Dict[str, Any],
    view: str,
    params: Any,
    *,
    self_addr: str = "kn1" + "0" * 33,
    balance: int = 0,
) -> Any:
    """Run a `view` function and return its value. Storage is not modified.

    The view writes nothing to storage, and neither does a function it
    calls: an execution that reaches an assignment to a storage field
    fails. The view runs on a copy of `storage` all the same.

    Nobody signs a view and nothing is paid to it: its `sender` is the zero
    address and its `amount` is 0. `balance` is what the contract holds,
    which the caller reads in the state; a caller that gives none gives 0.
    What is given is of its type, or the view is refused before the code
    is read."""
    import copy
    _given("kn1" + "0" * 33, 0, self_addr, balance)
    contract = parse(code)
    if not isinstance(view, str) or view not in contract.functions:
        raise SkaldError(f"no such view: {_named(view)}")
    fn = contract.functions[view]
    if fn.kind != "view":
        raise SkaldError(f"{view} is a {fn.kind}, not a view")
    args = _arguments(fn, params)

    interp = _Interp(contract, copy.deepcopy(storage), ctx={
        "sender": "kn1" + "0" * 33,
        "amount": 0,
        "self": self_addr,
        "balance": balance,
    })
    return interp._call(fn, args)
