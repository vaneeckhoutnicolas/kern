# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The statements of Skald, and what of them puts a name in reach.

The check of a branch of an `if` (kern/skald/typecheck.py, `_check_stmt`)
takes back what the branch declared by reading the `let`s that it holds
itself. That reading is right while three things are true of the language,
and they are read here in the text of its reader (kern/skald/__init__.py) and
of its checker:

- there are six kinds of statements;
- the `if` is the only one that holds statements;
- the parameters of a function and the `let` are all that puts a name in
  reach, and the names in reach are read one at a time, by their name, and
  kept nowhere.

A test below fails when one of them stops being true: the check of a branch
is then to be read again, with tests/skald_reference.py, which reads the same
rule another way."""

from __future__ import annotations

import ast
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import kern.skald as skald

STATEMENTS = {"assign", "require", "if", "let", "return", "expr"}
# One code that holds each kind of statement, and a branch in a branch.
EACH_KIND = """contract C { storage { n: int, }
  entry go(a: int) {
    let b: int = a;
    if (b > 0) { n = b; if (b > 1) { let c: int = b; n = c; } } else { require a == 0 with "no"; }
    go(b);
    return n;
  }
}"""
# What puts a name in reach, or takes it out: the parameters, the `let`, and
# the end of a branch, which puts back what the branch found.
WRITES = {("_check_function", None, "locals_[p.name] = p.type_"),
          ("_check_stmt", "let", "locals_[name] = type_"),
          ("_check_stmt", "if", "locals_[name] = before[name]"),
          ("_check_stmt", "if", "del locals_[name]")}
# What is handed the names in reach. Each of them is read here in its turn, under the same name `locals_`.
HANDED = {"self._check_stmt", "self._type_of_expr", "self._type_of", "typed"}


def _class(file: str, name: str) -> tuple[ast.ClassDef, dict]:
    tree = ast.parse((ROOT / "kern" / "skald" / file).read_text(encoding="utf-8"))
    found = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == name)
    return found, {child: node for node in ast.walk(found) for child in ast.iter_child_nodes(node)}


def _methods(of: ast.ClassDef) -> dict:
    return {node.name: node for node in of.body if isinstance(node, ast.FunctionDef)}


def _calls(node: ast.AST, method: str) -> list:
    return [call for call in ast.walk(node)
            if isinstance(call, ast.Call) and ast.unparse(call.func) == f"self.{method}"]


def _kinds_read(reader: ast.ClassDef) -> set[str]:
    """The kinds of statements the reader makes: the first member of each
    thing that `_parse_stmt` returns, or that a method it returns does."""
    methods, kinds = _methods(reader), set()
    todo = ["_parse_stmt"]
    while todo:
        for node in ast.walk(methods[todo.pop()]):
            if isinstance(node, ast.Return):
                if isinstance(node.value, ast.Tuple) and isinstance(node.value.elts[0], ast.Constant):
                    kinds.add(node.value.elts[0].value)
                else:                                       # a method of the reader, or this fails
                    assert isinstance(node.value, ast.Call) and not node.value.args, ast.unparse(node)
                    todo.append(ast.unparse(node.value.func).removeprefix("self."))
    return kinds


def _kind_checked(node: ast.AST, parent: dict) -> str | None:
    """The kind of statement under whose test, `if tag == "..."`, a place of
    the checker stands."""
    while node in parent:
        node, below = parent[node], node
        if isinstance(node, ast.If) and below in node.body and ast.unparse(node.test).startswith("tag == "):
            return ast.literal_eval(node.test.comparators[0])
    return None


def _function_of(node: ast.AST, parent: dict) -> str:
    while not isinstance(node, ast.FunctionDef):
        node = parent[node]
    return node.name


def _statement_of(node: ast.AST, parent: dict) -> str:
    while not isinstance(node, ast.stmt):
        node = parent[node]
    return ast.unparse(node)


def test_the_language_has_six_kinds_of_statements():
    """The reader makes six kinds of statements, and the checker has a rule
    for each of the six and for no other."""
    reader, _ = _class("__init__.py", "_Parser")
    checker, _ = _class("typecheck.py", "TypeChecker")
    assert _kinds_read(reader) == STATEMENTS
    checked = [node.test.comparators[0].value for node in ast.walk(_methods(checker)["_check_stmt"])
               if isinstance(node, ast.If) and ast.unparse(node.test).startswith("tag ")]
    assert sorted(checked) == sorted(STATEMENTS)
    # The six of a code, as the reader gives them.
    body = skald.parse(EACH_KIND).functions["go"].body
    assert {statement[0] for statement in [*body, *body[1][2], *body[1][3]]} == STATEMENTS


def test_an_if_is_the_only_statement_that_holds_statements():
    """The reader reads a statement in the body of a function and in the two
    branches of an `if`, and the checker checks one there and nowhere else.
    An `if` holds its branches in two lists, and no other statement holds
    one."""
    reader, above = _class("__init__.py", "_Parser")
    assert sorted(_function_of(call, above) for call in _calls(reader, "parse_stmt")) == [
        "parse_func", "parse_if", "parse_if"]
    assert [_function_of(call, above) for call in _calls(reader, "_parse_stmt")] == ["parse_stmt"]
    checker, over = _class("typecheck.py", "TypeChecker")
    assert sorted((_function_of(call, over), _kind_checked(call, over) or "") for call in
                  _calls(checker, "_check_stmt")) == [("_check_function", ""), ("_check_stmt", "if")]
    body = skald.parse(EACH_KIND).functions["go"].body
    for statement in [*body, *body[1][2], *body[1][3]]:
        lists = [place for place, part in enumerate(statement) if isinstance(part, list)]
        assert lists == ([2, 3] if statement[0] == "if" else []), statement


def test_the_parameters_and_the_let_are_all_that_puts_a_name_in_reach():
    """The checker writes in the names in reach at four places: one for the
    parameters, one for the `let`, and the two by which the end of a branch
    puts back what it found. It makes that table once for each function,
    reads it by one name at a time, and hands it to its own methods."""
    checker, parent = _class("typecheck.py", "TypeChecker")
    writes, handed, made = set(), set(), []
    for node in ast.walk(checker):
        if not (isinstance(node, ast.Name) and node.id == "locals_"):
            continue
        above, place = parent[node], (_function_of(node, parent), _kind_checked(node, parent))
        if isinstance(node.ctx, ast.Store):
            made.append((*place, _statement_of(node, parent)))
        elif isinstance(above, ast.Subscript) and above.value is node:
            if not isinstance(above.ctx, ast.Load):
                writes.add((*place, _statement_of(node, parent)))
        elif isinstance(above, ast.Call) and node in above.args:
            handed.add(ast.unparse(above.func))
        else:
            one_name = (isinstance(above, ast.Compare) and isinstance(above.ops[-1], ast.In)
                        or isinstance(above, ast.Attribute) and above.attr == "get")
            assert one_name, f"line {node.lineno}: {_statement_of(node, parent)}"
    assert writes == WRITES and handed == HANDED
    assert made == [("_check_function", None, "locals_: Dict[str, Type] = {}")]
    taking = {name for name, method in _methods(checker).items() if "locals_" in [arg.arg for arg in method.args.args]}
    assert taking == {name.removeprefix("self.") for name in HANDED if name != "typed"}
    assert "typed = self._type_of_expr if fn.return_type else self._type_of" in ast.unparse(checker)
