# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The reader of Skald takes the grammar that its page writes, and nothing
else.

It took more. A character that belongs to no word was skipped, a text
without its closing mark too, and what followed a contract was not read.
Digits and spaces were those of the Unicode table of the Python that ran
the node, and a text went through the escapes of Python, some of which
name a character by a name of that table: two nodes under two versions of
Python did not read the same code. A semicolon after an expression and a
comma between two fields of the storage were not asked for. A text written
with an accent came out as other characters, and a minus sign right after
a value was taken for the sign of the number that followed it.

A second client written from the page would have refused what this one
took. The page now writes every word of the language, and the reader
refuses what the page does not write.

What a function returns is of the type it declares: the type checker says
so for the last expression of an internal function as it does for a view,
and an execution checks the value.
"""
from __future__ import annotations

import copy
import re
import time
from pathlib import Path

import pytest

from kern import skald
from kern.block import Block, BlockHeader, txs_merkle_root_hex
from kern.chain import Chain, apply_transaction, derive_contract_address, state_root_hex
from kern.consensus import propose_block
from kern.crypto import KernKeypair
from kern.skald import SkaldError, interpret_call, interpret_origination, interpret_view, parse
from kern.skald.typecheck import type_check
from kern.transaction import make_call, make_origination

ROOT = Path(__file__).resolve().parent.parent
SENDER, SELF = "kn1" + "a" * 33, "kn1" + "c" * 33
INT_MIN, INT_MAX = -2**63, 2**63 - 1
BS = chr(92)        # a reverse solidus


def contract(body: str = "", storage: str = "n: int,") -> str:
    return "contract C { storage { " + storage + " } " + body + " }"


def view(body: str, *, returns: str = "int", before: str = "", storage=None):
    """What the view `v` returns, where `n` holds 5."""
    code = contract(before + " view v() -> " + returns + " { " + body + " }")
    return interpret_view(code, {"n": 5} if storage is None else storage, "v", None)


def text(literal: str) -> str:
    """The text that the view returns for what is written between the marks."""
    return view('return "' + literal + '";', returns="string")


def refused(code: str, message: str) -> None:
    """The three doors refuse `code`, each with `message`."""
    for read in (parse, type_check, lambda source: interpret_origination(source, None)):
        with pytest.raises(SkaldError, match=message):
            read(code)


def read(code: str) -> None:
    """The three doors take `code`."""
    parse(code)
    assert type_check(code) == []
    interpret_origination(code, None)


# ---------------------------------------------------------------------------
# 1. Every character of a code belongs to a word, to a space or to a comment
# ---------------------------------------------------------------------------

OUTSIDE = {
    "an at sign": ("entry f() { n = 1 @; }", 0x40),
    "a bracket": ("entry f() { n = 1 [; }", 0x5B),
    "an apostrophe": ("entry f() { n = 1 '; }", 0x27),
    "a dollar": ("entry f() { n = $1; }", 0x24),
    "a number sign": ("entry f() { n = 1; } # note", 0x23),
    "a question mark": ("entry f() { n = 1 ?; }", 0x3F),
    "a reverse solidus": ("entry f() { n = 1 \\; }", 0x5C),
    "a no-break space": ("entry f() { n\u00a0= 1; }", 0xA0),
    "a line separator": ("entry f() { n = 1;\u2028}", 0x2028),
    "an ideographic space": ("entry f() { n\u3000= 1; }", 0x3000),
    "a vertical tabulation": ("entry f() {\x0b n = 1; }", 0x0B),
    "a form feed": ("entry f() {\x0c n = 1; }", 0x0C),
    "a null": ("entry f() { n = 1;\x00 }", 0x00),
    "a byte order mark": ("\ufeffentry f() { n = 1; }", 0xFEFF),
    "an Arabic-Indic digit": ("entry f() { n = \u0663; }", 0x663),
    "a fullwidth digit": ("entry f() { n = \uff11\uff12; }", 0xFF11),
    "a Kawi digit": ("entry f() { n = \U00011f53; }", 0x11F53),
    "a letter with an accent": ("entry caf\u00e9() { n = 1; }", 0xE9),
    "a Greek letter": ("entry f() { n = \u03b1; }", 0x3B1),
    "a text without its end": ('view v() -> string { return "abc; }', 0x22),
    "a reverse solidus before a line feed in a text": ('view v() -> string { return "a\\\nb"; }', 0x22),
    "a reverse solidus at the end of a text": ('view v() -> string { return "a\\"; }', 0x22),
    "a lone surrogate": ("entry f() { n = 1 \ud800; }", 0xD800),
    "a lone surrogate in a text": ('view v() -> string { return "\udfff"; }', 0xDFFF),
    "a lone surrogate in a comment": ("entry f() { n = 1; } // \ud800", 0xD800),
}


@pytest.mark.parametrize("body, point", OUTSIDE.values(), ids=list(OUTSIDE))
def test_a_character_that_belongs_to_no_word_is_refused(body, point):
    refused(contract(body), rf"unexpected character at pos \d+: U\+{point:04X}$")


def test_a_refused_character_is_named_by_its_position_and_its_code_point():
    with pytest.raises(SkaldError) as refusal:
        parse("contract C {\u00a0}")
    assert str(refusal.value) == "unexpected character at pos 12: U+00A0"


@pytest.mark.parametrize("space", [" ", "\t", "\r", "\n", "\r\n", " \t\r\n "], ids=repr)
def test_control_the_four_spaces_stand_between_two_words(space):
    code = space.join(["contract", "C", "{", "storage", "{", "n", ":", "int", ",", "}", "}"]) + space
    read(space + code)


def test_control_a_comment_holds_any_character_and_ends_with_its_line():
    read("// caf\u00e9 @ \u0663 \U00011f53 \u00a0\n"
         "contract C { storage { n: int, } } // the end, with no line after it")
    assert view("// one\n return 7; // two\n") == 7
    # A carriage return alone does not end a comment: the rest of the code is in it.
    refused("contract C { storage { n: int, } // note\rview v() -> int { return 7; } }", "unexpected token")


def test_control_the_words_of_the_language_are_read():
    read(contract(
        "invariant kept { n >= 0 && !(n < 0) || n != 1 } "
        "internal twice(a: int) -> int { return a * 2 / 1 % 9 + 0 - 0; } "
        "entry f(a: int, b_2: string) { let _x: int = twice(a); if (_x <= 4 == true) { n = _x; } else { n = 0; } "
        "require n > 0 - 1 with \"no\"; }"))


# ---------------------------------------------------------------------------
# 2. A text holds what is written, and four escapes
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("written", ["\u00e9", "\u20ac", "\u65e5\u672c", "caf\u00e9 \U0001fae8", "\u0663\u00a0\u2028"])
def test_a_text_holds_the_characters_that_are_written(written):
    assert text(written) == written
    assert text(written).encode("utf-8") == written.encode("utf-8")


def test_control_a_text_in_ascii_and_a_text_on_two_lines_are_kept():
    assert text("abc 123") == "abc 123"
    assert text("a@b[c]'d // e") == "a@b[c]'d // e"
    assert text("a\nb") == "a\nb"
    assert text("") == ""


@pytest.mark.parametrize("written, held", [('\\"', '"'), ("\\\\", "\\"), ("\\n", "\n"), ("\\t", "\t"),
                                           ('a\\"b\\\\c\\nd\\te', 'a"b\\c\nd\te'), ("\\\\n", "\\n")])
def test_control_the_four_escapes(written, held):
    assert text(written) == held


@pytest.mark.parametrize("written, named", [
    ("\\q", "q"), ("\\x41", "x"), ("\\u00e9", "u"), ("\\U0001fae8", "U"), ("\\101", "1"), ("\\0", "0"),
    ("\\N{BULLET}", "N"), ("\\N{SHAKING FACE}", "N"), ("\\r", "r"), ("\\a", "a"), ("\\b", "b"), ("\\f", "f"),
    ("\\v", "v"), ("\\'", "'"), ("\\ ", " "), ("ab\\\u00e9", " before U+00E9"),
])
def test_an_escape_that_is_not_one_of_the_four_is_refused(written, named):
    code = contract('view v() -> string { return "' + written + '"; }')
    refused(code, r"unknown escape in a text: \\" + re.escape(named) + "$")


def test_a_reverse_solidus_escapes_one_of_four_characters_and_nothing_else():
    """The function that reads a text, given what no word of a code holds: a
    reverse solidus before a line feed, and one that nothing follows."""
    for written, named in (("a" + BS + "\nb", " before U+000A"), ("a" + BS, ""), (BS + BS + BS, "")):
        with pytest.raises(SkaldError) as refusal:
            skald._unescape(written)
        assert str(refusal.value) == "unknown escape in a text: " + BS + named
    assert skald._unescape("a" + BS + BS) == "a" + BS
    assert skald._unescape("") == ""


# ---------------------------------------------------------------------------
# 3. Nothing follows a contract
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("after", ["trailing_garbage", "contract D { storage { m: int, } }", "}", "7", '"text"', ";"])
def test_what_follows_a_contract_is_refused(after):
    refused(contract() + " " + after, r"unexpected token after the contract at pos \d+")


def test_a_word_that_is_not_expected_is_named_in_ascii():
    """How Python prints a character depends on its version: a message that
    names a text names it in ASCII."""
    for written, named in (("\u00e9", BS + "xe9"), ("\U00011f53", BS + "U00011f53")):
        with pytest.raises(SkaldError) as refusal:
            parse('contract C { } "' + written + '"')
        assert str(refusal.value) == "unexpected token after the contract at pos 15: '" + '"' + named + '"' + "'"
        with pytest.raises(SkaldError) as refusal:
            parse('contract C { "' + written + '" }')
        assert str(refusal.value) == "unexpected token at pos 13: '" + '"' + named + '"' + "'"


@pytest.mark.parametrize("after", ["", " ", "\n\n", " // a note", "\n// a note\n// and another\n"])
def test_control_spaces_and_comments_follow_a_contract(after):
    read(contract() + after)


# ---------------------------------------------------------------------------
# 4. The minus sign is an operator, and the sign of the number it stands before
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("written, value", [("n-1", 4), ("n -1", 4), ("2-1", 1), ("n-1-1", 3), ("n*2-1", 9),
                                            ("- 9223372036854775808", INT_MIN)])
def test_a_minus_sign_after_a_value_subtracts(written, value):
    assert view(f"return {written};") == value


def test_a_minus_sign_after_a_value_does_not_start_another_expression():
    """`n -1` was the name `n` and then the number `-1`: two expressions, where
    no semicolon was asked for between them."""
    assert view("n -1") == 4
    assert view("n\n-1") == 4
    assert view("n -1;") == 4


def test_a_number_and_its_sign_are_one_expression():
    """One level of nesting and one step of an execution, with or without a
    space after the sign."""
    for written in ("-1", "- 1", "-\n1", "- // the sign\n 1"):
        tree = parse(contract(f"view v() -> int {{ return {written}; }}"))
        assert tree.functions["v"].body == [("return", ("num", -1))], written
    for written, read_as in (("-n", ("unary", "-", ("id", "n"))), ("- -1", ("unary", "-", ("num", -1))),
                             ("-(1)", ("unary", "-", ("num", 1))), ("n-1", ("bin", "-", ("id", "n"), ("num", 1))),
                             ("n - -1", ("bin", "-", ("id", "n"), ("num", -1)))):
        tree = parse(contract(f"view v() -> int {{ return {written}; }}"))
        assert tree.functions["v"].body == [("return", read_as)], written
    deepest = "entry f() { n = " + "(" * 62 + "- 1" + ")" * 62 + "; }"
    read(contract(deepest))
    refused(contract(deepest.replace("- 1", "- n")), "64 levels deep")


@pytest.mark.parametrize("written, value", [
    ("n - 1", 4), ("n- 1", 4), ("-1", -1), ("- 1", -1), ("-n", -5), ("- n", -5), ("--1", 1), ("n--1", 6),
    ("n - -1", 6), ("0 - 1", -1), ("-9223372036854775808", INT_MIN), ("-(1)", -1), ("007", 7), ("-007", -7),
    ("9223372036854775807", INT_MAX),
])
def test_control_a_minus_sign_as_it_was_read(written, value):
    assert view(f"return {written};") == value


@pytest.mark.parametrize("written", ["9223372036854775808", "0 - 9223372036854775808", "-9223372036854775809",
                                     "-(9223372036854775808)", "- -9223372036854775808", "-99999999999999999999",
                                     "- 99999999999999999999", "-" + "9" * 5000, "- " + "9" * 5000],
                         ids=lambda written: written[:24])
def test_control_a_number_beyond_64_bits_fails_where_it_is_evaluated(written):
    with pytest.raises(SkaldError, match="an integer is 64 bits"):
        view(f"return {written};")


# ---------------------------------------------------------------------------
# 5. A comma stands between two fields of the storage
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("fields", ["a: int b: int", "a: int b: int,", "a: int, b: int c: int"])
def test_two_fields_that_no_comma_separates_are_refused(fields):
    refused(contract(storage=fields), r"expected one of \('}',\) at pos \d+, got ID '[bc]'")


@pytest.mark.parametrize("fields", ["", "a: int", "a: int,", "a: int, b: int", "a: int, b: int,",
                                    "a: int,\n b: string,\n"])
def test_control_fields_with_their_commas_and_one_more_after_the_last(fields):
    read(contract(storage=fields))


@pytest.mark.parametrize("fields", [",", "a: int,,", "a: int,, b: int", ", a: int"])
def test_control_a_comma_alone_is_refused(fields):
    with pytest.raises(SkaldError):
        parse(contract(storage=fields))


# ---------------------------------------------------------------------------
# 6. A semicolon ends an expression, but the last one of a function
# ---------------------------------------------------------------------------

G = "internal g() { n = n + 1; } "


@pytest.mark.parametrize("body", [
    G + "entry f() { g() g() }", G + "entry f() { g() g(); }", G + "entry f() { g() n = 1; }",
    "view v() -> int { n n }", "view v() -> int { 1 2 3 }", "view v() -> int { n return n; }",
    "view v() -> int { if (true) { n } return 7; }", "view v() -> int { if (true) { return 1; } else { n } }",
    G + "entry f() { if (n > 0) { g() } }", "view v() -> int { n let x: int = 1; }",
])
def test_an_expression_that_no_semicolon_ends_is_refused_before_the_end_of_a_function(body):
    refused(contract(body), r"expected one of \(';',\) at pos \d+, got ")


def test_control_expressions_with_their_semicolons():
    code = contract(G + "entry f() { g(); g(); } entry h() { g(); if (n > 0) { g(); } else { g(); } }")
    read(code)
    assert interpret_call(code, {"n": 0}, "f", None, sender=SENDER, amount=0, self_addr=SELF) == {"n": 2}


@pytest.mark.parametrize("kind", ["view", "internal", "entry"])
def test_control_the_last_expression_of_a_function_needs_no_semicolon(kind):
    code = contract(f"{kind} last() -> int {{ n + 1 }} view v() -> int {{ return 0; }}")
    parse(code)
    assert type_check(code) == []


def test_control_the_value_of_a_function_is_its_last_expression_with_or_without_a_semicolon():
    assert view("n") == 5
    assert view("if (n > 9) { return 0; } n") == 5
    assert view("if (n > 9) { return 0; } else { n; } n + 2") == 7
    assert view("n;") == 5
    assert view("n; n + 1") == 6
    assert view("return h();", before="internal h() -> int { n + 1 }") == 6
    assert view("return h();", before="internal h() -> int { n + 1; }") == 6
    assert view("return n + 2; n") == 7


# ---------------------------------------------------------------------------
# 7. What a function returns is of the type it declares
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("held, got", [(True, "bool"), ("five", "str"), (None, "NoneType"), (5.0, "float")])
def test_a_view_does_not_return_a_field_that_is_not_of_its_type(held, got):
    with pytest.raises(SkaldError, match=rf"^v\(\): expected int, got {got}$"):
        view("return n;", storage={"n": held})
    with pytest.raises(SkaldError, match=rf"^v\(\): expected int, got {got}$"):
        view("n", storage={"n": held})


def test_a_view_that_declares_a_type_returns_a_value():
    code = contract("view v() -> int { let x: int = 1; }")
    assert [error.detail for error in type_check(code)] == ["view body must end with an expression"]
    with pytest.raises(SkaldError, match=r"^v\(\): expected int, got NoneType$"):
        interpret_view(code, {"n": 5}, "v", None)


TEXT_FOR_AN_INTEGER = 'internal h() -> int { "x" } view v() -> int { return h(); } view w() -> int { return h() + 1; }'


def test_the_type_checker_reads_the_last_expression_of_an_internal_function():
    errors = type_check(contract(TEXT_FOR_AN_INTEGER))
    assert [(error.where, error.detail) for error in errors] == [
        ("internal h", "return type int but body yields string")]
    with pytest.raises(SkaldError, match="return type int but body yields string"):
        interpret_origination(contract(TEXT_FOR_AN_INTEGER), None)


@pytest.mark.parametrize("name", ["v", "w"])
def test_an_internal_function_does_not_return_a_value_that_is_not_of_its_type(name):
    """The code is given to the interpreter as it is: no type check came first."""
    with pytest.raises(SkaldError, match=r"^h\(\): expected int, got str$"):
        interpret_view(contract(TEXT_FOR_AN_INTEGER), {"n": 5}, name, None)


def test_an_internal_function_that_declares_a_type_returns_a_value():
    code = contract("internal h() -> int { n = n + 1; } entry f() { n = h(); }")
    with pytest.raises(SkaldError, match=r"^h\(\): expected int, got NoneType$"):
        interpret_call(code, {"n": 5}, "f", None, sender=SENDER, amount=0, self_addr=SELF)


def test_control_functions_that_return_what_they_declare():
    before = ("internal sign(x: int) -> int { if (x < 0) { return 0 - 1; } else { return 1; } } "
              "internal next(x: int) -> int { x + 1 } internal name() -> string { \"n\" } "
              "internal yes() -> bool { true } internal me() -> address { self } ")
    code = contract(before + "view v() -> int { return sign(n) + next(n); }")
    assert type_check(code) == []
    assert interpret_view(code, {"n": 5}, "v", None) == 7
    assert interpret_view(code, {"n": -5}, "v", None) == -5
    for returns, body, value in (("string", "name()", "n"), ("bool", "yes()", True), ("int", "next(n)", 6)):
        assert view(f"return {body};", returns=returns, before=before) == value
    assert interpret_view(contract(before + "view v() -> address { return me(); }"), {"n": 5}, "v", None,
                          self_addr=SELF) == SELF


@pytest.mark.parametrize("kind", ["entry", "view", "internal"])
def test_control_the_type_checker_refuses_a_return_of_another_type(kind):
    code = contract(kind + ' f() -> int { return "x"; } view v() -> int { return 0; }')
    assert [(error.where, error.detail) for error in type_check(code)] == [
        (f"{kind} f", "return string but function returns int")]


def test_control_an_entry_point_is_not_asked_for_a_value():
    """What an entry point returns goes nowhere: the type it may declare is not checked when it runs, and
    the type checker does not hold its last expression to it."""
    code = contract('entry text() -> int { "x" }')
    assert type_check(code) == []
    assert interpret_call(code, {"n": 5}, "text", None, sender=SENDER, amount=0, self_addr=SELF) == {"n": 5}
    code = contract("entry f() -> int { n = n + 1; } internal quiet() { n = n + 1; } entry g() { quiet(); }")
    assert interpret_call(code, {"n": 5}, "f", None, sender=SENDER, amount=0, self_addr=SELF) == {"n": 6}
    assert interpret_call(code, {"n": 5}, "g", None, sender=SENDER, amount=0, self_addr=SELF) == {"n": 6}


# ---------------------------------------------------------------------------
# 8. In a block
# ---------------------------------------------------------------------------

KRN = 1_000_000
BAKER, ALICE, BOB = (KernKeypair.from_seed(bytes([seed]) * 32) for seed in (1, 3, 4))
COUNTER = contract("entry add(by: int) { n = n + by; }")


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


AFTER = COUNTER + " trailing_garbage"
AT_SIGN = COUNTER.replace("n + by", "n + by @")
KAWI = COUNTER.replace("n + by", "n + \U00011f53")
NAMED = contract('entry add(by: int) { require by > 0 with "\\N{SHAKING FACE}"; n = n + by; }')
NOT_READ = {
    "what follows the contract": (
        AFTER, f"unexpected token after the contract at pos {len(COUNTER) + 1}: 'trailing_garbage'"),
    "an at sign": (AT_SIGN, f"unexpected character at pos {AT_SIGN.index('@')}: U+0040"),
    "a Kawi digit": (KAWI, f"unexpected character at pos {KAWI.index(chr(0x11F53))}: U+11F53"),
    "a character by its name": (NAMED, "unknown escape in a text: \\N"),
}


@pytest.mark.parametrize("code, error", NOT_READ.values(), ids=list(NOT_READ))
def test_a_creation_whose_code_is_not_read_fails_and_pays_its_fee(code, error):
    """The same result under every version of Python: nothing here is asked of its Unicode table."""
    chain = new_chain()
    origination = make_origination(ALICE, code, {"n": 0}, 0)
    state = copy.deepcopy(chain.state)
    result = apply_transaction(state, origination, baker=BAKER.address)
    assert not result.ok and result.error == error
    assert state == charged(chain.state, origination) and state["contracts"] == {}
    next_block(chain, [origination])
    assert chain.height == 1 and chain.state["contracts"] == {}


def test_a_contract_whose_code_is_not_read_any_more_is_not_called():
    """A state that a node from before could hold: the code of this contract
    was read when it was created. A call fails like any other operation that
    fails, in a block that is valid."""
    chain = new_chain()
    origination = make_origination(ALICE, COUNTER, {"n": 0}, 0)
    next_block(chain, [origination])
    address = derive_contract_address(origination.hash())
    before = copy.deepcopy(chain.state)
    before["contracts"][address]["code"] = AFTER

    call = make_call(BOB, address, "add", {"by": 2}, nonce=0)
    state = copy.deepcopy(before)
    result = apply_transaction(state, call, baker=BAKER.address)
    assert not result.ok and result.error == NOT_READ["what follows the contract"][1]
    assert state == charged(before, call) and state["contracts"][address]["storage"] == {"n": 0}


def test_control_a_contract_is_created_and_called_in_a_block():
    chain = new_chain()
    origination = make_origination(ALICE, COUNTER + "\n// with a note: caf\u00e9\n", {"n": 0}, 0)
    next_block(chain, [origination])
    address = derive_contract_address(origination.hash())
    next_block(chain, [make_call(BOB, address, "add", {"by": 2}, nonce=0)])
    assert chain.state["contracts"][address]["storage"] == {"n": 2}


# ---------------------------------------------------------------------------
# 9. The pages write what the reader reads
# ---------------------------------------------------------------------------

PAGE = (ROOT / "docs" / "skald-language.md").read_text(encoding="utf-8")


def section(title: str, page: str = PAGE) -> str:
    """What the page writes under the heading `title`, its spaces made one."""
    return " ".join(page.split(f"\n## {title}\n")[1].split("\n## ")[0].split())


def block_of(title: str) -> str:
    """The first block of code under the heading `title` of the page."""
    return PAGE.split(f"\n## {title}\n")[1].split("```")[1]


def quoted(line: str) -> list:
    return re.findall(r"'([^']+)'", line)


def rule(name: str, title: str = "Words") -> str:
    """The line of the block under `title` that defines `name`."""
    lines = [line for line in block_of(title).splitlines() if line.startswith(name + " ")]
    assert len(lines) == 1, name
    return lines[0].split(":=", 1)[1].strip()


def test_the_page_writes_the_words_that_the_reader_reads():
    assert rule("code") == "(word | space | comment)*"
    assert rule("space") == "' ' | tab | carriage-return | line-feed"
    assert rule("comment") == "'//' (any character but line-feed)*"
    assert rule("word") == "keyword | name | number | text | operator"
    assert sorted(quoted(rule("keyword"))) == sorted(skald.KEYWORDS)
    assert rule("name") == "(letter | '_') (letter | digit | '_')*"
    assert rule("letter") == "'A'..'Z' | 'a'..'z'"
    assert rule("number") == "digit+"
    assert rule("digit") == "'0'..'9'"
    assert rule("text") == "'\"' (escape | any character but '\"' and '\\')* '\"'"
    assert quoted(rule("escape")) == ["\\" + character for character in skald.ESCAPES]
    assert quoted(rule("operator")) == list(skald.OPERATORS)
    words = section("Words")
    for sentence in (
        "Every character of a code belongs to a word, to a space or to a comment",
        "A character that belongs to none of them is refused, wherever it stands",
        "Nothing follows the contract but spaces and comments",
        "Outside a text and a comment, the alphabet is a part of ASCII",
        "A word is as long as it can be",
        "A keyword is not a name",
        "The names of the four types are names like any other, not keywords",
        "the zeros it starts with change nothing",
        "No rule of the grammar uses the full stop",
        "A carriage return alone does not end it",
        "A text holds the characters written between its quotation marks, as they are written",
        "a text may run over several lines",
        "Any other escape is refused",
        "In a text, `//` does not start a comment",
        "A surrogate that stands alone is not a character: it is refused wherever it stands, in a text and in a "
        "comment too",
    ):
        assert sentence in words, sentence


def test_the_reader_reads_the_words_that_the_page_writes():
    """Each operator is a word on its own, the longest one first."""
    for operator in skald.OPERATORS:
        assert [token.value for token in skald.tokenize(operator)] == [operator, ""]
    assert [token.value for token in skald.tokenize("a<=b==c->d")] == ["a", "<=", "b", "==", "c", "->", "d", ""]
    assert [(token.kind, token.value) for token in skald.tokenize("12abc -7 if_ if")][:6] == [
        ("NUMBER", "12"), ("ID", "abc"), ("OP", "-"), ("NUMBER", "7"), ("ID", "if_"), ("KW", "if")]


def test_control_a_keyword_is_not_a_name_and_the_name_of_a_type_is_one():
    for keyword in sorted(skald.KEYWORDS):
        refused(contract(storage=f"{keyword}: int,"),
                r"expected one of \('ID',\) at pos \d+, got KW '" + keyword + "'$")
    read(contract(storage="int: int, string: bool, bool: string, address: int,"))


def test_control_no_rule_of_the_grammar_uses_the_full_stop():
    assert [token.value for token in skald.tokenize("n.n")] == ["n", ".", "n", ""]
    for written in ("n.n", "1.5"):
        refused(contract(f"entry f() {{ n = {written}; }}"), r"expected one of \(';',\) at pos \d+, got OP '\.'$")


def test_the_page_writes_the_grammar_that_the_reader_reads():
    assert rule("storage_decl", "Grammar") == "'storage' '{' (param (',' param)* ','?)? '}'"
    assert rule("func_decl", "Grammar") == "func_kind Ident '(' params? ')' return_type? '{' stmt* expr? '}'"
    assert rule("if_stmt", "Grammar") == "'if' '(' expr ')' '{' stmt* '}' ('else' '{' stmt* '}')?"
    assert rule("expr", "Grammar") == "unary (binary unary)*"
    assert sorted(quoted(rule("binary", "Grammar"))) == sorted(skald._Parser._PREC)
    assert rule("unary", "Grammar") == "'-' Number | '-' unary | '!' unary | atom"
    assert rule("atom", "Grammar") == "Number | String | 'true' | 'false' | Ident | call | '(' expr ')'"
    assert rule("call", "Grammar") == "Ident '(' (expr (',' expr)*)? ')'"
    grammar = section("Grammar")
    for sentence in (
        "`Ident` is a name, `Number` a number and `String` a text",
        "A contract declares its storage once at most, and no two of its functions bear one name",
        "A comma stands between two fields of the storage, and one more may follow the last",
        "An expression that is a statement ends with a semicolon",
        "Only the last statement of a function may do without it, and not in a block of an `if`",
        "A minus sign that stands right before a number, where a value is expected, is the sign of that number",
        "A number with its sign is one expression: one level of nesting and one step of an execution",
        "After a value, a minus sign subtracts",
    ):
        assert sentence in grammar, sentence


def test_control_a_contract_declares_its_storage_once_and_a_function_once():
    refused("contract C { storage { n: int, } storage { m: int, } }", "^duplicate storage block$")
    refused(contract("entry f() { n = 1; } entry f() { n = 2; }"), "^duplicate function f$")
    refused(contract("entry f() { n = 1; } view f() -> int { n }"), "^duplicate function f$")
    read("contract C { }")


def test_the_page_says_what_a_function_returns():
    classes = section("Function classes")
    assert ("The value of a function is the value of the `return` it reaches, or of its last statement when "
            "that statement is an expression, with or without its semicolon") in classes
    assert "A function that reaches no `return` and ends with another statement has no value" in classes
    assert "What a view or an internal function returns is of the type it declares" in classes
    assert "or no value where it declares a type, fails like one whose `require` refuses" in classes
    assert "What an entry point returns goes nowhere, and is not checked when it runs" in classes
    assert "Last expression (without semicolon) is the return value" not in " ".join(PAGE.split())


def test_the_page_of_the_type_checker_says_what_a_function_returns():
    page = " ".join((ROOT / "docs" / "typecheck.md").read_text(encoding="utf-8").split())
    for sentence in (
        "| The last expression of a view or of an internal function matches the declared return type | "
        "`return type bool but body yields int` |",
        "| Every `return` matches the declared return type | `return string but function returns int` |",
        "When it declares a return type and its body ends with an expression, that expression must match the type",
    ):
        assert sentence in page, sentence
    assert "| View bodies match the declared return type |" not in page


def test_the_page_of_stability_names_what_is_not_read_any_more():
    stability = " ".join((ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8")
                         .split("### 3.3 Skald language")[1].split("### 3.4")[0].split())
    assert "A second change came to it: the reader takes the grammar of the page and nothing else" in stability
    assert "What is not accepted any more: what follows the contract;" in stability
    for refusal in (
        "what follows the contract",
        "a character that belongs to no word",
        "a digit or a space outside ASCII",
        "a surrogate that stands alone",
        "an escape that is not one of the four",
        "an expression that no semicolon ends, unless it is the last statement of a function",
        "two fields of the storage that no comma separates",
        "an internal function whose last expression is not of the type it declares",
    ):
        assert refusal in stability, refusal
    for otherwise in (
        "a text keeps the characters that are written in it",
        "a minus sign after a value subtracts",
        "A view or an internal function that returns a value that is not of its type fails",
        "A contract created before, whose code is not read any more, is not called any more",
    ):
        assert otherwise in stability, otherwise
