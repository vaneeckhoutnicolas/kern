# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""kern.transition against the vectors and the reference of structure version 1.

kern.transition holds what a block does to a state, sections 9.16 to 9.18
of docs/api-stability.md, and the rule on the moment of a block, section
9.7. It is written apart from tests/schema_reference.py, the section as
executable text, and does not read it. Six things hold the two together
here:

- every family of vectors of tests/vectors/kern/schemas.json that a block
  reads: the module gives what the file gives, and a vector that is
  refused names a rule that the module names too;
- whole blocks, with the state each one leads to and the root of that
  state;
- 4,000 blocks drawn at random with a fixed seed, applied by the module
  and by the reference: the same state, or the same refusal;
- the interpreter of the node, which the module asks what the language
  says of a contract, next to what the vectors say of it;
- real keys, for what no vector holds: every signature of a block
  verifies, and the two votes a report quotes are signed with the key of
  their level;
- the pages.

The node uses the module (tests/test_crypto_inventory.py).
"""

from __future__ import annotations

import ast
import copy
import functools
import hashlib
import inspect
import json
import random
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import profile_reference as ref
import schema_reference as sch
import schema_vectors as sv
from kern import keys, schemas, state, transition

ROOT = Path(__file__).resolve().parent.parent
FILE = json.loads(sv.FILE.read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(FILE["network_id"])
OTHER = bytes(range(0xC0, 0xE0))                # another network
INT_MAX = 2**63 - 1

# The functions of the module that have the name of an engine of the reference, and what each one is given.
ENGINES = {
    "charge": ("state", "proposer", "transactions"),
    "first_keys": ("network_id", "before", "transactions"),
    "rotate": ("network_id", "before", "transactions"),
    "decide": ("before", "protocol", "treasury"),
    "guard": ("before", "operations"),
    "delegate": ("before", "operations"),
    "mature": ("before",),
    "govern": ("network_id", "before", "operations"),
    "attest": ("network_id", "before", "operations"),
    "contract": ("network_id", "before", "transactions", "language"),
    "reward": ("before", "proposer"),
    "tally": ("consensus_set", "ballots", "track"),
    "slash": ("before", "operations"),
    "transition": ("network_id", "state", "block", "language"),
    "apply": ("network_id", "state", "block", "language"),
    "cadence": ("constants", "parent", "header"),
    "ahead": ("header", "clock"),
}
# The rules a function of the module names, and the table of the reference that holds their sentences.
RULES = {
    "WHOLE_BLOCK_RULES": sch.WHOLE_BLOCK_RULES, "BLOCK_RULES": sch.BLOCK_RULES, "KEY_RULES": sch.KEY_RULES,
    "ROTATING_RULES": sch.ROTATING_RULES, "GUARDIAN_RULES": sch.GUARDIAN_RULES,
    "DELEGATING_RULES": sch.DELEGATING_RULES, "PROPOSING_RULES": sch.PROPOSING_RULES,
    "ATTESTING_RULES": sch.ATTESTING_RULES, "CONTRACT_RULES": sch.CONTRACT_RULES, "SLASH_RULES": sch.SLASH_RULES,
    "CADENCE_RULES": sch.CADENCE_RULES,
}


@pytest.fixture(scope="module")
def read():
    """The file read as a second program reads it: directives carried out
    in the order of the file, each accepted object kept under its name,
    and each state a whole block leads to under the name its vector gives
    it."""
    vectors = sv.Vectors(NETWORK)
    for record in FILE["accepted"]:
        vectors.objects[record["name"]] = vectors.expand(record["object"])
    for record in FILE["transitions"]:
        if "name" in record:
            before, then = vectors.objects[record["from"]], record["then"]
            vectors.objects[record["name"]] = vectors.edited(before, then["remove"], then["set"])
    return {"vectors": vectors, "objects": vectors.objects}


def _same(value):
    """A copy of a value, to see afterwards that a function changed nothing of what it was given."""
    return copy.deepcopy(value)


# ---------------------------------------------------------------------------
# What the module holds
# ---------------------------------------------------------------------------

def test_the_module_has_the_functions_of_the_reference_under_their_names():
    for name, given in ENGINES.items():
        mine, theirs = getattr(transition, name), getattr(sch, name)
        assert inspect.isfunction(mine) and inspect.isfunction(theirs), name
        named = tuple(inspect.signature(mine).parameters)
        assert named[:len(given)] == given, name
        assert tuple(inspect.signature(theirs).parameters) == given, name
        assert (mine.__doc__ or "").strip(), name
    # The two functions that apply a whole block take what the reference takes, and nothing that turns a
    # verification off: every signature is verified. Two functions apart read a block with a verifier their
    # caller gives, as the vectors are read here: their signatures are fillers.
    for name in ("transition", "apply"):
        assert tuple(inspect.signature(getattr(transition, name)).parameters) == ENGINES[name]
        assert tuple(inspect.signature(getattr(transition, name + "_verified_by")).parameters) == \
            ("verifier",) + ENGINES[name]
    # The rules, under the names the vectors give them, in the order of the document.
    for name, theirs in RULES.items():
        assert getattr(transition, name) == tuple(theirs), name
    assert transition.SIGNATURE_RULE == "wrong_signature" and transition.EVIDENCE_RULE == "votes_not_signed"
    assert ["before_a_departure"] == [transition.DEPARTURE_RULE] == list(sch.DEPARTURE_RULES)
    named = {rule for theirs in RULES.values() for rule in theirs}
    apart = {transition.SIGNATURE_RULE, transition.EVIDENCE_RULE, transition.DEPARTURE_RULE}
    assert not apart & (named | set(schemas.RULES))
    assert transition.CLOCK_SECONDS == sch.CLOCK_SECONDS == 10
    assert (transition.MILLION, transition.YEAR_MS) == (sch.MILLION, sch.YEAR_MS) == (10**6, 31_557_600_000)
    assert transition.DEFAULTS == sch.DEFAULTS and "address" not in transition.DEFAULTS
    assert transition.OPEN_VOTES == sch.OPEN_VOTES
    # What it does not hold again: the forms, the registry and the root are those of the two modules before it.
    for name in ("STATE", "CONSTANTS", "check", "receive", "state_root", "current_key", "TRANSACTION", "BLOCK"):
        assert not hasattr(transition, name), name


def test_the_module_reads_neither_the_reference_nor_a_file():
    source = (ROOT / "kern" / "transition.py").read_text(encoding="utf-8")
    imported: dict[str, set[str]] = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.setdefault(alias.name, set())
        elif isinstance(node, ast.ImportFrom):
            imported.setdefault("." * node.level + (node.module or ""), set()).update(a.name for a in node.names)
    assert set(imported) == {"__future__", "bisect", "copy", "math", "typing", ".", ".skald.typecheck"}
    # kern.emergency says which validators sign nothing while a declaration of them stands, and kern.continuity
    # which scheme signs at a level (section 9.14).
    assert imported["."] == {"continuity", "emergency", "keys", "schemas", "skald", "state"}
    assert imported[".skald.typecheck"] == {"type_check"}
    assert "open(" not in source and "import_module" not in source and "__import__" not in source
    assert "schema_reference" not in source and "schema_vectors" not in source and "profile_reference" not in source
    # No clock, no randomness and nothing of the process: what it answers depends on what it is given.
    for name in ("time", "datetime", "random", "os", "sys", "secrets", "hashlib"):
        assert name not in imported, name
    assert source.isascii() and "\r" not in source
    assert "The node uses this module" in (transition.__doc__ or "")
    # Every function is at the top of the module, and none keeps anything between two calls: no global is
    # written after the module is loaded.
    tree = ast.parse(source)
    assert not [node for node in ast.walk(tree) if isinstance(node, (ast.Global, ast.Nonlocal))]


# ---------------------------------------------------------------------------
# The vectors, family by family: what a block charges, and the keys
# ---------------------------------------------------------------------------

def test_what_a_block_charges_is_what_the_vectors_say(read):
    vectors, seen = read["vectors"], Counter()
    for record in FILE["charges"]:
        part, sent = record["state"], vectors.expand(record["transactions"])
        before = _same((part, sent))
        answer = transition.charge(part, record["proposer"], sent)
        assert answer == sch.charge(part, record["proposer"], sent), record["why"]
        if "rule" in record:
            assert answer == {"valid": False, **{name: record[name] for name in ("rule", "at") if name in record}}
            seen[answer["rule"]] += 1
        else:
            assert answer == {"valid": True, **record["then"]}, record["why"]
        assert (part, sent) == before, record["why"]
    assert set(seen) == set(transition.BLOCK_RULES) and sum(seen.values()) == 13 and len(FILE["charges"]) == 25


def test_the_key_a_first_transaction_carries_is_recorded_as_the_vectors_say(read):
    vectors, seen = read["vectors"], Counter()
    for record in FILE["first_transactions"]:
        before, sent = vectors.expand(record["before"]), vectors.expand(record["transactions"])
        kept = _same((before, sent))
        answer = transition.first_keys(NETWORK, before, sent)
        assert answer == sch.first_keys(NETWORK, before, sent), record["why"]
        if "rule" in record:
            assert answer == {"valid": False, "rule": record["rule"], "at": record["at"]}, record["why"]
            seen[answer["rule"]] += 1
        else:
            assert answer == {"valid": True, "keys": vectors.expand(record["then"])["keys"]}, record["why"]
        assert (before, sent) == kept, record["why"]
    assert set(seen) == set(transition.KEY_RULES) and len(FILE["first_transactions"]) == 24


def test_what_a_rotation_does_is_what_the_vectors_say(read):
    vectors, seen = read["vectors"], Counter()
    for record in FILE["rotations"]:
        before, sent = vectors.expand(record["before"]), vectors.expand(record["transactions"])
        kept = _same((before, sent))
        answer = transition.rotate(NETWORK, before, sent)
        assert answer == vectors.expand(record["then"]) == sch.rotate(NETWORK, before, sent), record["why"]
        assert (before, sent) == kept, record["why"]
        seen.update(answer["did"])
    assert set(seen) == {"rotated"} | set(transition.ROTATING_RULES) and len(FILE["rotations"]) == 27
    assert seen == {"rotated": 16, "key_recorded": 7, "earlier_part": 5, "earlier_backup_key": 5,
                    "rotated_already": 1, "level_out_of_range": 1}
    # What no block holds is refused loudly, as the reference refuses it: a sender that has no key at all, and
    # a new key that passes no check, whose second signature could verify nothing.
    record = FILE["rotations"][0]
    before, sent = vectors.expand(record["before"]), vectors.expand(record["transactions"])
    for engine in (transition.rotate, sch.rotate):
        with pytest.raises(ValueError, match="a sender without a key"):
            engine(NETWORK, {**before, "keys": {}}, sent)
        unusable = {**sent[0], "params": {**sent[0]["params"], "new_public_key": vectors.expand({"$key": -301})}}
        with pytest.raises(ValueError, match="passes no check"):
            engine(NETWORK, before, [unusable])
    assert not keys.public_key_is_valid(keys.public_key_from_text(vectors.expand({"$key": -301})))


# ---------------------------------------------------------------------------
# Decisions, guardians, and the kinds whose operation section 9.16 states
# ---------------------------------------------------------------------------

def test_proposals_are_decided_as_the_vectors_say():
    for record in FILE["decisions"]:
        given = _same((record["before"], record["protocol"], record["treasury"]))
        answer = transition.decide(record["before"], record["protocol"], record["treasury"])
        assert answer == record["then"] == sch.decide(*given), record["why"]
        assert (record["before"], record["protocol"], record["treasury"]) == given, record["why"]
    phases = Counter(phase for record in FILE["decisions"] for track in ("protocol", "treasury")
                     for phase in record["then"][track])
    assert set(phases) == {"activated", "rejected", "passed"} and len(FILE["decisions"]) == 24


def _family(name: str, engine, rules: tuple, done: tuple, network: bool = False) -> Counter:
    """One family of operations: the module gives what the vector gives, and
    what the reference gives, and changes nothing of what it reads."""
    seen: Counter = Counter()
    for record in FILE[name]:
        before, operations = record["before"], record["operations"]
        given = _same((before, operations))
        answer = engine(NETWORK, before, operations) if network else engine(before, operations)
        theirs = getattr(sch, engine.__name__)(*((NETWORK,) if network else ()), before, operations)
        assert answer == record["then"] == theirs, record["why"]
        assert (before, operations) == given, record["why"]
        seen.update(answer["did"])
    assert set(seen) == set(done) | set(rules), name
    return seen


def test_what_a_guardian_does_is_what_the_vectors_say():
    seen = _family("payments", transition.guard, transition.GUARDIAN_RULES, ("paid", "recorded", "cancelled"))
    assert len(FILE["payments"]) == 32 and min(seen.values()) >= 2


def test_what_a_delegation_does_is_what_the_vectors_say():
    seen = _family("delegations", transition.delegate, transition.DELEGATING_RULES, ("delegated", "ending"))
    assert (seen["delegated"], seen["ending"], len(FILE["delegations"])) == (8, 8, 27)


def test_what_matures_in_a_block_is_what_the_vectors_say():
    for record in FILE["matures"]:
        given = _same(record["before"])
        assert transition.mature(record["before"]) == record["then"] == sch.mature(record["before"]), record["why"]
        assert record["before"] == given, record["why"]
    assert len(FILE["matures"]) == 33 and transition.MATURING_TABLES == sch.MATURING_TABLES


def test_a_delegation_that_breaks_several_rules_is_named_for_the_first(read):
    """Section 9.16, what a delegation does: an operation that breaks
    several rules fails for the first one of the list. The vectors break
    the rules one at a time. Here each operation breaks two rules or more
    of the five of a `delegate_stake`, every pair of them is broken
    together, and the module names the rule the reference names: the
    first of the list among those the operation breaks."""
    quick = read["objects"]["state_quick"]
    a, b, c = (validator["address"] for validator in quick["validators"])
    account, other = (address for address in quick["balances"] if address not in (a, b, c, quick["treasury_address"])
                      and quick["balances"][address] >= 50_000_000)
    stranger = read["vectors"].expand({"$address": 77})
    assert stranger not in quick["balances"] and stranger not in (a, b, c)

    def delegation(sender: str, validator: str, amount: int) -> dict:
        return {"sender": sender, "kind": "delegate_stake", "amount": amount, "params": {"validator": validator}}

    # An account delegates to the second validator, and so does the first validator: each has a delegation, and the
    # end of the one of the account is asked.
    periods = {name: quick["constants"][name] for name in ("weight_period_blocks", "backup_key_delay_blocks",
                                                           "delegation_unbonding_blocks")}
    start = {"level": 1, **periods, **{name: quick[name] for name in transition.DELEGATING_TABLES}}
    first = transition.delegate(start, [delegation(account, b, 1_000), delegation(a, b, 1_000),
                                        {"sender": account, "kind": "undelegate_stake"}])
    assert first["did"] == ["delegated", "delegated", "ending"]
    before = {"level": 2, **periods, **{name: first[name] for name in transition.DELEGATING_TABLES}}
    listed = [validator["address"] for validator in before["validators"]]
    five = transition.DELEGATING_RULES[:5]
    assert five == ("no_such_validator", "own_validator", "other_validator", "delegation_ending", "stake_not_held")

    def broken(sender: str, validator: str, amount: int) -> tuple:
        """The rules a delegation breaks, each one read alone on the tables, in the order of the list."""
        mine = before["delegations"].get(sender)
        alone = (validator not in listed, validator == sender, mine is not None and mine["validator"] != validator,
                 mine is not None and "ends_at" in mine, before["balances"].get(sender, 0) < amount)
        return tuple(rule for rule, breaks in zip(five, alone) if breaks)

    more = lambda address: before["balances"].get(address, 0) + 1                         # noqa: E731
    cases = [(other, other, 1), (other, other, more(other)), (other, stranger, more(other)),
             (account, account, 1), (account, account, more(account)), (account, stranger, 1),
             (account, stranger, more(account)), (account, c, more(account)), (account, c, 1),
             (account, b, more(account)), (c, c, more(c)), (a, a, 1), (a, a, more(a)), (a, c, more(a))]
    together, named = set(), Counter()
    for sender, validator, amount in cases:
        rules = broken(sender, validator, amount)
        assert len(rules) >= 2, (sender, validator, amount)
        operation = delegation(sender, validator, amount)
        answer = transition.delegate(before, [operation])
        assert answer == sch.delegate(before, [operation]), rules
        assert answer["did"] == [rules[0]], (rules, answer["did"])
        assert all(answer[name] == before[name] for name in transition.DELEGATING_TABLES)   # and nothing has moved
        together |= {(one, two) for one in rules for two in rules if five.index(one) < five.index(two)}
        named[rules[0]] += 1
    assert together == {(one, two) for one in five for two in five if five.index(one) < five.index(two)}
    assert len(together) == 10 and named == {"no_such_validator": 7, "own_validator": 3, "other_validator": 3,
                                             "delegation_ending": 1}
    assert broken(account, account, more(account)) == five


def test_proposals_and_votes_are_what_the_vectors_say():
    seen = _family("proposals", transition.govern, transition.PROPOSING_RULES, ("submitted", "voted"), network=True)
    assert len(FILE["proposals"]) == 28 and seen["submitted"] >= 5 and seen["voted"] >= 5


def test_what_an_attestation_does_is_what_the_vectors_say():
    seen = _family("attestations", transition.attest, transition.ATTESTING_RULES, ("attested", "revoked"),
                   network=True)
    assert len(FILE["attestations"]) == 11 and seen["attested"] >= 3 and seen["revoked"] >= 2


def test_an_attestation_whose_identifier_the_state_holds_is_refused_loudly_as_the_reference_refuses_it():
    """The identifier of an attestation holds the nonce of its transaction
    (section 9.5): an `attest` whose identifier the state holds already
    would be a second transaction of its sender under one nonce, which no
    block holds. The module raises, as the reference does, and the same
    operation on the state without it is the one the vector says."""
    record = FILE["attestations"][0]
    before, operations = record["before"], record["operations"]
    identifier = schemas.attestation_id(NETWORK, operations[0]).hex()
    held = {**before, "attestations": {**before["attestations"], identifier: dict(before["attestations"]["a1"])}}
    for engine in (transition.attest, sch.attest):
        with pytest.raises(ValueError, match="two attestations of one sender under one nonce"):
            engine(NETWORK, held, operations)
    assert transition.attest(NETWORK, before, operations) == record["then"]


def test_the_arithmetic_of_a_block_is_what_the_vectors_say():
    for record in FILE["rewards"]:
        given = _same(record["before"])
        answer = transition.reward(record["before"], record["proposer"])
        assert answer == record["then"] == sch.reward(record["before"], record["proposer"]), record["why"]
        assert record["before"] == given
        # Every mukrn that is minted reaches an address, and the supply never passes its bound.
        assert sum(answer["credits"].values()) == answer["reward"] == answer["total_supply"] - given["total_supply"]
        assert answer["total_supply"] <= INT_MAX and 0 not in answer["credits"].values()
    for record in FILE["tallies"]:
        answer = transition.tally(record["consensus_set"], record["ballots"], record["track"])
        assert answer == record["then"] == sch.tally(record["consensus_set"], record["ballots"], record["track"])
        assert all(type(answer[name]) is int for name in ("yes", "no", "total"))
        assert type(answer["quorum"]) is type(answer["passes"]) is bool
    assert (len(FILE["rewards"]), len(FILE["tallies"])) == (26, 21)
    seen: Counter = Counter()
    for record in FILE["slashes"]:
        given = _same((record["before"], record["operations"]))
        answer = transition.slash(record["before"], record["operations"])
        assert answer == record["then"] == sch.slash(*given), record["why"]
        assert (record["before"], record["operations"]) == given, record["why"]
        seen.update(answer["did"])
    assert set(seen) == {"slashed", "reported", transition.DEPARTURE_RULE} | set(transition.SLASH_RULES)
    assert len(FILE["slashes"]) == 79
    # No number is cut to 64 bits on the way: the vectors hold supplies near the end of the range.
    assert max(record["before"]["total_supply"] for record in FILE["rewards"]) == INT_MAX
    assert any(record["before"]["total_supply"] * 10**6 > 2**64 for record in FILE["rewards"])


def test_votes_nobody_signed_make_a_report_fail_after_the_five_rules_of_its_kind_and_before_the_last_three():
    """Section 9.17: the rule of a report whose votes are not signed with
    the key of their level has no vector, since a schema verifies no
    signature. The module names it `votes_not_signed`, and looks at it
    once the five rules of a `slash_consensus_equivocation` hold, before
    the level of the slash, the places the validator has left and what
    there is to take are looked at. Here every report of the vectors is
    asked again, with votes that nobody signed."""
    five = transition.SLASH_RULES[1:6]
    assert five == ("not_an_offence", "not_a_validator", "not_yet", "too_old", "slashed_already")
    assert transition.SLASH_RULES[-3:] == ("due_out_of_range", "pending_full", "nothing_to_take")
    assert transition.EVIDENCE_RULE == "votes_not_signed"
    seen: Counter = Counter()
    for record in FILE["slashes"]:
        before = record["before"]
        tables = _same({name: before[name] for name in (*transition.SLASHED_TABLES, "emergency", "regimes")
                        if name in before})
        for operation, did in zip(record["operations"], record["then"]["did"]):
            given = lambda found, operation=operation: (                                      # noqa: E731
                found, found["protocol"], before["level"], before, transition._Backers(found), operation)
            if operation["kind"] == "slash_consensus_equivocation":
                first, second = operation["params"]["msg_a"], operation["params"]["msg_b"]
                for signed_first in (False, True):
                    asked: list = []

                    def signed(vote, asked=asked, signed_first=signed_first) -> bool:
                        asked.append(vote)
                        return signed_first and len(asked) == 1

                    found = _same(tables)
                    answer = transition._report(*given(found), signed)
                    if did in five:
                        assert answer == did and asked == [], record["why"]     # an earlier rule: nothing is verified
                    else:
                        # The report would be recorded, or would find no level, no place or nothing to take: its votes
                        # are verified first, in their order, and it fails for them. Nothing has moved.
                        assert did in ("reported", *transition.SLASH_RULES[-3:]), did
                        assert answer == "votes_not_signed" and found == tables, record["why"]
                        assert asked == ([first, second] if signed_first else [first]), record["why"]
                seen[did] += 1
            # With votes that are signed, or with none to verify, the report does what its vector says.
            for signed_or_not in (lambda vote: True, None):
                found = _same(tables)
                outcome = transition._report(*given(found), signed_or_not)
                assert (outcome if isinstance(outcome, str) else outcome[0]) == did, record["why"]
            tables = found
    assert set(seen) == {"reported", *transition.SLASH_RULES[-3:], *five} and min(seen.values()) >= 1, seen


# ---------------------------------------------------------------------------
# Contracts: everything around the language, and the interpreter of the node
# ---------------------------------------------------------------------------

def test_what_a_contract_does_is_what_the_vectors_say_and_the_interpreter_of_the_node_says_the_same(read):
    """The vectors answer for the language by a table (`language`). The
    module is given that table, as the reference is, and then asks the
    interpreter of the node by itself: the two side by side, question by
    question, to the last member."""
    vectors, seen, asked = read["vectors"], Counter(), Counter()
    for record in FILE["contracts"]:
        before, sent, then = record["before"], vectors.expand(record["transactions"]), record["then"]
        given = _same((before, sent))
        # What the file says of the language, read by the module.
        told = sch.Said(record["language"])
        assert transition.contract(NETWORK, before, sent, told) == then, record["why"]
        # What the interpreter of the node says, asked by the module.
        spoken = transition.Interpreter()
        assert transition.contract(NETWORK, before, sent, spoken) == then, record["why"]
        assert spoken.language == record["language"], record["why"]
        # And by default the module asks that interpreter.
        assert transition.contract(NETWORK, before, sent) == then == sch.contract(NETWORK, before, sent,
                                                                                    sch.Said(record["language"]))
        assert (before, sent) == given, record["why"]
        seen.update(then["did"])
        for said in spoken.language.values():
            asked.update(said.keys())
    assert set(seen) == {"originated", "called"} | set(transition.CONTRACT_RULES) and len(FILE["contracts"]) == 31
    assert (seen["originated"], seen["called"]) == (8, 8)
    assert set(asked) == {"declares", "receives", "holds", "takes", "leaves"}
    # A table that says more than is asked, or something else than what the module built, is told so: the
    # module asks what the reference asks, and nothing more.
    record = next(record for record in FILE["contracts"] if record["then"]["did"] == ["originated"])
    sent = vectors.expand(record["transactions"])
    said = record["language"]["0"]
    with pytest.raises(ValueError, match="more is said of the language than is asked"):
        transition.contract(NETWORK, record["before"], sent, sch.Said({"0": {**said, "leaves": {}}}))
    with pytest.raises(ValueError, match="not what its execution is said to receive"):
        wrong = {**said, "receives": {**said["receives"], "balance": said["receives"]["balance"] + 1}}
        transition.contract(NETWORK, record["before"], sent, sch.Said({"0": wrong}))
    # The interpreter answers by a refusal of the language, which fails the operation.
    silent = transition.Interpreter()
    assert silent.says(0, {"asks": "declares", "code": "contract"}) is None
    assert silent.says(1, {"asks": "takes", "code": "contract", "entry": "f"}) is None
    receives = {"sender": "kn1", "amount": 0, "self": "kn1", "balance": 0, "storage": {}}
    assert silent.says(2, {"asks": "holds", "code": "contract", "receives": receives}) is False
    leaves = {"asks": "leaves", "code": "contract", "entry": "f", "params": {}, "receives": receives}
    assert silent.says(3, leaves) is None
    assert silent.language == {"0": {}, "1": {}, "2": {"receives": receives, "holds": False},
                               "3": {"receives": receives}}
    silent.done()


# What an origination, and a call to a contract that exists, do when one of the four functions the module asks
# of the interpreter refuses. Then the positions that fail in two blocks of the file: `after_quick_1`, with an
# origination at 3 and a call to the contract it creates at 4, and `after_quick_6`, with a call at 1.
BROKEN = {"type_check": ("code_refused", "called", [3, 4], []),
          "parse": ("code_refused", "wrong_parameters", [3, 4], [1]),
          "interpret_origination": ("invariant_refused", "called", [3, 4], []),
          "interpret_call": ("originated", "execution_refused", [4], [1])}
# What the interpreter could raise that is no refusal of the language.
RAISED = (RuntimeError, ValueError, TypeError, KeyError, IndexError, AttributeError, ZeroDivisionError, OverflowError,
          RecursionError, MemoryError, AssertionError, NotImplementedError, UnicodeError, OSError, StopIteration)


def _raising(error: type[BaseException]):
    def raises(*given, **named):
        raise error("raised by the interpreter")
    return raises


def _broken(patch, name: str, error: type[BaseException]) -> None:
    """One of the four functions the module asks of the interpreter, made to raise."""
    patch.setattr(transition if name == "type_check" else transition.skald, name, _raising(error))


def _contracts(vectors) -> tuple:
    """The vectors of contracts that create one, that call one, and that do both; and the two blocks of BROKEN."""
    creates, calls, both = (next(record for record in FILE["contracts"] if record["then"]["did"] == did)
                            for did in (["originated"], ["called"], ["originated", "called", "called"]))
    blocks = [next(record for record in FILE["transitions"] if record.get("name") == name)
              for name in ("after_quick_1", "after_quick_6")]
    assert [[tx["kind"] for tx in record["block"]["transactions"]][-2:] for record in blocks] == \
        [["originate", "call"], ["release_payment", "call"]]
    assert [record["then"]["failed"] for record in blocks] == [[], []]
    return creates, calls, both, blocks


def test_a_refusal_of_the_language_fails_the_operation_and_its_block_stays_valid(read, monkeypatch):
    """An origination or a call whose interpretation the language refuses,
    whichever of the four functions refuses it, fails. It stays in its
    block and has paid, and the block stays valid."""
    vectors, objects = read["vectors"], read["objects"]
    creates, calls, both, blocks = _contracts(vectors)

    def did(record: dict) -> list:
        """What the contracts of a vector do, by the module and by the reference: nothing moves when all fail."""
        before, sent = record["before"], vectors.expand(record["transactions"])
        answer = transition.contract(NETWORK, before, sent)
        assert answer == sch.contract(NETWORK, before, sent, transition.Interpreter())
        if not set(answer["did"]) & {"originated", "called"}:
            assert answer == {"did": answer["did"], "balances": before["balances"], "contracts": before["contracts"]}
        return answer["did"]

    assert (did(creates), did(calls), did(both)) == (["originated"], ["called"], ["originated", "called", "called"])
    for name, (origination, call, *failing) in BROKEN.items():
        assert {origination, call} - {"originated", "called"} <= set(transition.CONTRACT_RULES)
        with monkeypatch.context() as patch:
            _broken(patch, name, transition.skald.SkaldError)
            assert (did(creates), did(calls)) == ([origination], [call]), name
            # A call to a contract whose origination failed finds no contract.
            assert did(both) == ([origination] + ["not_a_contract"] * 2 if origination != "originated"
                                 else ["originated"] + [call] * 2), name
            # The interpreter says nothing where it refused, and keeps no answer.
            silent = transition.Interpreter()
            transition.contract(NETWORK, creates["before"], vectors.expand(creates["transactions"]), silent)
            assert ("declares" in silent.language["0"]) == (origination != "code_refused")
            assert silent.language["0"].get("holds", False) == (origination == "originated")
            # In a whole block: the operation fails, its sender has paid and taken its nonce, the block is
            # valid, and it leads the module and the reference to the same state.
            for record, failed in zip(blocks, failing):
                before, block = objects[record["from"]], vectors.expand(record["block"])
                steps = transition.transition_verified_by(sv.FILLERS, NETWORK, before, block)
                assert steps["valid"] and steps["failed"] == failed, (name, record["name"])
                after = steps["state"]
                block["header"]["state_root"] = state.state_root(NETWORK, after).hex()
                answer = transition.apply_verified_by(sv.FILLERS, NETWORK, before, block)
                assert answer == {"valid": True, "state": after, "failed": failed}
                assert answer == sch.apply(NETWORK, before, block, transition.Interpreter())
                state.check("state", after, NETWORK)
                sent = Counter(tx["sender"] for tx in block["transactions"])
                assert all(after["nonces"][sender] == before["nonces"].get(sender, 0) + count
                           for sender, count in sent.items())
                then = record["then"]
                intact = vectors.edited(before, then["remove"], then["set"])
                assert (after == intact) == (failed == []), (name, record["name"])
                if failed == [3, 4] or failed == [1]:
                    assert after["contracts"] == before["contracts"]
    # And once nothing is broken any more, the contracts of the file do what the file says.
    assert (did(creates), did(calls), did(both)) == (["originated"], ["called"], ["originated", "called", "called"])


def test_what_the_interpreter_raises_that_is_no_refusal_fails_no_operation_and_judges_no_block(read, monkeypatch):
    """Anything else that the interpreter raises is no answer of the
    language: a lack of memory, a recursion deeper than the stack of the
    process, a defect. It fails no operation and it judges no block: it
    goes up through `contract`, `transition` and `apply`, to whoever
    applies the block. No code that a transaction can hold is known to make
    the interpreter of the node raise anything but its refusal: here it is
    made to."""
    vectors, objects = read["vectors"], read["objects"]
    creates, calls, both, blocks = _contracts(vectors)
    for name, (origination, call, *failing) in BROKEN.items():
        for error in RAISED:
            assert issubclass(error, Exception) and not issubclass(error, transition.skald.SkaldError)
            with monkeypatch.context() as patch:
                _broken(patch, name, error)
                for record, asked in ((creates, origination != "originated"), (calls, call != "called"),
                                      (both, True)):
                    sent = vectors.expand(record["transactions"])
                    if asked:
                        with pytest.raises(error, match="raised by the interpreter"):
                            transition.contract(NETWORK, record["before"], sent)
                    else:
                        assert transition.contract(NETWORK, record["before"], sent)["did"] == record["then"]["did"]
                for record, failed in zip(blocks, failing):
                    before, block = objects[record["from"]], vectors.expand(record["block"])
                    if not failed:
                        assert transition.transition_verified_by(sv.FILLERS, NETWORK, before, block)["valid"]
                        continue
                    for judged in (transition.transition_verified_by, transition.apply_verified_by):
                        with pytest.raises(error, match="raised by the interpreter"):
                            judged(sv.FILLERS, NETWORK, before, block)
    # What stops a program is no answer of the interpreter either.
    with monkeypatch.context() as patch:
        patch.setattr(transition.skald, "parse", _raising(KeyboardInterrupt))
        with pytest.raises(KeyboardInterrupt):
            transition.contract(NETWORK, calls["before"], vectors.expand(calls["transactions"]))


# ---------------------------------------------------------------------------
# Whole blocks
# ---------------------------------------------------------------------------

def test_a_whole_block_leads_to_the_state_and_to_the_root_the_vectors_give(read):
    vectors, objects = read["vectors"], read["objects"]
    invalid, kinds, spoken_of = Counter(), set(), 0
    for record in FILE["transitions"]:
        before, block = objects[record["from"]], vectors.expand(record["block"])
        given = _same((before, block))
        language = record.get("language", {})
        answer = transition.apply_verified_by(sv.FILLERS, NETWORK, before, block, sch.Said(language))
        assert answer == sch.apply(NETWORK, before, block, sch.Said(language)), record["why"]
        assert (before, block) == given, record["why"]
        if "rule" in record:
            assert answer == {"valid": False, **{name: record[name] for name in ("rule", "at") if name in record}}
            assert record["rule"] in transition.WHOLE_BLOCK_RULES + transition.BLOCK_RULES + transition.KEY_RULES
            invalid[record["rule"]] += 1
            continue
        then = record["then"]
        after = vectors.edited(before, then["remove"], then["set"])
        assert answer == {"valid": True, "state": after, "failed": then["failed"]}, record["why"]
        # The state the block leads to is a state of its schema, it keeps every rule of section 9.12, and its
        # root, by the function it names, is the one of the header.
        state.check("state", answer["state"], NETWORK)
        assert state.state_root(NETWORK, answer["state"]).hex() == then["state_root"] == block["header"]["state_root"]
        assert len(keys.canonical_json(answer["state"])) == then["bytes"]
        # Without the root of the header the nine steps give the same state, whatever the header commits to.
        blind = {"header": {**block["header"], "state_root": "00" * 48}, "transactions": block["transactions"]}
        assert transition.transition_verified_by(sv.FILLERS, NETWORK, before, blind, sch.Said(language)) == answer
        assert transition.apply_verified_by(sv.FILLERS, NETWORK, before, blind, sch.Said(language)) == \
            {"valid": False, "rule": "wrong_state_root"}
        # The interpreter of the node, asked by the module, says of the contracts of the block what its vector says.
        spoken = transition.Interpreter()
        assert transition.apply_verified_by(sv.FILLERS, NETWORK, before, block, spoken) == answer, record["why"]
        assert spoken.language == language, record["why"]
        spoken_of += bool(language)
        kinds |= {tx["kind"] for tx in block["transactions"]}
    assert len(FILE["transitions"]) == 77 and kinds == set(schemas.KINDS) and spoken_of == 7
    assert invalid == {"fee_under_floor": 12, "wrong_level": 2, "wrong_state_root": 2, "wrong_nonce": 1,
                       "block_too_large": 3,
                       "too_many_executions": 2, "contracts_grow_too_much": 1, "key_missing": 1,
                       "key_carried_again": 1, "key_of_another": 1,
                       "not_a_key": 1, "key_known": 2}


def test_the_signatures_of_a_block_are_verified_unless_a_caller_gives_another_verifier(read):
    """The vectors verify no signature: theirs are fillers. With the
    signatures looked at, as `apply` always looks at them, no block of the
    vectors that holds a transaction is valid, and the rule that says so
    is the eighth of what a block charges, once the seven before it are
    kept."""
    vectors, objects = read["vectors"], read["objects"]
    answers: Counter = Counter()
    for record in FILE["transitions"]:
        before, block = objects[record["from"]], vectors.expand(record["block"])
        language = sch.Said(record.get("language", {}))
        answer = transition.apply(NETWORK, before, block, language)
        if not block["transactions"] or record.get("rule") in ("wrong_level", "block_too_large", "too_many_executions"):
            assert answer == transition.apply_verified_by(sv.FILLERS, NETWORK, before, block,
                                                          sch.Said(record.get("language", {}))), record["why"]
            answers["no signature to look at"] += 1
        elif record.get("at") == 0:
            # A first transaction that breaks a rule of a block or of a key: that rule comes before its signature.
            assert answer == {"valid": False, "rule": record["rule"], "at": 0}, record["why"]
            answers["an earlier rule"] += 1
        else:
            assert answer == {"valid": False, "rule": "wrong_signature", "at": 0}, record["why"]
            answers["wrong_signature"] += 1
    assert answers == {"no signature to look at": 22, "an earlier rule": 12, "wrong_signature": 43}


# The order in which the rules that make a block invalid are looked at, for one transaction.
ORDER = ("fee_under_floor", "sent_by_treasury", "wrong_chain", "wrong_nonce", "unpaid_fee",
         "key_missing", "key_carried_again", "key_of_another", "not_a_key", "key_known")


def test_a_transaction_that_breaks_several_rules_is_named_for_the_first(read):
    """A block is invalid by any rule one of its transactions breaks, and
    the module names one of them. Among the rules of what a block charges
    the document sets no order, and the Go program looks at them in
    another one: the module names the first in the order of the
    reference, the floor, the treasury, the chain, the nonce and the fee,
    so that the two name the same rule. The five rules of the keys come
    next, in the order the document gives them; then the signature. Every
    combination that a transaction can break is built here, on states of
    the schema."""
    expand, objects = read["vectors"].expand, read["objects"]
    base = _same(objects["state_full"])
    base["parameters"]["fee_floor_enabled"] = True
    treasury, validator, proposer = (base["treasury_address"], base["validators"][0]["address"],
                                     base["validators"][1]["address"])
    keyless, another, unusable = expand({"$account": 140}), expand({"$account": 141}), expand({"$account": -301})
    holder = expand({"$account": 135})
    assert keyless not in base["keys"] and another not in base["keys"] and validator in base["keys"]

    def pair(n: int) -> dict:
        return {"public_key": expand({"$key": n}), "backup_key": expand({"$backup": n})}

    def recorded(n: int) -> dict:
        """The registry when another address has had the key `n`."""
        return {holder: base["keys"][holder] + [{"from": 900, "public_key": expand({"$key": n}),
                                                 "backup_key": expand({"$backup": 900})}]}

    # Who sends, the keys it carries, what the registry holds beside, and the rules of the keys that breaks.
    cases = {
        "an account that carries its keys": (keyless, pair(140), {}, ()),
        "an account that carries none": (keyless, None, {}, ("key_missing",)),
        "a validator that carries its keys again": (validator, pair(100), {}, ("key_carried_again",)),
        "a validator that carries the keys of another": (validator, pair(141), {},
                                                         ("key_carried_again", "key_of_another")),
        "the keys of another account": (keyless, pair(141), {}, ("key_of_another",)),
        "the keys of a validator": (keyless, pair(100), {}, ("key_of_another", "key_known")),
        "keys of another that are no key": (keyless, pair(-301), {}, ("key_of_another", "not_a_key")),
        "keys of another that are no key, and recorded": (keyless, pair(-301), recorded(-301),
                                                           ("key_of_another", "not_a_key", "key_known")),
        "its own keys, which are no key": (unusable, pair(-301), {}, ("not_a_key",)),
        "its own keys, no key and recorded": (unusable, pair(-301), recorded(-301), ("not_a_key", "key_known")),
        "its own keys, which another address has had": (keyless, pair(140), recorded(140), ("key_known",)),
        "the treasury, which has no key": (treasury, None, {}, ("sent_by_treasury", "key_missing")),
        "the treasury, with the keys of another": (treasury, pair(141), {}, ("sent_by_treasury", "key_of_another")),
        "the treasury, with the keys of a validator": (treasury, pair(100), {},
                                                       ("sent_by_treasury", "key_of_another", "key_known")),
        "the treasury, with keys that are no key": (treasury, pair(-301), {},
                                                    ("sent_by_treasury", "key_of_another", "not_a_key")),
    }
    flags = ("fee_under_floor", "wrong_chain", "wrong_nonce", "unpaid_fee")
    named, together, built = Counter(), set(), 0
    for why, (sender, carried, registry, keys_broken) in cases.items():
        for turn in range(2 ** len(flags)):
            broken = set(keys_broken) | {flag for bit, flag in enumerate(flags) if turn >> bit & 1}
            value = _same(base)
            value["keys"].update(_same(registry))
            tx = {"kind": "transfer", "sender": sender, "fee": 0, "gas_limit": 10_000, "recipient": another,
                  "amount": 1, "nonce": value["nonces"].get(sender, 0) + ("wrong_nonce" in broken),
                  "chain_id": "kern-testnet" if "wrong_chain" in broken else value["chain_id"],
                  **(carried or {}), "signature": expand({"$sig": 7})}
            for _ in range(4):                          # the size of a transaction counts the digits of its fee
                floor = value["parameters"]["fee_floor_base"] + \
                    value["parameters"]["fee_floor_per_byte"] * schemas.transaction_size(tx)
                tx["fee"] = floor - ("fee_under_floor" in broken)
            holds = tx["fee"] - 1 if "unpaid_fee" in broken else tx["fee"] + 5
            value["total_supply"] += holds - value["balances"].get(sender, 0)
            value["balances"][sender] = holds
            state.check("state", value, NETWORK)
            block = _block(value, proposer, [tx], sv.FILLERS)
            answer = transition.apply_verified_by(sv.FILLERS, NETWORK, value, block)
            assert answer == sch.apply(NETWORK, value, block), (why, sorted(broken))
            built += 1
            if not broken:
                # Nothing but its signature, which is a filler: the eighth rule is the last one looked at.
                assert answer["valid"] and answer["failed"] == [], why
                assert transition.apply(NETWORK, value, block) == {"valid": False, "rule": "wrong_signature", "at": 0}
                continue
            first = next(rule for rule in ORDER if rule in broken)
            assert answer == {"valid": False, "rule": first, "at": 0} == transition.apply(NETWORK, value, block), \
                (why, sorted(broken))
            named[first] += 1
            together |= {(first, rule) for rule in broken if rule != first}
    assert built == 15 * 16 and set(named) == set(ORDER) and sum(named.values()) == built - 1
    assert set(ORDER) == set(transition.BLOCK_RULES + transition.KEY_RULES) - {"block_too_large"}
    assert ORDER[5:] == transition.KEY_RULES
    # Every rule was named before every rule that follows it and that one transaction can break with it. A
    # transaction that carries no key breaks no other rule of the keys; one whose sender has a key is looked
    # at no further; and the treasury never has a key (section 9.12).
    apart = {("key_missing", "key_carried_again"), ("key_missing", "key_of_another"), ("key_missing", "not_a_key"),
             ("key_missing", "key_known"), ("key_carried_again", "not_a_key"), ("key_carried_again", "key_known"),
             ("sent_by_treasury", "key_carried_again")}
    pairs = {(rule, later) for position, rule in enumerate(ORDER) for later in ORDER[position + 1:]}
    assert together == pairs - apart, sorted(pairs - apart - together) + sorted(together - pairs)


# ---------------------------------------------------------------------------
# The moment of a block
# ---------------------------------------------------------------------------

def test_the_moment_of_a_block_is_judged_as_the_vectors_say(read):
    vectors, objects = read["vectors"], read["objects"]
    seen: Counter = Counter()
    for record in FILE["cadences"]:
        header = vectors.expand(record["header"])
        if "genesis" in record:
            genesis = objects[record["genesis"]]
            parent, constants = state.first_header(genesis), genesis["state"]["constants"]
            assert header["parent_hash"] == state.first_block_hash(genesis).hex() and header["level"] == 1
        else:
            parent, constants = vectors.expand(record["parent"]), record["constants"]
            assert header["parent_hash"] == schemas.block_hash(NETWORK, parent).hex()
        given = _same((constants, parent, header))
        answer = transition.cadence(constants, parent, header)
        assert answer == record.get("rule") == sch.cadence(constants, parent, header), record["why"]
        assert (constants, parent, header) == given
        seen[answer] += 1
    assert seen == {None: 10, "too_soon": 11} and transition.CADENCE_RULES == ("too_soon",)
    for record in FILE["clocks"]:
        header = vectors.expand(record["header"])
        answer = transition.ahead(header, record["clock"])
        assert answer is record["ahead"] is sch.ahead(header, record["clock"]), record["why"]
        # What a validator does with the block of a first proposal: the constant of the record, read alone.
        given = _same((record["constants"], header))
        late = transition.behind(record["constants"], header, record["clock"])
        assert late is record["behind"] is sch.behind(record["constants"], header, record["clock"]), record["why"]
        assert (record["constants"], header) == given
    assert Counter(record["ahead"] for record in FILE["clocks"]) == {False: 14, True: 4}
    assert Counter(record["behind"] for record in FILE["clocks"]) == {False: 13, True: 5}
    # A clock that has parts of a second: a node reads it in whole seconds, rounded down, and that changes
    # nothing to what it does with a block, whose `timestamp` is a whole number of seconds.
    header = vectors.expand(FILE["clocks"][0]["header"])
    dated = header["timestamp"]
    for clock in (dated - 11.0, dated - 10.999, dated - 10.001, dated - 10.0, dated - 9.5, dated + 0.25):
        assert transition.ahead(header, int(clock)) is (dated - clock > 10), clock


def test_the_two_rules_of_the_moment_bound_a_clock_from_the_date_a_block_carries(read):
    """Section 9.7, the two rules together. A node that keeps both does
    not apply the block of level `n` + `k` before its clock says the
    `timestamp` of the block of level `n` plus `k` times
    `min_block_seconds`, less 10 seconds: the bound is counted from the
    date the block of level `n` carries. A clock that is late applies a
    block once it says that date less 10 seconds. And `apply` reads the
    moment of no block: the first rule is asked of `cadence`."""
    rng = random.Random(97)
    for engine in (transition, sch):
        assert engine.CLOCK_SECONDS == 10
        for _ in range(300):
            least, dated = rng.choice([1, 1, 2, 5, 60, 3_600]), rng.randrange(2 * 10**9)
            constants, parent = {"min_block_seconds": least}, {"timestamp": dated}
            for k in range(1, rng.randrange(2, 30)):
                # A block that the first rule lets follow its parent: dated at the earliest, or later.
                later = rng.choice([0, 0, 0, 1, 7, 86_400])
                header = {"timestamp": parent["timestamp"] + least + later}
                assert engine.cadence(constants, parent, header) is None
                assert engine.cadence(constants, parent, {"timestamp": parent["timestamp"] + least - 1}) == "too_soon"
                # The first second at which a clock lets a node apply it is its date less 10 seconds, and that
                # second is never before the date of the first block plus `k` times the constant, less 10.
                first = header["timestamp"] - 10
                assert engine.ahead(header, first - 1) is True and engine.ahead(header, first) is False
                assert first >= dated + k * least - 10 and (first == dated + k * least - 10) is \
                    (header["timestamp"] == dated + k * least)
                parent = header
        # With the value the note gives the wait of a new backup key and a constant of 1: 14 days after the date
        # the first block carries, less 10 seconds.
        wait, dated = 1_209_600, 1_794_000_000
        assert wait * 1 == 14 * 86_400
        last = {"timestamp": dated + wait}                             # the block of level `n` + `k`, at the earliest
        assert engine.ahead(last, dated + 14 * 86_400 - 11) is True
        assert engine.ahead(last, dated + 14 * 86_400 - 10) is False
        # A clock that is late by more than 10 seconds, and that nobody sets right: it applies a block dated at
        # the true second once it says the date of the block less 10 seconds, its lateness less 10 seconds later.
        for late in (11, 60, 3_600):
            block = {"timestamp": dated}
            assert engine.ahead(block, dated) is False                      # a clock that is on time applies it at once
            assert engine.ahead(block, dated - late) is True
            true = next(second for second in range(dated, dated + late + 1) if not engine.ahead(block, second - late))
            assert true - dated == late - 10 and true - late == block["timestamp"] - 10
    # `apply` reads the moment of no block: a block leads to the same state whatever its header says of it, and
    # `cadence` is what says that a block is dated too soon after its parent.
    vectors, objects = read["vectors"], read["objects"]
    record = next(record for record in FILE["transitions"] if record.get("name") == "after_quick_1")
    before, block = objects[record["from"]], vectors.expand(record["block"])
    answer = transition.apply_verified_by(sv.FILLERS, NETWORK, before, block)
    assert answer["valid"] and "timestamp" not in keys.canonical_json(answer["state"]).decode()
    for moment in (0, block["header"]["timestamp"] - 1, block["header"]["timestamp"] + 86_400, INT_MAX):
        moved = {"header": {**block["header"], "timestamp": moment}, "transactions": block["transactions"]}
        assert transition.apply_verified_by(sv.FILLERS, NETWORK, before, moved) == answer
        assert sch.apply(NETWORK, before, moved, transition.Interpreter()) == answer
    parent = {"timestamp": block["header"]["timestamp"]}
    assert transition.cadence(before["constants"], parent, {**block["header"], "timestamp": 0}) == "too_soon"
    said = " ".join((transition.__doc__ or "").split())
    assert "Nor does `apply` read the moment of a block" in said
    assert "The rule of validity that ties that moment to the one of its parent is held by `cadence_of`" in said


# ---------------------------------------------------------------------------
# Blocks drawn at random: the module and the reference, on the same blocks
# ---------------------------------------------------------------------------

STARTS = ("state_quick",) * 8 + ("after_quick_3", "after_quick_5", "quick_with_a_floor", "state_small_blocks") * 2 + (
    "state_full", "state_due", "state_release", "state_payments", "state_swap", "after_rotations",
    "state_top", "state_first", "state_full_json", "full_with_a_floor", "state_small_blocks", "state_swap") + (
    "state_shortest",) * 4 + ("after_shortest_3", "after_shortest_4", "state_waiting", "no_place_left",
                              "state_due_slashes")
# The starts whose periods are a few blocks, or one block: the lowest value of every constant (`shortest`).
QUICK = ("state_quick", "after_quick_3", "after_quick_5", "quick_with_a_floor", "state_shortest", "after_shortest_3",
         "after_shortest_4")
KNOWN = tuple(range(100, 163)) + (300, 338, 356, 359, 371, 386, 422)      # the accounts of the states of the file
NEW = tuple(range(500, 512))                                             # accounts no state of the file knows
FRESH = tuple(range(700, 732))                                           # keys no state of the file holds
WIDE = "contract Wide { storage { " + " ".join(f"f{n}: int," for n in range(257)) + " } }"     # one field too many
CODES = (sv.COUNTER, sv.COUNTER, sv.FUNDED, sv.MINE, sv.UNREADABLE, sv.MISTYPED, "contract Empty { }", WIDE)
CUT = keys.MLDSA_PUBLIC_KEY_BYTES
# The kinds a draw chooses among: votes and proposals more often than the others, since a proposal needs several
# transactions, in the few blocks of each of its phases, to reach its end.
DRAWN = tuple(schemas.KINDS) + ("governance_vote",) * 4 + ("governance_propose", "release_payment")
RESERVE = 40_000                        # what a sender keeps for its fees in a state whose fee floor is enabled


# The bounds of the creations and the calls of a block, and of what they add to the contracts, on the states the
# blocks are drawn on: past what a drawn block holds, so that a drawn block breaks none of them.
# The lowest constants of `state_shortest` allow one creation, one call and one byte. The vectors hold the rules, with
# tests/test_block_budget.py and tests/test_contract_growth.py.
UNREACHED = {"creations_per_block": 1_024, "calls_per_block": 1_024, "contract_bytes_per_block": 1_073_741_824}


def _starts(objects: dict) -> dict:
    """The states the blocks are drawn on: those of the file, two of them with the fee floor enabled, and one in
    which a validator has no place left for a slash and keeps none for the levels that are drawn, each with the
    bounds of UNREACHED."""
    states = dict(objects)
    for name, start in (("quick_with_a_floor", "state_quick"), ("full_with_a_floor", "state_full")):
        states[name] = _same(objects[start])
        states[name]["parameters"]["fee_floor_enabled"] = True
    waiting = states["no_place_left"] = _same(objects["state_waiting"])
    first, *others = waiting["pending_slashes"]
    kept = next(place for place, slash in enumerate(others) if slash["validator"] == first["validator"])
    waiting["pending_slashes"] = [*others[:kept], _same(others[kept]), *others[kept:]]
    for name in set(STARTS):
        if any(states[name]["constants"][bound] != value for bound, value in UNREACHED.items()):
            states[name] = _same(states[name])
            states[name]["constants"].update(UNREACHED)
    return states


class Drawing:
    """Blocks drawn at random on a state, with a fixed seed. Three
    transactions in four are drawn on what the state lets one do, so that
    most blocks are valid and every kind of operation succeeds; the others
    take their fields at random, and every draw takes a wrong turn now and
    then: a nonce that is not the next one, a key that is not its own, a
    fee that is not held, a level that is not the next."""

    def __init__(self, seed: int, vectors: sv.Vectors) -> None:
        self.rng, expand = random.Random(seed), vectors.expand
        self.signature, self.second = expand({"$sig": 7}), expand({"$sig": 8})
        self.pairs = {expand({"$account": n}): (expand({"$key": n}), expand({"$backup": n})) for n in KNOWN + NEW}
        self.new = [expand({"$account": n}) for n in NEW]
        self.fresh = [(expand({"$key": n}), expand({"$backup": n})) for n in FRESH]
        self.unusable = (expand({"$account": -301}), expand({"$key": -301}), expand({"$backup": -301}))
        self.strangers = [expand({"$address": n}) for n in (1, 2, 77)]
        self.proposed: list[tuple[str, dict]] = []      # the proposals drawn so far, to submit one of them again
        self.rotating: list[str] = []                   # the senders that rotate in the block that is drawn

    def digest(self) -> str:
        return "%096x" % self.rng.getrandbits(384)

    def one(self, items, otherwise=None, often: float = 0.9):
        """One of the items, most of the time; otherwise something that is not one of them."""
        items = list(items)
        if items and self.rng.random() < often:
            return self.rng.choice(items)
        return self.digest() if otherwise is None else otherwise

    @staticmethod
    def contradict(one: dict, two: dict) -> bool:
        """Whether two attestations are an offence that a report can still punish."""
        return (all(one[name] == two[name] for name in ("issuer", "schema_id", "subject"))
                and keys.canonical_json(one["claim"]) != keys.canonical_json(two["claim"])
                and not one["slashed"] and not two["slashed"] and max(one["bond"], two["bond"]) >= 4
                and one.get("revoked_at", INT_MAX) >= two["issued_at"]
                and two.get("revoked_at", INT_MAX) >= one["issued_at"])

    def opening(self, kind: str, value: dict, left: dict) -> tuple[str, dict] | None:
        """A sender and the fields of a kind with which the operation has
        something to do on the state, or nothing when the state lets no
        transaction of that kind succeed. `left` is what each address still
        holds as the block is drawn."""
        rng, level, constants = self.rng, value["level"] + 1, value["constants"]
        governance, attestations, delegations = value["governance"], value["attestations"], value["delegations"]
        listed = [validator["address"] for validator in value["validators"]]
        reserve = RESERVE if value["parameters"]["fee_floor_enabled"] else 0
        # Each of these addresses has a key in the state, or carries its own in its first transaction.
        able = [address for address in sorted(self.pairs) if left.get(address, 0) >= reserve]
        anyone = sorted(set(value["balances"]) | set(value["keys"])) + self.new
        if not able:
            return None

        def holding(least: int) -> list[str]:
            return [address for address in able if left.get(address, 0) - reserve >= least]

        if kind == "transfer":
            senders = holding(2)
            if not senders:
                return None
            sender = rng.choice(senders)
            spare = left[sender] - reserve
            return sender, {"recipient": rng.choice(anyone), "amount": rng.choice([1, spare // 2, spare // 3 + 1])}
        if kind == "attest":
            senders = holding(10)
            issuers = sorted({attestation["issuer"] for attestation in attestations.values()} & set(senders))
            if not senders:
                return None
            sender = rng.choice(issuers) if issuers and rng.random() < 0.75 else rng.choice(senders)
            amount = rng.choice([amount for amount in (0, 4, 10, 10, 1_000) if amount <= left[sender] - reserve])
            said = {"schema_id": rng.choice(["kyc.basic", "s"]), "subject": rng.choice(["subject-1", "x"]),
                    "claim": rng.choice([{}, {"level": 1}, {"level": 2}])}
            mine = [attestation for _, attestation in sorted(attestations.items())
                    if attestation["issuer"] == sender and not attestation["slashed"]]
            if mine and rng.random() < 0.75:
                # The same thing said twice, and not in the same words: what a report can punish.
                earlier = rng.choice(mine)
                said = {"schema_id": earlier["schema_id"], "subject": earlier["subject"],
                        "claim": rng.choice([claim for claim in ({}, {"level": 1}, {"level": 2}, {"level": 3})
                                             if claim != earlier["claim"]])}
            return sender, {"amount": amount, "params": said}
        if kind == "revoke_attestation":
            mine = [(attestation["issuer"], identifier, "revoked_at" in attestation or attestation["slashed"])
                    for identifier, attestation in sorted(attestations.items()) if attestation["issuer"] in able]
            # Now and then an issuer revokes what is revoked already, or what a report has slashed.
            over = rng.random() < 0.12 and any(done for _, _, done in mine)
            standing = [(issuer, identifier) for issuer, identifier, done in mine if done is over]
            if not standing:
                return None
            sender, identifier = rng.choice(standing)
            return sender, {"params": {"attestation_id": identifier}}
        if kind == "slash_attestation_equivocation":
            names = sorted(attestations)
            pairs = [(one, two) for one in names for two in names
                     if one != two and self.contradict(attestations[one], attestations[two])]
            if not pairs:
                return None
            one, two = rng.choice(pairs)
            return rng.choice(able), {"params": {"attestation_id_1": one, "attestation_id_2": two}}
        if kind == "delegate_stake":
            senders = holding(1)
            if not senders:
                return None
            sender = rng.choice(senders)
            others, spare = [address for address in listed if address != sender], left[sender] - reserve
            if not others:
                return None
            # A delegator adds to its delegation, and now and then names another validator.
            validator = delegations[sender]["validator"] if sender in delegations and rng.random() < 0.85 \
                else rng.choice(others)
            return sender, {"amount": rng.choice([1, min(1_000, spare), max(1, spare // 3)]),
                            "params": {"validator": validator}}
        if kind == "undelegate_stake":
            # The end of a delegation is asked once: now and then its delegator asks again.
            again = rng.random() < 0.1
            senders = [address for address in sorted(delegations)
                       if address in able and ("ends_at" in delegations[address]) is again]
            return (rng.choice(senders), {}) if senders else None
        if kind == "governance_propose":
            tracks = [track for track in ("protocol", "treasury")
                      if any(left.get(address, 0) - reserve >= constants[track + "_bond"]
                             for address in (listed if track == "protocol" else able))]
            if not tracks:
                return None
            if self.proposed and rng.random() < 0.08:
                again = rng.choice(self.proposed[-6:])      # a proposal its submitter has sent before
                return again[0], {"params": copy.deepcopy(again[1])}
            track = rng.choice(tracks)
            bond = constants[track + "_bond"]
            if track == "protocol":
                sender = rng.choice([address for address in listed if left.get(address, 0) - reserve >= bond])
                # Together these payloads name every parameter a vote can change, and the one swap there is. One
                # of them crosses its own rates, and is refused.
                floor = value["parameters"]["fee_floor_enabled"]
                payload = rng.choice([{"params": {"treasury_share_ppm": rng.choice([0, 40_000, 1_000_000])}},
                                      {"params": {"i_min_ppm": 3_000, "i_max_ppm": 50_000}},
                                      {"params": {"i_min_ppm": 61_000}},
                                      {"params": {"i_min_ppm": 70_000, "i_max_ppm": 60_000}},
                                      {"params": {"max_block_bytes": 131_072}},
                                      {"params": {"target_staking_ratio_ppm": 400_000, "target_block_time_ms": 2_000}},
                                      {"params": {"fee_floor_base": 150, "fee_floor_per_byte": 3}},
                                      {"params": {"fee_floor_enabled": not floor, "fee_floor_per_byte": 1}},
                                      {"swap": "state_root_function", "to": "trie"},
                                      {"swap": "state_root_function", "to": "json", "params": {"i_max_ppm": 70_000}}])
            else:
                sender = rng.choice(holding(bond))
                # One payment in ten is for more than the treasury holds.
                amounts = [1, 1_000, 5_000_000] * 3 + [2 * 10**13]
                payload = {"recipients": [{"address": rng.choice(anyone), "amount": rng.choice(amounts)}
                                          for _ in range(rng.choice([1, 1, 2]))]}
            params = {"track": track, "payload": payload, "salt": rng.randrange(40)}
            self.proposed.append((sender, copy.deepcopy(params)))
            return sender, {"params": params}
        if kind == "governance_vote":
            voted = [(track, proposal["proposal_id"]) for track in ("protocol", "treasury")
                     for proposal in governance[track] if proposal["phase"] in transition.OPEN_VOTES[track]]
            voters = [address for address in listed if address in able]
            if not voted or not voters:
                return None
            track, identifier = rng.choice(voted)
            return rng.choice(voters), {"params": {"track": track, "proposal_id": identifier,
                                                   "vote": rng.choice(["yes"] * 5 + ["no", "abstain"])}}
        if kind in ("release_payment", "cancel_payment"):
            waiting = [proposal for proposal in governance["treasury"] if proposal["phase"] == "passed"]
            guardians = [address for address in value["guardians"] if address in able]
            if not waiting or not guardians or guardians[0] != value["guardians"][0]:
                return None
            payment = rng.choice(waiting)
            if kind == "release_payment" and payment.get("released_by") in guardians and rng.random() < 0.3:
                sender = payment["released_by"]             # the guardian that has released it already
            else:
                first = rng.random() < (0.85 if kind == "cancel_payment" else 0.5)
                sender = guardians[0] if first else rng.choice(guardians)
            return sender, {"params": {"proposal_id": payment["proposal_id"]}}
        if kind == "slash_equivocation":
            doubles = [(proposal["proposal_id"], double["voter"]) for proposal in governance["protocol"]
                       for double in proposal["double_votes"] if not double["reported"]]
            if not doubles:
                return None
            identifier, voter = rng.choice(doubles)
            return rng.choice(able), {"params": {"proposal_id": identifier, "equivocator": voter}}
        if kind == "slash_consensus_equivocation":
            offence = max(0, level - rng.choice([0, 0, 1, 2, constants["report_window_blocks"]]))
            vote = {"kind": rng.choice(["endorse", "preendorse"]), "level": offence, "round": rng.choice([0, 0, 1]),
                    "block_hash": self.digest(), "validator": rng.choice(listed), "signature": self.second}
            full = [address for address in listed if sum(slash["validator"] == address for slash in value[
                "pending_slashes"]) >= state.LIMITS["pending_slashes_per_validator"]]
            if full and rng.random() < 0.5:
                vote["validator"] = rng.choice(full)                        # a validator that has no place left
            if value["consensus_slashes"] and rng.random() < 0.1:
                vote.update(rng.choice(value["consensus_slashes"]))         # an offence that is punished already
            return rng.choice(able), {"params": {"msg_a": vote, "msg_b": {**vote, "block_hash": self.digest()}}}
        if kind == "originate":
            sender = rng.choice(able)
            code, storage = rng.choice([(sv.COUNTER, {"owner": sender, "open": True}), (sv.MINE, {"owner": sender}),
                                        (sv.COUNTER, {"owner": sender, "open": True, "count": 3, "label": "a"}),
                                        ("contract Empty { }", {})])
            return sender, {"code": code, "initial_storage": storage}
        if kind == "call":
            counters = [(address, called["storage"]) for address, called in sorted(value["contracts"].items())
                        if called["code"] == sv.COUNTER and called["storage"].get("open") is True]
            if not counters:
                return None
            address, storage = rng.choice(counters)
            turn = rng.random()
            if turn < 0.3 and storage["owner"] in able:
                return storage["owner"], {"recipient": address, "amount": 0, "entry": "rename",
                                          "params": {"to": rng.choice(["x", "y"]), "who": rng.choice(able)}}
            if turn < 0.5 and holding(3):
                return rng.choice(holding(3)), {"recipient": address, "amount": 3, "entry": "pay", "params": {}}
            return rng.choice(able), {"recipient": address, "amount": 0, "entry": "add",
                                      "params": {"by": rng.choice([1, 2, 5])}}
        assert kind == "rotate_key"
        recorded = {entry["public_key"] for entries in value["keys"].values() for entry in entries}
        senders = [address for address, entries in sorted(value["keys"].items()) if address in able]
        unused = [pair for pair in self.fresh if pair[0] not in recorded]
        # The keys of an account that has not sent yet: once another address has had them, they are known.
        waiting = [self.pairs[address] for address in self.new[:3] if self.pairs[address][0] not in recorded]
        if not senders or not unused:
            return None
        new, backup = rng.choice(waiting) if waiting and rng.random() < 0.15 else rng.choice(unused)
        # Now and then an address rotates twice in one block.
        sender = rng.choice(self.rotating) if self.rotating and rng.random() < 0.2 else rng.choice(senders)
        self.rotating.append(sender)
        return sender, {"params": {"new_public_key": new, "new_backup_key": backup}, "second_signature": self.second}

    def sender(self, value: dict, keyed: set) -> str:
        rng, listed = self.rng, [validator["address"] for validator in value["validators"]]
        turn = rng.random()
        if turn < 0.50:
            rich = [address for address in keyed if value["balances"].get(address, 0) >= 1000]
            return rng.choice(sorted(rich) or sorted(keyed))
        if turn < 0.66:
            return rng.choice(listed)
        if turn < 0.78:
            return rng.choice(value["guardians"])
        if turn < 0.97:
            funded = [address for address in sorted(value["balances"]) if address in self.pairs]
            return rng.choice(funded + self.new)
        return rng.choice([value["treasury_address"], self.unusable[0], *sorted(value["contracts"]), *self.strangers])

    def fields(self, kind: str, sender: str, value: dict) -> dict:
        """The fields of a kind, drawn with little regard for what the state holds."""
        rng, one = self.rng, self.one
        held = value["balances"].get(sender, 0)
        listed = [validator["address"] for validator in value["validators"]]
        anyone = sorted(set(value["balances"]) | set(value["keys"])) + self.new
        governance, attestations = value["governance"], sorted(value["attestations"])
        if kind == "transfer":
            return {"recipient": rng.choice(anyone), "amount": rng.choice([0, 1, 5, held // 2, held, held + 1])}
        if kind == "originate":
            code = rng.choice(CODES)
            storage = rng.choice([{"owner": sender, "open": True}, {"owner": sender, "open": True, "count": 3}, {},
                                  {"owner": sender, "count": "x"}, {"owner": sender, "extra": 1},
                                  {"owner": sender, "count": 101}, {"owner": rng.choice(anyone)}, {"n": 4},
                                  {"owner": sender, "open": 1}, {"owner": "x"}, {"owner": sender, "label": 7}])
            return {"code": code, "initial_storage": storage}
        if kind == "call":
            entry, params = rng.choice([("add", {"by": 2}), ("add", {"by": 2}), ("add", {"by": 200}), ("add", {}),
                                        ("pay", {}), ("rename", {"to": "x", "who": sender}), ("get", {}),
                                        ("nope", {}), ("add", {"by": "x"}), ("rename", {"to": 1, "who": sender})])
            return {"recipient": one(sorted(value["contracts"]), rng.choice(anyone)),
                    "amount": rng.choice([0, 0, 3, held + 1]), "entry": entry, "params": params}
        if kind == "governance_propose":
            if rng.random() < 0.5:
                payload = rng.choice([{"params": {"treasury_share_ppm": rng.choice([0, 40_000, 1_000_000])}},
                                      {"params": {"i_min_ppm": rng.choice([0, 70_000]), "i_max_ppm": 60_000}},
                                      {"params": {"i_min_ppm": 61_000}}, {"params": {"fee_floor_enabled": True}},
                                      {"params": {"max_block_bytes": 131_072}},
                                      {"swap": "state_root_function", "to": "trie"},
                                      {"swap": "state_root_function", "to": "json",
                                       "params": {"target_block_time_ms": 2_000}}])
                return {"params": {"track": "protocol", "payload": payload, "salt": rng.randrange(3)}}
            recipients = [{"address": rng.choice(anyone), "amount": rng.choice([1, 1_000, 5_000_000, 2 * 10**13])}
                          for _ in range(rng.choice([1, 1, 2]))]
            return {"params": {"track": "treasury", "payload": {"recipients": recipients}, "salt": rng.randrange(3)}}
        if kind == "governance_vote":
            track = rng.choice(["protocol", "treasury"])
            return {"params": {"track": track, "proposal_id": one(p["proposal_id"] for p in governance[track]),
                               "vote": rng.choice(["yes", "yes", "yes", "no", "abstain"])}}
        if kind in ("release_payment", "cancel_payment"):
            waiting = [p["proposal_id"] for p in governance["treasury"] if p["phase"] == "passed"]
            return {"params": {"proposal_id": one(waiting or [p["proposal_id"] for p in governance["treasury"]])}}
        if kind == "slash_equivocation":
            doubles = [(p["proposal_id"], double["voter"]) for p in governance["protocol"]
                       for double in p["double_votes"]]
            named, voter = one(doubles, (one(p["proposal_id"] for p in governance["protocol"]), rng.choice(listed)))
            return {"params": {"proposal_id": named, "equivocator": voter}}
        if kind == "slash_consensus_equivocation":
            level = max(0, value["level"] + 1 + rng.choice([-3, -1, -1, 0, 0, 1, -400]))
            vote = {"kind": rng.choice(["endorse", "preendorse"]), "level": level, "round": rng.choice([0, 0, 1]),
                    "block_hash": self.digest(), "validator": one(listed, sender, 0.8), "signature": self.second}
            other = {**vote, "block_hash": one([self.digest()], vote["block_hash"])}
            if rng.random() < 0.08:
                other["round"] = vote["round"] + 1
            return {"params": {"msg_a": vote, "msg_b": other}}
        if kind == "delegate_stake":
            return {"amount": max(1, rng.choice([1, 1_000, held // 3, held + 1])),
                    "params": {"validator": one(listed, rng.choice(anyone), 0.85)}}
        if kind == "undelegate_stake":
            return {}
        if kind == "attest":
            return {"amount": rng.choice([0, 10, 1_000, held + 1]),
                    "params": {"schema_id": rng.choice(["kyc.basic", "s"]), "subject": rng.choice(["subject-1", "x"]),
                               "claim": rng.choice([{}, {"level": 1}, {"level": 2}])}}
        if kind == "revoke_attestation":
            return {"params": {"attestation_id": one(attestations)}}
        if kind == "slash_attestation_equivocation":
            said = [(a["issuer"], a["schema_id"], a["subject"]) for a in value["attestations"].values()]
            twice = [name for name, about in zip(value["attestations"], said) if said.count(about) > 1]
            return {"params": {"attestation_id_1": one(twice or attestations),
                               "attestation_id_2": one(twice or attestations)}}
        assert kind == "rotate_key"
        new, backup = rng.choice(self.fresh)
        mine, turn = value["keys"].get(sender), rng.random()
        if turn < 0.15:
            new = rng.choice([entry["public_key"] for entries in value["keys"].values() for entry in entries])
        elif turn < 0.25:
            new, backup = self.pairs[rng.choice(self.new[:3])]       # the keys of an account that has not sent yet
        elif turn < 0.45 and mine:
            had, drawn = keys.public_key_from_text(rng.choice(mine)["public_key"]), keys.public_key_from_text(new)
            new = keys.public_key_text(rng.choice([had[:CUT] + drawn[CUT:], drawn[:CUT] + had[CUT:]]))
        elif turn < 0.60 and mine:
            backup = rng.choice(mine)["backup_key"]
        elif turn < 0.64:
            new = self.unusable[1]
        return {"params": {"new_public_key": new, "new_backup_key": backup}, "second_signature": self.second}

    def fee(self, tx: dict, parameters: dict, held: int) -> int:
        """A fee its sender holds and that is at the floor or above, most of the time."""
        rng = self.rng
        turn = rng.random()
        if turn < 0.006:
            return held + 1
        if not parameters["fee_floor_enabled"]:
            return rng.choice([0, 0, 0, min(1000, held // 4)])
        fee = 0
        for _ in range(4):                              # the size of a transaction counts the digits of its fee
            size = schemas.transaction_size({**tx, "fee": fee})
            fee = parameters["fee_floor_base"] + parameters["fee_floor_per_byte"] * size
        return fee - 1 if turn < 0.05 else fee + rng.choice([0, 0, 7])

    def block(self, value: dict) -> dict:
        rng, parameters, constants = self.rng, value["parameters"], value["constants"]
        listed = [validator["address"] for validator in value["validators"]]
        anyone = sorted(set(value["balances"]) | set(value["keys"])) + self.new
        level = value["level"] + (1 if rng.random() < 0.985 else rng.choice([0, 2]))
        proposer = rng.choice(listed) if rng.random() < 0.99 else rng.choice(self.strangers)
        nonces, keyed, left, transactions = dict(value["nonces"]), set(value["keys"]), dict(value["balances"]), []
        self.rotating = []
        small = parameters["max_block_bytes"] < 200_000
        count = rng.choice([0, 1, 1, 2, 2, 3, 3, 4, 5, 6, 8]) if rng.random() < (0.85 if small else 0.99) else 30
        for _ in range(count):
            kind, found = "transfer" if count == 30 else rng.choice(DRAWN), None
            turn = rng.random()
            if turn < 0.03:
                # An account no state knows sends its first transaction, and carries the keys it has always had.
                kind, found = "transfer", (rng.choice(self.new[:3]), {"recipient": rng.choice(anyone), "amount": 0})
            elif turn < 0.78:
                found = self.opening(kind, value, left)
            if found is None:
                sender = self.sender(value, keyed)
                paying = [address for address in sorted(self.pairs) if left.get(address, 0) >= RESERVE]
                if parameters["fee_floor_enabled"] and left.get(sender, 0) < RESERVE and paying and rng.random() < 0.9:
                    sender = rng.choice(paying)             # under a fee floor, few addresses can send at all
                found = sender, self.fields(kind, sender, value)
            sender, fields = found
            expected = nonces.get(sender, 0)
            tx = {"kind": kind, "sender": sender,
                  "nonce": expected if rng.random() < 0.992 else max(0, expected + rng.choice([-1, 1])),
                  "fee": 0, "gas_limit": 10_000,
                  "chain_id": value["chain_id"] if rng.random() < 0.995 else "kern-testnet",
                  **fields, "signature": self.signature}
            carries = (sender not in keyed) if rng.random() < 0.99 else (sender in keyed)
            if carries:
                own = self.pairs.get(sender) or (self.unusable[1:] if sender == self.unusable[0] else None)
                pair = own if own and rng.random() < 0.99 else rng.choice(list(self.pairs.values()))
                if rng.random() >= 0.994:
                    pair = (pair[0], rng.choice(self.fresh)[1])         # its key, with a backup key that is not its own
                tx["public_key"], tx["backup_key"] = pair
                keyed.add(sender)
            tx["fee"] = self.fee(tx, parameters, left.get(sender, 0))
            bond = constants[fields["params"]["track"] + "_bond"] if kind == "governance_propose" else 0
            left[sender] = max(0, left.get(sender, 0) - tx["fee"] - tx.get("amount", 0) - bond)
            nonces[sender] = tx["nonce"] + 1
            transactions.append(tx)
        # The two roots are those of the transactions: they are part of the form of a block, which the module
        # checks before any rule of what a block does.
        header = {"version": 1, "level": level, "payload_round": 0, "timestamp": 1_794_000_000 + level,
                  "parent_hash": "ab" * 48, "state_root": "00" * 48,
                  "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
                  "witness_root": schemas.witness_root(NETWORK, transactions).hex(), "draw_salt": "5a" * 16,
                  "proposer": proposer, "signature": self.signature}
        return {"header": header, "transactions": transactions}


def _answer(engine, *given, **named):
    """What an engine answers, or that it refuses loudly what no block holds."""
    try:
        return engine(*given, **named)
    except ValueError:
        return "refused loudly"


def _happened(before: dict, after: dict) -> Counter:
    """What the steps of a block that follow its transactions did, read off
    the state before it and the state after it."""
    seen: Counter = Counter()
    for track in ("protocol", "treasury"):
        was = {proposal["proposal_id"]: proposal["phase"] for proposal in before["governance"][track]}
        now = {proposal["proposal_id"]: proposal["phase"] for proposal in after["governance"][track]}
        seen.update(f"{track} {phase}" for identifier, phase in now.items() if was.get(identifier, phase) != phase)
        seen["proposals forgotten"] += len(set(was) - set(now))
    level = after["level"]
    seen["delegations released"] += sum(leaving["release_at"] == level for leaving in before["delegation_unbonding"])
    seen["slashes that bite"] += sum(slash["due"] == level for slash in before["pending_slashes"])
    ending = [holding for holding in before["delegations"].values() if holding.get("ends_at") == level]
    seen["delegations that stop weighing"] += len(ending)
    # A slash and an end of the same validator, in one block.
    seen["slashes with an end"] += any(slash["due"] == level and holding["validator"] == slash["validator"]
                                       for slash in before["pending_slashes"] for holding in ending)
    seen["bonds returned"] += sum(
        "revoked_at" in attestation and attestation["bond"] > 0 and not after["attestations"][identifier]["slashed"]
        and after["attestations"][identifier]["bond"] == 0
        for identifier, attestation in before["attestations"].items())
    # A bond that the block of its revocation returns: the state before held it, and no revocation.
    seen["bonds returned at once"] += sum(
        "revoked_at" not in attestation and attestation["bond"] > 0
        and after["attestations"][identifier].get("revoked_at") == after["level"]
        and after["attestations"][identifier]["bond"] == 0 and not after["attestations"][identifier]["slashed"]
        for identifier, attestation in before["attestations"].items())
    seen["slashed votes forgotten"] += sum(vote not in after["consensus_slashes"]
                                           for vote in before["consensus_slashes"])
    seen["snapshots"] += level % after["constants"]["weight_period_blocks"] == 0
    seen["epochs opened inside a period"] += level % after["constants"]["epoch_blocks"] == 0 < level % after[
        "constants"]["weight_period_blocks"]
    seen["blocks of an epoch of one block"] += after["constants"]["epoch_blocks"] == 1
    seen["functions swapped"] += before["state_root_function"] != after["state_root_function"]
    seen["parameters changed"] += before["parameters"] != after["parameters"]
    seen["roots of a trie"] += after["state_root_function"] == "trie"
    return seen


# The engines that say what each operation of a family did, with the names of the operations that succeed.
FAMILIES = {"rotate": ("rotated",), "guard": ("paid", "recorded", "cancelled"), "delegate": ("delegated", "ending"),
            "govern": ("submitted", "voted"), "attest": ("attested", "revoked"), "contract": ("originated", "called"),
            "slash": ("reported", "slashed")}
RULES_OF = {"rotate": "ROTATING_RULES", "guard": "GUARDIAN_RULES", "delegate": "DELEGATING_RULES",
            "govern": "PROPOSING_RULES", "attest": "ATTESTING_RULES", "contract": "CONTRACT_RULES",
            "slash": "SLASH_RULES"}
# Three rules need a level next to 2^63 - 1, which no chain of these blocks reaches: their vectors hold them. The
# floor above its cap is not drawn: one more payload in the draw moves every block after it, and rules of other
# families that are rare fall under their least count. Its vectors
# hold it, and tests/test_fee_floor_cap.py in whole blocks; every proposal drawn here is judged by it all the same.
# So are the bounds of the creations and the calls of a block and of what they add to the contracts, past every drawn
# block (UNREACHED).
OUT_OF_REACH = {"level_out_of_range", "release_out_of_range", "due_out_of_range", "floor_above_its_cap",
                "too_many_executions", "contracts_grow_too_much", "adds_too_much"}


def _parts(value: dict, block: dict) -> dict[str, tuple]:
    """The transactions of a block, family by family, each with what its
    engine is given: the tables of the state as the block finds them, at
    the level of the block."""
    level, constants, treasury = value["level"] + 1, value["constants"], value["treasury_address"]
    wait = {name: constants[name] for name in ("weight_period_blocks", "backup_key_delay_blocks")}

    def of(*kinds: str) -> list[dict]:
        return [tx for tx in block["transactions"] if tx["kind"] in kinds]

    def tables(*names: str, **more) -> dict:
        return {"level": level, **more, **{name: value[name] for name in names}}

    payments = {}
    for proposal in value["governance"]["treasury"]:
        recipients = proposal["payload"]["recipients"]
        payments[proposal["proposal_id"]] = {
            "phase": proposal["phase"], "voted": state.phase_ends("treasury", proposal, constants)["voting"],
            "total": sum(recipient["amount"] for recipient in recipients),
            "to_itself": sum(recipient["amount"] for recipient in recipients if recipient["address"] == treasury),
            **({"released_by": proposal["released_by"]} if "released_by" in proposal else {})}
    guarding = {"level": level, "guardians": value["guardians"], "treasury": value["balances"].get(treasury, 0),
                "treasury_bond": constants["treasury_bond"],
                "guardian_delay_blocks": constants["guardian_delay_blocks"], "payments": payments}
    return {
        "charge": (value, value["validators"][0]["address"], of("transfer")),
        "first_keys": (NETWORK, tables("keys"), block["transactions"]),
        "rotate": (NETWORK, tables("keys"), [tx for tx in of("rotate_key") if tx["sender"] in value["keys"]]),
        "guard": (guarding, [{"sender": tx["sender"], "kind": tx["kind"], "proposal_id": tx["params"]["proposal_id"]}
                             for tx in of("release_payment", "cancel_payment")]),
        "delegate": (tables("balances", "validators", "delegations", **wait,
                            delegation_unbonding_blocks=constants["delegation_unbonding_blocks"]),
                     of("delegate_stake", "undelegate_stake")),
        "govern": (NETWORK, tables("balances", "validators", "governance", protocol_bond=constants["protocol_bond"],
                                   treasury_bond=constants["treasury_bond"]),
                   of("governance_propose", "governance_vote")),
        "attest": (NETWORK, tables("balances", "attestations"), of("attest", "revoke_attestation")),
        "contract": (NETWORK, tables("balances", "contracts",
                                      contract_bytes_per_block=constants["contract_bytes_per_block"]),
                     of("originate", "call")),
        "slash": (tables("validators", "delegations", "delegation_unbonding", "attestations", "consensus_slashes",
                         "pending_slashes", **wait, report_window_blocks=constants["report_window_blocks"],
                         protocol=value["governance"]["protocol"]),
                  of("slash_equivocation", "slash_consensus_equivocation", "slash_attestation_equivocation")),
    }


def test_blocks_drawn_at_random_lead_the_module_and_the_reference_to_the_same_state_or_the_same_refusal(read):
    """4,000 blocks, drawn with a fixed seed on the states of the file and
    on the states those blocks lead to, in chains of 25 blocks at most;
    about one start in six has the lowest value of every constant. Each
    block is applied by the reference and by the module, written apart:
    both give the same state, or name the same rule and the same
    transaction, or both refuse loudly what no block holds. Every state
    the module leads to keeps every rule of section 9.12.

    A whole block does not say which rule made an operation fail. So the
    transactions of each block are also given, family by family, to the
    engine of their family in the module and in the reference, on the
    tables the block finds: the two say the same of each operation, the
    rule that makes it fail included."""
    vectors, states = read["vectors"], _starts(read["objects"])
    drawing = Drawing(20261224, vectors)
    outcomes, done, failed, later, checked, chains = Counter(), Counter(), Counter(), Counter(), 0, 0
    named: dict[str, Counter] = {name: Counter() for name in ("charge", "first_keys", *FAMILIES)}
    drawn = 0
    while drawn < 4000:
        start = drawing.rng.choice(STARTS)
        value = states[start]
        chains += 1
        for _ in range(25 if start in QUICK else 8):
            if drawn == 4000:
                break
            block = drawing.block(value)
            drawn += 1
            first = _answer(sch.transition, NETWORK, value, block, transition.Interpreter())
            if first != "refused loudly" and first["valid"]:
                root = sch.state_root(NETWORK, first["state"]).hex()
                block["header"]["state_root"] = root if drawing.rng.random() < 0.975 else drawing.digest()
            before = _same((value, block)) if drawn % 40 == 0 else None
            theirs = _answer(sch.apply, NETWORK, value, block, transition.Interpreter())
            mine = _answer(transition.apply_verified_by, sv.FILLERS, NETWORK, value, block)
            assert mine == theirs, (drawn, theirs if isinstance(theirs, str) else theirs.get("rule"))
            assert _answer(transition.transition_verified_by, sv.FILLERS, NETWORK, value, block) == first, drawn
            due = {"level": value["level"] + 1, **value["constants"],
                   **{name: value[name] for name in transition.MATURING_TABLES}}
            assert transition.mature(due) == sch.mature(due), drawn
            for name, given in _parts(value, block).items():
                if not given[-1]:
                    continue
                spoken = (transition.Interpreter(),) if name == "contract" else ()
                part = _answer(getattr(transition, name), *given, *spoken)
                assert part == _answer(getattr(sch, name), *given, *spoken), (drawn, name)
                if part == "refused loudly":
                    named[name][part] += 1
                else:
                    named[name].update(part["did"] if name in FAMILIES else [part.get("rule", "valid")])
            if before is not None:
                assert (value, block) == before, drawn                       # neither changes what it reads
                for tx in block["transactions"]:                           # and what is drawn is a transaction
                    schemas.check("transaction", tx, NETWORK)
                    checked += 1
            if mine == "refused loudly":
                outcomes[mine] += 1
                continue
            if not mine["valid"]:
                outcomes[mine["rule"]] += 1
                continue
            outcomes["valid"] += 1
            for position, tx in enumerate(block["transactions"]):
                (failed if position in mine["failed"] else done)[tx["kind"]] += 1
            assert mine["state"]["constants"] == value["constants"] and mine["state"]["level"] == value["level"] + 1
            if drawn % 4 == 0:
                state.check("state", mine["state"], NETWORK)
            later.update(_happened(value, mine["state"]))
            value = mine["state"]
    assert drawn == sum(outcomes.values()) == 4000 and chains >= 160
    # What was drawn is worth the comparison. Most blocks are valid, every rule that makes a block invalid is
    # met, and every kind of transaction both succeeds and fails many times.
    assert outcomes["valid"] >= 2800, outcomes
    rules = tuple(rule for rule in transition.WHOLE_BLOCK_RULES + transition.BLOCK_RULES + transition.KEY_RULES
                  if rule not in OUT_OF_REACH)
    assert set(outcomes) == {"valid", "refused loudly"} | set(rules), sorted(set(rules) - set(outcomes))
    assert min(outcomes[rule] for rule in rules) >= 8 and outcomes["refused loudly"] >= 20, outcomes
    assert set(done) == set(failed) == set(schemas.KINDS), (sorted(set(schemas.KINDS) - set(done)),
                                                          sorted(set(schemas.KINDS) - set(failed)))
    assert min(done.values()) >= 15 and min(failed.values()) >= 20, (done, failed)
    assert sum(done.values()) + sum(failed.values()) >= 7000 and checked >= 200
    # And the steps that follow the transactions of a block have all had something to do: proposals reach the
    # end of each of their phases, payments are made, bonds and delegations return, snapshots are taken, the
    # function of the root is swapped, and what a state keeps for a time leaves it. Many of the blocks are on
    # the lowest value of every constant, where a bond returns in the block of its revocation.
    least = {"protocol exploration": 80, "protocol cooldown": 25, "protocol adoption": 25, "protocol activated": 12,
             "protocol rejected": 70, "treasury voting": 100, "treasury passed": 40, "treasury executed": 15,
             "treasury rejected": 100, "proposals forgotten": 100, "delegations released": 30, "bonds returned": 30,
             "slashes that bite": 60, "delegations that stop weighing": 40, "slashes with an end": 3,
             "slashed votes forgotten": 60, "snapshots": 300, "epochs opened inside a period": 300,
             "functions swapped": 3, "parameters changed": 8,
             "roots of a trie": 100, "blocks of an epoch of one block": 500, "bonds returned at once": 8}
    assert all(later[name] >= count for name, count in least.items()), (later, least)
    # Family by family, every operation that succeeds and every rule that makes one fail was met, and named
    # alike by the module and by the reference.
    for name, succeeds in FAMILIES.items():
        rules = set(getattr(transition, RULES_OF[name])) - OUT_OF_REACH
        assert set(named[name]) - {"refused loudly"} == set(succeeds) | rules, (name, sorted(named[name].items()))
        assert min(named[name][did] for did in set(succeeds) | rules) >= 3, (name, sorted(named[name].items()))
    assert {"valid", "block_too_large", "wrong_nonce", "unpaid_fee"} <= set(named["charge"]) <= \
        {"valid"} | set(transition.BLOCK_RULES), named["charge"]
    assert set(named["first_keys"]) == {"valid"} | set(transition.KEY_RULES), named["first_keys"]


# ---------------------------------------------------------------------------
# Real keys: every signature of a block verifies, with the key of its level
# ---------------------------------------------------------------------------

# The signature of a header in the blocks built here: the consensus verifies it, and not this module.
FILLER = sv.Vectors(NETWORK).expand({"$sig": 1})


@pytest.fixture(scope="session")
def identities():
    """Two identities with real keys, a validator and an account, drawn
    once and kept for the whole run of the tests: the backup key of an
    identity costs a third of a second to build."""
    return keys.Keypair(bytes([11]) * 32, NETWORK), keys.Keypair(bytes([12]) * 32, NETWORK)


def _other_backup_key(mark: int) -> str:
    """A backup key nobody holds: any 48 bytes are one, and a rotation does not prove that its sender holds the
    one it records (note, section 6.5)."""
    return keys.backup_key_text(hashlib.shake_256(b"a backup key %d" % mark).digest(keys.BACKUP_KEY_BYTES))


def _sent(pair: keys.Keypair, kind: str, nonce: int, signer: keys.Keypair | None = None, **fields) -> dict:
    """A transaction of an identity, signed by its key unless another signer is given."""
    tx = {"kind": kind, "sender": pair.address, "nonce": nonce, "fee": 1000, "gas_limit": 10_000,
          "chain_id": "kern-devnet", **fields}
    return {**tx, "signature": schemas.sign_transaction(signer or pair, tx)}


def _block(value: dict, proposer: str, transactions: list, verifier=None) -> dict:
    """A block of the next level on a state. Its header commits to the
    state the block leads to, when it leads to one: the one `transition`
    gives, or with `verifier` the one `transition_verified_by` gives."""
    level = value["level"] + 1
    header = {"version": 1, "level": level, "payload_round": 0, "timestamp": 1_794_000_000 + level,
              "parent_hash": "ab" * 48, "state_root": "00" * 48,
              "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
              "witness_root": schemas.witness_root(NETWORK, transactions).hex(), "draw_salt": "5a" * 16,
              "proposer": proposer, "signature": FILLER}
    block = {"header": header, "transactions": transactions}
    schemas.check("block", block, NETWORK)
    result = (transition.transition(NETWORK, value, block) if verifier is None
              else transition.transition_verified_by(verifier, NETWORK, value, block))
    if result["valid"]:
        header["state_root"] = state.state_root(NETWORK, result["state"]).hex()
    return block


@pytest.fixture(scope="module")
def real(read, identities):
    """The first state of the file with real keys where signatures are to
    be made: its first validator has those of one identity, and the
    account of the other holds funds and has sent nothing. Then the state
    after a first block, in which that account sends its first transaction."""
    validator, account = identities
    start = sv.copy(read["objects"]["state_first"])
    was = start["validators"][0]["address"]
    del start["keys"][was]
    start["balances"][validator.address] = start["balances"].pop(was)
    for listed in ("validators", "consensus_set", "previous_consensus_set", "draw_weights"):
        start[listed][0]["address"] = validator.address
    start["keys"][validator.address] = [{"from": 0, "public_key": keys.public_key_text(validator.public_key),
                                         "backup_key": keys.backup_key_text(validator.backup_key)}]
    start["balances"][account.address] = 1_000_000
    start["total_supply"] += 1_000_000
    state.check("state", start, NETWORK)
    carried = {"public_key": keys.public_key_text(account.public_key),
               "backup_key": keys.backup_key_text(account.backup_key)}
    opening = _sent(account, "transfer", 0, recipient=validator.address, amount=5, **carried)
    following = _sent(validator, "transfer", 0, recipient=account.address, amount=7)
    proposer = start["validators"][1]["address"]
    block = _block(start, proposer, [opening, following])
    answer = transition.apply(NETWORK, start, block)
    assert answer["valid"] and answer["failed"] == [], answer
    return {"start": start, "proposer": proposer, "carried": carried, "block": block, "one": answer["state"]}


def test_every_signature_of_a_block_verifies(real, identities):
    """The eighth rule of what a block charges, which no vector holds: the
    signature of each transaction verifies with the key of its sender, the
    one the registry holds or the one the transaction carries. A block
    that holds another kind of signature is invalid."""
    validator, account = identities
    start, proposer, block, one = real["start"], real["proposer"], real["block"], real["one"]
    opening, following = block["transactions"]
    # A block with two real signatures: the first transaction of an account, verified with the key it carries,
    # and a transaction of a validator, verified with the key the genesis recorded.
    assert state.current_key(start, account.address, 1) is None
    assert state.current_key(start, validator.address, 1) == validator.public_key
    state.check("state", one, NETWORK)
    assert one["keys"][account.address] == [{"from": 1, **real["carried"]}]
    assert one["nonces"] == {account.address: 1, validator.address: 1}
    assert state.current_key(one, account.address, 1) == account.public_key
    assert schemas.verify_transaction(NETWORK, opening, account.public_key)
    # The reference, which verifies no signature, leads to the same state.
    assert sch.apply(NETWORK, start, block) == transition.apply(NETWORK, start, block) == \
        transition.apply_verified_by(sv.FILLERS, NETWORK, start, block)

    def refused(transactions: list, at: int) -> None:
        """A block that only its signatures make invalid: without them it is valid, and leads to a state."""
        bad = _block(start, proposer, transactions, sv.FILLERS)
        assert transition.apply(NETWORK, start, bad) == {"valid": False, "rule": "wrong_signature", "at": at}
        assert transition.apply_verified_by(sv.FILLERS, NETWORK, start, bad)["valid"] is True
        assert sch.apply(NETWORK, start, bad)["valid"] is True               # the reference does not see it

    unsigned = {name: value for name, value in following.items() if name != "signature"}
    # Signed by another key than the one of its sender.
    refused([opening, _sent(validator, "transfer", 0, signer=account, recipient=account.address, amount=7)], 1)
    # Signed by the right key for another purpose: the context of a signature is part of it.
    refused([opening, {**unsigned, "signature": schemas.sign_transaction(validator, unsigned, "kern.rotate")}], 1)
    # Changed after it was signed.
    refused([opening, {**following, "amount": 8}], 1)
    refused([opening, {**following, "fee": 999}], 1)
    # One bit of the signature turned over.
    made = keys.signature_from_text(following["signature"])
    refused([opening, {**following, "signature": keys.signature_text(bytes([made[0] ^ 1]) + made[1:])}], 1)
    # One component of a signature with the other component of another one: both must verify.
    again = keys.signature_from_text(_sent(validator, "transfer", 0, recipient=account.address, amount=8)["signature"])
    cut = keys.SIGNATURE_MIN_BYTES - 8                      # the ML-DSA part of a signature: its first 3,309 bytes
    for mixed in (made[:cut] + again[cut:], again[:cut] + made[cut:]):
        refused([opening, {**following, "signature": keys.signature_text(mixed)}], 1)
    # The first transaction of an account, signed by a key that is not the one it carries.
    refused([{**opening, "signature": schemas.sign_transaction(validator, opening)}, following], 0)
    # The signature of another transaction of the same sender.
    refused([{**opening, "signature": following["signature"]}, following], 0)
    # A rule of a block or of a key that the same transaction breaks is named before its signature.
    late = _sent(validator, "transfer", 5, signer=account, recipient=account.address, amount=7)
    assert transition.apply(NETWORK, start, _block(start, proposer, [opening, late])) == \
        {"valid": False, "rule": "wrong_nonce", "at": 1}
    keyless = {name: value for name, value in opening.items() if name not in ("public_key", "backup_key")}
    assert transition.apply(NETWORK, start, _block(start, proposer, [keyless])) == \
        {"valid": False, "rule": "key_missing", "at": 0}
    # And the first signature that does not verify is the one that is named.
    both = [{**opening, "amount": 6}, {**following, "amount": 8}]
    assert transition.apply(NETWORK, start, _block(start, proposer, both, sv.FILLERS))["at"] == 0


def _elsewhere(pair: keys.Keypair, message: bytes, purpose: str) -> str:
    """The signature the key of an identity makes of a message for a
    purpose on another network: the same key and the same bytes, in the
    context of that network. An identity signs for its own network alone,
    so the mechanism under it is asked, as the tests of the profile ask it."""
    return keys.signature_text(pair._key.sign(message, keys.signing_context(purpose, OTHER)))


def test_a_signature_made_for_another_network_is_no_signature_in_a_block(real, identities):
    """Note, section 6.3: the network is in the context every signature is
    made in. A transaction, the second signature of a rotation and a vote
    quoted as evidence, signed by the right key over the right bytes for
    another network, are signed by nobody on this one. And the module is
    told which network a block is of: a block signed for one network has
    no signature that verifies on another."""
    validator, account = identities
    start, proposer, block, one = real["start"], real["proposer"], real["block"], real["one"]
    opening, following = block["transactions"]

    def elsewhere(pair: keys.Keypair, tx: dict, purpose: str = "kern.tx") -> str:
        return _elsewhere(pair, schemas.signed_transaction(tx), purpose)

    def refused(value: dict, transactions: list, at: int) -> None:
        bad = _block(value, proposer, transactions, sv.FILLERS)
        assert transition.apply(NETWORK, value, bad) == {"valid": False, "rule": "wrong_signature", "at": at}
        assert transition.apply_verified_by(sv.FILLERS, NETWORK, value, bad)["valid"] is True

    # A transaction of a validator, signed by its key for another network: that signature verifies there with
    # the key the registry holds here, and it is not one here.
    foreign = {**following, "signature": elsewhere(validator, following)}
    assert schemas.verify_transaction(OTHER, foreign, validator.public_key)
    assert not schemas.verify_transaction(NETWORK, foreign, validator.public_key)
    assert schemas.verify_transaction(NETWORK, following, validator.public_key)
    refused(start, [opening, foreign], 1)
    # The first transaction of an account, verified with the key it carries.
    refused(start, [{**opening, "signature": elsewhere(account, opening)}, following], 0)
    # A rotation: either of its two signatures made for another network.
    newer = keys.Keypair(bytes([26]) * 32, NETWORK)
    change = {"kind": "rotate_key", "sender": account.address, "nonce": 1, "fee": 1000, "gas_limit": 10_000,
              "chain_id": "kern-devnet", "params": {"new_public_key": keys.public_key_text(newer.public_key),
                                                    "new_backup_key": _other_backup_key(26)}}
    here = {"signature": schemas.sign_transaction(account, change),
            "second_signature": schemas.sign_transaction(newer, change, "kern.rotate")}
    there = {"signature": elsewhere(account, change), "second_signature": elsewhere(newer, change, "kern.rotate")}
    answer = transition.apply(NETWORK, one, _block(one, proposer, [{**change, **here}]))
    assert answer["valid"] and answer["failed"] == []
    assert schemas.verify_rotation(OTHER, {**change, **there})
    assert not schemas.verify_rotation(NETWORK, {**change, **there})
    refused(one, [{**change, **here, "second_signature": there["second_signature"]}], 0)
    refused(one, [{**change, **here, "signature": there["signature"]}], 0)
    refused(one, [{**change, **there}], 0)

    # The two votes of a report, of level 1, where the key of the validator is the one of the genesis.
    def vote(block_hash: str, there: bool) -> dict:
        message = {"kind": "endorse", "level": 1, "round": 0, "block_hash": block_hash,
                   "validator": validator.address}
        made = _elsewhere(validator, schemas.signed_message(message), schemas.PURPOSES["endorse"]) if there \
            else schemas.sign_message(validator, message)
        return {**message, "signature": made}

    def reported(first: bool, second: bool) -> list:
        report = _sent(account, "slash_consensus_equivocation", 1,
                       params={"msg_a": vote("11" * 48, first), "msg_b": vote("22" * 48, second)})
        answer = transition.apply(NETWORK, one, _block(one, proposer, [report]))
        assert answer["valid"], answer
        recorded = len(answer["state"]["pending_slashes"]) == 1 + len(one["pending_slashes"])
        assert recorded == (answer["failed"] == []) and answer["state"]["nonces"][account.address] == 2
        return answer["failed"]

    assert schemas.verify_message(OTHER, vote("11" * 48, True), validator.public_key)
    assert reported(False, False) == []                 # signed for this network: the offence is recorded
    assert reported(True, True) == [0]                  # signed for another one: no evidence, the report fails
    assert reported(False, True) == reported(True, False) == [0]
    # A block of this network, given as a block of another one: the signature of its one transaction, which a
    # key of the registry made for this network, does not verify there. Its addresses carry their network as
    # well, and the form of the block, which the module checks first, refuses them on the other one.
    lone = _block(start, proposer, [following])
    assert transition.apply(NETWORK, start, lone)["valid"] is True
    for engine in (transition.apply, functools.partial(transition.transition_verified_by, sv.FILLERS)):
        assert engine(OTHER, start, lone) == {"valid": False, "rule": "bad_address"}
    key = state.current_key(start, following["sender"], start["level"] + 1)
    assert transition.Verifier().transaction(NETWORK, key, following) is True
    assert transition.Verifier().transaction(OTHER, key, following) is False


def test_a_rotation_is_signed_by_the_key_it_replaces_and_by_the_key_it_brings(real, identities):
    """Note, section 6.4: the key that is current authorizes the change, in
    the context `kern.tx`, and the new key signs the same bytes in the
    context `kern.rotate`. In the block of the rotation the key that is
    replaced still signs; from the next level the new one does, and the
    old one signs nothing more."""
    validator, account = identities
    proposer, one = real["proposer"], real["one"]
    newer = keys.Keypair(bytes([21]) * 32, NETWORK)         # its hybrid key alone is used: no backup key is built
    params = {"new_public_key": keys.public_key_text(newer.public_key), "new_backup_key": _other_backup_key(21)}

    def rotation(signer=account, second=newer, purpose: str = "kern.rotate", **changed) -> dict:
        tx = {"kind": "rotate_key", "sender": account.address, "nonce": 1, "fee": 1000, "gas_limit": 10_000,
              "chain_id": "kern-devnet", "params": {**params, **changed}}
        return {**tx, "signature": schemas.sign_transaction(signer, tx),
                "second_signature": schemas.sign_transaction(second, tx, purpose)}

    def after(signer) -> dict:
        return _sent(account, "transfer", 2, signer=signer, recipient=validator.address, amount=1)

    block = _block(one, proposer, [rotation(), after(account)])
    answer = transition.apply(NETWORK, one, block)
    assert answer["valid"] and answer["failed"] == []
    two = answer["state"]
    state.check("state", two, NETWORK)
    assert two["keys"][account.address] == [
        {"from": 1, **real["carried"]},
        {"from": 3, "public_key": params["new_public_key"], "backup_key": params["new_backup_key"]}]
    assert state.current_key(two, account.address, 2) == account.public_key
    assert state.current_key(two, account.address, 3) == newer.public_key
    # The new backup key waits the levels its network fixed, `backup_key_delay_blocks`: until the last of them
    # the backup key of the address is the one before.
    wait = two["constants"]["backup_key_delay_blocks"]
    assert wait == 400 and state.current_backup_key(two, account.address, 3) == account.backup_key
    assert state.current_backup_key(two, account.address, 3 + wait - 1) == account.backup_key
    assert state.current_backup_key(two, account.address, 3 + wait) == \
        keys.backup_key_from_text(params["new_backup_key"])

    def refused(transactions: list, at: int) -> None:
        bad = _block(one, proposer, transactions, sv.FILLERS)
        assert transition.apply(NETWORK, one, bad) == {"valid": False, "rule": "wrong_signature", "at": at}
        assert transition.apply_verified_by(sv.FILLERS, NETWORK, one, bad)["valid"] is True

    # The second signature is the one of the new key: the key that is replaced cannot make it.
    refused([rotation(second=account), after(account)], 0)
    # It is made in the context `kern.rotate`: a signature of the new key in `kern.tx` is not one.
    refused([rotation(purpose="kern.tx"), after(account)], 0)
    # The new key authorizes nothing in the block that records it: neither the rotation, nor what follows it.
    refused([rotation(signer=newer), after(account)], 0)
    refused([rotation(), after(newer)], 1)
    # The two signatures are not read for one another.
    good = rotation()
    refused([{**good, "signature": good["second_signature"], "second_signature": good["signature"]}], 0)
    # A second signature over other keys than the ones the transaction names.
    other = rotation(new_backup_key=_other_backup_key(22))
    refused([{**good, "second_signature": other["second_signature"]}], 0)
    # A new key that passes no check of the note, its last byte changed: no signature verifies with it, so the
    # block is invalid whatever its second signature holds. Without signatures such a block is refused loudly.
    off_curve = keys.public_key_text(newer.public_key[:-1] + bytes([newer.public_key[-1] ^ 1]))
    assert not keys.public_key_is_valid(keys.public_key_from_text(off_curve))
    unusable = rotation(new_public_key=off_curve)
    lone = {"header": {**block["header"], "txs_root": schemas.txs_root(NETWORK, [unusable]).hex(),
                       "witness_root": schemas.witness_root(NETWORK, [unusable]).hex()}, "transactions": [unusable]}
    assert transition.apply(NETWORK, one, lone) == {"valid": False, "rule": "wrong_signature", "at": 0}
    for engine in (functools.partial(transition.apply_verified_by, sv.FILLERS), sch.apply):
        with pytest.raises(ValueError, match="passes no check"):
            engine(NETWORK, one, lone)
    # In the next block the new key signs for the address, and the key it replaced signs nothing more.
    def later(signer) -> dict:
        return _sent(account, "transfer", 3, signer=signer, recipient=validator.address, amount=1)
    assert transition.apply(NETWORK, two, _block(two, proposer, [later(newer)]))["valid"] is True
    stale = _block(two, proposer, [later(account)], sv.FILLERS)
    assert transition.apply(NETWORK, two, stale) == {"valid": False, "rule": "wrong_signature", "at": 0}


def test_an_address_that_rotates_twice_in_a_block_signs_both_with_the_key_of_the_level(real, identities):
    """Section 9.16: every signature of the block of level `H` is verified
    with the key that is current at level `H`, that of a `rotate_key`
    itself included. So an address that sends two rotations in one block
    signs both with the key the first one replaces. The second one fails,
    a key of the address waiting already: it stays in its block, it has
    paid, and its two signatures are verified as those of any rotation."""
    validator, account = identities
    proposer, one = real["proposer"], real["one"]
    brought, unused = (keys.Keypair(bytes([mark]) * 32, NETWORK) for mark in (23, 24))

    def rotation(nonce: int, new, mark: int, signer=account, second=None) -> dict:
        tx = {"kind": "rotate_key", "sender": account.address, "nonce": nonce, "fee": 1000, "gas_limit": 10_000,
              "chain_id": "kern-devnet", "params": {"new_public_key": keys.public_key_text(new.public_key),
                                                    "new_backup_key": _other_backup_key(mark)}}
        return {**tx, "signature": schemas.sign_transaction(signer, tx),
                "second_signature": schemas.sign_transaction(second or new, tx, "kern.rotate")}

    first = rotation(1, brought, 24)
    # The second rotation, signed by the key of the level, the one the first rotation replaces: the block is
    # valid, the second rotation fails for the key that waits already, and it has paid its fee.
    again = rotation(2, unused, 25)
    block = _block(one, proposer, [first, again])
    answer = transition.apply(NETWORK, one, block)
    assert answer["valid"] and answer["failed"] == [1], answer
    two = answer["state"]
    state.check("state", two, NETWORK)
    assert transition.rotate(NETWORK, {"level": 2, "keys": one["keys"]}, [first, again])["did"] == \
        ["rotated", "rotated_already"]
    assert two["keys"][account.address] == [
        {"from": 1, **real["carried"]},
        {"from": 3, "public_key": first["params"]["new_public_key"], "backup_key": first["params"]["new_backup_key"]}]
    assert two["nonces"][account.address] == 3
    assert two["balances"][account.address] == one["balances"][account.address] - 2 * 1000
    assert state.current_key(one, account.address, 2) == state.current_key(two, account.address, 2) == \
        account.public_key
    assert state.current_key(two, account.address, 3) == brought.public_key
    # The reference, which verifies no signature, leads to the same state.
    assert sch.apply(NETWORK, one, block) == answer == transition.apply_verified_by(sv.FILLERS, NETWORK, one, block)

    def refused(transactions: list, at: int) -> None:
        """A block that only its signatures make invalid: without them it leads to the state above."""
        bad = _block(one, proposer, transactions, sv.FILLERS)
        assert transition.apply(NETWORK, one, bad) == {"valid": False, "rule": "wrong_signature", "at": at}
        assert transition.apply_verified_by(sv.FILLERS, NETWORK, one, bad) == answer == sch.apply(NETWORK, one, bad)

    # The same second rotation, signed by the key the first one has just recorded: that key is current from
    # the next level, and signs nothing in this block.
    refused([first, rotation(2, unused, 25, signer=brought)], 1)
    # The same, signed by the key it brings itself.
    refused([first, rotation(2, unused, 25, signer=unused)], 1)
    # The second signature of a rotation that fails is verified all the same: one that its own new key did not
    # make, here the key the first rotation recorded and then the key of the level, makes the block invalid.
    refused([first, rotation(2, unused, 25, second=brought)], 1)
    refused([first, rotation(2, unused, 25, second=account)], 1)
    # And the first rotation is judged as it is alone, whatever follows it.
    refused([rotation(1, brought, 24, signer=brought), again], 0)
    refused([rotation(1, brought, 24, second=unused), again], 0)


def test_the_votes_a_report_quotes_are_signed_with_the_key_of_their_level(real, identities):
    """Section 9.17: the two votes of a `slash_consensus_equivocation` are
    signed with the key the registry held for their validator at their
    level. A validator rotates, and its votes of the level before are
    still verified with the key it had then. A report whose votes are not
    signed that way fails: it stays in its block and has paid."""
    validator, account = identities
    proposer, one = real["proposer"], real["one"]
    newer = keys.Keypair(bytes([22]) * 32, NETWORK)
    change = {"kind": "rotate_key", "sender": validator.address, "nonce": 1, "fee": 1000, "gas_limit": 10_000,
              "chain_id": "kern-devnet", "params": {"new_public_key": keys.public_key_text(newer.public_key),
                                                    "new_backup_key": _other_backup_key(23)}}
    change = {**change, "signature": schemas.sign_transaction(validator, change),
              "second_signature": schemas.sign_transaction(newer, change, "kern.rotate")}
    answer = transition.apply(NETWORK, one, _block(one, proposer, [change]))
    assert answer["valid"] and answer["failed"] == []
    two = answer["state"]
    assert [entry["from"] for entry in two["keys"][validator.address]] == [0, 3] and two["level"] == 2
    assert state.current_key(two, validator.address, 2) == validator.public_key
    assert state.current_key(two, validator.address, 3) == newer.public_key

    def vote(level: int, block_hash: str, signer, kind: str = "endorse", signed_as: str | None = None) -> dict:
        message = {"kind": signed_as or kind, "level": level, "round": 0, "block_hash": block_hash,
                   "validator": validator.address}
        return {**message, "kind": kind, "signature": schemas.sign_message(signer, message)}

    def report(first: dict, second: dict) -> dict:
        return _sent(account, "slash_consensus_equivocation", 1, params={"msg_a": first, "msg_b": second})

    def reported(first: dict, second: dict, verifier=None) -> dict:
        block = _block(two, proposer, [report(first, second)], verifier)
        answer = (transition.apply(NETWORK, two, block) if verifier is None
                  else transition.apply_verified_by(verifier, NETWORK, two, block))
        assert answer["valid"], answer
        after = answer["state"]
        state.check("state", after, NETWORK)
        # Either way the report is a transaction of its block: it has paid its fee and taken its nonce.
        assert after["nonces"][account.address] == 2
        # And no stake has moved: the slash of a report that succeeds waits.
        assert after["validators"] == two["validators"] and after["balances"][account.address] == held - 1000
        return {"failed": answer["failed"], "waits": after["pending_slashes"], "kept": after["consensus_slashes"]}

    held = two["balances"][account.address]
    a, b = "11" * 48, "22" * 48
    spared = {"failed": [0], "waits": [], "kept": []}

    def recorded(level: int) -> dict:
        """What a report of two votes of a level leaves: the slash that waits, and the vote that is kept."""
        return {"failed": [],
                "waits": [{"validator": validator.address, "offence": level, "reporter": account.address,
                           "due": state.matures_at(two["constants"], 3)}],
                "kept": [{"validator": validator.address, "kind": "endorse", "level": level, "round": 0}]}

    # Two votes of level 2, signed with the key that was current at level 2: the offence is recorded.
    assert reported(vote(2, a, validator), vote(2, b, validator)) == recorded(2)
    # The same two votes signed with the key the rotation recorded, which is current from level 3: no evidence.
    assert reported(vote(2, a, newer), vote(2, b, newer)) == spared
    # Two votes of level 3: the new key is the key of that level, and the old one signs nothing more.
    assert reported(vote(3, a, newer), vote(3, b, newer)) == recorded(3)
    assert reported(vote(3, a, validator), vote(3, b, validator)) == spared
    # One vote signed and the other not, in either place.
    assert reported(vote(2, a, validator), vote(2, b, newer)) == spared
    assert reported(vote(2, a, newer), vote(2, b, validator)) == spared
    # A vote signed as a pre-endorsement is no endorsement: the kind of a vote is in what is signed, and in
    # the context of its signature.
    assert reported(vote(2, a, validator), vote(2, b, validator, signed_as="preendorse")) == spared
    # A signature of the account that reports, where the validator should have signed.
    assert reported(vote(2, a, account), vote(2, b, account)) == spared
    # Read as the vectors are read, with a verifier that takes every signature as it is, nothing of this is
    # looked at.
    assert reported(vote(2, a, newer), vote(2, b, newer), sv.FILLERS) == recorded(2)
    # A report that breaks a rule of the list fails for that rule whatever its signatures: here two votes for
    # one block, which are no offence.
    assert reported(vote(2, a, validator), vote(2, a, validator)) == spared


class _Transactions(transition.Verifier):
    """A verifier that takes the signatures of transactions as they are, and verifies the votes a report quotes."""

    def transaction(self, network_id, key, tx) -> bool:
        return True


class _Votes(transition.Verifier):
    """A verifier that verifies the signatures of transactions, and takes the votes a report quotes as they are."""

    def evidence(self, network_id, key, vote) -> bool:
        return True


def test_the_signatures_of_a_block_and_the_votes_a_report_quotes_are_two_rules_apart(real, identities):
    """Section 9.16, the eighth rule of what a block charges, and section
    9.17, the votes a report quotes. The first makes a block invalid, the
    second makes one operation fail, and a verifier answers for each of
    them apart: a block read with one of the two on and the other one off
    is judged by the one that is on. `apply` keeps both on, and so does
    nothing else in the module."""
    validator, account = identities
    proposer, one = real["proposer"], real["one"]

    def vote(block_hash: str, signer) -> dict:
        message = {"kind": "endorse", "level": 1, "round": 0, "block_hash": block_hash, "validator": validator.address}
        return {**message, "signature": schemas.sign_message(signer, message)}

    def report(signer) -> dict:
        """A report of two votes of level 1, by the account, the two votes signed by `signer`."""
        return _sent(account, "slash_consensus_equivocation", 1,
                     params={"msg_a": vote("11" * 48, signer), "msg_b": vote("22" * 48, signer)})

    def read(tx: dict, verifier=None):
        """What a block that holds one report is: its rule, or the positions of what failed in it."""
        block = _block(one, proposer, [tx], verifier)                   # its header commits to what it leads to
        answer = (transition.apply(NETWORK, one, block) if verifier is None
                  else transition.apply_verified_by(verifier, NETWORK, one, block))
        return answer["failed"] if answer["valid"] else answer["rule"]

    evidence, forged = report(validator), report(account)          # votes of the validator; votes of another key
    filled = {name: {**tx, "signature": FILLER} for name, tx in (("evidence", evidence), ("forged", forged))}
    # Both on, as `apply` reads a block: a report of real votes succeeds, one of forged votes fails, and a
    # transaction whose signature is a filler makes the block invalid.
    assert read(evidence) == [] and read(forged) == [0]
    assert read(filled["evidence"]) == read(filled["forged"]) == "wrong_signature"
    # The signatures of transactions off, the votes on: the votes alone decide what the report does.
    assert read(filled["evidence"], _Transactions()) == [] and read(filled["forged"], _Transactions()) == [0]
    assert read(evidence, _Transactions()) == [] and read(forged, _Transactions()) == [0]
    # The votes off, the signatures of transactions on: a filler makes the block invalid, and forged votes are taken.
    assert read(filled["evidence"], _Votes()) == read(filled["forged"], _Votes()) == "wrong_signature"
    assert read(evidence, _Votes()) == read(forged, _Votes()) == []
    # Both off, as the vectors are read: nothing is looked at.
    assert read(filled["forged"], sv.FILLERS) == read(forged, sv.FILLERS) == []
    # The module's own verifier is the one `apply` asks: given by name, it reads the block the same way.
    assert read(forged, transition.Verifier()) == read(forged) == [0]


def test_what_no_block_holds_is_refused_loudly(read):
    """The proposer of a block is the validator the draw names: the
    consensus checks it, and this module is given a block whose proposer
    is a validator. Another one is refused loudly, by the module and by
    the reference alike."""
    full = read["objects"]["state_full"]
    stranger = next(address for address in full["balances"] if address not in full["keys"])
    nothing = schemas.txs_root(NETWORK, []).hex()
    block = {"header": {"version": 1, "level": full["level"] + 1, "payload_round": 0, "timestamp": 1_794_000_001,
                        "parent_hash": "ab" * 48, "state_root": "00" * 48, "txs_root": nothing,
                        "witness_root": nothing, "draw_salt": "5a" * 16, "proposer": stranger,
                        "signature": read["vectors"].expand({"$sig": 7})}, "transactions": []}
    for engine in (functools.partial(transition.transition_verified_by, sv.FILLERS), transition.apply, sch.apply):
        with pytest.raises(ValueError, match="is a validator"):
            engine(NETWORK, full, block)
    # The level of the block and its size are looked at first: they are rules, and name themselves.
    late = {"header": {**block["header"], "level": full["level"] + 2}, "transactions": []}
    assert transition.apply(NETWORK, full, late) == {"valid": False, "rule": "wrong_level"}
    assert sch.apply(NETWORK, full, late) == {"valid": False, "rule": "wrong_level"}


# ---------------------------------------------------------------------------
# What the pages say
# ---------------------------------------------------------------------------

def test_the_pages_say_what_the_module_holds_and_that_the_node_uses_it():
    lines = (ROOT / "README.md").read_text(encoding="utf-8").splitlines()
    position = next(i for i, line in enumerate(lines) if " transition.py " in line)
    assert "structure version 1" in lines[position]
    assert " state.py " in lines[position - 1] and " ledger.py " in lines[position + 1]
    inventory = (ROOT / "docs" / "cryptographic-inventory.md").read_text(encoding="utf-8")
    section = inventory[inventory.index("\n### 1.7 "):inventory.index("\n## 2. ")]
    assert "The node runs on them" in section
    link = "- [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py)"
    assert link in section
    for said in ("sections 9.16 to 9.18", "the rules on the moment of a block",
                 "gives the state the block leads to, or the rule that makes the block invalid",
                 "It does no cryptography of its own",
                 "For a contract it asks the interpreter of the node, `kern/skald`, what the language says.",
                 "They compare `kern/transition.py` with them too"):
        assert said in section, said
    document = (ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8")
    status = next(line for line in document.splitlines() if line.startswith("> **Status.** Draft for review, in three"))
    assert "`kern/transition.py`" in status and "sections 9.16 to 9.18" in status
    assert "The node runs on this structure version" in status
    # The module says it of itself, and names the sections it holds.
    text = transition.__doc__ or ""
    assert "The node uses this module" in text
    assert "sections 9.16 to 9.18" in " ".join(text.split()) and "section 9.7" in " ".join(text.split())
    # No file imports it but the files of the node that the test of the inventory names, which reads every
    # import (tests/test_crypto_inventory.py, SWITCHED).
    from test_crypto_inventory import SWITCHED
    named = {path for path, modules in SWITCHED.items() if "transition" in modules}
    for path in sorted((ROOT / "kern").rglob("*.py")) + sorted((ROOT / "scripts").rglob("*.py")):
        if path.name != "transition.py" and path.relative_to(ROOT).as_posix() not in named:
            imports = [node for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
                       if isinstance(node, (ast.Import, ast.ImportFrom))]
            assert "transition" not in {alias.name.split(".")[-1] for node in imports for alias in node.names}, path
