# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What no vote changes: the constants of a network.

A state of structure version 1 holds two tables of numbers
(docs/api-stability.md, section 9.12). A protocol proposal that is
activated replaces values of `parameters`. Nothing replaces a value of
`constants`: the genesis fixes them. The delays a network leans on are
constants: the number of levels a delegation that has ended stays held, a
payment waits for a guardian, a vote lasts and the backup key of a
rotation waits, the least number of seconds between the date of a block
and the date of its parent, and the most a validator lets the block of a
first proposal be dated behind its clock (section 9.7). So are the two
numbers of the emergency, which no rule reads yet, and the most creations
and calls of a contract a block holds (section 9.18), which bound what a
block costs every node.

These tests fail when that stops being true:

- a name of the constants enters what a protocol proposal can change: in
  the schema of a proposal, in the reference, in the Go program, or in the
  tables of the document;
- a proposal that names a constant is no longer refused;
- a block changes a constant;
- the rule on the moment of a block reads anything else than the
  constants: a parameter, another field of a header, a clock; and what a
  validator does with the block of a first proposal reads anything else
  than one constant, the moment of the block and its clock.

They are written over the list of the constants, whatever it holds, so a
constant that is added later is covered on the day it is added. The list
of what a vote changes is closed, and is written out here: to add to it
is to change this file.
"""

from __future__ import annotations

import ast
import copy
import functools
import inspect
import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import schema_reference as sch
import schema_vectors as sv
from kern import schemas, state, transition

ROOT = Path(__file__).resolve().parent.parent
FILE = json.loads(sv.FILE.read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(FILE["network_id"])
DOCUMENT = (ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8")
GO = (ROOT / "tests" / "vectors" / "kern" / "profile_check.go").read_text(encoding="utf-8")

# What a protocol proposal can change, and nothing else: nine parameters, and one function to swap.
VOTED = ("i_min_ppm", "i_max_ppm", "target_staking_ratio_ppm", "target_block_time_ms", "treasury_share_ppm",
         "fee_floor_enabled", "fee_floor_base", "fee_floor_per_byte", "max_block_bytes")
SWAPPED = {"state_root_function": ("json", "trie")}
PAYLOAD = ("params", "swap", "to")
# Constants that are constants today and that no later change may hand to a vote.
PROTECTED = ("epoch_blocks", "weight_period_blocks", "delegation_unbonding_blocks", "report_window_blocks",
             "attestation_unbonding_blocks", "protocol_proposal_blocks", "protocol_exploration_blocks",
             "protocol_cooldown_blocks", "protocol_adoption_blocks", "treasury_proposal_blocks",
             "treasury_vote_blocks", "guardian_delay_blocks", "treasury_release_blocks", "protocol_bond",
             "treasury_bond", "backup_key_delay_blocks", "min_block_seconds", "behind_seconds", "declaration_blocks",
             "emergency_round_ms", "creations_per_block", "calls_per_block", "contract_bytes_per_block",
             "rescue_fee", "rescues_per_block", "emergency_min_block_seconds", "exit_delay_blocks")
CONSTANTS = tuple(name for name, _, _ in state.CONSTANTS.fields)


def _names(check) -> list[str]:
    return [name for name, _, _ in check.fields]


def _table(heading: str) -> list[str]:
    """The names a table of the document gives, under a heading of section 9."""
    part = DOCUMENT[DOCUMENT.index(f"\n#### {heading}\n"):]
    rows = part[part.index("|---"):].split("\n\n", 1)[0].splitlines()[1:]
    assert rows and all(re.fullmatch(r"\| `[a-z0-9_]+` \|.*\|", row) for row in rows), heading
    return [row.split("`")[1] for row in rows]


def _go_table(name: str) -> list[str]:
    """The names a table of the Go program gives."""
    start = GO.index(f"var {name} = ")
    block = GO[start:GO.index("\n}", start)]
    return re.findall(r'"([a-z0-9_]+)":\s*(?:required|optional)\(', block)


def _go_function(name: str) -> str:
    start = GO.index(f"\nfunc {name}(")
    return GO[start:GO.index("\n}\n", start)]


@pytest.fixture(scope="module")
def objects():
    """The accepted objects of the vectors, by their names, and the states whole blocks lead to."""
    vectors = sv.Vectors(NETWORK)
    for record in FILE["accepted"]:
        vectors.objects[record["name"]] = vectors.expand(record["object"])
    for record in FILE["transitions"]:
        if "name" in record:
            before, then = vectors.objects[record["from"]], record["then"]
            vectors.objects[record["name"]] = vectors.edited(before, then["remove"], then["set"])
    return vectors


def _states(objects) -> dict:
    return {name: value for name, value in objects.objects.items()
            if isinstance(value, dict) and "constants" in value and "parameters" in value}


# ---------------------------------------------------------------------------
# The two lists
# ---------------------------------------------------------------------------

def test_the_list_of_what_a_vote_changes_is_closed():
    """Nine parameters and one swap, in the module, in the reference, in the
    Go program and in the document: the same names everywhere."""
    assert _names(schemas.PARAMETERS) == _names(state.STATE_PARAMETERS) == list(VOTED)
    assert _names(sch.PARAMETERS) == _names(sch.STATE_PARAMETERS) == list(VOTED)
    assert sorted(_go_table("someParameters")) == sorted(_go_table("theParameters")) == sorted(VOTED)
    assert _table("Parameters") == _table("State parameters") == list(VOTED)
    assert _names(schemas.PROTOCOL_PAYLOAD) == _names(sch.PROTOCOL_PAYLOAD) == list(PAYLOAD)
    assert _table("Protocol payload") == list(PAYLOAD)
    assert sorted(_go_table("aProtocolPayload")) == sorted(PAYLOAD)
    # A swap names one function, and no other member of a state.
    for target in ("state_root_function", "parameters", "constants", "guardians", "treasury_address", *CONSTANTS):
        payload = {"swap": target, "to": "json"}
        for check in (lambda: schemas.PROTOCOL_PAYLOAD(payload, NETWORK),
                      lambda: sch.PROTOCOL_PAYLOAD.check(payload, sch.Context(NETWORK), "")):
            if target in SWAPPED:
                check()
            else:
                with pytest.raises((schemas.Refused, sch.Refused)):
                    check()
    assert 'optional(oneOf("state_root_function"))' in GO
    # No name that a vote changes is a number of blocks or of seconds: a delay is a constant.
    assert not [name for name in VOTED + tuple(SWAPPED) if name.endswith(("_blocks", "_seconds", "_levels"))]


def test_no_constant_is_a_name_a_proposal_can_change(objects):
    """The test of the protected parameters. It reads the list of the
    constants wherever it is written, and looks for each name wherever a
    proposal is given a name it can change."""
    assert len(CONSTANTS) == len(set(CONSTANTS)) >= 27
    assert _names(sch.CONSTANTS) == _table("Constants") == list(CONSTANTS)
    assert sorted(_go_table("theConstants")) == sorted(CONSTANTS)
    # A constant never leaves the list: these twenty seven are there, the period of the weights, the window of the
    # reports, the wait of a backup key, the least time between two blocks, how far behind its clock a first proposal
    # may be dated, the two numbers of the emergency and the bounds of the creations and the calls of a block and of
    # what they add to the contracts among them.
    assert set(PROTECTED) <= set(CONSTANTS) and len(PROTECTED) == 27
    assert {"weight_period_blocks", "report_window_blocks", "backup_key_delay_blocks", "min_block_seconds",
            "behind_seconds", "declaration_blocks", "emergency_round_ms", "creations_per_block", "calls_per_block",
            "contract_bytes_per_block", "rescue_fee", "rescues_per_block",
            "emergency_min_block_seconds"} <= set(CONSTANTS)
    changeable = {
        "the parameters of a proposal, in kern.schemas": _names(schemas.PARAMETERS),
        "the parameters of a state, in kern.state": _names(state.STATE_PARAMETERS),
        "the fields of a protocol payload": _names(schemas.PROTOCOL_PAYLOAD),
        "what a proposal swaps": list(SWAPPED),
        "the parameters of the reference": _names(sch.PARAMETERS) + _names(sch.STATE_PARAMETERS),
        "the protocol payload of the reference": _names(sch.PROTOCOL_PAYLOAD),
        "the parameters of the Go program": _go_table("someParameters") + _go_table("theParameters"),
        "the protocol payload of the Go program": _go_table("aProtocolPayload"),
        "the tables of the document": _table("Parameters") + _table("State parameters") + _table("Protocol payload"),
    }
    for where, names in changeable.items():
        assert names and not set(names) & set(CONSTANTS), where
    # The two tables of a state share no name, in every state of the vectors and in every genesis.
    states = _states(objects)
    assert len(states) >= 15
    for name, value in states.items():
        assert tuple(value["constants"]) == CONSTANTS and tuple(value["parameters"]) == VOTED, name
    assert not set(sch.rules()) & set(CONSTANTS)


def test_a_proposal_that_names_a_constant_is_refused(objects):
    """By the schema of a transaction, in the module and in the reference:
    a constant is not a field of `params`, alone or beside a parameter,
    and not something to swap. The same proposal with a parameter in its
    place is accepted, so the name is what refuses it."""
    first = objects.objects["state_first"]
    base = next(value for value in objects.objects.values()
                if isinstance(value, dict) and value.get("kind") == "governance_propose"
                and value["params"]["track"] == "protocol" and "params" in value["params"]["payload"])

    def proposing(payload: dict) -> dict:
        return {**base, "params": {**base["params"], "payload": payload}}

    def verdicts(tx: dict) -> tuple[str, str]:
        try:
            schemas.check("transaction", tx, NETWORK)
            mine = "accepted"
        except schemas.Refused as refusal:
            mine = refusal.rule
        return mine, sch.verdict("transaction", tx, NETWORK)

    assert verdicts(base) == ("accepted", "accepted")
    for name in VOTED:
        value = first["parameters"][name]
        assert verdicts(proposing({"params": {name: value}})) == ("accepted", "accepted"), name
    for name in CONSTANTS:
        value = first["constants"][name]
        assert verdicts(proposing({"params": {name: value}})) == ("unknown_field", "unknown_field"), name
        assert verdicts(proposing({"params": {"i_max_ppm": 60_000, name: value}})) == ("unknown_field",) * 2, name
        assert verdicts(proposing({"swap": name, "to": "json"})) == ("bad_text", "bad_text"), name
        assert verdicts(proposing({"swap": "state_root_function", "to": "json", name: value})) == \
            ("unknown_field",) * 2, name
        # Nor is it a field of a proposal next to its payload, or of a transaction.
        assert verdicts({**base, "params": {**base["params"], name: value}}) == ("unknown_field",) * 2, name
        assert verdicts({**base, name: value}) == ("unknown_field",) * 2, name
    # A state does not hold such a proposal either, whatever recorded it.
    full = objects.objects["state_full"]
    held = next(position for position, proposal in enumerate(full["governance"]["protocol"])
                if "params" in proposal["payload"])
    for name in CONSTANTS:
        changed = copy.deepcopy(full)
        changed["governance"]["protocol"][held]["payload"] = {"params": {name: full["constants"][name]}}
        with pytest.raises(schemas.Refused) as refusal:
            state.check("state", changed, NETWORK)
        assert refusal.value.rule == "unknown_field" == sch.verdict("state", changed, NETWORK), name
    state.check("state", full, NETWORK)


# ---------------------------------------------------------------------------
# No block changes a constant
# ---------------------------------------------------------------------------

class Fixed(dict):
    """A table of constants that refuses to be written. The module applies
    a block to a copy of the state it is given, and the copy of this table
    is one of these too: a write to the constants of a state, under
    whatever name the table was taken, fails the test that applied the
    block."""

    def _refuse(self, *given, **named):
        raise AssertionError("a block writes a constant of its state")

    __setitem__ = __delitem__ = __ior__ = clear = pop = popitem = setdefault = update = _refuse

    def __deepcopy__(self, memo):
        return Fixed(self)


def _fixed(value: dict) -> dict:
    """A state whose table of constants refuses to be written."""
    return {**value, "constants": Fixed(value["constants"])}


def test_a_table_of_constants_that_refuses_to_be_written(objects):
    """The table the tests below give to the module: it reads like the
    table of a state, a copy of it is the same thing, and every way of
    writing a table fails."""
    first = objects.objects["state_first"]
    fixed = _fixed(first)
    assert fixed == first and fixed["constants"]["epoch_blocks"] == first["constants"]["epoch_blocks"]
    assert tuple(fixed["constants"]) == CONSTANTS and "constants" not in vars(Fixed)
    state.check("state", fixed, NETWORK)
    assert state.state_root(NETWORK, fixed) == state.state_root(NETWORK, first)
    for copied in (copy.deepcopy(fixed), copy.deepcopy(dict(fixed)), sv.copy(fixed)):
        assert copied == first and type(copied["constants"]) in (Fixed, dict)
    assert type(copy.deepcopy(dict(fixed))["constants"]) is Fixed      # what the module does to the state it is given
    table = fixed["constants"]
    writes = (lambda: table.__setitem__("epoch_blocks", 1), lambda: table.__delitem__("epoch_blocks"),
              lambda: table.update(epoch_blocks=1), lambda: table.update({"min_block_seconds": 1}),
              lambda: table.pop("epoch_blocks"), lambda: table.popitem(), lambda: table.clear(),
              lambda: table.setdefault("another", 1), lambda: table.__ior__({"epoch_blocks": 1}))
    for write in writes:
        with pytest.raises(AssertionError, match="a block writes a constant"):
            write()
    assert table == first["constants"]
    # A block that is applied to such a state leads to a state that still holds the table: nothing replaced it.
    first_block = next(record for record in FILE["transitions"] if record.get("name") == "after_first")["block"]
    block = objects.expand(first_block)
    for engine in (functools.partial(transition.transition_verified_by, sv.FILLERS), sch.transition):
        after = engine(NETWORK, fixed, block)
        assert after["valid"] and type(after["state"]["constants"]) is Fixed and type(fixed["constants"]) is Fixed


def test_no_block_changes_a_constant(objects):
    """Every whole block of the vectors, applied by the module to a state
    whose table of constants refuses to be written."""
    changed_parameters = swapped = applied = 0
    for record in FILE["transitions"]:
        before, block = objects.objects[record["from"]], objects.expand(record["block"])
        fixed = _fixed(before)
        answer = transition.apply_verified_by(sv.FILLERS, NETWORK, fixed, block, sch.Said(record.get("language", {})))
        assert fixed["constants"] == before["constants"], record["why"]         # what it was given has not moved either
        if "rule" in record:
            assert answer == {"valid": False, **{name: record[name] for name in ("rule", "at") if name in record}}
            continue
        then = record["then"]
        assert not [path for path in list(then["set"]) + then["remove"] if path.split(".")[0] == "constants"]
        after = objects.edited(before, then["remove"], then["set"])
        assert answer["valid"] and answer["state"] == after, record["why"]
        assert answer["state"]["constants"] == after["constants"] == before["constants"], record["why"]
        assert tuple(answer["state"]["constants"]) == CONSTANTS and type(answer["state"]["constants"]) is Fixed
        changed_parameters += answer["state"]["parameters"] != before["parameters"]
        swapped += answer["state"]["state_root_function"] != before["state_root_function"]
        applied += 1
    # The same blocks do change what a vote changes, when a proposal is activated: parameters in three of them,
    # the function of the root in a fourth. The two tables of a state are not treated alike.
    assert (applied, changed_parameters, swapped) == (48, 3, 1)
    # Deciding proposals gives parameters and a function, and no constant: an activated proposal has nowhere
    # to write one. Were a state to hold a proposal that names a constant, past every schema, its value would
    # land among the parameters, where the schema of a state refuses it, and the constants would not move.
    first = objects.objects["state_first"]
    before = {"parameters": first["parameters"], "state_root_function": first["state_root_function"], "treasury": 0,
              "protocol_bond": first["constants"]["protocol_bond"],
              "treasury_bond": first["constants"]["treasury_bond"]}
    for engine in (transition.decide, sch.decide):
        for name in CONSTANTS:
            forged = {"payload": {"params": {name: first["constants"][name] + 1}}, "passes": True}
            answer = engine(before, [forged], [])
            assert set(answer) == {"protocol", "treasury", "parameters", "state_root_function", "treasury_holds",
                                   "burned"}
            assert answer["parameters"] == {**first["parameters"], name: first["constants"][name] + 1}
            with pytest.raises(schemas.Refused, match="unknown_field"):
                state.STATE_PARAMETERS(answer["parameters"], NETWORK)


# A value for each parameter, which no state of the vectors holds for it.
ANOTHER = {"i_min_ppm": 1, "i_max_ppm": 999_999, "target_staking_ratio_ppm": 123_456, "target_block_time_ms": 2_000,
           "treasury_share_ppm": 7, "fee_floor_enabled": True, "fee_floor_base": 11, "fee_floor_per_byte": 7,
           "max_block_bytes": 131_072}


def test_a_vote_changes_what_it_names_and_no_constant(objects):
    """A whole block for each name a vote changes: the nine parameters, one
    at a time, then all of them at once, and the swap. The block is the
    one of the vectors that activates a protocol proposal, at level 1,200;
    what that proposal carries is replaced in the state. The module and
    the reference lead to the same state: the parameter that is named has
    its new value, no other one moves, and the table of constants, which
    refuses to be written, is as the genesis fixed it."""
    record = next(record for record in FILE["transitions"] if record.get("name") == "after_due")
    due, block = objects.objects[record["from"]], objects.expand(record["block"])
    language = record.get("language", {})
    plain = transition.transition_verified_by(sv.FILLERS, NETWORK, due, block, sch.Said(language))
    activated = [proposal["proposal_id"] for proposal in plain["state"]["governance"]["protocol"]
                 if proposal["phase"] == "activated" and proposal["ended_at"] == block["header"]["level"]]
    assert plain["valid"] and len(activated) == 1 and set(ANOTHER) == set(VOTED)
    place = next(position for position, proposal in enumerate(due["governance"]["protocol"])
                 if proposal["proposal_id"] == activated[0])
    function = next(to for to in SWAPPED["state_root_function"] if to != due["state_root_function"])
    cases = [{"params": {name: ANOTHER[name]}} for name in VOTED]
    cases += [{"params": dict(ANOTHER)}, {"swap": "state_root_function", "to": function},
              {"swap": "state_root_function", "to": function, "params": {"fee_floor_per_byte": 9}}]
    named: set[str] = set()
    for payload in cases:
        value = copy.deepcopy(due)
        value["governance"]["protocol"][place]["payload"] = payload
        state.check("state", value, NETWORK)
        fixed = _fixed(value)
        mine = transition.transition_verified_by(sv.FILLERS, NETWORK, fixed, block, sch.Said(language))
        assert mine["valid"] and mine == sch.transition(NETWORK, value, block, sch.Said(language)), payload
        after = mine["state"]
        state.check("state", after, NETWORK)
        # What the vote names has moved, and nothing else of the two tables.
        changes = payload.get("params", {})
        assert all(value["parameters"][name] != new for name, new in changes.items()), payload
        assert after["parameters"] == {**value["parameters"], **changes}, payload
        assert after["state_root_function"] == payload.get("to", value["state_root_function"]), payload
        assert ("to" in payload) == (after["state_root_function"] != value["state_root_function"])
        assert after["constants"] == value["constants"] == due["constants"] == fixed["constants"], payload
        assert type(after["constants"]) is Fixed and tuple(after["constants"]) == CONSTANTS
        named |= set(changes) | ({payload["swap"]} if "swap" in payload else set())
    assert named == set(VOTED) | set(SWAPPED) and len(cases) == len(VOTED) + 3


# ---------------------------------------------------------------------------
# The text of the module: what it writes, and what it does with the constants
# ---------------------------------------------------------------------------

# The methods that change the table they are called on.
MUTATORS = frozenset({"append", "extend", "insert", "remove", "pop", "popitem", "clear", "update", "setdefault", "sort",
                      "reverse", "add", "discard", "__setitem__", "__delitem__", "__ior__"})
# The names under which the module holds a whole state that it writes, with the members it writes there. A
# function that is given `tables` is given a state, or the few tables of one that it reads and writes.
WHOLE = {"state": {"total_supply", "parameters", "state_root_function"},
         "new": {"level", "total_supply", "consensus_set", "previous_consensus_set", "draw_seed", "draw_bits",
                 "draw_weights",
                 "consensus_slashes", "governance", "regimes", "schemes"},
         "tables": {"delegations", "delegation_unbonding", "consensus_slashes", "pending_slashes"}}
# The other tables the module writes, under the names its functions give them. A write to a table of any
# other name fails the test below: the name is to be added here, once what it holds has been looked at.
TABLES = frozenset({
    "table", "nonces", "registry", "mine",                                      # amounts, nonces, the key registry
    "attestations", "attestation", "named",                                     # attestations and contracts
    "proposals", "proposal", "votes", "payments", "payment", "waiting", "doubles",          # proposals, payments
    "validator", "weight", "delegated", "holding", "tranche",                   # stakes, weights, delegations
    "index", "rows", "levels", "until", "answering",                            # who backs whom, for one block
    "taken", "cut_off", "entry",                                                # what a slash takes, and one that waits
    "failed", "did", "decided", "protocol_phases", "treasury_phases", "bitten",             # what is given
    "said", "self",                                                             # what the language said
    "record",                             # the record of an emergency (9.16): kern/emergency.py writes its entries
})
# The functions that are handed the table of constants: they read it. `cadence` reads one member of it, which
# the test of the moment of a block holds below, `interval_of` one of two, and `_too_many` the two bounds of the
# creations and the calls.
READERS = frozenset({"kern_state.phase_ends", "kern_state.phase_window", "_govern", "_governing_rule", "cadence",
                     "cadence_of",
                     "interval_of", "_too_many",
                     # the waits, the window of the reports and the snapshot of the weights
                     "kern_state.matures_at", "kern_state.last_snapshot", "kern_state.counted", "kern_state.weighs",
                     "kern_state.weighed", "kern_state.still_held", "backers.answer",
                     "_stake", "_report", "_bites", "_matured", "_release"})
# What changes a table without a write that can be read in the text.
HIDDEN = frozenset({"setattr", "delattr", "getattr", "exec", "eval", "compile", "vars", "globals", "locals",
                    "__import__"})


def _tree(source: str) -> tuple[ast.AST, dict]:
    tree = ast.parse(source)
    return tree, {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}


def _path(node: ast.AST) -> tuple[str, tuple]:
    """Where an expression leads: the name it starts from, and the members
    taken on the way. A member that is not written as a text is `*`."""
    members: list = []
    while isinstance(node, (ast.Subscript, ast.Attribute)):
        if isinstance(node, ast.Attribute):
            members.append("." + node.attr)
        else:
            members.append(node.slice.value if isinstance(node.slice, ast.Constant) else "*")
        node = node.value
    return (node.id if isinstance(node, ast.Name) else "an expression"), tuple(reversed(members))


def _writes(source: str) -> list[tuple[int, str, tuple]]:
    """Every write of a source: its line, the name its target starts from,
    and the members on the way. A write is an assignment or a deletion
    under a table, or a call of a method that changes a table."""
    found = []
    for node in ast.walk(ast.parse(source)):
        targets: list[ast.AST] = []
        if isinstance(node, ast.Assign):
            targets = [part for target in node.targets
                       for part in (target.elts if isinstance(target, (ast.Tuple, ast.List)) else [target])]
        elif isinstance(node, (ast.AugAssign, ast.AnnAssign, ast.For, ast.comprehension)):
            targets = [node.target]
        elif isinstance(node, ast.Delete):
            targets = list(node.targets)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in MUTATORS:
            found.append((node.lineno, *_path(node.func.value)))
        found += [(target.lineno, *_path(target)) for target in targets
                  if isinstance(target, (ast.Subscript, ast.Attribute))]
    return sorted(found)


def _unknown_writes(source: str) -> list[str]:
    """The writes of a source whose target is not a table the module is
    known to write, or that pass through a table of constants."""
    unknown = []
    for line, start, members in _writes(source):
        known = start in TABLES or (start in WHOLE and members[:1] and members[0] in WHOLE[start])
        if not known or "constants" in members:
            unknown.append(f"line {line}: {start}" + "".join(f"[{member!r}]" for member in members))
    return unknown


def _loose_states(source: str) -> list[str]:
    """The places where a source holds a whole state otherwise than by the
    name of one of its members, or whole: a member taken by a name that is
    computed, a method called on the state, a loop over it. A function may
    give the state it has made."""
    tree, parent = _tree(source)
    members = set(_names(state.STATE))
    loose = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in ("state", "new") and isinstance(node.ctx, ast.Load):
            above = parent[node]
            by_member = (isinstance(above, ast.Subscript) and above.value is node
                         and isinstance(above.slice, ast.Constant) and above.slice.value in members)
            whole = (isinstance(above, ast.Call) and node in above.args) or isinstance(above, (ast.Dict, ast.Return))
            if not (by_member or whole):
                loose.append(f"line {node.lineno}: {ast.unparse(above)[:70]}")
    return loose


def _bound_to(node: ast.AST, parent: dict) -> str | None:
    """The name a value is given by the assignment it stands in, if it stands in one."""
    above, value = parent[node], node
    if isinstance(above, ast.Tuple) and isinstance(parent[above], ast.Assign):
        place, value, above = above.elts.index(node), above, parent[above]
        target = above.targets[0] if len(above.targets) == 1 else None
        if not (isinstance(target, ast.Tuple) and len(target.elts) == len(value.elts) and above.value is value):
            return None
        target = target.elts[place]
    elif isinstance(above, ast.Assign) and above.value is node and len(above.targets) == 1:
        target = above.targets[0]
    else:
        return None
    return target.id if isinstance(target, ast.Name) else None


def _constants_not_read(source: str) -> list[str]:
    """The places where a source does anything else with a table of
    constants than read a member of it: the table taken under another
    name, written, looped over, or handed to a function that is not known
    to read it."""
    tree, parent = _tree(source)

    def read(node: ast.AST) -> bool:
        above = parent[node]
        return isinstance(above, ast.Subscript) and above.value is node and isinstance(above.ctx, ast.Load)

    wrong = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant) and node.slice.value == "constants":
            fine = read(node) or _bound_to(node, parent) == "constants"
        elif isinstance(node, ast.Name) and node.id in ("constants", "bonds") and isinstance(node.ctx, ast.Load):
            above = parent[node]
            handed = isinstance(above, ast.Call) and node in above.args and ast.unparse(above.func) in READERS
            fine = read(node) or handed
        else:
            continue
        if not fine:
            wrong.append(f"line {node.lineno}: {ast.unparse(parent[node])[:70]}")
    return wrong


# What a reviewer wrote into the module to see whether a test would say so: a vote that rewrites a constant,
# the table being taken under a name that is computed. And other ways of reaching the same table.
REACHES = (
    'fixed = state[next(name for name in state if name.startswith("const"))]\n'
    'fixed["min_block_seconds"] = max(1, settled["parameters"]["target_block_time_ms"] // 1000)',
    'if "fee_floor_per_byte" in proposal["payload"].get("params", {}):\n'
    '    fixed = state[next(name for name in state if name.startswith("const"))]\n'
    '    fixed["min_block_seconds"] = 1 + proposal["payload"]["params"]["fee_floor_per_byte"]',
    'state["constants"]["epoch_blocks"] = 1', 'constants["min_block_seconds"] += 1',
    'del new["constants"]["treasury_bond"]', 'new["constants"].update(payload)', 'a, constants["x"] = 1, 2',
    'constants.pop("x")', 'new["constants"] = {}',
    'state["parameters"], state["constants"] = settled["parameters"], settled["constants"]',
    'weight = new["constants"]\nweight["stake"] = 1', 'table = constants\ntable["epoch_blocks"] = 1',
    '_move(constants, "min_block_seconds", 1)', '_move(state["constants"], "min_block_seconds", 1)',
    'for name in constants:\n    pass', 'validator = list(state.values())[12]\nvalidator["stake"] = 1',
    'named = state.get("constants")\nnamed["revoked_at"] = 1', 'setattr(state, "constants", {})',
    'vars(new)["constants"] = {}', 'mine = [new[name] for name in new]\nmine[12]["x"] = 1',
    'bonds["protocol_bond"] = 0', 'other = dict(new)\nother["constants"]["epoch_blocks"] = 1',
)
READS = (
    'period = constants["epoch_blocks"]', 'new = copy.deepcopy(dict(state))',
    'balances, constants = new["balances"], new["constants"]', 'level, constants = state["level"], state["constants"]',
    'if level % state["constants"]["epoch_blocks"] == 0:\n    pass', 'bond = bonds[track + "_bond"]',
    'ends = kern_state.phase_ends("treasury", proposal, constants)', '_govern(network_id, state, constants, level, tx)',
    'state["parameters"], state["state_root_function"] = settled["parameters"], settled["state_root_function"]',
    'new["level"] = level', 'table[holder] = now', 'tables["delegations"][sender] = mine',
    'return {"valid": True, "state": new, "failed": failed}', 'minted = reward(new, proposer)',
    'constants, header = state["constants"], final_block["block"]["header"]', 'cadence(constants, parent, header)',
    'cadence_of(regime, constants, parent, header)',
)


def _faults(source: str) -> list[str]:
    tree = ast.parse(source)
    hidden = sorted({node.id for node in ast.walk(tree) if isinstance(node, ast.Name)} & HIDDEN)
    return _unknown_writes(source) + _loose_states(source) + _constants_not_read(source) + hidden


def test_the_module_writes_only_the_tables_it_is_known_to_write():
    """The text of the module, read three ways. Every write goes to a table
    of a known name, and for a whole state to a member the module is known
    to write: `constants` is not one. A whole state is held by the names
    of its members, never by a name that is computed. And the table of
    constants, wherever it is taken, is only read. The three together see
    what the search for one name did not: a table taken under another
    name."""
    source = (ROOT / "kern" / "transition.py").read_text(encoding="utf-8")
    assert _faults(source) == []
    # What the lists hold is what the module writes, and no more: a name that is listed is a name it writes.
    written = _writes(source)
    assert {start for _, start, _ in written} == TABLES | set(WHOLE)
    for name, members in WHOLE.items():
        assert {path[0] for _, start, path in written if start == name} == members <= set(_names(state.STATE)), name
    assert "constants" not in TABLES | set(WHOLE) and not {"constants", "bonds", "fixed"} & TABLES
    assert all("constants" not in members for members in WHOLE.values())
    assert ("state", ("parameters",)) in {(start, path) for _, start, path in written}  # a vote does replace parameters
    # The table of constants is taken from a state in seventeen places, each time under its own name. One is the
    # opening of a block, one the question whether it takes a snapshot, two the rescue of an account and its price,
    # one the weights that a snapshot takes, one what the start of an emergency cancels, one a slash that does not
    # wait, one what the next block would do of reports of two votes, one the judging of a final block, which hands
    # it to `cadence_of`, one the count of the votes for the exit, one the bonds of a proposal that pays no floor, and
    # two read the bounds of the creations and the calls of a block, in `transition` and in a building.
    tree, parent = _tree(source)
    taken = [node for node in ast.walk(tree) if isinstance(node, ast.Subscript)
             and isinstance(node.slice, ast.Constant) and node.slice.value == "constants"]
    assert len(taken) == 17 and {_bound_to(node, parent) for node in taken} == {"constants"}
    # Each way of reaching the table of constants is seen, the two a reviewer tried first; a read is not.
    for reach in REACHES:
        assert _faults(reach), reach
    for read in READS:
        assert _faults(read) == [], read
    assert len(_faults(REACHES[0])) >= 3 and len(_faults(REACHES[1])) >= 3


# ---------------------------------------------------------------------------
# The moment of a block reads the constants, and nothing else
# ---------------------------------------------------------------------------

class Read(dict):
    """A table that remembers what is read of it."""

    def __init__(self, *given, **named) -> None:
        super().__init__(*given, **named)
        self.read: list[str] = []

    def __getitem__(self, name):
        self.read.append(name)
        return super().__getitem__(name)

    def get(self, name, default=None):
        self.read.append(name)
        return super().get(name, default)

    def __contains__(self, name) -> bool:
        self.read.append(name)
        return super().__contains__(name)

    def __iter__(self):
        self.read.append("every name")
        return super().__iter__()

    def keys(self):
        self.read.append("every name")
        return super().keys()

    def values(self):
        self.read.append("every value")
        return super().values()

    def items(self):
        self.read.append("every value")
        return super().items()


def _function(source: str, name: str) -> ast.FunctionDef:
    return next(node for node in ast.parse(source).body if isinstance(node, ast.FunctionDef) and node.name == name)


def _reads(function: ast.FunctionDef) -> tuple[set, set, set]:
    """The names a function reads, the members it reads by name, and what it calls."""
    body = function.body[1:] if ast.get_docstring(function) else function.body
    names, members, calls = set(), set(), set()
    for statement in body:
        for node in ast.walk(statement):
            if isinstance(node, ast.Name):
                names.add(node.id)
            elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
                members.add((ast.unparse(node.value), node.slice.value))
            elif isinstance(node, (ast.Call, ast.Attribute)):
                calls.add(ast.unparse(node))
    return names, members, calls


def test_the_moment_of_a_block_reads_the_constants_and_nothing_else(objects):
    first = objects.objects["state_first"]
    constants, parameters = first["constants"], first["parameters"]
    paired = [record for record in FILE["cadences"] if "parent" in record]
    assert len(paired) >= 10 and tuple(constants) == CONSTANTS
    for engine in (transition.cadence, sch.cadence):
        assert tuple(inspect.signature(engine).parameters) == ("constants", "parent", "header")
        for record in paired:
            parent, header = objects.expand(record["parent"]), objects.expand(record["header"])
            answer = engine(record["constants"], parent, header)
            assert answer == record.get("rule")
            # What it reads: one constant, and the moment of each of the two blocks.
            whole = {**constants, **record["constants"]}
            read = Read(whole), Read(parent), Read(header)
            assert engine(*read) == answer
            assert [sorted(set(table.read)) for table in read] == [["min_block_seconds"], ["timestamp"], ["timestamp"]]
            # Whatever else the three tables hold, the answer is the same: every other constant moved, every
            # other field of the two headers replaced by that of the other.
            moved = {name: value + (name != "min_block_seconds") for name, value in whole.items()}
            assert engine(moved, {**header, "timestamp": parent["timestamp"]},
                          {**parent, "timestamp": header["timestamp"]}) == answer
            assert engine({"min_block_seconds": whole["min_block_seconds"]}, {"timestamp": parent["timestamp"]},
                          {"timestamp": header["timestamp"]}) == answer
        # It is not given the parameters, and cannot take one for the constant: no parameter has its name.
        with pytest.raises(KeyError, match="min_block_seconds"):
            engine(parameters, {"timestamp": 0}, {"timestamp": 1})
        # The least time between two blocks is the constant, to the second, whatever the constant is.
        for least in (1, 2, 5, 60, 86_400, 2**32 - 1):
            for dated in (0, 1_794_000_000, 2**63 - 1 - least):
                table = {**constants, "min_block_seconds": least}
                assert engine(table, {"timestamp": dated}, {"timestamp": dated + least - 1}) == "too_soon"
                assert engine(table, {"timestamp": dated}, {"timestamp": dated + least}) is None
                assert engine(table, {"timestamp": dated}, {"timestamp": dated + least + 1}) is None
        # No parameter moves it: `target_block_time_ms` is what the issuance assumes, and not a rule of a block.
        for name in VOTED:
            moved = (not parameters[name]) if name == "fee_floor_enabled" else parameters[name] * 2 + 1
            other = {**parameters, name: moved}
            changed = {**first, "parameters": other}
            assert engine(changed["constants"], {"timestamp": 100}, {"timestamp": 100}) == "too_soon"
            assert engine(changed["constants"], {"timestamp": 100},
                          {"timestamp": 100 + constants["min_block_seconds"]}) is None
    # In the source of the module: three names, three members, no call, and so no clock.
    source = (ROOT / "kern" / "transition.py").read_text(encoding="utf-8")
    assert _reads(_function(source, "cadence")) == (
        {"constants", "parent", "header"},
        {("header", "timestamp"), ("parent", "timestamp"), ("constants", "min_block_seconds")}, set())
    # What a node does with its clock reads the moment of the block, the clock it is given and ten seconds
    # that are written in the module: no state, no parameter, no constant.
    assert _reads(_function(source, "ahead")) == ({"header", "clock", "CLOCK_SECONDS"}, {("header", "timestamp")},
                                                  set())
    assert transition.CLOCK_SECONDS == sch.CLOCK_SECONDS == 10 and "const clockSeconds = 10\n" in GO
    read = Read(objects.expand(paired[0]["header"]))
    transition.ahead(read, 0)
    assert read.read == ["timestamp"]
    # What a validator does with the block of a first proposal reads one constant, the moment of the block and
    # the clock it is given: no state, no parameter, and no other constant.
    assert _reads(_function(source, "behind")) == (
        {"constants", "header", "clock"}, {("header", "timestamp"), ("constants", "behind_seconds")}, set())
    for engine in (transition.behind, sch.behind):
        assert tuple(inspect.signature(engine).parameters) == ("constants", "header", "clock")
        table, read = Read(constants), Read(objects.expand(paired[0]["header"]))
        engine(table, read, 0)
        assert (table.read, read.read) == (["behind_seconds"], ["timestamp"])
        with pytest.raises(KeyError, match="behind_seconds"):
            engine(parameters, {"timestamp": 0}, 1)
        for most in (1, 30, 86_400, 2**32 - 1):
            for dated in (0, 1_794_000_000, 2**63 - 1 - most):
                table = {**constants, "behind_seconds": most}
                assert engine(table, {"timestamp": dated}, dated + most) is False
                assert engine(table, {"timestamp": dated}, dated + most + 1) is True
    assert not [name for name in VOTED + CONSTANTS + tuple(SWAPPED) if "clock" in name or "ahead" in name]
    # In the Go program: the same three members, and the constant by its name.
    rule = _go_function("cadenceRule")
    assert sorted(re.findall(r'(\w+)\["(\w+)"\]', rule)) == [
        ("constants", "min_block_seconds"), ("header", "timestamp"), ("parent", "timestamp")]
    assert sorted(re.findall(r'(\w+)\["(\w+)"\]', _go_function("aheadOf"))) == [("header", "timestamp")]
    assert sorted(re.findall(r'(\w+)\["(\w+)"\]', _go_function("behindOf"))) == [
        ("constants", "behind_seconds"), ("header", "timestamp")]
    for function in (rule, _go_function("aheadOf"), _go_function("behindOf")):
        assert "parameters" not in function and "time." not in function
    assert '"time"' not in GO[:GO.index("\nfunc ")]             # the Go program reads no clock at all


def test_the_document_says_which_numbers_no_proposal_changes():
    constants = DOCUMENT[DOCUMENT.index("\n#### Constants\n"):DOCUMENT.index("\n### 9.13 ")]
    assert "A network fixes these numbers at its genesis and never changes them: no proposal of structure " \
           "version 1 can." in constants
    assert "`target_block_time_ms`, a parameter, is what the issuance assumes of it" in constants
    moment = DOCUMENT[DOCUMENT.index("\n#### The moment of a block\n"):DOCUMENT.index("\n### 9.8 ")]
    for sentence in (
            "It reads two headers and one constant of the network, `min_block_seconds`, which the genesis fixes and "
            "which is 1 at least (section 9.12).",
            "The 10 seconds are neither a parameter nor a constant: they are written here, the same for every node, "
            "and no proposal changes them."):
        assert sentence in moment, sentence
    parameters = DOCUMENT[DOCUMENT.index("\n#### State parameters\n"):DOCUMENT.index("\n#### Constants\n")]
    assert "A protocol proposal that is activated replaces the values it names." in parameters
    # Every constant has its row, and the row of no parameter names a constant.
    for name in CONSTANTS:
        assert f"\n| `{name}` | " in constants and f"`{name}`" not in parameters, name
