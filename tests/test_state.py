# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""kern.state against the vectors and the reference of structure version 1.

kern.state holds the state of structure version 1, sections 9.12 to 9.15
of docs/api-stability.md: what a state is and the rules that tie its
tables together, the accounts of the state trie, the key registry, the
genesis and the block of level 0. It is written apart from
tests/schema_reference.py, the section as executable text, and does not
read it. Five things hold the two together here:

- the vectors of tests/vectors/kern/schemas.json: the accepted states,
  accounts and genesis with what the profile computes from each, the
  refused ones with the rule that refuses each, the mutations the file
  asks for, a genesis as a node reads it;
- the vectors of the note for the state root and the state trie, in
  tests/vectors/kern/profile.json;
- the tables of the reference, compared field by field;
- every rule taken out of the module in turn: a refused vector sees it;
- objects drawn at random, a few changes away from an accepted one: the
  module and the reference give the same answer, the rule and the place.

Nothing in the node uses the module (tests/test_crypto_inventory.py).
"""

from __future__ import annotations

import ast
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
from kern import keys, schemas, state

ROOT = Path(__file__).resolve().parent.parent
FILE = json.loads(sv.FILE.read_text(encoding="utf-8"))
NOTE = json.loads(ref.VECTORS.read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(FILE["network_id"])
NOTE_NETWORK = bytes.fromhex(NOTE["network_id"])
OTHER = bytes(range(0xC0, 0xE0))                # another network
KEPT = ("state", "account", "genesis")


def said(schema: str, value, network_id: bytes = NETWORK) -> tuple[str, str]:
    """What the module says of a value: `accepted`, or the rule that
    refuses it and the place it names."""
    try:
        state.check(schema, value, network_id)
    except state.Refused as refusal:
        return refusal.rule, refusal.where
    return "accepted", ""


def reference(schema: str, value, network_id: bytes = NETWORK) -> tuple[str, str]:
    """What the reference says of the same value."""
    try:
        sch.check(schema, value, network_id)
    except sch.Refused as refusal:
        return refusal.rule, refusal.where
    return "accepted", ""


@pytest.fixture(scope="module")
def read():
    """The file read as a second program reads it, directives carried out
    in the order of the file, and what it holds for the state."""
    vectors = sv.Vectors(NETWORK)
    kinds, accepted = {}, []
    for record in FILE["accepted"]:
        vectors.objects[record["name"]] = vectors.expand(record["object"])
        kinds[record["name"]] = record["schema"]
        if record["schema"] in KEPT:
            accepted.append((record, vectors.objects[record["name"]]))
    refused = []
    for record in FILE["refused"]:
        if "from" in record:
            schema = kinds[record["from"]]
            value = vectors.edited(vectors.objects[record["from"]], record.get("remove"), record.get("set"))
        else:
            schema, value = record["schema"], vectors.expand(record["object"])
        if schema in KEPT:
            refused.append((record, schema, value))
    texts = [(record, vectors.expand(record["text"]).encode("utf-8"))
             for record in FILE["accepted_texts"] + FILE["refused_texts"] if record["schema"] in KEPT]
    return {"accepted": accepted, "refused": refused, "texts": texts, "objects": vectors.objects, "vectors": vectors,
            "states": {record["name"]: value for record, value in accepted if record["schema"] == "state"}}


def _rules(table) -> list:
    """The rules a table of the module was built with: the very list its
    check reads, so that a rule taken out of it is a rule the check no
    longer applies."""
    cells = dict(zip(table.__code__.co_freevars, table.__closure__))
    return cells["rules"].cell_contents


def _tables() -> list:
    """The seventeen tables of the module, the genesis as the table that
    is checked once its network is read."""
    return [state._GENESIS if table is state.GENESIS else table for table in state.TABLES]


# ---------------------------------------------------------------------------
# What the module holds
# ---------------------------------------------------------------------------

def test_the_module_holds_the_three_schemas_and_the_two_limits_of_a_state():
    assert tuple(state.SCHEMAS) == KEPT
    assert [name for name in sch.SCHEMAS if sch.SCHEMAS[name] in (sch.STATE, sch.ACCOUNT, sch.GENESIS)] == list(KEPT)
    # The two limits of section 9.3 that bound a state, with their values.
    assert state.LIMITS == {"validators": 1_024, "guardians": 8}
    assert all(sch.LIMITS[name] == bound == FILE["limits"][name] for name, bound in state.LIMITS.items())
    # The seventeen tables of the chapter that describe what is kept, in the order of the section.
    assert [table.name for table in state.TABLES] == [table.name for table in sch.CHAPTER_2] and len(state.TABLES) == 17
    assert (state.PHASES["protocol"], state.PHASES["treasury"]) == (sch.PROTOCOL_PHASES, sch.TREASURY_PHASES)
    assert state.OVER == sch.OVER and state.LENGTHS == sch.PHASES and state.TRACKS == tuple(sch.PHASES)
    assert state.EMPTY_AT_FIRST == sch.EMPTY_AT_FIRST and state.ACCOUNT_TABLES == ref.ACCOUNT_MAPS
    assert state.KEY_BITS == ref.KEY_BITS == 384 and state.EMPTY == bytes(48)
    assert state.FIRST_PARENT == sch.FIRST_PARENT == "0" * 96
    # What is signed and what travels stays where it was: nine schemas, and none of these three.
    assert len(schemas.SCHEMAS) == 9 and not set(schemas.SCHEMAS) & set(state.SCHEMAS)
    assert not set(schemas.LIMITS) & set(state.LIMITS)


def _walk(theirs, mine, where: str, seen: list[str]) -> None:
    """One table of the reference against the same table of the module,
    then the tables it holds."""
    if isinstance(theirs, sch.Named):
        theirs = theirs.inner
    if isinstance(theirs, sch.Variants):
        assert list(theirs.variants) == list(mine.variants), where
        for name, variant in theirs.variants.items():
            _walk(variant, mine.variants[name], f"{where}[{name}]", seen)
    elif isinstance(theirs, sch.Obj):
        assert [(name, presence == "required") for name, _, presence in theirs.fields] == \
            [(name, required) for name, _, required in mine.fields], where
        seen.append(where)
        for (name, type_, _), (_, check, _) in zip(theirs.fields, mine.fields):
            _walk(type_, check, f"{where}.{name}", seen)
    elif isinstance(theirs, sch.List):
        _walk(theirs.item, mine.item, where + "[]", seen)
    elif isinstance(theirs, sch.Map):
        _walk(theirs.value, mine.item, where + "[]", seen)


def test_its_tables_are_the_tables_of_the_reference_field_by_field():
    """The names of the fields, their order and which ones are required,
    and for each table as many rules as the section has sentences. What a
    field may hold, and what a rule refuses, are compared by the vectors
    and by the objects drawn at random."""
    seen: list[str] = []
    for name in KEPT:
        _walk(sch.SCHEMAS[name], state.SCHEMAS[name], name, seen)
    assert len(seen) == len(set(seen)) == 44
    assert {"state.keys[][]", "state.governance.treasury[].payload.recipients[]",
            "genesis.state.constants"} <= set(seen)
    rules = {}
    for theirs, mine in zip(sch.CHAPTER_2, _tables()):
        assert [(name, presence == "required") for name, _, presence in theirs.fields] == \
            [(name, required) for name, _, required in mine.fields], theirs.name
        assert len(_rules(mine)) == len(theirs.rules), theirs.name
        rules[theirs.name] = len(theirs.rules)
    assert (rules["state"], rules["genesis"], rules["account"], sum(rules.values())) == (25, 4, 1, 41)
    assert (len(state.STATE.fields), len(state.CONSTANTS.fields), len(state.STATE_PARAMETERS.fields)) == (19, 13, 9)
    assert all(required for _, _, required in state.STATE.fields + state.STATE_PARAMETERS.fields)


def test_the_module_reads_neither_the_reference_nor_a_file():
    source = (ROOT / "kern" / "state.py").read_text(encoding="utf-8")
    imported: dict[str, set[str]] = {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.setdefault(alias.name, set())
        elif isinstance(node, ast.ImportFrom):
            imported.setdefault("." * node.level + (node.module or ""), set()).update(a.name for a in node.names)
    assert set(imported) == {"__future__", "typing", ".", ".nesting", ".schemas"}
    assert imported["."] == {"keys", "schemas"} and imported[".nesting"] == {"json_depth"}
    assert "open(" not in source and "import_module" not in source and "__import__" not in source
    assert "schema_reference" not in source and "schema_vectors" not in source and "profile_reference" not in source
    assert source.isascii()


# ---------------------------------------------------------------------------
# The vectors of the section
# ---------------------------------------------------------------------------

def test_every_accepted_object_is_accepted_with_what_the_profile_computes_from_it(read):
    assert Counter(record["schema"] for record, _ in read["accepted"]) == {"state": 23, "account": 3, "genesis": 5}
    for record, value in read["accepted"]:
        schema, name = record["schema"], record["name"]
        assert said(schema, value) == ("accepted", ""), name
        assert len(keys.canonical_json(value)) == record["bytes"], name
        if schema == "state":
            assert state.state_root(NETWORK, value).hex() == record["state_root"], name
            assert state.accounts_root(NETWORK, value).hex() == record["accounts_root"], name
            assert state.held(value) == value["total_supply"] == sch.held(value), name
        elif schema == "genesis":
            assert keys.canonical_json(state.first_header(value)).decode("utf-8") == record["hashed"], name
            assert state.first_block_hash(value).hex() == record["block_hash"], name
    # The accounts the file writes out for the state in which every table holds something.
    full = next(record for record, _ in read["accepted"] if record["name"] == "state_full")
    accounts = state.accounts(NETWORK, read["states"]["state_full"])
    assert accounts == full["accounts"] and list(accounts) == list(full["accounts"]) and len(accounts) == 11


def test_every_refused_object_is_refused_by_the_rule_the_file_names(read):
    assert Counter(schema for _, schema, _ in read["refused"]) == {"state": 121, "account": 5, "genesis": 26}
    rules: Counter = Counter()
    for record, schema, value in read["refused"]:
        rule, where = said(schema, value)
        assert rule == record["rule"], record["why"]
        assert (rule, where) == reference(schema, value), record["why"]
        rules[rule] += 1
    # Eight rules. The others are about bytes, about a signature, or about a size and a nesting no state has.
    assert set(rules) == set(schemas.RULES) - {"not_canonical", "too_deep", "too_long", "bad_signature"}
    assert rules["inconsistent"] == 104


def test_every_mutation_the_file_asks_for_gets_the_verdict_and_the_rule_of_the_reference(read):
    """Each member removed, each member replaced by a value of another
    type, a member added: refused, unless an optional member was removed.
    And the module names the rule and the place the reference names."""
    counts = {}
    for record, value in read["accepted"]:
        if "mutations" not in record:
            continue
        asked = record["mutations"]
        counts[record["name"]] = 0
        for change, path, changed in sv.mutations(value, asked["maps"], asked["free"]):
            rule, where = said(record["schema"], changed)
            expected = change == "remove" and path in asked["optional"]
            assert (rule == "accepted") == expected, (record["name"], change, path, rule)
            assert (rule, where) == reference(record["schema"], changed), (record["name"], change, path)
            counts[record["name"]] += 1
    assert counts == {"state_first": 191, "state_full": 724, "account": 8, "account_contract": 12, "genesis": 205}


def _rules_seen(read, small: int = 200_000) -> dict[tuple[str, str], int]:
    """Each rule of the module taken out in turn: how many refused vectors
    of ordinary size then get another answer than the file gives."""
    refused = [(record, schema, value) for record, schema, value in read["refused"] if record["bytes"] <= small]
    seen = {}
    for table in _tables():
        rules = _rules(table)
        for position in range(len(rules)):
            rule = rules.pop(position)
            try:
                seen[(table.name, rule.__name__)] = sum(said(schema, value)[0] != record["rule"]
                                                        for record, schema, value in refused)
            finally:
                rules.insert(position, rule)
    return seen


def test_every_rule_of_the_module_is_held_by_a_refused_vector(read):
    """A rule that ties members together is a line a state can cross
    without any of its tables being wrong. Each of the 41 rules, taken out
    of the module alone, lets through a vector the file refuses."""
    seen = _rules_seen(read)
    assert len(seen) == 41
    assert all(count >= 1 for count in seen.values()), {rule: count for rule, count in seen.items() if not count}
    # Every rule is back in its place.
    for record, schema, value in read["refused"]:
        assert said(schema, value)[0] == record["rule"], record["why"]


# ---------------------------------------------------------------------------
# A genesis read from outside
# ---------------------------------------------------------------------------

def _received(module, schema: str, data: bytes) -> tuple[str, str]:
    try:
        module.receive(schema, data, NETWORK)
    except module.Refused as refusal:
        return refusal.rule, refusal.where
    return "accepted", ""


def test_a_genesis_is_read_as_the_file_says(read):
    """Section 9.15: a genesis is read as a text is received, without a
    bound on its length. The nesting is measured on the bytes, then the
    encoding is canonical, then the object is of its schema."""
    assert [(record["schema"], record.get("rule", "accepted")) for record, _ in read["texts"]] == [
        ("genesis", "accepted"), ("genesis", "not_canonical"), ("genesis", "wrong_type"), ("genesis", "too_deep"),
        ("genesis", "not_canonical")]
    for record, data in read["texts"]:
        answer = _received(state, record["schema"], data)
        assert answer[0] == record.get("rule", "accepted"), record["why"]
        assert answer == _received(sch, record["schema"], data), record["why"]
    genesis = read["objects"]["genesis"]
    assert state.receive("genesis", keys.canonical_json(genesis), OTHER) == genesis
    # No bound on its length: a genesis larger than the largest transaction is read, and so is one of 3 MB.
    largest = read["objects"]["genesis_1024_validators"]
    data = keys.canonical_json(largest)
    assert len(data) > 3_000_000 > schemas.LIMITS["transaction_bytes"]
    assert state.receive("genesis", data, NETWORK) == largest
    # Measured, then decoded, then checked: a text that breaks two of them is refused by the first.
    assert _received(state, "genesis", b"[" * 65)[0] == "too_deep"
    assert _received(state, "genesis", b"[" * 64)[0] == "not_canonical"
    assert _received(state, "genesis", b'{"version": 1}')[0] == "not_canonical"
    assert _received(state, "genesis", b'{"version":1}') == ("missing_field", "scheme") == _received(sch, "genesis",
                                                                                                    b'{"version":1}')
    # A state and an account are received the same way.
    for name, schema in (("state_full", "state"), ("account_contract", "account")):
        assert state.receive(schema, keys.canonical_json(read["objects"][name]), NETWORK) == read["objects"][name]
    with pytest.raises(KeyError):
        state.receive("transaction", b"{}", NETWORK)       # a schema of another chapter


# ---------------------------------------------------------------------------
# The state root and the state trie (note, section 4.6)
# ---------------------------------------------------------------------------

def _bits(position: bytes) -> str:
    return "".join(f"{byte:08b}" for byte in position)


def test_the_state_trie_is_the_one_of_the_note():
    trie, H = NOTE["trie"], bytes.fromhex
    entries = [(H(account["position"]), H(account["value"])) for account in trie["accounts"]]
    for account in trie["accounts"]:
        assert state.trie_key(NOTE_NETWORK, account["address"]).hex() == account["position"]
        assert keys.canonical_json(account["object"]).hex() == account["value"]
        assert said("account", account["object"], NOTE_NETWORK) == ("accepted", "")
    # A leaf states how many bits of its position the path has not used: ten depths, ten leaves.
    position, value = entries[0]
    assert [leaf["depth"] for leaf in trie["leaves"]] == [0, 1, 7, 8, 9, 375, 376, 377, 383, 384]
    for leaf in trie["leaves"]:
        assert state.trie_leaf(NOTE_NETWORK, position, leaf["depth"], value).hex() == leaf["digest"], leaf["depth"]
        left = _bits(position)[leaf["depth"]:]
        packed = int(left.ljust(-(-len(left) // 8) * 8, "0") or "0", 2).to_bytes(-(-len(left) // 8), "big")
        written = len(left).to_bytes(2, "big") + packed + len(value).to_bytes(4, "big") + value
        assert keys.H("kern.trie.leaf", NOTE_NETWORK, written).hex() == leaf["digest"], leaf["depth"]
    for bad in ((position[:-1], 0), (position, -1), (position, 385)):
        with pytest.raises(ValueError):
            state.trie_leaf(NOTE_NETWORK, bad[0], bad[1], value)
    # No account: 48 zero bytes. One: a leaf at depth 0. Then branches.
    assert [root["accounts"] for root in trie["roots"]] == [0, 1, 2, 3, 4]
    for root in trie["roots"]:
        assert state.trie_root(NOTE_NETWORK, dict(entries[:root["accounts"]])).hex() == root["root"]
    assert state.trie_root(NOTE_NETWORK, {}) == state.EMPTY == bytes(48)
    assert state.trie_root(NOTE_NETWORK, dict(entries[:1])) == state.trie_leaf(NOTE_NETWORK, position, 0, value)
    branch = trie["branch"]
    assert keys.H("kern.trie.branch", NOTE_NETWORK, H(branch["left"]) + H(branch["right"])).hex() == branch["digest"]
    # One shape for one set of accounts, whatever the order they are given in; and one network.
    whole = state.trie_root(NOTE_NETWORK, dict(entries))
    for seed in range(5):
        shuffled = list(entries)
        random.Random(seed).shuffle(shuffled)
        assert state.trie_root(NOTE_NETWORK, dict(shuffled)) == whole
    assert state.trie_root(OTHER, dict(entries)) != whole


def test_the_trie_of_the_module_is_the_trie_of_the_reference_on_entries_drawn_at_random():
    """The module sorts the positions and cuts them in two by a search; the
    reference sorts nothing and reads one bit at a time. Same roots."""
    rng = random.Random(4306)
    for size in (0, 1, 2, 3, 5, 8, 17, 64, 257, 1000):
        for _ in range(3):
            drawn = {rng.randbytes(48): rng.randbytes(rng.randrange(0, 80)) for _ in range(size)}
            assert state.trie_root(NETWORK, drawn) == ref.trie_node(NETWORK, list(drawn.items())), size
    # Two positions that share a long run of bits: every branch of the run has one child, the other is empty.
    base = rng.randbytes(48)
    for shared in (0, 1, 7, 8, 9, 63, 64, 200, 375, 376, 383):
        other = bytearray(base)
        other[shared // 8] ^= 0x80 >> (shared % 8)
        pair = {base: b"a", bytes(other): b"b"}
        root = state.trie_root(NETWORK, pair)
        assert root == ref.trie_node(NETWORK, list(pair.items())), shared
        by_hand = keys.H("kern.trie.branch", NETWORK, b"".join(
            state.trie_leaf(NETWORK, position, shared + 1, pair[position]) for position in sorted(pair)))
        for depth in range(shared - 1, -1, -1):
            bit = (base[depth // 8] >> (7 - depth % 8)) & 1
            by_hand = keys.H("kern.trie.branch", NETWORK, state.EMPTY + by_hand if bit else by_hand + state.EMPTY)
        assert root == by_hand, shared


def test_the_root_of_a_state_is_computed_by_the_function_the_state_names(read):
    assert len(NOTE["state"]) == 9
    for example in NOTE["state"]:
        hashed = keys.canonical_json(state.hashed_state(NOTE_NETWORK, example["state"]))
        assert "hashed" not in example or hashed.hex() == example["hashed"]
        assert state.state_root(NOTE_NETWORK, example["state"]).hex() == example["root"], example["what"]
        assert state.state_root(NOTE_NETWORK, example["state"]) == keys.H("kern.state", NOTE_NETWORK, hashed)
    assert sum("hashed" in example for example in NOTE["state"]) == 3
    full = read["states"]["state_full"]
    as_json, as_trie = ({**full, "state_root_function": function} for function in ("json", "trie"))
    # With `json` the state is hashed as it is. With `trie` the three tables of accounts leave the object and
    # one member stands for them: 19 members, then 17, and each object names its function.
    assert state.hashed_state(NETWORK, as_json) == as_json and len(as_json) == 19
    hashed = state.hashed_state(NETWORK, as_trie)
    assert len(hashed) == 17 and not set(state.ACCOUNT_TABLES) & set(hashed)
    assert hashed == {**{name: item for name, item in as_trie.items() if name not in state.ACCOUNT_TABLES},
                      "accounts_root": state.accounts_root(NETWORK, as_trie).hex()}
    assert state.state_root(NETWORK, as_json) != state.state_root(NETWORK, as_trie)
    assert state.accounts_root(NETWORK, as_json) == state.accounts_root(NETWORK, as_trie)
    assert state.state_root(NETWORK, as_trie) == ref.state_root(NETWORK, as_trie)
    assert state.state_root(OTHER, as_trie) != state.state_root(NETWORK, as_trie)
    # What is hashed is another object than the state: changing it changes no state.
    state.hashed_state(NETWORK, as_json)["level"] = 0
    assert as_json["level"] == full["level"] != 0
    # Every field counts, with both functions: the registry, the validators, the name of the chain.
    for function in (as_json, as_trie):
        root = state.state_root(NETWORK, function)
        for name, other in (("chain_id", "another-chain"), ("level", full["level"] + 1),
                            ("guardians", full["guardians"][::-1]), ("keys", {}), ("balances", {}), ("nonces", {}),
                            ("contracts", {})):
            assert state.state_root(NETWORK, {**function, name: other}) != root, name
    # An object that names no function, or another one, has no root; neither has one that already holds the
    # member reserved for what is hashed.
    for bad in ({}, {**full, "state_root_function": "merkle"}, {**as_trie, "accounts_root": "00" * 48},
                {**as_json, "accounts_root": "00" * 48}):
        with pytest.raises(ValueError):
            state.state_root(NETWORK, bad)
    assert said("state", {**as_trie, "accounts_root": "00" * 48}) == ("unknown_field", "accounts_root")


def test_an_account_is_what_the_trie_holds_for_an_address(read):
    full = read["states"]["state_full"]
    accounts = state.accounts(NETWORK, full)
    assert list(accounts) == sorted(set(full["balances"]) | set(full["nonces"]) | set(full["contracts"]))
    assert accounts == sch.accounts(NETWORK, full)
    contracts = 0
    for holder, account in accounts.items():
        assert said("account", account) == ("accepted", "") and state.account(NETWORK, full, holder) == account
        assert account["balance"] == full["balances"].get(holder, 0)
        assert account["nonce"] == full["nonces"].get(holder, 0)
        assert ("code_hash" in account) == ("storage_root" in account) == (holder in full["contracts"])
        if holder in full["contracts"]:
            contract = full["contracts"][holder]
            assert account["code_hash"] == keys.H("kern.code", NETWORK, contract["code"].encode("utf-8")).hex()
            storage = keys.canonical_json(contract["storage"])
            assert account["storage_root"] == keys.H("kern.storage", NETWORK, storage).hex()
            contracts += 1
    assert contracts >= 1 and any(holder not in full["balances"] for holder in accounts)
    assert state.accounts_root(NETWORK, full) == state.trie_root(NETWORK, {
        state.trie_key(NETWORK, holder): keys.canonical_json(account) for holder, account in accounts.items()})
    # An address that is in none of the three tables has no account, and a state without accounts has the empty root.
    assert state.accounts_root(NETWORK, {"balances": {}, "nonces": {}, "contracts": {}}) == bytes(48)
    assert said("account", {"balance": 1, "nonce": 0, "code_hash": "0" * 96}) == ("inconsistent", "") == reference(
        "account", {"balance": 1, "nonce": 0, "code_hash": "0" * 96})


# ---------------------------------------------------------------------------
# The key registry (section 9.14)
# ---------------------------------------------------------------------------

def test_the_key_of_an_address_at_a_level_is_the_last_one_not_above_it(read):
    checked, rotated = 0, 0
    for name, value in read["states"].items():
        for holder, entries in value["keys"].items():
            levels = [entry["from"] for entry in entries]
            if levels[0] > 0:
                assert state.current_key(value, holder, levels[0] - 1) is None, name
            for position, entry in enumerate(entries):
                here = keys.public_key_from_text(entry["public_key"])
                last = levels[position + 1] - 1 if position + 1 < len(levels) else entry["from"] + 10**9
                assert state.current_key(value, holder, entry["from"]) == here == state.current_key(value, holder, last)
                checked += 2
            rotated += len(entries) > 1
        assert state.current_key(value, value["treasury_address"], value["level"]) is None, name
    assert checked > 2000 and rotated >= 3
    # A rotation recorded in the block of level H is current from H + 1: at H the old key still signs.
    value = read["states"]["state_quick_rotated"]
    holder, entries = next((holder, entries) for holder, entries in value["keys"].items() if len(entries) == 2)
    old, new = (keys.public_key_from_text(entry["public_key"]) for entry in entries)
    assert entries[1]["from"] == value["level"] + 1 and old != new
    assert state.current_key(value, holder, value["level"]) == old
    assert state.current_key(value, holder, value["level"] + 1) == new
    assert state.current_key(value, "no such address", 0) is None


def test_a_key_no_signature_could_be_verified_with_is_found_before_a_node_starts(read):
    """A schema reads a key as a text, so the keys of the vectors, bytes
    that fill 1,984 places, are keys of the registry. The check the note
    makes of a key before it is recorded (its section 4.5, rule 4) is a
    question apart."""
    first = read["states"]["state_first"]
    assert state.unusable_keys(first) == [f"keys.{holder}.0" for holder in first["keys"]] and len(first["keys"]) == 3
    real = sv.copy(first)
    pairs = [keys.Keypair(bytes([seed]) * 32, NETWORK) for seed in (1, 2, 3)]
    for validator, entry, pair in zip(real["validators"], real["consensus_set"], pairs):
        was = validator["address"]
        del real["keys"][was]
        if was in real["balances"]:
            real["balances"][pair.address] = real["balances"].pop(was)
        validator["address"] = entry["address"] = pair.address
        real["keys"][pair.address] = [{"from": 0, "public_key": keys.public_key_text(pair.public_key)}]
    assert said("state", real) == ("accepted", "") == reference("state", real)
    assert state.unusable_keys(real) == []
    # One key whose Ed25519 part is not a point of the subgroup of prime order, among real ones.
    holder = pairs[1].address
    broken = pairs[1].public_key[:-32] + bytes(32)
    assert not keys.public_key_is_valid(broken)
    real["keys"][holder] = [{"from": 0, "public_key": keys.public_key_text(broken)}]
    assert state.unusable_keys(real) == [f"keys.{holder}.0"]
    # Every key an address has had is looked at, not its first one alone: here a rotation to a key of that kind.
    later = keys.Keypair(bytes([9]) * 32, NETWORK).public_key[:-32] + bytes(32)
    real["keys"][holder] = [{"from": 0, "public_key": keys.public_key_text(pairs[1].public_key)},
                            {"from": 1, "public_key": keys.public_key_text(later)}]
    assert said("state", real) == ("accepted", "") == reference("state", real)
    assert state.unusable_keys(real) == [f"keys.{holder}.1"]


# ---------------------------------------------------------------------------
# The genesis and the block of level 0 (section 9.15)
# ---------------------------------------------------------------------------

def test_a_genesis_is_read_on_the_network_it_names(read):
    genesis = read["objects"]["genesis"]
    # Whatever network the reader had in mind; its first state alone is a state of one network.
    assert said("genesis", genesis, OTHER) == ("accepted", "") == reference("genesis", genesis, OTHER)
    assert said("state", genesis["state"], OTHER)[0] == "bad_address"
    renamed = {**genesis, "network_id": OTHER.hex()}
    assert said("genesis", renamed) == reference("genesis", renamed) and said("genesis", renamed)[0] == "bad_address"
    # The identifier is read first: one that is not an identifier is refused before anything else is looked at.
    for bad, rule in (("a0" * 31, "bad_text"), ("A0" * 32, "bad_text"), (7, "wrong_type"), (None, "wrong_type")):
        broken = {**genesis, "network_id": bad, "zz": 0}
        assert said("genesis", broken) == (rule, "network_id") == reference("genesis", broken), bad
    assert said("genesis", {**genesis, "zz": 0}) == ("unknown_field", "zz")
    for value in ([], "x", 0, None):
        assert said("genesis", value) == ("wrong_type", "") == reference("genesis", value)
    # It names its structure version and its signature scheme, and has a moment.
    for field, value in (("version", 2), ("scheme", 2), ("scheme", 0)):
        assert said("genesis", {**genesis, field: value}) == ("out_of_range", field)
    without = {name: item for name, item in genesis.items() if name != "timestamp"}
    assert said("genesis", without) == ("missing_field", "timestamp") == reference("genesis", without)


def test_the_block_of_level_0_is_computed_from_the_genesis(read):
    for name in ("genesis", "genesis_trie", "genesis_earliest", "genesis_other_chain"):
        genesis = read["objects"][name]
        header = state.first_header(genesis)
        assert header == sch.first_header(genesis), name
        # The nine fields a header has without its signature: with one it would be a header, and nobody signs it.
        assert list(header) == [field for field, _, _ in schemas.HEADER.fields if field != "signature"]
        assert len(header) == 9
        with pytest.raises(schemas.Refused, match="missing_field at signature"):
            schemas.check("header", header, NETWORK)
        signed = {**header, "signature": sv.Vectors(NETWORK).expand({"$sig": 1})}
        assert schemas.check("header", signed, NETWORK) is None
        nothing = keys.merkle_root(NETWORK, []).hex()
        assert header == {
            "version": 1, "level": 0, "payload_round": 0, "timestamp": genesis["timestamp"],
            "parent_hash": "0" * 96, "state_root": state.state_root(NETWORK, genesis["state"]).hex(),
            "txs_root": nothing, "witness_root": nothing, "proposer": genesis["state"]["validators"][0]["address"]}
        assert nothing == schemas.txs_root(NETWORK, []).hex() == schemas.witness_root(NETWORK, []).hex()
        assert state.first_block_hash(genesis) == schemas.block_hash(NETWORK, header) == sch.first_block_hash(genesis)


def test_the_block_of_level_0_says_which_chain_starts(read):
    """It commits to the whole first state, to the moment, and to the
    network. Two genesis that differ by the name of their chain alone
    start two chains."""
    genesis, renamed = read["objects"]["genesis"], read["objects"]["genesis_other_chain"]
    assert renamed["state"]["chain_id"] != genesis["state"]["chain_id"]
    assert {**renamed, "state": {**renamed["state"], "chain_id": genesis["state"]["chain_id"]}} == genesis
    assert said("genesis", renamed) == ("accepted", "")
    assert state.state_root(NETWORK, renamed["state"]) != state.state_root(NETWORK, genesis["state"])
    assert state.first_block_hash(renamed) != state.first_block_hash(genesis)
    hashes = {state.first_block_hash(genesis), state.first_block_hash(renamed)}
    # Another moment: another block, and the same first state root.
    later = {**genesis, "timestamp": genesis["timestamp"] + 1}
    assert state.first_header(later)["state_root"] == state.first_header(genesis)["state_root"]
    hashes.add(state.first_block_hash(later))
    # Another function, another parameter, another balance, another guardian: another first state, another block.
    changes = [("state_root_function", "trie"), ("total_supply", None),
               ("guardians", genesis["state"]["guardians"][::-1])]
    for field, value in changes:
        changed = sv.copy(genesis)
        if field == "total_supply":
            holder = next(iter(changed["state"]["balances"]))
            changed["state"]["balances"][holder] += 1
            changed["state"]["total_supply"] += 1
        else:
            changed["state"][field] = value
        assert said("genesis", changed) == ("accepted", ""), field
        hashes.add(state.first_block_hash(changed))
    enabled = sv.copy(genesis)
    enabled["state"]["parameters"]["fee_floor_enabled"] = not genesis["state"]["parameters"]["fee_floor_enabled"]
    hashes.add(state.first_block_hash(enabled))
    assert len(hashes) == 7
    # The same genesis, the same block: nothing but the genesis is read.
    assert state.first_block_hash(sv.copy(genesis)) == state.first_block_hash(genesis)


def test_a_genesis_that_a_node_could_not_start_from_is_refused(read):
    """The first state is given, not computed: what is wrong in it is
    refused when the genesis is read, not at the first block."""
    genesis = read["objects"]["genesis"]
    balances = genesis["state"]["balances"]
    holder = next(iter(balances))

    def with_state(**changes):
        changed = sv.copy(genesis)
        changed["state"].update(changes)
        return changed

    cases = [
        (with_state(treasury_address="not an address"), ("bad_address", "state.treasury_address")),
        (with_state(treasury_address=None), ("wrong_type", "state.treasury_address")),
        (with_state(balances={**balances, holder: "5"}), ("wrong_type", f"state.balances.{holder}")),
        (with_state(balances={**balances, holder: 1.5}), ("wrong_type", f"state.balances.{holder}")),
        (with_state(balances={**balances, holder: True}), ("wrong_type", f"state.balances.{holder}")),
        (with_state(balances={**balances, holder: 0}), ("out_of_range", f"state.balances.{holder}")),
        (with_state(balances={**balances, "kn1": 5}), ("bad_address", "state.balances.kn1")),
        (with_state(level=1), ("inconsistent", "state.level")),
        (with_state(nonces={genesis["state"]["validators"][0]["address"]: 1}), ("inconsistent", "state.nonces")),
        (with_state(guardians=genesis["state"]["guardians"][:2]), ("out_of_range", "state.guardians")),
        (with_state(consensus_set=genesis["state"]["validators"][::-1]), ("inconsistent", "state.consensus_set")),
        (with_state(total_supply=genesis["state"]["total_supply"] + 1), ("inconsistent", "state.total_supply")),
    ]
    for changed, expected in cases:
        assert said("genesis", changed) == expected == reference("genesis", changed), expected
    # A treasury that is one of the validators has a key, and the treasury has none.
    treasury = genesis["state"]["validators"][0]["address"]
    assert said("genesis", with_state(treasury_address=treasury)) == ("inconsistent", "state.treasury_address")


# ---------------------------------------------------------------------------
# The levels of a proposal
# ---------------------------------------------------------------------------

def test_the_levels_of_a_proposal_are_those_of_the_reference(read):
    seen: Counter = Counter()
    for name, value in read["states"].items():
        for track in state.TRACKS:
            for proposal in value["governance"][track]:
                constants = value["constants"]
                assert state.phase_ends(track, proposal, constants) == sch.phase_ends(track, proposal, constants)
                if proposal["phase"] in state.OVER[track]:
                    assert state.ended_in_time(track, proposal, constants) is True
                    assert sch.ended_in_time(track, proposal, constants) is True
                    with pytest.raises(ValueError):
                        state.phase_window(track, proposal, constants)
                else:
                    start, end = state.phase_window(track, proposal, constants)
                    assert (start, end) == sch.phase_window(track, proposal, constants)
                    assert start <= value["level"] < end, name
                seen[(track, proposal["phase"])] += 1
    assert set(seen) == {(track, phase) for track in state.TRACKS for phase in state.PHASES[track]}


# ---------------------------------------------------------------------------
# Objects drawn at random
# ---------------------------------------------------------------------------

POOL = [0, 1, -1, 2, 2**63 - 1, 2**63, -(2**63), 2**32 - 1, 2**32, True, False, "", "x", "\xe9", "kn1", "0" * 96,
        "f" * 64, [], {}, [0], {"zz": 0}, "json", "trie", "yes", "no", "submitted", "passed", "executed", "rejected",
        "activated", "exploration", "adoption", "preendorse", 1_000_001, 1025, 9]
MEMBERS = ["zz", "level", "from", "bond", "ended_at", "released_by", "revoked_at", "code_hash", "storage_root", "state"]


def _paths(value, prefix: str = ""):
    yield prefix
    if isinstance(value, dict):
        for name, item in value.items():
            yield from _paths(item, f"{prefix}.{name}" if prefix else name)
    elif isinstance(value, list):
        for position, item in enumerate(value):
            yield from _paths(item, f"{prefix}.{position}" if prefix else str(position))


def _changed(value, rng: random.Random, small: list):
    """A copy of `value` with one thing changed somewhere: a member
    removed, a value replaced, a number moved, a text altered, a piece of
    another object or of the same one put in its place. The last one is
    what a rule that ties tables together is there for: an address, a
    level or an amount that is right where it stood and wrong where it
    lands."""
    out = sv.copy(value)
    paths = [path for path in _paths(out) if path]
    if not paths:                                   # nothing is left to change in it: another value altogether
        return rng.choice(POOL)
    holder, step = sv.locate(out, rng.choice(paths))
    kind = rng.randrange(8)
    if kind == 0 and isinstance(holder, dict):
        del holder[step]
    elif kind == 1:
        target = holder[step]
        if isinstance(target, dict):
            target[rng.choice(MEMBERS)] = rng.choice(POOL)
        else:
            holder[step] = rng.choice(POOL)
    elif kind == 2 and isinstance(holder[step], int) and not isinstance(holder[step], bool):
        holder[step] = holder[step] + rng.choice([-1, 1, 2, -2, 10, -10, 1000, 2**31, -(2**31)])
    elif kind == 3 and isinstance(holder[step], str) and holder[step]:
        text = holder[step]
        cut = rng.randrange(len(text))
        holder[step] = rng.choice([text[:cut] + text[cut + 1:], text[:cut] + "A" + text[cut:], text.upper(),
                                   text[:-1] + "!"])
    elif kind == 4:
        other = rng.choice(small)[1]
        source_holder, source_step = sv.locate(other, rng.choice([path for path in _paths(other) if path]))
        holder[step] = sv.copy(source_holder[source_step])
    elif kind in (5, 6):
        source_holder, source_step = sv.locate(out, rng.choice([path for path in _paths(out) if path]))
        moved = sv.copy(source_holder[source_step])
        holder[step] = moved if isinstance(holder[step], type(moved)) else rng.choice(POOL)
    else:
        holder[step] = rng.choice(POOL)
    return out


def test_objects_drawn_at_random_get_the_answer_of_the_reference(read):
    """One to three changes away from an accepted state, account or
    genesis, with a fixed seed: the module and the reference, written
    apart, name the same rule at the same place, or both accept."""
    rng = random.Random(20261203)
    small = [(record, value) for record, value in read["accepted"] if record["bytes"] <= 200_000]
    assert len(small) == 29                     # all but the two that hold 1,024 validators
    answers: Counter = Counter()
    places = set()
    for _ in range(4000):
        record, value = rng.choice(small)
        for _ in range(rng.choice([1, 1, 1, 2, 3])):
            value = _changed(value, rng, small)
        theirs = reference(record["schema"], value)
        assert said(record["schema"], value) == theirs, (record["name"], theirs)
        answers[theirs[0]] += 1
        if theirs[0] == "inconsistent":
            places.add(theirs[1].split(".")[1 if record["schema"] == "genesis" and "." in theirs[1] else 0])
    # What was drawn is worth the comparison: one object in eleven is still accepted, eight rules refuse the
    # others, and the rules that tie members together refuse at many places.
    assert sum(answers.values()) == 4000 and answers["accepted"] == 353
    assert set(answers) == {"accepted"} | (set(schemas.RULES) - {"not_canonical", "too_deep", "too_long",
                                                                  "bad_signature"})
    assert answers["inconsistent"] >= 200 and len(places) >= 12


ODD = [None, 1.5, float("nan"), float("inf"), 2**63, -(2**63) - 1, "\ud800", {"a": 1.5}, {1: 2}, (1, 2), b"x",
       {1, 2}, [None], {"a": None}, True, 0, "", [], {}]


def _places(value) -> list[list]:
    """Places of a state where a value of each kind stands: a number, a
    name, a list, a table by address and what it holds, a text the
    protocol does not read, a table with rules of its own."""
    first = lambda table: next(iter(value[table]))                                          # noqa: E731
    places = [["level"], ["chain_id"], ["state_root_function"], ["treasury_address"], ["guardians"], ["guardians", 0],
              ["balances"], ["balances", first("balances")], ["keys"], ["keys", first("keys")],
              ["keys", first("keys"), 0, "public_key"], ["validators"], ["validators", 0, "stake"],
              ["consensus_set", 0], ["governance"], ["governance", "protocol"], ["parameters"],
              ["parameters", "fee_floor_enabled"], ["constants", "epoch_blocks"]]
    if value["contracts"]:
        contract = first("contracts")
        places += [["contracts", contract, "code"], ["contracts", contract, "storage"],
                   ["contracts", contract, "storage", next(iter(value["contracts"][contract]["storage"]))]]
    if value["attestations"]:
        attestation = first("attestations")
        places += [["attestations", attestation, "claim"], ["attestations", attestation, "claim", "zz"],
                   ["attestations", attestation, "subject"], ["attestations", attestation, "slashed"]]
    if value["delegations"]:
        places += [["delegations", first("delegations"), "tranches"]]
    if value["governance"]["treasury"]:
        places += [["governance", "treasury", 0, "payload"], ["governance", "treasury", 0, "votes"]]
    return places


def test_a_value_no_text_gives_is_refused_by_a_rule_and_as_the_reference_refuses_it(read):
    """A check is given a value in memory, which no decoder has seen: a
    number that is not an integer, a string that is not Unicode, a key
    that is not a string, an object of Python that JSON does not have.
    The module answers with a rule, never with an error of its own, and
    with the rule and the place of the reference."""
    compared, accepted = 0, 0
    for schema in KEPT:
        for value in ODD:
            answer = said(schema, value)
            assert answer == reference(schema, value), (schema, value)
            assert answer[0] != "accepted"
            compared += 1
    full = read["states"]["state_full"]
    places = _places(full)
    assert len(places) == 29
    targets = [("state", full, path) for path in places]
    targets += [("genesis", read["objects"]["genesis"], path) for path in (["network_id"], ["timestamp"], ["state"],
                                                                            ["state", "level"], ["version"])]
    targets += [("account", read["objects"]["account_contract"], path) for path in (["balance"], ["code_hash"])]
    for schema, base, path in targets:
        for value in ODD:
            changed = sv.copy(base)
            holder = changed
            for step in path[:-1]:
                holder = holder[step]
            holder[path[-1]] = value
            answer = said(schema, changed)
            assert answer == reference(schema, changed), (schema, path, value)
            compared += 1
            accepted += answer[0] == "accepted"
    assert compared == len(ODD) * (3 + len(targets)) == 741
    # Fifteen of them are what their place may hold: true for a parameter that is a boolean; an empty storage,
    # and true, 0 and the empty string in a field of a contract; an empty claim, and true, 0, the empty
    # string, [] and {} inside a claim; no vote on a proposal; a moment of 0, a first level of 0, a balance of 0.
    assert accepted == 15


# ---------------------------------------------------------------------------
# A refusal
# ---------------------------------------------------------------------------

def test_a_refusal_names_the_rule_and_the_place(read):
    assert state.Refused is schemas.Refused and issubclass(state.Refused, ValueError)
    full = read["states"]["state_full"]
    delegator = next(iter(full["delegations"]))
    changed = sv.copy(full)
    changed["delegations"][delegator]["tranches"][0]["amount"] = 0
    assert said("state", changed) == ("out_of_range", f"delegations.{delegator}.tranches.0.amount")
    with pytest.raises(state.Refused) as refusal:
        state.check("state", changed, NETWORK)
    assert str(refusal.value).startswith(f"out_of_range at delegations.{delegator}.tranches.0.amount")
    # A rule of a table inside the state names the field it is about, from the top of the state.
    changed = sv.copy(full)
    changed["delegations"][delegator]["amount"] += 1
    assert said("state", changed) == ("inconsistent", f"delegations.{delegator}.amount")
    changed = sv.copy(full)
    changed["constants"]["guardian_delay_blocks"] = changed["constants"]["treasury_release_blocks"] + 1
    assert said("state", changed) == ("inconsistent", "constants.guardian_delay_blocks")
    # A rule that ties two tables names the place that is wrong, and the first rule that is broken answers.
    changed = sv.copy(full)
    changed["consensus_set"] = changed["consensus_set"][::-1]
    assert said("state", changed) == ("inconsistent", "consensus_set")
    changed = sv.copy(full)
    changed["validators"][1]["address"] = changed["validators"][0]["address"]
    assert said("state", changed) == ("inconsistent", "validators")
    changed = sv.copy(full)
    changed["total_supply"] += 1
    assert said("state", changed) == ("inconsistent", "total_supply")
    # In a genesis, the place is given from the top of the genesis.
    genesis = sv.copy(read["objects"]["genesis"])
    genesis["state"]["constants"]["epoch_blocks"] = 0
    assert said("genesis", genesis) == ("out_of_range", "state.constants.epoch_blocks")
    assert said("state", []) == ("wrong_type", "") and said("account", {}) == ("missing_field", "balance")
    with pytest.raises(KeyError):
        state.check("transaction", {}, NETWORK)             # a schema of another chapter


def test_what_bounds_a_state_is_refused_where_it_stands(read):
    """1,024 validators and as many weights, three to eight guardians,
    each of them once. One past a bound is out of range at the list that
    is too long, whatever the rules that tie the tables would say next."""
    largest = read["states"]["state_1024_validators"]
    assert len(largest["validators"]) == len(largest["consensus_set"]) == state.LIMITS["validators"]
    longer = sv.copy(largest)
    longer["consensus_set"].append(sv.copy(longer["consensus_set"][0]))
    assert said("state", longer) == ("out_of_range", "consensus_set") == reference("state", longer)
    eight = read["states"]["state_8_guardians"]
    assert len(eight["guardians"]) == state.LIMITS["guardians"] and said("state", eight) == ("accepted", "")
    for guardians, expected in (
            (eight["guardians"] + [eight["validators"][0]["address"]], ("out_of_range", "guardians")),
            (eight["guardians"][:2], ("out_of_range", "guardians")),
            (eight["guardians"][:3], ("accepted", "")),
            (eight["guardians"][:7] + eight["guardians"][:1], ("inconsistent", "guardians")),     # eight, one twice
            (eight["guardians"][:3] + eight["guardians"][:1], ("inconsistent", "guardians"))):    # four, one twice
        changed = {**eight, "guardians": guardians}
        assert said("state", changed) == expected == reference("state", changed), len(guardians)


def test_a_name_of_another_table_is_not_a_name_of_this_one(read):
    """A slashed vote is a pre-endorsement or an endorsement, never a
    proposal. A double vote is in one of the two phases in which a
    protocol proposal is voted on. A proposal is in a phase of its own
    track."""
    full = read["states"]["state_full"]
    changed = sv.copy(full)
    changed["consensus_slashes"][0]["kind"] = "propose"
    assert said("state", changed) == ("bad_text", "consensus_slashes.0.kind") == reference("state", changed)
    position = next(i for i, proposal in enumerate(full["governance"]["protocol"]) if proposal["double_votes"])
    for phase in ("cooldown", "submitted", "voting"):
        changed = sv.copy(full)
        changed["governance"]["protocol"][position]["double_votes"][0]["phase"] = phase
        where = f"governance.protocol.{position}.double_votes.0.phase"
        assert said("state", changed) == ("bad_text", where) == reference("state", changed), phase
    for track, phase in (("protocol", "voting"), ("protocol", "passed"), ("protocol", "executed"),
                         ("treasury", "exploration"), ("treasury", "cooldown"), ("treasury", "activated")):
        changed = sv.copy(full)
        changed["governance"][track][0]["phase"] = phase
        assert said("state", changed) == ("bad_text", f"governance.{track}.0.phase") == reference("state", changed)


def test_two_things_wrong_at_once_get_the_answer_of_the_reference(read):
    """The order in which a check reads a value is not a rule of the
    section. The module follows the order of the reference all the same,
    so that the two can be compared on the place they name: here on the
    states that two refused vectors of the file, taken together, describe."""
    vectors = read["vectors"]
    compared, answers = 0, Counter()
    for base in ("state_full", "state_payments"):
        records = [record for record, _, _ in read["refused"] if record.get("from") == base]
        for position, one in enumerate(records):
            for other in records[position + 1:position + 13]:
                try:
                    value = vectors.edited(read["objects"][base], one.get("remove"), one.get("set"))
                    value = vectors.edited(value, other.get("remove"), other.get("set"))
                except (KeyError, IndexError, TypeError, ValueError):
                    continue                        # the second change no longer has its place
                theirs = reference("state", value)
                assert said("state", value) == theirs, (one["why"], other["why"])
                compared += 1
                answers[theirs[0]] += 1
    assert compared == 1283 and answers["inconsistent"] > compared // 2, answers


def test_a_state_is_a_state_of_one_network(read):
    for name in ("state_first", "state_full", "state_payments"):
        value = read["states"][name]
        assert said("state", value) == ("accepted", "")
        rule, where = said("state", value, OTHER)
        assert rule == "bad_address" and where == "treasury_address", name
        assert (rule, where) == reference("state", value, OTHER), name
    # An account holds no address: it is an account on any network, and its hashes say which.
    assert said("account", read["objects"]["account_contract"], OTHER) == ("accepted", "")


def test_a_check_changes_nothing_in_the_value_it_reads(read):
    checked = 0
    for record, value in read["accepted"]:
        if record["bytes"] <= 200_000:
            before = sv.copy(value)
            state.check(record["schema"], value, NETWORK)
            if record["schema"] == "state":
                state.state_root(NETWORK, value), state.accounts(NETWORK, value), state.unusable_keys(value)
            elif record["schema"] == "genesis":
                state.first_block_hash(value)
            assert value == before, record["name"]
            checked += 1
    for record, schema, value in read["refused"]:
        if record["bytes"] <= 200_000:
            before = sv.copy(value)
            assert said(schema, value)[0] == record["rule"]
            assert value == before, record["why"]
            checked += 1
    assert checked > 170


# ---------------------------------------------------------------------------
# What the pages say
# ---------------------------------------------------------------------------

def test_the_pages_say_that_the_module_is_written_and_that_the_node_does_not_use_it():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    lines = readme.splitlines()
    position = next(i for i, line in enumerate(lines) if " state.py " in line)
    assert lines[position].endswith("not used by the node yet") and "structure version 1" in lines[position]
    assert " schemas.py " in lines[position - 1] and " transaction.py " in lines[position + 1]
    inventory = (ROOT / "docs" / "cryptographic-inventory.md").read_text(encoding="utf-8")
    section = inventory[inventory.index("\n### 1.7 "):inventory.index("\n## 2. ")]
    assert "Four modules of the release in preparation are in the repository." in section
    assert "- [`kern/state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py)" in section
    assert "the tests compare `kern/schemas.py` and `kern/state.py` with both" in section
    document = (ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8")
    status = next(line for line in document.splitlines() if line.startswith("> **Status.** Draft for review, in three"))
    assert "`kern/state.py`" in status and "sections 9.12 to 9.15" in status
    assert "two modules that nothing in the node imports" in status
    assert "Nothing in this section is used by the node" in status
    vectors = (ROOT / "tests" / "vectors" / "README.md").read_text(encoding="utf-8")
    assert "`tests/test_state.py`" in vectors and "`kern.state`" in vectors
    # The module says it of itself.
    assert "Nothing in the node uses this module yet" in (state.__doc__ or "")
    assert "sections 9.12 to\n9.15" in (state.__doc__ or "")
