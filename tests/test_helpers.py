# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The helpers of the tests of structure version 1 give what they say.

Two modules stand next to the tests and are no test files:

- tests/identities_v1.py: identities of the profile, each built once for
  the whole run of the tests, and a reserve whose count starts again at
  each test;
- tests/chain_v1.py: a first state with real keys and its genesis, a
  signed transaction, a signed block, a vote, a proposal, a certificate
  and a small chain.

A test that takes its identities and its blocks there gets the same ones
whatever ran before it. What holds that here:

- the addresses of the first identities are written below: a file run
  alone gets the ones the whole suite gets;
- the reserve gives every test the same first identity, and it is closed
  outside a test: nothing that lasts longer than a test takes an identity
  of it;
- an identity is built once, and the table that keeps it is keyed by all
  that its derivation reads;
- tests/conftest.py, which opens the reserve for every test of the
  directory, loads nothing of Kern: a test that takes no identity is
  given nothing;
- what the helpers build is accepted by kern.schemas, kern.state and
  kern.transition.

Nothing in the node uses these helpers. They use kern.keys, kern.schemas,
kern.state and kern.transition, which the node does not use either
(tests/test_crypto_inventory.py).
"""

from __future__ import annotations

import ast
import copy
import json
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
import profile_reference as ref
import schema_vectors as sv
from kern import keys, schemas, state, transition

ROOT = Path(__file__).resolve().parent.parent
NETWORK = identities_v1.NETWORK
OTHER = bytes(range(0xC0, 0xE0))                # another network

# The addresses of the first four identities, and of the first one of the reserve, on the network of the
# vectors: written here, so that a file run alone gets the ones the whole suite gets.
ADDRESSES = {
    0: "kn1VmYH6uDYFRiWihZRUUb8ZgGYHVtNaxiWmVz6xy6AUSdfrBmZtPuGu1BuhYpJvJTb9n3iFevt",
    1: "kn1VpxV6mfWYeT8B7uRyaH8RjMrggvG9vxNq4c8iCo6VtCMao3P4wkytK4eKAobHscEbvygFNyn",
    2: "kn1W9FpQeerMenDwSxZVyvTXHYZmU2GoH6hMToA8aGxRkxh3Rfka3wmVYK3UaDecbh4mjhvsJTy",
    3: "kn1VhGQMicLNqaXUqQYqBogrkgikgEGXNqnCZAFFh7QpWMDjmRv73437LaBi8EcEiiE7Hrxp9qK",
    1000: "kn1W1JQnkM3zswMF9TUkpXsq8KwBNqggWabzsEkRq3yhusWzwe58CEdgEZnFQyV5ZZBCja7PuZ2",
}

# The reserve, asked while this file is read: no test runs yet.
try:
    identities_v1.fresh()
except RuntimeError as refusal:
    AT_IMPORT: object = refusal
else:
    AT_IMPORT = None


def _same(value):
    """A copy of a value, to see afterwards that a helper changed nothing of what it was given."""
    return copy.deepcopy(value)


def _validators(weights: tuple = (40, 30, 20, 10)) -> list:
    """The first identities as validators, in their order, with these weights."""
    return [(identities_v1.identity(number), weight) for number, weight in enumerate(weights)]


def _counted(monkeypatch) -> list:
    """Counts the backup keys that are built from here on: one entry for each tree."""
    built: list = []
    real = keys.slhdsa.keygen
    monkeypatch.setattr(keys.slhdsa, "keygen", lambda *given: built.append(1) or real(*given))
    return built


def _number(number: int) -> bytes:
    """The public key of the identity of a number, built with kern.keys and nothing else."""
    return keys.Keypair(number.to_bytes(32, "big"), NETWORK).public_key


# ---------------------------------------------------------------------------
# Identities: the same ones in every test, each built once
# ---------------------------------------------------------------------------

def test_the_identities_of_the_tests_are_those_of_their_numbers():
    """The seed of an identity is its number on 32 bytes, and its network
    is the one of the vectors unless another is named."""
    assert NETWORK == bytes(range(0xA0, 0xC0))
    assert NETWORK.hex() == json.loads(ref.VECTORS.read_text(encoding="utf-8"))["network_id"]
    for number in range(4):
        pair = identities_v1.identity(number)
        assert isinstance(pair, keys.Keypair) and pair.network_id == NETWORK
        assert identities_v1.seed(number) == number.to_bytes(32, "big")
        assert pair.public_key == _number(number) and pair.address == ADDRESSES[number], number
    assert len(set(ADDRESSES.values())) == len(ADDRESSES)
    # A number outside 0 to 999 is no numbered identity: those after it are the reserve.
    assert identities_v1.NUMBERED == 1000
    for number in (-1, 1000, 2**256):
        with pytest.raises(ValueError):
            identities_v1.identity(number)
    assert identities_v1.identity(999).public_key == _number(999)


def test_an_identity_is_built_once_for_the_whole_run(monkeypatch):
    """The table is keyed by the seed and the network identifier, which is
    all the derivation reads: the same number on the same network is the
    same object, whoever asks, and its backup key is computed once. The
    number and the network of this test are named by no other one, so
    that the one tree it counts is built here whatever ran before. It
    counts it once in a process: run a second time in the same process,
    it finds the tree already built."""
    built = _counted(monkeypatch)
    mine = bytes(range(0x40, 0x60))
    first = identities_v1.identity(3, mine)
    assert built == [] and first.network_id == mine          # an identity nobody asked the address of costs nothing
    address = first.address
    second = identities_v1.identity(3, mine)
    assert second is first and second.address == address and second.backup_key == first.backup_key
    assert built == [1]
    # The same number on another network is another identity, with other keys and another address.
    assert identities_v1.identity(3) is identities_v1.identity(3, NETWORK) is not first
    assert identities_v1.identity(3).public_key != first.public_key and ADDRESSES[3] != address
    assert identities_v1.identity(2, mine) is not first
    # What is kept is what kern.keys derives: the object gives a test nothing to set, and has no room for
    # a member of its own.
    with pytest.raises(AttributeError):
        first.address = ADDRESSES[0]                                        # type: ignore[misc]
    with pytest.raises(AttributeError):
        first.seen = True                                                   # type: ignore[attr-defined]


GIVEN: list = []                                # the first identity each run of the test below was given


@pytest.mark.parametrize("run", (1, 2))
def test_every_test_is_given_the_same_identities_by_the_reserve(run):
    """The count of the reserve starts again at each test: the first
    identity a test takes is number 1,000, whatever the tests before it
    took, and two identities of one test are two."""
    first, second, third = identities_v1.fresh(), identities_v1.fresh(), identities_v1.fresh()
    assert first.address == ADDRESSES[1000] and first.network_id == NETWORK
    for number, pair in ((1000, first), (1001, second), (1002, third)):
        assert pair.public_key == _number(number), (run, number)
    assert len({first.public_key, second.public_key, third.public_key}) == 3
    # Built once too: the first identity of this run is the object the other run was given.
    GIVEN.append(first)
    assert all(pair is first for pair in GIVEN)


@pytest.fixture(scope="module")
def asked_by_a_wider_fixture():
    """What the reserve answers a fixture that lasts longer than a test."""
    try:
        return identities_v1.fresh()
    except RuntimeError as refusal:
        return refusal


def test_the_reserve_is_closed_outside_a_test(asked_by_a_wider_fixture):
    """An identity of the reserve belongs to one test. Asked while a file
    is read, or by a fixture that several tests share, the reserve raises:
    what such a fixture holds would be the first identity of each of
    those tests too."""
    for refusal in (AT_IMPORT, asked_by_a_wider_fixture):
        assert isinstance(refusal, RuntimeError) and "inside a test" in str(refusal)
    assert identities_v1.fresh().address == ADDRESSES[1000]      # and inside a test it is open, at its start
    # A numbered identity is asked for anywhere: it is the same in every test.
    assert identities_v1.identity(0).address == ADDRESSES[0]


def test_the_reserve_is_opened_by_hand_where_no_fixture_runs():
    """A file that calls its tests itself, without pytest, opens the
    reserve around each of them. Inside a test that is already given one,
    a reserve opened by hand counts on its own, and the count of the test
    goes on after it."""
    first = identities_v1.fresh()
    with identities_v1.reserve():
        assert identities_v1.fresh() is first               # number 1,000 again: a count of its own
        with identities_v1.reserve():
            assert identities_v1.fresh() is first
        assert identities_v1.fresh().public_key == _number(1001)
    assert identities_v1.fresh().public_key == _number(1001)
    # And when what it holds raises, the count of the test is still the one it had.
    with pytest.raises(KeyError):
        with identities_v1.reserve():
            raise KeyError("a test that fails")
    assert identities_v1.fresh().public_key == _number(1002)


def test_what_every_test_is_given_loads_nothing_of_kern():
    """tests/conftest.py is read before every test of the directory, and
    kern.composite refuses to load over a library that lacks what it
    needs: a file that every test reads does not load it. Neither
    tests/conftest.py nor the module of the identities loads a module of
    Kern when it is read; the identities load kern.keys when the first
    one is asked for. Seen here in a process of its own, where pytest
    runs no test: the reserve is closed there, and opens by hand."""
    code = (
        "import sys\n"
        "sys.path[:0] = [sys.argv[1], sys.argv[2]]\n"
        "import conftest, identities_v1\n"
        "loaded = lambda: sorted(name for name in sys.modules if name.split('.')[0] == 'kern')\n"
        "assert loaded() == [], loaded()\n"
        "try:\n"
        "    identities_v1.fresh()\n"
        "except RuntimeError as refusal:\n"
        "    assert 'inside a test' in str(refusal) and loaded() == []\n"
        "else:\n"
        "    raise SystemExit('the reserve is open outside a test')\n"
        "with identities_v1.reserve():\n"
        "    first, second = identities_v1.fresh(), identities_v1.fresh()\n"
        "assert 'kern.keys' in loaded()\n"
        "try:\n"
        "    identities_v1.fresh()\n"
        "except RuntimeError:\n"
        "    print(first.public_key.hex()[:64], second.public_key.hex()[:64],\n"
        "          identities_v1.identity(0).public_key.hex()[:64])\n"
    )
    done = subprocess.run([sys.executable, "-B", "-c", code, str(ROOT / "tests"), str(ROOT)], capture_output=True,
                          text=True, timeout=120, cwd=str(ROOT))
    assert done.returncode == 0, done.stderr
    assert done.stdout.split() == [_number(number).hex()[:64] for number in (1000, 1001, 0)]
    # In the text of the two files: no module of Kern is imported outside a function, and the file that
    # every test reads does not import the helpers outside one either.
    for name, never in (("conftest.py", {"kern", "identities_v1", "chain_v1"}), ("identities_v1.py", {"kern"})):
        tree = ast.parse((ROOT / "tests" / name).read_text(encoding="utf-8"))
        inside = {node for function in ast.walk(tree) if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef))
                  for node in ast.walk(function)}
        inside |= {node for block in ast.walk(tree) if isinstance(block, ast.If)
                   and ast.unparse(block.test) == "TYPE_CHECKING" for node in ast.walk(block)}
        at_load = [node for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))
                   and node not in inside]
        named = {alias.name.split(".")[0] for node in at_load if isinstance(node, ast.Import) for alias in node.names}
        named |= {(node.module or "").split(".")[0] for node in at_load if isinstance(node, ast.ImportFrom)}
        assert "sys" in named and not named & never, (name, named)


def test_one_fixture_is_set_on_every_test_and_it_opens_the_reserve():
    """tests/conftest.py holds one fixture, which every test of the
    directory gets without asking: the reserve is open for the length of
    the test."""
    tree = ast.parse((ROOT / "tests" / "conftest.py").read_text(encoding="utf-8"))
    functions = [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))]
    assert len(functions) == 1 and not [node for node in ast.walk(tree) if isinstance(node, ast.ClassDef)]
    assert [ast.unparse(decorator) for decorator in functions[0].decorator_list] == ["pytest.fixture(autouse=True)"]
    imported = {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    imported |= {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert imported == {"__future__", "sys", "pathlib", "pytest", "identities_v1"}
    # No hook of pytest, and nothing that reads the tests it is set on.
    assert not [node.name for node in functions if node.name.startswith("pytest_")]
    assert "request" not in [argument.arg for argument in functions[0].args.args]


def test_the_table_of_identities_is_in_the_tests_and_not_in_the_product():
    """A node builds one identity: the table that keeps each identity once
    is a helper of the tests. What this reads is the modules of `kern/`
    that derive a key from a seed, `keys`, `crypto` and `slhdsa`: none of
    them takes a cache of `functools`, under its own name or under the
    name a module gives to `functools`. A table written by hand is not
    seen by such a reading."""
    tables = {"lru_cache", "cache", "cached_property"}

    def caches(tree: ast.AST) -> set:
        taken = {alias.name for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)
                 and node.module == "functools" for alias in node.names}
        modules = {alias.asname or alias.name for node in ast.walk(tree) if isinstance(node, ast.Import)
                   for alias in node.names if alias.name == "functools"}
        named = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)
                 and isinstance(node.value, ast.Name) and node.value.id in modules}
        return (taken | named) & tables

    for name in ("keys", "crypto", "slhdsa"):
        tree = ast.parse((ROOT / "kern" / f"{name}.py").read_text(encoding="utf-8"))
        # A module that derives a key: one of its functions is given a seed.
        assert [argument.arg for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
                for argument in node.args.args if argument.arg.endswith("seed")], name
        assert not caches(tree), name
    # The same reading sees the table of the helper, and a cache under another name.
    helper = ast.parse((ROOT / "tests" / "identities_v1.py").read_text(encoding="utf-8"))
    assert caches(helper) == {"lru_cache"}
    assert caches(ast.parse("import functools as kept\n@kept.cache\ndef f(): pass\n")) == {"cache"}


# ---------------------------------------------------------------------------
# A first state, a transaction, a block, votes and a certificate
# ---------------------------------------------------------------------------

def test_a_first_state_of_the_helper_is_a_state_and_the_state_of_a_genesis():
    """Section 9.15: validators in their order, with their weights and
    their real keys from level 0, and accounts that hold funds and have
    no key yet."""
    validators = _validators()
    rich, poor = chain_v1.address("rich"), chain_v1.address("poor")
    given, funded = list(validators), {rich: 5_000_000, poor: 1}
    first = chain_v1.first_state(validators, funded)
    genesis = chain_v1.genesis(first)
    state.check("state", first, NETWORK)
    state.check("genesis", genesis, NETWORK)
    assert genesis == {"version": 1, "scheme": 1, "network_id": NETWORK.hex(), "timestamp": chain_v1.MOMENT,
                       "state": first}
    assert first["level"] == 0 and first["chain_id"] == chain_v1.CHAIN
    assert first["validators"] == first["consensus_set"] == [
        {"address": ADDRESSES[number], "stake": weight} for number, weight in enumerate((40, 30, 20, 10))]
    assert first["validators"] is not first["consensus_set"]
    for pair, _ in validators:
        assert first["keys"][pair.address] == [{"from": 0, **chain_v1.carried(pair)}]
        assert state.current_key(first, pair.address, 0) == pair.public_key
        assert state.current_backup_key(first, pair.address, 0) == pair.backup_key
    assert set(first["keys"]) == set(ADDRESSES[number] for number in range(4)) and state.unusable_keys(first) == []
    assert first["balances"] == {rich: 5_000_000, poor: 1} and first["total_supply"] == 5_000_001 + 100
    assert first["nonces"] == {} and first["parameters"] == chain_v1.PARAMETERS
    assert first["constants"] == chain_v1.CONSTANTS and first["constants"] is not chain_v1.CONSTANTS
    # An address of the helper is an address of its network that nobody holds a key for.
    for holder in (rich, poor, first["treasury_address"], *first["guardians"]):
        assert len(keys.hash_from_address(NETWORK, holder)) == 48 and holder not in first["keys"]
    assert len({rich, poor, first["treasury_address"], *first["guardians"]}) == 6
    assert chain_v1.address("rich") == rich != chain_v1.address("rich", OTHER)
    # The block of level 0 is the parent of the block of level 1: nine fields, which hash as a header does.
    parent = state.first_header(genesis)
    assert schemas.block_hash(NETWORK, parent) == state.first_block_hash(genesis)
    assert parent["timestamp"] == chain_v1.MOMENT and parent["level"] == 0
    # Without accounts, and at another moment.
    alone = chain_v1.genesis(chain_v1.first_state(validators[:1]), timestamp=7)
    state.check("genesis", alone, NETWORK)
    assert alone["timestamp"] == 7 and alone["state"]["balances"] == {} and alone["state"]["total_supply"] == 40
    assert validators == given and funded == {rich: 5_000_000, poor: 1} and first["balances"] is not funded


def test_a_first_state_has_the_parameters_and_the_constants_a_test_chooses():
    """What a first state holds when a test says nothing is a choice of
    these helpers: the parameters and the constants of the first state of
    the vectors, with the fee floor on. A test names the ones it wants
    otherwise."""
    assert chain_v1.PARAMETERS == {**sv.PARAMETERS_OF_TODAY, "fee_floor_enabled": True}
    assert sv.PARAMETERS_OF_TODAY["fee_floor_enabled"] is False
    assert chain_v1.CONSTANTS == sv.CONSTANTS_OF_THE_VECTORS
    validators = _validators()
    chosen = chain_v1.first_state(validators, parameters={"fee_floor_enabled": False, "max_block_bytes": 200_000},
                                  constants={"epoch_blocks": 2, "min_block_seconds": 5})
    state.check("genesis", chain_v1.genesis(chosen), NETWORK)
    assert chosen["parameters"] == {**chain_v1.PARAMETERS, "fee_floor_enabled": False, "max_block_bytes": 200_000}
    assert chosen["constants"] == {**chain_v1.CONSTANTS, "epoch_blocks": 2, "min_block_seconds": 5}
    assert chain_v1.PARAMETERS["fee_floor_enabled"] is True and chain_v1.CONSTANTS["epoch_blocks"] == 120
    # A name that is neither a parameter nor a constant is a slip of the test, and is said at once.
    with pytest.raises(ValueError):
        chain_v1.first_state(validators, parameters={"epoch_blocks": 2})
    with pytest.raises(ValueError):
        chain_v1.first_state(validators, constants={"min_block_second": 5})
    # The fee of a transaction of the helper is above the floor of any transaction there is, at the
    # parameters of a first state: a block of the helper is charged whether the floor is on or not.
    floor = chain_v1.PARAMETERS["fee_floor_base"] + chain_v1.PARAMETERS["fee_floor_per_byte"] * \
        schemas.LIMITS["transaction_bytes"]
    assert chain_v1.FEE >= floor == 262_244
    one, two = validators[0][0], validators[1][0]
    for switch in (True, False):
        first = chain_v1.first_state(validators, {one.address: 10**9}, parameters={"fee_floor_enabled": switch})
        parent = state.first_header(chain_v1.genesis(first))
        paid = chain_v1.sent(one, "transfer", 0, recipient=two.address, amount=1)
        assert paid["fee"] == chain_v1.FEE
        assert transition.apply(NETWORK, first, chain_v1.block(first, parent, two, [paid]))["valid"] is True
        cheap = chain_v1.sent(one, "transfer", 0, fee=1000, recipient=two.address, amount=1)
        answer = transition.apply(NETWORK, first, chain_v1.block(first, parent, two, [cheap]))
        assert answer["valid"] is not switch
        assert switch is False or answer == {"valid": False, "rule": "fee_under_floor", "at": 0}
    # A block is dated from its parent and from the constant of its state, never from a clock.
    slow = chain_v1.first_state(validators, constants={"min_block_seconds": 5})
    parent = state.first_header(chain_v1.genesis(slow, timestamp=100))
    made = chain_v1.block(slow, parent, one, [])
    assert made["header"]["timestamp"] == 105 and transition.cadence(slow["constants"], parent, made["header"]) is None


def test_a_first_state_is_of_the_network_of_the_keys_it_is_given():
    elsewhere = identities_v1.identity(0, OTHER)
    genesis = chain_v1.genesis(chain_v1.first_state([(elsewhere, 5)]), OTHER)
    assert genesis["network_id"] == OTHER.hex() and elsewhere.address != ADDRESSES[0]
    state.check("genesis", genesis, OTHER)
    assert genesis["state"]["validators"] == [{"address": elsewhere.address, "stake": 5}]
    with pytest.raises(state.Refused):
        state.check("state", genesis["state"], NETWORK)


def test_a_transaction_of_the_helper_is_signed_by_its_sender():
    """What `_sent` does in tests/test_transition.py: a transaction of an
    identity, signed by its key unless another signer is given."""
    sender, other = identities_v1.identity(0), identities_v1.identity(1)
    tx = chain_v1.sent(sender, "transfer", 4, recipient=other.address, amount=9)
    schemas.check("transaction", tx, NETWORK)
    assert {name: tx[name] for name in tx if name != "signature"} == {
        "kind": "transfer", "sender": ADDRESSES[0], "nonce": 4, "fee": chain_v1.FEE, "gas_limit": 10_000,
        "chain_id": chain_v1.CHAIN, "recipient": ADDRESSES[1], "amount": 9}
    assert schemas.verify_transaction(NETWORK, tx, sender.public_key)
    assert not schemas.verify_transaction(NETWORK, tx, other.public_key)
    forged = chain_v1.sent(sender, "transfer", 4, signer=other, recipient=other.address, amount=9)
    assert forged["sender"] == ADDRESSES[0] and schemas.verify_transaction(NETWORK, forged, other.public_key)
    assert not schemas.verify_transaction(NETWORK, forged, sender.public_key)
    # A field that is given replaces the one of the helper, and the first transaction of an account carries
    # its two keys.
    newcomer = identities_v1.fresh()
    opening = chain_v1.sent(newcomer, "transfer", 0, fee=7, recipient=other.address, amount=1,
                            **chain_v1.carried(newcomer))
    schemas.check("transaction", opening, NETWORK)
    assert opening["fee"] == 7 and opening["sender"] == ADDRESSES[1000]
    assert chain_v1.carried(newcomer) == {"public_key": keys.public_key_text(newcomer.public_key),
                                          "backup_key": keys.backup_key_text(newcomer.backup_key)}
    assert schemas.verify_transaction(NETWORK, opening, newcomer.public_key)
    # Signed twice, a transaction is the same transaction under two signatures: its identifier is the
    # same, and what is computed from its signature is not.
    again = chain_v1.sent(sender, "transfer", 4, recipient=other.address, amount=9)
    assert again["signature"] != tx["signature"]
    assert schemas.transaction_id(NETWORK, again) == schemas.transaction_id(NETWORK, tx)
    assert schemas.witness_leaf(NETWORK, again) != schemas.witness_leaf(NETWORK, tx)


def test_a_block_of_the_helper_is_signed_and_commits_to_the_state_it_leads_to():
    """The block of the next level on a state: the hash of the parent it
    is given, the root `transition` gives, a moment `cadence` accepts, and
    the signature of the proposer it is given."""
    validators = _validators()
    one, two = validators[0][0], validators[1][0]
    newcomer = identities_v1.fresh()
    first = chain_v1.first_state(validators, {one.address: 10**9, newcomer.address: 10**9})
    genesis = chain_v1.genesis(first)
    parent = state.first_header(genesis)
    opening = chain_v1.sent(newcomer, "transfer", 0, recipient=one.address, amount=5, **chain_v1.carried(newcomer))
    following = chain_v1.sent(one, "transfer", 0, recipient=newcomer.address, amount=7)
    before = _same((first, parent, [opening, following]))
    made = chain_v1.block(first, parent, two, [opening, following])
    schemas.check("block", made, NETWORK)
    header = made["header"]
    assert made["transactions"] == [opening, following]
    assert (header["version"], header["level"], header["payload_round"]) == (1, 1, 0)
    assert header["proposer"] == two.address and header["parent_hash"] == state.first_block_hash(genesis).hex()
    assert header["timestamp"] == chain_v1.MOMENT + first["constants"]["min_block_seconds"]
    assert transition.cadence(first["constants"], parent, header) is None
    assert schemas.verify_header(NETWORK, header, two.public_key)
    assert not schemas.verify_header(NETWORK, header, one.public_key)
    answer = transition.apply(NETWORK, first, made)
    assert answer["valid"] and answer["failed"] == [], answer
    assert header["state_root"] == state.state_root(NETWORK, answer["state"]).hex()
    assert (first, parent, [opening, following]) == before
    # The block after it: on the state the first one left, with the header of the first one as its parent,
    # and first proposed at the round that is given.
    then = chain_v1.block(answer["state"], header, one, [], round_=3)
    schemas.check("block", then, NETWORK)
    assert (then["header"]["level"], then["header"]["payload_round"]) == (2, 3)
    assert then["header"]["parent_hash"] == schemas.block_hash(NETWORK, header).hex()
    assert transition.cadence(first["constants"], header, then["header"]) is None
    assert transition.apply(NETWORK, answer["state"], then)["valid"] is True
    assert schemas.verify_header(NETWORK, then["header"], one.public_key)
    # A block whose transactions make it invalid leads to no state: its header commits to none, and the
    # block is refused for the rule it breaks.
    bad = chain_v1.block(first, parent, two, [{**following, "amount": 8}])
    schemas.check("block", bad, NETWORK)
    assert bad["header"]["state_root"] == chain_v1.NO_ROOT == "00" * 48
    assert transition.apply(NETWORK, first, bad) == {"valid": False, "rule": "wrong_signature", "at": 0}
    assert schemas.verify_header(NETWORK, bad["header"], two.public_key)


def test_the_votes_the_proposal_and_the_certificate_of_the_helper_are_signed():
    """Section 9.6: a vote and a proposal signed in the context of their
    kind, and a certificate that holds, under the address of each
    validator, the signature of its vote."""
    validators = _validators()
    pairs = [pair for pair, _ in validators]
    first = chain_v1.first_state(validators)
    made = chain_v1.block(first, state.first_header(chain_v1.genesis(first)), pairs[1], [])
    block_hash = schemas.block_hash(NETWORK, made["header"]).hex()
    for kind in ("preendorse", "endorse"):
        vote = chain_v1.vote(pairs[0], kind, 1, 2, block_hash)
        schemas.check("vote", vote, NETWORK)
        assert {name: vote[name] for name in vote if name != "signature"} == {
            "kind": kind, "level": 1, "round": 2, "block_hash": block_hash, "validator": ADDRESSES[0]}
        assert schemas.verify_message(NETWORK, vote, pairs[0].public_key)
        assert not schemas.verify_message(NETWORK, vote, pairs[1].public_key)
    message = chain_v1.proposal(pairs[1], 1, 0, block_hash)
    schemas.check("propose message", message, NETWORK)
    assert {name: message[name] for name in message if name != "signature"} == {
        "kind": "propose", "level": 1, "round": 0, "block_hash": block_hash, "validator": ADDRESSES[1]}
    assert schemas.verify_message(NETWORK, message, pairs[1].public_key)
    again = chain_v1.proposal(pairs[2], 1, 4, block_hash, valid_round=2)
    schemas.check("propose message", again, NETWORK)
    assert (again["round"], again["valid_round"], again["validator"]) == (4, 2, ADDRESSES[2])
    assert schemas.verify_message(NETWORK, again, pairs[2].public_key)
    # The certificate of endorsements of a block, at round 0 unless another is given: with its block it is a
    # final block.
    certificate = chain_v1.certificate(made, pairs[:3])
    schemas.check("certificate", certificate, NETWORK)
    schemas.check("final block", {"block": made, "certificate": certificate}, NETWORK)
    assert {name: certificate[name] for name in certificate if name != "signatures"} == {
        "kind": "endorse", "level": 1, "round": 0, "block_hash": block_hash}
    assert list(certificate["signatures"]) == [ADDRESSES[0], ADDRESSES[1], ADDRESSES[2]]
    for pair in pairs[:3]:
        assert schemas.verify_message(NETWORK, schemas.vote_of(certificate, pair.address), pair.public_key)
    # And the certificate of pre-endorsements that lets a block be proposed again travels with its proposal.
    proof = chain_v1.certificate(made, pairs, kind="preendorse", round_=2)
    assert (proof["kind"], proof["round"], len(proof["signatures"])) == ("preendorse", 2, 4)
    schemas.check("frame", {"kind": "proposal", "block": made, "proposal": message}, NETWORK)
    schemas.check("frame", {"kind": "proposal", "block": made, "proposal": again, "proof": proof}, NETWORK)
    for pair in pairs:
        assert schemas.verify_message(NETWORK, schemas.vote_of(proof, pair.address), pair.public_key)


def test_a_validator_that_rotated_signs_with_the_key_it_brought(monkeypatch):
    """Note, section 6.4: a `rotate_key` is signed by the key it replaces
    and by the key it brings, and from the next level the address signs
    with the new one. The helpers take the signer apart from the identity
    whose address stands in what is signed."""
    validators = _validators()
    pairs = [pair for pair, _ in validators]
    one, two = pairs[0], pairs[1]
    first = chain_v1.first_state(validators, {one.address: 10**9})
    parent = state.first_header(chain_v1.genesis(first))
    built = _counted(monkeypatch)
    newer = keys.Keypair(bytes([77]) * 32, NETWORK)          # an identity of this test alone: its hybrid key is used
    rotation = chain_v1.rotation(one, 0, newer)
    schemas.check("transaction", rotation, NETWORK)
    assert (rotation["kind"], rotation["sender"], rotation["nonce"]) == ("rotate_key", ADDRESSES[0], 0)
    assert rotation["params"]["new_public_key"] == keys.public_key_text(newer.public_key)
    assert schemas.verify_transaction(NETWORK, rotation, one.public_key) and schemas.verify_rotation(NETWORK, rotation)
    # The backup key it records is one nobody holds, and not the one of the identity whose hybrid key it
    # brings: no tree is built for a rotation.
    assert built == [] and chain_v1.rotation(one, 0, newer)["params"] == rotation["params"]
    assert len(keys.backup_key_from_text(rotation["params"]["new_backup_key"])) == 48
    made = chain_v1.block(first, parent, two, [rotation])
    answer = transition.apply(NETWORK, first, made)
    assert answer["valid"] and answer["failed"] == [], answer
    after = answer["state"]
    assert [entry["from"] for entry in after["keys"][one.address]] == [0, 2]
    assert state.current_key(after, one.address, 1) == one.public_key
    assert state.current_key(after, one.address, 2) == newer.public_key
    # From level 2 the address of the first identity signs with the key the rotation brought.
    then = chain_v1.block(after, made["header"], one, [], signer=newer)
    schemas.check("block", then, NETWORK)
    assert then["header"]["proposer"] == ADDRESSES[0] and transition.apply(NETWORK, after, then)["valid"] is True
    assert schemas.verify_header(NETWORK, then["header"], newer.public_key)
    assert not schemas.verify_header(NETWORK, then["header"], one.public_key)
    block_hash = schemas.block_hash(NETWORK, then["header"]).hex()
    vote = chain_v1.vote(one, "endorse", 2, 0, block_hash, signer=newer)
    message = chain_v1.proposal(one, 2, 0, block_hash, signer=newer)
    schemas.check("vote", vote, NETWORK)
    schemas.check("propose message", message, NETWORK)
    for signed in (vote, message):
        assert signed["validator"] == ADDRESSES[0]
        assert schemas.verify_message(NETWORK, signed, newer.public_key)
        assert not schemas.verify_message(NETWORK, signed, one.public_key)
    again = chain_v1.proposal(one, 2, 5, block_hash, valid_round=1, signer=newer)
    assert again["valid_round"] == 1 and schemas.verify_message(NETWORK, again, newer.public_key)
    # In a certificate the signature under its address is made by the key that is named for that address.
    certificate = chain_v1.certificate(then, pairs, signers={one.address: newer})
    schemas.check("final block", {"block": then, "certificate": certificate}, NETWORK)
    assert list(certificate["signatures"]) == [ADDRESSES[number] for number in range(4)]
    assert schemas.verify_message(NETWORK, schemas.vote_of(certificate, one.address), newer.public_key)
    assert not schemas.verify_message(NETWORK, schemas.vote_of(certificate, one.address), one.public_key)
    for pair in pairs[1:]:
        assert schemas.verify_message(NETWORK, schemas.vote_of(certificate, pair.address), pair.public_key)
    # And a transaction: its signer is not its sender.
    assert schemas.verify_transaction(NETWORK, chain_v1.sent(one, "transfer", 1, signer=newer, recipient=two.address,
                                                             amount=1), newer.public_key)


# ---------------------------------------------------------------------------
# A small chain
# ---------------------------------------------------------------------------

def test_a_small_chain_of_the_helper_is_made_of_blocks_that_follow_one_another():
    """Each block is proposed at round 0 by the validator the draw names,
    signed, applied and certified by every validator. A link holds what a
    test needs to judge its block: the state before it, the header of
    the block before it, the block, its proposal, its certificate and the
    state it leads to."""
    links = chain_v1.chain(3)
    assert len(links) == 3 and all(set(link) == {"state", "parent", "block", "proposal", "certificate", "after"}
                                   for link in links)
    first = links[0]["state"]
    state.check("genesis", chain_v1.genesis(first), NETWORK)
    assert links[0]["parent"] == state.first_header(chain_v1.genesis(first))
    assert [entry["address"] for entry in first["validators"]] == [ADDRESSES[number] for number in range(4)]
    assert len({entry["stake"] for entry in first["validators"]}) == 1
    for level, link in enumerate(links, 1):
        value, parent, made = link["state"], link["parent"], link["block"]
        header = made["header"]
        block_hash = schemas.block_hash(NETWORK, header).hex()
        assert value["level"] == level - 1 and header["level"] == level == link["after"]["level"]
        assert header["parent_hash"] == schemas.block_hash(NETWORK, parent).hex() and header["payload_round"] == 0
        assert header["proposer"] == transition.proposer(NETWORK, value, schemas.block_hash(NETWORK, parent), 0)
        assert transition.cadence(value["constants"], parent, header) is None and made["transactions"] == []
        assert transition.apply(NETWORK, value, made) == {"valid": True, "state": link["after"], "failed": []}
        state.check("state", link["after"], NETWORK)
        schemas.check("final block", {"block": made, "certificate": link["certificate"]}, NETWORK)
        schemas.check("frame", {"kind": "proposal", "block": made, "proposal": link["proposal"]}, NETWORK)
        assert link["proposal"]["validator"] == header["proposer"] and link["proposal"]["block_hash"] == block_hash
        assert list(link["certificate"]["signatures"]) == [ADDRESSES[number] for number in range(4)]
        assert (link["certificate"]["kind"], link["certificate"]["round"]) == ("endorse", 0)
    # Each link starts where the one before it ends.
    for earlier, later in zip(links, links[1:]):
        assert later["state"] is earlier["after"] and later["parent"] is earlier["block"]["header"]
    # The same call builds the same chain: no block of it holds a signature that the next one is drawn from.
    again = chain_v1.chain(3)
    assert [link["block"]["header"]["proposer"] for link in again] == [
        link["block"]["header"]["proposer"] for link in links]
    assert [schemas.signed_header(link["block"]["header"]) for link in again] == [
        schemas.signed_header(link["block"]["header"]) for link in links]


def test_a_small_chain_holds_what_a_test_gives_it():
    """The number of validators and their weight, accounts that hold
    funds, the parameters and the constants of the first state, and what
    each block holds: a function that is given the state before a block
    says which transactions it carries."""
    receiver = chain_v1.address("a receiver")
    pairs = [identities_v1.identity(number) for number in range(2)]
    seen = []

    def carried(value: dict) -> list:
        seen.append(value["level"])
        sender = pairs[value["level"] % 2]
        return [chain_v1.sent(sender, "transfer", value["nonces"].get(sender.address, 0), recipient=receiver,
                              amount=100 + value["level"])]

    links = chain_v1.chain(4, validators=2, weight=7, funded={receiver: 1}, constants={"epoch_blocks": 2},
                           parameters={"fee_floor_enabled": False}, transactions=carried)
    first, last = links[0]["state"], links[-1]["after"]
    assert seen == [0, 1, 2, 3] and len(links) == 4
    assert first["validators"] == [{"address": ADDRESSES[0], "stake": 7}, {"address": ADDRESSES[1], "stake": 7}]
    assert first["constants"]["epoch_blocks"] == 2 and first["parameters"]["fee_floor_enabled"] is False
    assert first["balances"][receiver] == 1 and first["balances"][ADDRESSES[0]] == chain_v1.FUNDS
    assert last["balances"][receiver] == 1 + 100 + 101 + 102 + 103 and last["nonces"] == {
        ADDRESSES[0]: 2, ADDRESSES[1]: 2}
    assert [len(link["block"]["transactions"]) for link in links] == [1, 1, 1, 1]
    assert all(list(link["certificate"]["signatures"]) == [ADDRESSES[0], ADDRESSES[1]] for link in links)
    # One validator, and no block at all.
    alone = chain_v1.chain(1, validators=1)
    assert alone[0]["block"]["header"]["proposer"] == ADDRESSES[0] and chain_v1.chain(0) == []
    # A chain is made of blocks that are applied: transactions that make one invalid are said, with the
    # level and the rule.
    with pytest.raises(ValueError, match="level 2.*wrong_nonce"):
        chain_v1.chain(3, transactions=lambda value: [] if value["level"] == 0 else [
            chain_v1.sent(pairs[0], "transfer", 5, recipient=receiver, amount=1)])
