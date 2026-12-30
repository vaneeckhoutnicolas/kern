# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a block would not charge finds no place in a mempool.

A transaction waits in the mempool of a node to be charged by a block. One
that every block refuses pays nothing, and a place it holds is held for
nothing: a queue of the creations or of the calls of contracts has few
places (docs/mempool-rpc-hardening.md). What holds it here:

- each rule by which a block refuses one transaction (kern/transition.py) is
  one the door knows (kern/ledger.py) under the same name, or one of the
  bounds of a block, for which a transaction waits its turn: a rule that is
  new in the module fails the first test;
- the door refuses a first transaction whose public key another account has
  had, and takes one first transaction for a public key at a time;
- the keys of an account are carried by its transaction of the nonce its
  account is at, and by no other;
- what a block changes for the start of a run is looked at again once the
  block is applied, on a node that proposes as on one that does not: the
  public key it carries and the fee it pays;
- when a block changes the key of an account, what waited of that account
  leaves, wherever it stands: it is signed with the key that is replaced."""

from __future__ import annotations

import ast
import asyncio
import copy
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
import kern.node
from kern import keys, ledger, schemas, transition
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger, Waiting
from kern.node import Node
from kern.schemas import INT_MAX
from kern.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
NETWORK = identities_v1.NETWORK
VALIDATOR, HOLDER, OTHER, PAYEE = (identities_v1.identity(number) for number in range(250, 254))
NEWCOMER, NEWER = identities_v1.identity(254), identities_v1.identity(255)
TREASURY = identities_v1.identity(256)
NOBODY = chain_v1.address("nobody")
SMALL = "contract Small { storage { n: int, } entry add() { n = n + 1; } }"
KINDS = pytest.mark.parametrize("kind", ["originate", "call"])
PLACES = 8                                      # of a queue here, in the place of 64

# The bounds of a block: a transaction that finds no room in one waits for a later one, which charges it. Each is
# answered by a building, and by no door.
BOUNDS = {"block_too_large", "too_many_executions", "contracts_grow_too_much"}


def _another(pair, number: int) -> tuple[str, str]:
    """Another account of the same public key: its address and its backup key, any 48 bytes."""
    backup = bytes([number + 1]) * 48
    return keys.account_address(NETWORK, pair.public_key, backup), keys.backup_key_text(backup)


def _first(pair, kind: str = "transfer", number: int | None = None, nonce: int = 0, signer=None, **fields) -> dict:
    """A transaction that carries keys: those of `pair`, or those of its other account of a number."""
    said = {"originate": {"code": SMALL, "initial_storage": {}}, "transfer": {"recipient": PAYEE.address, "amount": 1},
            "call": {"recipient": NOBODY, "amount": 0, "entry": "add", "params": {}}}[kind]
    tx = chain_v1.sent(pair, kind, nonce, **{**said, **chain_v1.carried(pair), **fields})
    if number is not None:
        address, backup = _another(pair, number)
        tx = {**tx, "sender": address, "backup_key": backup}
    tx.pop("signature")
    return {**tx, "signature": schemas.sign_transaction(signer or pair, tx)}


def _later(pair, kind: str, nonce: int, number: int | None = None, signer=None, **fields) -> dict:
    """The same without the keys, as an account that has one sends it."""
    tx = {name: value for name, value in _first(pair, kind, number, nonce=nonce, **fields).items()
          if name not in ("public_key", "backup_key", "signature")}
    return {**tx, "signature": schemas.sign_transaction(signer or pair, tx)}


def _state(**constants) -> dict:
    """A first state: HOLDER and OTHER have a key and funds, NEWCOMER and NEWER funds and no key, as do eight other
    accounts of the public key of HOLDER and three of the one of NEWCOMER."""
    funded = {pair.address: chain_v1.FUNDS for pair in (HOLDER, OTHER, NEWCOMER, NEWER)}
    funded.update({_another(HOLDER, number)[0]: chain_v1.FUNDS for number in range(PLACES)})
    funded.update({_another(NEWCOMER, number)[0]: chain_v1.FUNDS for number in range(3)})
    return chain_v1.first_state([(VALIDATOR, chain_v1.STAKE), (HOLDER, 1), (OTHER, 1)], funded,
                                constants={"creations_per_block": 1, "calls_per_block": 1, **constants})


# ---------------------------------------------------------------------------
# The rules of the two, side by side
# ---------------------------------------------------------------------------

def _names(module: str, *functions: str, said: str = "") -> set[str]:
    """The rules that functions of a module name in what they return: a text that is a name, or the name a text
    begins with, before what follows it (`said`)."""
    tree = ast.parse((ROOT / "kern" / f"{module}.py").read_text(encoding="utf-8"))
    names: set[str] = set()
    above = {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}
    found = [node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name in functions]
    assert len(found) == len(functions)
    for function in found:
        for node in ast.walk(function):
            if isinstance(node, ast.Return) or isinstance(node, ast.Assign) and ast.unparse(node.targets[0]) == "rule":
                for text in ast.walk(node):
                    if isinstance(text, ast.Name) and text.id == "SIGNATURE_RULE":
                        names.add(transition.SIGNATURE_RULE)
                    if isinstance(text, ast.Constant) and isinstance(text.value, str) and said in text.value:
                        name = text.value.split(said)[0] if said else text.value
                        if re.fullmatch("[a-z]+(_[a-z]+)+", name) and not isinstance(above.get(text), ast.Subscript):
                            names.add(name)
    return names


def test_the_door_knows_every_rule_by_which_a_block_refuses_a_transaction():
    """The names are read in the text of the two modules. Those of a block
    are its own rules of one transaction, those of the keys and the one of
    the signature; those of a building are the same and its three bounds."""
    block = _names("transition", "_unpaid", "_key_rule", "_charged")
    assert block == set(transition.BLOCK_RULES) - BOUNDS | set(transition.KEY_RULES) | {transition.SIGNATURE_RULE}
    assert _names("transition", "offer") - block == BOUNDS
    assert _names("ledger", "door", "verdict", said=": ") - {"too_long"} == block


BROKEN = {
    "fee_under_floor": lambda state: _later(HOLDER, "call", 0, fee=1),
    "sent_by_treasury": lambda state: _later(TREASURY, "transfer", 0),
    "wrong_chain": lambda state: _later(HOLDER, "call", 0, chain_id="kern-another"),
    "wrong_nonce": lambda state: _later(OTHER, "call", INT_MAX),
    "unpaid_fee": lambda state: _later(HOLDER, "call", 0, fee=chain_v1.FUNDS * 10),
    "key_missing": lambda state: _later(NEWCOMER, "call", 0),
    "key_carried_again": lambda state: _first(HOLDER, "call"),
    "key_of_another": lambda state: _first(NEWCOMER, "call", **chain_v1.carried(NEWER)),
    "not_a_key": lambda state: _of_no_point(state),
    "key_known": lambda state: _first(HOLDER, "call", 3),
    "wrong_signature": lambda state: _later(HOLDER, "call", 0, signer=OTHER),
}


def _of_no_point(state: dict) -> dict:
    """A first transaction whose public key has no point of the curve, from the address of that key."""
    public = NEWCOMER.public_key[:1_953] + bytes(96)
    address = keys.account_address(NETWORK, public, NEWCOMER.backup_key)
    state["balances"][address], state["total_supply"] = chain_v1.FUNDS, state["total_supply"] + chain_v1.FUNDS
    return {**_first(NEWCOMER, "call"), "sender": address, "public_key": keys.public_key_text(public)}


@pytest.mark.parametrize("rule", list(BROKEN))
def test_the_door_refuses_what_a_block_refuses_by_the_same_name(rule):
    """One transaction for each rule, which breaks it alone when its turn
    comes: a building does not take it, and the door does not either."""
    state = _state()
    state["treasury_address"] = TREASURY.address
    state["balances"][TREASURY.address] = chain_v1.FUNDS
    state["nonces"][OTHER.address] = INT_MAX if rule == "wrong_nonce" else 0
    tx = BROKEN[rule](state)
    building = transition.begin(NETWORK, state, VALIDATOR.address)
    assert building.offer(tx) == (transition.EVICTED, rule)
    assert (ledger.door(NETWORK, state, tx) or "taken").split(":")[0] == rule


def test_each_rule_of_a_block_has_its_transaction_here():
    assert set(BROKEN) == set(transition.BLOCK_RULES) - BOUNDS | set(transition.KEY_RULES) | {transition.SIGNATURE_RULE}


# ---------------------------------------------------------------------------
# Two nodes of one chain: a validator, and one that proposes nothing
# ---------------------------------------------------------------------------

@pytest.fixture
def nodes(tmp_path, monkeypatch):
    """A validator and a node without a validator key, on the same genesis; a block holds one creation and one call,
    and a queue PLACES of them."""
    monkeypatch.setattr(kern.node, "EXECUTION_QUEUE_BLOCKS", PLACES)
    genesis = chain_v1.genesis(_state())
    made = []
    for name, baker in (("validator", BakerConfig(Keyring(VALIDATOR.address, [VALIDATOR]), sign_from_level=1)),
                        ("plain", None)):
        chain = Ledger(copy.deepcopy(genesis))
        made.append(Node(str(tmp_path / name), chain, Storage(str(tmp_path / name)), baker, rpc_port=0, p2p_port=0,
                         peers=[], block_time=1.0, clock=chain.earliest))
    yield made
    for node in made:
        node.storage.close()


def _level(validator: Node, *followers: Node) -> list:
    """The validator makes the next block final, whatever round it is drawn for, and the others apply it. Returns its
    transactions."""
    async def go() -> None:
        while validator.chain.proposer(validator._round) != VALIDATOR.address:
            validator._round += 1
        validator._refresh_engine()
        validator._proposed_this_round = False
        await validator._propose()
        await validator._try_finalize()
        final = validator.storage.get_block_by_level(validator.chain.height)
        for node in followers:
            await node._take_block({"block": final["block"], "certificate": final["certificate"]})
            assert node.chain.height == validator.chain.height
    height = validator.chain.height
    asyncio.run(go())
    assert validator.chain.height == height + 1
    return validator.storage.get_block_by_level(height + 1)["block"]["transactions"]


def _held(node: Node) -> list:
    return [(row.kind, row.sender, row.nonce) for row in node.storage.waiting()]


@KINDS
def test_accounts_of_one_public_key_hold_no_place_of_a_queue(nodes, kind):
    """Eight accounts have the public key of an account that has a key, each
    with a backup key of its own, and funds. The first transaction of each
    is signed as it is, and no block takes it. The door refuses the eight, on
    a node that proposes and on one that does not, and the execution of
    another sender finds a place."""
    refused = "key_known: another account has had the public key it carries"
    for node in nodes:
        assert [node.admit_transaction(_first(HOLDER, kind, number)) for number in range(PLACES)] == [refused] * PLACES
        assert node.admit_transaction(_later(OTHER, kind, 0)) is None and node.storage.mempool_size() == 1
    assert [tx["sender"] for tx in _level(*nodes)] == [OTHER.address]
    assert [_held(node) for node in nodes] == [[], []]
    assert all(nodes[0].chain.state["balances"][_another(HOLDER, number)[0]] == chain_v1.FUNDS
               for number in range(PLACES))


@KINDS
def test_one_first_transaction_of_a_public_key_waits_at_a_time(nodes, kind):
    """Four accounts of one public key that no account has had: the first
    transaction of one of them waits, and those of the others are refused
    while it does. One that its sender can no longer pay gives way. Once a
    block has recorded the key, the others are refused for good."""
    validator, plain = nodes
    waits = "key_known: the first transaction of another account that carries this public key already waits"
    for node in nodes:
        node.chain.state["balances"][_another(NEWCOMER, 0)[0]] = 5 * chain_v1.FEE
        assert node.admit_transaction(_first(NEWCOMER, kind, 0, fee=5 * chain_v1.FEE)) is None
        assert node.admit_transaction(_first(NEWCOMER, kind, 1)) == waits
        assert node.admit_transaction(_first(NEWCOMER, kind)) == waits
        assert node.admit_transaction(_first(NEWCOMER, "transfer", 0)) == kern.node.NONCE_TAKEN
        node.chain.state["balances"][_another(NEWCOMER, 0)[0]] = 4 * chain_v1.FEE
        assert node.admit_transaction(_first(NEWCOMER, kind)) is None                       # the first one is dead
        assert _held(node) == [(kind, NEWCOMER.address, 0)]
        assert node.admit_transaction(_first(NEWCOMER, kind, 1)) == waits
    assert [tx["sender"] for tx in _level(validator, plain)] == [NEWCOMER.address]
    for node in nodes:
        assert node.admit_transaction(_first(NEWCOMER, kind, 1)) == (
            "key_known: another account has had the public key it carries")
        assert node.admit_transaction(_first(NEWER, kind)) is None


@KINDS
def test_the_keys_of_an_account_are_carried_by_the_transaction_it_is_at_and_by_no_other(nodes, kind):
    """A transaction that carries keys above the nonce of its account is one
    that no block takes: the account has its key when its turn comes. One
    without keys, at the nonce of an account that has none, is another: it
    is refused also while a transaction that carries them waits, one that
    its sender can no longer pay. One that follows the first is taken."""
    def rule(node: Node, tx: dict) -> str:
        return (node.admit_transaction(tx) or "taken").split(":")[0]

    for node in nodes:
        assert [rule(node, _first(NEWCOMER, "transfer", nonce=nonce)) for nonce in (1, 5)] == ["key_carried_again"] * 2
        assert rule(node, _later(NEWCOMER, kind, 0)) == "key_missing"
        assert node.admit_transaction(_first(NEWCOMER, "transfer", fee=chain_v1.FUNDS)) is None
        assert node.admit_transaction(_later(NEWCOMER, kind, 1)) is None
        node.chain.state["balances"][NEWCOMER.address] = chain_v1.FUNDS - 1
        assert rule(node, _later(NEWCOMER, kind, 0)) == "key_missing"
        assert (kind, NEWCOMER.address, 0) not in _held(node)


# ---------------------------------------------------------------------------
# What a block changes for the start of a run
# ---------------------------------------------------------------------------

@KINDS
@pytest.mark.parametrize("by", ["a first transaction", "a rotation", "a first transaction, then a rotation"])
def test_a_run_whose_first_key_a_block_gives_to_another_account_leaves(nodes, kind, by):
    """The node that proposes nothing holds the run of an account: a first
    transaction, a transfer, then three executions. The validator holds the
    first transaction of another account of the same public key, and its
    block records that key. No block takes the run any more: it leaves with
    its executions, and the queue is free. So it does when the block records
    the key for an account that rotates to it, and when the account that
    brings it leaves it for another key in the same block."""
    validator, plain = nodes
    assert plain.admit_transaction(_first(NEWCOMER, "transfer", 0)) is None
    assert [plain.admit_transaction(_later(NEWCOMER, kind, nonce, 0)) for nonce in (1, 2, 3)] == [None] * 3
    assert plain.admit_transaction(_later(OTHER, kind, 0)) is None
    takers = {"a first transaction": [_first(NEWCOMER, "transfer")],
              "a rotation": [chain_v1.rotation(HOLDER, 0, NEWCOMER)],
              "a first transaction, then a rotation": [
                  _first(NEWCOMER, "transfer"), chain_v1.rotation(NEWCOMER, 1, NEWER)]}[by]
    assert [validator.admit_transaction(tx) for tx in takers] == [None] * len(takers)
    assert len(_level(validator, plain)) == len(takers)
    assert _held(plain) == [(kind, OTHER.address, 0)]


@KINDS
def test_a_run_signed_with_a_key_that_a_block_replaces_leaves(nodes, kind):
    """A rotation, then a transfer and two executions, all signed with the
    key the rotation replaces: they could be charged in the block of the
    rotation, and not in a later one. The block of the validator holds the
    rotation alone. The rest leaves the other node, and the run signed with
    the new key is taken. The run of a sender that rotates nothing stays."""
    validator, plain = nodes
    turned = chain_v1.rotation(HOLDER, 0, NEWER)
    assert plain.admit_transaction(turned) is None and validator.admit_transaction(turned) is None
    assert plain.admit_transaction(_later(HOLDER, "transfer", 1)) is None
    assert [plain.admit_transaction(_later(HOLDER, kind, nonce)) for nonce in (2, 3)] == [None, None]
    kept = [_later(OTHER, "transfer", 0), _later(OTHER, kind, 1)]
    assert [plain.admit_transaction(tx) for tx in kept] == [None, None]
    assert [tx["kind"] for tx in _level(validator, plain)] == ["rotate_key"]
    assert _held(plain) == [("transfer", OTHER.address, 0), (kind, OTHER.address, 1)]
    again = [_later(HOLDER, kind, nonce, signer=NEWER) for nonce in (1, 2)]
    assert [plain.admit_transaction(tx) for tx in again] == [None, None]


@KINDS
def test_what_waited_behind_a_gap_signed_with_a_replaced_key_leaves_and_can_be_sent_again(nodes, kind):
    """A rotation, and a transfer that waits behind a gap, signed with the
    key the rotation replaces. No execution follows the transfer when the
    block of the rotation comes, and it leaves all the same. Its sender
    signs it again with the new key: the node takes it at the same nonce,
    with the run around it, which the next blocks charge whole."""
    validator, plain = nodes
    turned = chain_v1.rotation(HOLDER, 0, NEWER)
    assert [plain.admit_transaction(tx) for tx in (turned, _later(HOLDER, "transfer", 2))] == [None, None]
    assert validator.admit_transaction(turned) is None
    assert [tx["kind"] for tx in _level(validator, plain)] == ["rotate_key"] and _held(plain) == []
    again = [_later(HOLDER, "transfer", 1, signer=NEWER), _later(HOLDER, "transfer", 2, signer=NEWER),
             *(_later(HOLDER, kind, nonce, signer=NEWER) for nonce in (3, 4))]
    for node in nodes:
        assert [node.admit_transaction(tx) for tx in again] == [None] * 4
    assert [tx["nonce"] for _ in range(2) for tx in _level(validator, plain)] == [1, 2, 3, 4]
    assert [_held(node) for node in nodes] == [[], []]


@KINDS
def test_a_rotation_that_fails_lets_nothing_go_and_no_block_has_a_signature_verified_again(nodes, monkeypatch, kind):
    """A rotation to a public key that another account has had is charged and
    fails: the key of its sender is what it was, and what waited stays. The
    door is asked about nothing that waits: neither by this block, nor by
    one that holds a transfer of each run, nor by one whose rotation
    succeeds."""
    validator, plain = nodes
    runs = {pair: [_later(pair, "transfer", nonce) for nonce in (1, 2)] + [_later(pair, kind, 3)]
            for pair in (HOLDER, OTHER)}
    fails, turned = chain_v1.rotation(HOLDER, 0, OTHER), chain_v1.rotation(OTHER, 0, NEWER)
    for tx in (fails, turned, *runs[HOLDER], *runs[OTHER]):
        assert plain.admit_transaction(tx) is None
    looked: list = []
    door = kern.node.door
    monkeypatch.setattr(kern.node, "door", lambda *given, **named: (looked.append(given[2]), door(*given, **named))[1])

    def level(*given: dict) -> list:
        assert [validator.admit_transaction(tx) for tx in given] == [None] * len(given)
        looked.clear()
        return [tx["kind"] for tx in _level(validator, plain)]

    assert level(fails) == ["rotate_key"] and looked == [] and len(_held(plain)) == 7
    assert level(runs[HOLDER][0]) == ["transfer"] and looked == [] and len(_held(plain)) == 6
    assert level(turned) == ["rotate_key"] and looked == []
    assert _held(plain) == [("transfer", HOLDER.address, 2), (kind, HOLDER.address, 3)]


@KINDS
def test_an_execution_that_pays_less_than_the_floor_a_block_leaves_leaves_its_queue(nodes, kind):
    """The floor goes up: a run whose fees are under it leaves the node that
    proposes nothing at the next block, which holds none of its senders, and
    one whose fees are over it stays. So does a transfer under the floor,
    which holds no place of a queue."""
    validator, plain = nodes
    low = [_later(HOLDER, kind, nonce) for nonce in (0, 1)]
    high = _later(OTHER, kind, 0, fee=5 * chain_v1.FEE)
    assert [plain.admit_transaction(tx) for tx in (*low, high, _first(NEWCOMER, "transfer"))] == [None] * 4
    for node in nodes:
        node.chain.state["parameters"]["fee_floor_base"] = 2 * chain_v1.FEE
    assert _level(validator, plain) == []
    assert _held(plain) == [(kind, OTHER.address, 0), ("transfer", NEWCOMER.address, 0)]


@KINDS
@pytest.mark.parametrize("what", ["the floor", "the balance"])
def test_executions_behind_a_transfer_that_no_block_charges_any_more_leave_with_it(nodes, kind, what):
    """A transfer, then two executions that would pay enough. The floor goes
    over the fee of the transfer, or its sender no longer holds that fee: no
    block takes it, nor what follows it. The run leaves at the next block,
    and the one of another sender, of the same three, stays."""
    validator, plain = nodes
    price = {"the floor": chain_v1.FEE, "the balance": 9 * chain_v1.FEE}[what]
    for pair, fee in ((HOLDER, price), (OTHER, 5 * chain_v1.FEE)):
        run = [_later(pair, "transfer", 0, fee=fee)]
        run += [_later(pair, kind, nonce, fee=4 * chain_v1.FEE) for nonce in (1, 2)]
        assert [plain.admit_transaction(tx) for tx in run] == [None] * 3
    for node in nodes:
        if what == "the floor":
            node.chain.state["parameters"]["fee_floor_base"] = 2 * chain_v1.FEE
        else:
            node.chain.state["balances"][HOLDER.address] = 8 * chain_v1.FEE
    assert _level(validator, plain) == []
    assert _held(plain) == [("transfer", OTHER.address, 0), (kind, OTHER.address, 1), (kind, OTHER.address, 2)]


# ---------------------------------------------------------------------------
# What the door is told of the keys
# ---------------------------------------------------------------------------

def test_a_chain_knows_the_public_keys_of_its_registry_after_each_block_and_after_a_restart(nodes, monkeypatch):
    """The keys the chain knows are read off its registry once, and what
    each block records is added: a first transaction, a rotation, both of
    one account in one block. A chain that starts from a stored state reads
    them again."""
    validator, plain = nodes

    def registry(chain: Ledger) -> set:
        return {entry["public_key"] for entries in chain.state["keys"].values() for entry in entries}

    def known(chain: Ledger) -> set:
        chain.knows_key("")
        return set(chain._known_keys)

    assert known(plain.chain) == registry(plain.chain) and len(registry(plain.chain)) == 3
    third = identities_v1.identity(257)
    for given in ([_first(NEWCOMER, "transfer"), _later(OTHER, "transfer", 0)], [chain_v1.rotation(HOLDER, 0, NEWER)],
                  [_first(NEWER, "transfer")], [chain_v1.rotation(NEWCOMER, 1, third)]):
        for tx in given:
            validator.admit_transaction(tx)
        _level(validator, plain)
        assert known(plain.chain) == registry(plain.chain) == registry(validator.chain)
    assert len(registry(plain.chain)) == 6                      # NEWER carried a key that HOLDER had by then
    assert plain.chain.knows_key(keys.public_key_text(third.public_key)) and not plain.chain.knows_key("kpk1.")
    again = Ledger(plain.chain.genesis, head=plain.chain.head, state=plain.chain.state)
    assert known(again) == registry(plain.chain)


def test_a_mempool_finds_a_first_transaction_by_the_public_key_it_carries(tmp_path):
    """A row holds the public key its transaction carries, and none when it
    carries none. A database whose mempool lacks that column is given it."""
    storage = Storage(str(tmp_path))
    first, other, later = (Waiting.of(NETWORK, tx) for tx in (
        _first(NEWCOMER, "transfer"), _first(NEWER, "call"), _later(HOLDER, "call", 0)))
    assert all(storage.add_to_mempool(row) for row in (first, other, later))
    found = storage.first_with(keys.public_key_text(NEWCOMER.public_key))
    assert [(row.hash_hex, row.sender) for row in found] == [(first.hash_hex, NEWCOMER.address)]
    assert storage.first_with(keys.public_key_text(HOLDER.public_key)) == storage.first_with("") == []
    storage.conn.execute("DROP INDEX mempool_public_key")
    storage.conn.execute("ALTER TABLE mempool DROP COLUMN public_key")
    storage.close()
    storage = Storage(str(tmp_path))
    assert "public_key" in {row[1] for row in storage.conn.execute("PRAGMA table_info(mempool)")}
    assert storage.mempool_size() == 3
    storage.close()
