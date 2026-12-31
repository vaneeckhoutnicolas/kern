# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The key with which a node judges a signature is the one that counts.

While a declaration of a validator stands, no hybrid signature of it
counts, whatever key the registry holds for it (docs/api-stability.md,
section 9.14), save for the block that carries its withdrawal. What the
node reads is what kern.transition answers (`signing_key` and those that
read it), and no part of the node reads the registry in its place:

- the door of the mempool refuses the transactions of such a validator, by
  the name a block refuses them with, and what waited of it leaves with the
  block that includes its declaration, which holds nothing it sent; its
  peers brought them in good faith, and nothing is counted against them;
- a node that starts on a stored block verifies its certificate with the
  keys that counted at its level, those of the block of a withdrawal
  included;
- the keys that no other account may carry are those that signed what
  recorded them (kern.state.proved).
"""

from __future__ import annotations

import ast
import asyncio
import copy
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import declared_world as world
import kern.node
from declared_world import NETWORK
from emergency_world import declared, departed, hybrid, validator
from kern import keys, ledger, schemas, transition
from kern.ledger import Ledger
from kern.storage import Refusal, Storage

ROOT = Path(__file__).resolve().parent.parent

# Who reads the registry itself. The module that says which key counts, and the rules of an emergency; and in the
# node, the answer of `/account`, which says whether an account has recorded a key: no signature is judged by it.
READERS = {("kern/rpc.py", "nonce"), ("kern/rpc.py", "build_app"), ("kern/state.py", "current_key"),
           ("kern/transition.py", "signing_key")}


def test_no_part_of_the_node_reads_the_registry_to_judge_a_signature():
    found = set()
    for path in sorted((ROOT / "kern").glob("*.py")):
        for function in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
                found |= {(f"kern/{path.name}", function.name) for node in ast.walk(function)
                          if isinstance(node, (ast.Name, ast.Attribute))
                          and getattr(node, "attr", getattr(node, "id", "")) in ("current_key", "key_at")}
    assert found == READERS


# ---------------------------------------------------------------------------
# The door and the queues
# ---------------------------------------------------------------------------

def test_the_door_refuses_what_a_declared_validator_sends_as_a_block_does():
    chain = world.with_a_declaration(3)
    tx = world.sent(3, 0)
    assert ledger.door(NETWORK, world.Chain().state, tx) is None
    assert ledger.door(NETWORK, chain.state, tx) == ledger.NOT_COUNTED
    block = chain.next(transactions=[tx])
    assert transition.apply(NETWORK, chain.state, block)["rule"] == "wrong_signature"
    assert ledger.NOT_COUNTED.startswith("wrong_signature: ")
    assert ledger.door(NETWORK, chain.state, world.sent(1, 0)) is None
    # From the level after the block of its withdrawal, its transactions count again.
    chain.add([world.withdrawal(3)])
    assert ledger.door(NETWORK, chain.state, tx) is None
    false = {**tx, "amount": 2}
    assert ledger.door(NETWORK, chain.state, false).startswith("wrong_signature") \
        and ledger.door(NETWORK, chain.state, false) != ledger.NOT_COUNTED


def test_what_waits_of_a_validator_leaves_with_the_block_of_its_declaration(tmp_path):
    chain = world.with_a_declaration(3)
    one = world.node(tmp_path / "one", 0)
    table = world.Table([one])
    mine, others = [world.sent(3, nonce) for nonce in (0, 1, 3)], [world.sent(1, 0)]

    async def run():
        for tx in [*mine, *others]:
            assert not await table.give(one, "transaction", tx)
        assert one.storage.mempool_size() == 4
        await table.give(one, "block", chain.finals[0])
        assert chain.finals[0]["block"]["transactions"] == []
        assert [row.sender for row in one.storage.waiting()] == [validator(1)]
        # A peer that has not that block relays them still: none is taken, and none is counted against it.
        for tx in mine:
            assert not await table.give(one, "transaction", tx)
        assert one.storage.mempool_size() == 1
        assert await table.give(one, "transaction", {**world.sent(2, 0), "amount": 2})
        # They are taken again, the same, once they count.
        chain.add([world.withdrawal(3)])
        await table.give(one, "block", chain.finals[1])
        for tx in mine:
            assert not await table.give(one, "transaction", tx)
        assert one.storage.mempool_size() == 4
    asyncio.run(run())
    one.storage.close()


# ---------------------------------------------------------------------------
# The keys that are known
# ---------------------------------------------------------------------------

def test_the_known_keys_are_those_that_signed_what_recorded_them():
    """In the registry of an emergency, the key that a declaration or a
    rescue names stands beside the others, and whoever saw it could have
    named it first: it closes the door to nobody."""
    chain = world.Chain()
    state = departed(copy.deepcopy(dict(chain.state)), 1)
    state["level"] = 5
    seen, proved = chain_v1.identities_v1.identity(700, NETWORK), chain_v1.identities_v1.identity(701, NETWORK)
    holder = validator(2)
    state["keys"][holder] = [*state["keys"][holder],
                             {"from": 1, "public_key": keys.public_key_text(proved.public_key),
                              "backup_key": keys.backup_key_text(proved.backup_key)},
                             {"from": 4, "public_key": keys.public_key_text(seen.public_key),
                              "backup_key": keys.backup_key_text(seen.backup_key)}]
    held = Ledger(chain.ledger.genesis, head=chain.ledger.head, state=state)
    assert held.knows_key(keys.public_key_text(proved.public_key))
    assert not held.knows_key(keys.public_key_text(seen.public_key))
    assert held._known_keys == {entry["public_key"] for number in world.EVERYONE
                                for entry in chain.state["keys"][validator(number)]} | {
                                    keys.public_key_text(proved.public_key)}
    # And without that set, the door looks through the registry the same way.
    normal = {**state, "regimes": chain.state["regimes"], "schemes": chain.state["schemes"]}
    for pair, given, known in ((proved, state, True), (seen, state, False), (seen, normal, True)):
        given["balances"][pair.address] = chain_v1.FUNDS
        first = chain_v1.sent(pair, "transfer", 0, recipient=validator(1), amount=1, **chain_v1.carried(pair))
        assert ledger.door(NETWORK, given, first).startswith("key_known" if known else "wrong_signature"), known


# ---------------------------------------------------------------------------
# A start on a stored block
# ---------------------------------------------------------------------------

def _stored(directory: Path, chain: world.Chain) -> None:
    """The chain in a data directory, as a node that stopped at its head leaves it."""
    one = world.node(directory, None)

    async def run():
        for final in chain.finals:
            await one._take_block(final)
    asyncio.run(run())
    assert one.chain.height == len(chain.finals)
    one.storage.save_state(dict(one.chain.state), one.chain.height)
    one.storage.close()


@pytest.mark.parametrize("objects", [("declaration",), ("declaration", "nothing"), ("declaration", "withdrawal")])
def test_a_node_starts_on_the_blocks_of_a_declaration_and_of_a_withdrawal(tmp_path, objects):
    """The signature of the validator counts for these two blocks: it
    proposes the last one of each chain that it may, and its endorsement is
    in the certificate."""
    chain = world.Chain()
    for name in objects:
        given = {"declaration": [declared(3)], "withdrawal": [world.withdrawal(3)], "nothing": []}[name]
        chain.add(given, number=3 if given else 0, by=(1, 2, 3) if given else (0, 1, 2))
    _stored(tmp_path / "one", chain)
    storage = Storage(str(tmp_path / "one"))
    assert kern.node.load_chain(storage, lambda: world.FAR).head_hash == chain.ledger.head_hash
    storage.close()


def test_a_start_refuses_a_stored_certificate_that_a_declared_validator_signed():
    chain = world.with_a_declaration(3)
    chain.add(number=0, by=(0, 1, 2))
    kern.node._signed_under(NETWORK, chain.state, chain.finals[1:])
    block = chain.finals[1]["block"]
    with pytest.raises(Refusal, match="carries a signature of " + validator(3)):
        kern.node._signed_under(NETWORK, chain.state, [world.final(block)])
    header = {**block["header"], "proposer": validator(3)}
    header["signature"] = schemas.sign_header(hybrid(3), {name: value for name, value in header.items()
                                                          if name != "signature"})
    with pytest.raises(Refusal, match="the header of the stored block 2"):
        kern.node._signed_under(NETWORK, chain.state, [{**chain.finals[1], "block": {**block, "header": header}}])
