# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A validator that has declared stops no finality.

From the level after the block that includes the declaration of a
validator, no hybrid signature of it counts (docs/api-stability.md,
section 9.14), and a certificate that holds one is refused. The engine and
the node read the key of a validator where the rules of kern.transition
read it (`counted_key`), so that what a validator signs then is worth
nothing, whenever it comes:

- the engine takes no vote of it, puts none in a certificate, and counts
  the quorum without it, be that vote the first one to come;
- a vote that came before that block, for the level after it, goes when
  the block is final;
- a node that is one block behind takes such a vote and relays it: the
  node that has the block drops it, and does not count it against the
  connection. A signature that no key of its validator made is counted.

The nodes of the tests are whole ones (kern.node.Node), on a table that
hands each frame of one to the others (tests/declared_world.py).
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import declared_world as world
from declared_world import NETWORK, message
from emergency_world import declared, validator
from kern import schemas, transition
from kern.bft import MsgKind

X, Y = "aa" * 48, "bb" * 48
HONEST = (0, 1, 2)


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["preendorse", "endorse"])
def test_a_certificate_forms_without_the_vote_of_a_declared_validator_that_came_first(kind):
    chain = world.with_a_declaration(3)
    one = world.engine(0, chain.state)
    one.on_proposal(2, 0, X)
    for number in (3, 1):
        one.on_message(message(number, kind, 2, 0, X))
    found = one.find_endorse_qc if kind == "endorse" else lambda level, named: one.find_preendorse_qc(level, 0, named)
    if kind == "endorse":
        one.on_message(message(0, kind, 2, 0, X))
    assert found(2, X) is None                              # two of the three that count: no quorum with the third
    one.on_message(message(2, kind, 2, 0, X))
    made = found(2, X)
    assert made is not None and set(made.signatures) == {validator(number) for number in HONEST}
    assert transition.certificate_rule(NETWORK, chain.state, made.to_dict()) is None


def test_an_engine_wants_nothing_of_a_declared_validator():
    chain = world.with_a_declaration(3)
    one = world.engine(0, chain.state)
    for level in (2, 3):
        for kind in ("preendorse", "endorse"):
            assert one.wants(message(1, kind, level, 0, X)) and not one.wants(message(3, kind, level, 0, X))
    assert one.wants_from_afar(message(1, "endorse", 2, 12, X), 0.0, 2.0, 20)
    assert not one.wants_from_afar(message(3, "endorse", 2, 12, X), 0.0, 2.0, 20)
    # Nor does it follow it to a later round: its weight and that of another one would be more than a third.
    for number in (3, 1):
        one.on_message(message(number, "preendorse", 2, 5, X))
    assert one.round_to_skip_to(2) is None


def test_a_vote_that_no_key_counts_leaves_a_certificate_that_the_others_make():
    """What an engine keeps verifies on the state of its level. A vote that
    does not, however it came there, takes no certificate with it."""
    chain = world.Chain()
    one = world.engine(0, chain.state)
    state = one._state(1, 0)
    for number in (3, 0, 1, 2):
        state.endorsements[validator(number)] = message(number, "endorse", 1, 0, X,
                                                        signer=0 if number == 3 else number)
    made = one.find_endorse_qc(1, X)
    assert made is not None and set(made.signatures) == {validator(number) for number in HONEST}
    assert transition.certificate_rule(NETWORK, chain.state, made.to_dict()) is None
    del state.endorsements[validator(2)]
    assert one.find_endorse_qc(1, X) is None                # and counts for no quorum


def test_a_vote_kept_for_the_level_after_a_declaration_goes_with_the_block_that_includes_it():
    chain = world.Chain()
    one = world.engine(0, chain.state)
    for number in (3, 1):
        for kind in ("preendorse", "endorse"):
            one.on_message(message(number, kind, 2, 0, X))                      # a level it has not reached
    assert set(one.states[(2, 0)].preendorsements) == {validator(3), validator(1)}
    # The votes of the level of that block count: its validator signs it still.
    for number in EVERY:
        one.on_message(message(number, "endorse", 1, 0, Y))
    assert validator(3) in one.find_endorse_qc(1, Y).signatures
    chain.add([declared(3)])
    one.prune_below(2)
    one.take_state(chain.state)
    for kind in (MsgKind.PREENDORSE, MsgKind.ENDORSE):
        assert set(one.states[(2, 0)].first(kind)) == {validator(1)}


EVERY = world.EVERYONE


# ---------------------------------------------------------------------------
# The nodes
# ---------------------------------------------------------------------------

def test_nodes_finish_blocks_while_a_declared_validator_votes_first(tmp_path):
    """Four validators of the same weight. The fourth has its declaration in
    the block of level 1 and goes on voting, before all the others, for
    every block that is proposed."""
    chain = world.with_a_declaration(3)
    nodes = [world.node(tmp_path / str(number), number) for number in HONEST]
    table = world.Table(nodes, liar=3)

    async def run():
        for one in nodes:
            assert not await table.give(one, "block", chain.finals[0])
        await table.reach(6)
    asyncio.run(run())
    assert [one.chain.height for one in nodes] == [6, 6, 6]
    for one in nodes:
        assert one.chain.head_hash == nodes[0].chain.head_hash
        for level in range(2, 7):
            signers = set(one.storage.get_block_by_level(level)["certificate"]["signatures"])
            assert signers == {validator(number) for number in HONEST}, level
        one.storage.close()
    assert table.heard == []                                # and no connection counts anything


def test_nodes_that_receive_the_declaration_in_different_moments_finish_the_same_blocks(tmp_path):
    """One of the nodes is a block behind the two others while the declared
    validator votes for the levels to come: it takes these votes, relays
    them, and has the block in its turn."""
    chain = world.with_a_declaration(3)
    nodes = [world.node(tmp_path / str(number), number) for number in HONEST]
    table = world.Table(nodes, liar=3)

    async def run():
        for one in nodes[:2]:
            await table.give(one, "block", chain.finals[0])
        table.waiting.clear()
        for kind in ("preendorse", "endorse"):
            for round_ in range(9):
                assert not await table.give(nodes[2], "vote", world.vote(3, kind, 2, round_, X))
        relayed = [frame for place, what, frame in table.waiting if (place, what) == (2, "vote")]
        assert len(relayed) == 18
        await table.settle()
        assert table.heard == [] and all(validator(3) not in {**state.preendorsements, **state.endorsements}
                                         for one in nodes[:2] for state in one.bft.states.values())
        await table.give(nodes[2], "block", chain.finals[0])
        await table.reach(4)
    asyncio.run(run())
    assert [one.chain.height for one in nodes] == [4, 4, 4]
    assert len({one.chain.head_hash for one in nodes}) == 1 and table.heard == []
    for one in nodes:
        one.storage.close()


def test_a_vote_of_a_declared_validator_costs_nothing_and_a_false_one_of_another_is_counted(tmp_path, monkeypatch):
    chain = world.with_a_declaration(3)
    one = world.node(tmp_path / "one", 0)
    table = world.Table([one])
    asked, judge = [], schemas.verify_message
    monkeypatch.setattr(schemas, "verify_message", lambda *given: asked.append(given[1]) or judge(*given))

    async def run():
        await table.give(one, "block", chain.finals[0])
        asked.clear()
        table.waiting.clear()
        table.moment += 100                                 # long enough for the timeouts to have reached round 12
        for level, round_ in ((2, 0), (2, 1), (3, 0), (2, 12)):
            for signer in (3, 1):                           # its own key, and another one: neither is looked at
                assert not await table.give(one, "vote", world.vote(3, "endorse", level, round_, X, signer=signer))
        assert asked == [] and table.waiting == []
        assert await table.give(one, "vote", world.vote(1, "endorse", 2, 0, X, signer=2))
        assert await table.give(one, "vote", world.vote(1, "endorse", 2, 12, X, signer=2))
        assert not await table.give(one, "vote", world.vote(1, "endorse", 2, 0, X))
    asyncio.run(run())
    one.storage.close()
