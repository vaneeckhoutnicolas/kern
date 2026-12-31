# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node files the reports that the chain would take, and no other.

A report that fails is paid all the same (docs/api-stability.md, section
9.17). Before it files one, a node asks the rule of a block what it would
do of it on the state of its head (kern.transition.reported_next), after
the reports of this validator that wait already: it files what the rule
would take. The evidence whose answer can still change waits in the
engine, within a bound for each validator, and the rest leaves it:

- a validator whose stake is spent, and to whom nobody delegates, has
  nothing that a slash could take;
- two votes of a validator that has declared are signed, as a report asks,
  up to the level of the block that includes the declaration, for the
  blocks that carry its withdrawal once one of them is final, and after it.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import declared_world as world
import identities_v1
from emergency_world import validator
from kern import state as kern_state
from kern import transition
from kern.bft import ConsensusMessage, Keyring, SlashingEvidence
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node
from kern.storage import Storage
from test_the_block_of_a_withdrawal_at_a_node import FIRST, ONE, PLAIN, TWO

X, Y = "aa" * 48, "bb" * 48
MOST = kern_state.LIMITS["pending_slashes_per_validator"]


def _node(directory: Path, stakes: tuple) -> tuple:
    pairs = [identities_v1.identity(300 + number) for number in range(len(stakes))]
    genesis = chain_v1.genesis(chain_v1.first_state(list(zip(pairs, stakes)),
                                                    {pair.address: chain_v1.FUNDS for pair in pairs}))
    storage = Storage(str(directory))
    node = Node(str(directory), Ledger(genesis), storage,
                BakerConfig(Keyring(pairs[0].address, [pairs[0]]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: world.FAR)
    return node, storage, pairs


def _filed(storage: Storage) -> list:
    return [row.transaction(identities_v1.NETWORK) for row in storage.waiting()]


def _final(node: Node, pairs: list, transactions: tuple = ()) -> dict:
    named = next(pair for pair in pairs if pair.address == node.chain.proposer(0))
    block = chain_v1.block(node.chain.state, node.chain.head, named, list(transactions))
    return {"block": block, "certificate": chain_v1.certificate(block, pairs)}


def test_no_report_is_filed_against_a_validator_that_has_nothing_a_slash_could_take(tmp_path):
    """A stake of 3 mukrn, of which a slash takes nothing, no delegation, and
    eight offences. While the level of an offence is in progress, a
    delegation could still answer for it: the evidence waits. Once its
    block is final nothing can, and the evidence leaves the engine."""
    node, storage, pairs = _node(tmp_path, (1_000, 1_000, 1_000, 3))

    async def run():
        for round_ in range(4):
            for kind in ("preendorse", "endorse"):
                for named in (X, Y):
                    await node._on_consensus_msg(chain_v1.vote(pairs[3], kind, 1, round_, named))
        assert _filed(storage) == [] and len(node.bft.pending_evidence) == 8
        # The same offences of a validator that has something: they are filed.
        for named in (X, Y):
            await node._on_consensus_msg(chain_v1.vote(pairs[2], "endorse", 1, 0, named))
        assert [tx["params"]["msg_a"]["validator"] for tx in _filed(storage)] == [pairs[2].address]
        await node._on_block_msg(_final(node, pairs, _filed(storage)))
        assert node.chain.height == 1
        await node._sync_engine_round()
        assert _filed(storage) == [] and node.bft.pending_evidence == []
    asyncio.run(run())
    assert [slash["validator"] for slash in node.chain.state["pending_slashes"]] == [pairs[2].address]
    storage.close()


def test_what_a_node_asks_is_what_a_block_answers():
    """Reports of each sort, asked together on a state, and the same in the
    next block: the rule names what fails, the same ones fail, and what one
    takes is taken before the ones after it."""
    pairs = [identities_v1.identity(300 + number) for number in range(4)]
    state = chain_v1.first_state(list(zip(pairs, (1_000, 1_000, 1_000, 3))),
                                 {pair.address: chain_v1.FUNDS for pair in pairs})
    state["pending_slashes"] = [{"validator": pairs[1].address, "offence": 0, "reporter": pairs[0].address,
                                 "due": kern_state.matures_at(state["constants"], 0)}] * (MOST - 1)
    reports = []
    for offender, level, blocks, rounds in (
            (3, 1, (X, Y), (0,)), (2, 1, (X, Y), (0, 0, 1)), (2, 1, (X, X), (2,)), (2, 2, (X, Y), (0,)),
            (1, 1, (X, Y), (0, 1))):
        for round_ in rounds:
            votes = [chain_v1.vote(pairs[offender], "endorse", level, round_, named) for named in blocks]
            reports.append({"msg_a": votes[0], "msg_b": votes[1]})
    asked = [{"sender": pairs[0].address, "kind": "slash_consensus_equivocation", "params": report}
             for report in reports]
    before = {name: list(state[name]) for name in ("pending_slashes", "consensus_slashes")}
    answers = transition.reported_next(state, asked)
    assert answers == ["nothing_to_take", "reported", "slashed_already", "reported", "not_an_offence", "not_yet",
                       "reported", "pending_full"]
    assert before == {name: state[name] for name in before}                      # nothing is written
    sent = [chain_v1.sent(pairs[0], "slash_consensus_equivocation", nonce, params=report)
            for nonce, report in enumerate(reports)]
    parent = kern_state.first_header(chain_v1.genesis(state))
    named = next(pair for pair in pairs if pair.address == transition.proposer(
        identities_v1.NETWORK, state, transition.draw_entry(state), 0))
    led = transition.apply(identities_v1.NETWORK, state, chain_v1.block(state, parent, named, sent))
    assert led["valid"]
    assert led["failed"] == [place for place, answer in enumerate(answers) if answer != "reported"]


def test_the_question_is_asked_again_only_when_what_it_reads_has_changed(tmp_path, monkeypatch):
    """Each vote received comes here while evidence waits: 64 kept pieces of
    evidence are not judged again for it."""
    node, storage, pairs = _node(tmp_path, (1_000, 1_000, 1_000, 3))
    votes = [ConsensusMessage.from_dict(chain_v1.vote(pairs[3], "endorse", 1, 0, named), identities_v1.NETWORK)
             for named in (X, Y)]
    held = [SlashingEvidence(pairs[3].address, *(ConsensusMessage(**{**vars(vote), "round": round_}) for vote in votes))
            for round_ in range(5)]
    asked, answers = [], transition.reported_next
    monkeypatch.setattr(transition, "reported_next", lambda state, given: asked.append(len(given)) or answers(
        state, given))
    node.bft.pending_evidence = held[:4]
    for _ in range(3):
        node._submit_evidence()
    assert asked == [4] and node.bft.pending_evidence == held[:4]
    node.bft.pending_evidence.append(held[4])                                    # one more
    node._submit_evidence()
    node._submit_evidence()
    assert asked == [4, 5]
    asyncio.run(node._on_block_msg(_final(node, pairs)))                         # and another head
    node._submit_evidence()
    assert asked == [4, 5, 5] and node.bft.pending_evidence == [] and _filed(storage) == []
    storage.close()


# ---------------------------------------------------------------------------
# A validator that has declared
# ---------------------------------------------------------------------------

def _evidence(number: int, level: int, rounds: range, blocks: tuple = (X, Y)) -> list:
    return [SlashingEvidence(validator(number), *(world.message(number, "endorse", level, round_, named)
                                                  for named in blocks)) for round_ in rounds]


def _reports(table: world.Table) -> list:
    return [frame for _, what, frame in table.waiting if what == "transaction"]


def test_two_votes_of_a_declared_validator_make_no_report_between_its_two_blocks(tmp_path):
    chain = world.with_a_declaration(ONE)
    one = world.node(tmp_path / "one", PLAIN)
    table = world.Table([one])

    async def run():
        # Two votes of the level of the block of its declaration: it signs that block still.
        early = [world.vote(ONE, "endorse", 1, 0, named) for named in (X, Y)]
        await table.give(one, "vote", early[0])
        await table.give(one, "vote", early[1])
        [report] = _reports(table)
        assert [report["params"][name] for name in ("msg_a", "msg_b")] == early
        await table.give(one, "block", chain.finals[0])
        # Of the level after it: neither is a vote.
        for named in (X, Y):
            await table.give(one, "vote", world.vote(ONE, "endorse", 2, 0, named))
        assert one.bft.pending_evidence == [] and _reports(table) == [report]
        # What the engine would hold of them all the same waits while the block of that level could carry the
        # withdrawal, and goes once it does not.
        one.bft.pending_evidence = _evidence(ONE, 2, range(3))
        one._submit_evidence()
        assert len(one.bft.pending_evidence) == 3 and _reports(table) == [report]
        chain.add([], [report], by=(FIRST, TWO, PLAIN), number=PLAIN)
        await table.give(one, "block", chain.finals[1])
        await one._sync_engine_round()
        assert one.bft.pending_evidence == [] and _reports(table) == [report]
    asyncio.run(run())
    assert [slash["validator"] for slash in one.chain.state["pending_slashes"]] == [validator(ONE)]
    one.storage.close()


@pytest.mark.parametrize("carried", [True, False], ids=["a block with the withdrawal is final", "another one is"])
def test_two_votes_for_two_blocks_that_carry_its_withdrawal_are_reported_once_one_is_final(tmp_path, carried):
    """They count for the two blocks, and are an offence once a block of
    that level has included the withdrawal; before, the report would fail."""
    chain = world.with_a_declaration(ONE)
    one = world.node(tmp_path / "one", PLAIN)
    table = world.Table([one])
    later = next(r for r in range(1, 9) if world.number_of(
        transition.proposer(world.NETWORK, chain.state, transition.draw_entry(chain.state), r)) == TWO)
    blocks = [chain.next([world.withdrawal(ONE)]),
              world.built(chain.state, chain.ledger.head, TWO, [world.withdrawal(ONE)], round_=later)]
    named = [world.block_hash(block) for block in blocks]

    async def run():
        await table.give(one, "block", chain.finals[0])
        for block in blocks:
            await table.give(one, "proposal", world.envelope(block))
        assert {block_hash for _, block_hash in one._pending} == set(named)
        for block_hash in named:
            assert not await table.give(one, "vote", world.vote(ONE, "endorse", 2, later, block_hash))
        assert len(one.bft.pending_evidence) == 1 and _reports(table) == []
        final = world.final(blocks[0]) if carried else world.final(chain.next(), (FIRST, TWO, PLAIN))
        await table.give(one, "block", final)
        assert one.chain.height == 2
        await one._sync_engine_round()
        await asyncio.sleep(0)
        assert one.bft.pending_evidence == [] and len(_reports(table)) == carried
        if carried:
            [report] = _reports(table)
            block = world.built(one.chain.state, one.chain.head, transactions=[report])
            await table.give(one, "block", world.final(block))
            assert [slash["validator"] for slash in one.chain.state["pending_slashes"]] == [validator(ONE)]
    asyncio.run(run())
    one.storage.close()


def test_what_a_declared_validator_cannot_report_stays_within_its_bound(tmp_path):
    """Its node keeps what it can file once its signature counts again, as
    much as a validator that cannot pay does."""
    chain = world.with_a_declaration(FIRST)
    one = world.node(tmp_path / "one", FIRST)
    table = world.Table([one])
    pair = [world.message(ONE, "endorse", 2, 0, named) for named in (X, Y)]

    async def run():
        await table.give(one, "block", chain.finals[0])
        one.bft.pending_evidence = [SlashingEvidence(validator(ONE), *(ConsensusMessage(
            **{**vars(vote), "round": round_}) for vote in pair)) for round_ in range(3 * MOST)]
        one._submit_evidence()
        assert 0 < len(one.bft.pending_evidence) <= 2 * MOST and one.storage.mempool_size() == 0
    asyncio.run(run())
    one.storage.close()
