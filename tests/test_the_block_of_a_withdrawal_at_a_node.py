# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a node does with the block that carries the withdrawal of a declaration.

The hybrid signature of a validator whose declaration stands counts for
that block, and for no other one of its level (docs/api-stability.md,
section 9.6): for its header, for the propose messages and the votes that
name it and for its certificate. A node reads it once it holds the block:

- validators that declared vote for the block that carries their
  withdrawals, and make it final with the others; from the level after it
  they propose and vote as before;
- a declared validator can propose the block that carries its own
  withdrawal; any other proposal of it is refused, and counted against the
  connection that brings it, since the peers of a node judge it on the same
  state as the node does;
- a vote of it that comes before the node holds the block is dropped, and
  nobody is charged for it;
- the signatures of a withdrawal are verified once by a node, however many
  blocks carry it, and only after that of the proposer.
"""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import declared_world as world
from declared_world import NETWORK
from emergency_world import declared, validator
from kern import emergency, keys, schemas, slhdsa, transition
from kern.ledger import Ledger, Refused

# The validator that the draw names for round 0 of level 2: it proposes the blocks of these tests, unless one says so.
FIRST = world.number_of(transition.proposer(NETWORK, {**world.genesis()["state"], "level": 1}, transition.draw_entry(
    {**world.genesis()["state"], "level": 1}), 0))
ONE, TWO, PLAIN = (number for number in world.EVERYONE if number != FIRST)


def _declared(*numbers: int) -> world.Chain:
    """The chain whose block of level 1 includes the declarations of these validators."""
    chain = world.Chain()
    chain.add([declared(number) for number in numbers])
    return chain


def test_validators_that_declared_make_final_the_block_of_their_withdrawals_and_go_on(tmp_path):
    """Two of four validators have declared: the two others hold no quorum,
    and the chain waits for the block that carries the two withdrawals. The
    four then finish the blocks after it, each of them at its turn."""
    chain = _declared(ONE, TWO)
    nodes = [world.node(tmp_path / str(number), number) for number in (ONE, TWO, PLAIN)]
    table = world.Table(nodes, liar=FIRST)

    async def run():
        for one in nodes:
            await table.give(one, "block", chain.finals[0])
        await table.reach(2, passes=8)
        assert [one.chain.height for one in nodes] == [1, 1, 1]          # nobody carries the withdrawals
        for one in nodes:
            one._round, one._round_deadline = 0, float("inf")
            await one._sync_engine_round()
        block = chain.next([world.withdrawal(ONE), world.withdrawal(TWO)])
        assert block["header"]["payload_round"] == 0 and block["header"]["proposer"] == validator(FIRST)
        table.waiting.clear()
        table.put(-1, "proposal", world.envelope(block))
        await table.settle()
        assert [one.chain.head_hash for one in nodes] == [world.block_hash(block)] * 3
        signers = set(nodes[0].storage.get_block_by_level(2)["certificate"]["signatures"])
        assert signers & {validator(ONE), validator(TWO)}
        await table.reach(7)
    asyncio.run(run())
    assert [one.chain.height for one in nodes] == [7, 7, 7] and table.heard == []
    signed = {number: [record for record in one.journal.records if record["level"] in range(3, 8)]
              for number, one in zip((ONE, TWO), nodes)}
    for number, records in signed.items():
        assert {record["level"] for record in records if record["kind"] == "endorse"} >= {3, 4, 5, 6, 7}, number
    for one in nodes:
        one.storage.close()


def test_a_declared_validator_proposes_the_block_of_its_own_withdrawal_and_no_other(tmp_path):
    chain = _declared(FIRST)
    one = world.node(tmp_path / "one", ONE)
    table = world.Table([one])
    plain, own = chain.next(number=FIRST), chain.next([world.withdrawal(FIRST)], number=FIRST)
    named = world.block_hash(own)

    async def run():
        await table.give(one, "block", chain.finals[0])
        early = world.vote(FIRST, "preendorse", 2, 0, named)
        assert not await table.give(one, "vote", early)                  # it does not hold the block yet
        assert await table.give(one, "proposal", world.envelope(plain))
        assert one._round_proposal == {} and one._pending == {}
        table.waiting.clear()
        assert not await table.give(one, "proposal", world.envelope(own))
        assert list(one._pending) == [(2, named)]
        assert [frame["block_hash"] for _, what, frame in table.waiting if what == "vote"] == [named]
        assert not await table.give(one, "vote", early)
        assert not await table.give(one, "vote", world.vote(FIRST, "preendorse", 2, 0, "cc" * 48))
        assert set(one.bft.states[(2, 0)].preendorsements) == {validator(FIRST), validator(ONE)}
        assert not await table.give(one, "vote", world.vote(PLAIN, "preendorse", 2, 0, named))
        made = one.bft.find_preendorse_qc(2, 0, named)
        assert made is not None and validator(FIRST) in made.signatures
        # Proposed again by another validator, under that certificate.
        again = next(r for r in range(1, 9) if one.chain.proposer(r) == validator(PLAIN))
        one._round, one._round_deadline = again, float("inf")
        await one._sync_engine_round()
        table.waiting.clear()
        assert not await table.give(one, "proposal", {
            "block": own, "proof": made.to_dict(),
            "proposal": world.vote(PLAIN, "propose", 2, again, named, valid_round=0)})
        assert [(frame["round"], frame.get("valid_round")) for _, what, frame in table.waiting if what == "vote"] == [
            (again, 0)]
    asyncio.run(run())
    one.storage.close()


def test_a_declared_validator_proposes_again_the_block_that_carries_its_withdrawal(tmp_path):
    """At its turn in a later round, under the certificate of that block; and
    without one, it proposes nothing."""
    chain = _declared(ONE)
    one = world.node(tmp_path / "one", ONE)
    table = world.Table([one])
    block = chain.next([world.withdrawal(ONE)])
    named = world.block_hash(block)

    async def run():
        await table.give(one, "block", chain.finals[0])
        turns = [r for r in range(1, 40) if one.chain.proposer(r) == validator(ONE)][:1]
        table.moment += 5
        for round_, given in ((turns[0], []), (turns[0], [block])):
            for made in given:
                one._round, one._proposed_this_round = 0, False
                await one._sync_engine_round()
                await table.give(one, "proposal", world.envelope(made))
                for number in (FIRST, PLAIN):
                    await table.give(one, "vote", world.vote(number, "preendorse", 2, 0, named))
            one._round, one._proposed_this_round = round_, False
            await one._sync_engine_round()
            table.waiting.clear()
            await one._propose()
            proposals = [frame for _, what, frame in table.waiting if what == "proposal"]
            assert [(frame["block"], frame["proposal"]["round"], frame["proposal"]["valid_round"], frame["proposal"][
                "validator"]) for frame in proposals] == [(made, round_, 0, validator(ONE)) for made in given]
        assert set(proposals[0]["proof"]["signatures"]) == {validator(number) for number in (FIRST, ONE, PLAIN)}
        # The other nodes take it: the propose message counts for that block.
        other = world.node(tmp_path / "other", PLAIN)
        there = world.Table([other])
        await there.give(other, "block", chain.finals[0])
        assert not await there.give(other, "proposal", proposals[0])
        assert list(other._pending) == [(2, named)]
        other.storage.close()
    asyncio.run(run())
    one.storage.close()


def test_a_validator_that_starts_again_finds_the_certificate_that_a_declared_validator_is_in(tmp_path):
    """The certificate behind its lock, in its signing journal, holds a
    vote that counts for the block that carries the withdrawal: the node
    keeps that block too, and can propose it again under its proof."""
    chain = _declared(FIRST)
    directory = tmp_path / "one"
    one = world.node(directory, ONE)
    table = world.Table([one])
    own = chain.next([world.withdrawal(FIRST)], number=FIRST)
    named = world.block_hash(own)

    async def run():
        await table.give(one, "block", chain.finals[0])
        await table.give(one, "proposal", world.envelope(own))
        for number in (FIRST, PLAIN):
            await table.give(one, "vote", world.vote(number, "preendorse", 2, 0, named))
        assert one.bft.level_state(2).locked_hash == named
    asyncio.run(run())
    one.storage.close()
    again = world.node(directory, ONE, clock=lambda: table.moment)
    assert again.chain.height == 1
    assert again.bft.level_state(2).locked_hash == named and list(again._pending) == [(2, named)]
    made = again.bft.proposes_again(2, 1, lambda block_hash: (2, block_hash) in again._pending)
    assert made is not None and set(made.signatures) == {validator(number) for number in (FIRST, ONE, PLAIN)}
    again.storage.close()


@pytest.fixture
def verified(monkeypatch):
    """The parameter set of each hash-based signature that is verified, in order."""
    asked, judge = [], slhdsa.verify
    monkeypatch.setattr(slhdsa, "verify", lambda *given: asked.append(given[0]) or judge(*given))
    return asked


def test_the_signatures_of_a_withdrawal_are_verified_once_by_a_node(verified):
    """Two for each withdrawal: its own, and that of the declaration it
    carries, which this node has verified with the block that included it.
    A final block that fails afterwards, then the true one, whose state is
    worked out, verify none of them again."""
    chain = _declared(ONE, TWO)
    block = chain.next([world.withdrawal(ONE), world.withdrawal(TWO)])
    other = chain.next([world.withdrawal(TWO)], salt="5b" * 16)
    held = Ledger(world.genesis())
    held.append(chain.finals[0], world.FAR)
    verified.clear()
    good = world.final(block)
    signatures = good["certificate"]["signatures"]
    bad = {**good, "certificate": {**good["certificate"], "signatures": {
        **signatures, validator(ONE): signatures[validator(TWO)]}}}
    stranger = {**block["header"]}
    stranger["signature"] = world.chain_v1.UNSIGNED
    assert held.judge({**good, "block": {**block, "header": stranger}}, world.FAR) == "wrong_header_signature"
    assert held.proposal_rule({**block, "header": stranger}, world.FAR) == "wrong_header_signature"
    assert verified == []                                   # its proposer did not sign it: nothing of it is verified
    assert held.judge(bad, world.FAR) == "wrong_message_signature"
    assert verified == [keys.EMERGENCY_PARAMETER_SETS[3]] * 2
    # Another block that carries one of them, and the same again.
    assert held.judge(world.final(other), world.FAR) == "wrong_message_signature"           # that of ONE stands
    assert held.judge(world.final(other, (FIRST, TWO, PLAIN)), world.FAR) is None
    held.append(good, world.FAR)
    assert len(verified) == 2 and held.height == 2


def test_what_a_node_remembers_of_a_withdrawal_is_its_bytes(verified):
    """A copy that differs in one signature is verified, and refused."""
    chain = _declared(ONE)
    held = Ledger(world.genesis())
    held.append(chain.finals[0], world.FAR)
    real = world.withdrawal(ONE)
    assert held.proposal_rule(chain.next([real]), world.FAR) is None
    verified.clear()
    body = keys.hash_signature_from_text(3, real["signature"])
    inner = keys.hash_signature_from_text(2, real["declaration"]["signature"])
    for changed, rule in (
            ({**real, "signature": keys.hash_signature_text(3, body[:-1] + bytes([body[-1] ^ 1]))},
             "wrong_withdrawal_signature"),
            ({**real, "declaration": {**real["declaration"], "signature": keys.hash_signature_text(
                2, inner[:-1] + bytes([inner[-1] ^ 1]))}}, "wrong_backup_signature")):
        for _ in range(2):                                  # and is remembered neither as true nor as false
            verified.clear()
            assert held.proposal_rule(chain.next([changed]), world.FAR) == rule
            assert verified
    assert held.proposal_rule(chain.next([real], salt="5b" * 16), world.FAR) is None


def test_what_a_node_remembers_is_bounded(monkeypatch):
    kept = emergency.Verified(3)
    facts = [(b"key", b"%d" % number, b"signature", "kern.withdraw", NETWORK) for number in range(5)]
    for fact in facts:
        kept.add(fact)
    assert [fact in kept for fact in facts] == [False, False, True, True, True]
    assert facts[2] in kept                                 # one that serves is the last to go
    kept.add(facts[0])
    assert [fact in kept for fact in facts] == [True, False, True, False, True]


def test_nothing_is_remembered_outside_the_judgment_of_a_node(verified):
    """The rules asked for themselves verify each time: what a node keeps is its own."""
    chain = _declared(ONE)
    block = chain.next([world.withdrawal(ONE)])
    Ledger(world.genesis()).append(chain.finals[0], world.FAR)
    verified.clear()
    for _ in range(2):
        assert transition.lifted_by(NETWORK, chain.state, block).validators == {validator(ONE)}
    assert len(verified) == 4


def test_a_chain_refuses_a_certificate_of_a_declared_validator_for_any_other_block():
    chain = _declared(ONE)
    block = chain.next()
    with pytest.raises(Refused, match="wrong_message_signature"):
        chain.ledger.append(world.final(block), world.FAR)
    chain.ledger.append(world.final(block, (FIRST, TWO, PLAIN)), world.FAR)
    assert schemas.block_hash(NETWORK, chain.ledger.head).hex() == world.block_hash(block)
