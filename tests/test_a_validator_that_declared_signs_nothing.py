# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The node of a validator that has declared signs nothing that counts for nothing.

From the level after the block that includes its declaration to that of
the block that includes its withdrawal (docs/api-stability.md, section
9.14), its hybrid key makes no signature that counts: its node proposes no
block, casts no vote and files no report, writes nothing in its signing
journal, and says it on one line. It signs the block of the declaration
itself and, when it holds it, the block that carries the withdrawal; from
the level after that one it signs as before, and says it on one line too.
"""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import declared_world as world
from emergency_world import declared, validator
from kern import transition
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node
from kern.storage import Storage
from test_the_block_of_a_withdrawal_at_a_node import FIRST, ONE, PLAIN, TWO

X, Y = "aa" * 48, "bb" * 48


def _lines(caplog) -> list:
    return [record.getMessage() for record in caplog.records
            if record.name == "kern.node" and "declaration of this validator" in record.getMessage()]


def test_the_node_of_a_declared_validator_signs_nothing_and_says_it_once(tmp_path, caplog):
    caplog.set_level(logging.INFO, logger="kern")
    chain = world.Chain()
    chain.add([declared(FIRST)], number=FIRST)
    one = world.node(tmp_path / "one", FIRST)
    table = world.Table([one])
    signed = lambda: [(record["kind"], record["level"]) for record in one.journal.records]       # noqa: E731

    async def run():
        # It signs the block that includes its declaration.
        await table.give(one, "proposal", world.envelope(chain.finals[0]["block"]))
        assert signed() == [("preendorse", 1)] and _lines(caplog) == []
        await table.give(one, "block", chain.finals[0])
        assert len(_lines(caplog)) == 1 and "level 2" in _lines(caplog)[0]
        caplog.clear()
        table.waiting.clear()
        # Its turn comes at round 0, and that of the others after it.
        assert one.chain.proposer(0) == validator(FIRST)
        for round_ in range(4):
            one._last_block_at = 0.0
            await one._step()
            proposer = world.number_of(one.chain.proposer(round_))
            if proposer != FIRST:
                await table.give(one, "proposal", world.envelope(world.built(
                    one.chain.state, one.chain.head, proposer, round_=round_), proposer))
                for number in (ONE, TWO, PLAIN):
                    await table.give(one, "vote", world.vote(number, "preendorse", 2, round_,
                                                             one._round_proposal[(2, round_)][0]))
            one._round_deadline = 0.0
        # Two votes of another validator for two blocks: it could report them, and sends no transaction.
        for named in (X, Y):
            await table.give(one, "vote", world.vote(ONE, "endorse", 2, one._round, named))
        assert len(one.bft.pending_evidence) == 1 and one.storage.mempool_size() == 0
        assert signed() == [("preendorse", 1)]
        assert all(what in ("proposal", "vote") and frame.get("validator") != validator(FIRST)
                   for _, what, frame in table.waiting)
        said = [record.getMessage() for record in caplog.records if record.levelno >= logging.ERROR]
        assert _lines(caplog) == [] and [text for text in said if "EQUIVOCATION" not in text] == []
        # The block that carries its withdrawal is final: it signs from the level after it.
        chain.add([world.withdrawal(FIRST)], number=PLAIN, by=(ONE, TWO, PLAIN))
        await table.give(one, "block", chain.finals[1])
        assert len(_lines(caplog)) == 1 and "level 3" in _lines(caplog)[0]
        assert one.chain.height == 2
        table.waiting.clear()
        table.moment += 2
        for _ in range(8):
            one._last_block_at = 0.0
            await one._step()
            await asyncio.sleep(0)
            if one.chain.proposer(one._round) == validator(FIRST):
                break
            one._round_deadline = 0.0
        assert {kind for kind, level in signed() if level == 3} == {"propose", "preendorse"}
        [filed] = [frame for _, what, frame in table.waiting if what == "transaction"]
        assert filed["kind"] == "slash_consensus_equivocation" and filed["sender"] == validator(FIRST)
    asyncio.run(run())
    one.storage.close()


def test_a_node_says_at_its_start_that_a_declaration_of_its_validator_stands(tmp_path, caplog):
    chain = world.with_a_declaration(FIRST)
    for number, count in ((FIRST, 1), (ONE, 0)):
        caplog.clear()
        directory = tmp_path / f"of {number}"
        directory.mkdir()
        storage = Storage(str(directory))
        held = Ledger(world.genesis(), head=chain.ledger.head, state=chain.state)
        Node(str(directory), held, storage, BakerConfig(
            Keyring(validator(number), [world.hybrid(number)]), sign_from_level=2), rpc_port=0, p2p_port=0, peers=[],
             block_time=1.0)
        assert len(_lines(caplog)) == count
        assert (transition.signing_key(held.state, validator(number), 2) is None) is bool(count)
        storage.close()
