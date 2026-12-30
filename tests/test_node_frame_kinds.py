# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The door of a final block and the door of a proposal check their frame
against the schema of their own kind (docs/api-stability.md, sections 9.4
and 9.8): a member `kind` of what a peer sends does not choose the schema.
What is not of the schema of the door is refused by its rule, and never by
an exception.

What holds it here:

- a proposal frame, with its own `kind`, given to the door of a final block
  is refused, and nothing is appended;
- a reply to a request for blocks that holds such an entry is not a
  `blocks` frame of its schema: kern.network refuses it whole by that rule,
  and the true answer that follows is taken;
- a final block frame given to the door of a proposal is refused, and
  nothing of it is kept.
"""

from __future__ import annotations

import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern import schemas
from kern.ledger import Ledger
from kern.node import Node
from kern.storage import Storage

PAIRS = [identities_v1.identity(number) for number in (250, 251, 252, 253)]


def _node(tmp_path):
    """A node without a validator key, at level 0, the proposal of level 1
    of the proposer the draw names, and that block made final."""
    genesis = chain_v1.genesis(chain_v1.first_state([(pair, chain_v1.STAKE) for pair in PAIRS],
                                                    {pair.address: chain_v1.FUNDS for pair in PAIRS}))
    chain = Ledger(genesis)
    storage = Storage(str(tmp_path))
    node = Node(str(tmp_path), chain, storage, None, rpc_port=0, p2p_port=0, peers=[], block_time=1.0,
                clock=lambda: chain.earliest())
    named = next(pair for pair in PAIRS if pair.address == chain.proposer(0))
    one = chain_v1.block(chain.state, chain.head, named, [])
    envelope = {"block": one, "proposal": chain_v1.proposal(named, 1, 0, chain.block_hash(one["header"]))}
    final = {"block": one, "certificate": chain_v1.certificate(one, PAIRS)}
    return node, storage, envelope, final


def test_a_proposal_frame_given_to_the_door_of_a_final_block_is_refused_by_a_rule(tmp_path, caplog):
    node, storage, envelope, final = _node(tmp_path)
    frame = {"kind": "proposal", **envelope}
    schemas.check("frame", frame, node.network_id)                # a proposal frame of its schema
    caplog.set_level(logging.WARNING, logger="kern.node")
    asyncio.run(node._on_block_msg(frame))
    assert node.chain.height == 0
    assert any("unknown_field at proposal" in record.getMessage() for record in caplog.records)
    storage.close()


def test_a_reply_of_blocks_that_holds_such_an_entry_is_refused_whole_and_the_true_answer_is_taken(tmp_path, caplog):
    """The entries of a `blocks` frame are final blocks (section 9.8): a
    proposal frame among them makes the reply a frame not of its schema,
    refused at the door of the connection by the rule it breaks, before
    any block of it is taken. The request still waits, and the answer that
    holds the final blocks alone is taken."""
    from test_peer_frames import _answered

    def replies(finals):
        one = finals[0]
        named = next(pair for pair in (identities_v1.identity(n) for n in range(4))
                     if pair.address == one["block"]["header"]["proposer"])
        entry = {"kind": "proposal", "block": one["block"],
                 "proposal": chain_v1.proposal(named, 1, 0, schemas.block_hash(identities_v1.NETWORK,
                                                                              one["block"]["header"]).hex())}
        return [{}, {"kind": "blocks", "blocks": [entry, *finals]}, {"kind": "blocks", "blocks": finals}]

    caplog.set_level(logging.WARNING)
    asked, height = _answered(tmp_path, replies)
    assert asked == [{"kind": "get_blocks", "from": 1, "to": 3}] and height == 3
    refused = [record.getMessage() for record in caplog.records if "rejected frame" in record.getMessage()]
    assert len(refused) == 1 and refused[0].startswith("rejected frame: unknown_field at blocks.0.kind")


def test_a_final_block_frame_given_to_the_door_of_a_proposal_is_refused_by_a_rule(tmp_path, caplog):
    node, storage, envelope, final = _node(tmp_path)
    caplog.set_level(logging.WARNING, logger="kern.node")
    asyncio.run(node._on_proposal_msg({"kind": "block", **final}))
    assert node._pending == {} and node._round_proposal == {}
    assert any("unknown_field at certificate" in record.getMessage() for record in caplog.records)
    storage.close()
