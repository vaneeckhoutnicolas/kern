# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The chain that the tests of the language Skald run on (tests/skald_v1.py)
holds what they rely on.

Its node judges each final block on its own: the proposer keeps the state
it built (kern.ledger.Ledger.build), and the node applies the block
(kern.ledger.Ledger.append), so that a block the path of the proposer
alone leads to another state is refused by the node. And the proposer,
the node and the genesis share no object: what one of them holds does not
change what another holds.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import skald_v1 as v1
from kern import state as kern_state
from kern import transition
from kern.ledger import Refused


def test_the_node_refuses_a_block_that_the_path_of_the_proposer_alone_leads_astray(monkeypatch):
    """The path of the proposer, and it alone, credits the proposer with
    one mukrn more as it ends its block, and its header commits to that
    state: the proposer takes the block, from the state it kept, and the
    node refuses it, since the block does not lead there."""
    chain = v1.Chain()
    transfer = v1.transfer(v1.ALICE, v1.BOB.address, 1)
    finish = transition.Building.finish

    def one_more(building):
        done = finish(building)
        done["state"]["balances"][building.proposer] = done["state"]["balances"].get(building.proposer, 0) + 1
        return {**done, "state_root": kern_state.state_root(v1.NETWORK, done["state"]).hex()}

    with monkeypatch.context() as patch:
        patch.setattr(transition.Building, "finish", one_more)
        built = chain.built([transfer])
    final = chain.final(built)
    with pytest.raises(Refused, match="wrong_state_root"):
        chain.append(final)
    assert (chain.proposer.height, chain.height) == (1, 0)
    # Built without it, the same transfer is taken by both.
    chain = v1.Chain()
    chain.next_block([transfer])
    assert chain.height == chain.proposer.height == 1 and chain.state == chain.proposer.state


def test_the_proposer_the_node_and_the_genesis_share_no_object():
    chain = v1.Chain()
    states = [chain.proposer.state, chain.node.state, chain.genesis["state"]]
    assert states[0] == states[1] == states[2]
    assert len({id(state) for state in states}) == 3
    chain.proposer.state["balances"][v1.NOBODY] = 1
    assert v1.NOBODY not in chain.node.state["balances"] and v1.NOBODY not in chain.genesis["state"]["balances"]
