# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a node remembers and compares is what was signed, not the bytes of
a signature.

Review of 12 November 2026 (docs/consensus-locking.md, section 10.11).
Two places in the node depended on signature bytes.

1. Two signed PROPOSE messages of a (level, round) were compared through
`to_dict()`, which includes the signature. The same statement signed a
second time, under other signature bytes, was taken for a conflicting
proposal and never validated nor voted on. With Ed25519 only the proposer
can do that, by signing with another nonce; with a randomized scheme such
as ML-DSA every new signature of a statement has other bytes.

2. The identifier of a transaction leaves its signature out, and a
gossiped transaction was remembered under that identifier before its
signature was checked. A copy with a damaged signature, received first,
made the node ignore the real transaction when it arrived.

On structure version 1 both components of a signature are randomized
(docs/hybrid-signatures.md, section 2): every new signature of a statement
has other bytes. The tests sign the same PROPOSE twice and the same
transfer twice. They fail on 1c94114, except the one marked as a control.
"""

import asyncio
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
from kern import schemas
from kern.bft import ConsensusMessage, MsgKind, ProposalEquivocation
from kern.node import Node

from test_phase_e_invalid_first_proposal import _hash, _own_votes, _run, _setup
from test_phase_e_review_0695a80 import _reproposal_setup

NETWORK = identities_v1.NETWORK


def _signed_again(kp, message: ConsensusMessage) -> ConsensusMessage:
    """The same statement as `message`, signed again: under other bytes."""
    again = ConsensusMessage.from_dict(message.to_dict(), NETWORK)
    again.signature = schemas.sign_message(kp, message.statement())
    return again


# ------------------------------------------------------------- proposals

def test_control_the_second_signature_is_valid_and_different(tmp_path):
    keys, chain, p1, me, node, storage, x, pmsg, good, weak = _reproposal_setup(tmp_path)
    again = _signed_again(p1, pmsg)
    assert again.signature != pmsg.signature
    assert again.signed_by(NETWORK, chain.state) and pmsg.signed_by(NETWORK, chain.state)
    assert again.statement() == pmsg.statement()
    # Evidence was already judged on what is signed: no conflict here.
    assert not ProposalEquivocation(p1.address, pmsg, again).verify(NETWORK, chain.state)[0]
    storage.close()


def test_same_statement_looks_at_what_is_signed_and_at_nothing_else(tmp_path):
    keys, chain, p1, me, node, storage, x, pmsg, good, weak = _reproposal_setup(tmp_path)
    assert pmsg.same_statement(_signed_again(p1, pmsg))
    for field, value in (("valid_round", None), ("block_hash", "ab" * 48), ("round", 2), ("level", 2),
                         ("kind", "preendorse"), ("validator", me.address)):
        changed = {**pmsg.to_dict(), field: value}
        if field == "kind" or value is None:
            del changed["valid_round"]                   # only a PROPOSE carries one, and a new one none
        assert not pmsg.same_statement(ConsensusMessage.from_dict(changed, NETWORK)), field
    storage.close()


@pytest.mark.parametrize("damage", ["missing", "weak"])
def test_a_proposal_signed_again_still_goes_through_after_a_damaged_proof(tmp_path, damage):
    """The first copy arrives with a proof a relay stripped or damaged, and
    occupies the round without being validated. The proposer sends the
    same statement again, signed again, with its valid proof: it is the
    proposal of the round, and it is pre-endorsed. A frame whose proof is
    missing is not of its schema (section 9.8), and occupies no round: the
    copy signed again is the first proposal of the round."""
    keys, chain, p1, me, node, storage, x, pmsg, good, weak = _reproposal_setup(tmp_path)
    damaged = Node._envelope(x, pmsg, None if damage == "missing" else weak)
    genuine = Node._envelope(x, _signed_again(p1, pmsg), good)
    _run(node, damaged, genuine)
    assert [(m.kind, m.round, m.block_hash) for m in _own_votes(node, me)] == [
        (MsgKind.PREENDORSE, 1, _hash(x))]
    assert node.bft.proposal_evidence == []
    storage.close()


def test_a_proposal_signed_again_is_not_relayed_as_a_conflict(tmp_path):
    keys, chain, p1, me, node, storage, x, pmsg, good, weak = _reproposal_setup(tmp_path)
    damaged = Node._envelope(x, pmsg, weak)
    genuine = Node._envelope(x, _signed_again(p1, pmsg), good)
    _run(node, damaged, genuine)
    assert node._relayed_conflicts == set()
    assert node.network.proposals == [genuine]            # relayed once, as a valid proposal
    storage.close()


# ---------------------------------------------------------- transactions

def _gossip(node, *transactions):
    relayed = []

    async def broadcast_tx(tx_dict):
        relayed.append(tx_dict)

    node.network.broadcast_tx = broadcast_tx

    async def go():
        for tx_dict in transactions:
            await node._on_tx_msg(tx_dict)
        await asyncio.sleep(0)                # let the relay run
    asyncio.run(go())
    return relayed


def _transfer_and_damaged_copy(keys):
    """A transfer of a validator, which has its key in the registry and
    funds, and a copy of it under the signature of another statement: the
    same identifier, since an identifier leaves the signature out (section
    9.7), and a signature that does not hold."""
    alice = keys[1]
    tx = chain_v1.sent(alice, "transfer", 0, recipient=chain_v1.address("bob"), amount=1)
    unsigned = {name: value for name, value in tx.items() if name != "signature"}
    damaged = {**tx, "signature": schemas.sign_transaction(alice, {**unsigned, "amount": 2})}
    assert schemas.transaction_id(NETWORK, damaged) == schemas.transaction_id(NETWORK, tx)
    assert schemas.verify_transaction(NETWORK, tx, alice.public_key)
    assert not schemas.verify_transaction(NETWORK, damaged, alice.public_key)
    return tx, damaged


def test_a_damaged_copy_of_a_transaction_does_not_hide_the_real_one(tmp_path):
    keys, chain, proposer, me, node, storage = _setup(tmp_path)
    tx, damaged = _transfer_and_damaged_copy(keys)
    chain.state["balances"][tx["sender"]] = 10_000_000  # a node takes a transaction whose sender can pay its fee
    relayed = _gossip(node, damaged, tx, tx)
    assert [row.transaction(NETWORK) for row in storage.drain_mempool()] == [tx]
    assert relayed == [tx]                              # the real one, once
    storage.close()


def test_control_a_damaged_transaction_alone_is_neither_kept_nor_relayed(tmp_path):
    keys, chain, proposer, me, node, storage = _setup(tmp_path)
    tx, damaged = _transfer_and_damaged_copy(keys)
    chain.state["balances"][tx["sender"]] = 10_000_000
    assert _gossip(node, damaged, damaged) == []
    assert storage.mempool_size() == 0
    storage.close()
