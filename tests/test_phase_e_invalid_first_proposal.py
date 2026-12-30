# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Phase E, review of e67ed17.

P1. The node kept the first block hash of a (level, round) before
validating the block. When a byzantine proposer sent an invalid block A
first, then a different, valid block B for the same round, A failed
validation and the engine never heard of it; B was then treated as a
conflicting proposal and handed to `BftEngine.on_proposal` without being
validated. The engine had no proposal for that round, took B as the first
one and could pre-endorse it: an honest validator signed a vote for a
block it had never validated. The equivocation was also lost, since the
engine never had the PROPOSE message of A.

The node now keeps the first signed PROPOSE of each (level, round), valid
or not. A later, different one is passed to
`BftEngine.record_proposal_equivocation`, which keeps the two signed
messages as evidence and never votes. Only a validated block reaches
`BftEngine.on_proposal`."""

import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import chain_v1
import identities_v1
from kern import schemas
from kern.bft import BftEngine, ConsensusMessage, Keyring, MsgKind, ProposalEquivocation
from kern.consensus import BakerConfig
from kern.ledger import Ledger

NETWORK = identities_v1.NETWORK
T0 = chain_v1.MOMENT + 100                      # the moment of a block of level 1
LATER = T0 + 20                                 # the clock of the nodes: twenty seconds after that moment


def _keys(n=4):
    return [identities_v1.identity(120 + i) for i in range(n)]


def _state(keys):
    """The state before the block of level 1: these validators, of the
    same stake, with their keys in the registry."""
    return chain_v1.first_state([(k, 100) for k in keys])


def _chain(keys):
    return Ledger(chain_v1.genesis(_state(keys)))


def _block(chain, kp, ts, round_, invalid=False):
    """The block of level 1 of `kp`, first proposed at `round_` and dated
    `ts`. An invalid one has a wrong state root under a valid signature
    of its proposer: it is well formed and signed, and fails full
    validation."""
    block = chain_v1.block(chain.state, chain.head, kp, [], round_=round_)
    header = {name: value for name, value in block["header"].items() if name != "signature"}
    header["timestamp"] = ts
    if invalid:
        header["state_root"] = "ee" * 48
    return {**block, "header": {**header, "signature": schemas.sign_header(kp, header)}}


def _hash(block):
    return schemas.block_hash(NETWORK, block["header"]).hex()


class _Net:
    def __init__(self):
        self.votes = []
        self.proposals = []

    async def broadcast_proposal(self, env):
        self.proposals.append(env)

    async def broadcast_consensus(self, msg):
        self.votes.append(msg)

    async def broadcast_block(self, block):
        pass


def _setup(tmp_path, name="n", rounds=(0,)):
    """The validators, the chain, the proposer of round 0, and a node of a
    validator that the draw names for none of `rounds` of level 1."""
    from kern.node import Node
    from kern.storage import Storage
    keys = _keys()
    chain = _chain(keys)
    proposer = next(k for k in keys if k.address == chain.proposer(0))
    me = next(k for k in keys if k.address not in {chain.proposer(round_) for round_ in rounds})
    path = tmp_path / name
    path.mkdir(parents=True, exist_ok=True)
    storage = Storage(str(path))
    node = Node(str(path), chain, storage, BakerConfig(Keyring(me.address, [me]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: LATER)
    node.network = _Net()
    return keys, chain, proposer, me, node, storage


def _envelope(chain, proposer, ts, invalid=False):
    from kern.node import Node
    block = _block(chain, proposer, ts, 0, invalid)
    m = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=0, block_hash=_hash(block),
                         validator=proposer.address)
    m.sign(proposer)
    return Node._envelope(block, m, None)


def _run(node, *envelopes):
    async def go():
        for e in envelopes:
            await node._on_proposal_msg(e)
        await asyncio.sleep(0)               # let relayed broadcasts run
    asyncio.run(go())


def _own_votes(node, me):
    votes = [m if isinstance(m, ConsensusMessage) else ConsensusMessage.from_dict(m, NETWORK)
             for m in node.network.votes]
    return [m for m in votes if m.validator == me.address]


# ----------------------------------------------------------------- the finding

def test_no_vote_on_a_valid_block_that_follows_an_invalid_first_proposal(tmp_path):
    keys, chain, proposer, me, node, storage = _setup(tmp_path)
    bad = _envelope(chain, proposer, T0, invalid=True)
    good = _envelope(chain, proposer, T0 + 1)
    _run(node, bad, good)
    assert _own_votes(node, me) == []                        # nothing signed
    assert [r for r in node.journal.records if r["level"] == 1] == []
    assert node.bft.level_state(1).locked_hash is None
    assert not [k for k in node._pending if k[0] == 1]       # B neither validated nor kept
    storage.close()


def test_the_equivocation_is_kept_when_the_first_proposal_was_invalid(tmp_path):
    keys, chain, proposer, me, node, storage = _setup(tmp_path)
    bad = _envelope(chain, proposer, T0, invalid=True)
    good = _envelope(chain, proposer, T0 + 1)
    _run(node, bad, good)
    ev = node.bft.proposal_evidence
    assert len(ev) == 1 and ev[0].offender == proposer.address and ev[0].verify(NETWORK, node.chain.state)[0]
    assert {ev[0].msg_a.block_hash, ev[0].msg_b.block_hash} == {
        bad["proposal"]["block_hash"], good["proposal"]["block_hash"]}
    storage.close()


def test_the_conflict_relay_carries_both_signed_proposals(tmp_path):
    """Another node that saw only one of the two proposals receives the
    other through the relay and keeps the same evidence."""
    keys, chain, proposer, me, node, storage = _setup(tmp_path, "a")
    bad = _envelope(chain, proposer, T0, invalid=True)
    good = _envelope(chain, proposer, T0 + 1)
    _run(node, bad, good)
    relayed = {e["proposal"]["block_hash"] for e in node.network.proposals}
    assert relayed == {bad["proposal"]["block_hash"], good["proposal"]["block_hash"]}
    storage.close()

    _, _, _, _, other, storage_b = _setup(tmp_path, "b")
    _run(other, good, *node.network.proposals)               # B first, then the relay
    evidence = other.bft.proposal_evidence
    assert len(evidence) == 1 and evidence[0].verify(NETWORK, other.chain.state)[0]
    storage_b.close()


def test_an_invalid_first_proposal_is_validated_once(tmp_path, monkeypatch):
    keys, chain, proposer, me, node, storage = _setup(tmp_path)
    bad = _envelope(chain, proposer, T0, invalid=True)
    calls = []
    real = node.chain.proposal_rule
    monkeypatch.setattr(node.chain, "proposal_rule", lambda *a, **k: calls.append(1) or real(*a, **k))
    again = dict(bad)
    again["proposal"] = dict(bad["proposal"], valid_round=-1)
    node._seen_proposals.clear()                             # the same block arrives again
    _run(node, bad)
    node._seen_proposals.clear()
    _run(node, again)
    assert len(calls) == 1
    storage.close()


def test_a_valid_first_proposal_is_still_pre_endorsed(tmp_path):
    """Control: the order valid then invalid keeps working as before."""
    keys, chain, proposer, me, node, storage = _setup(tmp_path)
    good = _envelope(chain, proposer, T0 + 1)
    bad = _envelope(chain, proposer, T0, invalid=True)
    _run(node, good, bad)
    votes = _own_votes(node, me)
    assert [m.kind for m in votes] == [MsgKind.PREENDORSE]
    assert votes[0].block_hash == good["proposal"]["block_hash"]
    assert len(node.bft.proposal_evidence) == 1
    storage.close()


def _with_another_header_signature(envelope, signer):
    """The same proposal, as a relay can change it: the signature of its
    header is made by another key. The hash of a block leaves that
    signature out (docs/api-stability.md, section 9.7), so the copy has the
    hash of the genuine block and travels under its propose message."""
    block = envelope["block"]
    header = {name: value for name, value in block["header"].items() if name != "signature"}
    changed = {**block, "header": {**header, "signature": schemas.sign_header(signer, header)}}
    assert _hash(changed) == _hash(block)
    return {**envelope, "block": changed}


def test_a_copy_whose_header_signature_was_changed_does_not_stop_the_genuine_proposal(tmp_path):
    """A header signature that does not hold is refused as a proof that a
    relay damaged is: the block is not marked invalid and the proposal is
    not taken as seen. The same proposal, with its true signature, is then
    judged in the same round, pre-endorsed, and it is the one relayed."""
    keys, chain, proposer, me, node, storage = _setup(tmp_path)
    genuine = _envelope(chain, proposer, T0)
    other = next(k for k in keys if k.address not in (proposer.address, me.address))
    _run(node, _with_another_header_signature(genuine, other))
    assert _own_votes(node, me) == [] and node._invalid_proposals == set() and node._pending == {}
    assert node.network.proposals == []                       # a copy that is refused is not relayed
    _run(node, genuine)
    assert [(m.kind, m.round) for m in _own_votes(node, me)] == [(MsgKind.PREENDORSE, 0)]
    assert node._round_proposal[(1, 0)][2] is genuine and node.network.proposals == [genuine]
    storage.close()


# ------------------------------------------------------------ engine API

def _engine(keys):
    e = BftEngine(network_id=NETWORK, keyring=Keyring(keys[0].address, [keys[0]]), state=_state(keys),
                  current_round=0)
    e.min_level = 1
    return e


def _prop(kp, h, vr=-1):
    m = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=0, block_hash=h,
                         validator=kp.address, valid_round=vr)
    m.sign(kp)
    return m


def test_record_proposal_equivocation_keeps_evidence_and_never_votes():
    keys = _keys()
    e = _engine(keys)
    a, b = _prop(keys[1], "aa" * 48), _prop(keys[1], "bb" * 48)
    assert e.record_proposal_equivocation(a, b) is True
    assert e.record_proposal_equivocation(b, a) is False     # already kept
    assert len(e.proposal_evidence) == 1 and e.proposal_evidence[0].verify(NETWORK, e.state)[0]
    state = e.states.get((1, 0))
    assert state is None or state.proposed_block_hash is None
    # The round is still open to a validated proposal.
    assert [m.kind for m in e.on_proposal(1, 0, "aa" * 48, proposal_msg=a)] == [MsgKind.PREENDORSE]


@pytest.mark.parametrize("case", ["same", "other_signer", "forged", "other_round"])
def test_record_proposal_equivocation_refuses_what_is_not_evidence(case):
    keys = _keys()
    e = _engine(keys)
    a, b = _prop(keys[1], "aa" * 48), _prop(keys[1], "bb" * 48)
    if case == "same":
        b = _prop(keys[1], "aa" * 48)
    elif case == "other_signer":
        b = _prop(keys[2], "bb" * 48)
    elif case == "forged":
        b.signature = a.signature
    elif case == "other_round":
        b = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=1, block_hash="bb" * 48,
                             validator=keys[1].address)
        b.sign(keys[1])
    assert e.record_proposal_equivocation(a, b) is False
    assert e.proposal_evidence == []
