# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Tests for kern.bft: multi-validator quorum, equivocation, slashing.

On structure version 1 (docs/api-stability.md, sections 9.6 and 9.14) a
message and a certificate are those of the schema, and every signature
is verified with the key the registry of the state before the block
holds for its validator at its level."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import chain_v1
import kern.bft as bftmod
import identities_v1
from kern.bft import (
    BftEngine,
    ConsensusMessage,
    Keyring,
    MsgKind,
    QuorumCertificate,
    SlashingEvidence,
)

NETWORK = identities_v1.NETWORK


def _make_validators(n: int, stake_each: int = 1_000_000_000, base: int = 230):
    """Return n identities and the state before the block of level 1, in
    which they are the validators, each of the same stake."""
    keys = [identities_v1.identity(base + i) for i in range(n)]
    return keys, chain_v1.first_state([(k, stake_each) for k in keys])


def _engine_for(kp, state):
    return BftEngine(network_id=NETWORK, keyring=Keyring(kp.address, [kp]), state=state)


def _signed(kp, kind, block_hash, level=1, round_=0):
    m = ConsensusMessage(kind=kind, level=level, round=round_, block_hash=block_hash, validator=kp.address)
    m.sign(kp)
    return m


def test_message_sign_and_verify():
    keys, state = _make_validators(1)
    kp = keys[0]
    msg = _signed(kp, MsgKind.PREENDORSE, "ab" * 48)
    assert msg.signed_by(NETWORK, state)
    msg.block_hash = "cd" * 48  # tamper
    assert not msg.signed_by(NETWORK, state)


def test_three_validator_quorum():
    """3 validators, all pre-endorse, then all endorse → quorum reached."""
    keys, state = _make_validators(3)
    eng = _engine_for(keys[0], state)

    block_hash = "ff" * 48

    # Validator 0 sees the proposal (acts as proposer).
    out = eng.on_proposal(level=1, round_=0, block_hash=block_hash)
    assert len(out) == 1
    assert out[0].kind == MsgKind.PREENDORSE
    assert out[0].validator == keys[0].address

    # Validator 1 sends its pre-endorsement (via on_message).
    out = eng.on_message(_signed(keys[1], MsgKind.PREENDORSE, block_hash))
    # 2/3 of 3 stake: we have 2/3 exactly, need STRICTLY > 2/3 → no endorse yet.
    # Total stake = 3B. signed = 2B. 2 * 3 > 2 * 3? 6 > 6 → False. So no endorsement yet.
    assert len(out) == 0

    # Validator 2's pre-endorsement → quorum.
    out = eng.on_message(_signed(keys[2], MsgKind.PREENDORSE, block_hash))
    # Now signed = 3B, total = 3B. 3 * 3 > 2 * 3 → True. Endorse emitted.
    assert len(out) == 1
    assert out[0].kind == MsgKind.ENDORSE
    assert out[0].validator == keys[0].address

    # Engine has a pre-endorse QC.
    pre_qc = eng.get_preendorse_qc(1, 0)
    assert pre_qc is not None
    ok, reason = pre_qc.verify(NETWORK, state)
    assert ok, reason


def test_endorsement_quorum_reaches_finality():
    keys, state = _make_validators(3)
    eng = _engine_for(keys[0], state)
    block_hash = "ee" * 48

    # Proposal + pre-endorsements from all three.
    eng.on_proposal(1, 0, block_hash)
    for k in (keys[1], keys[2]):
        eng.on_message(_signed(k, MsgKind.PREENDORSE, block_hash))

    # Now feed endorsements from the two other validators.
    for k in (keys[1], keys[2]):
        eng.on_message(_signed(k, MsgKind.ENDORSE, block_hash))

    # Endorse quorum reached.
    eqc = eng.get_endorse_qc(1, 0)
    assert eqc is not None
    ok, reason = eqc.verify(NETWORK, state)
    assert ok, reason
    assert len(eqc.signatures) == 3


def test_insufficient_quorum_rejected():
    """A QC with only 1/3 of stake should fail verification."""
    keys, state = _make_validators(3)
    block_hash = "aa" * 48
    qc = QuorumCertificate(
        kind=MsgKind.ENDORSE, level=1, round=0, block_hash=block_hash,
        signatures={keys[0].address: _signed(keys[0], MsgKind.ENDORSE, block_hash).signature},
    )
    ok, reason = qc.verify(NETWORK, state)
    assert not ok
    assert reason == "no_quorum"


def test_qc_rejects_unknown_validator():
    keys, state = _make_validators(3)
    intruder = identities_v1.identity(239)
    block_hash = "bb" * 48
    qc = QuorumCertificate(
        kind=MsgKind.ENDORSE, level=1, round=0, block_hash=block_hash,
        signatures={intruder.address: _signed(intruder, MsgKind.ENDORSE, block_hash).signature},
    )
    ok, reason = qc.verify(NETWORK, state)
    assert not ok
    assert reason == "signer_not_a_validator"


def test_equivocation_evidence():
    """Two pre-endorsements from the same validator on different block hashes
    is a slashable offense."""
    keys, state = _make_validators(3)
    bad = keys[0]
    a = _signed(bad, MsgKind.PREENDORSE, "aa" * 48)
    b = _signed(bad, MsgKind.PREENDORSE, "bb" * 48)

    ev = SlashingEvidence(offender=bad.address, msg_a=a, msg_b=b)
    ok, reason = ev.verify(NETWORK, state)
    assert ok, reason


def test_equivocation_evidence_same_hash_is_not_offense():
    keys, state = _make_validators(3)
    bad = keys[0]
    block_hash = "aa" * 48
    a = _signed(bad, MsgKind.PREENDORSE, block_hash)
    b = _signed(bad, MsgKind.PREENDORSE, block_hash)
    ev = SlashingEvidence(offender=bad.address, msg_a=a, msg_b=b)
    ok, reason = ev.verify(NETWORK, state)
    assert not ok
    assert "not in conflict" in reason


def test_engine_rejects_message_from_non_validator():
    keys, state = _make_validators(3)
    eng = _engine_for(keys[0], state)
    intruder = identities_v1.identity(239)
    out = eng.on_message(_signed(intruder, MsgKind.PREENDORSE, "cc" * 48))
    assert out == []


def test_engine_prunes_old_states():
    keys, state = _make_validators(3)
    eng = _engine_for(keys[0], state)
    eng.on_proposal(level=1, round_=0, block_hash="aa" * 48)
    eng.on_proposal(level=2, round_=0, block_hash="bb" * 48)
    eng.on_proposal(level=3, round_=0, block_hash="cc" * 48)
    assert (1, 0) in eng.states and (2, 0) in eng.states and (3, 0) in eng.states
    eng.prune_below(3)
    assert (1, 0) not in eng.states
    assert (2, 0) not in eng.states
    assert (3, 0) in eng.states


def test_the_engine_verifies_a_vote_itself():
    """The node verifies a vote before the engine sees it; the engine
    verifies it again, with the key of its level, and keeps nothing of a
    vote whose signature does not hold."""
    keys, state = _make_validators(3)
    eng = _engine_for(keys[0], state)
    forged = _signed(keys[1], MsgKind.PREENDORSE, "ab" * 48)
    forged.signature = _signed(keys[2], MsgKind.PREENDORSE, "ab" * 48).signature
    assert eng.on_message(forged) == []
    assert (1, 0) not in eng.states
    eng.on_message(_signed(keys[1], MsgKind.PREENDORSE, "ab" * 48))
    assert keys[1].address in eng.states[(1, 0)].preendorsements


def test_the_engine_verifies_a_propose_message_itself():
    """The node verifies the propose message of a proposal before the
    engine sees it; the engine verifies it again, and neither votes nor
    keeps anything of a proposal whose message does not hold."""
    keys, state = _make_validators(3)
    eng = _engine_for(keys[1], state)
    forged = _signed(keys[0], MsgKind.PROPOSE, "ab" * 48)
    forged.signature = _signed(keys[2], MsgKind.PROPOSE, "ab" * 48).signature
    assert eng.on_proposal(1, 0, "ab" * 48, proposal_msg=forged) == []
    assert (1, 0) not in eng.states
    out = eng.on_proposal(1, 0, "ab" * 48, proposal_msg=_signed(keys[0], MsgKind.PROPOSE, "ab" * 48))
    assert [m.kind for m in out] == [MsgKind.PREENDORSE]


def test_far_future_messages_create_no_state():
    """The engine keeps state for the levels and the rounds of its window
    alone (kern.bft.in_window): a vote of a level or a round far from the
    position of the node creates nothing, and one inside the window does."""
    keys, state = _make_validators(4)
    eng = _engine_for(keys[0], state)
    eng.min_level, eng.current_round = 10, 50
    for level, rnd in [(10_000, 50), (11, 10_000), (11, 0), (5, 50)]:
        eng.on_message(_signed(keys[1], MsgKind.ENDORSE, "aa" * 48, level, rnd))
    assert eng.states == {}
    eng.on_message(_signed(keys[1], MsgKind.ENDORSE, "aa" * 48, 11, 51))        # inside the window
    assert list(eng.states) == [(11, 51)]


def test_state_count_is_capped(monkeypatch):
    """However many rounds the window holds, the engine keeps
    MAX_ROUND_STATES round states at most."""
    monkeypatch.setattr(bftmod, "MAX_ROUND_STATES", 3)
    keys, state = _make_validators(2)
    eng = _engine_for(keys[0], state)
    for rnd in range(6):
        eng.on_message(_signed(keys[1], MsgKind.ENDORSE, "aa" * 48, 1, rnd))
    assert len(eng.states) == 3


if __name__ == "__main__":
    test_message_sign_and_verify()
    test_three_validator_quorum()
    test_endorsement_quorum_reaches_finality()
    test_insufficient_quorum_rejected()
    test_qc_rejects_unknown_validator()
    test_equivocation_evidence()
    test_equivocation_evidence_same_hash_is_not_offense()
    test_engine_rejects_message_from_non_validator()
    test_engine_prunes_old_states()
    test_the_engine_verifies_a_vote_itself()
    test_the_engine_verifies_a_propose_message_itself()
    test_far_future_messages_create_no_state()
    with pytest.MonkeyPatch.context() as patch:
        test_state_count_is_capped(patch)
    print("All BFT tests passed.")
