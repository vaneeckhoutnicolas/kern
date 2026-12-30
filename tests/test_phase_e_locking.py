# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Phase E, E1 step 3: unit tests of the locking design.

docs/consensus-locking.md, sections 4 and 9: block identity independent of
the finalization round, signed proposals with a valid round, lock and
valid round in the engine, votes only in the current round, persistent
signing journal, proposer of the payload round checked by the chain, the
round of the certificate in what it signs. The network-level behaviour is
in tests/test_phase_e_consensus_harness.py.

On structure version 1 (docs/api-stability.md, sections 9.6 and 9.7): the
messages and certificates are those of the schema, every signature is
verified with the key the registry holds for its validator at its level,
on the state before the block, and a final block is the block and its
certificate of endorsements. A block holds no endorsement of its own: a
proposer that holds the quorum alone finalizes its block by its own
votes, as every validator does."""

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import chain_v1
import identities_v1
from kern import schemas, transition
from kern import state as kern_state
from kern.bft import BftEngine, ConsensusMessage, Keyring, MsgKind, ProposalEquivocation, QuorumCertificate
from kern.consensus import BakerConfig, round_timeout
from kern.ledger import Ledger
from kern.signing_journal import JOURNAL_FILE, JournalError, SigningJournal

NETWORK = identities_v1.NETWORK
A, B, C = "aa" * 48, "bb" * 48, "cc" * 48
LATER = chain_v1.MOMENT + 20                    # a clock twenty seconds after the genesis of these tests


def _keys(n=4, base=40):
    return [identities_v1.identity(base + i) for i in range(n)]


def _state(keys, stakes=None, level=0):
    """The state before the block of level `level + 1`: these validators,
    their stakes, their keys in the registry."""
    state = chain_v1.first_state(list(zip(keys, stakes or [100] * len(keys))))
    return {**state, "level": level}


def _vote(kp, kind, h, level=1, round_=0):
    m = ConsensusMessage(kind=kind, level=level, round=round_, block_hash=h, validator=kp.address)
    m.sign(kp)
    return m


def _engine(keys, me=0, current_round=0, journal=None, stakes=None):
    e = BftEngine(network_id=NETWORK, keyring=Keyring(keys[me].address, [keys[me]]), state=_state(keys, stakes),
                  current_round=current_round)
    e.min_level = 1
    if journal is not None:
        e.journal = journal
    return e


def _journal(path):
    return SigningJournal(str(path), NETWORK.hex())


def _polka(keys, h, level=1, round_=0, who=(0, 1, 2)):
    sigs = {}
    for i in who:
        sigs[keys[i].address] = _vote(keys[i], MsgKind.PREENDORSE, h, level, round_).signature
    return QuorumCertificate(kind=MsgKind.PREENDORSE, level=level, round=round_,
                             block_hash=h, signatures=sigs)


def _own(out, kind):
    return [m for m in out if m.kind == kind]


# ------------------------------------------------------------ block format

def _chain(keys, stakes=None) -> Ledger:
    state = chain_v1.first_state(list(zip(keys, stakes or [100] * len(keys))))
    return Ledger(chain_v1.genesis(state))


def _selected(chain: Ledger, round_, keys):
    named = chain.proposer(round_)
    return next(k for k in keys if k.address == named)


def _block(chain: Ledger, keys, payload_round=0, proposer=None):
    """The block of the next level on the chain, proposed first at
    `payload_round` by the proposer the draw names for it, unless another
    proposer is given, which then signs it."""
    return chain_v1.block(chain.state, chain.head, proposer or _selected(chain, payload_round, keys), [],
                          round_=payload_round)


def test_payload_round_is_hashed_cert_round_is_not():
    """The hash of a block commits to its payload round; the round of the
    certificate that makes it final is no part of the block (section 9.7)."""
    keys = _keys()
    chain = _chain(keys)
    b = _block(chain, keys, 3)
    h = schemas.block_hash(NETWORK, b["header"]).hex()
    for cert_round in (3, 9):
        final = {"block": b, "certificate": chain_v1.certificate(b, keys, round_=cert_round)}
        schemas.check("final block", final, NETWORK)
        assert schemas.block_hash(NETWORK, final["block"]["header"]).hex() == h
    assert schemas.block_hash(NETWORK, _block(chain, keys, 4)["header"]).hex() != h


def test_block_roundtrip_and_strict_cert_round():
    """A final block travels as canonical JSON and is read back the same;
    the round of its certificate is an integer from its payload round to
    2^32 - 1, and anything else is refused by the form of a final block."""
    keys = _keys()
    chain = _chain(keys)
    b = _block(chain, keys, 2)
    final = {"block": b, "certificate": chain_v1.certificate(b, keys, round_=5)}
    text = json.loads(json.dumps(final))
    schemas.check("final block", text, NETWORK)
    assert text["certificate"]["round"] == 5 and text["block"]["header"]["payload_round"] == 2
    for bad in (-1, True, "3", schemas.ROUND_MAX + 1, 1):
        with pytest.raises(schemas.Refused):
            schemas.check("final block", {**final, "certificate": {**final["certificate"], "round": bad}}, NETWORK)


def test_old_header_field_round_is_refused():
    keys = _keys()
    d = dict(_block(_chain(keys), keys)["header"])
    d["round"] = d.pop("payload_round")
    with pytest.raises(schemas.Refused, match="unknown_field at round"):
        schemas.check("header", d, NETWORK)


# --------------------------------------------------------- proposal message

def test_propose_message_signs_its_valid_round():
    keys = _keys()
    kp, state = keys[0], _state(keys)
    m = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=3, block_hash=A, validator=kp.address,
                         valid_round=1)
    m.sign(kp)
    assert m.signed_by(NETWORK, state)
    d = m.to_dict()
    assert d["valid_round"] == 1
    assert ConsensusMessage.from_dict(d, NETWORK).signed_by(NETWORK, state)
    d["valid_round"] = 0                                   # tampered
    assert not ConsensusMessage.from_dict(d, NETWORK).signed_by(NETWORK, state)


def test_vote_signatures_are_unchanged_and_carry_no_valid_round():
    kp = _keys()[0]
    v = _vote(kp, MsgKind.ENDORSE, A)
    assert "valid_round" not in v.to_dict()
    bad = v.to_dict()
    bad["valid_round"] = 0
    with pytest.raises(ValueError, match="valid_round"):
        ConsensusMessage.from_dict(bad, NETWORK)


def test_propose_valid_round_must_be_below_its_round():
    kp = _keys()[0]
    d = {"kind": "propose", "level": 1, "round": 2, "block_hash": A, "validator": kp.address,
         "signature": _vote(kp, MsgKind.ENDORSE, A).signature, "valid_round": 2}
    with pytest.raises(ValueError, match="valid_round"):
        ConsensusMessage.from_dict(d, NETWORK)
    d["round"] = schemas.ROUND_MAX + 1
    with pytest.raises(ValueError, match="round"):
        ConsensusMessage.from_dict(d, NETWORK)


def test_certificate_decoding_is_strict():
    keys = _keys()
    qc = _polka(keys, A)
    assert QuorumCertificate.from_dict(qc.to_dict(), NETWORK).verify(NETWORK, _state(keys))[0]
    for field, bad in (("level", -1), ("round", "0"), ("block_hash", 3), ("signatures", []), ("signatures", {})):
        d = qc.to_dict()
        d[field] = bad
        with pytest.raises(ValueError):
            QuorumCertificate.from_dict(d, NETWORK)


# ------------------------------------------------------------- engine rules

def test_lock_on_endorse_and_refuse_another_block_later():
    keys = _keys()
    e = _engine(keys)
    e.on_proposal(1, 0, A)
    for k in keys[1:3]:
        e.on_message(_vote(k, MsgKind.PREENDORSE, A))
    lv = e.level_state(1)
    assert (lv.locked_round, lv.locked_hash) == (0, A)
    assert (lv.valid_round, lv.valid_hash) == (0, A)
    e.enter_round(1, 1)
    out = e.on_proposal(1, 1, B)                          # new payload, no proof
    assert _own(out, MsgKind.PREENDORSE) == []


def test_locked_validator_accepts_its_locked_block_again():
    keys = _keys()
    e = _engine(keys)
    e.on_proposal(1, 0, A)
    for k in keys[1:3]:
        e.on_message(_vote(k, MsgKind.PREENDORSE, A))
    e.enter_round(1, 1)
    out = e.on_proposal(1, 1, A, valid_round=0, proof=_polka(keys, A))
    assert [m.block_hash for m in _own(out, MsgKind.PREENDORSE)] == [A]


def test_a_more_recent_certificate_releases_the_lock():
    keys = _keys()
    e = _engine(keys)
    e.on_proposal(1, 0, A)
    for k in keys[1:3]:
        e.on_message(_vote(k, MsgKind.PREENDORSE, A))     # locked on A at round 0
    e.enter_round(1, 2)
    # B gathered a certificate at round 1 (this node missed round 1).
    out = e.on_proposal(1, 2, B, valid_round=1, proof=_polka(keys, B, round_=1, who=(1, 2, 3)))
    assert [m.block_hash for m in _own(out, MsgKind.PREENDORSE)] == [B]


def test_a_proof_not_more_recent_than_the_lock_does_not_release_it():
    keys = _keys()
    e = _engine(keys)
    e.enter_round(1, 1)
    e.on_proposal(1, 1, A)
    for k in keys[1:3]:
        e.on_message(_vote(k, MsgKind.PREENDORSE, A, round_=1))   # locked on A at round 1
    e.enter_round(1, 2)
    out = e.on_proposal(1, 2, B, valid_round=0, proof=_polka(keys, B, round_=0, who=(1, 2, 3)))
    assert _own(out, MsgKind.PREENDORSE) == []


def test_an_invalid_proof_does_not_release_the_lock():
    keys = _keys()
    e = _engine(keys)
    e.on_proposal(1, 0, A)
    for k in keys[1:3]:
        e.on_message(_vote(k, MsgKind.PREENDORSE, A))
    e.enter_round(1, 2)
    weak = _polka(keys, B, round_=1, who=(1, 2))           # two thirds exactly: no quorum
    out = e.on_proposal(1, 2, B, valid_round=1, proof=weak)
    assert _own(out, MsgKind.PREENDORSE) == []


def test_no_vote_in_a_round_the_node_has_left():
    """Rule 1: a late certificate for round 0 does not make a node that is
    already in round 1 endorse in round 0. The votes still count."""
    keys = _keys()
    e = _engine(keys)
    e.on_proposal(1, 0, A)                                 # own pre-endorsement in round 0
    e.enter_round(1, 1)
    out = []
    for k in keys[1:3]:
        out += e.on_message(_vote(k, MsgKind.PREENDORSE, A))
    assert _own(out, MsgKind.ENDORSE) == []
    assert e.get_preendorse_qc(1, 0) is not None           # recorded and counted
    assert e.level_state(1).locked_round == -1
    assert e.level_state(1).valid_round == 0               # the valid round is tracked


def test_no_vote_for_a_proposal_of_a_future_round_before_entering_it():
    keys = _keys()
    e = _engine(keys)
    out = e.on_proposal(1, 3, A)
    assert out == []
    out = e.enter_round(1, 3)
    assert [m.round for m in _own(out, MsgKind.PREENDORSE)] == [3]


def test_valid_round_is_not_tracked_above_the_current_round():
    keys = _keys()
    e = _engine(keys)
    for k in keys[1:4]:
        e.on_message(_vote(k, MsgKind.PREENDORSE, B, round_=2))
    assert e.level_state(1).valid_round == -1


def test_round_skip_needs_more_than_a_third_of_the_stake():
    keys = _keys()
    e = _engine(keys)
    e.on_message(_vote(keys[1], MsgKind.PREENDORSE, A, round_=4))
    assert e.round_to_skip_to(1) is None                   # one quarter
    e.on_message(_vote(keys[2], MsgKind.ENDORSE, A, round_=4))
    assert e.round_to_skip_to(1) == 4                      # one half


def test_finalize_at_any_round():
    keys = _keys()
    e = _engine(keys)
    for k in keys[1:4]:
        e.on_message(_vote(k, MsgKind.ENDORSE, A, round_=3))
    qc = e.find_endorse_qc(1, A)
    assert qc is not None and qc.round == 3 and e.find_endorse_qc(1, B) is None


def test_proposal_equivocation_is_kept_not_slashed():
    keys = _keys()
    e = _engine(keys, me=1)
    p = keys[0]

    def prop(h):
        m = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=0, block_hash=h, validator=p.address)
        m.sign(p)
        return m

    e.on_proposal(1, 0, A, proposal_msg=prop(A))
    assert e.on_proposal(1, 0, B, proposal_msg=prop(B)) == []
    assert len(e.proposal_evidence) == 1
    ev = e.proposal_evidence[0]
    assert isinstance(ev, ProposalEquivocation) and ev.verify(NETWORK, e.state)[0]
    assert e.take_evidence() == []                          # not handed over for slashing


def test_a_mismatching_propose_message_is_refused():
    keys = _keys()
    e = _engine(keys, me=1)
    m = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=0, block_hash=A, validator=keys[0].address)
    m.sign(keys[0])
    assert e.on_proposal(1, 0, B, proposal_msg=m) == []
    assert (1, 0) not in e.states


# ------------------------------------------------------------ signing journal

def test_journal_records_before_signing_and_restores(tmp_path):
    keys = _keys()
    j = _journal(tmp_path / JOURNAL_FILE)
    e = _engine(keys, journal=j)
    e.on_proposal(1, 0, A)
    for k in keys[1:3]:
        e.on_message(_vote(k, MsgKind.PREENDORSE, A))
    kinds = [(r["kind"], r["round"], r["block_hash"]) for r in j.records]
    assert kinds == [("preendorse", 0, A), ("endorse", 0, A)]
    assert j.records[-1]["locked_round"] == 0 and j.records[-1]["locked_hash"] == A
    reopened = _journal(tmp_path / JOURNAL_FILE)
    rec = reopened.restore(1)
    assert (rec.locked_round, rec.locked_hash, rec.valid_round, rec.max_round) == (0, A, 0, 0)


def test_journal_refuses_a_conflicting_signature_after_restart(tmp_path):
    keys = _keys()
    path = tmp_path / JOURNAL_FILE
    e = _engine(keys, journal=_journal(path))
    e.on_proposal(1, 0, A)                                 # pre-endorsed A at round 0
    fresh = _engine(keys, journal=_journal(path))          # restart, lock not restored
    out = fresh.on_proposal(1, 0, B)
    assert _own(out, MsgKind.PREENDORSE) == []
    again = _engine(keys, journal=_journal(path))
    assert [m.block_hash for m in _own(again.on_proposal(1, 0, A), MsgKind.PREENDORSE)] == [A]


def test_journal_ignores_a_cut_final_record_and_rejects_corruption(tmp_path):
    path = tmp_path / JOURNAL_FILE
    j = _journal(path)
    j.append("preendorse", 1, 0, A, locked_round=-1, locked_hash=None,
             valid_round=-1, valid_hash=None)
    with open(path, "a", encoding="utf-8") as f:
        f.write('{"kind": "endorse", "lev')                 # crash during the write
    j2 = _journal(path)
    assert len(j2.records) == 1
    assert path.read_text(encoding="utf-8").endswith("\n")
    with open(path, "a", encoding="utf-8") as f:
        f.write("not json\n")
    with pytest.raises(JournalError):
        _journal(path)


def test_journal_compaction(tmp_path):
    j = _journal(tmp_path / JOURNAL_FILE)
    for lvl in (1, 2, 3):
        j.append("endorse", lvl, 0, A, locked_round=0, locked_hash=A, valid_round=0, valid_hash=A)
    j.compact(3)
    # The records of level 2, the highest level below the bound, stay: a
    # journal never forgets the last level it signed at.
    assert [r["level"] for r in _journal(tmp_path / JOURNAL_FILE).records] == [2, 3]


def test_signing_suspended_until_the_level_is_final():
    keys = _keys()
    e = _engine(keys)
    e.no_signing_through_level = 1
    assert e.on_proposal(1, 0, A) == []
    assert e.make_proposal(1, 0, A, -1) is None


# ------------------------------------------------ a proposer and its own votes

def test_no_endorsement_without_a_certificate_of_pre_endorsements():
    """A proposer with 40 % of the stake signs no endorsement on its own
    proposal: with a byzantine 30 %, that signature would finalize a block
    nobody honest is locked on. It pre-endorses, and waits."""
    keys = _keys(4)
    e = _engine(keys, stakes=[40, 30, 15, 15])
    out = e.on_proposal(1, 0, A)
    assert [m.kind for m in out] == [MsgKind.PREENDORSE]
    assert e.find_endorse_qc(1, A) is None and e.level_state(1).locked_round == -1


def test_a_proposer_holding_the_quorum_alone_finalizes_by_its_own_votes():
    """A block holds no endorsement of its own (section 9.7). A validator
    with 90 % of the stake makes the certificates of its block with its
    own two votes, one after the other, the lock between them."""
    keys = _keys(2)
    e = _engine(keys, stakes=[90, 10])
    out = e.on_proposal(1, 0, A)
    for message in list(out):
        out += e.on_message(message)
    assert [m.kind for m in out] == [MsgKind.PREENDORSE, MsgKind.ENDORSE]
    assert e.level_state(1).locked_hash == A
    qc = e.find_endorse_qc(1, A)
    assert qc is not None and list(qc.signatures) == [keys[0].address]


def test_its_own_endorsement_is_journaled_before_it_is_signed(tmp_path):
    keys = _keys(1)
    j = _journal(tmp_path / JOURNAL_FILE)
    e = _engine(keys, journal=j)
    out = e.on_proposal(1, 0, A)
    for message in list(out):
        out += e.on_message(message)
    assert [r["kind"] for r in j.records] == ["preendorse", "endorse"]
    assert e.level_state(1).locked_hash == A and j.records[-1]["locked_hash"] == A
    e.enter_round(1, 1)
    assert _own(e.on_proposal(1, 1, B), MsgKind.PREENDORSE) == []          # locked on A


# ---------------------------------------------------------- chain validation

def test_block_from_a_proposer_not_selected_for_its_payload_round_is_invalid():
    keys = _keys(4)
    chain = _chain(keys)
    selected = _selected(chain, 0, keys)
    other = next(k for k in keys if k.address != selected.address)
    b = _block(chain, keys, 0, proposer=other)
    assert chain.proposal_rule(b, LATER) == "not_the_proposer"            # before any certificate
    final = {"block": b, "certificate": chain_v1.certificate(b, keys)}
    assert chain.judge(final, LATER) == "not_the_proposer"


def test_quorum_is_verified_at_cert_round():
    """The round of a certificate is part of what each vote signs: a
    certificate whose round is changed holds no signature."""
    keys = _keys(4)
    chain = _chain(keys)
    b = _block(chain, keys, 0)
    certificate = chain_v1.certificate(b, keys, round_=2)
    assert chain.judge({"block": b, "certificate": {**certificate, "round": 3}}, LATER) == "wrong_message_signature"
    chain.append({"block": b, "certificate": certificate}, LATER)
    assert chain.height == 1


def test_cert_round_below_the_payload_round_is_invalid():
    keys = _keys(4)
    chain = _chain(keys)
    b = _block(chain, keys, 2)
    final = {"block": b, "certificate": chain_v1.certificate(b, keys, round_=1)}
    assert chain.judge(final, LATER) == "inconsistent"                     # the form of a final block
    assert transition.final_block_rule(NETWORK, chain.state, chain.head, final) == "not_the_certificate_of_the_block"


def test_new_node_verifies_finality_of_every_block_on_its_own():
    """Five blocks, finalized at various rounds (proposals at later rounds
    included); a node that starts from genesis checks every certificate
    from the final blocks alone and reaches the same head. A tampered
    round of a certificate is refused."""
    keys = _keys(4)
    source = _chain(keys)
    genesis = source.genesis
    wire = []
    for payload_round, cert_round in [(0, 0), (0, 2), (1, 1), (3, 5), (0, 0)]:
        b = chain_v1.block(source.state, source.head, _selected(source, payload_round, keys), [],
                           round_=payload_round)
        final = {"block": b, "certificate": chain_v1.certificate(b, [keys[0], keys[1], keys[3]], round_=cert_round)}
        kept = source.append(final, LATER)
        wire.append(json.loads(json.dumps({"block": b, "certificate": kept})))

    fresh = Ledger(genesis)
    for d in wire:
        fresh.append(d, LATER)
    assert fresh.head_hash == source.head_hash
    assert kern_state.state_root(NETWORK, fresh.state) == kern_state.state_root(NETWORK, source.state)

    tampered = Ledger(genesis)
    tampered.append(wire[0], LATER)
    bad = {**wire[1], "certificate": {**wire[1]["certificate"], "round": 0}}
    assert tampered.judge(bad, LATER) is not None


# ---------------------------------------------------------- node integration

def _node(tmp_path, keys, me=0, chain=None, word=1):
    """`word` is what its operator gives to `--sign-from-level`: a
    validator signs nothing without a journal that says what it signed."""
    from kern.node import Node
    from kern.storage import Storage
    chain = chain or _chain(keys)
    storage = Storage(str(tmp_path))
    return Node(str(tmp_path), chain, storage,
                BakerConfig(Keyring(keys[me].address, [keys[me]]), sign_from_level=word),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: LATER), storage


def test_node_restores_lock_and_round_from_its_journal(tmp_path):
    keys = _keys(4)
    j = _journal(tmp_path / JOURNAL_FILE)
    j.append("endorse", 1, 2, A, locked_round=2, locked_hash=A, valid_round=2, valid_hash=A)
    node, storage = _node(tmp_path, keys)
    lv = node.bft.level_state(1)
    assert (lv.locked_round, lv.locked_hash) == (2, A)
    assert node._round == 2 and node.bft.no_signing_through_level == -1
    storage.close()


def test_node_with_an_unreadable_journal_does_not_sign_the_level(tmp_path):
    keys = _keys(4)
    (tmp_path / JOURNAL_FILE).write_text("garbage\n", encoding="utf-8")
    node, storage = _node(tmp_path, keys, word=None)
    assert node.bft.signing_withheld is True
    assert any(p.name.startswith(JOURNAL_FILE + ".unreadable-") for p in tmp_path.iterdir())
    storage.close()


def _envelope(chain, keys, round_, *, valid_round=-1, proof=None, block=None, signer=None):
    from kern.node import Node
    kp = signer or _selected(chain, round_, keys)
    if block is None:
        block = _block(chain, keys, round_, proposer=kp)
    m = ConsensusMessage(kind=MsgKind.PROPOSE, level=1, round=round_,
                         block_hash=schemas.block_hash(NETWORK, block["header"]).hex(),
                         validator=kp.address, valid_round=valid_round)
    m.sign(kp)
    return Node._envelope(block, m, proof), block


def test_node_accepts_a_signed_proposal_and_pre_endorses(tmp_path):
    keys = _keys(4)
    chain = _chain(keys)
    proposer = _selected(chain, 0, keys)
    me = next(i for i, k in enumerate(keys) if k.address != proposer.address)
    node, storage = _node(tmp_path, keys, me=me, chain=chain)
    env, block = _envelope(chain, keys, 0)
    sent = []

    async def capture(msgs):
        sent.extend(msgs)
    node._emit_consensus = capture
    asyncio.run(node._on_proposal_msg(env))
    assert (1, schemas.block_hash(NETWORK, block["header"]).hex()) in node._pending
    assert [m.kind for m in sent] == [MsgKind.PREENDORSE]
    assert [r["kind"] for r in node.journal.records] == ["preendorse"]
    storage.close()


@pytest.mark.parametrize("case", ["wrong_signer", "forged_signature", "reproposal_without_proof",
                                  "reproposal_with_the_proof_of_another_block", "payload_round_mismatch"])
def test_node_rejects_bad_proposals(tmp_path, case):
    keys = _keys(4)
    chain = _chain(keys)
    p0 = _selected(chain, 0, keys)
    me = next(i for i, k in enumerate(keys) if k.address != p0.address)
    node, storage = _node(tmp_path, keys, me=me, chain=chain)
    if case == "wrong_signer":
        env, block = _envelope(chain, keys, 0, signer=keys[me])
    elif case == "forged_signature":
        # The block of the proposer of the round, and its propose message
        # under a signature of another validator's key.
        env, block = _envelope(chain, keys, 0)
        forged = ConsensusMessage.from_dict(env["proposal"], NETWORK)
        forged.sign(keys[me])
        env = {**env, "proposal": forged.to_dict()}
    elif case == "reproposal_without_proof":
        _, block = _envelope(chain, keys, 0)
        r = 1
        env, _ = _envelope(chain, keys, r, valid_round=0, block=block)
    elif case == "reproposal_with_the_proof_of_another_block":
        _, block = _envelope(chain, keys, 0)
        env, _ = _envelope(chain, keys, 1, valid_round=0, block=block, proof=_polka(keys, A, round_=0))
    else:
        _, block = _envelope(chain, keys, 0)
        r = 1
        env, _ = _envelope(chain, keys, r, block=block)       # new payload claimed, old round
    asyncio.run(node._on_proposal_msg(env))
    assert node._pending == {}
    assert node.journal.records == []
    storage.close()


def test_round_timeout_grows_and_restarts():
    assert round_timeout(2.0, 0) == 2.0
    assert round_timeout(2.0, 4) == 6.0
