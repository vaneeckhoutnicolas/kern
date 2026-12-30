# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Phase E, review of 3f2b200.

P1. The signing journal restored a validator's lock, valid round and the
blocks it signed for, but not the pre-endorsement certificate that proves
the valid round. If every validator endorsed block B and the whole
cluster stopped before B was final, no process kept that certificate:
after the restart all were locked on B, a new payload could not gather a
certificate, and B could not be proposed again with its proof. The level
stayed stuck (reproduced with four real processes in
tests/test_phase_e_multiprocess.py). Every journal record now carries the
certificate of its valid round, synced with the signature that depends on
it, and the engine checks it and puts it back at start.

P2. The journal is a security boundary and now fails closed: a format
version, the identifier of the network and every field are required and
checked; a journal in another format, for another network, or with a
malformed record is unreadable, and the node does not sign at the level in
progress. The journal of structure version 1 is of format 3, and each of
its records names the network (note, section 6.2): a journal of format
2, which named a chain, is not trusted."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import chain_v1
import identities_v1
from kern.bft import BftEngine, ConsensusMessage, Keyring, MsgKind, QuorumCertificate
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.signing_journal import JOURNAL_FILE, JOURNAL_VERSION, JournalError, SigningJournal

B, C = "bb" * 48, "cc" * 48
NETWORK = identities_v1.NETWORK


def _keys(n=4):
    return [identities_v1.identity(150 + i) for i in range(n)]


def _state(keys):
    return chain_v1.first_state([(k, 100) for k in keys])


def _vote(kp, kind, h, level=1, round_=0):
    m = ConsensusMessage(kind=kind, level=level, round=round_, block_hash=h, validator=kp.address)
    m.sign(kp)
    return m


def _engine(keys, me, journal=None, current_round=0):
    e = BftEngine(network_id=NETWORK, keyring=Keyring(keys[me].address, [keys[me]]), state=_state(keys),
                  current_round=current_round)
    e.min_level = 1
    e.journal = journal
    return e


def _journal(path):
    return SigningJournal(str(path), NETWORK.hex())


def _polka(keys, h=B, level=1, round_=0, who=(0, 1, 2, 3)):
    return QuorumCertificate(kind=MsgKind.PREENDORSE, level=level, round=round_, block_hash=h,
                             signatures={keys[i].address: _vote(keys[i], MsgKind.PREENDORSE, h,
                                                                level, round_).signature
                                         for i in who})


def _endorse_then_crash(tmp_path, keys):
    """Every validator pre-endorses B at round 0, sees the certificate and
    endorses; no endorsement is delivered. Returns the journal paths."""
    paths = [str(tmp_path / f"v{i}.jsonl") for i in range(len(keys))]
    engines = [_engine(keys, i, _journal(p)) for i, p in enumerate(paths)]
    pre = []
    for e in engines:
        pre += [m for m in e.on_proposal(1, 0, B) if m.kind == MsgKind.PREENDORSE]
    endorsed = []
    for e in engines:
        for m in pre:
            if m.validator != e.keyring.address:
                endorsed += [x for x in e.on_message(m) if x.kind == MsgKind.ENDORSE]
    assert len(endorsed) == len(keys)                       # all signed, none delivered
    return paths


def _restart(keys, i, path):
    j = _journal(path)
    e = _engine(keys, i, j, current_round=0)
    rec = j.restore(1)
    restored = e.restore_lock(1, rec.locked_round, rec.locked_hash, rec.valid_round,
                              rec.valid_hash, rec.valid_qc)
    e.current_round = max(0, rec.max_round)
    return e, restored


# ------------------------------------------------------------------- P1

def test_endorse_record_carries_a_valid_certificate(tmp_path):
    keys = _keys()
    paths = _endorse_then_crash(tmp_path, keys)
    rec = [r for r in _journal(paths[0]).records if r["kind"] == "endorse"][0]
    qc = QuorumCertificate.from_dict(rec["valid_qc"], NETWORK)
    assert (qc.kind, qc.level, qc.round, qc.block_hash) == (MsgKind.PREENDORSE, 1, 0, B)
    assert qc.verify(NETWORK, _state(keys))[0]


def test_whole_cluster_restart_can_propose_the_locked_block_again(tmp_path):
    keys = _keys()
    paths = _endorse_then_crash(tmp_path, keys)
    restarted = [_restart(keys, i, p) for i, p in enumerate(paths)]
    assert all(ok for _, ok in restarted)
    engines = [e for e, _ in restarted]
    for e in engines:
        lv = e.level_state(1)
        assert (lv.locked_round, lv.locked_hash, lv.valid_round) == (0, B, 0)
        proof = e.find_preendorse_qc(1, 0, B)
        assert proof is not None and proof.verify(NETWORK, _state(keys))[0]
    # Round 1: the proposer offers B again with its proof; every locked
    # validator pre-endorses it, then endorses: B becomes final.
    for e in engines:
        e.enter_round(1, 1)
    proof = engines[0].find_preendorse_qc(1, 0, B)
    out = []
    for e in engines:
        out += e.on_proposal(1, 1, B, valid_round=0, proof=proof)
    while out:
        m, out = out[0], out[1:]
        for e in engines:
            if m.validator != e.keyring.address:
                out += e.on_message(m)
    for e in engines:
        qc = e.find_endorse_qc(1, B)
        assert qc is not None and qc.round == 1


def test_without_the_certificate_the_locked_cluster_cannot_propose_it(tmp_path):
    """Control: the same restart, ignoring the journalled certificate,
    leaves every validator locked on B with no proof to propose it."""
    keys = _keys()
    paths = _endorse_then_crash(tmp_path, keys)
    for i, p in enumerate(paths):
        j = _journal(p)
        e = _engine(keys, i, j)
        rec = j.restore(1)
        e.restore_lock(1, rec.locked_round, rec.locked_hash, rec.valid_round, rec.valid_hash)
        assert e.level_state(1).locked_hash == B
        assert e.find_preendorse_qc(1, 0, B) is None
        e.enter_round(1, 1)
        assert [m for m in e.on_proposal(1, 1, C) if m.kind == MsgKind.PREENDORSE] == []


@pytest.mark.parametrize("case", ["weak", "wrong_round", "wrong_block", "forged", "malformed"])
def test_a_bad_certificate_is_ignored_and_the_lock_kept(case):
    keys = _keys()
    e = _engine(keys, 0)
    qc = _polka(keys)
    if case == "weak":
        qc = _polka(keys, who=(0, 1))                       # half of the stake
    elif case == "wrong_round":
        qc = _polka(keys, round_=1)
    elif case == "wrong_block":
        qc = _polka(keys, h=C)
    elif case == "forged":
        qc.signatures[keys[3].address] = qc.signatures[keys[2].address]
    d = qc.to_dict()
    if case == "malformed":
        d = {"kind": "preendorse", "level": "1"}
    assert not e.restore_lock(1, 0, B, 0, B, d)
    assert e.level_state(1).locked_hash == B
    assert e.find_preendorse_qc(1, 0, B) is None


# ------------------------------------------------------------------- P2

def _rec(**over):
    r = {"v": JOURNAL_VERSION, "network_id": NETWORK.hex(), "kind": "endorse", "level": 1, "round": 0,
         "block_hash": B, "signed_valid_round": -1, "locked_round": 0, "locked_hash": B,
         "valid_round": 0, "valid_hash": B, "valid_qc": None}
    r.update(over)
    return r


def _write(path, *records):
    path.write_text("".join(json.dumps(r) + "\n" for r in records), encoding="utf-8")


def test_a_well_formed_journal_loads(tmp_path):
    p = tmp_path / JOURNAL_FILE
    _write(p, _rec(), _rec(kind="propose", round=2, signed_valid_round=1, locked_round=0))
    assert len(_journal(p).records) == 2


@pytest.mark.parametrize("record,why", [
    ({k: v for k, v in _rec().items() if k != "v"}, "format"),          # older format
    ({k: v for k, v in _rec().items() if k not in ("v", "signed_valid_round")}, "format"),
    (_rec(v=2), "format"),                                               # the format that named a chain
    ({**{k: v for k, v in _rec(v=2).items() if k != "network_id"}, "chain_id": "devnet"}, "format"),
    (_rec(v=4), "format"),
    (_rec(network_id="ff" * 32), "network"),
    ({k: v for k, v in _rec().items() if k != "network_id"}, "without network_id"),
    ({k: v for k, v in _rec().items() if k != "signed_valid_round"}, "signed_valid_round"),
    (_rec(signed_valid_round=0), "endorsement with"),
    (_rec(kind="preendorse", round=1, signed_valid_round=1), "not below its round"),
    (_rec(kind="propose", round=1, signed_valid_round=1), "below its round"),
    (_rec(signed_valid_round=True), "signed_valid_round"),
    (_rec(kind="vote"), "unknown"),
    (_rec(locked_hash=None), "locked_hash"),
    (_rec(valid_round=-1), "valid_hash"),
    (_rec(valid_qc=[]), "valid_qc"),
])
def test_journal_fails_closed(tmp_path, record, why):
    p = tmp_path / JOURNAL_FILE
    _write(p, record)
    with pytest.raises(JournalError, match=why):
        _journal(p)


def test_append_refuses_a_record_that_would_not_reload(tmp_path):
    j = _journal(tmp_path / JOURNAL_FILE)
    with pytest.raises(ValueError):
        j.append("endorse", 1, 0, B, locked_round=0, locked_hash=None,
                 valid_round=-1, valid_hash=None)
    assert not (tmp_path / JOURNAL_FILE).exists()


def _node(tmp_path):
    from kern.node import Node
    from kern.storage import Storage
    keys = _keys()
    storage = Storage(str(tmp_path))
    node = Node(str(tmp_path), Ledger(chain_v1.genesis(_state(keys))), storage,
                BakerConfig(Keyring(keys[0].address, [keys[0]])), rpc_port=0, p2p_port=0,
                peers=[], block_time=1.0, clock=lambda: chain_v1.MOMENT + 1_000)
    return node, storage


@pytest.mark.parametrize("record", [
    {k: v for k, v in _rec().items() if k != "v"},          # journal of an older node
    {**{k: v for k, v in _rec(v=2).items() if k != "network_id"}, "chain_id": "devnet"},   # format 2, of a chain
    _rec(network_id="ff" * 32),                              # of another network
])
def test_node_does_not_sign_with_an_untrusted_journal(tmp_path, record):
    _write(tmp_path / JOURNAL_FILE, record)
    node, storage = _node(tmp_path)
    assert node.bft.signing_withheld is True
    assert any(p.name.startswith(JOURNAL_FILE + ".unreadable-") for p in tmp_path.iterdir())
    assert node.bft.on_proposal(1, 0, B) == []
    storage.close()


def test_node_restores_the_certificate_at_start(tmp_path):
    keys = _keys()
    _write(tmp_path / JOURNAL_FILE, _rec(valid_qc=_polka(keys).to_dict()))
    node, storage = _node(tmp_path)
    assert node.bft.no_signing_through_level == -1
    assert node.bft.find_preendorse_qc(1, 0, B) is not None
    storage.close()
