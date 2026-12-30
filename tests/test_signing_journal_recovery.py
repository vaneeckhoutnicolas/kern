# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a validator takes back from its signing journal, and what it
does when the journal can no longer tell it.

Three things.

A journal that holds no record says nothing of what its validator
signed: it is treated as a missing one. Neither lets its validator sign
again by itself: it waits for its operator
(tests/test_validator_without_journal.py), at genesis as well
(tests/test_validator_at_genesis.py).

The certificate of a level is checked with the validators of that level,
those of the state after the block below it (docs/api-stability.md,
section 9.6): after a block that changes them, at a boundary, the
engine is given the state of the chain before the level is restored.

And the name of a file is an entry of its directory, which syncing the
file does not sync. The directory of the journal is synced before the
first signature that follows the creation of one of its two files, or a
start, and when a file replaces another, at a compaction.
"""

from __future__ import annotations

import ast
import asyncio
import errno
import json
import logging
import os
import sqlite3
import stat
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern import ledger, signing_journal
from kern.bft import Keyring, MsgKind, QuorumCertificate
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node
from kern.signing_journal import BLOCKS_FILE, JOURNAL_FILE, SigningJournal
from kern.storage import Storage

from test_data_directory import _run, _until, _validator
from test_database_behind_journal import BLOCK_TIME, REFUSED, _files, _goes_back, _hashes, _lives, _warnings
from test_phase_e_locking import LATER, _engine as _an_engine, _keys as _some_keys
from test_start_refusals import _initialised

A = "aa" * 48
NETWORK = identities_v1.NETWORK
NO_RECORD = ("holds no record at height {}: it does not say what this validator signed. "
             "Not signing until its operator says from which level it signs (--sign-from-level)")
# Where a directory can be opened to be synced. Windows has no such thing.
DIRECTORIES_SYNC = hasattr(os, "O_DIRECTORY")


# ---------------------------------------------------------------------------
# A journal that holds no record
# ---------------------------------------------------------------------------

def _left_without_a_record(directory, how):
    """The journal of a validator that signed, as three things can leave
    it: empty, a blank line, or the start of one record, a write cut by a
    crash, which the node removes when it reads the file."""
    journal = directory / JOURNAL_FILE
    first = next(line for line in journal.read_bytes().split(b"\n") if b'"kind":"signs_from"' not in line)
    assert len(first) > 80
    journal.write_bytes({"empty": b"", "a blank line": b"\n", "a record cut by a crash": first[:60]}[how])


def _stored(path, level):
    """The block of `level` as a database holds it."""
    conn = sqlite3.connect(str(path))
    try:
        return json.loads(conn.execute("SELECT json FROM blocks WHERE level = ?", (level,)).fetchone()[0])
    finally:
        conn.close()


@pytest.mark.parametrize("how", ["empty", "a blank line", "a record cut by a crash"])
def test_a_validator_whose_journal_holds_no_record_signs_nothing_at_the_level_in_progress(tmp_path, caplog, how):
    directory, key, copies, before = _lives(tmp_path, 4)
    top = max(before)
    _left_without_a_record(directory, how)
    (directory / BLOCKS_FILE).write_bytes(b"")            # that compaction took the kept blocks too
    _goes_back(directory, key, copies, top - 1)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _validator(directory, key, block_time=BLOCK_TIME)
    assert SigningJournal(str(directory / JOURNAL_FILE), NETWORK.hex()).lowest_level() is None
    assert node.chain.height == top - 1
    withheld = node.bft.signing_withheld

    async def during(node, started):
        await asyncio.sleep(0.6)

    _run(node, during)
    # It signed nothing and built no block: the head is where the database was put back, the
    # block it had finalized at the level above has no other beside it, and its journal is empty.
    assert node.chain.height == top - 1
    records, kept_blocks = _files(directory)
    assert records.strip() == b"" and kept_blocks == b""
    assert withheld is True
    told = [record.getMessage() for record in _warnings(caplog, "holds no record")]
    assert len(told) == 1 and told[0].endswith(NO_RECORD.format(top - 1)) and str(directory) in told[0]
    assert not _warnings(caplog, REFUSED)


def test_the_first_level_above_genesis_is_past_genesis(tmp_path):
    """Level 1 is the one level a journal without a record can tell of:
    nothing was signed before it. From height 1 on, it cannot."""
    directory, key, copies, _ = _lives(tmp_path, 2)
    _left_without_a_record(directory, "empty")
    (directory / BLOCKS_FILE).write_bytes(b"")
    _goes_back(directory, key, copies, 1)
    node = _validator(directory, key, block_time=BLOCK_TIME)
    assert node.chain.height == 1 and node.bft.signing_withheld is True

    async def during(node, started):
        await asyncio.sleep(0.4)

    _run(node, during)
    assert node.chain.height == 1 and _files(directory) == [b"", b""]


def test_a_journal_without_a_record_is_not_believed_where_the_database_did_not_go_back_either(tmp_path, caplog):
    """An empty journal does not say at which level it was emptied: a node
    cannot tell a database that went back from one that did not. It waits
    in both cases."""
    directory, key, _, before = _lives(tmp_path, 3)
    top = max(before)
    _left_without_a_record(directory, "empty")
    (directory / BLOCKS_FILE).write_bytes(b"")
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _validator(directory, key, block_time=BLOCK_TIME)
    assert node.chain.height == top and node.bft.signing_withheld is True
    assert [record.getMessage()[-len(NO_RECORD.format(top)):]
            for record in _warnings(caplog, "holds no record")] == [NO_RECORD.format(top)]

    async def during(node, started):
        await asyncio.sleep(0.6)

    _run(node, during)
    assert node.chain.height == top and _files(directory) == [b"", b""]


def test_a_validator_whose_journal_holds_no_record_does_not_resume_by_itself_once_the_level_is_finalized(tmp_path):
    """The block it had finalized comes back from elsewhere, as a peer
    would send it: the validator takes it, and signs nothing above it. Its
    database may have gone back further than one level, and its journal is
    what would have said so. Its operator says from which level it signs
    (tests/test_validator_without_journal.py)."""
    directory, key, copies, before = _lives(tmp_path, 4)
    top = max(before)
    block = _stored(copies / f"{top}.sqlite", top)
    _left_without_a_record(directory, "empty")
    (directory / BLOCKS_FILE).write_bytes(b"")
    _goes_back(directory, key, copies, top - 1)
    node = _validator(directory, key, block_time=BLOCK_TIME)
    assert node.bft.signing_withheld is True

    async def during(node, started):
        await asyncio.sleep(0.3)
        assert node.chain.height == top - 1
        await node._on_block_msg(block)
        assert node.chain.height == top
        await asyncio.sleep(0.8)

    _run(node, during)
    # The block of before at each level, no other, and none above.
    assert node.chain.height == top
    assert _hashes(node, 1, top) == {level: before[level] for level in range(1, top + 1)}
    assert SigningJournal(str(directory / JOURNAL_FILE), NETWORK.hex()).lowest_level() is None      # it signed nothing


def test_at_genesis_a_journal_without_a_record_does_not_let_its_validator_sign_either(tmp_path, caplog):
    """A data directory made again for a key that had signed holds no
    record either. A new chain is told by `init`, and a journal that holds
    that word is not an empty one."""
    directory, _, key = _initialised(tmp_path)
    (directory / JOURNAL_FILE).write_bytes(b"")
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _validator(directory, key, block_time=BLOCK_TIME)
    assert node.chain.height == 0 and node.bft.no_signing_through_level == -1

    async def during(node, started):
        await asyncio.sleep(0.5)

    _run(node, during)
    assert node.chain.height == 0 and node.bft.signing_withheld is True
    assert len(_warnings(caplog, "holds no record at height 0")) == 1


def test_control_a_journal_that_holds_what_was_signed_suspends_nothing(tmp_path, caplog):
    directory, key, _, before = _lives(tmp_path, 3)
    top = max(before)
    assert SigningJournal(str(directory / JOURNAL_FILE), NETWORK.hex()).lowest_level() is not None
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _validator(directory, key, block_time=BLOCK_TIME)
    assert node.bft.no_signing_through_level == -1 and not _warnings(caplog, "holds no record")

    async def during(node, started):
        await _until(lambda: node.chain.height >= top + 2)

    _run(node, during)
    assert _hashes(node, 1, top) == {level: before[level] for level in range(1, top + 1)}


def test_control_a_missing_journal_is_still_said_missing(tmp_path, caplog):
    directory, key, _, before = _lives(tmp_path, 2)
    top = max(before)
    for name in (JOURNAL_FILE, BLOCKS_FILE):
        (directory / name).unlink()
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _validator(directory, key, block_time=BLOCK_TIME)
    try:
        assert node.bft.signing_withheld is True
        assert len(_warnings(caplog, "no signing journal in")) == 1 and not _warnings(caplog, "holds no record")
    finally:
        node.storage.close()


# ---------------------------------------------------------------------------
# The certificate of a level, and the validators of that level
# ---------------------------------------------------------------------------

STAKE = 1_000_000_000


def _two_validators(tmp_path, me):
    """Two validators of the same stake, a period of the weights of three
    blocks, a wait of one block before a delegation weighs, and an account
    that can delegate.
    The node is the validator `me`."""
    v0, v1, delegator = (identities_v1.identity(number) for number in (95, 96, 97))
    state = chain_v1.first_state([(v0, STAKE), (v1, STAKE)],
                                 {v0.address: 10 * STAKE, v1.address: 10 * STAKE, delegator.address: 5 * STAKE},
                                 constants={"epoch_blocks": 1, "weight_period_blocks": 3,
                                            "backup_key_delay_blocks": 1, "declaration_blocks": 1})
    chain = Ledger(chain_v1.genesis(state))
    storage = Storage(str(tmp_path))
    own = (v0, v1)[me]
    node = Node(str(tmp_path), chain, storage, BakerConfig(Keyring(own.address, [own]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: LATER)
    return node, storage, v0, v1, delegator


def _next_block(node, pairs, transactions=()):
    """The node takes the next block of its chain, as when a block is
    finalized: built by whoever the draw names first among `pairs`, and
    certified by them."""
    chain = node.chain
    round_, pair = next((r, k) for r in range(64) for k in pairs if chain.proposer(r) == k.address)
    block = chain_v1.block(chain.state, chain.head, pair, list(transactions), round_=round_)
    kept = chain.append({"block": block, "certificate": chain_v1.certificate(block, list(pairs), round_=round_)},
                        LATER)
    node._after_block_applied({"block": block, "certificate": kept}, broadcast=False)
    return block


def _shares(node):
    total = sum(v["stake"] for v in node.chain.validators)
    return [round(100 * v["stake"] / total, 1) for v in node.chain.validators]


def _certificate(level, signers):
    """A certificate of pre-endorsements of the block A at round 0 of `level`."""
    signatures = {pair.address: chain_v1.vote(pair, "preendorse", level, 0, A)["signature"] for pair in signers}
    return QuorumCertificate(kind=MsgKind.PREENDORSE, level=level, round=0, block_hash=A, signatures=signatures)


DELEGATED = 5 * STAKE - 10_000 - chain_v1.FEE     # what the delegator delegates: all it holds but the fee


def _to_the_boundary(node, v0, v1, delegator):
    """Blocks 1 and 2. A delegation to the second validator is in block 1:
    it weighs from the block of level 3, a boundary."""
    delegation = chain_v1.sent(delegator, "delegate_stake", 0, amount=DELEGATED, params={"validator": v1.address},
                               **chain_v1.carried(delegator))
    _next_block(node, (v0, v1), [delegation])
    _next_block(node, (v0, v1))
    assert node.chain.height == 2 and _shares(node) == [50.0, 50.0]


def _signed_at_level_4(node, certificate):
    """What the journal of the node says it signed at level 4: an
    endorsement of A at round 0, behind `certificate`."""
    node.journal.append("endorse", 4, 0, A, locked_round=0, locked_hash=A, valid_round=0, valid_hash=A,
                        valid_qc=certificate.to_dict())


def test_the_certificate_of_the_level_after_a_boundary_of_the_weights_comes_back_from_the_journal(tmp_path, caplog):
    node, storage, v0, v1, delegator = _two_validators(tmp_path, me=1)
    try:
        _to_the_boundary(node, v0, v1, delegator)
        # Signed by the second validator alone: one half of the stake until level 3, six
        # sevenths of it from level 4.
        certificate = _certificate(4, [v1])
        _signed_at_level_4(node, certificate)
        caplog.set_level(logging.INFO)
        before = node.chain.state
        _next_block(node, (v0, v1))                               # the block of level 3: the period ends
        assert node.chain.height == 3 and _shares(node) == [14.3, 85.7]
        assert certificate.verify(NETWORK, node.chain.state)[0]
        assert certificate.verify(NETWORK, {**before, "level": 3}) == (False, "no_quorum")   # the weights before
        # The node entered level 4: its lock is back, and the certificate behind it.
        level = node.bft.level_state(4)
        assert (level.locked_round, level.locked_hash, level.valid_round, level.valid_hash) == (0, A, 0, A)
        assert set(node.bft._state(4, 0).preendorsements) == {v1.address}
        assert not _warnings(caplog, "ignoring a certificate")
        assert len(_warnings(caplog, "restored the pre-endorsement certificate of round 0 at level 4")) == 1
        # The engine weighs that level with the validators of that level.
        assert node.bft.validator_set == node.chain.validators
    finally:
        storage.close()


def test_a_certificate_the_validators_of_its_level_do_not_back_is_still_ignored(tmp_path, caplog):
    """The other way round: backed by one half of the stake when the period
    ends, by one seventh of it at its own level: ignored, by the weights of
    its level."""
    node, storage, v0, v1, delegator = _two_validators(tmp_path, me=0)
    try:
        _to_the_boundary(node, v0, v1, delegator)
        certificate = _certificate(4, [v0])
        _signed_at_level_4(node, certificate)
        caplog.set_level(logging.INFO)
        _next_block(node, (v0, v1))
        assert _shares(node) == [14.3, 85.7] and not certificate.verify(NETWORK, node.chain.state)[0]
        level = node.bft.level_state(4)
        assert (level.locked_round, level.locked_hash) == (0, A)       # the lock stays: it costs nothing to keep
        assert node.bft._state(4, 0).preendorsements == {}
        said = [record.getMessage() for record in _warnings(caplog, "ignoring a certificate that does not verify")]
        total = sum(v["stake"] for v in node.chain.validators)
        assert total == 2 * STAKE + DELEGATED and len(said) == 1
        assert said[0].endswith("ignoring a certificate that does not verify: no_quorum")
    finally:
        storage.close()


def test_control_inside_a_period_the_certificate_of_a_level_comes_back(tmp_path, caplog):
    node, storage, v0, v1, delegator = _two_validators(tmp_path, me=1)
    try:
        certificate = _certificate(2, [v0, v1])
        node.journal.append("endorse", 2, 0, A, locked_round=0, locked_hash=A, valid_round=0, valid_hash=A,
                            valid_qc=certificate.to_dict())
        caplog.set_level(logging.INFO)
        _next_block(node, (v0, v1))
        assert node.chain.height == 1 and _shares(node) == [50.0, 50.0]
        assert set(node.bft._state(2, 0).preendorsements) == {v0.address, v1.address}
        assert not _warnings(caplog, "ignoring a certificate")
    finally:
        storage.close()


def test_control_the_lock_of_a_level_comes_back_whatever_becomes_of_its_certificate(tmp_path):
    node, storage, v0, v1, delegator = _two_validators(tmp_path, me=1)
    try:
        _to_the_boundary(node, v0, v1, delegator)
        _signed_at_level_4(node, _certificate(4, [v1]))
        _next_block(node, (v0, v1))
        level = node.bft.level_state(4)
        assert (level.locked_round, level.locked_hash) == (0, A) and node._round == 0
    finally:
        storage.close()


# ---------------------------------------------------------------------------
# A block that is built twice
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("drawn", [True, False])
def test_a_proposer_that_starts_again_does_not_propose_a_second_block_at_its_round(tmp_path, caplog, monkeypatch,
                                                                                  drawn):
    """A validator proposes, stops before anything is final, and starts again
    in the same round, with the same clock and the same transactions. The
    `draw_salt` of a block is drawn when it is built (docs/api-stability.md,
    section 9.7): the second building is another block, whose proposal the
    journal refuses to sign. Were it the same twice, the second block would
    be the first, and would be proposed again."""
    if not drawn:
        monkeypatch.setattr(ledger, "drawn_salt", lambda: "5a" * 16)
    probe, storage, v0, v1, _ = _two_validators(tmp_path / "probe", me=0)
    me = int(probe.chain.proposer(0) == v1.address)
    storage.close()
    proposed = []
    for life in range(2):
        node, storage, *_ = _two_validators(tmp_path / "node", me)
        try:
            caplog.clear()
            asyncio.run(node._propose())
            proposed.append([given for given, _, _ in node._round_proposal.values()])       # the hash of the block
        finally:
            storage.close()
    [first], second = proposed
    refused = _warnings(caplog, "not proposing at level 1 round 0: refused by the signing journal")
    if drawn:
        assert second == [] and len(refused) == 1
    else:
        assert second == [first] and refused == []


# ---------------------------------------------------------------------------
# The directory of the journal
# ---------------------------------------------------------------------------

def _kind(descriptor, directory):
    """What a descriptor is of: a file, the directory of the journal, or another directory."""
    status = os.fstat(descriptor)
    if not stat.S_ISDIR(status.st_mode):
        return "file"
    return "directory" if os.path.samestat(status, os.stat(directory)) else "another directory"


def _synced(monkeypatch, directory):
    """What is synced to disk from now on, in order: a file, or `directory`,
    the one that holds the journal."""
    seen = []
    real = os.fsync

    def fsync(descriptor):
        seen.append(_kind(descriptor, directory))
        return real(descriptor)

    monkeypatch.setattr(os, "fsync", fsync)
    return seen


def _expected(*kinds):
    """What `kinds` leaves where no directory can be opened to be synced."""
    return [kind for kind in kinds if DIRECTORIES_SYNC or kind != "directory"]


def _taken(seen):
    taken = list(seen)
    seen.clear()
    return taken


def _record(journal, level, round_=0):
    journal.append("endorse", level, round_, A, locked_round=round_, locked_hash=A, valid_round=round_, valid_hash=A)


def test_the_directory_is_synced_once_a_file_of_the_journal_is_born_and_not_at_each_record(tmp_path, monkeypatch):
    seen = _synced(monkeypatch, tmp_path)
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    assert _taken(seen) == [] and not (tmp_path / JOURNAL_FILE).exists()
    _record(journal, 1)                                   # the file is born with its first record
    assert _taken(seen) == _expected("file", "directory")
    _record(journal, 1, 1)
    _record(journal, 2)
    assert _taken(seen) == ["file", "file"]
    journal.record_block(1, A, {"level": 1})              # and the file of the kept blocks with its first block
    assert _taken(seen) == _expected("file", "directory")
    journal.record_block(2, A, {"level": 2})
    assert _taken(seen) == ["file"]
    # In the order of a node, which keeps a block before it signs for it: each file is born
    # in its turn, and the directory is synced for each.
    other = tmp_path / "other"
    other.mkdir()
    seen = _synced(monkeypatch, other)
    journal = SigningJournal(str(other / JOURNAL_FILE), NETWORK.hex())
    journal.record_block(1, A, {"level": 1})
    assert _taken(seen) == _expected("file", "directory") and not (other / JOURNAL_FILE).exists()
    _record(journal, 1)
    assert _taken(seen) == _expected("file", "directory")
    journal.record_block(2, A, {"level": 2})
    _record(journal, 2)
    assert _taken(seen) == ["file", "file"]


def test_the_directory_is_synced_after_the_record_and_before_append_returns(tmp_path, monkeypatch):
    """The record first, then the name of its file: when `append` returns,
    and the node signs, both are on disk."""
    order = []
    real_fsync, real_index = os.fsync, SigningJournal._index

    def fsync(descriptor):
        order.append(_kind(descriptor, tmp_path))
        return real_fsync(descriptor)

    def index(self, record):
        order.append("indexed")
        return real_index(self, record)

    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(SigningJournal, "_index", index)
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    _record(journal, 1)
    assert order == _expected("file", "directory") + ["indexed"]


def test_the_directory_is_synced_each_time_a_file_replaces_another(tmp_path, monkeypatch):
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    for level in (1, 2, 3):
        _record(journal, level)
        journal.record_block(level, A, {"level": level})
    seen = _synced(monkeypatch, tmp_path)
    journal.compact(3)                                    # the kept blocks, then the records: two files replaced
    assert _taken(seen) == _expected("file", "directory", "file", "directory")
    assert journal.lowest_level() == 2
    journal.compact(3)                                    # nothing to remove: nothing replaced, nothing synced
    assert _taken(seen) == []
    # A record cut by a crash is removed when the journal is read: one more file replaced.
    with open(tmp_path / JOURNAL_FILE, "ab") as file:
        file.write(b'{"v": 3, "kind": "endor')
    again = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    assert _taken(seen) == _expected("file", "directory") and again.lowest_level() == 2


def test_a_journal_found_at_start_has_its_directory_synced_before_the_first_signature(tmp_path, monkeypatch):
    """A file written by an earlier process: its name is made sure of once,
    with the first record that follows, and reading it syncs nothing."""
    first = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    _record(first, 1)
    first.record_block(1, A, {"level": 1})
    seen = _synced(monkeypatch, tmp_path)
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    assert journal.lowest_level() == 1 and _taken(seen) == []
    journal.record_block(2, A, {"level": 2})              # what the node writes first: the block it signs for
    assert _taken(seen) == _expected("file", "directory")
    _record(journal, 2)
    _record(journal, 3)
    assert _taken(seen) == ["file", "file"]


def _stands_in(monkeypatch, answers):
    """Puts in the place of what syncs a directory a function that answers
    from `answers`: its first element, as long as it is there. True, False,
    or an error to raise. Returns the paths it was called with. The system
    is then one where a directory can be opened, whatever it is."""
    calls = []

    def stand_in(path):
        calls.append(path)
        if isinstance(answers[0], BaseException):
            raise answers[0]
        return answers[0]

    monkeypatch.setattr(signing_journal, "_sync_directory", stand_in)
    monkeypatch.setattr(os, "O_DIRECTORY", getattr(os, "O_DIRECTORY", 0), raising=False)
    return calls


def test_a_directory_that_cannot_be_synced_leaves_the_caller_without_its_record(tmp_path, monkeypatch):
    """An error of the disk when the directory is synced is an error of
    `append` and of `record_block`: nothing is indexed, and the engine of
    the node signs nothing. The next record tries again."""
    answers = [OSError(errno.EIO, "Input/output error")]
    calls = _stands_in(monkeypatch, answers)
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    with pytest.raises(OSError):
        _record(journal, 1)
    assert journal.records == [] and not journal.conflicts("endorse", 1, 0, "bb" * 48)
    with pytest.raises(OSError):                          # the file exists now, and its name is still not sure
        _record(journal, 1)
    with pytest.raises(OSError):
        journal.record_block(1, A, {"level": 1})
    assert journal.block_records == [] and not journal.has_block(1, A)
    assert len(calls) == 3 and {os.path.dirname(path) for path in calls} == {str(tmp_path)}
    # The engine of a validator signs nothing whose record it could not make sure of.
    keys = _some_keys(1)
    engine = _an_engine(keys, journal=journal)
    assert engine.make_proposal(1, 0, A, -1) is None
    assert len(calls) == 4 and journal.records == []
    answers[0] = True
    proposal = engine.make_proposal(1, 0, A, -1)
    assert proposal is not None and proposal.signed_by(NETWORK, engine.state) and len(calls) == 5
    assert [record["kind"] for record in journal.records] == ["propose"]
    _record(journal, 2)
    journal.record_block(2, A, {"level": 2})
    assert len(calls) == 5                                # the names are sure: nothing more is asked


def test_a_system_that_has_no_sync_for_a_directory_is_said_once_and_the_journal_goes_on(tmp_path, monkeypatch, caplog):
    calls = _stands_in(monkeypatch, [False])
    caplog.set_level(logging.WARNING, logger="kern.signing_journal")
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    for level in (1, 2, 3):
        _record(journal, level)
        journal.record_block(level, A, {"level": level})
    journal.compact(3)
    assert journal.lowest_level() == 2 and len(journal.records) == 2
    assert len(calls) == 4                                # two files born, two files replaced: asked each time
    said = [record.getMessage() for record in caplog.records if "directory" in record.getMessage()]
    assert len(said) == 1 and str(tmp_path) in said[0] and "cannot be synced" in said[0]


def test_a_directory_that_is_synced_is_not_said(tmp_path, monkeypatch, caplog):
    calls = _stands_in(monkeypatch, [True])
    caplog.set_level(logging.WARNING, logger="kern.signing_journal")
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    for level in (1, 2, 3):
        _record(journal, level)
        journal.record_block(level, A, {"level": level})
    journal.compact(3)
    assert len(calls) == 4 and not caplog.records


def test_on_any_system_the_journal_asks_for_its_directory_each_time_a_name_is_new(tmp_path, monkeypatch):
    """The same rule, seen from what the journal asks for, which no system
    changes: once for a file that is born, once for a file that replaces
    another, once for a journal found at a start, and never for a record
    whose names are sure."""
    calls = _stands_in(monkeypatch, [True])
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    assert calls == []
    journal.record_block(1, A, {"level": 1})              # the order of a node: the block it signs for, then its record
    assert len(calls) == 1 and not (tmp_path / JOURNAL_FILE).exists()
    _record(journal, 1)
    assert len(calls) == 2
    journal.record_block(2, A, {"level": 2})
    _record(journal, 2)
    _record(journal, 2, 1)
    assert len(calls) == 2
    journal.compact(3)                                    # the kept blocks, then the records: two files replaced
    assert len(calls) == 4 and journal.lowest_level() == 2
    journal.compact(3)                                    # nothing to remove: nothing replaced, nothing asked
    assert len(calls) == 4
    again = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())   # found at a start: asks for nothing
    assert again.lowest_level() == 2 and len(calls) == 4
    again.record_block(3, A, {"level": 3})                # what the node writes first
    assert len(calls) == 5
    _record(again, 3)
    again.record_block(4, A, {"level": 4})
    assert len(calls) == 5 and set(calls) == {str(tmp_path / JOURNAL_FILE)}


def test_where_no_directory_can_be_opened_the_journal_syncs_its_files_alone(tmp_path, monkeypatch, caplog):
    """Windows: a directory is not a file one opens. Nothing is tried, and
    nothing is said."""
    monkeypatch.delattr(os, "O_DIRECTORY", raising=False)
    opened = []
    real = os.open

    def opening(path, flags, *more, **named):
        opened.append(str(path))
        return real(path, flags, *more, **named)

    monkeypatch.setattr(os, "open", opening)
    seen = _synced(monkeypatch, tmp_path)
    caplog.set_level(logging.WARNING, logger="kern.signing_journal")
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK.hex())
    for level in (1, 2, 3):
        _record(journal, level)
        journal.record_block(level, A, {"level": level})
    journal.compact(3)
    assert set(seen) == {"file"} and len(seen) == 8
    assert str(tmp_path) not in opened and not caplog.records


def test_the_helper_syncs_the_directory_of_a_path_and_says_whether_it_did(tmp_path, monkeypatch):
    seen = _synced(monkeypatch, tmp_path)
    assert signing_journal._sync_directory(str(tmp_path / JOURNAL_FILE)) is DIRECTORIES_SYNC
    assert _taken(seen) == _expected("directory")
    # A path without a directory is in the current one.
    monkeypatch.chdir(tmp_path)
    assert signing_journal._sync_directory(JOURNAL_FILE) is DIRECTORIES_SYNC
    assert _taken(seen) == _expected("directory")


def _a_directory_that_answers(monkeypatch, tmp_path, answer):
    """A system where a directory is opened and synced, on any system: a
    file stands for each directory that is opened, and syncing it raises
    `answer`, or does nothing when `answer` is None. Returns what was
    opened and the descriptors that were given."""
    stand = tmp_path / "stands-for-a-directory"
    stand.write_bytes(b"")
    opened, given, still_open = [], [], set()
    real_open, real_fsync, real_close = os.open, os.fsync, os.close
    flag = getattr(os, "O_DIRECTORY", 1 << 30)
    monkeypatch.setattr(os, "O_DIRECTORY", flag, raising=False)

    def opening(path, flags, *more, **named):
        if not flags & flag:
            return real_open(path, flags, *more, **named)
        opened.append(str(path))
        given.append(real_open(str(stand), os.O_RDONLY))
        still_open.add(given[-1])
        return given[-1]

    def closing(descriptor):
        # The number of a descriptor is given again once it is closed: to a file of the journal, here.
        still_open.discard(descriptor)
        return real_close(descriptor)

    def fsync(descriptor):
        if descriptor not in still_open:
            return real_fsync(descriptor)
        if answer is not None:
            raise answer

    monkeypatch.setattr(os, "open", opening)
    monkeypatch.setattr(os, "close", closing)
    monkeypatch.setattr(os, "fsync", fsync)
    return opened, given


def _is_closed(descriptor):
    try:
        os.fstat(descriptor)
    except OSError:
        return True
    return False


@pytest.mark.parametrize("answer, expected", [
    (None, True),
    (OSError(errno.EINVAL, "Invalid argument"), False),
    (OSError(errno.EIO, "Input/output error"), OSError),
    (OSError(errno.ENOSPC, "No space left on device"), OSError),
    (OSError(errno.EBADF, "Bad file descriptor"), OSError),
])
def test_the_helper_tells_a_system_without_that_operation_from_a_disk_that_fails(tmp_path, monkeypatch, answer,
                                                                                expected):
    """EINVAL is the answer of a file system that has no sync for a
    directory: not done, and not an error. Any other error is one of the
    disk. In each case the directory is the one of the path, and it is
    closed again."""
    opened, given = _a_directory_that_answers(monkeypatch, tmp_path, answer)
    monkeypatch.chdir(tmp_path)
    for path, directory in ((str(tmp_path / "data" / JOURNAL_FILE), str(tmp_path / "data")), (JOURNAL_FILE, ".")):
        if expected is OSError:
            with pytest.raises(OSError) as raised:
                signing_journal._sync_directory(path)
            assert raised.value is answer
        else:
            assert signing_journal._sync_directory(path) is expected
        assert opened[-1] == directory and _is_closed(given[-1])
    assert len(opened) == len(given) == 2


def _in_a_directory_of_its_own(tmp_path):
    """A journal in a directory that holds nothing else."""
    data = tmp_path / "data"
    data.mkdir()
    return data, SigningJournal(str(data / JOURNAL_FILE), NETWORK.hex())


@pytest.mark.parametrize("answer, said", [(None, 0), (OSError(errno.EINVAL, "Invalid argument"), 1)])
def test_the_journal_and_what_syncs_its_directory_hold_together_down_to_the_system(tmp_path, monkeypatch, caplog,
                                                                                   answer, said):
    """The two together, on any system, with a stand-in for the system
    alone: the directory of the journal is the one opened, each time a
    name is new, and a system that has no such operation is said once."""
    opened, given = _a_directory_that_answers(monkeypatch, tmp_path, answer)
    caplog.set_level(logging.WARNING, logger="kern.signing_journal")
    data, journal = _in_a_directory_of_its_own(tmp_path)
    for level in (1, 2, 3):
        _record(journal, level)
        journal.record_block(level, A, {"level": level})
    journal.compact(3)
    assert journal.lowest_level() == 2 and len(journal.records) == 2
    assert opened == [str(data)] * 4 and all(_is_closed(descriptor) for descriptor in given)
    told = [record.getMessage() for record in caplog.records]
    assert len(told) == said and all(str(data) in line and "cannot be synced" in line for line in told)


def test_the_error_the_system_gives_for_the_directory_is_the_one_the_caller_of_the_journal_receives(tmp_path,
                                                                                                   monkeypatch):
    answer = OSError(errno.EIO, "Input/output error")
    opened, given = _a_directory_that_answers(monkeypatch, tmp_path, answer)
    data, journal = _in_a_directory_of_its_own(tmp_path)
    with pytest.raises(OSError) as raised:
        _record(journal, 1)
    assert raised.value is answer and journal.records == []
    with pytest.raises(OSError) as raised:
        journal.record_block(1, A, {"level": 1})
    assert raised.value is answer and journal.block_records == []
    assert opened == [str(data)] * 2 and all(_is_closed(descriptor) for descriptor in given)


# ---------------------------------------------------------------------------
# What the pages say
# ---------------------------------------------------------------------------

PAGES = Path(__file__).resolve().parent.parent / "docs"


def test_the_journal_has_no_way_in_that_nothing_takes():
    """Each method of the journal is called by the node or by the journal
    itself: what only a test would call is not a way a signature takes."""
    called = {node.attr for path in (PAGES.parent / "kern").glob("*.py")
              for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))) if isinstance(node, ast.Attribute)}
    methods = {name for name, value in vars(SigningJournal).items()
               if callable(value) or isinstance(value, (classmethod, property))} - {"__init__"}
    assert "restore" in methods and methods - called == set()


@pytest.mark.parametrize("page, sentence", [
    ("consensus-wire.md",
     "A journal that holds no record does not say what its validator signed: it is treated as a missing one"),
    ("consensus-wire.md",
     "The certificate of a level is checked against the validators of that level, those of the state after "
     "the block below it"),
    ("consensus-wire.md",
     "The name of a file is an entry of its directory, which syncing the file does not sync"),
    ("consensus-wire.md",
     "the node syncs the directory of the journal before the first signature that follows a start or the "
     "creation of one of its two files, and each time a file replaces another"),
    ("consensus-locking.md", "Since the review of 88eedb4, three more things hold."),
    ("consensus-locking.md",
     "A journal without a record is treated like a missing one"),
    ("consensus-locking.md",
     "the engine is given the validators of the chain before a level is restored"),
    ("setup-validator.md",
     "A journal that holds no record is treated as a missing one, whatever emptied it"),
])
def test_the_pages_say_what_a_validator_takes_back_from_its_journal(page, sentence):
    text = " ".join((PAGES / page).read_text(encoding="utf-8").split())
    assert sentence in text


def test_the_page_of_the_locking_rules_still_says_which_validators_verify_a_restored_certificate():
    """Section 10.6 said it for the one level that was restored then, the
    level in progress at start. It holds for every level a node enters."""
    text = " ".join((PAGES / "consensus-locking.md").read_text(encoding="utf-8").split())
    assert "so a certificate is never checked against the stake of another level" in text
