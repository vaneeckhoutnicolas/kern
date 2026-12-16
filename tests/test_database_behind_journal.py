# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A validator whose database went back signs no other block where it
had signed.

The signing journal is synced to disk before each signature. The
database is not: it runs in WAL mode with `synchronous=NORMAL`, where a
write that was committed can be lost in a power cut, and an older copy
of it can be put back by hand. A validator can so start on a database
that is several levels behind what its journal says it signed.

Three things were missing (review of 41f5d0a).

The node restored the lock of one level, the one in progress when it
started. At the levels above, the journal still refused a second message
for the same round, and nothing kept the validator from signing another
block at the next round. The lock, the round and the kept blocks of a
level now come back from the journal whenever the node enters that
level, at start and after each block: the validator finalises again the
blocks it had signed.

Compaction removed every record below the level in progress, and left
no trace of what it had removed: below it, a validator whose database
went back signed another block from the first round on. Compaction now
keeps the records of the highest level it removes from, so the lowest
level of a journal says how far it remembers. A validator whose
database is below that level does not sign up to the level before it,
and builds no block there, as one whose journal is missing.

And the journal was compacted while the blocks it forgot could still be
lost. The node now moves what it wrote into its database file and syncs
it first, and leaves the journal as it is when that cannot be done.
"""

from __future__ import annotations

import asyncio
import logging
import shutil
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import kern.node
from kern.consensus import propose_block
from kern.signing_journal import BLOCKS_FILE, JOURNAL_FILE, SigningJournal
from kern.storage import Storage
from kern.crypto import KernKeypair
from kern.transaction import make_transfer

from test_data_directory import _run, _until, _validator
from test_start_refusals import _initialised

A = "aa" * 32
BLOCK_TIME = 0.05
BEHIND = ("the database is at height {} and the signing journal starts at level 4: the database is behind "
          "its journal. Not signing until level 3 is finalized by others")
REFUSED = "own endorsement refused by the lock or the signing journal"


def _copy(conn, path):
    """A copy of the database behind `conn`, as it is now."""
    target = sqlite3.connect(str(path))
    try:
        conn.backup(target)
    finally:
        target.close()


def _lives(tmp_path, top):
    """A validator alone runs until it has finalised level `top`, then
    stops. A copy of its database is kept after each block. Returns its
    data directory, its key file, the directory of the copies, and the
    hash of each block it finalised."""
    directory, _, key = _initialised(tmp_path)
    copies = tmp_path / "copies"
    copies.mkdir()
    node = _validator(directory, key, block_time=BLOCK_TIME)
    applied = node._after_block_applied

    def then(block, *, broadcast):
        applied(block, broadcast=broadcast)
        _copy(node.storage.conn, copies / f"{block.header.level}.sqlite")

    node._after_block_applied = then

    async def during(node, started):
        await _until(lambda: node.chain.height >= top)

    _run(node, during)
    return directory, key, copies, {block.header.level: block.hash_hex() for block in node.chain.blocks}


def _goes_back(directory, key, copies, level):
    """The database is again the one of the block of `level`: what a power
    cut can do to it, and what putting back an older copy does.

    A transfer of the validator then waits in it. The time of a block is
    counted in whole seconds: without a transaction to take, a block built
    again within the second would be the block built before, and a test
    could not tell a validator that signs another block from one that
    does not."""
    for suffix in ("", "-wal", "-shm"):
        (directory / ("kern.sqlite" + suffix)).unlink(missing_ok=True)
    shutil.copyfile(copies / f"{level}.sqlite", directory / "kern.sqlite")
    pair = kern.node._key_pair(str(key))
    storage = Storage(str(directory))
    try:
        assert storage.add_to_mempool(make_transfer(pair, recipient=KernKeypair.generate().address, amount=1,
                                                    nonce=0))
    finally:
        storage.close()


def _files(directory):
    """The two files of the signing journal, as they are."""
    return [(directory / name).read_bytes() if (directory / name).exists() else None
            for name in (JOURNAL_FILE, BLOCKS_FILE)]


def _hashes(node, first, last):
    return {level: node.chain.blocks[level].hash_hex() for level in range(first, last + 1)}


def _warnings(caplog, text):
    return [record for record in caplog.records if text in record.getMessage()]


def _signed(journal, level):
    for round_ in (0, 1):
        for kind in ("propose", "preendorse", "endorse"):
            journal.append(kind, level, round_, A, locked_round=round_, locked_hash=A, valid_round=round_,
                           valid_hash=A)
    journal.record_block(level, A, {"level": level})


# ---------------------------------------------------------------------------
# The lock of each level comes back from the journal
# ---------------------------------------------------------------------------

def test_a_validator_whose_database_went_back_finalises_again_the_blocks_it_had_signed(tmp_path):
    directory, key, copies, before = _lives(tmp_path, 6)
    top = max(before)
    _goes_back(directory, key, copies, 2)
    node = _validator(directory, key, block_time=BLOCK_TIME)
    assert node.chain.height == 2
    after = {}

    async def during(node, started):
        await _until(lambda: node.chain.height >= top)
        after.update(_hashes(node, 3, top))

    _run(node, during)
    # Level 3 was in progress when the node started. The levels above it
    # are those where another block used to be signed, one round later.
    assert after == {level: before[level] for level in range(3, top + 1)}


def test_a_validator_whose_database_went_back_goes_on_once_it_is_where_it_was(tmp_path):
    directory, key, copies, before = _lives(tmp_path, 5)
    top = max(before)
    _goes_back(directory, key, copies, 2)
    node = _validator(directory, key, block_time=BLOCK_TIME)

    async def during(node, started):
        await _until(lambda: node.chain.height >= top + 2)

    _run(node, during)
    assert _hashes(node, 1, top) == {level: before[level] for level in range(1, top + 1)}
    assert node.bft.no_signing_through_level == -1


def test_the_lock_of_each_level_comes_back_with_its_blocks(tmp_path):
    directory, key, copies, before = _lives(tmp_path, 5)
    top = max(before)
    _goes_back(directory, key, copies, 2)
    node = _validator(directory, key, block_time=BLOCK_TIME)
    seen = {}
    kept = node._restore_kept_blocks

    def then(level, locked_hash):
        seen[level] = (node.bft.level_state(level).locked_hash, locked_hash)
        kept(level, locked_hash)

    node._restore_kept_blocks = then

    async def during(node, started):
        await _until(lambda: node.chain.height >= top)

    _run(node, during)
    # Level 3 came back when the node was built. Above it, the engine is
    # locked on the block it had signed before its kept blocks come back.
    assert {level: seen[level] for level in range(4, top + 1)} == {
        level: (before[level], before[level]) for level in range(4, top + 1)}


def test_a_level_the_journal_holds_nothing_of_is_left_as_it_is(tmp_path):
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key, block_time=BLOCK_TIME)
    try:
        state = node.bft.level_state(5)
        state.valid_round, state.valid_hash = 1, A
        node._round = 2
        node._restore_level(5)
        assert node.bft.level_state(5) is state
        assert (state.locked_round, state.locked_hash, state.valid_round, state.valid_hash) == (-1, None, 1, A)
        assert node._round == 2 and node._pending == {}
    finally:
        node.storage.close()


def test_control_a_block_kept_before_a_signature_that_was_never_recorded_comes_back_at_start(tmp_path):
    directory, _, key = _initialised(tmp_path)
    first = _validator(directory, key, block_time=BLOCK_TIME)
    try:
        pair = first.baker.keypair
        block = propose_block(parent=first.chain.head, mempool=[], proposer_keypair=pair,
                              proposer_pubkey_b58=pair.public_key_b58, state_before=first.chain.state, round_=0)
        assert first._keep_block(block)
    finally:
        first.storage.close()
    assert SigningJournal(str(directory / JOURNAL_FILE)).records == []
    node = _validator(directory, key, block_time=BLOCK_TIME)
    try:
        assert list(node._pending) == [(1, block.hash_hex())]
    finally:
        node.storage.close()


def test_control_a_validator_whose_database_did_not_go_back_goes_on_from_its_head(tmp_path):
    directory, key, _, before = _lives(tmp_path, 4)
    top = max(before)
    node = _validator(directory, key, block_time=BLOCK_TIME)
    assert node.chain.height == top

    async def during(node, started):
        await _until(lambda: node.chain.height >= top + 3)

    _run(node, during)
    assert _hashes(node, 1, top) == {level: before[level] for level in range(1, top + 1)}


# ---------------------------------------------------------------------------
# The lowest level of a journal says how far it remembers
# ---------------------------------------------------------------------------

def test_compaction_keeps_what_was_signed_at_the_highest_level_it_removes_from(tmp_path):
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE))
    for level in (1, 2, 3, 4):
        _signed(journal, level)
    journal.compact(4)
    for held in (journal, SigningJournal(str(tmp_path / JOURNAL_FILE))):
        assert [(record["level"], record["kind"], record["round"]) for record in held.records] == [
            (level, kind, round_) for level in (3, 4) for round_ in (0, 1)
            for kind in ("propose", "preendorse", "endorse")]
        assert [record["level"] for record in held.block_records] == [3, 4]
        assert held.lowest_level() == 3


def test_compaction_keeps_the_last_level_a_validator_signed_at_when_it_missed_those_above(tmp_path):
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE))
    for level in (1, 2, 6):
        _signed(journal, level)
    journal.compact(5)
    held = SigningJournal(str(tmp_path / JOURNAL_FILE))
    assert sorted({record["level"] for record in held.records}) == [2, 6]
    assert [record["level"] for record in held.block_records] == [2, 6]
    assert held.lowest_level() == 2


def test_a_journal_that_signed_once_is_never_empty_after_a_compaction(tmp_path):
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE))
    _signed(journal, 3)
    for bound in (65, 129, 129):
        journal.compact(bound)
        held = SigningJournal(str(tmp_path / JOURNAL_FILE))
        assert len(held.records) == 6 and held.lowest_level() == 3
        assert [record["level"] for record in held.block_records] == [3]


def test_control_compaction_removes_nothing_at_or_above_its_bound(tmp_path):
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE))
    for level in (5, 6):
        _signed(journal, level)
    before = _files(tmp_path)
    journal.compact(5)
    assert _files(tmp_path) == before
    assert sorted({record["level"] for record in SigningJournal(str(tmp_path / JOURNAL_FILE)).records}) == [5, 6]


def test_control_compaction_removes_the_kept_blocks_below_its_bound_where_nothing_was_signed(tmp_path):
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE))
    for level in (1, 2):
        journal.record_block(level, A, {"level": level})
    _signed(journal, 6)
    journal.compact(5)
    held = SigningJournal(str(tmp_path / JOURNAL_FILE))
    assert [record["level"] for record in held.block_records] == [6]
    assert sorted({record["level"] for record in held.records}) == [6]


def test_a_journal_without_a_record_has_no_lowest_level(tmp_path):
    assert SigningJournal(str(tmp_path / JOURNAL_FILE)).lowest_level() is None


def _compacted_at_four(tmp_path, monkeypatch):
    """A validator alone whose journal is compacted every four levels, and
    which ran past level 5 and stopped before level 8: its journal was
    compacted once, at level 4."""
    monkeypatch.setattr(kern.node, "JOURNAL_COMPACT_EVERY", 4)
    directory, key, copies, before = _lives(tmp_path, 5)
    assert 5 <= max(before) < 8
    return directory, key, copies, before


def test_the_journal_of_a_validator_starts_at_the_level_of_its_last_compaction(tmp_path, monkeypatch):
    directory, _, _, _ = _compacted_at_four(tmp_path, monkeypatch)
    journal = SigningJournal(str(directory / JOURNAL_FILE))
    assert journal.lowest_level() == 4
    assert min(record["level"] for record in journal.block_records) == 4


@pytest.mark.parametrize("height", [1, 2])
def test_a_validator_whose_database_is_below_its_journal_signs_nothing_there_and_says_so(tmp_path, monkeypatch,
                                                                                          caplog, height):
    # At height 2, level 3 is in progress: the level right below the one
    # the journal starts at, of which it holds nothing either.
    directory, key, copies, _ = _compacted_at_four(tmp_path, monkeypatch)
    _goes_back(directory, key, copies, height)
    files = _files(directory)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _validator(directory, key, block_time=BLOCK_TIME)
    assert node.bft.no_signing_through_level == 3
    assert [record.getMessage() for record in _warnings(caplog, "behind")] == [BEHIND.format(height)]

    async def during(node, started):
        await asyncio.sleep(0.6)

    _run(node, during)
    assert node.chain.height == height
    # It signed nothing, and built no block to sign: the two files of its
    # journal are as they were, and no proposal was refused.
    assert _files(directory) == files
    assert not _warnings(caplog, REFUSED)
    assert len(_warnings(caplog, "behind")) == 1


def test_a_validator_whose_database_is_at_the_lowest_level_of_its_journal_finalises_it_again(tmp_path, monkeypatch,
                                                                                              caplog):
    directory, key, copies, before = _compacted_at_four(tmp_path, monkeypatch)
    top = max(before)
    _goes_back(directory, key, copies, 3)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _validator(directory, key, block_time=BLOCK_TIME)
    # Level 4 is in progress, and the journal holds what was signed there.
    assert node.bft.no_signing_through_level == -1
    assert not _warnings(caplog, "behind")

    async def during(node, started):
        await _until(lambda: node.chain.height >= top)

    _run(node, during)
    assert _hashes(node, 4, top) == {level: before[level] for level in range(4, top + 1)}


def test_a_validator_without_its_journal_builds_no_block_while_it_does_not_sign(tmp_path, caplog):
    directory, key, _, before = _lives(tmp_path, 3)
    top = max(before)
    for name in (JOURNAL_FILE, BLOCKS_FILE):
        (directory / name).unlink()
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _validator(directory, key, block_time=BLOCK_TIME)
    assert node.bft.signing_withheld is True                # since the review of 690f7b5, until its operator speaks

    async def during(node, started):
        await asyncio.sleep(0.6)

    _run(node, during)
    assert node.chain.height == top
    assert _files(directory) == [None, None]
    assert not _warnings(caplog, REFUSED)


# ---------------------------------------------------------------------------
# The database is on disk before the journal forgets
# ---------------------------------------------------------------------------

def _waiting(storage):
    pair = KernKeypair.generate()
    assert storage.add_to_mempool(make_transfer(pair, recipient=KernKeypair.generate().address, amount=1, nonce=0))


def _in_the_file_alone(directory, tmp_path, name):
    """The number of transactions the database file holds by itself,
    without the file SQLite writes ahead in."""
    alone = tmp_path / name
    shutil.copyfile(directory / "kern.sqlite", alone)
    conn = sqlite3.connect(str(alone))
    try:
        return conn.execute("SELECT COUNT(*) FROM mempool").fetchone()[0]
    finally:
        conn.close()


def test_a_database_made_durable_holds_in_its_own_file_what_was_written(tmp_path):
    directory, _, _ = _initialised(tmp_path)
    storage = Storage(str(directory))
    try:
        _waiting(storage)
        assert _in_the_file_alone(directory, tmp_path, "before.sqlite") == 0     # control: it was written ahead
        assert storage.make_durable() is True
        assert _in_the_file_alone(directory, tmp_path, "after.sqlite") == 1
    finally:
        storage.close()


def test_a_database_a_reader_holds_is_not_made_durable_and_nobody_waits(tmp_path):
    directory, _, _ = _initialised(tmp_path)
    storage = Storage(str(directory))
    reader = sqlite3.connect(str(directory / "kern.sqlite"), isolation_level=None)
    try:
        assert storage.make_durable() is True
        reader.execute("BEGIN")
        reader.execute("SELECT COUNT(*) FROM mempool").fetchone()
        _waiting(storage)
        assert storage.make_durable() is False
        reader.execute("COMMIT")
        assert storage.make_durable() is True
        assert _in_the_file_alone(directory, tmp_path, "after.sqlite") == 1
    finally:
        reader.close()
        storage.close()


class _Answers:
    """A database connection that answers one row to whatever it is asked,
    and keeps what it was asked."""

    def __init__(self, row):
        self.row, self.asked = row, []

    def execute(self, sql):
        self.asked.append(sql)
        return self

    def fetchone(self):
        return self.row


@pytest.mark.parametrize("row, durable", [
    ((0, 5, 5), True), ((0, 0, 0), True), ((0, 5, 4), False), ((1, 5, 5), False), ((1, 5, 0), False)])
def test_a_database_is_durable_when_sqlite_was_not_busy_and_moved_all_it_had_written(tmp_path, row, durable):
    directory, _, _ = _initialised(tmp_path)
    storage = Storage(str(directory))
    conn, storage.conn = storage.conn, _Answers(row)
    try:
        assert storage.make_durable() is durable
        assert storage.conn.asked == ["PRAGMA wal_checkpoint(PASSIVE)"]
    finally:
        storage.conn = conn
        storage.close()


def _at_a_compaction(tmp_path, monkeypatch, durable):
    """A validator alone whose journal would be compacted at level 4, and
    whose database answers `durable()` when it is asked to be on disk.
    Returns the node once it has finalised level 5, and what happened, in
    order."""
    monkeypatch.setattr(kern.node, "JOURNAL_COMPACT_EVERY", 4)
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key, block_time=BLOCK_TIME)
    happened = []
    make_durable, compact = node.storage.make_durable, node.journal.compact

    def asked():
        happened.append("durable")
        return durable(make_durable)

    def compacted(below_level):
        happened.append(("compact", below_level))
        compact(below_level)

    monkeypatch.setattr(node.storage, "make_durable", asked)
    monkeypatch.setattr(node.journal, "compact", compacted)

    async def during(node, started):
        await _until(lambda: node.chain.height >= 5)

    _run(node, during)
    assert node.chain.height < 8
    return directory, node, happened


def test_the_journal_is_compacted_once_the_database_is_on_disk(tmp_path, monkeypatch):
    directory, node, happened = _at_a_compaction(tmp_path, monkeypatch, lambda make_durable: make_durable())
    assert happened == ["durable", ("compact", 5)]
    assert SigningJournal(str(directory / JOURNAL_FILE)).lowest_level() == 4


def test_the_journal_is_not_compacted_while_the_database_is_not_on_disk(tmp_path, monkeypatch, caplog):
    caplog.set_level(logging.WARNING, logger="kern.node")
    directory, node, happened = _at_a_compaction(tmp_path, monkeypatch, lambda make_durable: False)
    assert happened == ["durable"]
    assert SigningJournal(str(directory / JOURNAL_FILE)).lowest_level() == 1
    assert [record.getMessage() for record in _warnings(caplog, "not compacted")] == [
        "signing journal: not compacted at level 4, the database is not wholly on disk (a reader may hold it); "
        "the journal keeps its records, next attempt in 4 levels"]
    assert node.failure is None and node.chain.height >= 5


def test_the_journal_is_not_compacted_when_sqlite_refuses_and_the_node_goes_on(tmp_path, monkeypatch, caplog):
    def refuses(make_durable):
        raise sqlite3.OperationalError("disk I/O error")

    caplog.set_level(logging.WARNING, logger="kern.node")
    directory, node, happened = _at_a_compaction(tmp_path, monkeypatch, refuses)
    assert happened == ["durable"]
    assert SigningJournal(str(directory / JOURNAL_FILE)).lowest_level() == 1
    assert [(record.levelname, record.getMessage()) for record in _warnings(caplog, "not compacted")] == [
        ("ERROR", "signing journal: not compacted at level 4, SQLite could not move the database to disk "
                  "(disk I/O error); the journal keeps its records, next attempt in 4 levels")]
    assert node.failure is None and node.chain.height >= 5


def test_control_no_level_but_one_in_sixty_four_asks_for_the_database_on_disk(tmp_path, monkeypatch):
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key, block_time=BLOCK_TIME)
    asked = []
    monkeypatch.setattr(node.storage, "make_durable", lambda: asked.append(node.chain.height) or True,
                        raising=False)

    async def during(node, started):
        await _until(lambda: node.chain.height >= 5)

    _run(node, during)
    assert kern.node.JOURNAL_COMPACT_EVERY == 64 and asked == []


# ---------------------------------------------------------------------------
# The pages
# ---------------------------------------------------------------------------

PAGES = Path(__file__).resolve().parent.parent / "docs"


@pytest.mark.parametrize("page, sentence", [
    ("consensus-wire.md",
     "When a validator enters a level, at start and after each block, it restores from the journal the lock, "
     "the round and the kept blocks of that level"),
    ("consensus-wire.md",
     "Every 64 levels the node moves what it wrote into its database file, syncs it, and then compacts the "
     "journal"),
    ("consensus-wire.md", "a journal that has signed once is never empty"),
    ("consensus-wire.md",
     "A validator whose database is below the lowest level of its journal does not sign up to the level before "
     "it"),
    ("consensus-locking.md", "whenever the node enters it, at start and after each block"),
    ("consensus-locking.md", "compaction keeps the records of the highest level it removes from"),
    ("setup-validator.md",
     "below the lowest level of its journal it does not sign, and builds no block, until the other validators "
     "have finalized those levels"),
    ("setup-validator.md", "A validator alone then waits: give it back the database it had."),
])
def test_the_pages_say_what_a_validator_does_when_its_database_is_behind_its_journal(page, sentence):
    text = " ".join((PAGES / page).read_text(encoding="utf-8").split())
    assert sentence in text
