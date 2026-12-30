# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A data directory holds one running node, and a node runs on a data
directory it can write.

Two nodes on one data directory would write one database and, with the key
of a validator, sign from one signing journal, each without the record of
what the other has just signed: `start` and `init` hold the directory for
as long as they run, and a second one is refused at once.

`start` writes once in the database before the node runs on it, so that a
database file the node may read and may not write is refused there; and a
node that can no longer store a block it finalised stops, and says why on
one line.

The lines of the signing journal are measured before they are decoded, as
the rows of the database are, and so are the four readings of the
storage.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
import kern.node
import kern.storage
from kern.consensus import BakerConfig
from kern.node import Node, load_chain
from kern.signing_journal import BLOCKS_FILE, JOURNAL_FILE, JournalError, SigningJournal
from kern.storage import Refusal, Storage

from test_start_refusals import DEEP, SQLITE, SQLITE_END, _init, _initialised, _one_line, _start

ROOT = Path(__file__).resolve().parent.parent
LOCK = "kern.lock"
HELD = "another process holds the data directory "
HELD_END = (": a node already runs on it, or `init` is at work in it. The node does not start, and leaves the "
            "directory as it is. Stop the other process first, or give this node a data directory of its own, and "
            "never the key of a validator that already runs.")
STOPS = "SQLite refuses what the node writes for the block of level "
STOPS_END = ("): the node can no longer store its chain, and stops. It repairs nothing: the data directory holds the "
             "chain as far as it was stored, and the node starts again from there. Free the disk, or give the node "
             "the right to write its database, then start it again.")
READ_ONLY = "attempt to write a readonly database"
NETWORK = identities_v1.NETWORK.hex()


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _stored(directory):
    """The level of the last stored block and the level the stored
    snapshot is noted for."""
    conn = sqlite3.connect(str(directory / "kern.sqlite"), isolation_level=None)
    try:
        head = conn.execute("SELECT MAX(level) FROM blocks").fetchone()[0]
        snapshot = json.loads(conn.execute("SELECT json FROM state WHERE key = 'head_level'").fetchone()[0])
    finally:
        conn.close()
    return head, snapshot


def _rows(directory):
    """Every row of the three tables, as it is stored."""
    conn = sqlite3.connect(str(directory / "kern.sqlite"), isolation_level=None)
    try:
        return [conn.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall()
                for table in ("blocks", "state", "mempool")]
    finally:
        conn.close()


# ---------------------------------------------------------------------------
# 1. A data directory holds one running node
# ---------------------------------------------------------------------------

def test_a_storage_that_holds_its_directory_refuses_a_second_one_at_once(tmp_path):
    """Two connections of one process stand for two processes: SQLite
    holds the lock for each connection."""
    first = Storage(str(tmp_path), hold=True)
    try:
        before = time.monotonic()
        with pytest.raises(RuntimeError) as refusal:
            Storage(str(tmp_path), hold=True)
        waited = time.monotonic() - before
        beside = sorted(path.name for path in tmp_path.iterdir() if path.name.startswith(LOCK))
        assert beside == [LOCK] and (tmp_path / LOCK).read_bytes() == b""   # nothing is written to hold it
        reader = sqlite3.connect(str(tmp_path / LOCK), timeout=0)
        try:
            with pytest.raises(sqlite3.OperationalError):                   # the lock is exclusive: not even a reading
                reader.execute("SELECT count(*) FROM sqlite_master").fetchone()
        finally:
            reader.close()
    finally:
        first.close()
    assert type(refusal.value) is Refusal
    assert str(refusal.value) == HELD + str(tmp_path) + HELD_END
    assert waited < 2.0                                  # not the five seconds SQLite gives a busy database


def test_a_lock_file_the_node_may_not_write_holds_nothing_and_is_refused(tmp_path, monkeypatch):
    """SQLite opens a file it may not write for reading, and an exclusive
    transaction on it is then a reading one, which two connections hold
    together: the file of another account let two nodes in. The node
    writes in the transaction it holds the directory by, and is refused
    there."""
    import pathlib

    (tmp_path / LOCK).write_bytes(b"")
    connect = sqlite3.connect

    def unwritable(path, *arguments, **named):
        if str(path).endswith(LOCK):
            return connect(kern.storage._read_only_uri(pathlib.Path(path).resolve()), *arguments, uri=True, **named)
        return connect(path, *arguments, **named)

    monkeypatch.setattr(kern.storage.sqlite3, "connect", unwritable)
    for _ in range(2):
        with pytest.raises(RuntimeError) as refusal:
            Storage(str(tmp_path), hold=True)
        assert type(refusal.value) is Refusal
        assert str(refusal.value).startswith(f"the data directory {tmp_path} cannot be held ({READ_ONLY}): ")


def test_a_held_directory_is_free_once_the_storage_that_held_it_is_closed(tmp_path):
    Storage(str(tmp_path), hold=True).close()
    again = Storage(str(tmp_path), hold=True)
    again.close()
    assert (tmp_path / LOCK).read_bytes() == b""         # the file stays, and holds nothing


def test_a_storage_that_does_not_hold_opens_beside_one_that_does(tmp_path):
    """What reads a data directory beside its node, a test or a tool,
    opens it as before."""
    node, _, _ = _initialised(tmp_path)
    holder = Storage(str(node), hold=True)
    try:
        beside = Storage(str(node))
        try:
            assert beside.head_level() == holder.head_level() == 0
        finally:
            beside.close()
    finally:
        holder.close()


def test_control_a_storage_holds_nothing_unless_it_is_asked_to(tmp_path):
    first, second = Storage(str(tmp_path)), Storage(str(tmp_path))
    first.close()
    second.close()
    assert not (tmp_path / LOCK).exists()


def _no_node(monkeypatch):
    """A `start` that goes on to build a node fails there: it would run."""
    def node_of(**arguments):
        raise AssertionError("the node is built")

    monkeypatch.setattr(kern.node, "Node", node_of)


@pytest.mark.parametrize("command", ["start", "init"])
def test_start_and_init_on_a_held_directory_say_so_on_one_line_and_touch_nothing(tmp_path, capsys, monkeypatch,
                                                                                  command):
    """A journal that cannot be read is what a validator moves aside when
    it starts: the one of a directory another node holds stays where it is."""
    node, genesis, key = _initialised(tmp_path)
    (node / JOURNAL_FILE).write_bytes(b"{not a record\n")
    before = sorted(path.name for path in node.iterdir())
    holder = Storage(str(node), hold=True)
    _no_node(monkeypatch)
    capsys.readouterr()
    try:
        assert (_start(node, key) if command == "start" else _init(genesis, node)) == 1
    finally:
        holder.close()
    said = capsys.readouterr()
    _one_line(said, HELD)
    assert said.err == f"error: {HELD}{node}{HELD_END}\n"
    assert (node / JOURNAL_FILE).read_bytes() == b"{not a record\n"
    assert sorted(path.name for path in node.iterdir() if "sqlite-" not in path.name) == before


def test_start_and_init_free_the_directory_when_they_end(tmp_path, capsys):
    node, genesis, key = _initialised(tmp_path)
    assert (node / LOCK).read_bytes() == b""             # `init` held it, and left the file
    assert _init(genesis, node) == 1                     # already initialised: it says so as before
    assert capsys.readouterr().err == "error: data-dir already initialized at level 0\n"
    Storage(str(node), hold=True).close()                # and the directory is free


def test_a_directory_of_another_format_is_refused_before_it_is_held(tmp_path, capsys, monkeypatch):
    """The node writes nothing in the directory of another version, not
    even the file it holds a directory by."""
    node, _, key = _initialised(tmp_path)
    _no_node(monkeypatch)
    (node / LOCK).unlink()
    conn = sqlite3.connect(str(node / "kern.sqlite"), isolation_level=None)
    conn.execute("PRAGMA user_version = 0")
    conn.close()
    capsys.readouterr()
    assert _start(node, key) == 1
    assert capsys.readouterr().err == f"error: {kern.storage.other_format(0)}\n"
    assert not (node / LOCK).exists()


def test_a_lock_file_that_sqlite_refuses_is_a_refusal_on_one_line(tmp_path, capsys, monkeypatch):
    node, _, key = _initialised(tmp_path)
    _no_node(monkeypatch)
    (node / LOCK).unlink()
    (node / LOCK).mkdir()
    capsys.readouterr()
    assert _start(node, key) == 1
    said = capsys.readouterr()
    _one_line(said, f"the data directory {node} cannot be held (")
    assert said.err.endswith("): a node holds its data directory through the file `kern.lock` in it, and SQLite "
                             "refuses that file. The node does not start: give the node the right to write in the "
                             "directory, or remove that file while no node runs on the directory.\n")


def test_a_storage_that_does_not_open_frees_the_directory_it_held(tmp_path, monkeypatch):
    def broken(storage):
        raise sqlite3.DatabaseError("database disk image is malformed")

    monkeypatch.setattr(Storage, "_migrate_mempool", broken)
    for _ in range(2):                                   # the second one meets the database, not the hold of the first
        with pytest.raises(RuntimeError) as refusal:
            Storage(str(tmp_path), hold=True)
        assert str(refusal.value) == SQLITE + "database disk image is malformed): " + SQLITE_END.rstrip("\n")
    monkeypatch.undo()
    Storage(str(tmp_path), hold=True).close()


def _node_process(directory, key, rpc, log, *, launcher=None):
    """A real node process, whose error output goes to `log`. It writes
    that output in UTF-8 whatever the machine: left to itself, Python
    writes an output that goes to a file in the encoding of the machine,
    the code page of Windows for instance, and a line of the log of a
    node holds more than ASCII."""
    words = [sys.executable, "-m", "kern.node"] if launcher is None else [sys.executable, "-c", launcher]
    return subprocess.Popen(
        [*words, "start", "--data-dir", str(directory), "--baker-key", str(key), "--rpc-port", str(rpc),
         "--p2p-port", str(_free_port()), "--p2p-bind", "127.0.0.1", "--block-time", "0.2"],
        stdout=subprocess.DEVNULL, stderr=log,
        env=dict(os.environ, PYTHONPATH=str(ROOT), PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8"))


def _level(rpc):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{rpc}/chain/head", timeout=2) as answer:
            return json.loads(answer.read())["level"]
    except Exception:
        return -1


def _wait(reached, what, seconds=60.0):
    deadline = time.monotonic() + seconds
    while not reached():
        assert time.monotonic() < deadline, f"timed out waiting for {what}"
        time.sleep(0.2)


def _ended(process, seconds=30.0):
    process.terminate()
    try:
        return process.wait(timeout=seconds)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        raise


def test_a_second_node_process_on_the_directory_of_a_running_one_ends_with_one_line_and_the_code_1(tmp_path):
    """With the key of the validator and other ports, as a command copied
    with one word left unchanged: the second process is refused, and the
    first one signs for one block at each level and round."""
    node, _, key = _initialised(tmp_path)
    rpc = _free_port()
    with open(tmp_path / "first.log", "w", encoding="utf-8") as log:
        first = _node_process(node, key, rpc, log)
        try:
            _wait(lambda: _level(rpc) >= 2, "the first node to finalise")
            with open(tmp_path / "second.log", "w", encoding="utf-8") as second_log:
                second = _node_process(node, key, _free_port(), second_log)
                try:
                    code = second.wait(timeout=30)
                finally:
                    if second.poll() is None:
                        second.kill()
                        second.wait()
            reached = _level(rpc)
            _wait(lambda: _level(rpc) >= reached + 2, "the first node to go on")
            assert first.poll() is None
        finally:
            _ended(first)
    said = (tmp_path / "second.log").read_text(encoding="utf-8")
    assert code == 1
    assert said == f"error: {HELD}{node}{HELD_END}\n"
    signed = {}
    for line in (node / JOURNAL_FILE).read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if record["kind"] == "signs_from":          # the word `init` was given: not a signature
            continue
        signed.setdefault((record["kind"], record["level"], record["round"]), set()).add(record["block_hash"])
    assert signed and all(len(blocks) == 1 for blocks in signed.values())

    # The process that held the directory has ended: the directory is free.
    rpc = _free_port()
    with open(tmp_path / "third.log", "w", encoding="utf-8") as log:
        third = _node_process(node, key, rpc, log)
        try:
            _wait(lambda: _level(rpc) >= reached + 4, "a node started afterwards to finalise")
        finally:
            _ended(third)


# ---------------------------------------------------------------------------
# 2. A node runs on a database it can write
# ---------------------------------------------------------------------------

class _ReadOnly(Storage):
    """A storage whose database SQLite does not let it write, as the one
    of a file the node may read and may not write: it opens, it reads, and
    every write is refused in the words of SQLite."""

    def __init__(self, *arguments, **named):
        super().__init__(*arguments, **named)
        self.conn.execute("PRAGMA query_only = ON")


def test_start_refuses_on_one_line_a_database_it_cannot_write(tmp_path, capsys, monkeypatch):
    """No node is built on such a database: it would propose and sign, and
    store nothing."""
    node, _, key = _initialised(tmp_path)
    before = sorted(path.name for path in node.iterdir())
    built = []

    def node_of(**arguments):
        built.append(arguments)
        raise AssertionError("the node is built")

    monkeypatch.setattr(kern.node, "Storage", _ReadOnly)
    monkeypatch.setattr(kern.node, "Node", node_of)
    capsys.readouterr()
    assert _start(node, key) == 1
    said = capsys.readouterr()
    assert said.err == f"error: {SQLITE}{READ_ONLY}): {SQLITE_END}" and said.out == ""
    assert built == []                                   # no node is built: no journal is opened, nothing is signed
    assert sorted(path.name for path in node.iterdir() if "sqlite-" not in path.name) == before
    Storage(str(node), hold=True).close()                # and the directory is free


def test_the_write_of_start_is_a_write_and_changes_no_row(tmp_path):
    node, _, _ = _initialised(tmp_path)
    before = _rows(node)
    storage = Storage(str(node))
    try:
        changes = storage.conn.total_changes
        storage.try_a_write()
        assert storage.conn.total_changes == changes + 1
    finally:
        storage.close()
    assert _rows(node) == before


def test_control_start_on_a_database_it_can_write_goes_on_to_build_the_node(tmp_path, monkeypatch):
    node, _, key = _initialised(tmp_path)
    built = []

    class Built(Exception):
        pass

    def node_of(**arguments):
        built.append(arguments)
        raise Built()

    monkeypatch.setattr(kern.node, "Node", node_of)
    with pytest.raises(Built):
        _start(node, key)
    built[0]["storage"].close()
    assert built[0]["chain"].height == 0


_STARTED = time.monotonic()


def _fast_clock():
    """A clock that reads twenty seconds for each second that passes, from
    the moment of the genesis and the moment this file was read: a block a
    second, the least a chain whose `min_block_seconds` is 1 takes (section
    9.7), is twenty in a second. The nodes of one run of the tests share
    it, so that a node started again on a data directory finds its clock
    where the one before left it."""
    return lambda: chain_v1.MOMENT + 1 + int((time.monotonic() - _STARTED) * 20)


def _validator(directory, key, block_time=0.2):
    """A node that runs the validator of `_initialised` alone, on its
    data directory, with a clock of its own."""
    storage = Storage(str(directory))
    chain = load_chain(storage)
    keyring = kern.node._keyring([str(key)], chain.network_id)
    return Node(str(directory), chain, storage, BakerConfig(keyring, block_time=block_time),
                rpc_port=_free_port(), p2p_port=_free_port(), peers=[], block_time=block_time, p2p_host="127.0.0.1",
                clock=_fast_clock())


async def _until(reached, seconds=30.0):
    deadline = time.monotonic() + seconds
    while not reached():
        assert time.monotonic() < deadline, "the node did not get there"
        await asyncio.sleep(0.02)


def _run(node, during):
    """Start `node` in this process and await `during(node, started)`,
    where `started` is the task of its `start`. A node that still runs
    afterwards is stopped."""
    async def go():
        started = asyncio.create_task(node.start())
        try:
            await during(node, started)
        finally:
            if not started.done():
                node.storage.conn.execute("PRAGMA query_only = OFF")
                await node.stop()
                await started

    asyncio.run(go())


def test_a_node_that_can_no_longer_write_its_database_stops_and_says_why(tmp_path, caplog):
    """SQLite refuses every write from a moment on, in its own words: the
    node stops, and says why."""
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)

    async def during(node, started):
        await _until(lambda: node.chain.height >= 2)
        node.storage.conn.execute("PRAGMA query_only = ON")
        await asyncio.wait_for(asyncio.shield(started), timeout=15)      # `start` returns by itself

    with caplog.at_level(logging.INFO):
        _run(node, during)
    level = node.chain.height
    assert node.failure == f"{STOPS}{level} ({READ_ONLY}{STOPS_END}"
    assert _stored(directory) == (level - 1, 0)          # the block it could not store, and no last snapshot
    assert f"finalized block {level - 1} " in caplog.text and f"finalized block {level} " not in caplog.text
    assert caplog.text.count(node.failure) == 1 and "consensus loop error" not in caplog.text
    with pytest.raises(sqlite3.ProgrammingError):        # the node closed what it had opened
        node.storage.conn.execute("SELECT 1")
    again = Storage(str(directory))
    try:
        assert load_chain(again).height == level - 1     # a restart takes the chain from what is stored
    finally:
        again.close()


WRITES = [("save_block", 1), ("maybe_save_state", 0), ("remove_from_mempool", 0), ("remove_consumed", 0)]


@pytest.mark.parametrize("write, behind", WRITES, ids=[write for write, _ in WRITES])
def test_whichever_write_fails_after_a_block_the_node_stops_and_writes_no_last_snapshot(tmp_path, monkeypatch, write,
                                                                                         behind):
    """The database can be written again when the node stops: a last
    snapshot would be the state of a level the database may not hold."""
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)
    real = getattr(Storage, write)

    def broken(storage, *arguments):
        if node.chain.height >= 3:
            raise sqlite3.OperationalError("database or disk is full")
        return real(storage, *arguments)

    monkeypatch.setattr(Storage, write, broken)

    async def during(node, started):
        await asyncio.wait_for(asyncio.shield(started), timeout=15)

    _run(node, during)
    assert node.chain.height == 3
    assert node.failure == f"{STOPS}3 (database or disk is full{STOPS_END}"
    assert _stored(directory) == (3 - behind, 0)
    monkeypatch.undo()
    again = Storage(str(directory))
    try:
        assert load_chain(again).height == 3 - behind
    finally:
        again.close()


def test_a_node_that_stops_for_a_failure_takes_no_block_and_finalises_nothing_more(tmp_path, caplog):
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)
    try:
        node._stop_for("the node is stopping")
        node._pending[(1, "ab" * 32)] = object()
        node.bft.find_endorse_qc = lambda level, block_hash: pytest.fail("the node looks for a block to finalise")
        with caplog.at_level(logging.WARNING):
            asyncio.run(node._on_block_msg({"not": "a block"}))
            asyncio.run(node._try_finalize())
        assert "rejected gossiped block" not in caplog.text and node.chain.height == 0
    finally:
        node.storage.close()


def test_control_a_node_that_runs_refuses_what_is_not_a_block_as_before(tmp_path, caplog):
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)
    try:
        with caplog.at_level(logging.WARNING):
            asyncio.run(node._on_block_msg({"not": "a block"}))
        assert "rejected gossiped block" in caplog.text
    finally:
        node.storage.close()


def test_control_a_node_that_is_stopped_writes_its_last_snapshot_as_before(tmp_path):
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)

    async def during(node, started):
        await _until(lambda: node.chain.height >= 2)

    _run(node, during)
    assert getattr(node, "failure", None) is None
    assert _stored(directory) == (node.chain.height, node.chain.height)


def test_a_journal_that_cannot_be_compacted_does_not_leave_a_block_half_taken(tmp_path, monkeypatch, caplog):
    """A journal that cannot be compacted keeps its records, and the node
    goes on to the next level: the block is stored, and nothing of its
    level is left behind."""
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)
    real = SigningJournal.compact

    def compact(journal, below_level):
        if below_level == 3:
            raise OSError(28, "No space left on device")
        return real(journal, below_level)

    monkeypatch.setattr(kern.node, "JOURNAL_COMPACT_EVERY", 1)
    monkeypatch.setattr(SigningJournal, "compact", compact)

    async def during(node, started):
        await _until(lambda: node.chain.height >= 4)

    with caplog.at_level(logging.INFO):
        _run(node, during)
    assert node.failure is None
    assert "finalized block 2 " in caplog.text
    assert "consensus loop error" not in caplog.text and "Traceback" not in caplog.text
    assert ("signing journal: compaction failed at level 2 ([Errno 28] No space left on device); the journal keeps "
            "its records, next attempt in 1 level") in caplog.text


_LAUNCHER = """
import sys
from kern import node, storage

store = storage.Storage.save_block


def save(self, level, block_hash, value):
    if level == 3:
        self.conn.execute("PRAGMA query_only = ON")
    return store(self, level, block_hash, value)


storage.Storage.save_block = save
sys.exit(node.main(sys.argv[1:]))
"""


def test_a_node_process_that_can_no_longer_store_ends_with_one_line_and_the_code_1(tmp_path, monkeypatch):
    node, _, key = _initialised(tmp_path)
    # As on a machine that writes its output in a code page of its own:
    # the log of the node, which holds more than ASCII, is read all the same.
    monkeypatch.setenv("PYTHONIOENCODING", "cp1252")
    with open(tmp_path / "node.log", "w", encoding="utf-8") as log:
        process = _node_process(node, key, _free_port(), log, launcher=_LAUNCHER)
        try:
            code = process.wait(timeout=60)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait()
    said = (tmp_path / "node.log").read_text(encoding="utf-8")
    assert code == 1, said
    assert said.splitlines()[-1] == f"error: {STOPS}3 ({READ_ONLY}{STOPS_END}", said
    assert "Traceback" not in said and "consensus loop error" not in said, said
    assert _stored(node) == (2, 0)
    Storage(str(node), hold=True).close()                # the process ended: the directory is free


# ---------------------------------------------------------------------------
# 3. What a node reads of its data directory is measured before it is decoded
# ---------------------------------------------------------------------------

def _record(depth):
    """A line of the journal that nests `depth` deep: a record as the node
    writes one, around a certificate that nests."""
    certificate = {}
    for _ in range(depth - 2):
        certificate = {"inner": certificate}
    return json.dumps({
        "v": 3, "network_id": NETWORK, "kind": "endorse", "level": 4, "round": 0, "block_hash": "ab" * 48,
        "signed_valid_round": -1, "locked_round": 0, "locked_hash": "ab" * 48, "valid_round": 0,
        "valid_hash": "ab" * 48, "valid_qc": certificate}).encode("utf-8") + b"\n"


def test_a_journal_line_nested_without_end_makes_an_unreadable_journal(tmp_path):
    """Decoding it could take the process down: it is measured first."""
    (tmp_path / JOURNAL_FILE).write_bytes(_record(3) + DEEP.encode("utf-8") + b"\n")
    with pytest.raises(JournalError) as error:
        SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK)
    assert str(error.value).endswith("line 2: arrays and objects nested more than 64 deep")


def test_a_journal_line_nests_as_deep_as_a_frame_and_no_deeper(tmp_path):
    (tmp_path / JOURNAL_FILE).write_bytes(_record(64))
    assert len(SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK).records) == 1
    (tmp_path / JOURNAL_FILE).write_bytes(_record(65))
    with pytest.raises(JournalError) as error:
        SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK)
    assert str(error.value).endswith("line 1: arrays and objects nested more than 64 deep")


def test_a_kept_block_nested_without_end_is_skipped_and_the_others_are_kept(tmp_path, caplog):
    kept = [json.dumps({"level": level, "block_hash": f"{level:096x}", "block": {"header": {}}}) for level in (3, 4)]
    (tmp_path / BLOCKS_FILE).write_bytes(
        kept[0].encode("utf-8") + b"\n" + DEEP.encode("utf-8") + b"\n" + kept[1].encode("utf-8") + b"\n")
    with caplog.at_level(logging.WARNING):
        journal = SigningJournal(str(tmp_path / JOURNAL_FILE), NETWORK)
    assert [record["level"] for record in journal.block_records] == [3, 4]
    assert caplog.text.count("signing journal: skipping a damaged kept block") == 1


def test_a_validator_moves_aside_a_journal_nested_without_end_and_starts(tmp_path):
    directory, _, key = _initialised(tmp_path)
    (directory / JOURNAL_FILE).write_bytes(DEEP.encode("utf-8") + b"\n")
    node = _validator(directory, key)
    try:
        aside = [path for path in directory.iterdir() if path.name.startswith(JOURNAL_FILE + ".unreadable-")]
        assert len(aside) == 1 and aside[0].read_bytes() == DEEP.encode("utf-8") + b"\n"
        assert node.bft.signing_withheld is True         # it signs nothing until its operator has spoken
        assert node.journal.records == []
    finally:
        node.storage.close()


def _deep_row(directory, table):
    conn = sqlite3.connect(str(directory / "kern.sqlite"), isolation_level=None)
    try:
        if table == "blocks":
            assert conn.execute("UPDATE blocks SET json = ? WHERE level = 0", (DEEP,)).rowcount == 1
        else:
            conn.execute("INSERT INTO mempool(hash, json, received_at, sender, nonce, fee, size) "
                         "VALUES ('aa', ?, 1, 'kn1', 0, 1, 200002)", (DEEP,))
    finally:
        conn.close()


READINGS = [
    ("blocks", lambda storage, block_hash: storage.get_block_by_level(0)),
    ("blocks", lambda storage, block_hash: storage.get_block_by_hash(block_hash)),
    ("blocks", lambda storage, block_hash: list(storage.iter_blocks())),
]


@pytest.mark.parametrize("table, reading", READINGS, ids=["get_block_by_level", "get_block_by_hash", "iter_blocks"])
def test_the_storage_measures_a_row_nested_without_end_before_it_decodes_it(tmp_path, table, reading):
    """The readings of the storage that decode a row: what a peer asks of
    the stored blocks, and what the interface of the node shows."""
    directory, _, _ = _initialised(tmp_path)
    storage = Storage(str(directory))
    try:
        block_hash = storage.stored_hash(0)
        _deep_row(directory, table)
        with pytest.raises(ValueError) as error:
            reading(storage, block_hash)
        assert str(error.value) == "arrays and objects nested more than 64 deep"
    finally:
        storage.close()


def test_a_row_of_the_mempool_nested_without_end_is_no_transaction_and_raises_nothing(tmp_path):
    """The rows of the mempool are read by their four facts, and the text of
    a transaction only when a proposer takes it, as a text received from
    outside (kern.ledger.Waiting): a text nested without end is measured
    first, and gives no transaction."""
    directory, _, _ = _initialised(tmp_path)
    storage = Storage(str(directory))
    try:
        _deep_row(directory, "mempool")
        rows = storage.drain_mempool()
        assert [row.hash_hex for row in rows] == ["aa"]
        assert rows[0].transaction(identities_v1.NETWORK) is None
    finally:
        storage.close()


def test_control_the_four_readings_read_what_the_node_stores(tmp_path):
    directory, _, _ = _initialised(tmp_path)
    storage = Storage(str(directory))
    try:
        genesis, block_hash = storage.get_block_by_level(0), storage.stored_hash(0)
        assert storage.get_block_by_hash(block_hash) == genesis and genesis["network_id"] == NETWORK
        assert list(storage.iter_blocks()) == [genesis]
        assert storage.get_block_by_level(1) is None and storage.get_block_by_hash("00" * 48) is None
        assert storage.drain_mempool() == []
    finally:
        storage.close()


# ---------------------------------------------------------------------------
# 4. The pages say it
# ---------------------------------------------------------------------------

def test_the_pages_say_what_holds_a_data_directory_and_when_a_node_stops():
    page = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    persistence = " ".join(page.split("## Persistence")[1].split("\n## ")[0].split())
    assert ("A data directory holds one running node. `start` and `init` hold the directory through a file in it, "
            "`kern.lock`, for as long as they run: a second `start` or `init` on that directory is refused at once, "
            "on one line, and leaves the directory as it is.") in persistence
    assert ("The lock holds a directory, not a key: nothing stops the key of a validator that is started from two "
            "directories.") in persistence
    assert ("A node that can no longer store a block it finalised stops: it says why on one line, after `error:`, "
            "ends with the code 1, and writes no last snapshot.") in persistence
    assert "the two files of the signing journal are measured line by line" in persistence
    coverage = " ".join(page.split("## Test coverage")[1].split("\n## ")[0].split())
    assert "`tests/test_data_directory.py` pins" in coverage
    guide = " ".join((ROOT / "docs" / "running-a-node.md").read_text(encoding="utf-8").split())
    assert "**One node per data directory**" in guide
    validator = " ".join((ROOT / "docs" / "setup-validator.md").read_text(encoding="utf-8").split())
    assert ("A data directory holds one running node: a second `start` on the directory of a node that runs is "
            "refused. That holds a directory, not a key.") in validator
