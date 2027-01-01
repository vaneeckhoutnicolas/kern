# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.storage
------------

SQLite-backed persistence for blocks and the latest state snapshot.

The schema is deliberately simple:

    blocks(level INTEGER PRIMARY KEY, hash TEXT UNIQUE, json TEXT, size INTEGER)
    state(key TEXT PRIMARY KEY, json TEXT)
    mempool(hash TEXT PRIMARY KEY, json TEXT, received_at INTEGER, sender TEXT,
            nonce INTEGER, fee INTEGER, size INTEGER, kind TEXT, public_key TEXT)

A database of format 2 holds the objects of structure version 1
(docs/api-stability.md, section 9), each as its canonical JSON (note,
section 4.3): at level 0 the genesis the node was initialised from, whose
block of level 0 is computed from it (section 9.15), and above it each
final block the node appended, the block and the certificate it keeps
(sections 9.6 and 9.7), with its size, the bytes of that encoding, which
the answer to a request for blocks counts (section 9.8). The snapshot is
the canonical JSON of a state (section 9.12). What the node reads back
from its database is read as a text received from outside (section 9.4),
by kern.node.load_chain.

State snapshots are stored as a single JSON blob keyed by "head",
alongside the level it was taken at ("head_level"). Snapshots are
periodic, not per-block: `maybe_save_state` persists every
`snapshot_interval` blocks (default 16) and the node writes a final
snapshot on clean shutdown. On startup the node loads the latest
snapshot and replays the stored blocks above it (see
kern.node.load_chain), so crash recovery costs at most
`snapshot_interval` block applications. A trie-backed store with
incremental node flushing remains the production design.

The mempool is bounded. ``add_to_mempool`` enforces both a global size
cap and a per-sender cap so that a single sender cannot exhaust node
memory by flooding cheap, never-includable transactions. Both the RPC
injection path and the P2P gossip path go through ``add_to_mempool``, so
the caps protect every intake route. See ``docs/mempool-rpc-hardening.md``.

Each row of the mempool also carries the nonce, the fee and the size of its
transaction, its witness included (section 9.5), and its kind. A proposer reads these
rows, oldest first, to decide what its block takes (``waiting``), and
decodes only the transactions it takes: a creation or a call that its block
has no room for is passed by the kind its row says. A row whose transaction
carries the keys of its sender, the first one of an account, says the public
key: a node takes one of them for a public key at a time (``first_with``).
"""

from __future__ import annotations

import json
import os
import pathlib
import sqlite3
import time
import urllib.parse
from contextlib import contextmanager
from functools import partial
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from . import keys, nesting
from .ledger import Waiting


_SCHEMA = """
CREATE TABLE IF NOT EXISTS blocks (
    level INTEGER PRIMARY KEY,
    hash  TEXT NOT NULL UNIQUE,
    json  TEXT NOT NULL,
    size  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS state (
    key   TEXT PRIMARY KEY,
    json  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS mempool (
    hash  TEXT PRIMARY KEY,
    json  TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    sender TEXT NOT NULL DEFAULT '',
    nonce INTEGER NOT NULL DEFAULT 0,
    fee   INTEGER NOT NULL DEFAULT 0,
    size  INTEGER NOT NULL DEFAULT 0,
    kind  TEXT NOT NULL DEFAULT '',
    public_key TEXT NOT NULL DEFAULT ''
);
CREATE TRIGGER IF NOT EXISTS note_chain_head AFTER INSERT ON blocks
WHEN NEW.level = (SELECT MAX(level) FROM blocks)
BEGIN
    INSERT OR REPLACE INTO state(key, json)
    VALUES ('chain_head', '{"level": ' || NEW.level || ', "hash": "' || NEW.hash || '"}');
END;
"""

# Default mempool bounds. A single sender cannot hold more than
# MAX_MEMPOOL_PER_SENDER pending transactions, and the mempool as a whole
# cannot exceed MAX_MEMPOOL_SIZE entries. These are deliberately generous
# for a reference node and can be tuned per deployment via the Storage
# constructor.
MAX_MEMPOOL_SIZE = 50_000
MAX_MEMPOOL_PER_SENDER = 256
# What a node answers when one of the two caps is reached: the only refusal
# that says nothing against the transaction, which may come again later.
MEMPOOL_FULL = "mempool full or per-sender limit reached"

# A block holds few creations and few calls of a contract (section 9.18), so
# few wait for one: for each of the two kinds, as many as the blocks of
# EXECUTION_QUEUE_BLOCKS levels hold, and, for one sender, as many as one
# block holds, and LEAST_EXECUTIONS_OF_A_SENDER at least: the places of a
# sender share the queue between the senders. The door of the node
# (kern.node.Node.admit_transaction) holds both bounds, which it computes from
# the constants of the state, and refuses by one of these reasons what comes
# beyond them. A transaction of another kind is refused by neither. As a full
# mempool, they say nothing against the transaction.
EXECUTION_QUEUE_BLOCKS = 64
LEAST_EXECUTIONS_OF_A_SENDER = 4
EXECUTIONS_FULL = {"originate": "the queue of the creations of contracts is full",
                   "call": "the queue of the calls of contracts is full"}
OWN_EXECUTIONS_FULL = {"originate": "this sender has as many creations of contracts waiting as one sender can",
                       "call": "this sender has as many calls of contracts waiting as one sender can"}
# A validator can have transactions waiting under the fee floor: its proposals
# and its first votes, which a block takes there (section 9.16). Nothing prices
# them, so they are few: FREE_PLACES_OF_A_VALIDATOR for one validator, among
# them one vote for a proposal and one proposal at most. In a mempool that is
# full, one that the next block can take has the place of one that waits for
# its nonce and pays, and of no other, and leaves after all that waits; those
# that wait for their nonce leave first. The next ones come after a block, or
# pay the floor.
FREE_PLACES_OF_A_VALIDATOR = 4
OWN_FREE_FULL = "this validator has as many transactions under the fee floor waiting as one validator can"
NO_ROOM = frozenset({MEMPOOL_FULL, OWN_FREE_FULL, *EXECUTIONS_FULL.values(), *OWN_EXECUTIONS_FULL.values()})

# The columns added to the mempool since its first form, in the order they
# came. SQLite has no "ADD COLUMN IF NOT EXISTS": each is added to a database
# that lacks it. A size of zero marks a row written before the column
# existed; no transaction is zero bytes. An empty kind marks a row written
# before that column: it waits as it did, and a proposer that comes to it
# reads its transaction to know its kind (kern.ledger.Ledger.build). An empty
# public key marks a transaction that carries no key.
_MEMPOOL_COLUMNS = (
    ("sender", "TEXT NOT NULL DEFAULT ''"),
    ("nonce", "INTEGER NOT NULL DEFAULT 0"),
    ("fee", "INTEGER NOT NULL DEFAULT 0"),
    ("size", "INTEGER NOT NULL DEFAULT 0"),
    ("kind", "TEXT NOT NULL DEFAULT ''"),
    ("public_key", "TEXT NOT NULL DEFAULT ''"),
)
# The index by kind holds the fee and the size too: what is under the fee floor is told from it, and the rows that pay
# the floor, which anyone can send, are not read (Storage.waiting_under). It has another name than the index by kind
# alone that it replaces, so that a database that holds that one is given it, under the same format number.
_MEMPOOL_INDEXES = """
CREATE INDEX IF NOT EXISTS mempool_arrival ON mempool(received_at);
CREATE INDEX IF NOT EXISTS mempool_sender ON mempool(sender);
DROP INDEX IF EXISTS mempool_kind;
CREATE INDEX IF NOT EXISTS mempool_kind_fee_size ON mempool(kind, fee, size);
CREATE INDEX IF NOT EXISTS mempool_public_key ON mempool(public_key) WHERE public_key <> '';
"""
_SQLITE_INTEGER_MAX = 2**63 - 1

# The format number of a database: an integer that SQLite keeps in the header
# of the file, outside every table (PRAGMA user_version). A database no node
# wrote a number in has the number 0. `init` writes this one before anything
# else. Format 2 is a database of structure version 1: what each level holds
# is the canonical JSON of its object, the genesis at level 0 and final blocks
# above it, each with its size, and the snapshot is a state of section 9.12.
# It holds three notes in its table `state`, from `init` on: the level of its
# snapshot, the state root of its first state, and the head of its stored
# chain. A database of format 1 holds the formats of before structure version
# 1 (section 9), which no node of this version reads.
STORAGE_FORMAT = 2

# The file of the database, in a data directory.
DATABASE_FILE = "kern.sqlite"
# The file through which a process holds a data directory (Storage, `hold`).
# It holds nothing: SQLite locks it for the process, and the system frees
# that lock when the process ends, however it ends.
LOCK_FILE = "kern.lock"


class Refusal(RuntimeError):
    """What a node says when it does not start: what is wrong with what it
    was given, and what the operator does about it. `init` and `start`
    print a refusal on one line, after `error:`, and end with the code 1.
    Anything else that stops them is a defect of the node, and keeps its
    trace."""


def row_value(text: object, limit: int = nesting.MAX_JSON_DEPTH) -> Any:
    """The value a row of the database holds. Its text is measured before
    it is decoded: raises ValueError when it nests more than `limit` deep,
    when it is not UTF-8 and when it is not JSON."""
    return nesting.decode(text if isinstance(text, bytes) else str(text).encode("utf-8"), limit)


def refused_by_sqlite(error: sqlite3.Error) -> str:
    """What a node says of a database that SQLite refuses to open, to read
    or to write: the words of SQLite, what they can mean, and what the
    operator does about it."""
    return (f"SQLite refuses the database of the data directory ({error}): the file is not a database, "
            "it is damaged, the node may not write it, or another process holds it. The node does not "
            "start on it, and repairs nothing in it: free the file, or give the node the right to write "
            "it; and otherwise synchronise the node again from its peers, or restore a copy of its data "
            "directory.")


def no_directory(data_dir: str, error: OSError) -> str:
    """What a node says of a data directory it can neither find nor
    make."""
    return (f"the data directory {data_dir} cannot be used ({error}). The node does not start: give "
            "`--data-dir` the path of a directory the node may write in.")


def stopped_by_sqlite(level: int, error: sqlite3.Error) -> str:
    """What a node says when it stops because SQLite refuses what it
    writes once a block is appended to its chain: the block itself, a
    snapshot, what the block takes out of the mempool."""
    return (f"SQLite refuses what the node writes for the block of level {level} ({error}): the node can no "
            "longer store its chain, and stops. It repairs nothing: the data directory holds the chain as far as "
            "it was stored, and the node starts again from there. Free the disk, or give the node the right to "
            "write its database, then start it again.")


def last_snapshot_refused(level: int, error: sqlite3.Error) -> str:
    """What a node says when it is asked to stop and SQLite refuses the
    snapshot it writes last, the state at its head. The node closes its
    database all the same."""
    return (f"SQLite refuses the last snapshot of the node, the state of level {level} ({error}): the node stops "
            "without it, and closes its database. The stored chain is whole: every block the node finalised is "
            "stored, and a restart replays those above the snapshot it has. Free the disk, or give the node the "
            "right to write its database, before it is started again.")


def held_by_another(data_dir: str) -> str:
    """What a node says of a data directory that another process holds."""
    return (f"another process holds the data directory {data_dir}: a node already runs on it, or `init` is at "
            "work in it. The node does not start, and leaves the directory as it is. Stop the other process "
            "first, or give this node a data directory of its own, and never the key of a validator that "
            "already runs.")


def cannot_hold(data_dir: str, error: sqlite3.Error) -> str:
    """What a node says of a data directory it cannot hold for another
    reason than a process that holds it."""
    return (f"the data directory {data_dir} cannot be held ({error}): a node holds its data directory through "
            f"the file `{LOCK_FILE}` in it, and SQLite refuses that file. The node does not start: give the node "
            "the right to write in the directory, or remove that file while no node runs on the directory.")


def other_format(number: int) -> str:
    """What a node says of a database that holds a block under another
    format number than its own: what it is, and what the operator does
    about it. The node does not start on such a database, and the storage
    refuses it before anything is written in it.

    A number under the one of the node is the number of an earlier version,
    and it is also what a database restored from an export in SQL has: such
    an export does not keep the number, which is in the header of the file."""
    if number < STORAGE_FORMAT:
        what = ("an earlier version of the node wrote it, or it was restored from an export that does "
                "not keep that number")
        how = "run the version of the node that wrote it, restore a copy of the database file itself, or "
    else:
        what = "a later version of the node wrote it"
        how = "run the version of the node that wrote it, or "
    return (f"the data directory has the format number {number}, and this node reads the format "
            f"{STORAGE_FORMAT}: {what}. The node does not start on it, and writes nothing in its database: "
            f"{how}initialise a new data directory with `init` and synchronise it from its peers. "
            "The signing journal of a validator is in this data directory: keep it.")


def _read_only_uri(file: pathlib.PurePath) -> str:
    """The address by which SQLite opens the database file at the absolute
    path `file` without being able to write in it.

    The path is written with forward slashes and percent-encoded: a `?`, a
    `#` or a `%` of a directory name is then part of the name, and not of
    the address. A drive letter takes a slash before it. The path of a
    network share keeps its two slashes behind an empty authority: SQLite
    refuses an address that names a server."""
    slashed = file.as_posix()
    if not slashed.startswith("/"):
        slashed = "/" + slashed
    return "file://" + urllib.parse.quote(slashed, safe="/:") + "?mode=ro"


def _refuse_another_format(path: str) -> None:
    """Look at the database file at `path` without writing in it, and
    refuse it when it holds a block under another format number.

    Opening a database applies the schema of this node and brings its
    mempool to the columns of today: a database that a node of another
    version wrote must receive neither, since that version is what runs it
    afterwards. The look is made by a connection that cannot write: the
    file stays as it is, and so does the write-ahead log that a node
    stopped dead left beside it. Where no log is beside it, no node runs
    on it and the file is all there is: SQLite is told so, and does not
    make the two files it reads a log through, which a connection that
    cannot write leaves behind it. A file that does not exist yet, or a
    database that holds no block, is not an initialised directory: it is
    opened."""
    if not os.path.exists(path):
        return
    address = _read_only_uri(pathlib.Path(path).resolve())
    if not os.path.exists(path + "-wal") and not os.path.exists(path + "-journal"):
        address += "&immutable=1"
    conn = sqlite3.connect(address, uri=True)
    try:
        number = int(conn.execute("PRAGMA user_version").fetchone()[0])
        if number == STORAGE_FORMAT:
            return
        has_blocks = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'blocks'").fetchone() is not None
        if not has_blocks or conn.execute("SELECT 1 FROM blocks LIMIT 1").fetchone() is None:
            return
    finally:
        conn.close()
    raise Refusal(other_format(number))


def _hold(data_dir: str) -> sqlite3.Connection:
    """Hold the data directory for this process, until the connection
    returned is closed or the process ends. Raises a refusal at once when
    another connection holds it, in this process or in another one.

    Two nodes on one data directory write one database, and two validators
    one signing journal: each signs without the record of what the other
    just signed. The hold is a lock of SQLite on a file of the directory
    that holds nothing, so that it is the same under every system the node
    runs on, and so that the system frees it when the process ends, however
    it ends. It holds a directory, and not a key: nothing here stops the
    key of a validator that is started from two directories."""
    try:
        conn = sqlite3.connect(os.path.join(data_dir, LOCK_FILE), timeout=0, isolation_level=None)
        try:
            # The journal of this connection stays in memory: nothing is
            # written beside the file, and nothing in it.
            conn.execute("PRAGMA journal_mode = MEMORY")
            conn.execute("BEGIN EXCLUSIVE")
            # SQLite opens a file it may not write for reading, and an
            # exclusive transaction on it is then a reading one, which
            # several connections hold together. A write in the transaction,
            # never committed, is refused there: the lock is held, or the
            # node does not start.
            conn.execute("CREATE TABLE held (by_this_process INTEGER)")
        except sqlite3.Error:
            conn.close()
            raise
    except sqlite3.Error as error:
        # The low byte of the code SQLite gives is the kind of the error:
        # busy is what a lock another connection holds answers.
        if getattr(error, "sqlite_errorcode", 0) & 0xFF == sqlite3.SQLITE_BUSY:
            raise Refusal(held_by_another(data_dir)) from None
        raise Refusal(cannot_hold(data_dir, error)) from None
    return conn


def _an_object(value: Any) -> dict:
    """What a row of blocks holds: an object, or ValueError."""
    if not isinstance(value, dict):
        raise ValueError("a stored block is an object")
    return value


class Storage:
    def __init__(
        self,
        data_dir: str,
        max_mempool_size: int = MAX_MEMPOOL_SIZE,
        max_mempool_per_sender: int = MAX_MEMPOOL_PER_SENDER,
        snapshot_interval: int = 16,
        hold: bool = False,
    ):
        """With `hold`, the storage holds the data directory for this
        process until it is closed: `start` and `init` ask for it, and a
        second one is refused (_hold). Without it, the storage opens
        beside whatever holds the directory, as what only reads does."""
        try:
            os.makedirs(data_dir, exist_ok=True)
        except OSError as error:
            raise Refusal(no_directory(data_dir, error)) from None
        self.path = os.path.join(data_dir, DATABASE_FILE)
        self.max_mempool_size = max_mempool_size
        self.max_mempool_per_sender = max_mempool_per_sender
        self.snapshot_interval = max(1, snapshot_interval)
        self._held: Optional[sqlite3.Connection] = None
        # What SQLite refuses of the file is a refusal of the node, as
        # another format is: a file that is not a database, a damaged one,
        # one the node may not write, one another process holds. The look
        # at the format comes first: nothing is written in the directory of
        # another version, not even the file a directory is held through.
        try:
            _refuse_another_format(self.path)
            if hold:
                self._held = _hold(data_dir)
            self.conn = sqlite3.connect(self.path, isolation_level=None)
            try:
                self.conn.execute("PRAGMA journal_mode=WAL")
                self.conn.execute("PRAGMA synchronous=NORMAL")
                self.conn.executescript(_SCHEMA)
                self._migrate_mempool()
                self._migrate_blocks()
            except sqlite3.Error:
                self.conn.close()
                raise
        except sqlite3.Error as error:
            self._release()
            raise Refusal(refused_by_sqlite(error)) from None

    def _migrate_mempool(self) -> None:
        """Bring the mempool of an older database to the present columns,
        and describe the rows that were written without them."""
        present = {row[1] for row in self.conn.execute("PRAGMA table_info(mempool)")}
        for name, definition in _MEMPOOL_COLUMNS:
            if name not in present:
                self.conn.execute(f"ALTER TABLE mempool ADD COLUMN {name} {definition}")
        self.conn.executescript(_MEMPOOL_INDEXES)
        # A row written before its four facts were kept holds a transaction of before structure version 1:
        # nothing a block of this node could take.
        self.conn.execute("DELETE FROM mempool WHERE size = 0")

    def _migrate_blocks(self) -> None:
        """Give the table of the blocks the column of their size, on a
        database that lacks it and holds no block: one that holds a block
        under another format number is refused before its schema is applied
        (_refuse_another_format)."""
        if "size" not in {row[1] for row in self.conn.execute("PRAGMA table_info(blocks)")}:
            self.conn.execute("ALTER TABLE blocks ADD COLUMN size INTEGER NOT NULL DEFAULT 0")

    def close(self) -> None:
        self.conn.close()
        self._release()

    def _release(self) -> None:
        """Free the data directory, when this storage holds it."""
        if self._held is not None:
            self._held.close()
            self._held = None

    def try_a_write(self) -> None:
        """Write once in the database, and change nothing in it: the note
        of the level of the stored snapshot, written again as it is.
        Raises sqlite3.Error when SQLite refuses the write.

        `start` calls it once the stored chain is loaded, so the note is
        there. A database file the node may read and may not write opens,
        and is read: only a write shows that SQLite refuses to write it,
        and a transaction that is opened and rolled back does not."""
        self.conn.execute("UPDATE state SET json = json WHERE key = 'head_level'")

    # --- Format --------------------------------------------------------------

    def format_number(self) -> int:
        """The format number in the header of the database file: 0 when no
        node wrote one. Removing rows, or a table, does not change it."""
        return int(self.conn.execute("PRAGMA user_version").fetchone()[0])

    def note_format(self) -> None:
        """Write the format number of this node. `init` does it before it
        writes anything else, so a database that holds a block has its
        number."""
        self.conn.execute(f"PRAGMA user_version = {STORAGE_FORMAT}")

    def make_durable(self) -> bool:
        """Move what was written into the database file and sync it to
        disk. True when everything that was written is there.

        The database runs in WAL mode with `synchronous=NORMAL`: a write
        that was committed is in the file SQLite writes ahead in, which is
        not synced at each commit, and a power cut can lose it. This is a
        checkpoint that waits for nobody: a reader that holds the database
        keeps it from moving everything, and the answer is then False. The
        node asks before it lets its signing journal forget what it signed
        (Node._compact_journal)."""
        busy, written, moved = self.conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        return busy == 0 and written == moved

    # --- Blocks --------------------------------------------------------------

    def save_block(self, level: int, block_hash: str, value: dict) -> None:
        """Store what a level holds under the hash of its block, as its
        canonical JSON, with its size: the genesis at level 0, whose block is
        computed from it, and above it the final block, the block and the
        certificate a node keeps (section 9.7)."""
        text = keys.canonical_json(value)
        self.conn.execute(
            "INSERT OR REPLACE INTO blocks(level, hash, json, size) VALUES (?, ?, ?, ?)",
            (level, block_hash, text.decode("utf-8"), len(text)),
        )

    def get_block_by_level(self, level: int) -> Optional[dict]:
        """What is stored for a level, or None. As every reading of a stored
        block, it measures the row before it decodes it (row_value), and
        raises ValueError for a row that is not an object."""
        row = self.conn.execute(
            "SELECT json FROM blocks WHERE level = ?", (level,)
        ).fetchone()
        if not row:
            return None
        return _an_object(row_value(row[0]))

    def get_block_by_hash(self, h: str) -> Optional[dict]:
        row = self.conn.execute(
            "SELECT json FROM blocks WHERE hash = ?", (h,)
        ).fetchone()
        if not row:
            return None
        return _an_object(row_value(row[0]))

    def block_text(self, level: int) -> Optional[bytes]:
        """The bytes stored for a level, as they were written: the canonical
        JSON of its final block, which a node sends as it is. None when the
        level holds nothing."""
        row = self.conn.execute("SELECT json FROM blocks WHERE level = ?", (level,)).fetchone()
        if row is None or not isinstance(row[0], str):
            return None
        return row[0].encode("utf-8")

    def block_size(self, level: int) -> Optional[int]:
        """The size noted for the block stored at a level, or None when the
        level holds nothing."""
        row = self.conn.execute("SELECT size FROM blocks WHERE level = ?", (level,)).fetchone()
        return None if row is None else int(row[0])

    def stored_hash(self, level: int) -> Optional[str]:
        """The hash a level is stored under, or None."""
        row = self.conn.execute("SELECT hash FROM blocks WHERE level = ?", (level,)).fetchone()
        return None if row is None else row[0]

    def head_level(self) -> int:
        row = self.conn.execute("SELECT MAX(level) FROM blocks").fetchone()
        return row[0] if row and row[0] is not None else -1

    def iter_block_rows(self, first: int = 0) -> Iterator[Tuple[int, str, str]]:
        """Every stored block from the level `first` up, as it is stored, in
        the order of the levels and one row at a time: the level and the
        hash it is stored under, and its text. Nothing is decoded here, so
        that the caller can say which row it cannot read."""
        for level, block_hash, text in self.conn.execute(
                "SELECT level, hash, json FROM blocks WHERE level >= ? ORDER BY level", (first,)):
            yield level, block_hash, text

    def iter_blocks(self) -> Iterator[dict]:
        for row in self.conn.execute("SELECT json FROM blocks ORDER BY level"):
            yield _an_object(row_value(row[0]))

    # --- State ---------------------------------------------------------------

    def save_state(self, state: dict, level: int, first_root: Optional[str] = None) -> None:
        """Persist a full state snapshot, tagged with the level it was
        taken at.

        The state and its level are written by one request, which SQLite
        commits whole: a node that stops while it writes keeps the snapshot
        it had, or has the new one. Written apart, each of the two is
        committed on its own on this connection, and a stop between them
        leaves the state of one level under the number of another.

        `init` gives `first_root`, the state root of the state it writes:
        it is noted by the same request, and a restart compares a snapshot
        of level 0 with it (load_first_state_root). The state is written as
        its canonical JSON (note, section 4.3), and read back as a text
        received from outside (state_text)."""
        rows = [("head", keys.canonical_json(state).decode("utf-8")), ("head_level", json.dumps(level))]
        if first_root is not None:
            rows.append(("first_state_root", json.dumps(first_root)))
        self.conn.execute(
            "INSERT OR REPLACE INTO state(key, json) VALUES " + ", ".join(["(?, ?)"] * len(rows)),
            [value for row in rows for value in row],
        )

    def maybe_save_state(self, state: dict, level: int) -> bool:
        """Persist a snapshot only every `snapshot_interval` blocks.
        Returns True if a snapshot was written. The caller is expected to
        also call save_state unconditionally on clean shutdown."""
        if level % self.snapshot_interval == 0:
            self.save_state(state, level)
            return True
        return False

    def load_state(self) -> Optional[dict]:
        """The stored snapshot, or None when the database holds none. A
        row that is not JSON, or that nests deeper than a text a node
        receives (section 9.4), raises ValueError, and a value that is not
        an object raises TypeError. What a node starts from is read by
        kern.node.load_chain, from `state_text`, as a state of its schema."""
        row = self.conn.execute("SELECT json FROM state WHERE key = 'head'").fetchone()
        if not row:
            return None
        state = row_value(row[0])
        if not isinstance(state, dict):
            raise TypeError("a state is an object")
        return state

    def state_text(self) -> Optional[bytes]:
        """The bytes of the stored snapshot as they were written, or None
        when the database holds none."""
        row = self.conn.execute("SELECT json FROM state WHERE key = 'head'").fetchone()
        if not row:
            return None
        return row[0].encode("utf-8") if isinstance(row[0], str) else bytes(row[0])

    def load_state_level(self) -> int:
        """Level at which the persisted snapshot was taken, or -1 when the
        database does not hold that note: it holds no snapshot yet, or it
        lost the note (load_chain refuses that database)."""
        row = self.conn.execute(
            "SELECT json FROM state WHERE key = 'head_level'"
        ).fetchone()
        if not row:
            return -1
        level = row_value(row[0])
        if type(level) is not int:
            raise TypeError("the level of a snapshot is an integer")
        return level

    def load_first_state_root(self) -> Optional[str]:
        """The state root that `init` noted for the state it wrote, or None
        when the database does not hold that note."""
        row = self.conn.execute(
            "SELECT json FROM state WHERE key = 'first_state_root'"
        ).fetchone()
        if not row:
            return None
        root = row_value(row[0])
        if not isinstance(root, str):
            raise TypeError("a state root is a text")
        return root

    def load_head_mark(self) -> Optional[Tuple[int, str]]:
        """The level and the hash of the block the node noted as the head
        of its stored chain, or None when the database does not hold that
        note.

        The note is not written here: a trigger of the schema writes it in
        the request that stores a block, when that block is the highest
        stored one. SQLite commits the two together, so a node that stops
        has the block and its note, or neither; and a block stored again
        under the head does not move the note. Nothing removes it: a stored
        chain that lost its last blocks keeps the note of the head it had."""
        row = self.conn.execute(
            "SELECT json FROM state WHERE key = 'chain_head'"
        ).fetchone()
        if not row:
            return None
        noted = row_value(row[0])
        level, block_hash = noted["level"], noted["hash"]      # TypeError for what is not an object
        if type(level) is not int:
            raise TypeError("the level of the head is an integer")
        if not isinstance(block_hash, str):
            raise TypeError("the hash of the head is a text")
        return level, block_hash

    # --- Mempool -------------------------------------------------------------

    def add_to_mempool(self, tx: Waiting) -> bool:
        """Admit ``tx`` to the mempool, subject to size caps.

        Returns ``True`` if the transaction was admitted, or was already
        present, ``False`` if it was rejected because a cap was reached. A
        transaction that is already in the mempool keeps its row and its
        place: it never counts against the caps, so honest resubmission is
        always allowed, and it does not send the transaction behind those
        that came after it.

        A nonce or a fee beyond 2^63 - 1 is refused: no account reaches that
        nonce nor holds that fee, and no row can hold the number.
        """
        if not self.has_a_row_for(tx):
            return False
        h = tx.hash_hex
        if self.holds(h):
            return True
        if self.mempool_size() >= self.max_mempool_size:
            return False
        if self._mempool_count_for_sender(tx.sender) >= self.max_mempool_per_sender:
            return False
        self.conn.execute(
            "INSERT INTO mempool(hash, json, received_at, sender, nonce, fee, size, kind, public_key) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (h, tx.text(), int(time.time()), tx.sender, tx.nonce, tx.fee, tx.size, tx.kind, tx.public_key),
        )
        return True

    @staticmethod
    def has_a_row_for(tx: Waiting) -> bool:
        """Whether the nonce and the fee of `tx` are numbers a row can hold."""
        return max(tx.nonce, tx.fee) <= _SQLITE_INTEGER_MAX

    def holds(self, tx_hash: str) -> bool:
        """Whether a transaction waits under this identifier."""
        return self.conn.execute("SELECT 1 FROM mempool WHERE hash = ?", (tx_hash,)).fetchone() is not None

    def _mempool_count_for_sender(self, sender: str) -> int:
        row = self.conn.execute(
            "SELECT COUNT(*) FROM mempool WHERE sender = ?", (sender,)
        ).fetchone()
        return row[0] if row else 0

    def waiting_of(self, sender: str, nonce: Optional[int] = None) -> List[Waiting]:
        """The transactions of `sender` that wait here, oldest first, as
        rows; with `nonce`, those that hold this nonce."""
        query = "SELECT hash, sender, nonce, fee, size, kind FROM mempool WHERE sender = ?"
        values: Tuple[Any, ...] = (sender,)
        if nonce is not None:
            query, values = query + " AND nonce = ?", (sender, nonce)
        rows = self.conn.execute(query + " ORDER BY received_at, rowid", values).fetchall()
        return [self._row(*row) for row in rows]

    def first_with(self, public_key: str) -> List[Waiting]:
        """The transactions that wait here and carry this public key, given
        by its text, oldest first, as rows: each is the first one of an
        account."""
        rows = self.conn.execute(
            "SELECT hash, sender, nonce, fee, size, kind FROM mempool WHERE public_key = ? AND public_key <> '' "
            "ORDER BY received_at, rowid", (public_key,)
        ).fetchall()
        return [self._row(*row) for row in rows]

    def waiting_of_kind(self, kind: str) -> List[Waiting]:
        """The transactions of one kind that wait here, oldest first, as
        rows. A node holds few creations and few calls
        (EXECUTION_QUEUE_BLOCKS)."""
        rows = self.conn.execute(
            "SELECT hash, sender, nonce, fee, size, kind FROM mempool WHERE kind = ? ORDER BY received_at, rowid",
            (kind,)
        ).fetchall()
        return [self._row(*row) for row in rows]

    def waiting_under(self, kinds: Tuple[str, ...], base: int, per_byte: int) -> List[Waiting]:
        """The transactions of these kinds that wait here and pay less than
        `base` and `per_byte` for each of their bytes, oldest first, as rows.
        The others are passed by in the index (_MEMPOOL_INDEXES)."""
        qmarks = ",".join("?" for _ in kinds)
        rows = self.conn.execute(
            f"SELECT hash, sender, nonce, fee, size, kind FROM mempool WHERE kind IN ({qmarks}) "
            "AND fee < ? + ? * size ORDER BY received_at, rowid", (*kinds, base, per_byte)
        ).fetchall()
        return [self._row(*row) for row in rows]

    def starts_of_runs(self, kinds: Tuple[str, ...]) -> List[Waiting]:
        """For each sender of a transaction of these kinds that waits here,
        the one of its transactions of the lowest nonce, whatever its kind,
        as a row: where its run starts. One query, however many senders."""
        # Beside MIN, SQLite gives the other columns of the row that holds the least.
        qmarks = ",".join("?" for _ in kinds)
        rows = self.conn.execute(
            "SELECT hash, sender, MIN(nonce), fee, size, kind FROM mempool WHERE sender IN "
            f"(SELECT sender FROM mempool WHERE kind IN ({qmarks})) GROUP BY sender", kinds
        ).fetchall()
        return [self._row(*row) for row in rows]

    def count_of_kind(self, kind: str) -> int:
        """How many transactions of one kind wait here."""
        return int(self.conn.execute("SELECT COUNT(*) FROM mempool WHERE kind = ?", (kind,)).fetchone()[0])

    def waiting_fees(self, sender: str) -> int:
        """What the transactions of `sender` that wait here will pay in
        fees, in all."""
        row = self.conn.execute(
            "SELECT COALESCE(SUM(fee), 0) FROM mempool WHERE sender = ?", (sender,)
        ).fetchone()
        return int(row[0])

    def next_free_nonce(self, sender: str, account_nonce: int) -> int:
        """The first nonce, from that of the account, that no transaction
        of `sender` waiting here has taken: the one its next transaction
        can use without leaving a gap behind it."""
        taken = {row[0] for row in self.conn.execute(
            "SELECT nonce FROM mempool WHERE sender = ? AND nonce >= ?", (sender, account_nonce))}
        nonce = account_nonce
        while nonce in taken:
            nonce += 1
        return nonce

    def drain_mempool(self, max_n: int = 1000) -> List[Waiting]:
        """The `max_n` oldest rows. Arrival is recorded to the second;
        within a second, the order is that of insertion."""
        rows = self.conn.execute(
            "SELECT hash, sender, nonce, fee, size, kind FROM mempool ORDER BY received_at, rowid LIMIT ?", (max_n,)
        ).fetchall()
        return [self._row(*row) for row in rows]

    def waiting(self, page: int = 2_000) -> Iterator[Waiting]:
        """Everything that waits, oldest first, as rows: sender, nonce, fee,
        size and kind, without the text of the transaction, which `transaction()`
        reads when a proposer takes it. Read a page at a time, so that a
        proposer whose block is full stops reading."""
        last = (-1, -1)
        while True:
            rows = self.conn.execute(
                "SELECT received_at, rowid, hash, sender, nonce, fee, size, kind FROM mempool "
                "WHERE (received_at, rowid) > (?, ?) ORDER BY received_at, rowid LIMIT ?",
                (last[0], last[1], page),
            ).fetchall()
            for _at, _rowid, *facts in rows:
                yield self._row(*facts)
            if len(rows) < page:
                return
            last = (rows[-1][0], rows[-1][1])

    def _row(self, h: str, sender: str, nonce: int, fee: int, size: int, kind: str) -> Waiting:
        """A row of the mempool as it is offered: its text is read only when it is asked."""
        return Waiting(h, sender, nonce, fee, size, kind, partial(self.get_from_mempool, h))

    def get_from_mempool(self, tx_hash: str) -> Optional[str]:
        """The text of the transaction that waits under this identifier, or
        None when there is none. What it holds is read by the row
        (kern.ledger.Waiting.transaction)."""
        row = self.conn.execute("SELECT json FROM mempool WHERE hash = ?", (tx_hash,)).fetchone()
        if row is None or not isinstance(row[0], str):
            return None
        return row[0]

    def senders_of(self, hashes: List[str]) -> Set[str]:
        """The senders of the transactions that wait under these identifiers."""
        senders: Set[str] = set()
        for start in range(0, len(hashes), 500):           # as remove_from_mempool: few values for a statement
            some = hashes[start:start + 500]
            qmarks = ",".join("?" for _ in some)
            senders.update(row[0] for row in self.conn.execute(
                f"SELECT DISTINCT sender FROM mempool WHERE hash IN ({qmarks})", some))
        return senders

    def remove_from_mempool(self, hashes: List[str]) -> int:
        """Remove the transactions that wait under these identifiers.
        Returns how many of them were there."""
        # A statement takes a limited number of values: a block of thousands
        # of transactions is removed a few hundred at a time.
        removed = 0
        for start in range(0, len(hashes), 500):
            some = hashes[start:start + 500]
            qmarks = ",".join("?" for _ in some)
            removed += self.conn.execute(f"DELETE FROM mempool WHERE hash IN ({qmarks})", some).rowcount
        return removed

    def remove_consumed(self, accounts: Dict[str, int]) -> None:
        """Remove, for each sender, what waits under a nonce below the one
        its account is at: no block can take it any more."""
        self.conn.executemany("DELETE FROM mempool WHERE sender = ? AND nonce < ?", list(accounts.items()))

    def mempool_size(self) -> int:
        row = self.conn.execute("SELECT COUNT(*) FROM mempool").fetchone()
        return row[0] if row else 0
