# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.signing_journal
--------------------

Persistent signing journal of a validator (Phase E, E1; design in
docs/consensus-locking.md section 9.2).

Before Phase E the whole consensus state of a validator lived in memory:
a validator that endorsed block B, crashed before B was final and
restarted had lost its lock and its record of what it had signed. It
could then sign a conflicting vote, which reintroduces exactly what the
lock prevents.

The journal is an append-only file of JSON lines, one record per
consensus message the node is ABOUT to sign:

    {"v": 3, "network_id", "kind", "level", "round", "block_hash",
     "signed_valid_round", "locked_round", "locked_hash",
     "valid_round", "valid_hash", "valid_qc"}

The lock and valid fields are the engine's state for that level after the
step. `signed_valid_round` is the valid_round a PROPOSE message or a
PREENDORSE signs (-1 when it signs none, and for an ENDORSE): two messages
for one (level, round) that differ only there are still two different
signed messages. `valid_qc` is the
pre-endorsement certificate for (valid_round, valid_hash), or null
(review of 3f2b200, P1): without it, validators that all restart locked
on a block could no longer propose that block again with its proof, and
the level would stay stuck. It is written in the same synced record as
the ENDORSE that depends on it: the record of the endorsement that took a
lock holds the certificate of that lock.

Format (review of 3f2b200, P2): the journal is a security boundary and
fails closed. Every record must carry the format version `v`, the
`network_id` of the network, in hexadecimal, and every field above with
its type, and `signed_valid_round` must be -1 for endorsements and lower
than `round` for proposals and pre-endorsements. A journal written in an older format, for another
network, or with any malformed record is unreadable: the node moves it
aside, and its validator signs nothing until its operator says from which
level it signs (below). There is no automatic migration, because the old
format did not record what a proposal signed.

Version 3 (structure version 1):
a record is tied to the identifier of the network, which every signature
of the network is made for (note, section 6.2), and no longer to the name
of the chain, which two networks can share. The block hashes are those
of section 9.7, and `valid_qc` is a certificate of section 9.6. A journal
of version 2 is of another format: unreadable, as above.

The level a validator signs from (review of 690f7b5). A journal that is
missing, holds nothing or cannot be read does not say what its validator
signed, and a node cannot then know whether its database went back: that
validator signs nothing, at any level, until its operator says from which
level it signs (`--sign-from-level`). At genesis as well (review of
6f4fc9d): a new database does not say that a key is new, and the
validators of a new chain are told when their data directory is made,
by `init`. The node writes that level in the journal, in a line of its
own:

    {"v": 3, "network_id", "kind": "signs_from", "level"}

It has these four members and no other, it is synced like a record, and
the directory with it. It is not a record of something signed: `records`
and what reads them do not hold it. A journal says the highest level
written so, and that level only goes up; the line stays through a
compaction. A node of before this line reads a journal that holds one as
unreadable, and does with it what it did with any journal it could not
read.

Rules:

- The record is written, flushed and synced to disk (fsync) BEFORE the
  signature is produced, so no signature can exist without its record.
- At start the node replays the journal before signing anything: it
  restores the lock and valid state of the level it is working on, and
  the journal refuses any (kind, level, round) already recorded for a
  different block. The node restores them again for each level it
  enters afterwards (review of 41f5d0a): a database that went back
  several levels left a validator free to sign another block, one round
  later, at every level above the first.
- A final line without its newline is a record whose write was cut by a
  crash; its signature was never produced, so the line is ignored. Any
  other unreadable line makes the whole journal unreadable.
- Every line of the two files is measured before it is decoded, as a frame
  from a peer is (kern.nesting): a line that nests deeper than a frame may
  is unreadable, whatever the interpreter would have made of it.
- Records below the highest finalized level the node signed at can be
  compacted away. Those of that level stay (review of 41f5d0a): a journal
  that has signed once is never empty, and its lowest level says how far
  it remembers. A validator whose database is below that level does not
  sign up to the level before it.
- The name of a file is an entry of its directory, and syncing a file
  does not sync that entry (fsync(2)). The directory of the journal is
  therefore synced too (review of 88eedb4): before the first signature
  that follows a start or the creation of one of the two files, and each
  time a file replaces another. A record whose file could be missing
  after a power cut, or could be the file of before a compaction, would
  be a signature without its record. Where a directory cannot be opened
  to be synced (Windows), the two files alone are synced, as before.

Block bodies (review of f24564b, P1). A lock names a block hash; after a
crash the node must still have that block, or a validator holding more
than two thirds of the stake would stay locked on a block it can neither
propose nor finalize. Every block the node is about to sign for (its own
proposal, or a validated proposal from another validator) is therefore
appended to a second file, `signing_journal.blocks.jsonl`, and synced to
disk BEFORE any signature over it. The node restores these blocks at
start. The block file only helps liveness: a missing or damaged line is
skipped, never trusted. Review of 84cbbcc: a final line cut by a crash is
removed at start, and every append starts on a fresh line, so a cut
record can never swallow the next block.

The journal only protects against a crash. It is not a substitute for
running one signing process per validator key. A node holds its data
directory while it runs (kern.storage), so two nodes do not write one
journal; nothing holds a key that is started from two directories.
"""

from __future__ import annotations

import errno
import json
import logging
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import nesting

LOG = logging.getLogger("kern.signing_journal")

JOURNAL_FILE = "signing_journal.jsonl"
BLOCKS_FILE = "signing_journal.blocks.jsonl"

JOURNAL_VERSION = 3

_FIELDS = ("v", "network_id", "kind", "level", "round", "block_hash", "signed_valid_round",
           "locked_round", "locked_hash", "valid_round", "valid_hash", "valid_qc")
_KINDS = ("propose", "preendorse", "endorse")
# The line that says from which level a validator signs, and its members.
SIGNS_FROM = "signs_from"
_SIGNS_FROM_FIELDS = ("v", "network_id", "kind", "level")


@dataclass
class LockRecord:
    """Lock and valid state of one level, as restored from the journal."""

    locked_round: int = -1
    locked_hash: Optional[str] = None
    valid_round: int = -1
    valid_hash: Optional[str] = None
    valid_qc: Optional[dict] = None   # pre-endorsement certificate for the valid round
    max_round: int = -1     # highest round in which this node signed anything
    locked_qc: Optional[dict] = None  # pre-endorsement certificate for the lock, of the endorsement that took it
    endorsed: Dict[str, int] = field(default_factory=dict)      # the last round at which it endorsed each block


class JournalError(Exception):
    """The journal exists but cannot be read."""


def _sync_directory(path: str) -> bool:
    """Sync to disk the directory that holds `path`, and say whether it
    was done.

    Not done, and nothing tried, where a directory is not a file one can
    open: Windows. Not done either where the file system answers that it
    has no such operation for a directory (EINVAL). Any other error is an
    error of the disk, and is raised."""
    flag = getattr(os, "O_DIRECTORY", None)
    if flag is None:
        return False
    descriptor = os.open(os.path.dirname(path) or ".", os.O_RDONLY | flag)
    try:
        os.fsync(descriptor)
    except OSError as error:
        if error.errno != errno.EINVAL:
            raise
        return False
    finally:
        os.close(descriptor)
    return True


class SigningJournal:
    def __init__(self, path: str, network_id: str):
        """The journal of a validator on the network whose identifier is
        `network_id`, in hexadecimal."""
        self.path = path
        self.network_id = network_id
        self.blocks_path = os.path.join(os.path.dirname(path) or ".", BLOCKS_FILE)
        # Whether the directory must be synced before the next signature: the
        # names of the two files are its entries. Those found at a start were
        # given by another process, which may not have synced them.
        self._directory_to_sync = True
        self._directory_said = False
        self.records: List[dict] = []
        # (kind, level, round) -> (block_hash, signed_valid_round) already signed
        self._signed: Dict[Tuple[str, int, int], Tuple[str, int]] = {}
        # The level this validator signs from, when the journal says one.
        self._signs_from: Optional[int] = None
        self._load()
        self.block_records: List[dict] = []
        self._load_blocks()

    # ------------------------------------------------------------- loading

    @property
    def existed(self) -> bool:
        return os.path.exists(self.path)

    def _load(self) -> None:
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, "rb") as f:
                raw = f.read()
        except OSError as e:
            raise JournalError(f"cannot read {self.path}: {e}") from e
        lines = raw.split(b"\n")
        # The last element is b"" when the file ends with a newline; any
        # other value is a record cut by a crash before its signature.
        complete, tail = lines[:-1], lines[-1]
        if tail:
            LOG.warning("signing journal: ignoring an incomplete final record")
        for n, line in enumerate(complete, 1):
            if not line.strip():
                continue
            try:
                rec = nesting.decode(line)
                if isinstance(rec, dict) and rec.get("kind") == SIGNS_FROM:
                    self._check_signs_from(rec)
                else:
                    self._check_record(rec)
            except ValueError as e:
                # Not UTF-8, not JSON, nested too deep, or not a record.
                raise JournalError(f"{self.path}, line {n}: {e}") from e
            if rec["kind"] == SIGNS_FROM:
                self._signs_from = max(self._signs_from or 0, rec["level"])
            else:
                self._index(rec)
        if tail:
            # Drop the cut record from the file, so later appends start on
            # a fresh line.
            self._rewrite(self.records)

    def _check_record(self, rec: object) -> None:
        if not isinstance(rec, dict):
            raise ValueError("record is not an object")
        if rec.get("v") != JOURNAL_VERSION:
            raise ValueError(f"journal format {rec.get('v', 1)!r}, expected {JOURNAL_VERSION}: "
                             "written by an older node, not trusted")
        for k in _FIELDS:
            if k not in rec:
                raise ValueError(f"record without {k}")
        if rec["network_id"] != self.network_id:
            raise ValueError(f"record for the network {rec['network_id']!r}, not {self.network_id!r}")

        def _int(k: str, low: int) -> int:
            v = rec[k]
            if not isinstance(v, int) or isinstance(v, bool) or v < low:
                raise ValueError(f"record field {k} is not an integer >= {low}")
            return v

        _int("level", 0)
        round_ = _int("round", 0)
        svr = _int("signed_valid_round", -1)
        lr, vr = _int("locked_round", -1), _int("valid_round", -1)
        if rec["kind"] not in _KINDS:
            raise ValueError(f"record kind {rec['kind']!r} unknown")
        if not isinstance(rec["block_hash"], str) or not rec["block_hash"]:
            raise ValueError("record block_hash is not a string")
        if rec["kind"] != "endorse" and svr >= round_:
            raise ValueError("signed_valid_round not below its round")
        if rec["kind"] == "endorse" and svr != -1:
            raise ValueError("endorsement with a signed_valid_round")
        for k, r in (("locked_hash", lr), ("valid_hash", vr)):
            h = rec[k]
            if (r < 0) != (h is None) or (h is not None and (not isinstance(h, str) or not h)):
                raise ValueError(f"record field {k} does not match its round")
        if rec["valid_qc"] is not None and not isinstance(rec["valid_qc"], dict):
            raise ValueError("record field valid_qc is not an object")

    def _check_signs_from(self, rec: dict) -> None:
        """The line that says from which level a validator signs: its four
        members, and no other."""
        if rec.get("v") != JOURNAL_VERSION:
            raise ValueError(f"journal format {rec.get('v', 1)!r}, expected {JOURNAL_VERSION}: "
                             "written by an older node, not trusted")
        if set(rec) != set(_SIGNS_FROM_FIELDS):
            raise ValueError("a line that says from which level its validator signs has the members "
                             "v, network_id, kind and level, and no other")
        if rec["network_id"] != self.network_id:
            raise ValueError(f"record for the network {rec['network_id']!r}, not {self.network_id!r}")
        level = rec["level"]
        if not isinstance(level, int) or isinstance(level, bool) or level < 1:
            raise ValueError("the level a validator signs from is not an integer >= 1")

    def _index(self, rec: dict) -> None:
        self.records.append(rec)
        self._signed[(rec["kind"], rec["level"], rec["round"])] = (
            rec["block_hash"], rec["signed_valid_round"])

    # ------------------------------------------------------------- queries

    def conflicts(self, kind: str, level: int, round_: int, block_hash: str,
                  signed_valid_round: int = -1) -> bool:
        """True if this node already signed (kind, level, round) for another
        block, or (for PROPOSE and PREENDORSE) with another valid_round. Signing the same
        message again is allowed: it is the same statement, whatever the
        bytes of its signature, which are drawn at random: both parts of a
        composite signature are."""
        prev = self._signed.get((kind, level, round_))
        return prev is not None and prev != (block_hash, signed_valid_round)

    def lowest_level(self) -> Optional[int]:
        """The lowest level this journal holds a record of, or None when it
        holds none. Compaction never removes the records of the highest
        level it removes from: below this level, the journal no longer
        says what the node signed."""
        return min((rec["level"] for rec in self.records), default=None)

    def signs_from(self) -> Optional[int]:
        """The level this validator signs from, as its operator said it, or
        None when the journal says none: the highest level written by
        `record_signs_from`. The validator signs nothing below it."""
        return self._signs_from

    def restore(self, level: int) -> LockRecord:
        """Lock and valid state of `level` after the last recorded step, with
        the certificate of each, and every endorsement of the level. That of the valid round is in the last
        record, and that of the lock in the record of the endorsement that
        took it: the records after it can carry the certificate of another
        block."""
        out = LockRecord()
        for rec in self.records:
            if rec["level"] != level:
                continue
            out.locked_round = rec["locked_round"]
            out.locked_hash = rec["locked_hash"]
            out.valid_round = rec["valid_round"]
            out.valid_hash = rec["valid_hash"]
            out.valid_qc = rec["valid_qc"]
            out.max_round = max(out.max_round, rec["round"])
            if rec["kind"] == "endorse":
                out.endorsed[rec["block_hash"]] = max(rec["round"], out.endorsed.get(rec["block_hash"], -1))
        for rec in self.records:
            if (rec["kind"], rec["level"], rec["round"]) == ("endorse", level, out.locked_round) \
                    and (rec["valid_round"], rec["valid_hash"]) == (out.locked_round, out.locked_hash):
                out.locked_qc = rec["valid_qc"] or out.locked_qc
        return out

    # ------------------------------------------------------------- writing

    def append(self, kind: str, level: int, round_: int, block_hash: str, *,
               locked_round: int, locked_hash: Optional[str],
               valid_round: int, valid_hash: Optional[str],
               signed_valid_round: int = -1,
               valid_qc: Optional[dict] = None) -> None:
        """Write one record and sync it to disk. Raises OSError on failure,
        ValueError if the record would not pass the format check; the
        caller must then not sign."""
        rec = {
            "v": JOURNAL_VERSION,
            "network_id": self.network_id,
            "kind": kind, "level": level, "round": round_, "block_hash": block_hash,
            "signed_valid_round": signed_valid_round,
            "locked_round": locked_round, "locked_hash": locked_hash,
            "valid_round": valid_round, "valid_hash": valid_hash,
            "valid_qc": valid_qc,
        }
        self._check_record(rec)
        line = json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n"
        if not os.path.exists(self.path):
            self._directory_to_sync = True     # the file is born with this record
        with open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        if self._directory_to_sync:
            self._sync_names()
        self._index(rec)

    def record_signs_from(self, level: int) -> None:
        """Write that this validator signs from `level` on, and sync it to
        disk. Nothing is written when the journal already says that level
        or a higher one: what it says only goes up. Raises OSError on
        failure, and ValueError for what is not a level; the journal then
        says what it said before."""
        rec = {"v": JOURNAL_VERSION, "network_id": self.network_id, "kind": SIGNS_FROM, "level": level}
        self._check_signs_from(rec)
        if self._signs_from is not None and level <= self._signs_from:
            return
        line = json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n"
        if not os.path.exists(self.path):
            self._directory_to_sync = True     # the file is born with this line
        with open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        if self._directory_to_sync:
            self._sync_names()
        self._signs_from = level

    # ------------------------------------------------------------- blocks

    def _load_blocks(self) -> None:
        if not os.path.exists(self.blocks_path):
            return
        try:
            with open(self.blocks_path, "rb") as f:
                raw = f.read()
        except OSError as e:
            LOG.warning("signing journal: cannot read kept blocks (%s)", e)
            return
        lines = raw.split(b"\n")
        cut = bool(lines and lines[-1])     # no final newline: a write cut by a crash
        for line in lines:
            if not line.strip():
                continue
            try:
                rec = nesting.decode(line)
            except ValueError:
                LOG.warning("signing journal: skipping a damaged kept block")
                continue
            if (isinstance(rec, dict) and isinstance(rec.get("level"), int)
                    and isinstance(rec.get("block_hash"), str)
                    and isinstance(rec.get("block"), dict)):
                self.block_records.append(rec)
        if cut:
            LOG.warning("signing journal: dropping a kept block cut by a crash")
            self._rewrite(self.block_records, self.blocks_path)

    def _ends_cleanly(self, path: str) -> bool:
        """True if `path` is empty or ends with a newline."""
        try:
            with open(path, "rb") as f:
                f.seek(0, os.SEEK_END)
                if f.tell() == 0:
                    return True
                f.seek(-1, os.SEEK_END)
                return f.read(1) == b"\n"
        except FileNotFoundError:
            return True

    def has_block(self, level: int, block_hash: str) -> bool:
        return any(r["level"] == level and r["block_hash"] == block_hash
                   for r in self.block_records)

    def record_block(self, level: int, block_hash: str, block: dict) -> None:
        """Keep a block body on disk (synced) before any signature over it.
        Raises OSError on failure; the caller must then not sign."""
        if self.has_block(level, block_hash):
            return
        rec = {"level": level, "block_hash": block_hash, "block": block}
        line = json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n"
        if not self._ends_cleanly(self.blocks_path):
            line = "\n" + line             # never glue a record to a cut fragment
        if not os.path.exists(self.blocks_path):
            self._directory_to_sync = True     # the file is born with this block
        with open(self.blocks_path, "a", encoding="utf-8", newline="\n") as f:
            f.write(line)
            f.flush()
            os.fsync(f.fileno())
        if self._directory_to_sync:
            self._sync_names()
        self.block_records.append(rec)

    def blocks(self, level: int) -> List[dict]:
        """Kept block bodies of `level` (dicts, still to be validated)."""
        return [r["block"] for r in self.block_records if r["level"] == level]

    # ------------------------------------------------------------- compaction

    def compact(self, below_level: int) -> None:
        """Drop the records of the levels below the highest level this
        journal signed at under `below_level`, and the kept blocks of every
        level under `below_level` but that one (all of them already
        finalized). The records of that level stay, with its kept blocks:
        the journal never forgets the last level it signed at
        (lowest_level). The levels between the two hold no record, only the
        blocks proposed to a validator that signed none of them. Each new
        file replaces the old one atomically."""
        finished = below_level
        signed = [r["level"] for r in self.records if r["level"] < below_level]
        if signed:
            below_level = max(signed)
        keep_blocks = [r for r in self.block_records if r["level"] >= finished or r["level"] == below_level]
        if len(keep_blocks) != len(self.block_records):
            self._rewrite(keep_blocks, self.blocks_path)
            self.block_records = keep_blocks
        keep = [r for r in self.records if r["level"] >= below_level]
        if len(keep) == len(self.records):
            return
        self._rewrite(keep)
        self.records = []
        self._signed = {}
        for r in keep:
            self._index(r)

    def _rewrite(self, records: List[dict], path: Optional[str] = None) -> None:
        path = path or self.path
        if path == self.path and self._signs_from is not None:
            # The level this validator signs from is not a record of a level:
            # it stays whatever is removed, in one line, the first.
            said = {"v": JOURNAL_VERSION, "network_id": self.network_id, "kind": SIGNS_FROM,
                    "level": self._signs_from}
            records = [said] + records
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8", newline="\n") as f:
            for r in records:
                f.write(json.dumps(r, sort_keys=True, separators=(",", ":")) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        # The name now designates the new file in memory. On disk it does once
        # the directory is synced: until then a power cut could bring back the
        # file of before, without the records written since.
        self._directory_to_sync = True
        self._sync_names()

    def _sync_names(self) -> None:
        """Sync the directory that holds the names of the two files. Raises
        OSError when the disk refuses: the caller then signs nothing, and
        the next record or block tries again."""
        if not _sync_directory(self.path) and hasattr(os, "O_DIRECTORY") and not self._directory_said:
            self._directory_said = True
            LOG.warning("signing journal: the directory %s cannot be synced on this system: the names "
                        "of the two files of the journal are synced by the file system when it sees "
                        "fit", os.path.dirname(self.path) or ".")
        self._directory_to_sync = False
