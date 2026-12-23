# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A validator at genesis waits for its operator as well.

A review of `main` (6f4fc9d) ran this on a validator alone:

1. it finalises the levels 1 to 4;
2. its signing journal is lost, and its database is again the one `init`
   wrote: its data directory was made again from genesis;
3. it starts again;
4. it builds another block at level 1.

Two endorsements for one round, which `SlashingEvidence.verify()` takes
for a proof. A validator without a journal that says what it signed
waited for its operator on a chain past genesis, and at genesis it was
taken for a new one: a new database does not say that a key is new.

What holds now, at genesis as above it: a validator whose journal is
missing, holds nothing or could not be read signs nothing and builds no
block, until its operator says from which level it signs. A new chain is
told when its data directory is made: `init --sign-from-level 1` writes
that word in the journal. A data directory made again by `init` alone
waits, and `start --sign-from-level` is how its operator answers for a
key that has signed.
"""

from __future__ import annotations

import argparse
import asyncio
import errno
import json
import logging
import os
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kern.node import build_parser, cmd_init
from kern.signing_journal import BLOCKS_FILE, JOURNAL_FILE, SigningJournal

from test_data_directory import _run, _until
from test_database_behind_journal import _copy, _files as _journal_files
from test_signing_journal_recovery import _stored
from test_start_refusals import _files, _one_line
from test_validator_without_journal import FROM, MISSING, NO_RECORD, UNREADABLE, WAITS, _hash, _said, _started

ROOT = Path(__file__).resolve().parent.parent
TOP = 4
HOW = ["made again", "lost", "empty", "unreadable"]
SAYS_NOTHING = HOW[:3]            # a journal that cannot be read has a test of its own
INITIALISED = "  A validator on this data directory signs from level {} on: its operator says so, and its signing " \
              "journal holds it"
NOT_WRITTEN = "the data directory is initialised, and its signing journal cannot be written ("
STILL_WAITS = "): a validator started on it waits for --sign-from-level"
HOLDS_A_JOURNAL = "--sign-from-level is for a data directory that holds no signing journal, and this one holds {}: a " \
                  "validator may have signed from it. It is not initialised. Run `init` without the option, and " \
                  "give the level when the validator starts (docs/setup-validator.md, Step 13)\n"
NOT_LISTED = "the data directory cannot be listed ("
CANNOT_TELL = "): --sign-from-level is for one that holds no signing journal, and `init` cannot tell. It is not " \
              "initialised\n"


def _init(genesis, directory, word=None):
    return cmd_init(argparse.Namespace(genesis=str(genesis), data_dir=str(directory), sign_from_level=word))


def _made(tmp_path, word=None):
    """A data directory as `init` leaves it. `word` is what its operator
    gives to `--sign-from-level`, when he gives it. Returns that
    directory, the genesis file and the key file of its one validator."""
    genesis, key = _files(tmp_path)
    assert _init(genesis, tmp_path / "node", word) == 0
    return tmp_path / "node", genesis, key


def _first_life(tmp_path, top):
    """The validator of a new chain finalises the levels 1 to `top` and
    stops there. Returns its data directory, its genesis file, its key
    file, a copy of its database as `init` left it, and the blocks it
    finalised."""
    directory, genesis, key = _made(tmp_path, word=1)
    at_genesis = tmp_path / "0.sqlite"
    conn = sqlite3.connect(str(directory / "kern.sqlite"))
    try:
        _copy(conn, at_genesis)
    finally:
        conn.close()
    node = _started(directory, key)
    applied = node._after_block_applied

    def then(block, *, broadcast):
        applied(block, broadcast=broadcast)
        if block.header.level == top:
            _copy(node.storage.conn, tmp_path / "top.sqlite")
            node._halt()                    # it stops here: its engine signs nothing from now on

    node._after_block_applied = then

    async def during(node, started):
        await _until(lambda: node.chain.height >= top)

    _run(node, during)
    assert node.chain.height == top
    return directory, genesis, key, at_genesis, {level: _stored(tmp_path / "top.sqlite", level)
                                                 for level in range(1, top + 1)}


def _back_at_genesis(directory, genesis, at_genesis, how):
    """What brings a validator that has signed back to genesis without a
    journal that says so: its data directory made again by `init`, or its
    database put back as `init` left it while its journal is lost, holds
    no record, or cannot be read."""
    if how == "made again":
        shutil.rmtree(directory)
        assert _init(genesis, directory) == 0
        return
    for suffix in ("", "-wal", "-shm"):
        (directory / ("kern.sqlite" + suffix)).unlink(missing_ok=True)
    shutil.copyfile(at_genesis, directory / "kern.sqlite")
    if how == "lost":
        for name in (JOURNAL_FILE, BLOCKS_FILE):
            (directory / name).unlink()
    elif how == "empty":
        for name in (JOURNAL_FILE, BLOCKS_FILE):
            (directory / name).write_bytes(b"")
    else:
        (directory / JOURNAL_FILE).write_bytes(b"{not a record\n")


def _waits(directory, how):
    """What a validator says once when it starts at genesis without a
    journal, or with one that holds no record."""
    return [(NO_RECORD if how == "empty" else MISSING).format(directory, 0)]


def _journal(directory, node):
    return SigningJournal(str(directory / JOURNAL_FILE), node.chain.state.get("chain_id"))


# ---------------------------------------------------------------------------
# Back at genesis without its journal, a validator signs nothing
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("how", SAYS_NOTHING)
def test_a_validator_back_at_genesis_without_its_journal_builds_no_other_block(tmp_path, caplog, how):
    """The scenario of the review. Before, this validator built blocks
    again from level 1 on: other blocks than those it had signed, as soon
    as its clock had moved by a second."""
    directory, genesis, key, at_genesis, _ = _first_life(tmp_path, TOP)
    _back_at_genesis(directory, genesis, at_genesis, how)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key)
    assert node.chain.height == 0

    async def during(node, started):
        await asyncio.sleep(0.8)

    _run(node, during)
    assert node.chain.height == 0           # it built nothing: before, it was at level 1 and above
    # Looked at after the blocks: on the code of before, this test fails above, on the blocks it built.
    assert node.bft.signing_withheld is True and node.bft.no_signing_through_level == -1
    assert _said(caplog, WAITS) == _waits(directory, how)
    assert _journal(directory, node).records == [] and _journal(directory, node).signs_from() is None


@pytest.mark.parametrize("how", HOW)
def test_given_back_the_blocks_it_had_finalised_it_follows_them_and_signs_nothing(tmp_path, how):
    directory, genesis, key, at_genesis, old = _first_life(tmp_path, TOP)
    _back_at_genesis(directory, genesis, at_genesis, how)
    node = _started(directory, key)
    seen = {}

    async def during(node, started):
        await asyncio.sleep(0.3)
        for level in (1, 2):
            await node._on_block_msg(old[level])
            seen[level] = node.chain.height >= level and node.chain.blocks[level].hash_hex() == _hash(old[level])
        await asyncio.sleep(0.6)

    _run(node, during)
    assert seen == {1: True, 2: True}
    assert node.chain.height == 2           # it builds nothing above what it was given: before, it built on
    assert node.bft.signing_withheld is True
    assert _journal(directory, node).records == []


def test_at_genesis_a_journal_that_cannot_be_read_is_moved_aside_and_its_validator_waits(tmp_path, caplog):
    """Before, such a validator was held below level 2 for one start, in
    memory. The next start found no journal, and took it for a new
    validator."""
    directory, genesis, key, at_genesis, _ = _first_life(tmp_path, TOP)
    _back_at_genesis(directory, genesis, at_genesis, "unreadable")
    caplog.set_level(logging.WARNING, logger="kern.node")
    heights, held = [], []

    async def during(node, started):
        await asyncio.sleep(0.4)

    for _ in range(2):
        node = _started(directory, key)
        _run(node, during)
        heights.append(node.chain.height)
        held.append((node.bft.signing_withheld, node.bft.no_signing_through_level))
    assert heights == [0, 0]                # before, it signed at the second start
    assert held == [(True, -1), (True, -1)]
    said = _said(caplog, WAITS)
    aside = [path.name for path in directory.iterdir() if path.name.startswith(JOURNAL_FILE + ".unreadable-")]
    assert len(said) == 2 and len(aside) == 1           # the name of the file moved aside holds the time
    assert said[0].startswith(UNREADABLE) and f"; moved to {directory / aside[0]}. " in said[0]
    assert said[1] == MISSING.format(directory, 0)
    assert [record.levelname for record in caplog.records if WAITS in record.getMessage()] == ["ERROR", "WARNING"]


# ---------------------------------------------------------------------------
# Its operator answers for a key that has signed
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("how", HOW)
def test_control_the_word_at_start_lets_a_validator_back_at_genesis_follow_and_sign_above(tmp_path, caplog, how):
    """What the operator documentation says to do for a data directory
    made again: the head of the network, plus two. It held before."""
    directory, genesis, key, at_genesis, old = _first_life(tmp_path, TOP)
    _back_at_genesis(directory, genesis, at_genesis, how)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key, word=TOP + 2)
    assert node.bft.signing_withheld is False and node.bft.no_signing_through_level == TOP + 1

    async def during(node, started):
        for level in range(1, TOP + 1):
            await node._on_block_msg(old[level])
        await asyncio.sleep(0.5)

    _run(node, during)
    assert node.chain.height == TOP
    assert [node.chain.blocks[level].hash_hex() for level in range(1, TOP + 1)] == \
        [_hash(old[level]) for level in range(1, TOP + 1)]
    assert _journal(directory, node).signs_from() == TOP + 2 and _journal(directory, node).records == []
    assert not _said(caplog, WAITS)


# ---------------------------------------------------------------------------
# A new chain is told when its data directory is made
# ---------------------------------------------------------------------------

def test_init_writes_the_word_of_its_operator_in_the_journal(tmp_path, capsys):
    directory, _, _ = _made(tmp_path, word=1)
    said = capsys.readouterr()
    assert said.err == ""
    assert said.out.splitlines()[0] == f"Initialized node at {directory}"
    assert said.out.splitlines()[-1] == INITIALISED.format(1)
    journal = SigningJournal(str(directory / JOURNAL_FILE))
    assert journal.existed and journal.signs_from() == 1 and journal.records == [] and journal.lowest_level() is None
    lines = (directory / JOURNAL_FILE).read_bytes().splitlines()
    assert len(lines) == 1 and b'"kind":"signs_from"' in lines[0] and b'"level":1' in lines[0]
    assert not (directory / BLOCKS_FILE).exists()


def test_init_writes_the_word_for_the_chain_of_its_genesis(tmp_path, caplog):
    """A journal is the journal of one chain: the node of another chain
    cannot read it."""
    genesis, key = _files(tmp_path)
    named = json.loads(genesis.read_text(encoding="utf-8"))
    named["chain_id"] = "a-new-chain"
    genesis.write_text(json.dumps(named), encoding="utf-8")
    directory = tmp_path / "node"
    assert _init(genesis, directory, 1) == 0
    assert (directory / JOURNAL_FILE).exists()
    assert b'"chain_id":"a-new-chain"' in (directory / JOURNAL_FILE).read_bytes()
    assert SigningJournal(str(directory / JOURNAL_FILE), "a-new-chain").signs_from() == 1
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key)
    try:
        assert node.chain.state.get("chain_id") == "a-new-chain"
        assert node.bft.signing_withheld is False and not _said(caplog, WAITS)
    finally:
        node.storage.close()


def test_control_init_without_the_word_writes_no_journal_and_says_nothing_of_it(tmp_path, capsys):
    directory, _, _ = _made(tmp_path)
    said = capsys.readouterr()
    assert said.err == "" and "signs from level" not in said.out and len(said.out.splitlines()) == 4
    assert _journal_files(directory) == [None, None]


def test_a_validator_of_a_new_chain_signs_from_the_level_init_was_given(tmp_path, caplog):
    directory, _, key = _made(tmp_path, word=1)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key)
    assert node.chain.height == 0 and node.bft.signing_withheld is False
    assert node.bft.no_signing_through_level == -1

    async def during(node, started):
        await _until(lambda: node.chain.height >= 2)

    _run(node, during)
    journal = _journal(directory, node)
    assert journal.signs_from() == 1 and journal.lowest_level() == 1
    assert not _said(caplog, WAITS) and not _said(caplog, "signs from level")


def test_a_data_directory_made_without_the_word_holds_a_validator_that_waits(tmp_path, caplog):
    directory, _, key = _made(tmp_path)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key)

    async def during(node, started):
        await asyncio.sleep(0.6)

    _run(node, during)
    assert node.chain.height == 0           # before, a validator without a journal signed at genesis
    assert node.bft.signing_withheld is True
    assert _said(caplog, WAITS) == [MISSING.format(directory, 0)]
    assert _journal_files(directory) == [None, None]        # a start that waits writes nothing there


def test_control_the_word_at_the_first_start_serves_a_data_directory_made_without_it(tmp_path, caplog):
    """A data directory of a new chain made by `init` alone, before this
    change or because the option was forgotten: its operator gives the
    level at the first start, once. It held before."""
    directory, _, key = _made(tmp_path)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key, word=1)
    assert node.chain.height == 0 and node.bft.signing_withheld is False
    assert node.bft.no_signing_through_level == -1

    async def during(node, started):
        await _until(lambda: node.chain.height >= 2)

    _run(node, during)
    journal = _journal(directory, node)
    assert journal.signs_from() == 1 and journal.lowest_level() == 1
    assert not _said(caplog, WAITS) and len(_said(caplog, "signs from level 1 on")) == 1
    node = _started(directory, key)                 # at the next start the journal says it
    try:
        assert node.bft.signing_withheld is False
    finally:
        node.storage.close()


def test_a_level_above_the_first_given_to_init_holds_the_validator_below_it(tmp_path, caplog):
    directory, _, key = _made(tmp_path, word=3)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key)

    async def during(node, started):
        await asyncio.sleep(0.5)

    _run(node, during)
    journal = _journal(directory, node)
    assert journal.signs_from() == 3 and journal.records == []      # before, it signed from level 1 on
    assert node.chain.height == 0
    assert node.bft.signing_withheld is False and node.bft.no_signing_through_level == 2
    assert _said(caplog, "not signing until level") == [FROM.format(3, 0, 2)]


@pytest.mark.parametrize("first", [1, None])
def test_a_data_directory_that_is_initialised_takes_no_word_from_init(tmp_path, capsys, first):
    """With `None`, this is a control: it held before."""
    directory, genesis, _ = _made(tmp_path, word=first)
    before = _journal_files(directory)
    assert (before == [None, None]) == (first is None)
    capsys.readouterr()
    assert _init(genesis, directory, 5) == 1
    said = capsys.readouterr()
    assert said.out == "" and said.err == "data-dir already initialized at level 0\n"
    assert _journal_files(directory) == before


def test_a_word_init_cannot_write_is_said_and_the_validator_of_that_directory_waits(tmp_path, capsys, monkeypatch,
                                                                                    caplog):
    genesis, key = _files(tmp_path)
    directory = tmp_path / "node"

    def full(self, level):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(SigningJournal, "record_signs_from", full)
    assert _init(genesis, directory, 1) == 1
    said = capsys.readouterr()
    _one_line(said, NOT_WRITTEN)
    assert said.err.rstrip("\n").endswith(STILL_WAITS) and "No space left on device" in said.err
    monkeypatch.undo()
    assert SigningJournal(str(directory / JOURNAL_FILE)).signs_from() is None
    assert _init(genesis, directory, 1) == 1            # the directory is initialised: `init` does not take it again
    assert capsys.readouterr().err == "data-dir already initialized at level 0\n"
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key)
    try:
        assert node.bft.signing_withheld is True and len(_said(caplog, WAITS)) == 1
    finally:
        node.storage.close()


# ---------------------------------------------------------------------------
# A level is for a data directory that holds no signing journal
# ---------------------------------------------------------------------------

LEFT = {
    "an empty journal": (JOURNAL_FILE, b""),
    "a journal that cannot be read": (JOURNAL_FILE, b"{not a record\n"),
    "the kept blocks alone": (BLOCKS_FILE, b""),
    "a journal moved aside": (JOURNAL_FILE + ".unreadable-1765917000", b"{not a record\n"),
}


@pytest.mark.parametrize("what", sorted(LEFT))
def test_init_gives_no_level_to_a_data_directory_that_holds_a_signing_journal(tmp_path, capsys, caplog, what):
    """A directory that is not initialised can hold what is left of an
    older one: the journal of a validator whose database was removed.
    `init` cannot tell what that key signed, and refuses the level of a
    new chain: the directory is left not initialised. Without the option
    it takes the directory, and the validator of that directory waits
    for its operator."""
    genesis, key = _files(tmp_path)
    directory = tmp_path / "node"
    directory.mkdir()
    name, content = LEFT[what]
    (directory / name).write_bytes(content)
    assert _init(genesis, directory, 1) == 1
    said = capsys.readouterr()
    assert said.out == "" and said.err == "error: " + HOLDS_A_JOURNAL.format(name)
    assert [path.name for path in directory.iterdir() if path.name.startswith("signing_journal")] == [name]
    assert (directory / name).read_bytes() == content
    assert _init(genesis, directory) == 0           # the refusal left it not initialised, and no longer held
    assert (directory / name).read_bytes() == content
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key)
    try:
        assert node.chain.height == 0 and node.bft.signing_withheld is True and len(_said(caplog, WAITS)) == 1
    finally:
        node.storage.close()


def test_a_database_removed_under_its_journal_is_not_given_the_level_of_a_new_chain(tmp_path, capsys):
    """An operator removes the database of a validator that has signed,
    and runs the commands of a new chain again. The journal says what that
    key signed: `init` refuses the level, names the two files, and leaves
    them as they are. Made again by `init` alone, the directory holds a
    validator that finalises again the blocks its journal holds, and no
    other."""
    directory, genesis, key, _, old = _first_life(tmp_path, TOP)
    for suffix in ("", "-wal", "-shm"):
        (directory / ("kern.sqlite" + suffix)).unlink(missing_ok=True)
    before = _journal_files(directory)
    assert None not in before
    capsys.readouterr()
    assert _init(genesis, directory, 1) == 1
    said = capsys.readouterr()
    assert said.out == "" and said.err == "error: " + HOLDS_A_JOURNAL.format(f"{BLOCKS_FILE}, {JOURNAL_FILE}")
    assert _journal_files(directory) == before
    assert _init(genesis, directory) == 0
    assert _journal_files(directory) == before
    node = _started(directory, key)
    assert node.chain.height == 0 and node.bft.signing_withheld is False

    async def during(node, started):
        await _until(lambda: node.chain.height >= TOP)

    _run(node, during)
    assert {level: node.chain.blocks[level].hash_hex() for level in range(1, TOP + 1)} == \
        {level: _hash(old[level]) for level in range(1, TOP + 1)}        # the blocks it had signed, and no other


def test_a_data_directory_init_cannot_list_is_given_no_level(tmp_path, capsys, monkeypatch):
    genesis, _ = _files(tmp_path)
    directory = tmp_path / "node"
    listing = os.listdir

    def denied(path="."):
        if Path(path) == directory:
            raise PermissionError(errno.EACCES, "Permission denied")
        return listing(path)

    monkeypatch.setattr(os, "listdir", denied)
    assert _init(genesis, directory, 1) == 1
    monkeypatch.undo()
    said = capsys.readouterr()
    _one_line(said, NOT_LISTED)
    assert said.err.endswith(CANNOT_TELL) and "Permission denied" in said.err
    assert _journal_files(directory) == [None, None]
    assert _init(genesis, directory) == 0           # not initialised by the refusal, and no longer held


def test_a_file_that_is_no_journal_does_not_keep_init_from_giving_the_level(tmp_path):
    genesis, _ = _files(tmp_path)
    directory = tmp_path / "node"
    directory.mkdir()
    (directory / "peers.json").write_text("[]", encoding="utf-8")
    (directory / "notes on the signing_journal.txt").write_text("kept apart", encoding="utf-8")
    assert _init(genesis, directory, 1) == 0
    assert SigningJournal(str(directory / JOURNAL_FILE)).signs_from() == 1


def test_the_command_init_takes_a_level_from_one_on(capsys):
    parser = build_parser()
    assert parser.parse_args(["init", "--genesis", "g", "--data-dir", "d", "--sign-from-level", "1"]) \
        .sign_from_level == 1
    assert parser.parse_args(["init", "--genesis", "g", "--data-dir", "d"]).sign_from_level is None
    for value in ("0", "-2", "1.5", "seven", ""):
        with pytest.raises(SystemExit) as refused:
            parser.parse_args(["init", "--genesis", "g", "--data-dir", "d", f"--sign-from-level={value}"])
        assert refused.value.code == 2
        assert "--sign-from-level" in capsys.readouterr().err


def test_the_command_line_of_a_new_validator(tmp_path):
    """The real command, in a process of its own."""
    genesis, _ = _files(tmp_path)
    directory = tmp_path / "node"
    done = subprocess.run([sys.executable, "-m", "kern.node", "init", "--genesis", str(genesis), "--data-dir",
                           str(directory), "--sign-from-level", "1"], cwd=str(ROOT), capture_output=True, text=True,
                          timeout=120)
    assert done.returncode == 0 and done.stderr == ""
    assert done.stdout.splitlines()[-1] == INITIALISED.format(1)
    assert SigningJournal(str(directory / JOURNAL_FILE)).signs_from() == 1
    refused = subprocess.run([sys.executable, "-m", "kern.node", "init", "--genesis", str(genesis), "--data-dir",
                              str(tmp_path / "other"), "--sign-from-level", "0"], cwd=str(ROOT), capture_output=True,
                             text=True, timeout=120)
    assert refused.returncode == 2 and "--sign-from-level" in refused.stderr
    assert not (tmp_path / "other").exists()


# ---------------------------------------------------------------------------
# The pages
# ---------------------------------------------------------------------------

def _text(page):
    return " ".join((ROOT / page).read_text(encoding="utf-8").split())


@pytest.mark.parametrize("page, sentence", [
    ("docs/consensus-wire.md",
     "A journal that does not say what its validator signed does not let it sign, at genesis as above it"),
    ("docs/consensus-wire.md",
     "A validator without a journal was taken there for a new one, and signed: a data directory made again from "
     "genesis, for a key that had signed, built another block at level 1."),
    ("docs/consensus-wire.md", "A new database does not say that a key is new."),
    ("docs/consensus-wire.md",
     "The validators of a new chain are told when their data directory is made: `init --sign-from-level 1` writes "
     "that level in the journal, in the same line, and `start` is then given nothing."),
    ("docs/consensus-wire.md", "A data directory made by `init` alone holds a validator that waits for its operator."),
    ("docs/consensus-wire.md",
     "`init` gives a level only to a data directory that holds no signing journal: one that holds a journal, "
     "whole, empty or moved aside, may have held a validator that signed, and `init` refuses the option and "
     "leaves the directory not initialised."),
    ("docs/consensus-wire.md",
     "At genesis too, a journal that cannot be read is moved aside, and its validator waits."),
    ("docs/consensus-locking.md", "At genesis nothing changed with that review."),
    ("docs/consensus-locking.md", "Since the review of 6f4fc9d, the same holds at genesis."),
    ("docs/consensus-locking.md",
     "A validator at genesis whose journal is missing, holds nothing or was moved aside now signs nothing and "
     "builds no block, as above genesis."),
    ("docs/consensus-locking.md",
     "The validators of a new chain are told when their data directory is made: `init --sign-from-level 1` writes "
     "that level in the journal, in the same line."),
    ("docs/consensus-locking.md",
     "The validators of a new chain are given level 1 when their data directory is made, by `init`."),
    ("docs/setup-validator.md",
     "a validator without one signs nothing until you tell it from which level it signs, on a new chain as on a "
     "running one"),
    ("docs/setup-validator.md",
     "On a new chain, where every validator starts at genesis, that level is 1, and you give it when you make the "
     "data directory: `python -m kern.node init --genesis genesis.json --data-dir /var/lib/kern/data "
     "--sign-from-level 1`."),
    ("docs/setup-validator.md",
     "Give a level to `init` for a key that has signed nothing, and for no other: a data directory made again for "
     "a key that has signed is made by `init` alone, and Step 13 says how it is started."),
    ("docs/setup-validator.md",
     "`init` refuses the option on a data directory that still holds a signing journal: remove nothing, run "
     "`init` without the option, and start the validator as Step 13 says."),
    ("docs/setup-validator.md",
     "A data directory made again from genesis starts at level 0 and waits there as well"),
    ("docs/running-a-node.md",
     "`--sign-from-level 1` is for the validator of a new chain: it is your word that its key has signed nothing, "
     "and `init` writes it in the signing journal of the data directory."),
    ("docs/running-a-node.md",
     "The data directory of one validator of a chain that goes on is made again by `init` alone"),
    ("README.md", "this key has signed nothing: without it a validator signs nothing."),
    ("docs/architecture.md",
     "For the validator of a new chain, `--sign-from-level 1` also writes in its signing journal the level it "
     "signs from: a validator signs nothing without a journal that says what it signed."),
    ("docs/go-port-breakpoints.md", "`tests/test_validator_at_genesis.py`"),
    ("docs/go-port-breakpoints.md", "where a data directory that holds a journal file is refused the option"),
    ("docs/devnet.md",
     "Each container gives its validator `--sign-from-level 1` when it makes its data volume: the word that its "
     "key has signed nothing, which a validator waits for before it signs."),
    ("docs/devnet.md",
     "A devnet is therefore reset as a whole, with `down --reset`: one volume deleted alone, under a chain that "
     "goes on, would be given that word again for a key that has signed."),
    ("docs/figures/signing-journal.svg", ">signed signs nothing, at genesis as above it, until</text>"),
])
def test_the_pages_say_what_a_validator_does_at_genesis(page, sentence):
    assert sentence in _text(page)


@pytest.mark.parametrize("page, sentence", [
    ("docs/consensus-wire.md", "At genesis a validator without a journal is a new one, and signs"),
    ("docs/consensus-wire.md", "on a chain past genesis, does not"),
    ("docs/consensus-locking.md", "At genesis nothing changes."),
    ("docs/consensus-locking.md", "A missing journal on a chain past genesis is treated like an unreadable one"),
    ("docs/consensus-locking.md", "unreadable, on a chain past genesis, does not sign"),
    ("docs/setup-validator.md", "on a chain past genesis a validator without one signs nothing"),
    ("docs/setup-validator.md", "on a chain past genesis, the node moves an unreadable file aside"),
    ("docs/setup-validator.md", "on a chain past genesis, a validator signs nothing"),
    ("docs/go-port-breakpoints.md", "unreadable at height 0 suspends signing for level 1"),
    ("docs/go-port-breakpoints.md", "(height > 0)"),
    ("docs/figures/signing-journal.svg", "On a chain past genesis, a validator without a"),
])
def test_the_pages_no_longer_say_that_a_validator_without_a_journal_signs_at_genesis(page, sentence):
    assert sentence not in _text(page)


@pytest.mark.parametrize("page", ["README.md", "docs/running-a-node.md", "docker/README.md",
                                  "docker/docker-compose.yml"])
def test_the_pages_that_start_a_new_chain_give_the_word_when_they_make_a_data_directory(page):
    made = [line for line in (ROOT / page).read_text(encoding="utf-8").splitlines() if "kern.node init " in line]
    assert made and all(line.rstrip().endswith(" --sign-from-level 1") for line in made), made
