# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node that does not start says why on one line.

`init` and `start` end in two ways when they do not start a node. A refusal
is what the node says of what it was given: a data directory it does not
start on, a key file or a genesis file it cannot read. The command prints
it on one line of the error output, after `error:`, and ends with the code
1. Anything else is a defect of the node, and keeps the trace of the
interpreter.

A refusal of `load_chain` or of the storage, a database file that SQLite
refuses, a data directory that is a file, a key file or a genesis file
that cannot be read: `init` and `start` say each one on one line. A
genesis of a network that holds value is refused as well, by `init` and
at each `start`, when it is made of the seeds the repository publishes,
when its fee floor is off and when its backup keys wait less than the
note asks; and so is a genesis that names a main network and does not
say that it holds value.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import genesis_v1
import identities_v1
import kern.node
import kern.state
import kern.storage
import node_v1
from kern import keys
from kern.ledger import read_genesis
from kern.node import cmd_init, cmd_start, load_chain
from kern.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
DEEP = "[" * 100_000 + "]" * 100_000        # nested without end: decoding it can take a process down
MAINNET = "kern-mainnet-midgard"            # a `chain_id` that names a main network
WAITS = chain_v1.VALUED                     # the periods of a network that holds value, the wait of the note among them
NOTE = WAITS["backup_key_delay_blocks"]


def _files(directory):
    """A genesis of one validator in a file, and the key file of that
    validator (tests/node_v1.py). Returns the two paths."""
    made = node_v1.files(directory)
    return made.genesis_file, made.key


def _init(genesis, node, word=None):
    return cmd_init(argparse.Namespace(genesis=str(genesis), data_dir=str(node), sign_from_level=word))


def _start(node, key=None, word=None):
    return cmd_start(argparse.Namespace(
        data_dir=str(node), baker_key=None if key is None else [str(key)], rpc_port=0, p2p_port=0, peer=[],
        block_time=1.0, rpc_bind="127.0.0.1", p2p_bind="127.0.0.1", sign_from_level=word))


def _initialised(directory, word=1):
    """A data directory as `init` leaves it for the validator of a new
    chain: with the word of its operator, `--sign-from-level 1`, without
    which a validator signs nothing. `word=None` is `init` alone. Returns
    that directory, the genesis file and the key file."""
    genesis, key = _files(directory)
    assert _init(genesis, directory / "node", word) == 0
    return directory / "node", genesis, key


def _row(node, table, where, value, text):
    """Rewrite one row of the database, or remove it when `text` is None."""
    conn = sqlite3.connect(str(node / "kern.sqlite"), isolation_level=None)
    try:
        if text is None:
            assert conn.execute(f"DELETE FROM {table} WHERE {where} = ?", (value,)).rowcount == 1
        else:
            assert conn.execute(f"UPDATE {table} SET json = ? WHERE {where} = ?", (text, value)).rowcount == 1
    finally:
        conn.close()


def _settled(node):
    """Bring the write-ahead log into the database file and remove the
    working files of SQLite: the file then holds the whole database."""
    conn = sqlite3.connect(str(node / "kern.sqlite"), isolation_level=None)
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()
    for name in ("kern.sqlite-wal", "kern.sqlite-shm"):
        if (node / name).exists():
            (node / name).unlink()


def _refusal_of(node):
    """What the node says of this directory when it does not start on it."""
    with pytest.raises(RuntimeError) as refusal:
        storage = Storage(str(node))
        try:
            load_chain(storage)
        finally:
            storage.close()
    assert type(refusal.value) is kern.storage.Refusal
    return str(refusal.value)


def _one_line(said, words):
    """`said` is one line of the error output: `error:`, then `words`."""
    assert said.out == ""
    assert said.err.startswith(f"error: {words}"), said.err
    assert said.err.endswith("\n") and said.err.count("\n") == 1 and "Traceback" not in said.err


# ---------------------------------------------------------------------------
# 1. `start` says a refusal of the data directory as `init` does
# ---------------------------------------------------------------------------

DAMAGED = [
    ("state", "key", "chain_head", None, "the data directory does not hold the note of the head of its stored chain"),
    ("state", "key", "head_level", '"zero"', "the note of the level of the stored snapshot cannot be read (TypeError)"),
    ("state", "key", "head", '{"balances": ', "the stored snapshot cannot be read (not_canonical at the value itself"),
    ("state", "key", "head", "[]", "the stored snapshot cannot be read (wrong_type at the value itself: an object)"),
    ("state", "key", "head", None, "the data directory holds blocks up to level 0 and no state"),
    ("blocks", "level", 0, "{not json", "the genesis stored at level 0 cannot be read"),
]


@pytest.mark.parametrize("table, where, value, text, words", DAMAGED,
                         ids=[f"{value}={text}" for _, _, value, text, _ in DAMAGED])
def test_start_says_a_refusal_of_the_data_directory_on_one_line(tmp_path, capsys, table, where, value, text, words):
    """A refusal of what the data directory holds is one line after
    `error:`, the one `load_chain` gives."""
    node, _, key = _initialised(tmp_path)
    _row(node, table, where, value, text)
    refusal = _refusal_of(node)
    assert refusal.startswith(words)
    capsys.readouterr()

    assert _start(node, key) == 1
    said = capsys.readouterr()
    _one_line(said, words)
    assert said.err == f"error: {refusal}\n"


def test_start_says_the_refusal_of_another_format_as_init_says_it(tmp_path, capsys):
    node, genesis, key = _initialised(tmp_path)
    conn = sqlite3.connect(str(node / "kern.sqlite"), isolation_level=None)
    conn.execute("PRAGMA user_version = 0")
    conn.close()
    capsys.readouterr()

    assert _start(node, key) == 1
    by_start = capsys.readouterr()
    assert _init(genesis, node) == 1
    by_init = capsys.readouterr()
    assert by_start.err == by_init.err == f"error: {kern.storage.other_format(0)}\n"
    assert by_start.out == by_init.out == ""


def test_start_closes_the_storage_of_a_directory_it_refuses(tmp_path, capsys, monkeypatch):
    node, _, key = _initialised(tmp_path)
    _row(node, "state", "key", "head", "[]")
    closed, close = [], Storage.close
    monkeypatch.setattr(Storage, "close", lambda storage: (closed.append(storage), close(storage))[1])

    assert _start(node, key) == 1
    assert len(closed) == 1


NOT_INITIALISED = "error: data-dir not initialized; run `init` first\n"


def test_start_on_a_directory_that_does_not_exist_makes_nothing_and_names_it(tmp_path, capsys):
    """A path that is mistyped leaves nothing behind, and the line names
    it: neither the directory nor one above it is made."""
    asked = tmp_path / "above" / "nodde"
    assert _start(asked) == 1
    said = capsys.readouterr()
    assert said.err == f"error: there is no data-dir at {asked}; run `init` first\n" and said.out == ""
    assert list(tmp_path.iterdir()) == []


def test_start_on_a_directory_without_a_database_says_so_and_makes_nothing_in_it(tmp_path, capsys):
    (tmp_path / "node").mkdir()
    (tmp_path / "node" / "notes.txt").write_text("kept", encoding="utf-8")
    assert _start(tmp_path / "node") == 1
    said = capsys.readouterr()
    assert said.err == NOT_INITIALISED and said.out == ""
    assert [path.name for path in (tmp_path / "node").iterdir()] == ["notes.txt"]


def test_start_on_a_database_that_holds_no_block_says_that_it_is_not_initialised(tmp_path, capsys):
    """What a process that stops before the end of `init` leaves."""
    Storage(str(tmp_path / "node")).close()
    assert _start(tmp_path / "node") == 1
    said = capsys.readouterr()
    assert said.err == NOT_INITIALISED and said.out == ""


def test_control_start_says_what_is_wrong_with_a_directory_that_is_a_file(tmp_path, capsys):
    """It is not a directory that lacks its `init`: the storage says what is
    wrong with it."""
    (tmp_path / "file").write_text("", encoding="utf-8")
    assert _start(tmp_path / "file") == 1
    said = capsys.readouterr()
    _one_line(said, f"the data directory {tmp_path / 'file'} cannot be used (")
    assert "run `init` first" not in said.err


def test_init_on_an_initialised_directory_says_so_as_every_refusal(tmp_path, capsys):
    node, genesis, _ = _initialised(tmp_path)
    capsys.readouterr()
    assert _init(genesis, node) == 1
    said = capsys.readouterr()
    assert said.err == "error: data-dir already initialized at level 0\n" and said.out == ""


def test_start_closes_the_storage_of_a_directory_that_is_not_initialised(tmp_path, capsys, monkeypatch):
    closed, close = [], Storage.close
    monkeypatch.setattr(Storage, "close", lambda storage: (closed.append(storage), close(storage))[1])
    Storage(str(tmp_path / "node")).close()
    closed.clear()
    assert _start(tmp_path / "node") == 1
    assert len(closed) == 1 and capsys.readouterr().err == NOT_INITIALISED


def test_init_closes_the_storage_of_a_directory_that_is_initialised(tmp_path, capsys, monkeypatch):
    node, genesis, _ = _initialised(tmp_path)
    closed, close = [], Storage.close
    monkeypatch.setattr(Storage, "close", lambda storage: (closed.append(storage), close(storage))[1])
    capsys.readouterr()
    assert _init(genesis, node) == 1
    assert len(closed) == 1 and capsys.readouterr().err == "error: data-dir already initialized at level 0\n"


@pytest.mark.parametrize("where", ["Storage", "load_chain"])
@pytest.mark.parametrize("defect", [RuntimeError("a defect"), RecursionError("a defect"), KeyError("a defect")])
def test_control_an_error_that_is_not_a_refusal_keeps_its_trace(tmp_path, capsys, monkeypatch, defect, where):
    """What `start` does not turn into one line: an error that is not a
    refusal is a defect of the node, and the operator must see where it
    comes from. A RuntimeError is not a refusal, and neither is the
    RecursionError that is one of its kinds."""
    node, _, key = _initialised(tmp_path)

    def broken(*arguments, **more):
        raise defect

    monkeypatch.setattr(kern.node, where, broken)
    with pytest.raises(type(defect)) as raised:
        _start(node, key)
    assert raised.value is defect


def test_init_does_not_say_as_a_refusal_an_error_that_is_not_one(tmp_path, capsys, monkeypatch):
    """`init` prints a refusal after `error:`, and nothing else that way."""
    genesis, _ = _files(tmp_path)
    defect = RuntimeError("a defect")

    def broken(*arguments, **more):
        raise defect

    monkeypatch.setattr(kern.node, "Storage", broken)
    with pytest.raises(RuntimeError) as raised:
        _init(genesis, tmp_path / "node")
    assert raised.value is defect and capsys.readouterr().err == ""


# ---------------------------------------------------------------------------
# 2. A database file that SQLite refuses, and a directory that cannot be used
# ---------------------------------------------------------------------------

def _not_a_database(node):
    _settled(node)
    (node / "kern.sqlite").write_bytes(b"this is not a database\n" * 400)


def _cut_short(node):
    _settled(node)
    whole = (node / "kern.sqlite").read_bytes()
    (node / "kern.sqlite").write_bytes(whole[:len(whole) // 2])


def _a_directory(node):
    _settled(node)
    (node / "kern.sqlite").unlink()
    (node / "kern.sqlite").mkdir()


SQLITE = "SQLite refuses the database of the data directory ("
SQLITE_END = ("the file is not a database, it is damaged, the node may not write it, or another process holds it. "
              "The node does not start on it, and repairs nothing in it: free the file, or give the node the "
              "right to write it; and otherwise synchronise the node again from its peers, or restore a copy of "
              "its data directory.\n")


@pytest.mark.parametrize("damage", [_not_a_database, _cut_short, _a_directory])
def test_start_and_init_say_on_one_line_that_sqlite_refuses_the_database(tmp_path, capsys, damage):
    """The words of SQLite are in the refusal, and no test holds them: they
    are not the same on every system."""
    node, genesis, key = _initialised(tmp_path)
    damage(node)
    capsys.readouterr()

    assert _start(node, key) == 1
    by_start = capsys.readouterr()
    _one_line(by_start, SQLITE)
    assert by_start.err.endswith("): " + SQLITE_END)
    assert _init(genesis, node) == 1
    by_init = capsys.readouterr()
    _one_line(by_init, SQLITE)
    assert by_init.err.endswith("): " + SQLITE_END)


def test_start_says_on_one_line_that_another_process_holds_the_database(tmp_path, capsys):
    """A connection that holds the whole database, as a process that
    locked it does: SQLite waits five seconds, then refuses."""
    node, _, key = _initialised(tmp_path)
    holder = sqlite3.connect(str(node / "kern.sqlite"), isolation_level=None)
    holder.execute("PRAGMA locking_mode=EXCLUSIVE")
    holder.execute("BEGIN EXCLUSIVE")
    capsys.readouterr()
    try:
        assert _start(node, key) == 1
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    _one_line(capsys.readouterr(), SQLITE)


@pytest.mark.parametrize("command", ["start", "init"])
def test_what_sqlite_refuses_once_the_database_is_open_is_said_on_one_line_too(tmp_path, capsys, monkeypatch, command):
    node, genesis, key = _initialised(tmp_path)
    closed, close = [], Storage.close
    monkeypatch.setattr(Storage, "close", lambda storage: (closed.append(storage), close(storage))[1])

    def broken(storage):
        raise sqlite3.DatabaseError("database disk image is malformed")

    monkeypatch.setattr(Storage, "head_level", broken)
    capsys.readouterr()
    assert (_start(node, key) if command == "start" else _init(genesis, node)) == 1
    said = capsys.readouterr()
    assert said.err == "error: " + SQLITE + "database disk image is malformed): " + SQLITE_END and said.out == ""
    assert len(closed) == 1


@pytest.mark.parametrize("write", ["note_format", "save_state", "save_block"])
def test_init_says_on_one_line_that_sqlite_refuses_what_it_writes(tmp_path, capsys, monkeypatch, write):
    """`init` writes the format number, the state, then the genesis at
    level 0. A database that opens and that the node may not write, or a
    disk that is full, is said on one line. What a refused `init` wrote
    holds no block, and `init` takes the directory again."""
    genesis, _ = _files(tmp_path)
    closed, close = [], Storage.close

    def broken(storage, *arguments, **more):
        raise sqlite3.OperationalError("attempt to write a readonly database")

    with monkeypatch.context() as patch:
        patch.setattr(Storage, "close", lambda storage: (closed.append(storage), close(storage))[1])
        patch.setattr(Storage, write, broken)
        assert _init(genesis, tmp_path / "node") == 1
    said = capsys.readouterr()
    assert said.err == "error: " + SQLITE + "attempt to write a readonly database): " + SQLITE_END and said.out == ""
    assert len(closed) == 1

    assert _init(genesis, tmp_path / "node") == 0
    assert capsys.readouterr().out.startswith(f"Initialized node at {tmp_path / 'node'}\n")
    storage = Storage(str(tmp_path / "node"))
    try:
        assert load_chain(storage).height == 0
    finally:
        storage.close()


def test_load_chain_refuses_what_sqlite_cannot_read_of_the_stored_blocks(tmp_path, monkeypatch):
    """SQLite reads the pages of a table when the rows are asked for: a
    database that opens can still hold a page it cannot read."""
    node, _, _ = _initialised(tmp_path)

    def broken(storage):
        raise sqlite3.DatabaseError("database disk image is malformed")
        yield

    monkeypatch.setattr(Storage, "iter_block_rows", broken)
    refusal = _refusal_of(node)
    assert refusal == (SQLITE + "database disk image is malformed): " + SQLITE_END).rstrip("\n")


@pytest.mark.parametrize("command", ["start", "init"])
def test_a_data_directory_that_is_a_file_is_refused_on_one_line(tmp_path, capsys, command):
    """The words of the system are in the refusal: they are read here from
    the system itself."""
    genesis, key = _files(tmp_path)
    (tmp_path / "node").write_text("not a directory", encoding="utf-8")
    with pytest.raises(OSError) as of_the_system:
        os.makedirs(str(tmp_path / "node"), exist_ok=True)
    capsys.readouterr()

    assert (_start(tmp_path / "node", key) if command == "start" else _init(genesis, tmp_path / "node")) == 1
    said = capsys.readouterr()
    assert said.out == "" and said.err == (
        f"error: the data directory {tmp_path / 'node'} cannot be used ({of_the_system.value}). The node does not "
        "start: give `--data-dir` the path of a directory the node may write in.\n")
    assert (tmp_path / "node").read_text(encoding="utf-8") == "not a directory"


def test_the_storage_closes_what_it_opened_of_a_file_sqlite_refuses(tmp_path, monkeypatch):
    """The look opens the file, then the storage does: when SQLite
    refuses something once the storage has its connection, that
    connection is closed, so that nothing holds a file the operator
    replaces."""
    node, _, _ = _initialised(tmp_path)

    def broken(storage):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(Storage, "_migrate_mempool", broken)
    opened, connect = [], sqlite3.connect

    class Watched:
        def __init__(self, connection):
            self.connection, self.closed = connection, 0

        def close(self):
            self.closed += 1
            self.connection.close()

        def __getattr__(self, name):
            return getattr(self.connection, name)

    def watched(*arguments, **more):
        opened.append(Watched(connect(*arguments, **more)))
        return opened[-1]

    monkeypatch.setattr(sqlite3, "connect", watched)
    with pytest.raises(RuntimeError, match="SQLite refuses the database"):
        Storage(str(node))
    assert [connection.closed for connection in opened] == [1, 1]


def test_the_storage_refuses_by_a_refusal_what_it_cannot_open(tmp_path):
    node, _, _ = _initialised(tmp_path)
    _not_a_database(node)
    with pytest.raises(RuntimeError) as refusal:
        Storage(str(node))
    assert type(refusal.value) is kern.storage.Refusal and str(refusal.value).startswith(SQLITE)
    assert issubclass(kern.storage.Refusal, RuntimeError)


# ---------------------------------------------------------------------------
# 3. The key file of a validator, and the genesis file
# ---------------------------------------------------------------------------

KEY_FILES = [None, "not json", "{}", "[]", '{"seed_hex": 12}', '{"seed_hex": "zz"}', '{"seed_hex": "00ff"}', DEEP]


@pytest.mark.parametrize("text", KEY_FILES, ids=["absent", "not json", "{}", "[]", "a number", "not hexadecimal",
                                                 "two bytes", "nested without end"])
def test_start_says_on_one_line_that_it_cannot_read_the_key_file(tmp_path, capsys, monkeypatch, text):
    """A key file that is not there, that is not JSON, that holds no seed
    or holds a seed that is not one is said on one line, after the chain
    was loaded, and the storage is closed."""
    node, _, key = _initialised(tmp_path)
    if text is None:
        key.unlink()
    else:
        key.write_text(text, encoding="utf-8")
    closed, close = [], Storage.close
    monkeypatch.setattr(Storage, "close", lambda storage: (closed.append(storage), close(storage))[1])
    capsys.readouterr()

    assert _start(node, key) == 1
    _one_line(capsys.readouterr(), f"a key file of {key} cannot be read: ")
    assert len(closed) == 1


def test_start_names_what_a_key_file_lacks(tmp_path, capsys):
    node, _, key = _initialised(tmp_path)
    key.write_text('{"seed": "00"}', encoding="utf-8")
    capsys.readouterr()
    assert _start(node, key) == 1
    assert capsys.readouterr().err == f"error: a key file of {key} cannot be read: {key} holds no `seed_hex` in text\n"


GENESIS_FILES = [
    (None, "the genesis file cannot be read: "),
    ("not json", "invalid genesis: not a genesis of structure version 1: not_canonical at the value itself"),
    ("[]", "invalid genesis: not a genesis of structure version 1: wrong_type at the value itself: an object\n"),
    (DEEP, "invalid genesis: not a genesis of structure version 1: too_deep at the value itself"),
    ("mainnet", f"invalid genesis: genesis '{MAINNET}' holds value, and its validators hold keys made from public "
                "seeds: "),
]


# What a network that holds value keeps of its constants, beside the wait of a backup key: one creation and one call of
# a contract a block, the bytes they add to the contracts, and the length of an epoch. The waits are those of WAITS.
OF_VALUE = {"creations_per_block": 1, "calls_per_block": 1, "contract_bytes_per_block": 81_920, "epoch_blocks": 14_400}


def _on_the_main_network(genesis):
    """The same genesis, of a network that holds value and says so: its
    first state named for a main network, its backup keys waiting the
    value of the note, its other constants those of OF_VALUE. Its fee floor
    is on, as in every genesis of the helpers that does not turn it off."""
    state = genesis["state"]
    constants = {**state["constants"], **OF_VALUE, **WAITS}
    assert state["parameters"]["fee_floor_enabled"] is True
    return {**genesis, "holds_value": True, "state": {**state, "chain_id": MAINNET, "constants": constants}}


@pytest.mark.parametrize("text, words", GENESIS_FILES, ids=["absent", "not json", "[]", "nested without end",
                                                            "refused for a mainnet"])
def test_init_says_on_one_line_that_it_cannot_read_the_genesis_file(tmp_path, capsys, text, words):
    """And writes nothing: the genesis is read before the data directory
    is made. A genesis that names a main network and whose validators are
    the numbered identities of the tests is refused by what it is
    (kern.node.check_genesis_safety)."""
    genesis = tmp_path / "genesis.json"
    if text == "mainnet":
        genesis.write_bytes(keys.canonical_json(_on_the_main_network(node_v1.genesis(4))))
    elif text is not None:
        genesis.write_text(text, encoding="utf-8")

    assert _init(genesis, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), words)
    assert not (tmp_path / "node").exists()


def test_init_says_what_the_table_of_the_distribution_is_and_what_the_guides_do(tmp_path, capsys):
    """The genesis.json at the root of the repository has the name of a
    genesis and is a table: whoever gives it to `init` is told so, and how
    the guides have one written: the program and the two pages are there,
    and each page gives its command."""
    assert _init(ROOT / "genesis.json", tmp_path / "node") == 1
    said = capsys.readouterr()
    assert said.out == "" and said.err == (
        "error: invalid genesis: this file is the table of the planned distribution, and no node starts from it. The "
        "guides write a genesis first, with networks/devnet_bootstrap.py for a devnet (README.md) or with the genesis "
        "program for another network (docs/running-a-node.md), and give that one to `init`\n")
    assert not (tmp_path / "node").exists()
    for page, command in (("README.md", "python networks/devnet_bootstrap.py "),
                          ("docs/running-a-node.md", "python scripts/genesis_v1.py ")):
        assert page in said.err and command in (ROOT / page).read_text(encoding="utf-8")
    # A file that holds neither a genesis nor that table is refused by the rule it breaks.
    (tmp_path / "other.json").write_text('{"balances": {}, "chain_id": "x"}', encoding="utf-8")
    assert _init(tmp_path / "other.json", tmp_path / "node") == 1
    _one_line(capsys.readouterr(), "invalid genesis: not a genesis of structure version 1: ")


def test_control_a_key_file_and_a_genesis_file_that_read_start_a_node_as_before(tmp_path, capsys, monkeypatch):
    """`start` goes on to build the node: the test stops it there."""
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
    assert json.loads(key.read_text(encoding="utf-8")) == {"seed_hex": identities_v1.seed(0).hex()}
    assert built[0]["baker"].keyring.address == node_v1.validators(1)[0].address
    assert built[0]["chain"].height == 0
    built[0]["storage"].close()


# ---------------------------------------------------------------------------
# 3b. A main network made of public seeds
# ---------------------------------------------------------------------------

def test_a_main_network_whose_validators_are_identities_of_the_tests_is_refused(tmp_path):
    """Whoever reads the repository holds the keys of the numbered
    identities of the tests, whose seed is their number on 32 bytes: a
    genesis that names a main network and makes them its validators is
    refused, with the validators it names."""
    genesis = _on_the_main_network(node_v1.genesis(4))
    with pytest.raises(ValueError) as refusal:
        kern.node.check_genesis_safety(genesis)
    assert type(refusal.value) is kern.node.GenesisRefused
    named = sorted(pair.address for pair in node_v1.validators(4))
    assert str(refusal.value) == (f"genesis '{MAINNET}' holds value, and its validators hold keys made from public "
                                  f"seeds: {named}")


def _repeated(*numbers) -> list:
    """The seeds of one byte repeated 32 times."""
    return [bytes([number]) * 32 for number in numbers]


# The seeds whose addresses are looked for: those of the six placeholder accounts of the genesis.json at the root, and
# those of a devnet of four validators, its faucet and its three guardians.
OF_ADDRESSES = {"a placeholder account": _repeated(0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xB0),
                "a validator of the devnet": _repeated(1, 2, 3, 4), "the faucet of the devnet": _repeated(0xFA),
                "a guardian of the devnet": _repeated(0x9A, 0x9B, 0x9C)}


def _address(seed: bytes) -> str:
    return keys.Keypair(seed, identities_v1.NETWORK).address


def _holding(validators=(), funded=(), guardian=None) -> dict:
    """The genesis of _of_unpublished_seeds, with more validators, funded
    addresses, or a guardian."""
    constants = {**OF_VALUE, **WAITS}
    pairs = [identities_v1.fresh(), *(keys.Keypair(seed, identities_v1.NETWORK) for seed in validators)]
    state = chain_v1.first_state([(pair, chain_v1.STAKE) for pair in pairs], {address: 5 for address in funded},
                                 {}, constants)
    if guardian is not None:
        state["guardians"] = [*state["guardians"][:2], guardian]
    return {**chain_v1.genesis({**state, "chain_id": MAINNET}), "holds_value": True}


def _said_of(tmp_path, genesis) -> str | None:
    """What a node says of a genesis it reads from a file, whole: its text,
    its schema and its keys first, then the guard. None when it takes it."""
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(genesis))
    try:
        assert kern.node.load_genesis(str(path)) == genesis
    except kern.node.GenesisRefused as refusal:
        return str(refusal)
    return None


@pytest.mark.parametrize("family", OF_ADDRESSES)
def test_a_network_that_holds_value_and_funds_an_address_made_from_a_public_seed_is_refused(tmp_path, capsys, family):
    """A genesis gives no key to an account it funds, only its address: one
    made from a seed of the placeholder accounts, or of a devnet of four
    validators, is refused, with the addresses it names. `init` says so and
    writes nothing."""
    known = sorted(_address(seed) for seed in OF_ADDRESSES[family])
    genesis = _holding(funded=[*known, chain_v1.address("somebody")])
    said = f"genesis '{MAINNET}' holds value, and funds addresses made from public seeds: {known}"
    assert _said_of(tmp_path, genesis) == said
    assert _init(tmp_path / "genesis.json", tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: {said}")
    assert not (tmp_path / "node").exists()


def test_a_network_that_holds_value_and_has_a_validator_of_any_devnet_or_of_the_tests_is_refused(tmp_path, capsys):
    """A validator is looked for by its key. A devnet gives its validators
    the seeds of one byte repeated 32 times, in their order, as many as it
    has: all of them are known, up to the last, and so are the placeholder
    accounts and the numbered identities of the tests. The refusal names
    those, and not the validator that is none of them."""
    public = [*_repeated(1, 4, 5, 6, 0x5A, 0xF3, 0xFF), *(identities_v1.seed(number) for number in (0, 500, 999))]
    said = (f"genesis '{MAINNET}' holds value, and its validators hold keys made from public seeds: "
            f"{sorted(_address(seed) for seed in public)}")
    assert _said_of(tmp_path, _holding(validators=public)) == said
    assert _init(tmp_path / "genesis.json", tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: {said}")
    assert not (tmp_path / "node").exists()


# What section 9.15 of docs/api-stability.md says of the seeds the guard looks for.
LOOKED_FOR = (
    "when one of its validators holds a key made from one of the seeds below, or when the backup key of a "
    "validator, or the address of an account it funds or of one of its guardians, is the one that a seed of the "
    "placeholder accounts, or of a devnet of four validators, its faucet and its guardians, gives. The keys of the "
    "validators are looked for among those of the seeds of one byte repeated 32 times, from 1 to 255, which hold "
    "the seeds of the placeholder accounts and of a devnet of any number of validators, and those of the numbered "
    "identities of the tests, a number from 0 to 999 on 32 bytes. Among the backup keys and the addresses, neither "
    "the numbered identities nor the validators of a devnet beyond the fourth are looked for: an address is made "
    "from a backup key too, which takes long to derive. The genesis program, which is given key files, refuses as "
    "well one that holds any of these seeds. Both refuse as well a genesis whose `chain_id` holds")


@pytest.mark.parametrize("family", OF_ADDRESSES)
def test_a_network_that_holds_value_whose_validator_has_the_backup_key_of_a_public_seed_is_refused(tmp_path, family):
    """The key of the validator is its own, and nobody else's; its backup
    key is one that whoever reads the repository can sign with."""
    mine, known = identities_v1.fresh(), keys.Keypair(OF_ADDRESSES[family][-1], identities_v1.NETWORK)
    address = keys.account_address(identities_v1.NETWORK, mine.public_key, known.backup_key)
    genesis = _holding()
    [validator] = genesis["state"]["validators"]
    text = keys.canonical_json(genesis).decode("utf-8").replace(validator["address"], address)
    genesis = json.loads(text)
    genesis["state"]["keys"] = {address: [{"from": 0, "public_key": keys.public_key_text(mine.public_key),
                                           "backup_key": keys.backup_key_text(known.backup_key)}]}
    assert _said_of(tmp_path, genesis) == (f"genesis '{MAINNET}' holds value, and its validators hold backup keys made "
                                           f"from public seeds: {[address]}")


def test_the_seeds_whose_addresses_are_not_looked_for_are_the_ones_the_page_names(tmp_path):
    """The address of a seed takes long to derive, and its key does not: an
    account that is funded, or a guardian, made from a numbered identity of
    the tests or from the fifth validator of a devnet, is taken, and the
    page says so."""
    beyond = [_address(identities_v1.seed(500)), _address(*_repeated(5))]
    assert _said_of(tmp_path, _holding(funded=beyond, guardian=beyond[0])) is None
    page = (ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8")
    assert LOOKED_FOR in page


def test_a_genesis_that_gives_a_key_to_an_account_it_funds_is_no_genesis():
    """So that an account a genesis funds is looked for by its address, and
    by nothing else: the registry of a first state holds the keys of its
    validators alone."""
    validator, funded = identities_v1.fresh(), identities_v1.identity(500)
    state = chain_v1.first_state([(validator, chain_v1.STAKE)], {funded.address: 5})
    read_genesis(keys.canonical_json(chain_v1.genesis(state)))
    state["keys"][funded.address] = [{"from": 0, **chain_v1.carried(funded)}]
    with pytest.raises(kern.node.GenesisRefused, match="not a genesis of structure version 1: "):
        read_genesis(keys.canonical_json(chain_v1.genesis(state)))


def test_control_what_refuses_a_main_network_made_of_public_seeds_is_the_guard(tmp_path, monkeypatch, capsys):
    """Without the seeds it looks for, the same genesis is one `init`
    takes: nothing else refuses it. And a network of tests may use the
    identities of the tests on purpose, with a backup key that waits 400
    levels: only a genesis that says it holds value is looked at."""
    devnet = node_v1.genesis(4)
    kern.node.check_genesis_safety(devnet)
    monkeypatch.setattr(kern.node, "NUMBERED_TEST_SEEDS", 0)
    monkeypatch.setattr(kern.node, "PLACEHOLDER_SEEDS", ())
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(_on_the_main_network(devnet)))
    assert _init(path, tmp_path / "node") == 0
    assert capsys.readouterr().err == ""


@pytest.mark.parametrize("seed", [bytes([0xF3]) * 32, bytes([0x9B]) * 32], ids=["a placeholder seed",
                                                                               "a seed of the devnet"])
def test_a_network_that_holds_value_and_has_a_guardian_made_from_a_public_seed_is_refused(tmp_path, capsys, seed):
    """A guardian releases or stops the payments of the treasury: whoever
    reads the repository would sign in its place. A genesis names it by its
    address alone, which is looked for among those of the placeholder seeds
    and of the seeds of the devnet. A network of tests names whom it likes."""
    known = keys.Keypair(seed, identities_v1.NETWORK).address
    held = _of_unpublished_seeds()
    state = {**held["state"], "guardians": [*held["state"]["guardians"][:2], known]}
    genesis = {**held, "state": state}
    said = f"genesis '{MAINNET}' holds value, and its guardians are made from public seeds: {[known]}"
    with pytest.raises(kern.node.GenesisRefused) as refusal:
        kern.node.check_genesis_safety(genesis)
    assert str(refusal.value) == said
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(genesis))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: {said}")
    assert not (tmp_path / "node").exists()
    kern.node.check_genesis_safety(held)
    tests = {member: value for member, value in genesis.items() if member != "holds_value"}
    kern.node.check_genesis_safety({**tests, "state": {**state, "chain_id": chain_v1.CHAIN}})


def _of_unpublished_seeds(parameters=None) -> dict:
    """A genesis of a network that holds value and says so, its first state
    named for a main network, its backup keys waiting the value of the
    note, its other constants those of OF_VALUE, and its validator an
    identity of the reserve, which the guard does not look for: inside a
    test only."""
    constants = {**OF_VALUE, **WAITS}
    state = chain_v1.first_state([(identities_v1.fresh(), chain_v1.STAKE)], {}, parameters or {}, constants)
    return {**chain_v1.genesis({**state, "chain_id": MAINNET}), "holds_value": True}


def test_a_network_that_holds_value_and_turns_its_fee_floor_off_is_refused(tmp_path, capsys):
    """Such a network keeps its fee floor on: a node does not start from a
    genesis of a network that holds value whose fee floor is off, and
    `init` says so on one line and writes nothing."""
    genesis = _of_unpublished_seeds({"fee_floor_enabled": False})
    with pytest.raises(kern.node.GenesisRefused) as refusal:
        kern.node.check_genesis_safety(genesis)
    assert str(refusal.value) == f"genesis '{MAINNET}' holds value, and its fee floor is off"
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(genesis))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: genesis '{MAINNET}' holds value, and its fee floor is off")
    assert not (tmp_path / "node").exists()


def test_a_network_that_holds_value_and_whose_fee_floor_refuses_no_fee_is_refused(tmp_path, capsys):
    """A fee floor that is on, with its two values at 0, refuses no fee: it
    is refused as one that is off, by the node and by `init`. One value
    above 0 is a floor."""
    nothing = {"fee_floor_base": 0, "fee_floor_per_byte": 0}
    genesis = _of_unpublished_seeds(nothing)
    assert genesis["state"]["parameters"]["fee_floor_enabled"] is True
    said = f"genesis '{MAINNET}' holds value, and its fee floor of 0 mukrn and 0 per byte refuses no fee"
    with pytest.raises(kern.node.GenesisRefused) as refusal:
        kern.node.check_genesis_safety(genesis)
    assert str(refusal.value) == said
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(genesis))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: {said}")
    assert not (tmp_path / "node").exists()
    for name in nothing:
        kern.node.check_genesis_safety(_of_unpublished_seeds({**nothing, name: 1}))
    kern.node.check_genesis_safety({name: value for name, value in genesis.items() if name != "holds_value"}
                                   | {"state": {**genesis["state"], "chain_id": chain_v1.CHAIN}})


def test_a_network_that_holds_value_whose_backup_keys_wait_less_than_the_note_is_refused():
    """The wait of a backup key is what protects a network from whoever
    forges hybrid signatures (note, section 6.4): a network that holds
    value waits the value of the note at least, 1,209,600 levels."""
    held = _of_unpublished_seeds()
    for delay, refused in ((400, True), (NOTE - 1, True), (NOTE, False), (2**32 - 1, False)):
        longest = {"protocol_proposal_blocks": delay, "treasury_proposal_blocks": delay}    # a track lasts that wait
        genesis = {**held, "state": {**held["state"], "constants": {**held["state"]["constants"], **longest,
                                                                     "backup_key_delay_blocks": delay}}}
        if not refused:
            kern.node.check_genesis_safety(genesis)
            continue
        with pytest.raises(kern.node.GenesisRefused) as refusal:
            kern.node.check_genesis_safety(genesis)
        assert str(refusal.value) == (f"genesis '{MAINNET}' holds value, and its backup keys wait {delay:,} levels, "
                                      "fewer than the 1,209,600 of the note")
    assert kern.node.NOTE_BACKUP_KEY_DELAY_BLOCKS == NOTE


def test_a_network_that_holds_value_reports_an_offence_for_a_day_and_moves_its_weights_every_28_days_at_most(
        tmp_path, capsys):
    """The window of the reports is 86,400 levels at least, and a period of
    the weights 2,419,200 at most, twice the wait of the note. A network of
    tests takes others."""
    held = _of_unpublished_seeds()

    def timed(**periods: int) -> dict:
        return {**held, "state": {**held["state"], "constants": {**held["state"]["constants"], **periods}}}

    for periods in ({}, {"report_window_blocks": 86_400}, {"report_window_blocks": 2**32 - 1},
                    {"weight_period_blocks": 2_419_200}, {"weight_period_blocks": 1_224_000}):
        kern.node.check_genesis_safety(timed(**periods))
    for name, value, said in (
            ("report_window_blocks", 1, "an offence can be reported for 1 levels, fewer than 86,400"),
            ("report_window_blocks", 86_399, "an offence can be reported for 86,399 levels, fewer than 86,400"),
            ("weight_period_blocks", 2_419_201, "its weights change every 2,419,201 levels, more than 2,419,200"),
            ("weight_period_blocks", 2**32 - 1, "its weights change every 4,294,967,295 levels, more than 2,419,200")):
        with pytest.raises(kern.node.GenesisRefused) as refusal:
            kern.node.check_genesis_safety(timed(**{name: value}))
        assert str(refusal.value) == f"genesis '{MAINNET}' holds value, and {said}"
        tests = {member: given for member, given in timed(**{name: value}).items() if member != "holds_value"}
        kern.node.check_genesis_safety({**tests, "state": {**tests["state"], "chain_id": chain_v1.CHAIN}})
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(timed(report_window_blocks=86_399)))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: genesis '{MAINNET}' holds value, and an offence can be reported")
    assert not (tmp_path / "node").exists()
    assert (kern.node.LEAST_REPORT_WINDOW_BLOCKS, kern.node.MOST_WEIGHT_PERIOD_BLOCKS) == (86_400, 2 * NOTE)


def test_a_network_that_holds_value_leaves_an_emergency_86_400_levels_after_the_votes_at_least(tmp_path, capsys):
    """The time that the votes for the exit leave to whoever has to prepare
    for it (section 9.37). A network of tests takes a shorter one."""
    held = _of_unpublished_seeds()

    def leaving(delay: int) -> dict:
        return {**held, "state": {**held["state"], "constants": {**held["state"]["constants"],
                                                                 "exit_delay_blocks": delay}}}

    for delay in (86_400, 2**32 - 1):
        kern.node.check_genesis_safety(leaving(delay))
    for delay in (1, 86_399):
        with pytest.raises(kern.node.GenesisRefused) as refusal:
            kern.node.check_genesis_safety(leaving(delay))
        assert str(refusal.value) == (f"genesis '{MAINNET}' holds value, and it would leave an emergency {delay:,} "
                                      "levels after the votes for the exit, fewer than 86,400")
    tests = {name: value for name, value in leaving(1).items() if name != "holds_value"}
    kern.node.check_genesis_safety({**tests, "state": {**tests["state"], "chain_id": chain_v1.CHAIN}})
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(leaving(86_399)))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: genesis '{MAINNET}' holds value, and it would leave an emergency")
    assert not (tmp_path / "node").exists()
    assert kern.node.LEAST_EXIT_DELAY_BLOCKS == 86_400


def test_a_network_that_holds_value_refuses_a_governance_track_shorter_than_the_wait(tmp_path, capsys):
    """What one track of the governance decides takes, from the block of its
    proposal to the end of its last vote, the wait of a backup key at least:
    a proposal that comes once votes can be forged is activated or paid in
    no less time than a backup key that a forged rotation names takes to
    count (section 9.15). The wait of a payment counts for nothing: the
    first guardian releases it from the block after the vote on. A network
    of tests takes shorter ones."""
    held = _of_unpublished_seeds()

    def governed(**periods: int) -> dict:
        return {**held, "state": {**held["state"], "constants": {**held["state"]["constants"], **periods}}}

    kern.node.check_genesis_safety(held)
    tracks = {"protocol": ("proposal", "exploration", "cooldown", "adoption"),
              "treasury": ("proposal", "vote")}
    for track, phases in tracks.items():
        names = [f"{track}_{phase}_blocks" for phase in phases]
        assert sum(held["state"]["constants"][name] for name in names) == NOTE
        for name in names:                                  # each phase of the track counts, and the whole alone
            short = governed(**{name: held["state"]["constants"][name] - 1})
            with pytest.raises(kern.node.GenesisRefused) as refusal:
                kern.node.check_genesis_safety(short)
            assert str(refusal.value) == (f"genesis '{MAINNET}' holds value, and a proposal of its {track} track is "
                                          "decided in 1,209,599 levels, fewer than the 1,209,600 its backup keys wait")
            tests = {member: given for member, given in short.items() if member != "holds_value"}
            kern.node.check_genesis_safety({**tests, "state": {**tests["state"], "chain_id": chain_v1.CHAIN}})
        kern.node.check_genesis_safety(governed(**{name: 1 for name in names[1:]}, **{names[0]: NOTE}))
    # The genesis whose payment waits long, and is decided in two levels.
    with pytest.raises(kern.node.GenesisRefused) as refusal:
        kern.node.check_genesis_safety(governed(treasury_proposal_blocks=1, treasury_vote_blocks=1,
                                                treasury_release_blocks=NOTE - 2))
    assert str(refusal.value) == (f"genesis '{MAINNET}' holds value, and a proposal of its treasury track is decided in "
                                  "2 levels, fewer than the 1,209,600 its backup keys wait")
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(short))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: genesis '{MAINNET}' holds value, and a proposal of its treasury")
    assert not (tmp_path / "node").exists()


def test_a_network_that_holds_value_dates_a_first_proposal_10_to_300_seconds_behind(tmp_path, capsys):
    """How far behind the clock of a validator a first proposal may be
    dated: on a network that holds value, 10 seconds at least and 300 at
    most. A network of tests takes another."""
    held = _of_unpublished_seeds()

    def dated(behind: int) -> dict:
        return {**held, "state": {**held["state"], "constants": {**held["state"]["constants"],
                                                                 "behind_seconds": behind}}}

    for behind in (10, 30, 300):
        kern.node.check_genesis_safety(dated(behind))
    for behind in (1, 9, 301, 2**32 - 1):
        with pytest.raises(kern.node.GenesisRefused) as refusal:
            kern.node.check_genesis_safety(dated(behind))
        assert str(refusal.value) == (f"genesis '{MAINNET}' holds value, and its validators vote for a first proposal "
                                      f"dated up to {behind:,} seconds behind their clock, which is not within 10 "
                                      "and 300")
    tests = {name: value for name, value in dated(9).items() if name != "holds_value"}
    kern.node.check_genesis_safety({**tests, "state": {**tests["state"], "chain_id": chain_v1.CHAIN}})
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(dated(301)))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: genesis '{MAINNET}' holds value, and its validators vote for")
    assert not (tmp_path / "node").exists()


@pytest.mark.parametrize("track", ["protocol", "treasury"])
def test_a_network_that_holds_value_asks_a_bond_for_a_proposal(tmp_path, capsys, track):
    """A validator submits a proposal without a fee (section 9.16): its bond
    alone bounds how many it submits. The node refuses a genesis that asks
    none when it is given one and when it reads the one it stored, and the
    genesis program does not write it. A network of tests may ask none."""
    held = _of_unpublished_seeds()

    def asking(bond: int) -> dict:
        return {**held, "state": {**held["state"], "constants": {**held["state"]["constants"],
                                                                 track + "_bond": bond}}}

    said = (f"genesis '{MAINNET}' holds value, and a proposal of its {track} track holds no bond, though a validator "
            "submits it without a fee")
    kern.node.check_genesis_safety(asking(1))
    with pytest.raises(kern.node.GenesisRefused) as refusal:
        kern.node.check_genesis_safety(asking(0))
    assert str(refusal.value) == said
    with pytest.raises(genesis_v1.Refused) as unwritten:
        genesis_v1._refuse_what_a_network_that_holds_value_refuses(asking(0), [])
    assert said in str(unwritten.value)
    tests = {name: value for name, value in asking(0).items() if name != "holds_value"}
    kern.node.check_genesis_safety({**tests, "state": {**tests["state"], "chain_id": chain_v1.CHAIN}})
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(asking(0)))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: {said}")
    assert not (tmp_path / "node").exists()


@pytest.mark.parametrize("name, what", [("creations_per_block", "creations"), ("calls_per_block", "calls")])
def test_a_network_that_holds_value_has_one_creation_and_one_call_a_block_at_most(tmp_path, capsys, name, what):
    """The cost of a block to a node is measured with one creation and one
    call of a contract: a network that holds value takes no more of either,
    whoever wrote its genesis. A network of tests takes what it is given."""
    held = _of_unpublished_seeds()

    def bounded(most: int) -> dict:
        return {**held, "state": {**held["state"], "constants": {**held["state"]["constants"], name: most}}}

    kern.node.check_genesis_safety(bounded(1))
    for most in (2, 1_024, 2**32 - 1):
        with pytest.raises(kern.node.GenesisRefused) as refusal:
            kern.node.check_genesis_safety(bounded(most))
        assert str(refusal.value) == (f"genesis '{MAINNET}' holds value, and its blocks hold up to {most:,} {what} of "
                                      "contracts, more than the 1 whose cost to a node is measured")
    tests = {member: value for member, value in bounded(2**32 - 1).items() if member != "holds_value"}
    kern.node.check_genesis_safety({**tests, "state": {**tests["state"], "chain_id": chain_v1.CHAIN}})
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(bounded(2)))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: genesis '{MAINNET}' holds value, and its blocks hold up to 2 ")
    assert not (tmp_path / "node").exists()


@pytest.mark.parametrize("name, kept, refused, words", [
    ("contract_bytes_per_block", (1, 81_920), (81_921, 1_048_576, 2**32 - 1),
     "its blocks add up to {:,} bytes to the contracts of the state, more than 81,920"),
    ("epoch_blocks", (14_400, 1_209_600), (1, 120, 14_399), "its epochs last {:,} levels, fewer than 14,400"),
])
def test_a_network_that_holds_value_bounds_what_a_block_adds_and_the_length_of_an_epoch(tmp_path, capsys, name, kept,
                                                                                        refused, words):
    """The most bytes a block adds to the contracts, and the fewest levels of
    an epoch: a network that holds value keeps both, whoever wrote its
    genesis. A network of tests takes what it is given. The period of the
    weights is the shortest one of that epoch, and two of them pass before
    a delegation that has stopped weighing is released."""
    held = _of_unpublished_seeds()

    def given(value: int) -> dict:
        constants = {**held["state"]["constants"], name: value}
        epoch = constants["epoch_blocks"]
        period = (NOTE + epoch + epoch - 1) // epoch * epoch
        constants.update(weight_period_blocks=period, delegation_unbonding_blocks=2 * period)
        return {**held, "state": {**held["state"], "constants": constants}}

    for value in kept:
        kern.node.check_genesis_safety(given(value))
    for value in refused:
        with pytest.raises(kern.node.GenesisRefused) as refusal:
            kern.node.check_genesis_safety(given(value))
        assert str(refusal.value) == f"genesis '{MAINNET}' holds value, and " + words.format(value)
        tests = {member: found for member, found in given(value).items() if member != "holds_value"}
        kern.node.check_genesis_safety({**tests, "state": {**tests["state"], "chain_id": chain_v1.CHAIN}})
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(given(refused[-1])))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: genesis '{MAINNET}' holds value, and {words[:15]}")
    assert not (tmp_path / "node").exists()


@pytest.mark.parametrize("holds_value", [True, False], ids=["it holds value", "it does not say so"])
def test_a_node_says_at_start_whether_its_genesis_says_it_holds_value(tmp_path, monkeypatch, caplog, holds_value):
    """One line of the operator's log, at each start: the genesis says that
    its network holds value, and the guards of such a network ran on it, or
    it does not say so, and they did not."""
    genesis = _of_unpublished_seeds() if holds_value else node_v1.genesis(1)
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(genesis))
    assert _init(path, tmp_path / "node") == 0

    class Built(Exception):
        pass

    def node_of(**arguments):
        arguments["storage"].close()
        raise Built()

    monkeypatch.setattr(kern.node, "Node", node_of)
    with caplog.at_level(logging.INFO, "kern.node"), pytest.raises(Built):
        _start(tmp_path / "node")
    said = [record.getMessage() for record in caplog.records if "holds value" in record.getMessage()]
    kept = "the genesis says that its network holds value: it keeps the guards of such a network"
    not_asked = ("the genesis does not say that its network holds value: the guards of such a network are not asked "
                 "of it")
    assert said == [kept if holds_value else not_asked]


def test_a_genesis_that_names_a_main_network_and_does_not_say_it_holds_value_is_refused(tmp_path, capsys):
    """A main network holds value: a genesis whose `chain_id` holds
    `mainnet` says so, or the node does not start from it, whatever else
    it holds. Under another name, the same genesis without the member is a
    network of tests, which the guard does not look at."""
    held = _of_unpublished_seeds()
    unsaid = {name: value for name, value in held.items() if name != "holds_value"}
    with pytest.raises(kern.node.GenesisRefused) as refusal:
        kern.node.check_genesis_safety(unsaid)
    assert str(refusal.value) == (f"genesis '{MAINNET}' names a main network, and does not say that it holds value: "
                                  "a main network holds value, and its genesis says so by holds_value")
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(unsaid))
    assert _init(path, tmp_path / "node") == 1
    _one_line(capsys.readouterr(), f"invalid genesis: genesis '{MAINNET}' names a main network, and does not say")
    assert not (tmp_path / "node").exists()
    kern.node.check_genesis_safety({**unsaid, "state": {**unsaid["state"], "chain_id": chain_v1.CHAIN}})


def test_control_a_network_that_holds_value_and_keeps_what_it_must_starts(tmp_path, capsys):
    """Its fee floor on, its backup keys waiting the value of the note, a
    validator of a seed nobody published: `init` takes the genesis, and
    the node keeps the member it reads."""
    genesis = _of_unpublished_seeds()
    kern.node.check_genesis_safety(genesis)
    path = tmp_path / "genesis.json"
    path.write_bytes(keys.canonical_json(genesis))
    assert _init(path, tmp_path / "node") == 0
    assert capsys.readouterr().err == ""
    assert kern.node.load_genesis(str(path))["holds_value"] is True


def test_start_refuses_a_stored_genesis_that_names_a_main_network_made_of_public_seeds(tmp_path, capsys):
    """The genesis stored at level 0 is read again at each start, as a node
    reads a genesis: a data directory whose genesis was replaced by a
    genesis of a main network made of public seeds does not start, and the
    node says why on one line."""
    node, _, key = _initialised(tmp_path)
    genesis = _on_the_main_network(node_v1.genesis(1))
    first = kern.state.first_header(genesis)
    conn = sqlite3.connect(str(node / "kern.sqlite"), isolation_level=None)
    text = keys.canonical_json(genesis)
    conn.execute("UPDATE blocks SET json = ?, size = ?, hash = ? WHERE level = 0",
                 (text.decode("utf-8"), len(text), node_v1.block_hash(first)))
    conn.close()
    capsys.readouterr()

    assert _start(node, key) == 1
    _one_line(capsys.readouterr(), f"the genesis stored at level 0 cannot be read (genesis '{MAINNET}' holds "
                                   "value, and its validators hold keys made from public seeds: ")


# ---------------------------------------------------------------------------
# 4. From outside the process, where a trace is seen
# ---------------------------------------------------------------------------

def _process(*words):
    return subprocess.run([sys.executable, "-m", "kern.node", *words], capture_output=True, text=True, timeout=120,
                          env=dict(os.environ, PYTHONPATH=str(ROOT)))


def test_a_node_process_that_does_not_start_ends_with_one_line_and_the_code_1(tmp_path):
    node, _, key = _initialised(tmp_path)
    _row(node, "state", "key", "head", "[]")

    done = _process("start", "--data-dir", str(node), "--baker-key", str(key))
    assert done.returncode == 1 and done.stdout == ""
    lines = done.stderr.splitlines()
    assert len(lines) == 1 and lines[0].startswith("error: the stored snapshot cannot be read (wrong_type at the "
                                                   "value itself: an object): ")
    assert "Traceback" not in done.stderr


def test_an_init_process_that_cannot_read_its_genesis_ends_with_one_line_and_the_code_1(tmp_path):
    done = _process("init", "--genesis", str(tmp_path / "absent.json"), "--data-dir", str(tmp_path / "node"))
    assert done.returncode == 1 and done.stdout == ""
    lines = done.stderr.splitlines()
    assert len(lines) == 1 and lines[0].startswith("error: the genesis file cannot be read: ")
    assert not (tmp_path / "node").exists()


# ---------------------------------------------------------------------------
# 5. The pages say it
# ---------------------------------------------------------------------------

def test_the_pages_say_what_a_node_says_when_it_does_not_start():
    guide = " ".join((ROOT / "docs" / "running-a-node.md").read_text(encoding="utf-8").split())
    assert "**When a node does not start**" in guide
    assert ("`init` and `start` say why on one line of the error output, and end with the code 1. After `error:`, "
            "the line says what is wrong and what to do about it: a data directory the node does not start on, a "
            "database file that SQLite refuses, a key file or a genesis file that cannot be read.") in guide
    assert ("Two lines come without `error:`: `start` on a data directory that is not initialised, and `init` on "
            "one that already is.") in guide
    assert "A trace of the interpreter is not such a message: it is a defect of the node" in guide
    page = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    persistence = " ".join(page.split("## Persistence")[1].split("\n## ")[0].split())
    assert ("`start` and `init` say such a refusal on one line, after `error:`, and end with the code 1; so they "
            "do of a database file that SQLite refuses to open, to read or to write.") in persistence
    coverage = " ".join(page.split("## Test coverage")[1].split("\n## ")[0].split())
    assert ("`tests/test_start_refusals.py` pins what `init` and `start` say when they do not start a node: a "
            "refusal of the data directory, of a database file that SQLite refuses, of a key file or of a "
            "genesis file is one line after `error:` and the code 1, from inside the process and from outside "
            "it, and an error that is not a refusal keeps its trace.") in coverage
