# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node that restarts is on the state of its chain, or it does not start.

The node keeps a snapshot of its state with the level it was taken at, and
on start-up it replays the stored blocks above that level. The rules
below hold that together, on a database of format 2, which holds the
objects of structure version 1 (docs/api-stability.md, section 9).

The snapshot and its level are written at once, by one request: a node
that stops while it writes keeps the snapshot it had, or has the new one.

What the node reads back from its database is read as a text received
from outside (section 9.4): the genesis at level 0 as a node reads a
genesis, each stored block as a final block of its schema, the snapshot
as a state of its schema (section 9.12). A row that is not what the node
writes stops the node by a refusal, whatever makes it so.

The stored blocks are checked first, as a chain of headers, read one at
a time and not kept: every level from 0 to the head is there, stored
under its own level and its own hash, and each block names the one stored
before it as its parent. Then the snapshot: the level it is taken for is
not above the head of the stored chain, and the snapshot has the state
root of the header of the block of that level. The block of level 0
commits to the first state (section 9.15), and a snapshot of level 0 also
has the state root `init` noted.

The blocks under the snapshot are bound to the head by those hashes, by
the note of the head and by the state root of the snapshot, and they are
not applied again. Of a node stopped cleanly, whose snapshot is at its
head, the signature of the header of the head and every signature of its
certificate are verified with the key the registry of the snapshot holds
for their signer at that level (section 9.14); the quorum of that
certificate is not counted, since the validators of the state it was
judged on are not kept. A head dated more than ten seconds ahead of the
clock of the machine stops the start.

A replayed block is checked as a block received from a peer is, with the
quorum of its certificate on the state before it, and the clock of the
machine: the state it leaves has the state root of its header.

The node writes three notes with what it stores: the level of its
snapshot, the state root of the state `init` wrote, and the head of its
stored chain. A database that lacks one of them is refused. `init` writes
a format number in the header of the database file, outside its tables:
a database with another number, or none, was written by a node of
another version, and the node does not read it.
"""
from __future__ import annotations

import asyncio
import copy
import hashlib
import inspect
import json
import re
import shutil
import sqlite3
import sys
import types
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
import kern.nesting
import kern.node
import kern.state
import kern.storage
import kern.transition
import node_v1
from kern import keys, schemas
from kern.node import Node, load_chain
from kern.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
INTERVAL = node_v1.INTERVAL     # a snapshot every four levels
FORMAT = 2                      # the format number `init` writes in the header of the database file
NETWORK = identities_v1.NETWORK
NOTES = {                       # the three notes of a database, and what a refusal calls each of them
    "head_level": "the level of its snapshot",
    "first_state_root": "the state root that `init` notes",
    "chain_head": "the head of its stored chain",
}


# ---------------------------------------------------------------------------
# A chain on disk, and a node that stops
# ---------------------------------------------------------------------------

def _build(directory, levels, *, rewards=True, last_snapshot=True, count=1):
    """`levels` blocks of one transfer each, stored as the node stores them
    (tests/node_v1.py). Returns the storage, still open, and what was built."""
    built = node_v1.stored(directory, levels, count=count, rewards=rewards, last_snapshot=last_snapshot)
    return built.storage, built


def _restart(directory):
    """What a node does when it starts on this directory."""
    return node_v1.restart(directory)


def _format(storage):
    """The format number in the header of the database file."""
    return storage.conn.execute("PRAGMA user_version").fetchone()[0]


def _note_format(storage, number=FORMAT):
    """Write the format number as `init` writes it, or another one."""
    storage.conn.execute(f"PRAGMA user_version = {int(number)}")


def _note_level(directory, level):
    """Write `level` beside the stored snapshot, whatever its state is the
    state of: what two separate requests could leave."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    storage.conn.execute(
        "INSERT OR REPLACE INTO state(key, json) VALUES ('head_level', ?)",
        (json.dumps(level),),
    )
    storage.close()


def _forget(directory, *names):
    """Remove notes from the table `state` and leave everything else: what
    a database that lost them holds."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    for name in names:
        assert name in NOTES
        storage.conn.execute("DELETE FROM state WHERE key = ?", (name,))
    assert storage.load_state() is not None and _format(storage) == FORMAT
    storage.close()


def _note_the_root_of_the_stored_state(directory):
    """Rewrite the state root that `init` noted with the root of the
    snapshot the database holds now: a hand that changes the state of
    level 0 can change its note as well."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    snapshot = storage.load_state()
    storage.save_state(snapshot, storage.load_state_level(), first_root=node_v1.root(snapshot))
    storage.close()


def _change_a_balance(directory):
    """Move one unit of the stored snapshot from the first validator to the
    recipient, and leave the snapshot under the level it was under: a state
    of its schema, whose supply is still the sum of what it holds, and which
    is not the state of its level."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    snapshot = storage.load_state()
    payer = node_v1.validators(1)[0].address
    snapshot["balances"][payer] -= 1
    snapshot["balances"][node_v1.RECIPIENT] = snapshot["balances"].get(node_v1.RECIPIENT, 0) + 1
    storage.save_state(snapshot, storage.load_state_level())
    storage.close()


def _initialised(directory):
    """A data directory as `init` leaves it, for a genesis of one validator.
    Returns that directory and the validator."""
    made = node_v1.initialised(directory)
    return made.node, made.validators[0]


class _Stopped(Exception):
    """The node stops here."""


class _StopsAfter:
    """A connection that lets a number of requests through and stops the
    node on the next one. The rows given to `executemany` count one by one:
    that is how this connection commits them."""

    def __init__(self, connection, requests):
        self._connection = connection
        self._left = requests

    def execute(self, *args, **kwargs):
        if self._left == 0:
            raise _Stopped()
        self._left -= 1
        return self._connection.execute(*args, **kwargs)

    def executemany(self, sql, rows):
        for row in rows:
            self.execute(sql, row)

    def __getattr__(self, name):
        return getattr(self._connection, name)


def _stop_while_saving(storage, state, level, requests):
    """Write the snapshot of `level`, and stop the node after `requests` of
    the requests the write takes. The connection is closed without a
    commit: what a transaction had not committed is lost, as it is when the
    process dies. Returns True when the write had ended before the stop."""
    connection = storage.conn
    storage.conn = _StopsAfter(connection, requests)
    try:
        assert storage.maybe_save_state(state, level) is True
        return True
    except _Stopped:
        return False
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# 1. The snapshot and its level are written at once
# ---------------------------------------------------------------------------

def test_a_node_stopped_while_it_writes_a_snapshot_restarts_on_the_state_of_its_chain(tmp_path):
    """Whatever number of requests of the write went through before the
    stop, the restart is on the state of the chain: the snapshot of level
    8 and its level are one request."""
    for requests in range(16):
        directory = tmp_path / f"stopped-after-{requests}"
        storage, built = _build(directory, 8, last_snapshot=False)
        assert storage.load_state_level() == 4
        ended = _stop_while_saving(storage, dict(built.chain.state), 8, requests)

        restarted = _restart(directory)
        assert restarted.height == 8, requests
        assert node_v1.root(restarted.state) == node_v1.root(built.chain.state), requests
        assert restarted.state["total_supply"] == built.chain.state["total_supply"], requests
        if ended:
            break
    else:
        pytest.fail("the write of a snapshot takes more than 15 requests")
    assert requests >= 1        # a stop before the write, and the write


# ---------------------------------------------------------------------------
# 2. The snapshot is checked before anything is replayed
# ---------------------------------------------------------------------------

def test_restart_refuses_a_snapshot_of_the_head_that_is_not_the_state_of_the_head(tmp_path):
    """A snapshot taken at the head has no block above it: nothing is
    replayed, and the snapshot is compared with the header of the head."""
    storage, _ = _build(tmp_path, 8)
    assert storage.load_state_level() == 8 == storage.head_level()
    storage.close()
    _change_a_balance(tmp_path)

    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert "the stored snapshot is taken for the state of level 8" in message
    assert "it does not have the state root of the header of block 8" in message
    assert "the stored snapshot and the stored blocks do not agree" in message
    assert "The node does not start on that state" in message


@pytest.mark.parametrize("levels", [1, 3, 10])
def test_restart_refuses_it_after_a_clean_stop(tmp_path, levels):
    """A node that is stopped writes its snapshot at its head, whatever the
    level: after every clean stop the restart replays nothing."""
    storage, built = _build(tmp_path, levels)
    storage.save_state(dict(built.chain.state), built.chain.height)      # what the node does when it is stopped
    assert storage.load_state_level() == levels == storage.head_level()
    storage.close()
    _change_a_balance(tmp_path)

    with pytest.raises(RuntimeError, match=f"taken for the state of level {levels}, and it does not have "
                                           f"the state root of the header of block {levels}:"):
        _restart(tmp_path)


def test_restart_refuses_the_snapshot_of_an_earlier_level_noted_at_the_head(tmp_path):
    """The state of level 8 under the number 10: nothing would be replayed,
    and it is not the state of block 10."""
    storage, _ = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    storage.close()
    _note_level(tmp_path, 10)

    with pytest.raises(RuntimeError, match="taken for the state of level 10, and it does not have "
                                           "the state root of the header of block 10"):
        _restart(tmp_path)


@pytest.mark.parametrize("noted", [9, 12, 2**40])
def test_restart_refuses_a_snapshot_noted_above_the_head(tmp_path, noted):
    """The database says it holds the state of a block it does not hold: a
    snapshot above the head can be compared with nothing."""
    storage, _ = _build(tmp_path, 8)
    assert storage.head_level() == 8
    storage.close()
    _note_level(tmp_path, noted)

    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert (f"the stored snapshot is taken for the state of level {noted}, "
            "above the head of the stored chain, level 8") in message
    assert "The node does not start on that state" in message


def test_restart_refuses_a_database_that_holds_blocks_and_no_snapshot(tmp_path):
    storage, _ = _build(tmp_path, 8)
    storage.conn.execute("DELETE FROM state")
    assert storage.load_state() is None and storage.load_state_level() == -1
    storage.close()

    with pytest.raises(RuntimeError, match="holds blocks up to level 8 and no state"):
        _restart(tmp_path)


def test_restart_refuses_a_database_without_the_block_of_its_snapshot(tmp_path):
    """The snapshot of level 8 cannot be compared with a block that is not
    there: the chain has a hole."""
    storage, _ = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    storage.conn.execute("DELETE FROM blocks WHERE level = 8")
    storage.close()

    with pytest.raises(RuntimeError, match="missing block at level 8"):
        _restart(tmp_path)


def test_restart_refuses_a_snapshot_noted_at_another_level(tmp_path):
    """The state of level 8, noted 4: it is not the state of block 4, and
    the node stops before it replays block 5 on it."""
    storage, _ = _build(tmp_path, 8)
    assert storage.load_state_level() == 8
    storage.close()
    _note_level(tmp_path, 4)

    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert "the stored snapshot is taken for the state of level 4" in message
    assert "it does not have the state root of the header of block 4" in message
    assert "replay" not in message


def test_restart_refuses_a_snapshot_whose_state_is_not_the_state_of_its_level(tmp_path):
    """The level is right and one balance is not. Blocks 9 and 10 are above
    the snapshot, and neither is replayed: the snapshot is refused first."""
    storage, _ = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    storage.close()
    _change_a_balance(tmp_path)

    with pytest.raises(RuntimeError, match="taken for the state of level 8, and it does not have "
                                           "the state root of the header of block 8"):
        _restart(tmp_path)


def test_restart_refuses_a_snapshot_noted_at_another_level_when_its_blocks_mint_nothing(tmp_path):
    """Without rewards, the state of level 8 noted 4 is still not the state
    of level 4: a state names its level (section 9.12), and the snapshot is
    compared with the header of the block of the level it is noted for."""
    storage, built = _build(tmp_path, 8, rewards=False)
    assert built.chain.state["total_supply"] == built.links[0]["state"]["total_supply"]      # nothing was minted
    storage.close()
    _note_level(tmp_path, 4)

    with pytest.raises(RuntimeError, match="taken for the state of level 4, and it does not have "
                                           "the state root of the header of block 4"):
        _restart(tmp_path)


# ---------------------------------------------------------------------------
# 3. A replayed block is checked as a received block is
# ---------------------------------------------------------------------------

def _stored(storage, level):
    text = storage.conn.execute("SELECT json FROM blocks WHERE level = ?", (level,)).fetchone()[0]
    return json.loads(text)


def _store(storage, level, value, *, under_its_hash):
    """Put `value` at the row of `level`, as its canonical JSON. With
    `under_its_hash` the hash of the row is the hash of the block the row
    now holds."""
    text = keys.canonical_json(value)
    if under_its_hash:
        storage.conn.execute("UPDATE blocks SET json = ?, size = ?, hash = ? WHERE level = ?",
                             (text.decode("utf-8"), len(text), node_v1.block_hash(value["block"]["header"]), level))
    else:
        storage.conn.execute("UPDATE blocks SET json = ?, size = ? WHERE level = ?",
                             (text.decode("utf-8"), len(text), level))


def _signed(header, signer):
    """The header, signed by `signer` in the context `kern.header`."""
    unsigned = {name: value for name, value in header.items() if name != "signature"}
    return {**unsigned, "signature": schemas.sign_header(signer, unsigned)}


def _certified(final, pairs, signers={}):
    """The final block with the certificate of these validators for its
    block, as it is now: its signatures are those of their keys, unless
    `signers` names another key for an address."""
    return {"block": final["block"], "certificate": chain_v1.certificate(final["block"], pairs, signers=signers)}


def _changed(final, pairs, *, sign=True):
    """The final block with one second more in its header: the header
    signed again by its proposer unless `sign` is false, and a certificate
    of the validators for that block. A block of that level, and not the
    block the next one was built on."""
    header = {**final["block"]["header"], "timestamp": final["block"]["header"]["timestamp"] + 1}
    if sign:
        header = _signed(header, pairs[0])
    return _certified({"block": {**final["block"], "header": header}}, pairs)


def _declare_another_state(storage, level, pairs):
    """Store for `level` a block whose header declares another state root.
    It is signed by its proposer, certified by the validators and stored
    under its own hash: a block of the stored chain in everything but the
    state it announces."""
    final = _stored(storage, level)
    header = _signed({**final["block"]["header"], "state_root": "00" * keys.HASH_BYTES}, pairs[0])
    changed = _certified({"block": {**final["block"], "header": header}}, pairs)
    _store(storage, level, changed, under_its_hash=True)
    return changed


def test_restart_refuses_a_stored_block_that_does_not_leave_the_state_of_its_header(tmp_path):
    """Every replayed block is checked, not the first one alone: block 9
    leaves the state of its header, and the header stored for block 10
    declares another state."""
    storage, built = _build(tmp_path, 10)
    _declare_another_state(storage, 10, built.validators)
    storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'",
                         (json.dumps({"level": 10, "hash": storage.stored_hash(10)}),))
    storage.close()

    with pytest.raises(RuntimeError, match="replay of block 10 from the snapshot of level 8") as refusal:
        _restart(tmp_path)
    assert "wrong_state_root" in str(refusal.value)


def test_restart_refuses_a_replayed_block_whose_certificate_lost_its_quorum(tmp_path):
    """Block 9 is stored with a certificate of two validators of four, and
    block 10 with its own: no node takes block 9 from a peer, and the
    replay takes it no more."""
    storage, built = _build(tmp_path, 10, count=4)
    final = _stored(storage, 9)
    assert len(final["certificate"]["signatures"]) == 3            # the smallest certificate of four validators
    final["certificate"]["signatures"].pop(sorted(final["certificate"]["signatures"])[0])
    _store(storage, 9, final, under_its_hash=False)
    storage.close()

    with pytest.raises(RuntimeError, match="replay of block 9 from the snapshot of level 8") as refusal:
        _restart(tmp_path)
    assert "no_quorum" in str(refusal.value)


def test_control_a_snapshot_of_level_0_is_checked_by_the_header_of_level_0(tmp_path):
    """The block of level 0 commits to the first state (section 9.15): a
    snapshot of level 0 with one balance changed, and the note of `init`
    rewritten with it, is not the state of that block."""
    storage, _ = _build(tmp_path, 3)
    assert storage.load_state_level() == 0 and storage.head_level() == 3
    storage.close()
    _change_a_balance(tmp_path)
    _note_the_root_of_the_stored_state(tmp_path)

    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert ("the stored snapshot is taken for the state of level 0, and it does not have the state root of the "
            "header of block 0") in message
    assert "The node does not start on that state" in message


def test_control_a_state_noted_0_is_refused_even_when_its_blocks_mint_nothing(tmp_path):
    """The state of level 3, noted 0 with its root, without rewards: the
    header of level 0 commits to another state."""
    storage, built = _build(tmp_path, 3, rewards=False)
    storage.save_state(dict(built.chain.state), 0, first_root=node_v1.root(built.chain.state))
    storage.close()

    with pytest.raises(RuntimeError, match="taken for the state of level 0, and it does not have the state root "
                                           "of the header of block 0"):
        _restart(tmp_path)


# ---------------------------------------------------------------------------
# 4. Controls: what was right stays right
# ---------------------------------------------------------------------------

def test_control_every_block_of_these_chains_pays_a_reward(tmp_path):
    """What makes a block applied twice visible in the tests above."""
    storage, built = _build(tmp_path / "rewards", 8)
    storage.close()
    first = built.links[0]["state"]
    assert built.chain.state["total_supply"] > first["total_supply"]
    assert built.chain.state["balances"][node_v1.RECIPIENT] == 8 * node_v1.AMOUNT

    storage, built = _build(tmp_path / "none", 8, rewards=False)
    storage.close()
    assert built.chain.state["total_supply"] == built.links[0]["state"]["total_supply"]   # nothing is minted


def test_control_a_node_stopped_after_its_last_snapshot_replays_up_to_the_state_of_its_chain(tmp_path):
    """Levels 9 and 10 are stored as blocks only: the restart replays them,
    with their rewards, and every one of them leaves the state of its header."""
    storage, built = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == 10
    assert node_v1.root(restarted.state) == node_v1.root(built.chain.state)
    assert restarted.state["total_supply"] == built.chain.state["total_supply"]
    assert restarted.head_hash == built.chain.head_hash


@pytest.mark.parametrize("levels", [1, 3, 10])
def test_control_a_clean_stop_leaves_nothing_to_replay(tmp_path, levels):
    storage, built = _build(tmp_path, levels)
    storage.save_state(dict(built.chain.state), built.chain.height)      # what the node does when it is stopped
    assert storage.load_state_level() == levels == storage.head_level()
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == levels
    assert node_v1.root(restarted.state) == node_v1.root(built.chain.state)


def test_control_a_snapshot_is_read_back_with_its_level(tmp_path):
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert storage.load_state() is None and storage.load_state_level() == -1
    storage.save_state({"balances": {"kn1a": 5}}, 12)
    assert storage.load_state() == {"balances": {"kn1a": 5}}
    assert storage.state_text() == b'{"balances":{"kn1a":5}}'               # its canonical JSON
    assert storage.load_state_level() == 12
    # The next snapshot replaces both, and nothing else is kept.
    assert storage.maybe_save_state({"balances": {"kn1a": 6}}, 28) is True
    assert storage.load_state() == {"balances": {"kn1a": 6}}
    assert storage.load_state_level() == 28
    assert sorted(row[0] for row in storage.conn.execute("SELECT key FROM state")) == ["head", "head_level"]
    # A level that is not due a snapshot writes nothing.
    assert storage.maybe_save_state({"balances": {"kn1a": 7}}, 29) is False
    assert storage.load_state_level() == 28
    storage.close()


def test_control_a_snapshot_taken_at_the_head_starts_the_node(tmp_path):
    """Level 8 is due a snapshot: the node that stops there replays nothing,
    and its snapshot has the state root of the header of block 8."""
    storage, built = _build(tmp_path, 8)
    assert storage.load_state_level() == 8 == storage.head_level()
    assert node_v1.root(storage.load_state()) == built.chain.head["state_root"]
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == 8
    assert node_v1.root(restarted.state) == node_v1.root(built.chain.state)


def test_control_a_new_node_starts_on_the_first_state_its_block_of_level_0_commits_to(tmp_path):
    """The first state is given, not computed (section 9.15): `init` writes
    the state of the genesis, and the block of level 0 commits to it."""
    directory, validator = _initialised(tmp_path)
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    assert storage.load_state_level() == 0 == storage.head_level()
    written = storage.load_state()
    genesis = storage.get_block_by_level(0)
    storage.close()
    assert written == genesis["state"]
    assert node_v1.root(written) == kern.state.first_header(genesis)["state_root"]

    restarted = _restart(directory)
    assert restarted.height == 0
    assert restarted.state == written


def test_control_a_new_node_replays_its_first_blocks_from_level_0(tmp_path):
    """Three blocks above the snapshot `init` wrote: each one is replayed
    and leaves the state of its header."""
    storage, built = _build(tmp_path, 3)
    assert storage.load_state_level() == 0 and storage.head_level() == 3
    storage.close()
    assert built.chain.state["total_supply"] > built.links[0]["state"]["total_supply"]   # every block minted

    restarted = _restart(tmp_path)
    assert restarted.height == 3
    assert node_v1.root(restarted.state) == node_v1.root(built.chain.state)
    assert restarted.state["balances"][node_v1.RECIPIENT] == 3 * node_v1.AMOUNT


# ---------------------------------------------------------------------------
# 5. The stored blocks are one chain of headers
# ---------------------------------------------------------------------------

def _served(directory, lo, hi):
    """The levels a node gives a peer that asks for `lo` to `hi`."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    try:
        return [b["block"]["header"]["level"]
                for b in Node._get_blocks(types.SimpleNamespace(storage=storage), lo, hi)]
    finally:
        storage.close()


def test_restart_refuses_a_database_with_a_block_missing_under_its_snapshot(tmp_path):
    """A chain without its block 4 serves a peer that asks for the levels 1
    to 10 the levels 1, 2 and 3: the node does not start on it."""
    storage, _ = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    storage.conn.execute("DELETE FROM blocks WHERE level = 4")
    storage.close()
    assert _served(tmp_path, 1, 10) == [1, 2, 3]

    with pytest.raises(RuntimeError, match="missing block at level 4") as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert "the stored blocks are not one chain from level 0 to the head" in message
    assert "The node does not start on them" in message


@pytest.mark.parametrize("level", [1, 5, 9])             # under the snapshot of level 8, and above it
def test_restart_refuses_a_stored_block_whose_header_was_changed(tmp_path, level):
    """One second more in a stored header, certified again for that block
    and left under the hash of its row: the block is not the block of that
    hash."""
    storage, built = _build(tmp_path, 10)
    _store(storage, level, _changed(_stored(storage, level), built.validators), under_its_hash=False)
    storage.close()

    with pytest.raises(RuntimeError, match=f"the block stored at level {level} is not stored under its own level "
                                           "and its own hash"):
        _restart(tmp_path)


def test_restart_refuses_a_stored_header_above_the_snapshot_whose_signature_another_key_made(tmp_path):
    """The signature of a header is the one part of a block that its hash
    leaves out (section 9.7): replaced by a signature that another key
    made, the block keeps its hash, its certificate and its child. Above
    the snapshot, the replay refuses the signature."""
    storage, _ = _build(tmp_path, 10)
    final = _stored(storage, 9)
    final["block"]["header"] = _signed(final["block"]["header"], identities_v1.fresh())
    _store(storage, 9, final, under_its_hash=True)
    storage.close()

    with pytest.raises(RuntimeError, match=r"replay of block 9 from the snapshot of level 8 is refused "
                                           r"\(wrong_header_signature\)"):
        _restart(tmp_path)


@pytest.mark.parametrize("what, level", [("header", 1), ("header", 5), ("certificate", 3)])
def test_control_a_signature_under_the_snapshot_and_under_the_head_is_not_verified_at_start(tmp_path, what, level):
    """What a restart does not verify. A block under the snapshot, and not
    its head, is bound to the head by the hashes of the stored chain, each
    block naming the one before it, by the note of the head and by the
    state root of the snapshot; its signatures are what none of these
    binds, and they are not verified again at each start. A signature
    replaced by one that another key made, the block under its own hash,
    starts the node: a peer that is served that block verifies it, and
    refuses it."""
    storage, built = _build(tmp_path, 10)
    final = _stored(storage, level)
    if what == "header":
        final["block"]["header"] = _signed(final["block"]["header"], identities_v1.fresh())
    else:
        final = _certified(final, built.validators, signers={built.validators[0].address: identities_v1.fresh()})
    schemas.check("final block", final, NETWORK)
    _store(storage, level, final, under_its_hash=True)
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == 10 and restarted.head_hash == built.chain.head_hash


def test_restart_refuses_the_head_of_a_node_stopped_cleanly_when_its_signature_does_not_hold(tmp_path):
    """The one block that only its signature can refuse. Its header carries
    a signature that another key made, which the hash of the block leaves
    out (section 9.7): the block is stored under its own hash, its
    certificate is the one of that block, no block comes after it to name
    another parent, and the node was stopped cleanly, so that nothing is
    replayed. The registry of the snapshot refuses the signature."""
    storage, built = _build(tmp_path, 8)
    assert storage.load_state_level() == storage.head_level() == 8
    final = _stored(storage, 8)
    final["block"]["header"] = _signed(final["block"]["header"], identities_v1.fresh())
    assert node_v1.block_hash(final["block"]["header"]) == built.chain.head_hash
    schemas.check("final block", final, NETWORK)
    _store(storage, 8, final, under_its_hash=True)
    storage.close()

    with pytest.raises(RuntimeError, match="the header of the stored block 8 carries a signature that does not hold"):
        _restart(tmp_path)


def test_restart_refuses_the_certificate_of_the_head_of_a_node_stopped_cleanly_when_a_signature_does_not_hold(
        tmp_path):
    """A certificate of the head whose signature, under the address of its
    validator, was made by another key: the form of the final block holds,
    nothing is replayed, and the registry of the snapshot refuses the
    signature."""
    storage, built = _build(tmp_path, 8)
    assert storage.load_state_level() == storage.head_level() == 8
    final = _certified(_stored(storage, 8), built.validators,
                       signers={built.validators[0].address: identities_v1.fresh()})
    schemas.check("final block", final, NETWORK)
    _store(storage, 8, final, under_its_hash=True)
    storage.close()

    with pytest.raises(RuntimeError, match="the certificate of the stored block 8 carries a signature of "
                                           f"{built.validators[0].address} that does not hold"):
        _restart(tmp_path)


def test_restart_refuses_a_stored_block_that_is_not_the_parent_of_the_next(tmp_path):
    """Block 5 stored again with another timestamp, signed by its proposer,
    certified, and under its own hash: a block of that level, and not the
    block that block 6 was built on."""
    storage, built = _build(tmp_path, 10)
    _store(storage, 5, _changed(_stored(storage, 5), built.validators), under_its_hash=True)
    storage.close()

    with pytest.raises(RuntimeError, match="the stored block 6 does not name the stored block 5 as its parent"):
        _restart(tmp_path)


@pytest.mark.parametrize("level", [5, 9])
def test_restart_refuses_a_stored_block_without_the_transactions_of_its_header(tmp_path, level):
    """The roots of a header commit to the transactions of its block, and
    the form of a final block holds them (section 9.7)."""
    storage, _ = _build(tmp_path, 10)
    final = _stored(storage, level)
    assert len(final["block"]["transactions"]) == 1
    final["block"]["transactions"] = []
    _store(storage, level, final, under_its_hash=False)
    storage.close()

    with pytest.raises(RuntimeError, match=re.escape(f"the stored block of level {level} cannot be read (inconsistent "
                                                     "at block.header.txs_root: not the root of the identifiers)")):
        _restart(tmp_path)


@pytest.mark.parametrize("under_its_hash", [False, True])
def test_restart_refuses_a_block_stored_at_the_row_of_another_level(tmp_path, under_its_hash):
    """A block of level 4 at the row of level 5: block 4 itself, left under
    the hash of the row, or another block of level 4, signed by its
    proposer and stored under its own hash."""
    storage, built = _build(tmp_path, 10)
    final = _stored(storage, 4)
    if under_its_hash:
        final = _changed(final, built.validators)
    _store(storage, 5, final, under_its_hash=under_its_hash)
    storage.close()

    with pytest.raises(RuntimeError,
                       match="the block stored at level 5 is not stored under its own level and its own hash"):
        _restart(tmp_path)


@pytest.mark.parametrize("level, text", [(5, "{not json"), (5, "{}"), (5, "[]"), (5, "null"), (9, "{not json")])
def test_restart_refuses_a_row_it_cannot_read_as_it_refuses_the_others(tmp_path, level, text):
    """A row that is not a final block of its schema is refused by a
    refusal that says what to do."""
    storage, _ = _build(tmp_path, 10)
    storage.conn.execute("UPDATE blocks SET json = ? WHERE level = ?", (text, level))
    storage.close()

    with pytest.raises(RuntimeError, match=f"the stored block of level {level} cannot be read") as refusal:
        _restart(tmp_path)
    assert "The node does not start on them" in str(refusal.value)


@pytest.mark.parametrize("level", [5, 9])
def test_restart_refuses_a_stored_block_that_is_not_its_canonical_json(tmp_path, level):
    """A stored block is read as a text received from outside (section 9.4):
    the same block written with spaces is not its canonical encoding."""
    storage, _ = _build(tmp_path, 10)
    storage.conn.execute("UPDATE blocks SET json = ? WHERE level = ?", (json.dumps(_stored(storage, level)), level))
    storage.close()

    with pytest.raises(RuntimeError, match=re.escape(f"the stored block of level {level} cannot be read "
                                                     "(not_canonical at the value itself")):
        _restart(tmp_path)


def test_restart_refuses_a_database_that_holds_a_genesis_and_no_state(tmp_path):
    """What `init` would leave if it were stopped between its two writes
    in the other order: a genesis and no state."""
    directory, _ = _initialised(tmp_path)
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    storage.conn.execute("DELETE FROM state")
    assert storage.head_level() == 0 and storage.load_state() is None
    storage.close()

    with pytest.raises(RuntimeError, match="holds blocks up to level 0 and no state") as refusal:
        _restart(directory)
    message = str(refusal.value)
    assert "The node does not start on an empty state" in message
    assert "remove the data directory and run `init` again" in message


def test_control_the_quorum_of_a_block_under_the_snapshot_is_not_counted(tmp_path):
    """What a restart does not check. Whether two thirds of the stake
    endorsed a block is read against the validators of the state the block
    was applied to, and under the snapshot that state is not kept: block 5
    with a certificate of two validators of four, each signature holding,
    starts the node, and block 9 with such a certificate does not."""
    for level, starts in ((5, True), (9, False)):
        directory = tmp_path / str(level)
        storage, built = _build(directory, 10, count=4)
        final = _stored(storage, level)
        final["certificate"]["signatures"].pop(sorted(final["certificate"]["signatures"])[0])
        _store(storage, level, final, under_its_hash=False)
        storage.close()
        if starts:
            assert _restart(directory).height == 10
        else:
            with pytest.raises(RuntimeError, match=f"replay of block {level} from the snapshot of level 8 is refused "
                                                   r"\(no_quorum\)"):
                _restart(directory)


@pytest.mark.parametrize("level", [5, 8, 9, 10])
def test_the_signature_of_a_transaction_is_held_by_the_witness_root_of_its_block(tmp_path, level):
    """The witness root of a header commits to the signatures of the
    transactions of its block (section 9.7): a stored block whose transfer
    carries the signature of another transfer is not that block, under the
    snapshot as above it."""
    storage, _ = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    final = _stored(storage, level)
    other = _stored(storage, level - 1)["block"]["transactions"][0]["signature"]
    assert final["block"]["transactions"][0]["signature"] != other
    final["block"]["transactions"][0]["signature"] = other
    _store(storage, level, final, under_its_hash=False)
    storage.close()

    with pytest.raises(RuntimeError, match=re.escape(f"the stored block of level {level} cannot be read (inconsistent "
                                                     "at block.header.witness_root")):
        _restart(tmp_path)


def test_control_a_peer_is_served_every_level_of_a_database_that_starts(tmp_path):
    storage, built = _build(tmp_path, 10)
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == 10 and restarted.head_hash == built.chain.head_hash
    assert _served(tmp_path, 1, 10) == list(range(1, 11))


@pytest.mark.parametrize("levels", [None, 3])
def test_control_a_database_without_its_block_of_level_0_is_not_initialised(tmp_path, levels):
    """A directory that holds nothing, and one whose genesis is gone."""
    if levels is None:
        storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    else:
        storage, _ = _build(tmp_path, levels)
        storage.conn.execute("DELETE FROM blocks WHERE level = 0")
    storage.close()

    with pytest.raises(RuntimeError, match="storage has no genesis block; run `init` first"):
        _restart(tmp_path)


def test_a_missing_block_is_said_before_a_note_that_lacks(tmp_path):
    """The stored blocks are read before the notes: of a database that lost
    a block and a note, the node says the block."""
    storage, _ = _build(tmp_path, 8)
    storage.conn.execute("DELETE FROM blocks WHERE level = 3")
    storage.close()
    _forget(tmp_path, "head_level")

    with pytest.raises(RuntimeError, match="missing block at level 3"):
        _restart(tmp_path)


@pytest.mark.parametrize("text", ["{not json", "[]", '{"state": {}}'])
def test_restart_refuses_a_genesis_it_cannot_read_at_level_0(tmp_path, text):
    """The genesis at level 0 is read as a node reads a genesis
    (kern.ledger.read_genesis): what is not one is refused by a refusal,
    which says what to do when an earlier version wrote it."""
    storage, _ = _build(tmp_path, 3)
    storage.conn.execute("UPDATE blocks SET json = ? WHERE level = 0", (text,))
    storage.close()

    with pytest.raises(RuntimeError, match="the genesis stored at level 0 cannot be read") as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert "its network starts again from a new genesis: run `init` with that one on a new directory" in \
        str(refusal.value)


def test_restart_refuses_a_genesis_stored_under_another_hash(tmp_path):
    storage, _ = _build(tmp_path, 3)
    storage.conn.execute("UPDATE blocks SET hash = ? WHERE level = 0", ("00" * keys.HASH_BYTES,))
    storage.close()

    with pytest.raises(RuntimeError, match="the block stored at level 0 is not stored under its own level and its "
                                           "own hash"):
        _restart(tmp_path)


# ---------------------------------------------------------------------------
# 6. The page says the rules
# ---------------------------------------------------------------------------

def test_the_page_says_how_a_snapshot_is_written_and_what_a_restart_checks():
    page = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    persistence = " ".join(page.split("## Persistence")[1].split("\n## ")[0].split())
    assert "A snapshot and its level are written by one request" in persistence
    assert ("Then the stored blocks, as a chain of headers: every level from 0 to the head is there, "
            "stored under its own level and its own hash, and from level 1 on it is a final block of its "
            "schema, whose two roots are those of the transactions stored with it, and names the stored "
            "block of the level before as its parent.") in persistence
    assert "A database that holds blocks and no state is refused." in persistence
    assert ("Then the snapshot: the level it is taken for is not above the head of the stored chain, "
            "and the snapshot has the state root of the header of the block of that level.") in persistence
    assert ("A node that was stopped cleanly wrote its snapshot at its head and has nothing to replay: its "
            "head is read against the clock, and the signature of its header and those of its certificate "
            "are verified with the keys the snapshot holds.") in persistence
    assert f"The number is {kern.storage.STORAGE_FORMAT}: a database of that format holds" in persistence
    assert ("Then every block it replays, checked as a received block is, with the quorum that "
            "endorsed it: the state it leaves has the state root of its header.") in persistence
    assert ("What a restart does not check: a block it does not replay is not applied again. The "
            "signatures of its transactions, the turn of its proposer and the quorum that endorsed it "
            "were checked when the node took the block, and are not checked again.") in persistence
    assert ("`init` writes the state, then the genesis block: a stored block is what says that a data "
            "directory is initialised, and a process that stops between the two writes leaves a "
            "directory that `init` takes again.") in persistence
    assert "through `apply_block`" not in persistence
    assert ("A snapshot of level 0 is the state `init` wrote: it has the state root that `init` noted "
            "with it, and the first block replayed above it checks it as well.") in persistence
    assert "When the stored blocks, the snapshot or a replayed block fail their check" in persistence
    assert "the node does not start" in persistence
    assert "Legacy databases" not in persistence
    assert "load as-is" not in persistence
    coverage = " ".join(page.split("## Test coverage")[1].split("\n## ")[0].split())
    assert ("`tests/test_snapshot_restart.py` pins the nine rules of persistence: a node stopped while "
            "it writes a snapshot restarts on the state of its chain, a restart refuses stored blocks "
            "that are not one chain of headers, it refuses a snapshot above level 0 that is not the "
            "state of its level, it refuses a replayed block that no node would take from a peer, it "
            "refuses a stored chain whose last block is not the head the node noted, it refuses a "
            "state of level 0 that is not the one `init` wrote, it refuses a data directory that a "
            "node of another version wrote, before anything is written in it, it refuses a database "
            "that lost one of its three notes, and it refuses a note or a snapshot that is not what "
            "the node writes.") in coverage


# ---------------------------------------------------------------------------
# The head the node noted, and the state `init` wrote
# ---------------------------------------------------------------------------

def _head_note(storage):
    row = storage.conn.execute("SELECT json FROM state WHERE key = 'chain_head'").fetchone()
    return json.loads(row[0]) if row else None


@pytest.mark.parametrize("removed", [[10], [9, 10]])
def test_restart_refuses_a_stored_chain_that_lost_its_last_blocks(tmp_path, removed):
    """With block 10 removed, the highest stored block is block 9; the head
    the node noted is still block 10."""
    storage, _ = _build(tmp_path, 10)
    for level in removed:
        storage.conn.execute("DELETE FROM blocks WHERE level = ?", (level,))
    storage.close()
    with pytest.raises(RuntimeError, match="noted block 10 as the head of its stored chain") as refusal:
        _restart(tmp_path)
    assert f"the last stored block is block {removed[0] - 1}" in str(refusal.value)
    assert ("the stored blocks are not one chain from level 0 to the head. The node does not start on "
            "them; synchronise it again from its peers, or restore a copy") in str(refusal.value)


@pytest.mark.parametrize("note", ["not a note", "[]", '{"level": 3}', '{"level": "three", "hash": "00"}'])
def test_restart_refuses_a_head_note_it_cannot_read(tmp_path, note):
    """A note that is not a level and a hash stops the node by the refusal
    of the others, and not by an error of the interpreter."""
    storage, _ = _build(tmp_path, 3)
    storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'", (note,))
    storage.close()
    with pytest.raises(RuntimeError, match="the note of the head of the stored chain cannot be read"):
        _restart(tmp_path)


def test_control_a_chain_cut_under_its_snapshot_is_refused_for_its_snapshot(tmp_path):
    """Cut down to a level under its snapshot, the stored chain is refused
    before the head note is compared."""
    storage, _ = _build(tmp_path, 10)
    for level in (8, 9, 10):
        storage.conn.execute("DELETE FROM blocks WHERE level = ?", (level,))
    storage.close()
    with pytest.raises(RuntimeError, match="above the head of the stored chain, level 7"):
        _restart(tmp_path)


def test_restart_refuses_a_head_that_is_not_the_block_the_node_noted(tmp_path):
    """The head of a node stopped cleanly, replaced by another block of
    that level that its proposer signed and the validators certified,
    stored under its own hash: every signature holds, and the snapshot is
    compared with the header of that block. The node noted another head."""
    storage, built = _build(tmp_path, 8)
    other = _changed(_stored(storage, 8), built.validators)
    _store(storage, 8, other, under_its_hash=True)
    storage.close()
    assert node_v1.block_hash(other["block"]["header"]) != built.chain.head_hash
    with pytest.raises(RuntimeError, match="noted block 8 as the head of its stored chain"):
        _restart(tmp_path)


def test_the_head_is_noted_by_the_request_that_stores_the_block(tmp_path):
    """One request stores a block and notes it as the head: a node that
    stops has both, or neither. A block stored again under the head does
    not move the note."""
    storage, built = _build(tmp_path, 3)
    head = built.chain.head_hash
    assert _head_note(storage) == {"level": 3, "hash": head}
    assert storage.load_head_mark() == (3, head)
    storage.save_block(1, node_v1.block_hash(built.finals[1]["block"]["header"]), built.finals[1])
    assert storage.load_head_mark() == (3, head)
    storage.conn.execute("DELETE FROM state WHERE key = 'chain_head'")
    connection, requests = storage.conn, []

    def execute(*arguments):
        requests.append(arguments[0])
        return connection.execute(*arguments)

    storage.conn = types.SimpleNamespace(execute=execute)
    storage.save_block(3, head, built.finals[3])
    storage.conn = connection
    assert len(requests) == 1 and storage.load_head_mark() == (3, head)
    storage.close()


@pytest.mark.parametrize("removed, left", [([10], 9), ([9, 10], 8), ([], 10)])
def test_restart_refuses_a_chain_whose_head_note_was_removed(tmp_path, removed, left):
    """A database of this format holds its head note: without it, the node
    cannot tell that it lost its last blocks."""
    storage, _ = _build(tmp_path, 10)
    storage.conn.execute("DELETE FROM state WHERE key = 'chain_head'")
    for level in removed:
        storage.conn.execute("DELETE FROM blocks WHERE level = ?", (level,))
    assert storage.head_level() == left and storage.load_head_mark() is None
    storage.close()
    with pytest.raises(RuntimeError, match="does not hold the note of the head of its stored chain"):
        _restart(tmp_path)


@pytest.mark.parametrize("change", ["emptied", "one balance"])
def test_restart_refuses_a_state_of_level_0_that_is_not_the_one_init_wrote(tmp_path, change):
    """Nothing is replayed above the block of level 0 of a node that was
    just initialised: its snapshot is compared with the state root `init`
    noted, and with the block of level 0."""
    node, _ = _initialised(tmp_path)
    if change == "emptied":
        storage = Storage(str(node), snapshot_interval=INTERVAL)
        storage.save_state({}, 0)
        storage.close()
        with pytest.raises(RuntimeError, match=re.escape("the stored snapshot cannot be read (missing_field")):
            _restart(node)
        return
    _change_a_balance(node)
    with pytest.raises(RuntimeError, match="does not have the state root that `init` noted") as refusal:
        _restart(node)
    assert "synchronise it again from its peers, or restore a copy" in str(refusal.value)


def test_init_notes_the_head_and_the_state_root_of_the_state_it_writes(tmp_path):
    node, _ = _initialised(tmp_path)
    storage = Storage(str(node), snapshot_interval=INTERVAL)
    genesis = storage.get_block_by_level(0)
    assert storage.load_first_state_root() == node_v1.root(storage.load_state())
    assert storage.load_head_mark() == (0, node_v1.block_hash(kern.state.first_header(genesis)))
    storage.close()
    chain = _restart(node)
    assert chain.height == 0 and len(chain.validators) == 1


@pytest.mark.parametrize("change", ["one balance", "nothing"])
def test_restart_refuses_a_state_of_level_0_whose_noted_root_was_removed(tmp_path, change):
    """The same for the state root that `init` notes: without that row, the
    database has lost a note."""
    node, _ = _initialised(tmp_path)
    if change == "one balance":
        _change_a_balance(node)
    storage = Storage(str(node), snapshot_interval=INTERVAL)
    storage.conn.execute("DELETE FROM state WHERE key = 'first_state_root'")
    assert storage.load_first_state_root() is None and storage.head_level() == 0
    storage.close()
    with pytest.raises(RuntimeError, match="does not hold the note of the state root that `init` notes"):
        _restart(node)


def test_the_state_root_that_init_noted_is_compared_at_level_0_alone(tmp_path):
    """A node that has stored blocks and a snapshot above level 0: the state
    root that `init` noted is the root of its first state, not of the state
    it has now."""
    storage, _ = _build(tmp_path, INTERVAL)
    assert storage.load_state_level() == INTERVAL and storage.load_first_state_root() is not None
    storage.close()
    assert _restart(tmp_path).height == INTERVAL


def test_the_page_says_what_a_node_notes_and_what_it_trusts():
    page = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    persistence = " ".join(page.split("## Persistence")[1].split("\n## ")[0].split())
    assert ("With the state, `init` notes its state root. With each block it stores, the node notes the "
            "level and the hash of that block as the head of its stored chain: one request writes the "
            "block and the note.") in persistence
    assert ("Last, the head: the last stored block is the block the node noted as its head, by its level "
            "and its hash. A stored chain that lost its last blocks is refused.") in persistence
    assert ("The snapshot is the state a node starts from, and the node trusts it: of the blocks at its "
            "level and under it, a restart checks the chain of headers, and nothing of what made them "
            "valid, the signatures of the head of a node stopped cleanly excepted. These checks hold a "
            "database that was damaged, or restored in part. They do not hold a data directory that was "
            "rewritten whole.") in persistence
    assert "starts as before" not in persistence and "has no such note" not in persistence
    assert ("The format number comes before anything else, and before the node writes anything: a data "
            "directory that has another number, or none, was written by a node of another version, or was "
            "restored from an export that does not keep the number. The node reads nothing more of it, and "
            "leaves its database as it is.") in persistence
    assert "and the node reads nothing more of it. Then" not in persistence
    assert ("A database that holds blocks and no state is refused. So is a database that lacks one of its "
            "three notes: it has lost that note, and the node does not take it for a database that an "
            "older node wrote.") in persistence
    assert ("A data directory that an earlier version of the node wrote is not migrated: that version "
            "runs it, or it is initialised again with `init` and synchronised from its "
            "peers.") in persistence


# ---------------------------------------------------------------------------
# The format number `init` writes, and the three notes of a database
# ---------------------------------------------------------------------------

LOST = [["head_level"], ["first_state_root"], ["chain_head"], ["head_level", "chain_head"],
        ["first_state_root", "chain_head"], ["head_level", "first_state_root", "chain_head"]]


@pytest.mark.parametrize("lost", LOST, ids=["+".join(names) for names in LOST])
@pytest.mark.parametrize("levels", [0, 3, 10])
def test_restart_refuses_a_database_that_lost_a_note(tmp_path, levels, lost):
    """A database of this format holds its three notes at every level: the
    node does not start, and names each note that lacks."""
    storage, _ = _build(tmp_path, levels)
    storage.close()
    _forget(tmp_path, *lost)

    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert message.startswith("the data directory does not hold the note of "
                              + ", nor of ".join(NOTES[name] for name in lost) + ". ")
    for name, words in NOTES.items():
        assert (words in message) == (name in lost)
    assert "A database of this format holds its three notes from `init` on: this one has lost one or more." in message
    assert message.endswith("The node does not start on it; synchronise it again from its peers, or restore a "
                            "copy of its data directory.")


@pytest.mark.parametrize("number, version", [(0, "an earlier"), (-3, "an earlier"), (1, "an earlier"),
                                             (3, "a later"), (2**31 - 1, "a later")])
def test_restart_refuses_a_database_of_another_format(tmp_path, number, version):
    """A database that holds every note under another format number, or
    under none: a node of another version wrote it. Number 1 is the format
    of the databases written before structure version 1, and number 0 what
    a database has when no node wrote a number in it."""
    storage, _ = _build(tmp_path, 10)
    _note_format(storage, number)
    assert all(storage.conn.execute("SELECT 1 FROM state WHERE key = ?", (name,)).fetchone() for name in NOTES)
    storage.close()

    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert message.startswith(f"the data directory has the format number {number}, and this node reads the "
                              f"format {FORMAT}: {version} version of the node wrote it")
    # A number under the one of the node is also what a database restored from an export has: an
    # export in SQL does not keep the number, and no version of the node "wrote" that database.
    restored = ", or it was restored from an export that does not keep that number. "
    assert (restored in message) == (number < FORMAT)
    assert (". The node does not start on it, and writes nothing in its database: run the version of the "
            "node that wrote it, ") in message
    assert ("restore a copy of the database file itself, or " in message) == (number < FORMAT)
    assert "initialise a new data directory with `init` and synchronise it from its peers. " in message
    assert message.endswith("The signing journal of a validator is in this data directory: keep it.")
    assert message == kern.storage.other_format(number)


UNREAD = [("head_level", text, "the level of the stored snapshot")
          for text in ("not json", '"8"', "8.5", "true", "null", "[8]", "{}")]
UNREAD += [("first_state_root", text, "the state root that `init` noted")
           for text in ("not json", "null", "12", '["00"]')]


@pytest.mark.parametrize("key, text, what", UNREAD, ids=[f"{key}={text}" for key, text, _ in UNREAD])
def test_restart_refuses_a_note_it_cannot_read(tmp_path, key, text, what):
    """A note that is not what the node writes stops the node by a refusal:
    a level written "8", 8.5 or true is not a level, and a state root
    written null is not a state root."""
    storage, _ = _build(tmp_path, 8)
    storage.conn.execute("UPDATE state SET json = ? WHERE key = ?", (text, key))
    storage.close()

    with pytest.raises(RuntimeError, match=re.escape(f"the note of {what} cannot be read (")) as refusal:
        _restart(tmp_path)
    assert str(refusal.value).endswith("): the data directory is damaged. The node does not start on it; "
                                       "synchronise it again from its peers, or restore a copy of its data "
                                       "directory.")


@pytest.mark.parametrize("level", [-1, -8])
def test_a_level_under_zero_is_no_level(tmp_path, level):
    storage, _ = _build(tmp_path, 8)
    storage.close()
    _note_level(tmp_path, level)
    with pytest.raises(RuntimeError, match="does not hold the note of the level of its snapshot"):
        _restart(tmp_path)


def test_the_format_is_read_before_anything_else_of_an_initialised_directory(tmp_path):
    """A node does not read what a node of another version stored: with a
    block that cannot be read, a missing block and no state at all, a
    database of another format is refused for its format."""
    storage, _ = _build(tmp_path, 10)
    storage.conn.execute("UPDATE blocks SET json = '{not json' WHERE level = 5")
    storage.conn.execute("DELETE FROM blocks WHERE level = 7")
    storage.conn.execute("DELETE FROM state")
    _note_format(storage, 1)
    storage.close()

    with pytest.raises(RuntimeError, match="the data directory has the format number 1"):
        _restart(tmp_path)


@pytest.mark.parametrize("number", [0, 1, FORMAT, 3])
def test_control_a_directory_without_a_block_is_not_initialised_whatever_its_format(tmp_path, number):
    """A directory that holds no block is said not to be initialised, and
    not to be of another version: `init` takes it."""
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    _note_format(storage, number)
    storage.close()

    with pytest.raises(RuntimeError, match="storage has no genesis block; run `init` first"):
        _restart(tmp_path)


def test_the_format_number_is_not_a_row_of_a_table(tmp_path):
    """The number is in the header of the database file. With every row of
    the table `state` removed it is still there: a database that lost its
    notes is not taken for one that an older node wrote, and is refused for
    what it lacks."""
    storage, _ = _build(tmp_path, 8)
    snapshot = storage.state_text()
    storage.conn.execute("DELETE FROM state")
    storage.conn.execute("DELETE FROM mempool")
    assert _format(storage) == FORMAT
    storage.close()
    with pytest.raises(RuntimeError, match="holds blocks up to level 8 and no state"):
        _restart(tmp_path)

    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert _format(storage) == FORMAT == storage.format_number()         # read back from the file
    storage.conn.execute("INSERT INTO state(key, json) VALUES ('head', ?)", (snapshot.decode("utf-8"),))
    storage.close()
    with pytest.raises(RuntimeError, match="does not hold the note of the level of its snapshot, nor of the "
                                           "state root that `init` notes, nor of the head of its stored chain"):
        _restart(tmp_path)


def test_the_storage_reads_and_writes_the_format_number(tmp_path):
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert storage.format_number() == 0 == _format(storage)             # a database no node wrote a number in
    storage.note_format()
    assert storage.format_number() == kern.storage.STORAGE_FORMAT == FORMAT == _format(storage)
    storage.note_format()
    assert storage.format_number() == FORMAT
    storage.close()
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert storage.format_number() == FORMAT
    assert [row[0] for row in storage.conn.execute("SELECT key FROM state")] == []     # no row holds it
    storage.close()


def test_init_writes_the_format_number_and_a_node_starts_on_what_it_leaves(tmp_path):
    node, _ = _initialised(tmp_path)
    storage = Storage(str(node), snapshot_interval=INTERVAL)
    assert _format(storage) == FORMAT
    assert sorted(row[0] for row in storage.conn.execute("SELECT key FROM state")) == sorted(["head", *NOTES])
    storage.close()
    assert _restart(node).height == 0


def test_a_snapshot_is_always_written_with_its_level():
    """The node gives the level of every snapshot it writes, and
    `save_state` takes none by default."""
    level = inspect.signature(Storage.save_state).parameters["level"]
    assert level.default is inspect.Parameter.empty


def test_what_a_level_holds_is_stored_as_its_canonical_json_with_its_size(tmp_path):
    """A database of format 2 holds the genesis at level 0 and the final
    blocks above it as their canonical JSON (note, section 4.3), each with
    its size, the bytes a node sends of it (section 9.8); and the snapshot
    as the canonical JSON of a state."""
    storage, built = _build(tmp_path, 3)
    rows = storage.conn.execute("SELECT level, hash, json, size FROM blocks ORDER BY level").fetchall()
    assert [row[0] for row in rows] == [0, 1, 2, 3]
    assert rows[0][2].encode("utf-8") == keys.canonical_json(built.genesis)
    for level, block_hash, text, size in rows[1:]:
        assert text.encode("utf-8") == keys.canonical_json(built.finals[level]) == storage.block_text(level)
        assert size == len(text.encode("utf-8")) == storage.block_size(level)
        assert block_hash == node_v1.block_hash(built.finals[level]["block"]["header"]) == storage.stored_hash(level)
    assert storage.load_state_level() == 0 and storage.state_text() == keys.canonical_json(built.genesis["state"])
    assert (storage.block_text(9), storage.block_size(9), storage.stored_hash(9)) == (None, None, None)
    storage.close()


def test_a_stored_block_keeps_the_smallest_certificate_that_holds_its_quorum(tmp_path):
    """What the node keeps and serves is a certificate from which no
    signature can be taken away without losing the quorum (section 9.6):
    three signatures of four validators of equal weight."""
    storage, built = _build(tmp_path, 3, count=4)
    for level in (1, 2, 3):
        stored = _stored(storage, level)["certificate"]["signatures"]
        assert len(stored) == 3 and set(stored) < set(built.links[level - 1]["certificate"]["signatures"])
    storage.close()
    assert _restart(tmp_path).height == 3


# ---------------------------------------------------------------------------
# A database of another format is left as it is, and the head note is read
# as the two others are
# ---------------------------------------------------------------------------

def _picture(directory):
    """The bytes of the database file, by their SHA-256, and the objects of
    its schema. The file is read without being written."""
    path = Path(directory) / "kern.sqlite"
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)
    try:
        objects = sorted(f"{kind} {name}" for kind, name in conn.execute("SELECT type, name FROM sqlite_master"))
    finally:
        conn.close()
    return hashlib.sha256(path.read_bytes()).hexdigest(), objects


def _as_another_version_left_it(directory, number):
    """Give the database another format number, and take out of its schema
    two objects a node of another version would not have put there: the
    trigger that notes the head, and an index of the mempool. Everything is
    brought into the database file, so that its bytes are all there is."""
    conn = sqlite3.connect(str(Path(directory) / "kern.sqlite"), isolation_level=None)
    conn.execute("DROP TRIGGER note_chain_head")
    conn.execute("DROP INDEX mempool_sender")
    conn.execute(f"PRAGMA user_version = {number}")
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.close()


@pytest.mark.parametrize("number", [0, 1, 3])
def test_a_database_of_another_format_is_refused_before_anything_is_written_in_it(tmp_path, number):
    """Opening a database applies the schema of this node, and brings its
    mempool to the columns of today: the format number is looked at first,
    and a database of another version is left as that version wrote it."""
    storage, _ = _build(tmp_path, 3)
    storage.close()
    _as_another_version_left_it(tmp_path, number)
    before = _picture(tmp_path)
    assert "trigger note_chain_head" not in before[1] and "index mempool_sender" not in before[1]

    with pytest.raises(RuntimeError, match=f"the data directory has the format number {number}, and this node "):
        _restart(tmp_path)
    assert _picture(tmp_path) == before
    with pytest.raises(RuntimeError) as refusal:
        Storage(str(tmp_path))                          # the storage itself refuses to open it
    assert str(refusal.value) == kern.storage.other_format(number)
    assert _picture(tmp_path) == before


def _files(directory):
    """The files of a data directory, by their size and their SHA-256."""
    return {p.name: (p.stat().st_size, hashlib.sha256(p.read_bytes()).hexdigest()) for p in Path(directory).iterdir()}


def test_a_database_of_another_format_keeps_the_log_a_stopped_node_left(tmp_path):
    """A node that is stopped dead leaves its last writes in the write-ahead
    log of its database, beside the file. The look reads the database
    through that log, by a connection that cannot write: the file and the
    log are the same after the refusal."""
    storage, _ = _build(tmp_path / "live", 3)
    _note_format(storage, 1)
    stopped = tmp_path / "stopped"
    stopped.mkdir()
    for name in ("kern.sqlite", "kern.sqlite-wal"):            # what a node stopped dead leaves on its disk
        shutil.copyfile(tmp_path / "live" / name, stopped / name)
    storage.close()
    before = _files(stopped)
    assert before["kern.sqlite-wal"][0] > 0

    with pytest.raises(RuntimeError) as refusal:
        Storage(str(stopped))
    assert str(refusal.value) == kern.storage.other_format(1)
    after = _files(stopped)
    assert {name: after[name] for name in before} == before
    assert set(after) - set(before) <= {"kern.sqlite-shm"}


@pytest.mark.parametrize("hold", [False, True], ids=["what reads it", "a node or `init`"])
def test_a_refused_directory_holds_the_files_it_held(tmp_path, hold):
    """No file is left beside the database of a node of another version that
    was stopped in good order: neither the two files SQLite reads a
    write-ahead log through, nor the one a directory is held through."""
    storage, _ = _build(tmp_path, 3)
    storage.close()
    _as_another_version_left_it(tmp_path, 1)
    before = _files(tmp_path)
    assert set(before) == {"kern.sqlite"}
    with pytest.raises(RuntimeError) as refusal:
        Storage(str(tmp_path), hold=hold)
    assert str(refusal.value) == kern.storage.other_format(1)
    assert _files(tmp_path) == before


def test_the_look_finds_the_database_whatever_the_name_and_the_path_of_its_directory(tmp_path, monkeypatch):
    """The look opens the database by an address. In an address `#` ends
    the path, `%41` is read as an A, and a file is named from the root: a
    data directory named with those signs, and given by a relative path as
    `--data-dir ./data/node1` gives it, is looked at all the same."""
    storage, _ = _build(tmp_path / "node 1 #2 %41", 3)
    storage.close()
    _as_another_version_left_it(tmp_path / "node 1 #2 %41", 0)
    before = _picture(tmp_path / "node 1 #2 %41")

    monkeypatch.chdir(tmp_path)
    with pytest.raises(RuntimeError) as refusal:
        Storage("node 1 #2 %41")
    assert str(refusal.value) == kern.storage.other_format(0)
    assert _picture(tmp_path / "node 1 #2 %41") == before


@pytest.mark.parametrize("file, address", [
    (PurePosixPath("/var/lib/kern/node 1/kern.sqlite"), "file:///var/lib/kern/node%201/kern.sqlite?mode=ro"),
    (PurePosixPath("/data/a#b/c?d/50%/kern.sqlite"), "file:///data/a%23b/c%3Fd/50%25/kern.sqlite?mode=ro"),
    (PureWindowsPath("C:/kern data/node1/kern.sqlite"), "file:///C:/kern%20data/node1/kern.sqlite?mode=ro"),
    (PureWindowsPath("//server/share/node1/kern.sqlite"), "file:////server/share/node1/kern.sqlite?mode=ro"),
])
def test_the_address_of_the_look_names_the_file_and_cannot_write_in_it(file, address):
    """The address of a database file, for a path of Linux, for a drive of
    Windows and for a network share. The address Python gives for a share
    names its server as an authority, and SQLite refuses an authority: the
    share keeps its two slashes behind an empty one."""
    assert kern.storage._read_only_uri(file) == address
    assert PureWindowsPath("//server/share/node1/kern.sqlite").as_uri().startswith("file://server/share/")
    with pytest.raises(sqlite3.OperationalError, match="invalid uri authority: server"):
        sqlite3.connect("file://server/share/node1/kern.sqlite?mode=ro", uri=True)


def test_init_refuses_a_data_directory_of_another_format_and_writes_nothing_in_it(tmp_path, capsys):
    """`init` says what the node says of such a directory, and leaves the
    database as it is."""
    node, _ = _initialised(tmp_path)
    _as_another_version_left_it(node, 1)
    before = _picture(node)
    capsys.readouterr()

    assert node_v1.init(tmp_path / "genesis.json", node) == 1
    said = capsys.readouterr()
    assert _picture(node) == before
    assert "already initialized" not in said.err and said.out == ""
    assert said.err == f"error: {kern.storage.other_format(1)}\n"


def test_control_a_database_of_this_format_is_given_its_schema_when_it_is_opened(tmp_path):
    """The look at the format changes nothing for a database of this node:
    its schema is applied, and what is missing from it comes back."""
    storage, _ = _build(tmp_path, 3)
    storage.close()
    _as_another_version_left_it(tmp_path, FORMAT)
    assert "trigger note_chain_head" not in _picture(tmp_path)[1]
    assert _restart(tmp_path).height == 3
    assert {"trigger note_chain_head", "index mempool_sender"} <= set(_picture(tmp_path)[1])


def test_control_a_directory_without_a_block_is_opened_whatever_its_format(tmp_path):
    """A database that holds no block is not an initialised directory: it
    is opened, and `init` takes it, whatever number it has."""
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    _note_format(storage, 1)
    storage.close()
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert _format(storage) == 1 and storage.head_level() == -1
    storage.close()


def test_control_a_database_of_format_1_without_a_block_is_given_the_column_of_the_sizes(tmp_path):
    """A database that a node of format 1 opened and never initialised has
    the table of the blocks without its column `size`: it is given that
    column, and `init` takes it."""
    conn = sqlite3.connect(str(tmp_path / "kern.sqlite"))
    conn.execute("CREATE TABLE blocks (level INTEGER PRIMARY KEY, hash TEXT NOT NULL UNIQUE, json TEXT NOT NULL)")
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert "size" in {row[1] for row in storage.conn.execute("PRAGMA table_info(blocks)")}
    storage.close()
    made = node_v1.files(tmp_path)
    assert node_v1.init(made.genesis_file, tmp_path) == 0
    assert _restart(tmp_path).height == 0


@pytest.mark.parametrize("number", [0, 7])
def test_control_a_file_that_holds_no_table_is_opened(tmp_path, number):
    """A database file that exists and holds no table yet, as a first
    opening that was stopped can leave it: the look at the format finds no
    block in it, and the file is opened and given the schema."""
    conn = sqlite3.connect(str(tmp_path / "kern.sqlite"))
    conn.execute(f"PRAGMA user_version = {number}")
    conn.close()
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert _format(storage) == number and storage.head_level() == -1
    storage.close()
    assert "table blocks" in _picture(tmp_path)[1]


def test_control_a_file_without_the_table_of_the_blocks_is_opened(tmp_path):
    """The look at the format asks whether the database holds a block: it
    reads the table of the blocks, and no other one."""
    conn = sqlite3.connect(str(tmp_path / "kern.sqlite"))
    conn.execute("CREATE TABLE state (key TEXT PRIMARY KEY, json TEXT NOT NULL)")
    conn.execute("PRAGMA user_version = 0")
    conn.close()
    assert _picture(tmp_path)[1] == ["index sqlite_autoindex_state_1", "table state"]
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert _format(storage) == 0 and storage.head_level() == -1
    storage.close()
    assert "table blocks" in _picture(tmp_path)[1]


def test_the_refusal_of_another_format_is_one_text_for_the_storage_and_for_the_node(tmp_path):
    """The storage refuses a database of another format when it opens it,
    and `load_chain` refuses one whose number changed under an open storage:
    by the same words."""
    storage, _ = _build(tmp_path, 3)
    _note_format(storage, 1)
    with pytest.raises(RuntimeError) as refusal:
        load_chain(storage)
    storage.close()
    assert str(refusal.value) == kern.storage.other_format(1)
    assert kern.storage.other_format(1) != kern.storage.other_format(3)
    assert "a later version of the node wrote it. " in kern.storage.other_format(3)


HEAD_LEVELS = [(8, 8.5), (8, 8.0), (8, "8"), (1, True)]


@pytest.mark.parametrize("levels, level", HEAD_LEVELS, ids=[repr(level) for _, level in HEAD_LEVELS])
def test_restart_refuses_a_head_note_whose_level_is_not_an_integer(tmp_path, levels, level):
    """A level written 8.5, 8.0 or "8" is not 8, and `true` is not 1: with
    the hash of the real head, the note is refused."""
    storage, built = _build(tmp_path, levels)
    note = json.dumps({"level": level, "hash": built.chain.head_hash})
    storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'", (note,))
    storage.close()
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert str(refusal.value).startswith("the note of the head of the stored chain cannot be read (TypeError): "
                                         "the stored blocks are not one chain from level 0 to the head.")


@pytest.mark.parametrize("found", [12, None, ["00"], True])
def test_restart_refuses_a_head_note_whose_hash_is_not_a_text(tmp_path, found):
    """A hash that is not a text is not turned into one: the note itself is
    what cannot be read."""
    storage, _ = _build(tmp_path, 3)
    note = json.dumps({"level": 3, "hash": found})
    storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'", (note,))
    storage.close()
    with pytest.raises(RuntimeError, match=re.escape("the note of the head of the stored chain cannot be read "
                                                     "(TypeError)")):
        _restart(tmp_path)


def test_the_storage_reads_the_head_note_the_node_writes(tmp_path):
    storage, built = _build(tmp_path, 3)
    level, block_hash = storage.load_head_mark()
    assert (level, block_hash) == (3, built.chain.head_hash) and type(level) is int and type(block_hash) is str
    for note in ('{"level": 3.0, "hash": "00"}', '{"level": 3, "hash": 0}', '[3, "00"]', '"00"', "3"):
        storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'", (note,))
        with pytest.raises(TypeError):
            storage.load_head_mark()
    storage.close()


def test_a_state_of_level_0_rewritten_with_its_note_is_refused_by_the_block_of_level_0(tmp_path):
    """The state root that `init` noted is in the database it checks, and a
    hand that changes the state of level 0 can change its note as well. The
    block of level 0, computed from the genesis stored at level 0, commits
    to the first state (section 9.15): that state is still refused."""
    node, _ = _initialised(tmp_path)
    _change_a_balance(node)
    with pytest.raises(RuntimeError, match="does not have the state root that `init` noted"):
        _restart(node)
    _note_the_root_of_the_stored_state(node)
    with pytest.raises(RuntimeError, match="taken for the state of level 0, and it does not have the state root of "
                                           "the header of block 0"):
        _restart(node)


# ---------------------------------------------------------------------------
# A row that cannot be read is refused, whatever makes it so
# ---------------------------------------------------------------------------

DEEP = "[" * 100_000 + "]" * 100_000        # nested without end: decoding it can take a process down
NOT_A_TEXT = b"\xff\x00\xff"                # what a row holds when it is not a text
DAMAGED = "the data directory is damaged. The node does not start on it; synchronise it again from its peers, " \
          "or restore a copy of its data directory."
UNREADABLE = [
    ('{"balances": ', "not_canonical at the value itself: not JSON in UTF-8"),
    ("[]", "wrong_type at the value itself: an object"),
    ('"a text"', "wrong_type at the value itself: an object"),
    ("12", "wrong_type at the value itself: an object"),
    ("true", "wrong_type at the value itself: an object"),
    ("null", "not_canonical at the value itself"),
    (DEEP, "too_deep at the value itself: a text nested more than 64 deep"),
    (NOT_A_TEXT, "not_canonical at the value itself: not JSON in UTF-8"),
]
UNREADABLE_IDS = ["cut", "an array", "a text", "a number", "true", "null", "nested without end", "bytes"]


def _rewrite(directory, key, text):
    """Put `text` at a row of the table `state`, as it is: a text that is
    not JSON, a value of another type, bytes that are not a text."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    assert storage.conn.execute("UPDATE state SET json = ? WHERE key = ?", (text, key)).rowcount == 1
    storage.close()


@pytest.mark.parametrize("text, words", UNREADABLE, ids=UNREADABLE_IDS)
@pytest.mark.parametrize("levels", [0, 10])
def test_restart_refuses_a_snapshot_it_cannot_read(tmp_path, levels, text, words):
    """The snapshot is read as a text received from outside (section 9.4),
    as a state of its schema: a text that is not canonical JSON, a value
    that is not an object, bytes, `null`, and a text nested without end are
    each refused by the rule they break, before anything is computed."""
    storage, _ = _build(tmp_path, levels)
    storage.close()
    _rewrite(tmp_path, "head", text)
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert str(refusal.value).startswith(f"the stored snapshot cannot be read ({words}")
    assert str(refusal.value).endswith(f"): {DAMAGED}")


@pytest.mark.parametrize("text", ['{"accounts_root":"00","state_root_function":"trie"}', '{"balances":5}', "{}"],
                         ids=["names accounts_root", "a member of another type", "empty"])
@pytest.mark.parametrize("levels", [0, 10])
def test_restart_refuses_a_snapshot_that_is_not_a_state(tmp_path, levels, text):
    """An object is not a state for all that: what is not of the schema of a
    state (section 9.12) is refused by its rule, and nothing is computed
    from it."""
    storage, _ = _build(tmp_path, levels)
    storage.close()
    _rewrite(tmp_path, "head", text)
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert re.match(r"the stored snapshot cannot be read \((missing_field|unknown_field|wrong_type) at ",
                    str(refusal.value)), str(refusal.value)


@pytest.mark.parametrize("defect", [KeyError, TypeError, ZeroDivisionError])
def test_control_a_defect_of_the_state_root_is_not_said_as_a_refusal(tmp_path, monkeypatch, defect):
    """A refusal says that the data directory is damaged. An error that the
    state root raises on a state of its schema is a defect of the node,
    which the node does not say as a refusal: it keeps its trace."""
    storage, _ = _build(tmp_path, 10)
    storage.close()

    def raises(network_id, state):
        raise defect("a defect of the node")

    monkeypatch.setattr(kern.state, "state_root", raises)
    with pytest.raises(defect) as error:
        _restart(tmp_path)
    assert type(error.value) is defect


@pytest.mark.parametrize("levels", [0, 10])
def test_control_a_database_without_the_row_of_its_snapshot_holds_no_state(tmp_path, levels):
    """A row that is gone is not a row that cannot be read: the refusal
    of a database that holds blocks and no state does not change."""
    storage, _ = _build(tmp_path, levels)
    assert storage.conn.execute("DELETE FROM state WHERE key = 'head'").rowcount == 1
    storage.close()
    with pytest.raises(RuntimeError, match=f"holds blocks up to level {levels} and no state"):
        _restart(tmp_path)


def test_the_storage_reads_a_snapshot_that_is_an_object_and_nothing_else(tmp_path):
    storage, built = _build(tmp_path, INTERVAL)
    assert storage.load_state() == built.chain.state and type(storage.load_state()) is dict
    for text in ("[]", '"a text"', "12", "true", "null"):
        storage.conn.execute("UPDATE state SET json = ? WHERE key = 'head'", (text,))
        with pytest.raises(TypeError, match="a state is an object"):
            storage.load_state()
    storage.conn.execute("DELETE FROM state WHERE key = 'head'")
    assert storage.load_state() is None and storage.state_text() is None
    storage.close()


@pytest.mark.parametrize("key, what, advice", [
    ("head_level", "the level of the stored snapshot", DAMAGED),
    ("first_state_root", "the state root that `init` noted", DAMAGED),
    ("chain_head", "the head of the stored chain", "the stored blocks are not one chain from level 0 to the head."),
])
def test_restart_refuses_a_note_nested_without_end(tmp_path, key, what, advice):
    """A note is measured before it is decoded, as a frame is."""
    storage, _ = _build(tmp_path, 10)
    storage.close()
    _rewrite(tmp_path, key, DEEP)
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert str(refusal.value).startswith(f"the note of {what} cannot be read (ValueError): {advice}")


@pytest.mark.parametrize("level", [5, 9])                # under the snapshot of level 8, and above it
def test_restart_refuses_a_stored_block_nested_without_end(tmp_path, level):
    storage, _ = _build(tmp_path, 10)
    storage.conn.execute("UPDATE blocks SET json = ? WHERE level = ?", (DEEP, level))
    storage.close()
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert str(refusal.value) == (
        f"the stored block of level {level} cannot be read (too_deep at the value itself: a text nested more "
        "than 64 deep): the stored blocks are not one chain from level 0 to the head. The node does not start on "
        "them; synchronise it again from its peers, or restore a copy of its data directory.")


@pytest.mark.parametrize("level", [5, 9])                # under the snapshot of level 8, and above it
def test_restart_refuses_a_stored_block_that_has_no_header(tmp_path, level):
    """A row that holds the transactions of a block and no header is not a
    final block of its schema."""
    storage, _ = _build(tmp_path, 10)
    final = _stored(storage, level)
    del final["block"]["header"]
    storage.conn.execute("UPDATE blocks SET json = ? WHERE level = ?",
                         (keys.canonical_json(final).decode("utf-8"), level))
    storage.close()
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert str(refusal.value) == (
        f"the stored block of level {level} cannot be read (missing_field at block.header: required in block): "
        "the stored blocks are not one chain from level 0 to the head. The node does not start on them; "
        "synchronise it again from its peers, or restore a copy of its data directory.")


def test_a_row_nested_without_end_is_refused_before_it_is_decoded(tmp_path, monkeypatch):
    """What takes a process down is the decoding itself, where a library
    has raised the recursion limit of the interpreter. The rows are
    measured on their text first."""
    rows = {"head": "the stored snapshot", "head_level": "the note of", "first_state_root": "the note of",
            "chain_head": "the note of"}
    decoded, loads = [], json.loads
    for key, words in rows.items():
        directory = tmp_path / key
        storage, _ = _build(directory, 3)
        storage.close()
        _rewrite(directory, key, DEEP)
        monkeypatch.setattr(json, "loads", lambda text, **more: (decoded.append(len(text)), loads(text, **more))[1])
        with pytest.raises(RuntimeError, match=f"{words}.* cannot be read"):
            _restart(directory)
        monkeypatch.setattr(json, "loads", loads)
    assert decoded and max(decoded) < len(DEEP) // 10


def test_a_snapshot_nests_as_deep_as_a_text_a_node_receives_and_no_deeper(tmp_path):
    """The snapshot is read as a text received from outside (section 9.4):
    64 levels at most, measured before it is decoded. At the limit it is
    decoded, and refused by the schema of a state; one level deeper, it is
    not decoded."""
    limit = kern.nesting.MAX_JSON_DEPTH
    assert limit == schemas.LIMITS["json_nesting"] == 64
    storage, _ = _build(tmp_path, 10)
    storage.close()
    _rewrite(tmp_path, "head", '{"deep":' + "[" * (limit - 1) + "]" * (limit - 1) + "}")
    with pytest.raises(RuntimeError, match=r"the stored snapshot cannot be read \((missing_field|unknown_field) at "):
        _restart(tmp_path)
    _rewrite(tmp_path, "head", '{"deep":' + "[" * limit + "]" * limit + "}")
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert str(refusal.value).startswith("the stored snapshot cannot be read (too_deep at the value itself")


def test_a_note_and_a_stored_block_nest_as_deep_as_a_frame_and_no_deeper(tmp_path):
    limit = kern.nesting.MAX_JSON_DEPTH
    assert kern.storage.row_value("[" * limit + "]" * limit) is not None
    assert kern.storage.row_value(b'{"level": 3}') == {"level": 3}
    with pytest.raises(ValueError, match=f"nested more than {limit} deep"):
        kern.storage.row_value("[" * (limit + 1) + "]" * (limit + 1))
    with pytest.raises(ValueError):
        kern.storage.row_value(NOT_A_TEXT)
    with pytest.raises(ValueError):
        kern.storage.row_value("{not json")


def test_what_stops_a_restart_is_a_refusal_and_a_runtime_error(tmp_path):
    """One class for what a node says when it does not start on what is
    stored, so that `init` and `start` print it on one line and print
    nothing else that way. It is a RuntimeError."""
    assert issubclass(kern.storage.Refusal, RuntimeError) and kern.storage.Refusal is not RuntimeError
    storage, _ = _build(tmp_path, 3)
    storage.close()
    _forget(tmp_path, "chain_head")
    with pytest.raises(kern.storage.Refusal, match="does not hold the note of the head of its stored chain"):
        _restart(tmp_path)


def test_no_refusal_of_a_restart_is_raised_as_a_bare_runtime_error():
    """Each of the checks of `load_chain` and of the storage raises a
    refusal of that class: one that raised a RuntimeError would leave
    `start` with a trace of the interpreter for that check alone."""
    for module in (kern.node, kern.storage):
        source = inspect.getsource(module)
        assert "raise Refusal(" in source and "raise RuntimeError(" not in source


def test_the_proposer_of_a_block_under_the_snapshot_holds_a_key_of_the_registry(tmp_path):
    """The head of a node stopped cleanly, replaced by a block whose header
    another identity signed and names as its proposer, certified by the
    validators, with the head note rewritten for it: the registry of the
    snapshot holds no key for that proposer at that level, and the node
    does not start on it."""
    storage, built = _build(tmp_path, 8)
    stranger = identities_v1.fresh()
    final = _stored(storage, 8)
    header = _signed({**final["block"]["header"], "proposer": stranger.address}, stranger)
    other = _certified({"block": {**final["block"], "header": header}}, built.validators)
    _store(storage, 8, other, under_its_hash=True)
    assert storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'",
                                (json.dumps({"level": 8, "hash": node_v1.block_hash(header)}),)).rowcount == 1
    storage.close()

    with pytest.raises(RuntimeError, match="the header of the stored block 8 carries a signature that does not hold"):
        _restart(tmp_path)


def test_control_the_turn_of_a_proposer_is_not_checked_under_the_snapshot(tmp_path):
    """What a restart does not check: a header that a validator signed in
    the place of the one the draw named for its round, certified, with the
    head note rewritten for it, starts the node. Its signature holds with
    the key of its signer; whose turn it was is read on the state before
    the block, which the snapshot is not."""
    storage, built = _build(tmp_path, 8, count=4)
    final = _stored(storage, 8)
    named = final["block"]["header"]["proposer"]
    other = next(pair for pair in built.validators if pair.address != named)
    header = _signed({**final["block"]["header"], "proposer": other.address}, other)
    changed = _certified({"block": {**final["block"], "header": header}}, built.validators)
    _store(storage, 8, changed, under_its_hash=True)
    assert storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'",
                                (json.dumps({"level": 8, "hash": node_v1.block_hash(header)}),)).rowcount == 1
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == 8 and restarted.head["proposer"] == other.address
    peer = copy.deepcopy(built.links[7]["state"])
    assert kern.transition.final_block_rule(NETWORK, peer, built.links[7]["parent"], changed) == "not_the_proposer"


def test_control_the_state_root_that_init_noted_is_not_compared_above_level_0(tmp_path):
    """Above level 0 the snapshot is compared with the header of its
    block, and the note of `init` with nothing: another root in its place
    starts the node. A note that is not a text, or that is gone, is
    refused at every level."""
    storage, _ = _build(tmp_path, 10)
    storage.close()
    _rewrite(tmp_path, "first_state_root", json.dumps("00" * keys.HASH_BYTES))
    assert _restart(tmp_path).height == 10

    _rewrite(tmp_path, "first_state_root", "12")
    with pytest.raises(RuntimeError, match="the note of the state root that `init` noted cannot be read"):
        _restart(tmp_path)
    _forget(tmp_path, "first_state_root")
    with pytest.raises(RuntimeError, match="does not hold the note of the state root that `init` notes"):
        _restart(tmp_path)


def test_the_page_says_that_a_row_that_cannot_be_read_is_refused():
    page = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    persistence = " ".join(page.split("## Persistence")[1].split("\n## ")[0].split())
    assert ("A note or a snapshot that cannot be read is refused as well: a text that is not JSON, a value of "
            "another type, a snapshot that is not a state of its schema. Each row is measured before it is "
            "decoded, as a frame is, so a row nested without end is refused too: a note, a stored block and a "
            "snapshot nest 64 deep at most.") in persistence
    assert ("Above level 0 that note is not compared with anything: the snapshot is compared with the header "
            "of its block.") in persistence


# ---------------------------------------------------------------------------
# What a start costs, and the clock of the machine
# ---------------------------------------------------------------------------

def _start_peak(directory, levels):
    """The most memory a start holds on a chain of `levels` empty blocks of
    one validator, stopped cleanly: its snapshot at its head."""
    import tracemalloc

    built = node_v1.stored(directory, levels, count=1, transactions=lambda state: [])
    built.storage.close()
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    try:
        tracemalloc.start()
        try:
            chain = load_chain(storage)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
    finally:
        storage.close()
    assert chain.height == levels
    return peak


def test_a_start_holds_the_blocks_it_reads_one_at_a_time(tmp_path):
    """The stored blocks are read one at a time, and none is kept but the
    header of the snapshot and the head: what a start holds does not grow
    with the chain. Four times as many blocks, a few more kibibytes."""
    short = _start_peak(tmp_path / "short", 60)
    long_ = _start_peak(tmp_path / "long", 240)
    assert long_ < short + 512 * 1024, (short, long_)


@pytest.mark.parametrize("levels", [8, 10], ids=["stopped cleanly", "stopped dead"])
def test_a_node_whose_head_is_dated_ahead_of_its_clock_does_not_start(tmp_path, levels):
    """A head dated more than ten seconds ahead of the clock of the machine
    stops the start, whether the node was stopped cleanly, its snapshot at
    its head and nothing replayed, or stopped dead, the blocks above its
    snapshot replayed: the node says why, and that it starts once its
    clock has caught up."""
    storage, built = _build(tmp_path, levels)
    head = built.finals[levels]["block"]["header"]
    assert (storage.load_state_level() == levels) == (levels == 8)
    storage.close()
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    try:
        with pytest.raises(RuntimeError) as refusal:
            load_chain(storage, lambda: head["timestamp"] - 100)
        assert "is dated ahead of the clock of this machine by more than ten seconds. The node does not start " \
               "before its clock has caught up: set the clock of the machine right" in str(refusal.value)
        assert load_chain(storage, lambda: head["timestamp"] - 10).height == levels      # ten seconds is not more
    finally:
        storage.close()


def _rotated(tmp_path, levels, stop_cleanly):
    """A validator alone turns its key in the block of level 1, which its
    old key signs; the blocks above it its new key signs. The node stops
    cleanly, its snapshot at its head, or dead, with the snapshot of a
    level under its head."""
    from kern.bft import Keyring
    from kern.consensus import BakerConfig
    from kern.node import Node

    made = node_v1.initialised(tmp_path, count=1)
    old, newer = made.validators[0], identities_v1.identity(97)
    storage = Storage(str(made.node), snapshot_interval=2)
    chain = load_chain(storage)
    node = Node(str(made.node), chain, storage, BakerConfig(Keyring(old.address, [old, newer]), sign_from_level=1),
                rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: chain.earliest())
    assert node.admit_transaction(chain_v1.rotation(old, 0, newer)) is None

    async def run():
        for _ in range(levels):
            await node._propose()
            await node._try_finalize()
    asyncio.run(run())
    assert node.chain.height == levels
    first, second = node.storage.get_block_by_level(1), node.storage.get_block_by_level(levels)
    assert first["block"]["transactions"][0]["kind"] == "rotate_key"
    assert schemas.verify_header(NETWORK, first["block"]["header"], old.public_key)
    assert schemas.verify_header(NETWORK, second["block"]["header"], newer.public_key)
    assert not schemas.verify_header(NETWORK, second["block"]["header"], old.public_key)
    head_hash = node.chain.head_hash
    if stop_cleanly:
        node.storage.save_state(dict(node.chain.state), node.chain.height)
    storage.close()
    return made.node, head_hash


@pytest.mark.parametrize("levels, stop_cleanly, snapshot", [(3, True, 3), (5, False, 4)],
                         ids=["stopped cleanly", "stopped dead"])
def test_a_node_whose_validator_turned_its_key_starts_again(tmp_path, levels, stop_cleanly, snapshot):
    """A signature made for a level is verified with the key current at
    that level (note, section 6.1), which the registry keeps with the level
    it is current from (section 9.14). Stopped cleanly, the head is signed
    by the new key, and the registry of the snapshot verifies it; stopped
    dead, the blocks above the snapshot are replayed with the keys of
    their levels. Both start, at their head."""
    directory, head_hash = _rotated(tmp_path, levels, stop_cleanly)
    check = Storage(str(directory))
    assert check.load_state_level() == snapshot
    check.close()
    restarted = node_v1.restart(directory, interval=2)
    assert restarted.height == levels and restarted.head_hash == head_hash
