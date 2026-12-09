# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node that restarts is on the state of its chain, or it does not start.

The node keeps a snapshot of its state with the level it was taken at, and
on start-up it replays the stored blocks above that level. The rules
below hold that together.

The snapshot and its level are written at once. They were written by two
requests, each committed on its own: a node that stopped between the two
kept the state of the new level under the number of the old one, replayed
blocks its state already held, and paid their rewards a second time. It
started without an error, on a state no other node had.

The snapshot is checked before anything is replayed. The level it is taken
for is not above the head of the stored chain, and the snapshot has the
state root of the header of the block of that level. A node that was
stopped cleanly wrote its snapshot at its head and replays nothing: its
snapshot used to be compared with nothing, and a database whose snapshot
had been changed started the node on a state no other node had. Level 0
stands apart: the header of the genesis block does not commit to the whole
state `init` writes, and a snapshot of level 0 is not compared with it.

A replayed block is checked as a received block is, with the quorum that
endorsed it: the state it leaves has the state root of its header. That is
also what checks a snapshot of level 0, at the first block above it.

The stored blocks are checked before the snapshot, as a chain of headers.
Every level from 0 to the head is there, stored under its own level and
its own hash; and from level 1 on the header carries a signature that
holds, names the stored block before it as its parent, and has the
transactions root of the transactions stored with it. A database with a
block missing under its snapshot used to start the node on a chain with a
hole, of which it served its peers the first part only, and a stored block
whose header had been changed started it as well. A block that is not
replayed is not applied again: the signatures of its transactions, the
turn of its proposer and its quorum are not checked a second time.

The node writes three notes with what it stores: the level of its
snapshot, the state root of the state `init` wrote, and the head of its
stored chain. A database that lacked one of them was taken for a database
that an older node wrote, and the check of that note was not made: with
one row removed from the table `state`, a chain that had lost its last
blocks started the node again. `init` writes a format number in the
header of the database file, outside its tables. A database with another
number, or none, was written by a node of another version: the node does
not read it. A database of this format that lacks a note has lost it: the
node does not start on it.

A row that cannot be read stops the node by a refusal, whatever makes it
so. The snapshot was not read as the notes are: a text that was not JSON,
or a value that was not a state, stopped the node by an error of the
interpreter, and so did a snapshot whose state root could not be
computed. A row nested without end did worse: decoding it can take the
process down. Every row is measured before it is decoded, as a frame is.
What stops a restart is a refusal, and a refusal has its class
(kern.storage.Refusal).
"""
from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import re
import shutil
import sqlite3
import time
import types
from pathlib import Path, PurePosixPath, PureWindowsPath

import pytest

import kern.nesting
import kern.node
import kern.storage
from kern.block import Block, BlockHeader, txs_merkle_root_hex
from kern.chain import Chain, apply_block, state_root_hex
from kern.consensus import propose_block
from kern.crypto import KernKeypair
from kern.node import Node, cmd_init, load_chain
from kern.storage import Storage
from kern.transaction import make_transfer

ROOT = Path(__file__).resolve().parent.parent
INTERVAL = 4                    # a snapshot every four levels
BALANCE = 10_000_000_000
STAKE = 1_000_000_000
FORMAT = 1                      # the format number `init` writes in the header of the database file
NOTES = {                       # the three notes of a database, and what a refusal calls each of them
    "head_level": "the level of its snapshot",
    "first_state_root": "the state root that `init` notes",
    "chain_head": "the head of its stored chain",
}


# ---------------------------------------------------------------------------
# A chain on disk, and a node that stops
# ---------------------------------------------------------------------------

def _genesis(validator, *, supply):
    """The first block of a chain of one validator. With a supply every
    block pays a reward: a block that is applied twice then leaves a trace."""
    state = {
        "balances": {validator.address: BALANCE},
        "nonces": {},
        "contracts": {},
        "validators": [{
            "address": validator.address,
            "pubkey": validator.public_key_b58,
            "stake": STAKE,
        }],
    }
    if supply:
        state["total_supply"] = BALANCE + STAKE
    header = BlockHeader(
        level=0, payload_round=0, timestamp=int(time.time()),
        parent_hash="0" * 64,
        state_root=state_root_hex(state),
        txs_root=txs_merkle_root_hex([]),
        proposer=validator.address,
        proposer_pubkey=validator.public_key_b58,
    )
    header.sign(validator)
    return Block(header=header, transactions=[], commits=[]), state


def _build(directory, levels, *, supply=True, last_snapshot=True):
    """`levels` blocks of one transfer each, stored as the node stores them:
    the block, then a snapshot every INTERVAL levels. Without
    `last_snapshot` the snapshot the last level is due is left to the test.
    The database has what `init` leaves: the format number, and the state
    root of the first state.
    Returns the storage, still open, the chain and the two keys."""
    validator, alice = KernKeypair.generate(), KernKeypair.generate()
    genesis, state = _genesis(validator, supply=supply)
    chain = Chain(genesis, state["validators"], initial_state=state)
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    _note_format(storage)
    storage.save_block(genesis)
    storage.save_state(chain.state, 0, first_root=state_root_hex(chain.state))
    for level in range(1, levels + 1):
        transfer = make_transfer(validator, recipient=alice.address,
                                 amount=1000, nonce=level - 1, fee=0)
        block = propose_block(
            parent=chain.head,
            mempool=[transfer],
            proposer_keypair=validator,
            proposer_pubkey_b58=validator.public_key_b58,
            state_before=chain.state,
            round_=chain.head.header.payload_round + 1,
        )
        chain.append(block, require_quorum=True)
        storage.save_block(block)
        if level < levels or last_snapshot:
            storage.maybe_save_state(chain.state, level)
    return storage, chain, validator, alice


def _restart(directory):
    """What a node does when it starts on this directory."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    try:
        return load_chain(storage)
    finally:
        storage.close()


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


def _forget(directory, *keys):
    """Remove notes from the table `state` and leave everything else: what
    a database that lost them holds."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    for key in keys:
        assert key in NOTES
        storage.conn.execute("DELETE FROM state WHERE key = ?", (key,))
    assert storage.load_state() is not None and _format(storage) == FORMAT
    storage.close()


def _note_the_root_of_the_stored_state(directory):
    """Rewrite the state root that `init` noted with the root of the
    snapshot the database holds now: a hand that changes the state of
    level 0 can change its note as well."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    snapshot = storage.load_state()
    storage.save_state(snapshot, storage.load_state_level(), first_root=state_root_hex(snapshot))
    storage.close()


def _change_a_balance(directory, address):
    """Add one unit to a balance of the stored snapshot, and leave the
    snapshot under the level it was under."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    snapshot = storage.load_state()
    snapshot["balances"][address] = snapshot["balances"].get(address, 0) + 1
    storage.save_state(snapshot, storage.load_state_level())
    storage.close()


def _initialised(directory):
    """A data directory as `init` leaves it, for a genesis of one validator.
    Returns that directory and the key of the validator."""
    validator = KernKeypair.generate()
    genesis = {
        "timestamp": 1_794_000_000,
        "genesis_proposer": {"address": validator.address, "pubkey": validator.public_key_b58},
        "validators": [{"address": validator.address, "pubkey": validator.public_key_b58, "stake": STAKE}],
        "balances": {validator.address: BALANCE + STAKE},
    }
    path = directory / "genesis.json"
    path.write_text(json.dumps(genesis), encoding="utf-8")
    assert cmd_init(argparse.Namespace(genesis=str(path), data_dir=str(directory / "node"))) == 0
    return directory / "node", validator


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
    stop. With one request through out of two, the state of level 8 stood
    under the number 4, and the blocks 5 to 8 were paid a second time."""
    for requests in range(16):
        directory = tmp_path / f"stopped-after-{requests}"
        storage, chain, validator, _ = _build(directory, 8, last_snapshot=False)
        assert storage.load_state_level() == 4
        ended = _stop_while_saving(storage, chain.state, 8, requests)

        restarted = _restart(directory)
        assert restarted.height == 8, requests
        assert state_root_hex(restarted.state) == state_root_hex(chain.state), requests
        assert restarted.state["total_supply"] == chain.state["total_supply"], requests
        assert (restarted.state["balances"][validator.address]
                == chain.state["balances"][validator.address]), requests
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
    replayed, and nothing used to be checked. With one balance changed in
    it, the node started on a state no other node had."""
    storage, chain, _, alice = _build(tmp_path, 8)
    assert storage.load_state_level() == 8 == storage.head_level()
    storage.close()
    _change_a_balance(tmp_path, alice.address)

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
    storage, chain, _, alice = _build(tmp_path, levels)
    storage.save_state(chain.state, chain.height)      # what the node does when it is stopped
    assert storage.load_state_level() == levels == storage.head_level()
    storage.close()
    _change_a_balance(tmp_path, alice.address)

    with pytest.raises(RuntimeError, match=f"taken for the state of level {levels}, and it does not have "
                                           f"the state root of the header of block {levels}:"):
        _restart(tmp_path)


def test_restart_refuses_the_snapshot_of_an_earlier_level_noted_at_the_head(tmp_path):
    """The state of level 8 under the number 10: nothing is replayed, and
    the node started at height 10 on the state of level 8."""
    storage, chain, _, _ = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    storage.close()
    _note_level(tmp_path, 10)

    with pytest.raises(RuntimeError, match="taken for the state of level 10, and it does not have "
                                           "the state root of the header of block 10"):
        _restart(tmp_path)


@pytest.mark.parametrize("noted", [9, 12, 2**40])
def test_restart_refuses_a_snapshot_noted_above_the_head(tmp_path, noted):
    """The database says it holds the state of a block it does not hold.
    The state is the one of the head here, and the node still does not
    start: a snapshot above the head can be compared with nothing."""
    storage, chain, _, _ = _build(tmp_path, 8)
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
    """The node started at height 8 on a state that held nothing."""
    storage, chain, _, _ = _build(tmp_path, 8)
    storage.conn.execute("DELETE FROM state")
    assert storage.load_state() is None and storage.load_state_level() == -1
    storage.close()

    with pytest.raises(RuntimeError, match="holds blocks up to level 8 and no state"):
        _restart(tmp_path)


def test_restart_refuses_a_database_without_the_block_of_its_snapshot(tmp_path):
    """The snapshot of level 8 cannot be compared with a block that is not
    there. Blocks 9 and 10 were replayed, and the node started on a chain
    with a hole."""
    storage, chain, _, _ = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    storage.conn.execute("DELETE FROM blocks WHERE level = 8")
    storage.close()

    with pytest.raises(RuntimeError, match="missing block at level 8"):
        _restart(tmp_path)


def test_restart_refuses_a_snapshot_noted_at_another_level(tmp_path):
    """The database a node could leave when it wrote the two apart: the
    state of level 8, noted 4. It is not the state of block 4, and the node
    stops before it replays block 5 on it."""
    storage, chain, _, _ = _build(tmp_path, 8)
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
    storage, chain, _, alice = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    storage.close()
    _change_a_balance(tmp_path, alice.address)

    with pytest.raises(RuntimeError, match="taken for the state of level 8, and it does not have "
                                           "the state root of the header of block 8"):
        _restart(tmp_path)


def test_restart_refuses_a_snapshot_noted_at_another_level_when_the_replay_changes_nothing(tmp_path):
    """Without a supply no block pays a reward, and a transfer that is
    replayed fails on its nonce: replayed on the state of level 8, the
    blocks 5 to 8 leave it as it is, and it is the state of the chain. The
    snapshot is still not the state of level 4: the node does not start on
    a database that says otherwise."""
    storage, chain, _, _ = _build(tmp_path, 8, supply=False)
    storage.close()
    _note_level(tmp_path, 4)

    state = chain.state
    for block in chain.blocks[5:]:
        state, _ = apply_block(state, block)
    assert state_root_hex(state) == state_root_hex(chain.state)     # the replay changes nothing

    with pytest.raises(RuntimeError, match="taken for the state of level 4, and it does not have "
                                           "the state root of the header of block 4"):
        _restart(tmp_path)


# ---------------------------------------------------------------------------
# 3. A replayed block is checked as a received block is
# ---------------------------------------------------------------------------

def _declare_another_state(storage, level, proposer):
    """Store for `level` a block whose header declares another state root.
    It is signed by its proposer and stored under its own hash: a block of
    the stored chain in everything but the state it announces."""
    row = storage.conn.execute("SELECT json FROM blocks WHERE level = ?", (level,)).fetchone()
    stored = json.loads(row[0])
    header = BlockHeader.from_dict(stored["header"])
    assert len(header.state_root) == 64
    header.state_root = "00" * 32
    header.sign(proposer)
    stored["header"] = header.to_dict()
    storage.conn.execute("UPDATE blocks SET json = ?, hash = ? WHERE level = ?",
                         (json.dumps(stored), header.hash_hex(), level))


def test_restart_refuses_a_stored_block_that_does_not_leave_the_state_of_its_header(tmp_path):
    """Every replayed block is checked, not the first one alone: block 9
    leaves the state of its header, and the header stored for block 10
    declares another state."""
    storage, chain, validator, _ = _build(tmp_path, 10)
    _declare_another_state(storage, 10, validator)
    storage.close()

    with pytest.raises(RuntimeError, match="replay of block 10 from the snapshot of level 8") as refusal:
        _restart(tmp_path)
    assert "state_root mismatch" in str(refusal.value)


def test_restart_refuses_a_replayed_block_without_the_commits_that_endorsed_it(tmp_path):
    """Block 9 is stored without the commits that endorsed it, and block 10
    with its own: no node takes block 9 from a peer, and the replay takes
    it no more. It used to compare a state root, and nothing else."""
    storage, chain, _, _ = _build(tmp_path, 10)
    row = storage.conn.execute("SELECT json FROM blocks WHERE level = 9").fetchone()
    stored = json.loads(row[0])
    assert stored["commits"]
    stored["commits"], stored["endorsements"] = [], []
    storage.conn.execute("UPDATE blocks SET json = ? WHERE level = 9", (json.dumps(stored),))
    storage.close()

    with pytest.raises(RuntimeError, match="replay of block 9 from the snapshot of level 8") as refusal:
        _restart(tmp_path)
    assert "commit" in str(refusal.value)


def test_control_a_snapshot_of_level_0_is_checked_by_the_first_block_replayed(tmp_path):
    """Level 0 stands apart: its snapshot is not compared with the header
    of the genesis block, but with the state root that `init` noted. With
    one balance changed in it, and that note rewritten with it, block 1
    still does not leave the state of its header."""
    storage, chain, _, alice = _build(tmp_path, 3)
    assert storage.load_state_level() == 0 and storage.head_level() == 3
    storage.close()
    _change_a_balance(tmp_path, alice.address)
    _note_the_root_of_the_stored_state(tmp_path)

    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert "replay of block 1 from the snapshot of level 0 is refused" in message
    assert "state_root mismatch" in message
    assert "The node does not start on that state" in message


def test_control_a_state_noted_0_is_refused_even_when_the_replay_changes_nothing(tmp_path):
    """The state of level 3, noted 0 with its root, without a supply:
    replayed on it, the blocks 1 to 3 leave it as it is, and it is the
    state of the chain. Block 1 still does not leave the state of its
    header: a restart that looked at the last replayed block alone would
    start."""
    storage, chain, _, _ = _build(tmp_path, 3, supply=False)
    storage.save_state(chain.state, 0, first_root=state_root_hex(chain.state))
    storage.close()

    state = chain.state
    for block in chain.blocks[1:]:
        state, _ = apply_block(state, block)
    assert state_root_hex(state) == state_root_hex(chain.state)     # the replay changes nothing

    with pytest.raises(RuntimeError, match="replay of block 1 from the snapshot of level 0"):
        _restart(tmp_path)


# ---------------------------------------------------------------------------
# 4. Controls: what was right stays right
# ---------------------------------------------------------------------------

def test_control_every_block_of_these_chains_pays_a_reward(tmp_path):
    """What makes a block applied twice visible in the tests above."""
    storage, chain, validator, alice = _build(tmp_path / "supply", 8)
    storage.close()
    assert chain.state["total_supply"] > BALANCE + STAKE
    assert chain.state["balances"][validator.address] > BALANCE - 8 * 1000
    assert chain.state["balances"][alice.address] == 8 * 1000

    storage, chain, validator, alice = _build(tmp_path / "none", 8, supply=False)
    storage.close()
    assert chain.state.get("total_supply", 0) == 0                   # nothing to pay a reward from
    assert chain.state["balances"][validator.address] == BALANCE - 8 * 1000


def test_control_a_node_stopped_after_its_last_snapshot_replays_up_to_the_state_of_its_chain(tmp_path):
    """Levels 9 and 10 are stored as blocks only: the restart replays them,
    with their rewards, and every one of them leaves the state of its header."""
    storage, chain, validator, _ = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == 10
    assert state_root_hex(restarted.state) == state_root_hex(chain.state)
    assert restarted.state["total_supply"] == chain.state["total_supply"]
    assert [block.hash_hex() for block in restarted.blocks] == [block.hash_hex() for block in chain.blocks]


@pytest.mark.parametrize("levels", [1, 3, 10])
def test_control_a_clean_stop_leaves_nothing_to_replay(tmp_path, levels):
    storage, chain, _, _ = _build(tmp_path, levels)
    storage.save_state(chain.state, chain.height)      # what the node does when it is stopped
    assert storage.load_state_level() == levels == storage.head_level()
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == levels
    assert state_root_hex(restarted.state) == state_root_hex(chain.state)


def test_control_a_snapshot_is_read_back_with_its_level(tmp_path):
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert storage.load_state() is None and storage.load_state_level() == -1
    storage.save_state({"balances": {"kn1a": 5}}, 12)
    assert storage.load_state() == {"balances": {"kn1a": 5}}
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
    storage, chain, _, _ = _build(tmp_path, 8)
    assert storage.load_state_level() == 8 == storage.head_level()
    assert state_root_hex(storage.load_state()) == chain.head.header.state_root
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == 8
    assert state_root_hex(restarted.state) == state_root_hex(chain.state)


def test_control_a_new_node_starts_on_a_state_the_header_of_its_genesis_block_does_not_commit_to(tmp_path):
    """Why level 0 stands apart. `init` bonds the stake of a validator out
    of its balance and writes the supply, the consensus set and more: the
    header of the genesis block counts four tables, as the genesis file
    declares them. Compared with it, the snapshot of every new node would
    be refused."""
    directory, validator = _initialised(tmp_path)
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    assert storage.load_state_level() == 0 == storage.head_level()
    written = storage.load_state()
    genesis = storage.get_block_by_level(0)
    storage.close()
    assert written["balances"][validator.address] == BALANCE          # the stake is bonded
    assert written["total_supply"] == BALANCE + STAKE
    assert state_root_hex(written) != genesis.header.state_root

    restarted = _restart(directory)
    assert restarted.height == 0
    assert restarted.state == written


def test_control_a_new_node_replays_its_first_blocks_from_level_0(tmp_path):
    """Three blocks above the snapshot `init` wrote: each one is replayed
    and leaves the state of its header."""
    directory, validator = _initialised(tmp_path)
    alice = KernKeypair.generate()
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    chain = load_chain(storage)
    for level in range(1, 4):
        transfer = make_transfer(validator, recipient=alice.address,
                                 amount=1000, nonce=level - 1, fee=0)
        block = propose_block(
            parent=chain.head,
            mempool=[transfer],
            proposer_keypair=validator,
            proposer_pubkey_b58=validator.public_key_b58,
            state_before=chain.state,
            round_=chain.head.header.payload_round + 1,
        )
        chain.append(block, require_quorum=True)
        storage.save_block(block)
        storage.maybe_save_state(chain.state, level)
    assert storage.load_state_level() == 0 and storage.head_level() == 3
    storage.close()
    assert chain.state["total_supply"] > BALANCE + STAKE               # every block paid a reward

    restarted = _restart(directory)
    assert restarted.height == 3
    assert state_root_hex(restarted.state) == state_root_hex(chain.state)
    assert restarted.state["balances"][alice.address] == 3 * 1000


# ---------------------------------------------------------------------------
# 5. The stored blocks are one chain of headers
# ---------------------------------------------------------------------------

def _stored(storage, level):
    return json.loads(storage.conn.execute("SELECT json FROM blocks WHERE level = ?", (level,)).fetchone()[0])


def _store(storage, level, stored, *, under_its_hash):
    """Put `stored` at the row of `level`. With `under_its_hash` the hash of
    the row is the hash of the block the row now holds."""
    if under_its_hash:
        storage.conn.execute("UPDATE blocks SET json = ?, hash = ? WHERE level = ?",
                             (json.dumps(stored), Block.from_dict(stored).hash_hex(), level))
    else:
        storage.conn.execute("UPDATE blocks SET json = ? WHERE level = ?", (json.dumps(stored), level))


def _served(directory, lo, hi):
    """The levels a node gives a peer that asks for `lo` to `hi`."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    try:
        return [b["header"]["level"] for b in Node._get_blocks(types.SimpleNamespace(storage=storage), lo, hi)]
    finally:
        storage.close()


def test_restart_refuses_a_database_with_a_block_missing_under_its_snapshot(tmp_path):
    """The node started at height 10 on a chain without its block 4, and a
    peer that asked it for the levels 1 to 10 was given 1, 2 and 3."""
    storage, chain, _, _ = _build(tmp_path, 10)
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
@pytest.mark.parametrize("under_its_hash", [False, True])
def test_restart_refuses_a_stored_block_whose_header_was_changed(tmp_path, level, under_its_hash):
    """One second more in a stored header: its signature no longer holds,
    and the block after it names another parent. Left under the hash of its
    row, the block is not the block of that hash; stored under its own
    hash, its signature is what refuses it. Under the snapshot nothing saw
    it, and above the snapshot nothing saw it either: the replay compared
    a state root."""
    storage, chain, _, _ = _build(tmp_path, 10)
    stored = _stored(storage, level)
    stored["header"]["timestamp"] += 1
    _store(storage, level, stored, under_its_hash=under_its_hash)
    storage.close()

    expected = (f"the header of the stored block {level} carries a signature that does not hold"
                if under_its_hash else
                f"the block stored at level {level} is not stored under its own level and its own hash")
    with pytest.raises(RuntimeError, match=expected):
        _restart(tmp_path)


def test_restart_refuses_the_head_of_a_node_stopped_cleanly_when_its_signature_does_not_hold(tmp_path):
    """The one block that only its signature can refuse. Its header is
    changed and stored under its own hash; no block comes after it to name
    another parent; and the node was stopped cleanly, so that nothing is
    replayed. The state root of the header is left as it was, and the
    snapshot still has it."""
    storage, chain, _, _ = _build(tmp_path, 8)
    assert storage.load_state_level() == storage.head_level() == 8
    stored = _stored(storage, 8)
    stored["header"]["timestamp"] += 1
    _store(storage, 8, stored, under_its_hash=True)
    storage.close()

    with pytest.raises(RuntimeError, match="the header of the stored block 8 carries a signature that does not hold"):
        _restart(tmp_path)


def test_restart_refuses_a_stored_block_that_is_not_the_parent_of_the_next(tmp_path):
    """Block 5 stored again with another timestamp, signed by its proposer
    and under its own hash: a block of that level, and not the block that
    block 6 was built on."""
    storage, chain, validator, _ = _build(tmp_path, 10)
    stored = _stored(storage, 5)
    header = BlockHeader.from_dict(stored["header"])
    header.timestamp += 1
    header.sign(validator)
    assert header.verify_signature()
    stored["header"] = header.to_dict()
    _store(storage, 5, stored, under_its_hash=True)
    storage.close()

    with pytest.raises(RuntimeError, match="the stored block 6 does not name the stored block 5 as its parent"):
        _restart(tmp_path)


@pytest.mark.parametrize("level", [5, 9])
def test_restart_refuses_a_stored_block_without_the_transactions_of_its_header(tmp_path, level):
    storage, chain, _, _ = _build(tmp_path, 10)
    stored = _stored(storage, level)
    assert len(stored["transactions"]) == 1
    stored["transactions"] = []
    _store(storage, level, stored, under_its_hash=False)
    storage.close()

    with pytest.raises(RuntimeError,
                       match=f"the stored block {level} does not have the transactions root of its transactions"):
        _restart(tmp_path)


@pytest.mark.parametrize("under_its_hash", [False, True])
def test_restart_refuses_a_block_stored_at_the_row_of_another_level(tmp_path, under_its_hash):
    """A block of level 4 at the row of level 5: block 4 itself, left under
    the hash of the row, or another block of level 4, signed by its
    proposer and stored under its own hash."""
    storage, chain, validator, _ = _build(tmp_path, 10)
    stored = _stored(storage, 4)
    if under_its_hash:
        header = BlockHeader.from_dict(stored["header"])
        header.timestamp += 1
        header.sign(validator)
        stored["header"] = header.to_dict()
    _store(storage, 5, stored, under_its_hash=under_its_hash)
    storage.close()

    with pytest.raises(RuntimeError,
                       match="the block stored at level 5 is not stored under its own level and its own hash"):
        _restart(tmp_path)


@pytest.mark.parametrize("level, text", [(5, "{not json"), (5, "{}"), (5, "[]"), (5, "null"), (9, "{not json")])
def test_restart_refuses_a_row_it_cannot_read_as_it_refuses_the_others(tmp_path, level, text):
    """A row that is not a block stopped the node on an error of the
    interpreter, without a word of what to do."""
    storage, chain, _, _ = _build(tmp_path, 10)
    storage.conn.execute("UPDATE blocks SET json = ? WHERE level = ?", (text, level))
    storage.close()

    with pytest.raises(RuntimeError, match=f"the stored block of level {level} cannot be read") as refusal:
        _restart(tmp_path)
    assert "The node does not start on them" in str(refusal.value)


def test_restart_refuses_a_database_that_holds_a_genesis_block_and_no_state(tmp_path):
    """What `init` left when it was stopped between its two writes, at the
    time it wrote the block first: the node started at height 0 on a state
    that held nothing, without a validator, and took no block after that."""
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


def test_control_the_certificate_of_a_block_under_the_snapshot_is_not_checked(tmp_path):
    """What a restart does not check. Whether two thirds of the stake
    endorsed a block is read against the validators of the state the block
    was applied to, and under the snapshot that state is not kept: block 5
    without its commits starts the node, and block 9 without them does
    not."""
    storage, chain, _, _ = _build(tmp_path, 10)
    stored = _stored(storage, 5)
    assert stored["commits"]
    stored["commits"], stored["endorsements"] = [], []
    _store(storage, 5, stored, under_its_hash=False)
    storage.close()

    assert _restart(tmp_path).height == 10


@pytest.mark.parametrize("level", [5, 8, 9, 10])
def test_control_the_signature_of_a_transaction_is_checked_where_its_block_is_applied(tmp_path, level):
    """What a restart does not check, again. The hash of a transaction does
    not cover its signature, so the transactions root of a header does not
    either, and a block that is not replayed is not applied again: with a
    signature that does not hold in the transfer of block 5, or of block 8,
    the block of the snapshot, the node starts. Above the snapshot the
    block is applied, and the node does not start."""
    storage, chain, _, _ = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    stored = _stored(storage, level)
    other = _stored(storage, level - 1)["transactions"][0]["signature"]
    assert stored["transactions"][0]["signature"] != other
    stored["transactions"][0]["signature"] = other
    _store(storage, level, stored, under_its_hash=False)
    storage.close()

    if level <= 8:
        assert _restart(tmp_path).height == 10
    else:
        with pytest.raises(RuntimeError, match=f"replay of block {level} from the snapshot of level 8"):
            _restart(tmp_path)


def test_control_a_peer_is_served_every_level_of_a_database_that_starts(tmp_path):
    storage, chain, _, _ = _build(tmp_path, 10)
    storage.close()

    restarted = _restart(tmp_path)
    assert [b.header.level for b in restarted.blocks] == list(range(11))
    assert [b.hash_hex() for b in restarted.blocks] == [b.hash_hex() for b in chain.blocks]
    assert _served(tmp_path, 1, 10) == list(range(1, 11))


@pytest.mark.parametrize("levels", [None, 3])
def test_control_a_database_without_its_block_of_level_0_is_not_initialised(tmp_path, levels):
    """A directory that holds nothing, and one whose first block is gone."""
    if levels is None:
        storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    else:
        storage, chain, _, _ = _build(tmp_path, levels)
        storage.conn.execute("DELETE FROM blocks WHERE level = 0")
    storage.close()

    with pytest.raises(RuntimeError, match="storage has no genesis block; run `init` first"):
        _restart(tmp_path)


def test_a_missing_block_is_said_before_a_note_that_lacks(tmp_path):
    """The stored blocks are read before the notes: of a database that lost
    a block and a note, the node says the block."""
    storage, chain, _, _ = _build(tmp_path, 8)
    storage.conn.execute("DELETE FROM blocks WHERE level = 3")
    storage.close()
    _forget(tmp_path, "head_level")

    with pytest.raises(RuntimeError, match="missing block at level 3"):
        _restart(tmp_path)


# ---------------------------------------------------------------------------
# 6. The page says the rules
# ---------------------------------------------------------------------------

def test_the_page_says_how_a_snapshot_is_written_and_what_a_restart_checks():
    page = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    persistence = " ".join(page.split("## Persistence")[1].split("\n## ")[0].split())
    assert "A snapshot and its level are written by one request" in persistence
    assert ("Then the stored blocks, as a chain of headers: every level from 0 to the head is there, "
            "stored under its own level and its own hash, and from level 1 on the header carries a "
            "signature that holds, names the stored block of the level before as its parent, and has "
            "the transactions root of the transactions stored with it.") in persistence
    assert "A database that holds blocks and no state is refused." in persistence
    assert ("Then the snapshot: the level it is taken for is not above the head of the stored chain, "
            "and, above level 0, the snapshot has the state root of the header of the block of that "
            "level.") in persistence
    assert ("A node that was stopped cleanly wrote its snapshot at its head and has nothing to replay: "
            "this is the check its snapshot gets.") in persistence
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
    """The node took the highest stored block for its head: with block 10
    removed it started at height 9 and said nothing. The head it noted is
    still block 10."""
    storage, _, _, _ = _build(tmp_path, 10)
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
    storage, _, _, _ = _build(tmp_path, 3)
    storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'", (note,))
    storage.close()
    with pytest.raises(RuntimeError, match="the note of the head of the stored chain cannot be read"):
        _restart(tmp_path)


def test_control_a_chain_cut_under_its_snapshot_is_refused_for_its_snapshot(tmp_path):
    """Cut down to a level under its snapshot, the stored chain was refused
    before the head was noted, and by the same message."""
    storage, _, _, _ = _build(tmp_path, 10)
    for level in (8, 9, 10):
        storage.conn.execute("DELETE FROM blocks WHERE level = ?", (level,))
    storage.close()
    with pytest.raises(RuntimeError, match="above the head of the stored chain, level 7"):
        _restart(tmp_path)


def test_restart_refuses_a_head_that_is_not_the_block_the_node_noted(tmp_path):
    """The head of a node stopped cleanly, replaced by a block that another
    key signed, stored under its own hash: every header holds, the snapshot
    has the state root of that head, and nothing is replayed. A peer
    refuses that block, whose proposer is no validator."""
    storage, chain, _, _ = _build(tmp_path, 8)
    stored, stranger = _stored(storage, 8), KernKeypair.generate()
    header = BlockHeader.from_dict(stored["header"])
    header.proposer, header.proposer_pubkey = stranger.address, stranger.public_key_b58
    header.sign(stranger)
    stored["header"] = header.to_dict()
    _store(storage, 8, stored, under_its_hash=True)
    storage.close()
    assert header.hash_hex() != chain.head.hash_hex()
    with pytest.raises(RuntimeError, match="noted block 8 as the head of its stored chain"):
        _restart(tmp_path)


def test_the_head_is_noted_by_the_request_that_stores_the_block(tmp_path):
    """One request stores a block and notes it as the head: a node that
    stops has both, or neither. A block stored again under the head does
    not move the note."""
    storage, chain, _, _ = _build(tmp_path, 3)
    assert _head_note(storage) == {"level": 3, "hash": chain.head.hash_hex()}
    assert storage.load_head_mark() == (3, chain.head.hash_hex())
    storage.save_block(chain.blocks[1])
    assert storage.load_head_mark() == (3, chain.head.hash_hex())
    storage.conn.execute("DELETE FROM state WHERE key = 'chain_head'")
    connection, requests = storage.conn, []

    def execute(*arguments):
        requests.append(arguments[0])
        return connection.execute(*arguments)

    storage.conn = types.SimpleNamespace(execute=execute)
    storage.save_block(chain.blocks[3])
    storage.conn = connection
    assert len(requests) == 1 and storage.load_head_mark() == (3, chain.head.hash_hex())
    storage.close()


@pytest.mark.parametrize("removed, left", [([10], 9), ([9, 10], 8), ([], 10)])
def test_restart_refuses_a_chain_whose_head_note_was_removed(tmp_path, removed, left):
    """A database without its head note was taken for one written before
    the head was noted: with that row removed, then block 10, the node
    started at height 9 and said nothing; with blocks 9 and 10, at height
    8. The format number says that this database had its note."""
    storage, _, _, _ = _build(tmp_path, 10)
    storage.conn.execute("DELETE FROM state WHERE key = 'chain_head'")
    for level in removed:
        storage.conn.execute("DELETE FROM blocks WHERE level = ?", (level,))
    assert storage.head_level() == left and storage.load_head_mark() is None
    storage.close()
    with pytest.raises(RuntimeError, match="does not hold the note of the head of its stored chain"):
        _restart(tmp_path)


@pytest.mark.parametrize("change", ["emptied", "one balance"])
def test_restart_refuses_a_state_of_level_0_that_is_not_the_one_init_wrote(tmp_path, change):
    """Nothing is replayed above the genesis block of a node that was just
    initialised, and the header of that block does not commit to the state
    `init` writes: an emptied state started the node at height 0, without
    a validator. `init` notes the state root of the state it writes."""
    node, validator = _initialised(tmp_path)
    storage = Storage(str(node), snapshot_interval=INTERVAL)
    state = storage.load_state()
    if change == "emptied":
        state = {}
    else:
        state["balances"][validator.address] += 1
    storage.save_state(state, 0)
    storage.close()
    with pytest.raises(RuntimeError, match="does not have the state root that `init` noted") as refusal:
        _restart(node)
    assert "synchronise it again from its peers, or restore a copy" in str(refusal.value)


def test_init_notes_the_head_and_the_state_root_of_the_state_it_writes(tmp_path):
    node, _ = _initialised(tmp_path)
    storage = Storage(str(node), snapshot_interval=INTERVAL)
    assert storage.load_first_state_root() == state_root_hex(storage.load_state())
    assert storage.load_head_mark() == (0, storage.get_block_by_level(0).hash_hex())
    storage.close()
    chain = _restart(node)
    assert chain.height == 0 and len(chain.validators) == 1


@pytest.mark.parametrize("change", ["one balance", "emptied", "nothing"])
def test_restart_refuses_a_state_of_level_0_whose_noted_root_was_removed(tmp_path, change):
    """The same for the state root that `init` notes. With that row
    removed, the state of level 0 was compared with nothing: one balance
    changed in it, and the node started at height 0 on that state; emptied,
    it started without a validator."""
    node, validator = _initialised(tmp_path)
    storage = Storage(str(node), snapshot_interval=INTERVAL)
    storage.conn.execute("DELETE FROM state WHERE key = 'first_state_root'")
    state = storage.load_state()
    if change == "emptied":
        state = {}
    elif change == "one balance":
        state["balances"][validator.address] += 1
    storage.save_state(state, 0)
    assert storage.load_first_state_root() is None and storage.head_level() == 0
    storage.close()
    with pytest.raises(RuntimeError, match="does not hold the note of the state root that `init` notes"):
        _restart(node)


def test_the_state_root_that_init_noted_is_compared_at_level_0_alone(tmp_path):
    """A node that `init` initialised, and that has stored blocks and a
    snapshot above level 0 since: the state root that `init` noted is the
    root of its first state, not of the state it has now."""
    node, validator = _initialised(tmp_path)
    storage = Storage(str(node), snapshot_interval=INTERVAL)
    chain = load_chain(storage)
    for level in range(1, INTERVAL + 1):
        block = propose_block(
            parent=chain.head,
            mempool=[],
            proposer_keypair=validator,
            proposer_pubkey_b58=validator.public_key_b58,
            state_before=chain.state,
            round_=chain.head.header.payload_round + 1,
        )
        chain.append(block, require_quorum=True)
        storage.save_block(block)
        storage.maybe_save_state(chain.state, level)
    assert storage.load_state_level() == INTERVAL and storage.load_first_state_root() is not None
    storage.close()
    assert _restart(node).height == INTERVAL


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
            "valid. These checks hold a database that was damaged, or restored in part. They do not hold "
            "a data directory that was rewritten whole.") in persistence
    assert "starts as before" not in persistence and "has no such note" not in persistence
    assert ("Before either, `init` writes a format number in the header of the database file, outside "
            "its tables. The number is 1: a database of that format holds three notes, the level of its "
            "snapshot, the state root of its first state and the head of its stored chain.") in persistence
    assert ("The format number comes before anything else, and before the node writes anything: a data "
            "directory that has another number, or none, was written by a node of another version, or was "
            "restored from an export that does not keep the number. The node reads nothing more of it, and "
            "leaves its database as it is.") in persistence
    assert "and the node reads nothing more of it. Then" not in persistence
    assert ("They do not hold a data directory that was rewritten whole. The notes are in that directory: a "
            "state of level 0 that was rewritten together with the state root `init` noted starts a node "
            "that holds no block above level 0, and is refused by the first block replayed above "
            "it.") in persistence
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


@pytest.mark.parametrize("lost", LOST, ids=["+".join(keys) for keys in LOST])
@pytest.mark.parametrize("levels", [0, 3, 10])
def test_restart_refuses_a_database_that_lost_a_note(tmp_path, levels, lost):
    """One row removed from the table `state` sent the restart down the
    path of a database that an older node wrote, without the check of that
    note. A database of this format holds its three notes at every level:
    the node does not start, and names each note that lacks."""
    storage, _, _, _ = _build(tmp_path, levels)
    storage.close()
    _forget(tmp_path, *lost)

    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert message.startswith("the data directory does not hold the note of "
                              + ", nor of ".join(NOTES[key] for key in lost) + ". ")
    for key, name in NOTES.items():
        assert (name in message) == (key in lost)
    assert "A database of this format holds its three notes from `init` on: this one has lost one or more." in message
    assert message.endswith("The node does not start on it; synchronise it again from its peers, or restore a "
                            "copy of its data directory.")


@pytest.mark.parametrize("number, version", [(0, "an earlier"), (-3, "an earlier"), (2, "a later"),
                                             (2**31 - 1, "a later")])
def test_restart_refuses_a_database_of_another_format(tmp_path, number, version):
    """A database that holds every note under another format number, or
    under none: a node of another version wrote it. Number 0 is what a
    database has when no node wrote a number in it, which is the case of
    every database written before `init` wrote one."""
    storage, _, _, _ = _build(tmp_path, 10)
    _note_format(storage, number)
    assert all(storage.conn.execute("SELECT 1 FROM state WHERE key = ?", (key,)).fetchone() for key in NOTES)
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
    """A note that is not what the node writes stopped the node on an error
    of the interpreter, or was taken for something else: a level written
    "8", 8.5 or true was read as a level, and a state root written null as
    a state root."""
    storage, _, _, _ = _build(tmp_path, 8)
    storage.conn.execute("UPDATE state SET json = ? WHERE key = ?", (text, key))
    storage.close()

    with pytest.raises(RuntimeError, match=re.escape(f"the note of {what} cannot be read (")) as refusal:
        _restart(tmp_path)
    assert str(refusal.value).endswith("): the data directory is damaged. The node does not start on it; "
                                       "synchronise it again from its peers, or restore a copy of its data "
                                       "directory.")


@pytest.mark.parametrize("level", [-1, -8])
def test_a_level_under_zero_is_no_level(tmp_path, level):
    """An old node wrote -1 for a snapshot whose level it did not know."""
    storage, _, _, _ = _build(tmp_path, 8)
    storage.close()
    _note_level(tmp_path, level)
    with pytest.raises(RuntimeError, match="does not hold the note of the level of its snapshot"):
        _restart(tmp_path)


def test_the_format_is_read_before_anything_else_of_an_initialised_directory(tmp_path):
    """A node does not read what a node of another version stored: with a
    block that cannot be read, a missing block and no state at all, a
    database of another format is refused for its format."""
    storage, _, _, _ = _build(tmp_path, 10)
    storage.conn.execute("UPDATE blocks SET json = '{not json' WHERE level = 5")
    storage.conn.execute("DELETE FROM blocks WHERE level = 7")
    storage.conn.execute("DELETE FROM state")
    _note_format(storage, 2)
    storage.close()

    with pytest.raises(RuntimeError, match="the data directory has the format number 2"):
        _restart(tmp_path)


@pytest.mark.parametrize("number", [0, FORMAT, 2])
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
    storage, _, _, _ = _build(tmp_path, 8)
    storage.conn.execute("DELETE FROM state")
    storage.conn.execute("DELETE FROM mempool")
    assert _format(storage) == FORMAT
    storage.close()
    with pytest.raises(RuntimeError, match="holds blocks up to level 8 and no state"):
        _restart(tmp_path)

    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert _format(storage) == FORMAT == storage.format_number()         # read back from the file
    storage.conn.execute("INSERT INTO state(key, json) VALUES ('head', '{}')")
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
    """A snapshot written without a level was the snapshot of an old
    database, taken for the state of the head. The node gives the level of
    every snapshot it writes, and `save_state` takes none by default."""
    level = inspect.signature(Storage.save_state).parameters["level"]
    assert level.default is inspect.Parameter.empty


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


@pytest.mark.parametrize("number", [0, 2])
def test_a_database_of_another_format_is_refused_before_anything_is_written_in_it(tmp_path, number):
    """Opening a database applies the schema of this node, and brings its
    mempool to the columns of today. That was done before the format number
    was looked at: a database of another version was refused, and it had
    been given the trigger and the index of this one. The version that wrote
    it then found a database that was no longer what it had left."""
    storage, _, _, _ = _build(tmp_path, 3)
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
    log are the same after the refusal. A connection that can write brings
    the log into the file when it closes."""
    storage, _, _, _ = _build(tmp_path / "live", 3)
    _note_format(storage, 0)
    stopped = tmp_path / "stopped"
    stopped.mkdir()
    for name in ("kern.sqlite", "kern.sqlite-wal"):            # what a node stopped dead leaves on its disk
        shutil.copyfile(tmp_path / "live" / name, stopped / name)
    storage.close()
    before = _files(stopped)
    assert before["kern.sqlite-wal"][0] > 0

    with pytest.raises(RuntimeError) as refusal:
        Storage(str(stopped))
    assert str(refusal.value) == kern.storage.other_format(0)
    after = _files(stopped)
    assert {name: after[name] for name in before} == before
    assert set(after) - set(before) <= {"kern.sqlite-shm"}


def test_the_look_finds_the_database_whatever_the_name_and_the_path_of_its_directory(tmp_path, monkeypatch):
    """The look opens the database by an address. In an address `#` ends
    the path, `%41` is read as an A, and a file is named from the root: a
    data directory named with those signs, and given by a relative path as
    `--data-dir ./data/node1` gives it, is looked at all the same."""
    storage, _, _, _ = _build(tmp_path / "node 1 #2 %41", 3)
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
    """`init` said that such a directory was already initialised, after it
    had applied its schema to it. It says what the node says, and leaves the
    database as it is."""
    node, _ = _initialised(tmp_path)
    _as_another_version_left_it(node, 0)
    before = _picture(node)
    capsys.readouterr()

    assert cmd_init(argparse.Namespace(genesis=str(tmp_path / "genesis.json"), data_dir=str(node))) == 1
    said = capsys.readouterr()
    assert _picture(node) == before
    assert "already initialized" not in said.err and said.out == ""
    assert said.err == f"error: {kern.storage.other_format(0)}\n"


def test_control_a_database_of_this_format_is_given_its_schema_when_it_is_opened(tmp_path):
    """The look at the format changes nothing for a database of this node:
    its schema is applied as before, and what is missing from it comes back."""
    storage, _, _, _ = _build(tmp_path, 3)
    storage.close()
    _as_another_version_left_it(tmp_path, FORMAT)
    assert "trigger note_chain_head" not in _picture(tmp_path)[1]
    assert _restart(tmp_path).height == 3
    assert {"trigger note_chain_head", "index mempool_sender"} <= set(_picture(tmp_path)[1])


def test_control_a_directory_without_a_block_is_opened_whatever_its_format(tmp_path):
    """A database that holds no block is not an initialised directory: it
    is opened, and `init` takes it, whatever number it has."""
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    _note_format(storage, 2)
    storage.close()
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert _format(storage) == 2 and storage.head_level() == -1
    storage.close()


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
    reads the table of the blocks, and no other one. A database of another
    number that holds the table of the state alone holds no block: it is
    opened, and given the schema."""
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
    storage, _, _, _ = _build(tmp_path, 3)
    _note_format(storage, 0)
    with pytest.raises(RuntimeError) as refusal:
        load_chain(storage)
    storage.close()
    assert str(refusal.value) == kern.storage.other_format(0)
    assert kern.storage.other_format(0) != kern.storage.other_format(2)
    assert "a later version of the node wrote it. " in kern.storage.other_format(2)


HEAD_LEVELS = [(8, 8.5), (8, 8.0), (8, "8"), (1, True)]


@pytest.mark.parametrize("levels, level", HEAD_LEVELS, ids=[repr(level) for _, level in HEAD_LEVELS])
def test_restart_refuses_a_head_note_whose_level_is_not_an_integer(tmp_path, levels, level):
    """The head note was read as the two others were before they were read
    strictly: a level written 8.5, 8.0 or "8" was taken for 8, and `true`
    for 1. With the hash of the real head, the node started."""
    storage, chain, _, _ = _build(tmp_path, levels)
    note = json.dumps({"level": level, "hash": chain.head.hash_hex()})
    storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'", (note,))
    storage.close()
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert str(refusal.value).startswith("the note of the head of the stored chain cannot be read (TypeError): "
                                         "the stored blocks are not one chain from level 0 to the head.")


@pytest.mark.parametrize("found", [12, None, ["00"], True])
def test_restart_refuses_a_head_note_whose_hash_is_not_a_text(tmp_path, found):
    """A hash that is not a text was turned into one, and the node said
    that its head had moved: the note itself is what cannot be read."""
    storage, _, _, _ = _build(tmp_path, 3)
    note = json.dumps({"level": 3, "hash": found})
    storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'", (note,))
    storage.close()
    with pytest.raises(RuntimeError, match=re.escape("the note of the head of the stored chain cannot be read "
                                                     "(TypeError)")):
        _restart(tmp_path)


def test_the_storage_reads_the_head_note_the_node_writes(tmp_path):
    storage, chain, _, _ = _build(tmp_path, 3)
    level, block_hash = storage.load_head_mark()
    assert (level, block_hash) == (3, chain.head.hash_hex()) and type(level) is int and type(block_hash) is str
    for note in ('{"level": 3.0, "hash": "00"}', '{"level": 3, "hash": 0}', '[3, "00"]', '"00"', "3"):
        storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'", (note,))
        with pytest.raises(TypeError):
            storage.load_head_mark()
    storage.close()


def test_control_a_state_of_level_0_rewritten_with_its_note_starts_a_node_without_a_block_above(tmp_path):
    """What the notes do not hold, and the page says: the state root that
    `init` noted is in the database it checks. Changed together, the state
    of level 0 and its note start a node that holds no block above level 0.
    The first block replayed above level 0 refuses that state
    (test_control_a_snapshot_of_level_0_is_checked_by_the_first_block_replayed)."""
    node, validator = _initialised(tmp_path)
    _change_a_balance(node, validator.address)
    with pytest.raises(RuntimeError, match="does not have the state root that `init` noted"):
        _restart(node)
    _note_the_root_of_the_stored_state(node)
    assert _restart(node).height == 0


# ---------------------------------------------------------------------------
# A row that cannot be read is refused, whatever makes it so
# ---------------------------------------------------------------------------

DEEP = "[" * 100_000 + "]" * 100_000        # nested without end: decoding it can take a process down
NOT_A_TEXT = b"\xff\x00\xff"                # what a row holds when it is not a text
DAMAGED = "the data directory is damaged. The node does not start on it; synchronise it again from its peers, " \
          "or restore a copy of its data directory."
UNREADABLE = [
    ('{"balances": ', "JSONDecodeError"), ("[]", "TypeError"), ('"a text"', "TypeError"), ("12", "TypeError"),
    ("true", "TypeError"), ("null", "TypeError"), (DEEP, "ValueError"), (NOT_A_TEXT, "UnicodeDecodeError"),
]
UNREADABLE_IDS = ["cut", "an array", "a text", "a number", "true", "null", "nested without end", "bytes"]
NO_ROOT = [
    ('{"state_root_function": "trie", "accounts_root": "00"}', "ValueError"),
    ('{"state_root_function": "trie", "balances": 5}', "AttributeError"),
]


def _rewrite(directory, key, text):
    """Put `text` at a row of the table `state`, as it is: a text that is
    not JSON, a value of another type, bytes that are not a text."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    assert storage.conn.execute("UPDATE state SET json = ? WHERE key = ?", (text, key)).rowcount == 1
    storage.close()


def _first_state(validator):
    """The state `_genesis` gives a chain that has a supply."""
    return {
        "balances": {validator.address: BALANCE},
        "nonces": {},
        "contracts": {},
        "validators": [{"address": validator.address, "pubkey": validator.public_key_b58, "stake": STAKE}],
        "total_supply": BALANCE + STAKE,
    }


@pytest.mark.parametrize("text, error", UNREADABLE, ids=UNREADABLE_IDS)
@pytest.mark.parametrize("levels", [0, 10])
def test_restart_refuses_a_snapshot_it_cannot_read(tmp_path, levels, text, error):
    """The snapshot was read without a check. A text that was not JSON
    stopped the node by a JSONDecodeError, a value that was not an object
    by an AttributeError, bytes by a UnicodeDecodeError, and `null` was
    taken for a database that holds no snapshot. A text nested without
    end stopped it by a RecursionError, or took the process down."""
    storage, _, _, _ = _build(tmp_path, levels)
    storage.close()
    _rewrite(tmp_path, "head", text)
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert str(refusal.value) == f"the stored snapshot cannot be read ({error}): {DAMAGED}"


@pytest.mark.parametrize("text, error", NO_ROOT, ids=["names accounts_root", "accounts of another type"])
@pytest.mark.parametrize("levels", [0, 10])
def test_restart_refuses_a_snapshot_whose_state_root_cannot_be_computed(tmp_path, levels, text, error):
    """An object is not a state for all that. With the function `trie`
    the state root is computed from the accounts, and what stood in their
    place stopped the node by an error of the interpreter."""
    storage, _, _, _ = _build(tmp_path, levels)
    storage.close()
    _rewrite(tmp_path, "head", text)
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert str(refusal.value) == f"the state root of the stored snapshot cannot be computed ({error}): {DAMAGED}"


@pytest.mark.parametrize("text", ["{}", '{"balances": 5}'], ids=["empty", "a member of another type"])
@pytest.mark.parametrize("levels", [0, 10])
def test_control_an_object_that_is_not_the_state_is_refused_for_its_state_root(tmp_path, levels, text):
    """What was refused already, and by the same words: an object whose
    state root is computed, and is not the one the node expects."""
    storage, _, _, _ = _build(tmp_path, levels)
    storage.close()
    _rewrite(tmp_path, "head", text)
    words = ("does not have the state root that `init` noted" if levels == 0
             else "does not have the state root of the header of block 8")
    with pytest.raises(RuntimeError, match=words):
        _restart(tmp_path)


@pytest.mark.parametrize("defect", [KeyError, TypeError, ZeroDivisionError])
def test_control_a_defect_of_the_state_root_is_not_said_as_a_refusal(tmp_path, monkeypatch, defect):
    """A refusal says that the data directory is damaged. An object that
    is not a state makes the state root raise an AttributeError or a
    ValueError, and nothing else; another error is a defect of the node,
    which the node does not say as a refusal: it keeps its trace."""
    storage, _, _, _ = _build(tmp_path, 10)
    storage.close()

    def raises(state):
        raise defect("a defect of the node")

    monkeypatch.setattr(kern.node, "state_root_hex", raises)
    with pytest.raises(defect) as error:
        _restart(tmp_path)
    assert type(error.value) is defect


@pytest.mark.parametrize("levels", [0, 10])
def test_control_a_database_without_the_row_of_its_snapshot_holds_no_state(tmp_path, levels):
    """A row that is gone is not a row that cannot be read: the refusal
    of a database that holds blocks and no state does not change."""
    storage, _, _, _ = _build(tmp_path, levels)
    assert storage.conn.execute("DELETE FROM state WHERE key = 'head'").rowcount == 1
    storage.close()
    with pytest.raises(RuntimeError, match=f"holds blocks up to level {levels} and no state"):
        _restart(tmp_path)


def test_the_storage_reads_a_snapshot_that_is_an_object_and_nothing_else(tmp_path):
    storage, chain, _, _ = _build(tmp_path, INTERVAL)
    assert storage.load_state() == chain.state and type(storage.load_state()) is dict
    for text in ("[]", '"a text"', "12", "true", "null"):
        storage.conn.execute("UPDATE state SET json = ? WHERE key = 'head'", (text,))
        with pytest.raises(TypeError, match="a state is an object"):
            storage.load_state()
    storage.conn.execute("DELETE FROM state WHERE key = 'head'")
    assert storage.load_state() is None
    storage.close()


@pytest.mark.parametrize("key, what, advice", [
    ("head_level", "the level of the stored snapshot", DAMAGED),
    ("first_state_root", "the state root that `init` noted", DAMAGED),
    ("chain_head", "the head of the stored chain", "the stored blocks are not one chain from level 0 to the head."),
])
def test_restart_refuses_a_note_nested_without_end(tmp_path, key, what, advice):
    """A note is measured before it is decoded, as a frame is: decoding
    this one stopped the node by a RecursionError, or took the process
    down."""
    storage, _, _, _ = _build(tmp_path, 10)
    storage.close()
    _rewrite(tmp_path, key, DEEP)
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert str(refusal.value).startswith(f"the note of {what} cannot be read (ValueError): {advice}")


@pytest.mark.parametrize("level", [5, 9])                # under the snapshot of level 8, and above it
def test_restart_refuses_a_stored_block_nested_without_end(tmp_path, level):
    storage, _, _, _ = _build(tmp_path, 10)
    storage.conn.execute("UPDATE blocks SET json = ? WHERE level = ?", (DEEP, level))
    storage.close()
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert str(refusal.value) == (
        f"the stored block of level {level} cannot be read (arrays and objects nested more than 64 deep): "
        "the stored blocks are not one chain from level 0 to the head. The node does not start on them; "
        "synchronise it again from its peers, or restore a copy of its data directory.")


@pytest.mark.parametrize("level", [5, 9])                # under the snapshot of level 8, and above it
def test_restart_refuses_a_stored_block_that_has_no_header(tmp_path, level):
    """A row that holds the transactions of a block and no header stopped
    the node by a KeyError: the one object that is not a block and that
    the reading of a block does not refuse by an error of its own."""
    storage, _, _, _ = _build(tmp_path, 10)
    stored = json.loads(storage.conn.execute("SELECT json FROM blocks WHERE level = ?", (level,)).fetchone()[0])
    del stored["header"]
    storage.conn.execute("UPDATE blocks SET json = ? WHERE level = ?", (json.dumps(stored), level))
    storage.close()
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert type(refusal.value) is kern.storage.Refusal
    assert str(refusal.value) == (
        f"the stored block of level {level} cannot be read (it has no 'header'): "
        "the stored blocks are not one chain from level 0 to the head. The node does not start on them; "
        "synchronise it again from its peers, or restore a copy of its data directory.")


def test_a_row_nested_without_end_is_refused_before_it_is_decoded(tmp_path, monkeypatch):
    """What takes a process down is the decoding itself, where a library
    has raised the recursion limit of the interpreter: py_ecc, which a
    node loads, raises it. The rows are measured on their text first."""
    rows = {"head": "the stored snapshot", "head_level": "the note of", "first_state_root": "the note of",
            "chain_head": "the note of"}
    decoded, loads = [], json.loads
    for key, words in rows.items():
        directory = tmp_path / key
        storage, _, _, _ = _build(directory, 3)
        storage.close()
        _rewrite(directory, key, DEEP)
        monkeypatch.setattr(json, "loads", lambda text, **more: (decoded.append(len(text)), loads(text, **more))[1])
        with pytest.raises(RuntimeError, match=f"{words}.* cannot be read"):
            _restart(directory)
        monkeypatch.setattr(json, "loads", loads)
    assert decoded and max(decoded) < len(DEEP) // 10


def test_a_snapshot_nests_as_deep_as_four_frames_and_no_deeper(tmp_path):
    """The limit of a frame is not the limit of a state. A snapshot that
    nests to the limit is read, and refused for its state root; one level
    deeper, it is not read."""
    limit = kern.storage.MAX_SNAPSHOT_DEPTH
    assert limit == 4 * kern.nesting.MAX_JSON_DEPTH == 256
    storage, _, _, _ = _build(tmp_path, 10)
    storage.close()
    _rewrite(tmp_path, "head", '{"deep": ' + "[" * (limit - 1) + "]" * (limit - 1) + "}")
    with pytest.raises(RuntimeError, match="does not have the state root of the header of block 8"):
        _restart(tmp_path)
    _rewrite(tmp_path, "head", '{"deep": ' + "[" * limit + "]" * limit + "}")
    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    assert str(refusal.value) == f"the stored snapshot cannot be read (ValueError): {DAMAGED}"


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
    nothing else that way. It is a RuntimeError, as every refusal was."""
    assert issubclass(kern.storage.Refusal, RuntimeError) and kern.storage.Refusal is not RuntimeError
    storage, _, _, _ = _build(tmp_path, 3)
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


def test_control_the_turn_of_a_proposer_is_not_checked_under_the_snapshot(tmp_path):
    """What a restart does not check, a third time. The head of a node
    stopped cleanly, replaced by a block that another key signed, with the
    head note rewritten for it: every header holds, the snapshot has the
    state root of that head, and nothing is replayed. The node starts,
    where a peer refuses that block, whose proposer is no validator. A
    data directory that was rewritten, notes included, is not held."""
    storage, chain, validator, _ = _build(tmp_path, 8)
    stored, stranger = _stored(storage, 8), KernKeypair.generate()
    header = BlockHeader.from_dict(stored["header"])
    header.proposer, header.proposer_pubkey = stranger.address, stranger.public_key_b58
    header.sign(stranger)
    stored["header"] = header.to_dict()
    _store(storage, 8, stored, under_its_hash=True)
    assert storage.conn.execute("UPDATE state SET json = ? WHERE key = 'chain_head'",
                                (json.dumps({"level": 8, "hash": header.hash_hex()}),)).rowcount == 1
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == 8 and restarted.head.header.proposer == stranger.address

    first = _first_state(validator)
    peer = Chain(Block.from_dict(chain.blocks[0].to_dict()), first["validators"], initial_state=first)
    for block in chain.blocks[1:8]:
        peer.append(Block.from_dict(block.to_dict()), require_quorum=True)
    with pytest.raises(ValueError, match="proposer is not in validator set"):
        peer.append(Block.from_dict(stored), require_quorum=True)


def test_control_the_state_root_that_init_noted_is_not_compared_above_level_0(tmp_path):
    """Above level 0 the snapshot is compared with the header of its
    block, and the note of `init` with nothing: another root in its place
    starts the node. A note that is not a text, or that is gone, is
    refused at every level."""
    storage, _, _, _ = _build(tmp_path, 10)
    storage.close()
    _rewrite(tmp_path, "first_state_root", json.dumps("00" * 32))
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
            "another type, a state whose root cannot be computed. Each row is measured before it is decoded, "
            "as a frame is, so a row nested without end is refused too: a note and a stored block nest 64 "
            "deep at most, a snapshot 256.") in persistence
    assert ("Above level 0 that note is not compared with anything: the snapshot is compared with the header "
            "of its block.") in persistence
