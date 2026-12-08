# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node that restarts is on the state of its chain, or it does not start.

The node keeps a snapshot of its state with the level it was taken at, and
on start-up it replays the stored blocks above that level. Four rules
hold that together.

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
"""
from __future__ import annotations

import argparse
import json
import time
import types
from pathlib import Path

import pytest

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
    Returns the storage, still open, the chain and the two keys."""
    validator, alice = KernKeypair.generate(), KernKeypair.generate()
    genesis, state = _genesis(validator, supply=supply)
    chain = Chain(genesis, state["validators"], initial_state=state)
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    storage.save_block(genesis)
    storage.save_state(chain.state, 0)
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


def _note_level(directory, level):
    """Write `level` beside the stored snapshot, whatever its state is the
    state of: what two separate requests could leave."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    storage.conn.execute(
        "INSERT OR REPLACE INTO state(key, json) VALUES ('head_level', ?)",
        (json.dumps(level),),
    )
    storage.close()


def _forget_the_level(directory):
    """Leave the stored snapshot as an old database holds it: with no level
    beside it."""
    storage = Storage(str(directory), snapshot_interval=INTERVAL)
    storage.conn.execute("DELETE FROM state WHERE key = 'head_level'")
    assert storage.load_state() is not None and storage.load_state_level() == -1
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


def test_restart_refuses_an_old_database_whose_snapshot_is_not_the_state_of_its_head(tmp_path):
    """An old database notes no level: its snapshot is taken for the state
    of its head, and compared with the header of the head. It used to be
    loaded as it was."""
    storage, chain, _, alice = _build(tmp_path, 8)
    storage.close()
    _change_a_balance(tmp_path, alice.address)
    _forget_the_level(tmp_path)

    with pytest.raises(RuntimeError, match="taken for the state of level 8, and it does not have "
                                           "the state root of the header of block 8"):
        _restart(tmp_path)


def test_restart_refuses_an_old_database_whose_snapshot_is_the_state_of_an_earlier_level(tmp_path):
    """The state of level 8 in a database whose head is block 10, with no
    level beside it: the node started at height 10 on the state of level 8."""
    storage, chain, _, _ = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    storage.close()
    _forget_the_level(tmp_path)

    with pytest.raises(RuntimeError, match="taken for the state of level 10, and it does not have "
                                           "the state root of the header of block 10"):
        _restart(tmp_path)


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
    of the genesis block. With one balance changed in it, block 1 does not
    leave the state of its header."""
    storage, chain, _, alice = _build(tmp_path, 3)
    assert storage.load_state_level() == 0 and storage.head_level() == 3
    storage.close()
    _change_a_balance(tmp_path, alice.address)

    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert "replay of block 1 from the snapshot of level 0 is refused" in message
    assert "state_root mismatch" in message
    assert "The node does not start on that state" in message


def test_control_a_state_noted_0_is_refused_even_when_the_replay_changes_nothing(tmp_path):
    """The state of level 3, noted 0, without a supply: replayed on it, the
    blocks 1 to 3 leave it as it is, and it is the state of the chain.
    Block 1 still does not leave the state of its header: a restart that
    looked at the last replayed block alone would start."""
    storage, chain, _, _ = _build(tmp_path, 3, supply=False)
    storage.save_state(chain.state, 0)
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


def test_control_an_old_database_starts_on_the_state_of_its_head(tmp_path):
    storage, chain, _, _ = _build(tmp_path, 8)
    storage.close()
    _forget_the_level(tmp_path)

    restarted = _restart(tmp_path)
    assert restarted.height == 8
    assert state_root_hex(restarted.state) == state_root_hex(chain.state)
    assert restarted.state["total_supply"] == chain.state["total_supply"]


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


def test_restart_refuses_an_old_database_with_a_block_missing(tmp_path):
    """A database that notes no level has its snapshot taken for the state
    of its head, and its blocks are read as any others."""
    storage, chain, _, _ = _build(tmp_path, 8)
    storage.conn.execute("DELETE FROM blocks WHERE level = 3")
    storage.close()
    _forget_the_level(tmp_path)

    with pytest.raises(RuntimeError, match="missing block at level 3"):
        _restart(tmp_path)


# ---------------------------------------------------------------------------
# 6. The page says the four rules
# ---------------------------------------------------------------------------

def test_the_page_says_how_a_snapshot_is_written_and_what_a_restart_checks():
    page = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    persistence = " ".join(page.split("## Persistence")[1].split("\n## ")[0].split())
    assert "A snapshot and its level are written by one request" in persistence
    assert ("The stored blocks first, as a chain of headers: every level from 0 to the head is there, "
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
    assert ("Legacy databases note no snapshot level: their snapshot is taken for the state of "
            "their head.") in persistence
    assert "load as-is" not in persistence
    coverage = " ".join(page.split("## Test coverage")[1].split("\n## ")[0].split())
    assert ("`tests/test_snapshot_restart.py` pins the six rules of persistence: a node stopped while "
            "it writes a snapshot restarts on the state of its chain, a restart refuses stored blocks "
            "that are not one chain of headers, it refuses a snapshot above level 0 that is not the "
            "state of its level, it refuses a replayed block that no node would take from a peer, it "
            "refuses a stored chain whose last block is not the head the node noted, and it refuses a "
            "state of level 0 that is not the one `init` wrote.") in coverage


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


def test_a_database_without_a_head_note_starts_and_gets_one_with_its_next_block(tmp_path):
    """A database written before the head was noted has no note: it starts
    as before, a start writes none, and the next block it stores does."""
    storage, chain, validator, alice = _build(tmp_path, 10)
    storage.conn.execute("DELETE FROM state WHERE key = 'chain_head'")
    storage.conn.execute("DELETE FROM blocks WHERE level = 10")          # and nothing says it lost a block
    storage.close()
    assert _restart(tmp_path).height == 9
    storage = Storage(str(tmp_path), snapshot_interval=INTERVAL)
    assert storage.load_head_mark() is None
    storage.save_block(chain.blocks[10])
    assert storage.load_head_mark() == (10, chain.head.hash_hex())
    storage.close()
    assert _restart(tmp_path).height == 10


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


def test_control_a_database_initialised_before_the_state_root_was_noted_starts_as_before(tmp_path):
    """Without the state root that `init` notes, a state of level 0 is
    compared with nothing, as before: the first block replayed above it
    checks it."""
    node, validator = _initialised(tmp_path)
    storage = Storage(str(node), snapshot_interval=INTERVAL)
    storage.conn.execute("DELETE FROM state WHERE key = 'first_state_root'")
    state = storage.load_state()
    state["balances"][validator.address] += 1
    storage.save_state(state, 0)
    storage.close()
    assert _restart(node).height == 0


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
    assert ("A database written before the node noted its head, or before `init` noted a state root, has "
            "no such note: it starts as before, and gets its head note with the next block it "
            "stores.") in persistence
