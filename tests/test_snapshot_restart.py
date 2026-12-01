# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node that restarts is on the state of its chain, or it does not start.

The node keeps a snapshot of its state with the level it was taken at, and
on start-up it replays the stored blocks above that level. Two rules hold
that together.

The snapshot and its level are written at once. They were written by two
requests, each committed on its own: a node that stopped between the two
kept the state of the new level under the number of the old one, replayed
blocks its state already held, and paid their rewards a second time. It
started without an error, on a state no other node had.

A replayed block is checked as a received block is: the state it leaves
has the state root of its header. A database whose snapshot is not the
state of its level stops the node instead of starting it.
"""
from __future__ import annotations

import json
import time
from pathlib import Path

import pytest

from kern.block import Block, BlockHeader, txs_merkle_root_hex
from kern.chain import Chain, apply_block, state_root_hex
from kern.consensus import propose_block
from kern.crypto import KernKeypair
from kern.node import load_chain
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
# 2. A replayed block is checked as a received block is
# ---------------------------------------------------------------------------

def test_restart_refuses_a_snapshot_noted_at_another_level(tmp_path):
    """The database a node could leave when it wrote the two apart: the
    state of level 8, noted 4. Replayed on it, block 5 pays a second time
    and does not leave the state of its header."""
    storage, chain, _, _ = _build(tmp_path, 8)
    assert storage.load_state_level() == 8
    storage.close()
    _note_level(tmp_path, 4)

    with pytest.raises(RuntimeError) as refusal:
        _restart(tmp_path)
    message = str(refusal.value)
    assert "replay of block 5 from the snapshot of level 4" in message
    assert "does not give the state root of its header" in message


def test_restart_refuses_a_snapshot_whose_state_is_not_the_state_of_its_level(tmp_path):
    """The level is right and one balance is not. Blocks 9 and 10 are above
    the snapshot: the first one replayed stops the node."""
    storage, chain, _, alice = _build(tmp_path, 10)
    assert storage.load_state_level() == 8
    snapshot = storage.load_state()
    snapshot["balances"][alice.address] += 1
    storage.save_state(snapshot, 8)
    storage.close()

    with pytest.raises(RuntimeError, match="replay of block 9 from the snapshot of level 8"):
        _restart(tmp_path)


def test_restart_refuses_a_stored_block_that_does_not_leave_the_state_of_its_header(tmp_path):
    """Every replayed block is checked, not the first one alone: block 9
    leaves the state of its header, and the header stored for block 10
    declares another state."""
    storage, chain, _, _ = _build(tmp_path, 10)
    row = storage.conn.execute("SELECT json FROM blocks WHERE level = 10").fetchone()
    stored = json.loads(row[0])
    assert stored["header"]["state_root"] == chain.head.header.state_root
    stored["header"]["state_root"] = "00" * 32
    storage.conn.execute("UPDATE blocks SET json = ? WHERE level = 10", (json.dumps(stored),))
    storage.close()

    with pytest.raises(RuntimeError, match="replay of block 10 from the snapshot of level 8"):
        _restart(tmp_path)


def test_restart_refuses_a_snapshot_noted_at_another_level_when_the_replay_changes_nothing(tmp_path):
    """Without a supply no block pays a reward, and a transfer that is
    replayed fails on its nonce: replayed on the state of level 8, the
    blocks 5 to 8 leave it as it is, and it is the state of the chain. The
    snapshot is still not the state of level 4, and block 5 does not leave
    the state of its header: the node does not start on a database that
    says otherwise."""
    storage, chain, _, _ = _build(tmp_path, 8, supply=False)
    storage.close()
    _note_level(tmp_path, 4)

    state = chain.state
    for block in chain.blocks[5:]:
        state, _ = apply_block(state, block)
    assert state_root_hex(state) == state_root_hex(chain.state)     # the replay changes nothing

    with pytest.raises(RuntimeError, match="replay of block 5 from the snapshot of level 4"):
        _restart(tmp_path)


# ---------------------------------------------------------------------------
# 3. Controls: what was right stays right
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


def test_control_a_clean_stop_leaves_nothing_to_replay(tmp_path):
    storage, chain, _, _ = _build(tmp_path, 10)
    storage.save_state(chain.state, chain.height)      # what the node does when it is stopped
    assert storage.load_state_level() == 10
    storage.close()

    restarted = _restart(tmp_path)
    assert restarted.height == 10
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


# ---------------------------------------------------------------------------
# 4. The page says both rules
# ---------------------------------------------------------------------------

def test_the_page_says_how_a_snapshot_is_written_and_what_a_restart_checks():
    page = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    persistence = " ".join(page.split("## Persistence")[1].split("\n## ")[0].split())
    assert "A snapshot and its level are written by one request" in persistence
    assert ("`load_chain` checks every block it replays as a received block is checked: "
            "the state it leaves has the state root of its header") in persistence
    assert "the node does not start" in persistence
    coverage = " ".join(page.split("## Test coverage")[1].split("\n## ")[0].split())
    assert "`tests/test_snapshot_restart.py`" in coverage
