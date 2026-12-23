# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.node
---------

The Kern node binary. Combines storage, chain state, P2P network, RPC
server, and (optionally) baker logic into a running process.

The consensus driver in this module wires kern.bft (the three-phase
Tenderbake-style engine) to kern.network: proposals travel as full blocks
on the "proposal" channel, pre-endorsements and endorsements as signed
ConsensusMessages on the "consensus" channel, and a block is appended
with require_quorum=True only once its endorsement quorum certificate
has been gathered. See docs/consensus-wire.md for the protocol.

CLI:

    python -m kern.node init  --genesis genesis.json --data-dir DIR
                              [--sign-from-level 1]
    python -m kern.node start --data-dir DIR --rpc-port 8732 --p2p-port 9732
                              [--baker-key keys/baker1.json]
                              [--sign-from-level LEVEL]
                              [--peer host:port ...]
                              [--block-time 1.0]
"""

from __future__ import annotations

import argparse
import ipaddress
import asyncio
import json
import logging
import os
import signal
import sqlite3
import sys
import time
from typing import Callable, Dict, List, Optional, Set, Tuple, TypeVar

from aiohttp import web

from .bft import (BftEngine, ConsensusMessage, MAX_ROUND_DISTANCE, MsgKind,
                  QuorumCertificate)
from .block import Block, BlockHeader, txs_merkle_root_hex
from .chain import (
    DROP, Chain, admission_error, fee_params, mempool_pass, mempool_verdict, state_root_hex,
    validate_and_apply,
)
from . import failpoints, nesting
from .consensus import (BakerConfig, propose_block, round_timeout, select_proposer,
                        DEFAULT_BLOCK_TIME_S)
from .crypto import KernKeypair
from .network import Network
from .rpc import build_app
from .signing_journal import JOURNAL_FILE, JournalError, SigningJournal
from .storage import (MEMPOOL_FULL, STORAGE_FORMAT, Refusal, Storage, last_snapshot_refused, other_format,
                      refused_by_sqlite, row_value, stopped_by_sqlite)
from .transaction import Transaction

LOG = logging.getLogger("kern.node")

# Dedup sets are advisory only (correctness never depends on them: stale
# blocks are rejected by level, duplicate txs by the mempool primary key,
# and repeated consensus messages are idempotent in the engine), so a
# blunt clear-on-overflow bound is sufficient.
MAX_SEEN_ENTRIES = 50_000

# The signing journal is compacted every this many finalized levels.
JOURNAL_COMPACT_EVERY = 64

# The fee of a slashing report of this validator, in mukrn: small, so that
# reporting stays cheap.
SLASH_REPORT_FEE = 1_000

# What a node answers to a second transaction of a sender for a nonce that
# another one already holds in its mempool: a block takes one of them at most.
NONCE_TAKEN = "a transaction of this sender with this nonce already waits"

# Configured peers that are not connected are tried again this often: a
# peer that was not listening yet when this node started, that restarted,
# or that a network cut separated, is connected again once it is reachable.
PEER_RETRY_SECONDS = 5.0


# ---------------------------------------------------------------------------
# Genesis utilities
# ---------------------------------------------------------------------------

def load_genesis(path: str) -> dict:
    """The genesis a file holds. Raises OSError when the file cannot be
    read, and ValueError when it does not hold a genesis a node may run:
    the file is measured before it is decoded, as a frame is
    (kern.nesting)."""
    with open(path, "rb") as f:
        genesis = nesting.decode(f.read())
    if not isinstance(genesis, dict):
        raise ValueError("a genesis is an object")
    check_genesis_safety(genesis)
    return genesis


# Seed bytes used by scripts/build_v1_genesis.py for its placeholder pool
# and baker addresses (bytes([b]) * 32). Their keys are public.
_PLACEHOLDER_SEED_BYTES = (0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xB0)


def check_genesis_safety(genesis: dict) -> None:
    """Refuse a genesis that names a mainnet while holding funds or stake
    on addresses whose private keys are public (audit 2, point 5).

    Devnet and test genesis files may use public seeds on purpose; only a
    chain_id containing "mainnet" triggers the check. Raises ValueError."""
    chain_id = str(genesis.get("chain_id") or "")
    if "mainnet" not in chain_id.lower():
        return
    if genesis.get("placeholder_keys"):
        raise ValueError(f"genesis {chain_id!r} is marked placeholder_keys; refusing to run it as mainnet")
    public = {KernKeypair.from_seed(bytes([b]) * 32).address for b in _PLACEHOLDER_SEED_BYTES}
    used = set(genesis.get("balances", {})) | {v.get("address") for v in genesis.get("validators", [])}
    leaked = sorted(used & public)
    if leaked:
        raise ValueError(
            f"genesis {chain_id!r} funds addresses derived from public placeholder seeds: {leaked}"
        )


def genesis_timestamp(genesis: dict) -> int:
    """The moment the genesis gives, in seconds. It is part of the header
    of the genesis block, hence of its hash, so it is read from the file
    and from nowhere else: a genesis without it is refused. With the time
    of the machine in its place, two operators who initialised their nodes
    from one file at two moments would start two chains."""
    timestamp = genesis.get("timestamp")
    if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
        raise ValueError("genesis has no usable `timestamp`: an integer number of seconds, "
                         "zero or more, is required")
    return timestamp


def build_genesis_block(genesis: dict) -> Block:
    """Build the genesis block (level 0). It has no transactions and a
    state_root computed from the pre-funded balances declared in the
    genesis dict. Everything in it comes from the genesis: two builds of
    one genesis give one block."""
    state = {
        "balances": dict(genesis.get("balances", {})),
        "nonces": {},
        "contracts": {},
        "validators": list(genesis.get("validators", [])),
    }
    proposer = genesis.get("genesis_proposer")
    if not (isinstance(proposer, dict) and isinstance(proposer.get("address"), str)
            and isinstance(proposer.get("pubkey"), str)):
        raise ValueError("genesis has no usable `genesis_proposer`: an object with an "
                         "`address` and a `pubkey` is required")
    header = BlockHeader(
        level=0,
        payload_round=0,
        timestamp=genesis_timestamp(genesis),
        parent_hash="0" * 64,
        state_root=state_root_hex(state),
        txs_root=txs_merkle_root_hex([]),
        proposer=proposer["address"],
        proposer_pubkey=proposer["pubkey"],
        signature=genesis.get("genesis_signature", "ksig" + "0" * 95),
    )
    # The genesis block's "signature" is a magic placeholder — every node
    # accepts it because it matches what's declared in genesis.json.
    return Block(header=header, transactions=[], commits=[])


# How load_chain ends when it refuses what is stored: what is wrong, and
# what the operator does about it.
_NO_START = ("the stored snapshot and the stored blocks do not agree. The node does "
             "not start on that state; synchronise it again from its peers, or "
             "restore a copy of its data directory.")


# How load_chain ends on a database that holds a note or a snapshot it cannot
# read.
_DAMAGED_NOTE = ("the data directory is damaged. The node does not start on it; synchronise it "
                 "again from its peers, or restore a copy of its data directory.")


# How load_chain ends on a database that lacks a note the node writes with
# what it stores.
_LOST_NOTE = ("A database of this format holds its three notes from `init` on: this one has "
              "lost one or more. The node does not start on it; synchronise it again from its "
              "peers, or restore a copy of its data directory.")


# How load_chain ends when the stored blocks are not a chain.
_NOT_A_CHAIN = ("the stored blocks are not one chain from level 0 to the head. The node "
                "does not start on them; synchronise it again from its peers, or restore "
                "a copy of its data directory.")


def _stored_blocks(storage: Storage) -> List[Block]:
    """The stored blocks, from level 0 to the head, checked as a chain of
    headers: every level is there, stored under its own level and its own
    hash; and from level 1 on, the header carries a signature that holds,
    names the stored block of the level before as its parent, and has the
    transactions root of the transactions stored with it.

    A block is not applied here. The signatures of its transactions, the
    turn of its proposer and the quorum that endorsed it are checked when a
    block is replayed, as they were when the node took the block: for a
    block that is not replayed, they are not checked again."""
    blocks: List[Block] = []
    parent_hash = ""
    for level, stored_hash, text in storage.iter_block_rows():
        if level != len(blocks):
            if not blocks:
                break
            raise Refusal(f"missing block at level {len(blocks)}: {_NOT_A_CHAIN}")
        try:
            b = Block.from_dict(row_value(text))
        except KeyError as exc:
            # The one object that is not a block and that the reading of a
            # block does not refuse by an error of its own: no header.
            raise Refusal(
                f"the stored block of level {level} cannot be read (it has no {exc}): {_NOT_A_CHAIN}") from None
        except ValueError as exc:
            raise Refusal(
                f"the stored block of level {level} cannot be read ({exc}): {_NOT_A_CHAIN}") from None
        block_hash = b.hash_hex()
        if b.header.level != level or block_hash != stored_hash:
            raise Refusal(
                f"the block stored at level {level} is not stored under its own level "
                f"and its own hash: {_NOT_A_CHAIN}")
        if level > 0:
            if not b.header.verify_signature():
                raise Refusal(
                    f"the header of the stored block {level} carries a signature that "
                    f"does not hold: {_NOT_A_CHAIN}")
            if b.header.parent_hash != parent_hash:
                raise Refusal(
                    f"the stored block {level} does not name the stored block {level - 1} "
                    f"as its parent: {_NOT_A_CHAIN}")
            if b.header.txs_root != txs_merkle_root_hex(b.transactions):
                raise Refusal(
                    f"the stored block {level} does not have the transactions root of "
                    f"its transactions: {_NOT_A_CHAIN}")
        blocks.append(b)
        parent_hash = block_hash
    if not blocks:
        raise Refusal("storage has no genesis block; run `init` first")
    return blocks


_Note = TypeVar("_Note")


def _read_note(what: str, load: Callable[[], _Note], advice: str) -> _Note:
    """A note of the database, as the storage reads it. A note that cannot
    be read stops the node by a refusal, as the other checks do, and not by
    an error of the interpreter."""
    try:
        return load()
    except (KeyError, TypeError, ValueError) as exc:
        raise Refusal(f"the note of {what} cannot be read ({type(exc).__name__}): {advice}") from None


def _read_snapshot(storage: Storage) -> Optional[dict]:
    """The stored snapshot, or None when the database holds none. A
    snapshot that cannot be read stops the node as a note does: a text
    that is not JSON, a value that is not an object, a text nested deeper
    than a state is."""
    try:
        return storage.load_state()
    except (TypeError, ValueError) as exc:
        raise Refusal(f"the stored snapshot cannot be read ({type(exc).__name__}): {_DAMAGED_NOTE}") from None


def _snapshot_root(state: dict) -> str:
    """The state root of the stored snapshot. An object whose state root
    cannot be computed is not a state: it stops the node by a refusal too.
    Such an object raises one of these two errors; any other error is a
    defect of the node, and keeps its trace."""
    try:
        return state_root_hex(state)
    except (AttributeError, ValueError) as exc:
        raise Refusal(f"the state root of the stored snapshot cannot be computed ({type(exc).__name__}): "
                      f"{_DAMAGED_NOTE}") from None


def load_chain(storage: Storage) -> Chain:
    """Load the chain from storage: the stored blocks, the latest state
    snapshot, then the replay of the stored blocks above the snapshot level.

    Snapshots are periodic (Storage.maybe_save_state), so after a crash
    at most `snapshot_interval` blocks are replayed.

    What is stored is checked before the node starts on it.

    The format number first (Storage.format_number), for a directory that
    holds a block: `init` writes that number before anything else, so a
    database with another number, or none, was written by a node of
    another version, or restored from an export that does not keep the
    number. Nothing more of it is read, and nothing is written in it: the
    storage refuses such a database when it opens it, before it applies
    its schema (kern.storage.other_format), and the check is made here
    again for a storage that is already open.

    Then the stored blocks, as a chain of headers (_stored_blocks): every
    level from 0 to the head is there, and each block is the block the one
    after it was built on. No block is applied there: of a block that is
    not replayed, this is all that is checked.

    Then the snapshot. A database that holds blocks and no state is
    refused. So is a database that lacks one of the three notes the node
    writes with what it stores: the level of its snapshot, the state root
    that `init` noted, and the head of its stored chain. A database of
    this format holds them from `init` on, so one that lacks a note has
    lost it: it is not taken for a database that an older node wrote.
    The level the snapshot is taken for is not above the head of
    the stored chain, and the snapshot has the state root of the header of
    the block of that level. A node that was stopped cleanly wrote its
    snapshot at its head and replays nothing: this is the check its
    snapshot gets.

    Then every replayed block, as a received block is checked, with the
    quorum that endorsed it (Chain.append): the node stored the block after
    that check, and the state it leaves has the state root of its header.

    Level 0 stands apart. The header of the genesis block carries no real
    signature and does not commit to the whole state `init` writes, so a
    snapshot of level 0 is not compared with it: it is compared with the
    state root that `init` noted with the state, and the first block
    replayed above it checks it as well.

    Last, the head. With each block it stores, the node notes the level
    and the hash of that block (Storage.load_head_mark): the last stored
    block is the block that was noted, so a stored chain that lost its
    last blocks does not start the node at a lower height.

    The snapshot is what the node trusts. Of the blocks at its level and
    under it, only the chain of headers is checked; and these checks hold
    a database that was damaged or restored in part, not a data directory
    that was rewritten whole, notes included.

    A database that fails one of these checks stops the node here,
    instead of starting it on a state that no other node has, or on
    stored blocks that are not one chain. It stops it by a refusal
    (kern.storage.Refusal), and so does what SQLite refuses to read of the
    database on the way."""
    try:
        return _checked_chain(storage)
    except sqlite3.Error as error:
        raise Refusal(refused_by_sqlite(error)) from None


def _checked_chain(storage: Storage) -> Chain:
    """The checks of load_chain, in its order."""
    number = storage.format_number()
    if number != STORAGE_FORMAT and storage.head_level() >= 0:
        raise Refusal(other_format(number))
    blocks = _stored_blocks(storage)
    head = len(blocks) - 1
    state = _read_snapshot(storage)
    if state is None:
        raise Refusal(
            f"the data directory holds blocks up to level {head} and no state. The node "
            "does not start on an empty state; if `init` was stopped before its end, "
            "remove the data directory and run `init` again, and otherwise synchronise "
            "the node again from its peers, or restore a copy of its data directory.")
    snap_level = _read_note("the level of the stored snapshot", storage.load_state_level, _DAMAGED_NOTE)
    first_root = _read_note("the state root that `init` noted", storage.load_first_state_root, _DAMAGED_NOTE)
    noted = _read_note("the head of the stored chain", storage.load_head_mark, _NOT_A_CHAIN)
    if snap_level < 0 or first_root is None or noted is None:
        lacking = [name for name, absent in (
            ("the level of its snapshot", snap_level < 0),
            ("the state root that `init` notes", first_root is None),
            ("the head of its stored chain", noted is None),
        ) if absent]
        raise Refusal(
            f"the data directory does not hold the note of {', nor of '.join(lacking)}. {_LOST_NOTE}")
    if snap_level > head:
        raise Refusal(
            f"the stored snapshot is taken for the state of level {snap_level}, "
            f"above the head of the stored chain, level {head}: {_NO_START}")
    root = _snapshot_root(state)
    if snap_level == 0 and root != first_root:
        raise Refusal(
            "the stored snapshot of level 0 does not have the state root that `init` noted "
            "for the state it wrote: it is not the state this node was initialised with. "
            "The node does not start on that state; synchronise it again from its peers, "
            "or restore a copy of its data directory.")
    if snap_level > 0 and root != blocks[snap_level].header.state_root:
        raise Refusal(
            f"the stored snapshot is taken for the state of level {snap_level}, "
            f"and it does not have the state root of the header of block {snap_level}: "
            f"{_NO_START}")
    chain = Chain(blocks[0], state.get("validators", []), initial_state=state)
    chain.blocks = blocks[:snap_level + 1]
    for b in blocks[snap_level + 1:]:
        try:
            chain.append(b, require_quorum=True)
        except ValueError as exc:
            raise Refusal(
                f"replay of block {b.header.level} from the snapshot of level {snap_level} "
                f"is refused ({exc}): {_NO_START}") from None
    if noted != (head, blocks[head].hash_hex()):
        raise Refusal(
            f"the node noted block {noted[0]} as the head of its stored chain, under the hash "
            f"{noted[1]}, and the last stored block is block {head}, under the hash "
            f"{blocks[head].hash_hex()}: {_NOT_A_CHAIN}")
    return chain


# ---------------------------------------------------------------------------
# Node
# ---------------------------------------------------------------------------

# Listening addresses. The RPC answers anyone who reaches it (including the
# transaction submission endpoint), so it stays on this machine unless the
# operator opens it; peers must reach the peer-to-peer layer.
DEFAULT_RPC_BIND = "127.0.0.1"
DEFAULT_P2P_BIND = "0.0.0.0"


class Node:
    def __init__(
        self,
        data_dir: str,
        chain: Chain,
        storage: Storage,
        baker: Optional[BakerConfig],
        rpc_port: int,
        p2p_port: int,
        peers: List[str],
        block_time: float,
        rpc_host: str = DEFAULT_RPC_BIND,
        p2p_host: str = DEFAULT_P2P_BIND,
    ):
        self.data_dir = data_dir
        self.chain = chain
        self.storage = storage
        self.baker = baker
        self.rpc_port = rpc_port
        self.p2p_port = p2p_port
        self.rpc_host = rpc_host
        self.p2p_host = p2p_host
        self.bootstrap_peers = peers
        self.block_time = block_time
        self.network: Optional[Network] = None
        self._app_runner: Optional[web.AppRunner] = None
        self._tasks: List[asyncio.Task] = []
        self._stop_event = asyncio.Event()
        # A node stops once (stop): `_closing` says that a stop is at work,
        # and `_closed` that it has ended, with the database closed.
        self._closing = False
        self._closed = asyncio.Event()
        # Why the node stopped by itself, when it did (_stop_for), or why a
        # node that was asked to stop wrote no last snapshot (stop): `start`
        # returns once the node is stopped, and what ran it ends on that.
        self.failure: Optional[str] = None

        # Consensus engine — present iff this node holds a validator key.
        self.bft: Optional[BftEngine] = None
        self.journal: Optional[SigningJournal] = None
        # Round management for the level currently being decided. Phase E:
        # every level starts at round 0 (consensus-locking.md 9.1).
        self._round: int = 0
        if baker is not None:
            self.bft = BftEngine(
                own_keypair=baker.keypair,
                own_pubkey_b58=baker.pubkey_b58,
                validator_set=list(chain.validators),
            )

        # Validated (pre-quorum) proposals, keyed by (level, block_hash).
        # Phase E: a payload keeps its hash across rounds, so one entry
        # serves every round in which it is proposed.
        self._pending: Dict[Tuple[int, str], Block] = {}
        self._seen_proposals: Set[Tuple[int, int, str, str, int]] = set()
        # Review of 84cbbcc: the first proposal seen for each (level, round),
        # as (block hash, signed PROPOSE, envelope). Only that block is
        # validated and kept; another one for the same (level, round) is
        # equivocation evidence, never validated or stored. Review of
        # e67ed17: the entry is kept even when that first block turns out
        # to be invalid, so a later block of the round is never voted on
        # unvalidated and the two signed messages stay available as evidence.
        # Review of 7e005a6: only that signed message can go further; any
        # other one for the round, even for the same block, is evidence.
        # Review of 12 November 2026: "that message" is what the proposer
        # signed, not the bytes of its signature. The same statement signed
        # again is the same proposal.
        self._round_proposal: Dict[Tuple[int, int], Tuple[str, ConsensusMessage, dict]] = {}
        # (level, hash) of proposed blocks that failed validation: checked once.
        self._invalid_proposals: Set[Tuple[int, str]] = set()
        self._relayed_conflicts: Set[Tuple[int, int]] = set()
        # (level, round) the engine was last told about.
        self._engine_pos: Tuple[int, int] = (-1, -1)
        # Advisory dedup sets (see MAX_SEEN_ENTRIES note above).
        self._seen_blocks: Set[str] = set()
        self._seen_txs: Set[str] = set()
        # The height at which this node last went through a mempool that
        # was full, and what it found then that waits, the row that gives
        # way first at the end (see _make_room).
        self._passed_at: int = -1
        self._giving_way: List[str] = []
        self._seen_cons: Set[Tuple[str, int, int, str, str]] = set()
        self._round_deadline: float = 0.0
        self._proposed_this_round: bool = False
        self._last_block_at: float = time.monotonic()
        self._last_sync_request: float = 0.0
        # Phase E: the signing journal is opened last, once every structure
        # it restores into (the pending blocks) exists.
        if self.bft is not None:
            self._open_signing_journal()

    # ------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        self.network = Network(
            host=self.p2p_host,
            port=self.p2p_port,
            on_block=self._on_block_msg,
            on_tx=self._on_tx_msg,
            get_head_level=lambda: self.chain.height,
            on_proposal=self._on_proposal_msg,
            on_consensus=self._on_consensus_msg,
            get_blocks_fn=self._get_blocks,
            on_peer_level=self._on_peer_level,
        )
        await self.network.start()

        # Configured peers: connect now, and again whenever a connection is
        # missing (it failed, or it closed).
        if self.bootstrap_peers:
            self._tasks.append(asyncio.create_task(self._maintain_peers()))

        # RPC.
        app = build_app(self)
        self._app_runner = web.AppRunner(app)
        await self._app_runner.setup()
        site = web.TCPSite(self._app_runner, self.rpc_host, self.rpc_port)
        await site.start()
        LOG.info("RPC listening on %s:%d", self.rpc_host, self.rpc_port)
        if not ipaddress.ip_address(self.rpc_host).is_loopback:
            LOG.warning("RPC reachable beyond this machine (%s): put a reverse proxy "
                        "and a firewall in front of it (docs/setup-validator.md)",
                        self.rpc_host)

        # Consensus driver (proposer + endorser duties).
        if self.baker is not None:
            self._tasks.append(asyncio.create_task(self._consensus_loop()))

        LOG.info("Kern node started — head level %d", self.chain.height)
        try:
            await self._stop_event.wait()
        finally:
            # Whoever stops the node, a signal, the node itself, or what runs
            # `start` and cancels it, `start` returns once the node has
            # closed what it opened.
            await self.stop()

    async def _maintain_peers(self) -> None:
        targets = []
        for spec in self.bootstrap_peers:
            host, port_s = spec.rsplit(":", 1)
            targets.append((host, int(port_s)))
        first = True
        while not self._stop_event.is_set():
            if self.network is not None:
                for host, port in targets:
                    if not self.network.is_connected_to(host, port):
                        await self.network.connect(host, port, quiet=not first)
            first = False
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=PEER_RETRY_SECONDS)
            except asyncio.TimeoutError:
                pass

    @property
    def stopping(self) -> bool:
        """True from the moment the node stops, because it is asked to or
        by itself (`failure` then says why). From there the node takes
        nothing more from its peers, proposes nothing, sends nothing it had
        signed, and its engine signs nothing."""
        return self._stop_event.is_set()

    def _halt(self) -> None:
        """The node stops here. `stop` closes what it opened afterwards."""
        self._stop_event.set()
        if self.bft is not None:
            self.bft.signing_stopped = True

    async def stop(self) -> None:
        """Stop the node, and close what it opened: its tasks, its network,
        its RPC and its database, after a last snapshot. A node stops once:
        a call that comes while another is at work, a second signal or
        `start` itself, waits for that one to end, and a call that comes
        after does nothing."""
        self._halt()
        if self._closing:
            await self._closed.wait()
            return
        self._closing = True
        LOG.info("Shutting down node...")
        try:
            for t in self._tasks:
                t.cancel()
            if self.network:
                await self.network.stop()
            if self._app_runner:
                await self._app_runner.cleanup()
            # Final exact snapshot so restart never has to replay. Not when the
            # node stops because it could not store a block: the chain it holds
            # is then ahead of the stored one, and its state would be noted for
            # a level the database does not hold.
            if self.failure is None:
                try:
                    self.storage.save_state(self.chain.state, self.chain.height)
                except sqlite3.Error as error:
                    # Every block is stored. The node lacks its last snapshot,
                    # and says so as a node that stops by itself does.
                    self.failure = last_snapshot_refused(self.chain.height, error)
                    LOG.critical("%s", self.failure)
        finally:
            # Whatever the steps above did, the database is closed, and the
            # data directory is free.
            self.storage.close()
            self._closed.set()

    def _stop_for(self, failure: str) -> None:
        """Stop the node for a failure it cannot go on from: `start`
        returns once the node is stopped, and `failure` says why."""
        if self.failure is None:
            self.failure = failure
            LOG.critical("%s", failure)
        self._halt()

    # ------------------------------------------------------------ helpers

    def _open_signing_journal(self) -> None:
        """Phase E (consensus-locking.md 9.2): open the signing journal and
        restore the lock, valid round and round of the level in progress.

        A journal that cannot be read is moved aside and a new one is
        started.

        A database that is below the lowest level of its journal went back
        further than the journal remembers (review of 41f5d0a): this
        validator does not sign up to the level before that one, and
        resumes once those levels have been finalized by others.

        A journal that holds no record is a missing one that left its file
        behind (review of 88eedb4): it does not say what this validator
        signed, whatever emptied it. Until the review of 41f5d0a the
        compaction of the node itself did, every 64 levels, until the next
        signature.

        A journal that does not say what this validator signed lets it
        sign nothing (review of 690f7b5): a missing one, one that holds
        nothing, one that was moved aside. Such a validator did not sign
        at the level in progress, and signed again once that level was
        finalized by others. That was right when its
        database was where it had been, and wrong when the database had
        gone back as well, which is what the journal would have said: the
        levels it had signed at were then above the level in progress, and
        it signed other blocks there. It now waits for its operator, who
        says from which level it signs (`--sign-from-level`). That word
        counts when it is above the head of this node, and is written in
        the journal, which says something from then on; it only raises
        what the journal says. A validator that joins a chain past genesis
        is told in the same way.

        That holds at genesis as well (review of 6f4fc9d). A validator
        without a journal was taken there for a new one, and signed: a
        data directory made again from genesis, for a key that had signed,
        built another block at level 1. A new database does not say that a
        key is new. The validators of a new chain are told when their data
        directory is made: `init --sign-from-level 1` writes that word in
        the journal.
        """
        assert self.bft is not None and self.baker is not None
        height = self.chain.height
        level = height + 1
        chain_id = self.chain.state.get("chain_id")
        path = os.path.join(self.data_dir, JOURNAL_FILE)
        why: Optional[str] = None       # why this journal does not say what its validator signed, when it does not
        moved = False
        try:
            journal = SigningJournal(path, chain_id)
            if journal.lowest_level() is None:
                if journal.existed:
                    why = (f"the signing journal in {self.data_dir} holds no record at height {height}: it does "
                           "not say what this validator signed")
                else:
                    why = (f"no signing journal in {self.data_dir} at height {height}: nothing says what this "
                           "validator signed")
        except JournalError as e:
            aside = f"{path}.unreadable-{int(time.time())}"
            why, moved = f"signing journal unreadable ({e}); moved to {aside}", True
            os.replace(path, aside)
            journal = SigningJournal(path, chain_id)
        word = self.baker.sign_from_level
        if word is not None and word <= height:
            # A level at or below the head says nothing of the levels above
            # it: so does a word left in a command since an earlier start.
            LOG.warning("--sign-from-level %d is not above the head of this node, at height %d: it says "
                        "nothing", word, height)
            word = None
        if word is not None and word > (journal.signs_from() or 0):
            try:
                journal.record_signs_from(word)
            except OSError as error:
                LOG.error("the signing journal in %s cannot be written (%s): not signing", self.data_dir, error)
                self.bft.signing_withheld = True
            else:
                LOG.warning("this validator signs from level %d on: its operator says so, and its signing "
                            "journal now holds it", word)
        signs_from = journal.signs_from()
        if why is not None:
            said = LOG.error if moved else LOG.warning
            if signs_from is None and not self.bft.signing_withheld:
                said("%s. Not signing until its operator says from which level it signs (--sign-from-level)", why)
                self.bft.signing_withheld = True
            elif moved:
                said("%s", why)         # a journal that was moved aside is said, whatever follows
        lowest = journal.lowest_level()
        if lowest is not None and level < lowest:
            LOG.warning("the database is at height %d and the signing journal starts at level %d: "
                        "the database is behind its journal. Not signing until level %d is "
                        "finalized by others", self.chain.height, lowest, lowest - 1)
            self.bft.no_signing_through_level = lowest - 1
        if signs_from is not None and level < signs_from:
            LOG.warning("this validator signs from level %d on and its database is at height %d: not signing "
                        "until level %d is finalized by others", signs_from, height, signs_from - 1)
            self.bft.no_signing_through_level = max(self.bft.no_signing_through_level, signs_from - 1)
        self.bft.journal = journal
        self.journal = journal
        self._restore_level(level)

    def _restore_level(self, level: int) -> None:
        """Bring back from the signing journal what this validator signed
        at `level`: its lock, its valid round with the certificate behind
        it, the round it had reached, and the blocks it kept.

        At start, for the level in progress, and after each block, for the
        level above it (review of 41f5d0a). A node whose database did not
        go back finds nothing there, and nothing is touched: it signs at a
        level, and keeps a block of it, only once it has the block below.
        One whose database went back, after a power cut or because an older
        copy was put back, finds what it signed, and can only finalize
        those blocks again.

        The certificate of a level is checked with the validators of that
        level, those of the state after the block below it (review of
        88eedb4): the engine is given the validators of the chain first.
        Right after a block that changed them, at an epoch boundary, it
        still held those of the level before, and ignored a certificate
        that only the new weights back."""
        assert self.bft is not None and self.journal is not None
        rec = self.journal.restore(level)
        if rec.max_round < 0 and not self.journal.blocks(level):
            return
        self._refresh_engine()
        if self.bft.restore_lock(level, rec.locked_round, rec.locked_hash,
                                 rec.valid_round, rec.valid_hash, rec.valid_qc):
            LOG.info("restored the pre-endorsement certificate of round %d at level %d "
                     "from the signing journal", rec.valid_round, level)
        self._round = max(0, rec.max_round)
        self._restore_kept_blocks(level, rec.locked_hash)

    def _compact_journal(self, level: int) -> None:
        """Let the signing journal forget what lies below `level`, the last
        finalized one, once the database is wholly on disk (review of
        41f5d0a): a block the journal has forgotten must not be one a power
        cut can still take from the database. When the database cannot be
        moved to disk now, the journal keeps its records until the next
        attempt, and what follows a block is not left half done for it."""
        assert self.journal is not None
        try:
            durable = self.storage.make_durable()
        except sqlite3.Error as error:
            LOG.error("signing journal: not compacted at level %d, SQLite could not move the database "
                      "to disk (%s); the journal keeps its records, next attempt in %d levels",
                      level, error, JOURNAL_COMPACT_EVERY)
            return
        if not durable:
            LOG.warning("signing journal: not compacted at level %d, the database is not wholly on disk "
                        "(a reader may hold it); the journal keeps its records, next attempt in %d levels",
                        level, JOURNAL_COMPACT_EVERY)
            return
        try:
            self.journal.compact(level + 1)
        except OSError as error:
            # Compacting removes what is no longer needed: a journal that
            # could not be rewritten is whole.
            LOG.error("signing journal: compaction failed at level %d (%s); the journal keeps "
                      "its records, next attempt in %d levels", level, error, JOURNAL_COMPACT_EVERY)

    def _restore_kept_blocks(self, level: int, locked_hash: Optional[str]) -> None:
        """Review of f24564b, P1: bring back the blocks this validator kept
        on disk before signing for them. A kept block is validated again
        before use. If this validator holds the quorum alone and is locked
        on one of its own blocks, its self-commit is counted again: that
        block is final, and the node finalizes it instead of staying locked
        on a hash it could no longer propose."""
        assert self.bft is not None and self.journal is not None
        parent = self.chain.head
        for d in self.journal.blocks(level):
            try:
                block = Block.from_dict(d)
            except (ValueError, KeyError, TypeError):
                continue
            err, _ = validate_and_apply(block, parent.header, self.chain.state,
                                        self.chain.validators, require_quorum=False)
            if err is not None:
                LOG.warning("kept block at level %d no longer valid: %s", level, err)
                continue
            h = block.hash_hex()
            block.endorsements, block.cert_round = [], None
            self._pending[(level, h)] = block
            LOG.info("restored kept block %d (hash %s) from the signing journal", level, h[:12])
            if block.commits and h == locked_hash:
                self._refresh_engine()
                if self._adopt_self_commit(block):
                    LOG.info("own self-commit for block %d counted again after restart", level)

    def _keep_block(self, block: Block) -> bool:
        """Write a block body to the signing journal's block file (synced)
        before anything is signed over it. False if it cannot be written:
        the caller then signs nothing."""
        if self.journal is None:
            return True
        d = block.to_dict()
        d["endorsements"] = []
        d.pop("cert_round", None)
        try:
            self.journal.record_block(block.header.level, block.hash_hex(), d)
        except OSError:
            LOG.exception("could not keep block %d on disk; not signing for it",
                          block.header.level)
            return False
        return True

    def _own_address(self) -> Optional[str]:
        return self.baker.keypair.address if self.baker is not None else None

    def _base_timeout(self) -> float:
        return max(2.0, self.block_time * 4)

    def _round_timeout(self) -> float:
        return round_timeout(self._base_timeout(), self._round)

    def _refresh_engine(self) -> None:
        if self.bft is not None:
            self.bft.validator_set = self.chain.validators
            self.bft.current_round = self._round
            self.bft.min_level = max(self.bft.min_level, self.chain.height + 1)

    async def _set_round(self, round_: int) -> None:
        """Move to `round_` at the level in progress and let the engine vote
        in it if its proposal and votes are already there."""
        self._round = round_
        self._proposed_this_round = False
        self._round_deadline = time.monotonic() + self._round_timeout()
        await self._sync_engine_round()

    async def _sync_engine_round(self) -> None:
        if self.bft is None:
            return
        pos = (self.chain.height + 1, self._round)
        if pos == self._engine_pos:
            return
        self._engine_pos = pos
        self._refresh_engine()
        await self._emit_consensus(self.bft.enter_round(*pos))
        self._prune_round_data()

    def _prune_round_data(self) -> None:
        """Review of 0695a80, P2: what the node keeps per round of the level
        in progress follows the engine's round window. Proposals of rounds
        that left the window are dropped, except those of the lock and the
        valid round, and so are the blocks that no kept proposal, lock or
        valid round refers to. A level that does not finalize for many
        rounds no longer accumulates one block per round in memory."""
        if self.bft is None:
            return
        level, cur = self.chain.height + 1, self._round
        kept = self.bft.kept_rounds(level)

        def in_reach(r: int) -> bool:
            return abs(r - cur) <= MAX_ROUND_DISTANCE or r in kept

        self._round_proposal = {k: v for k, v in self._round_proposal.items()
                                if k[0] != level or in_reach(k[1])}
        self._relayed_conflicts = {k for k in self._relayed_conflicts
                                   if k[0] != level or in_reach(k[1])}
        live = {v[0] for k, v in self._round_proposal.items() if k[0] == level}
        lv = self.bft.levels.get(level)
        if lv is not None:
            live |= {h for h in (lv.locked_hash, lv.valid_hash) if h is not None}
        self._pending = {k: v for k, v in self._pending.items()
                         if k[0] != level or k[1] in live}
        self._invalid_proposals = {k for k in self._invalid_proposals
                                   if k[0] != level or k[1] in live}

    @staticmethod
    def _trim(seen: set) -> None:
        if len(seen) > MAX_SEEN_ENTRIES:
            seen.clear()

    def _after_block_applied(self, block: Block, *, broadcast: bool) -> None:
        """Common bookkeeping once a block has been appended to the chain
        (self-finalized, gossiped, or synced)."""
        level = block.header.level
        try:
            self.storage.save_block(block)
            self.storage.maybe_save_state(self.chain.state, level)
            self.storage.remove_from_mempool([tx.hash_hex() for tx in block.transactions])
            # A block consumes a nonce of each of its senders, and with it any
            # other transaction this node held for that nonce: a peer can have
            # sent another one than the proposer took. Every node removes them,
            # not only the one that proposes, when its turn comes.
            nonces = self.chain.state["nonces"]
            self.storage.remove_consumed({tx.sender: nonces.get(tx.sender, 0) for tx in block.transactions})
        except sqlite3.Error as error:
            # A node that cannot store what it finalises does not go on: the
            # chain it holds would move, the stored one would not, and it
            # would sign from a chain a restart does not find.
            self._stop_for(stopped_by_sqlite(level, error))
            return
        self._seen_blocks.add(block.hash_hex())
        self._trim(self._seen_blocks)
        # Reset consensus context for the next level.
        self._pending = {k: v for k, v in self._pending.items() if k[0] > level}
        if self.bft is not None:
            self.bft.prune_below(level + 1)
        if self.journal is not None and level % JOURNAL_COMPACT_EVERY == 0:
            self._compact_journal(level)
        self._seen_proposals = {k for k in self._seen_proposals if k[0] > level}
        self._round_proposal = {k: v for k, v in self._round_proposal.items() if k[0] > level}
        self._invalid_proposals = {k for k in self._invalid_proposals if k[0] > level}
        self._relayed_conflicts = {k for k in self._relayed_conflicts if k[0] > level}
        self._round = 0
        self._proposed_this_round = False
        if self.journal is not None:
            # What this validator signed at the level it enters, if its
            # database went back: its lock, its round and its kept blocks.
            self._restore_level(level + 1)
        self._round_deadline = time.monotonic() + self._round_timeout()
        self._last_block_at = time.monotonic()
        self._record_finalized(block)
        LOG.info("finalized block %d (hash %s, %d txs, %d quorum entries)",
                 level, block.hash_hex()[:12], len(block.transactions),
                 len(block.commits) + len(block.endorsements))
        if broadcast and self.network:
            asyncio.create_task(self.network.broadcast_block(block.to_dict()))

    def _record_finalized(self, block: Block) -> None:
        """Chain metrics move only when a block is appended to the chain,
        never while a proposal is validated (apply_block runs for both)."""
        from .observability import REGISTRY
        REGISTRY.gauge("kern_chain_height").set(block.header.level)
        REGISTRY.gauge("kern_total_supply_mukrn").set(self.chain.state.get("total_supply", 0))
        REGISTRY.gauge("kern_validator_count").set(len(self.chain.validators))
        REGISTRY.counter("kern_blocks_applied_total").inc()
        if block.header.proposer == self._own_address():
            REGISTRY.counter("kern_blocks_produced_total").inc()
        REGISTRY.gauge("kern_consensus_last_finalized_round").set(
            block.cert_round if block.cert_round is not None else block.header.payload_round)

    def refresh_metrics(self) -> None:
        """Gauges read from the node's live state, refreshed at each scrape."""
        from .observability import REGISTRY
        REGISTRY.gauge("kern_chain_height").set(self.chain.height)
        REGISTRY.gauge("kern_mempool_size").set(self.storage.mempool_size())
        REGISTRY.gauge("kern_peers_connected").set(
            getattr(self.network, "connection_count", 0) if self.network is not None else 0)
        REGISTRY.gauge("kern_consensus_level").set(self.chain.height + 1)
        REGISTRY.gauge("kern_consensus_round").set(self._round)
        REGISTRY.gauge("kern_consensus_proposal_evidence").set(
            len(self.bft.proposal_evidence) if self.bft is not None else 0)

    # ------------------------------------------------------------ consensus

    async def _consensus_loop(self) -> None:
        assert self.baker is not None and self.bft is not None
        LOG.info("consensus driver started for %s", self.baker.keypair.address)
        tick = min(0.2, self.block_time / 5) if self.block_time > 0 else 0.2
        self._round_deadline = time.monotonic() + self._round_timeout()
        await self._recover()
        while not self.stopping:
            try:
                await asyncio.sleep(tick)
                if self.stopping:
                    break               # the node stopped while the loop slept: it goes through no round more
                now = time.monotonic()
                self._refresh_engine()

                if now > self._round_deadline:
                    LOG.info("round timeout at level %d — advancing to round %d",
                             self.chain.height + 1, self._round + 1)
                    from .observability import REGISTRY
                    REGISTRY.counter("kern_consensus_round_timeouts_total").inc()
                    await self._set_round(self._round + 1)
                else:
                    skip = self.bft.round_to_skip_to(self.chain.height + 1)
                    if skip is not None:
                        LOG.info("more than a third of the stake is at round %d — "
                                 "moving there", skip)
                        await self._set_round(skip)
                await self._sync_engine_round()

                parent = self.chain.head
                proposer = select_proposer(
                    parent_hash_hex=parent.hash_hex(),
                    validators=self.chain.validators,
                    round_=self._round,
                )
                if (proposer["address"] == self.baker.keypair.address
                        and not self._proposed_this_round
                        and now - self._last_block_at >= self.block_time):
                    await self._propose(parent)

                await self._try_finalize()
            except asyncio.CancelledError:
                break
            except Exception:
                LOG.exception("consensus loop error")

    async def _recover(self) -> None:
        """First step after start: let the engine act on the round restored
        from the journal, and finalize a block whose certificate is already
        complete (a restored self-commit of a validator holding the quorum
        alone)."""
        await self._sync_engine_round()
        await self._try_finalize()

    async def _propose(self, parent: Block) -> None:
        """Propose at the current round (consensus-locking.md, rule 5): the
        block of the engine's valid round when there is one, with its
        pre-endorsement certificate as proof; otherwise a new payload."""
        assert self.baker is not None and self.bft is not None
        if self.stopping:
            return                      # building a block signs it: a node that stops proposes nothing
        level, r = parent.header.level + 1, self._round
        if self.bft.signing_withheld or level <= self.bft.no_signing_through_level:
            return                      # it does not sign at this level: it builds no block to sign there
        self._proposed_this_round = True
        lv = self.bft.level_state(level)
        block: Optional[Block] = None
        valid_round, proof = -1, None
        if lv.valid_round >= 0 and lv.valid_hash is not None:
            cand = self._pending.get((level, lv.valid_hash))
            qc = self.bft.find_preendorse_qc(level, lv.valid_round, lv.valid_hash)
            if cand is not None and qc is not None:
                block, valid_round, proof = cand, lv.valid_round, qc
        if block is None:
            evicted: list = []
            # The whole mempool is offered, as rows; the proposer stops
            # reading when its block is full.
            block = propose_block(
                parent=parent,
                mempool=self.storage.waiting(),
                proposer_keypair=self.baker.keypair,
                proposer_pubkey_b58=self.baker.pubkey_b58,
                state_before=self.chain.state,
                round_=r,
                max_txs=self.baker.max_txs_per_block,
                evict_out=evicted,
            )
            if evicted:
                # Transactions that no block will charge (consumed nonce,
                # sender that cannot pay the fee, bad signature, ...) are
                # dropped so they are not looked at forever.
                self.storage.remove_from_mempool(evicted)
            if not self._keep_block(block):
                return
            if block.commits:
                if not self._adopt_self_commit(block):
                    LOG.warning("not proposing at level %d round %d: own endorsement "
                                "refused by the lock or the signing journal", level, r)
                    return
                failpoints.hit("after_self_commit")
        h = block.hash_hex()
        proposal = self.bft.make_proposal(level, r, h, valid_round)
        if proposal is None:
            LOG.warning("not proposing at level %d round %d: refused by the signing "
                        "journal", level, r)
            return
        failpoints.hit("after_proposal_signed")
        self._pending[(level, h)] = block
        envelope = self._envelope(block, proposal, proof)
        self._round_proposal.setdefault((level, r), (h, proposal, envelope))
        self._seen_proposals.add((level, r, h, proposal.validator, valid_round))
        LOG.info("proposed block %d round %d (payload round %d, valid round %d, "
                 "hash %s, %d txs)", level, r, block.header.payload_round,
                 valid_round, h[:12], len(block.transactions))
        if self.network:
            await self.network.broadcast_proposal(envelope)
            failpoints.hit("after_proposal_broadcast")
        # Self-deliver the proposal to our own engine: emits our
        # pre-endorsement, which loops back through _ingest_consensus and,
        # in single-validator operation, drives the full pre-endorse →
        # endorse → quorum-certificate sequence within this tick.
        out = self.bft.on_proposal(level, r, h, valid_round=valid_round, proof=proof,
                                   proposal_msg=proposal)
        await self._emit_consensus(out)

    def _adopt_self_commit(self, block: Block) -> bool:
        """The self-commit of a proposer holding the quorum alone goes
        through the engine (journal and lock) before the block is shown."""
        assert self.bft is not None and self.baker is not None
        addr, _, sig = block.commits[0].partition(":")
        msg = ConsensusMessage(kind=MsgKind.ENDORSE, level=block.header.level,
                               round=block.header.payload_round,
                               block_hash=block.hash_hex(), validator=addr,
                               validator_pubkey=self.baker.pubkey_b58, signature=sig)
        return self.bft.adopt_self_commit(msg)

    @staticmethod
    def _envelope(block: Block, proposal: ConsensusMessage,
                  proof: Optional[QuorumCertificate]) -> dict:
        b = block.to_dict()
        # A proposal carries no quorum yet: the endorsements of the round
        # that finalizes it are added by each node.
        b["endorsements"] = []
        b.pop("cert_round", None)
        return {"block": b, "proposal": proposal.to_dict(),
                "proof": proof.to_dict() if proof is not None else None}

    async def _emit_consensus(self, msgs: List[ConsensusMessage]) -> None:
        for m in msgs:
            if self.stopping:
                return                  # a vote signed before the node stopped is in its journal, and stays there
            if m.kind == MsgKind.ENDORSE and m.validator == self._own_address():
                failpoints.hit("before_endorse_broadcast", m.level)
            if self.network:
                await self.network.broadcast_consensus(m.to_dict())
            await self._ingest_consensus(m, from_wire=False)

    async def _ingest_consensus(self, msg: ConsensusMessage, *, from_wire: bool) -> None:
        if self.bft is None or self.stopping:
            return                      # a node that stops counts no vote, relays none, and reports no evidence
        # PROPOSE never rides the consensus channel in this protocol:
        # proposals travel as full blocks so that a validator only ever
        # pre-endorses a hash whose block it has fully validated. Drop
        # bare PROPOSE messages from the wire.
        if from_wire and msg.kind == MsgKind.PROPOSE:
            return
        # Phase C (external review, point C): the dedup key includes the
        # block hash. It used to be (kind, level, round, validator), so a
        # second, CONFLICTING vote from the same validator was dropped here
        # and the equivocation never reached the engine or the network.
        key = (msg.kind.value, msg.level, msg.round, msg.validator, msg.block_hash)
        # A vote from the wire comes here only when the engine wants it
        # (_on_consensus_msg), so the engine is what recognizes a vote
        # already held. The set below only spares the engine the votes
        # this node made or read in a proposal. It never hides a vote
        # received from a peer: an entry of `commits` whose signature did
        # not verify is in the set without being in the engine.
        if not from_wire and key in self._seen_cons:
            return
        self._seen_cons.add(key)
        self._trim(self._seen_cons)
        out = self.bft.on_message(msg)
        if from_wire and self.network:
            # Relay it for mesh propagation: the first vote of a validator
            # for this (kind, level, round), or the first one that conflicts
            # with it, so every node holds the evidence. The engine wants
            # nothing more from that validator there, so nothing more of it
            # is relayed.
            asyncio.create_task(self.network.broadcast_consensus(msg.to_dict()))
        self._submit_evidence()
        await self._emit_consensus(out)
        await self._try_finalize()

    def _submit_evidence(self) -> None:
        """Turn equivocation evidence gathered by the engine into a signed
        SLASH_CONSENSUS_EQUIVOCATION transaction from this validator, added
        to the local mempool and gossiped. The chain re-verifies the
        evidence and slashes each offence once, so duplicate reports from
        several validators are harmless (they fail and pay their fee)."""
        if self.bft is None or self.baker is None or not self.bft.pending_evidence:
            return
        from .transaction import make_slash_consensus_equivocation
        from .observability import REGISTRY
        kp = self.baker.keypair
        # A report pays its fee like any transaction, and a transaction whose
        # sender cannot pay is taken by no mempool and removed by every
        # proposer. A validator that cannot pay for its reports, after what
        # it already has waiting, keeps the evidence in the engine and files
        # it when it can: filed now, the evidence would be lost.
        held = self.chain.state.get("balances", {}).get(kp.address, 0)
        owed = self.storage.waiting_fees(kp.address) + SLASH_REPORT_FEE * len(self.bft.pending_evidence)
        if held < owed:
            return
        taken = self.bft.take_evidence()
        REGISTRY.counter("kern_consensus_vote_equivocations_total").inc(len(taken))
        for ev in taken:
            try:
                # Phase D: several reports can be filed before any of them
                # is included; each needs its own nonce. It is the first one
                # that neither the chain nor a transaction of this validator
                # that still waits has taken, so that no report is left
                # behind a nonce nothing will ever consume.
                nonce = self.storage.next_free_nonce(
                    kp.address, self.chain.state.get("nonces", {}).get(kp.address, 0))
                tx = make_slash_consensus_equivocation(
                    kp, ev.msg_a.to_dict(), ev.msg_b.to_dict(), nonce=nonce, fee=SLASH_REPORT_FEE,
                    chain_id=self.chain.state.get("chain_id"),
                )
                refused = self.admit_transaction(tx)
                if refused == MEMPOOL_FULL:
                    # A mempool without room says nothing against the
                    # report, and the evidence has left the engine: it
                    # goes back there, and is filed when there is room.
                    self.bft.pending_evidence.append(ev)
                    continue
                if refused is not None:
                    LOG.warning("slashing evidence against %s not filed: %s", ev.offender, refused)
                    continue
                LOG.warning("submitted slashing evidence against %s (tx %s)",
                            ev.offender, tx.hash_hex()[:12])
                if self.network:
                    asyncio.create_task(self.network.broadcast_tx(tx.to_dict()))
            except Exception:
                LOG.exception("could not submit slashing evidence against %s", ev.offender)

    async def _try_finalize(self) -> None:
        """Append any pending proposal whose endorsement quorum certificate
        has been reached. commits stay exactly as proposed (they feed the
        state_root); the wire QC goes into block.endorsements, sorted for
        a deterministic encoding."""
        if self.bft is None or self.stopping:
            return
        level = self.chain.height + 1
        for (lvl, h), block in list(self._pending.items()):
            if lvl != level:
                continue
            # Phase E: an endorsement certificate at ANY round finalizes
            # the payload; its round is stored as cert_round.
            qc = self.bft.find_endorse_qc(lvl, h)
            if qc is None:
                continue
            block.cert_round = qc.round
            block.endorsements = sorted(
                f"{addr}:{sig}" for addr, sig in qc.signatures.items()
            )
            try:
                self.chain.append(block, require_quorum=True)
            except ValueError as e:
                LOG.error("finalization failed at level %d: %s", lvl, e)
                continue
            self._after_block_applied(block, broadcast=True)
            break

    # ------------------------------------------------------------ network in

    async def _on_proposal_msg(self, envelope: dict) -> None:
        """A proposal: {"block", "proposal" (signed PROPOSE), "proof"}.

        Checks, in order (docs/consensus-wire.md): decoding; level; the
        PROPOSE signature and its signer being the proposer selected for
        the proposal round; the first signed proposal of the round is then
        recorded (a different later one is only evidence); the valid round (-1 for a new payload, whose
        payload round is then the proposal round; otherwise a verified
        pre-endorsement certificate for the block at valid_round, with
        payload_round <= valid_round < round); full validation of the block,
        including the header proposer of the payload round. Only then the
        engine sees it."""
        if self.stopping:
            return                      # the node is stopping: it takes no proposal
        try:
            if not isinstance(envelope, dict):
                raise ValueError("proposal: expected an object")
            block = Block.from_dict(envelope.get("block"))  # type: ignore[arg-type]
            pmsg = ConsensusMessage.from_dict(envelope.get("proposal"))  # type: ignore[arg-type]
            raw_proof = envelope.get("proof")
            proof = QuorumCertificate.from_dict(raw_proof) if raw_proof is not None else None
        except (ValueError, KeyError, TypeError) as e:
            LOG.warning("rejected proposal: %s", e)
            return
        h = block.hash_hex()
        level = self.chain.height + 1
        r, vr = pmsg.round, pmsg.valid_round
        if (block.header.level != level or pmsg.kind != MsgKind.PROPOSE
                or pmsg.level != level or pmsg.block_hash != h):
            return
        key = (level, r, h, pmsg.validator, vr)
        if key in self._seen_proposals or h in self._seen_blocks:
            return
        if self.bft is not None and not self.bft.in_window(level, r):
            return
        if not pmsg.verify_signature():
            return
        parent = self.chain.head
        validators = self.chain.validators
        expected = select_proposer(parent_hash_hex=parent.hash_hex(),
                                   validators=validators, round_=r)
        if expected["address"] != pmsg.validator:
            LOG.warning("proposal at level %d round %d from illegitimate "
                        "proposer %s", level, r, pmsg.validator)
            return
        # Review of 0695a80, P2: the first signed PROPOSE of the selected
        # proposer occupies its (level, round) before the valid round is
        # checked, so that a later, different proposal is kept as evidence
        # even when the first one fails those checks (as section 10.8 does
        # for a block that fails validation).
        first = self._round_proposal.setdefault((level, r), (h, pmsg, envelope))
        if first[1] is not pmsg and not first[1].same_statement(pmsg):
            # Review of 7e005a6: another signed PROPOSE for this (level,
            # round), whether for another block or for the same block with
            # another valid round. Only the message that occupies the round
            # can go further (it may come back with a valid proof, which the
            # proposer does not sign); this one is evidence, relayed once
            # with the first so that other nodes keep it too, and never
            # validated, stored, kept or voted on (reviews of e67ed17 and
            # 7e005a6). The two are compared on what is signed: the same
            # statement under other signature bytes is not another proposal
            # (review of 12 November 2026; the comparison used to include
            # the signature).
            if self.bft is not None:
                self.bft.record_proposal_equivocation(first[1], pmsg)
            if self.network and (level, r) not in self._relayed_conflicts:
                self._relayed_conflicts.add((level, r))
                for env in (first[2], envelope):
                    asyncio.create_task(self.network.broadcast_proposal(env))
            LOG.warning("conflicting proposal at level %d round %d from %s: kept as evidence, "
                        "not validated", level, r, pmsg.validator)
            return
        # The valid round and the payload round are signed by the proposer
        # (the block hash binds the header): a wrong one is the proposer's
        # fault, and the round stays occupied by that proposal. The proof is
        # not signed by the proposer and a relay may have damaged it, so a
        # bad proof is only refused here: the same signed proposal arriving
        # later with a valid proof is accepted (it is not marked as seen).
        if vr < 0:
            if block.header.payload_round != r:
                LOG.warning("new proposal at level %d round %d with payload round %d",
                            level, r, block.header.payload_round)
                return
        else:
            if not block.header.payload_round <= vr < r:
                LOG.warning("re-proposal at level %d round %d: payload round %d, "
                            "valid round %d", level, r, block.header.payload_round, vr)
                return
            if (proof is None or proof.kind != MsgKind.PREENDORSE or proof.level != level
                    or proof.round != vr or proof.block_hash != h
                    or not proof.verify(validators)[0]):
                LOG.warning("re-proposal at level %d round %d without a valid proof "
                            "for valid round %d", level, r, vr)
                return
        self._seen_proposals.add(key)
        self._trim(self._seen_proposals)
        if (level, h) in self._invalid_proposals:
            return
        if (level, h) not in self._pending:
            # Full validation BEFORE pre-endorsing (quorum not required on a
            # proposal — the quorum is what we are about to help build).
            err, _ = validate_and_apply(block, parent.header, self.chain.state,
                                        validators, require_quorum=False)
            if err is not None:
                self._invalid_proposals.add((level, h))
                LOG.warning("invalid proposal at level %d: %s", level, err)
                return
            block.endorsements = []
            block.cert_round = None
            self._pending[(level, h)] = block
        if self.network:
            asyncio.create_task(self.network.broadcast_proposal(envelope))
        if r > self._round and r <= self._round + MAX_ROUND_DISTANCE:
            await self._set_round(r)
        if self.bft is not None:
            if not self._keep_block(self._pending[(level, h)]):
                return
            self._refresh_engine()
            out = self.bft.on_proposal(level, r, h, valid_round=vr, proof=proof,
                                       proposal_msg=pmsg)
            await self._emit_consensus(out)
            await self._ingest_commits(self._pending[(level, h)])
        await self._try_finalize()

    async def _ingest_commits(self, block: Block) -> None:
        """Review of f24564b, P1: the endorsements a proposal carries in
        `commits` (the self-commit of a proposer holding the quorum alone)
        are ENDORSE votes for the payload round like any other. Counting
        them lets the other validators finalize the block even if its
        proposer dies before gossiping the finalized block. Each entry is
        checked by the engine (signature, validator, window)."""
        if self.bft is None:
            return
        keys = {v["address"]: v["pubkey"] for v in self.chain.validators}
        for entry in block.commits:
            addr, sep, sig = entry.partition(":")
            if not sep or addr not in keys:
                continue
            msg = ConsensusMessage(kind=MsgKind.ENDORSE, level=block.header.level,
                                   round=block.header.payload_round,
                                   block_hash=block.hash_hex(), validator=addr,
                                   validator_pubkey=keys[addr], signature=sig)
            await self._ingest_consensus(msg, from_wire=False)

    async def _on_consensus_msg(self, msg_dict: dict) -> None:
        try:
            msg = ConsensusMessage.from_dict(msg_dict)
        except (ValueError, KeyError) as e:
            LOG.warning("rejected consensus message: %s", e)
            return
        # The engine is asked first. A vote it cannot use (its signer is not
        # a validator of the set, its level or its round is outside the
        # window, or the engine already holds it) is dropped before its
        # signature is checked, and is never relayed: `verify_signature`
        # checks a vote against the key the vote itself carries, so a valid
        # signature says nothing about who may vote.
        if self.bft is None or not self.bft.wants(msg):
            return
        if not msg.verify_signature():
            return
        await self._ingest_consensus(msg, from_wire=True)

    async def _on_block_msg(self, block_dict: dict) -> None:
        if self.stopping:
            return                      # the node is stopping: it takes no block
        try:
            block = Block.from_dict(block_dict)
        except (ValueError, KeyError) as e:
            LOG.warning("rejected gossiped block: %s", e)
            return
        h = block.hash_hex()
        if h in self._seen_blocks:
            return
        level = block.header.level
        if level <= self.chain.height:
            return
        if level == self.chain.height + 1:
            try:
                # Every networked block must carry a verified > 2/3 quorum.
                self.chain.append(block, require_quorum=True)
            except ValueError as e:
                LOG.warning("rejected gossiped block at level %d: %s", level, e)
                return
            self._after_block_applied(block, broadcast=False)
            if self.stopping:
                return                  # it could not store the block: it does not relay it
            if self.network:
                asyncio.create_task(self.network.broadcast_block(block.to_dict()))
            await self._try_finalize()
        else:
            # Peer is ahead of us: catch-up sync (rate-limited).
            now = time.monotonic()
            if self.network and now - self._last_sync_request > 2.0:
                self._last_sync_request = now
                LOG.info("behind peer (head %d < %d) — requesting blocks",
                         self.chain.height, level)
                await self.network.request_blocks(self.chain.height + 1, level)

    def admit_transaction(self, tx: Transaction) -> Optional[str]:
        """Take `tx` in the mempool, whether a peer or a client sent it.
        Returns None when it is taken, or the reason why it is not.

        What no block built on the head could charge is refused here, at
        the door (chain.admission_error), before its signature is even
        verified: the checks that cost least come first.

        A sender has one transaction waiting for each nonce, since a block
        takes one at most. And a mempool that is full still takes what the
        next block can charge, in the place of a transaction that waits."""
        state = self.chain.state
        reason = admission_error(tx, state)
        if reason is not None:
            return reason
        if not tx.verify_signature():
            return "invalid signature"
        if self.storage.holds(tx.hash_hex()):
            return None
        fees = fee_params(state)
        twins = self.storage.waiting_of(tx.sender, tx.nonce)
        if any(mempool_verdict(row.sender, row.nonce, row.fee, row.size, state, fees)[0] != DROP for row in twins):
            return NONCE_TAKEN
        # A twin that its sender can no longer pay gives way to this one.
        self._drop([row.hash_hex for row in twins])
        if self.storage.add_to_mempool(tx):
            return None
        # What was not refused above can be charged by the next block when
        # its nonce is the one its account is at. Anything else waits, and
        # what waits takes the place of none. Nor does a transaction that
        # no row can hold: nothing gives way to what cannot come in.
        if tx.nonce != state["nonces"].get(tx.sender, 0) or not self.storage.has_a_row_for(tx):
            return MEMPOOL_FULL
        self._make_room(tx.sender, state, fees)
        return None if self.storage.add_to_mempool(tx) else MEMPOOL_FULL

    def _drop(self, hashes: List[str]) -> int:
        """Remove from the mempool transactions that another day may be
        taken again, and forget that they were seen. Returns how many were
        there."""
        self._seen_txs.difference_update(hashes)
        return self.storage.remove_from_mempool(hashes)

    def _make_room(self, sender: str, state: dict, fees: dict) -> None:
        """Free a place, if one can be freed, for a transaction of `sender`
        that the next block can charge.

        What goes first is what no block could charge any more. Then the
        transaction that waits farthest ahead of its account, the one that
        came last among those as far ahead. When the sender holds all its
        places, the place is taken among its own transactions."""
        mine = self.storage.waiting_of(sender)
        if len(mine) >= self.storage.max_mempool_per_sender:
            dead, waits = mempool_pass(mine, state, fees)
            self._drop(dead or waits[:1])
        else:
            # The sender has places left: it is the mempool that is full.
            # Going through it is done once for a head: what gives way
            # until the head moves is taken from what was found then.
            if self._passed_at != self.chain.height:
                self._passed_at = self.chain.height
                dead, waits = mempool_pass(self.storage.waiting(), state, fees)
                self._giving_way = waits[::-1]
                if self._drop(dead):
                    return
            while self._giving_way and not self._drop([self._giving_way.pop()]):
                pass

    async def _on_tx_msg(self, tx_dict: dict) -> None:
        if self.stopping:
            return                      # the node is stopping: it takes no transaction
        try:
            tx = Transaction.from_dict(tx_dict)
        except (ValueError, KeyError) as e:
            LOG.warning("rejected gossiped tx: %s", e)
            return
        h = tx.hash_hex()
        if h in self._seen_txs:
            return
        # The identifier of a transaction leaves its signature out, so a
        # copy with a damaged signature has the same one. Only a copy that
        # is taken is remembered: otherwise a damaged copy received first
        # would make the node ignore the real transaction. The same goes
        # for a transaction refused for its nonce or its fee: it may be
        # taken when it comes again, once its account has moved.
        if self.admit_transaction(tx) is not None:
            return
        self._seen_txs.add(h)
        self._trim(self._seen_txs)
        if self.network:
            asyncio.create_task(self.network.broadcast_tx(tx.to_dict()))

    # ------------------------------------------------------------ sync out

    def _get_blocks(self, lo: int, hi: int) -> List[dict]:
        out: List[dict] = []
        for level in range(lo, hi + 1):
            b = self.storage.get_block_by_level(level)
            if b is None:
                break
            out.append(b.to_dict())
        return out

    def _on_peer_level(self, level: int) -> Optional[Tuple[int, int]]:
        if level > self.chain.height:
            return (self.chain.height + 1, level)
        return None


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _refused(refusal: object) -> int:
    """What `init` and `start` do with a refusal: one line on the error
    output, after `error:`, and the code 1."""
    print(f"error: {refusal}", file=sys.stderr)
    return 1


def _key_pair(path: str) -> KernKeypair:
    """The key pair of a validator, from its key file. Raises OSError when
    the file cannot be read, and ValueError when it does not hold a seed."""
    with open(path, "rb") as f:
        keyfile = nesting.decode(f.read())
    if not isinstance(keyfile, dict) or not isinstance(keyfile.get("seed_hex"), str):
        raise ValueError("it holds no `seed_hex` in text")
    return KernKeypair.from_seed(bytes.fromhex(keyfile["seed_hex"]))


def cmd_init(args: argparse.Namespace) -> int:
    from .chain import initial_state_from_genesis

    # The genesis is read in full before anything is written, so that a
    # genesis that is refused leaves no half-initialised data directory.
    try:
        genesis = load_genesis(args.genesis)
    except OSError as exc:
        return _refused(f"the genesis file cannot be read: {exc}")
    except ValueError as exc:
        return _refused(f"invalid genesis: {exc}")
    try:
        genesis_block = build_genesis_block(genesis)
        initial_state = initial_state_from_genesis(genesis)
    except ValueError as exc:
        print(f"error: invalid genesis: {exc}", file=sys.stderr)
        return 1

    try:
        storage = Storage(args.data_dir, hold=True)
    except Refusal as exc:
        # A data directory that a node of another version initialised, one
        # that cannot be opened, or one another process holds: nothing is
        # written in it.
        return _refused(exc)
    try:
        level = storage.head_level()
    except sqlite3.Error as error:
        storage.close()
        return _refused(refused_by_sqlite(error))

    if level >= 0:
        storage.close()
        print(f"data-dir already initialized at level {level}", file=sys.stderr)
        return 1

    # The level of a new chain is for a data directory that holds no signing
    # journal (review of 6f4fc9d). One that holds a journal, whole, empty or
    # moved aside, may have held a validator that signed: `init` cannot tell
    # what its key signed, and refuses the option before the database is
    # written.
    word = getattr(args, "sign_from_level", None)
    if word is not None:
        stem = JOURNAL_FILE.partition(".")[0]       # the two files of a journal, and one that was moved aside
        try:
            left = sorted(name for name in os.listdir(args.data_dir) if name.startswith(stem))
        except OSError as unlisted:
            storage.close()
            return _refused(f"the data directory cannot be listed ({unlisted}): --sign-from-level is for one that "
                            "holds no signing journal, and `init` cannot tell. It is not initialised")
        if left:
            storage.close()
            return _refused("--sign-from-level is for a data directory that holds no signing journal, and this "
                            f"one holds {', '.join(left)}: a validator may have signed from it. It is not "
                            "initialised. Run `init` without the option, and give the level when the "
                            "validator starts (docs/setup-validator.md, Step 13)")

    # Reset nonces/contracts so they start clean (initial_state_from_genesis
    # only fills balances + validators).
    initial_state.setdefault("nonces", {})
    initial_state.setdefault("contracts", {})
    chain = Chain(
        genesis_block,
        genesis.get("validators", []),
        initial_state=initial_state,
    )
    # The format number of the database first, then the state, then the
    # block. A stored block is what says that a data directory is
    # initialised: a process that stops between two of these writes leaves
    # a directory that `init` takes again, and never one that holds a
    # genesis block and no state, or a genesis block and no format number.
    # With the state, its state root: the header of the genesis block does
    # not commit to this state, so a restart has nothing else to compare a
    # snapshot of level 0 with.
    try:
        storage.note_format()
        storage.save_state(chain.state, 0, first_root=state_root_hex(chain.state))
        storage.save_block(genesis_block)
    except sqlite3.Error as error:
        # A database that opened and that the node may not write, or a
        # disk that is full. What is written so far holds no block: `init`
        # takes the directory again.
        storage.close()
        return _refused(refused_by_sqlite(error))
    # The word of the operator of a new chain (review of 6f4fc9d): the level
    # the validator of this data directory signs from, written in its signing
    # journal as `start --sign-from-level` writes it. After the database, and
    # while the directory is held: a directory that is initialised without
    # that word holds a validator that waits for it, never one that signs.
    if word is not None:
        try:
            SigningJournal(os.path.join(args.data_dir, JOURNAL_FILE),
                           chain.state.get("chain_id")).record_signs_from(word)
        except OSError as error:
            storage.close()
            return _refused(f"the data directory is initialised, and its signing journal cannot be written "
                            f"({error}): a validator started on it waits for --sign-from-level")
    storage.close()
    print(f"Initialized node at {args.data_dir}")
    print(f"  Genesis hash: {genesis_block.hash_hex()}")
    print(f"  Validators: {len(chain.validators)}")
    print(f"  Pre-funded accounts: {len(initial_state['balances'])}")
    if word is not None:
        print(f"  A validator on this data directory signs from level {word} on: its operator says so, and "
              "its signing journal holds it")
    return 0


def cmd_start(args: argparse.Namespace) -> int:
    from .evm.bn254 import PY_ECC_AVAILABLE
    if not PY_ECC_AVAILABLE:
        # A node without the BN254 backend cannot evaluate pairings and
        # would diverge from its peers on any block that needs one.
        print("error: py_ecc is required (pip install -r requirements.txt)", file=sys.stderr)
        return 1
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    if args.sign_from_level is not None and not args.baker_key:
        # A node without a key signs nothing: the level is a mistake in its
        # command, said before anything is opened.
        return _refused("--sign-from-level says from which level a validator signs: it needs --baker-key")

    # A node that does not start says why on one line: a refusal of what
    # its data directory holds, or of the key file it was given. The node
    # holds its data directory from here until it ends: a second node on
    # the same directory is refused before it writes anything in it, and
    # before it opens the signing journal.
    try:
        storage = Storage(args.data_dir, hold=True)
    except Refusal as exc:
        return _refused(exc)
    try:
        if storage.head_level() < 0:
            storage.close()
            print("data-dir not initialized; run `init` first", file=sys.stderr)
            return 1
        # Latest snapshot + deterministic replay of the blocks above it.
        chain = load_chain(storage)
        # A database the node may read and may not write opens and loads.
        # The node writes in it once here, before it runs and signs: it
        # used to find out at the first block it could not store.
        storage.try_a_write()
    except Refusal as exc:
        storage.close()
        return _refused(exc)
    except sqlite3.Error as error:
        storage.close()
        return _refused(refused_by_sqlite(error))

    baker: Optional[BakerConfig] = None
    if args.baker_key:
        try:
            kp = _key_pair(args.baker_key)
        except (OSError, ValueError) as exc:
            storage.close()
            return _refused(f"the key file {args.baker_key} cannot be read: {exc}")
        baker = BakerConfig(
            keypair=kp,
            pubkey_b58=kp.public_key_b58,
            block_time=args.block_time,
            sign_from_level=args.sign_from_level,
        )
        LOG.info("baker key loaded: %s", kp.address)

    node = Node(
        data_dir=args.data_dir,
        chain=chain,
        storage=storage,
        baker=baker,
        rpc_port=args.rpc_port,
        p2p_port=args.p2p_port,
        peers=args.peer or [],
        block_time=args.block_time,
        rpc_host=args.rpc_bind,
        p2p_host=args.p2p_bind,
    )

    async def runner() -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                # A signal stops the node there, and `start` closes it: one
                # stop, in the task that runs the node, whatever the number
                # of signals. Where the system gives no signal to handle, an
                # interruption cancels `start`, which closes the node too.
                loop.add_signal_handler(sig, node._halt)
            except NotImplementedError:
                pass
        await node.start()

    try:
        asyncio.run(runner())
    except KeyboardInterrupt:
        pass
    if node.failure is not None:
        # A node that stops by itself says why as one that does not start,
        # and so does a node that could not write its last snapshot.
        return _refused(node.failure)
    return 0


def _bind_address(value: str) -> str:
    """An IPv4 or IPv6 address to listen on (not a host name, no port)."""
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an IP address: {value!r}") from None


def _level_to_sign_from(value: str) -> int:
    """A level a validator can be told to sign from: 1 or above."""
    try:
        level = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a level: {value!r}") from None
    if level < 1:
        raise argparse.ArgumentTypeError(f"not a level a validator signs at: {value!r}")
    return level


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kern.node")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--genesis", required=True)
    p_init.add_argument("--data-dir", required=True)
    p_init.add_argument("--sign-from-level", type=_level_to_sign_from, default=None, metavar="LEVEL",
                        help="for the validator of a new chain: the level it signs from, 1, written in its "
                             "signing journal when the data directory is made. Your word that its key signed "
                             "nothing at that level or above it. Refused on a data directory that holds a "
                             "signing journal (docs/setup-validator.md)")
    p_init.set_defaults(func=cmd_init)

    p_start = sub.add_parser("start")
    p_start.add_argument("--data-dir", required=True)
    p_start.add_argument("--rpc-port", type=int, default=8732)
    p_start.add_argument("--p2p-port", type=int, default=9732)
    p_start.add_argument("--rpc-bind", type=_bind_address, default=DEFAULT_RPC_BIND,
                         help="address the RPC listens on (default %(default)s, this "
                              "machine only; 0.0.0.0 for every interface)")
    p_start.add_argument("--p2p-bind", type=_bind_address, default=DEFAULT_P2P_BIND,
                         help="address the peer-to-peer layer listens on (default "
                              "%(default)s, every interface)")
    p_start.add_argument("--baker-key", default=None)
    p_start.add_argument("--sign-from-level", type=_level_to_sign_from, default=None, metavar="LEVEL",
                         help="the level this validator signs from: your word that it signed nothing at that "
                              "level or above it. What a validator whose signing journal does not say what it "
                              "signed waits for, at genesis as above it (docs/setup-validator.md). It counts "
                              "when it is above the head of the node, and is kept in the journal")
    p_start.add_argument("--peer", action="append", default=[])
    p_start.add_argument("--block-time", type=float, default=DEFAULT_BLOCK_TIME_S)
    p_start.set_defaults(func=cmd_start)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
