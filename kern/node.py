# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.node
---------

The Kern node binary. Combines storage, chain state, P2P network, RPC
server, and (optionally) baker logic into a running process.

The node runs on structure version 1 (docs/api-stability.md, section 9).
Its chain is kern.ledger: the genesis it was initialised from, the state
its head left, and what it does with a block or a transaction that comes
to it, by the rules of kern.transition. Every door through which a
transaction or a block enters goes through kern.schemas before the rules
are asked: the mempool, the frames of its peers.

The consensus driver in this module wires kern.bft (the engine of a
round: a proposal, pre-endorsements, endorsements) to kern.network:
proposals travel as full blocks on the "proposal" channel, pre-endorsements
and endorsements as signed votes on the "consensus" channel, and a block is
appended only once its certificate of endorsements has been gathered, as a
final block: the block and that certificate (section 9.7). See
docs/consensus-wire.md for the protocol.

The clock is given. The node dates the blocks it proposes, and judges
the blocks it receives, with a clock that reads whole seconds
(kern.ledger.wall_clock unless another is given): a test gives its own.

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
from collections import Counter
from functools import lru_cache
from typing import Any, Callable, Coroutine, Dict, Iterator, List, Mapping, NamedTuple, Optional, Set, Tuple, TypeVar

from aiohttp import web

from . import failpoints, keyfile, keys, schemas, transition
from . import state as kern_state
from .bft import (BftEngine, ConsensusMessage, Keyring, MAX_ROUND_DISTANCE, MsgKind,
                  QuorumCertificate, SlashingEvidence)
from .consensus import BakerConfig, DEFAULT_BLOCK_TIME_S, HeadWatch, moment, round_reached, round_timeout
from .ledger import (AHEAD, DROP, NOT_COUNTED, Clock, GenesisRefused, Ledger, Refused as BlockRefused, Waiting, door,
                     judged, mempool_pass, proof_rule, read_genesis, under_the_floor, wall_clock)
from .network import Network, StoredTexts
from .rpc import build_app, runner as rpc_runner, serve
from .signing_journal import JOURNAL_FILE, JournalError, SigningJournal
from .skald import hold_the_recursion_limit
from .storage import (DATABASE_FILE, EXECUTION_QUEUE_BLOCKS, EXECUTIONS_FULL, FREE_PLACES_OF_A_VALIDATOR,
                      LEAST_EXECUTIONS_OF_A_SENDER, MEMPOOL_FULL, OWN_EXECUTIONS_FULL, OWN_FREE_FULL, STORAGE_FORMAT,
                      Refusal, Storage, last_snapshot_refused, other_format, refused_by_sqlite, stopped_by_sqlite)

LOG = logging.getLogger("kern.node")

# Dedup sets are advisory only (correctness never depends on them: stale
# blocks are rejected by level, duplicate txs by the mempool primary key,
# and repeated consensus messages are idempotent in the engine), so a
# blunt clear-on-overflow bound is sufficient.
MAX_SEEN_ENTRIES = 50_000

# The blocks whose judgment raised what is no rule of the chain that a node
# remembers, by level and hash, with the moment of that judgment
# (Node._leave_unjudged): none of them is judged again before the base duration
# of a round has passed since, and its operator is told of each once. Beyond
# this many the oldest is forgotten, and told again if it comes again. What is
# remembered of a level ends once a block of it is final.
NOT_JUDGED_HELD = 64

# The signing journal is compacted every this many finalized levels.
JOURNAL_COMPACT_EVERY = 64

# The fee of a slashing report of this validator, in mukrn, when the fee
# floor is off: small, so that reporting stays cheap. With the floor on, a
# report pays the floor of its size.
SLASH_REPORT_FEE = 1_000

# What a node answers to a second transaction of a sender for a nonce that
# another one already holds in its mempool: a block takes one of them at most.
NONCE_TAKEN = "a transaction of this sender with this nonce already waits"

# What a node answers to the first transaction of an account whose public key
# the first one of another account, which waits, carries too: a block records a
# public key for one account, and refuses the other by the rule `key_known`.
KEY_WAITS = "key_known: the first transaction of another account that carries this public key already waits"

# Configured peers that are not connected are tried again this often: a
# peer that was not listening yet when this node started, that restarted,
# or that a network cut separated, is connected again once it is reachable.
PEER_RETRY_SECONDS = 5.0

# The rules of a signature that does not hold (kern.transition): a frame of a
# peer that brings one is refused on its connection (kern.network).
SIGNATURE_RULES = (transition.SIGNATURE_RULE, "wrong_header_signature", "wrong_message_signature")


def _a_false_signature(rule: Optional[str]) -> bool:
    """Whether a rule, or a reason that starts with its rule, is the one of
    a signature that does not hold. A transaction whose sender has a
    declaration that stands is refused by that name, and is not one: nobody
    looked at its signature (kern.ledger.NOT_COUNTED)."""
    return rule is not None and rule != NOT_COUNTED and rule.split(":", 1)[0] in SIGNATURE_RULES


def _not_judged(what: str, level: int, error: Exception) -> None:
    """What a node tells its operator of a block it could not judge: its
    judgment raised what is no rule of the chain, for instance what the
    interpreter of the language raises that is no refusal of the language,
    a lack of memory or a recursion deeper than the stack of the process
    (kern.transition.NodeInterpreter). Nothing of the block is taken, nothing
    holds it invalid, and it is judged again when it comes once the base
    duration of a round has passed. Said once for each block, with the stack of the call, however many of its
    copies come (Node._leave_unjudged)."""
    LOG.error("%s at level %d is not judged: its judgment raised %s, which is no rule of the chain; nothing of it "
              "is taken, and it is judged again when it comes once the duration of a round has passed", what, level,
              type(error).__name__, exc_info=error)


# ---------------------------------------------------------------------------
# Genesis utilities
# ---------------------------------------------------------------------------

# What `init` says of the genesis.json at the root of the repository, which has the name of a genesis and is none, and
# the member that file alone holds: no genesis of structure version 1 has one of that name.
_TABLE_MEMBER = b'"pool_addresses"'
_THE_TABLE = ("this file is the table of the planned distribution, and no node starts from it. The guides write a "
              "genesis first, with networks/devnet_bootstrap.py for a devnet (README.md) or with the genesis program "
              "for another network (docs/running-a-node.md), and give that one to `init`")


def load_genesis(path: str) -> dict:
    """The genesis a file holds, read as a text received from outside and
    checked with its keys before anything else is done with it
    (kern.ledger.read_genesis), then refused when it is of a network that
    holds value and does not keep what such a network keeps, or names a
    main network and does not say it holds value (check_genesis_safety).
    Raises OSError when the file cannot be read, and ValueError when it does
    not hold a genesis a node may run: one that is refused and is the table
    of the planned distribution is said to be that table."""
    with open(path, "rb") as f:
        data = f.read()
    try:
        genesis = read_genesis(data)
    except GenesisRefused:
        if _TABLE_MEMBER in data:
            raise GenesisRefused(_THE_TABLE) from None
        raise
    check_genesis_safety(genesis)
    return genesis


# The seeds the repository publishes: those of the placeholder accounts of
# the distribution table, genesis.json; those of a devnet of four validators
# (networks/devnet_bootstrap.py), its validators, its faucet and its three
# guardians; those of one byte repeated 32 times, which hold the seeds above
# and those of the validators of a larger devnet, as many as it has; and
# those of the numbered identities of the tests, each its number on 32 bytes
# (tests/identities_v1.py). Whoever reads the repository holds the keys they
# give on every network.
PLACEHOLDER_SEEDS = tuple(bytes([b]) * 32 for b in (0xF0, 0xF1, 0xF2, 0xF3, 0xF4, 0xB0))
DEVNET_SEEDS = tuple(bytes([b]) * 32 for b in (0x01, 0x02, 0x03, 0x04, 0xFA, 0x9A, 0x9B, 0x9C))
ONE_BYTE_SEEDS = tuple(bytes([b]) * 32 for b in range(1, 256))
NUMBERED_TEST_SEEDS = 1_000


def public_seeds() -> List[bytes]:
    """The seeds above, each once: of one byte repeated, then the numbered identities of the tests."""
    return list(dict.fromkeys([*PLACEHOLDER_SEEDS, *DEVNET_SEEDS, *ONE_BYTE_SEEDS,
                               *(number.to_bytes(keys.SEED_BYTES, "big") for number in range(NUMBERED_TEST_SEEDS))]))


# The wait of a backup key that the note gives a network that holds value, in levels: about fourteen days at one
# level per second (note, section 6.4).
NOTE_BACKUP_KEY_DELAY_BLOCKS = 1_209_600
# The shortest window of the reports of a network that holds value, a day at one level per second: an offence that
# nobody watches for at the time can still be reported the next morning. And its longest period of the weights, twice
# that wait: a slash that was reported bites at a boundary, up to a period after its wait, and its validator votes with
# its whole weight until then (docs/api-stability.md, section 9.12).
LEAST_REPORT_WINDOW_BLOCKS, MOST_WEIGHT_PERIOD_BLOCKS = 86_400, 2 * NOTE_BACKUP_KEY_DELAY_BLOCKS
# How far behind its clock a validator of a network that holds value lets the block of a first proposal be dated, in
# seconds: at least what judging a full block and the gap between two honest clocks ask, and at most five minutes of
# blocks dated in the past (docs/api-stability.md, sections 9.7 and 9.15).
LEAST_BEHIND_SECONDS, MOST_BEHIND_SECONDS = 10, 300
# How many creations and how many calls of a contract a block holds where its cost to a node is measured: a network
# that holds value takes no more of either (docs/api-stability.md, sections 9.12 and 9.15). The program that writes a
# genesis takes these two values from here, unless a run gives others.
MEASURED_CREATIONS_PER_BLOCK, MEASURED_CALLS_PER_BLOCK = 1, 1
# How many bytes the creations and the calls of a block may add to the contracts of the state on a network that holds
# value, and on another one unless a run of that program gives another value: the longest code, written as code is, with
# its storage and the first call of the same block (section 9.12).
MOST_CONTRACT_BYTES_PER_BLOCK = 81_920
# How many levels an epoch of a network that holds value lasts at least, four hours at one level per second: what the
# choice of a seed gives falls as the epoch grows (section 9.6, the limit of the draw).
LEAST_EPOCH_BLOCKS = 14_400
# How many levels a network that holds value leaves between the votes for the exit from an emergency and that exit at
# least, until the times it leaves are measured (section 9.37).
LEAST_EXIT_DELAY_BLOCKS = 86_400


@lru_cache(maxsize=64)
def _published(seed: bytes, network_id: bytes) -> keys.Keypair:
    """The keys that a published seed gives on a network: its backup key, which takes long to derive, and its address,
    are derived once in a process."""
    return keys.Keypair(seed, network_id)


def check_genesis_safety(genesis: Mapping[str, object]) -> None:
    """Refuse a genesis of a network that holds value, which says so by
    its member `holds_value` (docs/api-stability.md, section 9.15), when
    its fee floor is off, or on with its two values at 0 so that it refuses
    no fee, when its backup keys wait fewer levels than the note asks,
    NOTE_BACKUP_KEY_DELAY_BLOCKS, when an offence can be reported for fewer
    than LEAST_REPORT_WINDOW_BLOCKS levels, when a period of the weights has
    more than MOST_WEIGHT_PERIOD_BLOCKS, when a first proposal may be dated fewer
    than LEAST_BEHIND_SECONDS behind the clock of a validator, or more than
    MOST_BEHIND_SECONDS, when its blocks may hold more creations or more
    calls of contracts than MEASURED_CREATIONS_PER_BLOCK and
    MEASURED_CALLS_PER_BLOCK, or add more bytes to the contracts than
    MOST_CONTRACT_BYTES_PER_BLOCK, when its epochs last fewer levels than
    LEAST_EPOCH_BLOCKS, when it would leave an emergency fewer than
    LEAST_EXIT_DELAY_BLOCKS after the votes for the exit, when the phases
    of a track of its governance, up to the end of its last vote, last
    less together than its backup keys wait, when a proposal of one of its
    tracks holds no bond, or when its validators, its funded accounts or its guardians are
    made from the seeds the repository publishes: whoever
    reads the repository holds their keys. A validator is looked for by its
    key, current from level 0 (section 9.14), among the keys of every
    published seed on the network of the genesis (public_seeds). Its backup
    key, and an account it funds and a guardian, which a genesis names by
    their address alone, are looked for among those of PLACEHOLDER_SEEDS and
    DEVNET_SEEDS: a backup key, which an address is made from too, takes
    long to derive, and a key does not. A
    network of tests may do all of that on purpose: it does not say that it
    holds value. A genesis whose first state names a main
    network, its `chain_id` holding `mainnet`, is refused when it does not
    say so. Raises GenesisRefused, a ValueError, which says why."""
    state = genesis["state"]
    assert isinstance(state, dict)
    chain_id = str(state["chain_id"])
    if genesis.get("holds_value") is not True:
        if "mainnet" in chain_id:
            raise GenesisRefused(f"genesis {chain_id!r} names a main network, and does not say that it holds value: "
                                 "a main network holds value, and its genesis says so by holds_value")
        return
    if not state["parameters"]["fee_floor_enabled"]:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and its fee floor is off")
    if state["parameters"]["fee_floor_base"] == state["parameters"]["fee_floor_per_byte"] == 0:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and its fee floor of 0 mukrn and 0 per byte refuses "
                             "no fee")
    delay = state["constants"]["backup_key_delay_blocks"]
    if delay < NOTE_BACKUP_KEY_DELAY_BLOCKS:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and its backup keys wait {delay:,} levels, fewer "
                             f"than the {NOTE_BACKUP_KEY_DELAY_BLOCKS:,} of the note")
    window, period = state["constants"]["report_window_blocks"], state["constants"]["weight_period_blocks"]
    if window < LEAST_REPORT_WINDOW_BLOCKS:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and an offence can be reported for {window:,} levels, "
                             f"fewer than {LEAST_REPORT_WINDOW_BLOCKS:,}")
    if period > MOST_WEIGHT_PERIOD_BLOCKS:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and its weights change every {period:,} levels, more "
                             f"than {MOST_WEIGHT_PERIOD_BLOCKS:,}")
    behind = state["constants"]["behind_seconds"]
    if not LEAST_BEHIND_SECONDS <= behind <= MOST_BEHIND_SECONDS:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and its validators vote for a first proposal dated "
                             f"up to {behind:,} seconds behind their clock, which is not within "
                             f"{LEAST_BEHIND_SECONDS} and {MOST_BEHIND_SECONDS}")
    for name, measured, what in (("creations_per_block", MEASURED_CREATIONS_PER_BLOCK, "creations"),
                                 ("calls_per_block", MEASURED_CALLS_PER_BLOCK, "calls")):
        most = state["constants"][name]
        if most > measured:
            raise GenesisRefused(f"genesis {chain_id!r} holds value, and its blocks hold up to {most:,} {what} of "
                                 f"contracts, more than the {measured:,} whose cost to a node is measured")
    added, epoch = state["constants"]["contract_bytes_per_block"], state["constants"]["epoch_blocks"]
    if added > MOST_CONTRACT_BYTES_PER_BLOCK:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and its blocks add up to {added:,} bytes to the "
                             f"contracts of the state, more than {MOST_CONTRACT_BYTES_PER_BLOCK:,}")
    if epoch < LEAST_EPOCH_BLOCKS:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and its epochs last {epoch:,} levels, fewer than "
                             f"{LEAST_EPOCH_BLOCKS:,}")
    leaving = state["constants"]["exit_delay_blocks"]
    if leaving < LEAST_EXIT_DELAY_BLOCKS:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and it would leave an emergency {leaving:,} levels "
                             f"after the votes for the exit, fewer than {LEAST_EXIT_DELAY_BLOCKS:,}")
    for track, phases in kern_state.LENGTHS.items():
        # The wait of a payment, `passed`, decides nothing: its first guardian releases it from the next block on.
        whole = sum(state["constants"][blocks] for phase, blocks in phases if phase != "passed")
        if whole < delay:
            raise GenesisRefused(f"genesis {chain_id!r} holds value, and a proposal of its {track} track is decided in "
                                 f"{whole:,} levels, fewer than the {delay:,} its backup keys wait")
        # A validator submits without a fee (section 9.16): the bond alone bounds what it fills a block and a state with.
        if state["constants"][track + "_bond"] == 0:
            raise GenesisRefused(f"genesis {chain_id!r} holds value, and a proposal of its {track} track holds no bond, "
                                 "though a validator submits it without a fee")
    network_id = bytes.fromhex(str(genesis["network_id"]))
    # The registry of a first state holds the keys of its validators, and of nobody else (section 9.15).
    first_keys = {entries[0]["public_key"]: address for address, entries in state["keys"].items()}
    held = sorted(first_keys[text] for text in (keys.public_key_text(keys.Keypair(seed, network_id).public_key)
                                                for seed in public_seeds()) if text in first_keys)
    if held:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and its validators hold keys made from public "
                             f"seeds: {held}")
    known = [_published(seed, network_id) for seed in (*PLACEHOLDER_SEEDS, *DEVNET_SEEDS)]
    backup_keys = {keys.backup_key_text(pair.backup_key) for pair in known}
    recovered = sorted(address for address, entries in state["keys"].items() if entries[0]["backup_key"] in backup_keys)
    if recovered:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and its validators hold backup keys made from public "
                             f"seeds: {recovered}")
    public = {pair.address for pair in known}
    funded = sorted((set(state["balances"]) | {entry["address"] for entry in state["validators"]}) & public)
    if funded:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and funds addresses made from public seeds: {funded}")
    guarding = sorted(set(state["guardians"]) & public)
    if guarding:
        raise GenesisRefused(f"genesis {chain_id!r} holds value, and its guardians are made from public seeds: "
                             f"{guarding}")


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


# How load_chain ends when this version does not read the genesis stored.
_NOT_THIS_GENESIS = ("the node does not start on it. When an earlier version wrote this data "
                     "directory, its network starts again from a new genesis: run `init` with "
                     "that one on a new directory. Otherwise it is damaged: synchronise it again "
                     "from its peers, or restore a copy of it.")


def _final_of_row(level: int, text: str, network_id: bytes) -> dict:
    """The final block of a stored row, read as a text received from outside
    (section 9.4) on the network of the genesis: its form, its two roots,
    and its certificate, of endorsements for that block."""
    data = text.encode("utf-8") if isinstance(text, str) else bytes(text)
    try:
        final = schemas.receive("final block", data, network_id)
    except schemas.Refused as refusal:
        raise Refusal(f"the stored block of level {level} cannot be read ({refusal}): {_NOT_A_CHAIN}") from None
    assert isinstance(final, dict)
    return final


class _Walked(NamedTuple):
    """What a walk of the stored blocks keeps: the genesis, the level of the
    head, the header of the block of one level asked for, and the head."""
    genesis: dict
    head: int
    kept: Optional[dict]
    last: Optional[dict]


def _walked(storage: Storage, keep: int) -> _Walked:
    """The stored blocks, checked as a chain of headers and read one at a
    time: the genesis stored at level 0, read as a node reads one
    (kern.ledger.read_genesis, check_genesis_safety), then every level up to
    the head, each final block read by _final_of_row, stored under its own
    level and its own hash, and naming the one stored before it as its
    parent. None of them is kept but the header of the level `keep`, and
    the last block, the head.

    No signature is verified here, and no block is applied: that is done
    once the snapshot is read (_checked_chain)."""
    genesis: Optional[dict] = None
    network_id = b""
    parent_hash = ""
    head = -1
    kept: Optional[dict] = None
    last: Optional[dict] = None
    for level, stored_hash, text in storage.iter_block_rows():
        expected = head + 1
        if level != expected:
            if genesis is None:
                break
            raise Refusal(f"missing block at level {expected}: {_NOT_A_CHAIN}")
        if genesis is None:
            data = text.encode("utf-8") if isinstance(text, str) else bytes(text)
            try:
                genesis = read_genesis(data)
            except ValueError as exc:
                raise Refusal(f"the genesis stored at level 0 cannot be read ({exc}): {_NOT_THIS_GENESIS}") from None
            try:
                check_genesis_safety(genesis)
            except ValueError as exc:
                raise Refusal(f"the genesis stored at level 0 cannot be read ({exc}): {_NOT_A_CHAIN}") from None
            network_id = bytes.fromhex(genesis["network_id"])
            block_hash = schemas.block_hash(network_id, kern_state.first_header(genesis)).hex()
            if block_hash != stored_hash:
                raise Refusal(f"the block stored at level 0 is not stored under its own level and its own hash: "
                              f"{_NOT_A_CHAIN}")
        else:
            final = _final_of_row(level, text, network_id)
            header = final["block"]["header"]
            block_hash = schemas.block_hash(network_id, header).hex()
            if header["level"] != level or block_hash != stored_hash:
                raise Refusal(f"the block stored at level {level} is not stored under its own level "
                              f"and its own hash: {_NOT_A_CHAIN}")
            if header["parent_hash"] != parent_hash:
                raise Refusal(f"the stored block {level} does not name the stored block {level - 1} "
                              f"as its parent: {_NOT_A_CHAIN}")
            if level == keep:
                kept = header
            last = final
        parent_hash = block_hash
        head = level
    if genesis is None:
        raise Refusal("storage has no genesis block; run `init` first")
    return _Walked(genesis, head, kept, last)


def _stored_finals(storage: Storage, network_id: bytes, first: int) -> Iterator[dict]:
    """The final blocks stored from the level `first` up to the head, one at
    a time, each read by _final_of_row."""
    for level, _, text in storage.iter_block_rows(first):
        yield _final_of_row(level, text, network_id)


def _signed_under(network_id: bytes, snapshot: Mapping[str, object], finals: List[dict]) -> None:
    """The signatures of stored blocks that a restart does not apply again,
    the head of a node stopped cleanly, whose snapshot is at its head: the
    header of each, and every signature of its certificate, verified with
    the key of its signer that counted at the level of the block
    (kern.transition.past_key). The registry keeps every key an address has
    had, with the level from which it is current (section 9.14), and a
    signature made for a level is verified with the key current at that
    level (note, section 6.1). The record of the emergency keeps the levels
    of the blocks that included a declaration and its withdrawal, between
    which no signature of a validator counted.

    The quorum is not counted: it is read against the validators of the
    state each block was applied to, which the snapshot does not keep. Nor
    are the transactions verified: the two roots of a block commit to them,
    signatures included (section 9.7), and they were verified when the node
    took the block."""
    for final in finals:
        header = final["block"]["header"]
        level = header["level"]
        key = transition.past_key(snapshot, header["proposer"], level, header["signature"])
        if key is None or not schemas.verify_header(network_id, header, key):
            raise Refusal(f"the header of the stored block {level} carries a signature that does not hold: "
                          f"{_NOT_A_CHAIN}")
        certificate = final["certificate"]
        for address, signature in certificate["signatures"].items():
            key = transition.past_key(snapshot, address, level, signature)
            if key is None or not schemas.verify_message(network_id, schemas.vote_of(certificate, address), key):
                raise Refusal(f"the certificate of the stored block {level} carries a signature of {address} that "
                              f"does not hold: {_NOT_A_CHAIN}")


_Note = TypeVar("_Note")


def _read_note(what: str, load: Callable[[], _Note], advice: str) -> _Note:
    """A note of the database, as the storage reads it. A note that cannot
    be read stops the node by a refusal, as the other checks do, and not by
    an error of the interpreter."""
    try:
        return load()
    except (KeyError, TypeError, ValueError) as exc:
        raise Refusal(f"the note of {what} cannot be read ({type(exc).__name__}): {advice}") from None


def _read_snapshot(storage: Storage, network_id: bytes) -> Optional[dict]:
    """The stored snapshot, or None when the database holds none, read as a
    text received from outside (section 9.4): a state of its schema on the
    network of the genesis (section 9.12). A snapshot that cannot be read
    stops the node as a note does: a text that is not canonical JSON,
    nested deeper than a text a node receives, or a value that is not a
    state."""
    text = storage.state_text()
    if text is None:
        return None
    try:
        snapshot = kern_state.receive("state", text, network_id)
    except schemas.Refused as refusal:
        raise Refusal(f"the stored snapshot cannot be read ({refusal}): {_DAMAGED_NOTE}") from None
    assert isinstance(snapshot, dict)
    return snapshot


def load_chain(storage: Storage, clock: Clock = wall_clock) -> Ledger:
    """The chain a data directory holds, checked before the node starts on
    it, in this order.

    The format number first (Storage.format_number), for a directory that
    holds a block: `init` writes that number before anything else, so a
    database with another number, or none, was written by a node of
    another version, or restored from an export that does not keep the
    number. Nothing more of it is read, and nothing is written in it: the
    storage refuses such a database when it opens it, before it applies
    its schema (kern.storage.other_format), and the check is made here
    again for a storage that is already open.

    Then the stored blocks, as a chain of headers, read one at a time and
    not kept (_walked): the genesis at level 0, read as a node reads a
    genesis, then every level to the head, each final block read as a
    text received from outside, stored under its own level and its own
    hash, and the child of the one before it. What a start holds does not
    grow with the chain: the header of the level of the snapshot, the
    head, and the snapshot.

    Then the snapshot, read as a state of its schema (_read_snapshot). A
    database that holds blocks and no state is refused. So is a database
    that lacks one of the three notes the node writes with what it stores:
    the level of its snapshot, the state root that `init` noted, and the
    head of its stored chain. The level the snapshot is taken for is not
    above the head of the stored chain, and the snapshot has the state root
    of the header of the block of that level: the block of level 0 commits
    to the first state (section 9.15), and a snapshot of level 0 also has
    the state root that `init` noted with it.

    The blocks under the snapshot are bound to the head by the hashes of
    the stored chain, each block naming the one before it, by the note of
    the head and by the state root of the snapshot; they are not applied
    again, and their signatures, which none of these binds, are not
    verified at each start: a peer that is served one of them verifies it.
    Of a node stopped cleanly, whose snapshot is at its head, nothing is
    replayed: its head is judged by the clock of the node, and the header
    and the certificate of the head by the registry of the snapshot
    (_signed_under).

    Then every block above the snapshot, read again one at a time, judged
    and appended as a final block from a peer is (kern.ledger.Ledger.append),
    with the clock of the node: its certificate and its quorum on the state
    before it, the clock, and the state it leads to, which has the state
    root of its header. On both paths, a head dated more than ten seconds
    ahead of the clock of the machine stops the start.

    Last, the head. With each block it stores, the node notes the level
    and the hash of that block (Storage.load_head_mark): the last stored
    block is the block that was noted, so a stored chain that lost its
    last blocks does not start the node at a lower height.

    The snapshot is what the node trusts. Of the blocks at its level and
    under it, the chain of headers is checked, and the signatures of the
    head of a node stopped cleanly, and not the quorum of their
    certificates nor what they did to the state; and these checks hold a
    database that was damaged or restored in part, not a data directory
    that was rewritten whole, notes included.

    A database that fails one of these checks stops the node here, by a
    refusal (kern.storage.Refusal), and so does what SQLite refuses to read
    of the database on the way."""
    try:
        return _checked_chain(storage, clock)
    except sqlite3.Error as error:
        raise Refusal(refused_by_sqlite(error)) from None


def _checked_chain(storage: Storage, clock: Clock) -> Ledger:
    """The checks of load_chain, in its order."""
    number = storage.format_number()
    if number != STORAGE_FORMAT and storage.head_level() >= 0:
        raise Refusal(other_format(number))
    # The level of the snapshot is read before the blocks, to say which
    # header the walk keeps; it is believed only once the checks below hold.
    try:
        noted_level = storage.load_state_level()
    except (KeyError, TypeError, ValueError):
        noted_level = -1
    walked = _walked(storage, noted_level)
    genesis, head = walked.genesis, walked.head
    chain = Ledger(genesis)
    snapshot = _read_snapshot(storage, chain.network_id)
    if snapshot is None:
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
    root = kern_state.state_root(chain.network_id, snapshot).hex()
    if snap_level == 0 and root != first_root:
        raise Refusal(
            "the stored snapshot of level 0 does not have the state root that `init` noted "
            "for the state it wrote: it is not the state this node was initialised with. "
            "The node does not start on that state; synchronise it again from its peers, "
            "or restore a copy of its data directory.")
    at = chain.first if snap_level == 0 else walked.kept
    assert at is not None
    if root != at["state_root"]:
        raise Refusal(
            f"the stored snapshot is taken for the state of level {snap_level}, "
            f"and it does not have the state root of the header of block {snap_level}: "
            f"{_NO_START}")
    if snap_level == head and walked.last is not None:
        # Nothing is replayed: the head is judged here by the clock, and its
        # signatures by the registry of the snapshot.
        if transition.ahead(walked.last["block"]["header"], clock()):
            raise Refusal(_ahead_of_the_clock(head))
        _signed_under(chain.network_id, snapshot, [walked.last])
    chain = Ledger(genesis, head=at, state=snapshot)
    for final in _stored_finals(storage, chain.network_id, snap_level + 1):
        try:
            chain.append(final, clock())
        except BlockRefused as refused:
            if refused.rule == AHEAD:
                raise Refusal(_ahead_of_the_clock(chain.height + 1)) from None
            raise Refusal(f"replay of block {chain.height + 1} from the snapshot of level {snap_level} "
                          f"is refused ({refused.rule}): {_NO_START}") from None
    if noted != (head, chain.head_hash):
        raise Refusal(
            f"the node noted block {noted[0]} as the head of its stored chain, under the hash "
            f"{noted[1]}, and the last stored block is block {head}, under the hash "
            f"{chain.head_hash}: {_NOT_A_CHAIN}")
    return chain


def _ahead_of_the_clock(level: int) -> str:
    return (f"the stored block {level} is dated ahead of the clock of this machine by more than ten seconds. "
            "The node does not start before its clock has caught up: set the clock of the machine right")


class _StoredSizes(Mapping[int, int]):
    """The size noted for each final block a storage holds, read level by
    level as kern.schemas.answer asks for it. Level 0 holds the genesis,
    which never travels (section 9.15): it is not one of them."""

    def __init__(self, storage: Storage) -> None:
        self._storage = storage
        self._read: Dict[int, Optional[int]] = {}

    def _size(self, level: object) -> Optional[int]:
        if not isinstance(level, int) or level < 1:
            return None
        if level not in self._read:
            self._read[level] = self._storage.block_size(level)
        return self._read[level]

    def __contains__(self, level: object) -> bool:
        return self._size(level) is not None

    def __getitem__(self, level: int) -> int:
        size = self._size(level)
        if size is None:
            raise KeyError(level)
        return size

    def __iter__(self):
        return iter(level for level, size in self._read.items() if size is not None)

    def __len__(self) -> int:
        return sum(1 for size in self._read.values() if size is not None)


def answer_levels(storage: Storage, first: int, last: int) -> List[int]:
    """The levels a node holding `storage` answers a `get_blocks` from
    `first` to `last` with (section 9.8, "Answering `get_blocks`"):
    kern.schemas.answer on the sizes of the final blocks it stores."""
    return schemas.answer(_StoredSizes(storage), first, last)


# ---------------------------------------------------------------------------
# Node
# ---------------------------------------------------------------------------

# Listening addresses. The RPC answers anyone who reaches it (including the
# transaction submission endpoint), so it stays on this machine unless the
# operator opens it; peers must reach the peer-to-peer layer.
DEFAULT_RPC_BIND = "127.0.0.1"
DEFAULT_P2P_BIND = "0.0.0.0"


def peer_address(given: str) -> Tuple[str, int]:
    """The host and the port of a peer, given as HOST:PORT, or as
    [ADDRESS]:PORT when the host is an IPv6 address, which holds colons
    itself. Raises ValueError, which says the two forms, on any other text:
    a port that is not within 1 and 65535, an IPv6 address outside brackets,
    a host that no name can be."""
    host, _, port = given.rpartition(":")
    try:
        if host.startswith("[") and host.endswith("]"):
            host = str(ipaddress.IPv6Address(host[1:-1]))
        elif not host or ":" in host:
            raise ValueError("no host, or one that holds a colon")
        else:
            host.encode("idna")                 # how a name is looked up: an empty label, or a long one, has no code
        if not (port.isascii() and port.isdigit() and 1 <= int(port) <= 65_535):
            raise ValueError("no port")
    except ValueError:
        raise ValueError(f"not a peer: {given!r}: give HOST:PORT, or [ADDRESS]:PORT for an IPv6 address") from None
    return host, int(port)


def _say_what_ended(task: "asyncio.Task[None]") -> None:
    """Say in the log, with its trace, the error that ended a task nobody
    waits for (Node._in_the_background)."""
    if not task.cancelled() and task.exception() is not None:
        LOG.error("a task of the node ended by an error, and nothing does its work any more: %s",
                  getattr(task.get_coro(), "__name__", task.get_name()), exc_info=task.exception())


class Node:
    def __init__(
        self,
        data_dir: str,
        chain: Ledger,
        storage: Storage,
        baker: Optional[BakerConfig],
        rpc_port: int,
        p2p_port: int,
        peers: List[str],
        block_time: float,
        rpc_host: str = DEFAULT_RPC_BIND,
        p2p_host: str = DEFAULT_P2P_BIND,
        clock: Clock = wall_clock,
    ):
        self.data_dir = data_dir
        self.chain = chain
        self.network_id = chain.network_id
        self.storage = storage
        self.baker = baker
        self.rpc_port = rpc_port
        self.p2p_port = p2p_port
        self.rpc_host = rpc_host
        self.p2p_host = p2p_host
        self.bootstrap_peers = [peer_address(given) for given in peers]
        self.block_time = block_time
        # The clock the node dates and judges blocks with, in whole seconds (kern.ledger).
        self.clock = clock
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
            self.bft = BftEngine(network_id=chain.network_id, keyring=baker.keyring, state=chain.state)

        # Validated (pre-quorum) proposals, keyed by (level, block_hash).
        # Phase E: a payload keeps its hash across rounds, so one entry
        # serves every round in which it is proposed.
        self._pending: Dict[Tuple[int, str], dict] = {}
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
        # (level, round) of the first proposals of later rounds that this
        # validator judged valid: the engine is given each when the node
        # enters its round, once its date is read again (_offer_the_first).
        self._first_of_later_rounds: Set[Tuple[int, int]] = set()
        # (level, hash) of proposed blocks that failed validation: checked once.
        self._invalid_proposals: Set[Tuple[int, str]] = set()
        # (level, hash) of the blocks whose judgment raised what is no rule of
        # the chain, at any of the four doors, with the moment of that judgment
        # on the monotonic clock (_leave_unjudged): oldest first,
        # NOT_JUDGED_HELD at most.
        self._unjudged: Dict[Tuple[int, str], float] = {}
        # Proposals of the level in progress whose block is dated more than
        # ten seconds ahead of the clock (section 9.7): kept, as the first
        # proposal of their round is, and looked at again at each tick until
        # the clock has caught up. A final block of the next level dated
        # ahead of the clock waits the same way, one at most.
        self._ahead_proposals: Set[Tuple[int, int]] = set()
        self._ahead_block: Optional[dict] = None
        # The last final block applied from an answer to this node, which no peer was sent (_exchange_over).
        self._unsaid: Optional[dict] = None
        # Blocks of the file of kept blocks dated ahead of the clock at start,
        # by their hash: they wait as a proposal does, and are judged again
        # once the clock has caught up.
        self._ahead_kept: Dict[str, dict] = {}
        self._relayed_conflicts: Set[Tuple[int, int]] = set()
        # What each report of this validator that waits in the mempool quotes,
        # or None for another transaction, by its identifier
        # (_evidence_with_a_place).
        self._reported: Dict[str, Optional[dict]] = {}
        # What the last question on the evidence of the engine was asked of,
        # and the evidence it said that a report can be filed of.
        self._asked: Tuple[Optional[tuple], List[SlashingEvidence]] = (None, [])
        # (level, round) the engine was last told about.
        self._engine_pos: Tuple[int, int] = (-1, -1)
        # Advisory dedup sets (see MAX_SEEN_ENTRIES note above).
        self._seen_blocks: Set[str] = set()
        self._seen_txs: Set[str] = set()
        # For the whole mempool, under None, and for the queue of the
        # creations and the one of the calls, under their kind: the height
        # at which this node last went through it when it was full, and what
        # it found then that waits, the row that gives way first at the end
        # (see _make_room).
        self._passed_at: Dict[Optional[str], int] = {}
        self._giving_way: Dict[Optional[str], List[str]] = {}
        # What it found under the fee floor then, and what came in there since: what waits for its nonce gives way
        # before the rest, and what the next block can take after the rest.
        self._unpaid: List[str] = []
        self._unpaid_ready: List[str] = []
        # The senders of what left the mempool without being in a block,
        # until their runs are looked at again (_let_go_behind_a_gap).
        self._lost_one: Set[str] = set()
        self._seen_cons: Set[Tuple[str, int, int, str, str]] = set()
        self._round_deadline: float = 0.0
        self._proposed_this_round: bool = False
        self._last_block_at: float = time.monotonic()
        # What the node says of blocks dated behind its clock (_after_block_applied).
        self._watch = HeadWatch(chain.head["timestamp"], self._last_block_at)
        self._last_sync_request: float = 0.0
        # Whether a declaration of this validator stands at the level in progress (_say_if_it_signs).
        self._declared: bool = False
        # Phase E: the signing journal is opened last, once every structure
        # it restores into (the pending blocks) exists.
        if self.bft is not None:
            self._open_signing_journal()
            self._say_if_it_signs()

    # ------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        # The frames of the peers are received by kern.network, through
        # kern.schemas.receive: what reaches the node from there is of its
        # schema, and goes to what the node does with it (`_take_*`).
        self.network = Network(
            host=self.p2p_host,
            port=self.p2p_port,
            network_id=self.network_id,
            on_block=self._take_block,
            on_tx=self._take_transaction,
            get_head_level=lambda: self.chain.height,
            on_proposal=self._take_proposal,
            on_consensus=self._take_vote,
            blocks_of=self._stored_texts,
            on_answer=self._take_answered_block,
            on_exchange_over=self._exchange_over,
            on_peer_level=self._on_peer_level,
            may_ask=lambda: self._ahead_block is None,
        )
        await self.network.start()

        # Configured peers: connect now, and again whenever a connection is
        # missing (it failed, or it closed).
        if self.bootstrap_peers:
            self._in_the_background(self._maintain_peers())

        # RPC: its delays and the bounds of its connections are those of kern.rpc.
        app = build_app(self)
        self._app_runner = rpc_runner(app)
        await serve(self._app_runner, self.rpc_host, self.rpc_port)
        LOG.info("RPC listening on %s:%d", self.rpc_host, self.rpc_port)
        if not ipaddress.ip_address(self.rpc_host).is_loopback:
            LOG.warning("RPC reachable beyond this machine (%s): put a reverse proxy "
                        "and a firewall in front of it (docs/setup-validator.md)",
                        self.rpc_host)

        # Consensus driver (proposer + endorser duties). A node without a
        # validator key looks at what waits for its clock all the same.
        if self.baker is not None:
            self._in_the_background(self._consensus_loop())
        else:
            self._in_the_background(self._waiting_room_loop())

        LOG.info("Kern node started — head level %d", self.chain.height)
        try:
            await self._stop_event.wait()
        finally:
            # Whoever stops the node, a signal, the node itself, or what runs
            # `start` and cancels it, `start` returns once the node has
            # closed what it opened.
            await self.stop()

    def _in_the_background(self, work: Coroutine[Any, Any, None]) -> None:
        """Run what the node does until it stops, in a task nobody waits
        for: an error that ends it before is said (_say_what_ended)."""
        task = asyncio.create_task(work)
        task.add_done_callback(_say_what_ended)
        self._tasks.append(task)

    async def _maintain_peers(self) -> None:
        first = True
        while not self._stop_event.is_set():
            if self.network is not None:
                for host, port in self.bootstrap_peers:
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
                    self.storage.save_state(dict(self.chain.state), self.chain.height)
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
        network = self.network_id.hex()
        path = os.path.join(self.data_dir, JOURNAL_FILE)
        why: Optional[str] = None       # why this journal does not say what its validator signed, when it does not
        moved = False
        try:
            journal = SigningJournal(path, network)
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
            journal = SigningJournal(path, network)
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
        at `level`: its lock and its valid round with the certificate behind
        each, the round it had reached, and the blocks it kept. When the
        block of its lock is not one of them, its operator is told, once: it
        votes for no other without a later certificate, and proposes a new
        block at its turn (_propose).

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
        Right after a block that changed them, at a boundary, it
        still held those of the level before, and ignored a certificate
        that only the new weights back."""
        assert self.bft is not None and self.journal is not None
        rec = self.journal.restore(level)
        if rec.max_round < 0 and not self.journal.blocks(level):
            return
        self._refresh_engine()
        held = (level, rec.locked_round, rec.locked_hash, rec.valid_round, rec.valid_hash, rec.valid_qc,
                rec.locked_qc, rec.endorsed)
        if self.bft.restore_lock(*held):
            LOG.info("restored the pre-endorsement certificate of round %d at level %d "
                     "from the signing journal", rec.valid_round, level)
        self._round = max(0, rec.max_round)
        self._restore_kept_blocks(level, rec.locked_hash)
        if self.bft.lifted:
            # A kept block carries the withdrawal of a declaration: a vote of its validator counts for it, and the
            # certificate that holds one checks once the block is at hand.
            self.bft.restore_lock(*held)
        if rec.locked_hash is not None and (level, rec.locked_hash) not in self._pending \
                and rec.locked_hash not in self._ahead_kept:
            LOG.error("level %d: locked in round %d on a block that this node no longer holds (hash %s): it votes for "
                      "another one under a later certificate alone, and cannot propose this one again until it "
                      "receives it", level, rec.locked_round, rec.locked_hash[:12])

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
        before use, as a proposal is (kern.ledger.Ledger.proposal_rule). One
        dated more than ten seconds ahead of the clock is not invalid, and
        it is not validated either (section 9.7): it waits, as a proposal
        does, and is judged again once the clock has caught up
        (_retry_ahead); a proposal of it waits meanwhile, and nothing is
        voted for it.

        One whose judgment raises what is no rule of the chain is left
        unjudged, as at the three other doors (_leave_unjudged), and the node
        starts. Nothing that the journal holds of the level depends on that
        judgment: the lock, the valid round with its certificate and the
        round reached are restored before it, whatever it finds
        (_restore_level). It decides only whether the block is at hand, to
        be finalized from this copy or proposed again, as it is for a kept
        block that is no longer valid."""
        assert self.bft is not None and self.journal is not None
        for d in self.journal.blocks(level):
            try:
                rule = self.chain.proposal_rule(d, self.clock())
            except Exception as error:
                # The form of a block is answered by a rule (kern.schemas): a
                # judgment that raises has read a block of its form.
                self._leave_unjudged("a kept block", level, self.chain.block_hash(d["header"]), error)
                continue
            if rule == AHEAD:
                h = self.chain.block_hash(d["header"])
                self._ahead_kept[h] = d
                LOG.info("kept block %d (hash %s) dated ahead of the clock: it waits until the clock has caught up",
                         level, h[:12])
                continue
            if rule is not None:
                LOG.warning("kept block at level %d no longer valid: %s", level, rule)
                continue
            h = self.chain.block_hash(d["header"])
            self._hold(level, h, d)
            LOG.info("restored kept block %d (hash %s) from the signing journal", level, h[:12])

    def _leave_unjudged(self, what: str, level: int, h: str, error: Exception) -> None:
        """A block whose judgment raised what is no rule of the chain, at one
        of the four doors: a proposal, a final block, a kept block once the
        clock has caught up, a kept block at start. Nothing of it is taken
        and nothing holds it invalid. The node remembers its hash with the
        moment of the judgment: a copy that comes before the base duration
        of a round has passed is not judged again (_unjudged_lately), so
        that the copies of the block cost no more than one judgment in that
        time, and its operator is told once, with the stack of the call
        (_not_judged). The moment is one of the monotonic clock, and not a
        round: a node without an engine stays in the round it is in while no
        proposal comes. Bounded by NOT_JUDGED_HELD, oldest first."""
        key = (level, h)
        if key not in self._unjudged:
            _not_judged(what, level, error)
        self._unjudged.pop(key, None)
        self._unjudged[key] = time.monotonic()
        while len(self._unjudged) > NOT_JUDGED_HELD:
            del self._unjudged[next(iter(self._unjudged))]

    def _unjudged_lately(self, level: int, h: str) -> bool:
        """Whether the judgment of this block raised less than the base
        duration of a round ago: a copy of it is then not judged again
        yet."""
        raised_at = self._unjudged.get((level, h))
        return raised_at is not None and time.monotonic() - raised_at < self._base_timeout()

    def _keep_block(self, block: dict) -> bool:
        """Write a block to the signing journal's block file (synced)
        before anything is signed over it. False if it cannot be written:
        the caller then signs nothing."""
        if self.journal is None:
            return True
        try:
            self.journal.record_block(block["header"]["level"], self.chain.block_hash(block["header"]), block)
        except OSError:
            LOG.exception("could not keep block %d on disk; not signing for it",
                          block["header"]["level"])
            return False
        return True

    def _say_if_it_signs(self) -> None:
        """Tell the operator of this validator, once each time, that a
        declaration of it stands, so that nothing its key signs counts
        (section 9.14), and that it signs again, from the level after the
        block that includes the withdrawal. In between its node proposes
        nothing, votes for nothing but the block that carries that
        withdrawal, and files no report (kern.bft.Keyring)."""
        if self.baker is None:
            return
        address, level = self.baker.address, self.chain.height + 1
        declared = (address in self.chain.state["emergency"]["declarations"]
                    and transition.signing_key(self.chain.state, address, level) is None)
        if declared == self._declared:
            return
        self._declared = declared
        if declared:
            LOG.warning("a declaration of this validator stands at level %d: until a block includes its withdrawal "
                        "nothing that its key signs counts, and it signs no block, no vote and no transaction, save "
                        "its votes for that block", level)
        else:
            LOG.warning("the declaration of this validator is withdrawn: it signs again from level %d on", level)

    def _hold(self, level: int, h: str, block: dict) -> None:
        """Hold a block of the level in progress that this node judged, and
        tell the engine whose votes count for it though a declaration of
        them stands (kern.ledger.Ledger.lifted)."""
        self._pending[(level, h)] = block
        if self.bft is not None:
            self.bft.lift(self.chain.lifted(block))

    def _own_address(self) -> Optional[str]:
        return self.baker.address if self.baker is not None else None

    def _base_timeout(self) -> float:
        return max(2.0, self.block_time * 4)

    def _round_timeout(self) -> float:
        return round_timeout(self._base_timeout(), self._round)

    def _refresh_engine(self) -> None:
        if self.bft is not None:
            self.bft.take_state(self.chain.state)
            self.bft.current_round = self._round
            self.bft.min_level = max(self.bft.min_level, self.chain.height + 1)

    async def _set_round(self, round_: int) -> None:
        """Move to `round_` at the level in progress and let the engine vote
        in it if its proposal and votes are already there. A node without
        an engine forgets what it kept of the rounds out of its window."""
        self._round = round_
        self._proposed_this_round = False
        self._round_deadline = time.monotonic() + self._round_timeout()
        if self.bft is None:
            self._prune_round_data()
        await self._sync_engine_round()

    async def _sync_engine_round(self) -> None:
        if self.bft is None:
            return
        pos = (self.chain.height + 1, self._round)
        if pos == self._engine_pos:
            return
        self._engine_pos = pos
        self._refresh_engine()
        if not self.stopping:
            self._submit_evidence()         # of votes kept for this level before it was in progress
        await self._emit_consensus(self.bft.enter_round(*pos))
        if pos in self._first_of_later_rounds:
            self._first_of_later_rounds.discard(pos)
            await self._offer_the_first(*pos)
        self._prune_round_data()

    async def _offer_the_first(self, level: int, round_: int) -> None:
        """Give the engine the first proposal of the round the node is in, a
        block that this validator judged and holds: the engine may vote for
        it. Section 9.7: a validator does not vote for the block of a first
        proposal dated more than `behind_seconds` behind its clock, so that
        a chain that stopped is not dated far behind the clocks of its
        validators when it starts again. The date is read here, when the
        vote is decided, and not when the proposal comes: one of a later
        round can wait for its round. A block proposed again keeps the
        moment of its first proposal, and does not come here."""
        assert self.bft is not None
        h, message, envelope = self._round_proposal[(level, round_)]
        header, clock = envelope["block"]["header"], self.clock()
        if transition.behind(self.chain.state["constants"], header, clock):
            LOG.warning("new proposal at level %d round %d dated %d seconds behind the clock: kept, and not voted for",
                        level, round_, clock - header["timestamp"])
            return
        if not self._keep_block(envelope["block"]):
            return
        await self._emit_consensus(self.bft.on_proposal(level, round_, h, proposal_msg=message))

    def _in_window(self, level: int, round_: int) -> bool:
        """Whether a proposal of `round_` at `level` is near enough to be
        kept: the window of the engine, and for a node without one, the
        rounds within MAX_ROUND_DISTANCE of the round it follows, which a
        valid proposal of a later round within reach moves (_take_proposal).
        A proposal moves the round of no validator."""
        if self.bft is not None:
            return self.bft.in_window(level, round_)
        return abs(round_ - self._round) <= MAX_ROUND_DISTANCE

    def _prune_round_data(self) -> None:
        """Review of 0695a80, P2: what the node keeps per round of the level
        in progress follows the engine's round window. Proposals of rounds
        that left the window are dropped, except those of the lock and the
        valid round, and so are the blocks that no kept proposal, lock or
        valid round refers to. A level that does not finalize for many
        rounds no longer accumulates one block per round in memory."""
        level, cur = self.chain.height + 1, self._round
        kept = self.bft.kept_rounds(level) if self.bft is not None else set()

        def in_reach(r: int) -> bool:
            return abs(r - cur) <= MAX_ROUND_DISTANCE or r in kept

        self._round_proposal = {k: v for k, v in self._round_proposal.items()
                                if k[0] != level or in_reach(k[1])}
        self._relayed_conflicts = {k for k in self._relayed_conflicts
                                   if k[0] != level or in_reach(k[1])}
        self._ahead_proposals = {k for k in self._ahead_proposals if k in self._round_proposal}
        self._first_of_later_rounds = {k for k in self._first_of_later_rounds
                                       if k in self._round_proposal and k[1] > cur}
        live = {v[0] for k, v in self._round_proposal.items() if k[0] == level}
        lv = self.bft.levels.get(level) if self.bft is not None else None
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

    def _after_block_applied(self, final: dict, *, broadcast: bool) -> None:
        """Common bookkeeping once a block has been appended to the chain
        (finalized here, gossiped, or synced). `final` is the block and the
        certificate the node keeps, the smallest one (section 9.6)."""
        block = final["block"]
        level = block["header"]["level"]
        block_hash = self.chain.head_hash
        try:
            self.storage.save_block(level, block_hash, final)
            self.storage.maybe_save_state(dict(self.chain.state), level)
            self.storage.remove_from_mempool([schemas.transaction_id(self.network_id, tx).hex()
                                              for tx in block["transactions"]])
            # A block consumes a nonce of each of its senders, and with it any
            # other transaction this node held for that nonce: a peer can have
            # sent another one than the proposer took. Every node removes them,
            # not only the one that proposes, when its turn comes.
            nonces = self.chain.state["nonces"]
            self.storage.remove_consumed({tx["sender"]: nonces.get(tx["sender"], 0)
                                          for tx in block["transactions"]})
            self._look_at_the_queues_again(block["transactions"])
        except sqlite3.Error as error:
            # A node that cannot store what it finalises does not go on: the
            # chain it holds would move, the stored one would not, and it
            # would sign from a chain a restart does not find.
            self._stop_for(stopped_by_sqlite(level, error))
            return
        self._seen_blocks.add(block_hash)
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
        self._unjudged = {k: v for k, v in self._unjudged.items() if k[0] > level}
        self._ahead_proposals = {k for k in self._ahead_proposals if k[0] > level}
        self._first_of_later_rounds = {k for k in self._first_of_later_rounds if k[0] > level}
        self._ahead_kept = {h: d for h, d in self._ahead_kept.items() if d["header"]["level"] > level}
        self._relayed_conflicts = {k for k in self._relayed_conflicts if k[0] > level}
        if self._ahead_block is not None and self._ahead_block["block"]["header"]["level"] <= level:
            self._ahead_block = None
        self._round = 0
        self._proposed_this_round = False
        self._refresh_engine()
        self._say_if_it_signs()
        if self.journal is not None:
            # What this validator signed at the level it enters, if its
            # database went back: its lock, its round and its kept blocks.
            self._restore_level(level + 1)
        self._round_deadline = time.monotonic() + self._round_timeout()
        self._last_block_at = time.monotonic()
        late = self._watch.applied(self.chain.state["constants"], block["header"], final["certificate"]["round"],
                                   self.clock(), self._last_block_at, self._base_timeout())
        if late is not None:
            LOG.warning("%s", late)
        self._record_finalized(final)
        self._send_what_is_ready({tx["sender"] for tx in block["transactions"]})
        LOG.info("finalized block %d (hash %s, %d txs, %d signatures kept)",
                 level, block_hash[:12], len(block["transactions"]), len(final["certificate"]["signatures"]))
        if broadcast and self.network:
            asyncio.create_task(self.network.broadcast_block(final))

    def _look_at_the_queues_again(self, sent: List[dict]) -> None:
        """Drop from the queues of the creations and of the calls what the
        block just applied, whose transactions are given, made one that no
        block takes: a node that proposes finds it when it builds a block,
        and one that does not would hold it for good. The runs that hold an
        execution are looked at by their start, which every block meets
        first, whatever its kind.

        And drop what the block made pay the floor again: a proposal or a
        vote that waits under it, whose bond is spent, whose phase is over,
        which another vote came before, or whose sender is a validator no
        more (kern.transition.free_of_the_floor). Of each sender, the few of
        the lowest nonces alone stay there (_few_under_the_floor).

        Of what the door read, a block changes four things for a
        transaction that it does not hold: the floor, or what the sender
        holds, which its facts say (kern.ledger.verdict); the public keys of
        the registry, for a first transaction that carries one; and the key
        of a sender, when a rotation of this block succeeded. What waited of
        that sender leaves then, wherever it stands: the door took each with
        the key that is replaced, and no part of the new one is a part of an
        earlier one (section 9.16), so that not one of them verifies any
        more. And whether the key of a validator signs: from the block that
        includes its declaration, nothing it signed counts (section 9.14),
        and all that waits of it leaves, though it sent nothing in that
        block. No signature is verified here."""
        state = self.chain.state
        kinds = tuple(transition.EXECUTED)
        queued = [row for kind in kinds for row in self.storage.waiting_of_kind(kind)]
        unpaid, beyond = self._few_under_the_floor(state)
        gone = mempool_pass(self.network_id, [*queued, *self.storage.starts_of_runs(kinds), *unpaid], state)[0] + beyond
        for sender in {tx["sender"] for tx in sent}:
            # What this block recorded of an account: its first key, from this level, or the one a rotation brought,
            # from the next level, or both.
            for entry in state["keys"].get(sender, [])[-2:]:
                if entry["from"] >= state["level"]:
                    gone += [held.hash_hex for held in self.storage.first_with(entry["public_key"])]
                if entry["from"] > state["level"]:
                    gone += [held.hash_hex for held in self.storage.waiting_of(sender)]
        for holder in state["emergency"]["declarations"]:
            if transition.signing_key(state, holder, state["level"] + 1) is None:
                gone += [held.hash_hex for held in self.storage.waiting_of(holder)]
        self._drop(gone)
        self._let_go_behind_a_gap()

    def _few_under_the_floor(self, state: Mapping[str, Any]) -> Tuple[List[Waiting], List[str]]:
        """The proposals and the votes that wait here under the fee floor of
        a state: of each sender the FREE_PLACES_OF_A_VALIDATOR of the lowest
        nonces, and the identifiers of the others, which keep no place. They
        came in when they paid the floor, which a block has raised or turned
        on since, and are not read: each of the few is, after every block."""
        parameters = state["parameters"]
        if not parameters["fee_floor_enabled"]:
            return [], []
        few: List[Waiting] = []
        beyond: List[str] = []
        places: Dict[str, int] = {}
        for row in sorted(self.storage.waiting_under(transition.GOVERNING, parameters["fee_floor_base"],
                                                     parameters["fee_floor_per_byte"]), key=lambda row: row.nonce):
            places[row.sender] = places.get(row.sender, 0) + 1
            if places[row.sender] > FREE_PLACES_OF_A_VALIDATOR:
                beyond.append(row.hash_hex)
            else:
                few.append(row)
        return few, beyond

    def _send_what_is_ready(self, senders: Set[str]) -> None:
        """Send to the peers once more each creation or call that waits here
        and that a block made the next one of its account. A peer that
        lacked a transaction before it refused it when it came
        (admit_transaction), and nothing else brings it again; one that
        holds it lets it go."""
        if self.network is None:
            return
        state = self.chain.state
        for sender in senders:
            for held in self.storage.waiting_of(sender, state["nonces"].get(sender, 0)):
                tx = held.transaction(self.network_id) if held.kind in transition.EXECUTED else None
                if tx is not None and judged(self.network_id, state, held)[0] != DROP:
                    asyncio.create_task(self.network.broadcast_tx(tx))

    def head_behind(self) -> int:
        """How far the date of the head is behind the clock of the node, in
        seconds: it grows while no block comes, and is under 0 when the head
        is dated ahead of the clock."""
        return self.clock() - self.chain.head["timestamp"]

    def _record_finalized(self, final: dict) -> None:
        """Chain metrics move only when a block is appended to the chain,
        never while a proposal is validated."""
        from .observability import REGISTRY
        header = final["block"]["header"]
        REGISTRY.gauge("kern_chain_height").set(header["level"])
        REGISTRY.gauge("kern_total_supply_mukrn").set(self.chain.state.get("total_supply", 0))
        REGISTRY.gauge("kern_validator_count").set(len(self.chain.validators))
        REGISTRY.counter("kern_blocks_applied_total").inc()
        if header["proposer"] == self._own_address():
            REGISTRY.counter("kern_blocks_produced_total").inc()
        REGISTRY.gauge("kern_consensus_last_finalized_round").set(final["certificate"]["round"])

    def refresh_metrics(self) -> None:
        """Gauges read from the node's live state, refreshed at each scrape."""
        from .observability import REGISTRY
        REGISTRY.gauge("kern_chain_height").set(self.chain.height)
        REGISTRY.gauge("kern_chain_head_behind_seconds").set(self.head_behind())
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
        LOG.info("consensus driver started for %s", self.baker.address)
        tick = min(0.2, self.block_time / 5) if self.block_time > 0 else 0.2
        self._round_deadline = time.monotonic() + self._round_timeout()
        await self._recover()
        while not self.stopping:
            try:
                await asyncio.sleep(tick)
                if self.stopping:
                    break               # the node stopped while the loop slept: it goes through no round more
                await self._step()
            except asyncio.CancelledError:
                break
            except Exception:
                LOG.exception("consensus loop error")

    async def _waiting_room_loop(self) -> None:
        """For a node without a validator key: what waits for its clock is
        looked at as often as the consensus loop of a validator looks at it."""
        while not self.stopping:
            try:
                await asyncio.sleep(0.2)
                if self.stopping:
                    break
                await self._retry_ahead()
            except asyncio.CancelledError:
                break
            except Exception:
                LOG.exception("waiting room error")

    async def _recover(self) -> None:
        """First step after start: let the engine act on the round restored
        from the journal, and finalize a block whose certificate is already
        complete."""
        await self._sync_engine_round()
        await self._try_finalize()

    async def _step(self) -> None:
        """One tick of the consensus driver: the round timer, the round
        skip, what waited for the clock, the proposal when this validator is
        the proposer of the round and the clock has reached the earliest
        moment of the block (kern.consensus.moment), and finalization."""
        assert self.baker is not None and self.bft is not None
        now = time.monotonic()
        self._refresh_engine()
        if now > self._round_deadline:
            LOG.info("round timeout at level %d: advancing to round %d",
                     self.chain.height + 1, self._round + 1)
            from .observability import REGISTRY
            REGISTRY.counter("kern_consensus_round_timeouts_total").inc()
            await self._set_round(self._round + 1)
        else:
            skip = self.bft.round_to_skip_to(self.chain.height + 1)
            if skip is not None:
                LOG.info("more than a third of the stake is at round %d or later: "
                         "moving there", skip)
                await self._set_round(skip)
        await self._sync_engine_round()
        await self._retry_ahead()
        if (self.chain.proposer(self._round) == self.baker.address
                and not self._proposed_this_round
                and now - self._last_block_at >= self.block_time
                and moment(self.chain, self.clock()) is not None):
            await self._propose()
        await self._try_finalize()

    async def _retry_ahead(self) -> None:
        """What waits for the clock of the node (section 9.7): a final block
        of the next level, then the first proposal of each round of the
        level in progress, whose block is dated more than ten seconds
        ahead of the clock, and the blocks of the file of kept blocks dated
        ahead of it at start. When each came, it was judged up to the
        clock: its form, its header and the signature of its header, its
        moment after its parent, and for a final block its certificate.
        What its block does to the state, the signatures of its
        transactions included, is judged once the clock has reached its
        date, and not before. At each tick only the date of each is read
        again (kern.transition.ahead), and one whose date the clock has
        reached is judged again in full, once: a final block by the door of
        a final block (_take_block), a kept block by the rule of a proposal
        (kern.ledger.Ledger.proposal_rule), a proposal by its own door
        (_take_proposal). A block whose judgment raised is not judged again
        before the base duration of a round has passed (_leave_unjudged).

        The room is bounded: one final block, the next one, one proposal
        for each round of the window of the level in progress (_in_window,
        _prune_round_data), and the blocks of the file of kept blocks of the
        level in progress dated ahead of the clock at start."""
        clock = self.clock()
        level = self.chain.height + 1
        if self._ahead_block is not None:
            header = self._ahead_block["block"]["header"]
            if header["level"] != level:
                self._ahead_block = None
            elif not transition.ahead(header, clock):
                final, self._ahead_block = self._ahead_block, None
                await self._take_block(final)
        for h, kept in list(self._ahead_kept.items()):
            if kept["header"]["level"] != level:
                del self._ahead_kept[h]
            elif not transition.ahead(kept["header"], clock):
                if self._unjudged_lately(level, h):
                    continue            # its judgment raised a moment ago: it waits (_leave_unjudged)
                del self._ahead_kept[h]
                try:
                    rule = self.chain.proposal_rule(kept, clock)
                except Exception as error:
                    self._leave_unjudged("a kept block", level, h, error)
                    continue
                if rule is None:
                    self._hold(level, h, kept)
                    LOG.info("restored kept block %d (hash %s) from the signing journal", level, h[:12])
                else:
                    LOG.warning("kept block at level %d no longer valid: %s", level, rule)
        for key in sorted(self._ahead_proposals):
            entry = self._round_proposal.get(key)
            if key[0] != level or entry is None:
                self._ahead_proposals.discard(key)
                continue
            if transition.ahead(entry[2]["block"]["header"], clock):
                continue
            self._ahead_proposals.discard(key)
            self._seen_proposals.discard((level, key[1], entry[0], entry[1].validator, entry[1].valid_round))
            await self._take_proposal(entry[2])

    async def _propose(self) -> None:
        """Propose at the current round (consensus-locking.md, rule 5): the
        block of the engine's valid round, or else the block of its lock,
        when this node holds the block and its pre-endorsement certificate,
        which is the proof (BftEngine.proposes_again); otherwise a new
        payload, built one transaction at a time from the mempool
        (kern.ledger.Ledger.build) and dated with the clock of the node once
        it is built: the clock had reached the earliest moment of the block
        before (kern.consensus.moment), and the date is never before it.
        Whichever it is, the block is written in the file of kept blocks
        before the proposal is signed."""
        assert self.baker is not None and self.bft is not None
        if self.stopping:
            return                      # building a block signs it: a node that stops proposes nothing
        level, r = self.chain.height + 1, self._round
        if self.bft.signing_withheld or level <= self.bft.no_signing_through_level:
            return                      # it does not sign at this level: it builds no block to sign there
        proof = self.bft.proposes_again(level, r, lambda block_hash: (level, block_hash) in self._pending)
        lifted = self.bft.lifted_for(proof.block_hash) if proof is not None else transition.NOBODY
        pair = self.baker.keyring.at(self.chain.state, level, self.baker.address in lifted.validators)
        if pair is None:
            if not self._declared:      # said once, with the block of its declaration (_say_if_it_signs)
                LOG.error("not proposing at level %d: this node holds no key that the registry names for %s at "
                          "that level", level, self.baker.address)
            self._proposed_this_round = True
            return
        if moment(self.chain, self.clock()) is None:
            return                      # the clock has not reached the earliest moment of the block yet
        self._proposed_this_round = True
        if proof is not None:
            block, valid_round = self._pending[(level, proof.block_hash)], proof.round
        else:
            valid_round = -1
            # The whole mempool is offered, as rows; the proposer stops
            # reading when its block is full.
            built = self.chain.build(self.baker.address, r, lambda: max(self.clock(), self.chain.earliest()),
                                     self.storage.waiting(),
                                     most=self.baker.max_txs_per_block)
            if built.evicted:
                # Transactions that no block will charge (consumed nonce,
                # sender that cannot pay the fee, bad signature, ...) are
                # dropped so they are not looked at forever, and forgotten
                # as seen, as what leaves the mempool for any other reason:
                # a peer can bring one again the day it can be charged.
                self._drop(built.evicted)
                self._let_go_behind_a_gap()
            block = built.signed(schemas.sign_header(pair, built.header))
        if not self._keep_block(block):
            return
        h = self.chain.block_hash(block["header"])
        proposal = self.bft.make_proposal(level, r, h, valid_round)
        if proposal is None:
            LOG.warning("not proposing at level %d round %d: refused by the signing "
                        "journal", level, r)
            return
        failpoints.hit("after_proposal_signed")
        self._hold(level, h, block)
        envelope = self._envelope(block, proposal, proof)
        self._round_proposal.setdefault((level, r), (h, proposal, envelope))
        self._seen_proposals.add((level, r, h, proposal.validator, valid_round))
        LOG.info("proposed block %d round %d (payload round %d, valid round %d, "
                 "hash %s, %d txs)", level, r, block["header"]["payload_round"],
                 valid_round, h[:12], len(block["transactions"]))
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

    @staticmethod
    def _envelope(block: dict, proposal: ConsensusMessage,
                  proof: Optional[QuorumCertificate]) -> dict:
        """The proposal frame without its kind (section 9.8): the block, the
        signed propose message, and the proof of a block proposed again."""
        return {"block": block, "proposal": proposal.to_dict(),
                **({"proof": proof.to_dict()} if proof is not None else {})}

    def _send_again(self) -> None:
        """Send the peers once more the votes that the engine says
        (BftEngine.to_relay), after the proposal they are for, which this
        node has sent or relayed: what goes to a peer keeps its order."""
        assert self.bft is not None
        votes = self.bft.take_to_relay()
        if self.network:
            for vote in votes:
                asyncio.create_task(self.network.broadcast_consensus(vote.to_dict()))

    async def _emit_consensus(self, msgs: List[ConsensusMessage]) -> None:
        self._send_again()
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
        # this node made. It never hides a vote received from a peer.
        if not from_wire and key in self._seen_cons:
            return
        self._seen_cons.add(key)
        self._trim(self._seen_cons)
        out = self.bft.on_message(msg)
        if from_wire and self.network:
            # Relay it for mesh propagation: the first vote of a validator
            # for this (kind, level, round), or the first one that conflicts
            # with it, so every node holds the evidence, or after them the
            # one for the block of the proposal, so every node counts it.
            # The engine wants nothing more from that validator there, so
            # nothing more of it is relayed.
            asyncio.create_task(self.network.broadcast_consensus(msg.to_dict()))
        self._submit_evidence()
        await self._emit_consensus(out)
        await self._try_finalize()

    def _submit_evidence(self) -> None:
        """Turn equivocation evidence gathered by the engine into a signed
        `slash_consensus_equivocation` transaction from this validator
        (section 9.5), added to the local mempool and gossiped. The chain
        re-verifies the evidence, each vote with the key of its level, and
        slashes each offence once, so duplicate reports from several
        validators are harmless (they fail and pay their fee)."""
        if self.bft is None or self.baker is None or not self.bft.pending_evidence:
            return
        from .observability import REGISTRY
        address = self.baker.address
        state = self.chain.state
        ready = self._evidence_with_a_place()
        pair = self.baker.keyring.at(state, state["level"] + 1)
        if pair is None:
            return                      # a report it signed would count for nothing: the evidence waits, in its bound
        reports = [self._report(ev.msg_a, ev.msg_b, 0) for ev in ready]
        # A report pays its fee like any transaction, and a transaction whose
        # sender cannot pay is taken by no mempool and removed by every
        # proposer. A validator that cannot pay for its reports, after what
        # it already has waiting, keeps the evidence in the engine and files
        # it when it can: filed now, the evidence would be lost.
        held = state["balances"].get(address, 0)
        owed = self.storage.waiting_fees(address) + sum(report["fee"] for report in reports)
        if held < owed:
            return
        self.bft.pending_evidence = self.bft.pending_evidence[len(ready):]
        REGISTRY.counter("kern_consensus_vote_equivocations_total").inc(len(ready))
        for ev in ready:
            try:
                # Phase D: several reports can be filed before any of them
                # is included; each needs its own nonce. It is the first one
                # that neither the chain nor a transaction of this validator
                # that still waits has taken, so that no report is left
                # behind a nonce nothing will ever consume.
                nonce = self.storage.next_free_nonce(address, state["nonces"].get(address, 0))
                tx = self._report(ev.msg_a, ev.msg_b, nonce)
                tx = {**tx, "signature": schemas.sign_transaction(pair, tx)}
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
                            ev.offender, schemas.transaction_id(self.network_id, tx).hex()[:12])
                if self.network:
                    asyncio.create_task(self.network.broadcast_tx(tx))
            except Exception:
                LOG.exception("could not submit slashing evidence against %s", ev.offender)

    def _evidence_with_a_place(self) -> List[SlashingEvidence]:
        """The evidence of the engine that a report can be filed of now: the
        chain takes a report that fails, and it is paid. So the node asks
        what the next block would do of it (kern.transition.reported_next),
        after the reports of this validator that wait here: a validator has
        a bounded number of slashes that wait (section 9.12), and those
        that the block would take have their places first.

        What would fail and can still hold stays in the engine: for want of
        a place, `pending_full`; and while the block of its level is not
        final, for a slash that would take nothing, or for two votes that
        count for blocks which carry the withdrawal of a declaration
        (section 9.14). Of each validator the latest stays, as much as it
        has places. The rest leaves: its window is over, its offence is
        slashed, or nothing answers for it any more. This runs at each vote
        received, and verifies no signature: a report is read once, and the
        question is asked again only when what it reads has changed, the
        head, the reports that wait or the evidence."""
        assert self.bft is not None and self.baker is not None
        state, places = self.chain.state, kern_state.LIMITS["pending_slashes_per_validator"]
        kind, address, held = "slash_consensus_equivocation", self.baker.address, self.bft.pending_evidence
        read, self._reported = self._reported, {}
        for row in self.storage.waiting_of(address):
            if row.kind not in (kind, ""):
                continue
            if row.hash_hex not in read:
                tx = row.transaction(self.network_id)
                read[row.hash_hex] = tx["params"] if tx and tx["kind"] == kind else None
            self._reported[row.hash_hex] = read[row.hash_hex]
        asked = (state["level"], len(state["pending_slashes"]), len(state["consensus_slashes"]),
                 list(self._reported), held)
        if asked == self._asked[0]:
            return self._asked[1]
        waiting = [params for params in self._reported.values() if params is not None]
        quoted = [{"msg_a": ev.msg_a.to_dict(), "msg_b": ev.msg_b.to_dict()} for ev in held]
        reports = [{"sender": address, "kind": kind, "params": params} for params in (*waiting, *quoted)]
        answers = transition.reported_next(state, reports)[len(waiting):]
        ready = [ev for ev, answer in zip(held, answers) if answer == "reported"]
        later: Counter[str] = Counter()
        kept = []
        for ev, answer in reversed([*zip(held, answers)]):
            in_progress = ev.msg_a.level > state["level"]
            if answer == "pending_full" or in_progress and answer in ("nothing_to_take", transition.EVIDENCE_RULE):
                later[ev.offender] += 1
                if later[ev.offender] <= places:
                    kept.append(ev)
        self.bft.pending_evidence = ready + kept[::-1]
        self._asked = (*asked[:-1], [*self.bft.pending_evidence]), ready
        return ready

    def _report(self, vote_a: ConsensusMessage, vote_b: ConsensusMessage, nonce: int) -> dict:
        """The report of two votes of one validator that contradict each
        other, unsigned: its fee is the floor of its size when the floor is
        on, SLASH_REPORT_FEE otherwise."""
        assert self.baker is not None
        state = self.chain.state
        tx: Dict[str, object] = {"kind": "slash_consensus_equivocation", "sender": self.baker.address,
                                 "nonce": nonce, "fee": SLASH_REPORT_FEE, "gas_limit": 0,
                                 "chain_id": state["chain_id"],
                                 "params": {"msg_a": vote_a.to_dict(), "msg_b": vote_b.to_dict()}}
        parameters = state["parameters"]
        if parameters["fee_floor_enabled"]:
            # The size counts the digits of the fee and a signature of the
            # longest length: the fee is the floor of what will be sent.
            for _ in range(4):
                size = schemas.transaction_size({**tx, "signature": "x" * keys.SIGNATURE_TEXT_MAX_CHARACTERS})
                tx["fee"] = max(SLASH_REPORT_FEE,
                                parameters["fee_floor_base"] + parameters["fee_floor_per_byte"] * size)
        return tx

    async def _try_finalize(self) -> None:
        """Append any pending proposal whose certificate of endorsements has
        been reached: the block and that certificate are a final block
        (section 9.7), which the chain judges and appends, and the node keeps
        the smallest certificate that holds its quorum (section 9.6)."""
        if self.bft is None or self.stopping:
            return
        level = self.chain.height + 1
        for (lvl, h), block in list(self._pending.items()):
            if lvl != level:
                continue
            # Phase E: an endorsement certificate at ANY round finalizes
            # the payload.
            qc = self.bft.find_endorse_qc(lvl, h)
            if qc is None:
                continue
            try:
                kept = self.chain.append({"block": block, "certificate": qc.to_dict()}, self.clock())
            except BlockRefused as e:
                LOG.error("finalization failed at level %d: %s", lvl, e.rule)
                continue
            self._after_block_applied({"block": block, "certificate": kept}, broadcast=True)
            break

    # ------------------------------------------------------------ network in

    async def _on_proposal_msg(self, envelope: dict) -> None:
        """A proposal frame, without its kind: {"block", "proposal" (signed
        PROPOSE), "proof" for a block proposed again}.

        Checks, in order (docs/consensus-wire.md): the form of the frame
        (kern.schemas, section 9.8), which ties the message to its block and
        the proof to its valid round; the level; the PROPOSE message on the
        state before the block, its signer being the proposer of the round
        and its signature that of the key of its level
        (kern.ledger.Ledger.propose_rule); the first signed proposal of the
        round is then recorded (a different later one is only evidence);
        the valid round (none for a new payload, whose payload round is then
        the round of the proposal; otherwise the certificate of the
        pre-endorsements of that block at that round, kern.ledger.proof_rule,
        with payload_round <= valid_round < round); the block itself, its
        header, its moment and what it does to the state
        (kern.ledger.Ledger.proposal_rule). Only then the engine sees it. A
        block dated ahead of the clock is kept and looked at again once the
        clock has caught up."""
        if self.stopping:
            return                      # the node is stopping: it takes no proposal
        try:
            if not isinstance(envelope, dict):
                raise ValueError("proposal: expected an object")
            schemas.check("frame", {**envelope, "kind": "proposal"}, self.network_id)     # the door chooses the schema
        except (ValueError, KeyError, TypeError) as e:
            LOG.warning("rejected proposal: %s", e)
            return
        await self._take_proposal(envelope)

    async def _take_proposal(self, envelope: dict) -> bool:
        """A proposal frame of its schema, without its kind: what a peer sent
        and kern.network received, or what `_on_proposal_msg` checked. The
        checks that follow the form of the frame, in the order of
        `_on_proposal_msg`. Returns whether the signature of its propose
        message does not hold, the one signature that an honest node checks
        before it relays a proposal: it relays the two contrary proposals of
        a round without judging the second (above). A proof, a header or a
        transaction of the block whose signature does not hold is refused,
        and not counted against the connection that brought it."""
        if self.stopping:
            return False                # the node is stopping: it takes no proposal
        pmsg = ConsensusMessage.from_dict(envelope["proposal"], self.network_id)
        proof = (QuorumCertificate.from_dict(envelope["proof"], self.network_id)
                 if "proof" in envelope else None)
        block = envelope["block"]
        h = self.chain.block_hash(block["header"])
        level = self.chain.height + 1
        r, vr = pmsg.round, pmsg.valid_round
        if block["header"]["level"] != level or pmsg.kind != MsgKind.PROPOSE or pmsg.level != level:
            return False
        key = (level, r, h, pmsg.validator, vr)
        if key in self._seen_proposals or h in self._seen_blocks:
            return False
        if not self._in_window(level, r):
            return False
        rule = self.chain.propose_rule(pmsg.to_dict(), block)
        if rule is not None:
            LOG.warning("proposal at level %d round %d from %s refused: %s", level, r, pmsg.validator, rule)
            return _a_false_signature(rule)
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
            # (review of 12 November 2026).
            if self.bft is not None:
                self.bft.record_proposal_equivocation(first[1], pmsg)
            if self.network and (level, r) not in self._relayed_conflicts:
                self._relayed_conflicts.add((level, r))
                for env in (first[2], envelope):
                    asyncio.create_task(self.network.broadcast_proposal(env))
            LOG.warning("conflicting proposal at level %d round %d from %s: kept as evidence, "
                        "not validated", level, r, pmsg.validator)
            return False
        # The valid round and the payload round are signed by the proposer
        # (the block hash binds the header): a wrong one is the proposer's
        # fault, and the round stays occupied by that proposal. The proof is
        # not signed by the proposer and a relay may have damaged it, so a
        # bad proof is only refused here: the same signed proposal arriving
        # later with a valid proof is accepted (it is not marked as seen).
        if vr < 0:
            if block["header"]["payload_round"] != r:
                LOG.warning("new proposal at level %d round %d with payload round %d",
                            level, r, block["header"]["payload_round"])
                return False
        else:
            if not block["header"]["payload_round"] <= vr < r:
                LOG.warning("re-proposal at level %d round %d: payload round %d, "
                            "valid round %d", level, r, block["header"]["payload_round"], vr)
                return False
            rule = None if proof is None else proof_rule(self.network_id, self.chain.state, pmsg.to_dict(),
                                                         proof.to_dict(), self.chain.lifted(block))
            if proof is None or rule is not None:
                LOG.warning("re-proposal at level %d round %d without a valid proof "
                            "for valid round %d", level, r, vr)
                return False
        if (level, h) in self._invalid_proposals:
            return False
        if (level, h) not in self._pending:
            # Full validation BEFORE pre-endorsing: the header on the state
            # before the block, its moment, the clock, and what it does to
            # the state, which the chain keeps. A copy of a block whose
            # judgment raised is not judged again before the base duration
            # of a round has passed (_leave_unjudged).
            if self._unjudged_lately(level, h):
                return False
            try:
                rule = self.chain.proposal_rule(block, self.clock())
            except Exception as error:
                self._leave_unjudged("a proposed block", level, h, error)
                return False
            if rule == "wrong_header_signature":
                # The signature of a header is the one part of a block that
                # its hash leaves out (section 9.7): a relay may have changed
                # it under the true propose message, as it may damage a
                # proof. The copy is refused and nothing of it is kept: the
                # same proposal with its true signature is judged when it
                # comes, in the same round.
                LOG.warning("proposal at level %d round %d refused: the signature of its header does not hold",
                            level, r)
                return False
            if rule == AHEAD:
                self._round_proposal[(level, r)] = (h, first[1], envelope)
                self._ahead_proposals.add((level, r))
                LOG.info("proposal at level %d round %d dated ahead of the clock: kept until it has caught up",
                         level, r)
                return False
            if rule is not None:
                self._seen_proposals.add(key)
                self._invalid_proposals.add((level, h))
                LOG.warning("invalid proposal at level %d: %s", level, rule)
                return False
            self._hold(level, h, block)
        else:
            # A copy of a block this node validated: what it keeps and relays
            # is the block it validated, whatever header signature the copy
            # carries.
            envelope = {**envelope, "block": self._pending[(level, h)]}
        self._round_proposal[(level, r)] = (h, first[1], envelope)
        self._seen_proposals.add(key)
        self._trim(self._seen_proposals)
        if self.network:
            asyncio.create_task(self.network.broadcast_proposal(envelope))
        if self.bft is not None:
            self.bft.judged(level, r, h, vr)        # the votes for it are told from the others from here
            self._send_again()
        # A valid proposal of a later round is kept as the first of its round and judged, and moves no
        # validator there: a validator moves to a later round by its timeout, or by the votes of that round
        # that weigh more than a third, each validator counted once (`round_to_skip_to`), and votes for the
        # proposal it kept once it is there. A proposer of a later round that sends its proposal early gets no
        # vote in a round the others have not reached. A node without an engine votes in no round: its window
        # follows the proposals it judges valid, so that it keeps relaying those of a level that goes through
        # many rounds.
        if self.bft is None and self._round < r <= self._round + MAX_ROUND_DISTANCE:
            await self._set_round(r)
        # The date of a first proposal is read when the validator is in its round, and not before
        # (_offer_the_first). One that is too old is judged, kept and relayed all the same: the others may vote for
        # it, and the node takes the block they make final.
        if self.bft is not None and vr < 0 and r > self._round:
            self._first_of_later_rounds.add((level, r))
        elif self.bft is not None and vr < 0:
            self._refresh_engine()
            await self._offer_the_first(level, r)
        elif self.bft is not None:
            if not self._keep_block(self._pending[(level, h)]):
                return False
            self._refresh_engine()
            out = self.bft.on_proposal(level, r, h, valid_round=vr, proof=proof,
                                       proposal_msg=pmsg)
            await self._emit_consensus(out)
        await self._try_finalize()
        return False

    async def _on_consensus_msg(self, msg_dict: dict) -> None:
        """A vote, as the member `msg` of a consensus frame: the form of
        the frame (section 9.8), then what `_take_vote` does."""
        try:
            schemas.check("frame", {"kind": "consensus", "msg": msg_dict}, self.network_id)
        except (ValueError, KeyError, TypeError) as e:
            LOG.warning("rejected consensus message: %s", e)
            return
        await self._take_vote(msg_dict)

    async def _take_vote(self, msg_dict: dict) -> bool:
        """A vote of its schema, from a consensus frame a peer sent. Returns
        whether its signature does not hold, at the level after the head."""
        msg = ConsensusMessage.from_dict(msg_dict, self.network_id)
        # The engine is asked first. A vote it cannot use (its signer is not
        # a validator of the set, its level or its round is outside the
        # window, or the engine already holds it) is dropped before its
        # signature is checked, and is never relayed. The signature is then
        # checked with the key the registry holds for its validator at the
        # level of the vote; for a level this node has not reached, with the
        # key it knows, and a vote that does not verify is dropped. There, a
        # rotation in a block this node does not hold yet may have recorded
        # another key: only at the level after the head is the key settled,
        # and a signature that does not hold the fault of the frame.
        if self.bft is None:
            return False
        if not self.bft.wants(msg):
            return await self._take_vote_from_afar(msg)
        if not msg.signed_by(self.network_id, self.chain.state, self.bft.lifted_for(msg.block_hash)):
            return msg.level == self.chain.height + 1
        await self._ingest_consensus(msg, from_wire=True)
        return False

    async def _take_vote_from_afar(self, msg: ConsensusMessage) -> bool:
        """A vote for a round beyond the window: the engine keeps its round
        alone, to know where the validators are when this node was away
        (BftEngine.round_to_skip_to). One of each validator is looked at in
        the base duration of a round, and relayed; and none for a round that
        the timeouts of the level cannot have reached since the date of the
        block before, and the window. Returns whether its signature does not
        hold."""
        assert self.bft is not None
        now, base = time.monotonic(), self._base_timeout()
        farthest = round_reached(base, self.clock() - int(self.chain.head["timestamp"])) + MAX_ROUND_DISTANCE
        if self.stopping or not self.bft.wants_from_afar(msg, now, base, farthest):
            return False
        if not msg.signed_by(self.network_id, self.chain.state, self.bft.lifted_for(msg.block_hash)):
            return True
        self.bft.take_from_afar(msg, now)
        if self.network:
            asyncio.create_task(self.network.broadcast_consensus(msg.to_dict()))
        return False

    async def _on_block_msg(self, frame: dict) -> None:
        """A final block, from a peer or in the answer to a request for
        blocks: {"block", "certificate"}. Its form (kern.schemas), then the
        chain judges it (kern.ledger.Ledger.append): `final_block_rule` on
        the state before it, the clock, what it does to the state."""
        if self.stopping:
            return                      # the node is stopping: it takes no block
        try:
            if not isinstance(frame, dict):
                raise ValueError("block: expected an object")
            schemas.check("frame", {**frame, "kind": "block"}, self.network_id)           # the door chooses the schema
        except (ValueError, TypeError) as e:
            LOG.warning("rejected gossiped block: %s", e)
            return
        await self._take_block(frame)

    async def _take_answered_block(self, frame: dict) -> bool:
        """A final block of the answer to a request of this node: taken as
        `_take_block` takes one, and relayed to nobody. A node that catches
        up would send the whole chain to its peers, the one that serves it
        among them. One that is dated ahead of the clock waits, and is then
        taken as any other (_retry_ahead)."""
        return await self._take_block(frame, relay=False)

    def _exchange_over(self) -> None:
        """An exchange of requests and answers is over (kern.network): the
        last block that was applied from it, when it still is the head, is
        sent to the peers, and it alone. A peer that is behind learns where
        this node stands, and asks for what it lacks: the level of a hello is
        that of the moment it was sent, and a chain that has stopped brings
        no other block."""
        last, self._unsaid = self._unsaid, None
        if (last is not None and self.network is not None and not self.stopping
                and last["block"]["header"]["level"] == self.chain.height):
            asyncio.create_task(self.network.broadcast_block(last))

    async def _take_block(self, frame: dict, relay: bool = True) -> bool:
        """A final block of its schema: a block frame without its kind, or
        an entry of a `blocks` frame, as kern.network received them, or what
        `_on_block_msg` checked. The chain judges it, then appends it, and
        the node relays it unless `relay` is false.
        Returns whether a signature of the block does not hold: of its
        header, of its certificate, or of a transaction it holds."""
        if self.stopping:
            return False                # the node is stopping: it takes no block
        final = {"block": frame["block"], "certificate": frame["certificate"]}
        header = final["block"]["header"]
        h = self.chain.block_hash(header)
        if h in self._seen_blocks:
            return False
        level = header["level"]
        if level <= self.chain.height:
            return False
        if level == self.chain.height + 1:
            if self._unjudged_lately(level, h):
                return False            # its judgment raised a moment ago: it is judged again later
            try:
                # Every networked block must carry a verified > 2/3 quorum.
                kept = self.chain.append(final, self.clock())
            except BlockRefused as e:
                if e.rule == AHEAD:
                    # Section 9.7: not invalid; the node takes it once its
                    # clock has caught up, one block at most.
                    self._ahead_block = final
                    return False
                LOG.warning("rejected gossiped block at level %d: %s", level, e.rule)
                return _a_false_signature(e.rule)
            except Exception as error:
                self._leave_unjudged("a final block", level, h, error)
                return False
            self._after_block_applied({"block": final["block"], "certificate": kept}, broadcast=False)
            if self.stopping:
                return False            # it could not store the block: it does not relay it
            if not relay:
                self._unsaid = final
            elif self.network:
                asyncio.create_task(self.network.broadcast_block(final))
            await self._try_finalize()
        else:
            # Peer is ahead of us: catch-up sync (rate-limited). Nothing is
            # asked while a block waits for the clock of the node: the blocks
            # after it could not be taken.
            now = time.monotonic()
            if self.network and self._ahead_block is None and now - self._last_sync_request > 2.0:
                self._last_sync_request = now
                LOG.info("behind peer (head %d < %d), requesting blocks",
                         self.chain.height, level)
                await self.network.request_blocks(self.chain.height + 1, level)
        return False

    def admit_transaction(self, tx: object) -> Optional[str]:
        """Take `tx` in the mempool, whether a peer or a client sent it.
        Returns None when it is taken, or the reason why it is not.

        The door is kern.ledger.door: its schema first, so that what is not
        a transaction of structure version 1 is refused by a rule and never
        by an exception; then its chain; then what no block built on the
        head could charge, the treasury whatever its nonce included; then its
        keys and its signature, with the key of its sender at the next level,
        or the keys its first transaction carries, also while that one
        waits here.

        A sender has one transaction waiting for each nonce, since a block
        takes one at most. And a mempool that is full still takes what the
        next block can charge, in the place of a transaction that waits.

        A creation or a call of a contract waits in a queue of its kind,
        which is bounded, and its sender holds few places of it
        (_room_in_its_queue). It waits for its nonce only behind an unbroken
        run of its sender: each nonce from the one of the account to its own
        is held by a transaction that waits here, of whatever kind. One that
        comes before its turn is refused, and is taken when it comes again.
        What leaves the mempool on the way takes with it the executions that
        waited behind it.

        A validator has few transactions waiting under the fee floor, which
        a block frees of it (_room_under_the_floor). When the mempool is
        full, one that the next block can take has the place of a transaction
        that waits for its nonce, which may never pay, and not the one of
        what the next block can charge, nor of another under the floor.

        Of the accounts that one public key gives, each with another backup
        key, a block records the first one it meets, and refuses the others:
        the first transaction of one of them waits at a time."""
        refused = self._admitted(tx)
        self._let_go_behind_a_gap()
        return refused

    def _admitted(self, tx: object) -> Optional[str]:
        """What `admit_transaction` says, before it looks at the runs again."""
        state = self.chain.state
        reason = self._door(tx)
        if reason is not None:
            return reason
        assert isinstance(tx, dict)
        row = Waiting.of(self.network_id, tx)
        if self.storage.holds(row.hash_hex):
            return None
        twins = self.storage.waiting_of(row.sender, row.nonce)
        if any(judged(self.network_id, state, twin)[0] != DROP for twin in twins):
            return NONCE_TAKEN
        same_key = [held for held in self.storage.first_with(row.public_key) if held.sender != row.sender]
        if any(judged(self.network_id, state, held)[0] != DROP for held in same_key):
            return KEY_WAITS
        # What its sender can no longer pay gives way to this one.
        self._drop([held.hash_hex for held in (*twins, *same_key)])
        if row.kind in transition.EXECUTED:
            account = state["nonces"].get(row.sender, 0)
            lacking = self.storage.next_free_nonce(row.sender, account)
            if lacking < row.nonce:
                return (f"wrong_nonce: nonce {row.nonce} is ahead of the account, at {account}, and nothing waits here "
                        f"with nonce {lacking}: a creation or a call of a contract waits behind an unbroken run of its "
                        "sender")
        unpaid = under_the_floor(state, row)            # the door took it: the rule of a block frees it
        full = self._room_under_the_floor(tx, state) if unpaid else self._room_in_its_queue(row, state)
        if full is not None:
            return full
        if not self.storage.add_to_mempool(row):
            # What was not refused above can be charged by the next block when
            # its nonce is the one its account is at, or taken under the floor.
            # Anything else waits, and what waits takes the place of none. Nor
            # does a transaction that no row can hold: nothing gives way to
            # what cannot come in.
            if row.nonce != state["nonces"].get(row.sender, 0) or not self.storage.has_a_row_for(row):
                return MEMPOOL_FULL
            self._make_room(row.sender, state, unpaid)
            if not self.storage.add_to_mempool(row):
                return MEMPOOL_FULL
        if unpaid and self._passed_at.get(None) == self.chain.height:
            # Among the first to give way or among the last, until the head moves.
            ready = row.nonce == state["nonces"].get(row.sender, 0)
            (self._unpaid_ready if ready else self._unpaid).append(row.hash_hex)
        return None

    def _door(self, tx: object) -> Optional[str]:
        """Why a transaction finds no place here on top of the head, or
        nothing (kern.ledger.door)."""
        return door(self.network_id, self.chain.state, tx, carried=self._carried_key, known=self.chain.knows_key)

    def _carried_key(self, sender: str) -> Optional[bytes]:
        """The public key that the first transaction of `sender`, which
        waits here at the nonce of its account, carries: what a later
        transaction of a sender the registry does not know yet is verified
        with at the door."""
        for row in self.storage.waiting_of(sender, self.chain.state["nonces"].get(sender, 0)):
            tx = row.transaction(self.network_id)
            if tx is not None and "public_key" in tx:
                return keys.public_key_from_text(tx["public_key"])
        return None

    def _drop(self, hashes: List[str]) -> int:
        """Remove from the mempool transactions that another day may be
        taken again, and forget that they were seen. Returns how many were
        there. Their senders are noted: whoever drops ends by looking at
        their runs (_let_go_behind_a_gap)."""
        self._lost_one.update(self.storage.senders_of(hashes))
        self._seen_txs.difference_update(hashes)
        return self.storage.remove_from_mempool(hashes)

    def _let_go_behind_a_gap(self) -> None:
        """Drop the creations and the calls that waited behind a transaction
        that left without being in a block. The run of a sender goes from the
        nonce of its account to the first one that nothing here holds: an
        execution above it is one that no block can come to, and it keeps no
        place of its queue. A transaction of another kind waits as before."""
        nonces = self.chain.state["nonces"]
        for sender in list(self._lost_one):
            lacking = self.storage.next_free_nonce(sender, nonces.get(sender, 0))
            self._drop([held.hash_hex for held in self.storage.waiting_of(sender)
                        if held.kind in transition.EXECUTED and held.nonce > lacking])
        self._lost_one.clear()

    def _room_in_its_queue(self, row: Waiting, state: Mapping[str, Any]) -> Optional[str]:
        """Whether a creation or a call of a contract finds a place in the
        queue of its kind: nothing when it does, or when the transaction is
        of another kind, and otherwise the reason why it does not.

        A block holds as many creations, and as many calls, as the constants
        of the state allow (section 9.18), whatever waits. So the node holds
        as many of a kind as EXECUTION_QUEUE_BLOCKS blocks take: a proposer
        passes by few rows, and those that wait leave the rest of the
        mempool to the other kinds. Of one sender it holds as many as one
        block takes, and LEAST_EXECUTIONS_OF_A_SENDER at least: its places
        share the queue between the senders.

        What waits for its nonce keeps no place of a queue that is full: the
        next execution that a block can charge takes it, as in a mempool
        that is full, by the same rule (_make_room)."""
        if row.kind not in transition.EXECUTED:
            return None
        per_block = state["constants"][transition.EXECUTED[row.kind]]
        places = max(LEAST_EXECUTIONS_OF_A_SENDER, per_block)
        ready = row.nonce == state["nonces"].get(row.sender, 0) and self.storage.has_a_row_for(row)

        def own() -> List[Waiting]:
            return [held for held in self.storage.waiting_of(row.sender) if held.kind == row.kind]

        def full() -> bool:
            return self.storage.count_of_kind(row.kind) >= EXECUTION_QUEUE_BLOCKS * per_block

        mine = own()
        if len(mine) >= places:
            if ready:
                self._give_way(mine, state)
            if len(own()) >= places:
                return OWN_EXECUTIONS_FULL[row.kind]
        if full():
            if ready:
                self._make_room_among(row.kind, state)
            if full():
                return EXECUTIONS_FULL[row.kind]
        return None

    def _room_under_the_floor(self, tx: Mapping[str, Any], state: Mapping[str, Any]) -> Optional[str]:
        """Whether a transaction that the rule frees of the floor finds a
        place among those of its validator: nothing when it does, and
        otherwise the reason why it does not. A validator has
        FREE_PLACES_OF_A_VALIDATOR of them waiting at most, one proposal
        among them, whose bond the next one would ask for again, and one
        vote for a proposal: a block that takes one makes the other pay.

        One at the nonce of its account has its place from those that wait
        behind it, whose nonce may never come: the one it would be refused
        for, or, when the places are all taken, the one farthest ahead."""
        mine = [held for held in self.storage.waiting_of(tx["sender"])
                if held.kind in transition.GOVERNING and under_the_floor(state, held)]
        same = [held for held in mine if held.kind == tx["kind"]]
        if tx["kind"] == "governance_vote":
            read = [(held, held.transaction(self.network_id)) for held in same]
            same = [held for held, vote in read
                    if vote is not None and vote["params"]["proposal_id"] == tx["params"]["proposal_id"]]
        full = len(mine) >= FREE_PLACES_OF_A_VALIDATOR
        if tx["nonce"] == state["nonces"].get(tx["sender"], 0):
            if full and not same:
                same = [max(mine, key=lambda held: held.nonce)]
            self._drop([held.hash_hex for held in same])
            return None
        if same and tx["kind"] == "governance_vote":
            return ("fee_under_floor: a vote of this validator for this proposal waits here under the floor, and one "
                    "alone is free of it")
        return OWN_FREE_FULL if same or full else None

    def _give_way(self, mine: List[Waiting], state: Mapping[str, object], unpaid: bool = False) -> None:
        """Free places among transactions of one sender: what no block could
        charge any more, or else one that waits under the floor, unless it is
        for another under it (`unpaid`), or else the one that waits farthest
        ahead of its account, the one that came last among those as far
        ahead. None of them is at the nonce of the account: the transaction
        they give way to is."""
        dead, free, waits, _ = mempool_pass(self.network_id, mine, state)
        self._drop(dead or (waits if unpaid else free + waits)[:1])

    def _make_room(self, sender: str, state: Mapping[str, object], unpaid: bool) -> None:
        """Free a place, if one can be freed, for a transaction of `sender`
        that the next block can charge, or can take under the fee floor
        (`unpaid`).

        What goes first is what no block could charge any more. Then, for
        one that pays the floor alone, what waits for its nonce under it,
        which a validator alone has here. Then the transaction that waits
        farthest ahead of its account, the one that came last among those as
        far ahead. Then, for one that pays the floor alone, what the next
        block can take under it: a mempool kept full of what waits, which
        costs nothing, would else make the votes leave as soon as anyone pays.
        When the sender holds all its places, the place is taken among its
        own transactions.

        A sender has one transaction at the nonce of its account: a
        validator takes, and keeps, one place here for a head without
        paying."""
        mine = self.storage.waiting_of(sender)
        if len(mine) >= self.storage.max_mempool_per_sender:
            self._give_way(mine, state, unpaid)
        else:
            # The sender has places left: it is the mempool that is full.
            self._make_room_among(None, state, unpaid)

    def _make_room_among(self, kind: Optional[str], state: Mapping[str, object], unpaid: bool = False) -> None:
        """Free a place in the mempool, or in the queue of the executions of
        a kind, none of which is under the floor. Going through it is done
        once for a head: what gives way until the head moves is taken from
        what was found then, and from what came in under the floor since."""
        if self._passed_at.get(kind) != self.chain.height:
            self._passed_at[kind] = self.chain.height
            rows = self.storage.waiting() if kind is None else self.storage.waiting_of_kind(kind)
            dead, free, waits, ready = mempool_pass(self.network_id, rows, state)
            self._giving_way[kind] = waits[::-1]
            if kind is None:
                self._unpaid, self._unpaid_ready = free[::-1], ready[::-1]
            if self._drop(dead):
                return
        waiting = self._giving_way[kind]
        for giving_way in [waiting] if unpaid or kind is not None else [self._unpaid, waiting, self._unpaid_ready]:
            while giving_way:
                if self._drop([giving_way.pop()]):
                    return

    async def _on_tx_msg(self, tx_dict: dict) -> None:
        """A transaction, as the member `tx` of a transaction frame: its
        schema, then what `_take_transaction` does."""
        if self.stopping:
            return                      # the node is stopping: it takes no transaction
        try:
            schemas.check("transaction", tx_dict, self.network_id)
        except schemas.Refused as e:
            LOG.warning("rejected gossiped tx: %s", e)
            return
        await self._take_transaction(tx_dict)

    async def _take_transaction(self, tx_dict: dict) -> bool:
        """A transaction of its schema, from a transaction frame a peer sent.
        Returns whether its signature does not hold, with the key of its
        sender at the level after the head of this node: the connection
        that brought it counts it, and is never closed for it
        (kern.network). An honest peer is counted so when one of the two
        nodes has applied the rotation of an account and the other has not:
        a peer ahead of this node relays what the new key signs, and one
        behind, what the key replaced signed. While this node catches up,
        every transaction of an account that rotated its key since its head
        is counted."""
        if self.stopping:
            return False                # the node is stopping: it takes no transaction
        h = schemas.transaction_id(self.network_id, tx_dict).hex()
        if h in self._seen_txs:
            return False
        # The identifier of a transaction leaves its signature out, so a
        # copy with a damaged signature has the same one. Only a copy that
        # is taken is remembered: otherwise a damaged copy received first
        # would make the node ignore the real transaction. The same goes
        # for a transaction refused for its nonce or its fee: it may be
        # taken when it comes again, once its account has moved.
        reason = self.admit_transaction(tx_dict)
        if reason is not None:
            return _a_false_signature(reason)
        self._seen_txs.add(h)
        self._trim(self._seen_txs)
        if self.network:
            asyncio.create_task(self.network.broadcast_tx(tx_dict))
        return False

    # ------------------------------------------------------------ sync out

    def _stored_texts(self, first: int, last: int) -> StoredTexts:
        """The final blocks this node sends to a peer that asks for the
        levels `first` to `last` (section 9.8): the longest run of stored
        blocks that starts at `first`, has no gap, goes no further than
        `last` and keeps the frame within its bound, by the size noted for
        each stored block (kern.schemas.answer). The block of level 0 never
        travels. They are sent as they are stored, their canonical JSON, each
        with the certificate this node kept, and each is read from the
        storage when its turn to be written comes."""
        sizes = _StoredSizes(self.storage)
        levels = schemas.answer(sizes, first, last)
        return StoredTexts([sizes[level] for level in levels], lambda number: self.storage.block_text(levels[number]))

    def _get_blocks(self, lo: int, hi: int) -> List[dict]:
        """The final blocks of the answer to a request, decoded."""
        out: List[dict] = []
        for level in answer_levels(self.storage, lo, hi):
            b = self.storage.get_block_by_level(level)
            if b is None:
                break
            out.append(b)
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


def _keyring(paths: List[str], network_id: bytes) -> Keyring:
    """The keyring of a validator on a network, from its key files
    (kern.keyfile): the identity of each seed, and the address of the
    validator, the one its key files name. A rotation does not change that
    address (note, section 6.4): the key file of the seed a rotation brings
    names it, so that the new seed alone signs for the validator. A file
    that holds a seed alone names the address of its own keys, unless
    another file names one. A second file is the identity a rotation of
    the key brings (kern.bft.Keyring). Raises OSError when a file cannot be
    read, and ValueError when one is not a key file of this network, or
    when two name two accounts."""
    pairs, named = [], []
    for path in paths:
        held = keyfile.load(path)
        pair, address = keyfile.identity(path, network_id)
        pairs.append(pair)
        if held.address is not None and held.address not in named:
            named.append(held.address)
    if len(named) > 1:
        raise ValueError(f"the key files name two accounts, {named[0]} and {named[1]}")
    return Keyring(address=named[0] if named else pairs[0].address, pairs=pairs)


def _one_seed_for_both_keys(paths: List[str], chain: Ledger, address: str) -> Optional[str]:
    """Why a node of a network that holds value does not start with these
    key files, or None: the seed of one gives a backup key of the account
    too, one the file names, one the registry holds for the address, at any
    level, or one a withdrawal named for it. Whoever takes the machine of
    such a node has the two keys, and the day the everyday signature is
    broken its validator has no key of its own left (note, section 3.2)."""
    entries = chain.state["keys"].get(address, ())
    lines = chain.state["emergency"]["backup_keys"].get(address, ())
    known = {held["backup_key"] for held in (*entries, *lines) if "backup_key" in held}
    for path in paths:
        held = keyfile.load(path)
        given = keys.backup_key_text(keyfile.backup_key_of(held.seed, chain.network_id))
        named = given if held.backup_key is None else keys.backup_key_text(held.backup_key)
        if given == named or given in known:
            return (f"the seed of the key file {path} gives the backup key of {address} too, and this network holds "
                    "value: whoever takes this machine would have both keys. Pass the account to two seeds: `python "
                    f"scripts/kern_wallet.py rotate_key {path} --new-out SIGNING_FILE --new-backup-out BACKUP_FILE`, "
                    "sent through another node; then start this one with SIGNING_FILE alone, and keep BACKUP_FILE and "
                    f"{path} off this machine (docs/setup-validator.md)")
    return None


def cmd_init(args: argparse.Namespace) -> int:
    # The genesis is read in full, and its keys checked, before anything is
    # written, so that a genesis that is refused leaves no half-initialised
    # data directory.
    try:
        genesis = load_genesis(args.genesis)
    except OSError as exc:
        return _refused(f"the genesis file cannot be read: {exc}")
    except ValueError as exc:
        return _refused(f"invalid genesis: {exc}")
    chain = Ledger(genesis)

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
        return _refused(f"data-dir already initialized at level {level}")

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

    # The format number of the database first, then the state, then the
    # genesis, stored at level 0 under the hash of the block of level 0,
    # which is computed from it. A stored block is what says that a data
    # directory is initialised: a process that stops between two of these
    # writes leaves a directory that `init` takes again, and never one that
    # holds a genesis and no state, or a genesis and no format number.
    first_root = kern_state.state_root(chain.network_id, chain.state).hex()
    try:
        storage.note_format()
        storage.save_state(dict(chain.state), 0, first_root=first_root)
        storage.save_block(0, chain.head_hash, genesis)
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
                           chain.network_id.hex()).record_signs_from(word)
        except OSError as error:
            storage.close()
            return _refused(f"the data directory is initialised, and its signing journal cannot be written "
                            f"({error}): a validator started on it waits for --sign-from-level")
    storage.close()
    print(f"Initialized node at {args.data_dir}")
    print(f"  Network: {genesis['network_id']}")
    print(f"  Genesis hash: {chain.head_hash}")
    print(f"  Validators: {len(chain.validators)}")
    print(f"  Funded accounts: {len(chain.state['balances'])}")
    if word is not None:
        print(f"  A validator on this data directory signs from level {word} on: its operator says so, and "
              "its signing journal holds it")
    return 0


NOT_INITIALIZED = "data-dir not initialized; run `init` first"


def _nothing_to_start(data_dir: str) -> Optional[str]:
    """Why `start` goes no further on a data directory that holds no
    database: said before the storage is opened, which makes the directory
    and its files when they are not there. None when there is a database,
    or when the look fails for another reason, which the storage says."""
    try:
        os.stat(os.path.join(data_dir, DATABASE_FILE))
        return None
    except FileNotFoundError:
        if os.path.isdir(data_dir):
            return NOT_INITIALIZED
        return None if os.path.exists(data_dir) else f"there is no data-dir at {data_dir}; run `init` first"
    except OSError:
        return None


def cmd_start(args: argparse.Namespace) -> int:
    hold_the_recursion_limit()                  # once every library is imported: a library can set its own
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
    nothing = _nothing_to_start(args.data_dir)
    if nothing is not None:
        return _refused(nothing)
    try:
        storage = Storage(args.data_dir, hold=True)
    except Refusal as exc:
        return _refused(exc)
    try:
        if storage.head_level() < 0:
            storage.close()
            return _refused(NOT_INITIALIZED)
        # The stored chain, judged again with the clock of the machine.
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

    # load_chain ran the guards on the genesis it read (check_genesis_safety).
    if chain.genesis.get("holds_value") is True:
        LOG.info("the genesis says that its network holds value: it keeps the guards of such a network")
    else:
        LOG.info("the genesis does not say that its network holds value: the guards of such a network are not asked "
                 "of it")

    baker: Optional[BakerConfig] = None
    if args.baker_key:
        try:
            keyring = _keyring(args.baker_key, chain.network_id)
        except (OSError, ValueError) as exc:
            storage.close()
            return _refused(f"a key file of {', '.join(args.baker_key)} cannot be read: {exc}")
        if chain.genesis.get("holds_value") is True:
            both = _one_seed_for_both_keys(args.baker_key, chain, keyring.address)
            if both is not None:
                storage.close()
                return _refused(both)
        baker = BakerConfig(
            keyring=keyring,
            block_time=args.block_time,
            sign_from_level=args.sign_from_level,
        )
        LOG.info("baker key loaded: %s (%d identities)", keyring.address, len(keyring.pairs))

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


def _peer(value: str) -> str:
    """A peer, in one of the two forms of peer_address, as it is given."""
    try:
        peer_address(value)
    except ValueError as refusal:
        raise argparse.ArgumentTypeError(str(refusal)) from None
    return value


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
    p_start.add_argument("--baker-key", action="append", default=None, metavar="KEYFILE",
                         help="the signing file of the validator this node signs for; given twice while its key "
                              "rotates: first the key the validator had, then the one its rotation brings. "
                              "The node signs at each level with the one the registry names")
    p_start.add_argument("--sign-from-level", type=_level_to_sign_from, default=None, metavar="LEVEL",
                         help="the level this validator signs from: your word that it signed nothing at that "
                              "level or above it. What a validator whose signing journal does not say what it "
                              "signed waits for, at genesis as above it (docs/setup-validator.md). It counts "
                              "when it is above the head of the node, and is kept in the journal")
    p_start.add_argument("--peer", action="append", type=_peer, default=[], metavar="HOST:PORT",
                         help="a peer to connect to, [ADDRESS]:PORT when it is given by an IPv6 address; "
                              "given once for each peer")
    p_start.add_argument("--block-time", type=float, default=DEFAULT_BLOCK_TIME_S)
    p_start.set_defaults(func=cmd_start)
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
