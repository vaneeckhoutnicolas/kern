# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Data directories of structure version 1 for the tests of a node.

What a test of the storage, of the start or of the stop of a node needs
before it can say anything: a genesis in a file, the key files of its
validators, a data directory that `init` made, and a chain stored in it
as a node stores it. Each helper builds one of them with the helpers of
tests/chain_v1.py and the numbered identities of tests/identities_v1.py:

    genesis(validators, rewards)            a genesis of numbered validators, each funded
    files(directory, validators, ...)       that genesis in a file, and the key file of each validator
    initialised(directory, ...)             a data directory as `init` leaves it
    stored(directory, levels, ...)          a chain of `levels` blocks stored as a node stores it
    restart(directory)                      what a node does with a data directory when it starts
    free_ports(count)                       ports of 127.0.0.1 for the nodes a test runs as processes

A stored chain holds one transfer in each block, from the first
validator to RECIPIENT, so that a block applied twice, or on another
state, leaves a trace. Each block is final: its certificate is the
smallest one that holds its quorum, the one a node keeps (section 9.6),
and a snapshot is written every INTERVAL levels, as a node writes it.

A key file holds `seed_hex`, as the key files of the repository do, and
nothing else: the seed of a numbered identity is its number. Nothing
here is in the product, and nothing in the node uses it.
"""

from __future__ import annotations

import argparse
import random
import socket
import sys
import types
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern import keys, schemas
from kern import state as kern_state
from kern.ledger import Ledger
from kern.node import cmd_init, load_chain
from kern.storage import Storage

INTERVAL = 4                                    # a snapshot every four levels
RECIPIENT = chain_v1.address("the recipient")   # what each stored block sends something to
AMOUNT = 1_000                                  # what each transfer sends
# The parameters of a first state whose blocks mint nothing: both rates of issuance at zero.
NO_REWARDS = {"i_min_ppm": 0, "i_max_ppm": 0}
# The ports of the nodes that run as processes: outside the ranges the system takes the ports of outgoing connections
# from (Windows 49152-65535, Linux 32768-60999), for the reason tests/test_phase_e_multiprocess.py gives.
PORTS = range(20_000, 32_001)


def free_ports(count: int) -> list[int]:
    """`count` ports of 127.0.0.1, drawn in PORTS, each bound and closed at once to know that it is free."""
    ports: list[int] = []
    while len(ports) < count:
        port = random.choice(PORTS)
        with socket.socket() as probe:
            try:
                probe.bind(("127.0.0.1", port))
            except OSError:
                continue
        if port not in ports:
            ports.append(port)
    return ports


def validators(count: int = 1) -> list:
    """The numbered identities 0 to `count` - 1: the validators of a genesis built here."""
    return [identities_v1.identity(number) for number in range(count)]


def genesis(count: int = 1, *, rewards: bool = True, parameters: Mapping[str, Any] = {},
            constants: Mapping[str, int] = {}, funded: Mapping[str, int] = {}) -> dict:
    """The genesis of `count` numbered validators of equal weight, each
    holding chain_v1.FUNDS. Without `rewards` its blocks mint nothing."""
    pairs = validators(count)
    chosen = {**({} if rewards else NO_REWARDS), **parameters}
    state = chain_v1.first_state([(pair, chain_v1.STAKE) for pair in pairs],
                                 {**{pair.address: chain_v1.FUNDS for pair in pairs}, **funded}, chosen, constants)
    return chain_v1.genesis(state)


def key_file(path: Path, number: int) -> Path:
    """The key file of a numbered identity: its seed, as `seed_hex`."""
    path.write_bytes(keys.canonical_json({"seed_hex": identities_v1.seed(number).hex()}))
    return path


def files(directory: Path, count: int = 1, **named: Any) -> types.SimpleNamespace:
    """A genesis file in `directory`, as its canonical JSON, and the key
    file of each of its validators, `baker0.json` and up. Returns the
    genesis, the two paths and the validators."""
    made = genesis(count, **named)
    path = directory / "genesis.json"
    path.write_bytes(keys.canonical_json(made))
    key_files = [key_file(directory / f"baker{number}.json", number) for number in range(count)]
    return types.SimpleNamespace(genesis=made, genesis_file=path, key=key_files[0], keys=key_files,
                                 validators=validators(count))


def init(genesis_file: Path, data_dir: Path, word: Optional[int] = None) -> int:
    """What `init --genesis FILE --data-dir DIR [--sign-from-level WORD]` does."""
    return cmd_init(argparse.Namespace(genesis=str(genesis_file), data_dir=str(data_dir), sign_from_level=word))


def initialised(directory: Path, count: int = 1, word: Optional[int] = None, **named: Any) -> types.SimpleNamespace:
    """A data directory, `directory / "node"`, as `init` leaves it for a
    genesis of `count` validators; with `word`, `--sign-from-level` too.
    Returns what `files` returns, and the data directory as `node`."""
    made = files(directory, count, **named)
    assert init(made.genesis_file, directory / "node", word) == 0
    made.node = directory / "node"
    return made


def transfer(state: Mapping[str, Any], sender: keys.Keypair, recipient: str = RECIPIENT,
             amount: int = AMOUNT) -> dict:
    """A transfer of `sender` at the next nonce of its account on `state`."""
    return chain_v1.sent(sender, "transfer", state["nonces"].get(sender.address, 0), recipient=recipient,
                         amount=amount)


def stored(directory: Path, levels: int, *, count: int = 1, interval: int = INTERVAL, rewards: bool = True,
           last_snapshot: bool = True,
           transactions: Optional[Callable[[dict], Sequence[Mapping[str, Any]]]] = None) -> types.SimpleNamespace:
    """`levels` blocks stored in `directory` as a node stores them: what
    `init` leaves first, the format number, the first state with the
    state root `init` notes, and the genesis at level 0; then each final
    block, with the certificate a node keeps, and a snapshot every
    `interval` levels. Without `last_snapshot`, the snapshot the last
    level is due is left to the test. Each block holds one transfer of the
    first validator, unless `transactions` says what it holds.

    Returns the storage, still open, the chain at the head (a Ledger), the
    links of tests/chain_v1.chain, the final blocks as they are stored, by
    level, and the validators."""
    pairs = validators(count)
    links = chain_v1.chain(levels, count, parameters={} if rewards else NO_REWARDS,
                           transactions=transactions or (lambda state: [transfer(state, pairs[0])]))
    made = chain_v1.genesis(links[0]["state"]) if links else genesis(count, rewards=rewards)
    storage = Storage(str(directory), snapshot_interval=interval)
    chain = Ledger(made)
    storage.note_format()
    storage.save_state(dict(chain.state), 0, first_root=kern_state.state_root(chain.network_id, chain.state).hex())
    storage.save_block(0, chain.head_hash, made)
    finals = {}
    for link in links:
        kept = chain.append({"block": link["block"], "certificate": link["certificate"]}, chain_v1.MOMENT + 10**6)
        final = {"block": link["block"], "certificate": kept}
        level = link["block"]["header"]["level"]
        storage.save_block(level, chain.head_hash, final)
        finals[level] = final
        if level < levels or last_snapshot:
            storage.maybe_save_state(dict(chain.state), level)
    return types.SimpleNamespace(storage=storage, chain=chain, links=links, genesis=made, finals=finals,
                                 validators=pairs, network_id=chain.network_id)


def restart(directory: Path, interval: int = INTERVAL) -> Ledger:
    """What a node does when it starts on this directory: the chain it loads."""
    storage = Storage(str(directory), snapshot_interval=interval)
    try:
        return load_chain(storage)
    finally:
        storage.close()


def root(state: Mapping[str, Any], network_id: bytes = identities_v1.NETWORK) -> str:
    """The state root of a state, in hexadecimal."""
    return kern_state.state_root(network_id, state).hex()


def block_hash(header: Mapping[str, Any], network_id: bytes = identities_v1.NETWORK) -> str:
    return schemas.block_hash(network_id, header).hex()
