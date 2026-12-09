# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The genesis block is built from the genesis file, and from nothing else.

Its timestamp is part of its header, hence of its hash. `build_genesis_block`
used to take the time of the machine when the file gave none: two operators
who initialised their nodes from one file, at two moments, started two
chains. A genesis without an integer `timestamp` is now refused.

`init` writes the state, then the genesis block. It wrote the block first:
a process stopped between the two writes left a directory that said it was
initialised and held no state. And a genesis without a proposer is refused
by a message, as a genesis without a timestamp is.
"""

from __future__ import annotations

import argparse
import copy
import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kern import node
from kern.chain import initial_state_from_genesis
from kern.crypto import KernKeypair
from kern.node import build_genesis_block, cmd_init, load_chain
from kern.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
KEYS = [KernKeypair.from_seed(bytes([n]) * 32) for n in (1, 2, 3, 4)]


def a_genesis() -> dict:
    validators = [{"address": k.address, "pubkey": k.public_key_b58, "stake": 1_000_000} for k in KEYS]
    return {
        "chain_id": "kern-test",
        "timestamp": 1_794_000_000,
        "genesis_proposer": {"address": KEYS[0].address, "pubkey": KEYS[0].public_key_b58},
        "genesis_signature": "ksig" + "0" * 95,
        "validators": validators,
        "balances": {k.address: 2_000_000 for k in KEYS},
    }


def without_timestamp() -> dict:
    return {name: value for name, value in a_genesis().items() if name != "timestamp"}


def test_a_genesis_without_a_timestamp_is_refused():
    with pytest.raises(ValueError, match="timestamp"):
        build_genesis_block(without_timestamp())


@pytest.mark.parametrize("value", [None, "2027-Q3 (target)", "1794000000", 1794000000.0, 1.5, True, -1, [1794000000]])
def test_the_timestamp_is_an_integer_of_zero_or_more(value):
    with pytest.raises(ValueError, match="timestamp"):
        build_genesis_block({**a_genesis(), "timestamp": value})


@pytest.mark.parametrize("value", [0, 1, 1_794_000_000, 2**63 - 1])
def test_control_an_integer_timestamp_is_the_timestamp_of_the_block(value):
    assert build_genesis_block({**a_genesis(), "timestamp": value}).header.timestamp == value


def test_the_clock_of_the_machine_is_never_read(monkeypatch):
    def clock():
        raise AssertionError("the genesis block was built with the time of the machine")

    monkeypatch.setattr(node.time, "time", clock)
    build_genesis_block(a_genesis())
    with pytest.raises(ValueError, match="timestamp"):
        build_genesis_block(without_timestamp())


def test_two_builds_of_one_genesis_at_two_moments_give_one_block(monkeypatch):
    first = build_genesis_block(a_genesis())
    now = time.time()
    monkeypatch.setattr(node.time, "time", lambda: now + 3600)
    second = build_genesis_block(copy.deepcopy(a_genesis()))
    assert first.hash_hex() == second.hash_hex() and first.to_dict() == second.to_dict()
    assert build_genesis_block({**a_genesis(), "timestamp": 1_794_000_001}).hash_hex() != first.hash_hex()


def _init(tmp_path: Path, genesis: dict) -> tuple[int, Path]:
    path, data = tmp_path / "genesis.json", tmp_path / "data"
    path.write_text(json.dumps(genesis), encoding="utf-8")
    return cmd_init(argparse.Namespace(genesis=str(path), data_dir=str(data))), data


def test_init_refuses_a_genesis_without_a_timestamp_and_initialises_nothing(tmp_path, capsys):
    code, data = _init(tmp_path, without_timestamp())
    assert code == 1
    assert "timestamp" in capsys.readouterr().err
    assert not data.exists()         # nothing was written: the operator corrects the file and starts again


def test_control_init_with_a_timestamp(tmp_path, capsys):
    code, data = _init(tmp_path, a_genesis())
    assert code == 0
    printed = capsys.readouterr().out
    storage = Storage(str(data))
    try:
        block = storage.get_block_by_level(0)
        assert block is not None and block.header.timestamp == 1_794_000_000
        assert block.hash_hex() == build_genesis_block(a_genesis()).hash_hex() and block.hash_hex() in printed
    finally:
        storage.close()


def test_the_genesis_the_devnet_generator_writes_has_its_timestamp(tmp_path):
    """scripts/build_genesis.py writes the moment it runs, once, in the
    file every node of the devnet is initialised from."""
    keyfile = tmp_path / "baker.json"
    keyfile.write_text(json.dumps({"address": KEYS[0].address, "public_key": KEYS[0].public_key_b58}), encoding="utf-8")
    out = tmp_path / "genesis.json"
    before = int(time.time())
    subprocess.run([sys.executable, str(ROOT / "scripts" / "build_genesis.py"), "--validator", f"{keyfile}:1000000",
                    "--out", str(out)], check=True, capture_output=True, cwd=tmp_path)
    genesis = json.loads(out.read_text(encoding="utf-8"))
    assert isinstance(genesis["timestamp"], int) and before <= genesis["timestamp"] <= int(time.time())
    again = json.loads(out.read_text(encoding="utf-8"))
    assert build_genesis_block(genesis).hash_hex() == build_genesis_block(again).hash_hex()


def test_the_genesis_of_the_repository_is_not_one_a_node_starts_from():
    """genesis.json at the root is a placeholder for a network that does
    not exist: it names no proposer and no moment, and no node can be
    initialised from it as it stands."""
    genesis = json.loads((ROOT / "genesis.json").read_text(encoding="utf-8"))
    assert "timestamp" not in genesis and "genesis_proposer" not in genesis
    with pytest.raises((ValueError, KeyError)):
        build_genesis_block(genesis)


def test_a_genesis_names_no_root_function_since_a_node_reads_none_there():
    """A chain starts under the function `json`, and a protocol amendment
    is what changes it: a node reads no root function in its genesis. The
    genesis of the repository and its builder name none, then. A file
    that names one starts the chain the file without it starts."""
    assert "state_root_function" not in json.loads((ROOT / "genesis.json").read_text(encoding="utf-8"))
    assert "state_root_function" not in (ROOT / "scripts" / "build_v1_genesis.py").read_text(encoding="utf-8")
    plain = a_genesis()
    assert initial_state_from_genesis(plain)["state_root_function"] == "json"
    for function in ("trie", "json", "anything"):
        named = {**plain, "state_root_function": function}
        assert initial_state_from_genesis(named) == initial_state_from_genesis(plain)
        assert build_genesis_block(named).hash_hex() == build_genesis_block(plain).hash_hex()


# ---------------------------------------------------------------------------
# `init` leaves a directory a node starts from, or one that `init` takes again
# ---------------------------------------------------------------------------

class _Stopped(Exception):
    """The process stops here."""


def test_init_stopped_between_its_two_writes_leaves_a_directory_that_init_takes_again(tmp_path, monkeypatch):
    """`init` wrote the genesis block, then the state. Stopped between the
    two, it left a directory that said it was initialised and held no
    state: the node started at height 0 on nothing, and `init` refused the
    directory. The state is written first: a stored block is what says
    that a directory is initialised."""
    path, data = tmp_path / "genesis.json", tmp_path / "data"
    path.write_text(json.dumps(a_genesis()), encoding="utf-8")
    arguments = argparse.Namespace(genesis=str(path), data_dir=str(data))
    written = []

    def stops_at_the_second(name):
        real = getattr(Storage, name)

        def write(self, *args, **kwargs):
            if written:
                self.close()                 # the process dies, and its connection with it
                raise _Stopped()
            written.append(name)
            return real(self, *args, **kwargs)
        return write

    with monkeypatch.context() as patched:
        patched.setattr(Storage, "save_block", stops_at_the_second("save_block"))
        patched.setattr(Storage, "save_state", stops_at_the_second("save_state"))
        with pytest.raises(_Stopped):
            cmd_init(arguments)

    storage = Storage(str(data))
    left = (storage.head_level(), storage.load_state() is not None)
    storage.close()
    assert written == ["save_state"] and left == (-1, True)     # a state, and no block: not initialised

    assert cmd_init(arguments) == 0
    storage = Storage(str(data))
    try:
        chain = load_chain(storage)
    finally:
        storage.close()
    assert chain.height == 0 and len(chain.validators) == len(KEYS)
    assert chain.blocks[0].hash_hex() == build_genesis_block(a_genesis()).hash_hex()


@pytest.mark.parametrize("done", [0, 1, 2])
def test_init_writes_the_format_number_first_and_a_stop_leaves_a_directory_it_takes_again(tmp_path, monkeypatch, done):
    """`init` writes three things, in this order: the format number of the
    database, the state, the genesis block. Stopped after any of them but
    the last, it leaves a directory without a block, which `init` takes
    again. Written last, the format number would leave, after a stop, an
    initialised directory that a node takes for one of another version."""
    path, data = tmp_path / "genesis.json", tmp_path / "data"
    path.write_text(json.dumps(a_genesis()), encoding="utf-8")
    arguments = argparse.Namespace(genesis=str(path), data_dir=str(data))
    order, written = ["note_format", "save_state", "save_block"], []

    def stops_after(name):
        real = getattr(Storage, name)

        def write(self, *args, **kwargs):
            if len(written) == done:
                self.close()                 # the process dies, and its connection with it
                raise _Stopped()
            written.append(name)
            return real(self, *args, **kwargs)
        return write

    with monkeypatch.context() as patched:
        for name in order:
            patched.setattr(Storage, name, stops_after(name))
        with pytest.raises(_Stopped):
            cmd_init(arguments)

    storage = Storage(str(data))
    left = (storage.format_number(), storage.load_state() is not None, storage.head_level())
    storage.close()
    assert written == order[:done]
    assert left == (1 if done >= 1 else 0, done >= 2, -1)        # no block: not initialised

    assert cmd_init(arguments) == 0
    storage = Storage(str(data))
    try:
        assert storage.format_number() == 1
        chain = load_chain(storage)
    finally:
        storage.close()
    assert chain.height == 0 and len(chain.validators) == len(KEYS)


@pytest.mark.parametrize("proposer", [
    None, KEYS[0].address, {}, {"address": KEYS[0].address}, {"pubkey": KEYS[0].public_key_b58},
    {"address": 1, "pubkey": 2}, {"address": 1, "pubkey": KEYS[0].public_key_b58},
    {"address": KEYS[0].address, "pubkey": 2}, [KEYS[0].address, KEYS[0].public_key_b58],
])
def test_a_genesis_without_a_usable_proposer_is_refused(proposer):
    """It used to end on an error of the interpreter, or on a block whose
    proposer was not an address."""
    genesis = a_genesis()
    if proposer is None:
        del genesis["genesis_proposer"]
    else:
        genesis["genesis_proposer"] = proposer
    with pytest.raises(ValueError, match="genesis_proposer"):
        build_genesis_block(genesis)


def test_init_refuses_a_genesis_without_a_proposer_and_says_why(tmp_path, capsys):
    genesis = {name: value for name, value in a_genesis().items() if name != "genesis_proposer"}
    code, data = _init(tmp_path, genesis)
    assert code == 1
    said = capsys.readouterr().err
    assert "invalid genesis" in said and "genesis_proposer" in said
    assert not data.exists()


def test_the_genesis_builder_writes_into_a_directory_that_does_not_exist_yet(tmp_path):
    """scripts/generate_keys.py creates the directory of the file it writes,
    and scripts/build_genesis.py does the same: the quick start of the
    README writes its genesis under data/, which a new clone does not
    have."""
    keyfile = tmp_path / "baker.json"
    keyfile.write_text(json.dumps({"address": KEYS[0].address, "public_key": KEYS[0].public_key_b58}), encoding="utf-8")
    out = tmp_path / "data" / "genesis.json"
    done = subprocess.run([sys.executable, str(ROOT / "scripts" / "build_genesis.py"),
                           "--validator", f"{keyfile}:1000000", "--out", str(out)],
                          capture_output=True, text=True, cwd=tmp_path)
    assert done.returncode == 0, done.stderr
    assert build_genesis_block(json.loads(out.read_text(encoding="utf-8"))).header.proposer == KEYS[0].address
