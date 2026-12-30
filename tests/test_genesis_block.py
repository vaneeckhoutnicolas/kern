# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The block of level 0 is computed from the genesis file, and from nothing else.

Its timestamp is part of its header, hence of its hash. A genesis without
an integer `timestamp` is refused, and the clock of the machine is never
read: two operators who initialise their nodes from one file, at two
moments, start one chain. In structure version 1 the genesis is the first
state and four values (docs/api-stability.md, section 9.15), read as a text
received from outside, with its keys checked before anything starts
(kern.ledger.read_genesis), and nobody signs the block of level 0
(kern.state.first_header).

`init` writes the format number, then the state, then the genesis. A
process stopped between two writes leaves a directory that `init` takes
again, and never one that says it is initialised and holds no state. And a
genesis that a node does not start from is refused by a message, before
anything is written: one whose form is not that of a genesis, and one
whose first state breaks a rule of the state (section 9.12).
"""

from __future__ import annotations

import argparse
import copy
import json
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern import keys, ledger, node
from kern import state as kern_state
from kern.ledger import GenesisRefused, Ledger, read_genesis
from kern.node import cmd_init, load_chain
from kern.storage import STORAGE_FORMAT, Storage

ROOT = Path(__file__).resolve().parent.parent
NETWORK = identities_v1.NETWORK


def _pairs() -> list:
    return [identities_v1.identity(number) for number in range(4)]


def a_genesis() -> dict:
    pairs = _pairs()
    state = chain_v1.first_state([(pair, 1_000_000) for pair in pairs], {pair.address: 2_000_000 for pair in pairs})
    return chain_v1.genesis(state, timestamp=1_794_000_000)


def _text(genesis: object) -> bytes:
    return keys.canonical_json(genesis)


def without_timestamp() -> dict:
    return {name: value for name, value in a_genesis().items() if name != "timestamp"}


def test_a_genesis_without_a_timestamp_is_refused():
    with pytest.raises(GenesisRefused, match="timestamp"):
        read_genesis(_text(without_timestamp()))


@pytest.mark.parametrize("value", [None, "2027-Q3 (target)", "1794000000", 1794000000.0, 1.5, True, -1, [1794000000]])
def test_the_timestamp_is_an_integer_of_zero_or_more(value):
    """A value that canonical JSON cannot write, `null` or a number with a
    fraction, is refused before the schema is read; any other is refused
    by the schema, at `timestamp`."""
    genesis = {**a_genesis(), "timestamp": value}
    try:
        data = _text(genesis)
    except ValueError:
        data = json.dumps(genesis, separators=(",", ":"), sort_keys=True).encode("utf-8")
        with pytest.raises(GenesisRefused, match="not_canonical"):
            read_genesis(data)
        return
    with pytest.raises(GenesisRefused, match="timestamp"):
        read_genesis(data)


@pytest.mark.parametrize("value", [0, 1, 1_794_000_000, 2**63 - 1])
def test_control_an_integer_timestamp_is_the_timestamp_of_the_block(value):
    assert Ledger(read_genesis(_text({**a_genesis(), "timestamp": value}))).head["timestamp"] == value


def test_the_clock_of_the_machine_is_never_read(monkeypatch):
    def clock():
        raise AssertionError("the block of level 0 was built with the time of the machine")

    monkeypatch.setattr(node.time, "time", clock)
    monkeypatch.setattr(ledger.time, "time", clock)
    Ledger(read_genesis(_text(a_genesis())))
    with pytest.raises(GenesisRefused, match="timestamp"):
        read_genesis(_text(without_timestamp()))


def test_two_builds_of_one_genesis_at_two_moments_give_one_block(monkeypatch):
    first = Ledger(read_genesis(_text(a_genesis())))
    now = time.time()
    monkeypatch.setattr(ledger.time, "time", lambda: now + 3600)
    second = Ledger(read_genesis(_text(copy.deepcopy(a_genesis()))))
    assert first.head_hash == second.head_hash and first.head == second.head
    assert Ledger(read_genesis(_text({**a_genesis(), "timestamp": 1_794_000_001}))).head_hash != first.head_hash


def _init(tmp_path: Path, genesis: object) -> tuple[int, Path]:
    path, data = tmp_path / "genesis.json", tmp_path / "data"
    path.write_bytes(_text(genesis))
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
        stored = storage.get_block_by_level(0)
        assert stored is not None and kern_state.first_header(stored)["timestamp"] == 1_794_000_000
        expected = Ledger(read_genesis(_text(a_genesis()))).head_hash
        assert Ledger(read_genesis(_text(stored))).head_hash == expected and expected in printed
    finally:
        storage.close()


def test_the_genesis_of_the_repository_is_not_one_a_node_starts_from():
    """genesis.json at the root is a table of the distribution for a
    network that does not exist: it names no moment and no network, and no
    node can be initialised from it as it stands."""
    genesis = json.loads((ROOT / "genesis.json").read_text(encoding="utf-8"))
    assert "timestamp" not in genesis and "network_id" not in genesis
    with pytest.raises(ValueError):
        node.load_genesis(str(ROOT / "genesis.json"))


def test_a_genesis_names_the_function_of_its_state_root_and_the_block_of_level_0_commits_to_it():
    """The first state is given, not computed (section 9.15): it names the
    function its root is computed with, and has no default for it. The
    genesis of the repository is no genesis, and names none. Two genesis
    that differ only by that function start two chains."""
    assert "state_root_function" not in json.loads((ROOT / "genesis.json").read_text(encoding="utf-8"))
    plain = a_genesis()
    assert plain["state"]["state_root_function"] == "json"
    other = copy.deepcopy(plain)
    other["state"]["state_root_function"] = "trie"
    assert Ledger(read_genesis(_text(other))).head_hash != Ledger(read_genesis(_text(plain))).head_hash
    nameless = copy.deepcopy(plain)
    del nameless["state"]["state_root_function"]
    with pytest.raises(GenesisRefused, match="state_root_function"):
        read_genesis(_text(nameless))
    for function in ("anything", "", "JSON"):
        named = copy.deepcopy(plain)
        named["state"]["state_root_function"] = function
        with pytest.raises(GenesisRefused, match="state_root_function"):
            read_genesis(_text(named))


# ---------------------------------------------------------------------------
# `init` leaves a directory a node starts from, or one that `init` takes again
# ---------------------------------------------------------------------------

class _Stopped(Exception):
    """The process stops here."""


def test_init_stopped_between_its_two_writes_leaves_a_directory_that_init_takes_again(tmp_path, monkeypatch):
    """`init` writes the state, then the genesis. Stopped between the two,
    it leaves a directory that holds a state and no block: not
    initialised, and `init` takes it again. A stored block is what says
    that a directory is initialised."""
    path, data = tmp_path / "genesis.json", tmp_path / "data"
    path.write_bytes(_text(a_genesis()))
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
    assert chain.height == 0 and len(chain.validators) == len(_pairs())
    assert chain.head_hash == Ledger(read_genesis(_text(a_genesis()))).head_hash


@pytest.mark.parametrize("done", [0, 1, 2])
def test_init_writes_the_format_number_first_and_a_stop_leaves_a_directory_it_takes_again(tmp_path, monkeypatch, done):
    """`init` writes three things, in this order: the format number of the
    database, the state, the genesis. Stopped after any of them but the
    last, it leaves a directory without a block, which `init` takes again.
    Written last, the format number would leave, after a stop, an
    initialised directory that a node takes for one of another version."""
    path, data = tmp_path / "genesis.json", tmp_path / "data"
    path.write_bytes(_text(a_genesis()))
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
    assert left == (STORAGE_FORMAT if done >= 1 else 0, done >= 2, -1)        # no block: not initialised

    assert cmd_init(arguments) == 0
    storage = Storage(str(data))
    try:
        assert storage.format_number() == STORAGE_FORMAT == 2
        chain = load_chain(storage)
    finally:
        storage.close()
    assert chain.height == 0 and len(chain.validators) == len(_pairs())


@pytest.mark.parametrize("proposer", [
    None, "an address", {}, {"address": "an address"}, {"pubkey": "a key"},
    {"address": 1, "pubkey": 2}, [1, 2],
])
def test_the_proposer_of_the_block_of_level_0_is_the_first_validator_and_a_genesis_names_none(proposer):
    """Nobody signs the block of level 0 and nobody proposes it: its
    `proposer` is the first validator of the first state (section 9.15). A
    genesis that names a proposer of its own, whatever it holds, is refused
    by its schema, at that member."""
    genesis = a_genesis()
    assert Ledger(read_genesis(_text(genesis))).head["proposer"] == genesis["state"]["validators"][0]["address"]
    if proposer is None:
        return
    with pytest.raises(GenesisRefused, match="unknown_field at genesis_proposer"):
        read_genesis(_text({**genesis, "genesis_proposer": proposer}))


def test_init_refuses_a_genesis_without_a_validator_and_says_why(tmp_path, capsys):
    """A first state has one validator at least: without one there is no
    proposer for the block of level 0 and no consensus. `init` says why,
    and writes nothing."""
    genesis = a_genesis()
    genesis["state"] = {**genesis["state"], "validators": [], "consensus_set": [], "draw_weights": [],
                        "keys": {}}
    code, data = _init(tmp_path, genesis)
    assert code == 1
    said = capsys.readouterr().err
    assert "invalid genesis" in said and "validators" in said
    assert not data.exists()


BROKEN = {
    "rates of issuance that are crossed": ({"i_min_ppm": 60_000, "i_max_ppm": 2_500}, None,
                                           "inconsistent at state.parameters.i_min_ppm: above i_max_ppm"),
    "a supply that is not the sum of what it gives": ({}, "total_supply",
                                                      "inconsistent at state.total_supply: not the sum of what exists"),
    "two guardians": ({}, "guardians", "out_of_range at state.guardians: 3 to 8 items"),
}


@pytest.mark.parametrize("what", list(BROKEN))
def test_init_refuses_a_genesis_whose_first_state_breaks_a_rule_of_the_state_and_initialises_nothing(
        tmp_path, capsys, what):
    """The first state is of the schema of section 9.12 and keeps all its
    rules (section 9.15): a genesis whose rates of issuance are crossed,
    whose supply is not the sum of what it gives, or that has two
    guardians, is of the form of a genesis and breaks a rule of the state.
    `init` refuses it by that rule, on one line, and writes nothing."""
    parameters, changed, words = BROKEN[what]
    pairs = _pairs()
    state = chain_v1.first_state([(pair, 1_000_000) for pair in pairs], {pair.address: 2_000_000 for pair in pairs},
                                 parameters)
    if changed == "total_supply":
        state = {**state, "total_supply": state["total_supply"] + 1}
    elif changed == "guardians":
        state = {**state, "guardians": state["guardians"][:2]}
    code, data = _init(tmp_path, chain_v1.genesis(state, timestamp=1_794_000_000))
    said = capsys.readouterr()
    assert code == 1 and said.out == ""
    assert said.err == f"error: invalid genesis: not a genesis of structure version 1: {words}\n"
    assert not data.exists()
