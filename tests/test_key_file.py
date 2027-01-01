# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The key file of an identity of structure version 1 (kern.keyfile).

A seed gives one identity on each network (docs/hybrid-signatures.md,
section 3.2). A key file records the network it was made for next to the
seed (note, section 3.1), the version of the derivation (section 3.2) and
the address of the account the seed signs for, which a rotation of its
key does not change (note, section 6.4). The file here is the one of one
seed, which gives both keys; the two files of two seeds are held by
tests/test_two_seeds.py:

- what is written is read back, the seed, the network and the address,
  and the file is for its owner alone to read;
- what is written is on the disk when `write` returns: the file is synced
  before it is closed, and its directory once the file has its name;
- a key file is never written over, and one its caller replaces is
  written whole beside it and then put in its place, for its owner alone;
- what is not a key file is refused, with the member that makes it so;
- a seed alone is the identity of that seed on the network it is read for;
- a node takes the address of its validator from its key file, refuses
  key files that name two accounts, and one made for another network.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import identities_v1
import node_v1
import kern.node
from kern import keyfile, keys
from kern.node import cmd_start

ROOT = Path(__file__).resolve().parent.parent
NETWORK = identities_v1.NETWORK
OTHER = bytes(range(32))                        # another network
# Where a directory can be opened to be synced. Windows has no such thing.
DIRECTORIES_SYNC = hasattr(os, "O_DIRECTORY")
# What the system says of a file that is for its owner alone. Windows keeps one bit of a mode, whether the file can be
# written, and says 0o666 of every file that can: who reads a file there is said by the directory it is in.
FOR_ITS_OWNER_ALONE = 0o600 if sys.platform != "win32" else 0o666


def test_a_key_file_records_the_seed_the_network_and_the_address_and_is_read_back(tmp_path):
    pair = identities_v1.identity(0)
    path = tmp_path / "key.json"
    assert keyfile.write(path, identities_v1.seed(0), NETWORK) == pair.address
    held = json.loads(path.read_text(encoding="utf-8"))
    assert held == {"address": pair.address, "derivation": "KERN-KEY-DERIVATION-V2", "network_id": NETWORK.hex(),
                    "seed_hex": identities_v1.seed(0).hex()}
    assert stat.S_IMODE(os.stat(path).st_mode) == FOR_ITS_OWNER_ALONE
    read, address = keyfile.identity(path, NETWORK)
    assert (read.public_key, address) == (pair.public_key, pair.address)
    assert keyfile.load(path) == keyfile.KeyFile(identities_v1.seed(0), NETWORK, pair.address)


def test_the_key_file_of_a_rotation_names_the_account_it_signs_for(tmp_path):
    """The seed a rotation brings signs for the account it rotated: its key
    file names that address, which is not the one of its own keys."""
    old, new = identities_v1.identity(0), identities_v1.identity(1)
    path = tmp_path / "new.json"
    assert keyfile.write(path, identities_v1.seed(1), NETWORK, old.address) == old.address
    read, address = keyfile.identity(path, NETWORK)
    assert (read.public_key, address) == (new.public_key, old.address)


def test_a_key_file_is_never_written_over(tmp_path):
    path = tmp_path / "key.json"
    keyfile.write(path, identities_v1.seed(0), NETWORK)
    before = path.read_bytes()
    with pytest.raises(keyfile.Refused) as refusal:
        keyfile.write(path, identities_v1.seed(1), NETWORK)
    assert str(refusal.value) == f"{path} exists: a key file is never written over"
    assert path.read_bytes() == before


def _synced(monkeypatch) -> list:
    """What `write` makes durable, in its order: each file it syncs, said
    `file` or `directory`, and each name it puts in place."""
    done = []
    sync, put = os.fsync, os.replace

    def fsync(descriptor):
        done.append("directory" if stat.S_ISDIR(os.fstat(descriptor).st_mode) else "file")
        sync(descriptor)

    def replace(source, target):
        done.append("in place")
        put(source, target)
    monkeypatch.setattr(os, "fsync", fsync)
    monkeypatch.setattr(os, "replace", replace)
    return done


@pytest.mark.parametrize("replaces", [False, True], ids=["a new file", "a file it replaces"])
def test_what_write_writes_is_on_the_disk_when_it_returns(tmp_path, monkeypatch, replaces):
    """The file is synced before it is closed, then its directory, once the
    file has its name: a rotation that sends its transaction after `write`
    has returned leaves the key file of the new seed on the disk, whatever
    happens to the machine then (kern.signing_journal does the same). Where
    a directory is not a file one can open, the file alone is synced."""
    path = tmp_path / "key.json"
    if replaces:
        keyfile.write(path, identities_v1.seed(0), NETWORK)
    done = _synced(monkeypatch)
    keyfile.write(path, identities_v1.seed(1), NETWORK, replace=replaces)
    assert done == (["file"] + ["in place"] * replaces + ["directory"] * DIRECTORIES_SYNC)
    assert keyfile.load(path).seed == identities_v1.seed(1)


@pytest.mark.parametrize("replaces", [False, True], ids=["a new file", "a file it replaces"])
def test_without_a_directory_to_sync_the_key_file_alone_is_synced(tmp_path, monkeypatch, replaces):
    """Windows: a directory is not a file one opens. Nothing is tried, and
    the key file is written, synced and read back all the same."""
    monkeypatch.delattr(os, "O_DIRECTORY", raising=False)
    path = tmp_path / "key.json"
    if replaces:
        keyfile.write(path, identities_v1.seed(0), NETWORK)
    done = _synced(monkeypatch)
    keyfile.write(path, identities_v1.seed(1), NETWORK, replace=replaces)
    assert done == ["file"] + ["in place"] * replaces
    assert keyfile.load(path).seed == identities_v1.seed(1)


def test_a_key_file_the_disk_does_not_take_is_refused(tmp_path, monkeypatch):
    """An error of the disk while the file is synced is a refusal of `write`,
    which says the file cannot be written: its caller sends nothing."""
    def fails(descriptor):
        raise OSError(errno.EIO, "Input/output error")
    monkeypatch.setattr(os, "fsync", fails)
    path = tmp_path / "key.json"
    with pytest.raises(keyfile.Refused) as refusal:
        keyfile.write(path, identities_v1.seed(0), NETWORK)
    assert str(refusal.value) == f"{path} cannot be written: Input/output error"


def test_a_key_file_that_is_replaced_is_written_beside_it_then_put_in_its_place(tmp_path):
    """Never in place: the file it replaces is whole until the new one is,
    and the new one is for its owner alone, whatever the mode of the old."""
    path = tmp_path / "key.json"
    keyfile.write(path, identities_v1.seed(0), NETWORK)
    path.chmod(0o644)
    before = os.stat(path)
    keyfile.write(path, identities_v1.seed(1), NETWORK, replace=True)
    after = os.stat(path)
    assert keyfile.load(path).seed == identities_v1.seed(1)
    assert after.st_ino != before.st_ino and stat.S_IMODE(after.st_mode) == FOR_ITS_OWNER_ALONE
    assert sorted(entry.name for entry in tmp_path.iterdir()) == ["key.json"]


def _held(**changed):
    held = {"address": identities_v1.identity(0).address, "derivation": "KERN-KEY-DERIVATION-V2",
            "network_id": NETWORK.hex(), "seed_hex": identities_v1.seed(0).hex()}
    held.update(changed)
    return {name: value for name, value in held.items() if value is not None}


NOT_KEY_FILES = [
    ("a public key next to the seed", {"public_key": "9X" + "b" * 42, "seed_hex": "01" * 32},
     "holds a member a key file does not have: public_key"),
    ("another derivation", _held(derivation="KERN-KEY-DERIVATION-V1"), "was made with the derivation "
                                                                      "'KERN-KEY-DERIVATION-V1', not "
                                                                      "KERN-KEY-DERIVATION-V2"),
    ("a network that is not one", _held(network_id="AB" * 32), "holds no network_id of 64 characters of "
                                                              "lower-case hexadecimal"),
    ("an address without its network", _held(network_id=None), "holds an address without the network_id it is of"),
    ("a network without an address", _held(address=None), "holds a network_id without the address it signs for"),
    ("a network and no derivation", _held(derivation=None), "holds a network_id without the derivation it was "
                                                           "made with"),
    ("a seed of 31 bytes", _held(seed_hex="01" * 31), "holds no seed_hex of 64 hexadecimal characters"),
    ("a seed that is not a text", _held(seed_hex=12), "holds no seed_hex of 64 hexadecimal characters"),
    ("no seed", {"seed": "01" * 32}, "holds no `seed_hex` in text"),
    ("a list", [], "holds no `seed_hex` in text"),
    ("an address of another network", _held(address=keys.Keypair(identities_v1.seed(0), OTHER).address),
     "holds an address that is not one of the network it names"),
]


@pytest.mark.parametrize("name, held, words", NOT_KEY_FILES, ids=[case[0] for case in NOT_KEY_FILES])
def test_what_is_not_a_key_file_is_refused_by_what_it_lacks_or_holds(tmp_path, name, held, words):
    path = tmp_path / "key.json"
    path.write_text(json.dumps(held), encoding="utf-8")
    with pytest.raises(keyfile.Refused) as refusal:
        keyfile.identity(path, NETWORK)
    assert str(refusal.value) == f"{path} {words}"


def test_the_refusal_of_the_key_file_of_an_earlier_version_gives_the_command_that_makes_one_of_this_version(tmp_path):
    """The key files of before structure version 1 held the public key of
    their seed. The command of the refusal, run as it is written, makes the
    two files of a new account on the network of a genesis, and leaves the
    old file as it is."""
    seed, genesis = identities_v1.seed(0), tmp_path / "genesis.json"
    genesis.write_bytes(keys.canonical_json(node_v1.genesis()))
    old, new = tmp_path / "old.json", tmp_path / "new.json"
    held = {"seed_hex": seed.hex(), "public_key": "9X" + "b" * 42, "address": "kn1" + "a" * 33}
    old.write_text(json.dumps(held, indent=2), encoding="utf-8")
    with pytest.raises(keyfile.Refused) as refusal:
        keyfile.identity(old, NETWORK)
    said = str(refusal.value)
    assert said.startswith(f"{old} holds a member a key file does not have: public_key. An earlier version ")
    assert "\n" not in said and seed.hex() not in said
    [command] = re.findall(r"`(python scripts/generate_keys\.py [^`]+)`", said)
    given = {"GENESIS_FILE": str(genesis), "NEW_FILE": str(new),
             "NEW_BACKUP_FILE": str(tmp_path / "backup.json")}
    words = [given.pop(word, word) for word in command.split()[1:]]
    assert given == {}
    done = subprocess.run([sys.executable, "-B", *words], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode == 0, done.stderr
    kept = keyfile.load_backup(tmp_path / "backup.json")
    made = keyfile.load(new)
    assert made == keyfile.KeyFile(made.seed, NETWORK, kept.address, kept.backup_key)
    assert len({seed, made.seed, kept.seed}) == 3
    assert json.loads(old.read_text(encoding="utf-8")) == held


def test_a_key_file_made_for_another_network_is_refused_on_this_one(tmp_path):
    path = tmp_path / "key.json"
    keyfile.write(path, identities_v1.seed(0), OTHER, keys.Keypair(identities_v1.seed(0), OTHER).address)
    with pytest.raises(keyfile.Refused) as refusal:
        keyfile.identity(path, NETWORK)
    assert str(refusal.value) == f"{path} is a key file of the network {OTHER.hex()}, not of {NETWORK.hex()}"


def test_a_file_that_nests_without_end_is_refused_unread(tmp_path):
    path = tmp_path / "key.json"
    path.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    with pytest.raises(keyfile.Refused) as refusal:
        keyfile.identity(path, NETWORK)
    assert str(refusal.value).startswith(f"{path} nests arrays and objects more than 64 deep")


def test_a_seed_alone_is_the_identity_of_that_seed_on_the_network_it_is_read_for(tmp_path):
    path = node_v1.key_file(tmp_path / "seed.json", 0)
    assert keyfile.load(path) == keyfile.KeyFile(identities_v1.seed(0), None, None)
    pair, address = keyfile.identity(path, NETWORK)
    assert (pair.public_key, address) == (identities_v1.identity(0).public_key, identities_v1.identity(0).address)


# ---------------------------------------------------------------------------
# the key files a node starts with
# ---------------------------------------------------------------------------

class Built(Exception):
    """Raised where `start` would build its node: no node runs in these tests."""


def _start(node: Path, key_files, monkeypatch, built: list) -> int:
    """`start` on a data directory with these key files, stopped where it
    would build its node, with what it builds it with in `built`."""
    def node_of(**arguments):
        built.append(arguments)
        raise Built()

    monkeypatch.setattr(kern.node, "Node", node_of)
    return cmd_start(argparse.Namespace(data_dir=str(node), baker_key=[str(path) for path in key_files], rpc_port=0,
                                        p2p_port=0, peer=[], block_time=1.0, rpc_bind="127.0.0.1",
                                        p2p_bind="127.0.0.1", sign_from_level=None))


def _built_by_start(node: Path, key_files, monkeypatch) -> dict:
    """What `start` builds its node with, for these key files."""
    built: list = []
    with pytest.raises(Built):
        _start(node, key_files, monkeypatch, built)
    built[0]["storage"].close()
    return built[0]


def test_a_node_takes_the_address_of_its_validator_from_its_key_file(tmp_path, monkeypatch):
    made = node_v1.initialised(tmp_path, word=1)
    validator, newer = identities_v1.identity(0), identities_v1.identity(1)
    named = tmp_path / "named.json"
    keyfile.write(named, identities_v1.seed(1), NETWORK, validator.address)
    built = _built_by_start(made.node, [named], monkeypatch)
    keyring = built["baker"].keyring
    assert keyring.address == validator.address
    assert [pair.public_key for pair in keyring.pairs] == [newer.public_key]
    built = _built_by_start(made.node, [made.key, named], monkeypatch)
    assert built["baker"].keyring.address == validator.address
    assert [pair.public_key for pair in built["baker"].keyring.pairs] == [validator.public_key, newer.public_key]


def test_a_node_refuses_key_files_that_name_two_accounts(tmp_path, capsys, monkeypatch):
    made = node_v1.initialised(tmp_path, word=1)
    first, second = tmp_path / "first.json", tmp_path / "second.json"
    keyfile.write(first, identities_v1.seed(0), NETWORK)
    keyfile.write(second, identities_v1.seed(1), NETWORK)
    capsys.readouterr()
    assert _start(made.node, [first, second], monkeypatch, []) == 1
    said = capsys.readouterr()
    assert said.err == (f"error: a key file of {first}, {second} cannot be read: the key files name two accounts, "
                        f"{identities_v1.identity(0).address} and {identities_v1.identity(1).address}\n")


def test_a_node_refuses_a_key_file_made_for_another_network(tmp_path, capsys, monkeypatch):
    made = node_v1.initialised(tmp_path, word=1)
    other = tmp_path / "other.json"
    keyfile.write(other, identities_v1.seed(0), OTHER, keys.Keypair(identities_v1.seed(0), OTHER).address)
    capsys.readouterr()
    assert _start(made.node, [other], monkeypatch, []) == 1
    assert capsys.readouterr().err == (f"error: a key file of {other} cannot be read: {other} is a key file of the "
                                       f"network {OTHER.hex()}, not of {NETWORK.hex()}\n")
