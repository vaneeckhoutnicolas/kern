# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The two seeds of an account, each in a file of its own (kern.keyfile).

The signing file holds the seed that signs every day and the public part
of the backup key; the backup file holds the backup seed, and stays away
from the machine that signs (docs/hybrid-signatures.md, section 3.2):

- the two files are written together, neither over a file that exists, and
  what is secret in one is in the other nowhere;
- each says which file it is: one given in the place of the other is
  refused, and the refusal names it;
- the address is the hash of the two public keys, as it is for the two
  keys of one seed, and the signing file alone signs for the account;
- the wallet writes the two files of a new account, and the two of a
  rotation; an account of one seed passes to two seeds by a rotation, and
  its new backup key counts once its wait is over;
- the tool of a genesis reads the backup key of a signing file, and never
  the backup seed;
- a node of a network that holds value does not start with a seed that
  gives both keys of its account; a node of another network does.
"""

from __future__ import annotations

import errno
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import genesis_v1
import identities_v1
import kern.node
import node_v1
import test_wallet_cli as wallet
from test_key_file import FOR_ITS_OWNER_ALONE, _built_by_start, _start
from kern import emergency, keyfile, keys
from kern import state as kern_state

ROOT = Path(__file__).resolve().parent.parent
NETWORK, OTHER = identities_v1.NETWORK, bytes(range(32))
MAINNET = "kern-mainnet-of-two-seeds"
# Two seeds that the repository gives to nothing else, and that are not among those a network that holds value refuses.
SIGNING, BACKUP = bytes(range(7, 39)), bytes(range(70, 102))
BACKUP_KEY = keys.BackupKey(BACKUP, NETWORK).public_key
PUBLIC_KEY = keys.Keypair(SIGNING, NETWORK).public_key
ADDRESS = keys.account_address(NETWORK, PUBLIC_KEY, BACKUP_KEY)
WAIT = 3                                        # the wait of a backup key on the networks of these tests


@pytest.fixture
def two(tmp_path):
    """The two files of the account of SIGNING and BACKUP."""
    signing, backup = tmp_path / "signing.json", tmp_path / "backup.json"
    assert keyfile.write_apart(signing, backup, SIGNING, BACKUP, NETWORK) == ADDRESS
    return signing, backup


# ---------------------------------------------------------------------------
# the two files
# ---------------------------------------------------------------------------

def test_each_file_holds_its_own_seed_and_nothing_of_the_other(two):
    signing, backup = (json.loads(path.read_text(encoding="utf-8")) for path in two)
    common = {"address": ADDRESS, "backup_key": keys.backup_key_text(BACKUP_KEY), "derivation": keyfile.DERIVATION,
              "network_id": NETWORK.hex(), "version": 2}
    assert signing == {**common, "file": "signing", "seed_hex": SIGNING.hex()}
    assert backup == {**common, "file": "backup", "backup_seed_hex": BACKUP.hex()}
    assert BACKUP.hex() not in two[0].read_text(encoding="utf-8")
    assert SIGNING.hex() not in two[1].read_text(encoding="utf-8")
    assert keys.public_key_text(PUBLIC_KEY) not in two[1].read_text(encoding="utf-8")
    assert [path.stat().st_mode & 0o777 for path in two] == [FOR_ITS_OWNER_ALONE] * 2


def test_each_file_is_read_back(two):
    assert keyfile.load(two[0]) == keyfile.KeyFile(SIGNING, NETWORK, ADDRESS, BACKUP_KEY)
    assert keyfile.load_backup(two[1]) == keyfile.BackupFile(BACKUP, NETWORK, ADDRESS, BACKUP_KEY)


def test_the_signing_file_gives_the_identity_whose_address_is_the_hash_of_the_two_keys(two, monkeypatch):
    """The identity signs with the everyday seed, and its backup key is the
    public one of the file: nothing is built from a seed for it."""
    monkeypatch.setattr(keys.slhdsa, "keygen", None)
    pair, address = keyfile.identity(two[0], NETWORK)
    assert (pair.public_key, pair.backup_key, pair.address, address) == (PUBLIC_KEY, BACKUP_KEY, ADDRESS, ADDRESS)
    signature = pair.sign(b"a statement", "kern.tx")
    assert keys.verify(PUBLIC_KEY, b"a statement", signature, "kern.tx", NETWORK)


def test_an_identity_refuses_what_is_no_backup_key():
    for wrong in (b"", BACKUP_KEY[:-1], BACKUP_KEY + b"\0"):
        with pytest.raises(ValueError):
            keys.Keypair(SIGNING, NETWORK, wrong)


def test_the_backup_file_signs_what_a_backup_key_signs(two):
    held = keyfile.load_backup(two[1])
    declaration = emergency.declare(held.seed, NETWORK, held.address, 1, 1,
                                    {"level": 1, "block_hash": "ab" * 48}, deterministic=True)
    statement = emergency.signed_declaration(declaration)
    assert keys.verify_backup(held.backup_key, statement, keys.hash_signature_from_text(2, declaration["signature"]),
                              "kern.emergency", NETWORK)


def test_a_file_given_in_the_place_of_the_other_is_refused_and_named(two, tmp_path):
    earlier = tmp_path / "one.json"
    keyfile.write(earlier, SIGNING, NETWORK)
    for load, path, named in ((keyfile.load, two[1], "is a backup file, not a signing file"),
                              (keyfile.load_backup, two[0], "is a signing file, not a backup file"),
                              (keyfile.load_backup, earlier, "is a key file of one seed, not a backup file")):
        with pytest.raises(keyfile.Refused) as refusal:
            load(path)
        said = str(refusal.value)
        assert said.startswith(f"{path} {named}"), said
        assert SIGNING.hex() not in said and BACKUP.hex() not in said


def _changed(path: Path, **members) -> Path:
    held = {**json.loads(path.read_text(encoding="utf-8")), **members}
    path.write_text(json.dumps({name: value for name, value in held.items() if value is not None}), encoding="utf-8")
    return path


@pytest.mark.parametrize("members, said", [
    ({"file": "both"}, "says that it is 'both', neither a signing file nor a backup file"),
    ({"version": 3}, "is of version 3, not 2"),
    ({"version": "2"}, "is of version '2', not 2"),
    ({"version": None}, "holds no version"),
    ({"backup_key": None}, "holds no backup_key"),
    ({"backup_key": "kbk1.AAAA"}, "holds no backup_key in its text form"),
    ({"seed_hex": "00"}, "holds no seed_hex of 64 hexadecimal characters"),
    ({"address": None}, "holds no address"),
    ({"address": 7}, "holds an address that is not one of the network it names"),
    ({"network_id": None}, "holds no network_id"),
    ({"derivation": "another"}, "was made with the derivation 'another'"),
    ({"backup_seed_hex": "00" * 32}, "holds a member a signing file does not have: backup_seed_hex"),
], ids=lambda value: value if isinstance(value, str) else next(iter(value)))
def test_a_signing_file_that_is_not_whole_is_refused(two, members, said):
    with pytest.raises(keyfile.Refused) as refusal:
        keyfile.load(_changed(two[0], **members))
    assert str(refusal.value).startswith(f"{two[0]} {said}"), refusal.value


def test_a_backup_file_whose_seed_gives_another_key_than_it_says_is_refused(two):
    with pytest.raises(keyfile.Refused, match="holds a backup seed that does not give its backup_key"):
        keyfile.load_backup(_changed(two[1], backup_seed_hex=SIGNING.hex()))


def test_one_seed_is_never_written_as_two(tmp_path):
    with pytest.raises(ValueError, match="two seeds"):
        keyfile.write_apart(tmp_path / "a.json", tmp_path / "b.json", SIGNING, SIGNING, NETWORK)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("taken", ["signing", "backup", "one name for both"])
def test_neither_file_is_written_over_and_one_is_never_left_alone(tmp_path, taken):
    signing, backup = tmp_path / "signing.json", tmp_path / "backup.json"
    if taken == "one name for both":
        backup = signing
    else:
        {"signing": signing, "backup": backup}[taken].write_text("mine", encoding="utf-8")
    with pytest.raises(keyfile.Refused, match="exists: a key file is never written over"):
        keyfile.write_apart(signing, backup, SIGNING, BACKUP, NETWORK)
    assert {path.name: path.read_text(encoding="utf-8") for path in tmp_path.iterdir()} == (
        {} if taken == "one name for both" else {f"{taken}.json": "mine"})


@pytest.mark.parametrize("stop", [OSError(errno.ENOSPC, "No space left on device"), KeyboardInterrupt()],
                         ids=["the disk fails", "the run is interrupted"])
def test_nothing_stays_when_the_writing_of_the_two_files_stops_on_the_way(tmp_path, monkeypatch, stop):
    """Wherever it stops, at the first file or at the second one, in the
    file or in its directory: a whole signing file whose backup seed is
    gone would look like an account that has one."""
    sync, stops = os.fsync, 0
    for last in range(1, 10):
        calls = []

        def fsync(descriptor):
            calls.append(descriptor)
            if len(calls) == last:
                raise stop
            sync(descriptor)

        monkeypatch.setattr(os, "fsync", fsync)
        try:
            keyfile.write_apart(tmp_path / "signing.json", tmp_path / "backup.json", SIGNING, BACKUP, NETWORK)
        except (keyfile.Refused, KeyboardInterrupt) as said:
            assert isinstance(said, KeyboardInterrupt) == isinstance(stop, KeyboardInterrupt)
            assert list(tmp_path.iterdir()) == [], last
            stops += 1
        else:
            break
    assert stops >= 2 and {path.name for path in tmp_path.iterdir()} == {"signing.json", "backup.json"}


# ---------------------------------------------------------------------------
# the tools that make keys
# ---------------------------------------------------------------------------

def _tool(name: str, *arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / name), *arguments], capture_output=True,
                          text=True, timeout=120, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})


@pytest.mark.parametrize("tool", [("kern_wallet.py", "keygen"), ("generate_keys.py",)], ids=lambda tool: tool[0])
def test_a_tool_that_makes_keys_writes_the_two_files_and_says_where_the_second_one_goes(tmp_path, tool):
    signing, backup = tmp_path / "signing.json", tmp_path / "backup.json"
    made = (*tool, "--out", str(signing), "--network-id", NETWORK.hex())
    alone = _tool(*made)
    assert alone.returncode != 0 and "--backup-out" in alone.stderr and list(tmp_path.iterdir()) == []
    done = _tool(*made, "--backup-out", str(backup))
    assert done.returncode == 0, done.stderr
    everyday, kept = keyfile.load(signing), keyfile.load_backup(backup)
    assert everyday.backup_key == kept.backup_key and everyday.address == kept.address
    assert everyday.seed != kept.seed
    assert keys.BackupKey(everyday.seed, NETWORK).public_key != kept.backup_key
    assert kept.address == keyfile.identity(signing, NETWORK)[0].address
    said = " ".join(done.stdout.split())
    assert f"Move {backup} off this machine" in said
    assert "no recourse if the everyday signature is broken" in said
    assert everyday.seed.hex() not in said and kept.seed.hex() not in said
    # Neither file is written over, whichever is there.
    before = signing.read_bytes(), backup.read_bytes()
    for other in (("--out", str(tmp_path / "new.json"), "--backup-out", str(backup)),
                  ("--out", str(signing), "--backup-out", str(tmp_path / "new.json"))):
        again = _tool(*tool, *other, "--network-id", NETWORK.hex())
        assert again.returncode == 1 and "never written over" in again.stderr
    assert (signing.read_bytes(), backup.read_bytes()) == before and not (tmp_path / "new.json").exists()


@pytest.mark.parametrize("tool", [("kern_wallet.py", "keygen"), ("generate_keys.py",)], ids=lambda tool: tool[0])
def test_a_tool_never_makes_the_directory_of_the_backup_file(tmp_path, tool):
    """A removable medium that is not there, or a path that is mistyped:
    the tool would write the backup seed on the disk of the machine it must
    leave. It refuses, and writes neither file."""
    signing, absent = tmp_path / "keys" / "signing.json", tmp_path / "medium" / "backup.json"
    done = _tool(*tool, "--out", str(signing), "--backup-out", str(absent), "--network-id", NETWORK.hex())
    assert done.returncode == 1 and f"{absent} cannot be written" in done.stderr, done.stderr
    assert not absent.parent.exists() and not signing.exists() and "Traceback" not in done.stderr


def test_the_backup_files_of_the_guide_stay_out_of_git_and_of_the_image():
    """docs/running-a-node.md writes its backup files under backup/, at the
    root of the repository, in a directory it makes first."""
    guide = (ROOT / "docs" / "running-a-node.md").read_text(encoding="utf-8")
    assert "--backup-out backup/" in guide and "\nmkdir -p backup\n" in guide.split("--backup-out backup/")[0]
    for ignored in (".gitignore", ".dockerignore"):
        lines = (ROOT / ignored).read_text(encoding="utf-8").splitlines()
        assert "backup/" in lines and "keys/" in lines, ignored


def test_the_wallet_reads_either_file_and_says_which_it_is(two):
    rc, out, _ = wallet.run_cli("inspect", str(two[0]))
    assert rc == 0 and "signing file" in out and ADDRESS in out and keys.public_key_text(PUBLIC_KEY) in out
    assert keys.backup_key_text(BACKUP_KEY) in out and SIGNING.hex() not in out
    rc, out, _ = wallet.run_cli("inspect", str(two[1]))
    assert rc == 0 and "backup file" in out and ADDRESS in out and keys.backup_key_text(BACKUP_KEY) in out
    assert BACKUP.hex() not in out


# ---------------------------------------------------------------------------
# an account of two seeds on a chain, and an account of one seed that passes to two
# ---------------------------------------------------------------------------

@pytest.fixture
def interface(tmp_path):
    """A node of one validator of one seed, with the account of two seeds
    funded, and a short wait of the backup keys."""
    validator = identities_v1.identity(wallet.VALIDATOR)
    funded = {validator.address: chain_v1.FUNDS, ADDRESS: chain_v1.FUNDS}
    genesis = chain_v1.genesis(chain_v1.first_state([(validator, chain_v1.STAKE)], funded, {},
                                                    {"backup_key_delay_blocks": WAIT}))
    made = wallet._Interface(tmp_path / "node", genesis)
    yield made
    made.close()


def test_the_first_transaction_of_an_account_of_two_seeds_is_signed_with_the_signing_file_alone(two, interface):
    two[1].unlink()
    rc, _, err = wallet.run_cli("transfer", str(two[0]), "--to", wallet.PAYEE_ADDRESS, "--amount", "1", "--yes",
                                rpc=interface.url)
    assert rc == 0, err
    [tx] = interface.waiting()
    assert (tx["sender"], tx["public_key"], tx["backup_key"]) == (
        ADDRESS, keys.public_key_text(PUBLIC_KEY), keys.backup_key_text(BACKUP_KEY))
    interface.block()
    state = interface.state()
    assert kern_state.current_backup_key(state, ADDRESS, 2) == BACKUP_KEY
    assert state["nonces"][ADDRESS] == 1


def test_the_wallet_refuses_to_sign_with_the_backup_file(two, interface):
    rc, _, err = wallet.run_cli("transfer", str(two[1]), "--to", wallet.PAYEE_ADDRESS, "--amount", "1", "--yes",
                                rpc=interface.url, expect_success=False)
    assert rc == 1 and "is a backup file, not a signing file" in err and interface.waiting() == []


def test_an_account_of_one_seed_passes_to_two_seeds_by_a_rotation_and_its_wait(tmp_path, interface):
    """The whole way: the key file of one seed, the rotation that writes the
    two files, the block that takes it, the wait during which the backup
    key of the old seed is still the one of the account, and the level from
    which the seed of the signing file gives neither backup key. Then a
    second rotation, from two seeds to two others."""
    first = wallet._key(tmp_path, wallet.VALIDATOR)
    address, older = wallet.VALIDATOR_ADDRESS, identities_v1.identity(wallet.VALIDATOR)
    signing, backup = tmp_path / "signing.json", tmp_path / "backup.json"
    rc, out, err = wallet.run_cli("rotate_key", str(first), "--new-out", str(signing), "--new-backup-out",
                                  str(backup), "--yes", rpc=interface.url)
    assert rc == 0, err
    said = " ".join(out.split())
    assert f"Move {backup} off this machine" in said and "no recourse if the everyday signature is broken" in said
    assert f"keep {first} too, off this machine, until that wait is over" in said
    everyday, kept = keyfile.load(signing), keyfile.load_backup(backup)
    assert everyday.address == kept.address == address and everyday.backup_key == kept.backup_key
    assert keys.BackupKey(everyday.seed, NETWORK).public_key != kept.backup_key
    [tx] = interface.waiting()
    assert tx["params"]["new_backup_key"] == keys.backup_key_text(kept.backup_key)
    newer = keyfile.identity(signing, NETWORK)[0]
    interface.node.baker.keyring.pairs.append(newer)                # the node is given both signing files
    interface.block()                                               # level 1 takes the rotation
    state = interface.state()
    assert kern_state.current_key(state, address, 2) == newer.public_key
    # The entry of the rotation is of level 2: until its wait is over, the old seed still gives the backup key.
    for level in range(2, 2 + WAIT):
        assert kern_state.current_backup_key(state, address, level) == older.backup_key, level
    assert kern_state.current_backup_key(state, address, 2 + WAIT) == kept.backup_key
    # The signing file signs for the account at once, and the old file for nothing.
    rc, _, err = wallet.run_cli("transfer", str(signing), "--to", wallet.PAYEE_ADDRESS, "--amount", "1", "--yes",
                                rpc=interface.url)
    assert rc == 0, err
    rc, _, err = wallet.run_cli("transfer", str(first), "--to", wallet.PAYEE_ADDRESS, "--amount", "1", "--yes",
                                rpc=interface.url, expect_success=False)
    assert rc == 1 and len(interface.waiting()) == 1
    # The node makes the blocks of the wait one by one: the state of each says which backup key counts at the next
    # level.
    for level in range(2, 2 + WAIT):
        assert kern_state.current_backup_key(interface.state(), address, level) == older.backup_key, level
        interface.block()
    state = interface.state()
    assert kern_state.current_backup_key(state, address, 2 + WAIT) == kept.backup_key
    assert emergency.backup_key(state, state["emergency"], address, 2 + WAIT) == kept.backup_key
    assert state["nonces"][address] == 2                            # the rotation, and the transfer of the new file
    # From two seeds to two others: neither file of the account is written over.
    names = {"--new-out": str(tmp_path / "signing2.json"), "--new-backup-out": str(tmp_path / "backup2.json")}
    for option, taken in (("--new-out", signing), ("--new-backup-out", backup)):
        given = {**names, option: str(taken)}
        rc, _, err = wallet.run_cli("rotate_key", str(signing), *(word for pair in given.items() for word in pair),
                                    "--yes", rpc=interface.url, expect_success=False)
        assert rc == 1 and f"{taken} exists: a key file is never written over; give another name to {option}" in err
    assert not any(Path(name).exists() for name in names.values())


# ---------------------------------------------------------------------------
# the genesis, and the node that starts
# ---------------------------------------------------------------------------

def _valued(pair: keys.Keypair, holds_value: bool = True) -> dict:
    """A genesis of one validator, of a network that holds value or not."""
    constants = {**chain_v1.VALUED, "creations_per_block": 1, "calls_per_block": 1,
                 "contract_bytes_per_block": 81_920}
    state = chain_v1.first_state([(pair, chain_v1.STAKE)], {pair.address: chain_v1.FUNDS}, {}, constants)
    if not holds_value:
        return chain_v1.genesis(state)
    return {**chain_v1.genesis({**state, "chain_id": MAINNET}), "holds_value": True}


def _node(directory: Path, pair: keys.Keypair, holds_value: bool = True) -> Path:
    path, node = directory / "genesis.json", directory / "node"
    path.write_bytes(keys.canonical_json(_valued(pair, holds_value)))
    assert node_v1.init(path, node, 1) == 0
    return node


def test_a_network_that_holds_value_refuses_a_key_file_of_one_seed(tmp_path, capsys, monkeypatch):
    node, one = _node(tmp_path, keys.Keypair(SIGNING, NETWORK)), tmp_path / "one.json"
    address = keyfile.write(one, SIGNING, NETWORK)
    capsys.readouterr()
    assert _start(node, [one], monkeypatch, []) == 1
    err = capsys.readouterr().err
    assert err.startswith(f"error: the seed of the key file {one} gives the backup key of {address} too, and this "
                          "network holds value"), err
    assert f"rotate_key {one} --new-out SIGNING_FILE --new-backup-out BACKUP_FILE" in err
    assert err.count("\n") == 1 and SIGNING.hex() not in err


def test_a_network_that_holds_value_refuses_a_signing_file_whose_seed_gives_the_backup_key(tmp_path, capsys,
                                                                                           monkeypatch):
    """Two cases no tool of Kern writes: a signing file that names the
    backup key of its own seed, and one that names another backup key than
    the one the registry gives its account, which its seed gives."""
    one = keys.Keypair(SIGNING, NETWORK)
    node, path = _node(tmp_path, one), tmp_path / "signing.json"
    keyfile.write_apart(path, tmp_path / "backup.json", SIGNING, BACKUP, NETWORK, one.address)
    for backup_key in (BACKUP_KEY, one.backup_key):
        _changed(path, backup_key=keys.backup_key_text(backup_key))
        capsys.readouterr()
        assert _start(node, [path], monkeypatch, []) == 1
        assert "gives the backup key of" in capsys.readouterr().err


def test_a_seed_that_gives_a_backup_key_a_withdrawal_named_is_refused_too(two):
    """The backup keys of an account are those of its entries in the
    registry, the one that waits among them, and those the record of the
    emergency holds for it."""
    own = keys.backup_key_text(keys.Keypair(SIGNING, NETWORK).backup_key)

    def refused(entries=(), lines=()):
        state = {"keys": {ADDRESS: [{"backup_key": keys.backup_key_text(BACKUP_KEY)}, *entries]},
                 "emergency": {"backup_keys": {ADDRESS: list(lines)} if lines else {}}}
        return kern.node._one_seed_for_both_keys([str(two[0])], SimpleNamespace(state=state, network_id=NETWORK),
                                                 ADDRESS)
    assert refused() is None and refused(entries=[{}]) is None
    for given in ({"entries": [{"backup_key": own}]}, {"lines": [{"backup_key": own, "role": "named", "level": 1}]}):
        assert f"the seed of the key file {two[0]} gives the backup key of {ADDRESS} too" in refused(**given)


def test_a_network_that_holds_value_starts_with_a_signing_file(two, tmp_path, monkeypatch):
    node = _node(tmp_path, keyfile.identity(two[0], NETWORK)[0])
    keyring = _built_by_start(node, [two[0]], monkeypatch)["baker"].keyring
    assert keyring.address == ADDRESS and [pair.public_key for pair in keyring.pairs] == [PUBLIC_KEY]


def test_a_network_that_does_not_hold_value_starts_with_a_key_file_of_one_seed(tmp_path, monkeypatch):
    node, one = _node(tmp_path, keys.Keypair(SIGNING, NETWORK), holds_value=False), tmp_path / "one.json"
    address = keyfile.write(one, SIGNING, NETWORK)
    assert _built_by_start(node, [one], monkeypatch)["baker"].keyring.address == address


def test_a_node_refuses_a_backup_file_and_names_it(two, tmp_path, capsys, monkeypatch):
    node = _node(tmp_path, keyfile.identity(two[0], NETWORK)[0])
    capsys.readouterr()
    assert _start(node, [two[1]], monkeypatch, []) == 1
    assert f"{two[1]} is a backup file, not a signing file" in capsys.readouterr().err


def _genesis_of(validator: Path, out: Path, *more: str) -> list:
    """The arguments of a genesis of a network that holds value, whose one validator is given by its key file."""
    constants = {**chain_v1.CONSTANTS, **chain_v1.VALUED, "creations_per_block": 1, "calls_per_block": 1,
                 "contract_bytes_per_block": 81_920}
    words = ["--out", str(out), "--timestamp", "1", "--chain-id", MAINNET, "--state-root-function", "json",
             "--network-id", NETWORK.hex(), "--holds-value", "--validator", str(validator), str(chain_v1.STAKE),
             "--treasury-hash", "77" * 48, *more]
    for number in range(3):
        words += ["--guardian", chain_v1.address(f"guardian {number}")]
    for name in genesis_v1.GIVEN_PARAMETERS + genesis_v1.CONSTANTS:
        words += ["--" + name.replace("_", "-"), str({**chain_v1.PARAMETERS, **constants}[name])]
    return words


def test_the_tool_of_a_genesis_reads_the_backup_key_and_never_its_seed(two, tmp_path, capsys):
    out = tmp_path / "genesis.json"
    assert genesis_v1.main(_genesis_of(two[1], out)) == 1
    assert "is a backup file, not a signing file" in capsys.readouterr().err and not out.exists()
    two[1].unlink()
    assert genesis_v1.main(_genesis_of(two[0], out)) == 0, capsys.readouterr().err
    state = json.loads(out.read_text(encoding="utf-8"))["state"]
    assert [entry["address"] for entry in state["validators"]] == [ADDRESS]
    assert state["keys"][ADDRESS][0]["backup_key"] == keys.backup_key_text(BACKUP_KEY)
    assert SIGNING.hex() not in out.read_text(encoding="utf-8")


def test_the_genesis_of_a_network_that_holds_value_refuses_a_key_file_of_one_seed(two, tmp_path, capsys):
    one, out = tmp_path / "one.json", tmp_path / "genesis.json"
    keyfile.write(one, SIGNING, NETWORK)
    for argv in (_genesis_of(one, out), _genesis_of(two[0], out, "--fund-key", str(one), "5")):
        assert genesis_v1.main(argv) == 1
        err = capsys.readouterr().err
        assert f"the key files {one} hold one seed for both keys" in err and "holds value" in err, err
        assert not out.exists()
