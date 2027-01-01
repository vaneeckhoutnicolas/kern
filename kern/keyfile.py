# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.keyfile
------------

The key files of an account of structure version 1.

An account has two keys: the one that signs every day, and the backup key,
which is for the day the signatures of every day are broken. Each comes
from a seed of its own (docs/hybrid-signatures.md, section 3.2), drawn
apart, and each seed has its file:

- the signing file, on the machine that signs: the seed of every day, and
  the public part of the backup key;

    {"address": "kn1V...", "backup_key": "kbk1....", "derivation": "KERN-KEY-DERIVATION-V2", "file": "signing",
     "network_id": "<64 characters of hexadecimal>", "seed_hex": "<64 characters of hexadecimal>", "version": 2}

- the backup file, which leaves that machine: the backup seed and its
  public key, and nothing of the key of every day.

    {"address": "kn1V...", "backup_key": "kbk1....", "backup_seed_hex": "<64 characters of hexadecimal>",
     "derivation": "KERN-KEY-DERIVATION-V2", "file": "backup", "network_id": "<64 characters of hexadecimal>",
     "version": 2}

A seed gives one key on each network: a file records, next to the seed,
the network it was made for (note, section 3.1), the version of the
derivation it was made with (note, section 3.2), and the address of the
account the seed is for: the hash of its two public keys when they are the
first of the account, and the address the account keeps when they come with
a rotation, which does not change the address (note, section 6.4). `load`
reads a signing file and `load_backup` a backup file: each refuses the file
of the other, and says which one it was given.

The key file of one seed, from before the two files, is still read by
`load`: its seed gives both keys. Whoever takes it has both, so a node of a
network that holds value does not start with it (kern.node). The devnet,
whose seeds are published, is made of such files, and no other tool writes
one:

    {"address": "kn1V...", "derivation": "KERN-KEY-DERIVATION-V2",
     "network_id": "<64 characters of hexadecimal>", "seed_hex": "<64 characters of hexadecimal>"}

A file that holds `seed_hex` and nothing else is read too: the identity of
that seed, for both keys, on the network it is read for.

Nothing else is a key file. A member that is not one of these, a seed
that is not 32 bytes, a network other than the one the file is read for,
or an address that is not one of the network it names is refused, and the
refusal says which. The file is measured before it is decoded, as a
node measures a text it receives (kern.nesting).

A key file is written once: nothing here writes over a file that exists,
unless the caller of `write` says it replaces it, and a file is given to
its owner alone to read. What is written is on the disk when the function
returns: the file is synced before it is closed, and the directory that
holds it once the file has its name, as the signing journal of a node does
(kern.signing_journal). A rotation sends its transaction after the files of
its new seeds are written: a machine that stops then still has them. A
seed is in clear text, as the note says of every seed (section 3.3).
"""

from __future__ import annotations

import contextlib
import errno
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, NamedTuple, Optional, Tuple, Union

from . import keys
from .nesting import MAX_JSON_DEPTH, json_depth

# The version of the derivation a key file of structure version 1 is made with (note, section 3.2).
DERIVATION = "KERN-KEY-DERIVATION-V2"
MEMBERS = ("address", "derivation", "network_id", "seed_hex")        # of a key file of one seed
# The two files of an account of two seeds: the version of their form, which one a file says it is, and the member that
# holds its seed. The seed has another name in each: what reads one file finds no seed in the other.
VERSION = 2
SIGNING, BACKUP = "signing", "backup"
_SEED_MEMBER = {SIGNING: "seed_hex", BACKUP: "backup_seed_hex"}
_COMMON_MEMBERS = ("address", "backup_key", "derivation", "file", "network_id", "version")
_WHAT_IT_HOLDS = {SIGNING: "it holds the seed that signs every day, and of the backup key its public part alone",
                  BACKUP: "it holds the backup seed of an account, which stays away from the machine that signs"}
# What a key file held before structure version 1, which nothing reads any more, and what its owner does with it.
EARLIER_MEMBERS = ("address", "public_key", "seed_hex")
FROM_AN_EARLIER_ONE = (". An earlier version of Kern wrote it, for an account that no network of this version has: "
                       "`python scripts/generate_keys.py --genesis GENESIS_FILE --out NEW_FILE --backup-out "
                       "NEW_BACKUP_FILE` makes the two files of a new account on the network of that genesis")

_HEX = re.compile(r"[0-9a-fA-F]*").fullmatch
_LOWER_HEX = re.compile(r"[0-9a-f]*").fullmatch

PathLike = Union[str, "os.PathLike[str]"]


class Refused(ValueError):
    """What is not a key file, and why: the refusal names the file."""


class KeyFile(NamedTuple):
    """What a file that signs holds: the seed, and the network and the
    address it names, or None for a file that holds a seed alone; and the
    public backup key a signing file names, or None for a key file of one
    seed, whose seed gives both keys."""

    seed: bytes
    network_id: Optional[bytes]
    address: Optional[str]
    backup_key: Optional[bytes] = None


class BackupFile(NamedTuple):
    """What a backup file holds: the backup seed, the network and the
    account it is for, and the public key the seed gives."""

    seed: bytes
    network_id: bytes
    address: str
    backup_key: bytes


def backup_key_of(seed: bytes, network_id: bytes) -> bytes:
    """The public backup key a seed gives on a network, a third of a second
    of work: the one of the account when it is its backup seed, or its one
    seed. Nothing here signs with a backup key."""
    return keys.Keypair(seed, network_id).backup_key


def contents(seed: bytes, network_id: bytes, address: Optional[str] = None) -> dict:
    """The object a key file of one seed holds on a network: `address` is
    the account the seed signs for, the address of its own keys unless
    another is given."""
    if len(seed) != keys.SEED_BYTES:
        raise ValueError(f"a seed is {keys.SEED_BYTES} bytes, not {len(seed)}")
    if address is None:
        address = keys.Keypair(seed, network_id).address
    keys.hash_from_address(network_id, address)           # an address of that network
    return {"address": address, "derivation": DERIVATION, "network_id": network_id.hex(), "seed_hex": seed.hex()}


def _sync_directory(path: str) -> None:
    """Syncs to the disk the directory that holds `path`: its entry for the
    file. Nothing is tried where a directory is not a file one can open
    (Windows), nor where the file system has no such operation for one
    (EINVAL); any other error is an error of the disk, and is raised."""
    flag = getattr(os, "O_DIRECTORY", None)
    if flag is None:
        return
    descriptor = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY | flag)
    try:
        os.fsync(descriptor)
    except OSError as error:
        if error.errno != errno.EINVAL:
            raise
    finally:
        os.close(descriptor)


def write(path: PathLike, seed: bytes, network_id: Optional[bytes], address: Optional[str] = None, *,
          replace: bool = False) -> Optional[str]:
    """Writes the key file of one seed on a network, for its owner alone to
    read, and returns the address it names; without a network, the key
    file of the seed alone, which names no address. Its seed gives both
    keys: it is for a network that holds no value, and `write_apart` is for
    every other account. A file that exists is
    never written over, Refused, unless `replace` says the caller replaces
    it: the file is then written whole beside it, and put in its place.
    The file is synced before it is closed, then its directory: what is
    written is on the disk when this returns."""
    if network_id is None:
        if len(seed) != keys.SEED_BYTES or address is not None:
            raise ValueError("a key file without a network holds a seed of 32 bytes and nothing else")
        held: dict = {"seed_hex": seed.hex()}
    else:
        held = contents(seed, network_id, address)
    _put(path, held, replace)
    return held.get("address")


def write_apart(signing_path: PathLike, backup_path: PathLike, seed: bytes, backup_seed: bytes, network_id: bytes,
                address: Optional[str] = None) -> str:
    """Writes the two files of an account of two seeds on a network, each
    for its owner alone to read, and returns the address they name: the
    hash of the two public keys, unless the account has another one, which
    a rotation keeps. The backup file is written first. Neither is written
    over a file that exists, Refused, and neither is left without the other:
    the backup file is taken away when the signing file cannot be written,
    or when the run is interrupted there.
    Raises ValueError when the two seeds are one."""
    if seed == backup_seed:
        raise ValueError("the two seeds of an account are two seeds, each drawn apart")
    backup_key = backup_key_of(backup_seed, network_id)
    if address is None:
        address = keys.Keypair(seed, network_id, backup_key).address
    keys.hash_from_address(network_id, address)           # an address of that network
    common = {"address": address, "backup_key": keys.backup_key_text(backup_key), "derivation": DERIVATION,
              "network_id": network_id.hex(), "version": VERSION}
    for path in (backup_path, signing_path):
        if os.path.lexists(path):
            raise Refused(f"{os.fspath(path)} exists: a key file is never written over")
    _put(backup_path, {**common, "file": BACKUP, _SEED_MEMBER[BACKUP]: backup_seed.hex()})
    try:
        _put(signing_path, {**common, "file": SIGNING, _SEED_MEMBER[SIGNING]: seed.hex()})
    except BaseException:
        os.unlink(backup_path)
        raise
    return address


def _put(path: PathLike, held: Dict[str, Any], replace: bool = False) -> None:
    """Writes one key file as `write` says it. Raises Refused, and then
    leaves nothing of what it wrote."""
    target = os.fspath(path)
    written = target + ".writing" if replace else target
    try:
        descriptor = os.open(written, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise Refused(f"{written} exists: a key file is never written over") from None
    except OSError as exc:
        raise Refused(f"{path} cannot be written: {exc.strerror}") from None
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as file:
            file.write(json.dumps(held, indent=2, sort_keys=True) + "\n")
            file.flush()
            os.fsync(file.fileno())
        if replace:
            os.replace(written, target)
        _sync_directory(target)
    except BaseException as error:                        # an interruption too: no half of a file, and no file unsaid
        with contextlib.suppress(OSError):
            os.unlink(written)
        if isinstance(error, OSError):
            raise Refused(f"{path} cannot be written: {error.strerror}") from None
        raise


def _members(path: PathLike) -> Dict[str, Any]:
    """The object a file holds. Raises OSError when it cannot be read, and Refused when it is none."""
    data = Path(path).read_bytes()
    if json_depth(data) > MAX_JSON_DEPTH:
        raise Refused(f"{path} nests arrays and objects more than {MAX_JSON_DEPTH} deep")
    try:
        held = json.loads(data.decode("utf-8"))
    except ValueError:
        raise Refused(f"{path} is not JSON") from None
    return held if isinstance(held, dict) else {}


def _of_two(path: PathLike, held: Dict[str, Any], asked: str) -> Tuple[bytes, bytes, str, bytes]:
    """What one of the two files of an account holds, its seed, its network,
    its address and its backup key, when it is the one asked for. The
    refusal of the other one names it."""
    said, member = held["file"], _SEED_MEMBER[asked]
    if said not in (SIGNING, BACKUP):
        raise Refused(f"{path} says that it is {said!r}, neither a signing file nor a backup file")
    if said != asked:
        raise Refused(f"{path} is a {said} file, not a {asked} file: {_WHAT_IT_HOLDS[said]}")
    for name in ("version", *_COMMON_MEMBERS, member):
        if name not in held:
            raise Refused(f"{path} holds no {name}")
    if type(held["version"]) is not int or held["version"] != VERSION:
        raise Refused(f"{path} is of version {held['version']!r}, not {VERSION}")
    unknown = sorted(set(held) - {*_COMMON_MEMBERS, member})
    if unknown:
        raise Refused(f"{path} holds a member a {said} file does not have: {', '.join(unknown)}")
    try:
        backup_key = keys.backup_key_from_text(held["backup_key"])
    except (TypeError, ValueError):
        raise Refused(f"{path} holds no backup_key in its text form") from None
    network_id, address = _network_and_address(path, held)
    return _seed(path, held, member), network_id, address, backup_key


def _seed(path: PathLike, held: Dict[str, Any], member: str) -> bytes:
    seed = held[member]
    if not isinstance(seed, str) or len(seed) != 2 * keys.SEED_BYTES or not _HEX(seed):
        raise Refused(f"{path} holds no {member} of {2 * keys.SEED_BYTES} hexadecimal characters")
    return bytes.fromhex(seed)


def _network_and_address(path: PathLike, held: Dict[str, Any]) -> Tuple[bytes, str]:
    """The network a key file names and the address of its account, made with the derivation of this version."""
    network = held["network_id"]
    if not isinstance(network, str) or len(network) != 2 * keys.NETWORK_ID_BYTES or not _LOWER_HEX(network):
        raise Refused(f"{path} holds no network_id of {2 * keys.NETWORK_ID_BYTES} characters of lower-case "
                      "hexadecimal")
    if "address" not in held:
        raise Refused(f"{path} holds a network_id without the address it signs for")
    if "derivation" not in held:
        raise Refused(f"{path} holds a network_id without the derivation it was made with")
    if held["derivation"] != DERIVATION:
        raise Refused(f"{path} was made with the derivation {held['derivation']!r}, not {DERIVATION}")
    network_id, address = bytes.fromhex(network), held["address"]
    try:
        if not isinstance(address, str):
            raise ValueError("not a text")
        keys.hash_from_address(network_id, address)
    except ValueError:
        raise Refused(f"{path} holds an address that is not one of the network it names") from None
    return network_id, address


def load(path: PathLike) -> KeyFile:
    """What a file that signs holds, once its form is checked: a signing
    file, or a key file of one seed. Raises OSError when it cannot be read,
    and Refused when it is neither, a backup file among them."""
    held = _members(path)
    if "file" in held:
        return KeyFile(*_of_two(path, held, SIGNING))
    if "seed_hex" not in held:
        raise Refused(f"{path} holds no `seed_hex` in text")
    unknown = sorted(set(held) - set(MEMBERS))
    if unknown:
        raise Refused(f"{path} holds a member a key file does not have: {', '.join(unknown)}"
                      + (FROM_AN_EARLIER_ONE if set(held) == set(EARLIER_MEMBERS) else ""))
    seed = _seed(path, held, "seed_hex")
    if set(held) == {"seed_hex"}:
        return KeyFile(seed, None, None)
    if "network_id" not in held:
        raise Refused(f"{path} holds an address without the network_id it is of")
    return KeyFile(seed, *_network_and_address(path, held))


def is_backup(path: PathLike) -> bool:
    """Whether a file says that it is a backup file. Raises OSError when it
    cannot be read, and Refused when it is not JSON."""
    return _members(path).get("file") == BACKUP


def load_backup(path: PathLike) -> BackupFile:
    """What a backup file holds, once its form is checked, and that its
    seed gives the backup key it names: building that key takes a third of
    a second. Raises OSError when it cannot be read, and Refused when it is
    no backup file, a signing file or a key file of one seed among them."""
    held = _members(path)
    if "file" not in held:
        raise Refused(f"{path} is a key file of one seed, not a backup file: its seed gives both keys of its account"
                      if "seed_hex" in held else f"{path} holds no `backup_seed_hex` in text")
    kept = BackupFile(*_of_two(path, held, BACKUP))
    if backup_key_of(kept.seed, kept.network_id) != kept.backup_key:
        raise Refused(f"{path} holds a backup seed that does not give its backup_key")
    return kept


def identity(path: PathLike, network_id: bytes) -> Tuple[keys.Keypair, str]:
    """The identity a file that signs gives on a network, and the address of
    the account it signs for. The backup key of a signing file is the public
    one it names, and its secret is nowhere here. Raises OSError when the file cannot be read, and
    Refused when it is not a key file, or one of another network."""
    held = load(path)
    if held.network_id is not None and held.network_id != network_id:
        raise Refused(f"{path} is a key file of the network {held.network_id.hex()}, not of {network_id.hex()}")
    pair = keys.Keypair(held.seed, network_id, held.backup_key)
    return pair, held.address if held.address is not None else pair.address
