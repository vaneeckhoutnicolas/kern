# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.keyfile
------------

The key file of an identity of structure version 1.

A seed gives one identity on each network (docs/hybrid-signatures.md,
section 3.2): its keys and its address depend on the network identifier.
A key file therefore records, next to the seed, the network it was made
for (note, section 3.1), the version of the derivation it was made with
(note, section 3.2), and the address of the account the seed signs for:
the address of its own keys when the seed is the first of its account,
and the address the account keeps when the seed comes with a rotation of
its key, which does not change the address (note, section 6.4).

    {"address": "kn1V...", "derivation": "KERN-KEY-DERIVATION-V2",
     "network_id": "<64 characters of hexadecimal>", "seed_hex": "<64 characters of hexadecimal>"}

A file that holds `seed_hex` and nothing else is read too: the identity of
that seed on the network it is read for, whose address is the one of its
keys. It is the key file of a seed whose network is not drawn yet: the
tool of a genesis draws the network, and derives the keys for it.

Nothing else is a key file. A member that is not one of these four, a seed
that is not 32 bytes, a network other than the one the file is read for,
or an address that is not one of the network it names is refused, and the
refusal says which. The file is measured before it is decoded, as a
node measures a text it receives (kern.nesting).

A key file is written once: `write` never writes over a file that exists,
unless its caller says it replaces it, and gives the file to its owner
alone to read. What it writes is on the disk when it returns: the file is
synced before it is closed, and the directory that holds it once the file
has its name, as the signing journal of a node does (kern.signing_journal).
A rotation sends its transaction after the key file of its new seed is
written: a machine that stops then still has that file. The seed is in
clear text, as the note says of every seed (section 3.3).
"""

from __future__ import annotations

import errno
import json
import os
import re
from pathlib import Path
from typing import NamedTuple, Optional, Tuple, Union

from . import keys
from .nesting import MAX_JSON_DEPTH, json_depth

# The version of the derivation a key file of structure version 1 is made with (note, section 3.2).
DERIVATION = "KERN-KEY-DERIVATION-V2"
MEMBERS = ("address", "derivation", "network_id", "seed_hex")
# What a key file held before structure version 1, which nothing reads any more, and what its owner does with it.
EARLIER_MEMBERS = ("address", "public_key", "seed_hex")
FROM_AN_EARLIER_ONE = (". An earlier version of Kern wrote it: `python scripts/generate_keys.py --from-seed SEED_HEX "
                       "--genesis GENESIS_FILE --out NEW_FILE` writes the key file of its seed on the network of that "
                       "genesis, where its address is another one")

_HEX = re.compile(r"[0-9a-fA-F]*").fullmatch
_LOWER_HEX = re.compile(r"[0-9a-f]*").fullmatch

PathLike = Union[str, "os.PathLike[str]"]


class Refused(ValueError):
    """What is not a key file, and why: the refusal names the file."""


class KeyFile(NamedTuple):
    """What a key file holds: the seed, and the network and the address
    it names, or None for a file that holds a seed alone."""

    seed: bytes
    network_id: Optional[bytes]
    address: Optional[str]


def contents(seed: bytes, network_id: bytes, address: Optional[str] = None) -> dict:
    """The object a key file holds for a seed on a network: `address` is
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
    """Writes the key file of a seed on a network, for its owner alone to
    read, and returns the address it names; without a network, the key
    file of the seed alone, which names no address. A file that exists is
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
    except OSError as exc:
        raise Refused(f"{path} cannot be written: {exc.strerror}") from None
    return held.get("address")


def load(path: PathLike) -> KeyFile:
    """What a key file holds, once its form is checked. Raises OSError when
    it cannot be read, and Refused when it is not a key file."""
    data = Path(path).read_bytes()
    if json_depth(data) > MAX_JSON_DEPTH:
        raise Refused(f"{path} nests arrays and objects more than {MAX_JSON_DEPTH} deep")
    try:
        held = json.loads(data.decode("utf-8"))
    except ValueError:
        raise Refused(f"{path} is not JSON") from None
    if not isinstance(held, dict) or "seed_hex" not in held:
        raise Refused(f"{path} holds no `seed_hex` in text")
    unknown = sorted(set(held) - set(MEMBERS))
    if unknown:
        raise Refused(f"{path} holds a member a key file does not have: {', '.join(unknown)}"
                      + (FROM_AN_EARLIER_ONE if set(held) == set(EARLIER_MEMBERS) else ""))
    seed = held["seed_hex"]
    if not isinstance(seed, str) or len(seed) != 2 * keys.SEED_BYTES or not _HEX(seed):
        raise Refused(f"{path} holds no seed_hex of {2 * keys.SEED_BYTES} hexadecimal characters")
    if set(held) == {"seed_hex"}:
        return KeyFile(bytes.fromhex(seed), None, None)
    if "network_id" not in held:
        raise Refused(f"{path} holds an address without the network_id it is of")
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
    return KeyFile(bytes.fromhex(seed), network_id, address)


def identity(path: PathLike, network_id: bytes) -> Tuple[keys.Keypair, str]:
    """The identity a key file gives on a network, and the address of the
    account it signs for. Raises OSError when the file cannot be read, and
    Refused when it is not a key file, or one of another network."""
    held = load(path)
    if held.network_id is not None and held.network_id != network_id:
        raise Refused(f"{path} is a key file of the network {held.network_id.hex()}, not of {network_id.hex()}")
    pair = keys.Keypair(held.seed, network_id)
    return pair, held.address if held.address is not None else pair.address
