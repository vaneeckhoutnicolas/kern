#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Generate the two key files of a Kern account of structure version 1.

An account has two seeds, drawn apart, and a file for each (kern.keyfile),
for one network:

- `--out`, the signing file: the seed that signs every day, and the public
  part of the backup key. It goes on the machine that signs;
- `--backup-out`, the backup file: the backup seed and its public key. It
  leaves that machine, and is kept offline.

A seed gives one key on each network (docs/hybrid-signatures.md, section
3.2): the network is given by its identifier or by its genesis. For a
network whose genesis is not written yet, its identifier is drawn first
(docs/running-a-node.md). A seed is *private* material, in clear text:
anyone with the first one signs for this account, and anyone with the
second one signs for it the day the everyday signature is broken. Neither
file is written over a file that exists, and no seed is printed.

Both seeds are drawn here, and none is taken from the command line. A chain
records a public key for one account alone: an account made from the seed
of another one, with a new backup seed, would have another address, and no
transaction of it would be taken once the first account has sent one. An
account of one seed passes to two by a rotation, `kern_wallet.py rotate_key`,
which keeps its address.

    python scripts/generate_keys.py --out KEY.json --backup-out BACKUP.json
        (--network-id HEX | --genesis GENESIS.json)
"""
from __future__ import annotations

import argparse
import os
import secrets
import sys
from pathlib import Path

# Allow running from the repo root without installing the package.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from kern import keyfile, keys  # noqa: E402
from kern_wallet import given_network, network_of_genesis, what_becomes_of_a_backup_file  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True, help="The signing file to write, for the machine that signs.")
    p.add_argument("--backup-out", required=True,
                   help="The backup file to write, which must leave this machine: on a removable medium if you can.")
    network = p.add_mutually_exclusive_group(required=True)
    network.add_argument("--network-id", help="The identifier of the network, 64 characters of hexadecimal.")
    network.add_argument("--genesis", help="The genesis of the network the key is for.")
    args = p.parse_args()

    network_id = network_of_genesis(args.genesis) if args.genesis else given_network(args.network_id)
    # The directory of the backup file is not made: a medium that is not there is refused, and not taken for the disk.
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    try:
        address = keyfile.write_apart(args.out, args.backup_out, secrets.token_bytes(keys.SEED_BYTES),
                                      secrets.token_bytes(keys.SEED_BYTES), network_id)
    except keyfile.Refused as refusal:
        print(refusal, file=sys.stderr)
        return 1
    print(f"Wrote the signing file: {args.out}")
    print(f"Wrote the backup file:  {args.backup_out}")
    print(f"  Address:    {address}")
    print(f"  Network:    {network_id.hex()}")
    print()
    print(what_becomes_of_a_backup_file(args.backup_out))
    return 0


if __name__ == "__main__":
    sys.exit(main())
