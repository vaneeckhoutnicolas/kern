#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Generate a Kern key file of structure version 1 and write it to disk.

The key file is the one of kern.keyfile, for one network:

    {
        "address":    "kn1V...",
        "derivation": "KERN-KEY-DERIVATION-V2",
        "network_id": "<64 hex chars>",
        "seed_hex":   "<64 hex chars>"
    }

A seed gives one identity on each network (docs/hybrid-signatures.md,
section 3.2): the network is given by its identifier or by its genesis.
Without one, the file holds the seed alone, for a network whose identifier
is not drawn yet: scripts/genesis_v1.py draws it and derives the keys of
the seed for it, and a node reads the seed on the network of its genesis.
The seed is the *private* material. Store the resulting file securely;
anyone with the seed can sign transactions for this account.

    python scripts/generate_keys.py --out KEY.json [--network-id HEX | --genesis GENESIS.json]
        [--from-seed HEX] [--force]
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
from kern_wallet import given_network, network_of_genesis  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True, help="Path to write the keyfile.")
    network = p.add_mutually_exclusive_group()
    network.add_argument("--network-id", help="The identifier of the network, 64 characters of hexadecimal.")
    network.add_argument("--genesis", help="The genesis of the network the key is for.")
    p.add_argument("--from-seed", help="Hex-encoded 32-byte seed (otherwise random).")
    p.add_argument("--force", action="store_true", help="Overwrite if file exists.")
    args = p.parse_args()

    if os.path.exists(args.out) and not args.force:
        print(f"refusing to overwrite {args.out} (use --force)", file=sys.stderr)
        return 1
    network_id = (network_of_genesis(args.genesis) if args.genesis else
                  given_network(args.network_id) if args.network_id else None)
    if args.from_seed:
        seed = bytes.fromhex(args.from_seed)
        if len(seed) != keys.SEED_BYTES:
            print(f"a seed is {keys.SEED_BYTES} bytes, not {len(seed)}", file=sys.stderr)
            return 1
    else:
        seed = secrets.token_bytes(keys.SEED_BYTES)
    os.makedirs(os.path.dirname(args.out) or ".", exist_ok=True)
    address = keyfile.write(args.out, seed, network_id, replace=args.force)
    print(f"Wrote keyfile: {args.out}")
    if network_id is None:
        print("  A seed alone: its keys and its address are derived on the network of a genesis")
        return 0
    print(f"  Address:    {address}")
    print(f"  Network:    {network_id.hex()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
