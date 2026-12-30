#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Send a transfer to a running Kern node.

The transfer is the one of the wallet, scripts/kern_wallet.py: signed by
the identity of a key file (kern.keyfile) for the network it names, or for
the network of `--genesis` when it holds a seed alone, which the node must
run, and with the fee floor of the state the node reads
unless a fee is given. A fee found from the floor that is above `--max-fee`,
1 KRN unless another bound is given, is not paid: nothing is sent.

Usage:

    python scripts/send_transfer.py \\
        --rpc http://localhost:8732 \\
        --key keys/baker1.json \\
        --to kn1V... \\
        --amount 1000000
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import kern_wallet  # noqa: E402


def main() -> int:
    p = argparse.ArgumentParser()
    p.add_argument("--rpc", default="http://localhost:8732")
    p.add_argument("--key", required=True)
    p.add_argument("--genesis", help="The genesis whose network a key file that holds a seed alone is for")
    p.add_argument("--to", required=True)
    p.add_argument("--amount", type=int, required=True, help="In mukrn (1 KRN = 1_000_000 mukrn).")
    p.add_argument("--fee", type=int, default=None, help="In mukrn (default: the fee floor of the state).")
    p.add_argument("--max-fee", type=int, default=kern_wallet.DEFAULT_MAX_FEE,
                   help=f"The most a fee found from the floor may be, in mukrn "
                        f"(default: {kern_wallet.DEFAULT_MAX_FEE}).")
    args = p.parse_args()

    os.environ["KERN_RPC"] = args.rpc
    given = argparse.Namespace(keyfile=args.key, genesis=args.genesis, fee=args.fee, max_fee=args.max_fee,
                               gas_limit=kern_wallet.DEFAULT_GAS_LIMIT)
    tx, _, _ = kern_wallet.build(given, "transfer", {"recipient": args.to, "amount": args.amount})
    print(f"Injected transaction: {kern_wallet.rpc_inject(tx)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
