#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern-wallet: minimal Kern wallet CLI.
====================================

A reference CLI that builds, signs and injects the transactions of
structure version 1 (docs/api-stability.md, section 9.5), and queries the
state of a node. Intended for developers, delegators, validators and the
guardians of a treasury, and as a self-documenting example of the RPC.

Usage:
    kern-wallet keygen --out KEY.json --backup-out BACKUP.json (--network-id HEX | --genesis GENESIS.json)
    kern-wallet inspect KEY.json
    kern-wallet balance KEY.json|ADDRESS
    kern-wallet head
    kern-wallet validators
    kern-wallet governance
    kern-wallet transfer KEY.json --to ADDR --amount KRN
    kern-wallet delegate KEY.json --validator ADDR --amount KRN
    kern-wallet undelegate KEY.json
    kern-wallet vote KEY.json --proposal PID --track protocol|treasury --vote yes|no|abstain
    kern-wallet slash KEY.json --proposal PID --equivocator ADDR
    kern-wallet rotate_key KEY.json --new-out NEW.json --new-backup-out NEW-BACKUP.json
    kern-wallet release_payment KEY.json --proposal PID
    kern-wallet cancel_payment KEY.json --proposal PID

    Every command that signs takes [--fee MUKRN] [--max-fee MUKRN] [--gas-limit N] [--yes].

Environment:
    KERN_RPC      RPC endpoint URL (default: http://127.0.0.1:8732)

An account has two seeds, and a file for each (kern.keyfile). KEY.json is
the signing file: the seed that signs every day, the public part of the
backup key, the network identifier it was made for, the version of the
derivation and the address of the account. The backup file holds the
backup seed: no command here signs with it, and it stays off this machine.
`keygen` writes the two, neither over a file that exists. The key file of
one seed, whose seed gives both keys, still signs; `rotate_key` passes its
account to two seeds. The network of the key file is the reference
(note, section 3.1): before it signs, the wallet asks the node for the
identifier of its network, and signs nothing when the two differ. No key
is derived from a value the node gives.

What a transaction is: its kind, its sender, its nonce, its fee, its gas
limit, the name of the chain, the fields of its kind and its signature, in
the context `kern.tx`. The first transaction of an account carries its two
keys, the public key and the backup key, whose hash is its address: the
wallet asks the node whether its registry holds a key of the address at
the next level (`/chain/nonce`). A `rotate_key` carries the second
signature of the new key, in the context `kern.rotate` (note, section 6.4).
The body of an injection is the canonical JSON of the transaction.

The fee a command pays, unless `--fee` gives another, is the floor of the
state the node reads (`/chain/governance`): `fee_floor_base` and
`fee_floor_per_byte` times the size of the transaction, its witness
included (section 9.5), counted with the longest signature there is, so
that the fee pays the floor whatever the length of the signature. A floor
that is off asks for nothing. The node says that floor, and a node can say
any floor its state allows: a fee found this way that is above `--max-fee`,
1 KRN unless another bound is given, is not paid. The wallet then signs
nothing, even with `--yes`, and says so; a fee given by `--fee` is paid as
it is.

`rotate_key` draws two new seeds and writes their two files first, for the
account it rotates, never over a file that exists; then it signs the
rotation with the key it replaces and with the key it brings. Once the
rotation is in a block, the new signing file alone signs for the account;
its new backup key waits, and until then the backup key before it is the
one of the account: what holds its seed is kept until that wait is over.
When the rotation is not sent, or the node refuses it, the new files stay
and sign for nothing: the command says so, and how to try again. When
nothing says whether the node took it, the command says to keep them all.

`release_payment` and `cancel_payment` are the transactions of a guardian
of the treasury: the first releases a payment that passed and waits, the
second, for the first guardian, cancels it (section 9.16).

This CLI is intentionally minimal: no daemon, no key encryption at rest,
no wallet of several keys. It's a learning tool and a reproducible
workflow demonstration. For production wallet use, integrate with a
hardware wallet and encrypt the seed at rest.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import secrets
import sys
import urllib.error
import urllib.request
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Callable, Dict, NoReturn, Optional, Tuple

# Ensure kern package is importable when running from repo
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kern import keyfile, keys, schemas  # noqa: E402
from kern import state as kern_state  # noqa: E402


# Default RPC, overridable via environment
DEFAULT_RPC = "http://127.0.0.1:8732"

# Conversion
MUKRN_PER_KRN = 1_000_000

# The gas limit of a transaction unless a command gives another.
DEFAULT_GAS_LIMIT = 10_000

# The most a fee found from the floor the node says may be unless a command gives another bound: 1 KRN.
DEFAULT_MAX_FEE = 1_000_000

_LOWER_HEX = re.compile(r"[0-9a-f]*").fullmatch


# ---------------------------------------------------------------------------
# RPC helpers
# ---------------------------------------------------------------------------

def die(msg: str) -> NoReturn:
    print(f"ERROR: {msg}", file=sys.stderr)
    sys.exit(1)


def rpc_base() -> str:
    return os.environ.get("KERN_RPC", DEFAULT_RPC).rstrip("/")


def rpc_get(path: str) -> Any:
    """GET a path of the RPC, return its parsed JSON."""
    url = f"{rpc_base()}{path}"
    try:
        with urllib.request.urlopen(url, timeout=10) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as e:
        die(f"RPC error {e.code} from {url}: {e.reason}")
    except (urllib.error.URLError, ConnectionError) as e:
        die(f"RPC unreachable at {url}: {e}")


def rpc_inject(tx: Dict[str, Any], unsent: str = "", in_doubt: str = "") -> str:
    """POST a transaction, as its canonical JSON, and return the identifier
    the node answers with; say what the node refuses. `unsent` is added to
    what is said when the node refuses it, and `in_doubt` when nothing says
    whether the node took it: no answer, or one of a machine before it."""
    url = f"{rpc_base()}/chain/inject_transaction"
    req = urllib.request.Request(url, data=keys.canonical_json(tx), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            answer = json.loads(resp.read())
    except urllib.error.HTTPError as e:
        try:
            said = json.loads(e.read()).get("error", e.reason)
        except ValueError:
            said = e.reason
        if e.code >= 500:
            die(f"no answer of the node on the transaction ({e.code}): {said}{in_doubt}")
        die(f"the node refuses the transaction ({e.code}): {said}{unsent}")
    except (OSError, http.client.HTTPException) as e:
        die(f"RPC unreachable at {url}: {e}{in_doubt}")
    except ValueError:
        answer = None
    tx_hash = answer.get("hash") if isinstance(answer, dict) else None
    if not isinstance(tx_hash, str):
        die(f"Inject responded without a tx hash: {answer}{in_doubt}")
    return tx_hash


# ---------------------------------------------------------------------------
# Key files and networks
# ---------------------------------------------------------------------------

def network_of_genesis(path: str) -> bytes:
    """The network identifier of a genesis file, read as a node reads it
    (section 9.15): the genesis a wallet trusts."""
    try:
        data = Path(path).read_bytes()
    except OSError as e:
        die(f"the genesis file {path} cannot be read: {e.strerror}")
    try:
        held = json.loads(data.decode("utf-8"))
        network_id = bytes.fromhex(held["network_id"])
        kern_state.receive("genesis", data, network_id)
    except (ValueError, KeyError, TypeError, kern_state.Refused) as e:
        die(f"{path} is not a genesis of structure version 1: {e}")
    return network_id


def given_network(text: str) -> bytes:
    if len(text) != 2 * keys.NETWORK_ID_BYTES or not _LOWER_HEX(text):
        die(f"--network-id takes {2 * keys.NETWORK_ID_BYTES} characters of lower-case hexadecimal")
    return bytes.fromhex(text)


def load_key(path: str, read: Callable[[str], Any] = keyfile.load) -> Any:
    """A key file, as kern.keyfile reads it: one that signs, unless `read` is given."""
    try:
        return read(path)
    except FileNotFoundError:
        die(f"Key file not found: {path}")
    except OSError as e:
        die(f"Key file {path} cannot be read: {e.strerror}")
    except keyfile.Refused as e:
        die(f"Key file {e}")


def identity(path: str, genesis: Optional[str] = None) -> Tuple[keys.Keypair, str]:
    """The identity of a key file and the address it signs for, on the
    network it names, or on the network of a genesis for a file that holds
    a seed alone."""
    held = load_key(path)
    network_id = held.network_id
    if genesis is not None:
        trusted = network_of_genesis(genesis)
        if network_id is not None and network_id != trusted:
            die(f"the key file {path} is of the network {network_id.hex()}, and the genesis of {trusted.hex()}")
        network_id = trusted
    if network_id is None:
        die(f"the key file {path} names no network: give the genesis it is for with --genesis")
    try:
        return keyfile.identity(path, network_id)
    except keyfile.Refused as e:
        die(f"Key file {e}")


def node_network() -> Tuple[bytes, str]:
    """The identifier of the network the node runs and the name of its chain."""
    health = rpc_get("/chain/health")
    if not isinstance(health, dict) or not isinstance(health.get("network_id"), str):
        die(f"the node does not say the identifier of its network: {health}")
    return bytes.fromhex(health["network_id"]), str(health.get("chain_id"))


# ---------------------------------------------------------------------------
# Building and signing
# ---------------------------------------------------------------------------

def krn_to_mukrn(text: str) -> int:
    """A KRN amount, possibly fractional, in whole mukrn."""
    try:
        amount = Decimal(text) * MUKRN_PER_KRN
    except InvalidOperation:
        die(f"not an amount of KRN: {text!r}")
    if amount != amount.to_integral_value() or amount < 0:
        die(f"an amount of KRN has six decimals at most, and no sign: {text!r}")
    return int(amount)


def mukrn_to_krn_str(mukrn: int) -> str:
    """Format mukrn as a KRN string with 6 decimal places."""
    return f"{Decimal(mukrn) / MUKRN_PER_KRN:.6f}"


def floor_fee(parameters: Dict[str, Any], tx: Dict[str, Any]) -> int:
    """The least fee that pays the floor of a state for a transaction, its
    witness included, whatever the length of its signatures: the fee is
    part of what is signed, so the floor is reached as a fixed point."""
    if not parameters.get("fee_floor_enabled"):
        return 0
    base, per_byte = parameters["fee_floor_base"], parameters["fee_floor_per_byte"]
    longest = "x" * keys.SIGNATURE_TEXT_MAX_CHARACTERS
    witness = {"signature": longest, **({"second_signature": longest} if tx["kind"] == "rotate_key" else {})}
    fee = base
    while True:
        needed = base + per_byte * schemas.transaction_size({**tx, "fee": fee, **witness})
        if needed <= fee:
            return fee
        fee = needed


def build(args: argparse.Namespace, kind: str, fields: Dict[str, Any],
          newer: Optional[keys.Keypair] = None) -> Tuple[Dict[str, Any], keys.Keypair, str]:
    """The transaction of a command, signed: its sender is the account of
    the key file, on the network of the node once it is the network of the
    key file; its nonce is the next one, and its fee the floor unless one
    is given, within the bound `max_fee`. A `rotate_key` is signed by
    `newer` too."""
    pair, address = identity(args.keyfile, getattr(args, "genesis", None))
    network_id, chain_id = node_network()
    if network_id != pair.network_id:
        die(f"the node runs the network {network_id.hex()}, and the key file {args.keyfile} is of the network "
            f"{pair.network_id.hex()}: nothing is signed")
    nonce = rpc_get(f"/chain/nonce/{address}")
    if not isinstance(nonce, dict) or not isinstance(nonce.get("nonce"), int):
        die(f"the node does not say the nonce of {address}: {nonce}")
    tx: Dict[str, Any] = {"kind": kind, "sender": address, "nonce": nonce["nonce"], "fee": 0,
                          "gas_limit": args.gas_limit, "chain_id": chain_id, **fields}
    if not nonce.get("has_key"):
        if address != pair.address:
            die(f"the key file {args.keyfile} signs for {address}, which has no key in the registry yet: the first "
                "transaction of an account carries the keys whose hash is its address")
        tx["public_key"] = keys.public_key_text(pair.public_key)
        tx["backup_key"] = keys.backup_key_text(pair.backup_key)
    if args.fee is None:
        governance = rpc_get("/chain/governance")
        parameters = governance.get("parameters") if isinstance(governance, dict) else None
        if not isinstance(parameters, dict):
            die(f"the node does not say the parameters of its state: {governance}")
        tx["fee"] = floor_fee(parameters, tx)
        bound = getattr(args, "max_fee", DEFAULT_MAX_FEE)
        if tx["fee"] > bound:
            die(f"the floor of the state the node reads asks a fee of {tx['fee']} mukrn, above the bound of {bound} "
                "mukrn (--max-fee): nothing is signed; a fee given by --fee is paid as it is")
    else:
        tx["fee"] = args.fee
    tx["signature"] = schemas.sign_transaction(pair, tx)
    if newer is not None:
        tx["second_signature"] = schemas.sign_transaction(newer, tx, "kern.rotate")
    try:
        schemas.check("transaction", tx, network_id)
    except schemas.Refused as refusal:
        die(f"not a transaction of structure version 1: {refusal.rule}: {refusal}")
    return tx, pair, address


def confirm_and_inject(args: argparse.Namespace, tx: Dict[str, Any], lines: list, unsent: str = "",
                       in_doubt: str = "") -> None:
    """Show a transaction, ask whether to send it unless `--yes` says so,
    and send it. `unsent` and `in_doubt` are what a command adds when it is
    not sent or not taken, and when nothing says whether it was taken."""
    for line in lines + [f"  From:  {tx['sender']}", f"  Fee:   {tx['fee']} mukrn", f"  Nonce: {tx['nonce']}"]:
        print(line)
    if not args.yes:
        try:
            answer = input("Proceed? [y/N] ")
        except (EOFError, KeyboardInterrupt):
            print()
            die(f"no answer: nothing is sent{unsent}")
        if answer.strip().lower() != "y":
            print(f"Aborted.{unsent}")
            return
    print(f"Injected. Tx hash: {rpc_inject(tx, unsent, in_doubt)}")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def what_becomes_of_a_backup_file(backup: str) -> str:
    """What the holder of a new backup file does with it, and why."""
    return ("IMPORTANT: the backup file is for the day the everyday signature is broken.\n"
            f"Move {backup} off this machine now, and keep it offline, on two media in\n"
            "two places: whoever takes this machine must not find it here. If you lose it,\n"
            "the account has no recourse if the everyday signature is broken.")


def cmd_keygen(args):
    """Draw the two seeds of an account and write their two files for a network."""
    if args.network_id is None and args.genesis is None:
        die("keygen needs the network the key is for: --network-id HEX or --genesis GENESIS.json")
    network_id = network_of_genesis(args.genesis) if args.genesis is not None else given_network(args.network_id)
    # The directory of the backup file is not made: a medium that is not there is refused, and not taken for the disk.
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    try:
        address = keyfile.write_apart(args.out, args.backup_out, secrets.token_bytes(keys.SEED_BYTES),
                                      secrets.token_bytes(keys.SEED_BYTES), network_id)
    except keyfile.Refused as e:
        die(str(e))
    print("Generated the two keys of a new account:")
    print(f"  Address:      {address}")
    print(f"  Network:      {network_id.hex()}")
    print(f"  Signing file: {args.out}  (chmod 600)")
    print(f"  Backup file:  {args.backup_out}  (chmod 600)")
    print()
    print("IMPORTANT: keep a copy of the signing file in a safe place. If you lose its seed,")
    print("nobody can spend the funds at this address.")
    print()
    print(what_becomes_of_a_backup_file(args.backup_out))


def cmd_inspect(args):
    """Print which file of an account a key file is, its address, its
    network and its public keys. The seed of a backup file is checked
    against the backup key it names."""
    if load_key(args.keyfile, keyfile.is_backup):
        kept = load_key(args.keyfile, keyfile.load_backup)
        print("File:       backup file: its seed gives the backup key below. Keep it off the machine that signs")
        print(f"Address:    {kept.address}")
        print(f"Network:    {kept.network_id.hex()}")
        print(f"Backup key: {keys.backup_key_text(kept.backup_key)}")
        return
    pair, address = identity(args.keyfile, args.genesis)
    two = load_key(args.keyfile).backup_key is not None
    print("File:       " + ("signing file" if two else "key file of one seed, which gives both keys: `rotate_key` "
                            "passes the account to two seeds"))
    print(f"Address:    {address}")
    print(f"Network:    {pair.network_id.hex()}")
    print(f"Public key: {keys.public_key_text(pair.public_key)}")
    print(f"Backup key: {keys.backup_key_text(pair.backup_key)}")


def cmd_balance(args):
    """Print the balance and nonce of an address."""
    addr = identity(args.target, args.genesis)[1] if Path(args.target).is_file() else args.target
    bal_data = rpc_get(f"/chain/balance/{addr}")
    nonce_data = rpc_get(f"/chain/nonce/{addr}")
    balance = bal_data.get("balance", 0)
    print(f"Address: {addr}")
    print(f"Balance: {mukrn_to_krn_str(balance)} KRN  ({balance} mukrn)")
    print(f"Nonce:   {nonce_data.get('nonce', 0)}")
    print(f"Key:     {'in the registry' if nonce_data.get('has_key') else 'none yet: the next transaction carries it'}")


def cmd_head(args):
    print(json.dumps(rpc_get("/chain/head"), indent=2))


def cmd_validators(args):
    """List the validators of the next level and their weights."""
    data = rpc_get("/chain/validators")
    if isinstance(data, list):
        for v in data:
            print(f"  {v.get('address')}  weight: {mukrn_to_krn_str(v.get('stake', 0))} KRN")
    else:
        print(json.dumps(data, indent=2))


def cmd_governance(args):
    print(json.dumps(rpc_get("/chain/governance"), indent=2))


def cmd_transfer(args):
    amount = krn_to_mukrn(args.amount)
    tx, _, _ = build(args, "transfer", {"recipient": args.to, "amount": amount})
    confirm_and_inject(args, tx, [f"Sending {args.amount} KRN ({amount} mukrn)", f"  To:    {args.to}"])


def cmd_delegate(args):
    amount = krn_to_mukrn(args.amount)
    tx, _, _ = build(args, "delegate_stake", {"amount": amount, "params": {"validator": args.validator}})
    confirm_and_inject(args, tx, [
        f"Delegating {args.amount} KRN ({amount} mukrn) to {args.validator}",
        "The amount is BONDED: it leaves your spendable balance and is slashed if the validator",
        "misbehaves. Undelegating takes effect after a wait, then an unbonding period starts, and the KRN return to your balance after it."])


def cmd_undelegate(args):
    tx, _, _ = build(args, "undelegate_stake", {})
    confirm_and_inject(args, tx, ["Removing the delegation of this account"])


def cmd_vote(args):
    tx, _, _ = build(args, "governance_vote",
                     {"params": {"track": args.track, "proposal_id": args.proposal, "vote": args.vote}})
    confirm_and_inject(args, tx, [f"Voting {args.vote} on the {args.track} proposal {args.proposal}"])


def cmd_slash(args):
    """Report a validator that voted twice on a protocol proposal.

    Anyone can submit this: the chain judges the record of the vote."""
    tx, _, _ = build(args, "slash_equivocation",
                     {"params": {"proposal_id": args.proposal, "equivocator": args.equivocator}})
    confirm_and_inject(args, tx, ["Submitting slashing evidence:", f"  Proposal:    {args.proposal}",
                                  f"  Equivocator: {args.equivocator}"])


def cmd_rotate_key(args):
    """Rotate the keys of an account: two new seeds, their two files first,
    then the rotation signed by the old key and by the new one. The new
    files stay when the rotation is not sent, or not taken: the command says
    what they are then, and which key file is the one of the account."""
    for option, path in (("--new-out", args.new_out), ("--new-backup-out", args.new_backup_out)):
        if Path(path).exists():
            die(f"{path} exists: a key file is never written over; give another name to {option}")
    pair, address = identity(args.keyfile, args.genesis)
    seed, backup_seed = secrets.token_bytes(keys.SEED_BYTES), secrets.token_bytes(keys.SEED_BYTES)
    newer = keys.Keypair(seed, pair.network_id, keyfile.backup_key_of(backup_seed, pair.network_id))
    fields = {"params": {"new_public_key": keys.public_key_text(newer.public_key),
                         "new_backup_key": keys.backup_key_text(newer.backup_key)}}
    tx, _, _ = build(args, "rotate_key", fields, newer)
    try:
        keyfile.write_apart(args.new_out, args.new_backup_out, seed, backup_seed, pair.network_id, address)
    except keyfile.Refused as e:
        die(str(e))
    before = ("its backup file, which is kept off this machine until that wait is over"
              if load_key(args.keyfile).backup_key is not None else
              f"the seed of {args.keyfile}: keep {args.keyfile} too, off this machine, until that wait is over")
    confirm_and_inject(args, tx, [f"Rotating the key of {address}",
                                  f"  The new signing file: {args.new_out}, for this account",
                                  f"  The new backup file:  {args.new_backup_out}",
                                  "  The new public key is current from the next level; the new backup key",
                                  "  waits the backup_key_delay_blocks of the network (section 9.14). Until then the",
                                  f"  backup key of the account is the one before, of {before}.",
                                  what_becomes_of_a_backup_file(args.new_backup_out)],
                       unsent=f"\n  {args.new_out} and {args.new_backup_out} stay, and sign for nothing: "
                              f"{args.keyfile} is still the key file of the account.\n  To try again, delete the two, "
                              "or give other names to --new-out and --new-backup-out.",
                       in_doubt=f"\n  The node may have taken the rotation: keep every key file. While the nonce of "
                                f"the account is {tx['nonce']} (`balance`), the rotation is in no block, and "
                                f"{args.keyfile} is the key file of the account.")


def cmd_release_payment(args):
    tx, _, _ = build(args, "release_payment", {"params": {"proposal_id": args.proposal}})
    confirm_and_inject(args, tx, [f"Releasing the payment of the treasury proposal {args.proposal}"])


def cmd_cancel_payment(args):
    tx, _, _ = build(args, "cancel_payment", {"params": {"proposal_id": args.proposal}})
    confirm_and_inject(args, tx, [f"Cancelling the payment of the treasury proposal {args.proposal}"])


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def _whole(text: str) -> int:
    if not re.fullmatch(r"0|[1-9][0-9]*", text):
        raise argparse.ArgumentTypeError(f"not a whole number of mukrn: {text!r}")
    return int(text)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="kern-wallet",
        description="Minimal Kern wallet CLI. Build, sign, and inject transactions of structure version 1.",
        epilog="Set KERN_RPC environment variable to override RPC endpoint (default: http://127.0.0.1:8732).",
    )
    sub = p.add_subparsers(dest="command", required=True)

    pk = sub.add_parser("keygen", help="Generate the two keys of a new account for a network")
    pk.add_argument("--out", required=True, help="The signing file to write, for the machine that signs")
    pk.add_argument("--backup-out", required=True,
                    help="The backup file to write, which must leave this machine: on a removable medium if you can")
    pk.add_argument("--network-id", help="The identifier of the network, 64 characters of hexadecimal")
    pk.add_argument("--genesis", help="The genesis of the network, whose identifier the key is for")
    pk.set_defaults(func=cmd_keygen)

    def keyed(name: str, text: str) -> argparse.ArgumentParser:
        command = sub.add_parser(name, help=text)
        command.add_argument("keyfile", help="Signing file of the account")
        command.add_argument("--genesis", help="The genesis whose network a key file that holds a seed alone is for")
        return command

    pi = keyed("inspect", "Print which file a key file is, its address, its network and its public keys")
    pi.set_defaults(func=cmd_inspect)

    pb = sub.add_parser("balance", help="Show balance and nonce for an address or keyfile")
    pb.add_argument("target", help="Either a keyfile path or a kn1... address")
    pb.add_argument("--genesis", help="The genesis whose network a key file that holds a seed alone is for")
    pb.set_defaults(func=cmd_balance)

    sub.add_parser("head", help="Show current chain head").set_defaults(func=cmd_head)
    sub.add_parser("validators", help="List the validators of the next level").set_defaults(func=cmd_validators)
    sub.add_parser("governance", help="Show current governance state").set_defaults(func=cmd_governance)

    def signing(name: str, text: str) -> argparse.ArgumentParser:
        command = keyed(name, text)
        command.add_argument("--fee", type=_whole, default=None,
                             help="Fee in mukrn (default: the fee floor of the state the node reads)")
        command.add_argument("--max-fee", type=_whole, default=DEFAULT_MAX_FEE,
                             help=f"The most a fee found from the floor may be, in mukrn (default: {DEFAULT_MAX_FEE})")
        command.add_argument("--gas-limit", type=_whole, default=DEFAULT_GAS_LIMIT,
                             help=f"Gas limit (default: {DEFAULT_GAS_LIMIT})")
        command.add_argument("--yes", "-y", action="store_true", help="Skip confirmation prompt")
        return command

    pt = signing("transfer", "Send KRN to another address")
    pt.add_argument("--to", required=True, help="Recipient kn1... address")
    pt.add_argument("--amount", required=True, help="KRN amount (fractional allowed)")
    pt.set_defaults(func=cmd_transfer)

    pd = signing("delegate", "Bond KRN to a validator")
    pd.add_argument("--validator", required=True, help="Validator kn1... address")
    pd.add_argument("--amount", required=True, help="KRN to bond (decimal)")
    pd.set_defaults(func=cmd_delegate)

    signing("undelegate", "Stop delegating to any validator").set_defaults(func=cmd_undelegate)

    pvg = signing("vote", "Cast a governance vote (validators only)")
    pvg.add_argument("--proposal", required=True, help="Proposal ID")
    pvg.add_argument("--track", required=True, choices=["protocol", "treasury"])
    pvg.add_argument("--vote", required=True, choices=["yes", "no", "abstain"])
    pvg.set_defaults(func=cmd_vote)

    psl = signing("slash", "Report a validator that voted twice on a protocol proposal")
    psl.add_argument("--proposal", required=True, help="The protocol proposal the validator voted twice on")
    psl.add_argument("--equivocator", required=True, help="The misbehaving validator's kn1... address")
    psl.set_defaults(func=cmd_slash)

    pr = signing("rotate_key", "Replace the keys of an account by those of two new seeds")
    pr.add_argument("--new-out", required=True, help="The signing file to write, for the machine that signs")
    pr.add_argument("--new-backup-out", required=True,
                    help="The backup file to write, which must leave this machine: on a removable medium if you can")
    pr.set_defaults(func=cmd_rotate_key)

    prp = signing("release_payment", "Release a payment of the treasury that passed (a guardian)")
    prp.add_argument("--proposal", required=True, help="The treasury proposal whose payment is released")
    prp.set_defaults(func=cmd_release_payment)

    pcp = signing("cancel_payment", "Cancel a payment of the treasury that passed (the first guardian)")
    pcp.add_argument("--proposal", required=True, help="The treasury proposal whose payment is cancelled")
    pcp.set_defaults(func=cmd_cancel_payment)

    return p


def main(argv: Optional[list] = None) -> None:
    parser = build_parser()
    args = parser.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
