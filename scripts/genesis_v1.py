# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Writes a genesis of structure version 1 (docs/api-stability.md, section 9.15).

A genesis is the first state of a network and four values that are not in
the state. The first state is given, not computed: every balance, every
parameter and every constant is written in it. This program builds one in
the order the note asks for, since every key and every address of a network
are of its identifier:

1. the network identifier, drawn here from the generator of the operating
   system, 32 bytes (note, section 3.1), unless it is given;
2. for that network, the two keys of each validator: the one of every day,
   derived from the seed of its signing file, and the public backup key
   that file names (note, section 3.2);
3. the addresses of the funded accounts and of the guardians: addresses of
   that network, given, or derived here from the seed of their holder; and
   the address of the treasury, which nobody holds a key for, given, or
   made on that network from the hash it holds;
4. the first state with its nine parameters and its twenty seven constants,
   checked by kern.state: its schema on the network it names, and the keys
   that no signature could be verified with (note, section 4.5, rule 4);
5. the hash of the block of level 0, which two operators compare.

The file it writes is the canonical JSON of the genesis, which a node reads
as it receives a text: one genesis is one sequence of bytes.

Every value a network fixes at its genesis is an argument, and the
program has no value of its own for any but six: the moment the network
starts, the name of the chain, the function of the state root, eight of
the parameters, twenty one of the twenty seven constants, the validators, the
guardians and the treasury. Without one it writes nothing and says what is
missing. The wait of a backup key, `backup_key_delay_blocks`, takes the
value of the note, 1,209,600 levels, about fourteen days at one level per
second, unless a run gives another: a network of tests can take fewer
(note, section 6.4; docs/api-stability.md, section 9.12). So does the time
a declaration counts, `declaration_blocks`. How far behind its clock a
validator lets a first proposal be dated, `behind_seconds`, is 30 seconds
unless a run gives another (section 9.7). The base length of a round of
the instance of the emergency, `emergency_round_ms`, has no value here: a
network fixes its own at its genesis, by its number of validators. How
many creations and how many calls of a contract a block holds at most,
`creations_per_block` and `calls_per_block`, are 1 and 1 unless a run
gives others: what judging the heaviest block found at these bounds costs
a node is measured (sections 9.12 and 9.18). The program says of a value
above them that it is. How many bytes they add to the contracts of the
state at most, `contract_bytes_per_block`, is 81,920 unless a run gives
another: the bytes of a contract of 65,536 bytes of ordinary code, with its
storage and its first call.
The fee floor is on: only `--fee-floor-off-on-a-network-nobody-else-joins`
turns it off, for a network that nobody else joins. Its two values are
arguments, and one of them at least is above 0 where it is on: a floor of
0 and 0 refuses no fee.

A network that holds value says so by `--holds-value`, which writes the
member `holds_value` of its genesis (docs/api-stability.md, section
9.15). Such a genesis is refused when a key file it reads holds a seed
that the repository publishes, whoever reads the repository holding the
keys of those seeds, or a seed that gives the backup key too, which a node
of such a network does not start with, and when the node would refuse to start from it
(kern.node.check_genesis_safety): its fee floor off or of 0, its backup keys
waiting fewer levels than the note asks, a `report_window_blocks` under
86,400, a `weight_period_blocks` above 2,419,200, a `behind_seconds` under 10
or above 300, a `creations_per_block` or a `calls_per_block` above 1, a
`contract_bytes_per_block` above 81,920, an `epoch_blocks` under 14,400, a
`protocol_bond` or a `treasury_bond` of 0, or
a validator, a funded account or a guardian made from those of the seeds it
looks for.
A genesis whose chain names a main network, its `chain_id` holding
`mainnet`, is refused without `--holds-value`. A network of tests leaves
it out, and may use short waits and public seeds on purpose.

Nothing secret is written. A seed is read from a key file (kern.keyfile):
the signing file of an account, which names its network, read on that
network only, and gives the public part of the backup key; the backup seed
is not in it, and the program refuses a backup file. A key file of one
seed, whose seed gives both keys, is read for a network of tests, and
refused for one that holds value. The seed goes no further than the keys
derived from it: the genesis holds addresses, public keys and backup keys,
and the program says where it wrote, the network, what the first state
holds and the hash of the block of level 0. A key file that signs
for another address than the one of its own keys, the key file of a
rotated key, is refused: a genesis records the first keys of an account.

    python scripts/genesis_v1.py --out PATH --timestamp SECONDS --chain-id NAME
        --state-root-function json|trie [--network-id HEX]
        --validator KEYFILE STAKE ...
        (--guardian ADDRESS | --guardian-key KEYFILE) ...
        [--fund ADDRESS AMOUNT | --fund-key KEYFILE AMOUNT] ...
        (--treasury ADDRESS | --treasury-hash HEX)
        --fee-floor-base N --fee-floor-per-byte N [--fee-floor-off-on-a-network-nobody-else-joins]
        --i-min-ppm N --i-max-ppm N ... one argument for each parameter and each constant
        [--backup-key-delay-blocks N] [--declaration-blocks N] [--behind-seconds N]
        [--creations-per-block N] [--calls-per-block N] [--contract-bytes-per-block N] [--holds-value]

An address is an address of one network: an address given asks for the
identifier of that network, `--network-id`. A run that is given none draws
one, and derives every address it writes.

tests/chain_v1.py builds the first states of the tests and their genesis
with `first_state` and `genesis` here: there is one builder of a genesis.
Nothing in the node uses the program.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import sys
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence, TextIO

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kern import continuity, emergency, keyfile, keys  # noqa: E402
from kern import state as kern_state  # noqa: E402
from kern.node import (MEASURED_CALLS_PER_BLOCK, MEASURED_CREATIONS_PER_BLOCK,  # noqa: E402
                       MOST_CONTRACT_BYTES_PER_BLOCK, NOTE_BACKUP_KEY_DELAY_BLOCKS, GenesisRefused,
                       check_genesis_safety, public_seeds)

# The nine parameters and the twenty seven constants of a state, in the order of their tables (section 9.12). A run
# gives all of them, but the switch of the fee floor and the six constants below.
PARAMETERS = tuple(name for name, _, _ in kern_state.STATE_PARAMETERS.fields)       # type: ignore[attr-defined]
CONSTANTS = tuple(name for name, _, _ in kern_state.CONSTANTS.fields)               # type: ignore[attr-defined]
GIVEN_PARAMETERS = tuple(name for name in PARAMETERS if name != "fee_floor_enabled")
OFF = "fee_floor_off_on_a_network_nobody_else_joins"
# The time a declaration that a block holds counts in the thresholds of a departure, by default.
DEFAULT_DECLARATION_BLOCKS = 1_209_600
# How far behind its clock a validator lets the block of a first proposal be dated, by default (section 9.7).
DEFAULT_BEHIND_SECONDS = 30
# The constants a run may leave out, with the value they then take. How many creations and how many calls of a
# contract a block holds at most is by default what the node measures them at, and how many bytes they add to the
# contracts of the state at most what the node lets a network that holds value have (section 9.18).
DEFAULTS = {"backup_key_delay_blocks": NOTE_BACKUP_KEY_DELAY_BLOCKS, "declaration_blocks": DEFAULT_DECLARATION_BLOCKS,
            "behind_seconds": DEFAULT_BEHIND_SECONDS, "creations_per_block": MEASURED_CREATIONS_PER_BLOCK,
            "calls_per_block": MEASURED_CALLS_PER_BLOCK,
            "contract_bytes_per_block": MOST_CONTRACT_BYTES_PER_BLOCK}

Validator = tuple[bytes, bytes, int]                 # its public key, its backup key, its stake
# The seed of the draws of the proposers of the first epoch of a network, 48 bytes of zeros, as the bits that the next
# seed is made of: each block writes one of them, and the first block that ends an epoch makes the seed of them (section
# 9.16, step 9).
FIRST_DRAW_SEED = kern_state.FIRST_DRAW_SEED


class Refused(ValueError):
    """What the program does not build, and why."""


def draw_network_id() -> bytes:
    """The identifier of a new network: 32 bytes from the generator of the
    operating system (note, section 3.1)."""
    return secrets.token_bytes(keys.NETWORK_ID_BYTES)


def first_state(network_id: bytes, chain_id: str, state_root_function: str, treasury: str,
                guardians: Sequence[str], validators: Sequence[Validator], funded: Mapping[str, int],
                parameters: Mapping[str, Any], constants: Mapping[str, int]) -> dict:
    """The first state of a network (sections 9.12 and 9.15), as it is
    given: the validators in their order, each with its stake and its two
    keys from level 0, under the address their hash is; `consensus_set`,
    which is `validators`, the weights of the period before, which are the
    same, `previous_consensus_set`, and those of the draws, `draw_weights`,
    which are too, and the seed of the draws, FIRST_DRAW_SEED, until
    the first epoch ends, with `draw_bits`, in which no block has written;
    the funded accounts, which have no key; the
    treasury and the guardians; the parameters and the constants. Nobody
    has sent anything: every other table is empty, and `total_supply` is
    what the balances and the stakes add up to.

    It judges nothing, so that a test can build what a rule refuses as
    well as what it accepts: `build` is what checks."""
    listed = [{"address": keys.account_address(network_id, public_key, backup_key), "stake": stake}
              for public_key, backup_key, stake in validators]
    return {
        "level": 0, "chain_id": chain_id, "state_root_function": state_root_function,
        "total_supply": sum(funded.values()) + sum(stake for _, _, stake in validators),
        "treasury_address": treasury, "guardians": list(guardians),
        "balances": dict(funded), "nonces": {}, "contracts": {},
        "keys": {entry["address"]: [{"from": 0, "public_key": keys.public_key_text(public_key),
                                     "backup_key": keys.backup_key_text(backup_key)}]
                 for entry, (public_key, backup_key, _) in zip(listed, validators)},
        "validators": listed, "consensus_set": [dict(entry) for entry in listed],
        "previous_consensus_set": [dict(entry) for entry in listed], "draw_seed": FIRST_DRAW_SEED,
        "draw_bits": FIRST_DRAW_SEED,
        "draw_weights": [dict(entry) for entry in listed],
        "delegations": {}, "delegation_unbonding": [], "attestations": {}, "consensus_slashes": [],
        "pending_slashes": [], "governance": {"protocol": [], "treasury": []},
        "parameters": dict(parameters), "constants": dict(constants),
        "emergency": emergency.first_record(), "regimes": continuity.first_regimes(),
        "schemes": continuity.first_schemes(),
    }


def genesis(network_id: bytes, timestamp: int, state: Mapping[str, Any], holds_value: bool = False) -> dict:
    """The genesis of a first state (section 9.15): the structure version,
    the signature scheme, the network and the moment it starts, which no
    state holds, and `holds_value` for a network that holds value.
    kern.state computes the block of level 0 from it."""
    value = {"version": 1, "scheme": 1, "network_id": network_id.hex(), "timestamp": timestamp, "state": state}
    if holds_value:
        value["holds_value"] = True
    return value


def check(value: Mapping[str, Any]) -> None:
    """Raises Refused unless a genesis is one a node could start from: of
    its schema on the network it names (sections 9.12 to 9.15), and with no
    key that no signature could be verified with, which a node looks for
    before it starts (note, section 4.5, rule 4)."""
    try:
        kern_state.check("genesis", value, bytes.fromhex(str(value["network_id"])))
    except kern_state.Refused as refusal:
        raise Refused(f"not a genesis: {refusal}") from None
    unusable = kern_state.unusable_keys(value["state"])
    if unusable:
        raise Refused(f"a key no signature could be verified with, at {', '.join(unusable)}")


def _all_named(table: str, given: Mapping[str, Any], names: Sequence[str]) -> None:
    """Every value of a table is given, and nothing else: the program has none of its own."""
    missing, unknown = [name for name in names if name not in given], sorted(set(given) - set(names))
    if missing:
        raise Refused(f"no value for {', '.join(missing)}: the {table} of a genesis are all given")
    if unknown:
        raise Refused(f"not one of the {table} a run gives: {', '.join(unknown)}")


def build(network_id: bytes, timestamp: int, chain_id: str, state_root_function: str, treasury: str,
          guardians: Sequence[str], validators: Sequence[Validator], funded: Sequence[tuple[str, int]],
          parameters: Mapping[str, Any], constants: Mapping[str, int],
          fee_floor_off_on_a_network_nobody_else_joins: bool = False, holds_value: bool = False) -> dict:
    """The genesis these values give, once it is checked: Refused
    otherwise. `parameters` holds the eight parameters but the switch of
    the fee floor, which is on unless the argument that follows the
    constants turns it off; `constants` the twenty seven constants. An account
    is funded once. What a network that holds value refuses is looked at by
    the command line, which reads the key files."""
    _all_named("parameters", parameters, GIVEN_PARAMETERS)
    _all_named("constants", constants, CONSTANTS)
    balances: dict[str, int] = {}
    for holder, amount in funded:
        if holder in balances:
            raise Refused(f"the account {holder} is funded twice")
        balances[holder] = amount
    if not fee_floor_off_on_a_network_nobody_else_joins and \
            parameters["fee_floor_base"] == parameters["fee_floor_per_byte"] == 0:
        raise Refused("a fee floor of 0 mukrn and 0 per byte refuses no fee: give one of --fee-floor-base and "
                      f"--fee-floor-per-byte above 0, or --{OFF.replace('_', '-')} on such a network")
    switched = {**parameters, "fee_floor_enabled": not fee_floor_off_on_a_network_nobody_else_joins}
    value = genesis(network_id, timestamp, first_state(
        network_id, chain_id, state_root_function, treasury, guardians, validators, balances,
        {name: switched[name] for name in PARAMETERS}, {name: constants[name] for name in CONSTANTS}), holds_value)
    check(value)
    return value


# ---------------------------------------------------------------------------
# The command line
# ---------------------------------------------------------------------------

_LOWER_HEX = re.compile(r"[0-9a-f]*").fullmatch
_DIGITS = re.compile(r"0|[1-9][0-9]*").fullmatch     # ASCII digits, and no zero in front


def _hex(text: str, size: int, option: str) -> bytes:
    """The bytes a text of lower-case hexadecimal gives: two characters for each of `size` bytes."""
    if len(text) != 2 * size or not _LOWER_HEX(text):
        raise Refused(f"{option} takes {2 * size} characters of lower-case hexadecimal, {size} bytes")
    return bytes.fromhex(text)


def _number(text: str, what: str = "the value") -> int:
    """A number of the command line, written as a number is written in a
    text of section 9.2: decimal digits of ASCII, with no sign, no space,
    no separator and no zero in front. One number has one text: a stake,
    an amount, the moment of the network, a parameter and a constant
    alike. Raises ArgumentTypeError, which argparse says as it is."""
    if not _DIGITS(text):
        raise argparse.ArgumentTypeError(f"{what} {text!r} is not a whole number written in decimal digits, "
                                         "with no zero in front")
    try:
        return int(text)
    except ValueError:                                 # more digits than the interpreter turns into a number
        raise argparse.ArgumentTypeError(f"{what} of {len(text)} digits is beyond any number a genesis holds") from None


def _whole(text: str, what: str) -> int:
    """A stake or an amount, which the program reads itself, by the rule of `_number`."""
    try:
        return _number(text, what)
    except argparse.ArgumentTypeError as exc:
        raise Refused(str(exc)) from None


def _key_file(path: str) -> keyfile.KeyFile:
    """What a key file holds (kern.keyfile): a seed, and the network, the
    address and the public backup key it names, if it names them. The file is measured before it
    is decoded, as a node measures a text it receives; what else it holds,
    and the seed, are said nowhere."""
    try:
        return keyfile.load(path)
    except OSError as exc:
        raise Refused(f"the key file {path} cannot be read: {exc.strerror}") from None
    except keyfile.Refused as refusal:
        raise Refused(f"the key file {refusal}") from None


def _refuse_what_a_network_that_holds_value_refuses(value: Mapping[str, Any],
                                                    seeds: Sequence[tuple[str, bytes, bytes]]) -> None:
    """A genesis of a network that holds value is refused when a key file
    it read holds a seed the repository publishes, and when one holds a seed
    that gives the backup key of its account too; such a genesis, and one
    that names a main network, are refused when the node would refuse them
    (kern.node.check_genesis_safety). `seeds` gives the path, the seed and
    the backup key of each key file."""
    if value.get("holds_value") is True:
        published = set(public_seeds())
        held = sorted({path for path, seed, _ in seeds if seed in published})
        if held:
            raise Refused(f"genesis {value['state']['chain_id']!r} holds value, and the key files {', '.join(held)} "
                          "hold public seeds: whoever reads the repository holds their keys")
    try:
        check_genesis_safety(value)
    except GenesisRefused as refusal:
        raise Refused(str(refusal)) from None
    if value.get("holds_value") is True:
        network_id = bytes.fromhex(value["network_id"])
        both = sorted({path for path, seed, backup_key in seeds
                       if keyfile.backup_key_of(seed, network_id) == backup_key})
        if both:
            raise Refused(f"genesis {value['state']['chain_id']!r} holds value, and the key files {', '.join(both)} "
                          "hold one seed for both keys: a node of such a network does not start with one. Make the two "
                          "files of each account with scripts/generate_keys.py")


class _InOrder(argparse.Action):
    """Keeps, in the order of the command line, the values of two options
    that give the same thing in two ways: an address, or a key file."""

    def __init__(self, *args: Any, way: str = "", **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.way = way

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any,
                 option_string: Optional[str] = None) -> None:
        setattr(namespace, self.dest, list(getattr(namespace, self.dest) or []) + [(self.way, option_string, values)])


class _Once(argparse.Action):
    """An option that gives one value: given twice, it is refused, and
    neither value is taken for the other."""

    given = False

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any,
                 option_string: Optional[str] = None) -> None:
        if self.given:
            parser.error(f"argument {option_string}: given twice, and it takes one value")
        self.given = True
        setattr(namespace, self.dest, values)


def arguments() -> argparse.ArgumentParser:
    """The arguments of a run. Every value of the genesis but the network
    identifier is required, and none has a default. An option is read by
    its whole name, and by no beginning of it. One that gives one value is
    given once; the validators, the guardians and the funded accounts are
    given one after the other."""
    parser = argparse.ArgumentParser(description="Writes a genesis of structure version 1 "
                                                 "(docs/api-stability.md, section 9.15).", allow_abbrev=False)
    parser.add_argument("--out", action=_Once, required=True,
                        help="the file to write; a file that exists is never written over")
    parser.add_argument("--network-id", action=_Once,
                        help="the identifier of the network, 64 characters of hexadecimal; drawn here when it is not "
                             "given")
    parser.add_argument("--timestamp", action=_Once, required=True, type=_number,
                        help="the moment the network starts, in seconds")
    parser.add_argument("--chain-id", action=_Once, required=True, help="the name of the chain")
    parser.add_argument("--state-root-function", action=_Once, required=True, choices=("json", "trie"))
    parser.add_argument("--validator", dest="validators", action="append", nargs=2, required=True,
                        metavar=("KEYFILE", "STAKE"), help="a validator, in the order of the genesis")
    parser.add_argument("--guardian", dest="guardians", action=_InOrder, way="address", metavar="ADDRESS",
                        help="a guardian, the first one first")
    parser.add_argument("--guardian-key", dest="guardians", action=_InOrder, way="key file", metavar="KEYFILE",
                        help="a guardian, by the key file of its holder")
    parser.add_argument("--fund", dest="funded", action=_InOrder, way="address", nargs=2,
                        metavar=("ADDRESS", "AMOUNT"), help="an account and what it holds, in mukrn")
    parser.add_argument("--fund-key", dest="funded", action=_InOrder, way="key file", nargs=2,
                        metavar=("KEYFILE", "AMOUNT"), help="the same, by the key file of its holder")
    treasury = parser.add_mutually_exclusive_group(required=True)
    treasury.add_argument("--treasury", action=_Once, metavar="ADDRESS",
                          help="the address of the treasury, which has no key")
    treasury.add_argument("--treasury-hash", action=_Once, metavar="HEX",
                          help="the 48 bytes inside the address of the treasury")
    parser.add_argument("--" + OFF.replace("_", "-"), dest=OFF, action="store_true",
                        help="turns the fee floor off: for a network that nobody else joins")
    parser.add_argument("--holds-value", action="store_true",
                        help="the network holds value, as a main network does: its genesis says so")
    for name in GIVEN_PARAMETERS + CONSTANTS:
        if name in DEFAULTS:
            parser.add_argument("--" + name.replace("_", "-"), dest=name, action=_Once, type=_number, metavar="N",
                                default=DEFAULTS[name], help=f"{DEFAULTS[name]:,} unless a run gives another")
            continue
        parser.add_argument("--" + name.replace("_", "-"), dest=name, action=_Once, required=True, type=_number,
                            metavar="N")
    return parser


def _summary(path: str, value: Mapping[str, Any], data: bytes, drawn: bool) -> list[str]:
    """What the program says once it has written a genesis: nothing a
    genesis does not hold, and nothing secret. A bound of the executions of
    a block that is above the measured value is said to be."""
    first, parameters, constants = value["state"], value["state"]["parameters"], value["state"]["constants"]
    floor = (f"on, {parameters['fee_floor_base']} mukrn and {parameters['fee_floor_per_byte']} per byte"
             if parameters["fee_floor_enabled"] else "off, on a network nobody else joins")
    return [
        f"{path}: {len(data)} bytes, the canonical JSON of a genesis of structure version 1",
        f"network: {value['network_id']}, {'drawn here' if drawn else 'given'}",
        f"first state: {len(first['validators'])} validators, {len(first['guardians'])} guardians, "
        f"{len(first['balances'])} funded accounts, a supply of {first['total_supply']} mukrn, "
        f"the state root function {first['state_root_function']}",
        f"fee floor: {floor}",
        *(f"{name}: {constants[name]:,}, above the {measured:,} whose cost to a node is measured"
          for name, measured in (("creations_per_block", MEASURED_CREATIONS_PER_BLOCK),
                                 ("calls_per_block", MEASURED_CALLS_PER_BLOCK)) if constants[name] > measured),
        f"block of level 0: {kern_state.first_block_hash(value).hex()}",
    ]


def _write(out: Path, data: bytes) -> None:
    """Writes a genesis whole, in a file that does not exist yet, or leaves
    no file: what stops the writing on the way takes away what it had
    written. Raises Refused on what the system refuses."""
    try:
        file = out.open("xb")
    except FileExistsError:
        raise Refused(f"{out} exists: a genesis is never written over a file") from None
    except OSError as exc:
        raise Refused(f"{out} cannot be written: {exc.strerror}") from None
    try:
        with file:
            file.write(data)
    except BaseException as stop:
        left = ""
        try:
            out.unlink()
        except OSError as exc:
            left = f", and what was written of it cannot be taken away: {exc.strerror}"
        if isinstance(stop, OSError):
            raise Refused(f"{out} cannot be written: {stop.strerror}{left}") from None
        raise


def _sayable(text: str, stream: TextIO) -> str:
    """A text as a stream can say it: what its encoding has no character
    for, as a path can hold, is said by its number."""
    encoding = stream.encoding or "utf-8"
    return text.encode(encoding, "backslashreplace").decode(encoding)


def run(given: argparse.Namespace) -> list[str]:
    """Builds, checks and writes the genesis a run asks for, and returns
    what the program says of it. Raises Refused."""
    out = Path(given.out)
    try:
        taken = out.exists()
    except OSError as exc:                             # a name too long, a directory that cannot be read
        raise Refused(f"{out} cannot be written: {exc.strerror}") from None
    if taken:
        raise Refused(f"{out} exists: a genesis is never written over a file")
    addresses = [(option, values) for way, option, values in (given.guardians or []) + (given.funded or [])
                 if way == "address"] + ([("--treasury", given.treasury)] if given.treasury else [])
    if given.network_id is None and addresses:
        option, values = addresses[0]
        raise Refused(f"{option} {values if isinstance(values, str) else values[0]} is an address of one network: "
                      "give its identifier with --network-id, or give the key file of its holder")
    drawn = given.network_id is None
    network_id = draw_network_id() if drawn else _hex(given.network_id, keys.NETWORK_ID_BYTES, "--network-id")
    derived: dict[tuple[bytes, Optional[bytes]], keys.Keypair] = {}      # one derivation for each account
    seeds: list[tuple[str, bytes, bytes]] = []         # the seed each key file holds, and its backup key

    def pair_of(path: str) -> keys.Keypair:
        held = _key_file(path)
        if held.network_id is not None and held.network_id != network_id:
            raise Refused(f"the key file {path} is of the network {held.network_id.hex()}, not of {network_id.hex()}")
        if (held.seed, held.backup_key) not in derived:
            derived[held.seed, held.backup_key] = keys.Keypair(held.seed, network_id, held.backup_key)
        pair = derived[held.seed, held.backup_key]
        if held.address is not None and held.address != pair.address:
            raise Refused(f"the key file {path} signs for {held.address}, which is not the address of its own keys: "
                          "a genesis records the first keys of an account")
        seeds.append((path, held.seed, pair.backup_key))
        return pair

    validators = []
    for path, stake in given.validators:
        pair = pair_of(path)
        validators.append((pair.public_key, pair.backup_key, _whole(stake, "a stake")))
    guardians = [values if way == "address" else pair_of(values).address for way, _, values in given.guardians or []]
    funded = [(holder if way == "address" else pair_of(holder).address, _whole(amount, "an amount"))
              for way, _, (holder, amount) in given.funded or []]
    treasury = (given.treasury if given.treasury is not None
                else keys.address_from_hash(network_id, _hex(given.treasury_hash, keys.HASH_BYTES, "--treasury-hash")))
    value = build(network_id, given.timestamp, given.chain_id, given.state_root_function, treasury, guardians,
                  validators, funded, {name: getattr(given, name) for name in GIVEN_PARAMETERS},
                  {name: getattr(given, name) for name in CONSTANTS}, getattr(given, OFF), given.holds_value)
    _refuse_what_a_network_that_holds_value_refuses(value, seeds)
    data = keys.canonical_json(value)
    # The bytes a node reads: their encoding is canonical, and they are a genesis on the network they name.
    if kern_state.receive("genesis", data, network_id) != value:
        raise Refused("the bytes written do not give the genesis back")
    _write(out, data)
    return _summary(str(out), value, data, drawn)


def main(argv: Sequence[str]) -> int:
    given = arguments().parse_args(list(argv))
    try:
        said = run(given)
    except Refused as refusal:
        print(_sayable(f"refused: {refusal}", sys.stderr), file=sys.stderr)
        return 1
    print(_sayable("\n".join(said), sys.stdout))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
