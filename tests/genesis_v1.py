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
2. for that network, the two keys of each validator, derived from its seed
   (note, section 3.2);
3. the addresses of the funded accounts and of the guardians: addresses of
   that network, given, or derived here from the seed of their holder; and
   the address of the treasury, which nobody holds a key for, given, or
   made on that network from the hash it holds;
4. the first state with its nine parameters and its fifteen constants,
   checked by kern.state: its schema on the network it names, and the keys
   that no signature could be verified with (note, section 4.5, rule 4);
5. the hash of the block of level 0, which two operators compare.

The file it writes is the canonical JSON of the genesis, which a node reads
as it receives a text: one genesis is one sequence of bytes.

Every value a network fixes at its genesis is an argument, and the
program has no value of its own for any: the moment the network starts,
the name of the chain, the function of the state root, eight of the
parameters, the fifteen constants, the validators, the guardians and the
treasury. Without one it writes nothing and says what is missing. The fee
floor is on: only `--fee-floor-off-on-a-network-nobody-else-joins` turns
it off, for a network that nobody else joins. Its two values are
arguments.

Nothing secret is written. A seed is read from a key file, the member
`seed_hex` of a JSON object, as the key files of the repository hold it,
and goes no further than the keys derived from it: the genesis holds
addresses, public keys and backup keys, and the program says where it
wrote, the network, what the first state holds and the hash of the block
of level 0.

    python tests/genesis_v1.py --out PATH --timestamp SECONDS --chain-id NAME
        --state-root-function json|trie [--network-id HEX]
        --validator KEYFILE STAKE ...
        (--guardian ADDRESS | --guardian-key KEYFILE) ...
        [--fund ADDRESS AMOUNT | --fund-key KEYFILE AMOUNT] ...
        (--treasury ADDRESS | --treasury-hash HEX)
        --fee-floor-base N --fee-floor-per-byte N [--fee-floor-off-on-a-network-nobody-else-joins]
        --i-min-ppm N --i-max-ppm N ... one argument for each parameter and each constant

An address is an address of one network: an address given asks for the
identifier of that network, `--network-id`. A run that is given none draws
one, and derives every address it writes.

The program stands with the helpers of the tests until a node reads such a
genesis: it uses kern.keys and kern.state, which nothing in the node,
the wallet, the explorer or scripts/ imports yet. tests/chain_v1.py builds
its first states and their genesis with `first_state` and `genesis` here:
there is one builder of a genesis. This is no test file, and nothing in the
node uses it.
"""

from __future__ import annotations

import argparse
import json
import re
import secrets
import sys
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kern import keys  # noqa: E402
from kern import state as kern_state  # noqa: E402
from kern.nesting import MAX_JSON_DEPTH, json_depth  # noqa: E402

# The nine parameters and the fifteen constants of a state, in the order of their tables (section 9.12). A run
# gives all of them, but the switch of the fee floor.
PARAMETERS = tuple(name for name, _, _ in kern_state.STATE_PARAMETERS.fields)       # type: ignore[attr-defined]
CONSTANTS = tuple(name for name, _, _ in kern_state.CONSTANTS.fields)               # type: ignore[attr-defined]
GIVEN_PARAMETERS = tuple(name for name in PARAMETERS if name != "fee_floor_enabled")
OFF = "fee_floor_off_on_a_network_nobody_else_joins"

Validator = tuple[bytes, bytes, int]                 # its public key, its backup key, its stake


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
    which is `validators`; the funded accounts, which have no key; the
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
        "delegations": {}, "delegation_unbonding": [], "attestations": {}, "consensus_slashes": [],
        "governance": {"protocol": [], "treasury": []},
        "parameters": dict(parameters), "constants": dict(constants),
    }


def genesis(network_id: bytes, timestamp: int, state: Mapping[str, Any]) -> dict:
    """The genesis of a first state (section 9.15): the structure version,
    the signature scheme, the network and the moment it starts, which no
    state holds. kern.state computes the block of level 0 from it."""
    return {"version": 1, "scheme": 1, "network_id": network_id.hex(), "timestamp": timestamp, "state": state}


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
          fee_floor_off_on_a_network_nobody_else_joins: bool = False) -> dict:
    """The genesis these values give, once it is checked: Refused
    otherwise. `parameters` holds the eight parameters but the switch of
    the fee floor, which is on unless the last argument turns it off;
    `constants` the fifteen constants. An account is funded once."""
    _all_named("parameters", parameters, GIVEN_PARAMETERS)
    _all_named("constants", constants, CONSTANTS)
    balances: dict[str, int] = {}
    for holder, amount in funded:
        if holder in balances:
            raise Refused(f"the account {holder} is funded twice")
        balances[holder] = amount
    switched = {**parameters, "fee_floor_enabled": not fee_floor_off_on_a_network_nobody_else_joins}
    value = genesis(network_id, timestamp, first_state(
        network_id, chain_id, state_root_function, treasury, guardians, validators, balances,
        {name: switched[name] for name in PARAMETERS}, {name: constants[name] for name in CONSTANTS}))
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


def _seed(path: str) -> bytes:
    """The seed a key file holds: the member `seed_hex` of a JSON object,
    64 characters of hexadecimal. What else the file holds, and the seed,
    are said nowhere. The file is measured before it is decoded, as a node
    measures a text it receives (kern.nesting): one whose arrays and
    objects nest deeper than that is refused unread."""
    try:
        data = Path(path).read_bytes()
    except OSError as exc:
        raise Refused(f"the key file {path} cannot be read: {exc.strerror}") from None
    if json_depth(data) > MAX_JSON_DEPTH:
        raise Refused(f"the key file {path} nests arrays and objects more than {MAX_JSON_DEPTH} deep")
    try:
        held = json.loads(data.decode("utf-8"))
    except ValueError:
        raise Refused(f"the key file {path} is not JSON") from None
    seed = held.get("seed_hex") if isinstance(held, dict) else None
    if not isinstance(seed, str) or len(seed) != 2 * keys.SEED_BYTES or not re.fullmatch(r"[0-9a-fA-F]*", seed):
        raise Refused(f"the key file {path} holds no seed_hex of {2 * keys.SEED_BYTES} hexadecimal characters")
    return bytes.fromhex(seed)


class _InOrder(argparse.Action):
    """Keeps, in the order of the command line, the values of two options
    that give the same thing in two ways: an address, or a key file."""

    def __init__(self, *args: Any, way: str = "", **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.way = way

    def __call__(self, parser: argparse.ArgumentParser, namespace: argparse.Namespace, values: Any,
                 option_string: Optional[str] = None) -> None:
        setattr(namespace, self.dest, list(getattr(namespace, self.dest) or []) + [(self.way, option_string, values)])


def arguments() -> argparse.ArgumentParser:
    """The arguments of a run. Every value of the genesis but the network
    identifier is required, and none has a default. An option is read by
    its whole name, and by no beginning of it."""
    parser = argparse.ArgumentParser(description="Writes a genesis of structure version 1 "
                                                 "(docs/api-stability.md, section 9.15).", allow_abbrev=False)
    parser.add_argument("--out", required=True, help="the file to write; a file that exists is never written over")
    parser.add_argument("--network-id", help="the identifier of the network, 64 characters of hexadecimal; drawn "
                                             "here when it is not given")
    parser.add_argument("--timestamp", required=True, type=_number, help="the moment the network starts, in seconds")
    parser.add_argument("--chain-id", required=True, help="the name of the chain")
    parser.add_argument("--state-root-function", required=True, choices=("json", "trie"))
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
    treasury.add_argument("--treasury", metavar="ADDRESS", help="the address of the treasury, which has no key")
    treasury.add_argument("--treasury-hash", metavar="HEX", help="the 48 bytes inside the address of the treasury")
    parser.add_argument("--" + OFF.replace("_", "-"), dest=OFF, action="store_true",
                        help="turns the fee floor off: for a network that nobody else joins")
    for name in GIVEN_PARAMETERS + CONSTANTS:
        parser.add_argument("--" + name.replace("_", "-"), dest=name, required=True, type=_number, metavar="N")
    return parser


def _summary(path: str, value: Mapping[str, Any], data: bytes, drawn: bool) -> list[str]:
    """What the program says once it has written a genesis: nothing a
    genesis does not hold, and nothing secret."""
    first, parameters = value["state"], value["state"]["parameters"]
    floor = (f"on, {parameters['fee_floor_base']} mukrn and {parameters['fee_floor_per_byte']} per byte"
             if parameters["fee_floor_enabled"] else "off, on a network nobody else joins")
    return [
        f"{path}: {len(data)} bytes, the canonical JSON of a genesis of structure version 1",
        f"network: {value['network_id']}, {'drawn here' if drawn else 'given'}",
        f"first state: {len(first['validators'])} validators, {len(first['guardians'])} guardians, "
        f"{len(first['balances'])} funded accounts, a supply of {first['total_supply']} mukrn, "
        f"the state root function {first['state_root_function']}",
        f"fee floor: {floor}",
        f"block of level 0: {kern_state.first_block_hash(value).hex()}",
    ]


def run(given: argparse.Namespace) -> list[str]:
    """Builds, checks and writes the genesis a run asks for, and returns
    what the program says of it. Raises Refused."""
    out = Path(given.out)
    if out.exists():
        raise Refused(f"{out} exists: a genesis is never written over a file")
    addresses = [(option, values) for way, option, values in (given.guardians or []) + (given.funded or [])
                 if way == "address"] + ([("--treasury", given.treasury)] if given.treasury else [])
    if given.network_id is None and addresses:
        option, values = addresses[0]
        raise Refused(f"{option} {values if isinstance(values, str) else values[0]} is an address of one network: "
                      "give its identifier with --network-id, or give the key file of its holder")
    drawn = given.network_id is None
    network_id = draw_network_id() if drawn else _hex(given.network_id, keys.NETWORK_ID_BYTES, "--network-id")
    derived: dict[bytes, keys.Keypair] = {}           # one derivation for each seed of this run

    def pair_of(path: str) -> keys.Keypair:
        seed = _seed(path)
        if seed not in derived:
            derived[seed] = keys.Keypair(seed, network_id)
        return derived[seed]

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
                  {name: getattr(given, name) for name in CONSTANTS}, getattr(given, OFF))
    data = keys.canonical_json(value)
    # The bytes a node reads: their encoding is canonical, and they are a genesis on the network they name.
    if kern_state.receive("genesis", data, network_id) != value:
        raise Refused("the bytes written do not give the genesis back")
    try:
        with out.open("xb") as file:
            file.write(data)
    except FileExistsError:
        raise Refused(f"{out} exists: a genesis is never written over a file") from None
    except OSError as exc:
        raise Refused(f"{out} cannot be written: {exc.strerror}") from None
    return _summary(str(out), value, data, drawn)


def main(argv: Sequence[str]) -> int:
    given = arguments().parse_args(list(argv))
    try:
        said = run(given)
    except Refused as refusal:
        print(f"refused: {refusal}", file=sys.stderr)
        return 1
    print("\n".join(said))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
