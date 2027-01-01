# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The program that writes a genesis of structure version 1 writes one a node could start from.

scripts/genesis_v1.py builds a genesis in the order that section 9.15 of
docs/api-stability.md and the note ask for: the network identifier
first, the keys of the validators derived for that network, the
addresses of the funded accounts and of the guardians, the first state
with its nine parameters and its twenty seven constants, checked, and the
hash of the block of level 0. What holds it here:

- a genesis it writes is the canonical JSON of a genesis that kern.state
  accepts on the network it names, and no key of its registry is one no
  signature could be verified with;
- two runs write the same file but for the network identifier, which
  each of them draws, and the same bytes when the identifier is given;
- a genesis it writes is the first state of a small chain of
  tests/chain_v1.py, whose blocks the rules of the consensus and
  kern.transition accept; and that helper builds its first states with
  the program: there is one builder;
- the fee floor is on, and only an argument whose name says that nobody
  else joins the network turns it off;
- every value a network fixes at its genesis is an argument, for which
  the program has no value of its own, but three constants: the wait of a
  backup key, which takes the value of the note unless a run gives
  another, the time a declaration counts and how far behind its clock a
  validator lets a first proposal be dated; and a wrong input is refused
  with nothing written;
- a genesis of a network that holds value, which says so, is refused as
  the node refuses it, and nothing is written, when it is made of the
  seeds the repository publishes (the seeds of the tests, the placeholder
  seeds, and the seeds of the devnet that networks/devnet_bootstrap.py
  writes), when its fee floor is off, and when its backup keys wait less
  than the note asks; and so is a genesis that names a main network and
  does not say it holds value;
- a key file of structure version 1 is read on the network it names;
- nothing secret is in the file or in what the program says.

Nothing in the node uses the program: it stands in scripts/, and the
helpers of the tests build their genesis with it.
"""

from __future__ import annotations

import ast
import errno
import hashlib
import io
import json
import subprocess
import sys
import traceback
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "networks"))

import chain_v1
import devnet_bootstrap
import genesis_v1
import identities_v1
import kern.node
from kern import keyfile, keys, nesting, schemas, transition
from kern import state as kern_state

ROOT = Path(__file__).resolve().parent.parent
NETWORK = identities_v1.NETWORK
OTHER = bytes(range(0xC0, 0xE0))                # another network
STAKE = chain_v1.STAKE
# The eight parameters a run gives, the fee floor being on unless a run says otherwise, and the twenty seven
# constants: those of the helpers of the tests.
EIGHT = {name: value for name, value in chain_v1.PARAMETERS.items() if name != "fee_floor_enabled"}
# The hash inside the address of the treasury of the helpers: an address nobody holds a key for, on any network.
TREASURY_HASH = hashlib.sha3_384(b"kern tests: the treasury").digest()


def _key_file(directory: Path, number: int, seed: bytes | None = None) -> Path:
    """A key file that holds a seed, as the key files of the repository
    hold one: the member `seed_hex`. By default the seed of the identity
    of a number."""
    path = directory / f"identity-{number}.json"
    if not path.exists():
        path.write_text(json.dumps({"seed_hex": (seed or identities_v1.seed(number)).hex()}), encoding="utf-8")
    return path


def _values(parameters: dict = EIGHT, constants: dict = chain_v1.CONSTANTS) -> list[str]:
    """The arguments that give the eight parameters and the twenty seven constants."""
    out: list[str] = []
    for name, value in {**parameters, **constants}.items():
        out += [f"--{name.replace('_', '-')}", str(value)]
    return out


def _given(directory: Path, name: str = "genesis.json", parameters: dict = EIGHT,
           constants: dict = chain_v1.CONSTANTS) -> list[str]:
    """A run that gives everything: the network of the vectors, one
    validator, the identity 0, three guardians and a treasury that are
    addresses nobody holds a key for, and the values of the helpers."""
    return (["--out", str(directory / name), "--network-id", NETWORK.hex(), "--timestamp", str(chain_v1.MOMENT),
             "--chain-id", chain_v1.CHAIN, "--state-root-function", "json",
             "--validator", str(_key_file(directory, 0)), str(STAKE), "--treasury", chain_v1.address("the treasury")]
            + [part for number in range(3) for part in ("--guardian", chain_v1.address(f"guardian {number}"))]
            + _values(parameters, constants))


def _drawn(directory: Path, name: str, validators: range = range(1), network: bytes | None = None) -> list[str]:
    """A run in which the program derives every address: from the key
    files of the validators, of three guardians and of a funded account,
    and from the hash inside the address of the treasury. Without
    `network`, the program draws the identifier of the network."""
    argv = (["--out", str(directory / name), "--timestamp", str(chain_v1.MOMENT), "--chain-id", chain_v1.CHAIN,
             "--state-root-function", "json", "--fund-key", str(_key_file(directory, 20)), "1000",
             "--treasury-hash", TREASURY_HASH.hex()]
            + [part for number in validators for part in ("--validator", str(_key_file(directory, number)), str(STAKE))]
            + [part for number in (10, 11, 12) for part in ("--guardian-key", str(_key_file(directory, number)))]
            + _values())
    return argv + (["--network-id", network.hex()] if network else [])


def _run(argv: list[str], capsys) -> tuple[object, str, str]:
    """What a run ends with, and what it says on its two streams. A run
    that argparse refuses ends with the code argparse gives; a run that
    stops on an exception ends with that exception, and its trace is on
    the error stream: a test sees it as a run that does not end as the
    program says it ends."""
    trace = ""
    try:
        code: object = genesis_v1.main(argv)
    except SystemExit as stop:
        code = stop.code
    except Exception as error:                  # the program ends with 0, 1 or 2, and with no exception
        code, trace = error, traceback.format_exc()
    said = capsys.readouterr()
    return code, said.out, said.err + trace


def _read(path: Path) -> dict:
    """A genesis read as a node reads it: its bytes, on the network it names."""
    return kern_state.receive("genesis", path.read_bytes(), NETWORK)


# ---------------------------------------------------------------------------
# What the program writes
# ---------------------------------------------------------------------------

def test_a_genesis_the_program_writes_is_one_a_node_could_start_from(tmp_path, capsys):
    """Section 9.15: the first state is given, not computed. The program
    writes it in its canonical encoding, which two operators compare byte
    for byte, of the schema of section 9.12 on the network it names; no
    key of its registry is one no signature could be verified with; and
    the program says the hash of its block of level 0."""
    pairs = [identities_v1.identity(number) for number in range(4)]
    weights = (40, 30, 20, 10)
    argv = (["--out", str(tmp_path / "genesis.json"), "--network-id", NETWORK.hex(), "--timestamp", "1794000000",
             "--chain-id", "kern-devnet", "--state-root-function", "trie",
             "--treasury", chain_v1.address("the treasury")]
            + [part for number, weight in enumerate(weights)
               for part in ("--validator", str(_key_file(tmp_path, number)), str(weight))]
            # Three guardians, the first one first, given by the key file of their holder or by their address.
            + ["--guardian-key", str(_key_file(tmp_path, 10)), "--guardian", chain_v1.address("a guardian"),
               "--guardian-key", str(_key_file(tmp_path, 11))]
            + ["--fund", chain_v1.address("rich"), "5000000", "--fund-key", str(_key_file(tmp_path, 20)), "7"]
            + _values())
    code, out, err = _run(argv, capsys)
    assert (code, err) == (0, "")
    data = (tmp_path / "genesis.json").read_bytes()
    value = kern_state.receive("genesis", data, OTHER)             # read on the network it names, whoever reads it
    assert keys.canonical_json(value) == data and kern_state.unusable_keys(value["state"]) == []
    assert {name: value[name] for name in ("version", "scheme", "network_id", "timestamp")} == {
        "version": 1, "scheme": 1, "network_id": NETWORK.hex(), "timestamp": 1_794_000_000}
    first = value["state"]
    assert first["validators"] == first["consensus_set"] == [
        {"address": pair.address, "stake": weight} for pair, weight in zip(pairs, weights)]
    assert first["keys"] == {pair.address: [{"from": 0, **chain_v1.carried(pair)}] for pair in pairs}
    assert first["guardians"] == [identities_v1.identity(10).address, chain_v1.address("a guardian"),
                                  identities_v1.identity(11).address]
    assert first["balances"] == {chain_v1.address("rich"): 5_000_000, identities_v1.identity(20).address: 7}
    assert first["total_supply"] == 5_000_007 + sum(weights) and first["treasury_address"] == chain_v1.address(
        "the treasury")
    assert first["parameters"] == {**EIGHT, "fee_floor_enabled": True} and first["constants"] == chain_v1.CONSTANTS
    assert (first["level"], first["chain_id"], first["state_root_function"]) == (0, "kern-devnet", "trie")
    # What the program says: where it wrote, the network, given here, and the hash of the block of level 0.
    assert f"{tmp_path / 'genesis.json'}: {len(data)} bytes" in out
    assert f"network: {NETWORK.hex()}, given" in out
    assert f"block of level 0: {kern_state.first_block_hash(value).hex()}" in out


def test_the_helpers_of_the_tests_build_their_first_state_and_its_genesis_with_the_program(tmp_path, capsys):
    """One builder of a genesis: the first state and the genesis of
    tests/chain_v1.py are those the two functions of the program build
    from the values of the helper; and the program, given the same values,
    writes the genesis of the helper, to the byte."""
    weights = (40, 30, 20, 10)
    validators = [(identities_v1.identity(number), weight) for number, weight in enumerate(weights)]
    funded = {chain_v1.address("rich"): 5_000_000, chain_v1.address("poor"): 1}
    helper = chain_v1.genesis(chain_v1.first_state(validators, funded))
    argv = (["--out", str(tmp_path / "genesis.json"), "--network-id", NETWORK.hex(), "--timestamp",
             str(chain_v1.MOMENT), "--chain-id", chain_v1.CHAIN, "--state-root-function", "json",
             "--treasury", chain_v1.address("the treasury")]
            + [part for number, weight in enumerate(weights)
               for part in ("--validator", str(_key_file(tmp_path, number)), str(weight))]
            + [part for number in range(3) for part in ("--guardian", chain_v1.address(f"guardian {number}"))]
            + [part for holder, amount in funded.items() for part in ("--fund", holder, str(amount))] + _values())
    assert _run(argv, capsys)[0] == 0
    assert (tmp_path / "genesis.json").read_bytes() == keys.canonical_json(helper)
    # The helper gives its values to the program and holds no first state of its own.
    source = (ROOT / "tests" / "chain_v1.py").read_text(encoding="utf-8")
    assert "genesis_v1.first_state(" in source and "genesis_v1.genesis(" in source
    assert '"total_supply"' not in source and '"scheme"' not in source


def test_two_runs_write_the_same_file_but_for_the_network_they_draw_and_the_same_bytes_when_it_is_given(
        tmp_path, capsys):
    """Note, section 3.1: the identifier of a network is drawn when its
    genesis is built, and every key and every address of the genesis is
    of that network. Two runs that are given none draw two and write two
    files; each file is what a run given its identifier writes, to the
    byte: the identifier is all that differs between them."""
    written = []
    for name in ("first.json", "second.json"):
        code, out, err = _run(_drawn(tmp_path, name), capsys)
        assert (code, err) == (0, "") and ", drawn here" in out
        written.append((tmp_path / name).read_bytes())
    first, second = (kern_state.receive("genesis", data, NETWORK) for data in written)
    assert first["network_id"] != second["network_id"] and written[0] != written[1]
    for number, (value, data) in enumerate(zip((first, second), written)):
        network_id = bytes.fromhex(value["network_id"])
        code, out, _ = _run(_drawn(tmp_path, f"again-{number}.json", network=network_id), capsys)
        assert code == 0 and f"network: {network_id.hex()}, given" in out
        assert (tmp_path / f"again-{number}.json").read_bytes() == data
        # On its network: the address of the treasury is the one of its hash there, the accounts those of their seeds.
        assert value["state"]["treasury_address"] == keys.address_from_hash(network_id, TREASURY_HASH)
        assert value["state"]["guardians"] == [identities_v1.identity(number, network_id).address
                                               for number in (10, 11, 12)]


def test_a_genesis_it_writes_is_the_first_state_of_a_small_chain_whose_blocks_are_accepted(tmp_path, capsys):
    """On a network the program draws, four validators that are the first
    numbered identities: the small chain of tests/chain_v1.py starts from
    the genesis written, and each of its three blocks, proposed by the
    validator the draw names, signed and certified, passes the rules of
    the consensus and is accepted by kern.transition."""
    code, _, _ = _run(_drawn(tmp_path, "genesis.json", validators=range(4)), capsys)
    assert code == 0
    value = _read(tmp_path / "genesis.json")
    network_id = bytes.fromhex(value["network_id"])
    assert network_id != NETWORK
    links = chain_v1.chain(3, start=value)
    assert links[0]["state"] == value["state"] and links[0]["parent"] == kern_state.first_header(value)
    for link in links:
        final = {"block": link["block"], "certificate": link["certificate"]}
        schemas.check("final block", final, network_id)
        assert transition.final_block_rule(network_id, link["state"], link["parent"], final) is None
        assert transition.propose_rule(network_id, link["state"], link["parent"], link["proposal"]) is None
        answer = transition.apply(network_id, link["state"], link["block"])
        assert answer["valid"] is True and answer["state"] == link["after"]
    assert [link["after"]["level"] for link in links] == [1, 2, 3]
    # A chain given a genesis takes everything from it: an argument that would say otherwise is refused.
    with pytest.raises(ValueError):
        chain_v1.chain(1, start=value, constants={"epoch_blocks": 2})


def test_the_fee_floor_is_on_and_only_an_argument_that_says_nobody_else_joins_turns_it_off(tmp_path, capsys):
    """The fee floor is on in any genesis the program writes for a
    network that others can join: turning it off takes an argument whose
    name says that nobody else joins the network, and nothing else turns
    it off. Its two values are arguments, as they are for
    tests/signed_vectors.py, written as they are given, on or off."""
    code, out, _ = _run(_given(tmp_path, "on.json"), capsys)
    on = _read(tmp_path / "on.json")["state"]["parameters"]
    assert code == 0 and on == {**EIGHT, "fee_floor_enabled": True} and "fee floor: on" in out
    code, out, _ = _run(_given(tmp_path, "off.json") + ["--fee-floor-off-on-a-network-nobody-else-joins"], capsys)
    off = _read(tmp_path / "off.json")["state"]["parameters"]
    assert code == 0 and off == {**on, "fee_floor_enabled": False} and "nobody else joins" in out
    dear = {**EIGHT, "fee_floor_base": 1_000, "fee_floor_per_byte": 10}
    assert _run(_given(tmp_path, "dear.json", parameters=dear), capsys)[0] == 0
    assert _read(tmp_path / "dear.json")["state"]["parameters"] == {**dear, "fee_floor_enabled": True}
    # Its two values at 0 refuse no fee: that floor is written with that argument and no other way. One of them
    # above 0 is a floor.
    nothing = {**EIGHT, "fee_floor_base": 0, "fee_floor_per_byte": 0}
    code, out, err = _run(_given(tmp_path, "nothing.json", parameters=nothing), capsys)
    assert code == 1 and "refuses no fee" in err and "--fee-floor-off-on-a-network-nobody-else-joins" in err
    assert out == "" and not (tmp_path / "nothing.json").exists()
    code, _, _ = _run(_given(tmp_path, "nobody.json", parameters=nothing)
                      + ["--fee-floor-off-on-a-network-nobody-else-joins"], capsys)
    assert code == 0 and _read(tmp_path / "nobody.json")["state"]["parameters"] == {**nothing,
                                                                                     "fee_floor_enabled": False}
    for part in ("fee_floor_base", "fee_floor_per_byte"):
        assert _run(_given(tmp_path, f"{part}.json", parameters={**nothing, part: 1}), capsys)[0] == 0, part
    # No other argument names the floor, and no value of a run says whether it is on.
    floor = sorted(option for action in genesis_v1.arguments()._actions for option in action.option_strings
                   if "fee-floor" in option)
    assert floor == ["--fee-floor-base", "--fee-floor-off-on-a-network-nobody-else-joins", "--fee-floor-per-byte"]
    assert _run(_given(tmp_path, "named.json") + ["--fee-floor-enabled", "false"], capsys)[0] == 2
    # Nor does the beginning of its name: an option is read by its whole name only.
    for short in ("--fee-floor-off", "--fee-floor-o", "--fee-floor-off-on"):
        code, out, err = _run(_given(tmp_path, "short.json") + [short], capsys)
        assert code == 2 and f"unrecognized arguments: {short}" in err and out == "", short
        assert not (tmp_path / "short.json").exists(), short
    # Nor does the function the program calls take one.
    with pytest.raises(genesis_v1.Refused, match="fee_floor_enabled"):
        genesis_v1.build(NETWORK, chain_v1.MOMENT, chain_v1.CHAIN, "json", chain_v1.address("the treasury"),
                         [chain_v1.address(f"guardian {number}") for number in range(3)],
                         [(identities_v1.identity(0).public_key, identities_v1.identity(0).backup_key, STAKE)], [],
                         {**EIGHT, "fee_floor_enabled": False}, chain_v1.CONSTANTS)


def test_every_value_a_network_fixes_is_an_argument_for_which_the_program_has_no_value_of_its_own(
        tmp_path, capsys):
    """The moment, the name of the chain, the function of the root, the
    eight parameters and twenty one of the twenty seven constants, the treasury,
    the validators and the guardians are given, and the program has no
    value of its own for any of them: without one it writes nothing, and
    names what is missing. The network identifier alone has a way of its
    own: it is drawn, as the note says (its section 3.1). Five constants
    have a value of the program, which a run may replace: the wait of a
    backup key and the time a declaration counts, those of the note, how
    far behind its clock a validator lets a first proposal be dated, and
    how many creations and calls of a contract a block holds."""
    parser = genesis_v1.arguments()
    given = [name for name in chain_v1.CONSTANTS if name not in genesis_v1.DEFAULTS]
    required = {action.dest: action for action in parser._actions if action.required}
    for name in [*EIGHT, *given, "out", "timestamp", "chain_id", "state_root_function", "validators"]:
        assert name in required and required[name].default is None, name
    assert set(required) == {*EIGHT, *given, "out", "timestamp", "chain_id", "state_root_function", "validators"}
    defaults = {action.dest: action.default for action in parser._actions if action.dest != "help"}
    assert {name: default for name, default in defaults.items() if default not in (None, False, [])} == {
        "backup_key_delay_blocks": 1_209_600, "declaration_blocks": 1_209_600, "behind_seconds": 30,
        "creations_per_block": 1, "calls_per_block": 1, "contract_bytes_per_block": 81_920} == genesis_v1.DEFAULTS
    assert {"emergency_round_ms", "report_window_blocks", "weight_period_blocks",
            "exit_delay_blocks"} <= set(given) and len(given) == 21
    whole = _given(tmp_path)
    flags = [f"--{name.replace('_', '-')}" for name in [*EIGHT, *given]]
    for flag in flags + ["--out", "--timestamp", "--chain-id", "--state-root-function", "--treasury", "--validator"]:
        position = whole.index(flag)
        width = 3 if flag == "--validator" else 2
        code, out, err = _run(whole[:position] + whole[position + width:], capsys)
        assert code == 2 and flag in err and out == "", flag
        assert not (tmp_path / "genesis.json").exists(), flag
    # No guardian given: a genesis needs three to eight (section 9.12), and the program has none of its own.
    alone = [part for position, part in enumerate(whole)
             if part != "--guardian" and (position == 0 or whole[position - 1] != "--guardian")]
    code, out, err = _run(alone, capsys)
    assert code == 1 and "out_of_range at state.guardians" in err and out == ""
    assert not (tmp_path / "genesis.json").exists()


def _with(argv: list[str], flag: str, *values: str) -> list[str]:
    """The same run with the first `flag` given these values in place of its own."""
    position = argv.index(flag)
    return argv[:position + 1] + list(values) + argv[position + 1 + len(values):]


def _without(argv: list[str], flag: str, width: int = 2) -> list[str]:
    """The same run without the first `flag` and its values."""
    position = argv.index(flag)
    return argv[:position] + argv[position + width:]


# Texts that are not a number as section 9.2 writes one: a sign, spaces, a separator, a digit that is not of
# ASCII, another base, an exponent, a zero in front.
NOT_NUMBERS = ("+5", " 5 ", "5_000", "\u0665", "0x10", "0o7", "1e3", "05", "-1")


def test_a_wrong_input_is_refused_and_nothing_is_written(tmp_path, capsys):
    """Each run is the run that gives everything with one thing wrong. The
    program refuses it on its error stream, with the rule and the place
    kern.state names when the state is wrong, and writes nothing."""
    whole = _given(tmp_path)
    key = str(_key_file(tmp_path, 0))
    guardians = [chain_v1.address(f"guardian {number}") for number in range(9)]
    # Two seeds as a seed is, 32 bytes of a hash, and not a number of the tests made mostly of zeros: finding
    # their text where the program speaks means something.
    held = {name: hashlib.sha3_256(f"kern tests: the seed of a wrong key file, {name}".encode()).digest()
            for name in ("without seed_hex", "of 31 bytes")}
    no_seed = tmp_path / "no-seed.json"
    no_seed.write_text(json.dumps({"seed": held["without seed_hex"].hex()}), encoding="utf-8")
    short_seed = tmp_path / "short-seed.json"
    short_seed.write_text(json.dumps({"seed_hex": held["of 31 bytes"].hex()[:62]}), encoding="utf-8")
    # Deeper than a decoder of the interpreter descends: measured before it is decoded, as a node measures a text.
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    cases = [
        ("two guardians", _without(whole, "--guardian"), "out_of_range at state.guardians"),
        ("nine guardians", whole + [part for guardian in guardians[3:] for part in ("--guardian", guardian)],
         "out_of_range at state.guardians"),
        ("a guardian that is a validator", whole + ["--guardian-key", key], "inconsistent at state.guardians.3"),
        ("the same guardian twice", _with(whole, "--guardian", guardians[1]), "inconsistent at state.guardians"),
        ("a stake of nothing", _with(whole, "--validator", key, "0"), "out_of_range at state.validators.0.stake"),
        ("two validators of one address", whole + ["--validator", key, "5"], "inconsistent at state.validators"),
        ("an account funded twice", whole + ["--fund", chain_v1.address("rich"), "1", "--fund",
                                             chain_v1.address("rich"), "2"], "funded twice"),
        ("an account funded with nothing", whole + ["--fund", chain_v1.address("rich"), "0"],
         "out_of_range at state.balances"),
        ("an account of another network", whole + ["--fund", chain_v1.address("rich", OTHER), "5"],
         "bad_address at state.balances"),
        ("a treasury that is a validator", _with(whole, "--treasury", identities_v1.identity(0).address),
         "inconsistent at state.treasury_address"),
        ("a treasury that is a guardian", _with(whole, "--treasury", guardians[0]),
         "inconsistent at state.guardians.0"),
        ("a supply beyond 2^63 - 1", _with(whole, "--validator", key, str(2**63 - 1))
         + ["--fund", chain_v1.address("rich"), "1"], "out_of_range at state.total_supply"),
        ("crossed rates of issuance", _with(whole, "--i-min-ppm", "70000"),
         "inconsistent at state.parameters.i_min_ppm"),
        ("a block below its least size", _with(whole, "--max-block-bytes", "131071"),
         "out_of_range at state.parameters.max_block_bytes"),
        ("a fee floor beyond its range", _with(whole, "--fee-floor-base", str(10**12 + 1)),
         "out_of_range at state.parameters.fee_floor_base"),
        ("a period of the weights that is no number of epochs", _with(whole, "--weight-period-blocks", "501"),
         "inconsistent at state.constants.weight_period_blocks"),
        ("a period of the weights shorter than an epoch and a wait", _with(whole, "--weight-period-blocks", "400"),
         "inconsistent at state.constants.weight_period_blocks"),
        ("an unbonding one level shorter than a period of the weights and the window of reports",
         _with(whole, "--delegation-unbonding-blocks", "799"),
         "inconsistent at state.constants.delegation_unbonding_blocks"),
        ("a delay of a guardian beyond the wait of a payment", _with(whole, "--guardian-delay-blocks", "151"),
         "inconsistent at state.constants.guardian_delay_blocks"),
        ("a moment beyond 2^63 - 1", _with(whole, "--timestamp", str(2**63)), "out_of_range at timestamp"),
        ("a name of chain with a capital", _with(whole, "--chain-id", "Kern"), "bad_text at state.chain_id"),
        ("an address without the network it is of", _without(whole, "--network-id"), "--network-id"),
        ("a network identifier of 31 bytes", _with(whole, "--network-id", NETWORK.hex()[:62]), "--network-id"),
        ("a network identifier in capitals", _with(whole, "--network-id", NETWORK.hex().upper()), "--network-id"),
        ("a hash of the treasury of 47 bytes", _without(whole, "--treasury") + ["--treasury-hash", "ab" * 47],
         "--treasury-hash"),
        ("a key file without a seed", _with(whole, "--validator", str(no_seed), str(STAKE)), "seed_hex"),
        ("a key file whose seed is 31 bytes", _with(whole, "--validator", str(short_seed), str(STAKE)),
         f"refused: the key file {short_seed} holds no seed_hex of {2 * keys.SEED_BYTES} hexadecimal characters\n"),
        ("a key file that does not exist", _with(whole, "--validator", str(tmp_path / "nowhere.json"), str(STAKE)),
         "nowhere.json"),
        ("a key file nested 100,000 deep", _with(whole, "--validator", str(deep), str(STAKE)),
         f"the key file {deep} nests arrays and objects more than {nesting.MAX_JSON_DEPTH} deep"),
        ("a fee floor that is on and refuses no fee", _with(_with(whole, "--fee-floor-base", "0"),
                                                             "--fee-floor-per-byte", "0"),
         "refused: a fee floor of 0 mukrn and 0 per byte refuses no fee: "),
        ("a name of file longer than a system takes", _with(whole, "--out", str(tmp_path / ("x" * 300))),
         "cannot be written"),
        ("a stake that is no whole number", _with(whole, "--validator", key, "ten"), "ten"),
    ]
    # A number is written in decimal digits of ASCII, as a number in a text of section 9.2 is: one number, one
    # text. The program reads a stake and an amount itself; argparse reads the other numbers for it, below.
    for text in NOT_NUMBERS:
        cases.append((f"a stake {text!r}", _with(whole, "--validator", key, text), f"a stake {text!r} is not"))
        cases.append((f"an amount {text!r}", whole + ["--fund", chain_v1.address("rich"), text],
                      f"an amount {text!r} is not"))
    # The text of a key file is said nowhere, nor what it holds in place of a seed.
    unsaid = [held["without seed_hex"].hex(), held["of 31 bytes"].hex()[:62]]
    for why, argv, expected in cases:
        code, out, err = _run(argv, capsys)
        assert not [text for text in unsaid if text in err + out or text.upper() in err + out], why
        assert code == 1 and expected in err and out == "", (why, code, err)
        assert not (tmp_path / "genesis.json").exists(), why
    # What argparse refuses, the program never sees: a function of the root that is neither json nor trie, and a
    # moment, a parameter or a constant not written in digits.
    assert _run(_with(whole, "--state-root-function", "tree"), capsys)[0] == 2
    for flag in ("--timestamp", "--fee-floor-base", "--epoch-blocks"):
        for text in NOT_NUMBERS:
            code, out, err = _run(_with(whole, flag, text), capsys)
            assert code == 2 and f"argument {flag}: the value {text!r} is not a whole number" in err, (flag, text, err)
            assert out == "" and not (tmp_path / "genesis.json").exists(), (flag, text)
    # An option that gives one value is given once, whether the two values differ or not.
    single = [action.option_strings[0] for action in genesis_v1.arguments()._actions
              if action.nargs is None and action.option_strings[0] not in ("--guardian", "--guardian-key")]
    assert len(single) == 5 + 2 + len(EIGHT) + len(chain_v1.CONSTANTS)
    for flag in single:
        value = whole[whole.index(flag) + 1] if flag in whole else "ab" * 48
        code, out, err = _run(whole + [flag, value] * (1 if flag in whole else 2), capsys)
        assert code == 2 and out == "" and not (tmp_path / "genesis.json").exists(), flag
        assert "given twice" in err or flag == "--treasury-hash" and "not allowed with" in err, (flag, err)
    treasury = _without(whole, "--treasury") + ["--treasury-hash", "ab" * 48] * 2
    code, out, err = _run(treasury, capsys)
    assert code == 2 and "argument --treasury-hash: given twice" in err and out == ""
    # A genesis is never written over a file: the file is left as it was.
    (tmp_path / "genesis.json").write_bytes(b"kept")
    code, out, err = _run(whole, capsys)
    assert code == 1 and "exists" in err and (tmp_path / "genesis.json").read_bytes() == b"kept"


def test_a_file_that_appears_after_the_first_look_is_not_written_over(tmp_path, capsys, monkeypatch):
    """The program looks for the file before it builds the genesis, and
    opens it to write only if it still does not exist: a file another
    process writes in between is left as it is, and the run is refused.
    Nothing here needs a link, so the case is the same on every system."""
    out = tmp_path / "genesis.json"
    built = genesis_v1.build

    def build_while_another_writes(*args, **kwargs):
        value = built(*args, **kwargs)
        out.write_bytes(b"written by another")
        return value

    monkeypatch.setattr(genesis_v1, "build", build_while_another_writes)
    code, said, err = _run(_given(tmp_path), capsys)
    assert code == 1 and f"refused: {out} exists: a genesis is never written over a file\n" == err and said == ""
    assert out.read_bytes() == b"written by another"
    # The file is looked for first: a run whose file exists builds nothing.
    calls = []
    monkeypatch.setattr(genesis_v1, "build", lambda *args, **kwargs: calls.append(args) or built(*args, **kwargs))
    code, said, err = _run(_given(tmp_path), capsys)
    assert code == 1 and f"refused: {out} exists: a genesis is never written over a file\n" == err and said == ""
    assert calls == [] and out.read_bytes() == b"written by another"


@pytest.mark.parametrize("stop", [OSError(errno.ENOSPC, "No space left on device"), KeyboardInterrupt()],
                         ids=["the disk is full", "the run is interrupted"])
def test_a_writing_that_stops_on_the_way_leaves_no_file(tmp_path, capsys, monkeypatch, stop):
    """A genesis is written whole or not at all: what stops the writing
    takes away the part that is written, and the same run writes it once
    nothing stops it."""
    out, opened = tmp_path / "genesis.json", Path.open

    class Stopped:
        def __init__(self, file) -> None:
            self.file = file

        def __enter__(self):
            return self

        def __exit__(self, *given) -> None:
            self.file.close()

        def write(self, data: bytes) -> None:
            self.file.write(data[:100])
            self.file.flush()
            assert out.stat().st_size == 100
            raise stop

    with monkeypatch.context() as patch:
        patch.setattr(Path, "open", lambda self, mode="r", *given, **named:
                      Stopped(opened(self, mode)) if mode == "xb" else opened(self, mode, *given, **named))
        if isinstance(stop, OSError):
            code, said, err = _run(_given(tmp_path), capsys)
            assert (code, said) == (1, "") and err == f"refused: {out} cannot be written: No space left on device\n"
        else:
            with pytest.raises(KeyboardInterrupt):
                genesis_v1.main(_given(tmp_path))
    assert not out.exists()
    assert _run(_given(tmp_path), capsys)[0] == 0 and _read(out)["version"] == 1


@pytest.mark.parametrize("name, encoding, said", [("genesis-\u00e9.json", "ascii", "genesis-\\xe9.json"),
                                                  ("genesis-\udcff.json", "utf-8", "genesis-\\udcff.json")],
                         ids=["a letter the output has no character for", "a name that is no text"])
def test_the_program_says_what_it_wrote_on_an_output_that_cannot_say_the_name_of_the_file(tmp_path, monkeypatch, name,
                                                                                           encoding, said):
    """A name of file can hold what a strict output refuses to write: the
    program says it by its number, and says the rest."""
    held = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(held, encoding=encoding, errors="strict"))
    assert genesis_v1.main(_given(tmp_path, name)) == 0
    sys.stdout.flush()
    text = held.getvalue().decode(encoding)
    assert said in text and "block of level 0: " in text and (tmp_path / name).exists()


def test_a_genesis_its_schema_refuses_is_refused_by_the_function_that_builds_it():
    """`build` checks what it builds before it gives it: a genesis of two
    guardians, which section 9.12 refuses, raises Refused, with the rule
    and the place kern.state names, and is given to nobody."""
    pair = identities_v1.identity(0)
    with pytest.raises(genesis_v1.Refused, match="^not a genesis: out_of_range at state.guardians: "):
        genesis_v1.build(NETWORK, chain_v1.MOMENT, chain_v1.CHAIN, "json", chain_v1.address("the treasury"),
                         [chain_v1.address(f"guardian {number}") for number in range(2)],
                         [(pair.public_key, pair.backup_key, STAKE)], [], EIGHT, chain_v1.CONSTANTS)


def test_a_key_no_signature_could_be_verified_with_is_refused(tmp_path):
    """A node checks the key of each validator of its genesis before it
    starts (section 9.15; note, section 4.5, rule 4). A key whose ECDSA
    part is no point of P-384 still has its text form, and an address
    that commits to it: the schema accepts the genesis, and the program
    refuses it, naming the place of the key."""
    pair = identities_v1.identity(0)
    broken = pair.public_key[:keys.MLDSA_PUBLIC_KEY_BYTES] + b"\x04" + bytes(96)
    assert not keys.public_key_is_valid(broken)
    given = dict(network_id=NETWORK, timestamp=chain_v1.MOMENT, chain_id=chain_v1.CHAIN, state_root_function="json",
                 treasury=chain_v1.address("the treasury"),
                 guardians=[chain_v1.address(f"guardian {number}") for number in range(3)], funded=[],
                 parameters=EIGHT, constants=chain_v1.CONSTANTS)
    good = genesis_v1.build(validators=[(pair.public_key, pair.backup_key, STAKE)], **given)
    assert good["state"]["validators"] == [{"address": pair.address, "stake": STAKE}]
    with pytest.raises(genesis_v1.Refused) as refusal:
        genesis_v1.build(validators=[(broken, pair.backup_key, STAKE)], **given)
    holder = keys.account_address(NETWORK, broken, pair.backup_key)
    assert f"keys.{holder}.0" in str(refusal.value)
    # The schema alone accepts that genesis: it reads a key as a text.
    built = genesis_v1.genesis(NETWORK, chain_v1.MOMENT, genesis_v1.first_state(
        NETWORK, chain_v1.CHAIN, "json", chain_v1.address("the treasury"), given["guardians"],
        [(broken, pair.backup_key, STAKE)], {}, {**EIGHT, "fee_floor_enabled": True}, chain_v1.CONSTANTS))
    kern_state.check("genesis", built, NETWORK)
    assert kern_state.unusable_keys(built["state"]) == [f"keys.{holder}.0"]


def test_nothing_secret_is_in_the_file_or_in_what_the_program_says(tmp_path, capsys):
    """The seeds the program reads are written nowhere: neither in the
    genesis, which holds addresses, public keys and backup keys, nor in
    what the program says, when it writes a genesis or when it refuses
    one after it has read them."""
    seeds = {number: hashlib.sha3_256(f"kern tests: a seed the program reads, {number}".encode()).digest()
             for number in range(6)}
    paths = {number: str(_key_file(tmp_path, 100 + number, seed)) for number, seed in seeds.items()}
    argv = (["--out", str(tmp_path / "genesis.json"), "--network-id", NETWORK.hex(), "--timestamp",
             str(chain_v1.MOMENT), "--chain-id", chain_v1.CHAIN, "--state-root-function", "json",
             "--validator", paths[0], str(STAKE), "--validator", paths[1], str(STAKE), "--fund-key", paths[5], "9",
             "--treasury-hash", TREASURY_HASH.hex()]
            + [part for number in (2, 3, 4) for part in ("--guardian-key", paths[number])] + _values())
    code, out, err = _run(argv, capsys)
    assert code == 0
    data = (tmp_path / "genesis.json").read_bytes()
    refused, refused_out, refused_err = _run(_with(argv, "--out", str(tmp_path / "other.json"))
                                             + ["--guardian-key", paths[0]], capsys)
    assert refused == 1 and "inconsistent at state.guardians.3" in refused_err
    said = (out + err + refused_out + refused_err).encode("utf-8")
    for seed in seeds.values():
        for written in (seed, seed.hex().encode("ascii"), seed.hex().upper().encode("ascii")):
            assert written not in data and written not in said
    # No member of the genesis is named for a seed, but the seed of the draw of the proposers, which everybody reads.
    names: set[str] = set()
    remaining = [json.loads(data)]
    while remaining:
        item = remaining.pop()
        if isinstance(item, dict):
            names |= set(item)
            remaining += item.values()
        elif isinstance(item, list):
            remaining += item
    assert [name for name in names if "seed" in name] == ["draw_seed"]
    # Every text of the registry is a public key or a backup key; every account is an address of the network.
    first = json.loads(data)["state"]
    for holder, entries in first["keys"].items():
        assert len(keys.hash_from_address(NETWORK, holder)) == 48
        for entry in entries:
            assert keys.public_key_from_text(entry["public_key"]) and keys.backup_key_from_text(entry["backup_key"])
    assert sorted(first["keys"]) == sorted(entry["address"] for entry in first["validators"])


def test_the_program_runs_from_the_command_line(tmp_path):
    """As an operator runs it, from another directory: it writes the
    genesis and says the hash of its block of level 0, or stops with 1 and
    says why on its error stream."""
    argv = _given(tmp_path)
    program = [sys.executable, "-B", str(ROOT / "scripts" / "genesis_v1.py")]
    done = subprocess.run(program + argv, capture_output=True, text=True, timeout=300, cwd=str(tmp_path))
    assert done.returncode == 0, done.stderr
    value = _read(tmp_path / "genesis.json")
    assert f"block of level 0: {kern_state.first_block_hash(value).hex()}" in done.stdout
    again = subprocess.run(program + argv, capture_output=True, text=True, timeout=300, cwd=str(tmp_path))
    assert again.returncode == 1 and "exists" in again.stderr and again.stdout == ""


def test_the_program_reads_no_clock_and_draws_nothing_but_the_network_identifier(tmp_path, capsys, monkeypatch):
    """The moment a network starts is given: nothing takes the time of
    the machine in its place (section 9.15). The identifier of the network
    is the one thing the program draws, from the generator of the
    operating system: given the same draw, two runs write the same bytes."""
    drawn = bytes(range(32, 64))
    monkeypatch.setattr(genesis_v1, "draw_network_id", lambda: drawn)
    for name in ("first.json", "second.json"):
        code, out, _ = _run(_drawn(tmp_path, name), capsys)
        assert code == 0 and f"network: {drawn.hex()}, drawn here" in out
    assert (tmp_path / "first.json").read_bytes() == (tmp_path / "second.json").read_bytes()
    assert _read(tmp_path / "first.json")["network_id"] == drawn.hex()
    monkeypatch.undo()
    assert len(genesis_v1.draw_network_id()) == keys.NETWORK_ID_BYTES
    assert genesis_v1.draw_network_id() != genesis_v1.draw_network_id()
    # In the text of the program: no clock, no other generator, and the one draw in its own function.
    tree = ast.parse((ROOT / "scripts" / "genesis_v1.py").read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                for alias in node.names}
    imported |= {(node.module or "").split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert not imported & {"time", "datetime", "random", "uuid", "os"} and "secrets" in imported
    draws = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
             and node.value.id == "secrets"]
    owner = {child: function.name for function in ast.walk(tree) if isinstance(function, ast.FunctionDef)
             for child in ast.walk(function)}
    assert [owner.get(node) for node in draws] == ["draw_network_id"]


def test_nothing_in_the_node_imports_the_program_and_it_stands_in_the_scripts():
    """The program is a tool of the operators, in scripts/: nothing in the
    node or the explorer names it, and the generator of the devnet and the
    helpers of the tests build their genesis with it."""
    assert (ROOT / "scripts" / "genesis_v1.py").exists() and not (ROOT / "tests" / "genesis_v1.py").exists()
    for directory in ("kern", "kern_explorer"):
        for path in sorted((ROOT / directory).rglob("*.py")):
            assert "genesis_v1" not in path.read_text(encoding="utf-8"), path
    assert "genesis_v1.build(" in (ROOT / "networks" / "devnet_bootstrap.py").read_text(encoding="utf-8")
    assert Path(genesis_v1.__file__).resolve() == (ROOT / "scripts" / "genesis_v1.py").resolve()


# ---------------------------------------------------------------------------
# A network that holds value, the wait of a backup key, a key file of structure version 1
# ---------------------------------------------------------------------------

MAINNET = "kern-mainnet-midgard"                # a `chain_id` that names a main network
UNPUBLISHED = bytes(range(0x5A, 0x7A))          # a seed of this file alone, of neither form the guards look for


def _valued(argv: list[str]) -> list[str]:
    """The same run with the periods of a network that holds value."""
    for name, value in chain_v1.VALUED.items():
        argv = _with(argv, f"--{name.replace('_', '-')}", str(value))
    return argv


def _mainnet(argv: list[str]) -> list[str]:
    """The same run for a main network, which holds value and says so: its
    periods are those of such a network, the wait of the note among them
    (tests/chain_v1.py), and its blocks hold one creation and one call of a
    contract and add 81,920 bytes to the contracts at most."""
    argv = _with(_valued(argv), "--chain-id", MAINNET)
    for option, value in (("--creations-per-block", "1"), ("--calls-per-block", "1"),
                          ("--contract-bytes-per-block", "81920")):
        argv = _with(argv, option, value)
    return argv + ["--holds-value"]


def _published(number: int) -> str:
    """The address that a seed of one byte repeated 32 times gives."""
    return keys.Keypair(bytes([number]) * 32, NETWORK).address


@pytest.mark.parametrize("change", [
    pytest.param(lambda d: [], id="its validator is an identity of the tests"),
    pytest.param(lambda d: ["--guardian-key", str(_key_file(d, 7))], id="a guardian by the key file of a public seed"),
    pytest.param(lambda d: ["--fund-key", str(_key_file(d, 8)), "1000"], id="an account by the key file of a "
                                                                            "public seed"),
    pytest.param(lambda d: ["--fund", _published(0xF1), "1000"], id="the address of a placeholder account"),
    pytest.param(lambda d: ["--fund", _published(0xFA), "1000"], id="the address of the faucet of the devnet"),
    pytest.param(lambda d: ["--fund", _published(1), "1000"], id="the address of a validator of the devnet"),
    pytest.param(lambda d: ["--fund", _published(0x9B), "1000"], id="the address of a guardian of the devnet"),
    pytest.param(lambda d: ["--validator", str(_key_file(d, 97, bytes([5]) * 32)), str(STAKE)],
                 id="the fifth validator of a devnet"),
    pytest.param(lambda d: ["--fund-key", str(_key_file(d, 97, bytes([5]) * 32)), "1000"],
                 id="an account by the key file of the fifth validator of a devnet"),
])
def test_a_main_network_made_of_public_seeds_is_refused_and_nothing_is_written(tmp_path, capsys, change):
    """A genesis of a network that holds value, and whose validators,
    guardians or funded accounts are made of the seeds the repository
    publishes (the placeholder seeds, those of a devnet and the numbered
    identities of the tests): whoever reads the repository holds their keys.
    The program refuses to write it, as the node refuses to start from it, by
    the key file it is given or by the address."""
    argv = _mainnet(_given(tmp_path))
    if change(tmp_path):
        argv = _with(argv, "--validator", str(_key_file(tmp_path, 99, UNPUBLISHED)), str(STAKE)) + change(tmp_path)
    code, out, err = _run(argv, capsys)
    assert code == 1 and out == "" and err.startswith("refused: ") and "holds value" in err, err
    assert "public seeds" in err, err
    assert not (tmp_path / "genesis.json").exists()


# The seeds of a devnet of four validators, the one `scripts/devnet.py up` starts: its validators, its faucet and its
# three guardians. networks/devnet_bootstrap.py publishes them.
DEVNET_SEEDS = [*(devnet_bootstrap.VALIDATOR_SEED(number) for number in range(4)), devnet_bootstrap.FAUCET_SEED,
                *devnet_bootstrap.GUARDIAN_SEEDS]


@pytest.mark.parametrize("role", ["a validator", "a guardian", "a funded account"])
def test_a_main_network_made_of_the_seeds_of_the_devnet_is_refused_and_nothing_is_written(tmp_path, capsys, role):
    """The devnet publishes its seeds as the tests do theirs: they are among
    the seeds both guards know, and a genesis of a network that holds value
    and is made of one of them is refused by the program, which writes
    nothing."""
    assert set(DEVNET_SEEDS) <= set(kern.node.public_seeds()) and len(DEVNET_SEEDS) == 8
    seed = {"a validator": DEVNET_SEEDS[0], "a guardian": DEVNET_SEEDS[5], "a funded account": DEVNET_SEEDS[4]}[role]
    published = _key_file(tmp_path, 98, seed)
    change = {"a validator": ["--validator", str(published), str(STAKE)],
              "a guardian": ["--guardian-key", str(published)],
              "a funded account": ["--fund-key", str(published), "1000"]}[role]
    argv = _with(_mainnet(_given(tmp_path)), "--validator", str(_key_file(tmp_path, 99, UNPUBLISHED)), str(STAKE))
    code, out, err = _run(argv + change, capsys)
    assert code == 1 and out == "" and err.startswith("refused: ") and "holds value" in err, err
    assert "public seeds" in err and not (tmp_path / "genesis.json").exists()


def test_a_main_network_is_refused_a_guardian_of_the_devnet_given_by_its_address(tmp_path, capsys):
    """A guardian given by its key file is refused for the seed it holds.
    Given by its address alone, it is refused as the node refuses it."""
    guardian = keys.Keypair(DEVNET_SEEDS[5], NETWORK).address
    argv = _with(_mainnet(_given(tmp_path)), "--validator", str(_key_file(tmp_path, 99, UNPUBLISHED)), str(STAKE))
    code, out, err = _run(argv + ["--guardian", guardian], capsys)
    assert (code, out) == (1, "") and not (tmp_path / "genesis.json").exists()
    assert err == f"refused: genesis '{MAINNET}' holds value, and its guardians are made from public seeds: " \
                  f"{[guardian]}\n"


def test_the_node_refuses_a_main_network_whose_validator_is_one_of_the_devnet():
    """The node, given such a genesis without the program: a validator of
    the devnet, on a main network (kern.node.check_genesis_safety)."""
    pair, guardians = keys.Keypair(DEVNET_SEEDS[1], NETWORK), [chain_v1.address(f"guardian {n}") for n in range(3)]
    genesis = genesis_v1.build(NETWORK, chain_v1.MOMENT, MAINNET, "json", chain_v1.address("the treasury"),
                               guardians, [(pair.public_key, pair.backup_key, STAKE)], [], dict(EIGHT),
                               {**chain_v1.CONSTANTS, **chain_v1.VALUED, "creations_per_block": 1,
                                "calls_per_block": 1, "contract_bytes_per_block": 81_920}, holds_value=True)
    with pytest.raises(kern.node.GenesisRefused, match="holds value, and its validators hold keys"):
        kern.node.check_genesis_safety(genesis)


def _signing_file(directory: Path) -> Path:
    """The signing file of an account of two seeds that nobody published: what a network that holds value asks for."""
    path = directory / "signing.json"
    keyfile.write_apart(path, directory / "backup.json", UNPUBLISHED, UNPUBLISHED[::-1], NETWORK)
    return path


def test_control_a_main_network_of_seeds_nobody_published_is_written(tmp_path, capsys):
    argv = _with(_mainnet(_given(tmp_path)), "--validator", str(_signing_file(tmp_path)), str(STAKE))
    code, out, err = _run(argv, capsys)
    assert code == 0, err
    written = _read(tmp_path / "genesis.json")
    assert written["state"]["chain_id"] == MAINNET and written["holds_value"] is True
    assert kern.node.load_genesis(str(tmp_path / "genesis.json")) == written


def test_a_network_that_holds_value_is_refused_what_the_node_refuses_of_it(tmp_path, capsys):
    """What the node refuses of a network that holds value, the program
    refuses to write: a fee floor that is off, backup keys that wait less
    than the value of the note, offences reported for less than a day, a
    period of the weights above twice that wait, first proposals dated too
    near to the clock of a validator, or too far behind it, blocks that hold
    more than one creation or more than one call of a contract or that add
    too much to the contracts, and epochs that are too short. Without
    `--holds-value` the same run is a network of tests, and is written."""
    mine = _with(_given(tmp_path), "--validator", str(_key_file(tmp_path, 99, UNPUBLISHED)), str(STAKE))
    for name, argv, said in (
            ("off.json", _mainnet(mine) + ["--fee-floor-off-on-a-network-nobody-else-joins"],
             "holds value, and its fee floor is off"),
            ("short.json", _with(_mainnet(mine), "--backup-key-delay-blocks", "400"),
             "holds value, and its backup keys wait 400 levels, fewer than the 1,209,600 of the note"),
            ("window.json", _with(_mainnet(mine), "--report-window-blocks", "86399"),
             "holds value, and an offence can be reported for 86,399 levels, fewer than 86,400"),
            ("period.json", _with(_with(_mainnet(mine), "--weight-period-blocks", "2433600"),
                                  "--delegation-unbonding-blocks", "2520000"),
             "holds value, and its weights change every 2,433,600 levels, more than 2,419,200"),
            ("near.json", _with(_mainnet(mine), "--behind-seconds", "9"),
             "holds value, and its validators vote for a first proposal dated up to 9 seconds behind their clock, "
             "which is not within 10 and 300"),
            ("far.json", _with(_mainnet(mine), "--behind-seconds", "301"),
             "holds value, and its validators vote for a first proposal dated up to 301 seconds behind their clock, "
             "which is not within 10 and 300"),
            ("creations.json", _with(_mainnet(mine), "--creations-per-block", "2"),
             "holds value, and its blocks hold up to 2 creations of contracts, more than the 1 whose cost to a node "
             "is measured"),
            ("calls.json", _with(_mainnet(mine), "--calls-per-block", "1024"),
             "holds value, and its blocks hold up to 1,024 calls of contracts, more than the 1 whose cost to a node "
             "is measured"),
            ("bytes.json", _with(_mainnet(mine), "--contract-bytes-per-block", "81921"),
             "holds value, and its blocks add up to 81,921 bytes to the contracts of the state, more than 81,920"),
            ("epoch.json", _with(_with(_with(_mainnet(mine), "--epoch-blocks", "14399"),
                                       "--weight-period-blocks", "1238314"),
                                 "--delegation-unbonding-blocks", "2476628"),
             "holds value, and its epochs last 14,399 levels, fewer than 14,400")):
        code, out, err = _run(_with(argv, "--out", str(tmp_path / name)), capsys)
        assert code == 1 and out == "" and err == f"refused: genesis '{MAINNET}' {said}\n", err
        assert not (tmp_path / name).exists()
    code, _, err = _run(_with(mine + ["--fee-floor-off-on-a-network-nobody-else-joins"], "--out",
                              str(tmp_path / "tests.json")), capsys)
    assert code == 0, err
    assert "holds_value" not in _read(tmp_path / "tests.json")


def test_a_network_of_tests_is_told_that_its_blocks_hold_more_executions_than_what_is_measured(tmp_path, capsys):
    """A run that does not say that its network holds value is given the two
    bounds it asks for, and the program says of each one that is above the
    measured value that it is. It says nothing of a bound of 1."""
    said = {"creations_per_block": "creations_per_block: {:,}, above the 1 whose cost to a node is measured",
            "calls_per_block": "calls_per_block: {:,}, above the 1 whose cost to a node is measured"}
    for number, (creations, calls) in enumerate(((1, 1), (2, 1), (1, 7), (1_024, 2**32 - 1))):
        argv = _with(_with(_given(tmp_path, f"{number}.json"), "--creations-per-block", str(creations)),
                     "--calls-per-block", str(calls))
        code, out, err = _run(argv, capsys)
        assert (code, err) == (0, "")
        given = {"creations_per_block": creations, "calls_per_block": calls}
        assert {name: _read(tmp_path / f"{number}.json")["state"]["constants"][name] for name in given} == given
        assert [line for line in out.splitlines() if "measured" in line] == [
            said[name].format(value) for name, value in given.items() if value > 1]


def test_the_program_and_the_node_have_one_source_for_the_bounds_of_a_block():
    """What the program gives without an argument is what the node lets a
    network that holds value have at most."""
    assert (kern.node.MOST_CONTRACT_BYTES_PER_BLOCK, kern.node.LEAST_EPOCH_BLOCKS) == (81_920, 14_400)
    assert genesis_v1.MOST_CONTRACT_BYTES_PER_BLOCK is kern.node.MOST_CONTRACT_BYTES_PER_BLOCK
    assert (kern.node.MEASURED_CREATIONS_PER_BLOCK, kern.node.MEASURED_CALLS_PER_BLOCK) == (1, 1)
    assert genesis_v1.MEASURED_CREATIONS_PER_BLOCK is kern.node.MEASURED_CREATIONS_PER_BLOCK
    assert genesis_v1.MEASURED_CALLS_PER_BLOCK is kern.node.MEASURED_CALLS_PER_BLOCK
    assert (genesis_v1.DEFAULTS["creations_per_block"], genesis_v1.DEFAULTS["calls_per_block"]) == (1, 1)
    text = (ROOT / "scripts" / "genesis_v1.py").read_text(encoding="utf-8")
    assert '"creations_per_block": MEASURED_CREATIONS_PER_BLOCK' in text
    assert '"calls_per_block": MEASURED_CALLS_PER_BLOCK' in text
    assert '"contract_bytes_per_block": MOST_CONTRACT_BYTES_PER_BLOCK' in text


def test_a_genesis_that_names_a_main_network_is_written_only_with_holds_value(tmp_path, capsys):
    """A main network holds value: a run whose `chain_id` holds `mainnet`
    and that does not say the network holds value is refused, and nothing
    is written, as the node refuses to start from such a genesis."""
    mine = _with(_given(tmp_path), "--validator", str(_signing_file(tmp_path)), str(STAKE))
    argv = _mainnet(mine)[:-1]
    code, out, err = _run(argv, capsys)
    assert code == 1 and out == "" and err.startswith(f"refused: genesis '{MAINNET}' names a main network, and does "
                                                      "not say that it holds value"), err
    assert not (tmp_path / "genesis.json").exists()
    code, _, err = _run(argv + ["--holds-value"], capsys)
    assert code == 0, err


def test_the_backup_key_waits_the_value_of_the_note_unless_a_run_gives_another(tmp_path, capsys):
    """The one constant the note gives a value for: 1,209,600 levels, about
    fourteen days at one level per second, for a network that holds value
    (note, section 6.4). A run that gives another, a network of tests,
    has its own."""
    argv = _without(_valued(_given(tmp_path, "note.json")), "--backup-key-delay-blocks")
    code, _, err = _run(argv, capsys)
    assert code == 0, err
    assert _read(tmp_path / "note.json")["state"]["constants"]["backup_key_delay_blocks"] == 1_209_600
    code, _, err = _run(_with(_given(tmp_path, "short.json"), "--backup-key-delay-blocks", "7"), capsys)
    assert code == 0, err
    assert _read(tmp_path / "short.json")["state"]["constants"]["backup_key_delay_blocks"] == 7


def test_a_declaration_counts_and_a_first_proposal_is_dated_behind_by_the_values_of_the_program(tmp_path, capsys):
    """Two more constants have a value of the program: the time a
    declaration counts, 1,209,600 levels as the wait of a backup key, and
    how far behind its clock a validator lets the block of a first proposal
    be dated, 30 seconds (docs/api-stability.md, section 9.7). A run that
    gives others has its own."""
    argv = _without(_without(_valued(_given(tmp_path, "defaults.json")), "--declaration-blocks"), "--behind-seconds")
    code, _, err = _run(argv, capsys)
    assert code == 0, err
    constants = _read(tmp_path / "defaults.json")["state"]["constants"]
    assert (constants["declaration_blocks"], constants["behind_seconds"]) == (1_209_600, 30)
    argv = _with(_with(_given(tmp_path, "given.json"), "--declaration-blocks", "9"), "--behind-seconds", "45")
    code, _, err = _run(argv, capsys)
    assert code == 0, err
    constants = _read(tmp_path / "given.json")["state"]["constants"]
    assert (constants["declaration_blocks"], constants["behind_seconds"]) == (9, 45)


def _v1_key_file(directory: Path, number: int, network: bytes, address: str | None = None) -> Path:
    path = directory / f"v1-{number}-{network.hex()[:8]}.json"
    path.write_text(json.dumps({"address": address or keys.Keypair(identities_v1.seed(number), network).address,
                                "derivation": "KERN-KEY-DERIVATION-V2", "network_id": network.hex(),
                                "seed_hex": identities_v1.seed(number).hex()}), encoding="utf-8")
    return path


def test_a_key_file_of_structure_version_1_is_read_on_the_network_it_names(tmp_path, capsys):
    """A key file that names its network gives its seed on that network.
    One of another network, and one whose address is not the address of
    its own keys, the key file of a rotated key, are refused: a genesis
    records the first keys of a validator, whose hash is its address."""
    good = _with(_given(tmp_path, "good.json"), "--validator", str(_v1_key_file(tmp_path, 0, NETWORK)), str(STAKE))
    code, _, err = _run(good, capsys)
    assert code == 0, err
    assert _read(tmp_path / "good.json")["state"]["validators"][0]["address"] == identities_v1.identity(0).address
    other = _v1_key_file(tmp_path, 0, OTHER)
    code, out, err = _run(_with(_given(tmp_path, "other.json"), "--validator", str(other), str(STAKE)), capsys)
    assert code == 1 and out == "" and err == (f"refused: the key file {other} is of the network {OTHER.hex()}, "
                                              f"not of {NETWORK.hex()}\n"), err
    rotated = _v1_key_file(tmp_path, 1, NETWORK, identities_v1.identity(0).address)
    code, out, err = _run(_with(_given(tmp_path, "rotated.json"), "--validator", str(rotated), str(STAKE)), capsys)
    assert code == 1 and out == "" and err == (f"refused: the key file {rotated} signs for "
                                              f"{identities_v1.identity(0).address}, "
                                              "which is not the address of its own keys: a genesis records the "
                                              "first keys of an account\n"), err
    assert not (tmp_path / "other.json").exists() and not (tmp_path / "rotated.json").exists()
