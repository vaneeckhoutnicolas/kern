# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The program that writes a genesis of structure version 1 writes one a node could start from.

tests/genesis_v1.py builds a genesis in the order that section 9.15 of
docs/api-stability.md and the note ask for: the network identifier
first, the keys of the validators derived for that network, the
addresses of the funded accounts and of the guardians, the first state
with its nine parameters and its fifteen constants, checked, and the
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
  the program has no value of its own, and a wrong input is refused with
  nothing written;
- nothing secret is in the file or in what the program says.

Nothing in the node uses the program: it stands with the helpers of the
tests, and the test of the inventory reads scripts/, where it is not.
"""

from __future__ import annotations

import ast
import hashlib
import json
import subprocess
import sys
import traceback
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import genesis_v1
import identities_v1
from kern import keys, nesting, schemas, transition
from kern import state as kern_state

ROOT = Path(__file__).resolve().parent.parent
NETWORK = identities_v1.NETWORK
OTHER = bytes(range(0xC0, 0xE0))                # another network
STAKE = chain_v1.STAKE
# The eight parameters a run gives, the fee floor being on unless a run says otherwise, and the fifteen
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
    """The arguments that give the eight parameters and the fifteen constants."""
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
    eight parameters and the fifteen constants, the treasury, the
    validators and the guardians are given, and the program has no value
    of its own for any of them: without one it writes nothing, and names
    what is missing. The network identifier alone has a way of its own: it
    is drawn, as the note says (its section 3.1)."""
    parser = genesis_v1.arguments()
    required = {action.dest: action for action in parser._actions if action.required}
    for name in [*EIGHT, *chain_v1.CONSTANTS, "out", "timestamp", "chain_id", "state_root_function", "validators"]:
        assert name in required and required[name].default is None, name
    assert set(required) == {*EIGHT, *chain_v1.CONSTANTS, "out", "timestamp", "chain_id", "state_root_function",
                             "validators"}
    defaults = {action.dest: action.default for action in parser._actions if action.dest != "help"}
    assert {name: default for name, default in defaults.items() if default not in (None, False, [])} == {}
    whole = _given(tmp_path)
    flags = [f"--{name.replace('_', '-')}" for name in [*EIGHT, *chain_v1.CONSTANTS]]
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
        ("an unbonding shorter than an epoch", _with(whole, "--delegation-unbonding-blocks", "119"),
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
    # No member of the genesis is named for a seed.
    names: set[str] = set()
    remaining = [json.loads(data)]
    while remaining:
        item = remaining.pop()
        if isinstance(item, dict):
            names |= set(item)
            remaining += item.values()
        elif isinstance(item, list):
            remaining += item
    assert names and not [name for name in names if "seed" in name]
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
    program = [sys.executable, "-B", str(ROOT / "tests" / "genesis_v1.py")]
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
    tree = ast.parse((ROOT / "tests" / "genesis_v1.py").read_text(encoding="utf-8"))
    imported = {alias.name.split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.Import)
                for alias in node.names}
    imported |= {(node.module or "").split(".")[0] for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    assert not imported & {"time", "datetime", "random", "uuid", "os"} and "secrets" in imported
    draws = [node for node in ast.walk(tree) if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
             and node.value.id == "secrets"]
    owner = {child: function.name for function in ast.walk(tree) if isinstance(function, ast.FunctionDef)
             for child in ast.walk(function)}
    assert [owner.get(node) for node in draws] == ["draw_network_id"]


def test_nothing_in_the_node_imports_the_program_and_it_stands_with_the_helpers_of_the_tests():
    """The program imports kern.keys and kern.state, which the node does
    not use yet: it is no script, since the test of the inventory reads
    scripts/ and refuses there what imports them. Nothing outside the
    tests names it."""
    assert (ROOT / "tests" / "genesis_v1.py").exists() and not (ROOT / "scripts" / "genesis_v1.py").exists()
    for directory in ("kern", "kern_explorer", "scripts", "networks"):
        for path in sorted((ROOT / directory).rglob("*.py")):
            assert "genesis_v1" not in path.read_text(encoding="utf-8"), path
    source = " ".join((ROOT / "tests" / "genesis_v1.py").read_text(encoding="utf-8").split())
    assert "This is no test file, and nothing in the node uses it." in source
