# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Seven pages say what the code does, and no more.

- docs/merkle-trie.md said that a verifier needs a root taken from a block
  header and a proof, and nothing else of the state. A proof of an account
  is checked against the root of the accounts, which no header carries.
- docs/skald-language.md and the head of kern/skald/__init__.py said that
  a static type checker was to come. It reads every contract before it is
  originated.
- docs/attestations.md said that a Skald contract reads attestations with
  a built-in function. Skald has no such function.
- docs/consensus-wire.md says what computing a state root costs: O(state)
  per block.
- README.md gave `init` the genesis file of the repository, from which no
  node starts. Its quick start builds a genesis first, and its commands
  run as the page writes them.
- docs/api-stability.md and docs/setup-validator.md said that a migration
  of the database runs by itself when a node starts, and nothing of a
  data directory of another format: a node refuses it, and nothing
  migrates it.
- No page says how many minutes the tests take. Six of them gave a figure
  that was older than the suite it described.

Each page is tested next to the code it describes.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest

import kern.skald
from kern.chain import empty_state, state_root_hex
from kern.crypto import KernKeypair, blake2b256
from kern.node import cmd_init, load_chain
from kern.skald import SkaldError, interpret_origination, parse
from kern.skald.typecheck import type_check
from kern.storage import Storage
from kern.trie import state_root_trie_hex, trie_from_state, verify_proof

ROOT = Path(__file__).resolve().parent.parent
ZERO = "kn1" + "0" * 33
ALICE = "kn1" + "a" * 33
BOB = "kn1" + "b" * 33


def _page(name: str) -> str:
    return " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())


def a_state(function: str) -> dict:
    state = empty_state()
    state["state_root_function"] = function
    state["balances"] = {ALICE: 5, BOB: 7}
    state["nonces"] = {ALICE: 1}
    state["total_supply"] = 12
    return state


# ---------------------------------------------------------------------------
# 1. A proof of an account, and what a block header carries
# ---------------------------------------------------------------------------

def test_the_page_of_the_trie_says_what_a_proof_is_checked_against():
    page = _page("merkle-trie.md")
    assert ("It is the v0.4 piece that commits to the accounts with a root against which an account can be "
            "proved.") in page
    assert "The verifier needs: - The root of the accounts, `root_hex` - The `Proof` object" in page
    assert ("That is enough to verify \"the accounts under this root hold an account at this address with this "
            "balance and nonce\", without trusting the node that produced the proof and without the other "
            "accounts.") in page
    assert "A block header does not carry that root." in page
    assert ("With the function `trie`, the `state_root` of a header is the hash of the state in which the root of "
            "the accounts stands for the three tables of accounts: to tie a proof to a header, a verifier also "
            "needs every other field of that state, hashes them with the root of the accounts as "
            "`kern/chain.py::state_root_hex` does, and compares the result with `state_root`.") in page
    assert ("With the function `json`, the default, a header commits to no trie, and a proof of an account cannot "
            "be tied to it.") in page
    assert "No light client exists today." in page
    assert "(an account can be proved against a root)" in page
    for gone in ("(from a block header)", "no need to download the rest of the state", "any state read can be proved",
                 "a real state commitment scheme that supports light-client proofs"):
        assert gone not in page, gone


@pytest.mark.parametrize("function", ["json", "trie"])
def test_control_a_proof_of_an_account_is_checked_against_the_root_of_the_accounts_and_no_other(function):
    state = a_state(function)
    proof, account = trie_from_state(state).prove_account(ALICE)
    assert account["balance"] == 5 and account["nonce"] == 1
    assert verify_proof(state_root_trie_hex(state), proof)
    assert not verify_proof(state_root_hex(state), proof)           # what a header carries


def test_control_with_the_other_fields_of_the_state_a_proof_is_tied_to_the_state_root_of_the_trie():
    """What the page tells a verifier to do: the root of the accounts, the
    proof, every other field of the state, and the hash the chain makes."""
    state = a_state("trie")
    accounts_root = state_root_trie_hex(state)
    proof, _ = trie_from_state(state).prove_account(ALICE)
    assert verify_proof(accounts_root, proof)
    others = {name: value for name, value in state.items() if name not in ("balances", "nonces", "contracts")}
    hashed = json.dumps({**others, "accounts_root": accounts_root}, sort_keys=True, separators=(",", ":"))
    assert blake2b256(hashed.encode("utf-8"), key=b"kern.state").hex() == state_root_hex(state)
    # Another supply under the same accounts is another state root: the other fields are needed.
    richer = copy.deepcopy(state)
    richer["total_supply"] += 1
    assert state_root_trie_hex(richer) == accounts_root and state_root_hex(richer) != state_root_hex(state)


# ---------------------------------------------------------------------------
# 2. The type checker of Skald reads a contract before it is originated
# ---------------------------------------------------------------------------

def test_the_page_of_the_language_says_that_the_type_checker_reads_a_contract_first():
    page = _page("skald-language.md")
    assert ("Storage assignments are type-checked twice: by the static type checker before a contract is "
            "originated ([typecheck.md](typecheck.md)), and at runtime, value by value.") in page
    assert "A future static type checker" not in page
    assert "a separate compile step will catch errors before origination" not in page
    left_out = page.split("## What's not in v0.1")[1].split("## Implementation notes")[0]
    assert "Static type checking" not in left_out and "**Compound types**" in left_out


def test_the_head_of_the_interpreter_says_the_same():
    head = " ".join(kern.skald.__doc__.split())
    assert ("It is statically typed: a type checker (kern.skald.typecheck) reads a contract before it is "
            "originated, and this interpreter checks values again at runtime: what an operator takes, what a "
            "condition and the message of a `require` are, what a field, a parameter or a `let` is given, and "
            "what a view or an internal function that declares a type returns.") in head
    assert "would type-check at compile time" not in head and "MVP interpreter" not in head


def test_control_a_contract_with_a_type_error_is_refused_before_anything_runs():
    """The entry point that holds the error is never called: the type
    checker read it at the origination."""
    code = 'contract C { storage { n: int, } entry f() { n = "x"; } }'
    assert [str(error) for error in type_check(code)] != []
    with pytest.raises(SkaldError, match="cannot assign string to n of type int"):
        interpret_origination(code, {}, sender=ZERO, self_addr=ZERO, balance=0)
    sound = 'contract C { storage { n: int, } entry f() { n = 1; } }'
    assert interpret_origination(sound, {}, sender=ZERO, self_addr=ZERO, balance=0) == {"n": 0}


# ---------------------------------------------------------------------------
# 3. Skald does not read the attestation registry
# ---------------------------------------------------------------------------

def test_the_page_of_attestations_says_that_a_contract_does_not_read_them_yet():
    page = _page("attestations.md")
    section = page.split("## 9. Composing with Skald contracts")[1].split("## 10.")[0]
    assert ("A Skald contract cannot read the attestation registry yet: Skald has four built-in identifiers, "
            "`sender`, `amount`, `self` and `balance`, and no built-in function "
            "([`skald-language.md`](skald-language.md)).") in section
    assert ("A built-in that reads the latest attestation of an issuer for a subject, `attestation_latest`, is "
            "planned and not written.") in section
    assert "It is not Skald of today: the reader refuses it." in section
    assert "is introduced in v1.1-rc" not in page and "full builtin reference" not in page
    assert "can read attestations via the standard storage-access pattern" not in page


def test_every_contract_the_page_of_attestations_gives_as_skald_is_read():
    text = (ROOT / "docs" / "attestations.md").read_text(encoding="utf-8")
    blocks = [block for language, block in re.findall(r"```([a-zA-Z]*)\n(.*?)```", text, re.DOTALL)
              if language == "skald"]
    sketches = [block for language, block in re.findall(r"```([a-zA-Z]*)\n(.*?)```", text, re.DOTALL)
                if language != "skald" and "attestation_latest" in block]
    assert len(sketches) == 1                                   # the sketch is there, and not given as Skald
    for block in blocks:
        parse(block)
        assert type_check(block) == [], block[:60]
    with pytest.raises(SkaldError):
        parse(sketches[0])


def test_control_skald_has_no_function_named_attestation_latest():
    code = 'contract C { storage { n: int, } entry f() { n = attestation_latest(1); } }'
    with pytest.raises(SkaldError, match="call to unknown function 'attestation_latest'"):
        interpret_origination(code, {}, sender=ZERO, self_addr=ZERO, balance=0)


# ---------------------------------------------------------------------------
# 4. What computing a state root costs
# ---------------------------------------------------------------------------

def test_the_page_of_the_wire_says_that_a_state_root_is_computed_from_the_state():
    """The root of a state covers every field of the state, with either
    function (tests/test_state_root_fields.py). The page says that its
    computation is O(state) per block, and nothing else of its cost."""
    page = _page("consensus-wire.md")
    assert ("This bounds the per-block persistence cost; state-root computation itself remains O(state) per "
            "block.") in page
    assert "bounded by" not in page.split("This bounds the per-block persistence cost;")[1].split(". ")[0]
    assert "is bounded by the governance-swappable" not in page


# ---------------------------------------------------------------------------
# 5. The quick start of the README
# ---------------------------------------------------------------------------

def _quick_start() -> list[str]:
    """The commands of the first block of the quick start, one per entry: a
    line that ends with a backslash goes with the next, and a comment is
    left out."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    block = readme.split("## Quick start")[1].split("```bash\n")[1].split("```")[0].replace("\\\n", " ")
    lines = [" ".join(line.split("#")[0].split()) for line in block.splitlines()]
    return [line for line in lines if line]


def test_the_quick_start_of_the_readme_runs_as_it_is_written(tmp_path):
    """The quick start gave `init` the genesis file of the repository, which
    names no moment and no proposer: no node is initialised from it
    (tests/test_genesis_block.py). It builds a genesis first. Its commands
    are run here as the page writes them, up to the one that starts the
    node, in a directory of their own."""
    python = [command for command in _quick_start() if command.startswith("python ")]
    assert [command.split(" --")[0] for command in python] == [
        "python scripts/generate_keys.py", "python scripts/build_genesis.py",
        "python -m kern.node init", "python -m kern.node start"]

    for command in python[:3]:
        words = shlex.split(command)[1:]
        if words[0].startswith("scripts/"):
            words[0] = str(ROOT / words[0])
        done = subprocess.run([sys.executable, *words], cwd=tmp_path, capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": str(ROOT)})
        assert done.returncode == 0, (command, done.stderr)

    key, built, init, start = (shlex.split(command) for command in python)
    genesis = init[init.index("--genesis") + 1]
    assert genesis == built[built.index("--out") + 1] != "genesis.json"     # not the file of the repository
    assert built[built.index("--validator") + 1].split(":")[0] == key[key.index("--out") + 1]
    assert start[start.index("--baker-key") + 1] == key[key.index("--out") + 1]
    assert start[start.index("--data-dir") + 1] == init[init.index("--data-dir") + 1]

    storage = Storage(str(tmp_path / init[init.index("--data-dir") + 1]))
    try:
        chain = load_chain(storage)
    finally:
        storage.close()
    assert chain.height == 0 and len(chain.validators) == 1


def test_the_readme_does_not_call_the_genesis_of_the_repository_a_file_a_node_starts_from():
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "executable [`genesis.json`]" not in readme
    assert ("This table now matches [`genesis.json`](genesis.json), the source of truth for the planned "
            "distribution. A node does not start from that file: the quick start builds one.") in readme


# ---------------------------------------------------------------------------
# 6. What an upgrade does not do to a data directory
# ---------------------------------------------------------------------------

def test_the_page_of_stability_says_that_a_database_of_another_format_is_not_migrated():
    """Section 3.4 says that added tables and columns are migrated when a
    node starts, which is what the storage does for its mempool. It said
    nothing of a database of another format: a node does not start on it."""
    section = _page("api-stability.md").split("### 3.4 Storage schema")[1].split("## 4. Beta surfaces")[0]
    assert ("Migrations for added tables/columns are allowed in v1.x and will be transparent (auto-applied at "
            "node startup).") in section
    assert ("The database also carries a format number, in the header of its file, which `init` writes: "
            f"{kern.storage.STORAGE_FORMAT} today. A node does not start on a data directory that has another "
            "number, or none, and writes nothing in its database. A node of another version wrote it, or it was "
            "restored from an export that does not keep the number, and no migration is defined for it: the "
            "version that wrote it runs it, or it is initialised again and synchronised from its peers. No "
            "network beyond the devnet exists (section 9).") in section


def test_the_guide_of_the_validator_says_what_an_upgrade_does_not_convert():
    page = _page("setup-validator.md")
    before, step = page.split("## Step 14 \u2014 Upgrade procedure")
    step = step.split("## Common issues")[0]
    assert ("If the upgrade includes a database schema migration, the node will run it automatically at startup "
            "(see [api-stability.md](api-stability.md) \u00a73.4).") in step
    assert ("A node does not start on a data directory whose format number is not its own: that is not a "
            "migration, and nothing is converted (same section). The version that wrote the directory runs it, "
            "or the directory is initialised again and synchronised from its peers. The signing journal of a "
            "validator is in that directory: read what is said of it above before removing anything.") in step
    assert "**Keep the signing journal with the data directory.**" in before          # what "above" is


def test_control_a_node_does_not_start_on_a_data_directory_of_another_format(tmp_path):
    """What the two pages say of the node: the directory `init` leaves has
    the format number of the node, and with another number the node does
    not start. tests/test_snapshot_restart.py has the other cases."""
    validator = KernKeypair.generate()
    genesis = {
        "timestamp": 1_794_000_000,
        "genesis_proposer": {"address": validator.address, "pubkey": validator.public_key_b58},
        "validators": [{"address": validator.address, "pubkey": validator.public_key_b58, "stake": 1_000_000_000}],
        "balances": {validator.address: 11_000_000_000},
    }
    (tmp_path / "genesis.json").write_text(json.dumps(genesis), encoding="utf-8")
    data = tmp_path / "node"
    assert cmd_init(argparse.Namespace(genesis=str(tmp_path / "genesis.json"), data_dir=str(data))) == 0

    storage = Storage(str(data))
    try:
        assert storage.format_number() == kern.storage.STORAGE_FORMAT
        assert load_chain(storage).height == 0
        for number, version in ((0, "an earlier"), (kern.storage.STORAGE_FORMAT + 1, "a later")):
            storage.conn.execute(f"PRAGMA user_version = {number}")
            with pytest.raises(RuntimeError, match=f"{version} version of the node wrote it"):
                load_chain(storage)
    finally:
        storage.close()


# ---------------------------------------------------------------------------
# 7. No page says how many minutes the tests take
# ---------------------------------------------------------------------------

SAY_THE_SUITE = ("README.md", "docs/index.md", "docs/setup-developer.md", "docs/whitepaper.md",
                 "kern_site/github.html", "kern_site/whitepaper.html")


def test_no_page_says_how_many_minutes_the_tests_take():
    """Six pages said that the suite passes "in about 3 minutes", or "in ~3
    min". The figure was written for a shorter suite, and every test added
    since made it less true; how long the tests take also depends on the
    machine. The pages say "several minutes", and no page gives a figure."""
    pages = [ROOT / "README.md", *sorted((ROOT / "docs").rglob("*.md")), *sorted((ROOT / "kern_site").glob("*.html"))]
    said = {}
    for path in pages:
        for line in path.read_text(encoding="utf-8").splitlines():
            if re.search(r"\b(passed|pass) in\b", line):
                said.setdefault(path.relative_to(ROOT).as_posix(), []).append(line)
    assert sorted(said) == sorted(SAY_THE_SUITE)
    for name, lines in said.items():
        assert len(lines) == 1, name
        assert re.search(r"\b\d+ (tests should pass|passed) in several minutes\b", lines[0]), name
        assert not re.search(r"in (about |around |~ ?)?\d", lines[0]), name
