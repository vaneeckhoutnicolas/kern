# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Six pages say what the code does, and no more.

- docs/skald-language.md and the head of kern/skald/__init__.py said that
  a static type checker was to come. It reads every contract before it is
  originated.
- docs/attestations.md said that a Skald contract reads attestations with
  a built-in function. Skald has no such function.
- docs/consensus-wire.md says what computing a state root costs: O(state)
  per block.
- README.md gives `init` the genesis of a devnet it writes first: no node
  starts from the distribution table of the repository. Its commands run
  as the page writes them, and so does its example of a delegation.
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
import asyncio
import html
import io
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from fractions import Fraction
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "networks"))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import chain_v1
import check_vectors_upstream
import devnet_bootstrap
import genesis_v1
import identities_v1
import kern.node
import kern.skald
import kern_wallet
import node_v1
import test_a_false_signature_at_every_door as doors
import test_queue_of_executions as queues
import test_rpc_paths as interface
from kern import bft, consensus, keyfile, keys, network, rpc, schemas, state, transition
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger, door, read_genesis
from kern.node import cmd_init, load_chain
from kern.rollup import BRIDGE_SKALD
from kern.rpc import build_app
from kern.skald import SkaldError, interpret_origination, parse
from kern.skald.typecheck import type_check
from kern.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
ZERO = "kn1" + "0" * 33
ALICE = "kn1" + "a" * 33
BOB = "kn1" + "b" * 33


def _page(name: str) -> str:
    return " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())


# ---------------------------------------------------------------------------
# 1. The type checker of Skald reads a contract before it is originated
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


def _in_branches(first: str, second: str = "", after: str = "") -> list:
    """What the type checker says of an entry whose `if` holds `first`,
    whose `else` holds `second`, and that `after` follows."""
    return type_check("contract C { storage { n: int, } entry e(b: bool, p: int) { let held: int = 1; "
                      f"if (b) {{ {first} }} else {{ {second} }} {after} }} }}")


def test_the_page_of_the_language_says_how_far_a_name_declared_in_a_branch_reaches():
    """The sentence of the page, then the checker on each of its cases."""
    assert ("A name that a `let` declares in a branch of an `if` can be read until the end of that branch, and "
            "nowhere after it: the other branch, the code that follows the `if` and another `if` may each declare the "
            "same name again, with another type. A `let` never takes a name that is already in reach, nor the name of "
            "a storage field.") in _page("skald-language.md")
    assert not _in_branches("let x: int = 1; n = x;")
    assert _in_branches("let x: int = 1;", "n = x;") and _in_branches("let x: int = 1;", after="n = x;")
    assert not _in_branches("let x: int = 1;", 'let x: string = "a";', "let x: bool = true;")
    assert not _in_branches("let x: int = 1;", after='if (b) { let x: string = "a"; }')
    for taken in ("held", "p", "n"):
        assert _in_branches(f"let {taken}: int = 1;"), taken


def test_the_page_of_the_language_says_what_a_block_carries_and_where_it_is_read(tmp_path):
    """The table gives the values the genesis program writes, and the
    command of the page reads those of a genesis."""
    text = (ROOT / "docs" / "skald-language.md").read_text(encoding="utf-8").split("### What a block carries")[1]
    text = text.split("\n## ")[0]
    given = {name: int(value.replace(",", "")) for name, value in
             re.findall(r"^\| `(\w+)` \| [^|]+ \| ([\d,]+) \|", text, re.M)}
    assert given == {name: genesis_v1.DEFAULTS[name] for name in
                     ("creations_per_block", "calls_per_block", "contract_bytes_per_block")}
    held = chain_v1.genesis(chain_v1.first_state([(identities_v1.identity(0), 10**9)]))
    (tmp_path / "my-genesis.json").write_bytes(keys.canonical_json(held))
    command = re.search(r'python -c "([^"]+)"', text).group(1)
    done = subprocess.run([sys.executable, "-c", command], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0 and str(dict(sorted(held["state"]["constants"].items()))) in done.stdout
    said = " ".join(text.split())
    assert "One that adds more than `contract_bytes_per_block` by itself fails." in said and "No vote changes a constant" in said


def test_two_pages_say_which_characters_of_a_code_weigh_more_than_a_byte():
    """The characters are weighed with `keys.canonical_json`, every one
    below U+0080 and three above. The share is that of the longest code in a
    block of the bound of the genesis program, and a creation is tried on
    each side of it."""
    def weight(text: str) -> int:
        return len(keys.canonical_json(text)) - 2               # less its two quotation marks

    named = {'"': "a quotation mark", "\\": "a backslash", "\t": "a tab", "\n": "a line feed",
             "\r": "a carriage return", "\b": "a backspace", "\f": "a form feed"}
    low = [chr(point) for point in range(0x80)]
    assert {character for character in low if weight(character) == 2} == set(named)
    six = {character for character in low if weight(character) == 6}
    assert six == {character for character in low if character < " "} - set(named)
    assert all(weight(character) == len(character.encode("utf-8"))
               for character in [*low, "\u0080", "\u2028", "\U00010348"] if character not in named and character not in six)
    *first, last = named.values()
    listed = f"{', '.join(first)} and {last}"
    stability, language = _page("api-stability.md"), _page("skald-language.md")
    assert f"The canonical JSON writes in two bytes {listed}, and in six every other character below U+0020." in stability
    assert f"Some characters count for two bytes: {listed}. Every other character below U+0020 counts for six." in language

    longest, bound = schemas.LIMITS["code_bytes"], genesis_v1.DEFAULTS["contract_bytes_per_block"]
    room = bound - transition._weight({"code": "a" * longest, "storage": {}})
    assert round(longest / room) == 4                           # each of them adds one byte
    assert "more than about one character in four is written in two bytes does not fit" in stability
    assert "more than about one character in four counts for two does not fit" in language

    note = "contract Note { storage { n: int, } entry add() { n = n + 1; } }"
    holder = identities_v1.identity(301)
    before = {"balances": {holder.address: 10}, "contracts": {}, "contract_bytes_per_block": bound}

    def created(piece: str) -> str:
        """What a creation does, of the longest code filled with a comment that repeats a piece."""
        code = (note + piece * ((longest - len(note)) // len(piece))).ljust(longest)
        assert len(code) == longest
        sent = chain_v1.sent(holder, "originate", 0, code=code, initial_storage={"n": 1})
        return transition.contract(holder.network_id, before, [sent])["did"][0]

    for character in named:
        assert (created("////" + character), created("//" + character)) == ("originated", "adds_too_much")
    assert (created("/" * 39 + "\x01"), created("////" + "\x01")) == ("originated", "adds_too_much")

    # One example of the repository, as it is, then with tabs, then with the other line end: more in each hundred.
    spaced = (ROOT / "kern" / "skald" / "examples" / "counter.skald").read_text(encoding="utf-8")
    tabbed = re.sub(r"(?m)^(?: {4})+", lambda found: "\t" * (len(found[0]) // 4), spaced)
    ended = spaced.replace("\n", "\r\n")
    share = [Fraction(weight(text), len(text.encode("utf-8"))) for text in (spaced, tabbed, ended)]
    assert "\t" in tabbed and "\t" not in spaced and share[0] < min(share[1:])
    for page in (stability, language):
        assert ("A code indented with tabs, or whose lines end with a carriage return and a line feed, holds more of these "
                "characters than one of the same length indented with spaces, whose lines end with a line feed.") in page


def test_the_page_of_the_language_says_what_an_origination_and_a_call_must_name():
    """An address the origination leaves out, or a parameter the call
    leaves out or adds, makes the operation fail on a chain."""
    page = _page("skald-language.md")
    assert "| `address` | none: on a chain, an origination names every field of the type `address`, or fails |" in page
    assert ("the `params` of a `call` name every parameter of its entry and nothing else, or the call fails") in page
    holder = identities_v1.identity(301)
    before = {"balances": {holder.address: 10}, "contracts": {}, "contract_bytes_per_block": 10**6}
    code = "contract C { storage { who: address, n: int, } entry add(by: int) { n = n + by; } }"
    made = chain_v1.sent(holder, "originate", 1, code=code, initial_storage={"who": holder.address})
    at = keys.contract_address(holder.network_id, schemas.transaction_id(holder.network_id, made))
    done = transition.contract(holder.network_id, before, [
        chain_v1.sent(holder, "originate", 0, code=code, initial_storage={"n": 1}), made,
        *(chain_v1.sent(holder, "call", 2, recipient=at, amount=0, entry="add", params=params)
          for params in ({}, {"by": 1, "more": 1}, {"by": 1}))])
    assert done["did"] == ["address_not_named", "originated", "wrong_parameters", "wrong_parameters", "called"]


# ---------------------------------------------------------------------------
# 2. Skald does not read the attestation registry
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


# What a report and a slash read beside what they name, on a state in which nobody validates: short waits, empty tables.
ACCUSED = {"weight_period_blocks": 2, "backup_key_delay_blocks": 1, "delegation_unbonding_blocks": 302,
           "report_window_blocks": 300, "validators": [], "consensus_set": [], "delegations": {},
           "delegation_unbonding": [], "pending_slashes": [], "consensus_slashes": [], "protocol": []}


def test_the_page_of_attestations_says_what_contradicts_and_what_a_slash_takes():
    """The three transactions of the page, on the tables of a state: one
    subject stated twice is a contradiction, two subjects are none, and
    neither is an attestation revoked in an earlier block. The example of
    the page is what the code takes from a bond of 1 KRN."""
    text = (ROOT / "docs" / "attestations.md").read_text(encoding="utf-8")
    calls = re.findall(r'send\("(\w+)", fee=[\d_]+, (.*?)\)(?: *#.*)?\n(?:```|    )', text.split("## 3. Transactions")[1].split(
        "## 4.")[0], re.S)
    assert [kind for kind, _ in calls] == ["attest", "revoke_attestation", "slash_attestation_equivocation"]
    issuer, reporter = identities_v1.identity(301), identities_v1.identity(302)
    said = {"schema_id": "price.btc-usd", "claim": {"price_usd": 70000, "timestamp": 1775520000}}

    def reported(second: str, revoke_first: bool) -> dict:
        tables = {"level": 5, "balances": {issuer.address: 10**7}, "attestations": {}}
        made = [chain_v1.sent(issuer, "attest", nonce, amount=10**6, params={**said, "subject": subject, "claim": claim})
                for nonce, subject, claim in ((0, "BTC@493200", said["claim"]), (1, second, {"price_usd": 70001}))]
        names = [schemas.attestation_id(issuer.network_id, tx).hex() for tx in made]
        tables.update(transition.attest(issuer.network_id, tables, made[:1]))
        if revoke_first:
            revoked = chain_v1.sent(issuer, "revoke_attestation", 2, params={"attestation_id": names[0]})
            tables.update(transition.attest(issuer.network_id, tables, [revoked]))
        tables.update(transition.attest(issuer.network_id, {**tables, "level": 6}, made[1:]))
        report = chain_v1.sent(reporter, "slash_attestation_equivocation", 0, params={
            "attestation_id_1": names[0], "attestation_id_2": names[1]})
        return transition.slash({**tables, **ACCUSED, "level": 7}, [report])

    taken = reported("BTC@493200", False)
    assert taken["credits"] == {issuer.address: 2 * 10**6 - 300_000, reporter.address: 30_000}
    assert (taken["did"], taken["burned"]) == (["slashed"], 270_000)
    assert "300 000 taken → 30 000 to whoever reports → 270 000 burned, and 700 000 returns to the issuer" in text
    for second, revoke_first in (("BTC@493201", False), ("BTC@493200", True)):
        assert reported(second, revoke_first)["burned"] == 0, second
    held = next(iter(taken["attestations"].values()))
    shown = set(re.findall(r'^        (?:# )?"(\w+)"', text.split("## 4. State layout")[1].split("## 5.")[0], re.M))
    assert set(held) | {"revoked_at"} == shown


def test_control_skald_has_no_function_named_attestation_latest():
    code = 'contract C { storage { n: int, } entry f() { n = attestation_latest(1); } }'
    with pytest.raises(SkaldError, match="call to unknown function 'attestation_latest'"):
        interpret_origination(code, {}, sender=ZERO, self_addr=ZERO, balance=0)


# ---------------------------------------------------------------------------
# 3. What computing a state root costs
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
# 4. The quick start of the README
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
    """No node is initialised from the genesis.json of the repository, a
    table of the distribution (tests/test_genesis_block.py): the quick
    start writes a devnet of one validator first. Its commands are run here
    as the page writes them, up to the one that starts the node, in a
    directory of their own."""
    python = [command for command in _quick_start() if command.startswith("python ")]
    assert [command.split(" --")[0] for command in python] == [
        "python networks/devnet_bootstrap.py", "python -m kern.node init", "python -m kern.node start"]

    for command in python[:2]:
        words = shlex.split(command)[1:]
        if words[0].endswith(".py"):
            words[0] = str(ROOT / words[0])
        done = subprocess.run([sys.executable, *words], cwd=tmp_path, capture_output=True, text=True,
                              env={**os.environ, "PYTHONPATH": str(ROOT)})
        assert done.returncode == 0, (command, done.stderr)

    written, init, start = (shlex.split(command) for command in python)
    devnet = written[written.index("--out") + 1]
    assert init[init.index("--genesis") + 1] == f"{devnet}/genesis.json"          # not the file of the repository
    assert start[start.index("--data-dir") + 1] == init[init.index("--data-dir") + 1]
    key_file = tmp_path / start[start.index("--baker-key") + 1]
    assert key_file.parent == tmp_path / devnet / "keys"

    storage = Storage(str(tmp_path / init[init.index("--data-dir") + 1]))
    try:
        chain = load_chain(storage)
    finally:
        storage.close()
    assert chain.height == 0 and len(chain.validators) == 1
    assert chain.validators[0]["address"] == keyfile.identity(key_file, chain.network_id)[1]


def test_the_delegation_the_readme_shows_is_taken_by_the_door_of_a_node(tmp_path, monkeypatch):
    """The example of a delegation, run as the page writes it, against the
    genesis of the quick start: its two reads are answered as the interface
    of a node answers them, and what it sends passes the door of a node."""
    done = subprocess.run([sys.executable, str(ROOT / "networks" / "devnet_bootstrap.py"), "--validators", "1", "--out",
                           "data/devnet"], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    chain = Ledger(read_genesis((tmp_path / "data" / "devnet" / "genesis.json").read_bytes()))
    sent = []

    def opened(asked):
        if isinstance(asked, str):
            path = asked.removeprefix("http://localhost:8732")
            answer = {"/chain/health": {"network_id": chain.network_id.hex(), "chain_id": chain.state["chain_id"]},
                      "/chain/validators": chain.validators}.get(path)
            return io.BytesIO(json.dumps(answer or {"nonce": 0, "has_key": False}).encode("utf-8"))
        sent.append((asked.full_url, asked.data))
        return io.BytesIO(b"{}")

    text = (ROOT / "README.md").read_text(encoding="utf-8")
    example = text.split("## Delegate KRN to a validator")[1].split("```python\n")[1].split("```")[0]
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(urllib.request, "urlopen", opened)
    exec(compile(example, "README.md", "exec"), {})
    (address, body), = sent
    assert address == "http://localhost:8732/chain/inject_transaction"
    tx = schemas.receive("transaction", body, chain.network_id)
    assert door(chain.network_id, chain.state, tx) is None


def test_the_readme_does_not_call_the_genesis_of_the_repository_a_file_a_node_starts_from():
    readme = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert "executable [`genesis.json`]" not in readme
    assert ("This table now matches [`genesis.json`](genesis.json), the source of truth for the planned "
            "distribution. A node does not start from that file: the quick start builds one.") in readme


# ---------------------------------------------------------------------------
# 5. What an upgrade does not do to a data directory
# ---------------------------------------------------------------------------

def test_the_page_of_stability_says_that_a_database_of_another_format_is_not_migrated():
    """Section 3.4 says that added tables and columns are migrated when a
    node starts, which is what the storage does for its mempool. It said
    nothing of a database of another format: a node does not start on it."""
    section = _page("api-stability.md").split("### 3.4 Storage schema")[1].split("## 4. Beta surfaces")[0]
    assert ("Migrations for added tables/columns are allowed and are transparent (auto-applied at node startup)."
            ) in section
    assert ("The database also carries a format number, in the header of its file, which `init` writes: "
            f"{kern.storage.STORAGE_FORMAT} today. A node does not start on a data directory that has another "
            "number, or none, and writes nothing in its database. A node of another version wrote it, or it was "
            "restored from an export that does not keep the number, and no migration is defined for it: the "
            "version that wrote it runs it, or it is initialised again and synchronised from its peers. No "
            "network beyond the devnet exists (section 9).") in section


def _of_stability(start: str, end: str) -> str:
    return (ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8").split(start)[1].split(end)[0]


def test_the_page_of_stability_names_every_kind_of_transaction():
    kinds = re.findall(r"^- `(\w+)`$", _of_stability("### 2.1 Transaction format", "### 2.2 "), re.M)
    assert sorted(kinds) == sorted(schemas.KINDS) and len(kinds) == 15
    assert "There are fifteen kinds:" in _of_stability("### 2.1 Transaction format", "### 2.2 ")


def test_the_page_of_stability_says_what_leaves_a_bond_and_after_how_long():
    """Section 2.12 gives a period to a delegation and none to the stake of
    a validator: a transaction names a validator to delegate to it, to
    accuse it or to vote, and none adds one or gives its stake back. The
    numbers it gives are those of the code."""
    said = " ".join(_of_stability("### 2.12 Staking and delegation", "### 2.13 ").split())
    assert "No kind of transaction adds a validator, removes one, or withdraws its own stake." in said
    assert not [kind for kind in schemas.KINDS if re.search("validator|stake", kind)
                and kind not in ("delegate_stake", "undelegate_stake")]
    constants = devnet_bootstrap.DEVNET_CONSTANTS
    assert (f"`delegation_unbonding_blocks` blocks after the block in which it stops weighing, a constant that the "
            f"genesis fixes, never lower than `weight_period_blocks` plus `report_window_blocks`; "
            f"{constants['delegation_unbonding_blocks']:,} blocks on a devnet") in said
    assert (f"takes effect at a multiple of `weight_period_blocks`, the first one that comes `backup_key_delay_blocks` "
            f"blocks later or more; {constants['weight_period_blocks']} and {constants['backup_key_delay_blocks']} "
            "blocks on a devnet") in said
    assert f"for `report_window_blocks` blocks, {constants['report_window_blocks']:,} on a devnet" in said
    assert "Least stake of a validator**: 1 mukrn." in said and f"1 to {state.LIMITS['validators']:,}." in said
    # The rates, on a stake and on a delegation of 1,000 mukrn: what is taken, who receives it, what is burned.
    validator, other = "v", "o"
    tables = {**ACCUSED, "level": 4, "balances": {}, "validators": [{"address": validator, "stake": 1_000}],
              "consensus_set": [{"address": validator, "stake": 2_000}],
              "delegations": {other: {"validator": validator, "amount": 1_000,
                                      "tranches": [{"level": 1, "amount": 1_000}]}},
              "pending_slashes": [{"validator": validator, "offence": 1, "reporter": "r", "due": 4}]}
    after = transition.mature(tables)
    assert after["bitten"] == [{"validator": validator, "reporter": "r", "received": 30, "burned": 270 + 300}]
    assert after["validators"][0]["stake"] == 700 and after["delegations"][other]["amount"] == 700
    assert "30 parts in 100 of the stake of the validator, and of each delegation to it" in said
    assert "a tenth of what is taken from the stake of the validator; the rest is burned" in said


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
    made = node_v1.files(tmp_path)
    data = tmp_path / "node"
    assert cmd_init(argparse.Namespace(genesis=str(made.genesis_file), data_dir=str(data))) == 0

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
# 6. No page says how many minutes the tests take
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


# ---------------------------------------------------------------------------
# 7. What a node does with its peers
# ---------------------------------------------------------------------------

def _wire(heading: str) -> str:
    text = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    return " ".join(text.split(f"## {heading}\n")[1].split("\n## ")[0].split())


def test_the_page_of_the_wire_names_the_frames_and_the_members_of_each():
    """The frames of the page are those of the schemas, member by member."""
    text = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    rows = {kind: set(re.findall(r"`(\w+)`", members)) for kind, members in
            re.findall(r"^\| `(\w+)`\s*\| ((?:`\w+`(?:, )?)+)\s*\|", text, re.M)}
    assert rows == {kind: {name for name, _, _ in check.fields if name != "kind"}
                    for kind, check in schemas.FRAME.variants.items()}


def test_the_page_of_the_wire_gives_the_bounds_of_a_costly_peer():
    said = _wire("Message kinds")
    assert f"{network.MAX_MSG_BYTES:,} bytes, the connection is closed" in said
    assert (f"{network.MAX_CONNECTIONS} connections in all, and {network.MAX_CONNECTIONS_PER_ADDRESS} incoming ones "
            "from one host;") in said
    assert f"{network.REFUSALS_PER_CONNECTION} refused frames on a connection: one more closes it." in said
    assert network.SEND_QUEUE_BYTES == network.MAX_MSG_BYTES + 4 + 2**20
    assert network.SEND_QUEUE_TOTAL_BYTES == 4 * network.SEND_QUEUE_BYTES
    assert "of one frame of the largest size and a mebibyte more, and four times that for the whole node" in said
    assert f"{network.WRITE_SECONDS:.0f} seconds for a peer to take what is written to it." in said
    assert f"is not connected again for {network.PARTED_SECONDS:.0f} seconds." in said
    assert network.THREAD_BYTES == 2**20 and "A frame longer than a mebibyte is read in a thread of its own" in said


def test_the_page_of_the_wire_gives_the_window_and_the_seconds_of_the_node():
    assert f"the window of the engine, {bft.MAX_ROUND_DISTANCE} rounds on each side." in _wire(
        "Proposals travel as full blocks")
    # Ten seconds ahead of the clock: a block dated ten seconds ahead is applied, and one dated eleven is not.
    assert [transition.ahead({"timestamp": 100 + n}, 100) for n in (10, 11)] == [False, True]
    assert "A block dated more than 10 seconds ahead of the clock is not invalid." in _wire("The moment of a block")


# ---------------------------------------------------------------------------
# 8. The fee floor and the stakes
# ---------------------------------------------------------------------------

def test_the_page_of_the_fee_floor_gives_the_values_of_a_devnet_and_the_cap():
    text = (ROOT / "docs" / "fee-floor.md").read_text(encoding="utf-8")
    values = dict(re.findall(r"^\| `(\w+)` \| [^|]+ \| `(\w+)`", text, re.M))
    devnet = {name: str(value) for name, value in devnet_bootstrap.DEVNET_PARAMETERS.items() if name in values}
    assert values == {"fee_floor_enabled": "true", **devnet} and len(values) == 4
    said = " ".join(text.split())
    assert f"not above {state.FEE_FLOOR_CAP:,} mukrn" in said
    assert f"{schemas.LIMITS['transaction_bytes']:,} times `fee_floor_per_byte`" in said
    # A genesis of the program has its floor on, and one that holds value cannot start without it.
    assert "The fee floor is **on** in a genesis the genesis program writes" in said
    assert "off by default" not in said


def test_two_pages_say_that_the_bound_on_the_bytes_of_the_contracts_is_no_price():
    """The two parameters that count bytes price and bound a transaction
    and a block: none prices what a contract writes in the state."""
    said = "That bound is not enough for a network that holds value: a price for each byte that a contract writes comes before one."
    assert said in _page("tokenomics.md") and said in " ".join(_site("how-it-works.html").split())
    assert {name for name in devnet_bootstrap.DEVNET_PARAMETERS if "byte" in name} == {"fee_floor_per_byte", "max_block_bytes"}


def test_the_page_of_the_stakes_gives_the_periods_of_a_devnet_and_the_rates_of_the_code():
    said = " ".join((ROOT / "docs" / "staking.md").read_text(encoding="utf-8").split())
    constants = devnet_bootstrap.DEVNET_CONSTANTS
    assert f"`delegation_unbonding_blocks` in the genesis of the network, {constants['delegation_unbonding_blocks']:,} "\
        "blocks on a devnet" in said
    assert (f"Proposer selection reads `draw_weights`, taken again every `epoch_blocks` blocks "
            f"({constants['epoch_blocks']} on a devnet), when the block of that level opens, and nothing moves it "
            "before the next one.") in said
    assert f"every `weight_period_blocks` blocks ({constants['weight_period_blocks']} on a devnet)" in said
    assert f"`backup_key_delay_blocks` blocks later ({constants['backup_key_delay_blocks']} on a devnet)" in said
    assert f"for `report_window_blocks` blocks ({constants['report_window_blocks']:,} on a devnet)" in said
    # The levels of the example: a bond of level 1 000, and its end asked at level 3 000.
    weighs, stops = (state.matures_at(constants, level) for level in (1_000, 3_000))
    back = f"{stops + constants['delegation_unbonding_blocks']:,}".replace(",", " ")
    for level in (f"from level {weighs // 1_000} {weighs % 1_000}", f"at level {stops // 1_000} {stops % 1_000};",
                  f"at level {back}."):
        assert level in said, level
    # What a proposer of 100,000 receives of 1,000 with a delegation of 900,000 to it, as the example says.
    assert "V receives 190 mukrn, Alice 810 mukrn." in said
    assert _shared(1_000, 100_000, {"alice": 900_000}) == {"v": 190, "alice": 810}


def _shared(received: int, stake: int, delegated: dict) -> dict:
    """What a proposer and its delegators receive of a reward that the
    treasury takes nothing of, by the code of a block (kern.transition)."""
    before = {"total_supply": 10**12, "validators": [{"address": "v", "stake": stake}],
              "delegations": {name: {"validator": "v", "amount": amount} for name, amount in delegated.items()},
              "treasury_address": "t",
              "parameters": {"i_min_ppm": 1_000_000, "i_max_ppm": 1_000_000, "target_staking_ratio_ppm": 0,
                             "target_block_time_ms": 1_000, "treasury_share_ppm": 0}}
    before["total_supply"] = received * 31_557_600
    given = transition.reward(before, "v")
    return {name: amount for name, amount in given["credits"].items() if amount}


# ---------------------------------------------------------------------------
# 9. The guides of the operators
# ---------------------------------------------------------------------------

class _Shell:
    """The commands of a guide, read as a Unix shell reads them and run
    without one: a system may have no shell, and on Windows the program
    named `bash` is the door of another system. It reads what the guides
    use, and refuses the rest: words, quotes, a line that goes on after a
    backslash, `NAME=value`, `$NAME`, `$(command)`, a `for` over words, and
    a text given to a program by `<<WORD`. A command is `python`, the
    interpreter of the tests, `date +%s`, or `mkdir -p` of one directory
    under the one it runs in; one that fails ends the run."""

    def __init__(self, here: Path, **environment: str):
        # A text given to a program is UTF-8, as the page is, whatever the code page of the system.
        self.here, self.names = here, {}
        self.environment = {**os.environ, "PYTHONIOENCODING": "utf-8", **environment}

    def run(self, script: str) -> str:
        """What the commands write, one after the other."""
        said, lines = [], script.replace("\\\n", "").splitlines()
        while lines:
            line, given = lines.pop(0).strip(), None
            loop = re.fullmatch(r"for (\w+) in (.+); do", line)
            if loop:
                end = lines.index("done")
                for word in self._words(loop[2]):
                    self.names[loop[1]] = word
                    said.append(self.run("\n".join(lines[:end])))
                del lines[:end + 1]
                continue
            if re.search(r"<<\w+$", line):
                line, word = line.rsplit("<<", 1)
                given = "\n".join(lines[:lines.index(word)]) + "\n"
                assert not set(given) & set("$`\\"), given            # a shell would write something else there
                del lines[:lines.index(word) + 1]
            words = self._words(line)
            named = re.fullmatch(r"([A-Z_]+)=(.*)", words[0], re.S) if len(words) == 1 else None
            if named:
                self.names[named[1]] = named[2]
            elif words:
                said.append(self._command(words, given))
        return "".join(said)

    def _command(self, words: list, given) -> str:
        if words == ["date", "+%s"]:
            return f"{int(time.time())}\n"
        if words[:2] == ["mkdir", "-p"] and len(words) == 3:
            made = (self.here / words[2]).resolve()
            assert made.is_relative_to(self.here.resolve()), words
            made.mkdir(parents=True, exist_ok=True)
            return ""
        assert words[0] == "python", words
        done = subprocess.run([sys.executable, *words[1:]], cwd=self.here, input=given, capture_output=True,
                              encoding="utf-8", env=self.environment)
        assert done.returncode == 0, (words, done.stderr)
        return done.stdout

    def _words(self, line: str) -> list:
        """The words of a line, once what it names is put in its place."""
        words, word, quote, at = [], None, "", 0
        while at < len(line):
            letter = line[at]
            at += 1
            if quote == "'" and letter != "'":
                word += letter
            elif letter in "'\"" and quote in ("", letter):
                word, quote = word or "", "" if quote else letter
            elif letter == "$":
                name = re.compile(r"\w+").match(line, at)
                if name:
                    value, at = self.names[name[0]], name.end()
                else:
                    end = self._closing(line, at)
                    value, at = self.run(line[at + 1:end]).rstrip("\n"), end + 1
                assert quote or len(value.split()) == 1, value          # a shell would make several words of it
                word = (word or "") + value
            elif quote:
                assert letter not in "\\`", line
                word += letter
            elif letter.isspace():
                words, word = words + [word] * (word is not None), None
            elif letter == "#" and word is None:
                break
            else:
                assert letter not in "\\`|&;<>()*?[]{}~!", line
                word = (word or "") + letter
        assert not quote, line
        return words + [word] * (word is not None)

    @staticmethod
    def _closing(line: str, at: int) -> int:
        """Where the parenthesis that opens at `at` closes, quotes put aside."""
        assert line[at] == "(", line
        depth, quote = 0, ""
        for place in range(at, len(line)):
            letter = line[place]
            if quote or letter in "'\"":
                quote = "" if letter == quote else quote or letter
            else:
                depth += (letter == "(") - (letter == ")")
                if depth == 0:
                    return place
        raise AssertionError(line)


@pytest.mark.parametrize("script, said", [
    ("NAME=one\npython -c \"import sys; print(sys.argv[1:])\" $NAME '$NAME' \"$NAME two\" x$NAME.json  # and no more",
     "['one', '$NAME', 'one two', 'xone.json']\n"),
    ("for name in one two; do\n  python -c \"print('$name')\"\ndone\n", "one\ntwo\n"),
    ("N=$(python -c \"print(len('(('))\")\npython -c \"print($N)\" \\\n    --more", "2\n"),
    ("python <<END\nfor i in range(2):\n    print(i, '\u2014')\nEND\npython -c 'print(\"after\")'\n",
     "0 \u2014\n1 \u2014\nafter\n"),
], ids=["names and quotes", "a loop", "the output of a command", "a text it is given"])
def test_control_the_commands_of_a_guide_are_read_as_a_shell_reads_them(tmp_path, script, said):
    assert _Shell(tmp_path).run(script) == said


@pytest.mark.parametrize("script", ["python -c \"import sys; sys.exit(3)\"", "cat genesis.json", "python x.py | python y.py",
                                    "python x.py > out.txt", "python <<END\nprint('$HOME')\nEND\n"])
def test_control_a_command_that_fails_or_that_is_not_read_ends_the_run(tmp_path, script):
    with pytest.raises(AssertionError):
        _Shell(tmp_path).run(script)
    assert list(tmp_path.iterdir()) == []


def test_the_commands_of_the_guide_build_a_genesis_that_a_node_takes(tmp_path):
    """The first three steps of docs/running-a-node.md, run as the page
    writes them: the keys of a network drawn there, its genesis, and the
    data directory, in a copy of the root of the repository, where the
    guide has its reader stand and where there is a genesis.json, the table
    of the distribution. Then what the page says of the bounds of a block is
    what that genesis holds."""
    here = tmp_path / "kern"
    here.mkdir()
    for part in ("kern", "scripts"):
        shutil.copytree(ROOT / part, here / part, ignore=shutil.ignore_patterns("__pycache__"))
    for name in ("genesis.json", "genesis_vesting.json"):
        shutil.copy(ROOT / name, here / name)
    page = (ROOT / "docs" / "running-a-node.md").read_text(encoding="utf-8")
    steps = page.split("### 1. Draw a network")[1].split("### 4. Start the node")[0]
    blocks = re.findall(r"```bash\n(.*?)```", steps, re.S)
    assert len(blocks) == 4
    printed = _Shell(here, PYTHONPATH=str(here), PYTHONDONTWRITEBYTECODE="1").run("\n".join(blocks))
    assert (here / "genesis.json").read_bytes() == (ROOT / "genesis.json").read_bytes()
    constants = json.loads((here / "my-genesis.json").read_bytes())["state"]["constants"]
    bounds = {name: constants[name] for name in ("calls_per_block", "contract_bytes_per_block", "creations_per_block",
                                                 "rescues_per_block")}
    assert str(bounds) in printed
    said = " ".join(steps.split())
    most, least = kern.node.MOST_CONTRACT_BYTES_PER_BLOCK, kern.node.LEAST_EPOCH_BLOCKS
    assert f"The program gives them 1, 1 and {most:,} unless a run gives others" in said
    assert list(bounds.values())[:3] == [kern.node.MEASURED_CALLS_PER_BLOCK, most,
                                         kern.node.MEASURED_CREATIONS_PER_BLOCK]
    assert (f"takes no more of any of the three, and its epochs last {least:,} levels at least: `init` and `start` "
            "refuse its genesis otherwise, and so does the program") in said
    assert f"and {least:,} at least on a network that holds value" in _page("consensus.md")
    assert f"for epochs of {least:,} levels at least" in _page("setup-foundation.md")
    assert f"{most:,} bytes of contracts a block, with epochs under {least:,} levels" in _page("setup-auditor.md")
    storage = Storage(str(here / "data" / "node1"))
    try:
        assert load_chain(storage).height == 0
    finally:
        storage.close()


# What a command holds that PowerShell does not read as a Unix shell does, or a program Windows does not have.
UNIX_ALONE = re.compile(r"\\\n|\$\(|<<\w|^\s*for .*; do$|^\s*(?:source|export|sudo|mkdir -p)\b|^[A-Z_]+=\S+ \w|\| (?:jq|head|grep)\b",
                        re.M)
THE_SHELL = re.compile(r"Unix shell|Linux server|Linux VM")


def test_a_guide_whose_commands_are_for_a_unix_shell_says_so_before_the_first(tmp_path):
    """An operator on Windows knows it before the first command that
    PowerShell does not read, in each guide and in the page of a devnet."""
    devnet_bootstrap.build(tmp_path, 1, 10**12, 10**12, 10**15)
    docs = ROOT / "docs"
    guides = [ROOT / "README.md", ROOT / "docker" / "README.md", tmp_path / "README.md", *sorted(docs.glob("setup-*.md")),
              *sorted(docs.glob("heimdall-*.md")), docs / "devnet.md", docs / "running-a-node.md",
              docs / "release-tagging.md"]
    first = {}
    for page in guides:
        text = page.read_text(encoding="utf-8")
        found = [block.start() for block in re.finditer(r"```bash\n(.*?)```", text, re.S) if UNIX_ALONE.search(block[1])]
        if found:
            first[page] = THE_SHELL.search(text[:found[0]]) is not None
    assert len(first) >= 14 and [str(page) for page, said in first.items() if not said] == []


def test_no_command_of_a_guide_writes_or_reads_a_genesis_under_the_name_of_the_table():
    """The genesis.json at the root of the repository is not one a node
    starts from. A command that names a file called so names its folder."""
    guides = [ROOT / "README.md", *(page for page in sorted((ROOT / "docs").glob("*.md")) if not HISTORY.match(page.name))]
    named = [f"{page.name}: {line.strip()[:90]}" for page in guides
             for block in re.findall(r"```bash\n(.*?)```", page.read_text(encoding="utf-8"), re.S)
             for line in block.splitlines() if re.search(r"(?<![\w/.-])genesis\.json", line.split("#")[0])]
    named += [f"{page.name}: {command[:90]}" for page in guides
              for command in re.findall(r"`([^`\n]* genesis\.json[^`\n]*)`", page.read_text(encoding="utf-8"))]
    assert not named, named


def test_the_guide_says_what_a_node_says_of_blocks_dated_behind_its_clock():
    """The words the page quotes are those of the line, its three readings
    are the ones the page gives, and the line is said by a node that was
    following the chain."""
    said = _page("running-a-node.md")
    watch = consensus.HeadWatch(1_000, 0.0)
    constants = {"behind_seconds": 30}
    assert watch.applied(constants, {"level": 1, "timestamp": 1_001, "payload_round": 0}, 0, 1_001, 1.0, 4.0) is None
    line = watch.applied(constants, {"level": 2, "timestamp": 1_002, "payload_round": 0}, 0, 1_400, 400.0, 4.0)
    quoted = re.search(r"`(block \.\.\. is dated [^`]+)`", said).group(1)
    at = 0
    for part in quoted.split("..."):
        assert part.strip(" :") in line[at:], part
        at = line.index(part.strip(" :"), at)
    assert ("Do not restart a node during a stop of the chain without a reason: a node that restarts no longer sees "
            "that the chain starts again in the past") in said
    readings = ("this node lost the chain and catches up with it", "the chain had stopped and starts again in the past",
                "the clock of this node is ahead")
    assert "The line gives three readings: {}, {}, or {}. The block is applied.".format(*readings) in said
    assert line.endswith("either {}, or {}, or {}. The block is applied".format(*readings))


def test_the_pages_give_how_long_the_first_rounds_last(tmp_path):
    """The seconds of the rounds 0, 1 and 2 of a node started without
    `--block-time`, from the base the node takes and the growth of a round."""
    started = kern.node.build_parser().parse_args(["start", "--data-dir", "x"]).block_time
    node = doors._node(tmp_path)
    node.block_time = started
    try:
        rounds = [consensus.round_timeout(node._base_timeout(), round_) for round_ in range(3)]
    finally:
        node.storage.close()
    first, second, third = (f"{seconds:g}" for seconds in rounds)
    assert f"{first} seconds for round 0 by default, {second} for round 1, {third} for round 2" in _page("consensus.md")
    assert f"{first} seconds for round 0 with the default block time of {started:g} second" in _page("bft.md")
    assert f"by default round 0 lasts {first} seconds, round 1 lasts {second}, round 2 lasts {third}" in _site("how-it-works.html")


@pytest.mark.parametrize("voters", [2, 3])
def test_the_guide_gives_the_weight_that_starts_a_chain_again_in_the_past(tmp_path, voters):
    """Four validators of one weight, and the block of a first proposal
    dated a day behind the clock of one of them. That one votes for nothing.
    Two of the others or the three of them vote: half of the weight, or
    three quarters. The block is final when the voters weigh what the page
    says, and not before."""
    more, share = re.search(r"can start it again (?:only )?when validators that hold (more than )?(\w+ \w+) of the weight",
                            _page("running-a-node.md")).groups()
    needed = {"a third": Fraction(1, 3), "a half": Fraction(1, 2), "two thirds": Fraction(2, 3), "three quarters": Fraction(3, 4)}[share]
    asked = [transition._more_than_two_thirds(held, 12) for held in range(13)]                 # what a certificate needs
    assert asked == [Fraction(held, 12) > needed if more else Fraction(held, 12) >= needed for held in range(13)]
    proposer, block, _ = doors._block(doors.SIGNED, dated=doors.DATED)
    keeper = next(pair for pair in doors.VALIDATORS if pair.address != proposer.address)
    others = [proposer, *(pair for pair in doors.VALIDATORS if pair.address not in (keeper.address, proposer.address))]
    node = doors._node(tmp_path, BakerConfig(Keyring(keeper.address, [keeper]), sign_from_level=1), clock=lambda: doors.DATED + 86_400)
    named = schemas.block_hash(identities_v1.NETWORK, block["header"]).hex()

    async def play():
        await node._on_proposal_msg({"block": block, "proposal": chain_v1.proposal(proposer, 1, 0, named)})
        for kind in ("preendorse", "endorse"):
            for pair in others[:voters]:
                await node._on_consensus_msg(chain_v1.vote(pair, kind, 1, 0, named))
        await asyncio.sleep(0)

    try:
        asyncio.run(play())
        assert not [vote for vote in node.network.votes if vote["validator"] == keeper.address]
        weight = Fraction(voters, len(doors.VALIDATORS))
        assert (node.chain.height == 1) == (weight > needed if more else weight >= needed)
        assert node.chain.height == voters - 2
    finally:
        node.storage.close()


def test_the_guide_of_the_validator_says_what_is_asked_of_its_clock_and_of_its_place():
    said = _page("setup-validator.md")
    assert "**A validator keeps the clock of its machine on time: that is part of what it owes the chain.**" in said
    assert (f"{genesis_v1.DEFAULT_BEHIND_SECONDS} seconds in a genesis the genesis program writes, unless a run gives another, and "
            f"{kern.node.LEAST_BEHIND_SECONDS} to {kern.node.MOST_BEHIND_SECONDS} for a network that holds value") in said
    assert ("**A validator node has several other validators among its peers, so that no single machine stands between "
            "it and the network.**") in said
    assert "No transaction registers a validator, adds to its stake or takes it back" in said


def test_the_guides_name_the_metrics_a_node_keeps():
    """A metric that an operator is told to watch is one that the node
    writes: its name stands in kern/node.py, and not in the list of the
    metrics alone."""
    written = (ROOT / "kern" / "node.py").read_text(encoding="utf-8")
    for page in ("setup-validator.md", "devnet.md"):
        named = set(re.findall(r"`(kern_\w+)`", (ROOT / "docs" / page).read_text(encoding="utf-8")))
        node = {name for name in named if name not in ("kern_chain_head_level", "kern_chain_head_age_seconds")}
        assert len(node) >= 5 and all(f'"{name}"' in written for name in node), sorted(node)


@pytest.mark.parametrize("name", ["setup-validator.md", "devnet.md"])
def test_a_guide_says_which_of_its_metrics_the_dashboard_of_the_devnet_does_not_draw(name):
    page = (ROOT / "docs" / name).read_text(encoding="utf-8")
    dashboard = (ROOT / "kern_explorer" / "monitoring" / "grafana" / "devnet-consensus.json").read_text(encoding="utf-8")
    rows = [metric for row in re.findall(r"^\| (`kern_[^|]+)\|", page, re.M) for metric in re.findall(r"`(kern_\w+)`", row)]
    left = [f"`{metric}`" for metric in rows if not re.search(rf"\b{metric}\b", dashboard)]
    assert len(rows) > 5 and f"draws them, but for {' and '.join(left)}" in page


def test_the_page_of_the_devnet_gives_the_values_of_its_genesis():
    said, constants = _page("devnet.md"), devnet_bootstrap.DEVNET_CONSTANTS
    for sentence in (f"epochs of {constants['epoch_blocks']} blocks",
                     f"weights that change every {constants['weight_period_blocks']} blocks",
                     f"a delegation held {constants['delegation_unbonding_blocks']:,} blocks after it ends",
                     f"released by a guardian within {constants['treasury_release_blocks']} blocks",
                     f"Two waits are short, {constants['backup_key_delay_blocks']} blocks",
                     f"its backup keys wait fewer than {kern.node.NOTE_BACKUP_KEY_DELAY_BLOCKS:,} blocks"):
        assert sentence in said, sentence
    assert constants["backup_key_delay_blocks"] == constants["declaration_blocks"]


HISTORY = re.compile(r"(v\d+(rc)?|phase-\w+)-changes|review-|audit-20|legal-audit")
# Two more pages say what was true at their date: the design of the locks and the internal review of a version.
DATED = {"v07-v08-v09-changes.md", "consensus-locking.md", "security-review-v11rc.md"}


def test_a_page_that_names_a_file_that_is_gone_says_that_it_keeps_its_date():
    """A page of today names files there are. A page of the history that
    names others says so under its title."""
    gone = []
    for page in [ROOT / "README.md", ROOT / "SECURITY.md", *sorted((ROOT / "docs").glob("*.md")),
                 *sorted((ROOT / "kern_site").glob("*.html"))]:
        text = page.read_text(encoding="utf-8")
        named = set(re.findall(r"(?<![\w/])(?:kern|scripts|networks|tests)/[\w/]+\.py\b", text))
        if all((ROOT / name).exists() for name in named):
            continue
        gone.append(page.name)
        assert HISTORY.match(page.name) or page.name in DATED, page.name
        opening = " ".join(text.split("\n## ")[0].split())
        assert re.search("as (it was|they were) written, with the names and the formats of (its|their) date", opening), page.name
    assert "consensus-locking.md" in gone and "legal-audit.md" in gone


def test_the_roadmap_says_that_no_rule_bounds_an_agent_today():
    """What the project expects of agents stands next to what the protocol
    does not do: of all the kinds of transactions, the one delegation is
    that of a stake."""
    track = _page("roadmap.md").split("## Track 5")[1].split("## Cross-track order")[0]
    assert ("an agent will be bounded by what it is allowed to execute, rather than by what it generates. Kern does not do "
            "this today: rights that a user delegates to an agent, verified by consensus, would be a protocol change") in track
    assert [kind for kind in schemas.KINDS if re.search("deleg|agent|right|allow|grant", kind)] == ["delegate_stake", "undelegate_stake"]


def test_every_command_of_the_wallet_that_a_page_gives_is_one_of_the_wallet():
    """The commands of the pages, their name, their options and their
    values, are read by the parser of the wallet. The pages of a past
    version are left as they were."""
    parser, read = kern_wallet.build_parser(), 0
    names = next(action for action in parser._actions if action.dest == "command").choices
    for page in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]:
        if HISTORY.match(page.name):
            continue
        text = page.read_text(encoding="utf-8").replace("\\\n", " ")
        for command in re.findall(r"scripts/kern_wallet\.py ([a-z][^`\n]*)", text):
            words = shlex.split(re.sub(r"<[^>]+>", "1", command), comments=True)
            try:
                if len(words) == 1:
                    assert words[0] in names, f"{page.name}: {command}"      # a command that a sentence names
                else:
                    parser.parse_args(words)
            except SystemExit:
                pytest.fail(f"{page.name}: {command}")
            read += 1
    assert read > 20


def _staked(tables: dict, level: int, constants: dict, *transactions: dict) -> list:
    """What each transaction does to the delegations of a state, and what
    it leaves in the balance of its sender."""
    did = []
    for tx in transactions:
        outcome = transition._stake(tables, level, constants, {"sender": "holder", "amount": 0, **tx})
        did.append((outcome, tables["balances"].get("holder", 0)))
    return did


def test_the_guide_of_the_delegator_says_how_a_delegation_changes_validator():
    """To change validator, the delegation ends first, then the unbonding
    period passes. The rule: a delegation to another validator fails while
    the first stands, and it stands for a wait after its end is asked; once
    it has ended, other KRN go at once and those that are unbonding wait."""
    guide = (ROOT / "docs" / "setup-delegator.md").read_text(encoding="utf-8")
    section = guide.split("## Step 7 (optional)")[1].split("\n---\n")[0]
    said = " ".join(section.split())
    assert ("To change validator, end the delegation first, then wait for the unbonding period, and delegate the same "
            "KRN when they are back in your balance") in said
    steps = [line for line in section.split("```bash\n")[1].split("```")[0].splitlines() if line]
    assert [line.split()[2] if line.startswith("python") else line[:29] for line in steps] == [
        "undelegate", "# After the unbonding period,", "delegate"]
    assert "Once the delegation has ended, other KRN of the same account can go to the new validator at once" in said
    assert "no waiting period" not in guide

    tables = {"balances": {"holder": 150},
              "validators": [{"address": "one", "stake": 1}, {"address": "two", "stake": 1}],
              "consensus_set": [{"address": "one", "stake": 1}, {"address": "two", "stake": 1}],
              "delegations": {}, "delegation_unbonding": [], "pending_slashes": []}
    waits = {name: ACCUSED[name] for name in ("weight_period_blocks", "backup_key_delay_blocks",
                                              "delegation_unbonding_blocks")}
    to = lambda validator, amount: {"kind": "delegate_stake", "amount": amount, "params": {"validator": validator}}
    assert _staked(tables, 1, waits, to("one", 100), to("two", 50), {"kind": "undelegate_stake"}, to("two", 50),
                   {"kind": "undelegate_stake"}) == [
        ("delegated", 50), ("other_validator", 50), ("ending", 50), ("other_validator", 50), ("ending_already", 50)]
    ended = transition.mature({**tables, **waits, "level": 2})
    tables.update({name: ended[name] for name in tables})
    assert _staked(tables, 3, waits, to("two", 100), to("two", 50)) == [("stake_not_held", 50), ("delegated", 0)]
    assert tables["delegation_unbonding"][0]["release_at"] == 2 + waits["delegation_unbonding_blocks"]
    constants = devnet_bootstrap.DEVNET_CONSTANTS
    assert f"{constants['delegation_unbonding_blocks']:,} blocks on a devnet" in guide
    # How long what is asked at a level waits, at the least and at the most.
    lasts = [state.matures_at(constants, level) - level for level in range(constants["weight_period_blocks"])]
    said_of = f"{min(lasts)} to {max(lasts)} blocks on a devnet"
    # How many times a list of 64 slashes can fill in one window of reports: it empties at each boundary.
    period, window = constants["weight_period_blocks"], constants["report_window_blocks"]
    assert f"and up to {-(-window // period)} times on a devnet" in _page("api-stability.md")
    assert f"On a devnet this can happen every {period} blocks for about a day" in guide
    assert guide.count(said_of) == 3 and f"from {said_of}" in _page("tokenomics.md")


# ---------------------------------------------------------------------------
# 10. The interface of a node
# ---------------------------------------------------------------------------

def _shape(value: object) -> object:
    """The names of an answer and the kinds of its values. An address that
    is the name of a member stands for any address, and a list for its
    first entry."""
    if isinstance(value, dict):
        return {("address" if name.startswith("kn1") else name): _shape(member) for name, member in value.items()}
    if isinstance(value, list):
        return [_shape(entry) for entry in value[:1]]
    return type(value).__name__


def test_the_page_of_the_interface_gives_the_answers_of_a_node(tmp_path):
    """Each example of docs/api.md has the members, by name and by kind,
    of what a node answers on that path, and no path is left out."""
    page = (ROOT / "docs" / "api.md").read_text(encoding="utf-8")
    sections = dict(re.findall(r"^## `((?:GET|POST) /[^`]+)`\n(.*?)(?=^## |\Z)", page, re.S | re.M))
    examples = {path: [json.loads(text) for text in re.findall(r"```json\n(.*?)```", section, re.S)]
                for path, section in sections.items()}
    node, built = interface._node(tmp_path)
    routes = {f"{route.method} {route.resource.canonical}" for route in build_app(node).router.routes()
              if route.method != "HEAD"}
    assert set(sections) == routes
    asked = {"GET /chain/head": "/chain/head", "GET /chain/block/{level}": "/chain/block/2",
             "GET /chain/balance/{address}": f"/chain/balance/{node_v1.RECIPIENT}",
             "GET /chain/nonce/{address}": f"/chain/nonce/{node_v1.RECIPIENT}",
             "GET /chain/validators": "/chain/validators", "GET /chain/health": "/chain/health",
             "GET /chain/governance": "/chain/governance"}
    sent = interface._transfer(node)
    answers = dict(zip([*asked, "injection", "GET /chain/mempool"], interface._asked(
        node, *asked.values(), ("/chain/inject_transaction", keys.canonical_json(sent)), "/chain/mempool")))
    built.storage.close()
    for path in [*asked, "GET /chain/mempool"]:
        [example], (status, answer) = examples[path], answers[path]
        said, given = _shape(example), _shape(answer)
        if path == "GET /chain/block/{level}":      # the block of the page holds no transaction
            given["block"]["transactions"] = given["transaction_ids"] = []
        assert status == 200 and said == given, path
    first = {name for name, _, needed in schemas.TRANSACTION.variants["transfer"].fields if not needed}
    assert first == {"public_key", "backup_key"}
    assert "carries the two keys of the account, `public_key` and `backup_key`" in page
    transfer, taken = examples["POST /chain/inject_transaction"]
    assert _shape(transfer) == _shape(sent) and _shape(taken) == _shape(answers["injection"][1])
    floor = devnet_bootstrap.DEVNET_PARAMETERS
    assert transfer["fee"] >= floor["fee_floor_base"] + floor["fee_floor_per_byte"] * len(keys.canonical_json(sent))


def test_the_page_of_the_interface_gives_the_bounds_of_a_client():
    said = " ".join((ROOT / "docs" / "api.md").read_text(encoding="utf-8").split())
    assert (f"One client address has {rpc.RATE_LIMIT_MAX} injections every {rpc.RATE_LIMIT_WINDOW_S:.0f} seconds, and "
            f"{rpc.READ_RATE_LIMIT_MAX} of all the other requests") in said
    assert (f"The node holds {rpc.MAX_CLIENT_CONNECTIONS} connections of clients at once, "
            f"{rpc.MAX_CLIENT_CONNECTIONS_PER_ADDRESS} from one host.") in said
    assert rpc.BODY_MAX_BYTES == 2**20
    assert (f"comes within {rpc.HEAD_SECONDS:.0f} seconds, its body within {rpc.BODY_SECONDS:.0f} seconds and a "
            f"mebibyte, and an answer is taken within {rpc.WRITE_SECONDS:.0f} seconds") in said


# ---------------------------------------------------------------------------
# 11. The guide of who writes a contract
# ---------------------------------------------------------------------------

DAPP = ROOT / "docs" / "setup-dapp-developer.md"


def _step(number: int, language: str) -> list[str]:
    text = DAPP.read_text(encoding="utf-8").split(f"\n## Step {number} ")[1].split("\n## ")[0]
    return re.findall(rf"```{language}\n(.*?)```", text, re.S)


def test_the_contract_of_the_guide_is_checked_and_run_as_the_guide_says(tmp_path):
    """Steps 2 to 4: the contract passes the type checker, and running it
    without a node says what the page says it says."""
    [source], [checked], [run] = _step(2, "skald"), _step(3, "bash"), _step(4, "bash")
    (tmp_path / "mycontract.skald").write_text(source, encoding="utf-8")
    said = [_Shell(tmp_path, PYTHONPATH=str(ROOT)).run(script).splitlines() for script in (checked, run)]
    assert said[0] == ["Type check passed."]
    first, second, third, broken, refused = said[1]
    assert first == "Initial storage: {'owner': 'kn1ownerAddress', 'value': 0, 'max_value': 100}"
    assert "'value': 1" in second and "'value': 2" in third
    assert broken.startswith("Invariant violation caught: ")
    assert refused == "Access control enforced: require: only owner can reset"
    assert refused in DAPP.read_text(encoding="utf-8")


def test_the_contract_of_the_guide_is_originated_and_called_as_the_guide_writes_it(tmp_path, monkeypatch):
    """Steps 5 to 7, against a chain that puts each transaction it is sent
    in a block: the contract stands at the address the guide computes,
    with the storage it shows, and each call adds one."""
    network_id, validator, account = identities_v1.NETWORK, identities_v1.identity(0), identities_v1.identity(301)
    held = {"state": chain_v1.first_state([(validator, 10**9)], funded={account.address: 10**9})}
    held["parent"] = state.first_header(chain_v1.genesis(held["state"]))
    keyfile.write(tmp_path / "mykey.json", identities_v1.seed(301), network_id)

    def opened(asked):
        now = held["state"]
        if isinstance(asked, str):
            nonce = now["nonces"].get(account.address, 0)
            return io.BytesIO(json.dumps({
                "/chain/health": {"network_id": network_id.hex(), "chain_id": now["chain_id"]},
                f"/chain/nonce/{account.address}": {"nonce": nonce, "has_key": nonce > 0},
            }[asked.removeprefix("http://127.0.0.1:8732")]).encode("utf-8"))
        assert asked.full_url == "http://127.0.0.1:8732/chain/inject_transaction"
        tx = schemas.receive("transaction", asked.data, network_id)
        assert door(network_id, now, tx) is None
        block = chain_v1.block(now, held["parent"], validator, [tx])
        led = transition.transition(network_id, now, block)
        assert led["valid"]
        held.update(state=led["state"], parent=block["header"])
        return io.BytesIO(b"{}")

    monkeypatch.chdir(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setenv("KERN_RPC", "http://127.0.0.1:8732")
    monkeypatch.setenv("MY_KEY", str(tmp_path / "mykey.json"))
    monkeypatch.setattr(urllib.request, "urlopen", opened)
    monkeypatch.delitem(sys.modules, "kern_client", raising=False)
    (tmp_path / "mycontract.skald").write_text(_step(2, "skald")[0], encoding="utf-8")
    (tmp_path / "kern_client.py").write_text(_step(5, "python")[0], encoding="utf-8")
    exec(compile(_step(6, "python")[0], str(DAPP), "exec"), {})
    (at, contract), = held["state"]["contracts"].items()
    assert contract["storage"] == {"owner": account.address, "value": 0, "max_value": 100}
    call = _step(7, "python")[0].replace("<contract-address>", at)
    for value in (1, 2):
        exec(compile(call, str(DAPP), "exec"), {})
        assert held["state"]["contracts"][at]["storage"]["value"] == value
    monkeypatch.delitem(sys.modules, "kern_client", raising=False)


# ---------------------------------------------------------------------------
# 12. The guide of who tries a rollup
# ---------------------------------------------------------------------------

def test_the_program_of_the_rollup_guide_says_what_the_guide_says(tmp_path):
    """Steps 2 to 7, joined in the file the guide names and run: what it
    writes is what the page shows. The reverted batch and the contract of
    the last step are those of the module."""
    page = (ROOT / "docs" / "setup-rollup-operator.md").read_text(encoding="utf-8")
    program = "\n".join(re.findall(r"```python\n(.*?)```", page, re.S))
    (tmp_path / "rollup_trial.py").write_text(program, encoding="utf-8")
    done = subprocess.run([sys.executable, "rollup_trial.py"], cwd=tmp_path, capture_output=True, text=True,
                          env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert done.returncode == 0, done.stderr
    shown = page.split("python rollup_trial.py\n```\n\n```\n")[1].split("```")[0]
    assert done.stdout == shown
    assert "no transaction of the chain posts a batch" in page
    assert not [kind for kind in schemas.KINDS if "batch" in kind or "rollup" in kind or "challenge" in kind]
    assert not type_check(BRIDGE_SKALD)


# ---------------------------------------------------------------------------
# 13. The guide of who opens a node to the public
# ---------------------------------------------------------------------------

OPS = ROOT / "docs" / "setup-explorer-ops.md"


def test_the_faucet_of_the_guide_serves_an_address_once_a_day_and_one_request_a_block(tmp_path, monkeypatch):
    """The program the page gives, run against the door of a node: what it
    sends is taken, a text that is no address is refused, and so is a
    second request for one address, or one whose nonce already waits."""
    network_id, account = identities_v1.NETWORK, identities_v1.identity(301)
    now = chain_v1.first_state([(identities_v1.identity(0), 10**9)], funded={account.address: 10**10})
    keyfile.write(tmp_path / "faucet-key.json", identities_v1.seed(301), network_id)
    waiting = []

    def opened(asked):
        if isinstance(asked, str):
            return io.BytesIO(json.dumps({
                "/chain/health": {"network_id": network_id.hex(), "chain_id": now["chain_id"]},
                f"/chain/nonce/{account.address}": {"nonce": 0, "has_key": False},
            }[asked.removeprefix("http://127.0.0.1:8732")]).encode("utf-8"))
        tx = schemas.receive("transaction", asked.data, network_id)
        if waiting:
            raise urllib.error.HTTPError(asked.full_url, 400, "a transaction waits for this nonce", {}, None)
        assert door(network_id, now, tx) is None
        waiting.append(tx)
        return io.BytesIO(b"{}")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(urllib.request, "urlopen", opened)
    names: dict = {"__name__": "faucet"}
    program = OPS.read_text(encoding="utf-8").split("```python\n# faucet.py")[1].split("```")[0]
    exec(compile("#" + program, str(OPS), "exec"), names)

    async def go():
        client = TestClient(TestServer(names["app"]))
        await client.start_server()
        try:
            return [(await client.post("/request", json={"address": whom})).status
                    for whom in ("nobody", None, node_v1.RECIPIENT, node_v1.RECIPIENT, identities_v1.identity(302).address)]
        finally:
            await client.close()
    assert asyncio.run(go()) == [400, 400, 200, 429, 503]
    assert [(tx["recipient"], tx["amount"]) for tx in waiting] == [(node_v1.RECIPIENT, 100 * 10**6)]


def test_the_guides_give_what_the_blocks_of_four_validators_weigh(tmp_path):
    """A calculation of the page, from blocks a chain of four validators
    stores: what a block without transactions and its certificate weigh,
    and what a day of them does at one a second."""
    built = node_v1.stored(tmp_path, 1, count=4)
    built.storage.close()
    final = built.finals[1]
    empty = {"certificate": final["certificate"], "block": {**final["block"], "transactions": []}}
    weighs = len(keys.canonical_json(empty))
    said = " ".join(OPS.read_text(encoding="utf-8").split())
    assert round(weighs / 1_000) == 19 and "a block without transactions on a chain of four validators takes about 19 kB" in said
    assert round(weighs * 86_400 / 10**9, 1) == 1.7 and "one block per second fills about 1.7 GB a day" in said
    assert "about 1.7 GB a day by calculation for one block per second and four validators" in _page("setup-validator.md")
    one = len(final["certificate"]["signatures"].popitem()[1]) + 80         # and the address it stands under
    assert round(one / 1_000, 1) == 4.6 and "about 4.6 kB" in said


def test_the_guide_says_that_the_visitors_of_a_proxy_share_the_limits_of_the_node():
    said = " ".join(OPS.read_text(encoding="utf-8").split())
    assert (f"together they have {rpc.READ_RATE_LIMIT_MAX} reads and {rpc.RATE_LIMIT_MAX} injections every "
            f"{rpc.RATE_LIMIT_WINDOW_S:.0f} seconds, and {rpc.MAX_CLIENT_CONNECTIONS_PER_ADDRESS} connections") in said
    assert f"Kern has {len(schemas.KINDS)}; Blockscout" in said


def test_the_page_of_the_mempool_says_behind_what_a_creation_or_a_call_waits(tmp_path, monkeypatch):
    """What the page says of a run, done on a node: a call ahead of its
    account is refused with the first nonce that is missing, it is taken behind
    transactions of other kinds, it leaves when one of them leaves without
    being in a block, and a transfer behind the same gap stays."""
    said = _page("mempool-rpc-hardening.md")
    assert ("**A creation or a call waits behind an unbroken run.** Each nonce from the one of its account to the one "
            "before its own is held by a transaction that waits too, of whatever kind. Otherwise it is refused, `400` "
            "for a client, with the first nonce that is missing. When a transaction of the run leaves without being in a "
            "block, the creations and the calls behind it leave with it, and what is of another kind stays. When a "
            "block makes one of them the next of its account, the node sends it to its peers once more.") in said
    assert "a creation or a call of a contract that does not wait behind an unbroken run" in _page("api.md")
    node, sender = queues._node(tmp_path, monkeypatch), queues.SENDERS[0]
    try:
        call = queues._execution("call", sender, 2)
        assert node.admit_transaction(queues._payment(sender, 0)) is None
        refused = node.admit_transaction(call)
        assert "nothing waits here with nonce 1:" in refused and refused not in rpc.NO_ROOM
        assert node.admit_transaction(queues._payment(sender, 1)) is None and node.admit_transaction(call) is None
        assert node.admit_transaction(queues._payment(sender, 3)) is None
        node._drop([schemas.transaction_id(node.network_id, queues._payment(sender, 1)).hex()])
        node._let_go_behind_a_gap()
        assert [(kind, nonce) for kind, _, nonce in queues._held(node)] == [("transfer", 0), ("transfer", 3)]
    finally:
        node.storage.close()


# ---------------------------------------------------------------------------
# 14. The guide of who audits the code
# ---------------------------------------------------------------------------

AUDITOR = ROOT / "docs" / "setup-auditor.md"


def test_the_scope_of_the_audit_names_the_modules_there_are_and_leaves_none_out():
    """Every file the scope names exists, and every module of `kern` is
    named, itself or by its directory, but the package file and the crash
    points of the tests."""
    page = AUDITOR.read_text(encoding="utf-8")
    scope = page.split("## Step 3 ")[1].split("### Out of scope")[0]
    named = {name for row in re.findall(r"^\| (`[^|]+) \|", scope, re.M) for name in re.findall(r"`([^`]+)`", row)}
    assert not [name for name in named if not (ROOT / name).exists()]
    modules = {path.relative_to(ROOT).as_posix() for path in (ROOT / "kern").rglob("*.py")}
    left = {name for name in modules
            if name not in named and not any(name.startswith(where) for where in named if where.endswith("/"))}
    assert left == {"kern/__init__.py", "kern/failpoints.py"}


@pytest.mark.parametrize("name", ["setup-auditor.md", "originality-and-attribution.md"])
def test_the_checks_of_originality_find_what_the_pages_say_they_find(name):
    """The words the two pages look for are in no Python file of the
    repository, and every file has the two lines they ask for."""
    page = (ROOT / "docs" / name).read_text(encoding="utf-8")
    words = re.search(r'grep -rni "([^"]+)"', page).group(1).split(r"\|")
    assert len(words) == 4
    for path in [found for where in ("kern", "kern_explorer", "networks", "scripts", "tests")
                 for found in (ROOT / where).rglob("*.py")]:
        text = path.read_text(encoding="utf-8")
        assert not [word for word in words if word in text.lower()], path
        assert "SPDX-License-Identifier: Apache-2.0" in text, path
        rights = [line for line in text.splitlines() if "copyright (c)" in line.lower() and line.startswith("#")]
        assert rights and all("Nicolas Van Eeckhout" in line for line in rights), path


# ---------------------------------------------------------------------------
# 15. The trie of the accounts
# ---------------------------------------------------------------------------

def test_the_page_of_the_trie_describes_the_root_a_node_computes():
    """The three lines of the page, written again from the page alone,
    give the root of the code for zero to nine accounts, one of them a
    contract. And no proof is offered where the page says that none is."""
    page = _page("merkle-trie.md")
    for line in ('position = H("kern.trie.key", address) 384 bits',
                 "node(S, d) = 48 zero bytes if S is empty",
                 '= H("kern.trie.leaf", count || bits || length || value) if S holds one account',
                 '= H("kern.trie.branch", node(S0, d + 1) || node(S1, d + 1)) otherwise'):
        assert line in page, line
    network_id = identities_v1.NETWORK
    H = lambda domain, data: keys.H(domain, network_id, data)

    def node(held: dict, depth: int) -> bytes:
        if not held:
            return bytes(48)
        if len(held) == 1:
            [(position, value)] = held.items()
            bits = position[depth:]
            whole = int(bits.ljust((len(bits) + 7) // 8 * 8, "0"), 2).to_bytes((len(bits) + 7) // 8, "big")
            return H("kern.trie.leaf", len(bits).to_bytes(2, "big") + whole + len(value).to_bytes(4, "big") + value)
        return H("kern.trie.branch", b"".join(
            node({p: v for p, v in held.items() if p[depth] == bit}, depth + 1) for bit in "01"))

    holders = [chain_v1.address(f"holder {number}") for number in range(9)]
    for count in range(10):
        held = {"balances": {holder: 7 + n for n, holder in enumerate(holders[:count])}, "nonces": {}, "contracts": {}}
        if count > 2:
            held["contracts"][holders[0]] = {"code": "contract C { }", "storage": {"n": 1}}
            held["nonces"][holders[1]] = 3
        values = {holder: keys.canonical_json(account) for holder, account in state.accounts(network_id, held).items()}
        placed = {format(int.from_bytes(H("kern.trie.key", holder.encode()), "big"), "0384b"): value
                  for holder, value in values.items()}
        assert state.accounts_root(network_id, held) == node(placed, 0), count
    assert set(state.account(network_id, held, holders[0])) == set(re.findall(r"^\| `(\w+)` \|", (
        ROOT / "docs" / "merkle-trie.md").read_text(encoding="utf-8"), re.M))
    assert "No format of proof is defined, and the node serves none." in page
    # `proved` says whether a key signed what recorded it: it proves nothing of an account.
    assert [name for name in dir(state) if "proof" in name.lower() or "prove" in name.lower()] == ["proved"]


# ---------------------------------------------------------------------------
# 16. The issuance and the votes
# ---------------------------------------------------------------------------

def test_the_page_of_the_issuance_gives_what_the_code_mints():
    """The two tables of the page: the parameters are those of a devnet,
    and each reward is the one the code computes."""
    text = (ROOT / "docs" / "adaptive-issuance.md").read_text(encoding="utf-8")
    parameters = {name: int(value.replace(",", "")) for name, value in
                  re.findall(r"^\| `(\w+)` \| ([\d,]+) \|", text, re.M)}
    assert parameters == {name: value for name, value in devnet_bootstrap.DEVNET_PARAMETERS.items()
                          if not name.startswith("fee_") and name != "max_block_bytes"}
    supply = 100_000_000 * 10**6
    rows = re.findall(r"^\| (\d+)%[^|]*\| ([\d.]+)% \| ([\d,]+) mukrn \|", text, re.M)
    assert [int(ratio) for ratio, _, _ in rows] == [0, 10, 25, 40, 50, 75]
    for ratio, rate, reward in rows:
        given = transition.reward({"total_supply": supply, "treasury_address": "t", "parameters": parameters,
                                   "validators": [{"address": "v", "stake": supply * int(ratio) // 100}],
                                   "delegations": {}}, "v")
        assert (f"{given['rate'] / 10_000:.4f}", given["reward"]) == (rate, int(reward.replace(",", ""))), ratio
    assert transition.YEAR_MS // 1_000 == 31_557_600 and "31,557,600 blocks at one block per second" in text


def test_the_page_of_the_governance_gives_the_ranges_the_periods_and_the_thresholds_of_the_code():
    text = (ROOT / "docs" / "governance.md").read_text(encoding="utf-8")
    for names, lowest, highest in re.findall(r"^\| ((?:`\w+`(?:, )?)+) \| integer, ([\d,]+) to ([\d,]+) \|", text, re.M):
        for name in re.findall(r"`(\w+)`", names):
            ends = [int(end.replace(",", "")) for end in (lowest, highest)]
            taken = []
            for value in (ends[0] - 1, *ends, ends[1] + 1):
                try:
                    schemas.PARAMETERS({name: value}, identities_v1.NETWORK)
                    taken.append(True)
                except schemas.Refused:
                    taken.append(False)
            assert taken == [False, True, True, False], name
    periods = {name: int(value.replace(",", "")) for names, value in
               re.findall(r"^\| ((?:`\w+`(?:, )?)+) \| ([\d,]+) (?:blocks|mukrn)", text, re.M)
               for name in re.findall(r"`(\w+)`", names)}
    assert periods == {name: devnet_bootstrap.DEVNET_CONSTANTS[name] for name in periods} and len(periods) == 10
    said = " ".join(text.split())
    assert "`yes` is four fifths of `yes` and `no`, at least" in said and "`yes` is more than half: a tie fails" in said
    votes = lambda track, *ballots: transition.tally(
        [{"address": str(n), "stake": 100} for n in range(10)], dict(zip("0123456789", ballots)), track)["passes"]
    assert votes("protocol", *["yes"] * 8, *["no"] * 2) and not votes("protocol", *["yes"] * 7, *["no"] * 2)
    assert votes("treasury", "yes", "yes", "no") and not votes("treasury", "yes", "yes", "no", "no")
    assert not votes("treasury", "yes", "yes", "abstain", "abstain")


# ---------------------------------------------------------------------------
# 17. The tests a page names
# ---------------------------------------------------------------------------

def test_every_test_a_page_names_is_a_test_of_the_repository():
    """A page that sends its reader to a test names a file there is, and a
    function of that file. The pages of a past version are left as they
    were."""
    missing = []
    for page in [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]:
        if HISTORY.match(page.name) or page.name in DATED:
            continue
        for name, function in re.findall(r"tests/(test_\w+\.py)(?:::(\w+))?", page.read_text(encoding="utf-8")):
            path = ROOT / "tests" / name
            if not path.exists() or (function and f"def {function}(" not in path.read_text(encoding="utf-8")):
                missing.append(f"{page.name}: {name} {function}")
    assert not missing, missing


# ---------------------------------------------------------------------------
# 18. The links of the pages
# ---------------------------------------------------------------------------

IN_THE_REPOSITORY = re.compile(r"https://github\.com/vaneeckhoutnicolas/kern/(?:blob|tree)/main/([^\s)\"'`>#?]*)(?:#([^\s)\"'`>]+))?")


def _anchors(page: Path) -> set:
    """The anchors a page gives: the `id` of its elements, and those made
    from its headings, as the public repository makes them and as the site
    of the documentation does."""
    text = page.read_text(encoding="utf-8")
    anchors = set(re.findall(r'\b(?:id|name)="([^"]+)"', text))
    if page.suffix == ".md":
        seen: dict = {}
        for heading in re.findall(r"^#{1,6} (.+)$", re.sub(r"^```.*?^```", "", text, flags=re.S | re.M), re.M):
            words = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading).replace("`", "").replace("*", "").strip().lower()
            words = re.sub(r"[^\w\- ]", "", words)
            anchor = words.replace(" ", "-")
            number = seen[anchor] = seen.get(anchor, -1) + 1
            anchors |= {f"{anchor}-{number}" if number else anchor, re.sub(r"[-\s]+", "-", words)}
    return anchors


def _links(page: Path) -> list:
    """The files of the repository a page links to, each with its anchor."""
    text = page.read_text(encoding="utf-8")
    found = [(ROOT / path.rstrip("."), anchor) for path, anchor in IN_THE_REPOSITORY.findall(text)]
    for link in re.findall(r"\]\(([^)\s]+)\)" if page.suffix == ".md" else r'(?:href|src)="([^"]+)"', text):
        if not re.match(r"[a-z]+:|//|data:", link):
            path, _, anchor = link.partition("#")
            found.append((page.parent / path if path else page, anchor))
    return found


def test_no_page_links_to_a_file_or_to_a_heading_there_is_not():
    pages = [ROOT / "README.md", ROOT / "SECURITY.md", *sorted((ROOT / "docs").glob("*.md")),
             *sorted((ROOT / "kern_site").glob("*.html"))]
    broken = []
    for page in pages:
        for path, anchor in _links(page):
            if not path.exists():
                broken.append(f"{page.name}: {path.name}")
            elif anchor and path.suffix in (".md", ".html") and anchor not in _anchors(path):
                broken.append(f"{page.name}: {path.name}#{anchor}")
    assert not broken, broken


# ---------------------------------------------------------------------------
# 19. The public site
# ---------------------------------------------------------------------------

def _site(name: str) -> str:
    return (ROOT / "kern_site" / name).read_text(encoding="utf-8")


def test_the_site_starts_a_node_with_the_commands_of_the_readme():
    """The quick start of the README is run by a test of section 4: the site
    gives the same commands."""
    shown = [html.unescape(command).split() for command in re.findall(r'<span class="cmd">(python [^<]*)</span>', _site("github.html"))]
    readme = [shlex.split(line) for line in _quick_start()]
    assert len(shown) == 3 and [line for line in readme if line[0] == "python"] == shown


def test_the_tree_the_site_shows_names_files_there_are():
    tree = re.search(r'<pre class="tree">(.*?)</pre>', _site("github.html"), re.S).group(1)
    where, missing = "", []
    for line in re.sub(r"<[^>]+>", "", tree).splitlines():
        found = re.match(r"([│ ]*)[├└]── (\S+)", line)
        if found:
            name = found.group(2)
            path = (where if found.group(1) else "") + name
            missing += [] if (ROOT / path).exists() else [path]
            where = name if not found.group(1) else where
    assert not missing, missing
    assert "├── transition.py" in re.sub(r"<[^>]+>", "", tree)


def test_the_rewards_the_site_shows_are_those_of_the_page_of_the_issuance():
    """A test of section 16 computes the table of the page."""
    page = re.findall(r"^\| (\d+%)[^|]*\| ([\d.]+%) \| ([\d,]+ mukrn) \|", (ROOT / "docs" / "adaptive-issuance.md")
                      .read_text(encoding="utf-8"), re.M)
    site = re.findall(r'<td class="hl">(\d+%)[^<]*</td><td>([\d.]+%)</td><td class="tnum">([\d,]+ mukrn)</td>',
                      _site("how-it-works.html"))
    assert site == page and len(page) == 6
    # The bars of the reward: 5% to the treasury, a tenth of the rest as the commission, each rounded down.
    bars = [int(value.replace(" ", "")) for value in re.findall(r'<div class="v">([\d ]+) mukrn</div>', _site("how-it-works.html"))]
    minted, treasury, proposer, commission, shared = bars
    assert minted == int(dict((row[0], row[2]) for row in page)["50%"].split()[0].replace(",", ""))
    assert (treasury, proposer) == (minted * 50_000 // 1_000_000, minted - minted * 50_000 // 1_000_000)
    assert (commission, shared) == (proposer // 10, proposer - proposer // 10)


# ---------------------------------------------------------------------------
# 20. The comments of the code
# ---------------------------------------------------------------------------

# Modules of an earlier version, as a comment names them. `kern.attestation.id` is a domain of the hash function.
GONE = re.compile(r"kern\.(?:attestation(?!\.id)|chain|crypto|fuzzing|governance|transaction)\b")


def test_the_comments_of_the_code_name_modules_there_are():
    """A reader that a comment, or the comment of an example contract, sends
    to a module finds it."""
    missing = []
    for path in sorted([*(ROOT / "kern").rglob("*.py"), *(ROOT / "kern").rglob("*.skald"),
                        *(ROOT / "kern_explorer").rglob("*.py"), *(ROOT / "scripts").glob("*.py")]):
        text = path.read_text(encoding="utf-8")
        missing += [f"{path.name}: {name}" for name in re.findall(r"\bkern/[\w/]+\.py", text) if not (ROOT / name).exists()]
        missing += [f"{path.name}: {name}" for name in GONE.findall(text)]
    assert not missing, missing


def test_the_comments_of_the_code_say_what_a_node_does():
    """When a block is final, what bounds a client that reads, and what is
    outside the blocks: the tests of the consensus, of the interface and of
    the libraries hold each; the heads of the modules say the same."""
    said = {name: " ".join((ROOT / "kern" / name).read_text(encoding="utf-8").replace("\n#", "\n").split())
            for name in ("bft.py", "rpc.py", "forced_inclusion.py", "zk_claims.py")}
    assert "A block is final once it has collected > 2/3 of the weight in endorsements" in said["bft.py"]
    assert "Reads have a budget of their own, READ_RATE_LIMIT_MAX." in said["rpc.py"]
    assert "No node holds a mailbox: this module is a library, outside the blocks." in said["forced_inclusion.py"]
    assert "outside the blocks: the chain records such a claim and does not check its proof" in said["zk_claims.py"]


def test_the_reference_and_the_vectors_say_that_the_node_reads_neither():
    """The heads of the two files, and what they say of the node: no module
    of it names them, and the tests that compare name the reference."""
    for name in ("schema_reference.py", "test_schema_vectors.py"):
        head = " ".join((ROOT / "tests" / name).read_text(encoding="utf-8").split('"""')[1].split())
        assert re.search("The node does not read (this file|these files): it uses kern.schemas, kern.state and kern.transition", head)
        assert "sections 2.1 to 2.7" not in head
    for module in (ROOT / "kern").rglob("*.py"):
        assert "import schema_reference" not in module.read_text(encoding="utf-8"), module.name
    for name in ("test_schemas.py", "test_state.py", "test_transition.py"):
        assert "import schema_reference" in (ROOT / "tests" / name).read_text(encoding="utf-8"), name


# ---------------------------------------------------------------------------
# 21. Values that a page gives in a sentence of its own
# ---------------------------------------------------------------------------


def _values_of_the_code() -> dict:
    """The values that the table below names, each computed by the code."""
    supply = 100_000_000 * 10**6

    def minted(percent: int) -> dict:
        return transition.reward({"total_supply": supply, "treasury_address": "t",
                                  "parameters": devnet_bootstrap.DEVNET_PARAMETERS, "delegations": {},
                                  "validators": [{"address": "v", "stake": supply * percent // 100}]}, "v")

    offender = [{"address": "v", "stake": 1_000}]
    due = {"validator": "v", "offence": 1, "reporter": "r", "due": 4}
    (bitten,) = transition.mature({**ACCUSED, "level": 4, "balances": {}, "validators": offender,
                                   "consensus_set": offender, "pending_slashes": [due]})["bitten"]
    to_reporter, burned = bitten["received"], bitten["burned"]
    in_words = {Fraction(1, 5): "a fifth", Fraction(1, 10): "a tenth", Fraction(1, 20): "a twentieth"}

    def contradicted(first: int, second: int) -> int:
        """What a report takes from two attestations with these bonds."""
        said = {"issuer": "i", "schema_id": "s", "subject": "x", "issued_at": 1, "slashed": False}
        tables = {"attestations": {"1": {**said, "claim": {"n": 1}, "bond": first},
                                   "2": {**said, "claim": {"n": 2}, "bond": second}}}
        done = transition.slash({**ACCUSED, **tables, "level": 5}, [{
            "sender": "r", "kind": "slash_attestation_equivocation",
            "params": {"attestation_id_1": "1", "attestation_id_2": "2"}}])
        return 0 if done["did"] == ["nothing_to_take"] else first + second - done["credits"].get("i", 0)

    sender, receiver = identities_v1.identity(301), identities_v1.identity(302)
    a_transfer = schemas.transaction_size(chain_v1.sent(sender, "transfer", 7, to=receiver.address, amount=10**6,
                                                        fee=10_000))
    shared = _shared(1_000, 100_000, {"alice": 900_000})
    parameters = devnet_bootstrap.DEVNET_PARAMETERS
    year = minted(25)["rate"]
    return {
        "rate": f"{year / 10_000:g}", "year": f"{supply // 10**6 * year // 10**6:,}".replace(",", " "),
        "fixed": parameters["fee_floor_base"], "byte": parameters["fee_floor_per_byte"],
        "slash": Fraction(to_reporter + burned, 1_000) * 100,
        "reporter": in_words[Fraction(to_reporter, to_reporter + burned)],
        "alice": shared["alice"],
        "least": next(bond for bond in range(1, 100) if contradicted(1, bond)),
        "larger": Fraction(contradicted(1_000, 3_000), 3_000) * 100,
        "transfers": parameters["max_block_bytes"] // a_transfer,
        "reward": f"{minted(50)['reward']:,}",
        "clock": next(late for late in range(1_000) if transition.ahead({"timestamp": 5_000 + late + 1}, 5_000)),
        "sender": kern.storage.MAX_MEMPOOL_PER_SENDER,
        "steps": f"{kern.skald.MAX_STEPS:,}",
        "treasury": f"{parameters['treasury_share_ppm'] / 10_000:g}",
    }


SAID_BY_A_PAGE = [
    ("docs/hybrid-signatures.md", "a block holds about {transfers} later transfers"),
    ("kern_site/use-cases.html", "{larger}% of the larger bond is taken: {reporter} of that to who reports it"),
    ("docs/tokenomics.md", "| 25% | {rate}% | {year} |"),
    ("docs/tokenomics.md", "{fixed} mukrn and {byte} a byte on a devnet"),
    ("docs/setup-validator.md", "**{slash}% of your own stake**, {reporter} of which goes to whoever reports"),
    ("docs/staking.md", "Alice's = {alice} mukrn"),
    ("docs/attestations.md", "a larger bond of {least} mukrn at least"),
    ("docs/fee-floor.md", "about {transfers} of them"),
    ("docs/whitepaper.md", "the reward is {reward} mukrn a block"),
    ("README.md", "the sender receives {reporter} of what is taken from its stake"),
    ("docs/running-a-node.md", "a node takes no block dated more than {clock} seconds ahead of its clock"),
    ("docs/mempool-rpc-hardening.md", "`max_mempool_per_sender`, default `{sender}`"),
    ("docs/setup-dapp-developer.md", "An execution has {steps} steps"),
    ("docs/bft.md", "Takes {slash}% of the stake of the offender, and {slash}% of each delegation"),
    ("kern_site/index.html", "it loses {larger}% of the larger of the two bonds, {reporter} of that to who reported it"),
    ("docs/executive-summary.md", "A share of each reward ({treasury}% on a devnet)"),
]


@pytest.fixture(scope="module")
def values_of_the_code() -> dict:
    return _values_of_the_code()


@pytest.mark.parametrize("name, said", SAID_BY_A_PAGE)
def test_each_value_of_this_table_is_the_one_the_code_computes(name, said, values_of_the_code):
    text = " ".join((ROOT / name).read_text(encoding="utf-8").split())
    assert said.format(**values_of_the_code) in text


def test_the_schedule_of_the_founder_is_four_years_in_all_on_every_page():
    """A year of wait, then three years, line by line: the table of the
    schedules and the pages say the same."""
    schedule = json.loads((ROOT / "genesis_vesting.json").read_text(encoding="utf-8"))["schedules"]["founder"]
    assert (schedule["cliff_months"], schedule["vesting_months"], schedule["schedule_type"]) == (12, 36, "linear_after_cliff")
    for name in ("README.md", "docs/tokenomics.md", "docs/index.md", "docs/executive-summary.md", "docs/setup-foundation.md"):
        assert "4 years: a 1-year cliff, then 3-year linear" in (ROOT / name).read_text(encoding="utf-8"), name
    for page in [ROOT / "README.md", *(ROOT / "docs").glob("*.md")]:
        if not HISTORY.match(page.name):
            assert not re.search(r"4-year linear|4y linear", page.read_text(encoding="utf-8")), page.name


def test_the_page_of_the_contributors_gives_the_treasury_the_code_has():
    """Its bond, its share, its majority and its quorum are those of the
    code, and what it receives in a year is what the issuance mints."""
    page = _page("contributors-program.md")
    assert "The on-chain treasury is an address that has no key" in page and "treasury contract" not in page
    constants, parameters = devnet_bootstrap.DEVNET_CONSTANTS, devnet_bootstrap.DEVNET_PARAMETERS
    assert f"the bond is {constants['treasury_bond'] // 10**6} KRN on a devnet" in page
    assert not re.search(r"Submission\*\* \(|Vote\*\* \(|\d+ days\)", page.split("### Mechanics")[1].split("### What treasury")[0])
    supply, received = 100_000_000, []
    for percent in (25, 50):
        rate = transition.reward({"total_supply": supply * 10**6, "treasury_address": "t", "parameters": parameters,
                                  "delegations": {}, "validators": [
                                      {"address": "v", "stake": supply * 10**6 * percent // 100}]}, "v")["rate"]
        minted = supply * rate // 10**6
        received.append((f"{minted:,}".replace(",", " "), f"{minted * parameters['treasury_share_ppm'] // 10**6:,}".replace(",", " ")))
    (quarter, to_it), (half, then) = received
    assert (f"with a quarter of the supply staked, {quarter} KRN are minted in a year and {to_it} of them go to the treasury; "
            f"with half of it staked, {half} and {then}.") in page
    assert f"by {then} to {to_it} KRN in a year by calculation" in page
    # The split of the table genesis.json, in the order of the README, on the pages that give it.
    shares = json.loads((ROOT / "genesis.json").read_text(encoding="utf-8"))["balances"].values()
    split = [int(share) for share in re.search(r"The 100M genesis with ([\d/]+) split", _page("originality-and-attribution.md")).group(1).split("/")]
    assert sorted(split) == sorted(share // 10**12 for share in shares) and sum(split) == 100
    assert "Foundation 14% pool (14M KRN)" in page and 14 in split


def _thousands(text: str) -> tuple[int, int]:
    """The two ends of a budget written as `€40-60k`."""
    return tuple(int(end) for end in re.search(r"€(\d+)-(\d+)k", text).groups())


def test_the_budget_of_each_phase_is_one_and_the_total_is_their_sum():
    """The scheme, the table of each phase, the table of the sum and the
    table of the README give one budget for a phase. The total is their
    sum with the counsel of the sale."""
    page = (ROOT / "docs" / "post-code-roadmap.md").read_text(encoding="utf-8")
    summed = {int(number): _thousands(cost) for number, cost in re.findall(r"^\| Phase (\d) — [^|]+\| ([^|]+) \|", page, re.M)}
    ends = {int(number): _thousands(cost) for number, cost in re.findall(r"^(?:\| )?\*\*Phase (\d) total\*\*(?: \| \||:) ([^|\n]+)", page, re.M)}
    readme = {int(number): _thousands(cost) for number, cost in
              re.findall(r"^\| \*\*(\d)\. [^|]+\|[^|]+\|[^|]+\| ([^|]+) \|", (ROOT / "README.md").read_text(encoding="utf-8"), re.M)}
    assert summed == ends == readme and list(summed) == [1, 2, 3, 4, 5, 6]
    drawn = [_thousands(cost) for cost in re.findall(r"€\d+-\d+k", page.split("## Overview")[1].split("```")[1])]
    assert sorted(drawn) == sorted(summed[number] for number in summed if number != 6)
    counsel = _thousands(re.search(r"excl\. counsel ≈ (€\d+-\d+k)", page).group(1))
    # Two phases give their total alone, as an estimate; the first gives the counsel of a sale beside it.
    for title in ("## Phase 5 — ", "## Phase 6 — "):
        steps = page.split(title)[1].split("### Steps and budget")[1].split("### Deliverables")[0]
        assert "€" not in steps.split("**Phase ")[0] and "no step has a budget of its own" in steps
    assert f"and €{counsel[0]}-{counsel[1]}k for securities counsel" in page
    low, high = (sum(cost[end] for cost in summed.values()) + counsel[end] for end in (0, 1))
    assert f"**Total indicative budget**: €{low}-{high}k over the period, securities counsel included." in page
    assert f"(low), counsel included** | **€{low}k**" in page and f"(high), counsel included** | **€{high}k**" in page
    table = " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    assert f"~€{low}-{high}k operational, counsel included" in table and f"counsel, €{counsel[0]}-{counsel[1]}k" in table


def test_every_page_puts_the_test_network_between_the_two_audits():
    """One audit and its fixes, the test network and its fixes, the second
    audit, then the main network: the schemes, the tables, the calendar and
    the sentences give this order."""
    def follow(text: str, *steps: str) -> None:
        places = [text.index(step) for step in steps]
        assert places == sorted(places), steps
    plan, readme = _page("post-code-roadmap.md"), " ".join((ROOT / "README.md").read_text(encoding="utf-8").split())
    follow(plan.split("## Overview")[1], "Phase 2: Audit 1", "and its fixes", "Phase 3: Yggdrasil", "fixes + audit 2", "Phase 6: Midgard")
    follow(plan.split("## Critical-path summary")[1], "Audit cycle 1 report received", "Audit findings remediation",
           "Yggdrasil testnet launched", "Testnet fixes", "Audit cycle 2 in progress", "Midgard live")
    follow(readme, "**2. Audit cycle 1**", "**3. Yggdrasil testnet**", "**4. Testnet fixes + audit cycle 2**", "**6. Midgard mainnet launch**")
    follow(_page("pre-mainnet-checklist.md").split("Critical path summary")[1], "Audit cycle 1 conducted", "Audit findings remediation",
           "Yggdrasil testnet stability validation", "Testnet fixes", "Audit cycle 2", "Midgard launch")
    follow(_page("whitepaper.md").split("### 12.2")[1], "A professional security audit, and its fixes", "A public test network", "A second audit")
    for text in (_page("disclaimer.md"), " ".join((ROOT / "SECURITY.md").read_text(encoding="utf-8").split()), _site("index.html"), readme):
        assert re.search(r"audit(s are \*\*mandatory\*\*: one| is a gating item) before the (Yggdrasil )?(public )?testnet( \(Phase 2\))?, and a "
                         r"second( one)? before the (Midgard )?mainnet", text.replace("Yggdrasil public testnet", "public testnet"))


def test_the_guides_of_what_is_public_agree():
    """The faucet gives what the plan of the test network says. No proxy of
    a guide passes `/metrics` to the public. The notice names the places
    that link to it, and the page of the releases counts the files that the
    program compares."""
    ops, heimdall = _page("setup-explorer-ops.md"), _page("setup-heimdall-operator.md")
    each = int(re.search(r"DRIP = (\d+) \* 1_000_000 +# mukrn: (\d+) KRN", ops.replace("  ", " ")).group(1))
    assert f"{each} KRN per address per day" in _page("post-code-roadmap.md") and "WAIT = 86_400" in ops
    proxy = ops.split("Caddyfile <<")[1].split("systemctl reload caddy")[0]
    assert "/chain/head" in proxy and "/metrics" not in proxy and "respond 404" in proxy
    assert "location = /metrics { deny all;" in heimdall
    notice = _page("disclaimer.md")
    assert "referenced from the README, the whitepaper, and the site footer" in notice and "setup guide" not in notice
    for place in (ROOT / "README.md", ROOT / "docs" / "whitepaper.md", *sorted((ROOT / "kern_site").glob("*.html"))):
        assert "disclaimer.md" in place.read_text(encoding="utf-8"), place.name
    compared = check_vectors_upstream.upstream_files(json.loads(check_vectors_upstream.SOURCES.read_text(encoding="utf-8")))
    assert f"The {len(compared)} official files are those at the head of their repositories." in _page("release-tagging.md")


def test_no_page_of_today_announces_a_sale():
    """Whether the public allocation is sold is not decided: the pages that
    give the distribution say so, and a step about a sale has a condition.
    The notice names a token sale to say that nothing offers one, and the
    dated pages keep the words of their date."""
    said = "hether and how (it|the public allocation|KRN would be) (is )?sold is not decided"
    for name in ("README.md", "docs/index.md", "docs/executive-summary.md", "docs/tokenomics.md", "docs/whitepaper.md",
                 "docs/api-stability.md", "docs/post-code-roadmap.md", "docs/setup-foundation.md", "docs/roadmap.md",
                 "kern_site/index.html", "kern_site/whitepaper.html"):
        assert re.search(said, (ROOT / name).read_text(encoding="utf-8")), name
    for page in [ROOT / "README.md", *(ROOT / "docs").glob("*.md"), *(ROOT / "kern_site").glob("*.html"), ROOT / "genesis.json"]:
        text = page.read_text(encoding="utf-8")
        if not HISTORY.match(page.name) and page.name not in DATED | {"disclaimer.md"}:
            assert not re.search(r"public[ _]sale|(?<!no )token sale|sale participants|will be sold", text, re.I), page.name
    assert "## Phase 5 — If the public allocation is sold" in (ROOT / "docs" / "post-code-roadmap.md").read_text(encoding="utf-8")
    assert "## Step 7 — If the public allocation (70M KRN) is sold" in (ROOT / "docs" / "setup-foundation.md").read_text(encoding="utf-8")


def test_the_tables_of_the_distribution_are_what_the_pages_say_of_them():
    """The sum of the first, the pools the schedules of the second name, the
    seeds and the format of the addresses, and no account of several signers."""
    table = json.loads((ROOT / "genesis.json").read_text(encoding="utf-8"))
    schedules = json.loads((ROOT / "genesis_vesting.json").read_text(encoding="utf-8"))["schedules"]
    assert ("The table `genesis.json` adds up to 100 000 000 KRN, the schedules of `genesis_vesting.json` name pools of that "
            "table") in _page("setup-auditor.md")
    assert sum(table["balances"].values()) == 100_000_000 * 10**6
    for name, schedule in schedules.items():
        address = schedule.get("pool_address") or schedule["address"]
        assert address in table["pool_addresses"].values() and table["balances"][address] == schedule["amount_krn"] * 10**6, name
    said = "in the address format of before structure version 1"
    assert said in table["_notice"] and said in _page("api-stability.md")
    held = identities_v1.identity(301)
    schemas.address(held.address, held.network_id)
    for address in table["balances"]:
        with pytest.raises(schemas.Refused):
            schemas.address(address, held.network_id)
    for name in ("README.md", "docs/index.md", "docs/executive-summary.md"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "no account has several signers" in text and "multisig" not in text, name
