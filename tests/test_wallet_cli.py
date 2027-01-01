# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The wallet, scripts/kern_wallet.py, on structure version 1.

The wallet signs transactions of structure version 1 (docs/api-stability.md,
section 9.5) with the identity of a key file (kern.keyfile), for the network
that key file names (note, section 3.1), and injects them into a node:

- `keygen` writes a key file for a network, and `inspect` reads it back;
- each command that signs writes a transaction of its kind and of its
  schema, signed by the key file, which the door of a node takes: the
  first transaction of an account carries its two keys, and a vote, a
  report or a payment of a guardian names what the command was given;
- `rotate_key` writes the key file of the new seed, which names the
  account it rotates, before it signs with the two keys, and sends nothing
  when that file cannot be written; once the rotation is in a block, the
  new key file alone signs for the account; when the rotation is not sent,
  or is refused, it says that the file stays, which key is the one of the
  account, and what to do with the file;
- `release_payment` and `cancel_payment` are signed by a guardian;
- the fee a command pays by default is the floor of the state the node
  reads, for the longest signature there is, and nothing when the floor is
  off; a fee found so that is above `--max-fee` is not paid, even with
  `--yes`, by the wallet nor by scripts/send_transfer.py;
- the wallet signs nothing for a node of another network than its key
  file's, and says what the node refuses.

The tests run the wallet as an operator runs it, against the interface of
a node that listens on 127.0.0.1 in a thread of its own.
"""

from __future__ import annotations

import asyncio
import http.server
import json
import os
import subprocess
import sys
import threading
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aiohttp import web

import chain_v1
import genesis_v1
import identities_v1
from kern import keyfile, keys, schemas
from kern import state as kern_state
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node
from kern.rpc import build_app
from kern.storage import Storage

REPO_ROOT = Path(__file__).resolve().parent.parent
WALLET_CLI = REPO_ROOT / "scripts" / "kern_wallet.py"
NETWORK = identities_v1.NETWORK
OTHER = bytes(range(32))
VALIDATOR, USER, PAYEE = 0, 40, 41
GUARDIANS = (30, 31, 32)
PROPOSAL = "ab" * 48


def run_cli(*args, expect_success=True, rpc=None, answer=""):
    """Run the wallet, with what is answered to its question, and return
    (returncode, stdout, stderr)."""
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    if rpc is not None:
        env["KERN_RPC"] = rpc
    result = subprocess.run([sys.executable, "-B", str(WALLET_CLI)] + list(args), capture_output=True, text=True,
                            timeout=120, env=env, input=answer)
    if expect_success and result.returncode != 0:
        raise AssertionError(f"CLI failed: {' '.join(args)}\nstdout: {result.stdout}\nstderr: {result.stderr}")
    return result.returncode, result.stdout, result.stderr


def _genesis(parameters=chain_v1.PARAMETERS) -> dict:
    """One validator, funded; the user, the payee and three guardians funded, with no key until they send."""
    validator = identities_v1.identity(VALIDATOR)
    funded = {identities_v1.identity(n).address: chain_v1.FUNDS for n in (VALIDATOR, USER, PAYEE) + GUARDIANS}
    state = genesis_v1.first_state(
        NETWORK, chain_v1.CHAIN, "json", chain_v1.address("the treasury"),
        [identities_v1.identity(n).address for n in GUARDIANS],
        [(validator.public_key, validator.backup_key, chain_v1.STAKE)], funded, dict(parameters),
        dict(chain_v1.CONSTANTS))
    return chain_v1.genesis(state)


class _Interface:
    """The interface of a node that holds the key of the one validator of
    the genesis, listening on 127.0.0.1 in a thread of its own, where the
    node, its storage and its loop live."""

    def __init__(self, directory: Path, genesis: dict) -> None:
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.thread.start()
        self.call(self._serve(directory, genesis))
        self.url = f"http://127.0.0.1:{self.port}"

    async def _serve(self, directory: Path, genesis: dict) -> None:
        chain = Ledger(genesis)
        self.storage = Storage(str(directory))
        self.storage.note_format()
        self.storage.save_state(dict(chain.state), 0,
                                first_root=kern_state.state_root(chain.network_id, chain.state).hex())
        self.storage.save_block(0, chain.head_hash, genesis)
        pair = identities_v1.identity(VALIDATOR)
        self.node = Node(str(directory), chain, self.storage, BakerConfig(Keyring(pair.address, [pair]),
                                                                         sign_from_level=1),
                         rpc_port=0, p2p_port=0, peers=[], block_time=1.0, clock=lambda: chain.earliest())
        self.runner = web.AppRunner(build_app(self.node))
        await self.runner.setup()
        site = web.TCPSite(self.runner, "127.0.0.1", 0)
        await site.start()
        self.port = site._server.sockets[0].getsockname()[1]

    def call(self, coroutine):
        return asyncio.run_coroutine_threadsafe(coroutine, self.loop).result(60)

    def block(self) -> None:
        """The node proposes the next block and finalizes it alone."""
        async def one():
            await self.node._propose()
            await self.node._try_finalize()
        self.call(one())

    def waiting(self) -> list:
        """The transactions the mempool of the node holds."""
        async def read():
            return [json.loads(row.text()) for row in self.storage.waiting()]
        return self.call(read())

    def state(self) -> dict:
        async def read():
            return self.node.chain.state
        return self.call(read())

    def close(self) -> None:
        async def end():
            await self.runner.cleanup()
            self.storage.close()
        self.call(end())
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(10)


@pytest.fixture
def interface(tmp_path):
    made = _Interface(tmp_path / "node", _genesis())
    yield made
    made.close()


def _key(directory: Path, number: int, network: bytes = NETWORK, address=None) -> Path:
    path = directory / f"key-{number}-{network.hex()[:4]}.json"
    if not path.exists():
        keyfile.write(path, identities_v1.seed(number), network, address)
    return path


def _floor(parameters, tx) -> int:
    return parameters["fee_floor_base"] + parameters["fee_floor_per_byte"] * schemas.transaction_size(tx)


def _longest(tx) -> dict:
    """The same transaction with its signatures of the longest length there is."""
    long = "x" * keys.SIGNATURE_TEXT_MAX_CHARACTERS
    return {**tx, "signature": long, **({"second_signature": long} if "second_signature" in tx else {})}


# ---------------------------------------------------------------------------
# without a node
# ---------------------------------------------------------------------------

def test_help_works():
    """--help lists every command, the three of the guardians and of a rotation among them."""
    rc, out, _ = run_cli("--help")
    assert rc == 0
    for cmd in ("keygen", "inspect", "balance", "head", "validators", "governance", "transfer", "delegate",
                "undelegate", "vote", "slash", "rotate_key", "release_payment", "cancel_payment"):
        assert cmd in out, cmd


def _made(path: Path) -> tuple:
    """The options that write the two files of an account: the signing file at a path, and the backup file beside it."""
    return "--out", str(path), "--backup-out", str(_beside(path))


def _beside(path: Path) -> Path:
    return path.with_name(path.stem + "-backup.json")


def _rotates(old_key: Path, new_path: Path) -> tuple:
    return "rotate_key", str(old_key), "--new-out", str(new_path), "--new-backup-out", str(_beside(new_path))


def test_keygen_writes_a_key_file_of_structure_version_1_that_inspect_reads(tmp_path):
    keyfile_path = tmp_path / "test.json"
    rc, out, _ = run_cli("keygen", *_made(keyfile_path), "--network-id", NETWORK.hex())
    assert rc == 0 and "Generated the two keys of a new account" in out
    if sys.platform != "win32":
        assert os.stat(keyfile_path).st_mode & 0o777 == 0o600
    data = json.loads(keyfile_path.read_text(encoding="utf-8"))
    assert set(data) == {"address", "backup_key", "derivation", "file", "network_id", "seed_hex", "version"}
    assert data["network_id"] == NETWORK.hex()
    pair = keys.Keypair(bytes.fromhex(data["seed_hex"]), NETWORK, keys.backup_key_from_text(data["backup_key"]))
    assert data["address"] == pair.address and len(data["address"]) == keys.ADDRESS_CHARACTERS
    assert data["address"] in out
    rc, out, _ = run_cli("inspect", str(keyfile_path))
    assert rc == 0 and data["address"] in out and NETWORK.hex() in out


def test_keygen_takes_the_network_of_a_genesis_it_is_given(tmp_path):
    genesis = tmp_path / "genesis.json"
    genesis.write_bytes(keys.canonical_json(_genesis()))
    run_cli("keygen", *_made(tmp_path / "k.json"), "--genesis", str(genesis))
    assert json.loads((tmp_path / "k.json").read_text(encoding="utf-8"))["network_id"] == NETWORK.hex()
    rc, _, err = run_cli("keygen", *_made(tmp_path / "none.json"), expect_success=False)
    assert rc == 1 and "keygen needs the network the key is for" in err and not (tmp_path / "none.json").exists()


def test_keygen_refuses_to_write_over_a_file(tmp_path):
    keyfile_path = tmp_path / "test.json"
    run_cli("keygen", *_made(keyfile_path), "--network-id", NETWORK.hex())
    before = keyfile_path.read_bytes(), _beside(keyfile_path).read_bytes()
    rc, _, stderr = run_cli("keygen", *_made(keyfile_path), "--network-id", NETWORK.hex(), expect_success=False)
    assert rc == 1 and "exists: a key file is never written over" in stderr
    assert (keyfile_path.read_bytes(), _beside(keyfile_path).read_bytes()) == before


def test_keygen_has_no_option_that_writes_over_a_file(tmp_path):
    """The seed of a file that is written over is lost, and with it what
    only that seed signs for: no option asks for it."""
    keyfile_path = tmp_path / "test.json"
    run_cli("keygen", *_made(keyfile_path), "--network-id", NETWORK.hex())
    before = keyfile_path.read_bytes(), _beside(keyfile_path).read_bytes()
    rc, _, stderr = run_cli("keygen", *_made(keyfile_path), "--network-id", NETWORK.hex(), "--force",
                            expect_success=False)
    assert rc == 2 and "unrecognized arguments: --force" in stderr
    assert (keyfile_path.read_bytes(), _beside(keyfile_path).read_bytes()) == before


def test_inspect_handles_missing_file(tmp_path):
    rc, _, stderr = run_cli("inspect", str(tmp_path / "nonexistent-file-xyz"), expect_success=False)
    assert rc != 0 and "not found" in stderr.lower()


def test_inspect_handles_invalid_json(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("not json at all", encoding="utf-8")
    rc, _, stderr = run_cli("inspect", str(path), expect_success=False)
    assert rc != 0 and "not json" in stderr.lower()


def test_subcommand_required():
    rc, _, _ = run_cli(expect_success=False)
    assert rc != 0


def test_transfer_requires_target_and_amount(tmp_path):
    key = str(_key(tmp_path, USER))
    assert run_cli("transfer", key, "--amount", "10", expect_success=False)[0] != 0
    assert run_cli("transfer", key, "--to", "kn1xxx", expect_success=False)[0] != 0


def test_delegate_requires_validator(tmp_path):
    assert run_cli("delegate", str(_key(tmp_path, USER)), expect_success=False)[0] != 0


def test_vote_validates_choices(tmp_path):
    key = str(_key(tmp_path, VALIDATOR))
    assert run_cli("vote", key, "--proposal", PROPOSAL, "--track", "protocol", "--vote", "maybe",
                   expect_success=False)[0] != 0
    assert run_cli("vote", key, "--proposal", PROPOSAL, "--track", "lasagna", "--vote", "yes",
                   expect_success=False)[0] != 0
    assert run_cli("vote", key, "--proposal", PROPOSAL, "--track", "protocol", "--vote", "pass",
                   expect_success=False)[0] != 0          # structure version 1 says abstain


# ---------------------------------------------------------------------------
# against a node
# ---------------------------------------------------------------------------

VALIDATOR_ADDRESS = identities_v1.identity(VALIDATOR).address
PAYEE_ADDRESS = identities_v1.identity(PAYEE).address

COMMANDS = [
    ("transfer", USER, ["--to", PAYEE_ADDRESS, "--amount", "1.5"],
     {"recipient": PAYEE_ADDRESS, "amount": 1_500_000}),
    ("delegate", USER, ["--validator", VALIDATOR_ADDRESS, "--amount", "2"],
     {"amount": 2_000_000, "params": {"validator": VALIDATOR_ADDRESS}}),
    ("undelegate", USER, [], {}),
    ("vote", VALIDATOR, ["--proposal", PROPOSAL, "--track", "treasury", "--vote", "abstain"],
     {"params": {"track": "treasury", "proposal_id": PROPOSAL, "vote": "abstain"}}),
    ("slash", USER, ["--proposal", PROPOSAL, "--equivocator", VALIDATOR_ADDRESS],
     {"params": {"proposal_id": PROPOSAL, "equivocator": VALIDATOR_ADDRESS}}),
    ("release_payment", GUARDIANS[1], ["--proposal", PROPOSAL], {"params": {"proposal_id": PROPOSAL}}),
    ("cancel_payment", GUARDIANS[0], ["--proposal", PROPOSAL], {"params": {"proposal_id": PROPOSAL}}),
]
KINDS = {"vote": "governance_vote", "delegate": "delegate_stake", "undelegate": "undelegate_stake",
         "slash": "slash_equivocation"}


@pytest.mark.parametrize("command, signer, arguments, fields", COMMANDS, ids=[case[0] for case in COMMANDS])
def test_each_command_writes_a_transaction_of_structure_version_1_that_the_node_takes(
        tmp_path, interface, command, signer, arguments, fields):
    key = _key(tmp_path, signer)
    pair = identities_v1.identity(signer)
    rc, out, err = run_cli(command, str(key), *arguments, "--yes", rpc=interface.url)
    assert rc == 0, err
    [tx] = interface.waiting()
    assert f"Injected. Tx hash: {schemas.transaction_id(NETWORK, tx).hex()}" in out
    schemas.check("transaction", tx, NETWORK)
    assert tx["kind"] == KINDS.get(command, command) and tx["sender"] == pair.address and tx["nonce"] == 0
    assert {name: tx[name] for name in fields} == fields
    assert tx["chain_id"] == chain_v1.CHAIN
    first = signer != VALIDATOR                          # a funded account sends its first transaction
    assert ("public_key" in tx and "backup_key" in tx) == first
    if first:
        assert tx["public_key"] == keys.public_key_text(pair.public_key)
        assert tx["backup_key"] == keys.backup_key_text(pair.backup_key)
    assert schemas.verify_transaction(NETWORK, tx, pair.public_key)
    parameters = interface.state()["parameters"]
    assert _floor(parameters, tx) <= tx["fee"] <= _floor(parameters, _longest(tx))
    interface.block()
    assert interface.state()["level"] == 1
    assert interface.state()["nonces"].get(pair.address) == 1


@pytest.mark.parametrize("base, per_byte", [(100, 2), (5_000, 10), (0, 37)])
def test_the_default_fee_pays_the_floor_of_the_state_the_node_reads(tmp_path, base, per_byte):
    """The fee floor of a state is a fixed part and a part per byte of the
    size of the transaction, its witness included (section 9.5): the
    wallet pays it by default, for the longest signature there is. Each
    floor here is above 2,000 mukrn."""
    parameters = {**chain_v1.PARAMETERS, "fee_floor_base": base, "fee_floor_per_byte": per_byte}
    made = _Interface(tmp_path / "node", _genesis(parameters))
    try:
        rc, _, err = run_cli("transfer", str(_key(tmp_path, USER)), "--to", PAYEE_ADDRESS, "--amount", "1", "--yes",
                             rpc=made.url)
        assert rc == 0, err
        [tx] = made.waiting()
        assert _floor(parameters, tx) <= tx["fee"] <= _floor(parameters, _longest(tx))
        assert 2_000 < _floor(parameters, tx)
    finally:
        made.close()


def test_a_fee_floor_that_is_off_asks_for_no_fee(tmp_path):
    made = _Interface(tmp_path / "node", _genesis({**chain_v1.PARAMETERS, "fee_floor_enabled": False}))
    try:
        rc, _, err = run_cli("transfer", str(_key(tmp_path, USER)), "--to", PAYEE_ADDRESS, "--amount", "1", "--yes",
                             rpc=made.url)
        assert rc == 0, err
        [tx] = made.waiting()
        assert tx["fee"] == 0
    finally:
        made.close()


# A floor whose fixed part alone is 2 KRN: the fee it asks is above the bound of a fee found by default, 1 KRN.
HIGH_FLOOR = {**chain_v1.PARAMETERS, "fee_floor_base": 2_000_000, "fee_floor_per_byte": 10}


def _transfer_script(url: str, key: Path, *more: str) -> subprocess.CompletedProcess:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run([sys.executable, "-B", str(REPO_ROOT / "scripts" / "send_transfer.py"), "--rpc", url,
                           "--key", str(key), "--to", PAYEE_ADDRESS, "--amount", "7", *more],
                          capture_output=True, text=True, timeout=120, env=env)


def test_a_default_fee_above_the_bound_is_not_paid_even_with_yes(tmp_path):
    """The fee a command finds by default is the floor the node says: a
    node can say any floor its state allows. Above `--max-fee`, 1 KRN
    unless another is given, the wallet and scripts/send_transfer.py sign
    nothing, and say why; a fee given by `--fee`, or a higher bound, is
    paid as it is."""
    made = _Interface(tmp_path / "node", _genesis(HIGH_FLOOR))
    try:
        key = _key(tmp_path, USER)
        rc, out, err = run_cli("transfer", str(key), "--to", PAYEE_ADDRESS, "--amount", "1", "--yes", rpc=made.url,
                               expect_success=False)
        assert rc == 1 and "above the bound of 1000000 mukrn (--max-fee): nothing is signed" in err, err
        assert "Injected" not in out
        done = _transfer_script(made.url, key)
        assert done.returncode == 1 and "above the bound of 1000000 mukrn (--max-fee)" in done.stderr, done.stderr
        assert made.waiting() == []

        rc, _, err = run_cli("transfer", str(key), "--to", PAYEE_ADDRESS, "--amount", "1", "--max-fee", "3000000",
                             "--yes", rpc=made.url)
        [tx] = made.waiting()
        assert _floor(HIGH_FLOOR, tx) <= tx["fee"] <= _floor(HIGH_FLOOR, _longest(tx)) <= 3_000_000
        made.block()
        done = _transfer_script(made.url, key, "--fee", "2500000")
        assert done.returncode == 0, done.stderr
        assert [(tx["nonce"], tx["fee"]) for tx in made.waiting()] == [(1, 2_500_000)]
    finally:
        made.close()


def test_a_fee_below_the_floor_is_said_as_the_node_refuses_it(tmp_path, interface):
    rc, out, err = run_cli("transfer", str(_key(tmp_path, USER)), "--to", PAYEE_ADDRESS, "--amount", "1",
                           "--fee", "2000", "--yes", rpc=interface.url, expect_success=False)
    assert rc == 1 and "fee_under_floor" in err and "Injected" not in out
    assert interface.waiting() == []


def test_rotate_key_writes_the_new_key_file_first_and_the_new_seed_alone_signs_for_the_account_after_it(
        tmp_path, interface):
    """The new key file names the account it rotates, its network and the
    derivation; the rotation is signed by the key it replaces and by the
    key it brings (note, section 6.4). Once it is in a block, the new key
    file alone signs for the account. A new key file that exists is never
    written over, and nothing is signed then."""
    old_key = _key(tmp_path, VALIDATOR)
    new_path = tmp_path / "rotated.json"
    rc, out, err = run_cli(*_rotates(old_key, new_path), "--yes", rpc=interface.url)
    assert rc == 0, err
    held = keyfile.load(new_path)
    assert held.network_id == NETWORK and held.address == VALIDATOR_ADDRESS
    newer = keys.Keypair(held.seed, NETWORK, held.backup_key)
    assert keyfile.load_backup(_beside(new_path)).backup_key == newer.backup_key
    [tx] = interface.waiting()
    assert tx["kind"] == "rotate_key" and tx["sender"] == VALIDATOR_ADDRESS
    assert tx["params"]["new_public_key"] == keys.public_key_text(newer.public_key)
    assert tx["params"]["new_backup_key"] == keys.backup_key_text(newer.backup_key)
    assert schemas.verify_transaction(NETWORK, tx, identities_v1.identity(VALIDATOR).public_key)
    assert schemas.verify_rotation(NETWORK, tx)
    interface.block()
    assert kern_state.current_key(interface.state(), VALIDATOR_ADDRESS, 2) == newer.public_key
    rc, _, err = run_cli("transfer", str(new_path), "--to", PAYEE_ADDRESS, "--amount", "1", "--yes",
                         rpc=interface.url)
    assert rc == 0, err
    [sent] = interface.waiting()
    assert sent["sender"] == VALIDATOR_ADDRESS and sent["nonce"] == 1 and "public_key" not in sent
    assert schemas.verify_transaction(NETWORK, sent, newer.public_key)
    before = new_path.read_bytes()
    rc, _, err = run_cli(*_rotates(new_path, new_path), "--yes", rpc=interface.url,
                         expect_success=False)
    assert rc == 1 and "never written over" in err and new_path.read_bytes() == before
    assert len(interface.waiting()) == 1


def test_a_rotation_whose_new_key_file_cannot_be_written_is_not_sent(tmp_path, interface):
    """The key file of the new seed is written before the rotation is
    sent: when it cannot be written, nothing is sent, and the account keeps
    the key whose seed its holder has."""
    old_key = _key(tmp_path, VALIDATOR)
    new_path = tmp_path / "no-such-directory" / "rotated.json"
    backup = tmp_path / "backup.json"
    rc, out, err = run_cli("rotate_key", str(old_key), "--new-out", str(new_path), "--new-backup-out", str(backup),
                           "--yes", rpc=interface.url, expect_success=False)
    assert rc == 1 and f"{new_path} cannot be written" in err and not backup.exists(), err
    assert "Injected" not in out and interface.waiting() == [] and not new_path.parent.exists()


def _stays(new_path: Path, old_key: Path) -> str:
    return (f"  {new_path} and {_beside(new_path)} stay, and sign for nothing: {old_key} is still the key file of the "
            "account.\n  To try again, delete the two, or give other names to --new-out and --new-backup-out.")


@pytest.mark.parametrize("answer, code", [("n\n", 0), ("\n", 0), ("", 1)], ids=["no", "nothing said", "no answer"])
def test_a_rotation_that_is_not_sent_says_what_becomes_of_the_new_key_file(tmp_path, interface, answer, code):
    """After a no, or where nobody can answer, nothing is sent and the new
    key file stays: the command says so, that the key of the account is the
    one it was, and how to try again. What it says to do works."""
    old_key, new_path = _key(tmp_path, VALIDATOR), tmp_path / "rotated.json"
    rotate = _rotates(old_key, new_path)
    rc, out, err = run_cli(*rotate, rpc=interface.url, answer=answer, expect_success=False)
    assert rc == code and "Traceback" not in err, err
    assert ("Aborted.\n" if code == 0 else "no answer: nothing is sent\n") + _stays(new_path, old_key) in out + err
    assert interface.waiting() == [] and keyfile.load(new_path).address == VALIDATOR_ADDRESS
    rc, _, err = run_cli(*rotate, "--yes", rpc=interface.url, expect_success=False)
    assert rc == 1 and f"{new_path} exists: a key file is never written over; give another name to --new-out" in err
    new_path.unlink()
    _beside(new_path).unlink()
    assert run_cli(*rotate, rpc=interface.url, answer="y\n")[0] == 0 and len(interface.waiting()) == 1


def test_a_rotation_the_node_refuses_says_what_becomes_of_the_new_key_file(tmp_path, interface):
    old_key, new_path = _key(tmp_path, VALIDATOR), tmp_path / "rotated.json"
    rc, _, err = run_cli(*_rotates(old_key, new_path), "--fee", "1", "--yes",
                         rpc=interface.url, expect_success=False)
    assert rc == 1 and "the node refuses the transaction (400): fee_under_floor" in err
    assert _stays(new_path, old_key) in err and new_path.exists() and interface.waiting() == []


@pytest.mark.parametrize("answers", ["with 502", "with nothing"])
def test_a_rotation_whose_answer_is_lost_says_to_keep_the_two_key_files(tmp_path, interface, answers):
    """The transaction is given to the node and what comes back does not
    say what the node did: a machine between the two answers 502, or the
    connection ends. The rotation can be in the mempool of the node: the
    command never says then that the new key file can be deleted."""
    class Between(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            with urllib.request.urlopen(interface.url + self.path) as answer:
                body = answer.read()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            urllib.request.urlopen(urllib.request.Request(interface.url + self.path, data=body)).read()
            if answers == "with 502":
                self.send_error(502)

        def log_message(self, *_):
            pass

    old_key, new_path = _key(tmp_path, VALIDATOR), tmp_path / "rotated.json"
    with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Between) as between:
        threading.Thread(target=between.serve_forever, daemon=True).start()
        rc, out, err = run_cli(*_rotates(old_key, new_path), "--yes",
                               rpc=f"http://127.0.0.1:{between.server_port}", expect_success=False)
        between.shutdown()
    assert rc == 1 and "Injected" not in out and "Traceback" not in err, err
    assert ("  The node may have taken the rotation: keep every key file. While the nonce of the account is 0 "
            f"(`balance`), the rotation is in no block, and {old_key} is the key file of the account.") in err
    assert "delete" not in err and new_path.exists() and _beside(new_path).exists()
    [tx] = interface.waiting()
    assert tx["kind"] == "rotate_key"


def test_the_wallet_signs_nothing_for_a_node_of_another_network(tmp_path, interface):
    """The network of the key file is the reference: a node that runs
    another network gets nothing signed (note, section 3.1)."""
    other = _key(tmp_path, USER, OTHER, keys.Keypair(identities_v1.seed(USER), OTHER).address)
    rc, out, err = run_cli("transfer", str(other), "--to", PAYEE_ADDRESS, "--amount", "1", "--yes",
                           rpc=interface.url, expect_success=False)
    assert rc == 1 and "network" in err and OTHER.hex() in err and NETWORK.hex() in err
    assert interface.waiting() == []


def test_the_two_scripts_of_the_wallet_write_a_key_file_and_send_a_transfer(tmp_path, interface):
    """scripts/generate_keys.py writes the two files of an account for a
    network, and scripts/send_transfer.py sends a transfer with the first
    one, as the wallet does, once the account holds KRN."""
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    out = tmp_path / "generated.json"
    done = subprocess.run([sys.executable, "-B", str(REPO_ROOT / "scripts" / "generate_keys.py"), *_made(out),
                           "--network-id", NETWORK.hex()],
                          capture_output=True, text=True, timeout=120, env=env)
    assert done.returncode == 0, done.stderr
    made = keyfile.load(out)
    assert made == keyfile.KeyFile(made.seed, NETWORK, *keyfile.load_backup(_beside(out))[2:])
    run_cli("transfer", str(_key(tmp_path, USER)), "--to", made.address, "--amount", "100", "--yes", rpc=interface.url)
    interface.block()
    done = subprocess.run([sys.executable, "-B", str(REPO_ROOT / "scripts" / "send_transfer.py"), "--rpc",
                           interface.url, "--key", str(out), "--to", PAYEE_ADDRESS, "--amount", "7"],
                          capture_output=True, text=True, timeout=120, env=env)
    assert done.returncode == 0, done.stderr
    [tx] = interface.waiting()
    sent = (tx["kind"], tx["sender"], tx["recipient"], tx["amount"])
    assert sent == ("transfer", made.address, PAYEE_ADDRESS, 7)
    assert f"Injected transaction: {schemas.transaction_id(NETWORK, tx).hex()}" in done.stdout


def test_send_transfer_takes_the_network_of_a_key_file_that_holds_a_seed_alone_from_a_genesis(tmp_path, interface):
    """`--genesis` is the option of the wallet: without it, such a key file
    is refused with the option to give; with it, the transfer is the one of
    the identity of the seed on that network. The genesis of another
    network than the one a key file names is refused."""
    alone, genesis = tmp_path / "alone.json", tmp_path / "genesis.json"
    keyfile.write(alone, identities_v1.seed(USER), None)
    genesis.write_bytes(keys.canonical_json(_genesis()))
    done = _transfer_script(interface.url, alone)
    assert done.returncode == 1 and "names no network: give the genesis it is for with --genesis" in done.stderr
    done = _transfer_script(interface.url, alone, "--genesis", str(genesis))
    assert done.returncode == 0, done.stderr
    [tx] = interface.waiting()
    assert (tx["sender"], tx["amount"]) == (identities_v1.identity(USER).address, 7)
    done = _transfer_script(interface.url, _key(tmp_path, USER, OTHER), "--genesis", str(genesis))
    refusal = f"is of the network {OTHER.hex()}, and the genesis of {NETWORK.hex()}"
    assert done.returncode == 1 and refusal in done.stderr
    assert len(interface.waiting()) == 1
