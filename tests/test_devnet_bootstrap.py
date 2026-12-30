# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""networks/devnet_bootstrap.py must produce a devnet that can start.

The generated docker-compose file could not start a single node: its
command repeated the image's entrypoint (`python -m kern.node`), passed
`--peers` (the node takes `--peer`, once per peer), gave the RPC and the
peer-to-peer layer the same port, and never initialized the data
directory. Docker is not available in the test environment, so each
service's command is checked against the node's own argument parser, the
genesis is initialized with the node's own `init`, and the commands of the
validators are run as processes of this machine, which finalize blocks.

The devnet is of structure version 1: its network identifier is drawn
first, the key files of its accounts are key files of that network
(kern.keyfile), its genesis is the one scripts/genesis_v1.py writes, dated
the moment the devnet is generated, with three guardians whose key files
are there, and a treasury that has no key. docker/docker-compose.yml starts
from what its guide writes."""

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import node_v1
from kern import keyfile, keys
from kern import node as node_mod
from kern import state as kern_state
from kern.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "networks"))
sys.path.insert(0, str(ROOT / "scripts"))

import devnet as launcher  # noqa: E402
import devnet_bootstrap  # noqa: E402


def _generate(out, n=3):
    devnet_bootstrap.build(out, n, initial_stake=1_000_000_000_000,
                           initial_balance=10**12, faucet_balance=10**15)
    return json.loads((out / "docker-compose.yml").read_text(encoding="utf-8"))


def _node_commands(service):
    """The `python -m kern.node ...` invocations a service runs."""
    entry = service.get("entrypoint")
    cmd = service["command"]
    # A one-item list: compose splits a plain string into words, and
    # `sh -c` would then run only the first word (found with a real
    # `docker compose up`: every node exited at once with status 0).
    assert entry == ["sh", "-c"], "expected a shell command"
    assert isinstance(cmd, list) and len(cmd) == 1 and isinstance(cmd[0], str), cmd
    out = []
    for part in cmd[0].split(";"):
        words = shlex.split(part)
        if words and words[0] == "exec":
            words = words[1:]
        assert words[:3] == ["python", "-m", "kern.node"], part
        out.append(words[3:])
    return out


def test_every_service_command_is_accepted_by_the_node(tmp_path):
    compose = _generate(tmp_path / "devnet")
    bakers = {n: s for n, s in compose["services"].items() if n.startswith("baker")}
    names = sorted(bakers)
    for name, svc in bakers.items():
        init, start = _node_commands(svc)
        a = node_mod.build_parser().parse_args(init)
        assert (a.cmd, a.data_dir, a.genesis) == ("init", "/data", "/genesis.json")
        # A validator signs nothing without a journal that says what it
        # signed: a devnet is made as a whole, and `init` gives the word.
        assert a.sign_from_level == 1
        s = node_mod.build_parser().parse_args(start)
        assert s.cmd == "start" and s.data_dir == "/data"
        assert s.rpc_port != s.p2p_port
        # Inside the container the RPC must listen beyond loopback for the
        # published port to work; the host publishes it on its loopback only.
        assert s.rpc_bind == "0.0.0.0"
        assert svc["ports"] == [f"127.0.0.1:{18732 + names.index(name)}:{s.rpc_port}"]
        assert sorted(p.split(":")[0] for p in s.peer) == sorted(set(names) - {name})
        assert all(p.endswith(f":{s.p2p_port}") for p in s.peer)
        assert s.baker_key == [f"/keys/{name}.json"]


def test_the_build_context_is_the_repository(tmp_path):
    for out in (tmp_path / "devnet", ROOT / "networks" / "devnet-test-tmp"):
        try:
            compose = _generate(out)
            for svc in (s for s in compose["services"].values() if "build" in s):
                ctx = (out / svc["build"]["context"]).resolve()
                assert ctx == ROOT
                assert (ctx / svc["build"]["dockerfile"]).is_file()
        finally:
            if out.parent == ROOT / "networks":
                shutil.rmtree(out, ignore_errors=True)


def test_the_devnet_the_guide_of_docker_writes_stays_out_of_the_image_and_of_git():
    """The guide of docker/README.md writes a devnet, its public test keys
    included, under docker/devnet: the build context of the image leaves it
    out, as git does, as both leave out the devnet of networks/devnet."""
    guide = (ROOT / "docker" / "README.md").read_text(encoding="utf-8")
    assert "--out docker/devnet" in guide
    for ignored in (".dockerignore", ".gitignore"):
        lines = (ROOT / ignored).read_text(encoding="utf-8").splitlines()
        assert "docker/devnet/" in lines and "networks/devnet/" in lines, ignored


def test_the_generated_genesis_initializes_a_node(tmp_path):
    _generate(tmp_path / "devnet")
    data = tmp_path / "data"
    rc = node_mod.main(["init", "--genesis", str(tmp_path / "devnet" / "genesis.json"),
                        "--data-dir", str(data)])
    assert rc == 0


def test_the_generator_does_not_depend_on_the_platform_encoding(tmp_path):
    """On Windows the default file encoding is cp1252, which cannot write
    the arrows of the generated README: every run failed there with
    UnicodeEncodeError. Python reports any file opened without an explicit
    encoding as an EncodingWarning; turned into an error, it catches the
    fault on any platform."""
    code = ("import sys; from pathlib import Path; sys.path.insert(0, sys.argv[1]); "
            "import devnet_bootstrap as d; "
            "d.build(Path(sys.argv[2]), 3, 10**12, 10**12, 10**15)")
    r = subprocess.run([sys.executable, "-X", "warn_default_encoding",
                        "-W", "error::EncodingWarning", "-c", code,
                        str(ROOT / "networks"), str(tmp_path / "devnet")],
                       capture_output=True, text=True, encoding="utf-8")
    assert r.returncode == 0, r.stderr
    readme = (tmp_path / "devnet" / "README.md").read_text(encoding="utf-8")
    assert "\u2192" in readme                            # the arrows are written



def test_one_image_heimdall_by_default_monitoring_on_request(tmp_path):
    compose = _generate(tmp_path / "plain")
    svcs = compose["services"]
    assert set(svcs) == {"baker0", "baker1", "baker2", "heimdall"}
    assert {s["image"] for s in svcs.values()} == {devnet_bootstrap.IMAGE}
    assert [n for n, s in svcs.items() if "build" in s] == ["baker0"]
    h = svcs["heimdall"]
    assert h["environment"]["KERN_RPC"] == "http://baker0:8732"
    assert h["ports"] == [f"127.0.0.1:{devnet_bootstrap.EXPLORER_PORT}:{devnet_bootstrap.EXPLORER_PORT}"]
    assert all(p.startswith("127.0.0.1:") for s in svcs.values() for p in s.get("ports", []))

    out = tmp_path / "mon"
    devnet_bootstrap.build(out, 3, 10**12, 10**12, 10**15, explorer=True, monitoring=True)
    compose = json.loads((out / "docker-compose.yml").read_text(encoding="utf-8"))
    assert {"prometheus", "grafana"} <= set(compose["services"])
    prom = (out / "prometheus.yml").read_text(encoding="utf-8")
    for target in ("baker0:8732", "baker1:8732", "baker2:8732", "heimdall:8800"):
        assert f"'{target}'" in prom
    for svc in ("prometheus", "grafana"):
        for vol in compose["services"][svc]["volumes"]:
            src = vol.split(":")[0]
            if src.startswith(".") or "/" in src:
                assert (out / src).exists(), vol            # every mounted file exists

    out = tmp_path / "bare"
    devnet_bootstrap.build(out, 2, 10**12, 10**12, 10**15, explorer=False)
    assert set(json.loads((out / "docker-compose.yml").read_text(encoding="utf-8"))["services"]) \
        == {"baker0", "baker1"}


@pytest.mark.parametrize("n", [1, 2, 4])
def test_what_the_generator_says_counts_what_it_wrote(tmp_path, capsys, n):
    """One validator is one validator, on one port, and the README lists
    the nodes there are."""
    out = tmp_path / "devnet"
    compose = _generate(out, n)
    said, readme = capsys.readouterr().out, (out / "README.md").read_text(encoding="utf-8")
    bakers = sorted(name for name in compose["services"] if name.startswith("baker"))
    assert len(bakers) == n
    many = "1 validator" if n == 1 else f"{n} validators"
    for text in (said, readme):
        assert set(re.findall(r"\d+ validators?\b", text)) == {many}
    ports = [int(service["ports"][0].split(":")[1]) for name, service in sorted(compose["services"].items())
             if name in bakers]
    assert f"RPC port {ports[0]}\n" in said if n == 1 else f"RPC ports {ports[0]}..{ports[-1]}\n" in said
    assert re.findall(r"^- (baker\d+) \u2192 http://localhost:(\d+)$", readme, re.M) == [
        (name, str(port)) for name, port in zip(bakers, ports)]
    assert set(re.findall(r"baker\d+\.json", readme)) == {"baker0.json", f"baker{n - 1}.json"}


@pytest.mark.parametrize("where", ["outside the repository", "in the folder of Ann Lee", "inside it"])
def test_the_commands_the_generator_gives_name_the_directory_it_wrote(tmp_path, capsys, where):
    """Run from the root of the repository, as the README says, they are
    commands of the launcher for that directory, and the files they read
    are there. The launcher starts the devnet of networks/devnet when no
    directory is given: another one is named."""
    out = {"outside the repository": tmp_path / "my devnet", "in the folder of Ann Lee": tmp_path / "Ann Lee" / "my devnet",
           "inside it": ROOT / "networks" / "devnet-test-commands"}[where]
    try:
        _generate(out)
        last = capsys.readouterr().out.splitlines()[-1]
        readme = (out / "README.md").read_text(encoding="utf-8")
        commands = [last.split("Run: ")[1], *re.findall(r"^python scripts/devnet\.py [^#\n]*", readme, re.M)]
        assert len(commands) == 6
        for command in commands:
            words = shlex.split(command)
            args = launcher.build_parser().parse_args(words[2:])
            assert words[:2] == ["python", "scripts/devnet.py"] and (ROOT / args.out).resolve() == out.resolve()
        assert [shlex.split(command)[-1] for command in commands[:2]] == ["up", "up"]
        files = [quoted or bare for _, quoted, bare in re.findall(
            r"""(["'])([^"'\n]+/keys/\w+\.json)\1|([^\s"'`]+/keys/\w+\.json)""", readme)]
        assert [(ROOT / name).is_file() for name in files] == [True] * 3, files
    finally:
        if out.parent == ROOT / "networks":
            shutil.rmtree(out, ignore_errors=True)
    assert devnet_bootstrap.launcher(ROOT / "networks" / "devnet") == "python scripts/devnet.py"
    assert launcher.build_parser().parse_args(["up"]).out == ROOT / "networks" / "devnet"


def test_the_image_installs_the_explorer_extra_of_pyproject():
    """docker/Dockerfile installs Heimdall's dependencies by name; they must
    stay those of the [explorer] extra."""
    try:
        import tomllib
    except ModuleNotFoundError:                          # Python 3.10
        import tomli as tomllib                          # type: ignore
    extra = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))[
        "project"]["optional-dependencies"]["explorer"]
    dockerfile = (ROOT / "docker" / "Dockerfile").read_text(encoding="utf-8")
    pinned = re.findall(r'"([A-Za-z0-9_.\[\]-]+>=[0-9.]+)"', dockerfile)
    assert sorted(pinned) == sorted(extra)
    assert "COPY kern_explorer/" in dockerfile


def test_alert_rules_use_only_prometheus_template_functions():
    """Prometheus refuses to start with an unknown template function in a
    rule (kern-alerts.yml used `div`, so the monitoring stack never ran;
    found with promtool 2.51.0)."""
    known = {"humanize", "humanize1024", "humanizeDuration", "humanizePercentage",
             "humanizeTimestamp", "printf", "title", "toUpper", "toLower", "reReplaceAll",
             "query", "first", "label", "value", "sortByLabel", "strvalue", "args",
             "tmpl", "safeHtml", "match", "graphLink", "tableLink", "externalURL",
             "pathPrefix", "stripPort", "stripDomain", "parseDuration", "toTime", "len",
             "index", "and", "or", "not", "eq", "ne", "lt", "le", "gt", "ge", "html", "js",
             "urlquery", "print", "println", "call", "slice"}
    text = (ROOT / "kern_explorer" / "monitoring" / "alerts" / "kern-alerts.yml").read_text(
        encoding="utf-8")
    used = set()
    for expr in re.findall(r"\{\{(.*?)\}\}", text):
        for part in expr.split("|")[1:]:
            used.add(part.split()[0])
    assert used and used <= known, used - known


def test_the_devnet_is_of_structure_version_1_with_three_guardians_whose_key_files_are_there(tmp_path):
    """The network is drawn first, and every key file names it; the genesis
    is one a node reads on that network, its validators are the bakers, its
    three guardians and its faucet are funded accounts whose key files are
    there, and the treasury has no key: its address is made from a hash
    that no seed gives. A backup key waits the short wait of a devnet."""
    out = tmp_path / "devnet"
    _generate(out)
    data = (out / "genesis.json").read_bytes()
    network_id = bytes.fromhex(json.loads(data)["network_id"])
    genesis = kern_state.receive("genesis", data, network_id)
    state = genesis["state"]
    held = {path.stem: keyfile.load(path) for path in sorted((out / "keys").glob("*.json"))}
    assert sorted(held) == ["baker0", "baker1", "baker2", "faucet", "guardian0", "guardian1", "guardian2"]
    assert {kept.network_id for kept in held.values()} == {network_id}
    assert [entry["address"] for entry in state["validators"]] == [held[f"baker{i}"].address for i in range(3)]
    assert state["guardians"] == [held[f"guardian{i}"].address for i in range(3)]
    assert set(state["balances"]) == {kept.address for kept in held.values()}
    assert state["treasury_address"] not in state["keys"] and state["treasury_address"] not in state["balances"]
    nobody = hashlib.sha3_384(b"kern devnet: the treasury").digest()
    assert state["treasury_address"] == keys.address_from_hash(network_id, nobody)
    assert state["parameters"]["fee_floor_enabled"] is True
    assert state["constants"]["backup_key_delay_blocks"] == devnet_bootstrap.DEVNET_BACKUP_KEY_DELAY_BLOCKS == 400
    # A network of tests: its genesis does not say that it holds value, and the node starts from it with its short
    # wait and its published seeds.
    assert "holds_value" not in genesis and "mainnet" not in state["chain_id"]
    node_mod.check_genesis_safety(genesis)
    for name, kept in held.items():
        assert keys.Keypair(kept.seed, network_id).address == kept.address, name
    again = tmp_path / "again"
    _generate(again)
    assert json.loads((again / "genesis.json").read_bytes())["network_id"] != network_id.hex()


def test_the_genesis_the_devnet_generator_writes_has_its_timestamp(tmp_path):
    """The devnet generator writes the moment it runs, once, in the file
    every node of the devnet is initialised from: the genesis is given, not
    computed, and nothing takes the time of the machine in its place
    later (section 9.15). A node initialised from the file, later, keeps
    that genesis under the hash of the block of level 0 it gives."""
    before = int(time.time())
    _generate(tmp_path / "devnet")
    genesis = json.loads((tmp_path / "devnet" / "genesis.json").read_bytes())
    assert isinstance(genesis["timestamp"], int) and before <= genesis["timestamp"] <= int(time.time())
    time.sleep(1.1)
    data = tmp_path / "data"
    assert node_mod.main(["init", "--genesis", str(tmp_path / "devnet" / "genesis.json"), "--data-dir", str(data)]) == 0
    stored = Storage(str(data))
    try:
        assert stored.get_block_by_hash(kern_state.first_block_hash(genesis).hex()) == genesis
        assert stored.get_block_by_level(0) == genesis
    finally:
        stored.close()


def _head(port: int):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/chain/head", timeout=2) as answer:
            return json.loads(answer.read())
    except (OSError, ValueError):
        return None


def test_a_devnet_starts_and_finalizes(tmp_path):
    """The commands of the validators of the compose file, run as processes
    of this machine, each in its own directory and on ports of its own, on
    127.0.0.1 only: `init` from the genesis, then `start`. The three
    finalize blocks, and hold the same block at every level they share."""
    out = tmp_path / "devnet"
    compose = _generate(out)
    names = sorted(n for n in compose["services"] if n.startswith("baker"))
    ports = node_v1.free_ports(2 * len(names))
    rpc, p2p = dict(zip(names, ports)), dict(zip(names, ports[len(names):]))
    processes = []
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    try:
        for name in names:
            init, start = _node_commands(compose["services"][name])
            here = {"/data": str(tmp_path / "data" / name), "/genesis.json": str(out / "genesis.json")}
            init = [here.get(word, word) for word in init]
            assert subprocess.run([sys.executable, "-B", "-m", "kern.node", *init], cwd=ROOT, env=env,
                                  capture_output=True, timeout=120).returncode == 0
            args = node_mod.build_parser().parse_args(start)
            command = ["start", "--data-dir", here["/data"], "--rpc-port", str(rpc[name]), "--rpc-bind",
                       "127.0.0.1", "--p2p-port", str(p2p[name]), "--p2p-bind", "127.0.0.1",
                       "--block-time", str(args.block_time),
                       *[part for key in args.baker_key for part in ("--baker-key", str(out / "keys" /
                                                                                     Path(key).name))],
                       *[part for peer in args.peer for part in ("--peer",
                                                                 f"127.0.0.1:{p2p[peer.split(':')[0]]}")]]
            log = open(tmp_path / f"{name}.log", "wb")
            processes.append((subprocess.Popen([sys.executable, "-B", "-m", "kern.node", *command], cwd=ROOT,
                                               env=env, stdout=log, stderr=subprocess.STDOUT), log))
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            heads = [_head(rpc[name]) for name in names]
            if all(head is not None and head["level"] >= 5 for head in heads):
                break
            time.sleep(1)
        heads = [_head(rpc[name]) for name in names]
        assert all(head is not None and head["level"] >= 5 for head in heads), heads
        level = min(head["level"] for head in heads)
        hashes = set()
        for name in names:
            with urllib.request.urlopen(f"http://127.0.0.1:{rpc[name]}/chain/block/{level}", timeout=2) as answer:
                hashes.add(json.loads(answer.read())["hash"])
        assert len(hashes) == 1
    finally:
        for process, log in processes:
            process.terminate()
        for process, log in processes:
            try:
                process.wait(20)
            except subprocess.TimeoutExpired:
                process.kill()
            log.close()


def test_the_compose_file_of_docker_starts_from_what_its_guide_writes(tmp_path):
    """docker/docker-compose.yml mounts the genesis and the key files its
    guide, docker/README.md, has the devnet generator write: one validator,
    whose key file the first node signs with. Each command of the file is
    one the node takes, and `init` takes that genesis. The three images are
    built from the root of the repository, by a file that is there."""
    guide = (ROOT / "docker" / "README.md").read_text(encoding="utf-8")
    compose = (ROOT / "docker" / "docker-compose.yml").read_text(encoding="utf-8")
    assert "python networks/devnet_bootstrap.py --validators 1 --no-explorer --out docker/devnet" in guide
    assert "./devnet/keys:/keys:ro" in compose and "./devnet/genesis.json:/genesis.json:ro" in compose
    commands = re.findall(r"command:\n((?:      - .*\n)+)", compose)
    assert len(commands) == 3
    for block in commands:
        words = [line.strip()[2:] for line in block.splitlines()]
        parsed = node_mod.build_parser().parse_args(words)
        assert parsed.cmd == "start" and parsed.data_dir == "/data"
    assert "--baker-key=/keys/baker0.json" in compose
    builds = re.findall(r"^    build: (.*)$", compose, re.M)
    assert len(builds) == 3
    for build in builds:
        context, dockerfile = re.fullmatch(r"\{context: (\S+), dockerfile: (\S+)\}", build).groups()
        assert (ROOT / "docker" / context).resolve() == ROOT and (ROOT / dockerfile).is_file(), build
    out = tmp_path / "devnet"
    devnet_bootstrap.build(out, 1, 10**12, 10**12, 10**15, explorer=False)
    assert (out / "keys" / "baker0.json").exists()
    assert node_mod.main(["init", "--genesis", str(out / "genesis.json"), "--data-dir", str(tmp_path / "data"),
                          "--sign-from-level", "1"]) == 0
