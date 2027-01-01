#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
devnet_bootstrap.py
===================

Generate a local Kern devnet of structure version 1: N validators, each
with its own key file, a shared genesis that registers them and funds them,
three guardians of the treasury and a faucet whose key files are here too,
and a docker-compose file that runs the validators (one container each),
the Heimdall explorer, and optionally Prometheus and Grafana.

Most people should use the launcher, which calls this module:

    python scripts/devnet.py up [--validators N] [--monitoring]

Direct use:

    python networks/devnet_bootstrap.py --validators 4 --out networks/devnet [--monitoring]

This writes:
    networks/devnet/
        genesis.json                     # shared genesis (docs/api-stability.md, section 9.15)
        keys/baker0.json ... bakerN-1.json # validator key files (public test keys)
        keys/faucet.json                 # funded account for test transfers
        keys/guardian0.json ... guardian2.json # the three guardians of the treasury (public test keys)
        docker-compose.yml               # validators, Heimdall, monitoring
        prometheus.yml                   # with --monitoring
        README.md                        # how to start, query, stop

The genesis is built in the order the note asks for: the network
identifier first, drawn here, then the keys of every account derived for
that network (docs/hybrid-signatures.md, sections 3.1 and 3.2), written in
key files of structure version 1 (kern.keyfile), then the genesis, by
scripts/genesis_v1.py, dated the moment it is generated. The treasury has
no key: its address is made from a hash nobody holds a key for. The values
of the parameters and of the constants are the DEVNET_* tables below.

See docs/devnet.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import time
from pathlib import Path
from typing import Optional

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import genesis_v1  # noqa: E402
from kern import keyfile, keys  # noqa: E402

# The name of the chain of a devnet.
CHAIN_ID = "kern-devnet"
# The seeds of the devnet, public: whoever reads this file holds their keys on every devnet. The guards of a network
# that holds value know the keys of them all, whatever the number of validators (kern.node.ONE_BYTE_SEEDS), and the
# addresses of those of a devnet of four validators (kern.node.DEVNET_SEEDS).
VALIDATOR_SEED = lambda i: bytes([i + 1]) * 32  # noqa: E731
FAUCET_SEED = bytes([0xFA]) * 32
GUARDIAN_SEEDS = tuple(bytes([b]) * 32 for b in (0x9A, 0x9B, 0x9C))
# The most validators a devnet has: under 0x9A, so that none has the seed of a guardian.
MOST_VALIDATORS = 100
# The hash inside the address of the treasury, which nobody holds a key for.
TREASURY_HASH = hashlib.sha3_384(b"kern devnet: the treasury").digest()
# The eight parameters a devnet gives, the fee floor being on (scripts/genesis_v1.py): the rates of the issuance
# and the sizes of a devnet, written in integers.
DEVNET_PARAMETERS = {
    "i_min_ppm": 2_500, "i_max_ppm": 60_000, "target_staking_ratio_ppm": 500_000, "target_block_time_ms": 1_000,
    "treasury_share_ppm": 50_000, "fee_floor_base": 100, "fee_floor_per_byte": 2, "max_block_bytes": 1_048_576,
}
# The wait of a backup key on a devnet: short, so that a rotation and its backup key can be exercised there, about
# seven minutes at a block a second; the value of the vectors and of the helpers of the tests. Provisional: an
# exercise of the network measures it. A network that holds value waits the value of the note.
DEVNET_BACKUP_KEY_DELAY_BLOCKS = 400
# The time a declaration counts on a devnet: as short as the wait of its backup keys, and provisional too.
DEVNET_DECLARATION_BLOCKS = 400
# The base length of a round of the instance of the emergency on a devnet of a few validators on one machine, in
# milliseconds: provisional, the exercise of the network measures it.
DEVNET_EMERGENCY_ROUND_MS = 5_000
# The period of the weights on a devnet, five epochs of 120 levels, ten minutes at a block a second: the least multiple
# of the epoch that is one epoch longer than the wait of a backup key and than the time a declaration counts.
DEVNET_WEIGHT_PERIOD_BLOCKS = 600
# How long an offence can be reported on a devnet, a little less than a day at a block a second, and how long a
# delegation that has stopped weighing stays held there: that window and one period of the weights, the least a state
# can have.
DEVNET_REPORT_WINDOW_BLOCKS = 86_000
DEVNET_DELEGATION_UNBONDING_BLOCKS = DEVNET_WEIGHT_PERIOD_BLOCKS + DEVNET_REPORT_WINDOW_BLOCKS
# What the rescue of an account costs in an emergency, 1 KRN, how many rescues a block of one holds at most, and the
# seconds between two of its blocks: the two last are the values section 9.12 gives to start from. All three are
# provisional, and no node of this version conducts an emergency.
DEVNET_RESCUE_FEE = 1_000_000
DEVNET_RESCUES_PER_BLOCK = 32
DEVNET_EMERGENCY_MIN_BLOCK_SECONDS = 15
DEVNET_EXIT_DELAY_BLOCKS = 100
# The twenty seven constants of a devnet: its periods and its bonds, short waits for a payment of the treasury, for a
# backup key and for a declaration, a block a second at most, the 30 seconds of the genesis program by which a
# first proposal may be dated behind the clock of a validator, its bounds of the creations and the calls of a
# block and of what they add to the contracts of the state, and what an emergency reads.
DEVNET_CONSTANTS = {
    "epoch_blocks": 120, "weight_period_blocks": DEVNET_WEIGHT_PERIOD_BLOCKS,
    "delegation_unbonding_blocks": DEVNET_DELEGATION_UNBONDING_BLOCKS,
    "report_window_blocks": DEVNET_REPORT_WINDOW_BLOCKS,
    "attestation_unbonding_blocks": 86_400,
    "protocol_proposal_blocks": 100, "protocol_exploration_blocks": 100, "protocol_cooldown_blocks": 100,
    "protocol_adoption_blocks": 100, "treasury_proposal_blocks": 200, "treasury_vote_blocks": 100,
    "guardian_delay_blocks": 50, "treasury_release_blocks": 150,
    "protocol_bond": 100_000_000, "treasury_bond": 10_000_000,
    "backup_key_delay_blocks": DEVNET_BACKUP_KEY_DELAY_BLOCKS, "min_block_seconds": 1, "behind_seconds": 30,
    "declaration_blocks": DEVNET_DECLARATION_BLOCKS, "emergency_round_ms": DEVNET_EMERGENCY_ROUND_MS,
    "creations_per_block": 1, "calls_per_block": 1, "contract_bytes_per_block": 81_920,
    "rescue_fee": DEVNET_RESCUE_FEE, "rescues_per_block": DEVNET_RESCUES_PER_BLOCK,
    "emergency_min_block_seconds": DEVNET_EMERGENCY_MIN_BLOCK_SECONDS, "exit_delay_blocks": DEVNET_EXIT_DELAY_BLOCKS,
}


ROOT = Path(__file__).resolve().parent.parent


def _from_the_repository(out_dir: Path) -> str:
    """A directory as a command run from the root of the repository names it."""
    here = out_dir.resolve()
    return (here.relative_to(ROOT) if here.is_relative_to(ROOT) else here).as_posix()


def _quoted(path: str) -> str:
    """A path of a command: between double quotes, which every shell reads, when it holds a space."""
    return f'"{path}"' if " " in path else path


def launcher(out_dir: Path) -> str:
    """The command of scripts/devnet.py for the devnet of a directory: it
    names the directory, unless it is the one the launcher takes when none
    is given, networks/devnet."""
    where = _from_the_repository(out_dir)
    return "python scripts/devnet.py" + ("" if where == "networks/devnet" else f" --out {_quoted(where)}")


def write_keypair(path: Path, seed: bytes, network_id: bytes) -> keys.Keypair:
    """The key file of a public test seed on the network of the devnet, written
    again when it exists: a devnet is made, and wiped, as a whole."""
    path.parent.mkdir(parents=True, exist_ok=True)
    keyfile.write(path, seed, network_id, replace=True)
    return keys.Keypair(seed, network_id)


# Ports published on this machine's loopback only (127.0.0.1).
BASE_RPC_PORT = 18732          # baker i -> BASE_RPC_PORT + i
EXPLORER_PORT = 8800           # Heimdall
PROMETHEUS_PORT = 9090
GRAFANA_PORT = 3000
# One image for every node and for Heimdall (docker/Dockerfile).
IMAGE = "kern-devnet:local"
# Monitoring images, pinned like kern_explorer/monitoring/docker.
PROMETHEUS_IMAGE = "prom/prometheus:v2.51.0"
GRAFANA_IMAGE = "grafana/grafana:10.4.0"


def prometheus_config(names: list, explorer: bool) -> str:
    """Prometheus scrape configuration for the devnet: every node's
    /metrics, and Heimdall's when it runs."""
    lines = ["# Generated by networks/devnet_bootstrap.py",
             "global:",
             "  scrape_interval: 5s",
             "  evaluation_interval: 15s",
             "rule_files:",
             "  - /etc/prometheus/rules/*.yml",
             "scrape_configs:",
             "  - job_name: kern_node",
             "    metrics_path: /metrics",
             "    static_configs:"]
    for name in names:
        lines += [f"      - targets: ['{name}:8732']",
                  f"        labels: {{node: '{name}', role: validator}}"]
    if explorer:
        lines += ["  - job_name: heimdall",
                  "    metrics_path: /metrics",
                  "    static_configs:",
                  "      - targets: ['heimdall:8800']",
                  "        labels: {service: heimdall, role: explorer}"]
    return "\n".join(lines) + "\n"


def build(out_dir: Path, n_validators: int, initial_stake: int,
          initial_balance: int, faucet_balance: int, *,
          explorer: bool = True, monitoring: bool = False, network_id: Optional[bytes] = None,
          timestamp: Optional[int] = None) -> None:
    keys_dir = out_dir / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)
    # The network first: every key and every address is of it.
    if network_id is None:
        network_id = genesis_v1.draw_network_id()
    validators = [write_keypair(keys_dir / f"baker{i}.json", VALIDATOR_SEED(i), network_id)
                  for i in range(n_validators)]
    faucet = write_keypair(keys_dir / "faucet.json", FAUCET_SEED, network_id)
    guardians = [write_keypair(keys_dir / f"guardian{i}.json", seed, network_id)
                 for i, seed in enumerate(GUARDIAN_SEEDS)]
    funded = ([(pair.address, initial_balance) for pair in validators] + [(faucet.address, faucet_balance)]
              + [(pair.address, initial_balance) for pair in guardians])
    genesis = genesis_v1.build(
        network_id, int(time.time()) if timestamp is None else timestamp, CHAIN_ID, "json",
        keys.address_from_hash(network_id, TREASURY_HASH), [pair.address for pair in guardians],
        [(pair.public_key, pair.backup_key, initial_stake) for pair in validators], funded,
        dict(DEVNET_PARAMETERS), dict(DEVNET_CONSTANTS))
    (out_dir / "genesis.json").write_bytes(keys.canonical_json(genesis))

    # Docker-compose. One image (docker/Dockerfile) serves every node and
    # Heimdall; it is built once, under IMAGE. Each node runs a shell instead
    # of the image's entrypoint, to initialize its data volume on first start
    # and then start the node (`init` refuses, harmlessly, a volume that is
    # already initialized). `init` is given `--sign-from-level 1`: a devnet
    # is made, and wiped, as a whole, and a validator signs nothing without
    # a journal that says what it signed.
    # Inside the container the RPC listens on every
    # interface so that the published port reaches it; the host publishes it
    # on its own loopback only. The peer-to-peer port stays on the compose
    # network.
    services: dict = {}
    base_rpc = BASE_RPC_PORT
    rpc_port, p2p_port = 8732, 9732
    context = os.path.relpath(ROOT, out_dir.resolve())
    build_spec = {"context": context, "dockerfile": "docker/Dockerfile"}
    names = [f"baker{i}" for i in range(n_validators)]

    for i, name in enumerate(names):
        start = ["python", "-m", "kern.node", "start",
                 "--data-dir", "/data",
                 "--rpc-port", str(rpc_port), "--rpc-bind", "0.0.0.0",
                 "--p2p-port", str(p2p_port),
                 "--baker-key", f"/keys/{name}.json",
                 "--block-time", "1.0"]
        for other in names:
            if other != name:
                start += ["--peer", f"{other}:{p2p_port}"]
        init = ["python", "-m", "kern.node", "init",
                "--genesis", "/genesis.json", "--data-dir", "/data", "--sign-from-level", "1"]
        services[name] = {
            "image": IMAGE,
            "entrypoint": ["sh", "-c"],
            # One list item: compose splits a plain string into words, and
            # `sh -c` would then run only the first one.
            "command": [f"{shlex.join(init)}; exec {shlex.join(start)}"],
            "volumes": [
                "./keys:/keys:ro",
                f"{name}-data:/data",
                "./genesis.json:/genesis.json:ro",
            ],
            "ports": [f"127.0.0.1:{base_rpc + i}:{rpc_port}"],
            "restart": "unless-stopped",
        }
        if i == 0:
            services[name]["build"] = build_spec
        else:
            # Built by baker0; never pulled from a registry.
            services[name]["pull_policy"] = "never"
            services[name]["depends_on"] = [names[0]]
    volumes: dict = {f"{name}-data": {} for name in names}

    if explorer:
        # Heimdall indexes the chain from baker0's RPC.
        services["heimdall"] = {
            "image": IMAGE,
            "pull_policy": "never",
            "entrypoint": ["python", "-c", "from kern_explorer.app import main; main()"],
            "environment": {
                "KERN_RPC": f"http://{names[0]}:{rpc_port}",
                "HEIMDALL_HOST": "0.0.0.0",
                "HEIMDALL_PORT": str(EXPLORER_PORT),
                "HEIMDALL_DB": "/data/heimdall.sqlite",
            },
            "volumes": ["heimdall-data:/data"],
            "ports": [f"127.0.0.1:{EXPLORER_PORT}:{EXPLORER_PORT}"],
            "depends_on": [names[0]],
            "restart": "unless-stopped",
        }
        volumes["heimdall-data"] = {}

    if monitoring:
        (out_dir / "prometheus.yml").write_text(prometheus_config(names, explorer),
                                                encoding="utf-8")
        mon = f"{context}/kern_explorer/monitoring"
        services["prometheus"] = {
            "image": PROMETHEUS_IMAGE,
            "command": ["--config.file=/etc/prometheus/prometheus.yml",
                        "--storage.tsdb.path=/prometheus"],
            "volumes": ["./prometheus.yml:/etc/prometheus/prometheus.yml:ro",
                        f"{mon}/alerts/kern-alerts.yml:/etc/prometheus/rules/kern-alerts.yml:ro",
                        "prometheus-data:/prometheus"],
            "ports": [f"127.0.0.1:{PROMETHEUS_PORT}:9090"],
            "depends_on": names,
            "restart": "unless-stopped",
        }
        services["grafana"] = {
            "image": GRAFANA_IMAGE,
            "volumes": [
                f"{mon}/docker/grafana-datasources.yml:/etc/grafana/provisioning/datasources/datasources.yml:ro",
                f"{mon}/docker/grafana-dashboards-provider.yml:/etc/grafana/provisioning/dashboards/dashboards.yml:ro",
                f"{mon}/grafana:/var/lib/grafana/dashboards:ro",
                "grafana-data:/var/lib/grafana",
            ],
            # Local devnet only: published on this machine's loopback.
            "environment": {"GF_SECURITY_ADMIN_USER": "admin",
                            "GF_SECURITY_ADMIN_PASSWORD": "admin",
                            "GF_USERS_ALLOW_SIGN_UP": "false"},
            "ports": [f"127.0.0.1:{GRAFANA_PORT}:3000"],
            "depends_on": ["prometheus"],
            "restart": "unless-stopped",
        }
        volumes["prometheus-data"] = {}
        volumes["grafana-data"] = {}

    compose = {"name": "kern-devnet", "services": services, "volumes": volumes}
    (out_dir / "docker-compose.yml").write_text(
        json.dumps(compose, indent=2), encoding="utf-8"
    )

    # README. The list is built outside the f-string: Python 3.11 refuses a
    # backslash inside an f-string expression.
    rpc_urls = "".join(f"- baker{i} → http://localhost:{base_rpc + i}\n" for i in range(n_validators))
    count = f"{n_validators} validator" + ("" if n_validators == 1 else "s")
    key_files = "`keys/baker0.json`" + ("" if n_validators == 1 else f" to `baker{n_validators - 1}.json`")
    run, where = launcher(out_dir), _from_the_repository(out_dir)
    explorer_line = ", Heimdall explorer" if explorer else ""
    monitoring_line = ", Prometheus and Grafana" if monitoring else ""
    urls_extra = ""
    if explorer:
        urls_extra += f"- Heimdall explorer → http://localhost:{EXPLORER_PORT}\n"
    if monitoring:
        urls_extra += (f"- Prometheus → http://localhost:{PROMETHEUS_PORT}\n"
                       f"- Grafana → http://localhost:{GRAFANA_PORT} (admin / admin)\n")
    readme = f"""# Kern Devnet — {count}

This is a local devnet bootstrap with {count} that
will run in lock-step via BFT consensus, baking blocks every ~1 second.

## What's here

- `genesis.json`: chain genesis of structure version 1, on the network
  {network_id.hex()}. {count}, each with
  {initial_stake:,} mukrn stake and {initial_balance:,} starting balance.
  A faucet account with {faucet_balance:,} mukrn for distributing test
  tokens, three guardians of the treasury, each with {initial_balance:,}
  mukrn for its fees, and a treasury that has no key and fills from block
  rewards.
- {key_files}: validator key files.
  **Devnet only — never use these for anything else.**
- `keys/faucet.json`: pre-funded account for sending test transfers.
- `keys/guardian0.json` to `guardian2.json`: the guardians, who release or,
  for the first, cancel a payment of the treasury that a vote passed.
- `docker-compose.yml`: one container per validator{explorer_line}{monitoring_line}.

## Bring it up

From the repository root, the launcher does everything (generate if
needed, build, start, wait for the first blocks):

```bash
{run} up
{run} status   # head of every node
{run} check    # every node holds the same block at every level
{run} down     # stop (add --reset to delete the chain data)
```

Or by hand: `docker compose up -d --build` in this directory.

Each validator exposes its RPC on a different port of this machine
(published on 127.0.0.1 only):
{rpc_urls}{urls_extra}

## Query

The commands of this section and of the next are written for a Unix shell.

```bash
# Chain head
curl http://localhost:{base_rpc}/chain/head | jq

# Metrics (Prometheus format)
curl http://localhost:{base_rpc}/metrics

# Governance state
curl http://localhost:{base_rpc}/chain/governance | jq

# All RPC endpoints
curl http://localhost:{base_rpc}/chain/health
```

## Send a test transfer

The wallet signs for the network of its key file, which must be the one
the node runs, and pays the fee floor of its state:

```bash
KERN_RPC=http://localhost:{base_rpc} python scripts/kern_wallet.py transfer \\
    {_quoted(f"{where}/keys/faucet.json")} --to $(python -c "import json; \\
    print(json.load(open('{where}/keys/baker0.json'))['address'])") --amount 1 --yes
```

A guardian releases a payment that passed, from its key file:

```bash
KERN_RPC=http://localhost:{base_rpc} python scripts/kern_wallet.py release_payment \\
    {_quoted(f"{where}/keys/guardian1.json")} --proposal PROPOSAL_ID --yes
```

## Tear down

```bash
{run} down --reset   # or: docker compose down -v
```

## Status

Devnet is for contributor use only. Tokens have no value. Reset freely.
For the next step on the network track, see `docs/roadmap.md`
(Previewnet ← v0.9 ← here).
"""
    (out_dir / "README.md").write_text(readme, encoding="utf-8")
    print(f"Devnet bootstrap written to {out_dir}/")
    print(f"  - network {network_id.hex()}")
    print(f"  - {count} + 1 faucet + 3 guardians, and a treasury without a key")
    print("  - docker-compose with RPC port" + (f" {base_rpc}" if n_validators == 1 else
                                              f"s {base_rpc}..{base_rpc + n_validators - 1}"))
    print(f"  - Run: {run} up")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--validators", type=int, default=3,
                    help="Number of validator nodes (default 3)")
    ap.add_argument("--out", type=Path, default=Path("networks/devnet"),
                    help="Output directory")
    ap.add_argument("--stake", type=int, default=1_000_000_000,
                    help="Initial stake per validator (mukrn)")
    ap.add_argument("--balance", type=int, default=5_000_000_000,
                    help="Initial balance per validator (mukrn)")
    ap.add_argument("--faucet", type=int, default=100_000_000_000,
                    help="Faucet balance (mukrn)")
    ap.add_argument("--no-explorer", action="store_true",
                    help="Do not add the Heimdall explorer")
    ap.add_argument("--monitoring", action="store_true",
                    help="Add Prometheus and Grafana (images from Docker Hub)")
    args = ap.parse_args()

    if not 1 <= args.validators <= MOST_VALIDATORS:
        ap.error(f"--validators must be from 1 to {MOST_VALIDATORS}")
    build(args.out, args.validators, args.stake, args.balance, args.faucet,
          explorer=not args.no_explorer, monitoring=args.monitoring)


if __name__ == "__main__":
    main()
