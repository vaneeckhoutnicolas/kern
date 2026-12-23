# Running a node

This guide covers running a single Kern node and setting up a small local network of two or three nodes.

## Prerequisites

- Python 3.11 or later
- A clone of this repository
- The Python dependencies installed: `pip install -r requirements.txt`

## Single-node setup

### 1. Generate a baker key

```bash
mkdir -p keys
python scripts/generate_keys.py --out keys/baker1.json
```

Output:

```
Wrote keyfile: keys/baker1.json
  Address:    kn1QzHmgDwWiCHQaVof4mHVK7qgSmGioGond
  Public key: 9XYenoNdH5oAsQ7r4wE74DpDMKpYLQDzMB95revzeR2ZXEU8UFo5f
```

The seed in this file is the private signing material. Keep it secret; anyone with it controls the account.

### 2. Generate user keys and build a genesis

```bash
python scripts/generate_keys.py --out keys/alice.json
python scripts/generate_keys.py --out keys/bob.json

python scripts/build_genesis.py \
    --validator keys/baker1.json:1000000000 \
    --fund $(jq -r .address keys/alice.json):10000000000 \
    --fund $(jq -r .address keys/bob.json):5000000000 \
    --out genesis.json
```

Amounts are in **mukrn** (1 KRN = 1 000 000 mukrn). The validator's stake (`1000000000` mukrn = 1 000 KRN) is also added to its starting balance.

The genesis file carries a `timestamp`, in seconds, which `build_genesis.py` writes: it is the time of the genesis block, hence part of its hash. A node reads it from the file and from nowhere else, and `init` refuses a genesis without it (`error: invalid genesis`). Every node of a network starts from the same file.

What the genesis says of the issuance, in `issuance_params`, passes the checks of a governance proposal ([`governance.md`](governance.md), "Values of a protocol payload"): each value has its type and its range, and the lowest rate is not above the highest. `init` refuses the file otherwise, before it writes anything. A genesis used to be read no further than its names: a block time of zero was accepted, and the first block could not be applied. Leaving `issuance_params` out gives the defaults. A name that no proposal knows is left alone, as the node leaves it alone.

The `genesis.json` at the root of the repository describes the planned distribution of the mainnet. It is not a file a node starts from: build one as above.

### 3. Initialize the node data directory

```bash
python -m kern.node init --genesis genesis.json --data-dir ./data/node1 --sign-from-level 1
```

This creates `./data/node1/kern.sqlite` containing the genesis block and the initial state. `--sign-from-level 1` is for the validator of a new chain: it is your word that its key has signed nothing, and `init` writes it in the signing journal of the data directory. A validator signs nothing without a journal that says what it signed, at genesis as above it; a node that runs no validator needs no such word ([`setup-validator.md`](setup-validator.md), Step 13).

### 4. Start the node

```bash
python -m kern.node start \
    --data-dir ./data/node1 \
    --rpc-port 8732 \
    --p2p-port 9732 \
    --baker-key keys/baker1.json \
    --block-time 1.0
```

The node now produces a block every second. Block-time can be lowered (`--block-time 0.5`) for faster local testing.

**Listening addresses.** The RPC listens on `127.0.0.1` by default, so only this machine can query it; `--rpc-bind` changes that (`0.0.0.0` for every interface, which a node inside a container needs for a published port, or one specific address). The peer-to-peer layer listens on every interface by default, since other nodes must reach it; `--p2p-bind` restricts it. Both options take an IPv4 or IPv6 address, not a host name. A node whose RPC listens beyond loopback logs a warning at start: put a reverse proxy and a firewall in front of it ([setup-validator.md](setup-validator.md)).

### 5. Query the node

```bash
curl http://localhost:8732/chain/head
curl http://localhost:8732/chain/health
curl http://localhost:8732/chain/balance/$(jq -r .address keys/alice.json)
```

### 6. Send a transfer

```bash
python scripts/send_transfer.py \
    --rpc http://localhost:8732 \
    --key keys/alice.json \
    --to $(jq -r .address keys/bob.json) \
    --amount 1000000
```

Within one block (typically under a second) the transfer is included; balances update accordingly.

## Multi-node local network

A multi-node setup is useful for testing P2P gossip and validator-set scenarios. The simplest layout: three nodes, one of them a baker, the others peers.

### 1. Generate keys for each node

```bash
for i in 1 2 3; do
  python scripts/generate_keys.py --out keys/node$i.json
done
```

### 2. Build a shared genesis

Only one of the three is a baker in this setup (multi-validator BFT is not yet implemented; a multi-baker genesis is accepted but only the round-elected proposer will actually bake).

```bash
python scripts/build_genesis.py \
    --validator keys/node1.json:1000000000 \
    --out genesis.json
```

### 3. Initialize each data directory

```bash
for i in 1 2 3; do
  python -m kern.node init --genesis genesis.json --data-dir ./data/node$i --sign-from-level 1
done
```

### 4. Start them on distinct ports

In three separate terminals:

```bash
# Terminal 1 — the baker
python -m kern.node start --data-dir ./data/node1 --rpc-port 8731 --p2p-port 9731 \
    --baker-key keys/node1.json --block-time 1.0

# Terminal 2 — a peer that listens to node1
python -m kern.node start --data-dir ./data/node2 --rpc-port 8732 --p2p-port 9732 \
    --peer 127.0.0.1:9731

# Terminal 3 — a peer that listens to node1
python -m kern.node start --data-dir ./data/node3 --rpc-port 8733 --p2p-port 9733 \
    --peer 127.0.0.1:9731
```

Within a second or two, all three nodes should have the same head:

```bash
for port in 8731 8732 8733; do
  echo "node on $port:"
  curl -s http://localhost:$port/chain/head | jq -r .level
done
```

### 5. Send a transaction to any node

The transaction will gossip to the others and be included by whichever node is the active baker. Submitting to node2 (a non-baker):

```bash
python scripts/send_transfer.py \
    --rpc http://localhost:8732 \
    --key keys/some-funded-account.json \
    --to <recipient address> \
    --amount 5000000
```

## Docker

For a multi-node devnet with the explorer and optional monitoring, in one command, see [devnet.md](devnet.md) (`python scripts/devnet.py up`).

A smaller `docker-compose.yml` is also provided in [`docker/`](https://github.com/vaneeckhoutnicolas/kern/tree/main/docker) for spinning up the three-node setup with one command:

```bash
cd docker
docker-compose up
```

See [`docker/README.md`](https://github.com/vaneeckhoutnicolas/kern/blob/main/docker/README.md) for details.

## Common operations

**Restarting a node** — `start` is safe to re-run against an existing data directory. The node replays its persisted state and resumes from the head.

**When a node does not start** — `init` and `start` say why on one line of the error output, and end with the code 1. After `error:`, the line says what is wrong and what to do about it: a data directory the node does not start on, a database file that SQLite refuses, a key file or a genesis file that cannot be read. Two lines come without `error:`: `start` on a data directory that is not initialised, and `init` on one that already is. A trace of the interpreter is not such a message: it is a defect of the node, and worth reporting.

**One node per data directory** — `start` holds its data directory for as long as it runs, and so does `init`: a second one on the same directory is refused at once, on one line after `error:`, and changes nothing in it. Give each node a data directory of its own. The lock is a file of the directory, `kern.lock`, which holds nothing and stays there; it is free again when the process ends, however it ends. A node that can no longer write its database while it runs, a full disk for instance, stops by itself and says why the same way: one line after `error:`, and the code 1.

**Stopping a node** — Ctrl+C in its terminal, or the signal a service manager sends (`SIGTERM`), asks a node to stop. From that moment the node takes nothing more from its peers and signs nothing more. It closes its network and its RPC, writes a last snapshot of its state, closes its database, and ends with the code 0. Let it end: a node whose stop is cut short, or that is killed, may end without its last snapshot, and then replays the blocks above the snapshot it has when it starts again. When SQLite refuses the last snapshot, a full disk for instance, the node closes its database all the same and says so on one line after `error:`, with the code 1.

**Resetting** — to wipe a local chain and start it from scratch:

```bash
rm -rf ./data/node1
python -m kern.node init --genesis genesis.json --data-dir ./data/node1 --sign-from-level 1
```

That is for a chain you wipe as a whole. The data directory of one validator of a chain that goes on is made again by `init` alone: its key has signed, and [`setup-validator.md`](setup-validator.md), Step 13, says from which level it is started.

**Changing block-time** — pass `--block-time SECONDS` to `start`. Smaller values (e.g. `0.25`) are useful for testing high-throughput scenarios locally; in a real network this would be a protocol-level parameter under on-chain governance.

**Inspecting a block** — `curl http://localhost:8732/chain/block/{level}` returns the full block JSON (header, transactions, commits). See [`api.md`](api.md) for the full RPC surface.
