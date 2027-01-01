# Running a node

This guide covers running a single Kern node and setting up a small local network of two or three nodes.

## Prerequisites

- Python 3.11 or later
- OpenSSL 3.5 or later, as linked by the `cryptography` package: a node does not start on an older one ([setup-developer.md](setup-developer.md) gives the command that says which one is)
- A clone of this repository
- The Python dependencies installed: `pip install -r requirements.txt`
- A Unix shell for the commands below: PowerShell does not read them as they are; the launcher of [devnet.md](devnet.md) runs from it

## Single-node setup

The quickest way is a devnet of one validator, whose genesis and public test keys one command writes: the quick start of the [README](https://github.com/vaneeckhoutnicolas/kern/blob/main/README.md) does it. What follows makes the same thing with keys of your own.

### 1. Draw a network and generate its keys

A network is identified by 32 random bytes. Every key and every address is made for one network, so its identifier comes first:

```bash
NETWORK=$(python -c "import secrets; print(secrets.token_hex(32))")
mkdir -p backup
for name in baker1 alice bob guardian1 guardian2 guardian3; do
  python scripts/generate_keys.py --out keys/$name.json --backup-out backup/$name.json --network-id $NETWORK
done
```

Each account has two files. The one in `keys/` is its signing file: the seed that signs every day, in clear text, the public backup key, the network and the address. Keep it secret; anyone with it controls the account. The one in `backup/` is its backup file, whose seed is for the day the everyday signature is broken. No node and no command of this guide reads it: on a network that matters, move it off this machine at once and keep it offline. Without it, an account has no recourse that day.

### 2. Build a genesis

A genesis is the first state of the network, given in full: its balances, its validators with their stakes, the three to eight guardians of its treasury, its parameters and its constants. `scripts/genesis_v1.py` writes one, and asks for every value it has no value of its own for:

```bash
python scripts/genesis_v1.py --out my-genesis.json --network-id $NETWORK \
    --timestamp $(date +%s) --chain-id my-test-network --state-root-function json \
    --validator keys/baker1.json 1000000000 \
    --guardian-key keys/guardian1.json --guardian-key keys/guardian2.json --guardian-key keys/guardian3.json \
    --fund-key keys/alice.json 10000000000 --fund-key keys/bob.json 5000000000 \
    --treasury-hash $(python -c "import secrets; print(secrets.token_hex(48))") \
    --i-min-ppm 2500 --i-max-ppm 60000 --target-staking-ratio-ppm 500000 \
    --target-block-time-ms 1000 --treasury-share-ppm 50000 \
    --fee-floor-base 100 --fee-floor-per-byte 2 --max-block-bytes 1048576 \
    --epoch-blocks 120 --backup-key-delay-blocks 400 --declaration-blocks 400 \
    --weight-period-blocks 600 --report-window-blocks 86000 \
    --delegation-unbonding-blocks 86600 --attestation-unbonding-blocks 86400 \
    --protocol-proposal-blocks 100 --protocol-exploration-blocks 100 \
    --protocol-cooldown-blocks 100 --protocol-adoption-blocks 100 \
    --treasury-proposal-blocks 200 --treasury-vote-blocks 100 \
    --guardian-delay-blocks 50 --treasury-release-blocks 150 \
    --protocol-bond 100000000 --treasury-bond 10000000 \
    --min-block-seconds 1 --emergency-round-ms 5000 \
    --rescue-fee 1000000 --rescues-per-block 32 --emergency-min-block-seconds 15 \
    --exit-delay-blocks 100
```

Amounts are in **mukrn** (1 KRN = 1 000 000 mukrn). The stake of a validator (`1000000000` mukrn = 1 000 KRN) is bonded from the start, and is not in its balance. The periods, in blocks, are those of a devnet. Section 9.12 of [`api-stability.md`](api-stability.md) says what each value does: the parameters can be changed by a protocol vote, the constants never.

The program says the hash of the block of level 0, which commits to the whole first state. Two operators who compare it know that they start the same network. Every node of a network starts from the same file, and reads its moment, its state and its network from it and from nowhere else.

`init` refuses a file that is not a genesis of structure version 1, or whose state breaks one of its rules, before it writes anything. The `genesis.json` at the root of the repository is a table of the planned distribution, and the program never writes over a file: the commands of this guide write `my-genesis.json`.

**What a block executes, and how to read it.** Three constants of the genesis bound the contracts of a block: `creations_per_block` and `calls_per_block`, how many contracts it creates and how many it calls, and `contract_bytes_per_block`, how many bytes they add to the contracts of the state. The program gives them 1, 1 and 81,920 unless a run gives others:

```bash
python -c "import json; print({k: v for k, v in json.load(open('my-genesis.json'))['state']['constants'].items() if k.endswith('_per_block')})"
```

It prints `rescues_per_block` too, which only an emergency reads. One creation and one call is what is measured: what judging the heaviest block found at these bounds costs a node. The bytes of a contract of the greatest length, written as code usually is, fit in 81,920 with its storage and its first call. A network that holds value, whose genesis says `holds_value`, takes no more of any of the three, and its epochs last 14,400 levels at least: `init` and `start` refuse its genesis otherwise, and so does the program. A network of tests can take other values, and the program says of more creations or more calls that they are above the measured ones.

### 3. Initialize the node data directory

```bash
python -m kern.node init --genesis my-genesis.json --data-dir ./data/node1 --sign-from-level 1
```

This creates `./data/node1/kern.sqlite` containing the genesis and the first state. `--sign-from-level 1` is for the validator of a new chain: it is your word that its key has signed nothing, and `init` writes it in the signing journal of the data directory. A validator signs nothing without a journal that says what it signed, at genesis as above it; a node that runs no validator needs no such word ([`setup-validator.md`](setup-validator.md), Step 13).

### 4. Start the node

```bash
python -m kern.node start \
    --data-dir ./data/node1 \
    --rpc-port 8732 \
    --p2p-port 9732 \
    --baker-key keys/baker1.json
```

The node now produces a block every second.

**Listening addresses.** The RPC listens on `127.0.0.1` by default, so only this machine can query it; `--rpc-bind` changes that (`0.0.0.0` for every interface, which a node inside a container needs for a published port, or one specific address). The peer-to-peer layer listens on every interface by default, since other nodes must reach it; `--p2p-bind` restricts it. Both options take an IPv4 or IPv6 address, not a host name. A node whose RPC listens beyond loopback logs a warning at start: put a reverse proxy and a firewall in front of it ([setup-validator.md](setup-validator.md)).

### 5. Query the node

```bash
curl http://localhost:8732/chain/head
curl http://localhost:8732/chain/health
curl http://localhost:8732/chain/balance/$(python -c "import json; print(json.load(open('keys/alice.json'))['address'])")
```

### 6. Send a transfer

```bash
python scripts/send_transfer.py \
    --rpc http://localhost:8732 \
    --key keys/alice.json \
    --to $(python -c "import json; print(json.load(open('keys/bob.json'))['address'])") \
    --amount 1000000
```

The transfer is in one of the next blocks; balances update accordingly. The fee is the fee floor of the state the node reads, unless `--fee` gives another.

## Multi-node local network

A multi-node setup is useful for testing P2P gossip and validator-set scenarios. The simplest layout: three nodes, one of them a baker, the others peers. For several validators, [devnet.md](devnet.md) does it in one command.

### 1. Generate the key of the baker, and a shared genesis

Only one of the three is a baker in this setup: the keys and the genesis are those of the first part. A genesis with several validators takes one `--validator KEYFILE STAKE` for each, and each of them runs a node with its own signing file.

### 2. Initialize each data directory

```bash
for i in 1 2 3; do
  python -m kern.node init --genesis my-genesis.json --data-dir ./data/node$i --sign-from-level 1
done
```

### 3. Start them on distinct ports

In three separate terminals:

```bash
# Terminal 1 — the baker
python -m kern.node start --data-dir ./data/node1 --rpc-port 8731 --p2p-port 9731 \
    --baker-key keys/baker1.json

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

### 4. Send a transaction to any node

The transaction will gossip to the others and be included by whichever node is the active baker. Submitting to node2 (a non-baker):

```bash
python scripts/send_transfer.py \
    --rpc http://localhost:8732 \
    --key keys/alice.json \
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

**Restarting a node** — `start` is safe to re-run against an existing data directory. The node reads its last snapshot, replays the blocks above it, and resumes from the head. Do not restart a node during a stop of the chain without a reason: a node that restarts no longer sees that the chain starts again in the past (below).

**A clock on time** — a node takes no block dated more than 10 seconds ahead of its clock, and does not start when its own head is dated further ahead than that. It reads the clock of its machine, and corrects nothing: keep that clock synchronised.

**When a node says that blocks come dated behind its clock** — a node that was following the chain, and applies a block dated later than its delay explains, says one line in its log: `block ... is dated ... seconds behind the clock of this node, which was following the chain ...`. The line gives three readings: this node lost the chain and catches up with it, the chain had stopped and starts again in the past, or the clock of this node is ahead. The block is applied. It says a second line when a block is within its delay again, with how many levels were late, the seconds of dates they cover, and the real seconds they took. `/chain/health` gives `head_behind_seconds`, how far the date of the head is behind the clock, at any moment.

A node sets no final block aside for a date in the past. When a chain has stopped, blocks dated in the past can start it again only when validators that hold more than two thirds of the weight vote for them, against the rule of the clock ([api-stability.md](api-stability.md), section 9.7); the waits that are counted in levels then pass faster than real time, by as long as the stop lasted. A node says so in its log when it was following the chain and has not restarted since. It says nothing when it is catching up, when it has restarted, or when the blocks are dated with the present time. When a node says that blocks come dated behind its clock, compare its head, and the numbers of the line that ends the run, with other operators before you rely on the chain.

**When a node does not start** — `init` and `start` say why on one line of the error output, and end with the code 1. After `error:`, the line says what is wrong and what to do about it: a data directory the node does not start on, a database file that SQLite refuses, a key file or a genesis file that cannot be read. Two lines come without `error:`: `start` on a data directory that is not initialised, and `init` on one that already is. A trace of the interpreter is not such a message: it is a defect of the node, and worth reporting.

**One node per data directory** — `start` holds its data directory for as long as it runs, and so does `init`: a second one on the same directory is refused at once, on one line after `error:`, and changes nothing in it. Give each node a data directory of its own. The lock is a file of the directory, `kern.lock`, which holds nothing and stays there; it is free again when the process ends, however it ends. A node that can no longer write its database while it runs, a full disk for instance, stops by itself and says why the same way: one line after `error:`, and the code 1.

**Stopping a node** — Ctrl+C in its terminal, or the signal a service manager sends (`SIGTERM`), asks a node to stop. From that moment the node takes nothing more from its peers and signs nothing more. It closes its network and its RPC, writes a last snapshot of its state, closes its database, and ends with the code 0. Let it end: a node whose stop is cut short, or that is killed, may end without its last snapshot, and then replays the blocks above the snapshot it has when it starts again. When SQLite refuses the last snapshot, a full disk for instance, the node closes its database all the same and says so on one line after `error:`, with the code 1.

**Resetting** — to wipe a local chain and start it from scratch:

```bash
rm -rf ./data/node1
python -m kern.node init --genesis my-genesis.json --data-dir ./data/node1 --sign-from-level 1
```

That is for a chain you wipe as a whole. The data directory of one validator of a chain that goes on is made again by `init` alone: its key has signed, and [`setup-validator.md`](setup-validator.md), Step 13, says from which level it is started.

**Changing block-time** — `--block-time SECONDS`, 1 by default, is how long a validator waits after a block before it proposes the next one, and it sets the length of its rounds. Two blocks are never closer than `min_block_seconds`, a constant of the genesis that is 1 second at least: a smaller block time does not go below it.

**Inspecting a block** — `curl http://localhost:8732/chain/block/{level}` returns the final block, its certificate, its hash and the identifiers of its transactions. See [`api.md`](api.md) for the full RPC surface.
