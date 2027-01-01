# Setup Guide — Validator (Baker)

**Audience**: Operators who want to run a Kern validator node, propose blocks, earn rewards, and accept delegations. No public network is in operation: what this guide says of Yggdrasil and Midgard is how they are planned.

**Maintainer**: Nicolas Van Eeckhout (founder).

**Prerequisites**:
- A Linux server (Ubuntu 22.04+ or equivalent) — VPS or dedicated hardware
- 4 CPU cores, 8 GB RAM, and an SSD that follows the chain: a node keeps every block with its certificate, about 1.7 GB a day by calculation for one block per second and four validators ([setup-explorer-ops.md](setup-explorer-ops.md), Step 8)
- A static public IPv4 address, or IPv6
- Ports 9732 (P2P) and 8732 (RPC) controllable in your firewall
- A place among the validators of the genesis of the network (Step 9): the validators of a network and their stakes are fixed there
- Python 3.11+, git, systemd or equivalent process supervisor
- OpenSSL 3.5 or later, as linked by the `cryptography` package: a node does not start on an older one ([setup-developer.md](setup-developer.md) gives the command that says which one is)
- Familiarity with Linux system administration

**What this guide covers**: Provision a server, install Kern, generate validator keys, enter the genesis of a network, start the baking process, enable monitoring, run as a systemd service for production reliability.

**Estimated time**: 2-4 hours for initial setup; the running node is mostly hands-off.

**Cost**: server (~$20-100/month VPS depending on tier), and the stake the genesis gives the validator.

---

## Step 1 — Provision the server

This guide assumes Ubuntu 22.04 LTS. Adapt accordingly for other distributions.

```bash
# Update + base tooling
sudo apt update && sudo apt upgrade -y
sudo apt install -y python3.11 python3.11-venv python3-pip git \
                    build-essential libsodium-dev curl jq \
                    fail2ban ufw

# Disable password SSH (key-based only)
sudo sed -i 's/^#*PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
sudo systemctl restart sshd

# Firewall
sudo ufw allow OpenSSH
# One line for the address of each peer: the other validators, and your own nodes
sudo ufw allow from <address of a peer> to any port 9732 proto tcp comment 'Kern P2P'
# RPC port 8732 should NOT be public on a production validator;
# bind it to 127.0.0.1 only and tunnel for ops.
sudo ufw enable
```

**A validator node has several other validators among its peers, so that no single machine stands between it and the network.** Step 7 gives it its peers.

On a network whose validators know one another, the peer to peer port of a validator is open to their addresses and to those of your own nodes, and to no one else. A node without a key, beside it, serves the public ([setup-explorer-ops.md](setup-explorer-ops.md)).

**Verification**:

```bash
sudo ufw status
python3.11 --version
# Expected: Python 3.11.x
```

---

## Step 2 — Create a dedicated system user

Never run Kern as root. Dedicate a `kern` user:

```bash
sudo useradd --create-home --shell /bin/bash --comment "Kern baker" kern
sudo mkdir -p /var/lib/kern
sudo chown -R kern:kern /var/lib/kern
```

Switch to the kern user for the rest of the setup:

```bash
sudo -iu kern
```

---

## Step 3 — Clone the repo and install Kern

```bash
# As the kern user
cd ~
git clone https://github.com/vaneeckhoutnicolas/kern.git
cd kern

# Check out the specific tag for the network you're joining
# (the network says which one at its launch)
# git checkout <tag>

python3.11 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .
```

**Verification**:

```bash
source ~/.bashrc; source ~/kern/.venv/bin/activate
python -c "import kern; print(kern.__file__)"
# Expected: /home/kern/kern/kern/__init__.py
```

---

## Step 4 — Generate the two keys of the validator

**Critical**: the first key is your validator identity. If it's compromised, your validator can be slashed by an attacker. Treat it with extreme care.

A key is made for one network. The network gives its identifier, 64 characters of hexadecimal, before its genesis is built:

```bash
cd ~/kern
mkdir -p ~/.kern/keys
chmod 700 ~/.kern/keys

python scripts/generate_keys.py --out ~/.kern/keys/baker.json \
    --backup-out <removable medium>/baker-backup.json --network-id <network identifier>
```

This produces two JSON files, each readable by its owner alone:

- `baker.json`, the **signing file**: the seed that signs every day, in clear text, the public part of your backup key, the network and your address. The node reads this one. Keep an encrypted copy of it in a secure location not on the server.
- `baker-backup.json`, the **backup file**: the backup seed, for the day the everyday signature is broken. **It must not stay on the server.** Write it on a removable medium, or make both files on a machine that is never connected and bring only `baker.json` to the server. Keep it offline, on two media in two places. The node never asks for it, and refuses it. Whoever takes the server must not find it there; and if you lose it, your validator has no recourse that day.

**Verification**:

```bash
ls -la ~/.kern/keys/baker.json
# Expected: -rw------- (0600 permissions)

jq '.address' ~/.kern/keys/baker.json
# Expected: "kn1..." (your validator address, 75 characters)
```

**Save your address**:

```bash
export BAKER_ADDRESS=$(jq -r '.address' ~/.kern/keys/baker.json)
echo $BAKER_ADDRESS
```

---

## Step 5 — A balance for the fees

The stake of a validator is bonded from the genesis and is not in its balance. A validator needs a small balance of its own to send transactions: votes, and the reports of the offences its node sees, which pay a fee. It earns one from its first blocks, whose rewards and fees enter its balance; the genesis can give it one as well.

**Verification**, once the node is up:

```bash
curl -s http://localhost:8732/chain/balance/$BAKER_ADDRESS
# {"address": "kn1...", "balance": <mukrn>}
```

---

## Step 6 — Initialize the node from genesis

Take the genesis of the network you're joining from the place the network publishes it, and compare it with other operators: the network publishes the hash of its block of level 0, which `init` prints as `Genesis hash` and which commits to the whole first state.

Initialize the data directory:

```bash
python -m kern.node init \
    --genesis ~/.kern/genesis.json \
    --data-dir /var/lib/kern/data
```

**Verification**:

```bash
ls /var/lib/kern/data/
# Expected: kern.sqlite, kern.lock
```

---

## Step 7 — Configure peers

A node connects to the peers given at its start, one `--peer HOST:PORT` for each, and tries again every 5 seconds the ones it is not connected to. An IPv6 address stands between brackets: `--peer [2001:db8::1]:9732`. It does not discover others.

Give a validator several peers that are validators too. A validator relays the votes of the others, so it does not need every one of them among its peers. A node without a validator key relays the proposals, the transactions and the final blocks it takes, and no vote: a validator whose peers all are such nodes receives no vote of the others, and its own go nowhere. A validator with one other validator among its peers depends on that machine: when it stops, no vote reaches the validator any more.

---

## Step 8 — Start the node manually first (verify before systemd)

```bash
cd ~/kern
source .venv/bin/activate

python -m kern.node start \
    --data-dir /var/lib/kern/data \
    --rpc-port 8732 --rpc-bind 127.0.0.1 \
    --p2p-port 9732 --p2p-bind 0.0.0.0 \
    --peer <address of a peer>:9732 \
    --baker-key ~/.kern/keys/baker.json
```

**Verification** (in a second terminal):

```bash
# Check the node is alive
curl -s http://127.0.0.1:8732/chain/health
# Expected: {"ok": true, "chain_id": "...", "network_id": "...", "level": <N>,
#            "head_behind_seconds": <S>, "peers": <K>, "mempool": <M>}

# Watch the head advance
watch -n 2 'curl -s http://127.0.0.1:8732/chain/head | jq ".level"'
# Expected: level increases steadily
```

If level doesn't advance:
- No peers? Check firewall, peer list.
- Peers connect but no blocks? Check that the time on your server is correct (`timedatectl status`), as the next paragraph says.

Stop the foreground process with Ctrl+C once you've confirmed it works.

**A validator keeps the clock of its machine on time: that is part of what it owes the chain.** Two rules read that clock. A validator votes for no block dated more than 10 seconds ahead of it, and for no new block dated more than `behind_seconds` behind it, a constant of the genesis: 30 seconds in a genesis the genesis program writes, unless a run gives another, and 10 to 300 for a network that holds value, which `init` and `start` refuse otherwise. Run a time service (`chrony`, for instance), and watch it. To read the constant of your network:

```bash
jq '.state.constants.behind_seconds' ~/.kern/genesis.json
```

---

## Step 9 — Enter the genesis of the network

The validators of a network are those of its genesis. No transaction registers a validator, adds to its stake or takes it back: your validator is in the genesis of the network before it starts, or it is not one of its validators.

The genesis program takes each validator by its key file and its stake (`--validator KEYFILE STAKE`, [running-a-node.md](running-a-node.md)): whoever builds the genesis this way reads the everyday seed of the signing file, and never the backup seed. For a network that holds value, a key file of one seed is refused. For a network that others join, do not send either of your files to anyone: how such a network takes its validators is decided with its operators before its genesis is built. See [setup-foundation.md](setup-foundation.md) and [contributors-program.md](contributors-program.md) for what is planned.

**Verification**: `curl -s http://127.0.0.1:8732/chain/validators` lists your address.

---

## Step 10 — Your commission

The commission of a validator is a tenth of what it receives of a reward, the same for every validator. It is a rule, and nothing sets another ([staking.md](staking.md) §1).

---

## Step 11 — Run as a systemd service (production)

Once you've confirmed the manual run works, set up systemd for reliability:

```bash
sudo tee /etc/systemd/system/kern.service <<'EOF'
[Unit]
Description=Kern Blockchain Validator Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=kern
Group=kern
WorkingDirectory=/home/kern/kern
Environment="PYTHONUNBUFFERED=1"
ExecStart=/home/kern/kern/.venv/bin/python -m kern.node start \
    --data-dir /var/lib/kern/data \
    --rpc-port 8732 --rpc-bind 127.0.0.1 \
    --p2p-port 9732 --p2p-bind 0.0.0.0 \
    --peer <address of a peer>:9732 \
    --baker-key /home/kern/.kern/keys/baker.json
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=kern

# Resource limits (adjust for your hardware)
LimitNOFILE=65536
MemoryMax=8G

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/var/lib/kern /home/kern/.kern

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable kern
sudo systemctl start kern
```

**Verification**:

```bash
sudo systemctl status kern
# Expected: active (running)

sudo journalctl -u kern -f
# Watch live logs

curl -s http://127.0.0.1:8732/chain/head | jq ".level"
# Expected: number that increases over time
```

**A validator that has signed nothing yet.** It has no signing journal, and a validator without one signs nothing until you tell it from which level it signs, on a new chain as on a running one. If the log shows `Not signing until its operator says from which level it signs (--sign-from-level)`, do what Step 13 says under "Tell a validator from which level it signs when its data directory cannot". For a key that has signed nothing, the level above the head of the network is enough. On a new chain, where every validator starts at genesis, that level is 1, and you give it when you make the data directory: `python -m kern.node init --genesis ~/.kern/genesis.json --data-dir /var/lib/kern/data --sign-from-level 1`. `init` writes it in the signing journal, and `start` is given nothing. Give a level to `init` for a key that has signed nothing, and for no other: a data directory made again for a key that has signed is made by `init` alone, and Step 13 says how it is started. `init` refuses the option on a data directory that still holds a signing journal: remove nothing, run `init` without the option, and start the validator as Step 13 says.

---

## Step 12 — Set up monitoring

The Kern node exposes Prometheus metrics at `/metrics`. Configure your monitoring stack to scrape it:

```yaml
# In your prometheus.yml
scrape_configs:
  - job_name: kern-validator
    static_configs:
      - targets: ['localhost:8732']
    metrics_path: /metrics
    scrape_interval: 15s
```

Key metrics to alert on:

| Metric | Alert when |
|---|---|
| `kern_chain_height` | Not increasing for > 60s |
| `kern_chain_head_behind_seconds` | Growing: no block comes, or this node does not follow the chain |
| `kern_peers_connected` | < 3 peers for > 60s |
| `kern_blocks_produced_total` | Suspiciously low vs expected rate |
| `kern_consensus_round_timeouts_total` | A steady increase: rounds end without a block |
| `kern_consensus_vote_equivocations_total` | Any increase: a validator signed two contrary votes, and this node reported it |

The dashboard `kern_explorer/monitoring/grafana/devnet-consensus.json` of this repository draws them, but for `kern_chain_head_behind_seconds`, which is read on `/metrics`.

---

## Step 13 — Operational hygiene

**Weekly checks** (10 min):

```bash
# Confirm node is healthy
sudo systemctl status kern
curl -s http://127.0.0.1:8732/chain/health | jq

# Confirm balance unchanged or growing (rewards)
curl -s http://127.0.0.1:8732/chain/balance/$BAKER_ADDRESS | jq

# Check disk space: a block keeps its certificate, about 4.6 kB for each signature
df -h /var/lib/kern

# Has a validator signed two contrary votes, as this node saw it?
curl -s http://127.0.0.1:8732/metrics | grep kern_consensus_vote_equivocations
```

**Monthly checks** (30 min):

- Review the change log of any upgrade tags posted by the Foundation.
- Test your key backup by restoring to a clean machine in a dry-run.
- Rotate any SSH keys.
- Apply OS security patches: `sudo apt update && sudo apt upgrade`.

**Never run two Kern nodes with the same baker key simultaneously.** That causes double-signing → slashing for 30% of your stake at each offence (and of what is delegated to you).

**Keep the signing journal with the data directory.** A validator node writes `signing_journal.jsonl` (and `signing_journal.blocks.jsonl`, the blocks it signs for) in its data directory and syncs every record to disk before it signs anything. After a crash, the node reads it back to restore its lock and to refuse any vote that would conflict with one it already signed. Back it up with the rest of the data directory. A data directory that does not come from the last stop of its validator, because a backup was put back, because the directory was made again or because the journal was lost, is started with `--sign-from-level` and a level above the head of the network, as the next paragraph says. If the journal is missing or unreadable, the node moves an unreadable file aside, starts a new one, and the validator signs nothing until you tell it from which level it signs: it misses the blocks of that time. A journal that holds no record is treated as a missing one, whatever emptied it. When the database is behind the journal, after a power cut that took its last writes or because an older copy of `kern.sqlite` was put back, the node finalizes again the blocks its journal holds; below the lowest level of its journal it does not sign, and builds no block, until the other validators have finalized those levels. A validator alone then waits: give it back the database it had. The journal protects against a crash of one process; it does not make two processes with the same key safe. A data directory holds one running node: a second `start` on the directory of a node that runs is refused. That holds a directory, not a key. The same key started from another directory is stopped by nothing, and signs a second time. A journal written by an older version of the node, or for another chain, is refused in the same way: after an upgrade that changes the journal format, the validator waits for `--sign-from-level`.

**Tell a validator from which level it signs when its data directory cannot.** Without a journal that says what it signed, a validator signs nothing, at genesis as above it: it follows the chain and waits for you. It says so when it starts: `Not signing until its operator says from which level it signs (--sign-from-level)`. `--sign-from-level` is your word that this validator signed nothing at that level or above it. The node cannot check that word, so take the level from the head of the network, not from the head of this node. A validator signs one level above the head it sees, and the head of a chain only goes up: nothing it ever signed is above the head of the network plus one. Read the level of the head from another node that follows the network, or from an explorer, and start the validator once with that level plus two:

```bash
python -m kern.node start \
    --data-dir /var/lib/kern/data \
    --rpc-port 8732 --rpc-bind 127.0.0.1 \
    --p2p-port 9732 --p2p-bind 0.0.0.0 \
    --baker-key ~/.kern/keys/baker.json \
    --sign-from-level 184302        # the head of the network was at 184300
```

The validator catches up without signing below that level, and signs from it on. A higher level is safe too: the validator only waits longer. That holds where other validators finalize the levels below the one you give. A validator alone on its chain, as on a test chain of one validator, has no one to do that, and a level above the next one would make it wait for good: give it the level above the head of the network. The level is written in the journal, and you do not give it again: at the next start the journal says it, and a level that is not above the head of the node is ignored. A validator that runs as a service is stopped, started once by hand with the level, stopped, and given back to its service. What the journal says only goes up. Do this for every data directory that does not come from the last stop of its validator: a backup that was put back, with its journal or without it, a directory made again from genesis, a journal that was lost or could not be read. A validator that joins a chain past genesis for the first time has no journal either: its key has signed nothing, and the level above the head of the network is enough. A data directory made again from genesis starts at level 0 and waits there as well: a new database does not say that a key is new.

**Rotate the key of a validator.** A rotation replaces the two keys of an account and keeps its address, and with it the place of the validator.

1. Run `python scripts/kern_wallet.py rotate_key ~/.kern/keys/baker.json --new-out ~/.kern/keys/baker-new.json --new-backup-out <removable medium>/baker-new-backup.json`. It writes the new signing file and the new backup file, which name the address of the validator, then asks whether to send the rotation. Take the backup file off the machine, and leave the question open.
2. In another terminal, restart the node with both signing files, the old one first: `--baker-key ~/.kern/keys/baker.json --baker-key ~/.kern/keys/baker-new.json`. At each level the node signs with the key that the registry names.
3. Answer yes. The new key signs from the level after the block that holds the rotation. After a no, or a refusal of the node, the new files stay and sign for nothing, and the command says how to try again.
4. Once that block is final, restart the node with the new signing file alone, and put the old one away.
5. Keep the old backup file, offline, until the new backup key has waited the `backup_key_delay_blocks` of the network: until then the old one is the backup key of the validator.

A node that has the new signing file alone before the rotation is final signs nothing until it is.

**Pass a validator from one seed to two.** A key file without `"file": "signing"` was written before the two files: its one seed gives both keys, and whoever takes the server has both. On a network that holds value, a node does not start with it, and says so. The way out is the rotation above, with two differences. The node does not run meanwhile, so the command is sent through another node that you trust: set `KERN_RPC` to its address. And the node is then started with the new signing file alone, once the rotation is in a block. The validator misses the blocks between. Until the new backup key has waited, the old seed still gives the backup key of the validator: keep the old key file, offline, and off the server. `python scripts/kern_wallet.py inspect <key file>` says which file a key file is.

**Do not restart a node during a stop of the chain without a reason**, and compare your head with other operators when your node says that blocks come dated behind its clock: [running-a-node.md](running-a-node.md), "Common operations", says what that line means and what it does not.

---

## Step 14 — Upgrade procedure

When a new tagged release is announced:

```bash
sudo systemctl stop kern
cd ~/kern
git fetch origin
git checkout <the new tag>
.venv/bin/pip install -e .
sudo systemctl start kern

# Verify
sudo journalctl -u kern -n 50
curl -s http://127.0.0.1:8732/chain/head | jq
```

If the upgrade includes a database schema migration, the node will run it automatically at startup (see [api-stability.md](api-stability.md) §3.4).

A node does not start on a data directory whose format number is not its own: that is not a migration, and nothing is converted (same section). The version that wrote the directory runs it, or the directory is initialised again and synchronised from its peers. The signing journal of a validator is in that directory: read what is said of it above before removing anything.

---

## Common issues

| Symptom | Cause | Fix |
|---|---|---|
| `Address already in use` (port 9732) | Another process on that port | `sudo lsof -i :9732` → kill the conflicting process |
| No blocks produced after 30 minutes | Not in validator set | Confirm your address is in `chain/validators` |
| `Cannot connect to peer` errors only | Network ports closed | `ufw allow 9732/tcp` |
| Out of memory | Chain too large or insufficient RAM | Increase to 16 GB+, set `MemoryMax=16G` in systemd unit |
| The validator does not vote, or does not start | Server time wrong | `sudo apt install chrony` and ensure ntp sync |
| Slashed for double-signing | Two nodes using same key | NEVER do this; immediately stop the duplicate; check uptime monitoring |
| RPC accessible from public internet | Wrong bind address | Make sure `--rpc-bind 127.0.0.1` and the firewall blocks 8732 inbound |

---

## Slashing — what you risk

Two pre-endorsements or two endorsements for one round, or two contrary votes in one phase of a protocol proposal, cost, once they are reported:

- **30% of your own stake**, a tenth of which goes to whoever reports and the rest is burned
- **30% of every delegation to you** that was bonded at the level of the offence, burned

For a stake of 10 000 KRN with 100 000 KRN of delegations, one offence takes 3 000 KRN of your stake and 30 000 KRN of what is delegated to you. That is the price of one offence, and the next one takes 30% of what is left: two take 51% of your stake and of those delegations, ten more than 97%. Two nodes that run with the same key can commit one each time your validator is the proposer, since each builds a block of its own and votes for it. This is irreversible. Take operational hygiene seriously.

The most common causes of accidental slashing:
1. Two nodes running the same key (avoid: never run a "hot spare"; only one active node per key)
2. Restoring from backup while another node is running (avoid: confirm the original is stopped before starting any restore)
3. Container orchestration restarting the node faster than it can clean state (avoid: don't use orchestrators with aggressive restart policies for baker keys)

---

## Next steps

- [staking.md](staking.md) — detailed staking and reward mechanics
- [governance.md](governance.md) — how to participate in protocol votes as a validator
- [api-stability.md](api-stability.md) — what API surfaces you can rely on
- [setup-delegator.md](setup-delegator.md) — for understanding how your delegators see you
- [setup-heimdall-operator.md](setup-heimdall-operator.md) — run **Heimdall** (the official explorer + monitoring stack) against your validator node. The `kern_chain_head_age_seconds` metric it exports is what you should alert on; the `/validators` page shows the validators of the next level and their weight, as the node gives them.
- Community channels (TBD) — for operational coordination with other validators
