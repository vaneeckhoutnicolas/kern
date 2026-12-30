# Setup Guide — Public Infrastructure Operator

**Audience**: Anyone building publicly-accessible Kern infrastructure — block explorer, public RPC node, faucet, indexer, wallet backend.

**Maintainer**: Nicolas Van Eeckhout (founder).

> **Note**: Kern ships with **Heimdall**, an official block explorer + monitoring stack (FastAPI + SQLite indexer + Prometheus metrics), with pages for the blocks, the transactions, the accounts, the validators and the governance state. If you want to run the canonical Kern explorer rather than build your own, see [`setup-heimdall-operator.md`](setup-heimdall-operator.md). This present guide covers the broader case: any public infrastructure (custom explorer, faucet, archive node, public RPC, wallet backend, etc.) and includes the read-only node setup that Heimdall requires. No public network is in operation: the addresses of Yggdrasil below are examples.

**Prerequisites**:
- A reliable Kern node (see [setup-validator.md](setup-validator.md) Steps 1-8, sans the validator key — you only need a read-only node)
- Linux server, 8 GB RAM, and a disk that follows the chain (see Step 8)
- A domain name with DNS control
- HTTPS certificate management (Let's Encrypt / Caddy)
- Familiarity with reverse proxies, rate limiting, web hosting

**What this guide covers**: Set up a non-validating Kern node, expose its RPC publicly behind a reverse proxy with HTTPS and rate limiting. Then point your indexer or explorer at it.

**Estimated time**: 2-3 hours for the read-only node + public RPC; building a block explorer or faucet on top is additional work.

**Cost**: a server, and the storage, which grows with the chain (see Step 8).

---

## Step 1 — Provision the host

Same as [setup-validator.md](setup-validator.md) Steps 1-2. Use a dedicated user, harden SSH, set up firewall:

```bash
sudo ufw allow OpenSSH
sudo ufw allow 9732/tcp comment 'Kern P2P'
sudo ufw allow 443/tcp comment 'HTTPS'
sudo ufw allow 80/tcp comment 'HTTP (cert renewal only)'
# Note: 8732 stays internal (only the reverse proxy on the same machine reads it)
sudo ufw enable
```

---

## Step 2 — Install Kern in read-only mode

```bash
sudo useradd --create-home --shell /bin/bash kern
sudo -iu kern

git clone https://github.com/vaneeckhoutnicolas/kern.git
cd kern
# git checkout <the tag the network names>

python3.11 -m venv .venv
source .venv/bin/activate
pip install -e .

# The genesis of the network, from where the network publishes it.
# Compare its network_id with the one another source gives.
mkdir -p ~/.kern
cp <genesis of the network> ~/.kern/genesis.json
python -m kern.node init --genesis ~/.kern/genesis.json --data-dir /var/lib/kern/data
```

---

## Step 3 — Run the node WITHOUT a baker key

This is the difference from a validator: no `--baker-key`. The node syncs and serves RPC, doesn't propose blocks.

Test manually first:

```bash
python -m kern.node start \
    --data-dir /var/lib/kern/data \
    --rpc-port 8732 --rpc-bind 127.0.0.1 \
    --p2p-port 9732 --p2p-bind 0.0.0.0 \
    --peer <address of a peer>:9732
```

A node looks for no peer by itself: give it one `--peer` or several.

**Verification**:

```bash
curl -s http://127.0.0.1:8732/chain/health | jq
# Expected: {"ok": true, "level": <N>, ...}

# Confirm we're synced to current network head
curl -s http://127.0.0.1:8732/chain/head | jq '.level'
# Compare against another node's head
```

Stop with Ctrl+C, then deploy as systemd (same template as validator, just remove the `--baker-key` line):

```bash
sudo tee /etc/systemd/system/kern-rpc.service <<'EOF'
[Unit]
Description=Kern Public RPC Node (read-only)
After=network-online.target

[Service]
Type=simple
User=kern
Group=kern
WorkingDirectory=/home/kern/kern
ExecStart=/home/kern/kern/.venv/bin/python -m kern.node start \
    --data-dir /var/lib/kern/data \
    --rpc-port 8732 --rpc-bind 127.0.0.1 \
    --p2p-port 9732 --p2p-bind 0.0.0.0 \
    --peer <address of a peer>:9732
Restart=always
RestartSec=10
MemoryMax=8G
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable kern-rpc
sudo systemctl start kern-rpc
```

---

## Step 4 — Set up a reverse proxy with rate limiting

The interface of a node has no authentication and no encryption. **Never expose port 8732 directly to the internet.** Instead, front it with Caddy (or Nginx) for HTTPS termination, rate limits, and request logging.

The node has limits of its own ([api.md](api.md), "What bounds a client"), and counts them by the address that connects to it. Behind a proxy on the same machine, all your visitors are one client for the node: together they have 600 reads and 100 injections every 10 seconds, and 32 connections. Set the limits of the proxy for each visitor well under these.

Caddy is simpler — install:

```bash
sudo apt install -y debian-keyring debian-archive-keyring apt-transport-https
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/gpg.key' | sudo gpg --dearmor -o /usr/share/keyrings/caddy-stable-archive-keyring.gpg
curl -1sLf 'https://dl.cloudsmith.io/public/caddy/stable/debian.deb.txt' | sudo tee /etc/apt/sources.list.d/caddy-stable.list
sudo apt update
sudo apt install -y caddy
```

Configure:

```bash
sudo tee /etc/caddy/Caddyfile <<'EOF'
rpc.yourdomain.com {
    # Automatic HTTPS via Let's Encrypt
    encode gzip

    # Rate limit for each visitor: 20 requests every 10 seconds
    @per_ip {
        not remote_ip 127.0.0.1
    }
    rate_limit @per_ip {
        zone rpc_zone {
            key {client_ip}
            events 20
            window 10s
        }
    }

    # Whitelist read-only endpoints
    @readonly {
        method GET
        path /chain/head /chain/block/* /chain/balance/* /chain/nonce/* \
             /chain/contract/* /chain/mempool /chain/validators \
             /chain/health /chain/governance
    }
    handle @readonly {
        reverse_proxy 127.0.0.1:8732
    }

    # Allow transaction injection but with extra rate limiting
    @inject {
        method POST
        path /chain/inject_transaction
    }
    handle @inject {
        rate_limit @per_ip {
            zone inject_zone {
                key {client_ip}
                events 5
                window 10s
            }
        }
        reverse_proxy 127.0.0.1:8732
    }

    # Block anything else
    respond 404
}
EOF

sudo systemctl reload caddy
```

Note: the `rate_limit` directive requires the Caddy rate-limit plugin (`xcaddy build --with github.com/mholt/caddy-ratelimit`) or you can use `caddy-l4`. If that's too complex, put in front a service that limits the rate and absorbs floods.

**Verification**:

```bash
# From an external client
curl https://rpc.yourdomain.com/chain/head
# Expected: same JSON as the local query
```

---

## Step 5 — Set up monitoring

`/metrics` is for your monitoring, and not for the public: the proxy above does not pass it, as the one of Heimdall does not ([setup-heimdall-operator.md](setup-heimdall-operator.md)). Prometheus reads it on the machine of the node, or over a private network. Same scrape as the validator:

```yaml
scrape_configs:
  - job_name: kern-rpc
    static_configs:
      - targets: ['127.0.0.1:8732']
    metrics_path: /metrics
```

Plus public-facing alerts:
- HTTP 5xx rate on the reverse proxy
- Sustained request rate near the rate limit ceiling (capacity planning signal)
- Disk usage approaching 80% of available

---

## Step 6 — Build a block explorer (optional, advanced)

A block explorer indexes the chain so users can browse blocks, transactions, contracts, and accounts. Three options:

### Option A — Fork Blockscout

Blockscout is an open-source Ethereum explorer. Forking and adapting for Kern requires:

1. Implementing a Kern-flavored "ETH RPC" shim that translates Blockscout's expected RPC calls to Kern's
2. Adapting the address format (Kern uses `kn1...` not `0x...`)
3. Adapting transaction kinds (Kern has 15; Blockscout assumes Ethereum)
4. Replacing Solidity decompilation with Skald rendering

Realistic estimate: 6-12 weeks of engineering for an MVP.

### Option B — Build minimal from scratch

A minimal explorer can be built in 2-4 weeks:

- Backend: poll the Kern RPC every block, store in PostgreSQL, expose REST API
- Frontend: simple React app (or just server-rendered HTML)
- Pages: home (last 10 blocks), block detail, tx detail, address detail (balance + recent txs), contract detail (storage view)
- A limit to show: the node does not say whether the operation of a transaction succeeded ([api.md](api.md))

This is a great Foundation-grant target. See [contributors-program.md](contributors-program.md) for funding via the Foundation pool.

### Option C — Use an indexer service

When SaaS indexers add Kern support (TBD), they'll provide a hosted explorer for free or low cost.

---

## Step 7 — Build a faucet (Yggdrasil testnet only)

A faucet dispenses KRN-test to anyone who requests it, throttled to prevent abuse.

Minimal faucet:

```python
# faucet.py: a minimal faucet for a test network
import asyncio, json, time, urllib.request
from aiohttp import web
from kern import keyfile, keys, schemas

RPC = "http://127.0.0.1:8732"
held = keyfile.load("faucet-key.json")
faucet, address = keyfile.identity("faucet-key.json", held.network_id)
DRIP = 100 * 1_000_000                  # mukrn: 100 KRN for each request
WAIT = 86_400                           # seconds between two requests for one address
served = {}                             # address -> the moment of its last request
one_at_a_time = asyncio.Lock()          # each transaction takes the next nonce

def get(path):
    return json.loads(urllib.request.urlopen(RPC + path).read())

def drip(recipient, nonce):
    tx = {"kind": "transfer", "sender": address, "nonce": nonce["nonce"], "fee": 20_000, "gas_limit": 10_000,
          "chain_id": get("/chain/health")["chain_id"], "recipient": recipient, "amount": DRIP}
    if not nonce["has_key"]:            # the first transaction of the faucet
        tx["public_key"] = keys.public_key_text(faucet.public_key)
        tx["backup_key"] = keys.backup_key_text(faucet.backup_key)
    tx["signature"] = schemas.sign_transaction(faucet, tx)
    urllib.request.urlopen(urllib.request.Request(
        RPC + "/chain/inject_transaction", data=keys.canonical_json(tx))).read()

async def request_handler(request):
    recipient = (await request.json()).get("address")
    try:
        schemas.address(recipient, held.network_id)
    except schemas.Refused:
        return web.json_response({"error": "not an address of this network"}, status=400)
    async with one_at_a_time:
        if served.get(recipient, 0) + WAIT > time.time():
            return web.json_response({"error": "one request a day for an address"}, status=429)
        nonce = await asyncio.to_thread(get, f"/chain/nonce/{address}")
        try:
            await asyncio.to_thread(drip, recipient, nonce)
        except OSError:
            return web.json_response({"error": "try again after the next block"}, status=503)
        served[recipient] = time.time()
    return web.json_response({"ok": True, "amount_mukrn": DRIP})

app = web.Application()
app.router.add_post("/request", request_handler)

if __name__ == "__main__":
    web.run_app(app, host="127.0.0.1", port=5000)
```

A node keeps one transaction of a sender for each nonce: this faucet serves one request in a block, and asks the others to come back.

Run it behind Caddy, with a limit for each visitor. Its account is funded in the genesis of the test network, or by a transfer.

For production: persist rate-limiting state (this in-memory dict is lost on restart). Use Redis or PostgreSQL.

---

## Step 8 — Operational hygiene

- **Backup the data directory** weekly, the node stopped or from a snapshot of the disk
- **Monitor disk usage**: a node keeps every block with its certificate, and removes none. By calculation, a block without transactions on a chain of four validators takes about 19 kB, so one block per second fills about 1.7 GB a day; each signature more in the certificates adds about 4.6 kB to each block
- **Watch the Kern release notes**, and upgrade as they say
- **Coordinate with other public infra operators** in community channels for outage response
- **Subscribe to security disclosures** from the Foundation; apply patches within 48 hours

---

## Common issues

| Symptom | Cause | Fix |
|---|---|---|
| RPC returns 502 errors | Backend (Kern node) down | `sudo systemctl status kern-rpc`; restart if needed |
| Rate limit triggers normal users | Threshold too low, or the node's own limits reached by all your visitors together | Raise the limit of the proxy, or run a second node and share the visitors between the two |
| The data directory grows fast | Every block is kept with its certificate | Provision more disk (Step 8) |
| Faucet drains too fast | One person can make many addresses | Add a limit for each visitor in front of it |
| Public RPC blocked by region | The terms of the host, or its network | Rent a server from a host whose terms allow a node |

---

## Funding

Operating public infrastructure has real costs. Three ways to recoup:

1. **Foundation grant**: file a [contributors-program.md](contributors-program.md) proposal for ongoing operating cost reimbursement.
2. **Treasury proposal**: once your infra is established, propose a treasury allocation for sustained operations.
3. **Premium tier**: offer an enhanced RPC with higher rate limits, longer history retention, or specialized indexing — paid by users.

---

## Next steps

- [setup-validator.md](setup-validator.md) — if you want to add baking
- [api.md](api.md) — full RPC reference
- [contributors-program.md](contributors-program.md) — funding via the Foundation or treasury
- [api-stability.md](api-stability.md) — what is promised of the interface, and what is not yet
