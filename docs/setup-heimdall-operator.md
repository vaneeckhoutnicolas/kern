# Setup guide: Heimdall operator

This guide is for **anyone running an instance of Heimdall** — the Kern block explorer + monitoring stack — pointing at a Kern node (devnet, testnet, or eventually Midgard mainnet).

---

## What Heimdall is

Heimdall is the Kern protocol's **block explorer and monitoring stack**. Named after the Norse god who watches the nine worlds from Bifröst.

Heimdall shows the blocks, the transactions, the accounts and the validators, as its node gives them. It keeps no contracts, no attestations and no slashings on a network of structure version 1: the answer of the node for a block does not say whether the operation of a transaction succeeded, nor what it creates. The transactions of these kinds are all listed, as they were signed.

Architecturally Heimdall consists of three layers running in one Python process:

1. An **indexer** that follows the Kern node's RPC, parses each block, and writes denormalized rows into SQLite for fast queries.
2. A **FastAPI web app** that serves HTML pages and a JSON API, querying the SQLite cache for cold data and the live RPC for what the index does not hold (the balance and the nonce of an account, the validators, the governance state).
3. A **Prometheus metrics endpoint** that exposes the metrics of what the index holds, for scraping by your monitoring stack.

## Prerequisites

- Python 3.11+
- A running Kern node with its RPC accessible
- A Unix shell for the commands below: PowerShell does not read them as they are
- Network access from the Heimdall host to the node's RPC port (default 8732)
- 1 GB of disk for the SQLite cache on a devnet; see "Capacity planning" for a chain that lasts

## Installation

```bash
# From a freshly cloned Kern repo
cd kern
pip install -e ".[explorer]"
```

This installs the additional dependencies (`fastapi`, `uvicorn`, `httpx`, `jinja2`) declared in `pyproject.toml`'s `explorer` extra. It also exposes a `heimdall` CLI entry point.

## Configuration

Heimdall is configured via environment variables :

| Variable | Default | Purpose |
|---|---|---|
| `KERN_RPC` | `http://127.0.0.1:8732` | Where to reach the Kern node's RPC. Use `http://NODE_HOST:8732` for a remote node. One process of Heimdall reads its node within two bounds, one for its indexer and one for its pages, which fit together in the 600 reads the node gives one client within 10 seconds. Each process has its own two: those of several processes before one node fit only when `HEIMDALL_PAGE_READS` divides them, as "Topology choices" says. |
| `HEIMDALL_DB` | `heimdall.sqlite` | Path to the SQLite indexer database. Will be created if absent. The index holds one network and is rebuilt from the node: a new network is read with a new database, and Heimdall refuses a database of another format or of another network. |
| `HEIMDALL_INDEXER` | `1` | Set to `0` to disable the background indexer (e.g., for read-only replicas). |
| `HEIMDALL_PAGE_READS` | `150` | How many reads of its node this process makes at most within 10 seconds for the accounts its pages show, two for each account: a whole number from 0 to 150, and Heimdall does not start with anything else. With several processes before one node, see "Topology choices". |
| `HEIMDALL_HOST` | `127.0.0.1` | The bind address for the FastAPI app. Use `0.0.0.0` to expose on all interfaces. |
| `HEIMDALL_PORT` | `8800` | The port for the FastAPI app. |

## Running

The simplest way :

```bash
heimdall
```

This starts the FastAPI app on `http://127.0.0.1:8800`, with the indexer following the Kern node at `http://127.0.0.1:8732` and storing data in `heimdall.sqlite` in the working directory.

For a remote Kern node :

```bash
KERN_RPC=http://192.0.2.1:8732 HEIMDALL_HOST=0.0.0.0 heimdall
```

For a read-only replica (useful in monitoring setups where one indexer feeds N web replicas) :

```bash
HEIMDALL_INDEXER=0 HEIMDALL_PAGE_READS=36 HEIMDALL_DB=/var/data/heimdall.sqlite heimdall
```

`36` is the part of each process when one indexer and three replicas read one node: "Topology choices" gives the rule.

## What you can do once it's running

Open `http://127.0.0.1:8800/` in a browser. You should see :

- The **home dashboard** with stat cards for what the index holds: its blocks, their transactions, the addresses they name, and the proposers of its blocks
- **Recent blocks** and **recent transactions** tables
- A **search bar** that accepts block levels, block hashes, tx hashes, addresses of the network

Other pages :

- `/blocks` — paginated block list
- `/block/N` — block detail with all its transactions
- `/txs?kind=attest` — transactions filtered by kind (transfer, attest, governance_vote, etc.)
- `/tx/HASH` — transaction detail: its block and its place in it, the fields of its kind and its params; an amount is the one the transaction asks for, whether it moved or not
- `/account/kn1...` — the balance and the nonce the node gives, how many transactions it sent and how many name it, recent transactions
- `/validators` — the validators of the next level, with the weight the node gives each
- `/governance` — the proposals and the parameters, as the node gives them

The pages of contracts, attestations, tokenized securities, public goods and oracles say that Heimdall does not keep them, and why.

Programmatic access :

- `/api/stats`, `/api/blocks`, `/api/block/N`, `/api/txs`, `/api/tx/HASH`, `/api/account/A`, `/api/validators`. A transaction carries `operation_outcome`, which says that the node does not give it
- `/api/contracts`, `/api/attestation/{id}`, `/api/attestations`, `/api/schemas` and `/api/slashings` answer 501 and say why
- `/health` — JSON probe with versions, indexer lag, node reachability, the network of the index and the network of the node
- `/metrics` — Prometheus text format scrape endpoint

## Prometheus scraping

Heimdall exposes its metrics on `/metrics` on the same port as the web app. For a quick local Prometheus setup, add to your `prometheus.yml` :

```yaml
scrape_configs:
  - job_name: heimdall
    static_configs:
      - targets: ['localhost:8800']
    scrape_interval: 15s
    metrics_path: /metrics
```

Metrics exposed :

- **What the index holds** : `kern_chain_head_level`, `kern_chain_head_timestamp_seconds`, `kern_chain_head_age_seconds`, `kern_indexed_transactions_total`, `kern_indexed_accounts_total`, `kern_validators_count`, `kern_indexed_transactions_by_kind_total{kind=…}`
- **Heimdall internals** : `heimdall_indexed_blocks_total`

`kern_validators_count` counts the validators that proposed a block the index holds. It never goes down, and says nothing of who is active: the page `/validators` gives the validators of the next level, as the node gives them.

Grafana dashboards on top of these ship in `kern_explorer/monitoring/`.

## Production monitoring stack

Heimdall ships with a monitoring stack: Grafana dashboards, Prometheus alerting rules, AlertManager config, and a docker-compose file to bring it all up locally.

### Quick start — full stack with docker-compose

```bash
cd kern_explorer/monitoring/docker
docker-compose -f docker-compose.monitoring.yml up -d
```

Then open:
- **Grafana** — http://localhost:3000 (admin / admin on first login). Dashboards auto-provision under the `Kern` folder.
- **Prometheus** — http://localhost:9090
- **AlertManager** — http://localhost:9093
- **Heimdall** — http://localhost:8800

The compose file assumes a Kern node accessible at `host.docker.internal:8732`. Replace `KERN_RPC` in the compose file if your node lives elsewhere.

### What ships in `kern_explorer/monitoring/`

```
monitoring/
├── grafana/                                 # Dashboards JSON
│   ├── network-health.json                  # Age of the head, proposers, tx rate
│   ├── governance.json                      # Transactions of proposals, votes and reports
│   ├── heimdall-internals.json              # Indexer health, ingest rate
│   └── devnet-consensus.json                # The nodes of a local network, side by side
├── alerts/
│   └── kern-alerts.yml                      # Prometheus AlertManager rules
└── docker/
    ├── docker-compose.monitoring.yml        # Full stack for dev / small teams
    ├── prometheus.yml                       # Scrape config + alert file ref
    ├── alertmanager.yml                     # Sample receivers (webhook → stdout)
    ├── grafana-datasources.yml              # Datasource auto-provisioning
    └── grafana-dashboards-provider.yml      # Dashboard auto-provisioning
```

### Alerts shipped

One group, with severity tagging:

- `KernConsensusHaltSuspected` (critical), `KernConsensusSlow` (warning): the age of the last block of the index
- `HeimdallIndexerStuck` (warning): the index does not grow

There is no alert on attestations, oracles or tokenized securities, since Heimdall keeps none of them.

The critical alert references the [ops runbook](heimdall-ops-runbook.md) for triage and recovery procedures.

### Customizing for your deployment

The shipped configs are deliberately minimal — they cover the Heimdall metrics surface but assume you'll plug in your own receivers (Slack, PagerDuty, OpsGenie). Edit:

- `docker/alertmanager.yml` — replace the webhook receivers with your production endpoints
- `docker/prometheus.yml` — add `external_labels` matching your network (`kern-devnet` / `kern-yggdrasil` / `kern-midgard`); add additional scrape targets for node-exporter, validator-specific exporters, etc.

For Midgard mainnet at scale, also see [`heimdall-postgres-migration.md`](heimdall-postgres-migration.md) — SQLite is fine for devnet/Yggdrasil but Postgres becomes necessary above a certain size and concurrency.

## Tests

The Heimdall suite is in `tests/test_heimdall_*.py` and runs as part of the standard Kern test suite :

```bash
pytest tests/test_heimdall_*.py
```

They cover the RPC client, DB helpers, the indexer, metrics rendering, all web routes against empty and seeded databases, the JSON API, the Grafana dashboards (parse + metric reference consistency), the Prometheus alerting rules (structure + metric refs + runbook anchor consistency), and the docker-compose monitoring stack (services + volume mounts).

## What's NOT yet in this release

Open contribution areas, tracked in [contributors-program.md](contributors-program.md), include :

- Postgres backend implementation (the schema and migration plan are documented in [`heimdall-postgres-migration.md`](heimdall-postgres-migration.md), the code adaptation is the remaining work)
- The contracts, the attestations and the slashings, once a node says what became of each operation
- WebSocket live updates for the home page (today the page is pull-only on refresh)
- A read-only public deployment under the Foundation (post-Yggdrasil launch)
- The next-generation explorer per the RFP — see [`heimdall-rfp-next-gen.md`](heimdall-rfp-next-gen.md)

## Production deployment

The default `heimdall` command starts a single process bound to `127.0.0.1:8800`. That's enough for devnet and local testing. For Yggdrasil testnet (small public network) and Midgard mainnet (production), follow the patterns below.

### Topology choices

There are three production topologies, in order of operational complexity :

**T1 — Single instance (Yggdrasil and small networks)**:
One Heimdall process behind a reverse proxy. Indexer + web app in the same process. SQLite backend. Fine for chains up to ~10 GB of indexed data and traffic up to ~100 req/s.

**T2 — Indexer + read replicas (mid-scale)**:
One Heimdall process with `HEIMDALL_INDEXER=1` writes to a shared file system or shared SQLite (NFS, or migrate to Postgres — see [`heimdall-postgres-migration.md`](heimdall-postgres-migration.md)). N Heimdall processes with `HEIMDALL_INDEXER=0` serve web traffic, all reading the same DB. Reverse proxy load-balances across the read replicas.

**T3 — Postgres + horizontal scale (Midgard mainnet)**:
Migrate the indexer DB to Postgres ([guide](heimdall-postgres-migration.md)). One indexer process, N web replicas — all connect to the Postgres pool via PgBouncer. Add `postgres_exporter` to scrape Postgres metrics alongside Heimdall's.

**Several processes before one node**: the node counts its reads by the address they come from, and gives each 600 reads within 10 seconds. The processes of Heimdall that read one node from one machine share these 600. What they read together has to fit in them: 400 for the process that indexes, the `HEIMDALL_PAGE_READS` of each process for the accounts its pages show, and at most 6 for each process for the validators and the state of governance. Beyond, the node refuses the reads of all of them, and the index falls behind. An indexer and three replicas divide the 150 of one process: `HEIMDALL_PAGE_READS=36` in each of the four, and 400 + 4 × (36 + 6) = 568.

Start with T1. Move to T2 when one process can't keep up with read traffic. Move to T3 when SQLite hits its concurrency or size limits, or when you need cross-region HA.

### Systemd unit (Linux)

For non-containerized deployments, run Heimdall under systemd. Save as `/etc/systemd/system/heimdall.service` :

```ini
[Unit]
Description=Heimdall — Kern block explorer
After=network.target
Wants=network-online.target

[Service]
Type=simple
User=heimdall
Group=heimdall
WorkingDirectory=/opt/heimdall
Environment="KERN_RPC=http://127.0.0.1:8732"
Environment="HEIMDALL_DB=/var/lib/heimdall/heimdall.sqlite"
Environment="HEIMDALL_HOST=127.0.0.1"
Environment="HEIMDALL_PORT=8800"
Environment="HEIMDALL_INDEXER=1"
ExecStart=/opt/heimdall/.venv/bin/heimdall
Restart=on-failure
RestartSec=10
StandardOutput=journal
StandardError=journal

# Hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/var/lib/heimdall
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictRealtime=true
MemoryMax=2G

[Install]
WantedBy=multi-user.target
```

Then :
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now heimdall
sudo systemctl status heimdall
sudo journalctl -u heimdall -f
```

For a read-replica unit, copy the file to `heimdall-replica@.service`, set `Environment="HEIMDALL_INDEXER=0"` and `HEIMDALL_PORT=88%i`, add `Environment="HEIMDALL_PAGE_READS=36"` to both files, that of the indexer too ("Topology choices" gives the rule), then enable instances:

```bash
sudo systemctl enable --now heimdall-replica@01 heimdall-replica@02 heimdall-replica@03
# Replicas now listen on :8801, :8802, :8803
```

### nginx reverse proxy with HTTPS

The recommended pattern is HTTPS termination at nginx, plain HTTP between nginx and Heimdall.

```nginx
# One budget for each visitor. These two lines are at the level of `http`:
# a file of /etc/nginx/conf.d/ is read there.
limit_req_zone $binary_remote_addr zone=heimdall_api:10m rate=10r/s;
limit_req_zone $binary_remote_addr zone=heimdall_node:10m rate=1r/s;

upstream heimdall_backend {
    # T1 (single instance)
    server 127.0.0.1:8800;

    # T2 (read replicas) — uncomment, comment the line above
    # server 127.0.0.1:8801;
    # server 127.0.0.1:8802;
    # server 127.0.0.1:8803;
    # least_conn;

    keepalive 32;
}

server {
    listen 443 ssl http2;
    server_name explorer.kern.example;

    # Standard Let's Encrypt cert paths
    ssl_certificate     /etc/letsencrypt/live/explorer.kern.example/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/explorer.kern.example/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers HIGH:!aNULL:!MD5;
    ssl_prefer_server_ciphers on;

    # Security headers
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Content-Security-Policy
        "default-src 'self'; script-src 'self' https://cdn.tailwindcss.com https://cdn.jsdelivr.net 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self';" always;

    # Hide /metrics from the public Internet — expose only on the
    # private monitoring network
    location = /metrics {
        deny all;
        return 403;
    }

    # What reads the node for one address: an account, its route, a search
    location ~ ^/(account/|api/account/|search) {
        limit_req zone=heimdall_node burst=10 nodelay;
        proxy_pass http://heimdall_backend;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # The rest of the API
    location /api/ {
        limit_req zone=heimdall_api burst=20 nodelay;
        proxy_pass http://heimdall_backend;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    location / {
        proxy_pass http://heimdall_backend;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 30s;

        # Health check timeout
        proxy_connect_timeout 5s;
    }
}

server {
    listen 80;
    server_name explorer.kern.example;
    return 301 https://$server_name$request_uri;
}
```

**Put the bound for each visitor in front of `/account/` and `/search` too, not in front of `/api/` alone.** Heimdall reads the balance and the nonce of an account from its node, two reads for each address, and all its visitors together have 150 of these reads every 10 seconds, or what `HEIMDALL_PAGE_READS` gives. A visitor who opens many accounts one after the other would take them all, and the others would see accounts without a balance until the window has passed.

Separately, expose `/metrics` to your monitoring stack only:

```nginx
# /etc/nginx/conf.d/heimdall-metrics.conf — on a private interface
server {
    listen 10.0.0.1:8801;        # bind to your private monitoring network
    server_name metrics.kern.internal;
    location /metrics {
        proxy_pass http://127.0.0.1:8800/metrics;
        # Optional: HTTP basic auth or IP allowlist
        allow 10.0.0.0/8;
        deny all;
    }
}
```

### Log rotation

If you use systemd's journal (the default in the unit file above), rotation is handled by journald — configure `/etc/systemd/journald.conf` for retention.

If you redirect logs to a file (`StandardOutput=file:/var/log/heimdall.log`), use logrotate:

```
# /etc/logrotate.d/heimdall
/var/log/heimdall.log {
    daily
    rotate 14
    compress
    delaycompress
    missingok
    notifempty
    create 0640 heimdall heimdall
    postrotate
        systemctl reload heimdall > /dev/null 2>&1 || true
    endscript
}
```

### Backups

For the SQLite indexer DB, the simplest correct backup is :

```bash
# In a cron:
sqlite3 /var/lib/heimdall/heimdall.sqlite ".backup /backups/heimdall-$(date +\%F).sqlite"
gzip /backups/heimdall-$(date +%F).sqlite
```

SQLite's `.backup` command is online — safe to run while the indexer is writing. Retain at least 7 daily snapshots and 4 weekly ones.

For Postgres backups, see [`heimdall-postgres-migration.md`](heimdall-postgres-migration.md) §"Phase 5 — Production hardening".

### Capacity planning

Rough sizing for a Heimdall single-instance deployment :

These sizes are estimates, not measurements:

| Chain age | Indexed DB size (SQLite) | RAM | Disk SSD |
|---|---|---|---|
| Devnet (days) | < 100 MB | 1 GB | 10 GB |
| Small testnet (months) | 1–5 GB | 2 GB | 50 GB |
| Yggdrasil (year+) | 5–50 GB | 4 GB | 200 GB |
| Midgard (mainnet) | 50 GB+ → migrate to Postgres | per Postgres sizing | per Postgres sizing |

Heimdall itself is one Python process; the constraint is the SQLite file size and the index lookup cost.

### Multi-network operation (running explorer for several Kern networks)

If you operate explorers for several Kern networks (devnet + Yggdrasil + Midgard), the recommended pattern is one Heimdall instance per network, each with its own DB and port :

```
/etc/systemd/system/heimdall@devnet.service
/etc/systemd/system/heimdall@yggdrasil.service
/etc/systemd/system/heimdall@midgard.service
```

Each unit sets its own `KERN_RPC`, `HEIMDALL_DB`, `HEIMDALL_PORT`. The `external_labels: network: kern-<name>` in `prometheus.yml` is what lets Grafana dashboards distinguish them.

## Troubleshooting

**Indexer doesn't catch up** :
- Check `/health` — `node_reachable` must be `true` and `indexer_lag_blocks` should decrease over time
- Inspect logs (Heimdall logs to stdout with the `heimdall.indexer` logger)
- If `node_reachable` is false, the indexer will retry with exponential backoff up to 30 s
- If `same_network` is `false`, `KERN_RPC` leads to a node of another network than the one the index holds: nothing of it is indexed

**SQLite "database is locked"** :
- WAL mode is enabled by default — concurrent reads + 1 writer should not lock
- If you see this error, you likely have two `heimdall` processes running on the same DB file. Run only one indexer per DB; replicas should use `HEIMDALL_INDEXER=0`.

**Empty pages** :
- Confirm the indexer is running (`HEIMDALL_INDEXER=1`, the default)
- Confirm the indexer can reach the node (`KERN_RPC` is correct)
- Wait for the indexer to ingest at least one block (look at `/health` `indexed_head_level`)

**Alerts firing without obvious cause** :
- See [`heimdall-ops-runbook.md`](heimdall-ops-runbook.md) for per-alert triage steps.

## Related guides

- [`setup-developer.md`](setup-developer.md) — for building / running the Kern node itself
- [`setup-validator.md`](setup-validator.md) — for running a baker
- [`setup-explorer-ops.md`](setup-explorer-ops.md) — the broader "I'm operating chain-data infrastructure" guide (Heimdall is one of several products fitting this profile)

---

*Heimdall is part of the Kern reference implementation, published under Apache-2.0. Originality and attribution policy in [`originality-and-attribution.md`](originality-and-attribution.md). The whitepaper §13 (technical entry points) lists every role-specific guide.*

*Founder: Nicolas Van Eeckhout. License: Apache-2.0.*
