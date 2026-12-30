# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern_explorer.metrics
=====================

Prometheus metrics exported by Heimdall.

Two categories:
1. **What the index holds**: its head and the age of that head, its
   transactions, the addresses they name, the proposers of its blocks
2. **Heimdall internals**: the blocks the indexer wrote

Contracts, attestations and slashings have no metric: the answer of the
node for a block gives no outcome of the operation of a transaction, and
the index does not keep what exists only when an operation succeeded. An
absent metric says nothing, where a zero would say that there are none.

The metrics are computed lazily on /metrics scrape, by querying SQLite.
For higher scrape volumes a background cache could materialize them, but
SQLite on a small testnet is plenty fast for 15-30s scrape intervals.

We use the Prometheus text exposition format directly (no client
library dependency) — it's a stable, simple format and we already have
metrics infrastructure in kern.observability we could reuse.
"""

from __future__ import annotations

import io
import time

from .db import open_db


def render_metrics(db_path: str) -> str:
    """Build a Prometheus text-format metrics body."""
    conn = open_db(db_path)
    try:
        return _render(conn)
    finally:
        conn.close()


def _render(conn) -> str:
    buf = io.StringIO()
    now = int(time.time())

    # --- What the index holds --------------------------------------------
    head_row = conn.execute("SELECT MAX(level) AS lvl, MAX(timestamp) AS ts FROM blocks").fetchone()
    head_level = head_row["lvl"] if head_row and head_row["lvl"] is not None else 0
    head_ts = head_row["ts"] if head_row and head_row["ts"] is not None else 0

    _write(buf, "kern_chain_head_level",
           "Latest block level indexed by Heimdall.",
           "gauge", head_level)
    _write(buf, "kern_chain_head_timestamp_seconds",
           "Unix timestamp of the latest block.",
           "gauge", head_ts)
    _write(buf, "kern_chain_head_age_seconds",
           "Seconds since the latest block was produced.",
           "gauge", max(0, now - head_ts) if head_ts else 0)

    n_txs = conn.execute("SELECT COUNT(*) AS c FROM txs").fetchone()["c"]
    _write(buf, "kern_indexed_transactions_total",
           "Total transactions indexed by Heimdall.",
           "counter", n_txs)

    n_accounts = conn.execute("SELECT COUNT(*) AS c FROM accounts").fetchone()["c"]
    _write(buf, "kern_indexed_accounts_total",
           "Total distinct accounts seen.",
           "gauge", n_accounts)

    n_validators = conn.execute(
        "SELECT COUNT(*) AS c FROM accounts WHERE is_validator = 1"
    ).fetchone()["c"]
    _write(buf, "kern_validators_count",
           "Validators that have produced at least one block.",
           "gauge", n_validators)

    # Per-kind tx counters
    by_kind = conn.execute(
        "SELECT kind, COUNT(*) AS c FROM txs GROUP BY kind"
    ).fetchall()
    buf.write("# HELP kern_indexed_transactions_by_kind_total Transactions partitioned by kind.\n")
    buf.write("# TYPE kern_indexed_transactions_by_kind_total counter\n")
    for r in by_kind:
        buf.write(f'kern_indexed_transactions_by_kind_total{{kind="{_escape(r["kind"])}"}} {r["c"]}\n')

    # --- Heimdall internals ----------------------------------------------
    n_blocks = conn.execute("SELECT COUNT(*) AS c FROM blocks").fetchone()["c"]
    _write(buf, "heimdall_indexed_blocks_total",
           "Total blocks ingested by the Heimdall indexer.",
           "counter", n_blocks)

    return buf.getvalue()


def _write(buf, name: str, help_text: str, mtype: str, value) -> None:
    buf.write(f"# HELP {name} {help_text}\n")
    buf.write(f"# TYPE {name} {mtype}\n")
    buf.write(f"{name} {value}\n")


def _escape(s: str) -> str:
    """Escape a string for use as a Prometheus label value."""
    return s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
