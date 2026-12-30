# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern_explorer.app
=================

The FastAPI application for Heimdall.

Routes:
- GET /              - what the index holds: its counts, the recent blocks and the recent txs
- GET /blocks        — list of recent blocks
- GET /block/{level} — block detail + its transactions
- GET /txs?kind=     — list of recent transactions, optionally filtered
- GET /tx/{hash}     — transaction detail
- GET /account/{addr}— account detail with tx history
- GET /validators    - the validators of the next level, ranked by the weight the node gives each
- GET /contracts, /contract/{addr}, /attestations, /attestation/{id}, /schema/{id}, /sto-dashboard, /public-goods,
  /oracle-health     - what is not kept on a network of structure version 1, and why
- GET /governance    — live governance state from RPC
- GET /search?q=     - universal search (block level / block hash / tx hash / address)
- GET /health        — JSON health probe
- GET /metrics       — Prometheus text format (on the same port for simplicity; in production
                      use a reverse proxy to expose this on a separate port if desired)
- GET /api/...       — JSON variants of the HTML routes for programmatic access

The node gives the blocks and their transactions, and no outcome of their
operations (docs/api-stability.md, section 9.16): the pages say so wherever
they show an amount, a count of the transactions that name an account, or
what an origination carries, and what exists only when an operation
succeeded is not shown.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from jinja2 import Environment, FileSystemLoader, select_autoescape

from . import __version__
from .client import LEVEL_MAX, KernRpcClient, KernRpcError, is_address, is_address_of, is_hash, is_level
from .db import (
    AnotherIndex,
    get_account,
    get_block,
    get_block_by_hash,
    get_meta,
    get_tx,
    init_schema,
    latest_indexed_level,
    open_db,
    recent_blocks,
    recent_txs,
    stats_summary,
    txs_for_address,
    txs_in_block,
)
from .indexer import KINDS, Indexer
from .metrics import render_metrics
from .reads import (ANOTHER_NETWORK, HEALTH_KEPT_S, NOT_A_NODE, NoAnswer, PageReads, Read, network_of,
                    part_of_the_pages)


logger = logging.getLogger("heimdall.app")


# Configuration (overridable via env)
DB_PATH = os.environ.get("HEIMDALL_DB", "heimdall.sqlite")
# The pages and the probe write this address: a byte of it that is not UTF-8 is written out.
RPC_URL = os.environ.get("KERN_RPC", "http://127.0.0.1:8732").encode("utf-8", "backslashreplace").decode("utf-8")
ENABLE_INDEXER = os.environ.get("HEIMDALL_INDEXER", "1") not in ("0", "false", "False")
try:
    PAGE_READS = part_of_the_pages(os.environ.get("HEIMDALL_PAGE_READS"))
except ValueError as error:
    raise SystemExit(f"Heimdall does not start: {error}") from None

MUKRN_PER_KRN = 1_000_000

# What a page or a route of a contract, an attestation or a slashing answers.
NOT_KEPT = ("Heimdall keeps no contracts, no attestations and no slashings on a network of structure version 1: the "
            "answer of the node for a block does not say whether the operation of a transaction succeeded, nor what "
            "it creates.")

# What the pages read from the node, within their part of the reads it gives one client.
READS = PageReads(most=PAGE_READS)


# ---------------------------------------------------------------------------
# Jinja2 environment
# ---------------------------------------------------------------------------

TEMPLATE_DIR = Path(__file__).parent / "templates"
env = Environment(
    loader=FileSystemLoader(str(TEMPLATE_DIR)),
    autoescape=select_autoescape(["html"]),
)


def render(template_name: str, **ctx) -> str:
    """Render a template with global context (rpc_url, version, indexed head)."""
    conn = open_db(DB_PATH)
    try:
        indexed_head = latest_indexed_level(conn)
    finally:
        conn.close()
    global_ctx = {
        "heimdall_version": __version__,
        "rpc_url": RPC_URL,
        "indexed_head": indexed_head if indexed_head >= 0 else None,
    }
    global_ctx.update(ctx)
    return env.get_template(template_name).render(**global_ctx)


# ---------------------------------------------------------------------------
# Lifespan management — start the indexer in the background
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Start the background indexer at app startup, stop it at shutdown."""
    # Always initialize schema, so read endpoints work even if the indexer
    # is disabled or has not yet ingested any block.
    conn = open_db(DB_PATH)
    try:
        init_schema(conn)
    finally:
        conn.close()

    indexer_task = None
    indexer = None
    if ENABLE_INDEXER:
        indexer = Indexer(DB_PATH, RPC_URL)
        indexer_task = asyncio.create_task(indexer.run())
        logger.info("Heimdall indexer started (db=%s, rpc=%s)", DB_PATH, RPC_URL)
    yield
    if indexer is not None:
        indexer.stop()
        if indexer_task is not None:
            try:
                await asyncio.wait_for(indexer_task, timeout=5.0)
            except asyncio.TimeoutError:
                indexer_task.cancel()


app = FastAPI(
    title="Heimdall",
    description="Kern block explorer + monitoring stack.",
    version=__version__,
    lifespan=lifespan,
)


# Mount static for the very rare static asset (we mostly rely on CDN)
static_dir = Path(__file__).parent / "static"
if static_dir.exists():
    app.mount("/static", StaticFiles(directory=str(static_dir)), name="static")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _amount_krn(mukrn: int) -> str:
    """Format mukrn, a whole number of zero or more, as a KRN string with up to 6 decimals: exact, in whole numbers."""
    if mukrn is None:
        return "0"
    whole, rest = divmod(mukrn, MUKRN_PER_KRN)
    return f"{whole}.{rest:06d}".rstrip("0").rstrip(".")


def _age(ts: Optional[int]) -> str:
    """Human-readable age."""
    if not ts:
        return "—"
    diff = max(0, int(time.time()) - int(ts))
    if diff < 60:
        return f"{diff}s"
    if diff < 3600:
        return f"{diff // 60}m"
    if diff < 86400:
        return f"{diff // 3600}h"
    return f"{diff // 86400}d"


def _enrich_tx(tx: dict) -> dict:
    tx["amount_krn"] = _amount_krn(tx.get("amount", 0))
    return tx


def _as_signed(tx: dict) -> dict:
    """A transaction of a route: its fields are those its sender signed, and the node gives no outcome of them."""
    return {**tx, "operation_outcome": "not given by the node"}


def _enrich_block(b: dict) -> dict:
    b["age"] = _age(b.get("timestamp"))
    return b


def _whole(value: object) -> Optional[int]:
    """A whole number of zero or more, as the node writes a balance and a nonce; None for anything else."""
    return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None


async def _from_node(what: str, network: Optional[str], reads: int,
                     ask: Callable[[KernRpcClient], Awaitable[Any]]) -> Read:
    """What `ask` reads of the node for a page, or None and why there is
    none. The network of the node is read first: a node of another network
    than the one the index holds, `network`, is asked nothing more. An
    index that holds no network yet has none to compare."""
    async def asked() -> Any:
        async with KernRpcClient(RPC_URL) as rpc:
            given = network_of(await rpc.health())
            if network is not None and given != network:
                raise NoAnswer(ANOTHER_NETWORK)
            return await ask(rpc)
    return await READS.read((RPC_URL, network, what), reads, asked)


async def _balance_and_nonce(address: str, network: str) -> Read:
    """The balance and the nonce the node gives of an account: the indexer
    writes neither, and the node is their source."""
    async def ask(rpc: KernRpcClient) -> dict:
        given = {}
        for name, answer in (("balance", await rpc.balance(address)), ("nonce", await rpc.nonce(address))):
            given[name] = _whole(answer.get(name)) if isinstance(answer, dict) else None
            if given[name] is None:
                raise NoAnswer(NOT_A_NODE)
        return given
    return await _from_node(f"account {address}", network, 2, ask)


async def _account(address: str) -> dict:
    """What the page of an account and its route show: what the index
    counts of the address, and the balance and the nonce the node gives,
    None for both with the reason in `why` when it gives none. 404 for
    what is no address of the network the index holds, 503 when neither
    the index nor the node says anything of the address."""
    conn = open_db(DB_PATH)
    try:
        network, held = get_meta(conn, "network_id"), get_account(conn, address)
    finally:
        conn.close()
    if not is_address_of(address, network):
        detail = "is not an address of the network this index holds" if network is not None \
            else "is of no network this index knows: it holds none yet"
        raise HTTPException(status_code=404, detail=f"{address} {detail}")
    read = await _balance_and_nonce(address, network)
    if held is None and read.value is None:
        raise HTTPException(status_code=503, detail=f"The index holds nothing of {address}, and nothing of it came "
                                                    f"from the node: {read.why}")
    given = read.value or {"balance": None, "nonce": None}
    held = held or {}
    return {"address": address, **given, "why": read.why,
            "tx_count_sent": held.get("tx_count_sent", 0), "tx_count_naming_it": held.get("tx_count_recv", 0),
            "proposed_a_block": bool(held.get("is_validator")), "last_named_level": held.get("last_seen_level")}


def _enrich_account(a: dict) -> dict:
    a["balance_krn"] = _amount_krn(a["balance"]) if a.get("balance") is not None else None
    return a


async def _validators() -> Read:
    """The validators of the next level with the weight of each, as the
    node gives them in one answer, the highest first, then by address;
    beside each, the last level of the index that names it."""
    conn = open_db(DB_PATH)
    try:
        network = get_meta(conn, "network_id")
    finally:
        conn.close()

    async def ask(rpc: KernRpcClient) -> list[dict]:
        given = await rpc.validators()
        if not isinstance(given, list) or not all(isinstance(v, dict) and is_address(v.get("address"))
                                                  and _whole(v.get("stake")) is not None for v in given):
            raise NoAnswer(NOT_A_NODE)
        return sorted(({"address": v["address"], "stake": v["stake"]} for v in given),
                      key=lambda v: (-v["stake"], v["address"]))
    read = await _from_node("validators", network, 0, ask)
    if read.value is None:
        return read
    conn = open_db(DB_PATH)
    try:
        return Read([{**v, "last_named_level": (get_account(conn, v["address"]) or {}).get("last_seen_level")}
                     for v in read.value])
    finally:
        conn.close()


def _offset(page: int, per_page: int) -> int:
    """How many rows come before a page: a page beyond what a database counts holds none."""
    return min((page - 1) * per_page, LEVEL_MAX)


def _make_pagination(page: int, per_page: int, total: int, qs: str = "") -> dict:
    """Build a pagination context for templates.

    Returns:
        {
            page: current 1-indexed page,
            per_page: items per page,
            total: total item count,
            total_pages: ceil(total / per_page),
            has_prev / has_next: booleans,
            prev_page / next_page: ints (or None),
            qs: extra query-string fragment to preserve filters (e.g. "&kind=attest"),
        }
    """
    total_pages = max(1, (total + per_page - 1) // per_page)
    return {
        "page": page,
        "per_page": per_page,
        "total": total,
        "total_pages": total_pages,
        "has_prev": page > 1,
        "has_next": page < total_pages,
        "prev_page": page - 1 if page > 1 else None,
        "next_page": page + 1 if page < total_pages else None,
        "qs": qs,
    }


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/", response_class=HTMLResponse)
async def home() -> str:
    conn = open_db(DB_PATH)
    try:
        stats = stats_summary(conn)
        blocks = [_enrich_block(b) for b in recent_blocks(conn, 10)]
        txs = [_enrich_tx(t) for t in recent_txs(conn, 10)]
    finally:
        conn.close()

    stat_cards = [
        ("Blocks", stats["n_blocks"], "/blocks"),
        ("Transactions", stats["n_txs"], "/txs"),
        ("Proposers, senders and recipients", stats["n_proposers_senders_recipients"], None),
        ("Proposers of these blocks", stats["n_proposers"], None),
    ]
    return render("home.html", stat_cards=stat_cards, not_kept=NOT_KEPT, recent_blocks=blocks, recent_txs=txs)


@app.get("/blocks", response_class=HTMLResponse)
async def blocks_list(page: int = Query(1, ge=1), per_page: int = Query(50, ge=10, le=200)) -> str:
    conn = open_db(DB_PATH)
    try:
        total = conn.execute("SELECT COUNT(*) AS c FROM blocks").fetchone()["c"]
        rows = conn.execute(
            "SELECT * FROM blocks ORDER BY level DESC LIMIT ? OFFSET ?",
            (per_page, _offset(page, per_page)),
        ).fetchall()
        blocks = [_enrich_block(dict(r)) for r in rows]
        pagination = _make_pagination(page, per_page, total)
    finally:
        conn.close()
    return render("blocks.html", blocks=blocks, pagination=pagination)


@app.get("/block/{level}", response_class=HTMLResponse)
async def block_detail(level: int) -> str:
    conn = open_db(DB_PATH)
    try:
        b = get_block(conn, level) if is_level(level) else None
        if not b:
            raise HTTPException(status_code=404, detail=f"Block {level} not found")
        block = _enrich_block(b)
        txs = [_enrich_tx(t) for t in txs_in_block(conn, level)]
    finally:
        conn.close()
    return render("block.html", block=block, txs=txs)


@app.get("/txs", response_class=HTMLResponse)
async def txs_list(kind: Optional[str] = None,
                   page: int = Query(1, ge=1),
                   per_page: int = Query(50, ge=10, le=200)) -> str:
    conn = open_db(DB_PATH)
    try:
        if kind:
            total = conn.execute(
                "SELECT COUNT(*) AS c FROM txs WHERE kind = ?", (kind,)
            ).fetchone()["c"]
            rows = conn.execute(
                "SELECT * FROM txs WHERE kind = ? ORDER BY block_level DESC LIMIT ? OFFSET ?",
                (kind, per_page, _offset(page, per_page)),
            ).fetchall()
        else:
            total = conn.execute("SELECT COUNT(*) AS c FROM txs").fetchone()["c"]
            rows = conn.execute(
                "SELECT * FROM txs ORDER BY block_level DESC LIMIT ? OFFSET ?",
                (per_page, _offset(page, per_page)),
            ).fetchall()
        txs = [_enrich_tx(dict(r)) for r in rows]
        pagination = _make_pagination(page, per_page, total, qs=f"&kind={kind}" if kind else "")
    finally:
        conn.close()
    # The kinds for the filter pills: the fifteen of structure version 1 (section 9.5)
    known_kinds = list(KINDS)
    return render("txs.html", txs=txs, known_kinds=known_kinds, kind_filter=kind,
                  pagination=pagination)


@app.get("/tx/{tx_hash}", response_class=HTMLResponse)
async def tx_detail(tx_hash: str) -> str:
    conn = open_db(DB_PATH)
    try:
        tx = get_tx(conn, tx_hash)
        if not tx:
            raise HTTPException(status_code=404, detail=f"Tx {tx_hash} not found")
        tx = _enrich_tx(tx)
    finally:
        conn.close()
    return render("tx.html", tx=tx)


@app.get("/account/{address}", response_class=HTMLResponse)
async def account_detail(address: str) -> str:
    account = _enrich_account(await _account(address))
    conn = open_db(DB_PATH)
    try:
        txs = [_enrich_tx(t) for t in txs_for_address(conn, address, 50)]
    finally:
        conn.close()
    return render("account.html", account=account, txs=txs)


@app.get("/validators", response_class=HTMLResponse)
async def validators_list() -> str:
    read = await _validators()
    validators = [{**v, "stake_krn": _amount_krn(v["stake"])} for v in read.value or []]
    return render("validators.html", validators=validators, why=read.why)


def _not_kept(title: str, *kinds: str) -> Callable[[], Awaitable[str]]:
    """The page of what is not kept, with the kinds of the transactions the index does hold of it."""
    async def page() -> str:
        return render("not_kept.html", title=title, not_kept=NOT_KEPT, kinds=kinds)
    return page


_CONTRACT_KINDS = ("originate", "call")
_ATTESTATION_KINDS = ("attest", "revoke_attestation", "slash_attestation_equivocation")
for _path, _title, _kinds in (
        ("/contracts", "Contracts", _CONTRACT_KINDS), ("/contract/{address}", "Contract", _CONTRACT_KINDS),
        ("/attestations", "Attestations", _ATTESTATION_KINDS),
        ("/attestation/{attestation_id}", "Attestation", _ATTESTATION_KINDS),
        ("/schema/{schema_id}", "Schema of attestations", _ATTESTATION_KINDS),
        ("/sto-dashboard", "Tokenized securities", _CONTRACT_KINDS),
        ("/public-goods", "Public goods", _CONTRACT_KINDS), ("/oracle-health", "Oracles", _CONTRACT_KINDS)):
    app.add_api_route(_path, _not_kept(_title, *_kinds), methods=["GET"], response_class=HTMLResponse)


@app.get("/governance", response_class=HTMLResponse)
async def governance_view() -> str:
    conn = open_db(DB_PATH)
    try:
        network = get_meta(conn, "network_id")
    finally:
        conn.close()
    read = await _from_node("governance", network, 0, lambda rpc: rpc.governance())
    gov = {"error": f"nothing came from the node: {read.why}"} if read.why else read.value
    return render("governance.html", governance=gov)


@app.get("/search", response_class=HTMLResponse)
async def search(q: str = "") -> str:
    q = q.strip()
    if not q:
        return render("search_results.html", q=q, results=[], no_results=True)

    results = []
    conn = open_db(DB_PATH)
    try:
        # Try block level: digits, 0 to 2^63 - 1, read only once the length is known
        if q.isascii() and q.isdigit() and len(q) <= 19 and is_level(int(q)):
            level = int(q)
            b = get_block(conn, level)
            if b:
                results.append({
                    "kind": "Block",
                    "title": f"Block #{level}",
                    "subtitle": b["hash"],
                    "url": f"/block/{level}",
                })

        # Try block hash: 96 hexadecimal digits, as a transaction identifier
        b = get_block_by_hash(conn, q) if is_hash(q) else None
        if b:
            results.append({
                "kind": "Block (by hash)",
                "title": f"Block #{b['level']}",
                "subtitle": b["hash"],
                "url": f"/block/{b['level']}",
            })

        # Try tx hash
        tx = get_tx(conn, q) if is_hash(q) else None
        if tx:
            results.append({
                "kind": "Transaction",
                "title": f"{tx['kind']} tx",
                "subtitle": tx["hash"],
                "url": f"/tx/{q}",
            })

        # Try address: one of the network the index holds, with the balance the node gives
        network = get_meta(conn, "network_id")
        if is_address_of(q, network):
            given = (await _balance_and_nonce(q, network)).value
            results.append({
                "kind": "Account",
                "title": f"Balance {_amount_krn(given['balance'])} KRN" if given else "Balance \u2014",
                "subtitle": q,
                "url": f"/account/{q}",
            })

    finally:
        conn.close()

    return render("search_results.html", q=q, results=results, no_results=not results)


# ---------------------------------------------------------------------------
# Health + metrics + JSON API
# ---------------------------------------------------------------------------

async def _node_health() -> tuple[bool, Optional[int], Optional[str]]:
    """Whether the node answers, and the level and the network it says are
    its own. A node that bounds its reads answers; what gives something
    else than the health of a Kern node is no node."""
    try:
        async with KernRpcClient(RPC_URL) as rpc:
            given = await rpc.health()
        network, level = network_of(given), given.get("level")
        return (True, level, network) if is_level(level) else (False, None, None)
    except KernRpcError as error:
        return error.status == 429, None, None
    except NoAnswer:
        return False, None, None


@app.get("/health")
async def health() -> JSONResponse:
    """What the node says of itself, on the path it never bounds
    (`/chain/health`), beside what the index holds."""
    reached, level, network = (await READS.read((RPC_URL, "health"), 0, _node_health, HEALTH_KEPT_S)).value
    conn = open_db(DB_PATH)
    try:
        indexed_head = latest_indexed_level(conn)
        network_id = get_meta(conn, "network_id")
    finally:
        conn.close()
    same = network == network_id if network is not None and network_id is not None else None
    return JSONResponse({
        "heimdall_version": __version__,
        "rpc_url": RPC_URL,
        "node_reachable": reached,
        "node_head_level": level,
        "indexed_head_level": indexed_head if indexed_head >= 0 else None,
        "indexer_lag_blocks": level - indexed_head if level is not None and same is not False else None,
        # The network the index holds, the one it read first, and the one of the node: a node of another network is
        # not indexed.
        "network_id": network_id,
        "node_network_id": network,
        "same_network": same,
        "db_path": DB_PATH,
    })


@app.get("/metrics", response_class=PlainTextResponse)
async def metrics() -> str:
    return render_metrics(DB_PATH)


# JSON API mirrors of the HTML routes — same data, easier for programmatic clients
@app.get("/api/stats")
async def api_stats() -> JSONResponse:
    conn = open_db(DB_PATH)
    try:
        return JSONResponse(stats_summary(conn))
    finally:
        conn.close()


@app.get("/api/blocks")
async def api_blocks(limit: int = Query(20, ge=1, le=200)) -> JSONResponse:
    conn = open_db(DB_PATH)
    try:
        return JSONResponse(recent_blocks(conn, limit))
    finally:
        conn.close()


@app.get("/api/block/{level}")
async def api_block(level: int) -> JSONResponse:
    conn = open_db(DB_PATH)
    try:
        b = get_block(conn, level) if is_level(level) else None
        if not b:
            raise HTTPException(status_code=404, detail="not found")
        b["transactions"] = [_as_signed(tx) for tx in txs_in_block(conn, level)]
        return JSONResponse(b)
    finally:
        conn.close()


@app.get("/api/txs")
async def api_txs(limit: int = Query(20, ge=1, le=200), kind: Optional[str] = None) -> JSONResponse:
    conn = open_db(DB_PATH)
    try:
        return JSONResponse([_as_signed(tx) for tx in recent_txs(conn, limit, kind=kind)])
    finally:
        conn.close()


@app.get("/api/tx/{tx_hash}")
async def api_tx(tx_hash: str) -> JSONResponse:
    conn = open_db(DB_PATH)
    try:
        tx = get_tx(conn, tx_hash)
        if not tx:
            raise HTTPException(status_code=404, detail="not found")
        return JSONResponse(_as_signed(tx))
    finally:
        conn.close()


@app.get("/api/account/{address}")
async def api_account(address: str) -> JSONResponse:
    account = await _account(address)
    if account["why"] is None:
        account.pop("why")                  # it says why the balance and the nonce are null, and is given when they are
    account["notes"] = {
        "tx_count_naming_it": "the transactions of others that name this account as their recipient, whether their "
                              "operation succeeded or not",
        "proposed_a_block": "whether the index holds a block this account proposed",
    }
    return JSONResponse(account)


@app.get("/api/validators")
async def api_validators() -> JSONResponse:
    read = await _validators()
    if read.value is None:
        raise HTTPException(status_code=503, detail=f"The validators are those the node gives, and none came: "
                                                    f"{read.why}")
    return JSONResponse(read.value)


async def _not_kept_route() -> JSONResponse:
    """What is not kept is refused, and not answered by an empty list."""
    raise HTTPException(status_code=501, detail=NOT_KEPT)


for _path in ("/api/contracts", "/api/attestation/{attestation_id}", "/api/schemas", "/api/attestations",
              "/api/slashings"):
    app.add_api_route(_path, _not_kept_route, methods=["GET"])


# Convenience: a CLI entry point so users can `python -m kern_explorer`
def main() -> None:
    """Run Heimdall via uvicorn, once its database is an index it reads: of
    another one it says so in one sentence, and ends with the code 1."""
    import uvicorn
    conn = open_db(DB_PATH)
    try:
        init_schema(conn)
    except AnotherIndex as error:
        raise SystemExit(f"Heimdall does not start: {error}") from None
    finally:
        conn.close()
    host = os.environ.get("HEIMDALL_HOST", "127.0.0.1")
    port = int(os.environ.get("HEIMDALL_PORT", "8800"))
    uvicorn.run("kern_explorer.app:app", host=host, port=port, log_level="info")


if __name__ == "__main__":
    main()
