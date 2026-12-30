# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern_explorer.indexer
=====================

Background chain follower. Polls the Kern RPC for new blocks, reads each
one as structure version 1 makes it, and writes it into the SQLite tables:
the block, each of its transactions, and the counters of the accounts that
send and receive them.

What the node gives is what is written (docs/api-stability.md, sections
9.5, 9.7 and 9.15): for a level, the final block it holds, its hash, and
the identifier of each of its transactions, `transaction_ids`, in their
order; for level 0, the genesis. Each transaction is written under the
identifier the node gives it, at its place in its block. An answer that is
not a final block of its level is refused as what it is, InvalidAnswer,
and nothing of it is written: a transaction without its identifier, two
under one identifier, a kind that is not in KINDS, a field of its kind that
is missing or of another type, a parent that is not the block the index
holds one level below, a certificate that is not that of the hash of the
block. A level and a transaction are inserted once, and nothing is written
over them. An index holds one network, the one it read first: a node of
another network is refused, AnotherNetwork, whatever its head, and so is
the genesis of another network at level 0.

The tables of contracts, attestations and slashings are written from no
block: the answer of the node for a block gives no outcome of the
operation of a transaction (section 9.16), and no identifier of what it
creates.

Design:
- Single async task started by the web app at startup
- One block at a time, in order; if the node is ahead by N blocks we
  catch up sequentially (no parallel fetch — simpler, and devnet/testnet
  block production is slow enough that this is fine)
- One read of the node for each level, and one of its head when the index
  has reached the head it knows, within the part of the indexer in the
  reads the node gives one client (kern_explorer/reads.py)
- On RPC error, exponential backoff up to 30s, then retry; an answer that
  is refused is asked for again in the same way. When the node bounds its
  reads and says how long to wait (`Retry-After`), we wait that long
- The indexer cursor (latest_indexed_level) is persisted to the `meta`
  table, so restart resumes where it left off

Skald template detection (basic heuristic, refined in session 4):
- We pattern-match on the contract source for `contract STO...`,
  `contract QuadraticFunding...`, `contract Retroactive...`,
  `contract GenericDataOracle`, `contract DefiPriceOracle`,
  `contract SchemaMarketplaceEntry`, etc.
- Detected template name lets the web app organize contracts by
  vertical (compliance / public goods / oracle)
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sqlite3
import time
from typing import Any, Optional

from .client import ROUND_MAX, KernRpcClient, KernRpcError, is_address, is_hash, is_level, is_network
from .db import (
    get_block,
    get_meta,
    init_schema,
    latest_indexed_level,
    open_db,
    set_meta,
    transaction,
    upsert_account,
)
from .reads import INDEXER_READS_MAX, NODE_WINDOW_S, ReadBudget


logger = logging.getLogger("heimdall.indexer")


# Detection patterns for the known Skald templates shipped with v1.1-rc.
# These let us classify contracts as they're originated, so the explorer
# can group them by vertical on the dashboards.
TEMPLATE_PATTERNS = [
    ("sto-startup-equity",     re.compile(r"contract\s+StoStartupEquity\b")),
    ("sto-institutional-fund", re.compile(r"contract\s+StoInstitutionalFund\b")),
    ("sto-real-estate",        re.compile(r"contract\s+StoRealEstate\b")),
    ("quadratic-funding",      re.compile(r"contract\s+QuadraticFundingProject\b")),
    ("retroactive-pgf",        re.compile(r"contract\s+RetroactivePgfNomination\b")),
    ("generic-data-oracle",    re.compile(r"contract\s+GenericDataOracle\b")),
    ("defi-price-oracle",      re.compile(r"contract\s+DefiPriceOracle\b")),
    ("schema-marketplace",     re.compile(r"contract\s+SchemaMarketplaceEntry\b")),
    ("vault-example",          re.compile(r"contract\s+Vault\b")),
    ("counter-example",        re.compile(r"contract\s+Counter\b")),
]


def detect_template(source: Optional[str]) -> Optional[str]:
    """Return the canonical template name for a contract source, or None."""
    if not source:
        return None
    for name, pattern in TEMPLATE_PATTERNS:
        if pattern.search(source):
            return name
    return None


def compute_vertical_summary(template: Optional[str], storage: Any) -> Optional[dict]:
    """Derive a per-vertical compliance/health summary from a contract's storage.

    This is a HEURISTIC at the indexer layer: we inspect well-known fields
    in the storage dict and compute summary flags so the dashboards can
    display them without re-implementing the view functions. The real
    compliance is enforced by the Skald invariants at the chain layer;
    this is for surfacing, not validation.

    Each template's storage shape is documented in its .skald file. We
    read fields conservatively — missing fields just yield None values
    in the summary.
    """
    if not isinstance(storage, dict):
        return None

    if template in ("sto-startup-equity", "sto-institutional-fund"):
        # Prospectus Regulation Art. 3: white paper must be registered before any issuance
        whitepaper = storage.get("whitepaper_registered", False)
        issued = int(storage.get("total_supply_issued", 0) or 0)
        cap = int(storage.get("total_supply_cap", 0) or 0)
        paused = storage.get("trading_paused", False)
        summary = {
            "kind": template,
            "compliant": bool(whitepaper or issued == 0),
            "whitepaper_registered": bool(whitepaper),
            "total_supply_issued": issued,
            "total_supply_cap": cap,
            "supply_utilization_pct": round(issued * 100 / cap, 2) if cap else 0.0,
            "trading_paused": bool(paused),
        }
        # AIFMD specifics for institutional fund
        if template == "sto-institutional-fund":
            depositary = storage.get("depositary", "")
            aifm = storage.get("aifm", "")
            nav = int(storage.get("latest_nav_per_share_mukrn", 0) or 0)
            nav_level = int(storage.get("nav_published_at_level", 0) or 0)
            summary.update({
                "depositary": depositary,
                "aifm": aifm,
                "depositary_independent": bool(depositary and aifm and depositary != aifm),
                "latest_nav_per_share_mukrn": nav,
                "nav_published_at_level": nav_level,
            })
        return summary

    if template == "sto-real-estate":
        title_notary = storage.get("title_attestation_notary", "")
        rental_received = int(storage.get("rental_income_received_mukrn", 0) or 0)
        rental_distributed = int(storage.get("rental_income_distributed_mukrn", 0) or 0)
        secondary_paused = storage.get("secondary_market_paused", False)
        return {
            "kind": template,
            "anti_ponzi_invariant_ok": rental_distributed <= rental_received,
            "title_attested": bool(title_notary),
            "title_attestation_notary": title_notary,
            "rental_income_received_mukrn": rental_received,
            "rental_income_distributed_mukrn": rental_distributed,
            "rental_distribution_utilization_pct":
                round(rental_distributed * 100 / rental_received, 2) if rental_received else 0.0,
            "secondary_market_paused": bool(secondary_paused),
        }

    if template == "quadratic-funding":
        contributors = int(storage.get("contributors_count", 0) or 0)
        sum_sqrt = int(storage.get("sum_of_sqrt_contributions", 0) or 0)
        total_received = int(storage.get("total_received_mukrn", 0) or 0)
        round_end = int(storage.get("round_end_level", 0) or 0)
        approved = storage.get("admin_approved", False)
        return {
            "kind": template,
            "contributors_count": contributors,
            "sum_of_sqrt_contributions": sum_sqrt,
            "total_received_mukrn": total_received,
            # QF matching estimate = (sum_sqrt)^2 (the formula; subject to matching pool cap)
            "matching_estimate_mukrn": sum_sqrt * sum_sqrt,
            "round_end_level": round_end,
            "admin_approved": bool(approved),
        }

    if template == "retroactive-pgf":
        score_sum = int(storage.get("score_sum", 0) or 0)
        score_count = int(storage.get("score_count", 0) or 0)
        nominated = storage.get("nominated_by", "")
        executed = storage.get("payout_executed", False)
        return {
            "kind": template,
            "average_score": round(score_sum / score_count, 2) if score_count else 0.0,
            "score_count": score_count,
            "nominated_by": nominated,
            "payout_executed": bool(executed),
        }

    if template in ("generic-data-oracle", "defi-price-oracle"):
        feeders = storage.get("feeders", []) or []
        latest_value = int(storage.get("latest_aggregated_value", 0) or 0)
        latest_level = int(storage.get("latest_aggregation_level", 0) or 0)
        circuit_tripped = storage.get("circuit_breaker_tripped", False)
        anomaly_count = int(storage.get("anomaly_count", 0) or 0)
        heartbeat = int(storage.get("heartbeat_levels", 0) or 0)
        summary = {
            "kind": template,
            "feeder_count": len(feeders) if isinstance(feeders, list) else 0,
            "latest_value": latest_value,
            "latest_aggregation_level": latest_level,
            "circuit_breaker_tripped": bool(circuit_tripped),
            "anomaly_count": anomaly_count,
            "heartbeat_levels": heartbeat,
        }
        if template == "defi-price-oracle":
            base = storage.get("base_asset", "")
            quote = storage.get("quote_asset", "")
            decimals = int(storage.get("decimals", 0) or 0)
            summary.update({
                "base_asset": base,
                "quote_asset": quote,
                "decimals": decimals,
                "human_price": (latest_value / (10 ** decimals)) if decimals else latest_value,
            })
        return summary

    if template == "schema-marketplace":
        return {
            "kind": template,
            "schema_id": storage.get("schema_id", ""),
            "issuer": storage.get("recognized_issuer", ""),
            "minimum_bond_mukrn": int(storage.get("minimum_bond_mukrn", 0) or 0),
            "is_active": bool(storage.get("is_active", False)),
        }

    return None


# The fields each kind of transaction has besides those of every transaction, in the order of the table of
# kinds of kern/schemas.py (docs/api-stability.md, section 9.5). The explorer imports nothing of the node: the
# table is written here, and tests/test_heimdall_indexer_v1.py holds it equal to the one of the node.
KINDS: dict[str, tuple[str, ...]] = {
    "transfer": ("recipient", "amount"),
    "originate": ("code", "initial_storage"),
    "call": ("recipient", "amount", "entry", "params"),
    "governance_propose": ("params",),
    "governance_vote": ("params",),
    "release_payment": ("params",),
    "cancel_payment": ("params",),
    "slash_equivocation": ("params",),
    "slash_consensus_equivocation": ("params",),
    "delegate_stake": ("amount", "params"),
    "undelegate_stake": (),
    "attest": ("amount", "params"),
    "revoke_attestation": ("params",),
    "slash_attestation_equivocation": ("params",),
    "rotate_key": ("params",),
}

# What the fields of the kinds hold, as the indexer reads them: an address, a whole number, a text, an object.
_FIELD_CHECKS = {
    "recipient": (is_address, "an address"),
    "amount": (is_level, "a whole number from 0 to 2^63 - 1"),
    "entry": (lambda value: isinstance(value, str), "a text"),
    "code": (lambda value: isinstance(value, str), "a text"),
    "params": (lambda value: isinstance(value, dict), "an object"),
    "initial_storage": (lambda value: isinstance(value, dict), "an object"),
}

# The first wait after an error, and the longest.
BACKOFF_FIRST_S = 1.0
BACKOFF_MOST_S = 30.0


class InvalidAnswer(ValueError):
    """An answer of the node that is not what structure version 1 makes
    it: for a level, a final block of that level, or the genesis at level
    0. Nothing of it is written."""

    def __init__(self, level: Optional[int], detail: str) -> None:
        where = "its head" if level is None else f"level {level}"
        what = "a head" if level is None else "a block"
        super().__init__(f"the answer of the node for {where} is not {what} of structure version 1: {detail}")
        self.level = level


class AnotherNetwork(ValueError):
    """A node of another network than the one the index holds: nothing of
    it is written."""


def read_block(level: int, answer: Any) -> dict:
    """What the indexer writes of the answer of the node for a level: the
    block, and each of its transactions with the identifier the node gives
    it, at its place. Nothing is computed, nothing is taken from elsewhere:
    raises InvalidAnswer on an answer that is not a final block of that
    level (section 9.7), or at level 0 the genesis (section 9.15)."""
    if not isinstance(answer, dict):
        raise InvalidAnswer(level, "not an object")
    if not is_hash(answer.get("hash")):
        raise InvalidAnswer(level, "its hash is not 96 hexadecimal digits")
    if level == 0:
        # The block of level 0 is computed from the genesis, and is given as the genesis.
        if "block" in answer or not is_level(answer.get("timestamp")) or not isinstance(answer.get("state"), dict) \
                or not is_network(answer.get("network_id")):
            raise InvalidAnswer(level, "not a genesis")
        return {"level": 0, "network_id": answer["network_id"], "hash": answer["hash"], "parent_hash": None,
                "timestamp": answer["timestamp"], "proposer": None, "payload_round": None, "state_root": None,
                "certificate_round": None, "certificate_signatures": None, "transactions": []}
    block, certificate = answer.get("block"), answer.get("certificate")
    if not isinstance(block, dict) or not isinstance(certificate, dict):
        raise InvalidAnswer(level, "no final block, a block and its certificate")
    header, transactions = block.get("header"), block.get("transactions")
    if not isinstance(header, dict) or not isinstance(transactions, list):
        raise InvalidAnswer(level, "a block without its header or its list of transactions")
    if not is_level(header.get("level")) or header["level"] != level:
        raise InvalidAnswer(level, f"the header of another level, {header.get('level')!r}")
    if not is_hash(header.get("parent_hash")) or not is_hash(header.get("state_root")):
        raise InvalidAnswer(level, "a header whose hashes are not 96 hexadecimal digits")
    if not is_level(header.get("timestamp")) or not is_level(header.get("payload_round"), ROUND_MAX):
        raise InvalidAnswer(level, "a header whose moment or round is not a whole number")
    if not is_address(header.get("proposer")):
        raise InvalidAnswer(level, "a header whose proposer is not an address")
    signatures = certificate.get("signatures")
    if (certificate.get("block_hash") != answer["hash"] or not is_level(certificate.get("round"), ROUND_MAX)
            or not isinstance(signatures, dict) or not signatures):
        raise InvalidAnswer(level, "a certificate that is not the certificate of the hash of the block")
    identifiers = answer.get("transaction_ids")
    if not isinstance(identifiers, list) or len(identifiers) != len(transactions):
        raise InvalidAnswer(level, "not one identifier for each of its transactions, from the node")
    for position, identifier in enumerate(identifiers):
        if not is_hash(identifier):
            raise InvalidAnswer(level, f"the identifier of transaction {position} is not 96 hexadecimal digits")
    if len(set(identifiers)) != len(identifiers):
        raise InvalidAnswer(level, "two of its transactions under one identifier")
    read = [_read_transaction(level, position, tx) for position, tx in enumerate(transactions)]
    return {"level": level, "hash": answer["hash"], "parent_hash": header["parent_hash"],
            "timestamp": header["timestamp"], "proposer": header["proposer"],
            "payload_round": header["payload_round"], "state_root": header["state_root"],
            "certificate_round": certificate["round"], "certificate_signatures": len(signatures),
            "transactions": list(zip(identifiers, read))}


def _read_transaction(level: int, position: int, tx: Any) -> dict:
    """What the indexer writes of one transaction (section 9.5): the fields
    of every transaction it keeps, and those of its kind."""
    if not isinstance(tx, dict):
        raise InvalidAnswer(level, f"transaction {position} is not an object")
    kind = tx.get("kind")
    if not isinstance(kind, str) or kind not in KINDS:
        named = kind[:64] if isinstance(kind, str) else kind
        raise InvalidAnswer(level, f"transaction {position} is of no kind of the table of kinds: {named!r}")
    if not is_address(tx.get("sender")):
        raise InvalidAnswer(level, f"transaction {position} has a sender that is not an address")
    for name in ("nonce", "fee", "gas_limit"):
        if not is_level(tx.get(name)):
            raise InvalidAnswer(level, f"the {name} of transaction {position} is not a whole number")
    fields = KINDS[kind]
    for name in fields:
        check, what = _FIELD_CHECKS[name]
        if name not in tx or not check(tx[name]):
            raise InvalidAnswer(level, f"transaction {position}, a {kind}, has no {name} that is {what}")
    return {"kind": kind, "sender": tx["sender"], "nonce": tx["nonce"], "fee": tx["fee"],
            "gas_limit": tx["gas_limit"], **{name: tx.get(name) if name in fields else None for name in _FIELD_CHECKS}}


class Indexer:
    """Polling-based chain follower."""

    def __init__(self, db_path: str, rpc_base_url: str,
                 poll_interval_s: float = 1.0) -> None:
        self.db_path = db_path
        self.rpc_base_url = rpc_base_url
        self.poll_interval_s = poll_interval_s
        self._stop = asyncio.Event()
        self._network_checked = False
        self._head_level = -1                       # the head of the node, as it last gave it; -1 before
        self._budget = ReadBudget(INDEXER_READS_MAX, NODE_WINDOW_S)

    async def run(self) -> None:
        """Main loop. Returns when self.stop() is called."""
        conn = open_db(self.db_path)
        init_schema(conn)
        backoff = BACKOFF_FIRST_S

        async with KernRpcClient(self.rpc_base_url) as rpc:
            while not self._stop.is_set():
                try:
                    if not await self.step(conn, rpc):
                        # Caught up — sleep briefly and re-check
                        await asyncio.sleep(self.poll_interval_s)
                    backoff = BACKOFF_FIRST_S
                    continue
                except KernRpcError as e:
                    # The node may have been started again, on another network: it is asked again.
                    self._network_checked, self._head_level = False, -1
                    if e.retry_after is not None:
                        delay = min(max(e.retry_after, BACKOFF_FIRST_S), BACKOFF_MOST_S)
                        logger.warning("RPC error: %s (the node says to wait: %.1fs)", e, delay)
                        await asyncio.sleep(delay)
                        backoff = BACKOFF_FIRST_S
                        continue
                    logger.warning("RPC error: %s (backoff %.1fs)", e, backoff)
                except (InvalidAnswer, AnotherNetwork) as e:
                    self._network_checked, self._head_level = False, -1
                    logger.error("%s. Nothing of it is written (backoff %.1fs)", e, backoff)
                except Exception:
                    logger.exception("indexer unexpected error")
                await asyncio.sleep(backoff)
                backoff = min(backoff * 2, BACKOFF_MOST_S)
        conn.close()

    def stop(self) -> None:
        self._stop.set()

    async def step(self, conn, rpc: KernRpcClient) -> bool:
        """Indexes the level above the head of the index, when the node
        holds it: True when a level is written, False when the index holds
        the head of the node. The network of the node is compared before
        its head, and again at each look of an index that has nothing to
        write: another node may have taken its place. Raises KernRpcError,
        InvalidAnswer or AnotherNetwork, and then has written nothing."""
        if not self._network_checked:
            await self._check_network(conn, rpc)
        cursor = latest_indexed_level(conn)
        if cursor >= self._head_level:
            await self._turn()
            head = await rpc.head()
            head_level = head.get("level") if isinstance(head, dict) else None
            if not is_level(head_level):
                raise InvalidAnswer(None, "its level is not a whole number")
            self._head_level = head_level
        if cursor >= self._head_level:
            self._network_checked = False
            return False
        await self._turn()
        await self._index_block(conn, rpc, cursor + 1)
        return True

    async def _turn(self) -> None:
        """Counts one read of the node, once the part of the indexer has room for it."""
        while not self._budget.take():
            await asyncio.sleep(self._budget.free_in_s())

    async def _check_network(self, conn, rpc: KernRpcClient) -> None:
        """The network of the node, as its health gives it (note, section
        3.1), is the one the index holds, or the index holds none yet and
        notes it."""
        health = await rpc.health()
        network = health.get("network_id") if isinstance(health, dict) else None
        if not is_network(network):
            raise AnotherNetwork("the health of the node gives no identifier of a network, 64 hexadecimal digits")
        if get_meta(conn, "network_id") is None:
            set_meta(conn, "network_id", network)
        self._same_network(conn, network)
        self._network_checked = True

    def _same_network(self, conn, network: str) -> None:
        """Raises AnotherNetwork on a network that is not the one the index holds."""
        held = get_meta(conn, "network_id")
        if held != network:
            raise AnotherNetwork(f"this index holds the network {held}, and the node serves the network {network}: "
                                 "an index is rebuilt from the node, and a new network is read with a new database "
                                 "(HEIMDALL_DB)")

    # --- per-block work --------------------------------------------------

    async def _index_block(self, conn, rpc: KernRpcClient, level: int) -> None:
        """Fetch block at `level`, write its rows, advance the cursor: all
        of it in one transaction, or nothing. What says that a block is of
        the chain the index holds is its parent, and at level 0, which has
        none, the network of the genesis."""
        read = read_block(level, await rpc.block(level))
        if level == 0:
            self._same_network(conn, read["network_id"])
        else:
            below = get_block(conn, level - 1)
            if below is None or below["hash"] != read["parent_hash"]:
                raise InvalidAnswer(level, f"its parent is not the block the index holds at level {level - 1}")
        indexed_at = int(time.time())
        try:
            with transaction(conn):
                conn.execute(
                    "INSERT INTO blocks(level, hash, parent_hash, timestamp, proposer, payload_round, state_root, "
                    "certificate_round, certificate_signatures, tx_count, indexed_at) "
                    "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (level, read["hash"], read["parent_hash"], read["timestamp"], read["proposer"],
                     read["payload_round"], read["state_root"], read["certificate_round"],
                     read["certificate_signatures"], len(read["transactions"]), indexed_at),
                )
                if read["proposer"]:
                    upsert_account(
                        conn,
                        address=read["proposer"],
                        is_validator=1,
                        last_seen_level=level,
                    )
                for position, (identifier, tx) in enumerate(read["transactions"]):
                    self._index_tx(conn, identifier, position, tx, level, read["timestamp"])
                set_meta(conn, "indexer.cursor", str(level))
        except sqlite3.IntegrityError as error:
            raise InvalidAnswer(level, f"a level or an identifier the index holds already ({error})") from None

        logger.info("indexed block %d (hash=%s txs=%d)", level, read["hash"][:12], len(read["transactions"]))

    def _index_tx(self, conn, identifier: str, position: int, tx: dict, block_level: int, block_ts: int) -> None:
        """Writes one transaction under the identifier the node gives it,
        at its place in its block, and counts it for its sender and its
        recipient (light cache; chain RPC is source of truth)."""
        sender, recipient = tx["sender"], tx["recipient"]
        conn.execute(
            "INSERT INTO txs(hash, block_level, position, block_ts, kind, sender, recipient, amount, fee, nonce, "
            "gas_limit, entry, code, params_json, initial_storage_json) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                identifier, block_level, position, block_ts, tx["kind"], sender, recipient,
                tx["amount"], tx["fee"], tx["nonce"], tx["gas_limit"], tx["entry"], tx["code"],
                json.dumps(tx["params"]) if tx["params"] is not None else None,
                json.dumps(tx["initial_storage"]) if tx["initial_storage"] is not None else None,
            ),
        )
        upsert_account(
            conn, address=sender,
            last_seen_level=block_level,
            tx_count_sent=(_get_count(conn, sender, "tx_count_sent") + 1),
        )
        if recipient and recipient != sender:
            upsert_account(
                conn, address=recipient,
                last_seen_level=block_level,
                tx_count_recv=(_get_count(conn, recipient, "tx_count_recv") + 1),
            )


def _get_count(conn, address: str, col: str) -> int:
    """Return existing count for an account column, or 0 if absent."""
    if col not in ("tx_count_sent", "tx_count_recv"):
        raise ValueError(f"unsafe column: {col}")
    r = conn.execute(f"SELECT {col} AS c FROM accounts WHERE address = ?",
                     (address,)).fetchone()
    return r["c"] if r else 0
