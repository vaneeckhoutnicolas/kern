# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Tests for the Heimdall block explorer (kern_explorer package).

Covers:
- RPC client behavior on success and error
- DB schema initialization and the read helpers
- Indexer template detection + per-handler tx materialization
- Metrics rendering
- FastAPI app routes against empty DB and against seeded DB

The app is exercised with FastAPI's TestClient. The indexer is disabled
for these tests (no live node) — we seed the DB directly to test reads.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest

import chain_v1
import identities_v1
from kern_explorer import __version__ as HEIMDALL_VERSION
from kern_explorer.db import (
    get_account,
    get_block,
    get_block_by_hash,
    get_contract,
    get_meta,
    get_tx,
    init_schema,
    latest_indexed_level,
    list_contracts,
    open_db,
    recent_blocks,
    recent_txs,
    set_meta,
    stats_summary,
    transaction,
    txs_for_address,
    txs_in_block,
    upsert_account,
)
from kern_explorer.indexer import TEMPLATE_PATTERNS, detect_template
from kern_explorer.metrics import render_metrics


# ===========================================================================
# Fixtures
# ===========================================================================

@pytest.fixture
def db_path(tmp_path: Path) -> Iterator[str]:
    """Fresh SQLite DB for each test."""
    p = tmp_path / "test.sqlite"
    yield str(p)


@pytest.fixture
def empty_conn(db_path: str):
    """A connection to a freshly schema-initialized DB."""
    conn = open_db(db_path)
    init_schema(conn)
    yield conn
    conn.close()


def _hash(byte: int) -> str:
    """A hash of structure version 1, 96 hexadecimal digits: one byte 48 times."""
    return f"{byte:02x}" * 48


# Addresses and hashes of structure version 1, as the node writes them: 75 characters, 96 digits.
BAKER_A, BAKER_B = chain_v1.address("baker a"), chain_v1.address("baker b")
ALICE, BOB, GHOST = chain_v1.address("alice"), chain_v1.address("bob"), chain_v1.address("ghost")
ISSUER, DEPLOYER = chain_v1.address("issuer"), chain_v1.address("deployer")
CONTRACT_STO = chain_v1.address("the contract of an STO")
BLOCK = {level: _hash(0xB0 + level) for level in (1, 2, 3)}
TX_TRANSFER, TX_ATTEST, TX_ORIGINATE = _hash(0xA1), _hash(0xA2), _hash(0xA3)
ATTESTATION = _hash(0xAB)

TX_COLUMNS = ("INSERT INTO txs(hash, block_level, position, block_ts, kind, sender, recipient, amount, fee, nonce, "
              "gas_limit, entry, code, params_json, initial_storage_json) "
              "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")


@pytest.fixture
def seeded_conn(empty_conn):
    """A DB with sample blocks/txs/accounts/attestations for read-path tests."""
    conn = empty_conn
    now = int(time.time())
    set_meta(conn, "network_id", identities_v1.NETWORK.hex())
    with transaction(conn):
        # Three blocks, with their proposers as validators
        for level, ts, proposer, n in [(1, now - 30, BAKER_A, 0),
                                       (2, now - 20, BAKER_B, 2),
                                       (3, now - 10, BAKER_A, 1)]:
            conn.execute(
                "INSERT INTO blocks(level, hash, parent_hash, timestamp, proposer, tx_count, indexed_at) "
                "VALUES(?, ?, ?, ?, ?, ?, ?)",
                (level, BLOCK[level], BLOCK[level - 1] if level > 1 else None, ts, proposer, n, now),
            )
            upsert_account(conn, address=proposer, is_validator=1, balance=10_000_000,
                           last_seen_level=level)

        # Two transactions in block 2: a transfer and an attest
        conn.execute(TX_COLUMNS, (TX_TRANSFER, 2, 0, now - 20, "transfer", ALICE, BOB,
                                  5_000_000, 1000, 0, 10_000, None, None, None, None))
        conn.execute(TX_COLUMNS, (TX_ATTEST, 2, 1, now - 20, "attest", ISSUER, None,
                                  1_000_000, 2000, 0, 10_000, None, None,
                                  json.dumps({"schema_id": "kyc.over_18_v1", "subject": "a subject",
                                              "claim": {"verified": True}}), None))
        # One tx in block 3
        conn.execute(TX_COLUMNS, (TX_ORIGINATE, 3, 0, now - 10, "originate", DEPLOYER, None,
                                  None, 5000, 0, 10_000, None,
                                  "contract StoStartupEquity { storage { owner: address, } }", None,
                                  json.dumps({"owner": DEPLOYER})))

        # Accounts touched by the txs
        upsert_account(conn, address=ALICE, balance=20_000_000,
                       first_seen_level=2, last_seen_level=2,
                       tx_count_sent=1)
        upsert_account(conn, address=BOB, balance=5_000_000,
                       first_seen_level=2, last_seen_level=2,
                       tx_count_recv=1)
        upsert_account(conn, address=ISSUER, balance=999_000_000,
                       first_seen_level=2, last_seen_level=2,
                       tx_count_sent=1)
        upsert_account(conn, address=DEPLOYER, balance=50_000_000,
                       first_seen_level=3, last_seen_level=3,
                       tx_count_sent=1)
        upsert_account(conn, address=CONTRACT_STO, is_contract=1,
                       first_seen_level=3, last_seen_level=3)

        # A contract with detected template
        conn.execute(
            "INSERT INTO contracts(address, code, storage_json, skald_template, "
            "originated_at_level, originated_by, last_refreshed_at_level) "
            "VALUES(?, ?, ?, ?, ?, ?, ?)",
            (CONTRACT_STO,
             "contract StoStartupEquity { storage { owner: address, } }",
             json.dumps({"owner": DEPLOYER}),
             "sto-startup-equity", 3, DEPLOYER, 3),
        )

        # An attestation matching TX_ATTEST
        conn.execute(
            "INSERT INTO attestations(attestation_id, issuer, schema_id, subject, "
            "claim_json, bond, issued_at_level, issued_at_ts, is_zk) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (ATTESTATION, ISSUER, "kyc.over_18_v1", "a subject",
             json.dumps({"verified": True}), 1_000_000, 2, now - 20, 0),
        )

        # A slashing event
        conn.execute(
            "INSERT INTO slashings(tx_hash, block_level, block_ts, issuer, schema_id, "
            "subject, whistleblower, slashed_amount, whistleblower_reward, burned_amount, "
            "refunded_to_issuer) "
            "VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("tx_slash_1", 3, now - 10, "kn1bad_oracle", "energy.grid_freq_v1",
             "elia", "kn1whistleblower", 300_000, 30_000, 270_000, 700_000),
        )
    return conn


@pytest.fixture
def app_client(db_path: str, monkeypatch):
    """A FastAPI TestClient with indexer disabled, pointed at db_path, and
    at a node that does not answer: a port of 127.0.0.1 that the fixture
    holds, where nothing listens."""
    from fastapi.testclient import TestClient
    os.environ["HEIMDALL_DB"] = db_path
    os.environ["HEIMDALL_INDEXER"] = "0"
    held = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    held.bind(("127.0.0.1", 0))
    monkeypatch.setenv("KERN_RPC", f"http://127.0.0.1:{held.getsockname()[1]}")
    # Reload the app module so it picks up the env
    import importlib
    import kern_explorer.app as app_module
    importlib.reload(app_module)
    try:
        with TestClient(app_module.app) as client:
            yield client
    finally:
        held.close()


# ===========================================================================
# DB layer tests
# ===========================================================================

class TestDB:
    def test_init_schema_idempotent(self, db_path):
        conn = open_db(db_path)
        init_schema(conn)
        init_schema(conn)  # second call must not raise
        # All expected tables exist
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
        names = {r["name"] for r in rows}
        for expected in ("meta", "blocks", "txs", "accounts", "contracts",
                         "attestations", "slashings"):
            assert expected in names

    def test_meta_get_set(self, empty_conn):
        assert get_meta(empty_conn, "missing") is None
        set_meta(empty_conn, "indexer.cursor", "42")
        assert get_meta(empty_conn, "indexer.cursor") == "42"
        set_meta(empty_conn, "indexer.cursor", "99")
        assert get_meta(empty_conn, "indexer.cursor") == "99"

    def test_latest_indexed_level_empty(self, empty_conn):
        assert latest_indexed_level(empty_conn) == -1

    def test_recent_blocks_empty(self, empty_conn):
        assert recent_blocks(empty_conn) == []

    def test_recent_blocks_seeded(self, seeded_conn):
        blocks = recent_blocks(seeded_conn, limit=10)
        assert len(blocks) == 3
        assert blocks[0]["level"] == 3
        assert blocks[-1]["level"] == 1

    def test_get_block(self, seeded_conn):
        b = get_block(seeded_conn, 2)
        assert b is not None
        assert b["hash"] == BLOCK[2]
        assert b["proposer"] == BAKER_B

    def test_get_block_by_hash(self, seeded_conn):
        b = get_block_by_hash(seeded_conn, BLOCK[2])
        assert b is not None and b["level"] == 2

    def test_txs_in_block(self, seeded_conn):
        rows = txs_in_block(seeded_conn, 2)
        assert len(rows) == 2

    def test_recent_txs_filter_by_kind(self, seeded_conn):
        rows = recent_txs(seeded_conn, kind="attest")
        assert len(rows) == 1
        assert rows[0]["kind"] == "attest"

    def test_get_tx_decodes_json(self, seeded_conn):
        tx = get_tx(seeded_conn, TX_ATTEST)
        assert tx is not None
        # params_json field still present; decoded "params" added alongside
        assert tx.get("params") is not None
        assert tx["params"]["schema_id"] == "kyc.over_18_v1"

    def test_account_helpers(self, seeded_conn):
        a = get_account(seeded_conn, ALICE)
        assert a is not None and a["balance"] == 20_000_000
        assert a["tx_count_sent"] == 1
        assert get_account(seeded_conn, GHOST) is None

    def test_txs_for_address_both_sides(self, seeded_conn):
        sent = txs_for_address(seeded_conn, ALICE)
        assert len(sent) == 1 and sent[0]["hash"] == TX_TRANSFER
        recv = txs_for_address(seeded_conn, BOB)
        assert len(recv) == 1

    def test_list_contracts_with_template_filter(self, seeded_conn):
        all_c = list_contracts(seeded_conn)
        assert len(all_c) == 1
        sto = list_contracts(seeded_conn, template="sto-startup-equity")
        assert len(sto) == 1
        none = list_contracts(seeded_conn, template="quadratic-funding")
        assert len(none) == 0

    def test_get_contract_decodes_storage(self, seeded_conn):
        c = get_contract(seeded_conn, CONTRACT_STO)
        assert c is not None
        assert c["storage"]["owner"] == DEPLOYER

    def test_stats_summary(self, seeded_conn):
        s = stats_summary(seeded_conn)
        assert s == {"n_blocks": 3, "n_txs": 3, "n_proposers_senders_recipients": 7, "n_proposers": 2}


# ===========================================================================
# Indexer template detection
# ===========================================================================

class TestTemplateDetection:
    def test_none_for_missing_source(self):
        assert detect_template(None) is None
        assert detect_template("") is None

    def test_none_for_unknown(self):
        assert detect_template("contract Random { }") is None

    @pytest.mark.parametrize("name,source", [
        ("sto-startup-equity",     "contract StoStartupEquity { storage { } }"),
        ("sto-institutional-fund", "contract StoInstitutionalFund { }"),
        ("sto-real-estate",        "contract StoRealEstate { }"),
        ("quadratic-funding",      "contract QuadraticFundingProject { }"),
        ("retroactive-pgf",        "contract RetroactivePgfNomination { }"),
        ("generic-data-oracle",    "contract GenericDataOracle { }"),
        ("defi-price-oracle",      "contract DefiPriceOracle { }"),
        ("schema-marketplace",     "contract SchemaMarketplaceEntry { }"),
        ("vault-example",          "contract Vault { }"),
        ("counter-example",        "contract Counter { }"),
    ])
    def test_each_known_template(self, name, source):
        assert detect_template(source) == name

    def test_pattern_list_covers_all_skald_examples(self):
        # We need a detection pattern per known shipped example
        names = {p[0] for p in TEMPLATE_PATTERNS}
        for required in ("sto-startup-equity", "quadratic-funding", "generic-data-oracle"):
            assert required in names


# ===========================================================================
# Metrics rendering
# ===========================================================================

class TestMetrics:
    def test_render_empty_db(self, db_path):
        # Empty schema must still render valid Prometheus text
        conn = open_db(db_path)
        init_schema(conn)
        conn.close()
        body = render_metrics(db_path)
        assert "kern_chain_head_level 0" in body
        assert "kern_indexed_transactions_total 0" in body
        # Help and type lines present
        assert "# HELP kern_chain_head_level" in body
        assert "# TYPE kern_chain_head_level gauge" in body

    def test_render_seeded(self, seeded_conn, db_path):
        body = render_metrics(db_path)
        assert "kern_chain_head_level 3" in body
        assert "kern_indexed_transactions_total 3" in body
        assert "kern_indexed_accounts_total 7" in body and "kern_validators_count 2" in body
        # Per-kind breakdown is present
        assert 'kern_indexed_transactions_by_kind_total{kind="attest"} 1' in body
        # Rows of the tables of contracts, attestations and slashings are not counted
        assert not [name for name in ("contracts", "attestation", "slash", "sto_", "oracle", "pgf") if name in body]

    def test_label_escaping(self, db_path):
        conn = open_db(db_path)
        init_schema(conn)
        # A kind that holds a quote, which the indexer refuses to write
        conn.execute("INSERT INTO blocks(level, hash, timestamp, tx_count, indexed_at) VALUES(1, ?, 0, 1, 0)",
                     (BLOCK[1],))
        conn.execute(TX_COLUMNS, (TX_TRANSFER, 1, 0, 0, 'evil"kind', ALICE, BOB, 1, 1000, 0, 10_000, None, None,
                                  None, None))
        conn.commit()
        conn.close()
        body = render_metrics(db_path)
        # Should escape the quote, not break the format
        assert 'evil\\"kind' in body


# ===========================================================================
# FastAPI app routes
# ===========================================================================

@pytest.mark.parametrize("mukrn, krn", [
    (0, "0"), (1, "0.000001"), (999_999, "0.999999"), (1_000_000, "1"), (1_500_000, "1.5"), (10_000_000, "10"),
    (100_000_010, "100.00001"), (2**53 - 1, "9007199254.740991"), (2**53 + 1, "9007199254.740993"),
    (2**63 - 1, "9223372036854.775807"), (2**63 - 2, "9223372036854.775806"), (10**18, "1000000000000")])
def test_an_amount_in_krn_is_exact_to_the_last_mukrn(mukrn, krn):
    from kern_explorer.app import _amount_krn
    assert _amount_krn(mukrn) == krn


class TestAppEmpty:
    """Routes must return 200 even against an empty DB."""

    @pytest.mark.parametrize("path", [
        "/", "/blocks", "/txs", "/validators", "/contracts",
        "/attestations", "/governance", "/search?q=", "/search?q=42",
        "/health", "/metrics",
        "/api/stats", "/api/blocks", "/api/txs",
    ])
    def test_route_returns_200(self, app_client, path):
        r = app_client.get(path)
        # /governance hits the live RPC; if unreachable it should still return 200 with an error in the body
        assert r.status_code == 200, f"{path} returned {r.status_code}"


class TestAppSeeded:
    """Routes return correct data when the DB is seeded."""

    def test_home_shows_stats(self, app_client, seeded_conn):
        # seeded_conn already wrote to the same db_path as app_client uses
        r = app_client.get("/")
        assert r.status_code == 200
        body = r.text
        # The home page should mention numbers from the seed
        assert "Recent blocks" in body
        assert "Recent transactions" in body

    def test_block_detail_renders(self, app_client, seeded_conn):
        r = app_client.get("/block/2")
        assert r.status_code == 200
        assert BLOCK[2] in r.text

    def test_block_404(self, app_client, seeded_conn):
        r = app_client.get("/block/999")
        assert r.status_code == 404

    @pytest.mark.parametrize("level", ["9223372036854775808", "99999999999999999999", "-99999999999999999999",
                                       "9223372036854775807", "-1"])
    def test_a_level_the_index_cannot_hold_is_not_found(self, app_client, seeded_conn, level):
        for path in (f"/block/{level}", f"/api/block/{level}"):
            assert app_client.get(path).status_code == 404, path

    @pytest.mark.parametrize("page", ["9223372036854775807", "9223372036854775808", "99999999999999999999", "4"])
    def test_a_page_beyond_the_last_holds_nothing_and_does_not_say_the_index_is_empty(self, app_client, seeded_conn,
                                                                                      page):
        for path in (f"/blocks?page={page}&per_page=200", f"/txs?page={page}&per_page=200",
                     f"/txs?kind=attest&page={page}&per_page=200"):
            r = app_client.get(path)
            assert r.status_code == 200 and "indexed yet" not in r.text and "on this page" in r.text, path
            assert 'title="' + BLOCK[1] not in r.text and TX_ATTEST not in r.text, path

    def test_tx_detail_renders(self, app_client, seeded_conn):
        r = app_client.get(f"/tx/{TX_ATTEST}")
        assert r.status_code == 200
        assert "kyc.over_18_v1" in r.text

    def test_tx_404(self, app_client, seeded_conn):
        r = app_client.get("/tx/nonexistent")
        assert r.status_code == 404

    def test_account_detail(self, app_client, seeded_conn):
        r = app_client.get(f"/account/{ALICE}")
        assert r.status_code == 200
        assert ALICE in r.text

    def test_the_rows_of_contracts_and_attestations_are_on_no_page(self, app_client, seeded_conn):
        """The tables of contracts, attestations and slashings hold a row
        each here, which the indexer never writes: no page shows it, and
        no route gives it."""
        for path in ("/", "/contracts", f"/contract/{CONTRACT_STO}", "/attestations", f"/attestation/{ATTESTATION}",
                     "/schema/kyc.over_18_v1", "/sto-dashboard"):
            page = app_client.get(path)
            assert page.status_code == 200 and "Heimdall keeps no contracts" in page.text, path
            for row in (CONTRACT_STO, ATTESTATION, "StoStartupEquity", "kyc.over_18_v1", "kn1bad_oracle"):
                assert row not in page.text, (path, row)
        for path in ("/api/contracts", "/api/attestations", f"/api/attestation/{ATTESTATION}", "/api/schemas",
                     "/api/slashings"):
            assert app_client.get(path).status_code == 501, path

    def test_search_by_level(self, app_client, seeded_conn):
        r = app_client.get("/search?q=2")
        assert r.status_code == 200
        assert "/block/2" in r.text

    def test_search_by_address(self, app_client, seeded_conn):
        r = app_client.get(f"/search?q={ALICE}")
        assert r.status_code == 200
        assert f"/account/{ALICE}" in r.text

    def test_search_by_tx_hash(self, app_client, seeded_conn):
        r = app_client.get(f"/search?q={TX_ATTEST}")
        assert r.status_code == 200
        assert f"/tx/{TX_ATTEST}" in r.text

    def test_search_by_attestation_id(self, app_client, seeded_conn):
        r = app_client.get(f"/search?q={ATTESTATION}")
        assert r.status_code == 200 and "The identifiers of attestations are not kept." in r.text
        assert "/attestation" not in r.text

    def test_tx_detail_shows_what_a_transaction_of_structure_version_1_carries(self, app_client, seeded_conn):
        """A transaction carries its kind, its sender, its fee, its nonce
        and its gas limit, and the fields of its kind; it is at a place in
        its block. Nothing of the node says whether its operation failed."""
        r = app_client.get(f"/tx/{TX_ATTEST}")
        assert r.status_code == 200
        for shown in (TX_ATTEST, ISSUER, "Position", "Gas limit", "10000", "2000 mukrn", "kyc.over_18_v1"):
            assert shown in r.text, shown
        for gone in ("SUCCESS", "FAILED", "Gas used", "Handler result", "Error"):
            assert gone not in r.text, gone
        r = app_client.get(f"/tx/{TX_ORIGINATE}")
        assert r.status_code == 200
        assert "contract StoStartupEquity" in r.text and "Initial storage" in r.text and DEPLOYER in r.text
        assert "Amount" not in r.text

    def test_block_detail_names_its_proposer_and_its_certificate(self, app_client, seeded_conn):
        conn = seeded_conn
        conn.execute("UPDATE blocks SET payload_round = 0, state_root = ?, certificate_round = 1, "
                     "certificate_signatures = 3 WHERE level = 2", (_hash(0x5E),))
        r = app_client.get("/block/2")
        assert r.status_code == 200
        for shown in ("Proposer", BAKER_B, "State root", _hash(0x5E), "round 1", "3 signatures", TX_TRANSFER,
                      TX_ATTEST):
            assert shown in r.text, shown
        assert "Baker" not in r.text
        assert r.text.index(TX_TRANSFER) < r.text.index(TX_ATTEST)          # in the order of the block

    def test_the_kinds_to_filter_by_are_the_fifteen_of_structure_version_1(self, app_client, seeded_conn):
        from kern import schemas
        r = app_client.get("/txs")
        assert r.status_code == 200
        for kind in schemas.KINDS:
            assert f'href="/txs?kind={kind}"' in r.text, kind
        assert r.text.count('href="/txs?kind=') == 15

    def test_blocks_and_home_name_the_proposer(self, app_client, seeded_conn):
        for path in ("/", "/blocks"):
            r = app_client.get(path)
            assert r.status_code == 200
            assert "Proposer" in r.text and BAKER_A in r.text and "Baker" not in r.text, path

    @pytest.mark.parametrize("query", ["\u00b2", "1" * 20, "9" * 5000, "ab" * 32, "kn1alice"])
    def test_search_reads_only_the_forms_of_structure_version_1(self, app_client, seeded_conn, query):
        r = app_client.get("/search", params={"q": query})
        assert r.status_code == 200
        assert "Nothing in the index matches." in r.text

    def test_health_names_the_network_of_the_index(self, app_client, seeded_conn):
        set_meta(seeded_conn, "network_id", "77" * 32)
        assert app_client.get("/health").json()["network_id"] == "77" * 32

    def test_metrics_format(self, app_client, seeded_conn):
        r = app_client.get("/metrics")
        assert r.status_code == 200
        assert "kern_chain_head_level 3" in r.text
        assert r.headers["content-type"].startswith("text/plain")


class TestAppJsonApi:
    def test_api_stats_returns_json(self, app_client, seeded_conn):
        r = app_client.get("/api/stats")
        assert r.status_code == 200
        data = r.json()
        assert "n_blocks" in data and data["n_blocks"] == 3

    def test_api_block_includes_txs(self, app_client, seeded_conn):
        r = app_client.get("/api/block/2")
        assert r.status_code == 200
        data = r.json()
        assert data["level"] == 2
        assert "transactions" in data and len(data["transactions"]) == 2

    def test_api_block_404(self, app_client, seeded_conn):
        assert app_client.get("/api/block/999").status_code == 404

    def test_api_txs_filter(self, app_client, seeded_conn):
        r = app_client.get("/api/txs?kind=attest")
        assert r.status_code == 200
        rows = r.json()
        assert all(t["kind"] == "attest" for t in rows)

    def test_api_account(self, app_client, seeded_conn):
        r = app_client.get(f"/api/account/{ALICE}")
        assert r.status_code == 200
        assert r.json()["tx_count_sent"] == 1

    def test_an_account_shows_no_balance_and_no_nonce_when_the_node_gives_none(self, app_client, seeded_conn):
        """The balance and the nonce of an account are those the node gives:
        when it gives none, the pages show none, say why, and do not show
        the columns of the index, which the indexer does not write."""
        page = app_client.get(f"/account/{ALICE}")
        assert page.status_code == 200 and ALICE in page.text
        assert "20 KRN" not in page.text and "the node cannot be reached" in page.text
        given = app_client.get(f"/api/account/{ALICE}").json()
        assert (given["balance"], given["nonce"], given["tx_count_sent"]) == (None, None, 1)
        assert "Balance \u2014" in app_client.get(f"/search?q={ALICE}").text

    def test_the_validators_are_none_when_the_node_gives_none(self, app_client, seeded_conn):
        """The page of the validators shows those of the node, and not the
        proposers the index has seen, whose number is another."""
        page = app_client.get("/validators")
        assert page.status_code == 200 and "the node cannot be reached" in page.text
        assert BAKER_A not in page.text and BAKER_B not in page.text
        refused = app_client.get("/api/validators")
        assert refused.status_code == 503 and "the node cannot be reached" in refused.json()["detail"]

    def test_health_reports_versions(self, app_client, seeded_conn):
        r = app_client.get("/health")
        assert r.status_code == 200
        data = r.json()
        assert data["heimdall_version"] == HEIMDALL_VERSION
        assert "node_reachable" in data
        assert "indexed_head_level" in data
