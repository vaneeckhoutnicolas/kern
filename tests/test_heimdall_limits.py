# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What the pages of Heimdall say, and what they leave to the node.

For a block, the interface of the node gives the block and the identifier
of each of its transactions, and no outcome of their operations
(docs/api-stability.md, section 9.16): a transaction whose operation fails
stays in its block, as one whose operation succeeds. The explorer shows
the transactions as they are signed. So:

- a page that shows an amount says that it is the one the transaction asks
  for, whether it moved or not;
- what counts the transactions that name an account says that it counts
  them whether their operation succeeded or not;
- the code and the storage of an origination are said to be those the
  transaction carries;
- contracts, attestations and slashings, which exist only when an operation
  succeeded, are not kept: their pages and their routes say so, no figure
  counts them, no metric exports them, and no dashboard and no alert reads
  one.

The chain of these tests holds a transfer that fails, a contract called
with success and an attestation, and is served by the interface of a node
in this process."""

from __future__ import annotations

import asyncio
import json
import re
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

import chain_v1
import explorer_v1
import identities_v1
import node_v1
from kern import keys, schemas, transition
from kern.rpc import build_app
from kern_explorer.db import open_db

NETWORK = identities_v1.NETWORK
EXPLORER = Path(__file__).resolve().parent.parent / "kern_explorer"
TARGET = chain_v1.address("whom a transfer names")
ASKED = 2**63 - 1
ASKED_KRN = "9223372036854.775807 KRN"
COUNTER = "contract Counter { storage { n: int, } entry bump() { n = n + 1; } }"

AMOUNTS = ("The node does not say whether the operation of a transaction succeeded: an amount is the one the "
           "transaction asks for, whether it moved or not.")
OUTCOME = "The node does not say whether the operation of this transaction succeeded."
AMOUNT = "The amount is the one the transaction asks for, whether it moved or not."
CARRIED = "The code and the initial storage are those the transaction carries, whether the contract exists or not."
NAMING = ("Txs naming it counts the transactions of others that name this account as their recipient, whether their "
          "operation succeeded or not.")
NOT_KEPT = ("Heimdall keeps no contracts, no attestations and no slashings on a network of structure version 1: the "
            "answer of the node for a block does not say whether the operation of a transaction succeeded, nor what "
            "it creates.")


class Told:
    """A chain of two blocks: in the first, an origination, an attestation
    and a transfer of more than its sender holds; in the second, a call of
    the contract."""

    def __init__(self, directory: Path) -> None:
        sender = node_v1.validators(4)[0]
        self.sender = sender.address

        def blocks(state: dict) -> list:
            nonce = state["nonces"].get(sender.address, 0)
            if state["level"] > 0:
                return [chain_v1.sent(sender, "call", nonce, recipient=self.contract, amount=0, entry="bump",
                                      params={})]
            originate = chain_v1.sent(sender, "originate", nonce, code=COUNTER, initial_storage={"n": 0})
            attest = chain_v1.sent(sender, "attest", nonce + 1, amount=1_000, params={
                "schema_id": "kyc.over_18_v1", "subject": "a subject", "claim": {"verified": True}})
            transfer = chain_v1.sent(sender, "transfer", nonce + 2, recipient=TARGET, amount=ASKED)
            self.originate, self.attest, self.transfer = (
                schemas.transaction_id(NETWORK, tx).hex() for tx in (originate, attest, transfer))
            self.contract = keys.contract_address(NETWORK, bytes.fromhex(self.originate))
            self.attestation = schemas.attestation_id(NETWORK, attest).hex()
            return [originate, attest, transfer]
        self.built = node_v1.stored(directory, 2, count=4, transactions=blocks)
        self.built.directory = directory
        self.node = explorer_v1.node(self.built)

    def pages(self, explorer: Any, *paths: str) -> list:
        """The answers of the explorer, once it has indexed the chain."""
        async def go(url: str) -> list:
            await explorer_v1.indexed(explorer, url)
            return await explorer_v1.pages(explorer, url, *paths)
        return explorer_v1.serve(build_app(self.node), go)


explorer = pytest.fixture(explorer_v1.loaded)


@pytest.fixture(scope="module")
def told(tmp_path_factory):
    chain = Told(tmp_path_factory.mktemp("told"))
    yield chain
    chain.built.storage.close()


def test_the_chain_of_these_tests_is_the_one_they_name(told):
    """The transfer fails and the rest succeeds: the target holds nothing,
    the contract and the attestation exist."""
    first = told.built.links[0]
    assert transition.apply(NETWORK, first["state"], first["block"])["failed"] == [2]
    state = told.node.chain.state
    assert state["balances"].get(TARGET, 0) == 0
    assert state["contracts"][told.contract]["storage"] == {"n": 1}
    assert len(state["attestations"]) == 1


# ---------------------------------------------------------------------------
# Transactions and accounts
# ---------------------------------------------------------------------------

def test_a_list_that_shows_an_amount_says_it_is_the_one_asked_for(told, explorer):
    paths = ["/", "/txs", "/txs?kind=transfer", "/block/1", f"/account/{TARGET}", f"/account/{told.sender}"]
    for path, page in zip(paths, told.pages(explorer, *paths)):
        said = explorer_v1.said(page)
        assert page.status_code == 200 and ASKED_KRN in said, path
        assert AMOUNTS in said and "Amount asked for" in said, path


def test_the_page_of_a_transaction_says_what_the_node_does_not(told, explorer):
    transfer, attest, originate = told.pages(explorer, f"/tx/{told.transfer}", f"/tx/{told.attest}",
                                             f"/tx/{told.originate}")
    for page in (transfer, attest):
        said = explorer_v1.said(page)
        assert OUTCOME in said and AMOUNT in said and "Amount asked for" in said and CARRIED not in said
    assert f"{ASKED_KRN} ({ASKED} mukrn)" in explorer_v1.said(transfer)
    said = explorer_v1.said(originate)
    assert OUTCOME in said and CARRIED in said and "Amount" not in said and AMOUNT not in said
    assert "contract Counter" in said and "Initial storage" in said


def test_a_transaction_in_a_route_carries_no_outcome_of_the_node(told, explorer):
    one, block, some = told.pages(explorer, f"/api/tx/{told.transfer}", "/api/block/1", "/api/txs")
    assert one.json()["amount"] == ASKED
    rows = [one.json(), *block.json()["transactions"], *some.json()]
    assert len(rows) == 1 + 3 + 4
    assert {row["operation_outcome"] for row in rows} == {"not given by the node"}


def test_an_account_says_what_counts_the_transactions_that_name_it(told, explorer):
    page, route, contract = told.pages(explorer, f"/account/{TARGET}", f"/api/account/{TARGET}",
                                       f"/account/{told.contract}")
    said = explorer_v1.said(page)
    assert explorer_v1.figures(page) == ["0 KRN", "0", "0", "1"] and "Txs naming it" in said and NAMING in said
    assert "received" not in said
    given = route.json()
    assert given == {"address": TARGET, "balance": 0, "nonce": 0, "tx_count_sent": 0, "tx_count_naming_it": 1,
                     "proposed_a_block": False, "last_named_level": 1, "notes": given["notes"]}
    assert given["notes"]["tx_count_naming_it"] == ("the transactions of others that name this account as their "
                                                    "recipient, whether their operation succeeded or not")
    assert given["notes"]["proposed_a_block"] == "whether the index holds a block this account proposed"
    # The page of an address does not tell an account from a contract, and says so of each.
    for shown in (said, explorer_v1.said(contract)):
        assert "This page does not say whether a contract is at this address." in shown


def test_an_account_that_proposed_a_block_is_said_to_have_and_no_more(told, explorer):
    proposers = {final["block"]["header"]["proposer"] for final in told.built.finals.values()}
    proposer = sorted(proposers)[0]
    page, route, other = told.pages(explorer, f"/account/{proposer}", f"/api/account/{proposer}",
                                    f"/account/{TARGET}")
    assert "Proposed a block of the index" in explorer_v1.said(page) and route.json()["proposed_a_block"] is True
    assert "Proposed a block" not in explorer_v1.said(other)
    for shown in (page, other):
        assert ">Validator<" not in shown.text and ">Contract<" not in shown.text


def test_the_arrow_of_a_transaction_goes_from_its_sender_to_the_account_it_names(told, explorer):
    """On the page of the sender a transaction goes out, to the right; on
    the page of the account it names it comes in, to the left."""
    sent, named = (explorer_v1.said(page) for page in told.pages(explorer, f"/account/{told.sender}",
                                                                 f"/account/{TARGET}"))
    assert f"\u2192 {TARGET}" in sent and "\u2190" not in sent
    assert f"\u2190 {told.sender}" in named and "\u2192" not in named


def test_the_foot_of_a_page_names_the_node_and_does_not_say_that_it_answers(explorer):
    """The address is the one Heimdall is given, whatever answers there:
    here, nothing does."""
    page = asyncio.run(explorer_v1.pages(explorer, "http://127.0.0.1:9", "/blocks"))[0]
    foot = " ".join(re.sub(r"<[^>]+>", " ", page.text.split("<footer")[1].split("</footer>")[0]).split())
    assert "\u00b7 Node: http://127.0.0.1:9 \u00b7" in foot and "onnected" not in page.text


# ---------------------------------------------------------------------------
# What the index counts
# ---------------------------------------------------------------------------

def _cards(page: Any) -> list[tuple[str, str]]:
    return re.findall(r'uppercase tracking-wider">([^<]+)</div>\s*<div class="text-xl font-bold mt-1">([^<]+)</div>',
                      page.text)


def test_the_home_page_counts_what_the_index_holds_and_nothing_else(told, explorer):
    home, stats = told.pages(explorer, "/", "/api/stats")
    conn = open_db(explorer.DB_PATH)
    try:
        addresses = conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
    finally:
        conn.close()
    proposers = len({final["block"]["header"]["proposer"] for final in told.built.finals.values()})
    assert _cards(home) == [("Blocks", "3"), ("Transactions", "4"),
                            ("Proposers, senders and recipients", str(addresses)),
                            ("Proposers of these blocks", str(proposers))]
    assert "What the index holds" in explorer_v1.said(home) and NOT_KEPT in explorer_v1.said(home)
    assert stats.json() == {"n_blocks": 3, "n_txs": 4, "n_proposers_senders_recipients": addresses,
                            "n_proposers": proposers}


# ---------------------------------------------------------------------------
# Contracts, attestations and slashings
# ---------------------------------------------------------------------------

def _of_the_three(told: Told) -> dict[str, tuple[str, ...]]:
    """The eight pages, and the kinds of the transactions each one names."""
    contracts, attestations = ("originate", "call"), ("attest", "revoke_attestation", "slash_attestation_equivocation")
    return {"/contracts": contracts, "/contracts?template=sto-startup-equity&q=x&page=3": contracts,
            f"/contract/{told.contract}": contracts, "/attestations": attestations,
            f"/attestation/{told.attestation}": attestations, "/schema/kyc.over_18_v1": attestations,
            "/sto-dashboard": contracts, "/public-goods": contracts, "/oracle-health": contracts}


def test_the_pages_of_what_is_not_kept_say_so(told, explorer):
    paths = _of_the_three(told)
    for path, page in zip(paths, told.pages(explorer, *paths)):
        said = explorer_v1.said(page)
        assert page.status_code == 200 and NOT_KEPT in said, path
        assert re.findall(r'href="/txs\?kind=(\w+)"', page.text) == list(paths[path]), path
        assert "<td" not in page.text and "yet" not in said and not re.search(r"\b\d+\b", said.replace(
            "structure version 1", "")), path


def test_a_page_of_what_is_not_kept_shows_nothing_of_its_address(told, explorer):
    hostile = "%3Csvg%20onload=alert(1)%3E"
    for page in told.pages(explorer, f"/contract/{hostile}", f"/attestation/{hostile}", f"/schema/{hostile}"):
        assert page.status_code == 200 and "onload" not in page.text


@pytest.mark.parametrize("path", [
    "/api/contracts", "/api/contracts?template=sto-startup-equity&limit=5", "/api/attestation/{attestation}",
    "/api/attestations", "/api/attestations?schema_id=kyc.over_18_v1&active_only=false", "/api/schemas",
    "/api/slashings", "/api/slashings?issuer=x"])
def test_the_routes_of_what_is_not_kept_refuse(told, explorer, path):
    refused = told.pages(explorer, path.format(attestation=told.attestation))[0]
    assert refused.status_code == 501 and refused.json() == {"detail": NOT_KEPT}


def test_the_search_says_what_it_reads(told, explorer):
    """The identifier of an attestation the node holds matches nothing of
    the index: the page says that the search does not read them."""
    found, not_found = told.pages(explorer, f"/search?q={told.attest}", f"/search?q={told.attestation}")
    assert f'href="/tx/{told.attest}"' in found.text
    said = explorer_v1.said(not_found)
    assert "Nothing in the index matches." in said and "The identifiers of attestations are not kept." in said
    for page in (found, not_found):
        assert "attestation id" not in page.text and "or attestations" not in page.text


def test_no_page_says_of_the_network_what_the_explorer_does_not_know(told, explorer):
    """Every page of the application, and no sentence on what it does not
    keep but that it does not keep it."""
    paths = ["/", "/blocks", "/block/1", "/txs", f"/tx/{told.transfer}", f"/account/{told.sender}", "/validators",
             "/governance", "/search?q=", *_of_the_three(told)]
    for path, page in zip(paths, told.pages(explorer, *paths)):
        text = page.text.lower()
        for claim in ("network is clean", "at a glance", "institutional", "regulator", "compliance", "slashings yet",
                      "verticals", "active attestations"):
            assert claim not in text, (path, claim)
        links = set(re.findall(r'<a href="(/[a-z-]*)" class="hover:text-kern-accent"', page.text))
        assert links == {"/", "/blocks", "/txs", "/validators", "/governance", "/metrics", "/health"}, path


def test_every_template_is_one_the_application_renders():
    source = (EXPLORER / "app.py").read_text(encoding="utf-8")
    for path in (EXPLORER / "templates").glob("*.html"):
        assert path.name in ("base.html", "_macros.html") or f'"{path.name}"' in source, path.name


# ---------------------------------------------------------------------------
# Metrics, dashboards, alerts
# ---------------------------------------------------------------------------

EXPORTED = {"kern_chain_head_level", "kern_chain_head_timestamp_seconds", "kern_chain_head_age_seconds",
            "kern_indexed_transactions_total", "kern_indexed_accounts_total", "kern_validators_count",
            "kern_indexed_transactions_by_kind_total", "heimdall_indexed_blocks_total"}


def test_the_metrics_are_those_of_what_the_index_holds(told, explorer):
    body = told.pages(explorer, "/metrics")[0].text
    assert set(re.findall(r"^# TYPE (\w+) ", body, re.M)) == EXPORTED
    assert {re.split(r"[ {]", line)[0] for line in body.splitlines() if not line.startswith("#")} == EXPORTED
    assert "kern_indexed_transactions_total 4" in body
    assert 'kern_indexed_transactions_by_kind_total{kind="attest"} 1' in body


def test_no_dashboard_and_no_alert_reads_what_is_not_exported():
    monitoring = EXPLORER / "monitoring"
    assert {path.name for path in (monitoring / "grafana").glob("*.json")} == {
        "devnet-consensus.json", "governance.json", "heimdall-internals.json", "network-health.json"}
    for path in (monitoring / "grafana" / "heimdall-internals.json", monitoring / "grafana" / "network-health.json",
                 monitoring / "grafana" / "governance.json", monitoring / "alerts" / "kern-alerts.yml"):
        names = set(re.findall(r"\b(?:kern|heimdall)_[a-z_]+(?=[\s\[{)\\\"]|$)", "\n".join(
            _expressions(path)), re.M))
        assert names and names <= EXPORTED, (path.name, names - EXPORTED)


def _expressions(path: Path) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix == ".json":
        return [target["expr"] for panel in json.loads(text)["panels"] for target in panel.get("targets", [])]
    return re.findall(r"^\s+expr: (.+)$", text, re.M)


def test_the_alerts_are_those_of_the_chain_and_of_the_index():
    text = (EXPLORER / "monitoring" / "alerts" / "kern-alerts.yml").read_text(encoding="utf-8")
    assert re.findall(r"^\s+- alert: (\w+)$", text, re.M) == [
        "KernConsensusHaltSuspected", "KernConsensusSlow", "HeimdallIndexerStuck"]
    assert re.findall(r"^  - name: (\w+)$", text, re.M) == ["kern_l1_baseline"]
    assert "no alert on attestations, oracles or tokenized securities" in re.sub(r"\s*\n# ?\s*", " ", text)
