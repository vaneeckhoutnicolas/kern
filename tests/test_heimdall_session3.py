# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Tests for Heimdall Session 3 — monitoring stack.

Covers:
- All Grafana dashboard JSON files on the metrics of Heimdall: parse, structure, datasource template var,
  presence of required panel types, valid PromQL refs against our metrics.py
- The Prometheus alerting rules YAML: parse, validate groups and rule structure,
  each metric referenced exists in our metrics.py, runbook URLs point at the
  sections of the ops runbook, in the repository.
- The Docker-compose monitoring stack YAML: parse, validate services declared,
  volumes consistent.
- The Prometheus + Grafana provisioning YAMLs: parse and check minimal sanity.

These tests don't spin up containers — they only validate the configs are
internally consistent and reference metrics that exist on our side.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kern_explorer import metrics as kern_metrics


MONITORING_DIR = Path(__file__).resolve().parent.parent / "kern_explorer" / "monitoring"
GRAFANA_DIR = MONITORING_DIR / "grafana"
ALERTS_FILE = MONITORING_DIR / "alerts" / "kern-alerts.yml"
DOCKER_DIR = MONITORING_DIR / "docker"
RUNBOOK_FILE = Path(__file__).resolve().parent.parent / "docs" / "heimdall-ops-runbook.md"


# ===========================================================================
# Helpers
# ===========================================================================

def metric_names_emitted_by_heimdall() -> set[str]:
    """Extract the set of metric names emitted by kern_explorer.metrics.

    We read the source of metrics.py and pick up everything that starts with
    `kern_` or `heimdall_` in either a `_write(buf, "name", …)` call or a
    raw `buf.write(f'name{…}')` line.
    """
    src = Path(kern_metrics.__file__).read_text(encoding="utf-8")
    names = set()
    # _write(buf, "metric_name", ...)
    for m in re.finditer(r'_write\(buf,\s*"([a-z_]+)"', src):
        names.add(m.group(1))
    # buf.write(f'metric_name{...}') for per-label series
    for m in re.finditer(r'buf\.write\(f?\'(kern_[a-z_]+)', src):
        names.add(m.group(1))
    for m in re.finditer(r'buf\.write\(f?\'(heimdall_[a-z_]+)', src):
        names.add(m.group(1))
    return names


def extract_metric_refs(text: str) -> set[str]:
    """Extract all `kern_*` and `heimdall_*` identifiers from a text blob
    (used to find metric references in dashboard JSON exprs and alert rules)."""
    return set(re.findall(r'\b(kern_[a-z_]+|heimdall_[a-z_]+)', text))


# ===========================================================================
# Grafana dashboards
# ===========================================================================

class TestGrafanaDashboards:

    EXPECTED_FILES = [
        "network-health.json",
        "governance.json",
        "heimdall-internals.json",
    ]

    def test_all_expected_dashboards_exist(self):
        present = {p.name for p in GRAFANA_DIR.glob("*.json")}
        for expected in self.EXPECTED_FILES:
            assert expected in present, f"missing dashboard: {expected}"

    @pytest.mark.parametrize("filename", EXPECTED_FILES)
    def test_dashboard_is_valid_json(self, filename):
        p = GRAFANA_DIR / filename
        with open(p, encoding="utf-8") as f:
            data = json.load(f)
        assert isinstance(data, dict)

    @pytest.mark.parametrize("filename", EXPECTED_FILES)
    def test_dashboard_has_required_top_level_keys(self, filename):
        data = json.loads((GRAFANA_DIR / filename).read_text(encoding="utf-8"))
        assert "title" in data and isinstance(data["title"], str) and data["title"]
        assert "uid" in data and data["uid"], f"{filename} must have a uid"
        assert "panels" in data and isinstance(data["panels"], list)
        assert "schemaVersion" in data
        # Grafana 10+ uses schemaVersion >= 38
        assert data["schemaVersion"] >= 36, \
            f"{filename}: stale schemaVersion {data['schemaVersion']}"

    @pytest.mark.parametrize("filename", EXPECTED_FILES)
    def test_dashboard_has_datasource_template_var(self, filename):
        data = json.loads((GRAFANA_DIR / filename).read_text(encoding="utf-8"))
        templating = data.get("templating", {}).get("list", [])
        assert any(t.get("name") == "DS_PROMETHEUS" and t.get("type") == "datasource"
                   for t in templating), \
            f"{filename}: must declare DS_PROMETHEUS template variable"

    @pytest.mark.parametrize("filename", EXPECTED_FILES)
    def test_dashboard_panels_have_targets(self, filename):
        data = json.loads((GRAFANA_DIR / filename).read_text(encoding="utf-8"))
        for panel in data["panels"]:
            # `text`, `row`, `dashlist` etc. don't need targets — skip those
            if panel.get("type") in ("text", "row", "dashlist"):
                continue
            assert "targets" in panel, \
                f"{filename}: panel '{panel.get('title', panel.get('id'))}' missing targets"
            assert len(panel["targets"]) > 0

    @pytest.mark.parametrize("filename", EXPECTED_FILES)
    def test_dashboard_uses_only_emitted_metrics(self, filename):
        emitted = metric_names_emitted_by_heimdall()
        data = json.loads((GRAFANA_DIR / filename).read_text(encoding="utf-8"))
        # Collect all PromQL expressions from all targets
        for panel in data["panels"]:
            for target in panel.get("targets", []):
                expr = target.get("expr", "")
                refs = extract_metric_refs(expr)
                for ref in refs:
                    assert ref in emitted, (
                        f"{filename} panel '{panel.get('title')}' uses metric "
                        f"{ref!r} which is NOT emitted by kern_explorer.metrics"
                    )


# ===========================================================================
# Prometheus alerting rules
# ===========================================================================

class TestAlertingRules:

    @pytest.fixture
    def rules(self):
        with open(ALERTS_FILE, encoding="utf-8") as f:
            return yaml.safe_load(f)

    def test_alerts_file_parses(self, rules):
        assert isinstance(rules, dict)
        assert "groups" in rules
        assert isinstance(rules["groups"], list)
        assert [g["name"] for g in rules["groups"]] == ["kern_l1_baseline"]

    def test_each_group_has_required_fields(self, rules):
        for g in rules["groups"]:
            assert "name" in g and g["name"]
            assert "rules" in g and isinstance(g["rules"], list)
            assert len(g["rules"]) > 0

    def test_each_alert_has_required_fields(self, rules):
        for g in rules["groups"]:
            for r in g["rules"]:
                assert "alert" in r, f"rule in group {g['name']} missing 'alert' name"
                assert "expr" in r, f"alert {r.get('alert')} missing 'expr'"
                assert "labels" in r, f"alert {r['alert']} missing 'labels'"
                assert "severity" in r["labels"], \
                    f"alert {r['alert']} missing severity label"
                assert r["labels"]["severity"] in ("critical", "warning", "info")
                assert "annotations" in r, f"alert {r['alert']} missing annotations"
                assert "summary" in r["annotations"], \
                    f"alert {r['alert']} missing summary annotation"
                assert "description" in r["annotations"], \
                    f"alert {r['alert']} missing description annotation"

    def test_critical_alerts_have_runbook_url(self, rules):
        for g in rules["groups"]:
            for r in g["rules"]:
                if r["labels"]["severity"] == "critical":
                    assert "runbook_url" in r["annotations"], (
                        f"critical alert {r['alert']} must have runbook_url"
                    )

    def test_all_referenced_metrics_exist(self, rules):
        emitted = metric_names_emitted_by_heimdall()
        for g in rules["groups"]:
            for r in g["rules"]:
                refs = extract_metric_refs(r["expr"])
                for ref in refs:
                    assert ref in emitted, (
                        f"alert {r['alert']} references metric {ref!r} "
                        f"not emitted by kern_explorer.metrics"
                    )

    def test_every_alert_links_to_its_section_of_the_page_in_the_repository(self, rules):
        """No site of the documentation is published: the address of an
        alert is the page in the public repository, and the anchor GitHub
        makes from the title of the section, in lower case, less what is
        not a letter, a digit, a dash or a space, with a dash for a space."""
        root = Path(__file__).resolve().parent.parent
        repository = re.search(r"^repo_url: (\S+)$", (root / "mkdocs.yml").read_text(encoding="utf-8"), re.M).group(1)
        text = RUNBOOK_FILE.read_text(encoding="utf-8")
        assert "{#" not in text
        anchors = [re.sub(r"[^\w\- ]", "", title).strip().lower().replace(" ", "-")
                   for title in re.findall(r"^#{1,6} +(.+)$", text, re.M)]
        assert len(set(anchors)) == len(anchors)
        for group in rules["groups"]:
            for rule in group["rules"]:
                page, anchor = rule["annotations"]["runbook_url"].split("#")
                assert page == f"{repository}/blob/main/docs/{RUNBOOK_FILE.name}" and anchor in anchors, rule["alert"]
                assert anchor == rule["alert"].lower()


# ===========================================================================
# Docker stack
# ===========================================================================

class TestDockerComposeStack:

    @pytest.fixture
    def compose(self):
        with open(DOCKER_DIR / "docker-compose.monitoring.yml", encoding="utf-8") as f:
            return yaml.safe_load(f)

    def test_compose_parses(self, compose):
        assert isinstance(compose, dict)
        assert "services" in compose

    def test_all_required_services_present(self, compose):
        services = compose["services"]
        for required in ("heimdall", "prometheus", "alertmanager", "grafana"):
            assert required in services, f"service {required} missing from compose"

    def test_prometheus_mounts_alert_rules(self, compose):
        prom = compose["services"]["prometheus"]
        volumes = prom.get("volumes", [])
        # The kern-alerts.yml must be mounted to /etc/prometheus/rules/
        assert any("kern-alerts.yml" in v for v in volumes), \
            "Prometheus must mount kern-alerts.yml from ../alerts/"

    def test_grafana_mounts_dashboards(self, compose):
        graf = compose["services"]["grafana"]
        volumes = graf.get("volumes", [])
        assert any("dashboards" in v for v in volumes), \
            "Grafana must mount the dashboards directory"
        assert any("datasources" in v for v in volumes), \
            "Grafana must mount the datasources provisioning file"


class TestPrometheusConfig:

    def test_prometheus_yml_parses(self):
        with open(DOCKER_DIR / "prometheus.yml", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        assert "scrape_configs" in data
        # Must scrape Heimdall
        targets = []
        for job in data["scrape_configs"]:
            for sc in job.get("static_configs", []):
                targets.extend(sc.get("targets", []))
        assert any("heimdall" in t for t in targets), \
            "prometheus.yml must include a heimdall scrape target"

    def test_prometheus_references_alert_file(self):
        with open(DOCKER_DIR / "prometheus.yml", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        rule_files = data.get("rule_files", [])
        assert any("kern-alerts" in f for f in rule_files), \
            "prometheus.yml must reference kern-alerts.yml in rule_files"


class TestGrafanaProvisioning:

    def test_datasources_yml_parses(self):
        with open(DOCKER_DIR / "grafana-datasources.yml", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        assert "datasources" in data
        names = [d["name"] for d in data["datasources"]]
        assert "Prometheus" in names

    def test_dashboards_provider_parses(self):
        with open(DOCKER_DIR / "grafana-dashboards-provider.yml", encoding="utf-8") as f:
            data = yaml.safe_load(f)
        assert "providers" in data
        assert len(data["providers"]) >= 1


# ===========================================================================
# What the alerts, the panels and the guide say
# ===========================================================================

GUIDE = Path(__file__).resolve().parent.parent / "docs" / "setup-heimdall-operator.md"


def _said(text: str) -> str:
    return " ".join(text.split())


class TestWhatIsSaidIsWhatIsCounted:
    """`kern_validators_count` counts the proposers of the blocks of the
    index, and the panels of governance count transactions: nothing that
    shows them calls them active validators or offences, and no alert is
    drawn from a count that never goes down."""

    def _panel(self, filename: str, expr: str) -> dict:
        panels = json.loads((GRAFANA_DIR / filename).read_text(encoding="utf-8"))["panels"]
        [panel] = [panel for panel in panels if [t["expr"] for t in panel["targets"]] == [expr]]
        return panel

    def test_no_alert_is_drawn_from_the_count_of_the_proposers(self):
        rules = [rule for group in yaml.safe_load(ALERTS_FILE.read_text(encoding="utf-8"))["groups"]
                 for rule in group["rules"]]
        assert [rule["alert"] for rule in rules if "kern_validators_count" in rule["expr"]] == []

    def test_the_runbook_has_one_section_for_each_alert_and_no_other(self):
        alerts = re.findall(r"- alert: (\w+)", ALERTS_FILE.read_text(encoding="utf-8"))
        runbook = RUNBOOK_FILE.read_text(encoding="utf-8")
        assert re.findall(r"^### `(\w+)`", runbook, re.M) == alerts
        assert set(re.findall(r"`((?:Kern|Heimdall)[A-Z]\w+)`", runbook)) == set(alerts)

    def test_the_panel_on_validators_says_that_it_counts_proposers(self):
        panel = self._panel("network-health.json", "kern_validators_count")
        assert panel["title"] == "Validators that proposed a block of the index"
        assert "says nothing of who is active" in panel["description"]

    @pytest.mark.parametrize("kind", ["governance_propose", "governance_vote", "slash_equivocation"])
    def test_a_panel_of_governance_says_in_its_title_that_it_counts_transactions(self, kind):
        panel = self._panel("governance.json", 'kern_indexed_transactions_by_kind_total{kind="%s"}' % kind)
        assert panel["title"].endswith(" (transactions)")

    def test_the_panel_on_reports_says_that_it_counts_transactions(self):
        panel = self._panel("governance.json", 'kern_indexed_transactions_by_kind_total{kind="slash_equivocation"}')
        assert panel["title"] == "Reports of a double governance vote (transactions)"
        assert "whose operation failed is counted too" in panel["description"]

    def test_the_guide_names_the_metrics_and_the_dashboards_there_are(self):
        guide = GUIDE.read_text(encoding="utf-8")
        exposed = guide.split("\nMetrics exposed :\n")[1].split("\n## ")[0].replace("kern_explorer", "")
        assert extract_metric_refs(exposed) == metric_names_emitted_by_heimdall()
        assert set(re.findall(r"── ([\w-]+\.json)", guide)) == {path.name for path in GRAFANA_DIR.glob("*.json")}
        alerts = re.findall(r"- alert: (\w+)", ALERTS_FILE.read_text(encoding="utf-8"))
        assert set(re.findall(r"`((?:Kern|Heimdall)[A-Z]\w+)`", guide)) == set(alerts)

    def test_the_guide_bounds_each_visitor_in_front_of_what_reads_the_node(self):
        """An account, its route and a search read the node for one address,
        within a part all the visitors share: the example of the guide
        bounds each visitor there under that part."""
        from kern_explorer import reads
        guide = GUIDE.read_text(encoding="utf-8")
        assert (f"two reads for each address, and all its visitors together have {reads.PAGE_READS_MAX} of these reads "
                f"every {reads.NODE_WINDOW_S:.0f} seconds") in _said(guide)
        nginx = guide.split("```nginx\n")[1].split("```")[0]
        rate = int(re.search(r"zone=heimdall_node:10m rate=(\d+)r/s;", nginx).group(1))
        where, burst = re.search(r"location ~ (\S+) \{\n\s+limit_req zone=heimdall_node burst=(\d+)", nginx).groups()
        assert 2 * (rate * reads.NODE_WINDOW_S + int(burst)) < reads.PAGE_READS_MAX / 2
        for path in ("/account/kn1abc", "/api/account/kn1abc", "/search?q=kn1abc"):
            assert re.match(where, path), path
        assert not re.match(where, "/blocks") and not re.match(where, "/api/blocks")
        assert nginx.index("limit_req_zone") < nginx.index("server {")

    def test_the_guide_names_the_pages_and_the_routes_there_are(self):
        from kern_explorer import app as explorer
        guide = GUIDE.read_text(encoding="utf-8").split("## What you can do once it's running")[1].split("\n## ")[0]
        served = {re.sub(r"\{.*", "", route.path) for route in explorer.app.routes if hasattr(route, "methods")}
        named = {re.sub(r"(kn1|HASH|/A$|/N$|\{).*", lambda cut: "/" if cut[0] in ("/A", "/N") else "", path)
                 for path in re.findall(r"`(/[a-zA-Z0-9/{_]*)", guide)}
        assert named <= served, named - served
        left = {path for path in served - named if not re.match(r"/(openapi|docs|redoc|static)", path)}
        assert left <= {"/", "/search"} | {path for path in left if re.match(
            r"/(contract|attestation|schema|sto|public|oracle)", path)}, left
