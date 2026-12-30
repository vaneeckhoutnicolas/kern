# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Tests for v1.1-rc oracle network templates and schema marketplace.

The ZK claims are tested with their library, in
tests/test_phase_b_zk_groth16.py."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

from kern.skald.typecheck import type_check


EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "kern" / "skald" / "examples"

ORACLE_AND_SCHEMA_TEMPLATES = [
    "generic-data-oracle.skald",
    "defi-price-oracle.skald",
    "schema-marketplace.skald",
]


# ===========================================================================
# Oracle templates typecheck + properties
# ===========================================================================

@pytest.mark.parametrize("filename", ORACLE_AND_SCHEMA_TEMPLATES)
def test_oracle_template_typechecks(filename):
    """Each oracle / schema marketplace template must typecheck."""
    path = EXAMPLES_DIR / filename
    assert path.exists(), f"Template {filename} not found"
    src = path.read_text(encoding="utf-8")
    errors = type_check(src)
    assert not errors, f"Type errors in {filename}: {errors[:3]}"


def test_generic_oracle_has_quorum_threshold():
    """Generic oracle must enforce k-of-n threshold."""
    src = (EXAMPLES_DIR / "generic-data-oracle.skald").read_text(encoding="utf-8")
    assert "required_quorum" in src
    assert "quorum not reached" in src
    assert "quorum_bounded" in src


def test_generic_oracle_has_role_separation():
    """Aggregator must be distinct from network admin."""
    src = (EXAMPLES_DIR / "generic-data-oracle.skald").read_text(encoding="utf-8")
    assert "aggregator != network_admin" in src


def test_generic_oracle_has_anomaly_tracking():
    """Anomalous readings (outside tolerance band) are tracked."""
    src = (EXAMPLES_DIR / "generic-data-oracle.skald").read_text(encoding="utf-8")
    assert "anomalous_readings_count" in src
    assert "record_anomalous_reading" in src


def test_generic_oracle_has_staleness_views():
    """Consumers can check freshness."""
    src = (EXAMPLES_DIR / "generic-data-oracle.skald").read_text(encoding="utf-8")
    assert "is_fresh" in src
    assert "max_staleness_levels" in src


def test_generic_oracle_can_abort_round_no_quorum():
    """If quorum cannot be reached, anyone can abort the round."""
    src = (EXAMPLES_DIR / "generic-data-oracle.skald").read_text(encoding="utf-8")
    assert "abort_round_no_quorum" in src
    assert "consecutive_failed_rounds" in src


def test_defi_oracle_has_circuit_breaker():
    """DeFi oracle must have a per-round max-change circuit breaker."""
    src = (EXAMPLES_DIR / "defi-price-oracle.skald").read_text(encoding="utf-8")
    assert "max_round_change_bps" in src
    assert "circuit_breaker_trips" in src


def test_defi_oracle_has_heartbeat():
    """DeFi oracle must have a heartbeat to detect lazy aggregators."""
    src = (EXAMPLES_DIR / "defi-price-oracle.skald").read_text(encoding="utf-8")
    assert "heartbeat_levels" in src
    assert "is_within_heartbeat" in src


def test_defi_oracle_has_decimal_handling():
    """DeFi oracle declares price decimals for consumer normalization."""
    src = (EXAMPLES_DIR / "defi-price-oracle.skald").read_text(encoding="utf-8")
    assert "price_decimals" in src
    assert "decimals_in_range" in src


def test_defi_oracle_circuit_breaker_invariant():
    """Circuit breaker basis points are bounded."""
    src = (EXAMPLES_DIR / "defi-price-oracle.skald").read_text(encoding="utf-8")
    assert "change_limit_range" in src


def test_defi_oracle_first_round_no_breaker():
    """First round should not be subject to circuit breaker (no baseline)."""
    src = (EXAMPLES_DIR / "defi-price-oracle.skald").read_text(encoding="utf-8")
    # The implementation handles the first-round case via latest_round_number == 0 branch
    assert "latest_round_number == 0" in src


# ===========================================================================
# Schema marketplace
# ===========================================================================

def test_schema_marketplace_has_minimum_bond():
    """Marketplace enforces a minimum bond per schema."""
    src = (EXAMPLES_DIR / "schema-marketplace.skald").read_text(encoding="utf-8")
    assert "minimum_bond_mukrn" in src
    assert "min_bond_nonneg" in src


def test_schema_marketplace_has_version_monotonic():
    """Schema versions can only go forward."""
    src = (EXAMPLES_DIR / "schema-marketplace.skald").read_text(encoding="utf-8")
    assert "schema_version" in src
    assert "bump_version" in src
    assert "schema_version = schema_version + 1" in src


def test_schema_marketplace_has_deprecation():
    """Schema can be deprecated; consumers see the status."""
    src = (EXAMPLES_DIR / "schema-marketplace.skald").read_text(encoding="utf-8")
    assert "entry deprecate" in src
    assert "deprecated_at_level" in src
    assert "deprecated_reason" in src


def test_schema_marketplace_tracks_issuer_quality():
    """Marketplace tracks recognized issuer count and slashing rate."""
    src = (EXAMPLES_DIR / "schema-marketplace.skald").read_text(encoding="utf-8")
    assert "recognized_issuer_count" in src
    assert "total_issuer_slashings" in src
    assert "quality_score" in src


if __name__ == "__main__":
    import inspect
    me = sys.modules[__name__]
    for name, obj in inspect.getmembers(me):
        if name.startswith("test_") and callable(obj):
            try:
                if "parametrize" in str(getattr(obj, "pytestmark", [])):
                    for fn in ORACLE_AND_SCHEMA_TEMPLATES:
                        obj(fn)
                else:
                    obj()
                print(f"  ✓ {name}")
            except Exception as e:
                print(f"  ✗ {name}: {e}")
