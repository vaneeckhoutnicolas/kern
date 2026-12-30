# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Tests for v0.6 additions: more precompiles."""

import hashlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import pytest

from kern.evm import PRECOMPILES, execute_precompile, is_precompile

import identities_v1  # noqa: E402

NETWORK = identities_v1.NETWORK                 # the network identifier of the vectors


# ---------------------------------------------------------------------------
# Precompiles
# ---------------------------------------------------------------------------

def test_ripemd160_precompile_registered():
    assert 0x03 in PRECOMPILES
    assert is_precompile(0x03)


def test_ripemd160_hashes_input():
    r = execute_precompile(NETWORK, 0x03, b"hello world", gas=10_000)
    assert r.success
    # Compare to native ripemd160 if available.
    try:
        h = hashlib.new("ripemd160")
        h.update(b"hello world")
        expected = b"\x00" * 12 + h.digest()
        assert r.return_data == expected
    except ValueError:
        # ripemd160 not available; just verify we got 32 zero bytes (fallback)
        assert r.return_data == b"\x00" * 32


def test_modexp_precompile_registered():
    assert 0x05 in PRECOMPILES


def test_blake2f_precompile_registered():
    assert 0x09 in PRECOMPILES
