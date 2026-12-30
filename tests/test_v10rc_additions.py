# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout and Kern contributors
"""Tests for v1.0-rc additions: dynamic gas wiring."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from kern.evm import ExecContext, Op, execute

import identities_v1  # noqa: E402

NETWORK = identities_v1.NETWORK                 # the network identifier of the vectors


# ---------------------------------------------------------------------------
# Dynamic gas wiring in vm.py::step()
# ---------------------------------------------------------------------------

def test_sstore_consumes_full_yellow_paper_cost():
    """SSTORE on a fresh slot (zero → non-zero) should cost ~20_000 gas per
    EIP-2200, not the v0.3-v0.9 static 5_000."""
    code = bytes([
        Op.PUSH1, 42, Op.PUSH1, 1, Op.SSTORE,   # 1 SSTORE: G_SSTORE_SET=20_000
        Op.STOP,
    ])
    trace = execute(NETWORK, code, gas=100_000)
    final = trace.states[-1]
    # Pre-SSTORE PUSH+PUSH = 6 gas. SSTORE should consume ~20_000.
    # Total used should be > 20_000 (vs ~5_006 in old model).
    used = 100_000 - final.gas
    assert used > 20_000, f"SSTORE only consumed {used - 6} (vs 20_000 expected)"


def test_sstore_no_op_is_cheap():
    """Writing the same value to a slot is much cheaper (warm-read cost)."""
    code = bytes([
        # First SSTORE: 0 → 42 (set, 20_000)
        Op.PUSH1, 42, Op.PUSH1, 1, Op.SSTORE,
        # Second SSTORE: 42 → 42 (no-op, ~100)
        Op.PUSH1, 42, Op.PUSH1, 1, Op.SSTORE,
        Op.STOP,
    ])
    trace = execute(NETWORK, code, gas=100_000)
    final = trace.states[-1]
    assert not final.reverted
    used = 100_000 - final.gas
    # First SSTORE alone is 20_000+. Second one is no-op (~100).
    # Total should be ~20_000 + small, NOT 40_000.
    assert used < 30_000, f"second SSTORE was not cheap: total={used}"


def test_sha3_charges_per_word():
    """SHA3 should charge 30 base + 6 per input word."""
    # Hash 64 bytes (= 2 words), should cost 30 + 6*2 = 42 + memory expansion.
    code = bytes([
        Op.PUSH1, 64, Op.PUSH1, 0, Op.SHA3,
        Op.STOP,
    ])
    trace = execute(NETWORK, code, gas=10_000)
    final = trace.states[-1]
    assert not final.reverted
    used = 10_000 - final.gas
    # PUSH+PUSH = 6, SHA3 should be ~42+ memory_expansion.
    assert used >= 42 + 6, f"SHA3 word cost not applied: used={used}"


def test_memory_expansion_charges_quadratic():
    """A large memory access should incur quadratic expansion cost."""
    # MSTORE at offset 32 * 200 = 6400 (uses 200+ words of memory).
    code = bytes([
        Op.PUSH1, 1,
        Op.PUSH2, 0x19, 0x00,    # offset = 6400
        Op.MSTORE,
        Op.STOP,
    ])
    trace = execute(NETWORK, code, gas=1_000_000)
    final = trace.states[-1]
    assert not final.reverted
    used = 1_000_000 - final.gas
    # 201 words. cost = 3*201 + 201^2/512 ≈ 603 + 79 = 682. Plus 3+3+3 for opcodes.
    # Compare to writing at offset 0 (1 word, cost = 3).
    assert used > 500, f"Memory expansion not quadratic enough: used={used}"


def test_exp_charges_per_exponent_byte():
    """EXP should cost 10 + 50 per byte of exponent."""
    # base=2, exp=256 (2 bytes)  → 10 + 50*2 = 110.
    code = bytes([
        Op.PUSH2, 0x01, 0x00,    # exp = 256
        Op.PUSH1, 2,             # base = 2
        Op.EXP,
        Op.STOP,
    ])
    trace = execute(NETWORK, code, gas=10_000)
    final = trace.states[-1]
    assert not final.reverted
    used = 10_000 - final.gas
    # PUSH2 + PUSH1 + EXP + STOP = 3 + 3 + 110 + 0 = 116.
    assert used >= 60, f"EXP didn't charge per-byte exponent cost: used={used}"


def test_out_of_gas_correctly_caught():
    """A program with insufficient gas for dynamic SSTORE should halt."""
    code = bytes([
        Op.PUSH1, 42, Op.PUSH1, 1, Op.SSTORE,
        Op.STOP,
    ])
    # 10_000 gas should NOT be enough for SSTORE (needs 20_000+).
    trace = execute(NETWORK, code, gas=10_000)
    final = trace.states[-1]
    assert final.reverted
    assert "out of gas" in (final.last_error or "")
