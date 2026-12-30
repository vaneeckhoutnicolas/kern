# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The bytecode fuzzer of the Mini-EVM, for the tests.

It generates random programs from the opcodes that touch no call, no
storage and no state outside the machine, runs each one twice, and checks
that the two executions agree: the same number of steps, and the same
commitment of every state. A machine that does not give the same execution
twice cannot be judged by two nodes. Each run is seeded, so a failure is
reproduced by its seed.

This is no test file, and nothing in the node uses it.
"""

from __future__ import annotations

import random
from typing import Any, Dict, List

from kern.evm import ExecContext, Op, VmState, execute
from kern.evm.opcodes import is_dup, is_push, is_swap, push_size

# ---------------------------------------------------------------------------
# EVM bytecode fuzzer
# ---------------------------------------------------------------------------

# The network the states of a run are committed for: the machine commits to a
# state on a network, and what is checked here, that two runs agree, holds on
# any one of them.
_NETWORK = bytes(32)

# Opcodes that are "safe" in the sense that they don't trigger calls /
# storage / external state: pure VM operations. This keeps the fuzzer
# self-contained.
_SAFE_OPCODES = [
    Op.STOP, Op.ADD, Op.SUB, Op.MUL, Op.DIV, Op.MOD,
    Op.LT, Op.GT, Op.EQ, Op.ISZERO,
    Op.AND, Op.OR, Op.XOR, Op.NOT, Op.BYTE,
    Op.POP, Op.MLOAD, Op.MSTORE, Op.MSTORE8,
    Op.PC, Op.MSIZE, Op.GAS, Op.JUMPDEST,
    Op.PUSH1, Op.PUSH2, Op.PUSH4,
    Op.DUP1, Op.DUP2, Op.DUP3,
    Op.SWAP1, Op.SWAP2,
]


def random_bytecode(rng: random.Random, *, max_len: int = 256) -> bytes:
    """Generate a random bytecode program from the safe opcode set."""
    length = rng.randint(1, max_len)
    code = bytearray()
    while len(code) < length:
        op = rng.choice(_SAFE_OPCODES)
        code.append(int(op))
        if is_push(op):
            # Push opcodes take immediate operand bytes.
            n = push_size(op)
            code.extend(rng.randbytes(n))
    return bytes(code)


def fuzz_evm_determinism(*, iterations: int = 100, seed: int = 0) -> Dict[str, Any]:
    """Run N random programs twice and assert identical execution traces.

    Failure modes this catches:
    - Non-deterministic opcode behavior (e.g., relying on dict iteration order)
    - State-commitment hash inconsistency across runs

    Returns a result dict with stats and any failure detail.
    """
    rng = random.Random(seed)
    failures: List[Dict[str, Any]] = []
    halted_count = 0
    reverted_count = 0

    for i in range(iterations):
        code = random_bytecode(rng)
        try:
            t1 = execute(_NETWORK, code, gas=100_000, max_steps=10_000)
            t2 = execute(_NETWORK, code, gas=100_000, max_steps=10_000)
        except Exception as e:
            failures.append({"iter": i, "code_hex": code.hex(),
                             "error": f"uncaught exception: {e}"})
            continue
        # Both traces must be identical (same number of steps, same commitments).
        if t1.n_steps != t2.n_steps:
            failures.append({"iter": i, "code_hex": code.hex(),
                             "error": f"step count diverged: {t1.n_steps} vs {t2.n_steps}"})
            continue
        for s in range(len(t1.commitments)):
            if t1.commitments[s] != t2.commitments[s]:
                failures.append({"iter": i, "code_hex": code.hex(),
                                 "step": s,
                                 "error": "commitment hash differs between runs"})
                break
        if t1.states[-1].halted:
            halted_count += 1
        if t1.states[-1].reverted:
            reverted_count += 1

    return {
        "iterations": iterations,
        "failures": failures,
        "halted_count": halted_count,
        "reverted_count": reverted_count,
        "success": len(failures) == 0,
    }
