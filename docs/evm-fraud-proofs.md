# EVM Fraud Proofs — single-step verifier and bisection

This document specifies Kern's fraud-proof framework for optimistic rollups, implemented in [`kern/evm/`](https://github.com/vaneeckhoutnicolas/kern/tree/main/kern/evm). It completes the rollup framework of [`rollups.md`](rollups.md).

**What runs, and where.** All of it is a library, outside the blocks: no transaction of a chain opens a challenge, carries a round or calls the verifier, and the node calls none of it. Where this page says L1, it says what a chain that settles rollups would do; today it is done by Python objects in one program.

The implementation has three components: a step-wise **Mini-EVM**, an interactive **bisection protocol**, and a **single-step verifier**. Together they let any honest party prove that a sequencer's claimed state root is wrong — without re-executing the entire L2 batch on L1.

---

## The core insight

Optimistic rollups make a deceptively powerful claim: **anyone can post any state root, and unless someone proves it wrong within a window, it stands**. The challenge is to make "prove it wrong" cheap enough that any honest party can do it, *without* re-executing the entire L2 batch on L1 (which would defeat the point of rolling up).

The trick: by **bisection**, the cost of proving fraud is `O(log n)` L1 transactions for an `n`-step batch, followed by exactly **one** L1 single-step execution. A batch of 1 million EVM instructions can be challenged in roughly 20 bisection rounds plus one verification step.

## Components

### Mini-EVM (`kern/evm/vm.py`)

A deliberately small subset of the EVM: 44 instructions and the PUSH, DUP and SWAP families, listed in [section 2.8 of the API stability page](api-stability.md#28-kvm-evm-rollup-opcode-set). Opcode values are those of the Ethereum Yellow Paper. The machine is not the EVM of Ethereum: it runs one program at a time, and its gas rules and its `SHA3` are its own (sections 2.8 and 2.9 of the same page).

The defining property: **every executed instruction produces a state commitment**. A state commitment is `H("kern.evm", ...)`, the hash function of the [design note](hybrid-signatures.md) (section 4.1) with the network of the rollup, of the canonical JSON of the nine fields of a state: `pc`, `stack`, `memory`, `gas`, `halted`, `output`, `reverted`, `storage` and `context`. The full trace of a program execution is a sequence of these commitments — one per step. [Section 9.22](api-stability.md#922-states-of-the-mini-evm) gives the form of these states.

Calls between programs and logs are not part of the machine ([multi-frame-evm.md](multi-frame-evm.md)). Adding more opcodes is independent of the protocol design.

### Bisection (`kern/evm/bisection.py`)

The interactive protocol runs between two parties — the sequencer (defender) and the challenger — on L1. Both parties have executed the same code on the same input; they each have a complete trace. They agree on the initial commitment (it's a function of the input only) and they disagree on the final commitment.

By the pigeonhole principle, there exists a **smallest step `k`** where their traces first diverge: `commitments[k-1]` is shared, `commitments[k]` differs. The bisection finds this `k` in `O(log n)` rounds:

```
initial:  lo = 0,  hi = n   (they agree at lo, disagree at hi)
loop:
  mid = (lo + hi) // 2
  both parties reveal their commitments[mid]
  if equal:  lo = mid    (disagreement is in the upper half)
  if differ: hi = mid    (disagreement is in the lower half)
until hi - lo == 1:
  the disputed step is `hi` (≡ `lo + 1`)
```

Each round is **one L1 transaction per party**. For a 2²⁰ ≈ 1M-step batch, the bisection takes 20 rounds. At, say, 5 minutes per round (gas-limited and to give the defender response time), the bisection completes in ~100 minutes — well within the 7-day challenge window.

### Single-step verifier (`kern/evm/bisection.py`)

Once bisection narrows down to a single step, the L1 verifier executes that one EVM instruction itself. The pre-state is the state both parties agreed on (`commitments[lo]`); the verifier computes the post-state by calling `step(pre_state, code)`. Whichever party's claimed post-commitment matches the verifier's output wins.

Crucially, the L1 verifier doesn't need to know anything about the whole batch — it executes **one EVM instruction**. The on-chain cost is bounded by the cost of the most expensive single EVM instruction, independent of the batch size.

```python
def single_step_verify(network_id, code, pre_state, claimed_seq, claimed_chal, disputed_step):
    truth = step(pre_state, code)
    truth_commitment = truth.commitment_hex(network_id)
    if truth_commitment == claimed_seq:
        return SingleStepResult(challenger_wins=False, ...)
    return SingleStepResult(challenger_wins=True, ...)
```

## End-to-end protocol, as designed for L1

The calls named below exist in [`kern/rollup.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/rollup.py). The transactions, the bonds and the deadlines do not.

1. **Batch posting.** Sequencer posts a batch via `RollupState.post_batch()`. Status: `PENDING`. Challenge window begins.

2. **Challenge opening.** A challenger calls `open_challenge()` with a `FraudProof` carrying their claimed correct state root for the same batch. The disputed batch transitions to `CHALLENGED`. Both parties' bonds are at risk.

3. **Bisection rounds.** On each L1 turn:
   - Defender (sequencer) reveals their `commitment_at(mid)` via a transaction.
   - Challenger reveals their `commitment_at(mid)` via a transaction.
   - The L1 contract updates `(lo, hi)` per the protocol.
   - The other party has a response deadline; failure to respond by deadline forfeits the challenge (the responsive party wins by default).

4. **Single-step phase.** When `hi - lo == 1`:
   - Both parties submit the pre-state at step `lo` (must be the canonical encoding hashing to the agreed commitment).
   - Both parties submit the EVM bytecode being executed (must match the batch's input commitment).
   - The L1 verifier calls `step()` and compares.

5. **Resolution.**
   - `RollupState.resolve_challenge(batch_index, code, pre_state)` is the only way a challenge ends. It checks that `program_hash(network_id, code)` equals the batch's `tx_data_hash` and that `pre_state` hashes to the commitment both parties agreed on at step `lo`, then runs `single_step_verify`.
   - **Challenger wins:** the disputed batch and all batches built on top of it are reverted. No bond is slashed and no bounty is paid: the model holds the amount of a bond, and moves nothing.
   - **Sequencer wins:** the batch returns to `PENDING`.
   - Rounds are driven with `RollupState.challenge_round`. Response deadlines (step 3) are not implemented.

## Why this matters

**Security model.** The rollup is honest as long as ≥ 1 honest watcher exists who is willing to challenge invalid batches within the challenge window. That's a vastly weaker assumption than requiring trust in the sequencer.

**Verification cost.** The L1 cost to refute a fraudulent batch is `O(log n)` L1 transactions plus one single-step EVM execution — independent of the batch's complexity. For a million-instruction batch, the challenger pays for ~20 L1 transactions plus one EVM step. The sequencer's whole batch never needs to be re-executed on L1.

**Liveness.** As long as at least one party plays each bisection turn, the protocol terminates within `O(log n)` rounds. If either party fails to respond by the deadline, the other wins by default. This is what makes the protocol live under adversarial conditions.

## Concrete numbers

For a 1-million-instruction EVM batch with a 7-day challenge window, by calculation:

| Parameter | Value |
|---|---|
| Bisection rounds | ~20 |
| L1 transactions per round | 2 (one per party) |
| Total L1 transactions for full challenge | ~40 + 1 single-step |
| Round response deadline (typical) | 10 minutes |
| Worst-case total challenge time | ~7 hours |

## What's in the reference implementation

The implementation in [`kern/evm/`](https://github.com/vaneeckhoutnicolas/kern/tree/main/kern/evm) provides:

- ✅ Mini-EVM with 44 instructions and the PUSH, DUP and SWAP families (arithmetic, comparison, hash, context, stack, memory, storage, control flow, termination)
- ✅ Storage of one program (SSTORE / SLOAD), and limits on what a state holds
- ✅ Gas rules of its own, with the constants of the Yellow Paper ([api-stability.md, section 2.9](api-stability.md#29-gas-pricing))
- ✅ Per-step state commitments, under `kern.evm`
- ✅ Trace generation (`execute`)
- ✅ Bisection state machine (`BisectionState`, `bisection_round`)
- ✅ Full bisection driver for testing (`run_full_bisection`)
- ✅ Single-step verifier (`single_step_verify`), which refuses what is not a state of the machine
- ✅ Tests in `tests/test_evm.py`, `tests/test_evm_extended.py`, `tests/test_evm_return_gas.py`, `tests/test_evm_limits.py`, `tests/test_evm_referee.py` and `tests/test_evm_pages.py`

What it does **not** include:

- ❌ Full EVM opcode set (only a subset). Adding more opcodes is mechanical — extend `kern/evm/opcodes.py` and `kern/evm/vm.py` with the same step-then-commit pattern.
- ❌ Calls (CALL / DELEGATECALL / STATICCALL) — single-frame execution only.
- ❌ Logs (LOG0 to LOG4).
- ❌ Gas metering that exactly matches Ethereum's dynamic gas costs.
- ❌ The bisection on a chain (the python `BisectionState` is the model of the protocol).

## Comparison with other rollups' fraud proofs

| Rollup | Fraud-proof model | Single-step cost on L1 |
|---|---|---|
| **Optimism (Bedrock)** | MIPS interpreter + bisection | One MIPS instruction |
| **Arbitrum (Nitro)** | WASM interpreter + bisection | One WASM instruction |
| **Etherlink (Tezos)** | Custom VM + bisection | One custom-VM step |
| **Kern** (a library, on no chain) | Mini-EVM + bisection | One EVM instruction |

Architecturally, Kern's design is closest to Optimism's Bedrock: a deterministic step-wise VM with the bisection protocol layered on top. The difference is that Kern verifies one **EVM** instruction at L1 (rather than one MIPS instruction representing the EVM), which simplifies the relationship between L1 verification and what L2 developers actually wrote.

## Practical example walkthrough

A program that runs for 8 EVM steps, where the sequencer lies about the final state:

```python
from kern.evm import execute, run_full_bisection, single_step_verify, Op, ExecutionTrace

# The program: PUSH1 1, PUSH1 2, ADD, PUSH1 3, ADD, PUSH1 4, ADD, STOP → result 10
code = bytes([
    Op.PUSH1, 1, Op.PUSH1, 2, Op.ADD,
    Op.PUSH1, 3, Op.ADD,
    Op.PUSH1, 4, Op.ADD,
    Op.STOP,
])

# Both parties execute honestly initially, on one network:
network = bytes(32)
honest = execute(network, code)

# Sequencer corrupts commitments from step 5 onward (claims a wrong state):
seq_commitments = list(honest.commitments)
for i in range(5, len(seq_commitments)):
    seq_commitments[i] = b"\xee" * 48

fake_seq = ExecutionTrace(states=honest.states, commitments=seq_commitments)

# Run the full bisection — finds the first divergence in O(log n) rounds:
state, log = run_full_bisection(fake_seq, honest)
print(f"Divergence at step {state.step_disagreement()}")  # 5
print(f"Bisection rounds: {len(log)}")                     # 3

# Single-step verification:
pre_state = honest.states[state.step_disagreement() - 1]
r = single_step_verify(
    network_id=network,
    code=code,
    pre_state=pre_state,
    claimed_post_commitment_seq=seq_commitments[5].hex(),
    claimed_post_commitment_chal=honest.commitments[5].hex(),
    disputed_step=5,
)
assert r.challenger_wins
```

This is the entire fraud-proof flow, in 20 lines of Python.
