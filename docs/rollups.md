# EVM Rollups on Kern

This document describes the framework for **Optimistic Smart Rollups** on Kern: Ethereum-compatible execution layers whose results would be settled by a Kern chain.

**What runs today.** The framework is a library, [`kern/rollup.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/rollup.py), outside the blocks. No transaction of a chain posts a batch, holds a bond or decides a challenge, the node calls none of it, and no rollup runs on Kern. Where this page says L1, it says what a chain that settles rollups would do, and the last part lists what the library does. [`setup-rollup-operator.md`](setup-rollup-operator.md) runs it in one program.

---

## The core idea

A rollup is a separate execution environment whose state commitments are posted to a chain. The rollup runs an EVM-compatible execution layer (e.g., a Reth or Geth derivative), processes L2 transactions, and periodically posts the resulting state root as a **batch**. Anyone can challenge a posted batch within a window (default 7 days) by submitting a **fraud proof**; if the challenge succeeds, the disputed batch and everything built on top of it is reverted.

This architecture is meant to:

- Keep the L1 narrow: only batches, commitments, and bridge operations live on it.
- Give Solidity contracts a place to run. That is a target: the machine of this repository, the Mini-EVM, executes a part of the instructions of Ethereum.
- Settle assets between rollups that post to the same chain.
- Settle on a chain whose blocks are final as soon as they have their certificate, even when L2 execution is optimistic.

## Why optimistic rather than ZK?

Optimistic rollups assume batches are honest unless proven otherwise; ZK rollups prove every batch correct at posting time. ZK is cryptographically stronger but currently has two costs:

- **Prover hardware and latency.** ZK provers for the full EVM today require specialized hardware and produce proofs minutes after the corresponding L2 block.
- **EVM compatibility friction.** Many EVM opcodes (precompiles, gas-metered loops, MODEXP) are difficult or expensive to prove in a SNARK. Each requires custom circuits.

Optimistic rollups have lower latency (batches post immediately, finality lags by the challenge window) and easier EVM compatibility (the prover is a fraud-proof referee, not a full execution prover). Kern's rollup framework is optimistic.

## Components

```
┌──────────────────────────────────────────────────────────────────┐
│                   KERN  (Layer 1), as designed                    │
│                                                                   │
│  ┌──────────────────────────┐    ┌─────────────────────────────┐ │
│  │   Bridge contract        │    │   Rollup state machine       │ │
│  │   (Skald, on-chain)      │    │   (kern.rollup.RollupState)  │ │
│  │                          │    │                              │ │
│  │   - deposit()            │    │   - post_batch()             │ │
│  │   - release(amount)      │◄───┤   - open_challenge()         │ │
│  │   - invariant solvent    │    │   - finalize_pending()       │ │
│  └─────────────┬────────────┘    └──────────────┬───────────────┘ │
│                │                                 │                 │
└────────────────┼─────────────────────────────────┼─────────────────┘
                 │                                 │
                 │ deposits/withdrawals            │ batches & fraud proofs
                 │                                 │
┌────────────────┼─────────────────────────────────┼─────────────────┐
│                ▼                                 │                 │
│   ┌────────────────────────────────────┐         │                 │
│   │       Sequencer                     │         │                 │
│   │   - orders L2 transactions          │─────────┘                 │
│   │   - executes them on EVM            │                           │
│   │   - posts state-root commitments    │                           │
│   └────────────┬───────────────────────┘                           │
│                │                                                     │
│                ▼                                                     │
│   ┌────────────────────────────────────┐                            │
│   │    L2 EVM execution layer           │                            │
│   │  (Reth/Geth derivative running      │                            │
│   │   in rollup-mode)                   │                            │
│   └────────────────────────────────────┘                            │
│                                                                       │
│                       L2  (Rollup)                                    │
└───────────────────────────────────────────────────────────────────────┘
```

## Lifecycle of a batch

1. **Sequencer collects L2 transactions** into an ordered batch.
2. **Sequencer executes the batch** locally, producing a new state root.
3. **Sequencer posts the batch** via `post_batch`. `RollupState` checks the form of the batch, the signature of the sequencer with the key the registry holds for it, the batch index (must be next-expected), the parent state root (must match its view of the current head) and the date. On success the batch is marked `PENDING`.
4. **Challenge window begins.** For `challenge_window_seconds` (default 7 days), anyone can submit a `FraudProof` claiming the state root is wrong.
5. **If no challenge:** at the end of the window, `finalize_pending()` marks the batch `FINAL`. Withdrawals authorized by this batch become claimable.
6. **If a challenge:** the batch is marked `CHALLENGED`. An interactive bisection protocol identifies a single VM step where the claimed and challenged executions diverge. That step is executed by the referee. If the challenger is right, the batch and those built on it are `REVERTED`; otherwise the batch returns to `PENDING`. The model moves no bond: its descriptor holds an amount, and nothing takes it.

## Bridge contract

The bridge is a Skald contract on L1 with declared invariants. The reference template ([`kern/rollup.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/rollup.py), `BRIDGE_SKALD`) declares:

```skald
invariant solvent {
    total_deposited >= total_withdrawn
}
```

On a chain, a call that would break this invariant fails: the contract never records more released than deposited. An execution of Skald pays nobody, though: `release` counts, and no KRN leaves the contract. A bridge that pays needs an operation that the chain does not have.

The bridge's `release` entry is callable only by the sequencer its storage names.

## Sequencer rotation

Each rollup has a designated sequencer at any moment. Its key can change without its address, by the rotation of any account ([`hybrid-signatures.md`](hybrid-signatures.md), section 6.4). Replacing the sequencer itself is a design that nothing implements:

1. The current sequencer's bond is unlocked (subject to a grace period for outstanding challenges).
2. The new sequencer posts a bond.
3. The new sequencer assumes responsibility for posting subsequent batches.


## Forced inclusion

A risk in optimistic rollups is sequencer censorship: a malicious sequencer could refuse to include certain transactions. The answer of the framework is a **forced-inclusion** path: any user can post a transaction directly to L1, addressed to a specific rollup. The sequencer then has a number of blocks to include it.

It is specified in [forced-inclusion.md](forced-inclusion.md) and modelled, off the chain, in [`kern/forced_inclusion.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/forced_inclusion.py).

## Cross-rollup transfers

Two or more rollups that settle on the same chain could move assets between themselves through it:

1. User initiates a withdrawal on rollup A.
2. Rollup A's batch carrying the withdrawal finalizes.
3. The bridge contract on L1 credits the user.
4. The user deposits to rollup B's bridge.
5. Rollup B's sequencer credits the user on L2.

This is slow (gated by the challenge window) but trust-minimized. Faster paths via liquidity providers (LP-based bridges where the LP fronts the user the funds on the destination chain and reclaims them after finality) are a normal application layer on top.

## Reference implementation status

The rollup framework is a model, off the chain: none of its operations is a transaction of the chain. The reference module [`kern/rollup.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/rollup.py) implements:

- ✅ `Rollup` descriptor and registration
- ✅ `Batch` posting with sequencer signatures
- ✅ Batch-index ordering and parent-state-root chaining
- ✅ `FraudProof` shape and challenge opening
- ✅ Bisection of a challenge down to one step (`challenge_round`, with [`kern/evm/bisection.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/evm/bisection.py))
- ✅ Challenge resolution by executing the disputed step (`resolve_challenge`, with the single-step referee of the Mini-EVM)
- ✅ Pending-batch finalization on window elapse
- ✅ Withdrawal queueing and claim-after-finality
- ✅ Bridge Skald contract template with declared `solvent` invariant

The forced-inclusion mailbox is modelled in [`kern/forced_inclusion.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/forced_inclusion.py).

It does **not** implement:

- ❌ Any transaction of the chain: a batch, a challenge, a round, a bond, a withdrawal
- ❌ An execution layer that is the EVM of Ethereum: the Mini-EVM executes a subset ([api-stability.md, section 2.8](api-stability.md#28-kvm-evm-rollup-opcode-set))
- ❌ Cross-rollup LP-bridge primitives
- ❌ ZK variant

The implementation models the state machine of the L1 side from end to end.
