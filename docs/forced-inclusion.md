# Forced Inclusion — censorship resistance for Kern rollups

This document specifies a forced-inclusion mechanism for rollups on Kern, modelled in [`kern/forced_inclusion.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/forced_inclusion.py). Its aim: any user of a rollup gets a transaction included in the end, even if the sequencer is malicious or unresponsive.

**What runs today.** The model is a library, outside the blocks: no transaction of a chain posts to a mailbox or proves an omission, the node calls none of it, and no rollup runs on Kern ([`rollups.md`](rollups.md)). Where this page says L1, it says what a chain that settles rollups would do.

---

## The threat we're guarding against

In an optimistic rollup, the sequencer holds a privileged position: it orders L2 transactions and posts batches to L1. Even with fraud proofs and bisection in place ([`evm-fraud-proofs.md`](evm-fraud-proofs.md)), the sequencer can still **censor** specific users by simply choosing not to include their transactions in any batch.

Without a counter-mechanism, a censored user has no recourse: their transaction sits in the mempool indefinitely, the rollup operates around them, and they can never get on-chain. This makes the rollup permissioned in practice, regardless of its formal design.

## The mechanism

Each rollup has a **Forced Inclusion Mailbox** (`Mailbox`). Any user can post an L2 transaction to it, as a request of [section 9.21](api-stability.md#921-forced-inclusion-requests) of the stability page: the rollup, the sender, the transaction, the level and the moment of the block that holds it, and how many blocks the sequencer has.

The request states its own delay, for example **6 L1 hours** (21 600 blocks at 1 s/block, `DEFAULT_INCLUSION_DEADLINE_BLOCKS`). The sequencer has until then to include the transaction in a normal L2 batch. After the deadline, the user has **two escape paths**:

### Path 1: Prove omission (slash the sequencer)

Anyone can call `prove_omission` with the hash of the entry. If the entry is past its deadline and still `PENDING`:

1. The entry's status flips to `OMITTED`.
2. The call says how much of the bond of the sequencer is to be slashed, a tenth by default. The model moves no bond, and says nothing of who receives what.

This is the **deterrence** path: it punishes the sequencer financially for each unjustified omission.

### Path 2: Self-include (force the transaction)

Anyone can call `force_include` with a list of overdue entries. They become `FORCE_INCLUDED`, and the call returns their transactions, for the rollup to execute without a signature of the sequencer. `RollupState` has no way to take such a batch yet.

This is the **liveness** path: it gets the transaction included regardless of sequencer cooperation.

Both paths are **permissionless**: anyone can trigger them, not just the originally-censored user. An entry takes one of the two: once omitted it is not force-included, and the other way round.

## State machine

A mailbox entry transitions through these states:

```
┌─────────┐  sequencer includes it       ┌──────────┐
│ PENDING ├─────────────────────────────►│ INCLUDED │
└────┬────┘                              └──────────┘
     │
     │  deadline passes
     ▼
┌───────────┐                            ┌─────────────────┐
│ overdue   │── prove_omission ─────────►│    OMITTED      │
│ (PENDING) │   (slashes sequencer)       │ (deal closed)   │
│           │                              └─────────────────┘
│           │── force_include ──────────►┌─────────────────┐
│           │   (self-included batch)     │ FORCE_INCLUDED  │
└───────────┘                            │ (executed on L2)│
                                          └─────────────────┘
```

## What the design aims at

| Property | Aimed at? | Notes |
|---|---|---|
| Any user can transact eventually | ✅ | Bounded by the deadline window |
| Sequencer pays for censorship | ✅ | A tenth of the bond by default for each proven omission, once a chain holds the bond |
| Permissionless enforcement | ✅ | Anyone can trigger both paths |
| Real-time fairness within the window | ❌ | Sequencer can delay up to deadline |
| Order fairness within a batch | ❌ | Sequencer can still re-order tx within their batch |
| Inclusion of malformed transactions | ❌ | Invalid forced-include payloads are dropped by L2 (without slashing the sequencer) |

## Parameters

| Parameter | Default | Where it is | Effect of increasing |
|---|---:|---|---|
| `deadline_blocks` | 21 600 (~6h) | In each request | More leeway for sequencer; longer max-censorship window |
| `slash_pct` | 10% | Given to `prove_omission` | Stronger deterrence; risk of over-slashing on legitimate delays |
| `sequencer_bond` | (per-rollup) | Given to `prove_omission` | Higher slash absolute amount; higher capital requirement on sequencer |

## The contract template

A Skald template keeps the accounts of a mailbox: the bond, what was slashed, how many omissions. It holds no request, and an execution of Skald pays nobody. The relevant excerpts:

```skald
contract Mailbox {
    storage {
        rollup_id: string,
        sequencer: address,
        sequencer_bond: int,
        deadline_blocks: int,
        slash_pct: int,
        total_slashed: int,
        omission_count: int,
    }

    invariant solvent_bond {
        sequencer_bond >= total_slashed
    }

    entry post_bond(n: int) {
        require sender == sequencer with "only sequencer";
        require n > 0 with "bond must be positive";
        sequencer_bond = sequencer_bond + n;
    }

    entry record_omission(amount: int) {
        require amount > 0 with "amount must be positive";
        require sequencer_bond - total_slashed >= amount with "insufficient bond";
        total_slashed = total_slashed + amount;
        omission_count = omission_count + 1;
    }
}
```

On a chain, a call that would break `solvent_bond` fails: the contract never records more slashed than bonded. The contract is in [`kern/forced_inclusion.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/forced_inclusion.py) as `MAILBOX_SKALD`.

## Workflow examples

They follow the design, on a chain that would settle the rollup.

### Example 1: A censored user posts to L1

Alice wants to swap on a rollup-hosted DEX. The sequencer is censoring her (perhaps because of a regulatory takedown, perhaps because of a market-maker conflict of interest). Alice:

1. Posts her swap to the mailbox: `mailbox.post(MailboxEntry(...))`, with the bytes of her swap.
2. Waits up to 6 hours.
3. If the sequencer doesn't include her swap by then, Alice (or anyone watching the mailbox) calls `force_include([alice_entry_hash])`.
4. The rollup processes Alice's swap in the next L2 block.

Worst-case cost to Alice: 1 L1 transaction to post + 1 L1 transaction to force-include + the L2 gas of her swap.

### Example 2: A watchdog reports an omission

A watchdog service monitors the mailbox. Every L1 block, it scans for entries that have just become overdue. For each one, it calls `prove_omission`, and the bond of the sequencer pays for the omission. Whether that makes censorship unprofitable depends on the bond and on what the sequencer gains.

## Limitations

- **Delay, not elimination.** Forced inclusion is bounded by the deadline window. Time-sensitive operations (e.g., arbitrage opportunities) can still be censored for up to the deadline.
- **Cost.** Posting to L1 is more expensive than posting to L2. Forced inclusion is for users who would otherwise be censored — not a routine path.
- **L2 throughput.** Forced inclusion is gated by L1 throughput. A mass-censorship attack can be countered, but a sufficiently large coordinated attack could fill L1 blocks and slow forced-inclusion processing.

These are trade-offs of the rollup model.

## Reference implementation

[`kern/forced_inclusion.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/forced_inclusion.py) provides:

- `MailboxEntry` — a request, with its hash and its deadline
- `Mailbox` — the per-rollup state machine with `post`, `mark_included`, `overdue_entries`, `prove_omission`, `force_include` operations
- `MAILBOX_SKALD` — the L1 Skald contract template
- `get_mailbox_skald_source()` — accessor

Tested in [`tests/test_forced_inclusion.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/test_forced_inclusion.py) with 14 scenarios covering:

- Mailbox posting (success, duplicates, wrong rollup ID)
- Sequencer inclusion before deadline
- Overdue detection at the correct level boundary
- `prove_omission` (success, before-deadline rejection, already-included rejection)
- `force_include` (multi-entry success, not-yet-overdue rejection, unknown-hash rejection)
- Mailbox Skald contract typechecks and originates
- Invariant enforcement: cannot slash beyond the bond
