# On-chain Governance

> The rules of this page are in sections 9.5, 9.12 and 9.16 of [`api-stability.md`](api-stability.md), and whether a vote passes and what a slash takes in section 9.17 of [`api-stability.md`](api-stability.md), with their vectors. This page says them in words; where they differ, those sections hold.

This document describes how a Kern chain governs itself: two tracks, one for the parameters of the protocol and one for the payments of the treasury. The code is in [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py) and [`kern/state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py).

---

## Two tracks, two cycles

| Track | What it changes | Phases | Threshold | Who submits |
|---|---|---|---|---|
| Protocol | Nine parameters, and the function of the state root | `submitted`, `exploration`, `cooldown`, `adoption`, `activated` | Four fifths of what is voted, in each of two votes | A validator |
| Treasury | Payments out of the treasury | `submitted`, `voting`, `passed`, `executed` | More than half of what is voted, then guardians | Whoever holds the bond |

A proposal whose vote fails, or a payment that no guardian releases in time, ends in the phase `rejected`.

The length of each phase and the bond of each track are constants of the network, which its genesis fixes and which no vote changes. Those of a devnet are short, so that a whole cycle can be watched:

| Constant | On a devnet |
|---|---|
| `protocol_proposal_blocks`, `protocol_exploration_blocks`, `protocol_cooldown_blocks`, `protocol_adoption_blocks` | 100 blocks each |
| `treasury_proposal_blocks` | 200 blocks |
| `treasury_vote_blocks` | 100 blocks |
| `guardian_delay_blocks` | 50 blocks |
| `treasury_release_blocks` | 150 blocks |
| `protocol_bond` | 100,000,000 mukrn |
| `treasury_bond` | 10,000,000 mukrn |

What a vote does not change: the rules of the chain, the language of the contracts, the validators, the constants. Those take another version of the software.

## Protocol amendment cycle

```
  submitted ──► exploration ──► cooldown ──► adoption ──► activated
                (first vote)     (a rest)   (second vote)
                     │                           │
                     └────────► rejected ◄───────┘
```

1. **Submitted.** A validator sends a `governance_propose` with its bond. Nobody votes yet, and nothing withdraws a proposal. The proposal of a validator and its first vote in each phase pay no [fee floor](fee-floor.md): a floor that a vote has set too high is brought down by votes whose fee can be 0.
2. **Exploration.** The validators vote `yes`, `no` or `abstain`.
3. **Cooldown.** If the first vote passes, the proposal rests.
4. **Adoption.** The validators vote a second time.
5. **Activated.** If the second vote passes, the block that ends it applies the change, and the bond returns to its submitter.

The two votes and the rest between them leave time to reconsider.

### What a protocol proposal holds

New values for parameters, a function for the state root, or both:

```json
{"params": {"i_max_ppm": 50000, "treasury_share_ppm": 60000}}
```

```json
{"swap": "state_root_function", "to": "trie"}
```

| Parameter | Value |
|---|---|
| `i_min_ppm`, `i_max_ppm`, `target_staking_ratio_ppm`, `treasury_share_ppm` | integer, 0 to 1,000,000 |
| `target_block_time_ms` | integer, 1 to 3,600,000 |
| `fee_floor_enabled` | `true` or `false` |
| `fee_floor_base` | integer, 0 to 1,000,000,000,000 |
| `fee_floor_per_byte` | integer, 0 to 1,000,000,000 |
| `max_block_bytes` | integer, 131,072 to 8,388,608 |

A value outside its range, or a name that is not one of the nine, makes the transaction refused. Two rules tie values together:

- `i_min_ppm` is not above `i_max_ppm`: the curve of the issuance falls from the second to the first ([`adaptive-issuance.md`](adaptive-issuance.md)).
- The fee floor of the largest transaction is not above 100 KRN ([`fee-floor.md`](fee-floor.md)).

A proposal that breaks one of them by itself fails when it is submitted. One that names a single value of the two is judged at the block that would activate it, against what the state then holds, and is rejected if it would break the rule. When one block decides several proposals, they are taken in the order they were submitted, each on what the ones before it left.

`trie` replaces `json` as the function of the state root ([`merkle-trie.md`](merkle-trie.md)), or the other way round. The header of the block that activates it is the first one to use it.

## Treasury cycle

```
  submitted ──► voting ──► passed ──► executed
                             (guardians release)
                  │            │
                  └► rejected ◄┘
```

1. **Submitted.** Whoever holds the bond sends a `governance_propose` with the recipients, 1 to 64 of them, the amounts, and a memo if it wants.
2. **Voting.** The validators vote.
3. **Passed.** If the vote passes, the payment waits. Nothing is paid by the vote.
4. **Executed.** A guardian releases the payment, and each recipient is paid in that transaction. If nobody releases it before the end of the wait, it is rejected.

```json
{
  "recipients": [
    {"address": "kn1...", "amount": 5000000},
    {"address": "kn1...", "amount": 2000000}
  ],
  "memo": "Ecosystem grants"
}
```

**The guardians.** The genesis names three to eight guardians of the treasury, and no transaction changes them.

- The first guardian releases a payment alone, or cancels it, as long as it waits.
- Two other guardians release it together, once `guardian_delay_blocks` have passed since the end of the vote.
- A guardian releases what was voted, to the recipients and for the amounts of the proposal, and nothing without a vote that passed.

A release that does not find the whole sum in the treasury fails, and can be sent again while the payment waits. A proposal can ask for more than the treasury holds when it is submitted.

The treasury is an address that has no key: nothing leaves it but a payment that was voted and released. It receives a share of each reward, half the bond of each rejected proposal, and what anyone sends it.

## Votes

- **Who votes.** The validators, and only them. A delegator does not vote: what is delegated weighs in the vote of the validator.
- **The weight of a vote.** The weight of the validator in the last snapshot ([`staking.md`](staking.md)) on the protocol track, and the square root of that weight, rounded down, on the treasury track.
- **The quorum.** The `yes` and the `no` add up to a quarter of all the weights, at least. An abstention is recorded, and counts neither for the quorum nor for the majority.
- **The majority.** On the protocol track, `yes` is four fifths of `yes` and `no`, at least. On the treasury track, `yes` is more than half: a tie fails.
- **Voting twice.** On the protocol track the first vote of a validator in a phase counts. A different one after it is an offence, that anyone can report with a `slash_equivocation`: the validator loses 30% of its stake ([`staking.md`](staking.md), §4). On the treasury track the last vote replaces the one before.

With the wallet:

```bash
python scripts/kern_wallet.py governance
python scripts/kern_wallet.py vote KEY.json --proposal <identifier> --track protocol --vote yes
python scripts/kern_wallet.py release_payment KEY.json --proposal <identifier>
python scripts/kern_wallet.py cancel_payment KEY.json --proposal <identifier>
```

The wallet has no command to submit a proposal.

## Bonds

The bond of a proposal that is activated, or of a payment that is made, returns to its submitter. Half the bond of a proposal that is rejected is burned, and the other half goes to the treasury. A payment that passed its vote and is then cancelled, or that no guardian releases before the end of its wait, is rejected too, and its submitter loses the bond the same way.

## Where to read the proposals

A node gives the proposals of the two tracks and the parameters on `/chain/governance` ([`api.md`](api.md)). A proposal that is over stays in the state for `report_window_blocks` more blocks, as long as an offence can be reported on it, then leaves it. The blocks keep every transaction.

## Reference

`decide`, `guard`, `govern`, `tally` and `slash` in [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py), and the forms of the proposals in [`kern/state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py) and [`kern/schemas.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/schemas.py). The vectors of `tests/vectors/kern/schemas.json` hold these rules, and `tests/test_transition.py` compares the code with them.
