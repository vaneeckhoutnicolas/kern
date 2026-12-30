# Staking and Delegation

> The rules of this page are in sections 9.12 and 9.16 of [`api-stability.md`](api-stability.md), and its formulas, the reward of a block and who receives it and what a slash takes, in section 9.17 of [`api-stability.md`](api-stability.md), with their vectors. This page says them in words; where they differ, that section holds.

This document says how staking works in Kern. It complements [`tokenomics.md`](tokenomics.md) §6. Every rule below is in [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py).

## Definition

**Bonded Proof-of-Stake** is the staking model in which the tokens that secure the chain are locked (bonded) in the protocol for as long as they do so. In Kern:

- **Who bonds.** The genesis gives each validator its own stake. Any holder can delegate by bonding KRN to one validator, without running a node.
- **Who holds the bond.** The protocol, never the validator. A validator cannot spend or move its delegators' KRN.
- **What a bond does.** It adds to the validator's consensus weight (from the next epoch), earns a share of its rewards (from the block that bonds it), and is slashed if the validator signs conflicting votes.
- **How it ends.** Undelegating removes the weight at once and starts an unbonding period, `delegation_unbonding_blocks` in the genesis of the network, 86,400 blocks on a devnet; the KRN return to their owner at its end, minus any slash for an offence committed while they were exposed. No transaction withdraws the stake of a validator.
- **What it is not.** It is not *liquid* staking: bonded KRN cannot be spent while they secure the chain, and no derivative token stands in for them.

The lock is the point: consensus weight always has collateral behind it that can be slashed. The cost is liquidity for the holder.

![The life of a bond and what a slash can reach](figures/bonded-stake.svg)

*Figure 1 (`docs/figures/bonded-stake.svg`, original). A bond weighs from the next epoch boundary, loses its weight at once when undelegated, and stays locked and slashable while unbonding. A slash for an offence at level L burns 30% of the delegated tranches that were backing the validator at L; the others are not touched. Durations are those of a devnet, not measurements.*

## Overview

Kern uses **bonded Proof-of-Stake delegation**. Delegated KRN leave the delegator's spendable balance and are held, at protocol level, in a bond to one validator. A bond counts toward that validator's consensus weight, earns a share of its rewards, and is slashed with it. Undelegating starts an unbonding period during which the bond carries no weight but stays locked, and slashable for offences committed before the undelegation. There is no derivative token and no smart-contract counterparty.

This document covers:

- §1 Validators
- §2 Delegation
- §3 Reward splitting
- §4 Slashing, and how delegators are exposed
- §5 Practical guide

All durations are in blocks, and each network fixes them in its genesis. At one block per second, 86,400 blocks is about one day.

---

## 1. Validators

A validator (also called a *baker*, the Tezos term) runs a node and takes part in consensus by proposing blocks when selected, pre-endorsing and endorsing blocks (the two BFT voting steps), and voting on governance proposals.

### The validator set

The validators of a network are those of its genesis, 1 to 1,024 of them, each with its own stake. There is no transaction to register a new validator, to exit as one, or to add to a validator's own stake. A stake is not in the balance of its validator, and is part of the supply.

### Consensus weight and epochs

A validator's **effective stake** is its own stake plus every amount currently bonded to it:

```
effective stake of v = own stake of v + sum of the amounts delegated to v
```

Consensus does not read that number directly. It reads an **epoch snapshot**, `consensus_set` in the state, taken again every `epoch_blocks` blocks (120 on a devnet). The snapshot is used for the quorum of the BFT votes, and for the votes of governance. Proposer selection reads `draw_weights`, taken when the block of the snapshot opens, and nothing moves it before the next one.

- A new or increased delegation adds weight only at the next epoch boundary, so nobody can move weight into a validator just before a vote.
- A slash or an undelegation lowers the weight of `consensus_set` **at once**, in the same transaction.
- Inside an epoch, a validator's weight can only go down.
- A validator is drawn to propose with the weight the epoch opened with, until its end, whatever becomes of its stake or of its delegations meanwhile.

### Commission

The commission is a tenth of what a validator receives of a reward, taken off the top before the rest is split with delegators. It is the same for every validator: a rule of the structure version, that no transaction and no vote changes.

---

## 2. Delegation

Delegation lets a holder take part in staking without running a node.

### Properties

| Property | Bonded delegation |
|---|---|
| Custody of delegated KRN | Held by the protocol in a bond, not by the validator |
| Delay to delegate | None; weight counts from the next epoch boundary |
| Delay to undelegate | The unbonding period |
| Switch validator | Undelegate first, then delegate again |
| Minimum delegation | 1 mukrn |
| Derivative token | No |
| Delegated funds spendable | No, until the unbonding period ends |

Example: Alice has 10 000 KRN and delegates 6 000 to validator V at level 1 000. Her spendable balance becomes 4 000 KRN, less the fee. The 6 000 KRN are bonded to V; they weigh in V's consensus weight from the next epoch boundary and earn her a share of V's rewards. If V equivocates at level 1 000 or later, while she delegates to it, 30% of her bond is burned. When she undelegates, V loses that weight immediately, the 6 000 KRN (or what is left after a slash) stay locked for the unbonding period, and then return to her balance.

A delegation that is unbonding ties its delegator to no validator: a holder who has undelegated can delegate other KRN at once, to the same validator or to another. The KRN that are unbonding stay held until their release.

### The `delegate_stake` transaction

Its `amount` is what is bonded, and its `params` name the `validator`. With the wallet:

```bash
python scripts/kern_wallet.py delegate KEY.json --validator kn1... --amount 6000
```

Effects:
- The amount leaves the sender's balance and is added to its entry of `delegations`: the validator, the amount, and its tranches.
- Each top-up is recorded as a separate tranche with the level at which it was bonded, so a slash only reaches the tranches that were exposed at the offence (§4).

The operation fails, and its sender still pays the fee, when:
- the validator is not in the set;
- the sender delegates to itself;
- the amount is more than the balance (an amount of zero is no transaction);
- the sender already delegates to another validator: undelegate first.

### The `undelegate_stake` transaction

It has no amount and no parameter: it ends the whole delegation of its sender.

```bash
python scripts/kern_wallet.py undelegate KEY.json
```

Effects:
- The delegation leaves `delegations` and enters `delegation_unbonding`, with its tranches, the level at which it ended and the level of its release, `delegation_unbonding_blocks` later.
- The validator's weight drops at once.
- The block of the release level credits the remaining amount to the delegator.

The operation fails when the sender has no delegation. The unbonding period can never be shorter than an epoch, and an offence of the consensus can be reported for as long as the unbonding period: the funds that backed one are still held while it can be reported.

---

## 3. Reward splitting

A block rewards its proposer, and no other validator. What the treasury does not take of the reward, `R` mukrn, is split:

```
1. Commission off the top:
       commission = R / 10

2. Each delegator of the proposer receives:
       (R - commission) * delegated amount / backing
       where backing = own stake + sum of the amounts delegated

3. The proposer keeps the rest: its commission, the share of its own stake,
   and what the rounding down leaves.
```

A delegation counts here from the block that bonds it. The fees of the transactions of a block go to its proposer and are not shared.

Bonds in the unbonding period earn nothing.

### Worked example

Validator V has an own stake of 100 000 KRN, Alice has 900 000 KRN bonded to it, Bob has just undelegated (his bond is unbonding), the commission is 10% and the reward is 1 000 mukrn.

- Commission = 100 mukrn to V; remaining = 900 mukrn.
- Effective stake = 100 000 + 900 000 = 1 000 000 KRN (Bob's unbonding funds do not count).
- V's pro-rata = 90 mukrn; Alice's = 810 mukrn; Bob gets nothing.
- V receives 190 mukrn, Alice 810 mukrn. Sum: 1 000.

The validators that endorse a block receive nothing for it: a block does not say who signed the block before it.

---

## 4. Slashing, and how delegators are exposed

Slashable offences:

| Offence | Evidence | Transaction |
|---|---|---|
| Consensus equivocation | Two signed pre-endorsements or endorsements from the same validator, same level and round, different blocks | `slash_consensus_equivocation` |
| Governance equivocation | Two different votes of a validator in the same phase of a protocol proposal, which the state records | `slash_equivocation` |
| Attestation equivocation | Two contradictory attestations by the same issuer about the same schema and subject (slashes the attestation bond, see [attestations](attestations.md)) | `slash_attestation_equivocation` |

Proposing two different blocks for the same round is not slashable; only the votes are.

### What a validator slash takes

For an offence committed at level `L`:

- 30% of the validator's own stake is removed; 10% of that goes to the reporter and the rest is burned.
- 30% of every **exposed** delegated tranche is burned. A tranche is exposed when it was bonded at or before `L` and its bond had not started unbonding before `L`. This covers live bonds and bonds still in their unbonding period.
- A tranche bonded after the offence, or a bond that started unbonding before it, is not touched: it was not backing the validator at the offence.
- The validator's weight in `consensus_set` drops at once.
- Balances are never touched.

The level `L` is the vote level for a consensus equivocation and the level of the second, conflicting vote for a governance equivocation. A report of a consensus offence older than the unbonding period fails. The same consensus offence (validator, kind, level, round) can be slashed only once.

### Why this matters

Without delegator slashing, delegation is pure upside and piling onto one validator becomes the rational strategy. With it, choosing a validator is an economic decision. Limiting the slash to exposed stake keeps the rule fair: a holder who delegates after a fault, or who left before it, does not pay for it.

---

## 5. Practical guide

### As a holder who wants to earn yield

1. **Pick a validator.** The RPC endpoint `/chain/validators` lists the validators with their weight.
2. **Bond an amount.** With the wallet script: `python scripts/kern_wallet.py delegate KEY.json --validator kn1... --amount <KRN>`.
3. **It works at once, and weighs later.** Your bond earns a share of each reward your validator receives, and weighs in consensus from the next epoch boundary.
4. **To switch:** undelegate, wait for the unbonding period to end, then delegate the same KRN to the new validator.
5. **To stop:** undelegate. The funds come back to your balance after the unbonding period, minus any slash for an offence your validator committed while they backed it.

### Choosing a validator

- **Commission:** it is the same everywhere, a tenth.
- **Uptime:** an offline validator proposes no blocks and earns nothing.
- **Slashing history:** a past slash is a warning sign.
- **Total stake:** spreading delegations across validators keeps the network decentralised.

### Returns to expect

The rate of issuance is a yearly share of the supply, set by the parameters of the network and by what is staked: [adaptive-issuance.md](adaptive-issuance.md) gives the curve. The treasury takes its share first, then the validator its commission of a tenth. What a delegator receives depends on how often its validator is drawn to propose. Nothing here is a promise of a return.

---

## Reference

- Rules: sections 9.12, 9.16 and 9.17 of [`api-stability.md`](api-stability.md)
- Code: [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py) (`delegate`, `reward`, `slash`, `proposer`), [`kern/state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py) (the tables and the rules that tie them)
- Tests: [`tests/test_transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/test_transition.py), [`tests/test_the_draw_reads_the_weights_of_its_epoch.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/test_the_draw_reads_the_weights_of_its_epoch.py), and the vectors of `tests/vectors/kern/schemas.json`
