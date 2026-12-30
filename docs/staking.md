# Staking and Delegation

> The rules of this page are in sections 9.12 and 9.16 of [`api-stability.md`](api-stability.md), and its formulas, the reward of a block and who receives it and what a slash takes, in section 9.17 of [`api-stability.md`](api-stability.md), with their vectors. This page says them in words; where they differ, that section holds.

This document says how staking works in Kern. It complements [`tokenomics.md`](tokenomics.md) §6. Every rule below is in [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py).

## Definition

**Bonded Proof-of-Stake** is the staking model in which the tokens that secure the chain are locked (bonded) in the protocol for as long as they do so. In Kern:

- **Who bonds.** The genesis gives each validator its own stake. Any holder can delegate by bonding KRN to one validator, without running a node.
- **Who holds the bond.** The protocol, never the validator. A validator cannot spend or move its delegators' KRN.
- **What a bond does.** It adds to the validator's consensus weight (from a boundary that comes a wait after it, §1), earns a share of its rewards (from the block that bonds it), and is slashed if the validator signs conflicting votes.
- **How it ends.** Undelegating asks for the end of the bond. It takes effect at a boundary, after the same wait: the bond weighs and earns until then. An unbonding period starts there, `delegation_unbonding_blocks` in the genesis of the network, 86,600 blocks on a devnet; the KRN return to their owner at its end, minus any slash for an offence committed while they were exposed. No transaction withdraws the stake of a validator.
- **What it is not.** It is not *liquid* staking: bonded KRN cannot be spent while they secure the chain, and no derivative token stands in for them.

The lock is the point: consensus weight always has collateral behind it that can be slashed. The cost is liquidity for the holder.

![The life of a bond and what a slash can reach](figures/bonded-stake.svg)

*Figure 1 (`docs/figures/bonded-stake.svg`, original). A bond weighs from a boundary that comes a wait after it, stops weighing at a boundary that comes a wait after its end is asked, and stays locked and slashable while unbonding. A slash for an offence at level L burns 30% of the delegated tranches that were backing the validator at L; the others are not touched. Durations are those of a devnet, not measurements.*

## Overview

Kern uses **bonded Proof-of-Stake delegation**. Delegated KRN leave the delegator's spendable balance and are held, at protocol level, in a bond to one validator. A bond counts toward that validator's consensus weight, earns a share of its rewards, and is slashed with it. Undelegating asks for its end: the bond stops weighing after a wait, and an unbonding period starts, during which it carries no weight but stays locked, and slashable for offences committed before it stopped weighing. There is no derivative token and no smart-contract counterparty.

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

### Consensus weight, epochs and boundaries

A validator's **effective stake** is its own stake plus every amount currently bonded to it:

```
effective stake of v = own stake of v + sum of the amounts delegated to v
```

Consensus does not read that number directly. It reads a **snapshot**, `consensus_set` in the state, taken again at each **boundary**: every `weight_period_blocks` blocks (600 on a devnet), a whole number of epochs. The snapshot is used for the quorum of the BFT votes, and for the votes of governance. Proposer selection reads `draw_weights`, taken again every `epoch_blocks` blocks (120 on a devnet), when the block of that level opens, and nothing moves it before the next one.

- What a transaction does to a weight waits: a new or increased delegation, its end, and a slash that two votes prove take effect at the first boundary that comes `backup_key_delay_blocks` blocks later (400 on a devnet), or more. Nobody can move weight into a validator, or out of it, just before a vote.
- What is asked up to that wait before a boundary takes effect there; what is asked in the block after, a whole period later.
- Between two boundaries, the weight of a validator does not move. One that was reported keeps its stake, its weight and its votes until its slash takes effect.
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
| Delay to delegate | None to bond and to earn; the weight counts from a boundary, after the wait |
| Delay to undelegate | The wait, up to a boundary, then the unbonding period |
| Switch validator | Undelegate first, then delegate again |
| Minimum delegation | 1 mukrn |
| Derivative token | No |
| Delegated funds spendable | No, until the unbonding period ends |

Example: Alice has 10 000 KRN and delegates 6 000 to validator V at level 1 000. Her spendable balance becomes 4 000 KRN, less the fee. The 6 000 KRN are bonded to V and earn her a share of V's rewards; on a devnet, they weigh in V's consensus weight from level 1 800, the first multiple of 600 that comes 400 blocks later or more. If V equivocates at level 1 000 or later, until they stop weighing, 30% of her bond is burned. When she undelegates, at level 3 000 for instance, V loses that weight at level 3 600; the 6 000 KRN (or what is left after a slash) stay locked for the 86 600 blocks of the unbonding period, and return to her balance at level 90 200.

A delegation whose end is asked stands until it stops weighing: nothing is added to it, and nothing takes back its end. One that is unbonding ties its delegator to no validator: its holder can delegate other KRN, to the same validator or to another. The KRN that are unbonding stay held until their release.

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
- the sender already delegates to another validator: undelegate first;
- the end of its delegation is asked, and has not come yet.

### The `undelegate_stake` transaction

It has no amount and no parameter: it asks for the end of the whole delegation of its sender.

```bash
python scripts/kern_wallet.py undelegate KEY.json
```

Effects:
- The delegation stays in `delegations`, with the level at which it ends, `ends_at`. Until then it weighs, it earns, and it is slashed with the validator.
- At that level it enters `delegation_unbonding`, with its tranches, that level and the level of its release, `delegation_unbonding_blocks` later. The validator's weight drops there.
- The block of the release level credits the remaining amount to the delegator. While a slash that reaches the delegation still waits, it is held for longer, until that slash has taken effect.

The operation fails when the sender has no delegation, or has asked for its end already. An offence can be reported for `report_window_blocks` blocks (86,000 on a devnet), and the unbonding period is never shorter than that time and a period of the weights together: the funds that backed an offence are still held when its slash takes effect.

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

A delegation counts here from the block that bonds it until it stops weighing. The fees of the transactions of a block go to its proposer and are not shared.

Bonds in the unbonding period earn nothing.

### Worked example

Validator V has an own stake of 100 000 KRN, Alice has 900 000 KRN bonded to it, Bob's bond is unbonding, the commission is 10% and the reward is 1 000 mukrn.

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

A slash for two votes is recorded by the block that holds the report, and takes effect at a boundary, after the wait of §1. For an offence committed at level `L`, it takes then:

- 30% of the validator's own stake is removed; 10% of that goes to the reporter and the rest is burned.
- 30% of every **exposed** delegated tranche is burned. A tranche is exposed when it was bonded at or before `L` and its bond had not stopped weighing before `L`. This covers live bonds and bonds still in their unbonding period.
- A tranche bonded after the offence, or a bond that stopped weighing before it, is not touched: it was not backing the validator at the offence.
- The validator's weight in `consensus_set` drops with it.
- Balances are never touched.

The level `L` is the vote level for a consensus equivocation and the level of the second, conflicting vote for a governance equivocation. A report of an offence older than `report_window_blocks` fails. The same consensus offence (validator, kind, level, round) can be slashed only once.

At most 64 slashes of one validator wait at a time. The last two places take more: such a slash also takes 30% of what weighs when it takes effect, and of each bond that had weighed and stopped no more than `report_window_blocks` before its report, so that a list of slashes filled on purpose shelters nobody. Whoever left a validator no longer ago than that can lose two of them in a row, 51 parts in 100, each time the list fills in that time: once where it is not longer than a period of the weights, and nearly everything on a devnet, where the list can fill at every period (section 9.12 of [`api-stability.md`](api-stability.md)).

### Why this matters

Without delegator slashing, delegation is pure upside and piling onto one validator becomes the rational strategy. With it, choosing a validator is an economic decision. Limiting the slash to exposed stake keeps the rule fair: a holder who delegates after a fault, or who left before it, does not pay for it, but in the case above.

---

## 5. Practical guide

### As a holder who wants to earn yield

1. **Pick a validator.** The RPC endpoint `/chain/validators` lists the validators with their weight.
2. **Bond an amount.** With the wallet script: `python scripts/kern_wallet.py delegate KEY.json --validator kn1... --amount <KRN>`.
3. **It works at once, and weighs later.** Your bond earns a share of each reward your validator receives, and weighs in consensus from a boundary, after the wait.
4. **To switch:** undelegate, wait for the unbonding period to end, then delegate the same KRN to the new validator.
5. **To stop:** undelegate. The funds come back to your balance after the wait and the unbonding period, minus any slash for an offence your validator committed while they backed it.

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
