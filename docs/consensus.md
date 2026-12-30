# Consensus

Kern uses a simplified BFT consensus algorithm: a proposal, two rounds of votes, and a certificate. This document says what the protocol does, seen from afar. The rules are in section 9 of [`api-stability.md`](api-stability.md), what a node does with the messages of its peers in [`consensus-wire.md`](consensus-wire.md), and the engine in [`bft.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/bft.py). It has not yet run on a network of independent machines.

> **Safety status (Phase E).** A Tendermint-style lock and valid round, signed proposals and a persistent signing journal ([consensus-locking.md](consensus-locking.md), [consensus-wire.md](consensus-wire.md)) keep two rounds of one level from finalizing two different blocks. Validated on the network simulator and on four node processes on one machine; not yet run on several machines with independent operators, not audited.

## Goals

- **Deterministic finality** under partial synchrony: a final block is never replaced. *Implemented; field validation and audit pending, see the status above.*
- **Finality at the block**: a block is final as soon as its certificate of endorsements exists, without waiting for a later one.
- **Stake-weighted** participation: voting power is proportional to bonded KRN.
- **Accessible participation**: a holder who runs no node can delegate to a validator.

## Roles

- **Baker (validator).** An account that the genesis of the network lists, with its stake. Bakers propose and endorse blocks. No transaction adds a validator or removes one.
- **Delegator.** An account that has bonded KRN to a baker. Delegators do not produce blocks but share in the rewards and in the slashing risk.

## Epochs

An **epoch** is a fixed number of blocks, `epoch_blocks`, that the genesis fixes: 120 on a devnet, and 14,400 at least on a network that holds value. At each level that is a multiple of it:

- the weights that the draw of the proposers reads are taken again, `draw_weights`: the stakes of the validators and what is delegated to them;
- the seed of the draws of the next epoch is fixed: 48 bytes that hold the last bit of the hash of each of the 384 blocks before that block, the latest one last.

A **period of the weights** is a whole number of epochs, `weight_period_blocks`: 600 blocks on a devnet. At each level that is a multiple of it, a **boundary**, the weights that votes are counted with are taken again, `consensus_set`. They move there and nowhere else: a delegation, its end, or a slash that two votes prove takes effect at the first boundary that comes `backup_key_delay_blocks` blocks after its transaction, 400 on a devnet, or more.

## Round protocol

A **round** is one attempt to add a block at a given level. Every level starts at round 0; rounds 1, 2, ... follow when network conditions or a proposer that fails prevent a certificate.

The round protocol has three message types:

1. **Propose**: the proposer of the round broadcasts a candidate block with a signed proposal.
2. **Pre-endorse**: each validator broadcasts a signature over the hash of the block, once it has judged the block in full.
3. **Endorse**: once a validator has seen pre-endorsements that hold more than two thirds of the weight, it broadcasts an endorsement, and locks on that block.

A block is **final** once endorsements that hold more than two thirds of the weight exist for it. They are its certificate, which travels and is stored beside it.

## Proposer selection

For each level and round, the proposer is drawn from the validators, in proportion to their weights, by anyone who holds the state before the block (`proposer`, [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py)):

```python
entry    = draw_seed, its last 8 bytes XORed with the level
rnd      = first 8 bytes of H("kern.proposer", entry || round on 4 bytes)
pick     = rnd mod total of draw_weights
proposer = first validator, in the order of draw_weights, whose running total exceeds pick
```

`draw_seed` and `draw_weights` are fixed when an epoch opens and do not move until the next one: the proposer of a block does not choose who proposes the block after it. It gives one bit to the seeds that follow, and no more: the header of each block holds 16 bytes that its proposer draws, `draw_salt`, and nobody knows the hash of a block before they are drawn. The draw is public, and is not a verifiable random function. Section 9.6 of [`api-stability.md`](api-stability.md) states it, with its limit.

## Block timing

- A block is dated at least `min_block_seconds` after its parent, a constant of the genesis that is 1 at least, and no node takes a block dated more than 10 seconds ahead of its clock.
- A proposer waits `--block-time` seconds after the last block, 1 by default, before it proposes.
- Round `r` lasts `base + r * base / 2`, with `base` the larger of 2 seconds and four times the block time: 4 seconds for round 0 by default, 6 for round 1, 8 for round 2.

A round fails when no block gathers its certificate in that time. The proposer of the next round takes over, and proposes the locked block again when there is one.

## Bonded Proof-of-Stake delegation

Stake delegation in Kern works as follows (details in [staking.md](staking.md)):

1. A holder bonds an amount to one validator.
2. The delegated amount counts toward the weight of the validator, for the votes and for the draw of the proposers, from a boundary that comes the wait above after it. The end of a delegation, once asked, takes effect after the same wait.
3. Rewards are split by the protocol: the proposer of a block keeps a commission of a tenth and the share of its own stake, and each delegator is credited its share in proportion to what it delegates.
4. Delegated KRN are bonded: they leave the delegator's balance and are slashed with the validator. When a delegation stops weighing, an unbonding period starts (`delegation_unbonding_blocks`, 86,600 on a devnet, never shorter than a period of the weights and the time an offence can be reported) during which the funds carry no weight but remain slashable for offences committed before. A slash only reaches the stake exposed at the offence. To change validator, end the delegation first.

## Adaptive issuance

The protocol aims at a staking ratio, `target_staking_ratio_ppm`, half of the supply on a devnet. When nothing is staked the yearly rate is `i_max_ppm`, 6% on a devnet; it falls as the ratio rises, and is `i_min_ppm`, 0.25% on a devnet, at the target and above it. These values are parameters of the state, and a protocol vote can change them. See [adaptive-issuance.md](adaptive-issuance.md).

## Slashing

The slashable consensus offence is **double voting**: signing two pre-endorsements or two endorsements for different blocks at the same level and round. Anyone can submit the two signed messages in a `slash_consensus_equivocation` transaction. The penalty, taken at a boundary after the wait above, is 30% of the validator's own stake and of every delegated amount exposed at the offence; the reporter receives a tenth of what is taken from the stake and the rest is burned. A report of an offence older than `report_window_blocks`, 86,000 blocks on a devnet, fails. Proposing two blocks for the same round is detected and is not slashed. Two contrary votes on a protocol proposal are slashable too; see [staking.md](staking.md) §4.

## Single-validator mode

With a single validator, the draw always names that validator and its own votes form the quorum, so each block is final as soon as it is produced, about one second after the last by default. Several validators exchange their votes over the network ([`network.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/network.py), [`bft.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/bft.py)), subject to the status above.
