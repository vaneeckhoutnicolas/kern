# Adaptive Issuance

> The reward of a block and who receives it are written as formulas on whole numbers in section 9.17 of [`api-stability.md`](api-stability.md), with their vectors. This page says them in words; where they differ, that section holds.

A block mints a reward, and how much depends on how much of the supply is staked: more when little is staked, less when more is. This page gives the curve, the reward of a block, and who receives it. The code is `reward` in [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py).

---

## The formula

The rate of issuance `i`, in a year, is a function of the staking ratio `r`, what is staked divided by the supply:

```
i(r) = i_min + (i_max - i_min) * smoothstep(1 - r/target)      if r < target
i(r) = i_min                                                    otherwise

where:
    smoothstep(x) = x² * (3 - 2x)        # flat at both ends
```

The computation is on whole numbers, in parts per million, and rounds down at each division.

| Parameter | On a devnet | Meaning |
|---|---:|---|
| `i_min_ppm` | 2,500 | 0.25% a year, when the staking ratio is at the target or above |
| `i_max_ppm` | 60,000 | 6% a year, when nothing is staked |
| `target_staking_ratio_ppm` | 500,000 | Half the supply |
| `target_block_time_ms` | 1,000 | The time between two blocks that the reward of a block assumes |
| `treasury_share_ppm` | 50,000 | 5% of each reward to the treasury |

The genesis of a network gives these values, and a protocol vote can change them ([`governance.md`](governance.md)).

What is staked is the stakes of the validators and the delegations that stand. KRN that are unbonding are not staked.

## The shape of the curve

```
i(r)
   │
6% ●────╮
     │     ╲
     │      ╲
     │       ╲
     │        ╲___
0.25% │             ╲────────────────────────────●
     │
     └─────────────────────────────────────────────► r
     0                       0.5                  1.0
                          (target)
```

The curve is flat near both ends, so that the rate does not jump at the target.

## The reward of a block

```
reward = supply * i(r) / (blocks in a year)
```

A year is 365.25 days: 31,557,600 blocks at one block per second. The reward is a whole number of mukrn, rounded down.

The reward follows the number of blocks, not the clock: a chain whose blocks take longer than `target_block_time_ms` mints less in a year than the rate says.

For a supply of 100,000,000 KRN and the parameters of a devnet:

| Staking ratio | Rate in a year | Reward of a block |
|---|---:|---:|
| 0% | 6.0000% | 190,128 mukrn |
| 10% | 5.4020% | 171,179 mukrn |
| 25% | 3.1250% | 99,025 mukrn |
| 40% | 0.8480% | 26,871 mukrn |
| 50% (target) | 0.2500% | 7,922 mukrn |
| 75% | 0.2500% | 7,922 mukrn |

## Who receives it

1. The treasury receives its share, `treasury_share_ppm`.
2. The proposer of the block receives the rest. It is the only validator a block rewards: a block does not say who signed the block before it, so nothing tells a validator that endorses from one that is absent.
3. The proposer keeps a tenth of what it receives as its commission, and shares the rest with those who delegate to it, in proportion to what backs it ([`staking.md`](staking.md) §3).

The fees of the transactions of a block go to its proposer, and are not shared.

## What bounds it

- The rate stays between `i_min_ppm` and `i_max_ppm`. No state and no genesis has the first above the second.
- The supply has no cap other than the largest whole number of the state, 2^63 - 1 mukrn.
- What removes KRN from the supply: a slash, and half the bond of a proposal that is rejected.

A protocol vote can move the two rates up to 1,000,000 parts per million: the bounds above are those of the values in force.

## Reference

`reward` in [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py). The vectors of `tests/vectors/kern/schemas.json` hold the curve, the bound of the supply and the shares, and a program written in Go computes them too.
