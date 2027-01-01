# L1 fee floor & block size cap

The Kern L1 charges a sender-chosen `fee` and does not meter compute:
Skald has no loop and no recursion, and the interpreter bounds every execution
(see [`skald-language.md`](skald-language.md), "Bounds"). That bounds one
execution. Three constants of the state bound what the executions of a block
cost: how many creations and how many calls of a contract it holds, and how many
bytes they add to the contracts of the state ([`api-stability.md`](api-stability.md),
sections 9.12 and 9.18). The fee floor does something else: it asks of every
transaction a fee that grows with its size. The size cap bounds the bytes of a
block.

The fee floor is **on** in a genesis the genesis program writes, unless a run
turns it off for a network that nobody else joins. A network that holds value
cannot start with its floor off, nor with a floor of 0
([`api-stability.md`](api-stability.md), section 9.15). The size cap applies to
every block, whether the floor is on or not.

## Why this is a consensus rule (and therefore not a local flag)

The fee floor and the block size cap decide whether a block is **valid**. If two
validators disagreed on the threshold, they would accept different blocks and the
chain would **fork**. So the parameters cannot be a per-node environment variable
or CLI flag. They are read from **the state** (`parameters`), which every node
shares by construction, and they are set in two ways:

1. **At genesis.** The first state holds a value for each of them, and every node
   that starts from that genesis applies the same rule from block 1.
2. **On a live chain, by a protocol vote.** A `governance_propose` on the protocol
   track can name any of the four. The change takes effect with the block that
   activates it, for every node at once ([`governance.md`](governance.md)).

## Parameters

| Name | Meaning | On a devnet |
|---|---|---:|
| `fee_floor_enabled` | Whether the floor applies | `true` |
| `fee_floor_base` | The fixed part of the floor, in mukrn | `100` |
| `fee_floor_per_byte` | Its part per byte of the transaction, in mukrn | `2` |
| `max_block_bytes` | The most bytes the transactions of a block add up to | `1048576` (1 MiB) |

**The least fee** of a transaction is

```
fee_floor_base + fee_floor_per_byte × size
```

where the size is the length of the canonical JSON of the whole transaction, its
signatures and its keys included (`transaction_size`, in `kern/schemas.py`). A
block is invalid if one of its transactions pays less, or if their sizes add up to
more than `max_block_bytes`. Beside the rescue of an account, whose fee is a constant
of the state, two transactions alone may pay less: a proposal of a validator, which
holds its bond, and its first vote in a phase of a proposal
([`api-stability.md`](api-stability.md), section 9.16). The door of a mempool
takes these too, a few at a time for each validator. The fee they name can be 0:
the `vote` of the wallet takes `--fee 0`.

**A cap on the floor.** On any network, the floor of the largest transaction,
131,072 bytes, is 100 KRN at most: `fee_floor_base` plus 131,072 times
`fee_floor_per_byte` is not above 100,000,000 mukrn, whether the floor is on or
not. A genesis above it is refused, and so is a proposal that would lead there. No
vote can price every transaction out of a block.

## What the devnet values give

A transfer is about 4,850 bytes, most of them its signature, and about 7,690 when
it is the first of its account and carries its two keys. With 100 and 2:

- the floor of a transfer is about 9,800 mukrn, and of a first one about 15,500, a
  hundredth of a KRN or a little more. The wallet pays the floor of the state it
  reads unless it is given another fee;
- filling a block of 1 MiB with transfers takes about 216 of them, and about
  2.1 KRN in fees;
- a transaction that carries more bytes, the code of a contract for instance, pays
  in proportion.

These figures are calculations on the sizes, for the values of a devnet. Raising
`fee_floor_per_byte` raises the cost of filling blocks and the cost of an ordinary
transaction alike, and `max_block_bytes` trades throughput against what each block
costs to spread and to judge.

## Setting it

**In a genesis**, by the arguments of `scripts/genesis_v1.py`:

```bash
--fee-floor-base 100 --fee-floor-per-byte 2 --max-block-bytes 1048576
```

`--fee-floor-off-on-a-network-nobody-else-joins` turns the floor off.

**By a protocol vote**, with the payload:

```json
{ "params": { "fee_floor_base": 200, "fee_floor_per_byte": 4 } }
```

Each value has a type and a range ([`api-stability.md`](api-stability.md), section
9.5, "Parameters"): `max_block_bytes`, for instance, is never lower than the
largest transaction, 131,072 bytes.

## The proposer and the mempool follow the rule

A proposer leaves out of its block a transaction that owes the floor and pays less, and
removes it from its mempool; it ends its block at the first transaction that would
take it past `max_block_bytes`. A node refuses a transaction under the floor at the
door of its mempool, from a peer as from a client, but for the proposals and the
first votes of a validator that a block takes there (see
[`mempool-rpc-hardening.md`](mempool-rpc-hardening.md), section 4). Every node
applies the rule to every block, whoever built it.

## What it does *not* do

This is a fee floor and a size cap, not a gas market. The fee follows the size of a
transaction alone, not what its execution computes nor what its storage leaves in
the state. The rollup Mini-EVM meters its own instructions (see
[`rollups.md`](rollups.md) and `kern/evm/`), outside blocks. No fee follows demand,
as EIP-1559 has it.
