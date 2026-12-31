# Kern — Executive Summary

**One-line:** A Layer-1 blockchain meant as a *settlement and registry layer*: on-chain governance, contracts whose declared invariants the chain checks, and execution left to rollups.

---

## 1. The problem Kern addresses

A chain that many depend on is asked for two things that are hard to have together: rules that can be read and checked, and a way to change them without a split. Properties such as solvency or a supply cap are often assertions in an audit, and upgrades are often settled outside the chain.

Kern is a design that puts both in the protocol, for a layer that settles and records, and does not try to execute everything.

## 2. What Kern is, in five points

1. **A Layer-1 whose blocks are final once they have their certificate.** Endorsements by more than two thirds of the weight make a block final ([bft.md](bft.md)). A block a second is a target. The safety of several validators rests on a lock, tested in simulation and on one machine, not yet on a network of several machines nor audited ([consensus-locking.md](consensus-locking.md)).
2. **Bonded Proof-of-Stake.** Whoever holds KRN can delegate to a validator without handing it the funds: the protocol holds the bond, which shares in the rewards and in the slashing of the validator ([staking.md](staking.md)). The issuance follows how much is staked ([adaptive-issuance.md](adaptive-issuance.md)). The validators of a network are those of its genesis: no transaction adds one.
3. **A small contract language.** Skald is statically typed, has no loop and no recursion, and the chain checks the declared invariants of a contract after every call: a call that breaks one changes nothing ([skald-language.md](skald-language.md)). A contract calls no other one and pays nobody.
4. **On-chain governance, in two tracks.** A vote changes nine parameters of the protocol and the function of the state root. Another track pays from the treasury what was voted and what guardians release ([governance.md](governance.md)).
5. **EVM compatibility via Optimistic Rollups, as a target.** The design is that Ethereum applications run on a rollup that Kern settles, while Kern itself stays narrow. That is not built: the repository holds a model of the rollup, off the chain, and a Mini-EVM that executes a part of the instructions of Ethereum ([rollups.md](rollups.md)).

Beside these:

- **Slashable attestations.** Anyone can record a signed claim with a bond. An issuer that contradicts itself about one subject can be reported, and loses a part of the bond ([attestations.md](attestations.md)).
- **Heimdall, the official block explorer and monitoring stack** (FastAPI + SQLite indexer + Prometheus metrics), with pages for the blocks, the transactions, the accounts, the validators and the governance state. See [setup-heimdall-operator.md](setup-heimdall-operator.md).

## 3. What signs, and what does not

Every signature the node makes or checks is a composite of ML-DSA-65 and ECDSA on P-384, valid only if both are. One exception: an object of an emergency that a block carries is signed with SLH-DSA, which the node checks and never makes. No cryptographer has reviewed this implementation yet, and Kern claims no resistance to quantum computers until one has. The [cryptographic inventory](cryptographic-inventory.md) says what each part of the software uses.

## 4. What the design is after

**Finality without a wait.** Nothing is to be counted after a final block: no later block replaces it, as long as less than a third of the weight is faulty.

**Rules that can be read.** The invariants of a contract stand in its code, apart from its functions, and hold for what the contract records. They say nothing of what happens outside the chain.

**A change on record.** A change of parameters is proposed, voted twice with a rest between the two votes, and applied at one level by every node. A change of the rules is another version of the software.

**Specialized, not general-purpose.** The L1 settles, governs, attests and registers. Applications that need more execution belong on rollups, once these exist.

## 5. What it could serve

Registers whose rules are public, attestations with a bond, funding rounds whose formula everyone can compute: [use-cases.md](use-cases.md) describes these targets, and what each one still lacks. None runs on Kern today.

## 6. The KRN token — economic design

Kern has a native token, **KRN**, because the protocol genuinely needs one:

- **Fees.** Every transaction pays a fee in KRN to the proposer of its block.
- **Staking collateral.** The genesis gives each validator its stake; delegators bond KRN to a validator. A delegation is slashable and passes through an unbonding period on exit; no LST derivative is minted.
- **Governance weight.** Voting on protocol amendments and treasury allocations is weighted by stake; on the treasury track, by its square root.
- **Bonds.** A proposal and an attestation hold a bond.
- **Treasury funding.** A share of each reward (5% on a devnet) goes to the on-chain treasury.

**Planned genesis distribution** (100 000 000 KRN total):

| | % | Amount | Vesting |
|---|---:|---:|---|
| Public allocation | 70% | 70M KRN | Liquid at genesis |
| Founder (Nicolas Van Eeckhout) | 10% | 10M KRN | 4 years: a 1-year cliff, then 3-year linear |
| Foundation | 14% | 14M KRN | Strategic ops, custody by a rule of the Foundation |
| Early contributors pool | 3% | 3M KRN | 6-month cliff + 3-year linear, individual grants |
| Validator bootstrap | 2% | 2M KRN | Released over 1 year |
| Bootstrap validator stake | 1% | 1M KRN | Own stake of the first validator (from the Foundation pool) |

**Public allocation.** Whether and how it is sold is not decided.

The protocol enforces no vesting, and no account has several signers: a balance is spendable at once. These schedules and this custody are rules the Foundation keeps outside the chain ([tokenomics.md](tokenomics.md), section 4).

Supply, distribution, issuance, staking and slashing are described in [`tokenomics.md`](tokenomics.md) and [`staking.md`](staking.md). The contributor incentive structure is detailed in [`contributors-program.md`](contributors-program.md).

## 7. Roadmap

What earlier versions brought is in their notes ([v10rc-changes.md](v10rc-changes.md), [v11rc-changes.md](v11rc-changes.md)). What remains before a network that holds value:

| Step | Status |
|---|---|
| Review of the implementation by a cryptographer | Planned |
| First external security audit, and the first stable release after it | Planned |
| Yggdrasil (public testnet) | Planned |
| Second audit | Planned |
| Midgard (main network), with the genesis distribution | Planned |

See [roadmap.md](roadmap.md).

## 8. What this repository is, what it is not

**This is** a working reference implementation in Python. You can clone it, generate keys, build a genesis, and watch blocks finalize ([running-a-node.md](running-a-node.md)).

**This is not** production software. It is for protocol research and education, and as the starting point of a testnet. Do not secure real value with it.

---

*See [`whitepaper.md`](whitepaper.md) for the technical long-form, [`tokenomics.md`](tokenomics.md) for the KRN token design, and [`use-cases.md`](use-cases.md) for the application targets.*
