# Kern Protocol

**Kern** is a Layer-1 blockchain protocol: on-chain governance in two tracks, bonded Proof-of-Stake delegation, and contracts whose declared invariants the chain checks after every call.

Contracts are written in **Skald**, a small typed language that every node runs with the same interpreter.

This site is the canonical documentation for the Kern protocol — its design, its economy, its governance, and the reference implementation.

---

## Where to start

If you have **5 minutes** → read the [Executive summary](executive-summary.md).

If you have **30 minutes** and want the full design → read the [Whitepaper](whitepaper.md) and the [Tokenomics](tokenomics.md).

If you want to **delegate KRN** without running a node → [Staking & delegation](staking.md).

If you want to **contribute** to the protocol → [Contributors program](contributors-program.md).

If you want to **run a node** → [Running a node](running-a-node.md).

If you want to **explore the chain** (blocks, transactions, accounts, validators) → set up [Heimdall](setup-heimdall-operator.md), the official block explorer and monitoring stack.

If you're building **alternative client software** → [API stability spec](api-stability.md).

---

## What Kern does

| Subject | In Kern |
|---|---|
| Signatures | A composite of ML-DSA-65 and ECDSA on P-384, valid only if both are ([inventory](cryptographic-inventory.md)) |
| Finality | A block is final with the endorsements of more than two thirds of the weight ([BFT](bft.md)) |
| Contracts | Skald, with invariants checked after every call ([language](skald-language.md)) |
| Staking | Bonded delegation with an unbonding period, no derivative token ([staking](staking.md)) |
| Governance | On-chain, in two tracks, protocol and treasury ([governance](governance.md)) |
| Attestations | Signed claims with a bond, which a contradiction puts at risk ([attestations](attestations.md)) |
| EVM | A model of optimistic rollups, outside the chain, with a Mini-EVM ([rollups](rollups.md)) |

Every signature the node makes or checks is a composite of ML-DSA-65 and ECDSA on P-384, valid only if both are. One exception: an object of an emergency that a block carries is signed with SLH-DSA, which the node checks and never makes. No cryptographer has reviewed this implementation yet, and Kern claims no resistance to quantum computers until one has. The [cryptographic inventory](cryptographic-inventory.md) says what each part of the software uses.

---

## Planned genesis distribution

| Pool | KRN | % | Vesting |
|---|---:|---:|---|
| Public allocation | 70 000 000 | 70% | Liquid at genesis |
| Founder | 10 000 000 | 10% | 4 years: a 1-year cliff, then 3-year linear |
| Foundation | 14 000 000 | 14% | Custody by a rule of the Foundation |
| Early contributors pool | 3 000 000 | 3% | 6-month cliff + 3-year linear |
| Validator bootstrap | 2 000 000 | 2% | Released over 1 year |
| Bootstrap validator stake | 1 000 000 | 1% | Own stake of the first validator |
| **Total** | **100 000 000** | **100%** | |

**Public allocation.** Whether and how it is sold is not decided.

The protocol enforces no vesting, and no account has several signers: a balance is spendable at once. These schedules and this custody are rules the Foundation keeps outside the chain ([tokenomics.md](tokenomics.md), section 4).

No network holds value today, and the distribution is a plan. See [Tokenomics §4](tokenomics.md#4-distribution-at-genesis).

---

## Current status

This documentation follows the code of this repository, a release candidate. No interface is frozen before the first stable release ([API stability](api-stability.md)).

- ⚠️ Multi-validator BFT consensus with a lock, tested in simulation and on one machine; a network of several machines and an audit are to come ([consensus-locking.md](consensus-locking.md))
- ✅ Skald, its static type checker and the checks of its invariants
- ✅ Two-track governance, treasury with guardians, slashing of double votes
- ✅ Bonded delegation, adaptive issuance
- ✅ Outside the blocks, Mini-EVM with fraud-proof bisection (one program at a time: [what it executes](api-stability.md#28-kvm-evm-rollup-opcode-set), and [its gas](api-stability.md#29-gas-pricing)) and BN254 pairing, through `py_ecc`
- ✅ 6315 tests passing, none skipped

What remains before mainnet (Midgard):

- 🟡 Review of the implementation by a cryptographer
- 🟡 Audit cycle 1 (pending Foundation setup)
- 🟡 Foundation legal entity (recommended: Estonian Sihtasutus; alternatives: AISBL or Stiftung)
- 🟡 Yggdrasil public testnet launch
- 🟡 A wallet beyond the reference script
- 🟡 Decision on the public allocation, sold or not
- 🟡 Audit cycle 2 (post-fixes)
- 🟡 Genesis ceremony

See the [Roadmap](roadmap.md) for the full three-track plan (code / networks / operations).

---

## Source code

The reference implementation is hosted at <https://github.com/vaneeckhoutnicolas/kern>.

License: **Apache-2.0** (permissive). Use in proprietary, closed-source software is permitted, with no obligation to open-source your changes; Apache-2.0 also includes an express patent grant.

```bash
git clone https://github.com/vaneeckhoutnicolas/kern.git
cd kern
pip install -e ".[dev]"
pytest tests/
# 6315 passed in several minutes
```

For a multi-node devnet:

```bash
python networks/devnet_bootstrap.py --validators 3 --out ./devnet
cd devnet && docker compose up
```
