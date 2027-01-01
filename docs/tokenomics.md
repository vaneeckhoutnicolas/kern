# KRN — Token Economy

This document describes the KRN token: its role, its issuance, what removes it, and the planned distribution. The rules a chain applies are in [`api-stability.md`](api-stability.md), sections 9.16 and 9.17; where this page differs, they hold. The distribution is a plan: no network holds value today, and nothing here is an offer.

---

## 1. Why a native token?

A blockchain only needs a native token if four conditions are met:

1. **There is a scarce resource.** Block space and state storage are scarce. A fee in a native unit prices them.
2. **There is a security budget that must be funded.** Validators are paid for what they do, and hold a stake that an offence takes.
3. **There is a governance mechanism that needs weighted voting.** "One person, one vote" is fragile against Sybils on-chain. Stake-weighted voting requires a stake unit.
4. **There is a coordination problem only an aligned token solves.** Validators, delegators, application developers, and end-users have aligned incentives if they share exposure to the same asset.

KRN is the unit of all four.

## 2. Roles of KRN

| Role               | Mechanism                                                                                  |
|--------------------|--------------------------------------------------------------------------------------------|
| Transaction fees   | Every transaction pays a fee in mukrn (10⁻⁶ KRN) to the proposer of its block, which may be 0 for the proposal of a validator and its first vote in a phase. |
| Staking collateral | The genesis gives each validator its stake. Delegators bond KRN to a validator, held by the protocol. |
| Governance weight  | On-chain votes are weighted by active stake (own + delegated).                             |
| Bonds              | A proposal and an attestation hold a bond.                                                  |
| Treasury funding   | A share of every block reward (5% on a devnet) goes to the on-chain treasury.               |
| Slashing penalty   | Two conflicting votes take a part of the stake of a validator, and of what is delegated to it. |

## 3. Supply

### 3.1 Genesis supply

**100 000 000 KRN** (one hundred million) at genesis, as planned.

One KRN is divisible into 1 000 000 mukrn (micro-KRN). The internal accounting unit is the mukrn, so balances are integers and there's no floating-point error in supply math.

### 3.2 Emission

Kern uses **adaptive issuance**: the reward of a block depends on how much of the supply is staked. [`adaptive-issuance.md`](adaptive-issuance.md) gives the curve, the reward of a block and who receives it. In short, with the parameters of a devnet:

- when half the supply or more is staked, 0.25% a year;
- when nothing is staked, 6% a year, and between the two a curve that is flat at both ends;
- the treasury receives 5% of each reward, and the proposer of the block the rest, which it shares with those who delegate to it.

A protocol vote can change the two rates, the target and the share of the treasury.

### 3.3 Long-run supply

The supply has no cap. How fast it grows depends on how much is staked, on the parameters in force, on the blocks that are made, and on what is burned.

### 3.4 Supply sinks

Three things burn KRN:

- **A slash of a validator.** Nine tenths of what is taken from its stake, and all that is taken from the delegations. The last tenth of the first goes to whoever reports.
- **A slash of an attestation bond.** Nine tenths of what is taken.
- **A rejected proposal.** Half its bond. The other half goes to the treasury.

No fee is burned: the fee of a transaction goes to the proposer of its block, whether the operation succeeds or fails.

## 4. Distribution at genesis

This is the planned distribution. The files `genesis.json` and `genesis_vesting.json` of the repository are its tables; no node starts from them. The protocol does not enforce a vesting schedule: the Foundation keeps it outside the chain.

| Category                          | % of supply | Amount (KRN)    | Vesting / unlock                                                 |
|-----------------------------------|------------:|----------------:|------------------------------------------------------------------|
| **Public allocation**             |        70%  |    70 000 000   | Liquid at genesis                                                |
| **Founder (Nicolas Van Eeckhout)** |       10%  |    10 000 000   | 4 years: a 1-year cliff, then 3-year linear vest                 |
| **Foundation**                    |        14%  |    14 000 000   | Held by Foundation legal entity; spent only via Foundation governance |
| **Early contributors pool**       |         3%  |     3 000 000   | 6-month cliff + 3-year linear vest, individual grants per recipient |
| **Validator bootstrap pool**      |         2%  |     2 000 000   | Released over 1 year to initial validators                       |
| **Bootstrap validator stake**     |         1%  |     1 000 000   | Own stake of the first validator, carved out of the Foundation's 15M pool before genesis |

**Total: 100% = 100 000 000 KRN**

**Public allocation.** Whether and how it is sold is not decided.

### 4.1 Why this distribution

- **Public majority (70%).** Without a large public allocation, the chain starts in a few hands.
- **Founder allocation with vesting (10%).** The vesting ties the allocation to the years of work that follow.
- **Foundation (15% pool: 14% liquid at genesis + 1% staked by the bootstrap validator).** Holds working capital for audits, dev grants, marketing, partnerships, and operational continuity. Spent via Foundation governance, distinct from the on-chain treasury, which is funded ongoing from issuance.
- **Early contributors pool (3%).** A pool — not individual line items — managed by the Foundation and distributed to people who contributed code, audits, documentation, or other significant work before mainnet. Individual grants vest 3 years with a 6-month cliff. See [`contributors-program.md`](contributors-program.md).
- **Validator bootstrap (2%).** Without seeding initial validators, the chain has a chicken-and-egg problem. This pool funds the first 5-10 validators for one year of operation.

### 4.2 What's deliberately not in the distribution

- **No team allocation beyond the founder line item.** If/when others join in a "core team" capacity, they are paid from the Foundation pool and the contributors pool, subject to standard vesting. This avoids the visual of insiders self-paying.
- **No "airdrop to existing chain X holders" hack.** Airdrops to existing communities buy short-term attention and create mercenary holders.
- **No marketing allocation as a separate line item.** Marketing is funded through normal Foundation operations and treasury grants.
- **No "advisor" line item.** Advisors are paid from the contributors pool with the same vesting as anyone else.

### 4.3 The on-chain treasury (separate from genesis Foundation)

In addition to the genesis distribution, an on-chain treasury receives a share of every block reward (5% on a devnet). This treasury is fundamentally different from the Foundation pool:

| | Foundation pool (15%) | On-chain treasury |
|---|---|---|
| **Source** | Genesis allocation, one-time | A share of every block reward, half the bond of rejected proposals |
| **Custody** | Legal entity | An address that has no key |
| **Spending** | Foundation governance + legal | A vote of the validators, then the release by guardians ([`governance.md`](governance.md)) |
| **Purpose** | Strategic ops (audits, partnerships) | Ecosystem grants, public goods |
| **Genesis amount** | 15 000 000 KRN | 0 (grows from block 1 onward) |

The Foundation is for things that need legal/operational accountability (signing contracts with auditors, paying employees, building partnerships). The on-chain treasury is for things that should be community-governed (funding application developers, education, public goods).

## 5. Fees

A transaction gives its `fee`, in mukrn, and a `gas_limit`, which no rule reads today. The fee is charged once, whether the operation succeeds or fails, and goes to the proposer of the block.

**The fee floor.** When it is on, a transaction pays at least a fixed part and a part for each of its bytes: 100 mukrn and 2 a byte on a devnet, so about 10,000 mukrn, a hundredth of a KRN, for a transfer. Beside the rescue of an account, whose fee is a constant of the state, two transactions alone may pay less, the proposal of a validator, which holds its bond, and its first vote in each phase of a proposal, so that votes can bring down a floor set too high. A genesis that says it holds value has it on, and a protocol vote can change its values ([`fee-floor.md`](fee-floor.md)).

**What a contract costs.** Its transaction, by its size. There is no rent for the storage of a contract, and no price for what an execution computes: a block holds few creations and few calls, and bounds what they add to the state ([`skald-language.md`](skald-language.md), "What a block carries"). That bound is not enough for a network that holds value: a price for each byte that a contract writes comes before one.

---

## 6. Staking and delegation

Kern uses **bonded Proof-of-Stake delegation**. Delegated KRN leave the balance of their holder and are held by the protocol in a bond to one validator, never by the validator. There is no derivative token, and one mukrn can be delegated. The price is liquidity: bonded KRN cannot be spent until the unbonding period ends.

[`staking.md`](staking.md) gives the rules. In short:

### 6.1 Validators (baking)

The validators of a network are those of its genesis, with their stakes. No transaction adds one, adds to its stake or withdraws it. A validator proposes blocks when the draw names it, and votes for those of the others.

### 6.2 Delegation

- **Weight after a wait.** A bond counts in the weight of its validator after a wait, from 400 to 999 blocks on a devnet; the end of a delegation and a slash take effect after the same wait.
- **Reward.** When the validator proposes a block, it keeps a tenth of what it receives as its commission, and the rest is shared in proportion to what backs it.
- **Unbonding period.** 86,600 blocks on a devnet, from the block in which the bond stops weighing. It has no weight then, earns nothing, and can still be slashed for what was signed before.
- **One validator at a time.** To change, end the delegation first; to split, use several accounts.

### 6.3 Slashing

- **Two conflicting votes** of a validator, in the consensus or on a protocol proposal: 30% of its stake, of which a tenth goes to whoever reports and the rest is burned, and 30% of each delegation that backed it at that level, burned.
- **Two contradictory attestations** of one issuer: 30% of the larger bond ([`attestations.md`](attestations.md)).

An offence can be reported for `report_window_blocks` blocks, 86,000 on a devnet, and is slashed once. Two blocks proposed for one round are not slashed.

## 7. Governance and the treasury

### 7.1 Two governance tracks

**Protocol** — a vote changes nine parameters, among them those of the issuance and of the fee floor, and the function of the state root. Two votes, with a rest between them, each with four fifths of what is voted.

**Treasury** — a payment that more than half of what is voted approves, each weight counted by its square root, and that guardians then release.

The length of each phase is a constant of the network. [`governance.md`](governance.md) gives the rules.

### 7.2 Treasury funding

- **Genesis endowment:** 0 KRN in the plan. The treasury starts empty. The Foundation pool is held by a separate legal entity — see §4.3.
- **Inflow:** a share of every block reward, and half the bond of each rejected proposal.

The treasury is an address that has no key. Nothing leaves it but a payment that was voted and released.

### 7.3 What treasury funds typically pay for

- **Core protocol development** — paid via grants to teams maintaining the reference implementation and future clients.
- **Ecosystem projects** — developer tooling, indexers, explorers, libraries.
- **Security work** — audits, bug bounties, formal verification efforts.
- **Public goods** — documentation, education, conferences, research.

## 8. The supply over time

By calculation, on 100 000 000 KRN with the parameters of a devnet, one block per second, and nothing burned:

| What is staked | Rate in a year | KRN minted in the first year, about |
|---:|---:|---:|
| 25% | 3.125% | 3 125 000 |
| 40% | 0.848% | 848 000 |
| 50% and above | 0.25% | 250 000 |

What is really minted follows the blocks that are made and the parameters the votes set.

## 9. Anti-patterns to avoid

This token is designed to *not* fall into the failure modes of recent L1 launches:

- **No pre-launch "points" inflation.** No farming-of-future-tokens that distorts incentives before the network exists.
- **No "fair launch" mythology that masks insider concentration.** The distribution is published line by line, and the genesis of a network shows its balances.
- **No discretionary mint authority.** Issuance is algorithmic; the only way to change it is the protocol amendment cycle.
- **No signer above the rules.** Parameters change by the votes of the validators, which the genesis of a network names. The guardians of the treasury pay nothing that was not voted: they release a payment that passed its vote, or the first of them cancels it.

## 10. Token utility — when does demand actually arise?

KRN is used for:

1. **Every transaction** — its fee.
2. **Every validator and every delegation** — the stake and the bonds.
3. **Every vote** — weighted by what is staked.
4. **Every proposal and every attestation** — the bond.

Rollups would add the settlement of their batches, once they exist. This page promises no demand and no value.

## 11. On speculation, memecoins, and "fair launch" mythology

This section exists because every native-token L1 receives the same questions, repeatedly, from communities that have seen the playbook of the last cycle. We answer them once, here, in writing, so that the rationale is documented rather than re-argued.

### Why is KRN not marketed as a memecoin?

A memecoin is a token whose value derives primarily from cultural attention rather than from protocol utility. The "value flywheel" is: meme → attention → speculation → price → more attention. This works — temporarily — for tokens that have no other source of value. It does not fit a token that is the unit of the fees, the stake and the bonds of a Layer-1 protocol.

The two do not go together, and Kern does not seek the first.

This is not a moral judgement on memecoins.

### Why no aggressive "fair launch" or airdrop?

"Fair launch" in current crypto parlance usually means one of two things:

1. **Genuine fair launch** — no premine, no team allocation, no investor allocation. This works for a coin whose value is purely cultural (Bitcoin in 2009, with no foundation; Doge in 2013). It does not work for an L1 that needs continuous funding for audits, validator bootstrap, ecosystem grants, and a multi-year roadmap. Without a Foundation allocation, the project would either die from lack of operating capital or rely on undisclosed insider distributions — which is the opposite of fairness.

2. **"Fair launch" theatre** — token distributed via points-farming, retroactive airdrop to wallets that interacted with a testnet, or similar gameable mechanisms that *appear* democratic but in practice concentrate ownership in sophisticated Sybil farmers. This is the dominant pattern in 2022-2025 L1 launches, and it has not been good for the chains that adopted it.

Kern's published distribution (70% public allocation / 10% founder vested / 14% Foundation / 3% contributors / 2% validator bootstrap / 1% bootstrap validator stake) is on this page, line by line. [setup-foundation.md](setup-foundation.md), Step 7, says what comes first if the public allocation is sold.

There will be no retroactive airdrop. There will be no pre-mainnet "points". There will be no surprise insider unlocks. The distribution is the distribution.

### Why no aggressive marketing or growth campaigns?

A protocol designed for regulated institutions cannot also be running a memecoin-style growth campaign. The compliance officer, the auditor, the regulator, and the institutional fund manager all do background checks on the projects they engage with. If those checks turn up a marketing campaign that resembles a coordinated speculation push, the conversation ends.

The marketing strategy is, accordingly, restrained:

- A landing page (this site) with an email capture for genuine product updates
- A whitepaper, a manifesto, an open repository
- Direct outreach to institutional pilot candidates (fintechs, foundations considering on-chain grant-making, oracle network operators)
- Conference presence at venues where the audience is institutional (industry conferences, regulator-organised workshops)
- *No* paid influencer campaigns
- *No* Discord-driven hype cycles
- *No* exchange listing rush

This is slower. It produces fewer headlines. It also produces the relationships that matter for an institutional L1.

### What about token price? Does the founder want KRN to appreciate?

Yes — but only as a side effect of the protocol succeeding.

The founder allocation (10M KRN) is vested over 4 years with a 1-year cliff. The founder cannot extract liquidity from the protocol in the short term, and the protocol's primary success metric is not the token price; it is the count of regulated STOs deployed, attestation registries operational, oracle networks live, and public goods funded.

This page is not an offer, and nothing here is advice.

### See also

- [`manifesto.md`](manifesto.md) — the founder's explicit refusal of memecoin positioning (§V)
- [`tokenomics.md`](tokenomics.md) §9 — anti-patterns to avoid in the distribution
- [`tokenomics.md`](tokenomics.md) §10 — what KRN is used for
- [`post-code-roadmap.md`](post-code-roadmap.md) Phase 5 — what comes first if the public allocation is sold

---

## Summary table

| Property               | Value                                    |
|------------------------|------------------------------------------|
| Token                  | KRN                                      |
| Smallest unit          | mukrn (10⁻⁶ KRN)                          |
| Genesis supply         | 100 000 000 KRN, as planned              |
| Founder allocation     | 10% (vested 4 years, 1-year cliff)      |
| Foundation allocation  | 15% pool (14% + 1% bootstrap validator stake) |
| Public allocation      | 70%                                      |
| Issuance               | 0.25% to 6% a year with the parameters of a devnet |
| Target staking ratio   | 50% on a devnet                          |
| Commission of a validator | A tenth, the same for all             |
| Treasury share         | 5% of block rewards on a devnet          |
| Slashing penalty       | 30% of the stake, and of the delegations that backed it |
| Whoever reports        | A tenth of what is taken from the stake  |
| Unbonding of a delegation | 86,600 blocks on a devnet, after the wait |
