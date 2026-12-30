# Contributors Program

This document describes how Kern compensates contributors — code, security, documentation, ecosystem — beyond the standard transaction fees paid by network use.

The big picture: there are **three distinct channels** that pay contributors, each appropriate for a different phase and a different kind of work.

| Channel | Source | Volume (Year 1) | Decision-maker | For what kind of work |
|---|---|---|---|---|
| **Genesis contributor pool** | Genesis 3% allocation (3M KRN) | Up to 3M KRN total | Foundation | Pre-mainnet contributions |
| **Foundation grants** | Foundation 14% pool (14M KRN) | ~1-2M KRN/year typical | Foundation board | Strategic / operational |
| **Treasury grants** | On-chain treasury (a share of block rewards, 5% on a devnet) | Grows from 0, by 12 500 to 156 250 KRN in a year by calculation (section 3) | Vote of the validators, then a guardian | Ecosystem / public goods |

There is also a future fourth channel — **Retroactive Public Goods Funding (RPGF)** — planned for Year 2 onward, drawing from the on-chain treasury via a quarterly vote with weighted ballots.

---

## 1. Genesis contributor pool (3M KRN)

The 3% genesis allocation reserved for early contributors is the single largest channel for contributor compensation in Year 1, because the on-chain treasury starts empty.

### Who qualifies as an early contributor

Anyone who, **before mainnet launch**, contributed work that materially advanced the project. Examples:

- Significant code contributions (features, infrastructure, tooling) to the reference implementation
- Substantive audit work (paid security audits are separately compensated through the Foundation; what this covers is volunteer security review beyond that)
- Documentation work (specification, whitepaper, formal models)
- Skald applications that bootstrap the ecosystem
- Validator software (alternative client implementations, in other languages)
- Wallets, explorers, and tooling that bridge users to the protocol (including extensions to **Heimdall**; see [setup-heimdall-operator.md](setup-heimdall-operator.md))

### Allocation process

Allocations are decided by the **Foundation** in consultation with the founder and any other recognized contributors. The process:

1. **Contribution log**: a public on-chain registry (or, until that's built, a public GitHub doc) of recognized contributions and their attribution.
2. **Allocation proposals**: the Foundation publishes individual proposals: "X mukrn to address Y for contribution Z, vesting 3 years with 6-month cliff."
3. **Public comment period**: 14 days for community feedback on each proposal.
4. **Foundation signoff and execution**: the Foundation releases the KRN from the contributor pool address to the recipient (cliff-and-vest enforced off-chain by holding the locked KRN).

### Vesting

Each individual grant from the pool vests **linearly over 3 years with a 6-month cliff**. This is shorter than the founder's 4-year vest because individual contributions are typically more discrete in time (a feature shipped, an audit completed) than the founder's open-ended responsibility.

### What you don't get

- **Forward contracts.** You can't claim future contributions in advance. Allocations are retroactive — for work already delivered or in delivery.
- **Disproportionate weight.** No single contributor (other than the founder) should hold > 0.5% of supply from this pool. If your contribution merits more, it goes through Foundation grants or treasury grants instead.
- **Pseudonymous lump-sum.** Recipients need a verifiable identity (real or stable pseudonym with consistent track record). Anonymous large grants invite optics problems.

---

## 2. Foundation grants (14M KRN pool)

The 14% Foundation pool is meant primarily for **operational** spending: paying auditors, infrastructure providers, the legal entity itself, and any future core-team employees. But it can also disburse grants to contributors when the work is strategic enough to warrant Foundation-level prioritization.

### What Foundation grants typically pay for

- **Audits.** The Foundation contracts and pays; [post-code-roadmap.md](post-code-roadmap.md) gives the estimates.
- **Core development hires.** If/when the Foundation hires a full-time developer, security engineer, or product lead.
- **Strategic partnerships.** L1 integrations (e.g., a wallet partnership), bridges to other chains, exchange listings.
- **Bug bounties.** Critical vulnerability rewards. Tier 1 (consensus-level) bounties can reach 5-10% of the total Foundation pool for severe findings.
- **Public-facing legal and compliance.** Trademarks, KYC/AML for any partners that require it.

### Process

The Foundation operates per its bylaws (set up with the Foundation). Standard practice:

- **Board approval** for expenditures > 100 000 KRN.
- **Custody of the pool** by a rule of the Foundation, for instance the agreement of three of five board members ([setup-foundation.md](setup-foundation.md), Step 3).
- **Quarterly public reporting** of expenditures.
- **Annual external audit** of Foundation finances.

### Why this is separate from on-chain treasury

The payments of the on-chain treasury (next section) are voted by the validators. That's great for community-aligned decisions, but inappropriate for hiring decisions, audit contracts, or anything requiring legal accountability or confidentiality. The Foundation handles those — same model as Ethereum Foundation, Tezos Foundation, Cosmos Stiftung.

---

## 3. On-chain treasury grants

The on-chain treasury grows continuously from issuance: a share of every block reward flows in, 5% on a devnet. It funds **community-governed** projects that should be visible and accountable.

### Mechanics

The on-chain treasury is an address that has no key, and its cycle is a set of rules of the protocol (see [`governance.md`](governance.md) §"Treasury cycle"). The bond of a proposal and the length of each phase, in blocks, are constants that the genesis of a network fixes: the bond is 10 KRN on a devnet.

1. **Submission**: whoever holds the bond submits a proposal, with its recipients and its amounts.
2. **Vote**: the validators vote, each with the square root of its weight. The `yes` are more than half, and the `yes` and the `no` add up to a quarter of all the weights at least.
3. **Execution**: the vote pays nothing. The first guardian of the treasury releases the payment or cancels it, or two others release it together after a delay. One that nobody releases before the end of its wait is rejected.

### What treasury grants typically pay for

- **Ecosystem projects**: developer tooling, libraries, indexers, alternative clients.
- **Education**: tutorials, video courses, translation of docs.
- **Conferences and events**: meetups, hackathons, sponsorship of relevant gatherings.
- **Open-source applications**: novel Skald applications that benefit the network.
- **Research**: ongoing research into protocol improvements (e.g., better consensus, better Skald features).

### Year 1 expectations

The treasury starts at 0 KRN at mainnet launch and grows from issuance, which falls as the share of the supply that is staked rises to its target. By calculation, on 100 000 000 KRN with the parameters of a devnet: with a quarter of the supply staked, 3 125 000 KRN are minted in a year and 156 250 of them go to the treasury; with half of it staked, 250 000 and 12 500.

This is intentionally modest in Year 1. Larger ecosystem investments come from Foundation grants until the treasury matures.

---

## 4. Retroactive Public Goods Funding (RPGF) — planned for Year 2+

The Optimism collective pioneered **Retroactive Public Goods Funding**: every ~6 months, an enveloped batch of public-goods contributions is funded based on *impact already delivered*, not promises for future work. The selection is made by a panel of "badge-holders" with weighted votes.

RPGF is planned for Kern starting Year 2:

- **Enveloppe** : a fixed share of treasury reserves, suggested 25-50% per quarter
- **Badge-holders** : initially the Foundation board; expanded over time to include recognized ecosystem contributors
- **Voting** : quadratic-with-stake-weighted (the same mechanism already implemented in the treasury cycle)
- **Eligibility** : only retrospectively — projects shipped 6-24 months before the funding round
- **Public review** : selections published with rationale; appeals window of 14 days

Why Year 2 and not Year 1: RPGF needs (a) enough treasury to fund a meaningful round, and (b) a track record of shipped work to evaluate. Year 1 is too early for both.

When RPGF goes live, an existing Skald contract template will codify the rules. Until then, the treasury is the default mechanism for community-funded ecosystem work.

---

## 5. Transaction fees: the always-on baseline

In addition to all the above, every contributor who runs a validator earns transaction fees and block rewards proportional to their effective stake. This is the always-on baseline that doesn't require any program, application, or vote.

For a contributor who is *also* a validator (running infrastructure as part of their contribution), the math:

- Block reward earned by their validator ÷ 1000 (rough share assuming 1000 validators eventually)
- Commission from delegators (default 10% of delegator rewards)
- Transaction fees from included txs

Kern promises no return: what a validator receives depends on how much of the supply is staked, on what the treasury takes, on its delegators, and on its being there ([tokenomics.md](tokenomics.md), section 8).

---

## 6. What incentives this structure creates

The deliberate design:

- **Pre-mainnet contributors are paid from genesis** (3% pool) — they bear the highest risk (no network exists yet), they get the most concentrated allocation.
- **Operational and strategic work is paid by Foundation** — accountable, off-chain, with legal continuity.
- **Ecosystem and public-goods work is paid by on-chain treasury** — community-governed, transparent, on-chain auditable.
- **Validators are paid by network use** — the more activity, the more they earn; aligns infrastructure quality with network success.

This is the same multi-channel structure most successful L1s have converged on. Kern's contribution is to wire it cleanly with on-chain primitives (the votes and the payments of the treasury are transactions, so is the report of an equivocation, and anyone who holds KRN can delegate) rather than to reinvent the financial logic.

---

## Reference

- Genesis distribution: [`tokenomics.md`](tokenomics.md) §4
- Treasury cycle implementation: [`governance.md`](governance.md)
- Staking and delegation: [`staking.md`](staking.md)
- Code: [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py) (the votes of a treasury proposal, the release and the refusal of a payment)
