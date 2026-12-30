# Post-Code Roadmap — From a release candidate to Midgard Mainnet

This document is the roadmap for the work around the code: a legal entity, audits, a test network, a genesis, and a sale of the public allocation only if one is decided. The code is a release candidate, and has work of its own before a network that holds value: a review by a cryptographer, and what [roadmap.md](roadmap.md) and [pre-mainnet-checklist.md](pre-mainnet-checklist.md) list. Budgets and durations are estimates, and no date is set.

It is the canonical reference for:
- The 6 phases that bring Kern from a release candidate to "Midgard mainnet live"
- The dependencies between phases (what blocks what)
- Indicative budgets and timelines
- Decision points where execution choices need to be made

**Owner**: Nicolas Van Eeckhout (founder) until Foundation incorporation, then jointly with the Foundation board.

---

## Overview

```
Today, a release candidate
  │
  ▼
┌────────────────────────────────────────┐
│ Phase 1: Foundation incorporation       │  ~3 months   €40-60k
│ (Estonian Foundation (Sihtasutus) recommended)             │
└──────────────┬─────────────────────────┘
               │ unlocks everything below
               ▼
        ┌────────────────────┐
        │ Phase 2: Audit 1   │  ~2-3 months   €100-200k
        │ and its fixes      │  then ~1-2 months of fixes
        └─────────┬──────────┘
                  │
                  ▼
        ┌────────────────────┐
        │ Phase 3: Yggdrasil │  ~2 months   €15-30k
        │ testnet launch     │
        └─────────┬──────────┘
                  │
                  ▼
        ┌────────────────────┐
        │ Phase 4: testnet   │  ~2 months   €50-80k
        │ fixes + audit 2    │
        └─────────┬──────────┘
                  │
                  ▼
        ┌────────────────────┐
        │ Phase 5: if the    │  ~1 month   €30-50k
        │ public allocation  │
        │ is sold            │
        └─────────┬──────────┘
                  │
                  ▼
        ┌────────────────────┐
        │ Phase 6: Midgard   │  Day 0
        │ mainnet genesis    │
        └────────────────────┘
```

**Total indicative budget**: €275-510k over the period, securities counsel included.

Numbers are estimates. Actuals depend on the audit firm selected, the legal jurisdiction, and what is decided on the public allocation.

---

## Phase 1 — Foundation incorporation (Estonian Foundation / Sihtasutus recommended)

### Why first

The Foundation is the legal entity that holds the KRN allocation, signs the genesis ceremony, contracts with auditors, and represents Kern in regulatory dialogue. Until it exists, every other phase is blocked from execution because:

- Audit firms require a contracting entity (not an individual)
- A sale of the public allocation, if one is decided, requires a regulated legal vehicle
- Validators are reluctant to commit to an unregistered project
- Regulators (FSMA, AMF, Finantsinspektsioon, BaFin, etc.) want a counterparty to interact with

### Recommended jurisdiction

**Estonian Foundation (Sihtasutus)** is the recommended structure because:

1. It is a non-profit form natively recognized across the EU under freedom-of-establishment
2. Estonia has the most established crypto-friendly legal framework in the EU, with Finantsinspektsioon precedent on MiCA implementation
3. e-Residency enables remote operation from Brussels with no physical relocation
4. ~3x lower annual cost than Belgian or Swiss alternatives — more budget for security audits
5. Belgian moral rights law (Art. XI.165) continues to protect founder attribution regardless of Foundation jurisdiction

Alternatives considered:

| Form | Pros | Cons |
|---|---|---|
| **Estonian Foundation / Sihtasutus** (recommended) | EU native; lowest annual cost; e-Residency-friendly; established crypto-precedent | Founder must obtain e-Residency for remote operation (≈1 month) |
| Belgian AISBL | Brussels-proximity; FSMA dialogue easier if STO templates approved there first | Higher annual cost; slower notary processes |
| Swiss Stiftung (Zug) | Strongest crypto-precedent (Ethereum, Solana) | Outside EU; subject to FINMA's stricter line on token issuance post-2022; significantly more expensive |
| Cayman Foundation | Tax-efficient | Reputational baggage; EU institutions less receptive |

### Steps and budget

| Step | Owner | Indicative cost | Indicative time |
|---|---|---:|---|
| Obtain Estonian e-Residency for Nicolas (https://www.e-resident.gov.ee/) | Founder | €100 application fee | 3-5 weeks |
| Engage Estonian foundation counsel | Founder | €3-8k retainer | 2 weeks |
| Identify board members (3-5 people, no nationality requirement) | Founder | — | 4-6 weeks |
| Draft foundation deed + statutes (põhikiri) in Estonian + English | Counsel + Founder | €5-15k | 3 weeks |
| Digital notarisation via e-Notary | Counsel | €500-1 500 | 1 week |
| Registration with Estonian Business Register (Äriregister) | Counsel | (included) | 1 week |
| Open Foundation bank account | Foundation | €0 | 2-4 weeks |
| Engage statutory auditor (Estonian Auditors Association member) | Foundation | €5-12k/year | 2 weeks |
| Write and rehearse the custody of the pools ([setup-foundation.md](setup-foundation.md), Step 3) | Foundation board + Founder | — | 1 week |
| Adopt internal policies (conflict of interest, whistleblower, document retention) | Foundation board | €3-7k | 4 weeks |
| **Phase 1 total** | | **€40-60k** | **~2-3 months** |

The steps above add up to €17-44k, and a website made outside adds €5-15k (below): the total keeps a margin.

### Deliverables

- Sihtasutus incorporated and registered with Estonian Business Register (registry code obtained)
- Statutory auditor engaged
- Foundation bank account operational
- Custody rules written for: Foundation pool (3-of-5), founder vesting (2-of-3), contributors pool (3-of-5), validator bootstrap pool (2-of-3)
- Initial capital deposited (≥ €50k equivalent)
- Internal policies adopted

### Key decision points

- **Initial Foundation board composition**: who has the credibility and time to serve? Recommended composition: 2 from Belgium, 1 from Germany, 1 from France, 1 from a Nordic country. Mix of legal, technical, and economic backgrounds.
- **Foundation operating budget for year 1**: typical ranges are €300k-800k including audit costs, staffing, infrastructure, and reserve. Founder contribution vs early treasury vs delayed funding through a sale, if one is decided.
- **Foundation logo, brand, website**: outsourced or in-house? Budget €5-15k for a clean web presence.

---

## Phase 2 — Audit cycle 1 and its fixes

### What it is

A specialized security firm reviews the full Kern codebase over 6-12 weeks. The output is a public audit report classifying findings as Critical / High / Medium / Low / Informational, with a description of each issue and the recommended remediation.

Its findings are fixed before the testnet of Phase 3 starts.

### Choosing the firm

No firm is engaged. The Foundation asks several firms for a proposal, and compares scope, methodology, team and price. The costs of this phase are estimates, not quotes.

### Steps and budget

| Step | Owner | Indicative cost | Indicative time |
|---|---|---:|---|
| Prepare audit RFP (scope, code repo access, deliverables, timeline) | Foundation + Founder | €0 | 2 weeks |
| Send RFP to 3-5 firms | Foundation | €0 | 1 week |
| Compare proposals, interview teams, select firm | Foundation board | €0 | 2-3 weeks |
| Engagement letter signed | Foundation + Auditor | (included) | 1 week |
| Kickoff meeting | Both | (included) | 1 day |
| Audit execution | Auditor | €100-200k | 8-12 weeks |
| Findings report (preliminary) | Auditor | (included) | (within audit) |
| Fix all Critical findings | Founder + audit firm review | — | 2-4 weeks |
| Fix all High findings | Founder | — | 2-3 weeks |
| Address Medium findings (fix or document acceptance) | Founder | — | 1-2 weeks |
| Update test suite | Founder | — | 1 week |
| **Phase 2 total** | | **€100-200k** | **~2-3 months, then ~1-2 months of fixes** |

### Deliverables

- Signed engagement letter
- Public audit report (PDF) with all findings
- Findings categorized by severity
- Recommended remediations for each
- Originality and authorship attestation (auditor confirms Kern code is original; relevant for moral rights protection)
- All Critical and High findings remediated
- Medium findings either fixed or documented with acceptance rationale
- The first stable release tagged, whatever its number ([release-tagging.md](release-tagging.md))

### What this internal security review prepared

The internal review documented in [`security-review-v11rc.md`](security-review-v11rc.md) already surfaced and fixed 7 findings (2 critical, 2 major, 2 medium, 1 minor). This is **what the audit team won't have to find for us** — saving roughly 1-2 weeks of their time. Don't expect this to halve the audit cost; it improves the quality of what the audit catches.

---

## Phase 3 — Yggdrasil testnet launch (after the first audit)

### What it is

A public testnet that mirrors the planned Midgard mainnet topology. Validators and users interact with real Kern code under real-world conditions. Issues that don't surface in unit tests (network partitions, mempool DoS, edge cases in BFT under load) emerge here.

This phase starts once the fixes of the first audit are in. The testnet is where they are tried under real conditions, and what it shows is fixed before the second audit.

### Steps and budget

| Step | Owner | Indicative cost | Indicative time |
|---|---|---:|---|
| Genesis design for Yggdrasil (validator set, faucet allocation, initial token distribution) | Founder | — | 1 week |
| Recruit 5-10 initial validators (Foundation contacts) | Foundation | €0 | 4 weeks |
| Validator hardware/cloud setup (each runs ~€100-500/month) | Validators | (their cost) | 2 weeks |
| Faucet program + frontend ([setup-explorer-ops.md](setup-explorer-ops.md), Step 7) | Community / Founder | €5-10k | 2 weeks |
| Block explorer (Heimdall — already shipped; needs deployment + ops) | Foundation | €5-15k (hosting + Grafana) | 1 week to deploy |
| Yggdrasil launch event | Foundation | €0 | 1 day |
| Monitoring and incident response | Foundation + validators | ongoing | continuous |
| 60-day stability validation | Foundation | €0 | 2 months |
| **Phase 3 total** | | **€15-30k** | **~2 months** |

### Deliverables

- Yggdrasil testnet operational with 5-10 validators
- Faucet operational (users can request testnet KRN)
- Block explorer operational (the official **Heimdall** explorer + monitoring stack, see [setup-heimdall-operator.md](setup-heimdall-operator.md))
- 60 days of stability data (uptime, no consensus halts > 5 min)
- Public testnet stress test report (1M+ tx without consensus issues)

### Key decision points

- **Validator selection**: who are the initial 5-10? Recommended: 2-3 Foundation-operated, 5-7 community/professional validators. The Foundation pays them validator subsidies for the testnet duration.
- **Faucet limits**: how much KRN per request? Recommended: 100 KRN per address per day, with global rate limiting.

---

## Phase 4 — Testnet fixes + audit cycle 2

### What it is

Fix what the testnet showed, then run a second (shorter) audit to verify that the fixes of the first audit and of the testnet work and didn't introduce new issues. It ends before the mainnet.

### Steps and budget

| Step | Owner | Indicative cost | Indicative time |
|---|---|---:|---|
| Fix what the testnet showed | Founder | — | 2-4 weeks |
| Deploy the fixes on the testnet | Validators | (covered in P3) | 1 week |
| Audit cycle 2 (re-audit of fixes only) | Audit firm (same or different) | €30-50k | 3-5 weeks |
| Cycle 2 report | Auditor | — | 1 week |
| **Phase 4 total** | | **€50-80k** | **~2 months** |

### Deliverables

- What the testnet showed, fixed
- Cycle 2 audit report (public)

---

## Phase 5 — If the public allocation is sold

### What it is

The genesis distribution allocates 70% of KRN supply to the public. Whether and how it is sold is not decided. This phase takes place only if a sale is decided; the other pools are provisioned in any case.

A sale would be **the highest-regulatory-risk phase** of the entire roadmap. Which rules apply is for counsel to say: [pre-mainnet-checklist.md](pre-mainnet-checklist.md) asks for that review. Engage securities counsel BEFORE deciding on a sale, and before designing its mechanism.

### Mechanisms

| Mechanism | How it works | Pros | Cons |
|---|---|---|---|
| ICO (fixed price) | Buyers pay an announced rate over a window | Simple, well-understood | Lottery dynamics; bot domination |
| Dutch auction | Price starts high, drops until clears | Market-clearing price | Complex to communicate |
| LBP (Liquidity Bootstrapping Pool) | Continuous price discovery via a weighted pool | Smooth distribution | Requires DEX infrastructure |
| Staged sale (private → strategic → public) | Tiered access with KYC and lockups | Allows institutional participation | Slower |
| Allocation without a sale | By community participation criteria | No sale | Limited treasury runway |

### Conditions

No mechanism is chosen. A sale, if one is decided, comes with:

- KYC and AML screening
- Jurisdictional geofencing (no US persons during Reg S window; no Cuba/Iran/etc.)
- Lockups, if it is staged: 18 months for a private stage, 12 for a strategic one, 6 for the public one (smooth supply increase)

The Kern Foundation (Estonian Sihtasutus) would contract with a licensed entity in the EU to operate the sale.

### Steps and budget

| Step | Owner | Indicative time |
|---|---|---|
| Engage securities counsel | Foundation | 2 weeks |
| Design sale mechanism + legal opinion | Foundation + counsel | 4 weeks |
| Select sale platform, or build one | Foundation | 4 weeks |
| Marketing and community outreach | Foundation | continuous |
| KYC/AML provider integration | Foundation | 2 weeks |
| Sale execution | Foundation | 2-4 weeks |
| Provisioning of the Foundation pool (14% of supply) | Foundation | 1 day |
| Founder allocation provisioning (10%, 4-year vest) | Foundation + Founder | 1 day |

**Phase 5 total**: €30-50k, and €30-60k for securities counsel, over ~1 month of execution. These are estimates for the whole phase: no step has a budget of its own.

### Deliverables

- Securities legal opinion (private and confidential)
- Sale mechanism documentation (public)
- Sale platform live
- KYC/AML screening operational
- Sale executed; the pools provisioned
- Genesis allocations file finalized

### Key decision points

- **Token price**: discovered by mechanism (auction) or set by Foundation (ICO)? Not decided.
- **Total raised vs. number of holders**: optimize for *number* of holders (broader distribution) over *amount raised* (vanity metric). 10 000 small holders > 100 whales.

---

## Phase 6 — Midgard mainnet launch

### What it is

The genesis ceremony where the Foundation board, with the founder, signs the final `genesis.json` and the validator network begins producing blocks.

This is the irreversible event. Once block 1 is produced, the chain is live and the KRN tokens have economic value.

### Steps and budget

| Step | Owner | Indicative time |
|---|---|---|
| Final genesis.json construction (final addresses, balances, validators) | Founder + Foundation | 1 week |
| Foundation board convenes for genesis ceremony | Foundation | 1 day |
| Each board member signs hash with personal GPG key | Foundation board | 1 day |
| Genesis pinned to IPFS, archived to archive.org | Foundation | 1 day |
| 7-day public verification window | Public | 7 days |
| Validators boot Midgard nodes | Validators | 1 day |
| Block 1 produced | Validators | (event) |
| Mainnet announcement | Foundation | 1 day |
| Distribution of the public allocation, as it is decided | Foundation | 1-3 days |
| Public RPC endpoint, block explorer go live | Community | 1 day |

**Phase 6 total**: €10-30k, over ~2 weeks of execution. It is an estimate for the whole phase: no step has a budget of its own.

### Deliverables

- Midgard mainnet live (block 1 produced)
- 5-10+ validators operating
- Public RPC, **Heimdall explorer**, wallet UI all functional
- The public allocation distributed, as it is decided
- Founder + Foundation + contributors + validator-bootstrap allocations live with respective vesting schedules
- Mainnet announcement published

---

## Cumulative budget summary

| Phase | Indicative cost |
|---|---:|
| Phase 1 — Foundation incorporation | €40-60k |
| Phase 2 — Audit cycle 1 | €100-200k |
| Phase 3 — Yggdrasil testnet | €15-30k |
| Phase 4 — Testnet fixes + audit cycle 2 | €50-80k |
| Phase 5 — If the public allocation is sold | €30-50k (excl. counsel ≈ €30-60k) |
| Phase 6 — Mainnet launch | €10-30k |
| **Cumulative total (low), counsel included** | **€275k** |
| **Cumulative total (high), counsel included** | **€510k** |

This is operational spend. The Foundation must also reserve operating budget for year 1 post-launch (incident response, ongoing audits, community support): €300-600k typical.

**Total Foundation runway needed at start of Phase 1**: ~€600k-1M (conservative) or ~€300k-500k (lean).

---

## Funding the runway

Three options for funding the €600k-1M:

1. **Founder bootstrap**: Nicolas + co-founders provide capital, Foundation reimburses via treasury post-launch
2. **Strategic backers**: angel investors / EU-aligned crypto funds provide capital. An allocation of KRN in exchange would be a sale: none is decided, and counsel comes first
3. **Grant**: a grant from another foundation

The realistic answer is probably a mix: **founder bootstrap + 1-2 strategic backers + a public innovation grant**.

---

## Critical-path summary

```
Month 0:  Start
Month 1:  Foundation counsel engaged, board recruited
Month 2:  Foundation board first meeting; audit RFPs out
Month 3:  Foundation incorporated (Estonian Business Register)
          Audit firm selected; audit cycle 1 kickoff
Month 4:  Audit cycle 1 in progress
Month 6:  Audit cycle 1 report received
Month 7:  Audit findings remediation
Month 8:  Yggdrasil testnet launched
Month 10: Yggdrasil 60-day stability validated
          Testnet fixes
          Legal design complete, if the public allocation is sold
Month 11: Audit cycle 2 in progress
Month 12: Audit cycle 2 complete
          Sale launched, if one is decided
Month 13: Sale concluded, if one is decided
          Genesis ceremony preparation
Month 14: Genesis ceremony
          Mainnet announcement
Month 15: Midgard live
```

This is one path: it counts a sale, and no delay. The estimate for the whole is **12-18 months**.

---

## What's NOT in this roadmap

Several activities run in parallel and are not gated by these phases:

- **Documentation translation** (French, German, Dutch, Spanish) — community-driven
- **Skald developer tooling** (IDE integration, debugger, simulator) — community + Foundation grants
- **EVM compatibility maturation** — rollup framework improvements continue
- **External integrations** (wallets, exchanges, on-ramps) — engaged when audit is complete

---

## Reference

- [`pre-mainnet-checklist.md`](pre-mainnet-checklist.md) — itemized list of every gate (the source of truth)
- [`setup-foundation.md`](setup-foundation.md) — operational steps for Foundation incorporation
- [`setup-auditor.md`](setup-auditor.md) — auditor engagement workflow
- [`setup-validator.md`](setup-validator.md) — validator setup
- [`tokenomics.md`](tokenomics.md) — KRN economic design
- [`security-review-v11rc.md`](security-review-v11rc.md) — internal security review input to audit
