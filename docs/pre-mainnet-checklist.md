# Pre-Mainnet Checklist

This document is the canonical checklist for everything that must be complete before Kern launches the **Midgard mainnet**. It exists so that no critical item is forgotten under deadline pressure.

**Owner**: Nicolas Van Eeckhout (founder) and the Foundation board (once incorporated).

**Source of truth**: this file. If a step is missing here, it does not block mainnet — but if you're about to add a new milestone, add it here first so it can be tracked.

---

## Status legend

- ✅ Done
- 🟡 In progress
- 🔵 Planned (not started)
- ⛔ Blocked
- N/A Not applicable

---

## A. Code readiness

| Item | Owner | Status |
|---|---|---|
| The node runs on structure version 1 ([api-stability.md](api-stability.md), section 9) | Founder | ✅ |
| Review of the implementation by a cryptographer | Foundation | 🔵 |
| 5224 tests passing, none skipped | Founder | ✅ |
| Real BN254 pairing via py_ecc functional | Founder | ✅ |
| Every Python file carries SPDX-License-Identifier: Apache-2.0 | Founder | ✅ |
| Every Python file credits Nicolas Van Eeckhout (founder) | Founder | ✅ |
| Originality audit passed (no copied code) | Founder | ✅ |
| AUTHORS file at repo root naming Nicolas as founder | Founder | ✅ |
| API stability spec written: [api-stability.md](api-stability.md) | Founder | ✅ |
| API stability spec frozen, at the first stable release | Founder | 🔵 |
| Sample wallet CLI (`scripts/kern_wallet.py`) operational | Founder | ✅ |
| Genesis program: `scripts/genesis_v1.py` | Founder | ✅ |
| Devnet bootstrap script: `networks/devnet_bootstrap.py` | Founder | ✅ |
| All markdown internal links resolve | Founder | ✅ |
| mkdocs site builds without errors | Founder | ✅ |
| Release candidates tagged and signed ([release-tagging.md](release-tagging.md)) | Founder | ✅ |

---

## B. Documentation

| Item | Owner | Status |
|---|---|---|
| Whitepaper: [whitepaper.md](whitepaper.md) | Founder | ✅ |
| Executive summary published: [executive-summary.md](executive-summary.md) | Founder | ✅ |
| Tokenomics finalized: [tokenomics.md](tokenomics.md) | Founder | ✅ |
| Staking + delegation spec: [staking.md](staking.md) | Founder | ✅ |
| Contributors program spec: [contributors-program.md](contributors-program.md) | Founder | ✅ |
| Setup guides published: [setup-guides.md](setup-guides.md) | Founder | ✅ |
| Originality and attribution doc: [originality-and-attribution.md](originality-and-attribution.md) | Founder | ✅ |
| API reference complete: [api.md](api.md) | Founder | ✅ |
| Roadmap actualized: [roadmap.md](roadmap.md) | Founder | ✅ |
| Governance spec complete: [governance.md](governance.md) | Founder | ✅ |
| Documentation site published | Foundation | 🔵 |
| Documentation site has search, dark mode, mobile responsive | Foundation | ✅ (mkdocs ready) |
| Translations to French (Nicolas's native language) | Community | 🔵 |

---

## C. Foundation legal setup

Per [setup-foundation.md](setup-foundation.md):

| Item | Owner | Status |
|---|---|---|
| Jurisdiction decided (recommended: Estonian Foundation (Sihtasutus)) | Founder | 🔵 |
| Initial board members identified and recruited (5 people, 2 from different EU countries) | Founder | 🔵 |
| Legal counsel engaged (Estonian foundation law) | Founder | 🔵 |
| Statutory auditor engaged (a member of the Estonian Auditors Association) | Foundation | 🔵 |
| Foundation statutes drafted and notarized | Foundation + counsel | 🔵 |
| Foundation registered with Estonian Business Register (or alternative jurisdiction registry) | Counsel | 🔵 |
| Foundation registry code obtained | Counsel | 🔵 |
| Foundation bank account opened | Foundation | 🔵 |
| Foundation bylaws (rules of procedure) approved by board | Foundation board | 🔵 |
| Foundation GPG key generated and published | Foundation | 🔵 |
| Conflict-of-interest policy adopted | Foundation board | 🔵 |
| Whistleblower policy adopted | Foundation board | 🔵 |
| Initial capital deposited (≥ 50 000 EUR equivalent) | Founder | 🔵 |
| Custody of the founder allocation written and rehearsed (2-of-3) | Founder | 🔵 |
| Custody of the Foundation pool written and rehearsed (3-of-5) | Foundation board | 🔵 |
| Custody of the contributors pool written and rehearsed (3-of-5) | Foundation board | 🔵 |
| Custody of the validator bootstrap pool written and rehearsed (2-of-3) | Foundation board | 🔵 |

---

## D. Audits

| Item | Owner | Status |
|---|---|---|
| Audit cycle 1 firm engaged | Foundation | 🔵 |
| Audit cycle 1 engagement letter signed | Foundation + auditor | 🔵 |
| Audit cycle 1 kickoff meeting completed | Foundation + auditor | 🔵 |
| Audit cycle 1 report received | Auditor | 🔵 |
| Audit cycle 1 findings: Critical fixed | Founder | 🔵 |
| Audit cycle 1 findings: High fixed | Founder | 🔵 |
| Audit cycle 1 findings: Medium addressed (fixed or accepted) | Founder | 🔵 |
| Audit cycle 2 firm engaged (re-audit of fixes) | Foundation | 🔵 |
| Audit cycle 2 report received | Auditor | 🔵 |
| Audit cycle 2 findings: any remaining Critical/High fixed | Founder | 🔵 |
| Public audit reports published on the documentation site, once there is one, and in the repository until then | Foundation | 🔵 |
| Originality attestation included in each audit report | Auditor | 🔵 |
| First stable release tagged (post-audit) | Founder | 🔵 |

---

## E. Networks

| Item | Owner | Status |
|---|---|---|
| Devnet operational (3-validator local network) | Founder | ✅ |
| Previewnet design finalized (~30 validators application-gated) | Foundation | 🔵 |
| Previewnet launched | Foundation | 🔵 |
| Previewnet stability validated (30 days uptime, no consensus stalls) | Foundation | 🔵 |
| Yggdrasil testnet design finalized | Foundation | 🔵 |
| Yggdrasil testnet genesis prepared | Founder | 🔵 |
| Yggdrasil testnet validators recruited (5-10 initial) | Foundation | 🔵 |
| Yggdrasil testnet launched | Foundation | 🔵 |
| Yggdrasil testnet faucet operational | Community / Foundation | 🔵 |
| Yggdrasil testnet stability validated (60 days uptime) | Foundation | 🔵 |
| Yggdrasil testnet block explorer deployed (**Heimdall** ships with the repository; needs deployment) | Foundation | 🟡 |
| Yggdrasil testnet wallet integration (beyond the reference script) | Community / Foundation | 🔵 |
| Public testnet stress test: 1M tx without consensus issues | Community + Foundation | 🔵 |
| Rollup demo (needs transactions that settle a rollup, which do not exist) | Founder / Community | 🔵 |

---

## F. Economy

| Item | Owner | Status |
|---|---|---|
| Genesis distribution finalized (100M KRN, 70/10/14/3/2 + 1% bootstrap baker; the table is `genesis.json`) | Founder + Foundation board | ✅ |
| Founder vesting schedule documented (4y, 1y cliff) | Founder + Foundation | ✅ |
| Contributors pool allocation policy: [contributors-program.md](contributors-program.md) | Founder + Foundation | ✅ |
| Foundation pool and on-chain treasury at distinct addresses | Founder + Foundation | ✅ |
| **Several independent validators in the genesis** (the plan has one, with 1M KRN of stake, and no transaction adds a validator: those of the genesis are those of the network, [setup-validator.md](setup-validator.md)) | Founder + Foundation | 🟡 |
| Initial contributor grants identified | Foundation | 🔵 |
| Decision on the public allocation, sold or not, with securities counsel first | Foundation board | 🔵 |
| If it is sold: mechanism decided (ICO / Dutch auction / LBP / staged) | Foundation board | 🔵 |
| If it is sold: legal review complete (securities classification under MiFID II / Prospectus Regulation per jurisdiction; MiCA only for genuinely non-financial-instrument ancillary tokens) | Securities counsel | 🔵 |
| If it is sold: jurisdictional restrictions documented (KYC + IP geofence) | Foundation | 🔵 |
| If it is sold: platform selected | Foundation | 🔵 |
| If it is sold: runbook published | Foundation | 🔵 |
| Validator bootstrap pool distribution rules finalized | Foundation | 🔵 |
| KRN ticker reserved on the lists of tickers | Foundation | 🔵 |

---

## G. Operational infrastructure

| Item | Owner | Status |
|---|---|---|
| Foundation operations runbook | Foundation | 🔵 |
| Validator operations runbook: [setup-validator.md](setup-validator.md) | Founder | ✅ |
| Incident response playbook (consensus halt, exploit, slashing event) | Foundation + Founder | 🔵 |
| Bug bounty program designed | Foundation | 🔵 |
| Bug bounty program funded (target: 5-10% of Foundation pool reserved) | Foundation | 🔵 |
| Bug bounty platform selected, or self-hosted | Foundation | 🔵 |
| Security disclosure policy published | Foundation | 🔵 |
| Security GPG keys published on Foundation site | Foundation | 🔵 |
| Public communication channels established (forum, Twitter, Discord/Matrix) | Foundation | 🔵 |
| Crisis communication plan (e.g., "what to say if chain halts for 1 hour") | Foundation | 🔵 |

---

## H. Genesis ceremony preparation

Per [setup-foundation.md](setup-foundation.md) Step 8:

| Item | Owner | Status |
|---|---|---|
| Final addresses of the pools, the validators and the guardians confirmed, for the network of the genesis | Foundation | 🔵 |
| Final genesis generated and reviewed | Foundation + Founder | 🔵 |
| Final genesis_vesting.json generated and reviewed | Foundation | 🔵 |
| Foundation board members convene (in-person or secure video) | Foundation board | 🔵 |
| Hash of the block of level 0 and SHA-256 of its file recorded | Founder | 🔵 |
| Each board member signs hash with personal GPG key | Foundation board | 🔵 |
| Foundation GPG key signs the file of the genesis | Foundation | 🔵 |
| Genesis pinned to IPFS (CID recorded) | Founder | 🔵 |
| Genesis published to GitHub release tag `midgard-genesis` | Founder | 🔵 |
| Genesis published to Foundation website with SHA-256 + IPFS CID + signature | Foundation | 🔵 |
| Genesis archived to Internet Archive (`archive.org`) | Foundation | 🔵 |
| Notarized printout in Foundation records | Foundation + notary | 🔵 |
| Community verification window: 7 days minimum | Public | 🔵 |
| Public announcement of Midgard launch date | Foundation | 🔵 |

---

## I. Day-of-launch

| Item | Owner | Status |
|---|---|---|
| Initial validator set ready (5-10 validators with hardware, keys, monitoring) | Foundation + validators | 🔵 |
| Initial validators on-call for first 72 hours | Validators | 🔵 |
| Foundation board on standby for incident response | Foundation board | 🔵 |
| First block produced from agreed genesis (level 1) | Validators | 🔵 |
| Mainnet announcement (Twitter, blog, press) | Foundation | 🔵 |
| Public RPC endpoint live | Community / Foundation | 🔵 |
| Block explorer live (**Heimdall** at canonical Foundation-operated URL) | Foundation | 🔵 |
| Public allocation distributed, as it is decided (post-genesis) | Foundation | 🔵 |
| Foundation vesting starts (founder + contributors clocks running) | Foundation | 🔵 |

---

## J. Post-launch (first 30 days)

| Item | Owner | Status |
|---|---|---|
| 99%+ uptime achieved (no consensus halt > 5 min) | Validators | 🔵 |
| First governance proposal submitted and processed end-to-end | Community | 🔵 |
| First treasury proposal submitted and processed | Community | 🔵 |
| Bug bounty program live and accepting reports | Foundation | 🔵 |
| First quarterly financial report (Foundation pool spending) | Foundation | 🔵 |
| Validator set grows (needs a transaction that registers a validator, which does not exist) | Network | ⛔ |
| First rollup settled on Midgard (the same) | Community | ⛔ |
| Public retrospective published (what went well, what didn't) | Foundation | 🔵 |

---

## Critical path summary

The critical path from today to Midgard live:

```
Today, a release candidate
  │
  ├─→ Foundation incorporation             [3 months]
  │   ├─→ Audit cycle 1 engagement
  │   └─→ Decision on the public allocation
  │
  ├─→ Review by a cryptographer
  │
  ├─→ Audit cycle 1 conducted              [2 months]
  │
  ├─→ Audit findings remediation            [1 month]
  │
  ├─→ Yggdrasil testnet stability validation [2 months]
  │
  ├─→ Testnet fixes                         [2-4 weeks]
  │
  ├─→ Audit cycle 2                         [1 month]
  │
  ├─→ If the public allocation is sold: the sale [1 month, can parallel with audit cycle 2]
  │
  ├─→ Genesis ceremony preparation          [2 weeks]
  │
  └─→ Midgard launch                        Day 0
```

The durations are estimates. No date is set.

---

## Sign-off

When all items in sections A through H are ✅, and the Foundation has formally voted to proceed:

- **Founder signature**: Nicolas Van Eeckhout, dated _______
- **Foundation board signatures**: collected at the launch-authorization meeting, dated _______
- **Audit firm attestation**: cycle 2 final report received, dated _______

Mainnet launch is authorized upon these three signatures.

---

## Reference

- [setup-foundation.md](setup-foundation.md) — Foundation incorporation steps
- [setup-auditor.md](setup-auditor.md) — Audit engagement workflow
- [setup-validator.md](setup-validator.md) — Validator setup
- [tokenomics.md](tokenomics.md) — Economic design
- [roadmap.md](roadmap.md) — Three-track roadmap (code / networks / operations)
