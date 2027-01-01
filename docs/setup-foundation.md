# Setup Guide — Foundation Setup

**Audience**: Nicolas Van Eeckhout (founder), and the initial Foundation board members once recruited.

**Maintainer**: Nicolas Van Eeckhout (founder).

**Prerequisites**:
- Identity documents (passport, proof of address)
- Initial capital: 30 000 – 80 000 EUR for incorporation and first-year operating costs (varies by jurisdiction)
- Legal counsel familiar with non-profit / foundation law in the chosen jurisdiction
- A Unix shell for the commands of the genesis ceremony: PowerShell does not read them as they are
- Long-term commitment (5+ years) — the Foundation outlives any single product release

**What this guide covers**: Choose the right legal jurisdiction, incorporate the Foundation, organise the custody of the pools the Foundation holds, establish bylaws and governance, run the genesis ceremony.

**Critical**: The Foundation is the gating item for almost every other milestone. Without it: no audits can be contracted, no bug bounties can be paid, no Foundation pool can be held, nothing can be decided on the public allocation, no mainnet genesis can be signed.

**Estimated time**: 4–6 months from decision to operational Foundation.

---

## Decision 1 — Choose the legal jurisdiction

Four serious candidates. Each has tradeoffs.

### Option A — Swiss Stiftung (Foundation)

**Examples**: Ethereum Foundation (Zug), Tezos Foundation (Zug), Cardano Foundation (Zug), Cosmos Foundation (Zug, then dissolved).

| Aspect | Detail |
|---|---|
| Cost to incorporate | 30 000 – 50 000 CHF |
| Annual operating cost (legal + audit + admin) | 80 000 – 200 000 CHF |
| Time to incorporate | 2 – 4 months |
| Tax treatment | Tax-exempt if recognized as public benefit; otherwise 8.5% federal + cantonal |
| Brand value | Highest in crypto — "Zug Stiftung" is the gold standard |
| Geographic restriction on the founder | None — Nicolas can be Belgian and Foundation can be Swiss |
| Board requirement | Min 1 Swiss-resident board member |
| Reporting | Annual audited financials to the supervisory authority |

**Verdict**: Most credible globally, expensive, slow. Worth it if Kern aims to be a major L1.

### Option B — Estonian Foundation (Sihtasutus)

**Examples**: Used by several EU tech and blockchain initiatives leveraging Estonia's e-Residency programme. The Estonian Sihtasutus is the foundation-type non-profit under Estonian law (Sihtasutuste seadus), recognized across the EU as a non-profit legal person.

| Aspect | Detail |
|---|---|
| Cost to incorporate | 2 500 – 8 000 EUR (lower than Belgian/Swiss because of e-Residency tooling) |
| Annual operating cost | 10 000 – 40 000 EUR |
| Time to incorporate | 2 – 6 weeks (faster with e-Residency already issued) |
| Tax treatment | Generally tax-exempt for non-profit activities; corporate income tax 0% on retained profits, 22% on distributions only |
| Brand value | Strong in tech/blockchain — Estonia is the established crypto-friendly EU jurisdiction (MiCA-aligned, recognised regulator) |
| Geographic alignment with Nicolas | Operable remotely from Brussels via e-Residency; no need for physical relocation |
| Board requirement | Min 3 board members; no nationality requirement |
| Reporting | Annual report to the Estonian Business Register (Äriregister) |

**Verdict**: Strong fit for a tech-native, EU-wide L1 protocol. Estonia's e-Residency and digital-first administration make this the lowest-friction path for an EU-rooted founder operating internationally; the cost structure leaves more budget for audits and engineering. Recognised across the EU under the freedom-of-establishment principle.

### Option B-bis — Belgian AISBL (alternative)

**Examples**: Linux Foundation Europe, OpenSSL Foundation (in process).

| Aspect | Detail |
|---|---|
| Cost to incorporate | 5 000 – 15 000 EUR |
| Annual operating cost | 20 000 – 80 000 EUR |
| Time to incorporate | 1 – 3 months |
| Tax treatment | Generally tax-exempt for non-profit activities; 25% on commercial activities |
| Brand value | Moderate — well-known in EU, less so in US/Asia |
| Geographic alignment with Nicolas | Native — Nicolas can be founder + board member directly |
| Board requirement | Min 3 board members; nationalities of at least 2 EU countries |
| Reporting | Annual report to Service Public Fédéral Justice |

**Verdict**: Pragmatic alternative if proximity to FSMA (Belgium's regulator) or to Brussels-based EU institutions becomes a strategic factor. Higher annual cost than the Estonian path; comparable legal standing under EU law.

### Option C — Luxembourg Fondation

**Examples**: Some EU-focused crypto projects.

| Aspect | Detail |
|---|---|
| Cost to incorporate | 10 000 – 25 000 EUR |
| Annual operating cost | 40 000 – 100 000 EUR |
| Time to incorporate | 2 – 4 months |
| Tax treatment | Generally tax-exempt; minimum endowment ~50 000 EUR |
| Brand value | Moderate-high in EU financial circles |
| Geographic restriction on the founder | None |
| Board requirement | Min 3 board members |
| Reporting | Annual report to the Ministry of Justice |

**Verdict**: Middle ground between Belgian and Swiss. Strong financial/legal infrastructure.

### Option D — Wyoming DAO LLC (US)

**Examples**: Some newer DeFi protocols.

| Aspect | Detail |
|---|---|
| Cost to incorporate | 100 – 500 USD |
| Annual operating cost | 5 000 – 20 000 USD |
| Time to incorporate | 1 – 2 weeks |
| Tax treatment | Pass-through; LLC pays no entity tax |
| Brand value | Mixed — innovative, but US regulatory risk |
| Geographic alignment | None — Nicolas is Belgian, so this adds complexity |
| Board requirement | One "registered agent" in Wyoming; flexible governance |
| Reporting | Light |

**Verdict**: Cheap and fast but exposes the founder and the project to US securities and tax regulation. Not recommended for an EU-based founder building a protocol whose primary market is European institutional adoption.

### Recommendation

**Primary recommendation: Estonian Foundation (Sihtasutus).**

Reasoning:
- Nicolas, although based in Brussels, can operate the Foundation remotely via Estonia's e-Residency programme — no physical relocation required
- Estonia has the most established crypto-friendly legal framework in the EU, with regulator (Finantsinspektsioon) precedent on MiCA implementation and a well-tested foundation form (Sihtasutus)
- ~3x lower annual cost than Swiss or Belgian alternatives, leaving more of the early budget for security audits and engineering
- EU regulatory clarity (MiCA) applies the same to an Estonian, Belgian, or Swiss entity — the choice is operational, not regulatory
- Belgian moral rights (Article XI.165) continue to protect Nicolas's authorship regardless of where the Foundation is incorporated — see [originality-and-attribution.md](originality-and-attribution.md) §4
- Can be upgraded to a Swiss Stiftung later if the project's scale justifies the cost (Foundation transfers assets)

**Alternative recommendation: Belgian AISBL** — if proximity to FSMA (Belgium's regulator) or to Brussels-based EU institutions becomes a strategic factor (e.g., if Kern STO templates are first approved by FSMA, having the Foundation in the same jurisdiction may streamline dialogue).

**Alternative recommendation: Swiss Stiftung** — if Nicolas plans to raise significant private capital (5M+ EUR) and the additional cost is justified by the brand premium.

---

## Decision 2 — Confirm the choice

Before proceeding to Step 1, confirm:

- [ ] Jurisdiction: Estonian Foundation / Sihtasutus (or alternative — note your choice)
- [ ] Initial capital available: at least 50 000 EUR (covers incorporation + 6 months operating)
- [ ] Three board members identified (you + 2 others; Estonia has no nationality requirement for board members)
- [ ] e-Residency obtained or in progress (https://www.e-resident.gov.ee/) — required for remote operation by a non-Estonian resident
- [ ] Legal counsel engaged (in Estonia, with experience of foundations)
- [ ] Auditor engaged (Estonia: a member of the Estonian Auditors Association)

If any box is unchecked, address it before incorporation begins.

---

## Step 1 — Incorporate the Foundation (Estonian Sihtasutus path)

Working with your engaged legal counsel, and with e-Residency obtained:

1. **Draft the foundation deed (asutamisotsus) and statutes (põhikiri)** in Estonian (legal default), with English translation. Include:
   - Name: "Kern Foundation" / "Kerni Sihtasutus" (Estonian-language official name)
   - Purpose: "the development, promotion, and stewardship of the Kern blockchain protocol and Skald smart contract language; the funding of audits, ecosystem development, and public goods aligned with the Kern protocol's mission"
   - Domicile (registered office in Estonia — typically the e-Residency service provider's address initially)
   - Founders: Nicolas Van Eeckhout + initial board members
   - Initial capital: minimum 0 EUR by Estonian law (no minimum endowment required for a Sihtasutus; in practice, allocate a working capital of at least 10 000 EUR)
   - Governance: composition of the board (juhatus) + optional supervisory council (nõukogu), quorum, voting rules
   - Beneficiaries: explicitly the Kern protocol and its community (a Sihtasutus must be created in the interest of a defined purpose, not for the benefit of specific persons)
   - Dissolution clause: residual assets transfer to a similar non-profit (Estonian law requirement)

2. **Notarize the foundation deed** via an Estonian notary, either in person or via e-Notary (digital signature with e-Residency card). Cost: ~500 – 1 500 EUR.

3. **Register with the Estonian Business Register (Äriregister)** through the e-Business Register portal. Once registered, the Foundation receives an Estonian registry code (e.g., 90123456). Registration is usually completed within 1 – 5 business days.

4. **Open a bank account** in the Foundation's name. Ask first whether the bank accepts accounts of foundations, and of entities run through e-Residency. No bank is chosen.

**Verification**:

```
☐ Sihtasutus registered with Estonian Business Register (registry code obtained)
☐ Bank account active
☐ Initial board meeting minutes documented
☐ Foundation deed digitally notarised and stored
```

---

## Step 2 — Establish the bylaws (Foundation governance)

The statutes are the legal skeleton. The **bylaws** (or "internal rules of procedure" / *règlement d'ordre intérieur*) are the operational detail.

Draft and approve at the first board meeting:

### Board composition

- **Chair**: Nicolas Van Eeckhout (founder)
- **Treasurer**: A board member with finance/accounting background
- **Secretary**: A board member responsible for records and minutes
- **Other directors**: At least one technical director, one community/ecosystem director

Recommended: 5 board members total, with terms of 3 years, renewable. Conflict-of-interest disclosure required before each vote.

### Decision thresholds

| Decision | Threshold |
|---|---|
| Annual budget approval | Simple majority |
| Expenditure > 50 000 EUR | 2/3 majority |
| Expenditure > 250 000 EUR | Unanimous board approval |
| Bylaws amendment | 2/3 majority |
| Statutes amendment | Notarized + entry in the Estonian Business Register |
| Foundation pool spend | Custody rule (Step 4) AND board approval per above thresholds |
| Foundation dissolution | Unanimous + per statutes |

### Operational policies

- **Quarterly financial reports** published to the community (anonymized as needed)
- **Annual audited financials** by external auditor
- **Conflict-of-interest register** maintained
- **Public minutes** of board meetings (sensitive items redacted)
- **Whistleblower policy** for reporting irregularities

### Founder's rights (non-transferable)

Document explicitly that:

- Nicolas retains the right to be named as **founder of the Kern protocol** in all Foundation communications
- This right is **inalienable** and survives any subsequent role change, including Nicolas leaving the Foundation board
- This is consistent with Belgian moral rights law and applies regardless of the Apache-2.0 license terms

---

## Step 3 — Set up the custody rule of the founder allocation

**What the protocol gives, and what it does not.** An account of Kern has one key, and there is no account that several keys sign for together. A Skald contract pays nobody, so no contract can hold a pool and release it. The structures of steps 3 to 6 are therefore rules that the Foundation keeps outside the chain: they say who agrees before the one key of an account signs. The protocol does not enforce a vesting schedule either.

The 10M KRN founder pool (10% of genesis) is held under a 2-of-3 rule and vests according to the schedule (4 years: a 1-year cliff, then 3-year linear).

**Recommended structure**: 2-of-3, among:
1. Nicolas, who holds the key
2. The backup of the key (held by Nicolas in a separate secure location, e.g., a safe deposit box)
3. The Foundation treasurer (for emergency recovery if Nicolas is incapacitated)

**Why 2-of-3, not 1-of-1**: prevents catastrophic loss if one copy of the key is lost. Why not 3-of-3: any single failure paralyzes vesting unlocks.

**Setup steps**:

1. On a machine that is never connected to a network, make the two keys of the account, for the network of the genesis ceremony (Step 8 draws its identifier):

```bash
python /path/to/kern/scripts/generate_keys.py \
    --out founder.json --backup-out founder-backup.json --network-id <network identifier>
jq '.address' founder.json
```

2. Each file holds a seed in clear text: `founder.json` the one that signs every day, and `founder-backup.json` the one for the day the everyday signature is broken. Keep each encrypted, on two media in two places, never the two on one medium, and write down who can open each.
3. Write the custody rule: who must agree, how the agreement is recorded, and who operates the machine that signs.
4. Rehearse it on a test network, with a key of that network: a transfer, the loss of one medium, and the replacement of the key with `kern_wallet.py rotate_key`.

---

## Step 4 — Set up the custody rule of the Foundation pool

The Foundation pool needs a more conservative rule — this is operating capital for audits, partnerships, grants, hires.

**Recommended structure**: 3-of-5, among:
1. Nicolas (founder)
2. Foundation Chair (may be Nicolas, may rotate)
3. Treasurer
4. Independent board member 1
5. Independent board member 2

**Why 3-of-5**: balances security (no single party can drain) with operational agility (don't need everyone for routine spends).

**Spending limits** (board policy):

| Spend size | Process |
|---|---|
| < 10 000 KRN | Treasurer alone, post-hoc reported to board |
| 10 000 – 100 000 KRN | 2 board signers + chair approval |
| 100 000 – 1 000 000 KRN | 3 board signers + full board approval at meeting |
| > 1 000 000 KRN | Unanimous board + 30-day notice to community |

Setup is the same as Step 3: one account, its key, and a written rule of custody.

---

## Step 5 — Set up the custody rule of the contributors pool

The 3M KRN early contributors pool needs to release individual grants over time (per [contributors-program.md](contributors-program.md) §1).

**Recommended structure**: same 3-of-5 as the Foundation pool, since the same board approves grants.

**Process per grant**:

1. A board member or Nicolas proposes: "X mukrn to address Y for contribution Z, vesting 3 years with 6-month cliff"
2. Public comment period: 14 days (post in community channels, e.g., forum)
3. Board vote (at next meeting): 3/5 in favor
4. The Foundation releases the KRN to the recipient (cliff-and-vest enforced off-chain by holding back the locked portion)

---

## Step 6 — Set up the custody rule of the validator bootstrap pool

The 2M KRN validator bootstrap pool releases over 1 year to seed initial validators (per [tokenomics.md](tokenomics.md) §4).

**Structure**: 2-of-3 (Nicolas + 2 Foundation board members). Lighter than Foundation pool because the policy is mechanical (release X amount per month per onboarded validator).

---

## Step 7 — If the public allocation (70M KRN) is sold

Whether and how the public allocation is sold is not decided. This step takes place only if a sale is decided. It is the largest single decision, warrants extensive Foundation deliberation, and starts with securities counsel (below). Options:

### Option A — Time-bounded ICO (Ethereum 2014 style)

- 30-day fundraising window
- Fixed exchange rate (e.g., 1 KRN = 0.001 ETH)
- All-or-nothing minimum target
- Tokens distributed at genesis

**Pros**: simple, transparent. **Cons**: regulatory scrutiny in some jurisdictions; difficult to gauge "fair" rate upfront.

### Option B — Dutch auction

- Auction starts at high price, descends until all 70M sold
- Final price = clearing price (uniform for all buyers)
- 7-14 day window

**Pros**: price discovery; no insiders get better deal. **Cons**: complex; first 2 days have low engagement, last 2 days have stampedes.

### Option C — Liquidity Bootstrapping Pool (LBP)

- Use a weighted pool on an existing chain, with Kern denominated by a wrapped token
- Price starts high, weight rebalances over time
- 3-day window typical

**Pros**: market-driven, smooth price discovery. **Cons**: requires another chain's infrastructure; high gas costs for buyers.

### Option D — Staged release

- 30M KRN at genesis at fixed price
- 20M KRN released at month 3 at clearing-price auction
- 20M KRN released at month 6 at floor price (community vote)

**Pros**: smoother price curve, more chances for retail; aligns with project milestones. **Cons**: extends fundraising window; risk of market fatigue.

### What each would give

No option is chosen. Option D (staged release) would give the Foundation operational runway across 6 months without releasing 70M KRN at once, and let the price adjust to delivered milestones. Option A (simple ICO) would bring all the capital up-front.

**Regulatory review required**: Engage securities counsel in EU (MiCA), Switzerland (FINMA), and US (SEC posture) before deciding. The Foundation must NOT offer a sale to US persons without specific exemption analysis.

---

## Step 8 — Plan the genesis ceremony

The genesis ceremony is the formal event where:
1. All five pool addresses are confirmed and final
2. The genesis is written by `scripts/genesis_v1.py`
3. The file is signed by multiple Foundation parties for attestation
4. The signed file is published to multiple persistent locations (IPFS, GitHub release, Foundation website, archived in Foundation records)
5. Mainnet validators bootstrap from this file

### Pre-ceremony preparation

The identifier of the network is drawn first, since every key and every address is made for it. Each validator, each guardian of the treasury and each holder of a pool makes its key for that identifier. Then the genesis is written on a machine that is never connected:

```bash
cd /path/to/kern
python scripts/genesis_v1.py --holds-value --out candidate.json \
    --network-id <network identifier> --timestamp <start, in seconds> --chain-id <name> \
    --validator <key file> <stake in mukrn> --guardian <address> --fund <address> <amount in mukrn> \
    ...
```

[running-a-node.md](running-a-node.md), "Build a genesis", gives a whole command. `--holds-value` writes in the genesis that the network holds value: the program and every node then ask for the fee floor on, for the full wait of the backup key, for a day at least to report an offence, for weights that change every 2,419,200 levels at most, for bounds on the contracts of a block, for epochs of 14,400 levels at least, for a bond on each proposal and for a `behind_seconds` of 10 to 300, and refuse a validator whose key is made from one of the public seeds that section 9.15 of [api-stability.md](api-stability.md) names, and a backup key of a validator, a funded account or a guardian made from a seed of the placeholder accounts or of a devnet of four validators. The program reads a validator by its signing file, which holds its everyday seed and its public backup key, and refuses a key file of one seed: how the validators bring theirs to the ceremony is to be decided with them.

The `genesis.json` and `genesis_vesting.json` at the root of the repository are tables of the planned distribution. No node starts from them.

Confirm with the entire Foundation board that:
- The supply the program says is 100 000 000 KRN
- Each address is the one its holder reads in its own key file
- Each stake and each amount is the one that was decided
- The vesting schedules of the side document are accurate

### Day-of ceremony

1. **All board members convene** (in person or via secure video conference)
2. **Run `genesis_v1.py` live** with the final values
3. **Record the hash of the block of level 0**, which the program says and which commits to the whole first state, and the SHA-256 of the file: `sha256sum candidate.json`
4. **Each board member signs the hash** with their personal GPG key
5. **Sign the file itself with the Foundation's GPG key**: `gpg --detach-sign --armor candidate.json`
6. **Pin to IPFS**: `ipfs add candidate.json` → record the CID
7. **Publish**:
   - Tagged GitHub release at `github.com/vaneeckhoutnicolas/kern/releases/tag/midgard-genesis`
   - Foundation website (with SHA-256 + IPFS CID + Foundation signature)
   - Internet Archive (`archive.org`) snapshot for permanence
   - Notarized printout in Foundation records

### Post-ceremony

8. **Wait 7 days** before launching mainnet — community verification window
9. **Validators bootstrap from the published `candidate.json`** at the agreed launch time
10. **Foundation announces mainnet live** at the first block produced

The first block produced from the agreed genesis IS the start of Midgard.

---

## Step 9 — Ongoing operations

| Activity | Cadence |
|---|---|
| Board meeting | Monthly (minimum) |
| Quarterly financial report | Quarterly, published |
| Annual audited financials | Annually, by external auditor |
| Treasury proposal review (on-chain) | Continuous; Foundation may co-sponsor proposals |
| Grant proposal review (Foundation pool) | Monthly or as-needed |
| Public communications (Twitter, blog, conferences) | Continuous |
| Annual general meeting | Annually, open to community |

---

## Common issues

| Symptom | Cause | Fix |
|---|---|---|
| Notary appointment delayed | Estonian notary processes are fast (digital signatures via e-Residency), but Belgian/Swiss notaries are slower in summer | If using Estonian path, schedule notary appointment via e-Notary system; if using alternative path, schedule outside July-August |
| Bank refuses to open Foundation account | Crypto-related entity | Ask another bank; an account at a payment institution of the EU can serve until one accepts |
| Initial capital depleted before mainnet | Underestimated audit costs ($150-300k for cycle 1) | Bridge with founder capital; budget more conservatively |
| US person tries to participate in a sale, if one is decided | Geographic restrictions | Implement KYC + IP geofencing on the sale platform; document |
| Conflict-of-interest concerns about Nicolas being founder + board chair | Governance optics | Document a recusal policy: Nicolas recuses on any decision that directly benefits him or his vesting |

---

## Critical reminders

1. **Don't sign genesis until you're sure.** The validators and the constants of a network are fixed there, and no transaction changes them.
2. **Don't put a pool on an account whose custody you haven't rehearsed** on a test network (Step 3).
3. **Don't store all signing keys in the same physical location.** Geographic dispersion is the only protection against fire/theft/seizure.
4. **Don't underestimate the calendar time.** Foundation setup → audit cycle 1 → audit findings remediation → testnet and its fixes → audit cycle 2 → genesis ceremony is realistically 12-18 months even with focus.
5. **Document everything.** Belgian moral rights law protects you, but only if you can prove the authorship and the timeline. Sign your commits, archive your decisions, retain meeting minutes.

---

## Next steps

After Foundation is operational:

1. **Engage audit firms** — see [setup-auditor.md](setup-auditor.md)
2. **Onboard initial validators** — coordinate via [setup-validator.md](setup-validator.md)
3. **Run Yggdrasil public testnet** — feedback cycle before mainnet. The Foundation should operate at least one official Heimdall instance per network (devnet, Yggdrasil, Midgard); see [setup-heimdall-operator.md](setup-heimdall-operator.md).
4. **Plan the genesis ceremony**, and a sale only if one is decided — Steps 7-8 above

The Foundation is the institutional embodiment of Kern. Treat it as the long-term home of the protocol.
