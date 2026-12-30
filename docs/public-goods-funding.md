# Public Goods Funding on Kern

This document describes two mechanisms for the funding of public goods, and the two contracts in Skald that keep their accounts:

- **Quadratic Funding (QF)** — matching pool amplifies the signal from many small donors
- **Retroactive Public Goods Funding (RPGF)** — fund shipped impact rather than predicted impact

**What runs today.** The templates are contracts in Skald that the type checker accepts, and a chain records them like any contract. Three limits hold for all of them. A contract reads neither an attestation nor another contract: whoever operates it reads them outside and calls it. An execution pays nobody: a contract counts, and the KRN sent to it with a call stay at its address, from which nothing takes them out today. And the interface of a node gives the storage of a contract, not its views nor the attestations ([`api.md`](api.md)).

The thesis: a formula that everyone can compute, and contributions and votes that everyone can read, make the selection of grants explicit.

This document is the design rationale and integration guide for:

- [`quadratic-funding.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/quadratic-funding.skald) — QF round, one contract per project
- [`retroactive-pgf.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/retroactive-pgf.skald) — RPGF nomination, one contract per nomination

---

## 1. Why public goods are under-funded

The classic economics problem: public goods are non-rival and non-excludable. Anyone benefits, no one is forced to pay. The free-rider equilibrium leads to underprovision.

Existing mechanisms to fix this:

| Mechanism | Limitation |
|---|---|
| Government taxation + budget allocation | Slow, captured by political interests, doesn't respond to community signal |
| Foundation grants (e.g., Gates, Ford) | One donor's preferences set the agenda; insulated from beneficiary feedback |
| Crowdfunding (Kickstarter) | Plutocratic — wealthier backers dominate; no signal amplification |
| Government matching schemes | Limited, jurisdictionally bound, opaque selection criteria |
| Corporate ESG | Often greenwashing or PR-driven; not impact-driven |

**Quadratic Funding** addresses the plutocracy problem mathematically — it amplifies the *number* of supporters over the *amount* given.

**Retroactive PGF** addresses the prediction problem — it's far easier to identify what *has worked* than what *will work*, and routing capital to proven impact closes the feedback loop.

The two are templates of contracts, not rules of the chain.

---

## 2. Quadratic Funding — the math and the politics

### The formula

For a project with direct contributions $c_1, c_2, \ldots, c_n$ from $n$ unique contributors, the **matching share** allocated from the pool is proportional to:

$$
\left( \sum_{i=1}^{n} \sqrt{c_i} \right)^2
$$

This means: 100 people each giving €1 generates a matching coefficient of $(100 \times \sqrt{1})^2 = 10\,000$, while 1 person giving €100 generates $(\sqrt{100})^2 = 100$.

The same total contribution, 100× the matching power.

**Why this is the right shape**: under reasonable economic assumptions (Buterin et al., 2018), the QF formula produces the optimal allocation when individual preferences are independent. Many small donors = strong signal that the project provides value to many people = should be matched heavily. One large donor = signal that one person values it = match modestly.

### The sybil problem

The QF formula is trivially gameable by sybils: create 1000 fake accounts, each donates €1, and now you control €1000 of "many small donors" matching power.

**The design**: the contribution is two-stepped, and the operator records a separate attestation for each contributor's eligibility. An operator that attests two different things about one contributor can be reported, and loses a part of its bond. The chain does not prove that two addresses are one person: that is what the proof-of-personhood attestations say, and the operator and the readers decide which issuers to trust.

The verification chain:

1. Each contributor must hold an `identity.proof-of-personhood` attestation from a trusted issuer (e.g., a proof-of-personhood service, a government KYC)
2. The operator reads these attestations off-chain and records the contribution's sqrt share via `record_sqrt_share`
3. Whoever follows the blocks can compare what the operator recorded with the attestations, and report an operator that contradicts itself

### The Skald template constraint

Skald has no `mapping<address, int>` type and no `sqrt()` builtin. So the QF contract:

- Tracks ONE project per origination
- The operator (off-chain) computes `sqrt(c_i)` for each contribution and records it via `record_sqrt_share`
- A round coordinator, outside the chain, closes the round and allocates the matching pool across all project contracts

---

## 3. Retroactive Public Goods Funding — the model

### The thesis (Optimism, 2021)

> *It is much easier to identify what has provided value to a system than to predict what will provide value.*

Funding decisions are typically made *prospectively*: an applicant pitches a project, a panel evaluates the pitch, money is disbursed if approved. This has known failure modes:

- Selection bias toward articulate pitchers
- Selection bias toward connected applicants
- High administrative overhead (the panel must evaluate every application)
- Inability to verify outcomes against promises
- No accountability if a funded project fails

RPGF inverts this:

1. The round publishes an *eligibility window* (e.g., "any public good shipped in 2026 H1")
2. Anyone can nominate a project that shipped within that window
3. Evidence of impact is collected (downloads, citations, beneficiary testimonials, usage metrics — all posted as attestations to the chain)
4. A panel of **badge-holders** (Foundation board + recognized contributors with track records of fair judgment) scores each nomination
5. The matching pool is shared in proportion to the median scores

### Why median, not sum

A single bad-faith voter scoring a project either 0 or 100 cannot move the median significantly. Trimmed-mean (drop top and bottom 10%) is even more robust. This protects against both bribery and grudges.

### Why badge-holders, not stake-weighted

QF measures "preference signal from many people." RPGF measures "expert judgment of impact." These need different voter pools:

- For QF, anyone whose preferences are independent is a valid signal
- For RPGF, you need people who can credibly evaluate "did this project ship value to its declared beneficiaries"

The Foundation curates the badge-holder list and recognizes new badge-holders over time, gradually decentralizing the panel.

### Anti-collusion

If a badge-holder votes consistently for projects they have undisclosed interest in, an outside party can submit attestations exposing the conflict, leading the Foundation to revoke the badge.

Badge revocation is a decision of the Foundation, off-chain.

### The Skald template constraint

Same as QF: one nomination per contract. The "round coordinator" off-chain process aggregates votes across all nomination contracts and computes the final distribution.

---

## 4. How the two mechanisms compose

QF and RPGF are not competitors — they cover complementary moments in a project's lifecycle:

| Project stage | Best-fit mechanism |
|---|---|
| Idea, no traction yet | QF — let many small backers signal demand |
| Early shipped product | QF for growth funding |
| Mature product with usage data | RPGF — score based on demonstrated impact |
| Public-good libraries (e.g., dev tooling) | RPGF heavily, occasional QF for major upgrades |
| Single-event public goods (e.g., conferences) | QF (preference signal) |
| Ongoing maintenance | RPGF rounds with recurring eligibility |

A typical Foundation might run:

- **Quarterly QF rounds** — 100k EUR matching pool, project signups during a 2-week window
- **Semi-annual RPGF rounds** — 1M EUR pool, eligibility window covers last 6-24 months of shipped work
- **Continuous attestation registry** — beneficiaries publish impact evidence asynchronously between rounds

---

## 5. An example

A hypothetical example. UNESCO has no part in it:

- UNESCO sets up a Kern-based public goods funding system
- 10M EUR annual budget for African heritage digitization projects
- Run as 4 quarterly QF rounds (250k EUR each) + 1 annual RPGF round (9M EUR)
- Eligible projects: open-source digitization tools, archive metadata standards, public training materials, community-led documentation efforts
- Contributors include: museums, universities, the affected communities themselves, individual cultural advocates
- Badge-holders: UNESCO regional experts + recognized academic peers in African heritage studies

What would change: the formulas of the selection are explicit, and every vote and contribution can be read.

---

## 6. Operating a round end-to-end

### Pre-round (weeks -4 to 0)

1. **Foundation announces the round** — type (QF or RPGF), pool size, eligibility window, timeline
2. **Eligible projects nominate themselves** — for QF: register before contribution window opens; for RPGF: submit nominations with evidence
3. **Round operator role assigned** — typically the Foundation, sometimes a delegate
4. **Matching pool funded** — KRN sent to the account `matching_pool_address`, not to a contract
5. **Per-project / per-nomination contract originations** — one Skald contract per project/nomination, all referencing the same `round_id`

### During round

**For QF (contributions phase, typically 2-4 weeks):**

- Contributors call the `contribute()` entry of each project. What they send with the call stays at the address of the contract: until a contract can pay, a trial of this template is for a test network
- Round operator verifies sybil-resistance attestations for each contributor (off-chain)
- Operator calls `record_sqrt_share` for each verified contribution
- Operator posts a slashable attestation for each operator decision (`qf.contribution-verified`, subject = contributor address, claim = `{c, sqrt_c}`)
- Anyone can compare, and report an operator that contradicts itself

**For RPGF (voting phase, typically 4-8 weeks):**

- Evidence collection: anyone can post attestations supporting a nomination
- Badge-holders review and submit votes via the operator
- Operator posts attestations for badge-holder votes (`rpgf.vote-recorded`, subject = `{nomination_id, voter}`, claim = `{score}`)
- Badge-holder list itself is publicly known (badges issued as on-chain attestations by the Foundation)

### Post-round

For QF:

1. Operator calls `close_round(current_level)` on each project contract
2. Off-chain coordinator computes each project's matching share:
   `matching_i = pool × (sum_sqrt_i)² / Σ (sum_sqrt_j)²`
3. The holder of the matching pool pays each recipient by a transfer, and the contract records it
4. `withdraw_to_recipient` counts what is due as paid: it moves no KRN

For RPGF:

1. Operator records each nomination's median score via `record_median_and_share`
2. Off-chain coordinator computes shares proportional to median scores
3. The holder of the matching pool pays the recipients by transfers

### Audit trail

Every call and every attestation is in the blocks, as it was signed. Whoever has the blocks can reconstruct the round.

---

## 7. Limitations

| Limitation | Why |
|---|---|
| One project per Skald contract | Skald has no table keyed by an address |
| sqrt computed off-chain by operator | Skald has no square root |
| Badge-holder votes "one per voter" enforced off-chain | The same |
| Round coordinator off-chain | A contract does not call another one |
| A contract pays nobody | An execution leaves a storage, and nothing else |
| The operator records what it wants | A report punishes a contradiction, not a false record |

A later version of Skald may lift some of these.

---

## 8. Reference

- **Templates**: [`kern/skald/examples/quadratic-funding.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/quadratic-funding.skald), [`kern/skald/examples/retroactive-pgf.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/retroactive-pgf.skald)
- **Slashable attestations**: [`attestations.md`](attestations.md)
- **Contributors program** (Kern's own use of RPGF): [`contributors-program.md`](contributors-program.md)
- **Skald language**: [`skald-language.md`](skald-language.md)
- **Original QF paper**: Buterin, Hitzig, Weyl, "Liberal Radicalism: Formal Rules for a Society Neutral among Communities" (2018)
- **Original RPGF announcement**: Optimism Collective, "Retroactive Public Goods Funding" (2021)
