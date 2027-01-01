# Setup Guide — External Security Auditor

**Audience**: External security audit firms engaged to audit Kern.

**Maintainer**: Nicolas Van Eeckhout (founder).

**Prerequisites**:
- Engagement letter signed between the Kern Foundation and the audit firm
- Auditor has access to a development environment matching Step 1 below
- Auditor has read the public protocol specifications

**What this guide covers**: Set up a clean reference environment, run the test suite to confirm baseline, locate the audit scope, surface known issues and previous audit findings, follow the disclosure protocol.

**Estimated time**: 4-8 weeks for an initial audit; 1-2 weeks for re-audit of fixes.

**Compensation**: per engagement letter with Kern Foundation. Typical range for an L1 audit: 100 000 – 300 000 USD per cycle.

---

## Step 1 — Set up a clean audit environment

Use a fresh Linux VM or container — never an environment shared with other clients.

```bash
# Ubuntu 22.04 baseline
sudo apt update && sudo apt install -y python3.11 python3.11-venv git \
    build-essential libsodium-dev curl jq

# Clone the audit target at a specific tag
git clone https://github.com/vaneeckhoutnicolas/kern.git
cd kern
git checkout <the tag of the engagement letter>
git log -1 --pretty=fuller   # record the commit hash; include in your report

# Isolate environment
python3.11 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"

# OpenSSL 3.5 or later, as linked by cryptography: kern/composite.py does not load on an older one
python3 -c "from cryptography.hazmat.backends.openssl.backend import backend; print(backend.openssl_version_text())"
```

**Verification**:

```bash
pytest tests/ -v
# Expected: 6340 passed, none skipped — record exact counts in your audit notes
# Record the test run time and resource usage too

python -c "import kern; print(kern.__file__)"
```

---

## Step 2 — Confirm code originality (audit deliverable)

Run the four originality checks (per [originality-and-attribution.md](originality-and-attribution.md) §1):

```bash
# Check 1: no external code disclaimers
grep -rni "copied from\|adapted from\|forked from\|borrowed from" \
    --include="*.py" --exclude-dir=.venv . | wc -l
# Expected: 0

# Check 2: only Kern copyright headers
grep -rn "Copyright (c)\|Copyright (C)" --include="*.py" --exclude-dir=.venv . | \
    grep -v "Nicolas Van Eeckhout" | wc -l
# Expected: 0

# Check 3: SPDX header coverage
echo "Files lacking SPDX header:"
for f in $(find . -name "*.py" -not -path "*/__pycache__/*" \
            -not -path "*/keys/*" -not -path "./.venv/*"); do
    if ! grep -q "SPDX-License-Identifier: Apache-2.0" "$f"; then
        echo "  MISSING: $f"
    fi
done
# Expected: no MISSING lines

# Check 4: founder attribution coverage
grep -L "Nicolas Van Eeckhout" $(find . -name "*.py" \
    -not -path "*/__pycache__/*" -not -path "*/keys/*" -not -path "./.venv/*") | \
    head
# Expected: no output
```

**Audit deliverable**: include a "Code Originality Attestation" section in your audit report with these results. The Foundation requires this attestation for the public record. Confirm explicitly:

- [ ] The codebase is original Python (not vendored from any other blockchain project)
- [ ] SPDX-License-Identifier: Apache-2.0 is present on every Python file
- [ ] Copyright attribution to Nicolas Van Eeckhout is preserved
- [ ] The external library dependencies (`py_ecc`, `pynacl`, `aiohttp`, `cryptography`) are used via Python imports, not vendored

---

## Step 3 — Locate the audit scope

The rules of the protocol are written in [api-stability.md](api-stability.md), section 9, with their test vectors, and the signature profile in [hybrid-signatures.md](hybrid-signatures.md). A module that does otherwise is a finding, and so is a rule that lets value or safety be lost.

### In scope — high priority

| Module | Purpose | Why high priority |
|---|---|---|
| `kern/composite.py` | The composite signature, ML-DSA-65 with ECDSA on P-384, and the rule for Ed25519 | Any bug here is catastrophic |
| `kern/keys.py` | The one hash function and its domains, canonical JSON, Merkle trees, derivation of keys, contexts, addresses | What every signature and every hash binds |
| `kern/slhdsa.py` | SLH-DSA, which builds the backup key of an account | An address commits to that key |
| `kern/schemas.py` | The form of everything signed, stored or received | The door of the node |
| `kern/state.py` | The state, its rules, the key registry, the genesis, the state root | What a node holds true |
| `kern/transition.py` | What a block does to the state: fees, operations, rewards, slashing, governance, treasury | The heart of the protocol |
| `kern/emergency.py`, `kern/continuity.py` | The objects of an emergency and the rules of its record, the regimes of the levels and the schemes. No node of this version conducts an emergency | What a block and a state can hold of one, and which key counts at a level |
| `kern/ledger.py` | The chain a node holds, the building of a block, the door of the mempool | Where every rule is applied |
| `kern/bft.py`, `kern/consensus.py` | The three phases of a round, votes, locks, certificates, the dates of blocks | Safety and liveness |
| `kern/signing_journal.py` | What a validator remembers of what it signed | A validator that forgets can vote twice |
| `kern/keyfile.py` | The two key files of an account, one for each seed | They hold the seeds, in clear text; a machine that signs needs the signing file alone |
| `kern/skald/` | The reader, the type checker and the interpreter of the contracts | Contract execution correctness |

### In scope — medium priority

| Module | Purpose |
|---|---|
| `kern/network.py` | The connections between peers, which are neither encrypted nor authenticated |
| `kern/storage.py` | Persistence of the blocks, the snapshots and the mempool |
| `kern/rpc.py` | The interface for clients |
| `kern/node.py` | Process lifecycle, start and stop, guards on a genesis |
| `kern/nesting.py` | The nesting of a text, measured before it is decoded |
| `scripts/genesis_v1.py` | Writes a genesis |
| `scripts/kern_wallet.py`, `scripts/generate_keys.py` | Make keys and sign |

### In scope — outside the blocks

The node calls none of these: no block depends on them.

| Module | Purpose |
|---|---|
| `kern/rollup.py`, `kern/evm/bisection.py` | The model of a rollup and its fraud proofs |
| `kern/evm/` | The Mini-EVM, its gas and its precompiles |
| `kern/forced_inclusion.py` | The mailbox against censorship |
| `kern/zk_claims.py` | Verification of zero-knowledge claims |

### In scope — supporting

| Module | Purpose |
|---|---|
| `kern/observability.py` | Logs and metrics |
| `kern_explorer/` | Heimdall, the explorer |
| `genesis.json` and `genesis_vesting.json` | Tables of the planned distribution. No node starts from them |
| `tests/` | Test suite coverage and correctness, the vectors of `tests/vectors`, and the second reader of the vectors, written in Go |
| `docs/` | Specification fidelity to code |

### Out of scope

| Item | Why |
|---|---|
| The code of third-party libraries (`cryptography` over OpenSSL, `pynacl` over libsodium, `aiohttp`, `py_ecc`) | Not part of Kern. How Kern calls them is in scope: ML-DSA-65 and ECDSA on P-384 come from OpenSSL through `cryptography`, and `kern/composite.py` holds the checks that Kern makes around them |
| Operating system, Python interpreter | Not part of Kern |
| Roadmap items | Audited at their respective release tags |
| Networks and operational items | Audited in operational reviews, separately |

---

## Step 4 — Review known issues and prior findings

If this is a re-audit (audit cycle 2), the Foundation provides:

- Full audit cycle 1 report
- Code diff between audit cycle 1 commit and current
- Foundation responses to each cycle 1 finding (fixed / accepted risk / deferred)

If this is audit cycle 1, the Foundation provides:

- This guide
- The [API stability spec](api-stability.md) — the formats and the rules, their vectors, and what is not frozen yet
- The [cryptographic inventory](cryptographic-inventory.md), and what Kern does not claim (its section 5)
- The known issues, at the kickoff
- The tests that draw their cases at random: `tests/bft_sim.py` for the consensus, `tests/evm_fuzzing.py` for the Mini-EVM, and those of `tests/test_schemas.py`, among others

---

## Step 5 — Set up your audit workflow

Recommended structure of your audit notes:

```
audit-kern-v10rc/
├── kickoff/
│   ├── engagement-letter.pdf
│   ├── scope-confirmation.md
│   └── baseline-test-run.log
├── code-review/
│   ├── signatures.md           # findings on composite.py, keys.py, slhdsa.py
│   ├── transition.md           # findings on state.py, transition.py, ledger.py
│   ├── consensus.md            # findings on bft.py, consensus.py, signing_journal.py
│   ├── ... (one per module) ...
│   └── cross-module.md
├── findings/
│   ├── critical/               # one .md file per critical finding
│   ├── high/
│   ├── medium/
│   ├── low/
│   └── informational/
├── verification/
│   ├── reproducer-scripts/     # PoC scripts demonstrating each finding
│   └── regression-tests/       # New tests to prevent re-introduction
└── final-report/
    ├── executive-summary.md
    ├── methodology.md
    ├── findings.md             # consolidated
    ├── attestation.md          # originality + scope attestation
    └── recommendations.md
```

---

## Step 6 — Specific audit checks the Foundation expects

The following are explicit must-cover items. Do not omit any:

### Cryptographic primitives

- [ ] A composite signature is valid only if its two components are, and no function gives or takes a component alone
- [ ] One verdict for ECDSA on P-384, by the rule of section 2.6 of the note: a high s, a malformed DER and a point off the curve are refused
- [ ] Every hash goes through `keys.H`, with its domain and the network identifier, and no two uses share a domain
- [ ] A key derived for one network gives nothing on another, and a signature of one context verifies in no other
- [ ] An address with an error, or of another network, is refused
- [ ] `kern/slhdsa.py` is not constant time: whether what it computes from a seed can be observed
- [ ] What the signing operations of the libraries leak through their duration

### Transactions and replay

- [ ] What is signed is canonical — the same transaction always gives the same bytes, and a text that is not canonical is refused
- [ ] Nonces go up by one per account; a replay is refused, on this network and on another
- [ ] A fee is charged once, whether the operation succeeds or fails; an account that does not hold it makes the transaction invalid
- [ ] The fee floor refuses what is under it, in a block and at the door of the mempool
- [ ] The first transaction of an account carries its two keys, and a rotation replaces them without a gap

### Consensus safety

- [ ] No two distinct blocks can be finalized at the same level while the weight of the faulty validators is less than a third
- [ ] A validator that restarts, with its journal or without it, never signs two conflicting votes
- [ ] The proposer of a round is the same for every node
- [ ] A vote is attributed only once its signature is verified, and evidence of two conflicting votes becomes a report
- [ ] A certificate holds more than two thirds of the weight, of distinct validators, for one block
- [ ] The rules on the date of a block (section 9.7) hold whatever a proposer writes

### Slashing

- [ ] A report is judged on its evidence alone, and an offence is slashed once
- [ ] A report of an offence of the consensus is refused once it is older than `report_window_blocks`, and no delegation that backed it returns before its slash has taken effect
- [ ] The share of the reporter and what is burned add up to what is taken
- [ ] Each delegation that backed the validator at the offence loses its share, and no other does

### Delegation

- [ ] `delegate_stake` fails on an unknown validator, on oneself, and on a second validator
- [ ] The weight of a validator moves at a multiple of `weight_period_blocks` only, and what moves it has waited `backup_key_delay_blocks`
- [ ] What a block pays to the treasury, the proposer and its delegators adds up to what it mints
- [ ] KRN that are unbonding are in no weight and in no balance, and return once

### Governance and treasury

- [ ] The phases of a proposal begin and end at the level the constants say
- [ ] Quorum and majorities are computed on whole numbers, without an error of one
- [ ] The bond of a proposal comes back or is lost by the rule of the page
- [ ] A payment of the treasury leaves only after a vote and the release by guardians, within its period, and never twice
- [ ] A protocol vote changes only the parameters it can change, within their ranges, and at one level for every node

### EVM and rollups

- [ ] Gas accounting of the Mini-EVM is what section 2.9 of `docs/api-stability.md` says, for every instruction of its section 2.8; any other difference from the Yellow Paper is a finding
- [ ] SSTORE pricing reads the slot and the value written, and nothing outside the committed state: 20,000 to fill a slot that holds zero, 5,000 otherwise
- [ ] Memory expansion cost calculation matches the spec
- [ ] The BN254 pairing precompile produces correct results for empty input, identity case, and random valid inputs
- [ ] Fraud-proof bisection correctly converges in O(log n) steps
- [ ] Forced-inclusion mailbox deadlines correctly enforced

### Skald and contracts

- [ ] The type checker refuses every program that an execution could take out of its types
- [ ] A violated invariant, a `require`, a bound: the call fails and changes nothing but the nonce and the fee
- [ ] The bounds on numbers, texts, steps and nesting are the same on every node
- [ ] A block holds no more creations, calls and contract bytes than the constants of the genesis allow

### Genesis

- [ ] A node of a network that holds value does not start with a key file whose seed gives the backup key of its validator too, and the genesis program of such a network refuses one
- [ ] A genesis that says it holds value is refused with the fee floor off, with a short wait of the backup keys, with fewer than 86,400 levels to report an offence, with a period of the weights above 2,419,200 levels, with a `behind_seconds` under 10 or above 300, with more than 1 creation, 1 call or 81,920 bytes of contracts a block, with epochs under 14,400 levels, with a bond of 0 for a proposal of either track, with a validator whose key is made from one of the public seeds that section 9.15 of [api-stability.md](api-stability.md) names, or with a backup key of a validator, a funded account or a guardian made from a seed of the placeholder accounts or of a devnet of four validators
- [ ] Every node computes the same hash of the block of level 0
- [ ] The table `genesis.json` adds up to 100 000 000 KRN, the schedules of `genesis_vesting.json` name pools of that table, and both agree with [tokenomics.md](tokenomics.md) §4

### Originality

- [ ] Every Python source file has its SPDX-License-Identifier
- [ ] Every Python source file carries founder attribution to Nicolas Van Eeckhout
- [ ] No vendored external code present (the official test vectors under `tests/vectors` are data, not code: each file is listed with its origin in `tests/vectors/SOURCES.json`)
- [ ] All design-influence citations (Tezos, Ethereum, EIPs) are properly noted as references, not represented as Kern's own innovation

---

## Step 7 — Reporting findings

Use the standard severity classification:

| Severity | Definition |
|---|---|
| **Critical** | Allows theft, loss, or destruction of user funds; chain split; consensus halt |
| **High** | Allows DoS; allows bypass of access control without fund loss; severe degradation |
| **Medium** | Allows confusion or unexpected behavior; would require remediation but not exploitable in current state |
| **Low** | Code quality, hardening, defense-in-depth opportunities |
| **Informational** | Style, documentation, optimization suggestions |

For each finding, your report should include:

1. **Title** (e.g., "Reentrancy in Treasury Distribution")
2. **Severity** (Critical/High/Medium/Low/Informational)
3. **Location** (file:line)
4. **Description** of the issue
5. **Impact** assessment (who is harmed, how, under what conditions)
6. **Proof of concept** (concrete reproducer)
7. **Recommended fix** (specific code change)
8. **Status** (will be filled by Foundation: Acknowledged / Fixed / Won't Fix / Accepted Risk)

---

## Step 8 — Coordinated disclosure

If you find a **Critical** or **High** severity issue:

1. **Do not disclose publicly.** Email the Foundation immediately at the security address provided in the engagement letter.
2. **Encrypt the disclosure** with the Foundation's GPG key.
3. **The Foundation has 90 days** to remediate (consistent with industry standard).
4. **After remediation** (or 90 days, whichever is sooner), the finding may be disclosed publicly.

For **Medium / Low / Informational** findings:

1. Include them in the audit report as normal.
2. Coordinated disclosure not required, but the Foundation prefers a 30-day grace period between report delivery and public release.

---

## Step 9 — Final report delivery

Deliver to the Foundation:

1. **Full audit report** (PDF, signed with audit firm's PGP key)
2. **Public summary** (markdown, suitable for blog/website publication)
3. **Originality attestation** (per Step 2, included in the full report)
4. **Reproducer code** for every finding (in a separate zip archive)
5. **Regression tests** the Foundation can incorporate into the test suite

The Foundation publishes:

- The full report on the documentation site, once there is one, and in the repository until then
- The public summary on the Foundation blog
- A response document addressing each finding

Your name and firm name are credited in [AUTHORS](https://github.com/vaneeckhoutnicolas/kern/blob/main/AUTHORS) and in the public audit record.

---

## Step 10 — Re-audit (cycle 2)

After Foundation applies fixes:

1. **Diff review** of the changes between cycle 1 commit and current
2. **Verify fixes** for every cycle 1 finding (use your original reproducers)
3. **Spot-check** for regressions in adjacent code
4. **Confirm no new findings** introduced by the remediation

Cycle 2 is typically scoped at 25-40% of cycle 1 effort.

---

## Common issues

| Symptom | Cause | Fix |
|---|---|---|
| Tests fail on fresh clone | Wrong tag checked out | Check out the tag of the engagement letter exactly |
| py_ecc tests fail | Dep not installed | `pip install -e ".[dev]"` |
| Cannot find a specific module | Codebase grew since last audit | Use `find . -name "*.py" -path "*kern*"` to locate |
| Foundation unresponsive during audit | Vacation, holidays, illness | Engagement letter should specify escalation contacts |
| Critical finding discovered | Coordinated disclosure protocol | Stop public communication, email Foundation immediately |

---

## Compensation and payment

Per the engagement letter. Standard structure:

- 25% on engagement start
- 50% on draft report delivery
- 25% on final report delivery + Foundation acceptance

Payment may be in EUR, USD, or KRN (post-mainnet) at the Foundation's option per engagement letter.

---

## Next steps after engagement

- Your firm joins the public record of Kern auditors at [AUTHORS](https://github.com/vaneeckhoutnicolas/kern/blob/main/AUTHORS) and on the documentation site, once there is one
- You may be invited to future audit cycles for v1.x releases
- You may participate in the Kern bug bounty program at higher-than-standard tier for previously-unfound issues
