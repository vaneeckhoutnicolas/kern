# Kern — A Layer-1 Protocol for Institutional Legibility

*Whitepaper*

*Nicolas Van Eeckhout (founder) and Kern contributors*

*License: CC-BY-SA-4.0 for this document; Apache-2.0 for the reference implementation.*

---

## Abstract

Kern is a Layer-1 blockchain protocol designed around one idea, which we call **institutional legibility**: the rules of an application stand in its contract, apart from its functions, in a form that someone other than its author can read, and the chain checks them after every call.

This document describes the design, says what the code of the repository does today, and says what is a target. The chain has a BFT consensus with bonded Proof-of-Stake delegation, a small contract language with declared invariants, a governance in two tracks, and attestations with a bond. Beside the chain, the repository holds a model of optimistic rollups and a verifier of zero-knowledge claims, which no block uses.

Every signature the node makes or checks is a composite of ML-DSA-65 and ECDSA on P-384, valid only if both are. One exception: an object of an emergency that a block carries is signed with SLH-DSA, which the node checks and never makes. No cryptographer has reviewed this implementation yet, and Kern claims no resistance to quantum computers until one has ([`cryptographic-inventory.md`](cryptographic-inventory.md)).

The reference implementation is open-source under Apache-2.0 and ships with 6340 passing tests, none skipped. It has had no professional audit. A review by a cryptographer and a professional security audit come before any network that holds value.

### Table of contents

1. **Ambition** — why, how, what
2. **Motivation** — what legibility asks of a protocol
3. **Use cases envisioned** — targets, and what each one lacks
4. **The core thesis: institutional legibility** — what Kern provides
5. **Consensus** — finality by certificate, bonded delegation, slashing
6. **Skald and the KVM** — invariants, static typing, the interpreter
7. **EVM compatibility via Optimistic Smart Rollups** — a target, and the model that exists
8. **The slashable attestation primitive**
9. **ZK-claims: privacy-preserving attestations** — a form and a verifier, outside the blocks
10. **On-chain governance** — two tracks, guardians, double votes
11. **Token economy** — KRN, distribution, issuance, slashing
12. **Security review and audit path**
13. **From whitepaper to running node** — technical entry points
14. **What a later version may add**
15. **The position Kern occupies**
16. **Reference implementation**
17. **Acknowledgments**
18. **License**
19. **Disclaimer**

---

## 1. Ambition

### 1.1 WHY — the conviction that drives Kern

An institution answers for what it does: to a supervisor, to an auditor, to those it serves. When it uses a program it cannot read, it answers with an opinion on that program. Kern starts from the conviction that the rules of such a program should be readable by those who must answer for them, and checked by the system that runs it.

That is a conviction about design, not a report of adoption: no institution uses Kern, and none has approved it.

### 1.2 HOW — the design principles that constrain Kern

**(1) Determinism over throughput.** A block does the same thing on every node, and is final once it has its certificate. The L1 is a settlement and governance layer: applications that need throughput belong on rollups.

**(2) Formal properties over expressive convenience.** Skald leaves out what makes a contract hard to read: no dynamic dispatch, no recursion, no loop. Every contract can declare its invariants, and the chain checks them after every call.

**(3) On-chain evolution, where it can be voted.** A vote changes the parameters of the protocol, and every node applies the change at one level. A change of the rules themselves is another version of the software.

**(4) A bond over a reputation.** Two contradictory votes of a validator, or two contradictory statements of an issuer, can be shown by anyone, and take a part of what the author had put at stake.

**(5) A path for existing applications.** Applications of Ethereum are meant to run on rollups that Kern settles, rather than on the L1. That path is not built (§7).

### 1.3 WHAT — the deliverables

1. A **node** in Python, on structure version 1 of the protocol, whose formats and rules are written with their test vectors ([`api-stability.md`](api-stability.md), section 9).
2. **KRN**, the native token, with a planned genesis supply of 100,000,000.
3. **Skald**, a contract language with invariants, a static type checker and an interpreter.
4. **A governance in two tracks**, for the parameters and for the treasury.
5. **Slashable attestations.**
6. **Outside the blocks**: a model of optimistic rollups with a Mini-EVM and fraud proofs by bisection, a mailbox against censorship, and a verifier of Groth16 proofs.
7. **Ten example contracts** in Skald: three for tokenized securities, two for the funding of public goods, three for oracles and schemas, a vault and a counter.
8. **Heimdall**, an explorer with metrics and dashboards.
9. **Documentation**, from the setup guides (§13) to the design notes.

![Kern, its validators and what sits around it](figures/architecture.svg)

*Figure 1 (`docs/figures/architecture.svg`, original). The validators secure the layer 1 with bonded stake; the chain settles, governs, attests and registers; EVM rollups, a target, would commit to it and could be challenged; Heimdall, Prometheus and Grafana make it observable. Pre-audit, and not yet run by independent operators.*

---

## 2. Motivation

### 2.1 The structural gap

The rules of an on-chain application are usually spread through its code. Whoever must judge it, an auditor, a supervisor, a counterparty, reconstructs them from the functions, once, for one version. What was found then says nothing of the next version, and little to someone who does not read code.

A protocol can help in two ways: by giving the rules a place of their own in the contract, and by refusing what breaks them.

### 2.2 What this thesis implies

**(a) A contract language whose invariants can be read.** They are part of the text of the contract, they are short, and the chain checks them.

**(b) Statements with a bond.** Much of what matters happens outside the chain. Those who state it should have something at stake when they contradict themselves.

**(c) Statements that reveal no more than they must.** A proof can show that a condition holds without showing the data. Kern has a form for such claims and a verifier, outside the blocks (§9).

**(d) A governance that is on record.** Who proposed a change, who voted, from which level it applies.

**(e) A narrow L1.** Execution at scale belongs elsewhere, so that the L1 stays small enough to be read.

### 2.3 What Kern is and is not

**Kern is**:
- A Layer-1 protocol with a native token, KRN
- A BFT consensus with bonded Proof-of-Stake delegation, whose validators are those of the genesis
- A contract language with declared invariants
- A governance in two tracks, with guardians for the treasury
- A registry of attestations with bonds

**Kern is not**:
- A high-throughput chain. A block holds few creations and few calls of contracts, by choice.
- Private. Every transaction and every claim is public.
- A drop-in replacement for Ethereum. Solidity contracts are meant for a rollup that settles to Kern, not for the L1, and that rollup is not built yet (§7).
- Audited. See §12.
- Ready to hold value.

---

## 3. Use cases envisioned

These are targets, described so that the design can be judged against them. None runs on Kern, and no institution has a part in any. Three limits hold for all of them today: a contract reads neither an attestation nor another contract, an execution of a contract pays nobody, and Skald has no table keyed by an address.

| Target | What the design gives it | What is there, and what is missing |
|---|---|---|
| Tokenized shares, fund units, real estate | The conditions of the offer as invariants of the contract | Three templates that keep the accounts of an offer ([`sto-mica.md`](sto-mica.md)). No holder, no transfer and no payment is in them |
| Rounds of funding for public goods | A formula everyone can compute, votes everyone can read | Two templates that keep the accounts of a round ([`public-goods-funding.md`](public-goods-funding.md)). A contract that pays is missing |
| Data shared by several sources: energy, telecommunications, weather, prices | Statements with a bond, and a contract that keeps the agreed value | Attestations, and templates for the value ([`oracle-network.md`](oracle-network.md)). The aggregation is made outside the chain |
| Provenance of goods | Each step stated by who made it | Attestations. A false statement that its author does not contradict costs nothing |
| Statements about persons | A proof that a condition holds, without the data | A form of claim and a verifier, outside the blocks (§9). No circuit exists |

[`use-cases.md`](use-cases.md) describes them at more length.

---

## 4. The core thesis: institutional legibility

### 4.1 What Kern provides

**Invariants checked by the chain.** `invariant name { expr }` stands beside the functions of a contract, and is checked after every call and at the creation of the contract. A call that breaks one fails, and changes nothing but the nonce and the fee. An invariant holds what the contract records, not what happens outside.

**A governance on record, in two tracks.** The parameters of the protocol change by two votes with a rest between them; the treasury pays by a vote and a release by guardians (§10).

**Delegation without a third party.** Delegated KRN are held by the protocol in a bond to one validator, never by the validator. The bond weighs in the consensus, shares in the rewards, is slashed with its validator, and returns after an unbonding period. No derivative token stands in for it.

**Statements with a bond.** An issuer that contradicts itself can be reported by anyone, and loses a part of its bond (§8).

### 4.2 The four application verticals

The repository holds templates or modules for four families of applications: tokenized securities, public goods, data oracles, and claims with zero-knowledge proofs. They illustrate the design. Each page says what its templates do and what they lack.

Security tokens are *financial instruments*, and are therefore **excluded from MiCA** under its Art. 2(4): securities law applies to them. Nothing in this document is legal advice, and no supervisor has approved any of these templates ([`disclaimer.md`](disclaimer.md)).

---

## 5. Consensus

The consensus is a BFT protocol: a proposal, a pre-endorsement, an endorsement, with a lock and a valid round, and a signing journal on the disk of every validator. The rules are in section 9.6 of [`api-stability.md`](api-stability.md), and the design in [`bft.md`](bft.md) and [`consensus-locking.md`](consensus-locking.md).

### 5.1 Design goals

- **Finality by certificate.** A block is final when endorsements of more than two thirds of the weight are gathered for it. No later block takes it back while the validators that break the rules hold less than a third of the weight.
- **Liveness under partial synchrony.** The chain goes on as long as more than two thirds of the weight is honest and reachable.
- **Accountability.** Two conflicting votes of a validator are evidence that anyone can send, and are slashed.

### 5.2 Validator economics

The validators of a network are those of its genesis, each with its stake. No transaction adds one or withdraws its stake. Holders can delegate without running a node: the amount leaves their balance and is held by the protocol in a bond to one validator. The bond counts in the weight of the validator after a wait, from a level that is a multiple of `weight_period_blocks`, earns a share of its rewards, and is slashed with it. Ending the delegation removes the weight after the same wait, and starts an unbonding period there (86,600 blocks on a devnet), during which the bond can still be slashed. The rules are in [`staking.md`](staking.md).

A validator is rewarded for the blocks it proposes: the reward of the block, less the share of the treasury, and the fees. It keeps a tenth of the reward as its commission, the same for every validator, and the rest is shared in proportion to what backs it.

Slashing applies to two offences of a validator:
- two pre-endorsements, or two endorsements, for different blocks at one level and one round;
- two different votes in one phase of a protocol proposal.

Proposing two different blocks is not slashed; only the votes are. A slash takes effect after a wait too. For an offence at level L, it takes 30% of the stake of the validator (a tenth of it goes to whoever reports, the rest is burned), and burns 30% of every delegated tranche that was backing the validator at L.

![The life of a bond and what a slash can reach](figures/bonded-stake.svg)

*Figure 2 (`docs/figures/bonded-stake.svg`, original). A bond weighs from a boundary that comes a wait after it, stops weighing at a boundary that comes a wait after its end is asked, and stays locked and slashable while unbonding. A slash for an offence at level L burns 30% of the delegated tranches that were backing the validator at L; the others are not touched. Durations are those of a devnet, not measurements.*

### 5.3 The block lifecycle, step by step

```
  PROPOSE            PRE-ENDORSE          ENDORSE              FINAL
  (proposer)         (all validators)     (all validators)
     │                    │                    │                   │
  builds a block     sign the block       once more than       once more than
  from its      ──►  if the rules    ──►  2/3 of the      ──►  2/3 of the weight
  mempool, and       allow it             weight has           has endorsed:
  signs it                                pre-endorsed         the certificate
```

A round that does not reach a certificate in time gives way to the next one, which lasts longer, and whose proposer is drawn again. Every level starts at round 0. A validator that endorsed a block is locked on it: it pre-endorses no other block of that level unless it is shown a certificate of pre-endorsements for that other block from a later round. That is what keeps two rounds from finalizing two different blocks.

![One level of consensus, from proposal to final block](figures/consensus-level.svg)

*Figure 3 (`docs/figures/consensus-level.svg`, original). Each level starts at round 0. More than two thirds of the stake of pre-endorsements form a certificate and lock the validators; more than two thirds of endorsements finalize the block. Without a certificate the round times out, the next round lasts longer, and its proposer offers the locked block again with its proof.*

![The fork caused by message delay alone, and how the lock closes it](figures/fork-and-lock.svg)

*Figure 4 (`docs/figures/fork-and-lock.svg`, original). The same delays in both panels. Without a lock, two blocks became final at one level and nobody had signed anything slashable. With the lock and the valid round, the validators that endorsed B refuse a new block and finalize B again.*

One block per second is the target of a devnet. How long a block takes to be final on a network of independent operators has not been measured.

### 5.4 The block reward, and where it goes

Each block mints a reward (§11):

```
  Reward of the block
  ├── share of the treasury (5% on a devnet)
  └── the rest → the proposer of the block
             ├── a tenth: its commission
             └── nine tenths: shared by what backs it, its own stake
                 and each delegation to it
```

A validator that endorses a block receives nothing for it: a block does not say who signed the one before it. With half the supply staked, and the parameters of a devnet, the reward is 7,922 mukrn a block on 100,000,000 KRN ([`adaptive-issuance.md`](adaptive-issuance.md)).

The fee of a transaction goes to the proposer of its block, whether the operation succeeds or fails, and is not shared. The sender chooses it, above a floor when the network has one on, which the rescue of an account, the proposal of a validator and its first vote in each phase of a proposal alone do not owe. Skald has no loop and no recursion, and the interpreter bounds every execution; the L1 layer does not meter compute, and the fee does not depend on it. The fee floor is there to add a fee component that grows with the size of a transaction and a spam bound ([`fee-floor.md`](fee-floor.md)): a genesis that says it holds value has it on.

> An animated walk-through of these steps is published at **kern_site/how-it-works.html**.

---

## 6. Skald and the KVM

### 6.1 The language

Skald is the contract language of Kern. A contract declares its storage, its invariants and its entry points.

```skald
contract Vault {
    storage {
        owner: address,
        deposited: int,
        withdrawn: int,
    }

    invariant accounting {
        deposited >= withdrawn
    }

    invariant nonneg {
        deposited >= 0
    }

    entry deposit() {
        require amount > 0 with "must attach a positive amount";
        deposited = deposited + amount;
    }

    entry withdraw(n: int) {
        require sender == owner with "only owner can withdraw";
        require n > 0 with "amount must be positive";
        require deposited - withdrawn >= n with "insufficient escrow";
        withdrawn = withdrawn + n;
    }
}
```

The language has four types: `int` (64 bits), `bool`, `string`, `address`. It has no table and no list.

A contract calls no other contract, reads no attestation, and pays nobody: an execution leaves a storage, and nothing else. In the example above, `withdraw` counts what is withdrawn, and no KRN leaves the contract.

### 6.2 Why invariants are first-class

A check inside a function holds where it stands. An invariant holds after every call, whatever the function: a call that would leave the storage in a state that breaks one is refused, and the storage is as before. Whoever reads the invariants of a contract reads what its storage never says otherwise.

It is a check at runtime, not a proof made in advance, and it speaks of the storage alone. [`skald-language.md`](skald-language.md) gives the language and its limits.

### 6.3 Static typing

A contract whose types are wrong is not created: its origination fails, and its sender pays the fee. The checker also refuses recursion, a view that writes, and a value that is not there ([`typecheck.md`](typecheck.md)).

### 6.4 The KVM

The machine of the contracts is an interpreter, `kern/skald/`, which walks the code of the contract. An execution is bounded by its steps, its nesting and the size of its values, and not by gas: no rule reads the gas limit of a transaction. A block holds a bounded number of creations and of calls, and a bounded number of bytes that they add to the state.

---

## 7. EVM compatibility via Optimistic Smart Rollups

Kern does not run Solidity contracts on L1. The design gives them a home on **Optimistic Smart Rollups** whose state commitments would be posted to Kern.

That home is a target, not a product. What the repository holds today is a model of the rollup, off the chain:

- A Mini-EVM that runs one program at a time and executes a part of the instructions of Ethereum: no call from inside a program, no event, and a hash that is not Keccak-256
- Fraud proofs by bisection, with a referee that executes the one disputed step
- Forced inclusion: a mailbox with a deadline, for a user whom the rollup operator censors
- Nine precompiles, among them SHA-256, RIPEMD-160, modular exponentiation and the BN254 pairing check; the signature precompile verifies Ed25519
- A Skald template of the bridge contract, and a queue of withdrawals

Running existing Ethereum contracts with their usual toolchains needs an execution layer that is the EVM of Ethereum, a bridge that carries assets and messages in both directions, and transactions of the chain that settle a rollup. Neither is built. See [`rollups.md`](rollups.md).

---

## 8. The slashable attestation primitive

### 8.1 The primitive

Three kinds of transactions:

- **`attest`**: a signed claim of an issuer about a subject, under a schema, with a bond that can be zero.
- **`revoke_attestation`**: the issuer says that an attestation no longer stands. The bond stays held for a period of the network, then returns.
- **`slash_attestation_equivocation`**: anyone shows two attestations of one issuer, about one subject under one schema, that say different things and stood together. 30% of the larger bond is taken: a tenth of it goes to whoever reports, and the rest is burned. What is left of the two bonds returns to the issuer.

The chain does not look at what a claim says: anyone can attest under any schema, and whoever reads decides whom to trust.

### 8.2 What it does, and what it does not

```
  attest                  ┌──► revoke_attestation
  the issuer signs        │     the claim no longer holds;
  (schema, subject,  ─────┤     the bond returns after a wait
   claim) and puts        │
   a bond, e.g. 1 KRN     └──► slash_attestation_equivocation
                                two contradictory claims stood together;
                                anyone reports them
                                       │
                                       ▼
                           0.30 KRN taken from the bond
                              ├── 0.03 KRN → whoever reports
                              └── 0.27 KRN → burned
                           0.70 KRN returns to the issuer
```

It punishes a contradiction. A false statement that its issuer never contradicts costs nothing on the chain, and two issuers that disagree are both on record. [`attestations.md`](attestations.md) gives the rules.

---

## 9. ZK-claims: privacy-preserving attestations

An attestation shows its claim to everyone. For a condition on private data, a claim can carry a proof that the condition holds instead of the data.

### 9.1 The format

```json
{
    "proof_system": "groth16-bn254",
    "verifier_key_hash": "<96 hexadecimal characters>",
    "public_inputs": ["1775520000", "567648000"],
    "proof": {"a": ["...", "..."], "b": [["...", "..."], ["...", "..."]], "c": ["...", "..."]},
    "predicate_summary": "user is over 18 years old"
}
```

### 9.2 Verification

[`kern/zk_claims.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/zk_claims.py) verifies a Groth16 proof on BN254, with a verifier key found by its identifier. It is a library, outside the blocks: the chain records such a claim like any other, and does not check its proof. Whoever relies on the claim verifies it.

Groth16 on BN254 is a classical construction ([`cryptographic-inventory.md`](cryptographic-inventory.md), section 1.3).

### 9.3 Reference circuits

Four conditions are described: an age above a threshold, a value above a threshold, the ownership of an account, the membership of a set. No circuit is written, and no trusted setup has been made ([`oracle-network.md`](oracle-network.md), §5).

---

## 10. On-chain governance

### 10.1 Protocol amendment track

A validator submits new values for some of nine parameters, or another function for the state root, with a bond. The validators vote twice, with a rest between the two votes; each vote passes with four fifths of what is voted, and a quarter of all the weights voting yes or no. The block that ends the second vote applies the change.

The rules of the chain, the language and the validators do not change by a vote: they take another version of the software.

### 10.2 Treasury track

Whoever holds the bond submits a payment, to 64 recipients at most. It passes with more than half of what is voted, the weight of each validator counted by its square root. It then waits: the first of the guardians named by the genesis releases it, or cancels it, and after a delay two others can release it together. A payment that nobody releases is rejected.

### 10.3 Equivocation slashing

On the protocol track, the first vote of a validator in a phase counts. A different one after it is recorded, and can be reported and slashed.

### 10.4 Why dual track

A payment and a change of parameters do not call for the same caution. Two tracks give each its own majority, its own pace and its own bond. [`governance.md`](governance.md) gives the rules.

---

## 11. Token economy

The native token is **KRN**. The smallest unit is the **mukrn**: 1 KRN = 10^6 mukrn.

### 11.1 Genesis distribution

100,000,000 KRN at genesis, as planned. No network holds value today, and this is not an offer.

| Allocation | Share | Purpose |
|---|---:|---|
| Public allocation | 70% | Whether and how it is sold is not decided |
| Founder | 10% | Vested 4 years, 1-year cliff |
| Foundation | 14% | Audits, infrastructure, grants |
| Contributors | 3% | Grants for past contributions |
| Validator bootstrap | 2% | First year of the initial validators |
| Bootstrap validator stake | 1% | Own stake of the first validator, from the Foundation pool |

The protocol does not enforce the vesting: the Foundation keeps it outside the chain.

### 11.2 Issuance

A block mints a reward whose rate depends on how much of the supply is staked: with the parameters of a devnet, 0.25% a year when half of it or more is staked, up to 6% when nothing is. The supply has no cap, and a vote can change the rates ([`adaptive-issuance.md`](adaptive-issuance.md)).

### 11.3 What is burned

Nine tenths of what a slash takes from a stake or from the bond of an attestation, all that it takes from the delegations, and half the bond of a rejected proposal. No fee is burned.

### 11.4 On speculation, memecoins, and "fair launch" mythology

KRN is the unit of the fees, the stake and the bonds of a Layer-1 protocol. It is not marketed as a memecoin, and there is no airdrop. The full reasoning is in [`tokenomics.md`](tokenomics.md) §11, and in the founder's [`manifesto.md`](manifesto.md) §V.

---

## 12. Security review and audit path

### 12.1 Internal review

The author's own review of the v1.1 release candidate is published ([`security-review-v11rc.md`](security-review-v11rc.md)), with the seven findings it fixed. The reviews that followed are in the notes of each phase. They prepare a professional audit, and do not replace it.

### 12.2 What comes before a network that holds value

- A review of the implementation of the signatures by a cryptographer
- A professional security audit, and its fixes; the first stable release comes after it, and freezes the interface
- A public test network, with several operators
- A second audit

No firm is engaged, and no date is set. [`setup-auditor.md`](setup-auditor.md) describes the scope of an audit, and [`post-code-roadmap.md`](post-code-roadmap.md) the steps with their estimated costs.

---

## 13. From whitepaper to running node — technical entry points

The setup guides are listed in [`setup-guides.md`](setup-guides.md).

### 13.1 Which guide is for me?

| If you are... | Read | What it covers |
|---|---|---|
| A protocol contributor or someone reading the code | [`setup-developer.md`](setup-developer.md) | Clone, install, run the tests, send a change |
| Someone who wants a local network | [`running-a-node.md`](running-a-node.md) | Draw a network, build its genesis, start a node |
| A KRN holder who delegates | [`setup-delegator.md`](setup-delegator.md) | Key, choice of a validator, delegation, change and end |
| Someone planning to operate a validator | [`setup-validator.md`](setup-validator.md) | Server, key, genesis, clock, signing journal, monitoring |
| A developer of contracts | [`setup-dapp-developer.md`](setup-dapp-developer.md) | Write a contract in Skald, check it, run it, originate it, call it |
| Someone who tries the rollup framework | [`setup-rollup-operator.md`](setup-rollup-operator.md) | A batch, a challenge and its referee, in one program |
| Someone who opens a node to the public | [`setup-explorer-ops.md`](setup-explorer-ops.md) | A node without a validator key, a proxy, a faucet |
| Someone running **Heimdall** | [`setup-heimdall-operator.md`](setup-heimdall-operator.md) | The explorer, its metrics, its dashboards |
| A board member of the Foundation to come | [`setup-foundation.md`](setup-foundation.md) | Legal setup, custody, genesis ceremony |
| A security auditor | [`setup-auditor.md`](setup-auditor.md) | Scope, properties to check, reporting |

### 13.2 Spec documents (the protocol details)

The formats and the rules of the protocol are in two documents, with test vectors: section 9 of [`api-stability.md`](api-stability.md), and [`hybrid-signatures.md`](hybrid-signatures.md) for signatures, hashes and addresses. The others say them in words, topic by topic:

**Architecture & consensus**
- [`architecture.md`](architecture.md) — component layout, module boundaries, data flow
- [`consensus.md`](consensus.md), [`bft.md`](bft.md) — the consensus and its engine
- [`consensus-wire.md`](consensus-wire.md) — what travels between nodes
- [`staking.md`](staking.md) — bonded delegation mechanics

**Smart contracts**
- [`skald-language.md`](skald-language.md) — Skald language reference (grammar, types, semantics)
- [`typecheck.md`](typecheck.md) — static type system rules

**Applications**
- [`attestations.md`](attestations.md) — slashable attestation primitive
- [`sto-mica.md`](sto-mica.md) — Tokenized securities, three templates
- [`public-goods-funding.md`](public-goods-funding.md) — QF + RPGF vertical
- [`oracle-network.md`](oracle-network.md) — oracle network + schema marketplace + ZK-claims vertical

**Tooling**
- [`setup-heimdall-operator.md`](setup-heimdall-operator.md) — Heimdall, the official block explorer + monitoring stack

**Governance & economy**
- [`governance.md`](governance.md) — dual-track on-chain governance spec
- [`tokenomics.md`](tokenomics.md) — KRN supply, distribution, sinks
- [`contributors-program.md`](contributors-program.md) — contributor allocation policy
- [`adaptive-issuance.md`](adaptive-issuance.md) — an issuance that follows how much is staked

**API & integration**
- [`api-stability.md`](api-stability.md) — what will be frozen, and from when
- [`api.md`](api.md) — the interface of a node
- [`merkle-trie.md`](merkle-trie.md) — the trie of the accounts, one of the two functions of the state root

**Operations**
- [`post-code-roadmap.md`](post-code-roadmap.md) — Foundation → Audit → Testnet → Second audit → Mainnet operational plan
- [`pre-mainnet-checklist.md`](pre-mainnet-checklist.md) — gating items before Midgard launch
- [`release-tagging.md`](release-tagging.md) — versioning policy and tag conventions
- [`security-review-v11rc.md`](security-review-v11rc.md) — internal security review (input to professional audit)

**Originality & legal**
- [`originality-and-attribution.md`](originality-and-attribution.md) — founder attribution policy + Belgian moral rights anchor

### 13.3 Start here, for each common scenario

If you want to judge the idea: §1 to §4, then [`skald-language.md`](skald-language.md) and one of the templates in [`kern/skald/examples/`](https://github.com/vaneeckhoutnicolas/kern/tree/main/kern/skald/examples), reading its `invariant` blocks first.

If you want to judge the protocol: section 9 of [`api-stability.md`](api-stability.md), [`hybrid-signatures.md`](hybrid-signatures.md), [`consensus-locking.md`](consensus-locking.md), and the [`cryptographic-inventory.md`](cryptographic-inventory.md) for what is not claimed.

If you are about to write code: [`setup-developer.md`](setup-developer.md), then [`setup-dapp-developer.md`](setup-dapp-developer.md).

### 13.4 The reference implementation

```bash
git clone https://github.com/vaneeckhoutnicolas/kern
cd kern
pip install -e ".[dev,explorer,docs]"
pytest tests/                # 6340 tests should pass in several minutes
python networks/devnet_bootstrap.py    # local 3-validator devnet
python scripts/kern_wallet.py keygen --out ~/.kern/my-wallet.json --backup-out ~/.kern/my-backup.json \
    --genesis networks/devnet/genesis.json
```

Once the network runs ([`devnet.md`](devnet.md)), **Heimdall** shows its blocks, its transactions, its accounts, its validators and its governance state:

```bash
heimdall    # web UI on http://127.0.0.1:8800, /metrics, /health
```

This implementation is written to be read, and is the reference of the rules with their vectors. A second client in Go is announced ([`roadmap.md`](roadmap.md), Track 4).

---

## 14. What a later version may add

Nothing here is promised, and none of it has a date.

- **In Skald**: tables keyed by an address, a square root, a way for a contract to read an attestation or another contract, and to pay
- **On the chain**: a transaction that registers a validator, a format of proof of an account, transactions that settle a rollup
- **In the interface**: what became of each operation, the views of a contract, the attestations
- **Around it**: circuits for the four conditions of §9, a second client, encrypted and authenticated connections between peers

---

## 15. The position Kern occupies

Kern is meant for those for whom reading the rules matters more than throughput: registers, common funds, shared data, instruments whose conditions a supervisor wants to see. It is a small target, chosen for that reason. Whether it is the right one is for its users to say, and it has none yet.

---

## 16. Reference implementation

The Kern reference implementation is open-source under Apache-2.0, at https://github.com/vaneeckhoutnicolas/kern:

- About 25,000 lines of code, and 100,000 of tests
- About 70 markdown specifications and guides
- 10 Skald example contracts (vault, counter, 3 STOs, QF, RPGF, 3 oracle/marketplace)
- **6340 passing tests**, none skipped

Run the test suite:
```bash
git clone https://github.com/vaneeckhoutnicolas/kern
cd kern
pip install -e ".[dev]"
pytest tests/
```

Bootstrap a local devnet:
```bash
python networks/devnet_bootstrap.py
```

---

## 17. Acknowledgments

This work draws on, and explicitly acknowledges, intellectual debt to:

- **Tezos** for baking delegation without liquid staking tokens, on-chain self-amendment, and Tenderbake consensus design
- **Ethereum** for the BN254 precompiles, the rollup architecture pattern, the foundational ideas of "decentralized applications," and the Yellow Paper, from which the Mini-EVM takes its instruction numbers and its gas constants
- **Optimism** for the Retroactive Public Goods Funding mechanism and the trusted-setup approach to ZK infrastructure
- **Vitalik Buterin, Zoë Hitzig, and Glen Weyl** for Quadratic Funding (Liberal Radicalism, 2018)
- **The Gitcoin team** for demonstrating QF works in practice
- **The EU Commission, EBA, and ESMA** for the EU regulatory frameworks, where the questions of Kern come from
- **The pre-Belgian and Belgian moral rights tradition** (Code de droit économique, Livre XI) for the legal recognition of founder authorship

Kern's block-production and finality mechanism is adapted from the Tenderbake family of BFT consensus algorithms. The author (Nicolas Van Eeckhout) is co-founder of [Cogarius](https://www.cogarius.com), [contributor to the Tezos ecosystem](https://github.com/tezos-checker/checker-ui), and co-founder of the [Meetup Blockchain-Ethereum group in Brussels](https://www.meetup.com/meetup-blockchain-ethereum-bruxelles/).

---

## 18. License

This document is published under **CC-BY-SA-4.0** (Creative Commons Attribution-ShareAlike 4.0 International). Derivative documents must credit Nicolas Van Eeckhout and Kern contributors as authors.

The reference implementation is published under **Apache-2.0** (the Apache License, Version 2.0). See [`LICENSE`](https://github.com/vaneeckhoutnicolas/kern/blob/main/LICENSE) for the full terms.

The Kern name, the "kn1" address prefix, and the Skald language name are reserved as marks of authenticity by the project; they are not transferable to forks. Forks must use distinct names. See [`originality-and-attribution.md`](originality-and-attribution.md) for the full attribution and forking policy.

## 19. Disclaimer

The reference implementation, the Skald language, the Heimdall explorer, the documentation, this whitepaper, and all related artifacts are provided **"AS IS," without warranty of any kind**. The author and contributors accept **no liability** for any direct, indirect, or consequential damages arising from use, misuse, or inability to use the Software, including any financial loss, regulatory consequence, or third-party claim. Discussion of EU regulation (MiCA, AIFMD, MiFID II, DORA) is **informational, not a compliance assurance**; no regulator has approved, endorsed, or certified the Software. The reference implementation is **pre-audit** as of this writing and unsuitable for production with material value at stake.

Read the full disclaimer at [`disclaimer.md`](disclaimer.md) — by using the Software in any way, you accept it.

---

*This whitepaper follows the code of the repository it is in. The canonical version is at `docs/whitepaper.md` in the Kern repository.*

*The full technical specification — including the nine role-specific setup guides, the four vertical specifications, the API stability declaration, the tokenomics document, and the operational roadmap — is indexed in §13 above. Start at [`setup-guides.md`](setup-guides.md) for role-based navigation.*
