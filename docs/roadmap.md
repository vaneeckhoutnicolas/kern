# Kern Roadmap

This document is the canonical plan for getting Kern from its current state, a reference implementation in release candidate, to a production mainnet. It is organized in **parallel tracks** because code versions, network instances, and operational milestones progress at different rates and with different constraints.

The naming throughout follows the Norse-mythology thread established by **Kern** (kernel/core) and **Skald** (court poet): networks are named after the realms of Norse cosmology — **Yggdrasil** (the world-tree, our testnet linking realms) and **Midgard** (the realm of humans, our mainnet).

---

## Track 1 — Code releases (semantic versioning)

Code is what you `git pull`. No version is stable yet: the interface freezes at the first stable release, after the first audit, whatever its number ([api-stability.md](api-stability.md)).

| Version | Scope | "Done" criterion | Status |
|---|---|---|---|
| v0.1 | Single-baker chain + Skald interpreter | Block production + transfers working | ✅ |
| v0.2 | Multi-validator BFT + Static Skald + Rollup framework | 3-node consensus + typed Skald + bridge contract | ✅ |
| v0.3 | Mini-EVM + bisection + forced inclusion + adaptive issuance | EVM fraud proof end-to-end demo | ✅ |
| v0.4 | Issuance + Merkle trie + EVM extensions | Block rewards crediting | ✅ |
| v0.5 | Governance live + trie swap-in + calls, creations and precompiles for the Mini-EVM | One call at a time, in three kinds + on-chain state-root function swap | ✅ |
| v0.6 | Governance via transactions + apply_block wiring + bonds + more precompiles | Proposals injectable through RPC, settle via governance tick | ✅ |
| v0.7 | BN254 precompiles + dynamic gas costs (constants from the Yellow Paper) | zkSNARK verification working. No test from ethereum/tests runs in this repository | ✅ |
| v0.8 | Voting refinements: quadratic + delegated; GovernanceVote over P2P with equivocation slashing | Multi-validator votes via gossip; slashing detected from history | ✅ |
| v0.9 | Hardening: structured logs, Prometheus metrics, fuzzing harness, devnet bootstrap | No crashes, no consensus stalls under fuzz | ✅ |
| v1.0-rc | Genesis distribution table + stake delegation + slashing transactions + gas of the Mini-EVM | A release candidate | ✅ |
| v1.1-rc | Attestations, contract templates, Heimdall, a lock for the consensus, bonded delegation | A release candidate, archived ([v11rc-changes.md](v11rc-changes.md)) | ✅ |
| **Next** | **Structure version 1 and composite signatures, in this repository today** | **A release candidate** | **🟡 In progress** |
| First stable release | The fixes of the first audit applied | External audit report public | 🔵 Planned |

The rows above **Next** say what each version held when it was tagged. Structure version 1 replaced their formats, and some of what they held is not in the node of today: no proof of an account, for one ([merkle-trie.md](merkle-trie.md)).

The first stable release goes through a review by a cryptographer and an external security audit. That's months of human time even for a finished codebase. The interface freezes on the day the fixes of the audit are in, not before.

## Track 2 — Networks (live instances)

Networks are what you connect to. They progress more slowly than code because each network bootstrap has a tail of monitoring, operator coordination, and stability validation.

| Network | Code at launch | Audience | Tokens have value? | Reset policy | Lifetime |
|---|---|---|---|---|---|
| **Devnet** | v0.9 ✅, on one machine | Contributors only (3–5 nodes via `networks/devnet_bootstrap.py`) | No | Free reset, anytime | Until interest fades |
| **Previewnet** | A release candidate 🟡 | Application-gated (~30 validators) | No | Reset on critical bugs, announced | Until audit-cycle-2 |
| **Yggdrasil (testnet)** | The first stable release 🔵 | Public, faucet-funded KRN-test | No | Reset only on consensus-killing bugs | Continues after mainnet (used for DApp dev forever) |
| **Midgard (mainnet)** | After the second audit and the Foundation 🔵 | Public | **Yes** — real KRN | **Never** | Forever |

Yggdrasil and Midgard are intentionally named: anyone working on a Kern DApp will spin up on Yggdrasil, the same way Ethereum devs use Sepolia. Midgard is the home where real value lives.

The validators of a network are those of its genesis: no transaction adds one today. The script of the local network is in [`networks/`](https://github.com/vaneeckhoutnicolas/kern/tree/main/networks).

## Track 3 — Operational milestones (not code)

These are the non-code items that have to happen for Kern to be a *real* chain rather than a research artifact. They're listed here because forgetting one would block mainnet just as effectively as a missing feature.

| Milestone | What it is | Blocking which network? |
|---|---|---|
| Foundation entity setup | Legal vehicle for the protocol — Sihtasutus (Estonian Foundation, recommended), AISBL (Belgian), or Stiftung (Swiss). Holds the brand, the IP, the keys of its pools, the legal posture. Receives the Foundation pool at genesis. | Midgard |
| Validator program | Hardware spec, ops runbook, slashing-insurance options, stake-delegation interface. Distributes the 2M KRN validator bootstrap pool to selected early validators. | Yggdrasil |
| Bug bounty program | Public bounty rules + budget. On a platform, or self-hosted via Foundation: not decided. | Yggdrasil |
| Audit cycle 1 | Independent security audit of a release candidate. No firm is engaged. Funded from Foundation pool. | Yggdrasil, whose code is the first stable release |
| Audit cycle 2 | Re-audit of the first stable release with the fixes of the testnet, before mainnet KRN distribution. | Midgard |
| Wallet integration | At least one wallet supporting Kern's address format and signing. The repository ships a reference script, `scripts/kern_wallet.py`. | Yggdrasil (testnet UX) |
| Block explorer | [Heimdall](setup-heimdall-operator.md) ships as the official Kern explorer — FastAPI + SQLite indexer + Prometheus metrics, with pages for the blocks, the transactions, the accounts, the validators and the governance state. It keeps no contracts, no attestations and no slashings: the answer of the node for a block does not say whether the operation of a transaction succeeded, nor what it creates. | Ongoing |
| Decision on the public allocation | 70% of the supply (70M KRN). Whether and how it is sold is not decided. If it is, securities counsel comes first, then the Foundation chooses a mechanism: time-bounded ICO, Dutch auction, LBP, or staged distribution. | Midgard |
| Genesis ceremony | Distribute the 100M KRN per [`tokenomics.md`](tokenomics.md) §4. Signatures of the board on the genesis file. IPFS-pinned + checksum-published. | Midgard |
| Contributor registry | Public log of pre-mainnet contributions and their KRN allocations from the 3M contributors pool. See [`contributors-program.md`](contributors-program.md). | Midgard |
| Documentation site | Beyond this repo: none is published today, and the pages are read in the repository. Source can stay in repo; rendering via mkdocs / docusaurus. | Yggdrasil |

The Foundation setup, in particular, is *the* gating item that the rest depends on. Audits are commissioned by a legal entity; bounties pay out from a legal entity; the Foundation also holds the validator registry and signs the genesis ceremony.

## Track 4 — Multi-client (kern-go)

**Announced. Not started.**

A second, independent client in Go — working name **kern-go** — will be
developed as a sibling repository. The division of roles is deliberate
and permanent:

- **This Python implementation is the executable specification.** It
  stays the canonical baseline: readable, exhaustively tested, the place
  where protocol changes land first. It is not deprecated by the port.
- **kern-go becomes the reference client for operators** once — and only
  once — it passes differential testing against this repo: identical
  canonical encodings, identical hashes, identical state roots on the
  shared vectors (see [`go-port-breakpoints.md`](go-port-breakpoints.md)
  §6). Until then it is a candidate, not a reference.
- **Skald is unchanged.** The contract language, its type checker, and
  its deploy-time guarantees are protocol surface, not client surface.
- **Protocol changes land here first**, then port. A divergence between
  the clients is a kern-go bug by definition until proven to be a
  specification bug here.

Why Go: native performance for signature verification and state hashing,
a single static binary for validator operations, first-class concurrency
for the networking layer, and the two components of a signature in its
standard library. The full inventory of translation hazards — integer widths,
canonical JSON, map ordering, crypto backends, concurrency — is
maintained in [`go-port-breakpoints.md`](go-port-breakpoints.md).

## Track 5 — Agents (kern-agent-mcp)

**Announced. A parallel track: it runs beside the protocol work and does not wait for the networks.**

We expect the architecture of AI to shift: an agent will be bounded by what it is allowed to execute, rather than by what it generates. Kern does not do this today: rights that a user delegates to an agent, verified by consensus, would be a protocol change (below).

A server for AI agents, working name **kern-agent-mcp**, will be developed as a sibling repository. It speaks MCP (Model Context Protocol), the interface through which an agent calls tools, and it calls only what a Kern node already serves.

- **Tooling around the node, not protocol.** As the Docker devnet did, it changes nothing in consensus, in the formats or in the state.
- **The user signs.** Its first version reads the chain (accounts, blocks, validators, governance) and prepares transactions. No key is in reach of an agent, and an agent moves no funds by itself.
- **Ahead of the networks.** It needs a node, not a public network: it comes before Yggdrasil and Midgard.
- **What touches the protocol comes last.** Rights that a user delegates to an agent, verified by consensus, would be a protocol change: they wait for a second client, a devnet on several machines and an audit, and would come as an amendment through governance.

## Cross-track order

```
Code:  release candidates ──► first stable release
Net:   Devnet ──► Previewnet ──► Yggdrasil (continues forever) ──► Midgard
Ops:   Foundation ──► Audit cycle 1 ──► Bug bounty, wallet ──► Audit cycle 2 ──► Genesis ceremony
```

Each arrow is calendar work as much as engineering. No date is set.

## Why this structure

The point of separating tracks is honesty. Saying "stable release = audited testnet" buries the actual work: choosing auditors, raising the budget to pay them, scheduling the engagement, fixing what they find, getting them to re-validate. That's calendar work, not just engineering work.

Saying "mainnet + KRN genesis" similarly compresses launching a legal entity, organising the custody of the pools, and a launch ceremony.

The structure makes it visible that progress on one track doesn't automatically advance another. A finished v0.9 doesn't launch Yggdrasil; a launched Previewnet doesn't pass an audit. Each cell of the matrix is its own work item with its own owner.

## Status as of this commit

- **Code**: a release candidate. The node runs on structure version 1 ([`api-stability.md`](api-stability.md), section 9), with composite signatures ([`cryptographic-inventory.md`](cryptographic-inventory.md)), on one machine and in simulation. No cryptographer has reviewed it, and no audit has been made.
- **Multi-client**: kern-go announced (Track 4). This repo remains the executable specification and baseline; the Go client becomes the operator-facing reference after differential testing.
- **Agents**: kern-agent-mcp announced (Track 5). A parallel track in a sibling repository: tooling around the node, with no change to the protocol.
- **Networks**: Devnet bootstrap script ships in `networks/devnet_bootstrap.py`. Previewnet design pending.
- **Ops**: All blocked on Foundation setup, which is a real-world action no codebase can take by itself. Genesis distribution table is finalized — see [`tokenomics.md`](tokenomics.md) §4 and [`contributors-program.md`](contributors-program.md).
