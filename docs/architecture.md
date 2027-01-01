# Architecture

This document describes how the reference Kern node is organized. The code is in [`kern/`](https://github.com/vaneeckhoutnicolas/kern/tree/main/kern). The formats and the rules it follows are in section 9 of [`api-stability.md`](api-stability.md), and the signatures and hashes in [`hybrid-signatures.md`](hybrid-signatures.md).

## Component map

```
                         ┌───────────────────────────────┐
                         │            node.py            │
                         │   init, start, and the loop   │
                         └───────────────┬───────────────┘
        ┌──────────────┬─────────────────┼────────────────┬───────────────┐
        ▼              ▼                 ▼                ▼               ▼
  ┌───────────┐  ┌───────────┐  ┌─────────────────┐ ┌───────────┐  ┌────────────┐
  │  rpc.py   │  │network.py │  │     bft.py      │ │ ledger.py │  │ storage.py │
  │ (clients) │  │  (peers)  │  │  consensus.py   │ │(the chain)│  │  (SQLite)  │
  │           │  │           │  │signing_journal.py│ │           │  │            │
  └─────┬─────┘  └─────┬─────┘  └────────┬────────┘ └─────┬─────┘  └────────────┘
        │              │                 │                │
        └──────────────┴────────┬────────┴────────────────┘
                                ▼
          ┌─────────────────────────────────────────────┐
          │                transition.py                │──────► skald/
          │         what a block does to a state        │        (contracts)
          └──────────────────────┬──────────────────────┘
                                 ▼
          ┌─────────────────────────────────────────────┐
          │   state.py  (what a state is, its root)     │
          │   schemas.py (the form of every object)     │
          └──────────────────────┬──────────────────────┘
                                 ▼
          ┌─────────────────────────────────────────────┐
          │   keys.py   (hashes, keys, addresses)       │──────► slhdsa.py
          │   composite.py (the signature mechanism)    │        (backup keys)
          └─────────────────────────────────────────────┘
```

## Modules

**The rules**

- **`composite.py`** — The composite signature, ML-DSA-65 with ECDSA on P-384, valid only if both are.
- **`keys.py`** — The one hash function, SHA3-384 with a domain and the network identifier, canonical JSON, Merkle trees, the derivation of keys for a network, the text forms, the addresses.
- **`slhdsa.py`** — SLH-DSA, which builds the backup key of an account.
- **`schemas.py`** — The form of everything that is signed, received or hashed: the fifteen kinds of transactions, the messages of the consensus, headers, blocks, frames.
- **`state.py`** — What a state is, the registry of keys, the genesis, and the root of a state.
- **`transition.py`** — What a block does to a state: fees, keys, operations, rewards, governance, treasury, slashing. It also says what the consensus checks of a block, and which validator proposes at a round.
- **`skald/`** — The contract language: reader, type checker, interpreter, invariants.

**The node**

- **`ledger.py`** — The chain a node holds: it judges a block and appends it, builds one, and is the door of the mempool.
- **`bft.py`** — The engine of the consensus: votes, the lock, certificates.
- **`consensus.py`** — What a validator adds to the engine: its keys, the moment of the block it proposes, how long a round lasts.
- **`signing_journal.py`** — What a validator writes to disk before it signs anything.
- **`network.py`** — The connections between peers. They are neither encrypted nor authenticated: what is signed is.
- **`rpc.py`** — The interface for clients ([`api.md`](api.md)).
- **`storage.py`** — SQLite: the final blocks with their certificates, the snapshots of the state, the mempool.
- **`keyfile.py`** — The two key files of an account, one for each of its seeds.
- **`node.py`** — The `Node` that holds these together, and the two commands `init` and `start`.
- **`observability.py`**, **`nesting.py`**, **`failpoints.py`** — Metrics, the nesting of a text measured before it is decoded, and the crash points of the tests.

**Outside the blocks**

- **`rollup.py`**, **`forced_inclusion.py`**, **`evm/`**, **`zk_claims.py`** — The model of the rollups, their mailbox, the Mini-EVM and the verification of zero-knowledge claims. The node calls none of them.

## Process lifecycle

1. **`kern.node init`** — Reads a genesis, checks it, and writes it with the first state in the database of the data directory. The block of level 0 is computed from it. For the validator of a new chain, `--sign-from-level 1` also writes in its signing journal the level it signs from: a validator signs nothing without a journal that says what it signed.
2. **`kern.node start`** — Opens the database, takes the last snapshot of the state and applies the blocks above it, opens the signing journal if a validator key was given, then the network, then the interface for clients.
3. **The loop of a validator** — At each tick: move to the next round if the time of this one has passed, or if more than a third of the weight is already in a later one; propose a block if the draw names this validator and the moment has come; append the block of the level once it has its certificate.
4. **What comes from a peer** — A transaction goes through the door of the mempool. A proposal is judged on the state of its parent, and a validator votes for it by the rules of its engine. A vote is given to the engine once its signature is verified. A final block of the next level is judged and appended. A frame that is not of its schema is refused, and counted against the connection that brought it; a transaction whose signature does not hold is counted apart, and closes no connection ([`consensus-wire.md`](consensus-wire.md)).

A node without a validator key does the same but signs nothing, and takes no vote.

## State commitments

A header carries a `state_root`, the hash of the whole state after its block, by the function the state names: `json` hashes the state, and `trie` puts the root of a binary trie of the accounts in the place of three of its tables ([`merkle-trie.md`](merkle-trie.md)). A node computes it from the state at each block. No proof of an account comes with either of them, and the node serves none.

## What the node does not do

- **Order the mempool by fee.** Transactions are taken in the order of their arrival ([`mempool-rpc-hardening.md`](mempool-rpc-hardening.md)).
- **Find its peers.** It connects to those it is given.
- **Prove an account to a client** that holds no state.
- **Settle rollups** ([`rollups.md`](rollups.md)).
- **Remove old blocks.** Every block is kept.
