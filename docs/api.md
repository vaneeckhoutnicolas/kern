# RPC API

A Kern node answers clients in JSON over HTTP, and its metrics in the text format of Prometheus. The answers follow the objects of structure version 1, which section 9 of [`api-stability.md`](api-stability.md) defines: a header, a final block, a genesis, a transaction. No interface is frozen before the first stable release.

The default port is `8732`, and the interface listens on `127.0.0.1` unless the node is started with `--rpc-bind` ([running-a-node.md](running-a-node.md)). The examples ask `localhost:8732`. The interface has no authentication and no encryption: in front of a public one, put a proxy that has both.

## The texts of the answers

| Text | What it is |
|---|---|
| `kn1…` | An address, 75 characters. Its checksum covers the network it is for |
| `kpk1.…` | A public key, the two public keys of ML-DSA-65 and ECDSA P-384 |
| `kbk1.…` | A backup public key |
| `ksig1.…` | A signature, valid only if both of its halves are |
| hexadecimal | A hash, 96 characters: the one of a block, of a state, of a transaction |

The identifier of a network is 64 characters of hexadecimal. An amount is a whole number of mukrn: 1 KRN is 1,000,000 mukrn. In the examples below, `...` stands for the rest of a long text.

---

## `GET /chain/head`

The last final block: its level, its hash, its date in seconds since 1970, its proposer, the number of its transactions, and its header.

```json
{
  "level": 142,
  "hash": "c219e2fa3789af66...",
  "timestamp": 1794000142,
  "proposer": "kn1VmYH6uDYFRiWi...",
  "txs": 0,
  "header": {
    "draw_salt": "9c41d07be2a6530f...",
    "level": 142,
    "parent_hash": "5118474bc6bb5439...",
    "payload_round": 0,
    "proposer": "kn1VmYH6uDYFRiWi...",
    "signature": "ksig1.7-qDDjSV...",
    "state_root": "7af5bac2d2f68641...",
    "timestamp": 1794000142,
    "txs_root": "b4d7a12ffbee5077...",
    "version": 1,
    "witness_root": "ac41db116520d1c0..."
  }
}
```

A block is final when it has its certificate, and the node stores no other at that level.

---

## `GET /chain/block/{level}`

The final block of a level: the block, its certificate, its hash, and the identifier of each of its transactions, in their order. `404` if the node has no block at that level.

```json
{
  "block": {
    "header": {
      "draw_salt": "9c41d07be2a6530f...",
      "level": 142,
      "parent_hash": "5118474bc6bb5439...",
      "payload_round": 0,
      "proposer": "kn1VmYH6uDYFRiWi...",
      "signature": "ksig1.7-qDDjSV...",
      "state_root": "7af5bac2d2f68641...",
      "timestamp": 1794000142,
      "txs_root": "b4d7a12ffbee5077...",
      "version": 1,
      "witness_root": "ac41db116520d1c0..."
    },
    "transactions": []
  },
  "certificate": {
    "block_hash": "c219e2fa3789af66...",
    "kind": "endorse",
    "level": 142,
    "round": 0,
    "signatures": {
      "kn1VmYH6uDYFRiWi...": "ksig1.f12H4oZz...",
      "kn1VpxV6mfWYeT8B...": "ksig1.BtcgRUP0..."
    }
  },
  "hash": "c219e2fa3789af66...",
  "transaction_ids": []
}
```

The hash of a block is the hash of its header, and the certificate stands beside the block: it is not in the hash.

At level 0 the answer is the genesis itself, its members `network_id`, `scheme` and `state`, with the `hash` of the block that every node computes from it.

A block holds the transactions that paid their fee, whether their operation then succeeded or failed. No path of the interface says which: read the balance, the nonce or the contract that the operation changes.

---

## `GET /chain/block/by_hash/{hash}`

The same answer, for the block of a hash. `404` if the node has no such block.

---

## `GET /chain/balance/{address}`

The balance of an address, in mukrn.

```json
{ "address": "kn1VhGQMicLNqaXU...", "balance": 9998764433 }
```

An address that never received anything has a balance of 0. A text that is not an address of this network is answered `400`: a damaged address, or the address of another network, is told apart from an empty one. The KRN that an address delegates are not in its balance.

---

## `GET /chain/nonce/{address}`

The nonce of the next transaction of an address, and whether the registry of keys holds a key of it.

```json
{ "address": "kn1VhGQMicLNqaXU...", "nonce": 1, "has_key": true }
```

When `has_key` is `false`, the next transaction carries the two keys of the account, `public_key` and `backup_key`: they are what its address is the hash of. When it is `true`, the transaction carries neither.

The nonce counts the transactions that are in a block. One that waits in the mempool is not counted.

---

## `GET /chain/contract/{address}`

The code of a contract and its storage. `404` if there is no contract at that address.

```json
{
  "address": "kn1VhGQMicLNqaXU...",
  "code": "contract Counter { ... }",
  "storage": { "count": 6, "owner": "kn1VmYH6uDYFRiWi..." }
}
```

---

## `POST /chain/inject_transaction`

Gives a transaction to the node. The node checks it, keeps it in its mempool and passes it on to its peers.

The body is the transaction in its canonical encoding, the one it is signed in: JSON in UTF-8, the members in order, no space, no member that is not of its kind (sections 9.4 and 9.5 of [`api-stability.md`](api-stability.md)). A transfer, spread over several lines here to be read:

```json
{
  "amount": 1234567,
  "chain_id": "my-devnet",
  "fee": 12000,
  "gas_limit": 10000,
  "kind": "transfer",
  "nonce": 1,
  "recipient": "kn1WCfMPGQ3s9hVx...",
  "sender": "kn1VmYH6uDYFRiWi...",
  "signature": "ksig1.10qCXGgk..."
}
```

The wallet of the repository builds, signs and sends it: `python scripts/kern_wallet.py transfer KEY.json --to kn1... --amount 1.5`.

The answer is the identifier of the transaction, the one its block will give in `transaction_ids`:

```json
{ "hash": "516635a3f0ba4e21..." }
```

It says that the node took the transaction, not that a block did.

A refusal is answered `400` with its reason: a body that is not a transaction in its canonical encoding, a signature that does not hold, a nonce already used or more than 256 ahead, a sender that does not hold the fee, a fee under the [fee floor](fee-floor.md) when it is on, but for the proposals and the first votes of a validator, a transaction of another chain, a creation or a call of a contract that does not wait behind an unbroken run of the transactions of its sender, a first transaction whose public key another account has had, or the first transaction of another account carries while it waits, or another transaction of the same sender already waiting under the same nonce. A mempool without room, for anyone or for what a validator sends under the floor, is answered `429`: come back later. [`mempool-rpc-hardening.md`](mempool-rpc-hardening.md), section 4, gives what a node takes.

---

## `GET /chain/mempool`

The number of transactions that wait, and the identifiers of the oldest, 1,000 at most.

```json
{ "size": 3, "returned": 3, "hashes": ["19c0716f22829050...", "8a31c2bb5e0d4f77...", "c2bb8a3119c0716f..."] }
```

---

## `GET /chain/validators`

The validators of the next level and the weight of each in the vote, in mukrn: its own stake and what is delegated to it, as the last snapshot counted them, at a level that is a multiple of `weight_period_blocks`.

```json
[
  { "address": "kn1VmYH6uDYFRiWi...", "stake": 1000000000 },
  { "address": "kn1VpxV6mfWYeT8B...", "stake": 1000000000 }
]
```

---

## `GET /chain/health`

That the node answers, and where it stands.

```json
{
  "ok": true,
  "chain_id": "my-devnet",
  "network_id": "a0a1a2a3a4a5a6a7...",
  "level": 142,
  "head_behind_seconds": 1,
  "peers": 2,
  "mempool": 0
}
```

`head_behind_seconds` is how far the date of the head is behind the clock of the node, under 0 when it is ahead: `ok` says that the node answers, not that its chain moves. A wallet compares `network_id` with the one of the genesis it trusts, and signs nothing when the two differ.

---

## `GET /chain/governance`

The proposals of the two tracks, the nine parameters the votes can change, and the function of the state root.

```json
{
  "state_root_function": "json",
  "parameters": {
    "fee_floor_base": 100,
    "fee_floor_enabled": true,
    "fee_floor_per_byte": 2,
    "i_max_ppm": 60000,
    "i_min_ppm": 2500,
    "max_block_bytes": 1048576,
    "target_block_time_ms": 1000,
    "target_staking_ratio_ppm": 500000,
    "treasury_share_ppm": 50000
  },
  "protocol": { "proposals": [] },
  "treasury": { "proposals": [] }
}
```

[`governance.md`](governance.md) says what a proposal goes through.

---

## `GET /metrics`

The metrics of the node, for Prometheus, in text.

---

## What bounds a client

One client address has 100 injections every 10 seconds, and 600 of all the other requests every 10 seconds; `/chain/health` is not counted. The node holds 256 connections of clients at once, 32 from one host. The head of a request comes within 30 seconds, its body within 10 seconds and a mebibyte, and an answer is taken within 10 seconds, or the connection ends.

## Error responses

A path answers an error by its status and its reason:

```json
{ "error": "no such block" }
```

| Status | Cause |
|-------:|--------------------------------------------------------|
| 400    | A transaction the node refuses, a text that is not an address of the network, a body that cannot be decoded |
| 404    | No such block, no such contract; a path that does not exist, in text |
| 405    | A path asked with a method it does not take, in text |
| 413    | A body longer than a mebibyte, in text |
| 429    | Too many requests, or a mempool without room. After too many requests, the `Retry-After` header gives the seconds to wait |

The reason of a transaction that is not of its form begins with the name of the rule it breaks, `not_canonical: ` for instance.
