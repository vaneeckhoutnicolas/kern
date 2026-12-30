# Kern API Stability Specification

This document declares which parts of the Kern protocol and reference implementation will be **frozen at the first stable release**, and gives in full the formats and the rules a node runs on today, structure version 1 (section 9).

It exists for two reasons:

1. **For application developers**: to know which APIs are meant to be safe to depend on, and from when.
2. **For node operators and downstream implementers**: to know which protocol surfaces define interoperability — i.e., what an alternative client implementation (in Rust, Go, OCaml, etc.) must implement identically.

**Status**: nothing is frozen yet. The freeze takes effect at the first stable release, after the first audit cycle, whatever its number; no release before it is that freeze. Until then any surface of this document can change, in the release notes of the version that changes it. No network beyond the devnet exists. After the freeze, a frozen surface changes by a protocol amendment, the governance process described in [`governance.md`](governance.md). A vote of structure version 1 changes nine parameters and the function of the state root (section 9.12), and nothing else by itself: any other change is also a new version of the software, which the nodes of the network have to run.

---

## 1. Stability tiers

We use three tiers. Each says what holds from the first stable release:

| Tier | Meaning | Change path |
|---|---|---|
| **Frozen** | Cannot change without breaking the chain | Protocol amendment (four fifths of the votes, twice) |
| **Stable** | Stable API contract; can be extended additively without breaking | Protocol amendment for a change of the protocol; a minor release for additions |
| **Beta** | Best-effort stability; may change with reasonable notice | Documented in release notes |

---

## 2. Frozen surfaces

These freeze with the first stable release, and hold for the whole series it opens. Sections 2.1 to 2.7 name the formats of structure version 1; section 9 gives them in full, field by field, and is the reference.

### 2.1 Transaction format

A transaction is an object of section 9.5: canonical JSON, with the fields its kind has and no other. There are fifteen kinds:

- `transfer`
- `originate`
- `call`
- `governance_propose`
- `governance_vote`
- `release_payment`
- `cancel_payment`
- `slash_equivocation`
- `slash_consensus_equivocation`
- `delegate_stake`
- `undelegate_stake`
- `attest`
- `revoke_attestation`
- `slash_attestation_equivocation`
- `rotate_key`

**Frozen**: the kinds, the fields of each, their types and their bounds. A kind or a field that is added makes a block that older nodes refuse: it is a protocol amendment.

### 2.2 Signed-payload computation

The bytes signed by the sender are the canonical JSON of the transaction *without* its witness: `signature`, `public_key`, `backup_key` and `second_signature` (section 9.5; `signed_transaction` in [`kern/schemas.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/schemas.py)). They are signed in the context `kern.tx` of the network.

**Frozen**: the canonical encoding rule, the choice of fields included, the byte representation.

### 2.3 Block format

A block is a header of ten fields and a list of transactions. A final block is a block and the certificate of endorsements that makes it final. Both are in section 9.7.

**Frozen**: the field set, types, and the bytes that are hashed and signed.

### 2.4 State-root commitment

A state names the function that computes its root, in `state_root_function`: `"json"` or `"trie"`. The genesis of a network gives the first one, and a protocol vote can change it; the genesis of a devnet names `"json"`. With `"trie"`, the root of a binary trie stands for the three tables keyed by address, `balances`, `nonces` and `contracts`, and the state is hashed with it in their place: every other field is under the root with both functions (section 9.13; [`merkle-trie.md`](merkle-trie.md)).

**Frozen**: the choice by the state, and what each function hashes. No format of proof of an account is part of it: none is defined.

### 2.5 Address format

An address is `kn1` and base 58, 75 characters in all: a prefix, a hash of 384 bits and a checksum that is of one network. The address of an account is the hash of the scheme number, of its public key and of its backup key; that of a contract, the hash of the identifier of the transaction that originated it ([design note](hybrid-signatures.md), section 5; `account_address` and `contract_address` in [`kern/keys.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/keys.py)).

A public key is written `kpk1.` and base64url, 2,737 characters; a backup key `kbk1.`, 69 characters; a signature `ksig1.`, 4,429 to 4,556 characters.

**Frozen**: the prefix, the hash, the encoding, the text forms.

### 2.6 Hash function

All in-protocol hashing is **SHA3-384** over the name of a domain, the network identifier and the data: the function `H` of the [design note](hybrid-signatures.md), section 4.1. There are 27 domains. The table is in the [cryptographic inventory](cryptographic-inventory.md), section 1.2, and belongs to this frozen surface: an alternative client must reproduce all of them. A test compares that table with the code.

**Frozen**: SHA3-384 as the hash function, the layout of what is hashed, and the domains. Adding more domains is allowed (no break); changing existing ones is a protocol amendment.

### 2.7 Signature scheme

**Composite ML-DSA-65 with ECDSA on P-384** for every signature a node makes or checks (transactions, block headers, consensus messages, key rotations), as the [design note](hybrid-signatures.md) fixes it. A signature is valid only if both components are. What nobody has reviewed yet, and what stays classical outside blocks, is in the [cryptographic inventory](cryptographic-inventory.md).

**Frozen**: the scheme, the one rule of verification of ECDSA, the contexts, the derivation of keys. Another scheme is another number, and comes with a protocol amendment (section 9.10).

### 2.8 KVM (EVM rollup) opcode set

The Mini-EVM of the rollup framework, in [`kern/evm/vm.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/evm/vm.py), executes 44 instructions and three families, with the numbers the Ethereum Yellow Paper gives them:

| Group | Instructions |
|---|---|
| Stop and arithmetic | STOP, ADD, MUL, SUB, DIV, MOD, ADDMOD, MULMOD, EXP, SIGNEXTEND |
| Comparison and bits | LT, GT, EQ, ISZERO, AND, OR, XOR, NOT, BYTE, SHL, SHR, SAR |
| Hash | SHA3 |
| Context | ADDRESS, CALLER, CALLVALUE, CALLDATALOAD, CALLDATASIZE, TIMESTAMP, NUMBER |
| Stack, memory and storage | POP, MLOAD, MSTORE, MSTORE8, SLOAD, SSTORE |
| Flow | JUMP, JUMPI, PC, MSIZE, GAS, JUMPDEST |
| End | RETURN, REVERT |
| Families | PUSH1 to PUSH32, DUP1 to DUP16, SWAP1 to SWAP16 |

Any other byte halts the machine, reverted. Eleven instructions of Ethereum have a price in [`kern/evm/opcodes.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/evm/opcodes.py) and are not executed: LOG0 to LOG4, CREATE, CREATE2, CALL, CALLCODE, DELEGATECALL and STATICCALL. A program cannot call another program, and it emits no event. [`kern/evm/frames.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/evm/frames.py) runs one program for a call or for a creation, from outside the machine: [`multi-frame-evm.md`](multi-frame-evm.md) says what it does.

A jump lands on a JUMPDEST that is an instruction, as in Ethereum. A byte `0x5b` in the data of a PUSH is not one: a `JUMP` to it, or a `JUMPI` whose condition is not zero, halts the machine, reverted, like a jump to any other byte. Where a jump may land is read from the program alone: it is the same for the two parties of a dispute and for the referee.

`SHA3` computes SHA3-256 (FIPS 202), not the Keccak-256 of Ethereum ([cryptographic inventory](cryptographic-inventory.md)). The machine executes a subset of the EVM of Ethereum and is not that EVM: bytecode that uses another instruction halts on it, and a hash it computes is not the one Ethereum computes. Contracts compiled from Solidity generally call other contracts, emit events and compute hashes.

`tests/test_evm_pages.py` compares this section with the machine. `tests/test_evm_jumps_static_context.py` holds where a jump lands.

**Stable** (can be extended additively): new opcodes can be added by a protocol amendment. Existing opcodes' semantics are frozen.

### 2.9 Gas pricing

The gas costs of the Mini-EVM are in [`kern/evm/dynamic_gas.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/evm/dynamic_gas.py). Their constants are those of the Ethereum Yellow Paper. The paragraphs below say where the rules of this machine are its own.

Every instruction that makes the machine extend its memory pays for the extension before it runs: MLOAD, MSTORE, MSTORE8, SHA3, RETURN and REVERT. An empty range pays for the way to its start. That is a rule of this machine: Ethereum charges nothing for an empty range.

A step that cannot pay halts for want of gas, reverted, and changes nothing else: the gas, the stack, the program counter, the memory and the storage are what they were. That is a rule of this machine too: in Ethereum a call that runs out of gas loses all of it.

A write to the storage (SSTORE) costs 20,000 when it puts a value other than zero in a slot that holds zero, and 5,000 otherwise, a write that changes nothing included. The price reads the slot and the value written, and nothing else. That is a rule of this machine too: Ethereum also reads what the slot held when the transaction started, a value that is not in the state the two parties of a dispute commit to. A state of the machine holds nothing outside its commitment but the text of its last error, which no step reads.

No gas is refunded: emptying a slot costs 5,000 and gives nothing back. A read of the storage (SLOAD) costs 100 each time: the machine does not tell a first access from a later one. Ethereum does both differently.

The gas does not bound a state: a gas of 64 bits pays for more memory than a host holds. A state of the machine holds at most 1,024 words of stack, 1,048,576 bytes of memory and as many of output, 16,384 slots of storage and 1,048,576 bytes of calldata, and the machine runs no program longer than 1,048,576 bytes. An instruction that would take the stack, the memory or the storage beyond its limit halts as a step that cannot pay does, before any memory is reserved, and the gas is looked at first. What is beyond a limit is refused on its size, before anything copies it or hashes it: a state by `step` and `single_step_verify`, an initial storage and a program by `execute` and `run`, the code and the storage of a contract by `call_contract`, the code of a creation by `create_contract`.

A state of the machine has the types and the ranges that section 9.22 gives it: words from 0 to 2^256 - 1, a memory of whole words, no slot that holds zero, a state that is reverted only if it is halted and that has an output only if it is halted. The machine reaches no other state and runs no other: `step` raises `ValueError` on anything else, before it reads a word of it. The referee of a dispute is handed a state by one of the parties: a stack of texts hashes like a stack of words, and is not one. `single_step_verify` gives no verdict on what is not a state of the machine, and `RollupState.resolve_challenge` turns it away before it is hashed, as it turns away a program beyond the limit, so the challenge stays open for the state both parties agreed on. The context of a state cannot be assigned to, and it has no dictionary to write into. The states of a run share theirs. An execution works on a copy of the context it is given, and a state read from a trace is a copy of the whole state, its context included: a trace shares no object with the code that built it or that reads it, so that nothing done to what it was given or to what it hands out changes it. A trace built by hand refuses what is not a program or a state of the machine, and keeps copies of the two states it is given.

A call reads the last state of a run and no other: `call_contract` and `create_contract` go through `run`, which keeps nothing on the way and hashes nothing. `execute` hashes every state, and its trace keeps one commitment for each step, the first state and the last one: the others are run again when they are asked for. A call whose run is still going when the step limit of the machine cuts it, after 1,000,000 steps, fails as a call that reverts, and the world is as it was. A call whose gas, value, addresses, block or calldata do not make the context of a state does not start. Neither does a call whose code or storage does not make a state of the machine: both are checked before the world is copied and before any value moves, so a call that cannot start copies nothing and moves nothing. A static call goes through `run` with its `static` mode, where a program halts on the first write it reaches ([`multi-frame-evm.md`](multi-frame-evm.md)); `step`, `execute` and the referee of a step have no such mode.

`tests/test_evm_return_gas.py` holds the price of the memory, `tests/test_evm_limits.py` the limits and what a halted step leaves, and `tests/test_evm_referee.py` the price of a write, what a state is, what the referee refuses, and what a call and a trace keep. `tests/test_evm_jumps_static_context.py` holds where a jump lands, what a static call may do and what keeps a context as it is. `tests/test_evm_hardening.py` holds what a trace shares, what a call checks before it copies the world and what a static call may carry.

**Stable**: constants can be tuned via protocol amendment based on operational data, but the *shape* of the pricing (memory expansion quadratic, a write priced from the slot and the value written, etc.) is frozen.

### 2.10 Precompile addresses

| Address | Function | Notes |
|---|---|---|
| 0x01 | ECRECOVER (Ed25519) | Verifies Ed25519 and not secp256k1, under the rule of section 2.5 of the [design note](hybrid-signatures.md), on an input of exactly 128 bytes |
| 0x02 | SHA256 | Standard |
| 0x03 | RIPEMD160 | Standard |
| 0x04 | IDENTITY | Standard |
| 0x05 | MODEXP | Standard |
| 0x06 | BN_ADD (BN254) | Standard |
| 0x07 | BN_MUL (BN254) | Standard |
| 0x08 | BN_PAIRING (BN254) | Standard, EIP-197; computed by the library py_ecc, without which it raises an error |
| 0x09 | BLAKE2F | Placeholder: the BLAKE2b hash of its input, not the F compression function |

No block runs the Mini-EVM: the precompiles are outside the rules of a block.

**Frozen**: addresses and roles. Adding new addresses (0x0a, 0x0b…) is a protocol amendment.

### 2.11 Governance state machine

The phases are in [`kern/state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py) and sections 9.12 and 9.16, the thresholds in section 9.17:

| Track | Phases | Threshold | Quorum |
|---|---|---|---|
| Protocol | `submitted` → `exploration` → `cooldown` → `adoption` → `activated` | Four fifths of what is voted, in each of its two votes | A quarter of all the weights |
| Treasury | `submitted` → `voting` → `passed` → `executed`, once guardians release the payment | More than half of what is voted | A quarter of all the weights |

A proposal whose vote fails, and a payment that no guardian releases in time, end in the phase `rejected`.

**Frozen**: the phases, the thresholds and the quorum. The length of each phase is a constant that the genesis of a network fixes, and no vote changes it.

### 2.12 Staking and delegation

- **Validators**: those of the genesis, 1 to 1,024. No kind of transaction adds a validator, removes one, or withdraws its own stake.
- **Least stake of a validator**: 1 mukrn. A genesis gives each validator its stake.
- **Weights**: what a delegation, its end, or a slash that two votes prove does to a weight takes effect at a multiple of `weight_period_blocks`, the first one that comes `backup_key_delay_blocks` blocks later or more; 600 and 400 blocks on a devnet
- **Unbonding period of a delegation**: `delegation_unbonding_blocks` blocks after the block in which it stops weighing, a constant that the genesis fixes, never lower than `weight_period_blocks` plus `report_window_blocks`; 86,600 blocks on a devnet, about a day at one block per second. A slash that still waits then holds it for longer. An offence of a validator can be reported for `report_window_blocks` blocks, 86,000 on a devnet.
- **Commission of a validator**: a tenth of what it receives of a reward, the same for every validator
- **Slashing penalty**: 30 parts in 100 of the stake of the validator, and of each delegation to it that was bonded at the level of the offence
- **Reward of whoever reports**: a tenth of what is taken from the stake of the validator; the rest is burned
- **Delegation mechanism**: bonded delegation with an unbonding period, no LST derivative ([`staking.md`](staking.md)).

**Frozen**: these rules, stated as formulas in sections 9.16 and 9.17.

### 2.13 Genesis distribution

The 100M KRN distribution per [`tokenomics.md`](tokenomics.md) §4:
- 70% public allocation
- 10% founder (4-year vest, 1-year cliff)
- 14% Foundation
- 3% early contributors
- 2% validator bootstrap
- 1% bootstrap validator stake (from the Foundation pool)

Whether and how the public allocation is sold is not decided.

**Frozen at genesis ceremony**: the amounts. The vesting is kept outside the chain, and no rule of a block reads it.

---

## 3. Stable surfaces (extensible)

### 3.1 RPC API

The 12 endpoints exposed by [`kern/rpc.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/rpc.py):

```
GET  /chain/head
GET  /chain/block/{level}
GET  /chain/block/by_hash/{hash}
GET  /chain/balance/{address}
GET  /chain/nonce/{address}
GET  /chain/contract/{address}
POST /chain/inject_transaction
GET  /chain/mempool
GET  /chain/validators
GET  /chain/health
GET  /chain/governance
GET  /metrics
```

A path that takes an address answers 400, with the reason, to a text that is not an address of the network of the node: a damaged one, or one of another network.

Each answer is described in [`api.md`](api.md).

**Stable**, from the first stable release: paths, methods, and response shapes. New endpoints can be added (additive); existing ones cannot break. Response payload field additions (new keys in existing JSON objects) are allowed. Field removals or type changes are not.

### 3.2 Python module entry points

No entry point in Python is promised before the first stable release. Four modules hold the formats and the rules of structure version 1, and are the ones that the tests and the vectors hold:

- [`kern.keys`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/keys.py): keys, addresses, the hash function, canonical JSON;
- [`kern.schemas`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/schemas.py): what is signed and what travels, and how each object is signed, verified and identified;
- [`kern.state`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py): the state, the genesis, the state root;
- [`kern.transition`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py): what a block does to a state.

What the functions of these modules answer is what section 9 and its vectors say. Their names, their arguments and the way the code is cut into modules can change in any version.

### 3.3 Skald language

The language of [`skald-language.md`](skald-language.md), its words, its grammar, its types, its bounds and what an execution checks; and the static type checker of [`kern/skald/typecheck.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/typecheck.py) ([`typecheck.md`](typecheck.md)).

**Stable**, from the first stable release: contract source code that the language reads and accepts then continues to be read and accepted, with the same meaning, in the whole series. Before it, a version may refuse a code that an earlier one accepted.

Each of these refuses a contract when it is originated, and is stated in the page of the language:

- the reader takes the grammar of the page and nothing else ("Words" and "Grammar");
- a statement is 64 levels deep at most, and a name 64 characters at most ("Bounds"). The bound on the levels stands far below the depth at which the Python stack of a node would decide, so that every node gives the same answer: a sum of 64 terms is refused;
- a view writes nothing to storage, itself or through the functions it calls, and neither does an invariant ("Function classes" and "Invariants");
- an operator takes operands of its type and nothing else, a condition is a boolean, and the call of a function that declares no type has no value ("Operators", "Conditions and messages" and "Function classes").

An execution that reaches what the last two refuse fails, and its transaction pays its fee. The type checker reports 64 errors at most. The words of an error are not stable: a version may say an error otherwise, apart from the words that the pages quote. No error enters a state or a block.

A node applies a block, whenever it was made, with the rules of its own version, and refuses it when it does not reach the state the block names.

### 3.4 Storage schema

The SQLite schema in [`kern/storage.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/storage.py) — blocks, state, mempool tables.

**Stable**, from the first stable release: existing columns and types. Migrations for added tables/columns are allowed and are transparent (auto-applied at node startup).

The database also carries a format number, in the header of its file, which `init` writes: 2 today. A node does not start on a data directory that has another number, or none, and writes nothing in its database. A node of another version wrote it, or it was restored from an export that does not keep the number, and no migration is defined for it: the version that wrote it runs it, or it is initialised again and synchronised from its peers. No network beyond the devnet exists (section 9).

---

## 4. Beta surfaces

These are best-effort but explicitly not frozen — they may change with release notes.

- **Metrics names** (`kern.observability.REGISTRY`) — new metrics may be added, existing names should be stable but could be renamed if industry conventions change.
- **Log lines** — a node writes lines of text, with a date, the name of a module, a level and a message. Their words may change with a release.
- **Test utilities** in `tests/` — internal harnesses, may change at any time.
- **Bootstrap scripts** in `scripts/` and `networks/` — operational tooling, may evolve freely.
- **Genesis pool placeholder addresses** — the addresses of `genesis.json`, the table of the planned distribution, are placeholders only, in the address format of before structure version 1: this repository publishes the seeds they were made from (`PLACEHOLDER_SEEDS` in `kern/node.py`). No node starts from that file. The genesis of a main network uses addresses generated independently.

---

## 5. What this means for an alternative client implementation

A Rust/Go/OCaml implementation of Kern (call it "kern-rs") must implement, identically:

1. The [design note](hybrid-signatures.md): the hash function and its domains, canonical JSON, Merkle trees, the derivation of keys, the text forms, addresses, and the one rule of verification of a composite signature (§2.5 to §2.7)
2. The objects of section 9: transactions, messages, certificates, headers, blocks and frames, with their bounds and the order in which a received text is checked (§2.1 to §2.3)
3. The state, its two root functions, the key registry and the genesis (sections 9.12 to 9.15)
4. What a block does to the state, and its arithmetic: fees, rewards, votes, slashes (sections 9.16 to 9.18)
5. What the consensus checks of a header, a vote, a certificate and a final block, and the draw of the proposer (sections 9.6 and 9.7)
6. The Skald language: what it reads, what it refuses, and what an execution leaves (§3.3)

The vectors of section 9.11 and of the note are there to compare an implementation with. The language has no vectors of its own that another program can read: its reference is the page and the tests of this repository.

The rollup framework is outside blocks. A client that serves it also implements the opcodes, the gas and the precompiles of the Mini-EVM (§2.8 to §2.10) and the objects of sections 9.19 to 9.23.

Any divergence in any of these causes a chain split. These are the **interoperability surfaces**.

A kern-rs implementation does **not** need to replicate:
- The Python module structure (an alternative client can be architected differently)
- The RPC paths verbatim (an alternative client can expose its own RPC; only the *semantics* of read-only endpoints matter)
- The SQLite schema (an alternative client can use any storage backend)
- The test harness (an alternative client has its own)

---

## 6. Versioning policy

| Version | Compatibility guarantee |
|---|---|
| Before the first stable release | None. A release can change any surface, and says what it changes. |
| The first stable release | All §2 surfaces frozen. |
| A patch release after it | Bug fixes only. No API changes. |
| A minor release after it | Additive features. New RPC endpoints OK. |
| The next major release | Breaking changes via protocol amendment. Reserved for the next major coordinated upgrade. |

Every release of the reference implementation will be tagged in git with `vX.Y.Z`. The version in `pyproject.toml` matches the tag.

---

## 7. Deprecation policy

When a Stable surface needs to be retired (rare):

1. **Announcement** in the release notes of a minor release: feature marked deprecated.
2. **Continued operation** for at least 12 months in the releases that follow.
3. **Removal** only in the next major release, via protocol amendment governance.

No Stable surface should ever be removed in a patch release. This policy starts with the first stable release: before it, a surface can go in any version.

---

## 8. Bug fix vs breaking change — how we decide

When an implementation bug is discovered that affects a Frozen or Stable surface, we apply this triage:

| Bug class | Fix path |
|---|---|
| Implementation diverges from this spec | Fix the implementation, ship as a patch release |
| Spec ambiguity that allows multiple correct interpretations | Clarify the spec, mark interpretation as preferred, ship as a patch release |
| Spec is broken (e.g., consensus-killing edge case) | Protocol amendment to fix the spec, and a new version of the software that the nodes of the network have to run |
| Spec is correct but undesirable (e.g., parameter wants tuning) | Protocol amendment, no implementation change needed |

A vote of structure version 1 handles the fourth case alone, for the nine parameters of section 9.12 and the function of the state root: the validators vote, and the change takes effect with the block that activates it. The third is a change of the rules themselves, which no vote carries to a node by itself.

---

## 9. Structure version 1

> **Status.** Draft for review, in three chapters: what is signed and what travels, what is kept, and what is hashed outside blocks. The node runs on this structure version, and no network beyond the devnet does. The schemas of the first and the third chapters are written in `kern/schemas.py`, the state, its accounts, the key registry and the genesis (sections 9.12 to 9.15) in `kern/state.py`, and what a block does to the state (sections 9.16 to 9.18), with the rules on the moment of a block (section 9.7), in `kern/transition.py` ([cryptographic inventory](cryptographic-inventory.md), section 1.7). The objects of the third chapter are outside blocks: libraries build them, and no block holds one.

Structure version 1 is not version 1.0 of the software. It is the value of the field `version` of a block header in release 1.2, the release that implements the [signature profile](hybrid-signatures.md), called the note in this section. The note fixes what every object shares: canonical JSON, the hash function `H`, Merkle trees, the text forms of keys and signatures, addresses. It leaves one thing to this document (its section 4.3): the fields of each object, their types and their bounds, each with its vectors.

Three chapters:

1. **What is signed and what travels** (sections 9.2 to 9.11): transactions, consensus messages, certificates, block headers, blocks, the frames peers exchange, the body of an injection request.
2. **What is kept** (sections 9.12 to 9.18): the state, the account of the state trie, the key registry, the genesis and the block of level 0, what a block does to the state, the arithmetic of a block, and a whole block.
3. **What is hashed outside blocks** (sections 9.19 to 9.23): rollup batches, forced inclusion requests, states of the Mini-EVM, verifier keys.

Structure version 1 migrates nothing. No network beyond the devnet exists, and a network of structure version 1 starts from a genesis of its own (section 9.15): how a state written in other formats would be carried over is not defined.

### 9.1 What a schema is

A schema says, for one kind of object, which members it has, what each one may hold and which rules tie them together. An object that is not what its schema says is not an object of structure version 1:

- a node refuses it wherever it receives it, in a frame from a peer or in the body of a request;
- a block that holds a transaction that is not of its schema is not a block, and is invalid.

A schema checks a form. It needs the network identifier, which is in the checksum of every address, and nothing else: no state, no key. Whether a nonce is the next one, whether a balance covers an amount, whether a signature verifies, whether a signer is a validator of the level are rules of the state and of the consensus, stated in the note and in the pages of the consensus. A transaction of the right form can still fail when it is applied.

Three cases are kept apart, since a block does not treat them alike:

- an object that is not of its schema is not a transaction. A node refuses it, and a block that holds it is invalid, as said above;
- a transaction of the right form whose signature does not verify makes the block that holds it invalid too (note, section 6.3). It is not a transaction that failed: it is not applied, and it pays no fee;
- a transaction of the right form whose signature verifies can still fail when its operation is applied. It is a transaction of its block like the others: it stays there and pays its fee.

What a block does with a transaction whose nonce is not the next one, or whose sender cannot pay the fee, is a rule of the state: chapter 2 states it (section 9.16).

Everything below is held three ways. [`tests/schema_reference.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/schema_reference.py) is this section as executable text, written with the Python standard library, and a test compares every table of this section with it. [`tests/vectors/kern/schemas.json`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/vectors/kern/schemas.json) holds objects that are accepted and objects that are refused, each with the rule that refuses it. The Go program kept next to that file checks the same vectors with tables of its own (section 9.11).

### 9.2 Reading the tables

A table lists the fields of an object.

- **required**: the member is always there. **optional**: it is there or not, and the text says when.
- A member that is not in the table is refused. No field has a default value, and none is ever `null`: what has no value is absent (note, section 4.3).
- An empty list or an empty map is a value, not an absence: where a range starts at 0, the member is there, and empty.
- A range includes both its ends. A length is counted in characters where the alphabet is a part of ASCII, and in bytes of UTF-8 where any text is allowed.
- A map is an object whose member names are data: addresses, identifiers, or the names a contract declares.
- A type written `like this` is defined once, in the table below. Under some tables, sentences state the rules that tie fields together.

#### Types

| Type | JSON | Values |
|---|---|---|
| `level` | integer | 0 to 2^63 - 1 |
| `round` | integer | 0 to 2^32 - 1 |
| `nonce` | integer | 0 to 2^63 - 1 |
| `amount` | integer | 0 to 2^63 - 1, in mukrn |
| `gas` | integer | 0 to 2^63 - 1 |
| `time` | integer | 0 to 2^63 - 1, in seconds since 1 January 1970 |
| `address` | string | 75 characters: an address of this network, with its checksum (note, section 5) |
| `hash` | string | 96 characters: the digits and the letters a to f |
| `draw salt` | string | 32 characters: the digits and the letters a to f |
| `key` | string | `kpk1.` and 2,732 characters: the one text form of a public key (note, section 5) |
| `backup_key` | string | `kbk1.` and 64 characters: the one text form of a backup key (note, section 5) |
| `signature` | string | `ksig1.` and 4,423 to 4,550 characters: the one text form of a signature (note, section 5), framed as section 6.3 of the note says |
| `network` | string | 64 characters: the digits and the letters a to f |
| `chain` | string | 1 to 64 characters: the letters a to z, the digits and the hyphen, the first one a letter |
| `name` | string | 1 to 64 characters: letters without accent, digits and the underscore, the first one not a digit |
| `schema name` | string | 1 to 128 characters: letters without accent, digits, the full stop, the hyphen and the underscore |
| `subject` | string | 1 to 256 characters: the printable characters of ASCII, U+0020 to U+007E |
| `code` | string | any text of 1 to 65,536 bytes in UTF-8 |
| `memo` | string | any text of 1 to 256 bytes in UTF-8 |
| `value` | integer, boolean or string | an integer from -2^63 to 2^63 - 1, `true` or `false`, or any text of 0 to 4,096 bytes in UTF-8 |
| `claim` | object | any object of canonical JSON whose encoding is at most 16,384 bytes (the protocol does not read it) |
| `fields` | object | map of `name` to `value`, 0 to 256 entries |
| `positive amount` | integer | 1 to 2^63 - 1, in mukrn |
| `period` | integer | 1 to 2^32 - 1, in blocks |
| `rollup` | string | 1 to 64 characters: the letters a to z, the digits and the hyphen, the first one a letter |
| `bytes` | string | two characters for each byte: the digits and the letters a to f |
| `word` | string | 1 to 78 digits, without a zero in front: a number from 0 to 2^256 - 1 |
| `field element` | string | 1 to 77 digits, without a zero in front: a number from 0 to p - 1 |

- An `address` is an address of the network on which the object is read: the same text fails its checksum on any other. The type says nothing of what the address designates, an account or a contract.
- A `key` and a `signature` are checked as texts. A schema verifies no signature, and does not check that a key passes rule 1 of section 2.6 of the note: that is done when a key is recorded and each time a signature is verified.
- A `value` is what a contract holds in a field of its storage or takes as a parameter. Skald has four types, and an address is written as a string. The same type bounds what a contract stores (section 9.12).
- A `claim` is what an attestation states. The protocol compares two claims and hashes them, and never reads inside one.
- A `rollup` names a rollup as a `chain` names a network. The two types have the same form, and nothing compares one with the other.
- `bytes` are written in hexadecimal, in lower case, with no prefix. A table gives how many bytes there can be, not how many characters: `bytes`, 1 to 32,768, is a text of 2 to 65,536 characters.
- A `word` is a word of the Mini-EVM, 256 bits, and a `field element` a coordinate of a point of the curve BN254: a number below p = 21888242871839275222246405745257275088696311157297823662689037894645226208583, the prime of its base field. Both are written in decimal, as the note writes them (its section 4.1), so that no number of JSON passes 64 bits. One number has one text: `0` is the number 0, and no other text starts with a zero. Where a table narrows a `word`, it gives the range.

### 9.3 Limits

Every text has a bound, and so has every object that travels, with every list and every map it holds. What is kept is bounded where this section says so, and grows with the network elsewhere (section 9.12). These numbers are rules of structure version 1: changing one is another structure version.

#### Limits

| Limit | Value | What it bounds |
|---|---|---|
| `json_nesting` | 64 | Arrays and objects, one inside the other, in any JSON text a node receives |
| `transaction_nesting` | 32 | The same in a transaction, itself included |
| `frame_bytes` | 16,777,216 | The canonical JSON of a frame between peers, without the four bytes that announce its length |
| `transaction_bytes` | 131,072 | The size of a transaction: its canonical encoding, witness included |
| `block_bytes` | 8,388,608 | The sizes of the transactions of a block, added up |
| `certificate_signatures` | 1,024 | The signatures of a certificate |
| `code_bytes` | 65,536 | The source of a contract |
| `value_bytes` | 4,096 | A text held by a contract |
| `contract_fields` | 256 | The entries of `initial_storage`, and of the `params` of a call |
| `claim_bytes` | 16,384 | The canonical encoding of a claim |
| `recipients` | 64 | The recipients of a treasury proposal |
| `validators` | 1,024 | The validators of a network |
| `guardians` | 8 | The guardians of its treasury |
| `pending_slashes_per_validator` | 64 | The pending slashes of one validator in a state |
| `batch_transactions` | 1,024 | The transactions a rollup batch names |
| `payload_bytes` | 32,768 | The transaction a forced inclusion request carries |
| `evm_stack` | 1,024 | The words on the stack of a state of the Mini-EVM |
| `evm_bytes` | 1,048,576 | Its memory, its output and the calldata of its context, each |
| `evm_storage` | 16,384 | The slots of its storage |
| `verifier_key_points` | 257 | The points of `ic` in a verifier key |

Where they come from:

- **64 and 32** are the two limits the node applies since November 2026 ([consensus-wire.md](consensus-wire.md)). They become rules of the structure version, the same in every client: the JSON library of Go reads 10,000 levels, so a client in Go measures by itself.
- **16,777,216 bytes** is the cap of a frame, counted the same way: on the bytes that follow the four bytes of length, which are not part of it (section 9.8).
- **131,072 bytes per transaction.** A transfer weighs 4,843 bytes, 7,681 when it carries the two keys of its account, and a change of keys 12,178: these are the sizes with the longest signatures, whose ECDSA part has a length that varies (note, section 2.6). The largest example contract of the repository is 14,896 bytes of source.
- **8,388,608 bytes per block** is the largest value the parameter `max_block_bytes` can take, not its default, which is chosen from measurements (note, section 7). It is set so that a block and a certificate always fit in one frame (section 9.8).
- **1,024 signatures per certificate** is a bound of the format of a certificate. That a network of structure version 1 has at most 1,024 validators is another rule, of the validator set, which chapter 2 states (section 9.12): the two go together, and neither follows from the other. The note measures up to 100 validators and projects beyond; these bounds are limits of the format, not a claim about performance.
- **65,536 bytes of code, 4,096 bytes per text, 256 fields.** The example contracts declare 32 fields at most, and their longest name has 39 characters.
- **64 pending slashes for a validator** (section 9.12). A slash takes 30 parts in 100 of what the one before left: after 56 of them a stake of 1,000 KRN is down to 3 mukrn, and the next one takes nothing. The bound is that of each validator, and never one for the whole network: the reports against one validator hold no place that a report against another needs. An entry weighs 269 bytes at most.
- **16,384 bytes per claim, 64 recipients, 256 bytes of memo**: room for what exists, with a margin.
- **1,024 transactions per batch, 32,768 bytes per request.** A batch that names 1,024 transactions weighs 106,542 bytes: it fits in the size of a transaction. The tests of the repository post batches of two transactions and requests of four bytes.
- **1,024 words, 1,048,576 bytes, 16,384 slots** are the sizes the Mini-EVM applies to its state (section 2.9): the stack is the one of Ethereum, and the largest state weighs 9,029,047 bytes, which fit in a frame.
- **257 points** make a key for 256 public inputs. The tests of the repository use three points at most.

### 9.4 Receiving a text

A node receives bytes from outside in two places: a frame from a peer, and the body of a request that injects a transaction. It checks, in this order:

1. the length: at most 16,777,216 bytes for the canonical JSON of a frame, the four bytes that announce it not counted, and 131,072 for the body of a request, which is one transaction;
2. the nesting, measured on the bytes before anything is decoded: at most 64;
3. the encoding: the bytes are the canonical JSON of the value they decode to (note, section 4.3);
4. the schema.

The nesting of a text is read on its bytes: `[` and `{` open a level, `]` and `}` close one, and what stands between two quotation marks is a string, which opens nothing. Inside a string a reverse solidus takes the character that follows it, so an escaped quotation mark does not end the string. The nesting of a value is 0 for a string, a number or a boolean, and 1 for an array or an object that holds none.

Each schema allows a nesting of its own, which follows from its tables:

#### Nesting

| Object | Levels |
|---|---|
| `transfer` | 1 |
| `originate` | 2 |
| `call` | 2 |
| `governance_propose` | 5 |
| `governance_vote` | 2 |
| `release_payment` | 2 |
| `cancel_payment` | 2 |
| `slash_equivocation` | 2 |
| `slash_consensus_equivocation` | 3 |
| `delegate_stake` | 2 |
| `undelegate_stake` | 1 |
| `attest` | 32 |
| `revoke_attestation` | 2 |
| `slash_attestation_equivocation` | 2 |
| `rotate_key` | 2 |
| `vote` | 1 |
| `propose message` | 1 |
| `certificate` | 2 |
| `header` | 1 |
| `block` | 34 |
| `final block` | 35 |
| frame `hello` | 1 |
| frame `proposal` | 35 |
| frame `consensus` | 2 |
| frame `block` | 35 |
| frame `transaction` | 33 |
| frame `get_blocks` | 1 |
| frame `blocks` | 37 |
| `state` | 33 |
| `genesis` | 34 |

Only a claim can take a transaction beyond 5 levels: it stands at the third level, inside `params`, and may nest 30 deep. The deepest frame, a reply that carries blocks, adds five levels around a transaction and stays far below 64: what a node admits, it can pass on, and every node reads it. A state can nest 33 deep and a genesis 34, because an attestation keeps its claim. A genesis holds no attestation, and nests 5 deep.

### 9.5 Transactions

A transaction travels as one object: what its sender signs, and its witness, which is the signature, the public key when the transaction is the first of its account, and a second signature when it changes the key.

#### Fields of every transaction

| Field | Type | Part | Presence | Meaning |
|---|---|---|---|---|
| `kind` | one of the fifteen kinds below | signed | required | What the transaction does |
| `sender` | `address` | signed | required | The account that signs and pays the fee |
| `nonce` | `nonce` | signed | required | The number of transactions of the sender applied before this one: 0 for the first |
| `fee` | `amount` | signed | required | What the sender pays to the proposer of the block |
| `gas_limit` | `gas` | signed | required | The most gas the transaction may use |
| `chain_id` | `chain` | signed | required | The name of the chain, as the genesis gives it |
| `signature` | `signature` | witness | required | The signature of the sender, in the context `kern.tx` |
| `public_key` | `key` | witness | optional | The public key of the sender: carried by the first transaction of an account, and by no other (note, sections 4.5 and 6.1) |
| `backup_key` | `backup_key` | witness | optional | The backup key of the sender: carried with `public_key`, and never without it (note, sections 4.5 and 6.5) |
| `second_signature` | `signature` | witness | required in `rotate_key`, absent elsewhere | The signature of the new key, in the context `kern.rotate` (note, section 6.4) |

- Its canonical encoding, which is its size, is at most 131,072 bytes.
- It carries `public_key` and `backup_key` together, or neither.

**What is signed.** The transaction without its four witness fields, as canonical JSON. The sender signs those bytes in the context `kern.tx`; in a `rotate_key`, the new key signs the same bytes in the context `kern.rotate`. The identifier of the transaction is `H("kern.tx", ...)` of the same bytes (note, section 4.1): it does not depend on the witness.

**Its size.** The number of bytes of the canonical encoding of the whole object, witness included. It is what the fee floor and the size of a block count (note, section 7).

**Its witness leaf.** `H("kern.witness", identifier || flags || [public key || backup key] || signature || [second signature])`, with the bytes that the text forms stand for (note, section 6.3). Bit 0 of the flags is set when the two keys are present, bit 1 when `second_signature` is.

A kind has the fields of its row, and no other: a cell that is empty is a field the kind does not have.

#### Fields by kind

| Kind | `recipient` | `amount` | `code` | `initial_storage` | `entry` | `params` |
|---|---|---|---|---|---|---|
| `transfer` | `address` | `amount` |  |  |  |  |
| `originate` |  |  | `code` | `fields` |  |  |
| `call` | `address` | `amount` |  |  | `name` | `fields` |
| `governance_propose` |  |  |  |  |  | table below |
| `governance_vote` |  |  |  |  |  | table below |
| `release_payment` |  |  |  |  |  | table below |
| `cancel_payment` |  |  |  |  |  | table below |
| `slash_equivocation` |  |  |  |  |  | table below |
| `slash_consensus_equivocation` |  |  |  |  |  | table below |
| `delegate_stake` |  | integer, 1 to 2^63 - 1, in mukrn |  |  |  | table below |
| `undelegate_stake` |  |  |  |  |  |  |
| `attest` |  | `amount` |  |  |  | table below |
| `revoke_attestation` |  |  |  |  |  | table below |
| `slash_attestation_equivocation` |  |  |  |  |  | table below |
| `rotate_key` |  |  |  |  |  | table below |

- **`transfer`** moves `amount` to `recipient`.
- **`originate`** creates a contract from its `code`, with the fields of `initial_storage`. A field that is not named takes 0, `false` or the empty text, as its type says. A field of the type `address` has no default: an origination that does not name it fails (section 9.16). The map can be empty when the code declares no such field.
- **`call`** calls the entry point `entry` of the contract at `recipient`, with `params` by name, and moves `amount` to the contract, which can be 0. Parameters are given by name only: a list or a single value is not a form of structure version 1.
- **`delegate_stake`** bonds `amount` to a validator, and **`undelegate_stake`** asks for the end of the delegation of its sender: it has no field of its own.
- **`attest`** records an attestation, with `amount` as its bond, which can be 0.
- **`release_payment`** and **`cancel_payment`** are the transactions of a guardian of the treasury: the first releases a payment that waits, the second cancels it (section 9.16).

Which names a contract declares, and what an entry point takes, is for the contract to say: a transaction of the right form whose names do not fit fails when it is applied. Section 9.16 states what each of these kinds does to the state, and the rules that make its operation fail.

#### `params` of `governance_propose`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `track` | `"protocol"` or `"treasury"` | required | Which of the two tracks the proposal is submitted to |
| `payload` | `protocol payload` or `treasury payload`, as `track` says | required | What the proposal would do |
| `salt` | integer, 0 to 2^63 - 1 | required | Lets one submitter make the same proposal twice, under two identifiers |

The identifier of the proposal is `H("kern.gov.id", ...)` of the canonical JSON of `{"submitter": sender, "payload": payload, "salt": salt}` (note, section 4.1).

#### Protocol payload

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `params` | `parameters` | optional | New values for parameters of the protocol |
| `swap` | `"state_root_function"` | optional | The function to replace |
| `to` | `"json"` or `"trie"` | optional | The function that replaces it |

- `params` or `swap` is present, or both.
- `to` is present exactly when `swap` is.

#### Parameters

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `i_min_ppm` | integer, 0 to 1,000,000 | optional | Issuance at the target staking ratio, in parts per million a year |
| `i_max_ppm` | integer, 0 to 1,000,000 | optional | Issuance when nothing is staked |
| `target_staking_ratio_ppm` | integer, 0 to 1,000,000 | optional | The staking ratio the issuance aims at |
| `target_block_time_ms` | integer, 1 to 3,600,000 | optional | The time between two blocks that the issuance per block assumes, in milliseconds |
| `treasury_share_ppm` | integer, 0 to 1,000,000 | optional | The share of the issuance that goes to the treasury |
| `fee_floor_enabled` | `true` or `false` | optional | Whether the fee floor applies |
| `fee_floor_base` | integer, 0 to 1,000,000,000,000 | optional | The fixed part of the fee floor, in mukrn |
| `fee_floor_per_byte` | integer, 0 to 1,000,000,000 | optional | Its part per byte of the size of the transaction, in mukrn |
| `max_block_bytes` | integer, 131,072 to 8,388,608 | optional | The most bytes the transactions of a block may add up to |

- At least one parameter is present.

The schema checks each value against its own range. What ties two parameters together, such as an `i_min_ppm` that is not above `i_max_ppm`, is a rule of the state: chapter 2 says which combinations a network refuses, and when (section 9.12).

Every parameter is an integer or a boolean. No name takes a fraction, and there is no `proposer_bonus_ppm`: the proposer of a block receives all that the treasury does not (section 9.17). The smallest block holds the largest transaction, and the largest one fits in a frame with its certificate.

#### Treasury payload

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `recipients` | list of 1 to 64 `recipient` | required | Who would be paid, and how much |
| `memo` | `memo` | optional | A line for the people who vote |

- The amounts add up to 2^63 - 1 at most.

#### Recipient

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `address` | `address` | required | The account or the contract that is paid |
| `amount` | integer, 1 to 2^63 - 1, in mukrn | required | What it receives |

#### `params` of `governance_vote`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `track` | `"protocol"` or `"treasury"` | required | The track of the proposal |
| `proposal_id` | `hash` | required | The identifier of the proposal |
| `vote` | `"yes"`, `"no"` or `"abstain"` | required | The vote of the sender |

#### `params` of `release_payment`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `proposal_id` | `hash` | required | The identifier of the treasury proposal whose payment is released |

#### `params` of `cancel_payment`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `proposal_id` | `hash` | required | The identifier of the treasury proposal whose payment is cancelled |

#### `params` of `slash_equivocation`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `proposal_id` | `hash` | required | The protocol proposal on which a validator voted twice |
| `equivocator` | `address` | required | That validator |

#### `params` of `slash_consensus_equivocation`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `msg_a` | `vote` | required | A vote of a validator, with its signature |
| `msg_b` | `vote` | required | Another vote of the same validator, of the same kind, for the same level and round, and for another block |

The two votes are objects of the schema `vote` (section 9.6). That they are the two halves of one offence is checked when the transaction is applied, with the key the registry kept for their level (note, section 6.1).

#### `params` of `delegate_stake`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `validator` | `address` | required | The validator the sender delegates to |

#### `params` of `attest`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `schema_id` | `schema name` | required | The kind of statement, as a dotted name |
| `subject` | `subject` | required | What the statement is about |
| `claim` | `claim` | required | The statement |

The identifier of the attestation is `H("kern.attestation.id", ...)` of the canonical JSON of `{"issuer": sender, "schema_id": schema_id, "subject": subject, "claim": claim, "attest_nonce": nonce}` (note, section 4.1). A claim holds no number with a fraction and no integer beyond 64 bits, like any canonical JSON: a larger number, such as a coordinate of a proof, is a string of decimal digits.

#### `params` of `revoke_attestation`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `attestation_id` | `hash` | required | The attestation the sender revokes |

#### `params` of `slash_attestation_equivocation`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `attestation_id_1` | `hash` | required | An attestation of an issuer |
| `attestation_id_2` | `hash` | required | Another one of the same issuer, about the same subject, that states something else |

#### `params` of `rotate_key`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `new_public_key` | `key` | required | The public key of the sender from the next level on (note, section 6.4) |
| `new_backup_key` | `backup_key` | required | Its backup key, current `backup_key_delay_blocks` levels after the next level: one this sender has not had (note, sections 6.4 and 6.5) |

**An example.** The transfer of the vectors of the note, as it travels after the first transaction of its account. What is signed is the object without `signature`; its identifier is the one of the note, `90d56b99...2b6d1d64`, and its size is 4,843 bytes, with a signature of the longest length.

```json
{
  "kind": "transfer",
  "sender": "kn1VaZfZoiE4jv99DMc2gQy8ncnFz7gjgtxWTpb5c3u5f4yxcHqpcUEV496Xfag7q9MrPfunnqy",
  "nonce": 1,
  "fee": 1000,
  "gas_limit": 10000,
  "recipient": "kn1VaoeDd1RiNvRjxxNwt6aVbot67RG22Gyc5YtwmJyyZ8SkNPtZppv7HQGEhPyHheHMyKqVrqs",
  "amount": 25,
  "chain_id": "kern-devnet",
  "signature": "ksig1.<4,550 characters>"
}
```

### 9.6 Consensus messages and certificates

A validator makes three statements about a block, each signed in a context of its own: it proposes it, it pre-endorses it, it endorses it. A message carries the address of the validator and never its key, which is read from the registry (note, section 6.1).

#### Vote

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `kind` | `"preendorse"` or `"endorse"` | required | Which of the two votes |
| `level` | `level` | required | The level of the block |
| `round` | `round` | required | The round of the vote |
| `block_hash` | `hash` | required | The hash of the block |
| `validator` | `address` | required | The validator that votes |
| `valid_round` | `round` | optional | The `valid_round` of the proposal that a pre-endorsement answers. Absent when that proposal has none |
| `signature` | `signature` | required | Its signature, in the context `kern.preendorse` or `kern.endorse` |

- An endorsement has no `valid_round`, and neither has a certificate of endorsements.
- `valid_round` is lower than `round`.

#### Propose message

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `kind` | `"propose"` | required | A proposal |
| `level` | `level` | required | The level of the block |
| `round` | `round` | required | The round at which the block is proposed |
| `block_hash` | `hash` | required | The hash of the block |
| `validator` | `address` | required | The proposer of that round |
| `valid_round` | `round` | optional | The round whose pre-endorsements justify proposing this block again. Absent when the block is proposed for the first time |
| `signature` | `signature` | required | Its signature, in the context `kern.propose` |

- `valid_round` is lower than `round`.

**What is signed.** The message without `signature`, as canonical JSON, in the context of its kind. For a new payload, `valid_round` is absent, from the propose message as from the pre-endorsements that answer it. A pre-endorsement of a block proposed again signs the valid round it was shown: the statement says for which block it is, and what justified proposing that block again.

#### Certificate

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `kind` | `"preendorse"` or `"endorse"` | required | The kind of the votes it gathers |
| `level` | `level` | required | Their level |
| `round` | `round` | required | Their round |
| `block_hash` | `hash` | required | The block they are for |
| `valid_round` | `round` | optional | The one that every pre-endorsement of the certificate signs. Absent when they sign none |
| `signatures` | map of `address` to `signature`, 1 to 1,024 entries | required | For each validator, the signature of its vote |

- An endorsement has no `valid_round`, and neither has a certificate of endorsements.
- `valid_round` is lower than `round`.

A certificate is the votes of one kind for one block at one round, without what they have in common. The signature under an address is the one of the `vote` made of the other fields of the certificate, `valid_round` when it has one, and of that address as `validator`: pre-endorsements that sign two valid rounds make no certificate together. An address stands once, since it is the name of a member.

What a schema does not check, and the consensus does: every address is a validator of the level, every signature verifies with the key of its address at that level, and the validators that signed hold more than two thirds of the stake. Which of the valid signatures a certificate holds is not a rule: two nodes can hold two certificates for one block, and nothing is derived from the difference. A node accepts any valid certificate. What it keeps and serves is a certificate from which no signature can be taken away without losing the quorum.

#### What the consensus checks

A header, a propose message, a vote and a certificate are judged on the state before their block: the state its parent left, or the first state for the block of level 1. That state holds the validators of the level and the weight of each (`consensus_set`, section 9.12), and the key of each of them at the level of the block (section 9.14). That state also holds what the draw of the proposer reads with the level of the block: the seed of the epoch, `draw_seed`, and the weights the epoch opened with, `draw_weights` (note, section 4.1; below). The weights of `consensus_set` change at the levels that are a multiple of `weight_period_blocks`, the boundaries (section 9.12), and at no other: the block of a boundary is the one in which a slash bites and a delegation stops weighing, which lowers the weight of its validator (section 9.16, step 3), and it takes the snapshot again (step 9). The certificate of such a block is judged with the weights of the state before it, and the level after it with the new ones.

**The draw of the proposer.** The draw of a round of level `n` reads the state of level `n` - 1: the weights the epoch opened with, `draw_weights`, and its seed, `draw_seed`. Its entry is the 48 bytes of the seed, the last 8 of them XORed with `n` written on 8 bytes, most significant byte first, and its number is the first 8 bytes of H("kern.proposer", entry || round on 4 bytes), read as a number (note, section 4.1). That number is taken modulo the total of the weights, and the proposer is the first validator, in the order of `draw_weights`, at which the running total of the weights exceeds it. The seed holds one bit of each of the 384 blocks before the one that ended the epoch before, the last bit of its hash (section 9.16, step 9), and a first state holds 48 bytes of zeros. The weights are what each validator weighs at the level of that block in the state before it (section 9.16, step 1), and no transaction, no end of a delegation and no slash moves them until the next epoch: the draws of every level of an epoch are fixed when the epoch starts, and the proposer of a block does not choose who proposes the block after it. A validator is thus named with its weight of the opening until the end of the epoch, one epoch at most, whatever becomes of its stake or of its delegations meanwhile, and its votes are counted with its weights of the moment, those of `consensus_set`.

**The limit of the draw.** The proposer of a block chooses the bit of that block in the seeds that follow, and nothing more. The variants of a block that it can try, whatever their number, end with one bit or the other. They change the hash of every block after it too, and say nothing of the bits of these, since each of them holds a `draw_salt` that its own proposer draws when it builds it (section 9.7): neither who proposed a block before them nor who sent a transaction that they hold can work them out. A proposer that writes a `draw_salt` that others can foresee gives that up for its own block, and for no other. A proposer that lets its turn pass leaves its bit to the next round. A validator that proposes the last `k` blocks before the one that ends an epoch chooses among 2^`k` seeds, and keeps the one that gives the next epoch it prefers.

**Two seeds that differ by their last bits.** The level is combined with the last 8 bytes of the seed, where the bits of the latest blocks stand, and is meant to be. The entry of level `n` under a seed is the entry of level `n` XOR `d` under the seed that differs from it by `d` in these 8 bytes. The seeds among which those `k` blocks choose therefore name the same proposers in each group of 2^`k` levels that starts at a multiple of 2^`k`, in another order. Who proposes them chooses that order, and hardly how many levels each validator has: older bits have settled it, which other proposers wrote. What it costs is that this number can be read a few blocks before the seed is written, within a few levels, where the whole epoch is public as soon as it is. By simulation, on epochs drawn apart from one another, which leave more to choose than these seeds do, a validator that holds 1 % of the weights gets at most 1.0 % of the levels of an epoch of 120, one that holds 10 % at most 10.1 %, and one that holds 30 % at most 31.0 %. The gain falls as the epoch grows. This holds because the weights are fixed before those bits: what a hybrid signature does to a weight waits `backup_key_delay_blocks` levels (section 9.16), so that what a snapshot counts is known that many levels before it, and nobody tries delegations in the place of blocks. A network whose wait is of a few levels has that much less of it, and an epoch of one block gives its draws one new bit a level.

An object that breaks several of its rules is answered by the first one, in this order:

- a header (section 9.7): `not_this_level`, `wrong_parent`, `not_the_proposer`, `wrong_header_signature`;
- a propose message: `not_this_level`, `not_the_proposer`, `wrong_message_signature`;
- a vote: `not_this_level`, `signer_not_a_validator`, `wrong_message_signature`;
- a certificate: `not_this_level`, `signer_not_a_validator`, `no_quorum`, `wrong_message_signature`;
- a final block (section 9.7): `not_the_certificate_of_the_block`, then the rules of its header, then the rule of its moment, `too_soon` (section 9.7), then the rules of its certificate.

The order says which name is given, not what is refused: an object that breaks several rules is refused whatever the name, and a client that looks at them in another order refuses the same objects.

What each rule holds:

- `not_this_level`: the object is of the level after the state. Of a whole block, that rule is `wrong_level` (section 9.18).
- `wrong_parent`: the `parent_hash` of the header is the hash of its parent.
- `not_the_proposer`: the `proposer` of a header is the validator the draw names for the round `payload_round` at its level, and the `validator` of a propose message is the one the draw names for its `round`. A block proposed again keeps the `payload_round` and the `proposer` of its first proposal; its propose message is the one of the proposer of the later round.
- `wrong_header_signature`: the signature of the header verifies with the key of its proposer at its level, in the context `kern.header`.
- `signer_not_a_validator`: the `validator` of a vote, and every address of a certificate, is in `consensus_set`.
- `no_quorum`: the validators that signed the certificate, each counted once, hold more than two thirds of the weights of `consensus_set`: three times what they hold is more than twice the total. Nothing is divided, and neither product is cut to 64 bits: with a total near 2^63 - 1, both pass 2^64.
- `wrong_message_signature`: the signature of a propose message or of a vote verifies with the key of its validator at its level, in the context of its kind. Every signature of a certificate verifies, as the signature of the vote made of its other fields and of its address, and not only those of a quorum.
- `not_the_certificate_of_the_block`: the certificate of a final block is of the kind `endorse`, for the level and the hash of its block, at a round that is not lower than its `payload_round`. It is the rule of the form of a final block, asked again before any signature is verified.

The quorum costs no verification and is looked at before the signatures, which are verified last. Which block a vote or a certificate is for is not looked at: the form of a final block and of a frame ties a certificate to its block. The vectors whose signatures are real hold each of these rules (section 9.11), and the key of a level for a validator that rotates its key: the header of the block that holds its rotation is signed with the key the rotation replaces, and its header, its propose message, its votes and its signatures in a certificate of the level after it with the new key.

### 9.7 Headers and blocks

#### Header

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `version` | 1 | required | The structure version |
| `level` | `level` | required | The height of the block |
| `payload_round` | `round` | required | The round at which this block was first proposed |
| `timestamp` | `time` | required | When its proposer built it |
| `parent_hash` | `hash` | required | The hash of the block of the level before |
| `state_root` | `hash` | required | The root of the state after the block |
| `txs_root` | `hash` | required | The root of the identifiers of its transactions |
| `witness_root` | `hash` | required | The root of their witness leaves |
| `draw_salt` | `draw salt` | required | 16 bytes that its proposer draws for this block alone (below; section 9.6) |
| `proposer` | `address` | required | The proposer of the round `payload_round` |
| `signature` | `signature` | required | Its signature, in the context `kern.header` |

**What is signed.** The header without `signature`, the ten fields of section 6.3 of the note, as canonical JSON. The hash of the block is `H("kern.block", ...)` of the same bytes.

**`draw_salt`.** Drawn afresh for each block that is built, from the generator of the system, and never derived from anything: until it is drawn, nobody knows the hash of the block, nor the bit that the block writes in the seeds of the draws (section 9.6). A block that is proposed again, at a later round, keeps its header, and this member with it. A proposer that builds the block of one level and round twice, after it stopped for instance, has two blocks of two hashes, and proposes the first alone: its journal holds what it proposed, and refuses to sign the proposal of the other one. No rule of a block reads the member, and none can say how it was drawn: a proposer that writes zeros there, or anything that others can work out, makes the bit of its own block one that others can foresee.

#### Block

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `header` | `header` | required | The header |
| `transactions` | list of any number of `transaction` | required | The transactions, in the order in which they are applied |

- The sizes of its transactions add up to 8,388,608 bytes at most.
- `txs_root` is the root of the identifiers of its transactions, in the order of the list.
- `witness_root` is the root of their witness leaves, in the same order.

A block is what its header commits to, and nothing else. Both roots are trees of section 4.4 of the note, and are checked by hashing alone, before any signature is verified: a copy of a block in which a signature was replaced, a public key removed or a transaction repeated is not that block. The state lowers the bound on the sizes with its parameter `max_block_bytes`.

The block of level 0 is described with the genesis, in chapter 2.

#### Final block

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `block` | `block` | required | A block |
| `certificate` | `certificate` | required | The endorsements that make it final |

- The certificate is of the kind `endorse`, for the level and the hash of the block, at a round that is not lower than `payload_round`.

The certificate is not in the block and not under its hash: it is gathered after the header is signed, and a block has the same hash whichever certificate travels with it. The round of the certificate is its own field `round`, and the endorsement of a proposer that holds the quorum alone is a signature of the certificate like any other.

#### The moment of a block

A header says when its proposer built the block, in `timestamp`. Three rules tie that moment to the block before it, and to the clock of whoever receives the block:

- The `timestamp` of a block is at least the `timestamp` of its parent plus `min_block_seconds`.
- A node does not apply a block whose `timestamp` is more than 10 seconds ahead of its clock, and a validator does not vote for one.
- A validator does not vote for the block of a first proposal whose `timestamp` is more than `behind_seconds` behind its clock.

The first is a rule of a block: one that breaks it is invalid, for every node and at any time. It reads two headers and one constant of the network, `min_block_seconds`, which the genesis fixes and which is 1 at least (section 9.12). It reads no state, so a client checks it on a whole history without applying a block, from the block of level 1, whose parent is the block of level 0 (section 9.15): the first block of a network is dated `min_block_seconds` after its genesis, or later. The rule sets no longest time: a block can come an hour after its parent. It does not read `payload_round`: a block keeps the `timestamp` its proposer gave it, at whatever round it is voted. And no sum is cut to 64 bits: no block follows a block dated at the last second there is.

The second is what a node does, as the rules that answer a request for blocks are (section 9.8). It reads the clock of that node, and says nothing of the block itself: a block that a node does not apply is not invalid, and the same node applies it once its clock has caught up. A node that catches up with a chain finds every block behind its clock. A clock is read in whole seconds since 1 January 1970, as a `timestamp` is written: a block dated 10 seconds ahead is applied, and one dated 11 seconds ahead is not. The 10 seconds are neither a parameter nor a constant: they are written here, the same for every node, and no proposal changes them.

The third is what a validator does, and it says nothing of the block itself either. It reads the clock of that validator and one constant of the network, `behind_seconds`, which the genesis fixes and which is 1 at least (section 9.12): with the 30 seconds the genesis program gives it, a block dated 30 seconds behind the clock is voted for, and one dated 31 seconds behind is not. It judges the block of a first proposal, one that no certificate of pre-endorsements of an earlier round carries (section 9.6). A block proposed again under such a certificate keeps the moment of its first proposal, at whatever round it is voted, and this rule does not read it. A node applies a final block whatever its date: a node that catches up applies blocks of an hour ago. A proposer dates the block it builds with its own clock, once that clock has reached the earliest moment the first rule allows, so the block that starts a chain again after it stopped is dated with the clock of its proposer, and the validators vote for it.

Together the first two rules tie the level a node has reached to its clock, counted from the date a block carries. By the first, the block of level `n` + `k` is dated `k` times `min_block_seconds` after the block of level `n`, or later. By the second, a node applies no block dated more than 10 seconds ahead of its clock. A node that keeps both therefore does not apply the block of level `n` + `k` before its clock says the `timestamp` of the block of level `n` plus `k` times `min_block_seconds`, less 10 seconds, whoever builds the blocks and however fast. The bound is counted from the `timestamp` of the block of level `n`: the date that block carries. It is what the two rules give for every period that a state counts in levels, and for the wait of a new backup key, `backup_key_delay_blocks` (section 9.12): with the value the note gives that wait for `k` and a `min_block_seconds` of 1, it is 14 days after the date that block carries, less 10 seconds. The first rule alone bounds the dates that blocks carry, and not the moment at which a node takes them.

The third ties the date a block carries to the clocks of the validators. A block is final only once validators holding more than two thirds of the stake have voted for it at a round where no certificate of an earlier round carried it. Each of them that keeps this rule did so only if its clock then said that date plus `behind_seconds`, or less, and while less than a third of the stake breaks the rules, one of them at least keeps it. A chain that stopped therefore starts again with a block dated no more than `behind_seconds` behind the clock of such a validator, and not one second after the last block before the stop. Counted from that block, the bound above holds again, and the levels that a stop leaves behind are not passed at once when it ends: when the clocks are on time, a node applies, in the `T` seconds that follow the end of a stop, at most `T` plus `behind_seconds` plus 10 seconds, divided by `min_block_seconds`, levels, and one more.

What the second rule asks of whoever runs a node is a clock that is on time. A node whose clock is more than 10 seconds late still applies the blocks the others apply, each once its own clock says the `timestamp` of that block less 10 seconds, and as a validator it does not vote for one before that. Its clock does not have to be set right for that: when blocks are dated on time, it follows them with a delay of its lateness less 10 seconds.

The vectors hold blocks with their parents, as headers, and the constant, each valid or invalid by the first rule, the block of level 1 of a genesis among them; and blocks as a node sees them when its clock says a given second.

### 9.8 Frames

A frame is four bytes that give a length, most significant byte first, then that many bytes: the canonical JSON of one of the seven objects below. Every frame has a member `kind`, which is the name of its table.

The four bytes are a number without a sign, and they give exactly the number of bytes that follow them. The bound of a frame, `frame_bytes`, is on what follows: the four bytes are not counted. The largest frame is 16,777,216 bytes of canonical JSON after the four bytes `01 00 00 00`, and travels as 16,777,220 bytes. A node that reads four bytes that announce more reads no further.

#### Frame `hello`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `network_id` | `network` | required | The identifier of the network of the node (note, section 3.1) |
| `level` | `level` | required | The level of its head |

The first frame a node sends on a connection. Two nodes of two networks part at this frame.

#### Frame `proposal`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `block` | `block` | required | The block that is proposed |
| `proposal` | `propose message` | required | The proposal, signed by the proposer of its round |
| `proof` | `certificate` | optional | The pre-endorsements that justify proposing the block again |

- `proposal` names the level and the hash of the block.
- `proof` is present exactly when `proposal` has a `valid_round`.
- Without `valid_round`, `payload_round` is the round of `proposal`.
- With it, `payload_round` is not higher than `valid_round`, and `proof` is of the kind `preendorse`, for the level and the hash of the block, at the round `valid_round`.

#### Frame `consensus`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `msg` | `vote` | required | A vote |

A proposal never travels in this frame: it travels with its block.

#### Frame `block`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `block` | `block` | required | A block |
| `certificate` | `certificate` | required | The endorsements that make it final |

- The certificate is of the kind `endorse`, for the level and the hash of the block, at a round that is not lower than `payload_round`.

#### Frame `transaction`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `tx` | `transaction` | required | A transaction |

#### Frame `get_blocks`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `from` | integer, 1 to 2^63 - 1 | required | The first level asked for |
| `to` | integer, 1 to 2^63 - 1 | required | The last one |

- `to` is not lower than `from`.

#### Frame `blocks`

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `blocks` | list of any number of `final block` | required | Final blocks, from the first level asked for |

- The levels of the blocks follow one another, each one more than the one before.

The answer to a `get_blocks`. The list has no bound of its own. Its bound is the size of the frame.

#### Answering `get_blocks`

A node answers a `get_blocks` with one `blocks` frame. Four rules tie the answer to the request, which neither schema can state alone:

- When the answer holds blocks, the first one is the block of level `from`.
- It holds no block above `to`.
- It holds every block the node has from `from` upward, in order, as far as the first of three things: a level the node does not hold, the level `to`, or a block that would take the frame beyond its bound. A node never leaves a level out to send a later one.
- An empty list says that the node does not hold the block of level `from`. It says nothing of the levels after it.

The node that asked checks the first two on what it receives, with the rule of the frame itself, that the levels follow one another. An answer that breaks one of them is refused like a frame that is not of its schema: it is not an answer to that request. The last two are what the node that answers does. A frame that holds no block is 29 bytes; each block adds its canonical encoding, and each block after the first adds one byte more, a comma. The answer is the longest run of blocks that starts at `from` and keeps that sum within 16,777,216.

The node that asked asks again from the level after the last one it received, until it has what it asked for or an answer brings no block.

**A block always fits.** The heaviest frame that carries one block is a `proposal` whose block holds 8,388,608 bytes of transactions and whose `proof` holds 1,024 signatures of a round where the block was already proposed again, which sign a `valid_round`: 13,147,268 bytes in the vectors, at level 8 and round 2, under the 16,777,216 of a frame. A `block` frame with the same block and a certificate of the same size is lighter by one message. Only a `blocks` frame can reach the bound, and the vectors hold one of 16,777,216 bytes, to the byte.

**The body of an injection request.** `POST /chain/inject_transaction` takes one `transaction`, in its canonical encoding: the body goes through the four checks of section 9.4, like a frame.

#### One request at a time

A `blocks` frame names no request. Four rules keep an answer with its request:

- A node has one `get_blocks` waiting on a connection at most: it sends no other before the answer comes.
- A `blocks` frame is the answer to the request that waits. A node that receives one while none waits refuses it, as it refuses an answer that breaks one of the two rules it can check.
- A node answers the requests of a connection in the order it receives them.
- A node that reads four bytes that announce more than a frame can hold closes the connection: it reads no further, so it cannot tell where the next frame would start.

With one request waiting at most, the answer to a request is the next `blocks` frame of the connection, and neither frame needs an identifier. How long a node waits for an answer, and whether it keeps a connection on which it refused a frame, is its own choice; the rules say what it does not do, which is to send a second request on a connection on which one waits. The vectors hold exchanges as the node that asks sees them, and what a node sends when two requests reach it.

### 9.9 What changes from the formats of the devnet

The column *The devnet* is about the formats of v1.1.0-rc2 and of the versions before it, which no node of this repository reads.

| Subject | The devnet | Structure version 1 | Why |
|---|---|---|---|
| A field that has no value | `null`, or a default | Absent | Note, 4.3 |
| Public keys | In every transaction, header and vote | `public_key` and `backup_key` in the first transaction of an account, and nowhere else | Note, 6.1 |
| Signatures, hashes, addresses | 98, 64 or 32, and 36 characters | 4,429 to 4,556, 96 and 75 characters | Note, 4.2 and 5 |
| `chain_id` | Optional | Required | Note, 3.1 |
| A transaction that lacks what its kind needs, or has more | Included in a block, fails, pays its fee | Not a transaction: refused when received, and the block that holds it is invalid | Note, 4.3: an object has exactly the fields of its schema |
| Parameters of a call | An object by name, a list by position, one value, or `null` | A map of names to values | One form for one call |
| Initial storage | Any JSON, or `null` | A map of names to values, which can be empty | The same |
| What a contract takes and holds | Any JSON in the transaction. An integer outside 64 bits or a text beyond 4,096 bytes fails the operation, which pays its fee | An integer of 64 bits, a boolean or a text | The four types of Skald |
| A name the contract does not declare, in `initial_storage` or in `params` | Ignored | The operation fails | A transaction says what it does, and nothing else |
| A field of the type `address` that an origination does not name | Takes a default, `kn1` and 33 zeros, which is no address of structure version 1 | The origination fails | No address stands for nobody |
| The size of a transaction | What is signed | The whole transaction, witness included | Note, 7 |
| Parameters of a protocol proposal | Seventeen names, seven of them with a fraction | Nine names, each an integer or a boolean with its range | Note, 4.3: no number with a fraction |
| `salt` of a proposal | Optional, 0 when absent | Required | No default |
| `undelegate_stake` | Empty `params` | No `params` | No placeholder |
| An `undelegate_stake` whose sender has no delegation | Succeeds, and changes nothing | Fails | Nothing ended |
| Amount of a delegation | Checked when applied | 1 at least, in the schema | A delegation of nothing is not one |
| `subject` and `schema_id` of an attestation | Any text | A bounded text over a part of ASCII | Names are compared as bytes |
| Header | Eight signed fields | Ten: `version`, `witness_root` and `draw_salt` come, the key of the proposer goes | Note, 6.3, and section 9.7 |
| Body of a block | `commits`, `endorsements`, `cert_round` | Header and transactions; the certificate is an object apart | The certificate is not under the hash of the block |
| The `timestamp` of a block | Read by no rule | At least `min_block_seconds` after that of its parent; a node applies no block dated more than 10 seconds ahead of its clock | The level a node has reached is tied to its clock, from the date a block carries |
| Certificate | A list of texts, each an address, a colon and a signature | A map of addresses to signatures | An address stands once by construction |
| A proposal of a new payload | `valid_round` is -1 | `valid_round` is absent | Note, 4.3 |
| Frames | Any spelling of JSON | Canonical JSON only | Note, 4.3 |
| `hello` | The level | The network identifier and the level | Note, 3.1 |
| `blocks` | 512 blocks and 8 MiB at most | As many as fit in a frame | The size of a block depends on its certificate |
| `get_blocks` | From level 0 | From level 1 | The genesis has no certificate |
| Nesting | 64 for a frame and 32 for a transaction, limits of the node | The same numbers, rules of the structure version | One verdict in every client |
| The level of a state | `_current_level`, a field the node adds | `level`, a field of the schema | A state says of which level it is |
| A value the genesis does not give | A default, written in the code | Every parameter and every constant has a value in the state | A state leaves nothing to the client that reads it |
| Parameters | `issuance_params` and `fee_params`, each optional | `parameters`: the nine names of a proposal, all required | One table for what a proposal changes |
| Periods, phases and bonds | Three optional fields of the state; for governance, numbers of the code written with each proposal | `constants`, fixed by the genesis | A network chooses them, and a state says them |
| Validators | Addresses, keys and stakes, any number of them, a stake of 0 allowed | Addresses and stakes, 1 to 1,024, a stake of 1 at least | Note, 6.1: keys are in the registry |
| A balance or a nonce of 0 | Written once the address has appeared | Not written | One state, one object |
| Delegations that have ended | A map from a level, written as a text, to a list | A list, each entry with the level at which it is released | A level is an integer |
| When a delegation weighs | From the next snapshot, until the block that ends it | From the first multiple of `weight_period_blocks` that is `backup_key_delay_blocks` levels after it or more, until the one that follows its end in the same way | What a hybrid signature does to a weight waits as a new backup key does, and weights move at the levels of one calendar |
| A report against a validator | Slashes it in its block | Records a slash that bites at the first multiple of `weight_period_blocks` that is `backup_key_delay_blocks` levels later or more | The same |
| How long an offence can be reported | As long as a delegation that has ended is held | `report_window_blocks`, a constant of its own, for two votes of the consensus and for a double vote on a proposal | What answers for an offence is still held when its slash bites |
| Attestations | The records, an index by issuer and subject, and a queue of bonds | The records | What can be computed again is not kept |
| Votes of the consensus already punished | A map whose names are made of four values, kept for ever | A list of objects, each kept while a report of it could still be applied | One value in one member |
| Proposals | A map by identifier, with the history of each one and lists of what was activated and paid | A list in the order of submission, without history | The order is part of the state |
| A proposal that is over | Stays in the state | Leaves it `report_window_blocks` levels after it ended | Nothing can be reported about it any more |
| The phase `withdrawn` | A phase no transaction leads to | Not a phase | A schema holds no value that cannot occur |
| Double votes on a proposal | `equivocations`: both votes, the level of the second, and the reporter once punished | `double_votes`: the voter, the phase, the level, and whether it was reported | The state keeps what the next block needs |
| The treasury address | Optional | Required; it has no key, and no transaction is sent by it | Only a payment that was voted and released moves what the treasury holds |
| A treasury proposal that asks for more than the treasury holds | Fails when it is submitted | Is submitted: the sum is looked for when a guardian releases the payment | One check, where the payment is made |
| A vote that contradicts the first one of its validator, on the protocol track | The operation is said to fail, and the double vote is recorded | The operation succeeds, and records the double vote | An operation that fails changes nothing |
| A treasury proposal whose vote passes | Is paid by the block in which its vote ends | Waits, in the phase `passed`, until a guardian releases it; it is rejected at the end of its wait | A payment needs a vote and a guardian |
| Guardians of the treasury | None | `guardians`: 3 to 8 accounts, fixed by the genesis | They release a payment or cancel it, and can do nothing else |
| What a guardian sends | Nothing | `release_payment` and `cancel_payment`, two of the fifteen kinds of transactions | A guardian acts by a transaction, in a block |
| How long a payment waits | It does not wait | `guardian_delay_blocks` and `treasury_release_blocks`, constants of the network | The first guardian has a time to itself, and a wait has an end |
| Genesis | Settings from which the node builds its first state | The first state itself, with the network, the moment, the version and the scheme | Two clients read the same first state |
| The account of the state trie | `code_hash` and `storage_root` are `null` when there is no contract | Absent | Note, 4.3 |
| The fields of a contract | Any number | 256 at most: an origination that declares more fails | The storage of a contract is of the type `fields` |
| The largest supply | No bound | 2^63 - 1: a reward stops there | Every amount is an integer of 64 bits |
| A transaction a block cannot charge | Stays in the block and changes nothing | The block is invalid | A block holds only transactions it charges |
| `max_block_bytes` | Applies when the fee floor is on | Applies to every block | The size of a block does not depend on its fees |
| Several proposals decided at one level | Judged one after the other, and settled afterwards | Each one settled before the next is judged | One order for everything a decision moves |
| Requests for blocks on a connection | Nothing says how many may wait | One at a time | An answer names no request |
| The bonus of the proposer | `proposer_bonus_ppm`, a parameter | Gone: the proposer receives all that the treasury does not | A block does not say who signed the one before it |
| The commission of a validator | `commission_rates`, a table of the state | A tenth, a rule of the structure version | The state has no table that no transaction writes |
| The weights of a vote | The stake and the delegations of the moment | The weights of `consensus_set` | One weight for the consensus and for a vote |
| The numbers of a reward, of a vote and of a slash | Integers of Python, which have no bound | Integers that no client cuts to 64 bits | `total_supply` times a rate passes 2^64 |
| The hash of a rollup batch, of a forced inclusion request and of a state of the Mini-EVM | BLAKE2b, 64 characters | `H` under `kern.batch`, `kern.mailbox` and `kern.evm`, 96 characters | Note, 4.1 and 4.2 |
| The key of the sequencer | `sequencer_pubkey`, a signed field of every batch | Not in a batch: read in the key registry | Note, 6.1 |
| The signature of a batch | Optional | Required | A schema states what an object holds, and a batch is signed |
| What a rollup notes about a batch | `posted_at_level` and `status`, written in the batch | Not fields of the batch | They are not hashed, and the sequencer does not sign them |
| What a rollup notes about a request | `status`, `included_in_batch` and `hash`, written in the request | Not fields of the request | They are not hashed |
| `rollup_id` and `tx_hashes` | Any text, and any number of hashes | A `rollup`, and 1,024 hashes at most | Every text and every list has a bound |
| `l2_tx_payload` | Any text, said to be hexadecimal | `bytes`, 1 to 32,768 | Every text has an alphabet and a bound |
| `deadline_blocks` | 21,600 when the request does not say | Required | No field has a default value |
| The integers of these objects | Integers of Python, which have no bound | Within 64 bits: `batch_index`, `pc`, `gas`, the levels and the moments | Note, 4.1 |
| The storage of a state of the Mini-EVM | A list of pairs, sorted by slot | An object that maps a slot to what it holds | Note, 4.1 |
| The coordinates of a verifier key | Integers of JSON, beyond 64 bits | Strings of digits, each below p | Note, 4.1 |
| The identifier of a verifier key | BLAKE2b, 128 bits | `H` under `kern.zk_claims.vk`, 384 bits | Note, 4.1 |

### 9.10 Another signature scheme, later

This part states no rule.

Structure version 1 has one signature scheme, scheme 1, and refuses everything else: a key written `kpk2.` or a signature written `ksig2.` is refused wherever a key or a signature is expected, and the vectors hold both cases. The note says how another scheme would come: as a new number, introduced by a protocol amendment (its section 2.4).

What structure version 1 already holds for that day:

- the address of an account survives a change of key, since `rotate_key` replaces the two keys and keeps the address (note, section 6.4);
- the registry keeps every key an address has had, with the level from which it was current, so what was signed before a change can still be verified (note, sections 6.1 and 6.4);
- a key and a signature state their scheme in their text form, and the scheme number enters the derivation of keys and every address (note, sections 3.2 and 5);
- a block states its structure version, and another structure is another number (note, section 6.3);
- a genesis names its signature scheme, and one that names another is refused (section 9.15).

What it does not hold, and cannot without new rules: `rotate_key` takes a key of scheme 1 only, the witness leaf is read with the lengths of scheme 1, and nothing says from which level a key of another scheme could be recorded, what a key of scheme 1 could still sign afterwards, or how the validators would pass from one scheme to the other. Those rules belong to the amendment that would introduce the scheme, in a new version of the profile, reviewed as this one was.

### 9.11 Vectors

`tests/vectors/kern/schemas.json` is built by [`tests/schema_vectors.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/schema_vectors.py). For chapter 1 it holds:

- **accepted objects**: every kind of transaction, vote, proposal, certificate, header, block and frame, for every limit an object that reaches it, and for every range an object at each of its ends. Each one is pinned by the length and the start of the SHA3-384 of its canonical encoding, and comes with what the profile computes from it: the identifier and the witness leaf of a transaction, the hash of a header, the text a validator signs and its context, the identifier of a proposal and of an attestation. Four of them are objects of the vectors of the note, and give back its digests;
- **refused objects**, each with the rule that refuses it: a value out of its range, a text outside its alphabet, a field of another kind, a field under its name in those formats (section 9.9), a bound passed by one, a root that does not match. Each is one to four changes away from an accepted object, so that it is refused for the reason it gives; one stands alone, the two largest blocks in one frame;
- **mutations**: for most accepted objects, every object one change away must be refused, a member removed, a member added, a value of another JSON type, except where the schema says the member is optional;
- **texts as a node receives them**: the canonical encoding of a frame, 64 and 65 arrays one inside the other, the same with objects, strings that hold brackets and escaped quotation marks, a frame and a request body at their longest and one byte beyond, and the spellings that are not canonical;
- **the four bytes of a frame**: what they announce, the largest value a node accepts and the first it refuses, and values that a reader of the least significant byte first, or of a number with a sign, would take for others. Every accepted frame comes with its four bytes;
- **requests for blocks and their answers**: what a node answers, given the blocks it holds and their sizes, among them an answer that fills a frame to the byte and the two highest levels there are; and answers as the node that asked sees them, accepted or refused.

For chapter 2 it holds:

- **states**, accepted: a first state and a state in which every table holds something, each under both functions, a state with 1,024 validators, one with eight guardians, one with payments in every phase a guardian can leave them in, one in which slashes and ends of delegations wait, with as many slashes of one validator as there can be, one in which something is due at the next level for every step of a block, and the lowest and the highest values a state can hold, among them the last level there is and a supply of 2^63 - 1. Each one comes with its state root and the root of its accounts, and one of them with its accounts;
- **states**, refused: a form that is not the one of its table, and, for every rule of sections 9.12 to 9.15, at least one state that breaks that rule and no other. Each of those names the sentence it breaks (`breaks`), and the builder checks that the reference accepts it without that sentence;
- **accounts**, and **genesis** files with the ten fields of their block of level 0 and its hash; a genesis as a text, read like any text and without a bound on its length; refused: a genesis without its moment, under another network, with 1,025 validators, with crossed rates, with a supply that is not the sum of what it gives, with a first state that is not one;
- **what a block charges** (`charges`): a part of a state, a proposer and a block of transfers, with what the block leaves, or the rule that makes it invalid (`block_rules`) and the transaction that breaks it;
- **decisions** (`decisions`): proposals that are decided at one level, each with the outcome of its vote or the end of its wait, and what they do. Several come twice, in one order and in the other;
- **payments** (`payments`): transactions of guardians in one block, on payments that wait, with what each one does or the rule that makes it fail (`guardian_rules`), and what they leave;
- **rewards** (`rewards`): a part of a state and a proposer, with what is staked, the rate, the reward and what each address receives; among them numbers that pass 2^64 on the way, and a supply at the end of its range;
- **votes** (`tallies`): the weights of a snapshot and the votes of a track, with the weights of the yes and of the no, the quorum and the outcome;
- **reports of offences** (`slashes`): the tables a report reads and the reports of one block, with what each one records or takes or the rule that makes it fail (`slash_rules`), what each address receives, what is burned and the tables afterwards;
- **what matures** (`matures`): the tables of a block once its transactions are applied, with what each slash that is due takes, the delegations that stop weighing, those that return, and the tables afterwards;
- **the key a first transaction carries** (`first_transactions`): a key registry and the transactions of one block, with the registry they leave, or the rule that makes the block invalid (`key_rules`) and the transaction that breaks it. Some fillers have an ECDSA part that passes the check of the note, and others do not;
- **rotations** (`rotations`): a key registry and the `rotate_key` transactions of one block, with what each one does or the rule that makes it fail (`rotating_rules`), and the registry afterwards. No rule of that table makes a block invalid;
- **delegations** (`delegations`), **proposals and votes** (`proposals`) and **attestations** (`attestations`): the tables these kinds read and write and the operations of one block, with what each one does or the rule that makes it fail (`delegating_rules`, `proposing_rules`, `attesting_rules`), and the tables afterwards;
- **contracts** (`contracts`): originations and calls of one block, as whole transactions, with what the language says of each (`language`), what each one does or the rule that makes it fail (`contract_rules`), and the balances and the contracts afterwards. Neither program executes a contract: section 9.16 says what the vectors hold of the language, and what they do not;
- **whole blocks** (`transitions`): a state, a block, and the state the block leads to, with its root; or the rule that makes the block invalid, one of `whole_block_rules`, of `block_rules` or of `key_rules`;
- **the moments of blocks** (`cadences`, `clocks`): blocks with their parents, as headers, and the constant that sets the least time between them, among them blocks of level 1 on a genesis, each with the rule that makes it invalid where there is one (`cadence_rules`); and blocks as a node sees them when its clock says a given second, with whether they are dated too far ahead of it (section 9.7);
- **exchanges** (`exchanges`, `served`): what happens on a connection as the node that asks for blocks sees it, step by step, and what a node sends when two requests reach it.

For chapter 3 it holds:

- **the four objects of the note**: its vectors `kern.batch`, `kern.mailbox`, `kern.evm` and `kern.zk_claims.vk` are objects of these schemas, the batch once it is signed, and each gives back the digest the note gives. The batch comes with the text its sequencer signs and its context;
- **accepted objects** at both ends of every range: the first batch of a rollup and one of 1,024 transactions, a request of one byte and one of 32,768 whose deadline is the last level, the state before the first instruction and the largest state there is, a key without a public input and one for 256, with coordinates of 0 and of p - 1. Each comes with its hash, or its identifier;
- **refused objects**: a batch that nobody signed or that carries a key, an object with what a rollup notes about it, each bound passed by one, bytes in capitals or with a prefix, a word with a zero in front, a storage written as a list, a coordinate of p or written as a number; and, for each of the four sentences of sections 9.21 and 9.22, an object that breaks that sentence and no other.

Keys and signatures are written by rule in the file and are not real ones: no signature in these vectors verifies, since a schema verifies none. The signatures of the profile have vectors of their own (note, section 17).

`tests/test_schema_vectors.py` runs the vectors through `tests/schema_reference.py` and compares the tables of this section with it. `tests/vectors/kern/profile_check.go` runs them with tables written independently, in another order of checks, and the continuous integration runs it on every pull request:

```
go run profile_check.go -schemas schemas.json
```

Neither is the node.

`tests/vectors/kern/signed.json` holds the vectors whose signatures are real, which a schema cannot hold. It is built by [`tests/signed_vectors.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/signed_vectors.py), which signs half of its vectors with `kern.keys`; `tests/vectors/kern/profile_check.go` signs the other half, in its deterministic mode. Its keys are those of numbered seeds, its states have the fee floor on, and each of its objects is a valid one or one change away from one, with the verdict that change gives; an object that holds the order of the rules is two changes away, breaks two rules, and names both in its member `breaks`:

- **whole blocks**, with the state they lead to and its root, or `wrong_signature` and the transaction that breaks it (section 9.16): the first transaction of an account and the next one, a rotation and what its account signs in that block and in the next one, and reports of offences whose votes are signed with the key of their level or not, or sign a valid round, with what each one does (section 9.17);
- **headers, propose messages, votes, certificates and final blocks**, each with the first rule of section 9.6 it breaks on the state before its block, among them the vote and the certificate of an account that has a key and is no validator, the header of the block that takes a snapshot, whose draw names another validator with the `draw_weights` of the state after it, those of blocks that follow a slash and the end of a delegation in the same epoch, whose draw names another validator with the weights of `consensus_set`, those of a validator that rotates its key, each signed with the key of its level and with the other one, certificates of a block that changes the weights, which hold on the state before it and not on the state after it, or the other way round, and certificates at the edge of 64 bits;
- **certificates a node keeps**, of which a reader checks the property, not the choice; the validator a **draw** names, **quorums**, and the **backup key** of a level at both ends of its wait (note, section 6.4).

Every signature comes with what it signs, the identity that made it, its purpose and the network of its context. The signatures made in Python are drawn at random, so the file is kept as it was built: from the signatures it holds, its program writes it again, to the byte, and the Go program makes its own half again. `tests/test_signed_vectors.py` reads the file with `kern/transition.py` and `kern/state.py`, and the Go program with tables of its own; both verify every signature. The program that builds the file runs the Go program on it, and keeps it only if the Go program gives the verdicts and the roots it holds; the continuous integration runs it on every pull request:

```
go run profile_check.go -signed signed.json
```

### 9.12 The state

The state is what a network keeps from one block to the next: who holds what, who validates, what is bonded, what is being voted on, and the numbers every rule reads. A block header commits to it through `state_root` (note, section 4.6): after the block of level `n`, every node holds the same state, and the root of that state is in the header of that block.

A schema of chapter 1 checks an object that travels. A state does not travel. Its schema says what a state of structure version 1 is, and nothing of where it came from: the tables below give its form, and the sentences under them the rules that tie its tables together. Every one of those rules can be checked on the state alone, without the blocks that led to it: on a first state (section 9.15), on a copy received from elsewhere, on the output of another client. A state that breaks one is not a state of structure version 1.

The rules are what the steps of section 9.16 keep and rely on: an implementation in which a block leads from a state that keeps them to one that does not has a defect. They do not say that a state can be reached: a state that keeps them all may be one no chain leads to.

Three things hold for the whole state:

- **No default.** Every field is required, and every parameter has a value. A state leaves no value to the client that reads it.
- **No derived index, no separate history.** The state holds what the next block needs. An index that can be computed from another table is not part of it, and neither is the record of what a proposal went through: that history is in the blocks.
- **No zero written.** An address that holds nothing is not in `balances`, and an address that has sent nothing is not in `nonces`. Two states that hold the same things are the same object, whatever led to them.

Section 9.3 bounds every list and every map of an object that travels. A state is bounded where a transaction is (the code and the fields of a contract, a claim) and where the number of validators bounds it (the votes on a proposal). Its tables by address and its lists of proposals grow with the network, and the tables below say `any number`.

#### State

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `level` | `level` | required | The level of the last block applied: 0 in a first state |
| `chain_id` | `chain` | required | The name of the chain, a label (note, section 3.1) |
| `state_root_function` | `"json"` or `"trie"` | required | The function that computes the state root (note, section 4.6) |
| `total_supply` | `amount` | required | Every mukrn that exists |
| `treasury_address` | `address` | required | The address that holds what the protocol sets aside. It has no key: only a payment that was voted and released moves what it holds |
| `guardians` | list of 3 to 8 `address` | required | The guardians of the treasury, the first one first |
| `balances` | map of `address` to `positive amount`, any number of entries | required | What each address holds and can spend |
| `nonces` | map of `address` to integer, 1 to 2^63 - 1, any number of entries | required | For each address, the number of its transactions applied so far |
| `contracts` | map of `address` to `contract`, any number of entries | required | The contracts, by address |
| `keys` | map of `address` to list of 1 or more `key entry`, any number of entries | required | The key registry (section 9.14) |
| `validators` | list of 1 to 1,024 `validator` | required | The validators and their own stakes, in the order of the genesis |
| `consensus_set` | list of 1 to 1,024 `validator` | required | The weight the consensus counts for each validator during the period |
| `previous_consensus_set` | list of 1 to 1,024 `validator` | required | The weight each validator had at the last level of the period before |
| `draw_seed` | `hash` | required | The seed of the draws of the proposers of the epoch: `draw_bits` as they were when the epoch before ended (section 9.6) |
| `draw_bits` | `hash` | required | One bit for each of the last 384 blocks, the last bit of its hash, the oldest block first: what the seed of the next epoch is taken from (section 9.16, step 9) |
| `draw_weights` | list of 1 to 1,024 `validator` | required | The weights that the draws of the proposers of the epoch read: what each validator weighed when the epoch opened, before the block that opened it (section 9.6) |
| `delegations` | map of `address` to `delegation`, any number of entries | required | What each delegator has bonded to a validator |
| `delegation_unbonding` | list of any number of `unbonding delegation` | required | The delegations that have stopped weighing and are not released yet |
| `attestations` | map of `hash` to `attestation`, any number of entries | required | The attestations, by identifier |
| `consensus_slashes` | list of any number of `slashed vote` | required | The votes of the consensus already reported, so that none is punished twice |
| `pending_slashes` | list of any number of `pending slash` | required | The slashes that wait, in the order in which they bite |
| `governance` | `governance` | required | The proposals of the two tracks |
| `parameters` | `state parameters` | required | The nine parameters a protocol proposal can change |
| `constants` | `constants` | required | What the genesis fixes for the life of the network |

- `validators` holds an address once, and `consensus_set`, `previous_consensus_set` and `draw_weights` hold the same addresses in the same order.
- The weight of a validator in `consensus_set` is its stake plus, in each delegation to it, the tranches whose level is not above that of the last snapshot less `backup_key_delay_blocks`. The last snapshot is of the last boundary that is not above `level`.
- Every validator has a key in `keys`.
- An address of `contracts` is not in `keys`.
- `treasury_address` is not in `keys`.
- `guardians` holds an address once.
- A guardian is not `treasury_address`, an address of `contracts` or a validator.
- Every address of `nonces` is in `keys`, and every address of `keys` is in `nonces` or is a validator.
- In `keys`, the levels `from` of an address grow, and none is above `level` plus 1.
- The first pair of keys of an address is the pair whose hash is that address.
- A public key stands once in `keys`, and no key of an address has the ML-DSA part or the ECDSA part of an earlier key of that address. No address has the same backup key twice; two addresses may have the same one.
- `total_supply` is the sum of `balances`, of the stakes of `validators`, of the amounts of `delegations` and of `delegation_unbonding`, of the bonds of `attestations` and of the bonds of the proposals of `governance`.
- A delegation names a validator other than its delegator, and so does a delegation that is unbonding.
- Nothing happened after `level`: the level of a tranche, `unbonding_from`, `issued_at`, `revoked_at`, the level of a slashed vote, `ended_at` and the level of a double vote are not above it.
- The level `unbonding_from` of a delegation that is unbonding is a boundary, and its `release_at` is `delegation_unbonding_blocks` levels after. The list is in the order in which the delegations ended, and of their delegators where they ended at one level.
- A delegation that is unbonding, and whose `release_at` is not above `level`, is one that a pending slash reaches: a slash of its `validator` that takes its share of one of its tranches when it bites (section 9.17), even where that share is rounded down to 0.
- The level `ends_at` of a delegation is a boundary above `level`, and not above the boundary of `level`.
- The level `due` of a pending slash is a boundary above `level`: the boundary of the level of its report, which is not above `level`, nor before the `offence`, nor more than `report_window_blocks` levels after it. The list is in the order of `due`.
- No validator has more than 64 pending slashes.
- The 63rd and the 64th pending slashes of one validator, in the order of the list, hold `ended_from`.
- The `ended_from` of a pending slash is the level of its report less `report_window_blocks`, or 0 where that is less than 0: the level of a report that the rule of `due` allows.
- An attestation revoked `attestation_unbonding_blocks` levels before `level`, or earlier, holds no bond.
- No two slashed votes are of the same validator, kind, level and round, and none is `report_window_blocks` levels old or more.
- The proposals of a track are in the order of their submission, and no two have the same `proposal_id`.
- The bond of a proposal is `protocol_bond` or `treasury_bond`, as its track says.
- A proposal that is not over is in the phase of its level: that phase started at `level` or before, and ends above it.
- `released_by` is a guardian other than the first.
- When `released_by` is present, the end of `voting` plus `guardian_delay_blocks` is not above `level`.
- A protocol proposal that is over ended when a vote did: at the end of `adoption` if it is activated, of `exploration` or of `adoption` if it is rejected. A treasury proposal that is over ended at the end of `voting` or while it waited: after the end of `voting` if it is executed, and not after the end of `passed`.
- A proposal that is over ended less than `report_window_blocks` levels before `level`.
- A vote, a slashed vote and a pending slash are those of a validator.

The rules on `contracts`, `nonces` and `keys` are those of the note for addresses and keys (sections 4.5, 6.1 and 6.4), read on a state: an address is an account or a contract and never both, a key is recorded once, and a rotation takes no part of an earlier key of its address. A contract has no key, and so no nonce, since an address that has sent a transaction has a key. A part of the key of another address is not refused, for the reason the note gives (its section 6.4). A schema reads a key as a text (section 9.2): that its ECDSA part passes rule 1 of section 2.6 of the note is checked when the key is recorded, by a transaction or from a genesis (section 9.15).

`total_supply` is not a counter kept beside the tables: it is what they add up to. What a block mints enters a balance, what it burns leaves one, and a stake, a delegation or a bond is an amount that left a balance and has not come back. Every amount of a state is therefore a part of its supply, and the supply never passes 2^63 - 1 (section 9.16).

**The treasury.** `treasury_address` holds what the protocol sets aside: its share of each reward, and the half of a lost bond that is not burned. It has no key, and no transaction is sent by it (section 9.16). One thing moves what it holds: a treasury proposal that the validators voted and that a guardian released. It is therefore never a validator, and whoever must sign to spend funds of its own, a foundation for instance, holds another address. It can be the address of a contract, which has no key either, and anyone can send funds to it. Being a contract opens no other way out: the execution of a contract takes nothing from what `treasury_address` holds, whatever its code says.

**The guardians.** `guardians` lists three to eight accounts, fixed by the genesis like the validators: no kind of transaction adds one or removes one, and a guardian changes its keys with a `rotate_key`, like any account. The first of the list is the first guardian. A guardian does one thing: it releases a payment that the validators voted, or, for the first one, cancels it (section 9.16). It holds nothing of the treasury, pays nothing that was not voted, and names no recipient. A guardian signs, so it is neither the treasury nor a contract; and it is not a validator, whose key stays on a machine that signs at every block.

The rules from the delegations that unbond onward say that a state holds nothing overdue. What is due at a level is done by the block of that level (section 9.16): the state after that block holds no delegation to release, no slash that should have bitten, no bond to return, no proposal in a phase that has ended, and neither a proposal nor a slashed vote that nothing can be reported about any more.

#### Contract

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `code` | `code` | required | The source of the contract, as its origination gave it |
| `storage` | `fields` | required | A value for each field the contract declares |

A contract keeps its code and a value for each field it declares. The values are those of the type `value` (section 9.2): the bound of a text and the range of an integer are the same in a transaction and in the state. Two things follow for what a block does. An `originate` whose code declares more than 256 fields fails, since no state could hold its storage. A `call` that would leave in the storage an integer beyond 64 bits or a text of more than 4,096 bytes fails, like a call the contract refuses. The state trie holds the hash of the code and the root of the storage (section 9.13).

#### Validator

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `address` | `address` | required | The validator |
| `stake` | `positive amount` | required | Its own stake in `validators`, its weight in `consensus_set` and in `draw_weights` |

No kind of transaction adds a validator or removes one: the validators of a network are those of its first state, 1,024 at most (section 9.3). The bound of 1,024 signatures of a certificate goes with it.

The stake of a validator is its own. It is 1 mukrn at least, and it goes down only when a slash of the validator bites: a slash takes a share of it, rounded down, and never the whole (section 9.17). `consensus_set` gives each validator the weight the consensus counts for it during the period: its stake, and what the last snapshot counted of the delegations to it. The snapshot is taken at each boundary, and counts a tranche once `backup_key_delay_blocks` levels have passed since the block that bonded it. A slash that bites, or a delegation that stops weighing, lowers that weight at once by what is gone of it, and nothing raises it before the next snapshot. A weight is therefore, at every level, the stake of the validator and what is left of what the last snapshot counted: it is never more than what backs it at that moment, and it can be read again from the state alone. The weights of a state add up to `total_supply` at most. `previous_consensus_set` gives each validator what `consensus_set` gave it at the last level of the period before: it is kept for the emergency, and no rule of this structure version reads it yet. `draw_weights` gives each validator the weight that the draw of the proposers counts for it during the epoch (section 9.6): what it weighed when the epoch opened, in the state before the block that opened it. Nothing moves either of the two before the next period or the next epoch, so a weight there can be more than what backs the validator now; the draw reads `draw_weights`, and no other rule does. The four lists are in the order of the genesis, which is the order the draw of the proposer follows (note, section 4.1).

#### Delegation

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `validator` | `address` | required | The validator the amount is bonded to |
| `amount` | `positive amount` | required | What is bonded |
| `tranches` | list of 1 or more `tranche` | required | The same amount, by the level at which each part was bonded |
| `ends_at` | `level` | optional | The level from which it no longer weighs. Absent while its end is not asked |

- `amount` is the sum of the amounts of `tranches`, whose levels grow.

#### Tranche

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `level` | `level` | required | The level at which this part was bonded |
| `amount` | `positive amount` | required | The part |

#### Unbonding delegation

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `delegator` | `address` | required | Who gets the amount back |
| `validator` | `address` | required | The validator it was bonded to |
| `amount` | `positive amount` | required | What is still held |
| `tranches` | list of 1 or more `tranche` | required | The same amount, by the level at which each part was bonded |
| `unbonding_from` | `level` | required | The level at which the delegation stopped weighing |
| `release_at` | `level` | required | The first level whose block can return the amount |

- `amount` is the sum of the amounts of `tranches`, whose levels grow.

A delegator has one delegation, to one validator, and adds to it by delegating again: to delegate to another validator, it ends the first one. A delegation has one tranche for each level at which its delegator delegated. A tranche answers for the offences of its level and of those after it, from the block that bonds it, and weighs from the boundary of its level: the first one that is `backup_key_delay_blocks` levels after that block, or more. A slash reaches the tranches that were bonded when the offence was committed, and takes a share of each, rounded down.

A delegation whose end is asked stays in `delegations` with `ends_at`, the boundary of the level of the block that asked: until then it weighs, it answers for the offences of the validator, and it has its share of the rewards. At that level it leaves `delegations` and enters `delegation_unbonding` with its tranches. There it weighs nothing, still answers for the offences committed up to `unbonding_from`, the level at which it stopped weighing, and the block of level `release_at` returns what is left of it to the delegator. It stays when a slash that reaches it still waits at that level, and returns in the block in which the last of these slashes has bitten (section 9.16, step 6): less than one period later.

#### Attestation

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `issuer` | `address` | required | The account that made the statement |
| `schema_id` | `schema name` | required | The kind of statement |
| `subject` | `subject` | required | What it is about |
| `claim` | `claim` | required | The statement |
| `bond` | `amount` | required | What the attestation still holds |
| `issued_at` | `level` | required | The level of the block that recorded it |
| `revoked_at` | `level` | optional | The level at which its issuer revoked it. Absent while it is not revoked |
| `slashed` | `true` or `false` | required | Whether it was punished as one half of a contradiction |

- `revoked_at` is not lower than `issued_at`.
- An attestation that is slashed holds no bond.

An attestation stays in the state after it is revoked: it can still be one half of a contradiction with an attestation that was issued while it stood. It stays after it is slashed too, and `slashed` is what refuses a second report of it. It stands under the identifier of section 9.5. The bond of a revoked attestation stays held for `attestation_unbonding_blocks` levels, during which a contradiction can still take a share of it. The block of level `revoked_at` plus that period returns it to its issuer, and `bond` is 0 from then on.

#### Slashed vote

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `validator` | `address` | required | The validator that voted twice |
| `kind` | `"preendorse"` or `"endorse"` | required | The kind of its two votes |
| `level` | `level` | required | Their level |
| `round` | `round` | required | Their round |

Two votes of a validator, of the same kind, level and round and for two blocks, are punished once (`slash_consensus_equivocation`, section 9.5), and the entry is what refuses a second report of them, from the block that holds the first. A report of two votes of level `L` is applied at level `L` plus `report_window_blocks` at the latest. The block of that level takes the entry out of the state.

#### Pending slash

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `validator` | `address` | required | The validator it slashes |
| `offence` | `level` | required | The level of the offence |
| `reporter` | `address` | required | The sender of the report, who receives the tenth when it bites |
| `due` | `level` | required | The level whose block makes it bite |
| `ended_from` | `level` | optional | Held by a slash that took one of the last two places of its validator: a delegation that weighed, and stopped at this level or after, answers for it |

A slash that a report asks for waits here `backup_key_delay_blocks` levels, then until the next boundary, `due`, at which it bites (section 9.16). Until then nothing is taken and nobody is paid: the validator keeps its stake and its whole weight, votes and is counted, though the offence is proven. An operator who sees a pending slash against its own validator, for votes that its key never signed, sees the sign of a forged signature while there is still time to act (note, section 6.6): this list is where a node reads it.

A validator has 64 pending slashes at most. A report that finds as many fails, records nothing, and can be made again as long as its window is open. What this leaves is a limit: whoever signs with the key of a validator can fill its places, and a true report against that validator fails until one of them bites. The places of another validator are its own.

**The last two places.** The slash that takes the 63rd or the 64th place of a validator answers for what a full list keeps out. It holds `ended_from`, and takes more than what its own offence reaches (section 9.17): also from what weighs for that validator when it bites, and from what weighed and stopped one window before its report or later. An offence that no report could record before its window was over met a full list all through that window. The slashes of a validator leave the list in the order in which they entered it, so that the last two of a full one are of this kind, whatever came before. The weight that voted at the level of that offence either weighs still when these two bite, or stopped at that level or after, no more than one window before their reports. They take from it twice, 30 parts in 100 and then 30 of what is left, 51 in all: what two double votes of one round would have taken. There are two such places because there are two kinds of votes: a validator that helps two blocks to be final at one round of a level signs two votes of each kind.

Three things follow, for who delegates and for who reads this list. Behind one full list, two double votes of one round cost what they would have cost alone, and those of other rounds or of other levels add nothing to it for as long as the list stays full. A delegation never pays for a slash that was reported before the block that bonds it: such a slash bites at the next boundary to come once it has waited, and no snapshot counts that delegation before. A delegator whose delegation stopped weighing no more than `report_window_blocks` levels ago can lose 51 parts in 100 for offences of after it stopped, each time the list fills in that window: once where the window is not longer than a period of the weights, and up to 144 times on a devnet, which is nearly everything. Nothing in the state tells that delegator from one who left with the offence. After that time, the offences of the levels at which the delegation answered are the only ones it pays for.

#### Governance

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `protocol` | list of any number of `protocol proposal` | required | The proposals of the protocol track, in the order of their submission |
| `treasury` | list of any number of `treasury proposal` | required | The proposals of the treasury track, in the same order |

The proposals of a track are a list, in the order in which the chain applied the transactions that submitted them. That order is part of the state, and so under its root: when several proposals are decided at one level, they are decided in that order (section 9.16). A proposal is found by its `proposal_id`. A `governance_propose` whose identifier is that of a proposal of its track that is still in the state fails; `salt` lets a submitter make the same proposal again (section 9.5).

#### Protocol proposal

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `proposal_id` | `hash` | required | Its identifier (section 9.5) |
| `submitter` | `address` | required | The validator that submitted it and posted its bond |
| `payload` | `protocol payload` | required | What it would do |
| `submitted_at` | `level` | required | The level of the block that recorded it |
| `phase` | `"submitted"`, `"exploration"`, `"cooldown"`, `"adoption"`, `"activated"` or `"rejected"` | required | Where it stands |
| `ended_at` | `level` | optional | The level at which it was activated or rejected |
| `exploration_votes` | map of `address` to `"yes"`, `"no"` or `"abstain"`, 0 to 1,024 entries | required | The first vote, by validator |
| `adoption_votes` | map of `address` to `"yes"`, `"no"` or `"abstain"`, 0 to 1,024 entries | required | The second vote, by validator |
| `double_votes` | list of 0 to 2,048 `double vote` | required | The validators that voted two ways in a phase |
| `bond` | `amount` | optional | What it holds until it is over |

- `ended_at` is present exactly when `phase` is `activated` or `rejected`, and `bond` exactly when it is not.
- A voter has one double vote in a phase at most, and a vote in that phase.

#### Double vote

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `voter` | `address` | required | The validator |
| `phase` | `"exploration"` or `"adoption"` | required | The phase in which it voted two ways |
| `level` | `level` | required | The level of the vote that contradicted its first one |
| `reported` | `true` or `false` | required | Whether a `slash_equivocation` has reported it |

#### Treasury proposal

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `proposal_id` | `hash` | required | Its identifier (section 9.5) |
| `submitter` | `address` | required | The account that submitted it and posted its bond |
| `payload` | `treasury payload` | required | Who it would pay, and how much |
| `submitted_at` | `level` | required | The level of the block that recorded it |
| `phase` | `"submitted"`, `"voting"`, `"passed"`, `"executed"` or `"rejected"` | required | Where it stands |
| `ended_at` | `level` | optional | The level at which it was executed or rejected |
| `votes` | map of `address` to `"yes"`, `"no"` or `"abstain"`, 0 to 1,024 entries | required | The vote, by validator |
| `released_by` | `address` | optional | The guardian, other than the first, that has released it. Absent while none has |
| `bond` | `amount` | optional | What it holds until it is over |

- `ended_at` is present exactly when `phase` is `executed` or `rejected`, and `bond` exactly when it is not.
- `released_by` is present only when `phase` is `passed`.

A protocol proposal waits, is voted on, rests, and is voted on again. A treasury proposal waits, is voted on once and, when its vote passes, waits again, for a guardian: it is then a payment that waits, in the phase `passed`. The length of each phase is a constant of the network, and a phase ends at a level:

#### Ends of phases

| Track | Phase | Ends at |
|---|---|---|
| protocol | `submitted` | `submitted_at` plus `protocol_proposal_blocks` |
| protocol | `exploration` | the end of `submitted` plus `protocol_exploration_blocks` |
| protocol | `cooldown` | the end of `exploration` plus `protocol_cooldown_blocks` |
| protocol | `adoption` | the end of `cooldown` plus `protocol_adoption_blocks` |
| treasury | `submitted` | `submitted_at` plus `treasury_proposal_blocks` |
| treasury | `voting` | the end of `submitted` plus `treasury_vote_blocks` |
| treasury | `passed` | the end of `voting` plus `treasury_release_blocks` |

The block of the level at which a phase ends moves the proposal on. A proposal that is not over is therefore in the phase of its level. A protocol proposal that is over ended when a vote did. So did a treasury proposal that its vote rejected; one whose vote passed ended in a later block, when a guardian released it or cancelled it, or at the end of `passed`, when none had.

**Votes.** Only a validator votes, `yes`, `no` or `abstain`, and only while a vote of the proposal is open. On the protocol track its first vote of a phase stands. A later vote of that validator in that phase that says something else does not replace it: it is recorded as a double vote, once for that validator and that phase, with the level of the block that holds it, and a `slash_equivocation` (section 9.5) reports it, once. A later vote that says the same thing changes nothing. A double vote is therefore that of a validator that has a vote in the same phase. On the treasury track a later vote replaces the earlier one.

**Bonds.** A proposal holds the bond of its track from its submission until it is over; section 9.16 says where the bond goes then.

**Leaving.** A proposal that is over stays in the state for `report_window_blocks` levels, so that a double vote of its last phase can be reported for as long as two votes of the consensus can, and leaves with the block of level `ended_at` plus `report_window_blocks`. A `slash_equivocation` names a proposal that is in the state: once the proposal has left, it fails. A double vote of level `L` is reported at level `L` plus `report_window_blocks` at the latest, in whatever phase the proposal is then (section 9.17). No transaction withdraws a proposal.

#### State parameters

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `i_min_ppm` | integer, 0 to 1,000,000 | required | Issuance at the target staking ratio, in parts per million a year |
| `i_max_ppm` | integer, 0 to 1,000,000 | required | Issuance when nothing is staked |
| `target_staking_ratio_ppm` | integer, 0 to 1,000,000 | required | The staking ratio the issuance aims at |
| `target_block_time_ms` | integer, 1 to 3,600,000 | required | The time between two blocks that the issuance per block assumes, in milliseconds |
| `treasury_share_ppm` | integer, 0 to 1,000,000 | required | The share of the issuance that goes to the treasury |
| `fee_floor_enabled` | `true` or `false` | required | Whether the fee floor applies |
| `fee_floor_base` | integer, 0 to 1,000,000,000,000 | required | The fixed part of the fee floor, in mukrn |
| `fee_floor_per_byte` | integer, 0 to 1,000,000,000 | required | Its part per byte of the size of the transaction, in mukrn |
| `max_block_bytes` | integer, 131,072 to 8,388,608 | required | The most bytes the transactions of a block may add up to |

- `i_min_ppm` is not above `i_max_ppm`.
- `fee_floor_base` plus 131,072 times `fee_floor_per_byte`, the floor of the largest transaction, is not above 100,000,000.

These are the nine parameters of section 9.5, each in the range it has there. A protocol proposal that is activated replaces the values it names. The two rates of issuance are tied: a state never holds a lowest rate above the highest. This is the rule that section 9.5 announced, and a network applies it at three moments. A genesis whose rates are crossed is refused. A `governance_propose` whose `params` hold both rates, crossed, fails when it is applied. A proposal that holds one of them is judged when it would be activated, on the parameters of that moment (section 9.16).

The two values of the fee floor are tied too: no transaction pays more than 100 KRN to the floor, 100,000,000 mukrn, on any network, so that no vote can price every transaction out of a block. The largest transaction a block can carry has 131,072 bytes, the most a transaction has (section 9.5), since `max_block_bytes` is never lower; its floor is `fee_floor_base` plus 131,072 times `fee_floor_per_byte`, in mukrn. The rule holds whether the floor is on or not, so that a vote that turns the floor on finds values within it. A network applies it at the same three moments as the rule of the rates. A genesis whose floor is above it is refused. A `governance_propose` whose `params` put it above, with 0 for a value they do not hold, fails when it is applied. A proposal that names one of the two values is judged when it would be activated, on the parameters of that moment.

#### Constants

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `epoch_blocks` | `period` | required | The length of an epoch: `draw_weights` and `draw_seed` are taken again at each level that is a multiple of it |
| `weight_period_blocks` | `period` | required | The length of a period of the weights: `consensus_set` is taken again at each level that is a multiple of it, a boundary |
| `delegation_unbonding_blocks` | `period` | required | How long a delegation that has stopped weighing stays held, at least |
| `report_window_blocks` | `period` | required | How long an offence can be reported, and how long a proposal that is over and a slashed vote stay in the state |
| `attestation_unbonding_blocks` | integer, 0 to 2^32 - 1, in blocks | required | How long the bond of a revoked attestation stays held |
| `protocol_proposal_blocks` | `period` | required | How long a protocol proposal waits before its first vote |
| `protocol_exploration_blocks` | `period` | required | The length of its first vote |
| `protocol_cooldown_blocks` | `period` | required | The pause between its two votes |
| `protocol_adoption_blocks` | `period` | required | The length of its second vote |
| `treasury_proposal_blocks` | `period` | required | How long a treasury proposal waits before its vote |
| `treasury_vote_blocks` | `period` | required | The length of that vote |
| `guardian_delay_blocks` | `period` | required | How long a payment that passed waits before a guardian other than the first can release it |
| `treasury_release_blocks` | `period` | required | How long a payment that passed waits to be released: at the end it is rejected |
| `protocol_bond` | `amount` | required | What a protocol proposal holds while it is not over |
| `treasury_bond` | `amount` | required | The same for a treasury proposal |
| `backup_key_delay_blocks` | `period` | required | How long the backup key that a rotation records waits before it is current (section 9.14), and how long what a transaction does to a weight waits (section 9.16) |
| `min_block_seconds` | integer, 1 to 2^32 - 1, in seconds | required | The least time between a block and its parent: a block is dated that many seconds after its parent, or more (section 9.7) |
| `behind_seconds` | integer, 1 to 2^32 - 1, in seconds | required | How far behind its clock a validator lets the block of a first proposal be dated: it votes for none dated earlier (section 9.7) |
| `declaration_blocks` | `period` | required | How long a declaration that a block holds counts in the thresholds of a departure into the emergency |
| `emergency_round_ms` | integer, 1 to 2^32 - 1, in milliseconds | required | The base length of a round of the instance of the emergency |
| `creations_per_block` | integer, 1 to 2^32 - 1, in a block | required | The most transactions of the kind `originate` a block holds (section 9.18) |
| `calls_per_block` | integer, 1 to 2^32 - 1, in a block | required | The most transactions of the kind `call` a block holds (section 9.18) |
| `contract_bytes_per_block` | integer, 1 to 2^32 - 1, in bytes | required | The most bytes the creations and the calls of a block add to the contracts of the state (section 9.18) |

- `weight_period_blocks` is a multiple of `epoch_blocks`.
- `weight_period_blocks` is not lower than `epoch_blocks` plus `backup_key_delay_blocks`, nor than `epoch_blocks` plus `declaration_blocks`.
- `delegation_unbonding_blocks` is not lower than `weight_period_blocks` plus `report_window_blocks`.
- `guardian_delay_blocks` is not above `treasury_release_blocks`.

A network fixes these numbers at its genesis and never changes them: no proposal of structure version 1 can.

`guardian_delay_blocks` is how long after a vote only the first guardian can release a payment, and `treasury_release_blocks` the whole wait of that payment. The first is not above the second: past the delay the other guardians can release, in the last block of the wait at the latest.

`backup_key_delay_blocks` is the wait of section 9.14. A rotation is authorized by the hybrid key alone, and the backup key it records counts only that many levels later, so that whoever forges hybrid signatures cannot replace a backup key just before an emergency (note, section 6.4). The value of the note is 1,209,600, about 14 days at one level per second. The schema takes any period: it does not know what a network is for. A genesis with a lower number gives a network whose backup keys are protected for that many levels and no more: a network of tests can want that, a network that holds value cannot. The same wait is the one of the weights: what a hybrid signature does to the weight of a validator, a delegation, its end, or a slash that two of its votes prove, counts only that many levels later, at the boundary that follows (section 9.16). A forged signature is therefore no quicker to move the weights of a network than to replace its backup keys, and one constant says for both how long an operator has to see it. The wait is counted in levels, and a level carries a date (section 9.7).

**Boundaries.** A boundary is a level that is a multiple of `weight_period_blocks`. The boundary of a level is the first one that is not below that level plus `backup_key_delay_blocks`: what the block of a level asks of the weights, a delegation, its end or a slash, is done there, and the weights of the consensus move at boundaries alone. Two levels of one period can therefore have two boundaries. The last level whose boundary is the level `b` is `b` less `backup_key_delay_blocks`: what is asked up to that level is done at `b`, and what is asked at the next one a whole period later. A wallet can work that date out before it signs, and should show it. An effect waits `backup_key_delay_blocks` levels at least, and less than one period more. A period is a whole number of epochs, so that a boundary opens an epoch too: the draws are given new weights and a new seed at each epoch, and the weights of the consensus keep a calendar of their own, much slower. It is longer than `backup_key_delay_blocks`, and than `declaration_blocks`, by one epoch at least. These two relations are for the emergency, which no rule here describes; the epoch is a margin and not a guarantee, for two branches that part by less than one epoch. The longer the period, the later a slash bites after its report, by one period at most beyond the wait, and its validator votes with its whole weight until then: a network that holds value has periods of 2,419,200 levels at most (section 9.15). An epoch of a network that holds value lasts 14,400 levels at least (section 9.15), four hours at one level per second: what the choice of a seed gives falls as the epoch grows (section 9.6).

`report_window_blocks` is how long an offence can be reported: two votes of the consensus, or a double vote on a proposal, up to that many levels after the level of the offence. A network that holds value gives it 86,400 at least, a day at one level per second (section 9.15). A slashed vote and a proposal that is over stay in the state that long, and no longer. `delegation_unbonding_blocks` is how long a delegation that has stopped weighing stays held, at least: its delegator has it back that many levels after the boundary of the level at which it asked for its end, unless a slash that reaches it still waits. A delegation answers for the offences of the levels up to the one at which it stops weighing, a boundary, and an offence of that last level is reported a window later at the latest: from then on every slash that can reach the delegation is in `pending_slashes`, and a release reads that list (section 9.16, step 6). A slash reported at the end of the window can bite at a boundary after `release_at`; it holds the delegation until there, and nothing that is reported later does. A delegation is therefore still held when the last slash it answers for bites, wherever the boundaries fall, and always less than `backup_key_delay_blocks` levels past its `release_at`. It is held for one period and one window at least, which is more than the wait and the window. This too is for the emergency: during a whole period, `previous_consensus_set` counts what stopped weighing at the boundary that opened it. The block after the last level of that period has the level of the next boundary, and an offence of that level is reported a window later at the latest: what those weights counted is still held when the block of that report is applied.

With the wait of the note, a period of 1,224,000 levels and a window of 86,400, a delegation is held for 1,310,400 levels at least once it has stopped weighing. At one level per second, a delegator then has its funds back from 29 days and 4 hours to 43 days and 8 hours after the block that asks for the end, according to where that block falls between two boundaries, and later only when a slash that reaches the delegation still waits. Two votes of the instance of the emergency can prove an offence too. No rule here says how, and none limits the age of such a proof, but the hold has an end: a proof that comes later can still take from the stake of its validator, and no longer from the delegations that have returned.

`min_block_seconds` and `behind_seconds` are the two constants that are counted in seconds. `min_block_seconds` is 1 at least: two blocks that follow one another never carry the same `timestamp`, and the block of level `n` + `k` is dated `k` seconds after the block of level `n`, or later (section 9.7). It does not say how often blocks come, which is for the consensus: `target_block_time_ms`, a parameter, is what the issuance assumes of it. `behind_seconds` is 1 at least: it is what a validator allows of the delay and of the gap between two clocks when it judges a first proposal, and it bounds how far a chain that stopped can be dated behind the clocks of its validators when it starts again (section 9.7). The genesis program gives it 30 seconds unless a run gives another. A network that holds value gives it 10 to 300 seconds (section 9.15): under 10, honest validators would refuse a first proposal for the time a full block takes to reach them and to be judged, and for the gap between their clocks; above 300, a chain could be dated more than five minutes in the past.

`declaration_blocks` and `emergency_round_ms` are for the emergency, and no rule of a block reads them yet: the first only bounds `weight_period_blocks`. A network fixes the second by its number of validators, at its genesis: it is the base length of a round of the instance that decides the emergency, in milliseconds.

`creations_per_block` and `calls_per_block` bound what judging a block costs a node in executions of the language. A creation runs the invariants of its contract on its first storage, and a call runs an entry point and the invariants after it, each up to 10,000 steps, on a code of up to 65,536 bytes that the node reads once a block ([skald-language.md](skald-language.md), "Bounds"). A block that holds more creations, or more calls, than they allow is invalid (section 9.18), whatever each would do; a proposer leaves those beyond them for a later block. The genesis program gives them 1 and 1 unless a run gives others, and says of a value above 1 that it is above the measured one. A network that holds value has 1 and 1 (section 9.15). What is measured is the heaviest block found at these bounds: 1,048,576 bytes of transactions, one creation and one call among them, whose contracts have nearly 65,536 bytes of code each, whose executions take nearly 10,000 steps each, and whose call writes 255 texts of 4,096 bytes. It is the heaviest one found, and not the heaviest one the bounds allow. They are constants, as the others: a vote that raised them would raise what every node spends on each block.

`contract_bytes_per_block` bounds what those creations and calls leave in the state: the bytes of the canonical JSON of the entries of `contracts`, after the block and before it (section 9.18). A contract that shrinks gives its bytes back within its block. The bound counts contracts alone: what the protocol records itself, the accounts, the keys, the proposals and the rest of the tables of a state, is not in it, and no transaction of another kind is ever held out of a block by it. A block that adds more is invalid. A proposer runs a creation or a call to know what it adds: one that finds no room in what is left is taken back and waits for a later block, and it counts among the creations and the calls that the proposer runs for its block. One that adds more than the bound by itself fails, as one that the language refuses (section 9.16): it is in the block, has paid, and leaves nothing else. The genesis program gives it 81,920 unless a run gives another, and a network that holds value has no more (section 9.15). A contract of 65,536 bytes of ordinary code fits in it, with its storage and the first call of the same block. The canonical JSON writes in two bytes a quotation mark, a backslash, a tab, a line feed, a carriage return, a backspace and a form feed, and in six every other character below U+0020. A code of that length of which more than about one character in four is written in two bytes does not fit: its creation fails. A code indented with tabs, or whose lines end with a carriage return and a line feed, holds more of these characters than one of the same length indented with spaces, whose lines end with a line feed.

The three bound what a block costs, and price nothing. The fee of a transaction follows its size alone, not what its execution computes, nor what its storage leaves in the state: a price of computation is for a later structure version.

The sharing of a reward, the weights and the thresholds of a vote and the rates of a slash are not in the state. They are rules of the structure version, written in section 9.17: no proposal changes them. Section 9.16 states the order in which a block applies them.

### 9.13 Accounts and the state trie

With the function `trie`, the three tables keyed by address leave the object that is hashed, and one hash stands for them: `accounts_root`, the root of the state trie (note, section 4.6). Every other field of the state is hashed as it is, with both functions: the key registry, the validators, the proposals, the parameters and the constants are under the root whichever function computes it.

That trie is the one the note defines, and the page [merkle-trie.md](merkle-trie.md) describes it. No format of proof of an account is defined for it, and the node serves none.

The trie holds one account for each address that is in `balances`, in `nonces` or in `contracts`:

#### Account

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `balance` | `amount` | required | What the address holds: 0 when it is not in `balances` |
| `nonce` | `nonce` | required | Its nonce: 0 when it is not in `nonces` |
| `code_hash` | `hash` | optional | `H("kern.code", ...)` of the code of the contract, as text |
| `storage_root` | `hash` | optional | `H("kern.storage", ...)` of the canonical JSON of its storage |

- `code_hash` and `storage_root` are present together.

The value of a leaf is the canonical JSON of that object. An address that holds nothing, has sent nothing and is not a contract has no account: with no zero written in the state, the accounts of a state depend on what it holds and not on its history. An address can have a key and no account: a validator that has everything staked and has sent nothing.

The name `accounts_root` is reserved (note, section 4.6): the state has no field of that name.

The vectors of the note fix the two computations on small examples of six or seven fields, one of which writes a balance of 0. They show how a state is hashed, whatever it holds; they are not states of this schema. The vectors of this chapter give the root of complete states, with both functions, and the accounts of one of them.

### 9.14 The key registry

`keys` holds, for each address that has keys, the pairs of keys it has had, a public key and a backup key, the oldest first. The examples of the note already have that shape:

#### Key entry

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `from` | `level` | required | The level from which the public key is current |
| `public_key` | `key` | required | The public key |
| `backup_key` | `backup_key` | required | The backup key that goes with it (note, section 6.5) |

The public key that is current at a level is that of the last entry whose `from` is not above that level. The backup key that is current at a level is that of the first entry from its `from`, and that of a later entry only from `backup_key_delay_blocks` levels after its `from`, the constant of the state (section 9.12): the last of those not above that level (note, section 6.4). This is the backup key as rotations give it, and nothing else: what an emergency does to a backup key that still waits when it starts (note, section 6.6) is not a rule of this section. A signature made for level `n` is verified with the key that was current at level `n` (note, section 6.1): the key of the block for what the block holds, an earlier one for a vote quoted as evidence.

Keys enter the registry in three ways, a public key and a backup key together each time:

1. The genesis records the two keys of each validator, from level 0.
2. The first transaction of an account carries its two keys, whose hash is the address. They are recorded from the level of that block, and the public key is the one that transaction is verified with. Section 9.16 states, as five rules of a block, when a transaction carries keys and which ones.
3. A `rotate_key` in the block of level `H` records the new public key and the new backup key with the level `H` + 1: the public key is current from that level, the backup key from `H` + 1 + `backup_key_delay_blocks` (note, section 6.4).

A key is checked before it is recorded (note, section 4.5, rule 4), and nothing ever leaves the registry. The rules of section 9.12 are those of the note, read on a state: the first pair of keys of an address is the one whose hash is the address; a public key stands once in the whole registry; a key of an address takes no part of an earlier key of that address; no address has the same backup key twice, while two addresses may have the same one, since nothing proves that a sender holds the backup key it records (note, section 6.5); and since one rotation of an address takes effect in a block, the last `from` of an address is `level` plus 1 at most.

**A rotation that fails.** A `rotate_key` fails, and pays its fee, when its new public key is or has been the key of an address, when it takes a part of an earlier key of its sender, when its new backup key is one its sender has had, or when a rotation of its sender is already due at the next level. It records nothing, and the first rotation of an address that succeeds in a block is the one that is applied (note, section 6.4). Section 9.16 states these rules, and one more for the last level there is. A `rotate_key` whose second signature does not verify is another matter: the block that holds it is invalid (section 9.16).

### 9.15 The genesis and the block of level 0

A genesis is the first state of a network, four values that are not in the state, and one that it may hold:

#### Genesis

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `version` | 1 | required | The structure version |
| `scheme` | 1 | required | The signature scheme (note, sections 2.4 and 5) |
| `network_id` | `network` | required | The identifier of the network, drawn when the genesis is built (note, section 3.1) |
| `timestamp` | `time` | required | The moment the network starts: the `timestamp` of the block of level 0 |
| `state` | `state` | required | The first state |
| `holds_value` | `true` | optional | That the network holds value, as a main network does |

- The `level` of `state` is 0.
- `nonces`, `contracts`, `delegations`, `delegation_unbonding`, `attestations`, `consensus_slashes`, `pending_slashes` and the two lists of `governance` are empty.
- Each validator has one key, current from level 0.
- The `draw_seed` of `state` is 48 bytes of zeros.
- The `draw_bits` of `state` is 48 bytes of zeros.
- `previous_consensus_set` and `draw_weights` are `consensus_set`.

**The first state is given, not computed.** A node does not build its first state from settings: it reads it. Every balance, every parameter and every constant is written in `state`, which is of the schema of section 9.12 and keeps all its rules. A genesis with 1,025 validators, with two guardians, with rates of issuance that are crossed, with a validator that has no key or with a supply that is not the sum of what it gives is refused.

**Read on the network it names.** A node reads a genesis as it receives a text (section 9.4), without a bound on its length: the nesting is measured on the bytes, the encoding is canonical, and the object is of its schema on the network its `network_id` names. That identifier is in the checksum of every address of the state, so a genesis under another identifier is refused: none of its addresses is an address of that network. One genesis is one sequence of bytes, which two operators can compare.

**What a first state holds.** Balances, the validators with their stakes and their keys, the treasury address, which has no key, its guardians, the parameters and the constants. Nobody has sent a transaction: there is no nonce, no contract, no delegation, no attestation, no proposal. No delegation weighs, so the rule of the weights (section 9.12) makes `consensus_set` the validators with their stakes. An account that the genesis funds has no key in it, and its first transaction brings one (note, section 4.5, rule 5); the same goes for a guardian. The key of each validator is in `keys`; a schema reads it as a text, and a node checks it as rule 4 of that section says before it starts. Rule 1 of that section lets a genesis list contracts beside its accounts. A genesis of structure version 1 lists none: the address of a contract is made from the identifier of the transaction that originates it (note, section 4.1).

**The block of level 0.** It has no transaction, nobody signs it, it has no certificate and it never travels: `get_blocks` starts at level 1 (section 9.8). A node computes it from its genesis. Its hash is `H("kern.block", ...)` of the canonical JSON of the ten fields a header has without its signature (section 9.7):

#### Block of level 0

| Field | Value |
|---|---|
| `version` | 1 |
| `level` | 0 |
| `payload_round` | 0 |
| `timestamp` | the `timestamp` of the genesis |
| `parent_hash` | 96 zeros |
| `state_root` | the root of the first state |
| `txs_root` | the root of a tree with no item |
| `witness_root` | the same root |
| `draw_salt` | 32 zeros |
| `proposer` | the first address of `validators` |

The block of level 0 commits to the whole first state through `state_root`, to the moment through `timestamp`, and to the network through `H`, which hashes the network identifier with everything (note, section 4.1). Its hash is the `parent_hash` of the block of level 1, so every block of a network leads back to its genesis, and its `timestamp` is the moment the block of level 1 is measured from: that block is dated `min_block_seconds` later, or more (section 9.7). `proposer` names the first validator so that the ten fields are all there: that validator proposes nothing, and the block of level 0 mints nothing. Its `draw_salt` is not drawn: every node computes this block, and all of them have to find the same one.

A genesis names its structure version and its signature scheme, and one that names others is refused. So is a genesis without a `timestamp`: nothing takes the time of the machine in its place.

**A network that holds value says so.** A genesis whose network holds value, as a main network does, holds `holds_value`, and its value is `true`: a genesis that holds `false` is refused, so that one meaning has one sequence of bytes. No rule of a block reads it. A node refuses to start from such a genesis, and the genesis program refuses to write one, when its fee floor is off, when it is on and `fee_floor_base` and `fee_floor_per_byte` are both 0, which refuses no fee, when `backup_key_delay_blocks` is lower than the value the note gives it (section 9.12), when `report_window_blocks` is lower than 86,400 or `weight_period_blocks` higher than 2,419,200, twice that value (section 9.12), when `behind_seconds` is lower than 10 or higher than 300, when `creations_per_block` or `calls_per_block` is higher than 1, whose cost to a node is measured (section 9.12), when `contract_bytes_per_block` is higher than 81,920, when `epoch_blocks` is lower than 14,400, when one of its validators holds a key made from one of the seeds below, or when the backup key of a validator, or the address of an account it funds or of one of its guardians, is the one that a seed of the placeholder accounts, or of a devnet of four validators, its faucet and its guardians, gives. The keys of the validators are looked for among those of the seeds of one byte repeated 32 times, from 1 to 255, which hold the seeds of the placeholder accounts and of a devnet of any number of validators, and those of the numbered identities of the tests, a number from 0 to 999 on 32 bytes. Among the backup keys and the addresses, neither the numbered identities nor the validators of a devnet beyond the fourth are looked for: an address is made from a backup key too, which takes long to derive. The genesis program, which is given key files, refuses as well one that holds any of these seeds. Both refuse as well a genesis whose `chain_id` holds `mainnet` and that does not hold `holds_value`. A network of tests leaves the member out, and may use short waits and public seeds on purpose. The member is not in the block of level 0, whose hash two operators compare: what the node and the program read to refuse a genesis, the floor, the wait, the window of the reports, the period of the weights, `behind_seconds`, the bounds of a block, the length of an epoch, the keys and the guardians, is in `state`, which `state_root` commits to.

### 9.16 What a block does to the state

A block of level `n` takes the state of level `n` - 1 to the state of level `n`. This section says in what order, and states what the forms cannot: what a block must be able to charge, which key a first transaction carries, in what order proposals are decided, what each kind of transaction does, and what leaves the state.

The steps of a block, in this order:

1. `level` becomes the level of the block. Its transactions see that level. When it is a boundary, a multiple of `weight_period_blocks`, `previous_consensus_set` becomes the `consensus_set` of the state before the block. When it is a multiple of `epoch_blocks`, `draw_weights` is taken again: for each validator, its stake and what the last snapshot, the one of this level when it is a boundary, counts of the delegations to it in the state before the block. They are the weights of the draws of the next epoch, and nothing that the block does is in them.
2. The transactions are applied, in the order of the block.
3. What matures at this level is done, as said below.
4. The reward of the block is minted and shared (section 9.17).
5. The bonds of the attestations revoked `attestation_unbonding_blocks` levels earlier return to their issuers.
6. The delegations that are unbonding, whose `release_at` is the level of the block or one before it, and that no pending slash reaches (section 9.12), return to their delegators, in the order of the list.
7. The proposals whose phase ends at this level move on, as said below.
8. What nothing can be reported about any more leaves the state: a proposal that ended `report_window_blocks` levels earlier, and a slashed vote that old.
9. The parent of the block writes one bit in `draw_bits`, the last bit of its hash, the `parent_hash` of the block: the 384 bits move one place to the left, the first one falls out, and that bit takes the last place. When the level is a boundary, `consensus_set` is taken again: for each validator, its stake and, in each delegation to it that stands at that moment, the tranches bonded `backup_key_delay_blocks` levels earlier or before. When it is a multiple of `epoch_blocks`, `draw_seed` becomes `draw_bits`, the seed of the draws of the next epoch.

**The ends of the ranges.** No state holds a number outside its range, so no block writes one. A reward never takes `total_supply` beyond 2^63 - 1: where the full reward would, the block mints what is left under that bound. A sender whose nonce is 2^63 - 1 sends nothing more (below). An operation that would have to write a level above 2^63 - 1, the release of a delegation whose end is asked at one of the last levels for instance, or the slash of an offence reported there, fails. No network reaches these numbers. They are stated so that two clients do the same thing with the same state, whatever it holds.

#### What a block charges

A block holds only transactions it charges. It is valid only if all of the following hold, each transaction being looked at in the order of the block, on the state as the transactions before it left it:

- The sizes of its transactions add up to `max_block_bytes` at most.
- When `fee_floor_enabled` is `true`, the fee of each transaction is at least `fee_floor_base` plus `fee_floor_per_byte` times its size.
- The `chain_id` of each transaction is the `chain_id` of the state.
- The `nonce` of each transaction is the nonce of its sender when its turn comes: the number of transactions of that sender applied before it. A sender whose nonce is 2^63 - 1 sends nothing more: its nonce could not go up.
- The sender of each transaction holds its `fee` when its turn comes.
- No transaction is sent by `treasury_address`.
- The sender of each transaction has a key: the one `keys` holds for it, in which case the transaction carries no `public_key` and no `backup_key`, or the pair the transaction carries, whose hash is the sender and whose `public_key` no address has had.
- Every signature verifies: `signature` with the key of the sender, and in a `rotate_key` `second_signature` with the new key.

A block that breaks one of them is invalid: this is the rule that section 9.1 announced. A transaction that cannot be charged has no place in a block, so every transaction of a block has paid its fee. The proposer of the node builds its blocks that way.

Once these hold for a transaction, its fee moves from its sender to the proposer, the nonce of its sender goes up by one, the keys it carries are recorded from the level of the block, and its operation is applied. The operation succeeds, or it fails and changes nothing else (section 9.1): a transfer whose sender does not hold the amount, a call that the contract refuses, a rotation to a key that was recorded before.

`max_block_bytes` bounds every block, whether the fee floor is on or not. The vectors of this part hold the first six rules, on blocks of transfers: what each block leaves, or the rule that makes it invalid and the transaction that breaks it. The seventh is that of the note for the keys of an account (its section 4.5): the next part cuts it in five rules, each with its vectors. The eighth is that of the note for signatures (its sections 6.3 and 6.4): a schema verifies no signature, and no signature of these vectors verifies. `kern/transition.py` names that rule `wrong_signature`, and the vectors whose signatures are real hold it, in whole blocks (section 9.11).

#### The key a first transaction carries

An account that a state funds has no key until it sends: its first transaction carries its two keys, in `public_key` and `backup_key`, and no later one does (note, section 4.5). The seventh rule above is five rules, looked at in this order for each transaction, on the registry as the transactions before it left it:

- A sender that has no key in `keys` carries its `public_key` and its `backup_key`.
- A sender that has a key in `keys` carries none.
- The hash of the two keys a transaction carries is the address of its sender.
- Those keys pass the check the note makes of keys before they are recorded (its section 4.5, rule 4).
- No address has had that `public_key`.

A block that breaks one of them is invalid. When they hold, a transaction that carries keys adds an entry to `keys` for its sender: `from` is the level of the block, and the two keys are the ones it carries (section 9.14). They are recorded before the operation is applied and whatever the operation does: a first transaction whose operation fails has recorded its keys, as it has paid its fee. Any kind of transaction can be the first of its account, and that of a guardian can be the release of a payment.

The second rule holds whatever the keys: a sender that has a key carries none, not even its own. The fourth is rule 1 of section 2.6 of the note, on the ECDSA part of the public key: an uncompressed point of P-384. It reads the bytes of the key, and verifies no signature. A backup key has nothing to check but its length, which its text form fixes. The fifth looks at every public key of the registry, the earlier keys of an address among them: a public key that a rotation recorded for another address can no longer be the first public key of an address. It does not look at backup keys: two addresses may have the same one (note, section 6.5). The vectors hold the transactions of a block as the registry sees them, with the registry they leave, or the rule that makes the block invalid and the transaction that breaks it. A transaction that breaks several rules breaks the block all the same: the vectors name the first one, in the order of the list. Their keys are fillers, like every key of these vectors: the ECDSA part of some is a point of the curve and passes the check, and that of others is not.

#### What a rotation does

A `rotate_key` replaces the two keys of its sender, the public key and the backup key together, and keeps its address (note, section 6.4). A rotation that succeeds in the block of level `H` adds an entry to `keys` for its sender: `from` is `H` + 1, and the two keys are its `new_public_key` and its `new_backup_key` (section 9.14). The key that signs for the sender does not change in that block: every signature of the block of level `H` is verified with the key that is current at level `H`, that of the `rotate_key` itself and those of the transactions its sender sends after it included, and the new key signs from level `H` + 1. The new backup key is current later still, from `H` + 1 + `backup_key_delay_blocks` (section 9.14). Such a transaction is charged like any other, and its operation fails, changing nothing else, unless all of the following hold:

- No address has had its `new_public_key`.
- That key has neither the ML-DSA part nor the ECDSA part of a key its sender has had.
- Its sender has not had its `new_backup_key`.
- No key of its sender is due at the next level.
- The level from which the new keys are current, the level of the block plus 1, is not above 2^63 - 1.

The first rule looks at every public key of the registry, as the fifth rule of the part before does: the keys of every address, the earlier ones among them, and those the transactions before it recorded in the same block, by a first transaction or by a rotation. The two rules answer each other: a key that a rotation gave to an address can no longer open the account it hashes to, whose first transaction would make its block invalid, and a key that a first transaction recorded can no longer be taken by a rotation, which fails. The second and the third look at the keys of the sender alone: a part of the key of another address is not refused, and neither is the backup key of another address, for the reasons the note gives (its sections 6.4 and 6.5). The fourth is the rule of one rotation in a block: the first rotation of an address that succeeds in a block is applied, and a later one of that address in that block fails. A rotation that failed does not count: its sender can send another one after it, and from the next block on the address can rotate again. The fifth is an end of a range (above): the block of the last level records no key for a level that does not exist.

Two things are no rule of this list, since they make the block invalid and not the operation fail: the signature of the transaction, which the key that is current makes, and its `second_signature`, which the new key makes over the same bytes in the context `kern.rotate` (the eighth rule of what a block charges). A new public key that does not pass the check the note makes of a key before it is recorded (its section 4.5, rule 4) verifies no signature: a block holds no rotation to such a key. The new backup key signs nothing and proves nothing, and its text form is all there is to check of it.

A `rotate_key` can be the first transaction of its account. It then carries the two keys whose hash is its sender, which are recorded from the level of the block and with which its signature is verified, and it records the two new ones from the next level. A validator and a guardian rotate like any account, and nothing else of the state moves: `validators`, `consensus_set` and `guardians` hold addresses, and no key.

The vectors hold the rotations of one block as the registry sees them, with what each one does or the rule that makes it fail, and the registry they leave; whole blocks hold rotations too (section 9.18). An operation that breaks several rules fails all the same: the vectors name the first one, in the order of the list. Their new keys have an ECDSA part that passes the check of the note, and they verify no signature.

#### Deciding proposals

The block of level `n` moves on every proposal whose phase ends at `n`. A proposal that waited or rested enters its next phase, and so does a protocol proposal whose first vote passes: it rests, and its bond stays held. Every other proposal whose vote ends is decided, and so is a payment whose wait ends:

- The proposals of the protocol track come first, then those of the treasury track; in each track they are taken in the order of the list.
- Each proposal is decided, and everything that follows from the decision is done, before the next one is looked at.
- A proposal whose vote does not pass is rejected.
- A protocol proposal whose second vote passes is activated: its `params` replace the parameters of those names, and its `swap` sets `state_root_function`. It is rejected instead when its `params` would leave `i_min_ppm` above `i_max_ppm`, or the floor of the largest transaction above 100,000,000.
- A treasury proposal whose vote passes is not paid: it waits, in the phase `passed`, and its bond stays held.
- A payment that still waits at the end of `passed` is rejected.
- The bond of a proposal that is activated returns to its submitter. Half the bond of a proposal that is rejected is burned, rounded down, and `total_supply` is lowered by it; the rest goes to the treasury.

Whether a vote passes is said in section 9.17, with the weights, the quorum and the majorities. The vectors of this part give each proposal the outcome of its vote and hold what follows, and those of section 9.18 count the votes of whole states. Several come twice, in one order and in the other, and give two results.

Decisions are settled one at a time: the half of a bond that the treasury keeps is there before the next proposal is looked at. No decision pays anything: a payment is made by a guardian.

#### What a guardian does

A treasury proposal whose vote passed is a payment that waits. Two kinds of transactions act on it, a `release_payment` and a `cancel_payment`, each of which names it by its `proposal_id` (section 9.5). The first guardian releases a payment alone, from the block that follows the end of its vote. Two other guardians release it together, once `guardian_delay_blocks` levels have passed since the end of that vote: the release of the first of them is recorded in `released_by`, and the release of a second one makes the payment. That second guardian is not the one recorded in `released_by`: a guardian other than the first never makes a payment alone. The first guardian, and no other, cancels a payment that waits.

A payment that is made is executed in the transaction that releases it: each recipient is paid, the treasury itself when it is one of them, its bond returns to its submitter, and `ended_at` is the level of the block. A payment that is cancelled is rejected in the transaction that cancels it, and its bond goes where the bond of a rejected proposal goes. Such a transaction is charged like any other, and its operation fails, changing nothing else, unless all of the following hold:

- Its sender is a guardian.
- It names a proposal of the treasury track whose `phase` is `passed`.
- Only the first guardian cancels.
- A guardian other than the first releases a payment in a block whose level is the end of `voting` plus `guardian_delay_blocks`, or higher.
- A guardian other than the first releases a payment once.
- A release that pays finds the sum of the amounts of the payment in the treasury. Otherwise it fails, and the payment goes on waiting.

A payment needs both a vote and a guardian. Until a guardian releases it, a payment that the validators voted moves nothing, and at the end of `passed` it is rejected like a proposal whose vote failed. A guardian, for its part, releases what was voted, to the recipients and for the amounts of the proposal: it cannot name another payment, and without a vote that passed its transaction fails. Until `guardian_delay_blocks` levels have passed since the end of the vote, the first guardian alone can release, and it has the whole wait in which to cancel. Past that delay two others can release without it, so that a payment does not hang on one key.

The block of the level at which a vote ends applies its transactions before it decides that vote (step 2, then step 7): for them the proposal is still in its vote, and the first block in which a guardian can act is the next one. In the block of the level at which the wait ends, a payment can still be released: the transactions come before the decision that would reject it. A release that would pay more than the treasury holds fails, and can be sent again later in the wait. The sum it must find is that of every amount of the payment, what the treasury pays to itself included: that part is counted too, and comes back to the treasury when the payment is made. The vectors hold transactions of guardians in one block, with what each one does or the rule that makes it fail, and what they leave; several come twice, in one order and in the other. An operation that breaks several rules fails all the same, and leaves the same state whichever rule is named: the vectors name the first one, in the order of the list.

#### What matures in a block

A transaction moves no weight in its own block. A delegation, the end of one and the slash that a report asks for wait `backup_key_delay_blocks` levels, then until the next boundary (section 9.12), and step 3 of a block does what is due at its level, once its transactions are applied and before anything of the steps that follow:

- The pending slashes whose `due` is the level of the block bite, in the order of the list, and leave it. Each one takes what a slash of its `validator` for an offence of the level `offence` takes (section 9.17), of what the one before it left. One that would take nothing changes nothing.
- The delegations whose `ends_at` is the level of the block stop weighing, in the order of the addresses of their delegators. Each one leaves `delegations` for the end of `delegation_unbonding`, with its tranches, `unbonding_from` at that level and `release_at` at that level plus `delegation_unbonding_blocks`.

The weight of a validator in `consensus_set` comes down at once by what the last snapshot counted of what is gone, so that it stays its stake and what is left of what that snapshot counted (section 9.12). Something is due at a boundary only, and there the last snapshot is still the one before until step 9 takes the next: the votes that this block counts (step 7) read the weights of the period that ends, less what has matured. Nothing here moves `draw_weights`. What matures comes before what is released (step 6): a slash finds every delegation that answers for its offence, the one that is released by the same block among them, and so it does whenever the offence is reported inside its window, since `delegation_unbonding_blocks` is longer than that window and a slash that waits holds what it reaches (section 9.12). The order of the list matters: two slashes of one validator that bite in one block each take a share of what is left, and each reporter receives the tenth of its own. A delegation that stops weighing in a block has no share of the reward of that block, and it is not released by it: `delegation_unbonding_blocks` is one level at least. A tranche that has waited is not listed here: it weighs from the snapshot of that boundary, and nothing is done to it before.

The vectors hold what matures in one block: what each slash takes and what its reporter receives, the delegations that stop weighing, those that return at that level (step 6), and the tables they leave.

#### What a delegation does

A `delegate_stake` bonds its `amount` to a validator, and an `undelegate_stake` asks for the end of the delegation of its sender (section 9.12). A delegation that succeeds takes its `amount` from the balance of its sender. The delegation of the sender is created, or its `amount` goes up; a tranche of the level of the block is added, or the last tranche goes up when it is already of that level. The weight of the validator in `consensus_set` does not move: the snapshot of the boundary of that level counts the tranche (section 9.12; step 9). An end that succeeds writes `ends_at` in the delegation, the boundary of the level of the block, and moves nothing else: the delegation weighs until the block of that level (above). Each of the two is charged like any other transaction, and its operation fails, changing nothing else, unless all of the following hold:

- A `delegate_stake` names a validator of the state.
- That validator is not its sender.
- Its sender has no delegation to another validator.
- Its sender has no delegation whose end is asked.
- Its sender holds its `amount`.
- The sender of an `undelegate_stake` has a delegation.
- Its end is not asked yet.
- The level at which that delegation is released, the boundary of the level of the block plus `delegation_unbonding_blocks`, is not above 2^63 - 1.

The first five rules are those of a `delegate_stake`, the last three those of an `undelegate_stake`. What a sender holds is read when the turn of its operation comes, its fee paid: this goes for every amount and every bond of this section. A validator can delegate to another validator. A delegator whose earlier delegation is unbonding can delegate again, to the same validator or to another: only a delegation that stands ties it to one validator, and one whose end is asked stands until it stops weighing. Nothing takes back an end that was asked. The end of a delegation can be asked in the block that makes it: no snapshot ever counts that delegation. An `undelegate_stake` whose sender has no delegation fails: it changes nothing, and its sender has paid the fee.

The vectors hold delegations and what asks for their ends in one block, with what each one does or the rule that makes it fail, and the tables they leave. An operation that breaks several rules fails all the same: the vectors name the first one, in the order of the list, here and in the three parts that follow.

#### Proposals and votes

A `governance_propose` submits a proposal to one of the two tracks, and a `governance_vote` votes on one (section 9.5). A proposal that is submitted takes the bond of its track, `protocol_bond` or `treasury_bond`, from the balance of its sender, and enters the end of the list of its track: its identifier, its sender as `submitter`, its payload, `submitted_at` at the level of the block, the phase `submitted`, no vote, and its bond. A vote that succeeds is recorded as section 9.12 says. On the protocol track the first vote of a validator in a phase stands: the same vote again changes nothing, and another vote does not replace it and is recorded as a double vote, once for that validator and that phase, with the level of the block, not reported. On the treasury track the last vote of a validator replaces its first. The operation of such a transaction fails, and changes nothing else, unless all of the following hold:

- A `governance_propose` of the protocol track is sent by a validator.
- No proposal of its track, in the state, has its identifier.
- Its `params` do not hold an `i_min_ppm` above their `i_max_ppm`.
- Its `params` do not put the floor of the largest transaction above 100,000,000, with 0 for a value of the floor they do not hold.
- Its sender holds the bond of its track.
- A `governance_vote` is sent by a validator.
- It names a proposal of its `track`, in the state.
- A vote of that proposal is open: its `phase` is `exploration` or `adoption` on the protocol track, `voting` on the treasury track.

The first five rules are those of a `governance_propose`, the last three those of a `governance_vote`. Whoever holds the bond submits to the treasury track; only a validator submits to the protocol track, and only validators vote. A treasury proposal can ask for more than the treasury holds when it is submitted: what the treasury holds is read when a guardian releases the payment, and a release that does not find the sum fails (above). The third and the fourth rules read the `params` of the proposal alone. A proposal that names one of the two rates, or one of the two values of the floor, is submitted whatever the state holds for the other, and is rejected at the end of its second vote if its `params` would leave the rates crossed or the floor above its cap (above).

A vote that contradicts the first one of its validator is an operation that succeeds: it writes the double vote, which a `slash_equivocation` can report (section 9.17), and the first vote is the one that is counted. A further vote of that validator in that phase succeeds too, and changes nothing. The block of the level at which a vote ends applies its transactions before it counts the vote (step 2, then step 7): a vote sent at that level is counted. The block of the level at which a vote opens applies its transactions before it opens the vote: for them it is not open, and a vote sent at that level fails. The vectors hold proposals and votes in one block, with what each one does or the rule that makes it fail, and what they leave.

#### What an attestation does

An `attest` records a statement of its sender, with its `amount` as a bond, and a `revoke_attestation` revokes one (section 9.5). An attestation that is recorded takes its `amount`, which can be 0, from the balance of its sender, and enters `attestations` under its identifier: its sender as `issuer`, its `schema_id`, its `subject` and its `claim`, its `amount` as `bond`, `issued_at` at the level of the block, and `slashed` at `false`. A revocation that succeeds sets `revoked_at` to the level of the block. The bond does not return then: step 5 of the block of level `revoked_at` plus `attestation_unbonding_blocks` returns it, which is the block of the revocation itself when that period is 0. The operation of such a transaction fails, and changes nothing else, unless all of the following hold:

- The sender of an `attest` holds its `amount`.
- A `revoke_attestation` names an attestation of the state.
- Its sender is the issuer of that attestation.
- That attestation is not revoked.
- It is not slashed.

The first rule is that of an `attest`, the four others those of a `revoke_attestation`. The identifier of an attestation holds the nonce of its transaction (section 9.5): two attestations of one issuer never have the same identifier, and an issuer that states one thing twice has two attestations. An attestation that is slashed holds no bond and stays in the state (section 9.12): nothing is left to revoke, and its revocation fails. An attestation can be recorded and revoked in one block. The vectors hold attestations and revocations in one block, with what each one does or the rule that makes it fail, and what they leave.

#### What a contract does

An `originate` creates a contract, and a `call` calls one of its entry points (section 9.5). The language says what is its own: whether a code reads, what it declares, whether an execution succeeds and what storage it leaves ([skald-language.md](skald-language.md)). This part states everything around the language.

An origination that succeeds records the contract at the address made from the identifier of its transaction (note, section 4.1), with its code and a value for each field the code declares: the value `initial_storage` gives, or else 0, `false` or the empty text, as the type of the field says. What that address already holds stays there. A call that succeeds moves its `amount` from its sender to the contract, and the storage of the contract becomes the one the execution leaves. The operation of such a transaction fails, and changes nothing else, unless all of the following hold:

- The language accepts the `code` of an `originate`: the code reads, none of its statements is more than 64 levels deep, and its types are right.
- That code declares 256 fields at most, each under a `name`.
- Every name of `initial_storage` is a field the code declares.
- Every value of `initial_storage` is of the type of its field: an integer for `int`, `true` or `false` for `bool`, a text for `string`, an address of the network for `address`.
- `initial_storage` names every field of the type `address`.
- The invariants of the contract hold on its first storage.
- The `recipient` of a `call` is the address of a contract.
- The sender of a `call` holds its `amount`.
- `entry` is an entry point of that contract, and `params` names the parameters of that entry point, all of them and no other, each with a value of its type.
- The execution succeeds: no `require` refuses, no value leaves the type `value`, the execution stays within its 10,000 steps and its 64 levels, and the invariants hold on the storage it leaves.
- What it adds by itself to its contract is `contract_bytes_per_block` bytes at most, in what a contract weighs (section 9.18): for an origination, the contract it creates; for a call, its storage once it has run, less its storage before.

The first six rules are those of an `originate`, the four after them those of a `call`, and the last one is for both. The check of the invariants of an origination and the execution of a call are given four things: `sender`, the sender of the transaction; `amount`, the amount of the transaction, which is 0 for an origination; `self`, the address of the contract; and `balance`, what that address holds at that moment, the amount of the call included. An execution pays nobody: it leaves a storage, and nothing else. The amount of a call that fails does not move.

A field of the type `address` has no default: no address stands for nobody, and an origination names each one. A field stands in the storage under a `name` (section 9.2), and a `call` names an entry point and its parameters by a `name` too: 64 characters at most, which is also the most that the language reads of a name, wherever a code writes it. A code that writes a longer name does not read. Of the codes that the language reads, the second rule therefore refuses only those that declare more than 256 fields: each field of such a code already stands under a `name`. A view is not an entry point: a `call` that names one fails. No rule of structure version 1 reads `gas_limit`: an execution is bounded by the size of its code, by that of its values and by the number of its steps. The steps and the levels of an execution are counted by the language, on the tree it builds from the code: this section does not define that tree.

Neither the reference nor the Go program has an interpreter of the language. In the vectors, each origination and each call comes with what the language says of it: the fields a code declares, or that the language refuses it; whether its invariants hold; the parameters of an entry point, or that the contract has none of that name; the storage an execution leaves, or that it fails. Each also comes with what the check of the invariants or the execution is given, which both programs must have built themselves. A test of the repository puts the same questions to the interpreter of the node and finds the same answers. These vectors therefore hold everything around the language and nothing of the language itself: that two clients execute a contract the same way is for the tests of the language to show.

### 9.17 The arithmetic of a block

Three things in the steps of section 9.16 are computed: the reward of a block and who receives it, whether a vote passes, and what a slash takes. This section writes each of them as formulas on integers, so that two clients find the same numbers to the last mukrn. The pages [adaptive-issuance.md](adaptive-issuance.md), [governance.md](governance.md), [staking.md](staking.md) and [attestations.md](attestations.md) say the same rules in words, for a reader who wants to know what they do: where one of them and this section differ, this section holds.

- Every number is an integer, and no result on the way is cut to 64 bits.
- In a formula `*` is a product and `/` a division rounded down. Products and divisions are done from left to right, before sums and differences: `a * b / c` is the product of `a` and `b`, divided by `c`.

A client that keeps its amounts in 64 bits computes these formulas in wider integers: on a network of 100 million KRN, what is staked times 1,000,000 passes 2^63 before a tenth of the supply is staked, and the vectors hold supplies near 2^63 - 1. The rates of this section, a tenth for a commission, 30 parts in 100 for a slash, a quarter for a quorum, are not parameters: no proposal changes them.

#### The reward of a block

Step 4 of a block mints its reward, on the state as step 3 left it: its transactions are applied, and what matures at its level is done. The block of level 0 mints nothing: it is computed from the genesis.

- What is staked is the sum of the stakes of `validators` and of the amounts of `delegations`.
- `ratio` is `staked * 1000000 / total_supply`.
- The rate is `i_min_ppm` when `ratio` is `target_staking_ratio_ppm` or more.
- Otherwise `d` is `1000000 - ratio * 1000000 / target_staking_ratio_ppm`, `c` is `d * d * (3000000 - 2 * d) / 1000000000000`, and the rate is `i_min_ppm + (i_max_ppm - i_min_ppm) * c / 1000000`.
- The reward is `total_supply * rate / (1000000 * (31557600000 / target_block_time_ms))`, or what is left under 2^63 - 1 where it would take `total_supply` beyond that bound.
- The treasury receives `reward * treasury_share_ppm / 1000000`, and the proposer of the block the rest.
- `total_supply` goes up by the reward.

A delegation that is unbonding is not staked, and neither is a bond. The rate is a number of parts per million a year: it goes from `i_max_ppm`, when nothing is staked, down to `i_min_ppm` at the target, along a curve that is flat at both ends, and stays there above the target. A year is 31,557,600,000 milliseconds, 365.25 days, and the number of its blocks is rounded down before anything is divided by it. The bound comes first and the sharing second: what the treasury and the proposer share is what the block mints, never the reward it would have minted. Nothing is lost to rounding, since the proposer receives what the treasury does not, and a reward of 0 writes nothing.

The proposer is the only validator a block rewards. A block does not say who signed the block before it: its certificate is not under its hash (section 9.7), so nothing in a state tells a validator that endorses from one that is absent, and the proposer alone is known to have done its part. The fees of the transactions of a block go to its proposer too, and are not shared (section 9.16).

#### The share of the delegators

What the proposer receives of a reward, `received`, is shared with the addresses that have a delegation to it at that moment.

- The proposer keeps a commission, `received / 10`, of what it receives.
- Each address that has a delegation to the proposer receives `(received - commission) * amount / backing`: `amount` is the amount of its delegation, and `backing` the stake of the proposer plus the amounts of all the delegations to it.
- The proposer keeps what those addresses do not receive.

A share enters the balance of its address, like what the proposer keeps: nothing is added to a stake or to a delegation. A share of 0 writes nothing. A delegation that is unbonding receives nothing, and a delegation is counted here from the block that bonds it until it stops weighing, whatever its validator weighs in `consensus_set`. The commission is the same for every validator, and no table of the state holds a rate.

#### Whether a vote passes

Step 7 of a block counts a vote at the level at which it ends, with the weights the state holds at that step.

- The weight of a validator is its weight in `consensus_set` on the protocol track, and the square root of that weight, rounded down, on the treasury track.
- `yes` is the sum of the weights of the validators whose vote is `yes`, `no` that of those whose vote is `no`, and `total` that of all the validators. An `abstain` adds to neither.
- A vote reaches its quorum when `4 * (yes + no)` is `total` or more.
- A vote of the protocol track passes when it reaches its quorum and `5 * yes` is `4 * (yes + no)` or more.
- A vote of the treasury track passes when it reaches its quorum and `2 * yes` is more than `yes + no`.

The weights are those of the snapshot (section 9.12): the consensus and a vote count a validator for the same weight. What is delegated to a validator weighs in no vote before a snapshot has counted it, and a slash that bites or a delegation that stops weighing lowers a weight at once. The block of a boundary counts its votes before it takes the snapshot again (steps 7 and 9). Both votes of a protocol proposal are counted this way, each when it ends, and the vote of a validator that voted two ways is its first one (section 9.12).

The quorum is a quarter of all the weights, voted `yes` or `no`. An abstention is recorded, and counts neither for the quorum nor for the majority; a vote in which nobody says `yes` or `no` fails. The protocol track asks for four fifths of what was voted, and the treasury track for more than half: a tie fails. Nothing is divided, so nothing is rounded: the comparisons are those of the products above. The square root is that of integers, the largest integer whose square is not above the weight: 3,037,000,499 for 2^63 - 1.

#### What a slash takes

Three kinds of transactions report an offence (section 9.5). Each one is charged like any other transaction, and its operation succeeds, or fails and changes nothing else. A report against a validator succeeds by recording a slash that waits; one of two attestations slashes at once, since it touches no weight.

- A `slash_equivocation` reports its `equivocator` for an offence of the level of its double vote, the first one of `double_votes` that is not reported and whose level plus `report_window_blocks` is not below the level of the block, and marks that double vote `reported`.
- A `slash_consensus_equivocation` reports the validator of its two votes for an offence of their level, and adds the slashed vote to `consensus_slashes`.
- Each of the two adds a pending slash at the end of `pending_slashes`: the validator, the level of the offence, the sender of the transaction as its `reporter`, and `due`, the boundary of the level of the block. It takes nothing and pays nothing.
- When it is the 63rd or the 64th of its validator, it holds `ended_from` too: the level of the block less `report_window_blocks`, or 0 where that is less than 0.
- A slash of a validator for an offence of level `L`, when it bites, takes `stake * 30 / 100` from its stake: a tenth of that, rounded down, goes to its `reporter`, and the rest is burned.
- It takes `amount * 30 / 100` from every tranche bonded at level `L` or before, in each delegation to that validator, and in each delegation to it that is unbonding and stopped weighing at level `L` or after. What it takes from a tranche is burned, and the `amount` of the delegation goes down by it.
- When it holds `ended_from`, it takes as much from two sets of tranches more, whatever their level: in each delegation to that validator that stands, those that the last snapshot counted; and in each delegation to it that is unbonding and stopped weighing at the level `ended_from` or after, those that weighed until it did.
- The weight of that validator in `consensus_set` goes down by what is taken from its stake and from the tranches that the last snapshot counted, in the delegations to it that are not unbonding.
- A `slash_attestation_equivocation` takes `bond * 30 / 100` from the larger of the bonds of its two attestations: a tenth of that, rounded down, goes to the sender of the transaction, and the rest is burned.
- What is left of the two bonds returns to their issuer: both bonds become 0, and both attestations become `slashed`.
- `total_supply` goes down by what is burned, and nothing of a slash goes to the treasury.

A stake is 1 mukrn at least after a slash, and so is a tranche: 30 parts in 100, rounded down, never take the whole. Each tranche is rounded on its own. A validator that is slashed again loses 30 parts in 100 of what the slash before left, and one offence is punished once: the double vote is marked, and the slashed vote is kept, from the block that holds the report. A tranche that a slash reaches in two ways gives its share once. A tranche bonded after the offence did not back it and is not touched, and neither is a delegation that stopped weighing before it, but by a slash that holds `ended_from` (section 9.12). When such a slash bites, the last snapshot is still the one of the boundary before. What a reporter receives enters its balance when the slash bites, a tenth of what the slash takes then, and never before; whoever it is: the validator that is slashed, or the issuer of the two attestations. Until its slash bites, a validator that was reported keeps its stake, its weight and its votes: `pending_slashes` says in the state that it was reported, for an offence of which level, and when the slash bites. Both attestations stay in the state, slashed (section 9.12).

#### Reporting an offence

The operation of such a transaction fails, and changes nothing else, unless all of the following hold:

- A `slash_equivocation` names a proposal of the protocol track on which its `equivocator` has a double vote that is not reported.
- The two votes of a `slash_consensus_equivocation` are of one validator, of one kind, of one level and of one round, and for two blocks.
- Their validator is a validator of the state.
- Their level is not above the level of the block.
- The level of the offence plus `report_window_blocks` is not below the level of the block.
- No slashed vote of the state is of that validator, kind, level and round.
- A `slash_attestation_equivocation` names two attestations of the state, and not one of them twice.
- They are of one issuer, under one `schema_id` and about one `subject`, and their claims differ: their canonical JSON is not the same.
- Neither of them is slashed.
- Neither was revoked before the other was issued.
- The level at which the slash of a validator is due, the boundary of the level of the block, is not above 2^63 - 1.
- The validator that is reported has fewer than 64 pending slashes.
- The slash takes something: 1 mukrn at least, from a stake, a tranche or a bond, as they are when the operation is applied.

The first rule is that of a `slash_equivocation`, the five after it are those of a `slash_consensus_equivocation`, the fourth of these five, on the age of the offence, that of a `slash_equivocation` too, the four after them those of a `slash_attestation_equivocation`, the two before the last those of the two kinds that report a validator, and the last one that of all three. An operation that breaks several rules fails all the same: the vectors name the first one, in the order of the list. The two votes of a `slash_consensus_equivocation` are signed, each with the key the registry held for their validator at their level (note, section 6.1): the key of that level, and not the one a rotation has recorded since. A report whose votes are not signed that way fails, like one that breaks a rule of the list. `kern/transition.py` names that rule `votes_not_signed`, and looks at it after the five rules of a `slash_consensus_equivocation` and before the last three rules of the list: a report that breaks one of those five fails for that one, whatever its signatures. A schema verifies no signature, so the vectors of the schemas hold no such report: the vectors whose signatures are real hold that rule, in whole blocks (section 9.11).

Two votes of level `L` are reported in the block of level `L` plus `report_window_blocks` at the latest, which is the block that takes their slashed vote out of the state (section 9.16). A double vote on a proposal is reported for as long: a `slash_equivocation` names no phase, and one that finds two double votes that are not reported reports the first one it still can, so that an old double vote never hides the other. Two claims differ when their canonical JSON does: `true` and 1 are two claims, and the same members written in another order are one. An attestation revoked at the very level at which the other was issued stood at that level, and the two are a contradiction. A report whose slash would take nothing fails, and so does one against a validator that has 64 pending slashes: nothing is marked, nothing waits, and the offence can be reported again. A validator that has 64 pending slashes has no place left, whoever filled them: an offence of it that happened waits for a place as long as its window is open, and cannot be reported after that. Once the block of an offence is over, what answers for it only goes down: a slash that would take nothing when it is reported then would take nothing later. A slash that would hold `ended_from` is looked at with all that it reaches: the last snapshot before it bites is that of the boundary before `due`, and what it will count is known at the report, since it counts no tranche bonded there or later.

### 9.18 A whole block

The vectors of the sections before hold each rule on a part of a state. Those of this section apply whole blocks to whole states: the nine steps of section 9.16 in their order, on a state of section 9.12, with the arithmetic of section 9.17. A block is valid only if the rules of section 9.16 hold and the four following do:

- The `level` of its header is the `level` of the state plus 1.
- It holds `creations_per_block` transactions of the kind `originate` at most, and `calls_per_block` of the kind `call` at most.
- It adds `contract_bytes_per_block` bytes to the contracts of the state at most: what they weigh once its transactions are applied, less what they weighed before it. A contract weighs the bytes of the canonical JSON of its entry in `contracts`, its `code` and its `storage`.
- The `state_root` of its header is the root of the state the block leads to, computed by the function that state names.

A block that breaks several rules is named by the first one, in this order: its level; the size of its transactions, added up; the number of its creations, then of its calls; then its transactions one by one, in the order of the block, each looked at on the state as the ones before it left it (section 9.16); then what it adds to the contracts, and the root. The order says which rule is named, not what is refused: a client that looks at them in another order refuses the same blocks.

The state a block leads to keeps every rule of section 9.12, the one that ties `total_supply` to its tables among them: what a block mints and what it burns is in that sum, and nowhere else. When a block activates a proposal that changes `state_root_function`, the root of its header is computed by the new function: a header commits to the state as the nine steps leave it, and that state names its function.

Each vector gives a state, a block, and the state the block leads to: the members that leave the state and the values put in place, the root of that state, and the pin of its encoding; or the rule that makes the block invalid. The vectors hold an empty block on a first state; the block of a level at which every step has something to do, and the block after it, whose reward reads the parameters the first one activated; a block that changes the function of the state root, and the same block under the root of the old function, which is invalid; reports of offences in the block of a proposer they name; a block in which slashes bite and a delegation stops weighing, and in which a report finds no place for one more slash; a block in which two slashes bite, each on a delegation that it held past its `release_at`, and in which both return; a block in which a slash that holds `ended_from` takes from a delegation bonded after its offence and from one that had stopped weighing before it; a block in which a slash bites and a delegation stops weighing right before it counts a vote and takes a snapshot; transactions of guardians; a supply 100 mukrn under the end of its range, on a first state and in a block that burns before it mints; blocks that are invalid, two of them for one creation or one call more than the constants of their state allow, next to a block at those bounds, and two for a byte more in its contracts, next to blocks at that bound, in one of which the sum goes past it on the way, and blocks whose creation or whose call adds more by itself, and fails; two blocks that are too large and break another rule too, one by the number of its calls and one by the nonces of its transactions, each named by its size; and a chain of eight blocks from a first state whose periods are a few blocks long. That chain holds ten kinds of transactions: the eight whose operation section 9.16 states in its last four parts, a `release_payment` and a `slash_equivocation`. In it accounts send their first transaction with their key, a delegation is made, weighs from a snapshot and stops weighing, a proposal of each track goes from its submission to its end, a vote is sent at the last level of its phase, a vote contradicts another, is reported, and the slash bites at the next boundary, an attestation is recorded and revoked and its bond returns, a contract is created and called, and the first transaction of a guardian releases a payment. Five blocks that a key makes invalid follow, one for each of the five rules of the key a first transaction carries (section 9.16), and then the last of them on a state that makes it valid. Five blocks hold a `rotate_key`: seven rotations in one block, three of which fail, and the block after it, in which an address rotates again; the first transaction of an account that is a `rotate_key`; and a rotation and a first transaction that name the same key, in one order, which makes the block invalid, and in the other, in which the rotation fails. Seven blocks follow on the first state of that chain with every constant at the lowest value of its range (section 9.12): periods and phases of one block, an epoch of one block, a period of the weights of two and a delegation held for three, a bond of an attestation that is held no block at all, and no bond for a proposal. In them the bond of an attestation returns in the block of its revocation, a delegation weighs from the boundary that follows the block that makes it, stops weighing at the one that follows the block that asks for its end and returns three levels later, with what a slash left of it, each vote is open at one level, two guardians release a payment at the one level at which they can, and a slashed vote is recorded and forgotten by one block: the same report finds it later in that block, and at the next level the offence is too old.

The blocks of these vectors hold every kind of transaction. Where a block creates or calls a contract, its vector carries what the language says of it (section 9.16). Like every vector of the schemas they verify no signature, and they do not check what the consensus checks of a block: its parent, and that its proposer is the one the draw names. Nor do they read its moment, whose rule has vectors of its own (section 9.7). Their proposer is a validator.

### 9.19 What is hashed outside blocks

Four objects have a hash domain in the note (its section 4.1) and stand neither in a block nor in the state: a rollup batch, a forced inclusion request, a state of the Mini-EVM and a verifier key. The note names their fields and gives one vector for each. This chapter gives each field its type and its bounds, so that two clients accept the same objects before they hash them.

It states forms and hashes, and nothing of what a rollup does with them. How a batch is posted, the challenge window, the bisection of a dispute, what happens when a request passes its deadline and withdrawals are not rules of structure version 1: no operation of a rollup is one of the fifteen kinds of transactions (section 9.5), and no rule of chapter 2 reads one of these objects.

What section 9.2 says of every object holds for these four: canonical JSON, exactly the members of the table, none of them `null`, no default value. None nests deeper than three levels. A rollup keeps more about a batch or a request than these tables hold, where it stands for instance: that is not part of the object, and is neither hashed nor signed.

### 9.20 Rollup batches

A batch commits a rollup to a state: the state before, the state after, and the transactions that lead from one to the other, named by their hashes.

#### Rollup batch

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `rollup_id` | `rollup` | required | The rollup the batch belongs to |
| `batch_index` | integer, 0 to 2^63 - 1 | required | Its number in that rollup, from 0 |
| `parent_state_root` | `hash` | required | The state of the rollup before the batch |
| `state_root` | `hash` | required | Its state after the batch |
| `tx_hashes` | list of 0 to 1,024 `hash` | required | The transactions of the batch, in their order |
| `tx_data_hash` | `hash` | required | `H("kern.rollup.program", ...)` of the program the batch executed (note, section 4.1) |
| `timestamp` | `time` | required | The moment the sequencer gives the batch |
| `sequencer` | `address` | required | The address of the sequencer |
| `signature` | `signature` | required | The signature of the sequencer |

The hash of a batch is `H("kern.batch", ...)` of the canonical JSON of the batch without its `signature`, and that text is what the sequencer signs, in the context `kern.batch` (note, sections 4.1 and 6.2). The key is the one the registry holds for `sequencer` (section 9.14): a batch carries no key. Like every schema, this one verifies no signature.

The protocol does not read the transactions of a rollup. `tx_hashes` keeps their order and the schema says nothing more of them, and `tx_data_hash` is a hash the schema does not compute again: the program is not in the batch.

### 9.21 Forced inclusion requests

A request asks a rollup to take a transaction that its sequencer leaves out. It is posted on the chain, and the sequencer has a number of blocks to include it.

#### Inclusion request

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `rollup_id` | `rollup` | required | The rollup the transaction is for |
| `sender` | `address` | required | Who posts the request |
| `l2_tx_payload` | `bytes`, 1 to 32,768 | required | The transaction, as the rollup encodes it |
| `posted_at_l1_level` | `level` | required | The level of the block that holds the request |
| `posted_at_l1_timestamp` | `time` | required | The moment of that block |
| `deadline_blocks` | `period` | required | How many blocks the sequencer has |

- The level of the deadline, `posted_at_l1_level` plus `deadline_blocks`, is at most 2^63 - 1.

The hash of a request is `H("kern.mailbox", ...)` of its canonical JSON (note, section 4.1). A request carries at least one byte, and states its delay: the 21,600 blocks the devnet takes when a request says nothing are a value like another.

### 9.22 States of the Mini-EVM

The Mini-EVM is the machine of the fraud proofs of a rollup (note, section 8). A dispute over a batch ends on one instruction: the state before it, on which both sides agree, is given whole, and its hash is what both had committed to. That state is this object.

#### Mini-EVM state

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `pc` | integer, 0 to 2^63 - 1 | required | The position of the next instruction in the program |
| `stack` | list of 0 to 1,024 `word` | required | The stack, its top last |
| `memory` | `bytes`, 0 to 1,048,576, a multiple of 32 | required | The memory, which grows by words of 32 bytes |
| `gas` | `gas` | required | The gas that is left |
| `halted` | `true` or `false` | required | Whether the machine has stopped |
| `output` | `bytes`, 0 to 1,048,576 | required | What the program handed back when it stopped |
| `reverted` | `true` or `false` | required | Whether it stopped on a failure |
| `storage` | map of `word` to `word`, 0 to 16,384 entries | required | For each slot that holds something, what it holds |
| `context` | `Mini-EVM context` | required | What the execution was given |

- A state that is `reverted` is `halted`.
- `output` is empty unless the state is `halted`.
- No slot of `storage` holds `"0"`.

#### Mini-EVM context

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `address` | `word`, 0 to 2^160 - 1 | required | The contract that runs |
| `caller` | `word`, 0 to 2^160 - 1 | required | The address that called it |
| `value` | `word` | required | What the call carries |
| `calldata` | `bytes`, 0 to 1,048,576 | required | The data of the call |
| `block_number` | `level` | required | The level the execution is given |
| `block_timestamp` | `time` | required | The moment it is given |

The hash of a state is `H("kern.evm", ...)` of its canonical JSON (note, section 4.1). An address inside the machine is a number below 2^160, written like a word (note, section 4.2): it is not an `address` of the network.

A slot that would hold 0 is not kept, so that one storage has one text, and a state that failed has stopped. The sizes are the ones the machine applies (section 2.9): an instruction that would take the stack, the memory or the storage beyond them halts instead. The program is not in the state: a batch names it by `tx_data_hash`.

### 9.23 Verifier keys

A verifier key is what the verifier of Groth16 proofs holds for one circuit: four points, and one point more than the circuit has public inputs.

#### Verifier key

| Field | Type | Presence | Meaning |
|---|---|---|---|
| `alpha1` | list of 2 `field element` | required | A point of the first group: its two coordinates |
| `beta2` | list of 2 lists of 2 `field element` | required | A point of the second group: two pairs of coordinates |
| `gamma2` | list of 2 lists of 2 `field element` | required | A point of the second group |
| `delta2` | list of 2 lists of 2 `field element` | required | A point of the second group |
| `ic` | list of 1 to 257 lists of 2 `field element` | required | Points of the first group, one more than the public inputs |

The identifier of a key is `H("kern.zk_claims.vk", ...)` of its canonical JSON (note, section 4.1). The schema checks the form and the range of each coordinate. Whether a point is on the curve, and in the right subgroup, is checked where a proof is verified, as a signature is: a schema verifies neither.

---

## Reference

- [`tokenomics.md`](tokenomics.md) — economic spec
- [`governance.md`](governance.md) — governance process spec
- [`staking.md`](staking.md) — staking and delegation spec
- [`multi-frame-evm.md`](multi-frame-evm.md) — calls, creations and precompiles of the Mini-EVM
- [`architecture.md`](architecture.md) — overall component layout
