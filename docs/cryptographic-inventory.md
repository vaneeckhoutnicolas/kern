# Cryptographic inventory and post-quantum plan

This page lists every cryptographic primitive Kern uses, where the code uses it, and what a large quantum computer would do to it. It then sets out the plan to give the first network beyond the devnet post-quantum signatures from its genesis, and what that plan would cost.

The inventory is checked against the code by [`tests/test_crypto_inventory.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/test_crypto_inventory.py): a hash domain, a library or a signature size that changes in the code without changing here fails the test suite.

> **Status.** No part of Kern is post-quantum today. Every signature the chain makes or checks is Ed25519 and the proof verifier uses the BN254 pairing curve; a large enough quantum computer would break both. Sections 3 and 4 describe a plan. Its signature mechanism and the functions of its profile are written and tested in two modules that the node does not use (section 1.7). Nothing of the plan is in the node.

## 1. What Kern uses today

### 1.1 Signatures

One scheme signs everything: **Ed25519** ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)), through PyNaCl, which wraps libsodium. Public keys are 32 bytes and signatures are 64 bytes.

| What is signed | By whom | Checked in |
|---|---|---|
| Transactions of every kind (transfers, contracts, governance, staking, attestations, slashing evidence) | The sender | `Transaction.verify_signature`, `kern/transaction.py` |
| Block headers | The proposer | `BlockHeader.verify_signature`, `kern/block.py` |
| Consensus messages (proposal, pre-endorsement, endorsement) and the quorum certificates made of them | Validators | `ConsensusMessage.verify_signature` and `QuorumCertificate.verify`, `kern/bft.py` |
| Rollup batches | The sequencer of the rollup | `Batch.verify_signature`, `kern/rollup.py` |
| Any message a contract submits to precompile 0x01 | Whoever signed it | `_precompile_ecrecover`, `kern/evm/frames.py` |

All of them go through `kern.crypto.verify` in [`kern/crypto.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/crypto.py), except the precompile, which calls PyNaCl directly in [`kern/evm/frames.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/evm/frames.py). These two files are the only places where the node verifies a signature.

**Keys.** A key pair is derived from a 32-byte seed (`KernKeypair.from_seed`), as RFC 8032 specifies. Seeds come from the generator of the operating system (`os.urandom` in `KernKeypair.generate`, `secrets.token_bytes` in the wallet). A key file is a JSON document that holds the seed in hexadecimal, unencrypted; the wallet restricts the file to its owner where the operating system allows it. There is no support for hardware security modules.

**Which keys are public.** Validator keys are in the chain state. Every transaction carries the public key of its sender, every block header that of its proposer, every consensus message that of its validator, and a rollup registers that of its sequencer. An account that has only received funds exposes the 160-bit hash of its key, not the key.

**No rotation.** The state holds a balance and a nonce per address, and no key. An address is bound to one key for as long as it exists.

### 1.2 Hash functions

In-protocol hashing is **BLAKE2b** ([RFC 7693](https://www.rfc-editor.org/rfc/rfc7693)) from the `hashlib` module of Python, with a different key for each use, so that a hash computed for one purpose can never be taken for another. The table is complete: the test compares it with every keyed call in `kern/`.

| Key | Output | What it identifies | Computed by |
|---|---|---|---|
| `kern.block` | 256 bits | A block header: chain links, and the block a vote refers to | `block_hash`, `kern/crypto.py` |
| `kern.tx` | 256 bits | A transaction | `tx_hash`, `kern/crypto.py` |
| `kern.merkle` | 256 bits | The transactions of a block (Merkle root in the header) | `merkle_root`, `kern/block.py` |
| `kern.state` | 256 bits | The state, in `json` mode | `state_root_hex`, `kern/chain.py` |
| `kern.trie.leaf` | 256 bits | A leaf of the state trie | `kern/trie.py` |
| `kern.trie.branch` | 256 bits | A branch of the state trie | `kern/trie.py` |
| `kern.trie.key` | 256 bits | The position of an address in the state trie | `address_to_key`, `kern/trie.py` |
| `kern.storage` | 256 bits | The storage of a contract, inside its trie leaf | `trie_from_state`, `kern/trie.py` |
| `kern.code` | 256 bits | The code of a contract, inside its trie leaf | `trie_from_state`, `kern/trie.py` |
| `kern.addr` | 160 bits | An account (hash of its public key) or a contract (hash of the transaction that originated it); also what precompile 0x01 returns for the key it verified | `address_from_pubkey`, `kern/crypto.py`; `derive_contract_address`, `kern/chain.py`; `_precompile_ecrecover`, `kern/evm/frames.py` |
| `kern.batch` | 256 bits | A rollup batch | `Batch.hash`, `kern/rollup.py` |
| `kern.rollup.program` | 256 bits | The program a rollup batch executed | `program_hash`, `kern/rollup.py` |
| `kern.mailbox` | 256 bits | A forced inclusion request | `kern/forced_inclusion.py` |
| `kern.gov.id` | 128 bits | A governance proposal | `proposal_id`, `kern/governance.py` |
| `kern.attestation.id` | 128 bits | An attestation | `derive_attestation_id`, `kern/attestation.py` |
| `kern.zk_claims.vk` | 128 bits | A Groth16 verifier key; it ties a claim to the key that checks it | `derive_verifier_key_hash`, `kern/zk_claims.py` |
| `kern.evm` | 256 bits | A state of the Mini-EVM, for fraud proofs | `commitment`, `kern/evm/vm.py` |
| `kern.evm.create` | 160 bits | A contract created by `CREATE` in the Mini-EVM | `derive_create_address`, `kern/evm/frames.py` |
| `kern.evm.create2` | 160 bits | A contract created by `CREATE2` in the Mini-EVM | `derive_create2_address`, `kern/evm/frames.py` |
| `kern.evm.code` | 256 bits | The creation code hashed into a `CREATE2` address | `derive_create2_address`, `kern/evm/frames.py` |

BLAKE2b is used three more times without a key:

- the 4-byte checksum of base58check, which catches typing errors and protects nothing;
- the proposer draw, `select_proposer` in `kern/consensus.py`, which hashes the parent block hash and the round to 64 bits and picks a validator in proportion to its stake. The draw is public and deterministic by design. It is not a verifiable random function;
- the placeholder at precompile 0x09, described below.

The Mini-EVM of the rollup framework offers three other hash functions to contracts. The `SHA3` opcode computes SHA3-256 (FIPS 202). This is not the Keccak-256 of Ethereum, which pads its input differently and gives other digests. Precompile 0x02 is SHA-256. Precompile 0x03 is RIPEMD-160, taken from `hashlib` when OpenSSL provides it and from a portable implementation otherwise. Precompile 0x09 is a placeholder: it returns the 512-bit BLAKE2b hash of its input, not the F compression function of EIP-152.

### 1.3 Pairing curve

**BN254** (alt_bn128), through py_ecc, a library written in Python. It serves two purposes: precompiles 0x06 to 0x08 of the Mini-EVM (point addition, scalar multiplication, pairing check) in `kern/evm/bn254.py`, and the Groth16 verifier of zero-knowledge claims in `kern/zk_claims.py`. Kern verifies proofs. It ships no circuit, no trusted setup and no prover.

BN254 is not counted at the level of the rest of the cryptography of Kern. Its name says 254 bits; since the number field sieve of Kim and Barbulescu (2016), its security is estimated at about 100 bits, against a classical adversary already. No block verifies a proof: nothing that a chain decides rests on it, and nothing should, until a proof system built on hash functions replaces it.

### 1.4 Transport and storage

Kern encrypts nothing. Peer to peer messages are length-prefixed JSON over TCP, without encryption and without authentication of the peer; what protects a message is the signature it carries. The RPC interface is plain HTTP and listens on 127.0.0.1 unless told otherwise. The chain database and the signing journal are plain files. All protocol data is public, so there is no traffic that someone could record today in order to decrypt it later.

### 1.5 Libraries

| Library | Used for | Imported by |
|---|---|---|
| PyNaCl (libsodium) | Ed25519 | `kern/crypto.py`, `kern/evm/frames.py`; `kern/composite.py` (section 1.7) |
| py_ecc | BN254 | `kern/evm/bn254.py`, `kern/zk_claims.py` |
| `cryptography` (OpenSSL) | ML-DSA-65 (FIPS 204), ECDSA on P-384 (FIPS 186-5) | `kern/composite.py` (section 1.7) |
| `hashlib` (Python standard library) | BLAKE2b, SHA-256, SHA3-256, RIPEMD-160; SHA-512, SHA3-384 and SHAKE256 in three modules of section 1.7 | The modules listed in 1.2; `kern/composite.py`, `kern/keys.py`, `kern/slhdsa.py` |
| `hmac` (Python standard library) | HMAC with SHA-512, for the key derivation of section 1.7; a comparison of byte strings | `kern/keys.py`; `kern/slhdsa.py` |
| `random` (Python standard library) | Seeded generators of the fuzzing harness, never keys or consensus | `kern/fuzzing.py` |

No other cryptographic library is imported by `kern` or `kern_explorer`, and `pyproject.toml` declares no other.

### 1.6 Outside the protocol

Commits and release tags are signed with an SSH key of type Ed25519 ([release-tagging.md](release-tagging.md)). Git names its objects with SHA-1, and the Software Heritage identifiers of a release are those names. These protect the distribution of the code, not the chain, and they will follow what Git and its hosting offer.

### 1.7 Written, and not used by the node

Five modules of the release in preparation are in the repository. Nothing in the node, the wallet, the explorer or the scripts imports them, and a test keeps it so: every signature the chain checks is still Ed25519, and every hash of the protocol is still BLAKE2b.

- [`kern/composite.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/composite.py) is the signature mechanism of RFC 10073 for one combination, ML-DSA-65 with ECDSA on the curve P-384. A signature is valid only if both components are, and the module gives no access to a component key. Both come from the `cryptography` package, over OpenSSL: ML-DSA is in that package from version 48, and `pyproject.toml` allows no earlier version. ECDSA is verified under the one rule that the profile fixes for it ([hybrid-signatures.md](hybrid-signatures.md), section 2.6): the module makes the checks of the rule itself, then asks the library for the equation. It signs with a nonce the library draws, writes the low s, and verifies every signature before it returns it. Both components sign a message representative that holds the SHA-512 of the message. The module also holds the rule for Ed25519, which precompile 0x01 is to apply (section 2.5 of the same note); Ed25519 comes from PyNaCl.
- [`kern/keys.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/keys.py) holds the functions of the profile: one hash function, SHA3-384 over a domain name, the network identifier and the data, with the 27 domains of the profile; canonical JSON; Merkle trees; the derivation of keys for one network, HKDF built on HMAC with SHA-512; signing contexts; the text forms of keys and signatures; addresses. Since the seventh version of the profile it also builds the backup key of an identity, a public key of SLH-DSA-SHAKE-192s derived from the same seed, which the address of an account commits to; nothing signs with that key in this module.
- [`kern/schemas.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/schemas.py) holds the schemas of structure version 1 for what is signed and what travels ([api-stability.md](api-stability.md), sections 9.2 to 9.8): transactions, consensus messages, certificates, headers, blocks and frames; and for what is hashed outside blocks (sections 9.19 to 9.23): rollup batches, forced inclusion requests, states of the Mini-EVM and verifier keys. It says whether a value is an object of its schema, and computes what the profile derives from it: what is signed, identifiers, the hash of a block and its two roots, the hashes of a batch, of a forced inclusion request, of a state of the Mini-EVM and of the program of a batch, the identifier of a verifier key, the hash of a creation code, and the three addresses the Mini-EVM derives. It does no cryptography of its own: it calls the functions of `kern/keys.py`, and verifies a signature only with a key it is given.
- [`kern/state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py) holds the state of structure version 1 ([api-stability.md](api-stability.md), sections 9.12 to 9.15): what a state is and the rules that tie its tables together, the accounts of the state trie, the key registry, the genesis and the block of level 0. It says whether a value is a state, an account or a genesis, and computes the root of a state by the function the state names ([hybrid-signatures.md](hybrid-signatures.md), section 4.6). It changes no state, and it does no cryptography of its own: it calls the hash function of `kern/keys.py`.
- [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py) holds what a block does to that state ([api-stability.md](api-stability.md), sections 9.16 to 9.18): what a block charges, the keys a first transaction carries and those a rotation records, what each kind of transaction does, the arithmetic of a block and its eight steps, and the rule on the moment of a block (section 9.7 of the same page). It takes a state and a block and gives the state the block leads to, or the rule that makes the block invalid, and changes neither of the two. It does no cryptography of its own: it verifies the signatures of a block with the functions of `kern/schemas.py`, each with the key that the registry of `kern/state.py` gives for its level. For a contract it asks the interpreter of the node, `kern/skald`, what the language says.

A sixth module is written as well, and the node does not use it either: `kern/keys.py` alone imports it, to build the backup key of an identity. [`kern/slhdsa.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/slhdsa.py) is the stateless hash-based signature of FIPS 205, SLH-DSA, for two of its parameter sets, SLH-DSA-SHAKE-192s and SLH-DSA-SHAKE-192f: the key generation, the signature and the verification of the standard in its pure mode, with a context, and the internal functions under them. It has no other parameter set, and not the pre-hash mode. A public key is 48 bytes; a signature is 16,224 bytes with the first set and 35,664 bytes with the second. The module is written in Python over the SHAKE256 of `hashlib`, and imports nothing else but `hmac`, to compare byte strings. It draws no randomness and derives no key: a caller gives the three seeds of a key pair, and the randomness of a signature when it wants one. Its function `sign` computes a signature twice and verifies the result before it returns it: when the two computations differ, or when the result does not verify, it returns no signature. Written in Python, it is not constant time.

**What the library answers is checked.** The rule for Ed25519 relies on libsodium for two things: whether a public key is a point of the subgroup of prime order, and the verification equation. Before the correction published as CVE-2025-69277, libsodium took some points outside that subgroup for valid ones. PyNaCl ships the corrected library from version 1.6.2, and `pyproject.toml` allows no earlier version; but PyNaCl can also be built over the libsodium of the system, whatever its age. And a library may verify after multiplication by the cofactor, which accepts signatures the rule refuses. When it is imported, `kern/composite.py` asks libsodium four questions whose answers are known, and refuses to load if one answer is not the expected one. It asks the `cryptography` package questions too: the public key of a known scalar, the signature of a known message with the nonce of RFC 6979, which is the one known answer a signature can have, two signatures of one message that must have two nonces, and the verdicts on a signature and on another message.

**What holds them.** The official test vectors of RFC 10073, of NIST for ML-DSA and of Project Wycheproof for ML-DSA-65, ECDSA on P-384 with SHA-384, and Ed25519 are kept whole under [`tests/vectors`](https://github.com/vaneeckhoutnicolas/kern/tree/main/tests/vectors), each file with its origin and its SHA-256, next to the reference vectors of the profile. The Python tests run all of them, and a program written with the Go standard library runs the same files and must reach the same verdicts; the continuous integration runs both on every pull request. A workflow compares the official files with their repositories every month. The official files of NIST for SLH-DSA hold twelve parameter sets and weigh 69 megabytes together: `tests/vectors` keeps the test groups of the two sets of `kern/slhdsa.py`, as NIST writes them, in three extracts, each with the SHA-256 of the official file it is drawn from and the program that draws it. The Python tests run every key, every signature and every verdict of these groups. The Go program runs their twenty keys, with a key generation written with its standard library, which has no SLH-DSA; it does not sign or verify with it. The monthly workflow compares these three official files with their repository as well. The schemas have vectors of their own in the same directory and a reference written apart, and the tests compare `kern/schemas.py` and `kern/state.py` with both ([api-stability.md](api-stability.md), section 9.11). They compare `kern/transition.py` with them too: on every family of those vectors, and on blocks drawn at random, the module and the reference reach the same state or name the same rule.

## 2. What a quantum computer would change

Two algorithms matter. Shor's algorithm computes discrete logarithms: it recovers an elliptic curve private key from its public key. Grover's algorithm speeds up exhaustive search: finding a preimage of an n-bit hash takes about 2^(n/2) evaluations instead of 2^n. For collisions, the generic quantum bound is about 2^(n/3) evaluations instead of 2^(n/2) (Brassard, Høyer and Tapp). That bound assumes a quantum memory as large as the search and is not the estimate of a practical attack. It is still the figure a conservative design is sized against: the French agency ANSSI asks for hash functions at the level of SHA2-384 in this transition.

| Primitive | Security today | Against a large quantum computer | What it means for Kern |
|---|---|---|---|
| Ed25519 | About 128 bits | Broken by Shor's algorithm | Whoever knows a public key can sign for it: spend from any account that has sent a transaction, vote and build quorum certificates as a validator, forge the two conflicting votes that get an honest validator slashed, and sign another history from genesis for a node that has no trusted checkpoint. |
| BN254 pairings (Groth16) | Commonly estimated near 100 bits, below the rest of the cryptography of Kern (section 1.3) | Broken by Shor's algorithm | Proofs of false statements can be made from a verifier key alone. Proofs already published still reveal nothing: the zero-knowledge property of Groth16 needs no hardness assumption. |
| BLAKE2b, 256 bits | 256 bits for a preimage, 128 bits for a collision | About 2^128 for a preimage; about 2^85 for a collision, in theory | Preimages hold. For collisions it becomes the thinnest margin of the protocol once signatures are hybrid: every hash of the protocol moves to 384 bits (section 3). |
| BLAKE2b, 160 bits | 160 bits for a preimage, 80 bits for a collision | About 2^80 for a preimage; about 2^53 for a collision, in theory | A thin margin for what identifies an account. Addresses move to 384 bits. |
| BLAKE2b, 128 bits | 128 bits for a preimage, 64 bits for a collision | About 2^64 for a preimage; about 2^43 for a collision, in theory | Identifiers of proposals and attestations, and the hash that ties a claim to its verifier key. They move to 384 bits. |
| Transport | No encryption, no authentication of peers | Nothing to decrypt | No confidentiality to lose. The missing authentication is a gap today, with or without quantum computers. |

The hash functions of the Mini-EVM follow the same rule: SHA3-256 and SHA-256 hold as BLAKE2b does at 256 bits, and RIPEMD-160 has the margin of a 160-bit hash. They concern contracts, not the protocol.

A running node never replaces a block it has finalized, so a forged history cannot undo what honest nodes already hold. It can deceive a node that starts from genesis with nothing to compare against.

**When.** No machine can do this today, and nobody knows when one will. The published estimates of what it takes have fallen. In March 2026 a team led by Google Quantum AI estimated that the discrete logarithm on a 256-bit elliptic curve could be computed in minutes with fewer than half a million physical qubits ([arXiv:2603.28846](https://arxiv.org/abs/2603.28846)). Their figure is for the curve secp256k1; Ed25519 is a curve of the same size and falls to the same algorithm. Standards and policy have moved: NIST published its first post-quantum standards in August 2024 (FIPS 203, 204 and 205), and the European roadmap of June 2025 asks Member States to start the transition by the end of 2026 and to protect critical infrastructures no later than the end of 2030.

## 3. Target: post-quantum from genesis

Kern has no open network and no assets at stake. Its formats can still change without migrating anyone, which chains already in service can no longer do. The target is therefore a starting point, not a migration: **from the first network that outside validators join, no account and no validator ever exists with a classical key alone.** In the [roadmap](roadmap.md) that network is the Previewnet.

The work is scheduled as a dedicated release, ahead of any new feature: the formats are cheapest to change now, and what comes next (conformance vectors, the Go client, the authenticated handshake) is built on them.

What is planned:

1. **Scheme identifiers.** Every public key, signature and address states its scheme, and `kern.crypto.verify` dispatches on it. Today the scheme is implicit and Ed25519 is the only code path. This is what makes any later change possible, including a change to schemes that do not exist yet.
2. **Hybrid signatures.** A signature is an ECDSA signature on the curve P-384 and an ML-DSA signature (FIPS 204), and it is valid only if both are. ML-DSA is the lattice signature that NIST standardized in 2024. It is younger than elliptic curves, which is why both are required: forging takes breaking both, so Kern keeps a classical security if a flaw is found in ML-DSA or in an implementation of it. That classical security is no margin against a quantum computer. P-384 replaced Ed25519 in the profile on 17 December 2026: a curve of 384 bits, with more classical margin. ML-DSA is available to both client languages without a research library: the `cryptography` package from version 48 in Python, and `crypto/mldsa` from Go 1.27.
3. **Accounts and addresses.** An address becomes the 384-bit hash of the scheme and the public keys. The public key is recorded in the account at first use, so that later transactions carry a signature and no key, and so that an account can replace its key.
4. **Validators.** Validator sets hold hybrid keys. Proposals, votes and quorum certificates carry hybrid signatures.
5. **Size accounting.** The fee floor and the block size cap count signatures (section 4).
6. **Peer connections.** The authenticated handshake planned with the hardening of the network layer uses a hybrid key agreement (X25519 with ML-KEM, FIPS 203).
7. **Proofs and identifiers.** The field `proof_system` of a claim already names its proof system. `groth16-bn254` stays available, documented as classical and as below the level of the rest (section 1.3): no rule of the protocol relies on it. The three 128-bit identifiers move to 384 bits.
8. **Hashes.** Every hash of the protocol (block headers, transactions, Merkle roots, the state and its trie, rollup batches, identifiers, addresses) moves to 384 bits, and from BLAKE2b to SHA3-384 with a domain name in front of the data. BLAKE2b has no known weakness; SHA3-384 is a standard of NIST and belongs to the families that ANSSI recommends, and the change costs nothing more while every hash changes size.
9. **Network identity.** A network is identified by 32 random bytes written in its genesis, not by its name. Keys are derived for that identifier, every signature is made for it, and every hash of the protocol includes it.

Kern keys are already derived from a seed. Research on EdDSA chains shows that the seed lets an owner prove ownership even after the curve is broken ([ePrint 2025/1368](https://eprint.iacr.org/2025/1368)). Hybrid keys from genesis make that recovery path unnecessary; it remains a fallback.

What the plan does not solve:

- **Aggregation.** No standardized post-quantum scheme aggregates signatures, so a quorum certificate grows with the number of validators (section 4).
- **Zero-knowledge claims.** Groth16 on BN254 stays classical until a proof system built on hash functions is added.
- **Certainty.** ML-DSA is a standard believed to resist quantum computers. It is not proven to, and no scheme is.

The [design note on hybrid signatures](hybrid-signatures.md) is the profile of this plan. After five reviews it settles the scheme (Composite ML-DSA as standardized by the IETF, with ML-DSA-65), a network identifier drawn at random in the genesis and present in every hash, keys derived for it with HKDF-SHA-512, SHA3-384 and 384 bits for every commitment, identifier and address, one canonical JSON encoding, Merkle trees on the model of RFC 6962, base64 text for keys and signatures, one rule for the verification of ECDSA on P-384 and one for Ed25519, a state root that covers every field of the state, and the account key registry in the same release, in which a public key is recorded once. Its byte rules, down to the data hashed under every domain, are held by reference vectors that two independent implementations reproduce, in Python and in Go; the two also verify each other's composite signatures. The profile was frozen on 12 November 2026: its rules and the values of its vectors no longer change. A frozen profile is not an implementation. Its signature mechanism and its functions are written outside the node (section 1.7), and none of it is in the node yet.

Left for later, and stated as such in the note:

- A precompile that verifies composite signatures for contracts. Precompile 0x01 stays classical.
- Signatures built on hash functions alone (SLH-DSA, FIPS 205) for the rare signatures that must hold for decades, such as those of a genesis or of a release.
- A proof system built on hash functions in place of Groth16.

## 4. What hybrid signatures would cost

The sizes below are computed by the test with the encoder of this repository, for a transfer of 1 KRN bound to a chain identifier. ML-DSA sizes are the fixed sizes of FIPS 204. A hybrid key or signature is taken to be the one of P-384, the key uncompressed and the signature at its longest, followed by the ML-DSA one, encoded as today (base58check text in JSON). A binary encoding would save about a quarter. The profile writes keys and signatures in base64url instead ([hybrid-signatures.md](hybrid-signatures.md), section 7).

| | Today (Ed25519) | Hybrid with ML-DSA-44 | Hybrid with ML-DSA-65 |
|---|---:|---:|---:|
| Public key, bytes | 32 | 1,409 | 2,049 |
| Signature, bytes | 64 | 2,523 | 3,412 |
| Public key, encoded characters | 53 | 1,934 | 2,808 |
| Signature, encoded characters | 98 | 3,456 | 4,670 |
| Transfer, signed payload | 345 | 2,226 | 3,100 |
| Transfer, complete | 458 | 5,697 | 7,785 |
| Transfer, complete, key kept in the account | n/a | 3,763 | 4,977 |
| Certificate of 4 signatures | 392 | 13,824 | 18,680 |
| Certificate of 30 signatures | 2,940 | 103,680 | 140,100 |
| Certificate of 100 signatures | 9,800 | 345,600 | 467,000 |

Transfers are in bytes of JSON without whitespace; a certificate is counted as the encoded characters of its signatures.

How to read it:

- A transfer becomes about twelve times larger with ML-DSA-44, and about eight times when the public key is kept in the account.
- The Previewnet is planned with about 30 validators. Their certificate goes from 3 kilobytes to about 100 per block. With 100 validators it is a third of a megabyte.
- The text encoding has to change for large values. The base58 conversion of this repository is quadratic in the length: a few microseconds for a 64-byte signature, several milliseconds for a hybrid one, which is more than the time needed to verify it. Hybrid keys and signatures need an encoding that is linear, such as base64; addresses stay short and can keep base58check.
- Signature bytes are not counted today. `encoded_size()`, which the optional fee floor and the block size cap use, is the length of the signed payload: it includes the public key and leaves the signature out. With 64-byte signatures the difference is small. With hybrid signatures the signature is the largest part of a transaction, so the accounting has to include it before the formats are frozen.

## 5. What Kern does not claim

- Kern is not post-quantum today, and no document of this repository says it is. A test keeps it so: any line of the README, the documentation or the website that mentions quantum computers must link to this page.
- Kern will never be called quantum proof. No signature scheme is proven secure against quantum computers. The hybrid construction is there for the case where the belief in ML-DSA turns out wrong.
- The words become available one step at a time. With this page: the inventory and the plan are public. Once hybrid signatures are implemented, pass the test vectors of NIST in both clients, reject every message whose classical half is valid and whose post-quantum half is not, and have been reviewed by a cryptographer: hybrid post-quantum signatures from the first block, with the limits of section 3 stated next to them.

## 6. References

- NIST, [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA) and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA), August 2024.
- [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), Edwards-Curve Digital Signature Algorithm, and [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693), BLAKE2.
- R. Babbush and others, [Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations](https://arxiv.org/abs/2603.28846), 2026.
- F. Baldimtsi, K. Chalkias, A. Roy and M. Sedaghat, [Post-Quantum Readiness in EdDSA Chains](https://eprint.iacr.org/2025/1368), 2025.
- ANSSI, [views on the post-quantum cryptography transition](https://cyber.gouv.fr/publications/anssi-views-post-quantum-cryptography-transition), 2022.
- G. Brassard, P. Høyer and A. Tapp, [Quantum Algorithm for the Collision Problem](https://arxiv.org/abs/quant-ph/9705002), 1997.
- European Commission and Member States, [A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography), June 2025.
- ML-DSA in the client languages: [changelog of the `cryptography` package](https://cryptography.io/en/latest/changelog/) (version 48.0.0) and [Go 1.27 release notes](https://go.dev/doc/go1.27).
