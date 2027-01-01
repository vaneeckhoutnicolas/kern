# Cryptographic inventory and post-quantum plan

This page lists every cryptographic primitive Kern uses, where the code uses it, and what a large quantum computer would do to it. It then says what the plan for the first network beyond the devnet asks for, which part of it the node does, and what that part costs.

The inventory is checked against the code by [`tests/test_crypto_inventory.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/test_crypto_inventory.py): a hash domain, a library or a size that changes in the code without changing here fails the test suite.

> **Status.** Every signature the node makes or checks is a composite of ML-DSA-65 and ECDSA on P-384, valid only if both are. One exception: an object of an emergency that a block carries is signed with SLH-DSA, which the node checks and never makes. No cryptographer has reviewed this implementation yet, and Kern claims no resistance to quantum computers until one has. What stays outside that sentence: the backup key of an account is recorded by the chain, and no node of this version signs with it; the connections between peers are neither encrypted nor authenticated; precompile `0x01` of the Mini-EVM verifies Ed25519, outside the rules of a block; and proofs are verified over the curve BN254, on which no block relies.

## 1. What Kern uses today

### 1.1 Signatures

One scheme signs everything a chain reads: **Composite ML-DSA** ([RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html)) in one combination, ML-DSA-65 with ECDSA on the curve P-384. A signature is valid only if both components are. A public key is 2,049 bytes, and a signature 3,317 to 3,412 bytes.

| What is signed | By whom | Checked in |
|---|---|---|
| Transactions of every kind (transfers, contracts, governance, staking, attestations, slashing evidence, key rotations) | The sender | `verify_transaction`, `kern/schemas.py` |
| The second signature of a key rotation | The new key | `verify_rotation`, `kern/schemas.py` |
| Block headers | The proposer | `verify_header`, `kern/schemas.py` |
| Consensus messages (proposal, pre-endorsement, endorsement) and the certificates made of them | Validators | `verify_message`, `kern/schemas.py` |
| Rollup batches, outside blocks | The sequencer of the rollup | `verify_batch`, `kern/schemas.py` |

All of them go through `verify_text` in [`kern/keys.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/keys.py), which reads the scheme that a signature names and, for the composite, asks `verify` in [`kern/composite.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/composite.py). A signature is made for one purpose, on one network: the same bytes signed for another purpose, or for another network identifier, do not verify.

A block can carry three objects of an emergency, a declaration, its withdrawal and a pair of declarations ([api-stability.md](api-stability.md), sections 9.7 and 9.24 to 9.26). Their signatures are of SLH-DSA, by the backup key of a validator or by the emergency key that its declaration names. `verify_backup` and `verify_emergency` in `kern/keys.py` check them, for the rules of `kern/emergency.py`. No node of this version makes one.

One more signature is verified in the repository, and no block holds it: a contract of the Mini-EVM can submit an Ed25519 signature to precompile 0x01. `_precompile_ecrecover`, in `kern/evm/frames.py`, asks `ed25519_verify` in [`kern/composite.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/composite.py) for the verdict of the rule of section 2.5 of the [design note on hybrid signatures](hybrid-signatures.md). `kern/composite.py` is the only file of `kern/` that asks a library to verify a signature.

**Keys.** An account has two seeds of 32 bytes, each drawn apart: one gives the two component keys of the account on one network, and the other, the backup seed, its backup key. They are derived with HKDF-SHA-512 for the identifier of the network, so the same seed has other keys and another address on another network. Seeds come from the generator of the operating system (`secrets.token_bytes`, in the wallet and in `scripts/generate_keys.py`). Each seed has its key file, a JSON document that holds it in hexadecimal, unencrypted, given to its owner alone to read where the operating system allows it: the signing file, which also holds the public backup key, and the backup file, which is kept away from the machine that signs. A key file of one seed that gives both keys is still read, and a node of a network that holds value does not start with one. There is no support for hardware security modules.

**Which keys are public.** The state holds a registry of keys. The first transaction of an account carries its public key and its backup key, which the registry records; later ones carry a signature and no key. The keys of the first validators are in the registry from the genesis. A header, a vote and a certificate name an address, and the key is read from the registry. An account that has only received funds exposes the 384-bit hash of its two keys, not the keys.

**Rotation.** A `rotate_key` transaction gives an account a new public key and a new backup key, and its address does not change. The new public key is current from the next level; the new backup key waits the number of levels the genesis fixes (`backup_key_delay_blocks`).

### 1.2 Hash functions

Every hash of the protocol is **SHA3-384** ([FIPS 202](https://csrc.nist.gov/pubs/fips/202/final)), computed by one function, `H` in `kern/keys.py`, over the name of a domain, the identifier of the network and the data. A hash computed for one purpose is never taken for another, nor a hash of one network for one of another. There are 27 domains. The table is complete: the test compares it with every call in `kern/`, and with what the caller keeps of the 384 bits.

| Domain | Kept | What it identifies | Computed by |
|---|---|---|---|
| `kern.tx` | 384 bits | A transaction, without its signatures and its keys | `transaction_id`, `kern/schemas.py` |
| `kern.witness` | 384 bits | The signatures and the keys a transaction carries | `witness_leaf`, `kern/schemas.py` |
| `kern.block` | 384 bits | A block: the hash of its header without its signature | `block_hash`, `kern/schemas.py`; `first_block_hash`, `kern/state.py` |
| `kern.merkle.empty` | 384 bits | The root of an empty tree | `merkle_root`, `kern/keys.py` |
| `kern.merkle.leaf` | 384 bits | A leaf of the two trees of a block | `merkle_root`, `kern/keys.py` |
| `kern.merkle.node` | 384 bits | A node of the two trees of a block | `merkle_root`, `kern/keys.py` |
| `kern.state` | 384 bits | The state | `state_root`, `kern/state.py` |
| `kern.trie.key` | 384 bits | The position of an address in the state trie | `accounts_root`, `kern/state.py` |
| `kern.trie.leaf` | 384 bits | A leaf of the state trie | `accounts_root`, `kern/state.py` |
| `kern.trie.branch` | 384 bits | A branch of the state trie | `accounts_root`, `kern/state.py` |
| `kern.code` | 384 bits | The code of a contract, inside its account of the trie | `account`, `kern/state.py` |
| `kern.storage` | 384 bits | The storage of a contract, inside its account of the trie | `account`, `kern/state.py` |
| `kern.addr` | 384 bits | An account: the hash of its scheme, its public key and its backup key | `account_address`, `kern/keys.py` |
| `kern.addr.contract` | 384 bits | A contract: the hash of the identifier of the transaction that originated it | `contract_address`, `kern/keys.py` |
| `kern.checksum` | 32 bits | The checksum at the end of an address, which catches typing errors and the address of another network, and protects nothing | `address_from_hash`, `kern/keys.py` |
| `kern.proposer` | 64 bits | The draw of the proposer of a round | `proposer_draw`, `kern/transition.py` |
| `kern.gov.id` | 384 bits | A governance proposal | `proposal_id`, `kern/schemas.py` |
| `kern.attestation.id` | 384 bits | An attestation | `attestation_id`, `kern/schemas.py` |
| `kern.batch` | 384 bits | A rollup batch, without its signature | `batch_hash`, `kern/schemas.py` |
| `kern.rollup.program` | 384 bits | The program a rollup batch executed | `program_hash`, `kern/schemas.py` |
| `kern.mailbox` | 384 bits | A forced inclusion request | `request_hash`, `kern/schemas.py` |
| `kern.zk_claims.vk` | 384 bits | A verifier key of zero-knowledge claims | `verifier_key_id`, `kern/schemas.py` |
| `kern.evm` | 384 bits | A state of the Mini-EVM | `evm_state_hash`, `kern/schemas.py` |
| `kern.evm.code` | 384 bits | The creation code of a contract of the Mini-EVM | `evm_code_hash`, `kern/schemas.py` |
| `kern.evm.create` | 160 bits | The address `CREATE` gives inside the Mini-EVM | `evm_create_address`, `kern/schemas.py` |
| `kern.evm.create2` | 160 bits | The address `CREATE2` gives inside the Mini-EVM | `evm_create2_address`, `kern/schemas.py` |
| `kern.evm.signer` | 160 bits | The address precompile 0x01 returns for an Ed25519 key | `evm_signer_address`, `kern/schemas.py` |

The proposer draw is public and deterministic by design: it hashes an entry fixed by the state, the level and the round, and picks a validator in proportion to its weight ([api-stability.md](api-stability.md), section 9.6). It is not a verifiable random function.

Other hash functions serve elsewhere than in `H`:

- SHA-512 makes the message representative that both components of a signature sign, in `kern/composite.py`, and HMAC with SHA-512 derives the keys, in `kern/keys.py`. ECDSA hashes with SHA-384, inside the `cryptography` package;
- SHAKE256 is every hash of `kern/slhdsa.py`, with which the backup key of an identity is built.

The Mini-EVM of the rollup framework offers four hash functions to contracts, all outside blocks. The `SHA3` opcode computes SHA3-256 (FIPS 202). This is not the Keccak-256 of Ethereum, which pads its input differently and gives other digests. Precompile 0x02 is SHA-256. Precompile 0x03 is RIPEMD-160, taken from `hashlib` when OpenSSL provides it and from a portable implementation otherwise. Precompile 0x09 is a placeholder: it returns the 512-bit BLAKE2b hash of its input, not the F compression function of EIP-152. BLAKE2b is used nowhere else.

### 1.3 Pairing curve

**BN254** (alt_bn128), through py_ecc, a library written in Python. It serves two purposes, both outside blocks: precompiles 0x06 to 0x08 of the Mini-EVM (point addition, scalar multiplication, pairing check) in `kern/evm/bn254.py`, and the Groth16 verifier of zero-knowledge claims in `kern/zk_claims.py`. Kern verifies proofs. It ships no circuit, no trusted setup and no prover. The node imports neither file: it starts, and judges every block, without py_ecc. Without it, a pairing raises `BN254BackendUnavailable` where a machine that has it computes: two parties of a challenge that reaches precompile 0x08 both need it.

BN254 is not counted at the level of the rest of the cryptography of Kern. Its name says 254 bits; since the number field sieve of Kim and Barbulescu (2016), its security is estimated at about 100 bits, against a classical adversary already. No block verifies a proof: nothing that a chain decides rests on it, and nothing should, until a proof system built on hash functions replaces it.

### 1.4 Transport and storage

Kern encrypts nothing. Peer to peer messages are length-prefixed JSON over TCP, without encryption and without authentication of the peer; what protects a message is the signature it carries. The RPC interface is plain HTTP and listens on 127.0.0.1 unless told otherwise. The chain database, the signing journal and the key files are plain files. All protocol data is public, so there is no traffic that someone could record today in order to decrypt it later.

### 1.5 Libraries

| Library | Used for | Imported by |
|---|---|---|
| `cryptography` (OpenSSL) | ML-DSA-65 (FIPS 204), ECDSA on P-384 (FIPS 186-5) | `kern/composite.py` (section 1.7) |
| PyNaCl (libsodium) | Ed25519, for precompile 0x01 | `kern/composite.py` (section 1.7) |
| py_ecc | BN254 | `kern/evm/bn254.py`, `kern/zk_claims.py` |
| `hashlib` (Python standard library) | SHA3-384; SHA-512; SHAKE256; SHA3-256, SHA-256, RIPEMD-160 and BLAKE2b in the Mini-EVM | `kern/keys.py`; `kern/composite.py`; `kern/slhdsa.py`; `kern/evm/vm.py`, `kern/evm/frames.py`; `kern_explorer/client.py`, for the checksum of an address |
| `hmac` (Python standard library) | HMAC with SHA-512, for the key derivation; a comparison of byte strings | `kern/keys.py`; `kern/slhdsa.py` |

No other cryptographic library is imported by `kern` or `kern_explorer`, and `pyproject.toml` declares no other.

### 1.6 Outside the protocol

Commits and release tags are signed with an SSH key of type Ed25519 ([release-tagging.md](release-tagging.md)). Git names its objects with SHA-1, and the Software Heritage identifiers of a release are those names. These protect the distribution of the code, not the chain, and they will follow what Git and its hosting offer.

### 1.7 The modules of the signature profile

Eight modules hold the profile, the formats and the rules of structure version 1. The node runs on them, and the explorer verifies no signature. No node of this version conducts an emergency.

- [`kern/composite.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/composite.py) is the signature mechanism of RFC 10073 for one combination, ML-DSA-65 with ECDSA on the curve P-384. A signature is valid only if both components are, and the module gives no access to a component key. Both come from the `cryptography` package, over OpenSSL: ML-DSA is in that package from version 48, and `pyproject.toml` allows no earlier version. ECDSA is verified under the one rule that the profile fixes for it ([hybrid-signatures.md](hybrid-signatures.md), section 2.6): the module makes the checks of the rule itself, then asks the library for the equation. It signs with a nonce the library draws, writes the low s, and verifies every signature before it returns it. Both components sign a message representative that holds the SHA-512 of the message. The module also holds the rule for Ed25519, which precompile 0x01 applies (section 2.5 of the same note) to an input of exactly 128 bytes, and to no other length; Ed25519 comes from PyNaCl.
- [`kern/keys.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/keys.py) holds the functions of the profile: one hash function, SHA3-384 over a domain name, the network identifier and the data, with the 27 domains of section 1.2; canonical JSON; Merkle trees; the derivation of keys for one network, HKDF built on HMAC with SHA-512; signing contexts; the text forms of keys and signatures; addresses. It also builds the backup key of an identity, a public key of SLH-DSA-SHAKE-192s derived from the backup seed, which the address of an account commits to; no node signs with that key in this version.
- [`kern/schemas.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/schemas.py) holds the schemas of structure version 1 for what is signed and what travels ([api-stability.md](api-stability.md), sections 9.2 to 9.8): transactions, consensus messages, certificates, headers, blocks and frames; and for what is hashed outside blocks (sections 9.19 to 9.23): rollup batches, forced inclusion requests, states of the Mini-EVM and verifier keys. It says whether a value is an object of its schema, and computes what the profile derives from it: what is signed, identifiers, the hash of a block and its two roots, the hashes of a batch, of a forced inclusion request, of a state of the Mini-EVM and of the program of a batch, the identifier of a verifier key, the hash of a creation code, and the three addresses the Mini-EVM derives. It does no cryptography of its own: it calls the functions of `kern/keys.py`, and verifies a signature only with a key it is given.
- [`kern/state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py) holds the state of structure version 1 ([api-stability.md](api-stability.md), sections 9.12 to 9.15): what a state is and the rules that tie its tables together, the accounts of the state trie, the key registry, the genesis and the block of level 0. It says whether a value is a state, an account or a genesis, and computes the root of a state by the function the state names ([hybrid-signatures.md](hybrid-signatures.md), section 4.6). It changes no state, and it does no cryptography of its own: it calls the hash function of `kern/keys.py`.
- [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py) holds what a block does to that state ([api-stability.md](api-stability.md), sections 9.16 to 9.18): what a block charges, the keys a first transaction carries and those a rotation records, what each kind of transaction does, the arithmetic of a block and its nine steps, and the rules on the moment of a block (section 9.7 of the same page). It takes a state and a block and gives the state the block leads to, or the rule that makes the block invalid, and changes neither of the two. It does no cryptography of its own: it verifies the signatures of a block with the functions of `kern/schemas.py`, each with the key that the registry of `kern/state.py` gives for its level. For a contract it asks the interpreter of the node, `kern/skald`, what the language says.
- [`kern/emergency.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/emergency.py) holds the objects of an emergency ([api-stability.md](api-stability.md), sections 9.24 to 9.36) and the rules that judge them. `kern/schemas.py` imports it to judge the objects of an emergency that a block carries, `kern/state.py` for the record of an emergency that a state retains, `kern/transition.py` for the validators whose hybrid signature counts for nothing, and `kern/ledger.py` for the signatures of these objects that a node has verified, which it does not verify again.
- [`kern/continuity.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/continuity.py) holds the history of the regimes of a network and the status of its signature schemes ([api-stability.md](api-stability.md), section 9.12), which `kern/emergency.py`, `kern/ledger.py`, `kern/state.py` and `kern/transition.py` read. It does no cryptography of its own.
- [`kern/slhdsa.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/slhdsa.py) is the stateless hash-based signature of FIPS 205, SLH-DSA, for two of its parameter sets, SLH-DSA-SHAKE-192s and SLH-DSA-SHAKE-192f: the key generation, the signature and the verification of the standard in its pure mode, with a context, and the internal functions under them. It has no other parameter set, and not the pre-hash mode. A public key is 48 bytes; a signature is 16,224 bytes with the first set and 35,664 bytes with the second. The module is written in Python over the SHAKE256 of `hashlib`, and imports nothing else but `hmac`, to compare byte strings. It draws no randomness and derives no key: a caller gives the three seeds of a key pair, and the randomness of a signature when it wants one. Its function `sign` computes a signature twice and verifies the result before it returns it: when the two computations differ, or when the result does not verify, it returns no signature. Written in Python, it is not constant time. `kern/keys.py` alone imports it, to build the backup key of an identity and to verify what the keys of an emergency signed; no node of this version calls its `sign`.

The state offers no proof of an account: neither function of the state root comes with a format of proof, and the node serves none.

**What the library answers is checked.** The rule for Ed25519 relies on libsodium for two things: whether a public key is a point of the subgroup of prime order, and the verification equation. Before the correction published as CVE-2025-69277, libsodium took some points outside that subgroup for valid ones. PyNaCl ships the corrected library from version 1.6.2, and `pyproject.toml` allows no earlier version; but PyNaCl can also be built over the libsodium of the system, whatever its age. And a library may verify after multiplication by the cofactor, which accepts signatures the rule refuses. When it is imported, `kern/composite.py` asks libsodium four questions whose answers are known, and refuses to load if one answer is not the expected one. It asks the `cryptography` package questions too: the public key of a known scalar, the signature of a known message with the nonce of RFC 6979, which is the one known answer a signature can have, two signatures of one message that must have two nonces, and the verdicts on a signature and on another message.

**What holds them.** The official test vectors of RFC 10073, of NIST for ML-DSA and of Project Wycheproof for ML-DSA-65, ECDSA on P-384 with SHA-384, and Ed25519 are kept whole under [`tests/vectors`](https://github.com/vaneeckhoutnicolas/kern/tree/main/tests/vectors), each file with its origin and its SHA-256, next to the reference vectors of the profile. The Python tests run all of them, and a program written with the Go standard library runs the same files and must reach the same verdicts; the continuous integration runs both on every pull request. A workflow compares the official files with their repositories every month. The official files of NIST for SLH-DSA hold twelve parameter sets and weigh 69 megabytes together: `tests/vectors` keeps the test groups of the two sets of `kern/slhdsa.py`, as NIST writes them, in three extracts, each with the SHA-256 of the official file it is drawn from and the program that draws it. The Python tests run every key, every signature and every verdict of these groups. The Go program runs their twenty keys, their 56 verdicts and their 56 signatures, with a key generation and a verification written with its standard library, which has no SLH-DSA; it signs nothing with it. The monthly workflow compares these three official files with their repository as well. The schemas have vectors of their own in the same directory and a reference written apart, and the tests compare `kern/schemas.py` and `kern/state.py` with both ([api-stability.md](api-stability.md), section 9.11). They compare `kern/transition.py` with them too: on every family of those vectors, and on blocks drawn at random, the module and the reference reach the same state or name the same rule.

## 2. What a quantum computer would change

Two algorithms matter. Shor's algorithm computes discrete logarithms: it recovers an elliptic curve private key from its public key. Grover's algorithm speeds up exhaustive search: finding a preimage of an n-bit hash takes about 2^(n/2) evaluations instead of 2^n. For collisions, the generic quantum bound is about 2^(n/3) evaluations instead of 2^(n/2) (Brassard, Høyer and Tapp). That bound assumes a quantum memory as large as the search and is not the estimate of a practical attack. It is still the figure a conservative design is sized against: the French agency ANSSI asks for hash functions at the level of SHA2-384 in this transition.

| Primitive | Security today | Against a large quantum computer | What it means for Kern |
|---|---|---|---|
| ECDSA on P-384, one component of a signature | About 192 bits | Broken by Shor's algorithm | Whoever knows a public key can make this component. It makes no valid signature alone: the ML-DSA-65 component is required too. |
| ML-DSA-65, the other component | Level 3 of the scale of NIST, by design | No algorithm that breaks it is known. It is not proven to resist | With the first component broken, a signature rests on this one alone. |
| SHA3-384, 384 bits | 384 bits for a preimage, 192 bits for a collision | About 2^192 for a preimage; about 2^128 for a collision, in theory | Every hash, identifier and address of the protocol has this margin. |
| SLH-DSA-SHAKE-192s, the backup key | Level 3 of the scale of NIST, by design | It rests on its hash function alone | No node signs with a backup key in this version. |
| BN254 pairings (Groth16) | Commonly estimated near 100 bits, below the rest of the cryptography of Kern (section 1.3) | Broken by Shor's algorithm | Proofs of false statements can be made from a verifier key alone. Proofs already published still reveal nothing: the zero-knowledge property of Groth16 needs no hardness assumption. |
| Ed25519 (precompile 0x01) | About 128 bits | Broken by Shor's algorithm | A contract of the Mini-EVM that relies on this precompile can be given false signatures. No block does. |
| The 160 bits of an address inside the Mini-EVM | 160 bits for a preimage, 80 bits for a collision | About 2^80 for a preimage; about 2^53 for a collision, in theory | A thin margin, for values of that machine alone. |
| Transport | No encryption, no authentication of peers | Nothing to decrypt | No confidentiality to lose. The missing authentication is a gap today, with or without quantum computers. |

The other hash functions of the Mini-EVM follow the same rule: SHA3-256 and SHA-256 have the margin of a 256-bit hash, and RIPEMD-160 that of a 160-bit hash. They concern contracts of that machine, not the protocol.

A running node never replaces a block it has finalized, so a forged history cannot undo what honest nodes already hold. It can deceive a node that starts from genesis with nothing to compare against.

**When.** No machine can do this today, and nobody knows when one will. The published estimates of what it takes have fallen. In March 2026 a team led by Google Quantum AI estimated that the discrete logarithm on a 256-bit elliptic curve could be computed in minutes with fewer than half a million physical qubits ([arXiv:2603.28846](https://arxiv.org/abs/2603.28846)). Their figure is for the curve secp256k1; P-384 is a larger curve and falls to the same algorithm. Standards and policy have moved: NIST published its first post-quantum standards in August 2024 (FIPS 203, 204 and 205), and the European roadmap of June 2025 asks Member States to start the transition by the end of 2026 and to protect critical infrastructures no later than the end of 2030.

## 3. Target: post-quantum from genesis

Kern has no open network and no assets at stake, and its formats can still change without migrating anyone. The target is therefore a starting point, not a migration: **from the first network that outside validators join, no account and no validator ever exists with a classical key alone.** In the [roadmap](roadmap.md) that network is the Previewnet.

What the node does:

1. **Scheme identifiers.** Every public key and every signature states its scheme in its text form, `kpk1.` and `ksig1.`, and the address of an account commits to it. The node accepts one scheme, and falls back to no other.
2. **Hybrid signatures.** A signature is an ML-DSA signature (FIPS 204) and an ECDSA signature on the curve P-384, and it is valid only if both are. ML-DSA is the lattice signature that NIST standardized in 2024. It is younger than elliptic curves, which is why both are required: forging takes breaking both, so Kern keeps a classical security if a flaw is found in ML-DSA or in an implementation of it. That classical security is no margin against a quantum computer. ML-DSA is available to both client languages without a research library: the `cryptography` package from version 48 in Python, and `crypto/mldsa` from Go 1.27.
3. **Accounts and addresses.** An address is the 384-bit hash of the scheme, the public key and the backup key. Both keys are recorded in the registry at first use, and an account can replace them.
4. **Validators.** The validator set holds addresses and stakes; keys are read from the registry, at the level a message is signed for. Proposals, votes and certificates carry hybrid signatures.
5. **Size accounting.** The fee floor and the block size cap count a transaction whole, its signatures and its keys included (section 4).
6. **Hashes.** Every hash of the protocol is SHA3-384 with a domain name in front of the data. SHA3-384 is a standard of NIST and belongs to the families that ANSSI recommends.
7. **Network identity.** A network is identified by 32 random bytes written in its genesis, not by its name. Keys are derived for that identifier, every signature is made for it, and every hash of the protocol includes it.

What is planned, and not written:

- **Peer connections.** The authenticated handshake planned with the hardening of the network layer uses a hybrid key agreement (X25519 with ML-KEM, FIPS 203).
- **Proofs.** The field `proof_system` of a claim names its proof system. `groth16-bn254` stays available, documented as classical and as below the level of the rest (section 1.3): no rule of the protocol relies on it. A proof system built on hash functions is the later answer.
- **A precompile that verifies composite signatures** for contracts of the Mini-EVM. Precompile 0x01 stays classical.
- **Signatures built on hash functions alone** (SLH-DSA, FIPS 205) for the rare signatures that must hold for decades, such as those of a genesis or of a release.

What the plan does not solve:

- **Aggregation.** No standardized post-quantum scheme aggregates signatures, so a certificate grows with the number of validators (section 4).
- **Certainty.** ML-DSA is a standard believed to resist quantum computers. It is not proven to, and no scheme is.

The [design note on hybrid signatures](hybrid-signatures.md) is the profile the node follows: Composite ML-DSA with ML-DSA-65, a network identifier drawn at random in the genesis and present in every hash, keys derived for it with HKDF-SHA-512, SHA3-384 and 384 bits for every commitment, identifier and address, one canonical JSON encoding, Merkle trees on the model of RFC 6962, base64 text for keys and signatures, one rule for the verification of ECDSA on P-384 and one for Ed25519, a state root that covers every field of the state, and the account key registry. Its byte rules, down to the data hashed under every domain, are held by reference vectors that two implementations reproduce, in Python and in Go; the two also verify each other's composite signatures. The node follows the seventh version of that note, frozen on 25 December 2026 (its section 19).

## 4. What hybrid signatures cost

The sizes below are computed by the test with the code of this repository, for a transfer of 1 KRN and signatures of the longest length. They are bytes of canonical JSON.

| Object | Size |
|---|---:|
| Public key, bytes | 2,049 |
| Signature, bytes, at its longest | 3,412 |
| Public key, characters of its text | 2,737 |
| Signature, characters of its text, at its longest | 4,556 |
| Transfer, the first of an account, with its two keys | 7,687 |
| Transfer, later ones | 4,849 |
| Vote | 4,814 |
| Certificate of 4 signatures | 18,716 |
| Certificate of 30 signatures | 139,278 |
| Certificate of 100 signatures | 463,868 |

How to read it:

- A signature is most of a transfer, and the first transaction of an account also carries its two keys.
- A certificate grows with the validators that sign it. A node keeps, of the signatures it was given, those of the largest weights until they hold more than two thirds of the weight, and no more (`smallest_certificate`, `kern/transition.py`).
- Signature bytes are counted. The size of a transaction, which the fee floor and the block size cap use, is the length of its canonical JSON with its signatures and its keys.

## 5. What Kern does not claim

- No cryptographer has reviewed this implementation yet, and Kern claims no resistance to quantum computers until one has. No document of this repository says otherwise. Tests keep it so: any line of the README, the documentation or the website that mentions quantum computers must link to this page, and the words that would claim a resistance are refused everywhere but here and in the design note.
- Kern will never be called quantum proof. No signature scheme is proven secure against quantum computers. The hybrid construction is there for the case where the belief in ML-DSA turns out wrong.
- The words become available one step at a time. This page says what the node signs and checks with. Before Kern says more, the tests that section 10 of the design note lists exist and both clients pass them, among them the vectors of NIST and the refusal, at every place a signature is checked, of a message of which one component alone is valid; and a cryptographer has reviewed the implementation. The words are then: hybrid post-quantum signatures from the first block, with the limits of section 3 stated next to them.

## 6. References

- NIST, [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) (ML-KEM), [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA) and [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) (SLH-DSA), August 2024.
- [RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html), Composite ML-DSA, [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032), Edwards-Curve Digital Signature Algorithm, and [RFC 7693](https://www.rfc-editor.org/rfc/rfc7693), BLAKE2.
- NIST, [FIPS 186-5](https://csrc.nist.gov/pubs/fips/186-5/final), Digital Signature Standard (ECDSA), and [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final), SHA-3.
- R. Babbush and others, [Securing Elliptic Curve Cryptocurrencies against Quantum Vulnerabilities: Resource Estimates and Mitigations](https://arxiv.org/abs/2603.28846), 2026.
- ANSSI, [views on the post-quantum cryptography transition](https://cyber.gouv.fr/publications/anssi-views-post-quantum-cryptography-transition), 2022.
- G. Brassard, P. Høyer and A. Tapp, [Quantum Algorithm for the Collision Problem](https://arxiv.org/abs/quant-ph/9705002), 1997.
- European Commission and Member States, [A Coordinated Implementation Roadmap for the Transition to Post-Quantum Cryptography](https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography), June 2025.
- ML-DSA in the client languages: [changelog of the `cryptography` package](https://cryptography.io/en/latest/changelog/) (version 48.0.0) and [Go 1.27 release notes](https://go.dev/doc/go1.27).
