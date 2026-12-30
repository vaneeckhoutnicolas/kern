# kern-go port breakpoints

This document lists the places where a naive translation of the node to Go would
silently diverge — other bytes, other hashes, another state root — and how each
one is settled. The rules are written in [`api-stability.md`](api-stability.md),
section 9, and in the design note [`hybrid-signatures.md`](hybrid-signatures.md);
the Python node is their reference implementation, and a client in Go must
reproduce its outputs to the byte (see [`roadmap.md`](roadmap.md), Track 4).

A program in Go already reads the vectors: `tests/vectors/kern/profile_check.go`,
written with the standard library alone. It is a second reader of the rules, not a
client.

## 1. Integer semantics

**1a. Products that pass 64 bits.** Every amount fits in 63 bits, and the products
of section 9.17 do not: what is staked times 1,000,000, the supply times a rate, a
share times the amount of a delegation. Go wraps around in silence. All arithmetic
of a block uses `math/bits.Mul64` and `Div64`, or `math/big`.

**1b. JSON numbers decode to `float64` by default in Go.** Integers above 2^53 lose
precision in silence, and an amount can be above. Decode with `UseNumber`, and
refuse a number with a fraction or an exponent: canonical JSON has none.

**1c. Division.** Python's `//` rounds down, and Go's `/` rounds toward zero. The
quantities of a block are never negative, and the two agree. In Skald a number can
be negative: `-7 / 2` is `-4` and `-7 % 2` is `1`
([`skald-language.md`](skald-language.md), "Operators"), which Go's operators do not
give.

**1d. Overflow in a contract.** A result outside 64 bits fails the execution. It
does not wrap.

## 2. Canonical JSON

What is hashed or signed is the canonical JSON of an object (section 4.3 of the
note): UTF-8, no white space, members sorted by the UTF-8 bytes of their keys,
integers in decimal, and the escapes the note lists, with no other.

Go's `encoding/json` writes `<`, `>`, `&`, U+2028 and U+2029 as escapes, which
the note forbids, and replaces a text that is not valid Unicode where the note
refuses it. A client writes its own encoder.

**What is received is compared with what it encodes to.** A text is decoded and
encoded again, and refused if the bytes differ: a repeated key, `1.0` for `1`,
another order. Go's decoder accepts these, matches the names of a structure without
looking at their case, and ignores an unknown field: none of that is an answer.

**Decoding depth.** Nesting is measured on the bytes, before anything is decoded:
65 levels and more in a frame or in the body of a request are refused, and each
schema has its own bound (sections 9.3 and 9.4). Go's `encoding/json` accepts
10,000.

**Two values are equal when their canonical JSON is the same.** Two claims
contradict by that rule (section 9.17): `true` and `1` are two claims.

## 3. Map iteration order

Go draws the order of a map at each iteration. What a rule goes through in an order
is a list, or a map read in the order of its sorted keys: the draw of the proposer
follows the order of `draw_weights`, and proposals are decided in the order of
their list. A reward gives the same balances in any order.

## 4. Cryptography

| What | In Python | In Go |
|---|---|---|
| ML-DSA-65 | `cryptography`, over OpenSSL | `crypto/mldsa`, from Go 1.27 |
| ECDSA on P-384 | `cryptography`, over OpenSSL, under the checks of section 2.6 of the note | `crypto/ecdsa`, under the same checks |
| SHA3-384 with a domain and the network | `hashlib` | `crypto/sha3` |
| HKDF-SHA-512 | `hmac` and `hashlib` | `crypto/hmac` and `crypto/sha512` |
| SLH-DSA, the backup key | `kern/slhdsa.py` | Not in the standard library: the program of the vectors writes its key generation |

**One verdict.** Two libraries that verify ECDSA do not refuse the same encodings.
The note fixes the rule, a low s and one DER encoding among others, and a client
checks it itself. The same holds for Ed25519 in the Mini-EVM (section 2.5), which
is outside the blocks.

## 5. Concurrency model

The Python node is one asyncio loop: what changes the chain never runs beside
itself. In Go, one goroutine owns the chain and the engine of the consensus, and
the others speak to it over channels. The engine (`bft.BftEngine`) is a state
machine without a clock of its own: port it as one. Its deadlines are measured on
the monotonic clock; the date of a block is a whole number of seconds.

## 6. What a client is compared with

1. **The vectors of the profile**, `tests/vectors/kern/profile.json`: hashes,
   encodings, trees, keys, addresses, the two functions of the state root.
2. **The vectors of the schemas**, `tests/vectors/kern/schemas.json`: every object,
   accepted or refused and by which rule; the state; what a block does, step by
   step and whole; the reward, the votes, the slashes; the moment of a block.
3. **The signed vectors**, `tests/vectors/kern/signed.json`: whole blocks,
   certificates and proposals whose signatures are real.
4. **The official vectors** of RFC 10073, of NIST and of Project Wycheproof, in
   `tests/vectors`.

Section 9.11 of [`api-stability.md`](api-stability.md) says what each family holds.
The language of the contracts has no vectors that another program can read: its
reference is [`skald-language.md`](skald-language.md) and its tests.

A client that disagrees with a vector is wrong, until the vector is shown to be.
Then this repository is corrected first.

## 7. What a validator keeps

Two clients of one validator never share a signing journal: its format is that of a
client, not a rule of the chain. What the journal must do is a rule of safety for
any client ([`consensus-wire.md`](consensus-wire.md), "Persistence"):

- What is about to be signed is written and synced to disk before it is signed.
- A second statement of the same kind for the same level and round, about another
  block, is never signed.
- A journal that is unreadable, missing or without a record, at any height,
  withholds every signature until the operator gives the level to sign from
  (`--sign-from-level` at `start`, or at `init` for the validators of a new chain,
  where a data directory that holds a journal file is refused the option), which
  the journal then holds in a `signs_from` line.

`tests/test_phase_e_locking.py`, `tests/test_validator_without_journal.py` and
`tests/test_validator_at_genesis.py` hold these for the Python node.
