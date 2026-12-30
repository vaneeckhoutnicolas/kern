# Use cases

What the design of Kern points to: applications whose rules should be read, checked and changed in the open, more than applications that need throughput. This page describes five of them as targets, with what the code does for each one today, and what it lacks. None of them runs on Kern, and no institution has a part in any.

Three limits hold for all of them today: a contract reads neither an attestation nor another contract, an execution pays nobody, and the interface of a node gives the storage of a contract, not its views nor the attestations.

## 1. Registers whose rules are public

**The idea.** A register, of titles, licences or members, is worth what its rules are worth: who may write, what must hold before an entry is made, what stays on record.

**What exists.** A contract in Skald holds the state of a register and its rules. Its invariants stand apart from its functions, and a call that would break one changes nothing. A block is final once it has its certificate. A `call` is signed, and stays in its block.

**What is missing.** Skald has no table keyed by an address or by a number: a contract holds a fixed set of fields, so a register of many entries is many contracts, or a hash of a list kept elsewhere. No light client exists: whoever wants to check an entry runs a node, or trusts one.

## 2. Statements with a bond

**The idea.** Someone states something, and puts a bond behind it: the result of a control, a status, a measurement. If the same person states the contrary about the same subject, anyone can show it, and a part of the bond is taken.

**What exists.** The whole of it is in the chain: [attestations.md](attestations.md).

**What is missing.** A bond answers for a contradiction, not for an error. What an attestation says is public for good: personal data does not belong in one.

## 3. Rounds of funding

**The idea.** A round whose formula everyone can compute, and whose contributions and votes everyone can read.

**What exists.** Two templates that keep the accounts of a round ([public-goods-funding.md](public-goods-funding.md)), and the treasury of the chain, which pays what the validators voted and what guardians release ([governance.md](governance.md)).

**What is missing.** A contract that pays, and one that counts each voter once.

## 4. Shared data

**The idea.** Several sources attest a value, and a contract keeps the one that is agreed on.

**What exists.** Attestations with a bond, and templates that keep the value, its age and a circuit breaker ([oracle-network.md](oracle-network.md)).

**What is missing.** A contract that reads the attestations, and one that another contract can read. The aggregation is made outside the chain.

## 5. Settlement of rollups

**The idea.** Applications of Ethereum run on a rollup, and Kern settles it.

**What exists.** A model of the rollup, its bisection down to one instruction, and a machine that executes a part of the instructions of Ethereum. All of it is a library, outside the blocks ([rollups.md](rollups.md)).

**What is missing.** The transactions that would post a batch, carry a challenge and hold a bond, a bridge that pays, and an execution layer beyond that machine.

---

## What Kern is *not* for

- **Applications that need throughput**, such as games or consumer markets. A block holds few calls of contracts, by choice.
- **Private payments.** Every transaction is public. The verification of zero-knowledge claims is a library outside the blocks ([`kern/zk_claims.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/zk_claims.py)).
- **Experiments that need an expressive language.** Skald has no loop, no recursion, no compound type and no call between contracts.
