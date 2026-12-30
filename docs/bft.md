# Multi-validator BFT

This document specifies Kern's multi-validator consensus protocol — the full three-phase BFT message exchange that the reference implementation in [`kern/bft.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/bft.py) realizes.

The single-validator view (where the votes of the lone baker form the quorum) lives in [`consensus.md`](consensus.md). This document picks up where that one stops.

> This page describes the three phases of one round. Safety across rounds rests on the lock and valid round, specified in [consensus-locking.md](consensus-locking.md) and [consensus-wire.md](consensus-wire.md). The form of each message, and what is checked of it, is in section 9.6 of [api-stability.md](api-stability.md), which holds where this page differs.

---

## The three phases

Every round of the consensus protocol exchanges three message types between validators:

```
                     ┌─────────────────────────────────────────┐
                     │   level L, round R: select proposer P   │
                     └────────────────────┬────────────────────┘
                                          │
                                          ▼
                          ╔═══════════════════════════════════╗
                          ║         PROPOSE                    ║
                          ║   P broadcasts a candidate block   ║
                          ║   to all validators                 ║
                          ╚═══════════════╤═══════════════════╝
                                          │
                                          ▼
                          ╔═══════════════════════════════════╗
                          ║         PRE-ENDORSE                ║
                          ║   Each validator broadcasts a      ║
                          ║   signature over (L, R, hash)      ║
                          ╚═══════════════╤═══════════════════╝
                                          │
              ┌───────────────────────────┴───────────────────────┐
              │ stake_signed * 3 > total_stake * 2 ?               │
              └───┬───────────────────────────────┬───────────────┘
                  │ yes                            │ no
                  ▼                                ▼
   ╔═══════════════════════╗            ┌─────────────────────────┐
   ║      ENDORSE           ║            │ Round R times out;       │
   ║ Each validator emits   ║            │ advance to round R+1     │
   ║ a second signature     ║            └─────────────────────────┘
   ╚═══════════╤═══════════╝
               │
               ▼
   ┌───────────────────────┐
   │ Endorsement quorum    │
   │ certificate (EQC):    │
   │ block at L is final,  │
   │ and stored with it    │
   └───────────────────────┘
```

**The two-phase commit pattern is what gives BFT consensus its safety property.** In the pre-endorsement phase, validators commit to a particular block at a particular (level, round) — they cannot pre-endorse a different block at the same (level, round) without being slashed. Only after seeing > 2/3 of stake committed in the pre-endorsement phase do validators endorse. This guarantees that two contradicting blocks cannot both gather endorsement quorums **in the same round**, because that would require > 2/3 stake to have pre-endorsed both, and pre-endorsing two different blocks at the same (level, round) is a slashable offense. It says nothing about two different rounds of the same level, which message delay alone can bring to two different blocks. The lock closes that gap: a validator that endorsed B in round r pre-endorses no other block afterwards, unless it sees a pre-endorsement certificate for that block from a round after r ([consensus-locking.md](consensus-locking.md), section 4.4).

## Message format

Every consensus message is a small JSON object signed with the hybrid key of its validator:

```python
{
    "kind": "preendorse",     # or "endorse", or "propose"
    "level": L,               # int
    "round": R,               # int
    "block_hash": hex,        # 96 characters: the hash of the block voted on
    "validator": "kn1...",    # the address of the validator that signs
    "signature": "ksig1...",  # over the canonical JSON of the fields above
}
```

A `propose` message also holds `valid_round` when it proposes a block again, and so do the pre-endorsements that answer it. Each kind is signed for its own purpose, on one network. No message carries a key: the signature is verified with the key that the registry of the state holds for the validator at the level of the message. A message from an address that is not a validator is dropped on receipt.

## The quorum certificate

A quorum certificate (QC) is a collection of signed messages of the same kind, level, round, block hash, and valid round when they sign one, from validators whose combined weight exceeds 2/3 of the total:

```python
{
    "kind": "endorse",        # or "preendorse"
    "level": L,
    "round": R,
    "block_hash": hex,        # and "valid_round": the one its pre-endorsements sign, when they sign one
    "signatures": {"kn1...": "ksig1...", ...},
}
```

Two important QCs:

- **Pre-endorsement QC (PQC):** > 2/3 of the weight pre-endorsed the same block at (L, R). It is the proof that a proposal carries when its block is proposed again in a later round.
- **Endorsement QC (EQC):** > 2/3 of the weight endorsed the same block at (L, R). It makes block L final, and travels and is stored beside it.

A QC carries every signature. Whoever holds the state before the block, its validators, their weights and their keys, checks it without asking anyone: if the total weight is `S`, a QC is valid iff `sum(weight(v) for v in signatures) * 3 > S * 2` and every signature verifies.

## Round timing

Round `r` lasts `base + r * base / 2`, with `base = max(2 s, 4 × block_time)`: 4 seconds for round 0 with the default block time of 1 second. A round has no timer for each of its phases: a validator sends each vote as soon as it can, and a level ends as soon as its certificate exists.

If a round elapses without an endorsement quorum, the next round begins. Its proposer is the one the same draw names for its number. Every level starts again at round 0.

## Equivocation and slashing

Two offenses are detectable from signed messages alone.

### 1. Double proposal

A proposer signs two different proposals for the same (level, round). Every node that sees them keeps the two messages as evidence. No rule slashes them.

### 2. Double-endorsing (or double-pre-endorsing)

A validator signs two contradictory pre-endorsements (or endorsements) at the same (L, R): two votes with the same kind, level, round, and validator, but distinct `block_hash`. The engine turns them into a `SlashingEvidence`, and the validator that saw them reports them.

Anyone can report this evidence, in a `slash_consensus_equivocation` transaction. Its operation:

1. Verifies the evidence: the form of the two votes, their two signatures with the key of their level, and that the offence was not punished before.
2. Takes 30% of the stake of the offender, and 30% of each delegation to it that was bonded at the level of the offence, after a wait ([staking.md](staking.md) §1).
3. Gives a tenth of what was taken from the stake to whoever reported.
4. Burns the rest.

Delegators are economically tied to their chosen validator's behavior ([staking.md](staking.md) §4).

## Liveness and view changes

Liveness assumes:

- **Honest majority by stake.** Less than 1/3 of the weight is byzantine.
- **Partial synchrony.** Network delays are eventually bounded.

When these assumptions hold, the protocol is live: every level finalizes within a bounded number of rounds. When they fail:

- **Network partition (< 1/3 cut off):** the larger partition continues to finalize blocks. The smaller partition stalls. On healing, the smaller partition catches up with the chain.
- **Network partition (≥ 1/3 cut off on both sides):** both sides stall. Neither can produce blocks. This is the BFT safety-vs-liveness trade-off: when stake is split too evenly, the protocol prioritizes safety (no conflicting blocks finalized) over liveness (some blocks finalize).
- **Persistent byzantine behavior:** each offence that is reported lowers the weight of its validator by 30%, after a wait. Nothing removes a validator from the set.

There is no separate "view change" protocol — the round timer mechanism handles it implicitly. A failing proposer causes the round to time out; the next round's proposer takes over.

## What this means concretely for finality

A block at level L is **final** when its endorsement quorum certificate exists. A node that takes a block takes it with that certificate, never replaces it, and builds the next level on it. Two final blocks at one level would need validators holding more than a third of the weight to sign against the rules.

## Reference implementation

[`kern/bft.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/bft.py) provides:

- `ConsensusMessage` — signed message with sign/verify methods
- `QuorumCertificate` — collection of signatures, verified on the state before its block
- `Keyring` — the identities of a validator, one or two while its key rotates
- `BftEngine` — per-node state machine with `on_proposal()`, `on_message()` callbacks
- `RoundState` — per-(level, round) state
- `SlashingEvidence` — equivocation proof with `verify()` method

Tested in [`tests/test_bft.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/test_bft.py) with scenarios covering:

- Message sign/verify round-trips
- Three-validator quorum reaching pre-endorsement → endorsement
- Insufficient-stake QCs being rejected
- QCs containing non-validators being rejected
- Equivocation evidence verification (positive and negative cases)
- State pruning for finalized levels
