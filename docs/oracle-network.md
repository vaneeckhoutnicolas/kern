# Oracle Network on Kern

This document describes how the slashable attestations of Kern ([`attestations.md`](attestations.md)) and three contracts in Skald can carry the data of an oracle network: prices, energy data, telco usage, identity status, provenance, weather.

The thesis: the L1 has a token, bonds and slashing already, so that an oracle network can use them instead of having its own.

**What runs today.** The attestations are transactions of the chain, and the templates are contracts that the type checker accepts. No oracle network runs on Kern. Three limits hold for all of them: a contract reads neither an attestation nor another contract, an execution pays nobody, and the interface of a node gives the storage of a contract, not its views nor the attestations ([`api.md`](api.md)). A proof of a zero-knowledge claim is verified outside the blocks, by whoever reads it (§5).

This document covers:

- §1 — The architecture: feeders, aggregator, consumers, slashing
- §2 — The Skald templates
- §3 — Use cases beyond DeFi prices: energy, telco, identity, public goods
- §4 — Schema marketplace and verifier-key registry
- §5 — ZK-claims: privacy-preserving attestations
- §6 — Economic model: who pays whom
- §7 — Limitations

---

## 1. Architecture

The design has four roles:

```
┌──────────────┐
│  Feeder 1    │  ┐
├──────────────┤  │  Each feeder reads off-chain data and
│  Feeder 2    │  │  posts attest tx with bond:
├──────────────┤  ├─►  schema_id = "<oracle>.feed"
│  Feeder 3    │  │   subject    = "<observable>@<round>"
├──────────────┤  │   claim      = {value, timestamp, ...}
│   ...        │  │   amount     = K mukrn, the bond
├──────────────┤  │
│  Feeder N    │  ┘
└──────┬───────┘
       │
       ▼
┌──────────────────────────────┐
│  Aggregator                  │
│  - Reads the attestations    │
│    in the blocks             │
│  - Computes median /         │
│    consensus value           │
│  - Verifies feeders within   │
│    tolerance band            │
│  - Calls oracle contract's   │
│    finalize_round entry      │
│  - Itself posts a slashable  │
│    attestation: "median for  │
│    round N was X"            │
└──────┬───────────────────────┘
       │
       ▼
┌──────────────────────────────┐
│  Oracle contract             │
│  (Skald)                     │
│  - Stores finalized value    │
│  - Tracks staleness          │
│  - Enforces circuit breakers │
│  - Has views for consumers   │
└──────┬───────────────────────┘
       │
       ▼
┌──────────────────────────────┐
│  Consumer                    │
│  Reads the storage of the    │
│  contract, outside the chain │
└──────────────────────────────┘
```

### Trust assumptions

A value is as good as three assumptions:

1. Enough feeders are honest for the median to be right
2. The aggregator computes the median honestly: the contract takes the value it gives
3. Consumers verify staleness and circuit-breaker status before using values

A contradiction can be shown and costs its author: an issuer that attests two different things about one subject, while both stand, can be reported by anyone, and 30% of the larger bond is taken. A false value that is not contradicted by the same issuer costs nothing on the chain. Two feeders that disagree are not slashed: the aggregator sees the difference, and the contract counts it as an anomaly.

So the subject of a reading names its round or its moment. A feeder that attests a new price under the same subject, without having revoked the one before, contradicts itself.

---

## 2. The Skald templates

| Template | Purpose | Use case |
|---|---|---|
| [`generic-data-oracle.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/generic-data-oracle.skald) | Any data type | Energy, telco, weather, IoT, identity, supply chain |
| [`defi-price-oracle.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/defi-price-oracle.skald) | Prices specifically | DeFi consumers (lending, DEXs, derivatives) |
| [`schema-marketplace.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/schema-marketplace.skald) | Registry of schemas + least bonds | Foundation, application devs |
| [`quadratic-funding.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/quadratic-funding.skald) | Its operator relies on personhood attestations | Public goods funding rounds |

### Generic data oracle features

- **Feeder set** counted, with a k-of-n threshold
- **Tolerance band** between feeders, recorded
- **Anomaly tracking** for out-of-tolerance readings
- **Round-by-round operation** with explicit open / record / finalize lifecycle
- **Stale-round abort**: if quorum can't be reached, anyone can abort to surface the stale state
- **Pause** by network admin (emergency stop)
- **Network health score** (feeders × 100 − anomalies − failed rounds × 10) for consumer visibility

### DeFi price oracle features (in addition)

- **Decimals normalization**
- **Circuit breaker**: a change beyond a percentage in one round trips it
- **Heartbeat**: the most levels between two updates
- **Previous price snapshot** (for derivatives that need both current and previous)
- **First-round bypass** of circuit breaker (no baseline to compare)

### Schema marketplace features

- **Per-schema least bond**, recorded for who reads: the chain takes an attestation with any bond
- **Recognized issuer registry** with quality scoring
- **Version monotonic** (bump_version for schema evolution)
- **Deprecation flag** (consumers see it; historical attestations remain valid)
- **Slashing history** per schema (Foundation can identify problematic schemas)

---

## 3. Examples of schemas

These are examples of what an attestation can hold. Nobody issues them on Kern today, and none of the organisations of these sectors has a part in them. A claim holds no fraction: a number is a whole number, or a text.

| Domain | `schema_id` | `subject` | `claim` |
|---|---|---|---|
| Energy | `energy.grid-frequency-mhz` | `<region>@<minute>` | `{"frequency_mhz": 49998, "measurement_window_seconds": 60}` |
| Telco | `telco.roaming-minutes` | `<operator pair>:<destination>:<period>` | `{"minutes": 120000, "data_mb": 900000}` |
| Identity | `kyc.aml-screening` | `<address>` | `{"status": "passed", "level": "individual"}` |
| Provenance | `provenance.physical-handoff` | `<serial number>:<step>` | `{"from": "kn1...", "to": "kn1...", "location_hash": "..."}` |
| Weather | `weather.rainfall-mm-monthly` | `<region>:<month>` | `{"rainfall_mm": 45}` |
| Carbon | `esg.carbon-offset-tonnes-co2eq` | `<project>:<vintage year>` | `{"tonnes_co2eq": 10000, "verifier": "..."}` |

The subject says what the reading is about and when, so that the next reading is not a contradiction. One issuer that attests two tonnages for one project and one year, while both stand, can be reported. Two verifiers that attest two tonnages are both on record, and whoever reads them decides.

What an attestation reveals is public: the claim is in a block for good. Personal data does not belong in one ([§5](#5-zk-claims-privacy-preserving-attestations)).

---

## 4. Schema marketplace and verifier-key registry

The protocol-level attestation primitive doesn't gate schemas — anyone can use any `schema_id` string. The application-level **schema marketplace** (Skald template) lets a curator (the Foundation, or a sector consortium) publish:

- Canonical schema definitions (hash → off-chain JSON schema)
- The least bond it recommends per schema
- Recognized issuer list per schema
- Deprecation status
- Slashing statistics

Several marketplaces can stand side by side, each with its curator. Consumers choose which ones to trust.

### Verifier-key registry pattern

For ZK-claim schemas (§5), the marketplace contract can also publish the **identifier of the verifier key** of the circuit. Without this, a consumer reading a ZK attestation cannot know which circuit's verifier key to use.

The schema-marketplace contract field `schema_hash` can carry that identifier for ZK schemas. Off-chain, the full verifier key bytes are published at the URL in `documentation_url`.

---

## 5. ZK-claims: privacy-preserving attestations

### The privacy problem

The plain attestation format reveals the full claim to everyone reading the chain. For many use cases this is fine (prices are public). For others it's a deal-breaker:

| Schema | Sensitive data |
|---|---|
| `kyc.aml-screening` | Status reveals: "user passed AML" or "failed" — fine, but linking address to identity over time is bad |
| `identity.date-of-birth` | DOB is sensitive |
| `compliance.income-tier` | Income tier is sensitive |
| `kyc.source-of-funds` | Source category is sensitive |
| `account-ownership.proof` | Linking accounts compromises privacy |

### ZK-claim format

A ZK-claim payload (see [`kern/zk_claims.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/zk_claims.py)):

```python
{
    "proof_system":      "groth16-bn254",
    "verifier_key_hash": "<96 hexadecimal characters>",
    "public_inputs":     ["1775520000", "567648000"],    # texts of digits
    "proof": {
        "a": ["<x>", "<y>"],                             # G1 point
        "b": [["<x_r>", "<x_i>"], ["<y_r>", "<y_i>"]],   # G2 point
        "c": ["<x>", "<y>"],                             # G1 point
    },
    "predicate_summary": "user is over 18 years old"
}
```

Every coordinate and every public input is a text of decimal digits, without a zero in front, below the prime of BN254: these numbers pass 64 bits, which no number of canonical JSON does ([`api-stability.md`](api-stability.md), sections 9.2 and 9.23).

Such a claim is the claim of an `attest` like any other: the chain records it, and does not look at the proof. Whoever relies on it verifies the proof first.

### What verifies a proof

[`kern/zk_claims.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/zk_claims.py) is a library, outside the blocks. It needs `py_ecc`. It provides:

- `build_zk_claim(...)`: the claim, from the numbers of a proof
- `is_zk_claim(claim)` and `check_zk_claim_shape(claim)`: its form, which proves nothing
- `derive_verifier_key_hash(network_id, verifier_key)`: the identifier of a verifier key, `H("kern.zk_claims.vk", ...)` of its canonical JSON on one network
- `verify_zk_claim(network_id, claim, verifier_key_registry)`: the verification of a Groth16 proof on BN254, with the key that the registry holds under the identifier of the claim. Without that key, a claim is not verified

It holds no prover, no circuit and no verifier key.

### Reference circuits

Four circuits are described, and not written:

1. **age_threshold_v1** — "DOB + min_age_seconds ≤ now"
2. **value_threshold_v1** — "value ≥ public_threshold"
3. **account_ownership_v1** — "prover knows sk such that pubkey(sk) = public_addr"
4. **set_membership_v1** — "prover knows Merkle path proving leaf is in tree"

A later version may ship some of them, each with its trusted setup.

### What a deployment would take

1. **Circuit author** writes the Circom (or Cairo, Noir) circuit for their predicate
2. **Trusted setup** ceremony generates the proving and verifying keys (MPC ceremony, multi-party)
3. **Foundation** registers the verifying key hash in the schema marketplace under the chosen `schema_id`
4. **Provers** (the issuers — KYC providers, custodians, etc.) use the proving key to generate proofs
5. **Issuers** post attestations with ZK-claim payloads referencing the registered verifier key
6. **Consumers** read the attestation, look up the verifier key, and verify the proof with `verify_zk_claim`

---

## 6. Economic model

### Who pays what

| Actor | Pays | Receives |
|---|---|---|
| Feeder | Bond (held until its revocation and the wait after it), tx fee | Compensation from oracle consumers (set off-chain) |
| Aggregator | Bond on median attestations, tx fees for finalize_round | Compensation from oracle consumers |
| Whoever reports a contradiction | tx fee | A tenth of what is taken from the bond |
| Consumer | Compensation paid to feeders/aggregator (off-chain) | Data access |
| Schema marketplace operator | tx fees on schema lifecycle | Reputation; potentially a small per-attestation fee from consumers |
| Issuer of a contradiction | 30% of the larger bond: a tenth to whoever reports, the rest burned | — |

---

## 7. Limitations

| Limitation | Why |
|---|---|
| The feeder set is a count, not a list of addresses | Skald has no table keyed by an address |
| The aggregator computes the median outside the chain | Skald has no list |
| A contract takes the value its aggregator gives | It reads no attestation |
| A consumer contract does not read the oracle contract | Skald contracts are isolated |
| A proof of a zero-knowledge claim is not verified by the chain | The chain records a claim as it is |
| A false value that its issuer does not contradict costs it nothing | A report shows a contradiction, not an error |

A later version may lift some of these.

---

## 8. Reference

- **Skald templates**: [`generic-data-oracle.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/generic-data-oracle.skald), [`defi-price-oracle.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/defi-price-oracle.skald), [`schema-marketplace.skald`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/skald/examples/schema-marketplace.skald)
- **Python module**: [`kern/zk_claims.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/zk_claims.py)
- **Attestation primitive**: [`attestations.md`](attestations.md)
- **Tests**: [`tests/test_oracle_and_zk.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/tests/test_oracle_and_zk.py)
- **Use case integrations**: [`sto-mica.md`](sto-mica.md), [`public-goods-funding.md`](public-goods-funding.md)
