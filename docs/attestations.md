# Slashable Attestations

> The rules of this page are in sections 9.5, 9.12 and 9.16 of [`api-stability.md`](api-stability.md), and what a slash takes in section 9.17 of [`api-stability.md`](api-stability.md), with their vectors. This page says them in words; where they differ, those sections hold.

This document specifies Kern's **slashable attestation primitive**.

An *attestation* is a signed claim by an issuer about a subject under a schema. If the issuer later signs a CONTRADICTORY claim about the same (schema_id, subject) pair, anyone can report it: a part of the bond of the issuer is taken, and whoever reports receives a tenth of what is taken.

Models of an oracle network ([`oracle-network.md`](oracle-network.md)) and of the accounts of a securities offer ([`sto-mica.md`](sto-mica.md)) are written beside it. No contract reads an attestation today (section 9).

---

## 1. Why this exists

An issuer that says two contradictory things about one subject can be shown to have done so, by the two things it signed. The primitive makes that cost something:

1. Issuer posts a bond when attesting
2. Issuer signs a claim (price, KYC status, identity, energy measurement, telco subscriber count — anything)
3. If the issuer contradicts itself for the same (schema, subject) pair, the two attestations are in the state, side by side
4. Anyone can report them; a part of the bond is taken, and whoever reports receives a tenth of it

It punishes a contradiction, not an error: an issuer that says one false thing, and never the contrary, is not slashed. Two issuers that say different things are not slashed either: whoever reads them decides whom to trust.

---

## 2. The mental model

An attestation is **(issuer, schema_id, subject, claim, bond)**:

- **issuer**: the kn1 address making the claim, which signs the transaction.
- **schema_id**: an open string identifying the schema, dotted-namespace convention (e.g., `price.btc-usd`, `kyc.aml-screening`, `energy.grid-frequency-hz`).
- **subject**: what the claim is about (e.g., `BTC`, `kn1userAddress`, `EU-grid-region-CWE`).
- **claim**: the actual data, a JSON object without fractions: a number is a whole number of 64 bits at most, and what does not fit is written as a text ([`api-stability.md`](api-stability.md), section 9.5).
- **bond**: the KRN held with the attestation, the `amount` of its transaction. It can be 0.

**Equivocation** means: same `(issuer, schema_id, subject)` with two attestations whose claims differ, whose validity windows overlap (neither was revoked before the other was issued).

Two claims differ when their canonical JSON differs, in which the keys of an object are sorted. `{"passed": true}` and `{"passed": 1}` differ; the order in which the keys were written does not count. Two attestations of one issuer about one subject that stand together either have equal claims, or are evidence against that issuer.

So what changes with time goes in the subject. An issuer that gives a price every hour under the subject `BTC` contradicts itself at the second one, unless it revokes the first before it issues the second. Under the subjects `BTC@493200` and `BTC@493201`, it does not.

A `slash_attestation_equivocation` takes 30% of the larger bond; whoever sends it receives a tenth of that, and the rest is burned.

---

## 3. Transactions

The three kinds are built like any transaction ([`api-stability.md`](api-stability.md), section 9.5). The wallet of the repository has no command for them: in Python, `send` is the function that step 5 of [`setup-dapp-developer.md`](setup-dapp-developer.md) gives.

### `attest`

Records an attestation.

```python
issued = send("attest", fee=20_000, amount=1_000_000, params={          # 1 KRN of bond
    "schema_id": "price.btc-usd", "subject": "BTC@493200",
    "claim": {"price_usd": 70000, "timestamp": 1775520000}})
```

The bond leaves the balance of the issuer and is held with the attestation. The identifier of an attestation is `H("kern.attestation.id", ...)` of the canonical JSON of its issuer, its schema, its subject, its claim and the nonce of its transaction: whoever has them can compute it, and an issuer that states one thing twice has two attestations. `schemas.attestation_id(network_id, tx)` gives it.

### `revoke_attestation`

Says that an attestation no longer stands. Only its issuer can, once.

```python
send("revoke_attestation", fee=20_000, params={"attestation_id": "<identifier>"})
```

**The bond does not return at once.** It stays held for `attestation_unbonding_blocks`, a constant of the network (86,400 blocks on a devnet), and returns by itself after that.

**A revocation does not erase a contradiction.** If the two attestations stood together, they can still be reported after one of them is revoked, as long as one of their bonds is held. An attestation that was slashed cannot be revoked: it holds no bond.

### `slash_attestation_equivocation`

Reports a contradiction. Anyone can.

```python
send("slash_attestation_equivocation", fee=20_000, params={
    "attestation_id_1": "<identifier>", "attestation_id_2": "<identifier>"})
```

It succeeds when:

1. Both attestations are in the state, and are not the same
2. They are of one issuer, under one `schema_id` and about one `subject`
3. Their claims differ
4. Neither was revoked before the other was issued
5. Neither is slashed already
6. There is something to take: a larger bond of 4 mukrn at least

Then:

- 30% of the larger bond is taken: a tenth of it goes to whoever reports, and the rest is burned
- What is left of the two bonds returns to the issuer
- Both attestations stay in the state, `slashed`: a contradiction is punished once

---

## 4. State layout

```python
state["attestations"] = {
    "<identifier>": {
        "issuer":     "kn1...",
        "schema_id":  "price.btc-usd",
        "subject":    "BTC@493200",
        "claim":      {"price_usd": 70000, "timestamp": 1775520000},
        "bond":       1000000,
        "issued_at":  12345,            # the level of the block that records it
        "slashed":    False,
        # "revoked_at": 12900           # once it is revoked
    },
    ...
}
```

The state keeps every attestation. An attestation stands from the block that records it to the one that revokes it.

---

## 5. Slashing math

| | |
|---|---|
| What is taken | `bond * 30 / 100` of the larger of the two bonds, rounded down |
| Whoever reports | A tenth of it, rounded down |
| Burned | The rest |

Example: a bond of 1 000 000 mukrn (1 KRN) → 300 000 taken → 30 000 to whoever reports → 270 000 burned, and 700 000 returns to the issuer.

These rates are rules of the structure version: no vote changes them.

---

## 6. Reading attestations

The interface of a node has no path for the attestations ([`api.md`](api.md)). What a client can read is the blocks, `/chain/block/{level}`: each `attest` is there as it was signed, with the revocations and the reports. A block does not say whether the operation of a transaction succeeded: a client that wants to know which attestations stand applies the blocks as a node does, with `kern/transition.py`, or reads the state of its own node.

---

## 7. Common schemas

These are examples, and nothing enforces them. A `schema_id` is 1 to 128 letters, digits, full stops, hyphens and underscores. No claim holds a fraction.

| Schema ID | Subject | Claim shape | Use case |
|---|---|---|---|
| `price.fiat-usd` | symbol and hour (e.g., `"BTC@493200"`) | `{"price": int, "timestamp": int}` | Price feeds |
| `price.fiat-eur` | symbol and hour | `{"price": int, "timestamp": int}` | Price feeds |
| `kyc.aml-screening` | user kn1 address | `{"status": "passed"\|"failed", "level": "individual"\|"corporate"}` | STO compliance |
| `kyc.accredited-investor` | user kn1 address | `{"is_accredited": bool, "jurisdiction": str}` | STO investor qualification |
| `identity.proof-of-personhood` | user kn1 address | `{"is_human": bool, "method": "biometric"\|"vouching"}` | Quadratic funding Sybil resistance |
| `energy.grid-frequency-mhz` | grid region and minute | `{"frequency_mhz": int, "timestamp": int}` | Energy market settlement |
| `energy.consumption-kwh` | meter id and interval | `{"kwh": int, "interval_start": int, "interval_end": int}` | Smart-grid billing |
| `telco.subscriber-count` | operator id and date | `{"count": int, "as_of": int}` | Inter-operator settlement |
| `weather.temperature-mc` | location id and hour | `{"temp_millidegrees_c": int, "timestamp": int}` | Parametric insurance |
| `reputation.contributor-score` | user kn1 address | `{"score": int}` | Web-of-trust |

For schemas that should evolve (versioned), append a version: `price.fiat-usd.v2`.

---

## 8. Design choices and tradeoffs

### Why no per-schema authorization?

The protocol allows ANY address to attest under ANY schema. This is deliberate:

- Consumers of attestations decide which issuers they trust (off-chain or via a Skald contract). The protocol doesn't pick winners.
- The slashing penalty is the protocol-level enforcement, not access control.
- Schema marketplaces (a layer above this primitive) can publish lists of "approved issuers per schema" if needed.

### Why content-addressed IDs instead of monotonic indices?

Deterministic IDs let off-chain systems compute the ID before submission.

### Why bond is optional?

Different schemas have different stakes:
- Price oracle: high bond essential
- Public reputation: low bond OK
- One-off audit attestation: bond may be unnecessary

The protocol allows zero-bond attestations but consumers of attestations should weight low-bond claims accordingly.

### Why does revocation NOT prevent past-equivocation slashing?

If a revocation erased a contradiction, an issuer could attest A, attest B while A stands, then revoke one of the two before anyone reports them. A revocation says "no longer current", and leaves what stood before it. An issuer that changes its mind revokes A first, and issues B in a later block.

### Why keep a slashed record instead of deleting it?

It says that the contradiction was punished, so that it is not punished twice, and it stays readable.

---

## 9. Composing with Skald contracts

A Skald contract cannot read the attestation registry yet: Skald has four built-in identifiers, `sender`, `amount`, `self` and `balance`, and no built-in function ([`skald-language.md`](skald-language.md)).

A built-in that reads the latest attestation of an issuer for a subject, `attestation_latest`, is planned and not written. The sketch below shows what a contract could look like with it. It is not Skald of today: the reader refuses it.

```text
contract PriceConsumer {
    storage {
        oracle_issuer: address,
        last_price: int,
        last_update_level: int,
    }

    // Called periodically — refreshes the price from the attestation registry.
    entry refresh_price() {
        // Read the latest attestation by oracle_issuer for "price.btc-usd"/"BTC"
        let latest = attestation_latest(oracle_issuer, "price.btc-usd", "BTC");
        require latest.bond >= 100000 with "oracle bond too low for trust";
        require latest.issued_at_level > last_update_level with "stale";
        last_price = latest.claim.price;
        last_update_level = latest.issued_at_level;
    }
}
```

---

## 10. Limitations and future work

- Two claims are equal only if their canonical JSON is the same: there is no tolerance, for a price for instance.
- The chain does not look inside a claim: no schema is checked on chain.
- A contract cannot read an attestation (section 9), and the interface of a node does not give them (section 6).
- The state keeps every attestation: nothing removes one.

A later version may add what is above: schemas published with a least bond and a tolerance, and a way to read attestations. Claims that a zero-knowledge proof backs have a form and a verifier in [`kern/zk_claims.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/zk_claims.py), outside the blocks: the chain records such a claim like any other, and does not check its proof ([`oracle-network.md`](oracle-network.md), §5).

---

## 11. Reference

- **Implementation**: `attest` and `slash` in [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py), and the forms in [`kern/schemas.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/schemas.py) and [`kern/state.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/state.py)
- **Vectors**: `tests/vectors/kern/schemas.json`, which `tests/test_transition.py` compares with the code
- **Oracle use case**: [`oracle-network.md`](oracle-network.md)
- **Tokenized securities**: [`sto-mica.md`](sto-mica.md)
- **Public goods funding use case**: [`public-goods-funding.md`](public-goods-funding.md)
