# Setup Guide — DApp Developer (Skald)

**Audience**: Developers writing smart contracts in Skald to deploy on Kern, and developers building user-facing applications that interact with Kern via RPC.

**Maintainer**: Nicolas Van Eeckhout (founder).

**Status**: no public network is in operation. The steps below run on a local network ([running-a-node.md](running-a-node.md), or step 9).

**Prerequisites**:
- Familiarity with smart contract concepts (state, entry points, gas)
- Python 3.11+ for the tooling
- A Unix shell for the commands below: PowerShell does not read them as they are
- A Kern RPC endpoint (your own node, or a public one)
- A key file for that network, whose account holds some KRN for the fees ([setup-delegator.md](setup-delegator.md), steps 1 and 2)
- Reading: [skald-language.md](skald-language.md) for the language reference

**What this guide covers**: Write a Skald contract, type-check it, test it locally, originate it on a Kern network, call it, and integrate it with a frontend.

**Estimated time**: 2-3 hours for the first contract end-to-end; subsequent contracts are faster.

**Cost**: the fee of each transaction, which the [fee floor](fee-floor.md) of the network sets by its size when it is on.

---

## Step 1 — Set up the dev environment

If you've already done [setup-developer.md](setup-developer.md), you have what you need. If not:

```bash
git clone https://github.com/vaneeckhoutnicolas/kern.git
cd kern

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"

pytest tests/test_skald.py tests/test_typecheck.py
# Expected: every test passes
```

**Verification**:

```bash
python -c "from kern.skald import interpret_origination; print('Skald loaded')"
# Expected: Skald loaded
```

---

## Step 2 — Write your first Skald contract

Create a file `mycontract.skald`:

```skald
// counter.skald — a minimal counter contract with bounded state.
//
// Demonstrates: typed storage, declared invariants, entry points,
// view functions.

contract Counter {
    storage {
        owner: address,
        value: int,
        max_value: int,
    }

    // Invariants are checked after every entry point.
    // If any invariant is violated, the call reverts atomically.
    invariant value_in_range {
        value >= 0
    }

    invariant value_bounded_by_max {
        value <= max_value
    }

    invariant owner_immutable {
        // owner is set at origination and never changes.
        // (This invariant has nothing to compare against at runtime —
        // the type system enforces immutability of fields you don't
        // reassign in any entry point. Documentation-as-invariant.)
        true
    }

    // Entry points are callable transactions.
    entry increment() {
        require value < max_value with "counter at maximum";
        value = value + 1;
    }

    entry decrement() {
        require value > 0 with "counter cannot go below zero";
        value = value - 1;
    }

    entry reset() {
        require sender == owner with "only owner can reset";
        value = 0;
    }

    // View functions are pure reads; they don't modify storage.
    view get() -> int {
        value
    }

    view percent_full() -> int {
        (value * 100) / max_value
    }
}
```

---

## Step 3 — Type-check the contract

A contract whose types are wrong is refused at its origination, and the fee is paid. Check it first:

```bash
python <<PYEOF
from kern.skald.typecheck import type_check

with open("mycontract.skald") as f:
    source = f.read()

errors = type_check(source)
if errors:
    for e in errors:
        print(f"ERROR: {e}")
else:
    print("Type check passed.")
PYEOF
```

**Expected output**: `Type check passed.`

If there are errors, fix them. The type checker covers, among others:
- Storage field types match assignments
- The conditions of `if`, `require` and invariants are booleans
- Every name is declared, and a parameter is used by its type
- A function returns the type it declares

See [typecheck.md](typecheck.md) for the full type-system reference.

---

## Step 4 — Test the contract locally (without deploying)

Use the interpreter directly to simulate:

```bash
python <<PYEOF
from kern.skald import interpret_call, interpret_origination, SkaldError

with open("mycontract.skald") as f:
    src = f.read()

# Simulate origination — initialize storage
storage = interpret_origination(src, {
    "owner": "kn1ownerAddress",
    "value": 0,
    "max_value": 100,
})
print("Initial storage:", storage)

# Simulate calls
storage = interpret_call(src, storage, "increment", {},
                        sender="kn1someone", amount=0, self_addr="kn1counter")
print("After increment:", storage)

storage = interpret_call(src, storage, "increment", {},
                        sender="kn1someone", amount=0, self_addr="kn1counter")
print("After 2 increments:", storage)

# Test invariant enforcement
try:
    s = interpret_origination(src, {
        "owner": "kn1ownerAddress",
        "value": -5,           # violates value >= 0
        "max_value": 100,
    })
except SkaldError as e:
    print("Invariant violation caught:", e)

# Test access control
try:
    interpret_call(src, storage, "reset", {},
                  sender="kn1someone", amount=0, self_addr="kn1counter")
except SkaldError as e:
    print("Access control enforced:", e)
PYEOF
```

**Expected output**:
```
Initial storage: {'owner': 'kn1ownerAddress', 'value': 0, 'max_value': 100}
After increment: {..., 'value': 1, ...}
After 2 increments: {..., 'value': 2, ...}
Invariant violation caught: ...
Access control enforced: require: only owner can reset
```

---

## Step 5 — Set environment for the target network

```bash
# Your node, or a public one once a network publishes it:
export KERN_RPC=http://127.0.0.1:8732

# Your key file, which names the network it is for:
export MY_KEY=/path/to/mykey.json
```

The wallet of the repository has no command for contracts: the two steps below build their transactions in Python, with the modules the node itself uses. These modules are not a frozen interface ([api-stability.md](api-stability.md), section 3.2). Save what they share as `kern_client.py`:

```python
import json, os, urllib.request
from kern import keyfile, keys, schemas

RPC = os.environ["KERN_RPC"]
held = keyfile.load(os.environ["MY_KEY"])
me, address = keyfile.identity(os.environ["MY_KEY"], held.network_id)

def get(path):
    return json.loads(urllib.request.urlopen(RPC + path).read())

def send(kind, fee, **fields):
    """Signs a transaction, gives it to the node, and returns its identifier."""
    health, nonce = get("/chain/health"), get(f"/chain/nonce/{address}")
    assert health["network_id"] == held.network_id.hex(), "this node is on another network"
    tx = {"kind": kind, "sender": address, "nonce": nonce["nonce"], "fee": fee,
          "gas_limit": 10_000, "chain_id": health["chain_id"], **fields}
    if not nonce["has_key"]:                    # the first transaction of an account
        tx["public_key"] = keys.public_key_text(me.public_key)
        tx["backup_key"] = keys.backup_key_text(me.backup_key)
    tx["signature"] = schemas.sign_transaction(me, tx)
    urllib.request.urlopen(urllib.request.Request(
        RPC + "/chain/inject_transaction", data=keys.canonical_json(tx))).read()
    return schemas.transaction_id(held.network_id, tx)
```

---

## Step 6 — Originate the contract on-chain

```python
from kern import keys
from kern_client import address, held, send

with open("mycontract.skald") as f:
    source = f.read()

identifier = send("originate", fee=30_000, code=source,
                  initial_storage={"owner": address, "value": 0, "max_value": 100})
print("Contract:", keys.contract_address(held.network_id, identifier))
```

The address of a contract is computed from the identifier of the transaction that creates it. The fee is in mukrn, and the floor of a devnet asks 100 mukrn and 2 more for each byte of the transaction, its signature and its code included.

A block takes few originations and few calls: `creations_per_block` and `calls_per_block`, in the genesis of the network, 1 each on a devnet. The others wait for the next blocks.

**Verification**, after the next block:

```bash
curl -s $KERN_RPC/chain/contract/<contract-address> | python -m json.tool
# Expected: {"address": "...", "code": "...", "storage": {"max_value": 100, "owner": "...", "value": 0}}
```

A `404` after your nonce has gone up means that the origination failed: its transaction is in a block, its fee is paid, and nothing was created. The node does not say why: run step 4 again with the same initial storage.

---

## Step 7 — Call the contract

```python
from kern_client import send

send("call", fee=20_000, recipient="<contract-address>", amount=0, entry="increment", params={})
```

**Verification**: ask for the contract again. `value` is 1, then 2 after another call.

A call whose `require` refuses, or that breaks an invariant, changes nothing and pays its fee. Its `amount`, the KRN sent with the call, does not move.

When the call succeeds, its `amount` goes to the address of the contract and stays there: an execution pays nobody, and no transaction takes it out. Call with an `amount` of 0.

---

## Step 8 — Integrate with a frontend

For a web frontend, your application typically:

1. Has a wallet that holds the key of the user and signs
2. Connects to the interface of a Kern node
3. Builds a transaction, has it signed, and sends it

There is no wallet for a browser and no library in JavaScript in this repository. A frontend can leave the signing to a backend in Python, as in step 5, or implement it: [api-stability.md](api-stability.md), sections 9.2 to 9.5, gives the form of a transaction and what is signed, with test vectors, and [hybrid-signatures.md](hybrid-signatures.md) the keys and the signature.

The key endpoints for a DApp frontend:

| Endpoint | Use |
|---|---|
| `GET /chain/head` | The last final block. A transaction in a final block is final: there are no confirmations to count |
| `GET /chain/contract/{addr}` | Read contract storage to display in UI |
| `GET /chain/balance/{addr}` | Display user's balance |
| `GET /chain/nonce/{addr}` | The nonce of the next transaction, and whether it carries the keys of the account |
| `POST /chain/inject_transaction` | Submit a signed transaction |

---

## Step 9 — Test on a local devnet (recommended for development)

Use the devnet bootstrap script to spin up a 3-validator local network:

```bash
cd /path/to/kern
python networks/devnet_bootstrap.py --validators 3 --out ./mydevnet
cd mydevnet
docker compose up -d
```

Each validator exposes an RPC port (18732, 18733, 18734). Set `KERN_RPC=http://localhost:18732` and develop against this local network. Its keys are public and its KRN are worth nothing.

When done:
```bash
docker compose down
```

---

## Step 10 — Skald best practices

| Practice | Why |
|---|---|
| Declare every invariant you can | The node checks them after every call, and a call that breaks one changes nothing |
| Use `require ... with "msg"` for all access control | Whoever runs the contract locally reads the message |
| Keep the storage small | What a contract adds to the state is bounded in each block, and each byte of a transaction is paid |
| Write views for what others read | They are run by the interpreter outside a transaction. The interface of the node has no path for a view: it gives the storage |
| Type-check before originating | A contract is never removed nor changed once it is created |
| Test invariant violations explicitly | It shows that your safety properties hold |
| Count your steps | An execution has 10,000 steps, invariants included ([skald-language.md](skald-language.md), "Bounds"), and the language has no loop |
| One concern per contract | A contract cannot call another one |

---

## Common issues

| Symptom | Cause | Fix |
|---|---|---|
| Type-check errors before origination | Code uses undeclared field or wrong type | Re-read [skald-language.md](skald-language.md) for grammar |
| `invariant ... violated` in step 4 | The initial storage doesn't satisfy the invariants | Fix the initial values |
| The node answers `400` | The reason is in the answer: the nonce, the fee, the balance, a field | Correct what it says |
| The node answers `429` | Too many originations or calls wait already | Send it again after a few blocks |
| The nonce went up and nothing changed | The operation failed: a wrong entry name, a parameter missing or of the wrong type, a `require` | Run the same call in step 4 |
| `404` on the contract | The origination is not in a block yet, or failed | Look at your nonce, then at step 6 |

---

## Next steps

- [skald-language.md](skald-language.md) — full Skald reference: grammar, semantics, examples
- [typecheck.md](typecheck.md) — static type system details
- [api.md](api.md) — RPC endpoint reference
- [setup-heimdall-operator.md](setup-heimdall-operator.md) — run Heimdall during development; its pages show your transactions. The storage of your contract is at `/chain/contract/<address>`, on the interface of the node
- Example contracts in `kern/skald/examples/` (counter.skald, vault.skald, plus eight templates: three for securities, two for public goods, two for oracles and a marketplace of schemas)
