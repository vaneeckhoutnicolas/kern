# Setup Guide — Delegator

**Audience**: KRN holders who want a share of the rewards of a validator, without running a node.

**Maintainer**: Nicolas Van Eeckhout (founder).

**Prerequisites**:
- KRN on a Kern network. No public network is in operation: what this guide says of Yggdrasil and Midgard is how they are planned, and its commands can be tried on a [local network](running-a-node.md)
- The identifier of that network, 64 characters of hexadecimal, from a source you trust
- The interface of a Kern node (your own, or a public one)
- A terminal with Python 3.11+ and this repository, installed. The commands below are written for a Unix shell: PowerShell does not read them as they are

**What this guide covers**: Make a key, choose a validator, delegate, read what became of the delegation, change validator, and stop.

**Estimated time**: 10 minutes for the delegation itself.

**Cost**: the fee of each transaction, the [fee floor](fee-floor.md) of the network when it is on. The wallet shows the fee before it asks.

---

## Concept refresher (one paragraph)

Kern uses **bonded delegation**: the amount you delegate leaves your spendable balance and is held by the protocol, for the validator you choose. No derivative token is minted. Your bond counts toward that validator's consensus weight after a wait (400 to 999 blocks on a devnet), and it is slashed if the validator signs two conflicting votes. When you undelegate, the bond stops weighing after the same wait. It then stays locked, and slashable for what was signed before, for the unbonding period of the network (`delegation_unbonding_blocks` in its genesis, 86,600 blocks on a devnet), and returns to your balance. When your validator proposes a block, it keeps a tenth of what it receives as its commission, and the rest is shared in proportion to what backs it. For the full rules see [staking.md](staking.md).

---

## Step 1 — Install the wallet and find a node

```bash
git clone https://github.com/vaneeckhoutnicolas/kern.git
cd kern
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

The wallet reads the address of the node in `KERN_RPC`:

```bash
# Your own node, which is also the default:
export KERN_RPC=http://127.0.0.1:8732

# A public one, once a network publishes it:
# export KERN_RPC=https://...
```

See [running-a-node.md](running-a-node.md) to run your own node.

**Verification**:

```bash
python scripts/kern_wallet.py head
# Expected: JSON with level, hash, timestamp, proposer
```

If the command fails, the address is wrong or the node is down: try another.

---

## Step 2 — Make your key and check your balance

A key is made for one network, and its address is good on that network alone:

```bash
python scripts/kern_wallet.py keygen --out mykey.json --backup-out mybackup.json --network-id <network identifier>
```

It writes two files, in clear text, readable by you alone. `mykey.json` is the one you sign with. **Keep a copy of it offline.** Whoever holds it can spend your KRN, and nobody can give it back to you. `mybackup.json` is for the day the everyday signature is broken. **Move it off this machine now**, and keep it offline: without it you would have no recourse that day. If you already have a key file for this network, use it; one made before the two files still signs, and the `rotate_key` command of the wallet passes its account to two files.

Receive KRN at the address the command prints, then:

```bash
python scripts/kern_wallet.py balance mykey.json
# Expected: the address, its balance, its nonce, and whether its key is in the registry
```

Before it signs anything, the wallet asks the node for the identifier of its network, and signs nothing when it is not the one of the key file.

---

## Step 3 — Choose a validator

```bash
python scripts/kern_wallet.py validators
# Expected: one line for each validator, its address and its weight
```

**Selection criteria** (see [staking.md](staking.md) §5):

- **Commission**: it is the same for every validator, a tenth. There is nothing to compare.
- **Weight**: avoid the largest, since that concentrates the network.
- **Presence**: a validator that is offline proposes nothing and earns nothing. The blocks of the chain name their proposer.
- **Slashing history**: a validator that signed two conflicting votes once is a warning.

For this guide, set:

```bash
export VALIDATOR="kn1..."    # the address of the validator you choose
```

---

## Step 4 — Decide how much

Keep some KRN in your balance: the transaction that ends a delegation pays its fee from it, and the KRN you delegate cannot pay anything.

One account delegates to one validator at a time. It can add to its delegation whenever it wants. To delegate to two validators at once, use two accounts.

---

## Step 5 — Delegate

```bash
python scripts/kern_wallet.py delegate mykey.json --validator $VALIDATOR --amount 100
```

The wallet shows the amount, the fee and the nonce, asks, then signs and sends. It gives the hash of the transaction, which says that the node took it, not that a block did.

**Verification**, after the next block:

```bash
python scripts/kern_wallet.py balance mykey.json
```

Your nonce has gone up by one, and your balance has gone down by the amount and the fee. If it has gone down by the fee alone, the block holds the transaction and the delegation failed: see "Common issues". The interface of a node has no path for a delegation, and does not say whether the operation of a transaction succeeded: the balance is what tells.

---

## Step 6 — Monitor your rewards

Your share is credited to your balance in each block your validator proposes, from the block that holds your delegation. Nothing is to be claimed:

```bash
python scripts/kern_wallet.py balance mykey.json
```

A validator is drawn to propose according to its weight, so the time between two credits depends on it. Kern promises no return: what a block pays depends on how much of the supply is staked, on what the treasury takes, and on your validator being there. [`tokenomics.md`](tokenomics.md) §6 gives the rule.

---

## Step 7 (optional) — Switch validators

A delegation does not move from one validator to another. To change validator, end the delegation first, then wait for the unbonding period, and delegate the same KRN when they are back in your balance:

```bash
python scripts/kern_wallet.py undelegate mykey.json

# After the unbonding period, once the balance shows the KRN again:
python scripts/kern_wallet.py delegate mykey.json --validator <the other validator> --amount 100
```

While you delegate to one validator, a delegation to another fails, and its fee is paid. The end you asked for comes after a wait, 400 to 999 blocks on a devnet, and until then the first delegation stands. Once the delegation has ended, other KRN of the same account can go to the new validator at once: only those that are unbonding wait.

During the unbonding period your KRN earn nothing, and are still slashed if the first validator is reported for a vote it signed while they backed it.

---

## Step 8 (optional) — Stop delegating

```bash
python scripts/kern_wallet.py undelegate mykey.json
```

It asks for the end of the whole delegation: there is no partial end, and an end that was asked is not taken back. Your KRN weigh and earn until that end comes, after a wait (400 to 999 blocks on a devnet), and nothing is added to the delegation meanwhile. The unbonding period starts there. They return to your balance by themselves in the block that ends it, less what a slash took. If a slash that reaches them still waits at that moment, they return once it has taken its part.

---

## Slashing risk — what you're exposed to

A validator that signs two conflicting votes, in consensus or in governance, loses **30% of its stake**, and so does each delegation that backed it at the level of that offence. The loss comes after the report, at the end of a wait.

For example, if 1,000 KRN of yours backed the validator at that level, 300 KRN are burned. Nobody receives them. KRN you delegated after that level, or whose delegation had ended before it, are not touched, with one exception: when a validator has 64 slashes waiting, the most it can have, the last two take 51% together from whoever already weighs for it when they take effect, and from whoever left it no more than `report_window_blocks` blocks before they were reported. On a devnet this can happen every 600 blocks for about a day, and take nearly everything. See [staking.md](staking.md) §4.

To limit that risk:
- Choose a validator whose operator you can identify and ask
- Split your KRN between several accounts, each with its own validator

---

## Common issues

A transaction that a node refuses costs nothing. One whose operation fails is in a block, and has paid its fee.

| Symptom | Cause | Fix |
|---|---|---|
| The wallet says that the node is on another network | The key file is for another network | Use the key file of this network, or the node of the right one |
| The node refuses the transaction | Its answer gives the reason: the nonce, the fee, the balance | Correct what it says, then send again |
| The fee was paid and nothing was delegated | The address is not one of a validator of the network, or is your own; you already delegate to another validator; the end of your delegation is asked and has not come; or the balance did not hold the amount beside the fee | Check `validators`; end the first delegation; delegate less |
| The fee was paid and nothing ended | The account has no delegation, or its end was asked already | Nothing to end |
| The balance does not move | Your validator has not proposed since | Check that the level goes up with `head`, and that the blocks name your validator as proposer |

---

## Next steps

- The rules of staking: [staking.md](staking.md)
- The issuance and the supply: [tokenomics.md](tokenomics.md)
- To run a validator: [setup-validator.md](setup-validator.md)
- To see your transactions and the weight of each validator in a browser: [Heimdall](setup-heimdall-operator.md), the explorer of this repository, run against your node. It shows a transaction as it was signed, and does not say whether a delegation succeeded.
