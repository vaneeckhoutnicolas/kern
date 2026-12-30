# Setup Guide — Rollup Operator (Sequencer)

**Audience**: Developers who want to try the rollup framework of Kern: the batches of a sequencer, a challenge, and the program that decides it.

**Maintainer**: Nicolas Van Eeckhout (founder).

**Status**: no rollup runs on a Kern chain. The framework is a library, [`kern/rollup.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/rollup.py) and [`kern/evm/`](https://github.com/vaneeckhoutnicolas/kern/tree/main/kern/evm): the node does not call it, no transaction of the chain posts a batch, holds the bond of a sequencer or decides a challenge, and this repository has no sequencer to run as a service. What follows runs on one machine, in one Python program.

**Prerequisites**:
- Python 3.11+ and this repository, installed ([setup-developer.md](setup-developer.md), steps 1 and 2)
- Familiarity with optimistic rollups
- Reading: [rollups.md](rollups.md), [evm-fraud-proofs.md](evm-fraud-proofs.md), [forced-inclusion.md](forced-inclusion.md), [multi-frame-evm.md](multi-frame-evm.md)

**What this guide covers**: Sign a batch and post it to the model of a rollup, challenge a false one, narrow the dispute to one instruction, and let the machine decide it.

**Estimated time**: 15 minutes.

---

## Step 1 — Understand the architecture

A rollup has three roles:

1. **Sequencer**: orders the transactions of the rollup, executes them, and signs batches. A batch commits to a program and to the state before and after it.
2. **Challenger**: executes the same program, and contests a batch whose result is not its own.
3. **Referee**: `RollupState`, in `kern/rollup.py`. It takes the batches in order, opens a challenge, follows the bisection, and executes the one instruction in dispute.

In a rollup settled on a chain, the referee is part of the chain. Here it is an object of your program.

---

## Step 2 — Make the key of a sequencer

A batch is signed by the key of its sequencer, for one network, like a transaction ([api-stability.md](api-stability.md), section 9.20). Save this as `rollup_trial.py`; the steps that follow add to it:

```python
import secrets, time
from kern import keys
from kern.evm import Op, execute
from kern.rollup import Batch, FraudProof, Rollup, RollupState, program_hash

network = secrets.token_bytes(32)                       # a network drawn for this trial
sequencer = keys.Keypair(secrets.token_bytes(32), network)
challenger = keys.Keypair(secrets.token_bytes(32), network)
```

---

## Step 3 — Execute a program and describe the rollup

```python
code = bytes([Op.PUSH1, 5, Op.PUSH1, 7, Op.ADD, Op.PUSH1, 2, Op.MUL, Op.STOP])
trace = execute(network, code, gas=100_000)
roots = [state.commitment_hex(network) for state in trace.states]
print("Steps:", trace.n_steps)

rollup = RollupState(Rollup(
    rollup_id="trial-1", bridge_address=sequencer.address, sequencer_address=sequencer.address,
    sequencer_bond=0, genesis_state_root=roots[0]), network)
```

`trace.states` holds the state of the machine before the first instruction and after each one, and `roots` the commitment to each. The bond is a number that the model writes down: nothing is locked.

---

## Step 4 — Sign a false batch and post it

```python
def batch(state_root):
    made = Batch(rollup_id="trial-1", batch_index=rollup.next_batch_index(),
                 parent_state_root=rollup.current_state_root(), state_root=state_root,
                 tx_hashes=[], tx_data_hash=program_hash(network, code),
                 timestamp=int(time.time()), sequencer=sequencer.address)
    made.sign(sequencer)
    return made

false_root = "ee" * 48
print("Posted:", rollup.post_batch(batch(false_root), 1, int(time.time()), sequencer.public_key))
```

`post_batch` checks the form of the batch, its signature by the key of the sequencer, its number, the state it starts from and its date. It executes nothing: a false result is taken, until someone contests it.

---

## Step 5 — Challenge it

```python
proof = FraudProof(rollup_id="trial-1", batch_index=0, challenger=challenger.address,
                   expected_state_root=roots[-1], claimed_state_root=false_root,
                   witness_data={"n_steps": trace.n_steps})
print("Challenged:", rollup.open_challenge(proof, int(time.time())))
```

A challenge is open for 7 days after the date of the batch, unless the rollup says otherwise (`challenge_window_seconds`). It decides nothing by itself.

---

## Step 6 — Narrow the dispute to one instruction

At each round, both parties give their commitment at the middle of what is left in dispute. Here the sequencer was honest up to the last instruction:

```python
dispute = rollup.bisections[0]
while not dispute.is_ready_for_single_step:
    middle = dispute.mid
    rollup.challenge_round(0, roots[middle], roots[middle])
print("Disputed instruction:", dispute.hi)
```

---

## Step 7 — Let the machine decide

```python
print("Winner:", rollup.resolve_challenge(0, code, trace.states[dispute.lo]))
print("Batch 0:", rollup.batches[0].status.value)
print("Posted again:", rollup.post_batch(batch(roots[-1]), 2, int(time.time()), sequencer.public_key))
```

`resolve_challenge` executes the one instruction in dispute on the state both parties agreed on. The batch is reverted, with those that were built on it, and the honest one takes its number.

**Verification**:

```bash
python rollup_trial.py
```

```
Steps: 6
Posted: (True, 'ok')
Challenged: (True, 'ok')
Disputed instruction: 6
Winner: (True, 'challenger')
Batch 0: reverted
Posted again: (True, 'ok')
```

---

## Step 8 — Look at the bridge contract

`kern/rollup.py` holds the Skald code of a bridge, `BRIDGE_SKALD`: it counts what was deposited and what was released, under the invariant that the second never passes the first. It can be originated on a local network like any contract ([setup-dapp-developer.md](setup-dapp-developer.md), step 6). An execution of Skald pays nobody: `release` counts, and moves no KRN.

---

## What is missing for a rollup in service

- transactions of the chain that post a batch, open a challenge and carry its rounds
- a bond held by the chain, and what takes it
- a bridge that pays
- an execution layer beyond the Mini-EVM, which executes a part of the instructions of Ethereum ([api-stability.md](api-stability.md), section 2.8)
- a sequencer that runs as a service

---

## Next steps

- [rollups.md](rollups.md) — the framework
- [evm-fraud-proofs.md](evm-fraud-proofs.md) — the bisection
- [forced-inclusion.md](forced-inclusion.md) — the mailbox against censorship
- [multi-frame-evm.md](multi-frame-evm.md) — calls, creations and precompiles of the Mini-EVM
- Grants for contributions: [contributors-program.md](contributors-program.md)
