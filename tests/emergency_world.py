# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The world of the tests of the objects of an emergency, each object made once.

The tests of kern.emergency judge declarations, withdrawals, the messages
of the instance and first emergency blocks on the states of a small
network: four validators, each with a hybrid key and a backup key of a
backup seed of its own, kept apart from the machine that signs, as a
validator keeps it. A declaration is signed by a backup key, a signature
of SLH-DSA-SHAKE-192s that takes seconds in Python: what is signed here is
signed once for the whole run, and a test is given a new copy of it.

    validator(n), hybrid(n), backup_seed(n)    validator `n`, 0 to 3, its hybrid key and its backup seed
    first_state(), at_level(level)             the first state of the network, or that state at a level
    declared(n, ...), unsigned(n, ...)         a declaration of validator `n`: signed, or with zero bytes
    record(...)                                what the state retains of the first crisis, with the members given
    departed(state, *levels)                   a state whose history starts an emergency at these levels
    left(state, level)                         a state in an emergency that its validators have left at a level

This is no test file, and nothing in the node uses it.
"""

from __future__ import annotations

import functools
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import genesis_v1
import profile_reference as ref
from kern import continuity, emergency, keys, schemas, slhdsa
from kern import state as kern_state

VECTORS = json.loads(ref.VECTORS.read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(VECTORS["network_id"])
OTHER = bytes(range(0xC0, 0xE0))
S = "SLH-DSA-SHAKE-192s"
SEED = bytes(range(32))                         # the seed of the first derivation of the vectors of the profile


# ---------------------------------------------------------------------------
# The world: four validators, each with a backup seed of its own
# ---------------------------------------------------------------------------

def backup_seed(number: int) -> bytes:
    """The backup seed of validator `number`: kept apart from the machine
    that signs, as a validator keeps it, and not the seed of its hybrid
    key."""
    return hashlib.sha256(b"kern tests: the backup seed of validator %d" % number).digest()


@functools.lru_cache(maxsize=None)
def hybrid(number: int) -> keys.Keypair:
    return keys.Keypair(hashlib.sha256(b"kern tests: the seed of validator %d" % number).digest(), NETWORK)


@functools.lru_cache(maxsize=None)
def backup_public_key(seed: bytes) -> bytes:
    return keys.BackupKey(seed, NETWORK).public_key


def validator(number: int) -> str:
    return keys.account_address(NETWORK, hybrid(number).public_key, backup_public_key(backup_seed(number)))


@functools.lru_cache(maxsize=None)
def _first_state() -> str:
    state = genesis_v1.first_state(
        NETWORK, chain_v1.CHAIN, "json", chain_v1.address("the treasury", NETWORK),
        [chain_v1.address(f"guardian {number}", NETWORK) for number in range(3)],
        [(hybrid(number).public_key, backup_public_key(backup_seed(number)), 1_000_000) for number in range(4)],
        {}, chain_v1.PARAMETERS, chain_v1.CONSTANTS)
    kern_state.check("state", state, NETWORK)
    return json.dumps(state)


def first_state() -> dict:
    """The first state of the network: a new copy each time."""
    return json.loads(_first_state())


def anchor(level: int = 20, round_: int = 0, tag: str = "a") -> dict:
    """An anchor in three fields: the level, the round, the hash of a
    block that a node holds as sure."""
    return {"level": level, "round": round_,
            "block_hash": hashlib.sha3_384(f"kern tests: block {tag} of level {level}".encode()).hexdigest()}


def signed_once(key: keys.BackupKey | keys.EmergencyKey, message: bytes, purpose: str) -> str:
    """The text of the signature of a key built on hash functions, in its
    deterministic variant, computed once where the module computes it twice
    and compares: the same bytes, in half the time."""
    context = keys.signing_context(purpose, NETWORK)
    made = slhdsa.sign_internal(key._name, b"\x00" + bytes([len(context)]) + context + message, key._pair()[0], None)
    return keys.hash_signature_text(3 if key._name == keys.EMERGENCY_PARAMETER_SETS[3] else 2, made)


def fast_declaration(seed: bytes, holder: str, crisis: int = 1, sequence: int = 0,
                     anchored: dict | None = None) -> dict:
    """The declaration `emergency.declare` makes in its deterministic
    variant, with the signature computed once instead of twice: the same
    bytes, in half the time."""
    unsigned = {"kind": "declaration", "validator": holder, "crisis": crisis, "sequence": sequence,
                "anchor": dict(anchored or anchor()),
                "emergency_key": keys.emergency_key_text(3, keys.emergency_public_key(seed, NETWORK, 3))}
    return {**unsigned, "signature": signed_once(keys.BackupKey(seed, NETWORK), keys.canonical_json(unsigned),
                                                 "kern.emergency")}


@functools.lru_cache(maxsize=None)
def _declared(number: int, crisis: int = 1, sequence: int = 0, level: int = 20, tag: str = "a",
              seed: bytes | None = None) -> str:
    return json.dumps(fast_declaration(seed or backup_seed(number), validator(number), crisis, sequence,
                                       anchor(level, 0, tag)))


def declared(number: int, crisis: int = 1, sequence: int = 0, level: int = 20, tag: str = "a",
             seed: bytes | None = None) -> dict:
    """The declaration of validator `number`, signed by its backup key:
    made once, a new copy each time."""
    return json.loads(_declared(number, crisis, sequence, level, tag, seed))


def unsigned(number: int, **fields: Any) -> dict:
    """A declaration of validator `number` whose signature is 16,224 zero
    bytes: of its form, for a rule that refuses it before any signature is
    verified."""
    value = {"kind": "declaration", "validator": validator(number), "crisis": 1, "sequence": 0, "anchor": anchor(),
             "emergency_key": keys.emergency_key_text(3, keys.emergency_public_key(backup_seed(number), NETWORK, 3)),
             "signature": keys.hash_signature_text(2, bytes(keys.HASH_SIGNATURE_BYTES[2]))}
    return {**value, **fields}


@functools.lru_cache(maxsize=None)
def _of_the_first_seed() -> str:
    holder = keys.account_address(NETWORK, keys.Keypair(SEED, NETWORK).public_key, backup_public_key(SEED))
    return json.dumps(emergency.declare(SEED, NETWORK, holder, 1, 0, anchor(), deterministic=True))


def of_the_first_seed() -> dict:
    """A declaration made by `emergency.declare` with the seed of the first
    derivation of the vectors of the profile, whose keys they hold."""
    return json.loads(_of_the_first_seed())



# ---------------------------------------------------------------------------
# What the state retains of an emergency
# ---------------------------------------------------------------------------

def genesis() -> dict:
    return chain_v1.genesis(first_state(), NETWORK)


def record(**members: Any) -> dict:
    """The record of the first crisis of the network of these tests, with
    the members given: each withdrawal with the keys it keeps, a
    declaration that one withdraws without its signature, and, unless it
    is given, the table of backup keys that these write (section 9.31)."""
    value = emergency.first_record()
    unknown = set(members) - set(value)
    assert not unknown, unknown
    value = {**value, **members}
    value["withdrawals"] = {holder: _with_their_keys(holder, entries, value["declarations"].get(holder, ()))
                            for holder, entries in value["withdrawals"].items()}
    value["declarations"] = {holder: [_kept(entry, value["withdrawals"].get(holder, ())) for entry in entries]
                             for holder, entries in value["declarations"].items()}
    if "backup_keys" not in members:
        value["backup_keys"] = lines_of(value)
    return value


def _with_their_keys(holder: str, entries: list, declarations: Any) -> list:
    """The withdrawals of a validator, in their order. One that does not
    say which backup key signed its declaration and which emergency key
    that declaration named takes those of the declaration the record
    holds, or the key in force before it and that of the same seed."""
    done, signer = [], None
    for entry in entries:
        one = next((held for held in declarations
                    if (held["declaration"]["crisis"], held["declaration"]["sequence"]) == (
                        entry["crisis"], entry["sequence"])), None)
        if one is not None:
            found = {"backup_key": one["backup_key"], "emergency_key": one["declaration"]["emergency_key"]}
        else:
            number = _number_of(holder)
            found = {"backup_key": signer or keys.backup_key_text(backup_public_key(backup_seed(number))),
                     "emergency_key": unsigned(number)["emergency_key"]}
        done.append({**found, **entry})
        signer = entry["new_backup_key"]
    return done


def _kept(entry: dict, withdrawals: Any) -> dict:
    declaration = entry["declaration"]
    named = (declaration["crisis"], declaration["sequence"])
    if any((withdrawal["crisis"], withdrawal["sequence"]) == named for withdrawal in withdrawals):
        declaration = {name: item for name, item in declaration.items() if name != "signature"}
    return {**entry, "declaration": declaration}


def line(level: int, key: bytes | str, role: str) -> dict:
    """A line of the table of backup keys."""
    return {"level": level, "backup_key": key if isinstance(key, str) else keys.backup_key_text(key), "role": role}


def lines_of(kept: dict) -> dict:
    """The table that the declarations and the withdrawals of a record
    write, block after block."""
    table: dict[str, list] = {}
    for holder in dict.fromkeys([*kept["declarations"], *kept["withdrawals"]]):
        lines = [line(entry["level"], entry["backup_key"], "signed") for entry in kept["declarations"].get(holder, ())]
        for entry in kept["withdrawals"].get(holder, ()):
            if not any(one["backup_key"] == entry["backup_key"] and one["role"] == "signed" for one in lines):
                lines.append(line(entry["level"], entry["backup_key"], "signed"))
            lines.append(line(entry["level"], entry["new_backup_key"], "named"))
        table[holder] = sorted(lines, key=lambda one: (one["level"], one["role"] == "named"))
    return table


def included(declaration: dict, level: int, number: int | None = None) -> dict:
    """What the record keeps of a declaration a block included: the level
    of that block, and the backup key that signed it."""
    signer = backup_seed(int(number) if number is not None else _number_of(declaration["validator"]))
    return {"level": level, "backup_key": keys.backup_key_text(backup_public_key(signer)), "declaration": declaration}


def _number_of(holder: str) -> int:
    return next(number for number in range(4) if validator(number) == holder)


def silence(number: int, crisis: int = 1) -> dict:
    """What the record keeps of a pair that silenced validator `number`:
    the validator, and the crisis of the pair."""
    return {"validator": validator(number), "crisis": crisis}


def withdrawn(sequence: int, level: int, new_key: bytes, crisis: int = 1) -> dict:
    return {"level": level, "crisis": crisis, "sequence": sequence, "new_backup_key": keys.backup_key_text(new_key)}


def rotated_since(entry: dict, level: int, key: str) -> list[dict]:
    """The registry of an address that has rotated once a key built on
    hash functions authorized it: at `level` it records `key`, given by its
    text, with the backup key of its first entry, which another one held
    until then. The backup key counts at once (section 9.14)."""
    scheme = keys.scheme_of_key(key).number
    return [{**entry, "backup_key": keys.backup_key_text(bytes(48))},
            {"from": level - 1, "public_key": keys.emergency_key_text(scheme, bytes(48))},
            {"from": level, "public_key": key, "backup_key": entry["backup_key"]}]


def at_level(level: int, **constants: int) -> dict:
    """The first state, at a level, with the constants given."""
    state = first_state()
    state["level"] = level
    state["constants"].update(constants)
    return state


@functools.lru_cache(maxsize=None)
def _of_every_day() -> str:
    return schemas.sign_header(hybrid(0), {"proposer": validator(0)})


def any_signature(state: dict) -> str:
    """A text of the form of the signature that the header of the block
    after a state has in its regime (sections 9.7 and 9.33). It is the one
    of no header: no rule of what a block does to a state reads it."""
    if continuity.regime_at(state, state["level"] + 1) == continuity.NORMAL:
        return _of_every_day()
    return keys.hash_signature_text(3, bytes(keys.HASH_SIGNATURE_BYTES[3]))


def formed(state: dict, transactions: tuple | list = (), objects: tuple | list = (), proposer: int = 2,
           **header: Any) -> dict:
    """The block of the level after a state, of the form of its regime,
    with these transactions and these objects of an emergency, a state
    root of zeros and any signature. A transaction that has not the form of
    the regime is left for the form of the block to refuse."""
    everyday = continuity.regime_at(state, state["level"] + 1) == continuity.NORMAL
    try:
        root = (schemas.witness_root if everyday else emergency.emergency_witness_root)(NETWORK, transactions).hex()
    except ValueError:
        root = chain_v1.NO_ROOT
    head = {"version": 1, "level": state["level"] + 1, "payload_round": 0,
            "timestamp": chain_v1.MOMENT + state["level"] + 1, "parent_hash": "fb" * 48,
            "state_root": chain_v1.NO_ROOT, "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
            "witness_root": root, "draw_salt": "5a" * 16, "proposer": validator(proposer),
            "signature": any_signature(state), **header}
    block = {"header": head, "transactions": list(transactions)}
    if objects:
        head["emergency_root"] = schemas.emergency_root(NETWORK, objects).hex()
        block["emergency"] = list(objects)
    return block


# Periods of a few blocks that a genesis can have (section 9.12): the weights change at the multiples of 7, what is
# asked of them waits 6 blocks, an offence is reported within 10, and a delegation that stopped weighing is held for 21.
SHORT = {"epoch_blocks": 1, "backup_key_delay_blocks": 6, "declaration_blocks": 6, "weight_period_blocks": 7,
         "report_window_blocks": 10, "delegation_unbonding_blocks": 21}

FIRST_BLOCK = hashlib.sha3_384(b"kern tests: a first emergency block").hexdigest()


def departed(state: dict, *levels: int) -> dict:
    """A state whose history starts an emergency at each of the levels
    given (section 9.12), with the exit from it at the level after and the
    normal regime at the one after that, but for the last; and the status
    that its schemes have since."""
    history = [dict(entry) for entry in continuity.first_regimes()]
    for crisis, level in enumerate(levels, 1):
        if crisis > 1:
            history += [{"regime": "exit", "level": levels[crisis - 2] + 1, "crisis": crisis - 1},
                        {"regime": "normal", "level": levels[crisis - 2] + 2, "crisis": crisis - 1}]
        named = {"first_block": FIRST_BLOCK} if level < state["level"] else {}
        history.append({"regime": "emergency", "level": level, "crisis": crisis, **named})
    return {**state, "regimes": history, "schemes": [
        {"scheme": 1, "status": "retired", "retired_at": levels[0]}, {"scheme": 2, "status": "active"},
        {"scheme": 3, "status": "active"}]}


def left(state: dict, level: int) -> dict:
    """A state in an emergency, once its validators have left it at a level
    (section 9.37): the exit in its history, and in its record the level it
    started at, with the vote of one validator at the level before."""
    last = state["regimes"][-1]
    return {**state, "regimes": [*state["regimes"], {"regime": "exit", "level": level, "crisis": last["crisis"]}],
            "emergency": {**state["emergency"], "exit_votes": {state["validators"][0]["address"]: level - 1},
                          "exit_level": level}}
