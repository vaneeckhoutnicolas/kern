# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""States, transactions, blocks and votes of structure version 1 for the tests.

What a test of the consensus needs before it can say anything: a first
state whose validators have real keys, transactions and blocks that are
really signed, votes, a certificate. Each helper builds one of them with
kern.keys, kern.schemas, kern.state and kern.transition, and what it
builds is an object of its schema (docs/api-stability.md, section 9):

    first_state(validators, funded)     a state of level 0: these validators, their weights, their real keys
    genesis(state)                      the genesis of a first state: the block of level 0 is computed from it
    sent(pair, kind, nonce, ...)        a transaction of an identity, signed
    rotation(pair, nonce, newer)        its `rotate_key` to the hybrid key of another identity
    block(state, parent, proposer, transactions)    the block of the next level, signed by its proposer
    vote(pair, kind, level, round_, block_hash)     a vote, signed
    proposal(pair, level, round_, block_hash)       a propose message, signed
    certificate(block, pairs)           the certificate of these validators for a block
    chain(levels)                       a small chain: each block proposed by the validator the draw names

What is built is of the network of the keys that are given: an identity
signs for its own network alone (kern.keys). An identity signs what
names its address, unless another signer is given: the key a rotation
brought, or a key that should not have signed.

A helper judges nothing. It builds what it is asked for, so that a test
can build what a rule refuses as well as what it accepts: a block signed
by a validator the draw does not name, the vote of an account that is no
validator, a certificate without a quorum. One limit: `block` asks
`transition` for the root of the state, and so raises, as `transition`
does, on a proposer that is no validator; a test that needs such a
header signs it itself.

Signatures are drawn at random: two signatures of the same bytes differ,
and so can their lengths (kern.composite). The identifier of a
transaction and the hash of a block do not read a signature, but the
witness root of a block does, and the hash of that block with it. From
one run of the tests to the next, a block that holds a transaction has
another hash, its transactions other sizes, and the draws of the epochs
after it another seed. A test compares none
of these with a constant: it computes what it expects from the objects
it holds.

Nothing here reads a clock: a block is dated from its parent.

The fee floor is on in a first state built here, at the values of the
first state of the vectors, and `FEE` is above the floor of any
transaction: this is a choice of these helpers, and says nothing of what
a network sets. A test turns it off by name.

A first state and its genesis are built by scripts/genesis_v1.py, the
program that writes a genesis: there is one builder, and these helpers
give it the values of the tests.

This is no test file, and nothing in the node uses it.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path
from typing import Any, Callable, Mapping, Optional, Sequence

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import genesis_v1
import identities_v1
from kern import keys, schemas, transition
from kern import state as kern_state

CHAIN = "kern-devnet"                           # the `chain_id` of the states and the transactions built here
MOMENT = 1_794_000_000                          # the `timestamp` of a genesis, in seconds since 1 January 1970
NO_ROOT = "00" * keys.HASH_BYTES                # the `state_root` of a block that leads to no state
# What stands for the signature of a header while the root it commits to is computed: a text of the form of a
# signature (3,309 bytes of ML-DSA, then a DER sequence of six bytes), which no key made. `transition` checks the
# form of a block and reads no signature of its header.
UNSIGNED = keys.signature_text(bytes(3_309) + bytes([0x30, 6]) + bytes(6))

# The nine parameters of a first state when a test names none: those of the first state of the vectors, with
# the fee floor on.
PARAMETERS = {
    "i_min_ppm": 2_500, "i_max_ppm": 60_000, "target_staking_ratio_ppm": 500_000, "target_block_time_ms": 1_000,
    "treasury_share_ppm": 50_000, "fee_floor_enabled": True, "fee_floor_base": 100,
    "fee_floor_per_byte": 2, "max_block_bytes": 1_048_576,
}
# The twenty seven constants of a first state when a test names none: those of the vectors, with periods of a few
# hundred blocks, and bounds of the creations and the calls of a block, and of what they add to the state, that a test
# reaches only when it names them.
CONSTANTS = {
    "epoch_blocks": 100, "weight_period_blocks": 500, "delegation_unbonding_blocks": 1_000,
    "report_window_blocks": 300,
    "attestation_unbonding_blocks": 150,
    "protocol_proposal_blocks": 100, "protocol_exploration_blocks": 100, "protocol_cooldown_blocks": 100,
    "protocol_adoption_blocks": 100, "treasury_proposal_blocks": 200, "treasury_vote_blocks": 100,
    "guardian_delay_blocks": 50, "treasury_release_blocks": 150,
    "protocol_bond": 100_000_000, "treasury_bond": 10_000_000,
    "backup_key_delay_blocks": 400, "min_block_seconds": 1,
    "behind_seconds": 30, "declaration_blocks": 400, "emergency_round_ms": 5_000,
    "creations_per_block": 1_024, "calls_per_block": 1_024, "contract_bytes_per_block": 1_073_741_824,
    "rescue_fee": 1_000_000, "rescues_per_block": 4, "emergency_min_block_seconds": 5,
    "exit_delay_blocks": 6,
}
# The periods of a network that holds value, for the tests of what a node refuses of one: the wait of the note, a period
# of the weights an epoch longer, a window of reports of a day, and the period and the window, for which a delegation
# that has stopped weighing is held; the time between the votes for the exit from an emergency and that exit; and the
# phases of the two tracks of the governance up to the end of the last vote, which last that wait together.
VALUED = {"epoch_blocks": 14_400, "weight_period_blocks": 1_224_000, "delegation_unbonding_blocks": 1_310_400,
          "report_window_blocks": 86_400, "backup_key_delay_blocks": 1_209_600, "declaration_blocks": 1_209_600,
          "exit_delay_blocks": 86_400,
          "protocol_proposal_blocks": 302_400, "protocol_exploration_blocks": 302_400,
          "protocol_cooldown_blocks": 302_400, "protocol_adoption_blocks": 302_400, "treasury_proposal_blocks": 604_800,
          "treasury_vote_blocks": 604_800}
# The fee of a transaction built here: above the floor of the largest transaction there is, at the parameters
# above (100 + 2 * 131,072), so that a block is charged whatever it holds.
FEE = 300_000
STAKE = 1_000_000                               # the weight of each validator of a small chain, unless one is given
FUNDS = 1_000_000_000                           # what each of them holds at first, for the fees of what it sends


def address(name: str, network_id: bytes = identities_v1.NETWORK) -> str:
    """An address of a network that nobody holds a key for: the hash
    inside it is the hash of a name. For an account that only receives,
    the treasury, a guardian that signs nothing."""
    return keys.address_from_hash(network_id, hashlib.sha3_384(b"kern tests: " + name.encode("utf-8")).digest())


def carried(pair: keys.Keypair) -> dict:
    """The two keys of an identity as texts: what its first transaction
    carries, and what an entry of the key registry holds."""
    return {"public_key": keys.public_key_text(pair.public_key), "backup_key": keys.backup_key_text(pair.backup_key)}


def _chosen(defaults: Mapping[str, Any], named: Mapping[str, Any]) -> dict:
    """A table of a first state: its values here, but those a test names."""
    unknown = sorted(set(named) - set(defaults))
    if unknown:
        raise ValueError(f"not a name of this table: {', '.join(unknown)}")
    return {**defaults, **named}


def first_state(validators: Sequence[tuple[keys.Keypair, int]], funded: Mapping[str, int] = {},
                parameters: Mapping[str, Any] = {}, constants: Mapping[str, int] = {}) -> dict:
    """A state of level 0 (section 9.12): these validators, in this order,
    each with its weight as its stake and its two real keys in the
    registry from level 0, and the accounts of `funded` with what each
    holds. A funded account has no key: its first transaction brings it.
    The treasury and the three guardians are addresses nobody holds a
    key for.

    Its parameters and its constants are PARAMETERS and CONSTANTS, but
    those a test names: `parameters={"fee_floor_enabled": False}` turns
    the fee floor off, `constants={"epoch_blocks": 2}` makes an epoch of
    two blocks. Raises ValueError on a name that is not one of theirs.
    The state is the one `genesis_v1.first_state` builds from these
    values, on the network of the keys."""
    network_id = validators[0][0].network_id
    chosen_parameters, chosen_constants = _chosen(PARAMETERS, parameters), _chosen(CONSTANTS, constants)
    return genesis_v1.first_state(
        network_id, CHAIN, "json", address("the treasury", network_id),
        [address(f"guardian {number}", network_id) for number in range(3)],
        [(pair.public_key, pair.backup_key, weight) for pair, weight in validators], funded,
        chosen_parameters, chosen_constants)


def genesis(state: Mapping[str, Any], network_id: bytes = identities_v1.NETWORK, timestamp: int = MOMENT) -> dict:
    """The genesis of a first state (section 9.15), as `genesis_v1.genesis`
    writes it. The block of level 0, the parent of the block of level 1,
    is what kern.state.first_header computes from it: it reads the network
    and the moment, which no state holds."""
    return genesis_v1.genesis(network_id, timestamp, state)


def sent(pair: keys.Keypair, kind: str, nonce: int, signer: Optional[keys.Keypair] = None, **fields: Any) -> dict:
    """A transaction of an identity (section 9.5), signed by its key
    unless another signer is given. The fields of its kind are given by
    name, and so are the two keys a first transaction carries. Its fee is
    FEE unless another is given."""
    tx = {"kind": kind, "sender": pair.address, "nonce": nonce, "fee": FEE, "gas_limit": 10_000,
          "chain_id": CHAIN, **fields}
    return {**tx, "signature": schemas.sign_transaction(signer or pair, tx)}


def rotation(pair: keys.Keypair, nonce: int, newer: keys.Keypair, signer: Optional[keys.Keypair] = None) -> dict:
    """The `rotate_key` of an identity to the hybrid key of another one
    (note, section 6.4): signed by the key it replaces, unless another
    signer is given, and by the key it brings. The backup key it records
    is one nobody holds, the hash of the new public key: a rotation
    proves nothing of a backup key, and no tree is built for this one."""
    params = {"new_public_key": keys.public_key_text(newer.public_key),
              "new_backup_key": keys.backup_key_text(hashlib.sha3_384(newer.public_key).digest())}
    tx = sent(pair, "rotate_key", nonce, signer, params=params)
    return {**tx, "second_signature": schemas.sign_transaction(newer, tx, "kern.rotate")}


def block(state: Mapping[str, Any], parent: Mapping[str, Any], proposer: keys.Keypair,
          transactions: Sequence[Mapping[str, Any]], round_: int = 0, signer: Optional[keys.Keypair] = None,
          salt: str = "5a" * 16) -> dict:
    """The block of the next level on a state (section 9.7), first
    proposed at a round: the hash of its parent, the root of the state
    `transition` says it leads to, the least moment `cadence` accepts,
    and the signature of the proposer that is given, unless another
    signer is. `parent` is the header of the block before it, or the
    block of level 0 of a genesis. `salt` is its `draw_salt`, which a
    proposer draws and a test gives.

    When the transactions make the block invalid it leads to no state:
    its header commits to NO_ROOT, and the block is refused for the rule
    it breaks."""
    network_id = proposer.network_id
    header = {
        "version": 1, "level": state["level"] + 1, "payload_round": round_,
        "timestamp": parent["timestamp"] + state["constants"]["min_block_seconds"],
        "parent_hash": schemas.block_hash(network_id, parent).hex(), "state_root": NO_ROOT,
        "txs_root": schemas.txs_root(network_id, transactions).hex(),
        "witness_root": schemas.witness_root(network_id, transactions).hex(), "draw_salt": salt,
        "proposer": proposer.address,
    }
    led = transition.transition(network_id, state, {"header": {**header, "signature": UNSIGNED},
                                                    "transactions": list(transactions)})
    if led["valid"]:
        header["state_root"] = kern_state.state_root(network_id, led["state"]).hex()
    return {"header": {**header, "signature": schemas.sign_header(signer or proposer, header)},
            "transactions": list(transactions)}


def vote(pair: keys.Keypair, kind: str, level: int, round_: int, block_hash: str,
         signer: Optional[keys.Keypair] = None, valid_round: Optional[int] = None) -> dict:
    """A vote of a validator for a block (section 9.6), `preendorse` or
    `endorse`, signed in the context of its kind, by its key unless
    another signer is given. `valid_round` is given when a pre-endorsement
    answers a proposal that has one."""
    message: dict[str, Any] = {"kind": kind, "level": level, "round": round_, "block_hash": block_hash,
                               "validator": pair.address}
    if valid_round is not None:
        message["valid_round"] = valid_round
    return {**message, "signature": schemas.sign_message(signer or pair, message)}


def proposal(pair: keys.Keypair, level: int, round_: int, block_hash: str, valid_round: Optional[int] = None,
             signer: Optional[keys.Keypair] = None) -> dict:
    """The propose message of a validator for a block at a round (section
    9.6), signed by its key unless another signer is given. `valid_round`
    is given when the block is proposed again."""
    message: dict[str, Any] = {"kind": "propose", "level": level, "round": round_, "block_hash": block_hash,
                               "validator": pair.address}
    if valid_round is not None:
        message["valid_round"] = valid_round
    return {**message, "signature": schemas.sign_message(signer or pair, message)}


def certificate(block: Mapping[str, Any], pairs: Sequence[keys.Keypair], kind: str = "endorse", round_: int = 0,
                signers: Mapping[str, keys.Keypair] = {}, valid_round: Optional[int] = None) -> dict:
    """The certificate of these validators for a block (section 9.6): the
    votes of one kind at one round, each as the signature under the
    address of its validator. `signers` names, by address, the key that
    signs in the place of the one of a validator: the one its rotation
    brought. `valid_round` is what the pre-endorsements of a block proposed
    again sign."""
    header = block["header"]
    block_hash = schemas.block_hash(pairs[0].network_id, header).hex()
    return {"kind": kind, "level": header["level"], "round": round_, "block_hash": block_hash,
            **({} if valid_round is None else {"valid_round": valid_round}),
            "signatures": {pair.address: vote(pair, kind, header["level"], round_, block_hash,
                                              signers.get(pair.address), valid_round)["signature"] for pair in pairs}}


def chain(levels: int, validators: int = 4, weight: int = STAKE, funded: Mapping[str, int] = {},
          parameters: Mapping[str, Any] = {}, constants: Mapping[str, int] = {},
          transactions: Optional[Callable[[dict], Sequence[Mapping[str, Any]]]] = None,
          start: Optional[Mapping[str, Any]] = None) -> list:
    """A small chain on the network of the vectors: `levels` blocks from a
    first state whose validators are the first numbered identities, each
    of the same weight and each holding FUNDS, with the accounts, the
    parameters and the constants `first_state` takes. Each block is
    proposed at round 0 by the validator the draw names, signed, applied,
    and certified by every validator. `transactions` is asked what each
    block holds: it is given the state before that block. Without it the
    blocks are empty.

    `start` is a genesis to start from instead, written by
    scripts/genesis_v1.py for instance: the chain is then on its network,
    and its validators are the first numbered identities of that network,
    in their order. Everything else is that of the genesis, and an
    argument that would say otherwise raises ValueError.

    Returns one link for each block, in their order:

        state         the state before the block
        parent        the header of the block before it: the block of level 0 for the first
        block         the block
        proposal      the propose message of its proposer
        certificate   its certificate of endorsements
        after         the state it leads to

    The genesis of the chain is `genesis` of the state of its first link.
    Raises ValueError when the transactions of a block make it invalid.
    The validators sign with the keys of the genesis: a chain in which one
    of them rotates is built block by block, with `signer`."""
    if start is None:
        pairs = [identities_v1.identity(number) for number in range(validators)]
        network_id = identities_v1.NETWORK
        state = first_state([(pair, weight) for pair in pairs],
                            {**{pair.address: FUNDS for pair in pairs}, **funded}, parameters, constants)
        parent = kern_state.first_header(genesis(state))
    else:
        if (validators, weight, funded, parameters, constants) != (4, STAKE, {}, {}, {}):
            raise ValueError("a chain that starts from a genesis takes its validators and its values from it")
        network_id, state = bytes.fromhex(start["network_id"]), start["state"]
        pairs = [identities_v1.identity(number, network_id) for number in range(len(state["validators"]))]
        if [pair.address for pair in pairs] != [entry["address"] for entry in state["validators"]]:
            raise ValueError("the validators of the genesis are not the first numbered identities of its network")
        parent = kern_state.first_header(start)
    by_address = {pair.address: pair for pair in pairs}
    links = []
    for _ in range(levels):
        named = by_address[transition.proposer(network_id, state, transition.draw_entry(state), 0)]
        made = block(state, parent, named, transactions(state) if transactions else [])
        answer = transition.apply(network_id, state, made)
        if not answer["valid"]:
            raise ValueError(f"the block of level {state['level'] + 1} is invalid: {answer['rule']}")
        header = made["header"]
        links.append({"state": state, "parent": parent, "block": made, "certificate": certificate(made, pairs),
                      "proposal": proposal(named, header["level"], 0, schemas.block_hash(network_id, header).hex()),
                      "after": answer["state"]})
        state, parent = answer["state"], header
    return links
