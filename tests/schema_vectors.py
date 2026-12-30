# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Builds tests/vectors/kern/schemas.json, the vectors of the schemas.

Not a test file and not the node. tests/schema_reference.py is section 9
of docs/api-stability.md as executable text; this file writes the objects
that reference accepts and the ones it refuses, each with the rule that
refuses it, and checks every one against the reference while it builds.
tests/test_schema_vectors.py reads the file back, and the Go program kept
next to it does the same with tables of its own.

Keys and signatures weigh kilobytes, and a bound is only tested by an
object that reaches it. The file therefore writes objects with
directives, which both programs carry out in the same way, and pins every
object by the length of its canonical encoding and the start of its
SHA3-384. The fillers are not keys of anyone, and no signature in these
vectors verifies: verifying signatures is not what a schema does. The
ECDSA part of a filler key of a number from 0 is a point of P-384, which
passes the check the note makes of a key, and the one of a number below
0 is no point of the curve: the vectors of first transactions use both.

    python tests/schema_vectors.py            rebuilds schemas.json
"""

from __future__ import annotations

import contextlib
import functools
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Callable, Iterator

sys.path.insert(0, str(Path(__file__).resolve().parent))      # the references stand next to this file

import p384_reference as p384                                 # noqa: E402
import profile_reference as ref                               # noqa: E402
import schema_reference as sch                                # noqa: E402
from schema_reference import INT_MAX, INT_MIN, LIMITS, ROUND_MAX  # noqa: E402

FILE = ref.VECTORS.with_name("schemas.json")

DIRECTIVES = {
    "$ref": "the object of the accepted vector of that name, which stands earlier in the file",
    "$index": "inside the item of a $list or of a $map, the number of the item, from 0, plus the argument; "
              "elsewhere, the argument",
    "$key": "the text form of the 2,049 bytes of the key N, N being the argument in decimal: the 1,952 bytes "
            "SHAKE256('kern schema vectors, key N'), its ML-DSA part, then its ECDSA part. For N from 0, the point of "
            "P-384 of the scalar (c mod (n - 1)) + 1, written uncompressed, c being the 56 bytes SHAKE256('kern schema "
            "vectors, key point N') read big-endian and n the order of the curve. For N below 0, 0x04 and the 96 bytes "
            "SHAKE256('kern schema vectors, key point N'), which are no point of the curve",
    "$sig": "the text form of the 3,412 bytes SHAKE256('kern schema vectors, signature N'), bytes 3,309 and 3,310 "
            "replaced by 0x30 and 101, as the note frames a signature",
    "$address": "the address of this network whose hash is the 48 bytes SHAKE256('kern schema vectors, address N')",
    "$backup": "the text form of the 48 bytes SHAKE256('kern schema vectors, backup key N')",
    "$account": "the address of the account whose public key is the key N of $key and whose backup key is the key N "
                "of $backup: the hash of the two (note, section 5)",
    "$account_of": "[n, m]: the address of the account whose public key is the key n of $key and whose backup key "
                   "is the key m of $backup",
    "$key_of_parts": "[n, m]: the text form of the first 1,952 bytes of the key n of $key, its ML-DSA part, followed "
                     "by the last 97 bytes of the key m, its ECDSA part",
    "$text": "[count, piece]: the piece written count times",
    "$concat": "[parts]: the parts one after the other, an integer in decimal",
    "$canonical": "the canonical JSON of the argument, once its directives are carried out, as a text",
    "$list": "[count, item]: a list of count items",
    "$map": "[count, name, value]: an object of count members",
}


def filler(what: str, n: int, length: int) -> bytes:
    return hashlib.shake_256(f"kern schema vectors, {what} {n}".encode("ascii")).digest(length)


@functools.lru_cache(maxsize=None)
def filler_key(n: int) -> bytes:
    """The key n of $key: an ML-DSA part of filler bytes, then a point of
    P-384 for n from 0, and bytes that are no point for n below 0."""
    mldsa_part = filler("key", n, ref.MLDSA_PUBLIC_KEY_BYTES)
    if n < 0:
        return mldsa_part + b"\x04" + filler("key point", n, 2 * p384.SIZE)
    return mldsa_part + p384.public_key(p384.scalar_from_bytes(filler("key point", n, p384.SIZE + 8)))


def filler_signature(n: int) -> bytes:
    """The signature n of $sig: filler bytes, framed as the note frames a
    signature. It verifies nothing."""
    data = bytearray(filler("signature", n, ref.SIGNATURE_MAX_BYTES))
    data[ref.MLDSA_SIGNATURE_BYTES:ref.MLDSA_SIGNATURE_BYTES + 2] = bytes([0x30, ref.SIGNATURE_MAX_BYTES - 3311])
    return bytes(data)


class Fillers:
    """What reads the signatures of these vectors: they are fillers, and
    none of them verifies, so each is taken as it is. kern/transition.py
    verifies every signature of a block in `apply`, `transition` and
    `begin`; the tests that read the whole blocks of this file give it
    this object instead, through `apply_verified_by` and the two functions
    beside it. It answers yes for the signatures of a transaction and for
    a vote a report quotes, as the reference does, which verifies none:
    the two methods of a verifier of that module."""

    def transaction(self, network_id: bytes, key: Any, tx: Any) -> bool:
        return True

    def evidence(self, network_id: bytes, key: Any, vote: Any) -> bool:
        return True


FILLERS = Fillers()


def copy(value: Any) -> Any:
    return json.loads(json.dumps(value))


class Vectors:
    """What both programs do with the file: carry out directives, apply
    the changes of a refused vector, derive the mutations of an accepted
    one."""

    def __init__(self, network_id: bytes) -> None:
        self.network_id = network_id
        self.objects: dict[str, Any] = {}                    # accepted vectors, by name, directives carried out

    def account_of(self, key: int, backup: int) -> str:
        """The address of the two fillers: the hash of the public key and
        of the backup key (note, section 5)."""
        return ref.account_address(self.network_id, filler_key(key), filler("backup key", backup, ref.BACKUP_KEY_BYTES))

    def expand(self, value: Any, index: int = 0) -> Any:
        """A value of the file with its directives carried out. A directive
        is an object whose only member has a name that starts with `$`."""
        if isinstance(value, list):
            return [self.expand(item, index) for item in value]
        if not isinstance(value, dict):
            return value
        if len(value) != 1 or not next(iter(value)).startswith("$"):
            return {name: self.expand(item, index) for name, item in value.items()}
        (name, argument), = value.items()
        if name == "$ref":
            return copy(self.objects[argument])
        if name == "$index":
            return index + argument
        if name == "$key":
            return ref.key_text(filler_key(self.expand(argument, index)))
        if name == "$sig":
            return ref.signature_text(filler_signature(self.expand(argument, index)))
        if name == "$address":
            return ref.address_from_hash(self.network_id, filler("address", self.expand(argument, index), 48))
        if name == "$backup":
            return ref.backup_key_text(filler("backup key", self.expand(argument, index), ref.BACKUP_KEY_BYTES))
        if name == "$account":
            number = self.expand(argument, index)
            return self.account_of(number, number)
        if name == "$account_of":
            key, backup = (self.expand(part, index) for part in argument)
            return self.account_of(key, backup)
        if name == "$key_of_parts":
            first, second = (filler_key(self.expand(part, index)) for part in argument)
            return ref.key_text(sch.key_parts(first)[0] + sch.key_parts(second)[1])
        if name == "$text":
            count, piece = argument
            return piece * count
        if name == "$concat":
            return "".join(str(self.expand(part, index)) for part in argument)
        if name == "$canonical":
            return ref.canonical_json(self.expand(argument, index)).decode("utf-8")
        if name == "$list":
            count, item = argument
            return [self.expand(item, i) for i in range(count)]
        if name == "$map":
            count, member, item = argument
            return {self.expand(member, i): self.expand(item, i) for i in range(count)}
        raise ValueError(f"unknown directive {name}")

    def edited(self, value: Any, remove: list[str] | None = None, set_: dict[str, Any] | None = None) -> Any:
        """A copy of an object with members removed, then values put in
        place. A value put one position past the end of a list is added."""
        out = copy(value)
        for path in remove or []:
            holder, step = locate(out, path)
            del holder[step]
        for path, new in (set_ or {}).items():
            holder, step = locate(out, path)
            if isinstance(holder, list) and step == len(holder):
                holder.append(self.expand(new))
            else:
                holder[step] = self.expand(new)
        return out


def locate(value: Any, path: str) -> tuple[Any, Any]:
    """The array or object that holds the last step of a path, and that
    step: the name of a member, or a position in a list."""
    steps = path.split(".")
    for step in steps[:-1]:
        value = value[int(step)] if isinstance(value, list) else value[step]
    return value, (int(steps[-1]) if isinstance(value, list) else steps[-1])


def join(path: str, step: object) -> str:
    return f"{path}.{step}" if path else str(step)


def mutations(value: Any, maps: list[str], free: list[str]) -> Iterator[tuple[str, str, Any]]:
    """The objects one change away from an accepted one: (change, path,
    object). Every array and every object is replaced by the string "x";
    nothing more is changed in the ones listed as `free`. Elsewhere, every
    member of an object is removed in turn, and a member "zz": 0 is added,
    except in the objects listed as `maps`; every string is replaced by 0,
    every boolean by 1, every integer by its digits as a string, then by
    true."""
    def put(path: str, new: Any) -> Any:
        if not path:
            return new
        out = copy(value)
        holder, step = locate(out, path)
        holder[step] = new
        return out

    def walk(node: Any, path: str) -> Iterator[tuple[str, str, Any]]:
        if isinstance(node, (dict, list)):
            yield "x", path, put(path, "x")
            if path in free:
                return
            if isinstance(node, dict) and path not in maps:
                for member in node:
                    out = copy(value)
                    holder, step = locate(out, join(path, member))
                    del holder[step]
                    yield "remove", join(path, member), out
                yield "add", path, put(path, {**node, "zz": 0})
            for step, child in (node.items() if isinstance(node, dict) else enumerate(node)):
                yield from walk(child, join(path, step))
        elif isinstance(node, bool):
            yield "1", path, put(path, 1)
        elif isinstance(node, int):
            yield "digits", path, put(path, str(node))
            yield "true", path, put(path, True)
        else:
            yield "0", path, put(path, 0)

    yield from walk(value, "")


def pin(encoding: bytes) -> dict:
    return {"bytes": len(encoding), "pin": hashlib.sha3_384(encoding).hexdigest()[:16]}


def derived(name: str, schema: str, value: Any, network_id: bytes) -> dict:
    """What the profile computes from an accepted object, kept with its
    vector: identifiers, hashes, and the text that is signed."""
    out: dict[str, Any] = {}
    if schema == "transaction":
        if name == "transfer":
            out["signed"] = sch.signed_transaction(value).decode("utf-8")
        out["id"] = sch.transaction_id(network_id, value).hex()
        out["witness_leaf"] = sch.witness_leaf(network_id, value).hex()
        if value["kind"] == "governance_propose":
            out["proposal_id"] = sch.proposal_id(network_id, value).hex()
        if value["kind"] == "attest":
            out["attestation_id"] = sch.attestation_id(network_id, value).hex()
    elif schema == "header":
        out["signed"] = sch.signed_header(value).decode("utf-8")
        out["hash"] = sch.block_hash(network_id, value).hex()
    elif schema in ("vote", "propose message"):
        out["context"] = sch.PURPOSES[value["kind"]]
        out["signed"] = sch.signed_message(value).decode("utf-8")
    elif schema == "state":
        out["state_root"] = sch.state_root(network_id, value).hex()
        out["accounts_root"] = ref.accounts_root(network_id, value).hex()
        if name == "state_full":
            out["accounts"] = sch.accounts(network_id, value)
    elif schema == "genesis":
        out["hashed"] = ref.canonical_json(sch.first_header(value)).decode("utf-8")
        out["block_hash"] = sch.first_block_hash(value).hex()
    elif schema == "rollup batch":
        if name == "batch":
            out["context"] = "kern.batch"
            out["signed"] = sch.signed_batch(value).decode("utf-8")
        out["hash"] = sch.batch_hash(network_id, value).hex()
    elif schema == "inclusion request":
        out["hash"] = sch.request_hash(network_id, value).hex()
    elif schema == "Mini-EVM state":
        out["hash"] = sch.evm_state_hash(network_id, value).hex()
    elif schema == "verifier key":
        out["id"] = sch.verifier_key_id(network_id, value).hex()
    return out


# What the node of today takes when a genesis says nothing, written out: a state has no default.
PARAMETERS_OF_TODAY = {
    "i_min_ppm": 2_500, "i_max_ppm": 60_000, "target_staking_ratio_ppm": 500_000, "target_block_time_ms": 1_000,
    "treasury_share_ppm": 50_000, "fee_floor_enabled": False, "fee_floor_base": 100,
    "fee_floor_per_byte": 2, "max_block_bytes": 1_048_576,
}
# Short periods, so that the vectors can hold what is due and what is not; bounds of the creations and the calls of a
# block, and of what they add to the contracts, that no block of the vectors reaches, but those written for them
# (`state_few_executions`, `state_narrow_blocks`, `state_small_growth`).
CONSTANTS_OF_THE_VECTORS = {
    "epoch_blocks": 120, "delegation_unbonding_blocks": 300, "attestation_unbonding_blocks": 150,
    "protocol_proposal_blocks": 100, "protocol_exploration_blocks": 100, "protocol_cooldown_blocks": 100,
    "protocol_adoption_blocks": 100, "treasury_proposal_blocks": 200, "treasury_vote_blocks": 100,
    "guardian_delay_blocks": 50, "treasury_release_blocks": 150,
    "protocol_bond": 100_000_000, "treasury_bond": 10_000_000,
    "backup_key_delay_blocks": 400, "min_block_seconds": 1,
    "behind_seconds": 30, "declaration_blocks": 400, "emergency_round_ms": 5_000,
    "creations_per_block": 1_024, "calls_per_block": 1_024, "contract_bytes_per_block": 1_073_741_824,
}


# The five parameters the reward of a block reads.
REWARD_PARAMETERS = {name: PARAMETERS_OF_TODAY[name] for name in (
    "i_min_ppm", "i_max_ppm", "target_staking_ratio_ppm", "target_block_time_ms", "treasury_share_ppm")}


def difference(before: Any, after: Any, path: str = "") -> tuple[list[str], dict[str, Any]]:
    """What turns one object into another: the members to remove, then the
    values to put in place. Two lists of one length are compared item by
    item, and a list of another length is put in place whole."""
    if isinstance(before, dict) and isinstance(after, dict):
        remove = [join(path, name) for name in before if name not in after]
        put: dict[str, Any] = {}
        pairs = [(name, before[name], value) for name, value in after.items() if name in before]
        put.update({join(path, name): value for name, value in after.items() if name not in before})
    elif isinstance(before, list) and isinstance(after, list) and len(before) == len(after):
        remove, put = [], {}
        pairs = list(zip(range(len(after)), before, after))
    else:
        return [], {path: after}
    for step, old, new in pairs:
        if ref.canonical_json(old) != ref.canonical_json(new):
            more, values = difference(old, new, join(path, step))
            remove += more
            put.update(values)
    return remove, put


RULED = sch.CHAPTER_2 + sch.CHAPTER_3                         # the objects whose tables come with sentences


def the_rule(words: str) -> str:
    """The one sentence of chapter 2 or 3 that holds these words."""
    found = {sentence for obj in RULED for sentence, _ in obj.rules if words in sentence}
    assert len(found) == 1, (words, found)
    return found.pop()


@contextlib.contextmanager
def without(sentence: str) -> Iterator[None]:
    """The reference without one rule of chapter 2 or 3, for as long as the block lasts."""
    saved = [(obj, obj.rules) for obj in RULED]
    for obj in RULED:
        obj.rules = [rule for rule in obj.rules if rule[0] != sentence]
    try:
        yield
    finally:
        for obj, rules in saved:
            obj.rules = rules


DESCRIPTION = (
    "Vectors of the schemas of structure version 1 (docs/api-stability.md, section 9), chapters 1 and 2: what is "
    "signed and what travels, and what is kept. Built by tests/schema_vectors.py with tests/schema_reference.py; "
    "tests/vectors/kern/profile_check.go checks them with tables of its own (-schemas). "
    "`accepted` holds objects that are of their schema on the network `network_id`. `refused` holds objects that are "
    "not: an accepted object (`from`) with members removed (`remove`), then values put in place (`set`), or an "
    "object of its own; `rule` names the rule that refuses it, by a key of `rules`. A path is names of members and "
    "positions in lists joined by full stops; a value put one position past the end of a list is added to it, and "
    "a position that is removed takes its item out of the list. "
    "Objects are written with the `directives`. `bytes` is the length of the canonical encoding of the object once "
    "its directives are carried out, and `pin` the first 8 bytes of the SHA3-384 of that encoding: they only show "
    "that two programs built the same object. The fillers are not keys, and no signature here verifies: a schema "
    "does not verify signatures. `mutations`, where present, asks for more: every object one change away from this "
    "one is refused, except this one without a member listed in `optional`. The changes: every array and every "
    "object replaced by the string x, and nothing more in the ones listed in `free`; elsewhere, every member of an "
    "object removed in turn, and a member zz of value 0 added, except in the objects listed in `maps`; every string "
    "replaced by 0, every boolean by 1, every integer by its digits as a string, then by true. `accepted_texts` and "
    "`refused_texts` are texts as a node receives them: the size of a frame and the nesting are checked on the "
    "bytes, then the canonical encoding, then the schema; the schema `json` is any value of canonical JSON, and "
    "`prefix` is the four bytes that precede the text in a frame. An accepted object of the schema `frame` has its "
    "`prefix` too: the length of its canonical encoding, most significant byte first, and nothing else. `prefixes` "
    "holds four bytes as a node reads them before a frame: `announces` is the number of bytes that follow, and "
    "`rule` refuses those that announce more than `frame_bytes`, which bounds what follows and does not count the "
    "four bytes. `answers` holds what a node sends in answer to a `get_blocks` from `from` to `to`: `held` lists the "
    "blocks it holds, each as a level and the bytes of its final block in the frame, and `levels` the levels of the "
    "blocks of its answer; a frame without a block is 29 bytes, and each block after the first adds a comma. "
    "`replies` holds answers as the node that asked sees them, by the levels of their blocks: accepted, or refused "
    "by `rule`. "
    "Chapter 2. A state is checked on itself, and a genesis on the network it names. `breaks`, on a refused state, "
    "account or genesis, is the sentence of the document that the object breaks, and it breaks no other: without "
    "that sentence the object is accepted. A state comes with its `state_root`, computed by the function it names, "
    "and with the root of its accounts, `accounts_root`; `state_full` comes with its `accounts` too, as the state "
    "trie holds them. A genesis comes with the nine fields of its block of level 0 in canonical JSON (`hashed`) and "
    "with the hash of that block (`block_hash`); a text of the schema `genesis` is read like any text, without a "
    "bound on its length. `charges` holds blocks of transfers: `state` gives the `chain_id`, the `parameters`, the "
    "`balances` and the `nonces` before the block, and `then` what the block leaves, with the positions of the "
    "transfers that failed and paid (`failed`); or `rule` names, by a key of `block_rules`, the rule that makes the "
    "block invalid, and `at` the position of the transaction that breaks it. `decisions` holds proposals that are "
    "decided at one level: `before` gives the parameters, the function of the state root, what the treasury holds "
    "(`treasury`) and the two bonds; a protocol proposal is its `payload` and whether its vote passes, and a "
    "treasury proposal the phase that ends, `voting` or `passed`, and when its vote ends whether it passes; `then` "
    "gives the phase each one is in afterwards and what the rest has become, with what was burned. `payments` "
    "holds transactions of guardians in one block: `before` gives the level of the block, the guardians, what the "
    "treasury holds, the bond of the treasury track, the delay of the guardians other than the first, and the "
    "treasury proposals by identifier, each one its `phase` as the block finds it, the level at which its vote "
    "ended (`voted`), the sum of its amounts (`total`), the part of that sum whose recipient is the treasury itself "
    "(`to_itself`) and `released_by` where a guardian has released it; an operation is its `sender`, its `kind` and "
    "the `proposal_id` it names; `then` gives what each operation did (`did`: `paid`, `recorded` or `cancelled`, or "
    "the rule that makes it fail, by a key of `guardian_rules`: the first one broken, in the order of that table), "
    "what the treasury holds, what was burned and each payment afterwards. Guardians, senders and identifiers are "
    "short names there: the rules only compare them. "
    "`rewards` holds the reward of a block: `before` gives `total_supply`, the address of the treasury, the five "
    "parameters the reward reads, the validators with their stakes and the delegations, each one its validator and "
    "its amount; `then` gives what is staked, the rate, the reward, what each address receives (`credits`) and "
    "`total_supply` afterwards. `tallies` holds votes: the weights of a snapshot (`consensus_set`), the vote of each "
    "validator that voted (`ballots`) and the track; `then` gives the weights of the yes and of the no, that of all "
    "the validators, whether the vote reaches its quorum and whether it passes. `slashes` holds the reports of "
    "offences of one block: `before` gives the level of the block, `delegation_unbonding_blocks` and the tables a "
    "slash reads, the proposals of the protocol track (`protocol`) as their `proposal_id` and their `double_votes`, "
    "and a vote of the consensus without its signature; an operation is its `sender`, its `kind` and its `params`; "
    "`then` gives what each operation did (`did`: `slashed`, or the rule that makes it fail, by a key of "
    "`slash_rules`: the first one broken, in the order of that table), what each address receives, what was burned "
    "and the tables afterwards. Addresses, identifiers and hashes are short names in these three families. "
    "`transitions` holds whole blocks on whole states: `from` names the state, an accepted vector or the result of "
    "an earlier transition (`name`), and `block` is an object of the schema `block`; `then` gives the state the "
    "block leads to as the members to remove from the first state (`remove`) and the values to put in place "
    "(`set`), the positions of the transactions whose operation failed (`failed`), the root of that state "
    "(`state_root`, which is the one in the header of the block) and the pin of its canonical encoding; or `rule` "
    "names what makes the block invalid, by a key of `whole_block_rules`, of `block_rules` or of `key_rules`, and "
    "`at` the position "
    "of the transaction that breaks it. "
    "`first_transactions` holds the transactions of one block as the key registry sees them: `before` gives the level"
    " of the block and `keys`; `then` gives the registry afterwards, or `rule` names, by a key of `key_rules`, the "
    "rule that makes the block invalid, the first one broken in the order of that table, and `at` the position of the"
    " transaction that breaks it. The keys of the numbers from 0 have an ECDSA part that passes the check of the "
    "note, a point of P-384; those of -301 and -305 have one that is no point of the curve. `delegations`, `proposals` and `attestations` hold the operations of one block, for three families "
    "of kinds: `before` gives the level of the block and the tables the operations read and write, with "
    "`delegation_unbonding_blocks` for the first family and the two bonds for the second; an operation is its "
    "`sender`, its `kind`, its `params` where its kind has some, its `amount` where it moves one, and its `nonce` for"
    " an `attest`; `then` gives what each operation did (`did`: `delegated` or `ended`, `submitted` or `voted`, "
    "`attested` or `revoked`, or the rule that makes it fail, by a key of `delegating_rules`, `proposing_rules` or "
    "`attesting_rules`: the first one broken, in the order of its table) and the tables afterwards. Addresses are "
    "short names in these three families, and so are the identifiers a state already holds; the identifier of a "
    "proposal or of an attestation that an operation records is computed on the network of the file. `contracts` "
    "holds the originations and the calls of one block, as whole transactions on addresses of the network: `before` "
    "gives `balances` and `contracts`, and `then` what each transaction did (`originated`, `called`, or a key of "
    "`contract_rules`) and the two tables afterwards. Neither program has an interpreter of the language: `language` "
    "gives, under the position of each transaction that asks, what the language says of it. For an `originate`: "
    "`declares`, the fields of its code with their types, absent when the language refuses the code; `receives`, what"
    " the check of its invariants is given (`sender`, `amount`, `self`, `balance` and `storage`); `holds`, whether "
    "they hold. For a `call`: `takes`, the parameters of its entry point with their types, absent when the contract "
    "has no such entry point; `receives`, what its execution is given; `leaves`, the storage it leaves, absent when "
    "it fails. A program builds what an execution receives and finds it equal to `receives`; a position says nothing "
    "that is not asked, and a transaction of which nothing is asked has no position. A transition that creates or "
    "calls a contract has its `language` too. "
    "`rotations` holds the rotations of one block as the key registry sees them: `before` gives the level of the "
    "block and `keys`, the transactions are whole `rotate_key` transactions, and `then` gives what each one did "
    "(`did`: `rotated`, or the rule that makes it fail, by a key of `rotating_rules`: the first one broken, in the "
    "order of that table) and the registry afterwards. A rotation that fails stays in its block: no rule of that "
    "table makes a block invalid. "
    "`cadences` holds blocks with their parents, as headers: `constants` gives `min_block_seconds`, `parent` is the "
    "header of the block of the level before and `header` that of the block, whose `parent_hash` is the hash of the "
    "first; or `genesis` names an accepted genesis, whose block of level 0 is the parent and whose first state "
    "gives the constant, and `header` is that of a block of level 1. `rule` names what makes the block invalid, by "
    "a key of `cadence_rules`; a record without it keeps the rule. `clocks` holds blocks as a node sees them when "
    "its clock says `clock`, in seconds since 1 January 1970: `ahead` says whether the block is dated more than 10 "
    "seconds ahead of that clock, in which case the node does not apply it and a validator does not vote for it; "
    "`constants` gives `behind_seconds`, and `behind` says whether the block is dated more than that behind the "
    "clock, in which case a validator does not vote for it as the block of a first proposal. "
    "`exchanges` holds what happens on a connection as the node that asks for blocks "
    "sees it: a step is a request it would send (`ask`: the first and the last level), a `blocks` frame it receives "
    "(`blocks`: the levels of its blocks) or four bytes it reads before a frame (`prefix`); `verdicts` gives "
    "`accepted`, `refused` or `closed` for each step. `served` holds what a node sends when several requests reach "
    "it on one connection: `held` as in `answers`, and the levels of one answer for each request. "
    "The accepted objects of the schemas `rollup batch`, `inclusion request`, `Mini-EVM state` and `verifier key` "
    "are hashed outside blocks. Each comes with what the profile computes from it: the hash of a batch, taken "
    "without its signature (`hash`), and for the first one the text its sequencer signs and its context (`signed`, "
    "`context`); the hash of a request and of a state (`hash`); the identifier of a key (`id`)."
)


# The contracts of the vectors, in the language of the node (docs/skald-language.md).
COUNTER = ("contract Counter { storage { count: int, owner: address, label: string, open: bool, } "
           "invariant small { count <= 100 } "
           "entry add(by: int) { require open with \"closed\"; count = count + by; } "
           "entry pay() { require amount > 0 with \"nothing paid\"; count = balance; } "
           "entry rename(to: string, who: address) { require sender == owner with \"not the owner\"; label = to; "
           "owner = who; } "
           "view get() -> int { return count; } }")
FUNDED = "contract Funded { storage { n: int, } invariant funded { balance > 0 } }"
MINE = "contract Mine { storage { owner: address, } invariant owned { owner == sender } }"
UNREADABLE = "contract Broken { storage { count: int, }"
MISTYPED = "contract Mixed { storage { count: int, owner: address, } entry mix() { count = owner; } }"
DEEP = "contract Deep { storage { n: int, } entry sum() { n = " + " + ".join(["1"] * 64) + "; } }"


class Dictated:
    """The language as the builder states it. Its answers are written by
    hand, transaction by transaction, under the names `sch.Said` reads:
    `declares`, `holds`, `takes`, `leaves`. What an execution receives is
    not written by hand: it is noted as the reference builds it. The
    answers that were asked and what was received make the `language` of a
    vector."""

    def __init__(self, answers: dict[int, dict]) -> None:
        self.answers = answers
        self.language: dict[str, dict] = {}

    def says(self, position: int, question: dict) -> Any:
        answer, asks = self.answers[position], question["asks"]
        said = self.language.setdefault(str(position), {})
        if "receives" in question:
            said["receives"] = copy(question["receives"])
        if asks in answer:
            said[asks] = copy(answer[asks])
            return said[asks]
        assert asks != "holds", f"transaction {position}: do its invariants hold?"
        return None

    def done(self) -> None:
        assert set(self.language) == {str(position) for position in self.answers}, "an answer nothing asked for"
        for position, answer in self.answers.items():
            assert set(answer) <= set(self.language[str(position)]), f"transaction {position}: an answer too many"


class Builder(Vectors):
    def __init__(self) -> None:
        profile = json.loads(ref.VECTORS.read_text(encoding="utf-8"))
        super().__init__(bytes.fromhex(profile["network_id"]))
        self.frozen = {entry["domain"]: entry for entry in profile["objects"]}
        self.schemas: dict[str, str] = {}                    # accepted vectors: name -> schema
        self.accepted: list[dict] = []
        self.refused: list[dict] = []
        self.accepted_texts: list[dict] = []
        self.refused_texts: list[dict] = []
        self.prefixes: list[dict] = []
        self.answers: list[dict] = []
        self.replies: list[dict] = []
        self.charged: list[dict] = []
        self.decided: list[dict] = []
        self.guarded: list[dict] = []
        self.rewarded: list[dict] = []
        self.tallied: list[dict] = []
        self.slashed: list[dict] = []
        self.applied: list[dict] = []
        self.keyed: list[dict] = []
        self.staked: list[dict] = []
        self.governed: list[dict] = []
        self.attested: list[dict] = []
        self.contracted: list[dict] = []
        self.rotated: list[dict] = []
        self.paced: list[dict] = []
        self.clocked: list[dict] = []
        self.exchanged: list[dict] = []
        self.served: list[dict] = []

    # -- recording --------------------------------------------------------

    def yes(self, name: str, schema: str, what: str, obj: Any, *, mutate: bool = False,
            maps: tuple[str, ...] = (), free: tuple[str, ...] = ()) -> Any:
        value = self.expand(obj)
        sch.check(schema, value, self.network_id)
        record = {"name": name, "schema": schema, "what": what, "object": obj, **pin(ref.canonical_json(value)),
                  **derived(name, schema, value, self.network_id)}
        if schema == "frame":
            record["prefix"] = sch.frame_prefix(record["bytes"]).hex()
        if mutate:
            optional = []
            for change, path, changed in mutations(value, list(maps), list(free)):
                answer = sch.verdict(schema, changed, self.network_id)
                if change == "remove" and answer == "accepted":
                    optional.append(path)
                elif answer == "accepted":
                    raise AssertionError(f"{name}: the change {change!r} at {path!r} is accepted")
            record["mutations"] = {"optional": optional, "maps": list(maps), "free": list(free)}
        assert name not in self.objects, name
        self.objects[name], self.schemas[name] = value, schema
        self.accepted.append(record)
        return value

    def no(self, base: str, rule: str, why: str, *, remove: list[str] | None = None,
           set: dict[str, Any] | None = None, breaks: str | None = None) -> None:
        """A refused object: an accepted one with members removed, then
        values put in place. `breaks` names, by a few of its words, the one
        sentence of chapter 2 or 3 that refuses it: without that sentence the
        reference accepts the object, so it breaks no other rule."""
        changed = self.edited(self.objects[base], remove, set)
        answer = sch.verdict(self.schemas[base], changed, self.network_id)
        assert answer == rule, f"{base}, {why}: {answer}, not {rule}"
        record: dict[str, Any] = {"from": base}
        if remove:
            record["remove"] = remove
        if set:
            record["set"] = set
        record.update({"rule": rule, "why": why})
        if breaks is not None:
            record["breaks"] = the_rule(breaks)
            with without(record["breaks"]):
                alone = sch.verdict(self.schemas[base], changed, self.network_id)
            assert alone == "accepted", f"{base}, {why}: without its rule, still {alone}"
        elif self.schemas[base] in ("state", "account", "genesis", "inclusion request", "Mini-EVM state"):
            assert rule != "inconsistent", f"{base}, {why}: which sentence does it break?"
        self.refused.append({**record, **pin(ref.canonical_json(changed))})

    def no_object(self, schema: str, rule: str, why: str, obj: Any) -> None:
        value = self.expand(obj)
        answer = sch.verdict(schema, value, self.network_id)
        assert answer == rule, f"{why}: {answer}, not {rule}"
        self.refused.append({"schema": schema, "object": obj, "rule": rule, "why": why,
                             **pin(ref.canonical_json(value))})

    def text(self, schema: str, rule: str, why: str, text: Any) -> None:
        raw = self.expand(text).encode("utf-8")
        try:
            sch.receive(schema, raw, self.network_id)
            answer = "accepted"
        except sch.Refused as refusal:
            answer = refusal.rule
        assert answer == rule, f"{why}: {answer}, not {rule}"
        record = {"schema": schema, "text": text, "rule": rule, "why": why, **pin(raw)}
        if rule != "accepted":
            self.refused_texts.append(record)
            return
        del record["rule"]
        if schema == "frame":
            record["prefix"] = len(raw).to_bytes(4, "big").hex()
        self.accepted_texts.append(record)

    # -- pieces -----------------------------------------------------------

    def tx(self, kind: str, *, nonce: Any = 1, sig: Any = 1, sender: Any = None, **fields: Any) -> dict:
        more = {name: fields.pop(name) for name in sch.KIND_FIELDS if name in fields}
        return {"kind": kind, "sender": sender or {"$address": 1}, "nonce": nonce, "fee": 1000, "gas_limit": 10000,
                **more, "chain_id": "kern-devnet", "signature": {"$sig": sig}, **fields}

    def origination(self, size: int, nonce: Any, sig: Any) -> dict:
        """An origination of the size asked, to the byte: fields of the
        longest text, fifteen of them if they fit, and a code as long as
        it takes."""
        def build(fields: int, code_bytes: int) -> dict:
            return self.tx("originate", nonce=nonce, sig=sig, code={"$text": [code_bytes, "x"]},
                           initial_storage={"$map": [fields, {"$concat": ["field_", {"$index": 10}]},
                                                     {"$text": [LIMITS["value_bytes"], "x"]}]})
        for fields in range(15, -1, -1):
            code_bytes = 1 + size - sch.transaction_size(self.expand(build(fields, 1)))
            if 1 <= code_bytes <= LIMITS["code_bytes"]:
                return build(fields, code_bytes)
        raise AssertionError(f"no origination of {size} bytes")

    def largest(self, nonce: Any, sig: Any) -> dict:
        """An origination whose size is the bound, to the byte."""
        return self.origination(LIMITS["transaction_bytes"], nonce, sig)

    def roots(self, transactions: list) -> dict:
        ids = [sch.transaction_id(self.network_id, t) for t in transactions]
        leaves = [sch.witness_leaf(self.network_id, t) for t in transactions]
        return {"txs_root": ref.merkle_root(self.network_id, ids).hex(),
                "witness_root": ref.merkle_root(self.network_id, leaves).hex()}

    def block(self, level: int, payload_round: int, parent: str, txs: Any, sig: int) -> dict:
        header = {"version": 1, "level": level, "payload_round": payload_round, "timestamp": 1794000000 + level,
                  "parent_hash": parent, "state_root": {"$text": [48, "5a"]}, **self.roots(self.expand(txs)),
                  "proposer": {"$address": 1}, "signature": {"$sig": sig}}
        return {"header": header, "transactions": txs}

    def hash_of(self, name: str) -> str:
        return sch.block_hash(self.network_id, self.objects[name]["header"]).hex()

    def certificate(self, kind: str, level: int, round_: int, hash_: str, count: int = 3, **more: Any) -> dict:
        return {"kind": kind, "level": level, "round": round_, "block_hash": hash_, **more,
                "signatures": {"$map": [count, {"$address": {"$index": 30}}, {"$sig": {"$index": 30}}]}}

    def message(self, kind: str, level: int, round_: int, hash_: str, sig: int, **more: Any) -> dict:
        return {"kind": kind, "level": level, "round": round_, "block_hash": hash_, "validator": {"$address": 1},
                **more, "signature": {"$sig": sig}}

    # -- chapter 2: what is kept -----------------------------------------------

    def key_pair(self, key: Any, backup: Any = None) -> dict:
        """The two keys a first transaction carries, as directives. The
        backup key has the number of the public key unless one is given."""
        return {"public_key": {"$key": key}, "backup_key": {"$backup": key if backup is None else backup}}

    def key_entry(self, level: Any, key: Any, backup: Any = None) -> dict:
        """An entry of the key registry, as directives."""
        return {"from": level, **self.key_pair(key, backup)}

    def new_keys(self, key: Any) -> dict:
        """The parameters of a `rotate_key`, as directives: the new public
        key and the new backup key."""
        return {"new_public_key": {"$key": key}, "new_backup_key": {"$backup": key}}

    def account(self, key: int) -> str:
        return self.expand({"$account": key})

    def address(self, n: int) -> str:
        return self.expand({"$address": n})

    def guardians(self) -> list[str]:
        """The three guardians of the states of these vectors: the first
        one, and the two others."""
        return [self.account(n) for n in (160, 161, 162)]

    def with_supply(self, state: dict) -> dict:
        """The state with its `total_supply` set to the sum of what it holds."""
        state["total_supply"] = sch.held(self.expand(state))
        return state

    def first_state(self, validators: int = 3) -> dict:
        """A first state: balances, validators with their keys, parameters
        and constants, and nothing else yet."""
        listed = [{"address": self.account(100 + i), "stake": 1_000_000_000_000 - i} for i in range(validators)]
        return self.with_supply({
            "level": 0, "chain_id": "kern-devnet", "state_root_function": "json", "total_supply": 0,
            "treasury_address": self.address(9), "guardians": self.guardians(),
            "balances": {self.account(100): 5_000_000, self.address(1): 70_000_000_000_000, self.address(2): 1,
                         self.address(9): 14_000_000_000_000},
            "nonces": {}, "contracts": {},
            "keys": {self.account(100 + i): [self.key_entry(0, 100 + i)] for i in range(validators)},
            "validators": listed, "consensus_set": copy(listed), "draw_hash": "00" * 48,
            "draw_weights": copy(listed),
            "delegations": {}, "delegation_unbonding": [], "attestations": {}, "consensus_slashes": [],
            "governance": {"protocol": [], "treasury": []},
            "parameters": dict(PARAMETERS_OF_TODAY), "constants": dict(CONSTANTS_OF_THE_VECTORS),
        })

    def full_state(self) -> dict:
        """A state of level 1,000 in which every table holds something. Four
        validators: A and B vote, C has sent a transaction and is named
        nowhere else, Q has done nothing since the genesis."""
        a, b, c, q = (self.account(100 + i) for i in range(4))
        d, e, f, g = (self.account(n) for n in (110, 120, 130, 135))
        one, two, treasury, contract = (self.address(n) for n in (1, 2, 9, 20))
        hex_of = lambda pair: pair * 48                                                      # noqa: E731
        listed = [{"address": a, "stake": 400_000_000}, {"address": b, "stake": 300_000_000},
                  {"address": c, "stake": 200_000_000}, {"address": q, "stake": 1}]
        snapshot = [{"address": a, "stake": 400_000_300}, {"address": b, "stake": 299_999_999},
                    {"address": c, "stake": 200_000_000}, {"address": q, "stake": 1}]
        bond = CONSTANTS_OF_THE_VECTORS
        return self.with_supply({
            "level": 1000, "chain_id": "kern-devnet", "state_root_function": "trie", "total_supply": 0,
            "treasury_address": treasury, "guardians": self.guardians(),
            "balances": {a: 12_345, b: 1, d: 900_000, e: 77, f: 5_000, one: 70_000_000_000_000, two: 1,
                         treasury: 14_000_000_000_000, contract: 5},
            "nonces": {a: 6, b: 3, c: 1, d: 3, e: 5, f: 2, g: 2},
            "contracts": {contract: {"code": "contract Counter { storage { count: int } }", "storage": {"count": 7}}},
            "keys": {
                a: [self.key_entry(0, 100)],
                b: [self.key_entry(0, 101)],
                c: [self.key_entry(0, 102)],
                q: [self.key_entry(0, 103)],
                d: [self.key_entry(12, 110), self.key_entry(400, 111)],
                e: [self.key_entry(50, 120), self.key_entry(1001, 121)],
                f: [self.key_entry(90, 130)],
                g: [self.key_entry(95, 135)],
            },
            "validators": listed, "consensus_set": snapshot,
            "draw_hash": "5e" * 48,                       # the hash of the block of level 959, by its snapshot
            # What stood when the block of level 960 opened: the delegation that this block ended was one of them.
            "draw_weights": [{"address": a, "stake": 400_000_740}, *copy(listed[1:])],
            "delegations": {e: {"validator": a, "amount": 700,
                                "tranches": [{"level": 60, "amount": 300}, {"level": 90, "amount": 400}]}},
            "delegation_unbonding": [
                {"delegator": f, "validator": b, "amount": 500, "tranches": [{"level": 100, "amount": 500}],
                 "unbonding_from": 950, "release_at": 1250},
                {"delegator": g, "validator": a, "amount": 40, "tranches": [{"level": 96, "amount": 40}],
                 "unbonding_from": 960, "release_at": 1260},
            ],
            "attestations": {
                hex_of("a1"): {"issuer": d, "schema_id": "kyc.basic", "subject": "subject-1",
                               "claim": {"country": "BE", "level": 2}, "bond": 1000, "issued_at": 500,
                               "slashed": False},
                hex_of("a2"): {"issuer": d, "schema_id": "kyc.basic", "subject": "subject-2", "claim": {},
                               "bond": 250, "issued_at": 500, "revoked_at": 900, "slashed": False},
                hex_of("a3"): {"issuer": d, "schema_id": "kyc.basic", "subject": "subject-1",
                               "claim": {"country": "FR", "level": 2}, "bond": 0, "issued_at": 600, "slashed": True},
                hex_of("a4"): {"issuer": e, "schema_id": "s", "subject": " ", "claim": {}, "bond": 0,
                               "issued_at": 100, "revoked_at": 200, "slashed": False},
            },
            "consensus_slashes": [{"validator": b, "kind": "endorse", "level": 990, "round": 0},
                                  {"validator": b, "kind": "preendorse", "level": 990, "round": 0}],
            "governance": {
                "protocol": [
                    {"proposal_id": hex_of("b1"), "submitter": a, "payload": {"params": {"treasury_share_ppm": 40_000}},
                     "submitted_at": 400, "phase": "activated", "ended_at": 800,
                     "exploration_votes": {a: "yes", b: "yes"}, "adoption_votes": {a: "yes", b: "yes"},
                     "double_votes": []},
                    {"proposal_id": hex_of("b0"), "submitter": b, "payload": {"params": {"fee_floor_base": 0}},
                     "submitted_at": 550, "phase": "rejected", "ended_at": 750,
                     "exploration_votes": {a: "no", b: "abstain"}, "adoption_votes": {}, "double_votes": []},
                    {"proposal_id": hex_of("b2"), "submitter": b,
                     "payload": {"swap": "state_root_function", "to": "json"},
                     "submitted_at": 850, "phase": "exploration",
                     "exploration_votes": {a: "yes", b: "no"}, "adoption_votes": {},
                     "double_votes": [{"voter": b, "phase": "exploration", "level": 960, "punished": False}],
                     "bond": bond["protocol_bond"]},
                    {"proposal_id": hex_of("b3"), "submitter": a,
                     "payload": {"params": {"i_max_ppm": 70_000, "fee_floor_enabled": True}},
                     "submitted_at": 950, "phase": "submitted", "exploration_votes": {}, "adoption_votes": {},
                     "double_votes": [], "bond": bond["protocol_bond"]},
                ],
                "treasury": [
                    {"proposal_id": hex_of("c0"), "submitter": d,
                     "payload": {"recipients": [{"address": d, "amount": 1}]},
                     "submitted_at": 690, "phase": "rejected", "ended_at": 990, "votes": {b: "no"}},
                    {"proposal_id": hex_of("c1"), "submitter": d,
                     "payload": {"recipients": [{"address": one, "amount": 1000}], "memo": "a grant"},
                     "submitted_at": 780, "phase": "voting", "votes": {a: "yes"}, "bond": bond["treasury_bond"]},
                    {"proposal_id": hex_of("c2"), "submitter": e,
                     "payload": {"recipients": [{"address": two, "amount": 5}]},
                     "submitted_at": 900, "phase": "submitted", "votes": {}, "bond": bond["treasury_bond"]},
                    {"proposal_id": hex_of("c3"), "submitter": e,
                     "payload": {"recipients": [{"address": two, "amount": 6}, {"address": contract, "amount": 7}]},
                     "submitted_at": 950, "phase": "submitted", "votes": {}, "bond": bond["treasury_bond"]},
                ],
            },
            "parameters": {**PARAMETERS_OF_TODAY, "treasury_share_ppm": 40_000},
            "constants": dict(CONSTANTS_OF_THE_VECTORS),
        })

    def states(self) -> None:
        top = INT_MAX
        a, b, c, q = (self.account(100 + i) for i in range(4))
        d, e, f, g = (self.account(n) for n in (110, 120, 130, 135))
        one, two, contract, stranger = (self.address(n) for n in (1, 2, 20, 77))
        h = lambda pair: pair * 48                                                           # noqa: E731
        maps = ("balances", "nonces", "contracts", "keys", "delegations", "attestations")

        first = self.first_state()
        self.yes("state_first", "state", "a first state: balances, three validators with their keys, the parameters "
                 "and the constants; two validators have everything staked and are not in `balances`",
                 first, mutate=True, maps=maps)
        self.yes("state_first_trie", "state", "the same state under the function trie: another object is hashed",
                 {**first, "state_root_function": "trie"})
        self.yes("state_first_other_chain", "state", "the same state on a chain of another name: another state root",
                 {**first, "chain_id": "kern-devnet-2"})

        full = self.full_state()
        votes = [f"governance.protocol.{i}.{name}" for i in range(4)
                 for name in ("exploration_votes", "adoption_votes")]
        votes += [f"governance.treasury.{i}.votes" for i in range(4)]
        claims = tuple(f"attestations.{h(pair)}.claim" for pair in ("a1", "a2", "a3", "a4"))
        self.yes("state_full", "state", "a state of level 1,000 in which every table holds something: a key rotated, "
                 "a key due at the next level, a contract, a delegation in two tranches, two delegations that unbond, "
                 "four attestations, two slashed votes, proposals in flight and proposals that are over, a double vote",
                 full, mutate=True, maps=maps + tuple(votes), free=claims + (f"contracts.{contract}.storage",))
        self.yes("state_full_json", "state", "the same state under the function json",
                 {**full, "state_root_function": "json"})

        def variant(name: str, what: str, **changes: Any) -> None:
            changed = copy(full)
            for path, new in changes.items():
                holder, step = locate(changed, path)
                holder[step] = new
            self.yes(name, "state", what, changed)

        # What the chain does not refuse: a part of the key of another address (note, section 6.4).
        variant("state_part_of_another_key", "the key due for one address has the ML-DSA part of a key of another "
                "address: only a part of an earlier key of the same address is refused",
                **{f"keys.{e}.1.public_key": {"$key_of_parts": [110, 121]}})
        variant("state_backup_key_of_another", "the keys due for one address have the backup key of another "
                "address: only a backup key the same address has had is refused",
                **{f"keys.{e}.1.backup_key": {"$backup": 110}})
        variant("state_treasury_contract", "the treasury at the address of a contract: a contract has no key either",
                treasury_address=contract)
        variant("state_about_to_change", "what the block of the next level does is not done yet: a delegation that "
                "ended 299 levels ago is still held, an attestation revoked 149 levels ago still holds its bond, a "
                "proposal that ended 299 levels ago is still there, and so is a slashed vote 299 levels old",
                **{"delegation_unbonding.0.unbonding_from": 701, "delegation_unbonding.0.release_at": 1001,
                   f"attestations.{h('a2')}.revoked_at": 851, "governance.protocol.0.submitted_at": 301,
                   "governance.protocol.0.ended_at": 701, "consensus_slashes.0.level": 701})

        variant("state_just_changed", "what the block of this level did is done, and is not ahead of the state: a "
                "tranche bonded, two delegations ended, an attestation issued and revoked, a vote slashed and a "
                "double vote recorded at this level, a proposal submitted, one activated and one rejected at the end "
                "of their second vote, two votes that started at it on proposals submitted at one level; a validator "
                "that voted two ways in both phases of a proposal; and slashed votes that differ by one thing only",
                **{f"delegations.{e}.tranches.1.level": 1000,
                   "delegation_unbonding.0.unbonding_from": 1000, "delegation_unbonding.0.release_at": 1300,
                   "delegation_unbonding.1.unbonding_from": 1000, "delegation_unbonding.1.release_at": 1300,
                   f"attestations.{h('a4')}.issued_at": 1000, f"attestations.{h('a4')}.revoked_at": 1000,
                   "consensus_slashes": [{"validator": b, "kind": "endorse", "level": 1000, "round": 0},
                                         {"validator": b, "kind": "preendorse", "level": 1000, "round": 0},
                                         {"validator": a, "kind": "endorse", "level": 1000, "round": 0},
                                         {"validator": b, "kind": "endorse", "level": 1000, "round": 1},
                                         {"validator": b, "kind": "endorse", "level": 999, "round": 0}],
                   "governance.protocol.0.submitted_at": 600, "governance.protocol.0.ended_at": 1000,
                   "governance.protocol.0.double_votes": [
                       {"voter": b, "phase": "exploration", "level": 750, "punished": True},
                       {"voter": b, "phase": "adoption", "level": 950, "punished": False}],
                   "governance.protocol.1.submitted_at": 600, "governance.protocol.1.ended_at": 1000,
                   "governance.protocol.2.double_votes.0.level": 1000,
                   "governance.protocol.3.submitted_at": 1000,
                   "governance.treasury.1.submitted_at": 800,
                   "governance.treasury.2.submitted_at": 800, "governance.treasury.2.phase": "voting"})

        # Payments: what a vote passed, and what guardians did with it. With the constants of these vectors a
        # proposal submitted at S ends its vote at S + 300; the other guardians release from S + 350 on, and
        # the wait ends at S + 450.
        first, second, third = self.guardians()
        waiting = self.full_state()

        def payment(pair: str, submitted_at: int, phase: str, ended_at: int | None = None, **more: Any) -> dict:
            out = {"proposal_id": h(pair), "submitter": d,
                   "payload": {"recipients": [{"address": one, "amount": 1000}]}, "submitted_at": submitted_at,
                   "phase": phase, "votes": {a: "yes", b: "yes"}, **more}
            if ended_at is None:
                return {**out, "bond": CONSTANTS_OF_THE_VECTORS["treasury_bond"]}
            return {**out, "ended_at": ended_at}

        waiting["governance"]["treasury"] = [
            payment("d0", 420, "executed", 721),
            payment("d1", 430, "executed", 880),
            payment("d2", 440, "rejected", 890),
            payment("d3", 450, "rejected", 751),
            payment("d4", 460, "rejected", 760, votes={a: "abstain", b: "no"}),
            payment("d5", 551, "passed"),
            payment("d6", 600, "passed", released_by=second),
            payment("d7", 650, "passed", released_by=third),
            payment("d8", 651, "passed"),
            payment("d9", 700, "passed"),
            payment("da", 701, "voting", votes={a: "yes"}),
        ]
        waiting["keys"].update({first: [self.key_entry(721, 160)],
                                second: [self.key_entry(950, 161)],
                                third: [self.key_entry(1000, 162)]})
        waiting["nonces"].update({first: 3, second: 1, third: 1})
        self.yes("state_payments", "state", "payments, at level 1,000: one the first guardian released in the block "
                 "that followed its vote, one released in the last block of its wait, one that nobody released, one "
                 "that the first guardian cancelled, one that its vote rejected; then five that wait: one whose wait "
                 "ends at the next level, one that another guardian released, one released at the very level at "
                 "which the delay of the other guardians had passed, one that only the first guardian can release "
                 "yet, one whose vote passed at this level; and a proposal still in its vote",
                 self.with_supply(waiting))
        many = self.first_state()
        many["guardians"] = {"$list": [LIMITS["guardians"], {"$account": {"$index": 160}}]}
        self.yes("state_8_guardians", "state", "as many guardians as a treasury can have", self.with_supply(many))

        bound = self.first_state()
        bound["balances"] = {self.address(1): 1}
        bound["validators"] = {"$list": [LIMITS["validators"], {"address": {"$account": {"$index": 1000}},
                                                                "stake": 1_000_000}]}
        bound["consensus_set"] = copy(bound["validators"])
        bound["draw_weights"] = copy(bound["validators"])
        bound["keys"] = {"$map": [LIMITS["validators"], {"$account": {"$index": 1000}},
                                  [self.key_entry(0, {"$index": 1000})]]}
        self.yes("state_1024_validators", "state", "as many validators as a network can have, each with its key",
                 self.with_supply(bound))

        lowest = self.first_state(validators=1)
        lowest.update({"chain_id": "k", "balances": {}})
        lowest["validators"] = lowest["consensus_set"] = lowest["draw_weights"] = [
            {"address": self.account(100), "stake": 1}]
        lowest["parameters"] = {name: (type_.low if isinstance(type_, sch.Int) else False)
                                for name, type_, _ in sch.STATE_PARAMETERS.fields}
        lowest["constants"] = {name: (type_.inner.low if isinstance(type_, sch.Named) else type_.low)
                               for name, type_, _ in sch.CONSTANTS.fields}
        self.yes("state_lowest", "state", "the lowest value of every range: one validator with a stake of 1 and no "
                 "balance at all, periods of one block, no bond, both rates of issuance at 0",
                 self.with_supply(lowest))

        x = self.account(140)
        highest = self.first_state(validators=1)
        highest.update({
            "level": top, "chain_id": "k" + "0-9" * 21, "state_root_function": "trie",
            "balances": {x: top - 1 - 5 - 7},
            "nonces": {x: top},
            "keys": {self.account(100): [self.key_entry(0, 100)],
                     x: [self.key_entry(top, 140)]},
            "validators": [{"address": self.account(100), "stake": 1}],
            "consensus_set": [{"address": self.account(100), "stake": 6}],
            "draw_weights": [{"address": self.account(100), "stake": top}],
            "delegations": {x: {"validator": self.account(100), "amount": 5,
                                "tranches": [{"level": top, "amount": 5}]}},
            "attestations": {h("ff"): {"issuer": x, "schema_id": "s", "subject": "~", "claim": {}, "bond": 7,
                                       "issued_at": top, "revoked_at": top, "slashed": False}},
            "consensus_slashes": [{"validator": self.account(100), "kind": "endorse", "level": top,
                                   "round": ROUND_MAX}],
        })
        highest["parameters"] = {name: (type_.high if isinstance(type_, sch.Int) else True)
                                 for name, type_, _ in sch.STATE_PARAMETERS.fields}
        # The two values of the fee floor cannot both be at the top of their ranges: the floor of the largest
        # transaction is at its cap, the part per byte at the most the cap lets.
        most = sch.FEE_FLOOR_CAP // sch.LIMITS["transaction_bytes"]
        highest["parameters"].update(fee_floor_per_byte=most,
                                     fee_floor_base=sch.FEE_FLOOR_CAP - most * sch.LIMITS["transaction_bytes"])
        highest["constants"] = {name: (type_.inner.high if isinstance(type_, sch.Named) else type_.high)
                                for name, type_, _ in sch.CONSTANTS.fields}
        assert self.with_supply(highest)["total_supply"] == top
        self.yes("state_highest", "state", "the highest values a state can hold together: the last level there is, a "
                 "supply of 2^63 - 1 held almost whole by one account, whose nonce is the last one, a weight that is "
                 "the stake and the delegation of its validator, a weight of the draw that nothing of the state backs "
                 "any more, the longest periods, the largest bonds, both rates "
                 "of issuance at 1,000,000, and a fee floor of 100 KRN for the largest transaction", highest)
        staked = self.first_state(validators=1)
        staked["balances"] = {}
        staked["validators"] = staked["consensus_set"] = staked["draw_weights"] = [
            {"address": self.account(100), "stake": top}]
        assert self.with_supply(staked)["total_supply"] == top
        self.yes("state_highest_stake", "state", "everything that exists is the stake of one validator: the largest "
                 "stake and the largest weight there are", staked)

        # -- refused: a form ------------------------------------------------
        no = lambda rule, why, **how: self.no("state_full", rule, why, **how)               # noqa: E731
        no("out_of_range", "a balance of 0 written out: an address that holds nothing is not in `balances`",
           set={f"balances.{two}": 0})
        no("out_of_range", "a nonce of 0 written out", set={f"nonces.{c}": 0})
        no("out_of_range", "a validator with a stake of 0", set={"validators.3.stake": 0})
        no("out_of_range", "no validator", set={"validators": [], "consensus_set": [], "draw_weights": []})
        no("missing_field", "a state without the weights that the draw reads", remove=["draw_weights"])
        no("out_of_range", "a tranche of 0", set={f"delegations.{e}.tranches.0.amount": 0})
        no("out_of_range", "1,025 votes on a proposal",
           set={"governance.treasury.1.votes": {"$map": [1025, {"$address": {"$index": 3000}}, "yes"]}})
        no("out_of_range", "2,049 double votes on a proposal",
           set={"governance.protocol.2.double_votes": {"$list": [2049, {"voter": b, "phase": "exploration",
                                                                        "level": 960, "punished": False}]}})
        no("out_of_range", "an epoch of 0 blocks", set={"constants.epoch_blocks": 0})
        no("out_of_range", "a period of 2^32 blocks", set={"constants.treasury_vote_blocks": ROUND_MAX + 1})
        no("out_of_range", "a wait of 0 levels for a new backup key: no wait at all",
           set={"constants.backup_key_delay_blocks": 0})
        no("out_of_range", "a wait of 2^32 levels for a new backup key",
           set={"constants.backup_key_delay_blocks": ROUND_MAX + 1})
        no("out_of_range", "a network on which two blocks could be dated at the same second: `min_block_seconds` is "
           "1 at least", set={"constants.min_block_seconds": 0})
        no("out_of_range", "a time of 2^32 seconds between two blocks",
           set={"constants.min_block_seconds": ROUND_MAX + 1})
        no("out_of_range", "a parameter beyond its range, as in a proposal", set={"parameters.i_max_ppm": 1_000_001})
        no("out_of_range", "a block size under the largest transaction", set={"parameters.max_block_bytes": 131_071})
        no("bad_text", "a function that is neither json nor trie", set={"state_root_function": "merkle"})
        no("bad_text", "a phase of the devnet that structure version 1 does not have: no transaction withdraws a "
           "proposal", set={"governance.treasury.2.phase": "withdrawn"})
        no("bad_text", "a contract without code", set={f"contracts.{contract}.code": ""})
        no("bad_text", "an attestation under a name that is not a hash", remove=[f"attestations.{h('a4')}"],
           set={"attestations.a4": {"issuer": e, "schema_id": "s", "subject": " ", "claim": {}, "bond": 0,
                                    "issued_at": 100, "revoked_at": 200, "slashed": False}})
        no("wrong_type", "a contract that holds an object in a field", set={f"contracts.{contract}.storage.count": {}})
        no("bad_address", "a treasury that is not an address", set={"treasury_address": "kn1treasury"})
        no("bad_address", "a balance under an address of another network",
           set={"balances." + ref.address_from_hash(bytes(32), filler("address", 1, 48)): 1})
        no("bad_key", "a key of another scheme in the registry",
           set={f"keys.{f}.0.public_key": {"$concat": ["kpk2.", {"$text": [2732, "A"]}]}})
        no("missing_field", "no treasury", remove=["treasury_address"])
        no("missing_field", "no guardians", remove=["guardians"])
        no("out_of_range", "two guardians: the two that release without the first would be all there is",
           set={"guardians": [first, second]})
        no("out_of_range", "nine guardians", set={"guardians": {"$list": [9, {"$account": {"$index": 160}}]}})
        no("bad_address", "a guardian that is not an address", set={"guardians.1": "kn1guardian"})
        self.no("state_payments", "bad_address", "a release by something that is not an address",
                set={"governance.treasury.6.released_by": "kn1guardian"})
        self.no("state_payments", "bad_text", "a phase that is not one of the five a treasury proposal has",
                set={"governance.treasury.5.phase": "approved"})
        no("missing_field", "no key registry", remove=["keys"])
        no("missing_field", "a parameter without a value: the state has no default",
           remove=["parameters.fee_floor_enabled"])
        no("missing_field", "a constant without a value", remove=["constants.protocol_bond"])
        no("unknown_field", "the level under its name of today, beside the level", set={"_current_level": 1000})
        no("unknown_field", "the parameters of the issuance under their name of today",
           set={"issuance_params": {"i_min_ppm": 2500}})
        no("unknown_field", "an index that can be computed again", set={"attestations_by_subject": {}})
        no("unknown_field", "a validator with its key: keys are in the registry",
           set={"validators.0.pubkey": {"$key": 100}})
        no("unknown_field", "a proposal with its history", set={"governance.protocol.0.phase_transitions": []})

        # -- refused: a rule of the state, and that rule alone -----------------
        supply = full["total_supply"]
        rule = lambda breaks, why, **how: self.no("state_full", "inconsistent", why, breaks=breaks, **how)  # noqa: E731
        rule("`validators` holds an address once", "a validator listed twice",
             set={"validators.2.address": a, "consensus_set.2.address": a, "draw_weights.2.address": a})
        rule("`validators` holds an address once", "the snapshot in another order",
             set={"consensus_set.0": {"address": b, "stake": 299_999_999},
                  "consensus_set.1": {"address": a, "stake": 400_000_300}})
        rule("`validators` holds an address once", "a snapshot that leaves a validator out", remove=["consensus_set.3"])
        rule("`validators` holds an address once", "the weights of the draw in another order",
             set={"draw_weights.0": {"address": b, "stake": 300_000_000},
                  "draw_weights.1": {"address": a, "stake": 400_000_740}})
        rule("`validators` holds an address once", "weights of the draw that leave a validator out",
             remove=["draw_weights.3"])
        rule("is not above its stake", "a weight one above the stake of a validator and what is delegated to it",
             set={"consensus_set.0.stake": 400_000_701})
        rule("is not above its stake", "a weight that counts a delegation that is unbonding",
             set={"consensus_set.1.stake": 300_000_001})
        rule("Every validator has a key", "a validator without a key", remove=[f"keys.{q}"])
        rule("An address of `contracts` is not in `keys`", "a contract at an address that has a key and has signed",
             set={f"contracts.{d}": {"code": "x", "storage": {}}})
        rule("An address of `contracts` is not in `keys`", "a contract at the address of a validator that has sent "
             "nothing", set={f"contracts.{q}": {"code": "x", "storage": {}}})
        rule("`treasury_address` is not in `keys`", "the treasury at the address of an account that has a key",
             set={"treasury_address": d})
        rule("`treasury_address` is not in `keys`", "the treasury at the address of a validator",
             set={"treasury_address": q})
        rule("`guardians` holds an address once", "a guardian listed twice", set={"guardians.2": second})
        rule("A guardian is not `treasury_address`", "the treasury among its own guardians: it has no key, and "
             "could release nothing", set={"guardians.1": self.address(9)})
        rule("A guardian is not `treasury_address`", "a contract among the guardians", set={"guardians.2": contract})
        rule("A guardian is not `treasury_address`", "a validator as the first guardian", set={"guardians.0": a})
        rule("A guardian is not `treasury_address`", "a validator that has done nothing since the genesis, among "
             "the guardians", set={"guardians.2": q})
        rule("Every address of `nonces`", "an account that has sent a transaction and has no key",
             set={f"nonces.{one}": 1})
        rule("Every address of `nonces`", "a key for an address that has sent nothing and is not a validator",
             set={f"keys.{self.account(150)}": [self.key_entry(10, 150)]})
        rule("the levels `from`", "two keys of an address current from the same level", set={f"keys.{d}.1.from": 12})
        rule("the levels `from`", "a key due two levels ahead", set={f"keys.{e}.1.from": 1002})
        rule("The first pair of keys", "a first public key that is not the one whose hash, with the backup key, "
             "is the address", set={f"keys.{f}.0.public_key": {"$key": 199}})
        rule("The first pair of keys", "a first backup key that is not the one whose hash, with the public key, "
             "is the address", set={f"keys.{f}.0.backup_key": {"$backup": 199}})
        rule("A public key stands once", "the key of one address given to another by a rotation",
             set={f"keys.{e}.1.public_key": {"$key": 111}})
        rule("A public key stands once", "a rotation that keeps the ML-DSA part of the key it replaces",
             set={f"keys.{d}.1.public_key": {"$key_of_parts": [110, 111]}})
        rule("A public key stands once", "a rotation that keeps the ECDSA part of the key it replaces",
             set={f"keys.{d}.1.public_key": {"$key_of_parts": [111, 110]}})
        rule("A public key stands once", "a rotation that keeps the backup key it replaces",
             set={f"keys.{d}.1.backup_key": {"$backup": 110}})
        rule("`total_supply` is the sum", "a supply one above what exists", set={"total_supply": supply + 1})
        rule("`total_supply` is the sum", "a supply one below what exists", set={"total_supply": supply - 1})
        rule("A delegation names a validator", "a delegation to an address that is not a validator, which no "
             "weight counts", set={f"delegations.{e}.validator": stranger, "consensus_set.0.stake": 400_000_000})
        rule("A delegation names a validator", "a validator that delegates to itself",
             set={f"delegations.{a}": {"validator": a, "amount": 1, "tranches": [{"level": 1, "amount": 1}]},
                  "total_supply": supply + 1})
        rule("A delegation names a validator", "an unbonding from an address that is not a validator",
             set={"delegation_unbonding.1.validator": stranger})
        rule("A delegation names a validator", "a validator whose delegation to itself unbonds",
             set={"delegation_unbonding.1.delegator": a})
        rule("Nothing happened after `level`", "a tranche bonded after the level of the state",
             set={f"delegations.{e}.tranches.1.level": 1001})
        rule("Nothing happened after `level`", "an attestation issued after the level of the state",
             set={f"attestations.{h('a1')}.issued_at": 1001})
        rule("Nothing happened after `level`", "a proposal that ends after the level of the state",
             set={"governance.protocol.1.submitted_at": 801, "governance.protocol.1.ended_at": 1001})
        rule("Nothing happened after `level`", "a double vote after the level of the state",
             set={"governance.protocol.2.double_votes.0.level": 1001})
        rule("Nothing happened after `level`", "a delegation that ended after the level of the state",
             set={"delegation_unbonding.1.unbonding_from": 1001, "delegation_unbonding.1.release_at": 1301})
        rule("Nothing happened after `level`", "a tranche of a delegation that unbonds, bonded after the level of "
             "the state", set={"delegation_unbonding.0.tranches.0.level": 1001})
        rule("Nothing happened after `level`", "an attestation revoked after the level of the state",
             set={f"attestations.{h('a4')}.revoked_at": 1001})
        rule("Nothing happened after `level`", "a slashed vote of a level after the level of the state",
             set={"consensus_slashes.0.level": 1001})
        rule("A delegation that is unbonding is released", "a release one level late",
             set={"delegation_unbonding.0.release_at": 1251})
        rule("A delegation that is unbonding is released", "a delegation that should have been released by the "
             "block of this level", set={"delegation_unbonding.0.unbonding_from": 700,
                                         "delegation_unbonding.0.release_at": 1000})
        rule("A delegation that is unbonding is released", "two delegations that unbond, the later one first",
             set={"delegation_unbonding.0.unbonding_from": 961, "delegation_unbonding.0.release_at": 1261})
        rule("or earlier, holds no bond", "a bond that should have returned at this level",
             set={f"attestations.{h('a2')}.revoked_at": 850})
        rule("No two slashed votes", "the same vote slashed twice",
             set={"consensus_slashes.1.kind": "endorse"})
        rule("No two slashed votes", "a slashed vote 300 levels old", set={"consensus_slashes.0.level": 700})
        rule("in the order of their submission", "two proposals of a track under one identifier",
             set={"governance.treasury.2.proposal_id": h("c1")})
        rule("in the order of their submission", "a proposal listed before one submitted earlier",
             set={"governance.treasury.2.submitted_at": 960})
        rule("The bond of a proposal", "a proposal with another bond than the one of its track",
             set={"governance.treasury.2.bond": 1, "total_supply": supply - 10_000_000 + 1})
        rule("in the phase of its level", "a proposal still submitted at the level at which its vote starts",
             set={"governance.treasury.2.submitted_at": 800})
        rule("in the phase of its level", "a proposal in its vote before its vote starts",
             set={"governance.treasury.3.phase": "voting"})
        rule("in the phase of its level", "a proposal submitted after the level of the state",
             set={"governance.treasury.3.submitted_at": 1001})
        rule("ended when a vote did", "a proposal activated one level before its adoption ends",
             set={"governance.protocol.0.ended_at": 799})
        rule("ended when a vote did", "a proposal activated at the end of its exploration",
             set={"governance.protocol.1.phase": "activated"})
        rule("ended when a vote did", "a treasury proposal rejected before its vote started",
             set={"governance.treasury.0.ended_at": 890})
        waits = lambda breaks, why, **how: self.no("state_payments", "inconsistent", why,   # noqa: E731
                                                   breaks=breaks, **how)
        waits("in the phase of its level", "a payment that still waits at the level at which its wait ends",
              set={"governance.treasury.5.submitted_at": 550})
        waits("in the phase of its level", "a proposal still in its vote at the level at which its vote ends",
              set={"governance.treasury.10.submitted_at": 700})
        waits("in the phase of its level", "a payment that waits before its vote has ended",
              set={"governance.treasury.9.submitted_at": 701})
        waits("`released_by` is a guardian other than the first", "a release recorded for the first guardian, who "
              "releases alone", set={"governance.treasury.6.released_by": first})
        waits("`released_by` is a guardian other than the first", "a release by an address that is not a guardian",
              set={"governance.treasury.6.released_by": stranger})
        waits("When `released_by` is present", "a release by another guardian one level before its delay had passed",
              set={"governance.treasury.7.submitted_at": 651})
        waits("ended when a vote did", "a payment made at the level at which its vote ended: no guardian could "
              "release it before the next block", set={"governance.treasury.0.ended_at": 720})
        waits("ended when a vote did", "a payment made one level after its wait ended",
              set={"governance.treasury.1.ended_at": 881})
        waits("ended when a vote did", "a payment rejected one level after its wait ended",
              set={"governance.treasury.2.ended_at": 891})
        waits("ended when a vote did", "a proposal rejected one level before its vote ended",
              set={"governance.treasury.4.ended_at": 759})
        rule("ended less than", "a proposal that ended 300 levels ago",
             set={"governance.protocol.0.submitted_at": 300, "governance.protocol.0.ended_at": 700})
        rule("are those of a validator", "the vote of an address that is not a validator",
             set={f"governance.treasury.1.votes.{stranger}": "no"})
        rule("are those of a validator", "a first vote on a protocol proposal by an address that is not a validator",
             set={f"governance.protocol.2.exploration_votes.{stranger}": "yes"})
        rule("are those of a validator", "a second vote on a protocol proposal by an address that is not a validator",
             set={f"governance.protocol.0.adoption_votes.{stranger}": "abstain"})
        rule("are those of a validator", "the slashed vote of an address that is not a validator",
             set={"consensus_slashes.0.validator": stranger})

        # -- refused: a rule of one table -------------------------------------
        rule("whose levels grow", "a delegation that is not the sum of its tranches",
             set={f"delegations.{e}.amount": 701, "total_supply": supply + 1})
        rule("whose levels grow", "a delegation of less than its tranches",
             set={f"delegations.{e}.amount": 699, "total_supply": supply - 1})
        rule("whose levels grow", "two tranches of one level", set={f"delegations.{e}.tranches.1.level": 60})
        rule("whose levels grow", "a delegation that unbonds and is not the sum of its tranches",
             set={"delegation_unbonding.0.amount": 501, "total_supply": supply + 1})
        rule("`revoked_at` is not lower", "an attestation revoked before it was issued",
             set={f"attestations.{h('a4')}.revoked_at": 99})
        rule("slashed holds no bond", "a slashed attestation that still holds a bond",
             set={f"attestations.{h('a3')}.bond": 5, "total_supply": supply + 5})
        rule("`activated` or `rejected`", "a proposal that is over and still holds its bond",
             set={"governance.protocol.0.bond": 100_000_000, "total_supply": supply + 100_000_000})
        rule("`activated` or `rejected`", "a proposal that is over and does not say since when",
             remove=["governance.protocol.0.ended_at"])
        rule("`executed` or `rejected`", "a proposal in its vote that holds no bond",
             remove=["governance.treasury.1.bond"], set={"total_supply": supply - 10_000_000})
        rule("`executed` or `rejected`", "a proposal that has ended and is still submitted",
             set={"governance.treasury.3.ended_at": 990})
        waits("`released_by` is present only", "a payment already made that still names who released it",
              set={"governance.treasury.0.released_by": second})
        waits("`released_by` is present only", "a proposal that its vote rejected and that names a guardian",
              set={"governance.treasury.4.released_by": third})
        waits("`executed` or `rejected`", "a payment that waits and holds no bond",
              remove=["governance.treasury.5.bond"],
              set={"total_supply": self.objects["state_payments"]["total_supply"] - 10_000_000})
        waits("`executed` or `rejected`", "a payment that waits and says when it ended",
              set={"governance.treasury.5.ended_at": 900})
        rule("one double vote in a phase", "two double votes of a voter in one phase",
             set={"governance.protocol.2.double_votes.1": {"voter": b, "phase": "exploration", "level": 970,
                                                           "punished": True}})
        rule("one double vote in a phase", "a double vote in a phase in which the voter has no vote",
             set={"governance.protocol.2.double_votes.0.phase": "adoption"})
        rule("`i_min_ppm` is not above", "the lowest rate of issuance above the highest",
             set={"parameters.i_min_ppm": 60_001})
        most = sch.FEE_FLOOR_CAP // sch.LIMITS["transaction_bytes"]
        rest = sch.FEE_FLOOR_CAP - most * sch.LIMITS["transaction_bytes"]
        rule("the floor of the largest transaction", "a fee floor of one mukrn more than 100 KRN for the largest "
             "transaction", set={"parameters.fee_floor_base": rest + 1, "parameters.fee_floor_per_byte": most,
                                 "parameters.fee_floor_enabled": True})
        rule("the floor of the largest transaction", "a fee floor that is off, and would be above 100 KRN for the "
             "largest transaction if it were on", set={"parameters.fee_floor_per_byte": most + 1})
        rule("the floor of the largest transaction", "a base of the fee floor above 100 KRN",
             set={"parameters.fee_floor_base": sch.FEE_FLOOR_CAP + 1, "parameters.fee_floor_per_byte": 0})
        rule("is not lower than `epoch_blocks`", "an unbonding shorter than an epoch",
             set={"constants.epoch_blocks": 301})
        rule("is not above `treasury_release_blocks`", "a delay for the other guardians that ends after the wait "
             "does: they could release nothing", set={"constants.guardian_delay_blocks": 151})
        self.no("state_1024_validators", "out_of_range", "1,025 validators",
                set={"validators.1024": {"address": {"$account": 99}, "stake": 1},
                     "consensus_set.1024": {"address": {"$account": 99}, "stake": 1},
                     "draw_weights.1024": {"address": {"$account": 99}, "stake": 1}})

    def accounts_and_genesis(self) -> None:
        top = INT_MAX
        self.yes("account", "account", "the account of an address that holds a balance and has sent three "
                 "transactions: what the state trie keeps under that address", {"balance": 1000, "nonce": 3},
                 mutate=True)
        self.yes("account_contract", "account", "the account of a contract: the hash of its code and the root of "
                 "its storage", {"balance": 5, "nonce": 0, "code_hash": {"$text": [48, "c0"]},
                                 "storage_root": {"$text": [48, "5a"]}}, mutate=True)
        self.yes("account_highest", "account", "the highest balance and the highest nonce",
                 {"balance": top, "nonce": top})
        self.no("account_contract", "inconsistent", "the hash of a code without the root of a storage",
                remove=["storage_root"], breaks="present together")
        self.no("account_contract", "inconsistent", "the root of a storage without the hash of a code",
                remove=["code_hash"], breaks="present together")
        self.no("account", "unknown_field", "an account that holds its code and not its hash",
                set={"code": "contract Counter { storage { count: int } }"})
        self.no("account_contract", "bad_text", "a hash of 64 characters, as today",
                set={"code_hash": {"$text": [32, "c0"]}})
        self.no("account", "out_of_range", "a nonce below 0", set={"nonce": -1})

        first = {"version": 1, "scheme": 1, "network_id": self.network_id.hex(), "timestamp": 1794000000,
                 "state": {"$ref": "state_first"}}
        maps = tuple("state." + name
                     for name in ("balances", "nonces", "contracts", "keys", "delegations", "attestations"))
        self.yes("genesis", "genesis", "a genesis: the structure version, the signature scheme, the network, the "
                 "moment, and the first state", first, mutate=True, maps=maps)
        self.yes("genesis_trie", "genesis", "the same genesis with a first state under the function trie: another "
                 "state root, another block of level 0", {**first, "state": {"$ref": "state_first_trie"}})
        self.yes("genesis_other_chain", "genesis", "the same genesis with a first state that names another chain: "
                 "another state root, another block of level 0",
                 {**first, "state": {"$ref": "state_first_other_chain"}})
        self.yes("genesis_earliest", "genesis", "the lowest value of every range, at the first second there is",
                 {**first, "timestamp": 0, "state": {"$ref": "state_lowest"}})
        self.yes("genesis_1024_validators", "genesis", "a genesis with as many validators as a network can have",
                 {**first, "timestamp": top, "state": {"$ref": "state_1024_validators"}})
        self.yes("genesis_holds_value", "genesis", "the same genesis, which says that its network holds value: the "
                 "same block of level 0, which does not hold the member. No schema reads more of it, and a node "
                 "refuses to start from this one, whose fee floor is off and whose backup keys wait 400 levels",
                 {**first, "holds_value": True})

        a = self.account(100)
        no = lambda rule, why, **how: self.no("genesis", rule, why, **how)                  # noqa: E731
        rule = lambda breaks, why, **how: self.no("genesis", "inconsistent", why, breaks=breaks, **how)  # noqa: E731
        no("missing_field", "a genesis without its moment: nothing takes the time of the machine in its place",
           remove=["timestamp"])
        no("missing_field", "a genesis without a network identifier", remove=["network_id"])
        no("out_of_range", "another structure version", set={"version": 2})
        no("out_of_range", "another signature scheme", set={"scheme": 2})
        no("bad_text", "a network identifier of 62 characters", set={"network_id": {"$text": [31, "a0"]}})
        no("bad_address", "the same genesis under the identifier of another network: no address of it is an "
           "address of that network", set={"network_id": {"$text": [32, "00"]}})
        no("unknown_field", "a genesis with the name of its chain beside its state", set={"chain_id": "kern-devnet"})
        no("unknown_field", "a note for the reader", set={"_notice": "DEVNET GENESIS"})
        no("unknown_field", "a mark of the tools of today", set={"placeholder_keys": True})
        no("out_of_range", "a genesis that says `false` of its network: a network that holds no value leaves the "
           "member out, so that one meaning has one sequence of bytes", set={"holds_value": False})
        no("wrong_type", "a genesis that says that its network holds value in a text", set={"holds_value": "true"})
        rule("The `level` of `state` is 0", "a first state of level 1", set={"state.level": 1})
        rule("are empty", "a first state in which a validator has already sent a transaction",
             set={f"state.nonces.{a}": 1})
        rule("are empty", "a first state that holds a contract",
             set={f"state.contracts.{self.address(20)}": {"code": "x", "storage": {}}})
        holder, supply = self.address(1), self.objects["state_first"]["total_supply"]
        tranches = [{"level": 0, "amount": 1}]
        rule("are empty", "a first state that holds a delegation",
             set={f"state.delegations.{holder}": {"validator": a, "amount": 1, "tranches": tranches},
                  "state.total_supply": supply + 1})
        rule("are empty", "a first state in which a delegation unbonds",
             set={"state.delegation_unbonding.0": {"delegator": holder, "validator": a, "amount": 1,
                                                   "tranches": tranches, "unbonding_from": 0, "release_at": 300},
                  "state.total_supply": supply + 1})
        rule("are empty", "a first state that holds an attestation",
             set={"state.attestations." + "a1" * 48: {"issuer": holder, "schema_id": "s", "subject": " ", "claim": {},
                                                      "bond": 0, "issued_at": 0, "slashed": False}})
        rule("are empty", "a first state that holds a slashed vote",
             set={"state.consensus_slashes.0": {"validator": a, "kind": "endorse", "level": 0, "round": 0}})
        rule("are empty", "a first state that holds a protocol proposal",
             set={"state.governance.protocol.0": {
                 "proposal_id": "b1" * 48, "submitter": a, "payload": {"params": {"treasury_share_ppm": 1}},
                 "submitted_at": 0, "phase": "submitted", "exploration_votes": {}, "adoption_votes": {},
                 "double_votes": [], "bond": 100_000_000}, "state.total_supply": supply + 100_000_000})
        rule("are empty", "a first state that holds a proposal",
             set={"state.governance.treasury.0": {
                 "proposal_id": "c1" * 48, "submitter": a, "payload": {"recipients": [{"address": a, "amount": 1}]},
                 "submitted_at": 0, "phase": "submitted", "votes": {}, "bond": 10_000_000},
                 "state.total_supply": self.objects["state_first"]["total_supply"] + 10_000_000})
        rule("one key, current from level 0", "a validator whose key is current from level 1",
             set={f"state.keys.{a}.0.from": 1})
        rule("one key, current from level 0", "a validator with a second key, due at level 1",
             set={f"state.keys.{a}.1": self.key_entry(1, 190)})
        rule("`consensus_set` is `validators`", "a snapshot that gives a validator another weight",
             set={"state.consensus_set.0.stake": 2, "state.draw_weights.0.stake": 2})
        rule("`draw_weights` is `consensus_set`", "weights of the draw that are not those of the snapshot",
             set={"state.draw_weights.0.stake": 2})
        rule("`draw_hash` of `state` is 48 bytes of zeros", "a first state that gives the first epoch another seed",
             set={"state.draw_hash": "00" * 47 + "01"})
        # The rules of a state are rules of a genesis.
        rule("`i_min_ppm` is not above", "a genesis whose rates of issuance are crossed",
             set={"state.parameters.i_min_ppm": 60_001})
        rule("the floor of the largest transaction", "a genesis whose fee floor is above 100 KRN for the largest "
             "transaction", set={"state.parameters.fee_floor_per_byte": sch.FEE_FLOOR_CAP // 131_072 + 1})
        assert sch.LIMITS["transaction_bytes"] == 131_072
        rule("`total_supply` is the sum", "a genesis whose supply is not the sum of what it gives",
             set={"state.total_supply": self.objects["state_first"]["total_supply"] + 1})
        rule("Every validator has a key", "a genesis with a validator that has no key",
             remove=[f"state.keys.{self.account(102)}"])
        rule("`treasury_address` is not in `keys`", "a genesis whose treasury is the address of one of its validators",
             set={"state.treasury_address": a})
        self.no("genesis_1024_validators", "out_of_range", "a genesis with 1,025 validators",
                set={"state.validators.1024": {"address": {"$account": 99}, "stake": 1},
                     "state.consensus_set.1024": {"address": {"$account": 99}, "stake": 1},
                     "state.draw_weights.1024": {"address": {"$account": 99}, "stake": 1}})

        # A genesis is read as a text is received, without a bound on its length.
        written, depth = {"$canonical": {"$ref": "genesis"}}, LIMITS["json_nesting"]
        self.text("genesis", "accepted", "a genesis as a node reads it: the canonical encoding of the object", written)
        self.text("genesis", "not_canonical", "the same text with a line feed at its end, as an editor leaves one",
                  {"$concat": [written, "\n"]})
        self.text("genesis", "wrong_type", "a genesis inside a list", {"$concat": ["[", written, "]"]})
        self.text("genesis", "too_deep", "65 arrays, one inside the other: the nesting of a genesis is measured "
                  "first, like that of any text",
                  {"$concat": [{"$text": [depth + 1, "["]}, {"$text": [depth + 1, "]"]}]})
        self.text("genesis", "not_canonical", f"{LIMITS['frame_bytes'] + 1:,} spaces: a frame of that length is too "
                  "long, and a genesis has no bound on its length, so its encoding answers",
                  {"$text": [LIMITS["frame_bytes"] + 1, " "]})

    def charges(self) -> None:
        """What a block charges: blocks of transfers on a state, valid or
        invalid, and what they leave."""
        proposer, treasury = self.address(40), self.address(49)
        s1, s2, s3, r1 = (self.address(n) for n in (41, 42, 43, 44))
        chain = "kern-devnet"

        def transfer(sender: int, nonce: Any, amount: int, recipient: int = 44, fee: int = 1000, sig: Any = 1,
                     chain_id: str = chain) -> dict:
            tx = self.tx("transfer", nonce=nonce, sig=sig, sender={"$address": sender},
                         recipient={"$address": recipient}, amount=amount)
            return {**tx, "fee": fee, "chain_id": chain_id}

        def block(why: str, balances: dict, nonces: dict, transactions: Any, rule: str = "", at: int | None = None,
                  **parameters: Any) -> dict:
            state = {"chain_id": chain, "treasury_address": treasury,
                     "parameters": {**PARAMETERS_OF_TODAY, **parameters}, "balances": balances, "nonces": nonces}
            result = sch.charge(state, proposer, self.expand(transactions))
            record: dict[str, Any] = {"why": why, "state": state, "proposer": proposer, "transactions": transactions}
            if rule:
                assert result == ({"valid": False, "rule": rule} if at is None else
                                  {"valid": False, "rule": rule, "at": at}), (why, result)
                record["rule"] = rule
                if at is not None:
                    record["at"] = at
            else:
                assert result["valid"], (why, result)
                record["then"] = {name: result[name] for name in ("balances", "nonces", "failed")}
            self.charged.append(record)
            return result

        size = sch.transaction_size(self.expand(transfer(41, 0, 0, fee=9999)))
        left = block("three transfers of three senders: each pays its fee to the proposer and takes its next nonce; "
                     "the first sender has spent everything and leaves `balances`, and the recipient enters it",
                     {s1: 1025, s2: 5000, s3: 9000}, {s2: 7},
                     [transfer(41, 0, 25), transfer(42, 7, 100, sig=2), transfer(43, 0, 1, sig=3)])
        assert left["balances"] == {s2: 3900, s3: 7999, r1: 126, proposer: 3000}
        assert left["nonces"] == {s1: 1, s2: 8, s3: 1}
        block("a transfer whose sender holds the fee and not the amount: it fails, stays in the block and has paid",
              {s1: 1024}, {}, [transfer(41, 0, 25)])
        assert self.charged[-1]["then"] == {"balances": {s1: 24, proposer: 1000}, "nonces": {s1: 1}, "failed": [0]}
        block("a sender that holds exactly its fee, and moves nothing", {s1: 1000}, {}, [transfer(41, 0, 0)])
        block("two transactions of one sender, one after the other", {s1: 5000}, {s1: 3},
              [transfer(41, 3, 10), transfer(41, 4, 10, sig=2)])
        block("the proposer pays a fee with a fee it received earlier in the block",
              {s1: 1000}, {}, [transfer(41, 0, 0), transfer(40, 0, 0, sig=2)])
        block("no transaction: a block can be empty", {s1: 5}, {s1: 2}, [])
        block("a nonce that is not the next one: the block is invalid", {s1: 5000}, {s1: 3}, [transfer(41, 4, 10)],
              "wrong_nonce", 0)
        block("a nonce that is consumed", {s1: 5000}, {s1: 3}, [transfer(41, 2, 10)], "wrong_nonce", 0)
        block("one nonce twice in a block", {s1: 5000}, {}, [transfer(41, 0, 10), transfer(41, 0, 20, sig=2)],
              "wrong_nonce", 1)
        block("the last transaction an account can send: its nonce becomes 2^63 - 1, the highest a state holds",
              {s1: 5000}, {s1: INT_MAX - 1}, [transfer(41, INT_MAX - 1, 10)])
        assert self.charged[-1]["then"]["nonces"] == {s1: INT_MAX}
        block("a sender whose nonce is 2^63 - 1 sends nothing more: its nonce could not go up",
              {s1: 5000}, {s1: INT_MAX}, [transfer(41, INT_MAX, 10)], "wrong_nonce", 0)
        block("a sender one mukrn short of its fee", {s1: 999}, {}, [transfer(41, 0, 0)], "unpaid_fee", 0)
        block("a sender that holds nothing", {}, {}, [transfer(41, 0, 0)], "unpaid_fee", 0)
        block("a sender that could pay when the block started, and cannot when its turn comes: its first transaction "
              "moved what it held", {s1: 2000}, {}, [transfer(41, 0, 1000), transfer(41, 1, 0, sig=2)], "unpaid_fee", 1)
        block("a transaction that names another chain", {s1: 5000}, {}, [transfer(41, 0, 1, chain_id="kern-testnet")],
              "wrong_chain", 0)
        block("a transfer to the treasury: anyone can give to it", {s1: 5000, treasury: 70}, {},
              [transfer(41, 0, 30, recipient=49)])
        assert self.charged[-1]["then"]["balances"] == {s1: 3970, treasury: 100, proposer: 1000}
        block("a transfer sent by the treasury address, which holds the amount and the fee: only a vote moves what "
              "the treasury holds", {treasury: 5000}, {}, [transfer(49, 0, 10)], "sent_by_treasury", 0)
        block("the second transaction of a block is sent by the treasury address", {s1: 5000, treasury: 5000}, {},
              [transfer(41, 0, 10), transfer(49, 0, 10, sig=2)], "sent_by_treasury", 1)
        floor = PARAMETERS_OF_TODAY["fee_floor_base"] + PARAMETERS_OF_TODAY["fee_floor_per_byte"] * size
        assert (size, floor) == (4842, 9784), (size, floor)
        block(f"the fee floor on: a transfer of {size:,} bytes pays {floor:,} at least, and this one does",
              {s1: floor}, {}, [transfer(41, 0, 0, fee=floor)], fee_floor_enabled=True)
        block("the fee floor on: a fee one mukrn under the floor", {s1: floor}, {}, [transfer(41, 0, 0, fee=floor - 1)],
              "fee_under_floor", 0, fee_floor_enabled=True)
        block("the fee floor off: a fee of 0", {s1: 7}, {}, [transfer(41, 0, 7, fee=0)])
        many = lambda count: {"$list": [count, transfer(41, {"$index": 0}, 0, fee=0,       # noqa: E731
                                                        sig={"$index": 600})]}
        smallest = LIMITS["transaction_bytes"]
        fits = max(n for n in range(1, 40) if sum(sch.transaction_size(t) for t in self.expand(many(n))) <= smallest)
        assert fits == 27
        block(f"the smallest `max_block_bytes`: {fits} transfers fit", {}, {}, many(fits), max_block_bytes=smallest)
        block("one transfer more: the block is too large", {}, {}, many(fits + 1), "block_too_large",
              max_block_bytes=smallest)
        filled = sum(sch.transaction_size(tx) for tx in self.expand(many(fits + 1)))
        assert filled == 135_510, filled
        block(f"{fits + 1} transfers that fill a block of {filled:,} bytes to the byte", {}, {}, many(fits + 1),
              max_block_bytes=filled)
        block("the same block when `max_block_bytes` is one byte less", {}, {}, many(fits + 1), "block_too_large",
              max_block_bytes=filled - 1)

    def decisions(self) -> None:
        """Proposals that are decided at one level: what they do, taken
        in one order and in the other."""
        today = PARAMETERS_OF_TODAY

        def decide(why: str, protocol: list, treasury: list, then: dict, **before: Any) -> None:
            start = {"parameters": {**today, **before.pop("parameters", {})}, "state_root_function": "json",
                     "treasury": 1000, "protocol_bond": 100, "treasury_bond": 10, **before}
            result = sch.decide(start, protocol, treasury)
            expected = {"protocol": [], "treasury": [], "state_root_function": start["state_root_function"],
                        "treasury_holds": start["treasury"], "burned": 0, **then,
                        "parameters": {**start["parameters"], **then.get("parameters", {})}}
            assert result == expected, (why, result)
            self.decided.append({"why": why, "before": start, "protocol": protocol, "treasury": treasury,
                                    "then": result})

        passes = lambda **payload: {"payload": payload, "passes": True}                    # noqa: E731
        voted = lambda passed=True: {"phase": "voting", "passes": passed}                  # noqa: E731
        waited = {"phase": "passed"}
        share = lambda value: passes(params={"treasury_share_ppm": value})                 # noqa: E731
        low, high = passes(params={"i_min_ppm": 50_000}), passes(params={"i_max_ppm": 40_000})
        wider, higher = passes(params={"i_max_ppm": 90_000}), passes(params={"i_min_ppm": 70_000})

        decide("nothing ends at this level", [], [], {})
        decide("a protocol proposal whose vote passes: its parameters replace those of the state, and its bond returns",
               [share(10_000)], [], {"protocol": ["activated"], "parameters": {"treasury_share_ppm": 10_000}})
        decide("a protocol proposal whose vote fails: half its bond is burned, the rest goes to the treasury",
               [{"payload": {"params": {"treasury_share_ppm": 10_000}}, "passes": False}], [],
               {"protocol": ["rejected"], "treasury_holds": 1050, "burned": 50})
        decide("a bond of an odd amount: the half that is burned is rounded down",
               [{"payload": {"params": {"treasury_share_ppm": 10_000}}, "passes": False}], [],
               {"protocol": ["rejected"], "treasury_holds": 1051, "burned": 50}, protocol_bond=101)
        decide("two proposals set one parameter: the later one of the list has the last word",
               [share(10_000), share(20_000)], [],
               {"protocol": ["activated", "activated"], "parameters": {"treasury_share_ppm": 20_000}})
        decide("the same two in the other order: another value",
               [share(20_000), share(10_000)], [],
               {"protocol": ["activated", "activated"], "parameters": {"treasury_share_ppm": 10_000}})
        decide("two proposals move one bound each and cross together: the second is rejected",
               [low, high], [], {"protocol": ["activated", "rejected"], "parameters": {"i_min_ppm": 50_000},
                                 "treasury_holds": 1050, "burned": 50})
        decide("the same two in the other order: the other one is rejected",
               [high, low], [], {"protocol": ["activated", "rejected"], "parameters": {"i_max_ppm": 40_000},
                                 "treasury_holds": 1050, "burned": 50})
        decide("a proposal that only fits after another one: the highest rate goes up first, then the lowest",
               [wider, higher], [],
               {"protocol": ["activated", "activated"], "parameters": {"i_min_ppm": 70_000, "i_max_ppm": 90_000}},
               parameters={"i_min_ppm": 50_000, "i_max_ppm": 60_000})
        decide("the same two in the other order: the lowest rate cannot go above the highest yet",
               [higher, wider], [],
               {"protocol": ["rejected", "activated"], "parameters": {"i_max_ppm": 90_000},
                "treasury_holds": 1050, "burned": 50},
               parameters={"i_min_ppm": 50_000, "i_max_ppm": 60_000})
        decide("the two rates set equal", [passes(params={"i_min_ppm": 60_000})], [],
               {"protocol": ["activated"], "parameters": {"i_min_ppm": 60_000}})
        most = sch.FEE_FLOOR_CAP // sch.LIMITS["transaction_bytes"]
        rest = sch.FEE_FLOOR_CAP - most * sch.LIMITS["transaction_bytes"]
        per_byte, base = passes(params={"fee_floor_per_byte": most}), passes(params={"fee_floor_base": rest + 1})
        lost = {"treasury_holds": 1050, "burned": 50}
        decide("a part per byte of the fee floor that, with the base of the state, puts the floor of the largest "
               "transaction at 100 KRN: it is activated", [per_byte], [],
               {"protocol": ["activated"], "parameters": {"fee_floor_per_byte": most}},
               parameters={"fee_floor_base": rest})
        decide("the same with a base one mukrn higher: the floor would be above its cap, and the proposal is "
               "rejected", [per_byte], [], {"protocol": ["rejected"], **lost}, parameters={"fee_floor_base": rest + 1})
        decide("two proposals raise the two values of the floor, each one within the cap alone: the second is "
               "rejected", [base, per_byte], [],
               {"protocol": ["activated", "rejected"], "parameters": {"fee_floor_base": rest + 1}, **lost})
        decide("the same two in the other order: the other one is rejected", [per_byte, base], [],
               {"protocol": ["activated", "rejected"], "parameters": {"fee_floor_per_byte": most}, **lost})
        decide("a fee floor that is off is held to its cap all the same, and so is a proposal that turns it on",
               [passes(params={"fee_floor_per_byte": most + 1}),
                passes(params={"fee_floor_enabled": True, "fee_floor_per_byte": most + 1})], [],
               {"protocol": ["rejected", "rejected"], "treasury_holds": 1100, "burned": 100})
        decide("two proposals change the function of the state root: the later one has the last word",
               [passes(swap="state_root_function", to="trie"), passes(swap="state_root_function", to="json")], [],
               {"protocol": ["activated", "activated"], "state_root_function": "json"}, state_root_function="trie")
        decide("a proposal that is rejected changes nothing: neither its parameters nor its function",
               [passes(params={"i_min_ppm": 70_000}, swap="state_root_function", to="trie")], [],
               {"protocol": ["rejected"], "treasury_holds": 1050, "burned": 50})
        decide("a treasury proposal whose vote passes: nothing is paid, its bond stays held, and it waits for a "
               "guardian", [], [voted()], {"treasury": ["passed"]})
        decide("a treasury proposal whose vote fails: half its bond is burned, the rest goes to the treasury",
               [], [voted(False)], {"treasury": ["rejected"], "treasury_holds": 1005, "burned": 5})
        decide("a payment that nobody released by the end of its wait: it is rejected, and its bond is lost the "
               "same way", [], [waited], {"treasury": ["rejected"], "treasury_holds": 1005, "burned": 5})
        decide("a bond of an odd amount on the treasury track", [], [waited],
               {"treasury": ["rejected"], "treasury_holds": 1006, "burned": 5}, treasury_bond=11)
        decide("a vote that passes, a vote that fails and a wait that ends, at one level: each in its turn",
               [], [voted(), voted(False), waited],
               {"treasury": ["passed", "rejected", "rejected"], "treasury_holds": 1010, "burned": 10})
        decide("both tracks lose a bond at one level: the protocol track first, then the treasury track",
               [{"payload": {"params": {"treasury_share_ppm": 1}}, "passes": False}], [voted(False), voted()],
               {"protocol": ["rejected"], "treasury": ["rejected", "passed"], "treasury_holds": 1055, "burned": 55})

    def payments(self) -> None:
        """Payments that wait, and what the transactions of guardians do
        to them in one block. Guardians, senders and identifiers are short
        names here: the rules only compare them."""
        first, second, third, stranger = "first", "second", "third", "stranger"

        def guard(why: str, payments: dict, operations: list, did: list, then: dict | None = None,
                  **before: Any) -> None:
            start = {"level": 1000, "guardians": [first, second, third], "treasury": 1000, "treasury_bond": 10,
                     "guardian_delay_blocks": 50, **before, "payments": payments}
            result = sch.guard(start, operations)
            after = {identifier: {name: value for name, value in entry.items() if name in ("phase", "released_by")}
                     for identifier, entry in payments.items()}
            then = dict(then or {})
            for identifier, entry in then.pop("payments", {}).items():
                after[identifier] = entry
            expected = {"did": did, "treasury_holds": start["treasury"], "burned": 0, "payments": after, **then}
            assert result == expected, (why, result)
            self.guarded.append({"why": why, "before": start, "operations": operations, "then": result})

        def waiting(total: int = 600, voted: int = 900, phase: str = "passed", **more: Any) -> dict:
            return {"phase": phase, "voted": voted, "total": total, "to_itself": 0, **more}

        release = lambda sender, name="p": {"sender": sender, "kind": "release_payment",   # noqa: E731
                                            "proposal_id": name}
        cancel = lambda sender, name="p": {"sender": sender, "kind": "cancel_payment",     # noqa: E731
                                           "proposal_id": name}
        paid, dropped = {"phase": "executed"}, {"phase": "rejected"}

        guard("the first guardian releases a payment that waits: it is paid in that transaction",
              {"p": waiting()}, [release(first)], ["paid"], {"treasury_holds": 400, "payments": {"p": paid}})
        guard("the first guardian releases in the block that follows the end of the vote, long before the others can",
              {"p": waiting()}, [release(first)], ["paid"], {"treasury_holds": 400, "payments": {"p": paid}},
              level=901)
        guard("in the block of the level at which its vote ends, a proposal is still in its vote when the "
              "transactions are applied: nobody releases it yet",
              {"p": waiting(voted=1000, phase="voting")}, [release(first), cancel(first)],
              ["not_waiting", "not_waiting"])
        guard("the first guardian cancels: the payment is rejected, half its bond is burned and the rest goes to "
              "the treasury", {"p": waiting()}, [cancel(first)], ["cancelled"],
              {"treasury_holds": 1005, "burned": 5, "payments": {"p": dropped}})
        guard("a bond of an odd amount: the half that is burned is rounded down",
              {"p": waiting()}, [cancel(first)], ["cancelled"],
              {"treasury_holds": 1006, "burned": 5, "payments": {"p": dropped}}, treasury_bond=11)
        guard("another guardian releases one level before its delay has passed",
              {"p": waiting()}, [release(second)], ["too_early"], level=949)
        guard("another guardian releases at the level at which its delay has passed: its release is recorded, and "
              "nothing is paid", {"p": waiting()}, [release(second)], ["recorded"],
              {"payments": {"p": {"phase": "passed", "released_by": second}}}, level=950)
        guard("a second guardian releases a payment that another one released: it is paid",
              {"p": waiting(released_by=second)}, [release(third)], ["paid"],
              {"treasury_holds": 400, "payments": {"p": paid}})
        guard("the two releases in one block", {"p": waiting()}, [release(third), release(second)],
              ["recorded", "paid"], {"treasury_holds": 400, "payments": {"p": paid}})
        guard("the same guardian releases twice in one block: its second release fails, and the payment still waits "
              "for another guardian", {"p": waiting()}, [release(second), release(second)],
              ["recorded", "released_twice"], {"payments": {"p": {"phase": "passed", "released_by": second}}})
        guard("a guardian that released comes back in a later block: it releases once",
              {"p": waiting(released_by=third)}, [release(third)], ["released_twice"])
        guard("the first guardian releases a payment that another guardian released: it is paid",
              {"p": waiting(released_by=third)}, [release(first)], ["paid"],
              {"treasury_holds": 400, "payments": {"p": paid}})
        guard("the first guardian cancels a payment that another guardian released",
              {"p": waiting(released_by=second)}, [cancel(first)], ["cancelled"],
              {"treasury_holds": 1005, "burned": 5, "payments": {"p": dropped}})
        guard("another guardian cannot cancel, even a payment it released",
              {"p": waiting(released_by=second)}, [cancel(second), cancel(third)],
              ["not_the_first", "not_the_first"])
        guard("an address that is not a guardian releases, then cancels",
              {"p": waiting()}, [release(stranger), cancel(stranger)], ["not_a_guardian", "not_a_guardian"])
        guard("who is first is the order of the list: with another list, the same address waits like the others",
              {"p": waiting()}, [release(first), cancel(first), release(second)],
              ["too_early", "not_the_first", "paid"], {"treasury_holds": 400, "payments": {"p": paid}},
              guardians=[second, first, third], level=949)
        guard("a proposal that does not wait is neither released nor cancelled: one already paid, one rejected, "
              "one that is not voted yet, and one that the state does not hold",
              {"p": waiting(phase="executed"), "q": waiting(phase="rejected"), "r": waiting(phase="submitted")},
              [release(first, "p"), cancel(first, "q"), release(second, "r"), release(first, "s")],
              ["not_waiting"] * 4)
        guard("the sender is looked at first: an address that is not a guardian and names nothing that waits",
              {"p": waiting(phase="executed")}, [release(stranger)], ["not_a_guardian"])
        guard("then the payment: another guardian cancels a proposal that does not wait",
              {"p": waiting(phase="rejected")}, [cancel(second)], ["not_waiting"])
        guard("then the delay: before it has passed, a release fails for that reason, whoever is recorded",
              {"p": waiting(released_by=second)}, [release(second), release(third)], ["too_early", "too_early"],
              level=949)
        guard("a payment of everything the treasury holds", {"p": waiting(1000)}, [release(first)], ["paid"],
              {"treasury_holds": 0, "payments": {"p": paid}})
        guard("one mukrn more than the treasury holds: the release fails, and the payment goes on waiting",
              {"p": waiting(1001)}, [release(first)], ["unfunded"])
        guard("the release of a second guardian that cannot be paid: the release of the first one stays recorded",
              {"p": waiting(1001, released_by=second)}, [release(third)], ["unfunded"])
        guard("a release that is only recorded does not look at what the treasury holds",
              {"p": waiting(1001)}, [release(second)], ["recorded"],
              {"payments": {"p": {"phase": "passed", "released_by": second}}})
        guard("two payments the treasury cannot make both: the one released first is paid",
              {"p": waiting(), "q": waiting()}, [release(first, "p"), release(first, "q")], ["paid", "unfunded"],
              {"treasury_holds": 400, "payments": {"p": paid}})
        guard("the same two released in the other order: the other one is paid",
              {"p": waiting(), "q": waiting()}, [release(first, "q"), release(first, "p")], ["paid", "unfunded"],
              {"treasury_holds": 400, "payments": {"q": paid}})
        guard("a payment that names the treasury among its recipients: what the treasury pays itself is still "
              "there for the payment that follows",
              {"p": waiting(1000, to_itself=400), "q": waiting(400)}, [release(first, "p"), release(first, "q")],
              ["paid", "paid"], {"treasury_holds": 0, "payments": {"p": paid, "q": paid}})
        guard("the same payment is judged on its whole sum: one mukrn more than the treasury holds, and its "
              "release fails, whoever it pays", {"p": waiting(1001, to_itself=400)}, [release(first)], ["unfunded"])
        guard("a cancellation pays for a release: the half of the bond that the treasury keeps is there for the "
              "payment that follows", {"p": waiting(), "q": waiting(1005)}, [cancel(first, "p"), release(first, "q")],
              ["cancelled", "paid"], {"treasury_holds": 0, "burned": 5, "payments": {"p": dropped, "q": paid}})
        guard("the same two in the other order: the release comes too soon",
              {"p": waiting(), "q": waiting(1005)}, [release(first, "q"), cancel(first, "p")],
              ["unfunded", "cancelled"], {"treasury_holds": 1005, "burned": 5, "payments": {"p": dropped}})
        guard("a release, then a cancellation of the same payment in one block: it is already made",
              {"p": waiting()}, [release(first), cancel(first)], ["paid", "not_waiting"],
              {"treasury_holds": 400, "payments": {"p": paid}})
        guard("a cancellation, then a release: nothing waits any more",
              {"p": waiting()}, [cancel(first), release(first), release(second)],
              ["cancelled", "not_waiting", "not_waiting"],
              {"treasury_holds": 1005, "burned": 5, "payments": {"p": dropped}})

    # -- chapter 2: the arithmetic of a block ----------------------------------

    def rewards(self) -> None:
        """The reward of a block: what is staked, the rate, what is minted
        and who receives it. The addresses are short names: the rules only
        compare them."""
        top = INT_MAX
        supply = 100_000_000_000_000                                                         # 100 million KRN
        half = supply // 2

        def reward(why: str, total: int, validators: dict, delegations: dict, staked: int, rate: int, minted: int,
                   credits: dict, **parameters: Any) -> None:
            before = {"total_supply": total, "treasury_address": "treasury",
                      "parameters": {**REWARD_PARAMETERS, **parameters},
                      "validators": [{"address": address, "stake": stake} for address, stake in validators.items()],
                      "delegations": {delegator: {"validator": validator, "amount": amount}
                                      for delegator, (validator, amount) in delegations.items()}}
            result = sch.reward(before, "p")
            assert result == {"staked": staked, "rate": rate, "reward": minted, "credits": credits,
                              "total_supply": total + minted}, (why, result)
            assert sum(credits.values()) == minted and total + minted <= top, why
            self.rewarded.append({"why": why, "before": before, "proposer": "p", "then": result})

        reward("half of the supply is staked, which is the target: the lowest rate. The treasury receives its share, "
               "rounded down, and the proposer the rest",
               supply, {"p": half}, {}, half, 2_500, 7_922, {"treasury": 396, "p": 7_526})
        reward("almost nothing is staked: the highest rate",
               supply, {"p": 1}, {}, 1, 60_000, 190_128, {"treasury": 9_506, "p": 180_622})
        reward("a quarter of the supply is staked, half the target: the rate is half way",
               supply, {"p": half // 2}, {}, half // 2, 31_250, 99_025, {"treasury": 4_951, "p": 94_074})
        reward("a ratio one part per million under the target: the curve is rounded down to the lowest rate",
               supply, {"p": 49_999_900_000_000}, {}, 49_999_900_000_000, 2_500, 7_922, {"treasury": 396, "p": 7_526})
        reward("more than the target is staked: the lowest rate, and no lower",
               supply, {"p": 80_000_000_000_000}, {}, 80_000_000_000_000, 2_500, 7_922, {"treasury": 396, "p": 7_526})
        reward("a target of 0: the lowest rate whatever is staked",
               supply, {"p": 1}, {}, 1, 2_500, 7_922, {"treasury": 396, "p": 7_526}, target_staking_ratio_ppm=0)
        reward("a target of 1,000,000: everything should be staked, and half is",
               supply, {"p": half}, {}, half, 31_250, 99_025, {"treasury": 4_951, "p": 94_074},
               target_staking_ratio_ppm=1_000_000)
        reward("a ratio and a target that divide into nothing round: every division is rounded down, each in its turn",
               supply, {"p": 33_333_400_000_000}, {}, 33_333_400_000_000, 33_301, 105_524,
               {"treasury": 5_276, "p": 100_248}, target_staking_ratio_ppm=700_000)
        reward("a supply of 3 mukrn, 1 of them staked: the ratio is 333,333",
               3, {"p": 1}, {}, 1, 17_407, 0, {})
        reward("both rates at 0: nothing is minted, and nothing is written",
               supply, {"p": 1}, {}, 1, 0, 0, {}, i_min_ppm=0, i_max_ppm=0)
        reward("both rates at 1,000,000 and a block an hour: 8,766 blocks a year share the supply",
               supply, {"p": 1}, {}, 1, 1_000_000, 11_407_711_613, {"treasury": 570_385_580, "p": 10_837_326_033},
               i_min_ppm=1_000_000, i_max_ppm=1_000_000, target_block_time_ms=3_600_000)
        reward("a block of 3,599,999 milliseconds: the blocks of a year are rounded down to 8,766 before anything is "
               "divided by them, and the reward is the one of a block an hour",
               supply, {"p": 1}, {}, 1, 1_000_000, 11_407_711_613, {"treasury": 570_385_580, "p": 10_837_326_033},
               i_min_ppm=1_000_000, i_max_ppm=1_000_000, target_block_time_ms=3_599_999)
        reward("a block a millisecond: 31,557,600,000 blocks a year",
               supply, {"p": 1}, {}, 1, 60_000, 190, {"treasury": 9, "p": 181}, target_block_time_ms=1)
        reward("a block every 7 milliseconds", supply, {"p": 1}, {}, 1, 60_000, 1_330, {"treasury": 66, "p": 1_264},
               target_block_time_ms=7)
        reward("a treasury share of 0: the proposer receives everything, and the treasury is not written",
               supply, {"p": half}, {}, half, 2_500, 7_922, {"p": 7_922}, treasury_share_ppm=0)
        reward("a treasury share of 1,000,000: the treasury receives everything, and the proposer is not written",
               supply, {"p": half}, {}, half, 2_500, 7_922, {"treasury": 7_922}, treasury_share_ppm=1_000_000)
        reward("a reward of 1 mukrn: the share of the treasury is rounded down to nothing",
               12_623_040_000, {"p": 6_311_520_000}, {}, 6_311_520_000, 2_500, 1, {"p": 1})
        reward("a supply too small for a reward: nothing is minted",
               1_000_000, {"p": 1}, {}, 1, 59_999, 0, {})
        reward("two delegators of the proposer and one of another validator. The proposer keeps a tenth of what it "
               "receives, 752 of 7,526; the rest is shared on its stake and its two delegations. One delegator "
               "receives 2,709, the other one a share rounded down to nothing, and the proposer keeps what they do "
               "not receive. What is delegated to the other validator is staked, and receives nothing",
               supply, {"p": 30_000_000_000_000, "q": 4_000_000_000_000},
               {"d1": ("p", 20_000_000_000_000), "d2": ("p", 1), "d3": ("q", 5_999_999_999_999)},
               60_000_000_000_000, 2_500, 7_922, {"treasury": 396, "d1": 2_709, "p": 4_817})
        reward("a validator delegates to the proposer, and the proposer to that validator: the first receives the "
               "share of a delegator, and what the proposer delegated elsewhere earns nothing here",
               supply, {"p": 20_000_000_000_000, "q": 10_000_000_000_000},
               {"q": ("p", 10_000_000_000_000), "p": ("q", 10_000_000_000_000)},
               half, 2_500, 7_922, {"treasury": 396, "q": 2_258, "p": 5_268})
        reward("the proposer receives 9 mukrn: a tenth of 9, rounded down, is no commission at all, and its only "
               "delegator, which backs it almost alone, receives 8",
               113_607_360_000, {"p": 1}, {"d1": ("p", 56_803_679_999)}, 56_803_680_000, 2_500, 9, {"d1": 8, "p": 1},
               treasury_share_ppm=0)
        reward("the proposer receives 10 mukrn: its commission is 1, and the same delegator still receives 8",
               126_230_400_000, {"p": 1}, {"d1": ("p", 63_115_199_999)}, 63_115_200_000, 2_500, 10, {"d1": 8, "p": 2},
               treasury_share_ppm=0)
        reward("9 billion KRN, half of them staked: what is staked times 1,000,000, the supply times the rate and the "
               "share of a delegator all pass 2^64 on the way, and nothing is cut",
               9 * 10**18, {"p": 15 * 10**17}, {"d1": ("p", 2 * 10**18), "d2": ("p", 10**18)}, 45 * 10**17, 2_500,
               712_981_975, {"treasury": 35_649_098, "d1": 270_933_151, "d2": 135_466_575, "p": 270_933_151})
        reward("the same supply at a rate of 1,000,000 and a block an hour: the largest rewards there are",
               9 * 10**18, {"p": 1}, {}, 1, 1_000_000, 1_026_694_045_174_537,
               {"treasury": 51_334_702_258_726, "p": 975_359_342_915_811},
               i_max_ppm=1_000_000, target_block_time_ms=3_600_000)
        reward("a supply 100 mukrn under 2^63 - 1: the reward would be 730,969,828 and is the 100 that are left. What "
               "is shared is what is minted: 5 to the treasury, 95 to the proposer, which keeps a commission of 9 "
               "and gives 11 to its delegator",
               top - 100, {"p": 4 * 10**18}, {"d1": ("p", 6 * 10**17)}, 46 * 10**17, 2_501, 100,
               {"treasury": 5, "d1": 11, "p": 84})
        reward("a supply of 2^63 - 1: nothing is left to mint",
               top, {"p": 4 * 10**18}, {}, 4 * 10**18, 5_266, 0, {})

    def tallies(self) -> None:
        """Whether a vote passes: the weights, the quorum and the majority
        of each track."""
        def vote(why: str, track: str, weights: dict, ballots: dict, yes: int, no: int, total: int, quorum: bool,
                 passes: bool) -> None:
            snapshot = [{"address": address, "stake": stake} for address, stake in weights.items()]
            result = sch.tally(snapshot, ballots, track)
            assert result == {"yes": yes, "no": no, "total": total, "quorum": quorum, "passes": passes}, (why, result)
            self.tallied.append({"why": why, "track": track, "consensus_set": snapshot, "ballots": ballots,
                                 "then": result})

        vote("the protocol track: exactly four fifths of what was voted says yes, and the vote passes",
             "protocol", {"a": 80, "b": 20}, {"a": "yes", "b": "no"}, 80, 20, 100, True, True)
        vote("one part in a hundred less: the vote fails",
             "protocol", {"a": 79, "b": 21}, {"a": "yes", "b": "no"}, 79, 21, 100, True, False)
        vote("exactly a quarter of the weights voted: the quorum is reached. A validator that does not vote counts "
             "in the total",
             "protocol", {"a": 25, "b": 75}, {"a": "yes"}, 25, 0, 100, True, True)
        vote("one part less than a quarter: no quorum, though every vote says yes",
             "protocol", {"a": 24, "b": 76}, {"a": "yes"}, 24, 0, 100, False, False)
        vote("an abstention is counted nowhere: with the largest validator abstaining the quorum is not reached",
             "protocol", {"a": 24, "b": 76}, {"a": "yes", "b": "abstain"}, 24, 0, 100, False, False)
        vote("an abstention does not weigh against a vote either: a quarter says yes, the rest abstains, and the "
             "vote passes",
             "protocol", {"a": 25, "b": 75}, {"a": "yes", "b": "abstain"}, 25, 0, 100, True, True)
        vote("nobody voted", "protocol", {"a": 1}, {}, 0, 0, 1, False, False)
        vote("everybody says no: the quorum is reached, and the vote fails",
             "protocol", {"a": 60, "b": 40}, {"a": "no", "b": "no"}, 0, 100, 100, True, False)
        vote("the quorum and the majority are compared without a division: 4 of 7 voted and 3 said yes, which is "
             "less than four fifths",
             "protocol", {"a": 3, "b": 1, "c": 3}, {"a": "yes", "b": "no"}, 3, 1, 7, True, False)
        vote("weights of billions of KRN: five times the yes passes 2^64, and four fifths exactly still pass",
             "protocol", {"a": 4 * 10**18, "b": 10**18}, {"a": "yes", "b": "no"}, 4 * 10**18, 10**18, 5 * 10**18,
             True, True)
        vote("1 mukrn less on the yes side: the vote fails",
             "protocol", {"a": 4 * 10**18 - 1, "b": 10**18}, {"a": "yes", "b": "no"}, 4 * 10**18 - 1, 10**18,
             5 * 10**18 - 1, True, False)
        vote("the treasury track: each weight is its square root, rounded down. 16 weighs 4, 9 weighs 3, 15 weighs "
             "3 and 1 weighs 1",
             "treasury", {"a": 16, "b": 9, "c": 15, "d": 1}, {"a": "yes", "b": "no"}, 4, 3, 11, True, True)
        vote("square roots around a square: 24 weighs 4, 25 weighs 5, 26 weighs 5, and 2 and 3 weigh 1",
             "treasury", {"a": 24, "b": 25, "c": 26, "d": 2, "e": 3}, {"b": "yes", "c": "yes", "a": "no", "d": "no"},
             10, 5, 16, True, True)
        vote("a tie on the treasury track: the yes must weigh more than half of what was voted",
             "treasury", {"a": 16, "b": 16}, {"a": "yes", "b": "no"}, 4, 4, 8, True, False)
        vote("one square more on the yes side: the vote passes",
             "treasury", {"a": 25, "b": 16}, {"a": "yes", "b": "no"}, 5, 4, 9, True, True)
        vote("the quorum of the treasury track is counted on the square roots: 1 of 4 voted",
             "treasury", {"a": 1, "b": 9}, {"a": "yes"}, 1, 0, 4, True, True)
        vote("1 of 5: no quorum", "treasury", {"a": 1, "b": 16}, {"a": "yes"}, 1, 0, 5, False, False)
        small, large = 63_000_000_000, 1_000_000_000_000
        vote("four validators of 63,000 KRN say yes and one of 1,000,000 KRN says no: on the treasury track the "
             "four weigh 250,998 each and the one 1,000,000, and the vote passes",
             "treasury", {"a": large, "b": small, "c": small, "d": small, "e": small},
             {"a": "no", "b": "yes", "c": "yes", "d": "yes", "e": "yes"}, 1_003_992, 1_000_000, 2_003_992, True, True)
        vote("the same votes on the protocol track, where a weight is counted whole: the vote fails",
             "protocol", {"a": large, "b": small, "c": small, "d": small, "e": small},
             {"a": "no", "b": "yes", "c": "yes", "d": "yes", "e": "yes"}, 4 * small, large, large + 4 * small,
             True, False)
        vote("the largest weight there is, 2^63 - 1: its square root is 3,037,000,499",
             "treasury", {"a": INT_MAX}, {"a": "yes"}, 3_037_000_499, 0, 3_037_000_499, True, True)
        vote("one less than a square: 2^62 - 1 weighs 2^31 - 1, where a square root taken on a number with a "
             "fraction gives 2^31",
             "treasury", {"a": 2**62 - 1, "b": 2**62}, {"a": "yes", "b": "no"}, 2**31 - 1, 2**31, 2**32 - 1,
             True, False)

    def slashes(self) -> None:
        """The reports of offences in a block: what each one takes, or the
        rule that makes it fail. Addresses, identifiers and hashes are short
        names: the rules only compare them."""
        def tables(**changes: Any) -> dict:
            base = {
                "validators": [{"address": "v", "stake": 1000}, {"address": "w", "stake": 3}],
                "consensus_set": [{"address": "v", "stake": 1700}, {"address": "w", "stake": 3}],
                "delegations": {"d1": {"validator": "v", "amount": 700,
                                       "tranches": [{"level": 60, "amount": 300}, {"level": 90, "amount": 400}]}},
                "delegation_unbonding": [], "attestations": {}, "consensus_slashes": [],
                "protocol": [{"proposal_id": "p1", "double_votes": [
                    {"voter": "v", "phase": "exploration", "level": 960, "punished": False}]}],
            }
            return copy({**base, **changes})

        def slash(why: str, operations: list, did: list, credits: dict, burned: int, after: dict | None = None,
                  level: int = 1000, **before: Any) -> dict:
            start = {"level": level, "delegation_unbonding_blocks": 300, **tables(**before)}
            result = sch.slash(start, operations)
            assert (result["did"], result["credits"], result["burned"]) == (did, credits, burned), (why, result)
            for path, value in (after or {}).items():
                holder, step = locate(result, path)
                assert holder[step] == value, (why, path, holder[step])
            if "slashed" not in did:
                assert {name: result[name] for name in sch.SLASHED_TABLES} == tables(**before), why
            self.slashed.append({"why": why, "before": start, "operations": operations, "then": result})
            return result

        governance = lambda sender="r", proposal="p1", voter="v": {                         # noqa: E731
            "sender": sender, "kind": "slash_equivocation", "params": {"proposal_id": proposal, "equivocator": voter}}
        ballot = lambda block, validator="v", kind="endorse", level=990, round_=0: {         # noqa: E731
            "kind": kind, "level": level, "round": round_, "block_hash": block, "validator": validator}
        consensus = lambda one, two, sender="r": {                                           # noqa: E731
            "sender": sender, "kind": "slash_consensus_equivocation", "params": {"msg_a": one, "msg_b": two}}
        contradiction = lambda one="x1", two="x2", sender="r": {                             # noqa: E731
            "sender": sender, "kind": "slash_attestation_equivocation",
            "params": {"attestation_id_1": one, "attestation_id_2": two}}
        statement = lambda claim, bond, issued_at=500, **more: {                             # noqa: E731
            "issuer": "i", "schema_id": "kyc.basic", "subject": "s", "claim": claim, "bond": bond,
            "issued_at": issued_at, "slashed": False, **more}

        # -- a validator ----------------------------------------------------
        slash("a double vote of level 960 on a proposal: the validator loses 300 of its stake of 1,000, of which 30 "
              "go to the sender and 270 are burned; both tranches of its delegator were bonded before and lose 90 "
              "and 120, which are burned; its weight comes down to what backs it now, 700 and 490",
              [governance()], ["slashed"], {"r": 30}, 480,
              {"validators.0.stake": 700, "consensus_set.0.stake": 1190, "delegations.d1.amount": 490,
               "delegations.d1.tranches": [{"level": 60, "amount": 210}, {"level": 90, "amount": 280}],
               "protocol.0.double_votes.0.punished": True})
        slash("a tranche bonded at the level of the offence answers for it, and one bonded the level after does not",
              [governance()], ["slashed"], {"r": 30}, 360,
              {"delegations.d1.amount": 610,
               "delegations.d1.tranches": [{"level": 960, "amount": 210}, {"level": 961, "amount": 400}]},
              delegations={"d1": {"validator": "v", "amount": 700,
                                  "tranches": [{"level": 960, "amount": 300}, {"level": 961, "amount": 400}]}})
        slash("a delegation to another validator is not touched",
              [governance()], ["slashed"], {"r": 30}, 270, {"delegations.d1.amount": 700, "consensus_set.0.stake": 700},
              delegations={"d1": {"validator": "w", "amount": 700, "tranches": [{"level": 60, "amount": 700}]}})
        leaving = lambda ended, validator="v": {"delegator": "d2", "validator": validator, "amount": 100,  # noqa: E731
                                                "tranches": [{"level": 50, "amount": 100}],
                                                "unbonding_from": ended, "release_at": ended + 300}
        slash("a delegation that ended at the level of the offence still answers for it: it loses 30 of 100",
              [governance()], ["slashed"], {"r": 30}, 510, {"delegation_unbonding.0.amount": 70,
                                                           "delegation_unbonding.0.tranches.0.amount": 70},
              delegation_unbonding=[leaving(960)])
        slash("a delegation that ended the level before the offence does not, and neither does one that unbonds "
              "from another validator",
              [governance()], ["slashed"], {"r": 30}, 480, {"delegation_unbonding.0.amount": 100,
                                                           "delegation_unbonding.1.amount": 100},
              delegation_unbonding=[leaving(959), leaving(970, "w")])
        slash("a delegation that unbonds weighs nothing: the weight comes down to the stake and the delegations "
              "that are not unbonding",
              [governance()], ["slashed"], {"r": 30}, 300, {"consensus_set.0.stake": 700},
              delegations={}, delegation_unbonding=[leaving(970)])
        slash("a weight that is already under what backs the validator stays where it is: nothing raises a weight "
              "before the next snapshot",
              [governance()], ["slashed"], {"r": 30}, 480, {"consensus_set.0.stake": 1000},
              consensus_set=[{"address": "v", "stake": 1000}, {"address": "w", "stake": 3}])
        slash("the sender is the validator that is slashed: it receives the tenth like anyone",
              [governance("v")], ["slashed"], {"v": 30}, 480)
        slash("a stake of 34: 10 are taken, 1 goes to the sender and 9 are burned",
              [governance()], ["slashed"], {"r": 1}, 9, {"validators.0.stake": 24},
              validators=[{"address": "v", "stake": 34}, {"address": "w", "stake": 3}], delegations={})
        slash("a stake of 33: 9 are taken, the tenth of the sender is rounded down to nothing, and 9 are burned",
              [governance()], ["slashed"], {}, 9, {"validators.0.stake": 24},
              validators=[{"address": "v", "stake": 33}, {"address": "w", "stake": 3}], delegations={})
        slash("a stake of 3 and tranches of 3 and 2: 30 parts in 100 of each is rounded down to nothing, the slash "
              "takes nothing, and it fails",
              [governance()], ["nothing_to_take"], {}, 0,
              validators=[{"address": "v", "stake": 3}, {"address": "w", "stake": 3}],
              consensus_set=[{"address": "v", "stake": 8}, {"address": "w", "stake": 3}],
              delegations={"d1": {"validator": "v", "amount": 5,
                                  "tranches": [{"level": 60, "amount": 3}, {"level": 90, "amount": 2}]}})
        slash("a stake of 3 and a tranche of 4: the stake gives nothing, the tranche gives 1, and the slash is done",
              [governance()], ["slashed"], {}, 1, {"validators.0.stake": 3, "delegations.d1.amount": 3,
                                                  "consensus_set.0.stake": 6,
                                                  "protocol.0.double_votes.0.punished": True},
              validators=[{"address": "v", "stake": 3}, {"address": "w", "stake": 3}],
              consensus_set=[{"address": "v", "stake": 7}, {"address": "w", "stake": 3}],
              delegations={"d1": {"validator": "v", "amount": 4, "tranches": [{"level": 60, "amount": 4}]}})
        slash("each tranche is rounded down on its own: two tranches of 3 lose nothing, where 6 in one tranche "
              "would lose 1",
              [governance()], ["slashed"], {"r": 30}, 270, {"delegations.d1.amount": 6},
              delegations={"d1": {"validator": "v", "amount": 6,
                                  "tranches": [{"level": 60, "amount": 3}, {"level": 90, "amount": 3}]}})

        # -- a double vote on a proposal --------------------------------------
        slash("the same double vote reported twice in one block: the second report finds it punished, and fails",
              [governance(), governance("s")], ["slashed", "no_double_vote"], {"r": 30}, 480)
        slash("a double vote that is punished already", [governance()], ["no_double_vote"], {}, 0,
              protocol=[{"proposal_id": "p1", "double_votes": [
                  {"voter": "v", "phase": "exploration", "level": 960, "punished": True}]}])
        slash("a proposal that is not in the state", [governance(proposal="p9")], ["no_double_vote"], {}, 0)
        slash("a validator that has no double vote on the proposal", [governance(voter="w")], ["no_double_vote"],
              {}, 0)
        two_phases = [{"proposal_id": "p0", "double_votes": []},
                      {"proposal_id": "p1", "double_votes": [
                          {"voter": "w", "phase": "exploration", "level": 700, "punished": False},
                          {"voter": "v", "phase": "exploration", "level": 50, "punished": False},
                          {"voter": "v", "phase": "adoption", "level": 960, "punished": False}]}]
        slash("two double votes of one validator on one proposal, one in each phase, and one report: it punishes "
              "the first one of the list alone, an offence of level 50, before any tranche was bonded, and the "
              "other can still be reported",
              [governance()], ["slashed"], {"r": 30}, 270,
              {"validators.0.stake": 700, "delegations.d1.amount": 700, "consensus_set.0.stake": 1400,
               "protocol.1.double_votes.0.punished": False, "protocol.1.double_votes.1.punished": True,
               "protocol.1.double_votes.2.punished": False},
              protocol=two_phases)
        slash("two double votes of one validator on one proposal, one in each phase: a report punishes the first "
              "one of the list, an offence of level 50, before any tranche was bonded; a second report punishes "
              "the other, of level 960, and takes 30 parts in 100 of what the first one left",
              [governance(), governance("s")], ["slashed", "slashed"], {"r": 30, "s": 21}, 669,
              {"validators.0.stake": 490, "delegations.d1.amount": 490, "consensus_set.0.stake": 980,
               "protocol.1.double_votes.1.punished": True, "protocol.1.double_votes.2.punished": True,
               "protocol.1.double_votes.0.punished": False},
              protocol=two_phases)

        # -- two votes of the consensus --------------------------------------
        slash("two endorsements of one validator, at one level and one round, for two blocks: the validator is "
              "slashed for an offence of that level, and the vote is kept so that it is punished once",
              [consensus(ballot("h1"), ballot("h2"))], ["slashed"], {"r": 30}, 480,
              {"consensus_slashes": [{"validator": "v", "kind": "endorse", "level": 990, "round": 0}]})
        slash("the same two votes reported twice, the second time in the other order: one offence, punished once",
              [consensus(ballot("h1"), ballot("h2")), consensus(ballot("h2"), ballot("h1"), "s")],
              ["slashed", "slashed_already"], {"r": 30}, 480)
        slash("a preendorsement and an endorsement of one level and one round are two offences: each is punished",
              [consensus(ballot("h1"), ballot("h2")),
               consensus(ballot("h1", kind="preendorse"), ballot("h2", kind="preendorse"))],
              ["slashed", "slashed"], {"r": 51}, 816,
              {"validators.0.stake": 490,
               "consensus_slashes": [{"validator": "v", "kind": "endorse", "level": 990, "round": 0},
                                     {"validator": "v", "kind": "preendorse", "level": 990, "round": 0}]})
        slash("the vote that is kept already is of round 0, and these two are of round 1: another offence, punished "
              "too, and the vote that is kept names its round",
              [consensus(ballot("h1", round_=1), ballot("h2", round_=1))], ["slashed"], {"r": 30}, 480,
              {"consensus_slashes": [{"validator": "v", "kind": "endorse", "level": 990, "round": 0},
                                     {"validator": "v", "kind": "endorse", "level": 990, "round": 1}]},
              consensus_slashes=[{"validator": "v", "kind": "endorse", "level": 990, "round": 0}])
        slash("twice the same vote: no offence", [consensus(ballot("h1"), ballot("h1"))], ["not_an_offence"], {}, 0)
        slash("the votes of two validators", [consensus(ballot("h1"), ballot("h2", validator="w"))],
              ["not_an_offence"], {}, 0)
        slash("a preendorsement and an endorsement", [consensus(ballot("h1"), ballot("h2", kind="preendorse"))],
              ["not_an_offence"], {}, 0)
        slash("votes of two levels", [consensus(ballot("h1"), ballot("h2", level=991))], ["not_an_offence"], {}, 0)
        slash("votes of two rounds", [consensus(ballot("h1"), ballot("h2", round_=1))], ["not_an_offence"], {}, 0)
        slash("two votes of an address that is not a validator",
              [consensus(ballot("h1", validator="z"), ballot("h2", validator="z"))], ["not_a_validator"], {}, 0)
        slash("two votes of the level after the block: nothing can be reported before it happens",
              [consensus(ballot("h1", level=1001), ballot("h2", level=1001))], ["not_yet"], {}, 0)
        slash("two votes of the level of the block itself: they can be reported",
              [consensus(ballot("h1", level=1000), ballot("h2", level=1000))], ["slashed"], {"r": 30}, 480)
        slash("two votes that are `delegation_unbonding_blocks` levels old: the last block in which they can be "
              "reported",
              [consensus(ballot("h1", level=700), ballot("h2", level=700))], ["slashed"], {"r": 30}, 480,
              {"consensus_slashes": [{"validator": "v", "kind": "endorse", "level": 700, "round": 0}]})
        slash("two votes one level older: too old", [consensus(ballot("h1", level=699), ballot("h2", level=699))],
              ["too_old"], {}, 0)
        slash("an operation that breaks several rules names the first one of the list: these two votes are of an "
              "address that is not a validator, and too old",
              [consensus(ballot("h1", validator="z", level=1), ballot("h2", validator="z", level=1))],
              ["not_a_validator"], {}, 0)
        slash("and these two are of an address that is not a validator, and of the level after the block",
              [consensus(ballot("h1", validator="z", level=1001), ballot("h2", validator="z", level=1001))],
              ["not_a_validator"], {}, 0)
        slash("votes of a validator whose stake and delegations give nothing to take: the report fails, and the "
              "vote is not kept",
              [consensus(ballot("h1", validator="w"), ballot("h2", validator="w"))], ["nothing_to_take"], {}, 0)

        # -- two attestations ------------------------------------------------
        pair = {"x1": statement({"country": "BE"}, 1000), "x2": statement({"country": "FR"}, 250, 600)}
        slash("two attestations of one issuer, about one subject, that state two things: 300 are taken from the "
              "larger bond, 30 go to the sender and 270 are burned; the issuer gets back what is left of both, 950",
              [contradiction()], ["slashed"], {"i": 950, "r": 30}, 270,
              {"attestations.x1.bond": 0, "attestations.x2.bond": 0, "attestations.x1.slashed": True,
               "attestations.x2.slashed": True}, attestations=pair)
        slash("the same pair named in the other order: the larger bond is the larger whichever comes first",
              [contradiction("x2", "x1")], ["slashed"], {"i": 950, "r": 30}, 270, attestations=pair)
        slash("the issuer reports itself: it receives the tenth with what is left of its bonds",
              [contradiction(sender="i")], ["slashed"], {"i": 980}, 270, attestations=pair)
        slash("the same pair reported twice in one block: the second report finds both slashed",
              [contradiction(), contradiction(sender="s")], ["slashed", "slashed_before"], {"i": 950, "r": 30}, 270,
              attestations=pair)
        slash("two bonds of 34: 10 are taken once, and not from each",
              [contradiction()], ["slashed"], {"i": 58, "r": 1}, 9,
              attestations={"x1": statement(1, 34), "x2": statement(2, 34)})
        slash("bonds of 3 and 0: nothing to take, and the report fails",
              [contradiction()], ["nothing_to_take"], {}, 0,
              attestations={"x1": statement(1, 3), "x2": statement(2, 0)})
        slash("bonds of 0 and 4: 1 is taken and burned, and 3 return",
              [contradiction()], ["slashed"], {"i": 3}, 1,
              attestations={"x1": statement(1, 0), "x2": statement(2, 4)})
        slash("claims that differ only as `true` differs from 1: two values of JSON, and two claims",
              [contradiction()], ["slashed"], {"i": 70, "r": 3}, 27,
              attestations={"x1": statement({"ok": True}, 100), "x2": statement({"ok": 1}, 0)})
        slash("the same claim twice, its members written in another order: one claim, and no contradiction",
              [contradiction()], ["no_contradiction"], {}, 0,
              attestations={"x1": statement({"a": 1, "b": 2}, 100), "x2": statement({"b": 2, "a": 1}, 100)})
        slash("an attestation named twice", [contradiction("x1", "x1")], ["not_two"], {}, 0, attestations=pair)
        slash("an attestation that is not in the state", [contradiction("x1", "x9")], ["not_two"], {}, 0,
              attestations=pair)
        slash("two issuers", [contradiction()], ["no_contradiction"], {}, 0,
              attestations={**pair, "x2": {**pair["x2"], "issuer": "j"}})
        slash("two schemas", [contradiction()], ["no_contradiction"], {}, 0,
              attestations={**pair, "x2": {**pair["x2"], "schema_id": "kyc.full"}})
        slash("two subjects", [contradiction()], ["no_contradiction"], {}, 0,
              attestations={**pair, "x2": {**pair["x2"], "subject": "t"}})
        slash("one of the two was slashed before, with another attestation",
              [contradiction()], ["slashed_before"], {}, 0,
              attestations={**pair, "x2": {**pair["x2"], "bond": 0, "slashed": True}})
        slash("the first was revoked at level 599 and the second issued at level 600: the issuer never stated both "
              "at once",
              [contradiction()], ["not_at_once"], {}, 0,
              attestations={**pair, "x1": {**pair["x1"], "revoked_at": 599}})
        slash("the first was revoked at the very level at which the second was issued: both stood at that level, "
              "and its bond, still held, answers",
              [contradiction()], ["slashed"], {"i": 950, "r": 30}, 270,
              attestations={**pair, "x1": {**pair["x1"], "revoked_at": 600}})
        slash("the second of the two was revoked before the first was issued",
              [contradiction("x2", "x1")], ["not_at_once"], {}, 0,
              attestations={"x1": statement(1, 100, 500, revoked_at=550), "x2": statement(2, 100, 551)})

    # -- chapter 2: a whole block ------------------------------------------------

    def due_state(self) -> dict:
        """A state of level 1,199 in which something is due at the next
        level for every step of a block: a bond to return, a delegation to
        release, phases that end on both tracks, a proposal and a slashed
        vote that leave, and the snapshot of an epoch."""
        a, b, c, q = (self.account(100 + i) for i in range(4))
        d, e, f, g, late = (self.account(n) for n in (110, 120, 130, 135, 137))
        one, two, treasury = (self.address(n) for n in (1, 2, 9))
        hex_of = lambda pair: pair * 48                                                      # noqa: E731
        bond = CONSTANTS_OF_THE_VECTORS

        def protocol(pair: str, submitter: str, submitted_at: int, phase: str, first: dict, second: dict,
                     **payload: Any) -> dict:
            return {"proposal_id": hex_of(pair), "submitter": submitter, "payload": payload,
                    "submitted_at": submitted_at, "phase": phase, "exploration_votes": first,
                    "adoption_votes": second, "double_votes": [], "bond": bond["protocol_bond"]}

        def treasury_(pair: str, submitter: str, submitted_at: int, phase: str, votes: dict, recipient: str,
                      amount: int, **more: Any) -> dict:
            return {"proposal_id": hex_of(pair), "submitter": submitter,
                    "payload": {"recipients": [{"address": recipient, "amount": amount}]},
                    "submitted_at": submitted_at, "phase": phase, "votes": votes, **more,
                    "bond": bond["treasury_bond"]}

        def over(proposal: dict) -> dict:
            """The same proposal, rejected at level 900: it holds no bond any more."""
            return {**{name: value for name, value in proposal.items() if name != "bond"}, "ended_at": 900}

        return self.with_supply({
            "level": 1199, "chain_id": "kern-devnet", "state_root_function": "json", "total_supply": 0,
            "treasury_address": treasury, "guardians": self.guardians(),
            "balances": {a: 12_345, b: 1, d: 900_000, e: 77, f: 5_000, one: 70_000_000_000_000, two: 1,
                         treasury: 14_000_000_000_000},
            "nonces": {a: 6, b: 3, c: 1, d: 3, e: 5, f: 2, g: 2, late: 1},
            "contracts": {},
            "keys": {
                a: [self.key_entry(0, 100)], b: [self.key_entry(0, 101)],
                c: [self.key_entry(0, 102)], q: [self.key_entry(0, 103)],
                d: [self.key_entry(12, 110)], e: [self.key_entry(50, 120)],
                f: [self.key_entry(90, 130)], g: [self.key_entry(95, 135)],
                late: [self.key_entry(1150, 137)],
            },
            "validators": [{"address": a, "stake": 400_000_000}, {"address": b, "stake": 300_000_000},
                           {"address": c, "stake": 200_000_000}, {"address": q, "stake": 1}],
            "consensus_set": [{"address": a, "stake": 500_000_000}, {"address": b, "stake": 300_000_000},
                              {"address": c, "stake": 200_000_000}, {"address": q, "stake": 1}],
            "draw_hash": "c3" * 48,                       # the hash of the block of level 1,079
            "draw_weights": [{"address": a, "stake": 500_000_040}, {"address": b, "stake": 300_000_500},
                             {"address": c, "stake": 200_000_000}, {"address": q, "stake": 1}],
            "delegations": {
                e: {"validator": a, "amount": 100_000_000,
                    "tranches": [{"level": 60, "amount": 40_000_000}, {"level": 90, "amount": 60_000_000}]},
                late: {"validator": c, "amount": 1_000_000_000, "tranches": [{"level": 1150, "amount": 1_000_000_000}]},
            },
            "delegation_unbonding": [
                {"delegator": f, "validator": b, "amount": 500, "tranches": [{"level": 100, "amount": 500}],
                 "unbonding_from": 900, "release_at": 1200},
                {"delegator": g, "validator": a, "amount": 40, "tranches": [{"level": 96, "amount": 40}],
                 "unbonding_from": 960, "release_at": 1260},
            ],
            "attestations": {
                hex_of("a1"): {"issuer": d, "schema_id": "kyc.basic", "subject": "subject-1",
                               "claim": {"country": "BE", "level": 2}, "bond": 1000, "issued_at": 500,
                               "slashed": False},
                hex_of("a2"): {"issuer": d, "schema_id": "kyc.basic", "subject": "subject-2", "claim": {},
                               "bond": 250, "issued_at": 500, "revoked_at": 1050, "slashed": False},
                hex_of("a3"): {"issuer": e, "schema_id": "kyc.basic", "subject": "subject-3", "claim": {},
                               "bond": 70, "issued_at": 300, "revoked_at": 1100, "slashed": False},
            },
            "consensus_slashes": [{"validator": b, "kind": "endorse", "level": 900, "round": 0},
                                  {"validator": b, "kind": "preendorse", "level": 990, "round": 0}],
            "governance": {
                "protocol": [
                    over(protocol("b6", b, 700, "rejected", {a: "no", b: "abstain"}, {}, params={"fee_floor_base": 0})),
                    protocol("b2", a, 800, "adoption", {a: "yes", b: "yes"}, {a: "yes", b: "yes", c: "abstain"},
                             params={"i_max_ppm": 70_000, "treasury_share_ppm": 100_000}),
                    protocol("b7", b, 800, "adoption", {a: "yes", b: "yes"}, {a: "yes", b: "no"},
                             params={"target_block_time_ms": 2_000}),
                    protocol("b5", b, 900, "cooldown", {a: "yes", b: "yes"}, {}, params={"fee_floor_enabled": True}),
                    protocol("b1", a, 1000, "exploration", {a: "yes", b: "yes", c: "no"}, {},
                             params={"max_block_bytes": 2_097_152}),
                    protocol("b3", b, 1000, "exploration", {c: "yes", b: "no"}, {}, params={"i_min_ppm": 0}),
                    protocol("b4", a, 1100, "submitted", {}, {}, params={"fee_floor_per_byte": 3}),
                ],
                "treasury": [
                    over(treasury_("c5", d, 600, "rejected", {b: "no"}, one, 1)),
                    treasury_("c3", d, 750, "passed", {a: "yes", b: "yes"}, one, 1000,
                              released_by=self.guardians()[1]),
                    treasury_("c1", d, 900, "voting", {b: "yes", c: "yes", a: "no"}, one, 1000),
                    treasury_("c2", e, 900, "voting", {a: "yes", b: "no", c: "no"}, two, 5),
                    treasury_("c4", e, 1000, "submitted", {}, two, 6),
                ],
            },
            "parameters": dict(PARAMETERS_OF_TODAY), "constants": dict(CONSTANTS_OF_THE_VECTORS),
        })

    def transitions(self) -> None:
        """Whole blocks on whole states: the eight steps of section 9.16,
        the state each block leads to and the root its header commits to."""
        a, b, c, q = (self.account(100 + i) for i in range(4))
        d, e, f, g, late = (self.account(n) for n in (110, 120, 130, 135, 137))
        one, two, treasury = (self.address(n) for n in (1, 2, 9))
        first, second, third = self.guardians()
        hex_of = lambda pair: pair * 48                                                      # noqa: E731
        top = INT_MAX

        def whole(why: str, base: str, proposer: str, txs: Any, *, name: str | None = None, rule: str | None = None,
                  at: int | None = None, level: int | None = None, root: str | None = None,
                  failed: tuple[int, ...] = (), answers: dict | None = None) -> dict:
            state = self.objects[base]
            height = state["level"] + 1 if level is None else level
            header = {"version": 1, "level": height, "payload_round": 0, "timestamp": 1794000000 + height,
                      "parent_hash": {"$text": [48, "ab"]}, "state_root": {"$text": [48, "00"]},
                      **self.roots(self.expand(txs)), "proposer": proposer, "signature": {"$sig": 900}}
            block = {"header": header, "transactions": txs}
            dictated = Dictated(answers or {})
            result = sch.transition(self.network_id, state, self.expand(block), dictated)
            after = result.get("state", {})
            if result["valid"]:
                sch.check("state", after, self.network_id)
                header["state_root"] = root or sch.state_root(self.network_id, after).hex()
            sch.check("block", self.expand(block), self.network_id)
            result = sch.apply(self.network_id, state, self.expand(block), sch.Said(dictated.language))
            record: dict[str, Any] = {"why": why, "from": base, "block": block}
            if dictated.language:
                record["language"] = dictated.language                  # what the language says of its contracts
            if rule:
                assert result == ({"valid": False, "rule": rule} if at is None else
                                  {"valid": False, "rule": rule, "at": at}), (why, result)
                record["rule"] = rule
                if at is not None:
                    record["at"] = at
                self.applied.append(record)
                return {}
            assert result["valid"] and result["failed"] == list(failed), (why, result)
            remove, put = difference(state, after)
            assert ref.canonical_json(self.edited(state, remove, put)) == ref.canonical_json(after), why
            record["then"] = {"failed": result["failed"], "remove": remove, "set": put,
                              "state_root": header["state_root"], **pin(ref.canonical_json(after))}
            if name:
                assert name not in self.objects, name
                record["name"] = name
                self.objects[name], self.schemas[name] = after, "state"
            self.applied.append(record)
            return after

        def transfer(sender: str, nonce: Any, recipient: str, amount: int, sig: Any, fee: int = 1000) -> dict:
            return {**self.tx("transfer", nonce=nonce, sig=sig, sender=sender, recipient=recipient, amount=amount),
                    "fee": fee}

        def held(state: dict, address: str) -> int:
            return state["balances"].get(address, 0)

        # -- the reward alone ------------------------------------------------
        start = self.objects["state_first"]
        after = whole("an empty block of level 1 on a first state: its level, the reward of the block, and nothing "
                      "else. The treasury receives its share and the proposer the rest; `total_supply` goes up by "
                      "what is minted, and the root is that of the function json",
                      "state_first", a, [], name="after_first")
        assert (after["level"], after["total_supply"] - start["total_supply"]) == (1, 163_253), after["total_supply"]
        assert held(after, treasury) - held(start, treasury) == 8_162
        assert held(after, a) - held(start, a) == 155_091
        after = whole("the block of level 2, proposed by a validator that had no balance: it enters `balances`",
                      "after_first", b, [])
        assert held(after, b) == 155_091 and held(after, treasury) - held(start, treasury) == 2 * 8_162

        # -- every step at once ----------------------------------------------
        due = self.yes("state_due", "state", "a state of level 1,199 in which something is due at the next level for "
                       "every step of a block: the bond of an attestation revoked 150 levels earlier, a delegation "
                       "to release, phases that end on both tracks, a proposal of each track and a slashed vote "
                       "that are 300 levels old, and the snapshot of an epoch", self.due_state())
        after = whole(
            "the block of level 1,200 on that state. Three transfers: the second fails and has paid, and the third "
            "sends all that its sender holds, with a fee of 0, so that the sender leaves `balances`. The reward is "
            "counted on what the transactions left, and the delegator of the proposer has its share. The bond of "
            "the attestation returns, and the delegation is released. On the protocol track, in the order of the "
            "list: the second vote of a proposal passes with an abstention that is counted nowhere, its parameters "
            "replace those of the state and its bond returns; the second vote of another fails, where its first "
            "vote had passed, and the block time it proposed is not taken; a proposal that rested enters its "
            "second vote; a first vote passes with exactly four fifths of what was voted, by the weights of the "
            "snapshot, where the stakes alone would fail it and the weights of the moment too, and the proposal "
            "rests; a first vote fails, where the weights of the moment would have passed it, since 1,000,000,000 "
            "mukrn delegated after the snapshot to the validator that says yes are not in its weight yet; a "
            "proposal that waited enters its first vote. On the treasury track: a payment that nobody released is "
            "rejected and loses its `released_by`; a vote passes by the square roots of the weights, where the "
            "weights themselves would tie; a vote fails; a proposal that waited enters its vote. Four bonds are "
            "lost, half of each burned. A proposal of each track and a slashed vote leave. The snapshot is taken "
            "again, and the late delegation now weighs",
            "state_due", a,
            [transfer(d, 3, two, 100, 1), transfer(f, 2, one, 9_999_999, 2), transfer(b, 3, two, 1, 3, fee=0)],
            name="after_due", failed=(1,))
        assert [p["phase"] for p in after["governance"]["protocol"]] == \
            ["activated", "rejected", "adoption", "cooldown", "rejected", "exploration"]
        votes_of_b1 = due["governance"]["protocol"][4]["exploration_votes"]
        assert votes_of_b1 == {a: "yes", b: "yes", c: "no"}
        by_snapshot = sch.tally(due["consensus_set"], votes_of_b1, "protocol")
        assert by_snapshot["passes"] and 5 * by_snapshot["yes"] == 4 * (by_snapshot["yes"] + by_snapshot["no"])
        assert not sch.tally(due["validators"], votes_of_b1, "protocol")["passes"]
        of_the_moment = [{"address": validator["address"],
                          "stake": validator["stake"] + sch._delegated(due, validator["address"])}
                         for validator in due["validators"]]
        assert not sch.tally(of_the_moment, votes_of_b1, "protocol")["passes"]
        assert sch.tally(of_the_moment, due["governance"]["protocol"][5]["exploration_votes"], "protocol")["passes"]
        assert b in due["balances"] and b not in after["balances"]
        assert [p["phase"] for p in after["governance"]["treasury"]] == ["rejected", "passed", "rejected", "voting"]
        assert "released_by" not in after["governance"]["treasury"][0]
        assert after["parameters"] == {**PARAMETERS_OF_TODAY, "i_max_ppm": 70_000, "treasury_share_ppm": 100_000}
        assert after["consensus_slashes"] == [{"validator": b, "kind": "preendorse", "level": 990, "round": 0}]
        assert [entry["stake"] for entry in after["consensus_set"]] == [500_000_000, 300_000_000, 1_200_000_000, 1]
        assert after["draw_weights"] == after["consensus_set"] != due["draw_weights"]
        assert len(after["delegation_unbonding"]) == 1 and after["attestations"][hex_of("a2")]["bond"] == 0
        minted = 159_710
        assert after["total_supply"] == due["total_supply"] + minted - 110_000_000
        assert held(after, treasury) == held(due, treasury) + 7_985 + 110_000_000
        assert held(after, e) == held(due, e) + 27_310                                       # the delegator of a
        assert held(after, a) == held(due, a) + 2_000 + 124_415 + 100_000_000
        assert held(after, d) == held(due, d) - 1_100 + 250 and held(after, f) == held(due, f) - 1_000 + 500
        assert held(after, two) == held(due, two) + 101
        after = whole("the block of level 1,201: its reward is counted with the parameters that the block before "
                      "activated, a highest rate of 70,000 and a treasury share of 100,000, and its proposer has a "
                      "delegator that entered its weight with the snapshot",
                      "after_due", c, [])
        assert after["total_supply"] - self.objects["after_due"]["total_supply"] == 186_328
        assert held(after, treasury) - held(self.objects["after_due"], treasury) == 18_632
        assert held(after, late) == 125_772 and held(after, c) == 41_924

        # -- the function of the state root ----------------------------------
        swap = self.first_state()
        swap["level"] = 399
        swap["governance"]["protocol"] = [{
            "proposal_id": hex_of("d1"), "submitter": a, "payload": {"swap": "state_root_function", "to": "trie"},
            "submitted_at": 0, "phase": "adoption", "exploration_votes": {a: "yes", b: "yes", c: "yes"},
            "adoption_votes": {a: "yes", b: "yes"}, "double_votes": [],
            "bond": CONSTANTS_OF_THE_VECTORS["protocol_bond"]}]
        self.yes("state_swap", "state", "a state of level 399 under the function json, in which the second vote of "
                 "a proposal that changes the function of the state root ends at the next level",
                 self.with_supply(swap))
        after = whole("the block of level 400 activates the change: the state it leads to names the function trie, "
                      "and the `state_root` of its header is the root of that state by that function, the one the "
                      "state names once every step of the block is done",
                      "state_swap", b, [], name="after_swap")
        assert after["state_root_function"] == "trie" and "bond" not in after["governance"]["protocol"][0]
        as_before = sch.state_root(self.network_id, {**after, "state_root_function": "json"}).hex()
        whole("the same block with the root that the function of the state before would give: it is invalid",
              "state_swap", b, [], root=as_before, rule="wrong_state_root")
        whole("the same block with a root that is no root of anything", "state_swap", b, [], root="5a" * 48,
              rule="wrong_state_root")
        whole("the block of level 401, under the function trie", "after_swap", c, [])

        # -- reports of offences ---------------------------------------------
        full = self.objects["state_full"]
        vote = lambda block_hash, sig: {"kind": "endorse", "level": 995, "round": 0, "block_hash": hex_of(block_hash),  # noqa: E731
                                        "validator": c, "signature": {"$sig": sig}}
        offences = [
            self.tx("slash_equivocation", nonce=3, sig=1, sender=d,
                    params={"proposal_id": hex_of("b2"), "equivocator": b}),
            self.tx("slash_attestation_equivocation", nonce=4, sig=2, sender=d,
                    params={"attestation_id_1": hex_of("a1"), "attestation_id_2": hex_of("a3")}),
            self.tx("slash_consensus_equivocation", nonce=2, sig=3, sender=f,
                    params={"msg_a": vote("11", 801), "msg_b": vote("22", 802)}),
        ]
        after = whole("the block of level 1,001 on `state_full`, proposed by a validator that is slashed in it. A "
                      "double vote of level 960 is reported: its validator loses 90,000,000 of its stake, the sender "
                      "receives 9,000,000 and the rest is burned; the delegation that ended at level 950 does not "
                      "answer for it, and the weight of the validator comes down to its stake. A report of two "
                      "attestations, one of which was slashed before, fails and has paid. Two endorsements of level "
                      "995 are reported: the proposer loses 60,000,000 and the vote is kept. The reward is counted "
                      "after that, on a supply that 135,000,000 burned mukrn have left",
                      "state_full", c, offences, failed=(1,))
        assert [entry["stake"] for entry in after["validators"]] == [400_000_000, 210_000_000, 140_000_000, 1]
        assert [entry["stake"] for entry in after["consensus_set"]] == [400_000_300, 210_000_000, 140_000_000, 1]
        assert after["draw_weights"] == full["draw_weights"]
        assert after["governance"]["protocol"][2]["double_votes"][0]["punished"] is True
        assert after["consensus_slashes"][-1] == {"validator": c, "kind": "endorse", "level": 995, "round": 0}
        assert after["delegation_unbonding"] == full["delegation_unbonding"]
        minted = 159_707
        assert after["total_supply"] == full["total_supply"] - 81_000_000 - 54_000_000 + minted
        assert held(after, d) == held(full, d) - 2_000 + 9_000_000 and held(after, f) == held(full, f) - 1_000 + 6_000_000
        assert held(after, c) == 3_000 + minted - 6_388 and held(after, treasury) == held(full, treasury) + 6_388

        # -- guardians ---------------------------------------------------------
        release = copy(self.objects["state_payments"])
        release["balances"].update({first: 5_000, second: 5_000, third: 5_000})
        waits = release["governance"]["treasury"]
        assert [p["proposal_id"] for p in waits[9:]] == [hex_of("d9"), hex_of("da")]
        waits.insert(10, {**copy(waits[9]), "proposal_id": hex_of("db"), "payload": {"recipients": [
            {"address": two, "amount": release["balances"][treasury]}]}})
        release = self.yes("state_release", "state", "`state_payments` with guardians that hold what the fees of "
                           "their transactions take, and with one more payment that waits: its vote passed at "
                           "level 1,000 too, and it pays all that the treasury holds", self.with_supply(release))
        guardian = lambda kind, sender, nonce, pair, sig: self.tx(                          # noqa: E731
            kind, nonce=nonce, sig=sig, sender=sender, params={"proposal_id": hex_of(pair)})
        after = whole("the block of level 1,001 on that state. A guardian other than the first releases a payment "
                      "whose vote passed at level 1,000: its delay runs from the end of the vote, the release "
                      "fails, and it has paid. The first guardian releases that payment: its recipient is paid, "
                      "its bond returns, and it is over. The first guardian releases the payment of all that the "
                      "treasury held: the payment before it took 1,000, the treasury cannot pay any more, the "
                      "release fails and the payment goes on waiting, though the treasury ends the block with more "
                      "than that sum, since lost bonds and its share of the reward come after the transactions. "
                      "Another guardian releases a payment that a second one had released: it is paid. A guardian "
                      "other than the first releases a payment at the very level at which its delay has passed: "
                      "the release is recorded. The first guardian cancels a payment: its bond is lost, and its "
                      "`released_by` goes. A payment that nobody released ends its wait at this level, and the "
                      "block rejects it after its transactions. A vote ends at this level too: the yes of the "
                      "largest validator reaches the quorum alone, and the proposal becomes a payment that waits",
                      "state_release", a,
                      [guardian("release_payment", second, 1, "d9", 5), guardian("release_payment", first, 3, "d9", 1),
                       guardian("release_payment", first, 4, "db", 6), guardian("release_payment", third, 1, "d6", 2),
                       guardian("release_payment", second, 2, "d8", 3), guardian("cancel_payment", first, 5, "d7", 4)],
                      failed=(0, 2))
        payments = {p["proposal_id"][:2]: p for p in after["governance"]["treasury"]}
        assert [payments[pair]["phase"] for pair in ("d5", "d6", "d7", "d8", "d9", "db", "da")] == \
            ["rejected", "executed", "rejected", "passed", "executed", "passed", "passed"]
        assert "released_by" not in payments["db"] and payments["db"]["bond"] == 10_000_000
        assert payments["db"]["payload"]["recipients"][0]["amount"] == held(release, treasury) < held(after, treasury)
        assert payments["d8"]["released_by"] == second and "released_by" not in payments["d7"]
        assert all(payments[pair]["ended_at"] == 1001 and "bond" not in payments[pair]
                   for pair in ("d5", "d6", "d7", "d9"))
        minted = 159_707
        assert after["total_supply"] == release["total_supply"] + minted - 10_000_000
        assert held(after, one) == held(release, one) + 2_000
        assert held(after, treasury) == held(release, treasury) - 2_000 + 10_000_000 + 6_388
        assert held(after, d) == held(release, d) + 20_000_000

        # -- the end of the range ---------------------------------------------
        bound = self.first_state(validators=1)
        bound["validators"] = bound["consensus_set"] = bound["draw_weights"] = [{"address": a, "stake": 4 * 10**18}]
        bound["balances"] = {one: top - 100 - 4 * 10**18}
        bound = self.yes("state_top", "state", "a first state whose supply is 100 mukrn under 2^63 - 1",
                         self.with_supply(bound))
        assert bound["total_supply"] == top - 100
        after = whole("the block of level 1 on that state: the reward would be 1,539,099,207, and the block mints the "
                      "100 that are left: 5 to the treasury, 95 to the proposer", "state_top", a, [],
                      name="after_top")
        assert (after["total_supply"], held(after, treasury), held(after, a)) == (top, 5, 95)
        after = whole("the block of level 2: nothing is left to mint, and only `level` changes", "after_top", a, [])
        assert difference(self.objects["after_top"], after) == ([], {"level": 2})

        tight = copy(self.objects["state_release"])
        tight["constants"]["treasury_bond"] = 10_000_001
        for proposal in tight["governance"]["treasury"]:
            if "bond" in proposal:
                proposal["bond"] = 10_000_001
        tight["balances"][one] += top - 100 - sch.held(tight)
        tight = self.yes("state_tight", "state", "`state_release` with a treasury bond of an odd amount and a supply "
                         "100 mukrn under 2^63 - 1", self.with_supply(tight))
        assert tight["total_supply"] == top - 100
        after = whole("the block of level 1,001 on that state, in which the first guardian cancels a payment. Its "
                      "transaction burns half the bond, rounded down, before the reward is counted: the reward, which "
                      "would be far larger, is the 5,000,100 that are left under the bound then. A payment that "
                      "nobody released is rejected later in the block (step 6): what its bond burns comes after the "
                      "reward, and makes no room for it",
                      "state_tight", a, [guardian("cancel_payment", first, 3, "d7", 1)])
        assert after["total_supply"] == top - 5_000_000
        assert held(after, treasury) == held(tight, treasury) + 2 * 5_000_001 + 200_004
        assert held(after, e) == held(tight, e) + 7                                         # the delegator of a

        # -- invalid blocks -----------------------------------------------------
        whole("a block of level 1,002 on a state of level 1,000: a block follows the state it is applied to",
              "state_full", a, [], level=1002, rule="wrong_level")
        whole("a block of the level of the state itself", "state_full", a, [], level=1000, rule="wrong_level")
        whole("a whole block whose second transaction takes a nonce that is not the next one of its sender: the "
              "block is invalid, and leads to no state",
              "state_full", a, [transfer(d, 3, two, 1, 1), transfer(d, 5, two, 1, 2)], rule="wrong_nonce", at=1)
        small = copy(full)
        small["parameters"]["max_block_bytes"] = LIMITS["transaction_bytes"]
        self.yes("state_small_blocks", "state", "`state_full` with the smallest `max_block_bytes`", small)
        many = lambda count: {"$list": [count, transfer(d, {"$index": 3}, two, 0, {"$index": 600}, fee=0)]}  # noqa: E731
        whole("27 transfers fit in the smallest block: each takes the next nonce of its sender",
              "state_small_blocks", a, many(27))
        whole("one transfer more: the block is too large", "state_small_blocks", a, many(28), rule="block_too_large")
        few = copy(full)
        few["constants"].update(creations_per_block=1, calls_per_block=2)
        self.yes("state_few_executions", "state", "`state_full` whose blocks hold one creation and two calls at most",
                 few)
        nowhere = self.address(77)
        called = lambda nonce, sig: self.tx("call", nonce=nonce, sig=sig, sender=d, recipient=nowhere,  # noqa: E731
                                            amount=0, entry="pay", params={})
        created = lambda nonce, sig: self.tx("originate", nonce=nonce, sig=sig, sender=d, code=COUNTER,  # noqa: E731
                                             initial_storage={})
        whole("two calls on that state: as many as its constants allow, and the block is valid. No contract is at "
              "the address they call: each fails, and has paid", "state_few_executions", a,
              [called(3, 700), called(4, 701)], failed=(0, 1))
        whole("three calls: one more than the constants allow, and the block is invalid before any of them runs",
              "state_few_executions", a, [called(3, 700), called(4, 701), called(5, 702)], rule="too_many_executions")
        whole("two creations: one more than the constants allow, and the block is invalid before either runs",
              "state_few_executions", a, [created(3, 703), created(4, 704)], rule="too_many_executions")
        narrow = copy(small)
        narrow["constants"].update(creations_per_block=1, calls_per_block=2)
        self.yes("state_narrow_blocks", "state", "`state_small_blocks` whose blocks hold one creation and two calls at "
                 "most", narrow)
        whole("28 calls: the block is too large and holds more calls than the constants allow. Its size is looked at "
              "first", "state_narrow_blocks", a, {"$list": [28, called({"$index": 3}, {"$index": 720})]},
              rule="block_too_large")
        whole("28 transfers whose nonces start one above the next one of their sender: the block is too large, and no "
              "transaction of it is looked at", "state_small_blocks", a,
              {"$list": [28, transfer(d, {"$index": 4}, two, 0, {"$index": 750}, fee=0)]}, rule="block_too_large")
        self.growth_in_blocks(whole)

        # -- the kinds whose operation section 9.16 states, and the first transactions of accounts
        self.operations_in_blocks(whole)
        # -- rotations: with them the whole blocks hold every kind of transaction
        self.rotations_in_blocks(whole)
        # -- the lowest constants: what is due a period later is due in the same block, or in the next one
        self.shortest_in_blocks(whole)

    def growth_in_blocks(self, whole: Callable[..., dict]) -> None:
        """What the creations and the calls of a block add to the contracts
        of a state: the sum at the bound of its constants and past it, and
        an operation that goes past it by itself."""
        a, d = self.account(100), self.account(110)
        held = ("contract Held { storage { count: int, label: string, } entry set(by: int) { count = by; } "
                "entry name(to: string) { label = to; } }")
        small = "contract Small { storage { count: int } }"
        weight = len(ref.canonical_json({"code": small, "storage": {"count": 0}}))
        state = copy(self.objects["state_full"])
        [k] = state["contracts"]
        first = {"count": 1000, "label": ""}
        state["contracts"][k] = {"code": held, "storage": first}
        state["constants"]["contract_bytes_per_block"] = weight
        self.yes("state_small_growth", "state",
                 f"`state_full` whose blocks add {weight} bytes to its contracts at most, with a "
                 "contract that keeps the number and the text it is given", state)
        says = {"declares": {"count": "int"}, "holds": True}

        def created(nonce: int, sig: int, code: str) -> dict:
            return self.tx("originate", nonce=nonce, sig=sig, sender=d, code=code, initial_storage={})

        def called(nonce: int, sig: int, entry: str, given: Any, amount: int = 0) -> dict:
            return self.tx("call", nonce=nonce, sig=sig, sender=d, recipient=k, amount=amount, entry=entry,
                           params={"by" if entry == "set" else "to": given})

        def left(by: int) -> dict:
            return {"takes": {"by": "int"}, "leaves": {**first, "count": by}}

        whole(f"a creation that adds {weight} bytes to the contracts of that state, the canonical JSON of the entry it "
              "makes: as many as its constants allow", "state_small_growth", a, [created(3, 705, small)],
              answers={0: says})
        whole("a creation with a code one byte longer: it adds one byte more than the constants allow by itself, so it "
              "fails and has paid, and the block is valid", "state_small_growth", a, [created(3, 706, small + " ")],
              answers={0: says}, failed=(0,))
        long = "x" * (weight + 1)
        after = whole("a call that adds more than the constants allow by itself, and moves 5 mukrn: it fails, and "
                      "nothing of it stays but its fee and its nonce. The creation after it finds the whole bound free",
                      "state_small_growth", a, [called(3, 707, "name", long, 5), created(4, 708, small)],
                      answers={0: {"takes": {"to": "string"}, "leaves": {**first, "label": long}}, 1: says},
                      failed=(0,))
        assert after["contracts"][k] == state["contracts"][k] and after["nonces"][d] == 5
        whole("that creation, and a call that adds a byte to the storage of the other contract: each fits by itself, "
              "and the two add one byte more than the constants allow", "state_small_growth", a,
              [created(3, 709, small), called(4, 710, "set", 10_000)], answers={0: says, 1: left(10_000)},
              rule="contracts_grow_too_much")
        whole("the same two, then a call that takes two bytes out: what the block adds is counted once all its "
              "transactions are applied, and not on the way", "state_small_growth", a,
              [created(3, 711, small), called(4, 712, "set", 10_000), called(5, 713, "set", 999)],
              answers={0: says, 1: left(10_000), 2: left(999)})

    def quick_state(self) -> dict:
        """A first state whose periods are a few blocks long, so that a
        chain of a few blocks goes through every phase. Three validators
        with their keys, and accounts that the state funds and that have no
        key yet: the first guardian is one of them."""
        a, b, c = (self.account(100 + i) for i in range(3))
        d, e, f = (self.account(n) for n in (300, 338, 356))
        guardians = [self.account(n) for n in (359, 371, 386)]
        state = self.first_state()
        listed = [{"address": a, "stake": 300_000_000}, {"address": b, "stake": 100_000_000},
                  {"address": c, "stake": 200_000_000}]
        state.update({
            "guardians": guardians, "validators": listed, "consensus_set": copy(listed), "draw_weights": copy(listed),
            "balances": {a: 500_000_000, b: 1_000_000, c: 1_000_000, d: 50_000_000, e: 50_000_000, f: 20_000_000,
                         guardians[0]: 1_000_000, state["treasury_address"]: 14_000_000_000_000},
            "constants": {**CONSTANTS_OF_THE_VECTORS, "epoch_blocks": 4, "delegation_unbonding_blocks": 8,
                          "attestation_unbonding_blocks": 2, "protocol_proposal_blocks": 1,
                          "protocol_exploration_blocks": 2, "protocol_cooldown_blocks": 1,
                          "protocol_adoption_blocks": 2, "treasury_proposal_blocks": 1, "treasury_vote_blocks": 2,
                          "guardian_delay_blocks": 1, "treasury_release_blocks": 3},
        })
        return self.with_supply(state)

    def operations_in_blocks(self, whole: Callable[..., dict]) -> None:
        """Whole blocks for the kinds of transactions whose operation
        section 9.16 states: a chain of eight blocks from a first state, in
        which accounts send their first transaction, and blocks that a key
        makes invalid. With the blocks above, the whole blocks hold every
        kind of transaction but a `rotate_key`, which the blocks that come
        after these hold. The accounts 300, 338, 356, 359 and 422 have a key
        whose ECDSA part passes the check of the note, as every key of a
        number from 0 has."""
        a, b, c = (self.account(100 + i) for i in range(3))
        d, e, f, g = (self.account(n) for n in (300, 338, 356, 359))
        treasury = self.address(9)
        million = 1_000_000
        held = lambda state, address: state["balances"].get(address, 0)                     # noqa: E731

        def sent(kind: str, account: int, nonce: int, sig: int, key: bool = False, **fields: Any) -> dict:
            if key:
                fields.update(self.key_pair(account))
            return self.tx(kind, nonce=nonce, sig=sig, sender={"$account": account}, **fields)

        def ballot(account: int, nonce: int, sig: int, vote: str, proposal: str, track: str = "protocol") -> dict:
            return sent("governance_vote", account, nonce, sig,
                        params={"track": track, "proposal_id": proposal, "vote": vote})

        start = self.yes("state_quick", "state", "a first state whose periods are a few blocks long: an epoch of 4 "
                         "blocks, phases of 1 and 2 blocks, a bond of an attestation held 2 blocks. Three validators "
                         "have their keys, and five accounts hold funds and have no key yet, the first guardian "
                         "among them", self.quick_state())
        assert set(start["keys"]) == {a, b, c} and start["nonces"] == {} and start["level"] == 0

        # -- level 1: first transactions, a delegation, an attestation, a proposal, a contract
        delegation = sent("delegate_stake", 300, 0, 1, key=True, amount=30 * million, params={"validator": a})
        statement = sent("attest", 300, 1, 2, amount=1_000, params={
            "schema_id": "kyc.basic", "subject": "subject-1", "claim": {"country": "BE", "level": 2}})
        proposal = sent("governance_propose", 100, 0, 3, params={
            "track": "protocol", "payload": {"params": {"treasury_share_ppm": 100_000}}, "salt": 0})
        creation = sent("originate", 338, 0, 4, key=True, code=COUNTER,
                        initial_storage={"owner": {"$account": 338}, "open": True})
        k = ref.contract_address(self.network_id, sch.transaction_id(self.network_id, self.expand(creation)))
        pid = sch.proposal_id(self.network_id, self.expand(proposal)).hex()
        aid = sch.attestation_id(self.network_id, self.expand(statement)).hex()
        fields = {"count": "int", "owner": "address", "label": "string", "open": "bool"}
        stored = lambda count: {"count": count, "owner": e, "label": "", "open": True}       # noqa: E731
        one = whole(
            "the block of level 1 on that state. An account sends its first transaction, a delegation, with its "
            "key: the key is recorded from level 1, and its second transaction, an attestation with a bond, "
            "carries none. A validator submits a protocol proposal and its bond leaves its balance. Another new "
            "account creates a contract with its first transaction and calls it with its second: the call moves "
            "7 mukrn to the contract, whose entry point keeps its `balance` in a field. The proposer is the "
            "validator of the delegation: the delegator has its share of the reward of this very block, and the "
            "weight of the validator does not move",
            "state_quick", a,
            [delegation, statement, proposal, creation,
             sent("call", 338, 1, 5, recipient=k, amount=7, entry="pay", params={})],
            name="after_quick_1",
            answers={3: {"declares": fields, "holds": True}, 4: {"takes": {}, "leaves": stored(7)}})
        entry_of = lambda level, account: self.expand([self.key_entry(level, account)])      # noqa: E731
        assert one["keys"][d] == entry_of(1, 300) and one["nonces"] == {d: 2, a: 1, e: 2}
        assert one["keys"][e] == entry_of(1, 338)
        assert one["delegations"] == {d: {"validator": a, "amount": 30 * million,
                                          "tranches": [{"level": 1, "amount": 30 * million}]}}
        assert one["consensus_set"] == start["consensus_set"]
        assert one["attestations"][aid]["bond"] == 1_000 and one["attestations"][aid]["issued_at"] == 1
        assert [(p["proposal_id"], p["phase"], p["bond"]) for p in one["governance"]["protocol"]] == \
            [(pid, "submitted", 100 * million)]
        assert one["contracts"] == {k: {"code": COUNTER, "storage": stored(7)}} and held(one, k) == 7
        share = held(one, d) - (50 * million - 30 * million - 1_000 - 2_000)
        minted = one["total_supply"] - start["total_supply"]
        assert 0 < share < minted and held(one, treasury) - held(start, treasury) == minted * 50_000 // million

        # -- level 2: a vote that is not open yet, a call that fails, a revocation, a treasury proposal
        grant = sent("governance_propose", 356, 0, 9, key=True, params={
            "track": "treasury", "payload": {"recipients": [{"address": f, "amount": 5 * million}], "memo": "a grant"},
            "salt": 0})
        tid = sch.proposal_id(self.network_id, self.expand(grant)).hex()
        two = whole(
            "the block of level 2. A validator votes on the proposal, whose phase `submitted` ends at this level: "
            "the transactions of a block come before its step 6, the vote is not open for them, and this one fails "
            "and has paid. A call that would leave a storage the invariant refuses fails and has paid, and the "
            "storage stays. The attestation is revoked: its bond stays held. A third new account submits a "
            "treasury proposal with its first transaction. After the transactions, the protocol proposal enters "
            "its first vote",
            "after_quick_1", b,
            [ballot(101, 0, 6, "yes", pid), sent("call", 338, 2, 7, recipient=k, amount=0, entry="add", params={"by": 200}),
             sent("revoke_attestation", 300, 2, 8, params={"attestation_id": aid}), grant],
            name="after_quick_2", failed=(0, 1), answers={1: {"takes": {"by": "int"}}})
        ours = lambda state: state["governance"]["protocol"][0]                              # noqa: E731
        theirs = lambda state: state["governance"]["treasury"][0]                            # noqa: E731
        assert ours(two)["phase"] == "exploration" and ours(two)["exploration_votes"] == {}
        assert two["contracts"] == one["contracts"] and held(two, k) == 7
        assert two["attestations"][aid]["revoked_at"] == 2 and two["attestations"][aid]["bond"] == 1_000
        assert (theirs(two)["proposal_id"], theirs(two)["phase"]) == (tid, "submitted")
        assert held(two, f) == 20 * million - 10 * million - 1_000 and two["keys"][f][0]["from"] == 2

        # -- level 3: votes, and a vote that contradicts the first one of its validator
        three = whole(
            "the block of level 3. Two validators vote on the protocol proposal, and the second one then votes "
            "the other way: its first vote stands, and the double vote is recorded with the level of the block. "
            "After the transactions, the treasury proposal enters its vote",
            "after_quick_2", c,
            [ballot(100, 1, 10, "yes", pid), ballot(101, 1, 11, "no", pid), ballot(101, 2, 12, "yes", pid)],
            name="after_quick_3")
        assert ours(three)["exploration_votes"] == {a: "yes", b: "no"}
        assert ours(three)["double_votes"] == [{"voter": b, "phase": "exploration", "level": 3, "punished": False}]
        assert theirs(three)["phase"] == "voting"

        # -- level 4: a vote at the last level, a delegation in the block of a snapshot, a bond that returns
        four = whole(
            "the block of level 4, at which the first vote ends and an epoch too. The third validator votes yes "
            "at this last level: the transactions come before the count, and its vote makes the proposal pass, "
            "four fifths being reached with it and not without it. The vote is counted by the weights of the "
            "snapshot of level 0. An account delegates to another validator in this block, and a validator votes "
            "on the treasury proposal. The bond of the attestation revoked two levels earlier returns. The "
            "snapshot is then taken again: both delegations weigh from now on in `consensus_set`, and in "
            "`draw_weights` the first one alone, which stood before the block",
            "after_quick_3", a,
            [ballot(102, 0, 13, "yes", pid),
             sent("delegate_stake", 338, 3, 14, amount=20 * million, params={"validator": b}),
             ballot(100, 2, 15, "yes", tid, "treasury")],
            name="after_quick_4")
        assert ours(four)["phase"] == "cooldown" and ours(four)["exploration_votes"] == {a: "yes", b: "no", c: "yes"}
        assert sch.tally(three["consensus_set"], ours(four)["exploration_votes"], "protocol")["passes"]
        assert not sch.tally(three["consensus_set"], ours(three)["exploration_votes"], "protocol")["passes"]
        assert four["attestations"][aid]["bond"] == 0 and held(four, d) - held(three, d) > 1_000
        assert [entry["stake"] for entry in four["consensus_set"]] == [330 * million, 120 * million, 200 * million]
        assert [entry["stake"] for entry in four["draw_weights"]] == [330 * million, 100 * million, 200 * million]
        assert three["draw_weights"] == start["draw_weights"]
        assert theirs(four)["votes"] == {a: "yes"} and theirs(four)["phase"] == "voting"

        # -- level 5: the end of a delegation, a vote, the report of the double vote, a reward that is not shared
        five = whole(
            "the block of level 5, proposed by the validator of the first delegation. That delegation ends: it "
            "unbonds from this level, and the weight of its validator comes down at once. A validator votes on "
            "the treasury proposal at the last level of its vote. The double vote of level 3 is reported: its "
            "validator loses 30,000,000 of its stake, the sender of the report receives 3,000,000 and the rest is "
            "burned; the delegation bonded to that validator at level 4, after the offence, is not touched. The "
            "reward of the block is not shared: the proposer has no delegation any more. After the transactions, "
            "the treasury vote passes by the square roots of the weights and the payment waits for a guardian, "
            "and the protocol proposal, which rested one level, enters its second vote",
            "after_quick_4", a,
            [sent("undelegate_stake", 300, 3, 16), ballot(102, 1, 17, "yes", tid, "treasury"),
             sent("slash_equivocation", 300, 4, 18, params={"proposal_id": pid, "equivocator": b})],
            name="after_quick_5")
        assert five["delegations"] == {e: {"validator": b, "amount": 20 * million,
                                           "tranches": [{"level": 4, "amount": 20 * million}]}}
        assert five["delegation_unbonding"] == [{"delegator": d, "validator": a, "amount": 30 * million,
                                                 "tranches": [{"level": 1, "amount": 30 * million}],
                                                 "unbonding_from": 5, "release_at": 13}]
        assert [entry["stake"] for entry in five["validators"]] == [300 * million, 70 * million, 200 * million]
        assert [entry["stake"] for entry in five["consensus_set"]] == [300 * million, 90 * million, 200 * million]
        assert five["draw_weights"] == four["draw_weights"]
        assert ours(five)["double_votes"][0]["punished"] is True and ours(five)["phase"] == "adoption"
        assert held(five, d) == held(four, d) - 2_000 + 3 * million                        # no share of the reward
        minted = five["total_supply"] - four["total_supply"] + 27 * million
        assert held(five, a) - held(four, a) == 3_000 + minted - minted * 50_000 // million
        assert theirs(five)["phase"] == "passed" and theirs(five)["votes"] == {a: "yes", c: "yes"}

        # -- level 6: the first transaction of a guardian releases the payment
        six = whole(
            "the block of level 6. The first guardian releases the payment with its first transaction, which "
            "carries its key: the recipient is paid, the bond returns to the submitter, who is the recipient "
            "here, and the proposal is over. A call to the contract succeeds. The proposer is the validator of "
            "the second delegation, whose delegator has its share of the reward",
            "after_quick_5", b,
            [sent("release_payment", 359, 0, 19, key=True, params={"proposal_id": tid}),
             sent("call", 338, 4, 20, recipient=k, amount=0, entry="add", params={"by": 3})],
            name="after_quick_6", answers={1: {"takes": {"by": "int"}, "leaves": stored(10)}})
        assert (theirs(six)["phase"], theirs(six)["ended_at"], "bond" in theirs(six)) == ("executed", 6, False)
        assert held(six, f) - held(five, f) == 15 * million and six["keys"][g] == entry_of(6, 359)
        assert six["contracts"][k]["storage"] == stored(10) and held(six, e) - held(five, e) > -1_000
        minted = six["total_supply"] - five["total_supply"]
        assert held(six, treasury) - held(five, treasury) == minted * 50_000 // million - 5 * million

        # -- level 7: the second vote ends without its quorum
        seven = whole(
            "the block of level 7, at which the second vote ends. The second delegation ends, and the weight of "
            "its validator comes down at once; that validator then votes yes, alone: its weight is under a "
            "quarter of all the weights, the vote does not reach its quorum, and the proposal is rejected. Half "
            "its bond is burned and half goes to the treasury",
            "after_quick_6", c, [sent("undelegate_stake", 338, 5, 21), ballot(101, 3, 22, "yes", pid)],
            name="after_quick_7")
        assert (ours(seven)["phase"], ours(seven)["ended_at"], "bond" in ours(seven)) == ("rejected", 7, False)
        assert ours(seven)["adoption_votes"] == {b: "yes"} and seven["delegations"] == {}
        assert [entry["stake"] for entry in seven["consensus_set"]] == [300 * million, 70 * million, 200 * million]
        assert [entry["stake"] for entry in seven["draw_weights"]] == [330 * million, 100 * million, 200 * million]
        assert [leaving["release_at"] for leaving in seven["delegation_unbonding"]] == [13, 15]
        minted = seven["total_supply"] - six["total_supply"] + 50 * million
        assert held(seven, treasury) - held(six, treasury) == 50 * million + minted * 50_000 // million
        assert seven["parameters"] == start["parameters"]                     # what it proposed is not taken

        # -- level 8: the snapshot of the next epoch
        eight = whole("the block of level 8, the second snapshot: no delegation is left, and the weights are the "
                      "stakes, one of which the slash lowered", "after_quick_7", a, [])
        assert eight["consensus_set"] == eight["draw_weights"] == eight["validators"]

        # -- blocks that a key makes invalid
        transfer = lambda account, nonce, sig, key=None, fee=1000: {                        # noqa: E731
            **self.tx("transfer", nonce=nonce, sig=sig, sender={"$account": account}, recipient={"$address": 2},
                      amount=0, **({} if key is None else self.key_pair(key))), "fee": fee}
        whole("a block of level 1 on `state_quick` in which an account that has no key sends without one",
              "state_quick", a, [transfer(300, 0, 30)], rule="key_missing", at=0)
        whole("the first transaction of an account carries its key, and so does its second",
              "state_quick", a, [delegation, {**statement, **self.key_pair(300)}],
              rule="key_carried_again", at=1)
        whole("an account carries the key of another", "state_quick", a,
              [{**delegation, **self.key_pair(338)}], rule="key_of_another", at=0)
        whole("an account that holds nothing sends a transfer of 0 for a fee of 0, which a block can charge, with a "
              "key whose ECDSA part is no point of the curve",
              "state_quick", a, [transfer(-301, 0, 31, key=-301, fee=0)], rule="not_a_key", at=0)
        rotated = self.quick_state()
        rotated["keys"][c].append(self.key_entry(1, 422))
        self.yes("state_quick_rotated", "state", "`state_quick` in which a validator has a second key, which is "
                 "current from level 1: the key of another address", rotated)
        whole("the account whose address is the hash of that key sends its first transaction with it: the key was "
              "recorded before, and the block is invalid",
              "state_quick_rotated", a, [transfer(422, 0, 32, key=422, fee=0)], rule="key_known", at=0)
        whole("the same transaction on `state_quick`, which does not hold that key: the block is valid",
              "state_quick", a, [transfer(422, 0, 32, key=422, fee=0)])

    def rotation(self, sender: Any, nonce: Any, sig: int, key: Any, backup: Any = None, fee: int = 1000,
                 **carried: Any) -> dict:
        """A `rotate_key`, as directives. The new public key is the key of
        a number, or a directive; the new backup key has the number of the
        public key unless one is given."""
        params = {"new_public_key": key if isinstance(key, dict) else {"$key": key},
                  "new_backup_key": {"$backup": key if backup is None else backup}}
        return {**self.tx("rotate_key", nonce=nonce, sig=sig, sender=sender, params=params,
                          second_signature={"$sig": sig + 100}, **carried), "fee": fee}

    def rotations_in_blocks(self, whole: Callable[..., dict]) -> None:
        """Whole blocks that hold a `rotate_key`: seven rotations in one
        block and the block after it, a rotation that is the first
        transaction of its account, and a key that a rotation gives to one
        address while the account it hashes to sends for the first time."""
        a, b, c = (self.account(100 + i) for i in range(3))
        d, e, f, g = (self.account(n) for n in (110, 120, 130, 135))
        rot = self.rotation
        full = self.objects["state_full"]
        assert [entry["from"] for entry in full["keys"][e]] == [50, 1001] and full["level"] == 1000
        after = whole(
            "the block of level 1,001 on `state_full`, in which seven transactions change keys. An account that has "
            "rotated before rotates again: its two new keys are recorded with level 1,002, and the key that signs "
            "for it in this block is still the one it had. An account whose key became current at this very level "
            "rotates in it. A third account sends three rotations: the first takes the ML-DSA part of the key it "
            "replaces, fails and has paid; the second is applied, since one that failed does not count; the third "
            "fails, since a key of its sender is already due at the next level. A fourth account asks for the "
            "public key that the first transaction of the block recorded: that key is the key of an address, and "
            "its rotation fails. A validator rotates like any account. Nothing else of the state names a key: "
            "stakes, weights and guardians do not move",
            "state_full", a,
            [rot(d, 3, 1, 112), rot(e, 5, 2, 122, fee=0),
             rot(f, 2, 3, {"$key_of_parts": [130, 131]}, 131), rot(f, 3, 4, 131), rot(f, 4, 5, 132),
             rot(g, 2, 6, 112, 136, fee=0), rot(c, 1, 7, 104, fee=0)],
            name="after_rotations", failed=(2, 4, 5))
        assert [[entry["from"] for entry in after["keys"][address]] for address in (d, e, f, g, c)] == \
            [[12, 400, 1002], [50, 1001, 1002], [90, 1002], [95], [0, 1002]]
        assert after["keys"][f][1] == self.expand(self.key_entry(1002, 131))
        after = whole(
            "the block of level 1,002, on the state those rotations left: the account that rotated at level 1,001 "
            "rotates again, now that no key of it is due at the next level, and the account whose rotation failed "
            "sends another one, with a key no address has had",
            "after_rotations", b, [rot(d, 4, 8, 113), rot(g, 3, 9, 136, fee=0)])
        assert [entry["from"] for entry in after["keys"][d]] == [12, 400, 1002, 1003]
        opening = rot({"$account": 300}, 0, 40, 301, **self.key_pair(300))
        after = whole(
            "a block of level 1 on `state_quick` in which the first transaction of an account is a `rotate_key`: it "
            "carries the two keys whose hash is its sender, which are recorded from level 1, and its two new keys "
            "are recorded with level 2. Its next transaction, a transfer, carries no key. A validator rotates in "
            "the same block",
            "state_quick", a,
            [opening, self.tx("transfer", nonce=1, sig=41, sender={"$account": 300}, recipient={"$address": 2},
                              amount=5), rot({"$account": 100}, 0, 42, 190)])
        assert after["keys"][self.account(300)] == self.expand([self.key_entry(1, 300), self.key_entry(2, 301)])
        gift = rot({"$account": 101}, 0, 43, 338)
        first = self.tx("transfer", nonce=0, sig=44, sender={"$account": 338}, recipient={"$address": 2}, amount=0,
                        **self.key_pair(338))
        whole("a rotation gives a validator the public key whose hash, with its backup key, is the address of an "
              "account that has sent nothing, and that account then sends its first transaction with that key, in "
              "the same block: the key was recorded before, for another address, and the block is invalid",
              "state_quick", a, [gift, first], rule="key_known", at=1)
        after = whole("the same two transactions in the other order: the account sends first, its key is recorded "
                      "for its address, and the rotation to that key fails and has paid. The block is valid",
                      "state_quick", a, [first, gift], failed=(1,))
        assert after["keys"][b] == self.objects["state_quick"]["keys"][b] and after["nonces"][b] == 1

    def shortest_in_blocks(self, whole: Callable[..., dict]) -> None:
        """Whole blocks on a state whose constants are all the lowest of
        their ranges: a chain of six blocks from `state_quick` with the
        constants of `state_lowest`. Every period is one block long, the
        bond of an attestation is held no block at all, a proposal has no
        bond, and the snapshot is taken again at every level. What is due
        a period later is then due in the same block, or in the next one."""
        a, b, c = (self.account(100 + i) for i in range(3))
        d, e, f = (self.account(n) for n in (300, 338, 356))
        second, third = (self.account(n) for n in (371, 386))
        treasury = self.address(9)
        million = 1_000_000
        held = lambda state, address: state["balances"].get(address, 0)                     # noqa: E731
        ours = lambda state: state["governance"]["protocol"][0]                              # noqa: E731
        theirs = lambda state: state["governance"]["treasury"][0]                            # noqa: E731
        weights = lambda state: [entry["stake"] for entry in state["consensus_set"]]         # noqa: E731
        drawn = lambda state: [entry["stake"] for entry in state["draw_weights"]]            # noqa: E731

        def sent(kind: str, account: int, nonce: int, sig: int, key: bool = False, fee: int = 1000,
                 **fields: Any) -> dict:
            if key:
                fields.update(self.key_pair(account))
            return {**self.tx(kind, nonce=nonce, sig=sig, sender={"$account": account}, **fields), "fee": fee}

        def ballot(account: int, nonce: int, sig: int, proposal: str, track: str = "protocol") -> dict:
            return sent("governance_vote", account, nonce, sig,
                        params={"track": track, "proposal_id": proposal, "vote": "yes"})

        shortest = self.quick_state()
        shortest["constants"] = dict(self.objects["state_lowest"]["constants"])
        start = self.yes("state_shortest", "state", "`state_quick` with the constants of `state_lowest`, each the "
                         "lowest of its range: an epoch of one block, phases and periods of one block, a bond of an "
                         "attestation that is held no block at all, and no bond for a proposal",
                         shortest)
        constants = start["constants"]
        assert constants != self.objects["state_quick"]["constants"] and set(constants.values()) == {0, 1}
        assert [name for name, value in constants.items() if value == 0] == \
            ["attestation_unbonding_blocks", "protocol_bond", "treasury_bond"]
        assert {name: value for name, value in start.items() if name != "constants"} == \
            {name: value for name, value in self.objects["state_quick"].items() if name != "constants"}

        # -- level 1: a bond that returns in the block of its revocation, a delegation that weighs at once
        statement = sent("attest", 300, 0, 50, key=True, amount=1_000, params={
            "schema_id": "kyc.basic", "subject": "subject-1", "claim": {"country": "BE", "level": 2}})
        aid = sch.attestation_id(self.network_id, self.expand(statement)).hex()
        proposal = sent("governance_propose", 100, 0, 53, params={
            "track": "protocol", "payload": {"params": {"treasury_share_ppm": 100_000}}, "salt": 0})
        grant = sent("governance_propose", 356, 0, 54, key=True, params={
            "track": "treasury", "payload": {"recipients": [{"address": f, "amount": 5 * million}], "memo": "a grant"},
            "salt": 0})
        pid = sch.proposal_id(self.network_id, self.expand(proposal)).hex()
        tid = sch.proposal_id(self.network_id, self.expand(grant)).hex()
        one = whole(
            "the block of level 1 on that state. An account attests with a bond and revokes its attestation in the "
            "same block: `attestation_unbonding_blocks` is 0, and step 4 of this very block returns the bond. "
            "Another account delegates: the epoch is one block long, the snapshot is taken again at this level, "
            "and the delegation weighs at once in `consensus_set`, and not in `draw_weights`, since it did not stand "
            "before the block. A validator submits a protocol proposal and an account a treasury "
            "proposal: the bond of each is 0, and nothing leaves their balances but their fees",
            "state_shortest", a,
            [statement, sent("revoke_attestation", 300, 1, 51, params={"attestation_id": aid}),
             sent("delegate_stake", 338, 0, 52, key=True, amount=20 * million, params={"validator": b}),
             proposal, grant],
            name="after_shortest_1")
        assert one["attestations"][aid] == {**one["attestations"][aid], "bond": 0, "issued_at": 1, "revoked_at": 1,
                                            "slashed": False}
        assert held(one, d) == held(start, d) - 2_000
        assert weights(start) == [300 * million, 100 * million, 200 * million]
        assert weights(one) == [300 * million, 120 * million, 200 * million] and drawn(one) == weights(start)
        assert (ours(one)["phase"], ours(one)["bond"], theirs(one)["phase"], theirs(one)["bond"]) == \
            ("submitted", 0, "submitted", 0)
        assert held(one, f) == held(start, f) - 1_000

        # -- level 2: a vote that is not open yet, the end of the delegation
        two = whole(
            "the block of level 2. A validator votes on the protocol proposal, whose phase `submitted` ends at this "
            "level: the vote is not open for the transactions of this block, and this one fails and has paid. The "
            "delegation ends: it unbonds from this level and is released at the next one. After the transactions "
            "both proposals enter their vote, and the snapshot of this level no longer counts the delegation",
            "after_shortest_1", b, [ballot(100, 1, 55, pid), sent("undelegate_stake", 338, 1, 56)],
            name="after_shortest_2", failed=(0,))
        assert two["delegations"] == {} and two["delegation_unbonding"] == [
            {"delegator": e, "validator": b, "amount": 20 * million, "tranches": [{"level": 1, "amount": 20 * million}],
             "unbonding_from": 2, "release_at": 3}]
        assert weights(two) == weights(start) and drawn(two) == weights(one)
        assert held(two, a) == held(one, a) - 1_000
        assert (ours(two)["phase"], ours(two)["exploration_votes"]) == ("exploration", {})
        assert theirs(two)["phase"] == "voting"

        # -- level 3: the one level of each vote, a delegation that returns
        three = whole(
            "the block of level 3, the one level at which each vote is open. Two validators vote yes on both "
            "proposals. The delegation that ended at the level before is released. After the transactions both "
            "votes are counted and pass: the protocol proposal rests, and the payment waits for a guardian",
            "after_shortest_2", c,
            [ballot(100, 2, 57, pid), ballot(102, 0, 58, pid), ballot(100, 3, 59, tid, "treasury"),
             ballot(102, 1, 60, tid, "treasury")],
            name="after_shortest_3")
        assert three["delegation_unbonding"] == [] and held(three, e) == held(two, e) + 20 * million
        assert (ours(three)["phase"], theirs(three)["phase"]) == ("cooldown", "passed")
        assert ours(three)["exploration_votes"] == theirs(three)["votes"] == {a: "yes", c: "yes"}

        # -- level 4: the one level at which the payment can be released, a vote that is kept no block at all
        vote = lambda block_hash, sig: {"kind": "endorse", "level": 3, "round": 0,           # noqa: E731
                                        "block_hash": {"$text": [48, block_hash]}, "validator": b,
                                        "signature": {"$sig": sig}}
        report = lambda nonce, sig: sent("slash_consensus_equivocation", 300, nonce, sig,   # noqa: E731
                                         params={"msg_a": vote("11", 811), "msg_b": vote("22", 812)})
        four = whole(
            "the block of level 4. The vote of the payment ended at level 3, the two other guardians wait "
            "`guardian_delay_blocks`, which is 1, and the payment waits `treasury_release_blocks`, which is 1 too: "
            "this level is the one level at which they can release it. Each sends its first transaction, for a fee "
            "of 0 since it holds nothing: the release of the first is recorded, and the second makes the payment. "
            "Two endorsements of level 3 by one validator are reported: it loses 30,000,000 of its stake, and the "
            "vote is kept. The same report again, in the same block, finds that vote and fails. Step 7 then "
            "forgets the vote, which is `delegation_unbonding_blocks` old, one level: this block records it and "
            "forgets it. The protocol proposal, which rested one level, enters its second vote, and the snapshot "
            "takes the stake the slash left",
            "after_shortest_3", a,
            [sent("release_payment", 371, 0, 61, key=True, fee=0, params={"proposal_id": tid}),
             sent("release_payment", 386, 0, 62, key=True, fee=0, params={"proposal_id": tid}),
             report(2, 63), report(3, 64)],
            name="after_shortest_4", failed=(3,))
        assert (theirs(four)["phase"], theirs(four)["ended_at"], "bond" in theirs(four)) == ("executed", 4, False)
        assert "released_by" not in theirs(four) and held(four, f) == held(three, f) + 5 * million
        assert four["nonces"][second] == four["nonces"][third] == 1 and not {second, third} & set(four["balances"])
        assert [entry["from"] for address in (second, third) for entry in four["keys"][address]] == [4, 4]
        assert [entry["stake"] for entry in four["validators"]] == [300 * million, 70 * million, 200 * million]
        assert weights(four) == [300 * million, 70 * million, 200 * million] and four["consensus_slashes"] == []
        assert drawn(three) == drawn(four) == weights(start)
        assert held(four, d) == held(three, d) - 2_000 + 3 * million and ours(four)["phase"] == "adoption"
        minted = four["total_supply"] - three["total_supply"] + 27 * million
        assert 0 < minted < 30_000 and held(four, treasury) - held(three, treasury) == \
            minted * 50_000 // million - 5 * million

        # -- level 5: the second vote, a payment that leaves the state, an offence that is too old
        five = whole(
            "the block of level 5, the one level of the second vote. Two validators vote yes. The report of level "
            "4 is sent a third time: the vote it would record was forgotten, and the offence, two levels old, is "
            "too old to be punished; it fails and has paid. After the transactions the vote passes: the proposal "
            "is activated and `treasury_share_ppm` takes the value it proposed. The payment made at level 4 "
            "leaves the state",
            "after_shortest_4", b, [ballot(100, 4, 65, pid), ballot(102, 2, 66, pid), report(4, 67)],
            name="after_shortest_5", failed=(2,))
        assert (ours(five)["phase"], ours(five)["ended_at"], "bond" in ours(five)) == ("activated", 5, False)
        assert five["governance"]["treasury"] == [] and held(five, d) == held(four, d) - 1_000
        assert four["parameters"] == start["parameters"]
        assert five["parameters"] == {**start["parameters"], "treasury_share_ppm": 100_000}
        # The reward of this block was shared before the vote was counted, by the share the state had then.
        minted = five["total_supply"] - four["total_supply"]
        assert held(five, treasury) - held(four, treasury) == minted * 50_000 // million

        # -- level 6: the new share of the treasury, a proposal that leaves the state
        six = whole("the block of level 6, an empty one. The reward is shared by the `treasury_share_ppm` that the "
                    "block before activated, and the proposal that ended at level 5 leaves the state: both tracks "
                    "are empty again", "after_shortest_5", c, [], name="after_shortest_6")
        assert six["governance"] == {"protocol": [], "treasury": []}
        assert (six["delegations"], six["delegation_unbonding"], six["consensus_slashes"]) == ({}, [], [])
        minted = six["total_supply"] - five["total_supply"]
        assert held(six, treasury) - held(five, treasury) == minted * 100_000 // million == 2_661
        assert held(six, c) - held(five, c) == minted - 2_661

    # -- chapter 2: what each kind of transaction does (section 9.16) -----------

    def first_transactions(self) -> None:
        """The key a first transaction carries: what the transactions of a
        block do to the key registry, or the rule that makes the block
        invalid. The fillers 300 and 338 are keys whose ECDSA part passes
        the check of the note; the ECDSA parts of -301 and -305 are no
        point of the curve."""
        validator, treasury = self.account(100), self.address(2)
        registry = {validator: [self.key_entry(0, 100)]}
        entry = lambda key, level=7, backup=None: [self.key_entry(level, key, backup)]       # noqa: E731

        def sent(account: int, key: int | None = None, nonce: int = 0, sig: int = 1, kind: str = "transfer",
                 backup: int | None = None, sender: Any = None, **fields: Any) -> dict:
            if kind == "transfer":
                fields = {"recipient": {"$address": 2}, "amount": 1, **fields}
            if key is not None:
                fields.update(self.key_pair(key, backup))
            return self.tx(kind, nonce=nonce, sig=sig, sender=sender or {"$account": account}, **fields)

        def carried(why: str, transactions: list, then: dict | None = None, rule: str = "", at: int | None = None,
                    keys: dict | None = None, level: int = 7) -> None:
            before = {"level": level, "keys": copy(registry if keys is None else keys)}
            for tx in self.expand(transactions):
                sch.check("transaction", tx, self.network_id)
            result = sch.first_keys(self.network_id, self.expand(before), self.expand(transactions))
            record: dict[str, Any] = {"why": why, "before": before, "transactions": transactions}
            if rule:
                assert result == {"valid": False, "rule": rule, "at": at}, (why, result)
                record.update({"rule": rule, "at": at})
            else:
                assert then is not None and result == {"valid": True, "keys": self.expand(then)}, (why, result)
                record["then"] = {"keys": then}
            self.keyed.append(record)

        new, other = self.account(300), self.account(338)
        assert treasury != new
        carried("the first transaction of an account carries its two keys: they are recorded from the level of the "
                "block",
                [sent(300, 300)], {**registry, new: entry(300)})
        carried("its second transaction, in the same block, carries none: it finds the keys the first one recorded",
                [sent(300, 300), sent(300, nonce=1, sig=2)], {**registry, new: entry(300)})
        carried("an account whose key the state holds carries none, and the registry does not change",
                [sent(100, nonce=4)], registry)
        carried("two new accounts in one block, each with its keys, around a transaction of an account that has them",
                [sent(338, 338), sent(100, nonce=4, sig=2), sent(300, 300, sig=3)],
                {**registry, new: entry(300), other: entry(338)})
        carried("any kind of transaction can be the first of its account: here the end of a delegation",
                [sent(300, 300, kind="undelegate_stake")], {**registry, new: entry(300, 9)}, level=9)
        carried("the level from which a key is recorded is the level of the block: the last one there is",
                [sent(300, 300)], {**registry, new: entry(300, INT_MAX)}, level=INT_MAX)
        carried("a registry that holds nothing yet", [sent(300, 300)], {new: entry(300)}, keys={})
        # -- each rule, broken alone
        carried("a sender without a key carries none: the block is invalid",
                [sent(300)], rule="key_missing", at=0)
        carried("the second transaction of the block is the one that carries no key",
                [sent(300, 300), sent(338, sig=2)], rule="key_missing", at=1)
        carried("a new account carries its keys a second time, in the block that recorded them",
                [sent(300, 300), sent(300, 300, nonce=1, sig=2)], rule="key_carried_again", at=1)
        carried("an account whose keys the state holds carries them again",
                [sent(100, 100, nonce=4)], rule="key_carried_again", at=0)
        carried("a new account carries the keys of another one, which pass the check",
                [sent(300, 338)], rule="key_of_another", at=0)
        carried("a new account carries its public key with the backup key of another one: the hash of the two keys "
                "is not the sender",
                [sent(300, 300, backup=338)], rule="key_of_another", at=0)
        carried("a new account carries its backup key with the public key of another one",
                [sent(300, 338, backup=300)], rule="key_of_another", at=0)
        carried("the ECDSA part of the key is no point of the curve",
                [sent(-301, -301)], rule="not_a_key", at=0)
        rotated = {validator: [self.key_entry(0, 100), self.key_entry(5, 338)]}
        carried("the key of a new account was recorded before, for another address, by a rotation: the hash of the "
                "key is the sender, the key passes the check, and the block is invalid",
                [sent(338, 338)], rule="key_known", at=0, keys=rotated)
        carried("the same block on a registry that does not hold that key",
                [sent(338, 338)], {**registry, other: entry(338)})
        mixed = {"$account_of": [338, 300]}
        carried("the public key alone is looked at: an account whose address is the hash of that public key and of "
                "another backup key sends its first transaction, and the block is invalid",
                [sent(338, 338, backup=300, sender=mixed)], rule="key_known", at=0, keys=rotated)
        carried("a backup key is not held to one address: two new accounts with two public keys and the same backup "
                "key, in one block",
                [sent(300, 300), sent(338, 338, backup=300, sender=mixed, sig=2)],
                {**registry, new: entry(300), self.expand(mixed): entry(338, backup=300)})
        # -- several rules broken: the first one, in the order of the list
        carried("an account that has a key carries another one, which is not its own: the rule on a second key "
                "comes first", [sent(100, 338, nonce=4)], rule="key_carried_again", at=0)
        carried("a key that is not that of the sender and passes no check: the hash is looked at first",
                [sent(300, -301)], rule="key_of_another", at=0)
        unchecked = {validator: [self.key_entry(0, 100), self.key_entry(5, -305)]}
        carried("a key that passes no check and that the registry holds for another address: the check comes "
                "first", [sent(-305, -305)], rule="not_a_key", at=0, keys=unchecked)

    def rotations(self) -> None:
        """Rotations in one block: what each one does to the key registry,
        or the rule that makes it fail. Every new key here has an ECDSA
        part that passes the check of the note: a block holds no rotation
        to another kind of key."""
        v, a, b, c = (self.account(n) for n in (100, 300, 338, 356))
        registry = {v: [self.key_entry(0, 100)], a: [self.key_entry(5, 300)],
                    b: [self.key_entry(3, 338), self.key_entry(6, 339)],
                    c: [self.key_entry(2, 356), self.key_entry(7, 357)]}
        rot = lambda account, key, backup=None, nonce=1, sig=1: self.rotation(                 # noqa: E731
            {"$account": account}, nonce, sig, key, backup)
        parts = lambda first, second: {"$key_of_parts": [first, second]}                      # noqa: E731

        def due(key: Any, backup: Any = None, level: int = 8) -> list:
            """The entry a rotation adds: its two keys, with the level after the one of the block."""
            return [{"from": level, "public_key": key if isinstance(key, dict) else {"$key": key},
                     "backup_key": {"$backup": key if backup is None else backup}}]

        def rotated(why: str, transactions: list, did: list, added: dict | None = None, level: int = 7) -> None:
            before = {"level": level, "keys": copy(registry)}
            for tx in self.expand(transactions):
                sch.check("transaction", tx, self.network_id)
            then = {"did": did, "keys": {address: entries + (added or {}).get(address, [])
                                         for address, entries in copy(registry).items()}}
            result = sch.rotate(self.network_id, self.expand(before), self.expand(transactions))
            assert result == self.expand(then), (why, result["did"])
            self.rotated.append({"why": why, "before": before, "transactions": transactions, "then": then})

        rotated("a rotation: the two new keys are recorded for the sender with the level after the one of the block, "
                "and the keys it had stay in the registry", [rot(300, 400)], ["rotated"], {a: due(400)})
        rotated("two addresses rotate in one block, a validator among them: a validator rotates like any account",
                [rot(100, 401), rot(300, 400, sig=2)], ["rotated", "rotated"], {v: due(401), a: due(400)})
        rotated("an address that has rotated before rotates again: the registry keeps every key it has had",
                [rot(338, 402)], ["rotated"], {b: due(402)})
        rotated("an address whose key became current at the level of the block rotates in that block: no key of it "
                "is due at the next level", [rot(356, 403)], ["rotated"], {c: due(403)})
        rotated("the second rotation of an address in one block fails, whatever its keys: the first one that "
                "succeeded is the one that is applied",
                [rot(300, 400), rot(300, 404, nonce=2, sig=2)], ["rotated", "rotated_already"], {a: due(400)})
        rotated("a rotation that fails does not count: its sender sends another one after it, in the same block, "
                "and that one is applied. The first asked for the public key another address has now",
                [rot(300, 339, 400), rot(300, 400, nonce=2, sig=2)], ["key_recorded", "rotated"], {a: due(400)})
        # -- each rule, broken alone
        rotated("a new public key that another address had before, and has replaced since: a public key is recorded "
                "once in the life of a network", [rot(300, 338, 400)], ["key_recorded"])
        rotated("a new public key that is the key of a validator, recorded by the genesis",
                [rot(300, 100, 400)], ["key_recorded"])
        rotated("a new public key that another rotation of this block recorded for its sender, and that is due at "
                "the next level", [rot(338, 402), rot(300, 402, 400, sig=2)], ["rotated", "key_recorded"],
                {b: due(402)})
        rotated("a new key that keeps the ML-DSA part of the key it replaces",
                [rot(300, parts(300, 400), 400)], ["earlier_part"])
        rotated("a new key that keeps the ECDSA part of the key it replaces",
                [rot(300, parts(400, 300), 400)], ["earlier_part"])
        rotated("a new key that takes the ML-DSA part of a key its sender had before, and not of the one it has now",
                [rot(338, parts(338, 402), 402)], ["earlier_part"])
        rotated("a new key made of the ML-DSA part of one earlier key of its sender and of the ECDSA part of "
                "another: no address has had it as a whole",
                [rot(338, parts(338, 339), 402)], ["earlier_part"])
        rotated("a new key that has a part of the key of another address: it is not refused (note, section 6.4). "
                "One takes the ML-DSA part of the key of a validator, and that validator the ECDSA part of the key "
                "of the first",
                [rot(300, parts(100, 400), 400), rot(100, parts(405, 300), 405, sig=2)], ["rotated", "rotated"],
                {a: due(parts(100, 400), 400), v: due(parts(405, 300), 405)})
        rotated("a new backup key that is the one its sender has now", [rot(300, 400, 300)], ["earlier_backup_key"])
        rotated("a new backup key its sender had before, with its first key",
                [rot(338, 402, 338)], ["earlier_backup_key"])
        rotated("a new backup key that another address has: it is not refused (note, section 6.5). Two addresses "
                "take the backup key of a third in one block",
                [rot(300, 400, 100), rot(338, 402, 100, sig=2)], ["rotated", "rotated"],
                {a: due(400, 100), b: due(402, 100)})
        # -- several rules broken: the first one, in the order of the list
        rotated("a rotation to the two keys its sender has now: the public key is the key of an address, which is "
                "named first", [rot(300, 300)], ["key_recorded"])
        rotated("a part of the key it replaces and the backup key it replaces: the part is named first",
                [rot(300, parts(300, 400), 300)], ["earlier_part"])
        rotated("a second rotation of an address in a block, to the keys its first one recorded: the public key is "
                "named first", [rot(300, 400), rot(300, 400, nonce=2, sig=2)], ["rotated", "key_recorded"],
                {a: due(400)})
        rotated("a second rotation of an address in a block, with a backup key it had: the backup key is named "
                "before the rotation that is due",
                [rot(300, 400), rot(300, 404, 300, nonce=2, sig=2)], ["rotated", "earlier_backup_key"], {a: due(400)})
        # -- the last levels
        rotated("a rotation in the block of the level before the last: its keys are current from the last level "
                "there is", [rot(300, 400)], ["rotated"], {a: due(400, level=INT_MAX)}, level=INT_MAX - 1)
        rotated("a rotation in the block of the last level: no level follows it, and it fails",
                [rot(300, 400)], ["level_out_of_range"], level=INT_MAX)

    def moments(self) -> None:
        """The moment of a block: headers two by two, a block and its
        parent, with the constant that sets the least time between them;
        blocks of level 1 on a genesis; and blocks as a node sees them when
        its clock says a given second."""
        top, moment, longest = INT_MAX, 1794000000, ROUND_MAX

        def header(level: int, timestamp: int, parent_hash: Any, sig: int, payload_round: int = 0) -> dict:
            return {"version": 1, "level": level, "payload_round": payload_round, "timestamp": timestamp,
                    "parent_hash": parent_hash, "state_root": {"$text": [48, "5a"]}, **self.roots([]),
                    "proposer": {"$address": 1}, "signature": {"$sig": sig}}

        def record(why: str, fixed: dict, before: dict, child: dict, rule: str | None, **named: Any) -> None:
            """One block and its parent: `fixed` holds the constant, and `before` is the header of the parent."""
            sch.check("header", self.expand(child), self.network_id)
            answer = sch.cadence(fixed, before, self.expand(child))
            assert answer == rule, (why, answer)
            self.paced.append({"why": why, **named, "header": child, **({"rule": rule} if rule else {})})

        def pair(why: str, seconds: int, earlier: int, later: int, rule: str | None = None, level: int = 8,
                 payload_round: int = 0) -> None:
            parent = header(level - 1, earlier, {"$text": [48, "ab"]}, 50)
            sch.check("header", self.expand(parent), self.network_id)
            child = header(level, later, sch.block_hash(self.network_id, self.expand(parent)).hex(), 51, payload_round)
            constants = {"min_block_seconds": seconds}
            record(why, constants, self.expand(parent), child, rule, constants=constants, parent=parent)

        def first(why: str, genesis: str, later: int, rule: str | None = None) -> None:
            value = self.objects[genesis]
            child = header(1, later, sch.first_block_hash(value).hex(), 52)
            record(why, value["state"]["constants"], sch.first_header(value), child, rule, genesis=genesis)

        pair("a block one second after its parent, on a network whose `min_block_seconds` is 1: the least there is",
             1, moment, moment + 1)
        pair("a block dated at the very second of its parent", 1, moment, moment, "too_soon")
        pair("a block dated one second before its parent", 1, moment, moment - 1, "too_soon")
        pair("a block dated an hour after its parent: the rule sets no longest time", 1, moment, moment + 3600)
        pair("a block first proposed at round 3 and dated at the second of its parent: the round is not read, and "
             "the block is invalid", 1, moment, moment, "too_soon", payload_round=3)
        pair("a network whose `min_block_seconds` is 5: a block 5 seconds after its parent", 5, moment, moment + 5)
        pair("on that network, a block 6 seconds after its parent", 5, moment, moment + 6)
        pair("on that network, a block 4 seconds after its parent", 5, moment, moment + 4, "too_soon")
        pair("on that network, a block one second after its parent, which a network whose constant is 1 would keep",
             5, moment, moment + 1, "too_soon")
        pair("the highest `min_block_seconds` there is: a block 2^32 - 1 seconds after its parent",
             longest, moment, moment + longest)
        pair("on that network, a block one second earlier", longest, moment, moment + longest - 1, "too_soon")
        pair("a parent dated at the first second there is, and its block one second later", 1, 0, 1)
        pair("a block dated at the last second there is, one second after its parent", 1, top - 1, top)
        pair("a parent dated at the last second there is: no block follows it, and the sum that says so is beyond "
             "64 bits with a sign", 1, top, top, "too_soon")
        pair("a parent so late that no block can follow it by `min_block_seconds`: 10 seconds are left before the "
             "last one, and the constant is 2^32 - 1", longest, top - 10, top, "too_soon")
        pair("the block of the last level there is, one second after its parent", 1, moment, moment + 1, level=top)
        start = self.objects["genesis"]["timestamp"]
        assert start == moment and self.objects["genesis"]["state"]["constants"]["min_block_seconds"] == 1
        first("the block of level 1, one second after the moment of its genesis: its parent is the block of level 0, "
              "which a node computes from the genesis, and the constant is that of the first state",
              "genesis", start + 1)
        first("the block of level 1 dated at the moment of its genesis", "genesis", start, "too_soon")
        first("the block of level 1 dated one second before its genesis", "genesis", start - 1, "too_soon")
        first("a genesis at the first second there is, whose first state has the lowest value of every constant: "
              "the block of level 1 is dated one second later", "genesis_earliest", 1)
        first("a genesis at the last second there is: no block of level 1 can be dated after it",
              "genesis_1024_validators", top, "too_soon")

        lateness = CONSTANTS_OF_THE_VECTORS["behind_seconds"]

        def clock(why: str, name: str, at: int, is_ahead: bool, is_behind: bool,
                  behind_seconds: int = lateness) -> None:
            dated, constants = self.objects[name]["timestamp"], {"behind_seconds": behind_seconds}
            assert sch.ahead(self.objects[name], at) is is_ahead is (dated - at > sch.CLOCK_SECONDS), why
            assert sch.behind(constants, self.objects[name], at) is is_behind is (at - dated > behind_seconds), why
            self.clocked.append({"why": why, "header": {"$ref": name}, "clock": at, "constants": constants,
                                 "ahead": is_ahead, "behind": is_behind})

        assert self.objects["header"]["timestamp"] == moment and lateness == 30
        clock("a block dated at the second the clock of the node says", "header", moment, False, False)
        clock("a block dated 10 seconds ahead of the clock: the node applies it", "header", moment - 10, False, False)
        clock("a block dated 11 seconds ahead of the clock: the node does not apply it, and a validator does not "
              "vote for it", "header", moment - 11, True, False)
        clock("a block dated an hour ahead of the clock", "header", moment - 3600, True, False)
        clock("a block dated one second behind the clock", "header", moment + 1, False, False)
        clock("a block dated 30 seconds behind the clock: a validator votes for it as the block of a first proposal",
              "header", moment + 30, False, False)
        clock("a block dated 31 seconds behind the clock: the node applies it, and a validator does not vote for it "
              "as the block of a first proposal", "header", moment + 31, False, True)
        clock("a block of an hour ago, as a node that catches up sees it: it applies it", "header", moment + 3600,
              False, True)
        clock("a clock that was never set, and says the first second there is", "header", 0, True, False)
        clock("a block dated at the first second there is, on a clock that says the same", "header_lowest", 0, False,
              False)
        clock("the same block on a clock that says the last second there is: that second plus 10 is beyond 64 bits "
              "with a sign, and the block is far behind", "header_lowest", top, False, True)
        clock("a block dated at the last second there is, on a clock that says the same", "header_highest", top, False,
              False)
        clock("the same block, 10 seconds ahead of the clock", "header_highest", top - 10, False, False)
        clock("the same block, 11 seconds ahead of the clock", "header_highest", top - 11, True, False)
        clock("a network whose `behind_seconds` is 1: a block dated one second behind the clock is voted for",
              "header", moment + 1, False, False, 1)
        clock("the same network, a block dated two seconds behind the clock", "header", moment + 2, False, True, 1)
        clock("a network whose `behind_seconds` is the highest there is: a block of a year ago is voted for", "header",
              moment + 31_536_000, False, False, sch.ROUND_MAX)
        clock("the same network, a block dated at the first second there is, on a clock that says the last one",
              "header_lowest", top, False, True, sch.ROUND_MAX)

    def delegations(self) -> None:
        """Delegations and their ends in one block. Addresses are short
        names: the rules only compare them."""
        held = {"validator": "v", "amount": 700, "tranches": [{"level": 60, "amount": 300},
                                                                {"level": 90, "amount": 400}]}

        def tables(**changes: Any) -> dict:
            base = {"balances": {"d1": 1000, "d2": 50, "v": 5, "w": 2000},
                    "validators": [{"address": "v", "stake": 1000}, {"address": "w", "stake": 3}],
                    "consensus_set": [{"address": "v", "stake": 1700}, {"address": "w", "stake": 3}],
                    "delegations": {"d3": held}, "delegation_unbonding": []}
            return copy({**base, **changes})

        def stake(why: str, operations: list, did: list, after: dict | None = None, level: int = 1000,
                  period: int = 300, **before: Any) -> None:
            start = {"level": level, "delegation_unbonding_blocks": period, **tables(**before)}
            result = sch.delegate(start, operations)
            expected = {**tables(**before), **copy(after or {})}
            assert result == {"did": did, **expected}, (why, result)
            assert all(outcome in sch.DELEGATING_RULES for outcome in did) <= (after is None), why
            self.staked.append({"why": why, "before": start, "operations": operations, "then": result})

        to = lambda sender, amount, validator="v": {"sender": sender, "kind": "delegate_stake",   # noqa: E731
                                                    "amount": amount, "params": {"validator": validator}}
        end = lambda sender: {"sender": sender, "kind": "undelegate_stake"}                 # noqa: E731
        one = lambda amount, level=1000: {"validator": "v", "amount": amount,              # noqa: E731
                                          "tranches": [{"level": level, "amount": amount}]}
        gone = lambda delegator, level=1000, period=300, **more: {                          # noqa: E731
            "delegator": delegator, **{**held, **more}, "unbonding_from": level, "release_at": level + period}

        stake("a first delegation: the amount leaves the balance, the delegation has one tranche of the level of "
              "the block, and the weight of the validator does not move",
              [to("d1", 400)], ["delegated"],
              {"balances": {"d1": 600, "d2": 50, "v": 5, "w": 2000}, "delegations": {"d3": held, "d1": one(400)}})
        stake("the same sender delegates twice in the block: one tranche, of the two amounts",
              [to("d1", 400), to("d1", 100)], ["delegated", "delegated"],
              {"balances": {"d1": 500, "d2": 50, "v": 5, "w": 2000}, "delegations": {"d3": held, "d1": one(500)}})
        stake("a delegator adds to its delegation at a later level: one tranche more",
              [to("d1", 250)], ["delegated"],
              {"balances": {"d1": 750, "d2": 50, "v": 5, "w": 2000},
               "delegations": {"d1": {"validator": "v", "amount": 650, "tranches": [
                   {"level": 999, "amount": 400}, {"level": 1000, "amount": 250}]}}},
              delegations={"d1": one(400, 999)})
        stake("all that the sender holds: it leaves `balances`",
              [to("d2", 50)], ["delegated"],
              {"balances": {"d1": 1000, "v": 5, "w": 2000}, "delegations": {"d3": held, "d2": one(50)}})
        stake("one mukrn more than the sender holds", [to("d2", 51)], ["stake_not_held"])
        stake("a validator delegates to another validator",
              [to("w", 2000)], ["delegated"],
              {"balances": {"d1": 1000, "d2": 50, "v": 5}, "delegations": {"d3": held, "w": one(2000)}})
        stake("a validator delegates to itself", [to("v", 5)], ["own_validator"])
        stake("an address that is no validator: a delegator, and an address the state does not know",
              [to("d1", 400, "d3"), to("d1", 400, "nobody")], ["no_such_validator", "no_such_validator"])
        stake("a delegator of one validator delegates to another: it ends its first delegation before",
              [to("d3", 1, "w")], ["other_validator"], balances={"d3": 9, "v": 5})
        stake("it ends it, and delegates to the other validator in the same block: the first delegation is "
              "unbonding, and the weight of its validator came down at once",
              [end("d3"), to("d3", 1, "w")], ["ended", "delegated"],
              {"balances": {"d3": 8, "v": 5},
               "consensus_set": [{"address": "v", "stake": 1000}, {"address": "w", "stake": 3}],
               "delegations": {"d3": {"validator": "w", "amount": 1, "tranches": [{"level": 1000, "amount": 1}]}},
               "delegation_unbonding": [gone("d3")]}, balances={"d3": 9, "v": 5})
        stake("the same two transactions in the other order: the delegation fails, then the end succeeds",
              [to("d3", 1, "w"), end("d3")], ["other_validator", "ended"],
              {"consensus_set": [{"address": "v", "stake": 1000}, {"address": "w", "stake": 3}],
               "delegations": {}, "delegation_unbonding": [gone("d3")]}, balances={"d3": 9, "v": 5})
        stake("the end of a delegation: it leaves `delegations` and enters the end of `delegation_unbonding` with "
              "its tranches, and the weight of its validator becomes its stake plus what is still delegated to it",
              [end("d3")], ["ended"],
              {"consensus_set": [{"address": "v", "stake": 1300}, {"address": "w", "stake": 3}],
               "delegations": {"d4": one(300, 70)},
               "delegation_unbonding": [gone("d0", 950, amount=5, tranches=[{"level": 10, "amount": 5}]), gone("d3")]},
              delegations={"d3": held, "d4": one(300, 70)},
              delegation_unbonding=[gone("d0", 950, amount=5, tranches=[{"level": 10, "amount": 5}])],
              consensus_set=[{"address": "v", "stake": 2000}, {"address": "w", "stake": 3}])
        stake("a weight that was already below does not move: the delegation that ends was bonded after the "
              "snapshot", [end("d3")], ["ended"],
              {"delegations": {}, "delegation_unbonding": [gone("d3")]},
              consensus_set=[{"address": "v", "stake": 1000}, {"address": "w", "stake": 3}])
        stake("a weight that is below what still backs the validator stays where it is: another delegation, bonded "
              "after the snapshot too, does not enter the weight when the first one ends",
              [end("d3")], ["ended"],
              {"delegations": {"d4": one(300, 990)}, "delegation_unbonding": [gone("d3")]},
              delegations={"d3": held, "d4": one(300, 990)},
              consensus_set=[{"address": "v", "stake": 1000}, {"address": "w", "stake": 3}])
        stake("a delegation that was made in the block ends in the block",
              [to("d1", 400), end("d1")], ["delegated", "ended"],
              {"balances": {"d1": 600, "d2": 50, "v": 5, "w": 2000},
               "delegation_unbonding": [{"delegator": "d1", **one(400), "unbonding_from": 1000, "release_at": 1300}]})
        stake("a sender without a delegation ends nothing: one that never delegated, and one whose delegation is "
              "unbonding already", [end("d1"), end("d0")], ["no_delegation", "no_delegation"],
              delegation_unbonding=[gone("d0", 950)])
        stake("the end of a delegation twice in a block: the second one finds none",
              [end("d3"), end("d3")], ["ended", "no_delegation"],
              {"consensus_set": [{"address": "v", "stake": 1000}, {"address": "w", "stake": 3}],
               "delegations": {}, "delegation_unbonding": [gone("d3")]})
        stake("a delegator delegates again to the same validator while an older delegation of its own unbonds",
              [to("d0", 7)], ["delegated"],
              {"balances": {"d0": 3}, "delegations": {"d3": held, "d0": one(7)}},
              balances={"d0": 10}, delegation_unbonding=[gone("d0", 950)])
        top = INT_MAX
        stake("a delegation that ends at the last level at which it can still be released",
              [end("d3")], ["ended"],
              {"consensus_set": [{"address": "v", "stake": 1000}, {"address": "w", "stake": 3}],
               "delegations": {}, "delegation_unbonding": [gone("d3", top - 300)]}, level=top - 300)
        stake("one level later: the level of its release would be above 2^63 - 1, and the end fails",
              [end("d3")], ["release_out_of_range"], level=top - 299)
        # -- several rules broken: the first one, in the order of the list
        stake("an unknown validator and an amount the sender does not hold: the validator is looked at first",
              [to("d2", 51, "nobody")], ["no_such_validator"])
        stake("a validator that delegates to itself more than it holds, while it has a delegation to another",
              [to("v", 6)], ["own_validator"], delegations={"v": {**held, "validator": "w"}})
        stake("a delegator of another validator that does not hold the amount: the other delegation comes first",
              [to("d3", 10, "w")], ["other_validator"], balances={"d3": 9, "v": 5})
        stake("a sender without a delegation at one of the last levels: the delegation is looked at first",
              [end("d1")], ["no_delegation"], level=top)

    def proposals(self) -> None:
        """Proposals and votes in one block. Addresses and the identifiers
        of the proposals a state already holds are short names: the rules
        only compare them. The identifier of a proposal that is submitted is
        computed, from its submitter, its payload and its salt."""
        bond = {"protocol": 100, "treasury": 10}

        def waiting(pair: str, track: str = "protocol", phase: str = "exploration", **more: Any) -> dict:
            votes = {"exploration_votes": {}, "adoption_votes": {}, "double_votes": []} if track == "protocol" \
                else {"votes": {}}
            payload = {"params": {"fee_floor_base": 0}} if track == "protocol" \
                else {"recipients": [{"address": "r", "amount": 5}]}
            proposal = {"proposal_id": pair, "submitter": "v", "payload": payload, "submitted_at": 900,
                        "phase": phase, **votes, **more}
            if phase in sch.OVER[track]:
                proposal["ended_at"] = 990
            else:
                proposal["bond"] = bond[track]
            return proposal

        def tables(**changes: Any) -> dict:
            base = {"balances": {"v": 250, "w": 100, "x": 10, "y": 9},
                    "validators": [{"address": "v", "stake": 1000}, {"address": "w", "stake": 3}],
                    "governance": {"protocol": [waiting("p1")], "treasury": [waiting("t1", "treasury", "voting")]}}
            return copy({**base, **changes})

        def govern(why: str, operations: list, did: list, after: dict | None = None, level: int = 1000,
                   **before: Any) -> dict:
            start = {"level": level, "protocol_bond": bond["protocol"], "treasury_bond": bond["treasury"],
                     **tables(**before)}
            result = sch.govern(self.network_id, start, operations)
            expected = {name: value for name, value in {**tables(**before), **copy(after or {})}.items()
                        if name != "validators"}
            assert result == {"did": did, **expected}, (why, result)
            assert all(outcome in sch.PROPOSING_RULES for outcome in did) <= (after is None), why
            self.governed.append({"why": why, "before": start, "operations": operations, "then": result})
            return result

        def propose(sender: str, track: str = "protocol", salt: int = 0, **payload: Any) -> dict:
            if not payload:
                payload = {"params": {"treasury_share_ppm": 40_000}} if track == "protocol" \
                    else {"recipients": [{"address": "r", "amount": 1_000_000}], "memo": "a grant"}
            return {"sender": sender, "kind": "governance_propose",
                    "params": {"track": track, "payload": payload, "salt": salt}}

        def identifier(operation: dict) -> str:
            return ref.H("kern.gov.id", self.network_id, ref.canonical_json({
                "submitter": operation["sender"], "payload": operation["params"]["payload"],
                "salt": operation["params"]["salt"]})).hex()

        def submitted(operation: dict, level: int = 1000) -> dict:
            track = operation["params"]["track"]
            votes = {"exploration_votes": {}, "adoption_votes": {}, "double_votes": []} if track == "protocol" \
                else {"votes": {}}
            return {"proposal_id": identifier(operation), "submitter": operation["sender"],
                    "payload": operation["params"]["payload"], "submitted_at": level, "phase": "submitted",
                    **votes, "bond": bond[track]}

        vote = lambda sender, ballot, pair="p1", track="protocol": {                        # noqa: E731
            "sender": sender, "kind": "governance_vote",
            "params": {"track": track, "proposal_id": pair, "vote": ballot}}
        first, voting = waiting("p1"), waiting("t1", "treasury", "voting")
        both = lambda protocol=None, treasury=None: {                                       # noqa: E731
            "protocol": [first] if protocol is None else protocol, "treasury": [voting] if treasury is None else treasury}

        # -- proposals
        ours = propose("v")
        govern("a validator submits a protocol proposal: its bond leaves its balance, and the proposal enters the "
               "end of the list of its track, in the phase `submitted`, without a vote",
               [ours], ["submitted"],
               {"balances": {"v": 150, "w": 100, "x": 10, "y": 9}, "governance": both([first, submitted(ours)])})
        theirs = propose("x", "treasury")
        govern("an account that is no validator submits a treasury proposal, with all that it holds as its bond: "
               "it leaves `balances`. The proposal asks for more than any treasury of these vectors holds, and "
               "nothing here reads what the treasury holds: that is looked at when a guardian releases the payment",
               [theirs], ["submitted"],
               {"balances": {"v": 250, "w": 100, "y": 9}, "governance": both(None, [voting, submitted(theirs)])})
        govern("an account that is no validator submits a protocol proposal, and holds its bond",
               [propose("x")], ["not_by_a_validator"], balances={"v": 250, "w": 100, "x": 100, "y": 9})
        again = propose("v", salt=1)
        govern("the same proposal twice in a block: the second one has the identifier of the first. With another "
               "`salt` it is another proposal",
               [ours, ours, again], ["submitted", "known_proposal", "submitted"],
               {"balances": {"v": 50, "w": 100, "x": 10, "y": 9},
                "governance": both([first, submitted(ours), submitted(again)])})
        over = {**waiting(identifier(ours), "protocol", "rejected"), "payload": ours["params"]["payload"]}
        govern("a proposal that is over and still in the state has that identifier: the proposal fails",
               [ours], ["known_proposal"], governance=both([over]))
        crossed = propose("v", params={"i_min_ppm": 60_001, "i_max_ppm": 60_000})
        govern("`params` that hold an `i_min_ppm` above their `i_max_ppm`", [crossed], ["crossed_rates"])
        equal = propose("v", params={"i_min_ppm": 60_000, "i_max_ppm": 60_000})
        alone = propose("v", params={"i_min_ppm": 1_000_000})
        govern("two equal rates, and an `i_min_ppm` alone, at the top of its range: both are submitted. What the "
               "second one would leave is judged when its vote ends",
               [equal, alone], ["submitted", "submitted"],
               {"balances": {"v": 50, "w": 100, "x": 10, "y": 9},
                "governance": both([first, submitted(equal), submitted(alone)])})
        most = sch.FEE_FLOOR_CAP // sch.LIMITS["transaction_bytes"]
        rest = sch.FEE_FLOOR_CAP - most * sch.LIMITS["transaction_bytes"]
        govern("`params` whose part per byte of the fee floor alone puts the floor of the largest transaction above "
               "100 KRN, and `params` whose base alone does", [propose("v", params={"fee_floor_per_byte": most + 1}),
                                                               propose("v", params={"fee_floor_base": 10**8 + 1})],
               ["floor_above_its_cap", "floor_above_its_cap"])
        govern("`params` that hold both values of the floor, one mukrn above the cap for the largest transaction",
               [propose("v", params={"fee_floor_base": rest + 1, "fee_floor_per_byte": most})],
               ["floor_above_its_cap"])
        exact = propose("v", params={"fee_floor_base": rest, "fee_floor_per_byte": most})
        per_byte = propose("v", params={"fee_floor_per_byte": most})
        govern("`params` that hold both values of the floor, at the cap for the largest transaction, and a part per "
               "byte alone, at the most the cap lets: both are submitted. What the second one would leave with the "
               "base of the state is judged when its vote ends",
               [exact, per_byte], ["submitted", "submitted"],
               {"balances": {"v": 50, "w": 100, "x": 10, "y": 9},
                "governance": both([first, submitted(exact), submitted(per_byte)])})
        govern("crossed rates and a floor above its cap in one proposal: the rates come first",
               [propose("v", params={"i_min_ppm": 60_001, "i_max_ppm": 60_000, "fee_floor_per_byte": most + 1})],
               ["crossed_rates"])
        govern("a sender that holds one mukrn less than the bond of its track",
               [propose("y", "treasury")], ["bond_not_held"])
        swap = propose("w", swap="state_root_function", to="trie")
        govern("a validator that holds exactly the bond of the protocol track",
               [swap], ["submitted"],
               {"balances": {"v": 250, "x": 10, "y": 9}, "governance": both([first, submitted(swap)])})
        govern("a proposal and, in the same block, a vote on it: its vote is not open",
               [ours, vote("v", "yes", identifier(ours))], ["submitted", "vote_not_open"],
               {"balances": {"v": 150, "w": 100, "x": 10, "y": 9}, "governance": both([first, submitted(ours)])})
        # -- votes of the protocol track
        govern("the first vote of a validator in a phase is recorded",
               [vote("v", "yes")], ["voted"], {"governance": both([{**first, "exploration_votes": {"v": "yes"}}])})
        doubled = {**first, "exploration_votes": {"v": "yes"},
                   "double_votes": [{"voter": "v", "phase": "exploration", "level": 1000, "punished": False}]}
        govern("the same vote again changes nothing; another vote does not replace the first, and is recorded as a "
               "double vote, of the level of the block; a third one changes nothing more",
               [vote("v", "yes"), vote("v", "yes"), vote("v", "no"), vote("v", "abstain")],
               ["voted", "voted", "voted", "voted"], {"governance": both([doubled])})
        govern("the same vote twice, and nothing else: no double vote",
               [vote("w", "no"), vote("w", "no")], ["voted", "voted"],
               {"governance": both([{**first, "exploration_votes": {"w": "no"}}])})
        punished = {**first, "exploration_votes": {"v": "yes", "w": "no"},
                    "double_votes": [{"voter": "v", "phase": "exploration", "level": 960, "punished": True}]}
        govern("a validator whose double vote of this phase was punished votes another way again: no second "
               "double vote. Another validator votes two ways: its double vote comes after the first",
               [vote("v", "no"), vote("w", "yes")], ["voted", "voted"],
               {"governance": both([{**punished, "double_votes": punished["double_votes"] + [
                   {"voter": "w", "phase": "exploration", "level": 1000, "punished": False}]}])},
               governance=both([punished]))
        second = {**waiting("p1", phase="adoption"), "exploration_votes": {"v": "yes"},
                  "double_votes": [{"voter": "v", "phase": "exploration", "level": 960, "punished": False}]}
        govern("the second vote of a proposal is another phase: a validator that voted two ways in the first one "
               "votes, and votes two ways again",
               [vote("v", "no"), vote("v", "yes")], ["voted", "voted"],
               {"governance": both([{**second, "adoption_votes": {"v": "no"}, "double_votes": second[
                   "double_votes"] + [{"voter": "v", "phase": "adoption", "level": 1000, "punished": False}]}])},
               governance=both([second]))
        # -- votes of the treasury track
        govern("on the treasury track a vote is recorded, and the last vote of a validator replaces its first: no "
               "double vote",
               [vote("v", "yes", "t1", "treasury"), vote("w", "abstain", "t1", "treasury"),
                vote("v", "no", "t1", "treasury")], ["voted", "voted", "voted"],
               {"governance": both(None, [{**voting, "votes": {"v": "no", "w": "abstain"}}])})
        # -- what makes a vote fail
        govern("an account that is no validator votes", [vote("x", "yes")], ["voter_not_a_validator"])
        govern("a vote names a proposal the state does not hold, or one of the other track",
               [vote("v", "yes", "p9"), vote("v", "yes", "t1"), vote("v", "yes", "p1", "treasury")],
               ["unknown_proposal", "unknown_proposal", "unknown_proposal"])
        closed = [waiting("p2", phase="submitted"), waiting("p3", phase="cooldown"),
                  waiting("p4", phase="activated"), waiting("p5", phase="rejected")]
        govern("a protocol proposal that waits, rests or is over: no vote is open",
               [vote("v", "yes", pair) for pair in ("p2", "p3", "p4", "p5")], ["vote_not_open"] * 4,
               governance=both(closed))
        shut = [waiting("t2", "treasury", "submitted"), waiting("t3", "treasury", "passed"),
                waiting("t4", "treasury", "executed"), waiting("t5", "treasury", "rejected")]
        govern("a treasury proposal that waits for its vote or for a guardian, or is over: no vote is open",
               [vote("v", "no", pair, "treasury") for pair in ("t2", "t3", "t4", "t5")], ["vote_not_open"] * 4,
               governance=both(None, shut))
        # -- several rules broken: the first one, in the order of the list
        govern("a proposal of the protocol track by an account that is no validator and does not hold the bond: "
               "the sender is looked at first", [propose("y")], ["not_by_a_validator"])
        known = propose("y", "treasury")
        govern("a proposal the state holds, by a sender that does not hold the bond: the identifier comes first",
               [known], ["known_proposal"],
               governance=both(None, [{**waiting(identifier(known), "treasury", "voting"),
                                       "payload": known["params"]["payload"]}]))
        govern("crossed rates by a validator that does not hold the bond: the rates come first",
               [{**crossed, "sender": "w"}, propose("w", params={"i_max_ppm": 0})],
               ["crossed_rates", "bond_not_held"], balances={"v": 250, "w": 99})
        govern("an account that is no validator votes on a proposal the state does not hold: the sender is looked "
               "at first; a validator votes on one whose vote is not open",
               [vote("x", "yes", "p9"), vote("w", "yes", "p2")], ["voter_not_a_validator", "vote_not_open"],
               governance=both(closed))

    def attestations(self) -> None:
        """Attestations and their revocations in one block. Addresses are
        short names, and so are the identifiers of the attestations a state
        already holds. The identifier of an attestation that is recorded is
        computed, from its issuer, what it states and the nonce of its
        transaction."""
        def standing(issuer: str = "i", **more: Any) -> dict:
            return {"issuer": issuer, "schema_id": "kyc.basic", "subject": "subject-1", "claim": {"level": 2},
                    "bond": 40, "issued_at": 900, "slashed": False, **more}

        def tables(**changes: Any) -> dict:
            base = {"balances": {"i": 100, "j": 7},
                    "attestations": {"a1": standing(), "a2": standing(revoked_at=950),
                                     "a3": standing(bond=0, slashed=True), "a4": standing("j", bond=0)}}
            return copy({**base, **changes})

        def attest(why: str, operations: list, did: list, after: dict | None = None, level: int = 1000,
                   **before: Any) -> None:
            start = {"level": level, **tables(**before)}
            result = sch.attest(self.network_id, start, operations)
            expected = {**tables(**before), **copy(after or {})}
            assert result == {"did": did, **expected}, (why, result)
            assert all(outcome in sch.ATTESTING_RULES for outcome in did) <= (after is None), why
            self.attested.append({"why": why, "before": start, "operations": operations, "then": result})

        def states(sender: str, nonce: int, amount: int, subject: str = "subject-2", **claim: Any) -> dict:
            return {"sender": sender, "kind": "attest", "nonce": nonce, "amount": amount,
                    "params": {"schema_id": "kyc.basic", "subject": subject, "claim": claim}}

        def identifier(operation: dict) -> str:
            params = operation["params"]
            return ref.H("kern.attestation.id", self.network_id, ref.canonical_json({
                "issuer": operation["sender"], "schema_id": params["schema_id"], "subject": params["subject"],
                "claim": params["claim"], "attest_nonce": operation["nonce"]})).hex()

        def recorded(operation: dict, level: int = 1000, **more: Any) -> dict:
            params = operation["params"]
            return {"issuer": operation["sender"], "schema_id": params["schema_id"], "subject": params["subject"],
                    "claim": params["claim"], "bond": operation["amount"], "issued_at": level, "slashed": False,
                    **more}

        revoke = lambda sender, name: {"sender": sender, "kind": "revoke_attestation",      # noqa: E731
                                       "params": {"attestation_id": name}}
        kept = tables()["attestations"]
        one = states("i", 4, 60, country="BE", level=2)
        attest("an attestation with a bond: the bond leaves the balance of its issuer, and the attestation is "
               "recorded under its identifier, from the level of the block",
               [one], ["attested"],
               {"balances": {"i": 40, "j": 7}, "attestations": {**kept, identifier(one): recorded(one)}})
        free, whole = states("j", 0, 0), states("j", 1, 7)
        attest("an attestation without a bond, then one that bonds all its issuer holds: the issuer leaves "
               "`balances`. The two state the same thing under two nonces, and are two attestations",
               [free, whole], ["attested", "attested"],
               {"balances": {"i": 100},
                "attestations": {**kept, identifier(free): recorded(free), identifier(whole): recorded(whole)}})
        assert identifier(free) != identifier(whole) and free["params"] == whole["params"]
        attest("a bond of one mukrn more than the issuer holds", [states("j", 0, 8)], ["amount_not_held"])
        attest("the issuer of an attestation revokes it: `revoked_at` is the level of the block, and the bond stays "
               "held", [revoke("i", "a1")], ["revoked"],
               {"attestations": {**kept, "a1": standing(revoked_at=1000)}})
        attest("an attestation is recorded and revoked in one block: it was issued and revoked at the same level",
               [one, revoke("i", identifier(one))], ["attested", "revoked"],
               {"balances": {"i": 40, "j": 7},
                "attestations": {**kept, identifier(one): recorded(one, revoked_at=1000)}})
        attest("a revocation names an attestation the state does not hold", [revoke("i", "a9")], ["unknown_attestation"])
        attest("an account revokes the attestation of another", [revoke("j", "a1")], ["not_the_issuer"])
        attest("an attestation is revoked twice: once before the block, once in it",
               [revoke("i", "a2"), revoke("i", "a1"), revoke("i", "a1")],
               ["revoked_already", "revoked", "revoked_already"],
               {"attestations": {**kept, "a1": standing(revoked_at=1000)}})
        attest("the issuer of an attestation that was slashed revokes it", [revoke("i", "a3")], ["slashed_attestation"])
        # -- several rules broken: the first one, in the order of the list
        attest("an account revokes an attestation of another that is revoked already: the issuer is looked at "
               "first", [revoke("j", "a2")], ["not_the_issuer"])
        attest("an attestation that was revoked, then slashed: the revocation is looked at first",
               [revoke("i", "a5")], ["revoked_already"],
               attestations={**kept, "a5": standing(bond=0, revoked_at=950, slashed=True)})

    def contracts(self) -> None:
        """Originations and calls in one block. These are whole
        transactions, on real addresses: the address of a contract comes
        from the identifier of its origination, and a value of the type
        `address` is an address of the network. What the language says is
        written here by hand, answer by answer, and the test of the
        repository asks the interpreter of the node the same questions."""
        a, b = self.account(110), self.account(120)
        fields = {"count": "int", "owner": "address", "label": "string", "open": "bool"}
        held = {a: 1000, b: 50}

        def originate(sender: int, nonce: int, code: str, **named: Any) -> dict:
            return self.tx("originate", nonce=nonce, sig=nonce, sender={"$account": sender}, code=code,
                           initial_storage=named)

        def call(sender: int, nonce: int, contract: Any, entry: str, amount: int = 0, **params: Any) -> dict:
            return self.tx("call", nonce=nonce, sig=nonce, sender={"$account": sender}, recipient=contract,
                           amount=amount, entry=entry, params=params)

        def at(tx: dict) -> str:
            return ref.contract_address(self.network_id, sch.transaction_id(self.network_id, self.expand(tx)))

        def run(why: str, transactions: list, answers: dict, did: list, balances: dict | None = None,
                contracts: dict | None = None, then: dict | None = None, bound: int = 1_073_741_824) -> dict:
            tables = {"balances": copy(held if balances is None else balances), "contracts": copy(contracts or {})}
            before = {**tables, "contract_bytes_per_block": bound}
            sent = self.expand(transactions)
            for tx in sent:
                sch.check("transaction", tx, self.network_id)
            dictated = Dictated(answers)
            result = sch.contract(self.network_id, before, sent, dictated)
            expected = {"did": did, **tables, **copy(then or {})}
            assert result == expected, (why, result)
            assert all(outcome in sch.CONTRACT_RULES for outcome in did) <= (then is None), why
            assert sch.contract(self.network_id, before, sent, sch.Said(dictated.language)) == result, why
            self.contracted.append({"why": why, "before": before, "transactions": transactions,
                                    "language": dictated.language, "then": result})
            return result

        accepted = {"declares": fields, "holds": True}
        full = {"count": 7, "owner": a, "label": "first", "open": True}

        # -- originations
        first = originate(110, 3, COUNTER, count=7, owner={"$account": 110}, label="first", open=True)
        run("an origination that names every field of its code: the contract is recorded at the address made from "
            "the identifier of the transaction, with its code and its first storage",
            [first], {0: accepted}, ["originated"],
            then={"contracts": {at(first): {"code": COUNTER, "storage": full}}})
        bare = originate(110, 3, COUNTER, owner={"$account": 120})
        run("an origination that names only its field of the type `address`: the other fields take 0, the empty "
            "text and `false`",
            [bare], {0: accepted}, ["originated"],
            then={"contracts": {at(bare): {"code": COUNTER,
                                           "storage": {"count": 0, "owner": b, "label": "", "open": False}}}})
        funded = originate(120, 0, FUNDED)
        run("an invariant that reads `balance`, on an address that holds nothing: the origination fails",
            [funded], {0: {"declares": {"n": "int"}, "holds": False}}, ["invariant_refused"])
        run("the same origination once its address holds 5 mukrn: the invariants are given what the address holds, "
            "and it keeps it",
            [funded], {0: {"declares": {"n": "int"}, "holds": True}}, ["originated"],
            balances={**held, at(funded): 5}, then={"contracts": {at(funded): {"code": FUNDED, "storage": {"n": 0}}}})
        mine, theirs = originate(110, 4, MINE, owner={"$account": 110}), originate(110, 5, MINE, owner={"$account": 120})
        run("an invariant that reads `sender`: the invariants of an origination are given the sender of the "
            "transaction. The first origination names its sender, the second names another account",
            [mine, theirs], {0: {"declares": {"owner": "address"}, "holds": True},
                             1: {"declares": {"owner": "address"}, "holds": False}},
            ["originated", "invariant_refused"],
            then={"contracts": {at(mine): {"code": MINE, "storage": {"owner": a}}}})
        run("a code that does not read, a code whose types are wrong, and a code with a statement 65 levels deep: "
            "the language refuses each, and says nothing of its fields",
            [originate(110, 3, UNREADABLE), originate(110, 4, MISTYPED), originate(110, 5, DEEP)],
            {0: {}, 1: {}, 2: {}}, ["code_refused"] * 3)
        wide = lambda count: "contract Wide { storage { " + "".join(                         # noqa: E731
            f"f{n}: int, " for n in range(count)) + "} }"
        most = originate(110, 3, wide(256))
        run("a code that declares 256 fields, and none of the type `address`: every field takes its default",
            [most], {0: {"declares": {f"f{n}": "int" for n in range(256)}, "holds": True}}, ["originated"],
            then={"contracts": {at(most): {"code": wide(256), "storage": {f"f{n}": 0 for n in range(256)}}}})
        run("a code that declares 257 fields: no state could hold its storage",
            [originate(110, 3, wide(257))], {0: {"declares": {f"f{n}": "int" for n in range(257)}}},
            ["fields_out_of_bounds"])
        named = lambda length: "contract Long { storage { " + "a" * length + ": bool, } }"   # noqa: E731
        longest = originate(110, 3, named(64))
        run("a field whose name is 64 characters long, then one whose name is 65: the language reads the first "
            "code and refuses the second, whose name is longer than a name of the language",
            [longest, originate(110, 4, named(65))],
            {0: {"declares": {"a" * 64: "bool"}, "holds": True}, 1: {}},
            ["originated", "code_refused"],
            then={"contracts": {at(longest): {"code": named(64), "storage": {"a" * 64: False}}}})
        declared = {"declares": fields}
        run("`initial_storage` names a field the code does not declare",
            [originate(110, 3, COUNTER, owner={"$account": 110}, counts=7)], {0: declared}, ["undeclared_field"])
        elsewhere = a[:-1] + ("2" if a[-1] != "2" else "3")
        assert sch.verdict("transaction", self.expand(originate(110, 3, COUNTER, owner=elsewhere)),
                           self.network_id) == "accepted"                   # a value is an address by its type only
        run("a value that is not of the type of its field: `true` for an integer, 1 for a boolean, a text for an "
            "integer, an integer for a text, an integer for an address, and for an address a text whose checksum "
            "is not that of the network",
            [originate(110, 3, COUNTER, owner={"$account": 110}, count=True),
             originate(110, 4, COUNTER, owner={"$account": 110}, open=1),
             originate(110, 5, COUNTER, owner={"$account": 110}, count="7"),
             originate(110, 6, COUNTER, owner={"$account": 110}, label=7),
             originate(110, 7, COUNTER, owner=7),
             originate(110, 8, COUNTER, owner=elsewhere)],
            {n: declared for n in range(6)}, ["wrong_value"] * 6)
        run("a field of the type `address` that `initial_storage` does not name: it has no default",
            [originate(110, 3, COUNTER, count=7)], {0: declared}, ["address_not_named"])
        run("an invariant that the first storage breaks",
            [originate(110, 3, COUNTER, count=101, owner={"$account": 110})],
            {0: {"declares": fields, "holds": False}}, ["invariant_refused"])
        # -- several rules broken by an origination: the first one, in the order of the list
        run("257 fields and a name the code does not declare: the fields are counted first",
            [originate(110, 3, wide(257), more=1)], {0: {"declares": {f"f{n}": "int" for n in range(257)}}},
            ["fields_out_of_bounds"])
        run("a name the code does not declare and a value of another type: the names are looked at first; then a "
            "value of another type and an address that is not named: the values come first; then an address that "
            "is not named and a storage that breaks an invariant: the invariants are not even checked",
            [originate(110, 3, COUNTER, counts=7, count=True), originate(110, 4, COUNTER, count=True),
             originate(110, 5, COUNTER, count=101)],
            {n: declared for n in range(3)}, ["undeclared_field", "wrong_value", "address_not_named"])

        # -- calls
        k = at(first)
        there = {"balances": {**held, k: 5}, "contracts": {k: {"code": COUNTER, "storage": full}}}
        closed = {"balances": held, "contracts": {k: {"code": COUNTER, "storage": {**full, "open": False}}}}
        add, nothing = {"takes": {"by": "int"}}, {"takes": {}}
        rename = {"takes": {"to": "string", "who": "address"}}
        stored = lambda **changes: {"contracts": {k: {"code": COUNTER, "storage": {**full, **changes}}}}   # noqa: E731
        run("a call that succeeds: the storage of the contract becomes the one the execution leaves",
            [call(120, 0, k, "add", by=5)], {0: {**add, "leaves": {**full, "count": 12}}}, ["called"],
            **there, then=stored(count=12))
        run("a call that moves 3 mukrn to a contract that holds 5: the execution is given a `balance` of 8, the "
            "amount of the call included, and keeps it in a field",
            [call(120, 0, k, "pay", 3)], {0: {**nothing, "leaves": {**full, "count": 8}}}, ["called"],
            **there, then={"balances": {a: 1000, b: 47, k: 8}, **stored(count=8)})
        run("a call that moves all its sender holds: the sender leaves `balances`",
            [call(120, 0, k, "pay", 50)], {0: {**nothing, "leaves": {**full, "count": 55}}}, ["called"],
            **there, then={"balances": {a: 1000, k: 55}, **stored(count=55)})
        run("a call with two parameters, by the account the contract names as its owner: the execution is given "
            "the sender of the transaction",
            [call(110, 4, k, "rename", to="second", who={"$account": 120})],
            {0: {**rename, "leaves": {**full, "label": "second", "owner": b}}}, ["called"],
            **there, then=stored(label="second", owner=b))
        run("the same call by another account: the contract refuses it",
            [call(120, 0, k, "rename", to="second", who={"$account": 120})], {0: rename}, ["execution_refused"],
            **there)
        run("a call to an account, and a call to an address the state does not know",
            [call(120, 0, a, "add", by=5), call(120, 1, {"$address": 77}, "add", by=5)], {},
            ["not_a_contract"] * 2, **there)
        run("a call that moves one mukrn more than its sender holds",
            [call(120, 0, k, "pay", 51)], {}, ["payment_not_held"], **there)
        run("an entry point the contract does not have, and a view called as an entry point: the language says "
            "that neither is an entry point",
            [call(120, 0, k, "nothing"), call(120, 1, k, "get")], {0: {}, 1: {}}, ["wrong_parameters"] * 2, **there)
        run("parameters that are not those of the entry point: one that is missing, one too many, `true` for an "
            "integer, an integer for a text, and for an address a text whose checksum is not that of the network",
            [call(120, 0, k, "add"), call(120, 1, k, "add", by=5, more=1), call(120, 2, k, "add", by=True),
             call(110, 4, k, "rename", to=7, who={"$account": 120}), call(110, 5, k, "rename", to="x", who=elsewhere)],
            {0: add, 1: add, 2: add, 3: rename, 4: rename}, ["wrong_parameters"] * 5, **there)
        run("a `require` that refuses: the contract is closed. The call fails and nothing moves, the amount of the "
            "call included",
            [call(120, 0, k, "add", 9, by=5)], {0: add}, ["execution_refused"], **closed)
        run("an execution that would leave a storage its invariants refuse, one whose sum leaves 64 bits, and a "
            "`require` on the amount of the call",
            [call(120, 0, k, "add", by=94), call(120, 1, k, "add", by=INT_MAX), call(120, 2, k, "pay")],
            {0: add, 1: add, 2: nothing}, ["execution_refused"] * 3, **there)
        run("the invariant holds at its bound: a call that leaves 100",
            [call(120, 0, k, "add", by=93)], {0: {**add, "leaves": {**full, "count": 100}}}, ["called"],
            **there, then=stored(count=100))
        second = originate(120, 0, COUNTER, owner={"$account": 120}, open=True)
        fresh = {"count": 0, "owner": b, "label": "", "open": True}
        run("an origination and, in the same block, two calls to the contract it creates: the second call finds "
            "what the first one left",
            [second, call(120, 1, at(second), "add", by=1), call(110, 3, at(second), "pay", 2)],
            {0: accepted, 1: {**add, "leaves": {**fresh, "count": 1}}, 2: {**nothing, "leaves": {**fresh, "count": 2}}},
            ["originated", "called", "called"],
            then={"balances": {a: 998, b: 50, at(second): 2},
                  "contracts": {at(second): {"code": COUNTER, "storage": {**fresh, "count": 2}}}})
        # -- several rules broken by a call: the first one, in the order of the list
        run("a call to an account that moves more than its sender holds: the recipient is looked at first; a call "
            "to a contract that moves more than its sender holds and names no entry point of it: the amount comes "
            "first, and the language is not asked; a call whose parameters are not those of its entry point, to a "
            "contract that is closed: the parameters come first, and nothing is executed",
            [call(120, 0, a, "add", 51, by=5), call(120, 1, k, "nothing", 51), call(120, 2, k, "add", by=True)],
            {2: add}, ["not_a_contract", "payment_not_held", "wrong_parameters"], **closed)
        # -- what an operation adds by itself, at the bound and one byte past it
        weight = len(ref.canonical_json({"code": COUNTER, "storage": full}))
        longer = originate(110, 4, COUNTER, count=7, owner={"$account": 110}, label="first!", open=True)
        run(f"an origination that adds {weight} bytes, as many as a block may, then one that would add one more by "
            "itself: the second fails", [first, longer], {0: accepted, 1: accepted}, ["originated", "adds_too_much"],
            then={"contracts": {at(first): {"code": COUNTER, "storage": full}}}, bound=weight)
        labelled = {**closed["contracts"][k]["storage"], "owner": a}
        run("a call that adds 3 bytes to the storage of its contract, as many as a block may, then one that would add "
            "4 more and moves 9 mukrn: the second fails and its amount does not move",
            [call(110, 4, k, "rename", to="first+++", who={"$account": 110}),
             call(110, 5, k, "rename", 9, to="first+++++++", who={"$account": 110})],
            {0: {**rename, "leaves": {**labelled, "label": "first+++"}},
             1: {**rename, "leaves": {**labelled, "label": "first+++++++"}}}, ["called", "adds_too_much"], **closed,
            then={"contracts": {k: {"code": COUNTER, "storage": {**labelled, "label": "first+++"}}}}, bound=3)

    def exchanges(self) -> None:
        """A connection, as the node that asks for blocks sees it."""
        def exchange(why: str, steps: list[dict], verdicts: list[str]) -> None:
            assert sch.exchange(steps) == verdicts, (why, sch.exchange(steps))
            self.exchanged.append({"why": why, "steps": steps, "verdicts": verdicts})

        ask = lambda first, last: {"ask": [first, last]}                                    # noqa: E731
        got = lambda *levels: {"blocks": list(levels)}                                     # noqa: E731
        exchange("a request, then its answer", [ask(2, 4), got(2, 3, 4)], ["accepted", "accepted"])
        exchange("a second request while the first one waits: a node does not send it, and the first one still "
                 "waits for its answer", [ask(2, 4), ask(5, 9), got(2, 3, 4)], ["accepted", "refused", "accepted"])
        exchange("blocks that nobody asked for", [got(2, 3)], ["refused"])
        exchange("an answer in two frames: the second one answers nothing, since nothing waits any more",
                 [ask(5, 9), got(5, 6), got(7), ask(7, 9), got(7, 8, 9)],
                 ["accepted", "accepted", "refused", "accepted", "accepted"])
        exchange("an answer that does not start at the level asked for is refused, and the request still waits",
                 [ask(5, 9), got(6, 7), got(5)], ["accepted", "refused", "accepted"])
        exchange("an empty answer is an answer: the peer does not hold the first level asked for",
                 [ask(5, 9), got(), ask(5, 9)], ["accepted", "accepted", "accepted"])
        exchange("four bytes that announce the largest frame, then a request and its answer",
                 [{"prefix": "01000000"}, ask(1, 1), got(1)], ["accepted", "accepted", "accepted"])
        exchange("four bytes that announce one byte too many: the node closes the connection, and reads nothing "
                 "that follows", [ask(1, 3), {"prefix": "01000001"}, got(1, 2, 3), ask(1, 3)],
                 ["accepted", "refused", "closed", "closed"])

        def served(why: str, held: list[list[int]], requests: list[list[int]], answers: list[list[int]]) -> None:
            assert sch.serve(dict(map(tuple, held)), [tuple(r) for r in requests]) == answers, why
            self.served.append({"why": why, "held": held, "requests": requests, "answers": answers})

        run = [[level, 5_000] for level in range(1, 6)]
        served("two requests received on a connection: two answers, in the order of the requests",
               run, [[4, 5], [1, 2]], [[4, 5], [1, 2]])
        served("the same request twice: the same answer twice", run, [[2, 3], [2, 3]], [[2, 3], [2, 3]])
        served("a request the node cannot serve, then one it can: an empty answer first",
               run, [[7, 9], [5, 9]], [[], [5]])

    # -- the vectors ------------------------------------------------------

    def outside(self) -> None:
        """Chapter 3: the four objects that are hashed outside blocks. The
        first vector of each schema is the object of the note, which gives
        back its digest."""
        top, word, address = INT_MAX, str(2**256 - 1), str(2**160 - 1)
        p = sch.BN254_P
        note = {name: copy(self.frozen[domain]["object"]) for name, domain in (
            ("batch", "kern.batch"), ("request", "kern.mailbox"), ("state", "kern.evm"), ("key", "kern.zk_claims.vk"))}
        a_hash = {"$concat": [{"$text": [91, "0"]}, {"$index": 10000}]}        # 96 characters, another for each item
        elsewhere = "kn1VwTAqJ8uFjeNr5FzW54xUbMjE9sr9g7PrYyKtyHRRvDH5QADRewCQ7Xc6w2imSEDmWnfEk2v"

        # -- rollup batches (section 9.20)
        self.yes("batch", "rollup batch", "a rollup batch: the object of the note (its vector `kern.batch`), with the "
                 "signature of its sequencer", {**note["batch"], "signature": {"$sig": 301}}, mutate=True)
        self.yes("batch_first", "rollup batch", "the first batch of a rollup, with no transaction: the lowest value "
                 "of every range, and a name of one character",
                 {**note["batch"], "rollup_id": "r", "batch_index": 0, "tx_hashes": [], "timestamp": 0,
                  "signature": {"$sig": 302}})
        self.yes("batch_1024", "rollup batch", "a batch of 1,024 transactions: the highest value of every range, and "
                 "a name of 64 characters with every kind of character a name may have",
                 {**note["batch"], "rollup_id": {"$concat": ["k", {"$text": [21, "0-9"]}]}, "batch_index": top,
                  "tx_hashes": {"$list": [1024, a_hash]}, "timestamp": top, "signature": {"$sig": 303}})
        no = lambda rule, why, **how: self.no("batch", rule, why, **how)                    # noqa: E731
        no("missing_field", "a batch that nobody signed", remove=["signature"])
        no("unknown_field", "a batch that carries the key of its sequencer, as today",
           set={"sequencer_pubkey": {"$key": 301}})
        no("unknown_field", "a batch with the level at which the chain took it", set={"posted_at_level": 12})
        no("unknown_field", "a batch with what has become of it", set={"status": "pending"})
        no("bad_text", "a rollup whose name starts with a digit", set={"rollup_id": "1-rollup"})
        no("bad_text", "a rollup named with a capital", set={"rollup_id": "Rollup-1"})
        no("bad_text", "a rollup without a name", set={"rollup_id": ""})
        self.no("batch_1024", "bad_text", "a name of 65 characters",
                set={"rollup_id": {"$concat": ["kk", {"$text": [21, "0-9"]}]}})
        no("out_of_range", "a batch numbered -1", set={"batch_index": -1})
        self.no("batch_1024", "out_of_range", "a batch of 1,025 transactions",
                set={"tx_hashes.1024": {"$text": [48, "ab"]}})
        no("bad_text", "a state root of 64 characters, as today", set={"state_root": {"$text": [32, "ab"]}})
        no("bad_text", "the hash of a transaction in capitals", set={"tx_hashes.0": {"$text": [48, "AB"]}})
        no("wrong_type", "the hashes of the transactions as one text", set={"tx_hashes": {"$text": [48, "ab"]}})
        no("wrong_type", "a batch number as a text", set={"batch_index": "3"})
        no("bad_address", "a sequencer of another network", set={"sequencer": elsewhere})
        no("bad_signature", "a signature of another scheme",
           set={"signature": {"$concat": ["ksig2.", {"$text": [4550, "A"]}]}})

        # -- forced inclusion requests (section 9.21)
        self.yes("request", "inclusion request", "a forced inclusion request: the object of the note (its vector "
                 "`kern.mailbox`)", note["request"], mutate=True)
        self.yes("request_lowest", "inclusion request", "a transaction of one byte, posted at level 0 at the first "
                 "second there is, to include within one block",
                 {**note["request"], "rollup_id": "r", "l2_tx_payload": "00", "posted_at_l1_level": 0,
                  "posted_at_l1_timestamp": 0, "deadline_blocks": 1})
        self.yes("request_highest", "inclusion request", "a transaction of 32,768 bytes and the longest delay there "
                 "is, posted so that its deadline is the last level",
                 {**note["request"], "l2_tx_payload": {"$text": [32768, "ff"]},
                  "posted_at_l1_level": top - ROUND_MAX, "posted_at_l1_timestamp": top, "deadline_blocks": ROUND_MAX})
        self.yes("request_last_level", "inclusion request", "a request posted one level before the last one",
                 {**note["request"], "posted_at_l1_level": top - 1, "deadline_blocks": 1})
        no = lambda rule, why, **how: self.no("request", rule, why, **how)                  # noqa: E731
        no("missing_field", "a request without its delay: the 21,600 blocks of today are a value a request states",
           remove=["deadline_blocks"])
        no("out_of_range", "a delay of 0 blocks", set={"deadline_blocks": 0})
        no("out_of_range", "a delay of 2^32 blocks", set={"deadline_blocks": ROUND_MAX + 1})
        no("unknown_field", "a request with what has become of it", set={"status": "pending"})
        no("unknown_field", "a request with the batch that included it", set={"included_in_batch": 3})
        no("unknown_field", "a request that carries its own hash", set={"hash": {"$text": [48, "ab"]}})
        no("bad_text", "a request that carries no transaction", set={"l2_tx_payload": ""})
        self.no("request_highest", "bad_text", "a transaction of 32,769 bytes",
                set={"l2_tx_payload": {"$text": [32769, "ff"]}})
        no("bad_text", "half a byte", set={"l2_tx_payload": "deadbee"})
        no("bad_text", "bytes written in capitals", set={"l2_tx_payload": "DEADBEEF"})
        no("bad_text", "bytes written with a prefix", set={"l2_tx_payload": "0xdeadbeef"})
        no("wrong_type", "bytes written as a list of numbers", set={"l2_tx_payload": [222, 173, 190, 239]})
        no("bad_address", "a sender of another network", set={"sender": elsewhere})
        self.no("request_highest", "inconsistent", "a deadline one level beyond the last one",
                set={"posted_at_l1_level": top - ROUND_MAX + 1}, breaks="The level of the deadline")
        self.no("request_last_level", "inconsistent", "a request posted at the last level: no level is left to "
                "include it", set={"posted_at_l1_level": top}, breaks="The level of the deadline")

        # -- states of the Mini-EVM (section 9.22)
        self.yes("evm_state", "Mini-EVM state", "a state of the Mini-EVM: the object of the note (its vector "
                 "`kern.evm`)", note["state"], mutate=True, maps=("storage",))
        nothing = {"address": "0", "caller": "0", "value": "0", "calldata": "", "block_number": 0,
                   "block_timestamp": 0}
        self.yes("evm_state_first", "Mini-EVM state", "the state before the first instruction of a program that is "
                 "given nothing: the lowest value of every range",
                 {"pc": 0, "stack": [], "memory": "", "gas": 0, "halted": False, "output": "", "reverted": False,
                  "storage": {}, "context": nothing})
        self.yes("evm_state_returned", "Mini-EVM state", "a state that stopped and handed back 32 bytes",
                 {**note["state"], "halted": True, "output": {"$text": [32, "2a"]}})
        self.yes("evm_state_failed", "Mini-EVM state", "a state that stopped on a failure, and hands back nothing",
                 {**note["state"], "halted": True, "reverted": True})
        slot = {"$concat": ["1", {"$text": [72, "0"]}, {"$index": 10000}]}        # 78 digits, another for each slot
        self.yes("evm_state_largest", "Mini-EVM state", "the largest state there is: 1,024 words on the stack, "
                 "1,048,576 bytes of memory, of output and of calldata, 16,384 slots, and the highest value of every "
                 "number",
                 {"pc": top, "stack": {"$list": [1024, word]}, "memory": {"$text": [1048576, "ff"]}, "gas": top,
                  "halted": True, "output": {"$text": [1048576, "ff"]}, "reverted": True,
                  "storage": {"$map": [16384, slot, word]},
                  "context": {"address": address, "caller": address, "value": word,
                              "calldata": {"$text": [1048576, "ff"]}, "block_number": top, "block_timestamp": top}})
        no = lambda rule, why, **how: self.no("evm_state", rule, why, **how)                # noqa: E731
        rule = lambda breaks, why, **how: self.no("evm_state", "inconsistent", why, breaks=breaks, **how)  # noqa: E731
        no("missing_field", "a state without its context", remove=["context"])
        no("missing_field", "a context without the data of the call", remove=["context.calldata"])
        no("unknown_field", "a state with the text of its last error, which is not hashed",
           set={"last_error": "out of gas"})
        no("out_of_range", "a position of -1 in the program", set={"pc": -1})
        no("out_of_range", "a gas of -1", set={"gas": -1})
        no("wrong_type", "a word of the stack written as a number", set={"stack.0": 1})
        no("bad_text", "a word with a zero in front", set={"stack.0": "01"})
        no("bad_text", "a word of 2^256", set={"stack.1": str(2**256)})
        no("bad_text", "a word with a sign", set={"stack.0": "-1"})
        no("bad_text", "a word in hexadecimal", set={"stack.0": "0x01"})
        no("bad_text", "an empty word", set={"stack.0": ""})
        self.no("evm_state_largest", "out_of_range", "a stack of 1,025 words", set={"stack.1024": "1"})
        no("bad_text", "a memory of 33 bytes: it grows by words of 32", set={"memory": {"$text": [33, "00"]}})
        self.no("evm_state_largest", "bad_text", "a memory of 1,048,608 bytes",
                set={"memory": {"$text": [1048608, "ff"]}})
        self.no("evm_state_largest", "bad_text", "an output of 1,048,577 bytes",
                set={"output": {"$text": [1048577, "ff"]}})
        self.no("evm_state_largest", "bad_text", "a calldata of 1,048,577 bytes",
                set={"context.calldata": {"$text": [1048577, "ff"]}})
        self.no("evm_state_largest", "out_of_range", "a storage of 16,385 slots", set={"storage.7": "1"})
        no("wrong_type", "a storage written as a list of pairs, as today", set={"storage": [["0", "7"], ["9", "2"]]})
        no("bad_text", "a slot whose number has a zero in front", set={"storage.07": "1"})
        no("wrong_type", "a slot that holds a number", set={"storage.9": 2})
        no("bad_text", "an address of the machine of 2^160", set={"context.address": str(2**160)})
        no("bad_text", "a caller of 2^160", set={"context.caller": str(2**160)})
        no("wrong_type", "a flag written as a number", set={"halted": 0})
        rule("that is `reverted`", "a state that failed and has not stopped", set={"reverted": True})
        rule("`output` is empty", "a state that hands something back before it stops",
             set={"output": "2a"})
        rule("No slot of `storage`", "a slot that holds 0: the machine keeps no such slot", set={"storage.5": "0"})

        # -- verifier keys (section 9.23)
        self.yes("verifier_key", "verifier key", "a verifier key: the object of the note (its vector "
                 "`kern.zk_claims.vk`), for a circuit with one public input", note["key"], mutate=True)
        zero, last = ["0", "0"], [str(p - 1), str(p - 1)]
        self.yes("verifier_key_lowest", "verifier key", "a key for a circuit without a public input, every "
                 "coordinate 0: a schema does not ask whether a point is on the curve",
                 {"alpha1": zero, "beta2": [zero, zero], "gamma2": [zero, zero], "delta2": [zero, zero],
                  "ic": [zero]})
        self.yes("verifier_key_257", "verifier key", "a key for 256 public inputs, with coordinates of p - 1",
                 {"alpha1": last, "beta2": [last, last], "gamma2": [last, last], "delta2": [last, last],
                  "ic": {"$list": [257, [{"$concat": [{"$index": 1}]}, str(p - 1)]]}})
        no = lambda rule, why, **how: self.no("verifier_key", rule, why, **how)             # noqa: E731
        no("missing_field", "a key without `delta2`", remove=["delta2"])
        no("unknown_field", "a key that names its curve", set={"curve": "bn254"})
        no("out_of_range", "a key without a point in `ic`", set={"ic": []})
        self.no("verifier_key_257", "out_of_range", "a key of 258 points", set={"ic.257": ["1", "2"]})
        no("out_of_range", "a point of three coordinates", set={"alpha1": ["1", "2", "1"]})
        no("out_of_range", "a point of one coordinate", set={"alpha1": ["1"]})
        no("out_of_range", "a point of the second group with one pair", set={"beta2": [["3", "4"]]})
        no("out_of_range", "a point of the second group with three pairs",
           set={"delta2": [["11", "12"], ["13", "14"], ["15", "16"]]})
        no("out_of_range", "a point of the second group written as four coordinates in a row",
           set={"gamma2": ["7", "8", "9", "10"]})
        no("wrong_type", "a point of the first group where one of the second group is due",
           set={"gamma2": ["7", "8"]})
        no("wrong_type", "a coordinate written as a number, as today", set={"alpha1.0": 1})
        no("bad_text", "a coordinate of p", set={"ic.0.0": str(p)})
        no("bad_text", "a coordinate with a zero in front", set={"ic.0.1": "016"})
        no("bad_text", "a coordinate in hexadecimal", set={"delta2.0.0": "0b"})

    def build(self) -> dict:
        self.transactions()
        self.messages_and_certificates()
        self.blocks()
        self.frames()
        self.texts()
        self.four_bytes()
        self.requests_and_answers()
        self.states()
        self.accounts_and_genesis()
        self.charges()
        self.decisions()
        self.payments()
        self.rewards()
        self.tallies()
        self.slashes()
        self.first_transactions()
        self.rotations()
        self.delegations()
        self.proposals()
        self.attestations()
        self.contracts()
        self.transitions()
        self.moments()
        self.exchanges()
        self.outside()
        return {"description": DESCRIPTION, "network_id": self.network_id.hex(), "limits": LIMITS,
                "rules": sch.RULES, "block_rules": sch.BLOCK_RULES, "guardian_rules": sch.GUARDIAN_RULES,
                "slash_rules": sch.SLASH_RULES, "whole_block_rules": sch.WHOLE_BLOCK_RULES,
                "key_rules": sch.KEY_RULES, "delegating_rules": sch.DELEGATING_RULES,
                "proposing_rules": sch.PROPOSING_RULES, "attesting_rules": sch.ATTESTING_RULES,
                "contract_rules": sch.CONTRACT_RULES, "rotating_rules": sch.ROTATING_RULES,
                "cadence_rules": sch.CADENCE_RULES,
                "directives": DIRECTIVES,
                "accepted": self.accepted, "refused": self.refused,
                "accepted_texts": self.accepted_texts, "refused_texts": self.refused_texts,
                "prefixes": self.prefixes, "answers": self.answers, "replies": self.replies,
                "charges": self.charged, "decisions": self.decided, "payments": self.guarded,
                "rewards": self.rewarded, "tallies": self.tallied, "slashes": self.slashed,
                "first_transactions": self.keyed, "delegations": self.staked, "proposals": self.governed,
                "attestations": self.attested, "contracts": self.contracted, "rotations": self.rotated,
                "transitions": self.applied, "cadences": self.paced, "clocks": self.clocked,
                "exchanges": self.exchanged, "served": self.served}

    def transactions(self) -> None:
        yes, no, tx, limit = self.yes, self.no, self.tx, LIMITS
        frozen_tx = self.frozen["kern.tx"]["object"]
        other = frozen_tx["recipient"]

        yes("transfer_first", "transaction", "the first transaction of an account: its nonce is 0, and it carries "
            "its public key and its backup key",
            {**frozen_tx, "nonce": 0, "signature": {"$sig": 0}, **self.key_pair(1)}, mutate=True)
        value = yes("transfer", "transaction", "the next transaction of that account: no key. What it signs is the "
                    "transfer of the profile vectors, so its identifier is theirs",
                    {**frozen_tx, "signature": {"$sig": 1}}, mutate=True)
        assert sch.transaction_id(self.network_id, value).hex() == self.frozen["kern.tx"]["digest"]
        yes("transfer_lowest", "transaction", "every number at the bottom of its range, and a chain name of one letter",
            {**frozen_tx, "nonce": 0, "fee": 0, "gas_limit": 0, "amount": 0, "chain_id": "k", "signature": {"$sig": 5}})
        yes("transfer_highest", "transaction", "every number at the top of its range, and a chain name of 64 "
            "characters with digits and hyphens",
            {**frozen_tx, "nonce": INT_MAX, "fee": INT_MAX, "gas_limit": INT_MAX, "amount": INT_MAX,
             "chain_id": {"$concat": ["k", {"$text": [31, "0-"]}, "9"]}, "signature": {"$sig": 6}})
        yes("originate", "transaction", "the origination of a contract",
            tx("originate", code="contract Counter { storage { count: int } }", initial_storage={"count": 7}),
            mutate=True, free=("initial_storage",))
        yes("originate_no_storage", "transaction", "an origination that sets no field: the map is empty, not absent",
            tx("originate", code="contract Counter { storage { count: int } }", initial_storage={}))
        yes("originate_one_byte", "transaction", "a code of one byte: whether a code compiles is not a matter of form",
            tx("originate", code="x", initial_storage={}))
        values = {"low": INT_MIN, "high": INT_MAX, "open": True, "shut": False, "owner": {"$address": 3},
                  "note": "café à Liège", "empty": "", "long": {"$text": [limit["value_bytes"], "x"]}}
        yes("originate_values", "transaction", "fields that hold every kind of value, at the ends of their ranges",
            tx("originate", code="contract C {}", initial_storage=values))
        yes("originate_256_fields", "transaction", "256 fields, under names of 64 characters",
            tx("originate", code="contract C {}", initial_storage={"$map": [
                limit["contract_fields"], {"$concat": [{"$text": [61, "n"]}, {"$index": 100}]}, {"$index": 0}]}))
        yes("originate_longest_code", "transaction", "a code of 65,536 bytes",
            tx("originate", code={"$text": [limit["code_bytes"], "x"]}, initial_storage={}))
        yes("call", "transaction", "a call without parameter and without amount: the map is empty, the amount is 0",
            tx("call", recipient={"$address": 2}, amount=0, entry="increment", params={}),
            mutate=True, free=("params",))
        yes("call_values", "transaction", "a call that moves the largest amount, and whose parameters hold every "
            "kind of value, at the ends of their ranges",
            tx("call", recipient={"$address": 2}, amount=INT_MAX, entry="set_all", params=values))
        yes("call_longest_names", "transaction", "an entry point and a parameter whose names have 64 characters, with "
            "capital letters, digits and underscores",
            tx("call", recipient={"$address": 2}, amount=0, entry={"$concat": ["_", {"$text": [21, "aZ9"]}]},
               params={"$map": [1, {"$concat": ["Z", {"$text": [21, "_0a"]}]}, True]}))
        yes("call_256_fields", "transaction", "a call with 256 parameters",
            tx("call", recipient={"$address": 2}, amount=0, entry="f",
               params={"$map": [limit["contract_fields"], {"$concat": ["field_", {"$index": 0}]}, {"$index": 0}]}))
        yes("propose_parameter", "transaction", "a protocol proposal that changes one parameter",
            tx("governance_propose", params={"track": "protocol", "payload": {"params": {"i_max_ppm": 40000}},
                                             "salt": 0}), mutate=True)
        yes("propose_parameters_high", "transaction", "every parameter, each at the top of its range",
            tx("governance_propose", params={"track": "protocol", "salt": INT_MAX, "payload": {"params": {
                "i_min_ppm": 1000000, "i_max_ppm": 1000000, "target_staking_ratio_ppm": 1000000,
                "target_block_time_ms": 3600000, "treasury_share_ppm": 1000000,
                "fee_floor_enabled": True, "fee_floor_base": 10**12, "fee_floor_per_byte": 10**9,
                "max_block_bytes": limit["block_bytes"]}}}))
        yes("propose_parameters_low", "transaction", "every parameter, each at the bottom of its range",
            tx("governance_propose", params={"track": "protocol", "salt": 0, "payload": {"params": {
                "i_min_ppm": 0, "i_max_ppm": 0, "target_staking_ratio_ppm": 0, "target_block_time_ms": 1,
                "treasury_share_ppm": 0, "fee_floor_enabled": False, "fee_floor_base": 0,
                "fee_floor_per_byte": 0, "max_block_bytes": limit["transaction_bytes"]}}}))
        proposal = self.frozen["kern.gov.id"]["object"]
        value = yes("propose_swap", "transaction", "a protocol proposal that changes the state root function: the "
                    "proposal of the profile vectors, so its identifier is theirs",
                    tx("governance_propose", sender=proposal["submitter"],
                       params={"track": "protocol", "payload": proposal["payload"], "salt": proposal["salt"]}),
                    mutate=True)
        self.proposal = sch.proposal_id(self.network_id, value).hex()
        assert self.proposal == self.frozen["kern.gov.id"]["digest"]
        yes("propose_swap_and_parameter", "transaction", "a protocol proposal that does both",
            tx("governance_propose", params={"track": "protocol", "salt": 7, "payload": {
                "params": {"fee_floor_enabled": True}, "swap": "state_root_function", "to": "json"}}), mutate=True)
        yes("propose_treasury", "transaction", "a treasury proposal with a memo",
            tx("governance_propose", params={"track": "treasury", "salt": 1, "payload": {
                "recipients": [{"address": {"$address": 2}, "amount": 5000000},
                               {"address": {"$address": 3}, "amount": 1}],
                "memo": "Grant 12: documentation"}}), mutate=True)
        yes("propose_treasury_64", "transaction", "64 recipients, and a memo of 256 bytes",
            tx("governance_propose", params={"track": "treasury", "salt": 2, "payload": {
                "recipients": {"$list": [limit["recipients"], {"address": {"$address": {"$index": 100}}, "amount": 1}]},
                "memo": {"$text": [256, "m"]}}}))
        yes("propose_treasury_total", "transaction", "amounts that add up to 2^63 - 1, twice to the same address, "
            "and a memo of one byte",
            tx("governance_propose", params={"track": "treasury", "salt": INT_MAX, "payload": {
                "memo": "m", "recipients": [{"address": {"$address": 2}, "amount": INT_MAX - 1},
                                            {"address": {"$address": 2}, "amount": 1}]}}))
        yes("propose_treasury_one", "transaction", "one recipient, who receives 2^63 - 1",
            tx("governance_propose", params={"track": "treasury", "salt": 0, "payload": {"recipients": [
                {"address": {"$address": 2}, "amount": INT_MAX}]}}))
        yes("governance_vote", "transaction", "a vote on that proposal",
            tx("governance_vote", params={"track": "protocol", "proposal_id": self.proposal, "vote": "yes"}),
            mutate=True)
        yes("governance_vote_no", "transaction", "a vote against a treasury proposal",
            tx("governance_vote", params={"track": "treasury", "proposal_id": self.proposal, "vote": "no"}))
        yes("governance_vote_abstain", "transaction", "an abstention",
            tx("governance_vote", params={"track": "protocol", "proposal_id": self.proposal, "vote": "abstain"}))
        yes("release_payment", "transaction", "a guardian releases a payment that waits, named by the identifier "
            "of its proposal", tx("release_payment", params={"proposal_id": self.proposal}), mutate=True)
        yes("cancel_payment", "transaction", "the first guardian cancels a payment that waits",
            tx("cancel_payment", params={"proposal_id": self.proposal}), mutate=True)
        yes("slash_equivocation", "transaction", "a report of two votes of one validator on one proposal",
            tx("slash_equivocation", params={"proposal_id": self.proposal, "equivocator": {"$address": 2}}),
            mutate=True)
        yes("slash_consensus_equivocation", "transaction", "two votes of one validator for two blocks, as evidence",
            tx("slash_consensus_equivocation", params={
                "msg_a": {"kind": "endorse", "level": 7, "round": 0, "block_hash": "a1" * 48,
                          "validator": {"$address": 2}, "signature": {"$sig": 8}},
                "msg_b": {"kind": "endorse", "level": 7, "round": 0, "block_hash": "b2" * 48,
                          "validator": {"$address": 2}, "signature": {"$sig": 9}}}), mutate=True)
        yes("slash_consensus_equivocation_ends", "transaction", "two pre-endorsements at the ends of the ranges of a "
            "level and of a round: that they are the two halves of one offence is not a matter of form",
            tx("slash_consensus_equivocation", params={
                "msg_a": {"kind": "preendorse", "level": 0, "round": 0, "block_hash": "a1" * 48,
                          "validator": {"$address": 2}, "signature": {"$sig": 8}},
                "msg_b": {"kind": "preendorse", "level": INT_MAX, "round": ROUND_MAX, "block_hash": "b2" * 48,
                          "validator": {"$address": 2}, "signature": {"$sig": 9}}}))
        yes("delegate_stake", "transaction", "a delegation of the smallest amount",
            tx("delegate_stake", amount=1, params={"validator": {"$address": 2}}), mutate=True)
        yes("delegate_stake_highest", "transaction", "a delegation of the largest amount",
            tx("delegate_stake", amount=INT_MAX, params={"validator": {"$address": 2}}))
        yes("undelegate_stake", "transaction", "the end of a delegation: no field of its own",
            tx("undelegate_stake"), mutate=True)
        attestation = self.frozen["kern.attestation.id"]["object"]
        value = yes("attest", "transaction", "an attestation with a bond: the attestation of the profile vectors, "
                    "so its identifier is theirs",
                    tx("attest", sender=attestation["issuer"], nonce=attestation["attest_nonce"], amount=1000000,
                       params={"schema_id": attestation["schema_id"], "subject": attestation["subject"],
                               "claim": attestation["claim"]}), mutate=True, free=("params.claim",))
        self.attestation = sch.attestation_id(self.network_id, value).hex()
        assert self.attestation == self.frozen["kern.attestation.id"]["digest"]
        deep: Any = [0]
        for _ in range(limit["transaction_nesting"] - 4):
            deep = [deep]
        yes("attest_deepest", "transaction", "a claim that takes the transaction to 32 levels: the number at the "
            "bottom is not a level",
            tx("attest", amount=0, params={"schema_id": "s", "subject": "x", "claim": {"a": deep}}))
        yes("attest_largest_claim", "transaction", "the largest bond and a claim of 16,384 bytes, under the longest "
            "names: a schema name of 128 characters with every kind of character it may have, and a subject of 256 "
            "characters from both ends of its alphabet",
            tx("attest", amount=INT_MAX, params={
                "schema_id": {"$text": [16, "Az09._-x"]}, "subject": {"$text": [128, " ~"]},
                "claim": {"text": {"$text": [limit["claim_bytes"] - 11, "x"]}}}))
        yes("attest_smallest", "transaction", "an empty claim, about a subject of one space",
            tx("attest", amount=0, params={"schema_id": "s", "subject": " ", "claim": {}}))
        yes("revoke_attestation", "transaction", "the revocation of that attestation",
            tx("revoke_attestation", params={"attestation_id": self.attestation}), mutate=True)
        yes("slash_attestation_equivocation", "transaction", "a report of two attestations that contradict each other",
            tx("slash_attestation_equivocation", params={"attestation_id_1": self.attestation,
                                                         "attestation_id_2": "c3" * 48}), mutate=True)
        yes("rotate_key", "transaction", "a change of keys: the new public key and the new backup key, and a second "
            "signature made with the new public key",
            tx("rotate_key", params=self.new_keys(2), second_signature={"$sig": 2}), mutate=True)
        largest = self.largest(1, 1)
        yes("transaction_largest", "transaction", "a transaction of 131,072 bytes", largest)

        no("transfer", "out_of_range", "a negative amount", set={"amount": -1})
        no("transfer", "out_of_range", "a negative fee", set={"fee": -1})
        no("transfer", "out_of_range", "a negative nonce", set={"nonce": -1})
        no("transfer", "out_of_range", "a negative gas limit", set={"gas_limit": -1})
        no("transfer", "bad_text", "a kind that does not exist", set={"kind": "mint"})
        no("transfer", "bad_address", "a sender that is an address of another network",
           set={"sender": "kn1VwTAqJ8uFjeNr5FzW54xUbMjE9sr9g7PrYyKtyHRRvDH5QADRewCQ7Xc6w2imSEDmWnfEk2v"})
        no("transfer", "bad_address", "a recipient one character short", set={"recipient": other[:-1]})
        no("transfer", "bad_address", "a recipient with a character that is not of base 58",
           set={"recipient": other[:-1] + "0"})
        no("transfer", "bad_address", "a recipient with one character changed: the checksum no longer holds",
           set={"recipient": other[:40] + ("2" if other[40] != "2" else "3") + other[41:]})
        body = bytes([*ref.ADDRESS_PREFIX[:2], ref.ADDRESS_PREFIX[2] - 1]) + filler("address", 2, 48)
        elsewhere = ref.base58(body + ref.H("kern.checksum", self.network_id, body)[:4])
        assert len(elsewhere) == 75 and elsewhere[:2] == other[:2]
        no("transfer", "bad_address", "a recipient under another prefix, with the checksum of that prefix",
           set={"recipient": elsewhere})
        no("transfer", "bad_address", "a recipient with the digit 1 in front: 76 characters that spell the same number",
           set={"recipient": "1" + other})
        no("transfer", "bad_text", "a chain name with a capital letter", set={"chain_id": "Kern-devnet"})
        no("transfer", "bad_text", "a chain name that starts with a digit", set={"chain_id": "1kern"})
        no("transfer", "bad_text", "a chain name of 65 characters", set={"chain_id": {"$text": [65, "k"]}})
        no("transfer", "bad_text", "an empty chain name", set={"chain_id": ""})
        no("transfer", "bad_signature", "a signature of another scheme",
           set={"signature": {"$concat": ["ksig2.", {"$text": [4550, "A"]}]}})
        no("transfer", "bad_signature", "a signature one character short of the longest: a length that no number "
           "of bytes has", set={"signature": {"$concat": ["ksig1.", {"$text": [4549, "A"]}]}})
        no("transfer", "bad_signature", "a signature of the longest length whose unused bits are not zero",
           set={"signature": {"$concat": ["ksig1.", {"$text": [4549, "A"]}, "B"]}})
        no("transfer", "bad_signature", "a signature whose ECDSA part does not begin with 0x30 and its length: "
           "3,412 bytes of zeros", set={"signature": {"$concat": ["ksig1.", {"$text": [4549, "A"]}, "A"]}})
        no("transfer_first", "bad_key", "a public key of another scheme",
           set={"public_key": {"$concat": ["kpk2.", {"$text": [2732, "A"]}]}})
        no("transfer_first", "bad_key", "a public key one character short",
           set={"public_key": {"$concat": ["kpk1.", {"$text": [2731, "A"]}]}})
        no("transfer_first", "bad_key", "a backup key one character short",
           set={"backup_key": {"$concat": ["kbk1.", {"$text": [63, "A"]}]}})
        no("transfer_first", "bad_key", "a backup key one character too long",
           set={"backup_key": {"$concat": ["kbk1.", {"$text": [65, "A"]}]}})
        no("transfer_first", "bad_key", "a backup key that ends with a padding character",
           set={"backup_key": {"$concat": ["kbk1.", {"$text": [63, "A"]}, "="]}})
        no("transfer_first", "bad_key", "the key of an emergency, which has the same size, where a backup key stands",
           set={"backup_key": {"$concat": ["kpk2.", {"$text": [64, "A"]}]}})
        no("transfer_first", "bad_key", "a public key where a backup key stands", set={"backup_key": {"$key": 1}})
        no("transfer_first", "bad_key", "a backup key where a public key stands", set={"public_key": {"$backup": 1}})
        no("transfer_first", "inconsistent", "a public key without its backup key", remove=["backup_key"])
        no("transfer_first", "inconsistent", "a backup key without its public key", remove=["public_key"])
        no("transfer", "inconsistent", "a backup key in a transaction that carries no public key",
           set={"backup_key": {"$backup": 1}})
        no("transfer", "unknown_field", "a transfer with a code", set={"code": "contract C {}"})
        no("transfer", "unknown_field", "a transfer with parameters", set={"params": {}})
        no("transfer", "unknown_field", "a transfer with a second signature", set={"second_signature": {"$sig": 2}})
        no("transfer", "unknown_field", "the public key under its name of today", set={"sender_pubkey": {"$key": 1}})
        no("originate", "bad_text", "an empty code", set={"code": ""})
        no("originate_longest_code", "bad_text", "a code of 65,537 bytes",
           set={"code": {"$text": [limit["code_bytes"] + 1, "x"]}})
        no("originate", "unknown_field", "an origination with an amount", set={"amount": 0})
        no("originate", "bad_text", "a field whose name starts with a digit", set={"initial_storage": {"1st": 1}})
        no("originate", "bad_text", "a field whose name has a hyphen", set={"initial_storage": {"my-field": 1}})
        no("originate", "bad_text", "a field whose name has 65 characters",
           set={"initial_storage": {"$map": [1, {"$text": [65, "n"]}, 1]}})
        no("originate", "wrong_type", "a field that holds a list", set={"initial_storage": {"count": [7]}})
        no("originate", "wrong_type", "a field that holds an object", set={"initial_storage": {"count": {"v": 7}}})
        no("originate", "bad_text", "a field that holds a text of 4,097 bytes",
           set={"initial_storage": {"note": {"$text": [limit["value_bytes"] + 1, "x"]}}})
        no("originate", "out_of_range", "257 fields",
           set={"initial_storage": {"$map": [limit["contract_fields"] + 1, {"$concat": ["f", {"$index": 0}]}, 0]}})
        no("call", "wrong_type", "parameters given as a list, as a call may give them today", set={"params": [5]})
        no("call_256_fields", "out_of_range", "a 257th parameter", set={"params.field_256": 0})
        no("call", "out_of_range", "a call that moves a negative amount", set={"amount": -1})
        no("call", "bad_text", "an entry point whose name starts with a digit", set={"entry": "9lives"})
        no("call", "bad_text", "an empty entry point", set={"entry": ""})
        no("propose_parameter", "bad_text", "a track that does not exist", set={"params.track": "council"})
        no("propose_parameter", "inconsistent", "a payload that changes nothing", set={"params.payload": {}})
        no("propose_parameter", "inconsistent", "an empty set of parameters", set={"params.payload.params": {}})
        no("propose_parameter", "unknown_field", "a parameter under one of the names that take a fraction today",
           set={"params.payload.params": {"i_max": 40000}})
        no("propose_parameter", "unknown_field", "the bonus of the proposer, a parameter of today that structure "
           "version 1 does not have: the proposer receives all that the treasury does not",
           set={"params.payload.params": {"proposer_bonus_ppm": 100000}})
        for name in ("i_min_ppm", "i_max_ppm", "target_staking_ratio_ppm", "treasury_share_ppm"):
            no("propose_parameter", "out_of_range", f"{name} above a million parts per million",
               set={"params.payload.params": {name: 1000001}})
        no("propose_parameter", "out_of_range", "a block time of zero",
           set={"params.payload.params": {"target_block_time_ms": 0}})
        no("propose_parameter", "out_of_range", "a block time above an hour",
           set={"params.payload.params": {"target_block_time_ms": 3600001}})
        no("propose_parameter", "out_of_range", "a base of the fee floor above 10^12",
           set={"params.payload.params": {"fee_floor_base": 10**12 + 1}})
        no("propose_parameter", "out_of_range", "a fee floor per byte above 10^9",
           set={"params.payload.params": {"fee_floor_per_byte": 10**9 + 1}})
        no("propose_parameter", "wrong_type", "a switch given as a number",
           set={"params.payload.params": {"fee_floor_enabled": 1}})
        no("propose_parameter", "wrong_type", "a rate given as a text",
           set={"params.payload.params": {"i_max_ppm": "40000"}})
        no("propose_parameter", "out_of_range", "a block size below the size of one transaction",
           set={"params.payload.params": {"max_block_bytes": limit["transaction_bytes"] - 1}})
        no("propose_parameter", "out_of_range", "a block size above the bound",
           set={"params.payload.params": {"max_block_bytes": limit["block_bytes"] + 1}})
        no("propose_parameter", "out_of_range", "a negative salt", set={"params.salt": -1})
        no("propose_swap", "inconsistent", "a swap without its target", remove=["params.payload.to"])
        no("propose_parameter", "inconsistent", "a target without a swap", set={"params.payload.to": "trie"})
        no("propose_swap", "bad_text", "a function that does not exist", set={"params.payload.to": "merkle"})
        no("propose_swap", "bad_text", "a swap of something else", set={"params.payload.swap": "consensus"})
        no("propose_swap", "unknown_field", "a treasury field in a protocol payload",
           set={"params.payload.recipients": [{"address": {"$address": 2}, "amount": 1}]})
        no("propose_treasury", "out_of_range", "no recipient", set={"params.payload.recipients": []})
        no("propose_treasury_64", "out_of_range", "65 recipients",
           set={"params.payload.recipients.64": {"address": {"$address": 2}, "amount": 1}})
        no("propose_treasury", "out_of_range", "an amount of zero", set={"params.payload.recipients.0.amount": 0})
        no("propose_treasury_total", "out_of_range", "amounts that add up to 2^63",
           set={"params.payload.recipients.1.amount": 2})
        no("propose_treasury", "bad_address", "a recipient that is not an address",
           set={"params.payload.recipients.0.address": "treasury"})
        no("propose_treasury", "wrong_type", "a recipient whose address is a list",
           set={"params.payload.recipients.0.address": [1, 2]})
        no("propose_treasury", "bad_text", "an empty memo", set={"params.payload.memo": ""})
        no("propose_treasury_64", "bad_text", "a memo of 257 bytes", set={"params.payload.memo": {"$text": [257, "m"]}})
        no("propose_treasury", "bad_text", "a memo of 256 characters that is 257 bytes",
           set={"params.payload.memo": {"$concat": [{"$text": [255, "m"]}, "é"]}})
        no("propose_treasury", "unknown_field", "a protocol field in a treasury payload",
           set={"params.payload.swap": "state_root_function"})
        no("governance_vote", "bad_text", "a vote on a track that does not exist", set={"params.track": "council"})
        no("governance_vote", "bad_text", "a vote that does not exist", set={"params.vote": "maybe"})
        no("governance_vote", "bad_text", "an identifier of 32 characters, as today",
           set={"params.proposal_id": self.proposal[:32]})
        no("governance_vote", "bad_text", "an identifier in capital letters",
           set={"params.proposal_id": self.proposal.upper()})
        no("slash_consensus_equivocation", "bad_text", "a proposal given as evidence of a vote",
           set={"params.msg_a.kind": "propose"})
        no("slash_consensus_equivocation", "unknown_field", "a vote that carries the public key, as today",
           set={"params.msg_a.validator_pubkey": {"$key": 1}})
        no("delegate_stake", "out_of_range", "a delegation of nothing", set={"amount": 0})
        no("undelegate_stake", "unknown_field", "empty parameters, as today", set={"params": {}})
        no("attest", "out_of_range", "an attestation with a negative bond", set={"amount": -1})
        no("attest", "bad_text", "an empty schema name", set={"params.schema_id": ""})
        no("attest", "bad_text", "a schema name with a space", set={"params.schema_id": "kyc basic"})
        no("attest_largest_claim", "bad_text", "a schema name of 129 characters",
           set={"params.schema_id": {"$text": [129, "s"]}})
        no("attest", "bad_text", "a subject with a tabulation", set={"params.subject": "a\tb"})
        no("attest", "bad_text", "a subject with the character U+007F", set={"params.subject": "a\u007fb"})
        no("attest", "bad_text", "an empty subject", set={"params.subject": ""})
        no("attest", "bad_text", "a subject with a letter outside ASCII", set={"params.subject": "Liège"})
        no("attest_largest_claim", "bad_text", "a subject of 257 characters",
           set={"params.subject": {"$text": [257, "~"]}})
        no("attest", "wrong_type", "a claim that is a list", set={"params.claim": [1, 2]})
        no("attest", "wrong_type", "a claim that is a string", set={"params.claim": "level 2"})
        no("attest_largest_claim", "too_long", "a claim of 16,385 bytes",
           set={"params.claim": {"text": {"$text": [limit["claim_bytes"] - 10, "x"]}}})
        no("attest_deepest", "too_deep", "a claim that takes the transaction to 33 levels",
           set={"params.claim": {"a": [deep]}})
        for bottom, what in (([], "array"), ({}, "object")):
            empty: Any = bottom
            for _ in range(limit["transaction_nesting"] - 3):
                empty = [empty]
            no("attest_deepest", "too_deep", f"33 levels whose last one is an empty {what}: it is a level all the same",
               set={"params.claim": {"a": empty}})
        no("rotate_key", "missing_field", "a change of key without the second signature", remove=["second_signature"])
        no("rotate_key", "bad_key", "a new key of another scheme",
           set={"params.new_public_key": {"$concat": ["kpk2.", {"$text": [2732, "A"]}]}})
        no("rotate_key", "missing_field", "a change of keys without a new backup key",
           remove=["params.new_backup_key"])
        no("rotate_key", "missing_field", "a change of keys without a new public key",
           remove=["params.new_public_key"])
        no("rotate_key", "bad_key", "a new backup key one character short",
           set={"params.new_backup_key": {"$concat": ["kbk1.", {"$text": [63, "A"]}]}})
        no("rotate_key", "bad_key", "a public key where the new backup key stands",
           set={"params.new_backup_key": {"$key": 2}})
        no("rotate_key", "bad_signature", "a second signature of another scheme",
           set={"second_signature": {"$concat": ["ksig2.", {"$text": [4550, "A"]}]}})
        no("transaction_largest", "too_long", "a transaction of 131,073 bytes",
           set={"code": {"$text": [largest["code"]["$text"][0] + 1, "x"]}})

    def messages_and_certificates(self) -> None:
        yes, no, limit = self.yes, self.no, LIMITS
        value = yes("header", "header", "a header: the nine fields of the profile vectors, and the signature",
                    {**self.frozen["kern.block"]["object"], "signature": {"$sig": 40}}, mutate=True)
        self.level7 = level7 = sch.block_hash(self.network_id, value).hex()
        assert level7 == self.frozen["kern.block"]["digest"]
        yes("header_lowest", "header", "every number at the bottom of its range",
            {**self.frozen["kern.block"]["object"], "level": 0, "payload_round": 0, "timestamp": 0,
             "signature": {"$sig": 40}})
        yes("header_highest", "header", "every number at the top of its range",
            {**self.frozen["kern.block"]["object"], "level": INT_MAX, "payload_round": ROUND_MAX, "timestamp": INT_MAX,
             "signature": {"$sig": 40}})
        no("header", "out_of_range", "another structure version", set={"version": 2})
        no("header", "out_of_range", "a structure version of 0", set={"version": 0})
        no("header", "out_of_range", "a payload round of 2^32", set={"payload_round": ROUND_MAX + 1})
        for name in ("level", "payload_round", "timestamp"):
            no("header", "out_of_range", f"a header whose {name} is negative", set={name: -1})
        no("header", "bad_text", "a hash in capital letters", set={"parent_hash": value["parent_hash"].upper()})
        no("header", "bad_text", "a hash of 64 characters, as today", set={"state_root": value["state_root"][:64]})
        no("header", "bad_text", "a hash of 97 characters", set={"txs_root": value["txs_root"] + "0"})
        no("header", "bad_text", "a hash with a letter after f", set={"witness_root": "g" + value["witness_root"][1:]})
        no("header", "unknown_field", "the public key of the proposer, as today", set={"proposer_pubkey": {"$key": 1}})

        yes("preendorse", "vote", "a pre-endorsement of that block", self.message("preendorse", 7, 0, level7, 20),
            mutate=True)
        yes("endorse", "vote", "an endorsement of that block, at round 3", self.message("endorse", 7, 3, level7, 21),
            mutate=True)
        yes("propose", "propose message", "the proposal of a new payload: no valid round",
            self.message("propose", 7, 0, level7, 22), mutate=True)
        yes("propose_again", "propose message", "a payload proposed again at round 2, valid since round 1",
            self.message("propose", 7, 2, level7, 23, valid_round=1), mutate=True)
        yes("propose_highest_round", "propose message", "the highest round, valid since the round before",
            self.message("propose", 7, ROUND_MAX, level7, 24, valid_round=ROUND_MAX - 1))
        no("preendorse", "out_of_range", "a round of 2^32", set={"round": ROUND_MAX + 1})
        for name in ("level", "round"):
            no("preendorse", "out_of_range", f"a vote whose {name} is negative", set={name: -1})
        no("propose_highest_round", "out_of_range", "a proposal at round 2^32", set={"round": ROUND_MAX + 1})
        no("preendorse", "bad_text", "a proposal where a vote is expected", set={"kind": "propose"})
        no("preendorse", "inconsistent", "a pre-endorsement of round 0 with a valid round", set={"valid_round": 0})
        no("preendorse", "bad_text", "a hash one character short", set={"block_hash": level7[:-1]})
        no("preendorse", "bad_address", "a validator that is not an address", set={"validator": "validator-1"})
        no("propose", "bad_text", "a vote where a proposal is expected", set={"kind": "endorse"})
        no("propose_again", "inconsistent", "a valid round that is the round", set={"valid_round": 2})
        no("propose_again", "inconsistent", "a valid round after the round", set={"valid_round": 3})
        no("propose", "out_of_range", "a valid round of -1, which is how a new payload is said today",
           set={"valid_round": -1})

        yes("preendorse_again", "vote", "a pre-endorsement of a block proposed again at round 2, valid since round 1: "
            "it signs that valid round", self.message("preendorse", 7, 2, level7, 25, valid_round=1), mutate=True)
        yes("preendorse_highest_round", "vote", "the highest round, valid since the round before",
            self.message("preendorse", 7, ROUND_MAX, level7, 26, valid_round=ROUND_MAX - 1))
        no("preendorse_again", "inconsistent", "an endorsement with a valid round", set={"kind": "endorse"})
        no("preendorse_again", "inconsistent", "a pre-endorsement whose valid round is its round",
           set={"valid_round": 2})
        no("preendorse_again", "inconsistent", "a pre-endorsement whose valid round is after its round",
           set={"valid_round": 3})
        no("preendorse_again", "out_of_range", "a pre-endorsement with a valid round of -1", set={"valid_round": -1})
        no("preendorse_highest_round", "out_of_range", "a pre-endorsement with a valid round of 2^32",
           set={"valid_round": ROUND_MAX + 1})

        yes("certificate", "certificate", "a certificate of three endorsements",
            self.certificate("endorse", 7, 0, level7), mutate=True, maps=("signatures",))
        yes("certificate_1024", "certificate", "a certificate of 1,024 pre-endorsements",
            self.certificate("preendorse", 7, 1, level7, limit["certificate_signatures"]))
        yes("certificate_one", "certificate", "a certificate of one signature, at the highest level and round: "
            "whether one validator holds the quorum is not a matter of form",
            self.certificate("endorse", INT_MAX, ROUND_MAX, level7, 1))
        yes("certificate_again", "certificate", "a certificate of three pre-endorsements of a block proposed again at "
            "round 2, which sign the valid round 1", self.certificate("preendorse", 7, 2, level7, valid_round=1),
            mutate=True, maps=("signatures",))
        no("certificate_again", "inconsistent", "a certificate of endorsements with a valid round",
           set={"kind": "endorse"})
        no("certificate_again", "inconsistent", "a certificate whose valid round is its round", set={"valid_round": 2})
        no("certificate_again", "out_of_range", "a certificate with a valid round of -1", set={"valid_round": -1})
        no("certificate", "bad_text", "a certificate of proposals", set={"kind": "propose"})
        for name in ("level", "round"):
            no("certificate", "out_of_range", f"a certificate whose {name} is negative", set={name: -1})
        no("certificate", "out_of_range", "a certificate at round 2^32", set={"round": ROUND_MAX + 1})
        no("certificate", "out_of_range", "a certificate without a signature", set={"signatures": {}})
        one_more = self.certificate("preendorse", 7, 1, level7, limit["certificate_signatures"] + 1)
        no("certificate_1024", "out_of_range", "a certificate of 1,025 signatures",
           set={"signatures": one_more["signatures"]})
        no("certificate", "bad_address", "a signature under a name that is not an address",
           set={"signatures": {"validator-1": {"$sig": 30}}})
        no("certificate", "bad_signature", "an address with something that is not a signature",
           set={"signatures": {"$map": [1, {"$address": 30}, "signed"]}})
        no("certificate", "wrong_type", "signatures given as a list of texts, as today",
           set={"signatures": [{"$concat": [{"$address": 30}, ":", {"$sig": 30}]}]})

    def blocks(self) -> None:
        yes, no, tx, level7 = self.yes, self.no, self.tx, self.level7
        yes("block_empty", "block", "a block without a transaction: both roots are the root of an empty tree",
            self.block(8, 0, level7, [], 41), mutate=True)
        call = tx("call", nonce=2, sig=3, recipient={"$address": 2}, amount=0, entry="increment", params={})
        rotate = tx("rotate_key", nonce=3, sig=4, params=self.new_keys(2), second_signature={"$sig": 2})
        three = [{"$ref": "transfer_first"}, call, rotate]
        yes("block", "block", "a block of three transactions, whose witness leaves have the flags 1, 0 and 2",
            self.block(8, 0, level7, three, 42), mutate=True, free=("transactions.1.params",))
        yes("block_round_2", "block", "the same transactions in a block first proposed at round 2",
            self.block(8, 2, level7, three, 42))
        yes("block_9", "block", "an empty block on top of the block of three transactions",
            self.block(9, 0, self.hash_of("block"), [], 44))
        sixty_four = {"$list": [64, self.largest({"$index": 100}, {"$index": 100})]}
        yes("block_largest", "block", "a block whose 64 transactions add up to 8,388,608 bytes",
            self.block(8, 0, level7, sixty_four, 43))
        yes("block_largest_9", "block", "another one on top of it",
            self.block(9, 0, self.hash_of("block_largest"), sixty_four, 45))

        no("block", "inconsistent", "another root of the identifiers", set={"header.txs_root": "00" * 48})
        no("block", "inconsistent", "another root of the witness leaves", set={"header.witness_root": "00" * 48})
        no("block", "inconsistent", "the signature of a transaction replaced by another one",
           set={"transactions.1.signature": {"$sig": 99}})
        no("block", "inconsistent", "the public key of a transaction removed", remove=["transactions.0.public_key"])
        no("block", "inconsistent", "the last transaction repeated", set={"transactions.3": rotate})
        no("block", "inconsistent", "two transactions in the other order",
           set={"transactions.0": call, "transactions.1": {"$ref": "transfer_first"}})
        no("block_empty", "inconsistent", "a transaction added to a block that commits to none",
           set={"transactions.0": call})
        sixty_five = self.objects["block_largest"]["transactions"] + [self.objects["undelegate_stake"]]
        total = sum(sch.transaction_size(t) for t in sixty_five)
        no("block_largest", "too_long", f"one more transaction, with both roots as they should be: the 65 add up to "
           f"{total:,} bytes", set={"transactions.64": {"$ref": "undelegate_stake"}, **{
               f"header.{name}": root for name, root in self.roots(sixty_five).items()}})

        final = {"block": {"$ref": "block"}, "certificate": self.certificate("endorse", 8, 0, self.hash_of("block"))}
        yes("final_block", "final block", "the block of three transactions with the certificate that makes it final",
            final, mutate=True, maps=("certificate.signatures",), free=("block.transactions.1.params",))
        yes("final_block_later_round", "final block", "the same block made final at a later round",
            {"block": {"$ref": "block"}, "certificate": self.certificate("endorse", 8, 5, self.hash_of("block"))})
        yes("final_block_round_2", "final block", "the block first proposed at round 2, made final at that round",
            {"block": {"$ref": "block_round_2"},
             "certificate": self.certificate("endorse", 8, 2, self.hash_of("block_round_2"))})
        yes("final_block_9", "final block", "the block of level 9 with its certificate",
            {"block": {"$ref": "block_9"}, "certificate": self.certificate("endorse", 9, 0, self.hash_of("block_9"))})
        no("final_block", "inconsistent", "a certificate of pre-endorsements", set={"certificate.kind": "preendorse"})
        no("final_block", "inconsistent", "a certificate for another level", set={"certificate.level": 9})
        no("final_block", "inconsistent", "a certificate for another block", set={"certificate.block_hash": level7})
        no("final_block_round_2", "inconsistent", "a certificate of a round before the payload round",
           set={"certificate.round": 1})

    def frames(self) -> None:
        yes, no, limit, level7 = self.yes, self.no, LIMITS, self.level7
        level8, network = self.hash_of("block"), self.network_id.hex()
        yes("frame_hello", "frame", "what a node says first: its network and the level of its head",
            {"kind": "hello", "network_id": network, "level": 7}, mutate=True)
        yes("frame_hello_genesis", "frame", "the same from a node that holds the genesis alone",
            {"kind": "hello", "network_id": network, "level": 0})
        yes("frame_hello_highest", "frame", "the same at the highest level",
            {"kind": "hello", "network_id": network, "level": INT_MAX})
        yes("frame_proposal", "frame", "a new payload proposed at round 0",
            {"kind": "proposal", "block": {"$ref": "block"}, "proposal": self.message("propose", 8, 0, level8, 50)},
            mutate=True, free=("block.transactions.1.params",))
        proof = self.certificate("preendorse", 8, 1, level8)
        yes("frame_proposal_again", "frame", "the same payload proposed again at round 3, with the certificate of "
            "pre-endorsements of round 1",
            {"kind": "proposal", "block": {"$ref": "block"},
             "proposal": self.message("propose", 8, 3, level8, 51, valid_round=1), "proof": proof},
            mutate=True, maps=("proof.signatures",), free=("block.transactions.1.params",))
        round_2 = self.hash_of("block_round_2")
        yes("frame_proposal_again_round_2", "frame", "a payload first proposed at round 2, proposed again at round 4 "
            "with the certificate of round 3",
            {"kind": "proposal", "block": {"$ref": "block_round_2"},
             "proposal": self.message("propose", 8, 4, round_2, 54, valid_round=3),
             "proof": self.certificate("preendorse", 8, 3, round_2)})
        yes("frame_proposal_twice_again", "frame", "the same payload as at round 3, proposed again at round 5 with the "
            "certificate of round 3, whose pre-endorsements sign the valid round 1",
            {"kind": "proposal", "block": {"$ref": "block"},
             "proposal": self.message("propose", 8, 5, level8, 55, valid_round=3),
             "proof": self.certificate("preendorse", 8, 3, level8, valid_round=1)})
        yes("frame_consensus_again", "frame", "a pre-endorsement of a block proposed again",
            {"kind": "consensus", "msg": self.message("preendorse", 8, 3, level8, 56, valid_round=1)})
        yes("frame_consensus", "frame", "a vote",
            {"kind": "consensus", "msg": self.message("endorse", 8, 0, level8, 52)}, mutate=True)
        yes("frame_block", "frame", "a final block",
            {"kind": "block", "block": {"$ref": "block"}, "certificate": self.certificate("endorse", 8, 0, level8)},
            mutate=True, maps=("certificate.signatures",), free=("block.transactions.1.params",))
        yes("frame_transaction", "frame", "a transaction", {"kind": "transaction", "tx": {"$ref": "transfer"}},
            mutate=True)
        yes("frame_get_blocks", "frame", "a request for the blocks of levels 8 to 519",
            {"kind": "get_blocks", "from": 8, "to": 519}, mutate=True)
        yes("frame_get_one_block", "frame", "a request for the first block after the genesis",
            {"kind": "get_blocks", "from": 1, "to": 1})
        yes("frame_get_last_block", "frame", "a request for the block of the highest level",
            {"kind": "get_blocks", "from": INT_MAX, "to": INT_MAX})
        yes("frame_blocks", "frame", "two final blocks, of levels 8 and 9",
            {"kind": "blocks", "blocks": [{"$ref": "final_block"}, {"$ref": "final_block_9"}]}, mutate=True,
            maps=("blocks.0.certificate.signatures", "blocks.1.certificate.signatures"),
            free=("blocks.0.block.transactions.1.params",))
        yes("frame_blocks_none", "frame", "the answer of a node that has none of the blocks asked for",
            {"kind": "blocks", "blocks": []})
        largest = self.hash_of("block_largest")
        yes("frame_proposal_largest", "frame", "the largest block proposed again with a proof of 1,024 signatures, "
            "those of its first round",
            {"kind": "proposal", "block": {"$ref": "block_largest"},
             "proposal": self.message("propose", 8, 1, largest, 53, valid_round=0),
             "proof": self.certificate("preendorse", 8, 0, largest, limit["certificate_signatures"])})
        yes("frame_proposal_largest_again", "frame", "the largest block proposed again a second time, with a proof of "
            "1,024 signatures of a round where it was proposed again: the heaviest frame that carries one block, at "
            "these levels and rounds",
            {"kind": "proposal", "block": {"$ref": "block_largest"},
             "proposal": self.message("propose", 8, 2, largest, 57, valid_round=1),
             "proof": self.certificate("preendorse", 8, 1, largest, limit["certificate_signatures"], valid_round=0)})

        no("frame_hello", "bad_text", "a kind of frame that does not exist", set={"kind": "ping"})
        no("frame_hello", "bad_text", "a network identifier of 63 characters", set={"network_id": network[:-1]})
        no("frame_hello", "bad_text", "a network identifier of 65 characters", set={"network_id": network + "0"})
        no("frame_hello", "bad_text", "a network identifier in capital letters", set={"network_id": network.upper()})
        no("frame_hello", "unknown_field", "a member of another frame", set={"from": 1})
        no("frame_hello", "out_of_range", "a negative level", set={"level": -1})
        no("frame_proposal", "bad_text", "a vote sent as a proposal", set={"proposal.kind": "endorse"})
        no("frame_proposal", "inconsistent", "a proposal for another level", set={"proposal.level": 9})
        no("frame_proposal", "inconsistent", "a proposal for another block", set={"proposal.block_hash": level7})
        no("frame_proposal", "inconsistent", "a new payload proposed at a round that is not its payload round",
           set={"proposal.round": 1})
        no("frame_proposal", "inconsistent", "a proof without a valid round", set={"proof": proof})
        no("frame_proposal_again", "inconsistent", "a valid round without its proof", remove=["proof"])
        no("frame_proposal_again", "inconsistent", "a proof of another round", set={"proof.round": 2})
        no("frame_proposal_again", "inconsistent", "a proof made of endorsements", set={"proof.kind": "endorse"})
        no("frame_proposal_again", "inconsistent", "a proof for another block", set={"proof.block_hash": level7})
        no("frame_proposal_again", "inconsistent", "a proof for another level", set={"proof.level": 7})
        no("frame_proposal_again_round_2", "inconsistent", "a valid round before the payload round, with its proof",
           set={"proposal.valid_round": 1, "proof.round": 1})
        no("frame_proposal_again_round_2", "inconsistent", "a valid round without its proof, at the payload round",
           remove=["proof"], set={"proposal.round": 2, "proposal.valid_round": 1})
        no("frame_proposal_twice_again", "inconsistent", "a proof whose own valid round is its round",
           set={"proof.valid_round": 3})
        no("frame_consensus_again", "inconsistent", "an endorsement with a valid round", set={"msg.kind": "endorse"})
        no("frame_proposal", "unknown_field", "the body of a block of today", set={"block.commits": []})
        no("frame_consensus", "bad_text", "a proposal sent as a vote", set={"msg.kind": "propose"})
        no("frame_block", "missing_field", "a block sent without its certificate", remove=["certificate"])
        no("frame_block", "inconsistent", "a block sent with a certificate of pre-endorsements",
           set={"certificate.kind": "preendorse"})
        no("frame_get_blocks", "out_of_range", "a request that starts at the genesis", set={"from": 0})
        no("frame_get_blocks", "inconsistent", "a request whose end is before its start", set={"to": 7})
        no("frame_get_one_block", "out_of_range", "a request that ends at the genesis", set={"to": 0})
        no("frame_blocks", "inconsistent", "twice the same block", set={"blocks.1": {"$ref": "final_block"}})
        no("frame_blocks", "inconsistent", "two blocks in the other order",
           set={"blocks.0": {"$ref": "final_block_9"}, "blocks.1": {"$ref": "final_block"}})
        level10 = {**self.objects["block_9"]["header"], "level": 10}
        no("frame_blocks", "inconsistent", "blocks of levels 8 and 10, each with its certificate",
           set={"blocks.1.block.header.level": 10, "blocks.1.certificate.level": 10,
                "blocks.1.certificate.block_hash": sch.block_hash(self.network_id, level10).hex()})
        self.frame_bound(largest)
        self.no_object("frame", "too_long", "the two largest blocks in one frame", {"kind": "blocks", "blocks": [
            {"block": {"$ref": "block_largest"}, "certificate": self.certificate("endorse", 8, 0, largest)},
            {"block": {"$ref": "block_largest_9"},
             "certificate": self.certificate("endorse", 9, 0, self.hash_of("block_largest_9"))}]})

    def frame_bound(self, largest: str) -> None:
        """The bound of a frame, to the byte: three final blocks, the last
        one with a single transaction, as long as it takes."""
        limit = LIMITS["frame_bytes"]
        second = self.block(9, 0, largest, {"$list": [63, self.largest({"$index": 200}, {"$index": 200})]}, 46)
        parent = sch.block_hash(self.network_id, self.expand(second["header"])).hex()

        def frame(size: int) -> dict:
            third = self.block(10, 0, parent, [self.origination(size, 300, 300)], 47)
            return {"kind": "blocks", "blocks": [
                {"block": {"$ref": "block_largest"}, "certificate": self.certificate("endorse", 8, 0, largest)},
                {"block": second, "certificate": self.certificate("endorse", 9, 0, parent)},
                {"block": third, "certificate": self.certificate(
                    "endorse", 10, 9, sch.block_hash(self.network_id, self.expand(third["header"])).hex())}]}

        size = 65536 + limit - len(ref.canonical_json(self.expand(frame(65536))))
        self.yes("frame_blocks_largest", "frame", f"three final blocks in a frame of {limit:,} bytes: the largest "
                 "block, a block of 63 transactions, and a block whose only transaction is as long as it takes",
                 frame(size))
        self.no("frame_blocks_largest", "too_long",
                f"the same frame with one more digit in a round: {limit + 1:,} bytes",
                set={"blocks.2.certificate.round": 10})

    def texts(self) -> None:
        network, depth = self.network_id.hex(), LIMITS["json_nesting"]
        hello = '{"kind":"hello","level":7,"network_id":"' + network + '"}'
        self.text("frame", "accepted", "the canonical encoding of the frame hello", hello)
        self.text("json", "accepted", "64 arrays, one inside the other, around a number: the number is not a level",
                  {"$concat": [{"$text": [depth, "["]}, "0", {"$text": [depth, "]"]}]})
        self.text("json", "too_deep", "65 arrays, one inside the other",
                  {"$concat": [{"$text": [depth + 1, "["]}, {"$text": [depth + 1, "]"]}]})
        self.text("json", "accepted", "64 objects, one inside the other",
                  {"$concat": [{"$text": [depth - 1, '{"a":']}, "{}", {"$text": [depth - 1, "}"]}]})
        self.text("json", "too_deep", "65 objects, one inside the other",
                  {"$concat": [{"$text": [depth, '{"a":']}, "{}", {"$text": [depth, "}"]}]})
        self.text("json", "accepted", "100 arrays side by side in one array: a level that is closed no longer counts",
                  {"$concat": ["[", {"$text": [99, "[],"]}, "[]]"]})
        self.text("json", "accepted", "100 objects side by side in one array: the same with braces",
                  {"$concat": ["[", {"$text": [99, "{},"]}, "{}]"]})
        self.text("json", "accepted", "brackets inside a string open nothing",
                  {"$concat": ['["', {"$text": [100, "[{"]}, '"]']})
        self.text("json", "accepted", "a quotation mark after a reverse solidus does not close a string",
                  {"$concat": ['["\\"', {"$text": [100, "["]}, '"]']})
        self.text("json", "too_deep", "a reverse solidus written twice is one character: the quotation mark that "
                  "follows closes the string, and 65 arrays are open",
                  {"$concat": ['["\\\\",', {"$text": [depth, "["]}, {"$text": [depth, "]"]}, "]"]})
        self.text("frame", "not_canonical", "a space after a colon", hello.replace('"level":7', '"level": 7'))
        self.text("frame", "not_canonical", "members in another order",
                  '{"level":7,"kind":"hello","network_id":"' + network + '"}')
        self.text("frame", "not_canonical", "a level written with a fraction",
                  hello.replace('"level":7', '"level":7.0'))
        self.text("frame", "not_canonical", "a level beyond 64 bits",
                  hello.replace('"level":7', '"level":9223372036854775808'))
        self.text("frame", "not_canonical", "a member written twice", hello.replace('"level":7', '"level":7,"level":7'))
        self.text("frame", "not_canonical", "a line feed after the frame", hello + "\n")
        self.text("frame", "wrong_type", "a frame that is a list", "[" + hello + "]")
        signed = sch.signed_transaction(self.objects["transfer"]).decode("utf-8")
        self.text("transaction", "accepted",
                  "the body of an injection request: a transaction in its canonical encoding",
                  {"$concat": [signed[:-1], ',"signature":"', {"$sig": 1}, '"}']})
        self.text("transaction", "not_canonical", "the same transfer with a field at null, as a transaction has today",
                  {"$concat": [signed[:-1].replace('"amount":25,', '"amount":25,"code":null,'), ',"signature":"',
                               {"$sig": 1}, '"}']})
        # The length is read first, on the bytes, whatever they are.
        for schema, name in (("transaction", "transaction_bytes"), ("frame", "frame_bytes")):
            what = "the body of a request" if schema == "transaction" else "a frame"
            self.text(schema, "not_canonical",
                      f"{what} of {LIMITS[name]:,} spaces: not too long, and not canonical JSON",
                      {"$text": [LIMITS[name], " "]})
            self.text(schema, "too_long", f"{what} of {LIMITS[name] + 1:,} spaces: too long, whatever it holds",
                      {"$text": [LIMITS[name] + 1, " "]})


    def four_bytes(self) -> None:
        """The four bytes that precede a frame: what they announce, and
        where a node stops reading."""
        limit = LIMITS["frame_bytes"]
        for prefix, why in (
            ("0000006a", "the frame hello of the texts: 106 bytes follow"),
            ("00000100", "256 bytes follow: the most significant byte comes first, or this would read 65,536"),
            ("00000000", "nothing follows; the empty text is then refused, since it is not canonical JSON"),
            ("01000000", f"{limit:,} bytes follow: the largest frame, which travels as {limit + 4:,} bytes"),
            ("01000001", f"{limit + 1:,} bytes would follow: one more than a frame holds"),
            ("7fffffff", "2,147,483,647 bytes would follow"),
            ("80000000", "2,147,483,648 bytes would follow: the four bytes are a number without a sign"),
            ("ffffffff", "4,294,967,295 bytes would follow, the most four bytes can announce"),
        ):
            try:
                self.prefixes.append({"prefix": prefix, "announces": sch.announced(bytes.fromhex(prefix)), "why": why})
            except sch.Refused as refusal:
                self.prefixes.append({"prefix": prefix, "rule": refusal.rule, "why": why})
        assert [p.get("rule", "") for p in self.prefixes] == ["", "", "", "", "too_long", "too_long", "too_long",
                                                              "too_long"]
        self.text("frame", "not_canonical", "an empty frame: four bytes that announce nothing, and nothing", "")

    def requests_and_answers(self) -> None:
        """What a node answers to a `get_blocks`, and what the node that
        asked accepts as an answer."""
        limit, top = LIMITS["frame_bytes"], sch.INT_MAX
        third = limit - sch.BLOCKS_FRAME_BYTES - 2 - 2 * 6_000_000        # what is left for a third block, to the byte

        def answer(why: str, held: list[list[int]], first: int, last: int, levels: list[int]) -> None:
            assert sch.answer(dict(map(tuple, held)), first, last) == levels, why
            assert sch.answer_verdict(first, last, levels) == "accepted", why
            self.answers.append({"held": held, "from": first, "to": last, "levels": levels, "why": why})

        def run(first: int, last: int, size: int = 5_000) -> list[list[int]]:
            return [[level, size] for level in range(first, last + 1)]

        answer("every block asked for", run(1, 5), 2, 4, [2, 3, 4])
        answer("one block asked for", run(1, 9), 7, 7, [7])
        answer("the node holds fewer blocks than were asked for", run(1, 3), 2, 9, [2, 3])
        answer("a level is missing: the answer stops before it, and the blocks after it are not sent",
               run(1, 3) + run(5, 6), 2, 6, [2, 3])
        answer("the first level asked for is missing: an empty answer, although the node holds the next ones",
               run(3, 4), 2, 4, [])
        answer("the node holds nothing", [], 1, 3, [])
        answer("the node holds nothing that high", run(1, 3), 5, 9, [])
        answer(f"three blocks that fill a frame of {limit:,} bytes, to the byte, and a fourth that is held",
               [[10, 6_000_000], [11, 6_000_000], [12, third], [13, 5_000]], 10, 13, [10, 11, 12])
        answer("the same with one byte more in the third block: two blocks",
               [[10, 6_000_000], [11, 6_000_000], [12, third + 1], [13, 5_000]], 10, 13, [10, 11])
        answer("a small block after one that does not fit is not sent in its place",
               [[10, 13_000_000], [11, 5_000_000], [12, 5_000]], 10, 12, [10])
        answer("the two highest levels there are", [[top - 1, 5_000], [top, 5_000]], top - 1, top, [top - 1, top])

        def reply(why: str, first: int, last: int, levels: list[int], rule: str = "accepted") -> None:
            assert sch.answer_verdict(first, last, levels) == rule, why
            record: dict[str, Any] = {"from": first, "to": last, "levels": levels}
            self.replies.append({**record, "why": why} if rule == "accepted" else {**record, "rule": rule, "why": why})

        reply("the levels asked for", 2, 4, [2, 3, 4])
        reply("fewer than were asked for, from the first one", 2, 9, [2, 3])
        reply("no block", 2, 4, [])
        reply("the one level asked for", 7, 7, [7])
        reply("the two highest levels there are", top - 1, top, [top - 1, top])
        reply("the first level asked for was left out", 2, 4, [3, 4], "inconsistent")
        reply("a block below the first level asked for", 2, 4, [1, 2], "inconsistent")
        reply("a block above the last level asked for", 2, 4, [2, 3, 4, 5], "inconsistent")
        reply("one level was asked for, and two come", 7, 7, [7, 8], "inconsistent")
        reply("a level is left out in the middle", 2, 6, [2, 3, 5], "inconsistent")
        reply("the levels asked for, the highest first", 2, 4, [4, 3, 2], "inconsistent")
        reply("a level twice", 2, 4, [2, 2, 3], "inconsistent")
        reply("the level asked for, then the lowest level there is", top, top, [top, 0], "inconsistent")


def build() -> dict:
    return Builder().build()


def render(vectors: dict) -> str:
    """The text of schemas.json: one vector on each line, in ASCII."""
    lines = ["{"]
    for n, (name, value) in enumerate(vectors.items()):
        comma = "," if n < len(vectors) - 1 else ""
        if isinstance(value, (list, dict)) and value:
            items = [json.dumps(item) for item in value] if isinstance(value, list) else \
                [f"{json.dumps(member)}: {json.dumps(item)}" for member, item in value.items()]
            lines.append(f" {json.dumps(name)}: " + ("[" if isinstance(value, list) else "{"))
            lines += [f"  {item}{',' if m < len(items) - 1 else ''}" for m, item in enumerate(items)]
            lines.append(" " + ("]" if isinstance(value, list) else "}") + comma)
        else:
            lines.append(f" {json.dumps(name)}: {json.dumps(value)}{comma}")
    lines.append("}")
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    FILE.write_text(render(build()), encoding="utf-8", newline="\n")
    print(f"wrote {FILE}")
