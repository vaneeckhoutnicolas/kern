# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Builds tests/vectors/kern/signed.json, vectors of structure version 1 whose signatures are real.

Not a test file and not the node. The vectors of tests/vectors/kern/schemas.json
hold fillers where signatures stand: a schema verifies none, so no vector
there says what a signature makes of a block. This file holds states, whole
blocks, headers, propose messages, votes, certificates, final blocks and
rollup batches whose signatures are real, made by two programs: this one
signs half of them with kern.keys, and the Go program kept next to the file
signs the other half, in its deterministic mode. Each vector is a valid
object, or one change away from one, two where it holds the order of the
rules, and says the verdict that gives (docs/api-stability.md, sections 9.6,
9.7, 9.14, 9.16, 9.17 and 9.20).

What this program swears, it writes by construction, asks kern.transition,
kern.state and kern.schemas for while it builds, and stops on a verdict of
theirs that is not the one it wrote: whether each whole block is valid, or
the rule and the transaction that make it invalid; what each report of an
offence does; the first rule each header, propose message, vote,
certificate and final block breaks, or none; what a certificate of a block
that changes the weights gives on the state before that block and on the
state after it; whether each set of weights holds the quorum; and whether
each rollup batch is signed by the key the registry holds for its
sequencer at the level of its vector. What it takes from the
two modules and writes as they give it: the state a valid block leads to,
its root and the operations that fail, the number of each draw and the
validator it names, the backup key of each level, and the certificate a
node keeps of a certificate. The Go program judges all of it with tables
of its own: once the file is written, this program runs it on the file,
`go run profile_check.go -signed signed.json`, and fails with it, putting
back the file it found, as it does when anything stops the Go program
before it answers. tests/test_signed_vectors.py reads the file with
the two modules, and the continuous integration runs the Go program on it:
both must give the same verdicts and the same roots.

Every signature of the file comes with a record of what was signed: by
which identity, for which purpose, in the context of which network, which
bytes, by which program, and the byte that was turned over where a
signature is damaged on purpose. The signatures made here are drawn at
random, so the file is kept as it is written: given the signatures it
holds, this program writes it again, to the byte, and the Go program makes
its half again, to the byte.

The fee floor is on in every state of the file, at the two values of the
first state of the vectors, and the fee of each transaction is the floor of
that transaction at the longest length of its signatures. The two values
are arguments: if they change, one command builds the file again, and asks
the Go program for its half:

    python tests/signed_vectors.py [--fee-floor-base N] [--fee-floor-per-byte N] [--go PROGRAM]

PROGRAM is the `go` command, by default the one on the path, run in
tests/vectors/kern as `go run profile_check.go -signer`. With `--check`
the program builds the file again with the fee floor the file names,
writes nothing, and compares what does not depend on a signature made in
Python, the half the Go program signed among it, with the file: the same
text, to the byte.
"""

from __future__ import annotations

import argparse
import copy
import functools
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1  # noqa: E402
import emergency_world  # noqa: E402
import identities_v1  # noqa: E402
from kern import continuity, emergency, keys, schemas, transition  # noqa: E402
from kern import state as kern_state  # noqa: E402
from kern.evm import Op, execute  # noqa: E402

FILE = Path(__file__).resolve().parent / "vectors" / "kern" / "signed.json"
NETWORK = identities_v1.NETWORK
OTHER = bytes(range(0xC0, 0xE0))                 # another network: what a signature made for it signs nothing here
INT_MAX = 2**63 - 1
# The fee floor of every state of the file: the values of the first state of the vectors, turned on.
FLOOR = {"fee_floor_base": 100, "fee_floor_per_byte": 2}
STAKE, FUNDS = chain_v1.STAKE, chain_v1.FUNDS
MLDSA_BYTES = keys.SIGNATURE_MIN_BYTES - 8      # the ML-DSA part of a signature: its first 3,309 bytes
LONGEST = "ksig1." + "A" * (keys.SIGNATURE_TEXT_MAX_CHARACTERS - len("ksig1."))     # the longest signature text
PROGRAMS = ("python", "go")
JUDGE = ["run", "profile_check.go", "-signed", FILE.name]   # what reads the file once it is written, as the CI does
FAMILIES = ("blocks", "headers", "proposals", "votes", "certificates", "final_blocks", "state_before", "kept", "draws",
            "quorums", "backup_keys", "batches")
VALIDATORS = (0, 1, 2, 3)                        # the numbered identities of the validators
ACCOUNT, RECIPIENT, ROTATED, ROTATED_VALIDATOR = 20, 21, 22, 23
LATER_KEYS = (24, 25)                            # the keys of two rotations in a registry built by hand
ROTATING = 26                                    # the new key of a validator that rotates its key in a block
# The program a rollup batch of the file executed, on the Mini-EVM: five plus seven, times two.
PROGRAM = bytes([Op.PUSH1, 5, Op.PUSH1, 7, Op.ADD, Op.PUSH1, 2, Op.MUL, Op.STOP])

Sign = Callable[[int, str, bytes, bytes], bytes]  # identity, purpose, network of the context, message: a signature


class Python:
    """Signs with kern.keys: the identity of a number, on the network of
    the vectors, in the context of the network given."""

    def __call__(self, number: int, purpose: str, context: bytes, message: bytes) -> bytes:
        return identities_v1.identity(number)._key.sign(message, keys.signing_context(purpose, context))


class Go:
    """Asks the Go program kept next to the file to sign, one request at a
    time, as `go run profile_check.go -signer` reads them."""

    def __init__(self, command: str) -> None:
        self.process = subprocess.Popen([command, "run", "profile_check.go", "-signer"], cwd=FILE.parent,
                                        stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)

    def __call__(self, number: int, purpose: str, context: bytes, message: bytes) -> bytes:
        assert self.process.stdin is not None and self.process.stdout is not None
        self.process.stdin.write(f"{identities_v1.seed(number).hex()} {NETWORK.hex()} {context.hex()} {purpose} "
                                 f"{message.hex()}\n")
        self.process.stdin.flush()
        answer = self.process.stdout.readline().strip()
        if not answer:
            raise RuntimeError("the Go program gave no signature")
        return bytes.fromhex(answer)

    def close(self) -> None:
        assert self.process.stdin is not None
        self.process.stdin.close()
        if self.process.wait() != 0:
            raise RuntimeError("the Go program that signs stopped with an error")


class Replay:
    """Gives back the signatures a file holds, each for the request its
    record names: what lets tests/test_signed_vectors.py see that the file
    is what this program writes."""

    def __init__(self, document: dict, program: str) -> None:
        self.held: dict[tuple, bytes] = {}
        for record in document["signatures"]:
            if record["by"] != program:
                continue
            signature = bytearray(keys.signature_from_text(_at(document, record["at"])))
            if "changed" in record:
                signature[record["changed"]] ^= 1
            request = (record["signer"], record["purpose"], OTHER if record["network"] == "other" else NETWORK,
                       bytes.fromhex(record["message"]))
            if self.held.setdefault(request, bytes(signature)) != bytes(signature):
                raise ValueError(f"two signatures for one request: {record['at']}")

    def __call__(self, number: int, purpose: str, context: bytes, message: bytes) -> bytes:
        return self.held[number, purpose, context, message]


def _at(document: Any, path: str) -> Any:
    """The value at a path of the file: names and positions, separated by dots."""
    for step in path.split("."):
        document = document[int(step)] if isinstance(document, list) else document[step]
    return document


class Identity:
    """An identity of the vectors as the helpers of the tests take one
    (tests/chain_v1.py): its address and its keys, those of the numbered
    identity of tests/identities_v1.py, and its signatures, which one of
    the two programs makes."""

    def __init__(self, build: Build, number: int, program: str) -> None:
        pair = identities_v1.identity(number)
        self.build, self.number, self.program = build, number, program
        self.network_id, self.public_key, self.backup_key, self.address = (pair.network_id, pair.public_key,
                                                                           pair.backup_key, pair.address)

    def sign(self, message: bytes, purpose: str) -> bytes:
        return self.build.sign(self.program, self.number, purpose, NETWORK, message)

    def elsewhere(self, message: bytes, purpose: str) -> str:
        """Its signature of these bytes for a purpose, made for another network."""
        return keys.signature_text(self.build.sign(self.program, self.number, purpose, OTHER, message))


class Build:
    """One build of the file: what it holds so far, and every signature it
    made, with what was signed."""

    def __init__(self, floor: dict, programs: dict[str, Sign]) -> None:
        self.floor, self.programs = floor, programs
        self.made: dict[tuple, bytes] = {}
        self.records: dict[bytes, dict] = {}
        self.states: dict[str, dict] = {}
        self.used: set[int] = set()
        self.file: dict[str, Any] = {name: [] for name in FAMILIES}

    # -- signatures ----------------------------------------------------------

    def sign(self, program: str, number: int, purpose: str, context: bytes, message: bytes) -> bytes:
        """The signature of a program for a request: made once, and the same
        whenever the same bytes are asked for again."""
        request = (program, number, purpose, context, message)
        if request not in self.made:
            signature = self.programs[program](number, purpose, context, message)
            self.made[request] = signature
            self.records[signature] = {"by": program, "signer": number, "purpose": purpose,
                                       "network": "this" if context == NETWORK else "other", "message": message.hex()}
        self.used.add(number)
        return self.made[request]

    def damaged(self, text: str, part: str) -> str:
        """A signature with one byte turned over: in its ML-DSA part, or in
        the last byte of its ECDSA part, which is in `s`. The text stays one
        a schema reads."""
        signature = bytearray(keys.signature_from_text(text))
        place = 100 if part == "mldsa" else len(signature) - 1
        assert (place < MLDSA_BYTES) == (part == "mldsa")
        signature[place] ^= 1
        record = self.records[keys.signature_from_text(text)]
        self.records[bytes(signature)] = {**record, "changed": place}
        return keys.signature_text(bytes(signature))

    def identity(self, number: int, program: str) -> Identity:
        return Identity(self, number, program)

    # -- what the helpers build, with the fee floor on -----------------------

    def first_state(self, validators: list, funded: dict, constants: Optional[dict] = None) -> dict:
        return chain_v1.first_state(validators, funded, {"fee_floor_enabled": True, **self.floor}, constants or {})

    def fee(self, tx: dict) -> int:
        """The floor of a transaction at the longest length of its
        signatures, those of the votes a report quotes among them: a fee
        its block always charges, and that no signature drawn at random
        changes."""
        longest = {**tx, "signature": LONGEST}
        if tx["kind"] == "rotate_key":
            longest["second_signature"] = LONGEST
        if tx["kind"] == "slash_consensus_equivocation":
            longest["params"] = {name: {**vote, "signature": LONGEST} for name, vote in tx["params"].items()}
        fee = 0
        for _ in range(4):                          # the size of a transaction counts the digits of its fee
            fee = self.floor["fee_floor_base"] + self.floor["fee_floor_per_byte"] * \
                schemas.transaction_size({**longest, "fee": fee})
        return fee

    def sent(self, pair: Identity, kind: str, nonce: int, signer: Optional[Identity] = None, carry: bool = False,
             **fields: Any) -> dict:
        tx = {"kind": kind, "sender": pair.address, "nonce": nonce, "fee": 0, "gas_limit": 10_000,
              "chain_id": chain_v1.CHAIN, **fields, **(chain_v1.carried(pair) if carry else {})}
        tx["fee"] = self.fee(tx)
        return {**tx, "signature": schemas.sign_transaction(signer or pair, tx)}

    def resigned(self, tx: dict, signer: Identity, purpose: str = "kern.tx") -> dict:
        unsigned = {name: value for name, value in tx.items() if name != "signature"}
        return {**unsigned, "signature": keys.signature_text(signer.sign(schemas.signed_transaction(tx), purpose))}

    def rotation(self, pair: Identity, nonce: int, newer: Identity, carry: bool = False) -> dict:
        params = {"new_public_key": keys.public_key_text(newer.public_key),
                  "new_backup_key": keys.backup_key_text(hashlib.sha3_384(newer.public_key).digest())}
        tx = self.sent(pair, "rotate_key", nonce, None, carry, params=params)
        return {**tx, "second_signature": schemas.sign_transaction(newer, tx, "kern.rotate")}

    def keep(self, name: str, value: dict) -> str:
        """A state of the file, under its name: the same object each time it is named."""
        kern_state.check("state", value, NETWORK)
        if self.states.setdefault(name, value) != value:
            raise ValueError(f"two states under one name: {name}")
        return name

    # -- the families --------------------------------------------------------

    def whole(self, why: str, program: str, before: str, block: dict, rule: Optional[str] = None,
              at: Optional[int] = None, after: Optional[str] = None, did: Optional[dict] = None,
              object_at: Optional[int] = None, form: Optional[str] = "block") -> Optional[dict]:
        """A whole block on a state of the file, with the verdict its
        construction gives: valid, with the state it leads to, the
        operations that fail and what each report does; or the rule that
        makes it invalid, at a transaction, or at an object of an
        emergency that it carries, or, for a block that has not the schema
        of its regime, the rule that this schema names, and its place where
        a transaction breaks it. `form` is the schema the block has: that
        of a block of normal operation where the vector says none, that of
        a block of an emergency, or none at all."""
        value = self.states[before]
        if form == "emergency block":
            emergency.check(form, block, NETWORK)
        elif form is not None:
            schemas.check(form, block, NETWORK)
        answer = transition.apply(NETWORK, value, block)
        record: dict[str, Any] = {"why": why, "signed_by": program, "from": before, "block": block,
                                  **({} if form == "block" else {"form": form})}
        if rule is not None:
            place = {name: number for name, number in (("at", at), ("object", object_at)) if number is not None}
            if answer != {"valid": False, "rule": rule, **place}:
                raise ValueError(f"{why}: kern.transition says {answer}, the vector {rule} at {place}")
            record.update(rule=rule, **place)
            self.file["blocks"].append(record)
            return None
        if not answer["valid"]:
            raise ValueError(f"{why}: kern.transition says {answer}")
        reports = _reports(value, block)
        if did is not None and reports != did:
            raise ValueError(f"{why}: the reports do {reports}, the vector says {did}")
        assert after is not None
        record["then"] = {"state": self.keep(after, answer["state"]), "state_root": block["header"]["state_root"],
                          "failed": answer["failed"], **({"did": reports} if reports else {})}
        self.file["blocks"].append(record)
        return answer["state"]

    def judged(self, family: str, why: str, program: str, rule: Optional[str], breaks: Optional[list] = None,
               variant: Optional[dict] = None, **given: Any) -> None:
        """A header, a propose message, a vote, a certificate or a final
        block on a state of the file, with the rule its construction
        breaks, or none. An object that breaks two rules says both
        (`breaks`), in the order of section 9.6: its verdict is the first,
        and `variant`, the same object without the first change, breaks
        the second. `with_block` is the place in `blocks` of the whole
        block it is judged with, on the same state: the validators whose
        withdrawals that block carries count for it."""
        if "with_block" in given:
            whole = self.file["blocks"][given["with_block"]]
            assert whole["from"] == given["state"], why
            given = {**given, "lifted": transition.lifted_by(NETWORK, self.states[given["state"]], whole["block"])}
        answer = _verdict(family, self.states[given["state"]], given)
        if answer != rule:
            raise ValueError(f"{why}: kern.transition says {answer}, the vector {rule}")
        given = {name: item for name, item in given.items() if name != "lifted"}
        record = {"why": why, "signed_by": program, **given, "rule": rule}
        if breaks is not None:
            assert variant is not None and len(breaks) == 2 and breaks[0] == rule
            alone = _verdict(family, self.states[given["state"]], {**given, **variant})
            if alone != breaks[1]:
                raise ValueError(f"{why}: without its first change, kern.transition says {alone}, the vector "
                                 f"{breaks[1]}")
            record["breaks"] = list(breaks)
        self.file[family].append(record)


def _verdict(family: str, value: dict, given: dict) -> Optional[str]:
    """What kern.transition says of a header, a propose message, a vote, a
    certificate or a final block on a state."""
    lifted = given.get("lifted", transition.NOBODY)
    if family == "headers":
        return transition.header_rule(NETWORK, value, given["parent"], given["header"], lifted)
    if family == "proposals":
        return transition.propose_rule(NETWORK, value, given["parent"], given["message"], lifted)
    if family == "votes":
        return transition.vote_rule(NETWORK, value, given["vote"], lifted)
    if family == "certificates":
        return transition.certificate_rule(NETWORK, value, given["certificate"], lifted)
    return transition.final_block_rule(NETWORK, value, given["parent"], given["final_block"])


def _first(build: Build, name: str) -> dict:
    """What a vector says of the parent of a block of level 1: the nine
    fields of the block of level 0 of the genesis of a first state of the
    file, and the moment of that genesis."""
    return {"parent": kern_state.first_header(chain_v1.genesis(build.states[name])),
            "genesis_timestamp": chain_v1.MOMENT}


class _Asked(transition.Verifier):
    """This module's verifier, which keeps what it answered for the votes of reports."""

    def __init__(self) -> None:
        self.answered: list[bool] = []

    def evidence(self, network_id: bytes, key: Optional[bytes], vote: Any) -> bool:
        self.answered.append(super().evidence(network_id, key, vote))
        return self.answered[-1]


def _reports(value: dict, block: dict) -> dict:
    """What each report of a block of one transaction does: `reported`, or
    the rule that makes it fail. The rules of section 9.17 that a report
    breaks without its signatures are those the module names on the tables
    of the state; `votes_not_signed` is said where they all hold and the
    votes do not verify with the key of their level."""
    reports = [position for position, tx in enumerate(block["transactions"])
               if tx["kind"] == "slash_consensus_equivocation"]
    if not reports:
        return {}
    assert reports == [0] and len(block["transactions"]) == 1
    tx = block["transactions"][0]
    tables = {name: value[name] for name in transition.SLASHED_TABLES if name != "protocol"}
    tables.update(level=value["level"] + 1, protocol=value["governance"]["protocol"], regimes=value["regimes"],
                  **{name: value["constants"][name] for name in ("report_window_blocks", "weight_period_blocks",
                                                                 "backup_key_delay_blocks")})
    unsigned = transition.slash(tables, [{"sender": tx["sender"], "kind": tx["kind"], "params": tx["params"]}])
    asked = _Asked()
    answer = transition.apply_verified_by(asked, NETWORK, value, block)
    did = unsigned["did"][0]
    if did in ("reported", "due_out_of_range", "pending_full", "nothing_to_take") and False in asked.answered:
        did = transition.EVIDENCE_RULE
    assert (did == "reported") == (answer["failed"] == []), (did, answer)
    assert (did in transition.SLASH_RULES) == (asked.answered == [])
    return {"0": did}


def _hash(header: dict) -> str:
    return schemas.block_hash(NETWORK, header).hex()


def _drawn(pairs: list, value: dict, parent: dict, round_: int = 0) -> Identity:
    """The validator the draw names for a round of the level after a state, on the seed of its epoch. `parent`,
    the header that left the state, is given and is not read: the draw reads the state alone."""
    named = transition.proposer(NETWORK, value, transition.draw_entry(value), round_)
    return next(pair for pair in pairs if pair.address == named)


def _resigned_header(build: Build, header: dict, signer: Identity, **changed: Any) -> dict:
    unsigned = {**{name: value for name, value in header.items() if name != "signature"}, **changed}
    return {**unsigned, "signature": schemas.sign_header(signer, unsigned)}


def _signed_message(message: dict, signer: Identity, **changed: Any) -> dict:
    unsigned = {**{name: value for name, value in message.items() if name != "signature"}, **changed}
    return {**unsigned, "signature": schemas.sign_message(signer, unsigned)}


# ---------------------------------------------------------------------------
# The cases
# ---------------------------------------------------------------------------

def _first_transactions(build: Build, program: str) -> tuple[dict, dict]:
    """Section 9.16, the eighth rule of what a block charges: the first
    transaction of an account, verified with the key it carries, then
    another of the same account, verified with the key the first recorded;
    and each one change away, which makes the block invalid at that
    transaction. Returns the valid block and the state it leads to."""
    validators = [build.identity(number, program) for number in VALIDATORS]
    account, recipient = build.identity(ACCOUNT, program), build.identity(RECIPIENT, program)
    funded = {**{pair.address: FUNDS for pair in validators}, account.address: FUNDS, recipient.address: FUNDS}
    first = build.keep("first", build.first_state([(pair, STAKE) for pair in validators], funded))
    value = build.states[first]
    parent = kern_state.first_header(chain_v1.genesis(value))
    proposer = _drawn(validators, value, parent)
    opening = build.sent(account, "transfer", 0, carry=True, recipient=recipient.address, amount=5)
    following = build.sent(account, "transfer", 1, recipient=recipient.address, amount=7)

    def made(transactions: list) -> dict:
        return chain_v1.block(value, parent, proposer, transactions)

    valid = made([opening, following])
    after = build.whole("the first transaction of an account, with its two keys, then another of that account",
                        program, first, valid, after="first_1")
    assert after is not None
    for why, transactions, at in (
            ("the ML-DSA part of the signature of the second transaction damaged",
             [opening, {**following, "signature": build.damaged(following["signature"], "mldsa")}], 1),
            ("the ECDSA part of the signature of the second transaction damaged",
             [opening, {**following, "signature": build.damaged(following["signature"], "ecdsa")}], 1),
            ("the ML-DSA part of the signature of the first transaction damaged: it is verified with the key it "
             "carries", [{**opening, "signature": build.damaged(opening["signature"], "mldsa")}, following], 0),
            ("the second transaction signed by the key of its sender for another purpose, kern.header",
             [opening, build.resigned(following, account, "kern.header")], 1),
            ("the second transaction signed by the key of its sender for another network",
             [opening, {**following, "signature": account.elsewhere(schemas.signed_transaction(following),
                                                                     "kern.tx")}], 1),
            ("the second transaction signed by the key of another account, a validator",
             [opening, build.resigned(following, validators[1])], 1),
            ("the first transaction signed by a key that is not the one it carries",
             [build.resigned(opening, recipient), following], 0)):
        build.whole(why, program, first, made(transactions), "wrong_signature", at)
    return valid, after


def _rotations(build: Build, program: str, parent_block: dict) -> None:
    """Note, section 6.4, and section 9.16, what a rotation does: in the
    block of level H the key that is replaced signs, the rotation itself
    and what its sender sends after it; the new key signs from H + 1. A
    second signature that the new key did not make, or that it made in
    another context, makes the block invalid."""
    validators = [build.identity(number, program) for number in VALIDATORS]
    account, recipient = build.identity(ACCOUNT, program), build.identity(RECIPIENT, program)
    newer = build.identity(ROTATED, program)
    value, parent = build.states["first_1"], parent_block["header"]
    proposer = _drawn(validators, value, parent)
    change = build.rotation(account, 2, newer)
    after = build.sent(account, "transfer", 3, recipient=recipient.address, amount=1)
    rotated = chain_v1.block(value, parent, proposer, [change, after])
    two = build.whole("a rotation at level 2, its second signature by the new key, then a transaction of the same "
                      "account signed by the key that is replaced, which is the key of level 2", program, "first_1",
                      rotated, after="rotated_2")
    assert two is not None
    build.whole("the same block, the transaction after the rotation signed by the new key, which signs from level 3",
                program, "first_1", chain_v1.block(value, parent, proposer, [change, build.resigned(after, newer)]),
                "wrong_signature", 1)
    second_by_old = {**change, "second_signature": schemas.sign_transaction(account, change, "kern.rotate")}
    build.whole("a rotation whose second signature is made by the key it replaces: the block is invalid, the "
                "operation has not failed", program, "first_1",
                chain_v1.block(value, parent, proposer, [second_by_old, after]), "wrong_signature", 0)
    second_as_tx = {**change, "second_signature": keys.signature_text(newer.sign(schemas.signed_transaction(change),
                                                                                  "kern.tx"))}
    build.whole("a rotation whose second signature is made by the new key in the context kern.tx", program,
                "first_1", chain_v1.block(value, parent, proposer, [second_as_tx, after]), "wrong_signature", 0)
    proposer = _drawn(validators, two, rotated["header"])
    later = build.sent(account, "transfer", 4, signer=newer, recipient=recipient.address, amount=1)
    build.whole("the block of level 3: a transaction signed by the new key", program, "rotated_2",
                chain_v1.block(two, rotated["header"], proposer, [later]), after="rotated_3")
    build.whole("the block of level 3: the same transaction signed by the key the rotation replaced", program,
                "rotated_2", chain_v1.block(two, rotated["header"], proposer, [build.resigned(later, account)]),
                "wrong_signature", 0)


def _reported(build: Build, program: str) -> None:
    """Section 9.17: the two votes a report quotes are signed with the key
    the registry held for their validator at their level. A state of level
    1,000 in which a validator rotated at level 800: its votes of level 800
    are verified with the key it had then, and its votes of level 801 with
    the new one. A report whose votes are not so signed fails, and its
    block stays valid; a report that breaks a rule of the list before it
    fails for that rule, whatever its signatures."""
    validators = [build.identity(number, program) for number in VALIDATORS]
    account, newer = build.identity(ACCOUNT, program), build.identity(ROTATED_VALIDATOR, program)
    offender = validators[3]
    value = json.loads(json.dumps(build.states["first_1"]))
    value["level"] = 1_000
    value["keys"][offender.address].append({"from": 801, "public_key": keys.public_key_text(newer.public_key),
                                            "backup_key": keys.backup_key_text(
                                                hashlib.sha3_384(newer.public_key).digest())})
    value["nonces"][offender.address] = 1          # its rotation was its one transaction
    reported = build.keep("reported", value)
    parent = {"version": 1, "level": 1_000, "payload_round": 0, "timestamp": chain_v1.MOMENT + 1_000,
              "parent_hash": "ab" * 48, "state_root": kern_state.state_root(NETWORK, value).hex(),
              "txs_root": keys.merkle_root(NETWORK, []).hex(), "witness_root": keys.merkle_root(NETWORK, []).hex(),
              "draw_salt": "5a" * 16,
              "proposer": validators[0].address}
    proposer = _drawn(validators, value, parent)
    nonce = value["nonces"][account.address]

    def vote(level: int, block_hash: str, signer: Identity) -> dict:
        return chain_v1.vote(offender, "endorse", level, 0, block_hash, signer)

    def report(why: str, first: dict, second: dict, did: str) -> None:
        tx = build.sent(account, "slash_consensus_equivocation", nonce, params={"msg_a": first, "msg_b": second})
        block = chain_v1.block(value, parent, proposer, [tx])
        build.whole(why, program, reported, block, after=f"reported_{len(build.file['blocks'])}", did={"0": did})

    old_a, old_b = vote(800, "11" * 48, offender), vote(800, "22" * 48, offender)
    report("two votes of level 800 signed by the key the validator had at that level, before its rotation",
           old_a, old_b, "reported")
    report("the same votes signed by the key that is current now, from level 801", vote(800, "11" * 48, newer),
           vote(800, "22" * 48, newer), "votes_not_signed")
    report("the same votes, the ML-DSA part of the signature of the second one damaged", old_a,
           {**old_b, "signature": build.damaged(old_b["signature"], "mldsa")}, "votes_not_signed")
    report("two votes of level 801 signed by the new key, which is the key of that level",
           vote(801, "11" * 48, newer), vote(801, "22" * 48, newer), "reported")
    report("two votes of level 600 signed by the key of their level: too old, whatever the signatures",
           vote(600, "11" * 48, offender), vote(600, "22" * 48, offender), "too_old")
    report("two votes of level 600 signed by a key that is not the one of their level: too old, the rule that comes "
           "first", vote(600, "11" * 48, newer), vote(600, "22" * 48, newer), "too_old")


def _reported_by_go(build: Build) -> None:
    """Sections 9.6 and 9.17: a pre-endorsement signs its valid round in a
    report too, where the two votes of a validator enter the chain. On the
    state of the reports above, two pre-endorsements of level 800 and round
    3: for two blocks, the first under a valid round; for one block under
    two valid rounds; and the first two again, the valid round taken away."""
    program = "go"
    validators = [build.identity(number, program) for number in VALIDATORS]
    account, offender = build.identity(ACCOUNT, program), validators[3]
    value = build.states["reported"]
    root = keys.merkle_root(NETWORK, []).hex()
    parent = {"version": 1, "level": value["level"], "payload_round": 0,
              "timestamp": chain_v1.MOMENT + value["level"], "parent_hash": "ab" * 48,
              "state_root": kern_state.state_root(NETWORK, value).hex(), "txs_root": root, "witness_root": root,
              "draw_salt": "5a" * 16, "proposer": validators[0].address}
    proposer = _drawn(validators, value, parent)

    def vote(block_hash: str, valid_round: Optional[int] = None) -> dict:
        return chain_v1.vote(offender, "preendorse", 800, 3, block_hash, valid_round=valid_round)

    def report(why: str, first: dict, second: dict, did: str) -> None:
        tx = build.sent(account, "slash_consensus_equivocation", value["nonces"][account.address],
                        params={"msg_a": first, "msg_b": second})
        block = chain_v1.block(value, parent, proposer, [tx])
        build.whole(why, program, "reported", block, after=f"reported_{len(build.file['blocks'])}", did={"0": did})

    under, without = vote("11" * 48, 1), vote("22" * 48)
    report("two pre-endorsements of level 800 for two blocks, the first of a block proposed again: it signs the valid "
           "round 1", under, without, "reported")
    report("two pre-endorsements of one block under two valid rounds, 1 and 2: no offence", under,
           vote("11" * 48, 2), "not_an_offence")
    report("the two pre-endorsements for two blocks, the valid round of the first taken away",
           {name: item for name, item in under.items() if name != "valid_round"}, without, "votes_not_signed")


def _retired(build: Build, program: str) -> None:
    """Section 9.14: a signature of scheme 1 counts for nothing from the
    level at which an emergency retires that scheme. A state of level
    1,000, the first of an emergency: what the keys of the registry sign
    for the level after it verifies with them, and is refused all the
    same."""
    validators = [build.identity(number, program) for number in VALIDATORS]
    account = build.identity(ACCOUNT, program)
    value = json.loads(json.dumps(build.states["first_1"]))
    value["level"] = 1_000
    value["regimes"].append({"regime": "emergency", "level": 1_000, "crisis": 1})
    value["schemes"] = [{"scheme": 1, "status": "retired", "retired_at": 1_000}, {"scheme": 2, "status": "active"},
                        {"scheme": 3, "status": "active"}]
    retired = build.keep("retired", value)
    parent = {"version": 1, "level": 1_000, "payload_round": 0, "timestamp": chain_v1.MOMENT + 1_000,
              "parent_hash": "ab" * 48, "state_root": kern_state.state_root(NETWORK, value).hex(),
              "txs_root": keys.merkle_root(NETWORK, []).hex(), "witness_root": keys.merkle_root(NETWORK, []).hex(),
              "draw_salt": "5a" * 16, "proposer": validators[0].address}
    parent["signature"] = schemas.sign_header(validators[0], parent)
    proposer = _drawn(validators, value, parent)
    tx = build.sent(account, "transfer", value["nonces"][account.address], recipient=validators[0].address, amount=1)
    build.whole("a transaction signed by the hybrid key of its sender, in an emergency", program, retired,
                chain_v1.block(value, parent, proposer, [tx]), "bad_signature")
    block = chain_v1.block(value, parent, proposer, [])
    block_hash = _hash(block["header"])
    on = {"state": retired, "parent": parent}
    build.judged("headers", "a header signed by the hybrid key of its proposer, in an emergency", program,
                 "wrong_header_signature", **on, header=block["header"])
    build.judged("proposals", "a propose message signed by the hybrid key of its proposer, in an emergency", program,
                 "wrong_message_signature", **on, message=chain_v1.proposal(proposer, 1_001, 0, block_hash))
    build.judged("votes", "an endorsement signed by the hybrid key of its validator, in an emergency", program,
                 "wrong_message_signature", state=retired,
                 vote=chain_v1.vote(validators[1], "endorse", 1_001, 0, block_hash))
    build.judged("certificates", "the endorsements of four validators, each signed by its hybrid key, in an "
                 "emergency", program, "wrong_message_signature", state=retired,
                 certificate=_certified(build, program, validators, block, [0, 1, 2, 3]))


# The signatures of hash based keys are made here alone, each once, in the deterministic variant of FIPS 205: the file
# is built again with the same bytes, and they have no record among `signatures`.

@functools.lru_cache(maxsize=None)
def _declaration_text(seed: bytes, holder: str, sequence: int, tag: str, crisis: int) -> str:
    anchor = {"level": 990, "round": 0, "block_hash": hashlib.sha3_384(f"kern signed vectors: "
                                                                       f"{tag}".encode()).hexdigest()}
    return json.dumps(emergency_world.fast_declaration(seed, holder, crisis, sequence, anchor))


def _declared(number: int, sequence: int = 0, seed: Optional[bytes] = None, tag: str = "a", crisis: int = 1) -> dict:
    """The declaration of the identity of a number, by its backup seed, which is its seed, or by another."""
    return json.loads(_declaration_text(seed or identities_v1.seed(number), identities_v1.identity(number).address,
                                        sequence, tag, crisis))


@functools.lru_cache(maxsize=None)
def _withdrawal_text(seed: bytes, declaration: str, new_backup_key: bytes) -> str:
    return json.dumps(emergency.withdraw(seed, NETWORK, json.loads(declaration), new_backup_key, deterministic=True))


def _withdrew(declaration: dict, seed: bytes, new_backup_key: bytes) -> dict:
    return json.loads(_withdrawal_text(seed, json.dumps(declaration), new_backup_key))


@functools.lru_cache(maxsize=None)
def _forged_text(seed: bytes, declaration: str) -> str:
    """A withdrawal of a declaration that the emergency key of another seed signs, and that no rule accepts."""
    withdrawn = json.loads(declaration)
    body = {"kind": "withdrawal", **{name: withdrawn[name] for name in ("validator", "crisis", "sequence")},
            "new_backup_key": keys.backup_key_text(_backup_key(seed))}
    signature = keys.EmergencyKey(seed, NETWORK, 3).sign(emergency.signed_withdrawal(body), "kern.withdraw", True)
    return json.dumps({**body, "declaration": withdrawn, "signature": keys.hash_signature_text(3, signature)})


@functools.lru_cache(maxsize=None)
def _backup_key(seed: bytes) -> bytes:
    return keys.BackupKey(seed, NETWORK).public_key


# A text of the form of a signature of scheme 3, which verifies nothing.
ANY_BY_HASH = keys.hash_signature_text(3, bytes(keys.HASH_SIGNATURE_BYTES[3]))


def _unsigned_carrying(value: dict, parent: dict, proposer: Identity, objects: list, transactions: list) -> dict:
    """The block of the next level with these objects of an emergency and
    these transactions, committing to the state they lead to, or to none;
    its header has no signature."""
    header = {"version": 1, "level": value["level"] + 1, "payload_round": 0, "timestamp": parent["timestamp"] + 1,
              "parent_hash": _hash(parent), "state_root": chain_v1.NO_ROOT,
              "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
              "witness_root": schemas.witness_root(NETWORK, transactions).hex(), "draw_salt": "5a" * 16,
              "proposer": proposer.address}
    block: dict[str, Any] = {"header": header, "transactions": transactions}
    if objects:
        header["emergency_root"] = schemas.emergency_root(NETWORK, objects).hex()
        block["emergency"] = objects
    # The form of a block asks for a signature, which no state reads: that of this header, without its root, stands.
    stands = ANY_BY_HASH if value["regimes"][-1]["regime"] != "normal" else schemas.sign_header(
        identities_v1.identity(proposer.number), header)
    led = transition.transition(NETWORK, value, {**block, "header": {**header, "signature": stands}})
    if led["valid"]:
        header["state_root"] = kern_state.state_root(NETWORK, led["state"]).hex()
    return block


def _declaring(build: Build, program: str) -> None:
    """Sections 9.14, 9.16 and 9.17: what a block of normal operation does
    with the objects of an emergency it carries, and what a declaration it
    included does to the signatures of its validator, to its transactions
    and to the reports against it. Blocks of level 1,001 on states of level
    1,000, and what the consensus checks on the states they lead to."""
    validators = [build.identity(number, program) for number in VALIDATORS]
    account, one = build.identity(ACCOUNT, program), validators[1]
    second, third = identities_v1.seed(901), identities_v1.seed(902)
    unknown = identities_v1.identity(RECIPIENT)
    base = json.loads(json.dumps(build.states["first_1"]))
    base["level"] = 1_000
    base["balances"][one.address] = base["balances"].get(one.address, 0) + FUNDS
    base["delegations"][account.address] = {"validator": one.address, "amount": 1_000, "tranches": [
        {"level": 1, "amount": 600}, {"level": 1_000, "amount": 400}]}
    for weights in ("consensus_set", "draw_weights"):   # the snapshot of level 1,000 counted its first tranche
        next(entry for entry in base[weights] if entry["address"] == one.address)["stake"] += 600
    base["total_supply"] += FUNDS + 1_000
    nonce = base["nonces"][account.address]
    declaration, twin = _declared(1), _declared(1, tag="b")
    withdrawal = _withdrew(declaration, identities_v1.seed(1), _backup_key(second))
    renewed = _declared(1, 1, second)
    pair = emergency.declaration_pair(_backup_key(identities_v1.seed(1)), declaration, twin)

    def unsigned_parent(value: dict) -> dict:
        return {"version": 1, "level": value["level"], "payload_round": 0,
                "timestamp": chain_v1.MOMENT + value["level"], "parent_hash": "ab" * 48,
                "state_root": kern_state.state_root(NETWORK, value).hex(),
                "txs_root": keys.merkle_root(NETWORK, []).hex(),
                "witness_root": keys.merkle_root(NETWORK, []).hex(), "draw_salt": "5a" * 16,
                "proposer": validators[0].address}

    def parent_of(value: dict) -> dict:
        return _resigned_header(build, unsigned_parent(value), validators[0])

    def with_record(name: str, changes: Callable[[dict], None], start: Optional[dict] = None) -> str:
        value = copy.deepcopy(base if start is None else start)
        changes(value)
        return build.keep(name, value)

    def carries(why: str, before: str, objects: list, transactions: Optional[list] = None, after: Optional[str] = None,
                **verdict: Any) -> Optional[dict]:
        value = build.states[before]
        block = _unsigned_carrying(value, unsigned_parent(value), validators[2], objects, transactions or [])
        if value["regimes"][-1]["regime"] == "normal":
            block["header"] = _resigned_header(build, block["header"], validators[2])
        else:
            block["header"]["signature"] = _signed_by_hash(2, 3, schemas.signed_header(block["header"]), "kern.header")
        return build.whole(why, program, before, block, after=after, **verdict)

    calm = build.keep("calm", base)
    sent = build.sent(account, "transfer", nonce, recipient=validators[0].address, amount=5)
    own = build.sent(one, "transfer", base["nonces"].get(one.address, 0), recipient=validators[0].address, amount=5)
    # -- what a block takes
    carries("a declaration: it is recorded with the level of the block and the key that signed it, which has its line "
            "in "
            "the table of backup keys, and a transaction of another address follows it", calm, [declaration], [sent],
            after="declaring")
    carries("the same declaration, carried twice: the second copy changes nothing", calm, [declaration, declaration],
            after="declaring_alone")
    carries("a declaration that a block includes already, carried again", "declaring", [declaration],
            after="declaring_on")
    carries("a declaration, then its withdrawal: the declaration keeps no signature, and the key it names is current "
            "from the next level", calm, [declaration, withdrawal], after="declared_and_withdrawn")
    carries("a withdrawal that carries a declaration no block had included: both keys have their lines, and a "
            "transaction "
            "of its validator is valid in that block", calm, [withdrawal], [own], after="withdrawn")
    carries("the declaration of the next sequence, by the key that the withdrawal named, in the next block",
            "withdrawn", [renewed], after="renewed")
    carries("a pair of declarations: its validator is silenced and loses 30 parts of 100, as do both tranches that "
            "back "
            "it, and all of it is burned", calm, [pair], after="silencing")
    # -- the rules of an object, one change away each
    outsider = json.loads(_declaration_text(identities_v1.seed(RECIPIENT), unknown.address, 0, "a", 1))
    carries("a declaration, then one of an address that is no validator", calm, [_declared(3), outsider],
            rule="outside_the_validators", object_at=1)
    carries("a declaration of the second crisis in the first one", calm, [_declared(1, crisis=2)],
            rule="not_this_crisis", object_at=0)
    carries("a declaration of the next sequence before any withdrawal", calm, [_declared(1, 1)], rule="wrong_sequence",
            object_at=0)
    carries("a declaration withdrawn, carried again", "withdrawn", [declaration], rule="wrong_sequence", object_at=0)
    carries("a declaration, then another that the same key signed", calm, [declaration, twin], rule="backup_key_spent",
            object_at=1)
    carries("a withdrawal, then a declaration of the next sequence that the key before it signed, in one block", calm,
            [withdrawal, _declared(1, 1)], rule="backup_key_spent", object_at=1)
    carries("a declaration signed by the backup key of another seed", calm, [_declared(1, 0, second)],
            rule="wrong_backup_signature", object_at=0)
    carries("a declaration of a validator that a pair silenced", "silencing", [declaration], rule="silenced",
            object_at=0)
    carries("a pair, then its second copy: a fault is punished once", calm, [pair, pair], rule="silenced_already",
            object_at=1)
    carries("a pair under the key that a withdrawal of the validator has not named yet", calm, [
        emergency.declaration_pair(_backup_key(second), _declared(1, 0, second), _declared(1, 0, second, "b"))],
        rule="not_its_backup_key", object_at=0)
    changed = {**pair, "first": {**pair["first"], "signature": pair["second"]["signature"]}}
    carries("a pair whose first declaration has the signature of the second", calm, [changed],
            rule="wrong_backup_signature", object_at=0)
    changed = {**pair, "second": {**pair["second"], "signature": pair["first"]["signature"]}}
    carries("a pair whose second declaration has the signature of the first", calm, [changed],
            rule="wrong_backup_signature", object_at=0)
    carries("a second withdrawal of one declaration", "withdrawn", [withdrawal], rule="withdrawn_already", object_at=0)
    known = _withdrew(declaration, identities_v1.seed(1), _backup_key(identities_v1.seed(1)))
    carries("a withdrawal that names the backup key its validator has", calm, [known], rule="known_backup_key",
            object_at=0)
    moved = {**withdrawal, "new_backup_key": keys.backup_key_text(_backup_key(third))}
    carries("a withdrawal whose new backup key was changed after it was signed", calm, [moved],
            rule="wrong_withdrawal_signature", object_at=0)

    def other_stands(value: dict) -> None:
        emergency.record_declaration(value["emergency"], _declared(1, 0, third), 900, _backup_key(third))

    with_record("other_stands", other_stands)
    carries("a declaration when another of its validator stands, signed by another key", "other_stands", [declaration],
            rule="declared_already", object_at=0)

    def all_withdrawn(value: dict) -> None:
        record, signer = value["emergency"], third
        for sequence in range(emergency.LIMITS["record_withdrawals"]):
            named = second if sequence == emergency.LIMITS["record_withdrawals"] - 1 else hashlib.sha256(
                b"kern signed vectors: a key named %d" % sequence).digest()
            key = _backup_key(second) if named is second else hashlib.sha3_384(named).digest()
            emergency.record_withdrawal(record, {
                "validator": one.address, "crisis": 1, "sequence": sequence, "declaration": declaration,
                "new_backup_key": keys.backup_key_text(key)}, 800 + sequence,
                _backup_key(signer) if sequence == 0 else hashlib.sha3_384(signer).digest())
            signer = named

    with_record("all_withdrawn", all_withdrawn)
    last = _declared(1, 64, second)
    carries("a declaration of a validator that has made its 64 withdrawals", "all_withdrawn", [last],
            after="never_withdrawn")
    carries("the withdrawal of that declaration", "all_withdrawn", [_withdrew(last, second, _backup_key(third))],
            rule="withdrawals_full", object_at=0)

    def left(value: dict) -> None:
        value["regimes"] += [
            {"regime": "emergency", "level": 500, "crisis": 1, "first_block": "cd" * 48},
            {"regime": "exit", "level": 700, "crisis": 1}]
        value["emergency"].update(exit_votes={value["validators"][0]["address"]: 501}, exit_level=700)
        value["schemes"] = [{"scheme": 1, "status": "retired", "retired_at": 500}, {"scheme": 2, "status": "active"},
                            {"scheme": 3, "status": "active"}]

    with_record("left", left)
    carries("a declaration once the network has left the emergency", "left", [declaration], rule="after_the_exit",
            object_at=0, form="emergency block")
    carries("a withdrawal once a first emergency block is final: the form of a block of an emergency has no place for "
            "it", "left", [withdrawal], rule="bad_text", form=None)

    def returned(value: dict) -> None:
        left(value)
        value["regimes"].append({"regime": "normal", "level": 900, "crisis": 1})
        value["emergency"] = {**emergency.first_record(), "crisis": 2, "checkpoint": "cd" * 48}
        value["keys"][one.address].append({"from": 501, "public_key": keys.emergency_key_text(
            3, keys.emergency_public_key(identities_v1.seed(1), NETWORK, 3))})

    with_record("returned", returned)
    carries("a declaration of an address that has no backup key", "returned", [_declared(1, crisis=2)],
            rule="no_backup_key", object_at=0)
    # -- the validator that has declared (section 9.14)
    carries("a transaction of a validator in the block that includes its declaration", calm, [declaration], [sent, own],
            rule="wrong_signature", at=1)
    carries("a transaction of a validator whose declaration stands", "declaring_alone", [], [own],
            rule="wrong_signature", at=0)
    carries("a transaction of a validator in the block that includes its withdrawal", "declaring_alone", [withdrawal],
            [own], rule="wrong_signature", at=0)
    carries("a transaction of a validator in the block after the one of its withdrawal", "declared_and_withdrawn", [],
            [own], after="sent_again")
    standing = build.states["declaring_alone"]
    parent = parent_of(standing)
    on = {"state": "declaring_alone", "parent": parent}
    rounds = {pair_.number: next(round_ for round_ in range(400)
                                 if _drawn(validators, standing, parent, round_) is pair_) for pair_ in validators[:3]}
    said = ((1, "wrong_header_signature", "wrong_message_signature"), (2, None, None))
    for number, header_rule, message_rule in said:
        block = _unsigned_carrying(standing, parent, validators[number], [], [])
        header = _resigned_header(build, block["header"], validators[number], payload_round=rounds[number])
        who = "a validator whose declaration stands" if number == 1 else "another validator, on the same state"
        build.judged("headers", f"a header of {who}", program, header_rule, **on, header=header)
        build.judged("proposals", f"a propose message of {who}", program, message_rule, **on,
                     message=chain_v1.proposal(validators[number], 1_002, rounds[number], _hash(header)))
        build.judged("votes", f"an endorsement of {who}", program, message_rule, state="declaring_alone",
                     vote=chain_v1.vote(validators[number], "endorse", 1_002, 0, _hash(header)))
    block = {"header": header, "transactions": []}
    for signing, rule in (([0, 1, 2, 3], "wrong_message_signature"), ([0, 2, 3], None), ([0, 2], "no_quorum")):
        what = {4: "of the four validators, one of which has a declaration that stands", 3: "of the three others",
                2: "of two of them"}[len(signing)]
        build.judged("certificates", f"the endorsements {what}", program, rule, state="declaring_alone",
                     certificate=_certified(build, program, validators, block, signing))
    # The block that includes the declaration still counts its validator: its header, and its certificate.
    parent = parent_of(base)
    round_ = next(round_ for round_ in range(400) if _drawn(validators, base, parent, round_) is one)
    including = _unsigned_carrying(base, parent, one, [declaration], [])["header"]
    header = _resigned_header(build, including, one, payload_round=round_)
    build.judged("headers", "a header of a validator for the block that includes its declaration", program, None,
                 state=calm, parent=parent, header=header)
    build.judged("certificates", "the endorsements of that block by its validator and two others", program, None,
                 state=calm, certificate=_certified(build, program, validators, {"header": header}, [0, 1, 2]))
    # -- the block that includes its withdrawal (sections 9.6 and 9.14): validators 0 and 1 have declared, and no block
    # of the next level is final, save one that carries a withdrawal
    def two_declared(value: dict) -> None:
        for number in (0, 1):
            emergency.record_declaration(value["emergency"], _declared(number), 950,
                                         _backup_key(identities_v1.seed(number)))

    with_record("two_declared", two_declared)
    halted = build.states["two_declared"]
    parent = parent_of(halted)
    rounds = {number: next(round_ for round_ in range(400)
                           if _drawn(validators, halted, parent, round_) is validators[number]) for number in (1, 2)}
    block = _unsigned_carrying(halted, parent, one, [withdrawal], [])
    block["header"] = header = _resigned_header(build, block["header"], one, payload_round=rounds[1])
    place = len(build.file["blocks"])
    build.whole("the withdrawal of a validator, in the block that this validator proposes", program, "two_declared",
                block, after="one_withdrew")
    other = _resigned_header(build, _unsigned_carrying(halted, parent, one, [], [])["header"], one,
                             payload_round=rounds[1])
    on = {"state": "two_declared", "parent": parent}
    within = {"with_block": place}
    for what, mine, given, header_rule, message_rule in (
            ("the block that carries its withdrawal", header, within, None, None),
            ("the same block, judged without it", header, {}, "wrong_header_signature", "wrong_message_signature"),
            ("another block of that level", other, within, "wrong_header_signature", "wrong_message_signature")):
        build.judged("headers", f"a header of a validator for {what}", program, header_rule, **on, **given, header=mine)
        build.judged("proposals", f"a propose message of a validator for {what}", program, message_rule, **on, **given,
                     message=chain_v1.proposal(one, 1_001, rounds[1], _hash(mine)))
        build.judged("votes", f"an endorsement of a validator for {what}", program, message_rule, state="two_declared",
                     **given, vote=chain_v1.vote(one, "endorse", 1_001, rounds[1], _hash(mine)))
    build.judged("votes", "an endorsement of the validator whose withdrawal the block does not carry", program,
                 "wrong_message_signature", state="two_declared", **within,
                 vote=chain_v1.vote(validators[0], "endorse", 1_001, rounds[1], _hash(header)))
    for what, mine, signing, given, rule in (
            ("the block of a withdrawal, by its validator and the two that have not declared", header, [1, 2, 3],
             within, None),
            ("the same block, judged without it", header, [1, 2, 3], {}, "wrong_message_signature"),
            ("the same block, by the four validators, one of which has a declaration that stands", header,
             [0, 1, 2, 3], within, "wrong_message_signature"),
            ("the same block, by the two that have not declared", header, [2, 3], within, "no_quorum"),
            ("another block of that level, by the first three", other, [1, 2, 3], within, "wrong_message_signature")):
        build.judged("certificates", f"the endorsements of {what}", program, rule, state="two_declared", **given,
                     certificate=_certified(build, program, validators, {"header": mine}, signing, round_=rounds[1]))
    build.judged("final_blocks", "the block of a withdrawal and its certificate, by its validator and the two that "
                 "have not declared", program, None, **on, final_block={"block": block, "certificate": _certified(
                     build, program, validators, block, [1, 2, 3], round_=rounds[1])})
    forged = json.loads(_forged_text(third, json.dumps(_declared(0))))
    false = _unsigned_carrying(halted, parent, validators[2], [forged], [])
    false["header"] = _resigned_header(build, false["header"], validators[2], payload_round=rounds[2])
    build.judged("final_blocks", "a block that carries a withdrawal of validator 0 signed by the emergency key of "
                 "another seed, and a certificate that this validator signs", program, "wrong_message_signature", **on,
                 final_block={"block": false, "certificate": _certified(
                     build, program, validators, false, [0, 2, 3], round_=rounds[2])})
    unlifted = _unsigned_carrying(halted, parent, one, [json.loads(_forged_text(third, json.dumps(declaration)))], [])
    unlifted["header"] = _resigned_header(build, unlifted["header"], one, payload_round=rounds[1])
    build.judged("final_blocks", "a block that its proposer signed, which has declared, and that carries a withdrawal "
                 "of it signed by the emergency key of another seed: its hybrid signature does not count, and that of "
                 "the header is named before those of the certificate", program, "wrong_header_signature", **on,
                 final_block={"block": unlifted, "certificate": _certified(
                     build, program, validators, unlifted, [1, 2, 3], round_=rounds[1])})
    # The order of the objects of one block decides what it does with a transaction of their validator.
    carries("a declaration, its withdrawal, and a transaction of their validator", calm, [declaration, withdrawal],
            [own], rule="wrong_signature", at=0)
    carries("a withdrawal, the declaration it carries, and a transaction of their validator", calm,
            [withdrawal, declaration], [own], rule="wrong_sequence", object_at=1)
    # -- the reports against it (section 9.17)
    window = base["constants"]["report_window_blocks"]

    def report(why: str, before: str, offence: int, did: str) -> None:
        votes = [chain_v1.vote(one, "endorse", offence, 0, digit * 96) for digit in "12"]
        tx = build.sent(account, "slash_consensus_equivocation", build.states[before]["nonces"][account.address],
                        params={"msg_a": votes[0], "msg_b": votes[1]})
        carries(why, before, [], [tx], after=f"declared_report_{len(build.file['blocks'])}", did={"0": did})

    report("two votes of a level below that of the declaration, while it stands", "declaring_alone", 900, "reported")
    report("the same two votes after the withdrawal", "declared_and_withdrawn", 900, "reported")

    def waited(at: int) -> Callable[[dict], None]:
        def change(value: dict) -> None:
            value["level"] = at
            emergency.record_declaration(value["emergency"], declaration, 950, _backup_key(identities_v1.seed(1)))
            emergency.record_withdrawal(value["emergency"], withdrawal, 999, _backup_key(identities_v1.seed(1)))
        return change

    report("two votes of a level at which the declaration stood, after its withdrawal",
           with_record("waited", waited(1_000)), 960, "votes_not_signed")
    report("two votes of the level before the block of the withdrawal", "waited", 998, "votes_not_signed")
    report("two votes of the level of the block of the withdrawal", "waited", 999, "reported")
    report("two votes of the level of the block of the declaration", "waited", 950, "reported")
    # The levels from 950 to 999, at which the declaration stood, count as any other in the window of a report.
    report("two votes in the last block a report has: the levels at which a declaration stood count as any other",
           with_record("waited_to_the_end", waited(900 + window - 1)), 900, "reported")
    report("the same two votes one level later", with_record("waited_beyond", waited(900 + window)),
           900, "too_old")


def _hash_key_text(number: int, scheme: int) -> str:
    """The text of the emergency key of a scheme of the identity of a number, by its backup seed."""
    return keys.emergency_key_text(scheme, keys.emergency_public_key(identities_v1.seed(number), NETWORK, scheme))


@functools.lru_cache(maxsize=None)
def _signed_by_hash(number: int, scheme: Optional[int], message: bytes, purpose: str) -> str:
    """The signature of an emergency key of the identity of a number, or of its backup key where there is no scheme."""
    seed = identities_v1.seed(number)
    key = keys.BackupKey(seed, NETWORK) if scheme is None else keys.EmergencyKey(seed, NETWORK, scheme)
    return emergency_world.signed_once(key, message, purpose)


def _in_an_emergency(build: Build, program: str) -> None:
    """Sections 9.14, 9.33 and 9.36: what the keys that take the place of
    those of a retired scheme sign, and what the keys of that scheme sign
    no more; and what the objects that a block of an emergency carries do
    to the state. The state `crisis` is one of the first level of an
    emergency: each validator but the last had its declaration in D, and
    holds its key of scheme 3 from the next level on. The fee of a
    transaction is one that no fee floor of the file exceeds."""
    account, other = build.identity(ACCOUNT, program), build.identity(RECIPIENT, program)
    fee = 1_000_000
    value = copy.deepcopy(build.states["retired"])
    validators, late = [build.identity(number, program) for number in VALIDATORS], VALIDATORS[-1]
    for number in VALIDATORS[:-1]:
        emergency.record_declaration(value["emergency"], _declared(number), 1_000,
                                     _backup_key(identities_v1.seed(number)))
        value["keys"][validators[number].address].append({"from": 1_001, "public_key": _hash_key_text(number, 3)})
    crisis = build.keep("crisis", value)
    nonce = value["nonces"][account.address]

    def sent(number: int, scheme: Optional[int], purpose: str, kind: str, sequence: int, sender: str = account.address,
             **fields: Any) -> dict:
        tx = {"kind": kind, "sender": sender, "nonce": sequence, "fee": fee, "gas_limit": 10_000,
              "chain_id": chain_v1.CHAIN, **fields}
        return {**tx, "signature": _signed_by_hash(number, scheme, schemas.signed_transaction(tx), purpose)}

    def holds(why: str, before: str, transactions: list, form: Optional[str] = "emergency block",
              after: Optional[str] = None, objects: Optional[list] = None, **verdict: Any) -> None:
        """A block of the next level with these transactions and these
        objects, whose header the key of scheme 3 of validator 2 signs."""
        start = build.states[before]
        header = {"version": 1, "level": start["level"] + 1, "payload_round": 0,
                  "timestamp": chain_v1.MOMENT + start["level"] + 1, "parent_hash": "ab" * 48,
                  "state_root": chain_v1.NO_ROOT, "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
                  "witness_root": (chain_v1.NO_ROOT if form is None else
                                   emergency.emergency_witness_root(NETWORK, transactions).hex()),
                  "draw_salt": "5a" * 16, "proposer": build.identity(2, program).address}
        block: dict[str, Any] = {"header": header, "transactions": transactions}
        if objects:
            header["emergency_root"] = schemas.emergency_root(NETWORK, objects).hex()
            block["emergency"] = objects
        led = transition.transition(NETWORK, start, {**block, "header": {**header, "signature": ANY_BY_HASH}})
        if led["valid"]:
            header["state_root"] = kern_state.state_root(NETWORK, led["state"]).hex()
        block["header"] = {**header, "signature": _signed_by_hash(2, 3, schemas.signed_header(header), "kern.header")}
        build.whole(why, program, before, block, after=after, form=form, **verdict)

    rescue: dict[str, Any] = {"params": {"emergency_key": _hash_key_text(ACCOUNT, 2)}}
    paying: dict[str, Any] = {"recipient": other.address, "amount": 5}
    holds("the rescue of an account by its backup key, in an emergency", crisis,
          [sent(ACCOUNT, None, "kern.rescue", "rescue_key", nonce, **rescue)], after="rescued")
    holds("a rescue signed by the backup key of another address", crisis,
          [sent(RECIPIENT, None, "kern.rescue", "rescue_key", nonce, **rescue)], rule="wrong_signature", at=0)
    holds("a transfer of an account by the key of scheme 2 that its rescue named, in the next block", "rescued",
          [sent(ACCOUNT, 2, "kern.tx", "transfer", nonce + 1, **paying)], after="rescued_and_paid")
    holds("the same transfer, signed by a key of the same seed in the form of another scheme than the one the registry "
          "holds", "rescued", [sent(ACCOUNT, 3, "kern.tx", "transfer", nonce + 1, **paying)], rule="wrong_signature",
          at=0)
    # The objects of such a block: a declaration that comes late, a pair, and the evidence of a fault.
    declaration, silent = _declared(late), validators[1].address
    holds("the declaration of a validator that had none in D: it signs from the next level on", crisis, [],
          objects=[declaration], after="declared_late")
    # The same validator, which had declared, withdrawn and declared again before the emergency, in blocks left out.
    once_more = identities_v1.seed(904)
    joined = {**_declared(late, 1, once_more), "withdrawal": _withdrew(
        declaration, identities_v1.seed(late), _backup_key(once_more))}
    holds("a late declaration with the withdrawal that names its key, both unknown to the state: the withdrawal is "
          "recorded, and its validator signs with the new key from the next level on", crisis, [], objects=[joined],
          after="declared_late_with_its_withdrawal")
    holds("the declaration withdrawn, then the new one with its withdrawal: the first one that a block takes is the "
          "only one", crisis, [], objects=[declaration, joined], rule="declared_already", object_at=1)
    holds("the same two in the other order", crisis, [], objects=[joined, declaration], rule="declared_already",
          object_at=1)
    holds("the declaration withdrawn, once the new one has been taken", "declared_late_with_its_withdrawal", [],
          objects=[declaration], rule="declared_already", object_at=0)
    holds("a declaration of a validator of D", crisis, [], objects=[_declared(1)], rule="declared_already",
          object_at=0)
    unproven = {**joined, "withdrawal": json.loads(_forged_text(once_more, json.dumps(declaration)))}
    holds("a late declaration with a withdrawal that the emergency key of the declaration withdrawn did not sign",
          crisis, [], objects=[unproven], rule="wrong_withdrawal_signature", object_at=0)
    named = {name: item for name, item in declaration.items() if name != "signature"}
    named["emergency_key"] = _hash_key_text(0, 3)
    named["signature"] = _signed_by_hash(late, None, keys.canonical_json(named), "kern.emergency")
    holds("a declaration that names the emergency key of another validator: nothing proves which of the two holds it, "
          "and each has it", crisis, [], objects=[named], after="declared_late_with_the_key_of_another")
    again = copy.deepcopy(value)
    again["level"] = 1_010
    again["regimes"][-1]["first_block"] = "ab" * 48
    seed, zeros = identities_v1.seed(903), keys.emergency_key_text(3, bytes(48))
    renewed = _declared(late, 0, seed)
    again["keys"][validators[late].address] += [{"from": 1_004, "public_key": zeros}, {
        "from": 1_005, "public_key": renewed["emergency_key"], "backup_key": keys.backup_key_text(_backup_key(seed))}]
    holds("a declaration of a validator whose last key is an emergency key, given by a rotation to the two keys of one "
          "seed: it signs with that key, and declares no more", build.keep("rotated_to_its_emergency_key", again), [],
          objects=[renewed], rule="declared_already", object_at=0)
    votes = [{"kind": "endorse", "level": 1_001, "round": 0, "block_hash": digit * 96,
              "validator": validators[0].address} for digit in "12"]
    votes = [{**vote, "signature": _signed_by_hash(0, 3, schemas.signed_message(vote), "kern.endorse")}
             for vote in votes]
    from_the_late = sent(late, 3, "kern.tx", "transfer", value["nonces"].get(validators[late].address, 0),
                         validators[late].address, **paying)
    holds("the evidence of two votes of one level, and a transfer of the validator that declared late: 30 parts of 100 "
          "are burned, the tenth of a reporter with them", "declared_late", [from_the_late],
          objects=[emergency.emergency_evidence(*votes)], after="punished_in_the_emergency")
    pair = emergency.declaration_pair(_backup_key(identities_v1.seed(1)), _declared(1), _declared(1, tag="b"))
    holds("a pair of declarations in an emergency: its validator is silenced and what it loses is burned", crisis, [],
          objects=[pair], after="silenced_in_the_emergency")
    holds("a transfer of a validator that a pair silences in the same block", crisis, [
        sent(1, 3, "kern.tx", "transfer", value["nonces"].get(silent, 0), silent, **paying)], objects=[pair],
        rule="wrong_signature", at=0)
    # The votes for the exit (section 9.37), the block where they pass two thirds, and the first one of the exit.
    asked = [{"kind": "exit_vote", "validator": validators[number].address, "crisis": 1,
              "exit_rules": continuity.EXIT_RULES, "fingerprint": continuity.exit_fingerprint(NETWORK)}
             for number in range(3)]
    for_it = [{**vote, "signature": _signed_by_hash(number, 3, emergency.signed_exit_vote(vote), "kern.exit")}
              for number, vote in enumerate(asked)]
    holds("two votes for the exit: they do not weigh more than two thirds", crisis, [], objects=for_it[:2],
          after="two_votes_for_the_exit")
    holds("a third one, in the next block: the exit starts `exit_delay_blocks` levels after it",
          "two_votes_for_the_exit", [], objects=[for_it[2]], after="voted_for_the_exit")
    holds("a second vote of a validator for the exit", "two_votes_for_the_exit", [], objects=[for_it[2], for_it[0]],
          rule="voted_already", object_at=1)
    holds("a vote for the exit signed by the key of another validator", crisis, [],
          objects=[{**for_it[0], "signature": for_it[1]["signature"]}], rule="wrong_exit_signature", object_at=0)
    # What the count reads: the weights as the objects of the block leave them, of validators that all declared.
    everyone = copy.deepcopy(build.states["crisis"])
    emergency.record_declaration(everyone["emergency"], declaration, 1_000, _backup_key(identities_v1.seed(late)))
    everyone["keys"][validators[late].address].append({"from": 1_001, "public_key": _hash_key_text(late, 3)})

    def weighing(name: str, weights: tuple, delegated: int = 0) -> str:
        """That state with these weights, the last of the validators of the votes having `delegated` of its own from
        a delegation that the last snapshot counted, and the rest of it from its stake."""
        weighed = copy.deepcopy(everyone)
        backed = validators[2].address
        for entry, weight in zip(weighed["consensus_set"], weights, strict=True):
            entry["stake"] = weight
        for entry, weight in zip(weighed["validators"], weights, strict=True):
            entry["stake"] = weight - (delegated if entry["address"] == backed else 0)
        weighed["delegations"] = {other.address: {"validator": backed, "amount": delegated, "tranches": [
            {"level": 7, "amount": delegated}]}} if delegated else {}
        weighed["total_supply"] = kern_state.held(weighed)
        return build.keep(name, weighed)

    def silencing(number: int) -> dict:
        return emergency.declaration_pair(_backup_key(identities_v1.seed(number)), _declared(number),
                                          _declared(number, tag="b"))

    even = 1_000_000
    holds("two votes for the exit, of validators that weigh as much as each of the two others",
          weighing("even_weights", (even, even, even, even)), [], objects=for_it[:2], after="even_two_votes")
    holds("a pair that silences a validator that has voted for the exit: its vote stays, for the weight it has left",
          "even_two_votes", [], objects=[silencing(0)], after="even_one_silenced")
    holds("a third vote for the exit: with what is left of the weight of the silenced validator, whose vote counts, "
          "they pass two thirds, and without it they would not", "even_one_silenced", [], objects=[for_it[2]],
          after="even_voted")
    holds("two votes for the exit, and a pair that silences a validator that has not voted: what is left of its "
          "weight counts in the sum, and the votes do not pass two thirds; without it they would",
          weighing("one_lighter", (even, even, 900_000, even)), [], objects=[*for_it[:2], silencing(late)],
          after="one_lighter_voted")
    twice_voted = [{"kind": "endorse", "level": 1_001, "round": 0, "block_hash": digit * 96,
                    "validator": validators[2].address} for digit in "12"]
    twice_voted = [{**vote, "signature": _signed_by_hash(2, 3, schemas.signed_message(vote), "kern.endorse")}
                   for vote in twice_voted]
    late_fault = copy.deepcopy(build.states[weighing("one_heavier", (even, even, even, 1_400_000))])
    late_fault["level"] = 1_001
    late_fault["regimes"][-1]["first_block"] = "ab" * 48
    holds("three votes for the exit that pass two thirds, then the evidence of a fault of one of the three: the count "
          "is made once the block has taken all its objects, and they do not pass any more",
          build.keep("one_heavier_a_level_later", late_fault), [],
          objects=[*for_it, emergency.emergency_evidence(*twice_voted)], after="one_heavier_voted")
    holds("three votes for the exit that pass two thirds of the weights, and not of the stakes: a part of the weight "
          "of the third is delegated to it", weighing("backed_by_a_delegation", (even, even, even, 1_400_000), 200_000),
          [], objects=for_it, after="backed_voted")
    started = {name: build.states[name]["emergency"].get("exit_level") for name in (
        "even_one_silenced", "even_voted", "one_lighter_voted", "one_heavier_voted", "backed_voted")}
    delay = value["constants"]["exit_delay_blocks"]
    if started != {"even_one_silenced": None, "even_voted": 1_003 + delay, "one_lighter_voted": None,
                   "one_heavier_voted": None, "backed_voted": 1_001 + delay}:
        raise ValueError(f"the counts of the votes for the exit give {started}")
    leaving = copy.deepcopy(build.states["voted_for_the_exit"])
    leaving["level"] = leaving["emergency"]["exit_level"] - 1
    before_it = build.keep("leaving", leaving)
    ends = sent(0, 3, "kern.tx", "undelegate_stake", value["nonces"].get(validators[0].address, 0),
                validators[0].address)
    holds("the first block of the exit: it opens the regime, and holds an operation that the emergency stopped, by a "
          "validator that has nothing to end", before_it, [ends], after="left_by_votes")
    holds("a vote for the exit once the exit has started", before_it, [], objects=[for_it[0]], rule="after_the_exit",
          object_at=0)
    # The keys of the retired scheme: in a first transaction, which carries one, and as the new key of a rotation.
    parent = {"version": 1, "level": 1_000, "payload_round": 0, "timestamp": chain_v1.MOMENT + 1_000,
              "parent_hash": "ab" * 48, "state_root": kern_state.state_root(NETWORK, value).hex(),
              "txs_root": keys.merkle_root(NETWORK, []).hex(), "witness_root": keys.merkle_root(NETWORK, []).hex(),
              "draw_salt": "5a" * 16, "proposer": account.address}
    first = build.sent(other, "transfer", 0, carry=True, recipient=account.address, amount=5)
    build.whole("the first transaction of an account, with its two keys and signed by the hybrid key it carries, in an "
                "emergency", program, crisis,
                chain_v1.block(value, parent, build.identity(2, program), [first]), "bad_signature")
    gone = copy.deepcopy(build.states["rescued"])
    gone["level"] += 1                               # the first level at which a network can leave its emergency
    gone["emergency"].update(exit_votes={gone["validators"][0]["address"]: gone["level"] - 1},
                             exit_level=gone["level"])
    gone["regimes"].append({"regime": "exit", "level": gone["level"], "crisis": 1})
    left = build.keep("rescued_then_left", gone)
    newer = build.identity(ROTATED, program)
    turned = sent(ACCOUNT, 2, "kern.tx", "rotate_key", nonce + 1, params={
        "new_public_key": keys.public_key_text(newer.public_key),
        "new_backup_key": keys.backup_key_text(newer.backup_key)})
    turned["second_signature"] = schemas.sign_transaction(newer, turned, "kern.rotate")
    holds("a rotation signed by the key of scheme 2 of its account, whose new key is of the retired scheme and signs "
          "it too: no form holds that transaction", left, [turned], form=None, rule="bad_key", at=0)
    _in_the_exit(build, holds, sent, left, votes)


def _in_the_exit(build: Build, holds: Callable[..., None], sent: Callable[..., dict], left: str, votes: list) -> None:
    """Section 9.38: what the exit from an emergency opens again. `left` is
    a state of its first level, where validators 0 to 2 have a key of
    scheme 3 and an account one of scheme 2 by its rescue, and `votes` are
    two votes of validator 0 for one level of the emergency. `holds` and
    `sent` are those of `_in_an_emergency`."""
    state = build.states[left]
    account, other = (build.identity(number, "python").address for number in (ACCOUNT, RECIPIENT))
    validators, late = [build.identity(number, "python").address for number in VALIDATORS], VALIDATORS[-1]
    nonces = state["nonces"]
    paying: dict[str, Any] = {"recipient": other, "amount": 5}

    def rotation(number: int, sender: str, scheme: int, new: int, backup: int, purpose: str = "kern.possess",
                 prover: Optional[int] = None) -> dict:
        """The rotation of an address to the key of a scheme of the seed `new` and the backup key of the seed `backup`,
        signed by the key of the seed `number`, by the new one, and for a validator by the new backup key."""
        # The fee of the longest transaction there is, under any floor of the file.
        tx = sent(number, scheme, "kern.tx", "rotate_key", nonces.get(sender, 0), sender, fee=10_000_000, params={
            "new_public_key": _hash_key_text(new, scheme),
            "new_backup_key": keys.backup_key_text(_backup_key(identities_v1.seed(backup)))})
        message = schemas.signed_transaction(tx)
        tx["second_signature"] = _signed_by_hash(new, scheme, message, "kern.rotate")
        if scheme == 3:
            tx["backup_signature"] = _signed_by_hash(backup if prover is None else prover, None, message, purpose)
        return tx

    of_account, of_validator = rotation(ACCOUNT, account, 2, 905, 906), rotation(0, validators[0], 3, 907, 908)
    holds("in the exit, the rotation of an account between two keys of scheme 2", left, [of_account],
          after="account_turned_in_the_exit")
    holds("in the exit, the rotation of a validator between two keys of scheme 3, with the signature of its new backup "
          "key, then a transfer by the key it leaves, which signs to the end of that block", left, [
              of_validator, sent(0, 3, "kern.tx", "transfer", nonces.get(validators[0], 0) + 1, validators[0],
                                 **paying)], after="validator_turned_in_the_exit")
    holds("a transfer of that validator by its new key, in the next block", "validator_turned_in_the_exit",
          [sent(907, 3, "kern.tx", "transfer", nonces.get(validators[0], 0) + 2, validators[0], **paying)],
          after="validator_paid_in_the_exit")
    holds("the same transfer by the key it has left", "validator_turned_in_the_exit",
          [sent(0, 3, "kern.tx", "transfer", nonces.get(validators[0], 0) + 2, validators[0], **paying)],
          rule="wrong_signature", at=0)
    holds("the rotation of a validator whose new backup key is proved by another backup key", left,
          [rotation(0, validators[0], 3, 907, 908, prover=906)], rule="wrong_signature", at=0)
    holds("the rotation of a validator whose new backup key signs in the context of a rescue", left,
          [rotation(0, validators[0], 3, 907, 908, "kern.rescue")], rule="wrong_signature", at=0)
    holds("the rotation of a validator without the signature of its new backup key: it has not its form", left,
          [{name: item for name, item in of_validator.items() if name != "backup_signature"}], form=None,
          rule="missing_field", at=0)
    holds("the rotation of an account to a key of the scheme of a validator", left,
          [rotation(ACCOUNT, account, 3, 905, 906)], rule="wrong_signature", at=0)
    # An address that is the hash of a key of scheme 2 and of a backup key.
    pair = keys.emergency_public_key(identities_v1.seed(909), NETWORK, 2), _backup_key(identities_v1.seed(909))
    opened = keys.account_address(NETWORK, *pair, 2)

    def funded(name: str, start: str) -> str:
        value = copy.deepcopy(build.states[start])
        value["balances"][opened] = 5_000_000
        value["total_supply"] = kern_state.held(value)
        return build.keep(name, value)

    def first_of(backup: int = 909) -> dict:
        return {**sent(909, 2, "kern.tx", "transfer", 0, opened, **paying), "public_key": _hash_key_text(909, 2),
                "backup_key": keys.backup_key_text(_backup_key(identities_v1.seed(backup)))}

    ready = funded("left_with_a_new_address", left)
    holds("the first transaction of an address whose first pair is of scheme 2, in the exit", ready, [first_of()],
          after="opened_in_the_exit")
    holds("the same with another backup key than the one of its address", ready, [first_of(906)],
          rule="key_of_another", at=0)
    holds("the same in an emergency, which opens no such address", funded("crisis_with_a_new_address", "crisis"),
          [first_of()], rule="not_in_this_regime", at=0)
    # The validator that had no declaration in D.
    said: list[dict] = []
    for named in (late, 910):
        unsigned = {"kind": "late_declaration", "validator": validators[late],
                    "emergency_key": _hash_key_text(named, 3)}
        said.append({**unsigned, "signature": _signed_by_hash(late, None, keys.canonical_json(unsigned),
                                                              "kern.emergency")})
    holds("the declaration of a validator that had made none, in the exit: it signs from the next level on", left, [],
          objects=said[:1], after="declared_after_the_exit")
    holds("a transfer of that validator, in the next block", "declared_after_the_exit",
          [sent(late, 3, "kern.tx", "transfer", nonces.get(validators[late], 0), validators[late], **paying)],
          after="paid_after_its_declaration")
    holds("a second declaration of that validator in the same block", left, [], objects=said, rule="declared_already",
          object_at=1)
    holds("the declaration of a validator after the exit, in an emergency", "crisis", [], objects=said[:1],
          rule="not_in_the_exit", object_at=0)
    holds("the same with the signature of another one", left, [],
          objects=[{**said[0], "signature": said[1]["signature"]}], rule="wrong_backup_signature", object_at=0)
    twins = emergency.declaration_pair(_backup_key(identities_v1.seed(late)), *said)
    holds("the pair of two such declarations: their validator is silenced, and what it loses is burned", left, [],
          objects=[twins], after="silenced_after_the_exit")
    holds("the same pair, once a block took one of the two", "declared_after_the_exit", [], objects=[twins],
          after="silenced_after_it_declared")
    # An account that did nothing during the emergency.
    slept = copy.deepcopy(build.states["crisis"])
    slept.update({name: copy.deepcopy(state[name]) for name in ("level", "regimes", "emergency")})
    holds("a rescue in the exit, by the backup key that its account had at the departure",
          build.keep("left_unrescued", slept),
          [sent(ACCOUNT, None, "kern.rescue", "rescue_key", slept["nonces"][account], account,
                params={"emergency_key": _hash_key_text(ACCOUNT, 2)})], after="rescued_in_the_exit")

    # The governance: a proposal of a validator and its first vote in a phase pay no floor.
    def governed(kind: str, number: int, sequence: int, **params: Any) -> dict:
        tx = {**sent(number, 3, "kern.tx", kind, nonces.get(validators[number], 0) + sequence, validators[number],
                     params=params), "fee": 0}
        del tx["signature"]
        return {**tx, "signature": _signed_by_hash(number, 3, schemas.signed_transaction(tx), "kern.tx")}

    asks = governed("governance_propose", 0, 0, track="protocol", salt=1,
                    payload={"params": {"fee_floor_enabled": False}})
    holds("a proposal of a validator that pays nothing, on a network whose fee floor is on", left, [asks],
          after="proposed_in_the_exit")
    voting = copy.deepcopy(build.states["proposed_in_the_exit"])
    asked = voting["governance"]["protocol"][-1]
    asked["phase"] = "exploration"
    voting["level"] = asked["submitted_at"] + voting["constants"]["protocol_proposal_blocks"]
    explored = build.keep("voting_in_the_exit", voting)
    cast = [governed("governance_vote", number, sequence, track="protocol", proposal_id=asked["proposal_id"],
                     vote="yes") for number, sequence in ((0, 1), (1, 0), (1, 1))]
    holds("the first votes of two validators in a phase, which pay nothing", explored, cast[:2],
          after="voted_in_the_exit")
    holds("a second vote of one of them in that phase", explored, cast[1:], rule="fee_under_floor", at=1)
    # The last block that takes the evidence of a fault of the emergency, and the next one.
    window = state["constants"]["report_window_blocks"]
    for level, last in ((state["level"] + window - 1, True), (state["level"] + window, False)):
        aged = copy.deepcopy(state)
        aged["level"] = level
        start = build.keep("left_for_a_window" if last else "left_for_longer", aged)
        verdict: dict[str, Any] = {"after": "punished_at_the_last_level"} if last else {
            "rule": "evidence_too_old", "object_at": 0}
        holds("the evidence of a fault of the emergency, in the last block that takes it: its validator is punished, "
              "and the record keeps nothing of it" if last else "the same evidence one level later", start, [],
              objects=[emergency.emergency_evidence(*votes)], **verdict)


def _certified(build: Build, program: str, pairs: list, block: dict, signing: list, kind: str = "endorse",
               round_: int = 0) -> dict:
    return chain_v1.certificate(block, [pair for pair in pairs if pair.number in signing], kind, round_)


def _certified_hash(pairs: list, level: int, block_hash: str) -> dict:
    """The endorsements of round 0 of a level that each of these identities signs for a hash."""
    votes = [chain_v1.vote(pair, "endorse", level, 0, block_hash) for pair in pairs]
    return {"kind": "endorse", "level": level, "round": 0, "block_hash": block_hash,
            "signatures": {vote["validator"]: vote["signature"] for vote in votes}}


def _parting_round(pairs: list, value: dict, parent: dict, transactions: list) -> int:
    """The first round of a level, among the first sixteen, at which the
    draw names one validator with `draw_weights` of the state before the
    block that holds these transactions, and another with a list of weights
    that it does not read: `draw_weights` of the state the block leads to,
    when the block opens an epoch on other weights, and otherwise
    `consensus_set` of the state before it. The header of that round says
    which list is read. Round 0 when the two lists are the same."""
    building = transition.begin(NETWORK, value, _drawn(pairs, value, parent).address, parent_hash=_hash(parent))
    for tx in transactions:
        building.offer(tx)
    after = building.finish()["state"]["draw_weights"]
    other = after if after != value["draw_weights"] else value["consensus_set"]
    if other == value["draw_weights"]:
        return 0
    return next(round_ for round_ in range(16)
                if _drawn(pairs, value, parent, round_) != _drawn(pairs, {**value, "draw_weights": other}, parent,
                                                                  round_))


def _weights_of_a_level(build: Build, program: str, name: str, weights: list, delegated: bool,
                        holds_before: list[int], holds_after: list[int]) -> dict:
    """Section 9.6, read with docs/consensus-wire.md: a certificate of the
    block of level H is judged on the state before that block. Three kinds
    of blocks change weights at once, each the block of a boundary: the
    snapshot it takes counts a delegation that has waited, a slash bites in
    the block of the level at which it is due, and a delegation whose end is
    due stops weighing in the block of that level (section 9.16). For each,
    a certificate that holds the quorum
    on the state before the block and not on the state after it, or the
    other way round: the vector says the verdict on the state before, and
    what the weights of the state after would say, which is the other one.
    The signers of each are given, or none where the weights leave no such
    set: a slash of thirty parts in a hundred of one validator leaves one
    way only for each choice of weights. The wait is one block long, an
    epoch two and a period of the weights four: the slash reported in the
    block of level 3 bites in the block of level 4, the first boundary; the
    delegation made in the block of level 3 weighs from the snapshot the
    block of level 4 takes, that block asks for its end, and it stops
    weighing in the block of level 8. The draw reads the weights the epoch
    opened with: the header of the block that counts the delegation, and the
    one of the block that follows a slash or the end of the delegation, are
    each of a round at which another list of weights names another validator
    (`_parting_round`). The blocks between are built and are not in the
    file. Returns the block of level 4."""
    validators = [build.identity(number, program) for number in VALIDATORS]
    account = build.identity(ACCOUNT, program)
    funded = {**{pair.address: FUNDS for pair in validators}, account.address: FUNDS}
    value = build.first_state([(pair, weight) for pair, weight in zip(validators, weights)], funded, {
        "epoch_blocks": 2, "weight_period_blocks": 4, "backup_key_delay_blocks": 1, "declaration_blocks": 1})
    parent = kern_state.first_header(chain_v1.genesis(value))
    if delegated:
        first_tx = build.sent(account, "delegate_stake", 0, carry=True, amount=3 * STAKE,
                              params={"validator": validators[0].address})
    else:
        offender = validators[0]
        votes = [chain_v1.vote(offender, "endorse", 3, 0, block_hash, None) for block_hash in ("11" * 48, "22" * 48)]
        first_tx = build.sent(account, "slash_consensus_equivocation", 0, carry=True,
                              params={"msg_a": votes[0], "msg_b": votes[1]})
    held = {3: [first_tx], 4: [build.sent(account, "undelegate_stake", 1)] if delegated else []}
    blocks, kept = {}, (3, 4, 5, 8, 9)
    for level in range(1, 10 if delegated else 6):
        # A block that the file holds, or the parent of one, is signed by its program: no hash reads a signature.
        pairs = validators if level in kept or level + 1 in kept else [
            identities_v1.identity(number) for number in VALIDATORS]
        round_ = _parting_round(pairs, value, parent, held.get(level, []))
        block = chain_v1.block(value, parent, _drawn(pairs, value, parent, round_), held.get(level, []), round_=round_)
        if level in kept:
            before, blocks[level] = build.keep(f"{name}_{level - 1}", value), block
            build.whole(f"{name}: the block of level {level}", program, before, block, after=f"{name}_{level}",
                        did=None if delegated or level > 3 else {"0": "reported"})
            build.judged("headers", f"{name}: the header of the block of level {level}, on the state before it",
                         program, None, state=before, parent=parent, header=block["header"])
        value, parent = transition.apply(NETWORK, value, block)["state"], block["header"]
    closing, before, after = blocks[4], f"{name}_3", f"{name}_4"
    for signing, holds in ((holds_before, True), (holds_after, False)):
        if not signing:
            continue
        certificate = _certified(build, program, validators, closing, signing,
                                 round_=closing["header"]["payload_round"])
        rule = None if holds else "no_quorum"
        assert transition.certificate_rule(NETWORK, build.states[before], certificate) == rule
        after_holds = transition.two_thirds(build.states[after], certificate["signatures"])
        assert after_holds is not holds                                  # the two readings part
        build.file["state_before"].append({
            "why": f"{name}: a certificate of the block of level 4 that holds the quorum on the state "
                   f"{'before' if holds else 'after'} that block, and not on the state "
                   f"{'after' if holds else 'before'} it",
            "signed_by": program, "before": before, "block": closing, "after": after, "certificate": certificate,
            "rule": rule, "holds_after": after_holds})
        if delegated:
            # The level after the boundary is weighed with the new weights.
            following = blocks[5]["header"]
            later = _certified(build, program, validators, {"header": following}, signing,
                               round_=following["payload_round"])
            build.judged("certificates", f"{name}: the same signers certify the block of level 5, which is weighed "
                         "with the weights of the new period", program, "no_quorum" if holds else None,
                         state=after, certificate=later)
    if delegated:
        # The delegation stops weighing in the block of level 8, and the weight of its validator comes down there.
        before, after = f"{name}_7", f"{name}_8"
        certificate = _certified(build, program, validators, blocks[8], [0, 1],
                                 round_=blocks[8]["header"]["payload_round"])
        if transition.certificate_rule(NETWORK, build.states[before], certificate) is not None or \
                transition.two_thirds(build.states[after], certificate["signatures"]):
            raise ValueError(f"{name}: the end of a delegation does not part the two readings")
        build.file["state_before"].append({
            "why": f"{name}: a certificate of the block of level 8, in which the delegation stops weighing, "
                   "that holds the quorum on the state before that block, and not on the state after it",
            "signed_by": program, "before": before, "block": blocks[8], "after": after, "certificate": certificate,
            "rule": None, "holds_after": False})
    return closing


def _consensus_by_python(build: Build) -> None:
    """Section 9.7, the header and the final block, and section 9.6, the
    propose message, on a first state of four validators of the same
    weight: valid, and one change away for each rule, in the order of the
    module."""
    program = "python"
    validators = [build.identity(number, program) for number in VALIDATORS]
    account = build.identity(ACCOUNT, program)
    value = build.states["first"]
    parent = kern_state.first_header(chain_v1.genesis(value))
    proposer = _drawn(validators, value, parent)
    other = next(pair for pair in validators if pair.address != proposer.address)
    opening = build.sent(account, "transfer", 0, carry=True, recipient=validators[0].address, amount=1)
    block = chain_v1.block(value, parent, proposer, [opening])
    header = block["header"]
    on = {"state": "first", **_first(build, "first")}

    def heading(why: str, rule: Optional[str], given: dict) -> None:
        build.judged("headers", why, program, rule, **on, header=given)

    heading("the header of a block of level 1, signed by the proposer the draw names", None, header)
    heading("a header of level 2", "not_this_level", _resigned_header(build, header, proposer, level=2))
    heading("a header whose parent_hash is not the hash of its parent", "wrong_parent",
            _resigned_header(build, header, proposer, parent_hash="ab" * 48))
    heading("a header proposed and signed by a validator the draw does not name", "not_the_proposer",
            _resigned_header(build, header, other, proposer=other.address))
    build.judged("headers", "a header of another parent, proposed and signed by a validator the draw does not name: "
                 "the parent is looked at first", program, "wrong_parent", ["wrong_parent", "not_the_proposer"],
                 {"header": _resigned_header(build, header, other, proposer=other.address)}, **on,
                 header=_resigned_header(build, header, other, proposer=other.address, parent_hash="ab" * 48))
    heading("the ML-DSA part of the signature of the header damaged", "wrong_header_signature",
            {**header, "signature": build.damaged(header["signature"], "mldsa")})
    heading("the ECDSA part of the signature of the header damaged", "wrong_header_signature",
            {**header, "signature": build.damaged(header["signature"], "ecdsa")})
    unsigned = {name: item for name, item in header.items() if name != "signature"}
    heading("the header signed by its proposer for another purpose, kern.propose", "wrong_header_signature",
            {**unsigned, "signature": keys.signature_text(proposer.sign(schemas.signed_header(header),
                                                                        "kern.propose"))})
    heading("the header signed by its proposer for another network", "wrong_header_signature",
            {**unsigned, "signature": proposer.elsewhere(schemas.signed_header(header), "kern.header")})
    heading("the header signed by another validator, its proposer named", "wrong_header_signature",
            {**unsigned, "signature": schemas.sign_header(other, unsigned)})
    again = next(round_ for round_ in range(1, 64) if _drawn(validators, value, parent, round_) != proposer)
    later = _drawn(validators, value, parent, again)
    first_at_again = chain_v1.block(value, parent, later, [opening], round_=again)
    heading(f"a block first proposed at round {again}, by the proposer of that round", None, first_at_again["header"])
    block_hash = _hash(header)

    def proposing(why: str, rule: Optional[str], given: dict) -> None:
        build.judged("proposals", why, program, rule, **on, message=given)

    message = chain_v1.proposal(proposer, 1, 0, block_hash)
    proposing("the propose message of round 0, by the proposer of that round", None, message)
    proposing("a propose message of level 2", "not_this_level", _signed_message(message, proposer, level=2))
    proposing("a propose message of round 0 by a validator the draw does not name", "not_the_proposer",
              chain_v1.proposal(other, 1, 0, block_hash))
    build.judged("proposals", "a propose message of level 2 by a validator the draw does not name: the level is "
                 "looked at first", program, "not_this_level", ["not_this_level", "not_the_proposer"],
                 {"message": chain_v1.proposal(other, 1, 0, block_hash)}, **on,
                 message=chain_v1.proposal(other, 2, 0, block_hash))
    proposing("the ML-DSA part of its signature damaged", "wrong_message_signature",
              {**message, "signature": build.damaged(message["signature"], "mldsa")})
    proposing("signed by its validator for another network", "wrong_message_signature",
              {**{n: v for n, v in message.items() if n != "signature"},
               "signature": proposer.elsewhere(schemas.signed_message(message), "kern.propose")})
    proposing("signed by another validator, the proposer named", "wrong_message_signature",
              _signed_message(message, other))
    proposing(f"the block proposed again at round {again}, with the pre-endorsements of round 0: the message of the "
              f"proposer of round {again}", None, chain_v1.proposal(later, 1, again, block_hash, valid_round=0))
    proposing(f"the same message of round {again}, by the proposer of round 0, whose block it is", "not_the_proposer",
              chain_v1.proposal(proposer, 1, again, block_hash, valid_round=0))

    def finals(why: str, rule: Optional[str], given: dict) -> None:
        build.judged("final_blocks", why, program, rule, **on, final_block=given)

    every = _certified(build, program, validators, block, [0, 1, 2, 3])
    # Another block of the same level, dated a second later: its certificate is all the file holds of it.
    other_block = {"header": {**unsigned, "timestamp": unsigned["timestamp"] + 1}}
    finals("a block and the endorsements of the four validators", None, {"block": block, "certificate": every})
    finals("a block and the pre-endorsements of the four validators", "not_the_certificate_of_the_block",
           {"block": block, "certificate": _certified(build, program, validators, block, [0, 1, 2, 3], "preendorse")})
    finals("a block and the endorsements of another block of its level", "not_the_certificate_of_the_block",
           {"block": block, "certificate": _certified(build, program, validators, other_block, [0, 1, 2, 3])})
    finals("a block and endorsements of the hash of the block for another level", "not_the_certificate_of_the_block",
           {"block": block, "certificate": _certified_hash(validators, 2, block_hash)})
    late = chain_v1.block(value, parent, later, [], round_=again)
    finals(f"a block first proposed at round {again} and endorsements of round 0", "not_the_certificate_of_the_block",
           {"block": late, "certificate": _certified(build, program, validators, late, [0, 1, 2, 3], round_=0)})
    finals(f"the same block and endorsements of round {again}", None,
           {"block": late, "certificate": _certified(build, program, validators, late, [0, 1, 2, 3], round_=again)})
    damaged = {**block, "header": {**block["header"],
                                   "signature": build.damaged(block["header"]["signature"], "ecdsa")}}
    finals("the signature of the header damaged, the certificate of its hash", "wrong_header_signature",
           {"block": damaged, "certificate": every})
    build.judged("final_blocks", "the signature of the header damaged, and the endorsements of another block of its "
                 "level: the certificate is looked at first", program, "not_the_certificate_of_the_block",
                 ["not_the_certificate_of_the_block", "wrong_header_signature"],
                 {"final_block": {"block": damaged, "certificate": every}}, **on,
                 final_block={"block": damaged,
                              "certificate": _certified(build, program, validators, other_block, [0, 1, 2, 3])})
    two = _certified(build, program, validators, block, [0, 3])
    build.judged("final_blocks", "the signature of the header damaged, and the endorsements of two validators of four: "
                 "what costs no signature is looked at first", program, "no_quorum",
                 ["no_quorum", "wrong_header_signature"], {"final_block": {"block": damaged, "certificate": every}},
                 **on, final_block={"block": damaged, "certificate": two})
    soon = {**block, "header": _resigned_header(build, block["header"], proposer, timestamp=parent["timestamp"])}
    finals("a block dated at the second of its parent, and its certificate", "too_soon",
           {"block": soon, "certificate": _certified(build, program, validators, soon, [0, 1, 2, 3])})
    finals("a block and the endorsements of two validators of four", "no_quorum",
           {"block": block, "certificate": _certified(build, program, validators, block, [0, 3])})


def _consensus_by_go(build: Build, block: dict) -> None:
    """Section 9.6, the vote and the certificate, on a first state of four
    validators of the same weight: valid, and one change away for each
    rule. The block they are about is the block of level 1 this program
    signed on that state: nothing this half signs depends on a signature
    made in Python. And the certificate a node keeps: one from which no
    signature can be taken away without losing the quorum, and whose
    signatures are those of the certificate it was made from (the vector
    holds the property, not one choice of signatures)."""
    program = "go"
    validators = [build.identity(number, program) for number in VALIDATORS]
    account = build.identity(ACCOUNT, program)
    block_hash = _hash(block["header"])
    on = {"state": "first"}

    def voting(why: str, rule: Optional[str], given: dict) -> None:
        build.judged("votes", why, program, rule, **on, vote=given)

    vote = chain_v1.vote(validators[1], "endorse", 1, 0, block_hash)
    voting("an endorsement of a block of level 1 by a validator", None, vote)
    voting("a pre-endorsement of that block", None, chain_v1.vote(validators[2], "preendorse", 1, 0, block_hash))
    voting("an endorsement of level 2", "not_this_level", chain_v1.vote(validators[1], "endorse", 2, 0, block_hash))
    voting("an endorsement by an account that is no validator", "signer_not_a_validator",
           chain_v1.vote(account, "endorse", 1, 0, block_hash))
    build.judged("votes", "an endorsement of level 2 by an account that is no validator: the level is looked at first",
                 program, "not_this_level", ["not_this_level", "signer_not_a_validator"],
                 {"vote": chain_v1.vote(account, "endorse", 1, 0, block_hash)}, **on,
                 vote=chain_v1.vote(account, "endorse", 2, 0, block_hash))
    build.judged("votes", "an endorsement of level 2 by an account that is no validator and that has a key at that "
                 "level, whose signature verifies with it: a key makes no validator", program, "signer_not_a_validator",
                 state="first_1", vote=chain_v1.vote(account, "endorse", 2, 0, "ab" * 48))
    as_preendorsement = {**{name: item for name, item in vote.items() if name != "signature"}, "kind": "preendorse"}
    voting("an endorsement whose signature is the one of a pre-endorsement of the same block",
           "wrong_message_signature", {**vote, "signature": schemas.sign_message(validators[1], as_preendorsement)})
    voting("an endorsement signed by its validator for another network", "wrong_message_signature",
           {**vote, "signature": validators[1].elsewhere(schemas.signed_message(vote), "kern.endorse")})
    voting("an endorsement that names a validator and is signed by another one", "wrong_message_signature",
           chain_v1.vote(validators[1], "endorse", 1, 0, block_hash, validators[2]))
    voting("the ECDSA part of the signature of an endorsement damaged", "wrong_message_signature",
           {**vote, "signature": build.damaged(vote["signature"], "ecdsa")})
    again = chain_v1.vote(validators[2], "preendorse", 1, 2, block_hash, valid_round=1)
    voting("a pre-endorsement of that block proposed again at round 2, valid since round 1: it signs that valid round",
           None, again)
    voting("the same pre-endorsement, its valid round taken away", "wrong_message_signature",
           {name: item for name, item in again.items() if name != "valid_round"})
    voting("the same pre-endorsement, with the valid round 0", "wrong_message_signature", {**again, "valid_round": 0})
    voting("a pre-endorsement of round 2 that signs no valid round, with the valid round 1", "wrong_message_signature",
           {**chain_v1.vote(validators[2], "preendorse", 1, 2, block_hash), "valid_round": 1})

    def certifying(why: str, rule: Optional[str], given: dict) -> None:
        build.judged("certificates", why, program, rule, **on, certificate=given)

    every = _certified(build, program, validators, block, [0, 1, 2, 3])
    certifying("the endorsements of the four validators", None, every)
    certifying("the endorsements of three validators of four, of the same weight", None,
               _certified(build, program, validators, block, [0, 1, 3]))
    certifying("the endorsements of two validators of four: half the stake", "no_quorum",
               _certified(build, program, validators, block, [1, 2]))
    certifying("the pre-endorsements of the four validators", None,
               _certified(build, program, validators, block, [0, 1, 2, 3], "preendorse"))
    higher = {**block, "header": {**block["header"], "level": 2}}
    certifying("the endorsements of the four validators for a level 2", "not_this_level",
               _certified(build, program, validators, higher, [0, 1, 2, 3]))
    stranger = chain_v1.vote(account, "endorse", 1, 0, block_hash)["signature"]
    certifying("the four endorsements and one of an account that is no validator", "signer_not_a_validator",
               {**every, "signatures": {**every["signatures"], account.address: stranger}})
    build.judged("certificates", "the endorsements of level 2 of the four validators, and one of an account that is no "
                 "validator and that has a key at that level: every signature verifies with the key of its address",
                 program, "signer_not_a_validator", state="first_1",
                 certificate=_certified_hash([*validators, account], 2, "ab" * 48))
    last = sorted(every["signatures"])[-1]
    certifying("the four endorsements, the ML-DSA part of one of them damaged", "wrong_message_signature",
               {**every, "signatures": {**every["signatures"],
                                        last: build.damaged(every["signatures"][last], "mldsa")}})
    # Three of four hold the quorum without the last validator of the snapshot: its signature is verified all the
    # same, as every signature of a certificate is.
    outside = build.states["first"]["consensus_set"][-1]["address"]
    certifying("the four endorsements, the ECDSA part of the one of the last validator of the snapshot damaged: the "
               "three others hold the quorum, and every signature is verified", "wrong_message_signature",
               {**every, "signatures": {**every["signatures"],
                                        outside: build.damaged(every["signatures"][outside], "ecdsa")}})
    alone = {validators[0].address: every["signatures"][validators[0].address]}
    build.judged("certificates", "one endorsement of a validator and one of an account that is no validator: the "
                 "signers are looked at before the quorum", program, "signer_not_a_validator",
                 ["signer_not_a_validator", "no_quorum"], {"certificate": {**every, "signatures": alone}}, **on,
                 certificate={**every, "signatures": {**alone, account.address: stranger}})
    again = chain_v1.certificate(block, validators, "preendorse", 2, valid_round=1)
    certifying("the pre-endorsements of the four validators at round 2, which sign the valid round 1", None, again)
    certifying("the same certificate, its valid round taken away", "wrong_message_signature",
               {name: item for name, item in again.items() if name != "valid_round"})
    first = validators[0].address
    certifying("the same certificate, one of its pre-endorsements signing the valid round 0", "wrong_message_signature",
               {**again, "signatures": {**again["signatures"], first: chain_v1.vote(
                   validators[0], "preendorse", 1, 2, block_hash, valid_round=0)["signature"]}})
    _kept(build, program, "the four endorsements, of the same weight", "first", every)


def _rotating_validator(build: Build, program: str) -> None:
    """Section 9.6, read with section 9.14: the key of a level, in what the
    consensus checks. A validator whose rotation is in the block of level 1,
    which it proposes, signs the header of that block with the key the
    rotation replaces, the key of level 1. From level 2 it signs with the
    new key: its header, its propose message at the round where the draw
    names it, its votes and its signatures in a certificate of level 2 are
    judged on the state after the block of level 1, where the new entry is
    from level 2. Each is signed by the key of its level, and is valid, and
    by the other key, which breaks the rule of its signature. Each program
    signs its own block of level 1, which leads to the same state; the
    headers are signed in Go, the propose messages, the votes and the
    certificates in Python."""
    validators = [build.identity(number, program) for number in VALIDATORS]
    value = build.states["first"]
    parent = kern_state.first_header(chain_v1.genesis(value))
    rotating = _drawn(validators, value, parent)
    newer = build.identity(ROTATING, program)
    block = chain_v1.block(value, parent, rotating, [build.rotation(rotating, 0, newer)])
    after = build.whole("a validator rotates its key in the block of level 1, which it proposes and signs with the key "
                        "the rotation replaces", program, "first", block, after="rotating_1")
    assert after is not None
    if program == "go":
        on = {"state": "first", **_first(build, "first")}
        build.judged("headers", "the header of the block of level 1 that holds the rotation of its proposer, signed by "
                     "the key the rotation replaces, which is the key of level 1", program, None, **on,
                     header=block["header"])
        build.judged("headers", "the same header signed by the new key, which signs from level 2", program,
                     "wrong_header_signature", **on, header=_resigned_header(build, block["header"], newer))
        again = next(round_ for round_ in range(64)
                     if _drawn(validators, after, block["header"], round_).address == rotating.address)
        second = chain_v1.block(after, block["header"], rotating, [], round_=again, signer=newer)
        build.judged("headers", f"the header of a block of level 2 that the validator proposes at round {again}, "
                     "signed by its new key, the key of level 2, on the state after its rotation", program, None,
                     state="rotating_1", parent=block["header"], header=second["header"])
        build.judged("headers", "the same header signed by the key the rotation replaced", program,
                     "wrong_header_signature", state="rotating_1", parent=block["header"],
                     header=_resigned_header(build, second["header"], rotating))
        return
    # A header of level 2 on that block: what the votes and the certificate name, and the file holds no more of it.
    unsigned = {name: item for name, item in block["header"].items() if name != "signature"}
    level_two = {"header": {**unsigned, "level": 2, "parent_hash": _hash(block["header"])}}
    block_hash = _hash(level_two["header"])
    on = {"state": "rotating_1"}
    again = next(round_ for round_ in range(64)
                 if _drawn(validators, after, block["header"], round_).address == rotating.address)
    proposed = _hash({**level_two["header"], "payload_round": again})
    build.judged("proposals", f"the propose message of level 2 at round {again}, where the draw names the validator "
                 "that rotated its key in the block of level 1, signed by its new key", program, None, **on,
                 parent=block["header"], message=chain_v1.proposal(rotating, 2, again, proposed, signer=newer))
    build.judged("proposals", "the same message signed by the key its rotation replaced", program,
                 "wrong_message_signature", **on, parent=block["header"],
                 message=chain_v1.proposal(rotating, 2, again, proposed))
    build.judged("votes", "an endorsement of level 2 by the validator that rotated its key in the block of level 1, "
                 "signed by its new key", program, None, **on, vote=chain_v1.vote(rotating, "endorse", 2, 0, block_hash,
                                                                                    newer))
    build.judged("votes", "the same endorsement signed by the key its rotation replaced", program,
                 "wrong_message_signature", **on, vote=chain_v1.vote(rotating, "endorse", 2, 0, block_hash))
    build.judged("certificates", "the endorsements of level 2 of the four validators, the one that rotated its key "
                 "signing with the new one", program, None, **on,
                 certificate=chain_v1.certificate(level_two, validators, signers={rotating.address: newer}))
    build.judged("certificates", "the same endorsements, the one that rotated its key signing with the key its "
                 "rotation replaced", program, "wrong_message_signature", **on,
                 certificate=chain_v1.certificate(level_two, validators))


def _kept(build: Build, program: str, why: str, state: str, certificate: dict) -> None:
    """The certificate a node keeps of a certificate, as kern.transition
    chooses it: the vector holds the property, not the choice."""
    build.file["kept"].append({"why": why, "signed_by": program, "state": state, "certificate": certificate,
                               "kept": transition.smallest_certificate(build.states[state], certificate)})


def _at_the_edge_of_64_bits(build: Build, program: str) -> None:
    """Section 9.6: the quorum is more than two thirds of the stake, counted
    in integers that no client cuts to 64 bits. A state whose two
    validators hold 2^63 - 2 and 1: the first one alone holds the quorum,
    which a count folded on 64 bits without a sign denies, and the second
    one alone does not, which a count folded with a sign grants."""
    heavy, light = build.identity(0, program), build.identity(1, program)
    value = build.first_state([(heavy, INT_MAX - 1), (light, 1)], {})
    edge = build.keep("edge", value)
    parent = kern_state.first_header(chain_v1.genesis(value))
    block = chain_v1.block(value, parent, _drawn([heavy, light], value, parent), [])
    build.whole("an empty block on a state whose stake is 2^63 - 1", program, edge, block, after="edge_1")
    for signing, weight, rule in (([heavy], "2^63 - 2", None), ([light], "1", "no_quorum")):
        build.judged("certificates", f"the endorsement of the validator of weight {weight} alone, of a stake of "
                     "2^63 - 1", program, rule, state=edge, certificate=chain_v1.certificate(block, signing))


def _pure(build: Build) -> None:
    """What reads no signature: the validator a draw names, the quorum of a
    set of weights at the edge of 64 bits, and the backup key that is
    current at a level, at both ends of its wait."""
    # Each set of weights at a level of its own: the first of a network, the one after it, one past an epoch of
    # 120 levels, one past 2^32, and the last there is. The seed is any 48 bytes.
    draws = [([1], range(3), 1), ([1, 1, 1], range(12), 2), ([5, 3, 2], range(6), 121),
             ([1] * 7 + [INT_MAX - 7], range(4), 2**32 + 1), ([2**62, 2**62 - 1], range(4), INT_MAX)]
    seed = hashlib.sha3_384(b"kern signed vectors, a parent block").digest()
    for weights, rounds, level in draws:
        snapshot = [{"address": chain_v1.address(f"validator {place}"), "stake": weight}
                    for place, weight in enumerate(weights)]
        entry = transition.draw_entry({"draw_seed": seed.hex(), "level": level - 1})
        for round_ in rounds:
            build.file["draws"].append({
                "draw_weights": snapshot, "draw_seed": seed.hex(), "level": level, "round": round_,
                "entry": entry.hex(), "number": str(transition.proposer_draw(NETWORK, entry, round_)),
                "proposer": transition.proposer(NETWORK, {"draw_weights": snapshot}, entry, round_)})
    # Whether each set holds the quorum is written here, and kern.transition must say the same.
    quorums = [([1, 1, 1], [0, 1], False, "two of three of the same weight hold two thirds, and no more"),
               ([1, 1, 1], [0, 1, 2], True, "three of three"), ([1, 1, 1, 1], [0, 1, 2], True, "three of four"),
               ([1, 1, 1, 1], [0, 1], False, "two of four"),
               ([1, 1, 1, 6], [3], False, "six of nine: two thirds alone"),
               ([1, 1, 1, 7], [3], True, "seven of ten"),
               ([1, 1, 1], [0, 1, 1, 0, 1], False, "an address given three times"),
               ([2**61, 2**61, 2**61], [0, 1], False, "weights that a number with a point cannot tell apart"),
               ([2**61 + 1, 2**61, 2**61], [0, 1], True, "the same, one more"),
               ([INT_MAX], [0], True,
                "one validator holds 2^63 - 1: a count folded on 64 bits without a sign denies it"),
               ([1, INT_MAX - 1], [0], False, "a validator of 1 among 2^63 - 1: a count folded with a sign grants it"),
               ([1, INT_MAX - 1], [1], True, "the other one")]
    for weights, signing, holds, why in quorums:
        snapshot = [{"address": chain_v1.address(f"validator {place}"), "stake": weight}
                    for place, weight in enumerate(weights)]
        signers = [snapshot[place]["address"] for place in signing]
        if transition.two_thirds({"consensus_set": snapshot}, signers) is not holds:
            raise ValueError(f"{why}: kern.transition says the quorum is {'not ' if holds else ''}held")
        build.file["quorums"].append({"why": why, "consensus_set": snapshot, "signers": signers, "holds": holds})
    validators = [identities_v1.identity(number) for number in VALIDATORS]
    account, second, third = (identities_v1.identity(number) for number in (ACCOUNT,) + LATER_KEYS)
    value = json.loads(json.dumps(build.states["first_1"]))
    value["constants"]["backup_key_delay_blocks"] = 5
    value["level"] = 4
    for level, newer in ((3, second), (5, third)):
        value["keys"][account.address].append({"from": level, "public_key": keys.public_key_text(newer.public_key),
                                               "backup_key": keys.backup_key_text(newer.backup_key)})
    value["nonces"][account.address] += 2
    backed = build.keep("backups", value)
    build.used.update((ACCOUNT,) + LATER_KEYS)
    for address, levels in ((account.address, range(0, 13)), (validators[0].address, (0, 1, 2**63 - 1))):
        for level in levels:
            current = kern_state.current_backup_key(value, address, level)
            build.file["backup_keys"].append({"state": backed, "address": address, "level": level,
                                              "backup_key": None if current is None else keys.backup_key_text(current)})


def _batches(build: Build) -> None:
    """Section 9.20, read with section 9.14: a rollup batch, signed by its
    sequencer in the context `kern.batch`, is verified with the key the
    registry of a state holds for the address of the sequencer at a level:
    a batch carries no key. The sequencer is the account of the state
    `backups`, whose keys two rotations replace: the key that signs is the
    one of level 4, and at level 5 the registry holds another one. Each
    program signs the batch; each vector is valid, or one change away from
    a valid one: a part of the signature turned over, or another level. The
    general rule of the schemes holds for a batch: on the state `crisis`,
    one signed by the first key of the same account counts to the level
    before the emergency and no further. Its
    two roots are commitments of the Mini-EVM before and after its program,
    and `tx_data_hash` is the hash of that program."""
    state = build.states["backups"]
    trace = execute(NETWORK, PROGRAM, gas=100_000)
    batch = {"rollup_id": "rollup-1", "batch_index": 0, "parent_state_root": trace.commitments[0].hex(),
             "state_root": trace.commitments[-1].hex(),
             "tx_hashes": [hashlib.sha3_384(f"kern signed vectors, transaction {n} of a rollup".encode()).hexdigest()
                           for n in (1, 2)],
             "tx_data_hash": schemas.program_hash(NETWORK, PROGRAM).hex(), "timestamp": chain_v1.MOMENT,
             "sequencer": identities_v1.identity(ACCOUNT).address}
    level = state["level"]
    crisis = build.states["crisis"]
    for program in PROGRAMS:
        signer = build.identity(LATER_KEYS[0], program)
        text = keys.signature_text(signer.sign(schemas.signed_batch(batch), "kern.batch"))
        own = keys.signature_text(build.identity(ACCOUNT, program).sign(schemas.signed_batch(batch), "kern.batch"))
        for why, at, signature, valid in (
                (f"a batch signed by its sequencer with the key of level {level}, by {program}", level, text, True),
                ("the same batch, the ML-DSA part of its signature damaged", level, build.damaged(text, "mldsa"),
                 False),
                ("the same batch, the ECDSA part of its signature damaged", level, build.damaged(text, "ecdsa"),
                 False),
                (f"the same batch read at level {level + 1}, where the registry holds another key of its "
                 "sequencer", level + 1, text, False),
                ("a batch signed by its sequencer with its hybrid key, read at the last level before an emergency",
                 crisis["level"] - 1, own, True),
                ("the same batch read at the first level of the emergency, which retires the scheme of that key",
                 crisis["level"], own, False)):
            on = "crisis" if signature == own else "backups"
            signed = {**batch, "signature": signature}
            schemas.check("rollup batch", signed, NETWORK)
            if transition.batch_signed(NETWORK, build.states[on], signed, at) is not valid:
                raise ValueError(f"{why}: kern.transition does not say {'valid' if valid else 'invalid'}")
            build.file["batches"].append({"why": why, "signed_by": program, "state": on, "level": at,
                                          "batch": signed, "hash": schemas.batch_hash(NETWORK, signed).hex(),
                                          "valid": valid})


DESCRIPTION = (
    "Vectors of structure version 1 whose signatures are real (docs/api-stability.md, section 9.11). A long text "
    "that the file holds twice or more, a key, a signature or what one signs, stands once, in `texts`: `@` and a "
    "number, where a text is awaited, is the text at that place in the list, from 0. The places named under "
    "`signatures` are those of the file once its texts are put back. Every state is under `states`, by its name. "
    "`blocks`: whole blocks on a state, valid with the state they lead to and its root, "
    "the operations that fail and what each report does (`did`), or invalid by the rule and at the transaction "
    "given, or at the object of an emergency given (`object`). Such a block has the form of a block of normal "
    "operation, that of a block of an emergency where the vector says so (`form`), or none at all where that is null: "
    "a transaction of it has a signature that no form holds beside the other one, and its rule is asked all the same. "
    "`headers`, `proposals`, `votes`, `certificates`, "
    "`final_blocks`: what the consensus checks of each, with the whole block of `blocks` at the place `with_block` "
    "when it is judged with one, on "
    "the state before its block, with the header of its parent, which for a block of level 1 is the block of "
    "level 0 of the genesis of that state at `genesis_timestamp`, and the first rule broken, or none (section "
    "9.6). `state_before`: a certificate of a block that changes weights, judged on the state before it, with what "
    "the weights of the state after it would say. `kept`: a certificate and the certificate a node keeps of it, of "
    "which a reader checks the property and not the choice. `draws`, `quorums`, `backup_keys`: the validator a "
    "draw names, whether a set of weights holds the quorum, the backup key current at a level. `batches`: a rollup "
    "batch with its hash, verified with the key the registry of a state holds for its sequencer at the level given, "
    "valid or not (section 9.20). `signatures`: every "
    "hybrid signature of the file, where it stands, the identity that made it, its purpose, the network of its "
    "context, "
    "the bytes signed, the program that signed (`python` with kern.keys, randomized; `go` with profile_check.go, "
    "deterministic) and, for a signature damaged on purpose, the byte turned over. `identities`: the seeds, which "
    "are the numbers of tests/identities_v1.py. `fee_floor`: the two values of the fee floor of every state.")


def build(floor: dict = FLOOR, programs: Optional[dict[str, Sign]] = None) -> dict:
    """The file, built with the fee floor given and the two programs that sign."""
    made = Build(floor, programs or {"python": Python()})
    _first_transactions(made, "python")
    first_by_go, _ = _first_transactions(made, "go")
    _rotations(made, "go", first_by_go)
    _reported(made, "python")
    _retired(made, "python")
    _declaring(made, "python")
    _in_an_emergency(made, "python")
    _weights_of_a_level(made, "go", "period", [STAKE] * 4, True, [1, 2, 3], [0, 1])
    heavy = _weights_of_a_level(made, "python", "slashing_4", [4 * STAKE, STAKE, STAKE, STAKE], False, [0, 1], [])
    _weights_of_a_level(made, "python", "slashing_2", [2 * STAKE, STAKE, STAKE, STAKE], False, [], [1, 2, 3])
    _consensus_by_python(made)
    _kept(made, "python", "the endorsements of a level whose first validator weighs four times each other one",
          "slashing_4_3", _certified(made, "python", [made.identity(number, "python") for number in VALIDATORS], heavy,
                                   [0, 1, 2, 3], round_=heavy["header"]["payload_round"]))
    _consensus_by_go(made, first_by_go)
    _reported_by_go(made)
    for program in PROGRAMS:
        _rotating_validator(made, program)
    _at_the_edge_of_64_bits(made, "python")
    _pure(made)
    _batches(made)
    document: dict[str, Any] = {"description": DESCRIPTION, "network_id": NETWORK.hex(),
                                "other_network_id": OTHER.hex(), "fee_floor": dict(floor)}
    document["identities"] = [{"number": number, "seed": identities_v1.seed(number).hex(),
                               "address": identities_v1.identity(number).address,
                               **chain_v1.carried(identities_v1.identity(number))} for number in sorted(made.used)]
    document["states"] = made.states
    document.update(made.file)
    document["signatures"] = _records(made, document)
    # Every signature made stands in the file, or is one turned back from a signature damaged there: what lets
    # the file be built again from the signatures it holds.
    replays = {program: Replay(document, program) for program in made.programs}
    stray = [request for request, signature in made.made.items()
             if replays[request[0]].held.get(request[1:]) != signature]
    if stray:
        raise ValueError(f"{len(stray)} signatures made that the file does not hold")
    return document


def _records(made: Build, document: dict) -> list[dict]:
    """Every signature of the families, where it stands, with what was signed."""
    found: list[dict] = []

    def walk(value: Any, path: str) -> None:
        if isinstance(value, dict):
            for name in sorted(value):
                walk(value[name], f"{path}.{name}" if path else name)
        elif isinstance(value, list):
            for position, item in enumerate(value):
                walk(item, f"{path}.{position}")
        elif isinstance(value, str) and value.startswith(keys.SIGNATURE_TEXT_PREFIX):
            found.append({"at": path, **made.records[keys.signature_from_text(value)]})

    for family in made.file:
        walk(document[family], family)
    return found


# A hybrid key is a text of 2,737 characters and a signature one of up to 47,558, and the states of the file hold the
# same ones many times. The file writes each long text that it holds twice or more once, in the list `texts`, and `@`
# and its place in that list wherever it stands: no other text of the file begins with that sign.
LONG_TEXT = 1_000


def _changed_texts(value: Any, change: Callable[[str], str]) -> Any:
    """The same value, each of its texts changed; the names of its members are kept."""
    if isinstance(value, dict):
        return {name: _changed_texts(item, change) for name, item in value.items()}
    if isinstance(value, list):
        return [_changed_texts(item, change) for item in value]
    return change(value) if isinstance(value, str) else value


def shortened(document: dict) -> dict:
    """The document with each long text it repeats written once: what the
    file holds. Raises ValueError unless `expanded` gives it back whole."""
    counted: dict[str, int] = {}

    def count(text: str) -> str:
        counted[text] = counted.get(text, 0) + 1
        return text

    _changed_texts(document, count)
    texts = [text for text, times in counted.items() if times > 1 and len(text) > LONG_TEXT]
    places = {text: f"@{place}" for place, text in enumerate(texts)}
    short = _changed_texts(document, lambda text: places.get(text, text))
    whole = {name: value for name, value in short.items() if name != "description"}
    short = {"description": document["description"], "texts": texts, **whole}
    if any(text.startswith("@") for text in counted) or written(expanded(short)) != written(document):
        raise ValueError("the short form does not give the document back")
    return short


def expanded(short: dict) -> dict:
    """The document of a file, each of its long texts in its places: the inverse of `shortened`."""
    texts = short["texts"]
    return _changed_texts({name: value for name, value in short.items() if name != "texts"},
                          lambda text: texts[int(text[1:])] if text.startswith("@") else text)


def written(document: dict) -> str:
    return json.dumps(document, indent=1, ensure_ascii=False) + "\n"


def read(path: Path = FILE) -> dict:
    """The document of the file, its long texts in their places."""
    return expanded(json.loads(path.read_text(encoding="utf-8")))


def half(document: dict, program: str) -> dict:
    """What a file holds that depends on no signature of the other program:
    every vector a program signed, in its place, every vector that holds
    no signature, the states and the records of the signatures it made."""
    kept = {name: value for name, value in document.items() if name not in FAMILIES and name != "signatures"}
    for family in FAMILIES:
        kept[family] = [vector if vector.get("signed_by", program) == program else None for vector in document[family]]
    kept["signatures"] = [record for record in document["signatures"] if record["by"] == program]
    return kept


def kept(text: str, judge: Callable[[], bool], path: Path = FILE) -> bool:
    """Writes the file, then keeps it only if `judge`, which reads it,
    accepts it. On a refusal, and on anything that stops the judge before
    it answers, the file is put back as it was found, or taken away where
    there was none; what stopped the judge then goes on."""
    found = path.read_bytes() if path.exists() else None
    accepted = False
    try:
        path.write_text(text, encoding="utf-8", newline="\n")
        accepted = judge()
    finally:
        if not accepted:
            if found is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(found)
    return accepted


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Builds tests/vectors/kern/signed.json.")
    parser.add_argument("--fee-floor-base", type=int, default=FLOOR["fee_floor_base"])
    parser.add_argument("--fee-floor-per-byte", type=int, default=FLOOR["fee_floor_per_byte"])
    parser.add_argument("--go", default="go", help="the go command, which runs profile_check.go -signer")
    parser.add_argument("--check", action="store_true",
                        help="build the file again, write nothing, and compare the half signed in Go with the file")
    given = parser.parse_args(argv)
    floor = {"fee_floor_base": given.fee_floor_base, "fee_floor_per_byte": given.fee_floor_per_byte}
    if given.check:
        floor = read()["fee_floor"]
    go = Go(given.go)
    try:
        document = build(floor, {"python": Python(), "go": go})
    finally:
        go.close()
    if given.check:
        held = read()
        same = json.dumps(half(document, "go"), indent=1, ensure_ascii=False) == \
            json.dumps(half(held, "go"), indent=1, ensure_ascii=False)
        print(f"{FILE}: the half signed in Go is {'the same, to the byte' if same else 'NOT the same'}, "
              f"{sum(record['by'] == 'go' for record in document['signatures'])} signatures")
        return 0 if same else 1
    text = written(shortened(document))

    def judge() -> bool:
        # The second judge: the Go program reads the whole file, every signature verified, with tables of its own.
        judged = subprocess.run([given.go, *JUDGE], cwd=FILE.parent, capture_output=True, text=True)
        print(judged.stdout, end="")
        if judged.returncode != 0:
            print(judged.stderr, end="", file=sys.stderr)
        return judged.returncode == 0

    if not kept(text, judge):
        print(f"the Go program refuses what this program built: {FILE} is as it was", file=sys.stderr)
        return 1
    print(f"wrote {FILE}: {len(text.encode('utf-8'))} bytes, {len(document['signatures'])} signatures")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
