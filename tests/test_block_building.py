# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A block built one transaction at a time, by kern.transition.

The proposer of a block chooses what it holds: it offers transactions one
by one to the block it builds on the state before it, and each one is
taken, left for a later block, or evicted. kern.transition gives that
building beside `apply`: `begin` opens the block of the next level on a
state, `offer` says what the block does with one transaction, and
`finish` takes the steps that follow the transactions of a block
(docs/api-stability.md, section 9.16) and gives the root of the state the
block leads to. What holds it here:

- every whole block of tests/vectors/kern/schemas.json: its transactions,
  offered one by one, make a block that `apply` accepts and that leads to
  the same state, to the byte; a transaction that makes a vector invalid
  is the one that is not taken, for the rule the vector names;
- 4,000 blocks drawn at random with a fixed seed, as tests/test_transition.py
  draws them: the same, and, where the block drawn is valid, the block
  built is that block;
- what is not taken leaves the working state as it was, and no copy of
  the state is made to try a transaction;
- real keys: what a first transaction carries is verified before it is
  recorded.

The node uses the module (tests/test_crypto_inventory.py).
"""

from __future__ import annotations

import copy
import json
import sys
from collections import Counter
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
import schema_reference as sch
import schema_vectors as sv
from kern import keys, schemas, state, transition
from test_transition import QUICK, STARTS, Drawing, _starts

FILE = json.loads(sv.FILE.read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(FILE["network_id"])
INT_MAX = 2**63 - 1


@pytest.fixture(scope="module")
def read():
    """The file read as tests/test_transition.py reads it: each accepted
    object under its name, and each state a whole block leads to under the
    name its vector gives it."""
    vectors = sv.Vectors(NETWORK)
    for record in FILE["accepted"]:
        vectors.objects[record["name"]] = vectors.expand(record["object"])
    for record in FILE["transitions"]:
        if "name" in record:
            before, then = vectors.objects[record["from"]], record["then"]
            vectors.objects[record["name"]] = vectors.edited(before, then["remove"], then["set"])
    return {"vectors": vectors, "objects": vectors.objects}


def _built(header: dict, done: dict) -> dict:
    """The block a building gives: its transactions, and the header of the
    block offered to it with the roots of what it took and of the state it
    leads to."""
    taken = done["transactions"]
    return {"header": {**header, "level": done["state"]["level"], "state_root": done["state_root"],
                       "txs_root": schemas.txs_root(NETWORK, taken).hex(),
                       "witness_root": schemas.witness_root(NETWORK, taken).hex()},
            "transactions": taken}


def _accepted(before: dict, header: dict, done: dict, language=None) -> None:
    """The block a building gives is a block of its schema that `apply`
    accepts, and it leads to the state the building gives, to the byte."""
    built = _built(header, done)
    schemas.check("block", built, NETWORK)
    answer = transition.apply_verified_by(sv.FILLERS, NETWORK, before, built, language)
    assert answer == {"valid": True, "state": done["state"], "failed": done["failed"]}
    assert keys.canonical_json(answer["state"]) == keys.canonical_json(done["state"])
    assert done["state_root"] == state.state_root(NETWORK, answer["state"]).hex()


# ---------------------------------------------------------------------------
# The whole blocks of the vectors
# ---------------------------------------------------------------------------

class Answers(sch.Said):
    """What a vector says of the language, given to a building: an answer
    that was asked for an execution taken back was asked all the same."""

    def undone(self, position: int) -> None:
        pass


def test_every_whole_block_of_the_vectors_built_one_transaction_at_a_time_is_a_block_apply_accepts(read):
    """Section 9.18. The transactions of each whole block of the vectors
    are offered in their order to a block built on the state the vector
    applies them to, by the proposer of the vector. A valid vector gives
    back its own block and its own state. A vector that a transaction
    makes invalid gives back the transactions before it, all taken, and
    that transaction is not taken, for the rule the vector names; what
    the building gives is still a block `apply` accepts. The level and the
    root of a whole block cannot be wrong: a building opens the next level,
    and gives the root of what it leads to. A creation or a call that has
    the contracts grow too much is run and taken back; a building looks at
    it when it comes, so it does not take the one block of the vectors
    whose second transaction goes past the bound and whose third one comes
    back under it: it gives a block apart, without those two."""
    vectors, objects = read["vectors"], read["objects"]
    seen: Counter = Counter()
    for record in FILE["transitions"]:
        before, block = objects[record["from"]], vectors.expand(record["block"])
        header, sent = block["header"], block["transactions"]
        language = record.get("language", {})
        beyond = record["why"].startswith("the same two, then a call that takes")
        if beyond:
            language = {name: language[name] for name in "01"}      # the last call, its nonce ahead, is not run
        given = copy.deepcopy((before, block))
        # What the language says is what the vector carries; a block that is invalid before any transaction runs
        # carries nothing of it, and the interpreter of the node answers for what its building takes.
        building = transition.begin_verified_by(sv.FILLERS, NETWORK, before, header["proposer"],
                                                Answers(language) if language else None,
                                                parent_hash=header["parent_hash"])
        verdicts = [building.offer(tx) for tx in sent]
        done = building.finish()
        assert (before, block) == given, record["why"]
        taken = [tx for tx, (verdict, _) in zip(sent, verdicts) if verdict == transition.TAKEN]
        assert done["transactions"] == taken, record["why"]
        kept = {position: said for position, said in language.items() if int(position) < len(taken)}
        _accepted(before, header, done, sch.Said(kept) if kept else None)
        if beyond:
            assert verdicts == [(transition.TAKEN, None), (transition.LEFT, "contracts_grow_too_much"),
                                (transition.LEFT, "wrong_nonce")]
            seen["valid, and built otherwise"] += 1
        elif "rule" not in record:
            then = record["then"]
            assert verdicts == [(transition.TAKEN, None)] * len(sent), record["why"]
            assert done["state"] == vectors.edited(before, then["remove"], then["set"]), record["why"]
            assert done["failed"] == then["failed"] and done["state_root"] == then["state_root"], record["why"]
            seen["valid"] += 1
        elif record["rule"] == "too_many_executions":
            # One creation or one call more than the constants of the state allow: each is taken while the block
            # has room for its kind, and the last one, which finds none, is left for a later block.
            assert verdicts == [(transition.TAKEN, None)] * (len(sent) - 1) + [(transition.LEFT, record["rule"])], \
                record["why"]
            seen[record["rule"]] += 1
        elif record["rule"] == "contracts_grow_too_much":
            # The last transaction fits by itself, and not in what is left of the bound: a later block can take it.
            assert verdicts == [(transition.TAKEN, None)] * (len(sent) - 1) + [(transition.LEFT, record["rule"])]
            seen[record["rule"]] += 1
        elif record["rule"] in transition.WHOLE_BLOCK_RULES:
            assert all(verdict == transition.TAKEN for verdict, _ in verdicts), record["why"]
            seen[record["rule"]] += 1
        elif "at" in record:
            at = record["at"]
            assert verdicts[:at] == [(transition.TAKEN, None)] * at, record["why"]
            assert verdicts[at][1] == record["rule"] and verdicts[at][0] != transition.TAKEN, record["why"]
            seen[record["rule"]] += 1
        else:
            # The block is too large: each transaction is taken while there is room for it, and the first one
            # that finds none is left for a later block.
            assert record["rule"] == "block_too_large"
            first = next(position for position, (verdict, _) in enumerate(verdicts) if verdict != transition.TAKEN)
            if verdicts[first][1] != record["rule"]:
                # The whole block is named by its size, which comes first. Built one transaction at a time, it meets
                # the other rule before its room is full, and what it takes stays under the bound.
                assert set(verdicts[first:]) in ({(transition.LEFT, "too_many_executions")},
                                                 {(transition.LEFT, "wrong_nonce")}), record["why"]
                seen["too large, and another rule"] += 1
                continue
            assert verdicts[first] == (transition.LEFT, "block_too_large"), record["why"]
            room = before["parameters"]["max_block_bytes"]
            assert sum(schemas.transaction_size(tx) for tx in sent[:first + 1]) > room >= \
                sum(schemas.transaction_size(tx) for tx in sent[:first])
            seen[record["rule"]] += 1
    assert len(FILE["transitions"]) == 77 and seen["valid"] == 47
    assert seen == {"valid": 47, "valid, and built otherwise": 1, "fee_under_floor": 12, "wrong_level": 2,
                    "wrong_state_root": 2, "wrong_nonce": 1, "block_too_large": 1, "too large, and another rule": 2,
                    "too_many_executions": 2, "contracts_grow_too_much": 1, "key_missing": 1,
                    "key_carried_again": 1, "key_of_another": 1,
                    "not_a_key": 1, "key_known": 2}


# ---------------------------------------------------------------------------
# Blocks drawn at random
# ---------------------------------------------------------------------------

def _whole(value: dict, block: dict):
    """What `transition` says of a whole block, or that it refuses it loudly."""
    try:
        return transition.transition_verified_by(sv.FILLERS, NETWORK, value, block, transition.Interpreter())
    except ValueError:
        return "refused loudly"


def test_blocks_drawn_at_random_built_one_transaction_at_a_time_are_blocks_apply_accepts(read):
    """4,000 blocks drawn with a fixed seed, as the comparison with the
    reference draws them, in chains of 25 blocks at most, each built on
    the state the block before it leads to. The transactions of each
    block are offered in their order to a block built by its proposer.

    Up to the first transaction that makes the block drawn invalid, every
    transaction is taken and the working state is the one `transition`
    holds; that transaction is not taken, for the rule `transition` names,
    or makes the building refuse loudly where `transition` does. A block
    drawn that is valid is built again, transaction for transaction, with
    the same state and the same operations that fail. And whatever was
    offered, the block a building gives is one `apply` accepts, leading
    to the state the building gives, to the byte."""
    vectors, states = read["vectors"], _starts(read["objects"])
    drawing = Drawing(20261224, vectors)
    drawn = chains = 0
    whole: Counter = Counter()
    offered: Counter = Counter()
    while drawn < 4000:
        start = drawing.rng.choice(STARTS)
        value = states[start]
        chains += 1
        for _ in range(25 if start in QUICK else 8):
            if drawn == 4000:
                break
            block = drawing.block(value)
            drawn += 1
            header, sent = block["header"], block["transactions"]
            told = _whole(value, block)
            try:
                building = transition.begin_verified_by(sv.FILLERS, NETWORK, value, header["proposer"],
                                                        transition.Interpreter(), parent_hash=header["parent_hash"])
            except ValueError:
                # A proposer that is no validator: what `transition` refuses loudly, unless it finds first that
                # the block is of another level, or too large.
                assert told == "refused loudly" or told["rule"] in ("wrong_level", "block_too_large"), drawn
                assert header["proposer"] not in [validator["address"] for validator in value["validators"]]
                whole["no validator"] += 1
                continue
            stops = len(sent)                       # the first transaction `transition` does not take
            if told != "refused loudly" and not told["valid"] and "at" in told:
                stops = told["at"]
            verdicts = []
            refused_at = None
            for position, tx in enumerate(sent):
                try:
                    verdicts.append(building.offer(tx))
                except ValueError:
                    refused_at = position
                    break
            if refused_at is not None:
                # What no block holds: `transition` refuses it loudly at the same transaction, or never reaches
                # it, the block being of another level or too large, or a transaction before it breaking a rule.
                assert told == "refused loudly" or told["rule"] in ("wrong_level", "block_too_large") or \
                    stops < refused_at, drawn
                whole["refused loudly"] += 1
                continue
            for verdict, rule in verdicts:
                offered[verdict, rule] += 1
            if told == "refused loudly":
                whole["refused loudly by transition alone"] += 1
            elif told["valid"]:
                assert verdicts == [(transition.TAKEN, None)] * len(sent), drawn
            elif told["rule"] in ("wrong_level", "block_too_large"):
                pass                                # the building opens the next level, and leaves what has no room
            else:
                assert verdicts[:stops] == [(transition.TAKEN, None)] * stops, drawn
                assert verdicts[stops][1] == told["rule"] and verdicts[stops][0] != transition.TAKEN, drawn
            done = building.finish()
            _accepted(value, header, done, transition.Interpreter())
            if told != "refused loudly" and told["valid"]:
                assert done["transactions"] == sent and done["state"] == told["state"], drawn
                assert done["failed"] == told["failed"], drawn
                whole["valid"] += 1
            elif told != "refused loudly":
                whole[told["rule"]] += 1
            if drawn % 4 == 0:
                state.check("state", done["state"], NETWORK)
            value = done["state"]
    assert drawn == 4000 and chains >= 160
    assert whole["valid"] >= 2800, whole
    # What was offered is worth the comparison: every rule that keeps a transaction out of a block was met,
    # and each of the two that leave one for a later block.
    rules = set(transition.BLOCK_RULES + transition.KEY_RULES)
    met = {rule for (verdict, rule) in offered if verdict != transition.TAKEN}
    assert met == rules, sorted(rules - met)
    assert {(verdict, rule) for (verdict, rule) in offered if verdict == transition.LEFT} == {
        (transition.LEFT, "wrong_nonce"), (transition.LEFT, "block_too_large")}, offered
    assert offered[transition.EVICTED, "wrong_nonce"] >= 8 and offered[transition.TAKEN, None] >= 7000, offered


# ---------------------------------------------------------------------------
# What a building does with what it does not take
# ---------------------------------------------------------------------------

def test_a_transaction_a_building_does_not_take_is_left_or_evicted_and_changes_nothing(read, monkeypatch):
    """A transaction that this block cannot take is left when a later
    block may: its nonce is ahead of the one of its sender, or the block
    has no room left for it. It is evicted when it breaks a rule of a
    block on the state as it stands: a nonce that is spent, a fee that
    is not held or under the floor, another chain, the treasury, its
    keys, its signature. Either way the working state is the one before
    it was offered, and the state is copied once, when the block opens."""
    objects = read["objects"]
    quick = copy.deepcopy(objects["state_quick"])
    quick["parameters"]["fee_floor_enabled"] = True
    sender, proposer, recipient = (validator["address"] for validator in quick["validators"])
    assert quick["balances"][sender] >= 10**8 and sender in quick["keys"]
    keyless = read["vectors"].expand({"$account": 140})
    assert keyless not in quick["keys"] and keyless not in quick["balances"]
    quick["balances"][keyless] = 10**9                  # an account that holds funds and has no key yet
    quick["total_supply"] += 10**9
    nonce = quick["nonces"].get(sender, 0)
    filler = read["vectors"].expand({"$sig": 7})

    def sent(kind: str = "transfer", **changed) -> dict:
        """A transaction of the sender, with a fee at the floor unless it is given."""
        fields = {"recipient": recipient, "amount": 5} if kind == "transfer" else {"code": "x" * 65_536,
                                                                                   "initial_storage": {}}
        tx = {"kind": kind, "sender": sender, "nonce": nonce, "fee": 0, "gas_limit": 10_000,
              "chain_id": quick["chain_id"], **fields, "signature": filler, **changed}
        if "fee" not in changed:
            for _ in range(4):                      # the size of a transaction counts the digits of its fee
                tx["fee"] = quick["parameters"]["fee_floor_base"] + \
                    quick["parameters"]["fee_floor_per_byte"] * schemas.transaction_size(tx)
        return tx

    transfer = sent
    copies: list = []
    deepcopy = copy.deepcopy

    def counted(value, *given):
        if isinstance(value, dict) and "consensus_set" in value:
            copies.append(value["level"])
        return deepcopy(value, *given)

    monkeypatch.setattr(transition.copy, "deepcopy", counted)
    building = transition.begin_verified_by(sv.FILLERS, NETWORK, quick, proposer, parent_hash="ab" * 48)
    assert copies == [quick["level"]]
    cases = [
        (transfer(nonce=nonce + 1), (transition.LEFT, "wrong_nonce")),
        (transfer(nonce=INT_MAX), (transition.EVICTED, "wrong_nonce")),
        (transfer(chain_id="kern-testnet"), (transition.EVICTED, "wrong_chain")),
        (transfer(fee=10), (transition.EVICTED, "fee_under_floor")),
        (transfer(fee=quick["balances"][sender] + 1), (transition.EVICTED, "unpaid_fee")),
        (transfer(sender=quick["treasury_address"]), (transition.EVICTED, "sent_by_treasury")),
        (transfer(), (transition.TAKEN, None)),
        (transfer(), (transition.EVICTED, "wrong_nonce")),                      # its nonce is spent now
        (transfer(nonce=nonce + 1), (transition.TAKEN, None)),                  # the one that waited
    ]
    for tx, expected in cases:
        held = keys.canonical_json(building.state)
        assert building.offer(tx) == expected, tx
        if expected[0] != transition.TAKEN:
            assert keys.canonical_json(building.state) == held, tx
    keyless = transfer(sender=keyless, nonce=0)
    held = keys.canonical_json(building.state)
    assert building.offer(keyless) == (transition.EVICTED, "key_missing")
    assert keys.canonical_json(building.state) == held
    done = building.finish()
    assert copies == [quick["level"]]               # no copy was made to try a transaction, nor to end the block
    assert [tx["nonce"] for tx in done["transactions"]] == [nonce, nonce + 1]
    _accepted(quick, {"version": 1, "payload_round": 0, "timestamp": 1_794_000_001, "parent_hash": "ab" * 48,
                      "draw_salt": "5a" * 16, "proposer": proposer, "signature": filler}, done)
    # A block that has no room left: what does not fit is left, and what is smaller and fits is still taken.
    small = copy.deepcopy(quick)
    small["parameters"]["max_block_bytes"] = 131_072
    building = transition.begin_verified_by(sv.FILLERS, NETWORK, small, proposer, parent_hash="ab" * 48)
    assert building.offer(sent("originate")) == (transition.TAKEN, None)
    held = keys.canonical_json(building.state)
    larger = sent("originate", nonce=nonce + 1)
    assert 2 * schemas.transaction_size(larger) > 131_072 >= schemas.transaction_size(larger)
    assert building.offer(larger) == (transition.LEFT, "block_too_large")
    assert keys.canonical_json(building.state) == held
    assert building.offer(transfer(nonce=nonce + 1)) == (transition.TAKEN, None)
    done = building.finish()
    assert [tx["kind"] for tx in done["transactions"]] == ["originate", "transfer"] and done["failed"] == [0]
    _accepted(small, {"version": 1, "payload_round": 0, "timestamp": 1_794_000_001, "parent_hash": "ab" * 48,
                      "draw_salt": "5a" * 16, "proposer": proposer, "signature": filler}, done)


def test_a_transaction_of_the_treasury_is_evicted_whatever_its_nonce(read):
    """No transaction is sent by the treasury address (section 9.16). A
    block that is built evicts one for that rule whatever its nonce: the
    next one of the address, one ahead of it and the last there is, which
    a later block could otherwise be waited for. The document fixes no
    order between the rules of what a block charges: the module looks at
    the treasury before the nonce, and the door of the mempool of a node
    refuses such a transaction whatever its nonce, as no block takes it."""
    quick = read["objects"]["state_quick"]
    treasury, proposer = quick["treasury_address"], quick["validators"][1]["address"]
    filler = read["vectors"].expand({"$sig": 7})
    building = transition.begin_verified_by(sv.FILLERS, NETWORK, quick, proposer, parent_hash="ab" * 48)
    held = keys.canonical_json(building.state)
    at = quick["nonces"].get(treasury, 0)
    for nonce in (at, at + 1, at + 3, INT_MAX):
        tx = {"kind": "transfer", "sender": treasury, "nonce": nonce, "fee": 400_000, "gas_limit": 10_000,
              "chain_id": quick["chain_id"], "recipient": proposer, "amount": 1, "signature": filler}
        schemas.check("transaction", tx, NETWORK)
        assert building.offer(tx) == (transition.EVICTED, "sent_by_treasury"), nonce
        assert keys.canonical_json(building.state) == held
    assert building.finish()["transactions"] == []


def test_a_building_opens_the_next_level_for_a_validator_and_ends_once(read):
    """A building is the block of the level after its state, proposed by a
    validator: a proposer that is no validator is refused loudly, as
    `transition` refuses it, and so is a state of the last level there is.
    Once its steps are taken, a block takes no more transactions and ends
    no second time. The state it is given does not change."""
    quick = read["objects"]["state_quick"]
    stranger = read["vectors"].expand({"$address": 77})
    with pytest.raises(ValueError, match="is a validator"):
        transition.begin_verified_by(sv.FILLERS, NETWORK, quick, stranger)
    top = copy.deepcopy(quick)
    top["level"] = INT_MAX
    with pytest.raises(ValueError, match="last level"):
        transition.begin(NETWORK, top, quick["validators"][0]["address"])
    given = copy.deepcopy(quick)
    building = transition.begin(NETWORK, quick, quick["validators"][0]["address"], parent_hash="ab" * 48)
    assert building.state["level"] == quick["level"] + 1 and building.state is not quick
    done = building.finish()
    assert quick == given and done["transactions"] == [] and done["failed"] == []
    with pytest.raises(ValueError, match="takes no more"):
        building.offer({"kind": "transfer"})
    with pytest.raises(ValueError, match="takes no more"):
        building.finish()


def test_a_first_transaction_is_verified_with_the_key_it_carries_before_it_is_recorded():
    """Section 9.16, the eighth rule of what a block charges, on real keys:
    the first transaction of an account is verified with the key it
    carries, which is recorded only once the transaction is taken. One
    signed by another key is evicted, and records nothing; the same
    account then sends its first transaction, signed, and it is taken."""
    pairs = [identities_v1.identity(number) for number in range(3)]
    account = identities_v1.identity(10)
    first = chain_v1.first_state([(pairs[0], 10**6), (pairs[1], 10**6), (pairs[2], 10**6)], {account.address: 10**9})
    opening = chain_v1.sent(account, "transfer", 0, recipient=pairs[1].address, amount=5, **chain_v1.carried(account))
    forged = chain_v1.sent(account, "transfer", 0, signer=pairs[2], recipient=pairs[1].address, amount=5,
                           **chain_v1.carried(account))
    following = chain_v1.sent(account, "transfer", 1, recipient=pairs[1].address, amount=7)
    other = chain_v1.sent(account, "transfer", 1, signer=pairs[0], recipient=pairs[1].address, amount=7)
    parent = state.first_header(chain_v1.genesis(first))
    building = transition.begin(identities_v1.NETWORK, first, pairs[0].address,
                                parent_hash=schemas.block_hash(identities_v1.NETWORK, parent).hex())
    assert building.offer(forged) == (transition.EVICTED, "wrong_signature")
    assert account.address not in building.state["keys"] and account.address not in building.state["nonces"]
    assert building.offer(following) == (transition.LEFT, "wrong_nonce")
    assert building.offer(opening) == (transition.TAKEN, None)
    assert building.offer(other) == (transition.EVICTED, "wrong_signature")
    assert building.offer(following) == (transition.TAKEN, None)
    done = building.finish()
    assert done["transactions"] == [opening, following]
    header = {"version": 1, "level": 1, "payload_round": 0, "timestamp": parent["timestamp"] + 1,
              "parent_hash": schemas.block_hash(identities_v1.NETWORK, parent).hex(), "state_root": done["state_root"],
              "txs_root": schemas.txs_root(identities_v1.NETWORK, done["transactions"]).hex(),
              "witness_root": schemas.witness_root(identities_v1.NETWORK, done["transactions"]).hex(),
              "draw_salt": "5a" * 16,
              "proposer": pairs[0].address}
    block = {"header": {**header, "signature": schemas.sign_header(pairs[0], header)},
             "transactions": done["transactions"]}
    assert transition.apply(identities_v1.NETWORK, first, block) == {"valid": True, "state": done["state"],
                                                                      "failed": []}
    assert done["state"]["keys"][account.address] == [{"from": 1, **chain_v1.carried(account)}]


def test_a_building_keeps_a_copy_of_what_it_takes_and_not_the_object_of_its_caller():
    """A transaction offered and taken, then changed by its caller: the
    block holds the transaction the state applied, and the block that
    gives is one `apply` accepts, leading to the same state."""
    pairs = [identities_v1.identity(number) for number in range(3)]
    account = identities_v1.identity(10)
    first = chain_v1.first_state([(pair, 10**6) for pair in pairs], {account.address: 10**9})
    offered = chain_v1.sent(account, "transfer", 0, recipient=pairs[1].address, amount=5, **chain_v1.carried(account))
    applied = copy.deepcopy(offered)
    parent = state.first_header(chain_v1.genesis(first))
    building = transition.begin(identities_v1.NETWORK, first, pairs[0].address,
                                parent_hash=schemas.block_hash(identities_v1.NETWORK, parent).hex())
    assert building.offer(offered) == (transition.TAKEN, None)
    offered["amount"] = 6
    offered["signature"] = "x"
    done = building.finish()
    assert done["transactions"] == [applied]
    assert done["state"]["balances"][pairs[1].address] == first["balances"].get(pairs[1].address, 0) + 5
    header = {"version": 1, "level": 1, "payload_round": 0, "timestamp": parent["timestamp"] + 1,
              "parent_hash": schemas.block_hash(identities_v1.NETWORK, parent).hex(), "state_root": done["state_root"],
              "txs_root": schemas.txs_root(identities_v1.NETWORK, done["transactions"]).hex(),
              "witness_root": schemas.witness_root(identities_v1.NETWORK, done["transactions"]).hex(),
              "draw_salt": "5a" * 16,
              "proposer": pairs[0].address}
    block = {"header": {**header, "signature": schemas.sign_header(pairs[0], header)},
             "transactions": done["transactions"]}
    assert transition.apply(identities_v1.NETWORK, first, block) == {"valid": True, "state": done["state"],
                                                                      "failed": []}


def test_three_rules_evict_a_transaction_a_block_can_take_later():
    """Section 9.16, on real keys. A transaction is left only for its nonce
    and for the room of the block; every other rule evicts it, and three of
    them read a part of the state that can change so that the transaction
    is taken later. One signed by the key that a rotation of the same block
    records is evicted, and taken by the next block, from whose level that
    key signs. A first transaction whose fee its sender does not hold is
    evicted, and taken by the same block once a transaction of that block
    gives it the fee. One whose fee is under the floor is evicted by the
    block that decides a protocol proposal turning the floor off, and taken
    by the next block. What a node does with a transaction that is evicted
    is no rule of this module."""
    pairs = [identities_v1.identity(number) for number in range(3)]
    account, poor, newer = identities_v1.identity(10), identities_v1.identity(11), identities_v1.identity(12)
    funded = {pair.address: 10**9 for pair in (account, pairs[1], pairs[2])}
    first = chain_v1.first_state([(pair, 10**6) for pair in pairs], funded)
    # A protocol proposal whose vote of adoption ends at the level of the block built here, and turns the floor off.
    bond = first["constants"]["protocol_bond"]
    first["level"], first["total_supply"] = 400, first["total_supply"] + bond
    first["governance"]["protocol"].append({
        "proposal_id": "ab" * 48, "submitter": pairs[0].address, "payload": {"params": {"fee_floor_enabled": False}},
        "submitted_at": 1, "phase": "adoption", "exploration_votes": {pair.address: "yes" for pair in pairs},
        "adoption_votes": {pair.address: "yes" for pair in pairs}, "double_votes": [], "bond": bond})
    state.check("state", first, identities_v1.NETWORK)
    opening = chain_v1.sent(account, "transfer", 0, recipient=pairs[1].address, amount=5, **chain_v1.carried(account))
    unfunded = chain_v1.sent(poor, "transfer", 0, recipient=pairs[1].address, amount=0, **chain_v1.carried(poor))
    funding = chain_v1.sent(pairs[1], "transfer", 0, recipient=poor.address, amount=2 * chain_v1.FEE)
    early = chain_v1.sent(account, "transfer", 2, signer=newer, recipient=poor.address, amount=2 * chain_v1.FEE)
    cheap = chain_v1.sent(pairs[2], "transfer", 0, recipient=poor.address, amount=1, fee=100)
    building = transition.begin(identities_v1.NETWORK, first, pairs[0].address, parent_hash="ab" * 48)
    assert building.offer(opening) == (transition.TAKEN, None)
    assert building.offer(unfunded) == (transition.EVICTED, "unpaid_fee")
    assert building.offer(chain_v1.rotation(account, 1, newer)) == (transition.TAKEN, None)
    assert building.offer(early) == (transition.EVICTED, "wrong_signature")
    assert building.offer(funding) == (transition.TAKEN, None)
    assert building.offer(unfunded) == (transition.TAKEN, None)
    assert building.offer(cheap) == (transition.EVICTED, "fee_under_floor")
    after = building.finish()["state"]
    assert after["parameters"]["fee_floor_enabled"] is False
    following = transition.begin(identities_v1.NETWORK, after, pairs[0].address)
    assert following.offer(early) == (transition.TAKEN, None)
    assert following.offer(cheap) == (transition.TAKEN, None)
    said = " ".join((transition.Building.offer.__doc__ or "").split())
    assert all(f"`{rule}`" in said for rule in ("wrong_signature", "unpaid_fee", "fee_under_floor"))
    assert "what a node does" in said


# ---------------------------------------------------------------------------
# The public keys a block looks for
# ---------------------------------------------------------------------------

class _Registry(dict):
    """A key registry that tells each time every one of its entries is read: the size it had then."""

    read: list[int] = []

    def values(self):
        _Registry.read.append(len(self))
        return super().values()


def test_the_public_keys_a_block_looks_for_are_read_off_the_registry_once(read):
    """Section 9.16: no address has had the public key a first transaction
    carries, nor the new public key of a rotation. The module looks for it
    among the public keys of the registry, which it reads off the registry
    the first time a block looks for one, as the transactions before it
    left it, and to which it adds each key the block records afterwards.
    A block of thirty first transactions and of rotations reads every
    entry of the registry once, a block that looks for no key does not
    read them at all, and a block built one transaction at a time reads
    them once too. Nothing of it is in the state: the module and the
    reference, which looks through the whole registry each time, lead to
    the same state, to the byte, and to the same refusals."""
    vectors, quick = read["vectors"], read["objects"]["state_quick"]
    expand = vectors.expand
    value = copy.deepcopy(quick)
    validator, proposer = value["validators"][0]["address"], value["validators"][1]["address"]
    accounts = list(range(600, 630))
    for number in accounts:
        value["balances"][expand({"$account": number})] = 1_000
        value["total_supply"] += 1_000
    # An address of the public key of the first of them, with another backup key: the address commits to both.
    other_backup = expand({"$backup": 777})
    twin = keys.account_address(NETWORK, keys.public_key_from_text(expand({"$key": accounts[0]})),
                                keys.backup_key_from_text(other_backup))
    value["balances"][twin] = 1_000
    value["total_supply"] += 1_000
    value["keys"] = _Registry(value["keys"])
    filler = expand({"$sig": 7})

    def first(number: int, **changed) -> dict:
        return {"kind": "transfer", "sender": expand({"$account": number}), "nonce": 0, "fee": 0,
                "gas_limit": 10_000, "chain_id": value["chain_id"], "recipient": validator, "amount": 1,
                "public_key": expand({"$key": number}), "backup_key": expand({"$backup": number}),
                "signature": filler, **changed}

    def rotation(sender: str, nonce: int, key: int, backup: int) -> dict:
        return {"kind": "rotate_key", "sender": sender, "nonce": nonce, "fee": 0, "gas_limit": 10_000,
                "chain_id": value["chain_id"], "params": {"new_public_key": expand({"$key": key}),
                                                          "new_backup_key": expand({"$backup": backup})},
                "signature": filler, "second_signature": filler}

    def block(transactions: list) -> dict:
        return {"header": {"version": 1, "level": value["level"] + 1, "payload_round": 0,
                           "timestamp": 1_794_000_001, "parent_hash": "ab" * 48, "state_root": "00" * 48,
                           "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
                           "witness_root": schemas.witness_root(NETWORK, transactions).hex(),
                           "draw_salt": "5a" * 16, "proposer": proposer,
                           "signature": filler},
                "transactions": transactions}

    def counted(engine, *given) -> tuple:
        _Registry.read.clear()
        answer = engine(*given)
        return answer, list(_Registry.read)

    # Thirty first transactions, then two rotations: one to a key that one of them recorded, which fails, and
    # one to a key nobody had.
    many = [first(number) for number in accounts]
    many += [rotation(validator, 0, accounts[3], 900), rotation(proposer, 0, 731, 901)]
    mine, reads = counted(transition.transition_verified_by, sv.FILLERS, NETWORK, value, block(many))
    theirs, _ = counted(sch.transition, NETWORK, value, block(many))
    assert mine["valid"] and mine == theirs and mine["failed"] == [30]
    assert keys.canonical_json(mine["state"]) == keys.canonical_json(theirs["state"])
    assert reads == [len(quick["keys"])]                 # once, as the block found it
    # A block that looks for no key: a transfer of an account that has a key, and nothing else.
    plain = [{**first(accounts[0]), "sender": validator, "public_key": None}]
    del plain[0]["public_key"], plain[0]["backup_key"]
    mine, reads = counted(transition.transition_verified_by, sv.FILLERS, NETWORK, value, block(plain))
    assert mine["valid"] and reads == []
    # The rules the keys are looked for in name the same transactions, at the same places: a first
    # transaction that carries a public key an earlier one of the block recorded, under the address of that key
    # with another backup key, and one that carries a key a rotation recorded.
    for again in ([first(accounts[0]), {**first(accounts[0]), "sender": twin, "backup_key": other_backup}],
                  [rotation(validator, 0, accounts[2], 902), first(accounts[2])]):
        mine, reads = counted(transition.transition_verified_by, sv.FILLERS, NETWORK, value, block(again))
        assert mine == sch.transition(NETWORK, value, block(again)) and reads == [len(quick["keys"])]
        assert mine["valid"] is False and mine["at"] == 1 and mine["rule"] == "key_known", mine
    # The families of the vectors that look for keys read the registry once as well.
    answer, reads = counted(transition.first_keys, NETWORK, {"level": 1, "keys": value["keys"]}, many[:30])
    assert answer == sch.first_keys(NETWORK, {"level": 1, "keys": dict(value["keys"])}, many[:30])
    assert reads == [len(quick["keys"])]
    # And a block built one transaction at a time.
    building = transition.begin_verified_by(sv.FILLERS, NETWORK, value, proposer, parent_hash="ab" * 48)
    _Registry.read.clear()
    assert [building.offer(tx) for tx in many] == [(transition.TAKEN, None)] * len(many)
    assert _Registry.read == [len(quick["keys"])]
    assert building.finish()["state"] == theirs["state"]


def test_an_object_nested_without_end_is_evicted_by_the_rule_of_its_schema():
    """What is offered is checked before it is copied: a transaction with a
    member nested a hundred thousand levels deep is evicted by `too_deep`,
    and the block goes on."""
    validator = identities_v1.identity(0)
    state = chain_v1.first_state([(validator, chain_v1.STAKE)], {validator.address: chain_v1.FUNDS})
    building = transition.begin(NETWORK, state, validator.address)
    sound = chain_v1.sent(validator, "transfer", 0, recipient=validator.address, amount=1)
    nested: list = []
    for _ in range(100_000):
        nested = [nested]
    assert building.offer({**sound, "params": nested}) == (transition.EVICTED, "too_deep")
    assert building.offer(sound) == (transition.TAKEN, None)
