# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The chain a node holds on structure version 1: kern.ledger.

What holds it here, on real keys (tests/chain_v1.py):

- a genesis is read as a text received from outside: its nesting, its
  canonical encoding, its schema on the network it names, and its keys,
  before anything starts; the block of level 0 is computed from it and
  from nothing else, never from the clock of the machine;
- a final block is judged by its form, `final_block_rule` on the state
  before it, the clock that is given, then `apply`; the state the
  validation of its proposal gave is the one the chain takes, so a block
  is applied once, and the chain keeps a bounded number of such states;
- a block is built one transaction at a time on the state of the head,
  from rows looked at by their four facts first: what it takes, what
  waits, what is evicted, where it ends;
- the door of a mempool: what is not of its schema is refused by a rule,
  never by an exception; a transaction of the treasury whatever its
  nonce; a signature with the key of its sender;
- the proof of a proposal is the certificate of that block, of that
  round, of pre-endorsements.
"""

from __future__ import annotations

import copy
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import genesis_v1
import identities_v1
from kern import keys, ledger, schemas, transition
from kern import state as kern_state

ROOT = Path(__file__).resolve().parent.parent
NETWORK = identities_v1.NETWORK
LATER = chain_v1.MOMENT + 1_000                 # a clock well after every block of a small chain


def _bytes(value: object) -> bytes:
    return keys.canonical_json(value)


def _final(link: dict) -> dict:
    return {"block": link["block"], "certificate": link["certificate"]}


@pytest.fixture(scope="module")
def links():
    """A small chain of three blocks on four validators, each with its
    proposal and its certificate, and the genesis it starts from."""
    made = chain_v1.chain(3)
    return {"links": made, "genesis": chain_v1.genesis(made[0]["state"])}


def _pairs() -> dict:
    pairs = [identities_v1.identity(number) for number in range(4)]
    return {pair.address: pair for pair in pairs}


# ---------------------------------------------------------------------------
# The genesis
# ---------------------------------------------------------------------------

def test_a_genesis_is_read_as_a_text_received_from_outside(links):
    genesis = links["genesis"]
    assert ledger.read_genesis(_bytes(genesis)) == genesis
    cases = {
        "a text that is not canonical": json.dumps(genesis, indent=1).encode("utf-8"),
        "a text nested deeper than a frame may": b"[" * 65 + b"]" * 65,
        "a genesis with no moment": _bytes({name: value for name, value in genesis.items() if name != "timestamp"}),
        "a moment before 1970": _bytes({**genesis, "timestamp": -1}),
        "a moment that is a text": _bytes({**genesis, "timestamp": "1794000000"}),
        "another structure version": _bytes({**genesis, "version": 2}),
        "a first state above level 0": _bytes({**genesis, "state": {**genesis["state"], "level": 1}}),
        "a genesis of the formats of the devnet": json.dumps({"chain_id": "kern-test", "timestamp": 1_794_000_000,
                                            "balances": {}, "validators": []}).encode("utf-8"),
        "nothing": b"",
    }
    for what, data in cases.items():
        with pytest.raises(ledger.GenesisRefused, match="not a genesis of structure version 1"):
            ledger.read_genesis(data)
    # The genesis of the repository is a table of the distribution: no node starts from it.
    with pytest.raises(ledger.GenesisRefused):
        ledger.read_genesis((ROOT / "genesis.json").read_bytes())


def test_a_genesis_whose_registry_holds_a_key_no_signature_verifies_with_is_refused():
    """A validator whose public key passes no check of the note, its last
    byte changed, under the address its two keys hash to: the genesis is
    of its schema, and no node starts from it."""
    pairs = [identities_v1.identity(number) for number in range(4)]
    off = pairs[0].public_key[:-1] + bytes([pairs[0].public_key[-1] ^ 1])
    assert not keys.public_key_is_valid(off)
    validators = [(off, pairs[0].backup_key, chain_v1.STAKE)] + [
        (pair.public_key, pair.backup_key, chain_v1.STAKE) for pair in pairs[1:]]
    state = genesis_v1.first_state(NETWORK, chain_v1.CHAIN, "json", chain_v1.address("the treasury"),
                                   [chain_v1.address(f"guardian {n}") for n in range(3)], validators, {},
                                   chain_v1.PARAMETERS, chain_v1.CONSTANTS)
    genesis = chain_v1.genesis(state)
    kern_state.check("genesis", genesis, NETWORK)                  # its form is that of a genesis
    first = state["validators"][0]["address"]
    with pytest.raises(ledger.GenesisRefused, match=f"keys.{first}.0"):
        ledger.read_genesis(_bytes(genesis))


def test_the_block_of_level_0_is_computed_from_the_genesis_and_never_from_the_clock(links, monkeypatch):
    def clock():
        raise AssertionError("the clock of the machine was read")

    monkeypatch.setattr(ledger.time, "time", clock)
    genesis = ledger.read_genesis(_bytes(links["genesis"]))
    chain = ledger.Ledger(genesis)
    assert chain.height == 0 and chain.head == kern_state.first_header(genesis)
    assert chain.head_hash == kern_state.first_block_hash(genesis).hex()
    assert chain.head["timestamp"] == genesis["timestamp"] and chain.state is genesis["state"]
    assert chain.validators == genesis["state"]["consensus_set"]
    # Two reads of one genesis give one block; another moment gives another.
    again = ledger.Ledger(ledger.read_genesis(_bytes(copy.deepcopy(links["genesis"]))))
    assert again.head_hash == chain.head_hash
    later = ledger.Ledger({**genesis, "timestamp": genesis["timestamp"] + 1})
    assert later.head_hash != chain.head_hash


# ---------------------------------------------------------------------------
# A final block, appended once
# ---------------------------------------------------------------------------

def test_final_blocks_are_appended_in_their_order_and_lead_to_their_state(links):
    chain = ledger.Ledger(links["genesis"])
    for link in links["links"]:
        assert chain.judge(_final(link), LATER) is None
        kept = chain.append(_final(link), LATER)
        assert chain.head == link["block"]["header"] and chain.state == link["after"]
        assert kept == transition.smallest_certificate(link["state"], link["certificate"])
        assert len(kept["signatures"]) == 3                     # three of four equal weights pass two thirds
    assert chain.height == 3 and chain.applied == 3


def test_a_block_whose_proposal_was_validated_is_applied_once(links):
    """The state the validation of a proposal gives is the one the chain
    takes when the block becomes final: `apply` is asked once per block."""
    chain = ledger.Ledger(links["genesis"])
    for count, link in enumerate(links["links"], start=1):
        assert chain.proposal_rule(link["block"], LATER) is None
        assert chain.applied == count
        assert chain.judge(_final(link), LATER) is None and chain.applied == count
        chain.append(_final(link), LATER)
        assert chain.applied == count and chain.kept(chain.head_hash) is None


def test_a_node_keeps_a_bounded_number_of_states_and_forgets_the_oldest_first(links):
    """Blocks of one level proposed at many rounds, each validated: the
    chain keeps the states of the last ones only. The block whose state it
    forgot is applied again when it becomes final, and leads to the same
    state."""
    genesis, pairs = links["genesis"], _pairs()
    chain = ledger.Ledger(genesis, kept=3)
    state, parent = genesis["state"], kern_state.first_header(genesis)
    blocks = []
    for round_ in range(6):
        proposer = pairs[transition.proposer(NETWORK, state, transition.draw_entry(state), round_)]
        blocks.append(chain_v1.block(state, parent, proposer, [], round_=round_))
    for block in blocks:
        assert chain.proposal_rule(block, LATER) is None
    held = [block for block in blocks if chain.kept(chain.block_hash(block["header"])) is not None]
    assert held == blocks[-3:] and chain.applied == 6
    first = blocks[0]
    certificate = chain_v1.certificate(first, list(pairs.values()), round_=0)
    chain.append({"block": first, "certificate": certificate}, LATER)
    assert chain.applied == 7 and chain.height == 1
    assert chain.state == transition.apply(NETWORK, state, first)["state"]
    assert [chain.kept(chain.block_hash(block["header"])) for block in blocks] == [None] * 6
    with pytest.raises(ValueError, match="one state at least"):
        ledger.Ledger(genesis, kept=0)


def test_a_final_block_is_refused_by_the_first_rule_it_breaks(links):
    link = links["links"][0]
    pairs = _pairs()
    chain = ledger.Ledger(links["genesis"])
    block, certificate = link["block"], link["certificate"]
    header = block["header"]
    other = chain_v1.block(link["state"], link["parent"], pairs[header["proposer"]], [], round_=0)
    other["header"] = {**other["header"], "timestamp": header["timestamp"] + 1}
    other["header"]["signature"] = schemas.sign_header(pairs[header["proposer"]],
                                                       {n: v for n, v in other["header"].items() if n != "signature"})
    few = {**certificate, "signatures": dict(list(certificate["signatures"].items())[:2])}
    unsigned = {name: value for name, value in header.items() if name != "witness_root"}
    rooted = {**header, "state_root": "11" * 48}
    rooted["signature"] = schemas.sign_header(pairs[header["proposer"]],
                                              {n: v for n, v in rooted.items() if n != "signature"})
    cases = [
        ({"block": block, "certificate": chain_v1.certificate(other, list(pairs.values()))},
         "inconsistent"),                                  # the form of a final block ties the two
        ({"block": block, "certificate": few}, "no_quorum"),
        ({"block": {**block, "header": unsigned}, "certificate": certificate}, "missing_field"),
        ({"block": {**block, "header": rooted},
          "certificate": chain_v1.certificate({"header": rooted}, list(pairs.values()))}, "wrong_state_root"),
        ({"block": links["links"][1]["block"], "certificate": links["links"][1]["certificate"]}, "not_this_level"),
    ]
    for final, rule in cases:
        assert chain.judge(final, LATER) == rule
        with pytest.raises(ledger.Refused) as refused:
            chain.append(final, LATER)
        assert refused.value.rule == rule
        assert chain.height == 0
    assert chain.judge(_final(link), LATER) is None


def test_a_block_dated_ahead_of_the_clock_waits_for_it(links):
    """A block dated more than ten seconds ahead of the clock of a node is
    not invalid: the node takes it once its clock has caught up (section
    9.7). The clock is the one the node is given."""
    link = links["links"][0]
    moment = link["block"]["header"]["timestamp"]
    chain = ledger.Ledger(links["genesis"])
    assert chain.proposal_rule(link["block"], moment - 11) == ledger.AHEAD
    assert chain.judge(_final(link), moment - 11) == ledger.AHEAD and chain.applied == 0
    with pytest.raises(ledger.Refused, match=ledger.AHEAD):
        chain.append(_final(link), moment - 11)
    assert chain.judge(_final(link), moment - 10) is None
    chain.append(_final(link), moment - 10)
    assert chain.height == 1


def test_a_proposed_block_is_refused_by_its_form_its_header_and_its_moment(links):
    link = links["links"][0]
    pairs = _pairs()
    chain = ledger.Ledger(links["genesis"])
    header = link["block"]["header"]
    soon = {name: value for name, value in header.items() if name != "signature"}
    soon["timestamp"] = link["parent"]["timestamp"]
    soon = {**soon, "signature": schemas.sign_header(pairs[header["proposer"]], soon)}
    stranger = {name: value for name, value in header.items() if name != "signature"}
    others = [pair for address, pair in pairs.items() if address != header["proposer"]]
    stranger = {**stranger, "proposer": others[0].address}
    stranger = {**stranger, "signature": schemas.sign_header(others[0], stranger)}
    cases = [
        ({**link["block"], "header": soon}, "too_soon"),
        ({**link["block"], "header": stranger}, "not_the_proposer"),
        ({**link["block"], "header": {**header, "signature": link["certificate"]["signatures"][others[0].address]}},
         "wrong_header_signature"),
        ({**link["block"], "header": {**header, "version": 2}}, "out_of_range"),
    ]
    for block, rule in cases:
        assert chain.proposal_rule(block, LATER) == rule
    assert chain.applied == 0
    assert chain.proposal_rule(link["block"], LATER) is None and chain.applied == 1


# ---------------------------------------------------------------------------
# A block built
# ---------------------------------------------------------------------------

def _rows(transactions: list) -> list:
    return [ledger.Waiting.of(NETWORK, tx) for tx in transactions]


def test_a_block_built_from_a_mempool_is_one_its_chain_appends_without_applying_it_again(links):
    genesis, pairs = links["genesis"], _pairs()
    chain = ledger.Ledger(genesis)
    one = identities_v1.fresh()
    state = genesis["state"]
    sender = next(pair for pair in pairs.values())
    paid = chain_v1.sent(sender, "transfer", 0, recipient=one.address, amount=10**6)
    ahead = chain_v1.sent(sender, "transfer", 2, recipient=one.address, amount=1)
    spent = chain_v1.sent(sender, "transfer", 1, recipient=one.address, amount=1)
    treasury = {**chain_v1.sent(sender, "transfer", 0, recipient=one.address, amount=1),
                "sender": state["treasury_address"]}
    forged = chain_v1.sent(sender, "transfer", 1, signer=one, recipient=one.address, amount=1)
    damaged = ledger.Waiting.of(NETWORK, spent)
    cut = damaged.text()[:-3]
    damaged.text = lambda: cut
    rows = _rows([paid, ahead, treasury, forged]) + [damaged] + _rows([spent])
    proposer = chain.proposer(0)
    built = chain.build(proposer, 0, chain.earliest(), rows)
    assert built.transactions == [paid, spent] and built.failed == []
    assert built.evicted == [rows[2].hash_hex, rows[3].hash_hex, damaged.hash_hex]
    assert ahead not in built.transactions                         # it waits: nothing evicts it
    header = built.header
    assert header["level"] == 1 and header["parent_hash"] == chain.head_hash and header["payload_round"] == 0
    assert header["timestamp"] == chain.earliest() == genesis["timestamp"] + 1
    block = built.signed(schemas.sign_header(pairs[proposer], header))
    schemas.check("block", block, NETWORK)
    certificate = chain_v1.certificate(block, list(pairs.values()))
    assert chain.proposal_rule(block, LATER) is None and chain.applied == 0
    chain.append({"block": block, "certificate": certificate}, LATER)
    assert chain.applied == 0 and chain.state["nonces"][sender.address] == 2
    assert chain.state == transition.apply(NETWORK, state, block)["state"]


def test_a_block_built_ends_where_a_transaction_does_not_fit_or_at_the_most_it_holds(links):
    genesis, pairs = links["genesis"], _pairs()
    small = chain_v1.first_state([(pair, chain_v1.STAKE) for pair in pairs.values()],
                                 {pair.address: chain_v1.FUNDS for pair in pairs.values()},
                                 {"max_block_bytes": 131_072})
    chain = ledger.Ledger(chain_v1.genesis(small))
    sender = next(pair for pair in pairs.values())
    big = chain_v1.sent(sender, "originate", 0, code="x" * 60_000, initial_storage={})
    bigger = chain_v1.sent(sender, "originate", 1, code="x" * 65_000, initial_storage={})
    little = chain_v1.sent(sender, "transfer", 2, recipient=sender.address, amount=1)
    built = chain.build(chain.proposer(0), 0, chain.earliest(), _rows([big, bigger, little]))
    assert built.transactions == [big] and built.evicted == []
    transfers = [chain_v1.sent(sender, "transfer", n, recipient=sender.address, amount=1) for n in range(5)]
    built = chain.build(chain.proposer(0), 0, chain.earliest(), _rows(transfers), most=3)
    assert built.transactions == transfers[:3]


# ---------------------------------------------------------------------------
# The door of a mempool
# ---------------------------------------------------------------------------

def test_the_earliest_moment_of_a_block_follows_the_regime_of_its_level(links):
    """The interval of section 9.7: the first emergency block follows its
    parent by the one of normal operation, the blocks of an emergency and
    of the exit from one by theirs."""
    chain = ledger.Ledger(links["genesis"])
    chain.state = {**chain.state, "constants": {**chain.state["constants"], "min_block_seconds": 2,
                                                "emergency_min_block_seconds": 15}}
    after = {level: [{"regime": "normal", "level": 0, "crisis": 0}, {"regime": regime, "level": level, "crisis": 1}]
             for level, regime in ((1, "emergency"), (2, "exit"))}
    for regimes, apart in ((chain.state["regimes"], 2), (after[1], 15), (after[2], 2)):
        chain.state = {**chain.state, "regimes": regimes}
        assert chain.earliest() == chain.head["timestamp"] + apart
        dated = {"timestamp": chain.earliest()}
        for moment, rule in ((0, None), (-1, "too_soon")):
            assert transition.cadence_of(chain._regime(), chain.state["constants"], chain.head,
                                         {"timestamp": dated["timestamp"] + moment}) == rule
    chain.head = {**chain.head, "level": 1}                                     # the level after the first of the exit
    chain.state["level"] = 1
    assert chain.earliest() == chain.head["timestamp"] + 15


def _malformed(sender, recipient: str, validator: str) -> dict:
    """Six transactions that are not of their schema, written in
    structure version 1, and a fee and an amount below zero."""
    base = {"sender": sender.address, "nonce": 0, "fee": chain_v1.FEE, "gas_limit": 10_000,
            "chain_id": chain_v1.CHAIN}
    signed = {"signature": chain_v1.UNSIGNED}
    return {
        "a transfer with no recipient": {**base, "kind": "transfer", "amount": 1, **signed},
        "a call with no entry point": {**base, "kind": "call", "recipient": recipient, "amount": 0, "params": {},
                                       **signed},
        "an origination with no code": {**base, "kind": "originate", "initial_storage": {}, **signed},
        "governance parameters given as a list": {**base, "kind": "governance_propose", "params": [], **signed},
        "a revocation whose identifier is a list": {**base, "kind": "revoke_attestation",
                                                    "params": {"attestation_id": ["ab" * 48]}, **signed},
        "a delegation whose validator is an object": {**base, "kind": "delegate_stake", "amount": 1,
                                                      "params": {"validator": {"address": validator}}, **signed},
        "a fee below zero": {**base, "kind": "transfer", "recipient": recipient, "amount": 1, **signed,
                             "fee": -500},
        "an amount below zero": {**base, "kind": "transfer", "recipient": recipient, "amount": -500, **signed},
    }


def test_the_door_refuses_what_is_not_of_its_schema_by_a_rule_and_never_by_an_exception(links):
    genesis, pairs = links["genesis"], _pairs()
    state = genesis["state"]
    sender, validator = list(pairs.values())[:2]
    for what, tx in _malformed(sender, validator.address, validator.address).items():
        answer = ledger.door(NETWORK, state, tx)
        try:
            schemas.check("transaction", tx, NETWORK)
        except schemas.Refused as refusal:
            assert answer is not None and answer.startswith(refusal.rule + ": "), (what, answer)
        else:
            raise AssertionError(f"{what} is of its schema")
    for value in (None, [], "a transfer", 3, {"kind": "transfer"}, {"kind": "nothing"}):
        assert ledger.door(NETWORK, state, value) is not None


def test_the_door_refuses_what_no_block_built_on_the_head_charges(links):
    genesis, pairs = links["genesis"], _pairs()
    state = genesis["state"]
    sender, other = list(pairs.values())[:2]
    stranger = identities_v1.fresh()

    def tx(**changed):
        made = chain_v1.sent(sender, "transfer", changed.pop("nonce", 0), changed.pop("signer", None),
                             recipient=other.address, amount=1)
        made.update(changed)
        return made

    assert ledger.door(NETWORK, state, tx()) is None
    assert ledger.door(NETWORK, state, tx(nonce=5)) is None                     # it waits for its nonce
    answers = {
        "another chain": ledger.door(NETWORK, state, {**tx(), "chain_id": "kern-testnet"}),
        "far ahead": ledger.door(NETWORK, state, tx(nonce=ledger.MAX_NONCE_AHEAD + 1)),
        "a fee not held": ledger.door(NETWORK, state, chain_v1.sent(sender, "transfer", 0, fee=chain_v1.FUNDS + 1,
                                                                    recipient=other.address, amount=1)),
        "under the floor": ledger.door(NETWORK, state, chain_v1.sent(sender, "transfer", 0, fee=10,
                                                                     recipient=other.address, amount=1)),
        "signed by another key": ledger.door(NETWORK, state, tx(signer=other)),
        "no key": ledger.door(NETWORK, {**state, "balances": {**state["balances"], stranger.address: chain_v1.FUNDS}},
                              chain_v1.sent(stranger, "transfer", 0, recipient=other.address, amount=0)),
    }
    assert answers["another chain"].startswith("wrong_chain")
    assert answers["far ahead"].startswith("wrong_nonce") and "more than 256 above" in answers["far ahead"]
    assert answers["a fee not held"].startswith("unpaid_fee")
    assert answers["under the floor"].startswith("fee_under_floor")
    assert answers["signed by another key"].startswith("wrong_signature")
    assert answers["no key"].startswith("key_missing")
    later = {**state, "nonces": {sender.address: 3}}
    assert ledger.door(NETWORK, later, tx(nonce=2)).startswith("wrong_nonce")
    assert "consumed" in ledger.door(NETWORK, later, tx(nonce=2))


def test_the_door_refuses_a_transaction_of_the_treasury_whatever_its_nonce(links):
    genesis, pairs = links["genesis"], _pairs()
    state = {**genesis["state"], "balances": {**genesis["state"]["balances"],
                                              genesis["state"]["treasury_address"]: 10**12}}
    sender, other = list(pairs.values())[:2]
    for nonce in (0, 1, 3, ledger.MAX_NONCE_AHEAD):
        tx = {**chain_v1.sent(sender, "transfer", nonce, recipient=other.address, amount=1),
              "sender": state["treasury_address"]}
        assert ledger.door(NETWORK, state, tx).startswith("sent_by_treasury"), nonce
        assert ledger.verdict(state, tx["sender"], nonce, tx["fee"], 1_000)[0] == ledger.DROP


def test_the_door_verifies_with_the_keys_a_first_transaction_carries(links):
    genesis, pairs = links["genesis"], _pairs()
    state = {**genesis["state"]}
    newcomer, other = identities_v1.fresh(), identities_v1.fresh()
    state["balances"] = {**state["balances"], newcomer.address: chain_v1.FUNDS}
    validator = next(pair for pair in pairs.values())
    first = chain_v1.sent(newcomer, "transfer", 0, recipient=validator.address, amount=1,
                          **chain_v1.carried(newcomer))
    then = chain_v1.sent(newcomer, "transfer", 1, recipient=validator.address, amount=1)
    assert ledger.door(NETWORK, state, first) is None
    assert ledger.door(NETWORK, state, then).startswith("key_missing")
    assert ledger.door(NETWORK, state, then, carried=lambda sender: newcomer.public_key) is None
    assert ledger.door(NETWORK, state, then, carried=lambda sender: other.public_key).startswith("wrong_signature")
    theirs = chain_v1.sent(newcomer, "transfer", 0, recipient=validator.address, amount=1, **chain_v1.carried(other))
    assert ledger.door(NETWORK, state, theirs).startswith("key_of_another")
    again = chain_v1.sent(validator, "transfer", 0, recipient=newcomer.address, amount=1,
                          **chain_v1.carried(validator))
    assert ledger.door(NETWORK, state, again).startswith("key_carried_again")


def test_the_door_verifies_the_second_signature_of_a_rotation(links):
    genesis, pairs = links["genesis"], _pairs()
    state = genesis["state"]
    validator = next(pair for pair in pairs.values())
    newer = identities_v1.fresh()
    good = chain_v1.rotation(validator, 0, newer)
    assert ledger.door(NETWORK, state, good) is None
    by_the_old_key = {**good, "second_signature": schemas.sign_transaction(validator, good, "kern.rotate")}
    assert ledger.door(NETWORK, state, by_the_old_key).startswith("wrong_signature")


# ---------------------------------------------------------------------------
# The proof of a proposal, and the rows of a mempool
# ---------------------------------------------------------------------------

def test_the_proof_of_a_proposal_is_the_certificate_of_that_block_at_its_valid_round(links):
    link = links["links"][0]
    pairs = list(_pairs().values())
    block, state = link["block"], link["state"]
    block_hash = schemas.block_hash(NETWORK, block["header"]).hex()
    message = chain_v1.proposal(pairs[0], 1, 2, block_hash, valid_round=1)
    proof = chain_v1.certificate(block, pairs, kind="preendorse", round_=1)
    assert ledger.proof_rule(NETWORK, state, message, proof) is None
    other = links["links"][1]["block"]
    for wrong in (chain_v1.certificate(block, pairs, kind="endorse", round_=1),
                  chain_v1.certificate(block, pairs, kind="preendorse", round_=0),
                  {**chain_v1.certificate(other, pairs, kind="preendorse", round_=1), "level": 1}):
        assert ledger.proof_rule(NETWORK, state, message, wrong) == "not_the_certificate_of_the_block"
    few = {**proof, "signatures": dict(list(proof["signatures"].items())[:2])}
    assert ledger.proof_rule(NETWORK, state, message, few) == "no_quorum"


def test_a_row_gives_its_transaction_when_asked_and_nothing_once_damaged(links):
    pair = next(pair for pair in _pairs().values())
    tx = chain_v1.sent(pair, "transfer", 0, recipient=pair.address, amount=1)
    row = ledger.Waiting.of(NETWORK, tx)
    assert (row.sender, row.nonce, row.fee, row.size) == (pair.address, 0, chain_v1.FEE, schemas.transaction_size(tx))
    assert row.hash_hex == schemas.transaction_id(NETWORK, tx).hex() and row.transaction(NETWORK) == tx
    other = chain_v1.sent(pair, "transfer", 1, recipient=pair.address, amount=1)
    for text in (row.text()[:-1], json.dumps(tx), keys.canonical_json(other).decode("ascii"), "[]", "\udcff", None):
        damaged = ledger.Waiting(row.hash_hex, row.sender, row.nonce, row.fee, row.size, row.kind, lambda: text)
        assert damaged.transaction(NETWORK) is None, text and text[:20]


def test_the_clock_of_the_machine_is_read_in_whole_seconds(monkeypatch):
    monkeypatch.setattr(ledger.time, "time", lambda: 1_794_000_000.75)
    assert ledger.wall_clock() == 1_794_000_000
