# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The votes that undo a floor set out of reach reach a block.

A block takes two transactions under the fee floor: the proposal of a
validator, whose bond is held, and its first vote in a phase of a proposal
(section 9.16). The door of a mempool, what waits behind it and a proposer
read that rule, the one of kern.transition, and no other:

- a node takes them from a client and from a peer, and passes them on;
- only a validator puts one there, and it holds few places: one vote for a
  proposal, one proposal, FREE_PLACES_OF_A_VALIDATOR in all;
- in a mempool that is full, one that the next block can take has the place of
  one that waits for its nonce, never the one of what the next block can
  charge, and leaves after all that waits; those that wait leave first;
- one that the rule frees no more leaves with the block that made it so."""

from __future__ import annotations

import asyncio
import copy
import sys
from pathlib import Path

import pytest
from aiohttp.test_utils import TestClient, TestServer

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern import keys, ledger, network, schemas, storage as kern_storage, transition
from kern import state as kern_state
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import DROP, TAKE, WAIT, Ledger, Waiting
from kern.node import Node
from kern.rpc import build_app
from kern.storage import Storage

ROOT = Path(__file__).resolve().parent.parent
NETWORK = identities_v1.NETWORK
VALIDATOR, SECOND, THIRD, HOLDER, PAYEE = (identities_v1.identity(number) for number in range(260, 265))
TRACKS = pytest.mark.parametrize("track", ["protocol", "treasury"])
# The floor at its cap, 100 KRN for any transaction, and the one of a devnet, that the vote puts back.
HIGHEST = {"fee_floor_enabled": True, "fee_floor_base": kern_state.FEE_FLOOR_CAP, "fee_floor_per_byte": 0}
LOWER = {"fee_floor_base": 100, "fee_floor_per_byte": 2}
SHORT = {f"{track}_{phase}_blocks": 2 for track, phase in (
    ("protocol", "proposal"), ("protocol", "exploration"), ("protocol", "cooldown"), ("protocol", "adoption"),
    ("treasury", "proposal"), ("treasury", "vote"))}
RICH = 2 * kern_state.FEE_FLOOR_CAP + chain_v1.FUNDS


def first_state(**constants) -> dict:
    """Three validators, the first of which holds nearly all the weight, none of which holds what the floor asks;
    and an account that does, whose key comes with its first transaction."""
    return chain_v1.first_state([(VALIDATOR, chain_v1.STAKE), (SECOND, 1), (THIRD, 1)],
                                {VALIDATOR.address: chain_v1.CONSTANTS["protocol_bond"],
                                 SECOND.address: 3 * chain_v1.CONSTANTS["protocol_bond"] // 2, HOLDER.address: RICH},
                                parameters=HIGHEST, constants={**SHORT, **constants})


def payload(track: str = "protocol") -> dict:
    return {"params": LOWER} if track == "protocol" else {"recipients": [{"address": PAYEE.address, "amount": 1}]}


def proposal(pair=SECOND, nonce: int = 0, track: str = "protocol", salt: int = 1, fee: int = 0, **more) -> dict:
    return chain_v1.sent(pair, "governance_propose", nonce, fee=fee, **more, params={
        "track": track, "payload": payload(track), "salt": salt})


def vote(pair, nonce: int, of: str, track: str = "protocol", cast: str = "yes", fee: int = 0, signer=None,
         **more) -> dict:
    return chain_v1.sent(pair, "governance_vote", nonce, signer, fee=fee, **more,
                         params={"track": track, "proposal_id": of, "vote": cast})


def identifier(tx: dict) -> str:
    return schemas.proposal_id(NETWORK, tx).hex()


def tx_id(tx: dict) -> str:
    return schemas.transaction_id(NETWORK, tx).hex()


def made(directory, state: dict, baker=None) -> Node:
    chain = Ledger(chain_v1.genesis(state))
    config = None if baker is None else BakerConfig(Keyring(baker.address, [baker]), sign_from_level=1)
    return Node(str(directory), chain, Storage(str(directory)), config, rpc_port=0, p2p_port=0, peers=[],
                block_time=1.0, clock=chain.earliest)


@pytest.fixture
def node(tmp_path):
    alone = made(tmp_path / "validator", first_state(), VALIDATOR)
    yield alone
    alone.storage.close()


async def next_block(validator: Node) -> list:
    """The validator makes the next block final, whatever round it is drawn for. Returns its transactions."""
    height = validator.chain.height
    while validator.chain.proposer(validator._round) != VALIDATOR.address:
        validator._round += 1
    validator._refresh_engine()
    validator._proposed_this_round = False
    await validator._propose()
    await validator._try_finalize()
    assert validator.chain.height == height + 1
    return validator.storage.get_block_by_level(height + 1)["block"]["transactions"]


def level(validator: Node) -> list:
    return asyncio.run(next_block(validator))


def held(node: Node) -> list:
    return [row.hash_hex for row in node.storage.waiting()]


def until(node: Node, phase: str, track: str = "protocol") -> None:
    while node.chain.state["governance"][track][0]["phase"] != phase:
        level(node)


def open_votes(node: Node, *asked: dict) -> list:
    """These proposals in a block, then the blocks that open their first vote. Returns their identifiers."""
    for tx in asked:
        assert node.admit_transaction(tx) is None
    assert level(node) == list(asked)
    track = asked[0]["params"]["track"]
    until(node, {"protocol": "exploration", "treasury": "voting"}[track], track)
    return [identifier(tx) for tx in asked]


def in_a_block(state: dict, *transactions: dict):
    """The rule by which the next block refuses the last of these transactions, or None: the word of kern.transition."""
    building = transition.begin(NETWORK, state, VALIDATOR.address)
    *before, last = [building.offer(tx) for tx in transactions]
    assert all(outcome == transition.TAKEN for outcome, _ in before)
    return last[1]


def at_the_door(state: dict, tx: dict):
    said = ledger.door(NETWORK, state, tx)
    return None if said is None else said.split(":")[0]


# ---------------------------------------------------------------------------
# One rule, for the door and for a block
# ---------------------------------------------------------------------------

@TRACKS
def test_the_door_takes_under_the_floor_what_a_block_takes_there(node, track):
    """A floor at its cap: the proposal of a validator and its first vote, and nothing else."""
    state = node.chain.state
    first_of_an_account = {**chain_v1.carried(HOLDER)}
    says = [(proposal(track=track), None), (proposal(track=track, fee=7), None),
            (proposal(HOLDER, track=track, **first_of_an_account), "fee_under_floor"),
            (proposal(THIRD, track=track), "fee_under_floor"),                          # it does not hold the bond
            (vote(THIRD, 0, "ab" * 48, track), "fee_under_floor"),                      # no such proposal
            (chain_v1.sent(SECOND, "transfer", 0, fee=0, recipient=PAYEE.address, amount=1), "fee_under_floor")]
    for tx, said in says:
        assert (at_the_door(state, tx), in_a_block(state, tx)) == (said, said), tx["kind"]
    asked = proposal(track=track)
    assert node.admit_transaction(asked) is None and level(node) == [asked]
    early = vote(THIRD, 0, identifier(asked), track)
    assert at_the_door(node.chain.state, early) == in_a_block(node.chain.state, early) == "fee_under_floor"
    until(node, {"protocol": "exploration", "treasury": "voting"}[track], track)
    state = node.chain.state
    assert at_the_door(state, early) is None and in_a_block(state, early) is None
    of_an_account = vote(HOLDER, 0, identifier(asked), track, **first_of_an_account)
    assert at_the_door(state, of_an_account) == in_a_block(state, of_an_account) == "fee_under_floor"
    assert node.admit_transaction(early) is None and level(node) == [early]
    for again in (vote(THIRD, 1, identifier(asked), track), vote(THIRD, 1, identifier(asked), track, "no")):
        assert at_the_door(node.chain.state, again) == in_a_block(node.chain.state, again) == "fee_under_floor"


def test_the_rule_is_looked_at_once_for_a_transaction_and_before_its_signature(node, monkeypatch):
    """The door, then a building, look at the rule once each, and the building verifies the signature once: what is
    refused under the floor has none verified."""
    looked, verified = [], []
    rule, verify = transition.free_of_the_floor, schemas.verify_transaction
    monkeypatch.setattr(transition, "free_of_the_floor", lambda *read: looked.append(1) or rule(*read))
    monkeypatch.setattr(schemas, "verify_transaction", lambda *read: verified.append(1) or verify(*read))
    assert node.admit_transaction(proposal(THIRD)).startswith("fee_under_floor")
    assert (len(looked), len(verified)) == (1, 0)
    assert node.admit_transaction(proposal()) is None and (len(looked), len(verified)) == (2, 1)
    looked.clear()
    built = node.chain.build(VALIDATOR.address, 0, node.clock(), node.storage.waiting())
    assert len(built.transactions) == 1 and len(looked) == 1
    looked.clear()
    paid = chain_v1.sent(HOLDER, "transfer", 0, fee=kern_state.FEE_FLOOR_CAP, recipient=PAYEE.address, amount=1,
                         **chain_v1.carried(HOLDER))
    assert node.admit_transaction(paid) is None and looked == []             # what pays the floor is not asked


def test_whoever_names_a_validator_without_its_key_takes_no_place(node):
    """A signature that does not hold is refused as any, costs the node the one verification any costs, and takes
    nothing from the validator it names, nor from what waits."""
    name, = open_votes(node, proposal())
    forged = vote(THIRD, 0, name, signer=HOLDER)
    for _ in range(kern_storage.FREE_PLACES_OF_A_VALIDATOR + 1):
        assert node.admit_transaction(forged).startswith("wrong_signature")
    assert held(node) == []
    assert node.admit_transaction(vote(THIRD, 0, name)) is None


# ---------------------------------------------------------------------------
# What a validator holds of a mempool without a fee
# ---------------------------------------------------------------------------

def test_a_validator_has_one_vote_for_a_proposal_and_one_proposal_waiting_without_the_floor(node):
    name, = open_votes(node, proposal())
    assert node.admit_transaction(vote(THIRD, 0, name)) is None
    for cast in ("yes", "no"):
        assert node.admit_transaction(vote(THIRD, 1, name, cast=cast)).startswith("fee_under_floor")
    assert node.admit_transaction(vote(SECOND, 1, name)) is None                  # another validator has its own
    assert node.admit_transaction(proposal(VALIDATOR, 0, "treasury")) is None
    for track in ("treasury", "protocol"):
        assert node.admit_transaction(proposal(VALIDATOR, 1, track, salt=2)) == kern_storage.OWN_FREE_FULL
    assert len(held(node)) == 3
    assert len(level(node)) == 3 and held(node) == []


def test_a_validator_holds_few_places_without_the_floor_and_the_next_ones_come_after_a_block(tmp_path):
    bound = kern_storage.FREE_PLACES_OF_A_VALIDATOR
    assert bound == 4
    alone = made(tmp_path, first_state(protocol_bond=1, treasury_bond=1), VALIDATOR)
    asked = [proposal(SECOND, number, "treasury", salt=number) for number in range(bound + 1)]
    for tx in asked:
        assert alone.admit_transaction(tx) is None and level(alone) == [tx]
        if tx is asked[0]:
            opens = alone.chain.height                                           # the first one opens first
    assert opens < alone.chain.height
    state = copy.deepcopy(alone.chain.state)
    for proposed in state["governance"]["treasury"]:                             # all the votes open at once
        proposed["phase"] = "voting"
    alone.chain.state = state
    votes = [vote(THIRD, number, identifier(tx), "treasury") for number, tx in enumerate(asked)]
    assert [alone.admit_transaction(tx) for tx in votes] == [None] * bound + [kern_storage.OWN_FREE_FULL]
    assert kern_storage.OWN_FREE_FULL in kern_storage.NO_ROOM                     # a client is answered 429
    # One that pays the floor is of no such bound.
    state["balances"][THIRD.address] = RICH
    paying = vote(THIRD, bound, identifier(asked[-1]), "treasury", fee=kern_state.FEE_FLOOR_CAP)
    assert alone.admit_transaction(paying) is None
    alone.storage.close()


def full_of(node: Node, *transactions: dict) -> None:
    for tx in transactions:
        assert node.admit_transaction(tx) is None
    node.storage.max_mempool_size = len(transactions)


def transfer(nonce: int, pair=VALIDATOR) -> dict:
    return chain_v1.sent(pair, "transfer", nonce, fee=kern_state.FEE_FLOOR_CAP // 50, recipient=PAYEE.address, amount=1)


@pytest.fixture
def cheaper(tmp_path):
    """A node whose floor is 2 KRN, which VALIDATOR and SECOND can pay."""
    state = first_state()
    state["parameters"]["fee_floor_base"] = kern_state.FEE_FLOOR_CAP // 50
    alone = made(tmp_path / "cheaper", state, VALIDATOR)
    yield alone
    alone.storage.close()


def at_first(pair) -> dict:
    """The first transaction of an account, which pays the floor of `cheaper`."""
    return chain_v1.sent(pair, "transfer", 0, fee=kern_state.FEE_FLOOR_CAP // 50, recipient=PAYEE.address, amount=1,
                         **chain_v1.carried(pair))


def test_a_vote_enters_a_mempool_filled_with_what_waits_and_spends_nothing(cheaper):
    """Transactions whose nonce no block comes to cost their sender nothing: they do not keep the votes out. The one
    that waits farthest ahead leaves, the one that came last among those as far ahead."""
    name, = open_votes(cheaper, proposal())
    had = cheaper.chain.state["balances"][VALIDATOR.address]
    near, far, as_far = transfer(2), transfer(7), transfer(8, SECOND)               # SECOND is at 1: 7 ahead, both
    full_of(cheaper, far, near, as_far)
    first, second = vote(THIRD, 0, name), proposal(VALIDATOR, salt=9)
    assert cheaper.admit_transaction(first) is None
    assert held(cheaper) == [tx_id(far), tx_id(near), tx_id(first)]
    assert cheaper.admit_transaction(second) is None                                # and the proposal of another
    assert held(cheaper) == [tx_id(near), tx_id(first), tx_id(second)]
    assert level(cheaper) == [first, second] and cheaper.chain.state["nonces"][VALIDATOR.address] == 1
    assert cheaper.chain.state["balances"][VALIDATOR.address] >= had - cheaper.chain.state["constants"]["protocol_bond"]


def test_a_vote_takes_no_place_of_what_the_next_block_charges_nor_of_another_vote(cheaper):
    """Nor does one that waits for its nonce take the place of anything."""
    name, = open_votes(cheaper, proposal())
    charged = (transfer(0), transfer(1, SECOND), at_first(HOLDER))
    full_of(cheaper, *charged)
    assert cheaper.admit_transaction(vote(THIRD, 0, name)) == kern_storage.MEMPOOL_FULL
    assert held(cheaper) == [tx_id(tx) for tx in charged]
    for tx in charged:
        cheaper._drop([tx_id(tx)])
    cheaper._passed_at.clear()
    another, waits = vote(SECOND, 2, name), transfer(5)
    full_of(cheaper, at_first(HOLDER), another)                                     # another vote, before its turn
    assert cheaper.admit_transaction(vote(THIRD, 0, name)) == kern_storage.MEMPOOL_FULL
    cheaper.storage.max_mempool_size = 3
    assert cheaper.admit_transaction(waits) is None
    cheaper._passed_at.clear()
    assert cheaper.admit_transaction(vote(THIRD, 1, name)) == kern_storage.MEMPOOL_FULL
    assert held(cheaper) == [tx_id(at_first(HOLDER)), tx_id(another), tx_id(waits)]
    assert cheaper.admit_transaction(vote(THIRD, 0, name)) is None
    assert held(cheaper) == [tx_id(at_first(HOLDER)), tx_id(another), tx_id(vote(THIRD, 0, name))]


def test_a_vote_takes_the_place_of_what_no_block_charges_any_more(cheaper):
    asked, dead = proposal(), (transfer(0), transfer(2))
    full_of(cheaper, *dead)
    state = copy.deepcopy(cheaper.chain.state)
    state["parameters"]["fee_floor_base"] *= 2                                   # a vote raised it
    cheaper.chain.state = state
    assert cheaper.admit_transaction(asked) is None and held(cheaper) == [tx_id(asked)]


def test_a_validator_that_holds_all_its_places_votes_in_the_place_of_its_own(cheaper):
    """Of a transaction that waits and pays, and not of what it has under the floor."""
    name, = open_votes(cheaper, proposal())
    near, far, others, mine = transfer(3), transfer(4), transfer(9, SECOND), proposal(VALIDATOR, 5)
    for tx in (near, far, others, mine):
        assert cheaper.admit_transaction(tx) is None
    cheaper.storage.max_mempool_per_sender = 3
    cast = vote(VALIDATOR, 0, name)
    assert cheaper.admit_transaction(cast) is None
    assert held(cheaper) == [tx_id(tx) for tx in (near, others, mine, cast)]


def test_a_validator_takes_one_place_of_the_others_for_a_head_whatever_it_sends(cheaper):
    """One transaction of a sender is the next one of its account: of its four places, one alone is taken from what
    waits, once for a head, and it keeps it. Sent again and again, and when one that pays comes as well, its votes make
    no more of the others leave than that one: each transaction that comes in ready for the next block has one place."""
    asked = [proposal(SECOND, salt=number, nonce=0, track="treasury") for number in range(5)]
    assert cheaper.admit_transaction(asked[0]) is None and level(cheaper) == [asked[0]]
    state = copy.deepcopy(cheaper.chain.state)
    opened = state["governance"]["treasury"][0]
    state["governance"]["treasury"] = [{**opened, "proposal_id": identifier(tx), "phase": "voting"} for tx in asked]
    cheaper.chain.state = state
    waits = [transfer(number) for number in range(2, 12)]
    full_of(cheaper, *waits)
    votes = [vote(THIRD, number, identifier(tx), "treasury") for number, tx in enumerate(asked)]
    others = [vote(THIRD, 0, identifier(tx), "treasury", cast) for tx in asked for cast in ("no", "abstain")]

    def left() -> int:
        return len({tx_id(tx) for tx in waits} & set(held(cheaper)))

    for _ in range(3):
        for tx in (*votes, *others):
            cheaper.admit_transaction(tx)
    assert left() == 9 and held(cheaper)[-1] == tx_id(votes[0])
    assert cheaper.admit_transaction(at_first(HOLDER)) is None                   # it takes the place of what waits
    assert left() == 8 and held(cheaper)[-2:] == [tx_id(votes[0]), tx_id(at_first(HOLDER))]
    for _ in range(3):
        for tx in (*votes, *others):
            cheaper.admit_transaction(tx)
    assert left() == 8 and held(cheaper)[-2:] == [tx_id(votes[0]), tx_id(at_first(HOLDER))]


@pytest.mark.parametrize("when", ["before", "after"])
def test_under_the_floor_what_waits_leaves_first_and_what_is_ready_leaves_last(cheaper, when):
    """Before what waits farther ahead and pays, and after all that waits, whether it came before the node went through
    its mempool or after. What is ready and pays never leaves."""
    name, = open_votes(cheaper, proposal())
    near, far, ready, waits = transfer(2), transfer(7), vote(THIRD, 0, name), vote(SECOND, 2, name)
    payers = [HOLDER, *(identities_v1.identity(number) for number in range(265, 269))]
    for payer in payers:
        cheaper.chain.state["balances"][payer.address] = RICH
    if when == "before":
        full_of(cheaper, far, ready, waits, near)
    else:
        full_of(cheaper, far, near, transfer(9))
        assert cheaper.admit_transaction(at_first(payers[0])) is None            # the node goes through it for this one
        cheaper._drop([tx_id(at_first(payers[0]))])
        cheaper.storage.max_mempool_size = 4
        assert [cheaper.admit_transaction(tx) for tx in (ready, waits)] == [None, None]
    order = held(cheaper)
    assert set(order) == {tx_id(tx) for tx in (near, far, ready, waits)}
    for payer, leaves in zip(payers, (waits, far, near, ready)):
        assert cheaper.admit_transaction(at_first(payer)) is None
        order = [name for name in order if name != tx_id(leaves)] + [tx_id(at_first(payer))]
        assert held(cheaper) == order
    assert cheaper.admit_transaction(at_first(payers[4])) == kern_storage.MEMPOOL_FULL and held(cheaper) == order


def test_a_vote_enters_a_block_from_a_mempool_kept_full_for_nothing_while_others_pay(cheaper):
    """An account keeps the mempool full of transactions that wait, and spends nothing. Honest transfers come, one or
    more for a block: each takes the place of one that waits, and not the one of the vote, which the next block
    takes."""
    name, = open_votes(cheaper, proposal())
    waits = [transfer(number) for number in range(2, 8)]
    full_of(cheaper, *waits)
    cast, paying = vote(THIRD, 0, name), (at_first(HOLDER), transfer(1, SECOND))
    for tx in (cast, *paying):
        assert cheaper.admit_transaction(tx) is None
    assert held(cheaper) == [tx_id(tx) for tx in (*waits[:3], cast, *paying)]
    assert level(cheaper) == [cast, *paying]


# ---------------------------------------------------------------------------
# What is free no more leaves
# ---------------------------------------------------------------------------

def test_what_is_free_no_more_leaves_with_the_block_that_made_it_so(node):
    """The phase of a vote that waited for its nonce is over, then another vote of its sender came before it: no block
    offered either, and each leaves."""
    asked = proposal()
    name, = open_votes(node, asked)
    passes = vote(VALIDATOR, 0, name)
    late = vote(THIRD, 1, name)                                # it waits for its nonce, which nothing has taken
    assert node.admit_transaction(passes) is None and node.admit_transaction(late) is None
    assert level(node) == [passes] and held(node) == [tx_id(late)]
    until(node, "cooldown")
    assert held(node) == []                                    # the phase is over, and the vote counts for nothing
    assert node.admit_transaction(late).startswith("fee_under_floor")
    until(node, "adoption")
    assert node.admit_transaction(late) is None                # free in the next phase, when it comes again
    first = vote(THIRD, 0, name, cast="no")
    assert node.admit_transaction(vote(THIRD, 2, name)).startswith("fee_under_floor")    # one waits for that proposal
    assert node.admit_transaction(first) is None and held(node) == [tx_id(first)]        # the next of its account does not
    node.storage.add_to_mempool(Waiting.of(NETWORK, late))     # both wait, as in a mempool whose floor has risen
    assert level(node) == [first] and held(node) == []


def test_a_vote_behind_a_nonce_that_nothing_brings_gives_its_place_to_the_next_of_its_account(node):
    """A validator had a transfer at its nonce and its vote behind. The floor rose, the transfer left, and the vote
    waits for a nonce that nothing brings. The same vote at the nonce of the account takes its place, and counts. So
    does one for another proposal when the four places are taken: the one farthest ahead leaves."""
    asked = [proposal(SECOND, salt=number, track="treasury") for number in range(6)]
    assert node.admit_transaction(asked[0]) is None and level(node) == [asked[0]]
    state = copy.deepcopy(node.chain.state)
    opened = state["governance"]["treasury"][0]
    state["governance"]["treasury"] = [{**opened, "proposal_id": identifier(tx), "phase": "voting"} for tx in asked]
    node.chain.state = state
    far, near, *more = [vote(THIRD, number, identifier(tx), "treasury") for number, tx in zip((9, 1, 2, 3), asked)]
    for tx in (far, near, *more):
        assert node.admit_transaction(tx) is None
    assert node.admit_transaction(vote(THIRD, 4, identifier(asked[4]), "treasury")) == kern_storage.OWN_FREE_FULL
    another = vote(THIRD, 0, identifier(asked[4]), "treasury")
    assert node.admit_transaction(another) is None
    assert held(node) == [tx_id(tx) for tx in (near, *more, another)]
    node._drop([tx_id(another)])
    ready = vote(THIRD, 0, identifier(asked[1]), "treasury", cast="no")
    assert node.admit_transaction(ready) is None and held(node) == [tx_id(tx) for tx in (*more, ready)]
    assert ready in level(node)
    voted = {proposed["proposal_id"]: proposed["votes"] for proposed in node.chain.state["governance"]["treasury"]}
    assert voted[identifier(asked[1])] == {THIRD.address: "no"}


def test_a_proposal_behind_a_nonce_that_nothing_brings_gives_its_place_too(node):
    waits, ready = proposal(nonce=3), proposal(salt=2)
    assert node.admit_transaction(waits) is None and node.admit_transaction(ready) is None
    assert held(node) == [tx_id(ready)] and level(node) == [ready]


def test_a_floor_that_rises_leaves_a_validator_its_four_places(tmp_path, monkeypatch):
    """What came in while it paid the floor is under it once it has risen, and free: of each validator, the four of the
    lowest nonces stay, in whatever order they came, and the others leave without being read. A block reads no more
    than these four again."""
    state = first_state()
    state["parameters"].update(LOWER)
    alone = made(tmp_path / "risen", state, VALIDATOR)
    paid = {pair: [proposal(pair, nonce, "treasury", salt=nonce, fee=chain_v1.FEE) for nonce in range(9, 0, -1)]
            for pair in (SECOND, VALIDATOR)}
    for tx in (*paid[SECOND], *paid[VALIDATOR]):
        assert alone.admit_transaction(tx) is None
    assert level(alone) == [] and len(held(alone)) == 18
    state = copy.deepcopy(alone.chain.state)
    state["parameters"].update(HIGHEST)
    alone.chain.state = state
    read, texts = [], Waiting.transaction
    monkeypatch.setattr(Waiting, "transaction", lambda row, *given: read.append(row.hash_hex) or texts(row, *given))
    kept = [tx_id(tx) for pair in paid for tx in paid[pair][-kern_storage.FREE_PLACES_OF_A_VALIDATOR:]]
    for _ in range(2):
        alone._look_at_the_queues_again([])
        assert held(alone) == kept and sorted(read) == sorted(kept)
        read.clear()
    alone.storage.close()


def _plan_of(storage: Storage) -> tuple:
    """The indexes of the mempool, and the one that the look for what is under the floor goes through."""
    asked = []
    storage.conn.set_trace_callback(asked.append)
    storage.waiting_under(transition.GOVERNING, 100, 2)
    storage.conn.set_trace_callback(None)
    plan = " ".join(row[3] for row in storage.conn.execute("EXPLAIN QUERY PLAN " + asked[0]))
    return {row[1] for row in storage.conn.execute("PRAGMA index_list(mempool)")}, plan


def test_what_is_under_the_floor_is_found_by_an_index_also_in_a_database_made_before_it(tmp_path):
    """Whoever fills the mempool with votes that name the floor pays nothing for them: the rows that name it are passed
    by in the index, without being read. A database written before this index has it at the next start, under the same
    format number and with what waited in it."""
    storage = Storage(str(tmp_path))
    under, over = vote(THIRD, 0, "ab" * 48), vote(SECOND, 0, "ab" * 48, fee=kern_state.FEE_FLOOR_CAP)
    for tx in (over, under):
        assert storage.add_to_mempool(Waiting.of(NETWORK, tx))
    indexes, plan = _plan_of(storage)
    assert "mempool_kind_fee_size" in indexes and "USING INDEX mempool_kind_fee_size" in plan
    storage.conn.execute("DROP INDEX mempool_kind_fee_size")
    storage.conn.execute("CREATE INDEX mempool_kind ON mempool(kind)")
    number = storage.conn.execute("PRAGMA user_version").fetchone()
    storage.close()
    again = Storage(str(tmp_path))
    assert _plan_of(again) == (indexes, plan)
    assert again.conn.execute("PRAGMA user_version").fetchone() == number
    assert [row.hash_hex for row in again.waiting_under(transition.GOVERNING, 100, 2)] == [tx_id(under)]
    assert [row.hash_hex for row in again.waiting()] == [tx_id(over), tx_id(under)]
    again.close()


def test_what_waits_is_judged_by_the_state_alone(node):
    """A bond that is spent, a validator that is none any more, a vote that is taken: each makes it a transaction that
    no block charges. One that pays the floor stays."""
    asked = proposal(nonce=1)
    name, = open_votes(node, proposal())
    cast = vote(THIRD, 0, name)
    rows = [Waiting.of(NETWORK, tx) for tx in (asked, cast)]
    state = node.chain.state
    assert [ledger.judged(NETWORK, state, row)[0] for row in rows] == [DROP, TAKE]      # the bond is held already
    rich = copy.deepcopy(state)
    rich["balances"][SECOND.address] = 10 * state["constants"]["protocol_bond"]
    asked = proposal(nonce=2, salt=2)
    rows = [Waiting.of(NETWORK, tx) for tx in (asked, cast)]
    assert [ledger.judged(NETWORK, rich, row)[0] for row in rows] == [WAIT, TAKE]
    assert ledger.mempool_pass(NETWORK, rows, rich) == ([], [tx_id(asked)], [], [tx_id(cast)])
    gone = copy.deepcopy(rich)
    gone["validators"] = [entry for entry in gone["validators"] if entry["address"] == VALIDATOR.address]
    assert ledger.mempool_pass(NETWORK, rows, gone) == ([tx_id(asked), tx_id(cast)], [], [], [])
    voted = copy.deepcopy(rich)
    voted["governance"]["protocol"][0]["exploration_votes"][THIRD.address] = "no"
    assert ledger.mempool_pass(NETWORK, rows, voted)[0] == [tx_id(cast)]
    voted["parameters"]["fee_floor_enabled"] = False
    assert ledger.mempool_pass(NETWORK, rows, voted) == ([], [], [tx_id(asked)], [])


def test_a_proposer_takes_the_first_vote_and_evicts_the_second(node):
    name, = open_votes(node, proposal())
    first, second = vote(THIRD, 0, name), vote(THIRD, 1, name, cast="no")
    rows = [Waiting.of(NETWORK, tx) for tx in (first, second, vote(SECOND, 3, name))]
    built = node.chain.build(VALIDATOR.address, 0, node.clock(), rows)
    assert built.transactions == [first] and built.evicted == [tx_id(second)]


# ---------------------------------------------------------------------------
# Two nodes, from a floor at its cap to the floor that the votes put back
# ---------------------------------------------------------------------------

async def post(client: TestClient, tx: dict) -> tuple:
    response = await client.post("/chain/inject_transaction", data=keys.canonical_json(tx))
    return response.status, await response.json()


async def soon(condition) -> None:
    for _ in range(500):
        if condition():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("what was waited for did not come")


def _network_of(node: Node) -> network.Network:
    """The network of a node, as `Node.start` makes it, on a port that the system chooses."""
    return network.Network("127.0.0.1", 0, network_id=NETWORK, on_block=node._take_block, on_tx=node._take_transaction,
                           get_head_level=lambda: node.chain.height, on_proposal=node._take_proposal,
                           on_consensus=node._take_vote, blocks_of=node._stored_texts,
                           on_answer=node._take_answered_block)


def test_validators_that_cannot_pay_the_floor_bring_it_down_through_two_nodes(tmp_path):
    """A genesis whose floor is at its cap. A proposal without a fee comes by the interface of a node that proposes
    nothing, reaches the one that proposes by their connection, and enters a block; so do the first votes of its two
    phases; and the transfer that the door refused before pays the floor that they put back."""
    async def go() -> None:
        plain, validator = made(tmp_path / "plain", first_state()), made(tmp_path / "one", first_state(), VALIDATOR)
        nodes = (plain, validator)
        for each in nodes:
            each.network = _network_of(each)
            await each.network.start()
        port = validator.network._server.sockets[0].getsockname()[1]
        client = TestClient(TestServer(build_app(plain)))
        await client.start_server()

        async def through(*transactions: dict) -> None:
            for tx in transactions:
                assert await post(client, tx) == (200, {"hash": tx_id(tx)})
            await soon(lambda: len(held(validator)) == len(transactions))
            assert await next_block(validator) == list(transactions)
            await soon(lambda: plain.chain.height == validator.chain.height)
            assert held(plain) == held(validator) == []

        async def phase(name: str) -> None:
            while plain.chain.state["governance"]["protocol"][0]["phase"] != name:
                await next_block(validator)
                await soon(lambda: plain.chain.height == validator.chain.height)

        try:
            assert await plain.network.connect("127.0.0.1", port)
            await soon(lambda: plain.network.connection_count == validator.network.connection_count == 1)
            ordinary = chain_v1.sent(HOLDER, "transfer", 0, recipient=PAYEE.address, amount=1,
                                     **chain_v1.carried(HOLDER))
            status, answer = await post(client, ordinary)
            assert status == 400 and answer["error"].startswith("fee_under_floor")
            asked = proposal()
            await through(asked)
            nonces = {SECOND: 1, THIRD: 0, VALIDATOR: 0}
            for name in ("exploration", "adoption"):
                await phase(name)
                await through(*(vote(pair, nonce, identifier(asked)) for pair, nonce in nonces.items()))
                nonces = {pair: nonce + 1 for pair, nonce in nonces.items()}
                status, answer = await post(client, vote(THIRD, nonces[THIRD], identifier(asked)))
                assert status == 400 and answer["error"].startswith("fee_under_floor")      # a second one pays
            await phase("activated")
            assert plain.chain.state["parameters"]["fee_floor_base"] == LOWER["fee_floor_base"]
            await through(ordinary)
            assert plain.chain.state["balances"][PAYEE.address] == 1
        finally:
            await client.close()
            for each in nodes:
                await each.network.stop()
                each.storage.close()
    asyncio.run(go())


def test_the_pages_say_how_many_places_a_validator_has_without_the_floor():
    page = " ".join((ROOT / "docs/mempool-rpc-hardening.md").read_text(encoding="utf-8").split())
    assert f"and {kern_storage.FREE_PLACES_OF_A_VALIDATOR} of them in all" in page
    for name in ("fee-floor.md", "api-stability.md"):
        said = " ".join((ROOT / "docs" / name).read_text(encoding="utf-8").split())
        assert "asks the floor of these too" not in said and "asks the floor of every transaction" not in said
