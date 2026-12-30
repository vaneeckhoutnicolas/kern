# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What a proposer puts in a block, and what it removes from its mempool.

A block charges a transaction as soon as its chain, its keys, its
signature, its nonce and its fee are right: from there the fee is paid
whatever happens next (docs/api-stability.md, section 9.16). The proposer
used to work otherwise. It tried each of the 5,000 oldest transactions on
a full copy of the state, and left out every one that failed, including
those that had paid: a transaction that could only fail stayed in the
mempool for ever, was tried again at every block, and 5,000 of them hid
everything that came after. And it never looked at the fee floor nor at
the size of the block, so that with the floor on it built blocks that
every validator, itself included, refused.

Now the proposer looks at four facts before anything else (sender, nonce,
fee, size), builds its block one transaction at a time on the state of its
head (kern.ledger.Ledger.build, over kern.transition.begin), takes what the
block can charge, keeps what may be charged later, removes what never will
be, and stops when the block is full. The block it gives is one every
validator accepts.
"""

from __future__ import annotations

import asyncio
import copy
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern import keys, schemas, transition
from kern import state as kern_state
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger, Waiting
from kern.node import Node
from kern.storage import Storage

NETWORK = identities_v1.NETWORK
BAKER = identities_v1.identity(0)
ALICE, BOB, CAROL = identities_v1.identity(10), identities_v1.identity(11), identities_v1.identity(12)
# The fee floor on, at the values of the first state of the vectors, and a block of 131,072 bytes.
FLOOR = {"fee_floor_enabled": True, "fee_floor_base": 100, "fee_floor_per_byte": 2, "max_block_bytes": 131_072}
NO_FLOOR = {"fee_floor_enabled": False}
RICH = 10**12


def key(n: int) -> keys.Keypair:
    """An identity that holds nothing, number `n` of those a test builds."""
    return identities_v1.identity(100 + n)


def chain_of(balances=None, parameters=None, nonces=None) -> Ledger:
    """A chain at its first state: one validator, who holds the quorum
    alone; the accounts of `balances` with what each holds, and those of
    `nonces` at that nonce with their key in the registry, as if they had
    sent that many transactions. The fee floor is off unless `parameters`
    turns it on."""
    state = chain_v1.first_state([(BAKER, 10**9)], {}, parameters if parameters is not None else NO_FLOOR)
    for address, amount in (balances if balances is not None else {ALICE.address: RICH}).items():
        state["balances"][address] = amount
        state["total_supply"] += amount
    for pair, nonce in (nonces or {}).items():
        state["nonces"][pair.address] = nonce
        state["keys"][pair.address] = [{"from": 0, **chain_v1.carried(pair)}]
    return Ledger(chain_v1.genesis(state))


def sent(pair: keys.Keypair, nonce: int, kind: str = "transfer", fee: int = 1_000, carry=None, **fields) -> dict:
    """A transaction of an account, signed. Its first one, at nonce 0,
    carries its two keys, unless `carry` says otherwise."""
    if kind == "transfer":
        fields = {"recipient": BOB.address, "amount": 1, **fields}
    carries = (nonce == 0 and pair is not BAKER) if carry is None else carry
    return chain_v1.sent(pair, kind, nonce, fee=fee, **fields, **(chain_v1.carried(pair) if carries else {}))


def heavy(pair: keys.Keypair, nonce: int, size: int, fee: int = 1_000_000) -> dict:
    """An origination of exactly `size` bytes, its signature included: it
    pays its fee, and its code is not a contract. A code is 65,536 bytes
    at most, and what is left is in the fields of its storage."""
    padding = size - schemas.transaction_size(sent(pair, nonce, "originate", fee, code="x", initial_storage={}))
    for _ in range(50):
        code = "x" * max(1, min(65_536, 1 + padding))
        rest, fields, number = max(0, 1 + padding - len(code)), {}, 0
        while rest > 0:
            value = "y" * min(4_096, max(0, rest - len(f'"f{number}":"",')))
            fields[f"f{number}"] = value
            rest -= len(f'"f{number}":"",') + len(value)
            number += 1
        tx = sent(pair, nonce, "originate", fee, code=code, initial_storage=fields)
        if schemas.transaction_size(tx) == size:
            return tx
        padding += size - schemas.transaction_size(tx)
    raise AssertionError(f"no origination of {size} bytes")


def rows(transactions) -> list:
    return [Waiting.of(NETWORK, tx) for tx in transactions]


def propose(chain: Ledger, mempool, most=None) -> tuple[dict, list]:
    """The block the validator builds on the head of `chain`, signed, and
    the rows it evicted."""
    built = chain.build(BAKER.address, 0, chain.earliest(), rows(mempool) if mempool and isinstance(
        mempool[0], dict) else mempool, most=most)
    return built.signed(schemas.sign_header(BAKER, built.header)), built.evicted


def refusal(block: dict, chain: Ledger):
    """What a validator says of the block, on a chain of its own at the
    same head: nothing when it is valid."""
    return Ledger(chain.genesis).proposal_rule(block, chain.earliest() + 60)


def tx_id(tx: dict) -> str:
    """The identifier of a transaction: it leaves its witness out, signature included."""
    return schemas.transaction_id(NETWORK, tx).hex()


def hashes(transactions) -> list:
    return [tx_id(tx) for tx in transactions]


def applied(chain: Ledger, block: dict) -> dict:
    answer = transition.apply(NETWORK, chain.state, block)
    assert answer["valid"], answer
    return answer


# ---------------------------------------------------------------------------
# What paid its fee is in the block
# ---------------------------------------------------------------------------

def _fails_after_its_fee():
    return {
        "a transfer of more than the sender holds": sent(ALICE, 0, amount=RICH * 2),
        "a call to a contract that does not exist": sent(ALICE, 0, "call", recipient=BOB.address, amount=0,
                                                         entry="main", params={}),
        "an origination whose code is not a contract": sent(ALICE, 0, "originate", code="not a contract",
                                                            initial_storage={}),
        "a protocol proposal from an account that is not a validator": sent(
            ALICE, 0, "governance_propose", params={"track": "protocol", "payload": {"params": {"i_max_ppm": 40_000}},
                                                    "salt": 1}),
        "a vote on a proposal that does not exist": sent(
            ALICE, 0, "governance_vote", params={"track": "protocol", "proposal_id": "00" * 48, "vote": "yes"}),
    }


@pytest.mark.parametrize("what", list(_fails_after_its_fee()))
def test_a_transaction_that_pays_its_fee_and_then_fails_is_in_the_block(what):
    tx = _fails_after_its_fee()[what]
    chain = chain_of()
    block, evicted = propose(chain, [tx])
    assert hashes(block["transactions"]) == hashes([tx]) and evicted == []
    assert refusal(block, chain) is None
    answer = applied(chain, block)
    assert answer["failed"] == [0]
    assert answer["state"]["nonces"][ALICE.address] == 1
    assert answer["state"]["balances"][ALICE.address] == RICH - tx["fee"]


def test_what_follows_a_transaction_that_failed_is_in_the_block_too():
    failing = sent(ALICE, 0, amount=RICH * 2)
    then = [sent(ALICE, 1, amount=7), sent(ALICE, 2, amount=8)]
    chain = chain_of()
    block, evicted = propose(chain, [failing] + then)
    assert hashes(block["transactions"]) == hashes([failing] + then) and evicted == []
    assert refusal(block, chain) is None
    answer = applied(chain, block)
    assert answer["failed"] == [0] and answer["state"]["balances"][BOB.address] == 15


# ---------------------------------------------------------------------------
# What can never be charged leaves the mempool
# ---------------------------------------------------------------------------

def _never_charged():
    damaged = sent(ALICE, 0)
    damaged = {**damaged, "signature": sent(ALICE, 0, amount=2)["signature"]}
    treasury = {name: value for name, value in sent(ALICE, 0).items() if name not in ("public_key", "backup_key")}
    return {
        "a nonce that is consumed": (sent(CAROL, 1), {}),
        "a sender that holds less than the fee": (sent(BOB, 0, fee=1_000, recipient=ALICE.address), {}),
        "a sender that holds nothing": (sent(key(1), 0, fee=1, recipient=ALICE.address), {}),
        "a signature that does not verify": (damaged, {}),
        "a transaction signed for another chain": ({**sent(ALICE, 0), "chain_id": "another-chain"}, {}),
        "a transaction of the treasury, whatever its nonce": ({**treasury, "sender": "treasury"}, {}),
        "a nonce more than 256 above the account": (sent(ALICE, 257), {}),
        "a transaction of more than 131,072 bytes": (heavy(ALICE, 0, 131_073), {}),
        "a fee below the floor": (sent(ALICE, 0, fee=729), {"parameters": FLOOR}),
    }


@pytest.mark.parametrize("what", list(_never_charged()))
def test_what_can_never_be_charged_is_removed_and_stays_out_of_the_block(what):
    junk, given = _never_charged()[what]
    balances = {ALICE.address: RICH, BOB.address: 999, CAROL.address: RICH, chain_v1.address("the treasury"): RICH}
    chain = chain_of(balances, nonces={CAROL: 2}, **given)
    if junk["sender"] == "treasury":
        junk = {**junk, "sender": chain.state["treasury_address"], "nonce": 3}
    good = sent(CAROL, 2, amount=5, fee=10_000)
    block, evicted = propose(chain, [junk, good])
    assert hashes(block["transactions"]) == hashes([good])
    assert evicted == [Waiting.of(NETWORK, junk).hash_hex]
    assert refusal(block, chain) is None


def _waits():
    return {
        "a nonce one above the account": sent(ALICE, 1),
        "a nonce 256 above the account": sent(ALICE, 256),
    }


@pytest.mark.parametrize("what", list(_waits()))
def test_a_nonce_ahead_waits_in_the_mempool(what):
    waiting = _waits()[what]
    chain = chain_of()
    block, evicted = propose(chain, [waiting])
    assert block["transactions"] == [] and evicted == []
    assert refusal(block, chain) is None


def test_a_sender_who_can_pay_one_fee_pays_one_and_the_rest_is_removed():
    chain = chain_of({BOB.address: 1_500, ALICE.address: RICH})
    three = [sent(BOB, n, fee=1_000, recipient=ALICE.address) for n in range(3)]
    block, evicted = propose(chain, three)
    assert hashes(block["transactions"]) == hashes(three[:1])
    assert evicted == hashes(three[1:])
    assert refusal(block, chain) is None


def test_the_transactions_of_a_sender_are_taken_in_the_order_of_their_nonces():
    chain = chain_of()
    three = [sent(ALICE, n) for n in range(3)]
    block, evicted = propose(chain, three)
    assert hashes(block["transactions"]) == hashes(three) and evicted == []
    # Received the other way round: the first nonce goes in, the others wait for the next block.
    chain = chain_of()
    block, evicted = propose(chain, three[::-1])
    assert hashes(block["transactions"]) == hashes(three[:1]) and evicted == []
    assert refusal(block, chain) is None


def test_a_transaction_paid_for_by_an_earlier_one_of_the_block_is_taken():
    chain = chain_of({ALICE.address: RICH, BOB.address: 1_000})
    funding = sent(ALICE, 0, amount=5_000)
    spending = [sent(BOB, n, fee=1_000, recipient=CAROL.address, amount=10) for n in range(3)]
    block, evicted = propose(chain, [funding] + spending)
    assert hashes(block["transactions"]) == hashes([funding] + spending) and evicted == []
    assert refusal(block, chain) is None


# ---------------------------------------------------------------------------
# The price of what is not taken
# ---------------------------------------------------------------------------

def test_the_state_is_not_copied_for_each_transaction(monkeypatch):
    """300 transactions that have no place in a block, and 20 transfers: the
    state used to be copied 320 times. It is copied once, when the block
    opens (kern.transition.begin)."""
    junk = [sent(key(n // 100), n % 100) for n in range(300)]
    good = [sent(ALICE, n) for n in range(20)]
    chain = chain_of()
    copies = []
    real = copy.deepcopy

    def counted(value, *args, **kwargs):
        if isinstance(value, dict) and "balances" in value and "validators" in value:
            copies.append(1)
        return real(value, *args, **kwargs)

    given = rows(junk + good)
    monkeypatch.setattr(transition.copy, "deepcopy", counted)
    block, evicted = propose(chain, given)
    monkeypatch.undo()
    assert len(copies) <= 2
    assert hashes(block["transactions"]) == hashes(good) and evicted == hashes(junk)
    assert refusal(block, chain) is None


def test_a_transaction_whose_application_raises_is_removed_and_the_block_is_built(monkeypatch):
    """The module turns every failure of an operation into a rule. If it
    ever raised, the block would still be built, without that transaction,
    on a state rebuilt from what the block held so far."""
    chain = chain_of({ALICE.address: RICH, CAROL.address: RICH})
    three = [sent(ALICE, 0), sent(CAROL, 0, recipient=BOB.address), sent(ALICE, 1, amount=2)]
    real = transition._transfer

    def raising(balances, tx):
        if tx["sender"] == CAROL.address:
            balances[CAROL.address] = 0                       # half done, then it breaks
            raise RuntimeError("a defect")
        return real(balances, tx)

    monkeypatch.setattr(transition, "_transfer", raising)
    block, evicted = propose(chain, three)
    monkeypatch.undo()
    assert hashes(block["transactions"]) == hashes([three[0], three[2]])
    assert evicted == hashes(three[1:2])
    assert refusal(block, chain) is None


# ---------------------------------------------------------------------------
# A full block
# ---------------------------------------------------------------------------

def test_a_block_holds_as_many_transactions_as_the_proposer_allows_and_no_more():
    chain = chain_of()
    many = [sent(ALICE, n) for n in range(25)]
    block, evicted = propose(chain, many, most=10)
    assert hashes(block["transactions"]) == hashes(many[:10]) and evicted == []
    assert refusal(block, chain) is None


def test_the_proposer_reads_past_what_waits_until_its_block_is_full():
    """Thirty transactions that wait, then twelve that can be charged, and
    room for ten: the proposer used to look at the first ten and stop."""
    chain = chain_of({ALICE.address: RICH, CAROL.address: RICH})
    waiting = [sent(CAROL, n) for n in range(1, 31)]
    ready = [sent(ALICE, n) for n in range(12)]
    block, evicted = propose(chain, waiting + ready, most=10)
    assert hashes(block["transactions"]) == hashes(ready[:10]) and evicted == []
    assert refusal(block, chain) is None


def test_with_the_floor_on_the_block_stays_within_the_bytes_the_state_allows():
    """Fifty transfers that pay well, and room for 131,072 bytes: the block
    holds what fits, and every validator accepts it."""
    chain = chain_of(parameters=FLOOR)
    many = [sent(ALICE, n, fee=100_000) for n in range(50)]
    block, evicted = propose(chain, many)
    assert refusal(block, chain) is None and evicted == []
    taken = len(block["transactions"])
    assert 0 < taken < 50 and hashes(block["transactions"]) == hashes(many[:taken])
    size = sum(schemas.transaction_size(tx) for tx in block["transactions"])
    assert size <= 131_072 < size + schemas.transaction_size(many[taken])


def test_with_the_floor_on_a_transaction_at_the_floor_is_taken_and_one_below_is_not():
    chain = chain_of({ALICE.address: RICH, CAROL.address: RICH}, parameters=FLOOR)

    def floor(tx: dict) -> int:
        return 100 + 2 * schemas.transaction_size(tx)

    # The fee is part of the size, which sets the floor, and a signature has not always the same length: it is drawn
    # until the floor of what is signed is the fee it carries.
    fee = 1
    for _ in range(500):
        made = sent(ALICE, 0, fee=fee)
        if floor(made) == fee:
            break
        fee = floor(made)
    at_the_floor = made
    below = sent(CAROL, 0, fee=fee - 1)
    for _ in range(500):                                # a signature of the same length, so the same floor
        if floor(below) == fee:
            break
        below = sent(CAROL, 0, fee=fee - 1)
    assert floor(at_the_floor) == fee == at_the_floor["fee"] and below["fee"] == fee - 1 < floor(below)
    block, evicted = propose(chain, [below, at_the_floor])
    assert hashes(block["transactions"]) == hashes([at_the_floor]) and evicted == hashes([below])
    assert refusal(block, chain) is None


def test_whatever_the_parameters_a_block_still_fits_in_a_frame():
    """Seventy transactions of 131,072 bytes: a block of 9 MiB would not be
    sure to travel. A block holds `max_block_bytes` at most, and that is
    8,388,608 at most (section 9.5): the proposer stops at 64."""
    chain = chain_of(parameters={**NO_FLOOR, "max_block_bytes": 8_388_608})
    many = [heavy(ALICE, n, 131_072) for n in range(70)]
    block, evicted = propose(chain, many)
    assert hashes(block["transactions"]) == hashes(many[:64]) and evicted == []
    assert sum(schemas.transaction_size(tx) for tx in block["transactions"]) == 8_388_608
    assert refusal(block, chain) is None


def test_a_block_is_filled_to_the_byte_and_a_transaction_that_does_not_fit_ends_it():
    """What does not fit ends the block, and what came after it waits for
    its turn: a small transaction does not pass in front of a large one."""
    chain = chain_of({ALICE.address: RICH, CAROL.address: RICH}, parameters=FLOOR)
    after = sent(CAROL, 0, fee=100_000)
    small = schemas.transaction_size(after) + 600
    first = heavy(ALICE, 0, 131_072 - small)
    fits, one_too_many = heavy(ALICE, 1, small), heavy(ALICE, 1, small + 1)
    assert schemas.transaction_size(after) < small

    block, evicted = propose(chain, [first, fits, after])
    assert hashes(block["transactions"]) == hashes([first, fits]) and evicted == []
    assert sum(schemas.transaction_size(tx) for tx in block["transactions"]) == 131_072
    assert refusal(block, chain) is None

    chain = chain_of({ALICE.address: RICH, CAROL.address: RICH}, parameters=FLOOR)
    block, evicted = propose(chain, [first, one_too_many, after])
    assert hashes(block["transactions"]) == hashes([first]) and evicted == []
    assert refusal(block, chain) is None


def test_a_row_whose_transaction_can_no_longer_be_read_is_removed():
    chain = chain_of()
    gone = Waiting("ab" * 48, ALICE.address, 0, 1_000, 300, "transfer", lambda: None)
    real = sent(ALICE, 0)
    block, evicted = propose(chain, [gone] + rows([real]))
    assert hashes(block["transactions"]) == hashes([real]) and evicted == ["ab" * 48]
    assert refusal(block, chain) is None


def test_the_largest_transaction_fits_in_the_smallest_block():
    chain = chain_of(parameters=FLOOR)
    largest = heavy(ALICE, 0, 131_072)
    block, evicted = propose(chain, [largest, sent(ALICE, 1, fee=100_000)])
    assert hashes(block["transactions"]) == hashes([largest]) and evicted == []
    assert refusal(block, chain) is None


# ---------------------------------------------------------------------------
# Whatever waits, the block is one every validator accepts
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("seed", range(12))
@pytest.mark.parametrize("floor", [None, FLOOR], ids=["floor off", "floor on"])
def test_whatever_the_mempool_holds_the_block_is_valid_and_charges_all_it_holds(seed, floor):
    rng = random.Random(seed)
    senders = [key(10 + n) for n in range(8)]
    balances = {pair.address: rng.choice([0, 500, 5_000, 50_000, 500_000, RICH]) for pair in senders}
    keyed = {pair: 3 for pair in senders if rng.random() < 0.5}
    chain = chain_of(balances, parameters=floor if floor is not None else NO_FLOOR, nonces=keyed)
    nonces = {pair.address: keyed.get(pair, 0) for pair in senders}
    mempool = []
    for pair in senders:
        nonce = nonces[pair.address] + rng.choice([-1, 0, 0, 0, 1])
        for _ in range(rng.randrange(0, 6)):
            if nonce < 0:
                nonce = 0
            fee = rng.choice([0, 300, 1_000, 20_000, 40_000])
            carry = nonce == 0 and pair not in keyed
            kind = rng.randrange(5)
            if kind == 0:
                tx = sent(pair, nonce, fee=fee, carry=carry, amount=rng.choice([1, RICH * 5]))
            elif kind == 1:
                tx = sent(pair, nonce, "call", fee=fee, carry=carry, recipient=BOB.address, amount=0, entry="main",
                          params={})
            elif kind == 2:
                tx = sent(pair, nonce, "originate", fee=fee, carry=carry, code="x" * rng.randrange(1, 3_000),
                          initial_storage={})
            elif kind == 3:
                tx = sent(pair, nonce, fee=fee, carry=carry)
                tx = {**tx, "signature": sent(pair, nonce, fee=fee + 1, carry=carry)["signature"]}
            else:
                tx = sent(pair, nonce, fee=fee, carry=carry)
            if tx_id(tx) not in {tx_id(held) for held in mempool}:     # a mempool holds one row for an identifier
                mempool.append(tx)
            nonce += rng.choice([1, 1, 1, 2, 0])
    rng.shuffle(mempool)
    block, evicted = propose(chain, mempool, most=rng.choice([5, 40, 5_000]))
    assert refusal(block, chain) is None
    # Everything in the block was charged: one nonce consumed for each transaction, in order.
    after = applied(chain, block)["state"]
    expected = dict(nonces)
    for tx in block["transactions"]:
        assert tx["nonce"] == expected[tx["sender"]]
        expected[tx["sender"]] += 1
    assert all(after["nonces"].get(address, 0) == nonce for address, nonce in expected.items())
    # Nothing that was removed could have been charged at the end of this block, and nothing is in both.
    assert not set(evicted) & set(hashes(block["transactions"]))
    by_hash = {Waiting.of(NETWORK, tx).hash_hex: tx for tx in mempool}
    for h in evicted:
        tx = by_hash[h]
        sender = tx["sender"]
        current = kern_state.current_key(after, sender, after["level"] + 1)
        carried = tx.get("public_key")
        signing = current if current is not None else (keys.public_key_from_text(carried) if carried else None)
        gone = ((current is None) == (carried is None)                     # its keys: carried once, and only then
                or not schemas.verify_transaction(NETWORK, tx, signing)
                or tx["nonce"] < after["nonces"].get(sender, 0)
                or tx["fee"] > after["balances"].get(sender, 0)            # a sender only spends in this block
                or (floor is not None and tx["fee"] < 100 + 2 * schemas.transaction_size(tx)))
        assert gone, tx


# ---------------------------------------------------------------------------
# On a node: the measured case
# ---------------------------------------------------------------------------

class _Net:
    def __init__(self):
        self.sent = []

    async def broadcast_proposal(self, envelope):
        pass

    async def broadcast_consensus(self, message):
        pass

    async def broadcast_block(self, block):
        pass

    async def broadcast_tx(self, tx):
        self.sent.append(tx)


def _node(tmp_path, balances, max_txs_per_block=50):
    """A node of the one validator, on a chain of `balances`, whose clock
    reads the earliest moment the next block may be dated: it proposes at
    once, and never dates a block ahead of its clock."""
    chain = chain_of(balances)
    storage = Storage(str(tmp_path))
    baker = BakerConfig(Keyring(BAKER.address, [BAKER]), max_txs_per_block=max_txs_per_block, sign_from_level=1)
    node = Node(str(tmp_path), chain, storage, baker, rpc_port=0, p2p_port=0, peers=[], block_time=0.0,
                clock=lambda: chain.earliest())
    node.network = _Net()
    node._refresh_engine()
    return node, storage


def _blocks(node, count):
    async def go():
        for _ in range(count):
            node._refresh_engine()
            await node._sync_engine_round()
            await node._propose()
            await node._try_finalize()
    asyncio.run(go())


def _head_transactions(node, storage) -> list:
    return storage.get_block_by_level(node.chain.height)["block"]["transactions"]


def test_transactions_that_can_only_fail_no_longer_hide_the_one_that_follows(tmp_path):
    """Sixty transfers signed by keys that hold nothing, already in the
    mempool, then one transfer from an account that can pay, on a node that
    puts fifty transactions in a block. The transfer used to wait for ever."""
    node, storage = _node(tmp_path, {ALICE.address: RICH})
    junk = [sent(key(n // 20), n % 20) for n in range(60)]
    for tx in junk:
        assert storage.add_to_mempool(Waiting.of(NETWORK, tx))
    honest = sent(ALICE, 0, amount=25)
    assert storage.add_to_mempool(Waiting.of(NETWORK, honest))
    _blocks(node, 1)
    assert node.chain.height == 1 and hashes(_head_transactions(node, storage)) == hashes([honest])
    assert node.chain.state["balances"][BOB.address] == 25
    assert storage.mempool_size() == 0
    storage.close()


def test_transactions_that_wait_do_not_hide_the_one_that_follows(tmp_path):
    node, storage = _node(tmp_path, {ALICE.address: RICH, CAROL.address: RICH})
    waiting = [sent(CAROL, n) for n in range(1, 61)]
    for tx in waiting:
        assert storage.add_to_mempool(Waiting.of(NETWORK, tx))
    honest = sent(ALICE, 0, amount=25)
    assert storage.add_to_mempool(Waiting.of(NETWORK, honest))
    _blocks(node, 1)
    assert hashes(_head_transactions(node, storage)) == hashes([honest])
    assert storage.mempool_size() == 60
    # Their turn comes when the nonce before them does.
    assert storage.add_to_mempool(Waiting.of(NETWORK, sent(CAROL, 0)))
    _blocks(node, 3)                                   # the first nonce, then fifty, then ten
    assert node.chain.state["nonces"][CAROL.address] == 61 and storage.mempool_size() == 0
    storage.close()


def test_a_transaction_that_failed_after_its_fee_leaves_the_mempool_with_its_block(tmp_path):
    node, storage = _node(tmp_path, {ALICE.address: RICH})
    failing = sent(ALICE, 0, amount=RICH * 2)
    assert storage.add_to_mempool(Waiting.of(NETWORK, failing))
    _blocks(node, 1)
    assert hashes(_head_transactions(node, storage)) == hashes([failing])
    assert node.chain.state["balances"][ALICE.address] == RICH - failing["fee"]
    assert storage.mempool_size() == 0
    storage.close()
