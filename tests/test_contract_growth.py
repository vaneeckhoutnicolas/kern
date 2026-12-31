# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What the creations and the calls of a block add to the state.

`contract_bytes_per_block`, a constant of the state (docs/api-stability.md,
sections 9.12 and 9.18), bounds the bytes a block adds to its contracts:
the canonical JSON of the entry of each, after the block and before it.
What holds it here, on chains whose signatures are real and whose
contracts the interpreter of the node runs:

- a creation or a call that adds as much as the bound succeeds, and one that
  adds a byte more by itself fails: it stays in the block, has paid, and
  leaves nothing but its fee and its nonce;
- the sum is that of the whole block: past the bound the block is invalid,
  what a call takes out counts, in whatever order, and an operation that
  fails adds nothing;
- what the protocol records itself is not in it: an account, a key, a
  proposal, an attestation;
- the proposer leaves what finds no room for a later block, takes what no
  block has room for, which fails and pays, and goes on with the
  transactions after it; what it does not take leaves no trace in its
  block, and it runs no more executions than a block holds;
- only the contracts a block changes are weighed, and on blocks drawn at
  random the reference, which weighs them all, says the same;
- the bytes that the genesis program gives a block hold a contract of
  65,536 bytes of ordinary code with its storage and its first call.
"""

from __future__ import annotations

import copy
import random
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(ROOT))

import chain_v1
import genesis_v1
import identities_v1
import schema_reference as sch
from kern import keys, schemas, skald, transition
from kern.ledger import Ledger, Waiting
from kern.node import MOST_CONTRACT_BYTES_PER_BLOCK
from networks.devnet_bootstrap import DEVNET_CONSTANTS

NETWORK = identities_v1.NETWORK
VALIDATOR, USER, OTHER = (identities_v1.identity(n) for n in (30, 31, 32))
NOTE = "contract Note { storage { text: string, } entry write(to: string) { text = to; } }"
RULE = "contracts_grow_too_much"


def _weight(text: str = "", code: str = NOTE) -> int:
    return len(keys.canonical_json({"code": code, "storage": {"text": text}}))


def _chain(bound: int, held: str | None = None, **constants) -> tuple[Ledger, str]:
    """A chain whose blocks add `bound` bytes to its contracts at most, and
    the address of a contract that holds the text `held` from its first
    state on, if one is given."""
    funds = {pair.address: chain_v1.FUNDS for pair in (USER, OTHER)}
    state = chain_v1.first_state([(VALIDATOR, chain_v1.STAKE)], funds,
                                 constants={"contract_bytes_per_block": bound, **constants})
    ledger, address = Ledger(chain_v1.genesis(state)), chain_v1.address("a note")
    if held is not None:
        ledger.state["contracts"][address] = {"code": NOTE, "storage": {"text": held}}
    return ledger, address


def _sent(pair, kind: str, nonce: int, **fields) -> dict:
    return chain_v1.sent(pair, kind, nonce, **fields, **(chain_v1.carried(pair) if nonce == 0 else {}))


def _created(nonce: int, text: str = "", code: str = NOTE, pair=USER) -> dict:
    return _sent(pair, "originate", nonce, code=code, initial_storage={"text": text})


def _written(address: str, nonce: int, text: str, pair=USER) -> dict:
    return _sent(pair, "call", nonce, recipient=address, amount=0, entry="write", params={"to": text})


def _judged(chain: Ledger, transactions: list, language: transition.Interpreter | None = None) -> dict:
    """What `transition` says of the block of level 1 that holds the transactions."""
    header = {"version": 1, "level": 1, "payload_round": 0, "timestamp": chain_v1.MOMENT + 1,
              "parent_hash": schemas.block_hash(NETWORK, chain.head).hex(), "state_root": chain_v1.NO_ROOT,
              "txs_root": schemas.txs_root(NETWORK, transactions).hex(),
              "witness_root": schemas.witness_root(NETWORK, transactions).hex(),
              "draw_salt": "5a" * 16, "proposer": VALIDATOR.address}
    block = {"header": {**header, "signature": schemas.sign_header(VALIDATOR, header)}, "transactions": transactions}
    return transition.transition(NETWORK, chain.state, block, language)


def _says(chain: Ledger, transactions: list) -> object:
    answer = _judged(chain, transactions)
    return answer["failed"] if answer["valid"] else answer["rule"]


def test_a_creation_adds_its_code_and_its_storage_and_fails_one_byte_past_the_bound():
    """The bytes are those of the canonical JSON: a line break in a text is
    two of them, a letter with an accent two, as in the state itself."""
    for text in ("abc", "a\nb", "\u00e9"):
        for spare, said in ((0, []), (-1, [0])):
            chain, _ = _chain(_weight(text) + spare)
            assert _says(chain, [_created(0, text)]) == said, (text, spare)


def test_a_call_adds_what_its_storage_grows_by_and_fails_one_byte_past_the_bound():
    chain, address = _chain(10, held="x" * 5)
    assert _says(chain, [_written(address, 0, "x" * 15)]) == []
    assert _says(chain, [_written(address, 0, "x" * 16)]) == [0]
    # Each is judged by what it adds itself, on what the one before it left; the sum is the matter of the block.
    assert _says(chain, [_written(address, 0, "x" * 3), _written(address, 1, "x" * 14)]) == [1]
    assert _says(chain, [_written(address, 0, "x" * 9), _written(address, 1, "x" * 15)]) == []
    assert _says(chain, [_written(address, 0, "x" * 9), _written(address, 1, "x" * 16)]) == RULE


@pytest.mark.parametrize("kind", ["originate", "call"])
def test_what_fails_for_what_it_adds_has_paid_and_leaves_its_fee_and_its_nonce_alone(kind):
    """The state is, to the byte, the one that the same block leaves when
    the language refuses the operation: the fee has moved, the nonce and
    the key are recorded, the amount of the call has not moved."""
    chain, address = _chain(10, held="x")
    if kind == "call":
        beyond = _sent(USER, "call", 0, recipient=address, amount=7, entry="write", params={"to": "x" * 12})
        refused = _sent(USER, "call", 0, recipient=address, amount=7, entry="erase", params={})
    else:
        beyond, refused = _created(0), _created(0, code="contract Broken {")
    left, model = _judged(chain, [beyond]), _judged(chain, [refused])
    assert left["valid"] and left["failed"] == [0] and left["state"] == model["state"]
    assert left["state"]["contracts"] == chain.state["contracts"] and left["state"]["nonces"][USER.address] == 1
    assert left["state"]["balances"][USER.address] == chain_v1.FUNDS - beyond["fee"]


def test_the_sum_is_that_of_the_whole_block_and_what_a_call_takes_out_counts_in_it():
    chain, address = _chain(_weight(), held="x" * 100)
    first, second = _created(0), _created(1)
    emptied = _written(address, 0, "", pair=OTHER)
    assert _says(chain, [first]) == [] and _says(chain, [first, second]) == RULE
    wide, address = _chain(2 * _weight() - 100, held="x" * 100)
    assert _says(wide, [first, second]) == RULE
    assert _says(wide, [first, second, emptied]) == _says(wide, [emptied, first, second]) == []
    longer = _created(1, "y")
    assert _says(wide, [first, longer, emptied]) == _says(wide, [emptied, first, longer]) == RULE


def test_an_operation_that_fails_adds_nothing():
    chain, address = _chain(1, held="")
    refused = _created(0, code="contract Broken {")
    undeclared = _sent(USER, "call", 1, recipient=address, amount=0, entry="erase", params={})
    assert _says(chain, [refused, undeclared]) == [0, 1]


def test_what_the_protocol_records_itself_is_not_in_the_sum():
    """On a chain whose blocks can add one byte to its contracts: a block
    that records two keys, an account and an attestation is valid."""
    chain, _ = _chain(1)
    block = [_sent(USER, "transfer", 0, recipient=chain_v1.address("a new account"), amount=5),
             _sent(OTHER, "attest", 0, amount=0,
                   params={"schema_id": "a.b", "subject": "s", "claim": {"a": "b" * 500}})]
    assert _says(chain, block) == []


def test_the_proposer_leaves_what_finds_no_room_for_the_next_block_and_goes_on():
    """Two creations of one account that do not fit together, then a
    transfer of another: the block takes the first and the transfer, and
    the next block takes the second creation."""
    chain, _ = _chain(2 * _weight() - 1)
    first, second = _created(0), _created(1)
    payment = _sent(OTHER, "transfer", 0, recipient=USER.address, amount=1)
    rows = [Waiting.of(NETWORK, tx) for tx in (first, second, payment)]
    built = chain.build(VALIDATOR.address, 0, chain_v1.MOMENT + 1, rows)
    assert built.transactions == [first, payment] and built.evicted == [] and built.failed == []
    block = built.signed(schemas.sign_header(VALIDATOR, built.header))
    chain.append({"block": block, "certificate": chain_v1.certificate(block, [VALIDATOR])}, chain_v1.MOMENT + 20)
    assert chain.build(VALIDATOR.address, 0, chain_v1.MOMENT + 2, rows[1:2]).transactions == [second]


def test_the_proposer_takes_what_adds_more_than_the_bound_by_itself_and_it_pays():
    chain, address = _chain(10, held="")
    beyond, within = _written(address, 0, "x" * 11), _written(address, 0, "x" * 10, pair=OTHER)
    rows = [Waiting.of(NETWORK, tx) for tx in (beyond, within)]
    built = chain.build(VALIDATOR.address, 0, chain_v1.MOMENT + 1, rows)
    assert built.transactions == [beyond, within] and built.evicted == [] and built.failed == [0]


def test_calls_that_no_block_has_room_for_leave_the_queue_and_the_call_behind_them_is_in_the_next_block():
    """Eight calls of eight accounts at the head of the queue, each adding
    more than the bound by itself, then one that fits, on a chain whose
    blocks hold eight calls: the block takes the eight, which fail and pay,
    and the next one takes the ninth."""
    senders = [identities_v1.identity(40 + n) for n in range(8)]
    chain, address = _chain(10, held="", calls_per_block=8)
    for pair in senders:
        chain.state["balances"][pair.address] = chain_v1.FUNDS
        chain.state["total_supply"] += chain_v1.FUNDS
    beyond = [_written(address, 0, "x" * 11, pair=pair) for pair in senders]
    rows = [Waiting.of(NETWORK, tx) for tx in (*beyond, _written(address, 0, "x"))]
    built = chain.build(VALIDATOR.address, 0, chain_v1.MOMENT + 1, rows)
    assert built.transactions == beyond and built.failed == list(range(8)) and built.evicted == []
    block = built.signed(schemas.sign_header(VALIDATOR, built.header))
    chain.append({"block": block, "certificate": chain_v1.certificate(block, [VALIDATOR])}, chain_v1.MOMENT + 20)
    for pair, tx in zip(senders, beyond):
        assert chain.state["balances"][pair.address] == chain_v1.FUNDS - tx["fee"]
        assert chain.state["nonces"][pair.address] == 1
    after = chain.build(VALIDATOR.address, 0, chain_v1.MOMENT + 2, rows[8:])
    assert after.transactions == [rows[8].transaction(NETWORK)] and after.failed == []


@pytest.mark.parametrize("sender", [USER, VALIDATOR], ids=["another account", "the proposer itself"])
def test_what_the_proposer_does_not_take_leaves_no_trace_in_its_block(sender):
    """A first transaction, which carries its key and moves an amount: the
    working state is the same, to the byte, before it is offered and once
    it is taken back, and the key is free for the transaction that carries
    it again."""
    chain, address = _chain(10, held="x")
    building = transition.begin(NETWORK, chain.state, VALIDATOR.address)
    building.offer(_written(address, 0, "x" * 5, pair=OTHER))
    before = copy.deepcopy(building.state)
    nonce = chain.state["nonces"].get(sender.address, 0)
    carried = {} if sender.address in chain.state["keys"] else chain_v1.carried(sender)
    call = chain_v1.sent(sender, "call", nonce, recipient=address, amount=7, entry="write",
                         params={"to": "x" * 12}, **carried)
    building.state["balances"].setdefault(sender.address, chain_v1.FUNDS)
    before["balances"].setdefault(sender.address, chain_v1.FUNDS)
    known = set(building.known.texts or ())
    for _ in range(2):
        assert building.offer(call) == (transition.LEFT, RULE)
        assert building.state == before and building.transactions[1:] == [] and building.failed == []
        assert set(building.known.texts or ()) - known <= {entry["public_key"] for entries in before["keys"].values()
                                                           for entry in entries}
    payment = chain_v1.sent(sender, "transfer", nonce, recipient=OTHER.address, amount=1, **carried)
    assert building.offer(payment) == (transition.TAKEN, None)
    assert building.offer(_written(address, 1, "x" * 11, pair=OTHER)) == (transition.TAKEN, None)
    assert building.offer(_written(address, 2, "x" * 12, pair=OTHER)) == (transition.LEFT, RULE)


def test_the_interpreter_of_the_vectors_keeps_no_answer_of_an_execution_taken_back():
    """A call that the block takes, one that it takes back, then a transfer
    that takes the position of the second: what the interpreter keeps, in
    the form the vectors carry it in, is what it said of the transactions of
    the block. The same call taken by the block after it is kept whole."""
    chain, address = _chain(150, held="x" * 100)
    language = transition.Interpreter()
    building = transition.begin(NETWORK, chain.state, VALIDATOR.address, language, parent_hash=chain.head_hash)
    first, second = _written(address, 0, "y" * 130), _written(address, 1, "z" * 260)
    assert building.offer(first) == (transition.TAKEN, None) and list(language.language) == ["0"]
    said = copy.deepcopy(language.language)
    assert building.offer(second) == (transition.LEFT, RULE)
    assert language.language == said
    assert building.offer(_sent(USER, "transfer", 1, recipient=OTHER.address, amount=1)) == (transition.TAKEN, None)
    done = building.finish()
    assert [tx["kind"] for tx in done["transactions"]] == ["call", "transfer"] and language.language == said
    judged = transition.Interpreter()
    again = _judged(chain, done["transactions"], judged)
    assert again["valid"] and again["state"] == done["state"] and judged.language == said


def test_the_proposer_runs_no_more_executions_than_a_block_holds(monkeypatch):
    """A call that fills the bound, then ten that fit by themselves and
    find no room left, on a chain whose blocks hold four calls: the
    proposer runs four, and leaves the others unrun."""
    chain, address = _chain(10, held="", calls_per_block=4)
    ran: list = []
    original = skald.interpret_call
    monkeypatch.setattr(skald, "interpret_call", lambda *given, **named: (ran.append(1), original(*given, **named))[1])
    building = transition.begin(NETWORK, chain.state, VALIDATOR.address, parent_hash=chain.head_hash)
    first = _written(address, 0, "x" * 10, pair=OTHER)
    assert building.offer(first) == (transition.TAKEN, None)
    more = [building.offer(_written(address, 0, "x" * (11 + n % 9))) for n in range(10)]
    assert more == [(transition.LEFT, RULE)] * 3 + [(transition.LEFT, "too_many_executions")] * 7
    assert len(ran) == 4 and building.finish()["transactions"] == [first]


def test_only_the_contracts_a_block_changes_are_weighed(monkeypatch):
    """Two hundred contracts, and a block that calls one of them twice and
    another once, and has a call that fails: the two are weighed before
    and after, the first one once more after its second call."""
    chain, address = _chain(1_000, held="")
    others = [chain_v1.address(f"note {n}") for n in range(200)]
    chain.state["contracts"].update({other: {"code": NOTE, "storage": {"text": ""}} for other in others})
    weighed: list = []
    original = transition._weight
    monkeypatch.setattr(transition, "_weight", lambda entry: (weighed.append(1), original(entry))[1])
    calls = [_written(address, 0, "a"), _written(others[7], 1, "b"), _written(address, 2, "cc"),
             _sent(USER, "call", 3, recipient=others[8], amount=0, entry="erase", params={})]
    assert _says(chain, calls) == [3] and len(weighed) == 5


def test_blocks_drawn_at_random_get_the_answer_of_the_reference_and_a_built_block_is_valid():
    """Three hundred blocks of creations and calls that write texts of any
    length, on a chain that adds 150 bytes a block at most: the module and
    the reference give the same state or the same rule, and the block that
    the proposer makes of the same transactions is one `apply` accepts."""
    rng, seen = random.Random(20261229), dict.fromkeys(("valid", RULE, "taken", "left", "failed"), 0)
    for _ in range(300):
        chain, address = _chain(150, held="x" * rng.randrange(120))
        sent = []
        for nonce in range(rng.randrange(1, 5)):
            text = rng.choice(["x", "\n", "\u00e9"]) * rng.randrange(110)
            sent.append(_created(nonce, text[:20]) if rng.random() < 0.5 else _written(address, nonce, text))
        mine = _judged(chain, sent)
        header = {"level": 1, "proposer": VALIDATOR.address, "parent_hash": chain.head_hash}
        assert mine == sch.transition(NETWORK, chain.state, {"header": header, "transactions": sent},
                                      transition.Interpreter())
        seen["valid" if mine["valid"] else mine["rule"]] += 1
        building = transition.begin(NETWORK, chain.state, VALIDATOR.address, parent_hash=chain.head_hash)
        for tx in sent:
            seen[building.offer(tx)[0]] += 1
        done = building.finish()
        built = _judged(chain, done["transactions"])
        assert (built["valid"], built["state"], built["failed"]) == (True, done["state"], done["failed"])
        seen["failed"] += len(done["failed"])
    assert min(seen.values()) >= 20, seen


def test_the_bytes_the_program_gives_a_block_hold_the_longest_code_with_its_storage_and_its_first_call():
    """The code of an example of the repository, repeated as a comment up
    to 65,536 bytes: its line breaks and its quotes weigh what they weigh in
    a contract that is written so. A block takes its creation, with a text of
    4,000 characters, and a first call that writes 4,096. A code of the same
    length of which a character in three is a line break, which the canonical
    JSON writes in two bytes, does not fit: its creation fails, and has
    paid."""
    example = (ROOT / "kern" / "skald" / "examples" / "sto-real-estate.skald").read_text(encoding="utf-8")
    note = "\n".join("// " + line for line in example.splitlines())
    text = (NOTE + "\n" + (note + "\n") * 6).encode("utf-8")[:65_536].decode("utf-8", errors="ignore")
    code = text + "/" * (65_536 - len(text.encode("utf-8")))
    broken = (NOTE + "//\n" * ((65_536 - len(NOTE)) // 3)).ljust(65_536)
    assert len(code.encode("utf-8")) == len(broken.encode("utf-8")) == schemas.LIMITS["code_bytes"] == 65_536
    assert (DEVNET_CONSTANTS["contract_bytes_per_block"] == genesis_v1.DEFAULTS["contract_bytes_per_block"]
            == MOST_CONTRACT_BYTES_PER_BLOCK)
    chain, _ = _chain(MOST_CONTRACT_BYTES_PER_BLOCK, creations_per_block=DEVNET_CONSTANTS["creations_per_block"],
                      calls_per_block=DEVNET_CONSTANTS["calls_per_block"])
    created = _created(0, "a" * 4_000, code)
    address = keys.contract_address(NETWORK, schemas.transaction_id(NETWORK, created))
    assert _says(chain, [created, _written(address, 1, "a" * 4_096)]) == []
    assert _weight("a" * 4_096, code) <= MOST_CONTRACT_BYTES_PER_BLOCK < _weight("", broken)
    assert _says(chain, [_created(0, "", broken)]) == [0]
    assert _says(_chain(2 * MOST_CONTRACT_BYTES_PER_BLOCK)[0], [_created(0, "", broken)]) == []    # its size alone
