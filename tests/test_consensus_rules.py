# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What the consensus asks of a state of structure version 1.

kern.transition holds, beside what a block does to a state, what the
consensus checks on the state before a block: the draw that names the
proposer of a round (docs/hybrid-signatures.md, section 4.1), the header
of a block (docs/api-stability.md, section 9.7), a propose message, a
vote and a certificate (section 9.6), and the certificate a node keeps.
The vectors whose signatures are real hold a verdict of each of them
(tests/vectors/kern/signed.json, which tests/test_signed_vectors.py and
the Go program read), and the reference of the profile has the number of
the draw and nothing after it. What holds these functions here, beside
those vectors:

- the number of the draw: the four vectors of
  tests/vectors/kern/profile.json, and the reference of the profile on
  1,000 inputs drawn with a fixed seed;
- the choice of the validator: an oracle written in this file, a sum, a
  modulo and running totals, on 2,000 snapshots of 1 to 1,024 validators
  drawn with a fixed seed, and cases written by hand;
- the quorum at its edge, at the edge of 64 bits too, and against a
  fraction on 2,000 snapshots; the certificate a node keeps, on 2,000
  sets of signers;
- real keys (tests/identities_v1.py, tests/chain_v1.py): a header, a
  propose message, a vote and a certificate that are valid, and each of
  them one change away, with the rule that change breaks; either
  component of a signature broken, one component alone, another purpose,
  another network, another signer (note, section 10, points 3 to 5);
- the key of a level, around a rotation of a validator;
- the weights of a level: a small chain whose epoch ends, and a slash;
- the text of the module: what each function is given, that no argument
  turns a verification off, that nothing is divided, and the sentences
  it quotes.

Signatures are drawn at random: nothing here compares a hash of a block
that holds a transaction, or the proposer drawn after one, with a
constant.

The node uses the module (tests/test_crypto_inventory.py).
"""

from __future__ import annotations

import ast
import bisect
import copy
import inspect
import itertools
import json
import random
import sys
import types
from fractions import Fraction
from pathlib import Path

import pytest
from nacl.signing import SigningKey

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
import profile_reference as ref
from kern import keys, schemas, state, transition

ROOT = Path(__file__).resolve().parent.parent
NOTE = json.loads(ref.VECTORS.read_text(encoding="utf-8"))
NETWORK = identities_v1.NETWORK
OTHER = bytes(range(0xC0, 0xE0))                # another network
INT_MAX = 2**63 - 1
ROUND_MAX = 2**32 - 1

# The addresses of the snapshots built here: 1,024 addresses of the network that nobody holds a key for.
VALIDATORS = [chain_v1.address(f"validator {number}") for number in range(1024)]
PARENT = bytes.fromhex(NOTE["proposer"][0]["parent_hash"])      # a hash of a parent block: the one of the note


class Read(dict):
    """A state that remembers which of its members are read."""

    def __init__(self, members: dict) -> None:
        super().__init__(members)
        self.read: list[str] = []

    def __getitem__(self, name: str):
        self.read.append(name)
        return super().__getitem__(name)


def _same(value):
    """A copy of a value, to see afterwards that a function changed nothing of what it was given."""
    return copy.deepcopy(value)


def _snapshot(weights) -> list:
    """A list of these weights, in this order: a `consensus_set`, or the `draw_weights` of a draw."""
    return [{"address": VALIDATORS[position], "stake": weight} for position, weight in enumerate(weights)]


def _named(weights: list, number: int) -> str:
    """The oracle of the choice (note, section 4.1): the number modulo the
    sum of the weights, then the first validator whose running total is
    above it."""
    totals = list(itertools.accumulate(entry["stake"] for entry in weights))
    return weights[bisect.bisect_right(totals, number % totals[-1])]["address"]


# ---------------------------------------------------------------------------
# The number of the draw (note, section 4.1)
# ---------------------------------------------------------------------------

def test_the_number_of_the_draw_is_the_one_of_the_vectors_of_the_note():
    """The first 8 bytes of H("kern.proposer", parent hash || round on 4
    bytes), read as a number."""
    assert NETWORK.hex() == NOTE["network_id"]
    assert [entry["round"] for entry in NOTE["proposer"]] == [0, 1, 258, ROUND_MAX]
    for entry in NOTE["proposer"]:
        parent, round_ = bytes.fromhex(entry["parent_hash"]), entry["round"]
        drawn = transition.proposer_draw(NETWORK, parent, round_)
        assert str(drawn) == entry["draw"], entry["round"]
        assert drawn == int.from_bytes(keys.H("kern.proposer", NETWORK, bytes.fromhex(entry["data"]))[:8], "big")
        assert drawn == ref.proposer_draw(NETWORK, parent, round_)
        # The network is in every hash: the same parent and the same round draw another number elsewhere.
        assert transition.proposer_draw(OTHER, parent, round_) == ref.proposer_draw(OTHER, parent, round_) != drawn


def test_the_number_of_the_draw_is_the_one_of_the_reference_on_inputs_drawn_at_random():
    rng = random.Random(20261223)
    rounds = [0, 1, 255, 256, 2**31 - 1, 2**31, ROUND_MAX - 1, ROUND_MAX]
    drawn = set()
    for count in range(1000):
        network, parent = rng.randbytes(32), rng.randbytes(48)
        round_ = rounds[count] if count < len(rounds) else rng.randrange(2**32)
        number = transition.proposer_draw(network, parent, round_)
        assert number == ref.proposer_draw(network, parent, round_), (network.hex(), parent.hex(), round_)
        assert isinstance(number, int) and 0 <= number < 2**64
        drawn.add(number)
        # One bit of the parent, or the next round, and the number is another one.
        other = bytes([parent[0] ^ 1]) + parent[1:]
        assert transition.proposer_draw(network, other, round_) == ref.proposer_draw(network, other, round_) != number
        if round_ < ROUND_MAX:
            assert transition.proposer_draw(network, parent, round_ + 1) != number
    assert len(drawn) == 1000 and max(drawn) > 2**63 > min(drawn)       # 64 bits: more than a signed number holds


def test_the_draw_refuses_what_is_no_hash_and_no_round():
    """A hash is its 48 bytes, never its hexadecimal text, and a round is
    written on 4 bytes."""
    assert transition.proposer_draw(NETWORK, PARENT, 0) == int(NOTE["proposer"][0]["draw"])
    refused = [(NETWORK, PARENT[:47], 0), (NETWORK, PARENT + b"\x00", 0), (NETWORK, b"", 0),
               (NETWORK, PARENT.hex(), 0), (NETWORK, bytearray(PARENT), 0), (NETWORK, None, 0),
               (NETWORK, PARENT, -1), (NETWORK, PARENT, ROUND_MAX + 1), (NETWORK, PARENT, 2**64),
               (NETWORK[:31], PARENT, 0), (NETWORK + b"\x00", PARENT, 0), (NETWORK.hex(), PARENT, 0)]
    for network, parent, round_ in refused:
        with pytest.raises(ValueError):
            transition.proposer_draw(network, parent, round_)
        # The choice of the validator refuses the same.
        with pytest.raises(ValueError):
            transition.proposer(network, {"draw_weights": _snapshot([1, 2, 3])}, parent, round_)
    # The reference refuses the lengths and the rounds that the module refuses.
    for network, parent, round_ in refused[:3] + refused[6:9]:
        with pytest.raises(ValueError):
            ref.proposer_draw(network, parent, round_)


# ---------------------------------------------------------------------------
# The choice of the validator (note, section 4.1)
# ---------------------------------------------------------------------------

def test_the_draw_names_the_validator_of_the_oracle_on_snapshots_drawn_at_random():
    """2,000 snapshots of 1 to 1,024 validators: the number is taken modulo
    the total of the weights, and the validator named is the first one, in
    the order of the list, whose running total is above it."""
    rng = random.Random(20261224)
    sizes = [1, 1024, 2, 3, 1023]
    seen = {"sizes": set(), "first": 0, "last": 0, "between": 0, "on a running total": 0}
    for count in range(2000):
        size = sizes[count] if count < len(sizes) else rng.randint(1, 8 if count % 8 < 4 else 1024)
        how = ("ones", "small", "wide", "large")[count % 4]
        if how == "ones":
            weights = [1] * size
        elif how == "small":
            weights = [rng.randint(1, 5) for _ in range(size)]
        elif how == "wide":
            weights = [rng.choice((1, 10**6, 10**12, rng.randint(1, 10**15))) for _ in range(size)]
        else:                                               # weights that add up to 2^63 - 1 at most, as in a state
            weights = [rng.randint(INT_MAX // size // 2, INT_MAX // size) for _ in range(size)]
        snapshot = _snapshot(weights)
        parent, round_ = rng.randbytes(48), rng.choice((0, 1, rng.randrange(2**32)))
        number = ref.proposer_draw(NETWORK, parent, round_)
        given = Read({"draw_weights": snapshot})
        before = [dict(entry) for entry in snapshot]
        named = transition.proposer(NETWORK, given, parent, round_)
        assert named == _named(snapshot, number), (count, size, how)
        assert snapshot == before and set(given.read) == {"draw_weights"}
        seen["sizes"].add(size)
        position = VALIDATORS.index(named)
        seen["first" if position == 0 else "last" if position == size - 1 else "between"] += 1
        seen["on a running total"] += number % sum(weights) in set(itertools.accumulate(weights))
    # Every place of a list was named, and a number fell on a running total often enough for a comparison
    # that is off by one to be seen.
    assert {1, 2, 3, 1023, 1024} <= seen["sizes"] and len(seen["sizes"]) > 500
    assert min(seen["first"], seen["last"], seen["between"]) > 20 and seen["on a running total"] > 400, seen


def _number(total: int, low: int, high: int) -> tuple[int, int]:
    """The first round whose draw on PARENT, modulo a total, falls from
    `low` to `high`: that round and that number."""
    for round_ in range(1000):
        number = ref.proposer_draw(NETWORK, PARENT, round_) % total
        if low <= number <= high:
            return round_, number
    raise AssertionError("no round in a thousand")


def test_the_draw_names_the_first_validator_whose_running_total_is_above_the_number():
    def named(weights: list, round_: int) -> int:
        """The place, in a snapshot of these weights, of the validator the draw of a round names."""
        snapshot = _snapshot(weights)
        answer = transition.proposer(NETWORK, {"draw_weights": snapshot}, PARENT, round_)
        assert answer == _named(snapshot, ref.proposer_draw(NETWORK, PARENT, round_))
        return VALIDATORS.index(answer)

    # One validator is always named, whatever it weighs.
    for weight in (1, 2, 1000, INT_MAX):
        assert {named([weight], round_) for round_ in (0, 1, 258, ROUND_MAX)} == {0}
    for total in (1000, INT_MAX):
        round_, number = _number(total, 2, total - 3)
        # A number that falls exactly on a running total names the validator after it: the total must be
        # above the number, not equal to it.
        assert named([number, 1, total - number - 1], round_) == 1
        assert named([number + 1, 1, total - number - 2], round_) == 0
        assert named([number - 1, 1, total - number], round_) == 2
        assert named([number - 1, 2, total - number - 1], round_) == 1
        assert named([number, total - number], round_) == 1
        assert named([number + 1, total - number - 1], round_) == 0
    # What is left of the number is 0 when the total is the number drawn: the first validator is named,
    # whatever it weighs. And with a total one above the number drawn, the last one is.
    drawn = ref.proposer_draw(NETWORK, PARENT, 0)
    assert named([1, drawn - 1], 0) == 0 and named([drawn - 1, 1], 0) == 0
    assert named([drawn, 1], 0) == 1 and named([1, 1, drawn - 1], 0) == 2
    # The order of the list is the order of the draw: the same validators with the same weights, in two
    # orders, are two snapshots, and the draw names two validators.
    one, two = VALIDATORS[0], VALIDATORS[1]
    for round_ in range(8):
        there = transition.proposer(NETWORK, {"draw_weights": [{"address": one, "stake": 1},
                                                                {"address": two, "stake": 1}]}, PARENT, round_)
        back = transition.proposer(NETWORK, {"draw_weights": [{"address": two, "stake": 1},
                                                               {"address": one, "stake": 1}]}, PARENT, round_)
        assert {there, back} == {one, two}
    # And the chance of a validator is its share of the weights: over the rounds of one parent, a validator
    # of nine tenths of the total is named about nine times in ten.
    heavy = sum(named([1, 9], round_) for round_ in range(400))
    assert 330 <= heavy <= 390


def test_the_draw_has_no_fallback_for_what_is_no_state():
    """A state has from 1 to 1,024 validators, each with a weight of 1 at
    least (section 9.12): the total of the weights is never zero. A list
    whose weights add up to nothing is no snapshot of a state, and names
    nobody: it is refused."""
    for weights in ([], [0], [0, 0, 0], [-5], [2, -2], [-3, 1, 1]):
        with pytest.raises(ValueError):
            transition.proposer(NETWORK, {"draw_weights": _snapshot(weights)}, PARENT, 0)
    # Refused for itself, whatever the round: no validator is ever named by its place in the list.
    for round_ in range(8):
        with pytest.raises(ValueError):
            transition.proposer(NETWORK, {"draw_weights": _snapshot([0, 0, 0])}, PARENT, round_)


# ---------------------------------------------------------------------------
# The quorum (section 9.6)
# ---------------------------------------------------------------------------

def _signed_64(number: int) -> int:
    """A number folded on 64 bits and read with a sign, as a client that counts in such integers reads it."""
    return (number + 2**63) % 2**64 - 2**63


def _holds(weights: list, signing: list) -> bool:
    """Whether the validators at these places of a snapshot of these weights hold the quorum."""
    return transition.two_thirds({"consensus_set": _snapshot(weights)}, [VALIDATORS[place] for place in signing])


def test_a_quorum_is_more_than_two_thirds_of_the_weights():
    """Section 9.6: the validators that signed hold more than two thirds
    of the stake. Two thirds exactly are not more than two thirds."""
    # Two validators of three of the same weight hold two thirds, and no more; three of four hold more.
    assert not _holds([1, 1, 1], [0, 1]) and _holds([1, 1, 1], [0, 1, 2])
    assert _holds([1, 1, 1, 1], [0, 1, 2]) and not _holds([1, 1, 1, 1], [0, 1])
    # A validator of 6 among 9 holds two thirds alone, and no more; one of 7 among 10 holds more.
    assert not _holds([1, 1, 1, 6], [3]) and _holds([1, 1, 1, 7], [3])
    assert _holds([1, 1, 1, 6], [3, 0]) and not _holds([1, 1, 1, 6], [0, 1, 2]) and not _holds([1, 1, 1, 7], [0, 1, 2])
    # One validator holds everything, and nobody holds nothing.
    assert _holds([5], [0]) and _holds([INT_MAX], [0]) and not _holds([5], []) and not _holds([1, 1, 1], [])
    # An address is counted once, however often it is given, and in any order.
    assert not _holds([1, 1, 1], [0, 1, 1, 0, 1, 0]) and _holds([1, 1, 1, 1], [2, 0, 2, 1, 0])
    assert _holds([3, 1, 1], [0, 1]) == _holds([3, 1, 1], [1, 0]) is True
    # Nothing is divided, so nothing is rounded: weights that a number with a point cannot tell apart.
    large = 2**61
    assert not _holds([large, large, large], [0, 1]) and _holds([large + 1, large, large], [0, 1])
    assert not _holds([large, large, large + 1], [0, 1]) and not _holds([large, large, large + 2], [0, 1])
    assert _holds([large, large + 1, large + 1], [1, 2]) and not _holds([large + 3, large, large], [1, 2])
    # At the edge of 64 bits, where the total of a state can be (section 9.12): the two products pass 2^64,
    # and a client that folds them on 64 bits gets both of these wrong. One validator that holds the whole
    # of 2^63 - 1 holds the quorum, which a count folded without a sign denies; a validator of 1 among
    # 2^63 - 1 does not, which a count folded with a sign grants.
    assert _holds([INT_MAX], [0]) and not _holds([1, INT_MAX - 1], [0]) and _holds([1, INT_MAX - 1], [1])
    assert (3 * INT_MAX) % 2**64 < (2 * INT_MAX) % 2**64                      # unsigned: 3 * held is not above
    assert 3 * 1 > _signed_64(2 * INT_MAX) == -2                             # signed: 2 * total went below zero
    # What is given is read once, whatever kind of collection it is.
    snapshot = _snapshot([1, 1, 1, 1])
    three = VALIDATORS[:3]
    for given in (three, tuple(three), set(three), frozenset(three), dict.fromkeys(three, "a signature"),
                  iter(three), (address for address in three)):
        assert transition.two_thirds({"consensus_set": snapshot}, given) is True


def test_a_quorum_is_counted_on_the_snapshot_of_the_state():
    """The weights are those of `consensus_set`, which is all that is
    read of the state. 2,000 snapshots drawn with a fixed seed, against
    the two thirds written as a fraction."""
    rng = random.Random(20261225)
    held, close = 0, 0
    for count in range(2000):
        size = rng.randint(1, 12 if count % 2 else 1024)
        weights = [rng.choice((1, 1, 2, 3, rng.randint(1, 10**12))) for _ in range(size)]
        snapshot, total = _snapshot(weights), sum(weights)
        signing = [place for place in range(size) if rng.random() < rng.choice((0.5, 0.67, 0.8))]
        rng.shuffle(signing)
        given = Read({"consensus_set": snapshot})
        before = [dict(entry) for entry in snapshot]
        answer = transition.two_thirds(given, [VALIDATORS[place] for place in signing])
        signed = sum(weights[place] for place in signing)
        assert answer is (Fraction(signed, total) > Fraction(2, 3)), (count, weights, signing)
        assert snapshot == before and set(given.read) == {"consensus_set"}
        # What the quorum is counted from: the weight these validators hold together, and the total.
        assert transition.weight_held(given, [VALIDATORS[place] for place in signing]) == (signed, total)
        held += answer
        close += abs(3 * signed - 2 * total) <= 3
    assert 400 < held < 1600 and close > 20, (held, close)


def test_the_weight_a_set_of_validators_holds_is_counted_once_for_each():
    """What the thresholds of the consensus read: the weight a set of
    addresses holds, each one counted once, and the total of the weights
    of the snapshot. The quorum of a certificate is written on the two."""
    snapshot = _snapshot([5, 7, 11, 13])
    value = {"consensus_set": snapshot}
    assert transition.weight_held(value, []) == (0, 36) and transition.weight_held(value, VALIDATORS[:4]) == (36, 36)
    assert transition.weight_held(value, [VALIDATORS[2]]) == (11, 36)
    assert transition.weight_held(value, [VALIDATORS[3], VALIDATORS[0]]) == (18, 36)
    # An address that is given twice is counted once.
    twice = [VALIDATORS[1], VALIDATORS[2], VALIDATORS[1], VALIDATORS[1], VALIDATORS[2]]
    assert transition.weight_held(value, twice) == (18, 36) == transition.weight_held(value, set(twice))
    assert transition.two_thirds(value, twice) is False
    each_time = sum(entry["stake"] for address in twice for entry in snapshot if entry["address"] == address)
    assert each_time == 43 and 3 * each_time > 2 * 36       # counted each time, they would hold it
    assert transition.two_thirds(value, VALIDATORS[1:4]) is True                # 31 of 36
    # Whole numbers, as wide as they need to be: a total of 2^63 - 1, which a state can hold.
    wide = {"consensus_set": _snapshot([INT_MAX - 2, 1, 1])}
    held, total = transition.weight_held(wide, [VALIDATORS[0], VALIDATORS[2]])
    assert (held, total) == (INT_MAX - 1, INT_MAX) and type(held) is int and type(total) is int
    assert 3 * held > 2**64 and transition.two_thirds(wide, [VALIDATORS[0]]) is True
    assert snapshot == _snapshot([5, 7, 11, 13])


def test_a_quorum_of_addresses_that_are_not_validators_is_refused():
    snapshot = _snapshot([1, 1, 1, 1])
    for given in ([VALIDATORS[4]], VALIDATORS[:5], [VALIDATORS[0], "kn1"], [None], [VALIDATORS[1023]]):
        with pytest.raises(ValueError):
            transition.two_thirds({"consensus_set": snapshot}, given)
        with pytest.raises(ValueError):
            transition.weight_held({"consensus_set": snapshot}, given)
    # Even next to a quorum: an address outside the snapshot is not left out, it is refused.
    assert transition.two_thirds({"consensus_set": snapshot}, VALIDATORS[:4]) is True
    with pytest.raises(ValueError):
        transition.two_thirds({"consensus_set": snapshot}, VALIDATORS[:4] + [VALIDATORS[7]])


# ---------------------------------------------------------------------------
# Real keys: a small network
# ---------------------------------------------------------------------------

STAKE = 1_000_000                               # the weight of each validator of the small network
FUNDS = 10**9                                   # what each of its accounts holds at first
CUT = keys.SIGNATURE_MIN_BYTES - 8              # the ML-DSA part of a signature: its first 3,309 bytes
LEAST_ECDSA = bytes.fromhex("3006020101020101")     # the shortest ECDSA part a frame holds: r and s of one byte


def _entry(value: dict) -> bytes:
    """The entry of the draw of the level after a state, written out a second time (section 9.6): the seed of the
    epoch the state holds, its last 8 bytes XORed with that level on 8 bytes, most significant byte first."""
    seed, level = bytes.fromhex(value["draw_seed"]), value["level"] + 1
    return seed[:40] + (int.from_bytes(seed[40:], "big") ^ level).to_bytes(8, "big")


def _drawn(value: dict, parent: dict, round_: int = 0) -> str:
    """The validator the oracle names for a round of the level after a state, on the seed of its epoch. The
    header of the block that left the state, `parent`, is not read: the draw reads the state alone."""
    return _named(value["draw_weights"], ref.proposer_draw(NETWORK, _entry(value), round_))


def _led(value: dict, block: dict) -> dict:
    """The state a block leads to, by `apply`: every signature of its transactions verifies."""
    answer = transition.apply(NETWORK, value, block)
    assert answer["valid"] and answer["failed"] == [], answer
    return answer["state"]


@pytest.fixture(scope="module")
def world():
    """A small network with real keys, built once for the tests of this
    file: four validators of the same weight and an account that is no
    validator. Three blocks, each proposed by the validator the oracle
    names, valid for `apply`:

    - level 1 holds the first transaction of the account, which records
      its keys;
    - level 2 holds a `rotate_key` of its own proposer: its new key is
      current from level 3;
    - level 3 is proposed by that validator again, at the first round at
      which the draw names it, and signed with the key it brought.

    Nothing here asks the functions that are tested."""
    numbers = range(4)
    pairs = [identities_v1.identity(number) for number in numbers]
    outsider, newer = identities_v1.identity(4), identities_v1.identity(5)
    by_address = {pair.address: pair for pair in pairs}
    first = chain_v1.first_state([(pair, STAKE) for pair in pairs],
                                 {holder.address: FUNDS for holder in (*pairs, outsider)})
    genesis = chain_v1.genesis(first)
    zero = state.first_header(genesis)
    state.check("genesis", genesis, NETWORK)
    opening = chain_v1.sent(outsider, "transfer", 0, recipient=pairs[0].address, amount=5,
                            **chain_v1.carried(outsider))
    one = chain_v1.block(first, zero, by_address[_drawn(first, zero)], [opening])
    after_one = _led(first, one)
    rotating = by_address[_drawn(after_one, one["header"])]
    two = chain_v1.block(after_one, one["header"], rotating, [chain_v1.rotation(rotating, 0, newer)])
    after_two = _led(after_one, two)
    again = next(round_ for round_ in range(1000) if _drawn(after_two, two["header"], round_) == rotating.address)
    three = chain_v1.block(after_two, two["header"], rotating, [], again, signer=newer)
    after_three = _led(after_two, three)
    for value in (after_one, after_two, after_three):
        state.check("state", value, NETWORK)
    assert [entry["from"] for entry in after_two["keys"][rotating.address]] == [0, 3]
    return types.SimpleNamespace(
        pairs=pairs, number={pair.address: number for number, pair in zip(numbers, pairs)}, by_address=by_address,
        outsider=outsider, newer=newer, rotating=rotating, others=[pair for pair in pairs if pair is not rotating],
        states=[first, after_one, after_two, after_three],
        headers=[zero, one["header"], two["header"], three["header"]], blocks=[None, one, two, three],
        hashes=[schemas.block_hash(NETWORK, header).hex() for header in (
            zero, one["header"], two["header"], three["header"])], again=again)


def _elsewhere(pair: keys.Keypair, message: bytes, purpose: str) -> bytes:
    """The signature the key of an identity makes of a message for a
    purpose on another network: the same key and the same bytes, in the
    context of that network. An identity signs for its own network alone,
    so the mechanism under it is asked, as the tests of the profile ask it."""
    return pair._key.sign(message, keys.signing_context(purpose, OTHER))


def _forgeries(number: int, message: bytes, purpose: str, other: bytes) -> dict[str, str]:
    """What stands in the place of a signature and is not the signature of
    `message` by the identity of a number for `purpose` on this network,
    each with what it is. Every one is the text of a signature, as a
    schema reads it: only a verification refuses it.

    The first six are the families of the note (section 10, points 3 and
    4): either component broken, and one component alone. A frame holds
    an ML-DSA part and an ECDSA part, so a signature of one component, or
    of Ed25519, is written here into the place of one part."""
    pair = identities_v1.identity(number)
    good, again = pair.sign(message, purpose), pair.sign(other, purpose)
    alone = SigningKey(keys.contract_key(identities_v1.seed(number), NETWORK)).sign(message).signature
    made = {
        "the ML-DSA part of its signature of other bytes": again[:CUT] + good[CUT:],
        "the ECDSA part of its signature of other bytes": good[:CUT] + again[CUT:],
        "one bit of the ML-DSA part turned over": bytes([good[0] ^ 1]) + good[1:],
        "one bit of the ECDSA part turned over": good[:-1] + bytes([good[-1] ^ 1]),
        "the ECDSA part alone": bytes(CUT) + good[CUT:],
        "the ML-DSA part alone": good[:CUT] + LEAST_ECDSA,
        "an Ed25519 signature of the same bytes": alone + bytes(CUT - len(alone)) + LEAST_ECDSA,
        "its signature of other bytes": again,
        "its signature for another network": _elsewhere(pair, message, purpose),
    }
    for another in keys.HYBRID_PURPOSES:
        if another != purpose:
            made[f"its signature for {another}"] = pair.sign(message, another)
    assert keys.verify(pair.public_key, message, good, purpose, NETWORK) and len(made) == 15
    for why, signature in made.items():
        assert not keys.verify(pair.public_key, message, signature, purpose, NETWORK), why
    assert keys.verify(pair.public_key, message, made["its signature for another network"], purpose, OTHER)
    return {why: keys.signature_text(signature) for why, signature in made.items()}


def _verifications(monkeypatch) -> list:
    """Counts the signatures that are verified from here on: one entry for each."""
    counted: list = []
    real = keys.verify
    monkeypatch.setattr(keys, "verify", lambda *given: counted.append(given[3]) or real(*given))
    return counted


# ---------------------------------------------------------------------------
# A vote (section 9.6)
# ---------------------------------------------------------------------------

def test_a_vote_is_judged_on_the_state_before_its_block(world, monkeypatch):
    """Section 9.6: the signer is a validator of the level, and its
    signature verifies with the key of its address at that level, in the
    context of the kind of the vote. The level is the one after the state:
    a vote is judged on the state the parent of its block left."""
    first, after_one = world.states[0], world.states[1]
    before = _same((first, after_one))
    for kind in ("preendorse", "endorse"):
        for pair in world.pairs:
            for round_ in (0, 3, ROUND_MAX):
                vote = chain_v1.vote(pair, kind, 1, round_, world.hashes[1])
                schemas.check("vote", vote, NETWORK)
                assert transition.vote_rule(NETWORK, first, vote) is None, (kind, round_)
                assert transition.vote_rule(OTHER, first, vote) == "wrong_message_signature"
    # Which block a vote is for is not judged here: a vote for a block nobody proposed is a vote.
    assert transition.vote_rule(NETWORK, first, chain_v1.vote(world.pairs[2], "endorse", 1, 0, "5a" * 48)) is None
    # A vote of another level than the next one is not a vote of this level: the level before, the level
    # of the state itself, the one after the next, the last level there is.
    counted = _verifications(monkeypatch)
    for value, level in ((first, 0), (first, 2), (first, INT_MAX), (after_one, 0), (after_one, 1), (after_one, 3)):
        for kind in ("preendorse", "endorse"):
            vote = chain_v1.vote(world.pairs[0], kind, level, 0, world.hashes[1])
            assert transition.vote_rule(NETWORK, value, vote) == "not_this_level", (level, kind)
    assert transition.vote_rule(NETWORK, after_one, chain_v1.vote(world.pairs[0], "endorse", 2, 0, world.hashes[2])) \
        is None
    assert counted == ["kern.endorse"]                      # no signature is verified for a vote of another level
    assert (first, after_one) == before


def test_the_signer_of_a_vote_is_judged_whatever_the_level_of_the_vote(world, monkeypatch):
    """What `vote_rule` asks once the level is the next one: the signer is
    a validator, and its signature verifies with the key the registry of
    the state holds for the level of the vote. Asked alone, it looks at no
    level: the answer is that of the registry it is given."""
    first, before_two, before_three = world.states[0], world.states[1], world.states[2]
    kept = _same((first, before_two, before_three))
    # For a vote of the level after the state, the two say the same.
    for pair in world.pairs:
        vote = chain_v1.vote(pair, "endorse", 1, 0, world.hashes[1])
        assert transition.vote_signer_rule(NETWORK, first, vote) is None is transition.vote_rule(NETWORK, first, vote)
        swapped = {**vote, "validator": world.pairs[(world.number[pair.address] + 1) % 4].address}
        assert transition.vote_signer_rule(NETWORK, first, swapped) == "wrong_message_signature" == \
            transition.vote_rule(NETWORK, first, swapped)
    theirs = chain_v1.vote(world.outsider, "endorse", 2, 0, world.hashes[2])
    assert transition.vote_signer_rule(NETWORK, before_two, theirs) == "signer_not_a_validator" == \
        transition.vote_rule(NETWORK, before_two, theirs)
    # For a vote of another level, `vote_rule` says so and looks no further; the signer is still judged
    # here, with the key this registry holds for that level.
    for level in (0, 1, 2, 5, INT_MAX):
        vote = chain_v1.vote(world.others[0], "preendorse", level, 0, world.hashes[1])
        given = Read(first)
        assert transition.vote_signer_rule(NETWORK, given, vote) is None, level
        # The level of the state is not read; the record of an emergency is, for a validator that has declared,
        # and the status of the schemes, for the one that signs (section 9.14).
        assert set(given.read) == {"consensus_set", "keys", "emergency", "schemes"}
        assert transition.vote_rule(NETWORK, first, vote) == (None if level == 1 else "not_this_level")
        assert transition.vote_signer_rule(NETWORK, first, {**vote, "round": 1}) == "wrong_message_signature"
        stranger = chain_v1.vote(world.outsider, "preendorse", level, 0, world.hashes[1])
        assert transition.vote_signer_rule(NETWORK, first, stranger) == "signer_not_a_validator"
    # A registry knows the keys it holds. On the state before the block of the rotation, a vote of level 3
    # of the validator that rotates in that block verifies with the key it replaces, the only one this
    # registry has for it; on the state that block left, with the key it brought.
    rotating, newer = world.rotating, world.newer
    old = chain_v1.vote(rotating, "endorse", 3, 0, world.hashes[3])
    new = chain_v1.vote(rotating, "endorse", 3, 0, world.hashes[3], signer=newer)
    assert transition.vote_signer_rule(NETWORK, before_two, old) is None
    assert transition.vote_signer_rule(NETWORK, before_two, new) == "wrong_message_signature"
    assert transition.vote_signer_rule(NETWORK, before_three, new) is None
    assert transition.vote_signer_rule(NETWORK, before_three, old) == "wrong_message_signature"
    # A vote of a level this registry had the old key for is still verified with it, afterwards.
    past = chain_v1.vote(rotating, "endorse", 2, 0, world.hashes[2])
    assert transition.vote_signer_rule(NETWORK, before_three, past) is None
    assert transition.vote_rule(NETWORK, before_three, past) == "not_this_level"
    # The validator is looked at before the signature, which is the one thing that costs a verification.
    counted = _verifications(monkeypatch)
    assert transition.vote_signer_rule(NETWORK, first, {**old, "validator": chain_v1.address("nobody")}) == \
        "signer_not_a_validator" and counted == []
    assert (first, before_two, before_three) == kept


def test_a_vote_of_an_address_that_is_no_validator_is_refused(world, monkeypatch):
    """A signature that verifies with a key of the registry says who
    signed, and not that the signer may vote."""
    after_one, outsider = world.states[1], world.outsider
    before = _same(after_one)
    vote = chain_v1.vote(outsider, "endorse", 2, 0, world.hashes[2])
    schemas.check("vote", vote, NETWORK)
    # The account has a key in the registry from level 1, and its vote is signed with it.
    assert state.current_key(after_one, outsider.address, 2) == outsider.public_key
    assert schemas.verify_message(NETWORK, vote, outsider.public_key)
    counted = _verifications(monkeypatch)
    assert transition.vote_rule(NETWORK, after_one, vote) == "signer_not_a_validator"
    # An address that has no key, and one that holds the treasury or guards it.
    for holder in (chain_v1.address("nobody"), after_one["treasury_address"], after_one["guardians"][0]):
        named = {**vote, "validator": holder}
        schemas.check("vote", named, NETWORK)
        assert transition.vote_rule(NETWORK, after_one, named) == "signer_not_a_validator"
    # A vote of another level by an address that is no validator: the level is looked at first.
    assert transition.vote_rule(NETWORK, after_one, chain_v1.vote(outsider, "endorse", 3, 0, world.hashes[2])) == \
        "not_this_level"
    assert counted == [] and after_one == before            # and no signature is verified for any of them


def test_a_vote_is_signed_by_its_validator_for_its_kind_on_its_network(world, monkeypatch):
    """Note, section 10, points 3 to 5: either component broken, one
    component alone, another purpose, another network. And a true
    signature of another validator, or of another vote of the same one."""
    first = world.states[0]
    one, two = world.pairs[0], world.pairs[1]
    before = _same(first)
    for kind in ("preendorse", "endorse"):
        vote = chain_v1.vote(one, kind, 1, 0, world.hashes[1])
        unsigned = {name: item for name, item in vote.items() if name != "signature"}
        other = schemas.signed_message({**unsigned, "block_hash": "5a" * 48})
        forged = _forgeries(0, schemas.signed_message(vote), schemas.PURPOSES[kind], other)
        for why, signature in forged.items():
            bad = {**vote, "signature": signature}
            schemas.check("vote", bad, NETWORK)
            assert transition.vote_rule(NETWORK, first, bad) == "wrong_message_signature", (kind, why)
        # The vote of the other kind, by the same validator for the same block at the same round: a true
        # signature, of another statement.
        twin = chain_v1.vote(one, "endorse" if kind == "preendorse" else "preendorse", 1, 0, world.hashes[1])
        assert transition.vote_rule(NETWORK, first, twin) is None
        assert transition.vote_rule(NETWORK, first, {**vote, "signature": twin["signature"]}) == \
            "wrong_message_signature"
        # Signed by another validator under the name of this one, and the vote of another validator given
        # as the vote of this one.
        assert transition.vote_rule(NETWORK, first, chain_v1.vote(one, kind, 1, 0, world.hashes[1], signer=two)) == \
            "wrong_message_signature"
        theirs = chain_v1.vote(two, kind, 1, 0, world.hashes[1])
        assert transition.vote_rule(NETWORK, first, theirs) is None
        assert transition.vote_rule(NETWORK, first, {**theirs, "validator": one.address}) == "wrong_message_signature"
        # Changed after it was signed: its round, its block, its kind.
        for changed in ({"round": 1}, {"block_hash": "5a" * 48}, {"kind": twin["kind"]}):
            assert transition.vote_rule(NETWORK, first, {**vote, **changed}) == "wrong_message_signature", changed
        # Signed again, it is the same vote with other bytes in its signature: both verify.
        resigned = chain_v1.vote(one, kind, 1, 0, world.hashes[1])
        assert resigned["signature"] != vote["signature"] and transition.vote_rule(NETWORK, first, resigned) is None
    # A vote that breaks two rules names the first: the validator is looked at before the signature.
    counted = _verifications(monkeypatch)
    stranger = {**chain_v1.vote(one, "endorse", 1, 0, world.hashes[1]), "validator": chain_v1.address("nobody")}
    assert transition.vote_rule(NETWORK, first, stranger) == "signer_not_a_validator" and counted == []
    assert first == before


def test_a_vote_is_verified_with_the_key_the_registry_holds_for_its_level(world):
    """Sections 9.6 and 9.14: the key of an address at the level of the
    vote, read in the registry of the state. What is read of the state is
    its level, its snapshot and its registry."""
    first, one = world.states[0], world.pairs[0]
    vote = chain_v1.vote(one, "endorse", 1, 0, world.hashes[1])
    given = Read(first)
    assert transition.vote_rule(NETWORK, given, vote) is None
    assert set(given.read) == {"level", "consensus_set", "keys", "emergency", "schemes"}
    # A validator that has no key at that level, which no state holds: nothing verifies its signature.
    for registry in ({}, {one.address: []}, {one.address: [{"from": 2, **chain_v1.carried(one)}]}):
        keyless = {"level": 0, "consensus_set": first["consensus_set"], "keys": registry,
                   "emergency": first["emergency"], "schemes": first["schemes"]}  # a record without a declaration
        assert transition.vote_rule(NETWORK, keyless, vote) == "wrong_message_signature"
    # A registry that runs ahead, which no state holds either: an entry current from a level above the vote
    # is not the key of the vote, even when it is the last one of its address.
    later = world.newer
    brought = {"public_key": keys.public_key_text(later.public_key), "backup_key": chain_v1.carried(one)["backup_key"]}
    ahead = {"level": 0, "consensus_set": first["consensus_set"], "emergency": first["emergency"],
             "schemes": first["schemes"],
             "keys": {one.address: [{"from": 0, **chain_v1.carried(one)}, {"from": 2, **brought}]}}
    assert transition.vote_rule(NETWORK, ahead, vote) is None
    assert transition.vote_rule(NETWORK, ahead, chain_v1.vote(one, "endorse", 1, 0, world.hashes[1], signer=later)) == \
        "wrong_message_signature"


# ---------------------------------------------------------------------------
# A certificate (section 9.6)
# ---------------------------------------------------------------------------

def _with(certificate: dict, **signatures: str) -> dict:
    """A certificate with other signatures under some of its addresses, or under addresses it did not have."""
    return {**certificate, "signatures": {**certificate["signatures"], **signatures}}


def _without(certificate: dict, *addresses: str) -> dict:
    """A certificate without the signatures of these addresses."""
    return {**certificate, "signatures": {address: signature for address, signature in certificate["signatures"].items()
                                          if address not in addresses}}


def test_a_certificate_is_judged_on_the_state_before_its_block(world, monkeypatch):
    """Section 9.6: every address is a validator of the level, every
    signature verifies with the key of its address at that level, and the
    validators that signed hold more than two thirds of the stake."""
    first, after_one = world.states[0], world.states[1]
    before = _same((first, after_one))
    for kind in ("preendorse", "endorse"):
        for round_ in (0, 5):
            whole = chain_v1.certificate(world.blocks[1], world.pairs, kind, round_)
            schemas.check("certificate", whole, NETWORK)
            given = Read(first)
            counted = _verifications(monkeypatch)
            assert transition.certificate_rule(NETWORK, given, whole) is None
            # Every signature is verified, and not only those of a quorum: four of them, where three hold it.
            assert counted == [schemas.PURPOSES[kind]] * 4
            assert set(given.read) == {"level", "consensus_set", "keys", "emergency", "schemes"}
            monkeypatch.undo()
            # Any three of the four validators hold more than two thirds.
            for left_out in world.pairs:
                three = _without(whole, left_out.address)
                assert len(three["signatures"]) == 3 and transition.certificate_rule(NETWORK, first, three) is None
            assert transition.certificate_rule(OTHER, first, whole) == "wrong_message_signature"
    # The certificate that makes the block of level 1 final, as it travels with it.
    final = chain_v1.certificate(world.blocks[1], world.pairs)
    schemas.check("final block", {"block": world.blocks[1], "certificate": final}, NETWORK)
    assert transition.certificate_rule(NETWORK, first, final) is None
    # A certificate of another level than the next one: of the level of the state itself, when the state
    # after the block is given in the place of the state before it, and of the level after the next.
    assert transition.certificate_rule(NETWORK, after_one, final) == "not_this_level"
    ahead = chain_v1.certificate(world.blocks[2], world.pairs)
    assert transition.certificate_rule(NETWORK, first, ahead) == "not_this_level"
    assert transition.certificate_rule(NETWORK, after_one, ahead) is None
    for level in (0, 2, INT_MAX):
        assert transition.certificate_rule(NETWORK, first, {**final, "level": level}) == "not_this_level"
    assert (first, after_one) == before


def test_a_certificate_of_an_address_that_is_no_validator_is_refused(world, monkeypatch):
    after_one, outsider = world.states[1], world.outsider
    whole = chain_v1.certificate(world.blocks[2], world.pairs)
    assert transition.certificate_rule(NETWORK, after_one, whole) is None
    # The account has a key in the registry, and signs the vote the validators signed: its signature
    # verifies, and it is no validator. The four validators hold the quorum without it.
    joined = chain_v1.certificate(world.blocks[2], [*world.pairs, outsider])
    schemas.check("certificate", joined, NETWORK)
    theirs = schemas.vote_of(joined, outsider.address)
    assert schemas.verify_message(NETWORK, theirs, state.current_key(after_one, outsider.address, 2))
    counted = _verifications(monkeypatch)
    assert transition.certificate_rule(NETWORK, after_one, joined) == "signer_not_a_validator"
    alone = chain_v1.certificate(world.blocks[2], [outsider])
    assert transition.certificate_rule(NETWORK, after_one, alone) == "signer_not_a_validator"
    # An address that has no key, with the signature of a validator under it.
    nobody = _with(whole, **{chain_v1.address("nobody"): whole["signatures"][world.pairs[0].address]})
    schemas.check("certificate", nobody, NETWORK)
    assert transition.certificate_rule(NETWORK, after_one, nobody) == "signer_not_a_validator"
    assert counted == []                                    # refused before any signature is verified


def test_a_certificate_holds_more_than_two_thirds_of_the_stake(world, monkeypatch):
    """The quorum at its edge, on real keys: two of three validators of
    the same weight do not hold it and three of four do; a validator of 6
    among 9 does not hold it alone, and one of 7 among 10 does."""
    def judged(weights: tuple, signing: tuple) -> object:
        """What is said of the certificate of the validators at these places, for the block of level 1 of
        a network of these weights."""
        pairs = world.pairs[:len(weights)]
        first = chain_v1.first_state(list(zip(pairs, weights)))
        zero = state.first_header(chain_v1.genesis(first))
        block = chain_v1.block(first, zero, world.by_address[_drawn(first, zero)], [])
        certificate = chain_v1.certificate(block, [pairs[place] for place in signing])
        schemas.check("final block", {"block": block, "certificate": certificate}, NETWORK)
        assert _led(first, block)["level"] == 1
        return transition.certificate_rule(NETWORK, first, certificate)

    assert judged((1, 1, 1), (0, 1)) == judged((1, 1, 1), (1, 2)) == judged((1, 1, 1), (2,)) == "no_quorum"
    assert judged((1, 1, 1), (0, 1, 2)) is None
    assert judged((1, 1, 1, 1), (0, 1, 2)) is None and judged((1, 1, 1, 1), (1, 3)) == "no_quorum"
    assert judged((1, 1, 1, 6), (3,)) == "no_quorum" and judged((1, 1, 1, 7), (3,)) is None
    assert judged((1, 1, 1, 6), (3, 1)) is None and judged((1, 1, 1, 7), (0, 1, 2)) == "no_quorum"
    assert judged((5,), (0,)) is None
    # On the small network, where the four validators weigh the same: two of them, then one.
    first, whole = world.states[0], chain_v1.certificate(world.blocks[1], world.pairs)
    counted = _verifications(monkeypatch)
    for kept in itertools.combinations(world.pairs, 2):
        half = _without(whole, *(pair.address for pair in world.pairs if pair not in kept))
        assert len(half["signatures"]) == 2 and transition.certificate_rule(NETWORK, first, half) == "no_quorum"
    assert transition.certificate_rule(NETWORK, first, chain_v1.certificate(world.blocks[1], world.pairs[3:])) == \
        "no_quorum"
    # The quorum costs no verification, and is looked at before any signature is: signatures that do not
    # verify change nothing to the answer.
    broken = _with(_without(whole, world.pairs[0].address, world.pairs[1].address),
                   **{world.pairs[2].address: whole["signatures"][world.pairs[3].address]})
    assert transition.certificate_rule(NETWORK, first, broken) == "no_quorum" and counted == []


def test_every_signature_of_a_certificate_is_the_one_of_its_validator(world, monkeypatch):
    """Note, section 10, points 3 to 5, on a certificate: the signature
    under each address is the one of the vote of that address, and each
    one is verified, whatever the others hold."""
    first, pairs = world.states[0], world.pairs
    before = _same(first)
    for kind in ("preendorse", "endorse"):
        whole = chain_v1.certificate(world.blocks[1], pairs, kind, 2)
        assert transition.certificate_rule(NETWORK, first, whole) is None
        # Each signature in turn, the first and the last of the map among them, turned into what is not
        # the signature of its validator: three true signatures stay, which hold the quorum.
        for place, pair in enumerate(pairs):
            vote = schemas.vote_of(whole, pair.address)
            other = schemas.signed_message({**vote, "block_hash": "5a" * 48})
            forged = _forgeries(place, schemas.signed_message(vote), schemas.PURPOSES[kind], other)
            for why, signature in forged.items():
                bad = _with(whole, **{pair.address: signature})
                schemas.check("certificate", bad, NETWORK)
                assert list(bad["signatures"]) == list(whole["signatures"])
                assert transition.certificate_rule(NETWORK, first, bad) == "wrong_message_signature", (kind, place, why)
            # The true signature of another validator for the same vote, under this address.
            neighbour = pairs[(place + 1) % 4]
            assert transition.certificate_rule(NETWORK, first, _with(
                whole, **{pair.address: whole["signatures"][neighbour.address]})) == "wrong_message_signature"
        # In whatever order the map holds its addresses, the one signature that does not verify is seen.
        last = pairs[3].address
        bad = _with(whole, **{last: whole["signatures"][pairs[0].address]})
        for order in (list(bad["signatures"]), list(reversed(bad["signatures"])), sorted(bad["signatures"])):
            again = {**bad, "signatures": {address: bad["signatures"][address] for address in order}}
            assert transition.certificate_rule(NETWORK, first, again) == "wrong_message_signature"
        # The signatures of the votes of the other kind, of another round, of another block: true ones, of
        # other statements.
        twin = chain_v1.certificate(world.blocks[1], pairs, "endorse" if kind == "preendorse" else "preendorse", 2)
        assert transition.certificate_rule(NETWORK, first, twin) is None
        for changed in ({"kind": twin["kind"]}, {"round": 3}, {"block_hash": "5a" * 48}):
            assert transition.certificate_rule(NETWORK, first, {**whole, **changed}) == "wrong_message_signature"
        assert transition.certificate_rule(NETWORK, first, _with(
            whole, **{pairs[1].address: twin["signatures"][pairs[1].address]})) == "wrong_message_signature"
    # The four signatures are verified even when the first three hold the quorum: a fourth that does not
    # verify makes the certificate one that is refused, and it is verified last here.
    whole = chain_v1.certificate(world.blocks[1], pairs)
    bad = _with(whole, **{pairs[3].address: whole["signatures"][pairs[2].address]})
    counted = _verifications(monkeypatch)
    assert transition.certificate_rule(NETWORK, first, bad) == "wrong_message_signature" and len(counted) == 4
    assert transition.certificate_rule(NETWORK, first, _without(bad, pairs[3].address)) is None
    assert first == before


def test_a_certificate_that_breaks_two_rules_names_the_first(world, monkeypatch):
    """The order is the one of the module: the level, the validators, the
    quorum, then the signatures, which are the only rule that costs a
    verification."""
    first, after_one, pairs, outsider = world.states[0], world.states[1], world.pairs, world.outsider
    assert [rule for rule in transition.CONSENSUS_RULES if rule in (
        "not_this_level", "signer_not_a_validator", "no_quorum", "wrong_message_signature")] == [
        "not_this_level", "signer_not_a_validator", "no_quorum", "wrong_message_signature"]
    whole = chain_v1.certificate(world.blocks[2], pairs)
    swapped = {pairs[0].address: whole["signatures"][pairs[1].address]}
    strangers = chain_v1.certificate(world.blocks[2], [outsider])["signatures"]
    halved = _without(whole, pairs[2].address, pairs[3].address)        # two validators of four: no quorum
    assert transition.certificate_rule(NETWORK, after_one, whole) is None
    counted = _verifications(monkeypatch)
    # Another level, and everything after it.
    for certificate in (whole, _with(whole, **strangers), halved, _with(whole, **swapped),
                        _with(halved, **strangers, **swapped)):
        assert transition.certificate_rule(NETWORK, first, certificate) == "not_this_level"
    # An address that is no validator, without a quorum and with a signature that does not verify.
    for certificate in (_with(whole, **strangers), _with(halved, **strangers), _with(whole, **strangers, **swapped)):
        assert transition.certificate_rule(NETWORK, after_one, certificate) == "signer_not_a_validator"
    # No quorum, with a signature that does not verify.
    assert transition.certificate_rule(NETWORK, after_one, _with(halved, **swapped)) == "no_quorum"
    assert counted == []
    assert transition.certificate_rule(NETWORK, after_one, _with(whole, **swapped)) == "wrong_message_signature"
    assert set(counted) == {"kern.endorse"}


def test_a_vote_and_a_certificate_are_signed_with_the_key_of_their_level(world):
    """Sections 9.6 and 9.14, around a rotation. A validator rotates its
    key in the block of level 2: the new key is current from level 3. Its
    vote of level 2 holds with the key it replaces and not with the one
    it brings; at level 3 it is the other way round."""
    rotating, newer, others = world.rotating, world.newer, world.others
    before_two, before_three = world.states[1], world.states[2]
    assert state.current_key(before_two, rotating.address, 2) == rotating.public_key
    assert state.current_key(before_three, rotating.address, 2) == rotating.public_key
    assert state.current_key(before_three, rotating.address, 3) == newer.public_key
    for kind in ("preendorse", "endorse"):
        # Level 2, the block of the rotation, on the state before it.
        old = chain_v1.vote(rotating, kind, 2, 0, world.hashes[2])
        new = chain_v1.vote(rotating, kind, 2, 0, world.hashes[2], signer=newer)
        assert transition.vote_rule(NETWORK, before_two, old) is None
        assert transition.vote_rule(NETWORK, before_two, new) == "wrong_message_signature"
        rest = chain_v1.certificate(world.blocks[2], others, kind)
        assert transition.certificate_rule(NETWORK, before_two, _with(rest, **{rotating.address: old["signature"]})) \
            is None
        assert transition.certificate_rule(NETWORK, before_two, _with(rest, **{rotating.address: new["signature"]})) \
            == "wrong_message_signature"
        # Level 3, on the state the block of the rotation left: the registry holds both keys, and the one
        # of level 3 is the new one.
        old = chain_v1.vote(rotating, kind, 3, 0, world.hashes[3])
        new = chain_v1.vote(rotating, kind, 3, 0, world.hashes[3], signer=newer)
        assert transition.vote_rule(NETWORK, before_three, new) is None
        assert transition.vote_rule(NETWORK, before_three, old) == "wrong_message_signature"
        rest = chain_v1.certificate(world.blocks[3], others, kind)
        assert transition.certificate_rule(NETWORK, before_three, rest) is None       # three of four, without it
        assert transition.certificate_rule(NETWORK, before_three, _with(rest, **{rotating.address: new["signature"]})) \
            is None
        assert transition.certificate_rule(NETWORK, before_three, _with(rest, **{rotating.address: old["signature"]})) \
            == "wrong_message_signature"
    # The validators that did not rotate sign with the key of the genesis at every level.
    for pair in others:
        theirs = chain_v1.vote(pair, "endorse", 3, 0, world.hashes[3])
        forged = chain_v1.vote(pair, "endorse", 3, 0, world.hashes[3], signer=newer)
        assert transition.vote_rule(NETWORK, before_three, theirs) is None
        assert transition.vote_rule(NETWORK, before_three, forged) == "wrong_message_signature"


# ---------------------------------------------------------------------------
# The certificate a node keeps (section 9.6)
# ---------------------------------------------------------------------------

FOUR = ("kind", "level", "round", "block_hash")             # what the votes of a certificate share


def _certificate(signing) -> dict:
    """A certificate whose signatures are names: the function that reduces one verifies nothing."""
    return {"kind": "endorse", "level": 7, "round": 2, "block_hash": "ab" * 48,
            "signatures": {VALIDATORS[place]: f"the signature of validator {place}" for place in signing}}


def _kept(weights: list, signing: list) -> list:
    """The places, in a snapshot of these weights, of the validators whose signatures a node keeps."""
    kept = transition.smallest_certificate({"level": 6, "consensus_set": _snapshot(weights)}, _certificate(signing))
    return [VALIDATORS.index(address) for address in kept["signatures"]]


def test_the_certificate_a_node_keeps_is_one_no_signature_can_be_taken_from():
    """Section 9.6: what a node keeps and serves is a certificate from
    which no signature can be taken away without losing the quorum. The
    module takes the signatures of the largest weights, by decreasing
    weight and then in the order of the snapshot, until they hold more
    than two thirds: no shorter part of what it was given holds the
    quorum either. 2,000 sets drawn with a fixed seed."""
    rng = random.Random(20261226)
    place_of = {address: place for place, address in enumerate(VALIDATORS)}
    reduced, refused, by_force, tied = 0, 0, 0, 0
    for count in range(2000):
        size = rng.randint(1, 12 if count % 2 else 1024)
        weights = [rng.choice((1, 1, 2, 3, 5, rng.randint(1, 10**12))) for _ in range(size)]
        signing = [place for place in range(size) if rng.random() < rng.choice((0.5, 0.65, 0.8, 1.0))]
        rng.shuffle(signing)
        snapshot, certificate = _snapshot(weights), _certificate(signing)
        value = Read({"level": 6, "consensus_set": snapshot})
        before = ([dict(entry) for entry in snapshot], _same(certificate))
        total, signed = sum(weights), sum(weights[place] for place in signing)
        if 3 * signed <= 2 * total:
            with pytest.raises(ValueError):
                transition.smallest_certificate(value, certificate)
            refused += 1
            continue
        kept = transition.smallest_certificate(value, certificate)
        assert (snapshot, certificate) == before and set(value.read) == {"level", "consensus_set"}
        # The fields the votes share, and signatures that are among those it was given.
        assert set(kept) == set(certificate) and all(kept[name] == certificate[name] for name in FOUR)
        assert kept["signatures"].items() <= certificate["signatures"].items() and kept["signatures"]
        places = [place_of[address] for address in kept["signatures"]]
        held = sum(weights[place] for place in places)
        # It holds the quorum, and none of its signatures can be taken away.
        assert 3 * held > 2 * total and transition.two_thirds(value, kept["signatures"]) is True
        assert all(3 * (held - weights[place]) <= 2 * total for place in places)
        # No shorter part of what was given holds the quorum: the heaviest signers, one fewer of them, do not.
        heaviest = sorted((weights[place] for place in signing), reverse=True)
        assert 3 * sum(heaviest[:len(places) - 1]) <= 2 * total
        if len(signing) <= 12:
            for fewer in itertools.combinations(signing, len(places) - 1):
                assert not transition.two_thirds(value, [VALIDATORS[place] for place in fewer])
            by_force += 1
        # Which signatures: those of the largest weights, and among equal weights the first of the snapshot.
        ranked = sorted(signing, key=lambda place: (-weights[place], place))
        assert sorted(places) == sorted(ranked[:len(places)])
        tied += len(places) < len(ranked) and weights[ranked[len(places) - 1]] == weights[ranked[len(places)]]
        # They stand in the order in which the certificate held them, and reducing again changes nothing.
        assert places == [place for place in signing if place in set(places)]
        assert transition.smallest_certificate(value, kept) == kept
        reduced += 1
    # Enough of each: sets that are reduced, sets without a quorum, sets small enough to try every shorter
    # part, and sets in which the last signature kept and the first one left out weigh the same.
    assert reduced > 800 and refused > 300 and by_force > 400 and tied > 20, (reduced, refused, by_force, tied)


def test_the_certificate_a_node_keeps_holds_the_largest_weights():
    # The validator of 7 among 10 holds the quorum alone; the one of 6 among 9 needs one more, and the
    # first of the snapshot among those of the same weight is the one that is kept.
    assert _kept([1, 1, 1, 7], [0, 1, 2, 3]) == [3]
    assert _kept([1, 1, 1, 6], [0, 1, 2, 3]) == [0, 3] and _kept([1, 1, 1, 6], [3, 2, 1]) == [3, 1]
    assert _kept([7, 1, 1, 1], [0, 1, 2, 3]) == [0] and _kept([1, 7, 1, 1], [2, 1, 0]) == [1]
    # Among validators of the same weight, the first three of the snapshot, whatever the order of the map.
    assert _kept([1, 1, 1, 1], [0, 1, 2, 3]) == [0, 1, 2] and _kept([1, 1, 1, 1], [3, 2, 1, 0]) == [2, 1, 0]
    assert _kept([1, 1, 1, 1], [3, 1, 2]) == [3, 1, 2] and _kept([4, 4, 4, 4, 4], [4, 3, 2, 1, 0]) == [3, 2, 1, 0]
    # The largest weights first: a certificate of many small validators and a few large ones keeps the large.
    assert _kept([1] * 10 + [30, 20, 10], list(range(13))) == [10, 11]
    assert _kept([5, 1, 5, 1, 5, 1], [1, 3, 5, 0, 2, 4]) == [0, 2, 4]
    assert _kept([9], [0]) == [0] and _kept([INT_MAX // 2, INT_MAX // 2], [1, 0]) == [1, 0]
    # A certificate that is already the smallest is kept as it is.
    assert _kept([1, 1, 1], [2, 0, 1]) == [2, 0, 1] and _kept([2, 1, 1, 1], [0, 3, 2]) == [0, 3, 2]
    # Signers that do not hold the quorum make no certificate to keep, and neither do addresses that are
    # no validators.
    for weights, signing in (([1, 1, 1], [0, 1]), ([1, 1, 1, 6], [3]), ([1, 1, 1, 7], [0, 1, 2]), ([1, 1], []),
                             ([1, 1, 1], [0, 1, 2, 3]), ([1], [5])):
        with pytest.raises(ValueError):
            _kept(weights, signing)


def test_the_certificate_a_node_keeps_is_still_a_certificate(world, monkeypatch):
    """It comes after `certificate_rule`, and verifies nothing itself: a
    certificate that is accepted is reduced to one that is accepted."""
    first, pairs = world.states[0], world.pairs
    whole = chain_v1.certificate(world.blocks[1], pairs)
    before = _same((first, whole))
    assert transition.certificate_rule(NETWORK, first, whole) is None
    counted = _verifications(monkeypatch)
    kept = transition.smallest_certificate(first, whole)
    assert counted == [] and (first, whole) == before
    assert list(kept["signatures"]) == [pair.address for pair in pairs[:3]]
    assert all(kept["signatures"][pair.address] == whole["signatures"][pair.address] for pair in pairs[:3])
    schemas.check("final block", {"block": world.blocks[1], "certificate": kept}, NETWORK)
    assert transition.certificate_rule(NETWORK, first, kept) is None and len(counted) == 3
    for pair in pairs[:3]:
        assert transition.certificate_rule(NETWORK, first, _without(kept, pair.address)) == "no_quorum"
    # It verifies nothing: signatures that are not signatures are reduced all the same, and asking first is
    # the caller's part. A state of another level is refused: its weights are not those the certificate is
    # judged by.
    assert transition.certificate_rule(NETWORK, world.states[2], whole) == "not_this_level"
    with pytest.raises(ValueError, match="the state before its block"):
        transition.smallest_certificate(world.states[2], whole)
    swapped = _with(whole, **{pairs[0].address: whole["signatures"][pairs[1].address]})
    assert set(transition.smallest_certificate(first, swapped)["signatures"]) == set(kept["signatures"])


# ---------------------------------------------------------------------------
# A header (section 9.7)
# ---------------------------------------------------------------------------

def _signed(pair: keys.Keypair, header: dict, **changed) -> dict:
    """A header with some of its fields changed, signed by an identity."""
    unsigned = {**{name: item for name, item in header.items() if name != "signature"}, **changed}
    return {**unsigned, "signature": schemas.sign_header(pair, unsigned)}


def test_a_header_is_judged_on_the_state_before_its_block_and_on_its_parent(world, monkeypatch):
    """Sections 9.7 and 9.18: the level of a header is the level of the
    state plus 1, its `parent_hash` is the hash of the block of the level
    before, its `proposer` is the proposer of the round `payload_round`,
    and its signature is the one of that proposer, in the context
    `kern.header`."""
    before = _same((world.states, world.headers))
    for level in (1, 2, 3):
        value, parent, header = world.states[level - 1], world.headers[level - 1], world.headers[level]
        schemas.check("header", header, NETWORK)
        given = Read(value)
        counted = _verifications(monkeypatch)
        assert transition.header_rule(NETWORK, given, parent, header) is None, level
        assert counted == ["kern.header"]
        assert set(given.read) == {"level", "draw_weights", "draw_seed", "keys", "emergency", "schemes"}
        monkeypatch.undo()
        assert transition.header_rule(OTHER, value, parent, header) is not None
    # The parent of the block of level 1 is the block of level 0, which nobody signs: its ten fields.
    assert "signature" not in world.headers[0] and len(world.headers[0]) == 10 and len(world.headers[1]) == 11
    first, after_one = world.states[0], world.states[1]
    zero, one, two = world.headers[0], world.headers[1], world.headers[2]
    counted = _verifications(monkeypatch)
    # A header of another level than the next one: the state after the block given in the place of the
    # state before it, and a block two levels above the state. The name is the one a vote of another level
    # gets: `wrong_level` is what `apply` says, of a whole block.
    assert transition.header_rule(NETWORK, after_one, zero, one) == "not_this_level"
    assert transition.header_rule(NETWORK, after_one, one, one) == "not_this_level"
    assert transition.header_rule(NETWORK, first, one, two) == "not_this_level"
    assert transition.header_rule(NETWORK, first, zero, two) == "not_this_level"
    assert transition.apply(NETWORK, after_one, world.blocks[1]) == {"valid": False, "rule": "wrong_level"}
    # A header that names another parent than the one it is judged on: the block of level 0 of the same
    # first state at another moment, the header itself, or the hash of a block nobody knows, signed by the
    # proposer the draw names.
    named = world.by_address[one["proposer"]]
    elsewhere = state.first_header(chain_v1.genesis(first, timestamp=chain_v1.MOMENT + 1))
    assert transition.header_rule(NETWORK, first, elsewhere, one) == "wrong_parent"
    assert transition.header_rule(NETWORK, first, one, one) == "wrong_parent"
    assert transition.header_rule(NETWORK, first, zero, _signed(named, one, parent_hash="5a" * 48)) == "wrong_parent"
    assert transition.header_rule(NETWORK, first, zero, _signed(named, one, parent_hash=state.FIRST_PARENT)) == \
        "wrong_parent"
    assert transition.header_rule(NETWORK, after_one, zero, two) == "wrong_parent"
    assert counted == [] and (world.states, world.headers) == before


def test_the_proposer_of_a_header_is_the_one_the_draw_names_for_its_payload_round(world, monkeypatch):
    first, zero, one = world.states[0], world.headers[0], world.headers[1]
    named = world.by_address[one["proposer"]]
    assert one["payload_round"] == 0 and named.address == _drawn(first, zero)
    # Another validator, which signs its own header: a true signature of a validator, and not the one of
    # the proposer of the round.
    theirs = [chain_v1.block(first, zero, pair, [])["header"] for pair in world.pairs if pair is not named]
    for header in theirs:
        schemas.check("header", header, NETWORK)
        assert schemas.verify_header(NETWORK, header, world.by_address[header["proposer"]].public_key)
    counted = _verifications(monkeypatch)
    for header in theirs:
        assert transition.header_rule(NETWORK, first, zero, header) == "not_the_proposer"
    # An account that is no validator, and an address that has no key.
    assert transition.header_rule(NETWORK, first, zero, _signed(world.outsider, one, proposer=world.outsider.address)) \
        == "not_the_proposer"
    assert transition.header_rule(NETWORK, first, zero, _signed(named, one, proposer=chain_v1.address("nobody"))) == \
        "not_the_proposer"
    assert counted == []
    monkeypatch.undo()
    # The round that counts is `payload_round`: the block first proposed at a round is the block of the
    # validator the draw names for that round, and of no other.
    seen = set()
    for round_ in range(16):
        proposing = world.by_address[_drawn(first, zero, round_)]
        seen.add(proposing.address)
        header = chain_v1.block(first, zero, proposing, [], round_)["header"]
        assert header["payload_round"] == round_ and transition.header_rule(NETWORK, first, zero, header) is None
        for pair in world.pairs:
            if pair is not proposing:
                assert transition.header_rule(NETWORK, first, zero, _signed(pair, header, proposer=pair.address)) == \
                    "not_the_proposer", round_
        # The same header given for another round names the proposer of that round, or nobody it knows.
        for other in range(12):
            moved = _signed(proposing, header, payload_round=other)
            expected = None if _drawn(first, zero, other) == proposing.address else "not_the_proposer"
            assert transition.header_rule(NETWORK, first, zero, moved) == expected, (round_, other)
    assert len(seen) == 4                                   # every validator is named at one of these rounds


def test_a_header_is_signed_by_its_proposer_for_its_network(world, monkeypatch):
    """Note, section 10, points 3 to 5, on a header."""
    first, zero, one = world.states[0], world.headers[0], world.headers[1]
    named = world.by_address[one["proposer"]]
    before = _same((first, zero, one))
    other = schemas.signed_header({**one, "timestamp": one["timestamp"] + 1})
    forged = _forgeries(world.number[named.address], schemas.signed_header(one), "kern.header", other)
    for why, signature in forged.items():
        bad = {**one, "signature": signature}
        schemas.check("header", bad, NETWORK)
        assert transition.header_rule(NETWORK, first, zero, bad) == "wrong_header_signature", why
    # Signed by another validator, or by an account, under the name of the proposer.
    for pair in (*world.pairs, world.outsider, world.newer):
        if pair is not named:
            assert transition.header_rule(NETWORK, first, zero, _signed(pair, one)) == "wrong_header_signature"
    # Changed after it was signed: every field that is neither the level, nor the parent, nor the round.
    for changed in ({"timestamp": one["timestamp"] + 1}, {"state_root": "5a" * 48}, {"txs_root": "5a" * 48},
                    {"witness_root": "5a" * 48}):
        assert transition.header_rule(NETWORK, first, zero, {**one, **changed}) == "wrong_header_signature", changed
    # Signed again, it is the same header and the same block: both signatures verify.
    again = _signed(named, one)
    assert again["signature"] != one["signature"] and transition.header_rule(NETWORK, first, zero, again) is None
    assert schemas.block_hash(NETWORK, again) == schemas.block_hash(NETWORK, one)
    # A header that breaks several rules names the first, and the signature is verified last, and once.
    stranger = next(pair for pair in world.pairs if pair is not named)
    counted = _verifications(monkeypatch)
    everything = {**one, "level": 2, "parent_hash": "5a" * 48, "proposer": stranger.address}
    assert transition.header_rule(NETWORK, first, zero, everything) == "not_this_level"
    assert transition.header_rule(NETWORK, first, zero, {**everything, "level": 1}) == "wrong_parent"
    assert transition.header_rule(NETWORK, first, zero, {**one, "proposer": stranger.address}) == "not_the_proposer"
    assert counted == []
    assert transition.header_rule(NETWORK, first, zero, {**one, "timestamp": 0}) == "wrong_header_signature"
    assert counted == ["kern.header"] and (first, zero, one) == before


# ---------------------------------------------------------------------------
# A propose message (sections 9.6 and 9.8)
# ---------------------------------------------------------------------------

def test_a_propose_message_is_the_one_of_the_proposer_of_its_round(world, monkeypatch):
    """Section 9.6: the `validator` of a propose message is the proposer
    of its round, the round at which the block is proposed, and its
    signature is made in the context `kern.propose`."""
    first, after_one, zero, one = world.states[0], world.states[1], world.headers[0], world.headers[1]
    before = _same((first, after_one, zero, one))
    named = world.by_address[one["proposer"]]
    message = chain_v1.proposal(named, 1, 0, world.hashes[1])
    schemas.check("frame", {"kind": "proposal", "block": world.blocks[1], "proposal": message}, NETWORK)
    given = Read(first)
    counted = _verifications(monkeypatch)
    assert transition.propose_rule(NETWORK, given, zero, message) is None
    assert counted == ["kern.propose"]
    assert set(given.read) == {"level", "draw_weights", "draw_seed", "keys", "emergency", "schemes"}
    assert transition.propose_rule(OTHER, first, zero, message) is not None
    del counted[:]
    # A proposal of another level than the next one.
    for value, parent, level in ((first, zero, 0), (first, zero, 2), (after_one, zero, 1), (after_one, one, 1),
                                 (after_one, one, 3), (first, zero, INT_MAX)):
        assert transition.propose_rule(NETWORK, value, parent, chain_v1.proposal(named, level, 0, world.hashes[1])) == \
            "not_this_level", level
    # Another validator, which signs its own proposal, an account that is no validator, and an address
    # that has no key.
    for pair in (*world.pairs, world.outsider):
        if pair is not named:
            theirs = chain_v1.proposal(pair, 1, 0, world.hashes[1])
            assert transition.propose_rule(NETWORK, first, zero, theirs) == "not_the_proposer"
    assert transition.propose_rule(NETWORK, first, zero, {**message, "validator": chain_v1.address("nobody")}) == \
        "not_the_proposer"
    assert counted == []
    monkeypatch.undo()
    # The draw is the one of the parent that is given: on another parent the same message is the one of
    # the proposer of that parent, or of a validator it does not name.
    elsewhere = state.first_header(chain_v1.genesis(first, timestamp=chain_v1.MOMENT + 1))
    assert transition.propose_rule(NETWORK, first, elsewhere, message) == (
        None if _drawn(first, elsewhere) == named.address else "not_the_proposer")
    # At each round, the proposal of the validator the draw names for that round, and of no other.
    for round_ in range(12):
        proposing = world.by_address[_drawn(first, zero, round_)]
        assert transition.propose_rule(NETWORK, first, zero, chain_v1.proposal(
            proposing, 1, round_, world.hashes[1])) is None
        for pair in world.pairs:
            if pair is not proposing:
                assert transition.propose_rule(NETWORK, first, zero, chain_v1.proposal(
                    pair, 1, round_, world.hashes[1])) == "not_the_proposer", round_
    assert (first, after_one, zero, one) == before


def test_a_block_proposed_again_keeps_its_proposer_and_is_proposed_by_the_one_of_the_round(world):
    """Sections 9.7 and 9.8: a block proposed again at a later round
    keeps the header of its first proposal, whose `proposer` is the
    proposer of `payload_round`; the propose message is signed by the
    proposer of the round at which it is proposed again."""
    first, zero, block, header = world.states[0], world.headers[0], world.blocks[1], world.headers[1]
    earlier = world.by_address[header["proposer"]]
    later_round = next(round_ for round_ in range(1, 1000) if _drawn(first, zero, round_) != earlier.address)
    later = world.by_address[_drawn(first, zero, later_round)]
    proof = chain_v1.certificate(block, world.pairs[:3], "preendorse", 0)
    again = chain_v1.proposal(later, 1, later_round, world.hashes[1], valid_round=0)
    schemas.check("frame", {"kind": "proposal", "block": block, "proposal": again, "proof": proof}, NETWORK)
    # The header is still the one of the proposer of round 0, and the message the one of the proposer of
    # the later round; the proof is a certificate of pre-endorsements like any other.
    assert header["payload_round"] == 0 and later is not earlier
    assert transition.header_rule(NETWORK, first, zero, header) is None
    assert transition.propose_rule(NETWORK, first, zero, again) is None
    assert transition.certificate_rule(NETWORK, first, proof) is None
    # The proposer of the payload round does not propose at the later round, even its own block: the round
    # of the message is the one that counts, and neither `payload_round` nor `valid_round`.
    own = chain_v1.proposal(earlier, 1, later_round, world.hashes[1], valid_round=0)
    schemas.check("frame", {"kind": "proposal", "block": block, "proposal": own, "proof": proof}, NETWORK)
    assert transition.propose_rule(NETWORK, first, zero, own) == "not_the_proposer"
    # And the header of a block proposed again does not take the proposer of the later round.
    taken = _signed(later, header, proposer=later.address)
    assert transition.header_rule(NETWORK, first, zero, taken) == "not_the_proposer"
    # A round at which the draw names the first proposer again: it proposes its block again itself.
    same = next(round_ for round_ in range(1, 1000) if _drawn(first, zero, round_) == earlier.address)
    assert transition.propose_rule(NETWORK, first, zero, chain_v1.proposal(
        earlier, 1, same, world.hashes[1], valid_round=0)) is None
    assert transition.propose_rule(NETWORK, first, zero, chain_v1.proposal(
        later, 1, same, world.hashes[1], valid_round=0)) == "not_the_proposer"


def test_a_propose_message_is_signed_by_its_validator_for_its_network(world, monkeypatch):
    """Note, section 10, points 3 to 5, on a proposal. What is signed is
    the message without its signature, `valid_round` included."""
    first, zero, header = world.states[0], world.headers[0], world.headers[1]
    named = world.by_address[header["proposer"]]
    same = next(round_ for round_ in range(1, 1000) if _drawn(first, zero, round_) == named.address)
    for round_, more in ((0, {}), (same, {"valid_round": 0})):
        message = chain_v1.proposal(named, 1, round_, world.hashes[1], **more)
        assert transition.propose_rule(NETWORK, first, zero, message) is None
        other = schemas.signed_message({**message, "block_hash": "5a" * 48})
        forged = _forgeries(world.number[named.address], schemas.signed_message(message), "kern.propose", other)
        for why, signature in forged.items():
            bad = {**message, "signature": signature}
            schemas.check("propose message", bad, NETWORK)
            assert transition.propose_rule(NETWORK, first, zero, bad) == "wrong_message_signature", (more, why)
        # Signed by another validator, or by an account, under the name of the proposer.
        for pair in (*world.pairs, world.outsider):
            if pair is not named:
                assert transition.propose_rule(NETWORK, first, zero, chain_v1.proposal(
                    named, 1, round_, world.hashes[1], signer=pair, **more)) == "wrong_message_signature"
        # Changed after it was signed: the block, and the round whose pre-endorsements justify it, which
        # is taken away where it was and added where it was not.
        assert transition.propose_rule(NETWORK, first, zero, {**message, "block_hash": "5a" * 48}) == \
            "wrong_message_signature"
        changed = {name: item for name, item in message.items() if name != "valid_round"} if more \
            else {**message, "valid_round": 0}
        assert transition.propose_rule(NETWORK, first, zero, changed) == "wrong_message_signature"
    # The vote of the proposer for its block is no proposal: a true signature, of another statement.
    vote = chain_v1.vote(named, "endorse", 1, 0, world.hashes[1])
    assert transition.propose_rule(NETWORK, first, zero, {**vote, "kind": "propose"}) == "wrong_message_signature"
    # A message that breaks several rules names the first, and the signature is verified last.
    stranger = next(pair for pair in world.pairs if pair is not named)
    message = chain_v1.proposal(named, 1, 0, world.hashes[1])
    counted = _verifications(monkeypatch)
    assert transition.propose_rule(NETWORK, first, zero, {**message, "level": 2, "validator": stranger.address}) == \
        "not_this_level"
    assert transition.propose_rule(NETWORK, first, zero, {**message, "validator": stranger.address}) == \
        "not_the_proposer"
    assert counted == []


def test_a_header_and_a_proposal_are_signed_with_the_key_of_their_level(world):
    """Sections 9.7 and 9.14, around a rotation. The validator that
    proposes the block of level 2 rotates its key in that block: its
    header and its proposal of level 2 hold with the key it replaces and
    not with the one it brings; at level 3 it is the other way round."""
    rotating, newer = world.rotating, world.newer
    before_two, before_three = world.states[1], world.states[2]
    one, two, three = world.headers[1], world.headers[2], world.headers[3]
    assert two["proposer"] == three["proposer"] == rotating.address and three["payload_round"] == world.again
    assert [tx["kind"] for tx in world.blocks[2]["transactions"]] == ["rotate_key"]
    # Level 2: the block that holds the rotation is signed with the key it replaces.
    assert schemas.verify_header(NETWORK, two, rotating.public_key)
    assert transition.header_rule(NETWORK, before_two, one, two) is None
    assert transition.header_rule(NETWORK, before_two, one, _signed(newer, two)) == "wrong_header_signature"
    old = chain_v1.proposal(rotating, 2, 0, world.hashes[2])
    new = chain_v1.proposal(rotating, 2, 0, world.hashes[2], signer=newer)
    assert transition.propose_rule(NETWORK, before_two, one, old) is None
    assert transition.propose_rule(NETWORK, before_two, one, new) == "wrong_message_signature"
    # Level 3: the header and the proposal hold with the key the rotation brought.
    assert schemas.verify_header(NETWORK, three, newer.public_key)
    assert transition.header_rule(NETWORK, before_three, two, three) is None
    assert transition.header_rule(NETWORK, before_three, two, _signed(rotating, three)) == "wrong_header_signature"
    old = chain_v1.proposal(rotating, 3, world.again, world.hashes[3])
    new = chain_v1.proposal(rotating, 3, world.again, world.hashes[3], signer=newer)
    assert transition.propose_rule(NETWORK, before_three, two, new) is None
    assert transition.propose_rule(NETWORK, before_three, two, old) == "wrong_message_signature"
    # The identity whose hybrid key was brought is no validator: under its own address it proposes nothing.
    assert transition.header_rule(NETWORK, before_three, two, _signed(newer, three, proposer=newer.address)) == \
        "not_the_proposer"


# ---------------------------------------------------------------------------
# A final block, judged in one go
# ---------------------------------------------------------------------------

def _final(world, level: int, **changed) -> dict:
    """The block of a level of the small network with a certificate of its four validators, the header
    changed and signed again when fields are named."""
    block = world.blocks[level]
    if changed:
        signer = world.newer if level == 3 else world.by_address[block["header"]["proposer"]]
        block = {"header": _signed(signer, block["header"], **changed), "transactions": block["transactions"]}
    signers = {world.rotating.address: world.newer} if level == 3 else {}
    final = {"block": block, "certificate": chain_v1.certificate(
        block, world.pairs, round_=block["header"]["payload_round"], signers=signers)}
    schemas.check("final block", final, NETWORK)
    return final


def _endorsed(world, block: dict) -> dict:
    """A block with the certificate of the four validators of the small network for it, at its payload
    round: whatever the block breaks, its certificate is its own."""
    return {"block": block, "certificate": chain_v1.certificate(
        block, world.pairs, round_=block["header"]["payload_round"])}


def test_a_final_block_is_judged_in_one_go_by_its_header_its_moment_and_its_certificate(world, monkeypatch):
    """`final_block_rule` asks that the certificate is the one of the
    block, then what `header_rule`, `cadence` and `certificate_rule` ask
    without a signature, in that order, then the signature of the header
    and those of the certificate: what a block is judged by before it is
    applied, and without a clock."""
    kept = _same((world.states, world.headers, world.blocks))
    for level in (1, 2, 3):
        value, parent, final = world.states[level - 1], world.headers[level - 1], _final(world, level)
        given = Read(value)
        counted = _verifications(monkeypatch)
        assert transition.final_block_rule(NETWORK, given, parent, final) is None, level
        assert counted == ["kern.header"] + ["kern.endorse"] * 4
        assert set(given.read) == {"level", "consensus_set", "draw_weights", "draw_seed", "keys", "constants",
                                   "emergency", "schemes", "regimes"}
        monkeypatch.undo()
        # It is the three, and nothing else: what each one says of its part.
        header, certificate = final["block"]["header"], final["certificate"]
        assert transition.header_rule(NETWORK, value, parent, header) is None
        assert transition.cadence(value["constants"], parent, header) is None
        assert transition.certificate_rule(NETWORK, value, certificate) is None
    first, zero = world.states[0], world.headers[0]
    final, named = _final(world, 1), world.by_address[world.headers[1]["proposer"]]
    stranger = next(pair for pair in world.pairs if pair is not named)
    # Each rule of a header, of the moment and of a certificate, broken alone, is the one that is named.
    broken = {
        "not_the_certificate_of_the_block": (first, zero, {**final, "certificate": chain_v1.certificate(
            final["block"], world.pairs, "preendorse")}),
        "not_this_level": (world.states[1], world.headers[1], final),
        "wrong_parent": (first, world.headers[1], final),
        "not_the_proposer": (first, zero, _endorsed(world, chain_v1.block(first, zero, stranger, []))),
        "wrong_header_signature": (first, zero, {**final, "block": {
            **final["block"], "header": _signed(stranger, final["block"]["header"])}}),
        "too_soon": (first, zero, _final(world, 1, timestamp=zero["timestamp"])),
        "signer_not_a_validator": (first, zero, {**final, "certificate": chain_v1.certificate(
            final["block"], [*world.pairs, world.outsider])}),
        "no_quorum": (first, zero, {**final, "certificate": chain_v1.certificate(final["block"], world.pairs[:2])}),
        "wrong_message_signature": (first, zero, {**final, "certificate": chain_v1.certificate(
            final["block"], world.pairs, signers={world.pairs[3].address: world.pairs[0]})}),
    }
    assert list(broken) == [transition.CONSENSUS_RULES[7], *transition.CONSENSUS_RULES[:4],
                            *transition.CADENCE_RULES, *transition.CONSENSUS_RULES[4:7]]
    for rule, (value, parent, given) in broken.items():
        assert transition.final_block_rule(NETWORK, value, parent, given) == rule, rule
    # What costs no signature is looked at first: the header, then the moment, then the certificate. A block
    # dated too soon, whose header its proposer did not sign and whose certificate no validator signed, is
    # dated too soon, and no signature was verified. Then the header, and its certificate only if it holds.
    soon = _final(world, 1, timestamp=zero["timestamp"])
    unsigned = {**soon["block"], "header": _signed(stranger, soon["block"]["header"])}
    forged = {**final["block"], "header": _signed(stranger, final["block"]["header"])}
    counted = _verifications(monkeypatch)
    for block, signers, rule, signatures in (
            (soon["block"], [world.outsider], "too_soon", []), (unsigned, [world.outsider], "too_soon", []),
            (forged, [world.outsider], "signer_not_a_validator", []), (forged, world.pairs[:2], "no_quorum", []),
            (forged, world.pairs, "wrong_header_signature", ["kern.header"])):
        counted.clear()
        given = {"block": block, "certificate": chain_v1.certificate(block, signers)}
        assert transition.final_block_rule(NETWORK, first, zero, given) == rule and counted == signatures, rule
    monkeypatch.undo()
    # It applies nothing and reads no clock. A block that commits to another state passes, and `apply`
    # refuses it; a block dated a year after its parent passes too: `ahead` is asked with a clock.
    other_root = _final(world, 1, state_root="5a" * 48)
    assert transition.final_block_rule(NETWORK, first, zero, other_root) is None
    assert transition.apply(NETWORK, first, other_root["block"]) == {"valid": False, "rule": "wrong_state_root"}
    late = _final(world, 1, timestamp=zero["timestamp"] + 31_557_600)
    assert transition.final_block_rule(NETWORK, first, zero, late) is None
    assert transition.ahead(late["block"]["header"], zero["timestamp"]) is True
    assert (world.states, world.headers, world.blocks) == kept


# ---------------------------------------------------------------------------
# The text of the module
# ---------------------------------------------------------------------------

# What each function of this part is given.
GIVEN = {
    "draw_entry": ("state",),
    "proposer_draw": ("network_id", "entry", "round_"),
    "proposer": ("network_id", "state", "entry", "round_"),
    "lifted_by": ("network_id", "state", "block"),
    "header_rule": ("network_id", "state", "parent", "header", "lifted"),
    "propose_rule": ("network_id", "state", "parent", "message", "lifted"),
    "vote_signer_rule": ("network_id", "state", "vote", "lifted"),
    "vote_rule": ("network_id", "state", "vote", "lifted"),
    "weight_held": ("state", "validators"),
    "two_thirds": ("state", "validators"),
    "certificate_rule": ("network_id", "state", "certificate", "lifted"),
    "smallest_certificate": ("state", "certificate"),
    "final_block_rule": ("network_id", "state", "parent", "final_block"),
}
# The rules each function that judges can name, in the order in which it looks at them.
NAMED = {
    "_header_but_its_signature": ("not_this_level", "wrong_parent", "not_the_proposer"),
    "header_rule": ("wrong_header_signature",),                    # after those above
    "propose_rule": ("not_this_level", "not_the_proposer", "wrong_message_signature"),
    "vote_signer_rule": ("signer_not_a_validator", "wrong_message_signature"),
    "vote_rule": ("not_this_level",),
    "_certificate_but_its_signatures": ("not_this_level", "signer_not_a_validator", "no_quorum"),
    "certificate_rule": ("wrong_message_signature",),              # after those above
    # Then what the three it asks name without a signature, then the signatures.
    "final_block_rule": ("not_the_certificate_of_the_block", "wrong_header_signature", "wrong_message_signature"),
}
SOURCE = (ROOT / "kern" / "transition.py").read_text(encoding="utf-8")


def _part() -> list:
    """The functions of the module that stand after `ahead`: the part of the consensus."""
    functions = [node for node in ast.parse(SOURCE).body if isinstance(node, ast.FunctionDef)]
    return functions[[function.name for function in functions].index("ahead") + 1:]


def test_the_module_holds_what_the_consensus_asks_of_a_state_under_these_names():
    part = {function.name: function for function in _part()}
    assert [name for name in part if not name.startswith("_")] == list(GIVEN)
    for name, given in GIVEN.items():
        function = getattr(transition, name)
        parameters = inspect.signature(function).parameters
        assert tuple(parameters) == given, name
        # No argument turns a verification off: every one is required and has its place, and none is a
        # switch. What is verified does not depend on how a function is called. The one that can be left out is
        # `lifted`, what `lifted_by` says of a block: left out, it is nobody, and the rule refuses more.
        for parameter in parameters.values():
            if parameter.name == "lifted":
                assert parameter.default is transition.NOBODY and not transition.NOBODY.validators, name
                assert parameter.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD and list(parameters)[-1] == "lifted"
                continue
            assert parameter.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD, (name, parameter.name)
            assert parameter.default is inspect.Parameter.empty, (name, parameter.name)
            assert parameter.annotation not in ("bool", bool), (name, parameter.name)
        # Each one says which text it holds.
        said = " ".join((function.__doc__ or "").split())
        assert "section 9.6" in said or "section 4.1" in said or "section 9.7" in said or "section 9.12" in said, name
        # And those that judge on the state before the block name the page that says so.
        if name in ("proposer", "header_rule", "propose_rule", "vote_rule", "certificate_rule", "final_block_rule"):
            assert "the state before the block" in said and "docs/consensus-wire.md" in said, name
    assert "2^64" in " ".join((transition.two_thirds.__doc__ or "").split())
    # The rules: one family, and each function that judges names those it says it names, in its order.
    assert transition.CONSENSUS_RULES == ("not_this_level", "wrong_parent", "not_the_proposer",
                                          "wrong_header_signature", "signer_not_a_validator", "no_quorum",
                                          "wrong_message_signature", "not_the_certificate_of_the_block")
    returned = {}
    for name, rules in NAMED.items():
        returned[name] = tuple(dict.fromkeys(
            node.value.value for node in ast.walk(part[name]) if isinstance(node, ast.Return)
            and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)))
        assert returned[name] == rules, name
        said = " ".join((getattr(transition, name).__doc__ or "").split())
        before = NAMED.get({"header_rule": "_header_but_its_signature",
                            "certificate_rule": "_certificate_but_its_signatures"}.get(name, ""), ())
        assert all(f"`{rule}`" in said for rule in before + rules), name
    assert {rule for rules in returned.values() for rule in rules} == set(transition.CONSENSUS_RULES)
    # No other function of the part names a rule, and none names a rule of another family.
    for name, function in part.items():
        if name not in NAMED:
            assert not [node for node in ast.walk(function) if isinstance(node, ast.Return)
                        and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str)], name


def test_the_names_of_the_rules_of_the_consensus_are_names_of_no_other_rule():
    """Section 9.6 gives these names, with what each rule holds, and the
    vectors whose signatures are real name them. They are one family: a
    name of it is the name of no rule of a schema, of a block or of an
    operation, and `wrong_level`, which `apply` says of a whole block,
    stays the name of that rule alone. The document gives them in section
    9.6 and nowhere else, and neither the note nor a vector of the schemas
    or of the profile names them."""
    vectors = json.loads((ROOT / "tests" / "vectors" / "kern" / "schemas.json").read_text(encoding="utf-8"))
    families = {name: vectors[name] for name in vectors if name == "rules" or name.endswith("_rules")}
    assert len(families) >= 12 and sum(len(rules) for rules in families.values()) >= 76   # they were all read
    elsewhere = {rule for rules in families.values() for rule in rules} | set(schemas.RULES)
    elsewhere |= {rule for name in dir(transition) if name.endswith("_RULES") and name != "CONSENSUS_RULES"
                  for rule in getattr(transition, name)} | {transition.SIGNATURE_RULE, transition.EVIDENCE_RULE}
    assert "wrong_level" in elsewhere and "not_a_validator" in elsewhere and "wrong_signature" in elsewhere
    assert len(set(transition.CONSENSUS_RULES)) == 8 and not set(transition.CONSENSUS_RULES) & elsewhere
    document = (ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8")
    section = document[document.index("### 9.6 "):document.index("### 9.7 ")]
    note = (ROOT / "docs" / "hybrid-signatures.md").read_text(encoding="utf-8")
    go = (ROOT / "tests" / "vectors" / "kern" / "profile_check.go").read_text(encoding="utf-8")
    signed = (ROOT / "tests" / "vectors" / "kern" / "signed.json").read_text(encoding="utf-8")
    for rule in transition.CONSENSUS_RULES:
        assert f"`{rule}`" in section and document.count(rule) == section.count(rule), rule
        assert rule not in note, rule
        assert f'"{rule}"' in go and f'"{rule}"' in signed, rule
        assert rule not in json.dumps(vectors) and rule not in json.dumps(NOTE), rule
    # One word of these names stands in the document for another thing as well: the quorum of a vote of
    # governance is a quarter of the weights (section 9.17), and the vectors of those votes have a member of
    # that name. The function that says whether a certificate holds its two thirds is not called by that word.
    assert "quorum" in vectors["tallies"][0]["then"] and not hasattr(transition, "quorum")
    assert "A vote reaches its quorum when `4 * (yes + no)` is `total` or more." in document


def test_section_9_6_gives_each_function_its_rules_in_the_order_it_looks_at_them():
    """Section 9.6 names, for each object, the rules of the function that
    judges it, in its order. A vote is judged by `vote_rule`, then by
    `vote_signer_rule`, and a final block by its first rule, then by what
    `header_rule`, `cadence` and `certificate_rule` name before a
    signature, then by its signatures."""
    document = (ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8")
    section = document[document.index("### 9.6 "):document.index("### 9.7 ")]
    orders = {line[2:].partition(":")[0]: [word.strip("`,;.") for word in line.partition(":")[2].split()
                                           if word.startswith("`")]
              for line in section.splitlines() if line.startswith("- a ")}
    assert orders == {
        "a header (section 9.7)": list(NAMED["_header_but_its_signature"] + NAMED["header_rule"]),
        "a propose message": list(NAMED["propose_rule"]),
        "a vote": list(NAMED["vote_rule"] + NAMED["vote_signer_rule"]),
        "a certificate": list(NAMED["_certificate_but_its_signatures"] + NAMED["certificate_rule"]),
        "a final block (section 9.7)": [NAMED["final_block_rule"][0], *transition.CADENCE_RULES,
                                        *NAMED["final_block_rule"][1:]]}
    for rule in transition.CONSENSUS_RULES:
        assert sum(line.startswith(f"- `{rule}`: ") for line in section.splitlines()) == 1, rule
    said = " ".join(section.split())
    assert ("A header, a propose message, a vote and a certificate are judged on the state before their block: the "
            "state its parent left, or the first state for the block of level 1.") in said
    assert "the level after it with the new ones" in said


def test_what_the_consensus_asks_is_computed_in_whole_numbers_and_changes_nothing():
    """No function of the part divides, none holds a number with a point,
    none reads a clock or draws anything, and none writes to what it is
    given: the module is read for it, as tests/test_protected_parameters.py
    reads it for the constants."""
    for function in _part():
        for node in ast.walk(function):
            assert not isinstance(node, (ast.Div, ast.FloorDiv, ast.Pow, ast.Global, ast.Nonlocal)), function.name
            assert not (isinstance(node, ast.Constant) and isinstance(node.value, float)), function.name
            assert not (isinstance(node, ast.Name) and node.id in ("float", "round", "math", "divmod", "copy")), \
                function.name
            assert not isinstance(node, (ast.Delete, ast.AugAssign)) or isinstance(node.target, ast.Name), \
                function.name
            if isinstance(node, ast.Assign):
                targets = [part for target in node.targets
                           for part in (target.elts if isinstance(target, ast.Tuple) else [target])]
                assert all(isinstance(target, ast.Name) for target in targets), function.name
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                assert node.func.attr not in ("append", "extend", "insert", "remove", "pop", "popitem", "clear",
                                              "update", "setdefault", "sort", "reverse", "add", "discard"), \
                    function.name
    # The one remainder of the part is the modulo of the draw.
    remainders = [function.name for function in _part() for node in ast.walk(function) if isinstance(node, ast.Mod)]
    assert remainders == ["proposer"]


def test_the_module_says_what_it_gives_beside_apply_and_where_the_state_before_the_block_is_written():
    said = " ".join((transition.__doc__ or "").split())
    assert "The node uses this module" in said
    for name in ("header_rule", "propose_rule", "vote_rule", "certificate_rule", "final_block_rule",
                 "smallest_certificate", "proposer"):
        assert f"`{name}`" in said or f"{name}(" in said or f" {name}," in said or f" {name} " in said, name
    assert "`apply` does not check what the consensus checks of a block" in said
    assert "The module gives those beside it, as it gives `cadence`" in said
    assert "on the state before the block" in said
    # The page that says in which state the consensus reads its validators, quoted where the part begins:
    # the two sentences are sentences of that page.
    page = " ".join((ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8").split())
    comment = " ".join(line.lstrip("# ") for line in SOURCE.splitlines() if line.startswith("#"))
    for sentence in ("BFT vote weights, quorum verification and block validation all read it from the parent state",
                     "The certificate of a level is checked against the validators of that level, those of the "
                     "state after the block below it"):
        assert sentence in page and sentence in " ".join(comment.split()), sentence
    assert "docs/consensus-wire.md" in comment
    assert ("Proposer selection reads `draw_weights` from the same state, the weights the epoch opened with."
            ) in page
    # And the texts the functions hold are still what the module quotes of them.
    note = " ".join((ROOT / "docs" / "hybrid-signatures.md").read_text(encoding="utf-8").split())
    document = " ".join((ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8").split())
    drawn = " ".join((transition.proposer.__doc__ or "").split())
    sentence = ("the proposer is the first validator, in the order of that list, at which the running total of the "
                "weights exceeds it")
    assert sentence in note and sentence in drawn
    kept = " ".join((transition.smallest_certificate.__doc__ or "").split())
    assert "a certificate from which no signature can be taken away without losing the quorum" in document
    assert "a certificate from which no signature can be taken away without losing the quorum" in kept
    assert "Which of the valid signatures a certificate holds is not a rule" in document
    assert "is a choice of this module" in kept


# ---------------------------------------------------------------------------
# A small chain: every rule, and the weights of each level
# ---------------------------------------------------------------------------

def test_a_small_chain_passes_every_rule_and_each_block_is_weighed_by_the_state_before_it():
    """Three blocks of a network whose weights hold for periods of two
    blocks, whose epoch is one block long, and the wait before a delegation
    weighs one block. A delegation is made in the first: it weighs from the
    snapshot the second one takes when it ends (section 9.16, step 9). The
    block that ends the period is drawn and certified with the weights the
    period had, and the block after it with the new ones."""
    pairs = [identities_v1.identity(number) for number in range(4)]
    by_address = {pair.address: pair for pair in pairs}
    heavy, light, delegator = pairs[0], pairs[1:], identities_v1.identity(4)

    def carried(value: dict) -> list:
        """The first block holds the delegation, which is the first transaction of its account."""
        if value["level"] > 0:
            return []
        return [chain_v1.sent(delegator, "delegate_stake", 0, amount=30, params={"validator": heavy.address},
                              **chain_v1.carried(delegator))]

    links = chain_v1.chain(3, weight=10, funded={delegator.address: FUNDS}, transactions=carried,
                           constants={"epoch_blocks": 1, "weight_period_blocks": 2, "backup_key_delay_blocks": 1,
                                      "declaration_blocks": 1})
    assert len(links) == 3
    for link in links:
        value, parent, block, certificate = link["state"], link["parent"], link["block"], link["certificate"]
        header, before = block["header"], _same((value, parent, block, certificate))
        assert header["proposer"] == _drawn(value, parent)                   # the oracle, on the state before
        assert transition.header_rule(NETWORK, value, parent, header) is None
        assert transition.propose_rule(NETWORK, value, parent, link["proposal"]) is None
        assert transition.cadence(value["constants"], parent, header) is None
        assert transition.certificate_rule(NETWORK, value, certificate) is None
        assert transition.apply(NETWORK, value, block) == {"valid": True, "state": link["after"], "failed": []}
        assert transition.final_block_rule(NETWORK, value, parent, {"block": block, "certificate": certificate}) is None
        kept = transition.smallest_certificate(value, certificate)
        schemas.check("final block", {"block": block, "certificate": kept}, NETWORK)
        assert transition.certificate_rule(NETWORK, value, kept) is None and len(kept["signatures"]) < 4
        # None of them is judged by the state it leads to: that state is of its own level.
        assert transition.header_rule(NETWORK, link["after"], parent, header) == "not_this_level"
        assert transition.certificate_rule(NETWORK, link["after"], certificate) == "not_this_level"
        assert (value, parent, block, certificate) == before
    # The weights. The delegation is in the state after the first block, and weighs nothing yet: the second
    # block, which ends the period, is drawn and certified with the weights of the genesis. It takes the
    # snapshot when it ends: the third block is drawn and certified with the new weights.
    weights = [[entry["stake"] for entry in link["state"]["consensus_set"]] for link in links]
    assert weights == [[10, 10, 10, 10], [10, 10, 10, 10], [40, 10, 10, 10]]
    assert links[0]["after"]["delegations"][delegator.address]["amount"] == 30
    second, third = links[1], links[2]
    pair_of_them, three_light = [heavy, light[0]], light
    assert transition.certificate_rule(NETWORK, second["state"], chain_v1.certificate(
        second["block"], pair_of_them)) == "no_quorum"                      # 20 of 40
    assert transition.certificate_rule(NETWORK, second["state"], chain_v1.certificate(
        second["block"], three_light)) is None                              # 30 of 40
    assert transition.certificate_rule(NETWORK, third["state"], chain_v1.certificate(
        third["block"], pair_of_them)) is None                              # 50 of 70
    assert transition.certificate_rule(NETWORK, third["state"], chain_v1.certificate(
        third["block"], three_light)) == "no_quorum"                        # 30 of 70
    # The state the second block left would weigh that block otherwise: which of the two states is read
    # is what decides.
    addresses = [pair.address for pair in pair_of_them]
    assert transition.weight_held(second["state"], addresses) == (20, 40)
    assert transition.weight_held(second["after"], addresses) == (50, 70) and second["after"] is third["state"]
    assert transition.two_thirds(second["state"], addresses) is False and transition.two_thirds(
        second["after"], addresses) is True
    # And the draw: at the rounds at which the two snapshots name two validators on the entry of the third
    # level, the third block is the block of the one the new weights name.
    parent, entry = third["parent"], transition.draw_entry(third["state"])
    former = {**third["state"], "draw_weights": second["state"]["draw_weights"]}
    differing = [round_ for round_ in range(64) if _drawn(former, parent, round_) != _drawn(
        third["state"], parent, round_)]
    assert len(differing) > 8
    for round_ in differing[:4]:
        newly, formerly = by_address[_drawn(third["state"], parent, round_)], by_address[_drawn(
            former, parent, round_)]
        assert transition.proposer(NETWORK, third["state"], entry, round_) == newly.address
        assert transition.proposer(NETWORK, former, entry, round_) == formerly.address
        assert transition.header_rule(NETWORK, third["state"], parent, chain_v1.block(
            third["state"], parent, newly, [], round_)["header"]) is None
        assert transition.header_rule(NETWORK, third["state"], parent, chain_v1.block(
            third["state"], parent, formerly, [], round_)["header"]) == "not_the_proposer"
        assert transition.propose_rule(NETWORK, third["state"], parent, chain_v1.proposal(
            formerly, 3, round_, "5a" * 48)) == "not_the_proposer"


def test_a_slash_that_bites_lowers_a_weight_at_once_and_its_block_is_certified_with_the_weight_before():
    """Section 9.17: a slash waits for a boundary, and lowers the weight of a
    validator at once in the state that the block of that level leads
    to. The block of the report and that block are certified on the state
    before each, where the validator still weighs what it did; the block
    after them is certified with the lowered weight."""
    pairs = [identities_v1.identity(number) for number in range(4)]
    by_address = {pair.address: pair for pair in pairs}
    offender, reporter = pairs[0], pairs[1]
    first = chain_v1.first_state(list(zip(pairs, (67, 11, 11, 11))), {reporter.address: FUNDS},
                                 constants={"epoch_blocks": 1, "weight_period_blocks": 3,
                                            "backup_key_delay_blocks": 1, "declaration_blocks": 1})
    zero = state.first_header(chain_v1.genesis(first))
    one = chain_v1.block(first, zero, by_address[_drawn(first, zero)], [])
    states, blocks = [first, _led(first, one)], [None, one]
    # Two endorsements of level 1 by the same validator at the same round, for two blocks.
    votes = [chain_v1.vote(offender, "endorse", 1, 0, block_hash)
             for block_hash in (schemas.block_hash(NETWORK, one["header"]).hex(), "5a" * 48)]
    report = chain_v1.sent(reporter, "slash_consensus_equivocation", 0, params={"msg_a": votes[0], "msg_b": votes[1]})
    for transactions in ([report], [], []):                 # the block of the report, the one of the slash, one more
        value, parent = states[-1], blocks[-1]["header"]
        blocks.append(chain_v1.block(value, parent, by_address[_drawn(value, parent)], transactions))
        states.append(_led(value, blocks[-1]))
    assert [[entry["stake"] for entry in value["consensus_set"]] for value in states] == [
        [67, 11, 11, 11]] * 3 + [[47, 11, 11, 11]] * 2                                      # 30 in 100, rounded down
    # The block that holds the report and the one in which the slash bites: the offender alone holds 67 of 100 on
    # the state before each.
    for level in (2, 3):
        before, parent, block = states[level - 1], blocks[level - 1]["header"], blocks[level]
        alone = chain_v1.certificate(block, [offender])
        assert transition.certificate_rule(NETWORK, before, alone) is None
        assert transition.final_block_rule(NETWORK, before, parent, {"block": block, "certificate": alone}) is None
        assert transition.weight_held(before, [offender.address]) == (67, 100)
    # The block after them: 47 of 80 are not two thirds, and 58 of 80 are.
    lowered, four = states[3], blocks[4]
    assert transition.certificate_rule(NETWORK, lowered, chain_v1.certificate(four, [offender])) == "no_quorum"
    assert transition.certificate_rule(NETWORK, lowered, chain_v1.certificate(four, [offender, reporter])) is None
    assert transition.weight_held(lowered, [offender.address]) == (47, 80)
    # The validator that was slashed is still a validator, and still signs: no transaction removes one.
    assert transition.vote_rule(NETWORK, lowered, chain_v1.vote(offender, "endorse", 4, 0, "5a" * 48)) is None
    assert transition.header_rule(NETWORK, lowered, blocks[3]["header"], four["header"]) is None


def test_a_final_block_is_judged_with_the_certificate_of_that_block_and_no_other(world, monkeypatch):
    """The four points of the form of a final block are asked again by
    `final_block_rule`, before any signature is verified: a certificate of
    pre-endorsements, the certificate of another block of the level, one
    of a hash that nobody proposed, one of the hash of the block for
    another level, and one at a round before the payload round are not
    the certificate of the block."""
    first, zero = world.states[0], world.headers[0]
    final = _final(world, 1)
    block, named = final["block"], world.by_address[world.headers[1]["proposer"]]
    other = {"header": _signed(named, block["header"], timestamp=block["header"]["timestamp"] + 1),
             "transactions": block["transactions"]}
    assert schemas.block_hash(NETWORK, other["header"]) != schemas.block_hash(NETWORK, block["header"])
    nobody = "5a" * 48
    unproposed = {**final["certificate"], "block_hash": nobody, "signatures": {
        pair.address: chain_v1.vote(pair, "endorse", 1, 0, nobody)["signature"] for pair in world.pairs}}
    own = final["certificate"]["block_hash"]
    elsewhere = {**final["certificate"], "level": 2, "signatures": {
        pair.address: chain_v1.vote(pair, "endorse", 2, 0, own)["signature"] for pair in world.pairs}}
    later = chain_v1.block(first, zero, world.by_address[_drawn(first, zero, 3)], [], 3)
    for given in ({**final, "certificate": chain_v1.certificate(block, world.pairs, "preendorse")},
                  {**final, "certificate": chain_v1.certificate(other, world.pairs)},
                  {**final, "certificate": unproposed},
                  {**final, "certificate": elsewhere},
                  {"block": later, "certificate": chain_v1.certificate(later, world.pairs, round_=1)}):
        counted = _verifications(monkeypatch)
        assert transition.final_block_rule(NETWORK, first, zero, given) == "not_the_certificate_of_the_block"
        assert counted == []
        monkeypatch.undo()
        with pytest.raises(schemas.Refused):
            schemas.check("final block", given, NETWORK)
    # At its payload round and after it, the certificate of the block is its own.
    for round_ in (3, 4):
        assert transition.final_block_rule(NETWORK, first, zero, {
            "block": later, "certificate": chain_v1.certificate(later, world.pairs, round_=round_)}) is None


def _small():
    """Four validators of one weight on a first state, the header of its block of level 0, and the validator
    the draw names for level 1, at round 0."""
    pairs = [identities_v1.identity(number) for number in range(4)]
    first = chain_v1.first_state([(pair, 10) for pair in pairs])
    zero = state.first_header(chain_v1.genesis(first))
    named = next(pair for pair in pairs if pair.address == transition.proposer(
        NETWORK, first, transition.draw_entry(first), 0))
    return pairs, first, zero, named


def _resigned(signer, header: dict) -> dict:
    unsigned = {name: item for name, item in header.items() if name != "signature"}
    return {**unsigned, "signature": schemas.sign_header(signer, unsigned)}


def test_a_header_is_verified_with_the_key_of_its_level_and_not_with_the_last_one_of_the_registry():
    """A registry that runs ahead, which no state holds: an entry current
    from level 2 is not the key of a header of level 1, even when it is the
    last one of its address. The same as for a vote."""
    pairs, first, zero, named = _small()
    later = identities_v1.identity(5)
    header = chain_v1.block(first, zero, named, [])["header"]
    brought = {"from": 2, "public_key": keys.public_key_text(later.public_key),
               "backup_key": chain_v1.carried(named)["backup_key"]}
    ahead = {**first, "keys": {**first["keys"], named.address: [*first["keys"][named.address], brought]}}
    assert transition.header_rule(NETWORK, first, zero, header) is None
    assert transition.header_rule(NETWORK, ahead, zero, header) is None
    assert transition.header_rule(NETWORK, ahead, zero, _resigned(later, header)) == "wrong_header_signature"


def test_a_proposer_that_has_no_key_at_the_level_of_its_header_signed_nothing():
    """A proposer that the draw names and that has no key at that level,
    which no state holds: nothing verifies its signature."""
    pairs, first, zero, named = _small()
    header = chain_v1.block(first, zero, named, [])["header"]
    for registry in ({address: entries for address, entries in first["keys"].items() if address != named.address},
                     {**first["keys"], named.address: []},
                     {**first["keys"], named.address: [{**first["keys"][named.address][0], "from": 2}]}):
        assert transition.header_rule(NETWORK, {**first, "keys": registry}, zero, header) == "wrong_header_signature"


def test_the_certificate_a_node_keeps_is_of_the_kind_it_was_given():
    """The fields the votes share are kept as they are: a certificate
    of pre-endorsements, the proof that travels with a block proposed
    again, stays of its kind."""
    pairs, first, zero, named = _small()
    block = chain_v1.block(first, zero, named, [])
    for kind in ("preendorse", "endorse"):
        whole = chain_v1.certificate(block, pairs, kind, 3)
        kept = transition.smallest_certificate(first, whole)
        assert (kept["kind"], kept["level"], kept["round"], kept["block_hash"]) == (
            kind, whole["level"], 3, whole["block_hash"])
        assert transition.certificate_rule(NETWORK, first, kept) is None
