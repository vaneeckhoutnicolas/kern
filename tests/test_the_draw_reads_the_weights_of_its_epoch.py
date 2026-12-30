# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The draw of the proposers of an epoch reads weights that hold for the epoch.

A state holds two lists of weights (docs/api-stability.md, section 9.12).
`consensus_set` is what the votes and the certificates count: the end of a
delegation and a slash lower it at once. `draw_weights` is what the draw of
the proposers reads (section 9.6), and nothing else reads it: the block that
takes the snapshot of an epoch writes it when it opens, from the state before
its transactions (section 9.16, step 1), and it stands until the next one
does. What holds it here:

- through an epoch whose blocks end delegations, bond others and slash a
  validator, each level and each round has the proposer that the opening of
  the epoch gave it, while the weights of the votes come down;
- whatever ends of delegations a block takes among those that wait, the
  draws after it are the same;
- whatever the block that takes the snapshot holds, applied or built one
  transaction at a time, the draws of the epoch it opens are the same: they
  count what stood before it;
- the first epoch reads the weights of the genesis, whose `draw_weights` is
  its `consensus_set`;
- a validator that was slashed proposes where the opening named it, and the
  votes for its block are counted with the weights of the moment;
- each whole block of the vectors writes the list at its opening when its
  level is a multiple of `epoch_blocks`, and leaves it as it is otherwise.
"""

from __future__ import annotations

import copy
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
import schema_vectors as sv
from kern import keys, schemas, transition
from kern import state as kern_state
from kern.ledger import GenesisRefused, read_genesis
from test_transition import FILE, read  # noqa: F401  (the vectors, read once)

NETWORK = identities_v1.NETWORK
EPOCH = 8                                                   # the levels of an epoch
ROUNDS = 6                                                  # the rounds of a level that are looked at
STAKE, PART = 1_000_000_000, 7_000_000                      # what a validator stakes, what a delegator bonds
VALIDATORS = [identities_v1.identity(number) for number in range(230, 235)]
DELEGATORS = [identities_v1.identity(number) for number in range(235, 245)]
SENDER = identities_v1.identity(245)
PAIRS = {pair.address: pair for pair in VALIDATORS}


class Chain:
    """A chain of whole blocks, each applied by `kern.transition.apply`: the
    state, the header of the last block, and the nonce of each sender."""

    def __init__(self) -> None:
        funded = {pair.address: chain_v1.FUNDS for pair in (*DELEGATORS, SENDER)}
        self.state = chain_v1.first_state([(pair, STAKE) for pair in VALIDATORS], funded,
                                          constants={"epoch_blocks": EPOCH, "delegation_unbonding_blocks": 10 * EPOCH})
        self.parent = kern_state.first_header(chain_v1.genesis(self.state))
        self.nonces: dict = {}

    def sent(self, pair, kind: str, **fields) -> dict:
        nonce = self.nonces.get(pair.address, 0)
        self.nonces[pair.address] = nonce + 1
        return chain_v1.sent(pair, kind, nonce, **fields, **(chain_v1.carried(pair) if nonce == 0 else {}))

    def bond(self, pair, validator, amount: int = PART) -> dict:
        return self.sent(pair, "delegate_stake", amount=amount, params={"validator": validator.address})

    def slash(self, validator) -> dict:
        """The report of two votes of a validator at one round of the level of the state."""
        level = self.state["level"]
        first, second = (chain_v1.vote(validator, "endorse", level, 0, pair * 48) for pair in ("11", "22"))
        return self.sent(SENDER, "slash_consensus_equivocation", params={"msg_a": first, "msg_b": second})

    def block(self, transactions) -> dict:
        named = PAIRS[drawn(self.state)[0]]
        return chain_v1.block(self.state, self.parent, named, transactions)

    def append(self, *transactions) -> None:
        block = self.block(transactions)
        answer = transition.apply(NETWORK, self.state, block)
        assert answer["valid"] and answer["failed"] == [], answer
        self.state, self.parent = answer["state"], block["header"]


def drawn(state: dict, ahead: int = 0) -> list:
    """The proposer of each round of the level `ahead` levels after the next one, as this state draws them."""
    there = {**state, "level": state["level"] + ahead}
    return [transition.proposer(NETWORK, there, transition.draw_entry(there), round_) for round_ in range(ROUNDS)]


def plan(state: dict, levels: int) -> list:
    return [drawn(state, ahead) for ahead in range(levels)]


def weights(state: dict, name: str = "consensus_set") -> dict:
    return {entry["address"]: entry["stake"] for entry in state[name]}


def backing(state: dict) -> list:
    """What backs each validator: its stake and the delegations to it that stand."""
    return [{"address": entry["address"], "stake": entry["stake"] + sum(
        held["amount"] for held in state["delegations"].values() if held["validator"] == entry["address"])}
        for entry in state["validators"]]


def _opened() -> Chain:
    """The first level of the second epoch, with the ten delegations of the first counted, two to a validator."""
    chain = Chain()
    chain.append(*(chain.bond(pair, VALIDATORS[number % 5]) for number, pair in enumerate(DELEGATORS)))
    for _ in range(EPOCH - 1):
        chain.append()
    assert chain.state["level"] == EPOCH and set(weights(chain.state).values()) == {STAKE + 2 * PART}
    return chain


def test_the_proposers_of_an_epoch_are_those_its_opening_gave_whatever_its_blocks_do_to_the_weights():
    """Seven blocks: five end a delegation, one of them bonds another, one
    slashes a validator. The weights of the votes change at each of them,
    and no proposer of the epoch does. The snapshot after them counts what
    they left."""
    chain = _opened()
    planned, opened = plan(chain.state, EPOCH), copy.deepcopy(chain.state["draw_weights"])
    waiting = list(DELEGATORS)
    lowered = {}
    for step in range(EPOCH - 1):
        before = weights(chain.state)
        transactions = [chain.sent(waiting.pop(0), "undelegate_stake")] if step != 3 else [chain.slash(VALIDATORS[0])]
        if step == 2:
            transactions.append(chain.bond(SENDER, VALIDATORS[1], 3))
        chain.append(*transactions)
        lowered[step] = weights(chain.state) != before
        assert plan(chain.state, EPOCH - 1 - step) == planned[step + 1:], step
        assert chain.state["draw_weights"] == opened, step
    assert list(lowered.values()) == [True] * (EPOCH - 1)
    standing = backing(chain.state)
    chain.append()                                                          # the block that takes the snapshot
    assert chain.state["draw_weights"] == standing == chain.state["consensus_set"] != opened


def test_the_draws_after_a_block_are_the_same_whatever_ends_of_delegations_it_takes():
    """Ten ends of delegations wait, and a block is built and applied for
    each of forty of their 1,024 subsets: none of them, each one alone, all
    ten, and twenty eight drawn from a seed. The blocks leave different
    weights to the votes, and the same draws for the rest of the epoch."""
    chain = _opened()
    ends = [chain.sent(pair, "undelegate_stake") for pair in DELEGATORS]
    planned, rng = plan(chain.state, EPOCH), random.Random(20261230)
    subsets = [[], *([end] for end in ends), ends]
    subsets += [rng.sample(ends, rng.randrange(2, 10)) for _ in range(28)]
    left = set()
    for taken in subsets:
        answer = transition.apply(NETWORK, chain.state, chain.block(taken))
        assert answer["valid"] and answer["failed"] == []
        assert plan(answer["state"], EPOCH - 1) == planned[1:], len(taken)
        left.add(tuple(weights(answer["state"]).values()))
    assert len(left) >= 25                                  # two ends to one validator leave the same weights


def test_the_draws_of_an_epoch_count_what_stood_before_the_block_that_takes_its_snapshot():
    """Three blocks of the level that takes the snapshot: one holds nothing,
    one ends four delegations, one bonds a large amount. The weights of the
    votes that they leave differ. The draws of the epoch they open do not:
    `draw_weights` is what stood in the state before them. A block applied
    and the same block built one transaction at a time write the same."""
    chain = Chain()
    chain.append(*(chain.bond(pair, VALIDATORS[number % 5]) for number, pair in enumerate(DELEGATORS)))
    for _ in range(EPOCH - 2):
        chain.append()
    assert chain.state["level"] == EPOCH - 1 and weights(chain.state) == {pair.address: STAKE for pair in VALIDATORS}
    standing, plans, left = backing(chain.state), set(), set()
    ends = [chain.sent(pair, "undelegate_stake") for pair in DELEGATORS[:4]]
    for taken in ([], ends, [chain.bond(SENDER, VALIDATORS[2], 40 * PART)]):
        block = chain.block(taken)
        answer = transition.apply(NETWORK, chain.state, block)
        assert answer["valid"] and answer["failed"] == []
        assert answer["state"]["draw_weights"] == standing
        building = transition.begin(NETWORK, chain.state, block["header"]["proposer"],
                                    parent_hash=block["header"]["parent_hash"])
        assert [building.offer(tx) for tx in taken] == [(transition.TAKEN, None)] * len(taken)
        done = building.finish()
        assert done["state"] == answer["state"] and done["state_root"] == block["header"]["state_root"]
        plans.add(str(plan(answer["state"], EPOCH)))
        left.add(str(answer["state"]["consensus_set"]))
    assert len(plans) == 1 and len(left) == 3


def test_the_first_epoch_reads_the_weights_of_the_genesis():
    """A first state holds as `draw_weights` its `consensus_set`: the draws
    of the first epoch are fixed by the genesis, and a slash in it moves none
    of them. A genesis that holds other weights there is refused."""
    chain = Chain()
    assert chain.state["draw_weights"] == chain.state["consensus_set"] == chain.state["validators"]
    genesis = chain_v1.genesis(chain.state)
    assert read_genesis(keys.canonical_json(genesis)) == genesis
    other = [{**entry, "stake": entry["stake"] - (number == 1)}
             for number, entry in enumerate(chain.state["draw_weights"])]
    with pytest.raises(GenesisRefused, match="draw_weights"):
        read_genesis(keys.canonical_json({**genesis, "state": {**chain.state, "draw_weights": other}}))
    planned = plan(chain.state, EPOCH)
    chain.append()
    chain.append(chain.slash(VALIDATORS[3]))
    assert weights(chain.state)[VALIDATORS[3].address] < STAKE
    assert plan(chain.state, EPOCH - 2) == planned[2:]


def test_a_validator_that_was_slashed_proposes_where_the_opening_named_it_and_votes_count_the_weights_of_the_moment():
    """The header of a block is judged with the proposer that `draw_weights`
    names, a validator slashed since the opening included. The certificate
    of the block is judged with `consensus_set`: signatures that hold more
    than two thirds of one list and not of the other are counted by it."""
    chain = _opened()
    named = PAIRS[drawn(chain.state, 1)[0]]
    chain.append(chain.slash(named))
    assert weights(chain.state)[named.address] < weights(chain.state, "draw_weights")[named.address]
    block = chain.block([])
    assert block["header"]["proposer"] == named.address
    assert transition.header_rule(NETWORK, chain.state, chain.parent, block["header"]) is None
    skewed = {**chain.state, "draw_weights": [{**entry, "stake": 10**15 if number == 4 else 1}
                                              for number, entry in enumerate(chain.state["draw_weights"])]}
    assert transition.certificate_rule(NETWORK, skewed, chain_v1.certificate(block, VALIDATORS[:4])) is None
    assert transition.certificate_rule(NETWORK, skewed, chain_v1.certificate(block, VALIDATORS[4:])) == "no_quorum"
    assert set(drawn(skewed)) == {VALIDATORS[4].address}                    # the draw counts the other list


def test_each_whole_block_of_the_vectors_writes_the_list_when_it_opens_an_epoch_and_only_then(read):  # noqa: F811
    vectors, objects = read["vectors"], read["objects"]
    written = kept = moved = 0
    for record in FILE["transitions"]:
        if "rule" in record:
            continue
        before = objects[record["from"]]
        after = vectors.edited(before, record["then"]["remove"], record["then"]["set"])
        opens = after["level"] % before["constants"]["epoch_blocks"] == 0
        assert after["draw_weights"] == (backing(before) if opens else before["draw_weights"]), record["why"]
        written, kept = written + opens, kept + (not opens)
        moved += opens and after["draw_weights"] != after["consensus_set"]
    assert written >= 8 and kept >= 20 and moved >= 2, (written, kept, moved)
