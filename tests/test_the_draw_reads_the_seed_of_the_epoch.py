# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The draw of the proposers of a level reads the seed of its epoch.

The draw of a round of level `n` reads the state of level `n` - 1: its
weights, `draw_weights`, and its seed, `draw_hash`. The entry of the
draw is the seed, its last 8 bytes XORed with `n` (kern.transition.draw_entry),
and the number is the first 8 bytes of H("kern.proposer", entry || round)
(docs/api-stability.md, section 9.6). The block that takes the
snapshot of an epoch writes the hash of its parent there (section 9.16,
step 8), and a first state holds 48 bytes of zeros. What holds it here:

- the entry is the seed with its last 8 bytes XORed with the level, at the
  ends of the range of a level;
- the proposer of a block does not choose the proposer of the next one:
  blocks of level 1 that differ by a signature made again, or by their
  transactions, leave the same draw for every round of level 2;
- the block that takes the snapshot writes the hash of its parent as the
  seed, whether it is applied or built one transaction at a time, and a
  building that takes it is given that hash, or raises;
- a first state holds the seed of zeros, and so does a genesis the program
  writes: a node reads no genesis that holds another.
"""

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import chain_v1
import genesis_v1
import identities_v1
from kern import keys, schemas, transition
from kern import state as kern_state
from kern.ledger import GenesisRefused, Ledger, read_genesis

NETWORK = identities_v1.NETWORK
INT_MAX = 2**63 - 1
VALIDATORS = [identities_v1.identity(number) for number in range(150, 154)]
SENDER, PAYEE = identities_v1.identity(155), identities_v1.identity(156)


def _chain(**constants) -> Ledger:
    state = chain_v1.first_state([(pair, chain_v1.STAKE) for pair in VALIDATORS],
                                 {SENDER.address: chain_v1.FUNDS}, constants=constants)
    return Ledger(chain_v1.genesis(state))


def _proposer(chain: Ledger, round_: int = 0):
    return next(pair for pair in VALIDATORS if pair.address == chain.proposer(round_))


def _appended(chain: Ledger, transactions: list) -> dict:
    block = chain_v1.block(chain.state, chain.head, _proposer(chain), transactions)
    chain.append({"block": block, "certificate": chain_v1.certificate(block, VALIDATORS)}, chain_v1.MOMENT + 10**6)
    return block


def test_the_entry_of_a_level_is_the_seed_with_its_last_eight_bytes_xored_with_the_level():
    seed = bytes(range(48))
    for level in (1, 2, 255, 256, 2**32, 2**63):
        entry = transition.draw_entry({"draw_hash": seed.hex(), "level": level - 1})
        assert entry[:40] == seed[:40] and len(entry) == 48
        assert int.from_bytes(entry[40:], "big") == int.from_bytes(seed[40:], "big") ^ level, level
    zeros = transition.draw_entry({"draw_hash": "00" * 48, "level": INT_MAX - 1})
    assert zeros == bytes(40) + INT_MAX.to_bytes(8, "big")


def test_the_proposer_of_a_block_does_not_choose_who_proposes_the_block_after_it():
    """Blocks of level 1 that differ only by the signature of their one
    transaction, made again, or that hold another transaction: their hashes
    differ, and the draws of level 2 do not, at any round."""
    hashes, draws = set(), set()
    for amount, times in ((1, 3), (2, 1), (3, 1)):
        for _ in range(times):
            chain = _chain()
            sent = chain_v1.sent(SENDER, "transfer", 0, recipient=PAYEE.address, amount=amount,
                                 **chain_v1.carried(SENDER))
            hashes.add(chain.block_hash(_appended(chain, [sent])["header"]))
            draws.add(tuple(chain.proposer(round_) for round_ in range(12)))
    assert len(hashes) == 5 and len(draws) == 1
    assert len(set(next(iter(draws)))) > 1                     # the rounds of one level still draw their own


def test_the_block_that_takes_the_snapshot_writes_the_hash_of_its_parent_as_the_seed():
    """An epoch of two blocks: the block of level 1 leaves the seed of the
    first state, the block of level 2 takes the snapshot and writes the
    hash of the block of level 1, which the draws of levels 3 and 4 read."""
    chain = _chain(epoch_blocks=2, delegation_unbonding_blocks=2)
    assert chain.state["draw_hash"] == "00" * 48 == genesis_v1.FIRST_DRAW_HASH
    first = _appended(chain, [])
    assert chain.state["draw_hash"] == "00" * 48
    _appended(chain, [])
    assert chain.state["draw_hash"] == chain.block_hash(first["header"])
    entry = transition.draw_entry(chain.state)
    assert entry == bytes.fromhex(chain.state["draw_hash"])[:40] + (
        int.from_bytes(bytes.fromhex(chain.state["draw_hash"])[40:], "big") ^ 3).to_bytes(8, "big")
    assert chain.proposer(0) == transition.proposer(NETWORK, chain.state, entry, 0)
    third = _appended(chain, [])
    assert chain.state["draw_hash"] == chain.block_hash(first["header"])     # level 3 takes no snapshot
    _appended(chain, [])
    assert chain.state["draw_hash"] == chain.block_hash(third["header"])


def test_a_building_that_takes_the_snapshot_writes_the_seed_it_is_given_and_raises_without_it():
    chain = _chain(epoch_blocks=2, delegation_unbonding_blocks=2)
    first = _appended(chain, [])
    proposer = _proposer(chain).address
    building = transition.begin(NETWORK, chain.state, proposer, parent_hash=chain.head_hash)
    done = building.finish()
    assert done["state"]["draw_hash"] == chain.block_hash(first["header"]) == chain.head_hash
    built = chain.build(proposer, 0, chain.head["timestamp"] + 1, [])
    block = built.signed(schemas.sign_header(_proposer(chain), built.header))
    applied = transition.apply(NETWORK, chain.state, block)
    assert applied["valid"] and applied["state"]["draw_hash"] == chain.head_hash
    with pytest.raises(ValueError, match="hash of its parent"):
        transition.begin(NETWORK, chain.state, proposer).finish()


def test_a_genesis_the_program_writes_holds_the_seed_of_zeros():
    state = genesis_v1.first_state(NETWORK, "kern-test", "json", chain_v1.address("the treasury"),
                                   [chain_v1.address(f"guardian {number}") for number in range(3)],
                                   [(pair.public_key, pair.backup_key, chain_v1.STAKE) for pair in VALIDATORS],
                                   {}, chain_v1.PARAMETERS, chain_v1.CONSTANTS)
    assert state["draw_hash"] == "00" * 48
    kern_state.check("state", state, NETWORK)


@pytest.mark.parametrize("seed", ["11" * 48, "00" * 47 + "01", "01" + "00" * 47])
def test_a_genesis_that_holds_another_seed_is_refused(seed):
    """The seed of the first epoch is 48 bytes of zeros, a rule of the
    genesis (section 9.15): a node reads no genesis whose first state holds
    another."""
    genesis = chain_v1.genesis(_chain().state)
    assert read_genesis(keys.canonical_json(genesis)) == genesis
    with pytest.raises(GenesisRefused, match="draw_hash"):
        read_genesis(keys.canonical_json({**genesis, "state": {**genesis["state"], "draw_hash": seed}}))
