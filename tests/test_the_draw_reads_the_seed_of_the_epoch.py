# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The draw of the proposers of a level reads the seed of its epoch.

The draw of a round of level `n` reads the state of level `n` - 1: its
weights, `draw_weights`, and its seed, `draw_seed`. The entry of the
draw is the seed, its last 8 bytes XORed with `n` (kern.transition.draw_entry),
and the number is the first 8 bytes of H("kern.proposer", entry || round)
(docs/api-stability.md, section 9.6). Each block writes one bit in
`draw_bits`, the last one of the hash of its parent, and the block that
ends an epoch makes the seed of those bits (section 9.16,
step 9). A first state holds 48 bytes of zeros in both. What holds it here:

- the entry is the seed with its last 8 bytes XORed with the level, at the
  ends of the range of a level;
- the proposer of a block does not choose the proposer of the next one:
  blocks of level 1 that differ by a signature made again, or by their
  transactions, leave the same draw for every round of level 2;
- every block adds the last bit of the hash of its parent, and nothing else
  of it, and 384 of them are kept: the seed of an epoch is what they are when
  the one before it ends;
- every block that is built has a `draw_salt` of its own, drawn from the
  generator of the system, and the block of level 0 holds zeros: whoever
  proposes a block chooses its bit, and cannot work out those of the blocks
  after it;
- two seeds that differ by the bits of the latest blocks name the same
  proposers in another order;
- a block built one transaction at a time writes the same, and a building
  is given the hash of its parent, or raises;
- a first state holds a seed and bits of zeros, and so does a genesis the
  program writes: a node reads no genesis that holds others.
"""

import random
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
        entry = transition.draw_entry({"draw_seed": seed.hex(), "level": level - 1})
        assert entry[:40] == seed[:40] and len(entry) == 48
        assert int.from_bytes(entry[40:], "big") == int.from_bytes(seed[40:], "big") ^ level, level
    zeros = transition.draw_entry({"draw_seed": "00" * 48, "level": INT_MAX - 1})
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


def _last_bit(block_hash: str) -> int:
    return bytes.fromhex(block_hash)[-1] % 2


def test_every_block_writes_one_bit_of_its_parent_and_the_end_of_an_epoch_makes_the_seed_of_them():
    """An epoch of two blocks. Each block doubles the number that `draw_bits`
    is and adds the last bit of the hash of its parent; the blocks of the
    levels 2 and 4 end an epoch, and their `draw_bits` is the seed that the
    draws of the two levels after them read."""
    chain = _chain(epoch_blocks=2)
    assert chain.state["draw_seed"] == chain.state["draw_bits"] == "00" * 48 == genesis_v1.FIRST_DRAW_SEED
    bits, seed, written = 0, "00" * 48, set()
    for level in range(1, 13):
        parent = chain.head_hash
        _appended(chain, [])
        bits = 2 * bits + _last_bit(parent)
        written.add(_last_bit(parent))
        assert chain.state["draw_bits"] == bits.to_bytes(48, "big").hex(), level
        seed = chain.state["draw_bits"] if level % 2 == 0 else seed
        assert chain.state["draw_seed"] == seed, level
        entry = transition.draw_entry(chain.state)
        assert entry == bytes.fromhex(seed)[:40] + (
            int.from_bytes(bytes.fromhex(seed)[40:], "big") ^ (level + 1)).to_bytes(8, "big")
        assert chain.proposer(0) == transition.proposer(NETWORK, chain.state, entry, 0)
    assert written == {0, 1}


def test_the_bits_of_the_last_384_blocks_are_kept_and_no_more():
    """The number is of 384 bits: the bit of the oldest block goes when a new
    one enters."""
    state = {**_chain().state, "draw_bits": "80" + "00" * 46 + "01"}
    for parent, left in (("ab" * 48, "00" * 47 + "03"), ("aa" * 48, "00" * 47 + "02"),
                         ("ff" * 47 + "fe", "00" * 47 + "02")):
        done = transition.begin(NETWORK, state, VALIDATORS[0].address, parent_hash=parent).finish()
        assert (done["state"]["draw_bits"], done["state"]["draw_seed"]) == (left, "00" * 48)


def test_each_block_that_is_built_has_a_salt_of_its_own_and_the_block_of_level_0_has_zeros():
    """The same proposer builds the same block 20 times, at one moment and
    with no transaction: 20 values of `draw_salt`, of 16 bytes from the
    generator of the system, 20 hashes, and both bits. Nothing else of the
    headers differs."""
    chain = _chain()
    assert chain.head["draw_salt"] == "00" * 16 == kern_state.FIRST_DRAW_SALT and chain.head["level"] == 0
    proposer = _proposer(chain).address
    built = [chain.build(proposer, 0, chain.head["timestamp"] + 1, []).header for _ in range(20)]
    assert len({header["draw_salt"] for header in built}) == 20 == len({chain.block_hash(header) for header in built})
    assert all(len(bytes.fromhex(header["draw_salt"])) == 16 for header in built)
    assert len({str({**header, "draw_salt": ""}) for header in built}) == 1
    assert {_last_bit(chain.block_hash(header)) for header in built} == {0, 1}         # but once in 500,000 runs
    source = (Path(kern_state.__file__).parent / "ledger.py").read_text(encoding="utf-8")
    assert source.count('"draw_salt": drawn_salt()') == 1
    assert source.count("return os.urandom(schemas.DRAW_SALT_BYTES).hex()") == 1


def test_who_touches_one_block_cannot_work_out_the_bits_of_the_blocks_after_it():
    """An epoch of eight blocks. The block of level 4 is in the hands of its
    proposer, or of whoever sends it a transfer: variants of it, that differ
    by their moment or by the amount. Three honest blocks follow, empty and
    dated a second apart, so that everything of them can be foreseen but
    their `draw_salt`.

    Were that foreseen too, zeros here, each variant would settle the four
    bits, and trying them would choose among all the seeds. With values that
    are drawn, each variant leaves its own bit and says nothing of the three
    others: over 160 draws, every one of their eight combinations comes, for
    each variant."""
    chain = _chain(epoch_blocks=8)
    for _ in range(3):
        _appended(chain, [])
    base, parent, network = chain.state, chain.head, chain.network_id
    drawing = random.Random(1230)

    def built(state: dict, before: dict, moment: int, transactions: list, salt: str) -> tuple:
        """The next block as `Ledger.build` builds it: the state it leaves, and its header."""
        proposer = transition.proposer(network, state, transition.draw_entry(state), 0)
        building = transition.begin(network, state, proposer,
                                    parent_hash=schemas.block_hash(network, before).hex())
        assert [building.offer(tx) for tx in transactions] == [(transition.TAKEN, None)] * len(transactions)
        done = building.finish()
        return done["state"], {
            "version": 1, "level": done["state"]["level"], "payload_round": 0, "timestamp": moment,
            "parent_hash": schemas.block_hash(network, before).hex(), "state_root": done["state_root"],
            "txs_root": schemas.txs_root(network, transactions).hex(),
            "witness_root": schemas.witness_root(network, transactions).hex(), "draw_salt": salt, "proposer": proposer}

    def seed(variant: tuple, salts: list) -> str:
        """The bits of the four blocks, once the block that ends the epoch has taken them."""
        state, header = variant
        for salt in (*salts, "00" * 16):
            state, header = built(state, header, header["timestamp"] + 1, [], salt)
        assert state["level"] == 8 and state["draw_seed"] == state["draw_bits"]
        return f"{int(state['draw_seed'], 16) % 16:04b}"

    moved = [chain_v1.sent(SENDER, "transfer", 0, recipient=PAYEE.address, amount=amount, **chain_v1.carried(SENDER))
             for amount in range(1, 21)]
    dated = [built(base, parent, parent["timestamp"] + 1 + ahead, [], "00" * 16) for ahead in range(40)]
    paid = [built(base, parent, parent["timestamp"] + 1, [tx], "00" * 16) for tx in moved]
    foreseen = [{seed(variant, ["00" * 16] * 3) for variant in variants} for variants in (dated, paid)]
    assert len(foreseen[0]) >= 12 and len(foreseen[1]) >= 4        # of 16, by 40 and 20 trials
    for variant in (*dated[:2], *paid[:2]):
        own = str(_last_bit(schemas.block_hash(network, variant[1]).hex()))
        seen = [seed(variant, [drawing.randbytes(16).hex() for _ in range(3)]) for _ in range(160)]
        assert {bits[0] for bits in seen} == {own} and len({bits[1:] for bits in seen}) == 8


def test_two_seeds_that_differ_by_their_last_bits_name_the_same_proposers_in_another_order():
    """The level is combined with the last 8 bytes of the seed, where the
    latest bits enter: the entry of a level under a seed is that of another
    level under a seed that differs there. The 2^k seeds that the proposers
    of the last k blocks choose among name the same proposers in each group
    of 2^k levels, at every round. Over 1,440 levels, a validator that holds
    a tenth of the weights has the same number of them within 2, whichever of
    the 32 seeds of the last five blocks is taken."""
    drawing = random.Random(57)
    weights = [{"address": chain_v1.address(f"validator {number}"), "stake": 10**6} for number in range(10)]

    def named(bits: int, level: int, round_: int = 0) -> str:
        there = {"draw_weights": weights, "draw_seed": f"{bits:096x}", "level": level - 1}
        return transition.proposer(NETWORK, there, transition.draw_entry(there), round_)

    for _ in range(200):
        bits, level, other = drawing.getrandbits(384), drawing.getrandbits(40), drawing.getrandbits(40)
        entry, moved = (transition.draw_entry({"draw_seed": f"{seed:096x}", "level": at - 1})
                        for seed, at in ((bits, level), (bits ^ other, level ^ other)))
        assert entry == moved
    for k in (1, 2, 3):
        for round_ in (0, 1):
            old, first = drawing.getrandbits(384) >> k << k, 64 * drawing.randrange(1, 10**6)
            orders = [[named(old + last, level, round_) for level in range(first, first + 64)] for last in range(2**k)]
            groups = [[sorted(order[at:at + 2**k]) for at in range(0, 64, 2**k)] for order in orders]
            assert all(group == groups[0] for group in groups) and len(set(map(tuple, orders))) == 2**k
    old, first, mine = drawing.getrandbits(384) >> 5 << 5, 1_440 * 91 + 1, weights[0]["address"]
    held = [sum(named(old + last, level) == mine for level in range(first, first + 1_440)) for last in range(32)]
    assert max(held) - min(held) <= 2 and 100 <= min(held) <= max(held) <= 190, sorted(set(held))


def test_a_building_writes_the_bit_of_the_parent_it_is_given_and_raises_without_it():
    chain = _chain(epoch_blocks=2)
    for _ in range(2):                                  # a block that ends no epoch, and one that ends it
        proposer = _proposer(chain).address
        done = transition.begin(NETWORK, chain.state, proposer, parent_hash=chain.head_hash).finish()
        built = chain.build(proposer, 0, chain.head["timestamp"] + 1, [])
        block = built.signed(schemas.sign_header(_proposer(chain), built.header))
        applied = transition.apply(NETWORK, chain.state, block)
        assert applied["valid"] and applied["state"] == done["state"]
        assert int(done["state"]["draw_bits"], 16) % 2 == _last_bit(chain.head_hash)
        with pytest.raises(ValueError, match="hash of its parent"):
            transition.begin(NETWORK, chain.state, proposer).finish()
        _appended(chain, [])


def test_a_genesis_the_program_writes_holds_the_seed_of_zeros():
    state = genesis_v1.first_state(NETWORK, "kern-test", "json", chain_v1.address("the treasury"),
                                   [chain_v1.address(f"guardian {number}") for number in range(3)],
                                   [(pair.public_key, pair.backup_key, chain_v1.STAKE) for pair in VALIDATORS],
                                   {}, chain_v1.PARAMETERS, chain_v1.CONSTANTS)
    assert state["draw_seed"] == state["draw_bits"] == "00" * 48
    kern_state.check("state", state, NETWORK)


@pytest.mark.parametrize("member", ["draw_seed", "draw_bits"])
@pytest.mark.parametrize("seed", ["11" * 48, "00" * 47 + "01", "01" + "00" * 47])
def test_a_genesis_that_holds_another_seed_or_a_bit_is_refused(seed, member):
    """The seed of the first epoch is 48 bytes of zeros, and no block has
    written a bit yet, two rules of the genesis (section 9.15): a node reads
    no genesis whose first state holds anything else."""
    genesis = chain_v1.genesis(_chain().state)
    assert read_genesis(keys.canonical_json(genesis)) == genesis
    with pytest.raises(GenesisRefused, match=member):
        read_genesis(keys.canonical_json({**genesis, "state": {**genesis["state"], member: seed}}))
