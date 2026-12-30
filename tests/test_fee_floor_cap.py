# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""No transaction pays more than 100 KRN to the fee floor, on any network.

The floor of a transaction is `fee_floor_base` plus `fee_floor_per_byte`
times its size in bytes, in mukrn (docs/api-stability.md, section 9.16).
The largest transaction a block can carry has 131,072 bytes, the most a
transaction has, since `max_block_bytes` is never lower: its floor is the
highest there is, and it is 100 KRN, 100,000,000 mukrn, at most (section
9.12). A network holds that cap at three moments, as it holds the two
rates of issuance uncrossed. These tests fail when that stops being true:

- a genesis whose floor of the largest transaction is above the cap is
  accepted, its floor on or off;
- a block applies a `governance_propose` whose `params` put the floor
  above the cap, with 0 for a value of the floor they do not hold, and
  takes its bond;
- a proposal whose second vote passes is activated when its `params`, with
  the parameters of that moment, put the floor above the cap.

They read the helpers of the tests and the modules, and no vector.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import chain_v1
import identities_v1
from kern import schemas, transition
from kern import state as kern_state

NETWORK = identities_v1.NETWORK
LARGEST = 131_072                       # the bytes of the largest transaction a block can carry
CAP = 100_000_000                       # 100 KRN, in mukrn
MOST = CAP // LARGEST                   # the most a part per byte can be: 762
REST = CAP - MOST * LARGEST             # the most the base can be beside it: 123,136


def _genesis(**parameters) -> dict:
    """The genesis of one numbered validator, which holds what it needs to
    submit a protocol proposal, with the parameters of the helpers but
    those given."""
    pair = identities_v1.identity(0)
    return chain_v1.genesis(chain_v1.first_state([(pair, chain_v1.STAKE)], {pair.address: chain_v1.FUNDS},
                                                 parameters))


def test_the_cap_is_100_krn_for_the_largest_transaction_a_block_can_carry():
    assert schemas.LIMITS["transaction_bytes"] == LARGEST and (MOST, REST) == (762, 123_136)
    assert kern_state.FEE_FLOOR_CAP == CAP
    lowest = next(type_ for name, type_, _ in schemas.PARAMETERS.fields if name == "max_block_bytes")   # type: ignore
    with pytest.raises(schemas.Refused):
        lowest(LARGEST - 1, NETWORK)
    lowest(LARGEST, NETWORK)
    assert kern_state.largest_floor({"fee_floor_base": REST, "fee_floor_per_byte": MOST}) == CAP
    assert kern_state.largest_floor({"fee_floor_per_byte": MOST + 1}) == (MOST + 1) * LARGEST > CAP
    assert kern_state.largest_floor({}) == 0


@pytest.mark.parametrize("parameters, refused", [
    ({"fee_floor_base": REST, "fee_floor_per_byte": MOST}, False),
    ({"fee_floor_base": REST + 1, "fee_floor_per_byte": MOST}, True),
    ({"fee_floor_base": CAP, "fee_floor_per_byte": 0}, False),
    ({"fee_floor_base": CAP + 1, "fee_floor_per_byte": 0}, True),
    ({"fee_floor_base": 0, "fee_floor_per_byte": MOST + 1}, True),
    ({"fee_floor_enabled": False, "fee_floor_base": 0, "fee_floor_per_byte": MOST + 1}, True),
    ({"fee_floor_enabled": False, "fee_floor_base": 10**12, "fee_floor_per_byte": 10**9}, True),
], ids=["at the cap", "one mukrn above", "the base alone at the cap", "the base alone above", "the part per byte "
        "alone above", "a floor that is off, above", "a floor that is off, both values at the top of their range"])
def test_a_genesis_whose_floor_is_above_its_cap_is_refused(parameters, refused):
    genesis = _genesis(**parameters)
    if not refused:
        kern_state.check("genesis", genesis, NETWORK)
        return
    with pytest.raises(kern_state.Refused) as refusal:
        kern_state.check("genesis", genesis, NETWORK)
    assert refusal.value.rule == "inconsistent" and "fee_floor_per_byte" in str(refusal.value)


def _propose(state: dict, nonce: int, **params) -> dict:
    """A block whose one transaction is a protocol proposal of the
    validator of `_genesis`, which proposes the block, applied: what
    `transition.apply` says of it."""
    pair = identities_v1.identity(0)
    tx = chain_v1.sent(pair, "governance_propose", nonce,
                       params={"track": "protocol", "payload": {"params": params}, "salt": nonce})
    parent = kern_state.first_header(_genesis())
    return transition.apply(NETWORK, state, chain_v1.block(state, parent, pair, [tx]))


@pytest.mark.parametrize("params, fails", [
    ({"fee_floor_per_byte": MOST + 1}, True),
    ({"fee_floor_base": CAP + 1}, True),
    ({"fee_floor_base": REST + 1, "fee_floor_per_byte": MOST}, True),
    ({"fee_floor_enabled": True, "fee_floor_per_byte": 10**9}, True),
    ({"fee_floor_base": REST, "fee_floor_per_byte": MOST}, False),
    ({"fee_floor_per_byte": MOST}, False),
], ids=["the part per byte alone", "the base alone", "both, one mukrn above", "turned on with the top of a range",
        "both, at the cap", "the part per byte alone, at the most the cap lets"])
def test_a_proposal_whose_params_put_the_floor_above_its_cap_fails_in_its_block(params, fails):
    """The operation fails and changes nothing but the fee: the proposal is
    not submitted and the bond stays with its sender, against the same
    block with a proposal that is submitted. The block is valid. A value
    the `params` do not hold counts for 0, as the state is not read: a
    part per byte at the most the cap lets is submitted beside a base of
    the state that would put the floor above, and is judged when its vote
    ends."""
    state = _genesis(fee_floor_base=REST + 1)["state"]
    led, submitted = _propose(state, 0, **params), _propose(state, 0, treasury_share_ppm=40_000)
    assert led["valid"] is submitted["valid"] is True and submitted["failed"] == []
    sender, bond = identities_v1.identity(0).address, state["constants"]["protocol_bond"]
    kept = led["state"]["balances"][sender] - submitted["state"]["balances"][sender]
    proposals = led["state"]["governance"]["protocol"]
    if fails:
        assert led["failed"] == [0] and proposals == [] and kept == bond
    else:
        assert led["failed"] == [] and kept == 0
        assert [(proposal["payload"], proposal["bond"]) for proposal in proposals] == [({"params": params}, bond)]


def test_a_proposal_whose_vote_passes_is_rejected_when_it_would_leave_the_floor_above_its_cap():
    """Judged on the parameters of the moment its vote ends: the same
    proposal is activated beside a base that keeps the floor of the largest
    transaction at the cap, and rejected beside a base one mukrn higher,
    its bond lost as when a vote fails. Two proposals that are each within
    the cap alone: the second one is rejected, in either order."""
    parameters = _genesis()["state"]["parameters"]

    def decided(base: int, *payloads: dict) -> dict:
        before = {"parameters": {**parameters, "fee_floor_base": base}, "state_root_function": "json",
                  "treasury": 0, "protocol_bond": 100, "treasury_bond": 10}
        return transition.decide(before, [{"payload": {"params": payload}, "passes": True} for payload in payloads],
                                 [])

    per_byte, base = {"fee_floor_per_byte": MOST}, {"fee_floor_base": REST + 1}
    within, above = decided(REST, per_byte), decided(REST + 1, per_byte)
    assert (within["protocol"], above["protocol"]) == (["activated"], ["rejected"])
    assert within["parameters"]["fee_floor_base"] + LARGEST * within["parameters"]["fee_floor_per_byte"] == CAP
    assert above["parameters"]["fee_floor_per_byte"] == 2 and (above["burned"], above["treasury_holds"]) == (50, 50)
    assert decided(100, base, per_byte)["protocol"] == ["activated", "rejected"]
    assert decided(100, per_byte, base)["protocol"] == ["activated", "rejected"]
    off = {**parameters, "fee_floor_enabled": False}
    assert transition.decide({"parameters": off, "state_root_function": "json", "treasury": 0, "protocol_bond": 100,
                              "treasury_bond": 10}, [{"payload": {"params": {"fee_floor_per_byte": MOST + 1}},
                                                      "passes": True}], [])["protocol"] == ["rejected"]
