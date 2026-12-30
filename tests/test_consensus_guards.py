# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Two guards of what the consensus asks of a state (docs/api-stability.md, section 9.6).

1. The certificate a node keeps (`kern.transition.smallest_certificate`)
   is reduced with the weights of the state before its block, the state
   whose level is the one below the level of the certificate: a state of
   another level is refused, since its weights can be other ones, after
   a block that closes an epoch.
2. The proof that travels with a block proposed again is the certificate
   of the pre-endorsements of that block, at its valid round
   (`kern.ledger.proof_rule`): a certificate of another block, of
   another round or of endorsements is never taken for it, whatever its
   signatures.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern import ledger, schemas, transition

NETWORK = identities_v1.NETWORK


@pytest.fixture(scope="module")
def links():
    return chain_v1.chain(2)


def test_the_certificate_a_node_keeps_is_reduced_on_the_state_before_its_block_and_no_other(links):
    first, second = links
    kept = transition.smallest_certificate(first["state"], first["certificate"])
    assert len(kept["signatures"]) == 3 and transition.certificate_rule(NETWORK, first["state"], kept) is None
    for wrong in (first["after"], second["after"]):
        with pytest.raises(ValueError, match="the state before its block"):
            transition.smallest_certificate(wrong, first["certificate"])
    assert transition.smallest_certificate(second["state"], second["certificate"])["level"] == 2


def test_the_proof_of_a_proposal_is_never_the_certificate_of_another_block(links):
    first, second = links
    pairs = [identities_v1.identity(number) for number in range(4)]
    block_hash = schemas.block_hash(NETWORK, first["block"]["header"]).hex()
    message = chain_v1.proposal(pairs[1], 1, 3, block_hash, valid_round=2)
    proof = chain_v1.certificate(first["block"], pairs, kind="preendorse", round_=2)
    assert ledger.proof_rule(NETWORK, first["state"], message, proof) is None
    by_address = {pair.address: pair for pair in pairs}
    named = by_address[transition.proposer(NETWORK, first["state"], transition.draw_entry(first["state"]), 1)]
    other = chain_v1.block(first["state"], first["parent"], named, [], round_=1)
    elsewhere = chain_v1.certificate(other, pairs, kind="preendorse", round_=2)
    # A certificate of another block of that level, every signature true: it holds on its own, and it is what it
    # proves that is refused.
    assert transition.certificate_rule(NETWORK, first["state"], elsewhere) is None
    for wrong in (elsewhere, chain_v1.certificate(first["block"], pairs, kind="endorse", round_=2),
                  chain_v1.certificate(first["block"], pairs, kind="preendorse", round_=1),
                  {**proof, "level": 2}):
        assert ledger.proof_rule(NETWORK, first["state"], message, wrong) == "not_the_certificate_of_the_block"
    new = chain_v1.proposal(pairs[1], 1, 3, block_hash)
    assert ledger.proof_rule(NETWORK, first["state"], new, proof) == "not_the_certificate_of_the_block"
