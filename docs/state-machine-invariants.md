# State-machine invariants

What stays true of the state of a Kern chain, from one block to the next.
Each of these is a rule of [`api-stability.md`](api-stability.md), sections
9.12 to 9.18, held by the code and by the tests named here. The blocks of the
vectors, and blocks drawn at random, lead `kern/transition.py` and a reference
written apart to the same state:
`tests/test_transition.py::test_a_whole_block_leads_to_the_state_and_to_the_root_the_vectors_give`
and
`tests/test_transition.py::test_blocks_drawn_at_random_lead_the_module_and_the_reference_to_the_same_state_or_the_same_refusal`.

Amounts are in mukrn.

## 1. Supply conservation

```
total_supply == sum of the balances
              + sum of the stakes of the validators
              + sum of the delegations
              + sum of the delegations that are unbonding
              + sum of the bonds of the attestations
              + sum of the bonds of the proposals
```

Every mukrn is in exactly one place. A block adds to `total_supply` what it
mints, and takes from it what it burns: a part of what a slash takes, and half
the bond of a proposal that is rejected. A state whose sum is not that is not
a state: `_supply`, in `kern/state.py`, is one of the rules every state is held
to, and
`tests/test_state.py::test_every_rule_of_the_module_is_held_by_a_refused_vector`
holds each of them.

The balance of a contract is a balance like another. No KRN leaves it: an
execution pays nobody.

## 2. Nonces

For each sender, the nonce goes up by exactly one for each transaction that a
block holds, whether its operation then succeeds or fails. A block that holds
a transaction under another nonce is invalid.
`tests/test_transition.py::test_what_a_block_charges_is_what_the_vectors_say`.

## 3. An operation that fails changes nothing else

A transaction that a block can charge pays its fee, moves its nonce, and
records its keys if it is the first of its account. Then its operation
succeeds, or it fails and changes nothing more. A transaction that a block
cannot charge makes the block invalid, and a proposer leaves it out.
`tests/test_transition.py::test_a_refusal_of_the_language_fails_the_operation_and_its_block_stays_valid`
and
`tests/test_proposer_selection.py::test_whatever_the_mempool_holds_the_block_is_valid_and_charges_all_it_holds`.

## 4. The same block, the same state

Applying one block to one state gives one state root on every node. What could
differ between nodes is not read: no rule of the state reads the clock of the
machine, a setting of the node or a library that may be absent. Arithmetic is
on whole numbers, and rounds as section 9.17 says.
`tests/test_transition.py::test_the_arithmetic_of_a_block_is_what_the_vectors_say`.

The clock of a node decides when it applies a block and whether its validator
votes for it (section 9.7), and never what the block does.

## 5. Two uses of the stake

What backs a validator is its stake and the delegations to it that stand.

- The reward of a block reads it once the transactions of the block are applied
  and what matures in it is done.
- The votes of the consensus and of the governance read `consensus_set`, the
  weights of the last boundary, a multiple of `weight_period_blocks`. A weight
  moves there and nowhere else, and is never more than what backs it.
- The draw of the proposer reads `draw_weights`, which nothing moves before the
  next epoch.

`tests/test_the_draw_reads_the_weights_of_its_epoch.py` and
`tests/test_consensus_rules.py::test_a_slash_that_bites_lowers_a_weight_at_once_and_its_block_is_certified_with_the_weight_before`.

## 6. One network

Every hash holds the identifier of the network, and a transaction names its
chain. A signature made for another network is no signature here.
`tests/test_transition.py::test_a_signature_made_for_another_network_is_no_signature_in_a_block`.

## 7. The key of a level

A signature is verified with the key that the registry holds for its signer at
its level. A public key is recorded for one address, once, and never again.
`tests/test_state.py::test_the_key_of_an_address_at_a_level_is_the_last_one_not_above_it`
and
`tests/test_consensus_rules.py::test_a_vote_and_a_certificate_are_signed_with_the_key_of_their_level`.

## 8. Quorum

A block is final with a certificate: endorsements of that block, by validators
that hold more than two thirds of the weight of the state before it, every
signature verified.
`tests/test_consensus_rules.py::test_a_certificate_holds_more_than_two_thirds_of_the_stake`
and
`tests/test_consensus_rules.py::test_every_signature_of_a_certificate_is_the_one_of_its_validator`.
No reward depends on a certificate.

## 9. Weight is collateral

Every unit of weight is backed by KRN that are held and that a slash can take:
the stake of a validator, which no transaction withdraws, and the delegations.
A balance has no weight. KRN that leave a delegation can be slashed for
`delegation_unbonding_blocks` more levels at least, never fewer than a period of
the weights and the levels for which an offence can be reported,
`report_window_blocks`. A slash that waits holds what it reaches until it has
taken effect.

A slash for an offence at level `L` reaches what backed the validator at `L`:
its stake, and each tranche of a delegation bonded at `L` or before whose
delegation had not stopped weighing before `L`. The last two of the 64 slashes
that can wait for one validator reach more (section 9.12). The amount of a delegation is the sum of
its tranches.
`tests/test_transition.py::test_the_arithmetic_of_a_block_is_what_the_vectors_say`.

## 10. The treasury sends nothing

The treasury address has no key. What it holds leaves it when guardians release
a payment that was voted, and in no other way. A block that holds a transaction
whose sender is the treasury is invalid.
`tests/test_transition.py::test_what_a_guardian_does_is_what_the_vectors_say`.

## 11. A double vote is kept

On the protocol track the first vote of a validator in a phase stands. A
different one, later in that phase, pays its fee and is recorded as a double
vote, once for that validator and that phase, with the level of its block. A
`slash_equivocation` punishes it once, as an offence of that level. On the
treasury track a later vote replaces the earlier one.
`tests/test_transition.py::test_proposals_and_votes_are_what_the_vectors_say`.

## 12. What a contract holds

The storage of a contract has the fields its code declares, each of its type,
and its invariants hold after every call that succeeds. What a block adds to the
contracts of the state is at most `contract_bytes_per_block`, and it holds at
most `creations_per_block` creations and `calls_per_block` calls.
`tests/test_transition.py::test_what_a_contract_does_is_what_the_vectors_say_and_the_interpreter_of_the_node_says_the_same`
and `tests/test_contract_growth.py`.
