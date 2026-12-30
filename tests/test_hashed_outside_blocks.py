# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The four libraries of what is hashed outside blocks follow structure version 1.

Sections 9.19 to 9.23 of docs/api-stability.md give four objects their
form and their hash: a rollup batch, a forced inclusion request, a state of
the Mini-EVM and a verifier key. kern/schemas.py holds those schemas, and
the libraries that build the objects build them through it:
kern/rollup.py, kern/forced_inclusion.py, kern/evm and kern/zk_claims.py.
The note, docs/hybrid-signatures.md, sections 8 and 9, adds three
derivations of the machine: the addresses `CREATE` and `CREATE2` give,
and what precompile 0x01 returns.

What is held here, each time against the vectors of the note
(tests/vectors/kern/profile.json) or against kern.schemas:

- each object a library builds is an object of its schema, and its hash
  is the hash of the note, with the network identifier in it, given by
  whoever asks for it;
- a batch is signed in the context `kern.batch` and verified with the key
  the registry holds for its sequencer; a signature with either of its
  two parts wrong is refused; what a rollup notes about a batch, or a
  mailbox about a request, is not written in the object;
- the machine writes its storage as an object, and commits to each state
  with `H("kern.evm", ...)`, 48 bytes;
- the three derivations of the machine are those of the note;
- a verifier key is found by its identifier, and a claim writes its
  coordinates as texts of digits.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT))

import chain_v1
import identities_v1
from kern import keys, schemas
from kern import state as kern_state

PROFILE = json.loads((ROOT / "tests" / "vectors" / "kern" / "profile.json").read_text(encoding="utf-8"))
NETWORK = bytes.fromhex(PROFILE["network_id"])
OTHER = bytes(range(0xC0, 0xE0))                 # another network: a hash of one means nothing on the other
OBJECTS = {entry["domain"]: entry for entry in PROFILE["objects"]}
HASHES = {entry["domain"]: entry for entry in PROFILE["hash"] if "data" in entry}
EVM = PROFILE["evm"]
PROGRAM = bytes.fromhex(HASHES["kern.rollup.program"]["data"])     # the program the batch of the note executed

SEQUENCER, OUTSIDER = 30, 31                    # numbered identities of tests/identities_v1.py
# A signature text no key made: what stands where a signature does when what is held is the form alone.
FILLER = keys.signature_text(bytes(keys.SIGNATURE_MIN_BYTES - 8) + bytes([0x30, 6]) + bytes(6))


def damaged(text: str, part: str) -> str:
    """A signature with one byte turned over: in its ML-DSA part, or in the
    last byte of its ECDSA part. The text stays one a schema reads."""
    signature = bytearray(keys.signature_from_text(text))
    signature[100 if part == "mldsa" else len(signature) - 1] ^= 1
    return keys.signature_text(bytes(signature))


# ---------------------------------------------------------------------------
# Rollup batches (section 9.20)
# ---------------------------------------------------------------------------

def the_batch_of_the_note(**changes):
    from kern import rollup
    return rollup.Batch(**{**OBJECTS["kern.batch"]["object"], **changes})


def test_a_batch_holds_the_fields_of_section_9_20_and_nothing_a_rollup_notes():
    from dataclasses import fields

    from kern import rollup
    assert [field.name for field in fields(rollup.Batch)] == [name for name, _, _ in schemas.BATCH.fields]
    batch = the_batch_of_the_note()
    assert batch.to_dict() == OBJECTS["kern.batch"]["object"]               # unsigned: no member `signature`
    batch.signature = FILLER
    schemas.check("rollup batch", batch.to_dict(), NETWORK)
    assert rollup.Batch.from_dict(batch.to_dict()) == batch
    for noted in ("posted_at_level", "status", "sequencer_pubkey"):
        assert not hasattr(batch, noted), noted
    assert [field.name for field in fields(rollup.PostedBatch)] == ["batch", "posted_at_level", "status"]


def test_the_hash_of_a_batch_and_of_its_program_are_those_of_the_note():
    from kern import rollup
    batch = the_batch_of_the_note()
    assert batch.hash(NETWORK).hex() == batch.hash_hex(NETWORK) == OBJECTS["kern.batch"]["digest"]
    assert batch.hash(NETWORK) == schemas.batch_hash(NETWORK, batch.to_dict())
    assert batch.hash(OTHER) != batch.hash(NETWORK)
    # The signature is not under the hash.
    batch.signature = FILLER
    assert batch.hash_hex(NETWORK) == OBJECTS["kern.batch"]["digest"]
    assert rollup.program_hash(NETWORK, PROGRAM) == batch.tx_data_hash == HASHES["kern.rollup.program"]["digest"]
    assert rollup.program_hash(OTHER, PROGRAM) != batch.tx_data_hash


def test_a_sequencer_signs_its_batch_in_the_context_kern_batch():
    sequencer = identities_v1.identity(SEQUENCER)
    batch = the_batch_of_the_note(sequencer=sequencer.address)
    batch.sign(sequencer)
    signature = keys.signature_from_text(batch.signature)
    assert keys.verify(sequencer.public_key, schemas.signed_batch(batch.to_dict()), signature, "kern.batch", NETWORK)
    assert schemas.verify_batch(NETWORK, batch.to_dict(), sequencer.public_key)
    assert batch.verify_signature(NETWORK, sequencer.public_key)
    assert not batch.verify_signature(OTHER, sequencer.public_key)
    assert not batch.verify_signature(NETWORK, identities_v1.identity(OUTSIDER).public_key)
    assert not batch.verify_signature(NETWORK, None)
    for part in ("mldsa", "ecdsa"):
        broken = the_batch_of_the_note(sequencer=sequencer.address, signature=damaged(batch.signature, part))
        assert not broken.verify_signature(NETWORK, sequencer.public_key), part
    unsigned = the_batch_of_the_note(sequencer=sequencer.address)
    assert not unsigned.verify_signature(NETWORK, sequencer.public_key)


def test_a_sequencer_whose_key_rotated_signs_its_batch_with_the_key_the_registry_holds_at_that_level():
    """Section 9.20 with section 9.14: the key that signs a batch is the one
    the registry holds for its sequencer at the level where the batch is
    posted. After a rotation it is not the key the address was made from:
    the sequencer signs with the key of the registry, and a batch signed
    with its first key is refused at that level. The registry is that of
    the state `backups` of the signed vectors, whose account 20 holds the
    key of identity 24 at level 4."""
    from kern import rollup
    signed = json.loads((ROOT / "tests" / "vectors" / "kern" / "signed.json").read_text(encoding="utf-8"))
    assert bytes.fromhex(signed["network_id"]) == NETWORK
    registry = signed["states"]["backups"]
    level = registry["level"]
    sequencer, current = identities_v1.identity(20), identities_v1.identity(24)
    key = kern_state.current_key(registry, sequencer.address, level)
    assert key == current.public_key and current.address != sequencer.address
    described = rollup.Rollup(rollup_id="rollup-1", bridge_address=chain_v1.address("the bridge"),
                              sequencer_address=sequencer.address, sequencer_bond=1_000_000,
                              challenge_window_seconds=600)
    for signer, taken in ((current, (True, "ok")), (sequencer, (False, "invalid sequencer signature"))):
        state = rollup.RollupState(rollup=described, network_id=NETWORK)
        batch = the_batch_of_the_note(batch_index=0, parent_state_root=state.current_state_root(),
                                      timestamp=chain_v1.MOMENT, sequencer=sequencer.address)
        batch.sign(signer)
        assert state.post_batch(batch, level, chain_v1.MOMENT, key) == taken


def a_rollup(network_id: bytes = NETWORK):
    from kern import rollup
    sequencer = identities_v1.identity(SEQUENCER)
    described = rollup.Rollup(rollup_id="rollup-1", bridge_address=chain_v1.address("the bridge"),
                              sequencer_address=sequencer.address, sequencer_bond=1_000_000,
                              challenge_window_seconds=600)
    return rollup.RollupState(rollup=described, network_id=network_id), sequencer


def test_a_rollup_takes_a_batch_signed_with_the_key_the_registry_holds_for_its_sequencer():
    from kern import rollup
    state, sequencer = a_rollup()
    registry = chain_v1.first_state([(sequencer, chain_v1.STAKE)])         # its keys are in the registry from level 0
    key = kern_state.current_key(registry, sequencer.address, 1)
    assert key == sequencer.public_key
    moment = chain_v1.MOMENT
    batch = the_batch_of_the_note(batch_index=0, parent_state_root=state.current_state_root(), timestamp=moment,
                                  sequencer=sequencer.address)
    batch.sign(sequencer)
    for part in ("mldsa", "ecdsa"):
        broken = rollup.Batch.from_dict({**batch.to_dict(), "signature": damaged(batch.signature, part)})
        assert state.post_batch(broken, 1, moment, key) == (False, "invalid sequencer signature"), part
    outsider = identities_v1.identity(OUTSIDER).public_key
    assert state.post_batch(batch, 1, moment, outsider) == (False, "invalid sequencer signature")
    assert state.post_batch(batch, 1, moment, None) == (False, "invalid sequencer signature")
    assert state.batches == []
    assert state.post_batch(batch, 1, moment, key) == (True, "ok")
    posted = state.batches[0]
    assert posted.batch == batch and posted.posted_at_level == 1 and posted.status == rollup.BatchStatus.PENDING
    assert batch.to_dict() == rollup.Batch.from_dict(batch.to_dict()).to_dict()      # nothing noted in the batch
    assert state.current_state_root() == batch.state_root


def test_a_rollup_on_another_network_takes_no_batch_made_for_this_one():
    """An address of one network fails its checksum on another (note,
    section 4.5): a batch of this network is no batch there, whatever its
    signature."""
    elsewhere, sequencer = a_rollup(OTHER)
    batch = the_batch_of_the_note(batch_index=0, parent_state_root=elsewhere.current_state_root(),
                                  timestamp=chain_v1.MOMENT, sequencer=sequencer.address)
    batch.sign(sequencer)
    ok, reason = elsewhere.post_batch(batch, 1, chain_v1.MOMENT, sequencer.public_key)
    assert not ok and reason.startswith("not a rollup batch: bad_address at sequencer")
    assert not batch.verify_signature(OTHER, sequencer.public_key)


def test_a_rollup_of_another_network_takes_a_batch_signed_on_that_network():
    """A rollup held on a network that is not the one of the vectors: its
    sequencer has an address of that network and signs there, and the
    rollup takes its batch. The form, the hash and the signature it checks
    are all of that network."""
    from kern import rollup
    sequencer = identities_v1.identity(SEQUENCER, OTHER)
    described = rollup.Rollup(rollup_id="rollup-1", bridge_address=identities_v1.identity(OUTSIDER, OTHER).address,
                              sequencer_address=sequencer.address, sequencer_bond=1_000_000,
                              challenge_window_seconds=600)
    state = rollup.RollupState(rollup=described, network_id=OTHER)
    batch = the_batch_of_the_note(batch_index=0, parent_state_root=state.current_state_root(),
                                  timestamp=chain_v1.MOMENT, sequencer=sequencer.address)
    batch.sign(sequencer)
    assert batch.verify_signature(OTHER, sequencer.public_key)
    assert not batch.verify_signature(NETWORK, sequencer.public_key)
    assert state.post_batch(batch, 1, chain_v1.MOMENT, sequencer.public_key) == (True, "ok")
    assert state.batches[0].batch.hash(OTHER) == schemas.batch_hash(OTHER, batch.to_dict())


def test_a_rollup_takes_no_batch_that_is_not_one_of_section_9_20():
    state, sequencer = a_rollup()
    moment = chain_v1.MOMENT
    for why, changes in (("a root of 64 characters", {"state_root": "11" * 32}),
                         ("an index beyond 2^63 - 1", {"batch_index": 2**63}),
                         ("a hash in capitals", {"tx_data_hash": "AB" * 48})):
        batch = the_batch_of_the_note(batch_index=0, parent_state_root=state.current_state_root(), timestamp=moment,
                                      sequencer=sequencer.address)
        batch.sign(sequencer)
        for name, value in changes.items():
            setattr(batch, name, value)
        ok, reason = state.post_batch(batch, 1, moment, sequencer.public_key)
        assert not ok and reason.startswith("not a rollup batch: "), why
    unsigned = the_batch_of_the_note(batch_index=0, parent_state_root=state.current_state_root(), timestamp=moment,
                                     sequencer=sequencer.address)
    assert state.post_batch(unsigned, 1, moment, sequencer.public_key) == \
        (False, "not a rollup batch: missing_field at signature: required in rollup batch")
    assert state.batches == []


def test_a_rollup_takes_no_batch_of_another_rollup():
    state, sequencer = a_rollup()
    batch = the_batch_of_the_note(rollup_id="rollup-2", batch_index=0, parent_state_root=state.current_state_root(),
                                  timestamp=chain_v1.MOMENT, sequencer=sequencer.address)
    batch.sign(sequencer)
    assert state.post_batch(batch, 1, chain_v1.MOMENT, sequencer.public_key) == (False, "rollup_id mismatch")
    assert state.batches == []


@pytest.mark.parametrize("name, value", [("tx_hashes", None), ("tx_hashes", "aa" * 48), ("batch_index", "0"),
                                         ("timestamp", 1.5), ("signature", 7), ("batch_index", 2**64)])
def test_a_rollup_refuses_a_batch_whose_fields_are_of_other_types_and_raises_nothing(name, value):
    state, sequencer = a_rollup()
    batch = the_batch_of_the_note(batch_index=0, parent_state_root=state.current_state_root(),
                                  timestamp=chain_v1.MOMENT, sequencer=sequencer.address)
    batch.sign(sequencer)
    setattr(batch, name, value)
    ok, reason = state.post_batch(batch, 1, chain_v1.MOMENT, sequencer.public_key)
    assert not ok and reason.startswith("not a rollup batch: ") and state.batches == []
    assert not batch.verify_signature(NETWORK, sequencer.public_key)


def test_the_first_state_of_a_rollup_is_a_hash_of_structure_version_1():
    state, _ = a_rollup()
    schemas.HASH(state.rollup.genesis_state_root, NETWORK)
    assert not hasattr(state.rollup, "sequencer_pubkey")


def test_the_rollup_the_mailbox_and_the_claims_import_only_what_they_use():
    """kern/rollup.py, kern/forced_inclusion.py and kern/zk_claims.py import
    no name they do not use: the inventory of the cryptography reads a
    module by what it imports."""
    for name in ("kern/rollup.py", "kern/forced_inclusion.py", "kern/zk_claims.py"):
        tree = ast.parse((ROOT / name).read_text(encoding="utf-8"))
        imported = set()
        for node in tree.body:
            if isinstance(node, ast.Import):
                imported |= {(alias.asname or alias.name).split(".")[0] for alias in node.names}
            elif isinstance(node, ast.ImportFrom) and node.module != "__future__":
                imported |= {alias.asname or alias.name for alias in node.names}
        used = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        assert sorted(imported - used) == [], name


# ---------------------------------------------------------------------------
# Forced inclusion requests (section 9.21)
# ---------------------------------------------------------------------------

def the_request_of_the_note(**changes):
    from kern import forced_inclusion
    return forced_inclusion.MailboxEntry(**{**OBJECTS["kern.mailbox"]["object"], **changes})


def test_a_request_holds_the_six_fields_of_section_9_21_and_its_hash_is_that_of_the_note():
    from dataclasses import MISSING, fields

    from kern import forced_inclusion
    held = fields(forced_inclusion.MailboxEntry)
    assert [field.name for field in held] == [name for name, _, _ in schemas.REQUEST.fields]
    assert all(field.default is MISSING for field in held)                  # every field is required
    request = the_request_of_the_note()
    assert request.to_dict() == OBJECTS["kern.mailbox"]["object"]
    assert request.hash(NETWORK).hex() == request.hash_hex(NETWORK) == OBJECTS["kern.mailbox"]["digest"]
    assert request.hash(NETWORK) == schemas.request_hash(NETWORK, request.to_dict())
    assert request.hash(OTHER) != request.hash(NETWORK)
    for noted in ("status", "included_in_batch"):
        assert not hasattr(request, noted), noted


def test_the_mailbox_of_a_network_is_keyed_by_the_hash_of_each_request():
    from kern import forced_inclusion
    mailbox = forced_inclusion.Mailbox(rollup_id="rollup-1", network_id=NETWORK)
    request = the_request_of_the_note()
    assert mailbox.post(request) == (True, "ok")
    assert list(mailbox.entries) == [OBJECTS["kern.mailbox"]["digest"]]
    posted = mailbox.entries[OBJECTS["kern.mailbox"]["digest"]]
    assert posted.entry == request and posted.status == forced_inclusion.MailboxStatus.PENDING
    assert posted.included_in_batch is None
    assert mailbox.post(the_request_of_the_note()) == (False, "duplicate entry")
    # On another network its sender is no address: the request is not one there.
    elsewhere = forced_inclusion.Mailbox(rollup_id="rollup-1", network_id=OTHER)
    ok, reason = elsewhere.post(request)
    assert not ok and reason.startswith("not an inclusion request: bad_address at sender") and not elsewhere.entries


def test_a_mailbox_of_another_network_keys_a_request_by_its_hash_on_that_network():
    """A mailbox held on a network that is not the one of the vectors takes
    a request whose sender has an address of that network, and keeps it
    under its hash on that network."""
    from kern import forced_inclusion
    request = the_request_of_the_note(sender=identities_v1.identity(OUTSIDER, OTHER).address)
    mailbox = forced_inclusion.Mailbox(rollup_id=request.rollup_id, network_id=OTHER)
    assert mailbox.post(request) == (True, "ok")
    assert list(mailbox.entries) == [request.hash_hex(OTHER)] == [schemas.request_hash(OTHER, request.to_dict()).hex()]
    assert request.hash_hex(OTHER) != request.hash_hex(NETWORK)


@pytest.mark.parametrize("why, changes, rule", [
    ("no byte", {"l2_tx_payload": ""}, "bad_text"),
    ("bytes in capitals", {"l2_tx_payload": "DEADBEEF"}, "bad_text"),
    ("an odd number of digits", {"l2_tx_payload": "abc"}, "bad_text"),
    ("32,769 bytes", {"l2_tx_payload": "00" * 32_769}, "bad_text"),
    ("a deadline beyond the last level", {"posted_at_l1_level": 2**63 - 1, "deadline_blocks": 1}, "inconsistent"),
    ("a delay of no block", {"deadline_blocks": 0}, "out_of_range"),
    ("a sender that is no address", {"sender": "kn1aaa"}, "bad_address"),
])
def test_a_request_that_is_not_one_of_section_9_21_is_not_posted(why, changes, rule):
    from kern import forced_inclusion
    mailbox = forced_inclusion.Mailbox(rollup_id="rollup-1", network_id=NETWORK)
    ok, reason = mailbox.post(the_request_of_the_note(**changes))
    assert not ok and reason.startswith(f"not an inclusion request: {rule} at "), (why, reason)
    assert mailbox.entries == {}


# ---------------------------------------------------------------------------
# States of the Mini-EVM (section 9.22), and what a batch commits to
# ---------------------------------------------------------------------------

def the_state_of_the_note():
    from kern.evm import ExecContext, VmState
    written = OBJECTS["kern.evm"]["object"]
    context = written["context"]
    return VmState(
        pc=written["pc"], stack=[int(word) for word in written["stack"]], memory=bytearray.fromhex(written["memory"]),
        gas=written["gas"], halted=written["halted"], output=bytes.fromhex(written["output"]),
        reverted=written["reverted"], storage={int(slot): int(held) for slot, held in written["storage"].items()},
        context=ExecContext(address=int(context["address"]), caller=int(context["caller"]),
                            value=int(context["value"]), calldata=bytes.fromhex(context["calldata"]),
                            block_number=context["block_number"], block_timestamp=context["block_timestamp"]))


def test_a_state_of_the_machine_is_written_and_hashed_as_section_9_22_says():
    state = the_state_of_the_note()
    assert state.to_dict() == OBJECTS["kern.evm"]["object"]
    schemas.check("Mini-EVM state", state.to_dict(), NETWORK)
    assert isinstance(state.to_dict()["storage"], dict)                    # an object, not a list of pairs
    assert state.canonical() == bytes.fromhex(OBJECTS["kern.evm"]["encoding"])
    assert state.commitment(NETWORK).hex() == state.commitment_hex(NETWORK) == OBJECTS["kern.evm"]["digest"]
    assert state.commitment(NETWORK) == schemas.evm_state_hash(NETWORK, state.to_dict())
    assert len(state.commitment(NETWORK)) == keys.HASH_BYTES and state.commitment(OTHER) != state.commitment(NETWORK)


def test_an_execution_commits_to_each_of_its_states_on_the_network_it_is_given():
    from kern.evm import Op, execute
    code = bytes([Op.PUSH1, 7, Op.PUSH1, 1, Op.SSTORE, Op.PUSH1, 2, Op.PUSH1, 3, Op.ADD, Op.STOP])
    trace = execute(NETWORK, code, gas=100_000)
    assert trace.n_steps == 7 and trace.states[-1].storage == {1: 7}
    for position, state in enumerate(trace.states):
        assert trace.commitments[position] == schemas.evm_state_hash(NETWORK, state.to_dict()), position
        schemas.check("Mini-EVM state", state.to_dict(), NETWORK)
    elsewhere = execute(OTHER, code, gas=100_000)
    assert [state.to_dict() for state in elsewhere.states] == [state.to_dict() for state in trace.states]
    assert not set(elsewhere.commitments) & set(trace.commitments)


def test_a_state_whose_memory_and_output_hold_letters_in_hexadecimal_is_committed_in_the_form_of_section_9_22():
    """Section 9.2 writes bytes in lower case hexadecimal, and the state of
    the note, whose memory is zeros, holds no letter. Here a program writes
    a word whose every byte is written with letters, in its memory and in
    its output: each state is an object of section 9.22, and its commitment
    is H("kern.evm", ...) of that object."""
    from kern.evm import Op, execute
    word = bytes([0xAB, 0xCD, 0xEF] * 10 + [0xFA, 0xCE])
    code = bytes([Op.PUSH32]) + word + bytes([Op.PUSH1, 0, Op.MSTORE, Op.PUSH1, 32, Op.PUSH1, 0, Op.RETURN])
    trace = execute(NETWORK, code, gas=100_000)
    last = trace.states[-1]
    assert last.output == word and bytes(last.memory[:32]) == word
    assert set(last.to_dict()["output"]) <= set("abcdef") and set(last.to_dict()["memory"][:64]) <= set("abcdef")
    for position, state in enumerate(trace.states):
        written = state.to_dict()
        schemas.check("Mini-EVM state", written, NETWORK)
        assert written["memory"] == bytes(state.memory).hex() and written["output"] == bytes(state.output).hex()
        assert trace.commitments[position] == keys.H("kern.evm", NETWORK, keys.canonical_json(written)), position


def test_the_referee_gives_the_commitment_of_the_network_it_is_given():
    from kern.evm import Op, execute, single_step_verify
    code = bytes([Op.PUSH1, 2, Op.PUSH1, 3, Op.ADD, Op.STOP])
    trace = execute(NETWORK, code, gas=100_000)
    truth = trace.commitments[3].hex()
    assert len(truth) == 2 * keys.HASH_BYTES
    kept = single_step_verify(NETWORK, code, trace.states[2], truth, "ee" * keys.HASH_BYTES, 3)
    assert kept.sequencer_wins and kept.verified_commitment == truth
    elsewhere = single_step_verify(OTHER, code, trace.states[2], truth, "ee" * keys.HASH_BYTES, 3)
    assert elsewhere.challenger_wins and elsewhere.verified_commitment != truth


def test_the_roots_of_a_batch_are_commitments_of_the_machine():
    from kern import rollup
    from kern.evm import execute
    trace = execute(NETWORK, PROGRAM, gas=100_000)
    state, sequencer = a_rollup()
    state.rollup.genesis_state_root = trace.commitments[0].hex()
    batch = rollup.Batch(rollup_id="rollup-1", batch_index=0, parent_state_root=trace.commitments[0].hex(),
                         state_root=trace.commitments[-1].hex(), tx_hashes=[],
                         tx_data_hash=rollup.program_hash(NETWORK, PROGRAM), timestamp=chain_v1.MOMENT,
                         sequencer=sequencer.address)
    batch.sign(sequencer)
    assert state.post_batch(batch, 1, chain_v1.MOMENT, sequencer.public_key) == (True, "ok")
    assert state.current_state_root() == trace.states[-1].commitment_hex(NETWORK)


# ---------------------------------------------------------------------------
# The three derivations of the machine (note, sections 8 and 9)
# ---------------------------------------------------------------------------

def test_create_and_create2_give_the_addresses_of_the_note():
    from kern.evm import derive_create2_address, derive_create_address
    creator = int(EVM["creator"], 16)
    created = derive_create_address(NETWORK, creator, EVM["nonce"])
    assert created.to_bytes(20, "big").hex() == EVM["create"]
    assert created.to_bytes(20, "big") == schemas.evm_create_address(NETWORK, bytes.fromhex(EVM["creator"]),
                                                                     EVM["nonce"])
    code = bytes.fromhex(EVM["creation_code"])
    assert schemas.evm_code_hash(NETWORK, code).hex() == EVM["code_hash"]
    created2 = derive_create2_address(NETWORK, creator, int(EVM["salt"], 16), code)
    assert created2.to_bytes(20, "big").hex() == EVM["create2"]
    assert derive_create_address(OTHER, creator, EVM["nonce"]) != created
    assert derive_create2_address(OTHER, creator, int(EVM["salt"], 16), code) != created2


def test_a_contract_created_on_a_network_has_the_address_of_that_network():
    from kern.evm import Op, WorldState, create_contract
    creator = int(EVM["creator"], 16)
    world = WorldState()
    world.get(creator).nonce = EVM["nonce"]
    code = bytes([Op.PUSH1, 0, Op.PUSH1, 0, Op.RETURN])
    address, result = create_contract(NETWORK, world, creator=creator, init_code=code, value=0, gas=100_000)
    assert result.success and address.to_bytes(20, "big").hex() == EVM["create"]
    salt = bytes.fromhex(EVM["salt"])
    address2, result2 = create_contract(NETWORK, WorldState(), creator=creator, init_code=code, value=0,
                                        gas=100_000, salt=int.from_bytes(salt, "big"))
    assert result2.success
    assert address2.to_bytes(20, "big") == schemas.evm_create2_address(NETWORK, bytes.fromhex(EVM["creator"]), salt,
                                                                       code)
    assert address2 != address


def a_signature_for_contracts(message: bytes) -> tuple[bytes, bytes]:
    """The key a seed gives for contracts on the network of the vectors
    (kern.keys.contract_key), the one of the vector of precompile 0x01, and
    its signature of a message, made by PyNaCl."""
    from nacl.signing import SigningKey
    signer = SigningKey(keys.contract_key(bytes(range(32)), NETWORK))
    return bytes(signer.verify_key), signer.sign(message).signature


def test_precompile_0x01_returns_the_address_of_the_note_for_the_key_it_verified():
    from kern.evm import execute_precompile
    message = bytes(range(32))
    public_key, signature = a_signature_for_contracts(message)
    assert public_key.hex() == EVM["signer_public_key"]
    result = execute_precompile(NETWORK, 0x01, message + public_key + signature, gas=10_000)
    assert result.success and result.return_data == bytes(12) + bytes.fromhex(EVM["signer"])
    assert result.return_data[12:] == schemas.evm_signer_address(NETWORK, public_key)
    elsewhere = execute_precompile(OTHER, 0x01, message + public_key + signature, gas=10_000)
    assert elsewhere.success and elsewhere.return_data == bytes(12) + schemas.evm_signer_address(OTHER, public_key)
    wrong = bytearray(signature)
    wrong[0] ^= 1
    assert execute_precompile(NETWORK, 0x01, message + public_key + bytes(wrong), gas=10_000).return_data == bytes(32)


def test_precompile_0x01_asks_the_rule_of_the_note_and_no_library():
    """The precompile asks kern.composite for its verdict, the rule of
    section 2.5 of the note, and reads nothing of PyNaCl itself: the
    address it returns is the one of the note."""
    tree = ast.parse((ROOT / "kern" / "evm" / "frames.py").read_text(encoding="utf-8"))
    imported = {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom)}
    imported |= {alias.name for node in ast.walk(tree) if isinstance(node, ast.Import) for alias in node.names}
    assert not {name for name in imported if name and name.split(".")[0] == "nacl"}
    assert not {name for name in imported if name and name.split(".")[-1] in ("crypto", "transaction")}
    assert "kern.addr" not in (ROOT / "kern" / "evm" / "frames.py").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Verifier keys (section 9.23), and the claims that name them
# ---------------------------------------------------------------------------

def test_the_identifier_of_a_verifier_key_is_the_one_of_the_note():
    from kern import zk_claims
    verifier_key = OBJECTS["kern.zk_claims.vk"]["object"]
    found = zk_claims.derive_verifier_key_hash(NETWORK, verifier_key)
    assert found == OBJECTS["kern.zk_claims.vk"]["digest"] == schemas.verifier_key_id(NETWORK, verifier_key).hex()
    assert len(found) == 2 * keys.HASH_BYTES
    assert zk_claims.derive_verifier_key_hash(OTHER, verifier_key) != found
    assert zk_claims.verifier_key_bytes(verifier_key) == bytes.fromhex(OBJECTS["kern.zk_claims.vk"]["encoding"])
    # What is not a key of the schema has no identifier: a coordinate written as a number, or of p.
    for wrong in ({**verifier_key, "alpha1": [1, 2]}, {**verifier_key, "alpha1": [str(schemas.BN254_P), "2"]}):
        with pytest.raises(schemas.Refused):
            zk_claims.derive_verifier_key_hash(NETWORK, wrong)


def test_a_claim_writes_its_coordinates_as_texts_of_digits():
    from kern import zk_claims
    large = 2**200 + 7                                          # beyond 64 bits, as the coordinates of a proof are
    claim = zk_claims.build_zk_claim(OBJECTS["kern.zk_claims.vk"]["digest"], [large, 0], [large, 1],
                                     [[2, 3], [4, large]], [5, 6], "a predicate")
    assert claim["public_inputs"] == [str(large), "0"]
    assert claim["proof"] == {"a": [str(large), "1"], "b": [["2", "3"], ["4", str(large)]], "c": ["5", "6"]}
    keys.canonical_json(claim)                                  # every number of it within 64 bits, or a text
    assert zk_claims.check_zk_claim_shape(claim)
    for wrong in ([-1, 2], [True, 2], ["1", 2], [1.5, 2]):
        with pytest.raises(ValueError):
            zk_claims.build_zk_claim("ab" * 48, [1], wrong, [[2, 3], [4, 5]], [5, 6], "x")


def test_the_shape_of_a_claim_takes_texts_of_digits_and_nothing_else():
    from kern import zk_claims
    claim = zk_claims.build_zk_claim("ab" * 48, [1, 2], [3, 4], [[5, 6], [7, 8]], [9, 10], "x")
    assert zk_claims.check_zk_claim_shape(claim)
    p = schemas.BN254_P
    for where, value in (("a", [3, 4]), ("a", ["3", "04"]), ("a", ["3", str(p)]), ("c", ["9", "-1"]),
                         ("c", ["9", "1e3"]), ("b", [["5", 6], ["7", "8"]]), ("b", [["5", "6"], ["7"]])):
        wrong = {**claim, "proof": {**claim["proof"], where: value}}
        assert not zk_claims.check_zk_claim_shape(wrong), (where, value)
    for inputs in ([1, 2], ["1", True], ["1", "two"], ["1", str(p)]):
        assert not zk_claims.check_zk_claim_shape({**claim, "public_inputs": inputs}), inputs


def groth16(public_inputs):
    """A verifier key, its identifier and a claim that satisfies the
    Groth16 equation, built by choosing discrete logs for every point and
    solving for C (tests/test_phase_b_zk_groth16.py), all written in the
    form of structure version 1."""
    from py_ecc import optimized_bn128 as ob

    from kern import zk_claims
    order = ob.curve_order

    def g1(k):
        x, y = ob.normalize(ob.multiply(ob.G1, k))
        return [str(int(x.n)), str(int(y.n))]

    def g2(k):
        x, y = ob.normalize(ob.multiply(ob.G2, k))
        return [[str(int(x.coeffs[0])), str(int(x.coeffs[1]))], [str(int(y.coeffs[0])), str(int(y.coeffs[1]))]]

    alpha, beta, gamma, delta = 11, 13, 17, 19
    ic_k = [23 + 2 * i for i in range(len(public_inputs) + 1)]
    r, s = 29, 31
    x_scalar = (ic_k[0] + sum(x * k for x, k in zip(public_inputs, ic_k[1:]))) % order
    t = ((r * s - alpha * beta - x_scalar * gamma) * pow(delta, -1, order)) % order
    verifier_key = {"alpha1": g1(alpha), "beta2": g2(beta), "gamma2": g2(gamma), "delta2": g2(delta),
                    "ic": [g1(k) for k in ic_k]}
    identifier = zk_claims.derive_verifier_key_hash(NETWORK, verifier_key)
    numbers = lambda point: [int(text) for text in point]                        # noqa: E731
    claim = zk_claims.build_zk_claim(identifier, list(public_inputs), numbers(g1(r)),
                                     [numbers(row) for row in g2(s)], numbers(g1(t)), "a test predicate")
    return verifier_key, identifier, claim


def test_a_claim_is_verified_with_the_key_its_identifier_names():
    from kern import zk_claims
    verifier_key, identifier, claim = groth16([42, 7])
    schemas.check("verifier key", verifier_key, NETWORK)
    assert claim["verifier_key_hash"] == identifier and len(identifier) == 2 * keys.HASH_BYTES
    assert zk_claims.verify_zk_claim(NETWORK, claim, {identifier: verifier_key}) is True
    # On another network the key has another identifier: the claim names no key there.
    assert zk_claims.verify_zk_claim(OTHER, claim, {identifier: verifier_key}) is False
    other = zk_claims.derive_verifier_key_hash(OTHER, verifier_key)
    assert zk_claims.verify_zk_claim(OTHER, {**claim, "verifier_key_hash": other}, {other: verifier_key}) is True
    # A registry entry under the identifier of another key, or that is not a key of the schema, verifies nothing.
    another = {**verifier_key, "alpha1": groth16([1])[0]["ic"][0]}
    assert zk_claims.verify_zk_claim(NETWORK, claim, {identifier: another}) is False
    as_numbers = {**verifier_key, "alpha1": [int(text) for text in verifier_key["alpha1"]]}
    assert zk_claims.verify_zk_claim(NETWORK, claim, {identifier: as_numbers}) is False


@pytest.mark.parametrize("where", ["a", "b", "c", "public_inputs"])
def test_a_claim_whose_numbers_are_not_texts_of_digits_is_refused_with_its_key_at_hand(where):
    """The check of section S-MED-2 of the review of the release 1.1 rc,
    in the form of structure version 1: a number that is not a text of
    digits is refused, even with the right key in the registry."""
    from kern import zk_claims
    verifier_key, identifier, claim = groth16([42, 7])
    registry = {identifier: verifier_key}
    assert zk_claims.verify_zk_claim(NETWORK, claim, registry) is True
    if where == "public_inputs":
        wrong = {**claim, "public_inputs": [42, 7]}
    elif where == "b":
        wrong = {**claim, "proof": {**claim["proof"], "b": [[int(t) for t in row] for row in claim["proof"]["b"]]}}
    else:
        wrong = {**claim, "proof": {**claim["proof"], where: [int(t) for t in claim["proof"][where]]}}
    assert not zk_claims.check_zk_claim_shape(wrong)
    assert zk_claims.verify_zk_claim(NETWORK, wrong, registry) is False
