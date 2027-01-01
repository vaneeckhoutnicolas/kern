# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The vectors of structure version 1 whose signatures are real
(docs/api-stability.md, section 9.11), read with kern.transition and
kern.state, every signature verified.

tests/vectors/kern/signed.json holds states, whole blocks, headers,
propose messages, votes, certificates, final blocks and rollup batches,
each a valid object or one change away from one, with the verdict its
construction gives; an object that holds the order of the rules is two
changes away, and names the two rules it breaks (`breaks`), and the rollup
batches are read with kern/rollup.py. tests/signed_vectors.py builds it and
signs half of it; the Go program kept next to the file signs the other half,
and reads the whole file with tables of its own:

    go run profile_check.go -signed signed.json

The signatures made in Python are drawn at random, so the file is kept as
it was written (tests/test_vectors.py holds its digest): from the
signatures it holds, its program writes it again, to the byte.
"""

from __future__ import annotations

import inspect
import json
from collections import Counter
from pathlib import Path
from typing import Any, Mapping, Optional

import pytest

import chain_v1
import identities_v1
import schema_vectors as sv
import signed_vectors
from kern import emergency, keys, schemas, transition
from kern import state as kern_state

ROOT = Path(__file__).resolve().parent.parent
FILE = signed_vectors.FILE
NETWORK = signed_vectors.NETWORK
# The rules of section 9.31 that an object of a block can break, each in a block that it alone refuses, the last one in
# a block of an emergency; the others are of the instance, or of an object that no such block carries.
CARRIED = {"outside_the_validators", "not_this_crisis", "after_the_exit", "silenced", "wrong_sequence", "no_backup_key",
           "backup_key_spent", "declared_already", "wrong_backup_signature", "withdrawals_full",
           "withdrawn_already", "known_backup_key", "wrong_withdrawal_signature", "not_its_backup_key",
           "silenced_already", "voted_already", "wrong_exit_signature", "not_in_the_exit", "evidence_too_old"}
# The rules other than that of a signature that a transaction of the exit from an emergency breaks (section 9.38).
CHARGED = {"key_of_another", "not_in_this_regime", "fee_under_floor"}
# The rules of a form that a block of another form than that of its regime breaks (section 9.33), and how often.
UNFORMED = {"bad_signature": 2, "bad_text": 1, "bad_key": 1, "missing_field": 1}
CONSENSUS_FAMILIES = ("headers", "proposals", "votes", "certificates", "final_blocks", "state_before")


@pytest.fixture(scope="module")
def document() -> dict:
    return signed_vectors.read()


def _parent(document: dict, vector: dict) -> dict:
    """The header of the parent of the block a vector is about. For a block
    of level 1 it is the block of level 0 of the genesis of its state, at
    the moment the vector gives."""
    if "genesis_timestamp" in vector:
        state = document["states"][vector["state"]]
        assert state["level"] == 0, vector["why"]
        genesis = chain_v1.genesis(state, NETWORK, vector["genesis_timestamp"])
        assert vector["parent"] == kern_state.first_header(genesis), vector["why"]
    else:
        schemas.check("header", vector["parent"], NETWORK)
    return vector["parent"]


def _with_its_block(document: dict, vector: dict) -> transition.Lifted:
    """What the block a vector is judged with gives back (section 9.6): the whole block at the place it names."""
    if "with_block" not in vector:
        return transition.NOBODY
    whole = document["blocks"][vector["with_block"]]
    assert whole["from"] == vector["state"], vector["why"]
    return transition.lifted_by(NETWORK, document["states"][vector["state"]], whole["block"])


class _Votes(transition.Verifier):
    """This module's verifier, except that every vote a report quotes is
    taken for signed: it counts how often it is asked."""

    def __init__(self) -> None:
        self.asked = 0

    def evidence(self, network_id: bytes, key: Optional[bytes], vote: Mapping[str, Any]) -> bool:
        self.asked += 1
        return True


def _without_signatures(value: dict, tx: dict) -> Any:
    """What a report does on the tables of a state, its signatures not
    read: the engine of section 9.17, `slash`."""
    tables = {name: value[name] for name in transition.SLASHED_TABLES if name != "protocol"}
    tables.update(level=value["level"] + 1, protocol=value["governance"]["protocol"],
                  regimes=value["regimes"],
                  **{name: value["constants"][name] for name in ("report_window_blocks", "weight_period_blocks",
                                                                 "backup_key_delay_blocks")})
    return transition.slash(tables, [{"sender": tx["sender"], "kind": tx["kind"], "params": tx["params"]}])["did"][0]


def _signature_texts(value: Any, path: str = "") -> list[str]:
    """Where a signature stands in a value: names and positions, separated by dots."""
    if isinstance(value, dict):
        return [found for name in value for found in _signature_texts(value[name], f"{path}.{name}" if path else name)]
    if isinstance(value, list):
        return [found for position, item in enumerate(value) for found in _signature_texts(item, f"{path}.{position}")]
    return [path] if isinstance(value, str) and value.startswith(keys.SIGNATURE_TEXT_PREFIX) else []


# ---------------------------------------------------------------------------
# The file, as its program writes it
# ---------------------------------------------------------------------------

def test_the_file_is_what_its_program_writes_from_the_signatures_it_holds(document):
    """Built again with the fee floor it names, every signature taken from
    the file for the request its record names: the same text, to the byte.
    The Go program makes its half of the signatures again (`-signed`)."""
    rebuilt = signed_vectors.build(document["fee_floor"], {program: signed_vectors.Replay(document, program)
                                                            for program in signed_vectors.PROGRAMS})
    assert signed_vectors.written(signed_vectors.shortened(rebuilt)) == FILE.read_text(encoding="utf-8")


def test_a_long_text_that_the_file_repeats_stands_once_and_every_other_one_in_its_place(document):
    """The short form gives the document back to the byte, and holds no
    text for nothing: each one is long, held once, and named twice or
    more."""
    short = json.loads(FILE.read_text(encoding="utf-8"))
    texts, named, long = short.pop("texts"), Counter(), Counter()

    def seen(text: str) -> str:
        if text.startswith("@"):
            named[text] += 1
        elif len(text) > signed_vectors.LONG_TEXT:
            long[text] += 1
        return text

    signed_vectors._changed_texts(short, seen)
    assert set(named) == {f"@{place}" for place in range(len(texts))} and min(named.values()) >= 2
    assert len(set(texts)) == len(texts) and min(len(text) for text in texts) > signed_vectors.LONG_TEXT
    assert set(long.values()) == {1} and not set(long) & set(texts)
    assert signed_vectors.expanded({**short, "texts": texts}) == document
    assert signed_vectors.shortened(document) == {**short, "texts": texts}
    with pytest.raises(ValueError):
        signed_vectors.shortened({**document, "description": "@0"})


def test_the_document_the_ci_and_the_program_that_builds_the_file_run_the_go_program_on_it():
    """The Go program is the second judge of the file: section 9.11 names
    the command, the continuous integration runs it beside the three runs
    of the Go program it had, the release guide runs it beside the same
    three and says what it prints, and the program that builds the file
    runs it on the file it writes, and fails with it."""
    command = "go run profile_check.go -signed signed.json"
    document = (ROOT / "docs" / "api-stability.md").read_text(encoding="utf-8")
    nine_eleven = document[document.index("### 9.11 "):document.index("### 9.12 ")]
    assert command in nine_eleven
    workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    runs = [line.strip() for line in workflow.splitlines() if line.strip().startswith("run: go run profile_check.go")]
    assert runs == ["run: go run profile_check.go profile.json ed25519_edge_cases.json composite_signatures.json",
                    "run: go run profile_check.go -official ..", "run: go run profile_check.go -schemas schemas.json",
                    f"run: {command}"]
    guide = (ROOT / "docs" / "release-tagging.md").read_text(encoding="utf-8")
    steps = [line.strip().removeprefix("(cd tests/vectors/kern && ").rstrip(")") for line in guide.splitlines()
             if "go run profile_check.go" in line]
    assert steps == [run.removeprefix("run: ") for run in runs]
    assert f"(cd tests/vectors/kern && {command})\n" \
           "# Expected: two lines, ending with \"as the Python reference\" and \"byte for byte\"\n" in guide
    program = (FILE.parent / "profile_check.go").read_text(encoding="utf-8")
    assert 'os.Args[1] == "-signed"' in program and command in program
    # What the guide expects is what the program prints once every vector holds: the vectors, then the signatures.
    printed = program.split("func checkSigned(")[1].split("\n}\n")[0].split("if failures == 0 {")[-1]
    assert [part.rsplit('"', 1)[1] for part in printed.split('\\n"')[:-1]] == [
        "every signature verified, as the Python reference",
        "%d signatures made in Python verified, %d made here made again byte for byte"]
    assert signed_vectors.JUDGE == ["run", "profile_check.go", "-signed", FILE.name]


def test_the_file_is_put_back_as_it_was_unless_the_go_program_accepts_it(tmp_path):
    """The program that builds the file writes it, then keeps it only if
    the Go program accepts it: on a refusal, and on anything that stops
    the Go program before it answers, the file is put back as it was, or
    taken away where there was none. A stand in judges here, so that the
    test runs no Go program; `main` writes the file through that one
    function and no other way."""
    path = tmp_path / FILE.name
    path.write_bytes(b"kept\n")
    assert signed_vectors.kept("built\n", lambda: True, path) and path.read_bytes() == b"built\n"
    assert not signed_vectors.kept("refused\n", lambda: False, path) and path.read_bytes() == b"built\n"

    def stopped() -> bool:
        assert path.read_bytes() == b"stopped\n"           # what is judged is the file just written
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        signed_vectors.kept("stopped\n", stopped, path)
    assert path.read_bytes() == b"built\n"
    path.unlink()
    assert not signed_vectors.kept("refused\n", lambda: False, path) and not path.exists()
    source = inspect.getsource(signed_vectors.main)
    assert "kept(text, " in source and not any(way in source for way in ("write_text", "write_bytes", "unlink"))


def test_the_file_builds_again_for_another_fee_floor(document):
    """The two values of the fee floor are arguments of the program. Built
    with others, every vector keeps the verdict it says, since the program
    stops on one that does not, and every state holds those values."""
    floor = {"fee_floor_base": 1_000, "fee_floor_per_byte": 10}
    built = signed_vectors.build(floor, {program: signed_vectors.Python() for program in signed_vectors.PROGRAMS})
    assert built["fee_floor"] == floor
    for value in built["states"].values():
        assert value["parameters"]["fee_floor_enabled"] is True
        assert {name: value["parameters"][name] for name in floor} == floor
    families = list(signed_vectors.Build(floor, {}).file)
    assert {family: len(built[family]) for family in families} == {family: len(document[family]) for family in families}


def test_every_state_is_a_state_with_the_fee_floor_of_the_file_turned_on(document):
    floor = document["fee_floor"]
    assert sorted(floor) == ["fee_floor_base", "fee_floor_per_byte"]
    for name, value in document["states"].items():
        kern_state.check("state", value, NETWORK)
        assert value["parameters"]["fee_floor_enabled"] is True, name
        assert {member: value["parameters"][member] for member in floor} == floor, name


# ---------------------------------------------------------------------------
# What a block does, its signatures verified (section 9.16)
# ---------------------------------------------------------------------------

def _forms(block: dict) -> set[str]:
    """The schemas of a block that hold this one: that of normal operation, that of an emergency, or none."""
    held = set()
    for schema, check in (("block", schemas.check), ("emergency block", emergency.check)):
        try:
            check(schema, block, NETWORK)
            held.add(schema)
        except schemas.Refused:
            pass
    return held


def test_every_whole_block_leads_where_the_file_says_with_its_signatures_verified(document):
    states, seen = document["states"], Counter()
    for vector in document["blocks"]:
        why, before, block = vector["why"], states[vector["from"]], vector["block"]
        assert _forms(block) == {vector.get("form", "block")} - {None}, why
        answer = transition.apply(NETWORK, before, block)
        if "rule" in vector:
            if vector["rule"] in UNFORMED:
                # The form of its regime refuses it, before anything else is looked at.
                normal = before["regimes"][-1]["regime"] == "normal"
                assert vector.get("form", "block") != ("block" if normal else "emergency block"), why
                named = {name: vector[name] for name in ("rule", "at") if name in vector}
                assert answer == {"valid": False, **named}, why
                assert "then" not in vector and "object" not in vector, why
                seen[vector["rule"]] += 1
                continue
            place = "at" if vector["rule"] in {transition.SIGNATURE_RULE, *CHARGED} else "object"
            assert answer == {"valid": False, "rule": vector["rule"], place: vector[place]}, why
            assert "then" not in vector and len({"at", "object"} & set(vector)) == 1, why
            if place == "object":
                # The objects before it break nothing, and a block that carries those alone is valid.
                assert vector["rule"] in {*emergency.RULES, *emergency.EXIT_VOTE_RULES,
                                          *emergency.EXIT_DECLARATION_RULES}, why
                carried = block["emergency"][:vector["object"]]
                header = {name: item for name, item in block["header"].items() if name != "emergency_root"}
                kept = {"header": header, "transactions": block["transactions"]}
                if carried:
                    header["emergency_root"] = schemas.emergency_root(NETWORK, carried).hex()
                    kept["emergency"] = carried
                assert transition.transition(NETWORK, before, kept)["valid"], why
            elif vector["rule"] in CHARGED:
                # Whoever signed it, the block is invalid by that rule, and the transactions before it break none.
                assert transition.transition_verified_by(sv.FILLERS, NETWORK, before, block) == answer, why
            elif why == "the rotation of an account to a key of the scheme of a validator":
                # Whoever signed it too: no rotation goes to the scheme of the other role.
                assert transition.transition_verified_by(sv.FILLERS, NETWORK, before, block) == answer, why
            elif not emergency.declared_in(
                    states[vector["from"]]["emergency"], block["transactions"][vector["at"]]["sender"],
                    block["header"]["level"]) and "emergency" not in block:
                # One change away from a valid block: every signature taken for verified, it breaks no rule.
                assert transition.transition_verified_by(sv.FILLERS, NETWORK, before, block)["valid"], why
            seen[vector["rule"]] += 1
            continue
        then = vector["then"]
        assert answer == {"valid": True, "state": states[then["state"]], "failed": then["failed"]}, why
        assert block["header"]["state_root"] == then["state_root"] == \
            kern_state.state_root(NETWORK, answer["state"]).hex(), why
        reports = [position for position, tx in enumerate(block["transactions"])
                   if tx["kind"] == "slash_consensus_equivocation"]
        assert sorted(then.get("did", {})) == [str(position) for position in reports], why
        for position in reports:
            did = then["did"][str(position)]
            assert len(block["transactions"]) == 1, why          # the tables of the state before the block
            unsigned = _without_signatures(before, block["transactions"][position])
            votes = _Votes()
            trusted = transition.transition_verified_by(votes, NETWORK, before, block)
            if did == "reported":
                assert unsigned == "reported" and position not in answer["failed"], why
            elif did == transition.EVIDENCE_RULE:
                # The rules before it hold: the signatures alone make the report fail, and the block stays valid.
                assert unsigned == "reported" and position in answer["failed"], why
                assert position not in trusted["failed"] and votes.asked > 0, why
            else:
                # A rule of the list before it is broken: the report fails for it, whatever its signatures.
                assert did in transition.SLASH_RULES and unsigned == did, why
                assert position in answer["failed"] and position in trusted["failed"] and votes.asked == 0, why
            seen[did] += 1
        seen["valid"] += 1
    # A hybrid object of a block of an emergency is refused by its form, before any signature is looked at: its key is
    # none of the emergency, its signature has not the length of one, or the rotation of a validator lacks one of its
    # three.
    assert seen == {"valid": 73, transition.SIGNATURE_RULE: 29, **UNFORMED, **dict.fromkeys(CHARGED, 1),
                    "reported": 10, transition.EVIDENCE_RULE: 5,
                    "too_old": 3, "not_an_offence": 1, **dict.fromkeys(CARRIED, 1), "wrong_sequence": 3,
                    "backup_key_spent": 2, "wrong_backup_signature": 4, "declared_already": 7,
                    "wrong_withdrawal_signature": 2, "after_the_exit": 2}


# ---------------------------------------------------------------------------
# What the consensus checks, on the state before the block (section 9.6)
# ---------------------------------------------------------------------------

def test_every_header_message_vote_certificate_and_final_block_breaks_the_rule_the_file_says(document):
    states = document["states"]
    for vector in document["headers"]:
        schemas.check("header", vector["header"], NETWORK)
        assert transition.header_rule(NETWORK, states[vector["state"]], _parent(document, vector),
                                      vector["header"], _with_its_block(document, vector)) == vector["rule"], \
            vector["why"]
    for vector in document["proposals"]:
        schemas.check("propose message", vector["message"], NETWORK)
        assert transition.propose_rule(NETWORK, states[vector["state"]], _parent(document, vector),
                                       vector["message"], _with_its_block(document, vector)) == vector["rule"], \
            vector["why"]
    for vector in document["votes"]:
        schemas.check("vote", vector["vote"], NETWORK)
        assert transition.vote_rule(NETWORK, states[vector["state"]], vector["vote"],
                                    _with_its_block(document, vector)) == vector["rule"], vector["why"]
    for vector in document["certificates"]:
        schemas.check("certificate", vector["certificate"], NETWORK)
        assert transition.certificate_rule(NETWORK, states[vector["state"]], vector["certificate"],
                                           _with_its_block(document, vector)) == vector["rule"], vector["why"]
    for vector in document["final_blocks"]:
        final_block = vector["final_block"]
        schemas.check("block", final_block["block"], NETWORK)
        schemas.check("certificate", final_block["certificate"], NETWORK)
        assert transition.final_block_rule(NETWORK, states[vector["state"]], _parent(document, vector),
                                           final_block) == vector["rule"], vector["why"]
        # The form of a final block holds the four points of its first rule (section 9.7).
        try:
            schemas.check("final block", final_block, NETWORK)
            formed = True
        except schemas.Refused:
            formed = False
        assert formed is (vector["rule"] != "not_the_certificate_of_the_block"), vector["why"]


def test_an_object_that_breaks_two_rules_is_named_for_the_first_in_the_order_of_section_9_6(document):
    """Section 9.6 gives the order in which each object's rules are looked
    at: it says which name is given to an object that breaks several, which
    is refused whatever the name. Each list has an object that breaks two
    of its rules, with the rules it breaks (`breaks`), in that order: the
    first is its verdict, and a reader that looks in another order names
    the second."""
    orders = {"headers": transition.CONSENSUS_RULES[:4], "proposals": transition.CONSENSUS_RULES,
              "votes": transition.CONSENSUS_RULES, "certificates": transition.CONSENSUS_RULES,
              "final_blocks": ("not_the_certificate_of_the_block",) + transition.CONSENSUS_RULES[:3]
              + transition.CADENCE_RULES + ("signer_not_a_validator", "no_quorum", "wrong_header_signature",
                                            "wrong_message_signature")}
    for family, order in orders.items():
        twice = [vector for vector in document[family] if len(vector.get("breaks", ())) >= 2]
        assert twice, family
        for vector in twice:
            assert vector["rule"] == vector["breaks"][0], vector["why"]
            assert [rule for rule in order if rule in vector["breaks"]] == vector["breaks"], vector["why"]
    assert all(len(vector.get("breaks", (1, 2))) >= 2 for family in orders for vector in document[family])


def test_a_certificate_is_judged_on_the_state_before_its_block_where_the_weights_change(document):
    """Three kinds of blocks change weights, each the block of a boundary:
    the one whose snapshot counts a delegation, one in which a slash bites,
    and one in which a delegation stops weighing. A certificate of such a block holds on the state before it
    and not after, or the other way round: the verdict is the one of the
    state before, and the weights of the state after would say the other
    one."""
    states, readings, changes = document["states"], set(), set()
    for vector in document["state_before"]:
        why, block, certificate = vector["why"], vector["block"], vector["certificate"]
        before, after = states[vector["before"]], states[vector["after"]]
        assert transition.apply(NETWORK, before, block) == {"valid": True, "state": after, "failed": []}, why
        assert (certificate["kind"], certificate["level"], certificate["block_hash"]) == (
            "endorse", block["header"]["level"], schemas.block_hash(NETWORK, block["header"]).hex()), why
        assert transition.certificate_rule(NETWORK, before, certificate) == vector["rule"], why
        holds_after = transition.two_thirds(after, certificate["signatures"])
        assert holds_after is vector["holds_after"] is (vector["rule"] is not None), why
        readings.add((before["consensus_set"] != after["consensus_set"], vector["rule"]))
        level, constants = block["header"]["level"], before["constants"]
        assert level % constants["weight_period_blocks"] == 0, why
        if any(tranche["level"] > level - constants["weight_period_blocks"] - constants["backup_key_delay_blocks"]
               for holding in before["delegations"].values() for tranche in holding["tranches"]):
            changes.add("a delegation counted")
        if any(slash["due"] == level for slash in before["pending_slashes"]):
            changes.add("a slash")
        if any(holding.get("ends_at") == level for holding in before["delegations"].values()):
            changes.add("the end of a delegation")
    # Weights that change, and a certificate of each reading; and each of the three kinds of blocks that change
    # them (section 9.6).
    assert readings == {(True, None), (True, "no_quorum")}
    assert changes == {"a delegation counted", "a slash", "the end of a delegation"}


def test_the_draw_reads_the_weights_the_epoch_opened_with_and_no_other_list(document):
    """Two kinds of headers say which list the draw reads. The one of a
    block that opens an epoch on other weights: its proposer is named with
    `draw_weights` of the state before the block, and another validator with
    those it writes. The one of a block that follows, in the same epoch, a
    block in which a slash bit or a delegation stopped weighing: its proposer is
    named with `draw_weights`, and another validator with `consensus_set`,
    which that block lowered."""
    states, parted = document["states"], []
    leads = {json.dumps(vector["block"]["header"], sort_keys=True): vector["then"]["state"]
             for vector in document["blocks"] if "then" in vector}
    for vector in document["headers"]:
        header, before = vector["header"], states[vector["state"]]
        after = states.get(leads.get(json.dumps(header, sort_keys=True), ""))
        if after is None:
            continue
        others = {"written by the block": after["draw_weights"], "consensus_set": before["consensus_set"]}
        others = {which: weights for which, weights in others.items() if weights != before["draw_weights"]}
        entry, round_ = transition.draw_entry(before), header["payload_round"]
        assert transition.proposer(NETWORK, before, entry, round_) == header["proposer"], vector["why"]
        for which, weights in others.items():
            assert transition.proposer(NETWORK, {**before, "draw_weights": weights}, entry, round_) != \
                header["proposer"], vector["why"]
            parted.append((vector["state"], header["level"], which))
    assert parted == [("period_3", 4, "written by the block"), ("period_8", 9, "consensus_set"),
                      ("slashing_4_4", 5, "consensus_set"), ("slashing_2_4", 5, "consensus_set")]


def test_an_account_that_has_a_key_and_is_no_validator_signs_no_vote_and_no_certificate(document):
    """The one rule each of these two objects breaks: its level is the one
    after the state, each signature verifies with the key the registry
    holds for its address at that level, the validators of the certificate
    hold the quorum, and one address is no validator."""
    alone = 0
    for vector in document["votes"] + document["certificates"]:
        state, said = document["states"][vector["state"]], vector.get("vote") or vector["certificate"]
        if vector["rule"] != "signer_not_a_validator" or said["level"] != state["level"] + 1:
            continue
        votes = [said] if "vote" in vector else [
            {**{name: said[name] for name in ("kind", "level", "round", "block_hash")}, "validator": address,
             "signature": signature} for address, signature in said["signatures"].items()]
        held = [kern_state.current_key(state, vote["validator"], vote["level"]) for vote in votes]
        if None in held:
            continue
        assert all(schemas.verify_message(NETWORK, vote, key) for vote, key in zip(votes, held)), vector["why"]
        validators = {entry["address"] for entry in state["consensus_set"]}
        assert len([vote for vote in votes if vote["validator"] not in validators]) == 1, vector["why"]
        assert "vote" in vector or transition.two_thirds(state, said["signatures"].keys() & validators), vector["why"]
        alone += 1
    assert alone == 2


def test_the_votes_of_another_level_on_the_hash_of_a_block_verify_on_that_hash(document):
    """The final block whose certificate is of another level: its four
    signatures are votes of level 2 for the hash of the block itself."""
    [vector] = [vector for vector in document["final_blocks"] if "for another level" in vector["why"]]
    given, state = vector["final_block"], document["states"][vector["state"]]
    certificate = given["certificate"]
    assert certificate["block_hash"] == schemas.block_hash(NETWORK, given["block"]["header"]).hex()
    assert (certificate["level"], given["block"]["header"]["level"], len(certificate["signatures"])) == (2, 1, 4)
    for address, signature in certificate["signatures"].items():
        vote = {**{name: certificate[name] for name in ("kind", "level", "round", "block_hash")},
                "validator": address, "signature": signature}
        key = kern_state.current_key(state, address, 2)
        assert key is not None and schemas.verify_message(NETWORK, vote, key), address


def _holds_the_property(state: dict, given: dict, kept: dict) -> None:
    """What a kept certificate is (section 9.6): a certificate that holds,
    with the fields of the one it was made from and some of its
    signatures, from which no signature can be taken away without losing
    the quorum."""
    assert transition.certificate_rule(NETWORK, state, kept) is None
    assert {name: kept[name] for name in kept if name != "signatures"} == {
        name: given[name] for name in ("kind", "level", "round", "block_hash")}
    assert kept["signatures"].items() <= given["signatures"].items()
    for address in kept["signatures"]:
        assert not transition.two_thirds(state, set(kept["signatures"]) - {address}), address


def test_a_kept_certificate_holds_the_quorum_with_signatures_of_the_one_it_was_made_from(document):
    """Which signatures a node keeps is not a rule of the document: the
    property is judged, not the choice. Of the certificate the file holds,
    and of the one kern.transition keeps from the same certificate."""
    states = document["states"]
    for vector in document["kept"]:
        state, given = states[vector["state"]], vector["certificate"]
        assert transition.certificate_rule(NETWORK, state, given) is None
        _holds_the_property(state, given, vector["kept"])
        _holds_the_property(state, given, transition.smallest_certificate(state, given))


def test_the_draws_the_quorums_and_the_backup_keys_of_a_level(document):
    for vector in document["draws"]:
        entry = transition.draw_entry({"draw_seed": vector["draw_seed"], "level": vector["level"] - 1})
        assert entry.hex() == vector["entry"]
        assert str(transition.proposer_draw(NETWORK, entry, vector["round"])) == vector["number"]
        assert transition.proposer(NETWORK, vector, entry, vector["round"]) == vector["proposer"]
    for vector in document["quorums"]:
        assert transition.two_thirds(vector, vector["signers"]) is vector["holds"], vector["why"]
    # The backup key of a level, at both ends of each wait: the first entry of an address counts from its own
    # level, a later one from its level plus the constant, and not one level before.
    tested: dict[tuple[str, str], set[int]] = {}
    for vector in document["backup_keys"]:
        value = document["states"][vector["state"]]
        current = kern_state.current_backup_key(value, vector["address"], vector["level"])
        assert (None if current is None else keys.backup_key_text(current)) == vector["backup_key"], vector["level"]
        tested.setdefault((vector["state"], vector["address"]), set()).add(vector["level"])
    bounds = 0
    for (name, address), levels in tested.items():
        value = document["states"][name]
        delay = value["constants"]["backup_key_delay_blocks"]
        for position, entry in enumerate(value["keys"][address]):
            counts = entry["from"] + (delay if position else 0)
            if counts == 0:
                continue
            assert {counts - 1, counts} <= levels, (address, counts)
            assert kern_state.current_backup_key(value, address, counts - 1) != \
                kern_state.current_backup_key(value, address, counts)
            bounds += 1
    assert bounds == 3                                       # a first key, then two rotations


def _signers(family: str, vector: dict) -> list[str]:
    """The validators whose signature a header, a propose message, a vote
    or a certificate carries."""
    if family == "headers":
        return [vector["header"]["proposer"]]
    if family == "proposals":
        return [vector["message"]["validator"]]
    if family == "votes":
        return [vector["vote"]["validator"]]
    return sorted(vector["certificate"]["signatures"])


def test_a_validator_that_rotates_its_key_signs_with_the_key_of_each_level(document):
    """Section 9.6, read with section 9.14. A validator whose rotation is in
    the block of level H signs the header of that block with the key the
    rotation replaces; its header, its propose message, its votes and its
    signatures in a certificate of level H + 1 are signed with the new key,
    and judged on the state after that block, where the new entry is from
    H + 1. The file holds each of them signed by the key of its level,
    valid, and by the other key, which breaks the rule of its signature."""
    states, seen = document["states"], Counter()
    rules = {"headers": "wrong_header_signature", "proposals": "wrong_message_signature",
             "votes": "wrong_message_signature", "certificates": "wrong_message_signature"}
    for family, rule in rules.items():
        for vector in document[family]:
            value = states[vector["state"]]
            level = value["level"] + 1
            for address in _signers(family, vector):
                if address in value["keys"] and kern_state.current_key(value, address, level) != \
                        kern_state.current_key(value, address, value["level"]):
                    assert vector["rule"] in (None, rule), vector["why"]
                    seen[family, "after", vector["rule"]] += 1
    # And the header of the block that holds the rotation of a validator, on the state before that block.
    rotating = {(vector["from"], vector["block"]["header"]["txs_root"]) for vector in document["blocks"]
                if "then" in vector for tx in vector["block"]["transactions"] if tx["kind"] == "rotate_key"
                and tx["sender"] in {entry["address"] for entry in states[vector["from"]]["consensus_set"]}}
    for vector in document["headers"]:
        if (vector["state"], vector["header"]["txs_root"]) in rotating:
            seen["headers", "before", vector["rule"]] += 1
    assert set(seen) == {(family, "after", verdict) for family, rule in rules.items() for verdict in (None, rule)} | {
        ("headers", "before", None), ("headers", "before", "wrong_header_signature")}


# ---------------------------------------------------------------------------
# A rollup batch, signed by its sequencer (section 9.20)
# ---------------------------------------------------------------------------

def test_a_batch_is_verified_with_the_key_the_registry_holds_for_its_sequencer(document):
    """Section 9.20, read with section 9.14. A batch is signed by its
    sequencer in the context `kern.batch`, and verified with the key the
    registry of a state holds for the address of the sequencer at the
    level the vector gives: a batch carries no key. kern/rollup.py reads
    each vector: a valid batch is taken by a rollup, and the same batch with
    either part of its signature turned over, or read at a level whose key
    is another one, is refused. Each of the two programs signs one."""
    from kern import rollup
    vectors = document["batches"]
    for vector in vectors:
        batch = vector["batch"]
        schemas.check("rollup batch", batch, NETWORK)
        assert schemas.batch_hash(NETWORK, batch).hex() == vector["hash"], vector["why"]
        state = document["states"][vector["state"]]
        assert transition.batch_signed(NETWORK, state, batch, vector["level"]) is vector["valid"], vector["why"]
        found = transition.signing_key(state, batch["sequencer"], vector["level"])
        key = None if found is None else found[1]
        assert rollup.Batch.from_dict(batch).verify_signature(NETWORK, key) is vector["valid"], vector["why"]
        posted = rollup.RollupState(rollup=rollup.Rollup(rollup_id=batch["rollup_id"],
                                                         bridge_address=chain_v1.address("the bridge"),
                                                         sequencer_address=batch["sequencer"], sequencer_bond=1,
                                                         genesis_state_root=batch["parent_state_root"]),
                                    network_id=NETWORK)
        answer = posted.post_batch(rollup.Batch.from_dict(batch), vector["level"], batch["timestamp"], key)
        assert answer == ((True, "ok") if vector["valid"] else (False, "invalid sequencer signature")), vector["why"]
    # For each program: a valid batch, the same batch with its ML-DSA part or its ECDSA part turned over, and the
    # same batch read at a level whose key is another one; then a batch at the last level before an emergency, and
    # the same one at the level that retires the scheme of its key.
    changed = {record["at"]: record.get("changed") for record in document["signatures"]}
    for program in signed_vectors.PROGRAMS:
        seen = []
        for position, vector in enumerate(vectors):
            if vector["signed_by"] == program:
                place = changed[f"batches.{position}.batch.signature"]
                part = None if place is None else "mldsa" if place < signed_vectors.MLDSA_BYTES else "ecdsa"
                seen.append((part, vector["valid"]))
        assert sorted(seen, key=str) == sorted([(None, True), ("mldsa", False), ("ecdsa", False), (None, False),
                                                (None, True), (None, False)], key=str), program
    for state in ("backups", "crisis"):
        valid = {vector["level"]: vector["batch"] for vector in vectors if vector["valid"] and vector["state"] == state}
        later = [vector for vector in vectors if vector["state"] == state and vector["level"] not in valid]
        assert len(valid) == 1 and len(later) == 2
        assert all(not vector["valid"] and vector["batch"] in [
            other["batch"] for other in vectors if other["valid"]] for vector in later)


# ---------------------------------------------------------------------------
# The names, the identities and the signatures of the file
# ---------------------------------------------------------------------------

def test_the_rules_the_file_names_are_those_of_the_module_and_each_rule_of_the_consensus_has_a_vector(document):
    named = Counter(vector["rule"] for family in CONSENSUS_FAMILIES for vector in document[family])
    assert set(named) - {None} <= set(transition.CONSENSUS_RULES) | set(transition.CADENCE_RULES)
    assert set(transition.CONSENSUS_RULES) <= set(named)
    assert CARRIED <= {*emergency.RULES, *emergency.EXIT_VOTE_RULES, *emergency.EXIT_DECLARATION_RULES}
    assert CHARGED <= {*transition.BLOCK_RULES, *transition.KEY_RULES, transition.REGIME_RULE}
    assert {vector.get("rule") for vector in document["blocks"]} == \
        {None, transition.SIGNATURE_RULE} | CARRIED | CHARGED | set(UNFORMED)
    assert set(UNFORMED) <= set(schemas.RULES)
    assert {did for vector in document["blocks"] for did in vector.get("then", {}).get("did", {}).values()} == {
        "reported", transition.EVIDENCE_RULE, "too_old", "not_an_offence"}


def test_the_identities_are_those_of_the_numbers_of_the_tests(document):
    for entry in document["identities"]:
        pair = identities_v1.identity(entry["number"])
        assert bytes.fromhex(entry["seed"]) == identities_v1.seed(entry["number"])
        assert {"address": pair.address, **chain_v1.carried(pair)} == {
            name: entry[name] for name in ("address", "public_key", "backup_key")}


def test_every_signature_of_the_file_is_what_its_record_says(document):
    """Every signature verifies with the key of the identity its record
    names, for its purpose and on the network of its context, over the
    bytes it records; one damaged on purpose verifies once its byte is
    turned back. Each vector is signed by one program, the one it names."""
    standing = [found for family in signed_vectors.Build(signed_vectors.FLOOR, {}).file
                for found in _signature_texts(document[family], family)]
    records = document["signatures"]
    assert sorted(record["at"] for record in records) == sorted(standing)
    assert len(standing) == len(set(standing))
    other = bytes.fromhex(document["other_network_id"])
    assert other != NETWORK
    for record in records:
        family, position = record["at"].split(".")[:2]
        assert record["by"] == document[family][int(position)]["signed_by"], record["at"]
        assert record["purpose"] in keys.PURPOSES and record["network"] in ("this", "other"), record["at"]
        signature = bytearray(keys.signature_from_text(signed_vectors._at(document, record["at"])))
        public_key = identities_v1.identity(record["signer"]).public_key
        network = NETWORK if record["network"] == "this" else other

        def verifies(candidate: bytearray) -> bool:
            return keys.verify(public_key, bytes.fromhex(record["message"]), bytes(candidate), record["purpose"],
                               network)

        if "changed" in record:
            assert not verifies(signature), record["at"]
            signature[record["changed"]] ^= 1
        assert verifies(signature), record["at"]
    assert set(Counter(record["by"] for record in records)) == set(signed_vectors.PROGRAMS)
