# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The vectors of structure version 1 whose signatures are real
(docs/api-stability.md, section 9.11), read with kern.transition and
kern.state, every signature verified.

tests/vectors/kern/signed.json holds states, whole blocks, headers,
propose messages, votes, certificates and final blocks, each a valid
object or one change away from one, with the verdict its construction
gives. tests/signed_vectors.py builds it and signs half of it; the Go
program kept next to the file signs the other half, and reads the whole
file with tables of its own:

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
from kern import keys, schemas, transition
from kern import state as kern_state

ROOT = Path(__file__).resolve().parent.parent
FILE = signed_vectors.FILE
NETWORK = signed_vectors.NETWORK
CONSENSUS_FAMILIES = ("headers", "proposals", "votes", "certificates", "final_blocks", "state_before")


@pytest.fixture(scope="module")
def document() -> dict:
    return json.loads(FILE.read_text(encoding="utf-8"))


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
                  delegation_unbonding_blocks=value["constants"]["delegation_unbonding_blocks"])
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
    assert json.dumps(rebuilt, indent=1, ensure_ascii=False) + "\n" == FILE.read_text(encoding="utf-8")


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

def test_every_whole_block_leads_where_the_file_says_with_its_signatures_verified(document):
    states, seen = document["states"], Counter()
    for vector in document["blocks"]:
        why, before, block = vector["why"], states[vector["from"]], vector["block"]
        schemas.check("block", block, NETWORK)
        answer = transition.apply(NETWORK, before, block)
        if "rule" in vector:
            assert answer == {"valid": False, "rule": vector["rule"], "at": vector["at"]}, why
            assert "then" not in vector, why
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
            if did == "slashed":
                assert unsigned == "slashed" and position not in answer["failed"], why
            elif did == transition.EVIDENCE_RULE:
                # The rules before it hold: the signatures alone make the report fail, and the block stays valid.
                assert unsigned == "slashed" and position in answer["failed"], why
                assert position not in trusted["failed"] and votes.asked > 0, why
            else:
                # A rule of the list before it is broken: the report fails for it, whatever its signatures.
                assert did in transition.SLASH_RULES and unsigned == did, why
                assert position in answer["failed"] and position in trusted["failed"] and votes.asked == 0, why
            seen[did] += 1
        seen["valid"] += 1
    assert seen == {"valid": 18, transition.SIGNATURE_RULE: 18, "slashed": 4, transition.EVIDENCE_RULE: 2,
                    "too_old": 2}


# ---------------------------------------------------------------------------
# What the consensus checks, on the state before the block (section 9.6)
# ---------------------------------------------------------------------------

def test_every_header_message_vote_certificate_and_final_block_breaks_the_rule_the_file_says(document):
    states = document["states"]
    for vector in document["headers"]:
        schemas.check("header", vector["header"], NETWORK)
        assert transition.header_rule(NETWORK, states[vector["state"]], _parent(document, vector),
                                      vector["header"]) == vector["rule"], vector["why"]
    for vector in document["proposals"]:
        schemas.check("propose message", vector["message"], NETWORK)
        assert transition.propose_rule(NETWORK, states[vector["state"]], _parent(document, vector),
                                       vector["message"]) == vector["rule"], vector["why"]
    for vector in document["votes"]:
        schemas.check("vote", vector["vote"], NETWORK)
        assert transition.vote_rule(NETWORK, states[vector["state"]], vector["vote"]) == vector["rule"], vector["why"]
    for vector in document["certificates"]:
        schemas.check("certificate", vector["certificate"], NETWORK)
        assert transition.certificate_rule(NETWORK, states[vector["state"]], vector["certificate"]) == \
            vector["rule"], vector["why"]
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
              "final_blocks": ("not_the_certificate_of_the_block",) + transition.CONSENSUS_RULES[:4]
              + transition.CADENCE_RULES + transition.CONSENSUS_RULES[4:7]}
    for family, order in orders.items():
        twice = [vector for vector in document[family] if len(vector.get("breaks", ())) >= 2]
        assert twice, family
        for vector in twice:
            assert vector["rule"] == vector["breaks"][0], vector["why"]
            assert [rule for rule in order if rule in vector["breaks"]] == vector["breaks"], vector["why"]
    assert all(len(vector.get("breaks", (1, 2))) >= 2 for family in orders for vector in document[family])


def test_a_certificate_is_judged_on_the_state_before_its_block_where_the_weights_change(document):
    """Three kinds of blocks change weights: the block that closes an
    epoch, a block that slashes a validator, and a block that ends a
    delegation. A certificate of such a block holds on the state before it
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
        kinds = {tx["kind"] for tx in block["transactions"]}
        if block["header"]["level"] % before["constants"]["epoch_blocks"] == 0:
            changes.add("the end of an epoch")
        if kinds & {"slash_consensus_equivocation", "slash_equivocation"}:
            changes.add("a slash")
        if "undelegate_stake" in kinds:
            changes.add("the end of a delegation")
    # Weights that change, and a certificate of each reading; and each of the three kinds of blocks that change
    # them (section 9.6).
    assert readings == {(True, None), (True, "no_quorum")}
    assert changes == {"the end of an epoch", "a slash", "the end of a delegation"}


def _holds_the_property(state: dict, given: dict, kept: dict) -> None:
    """What a kept certificate is (section 9.6): a certificate that holds,
    with the four fields of the one it was made from and some of its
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
        parent = bytes.fromhex(vector["parent_hash"])
        assert str(transition.proposer_draw(NETWORK, parent, vector["round"])) == vector["number"]
        assert transition.proposer(NETWORK, vector, parent, vector["round"]) == vector["proposer"]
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
# The names, the identities and the signatures of the file
# ---------------------------------------------------------------------------

def test_the_rules_the_file_names_are_those_of_the_module_and_each_rule_of_the_consensus_has_a_vector(document):
    named = Counter(vector["rule"] for family in CONSENSUS_FAMILIES for vector in document[family])
    assert set(named) - {None} <= set(transition.CONSENSUS_RULES) | set(transition.CADENCE_RULES)
    assert set(transition.CONSENSUS_RULES) <= set(named)
    assert {vector.get("rule") for vector in document["blocks"]} == {None, transition.SIGNATURE_RULE}
    assert {did for vector in document["blocks"] for did in vector.get("then", {}).get("did", {}).values()} == {
        "slashed", transition.EVIDENCE_RULE, "too_old"}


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
