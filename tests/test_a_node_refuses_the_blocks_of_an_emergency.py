# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node conducts no emergency: it refuses what one is made of, and goes on.

No node of this version builds, sends or takes a block of an emergency
(docs/api-stability.md, sections 9.33 and 9.36). Whatever a peer sends of
one, a first emergency block with its certificate, a block of a level
after it, a vote of its instance or of its levels, a vote for the exit from
it, a rescue, or the evidence of a fault of an emergency in a block of
every day, is of no form
that the node reads: it is refused by a rule, on a connection that stays,
nothing raises, and the node takes the next block of every day after them.
"""

from __future__ import annotations

import ast
import asyncio
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import declared_world as world
from declared_world import NETWORK
from emergency_world import backup_seed, validator
from kern import continuity, emergency, keys, schemas
from kern import state as kern_state
from kern.ledger import door
from test_emergency_instance import final_of, first_block
from test_peer_frames import _free_port, _hello, _Peer, _running

ROOT = Path(__file__).resolve().parent.parent


def _by_a_hash_key(signature_of: dict, name: str = "signature") -> dict:
    """An object whose signature has the text form of an emergency key of a validator."""
    return {**signature_of, name: keys.hash_signature_text(3, bytes(keys.HASH_SIGNATURE_BYTES[3]))}


def _sent_of_an_emergency(chain: world.Chain) -> dict:
    """What a peer could send of an emergency that starts at the next level of a chain."""
    day = world.final(chain.next())
    header, certificate = day["block"]["header"], day["certificate"]
    first = first_block((0, 1, 2), level=header["level"], parent_hash=header["parent_hash"],
                        timestamp=header["timestamp"])
    first_final = final_of(first)
    later = {**day["block"], "header": _by_a_hash_key(header)}
    signed = {holder: keys.hash_signature_text(3, bytes(keys.HASH_SIGNATURE_BYTES[3]))
              for holder in certificate["signatures"]}
    votes = [_by_a_hash_key({"kind": "endorse", "crisis": 1, "level": 2, "round": 0, "block_hash": tag * 48,
                             "validator": validator(1)}) for tag in ("aa", "bb")]
    proof = {"kind": "emergency_evidence", "vote_a": votes[0], "vote_b": votes[1]}
    leaving = _by_a_hash_key({"kind": "exit_vote", "validator": validator(1), "crisis": 1,
                              "exit_rules": continuity.EXIT_RULES, "fingerprint": continuity.exit_fingerprint(NETWORK)})
    late = {"kind": "late_declaration", "validator": validator(1), "emergency_key": keys.emergency_key_text(
        3, keys.emergency_public_key(backup_seed(1), NETWORK, 3)),
        "signature": keys.hash_signature_text(2, bytes(keys.HASH_SIGNATURE_BYTES[2]))}
    instance = {name: value for name, value in first_final["certificate"].items() if name != "signatures"}
    instance = {**instance, "validator": validator(0), "signature": first_final["certificate"]["signatures"][
        validator(0)]}
    level_vote = _by_a_hash_key(world.vote(1, "endorse", header["level"], 0, world.block_hash(day["block"])))
    propose = _by_a_hash_key(world.envelope(day["block"])["proposal"])
    return {
        "the first emergency block": {"kind": "block", **first_final},
        "a proposal of it": {"kind": "proposal", "block": first, "proposal": propose},
        "a block of a level after it": {"kind": "block", "block": later,
                                        "certificate": {**certificate, "signatures": signed}},
        "a proposal of that one": {"kind": "proposal", "block": later, "proposal": propose},
        "a block of every day under a certificate of an emergency": {
            "kind": "block", "block": day["block"], "certificate": {**certificate, "signatures": signed}},
        "a block of every day that carries the evidence of a fault of an emergency": {
            "kind": "block", "certificate": certificate, "block": {
                **day["block"], "emergency": [proof],
                "header": {**header, "emergency_root": schemas.emergency_root(NETWORK, [proof]).hex()}}},
        "a block of a level after it that carries a vote for the exit": {
            "kind": "block", "certificate": {**certificate, "signatures": signed}, "block": {
                **later, "emergency": [leaving], "header": {
                    **later["header"], "emergency_root": schemas.emergency_root(NETWORK, [leaving]).hex()}}},
        "a block of every day that carries a declaration made after an exit": {
            "kind": "block", "certificate": certificate, "block": {
                **day["block"], "emergency": [late],
                "header": {**header, "emergency_root": schemas.emergency_root(NETWORK, [late]).hex()}}},
        "a block of every day that carries a vote for the exit": {
            "kind": "block", "certificate": certificate, "block": {
                **day["block"], "emergency": [leaving],
                "header": {**header, "emergency_root": schemas.emergency_root(NETWORK, [leaving]).hex()}}},
        "a vote of its instance": {"kind": "consensus", "msg": instance},
        "a vote of a level of it": {"kind": "consensus", "msg": level_vote},
        "a rescue": {"kind": "transaction", "tx": _rescue(chain)},
    }


def _rescue(chain: world.Chain) -> dict:
    """The rescue of an account, with a text of the form of the signature of a backup key."""
    return {"kind": "rescue_key", "sender": validator(1), "nonce": 0, "fee": 1_000_000, "gas_limit": 0,
            "chain_id": chain.state["chain_id"],
            "params": {"emergency_key": keys.emergency_key_text(
                2, keys.emergency_public_key(backup_seed(1), NETWORK, 2))},
            "signature": keys.hash_signature_text(2, bytes(keys.HASH_SIGNATURE_BYTES[2]))}


def test_what_a_peer_sends_of_an_emergency_is_refused_by_a_rule_and_the_node_goes_on(tmp_path, caplog):
    chain = world.with_a_declaration(3)
    sent = _sent_of_an_emergency(chain)
    # Each is of its own form in an emergency.
    first, later = (sent[what] for what in ("the first emergency block", "a block of a level after it"))
    emergency.check("final first emergency block", {name: first[name] for name in ("block", "certificate")}, NETWORK)
    emergency.check("emergency header", later["block"]["header"], NETWORK)
    emergency.check("emergency certificate", later["certificate"], NETWORK)
    emergency.check("instance vote", sent["a vote of its instance"]["msg"], NETWORK)
    emergency.check("emergency vote", sent["a vote of a level of it"]["msg"], NETWORK)
    emergency.check("emergency transaction", sent["a rescue"]["tx"], NETWORK)
    one = world.node(tmp_path / "one", None)
    one.p2p_port, seen = _free_port(), []

    async def during(node):
        peer = await _Peer.to(node.p2p_port)
        await peer.frame()
        await peer.send(_hello(network_id=NETWORK))
        await peer.send({"kind": "block", **chain.finals[0]})
        for frame in sent.values():
            await peer.send(frame)
        chain.add(by=(0, 1, 2), number=0)
        await peer.send({"kind": "block", **chain.finals[1]})
        for _ in range(500):
            if node.chain.height == 2:
                break
            await asyncio.sleep(0.02)
        seen.extend([node.chain.height, node.network.connection_count, node.storage.mempool_size(), node.failure])
        peer.close()

    with caplog.at_level(logging.WARNING):
        _running(one, during)
    assert seen == [2, 1, 0, None]
    refusals = [record.getMessage() for record in caplog.records if "rejected frame" in record.getMessage()]
    assert len(refusals) == len(sent), refusals
    assert "Traceback" not in caplog.text and "error handling" not in caplog.text
    assert not any(record.exc_info for record in caplog.records)


def test_each_door_of_a_node_answers_what_is_of_an_emergency_by_a_rule(tmp_path):
    """The doors that the frames do not go through first, one by one."""
    chain = world.with_a_declaration(3)
    sent = _sent_of_an_emergency(chain)
    one = world.node(tmp_path / "one", 0)
    table = world.Table([one])
    rules = set(schemas.RULES)

    async def run():
        await table.give(one, "block", chain.finals[0])
        for what, frame in sent.items():
            body = {name: value for name, value in frame.items() if name != "kind"}
            if frame["kind"] == "block":
                assert one.chain.judge(body, world.FAR) in rules, what
                assert one.chain.proposal_rule(body["block"], world.FAR) in rules or "certificate" in what, what
                await one._on_block_msg(body)
            elif frame["kind"] == "proposal":
                assert one.chain.proposal_rule(body["block"], world.FAR) in rules, what
                await one._on_proposal_msg(body)
            elif frame["kind"] == "consensus":
                await one._on_consensus_msg(body["msg"])
            else:
                assert one.admit_transaction(body["tx"]).split(":")[0] in rules
                assert door(NETWORK, one.chain.state, body["tx"]).split(":")[0] in rules
        assert one.chain.height == 1 and one._pending == {} and one.bft.states == {} and not one.stopping
    asyncio.run(run())
    assert kern_state.state_root(NETWORK, one.chain.state) == kern_state.state_root(NETWORK, chain.state)
    one.storage.close()


def test_no_part_of_the_node_conducts_an_emergency():
    """The node makes none of the objects of an emergency, asks for no
    departure, and offers no object to the blocks it builds."""
    conducts = {"depart", "declare", "withdraw", "declaration_pair", "emergency_evidence", "exit_vote",
                "exit_vote_rule", "exit_fingerprint", "declare_after_the_exit", "exit_declaration_rule",
                "exit_pair_rule", "sign_instance_message",
                "sign_first_header", "sign_emergency_message", "sign_emergency_header", "sign_rescue",
                "first_block_rule", "final_first_block_rule", "instance_proposer"}
    for name in ("bft", "consensus", "ledger", "network", "node", "rpc", "storage"):
        tree = ast.parse((ROOT / "kern" / f"{name}.py").read_text(encoding="utf-8"))
        calls = [(getattr(node.func, "attr", getattr(node.func, "id", "")), node) for node in ast.walk(tree)
                 if isinstance(node, ast.Call)]
        assert not conducts & {called for called, _ in calls}, name
        begun = [node for called, node in calls if called == "begin"]
        assert len(begun) == (2 if name == "ledger" else 0)
        assert all(len(node.args) == 3 and [keyword.arg for keyword in node.keywords] == ["parent_hash"]
                   for node in begun)
