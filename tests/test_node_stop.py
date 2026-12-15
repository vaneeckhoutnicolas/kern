# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node that stops takes nothing more and signs nothing more, and it
stops once, to the end.

Three things were missing.

A node that could no longer store a block stopped, and went on for a
moment: only the gossiped block and the finalisation looked at the
failure. A proposal for the level above the block it had not stored was
still validated, and the validator signed for it. From the moment a node
stops, because it is asked to or by itself, it takes nothing more from
its peers, it proposes nothing, it sends nothing it had signed, and its
engine signs nothing.

A node that was asked to stop did not always get to the end. The handler
of a signal started the stop as a task that nothing awaited, and `start`
returned as soon as the stop was asked: what ran the node then cancelled
the stop where it was. With a peer connected to it, where a server waits
for its connections to close, as it does since Python 3.12, the node
ended without its last snapshot and without closing its database, and
an error of the stop stayed in its task. And a `start` that was
cancelled, as it is where the system gives no signal to handle, closed
nothing. A signal now stops the node there, and `start` returns once the
node has closed what it opened, whoever stops it.

A second stop, a second signal for instance, went through the whole stop
again: two stops at work together ended on an error, and a later one
wrote a snapshot in a database already closed. A stop that failed on its
way left the database open, and so did a last snapshot that SQLite
refused, at the end of a trace. A node stops once, and closes its
database whatever its stop does.
"""
from __future__ import annotations

import asyncio
import logging
import signal
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import kern.node
from kern.bft import ConsensusMessage, MsgKind
from kern.chain import Chain
from kern.consensus import propose_block
from kern.node import Node
from kern.signing_journal import BLOCKS_FILE, JOURNAL_FILE
from kern.storage import Storage

from test_data_directory import READ_ONLY, STOPS, STOPS_END, _run, _stored, _until, _validator
from test_phase_e_locking import _endorse_all, _genesis, _keys, _node, _selected, _vote, _vs
from test_start_refusals import _initialised, _one_line, _start

ROOT = Path(__file__).resolve().parent.parent
BLOCK = "ab" * 32
HOW = ["asked", "failure"]
FAILURE = "the node can no longer store its chain"
FULL = "database or disk is full"
LAST = "SQLite refuses the last snapshot of the node, the state of level "
LAST_END = ("): the node stops without it, and closes its database. The stored chain is whole: every block the "
            "node finalised is stored, and a restart replays those above the snapshot it has. Free the disk, or "
            "give the node the right to write its database, before it is started again.")


class _Network:
    """The network of a node, for a test: what the node sends through it
    is kept, and its `stop` waits until the test lets it go, as the one of
    a network that still closes its connections."""

    def __init__(self):
        self.sent = []
        self.closed = asyncio.Event()

    async def stop(self):
        await self.closed.wait()

    async def broadcast_block(self, block):
        self.sent.append(("block", block))

    async def broadcast_proposal(self, envelope):
        self.sent.append(("proposal", envelope))

    async def broadcast_consensus(self, message):
        self.sent.append(("consensus", message))

    async def broadcast_tx(self, transaction):
        self.sent.append(("transaction", transaction))


def _while_it_stops(node, how, during, before=None):
    """Await `during()` on a node that stops and has closed nothing yet.
    Asked to stop, it waits for its network to close. Stopped by itself,
    for a failure, nothing has closed what it opened. `before()`, when it
    is given, is awaited while the node still runs. Returns the network of
    the node, with what the node sent through it."""
    net = _Network()

    async def go():
        node.network = net
        if before is not None:
            await before()
        del net.sent[:]
        stop = None
        if how == "asked":
            stop = asyncio.create_task(node.stop())
            await asyncio.sleep(0)                           # the stop is at work: it waits for the network
        else:
            node._stop_for(FAILURE)
        try:
            await during()
        finally:
            net.closed.set()
            await (node.stop() if stop is None else stop)

    asyncio.run(go())
    return net


def _alone(tmp_path):
    """A data directory and the node of the one validator of its chain,
    which holds the quorum alone."""
    directory, _, key = _initialised(tmp_path)
    return directory, _validator(directory, key)


def _journal(directory):
    """The two files of the signing journal, as they are."""
    return [(directory / name).read_bytes() if (directory / name).exists() else None
            for name in (JOURNAL_FILE, BLOCKS_FILE)]


def _closed(node):
    """True when the node has closed its database."""
    try:
        node.storage.conn.execute("SELECT 1")
    except sqlite3.ProgrammingError:
        return True
    return False


async def _peer(port):
    """A peer that connects to the node that listens on `port`, reads what
    it sends, and closes its side once the node has closed its own."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    try:
        while await reader.read(65536):
            pass
    except ConnectionError:
        pass                                                 # the node closed the connection, in the way of its system
    finally:
        writer.close()


def _command(monkeypatch, directory, key, then):
    """Prepare `start`, the command, on `directory`: the node it builds
    awaits `then(node, handlers)` as a task beside its own `start`, where
    `handlers` holds what the command gives to the system for its signals,
    kept instead, so that a test calls a handler as a signal would, on every
    system, also where the system lets none be set. Returns the list of
    the nodes the command builds, and what runs the command: it returns
    the code of the command, and an error of `then` stops the node and
    fails there."""
    handlers, built, kept, failed = {}, [], [], []
    loop = asyncio.new_event_loop()
    loop.close()
    monkeypatch.setattr(type(loop), "add_signal_handler",
                        lambda self, number, handler, *args: handlers.__setitem__(number, handler), raising=False)

    async def beside(node):
        try:
            await asyncio.wait_for(then(node, handlers), timeout=60)
        except BaseException as error:
            failed.append(error)
            node._stop_event.set()                           # the node must not run for ever

    class Watched(Node):
        async def start(self):
            built.append(self)
            kept.append(asyncio.create_task(beside(self)))
            await super().start()

    monkeypatch.setattr(kern.node, "Node", Watched)

    def run():
        try:
            return _start(directory, key)
        finally:
            assert failed == [], failed

    return built, run


# ---------------------------------------------------------------------------
# 1. A node that stops signs nothing more and takes nothing more
# ---------------------------------------------------------------------------

def test_an_engine_that_is_stopped_signs_nothing_and_records_nothing(tmp_path):
    directory, node = _alone(tmp_path)
    try:
        engine, pair = node.bft, node.baker.keypair
        commit = _vote(pair, MsgKind.ENDORSE, BLOCK, level=2)
        before = _journal(directory)
        engine.signing_stopped = True
        assert engine.make_proposal(1, 0, BLOCK, -1) is None
        assert engine.on_proposal(1, 0, BLOCK) == []
        assert engine.adopt_self_commit(commit) is False
        assert _journal(directory) == before and node.journal.records == []
        assert engine.level_state(1).locked_round == engine.level_state(2).locked_round == -1
    finally:
        node.storage.close()


def test_control_an_engine_that_runs_signs_and_records_as_before(tmp_path):
    directory, node = _alone(tmp_path)
    try:
        engine, pair = node.bft, node.baker.keypair
        commit = _vote(pair, MsgKind.ENDORSE, BLOCK, level=2)
        proposal = engine.make_proposal(1, 0, BLOCK, -1)
        assert proposal is not None and proposal.verify_signature()
        assert [vote.kind for vote in engine.on_proposal(1, 0, BLOCK)] == [MsgKind.PREENDORSE, MsgKind.ENDORSE]
        assert engine.adopt_self_commit(commit) is True
        assert [record["kind"] for record in node.journal.records] == ["propose", "preendorse", "endorse", "endorse"]
    finally:
        node.storage.close()


def _four(tmp_path):
    """Four validators with equal stakes. Returns the node of one of them,
    its storage, the first block of their chain with the endorsements of
    the three others, and the proposal of the second block, which another
    validator signs."""
    keys = _keys(4)
    source = _genesis(keys, [100] * 4)
    genesis = source.blocks[0]
    first = _proposed(source, _selected(source, 0, keys))
    second_proposer = _next_proposer(source, first, keys)
    me = next(index for index, pair in enumerate(keys) if pair.address != second_proposer.address)
    first.endorsements = _endorse_all(keys, first, 0, who=[index for index in range(4) if index != me])
    first.cert_round = 0
    source.append(first, require_quorum=True)
    second = _proposed(source, second_proposer)
    signed = ConsensusMessage(kind=MsgKind.PROPOSE, level=2, round=0, block_hash=second.hash_hex(),
                              validator=second_proposer.address, validator_pubkey=second_proposer.public_key_b58,
                              valid_round=-1)
    signed.sign(second_proposer)
    chain = Chain(genesis, _vs(keys), initial_state=_genesis(keys, [100] * 4).state)
    node, storage = _node(tmp_path, keys, me=me, chain=chain)
    return node, storage, first, Node._envelope(second, signed, None)


def _proposed(chain, pair):
    return propose_block(parent=chain.head, mempool=[], proposer_keypair=pair, proposer_pubkey_b58=pair.public_key_b58,
                         state_before=chain.state, round_=0)


def _next_proposer(chain, block, keys):
    """Who proposes at round 0 above `block`, the next block of `chain`."""
    above = Chain(chain.blocks[0], chain.validators, initial_state=_genesis(keys, [100] * 4).state)
    above.append(block)
    return _selected(above, 0, keys)


def test_a_validator_that_could_not_store_a_block_signs_nothing_for_the_level_above(tmp_path):
    """The block is finalised by the three other validators and comes by
    gossip, and SQLite refuses to store it: the node stops. The proposal
    of the next level, built on that block, comes next from the same peer.
    The node validated it on the chain it held, pre-endorsed it, and sent
    its vote: a signature from a chain that a restart does not find. It
    relayed the block it had not stored, too."""
    node, storage, first, proposal = _four(tmp_path)
    net = _Network()
    node.network = net
    storage.conn.execute("PRAGMA query_only = ON")

    async def go():
        await node._on_block_msg(first.to_dict())
        assert node.failure == f"{STOPS}1 ({READ_ONLY}{STOPS_END}" and node.chain.height == 1
        before = _journal(tmp_path)
        await node._on_proposal_msg(proposal)
        await asyncio.sleep(0)                               # what a node relays is a task
        assert _journal(tmp_path) == before and node.journal.records == []
        assert node._pending == {} and node.bft.states == {}
        assert net.sent == []                                # neither the block, nor the proposal, nor a vote
        net.closed.set()
        await node.stop()

    try:
        asyncio.run(go())
    finally:
        storage.close()


def test_control_a_validator_that_runs_pre_endorses_the_proposal_of_the_level_above(tmp_path):
    node, storage, first, proposal = _four(tmp_path)
    net = _Network()
    node.network = net

    async def go():
        await node._on_block_msg(first.to_dict())
        await asyncio.sleep(0)
        assert node.failure is None and node.chain.height == 1 and [kind for kind, _ in net.sent] == ["block"]
        del net.sent[:]
        await node._on_proposal_msg(proposal)
        await asyncio.sleep(0)
        assert [(record["kind"], record["level"]) for record in node.journal.records] == [("preendorse", 2)]
        assert sorted(kind for kind, _ in net.sent) == ["consensus", "proposal"]
        net.closed.set()
        await node.stop()

    try:
        asyncio.run(go())
    finally:
        storage.close()


@pytest.mark.parametrize("how", HOW)
def test_a_node_that_stops_proposes_nothing(tmp_path, how):
    """Building a block signs it, and the proposer that holds the quorum
    alone signs its endorsement with it: none of it is done."""
    directory, node = _alone(tmp_path)
    before = _journal(directory)

    async def during():
        await node._propose(node.chain.head)

    net = _while_it_stops(node, how, during)
    assert net.sent == [] and _journal(directory) == before
    assert node.chain.height == 0 and node._pending == {} and node._round_proposal == {}


@pytest.mark.parametrize("how", HOW)
def test_the_engine_of_a_node_that_stops_signs_nothing(tmp_path, how):
    """What was at work when the node stopped, a proposal it had begun to
    read for instance, comes to the engine after the node has stopped."""
    directory, node = _alone(tmp_path)
    before = _journal(directory)

    async def during():
        assert node.bft.make_proposal(1, 0, BLOCK, -1) is None
        assert node.bft.on_proposal(1, 0, BLOCK) == []

    _while_it_stops(node, how, during)
    assert _journal(directory) == before


@pytest.mark.parametrize("how", HOW)
def test_the_consensus_loop_of_a_node_that_stops_goes_through_no_round_more(tmp_path, how):
    """The loop slept when the node stopped. It woke, and went through one
    more round before it looked: it proposed, and signed."""
    directory, node = _alone(tmp_path)
    rounds, running = [], []
    refresh = node._refresh_engine

    def counted():
        rounds.append(node._stop_event.is_set())
        refresh()

    node._refresh_engine = counted

    async def before():
        running.append(asyncio.create_task(node._consensus_loop()))
        await _until(lambda: node.chain.height >= 1)

    async def during():
        await asyncio.wait_for(running[0], timeout=5)        # the loop ends by itself

    _while_it_stops(node, how, during, before)
    assert rounds and True not in rounds


VOTES = ["from a peer", "its own"]


@pytest.mark.parametrize("how", HOW)
@pytest.mark.parametrize("vote_of", VOTES)
def test_a_node_that_stops_takes_no_vote_and_sends_none(tmp_path, how, vote_of):
    """A vote from a peer was counted and relayed. A vote the node had
    signed before it stopped, and not sent yet, was sent."""
    _, node = _alone(tmp_path)
    vote = _vote(node.baker.keypair, MsgKind.PREENDORSE, BLOCK)

    async def during():
        if vote_of == "from a peer":
            await node._on_consensus_msg(vote.to_dict())
        else:
            await node._emit_consensus([vote])
        await asyncio.sleep(0)

    net = _while_it_stops(node, how, during)
    assert net.sent == [] and node._seen_cons == set() and node.bft.states == {}


@pytest.mark.parametrize("vote_of", VOTES)
def test_control_a_node_that_runs_takes_a_vote_and_sends_it(tmp_path, vote_of):
    _, node = _alone(tmp_path)
    vote = _vote(node.baker.keypair, MsgKind.PREENDORSE, BLOCK)
    net = _Network()
    node.network = net

    async def go():
        if vote_of == "from a peer":
            await node._on_consensus_msg(vote.to_dict())
        else:
            await node._emit_consensus([vote])
        await asyncio.sleep(0)
        assert net.sent == [("consensus", vote.to_dict())] and len(node._seen_cons) == 1
        net.closed.set()
        await node.stop()

    asyncio.run(go())


GATES = [("_on_block_msg", "rejected gossiped block"), ("_on_proposal_msg", "rejected proposal"),
         ("_on_tx_msg", "rejected gossiped tx")]
# A node that stops for a failure already took no block: tests/test_data_directory.py pins it.
CLOSED = [(how, gate, refusal) for how in HOW for gate, refusal in GATES if (how, gate) != ("failure", "_on_block_msg")]


@pytest.mark.parametrize("how, gate, refusal", CLOSED, ids=[f"{how}{gate}" for how, gate, _ in CLOSED])
def test_a_node_that_stops_reads_nothing_of_what_its_peers_send(tmp_path, caplog, how, gate, refusal):
    """What comes is not even decoded: the node says nothing of it."""
    _, node = _alone(tmp_path)

    async def during():
        await getattr(node, gate)({"not": "what a peer sends"})

    with caplog.at_level(logging.WARNING):
        _while_it_stops(node, how, during)
    assert refusal not in caplog.text


@pytest.mark.parametrize("gate, refusal", GATES[1:], ids=[gate for gate, _ in GATES[1:]])
def test_control_a_node_that_runs_refuses_what_is_not_a_proposal_or_a_transaction_as_before(tmp_path, caplog, gate,
                                                                                            refusal):
    _, node = _alone(tmp_path)
    try:
        with caplog.at_level(logging.WARNING):
            asyncio.run(getattr(node, gate)({"not": "what a peer sends"}))
        assert refusal in caplog.text
    finally:
        node.storage.close()


def test_a_node_that_is_asked_to_stop_finalises_nothing_more(tmp_path):
    """For a node that stops for a failure, tests/test_data_directory.py
    pins it."""
    _, node = _alone(tmp_path)
    node._pending[(1, BLOCK)] = object()
    looked = []
    node.bft.find_endorse_qc = lambda level, block_hash: looked.append((level, block_hash))

    async def during():
        await node._try_finalize()

    _while_it_stops(node, "asked", during)
    assert looked == []


# ---------------------------------------------------------------------------
# 2. A node stops once, to the end
# ---------------------------------------------------------------------------

def test_start_returns_once_the_node_is_closed_when_a_signal_stops_it_with_a_peer_connected(tmp_path):
    """The handler of a signal starts the stop as a task, and nothing
    awaits that task. With a peer connected, closing the network takes a
    moment, since Python 3.12: `start` had returned by then, what ran the
    node ended, and the stop was cancelled where it was, before the last
    snapshot. The node ended with the code 0, and nothing said it."""
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)
    kept = []

    async def a_signal():
        await _until(lambda: node.chain.height >= 2)
        kept.append(asyncio.create_task(_peer(node.p2p_port)))
        await _until(lambda: node.network.connection_count == 1)
        kept.append(asyncio.create_task(node.stop()))        # what the handler of a signal did

    async def runner():
        kept.append(asyncio.create_task(a_signal()))
        await asyncio.wait_for(node.start(), timeout=60)

    try:
        asyncio.run(runner())
        assert node.failure is None and _closed(node)
        assert _stored(directory) == (node.chain.height, node.chain.height)
    finally:
        node.storage.close()


def test_a_start_that_is_cancelled_closes_the_node(tmp_path):
    """Where the system gives no signal to handle, an interruption cancels
    `start`: it ended there, and the node closed nothing."""
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)

    async def during(node, started):
        await _until(lambda: node.chain.height >= 2)
        started.cancel()
        with pytest.raises(asyncio.CancelledError):
            await started
        assert not node.network._server.is_serving() and node._app_runner.addresses == []

    try:
        _run(node, during)
        assert node.failure is None and _closed(node)
        assert _stored(directory) == (node.chain.height, node.chain.height)
    finally:
        node.storage.close()


def test_a_second_stop_waits_for_the_first_and_does_nothing_more(tmp_path, caplog):
    """Two signals, then a third once the node is stopped: each went
    through the whole stop. Two stops at work together ended on an error,
    and a later one wrote a snapshot in a closed database."""
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)

    async def during(node, started):
        await _until(lambda: node.chain.height >= 2)
        first = asyncio.create_task(node.stop())
        await asyncio.sleep(0)                               # the first stop is at work
        await asyncio.wait_for(node.stop(), timeout=20)      # a second one returns once the node is closed
        assert _closed(node) and first.done()
        await asyncio.wait_for(node.stop(), timeout=20)      # and a third does nothing
        await asyncio.wait_for(started, timeout=20)

    try:
        with caplog.at_level(logging.INFO):
            _run(node, during)
        assert caplog.text.count("Shutting down node...") == 1 and node.failure is None
        assert _stored(directory) == (node.chain.height, node.chain.height)
    finally:
        node.storage.close()


def test_a_signal_while_the_node_stops_for_a_failure_does_nothing_more(tmp_path, caplog):
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)

    async def during(node, started):
        await _until(lambda: node.chain.height >= 2)
        node.storage.conn.execute("PRAGMA query_only = ON")
        await _until(lambda: node.failure is not None)
        await asyncio.wait_for(node.stop(), timeout=20)      # the signal, while `start` closes the node
        await asyncio.wait_for(started, timeout=20)

    try:
        with caplog.at_level(logging.INFO):
            _run(node, during)
        level = node.chain.height
        assert node.failure == f"{STOPS}{level} ({READ_ONLY}{STOPS_END}" and _closed(node)
        assert caplog.text.count("Shutting down node...") == 1 and caplog.text.count(node.failure) == 1
        assert _stored(directory) == (level - 1, 0)
    finally:
        node.storage.close()


def test_a_stop_that_fails_on_the_way_closes_the_database_all_the_same(tmp_path):
    """An error that is not a refusal keeps its trace: the stop ends on
    it. The database stayed open behind it."""
    _, node = _alone(tmp_path)

    class Broken(_Network):
        async def stop(self):
            raise RuntimeError("the network does not close")

    node.network = Broken()
    try:
        with pytest.raises(RuntimeError, match="the network does not close"):
            asyncio.run(node.stop())
        assert _closed(node)
        asyncio.run(asyncio.wait_for(node.stop(), timeout=20))        # the node is stopped: a later call returns
    finally:
        node.storage.close()


def _no_last_snapshot(monkeypatch):
    """SQLite refuses a snapshot from now on, as a disk that is full."""
    def refused(storage, state, level, first_root=None):
        raise sqlite3.OperationalError(FULL)

    monkeypatch.setattr(Storage, "save_state", refused)


def test_a_last_snapshot_that_sqlite_refuses_closes_the_database_and_is_said_once(tmp_path, monkeypatch, caplog):
    """The stop ended there, by the error of SQLite: the database stayed
    open, and nothing was said but a trace."""
    directory, _, key = _initialised(tmp_path)
    node = _validator(directory, key)

    async def during(node, started):
        await _until(lambda: node.chain.height >= 2)
        _no_last_snapshot(monkeypatch)
        await node.stop()
        await started

    try:
        with caplog.at_level(logging.INFO):
            _run(node, during)
        level = node.chain.height
        assert node.failure == f"{LAST}{level} ({FULL}{LAST_END}" and _closed(node)
        assert caplog.text.count(node.failure) == 1 and "Traceback" not in caplog.text
        assert _stored(directory) == (level, 0)              # every block is stored, under the snapshot it had
        monkeypatch.undo()
        again = Storage(str(directory), hold=True)           # and the directory is free
        try:
            assert kern.node.load_chain(again).height == level
        finally:
            again.close()
    finally:
        node.storage.close()


def test_start_says_a_last_snapshot_that_was_refused_on_one_line_and_ends_with_the_code_1(tmp_path, capsys,
                                                                                          monkeypatch):
    """`start` ended with the code 0."""
    directory, _, key = _initialised(tmp_path)

    async def a_signal(node, handlers):
        await _until(lambda: node._app_runner is not None and node._app_runner.addresses)
        handlers[signal.SIGTERM]()

    built, run = _command(monkeypatch, directory, key, a_signal)
    capsys.readouterr()
    try:
        with monkeypatch.context() as patch:
            _no_last_snapshot(patch)
            code = run()
        level = built[0].chain.height
        _one_line(capsys.readouterr(), f"{LAST}{level} ({FULL}{LAST_END}")
        assert code == 1 and _closed(built[0])
    finally:
        for node in built:
            node.storage.close()
    Storage(str(directory), hold=True).close()               # the directory is free


def test_start_stops_the_node_once_and_to_the_end_when_two_signals_come_with_a_peer_connected(tmp_path, capsys, caplog,
                                                                                              monkeypatch):
    """Through the handlers that `start` sets for the signals. Each signal
    started a stop of its own, as a task that nothing awaited: `start`
    ended with the code 0 without the last snapshot, or with two stops at
    work together and the error of one of them."""
    directory, _, key = _initialised(tmp_path)
    kept = []

    async def two_signals(node, handlers):
        await _until(lambda: node.network is not None and node.chain.height >= 1)
        kept.append(asyncio.create_task(_peer(node.network._server.sockets[0].getsockname()[1])))
        await _until(lambda: node.network.connection_count == 1)
        handlers[signal.SIGTERM]()
        handlers[signal.SIGINT]()

    built, run = _command(monkeypatch, directory, key, two_signals)
    capsys.readouterr()
    try:
        with caplog.at_level(logging.INFO):
            assert run() == 0
        said, node = capsys.readouterr(), built[0]
        assert said.err == "" and said.out == "" and node.failure is None and _closed(node)
        assert node.chain.height >= 1 and _stored(directory) == (node.chain.height, node.chain.height)
        assert caplog.text.count("Shutting down node...") == 1
        assert [record.getMessage() for record in caplog.records if record.levelno >= logging.ERROR] == []
    finally:
        for node in built:
            node.storage.close()


def test_an_error_that_is_not_a_refusal_ends_start_on_it_when_a_signal_stops_the_node(tmp_path, monkeypatch):
    """The stop was a task that nothing awaited: its error stayed in it,
    and `start` ended with the code 0."""
    directory, _, key = _initialised(tmp_path)

    class Broken:
        """The RPC of a node, which closes and then fails."""

        def __init__(self, runner):
            self.runner = runner

        async def cleanup(self):
            await self.runner.cleanup()
            raise RuntimeError("the RPC does not close")

    async def a_signal(node, handlers):
        await _until(lambda: node._app_runner is not None and node._app_runner.addresses)
        node._app_runner = Broken(node._app_runner)
        handlers[signal.SIGTERM]()

    built, run = _command(monkeypatch, directory, key, a_signal)
    try:
        with pytest.raises(RuntimeError, match="the RPC does not close"):
            run()
        assert _closed(built[0])
    finally:
        for node in built:
            node.storage.close()


def test_control_start_ends_with_the_code_0_when_a_signal_stops_a_node_alone_and_writes_its_last_snapshot(
        tmp_path, capsys, monkeypatch):
    directory, _, key = _initialised(tmp_path)

    async def a_signal(node, handlers):
        await _until(lambda: node.chain.height >= 1)
        handlers[signal.SIGTERM]()

    built, run = _command(monkeypatch, directory, key, a_signal)
    capsys.readouterr()
    try:
        assert run() == 0
        said, node = capsys.readouterr(), built[0]
        assert said.err == "" and said.out == ""
        assert node.chain.height >= 1 and _stored(directory) == (node.chain.height, node.chain.height)
    finally:
        for node in built:
            node.storage.close()


# ---------------------------------------------------------------------------
# 3. The pages say it
# ---------------------------------------------------------------------------

def test_the_pages_say_what_a_node_that_stops_does():
    page = (ROOT / "docs" / "consensus-wire.md").read_text(encoding="utf-8")
    persistence = " ".join(page.split("## Persistence")[1].split("\n## ")[0].split())
    assert ("What SQLite refused is the block itself, a snapshot, or what the block takes out of the mempool, so "
            "the chain the node holds may be ahead of the stored one") in persistence
    assert ("From the moment a node stops, because it is asked to or by itself, it takes nothing more from its "
            "peers, neither a block, a proposal, a vote nor a transaction, it proposes nothing, it sends no vote "
            "it had signed, and its engine signs nothing") in persistence
    assert ("A node stops once, to the end: `start` returns once the node has closed its network, its RPC and its "
            "database, whoever stops it, and a second request to stop waits for the first.") in persistence
    assert ("When SQLite refuses that snapshot, the node closes its database all the same, says so on one line, "
            "after `error:`, and ends with the code 1") in persistence
    assert ("A stop that is itself cut short, by a second cancellation of `start` for instance, may leave the node "
            "without its last snapshot.") in persistence
    coverage = " ".join(page.split("## Test coverage")[1].split("\n## ")[0].split())
    assert "`tests/test_node_stop.py` pins" in coverage
    guide = " ".join((ROOT / "docs" / "running-a-node.md").read_text(encoding="utf-8").split())
    assert "**Stopping a node**" in guide
    assert ("Let it end: a node whose stop is cut short, or that is killed, may end without its last snapshot, and "
            "then replays the blocks above the snapshot it has when it starts again.") in guide
