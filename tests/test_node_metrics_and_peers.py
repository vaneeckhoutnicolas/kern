# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Node metrics and peer connections, found with the Docker devnet
(scripts/devnet.py).

1. kern_peers_connected counted only outgoing connections that succeeded
   at start; nodes reached through incoming connections showed 0 peers.
2. A failed outgoing connection was never retried. Nodes started together
   (or restarted together, or split by a network cut) never connected to
   each other again.
3. kern_chain_height and kern_blocks_applied_total were updated inside
   apply_block, which also runs to validate every proposal: the height ran
   one level ahead and applied blocks were counted about twice.
4. kern_blocks_produced_total was never incremented.
5. Nothing showed the consensus itself: the round in progress, round
   timeouts, the round a block was finalized in, equivocation evidence.

A peer is given by its host and its port, and one of another form is
refused at the command line.

On structure version 1 a block is final with its certificate: the round
it was finalized in is the round of that certificate
(docs/api-stability.md, section 9.8)."""

import asyncio
import json
import re
import socket
import sys
import time
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import pytest
from aiohttp.test_utils import TestClient, TestServer

from kern.node import Node, build_parser, main
from kern.observability import REGISTRY
from kern.rpc import build_app
from kern.storage import Storage

import chain_v1
from test_phase_e_invalid_first_proposal import LATER, T0, _block, _chain, _envelope, _keys, _run, _setup


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _metric(text, name):
    for line in text.splitlines():
        if line.startswith(name + " "):
            return float(line.split()[1])
    raise AssertionError(f"{name} not in metrics")


def _scrape(node):
    async def go():
        client = TestClient(TestServer(build_app(node)))
        await client.start_server()
        try:
            return await (await client.get("/metrics")).text()
        finally:
            await client.close()
    return asyncio.run(go())


def _plain_node(tmp_path, name, peers=()):
    path = tmp_path / name
    path.mkdir()
    return Node(str(path), _chain(_keys()), Storage(str(path)), None,
                rpc_port=_free_port(), p2p_port=_free_port(), peers=list(peers),
                block_time=1.0, rpc_host="127.0.0.1", p2p_host="127.0.0.1")


async def _until(cond, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if cond():
            return True
        await asyncio.sleep(0.05)
    return False


# ----------------------------------------------------------------- peers

def test_incoming_connections_count_as_peers(tmp_path, monkeypatch):
    monkeypatch.setattr("kern.node.PEER_RETRY_SECONDS", 0.2, raising=False)
    a = _plain_node(tmp_path, "a")
    b = _plain_node(tmp_path, "b", peers=[f"127.0.0.1:{a.p2p_port}"])

    async def go():
        ta = asyncio.create_task(a.start())
        await _until(lambda: a.network is not None and a.network._server is not None)
        tb = asyncio.create_task(b.start())
        ok = await _until(lambda: a.network.connection_count >= 1
                          and b.network.connection_count >= 1)
        await b.stop(); await a.stop()
        await tb; await ta
        return ok

    assert asyncio.run(go())


def test_a_peer_that_was_down_is_connected_when_it_comes_up(tmp_path, monkeypatch):
    """B is started first and A is not listening yet; once A is up, B
    connects to it. After A stops and comes back, B connects again."""
    monkeypatch.setattr("kern.node.PEER_RETRY_SECONDS", 0.2, raising=False)
    a_port = _free_port()
    a_dir = tmp_path / "a"
    a_dir.mkdir()

    def make_a():
        return Node(str(a_dir), _chain(_keys()), Storage(str(a_dir)), None,
                    rpc_port=_free_port(), p2p_port=a_port, peers=[], block_time=1.0,
                    rpc_host="127.0.0.1", p2p_host="127.0.0.1")

    b = _plain_node(tmp_path, "b", peers=[f"127.0.0.1:{a_port}"])

    async def go():
        tb = asyncio.create_task(b.start())
        await asyncio.sleep(0.5)                       # B's first attempt fails
        a = make_a()
        ta = asyncio.create_task(a.start())
        first = await _until(lambda: a.network is not None and a.network.connection_count >= 1)
        await a.stop(); await ta
        await _until(lambda: b.network.connection_count == 0)
        a2 = make_a()
        ta2 = asyncio.create_task(a2.start())
        again = await _until(lambda: a2.network is not None and a2.network.connection_count >= 1)
        await a2.stop(); await ta2
        await b.stop(); await tb
        return first, again

    assert asyncio.run(go()) == (True, True)


PEER_FORMS = "give HOST:PORT, or [ADDRESS]:PORT for an IPv6 address"


def _of_the_command(*argv):
    """What the command of the node ends with, a refusal of argparse among them."""
    try:
        return main(list(argv))
    except SystemExit as stop:
        return stop.code


@pytest.mark.parametrize("given", ["10.0.0.2", "node.example.org", "10.0.0.2:", ":9732", "10.0.0.2:p2p", "10.0.0.2:0",
                                   "10.0.0.2:65536", "10.0.0.2:-1", "2001:db8::1", "2001:db8::1:9732", "[2001:db8::1]",
                                   "[10.0.0.2]:9732", "[]:9732", "http://10.0.0.2:9732", "node..example.org:9732", ""])
def test_a_peer_of_another_form_is_refused_at_the_command_line(tmp_path, capsys, given):
    """A peer without a port, or of any form but the two, is refused with
    those forms before anything is opened. An IPv6 address outside
    brackets is refused too: its last group reads as a port."""
    assert _of_the_command("start", "--data-dir", str(tmp_path / "node"), f"--peer={given}") == 2
    said = capsys.readouterr()
    assert said.out == ""
    assert said.err.splitlines()[-1].endswith(f"error: argument --peer: not a peer: {given!r}: {PEER_FORMS}")
    assert not (tmp_path / "node").exists()


def test_a_node_connects_to_each_peer_it_is_given_by_its_host_and_its_port(tmp_path):
    """The host goes to the connection as it is given, an IPv6 address
    without its brackets."""
    given = {"10.0.0.2:9732": ("10.0.0.2", 9732), "baker1:1": ("baker1", 1),
             "node.example.org:65535": ("node.example.org", 65_535), "[2001:db8::1]:9732": ("2001:db8::1", 9732),
             "[::1]:9731": ("::1", 9731)}
    args = build_parser().parse_args(["start", "--data-dir", "x", *[f"--peer={spec}" for spec in given]])
    assert args.peer == list(given)
    node, asked = _plain_node(tmp_path, "a", peers=args.peer), []

    class Told:
        def is_connected_to(self, host, port):
            return False

        async def connect(self, host, port, *, quiet=False):
            asked.append((host, port))
            if len(asked) == len(given):
                node._stop_event.set()

    async def go():
        node.network = Told()
        await asyncio.wait_for(node._maintain_peers(), timeout=5)

    try:
        asyncio.run(go())
    finally:
        node.storage.close()
    assert asked == list(given.values())


def test_a_node_built_with_a_peer_of_another_form_is_not_built(tmp_path):
    with pytest.raises(ValueError, match="not a peer: '10.0.0.2'"):
        _plain_node(tmp_path, "a", peers=["10.0.0.2"])


def test_what_ends_a_task_of_the_node_before_the_node_stops_is_said(tmp_path, monkeypatch, caplog):
    """Nobody waits for the tasks a node runs all along: an error that ends
    one is in the log, with its trace, and the node goes on. A task that
    the stop of the node ends says nothing."""
    async def broken(self):
        raise RuntimeError("a defect of this task")

    monkeypatch.setattr(Node, "_maintain_peers", broken)
    node = _plain_node(tmp_path, "a", peers=["127.0.0.1:9"])

    async def go():
        running = asyncio.create_task(node.start())
        said = await _until(lambda: any("a defect of this task" in (record.exc_text or str(record.exc_info))
                                        for record in caplog.records))
        alive = not node.stopping
        await node.stop()
        await running
        return said, alive

    assert asyncio.run(go()) == (True, True)
    errors = [record for record in caplog.records if record.levelname == "ERROR"]
    assert [record.getMessage() for record in errors] == ["a task of the node ended by an error, and nothing does its "
                                                          "work any more: broken"]
    assert errors[0].exc_info[0] is RuntimeError


# ----------------------------------------------------------------- chain

def test_validating_a_proposal_does_not_move_the_chain_metrics(tmp_path):
    keys, chain, proposer, me, node, storage = _setup(tmp_path)
    good = _envelope(chain, proposer, T0 + 1)
    applied = REGISTRY._metrics["kern_blocks_applied_total"].value()
    _run(node, good)                                   # validated, not finalized
    text = _scrape(node)
    assert node.chain.height == 0
    assert _metric(text, "kern_chain_height") == 0
    assert REGISTRY._metrics["kern_blocks_applied_total"].value() == applied
    storage.close()


def test_finalized_blocks_move_the_chain_metrics(tmp_path):
    """A block this validator proposed and that is finalized counts as
    produced and applied, and sets the height and the finalization round."""
    keys, chain, proposer, me, node, storage = _setup(tmp_path)
    r = next(r for r in range(64) if chain.proposer(r) == me.address)
    block = _block(chain, me, T0, r)
    others = [k for k in keys if k.address != me.address]
    final = {"block": block, "certificate": chain_v1.certificate(block, [me, *others[:2]], round_=r + 2)}
    produced = REGISTRY._metrics["kern_blocks_produced_total"].value()
    applied = REGISTRY._metrics["kern_blocks_applied_total"].value()
    kept = node.chain.append(final, LATER)            # finalized two rounds later
    node._after_block_applied({"block": block, "certificate": kept}, broadcast=False)
    text = _scrape(node)
    assert _metric(text, "kern_chain_height") == 1
    assert _metric(text, "kern_blocks_produced_total") == produced + 1
    assert _metric(text, "kern_blocks_applied_total") == applied + 1
    assert _metric(text, "kern_consensus_last_finalized_round") == r + 2
    storage.close()


# ----------------------------------------------------------------- consensus

def test_consensus_metrics(tmp_path):
    keys, chain, proposer, me, node, storage = _setup(tmp_path)
    bad = _envelope(chain, proposer, T0, invalid=True)
    good = _envelope(chain, proposer, T0 + 1)
    _run(node, bad, good)                              # one proposal equivocation
    node._round = 3
    timeouts = REGISTRY._metrics["kern_consensus_round_timeouts_total"].value()
    text = _scrape(node)
    assert _metric(text, "kern_consensus_round") == 3
    assert _metric(text, "kern_consensus_level") == 1
    assert _metric(text, "kern_consensus_proposal_evidence") == 1
    assert _metric(text, "kern_consensus_round_timeouts_total") == timeouts
    storage.close()


# ----------------------------------------------------------------- histogram

def test_histogram_buckets_are_cumulative_once():
    """Prometheus buckets are cumulative counts that never exceed _count.
    `observe` already counts a value in every bucket that covers it, and
    `render` added them up again: on the devnet, 334 blocks showed 3000 in
    the 10 s bucket, and the dashboards read a p95 block apply time of
    7.7 s for a real mean of 0.2 ms."""
    from kern.observability import Histogram
    h = Histogram("t_seconds", buckets=(0.001, 0.01, 0.1))
    for v in (0.0005, 0.005, 0.05, 0.5):
        h.observe(v)
    lines = dict(line.rsplit(" ", 1) for line in h.render() if not line.startswith("#"))
    assert lines['t_seconds_bucket{le="0.001"}'] == "1"
    assert lines['t_seconds_bucket{le="0.01"}'] == "2"
    assert lines['t_seconds_bucket{le="0.1"}'] == "3"
    assert lines['t_seconds_bucket{le="+Inf"}'] == "4"
    assert lines["t_seconds_count"] == "4"


# ------------------------------------------------- what is declared is updated

ROOT = Path(__file__).resolve().parent.parent
MONITORING = ROOT / "kern_explorer" / "monitoring"


def _declared() -> set:
    """The names kern/observability.py declares when it is imported."""
    source = (ROOT / "kern" / "observability.py").read_text(encoding="utf-8")
    return set(re.findall(r'REGISTRY\.(?:counter|gauge|histogram)\(\s*"(kern_\w+)"', source))


def test_every_metric_the_node_declares_is_updated_somewhere():
    """A metric that nothing updates is served as a zero that never moves:
    whoever sets an alert on it waits for nothing. Each declared name is
    set, raised or observed by a line of another module of kern/, and no
    module updates a name that is not declared."""
    updated = set()
    for path in sorted((ROOT / "kern").rglob("*.py")):
        if path.name != "observability.py":
            source = path.read_text(encoding="utf-8")
            updated |= set(re.findall(r'\.(?:counter|gauge|histogram)\("(kern_\w+)"\)\s*\.(?:inc|dec|set|observe)\(', source))
            updated |= set(re.findall(r'observe_latency\("(kern_\w+)"\)', source))
    assert _declared() == updated and len(updated) == 14


def test_every_metric_a_dashboard_or_an_alert_reads_is_one_there_is():
    """The names read by the dashboards and the alerts are those of a node,
    or those Heimdall serves."""
    served = _declared() | set(re.findall(r"kern_\w+|heimdall_\w+", (ROOT / "kern_explorer" / "metrics.py").read_text(encoding="utf-8")))
    read = set()
    for path in sorted((MONITORING / "grafana").glob("*.json")):
        for panel in json.loads(path.read_text(encoding="utf-8"))["panels"]:
            for target in panel.get("targets", []):
                read |= set(re.findall(r"\b(?:kern|heimdall)_\w+", re.sub(r'"[^"]*"', "", target["expr"])))
    for path in sorted((MONITORING / "alerts").glob("*.yml")):
        for line in re.findall(r"^\s*expr:(.*)$", path.read_text(encoding="utf-8"), re.M):
            read |= set(re.findall(r"\b(?:kern|heimdall)_\w+", re.sub(r'"[^"]*"', "", line)))
    assert "kern_chain_height" in read and "kern_chain_head_level" in read
    assert not {name for name in read if name not in served and re.sub(r"_(?:bucket|sum|count)$", "", name) not in served}
