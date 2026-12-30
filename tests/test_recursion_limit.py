# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The node sets the recursion limit of its process, and no answer leans on it.

How deep a contract may be is a rule of the language: 64 levels, for the
code and for an execution. The limit that Python puts on the calls of a
process is a guard of the node, 1,000 (kern.skald.RECURSION_LIMIT). A
library can set its own when it is imported, so the node sets it once its
imports are done, and the interpreter reads it again each time it is asked.
Between what the deepest contract asks and that limit there is room for the
deepest way a node has to the interpreter: these tests measure both."""

from __future__ import annotations

import asyncio
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

import chain_v1
import identities_v1
import kern.node
from kern import keys, schemas, skald, transition
from kern.bft import Keyring
from kern.consensus import BakerConfig
from kern.ledger import Ledger
from kern.node import Node
from kern.storage import Storage
from test_skald_bounds import SHAPES, START, chained, deep

NETWORK = identities_v1.NETWORK
VALIDATOR, USER = identities_v1.identity(80), identities_v1.identity(81)
# The frames that the deepest contract takes above the call that asks the interpreter, at most.
NEED = 250
# The deepest contracts the language reads, each with the storage a call of `go` starts from.
DEEPEST = [(deep(shape, 64), START) for shape in SHAPES if shape != "arguments"] + [
    (chained(31), {"n": 0}), (deep("arguments", 63), START)]


@pytest.fixture(autouse=True)
def _limit_put_back():
    before = sys.getrecursionlimit()
    yield
    sys.setrecursionlimit(before)


def _frames() -> int:
    """The Python frames in progress where this is called, this one aside."""
    frame, count = sys._getframe(1), 0
    while frame is not None:
        frame, count = frame.f_back, count + 1
    return count


def _with_frames(count: int, ask):
    """What `ask` gives, called with `count` frames in progress at least."""
    return ask() if _frames() >= count else _with_frames(count, ask)


def _answers(code: str, storage: dict) -> list:
    """What the interpreter of the node says of a contract that is created
    and of a call of its entry `go`."""
    given = {"storage": storage, "sender": USER.address, "self": USER.address, "balance": 0, "amount": 0}
    asked = transition.NodeInterpreter()
    return [asked.says(0, {"asks": "declares", "code": code}),
            asked.says(0, {"asks": "holds", "code": code, "receives": given}),
            asked.says(0, {"asks": "leaves", "code": code, "entry": "go", "params": {}, "receives": given})]


def test_the_deepest_contracts_are_judged_the_same_with_the_room_they_need_left_under_the_limit():
    """Each of the deepest contracts is created and called from the top of
    the stack, then with NEED frames left under the limit: the answers are
    the same, and none is a failure. The test falls the day a contract at
    the bound of the language takes more frames than NEED."""
    for code, storage in DEEPEST:
        first = _answers(code, storage)
        assert first[0] is not None and first[1] is True and first[2] is not None, code[:80]
        assert _with_frames(skald.RECURSION_LIMIT - NEED, lambda: _answers(code, storage)) == first


def test_a_node_asks_the_interpreter_from_far_under_what_the_deepest_contract_leaves(tmp_path, monkeypatch):
    """The three ways of a node to the interpreter, run from a loop as the
    node runs them: its proposer, a proposal of a peer and a final block of
    a peer. Each holds the call of one of the deepest contracts. The frames
    in progress when the interpreter is asked, the runner of the tests
    included, leave the deepest contract more than twice what it needs."""
    asked, says = [], transition.NodeInterpreter.says

    def counted(self, position, question):
        asked.append(_frames())
        return says(self, position, question)

    monkeypatch.setattr(transition.NodeInterpreter, "says", counted)
    code = chained(31)
    other = identities_v1.identity(82)
    state = chain_v1.first_state([(VALIDATOR, chain_v1.STAKE), (other, chain_v1.STAKE)], {USER.address: chain_v1.FUNDS})
    genesis = chain_v1.genesis(state)
    creation = chain_v1.sent(USER, "originate", 0, code=code, initial_storage={"n": 0}, **chain_v1.carried(USER))
    address = keys.contract_address(NETWORK, schemas.transaction_id(NETWORK, creation))
    call = chain_v1.sent(USER, "call", 1, recipient=address, amount=0, entry="go", params={})
    first = Ledger(genesis)
    proposer = next(pair for pair in (VALIDATOR, other) if pair.address == first.proposer(0))
    follower = other if proposer is VALIDATOR else VALIDATOR

    def node_of(name: str, pair) -> Node:
        chain = Ledger(genesis)
        baker = BakerConfig(Keyring(pair.address, [pair]), sign_from_level=1) if pair is not None else None
        return Node(str(tmp_path / name), chain, Storage(str(tmp_path / name)), baker, rpc_port=0, p2p_port=0,
                    peers=[], block_time=1.0, clock=chain.earliest)

    (proposing, judging, following) = nodes = [node_of("a", proposer), node_of("b", follower), node_of("c", None)]
    proposing._last_block_at -= 1                           # a block time has passed since the last block
    proposing._round_deadline = time.monotonic() + 60       # and the first round goes on
    deepest = {}

    def run(name: str, what) -> None:
        asked.clear()
        asyncio.run(what)
        assert asked, name
        deepest[name] = max(asked)

    try:
        assert proposing.admit_transaction(creation) is None and proposing.admit_transaction(call) is None
        run("the proposer", proposing._step())
        [envelope] = [entry[2] for entry in proposing._round_proposal.values()]
        assert len(envelope["block"]["transactions"]) == 2
        run("a proposal", judging._on_proposal_msg(envelope))
        final = {"block": envelope["block"], "certificate": chain_v1.certificate(envelope["block"], [VALIDATOR, other])}
        run("a final block", following._on_block_msg(final))
        assert following.chain.height == 1
        assert following.chain.state["contracts"][address]["storage"] == {"n": 1}
    finally:
        for node in nodes:
            node.storage.close()
    assert max(deepest.values()) + 2 * NEED < skald.RECURSION_LIMIT, deepest


@pytest.mark.parametrize("set_by_a_library", [100_000, 700])
def test_the_interpreter_puts_the_limit_back_when_a_library_changed_it(set_by_a_library):
    sys.setrecursionlimit(set_by_a_library)
    assert _answers(chained(31), {"n": 0})[1] is True
    assert sys.getrecursionlimit() == skald.RECURSION_LIMIT == 1_000


def test_a_node_that_starts_sets_the_limit_once_its_imports_are_done(tmp_path):
    """In a process of its own, where the library of the pairings raises the
    limit when it is imported: `start` on a directory that is not
    initialised ends at once, and the limit is the one of the node."""
    code = ("import sys\nsys.path.insert(0, sys.argv[1])\nimport kern.evm.bn254\nraised = sys.getrecursionlimit()\n"
            "import kern.node\nkern.node.main(['start', '--data-dir', sys.argv[2]])\n"
            "print(raised, sys.getrecursionlimit())")
    done = subprocess.run([sys.executable, "-B", "-c", code, str(ROOT), str(tmp_path / "none")],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr[-2000:]
    raised, held = done.stdout.split()[-2:]
    assert int(raised) > int(held) == skald.RECURSION_LIMIT, done.stdout


@pytest.mark.parametrize("error", [RecursionError, MemoryError])
def test_what_the_stack_or_the_memory_lacks_fails_no_operation(monkeypatch, error):
    """An interpreter that lacks stack or memory answers nothing: what it
    raises goes up to whoever applies the block, for a creation and for a
    call, and no operation fails for it."""
    code = chained(31)

    def lacking(*given, **named):
        raise error("raised by the interpreter")

    for name in ("interpret_origination", "interpret_call"):
        with monkeypatch.context() as patch:
            patch.setattr(skald, name, lacking)
            with pytest.raises(error, match="raised by the interpreter"):
                _answers(code, {"n": 0})
