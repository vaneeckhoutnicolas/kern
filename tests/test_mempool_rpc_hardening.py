# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Tests for mempool admission bounds and RPC rate limiting.

These cover the post-v1.1-rc hardening of the two transaction intake
surfaces that an external review flagged as unbounded: the mempool
(per-sender and global caps) and the write-facing RPC endpoint
(`/chain/inject_transaction`, a per-client rate limiter). The transactions
are those of structure version 1, signed by identities of the tests, and a
row of the mempool holds one by its four facts (kern.ledger.Waiting).
"""

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import chain_v1
import identities_v1
from kern.ledger import Waiting
from kern.rpc import RateLimiter, make_read_throttle
from kern.storage import Storage

NETWORK = identities_v1.NETWORK


def _storage(**kw) -> Storage:
    return Storage(tempfile.mkdtemp(), **kw)


def make_transfer(pair, recipient: str, amount: int, nonce: int) -> Waiting:
    """The row of a transfer of an identity, signed."""
    return Waiting.of(NETWORK, chain_v1.sent(pair, "transfer", nonce, recipient=recipient, amount=amount))


def _identity(number: int):
    return identities_v1.identity(20 + number)


def test_per_sender_cap_rejects_flood():
    alice = _identity(0)
    bob = _identity(1)
    st = _storage(max_mempool_per_sender=3)

    admitted = [
        st.add_to_mempool(make_transfer(alice, recipient=bob.address, amount=1, nonce=i))
        for i in range(5)
    ]
    # First three from alice admitted, the rest rejected.
    assert admitted == [True, True, True, False, False]
    assert st._mempool_count_for_sender(alice.address) == 3

    # A different sender is unaffected by alice's flood.
    assert st.add_to_mempool(
        make_transfer(bob, recipient=alice.address, amount=1, nonce=0)
    ) is True


def test_global_cap_rejects_when_full():
    st = _storage(max_mempool_size=2)
    senders = [_identity(n) for n in range(2, 5)]
    dest = _identity(5).address
    results = [
        st.add_to_mempool(make_transfer(s, recipient=dest, amount=1, nonce=0))
        for s in senders
    ]
    assert results == [True, True, False]
    assert st.mempool_size() == 2


def test_resubmitting_same_tx_does_not_consume_budget():
    alice = _identity(0)
    dest = _identity(5).address
    st = _storage(max_mempool_per_sender=1)
    tx = make_transfer(alice, recipient=dest, amount=1, nonce=0)

    assert st.add_to_mempool(tx) is True
    # Same hash again: a re-insert, not a new slot -> still allowed.
    assert st.add_to_mempool(tx) is True
    assert st.mempool_size() == 1
    # But a genuinely new tx from alice now exceeds her cap.
    other = make_transfer(alice, recipient=dest, amount=1, nonce=1)
    assert st.add_to_mempool(other) is False


def test_rate_limiter_window():
    rl = RateLimiter(max_events=3, window_s=10.0)
    # Manual clock via the `now` parameter keeps the test deterministic.
    assert rl.allow("1.2.3.4", now=0.0) is True
    assert rl.allow("1.2.3.4", now=1.0) is True
    assert rl.allow("1.2.3.4", now=2.0) is True
    assert rl.allow("1.2.3.4", now=3.0) is False  # 4th within window
    # A different client has its own budget.
    assert rl.allow("5.6.7.8", now=3.0) is True
    # Once the window slides past the early hits, capacity returns.
    assert rl.allow("1.2.3.4", now=11.0) is True


def test_sender_column_migration_on_legacy_db():
    """A pre-hardening DB (mempool without `sender`) opens and gains the column."""
    import sqlite3

    d = tempfile.mkdtemp()
    path = Path(d) / "kern.sqlite"
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE mempool (hash TEXT PRIMARY KEY, json TEXT NOT NULL, "
        "received_at INTEGER NOT NULL)"
    )
    conn.commit()
    conn.close()

    st = Storage(d)  # must not raise; migration adds the sender column
    alice = _identity(0)
    dest = _identity(5).address
    assert st.add_to_mempool(
        make_transfer(alice, recipient=dest, amount=1, nonce=0)
    ) is True
    assert st._mempool_count_for_sender(alice.address) == 1


# --- GET read-throttle middleware ------------------------------------------

def _fake_req(path, method="GET", remote="1.1.1.1"):
    """A request without a body, to a path that has its route."""
    from types import SimpleNamespace
    route = SimpleNamespace(resource=SimpleNamespace(canonical=path))
    return SimpleNamespace(method=method, path=path, remote=remote, body_exists=False,
                           match_info=SimpleNamespace(route=route))


def _run(coro):
    import asyncio
    return asyncio.new_event_loop().run_until_complete(coro)


async def _ok(_req):
    from aiohttp import web
    return web.json_response({"ok": True})


def test_read_throttle_sheds_get_flood():
    rl = RateLimiter(max_events=3, window_s=10.0)
    mw = make_read_throttle(rl, 10.0, {"/chain/health"})

    async def scenario():
        codes = []
        for _ in range(4):
            r = await mw(_fake_req("/chain/head"), _ok)
            codes.append(r.status)
        # First three GETs from this client pass, the fourth is shed.
        assert codes == [200, 200, 200, 429]
        # Liveness is exempt no matter what.
        assert (await mw(_fake_req("/chain/health"), _ok)).status == 200
        # A different client has its own budget.
        assert (await mw(_fake_req("/chain/head", remote="2.2.2.2"), _ok)).status == 200
        # An injection (the write path) is not touched by the read middleware.
        assert (await mw(_fake_req("/chain/inject_transaction", method="POST"), _ok)).status == 200

    _run(scenario())


def test_read_throttle_exempt_path_never_consumes_budget():
    rl = RateLimiter(max_events=1, window_s=10.0)
    mw = make_read_throttle(rl, 10.0, {"/chain/health"})

    async def scenario():
        # Hammering the exempt path must never trip the limiter for real reads.
        for _ in range(10):
            assert (await mw(_fake_req("/chain/health"), _ok)).status == 200
        # The budget for non-exempt GETs is still intact (1 allowed, then shed).
        assert (await mw(_fake_req("/chain/head"), _ok)).status == 200
        assert (await mw(_fake_req("/chain/head"), _ok)).status == 429

    _run(scenario())
