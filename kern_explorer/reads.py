# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern_explorer.reads
===================

How often Heimdall reads its node.

The interface of a node gives one client 600 reads within 10 seconds,
`/chain/health` apart, and refuses the next ones (kern/rpc.py). Heimdall is
one client of its node: the indexer and the pages read it from one address.
Each has a part of those reads, and never asks for more:

- the indexer, INDEXER_READS_MAX: it waits when its part is spent;
- the accounts the pages show, PAGE_READS_MAX or what HEIMDALL_PAGE_READS
  gives, two reads for each: a page whose part is spent shows none, and
  says why;
- the validators and the state of governance, one read each in the time an
  answer is kept.

What a page reads is kept PAGE_KEPT_S seconds, whatever came of it, and the
pages that ask for the same thing at the same time share one read. The
probe `/health` reads `/chain/health`, HEALTH_KEPT_S seconds apart. The
parts leave some of the 600 to what else reads the node from the same
machine. They are those of one process of Heimdall: several processes that
read one node from one machine are one client of it, and
HEIMDALL_PAGE_READS divides the part of the pages between them
(docs/setup-heimdall-operator.md).
"""

from __future__ import annotations

import asyncio
import re
import time
from collections import OrderedDict, deque
from typing import Any, Awaitable, Callable, Hashable, NamedTuple, Optional

from .client import KernRpcError, is_network


# The window of the node, and the parts of the indexer and of the accounts the pages show within it.
NODE_WINDOW_S = 10.0
INDEXER_READS_MAX = 400
PAGE_READS_MAX = 150
# How long what a page read is kept, and how many of them.
PAGE_KEPT_S = 5.0
HEALTH_KEPT_S = 1.0             # what the node says of itself, for the probe
PAGE_KEPT_MOST = 1_000


def part_of_the_pages(given: Optional[str]) -> int:
    """How many reads a process gives the accounts its pages show, from the text of HEIMDALL_PAGE_READS, None when it
    is not set. Raises ValueError on what is not a whole number from 0 to PAGE_READS_MAX."""
    if given is None:
        return PAGE_READS_MAX
    if not re.fullmatch("[0-9]{1,9}", given) or int(given) > PAGE_READS_MAX:
        raise ValueError(f"HEIMDALL_PAGE_READS is a whole number from 0 to {PAGE_READS_MAX}, how many reads of its "
                         f"node this process makes at most within {NODE_WINDOW_S:.0f} seconds for the accounts its "
                         f"pages show, and {given[:40]!r} is not one")
    return int(given)


class ReadBudget:
    """At most `most` reads within any `window_s` seconds."""

    def __init__(self, most: int, window_s: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.most, self._window_s, self._clock = most, window_s, clock
        self._taken: deque[float] = deque()

    def take(self, reads: int = 1) -> bool:
        """Counts `reads` reads when they fit in the window, and says whether they do."""
        now = self._clock()
        while self._taken and now - self._taken[0] >= self._window_s:
            self._taken.popleft()
        if len(self._taken) + reads > self.most:
            return False
        self._taken.extend([now] * reads)
        return True

    def free_in_s(self, reads: int = 1) -> float:
        """How long to wait before `reads` reads that did not fit are asked for again, in seconds."""
        leaves = len(self._taken) + reads - self.most
        if leaves <= 0:
            return 0.0
        return max(0.01, self._taken[min(leaves, len(self._taken)) - 1] + self._window_s - self._clock())


class NoAnswer(Exception):
    """The node gave nothing a page can show: the text says why."""


class Read(NamedTuple):
    """What a page got of the node: a value, or None, and why there is none."""
    value: Any
    why: Optional[str] = None


BOUNDED = "Heimdall bounds how often its pages read the node, and this one is over the bound for a few seconds"
NO_ACCOUNT = "this Heimdall is set to read no account from its node"
NOT_A_NODE = "what answers is not the interface of a Kern node"
ANOTHER_NETWORK = "the node serves another network than the one this index holds"


def why_not(error: KernRpcError) -> str:
    """Why the node gave no answer, for a page."""
    if error.status == 0:
        return "the node cannot be reached"
    if error.status == 429:
        return "the node bounds how often it is read, and says to wait"
    if error.status < 400:
        return NOT_A_NODE
    return f"the node refuses, with the status {error.status}"


def network_of(health: Any) -> str:
    """The network the health of a node gives. Raises NoAnswer when it gives none."""
    network = health.get("network_id") if isinstance(health, dict) else None
    if not is_network(network):
        raise NoAnswer(NOT_A_NODE)
    return network


class PageReads:
    """What the pages read from the node, one process of Heimdall over: `most` reads for the accounts they show within
    the window of the node."""

    def __init__(self, clock: Callable[[], float] = time.monotonic, most: int = PAGE_READS_MAX) -> None:
        self._clock = clock
        self._budget = ReadBudget(most, NODE_WINDOW_S, clock)
        self._kept: OrderedDict[Hashable, tuple[float, Read]] = OrderedDict()
        self._asked: dict[Hashable, asyncio.Future[Read]] = {}

    async def read(self, key: Hashable, reads: int, ask: Callable[[], Awaitable[Any]],
                   kept_s: float = PAGE_KEPT_S) -> Read:
        """What `ask` gives of the node for `key`, or what it gave less than `kept_s` seconds ago. `reads` is what
        it takes of the part of the accounts, 0 for what is read once in that time whoever asks."""
        kept = self._kept.get(key)
        if kept is not None and self._clock() - kept[0] < kept_s:
            return kept[1]
        asked = self._asked.get(key)
        if asked is None:
            if reads and not self._budget.take(reads):
                return Read(None, BOUNDED if reads <= self._budget.most else NO_ACCOUNT)
            asked = asyncio.ensure_future(self._ask(key, ask))
            self._asked[key] = asked
            asked.add_done_callback(lambda _: self._asked.pop(key, None))
        return await asyncio.shield(asked)              # a visitor who leaves does not end the read of the others

    async def _ask(self, key: Hashable, ask: Callable[[], Awaitable[Any]]) -> Read:
        try:
            read = Read(await ask())
        except KernRpcError as error:
            read = Read(None, why_not(error))
        except NoAnswer as error:
            read = Read(None, str(error))
        self._kept[key] = (self._clock(), read)
        self._kept.move_to_end(key)
        while len(self._kept) > PAGE_KEPT_MOST:
            self._kept.popitem(last=False)
        return read
