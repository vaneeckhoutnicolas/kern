# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.consensus
--------------

What a validator needs to take part in the consensus beside its engine
(kern.bft): its keys, the moment it dates the block it proposes, and how
long each round lasts. The rules themselves are those of section 9.6 of
docs/api-stability.md, in kern/transition.py: the proposer the draw names
for a round (note, section 4.1), what is checked of a header, a propose
message, a vote and a certificate, each on the state before the block.

The round protocol is the one of kern.bft and docs/consensus-locking.md: a
proposal, pre-endorsements, endorsements, and a block is final once more
than two thirds of the stake have endorsed it.
In a network of one validator the proposer holds the quorum alone, and
its own votes make the block final within the tick that proposes it.

The moment of a block (section 9.7): a block is dated at least
`min_block_seconds` after its parent, in whole seconds, and a node does
not apply a block dated more than ten seconds ahead of its clock. A
validator does not vote for the block of a first proposal dated more than
`behind_seconds` behind its clock. A node applies a final block whatever
its date is behind the clock, and says so when it was following the chain
(HeadWatch). A proposer waits until its clock has
reached the earliest moment the block may be dated, and then dates it
with its clock: it never dates a block ahead of its own clock, so that
what it received ahead of time is absorbed instead of passed on, and the
block that starts a chain again after it stopped is dated with the clock
of its proposer, which the validators vote for.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Any, Mapping, Optional

from .bft import Keyring
from .ledger import Ledger

DEFAULT_BLOCK_TIME_S = 1.0
DEFAULT_MAX_TXS_PER_BLOCK = 5_000


def round_timeout(base: float, round_: int) -> float:
    """Phase E (consensus-locking.md, rule 7): the duration of round r grows
    linearly, base + r * base / 2, so that after the network stabilizes a
    round eventually lasts long enough for a full exchange. Every level
    restarts at round 0, so a slow level does not slow down the next."""
    return base + round_ * base / 2


def rounds_seconds(base: float, first: int, last: int) -> float:
    """How long the rounds `first` to `last` of a level last together, both
    included, each as long as `round_timeout` says."""
    count = last - first + 1
    return count * base + (first + last) * count * base / 4


def round_reached(base: float, elapsed: float) -> int:
    """The round a level is in after `elapsed` seconds when every round of it
    ends by its timeout, the first one, 0, lasting `base` seconds: the
    highest one whose earlier rounds last no more than that together."""
    if elapsed < base:
        return 0
    round_ = max(0, int((math.sqrt(9 + 16 * elapsed / base) - 3) / 2) - 1)
    while rounds_seconds(base, 0, round_) <= elapsed:
        round_ += 1
    return round_


def dated_late(constants: Mapping[str, int], header: Mapping[str, Any], round_: int, clock: int, elapsed: float,
               base: float) -> bool:
    """Whether the block of a header, final by a certificate of `round_`,
    is dated behind a clock by more than its level explains:
    `behind_seconds`, and the seconds of the rounds from its first proposal
    to its certificate, both included, whose first round lasts `base`. The
    round of a certificate is what a block says of itself: those seconds
    count for no more than `elapsed`, the real seconds since the block
    before it was applied.

    It judges nothing: a final block is applied, whatever its date is
    behind the clock (section 9.7)."""
    rounds = min(rounds_seconds(base, header["payload_round"], round_), max(elapsed, 0.0))
    return clock - header["timestamp"] > constants["behind_seconds"] + rounds


def _seconds(count: float) -> str:
    """A number of seconds, to the nearest one, as a line says it."""
    whole = round(count)
    return f"{whole:,} second" + ("" if whole == 1 else "s")


class HeadWatch:
    """What a node says of the dates of the blocks it applies, one after
    the other. A node follows the chain once its last block was applied
    within its delay (`dated_late`): a node that starts does not follow it
    yet. When a node that follows the chain applies a block that is late,
    it says one line, and one more when a block is within its delay again;
    nothing of the late blocks in between, nor of those that a node applies
    while it catches up. It reads no clock: the caller gives both of its
    own, the time in whole seconds and a count of real seconds."""

    def __init__(self, date: int, now: float) -> None:
        self.date, self.at = date, now                     # the date of the head, and when it was applied
        self.follows = False
        # The run of late blocks that a line was said of: how many, the date of the block before it, and when its
        # first block was applied.
        self._late: Optional[tuple[int, int, float]] = None

    def applied(self, constants: Mapping[str, int], header: Mapping[str, Any], round_: int, clock: int, now: float,
                base: float) -> Optional[str]:
        """The next block of the chain is applied: the line to say of it,
        or nothing. The line that ends a run says how many levels it had,
        the seconds of dates they cover, from the block before it to its
        last one, and the real seconds in which they were applied, from its
        first one to its last one."""
        late, said = dated_late(constants, header, round_, clock, now - self.at, base), None
        if late and self.follows:
            self._late = (0, self.date, now)
            said = (f"block {header['level']:,} is dated {_seconds(clock - header['timestamp'])} behind the clock of "
                    "this node, which was following the chain and applied the block before it "
                    f"{_seconds(now - self.at)} ago: either this node lost the chain and catches up with it, or the "
                    "chain had stopped and starts again in the past, or the clock of this node is ahead. The block is "
                    "applied")
        if self._late is not None:
            levels, date, since = self._late
            if late:
                self._late = (levels + 1, date, since)
            else:
                said = (f"block {header['level']:,} is within its delay again; levels applied late before it: "
                        f"{levels:,}; seconds of dates they cover: {self.date - date:,}; real seconds they took: "
                        f"{self.at - since:,.0f}")
                self._late = None
        self.follows, self.date, self.at = not late, header["timestamp"], now
        return said


def moment(chain: Ledger, clock: int) -> Optional[int]:
    """The `timestamp` a proposer gives the block of the next level when
    its clock reads `clock`, or None while it waits: the earliest moment
    the block may be dated is the moment of the head and
    `min_block_seconds` (section 9.7), and the proposer dates the block with
    its clock once the clock has reached it, never ahead of it."""
    return clock if clock >= chain.earliest() else None


@dataclass
class BakerConfig:
    """What a node that holds a validator key runs with.

    `keyring` holds the identities of the validator: one, or two while it
    rotates its key, the registry saying which one signs at each level
    (kern.bft.Keyring)."""

    keyring: Keyring
    block_time: float = DEFAULT_BLOCK_TIME_S
    max_txs_per_block: int = DEFAULT_MAX_TXS_PER_BLOCK
    # The level its operator says this validator signs from, at this start
    # (`--sign-from-level`), or None: what a validator is told when its
    # signing journal does not say what it signed (Node._open_signing_journal).
    sign_from_level: Optional[int] = None

    @property
    def address(self) -> str:
        return self.keyring.address
