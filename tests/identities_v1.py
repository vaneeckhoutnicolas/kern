# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Identities of structure version 1 for the tests, each built once.

An identity of the signature profile (docs/hybrid-signatures.md, section
3.2) is a hybrid key, a backup key and the address that commits to both.
The backup key is one tree of SLH-DSA-SHAKE-192s, and building it is by
far the longest thing a test does with an identity. A test takes its
identities here, where each one is built once for the whole run:

    identity(n)   the identity number `n`, 0 to 999: the same one in every test
    fresh()       the next identity of the reserve, numbers 1,000 and up; the count starts again at each test
    reserve()     the reserve, opened by hand where no fixture opens it

The seed of an identity is its number, and the table that keeps it is
keyed by all that its derivation reads: that seed and the network
identifier. What the table gives depends on neither the test that filled
it nor the order of the tests, and a file run alone gets the identities
the whole suite gets. A `keys.Keypair` gives a test nothing to set, and
signing leaves nothing behind in it: two tests can hold the same object.

`fresh` is for a test that wants identities nobody else in that test has.
Two tests get the same ones, which ties them to nothing, since each has
its own states. One rule keeps it so:

    what `fresh` gives dies with its test; what is kept takes `identity(n)`.

The reserve is open for the length of one test (tests/conftest.py).
Asked while a file is read, or by a fixture that several tests share, it
raises. It cannot see what keeps an identity beyond a test in another
way, a table or a chain built once for a file: the next test would be
given the same identity for another role. A file that calls its tests
itself, without pytest, opens the reserve around each of them:

    with identities_v1.reserve():
        test_something()

This is no test file, and nothing of it is in the product: kern.keys
keeps no key in a table. The tests of the derivation itself,
tests/test_keys.py and tests/test_backup_key.py, build their identities
with kern.keys. And this module loads nothing of Kern until an identity
is asked for: tests/conftest.py, which every test reads, uses it.
"""

from __future__ import annotations

import contextlib
import functools
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Iterator, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

if TYPE_CHECKING:
    from kern import keys

NETWORK = bytes(range(0xA0, 0xC0))              # the network identifier of the vectors
NUMBERED = 1_000                                # the identities 0 to 999 have a number; the reserve comes after them

# How many identities the test that runs has taken from the reserve. None outside a test.
_taken: Optional[int] = None


def seed(number: int) -> bytes:
    """The seed of the identity of a number: that number on 32 bytes, most
    significant byte first."""
    return number.to_bytes(32, "big")


@functools.lru_cache(maxsize=None)
def _built(seed_: bytes, network_id: bytes) -> keys.Keypair:
    """The identity of a seed on a network, built the first time it is asked for."""
    from kern import keys
    return keys.Keypair(seed_, network_id)


def identity(number: int, network_id: bytes = NETWORK) -> keys.Keypair:
    """The identity number `number`, 0 to 999, on a network: the same
    object for every test that asks for it."""
    if not 0 <= number < NUMBERED:
        raise ValueError(f"a numbered identity is one of 0 to {NUMBERED - 1}: the reserve holds the others")
    return _built(seed(number), network_id)


def fresh() -> keys.Keypair:
    """The next identity of the reserve, on the network of the vectors:
    number 1,000 the first time a test asks, 1,001 the second. Raises
    RuntimeError outside a test."""
    global _taken
    if _taken is None:
        raise RuntimeError("an identity of the reserve is asked for inside a test: outside one, or in a fixture "
                           "that several tests share, take a numbered identity")
    _taken += 1
    return _built(seed(NUMBERED + _taken - 1), NETWORK)


@contextlib.contextmanager
def reserve() -> Iterator[None]:
    """The reserve, open for the length of one test: its count starts at
    zero, and when the test ends the reserve is what it was before,
    closed or at the count of whoever opened it around this one."""
    global _taken
    before, _taken = _taken, 0
    try:
        yield
    finally:
        _taken = before
