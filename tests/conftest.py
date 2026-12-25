# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What every test of this directory is given without asking.

One thing: the reserve of identities of tests/identities_v1.py is open
for the length of the test, and its count starts at zero. A test that
takes identities from it gets the same ones whatever ran before it, and
nothing that lasts longer than a test takes one: a fixture of a module or
of the whole run is set up before this one, while the reserve is closed.

This file is read before every test, so it loads nothing of Kern, and
neither does the module of the identities until an identity is asked
for: a test that takes none is given nothing it can see, and a module of
Kern that does not load fails the tests that use it, and no others.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))


@pytest.fixture(autouse=True)
def reserve_of_identities():
    """The reserve of tests/identities_v1.py, open for this test alone."""
    import identities_v1
    with identities_v1.reserve():
        yield
