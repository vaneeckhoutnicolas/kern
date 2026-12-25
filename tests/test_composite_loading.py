# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""kern.composite loads, and says why when it does not.

kern.composite asks the libraries under it a few questions whose answers
are known, once, when it is imported, and refuses to load if one answer is
not the expected one (docs/hybrid-signatures.md, sections 2.5 and 2.6).
tests/test_composite.py imports the module to run it on the vectors: over
a module that refuses to load, that file is not collected, and none of its
tests runs.

This file imports nothing of the module when it is read, so it is
collected whatever the module answers. Run alone, or in a session that
goes on after an error of collection (`--continue-on-collection-errors`),
its tests run over a module that refuses to load. A session that also
collects a file which imports the module stops at that error by default,
before any test: it gives the reason of the module, and runs none of
these.

The first test imports the module as a node does when it starts, and
fails with the reason the module gives. The two others read what the
signer writes, with the answers to the questions about ECDSA taken for
granted: the low s, and a nonce drawn afresh for each signature. What
those questions hold is held here too, by a test that names it.

Nothing in the node uses the module yet.
"""

from __future__ import annotations

import importlib
import sys
import types
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(Path(__file__).resolve().parent))

import p384_reference as p                                    # plain arithmetic: no library, and no module of Kern

SOURCE = ROOT / "kern" / "composite.py"
ASKED = "_ecdsa_shortcomings = ecdsa_shortcomings()"
SCALAR = p._scalar_of(b"honest key")                          # the key of the known answers of the module


def test_the_module_of_composite_signatures_loads_and_says_why_when_it_does_not():
    """What a node does when it starts. A module that refuses to load is a
    failure of this test, with the reason the module gives."""
    try:
        module = importlib.import_module("kern.composite")
    except ImportError as refusal:
        pytest.fail("kern.composite refuses to load: " + str(refusal))
    assert module.ecdsa_shortcomings() == [] and module.libsodium_shortcomings() == []


def _the_module_without_its_questions_about_ecdsa() -> types.ModuleType:
    """The source of kern.composite, executed under another name with the
    answers to its questions about ECDSA taken for granted: what its
    signer writes is then read whatever those questions would say."""
    source = SOURCE.read_text(encoding="utf-8")
    assert source.count(ASKED) == 1
    module = types.ModuleType("kern_composite_unasked")
    module.__file__ = str(SOURCE)
    exec(compile(source.replace(ASKED, "_ecdsa_shortcomings = []"), str(SOURCE), "exec"), module.__dict__)
    return module


def test_the_signer_writes_the_low_s_whatever_the_questions_asked_at_import():
    """Forty messages signed with the nonce of RFC 6979, which fixes the
    signature. The reference says which of them get a high s from the
    arithmetic alone, and what Kern writes for each: the signer writes
    those bytes, with the low s, every time."""
    from cryptography.hazmat.primitives.asymmetric import ec

    module = _the_module_without_its_questions_about_ecdsa()
    key = ec.derive_private_key(SCALAR, ec.SECP384R1())
    high = 0
    for i in range(40):
        message = b"a statement %d" % i
        written = module._p384_sign(key, message, deterministic=True)
        values = p.decode_signature_as_the_rfc(written)
        assert values is not None and values[1] <= p.HALF_N, i
        assert written == p.sign(SCALAR, message), i
        high += p.sign_as_the_rfc(SCALAR, message)[1] > p.HALF_N
    assert high == 22                                           # so many times the signer wrote n - s


def test_the_nonce_of_the_signer_changes_whatever_the_questions_asked_at_import():
    """Eight signatures of one message, as the signer draws them: eight
    values of r. The same r twice would be the same nonce twice."""
    from cryptography.hazmat.primitives.asymmetric import ec

    module = _the_module_without_its_questions_about_ecdsa()
    key = ec.derive_private_key(SCALAR, ec.SECP384R1())
    # Read as the RFC reads a signature, with any s: this test is about the nonce alone.
    values = [p.decode_signature_as_the_rfc(module._p384_sign(key, b"one message")) for _ in range(8)]
    assert None not in values
    assert len({r for r, _ in values}) == 8
