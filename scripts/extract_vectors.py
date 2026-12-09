#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Draw, from an official file of test vectors, the test groups that this
repository keeps.

    python scripts/extract_vectors.py <official file> <extract to write>

The files of NIST for SLH-DSA hold the vectors of twelve parameter sets
and weigh tens of megabytes. kern/slhdsa.py has two of these sets, and
not the pre-hash mode. An extract keeps the test groups of these two
sets where the mode is not pre-hash, each as the official file writes
it, character for character and in its order. The text before the first
group and the text after the last one are kept as well. Nothing is
rewritten: a group is kept whole or left out.

tests/vectors/SOURCES.json records, for each extract, the official file
it is drawn from, with its repository, its commit, its size and its
SHA-256, and the size and the SHA-256 of the extract. Run on the official
file, this program gives the extract again; run on an extract, it gives
the same extract.

This program downloads nothing: it reads the file it is given.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

KEPT_SETS = ("SLH-DSA-SHAKE-192s", "SLH-DSA-SHAKE-192f")

_OPENING = '"testGroups": ['
_BLANK = " \t\r\n"


def keeps(group: dict) -> bool:
    """Whether a test group is one that this repository keeps."""
    return group.get("parameterSet") in KEPT_SETS and group.get("preHash") != "preHash"


def _after_blanks(text: str, position: int) -> int:
    while position < len(text) and text[position] in _BLANK:
        position += 1
    return position


def extract(text: str) -> str:
    """The text of an official file with its kept groups only."""
    if text.count(_OPENING) != 1:
        raise ValueError("not a file of test groups")
    decoder = json.JSONDecoder()
    position = _after_blanks(text, text.index(_OPENING) + len(_OPENING))
    head = text[:position]
    kept: list[str] = []
    separators: set[str] = set()
    while True:
        group, end = decoder.raw_decode(text, position)
        if not isinstance(group, dict):
            raise ValueError("a test group is not an object")
        if keeps(group):
            kept.append(text[position:end])
        after = _after_blanks(text, end)
        if text[after:after + 1] == "]":
            tail = text[end:]
            break
        if text[after:after + 1] != ",":
            raise ValueError("the list of test groups is not closed")
        position = _after_blanks(text, after + 1)
        separators.add(text[end:position])
    if not kept:
        raise ValueError("no test group is kept")
    if len(separators) > 1:
        raise ValueError("the test groups are not separated in one way")
    result = head + (separators.pop() if separators else "").join(kept) + tail
    json.loads(result)                                 # what is written is a JSON text
    return result


def main(arguments: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if arguments is None else arguments
    if len(arguments) != 2:
        print(__doc__)
        return 2
    official, target = Path(arguments[0]), Path(arguments[1])
    result = extract(official.read_bytes().decode("utf-8"))
    target.write_bytes(result.encode("utf-8"))
    print(f"{target}: {len(result.encode('utf-8'))} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
