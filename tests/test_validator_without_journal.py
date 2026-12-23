# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A validator whose journal does not say what it signed waits for its
operator (review of 690f7b5).

A validator that had lost its signing journal did not sign at the level
in progress, and signed again once that level was finalized by others.
That holds a validator whose database is where it was. It does not hold
one whose database went back as well: the level in progress is then far
below the levels it had signed at, and nothing local says how far. A
validator alone finalised the levels 1 to 4, lost its journal while its
database went back to level 1, was given back its block of level 2, and
built another block at level 3: two endorsements for one round, which
its own `SlashingEvidence` takes for a proof.

Without its journal a node cannot know whether its database went back.
On a chain past genesis, a validator whose journal says nothing, because
it is missing, holds nothing or cannot be read, now signs nothing at any
level and builds no block. It follows the chain. Its operator says from
which level it signs, at a start: `--sign-from-level`. That word is
written in the journal, which from then on says something. It counts
when it is above the head of the node, and it only raises what the
journal says.

A validator that joins a chain past genesis has no journal either: it is
told from which level it signs in the same way. At genesis nothing
changed with that review. Since the review of 6f4fc9d the same holds
there: tests/test_validator_at_genesis.py.
"""

from __future__ import annotations

import asyncio
import errno
import json
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import kern.node
from kern.block import Block
from kern.bft import MsgKind
from kern.consensus import BakerConfig
from kern.node import Node, build_parser, load_chain
from kern.signing_journal import BLOCKS_FILE, JOURNAL_FILE, JournalError, LockRecord, SigningJournal
from kern.storage import Storage

from test_data_directory import _free_port, _no_node, _run, _until, _validator
from test_database_behind_journal import BLOCK_TIME, REFUSED, _copy, _files, _goes_back, _warnings
from test_phase_e_locking import _engine as _an_engine, _keys as _some_keys, _vote as _a_vote
from test_signing_journal_recovery import _expected, _left_without_a_record, _record, _stands_in, _stored, _synced, \
    _taken
from test_start_refusals import _initialised, _one_line, _start

A = "aa" * 32
ROOT = Path(__file__).resolve().parent.parent
WAITS = "Not signing until its operator says from which level it signs (--sign-from-level)"
MISSING = "no signing journal in {} at height {}: nothing says what this validator signed. " + WAITS
NO_RECORD = ("the signing journal in {} holds no record at height {}: it does not say what this validator "
             "signed. " + WAITS)
UNREADABLE = "signing journal unreadable ("
NOT_ABOVE = "--sign-from-level {} is not above the head of this node, at height {}: it says nothing"
SAID = "this validator signs from level {} on: its operator says so, and its signing journal now holds it"
FROM = ("this validator signs from level {} on and its database is at height {}: not signing until level {} is "
        "finalized by others")
NOT_WRITTEN = "the signing journal in {} cannot be written ("
NEEDS_A_KEY = "--sign-from-level says from which level a validator signs: it needs --baker-key"
HOW = ["lost", "empty", "unreadable"]


def _first_life(tmp_path, top):
    """A validator alone finalises the levels 1 to `top` and stops there:
    it signs nothing above `top`. A copy of its database is kept after
    each block. Returns its data directory, its key file, the directory
    of the copies, and the blocks it finalised, as its database held them."""
    directory, _, key = _initialised(tmp_path)
    copies = tmp_path / "copies"
    copies.mkdir()
    node = _validator(directory, key, block_time=BLOCK_TIME)
    applied = node._after_block_applied

    def then(block, *, broadcast):
        applied(block, broadcast=broadcast)
        _copy(node.storage.conn, copies / f"{block.header.level}.sqlite")
        if block.header.level == top:
            node._halt()                    # it stops here: its engine signs nothing from now on

    node._after_block_applied = then

    async def during(node, started):
        await _until(lambda: node.chain.height >= top)

    _run(node, during)
    assert node.chain.height == top
    assert max(record["level"] for record in SigningJournal(str(directory / JOURNAL_FILE)).records) == top
    return directory, key, copies, {level: _stored(copies / f"{top}.sqlite", level) for level in range(1, top + 1)}


def _loses_its_journal(directory, how):
    """What leaves a validator without a journal that says what it signed:
    its two files lost, a file that holds no record, a file that cannot be
    read."""
    if how == "lost":
        for name in (JOURNAL_FILE, BLOCKS_FILE):
            (directory / name).unlink()
    elif how == "empty":
        _left_without_a_record(directory, "empty")
        (directory / BLOCKS_FILE).write_bytes(b"")
    else:
        (directory / JOURNAL_FILE).write_bytes(b"{not a record\n")


def _started(directory, key, word=None):
    """The validator starts on its data directory. `word` is what its
    operator gives to `--sign-from-level`, when he gives it."""
    storage = Storage(str(directory))
    pair = kern.node._key_pair(str(key))
    told = {} if word is None else {"sign_from_level": word}
    baker = BakerConfig(keypair=pair, pubkey_b58=pair.public_key_b58, block_time=BLOCK_TIME, **told)
    return Node(str(directory), load_chain(storage), storage, baker, rpc_port=_free_port(), p2p_port=_free_port(),
                peers=[], block_time=BLOCK_TIME, p2p_host="127.0.0.1")


def _hash(block):
    return Block.from_dict(block).hash_hex()


def _said(caplog, words):
    return [record.getMessage() for record in caplog.records if words in record.getMessage()]


def _signed_nothing(directory, kept_before):
    """Its journal holds no record, and no block was kept to be signed."""
    journal = SigningJournal(str(directory / JOURNAL_FILE))
    kept = (directory / BLOCKS_FILE).read_bytes() if (directory / BLOCKS_FILE).exists() else None
    return journal.records == [] and kept == kept_before


def _kept(directory):
    return (directory / BLOCKS_FILE).read_bytes() if (directory / BLOCKS_FILE).exists() else None


# ---------------------------------------------------------------------------
# Without its journal, a validator signs nothing
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("how", HOW)
def test_a_validator_without_its_journal_whose_database_went_back_signs_no_other_block(tmp_path, caplog, how):
    """The scenario of the review. The validator had finalised four levels.
    Its journal no longer says so, and its database is the one of level 1.
    The blocks it had finalised at the levels 2 and 3 come back from
    elsewhere, as a peer would send them: it takes them, and builds no
    block of its own, at the level in progress or above it."""
    directory, key, copies, blocks = _first_life(tmp_path, 4)
    _loses_its_journal(directory, how)
    _goes_back(directory, key, copies, 1)
    kept = _kept(directory)
    caplog.set_level(logging.WARNING, logger="kern.node")
    caplog.clear()                                          # what the first life said is not what this one says
    node = _started(directory, key)
    assert node.chain.height == 1

    async def during(node, started):
        await asyncio.sleep(0.4)
        assert node.chain.height == 1                       # no block at the level in progress
        await node._on_block_msg(blocks[2])
        assert node.chain.height == 2
        await asyncio.sleep(0.8)
        assert node.chain.height == 2                       # and none at the level above, where it had signed
        await node._on_block_msg(blocks[3])
        await asyncio.sleep(0.4)

    _run(node, during)
    assert node.chain.height == 3
    assert [node.chain.blocks[level].hash_hex() for level in (2, 3)] == [_hash(blocks[2]), _hash(blocks[3])]
    # Looked at after the blocks: on the code of before, this test fails above, on the block built at level 3.
    assert node.bft.signing_withheld is True
    assert _signed_nothing(directory, kept)
    told = _said(caplog, WAITS)
    assert len(told) == 1 and str(directory) in told[0]
    if how == "lost":
        assert told == [MISSING.format(directory, 1)]
    elif how == "empty":
        assert told == [NO_RECORD.format(directory, 1)]
    else:
        assert told[0].startswith(UNREADABLE) and told[0].endswith(". " + WAITS)
        aside = [path for path in directory.iterdir() if path.name.startswith(JOURNAL_FILE + ".unreadable-")]
        assert len(aside) == 1 and aside[0].read_bytes() == b"{not a record\n" and aside[0].name in told[0]
    # The node said it once, at start: its engine refuses without a word, and nothing is built to be refused.
    assert not _warnings(caplog, REFUSED)
    assert not [record for record in caplog.records if record.name == "kern.bft" and record.levelno >= logging.WARNING]


@pytest.mark.parametrize("how", HOW)
def test_a_validator_without_its_journal_waits_where_its_database_did_not_go_back_either(tmp_path, caplog, how):
    """A node cannot tell a database that went back from one that did not:
    it is the journal that would have said it."""
    directory, key, _, _ = _first_life(tmp_path, 3)
    _loses_its_journal(directory, how)
    kept = _kept(directory)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key)
    assert node.chain.height == 3 and node.bft.signing_withheld is True
    assert node.bft.no_signing_through_level == -1          # no level bounds what it waits for

    async def during(node, started):
        await asyncio.sleep(0.6)

    _run(node, during)
    assert node.chain.height == 3 and _signed_nothing(directory, kept)
    told = _said(caplog, WAITS)
    assert len(told) == 1 and (how == "unreadable" or " at height 3" in told[0])
    assert not _warnings(caplog, REFUSED)


def test_a_validator_that_waits_for_its_operator_waits_again_at_each_start(tmp_path, caplog):
    directory, key, _, _ = _first_life(tmp_path, 2)
    _loses_its_journal(directory, "lost")
    caplog.set_level(logging.WARNING, logger="kern.node")
    for _ in range(3):
        node = _started(directory, key)
        try:
            assert node.bft.signing_withheld is True
        finally:
            node.storage.close()
        assert _files(directory) == [None, None]            # waiting writes nothing
    assert _said(caplog, WAITS) == [MISSING.format(directory, 2)] * 3


# ---------------------------------------------------------------------------
# Its operator says from which level it signs
# ---------------------------------------------------------------------------

def test_its_operator_says_from_which_level_it_signs_and_it_signs_from_there(tmp_path, caplog):
    """The operator of the validator of the review knows that it signed
    nothing above level 4. He starts it with `--sign-from-level 5`. The
    validator takes the blocks of the levels below as they come, signs at
    none of them, and signs from level 5 on."""
    directory, key, copies, blocks = _first_life(tmp_path, 4)
    _loses_its_journal(directory, "lost")
    _goes_back(directory, key, copies, 1)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key, word=5)
    assert node.bft.signing_withheld is False and node.bft.no_signing_through_level == 4
    # The word is in the journal before the node runs, and nothing else is.
    assert (directory / JOURNAL_FILE).read_bytes() == json.dumps(
        {"chain_id": node.chain.state.get("chain_id"), "kind": "signs_from", "level": 5, "v": 2},
        sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
    assert _said(caplog, SAID.format(5)) == [SAID.format(5)]
    assert _said(caplog, "not signing until level") == [FROM.format(5, 1, 4)]
    assert not _said(caplog, WAITS)

    async def during(node, started):
        for level in (2, 3, 4):
            await asyncio.sleep(0.3)
            assert node.chain.height == level - 1           # it builds no block below the level its operator said
            await node._on_block_msg(blocks[level])
        await _until(lambda: node.chain.height >= 6)

    _run(node, during)
    assert [node.chain.blocks[level].hash_hex() for level in (2, 3, 4)] == [_hash(blocks[level]) for level in (2, 3, 4)]
    journal = SigningJournal(str(directory / JOURNAL_FILE), node.chain.state.get("chain_id"))
    assert journal.signs_from() == 5 and journal.lowest_level() == 5
    assert not _warnings(caplog, REFUSED)


def test_a_word_for_the_level_in_progress_lets_a_validator_that_signed_nothing_there_sign_at_once(tmp_path):
    """The database did not go back, and the validator stopped right after
    its last block: its operator says the level above its head."""
    directory, key, _, blocks = _first_life(tmp_path, 3)
    _loses_its_journal(directory, "lost")
    node = _started(directory, key, word=4)
    assert node.bft.signing_withheld is False and node.bft.no_signing_through_level == -1

    async def during(node, started):
        await _until(lambda: node.chain.height >= 5)

    _run(node, during)
    assert [node.chain.blocks[level].hash_hex() for level in (1, 2, 3)] == [_hash(blocks[level]) for level in (1, 2, 3)]
    assert SigningJournal(str(directory / JOURNAL_FILE), node.chain.state.get("chain_id")).lowest_level() == 4


@pytest.mark.parametrize("word", [3, 1])
def test_a_word_that_is_not_above_the_head_of_the_node_says_nothing(tmp_path, caplog, word):
    """A level at or below the head says nothing of the levels above it,
    which are the ones at stake. A word left in the command of a node from
    an earlier start is such a word: it does not answer for a journal lost
    since."""
    directory, key, _, _ = _first_life(tmp_path, 3)
    _loses_its_journal(directory, "lost")
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key, word=word)
    try:
        assert node.bft.signing_withheld is True and node.bft.no_signing_through_level == -1
    finally:
        node.storage.close()
    assert _files(directory) == [None, None]
    assert _said(caplog, "says nothing") == [NOT_ABOVE.format(word, 3)]
    assert _said(caplog, WAITS) == [MISSING.format(directory, 3)]


def test_the_journal_keeps_the_word_for_the_starts_that_follow_and_the_word_only_raises_it(tmp_path, caplog):
    directory, key, _, _ = _first_life(tmp_path, 2)
    _loses_its_journal(directory, "lost")
    chain_id = None
    caplog.set_level(logging.WARNING, logger="kern.node")
    # (the word of this start, the level the journal says afterwards)
    for word, level in ((6, 6), (None, 6), (4, 6), (2, 6), (9, 9), (None, 9)):
        caplog.clear()
        node = _started(directory, key, word=word)
        try:
            chain_id = node.chain.state.get("chain_id")
            assert node.bft.signing_withheld is False and node.bft.no_signing_through_level == level - 1
        finally:
            node.storage.close()
        assert SigningJournal(str(directory / JOURNAL_FILE), chain_id).signs_from() == level
        assert _said(caplog, "not signing until level") == [FROM.format(level, 2, level - 1)]
        assert _said(caplog, "its operator says so") == ([SAID.format(level)] if word == level else [])
        assert _said(caplog, "says nothing") == ([NOT_ABOVE.format(2, 2)] if word == 2 else [])
        assert not _said(caplog, WAITS)
    # One line in the file for each time the word raised what the journal said.
    assert (directory / JOURNAL_FILE).read_bytes().count(b"\n") == 2


def test_the_word_raises_what_a_journal_that_holds_records_says(tmp_path, caplog):
    """A data directory that does not come from the last run of its
    validator: its database and its journal were put back together from
    an older copy. The journal is read as before, and the word of the
    operator, above the head of the network, is one more bound: the
    validator signs nothing below it."""
    directory, key, copies, blocks = _first_life(tmp_path, 4)
    _goes_back(directory, key, copies, 1)
    records = SigningJournal(str(directory / JOURNAL_FILE)).records
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key, word=6)
    assert node.bft.signing_withheld is False and node.bft.no_signing_through_level == 5

    async def during(node, started):
        for level in (2, 3, 4):
            await asyncio.sleep(0.3)
            assert node.chain.height == level - 1
            await node._on_block_msg(blocks[level])
        await asyncio.sleep(0.5)

    _run(node, during)
    assert node.chain.height == 4                           # nothing at level 5: no one else finalises it here
    journal = SigningJournal(str(directory / JOURNAL_FILE), node.chain.state.get("chain_id"))
    assert journal.signs_from() == 6 and journal.records == records and journal.lowest_level() == 1
    assert not _warnings(caplog, REFUSED)


@pytest.mark.parametrize("journal", ["lost", "held"])
def test_a_word_the_journal_cannot_hold_keeps_the_validator_from_signing(tmp_path, monkeypatch, caplog, journal):
    """The word is not written: at the next start nothing would say it.
    The validator signs nothing, whether its journal said something or
    not, and says why once."""
    directory, key, _, _ = _first_life(tmp_path, 2)
    if journal == "lost":
        _loses_its_journal(directory, "lost")
    before = _files(directory)

    def refuses(self, level):
        raise OSError(errno.ENOSPC, "No space left on device")

    monkeypatch.setattr(SigningJournal, "record_signs_from", refuses)
    caplog.set_level(logging.WARNING, logger="kern.node")
    caplog.clear()
    node = _started(directory, key, word=3)
    assert node.bft.signing_withheld is True

    async def during(node, started):
        await asyncio.sleep(0.5)

    _run(node, during)
    assert node.chain.height == 2 and _files(directory) == before
    told = _said(caplog, "cannot be written")
    assert len(told) == 1 and told[0].startswith(NOT_WRITTEN.format(directory)) and told[0].endswith("): not signing")
    assert "No space left on device" in told[0]
    assert not _said(caplog, "its operator says so") and not _said(caplog, WAITS)


def test_a_journal_that_was_moved_aside_is_said_so_when_its_operator_has_spoken_too(tmp_path, caplog):
    directory, key, _, _ = _first_life(tmp_path, 2)
    _loses_its_journal(directory, "unreadable")
    caplog.set_level(logging.WARNING, logger="kern.node")
    caplog.clear()
    node = _started(directory, key, word=3)
    assert node.bft.signing_withheld is False and node.bft.no_signing_through_level == -1

    async def during(node, started):
        await _until(lambda: node.chain.height >= 4)

    _run(node, during)
    aside = [path for path in directory.iterdir() if path.name.startswith(JOURNAL_FILE + ".unreadable-")]
    assert len(aside) == 1 and aside[0].read_bytes() == b"{not a record\n"
    told = _said(caplog, UNREADABLE)
    assert len(told) == 1 and told[0].endswith(f"moved to {aside[0]}") and not _said(caplog, WAITS)
    assert _said(caplog, "its operator says so") == [SAID.format(3)]
    assert SigningJournal(str(directory / JOURNAL_FILE), node.chain.state.get("chain_id")).lowest_level() == 3


def test_the_highest_of_what_bounds_a_validator_is_what_holds_it(tmp_path, caplog):
    """A journal that starts above its database bounds its validator, and
    so does the level its operator says: the one does not undo the other,
    in either order."""
    directory, key, _, _ = _first_life(tmp_path, 2)
    storage = Storage(str(directory))
    chain_id = load_chain(storage).state.get("chain_id")
    storage.close()
    for starts_at, word, bound in ((5, 9, 8), (9, 5, 8)):
        for name in (JOURNAL_FILE, BLOCKS_FILE):
            (directory / name).unlink(missing_ok=True)
        journal = SigningJournal(str(directory / JOURNAL_FILE), chain_id)
        _record(journal, starts_at)                         # a journal whose lowest level is above the database
        caplog.set_level(logging.WARNING, logger="kern.node")
        caplog.clear()
        node = _started(directory, key, word=word)
        try:
            assert node.bft.signing_withheld is False and node.bft.no_signing_through_level == bound
        finally:
            node.storage.close()
        assert len(_said(caplog, "behind its journal")) == 1
        assert _said(caplog, "not signing until level") == [FROM.format(word, 2, word - 1)]


# ---------------------------------------------------------------------------
# What does not change
# ---------------------------------------------------------------------------

def test_at_genesis_too_a_validator_without_a_journal_waits_for_its_operator(tmp_path, caplog):
    """It was taken there for a new one, and signed (review of 6f4fc9d):
    this test said so. A new database does not say that a key is new."""
    directory, _, key = _initialised(tmp_path, word=None)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key)
    assert node.chain.height == 0 and node.bft.no_signing_through_level == -1

    async def during(node, started):
        await asyncio.sleep(0.5)

    _run(node, during)
    assert node.chain.height == 0 and node.bft.signing_withheld is True
    assert _files(directory) == [None, None]                # a start that waits writes nothing there
    assert _said(caplog, WAITS) == [MISSING.format(directory, 0)]


def test_at_genesis_too_the_word_of_its_operator_is_what_the_journal_says(tmp_path, caplog):
    directory, _, key = _initialised(tmp_path)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key, word=3)
    assert node.bft.signing_withheld is False and node.bft.no_signing_through_level == 2

    async def during(node, started):
        await asyncio.sleep(0.5)

    _run(node, during)
    assert node.chain.height == 0
    journal = SigningJournal(str(directory / JOURNAL_FILE), node.chain.state.get("chain_id"))
    assert journal.signs_from() == 3 and journal.records == []
    assert _said(caplog, "not signing until level") == [FROM.format(3, 0, 2)]


@pytest.mark.parametrize("word, withheld, bound", [(None, True, -1), (1, False, -1), (4, False, 3)])
def test_at_genesis_a_journal_that_cannot_be_read_waits_for_its_operator_as_above_genesis(tmp_path, word, withheld,
                                                                                         bound):
    """It was held below level 2 for one start, in memory, and no word was
    waited for: the next start took its validator for a new one (review of
    6f4fc9d)."""
    directory, _, key = _initialised(tmp_path)
    (directory / JOURNAL_FILE).write_bytes(b"{not a record\n")
    node = _started(directory, key, word=word)
    try:
        assert (node.bft.signing_withheld, node.bft.no_signing_through_level) == (withheld, bound)
    finally:
        node.storage.close()


def test_control_a_validator_whose_journal_holds_what_it_signed_needs_no_word(tmp_path, caplog):
    directory, key, _, blocks = _first_life(tmp_path, 3)
    caplog.set_level(logging.WARNING, logger="kern.node")
    node = _started(directory, key)
    assert node.bft.no_signing_through_level == -1

    async def during(node, started):
        await _until(lambda: node.chain.height >= 5)

    _run(node, during)
    assert [node.chain.blocks[level].hash_hex() for level in (1, 2, 3)] == [_hash(blocks[level]) for level in (1, 2, 3)]
    assert (directory / JOURNAL_FILE).read_bytes().count(b"signs_from") == 1       # the word `init` wrote, no other
    assert not _said(caplog, WAITS) and not _said(caplog, "signs from level")


# ---------------------------------------------------------------------------
# The engine
# ---------------------------------------------------------------------------

def test_an_engine_that_waits_for_its_operator_signs_nothing_at_any_level_and_records_nothing(tmp_path, caplog):
    keys = _some_keys(1)
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE))
    engine = _an_engine(keys, journal=journal)
    engine.signing_withheld = True
    caplog.set_level(logging.DEBUG)
    for level in (1, 2, 50):
        assert engine.make_proposal(level, 0, A, -1) is None
        assert engine.on_proposal(level, 0, A) == []
        assert not engine.adopt_self_commit(_a_vote(keys[0], MsgKind.ENDORSE, A, level=level))
        assert engine.level_state(level).locked_hash is None
    assert journal.records == [] and _files(tmp_path) == [None, None]
    assert not [record for record in caplog.records if record.name == "kern.bft"]       # said once, by the node
    engine.signing_withheld = False
    proposal = engine.make_proposal(1, 0, A, -1)
    assert proposal is not None and proposal.verify_signature()
    assert engine.adopt_self_commit(_a_vote(keys[0], MsgKind.ENDORSE, A))
    assert [record["kind"] for record in journal.records] == ["propose", "endorse"]


def test_an_engine_waits_for_no_one_unless_its_node_says_so(tmp_path):
    engine = _an_engine(_some_keys(4))
    assert engine.signing_withheld is False and engine.signing_stopped is False
    assert [message.kind for message in engine.on_proposal(1, 0, A)] == [MsgKind.PREENDORSE]


# ---------------------------------------------------------------------------
# The journal
# ---------------------------------------------------------------------------

def _line(level, chain_id="devnet", **more):
    record = {"v": 2, "chain_id": chain_id, "kind": "signs_from", "level": level, **more}
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"


def test_the_journal_holds_the_level_its_validator_signs_from(tmp_path):
    path = tmp_path / JOURNAL_FILE
    journal = SigningJournal(str(path), "devnet")
    assert journal.signs_from() is None and not path.exists()
    journal.record_signs_from(5)
    assert journal.signs_from() == 5 and path.read_bytes() == _line(5)
    for again in (journal, SigningJournal(str(path), "devnet")):
        assert again.signs_from() == 5
        # It is not a record of something signed: what reads those does not see it.
        assert again.records == [] and again.lowest_level() is None
        assert again.restore(5) == LockRecord() and not again.conflicts("endorse", 5, 0, A)
    _record(journal, 5)
    again = SigningJournal(str(path), "devnet")
    assert again.signs_from() == 5 and [record["level"] for record in again.records] == [5]


def test_the_level_a_journal_says_only_goes_up(tmp_path):
    path = tmp_path / JOURNAL_FILE
    journal = SigningJournal(str(path), "devnet")
    journal.record_signs_from(5)
    for lower in (5, 4, 1):
        journal.record_signs_from(lower)
    assert journal.signs_from() == 5 and path.read_bytes() == _line(5)
    journal.record_signs_from(8)
    assert journal.signs_from() == 8 and path.read_bytes() == _line(5) + _line(8)
    assert SigningJournal(str(path), "devnet").signs_from() == 8
    # Whatever the order of the lines of the file, the highest one is what the journal says.
    path.write_bytes(_line(8) + _line(5))
    assert SigningJournal(str(path), "devnet").signs_from() == 8


@pytest.mark.parametrize("level", [0, -1, True, "5", 5.0, None])
def test_the_journal_writes_no_level_that_is_not_one(tmp_path, level):
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), "devnet")
    with pytest.raises(ValueError):
        journal.record_signs_from(level)
    assert journal.signs_from() is None and not (tmp_path / JOURNAL_FILE).exists()


def test_the_line_stays_through_a_compaction_and_through_a_record_cut_by_a_crash(tmp_path):
    path = tmp_path / JOURNAL_FILE
    journal = SigningJournal(str(path), "devnet")
    for level in (1, 2, 3):
        _record(journal, level)
        journal.record_block(level, A, {"level": level})
    journal.record_signs_from(3)
    for level in (4, 5, 6):
        _record(journal, level)
        journal.record_block(level, A, {"level": level})
    journal.compact(6)                                      # what lies below level 5 goes: both files are written again
    assert journal.signs_from() == 3 and [record["level"] for record in journal.records] == [5, 6]
    assert [record["level"] for record in journal.block_records] == [5, 6]
    assert b"signs_from" not in (tmp_path / BLOCKS_FILE).read_bytes()   # the line is one of the journal alone
    assert path.read_bytes().startswith(_line(3)) and path.read_bytes().count(b"signs_from") == 1
    again = SigningJournal(str(path), "devnet")
    assert again.signs_from() == 3 and [record["level"] for record in again.records] == [5, 6]
    again.record_signs_from(9)
    with open(path, "ab") as file:
        file.write(b'{"v": 2, "chain_id": "devnet", "kind": "endorse", "le')      # a write cut by a crash
    last = SigningJournal(str(path), "devnet")              # the cut record is removed: the file is written again
    assert last.signs_from() == 9 and [record["level"] for record in last.records] == [5, 6]
    assert path.read_bytes().startswith(_line(9)) and path.read_bytes().count(b"signs_from") == 1
    assert path.read_bytes().endswith(b"\n")
    # A journal that holds the line and no record keeps it through a compaction as well.
    alone = SigningJournal(str(tmp_path / "alone.jsonl"), "devnet")
    alone.record_signs_from(4)
    alone.compact(100)
    assert alone.signs_from() == 4 and (tmp_path / "alone.jsonl").read_bytes() == _line(4)


def test_the_line_is_synced_to_disk_with_the_name_of_its_file(tmp_path, monkeypatch):
    seen = _synced(monkeypatch, tmp_path)
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), "devnet")
    journal.record_signs_from(5)                            # the file is born with this line
    assert _taken(seen) == _expected("file", "directory")
    journal.record_signs_from(7)
    assert _taken(seen) == ["file"]
    journal.record_signs_from(6)                            # nothing to write
    assert _taken(seen) == []
    again = SigningJournal(str(tmp_path / JOURNAL_FILE), "devnet")
    again.record_signs_from(9)                              # after a start, the name is made sure of again
    assert _taken(seen) == _expected("file", "directory")
    # A file born with the line, after the names were made sure of: the directory is synced again.
    other = tmp_path / "other"
    other.mkdir()
    seen = _synced(monkeypatch, other)
    late = SigningJournal(str(other / JOURNAL_FILE), "devnet")
    late.record_block(1, A, {"level": 1})                   # the file of the kept blocks is born first
    assert _taken(seen) == _expected("file", "directory")
    late.record_signs_from(2)
    assert _taken(seen) == _expected("file", "directory")


def test_a_line_whose_file_could_not_be_made_sure_of_is_not_what_the_journal_says(tmp_path, monkeypatch):
    answers = [OSError(errno.EIO, "Input/output error")]
    calls = _stands_in(monkeypatch, answers)
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), "devnet")
    with pytest.raises(OSError):
        journal.record_signs_from(5)
    assert journal.signs_from() is None and len(calls) == 1
    answers[0] = True
    journal.record_signs_from(5)
    assert journal.signs_from() == 5 and len(calls) == 2
    assert SigningJournal(str(tmp_path / JOURNAL_FILE), "devnet").signs_from() == 5


def test_a_file_born_with_the_line_has_its_name_made_sure_of_on_any_system(tmp_path, monkeypatch):
    """What syncs a directory is asked each time a file of the journal is
    born, and the file of the journal can be born with this line, after
    the file of the kept blocks. A stand-in is in its place: the test says
    the same where a directory cannot be opened."""
    calls = _stands_in(monkeypatch, [True])
    journal = SigningJournal(str(tmp_path / JOURNAL_FILE), "devnet")
    journal.record_block(1, A, {"level": 1})                # the file of the kept blocks is born first
    assert len(calls) == 1 and not (tmp_path / JOURNAL_FILE).exists()
    journal.record_signs_from(2)                            # the file of the journal is born with the line
    assert len(calls) == 2 and journal.signs_from() == 2
    journal.record_signs_from(3)                            # its name is sure: the file alone is synced
    assert len(calls) == 2 and journal.signs_from() == 3


@pytest.mark.parametrize("line", [
    _line(0), _line(-3), _line(True), _line("5"), _line(5.5), _line(None),
    _line(5, round=0), _line(5, block_hash=A),                              # a member it does not have
    _line(5, chain_id="another-chain"),
    _line(5).replace(b'"v":2', b'"v":1'), _line(5).replace(b',"v":2', b""),  # the format of another node
    _line(5).replace(b',"level":5', b""),
], ids=["level 0", "a level below 0", "a boolean", "a text", "a fraction", "no value", "a round", "a block hash",
        "another chain", "another format", "no format", "no level"])
def test_a_line_the_journal_would_not_write_makes_it_unreadable(tmp_path, line):
    (tmp_path / JOURNAL_FILE).write_bytes(_line(4) + line)
    with pytest.raises(JournalError):
        SigningJournal(str(tmp_path / JOURNAL_FILE), "devnet")


def test_a_journal_reads_the_lines_it_wrote(tmp_path):
    (tmp_path / JOURNAL_FILE).write_bytes(_line(4) + _line(5))
    assert SigningJournal(str(tmp_path / JOURNAL_FILE), "devnet").signs_from() == 5


# ---------------------------------------------------------------------------
# The command
# ---------------------------------------------------------------------------

def test_the_command_takes_a_level_from_one_on(capsys):
    parser = build_parser()
    assert parser.parse_args(["start", "--data-dir", "d"]).sign_from_level is None
    assert parser.parse_args(["start", "--data-dir", "d", "--sign-from-level", "7"]).sign_from_level == 7
    for value in ("0", "-2", "1.5", "seven", ""):
        with pytest.raises(SystemExit) as refused:
            parser.parse_args(["start", "--data-dir", "d", f"--sign-from-level={value}"])
        assert refused.value.code == 2
        assert "--sign-from-level" in capsys.readouterr().err


def test_the_word_needs_the_key_of_a_validator(tmp_path, capsys, monkeypatch):
    """A node without a key signs nothing: a level given to it is a
    mistake in its command, said before the node is built."""
    node, _, _ = _initialised(tmp_path)
    before = sorted(path.name for path in node.iterdir())
    _no_node(monkeypatch)
    capsys.readouterr()
    assert _start(node, word=5) == 1
    said = capsys.readouterr()
    _one_line(said, NEEDS_A_KEY)
    assert said.err == f"error: {NEEDS_A_KEY}\n"
    assert sorted(path.name for path in node.iterdir() if "sqlite-" not in path.name) == before


def test_start_gives_the_word_to_the_validator_it_runs(tmp_path, monkeypatch):
    node, _, key = _initialised(tmp_path)
    built = []

    class Runs:
        failure = None

        def __init__(self, **arguments):
            built.append(arguments)

        def _halt(self):
            pass

        async def start(self):
            built[-1]["storage"].close()

    monkeypatch.setattr(kern.node, "Node", Runs)
    assert _start(node, key, word=12) == 0
    assert _start(node, key) == 0
    assert [arguments["baker"].sign_from_level for arguments in built] == [12, None]


# ---------------------------------------------------------------------------
# The pages
# ---------------------------------------------------------------------------

def _text(page):
    return " ".join((ROOT / page).read_text(encoding="utf-8").split())


@pytest.mark.parametrize("page, sentence", [
    ("docs/consensus-wire.md",
     "A journal that does not say what its validator signed does not let it sign, at genesis as above it: a "
     "missing journal, one that holds nothing, and one that was moved aside because it could not be read."),
    ("docs/consensus-wire.md",
     "The validator then signs nothing at any level, builds no block, and follows the chain, until its operator "
     "says from which level it signs: `--sign-from-level`, at a start."),
    ("docs/consensus-wire.md",
     "That level is written in the journal, in a line of its own, `{\"v\", \"chain_id\", \"kind\": "
     "\"signs_from\", \"level\"}`, synced like a record: the validator does not sign below it."),
    ("docs/consensus-wire.md",
     "It counts when it is above the head of the node, and it only raises what the journal says."),
    ("docs/consensus-locking.md",
     "A validator whose journal is missing, holds nothing or is unreadable does not sign, at genesis as above it, "
     "until its operator says from which level it signs (the operator documentation says how)."),
    ("docs/consensus-locking.md",
     "Since the review of 690f7b5, a validator without its journal no longer signs again by itself."),
    ("docs/consensus-locking.md",
     "A fresh validator joining a running chain has no journal: its operator gives it the level it signs from, "
     "with `--sign-from-level`."),
    ("docs/setup-validator.md",
     "Without a journal that says what it signed, a validator signs nothing, at genesis as above it: it follows "
     "the chain and waits for you."),
    ("docs/setup-validator.md",
     "`--sign-from-level` is your word that this validator signed nothing at that level or above it."),
    ("docs/setup-validator.md",
     "A data directory that does not come from the last stop of its validator, because a backup was put back, "
     "because the directory was made again or because the journal was lost, is started with `--sign-from-level` "
     "and a level above the head of the network"),
    ("docs/setup-validator.md",
     "Read the level of the head from another node that follows the network, or from an explorer, and start the "
     "validator once with that level plus two"),
    ("docs/setup-validator.md",
     "The validator catches up without signing below that level, and signs from it on."),
    ("docs/setup-validator.md", "A higher level is safe too: the validator only waits longer."),
    ("docs/setup-validator.md",
     "A validator alone on its chain, as on a test chain of one validator, has no one to do that, and a level "
     "above the next one would make it wait for good: give it the level above the head of the network."),
    ("docs/setup-validator.md",
     "For a key that has signed nothing, the level above the head of the network is enough."),
    ("docs/go-port-breakpoints.md",
     "unreadable, missing or without a record, at any height, withholds every signature until the operator gives "
     "the level to sign from (`--sign-from-level` at `start`, or at `init` for the validators of a new chain, "
     "where a data directory that holds a journal file is refused the option), which the journal then holds in a "
     "`signs_from` line"),
    ("docs/figures/signing-journal.svg",
     "A validator without a journal that says what it signed signs nothing, at genesis as above it, until its "
     "operator says from which level it signs: it fails closed."),
    ("docs/figures/signing-journal.svg", ">its operator says from which level it signs</text>"),
])
def test_the_pages_say_what_a_validator_does_without_its_journal(page, sentence):
    assert sentence in _text(page)


@pytest.mark.parametrize("page, sentence", [
    ("docs/consensus-wire.md", "resumes once that level is finalized by others"),
    ("docs/consensus-locking.md", "A fresh validator joining a running chain therefore waits one level."),
    ("docs/setup-validator.md", "expect to miss one block, not to be slashed"),
    ("docs/setup-validator.md", "restore it together with the rest of the data directory"),
    ("docs/setup-validator.md", "expect the node to sit out the level it was working on"),
    ("docs/go-port-breakpoints.md", "suspends signing for the level in progress"),
    ("docs/figures/signing-journal.svg", "the validator does not sign at the level in progress"),
    ("docs/figures/signing-journal.svg", "resumes once others have finalized it"),
])
def test_the_pages_no_longer_say_that_it_signs_again_by_itself(page, sentence):
    assert sentence not in _text(page)
