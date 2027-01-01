# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""
kern.continuity
---------------

What a network keeps through an emergency and after it (docs/api-stability.md,
sections 9.12, 9.14 and 9.34): the history of its regimes, the status of
the signature schemes, and the closed table of the passages from one regime
to another.

A regime is `normal`, `emergency` or `exit`. A state holds its history, one
entry for each passage, which only grows; and the status of each scheme: one
that signs, one that signs in an emergency only, or one that an emergency
has retired, which signs nothing from the level of its retirement on.

    first_regimes(), first_schemes()     what a genesis holds of them
    regime_at(state, level)              the regime of a level
    departures(state)                    the levels at which an emergency started
    in_emergency(state)                  whether a first emergency block of the last crisis is final
    departed_schemes(schemes, level)     the status of the schemes once an emergency has started
    scheme_status(state, scheme, level)  the status of a scheme at a level
    retired_at(state, scheme)            the level of the retirement of a scheme
    authorized_by(entries, position)     the scheme of every day that authorized an entry of the key registry
    signs(state, holder, scheme, level)  whether a signature of a scheme counts for an address at a level
    PASSAGES                             the closed table of the passages, in data
    admissible(state, asked)             the line of that table that admits a passage, or the rule that refuses it
    EXIT_RULES, exit_fingerprint(network_id)   the rules of the exit that this client plays: their number, their print
    LIMITS, RULES                        the bound of the history, the names of the rules of the table

It imports kern.keys and kern.schemas; kern.emergency, kern.state and
kern.transition import it. It changes no state. No node of this version
conducts an emergency: the history of its network has one regime, the
normal one of its genesis.
"""

from __future__ import annotations

from typing import Any, Mapping, NamedTuple, Optional, Sequence

from . import keys
from .schemas import HASH, LEVEL, choice, integer, obj

# ---------------------------------------------------------------------------
# Section 9.12: the history of the regimes, and the status of the schemes
# ---------------------------------------------------------------------------

NORMAL, EMERGENCY, EXIT = REGIMES = ("normal", "emergency", "exit")
ACTIVE, EMERGENCY_ONLY, RETIRED = STATUSES = ("active", "emergency_only", "retired")

# One entry for the genesis, and three for each of the 1,024 crises that a history can hold: an emergency, its
# exit, and the normal regime after it.
LIMITS = {"regimes": 3_073}

ANY_CRISIS = integer(0, 2**32 - 1)           # the number of the last crisis that has started: 0 before the first

REGIME = obj("regime", [
    ("regime", choice(*REGIMES), True),
    ("level", LEVEL, True),                  # the level from which it holds
    ("crisis", ANY_CRISIS, True),
    ("first_block", HASH, False),            # the hash of the first emergency block, for an emergency
])

SCHEME = obj("scheme", [
    ("scheme", integer(1, 255), True),
    ("status", choice(*STATUSES), True),
    ("retired_at", LEVEL, False),            # the level of its retirement, for a retired one
])


def first_regimes() -> list[dict]:
    """The history a genesis holds: the normal regime, from level 0,
    before any crisis."""
    return [{"regime": NORMAL, "level": 0, "crisis": 0}]


def first_schemes() -> list[dict]:
    """The status of the schemes in a genesis: the scheme of every day
    signs, those built on hash functions alone sign in an emergency
    only."""
    return [{"scheme": scheme.number, "status": ACTIVE if scheme.family == keys.EVERYDAY else EMERGENCY_ONLY}
            for scheme in keys.SCHEMES.values()]


def regime_at(state: Mapping[str, Any], level: int) -> str:
    """The regime of a level: that of the last entry of the history that
    starts at that level or before."""
    return next(entry["regime"] for entry in reversed(state["regimes"]) if entry["level"] <= level)


def departures(state: Mapping[str, Any]) -> list[int]:
    """The level of the first emergency block of each crisis, the level
    after its parent: where the history starts an emergency."""
    return [entry["level"] for entry in state["regimes"] if entry["regime"] == EMERGENCY]


def in_emergency(state: Mapping[str, Any]) -> bool:
    """Whether a first emergency block of the last crisis is final: the
    last regime is an emergency, or the exit from one."""
    return state["regimes"][-1]["regime"] != NORMAL


def departed_schemes(schemes: Sequence[Mapping[str, Any]], level: int) -> list[dict]:
    """The status of the schemes once an emergency has started at a level:
    a scheme of every day that signed is retired there, and those built on
    hash functions alone sign."""
    return [{"scheme": entry["scheme"], "status": ACTIVE} if keys.SCHEMES[entry["scheme"]].family == keys.HASH
            else {"scheme": entry["scheme"], "status": RETIRED, "retired_at": level} if entry["status"] == ACTIVE
            else dict(entry) for entry in schemes]


def scheme_status(state: Mapping[str, Any], scheme: int, level: int) -> Optional[str]:
    """The status of a scheme at a level, or None for one the state does
    not name. A scheme that the state holds as retired was active below
    the level of its retirement, and signs nothing from that level on; a
    scheme built on hash functions alone signs from the first departure of
    the history on."""
    held = next((entry for entry in state["schemes"] if entry["scheme"] == scheme), None)
    if held is None:
        return None
    if held["status"] == RETIRED:
        return RETIRED if level >= held["retired_at"] else ACTIVE
    if keys.SCHEMES[scheme].family == keys.HASH:
        return ACTIVE if any(departure <= level for departure in departures(state)) else EMERGENCY_ONLY
    return ACTIVE


def retired_at(state: Mapping[str, Any], scheme: int) -> Optional[int]:
    """The level from which a scheme signs nothing, or None for one that
    the state does not hold as retired."""
    return next((entry["retired_at"] for entry in state["schemes"]
                 if entry["scheme"] == scheme and entry["status"] == RETIRED), None)


def authorized_by(entries: Sequence[Mapping[str, Any]], position: int) -> Optional[int]:
    """For an entry of the key registry of an address, the scheme of every
    day whose key authorized the rotation that recorded it, that of the
    entry before it; or None: for a first entry, which replaces nothing,
    for one without a backup key, which a backup key opened, and for one
    that a key built on hash functions alone authorized. A backup key
    waits when a scheme is given here, and only then (section 9.14)."""
    if position == 0 or "backup_key" not in entries[position]:
        return None
    scheme = keys.scheme_of_key(entries[position - 1]["public_key"])
    return scheme.number if scheme.family == keys.EVERYDAY else None


def signs(state: Mapping[str, Any], holder: str, scheme: int, level: int) -> bool:
    """Whether a signature of a scheme counts for an address at a level:
    the scheme is active at that level, and it is the one of the address.
    Once an emergency has started, a validator signs with a key of scheme
    3 and any other address with one of scheme 2."""
    if scheme_status(state, scheme, level) != ACTIVE:
        return False
    if keys.SCHEMES[scheme].family == keys.EVERYDAY:
        return True
    validates = any(entry["address"] == holder for entry in state["validators"])
    return scheme == (3 if validates else 2)


# ---------------------------------------------------------------------------
# Section 9.37: the rules of the exit, which a vote for the exit names
# ---------------------------------------------------------------------------

EXIT_RULES = 1                               # the number of the rules of the exit that this client plays


def exit_fingerprint(network_id: bytes) -> str:
    """The fingerprint of the rules of the exit on a network, 96
    characters: a root of section 4.4 of the note. This function waits for
    the texts it is the root of, which are not fixed yet: it supposes that
    there is none, and gives the root of a tree without a leaf."""
    return keys.merkle_root(network_id, []).hex()


# ---------------------------------------------------------------------------
# Section 9.34: the closed table of the passages
# ---------------------------------------------------------------------------

class Passage(NamedTuple):
    """One line of the table: its name, the regime it leaves and the one
    it leads to, whether it comes after a crisis, before any, or either
    way (None), the object that authorizes it, or None for a line that is
    reserved, and the family of the schemes it retires, or None."""

    name: str
    source: str
    target: str
    after_a_crisis: Optional[bool]
    authority: Optional[str]
    retires: Optional[str]

    @property
    def reserved(self) -> bool:
        """Whether the line waits for a scheme of a version to come: no
        object authorizes it yet."""
        return self.authority is None


# The table is closed: a passage that is no line of it is refused, and a line changes with a version of the clients
# alone, never by a vote. Two lines are reserved for a scheme to come: the normal regime that a new scheme opens
# after an exit, and the replacement of a scheme outside an emergency.
PASSAGES: tuple[Passage, ...] = (
    Passage("departure", NORMAL, EMERGENCY, False, "final_first_block", keys.EVERYDAY),
    Passage("exit", EMERGENCY, EXIT, None, "exit_votes", None),
    Passage("renewal", EXIT, NORMAL, None, None, None),
    Passage("replacement", NORMAL, NORMAL, None, None, keys.EVERYDAY),
    Passage("later_departure", NORMAL, EMERGENCY, True, "final_first_block", keys.EVERYDAY),
)

# What `admissible` refuses a passage with, in the order it looks.
RULES = ("retired_scheme", "not_in_the_table", "reserved", "history_full")

# What is no passage, and what the table says of it all the same.
NO_PASSAGE: Mapping[str, str] = {
    "withdrawal": "The withdrawal of a declaration leads from no regime to another: it is refused once a first "
                  "emergency block of the crisis is final (`in_emergency`, section 9.31).",
    "quorum": "No passage gives back the quorum once the validators that have not declared weigh more than a third: "
              "no line changes who the validators are, or what one of them weighs.",
}


def admissible(state: Mapping[str, Any], asked: Mapping[str, Any]) -> tuple[Optional[Passage], Optional[str]]:
    """Whether the table leads from the regime of a state to the one that
    is asked (section 9.34): the line that does, or the first rule the
    passage breaks. `asked` gives the `regime` the passage leads to and
    the `authority` it is asked under, the kind of the object that
    authorizes it, and, when it names them, the numbers of the schemes it
    `activates` and `retires`.

    - `retired_scheme`: it makes no scheme sign again that the state holds
      as retired.
    - `not_in_the_table`: a line leads from the last regime of the history
      to the one asked, under that authority, and retires every scheme it
      is asked to retire: one of every day, on a line that retires those.
    - `reserved`: that line is not reserved.
    - `history_full`: the history has room for one regime more.

    This is one guard of a passage, and it changes nothing: whether the
    object that authorizes it is valid, and what the passage does to the
    state, are said elsewhere."""
    retired = {entry["scheme"] for entry in state["schemes"] if entry["status"] == RETIRED}
    if retired & set(asked.get("activates", ())):
        return None, "retired_scheme"
    last = state["regimes"][-1]
    for line in PASSAGES:
        if ((line.source, line.target, line.authority) == (last["regime"], asked["regime"], asked["authority"])
                and line.after_a_crisis in (None, last["crisis"] > 0)
                and all(scheme in keys.SCHEMES and keys.SCHEMES[scheme].family == line.retires
                        for scheme in asked.get("retires", ()))):
            if line.reserved:
                return None, "reserved"
            if len(state["regimes"]) >= LIMITS["regimes"]:
                return None, "history_full"
            return line, None
    return None, "not_in_the_table"
