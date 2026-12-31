# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""What outlives an emergency as executable text, for the vectors of the profile.

Not a test file and not the node. docs/api-stability.md, section 9, says
what a network keeps through an emergency and after it, and the note of
the profile gives the keys and the contexts it signs with. This file
builds, from that text and without reading kern, the member `exit` of
tests/vectors/kern/profile.json, which tests/profile_reference.py writes:

- signatures of a backup key and of the emergency keys in the contexts
  that the member `emergency` holds no signature of, each valid for its
  purpose alone;
- signatures made in a context that is not one of their key, by the
  mechanism under the profile, which the profile refuses;
- the address of a first pair of keys of scheme 2;
- which key signs for an address at a level, on a registry, a history of
  the regimes and a record of an emergency;
- which backup key an address has at a level, through two crises.

It is written with the standard library, the functions of
tests/profile_reference.py and of tests/emergency_reference.py, and, for
FIPS 205, the module kern/slhdsa.py they use: every signature is made in
the deterministic variant of the standard, so that the file is rebuilt to
the byte. kern and the Go program must reach every value it holds.
"""

from __future__ import annotations

import emergency_reference as er
import profile_reference as ref

NETWORK = er.NETWORK
SEED = er.SEED                                           # the seed of the first derivation of the profile
MESSAGE = b'{"kind":"example","text":"a statement of an exit"}'

# The scheme number of each kind of key in the derivation, and the prefixes of its key and of its signatures.
KINDS = {"backup": (1, "kbk1.", "ksig2."), "account": (2, "kpk2.", "ksig2."), "validator": (3, "kpk3.", "ksig3.")}

FIRST_PAIR = (ref.pattern(13, 7, 48), ref.pattern(11, 5, 48))


def _signature(kind: str, purpose: str) -> dict:
    scheme, key, signature = KINDS[kind]
    return {"key": kind, "public_key": er.text(key, er.public_key(SEED, scheme)), "purpose": purpose,
            "signature": er.text(signature, er.sign(SEED, scheme, MESSAGE, purpose))}


# ---------------------------------------------------------------------------
# Which key signs (section 9.14)
# ---------------------------------------------------------------------------

WAIT = 4                                                 # the wait of a backup key in the vectors of this file
DEPARTURE, LEAVING, RETURN, SECOND = 21, 30, 40, 50      # the levels of the passages of the longest history here
HISTORY = [{"regime": "normal", "level": 0, "crisis": 0},
           {"regime": "emergency", "level": DEPARTURE, "crisis": 1,
            "first_block": er.digest("kern tests: first block")},
           {"regime": "exit", "level": LEAVING, "crisis": 1}, {"regime": "normal", "level": RETURN, "crisis": 1},
           {"regime": "emergency", "level": SECOND, "crisis": 2, "first_block": er.digest("kern tests: second")}]


def schemes_of(regimes: list) -> list:
    """The status of the schemes under a history (section 9.12)."""
    started = [entry["level"] for entry in regimes if entry["regime"] == "emergency"]
    if not started:
        return [{"scheme": 1, "status": "active"}] + [{"scheme": n, "status": "emergency_only"} for n in (2, 3)]
    return [{"scheme": 1, "status": "retired", "retired_at": started[0]}] + [
        {"scheme": n, "status": "active"} for n in (2, 3)]


def signing_scheme(state: dict, holder: str, level: int, authorizes_at: int, lifted: bool = False) -> str | None:
    """The prefix of the key that signs for an address at a level, or
    nothing: the last key of its registry that has started, when its scheme
    counts at that level and at the level of the block that reads the
    signature, and when it is no hybrid key of a validator that has
    declared, unless the signature is for the block of its withdrawal, and
    no emergency key of one that a pair has silenced in the crisis."""
    started = [entry for entry in state["keys"].get(holder, ()) if entry["from"] <= level]
    if not started:
        return None
    prefix = started[-1]["public_key"][:5]
    departures = [entry["level"] for entry in state["regimes"] if entry["regime"] == "emergency"]
    validates = holder in [entry["address"] for entry in state["validators"]]
    record = state["emergency"]
    for at in (level, authorizes_at):
        broken = any(departure <= at for departure in departures)
        if prefix != (("kpk3." if validates else "kpk2.") if broken else "kpk1."):
            return None
    if prefix != "kpk1." and {"validator": holder, "crisis": record["crisis"]} in record["silenced"]:
        return None
    if prefix == "kpk1." and not lifted:
        for entry in record["declarations"].get(holder, ()):
            if entry["declaration"]["crisis"] != record["crisis"]:
                continue
            named = (entry["declaration"]["crisis"], entry["declaration"]["sequence"])
            over = [withdrawal["level"] for withdrawal in record["withdrawals"].get(holder, ())
                    if (withdrawal["crisis"], withdrawal["sequence"]) == named]
            if entry["level"] < level and not any(withdrawn < level for withdrawn in over):
                return None
    return prefix


def _signing() -> dict:
    world = er.World()
    validator, account = world.address[0], ref.account_address(NETWORK, ref._composite_keys(SEED, NETWORK)[2],
                                                               er.public_key(SEED, 1))
    new = ref.account_address(NETWORK, *FIRST_PAIR, 2)
    hybrid, backup = ref.key_text(world.hybrid[0]), ref.backup_key_text(world.backup[0])
    state = {
        "validators": [{"address": validator, "stake": 1_000_000}],
        "keys": {
            validator: [{"from": 0, "public_key": hybrid, "backup_key": backup},
                        {"from": DEPARTURE, "public_key": er.text("kpk3.", er.public_key(er.backup_seed(0), 3))}],
            account: [{"from": 5, "public_key": ref.key_text(ref._composite_keys(SEED, NETWORK)[2]),
                       "backup_key": ref.backup_key_text(er.public_key(SEED, 1))},
                      {"from": 24, "public_key": er.text("kpk2.", er.public_key(SEED, 2))}],
            new: [{"from": 33, "public_key": er.text("kpk2.", FIRST_PAIR[0]),
                   "backup_key": ref.backup_key_text(FIRST_PAIR[1])}]},
        "emergency": er.record(),
    }
    declared = er.record(
        declarations={validator: [{"level": 12, "backup_key": backup, "declaration": {
            name: item for name, item in world.declaration(0).items() if name != "signature"}}]},
        withdrawals={validator: [{"level": 15, "crisis": 1, "sequence": 0, "backup_key": backup,
                                  "emergency_key": er.text("kpk3.", er.public_key(er.backup_seed(0), 3)),
                                  "new_backup_key": ref.backup_key_text(world.backup[1])}]},
        backup_keys={validator: [er.line(12, backup, "signed"),
                                 er.line(15, ref.backup_key_text(world.backup[1]), "named")]})
    calm, broken = HISTORY[:1], HISTORY[:2]
    cases = []

    def case(why: str, holder: str, level: int, regimes: list, key: str | None, authorizes_at: int | None = None,
             lifted: bool = False, **members: object) -> None:
        judged = {**state, "regimes": regimes, "schemes": schemes_of(regimes), **members}
        assert signing_scheme(judged, holder, level, authorizes_at or level, lifted) == key, why
        cases.append({"why": why, "holder": holder, "level": level, "regimes": regimes,
                      "schemes": judged["schemes"], **members,
                      **({} if authorizes_at is None else {"authorizes_at": authorizes_at}),
                      **({"lifted": True} if lifted else {}), "key": key})

    case("a validator in normal operation", validator, 20, calm, "kpk1.")
    case("a validator at the level before a departure", validator, DEPARTURE - 1, broken, "kpk1.")
    case("a validator at the level of a departure: its key of scheme 3", validator, DEPARTURE, broken, "kpk3.")
    case("a validator whose registry holds its hybrid key alone at the level of a departure", validator, DEPARTURE,
         broken, None, keys={validator: state["keys"][validator][:1]})
    case("a key of scheme 3 in a registry on a network that knows no emergency", validator, DEPARTURE, calm, None)
    case("a validator at the level of an exit", validator, LEAVING, HISTORY[:3], "kpk3.")
    case("a validator in the normal regime after an exit: scheme 1 is retired for ever", validator, RETURN,
         HISTORY[:4], "kpk3.")
    case("a hybrid key in a second emergency", validator, SECOND, HISTORY, None,
         keys={validator: state["keys"][validator][:1]})
    case("an account that no rescue has given a key yet", account, 23, broken, None)
    case("an account from the level at which its key of scheme 2 is recorded", account, 24, broken, "kpk2.")
    case("a key of scheme 2 for a validator", validator, 25, broken, None,
         keys={validator: state["keys"][account][1:]})
    case("a key of scheme 3 for an account", account, 25, broken, None, keys={account: state["keys"][validator][1:]})
    case("an account whose first pair is of scheme 2, before it", new, 32, HISTORY[:3], None)
    case("an account whose first pair is of scheme 2", new, 33, HISTORY[:3], "kpk2.")
    case("an account before its first key", account, 4, calm, None)
    case("a hybrid vote of a level below the departure, read by a block before it", validator, 18, broken, "kpk1.",
         authorizes_at=DEPARTURE - 1)
    case("the same vote, read by the first block of the emergency", validator, 18, broken, None,
         authorizes_at=DEPARTURE)
    case("a validator in the block that includes its declaration", validator, 12, calm, "kpk1.", emergency=declared)
    case("a validator at the level after it", validator, 13, calm, None, emergency=declared)
    case("a validator in the block that includes the withdrawal of its declaration", validator, 15, calm, None,
         emergency=declared)
    case("the same, for the block that includes the withdrawal", validator, 15, calm, "kpk1.", lifted=True,
         emergency=declared)
    case("a hybrid key at the level of a departure, whatever a block carries", validator, DEPARTURE, broken, None,
         lifted=True, keys={validator: state["keys"][validator][:1]})
    case("a validator at the level after that one", validator, 16, calm, "kpk1.", emergency=declared)
    silenced = er.record(silenced=[{"validator": validator, "crisis": 1}])
    case("a validator that a pair has silenced, in normal operation", validator, 20, calm, "kpk1.", emergency=silenced)
    case("the same validator in the emergency", validator, 25, broken, None, emergency=silenced)
    case("a validator that a pair had silenced in the crisis before", validator, SECOND, HISTORY, "kpk3.",
         emergency={**silenced, "crisis": 2})
    return {"state": state, "cases": cases}


# ---------------------------------------------------------------------------
# Which backup key an address has (sections 9.14 and 9.31)
# ---------------------------------------------------------------------------

def backup_key(state: dict, record: dict, holder: str, level: int) -> str | None:
    """The backup key of an address at a level: of what was recorded for
    it and counts, the entry of its registry or the line of the table of
    the record recorded last, which may be an entry that has none."""
    lines = record["backup_keys"].get(holder, ())
    counted = [(2 * line["level"], line["backup_key"])
               for line in lines if line["role"] == "named" and line["level"] < level]
    retired = {entry["scheme"]: entry["retired_at"] for entry in state["schemes"] if entry["status"] == "retired"}
    before = None
    for entry in state["keys"][holder]:
        since, waits = entry["from"], before is not None and before[:5] == "kpk1." and "backup_key" in entry
        before = entry["public_key"]
        if waits:
            ends = since + state["constants"]["backup_key_delay_blocks"]
            broken = [line["level"] + 1 for line in lines if line["role"] == "signed"]
            if any(since <= at <= ends for at in broken + ([retired[1]] if 1 in retired else [])):
                continue
            since = ends
        if since <= level:
            counted.append((2 * entry["from"] - 1, entry.get("backup_key")))
    return max(counted, key=lambda recorded: recorded[0])[1] if counted else None


def _backup_keys() -> dict:
    world = er.World()
    holder = world.address[0]

    def backup(number: int) -> str:
        return ref.backup_key_text(er.public_key(er.backup_seed(number), 1))

    def everyday(level: int, number: int) -> dict:
        return {"from": level, "public_key": ref.key_text(world.hybrid[number]), "backup_key": backup(number)}

    def opened(level: int, number: int, *backups: int) -> dict:
        return {"from": level, "public_key": er.text("kpk3.", er.public_key(er.backup_seed(number), 3)),
                **{"backup_key": backup(n) for n in backups}}

    # The registry through two crises: the key of the genesis, a rotation, the key that its declaration names, a
    # rotation of that key, then the key that its declaration of the second crisis names and its rotation.
    first, rotation = everyday(0, 0), everyday(10, 1)
    of_d, armed = opened(DEPARTURE, 1), opened(35, 2, 2)
    second_d, last = opened(SECOND, 2), opened(SECOND + 2, 3, 3)
    # Two keys of the hash functions are not one key: the second declaration names another one.
    second_d["public_key"] = er.text("kpk3.", er.public_key(er.backup_seed(5), 3))
    whole = [first, rotation, of_d, armed, second_d, last]
    waiting = everyday(DEPARTURE - WAIT, 1)
    state = {"constants": {"backup_key_delay_blocks": WAIT}}
    second = {**er.record(), "crisis": 2, "checkpoint": HISTORY[1]["first_block"]}
    calm, broken, left, back = (HISTORY[:n] for n in (1, 2, 3, 4))
    cases = []

    def case(why: str, entries: list, level: int, regimes: list, key: int | None, record: dict | None = None,
             alone: bool = True) -> None:
        judged = {**state, "regimes": regimes, "schemes": schemes_of(regimes), "keys": {holder: entries}}
        kept = record or (second if len(regimes) > 3 else er.record())
        named = None if key is None else backup(key)
        assert backup_key(judged, kept, holder, level) == named, why
        cases.append({"why": why, "holder": holder, "level": level, "regimes": regimes, "schemes": judged["schemes"],
                      "keys": judged["keys"], "record": kept, "of_the_registry": alone, "key": named})

    case("the key of the genesis", whole[:2], 10, calm, 0)
    case("at the last level of the wait of a rotation", whole[:2], 10 + WAIT - 1, calm, 0)
    case("at the level its wait ends at", whole[:2], 10 + WAIT, calm, 1)
    case("at the level before a departure", whole, DEPARTURE - 1, HISTORY, 1)
    case("a validator of D at the level of the departure", whole, DEPARTURE, HISTORY, None)
    case("the same one at the level before its rotation", whole, 34, HISTORY, None)
    case("a rotation that a key of scheme 3 authorizes, at its own level", whole, 35, HISTORY, 2)
    case("the same key in the normal regime after the exit", whole, RETURN, HISTORY, 2)
    case("the same key at the level before the second departure", whole, SECOND - 1, HISTORY, 2)
    case("a validator of the second D at the level of the second departure", whole, SECOND, HISTORY, None)
    case("a rotation after the second departure, at its own level", whole, SECOND + 2, HISTORY, 3)
    case("a rotation whose wait ends at the level before a departure", [first, everyday(DEPARTURE - WAIT - 1, 1)],
         DEPARTURE, broken, 1)
    case("a rotation whose wait ends at the level of the departure", [first, waiting], DEPARTURE, broken, 0,
         alone=False)
    case("the same rotation after the exit", [first, waiting], LEAVING, left, 0, alone=False)
    case("the same rotation in the normal regime after it", [first, waiting], RETURN, back, 0, alone=False)
    case("the same rotation in the second crisis", [first, waiting], SECOND + 5, HISTORY, 0, alone=False)
    case("a rotation recorded at the level of the departure", [first, everyday(DEPARTURE, 1)], SECOND, HISTORY, 0,
         alone=False)
    case("two rotations that waited at the departure", [first, everyday(18, 1), everyday(20, 2)], RETURN, back, 0,
         alone=False)
    case("a rotation that waited at the departure, then the key that a declaration names", [first, waiting, of_d],
         RETURN, back, None)
    case("a rotation of a key of scheme 3 the level before a second departure", [first, of_d, opened(
        SECOND - 1, 2, 2)], SECOND + 5, HISTORY, 2)
    declared = er.record(backup_keys={holder: [er.line(12, backup(0), "signed")]})
    case("a rotation that waited in the block that included a declaration of the address", whole[:2], 20, calm, 0,
         declared, alone=False)
    withdrawn = er.record(backup_keys={holder: [er.line(12, backup(0), "signed"), er.line(15, backup(4), "named")]})
    case("the key that a withdrawal names, at the level after its block", whole[:2], 16, calm, 4, withdrawn,
         alone=False)
    case("the same key at the level of the block of the withdrawal", whole[:2], 15, calm, 0, withdrawn, alone=False)
    case("the key that a withdrawal names before the declaration of the first block", [first, of_d], DEPARTURE,
         broken, None, withdrawn)
    return {"state": state, "cases": cases}


# ---------------------------------------------------------------------------
# The passages from one regime to another (section 9.34)
# ---------------------------------------------------------------------------

# Each line: its name, the regime it leaves, the one it leads to, whether it comes after a crisis (either way for
# None), what authorizes it (nothing for a line that is reserved), the family of the schemes it retires.
PASSAGES = [
    ("departure", "normal", "emergency", False, "final_first_block", "everyday"),
    ("exit", "emergency", "exit", None, "exit_votes", None),
    ("renewal", "exit", "normal", None, None, None),
    ("replacement", "normal", "normal", None, None, "everyday"),
    ("later_departure", "normal", "emergency", True, "final_first_block", "everyday"),
]
ADMISSION_SENTENCES = {
    "retired_scheme": "it makes no scheme sign again that `schemes` holds as `retired`.",
    "not_in_the_table": "a line of the table leads from the last of `regimes` to the regime asked, under the "
                        "authority given, and retires every scheme it is asked to retire.",
    "reserved": "that line is not reserved.",
    "history_full": "`regimes` holds fewer than 3,073 regimes.",
}
ADMISSION_RULES = tuple(ADMISSION_SENTENCES)


def cycles(count: int) -> list:
    """The history of a number of whole cycles, one passage at each level:
    normal, then an emergency, its exit and a normal regime each time."""
    return [{"regime": ("normal", "emergency", "exit")[level % 3], "level": level, "crisis": (level + 2) // 3}
            for level in range(3 * count + 1)]


def admitted(state: dict, asked: dict) -> tuple[str | None, str | None]:
    """The name of the line that admits a passage, or the rule that
    refuses it, the first one broken in the order above."""
    last = state["regimes"][-1]
    status = {entry["scheme"]: entry["status"] for entry in state["schemes"]}
    if any(status.get(scheme) == "retired" for scheme in asked.get("activates", ())):
        return None, "retired_scheme"
    for name, source, target, after, authority, retires in PASSAGES:
        if (source, target, authority) != (last["regime"], asked["regime"], asked["authority"]):
            continue
        if after is not None and after != (last["crisis"] > 0):
            continue
        if any(scheme != 1 or retires != "everyday" for scheme in asked.get("retires", ())):
            continue
        if authority is None:
            return None, "reserved"
        return (name, None) if len(state["regimes"]) < 3_073 else (None, "history_full")
    return None, "not_in_the_table"


def build() -> dict:
    """The member `exit` of the vectors of the profile."""
    return {
        "rule": "What a network signs once it has left an emergency, on the network `network_id`. Each entry of "
                "`signatures` is a signature of `message` that verifies for its `purpose` alone, with its key, and on "
                "no other network. Each entry of `out_of_purpose` is a signature of `message` that its key makes, by "
                "FIPS 205, in the context of a purpose that is not one of that key: it verifies for no purpose. "
                "`address` is that of an account whose first pair is a public key of scheme 2 and a backup key: the "
                "hash of the scheme number 0x02, of the 48 bytes of each, in that order. "
                "`signing` says which key signs for an address at a level (docs/api-stability.md, section 9.14): each "
                "case gives the history of the regimes and the status of the schemes, and what it puts in place of "
                "the members of `state`; `key` is the prefix of the key a signature of `holder` at `level` verifies "
                "with, or null when none counts, `authorizes_at` being the level of the block that reads the "
                "signature when it is another one, and `lifted` saying that the signature is for the block that "
                "carries the withdrawal of its validator. "
                "`backup_keys` says which backup key an address has at a level (sections 9.14 and 9.31), with the "
                "constants of `state`: each case gives the history, the status of the schemes, the key registry and "
                "the record of an emergency; `key` is null when the address has none, and `of_the_registry` says "
                "whether the registry and the constant give it alone.",
        "message": MESSAGE.hex(),
        "signatures": [_signature("backup", "kern.possess"), _signature("account", "kern.rotate"),
                       _signature("validator", "kern.rotate"), _signature("validator", "kern.exit")],
        "out_of_purpose": [_signature("backup", "kern.exit"), _signature("backup", "kern.rotate"),
                           _signature("account", "kern.exit"), _signature("validator", "kern.possess")],
        "signing": _signing(),
        "backup_keys": _backup_keys(),
        "address": {
            "public_key_rule": "byte i is (13 * i + 7) mod 256, for 48 bytes: not a real key",
            "backup_key_rule": "byte i is (11 * i + 5) mod 256, for 48 bytes: not a real key",
            "address": ref.account_address(NETWORK, *FIRST_PAIR, 2),
            "address_other_network": ref.account_address(er.OTHER, *FIRST_PAIR, 2),
            "hash": ref.H("kern.addr", NETWORK, bytes([2]) + b"".join(FIRST_PAIR)).hex()},
    }
