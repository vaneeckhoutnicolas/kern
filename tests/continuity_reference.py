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
- which backup key an address has at a level, through two crises;
- votes for the exit from an emergency, each with the rule it breaks, and
  the level at which the exit starts once they are counted;
- declarations that validators make after the exit and pairs of them, each
  with the rule it breaks.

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


def _votes() -> dict:
    """Votes for the exit (section 9.37), judged on a state in an
    emergency whose D held the declarations of validators 0 to 2, and the
    count of the votes of a record."""
    world, broken = er.World(), HISTORY[:2]
    a, level = world.address, DEPARTURE + 3
    state = {**world.state(), "level": level - 1, "regimes": broken, "schemes": schemes_of(broken)}
    del state["constants"]                                  # none is read here
    entry = [{"from": DEPARTURE + 1, "public_key": er.text("kpk3.", er.public_key(er.backup_seed(n), 3))}
             for n in range(4)]
    state["keys"] = {a[n]: state["keys"][a[n]] + ([entry[n]] if n < 3 else []) for n in range(4)}
    vote = {n: world.exit_vote(n) for n in (0, 1, 3)}
    out = {"regimes": HISTORY[:3], "schemes": schemes_of(broken)}
    cases = []

    def case(why: str, given: dict, rule: str | None, at: int = level, **more: object) -> None:
        cases.append({"why": why, "vote": given, "level": at, **more, "rule": rule})

    case("a validator that declared in D", vote[0], None)
    case("at the first level its emergency key signs at", vote[0], None, DEPARTURE + 1)
    case("while the record holds the vote of another one", vote[0], None, record={"exit_votes": {a[1]: level}})
    case("once the votes of the others gave the level of the exit", vote[0], None, record={
        "exit_votes": {a[1]: level - 1, a[2]: level - 1}, "exit_level": level + 1})
    case("of a crisis to come", {**vote[0], "crisis": 2}, "not_this_crisis")
    case("in normal operation", vote[0], "not_this_crisis", regimes=HISTORY[:1], schemes=schemes_of(HISTORY[:1]))
    case("in the exit", vote[0], "after_the_exit", LEAVING, **out)
    case("of a crisis to come, in the exit", {**vote[0], "crisis": 2}, "not_this_crisis", LEAVING, **out)
    case("of a validator that has not declared", vote[3], "no_emergency_key")
    late = {**state["keys"], a[3]: [state["keys"][a[3]][0], {**entry[3], "from": level + 1}]}
    case("of a validator that declares in the same block", vote[3], "no_emergency_key", keys=late)
    case("of that validator, one level after", vote[3], None, level + 1, keys=late)
    case("of an address that is no validator", {**vote[0], "validator": ref.account_address(NETWORK, *FIRST_PAIR, 2)},
         "no_emergency_key")
    case("for rules of another number", {**vote[0], "exit_rules": 2}, "not_these_rules")
    case("for the rules of another network", {**vote[0], "fingerprint": ref.merkle_root(er.OTHER, []).hex()},
         "not_these_rules")
    case("that comes a second time", vote[0], "voted_already", record={"exit_votes": {a[0]: level - 1}})
    case("for other rules, of a validator that has voted", {**vote[0], "exit_rules": 2}, "not_these_rules",
         record={"exit_votes": {a[0]: level - 1}})
    silent = [{"validator": a[0], "crisis": 1}]
    case("of a validator that a pair has silenced", vote[0], "silenced", record={"silenced": silent})
    case("of a silenced validator that has voted before", vote[0], "voted_already",
         record={"silenced": silent, "exit_votes": {a[0]: level - 1}})
    case("signed by the key of another validator", world.exit_vote(0, signer=1), "wrong_exit_signature")
    case("signed in the context of a withdrawal", world.exit_vote(0, purpose="kern.withdraw"), "wrong_exit_signature")
    case("with the signature of the vote of another validator", {**vote[0], "signature": vote[1]["signature"]},
         "wrong_exit_signature")
    counts = []

    def count(why: str, weights: tuple, voters: tuple, starts: int | None, at: int = level, delay: int = 6,
              **more: object) -> None:
        counts.append({"why": why, "level": at, "constants": {"exit_delay_blocks": delay},
                       "consensus_set": [{"address": a[n], "stake": weight} for n, weight in enumerate(weights)],
                       "exit_votes": {a[n]: min(at, level) - 1 for n in voters}, **more, "starts": starts})

    million, top = 1_000_000, er.TOP
    count("three validators of one weight out of four", (million,) * 4, (0, 1, 2), level + 6)
    count("two of them", (million,) * 4, (0, 1), None)
    count("two thirds exactly", (million, million, 500_000, 500_000), (0, 1), None)
    count("two thirds and 1 mukrn less against them", (million, million, 500_000, 499_999), (0, 1), level + 6)
    count("no vote, and one validator that weighs all", (million, 0, 0, 0), (), None)
    count("one validator that weighs more than two thirds", (million, 1, 1, 1), (0,), level + 6)
    count("the same one, against three", (million, 1, 1, 1), (1, 2, 3), None)
    count("weights whose triple passes 64 bits", (top // 3 * 2, 1, top // 3, 0), (0, 1), level + 6)
    count("a delay of one level", (million,) * 4, (0, 1, 2), level + 1, delay=1)
    count("the longest delay", (million,) * 4, (0, 1, 2), level + 2**32 - 1, delay=2**32 - 1)
    count("votes that pass once more at a later level: the first one stands", (million,) * 4, (0, 1, 2), level + 2,
          exit_level=level + 2)
    count("an exit at the last level there is", (million,) * 4, (0, 1, 2), top, top - 6)
    count("an exit above the last level there is", (million,) * 4, (0, 1, 2), None, top - 5)
    return {"exit_rules": er.EXIT_RULES, "fingerprint": er.EXIT_FINGERPRINT, "state": state, "record": er.record(),
            "cases": cases, "counts": counts}


def _declarations() -> dict:
    """What a validator declares once the network has left the emergency,
    and the pairs of two such declarations (section 9.38), judged on a
    state in the exit. D held the declarations of validators 0 to 2, and
    validator 3, which made none, declares."""
    world, history = er.World(), HISTORY[:3]
    a, level = world.address, LEAVING + 2
    state = {**world.state(), "level": level - 1, "regimes": history, "schemes": schemes_of(history)}
    first = {n: state["keys"][a[n]][0] for n in range(4)}

    def key(seed: int, since: int) -> dict:
        return {"from": since, "public_key": er.text("kpk3.", er.public_key(er.backup_seed(seed), 3))}

    def backup(seed: int) -> str:
        return ref.backup_key_text(er.public_key(er.backup_seed(seed), 1))

    signed = {a[n]: [er.line(DEPARTURE, backup(n), "signed")] for n in range(3)}
    state["keys"] = {a[n]: [first[n]] + ([key(n, DEPARTURE + 1)] if n < 3 else []) for n in range(4)}
    ours, other = world.exit_declaration(3), world.exit_declaration(3, named=7)
    cases = []

    def case(why: str, what: dict, rule: str | None, at: int = level, keys: tuple | None = None,
             lines: tuple | None = None, **more: object) -> None:
        """`keys` and `lines` are what the registry and the table of the
        record hold of validator 3 instead."""
        if keys is not None:
            more["keys"] = {**state["keys"], a[3]: list(keys)}
        if lines is not None:
            more["record"] = {**more.get("record", {}), "backup_keys": {**signed, a[3]: list(lines)}}
        cases.append({"why": why, "object": what, "level": at, **more, "rule": rule})

    def pair(one: dict, two: dict, by: int = 3) -> dict:
        both = sorted((one, two), key=lambda declaration: ref.canonical_json(
            {name: value for name, value in declaration.items() if name != "signature"}))
        return {"kind": "declaration_pair", "backup_key": backup(by), "first": both[0], "second": both[1]}

    nobody = ref.account_address(NETWORK, *FIRST_PAIR, 2)
    silent = {"silenced": [{"validator": a[3], "crisis": 1}]}
    before = {"regimes": HISTORY[:2], "schemes": schemes_of(HISTORY[:2])}
    after = er.line(level - 1, backup(3), "signed")
    turned = [first[3], key(3, level), {**key(9, level + 3), "backup_key": backup(9)}]
    # A rotation of normal operation whose backup key still waited at the departure, and one whose wait was over.
    waiting = [first[3], {**first[1], "from": DEPARTURE - 2, "backup_key": backup(9)}]
    waited = [first[3], {**first[1], "from": DEPARTURE - 6, "backup_key": backup(9)}]
    case("a validator that has not declared", ours, None)
    case("in the first block of the exit", ours, None, LEAVING)
    case("that names the emergency key of another seed", other, None)
    case("that names the emergency key of another validator, which signs with it: nothing proves which of the two "
         "holds it", world.exit_declaration(3, named=0), None)
    case("of an address that is no validator", {**ours, "validator": nobody}, "outside_the_validators")
    case("in an emergency", ours, "not_in_the_exit", **before)
    case("in normal operation", ours, "not_in_the_exit", regimes=HISTORY[:1], schemes=schemes_of(HISTORY[:1]))
    case("in the normal operation that follows the exit", ours, "not_in_the_exit", RETURN + 1, regimes=HISTORY[:4],
         schemes=schemes_of(HISTORY[:4]))
    case("of a validator that a pair has silenced", ours, "silenced", record=silent)
    case("of a validator that a pair has silenced after it had declared", ours, "silenced", keys=turned[:2],
         lines=(after,), record=silent)
    case("of a validator that declared in D", world.exit_declaration(0), "declared_already")
    case("a second time", ours, "declared_already", keys=turned[:2], lines=(after,))
    case("a second time in one block", other, "declared_already", keys=(first[3], key(3, level + 1)),
         lines=(er.line(level, backup(3), "signed"),))
    case("of a validator that has turned since", ours, "declared_already", keys=turned, lines=(after,))
    case("of a validator that has no backup key", ours, "no_backup_key",
         keys=({name: value for name, value in first[3].items() if name != "backup_key"},))
    case("of a validator whose backup key has signed a declaration that no emergency key followed", ours,
         "backup_key_spent", lines=(er.line(DEPARTURE - 3, backup(3), "signed"),))
    # A block of normal operation took the declaration of validator 3, and the first emergency block left it out.
    mine = world.declaration(3)
    assert mine["emergency_key"] == ours["emergency_key"] != other["emergency_key"]
    kept = {"declarations": {a[3]: [{"level": DEPARTURE - 3, "backup_key": backup(3), "declaration": mine}]}}
    gone = {"declarations": {a[3]: [{**kept["declarations"][a[3]][0], "declaration": {
        name: value for name, value in mine.items() if name != "signature"}}]}}
    said = er.line(DEPARTURE - 3, backup(3), "signed")
    case("of a validator whose declaration the first emergency block left out, that names the same key", ours, None,
         lines=(said,), record=kept)
    case("the same, that names another key", other, "backup_key_spent", lines=(said,), record=kept)
    case("the same, whose backup key has signed one more", ours, "backup_key_spent",
         lines=(er.line(DEPARTURE - 5, backup(3), "signed"), said), record=kept)
    case("the same, whose declaration has been withdrawn", ours, "backup_key_spent", lines=(said,), record=gone)
    case("the same a second time", ours, "declared_already", keys=turned[:2], lines=(said, after), record=kept)
    case("whose key is one that its validator has had", ours, "known_emergency_key",
         keys=(first[3], key(3, 1), {**first[3], "from": 2}))
    case("signed by the backup key of another validator", world.exit_declaration(3, signer=1),
         "wrong_backup_signature")
    case("signed in the context of a possession", world.exit_declaration(3, purpose="kern.possess"),
         "wrong_backup_signature")
    case("with the signature of another declaration", {**ours, "signature": other["signature"]},
         "wrong_backup_signature")
    case("signed by the first backup key, a second one having waited at the departure", ours, None, keys=waiting)
    case("signed by the backup key that still waited at the departure", world.exit_declaration(3, signer=9),
         "wrong_backup_signature", keys=waiting)
    case("signed by a backup key whose wait was over at the departure", world.exit_declaration(3, signer=9), None,
         keys=waited)
    both = pair(ours, other)
    case("a pair of a validator that has not declared", both, None)
    case("a pair, once a block of the exit took one of the two", both, None, keys=turned[:2], lines=(after,))
    case("a pair, once its validator has turned as well", both, None, level + 4, keys=turned, lines=(after,))
    case("a pair of an address that is no validator",
         pair({**ours, "validator": nobody}, {**other, "validator": nobody}), "outside_the_validators")
    case("a pair in an emergency", both, "not_in_the_exit", **before)
    case("a pair by the backup key of another validator", pair(
        world.exit_declaration(3, signer=1), world.exit_declaration(3, 7, 1), 1), "not_its_backup_key")
    case("a pair by an earlier backup key, which signed a declaration before the exit", both, "not_its_backup_key",
         level + 4, keys=turned, lines=(er.line(LEAVING - 1, backup(3), "signed"),))
    case("the same one, which signed a declaration in the first block of the exit", both, None, level + 4,
         keys=turned, lines=(er.line(LEAVING, backup(3), "signed"),))
    case("a pair by an earlier backup key that a withdrawal of this exit names", both, "not_its_backup_key",
         level + 4, keys=turned, lines=(er.line(LEAVING, backup(3), "named"),))
    # The rotations of the exit: the key that one brings makes no pair, and those before it make one for a window
    # after the block of the first, one level below the first level of its key.
    last = level + 2 + state["constants"]["report_window_blocks"]
    twice = [*turned, {**key(10, level + 8), "backup_key": backup(10)}]
    case("a pair of a validator that has not turned, long after the exit", both, None, 5_000, keys=turned[:2],
         lines=(after,))
    case("a pair in the last block that takes one after the rotation of its validator", both, None, last, keys=turned,
         lines=(after,))
    case("the same pair one level later", both, "evidence_too_old", last + 1, keys=turned, lines=(after,))
    case("the same one level later, a second rotation having come since: the first one counts", both,
         "evidence_too_old", last + 1, keys=twice, lines=(after,))
    case("a pair by the backup key of a rotation of normal operation whose wait was over at the departure, long after "
         "the exit: that rotation is none of the exit, and the pair has no age", pair(
             world.exit_declaration(3, signer=9), world.exit_declaration(3, 7, 9), 9), None, 5_000, keys=waited)
    case("a pair by the backup key that the rotation brought", pair(
        world.exit_declaration(3, signer=9), world.exit_declaration(3, 7, 9), 9), "not_its_backup_key", level + 4,
        keys=turned, lines=(after,))
    # The same of the declarations of the crisis, for a validator of D.
    declared, twins = world.declaration(0), pair(world.declaration(0), world.declaration(0, tag="b"), 0)
    of_d = {"declarations": {a[0]: [{"level": DEPARTURE, "backup_key": backup(0), "declaration": declared}]},
            "backup_keys": signed}
    left = {**state["keys"], a[0]: [*state["keys"][a[0]], {**key(9, level + 3), "backup_key": backup(9)}]}
    for why, judged, at, held, rule in (
            ("a pair of two declarations of the crisis, of a validator that has not turned, long after the exit", twins,
             5_000, state["keys"], None),
            ("a pair of two declarations of the crisis, in the last block that takes one after the rotation of its "
             "validator", twins, last, left, None),
            ("the same pair of the crisis one level later", twins, last + 1, left, "evidence_too_old"),
            ("a pair of two declarations of the crisis by the backup key that the rotation brought", pair(
                world.declaration(0, seed=9), world.declaration(0, seed=9, tag="b"), 9), level + 4, left,
             "not_its_backup_key")):
        cases.append({"why": why, "object": judged, "level": at, "keys": held, "record": of_d, "rule": rule})
    case("a second pair against one validator", both, "silenced_already", record=silent)
    case("a pair whose first signature is that of the second", {
        **both, "first": {**both["first"], "signature": both["second"]["signature"]}}, "wrong_backup_signature")
    case("a pair whose second signature is that of the first", {
        **both, "second": {**both["second"], "signature": both["first"]["signature"]}}, "wrong_backup_signature")
    return {"state": state, "record": er.record(backup_keys=signed), "cases": cases}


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
                "whether the registry and the constant give it alone. "
                "`votes` holds votes for the exit from an emergency (section 9.37) with the number and the "
                "fingerprint of the rules that both clients play: each of `cases` is judged on `state` and `record` "
                "with what it puts in their place, at the `level` of its block, and `rule` is the first rule it "
                "breaks, or null; each of `counts` gives the weights, the constant and the votes that the record "
                "holds once the block of a `level` has taken its objects, and `starts` the level at which the exit "
                "starts, or null. "
                "`declarations` holds what validators declare once the network has left the emergency, and pairs of "
                "two such declarations (section 9.38): `object` is one or the other, judged as a vote for the exit "
                "is.",
        "message": MESSAGE.hex(),
        "signatures": [_signature("backup", "kern.possess"), _signature("account", "kern.rotate"),
                       _signature("validator", "kern.rotate"), _signature("validator", "kern.exit")],
        "out_of_purpose": [_signature("backup", "kern.exit"), _signature("backup", "kern.rotate"),
                           _signature("account", "kern.exit"), _signature("validator", "kern.possess")],
        "signing": _signing(),
        "backup_keys": _backup_keys(),
        "votes": _votes(),
        "declarations": _declarations(),
        "address": {
            "public_key_rule": "byte i is (13 * i + 7) mod 256, for 48 bytes: not a real key",
            "backup_key_rule": "byte i is (11 * i + 5) mod 256, for 48 bytes: not a real key",
            "address": ref.account_address(NETWORK, *FIRST_PAIR, 2),
            "address_other_network": ref.account_address(er.OTHER, *FIRST_PAIR, 2),
            "hash": ref.H("kern.addr", NETWORK, bytes([2]) + b"".join(FIRST_PAIR)).hex()},
    }
