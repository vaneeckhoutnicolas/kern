# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""Where the test vectors come from, and that they have not changed.

tests/vectors holds two kinds of files. The official ones (RFC 10073, NIST,
Project Wycheproof) are unchanged copies: tests/vectors/SOURCES.json gives
the repository, the commit, the size and the SHA-256 of each, and a file
that is not listed, or that differs by one byte, fails here. Three files
of NIST are extracts instead: each is a part of an official file, drawn
by scripts/extract_vectors.py, and that list gives the commit, the size
and the SHA-256 of the official file with those of the extract. The others
are the reference vectors of the signature profile, built in this
repository. That profile was frozen on 12 November 2026
(docs/hybrid-signatures.md, section 18): vectors can be added, and no
value it had on that day may change. tests/vectors/kern/freeze.json holds a
digest of each of them.

    python tests/test_vectors.py

recomputes that file from the git history, at the commit of the freeze,
and says whether it is the same. It needs the whole history, which the
test suite does not.
"""

from __future__ import annotations

import ast
import copy
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "tests" / "vectors"
OFFICIAL = ("rfc10073", "nist-acvp", "wycheproof")
FROZEN = ("profile.json", "ed25519_edge_cases.json", "composite_signatures.json")
# Kept as they were built, as composite_signatures.json is, with a digest written here: the vectors whose
# signatures are real (docs/api-stability.md, section 9.11). Their program draws the signatures it makes, so the
# test suite does not build them again; tests/test_signed_vectors.py sees that the file is what tests/signed_vectors.py
# writes from the signatures it holds. A file built again, for another fee floor, takes changing its digest here.
# Built again with what every state holds of an emergency, of its regimes and of its schemes (section 9.12).
# And what precompile 0x01 answers (docs/hybrid-signatures.md, sections 2.5 and 8), whose program draws nothing:
# tests/test_precompile_0x01.py builds that file again.
KEPT = {"signed.json": "7260451db55c0cb84b402715b321517bb7a93ea18fd85c8123bda17c8aaa721c",
        "precompile_0x01.json": "181142315ba1aea072e1312e00eb06a86c858f166e0be64fe734f1b51d446872"}

sys.path.insert(0, str(ROOT / "scripts"))

import check_vectors_upstream as upstream  # noqa: E402
import extract_vectors  # noqa: E402

SOURCES = json.loads((VECTORS / "SOURCES.json").read_text(encoding="utf-8"))
FREEZE = json.loads((VECTORS / "kern" / "freeze.json").read_text(encoding="utf-8"))
ENTRIES = {entry["path"]: entry for entry in SOURCES["files"]}
COPIES = [entry for entry in SOURCES["files"] if "repository" in entry]
EXTRACTS = [entry for entry in SOURCES["files"] if "extract_of" in entry]
# What the comparison with upstream asks for an extract: the official file it is drawn from.
ORIGINS = [{"path": entry["path"], **entry["extract_of"]} for entry in EXTRACTS]


# ---------------------------------------------------------------------------
# Every file has a stated origin
# ---------------------------------------------------------------------------

def test_a_program_that_writes_a_file_of_the_vectors_writes_the_same_bytes_on_every_system():
    """The programs of this directory say the encoding and the end of the
    lines of each text they write: without them a file made again on
    Windows would hold a carriage return at the end of each line."""
    written = [(path.name, node.lineno, {word.arg: ast.literal_eval(word.value) for word in node.keywords})
               for path in sorted((ROOT / "tests").glob("*.py")) if not path.name.startswith("test_")
               for node in ast.walk(ast.parse(path.read_text(encoding="utf-8")))
               if isinstance(node, ast.Call) and getattr(node.func, "attr", None) == "write_text"]
    assert {name for name, _, _ in written} == {"ed25519_reference.py", "p384_reference.py", "profile_reference.py",
                                                "schema_vectors.py", "signed_vectors.py"}
    assert [entry for entry in written if entry[2] != {"encoding": "utf-8", "newline": "\n"}] == []


def test_every_file_of_the_vectors_is_listed_with_its_origin():
    on_disk = {path.relative_to(VECTORS).as_posix() for path in VECTORS.rglob("*")
               if path.is_file() and "__pycache__" not in path.parts}
    assert on_disk - {"SOURCES.json"} == set(ENTRIES)
    assert len(ENTRIES) == len(SOURCES["files"])                    # no path listed twice
    for entry in SOURCES["files"]:
        origins = {"repository", "extract_of", "generator", "written_here"} & set(entry)
        assert len(origins) == 1 and entry["licence"], entry["path"]
    # The three directories of official files hold copies, extracts and their notices, nothing built here.
    for path, entry in ENTRIES.items():
        directory = path.split("/")[0]
        if directory in OFFICIAL:
            assert "repository" in entry or "extract_of" in entry or path.endswith("/NOTICE.md"), path
        else:
            assert "repository" not in entry and "extract_of" not in entry, path
    assert {entry["path"].split("/")[0] for entry in COPIES} == set(OFFICIAL)
    assert {entry["path"].split("/")[0] for entry in EXTRACTS} == {"nist-acvp"}


def test_the_official_files_are_unchanged_copies():
    assert len(COPIES) == 8
    for entry in COPIES:
        raw = (VECTORS / entry["path"]).read_bytes()
        assert len(raw) == entry["bytes"], entry["path"]
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"], entry["path"]
        assert b"\r" not in raw, entry["path"]                     # as upstream: no line ending was converted
        assert re.fullmatch(r"[0-9a-f]{40}", entry["commit"]), entry["path"]
        assert re.fullmatch(r"20\d\d-\d\d-\d\d", entry["date"]), entry["path"]
        assert re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+", entry["repository"]), entry["path"]
        assert entry["upstream_path"] and not entry["upstream_path"].startswith("/"), entry["path"]
    # One commit per repository: the files of a directory were taken together.
    commits = {(entry["repository"], entry["commit"]) for entry in COPIES}
    assert len(commits) == len({entry["repository"] for entry in COPIES}) == 3


def test_the_extracts_say_which_official_file_they_are_a_part_of():
    """An extract is not an unchanged copy, and the list does not say it
    is: it records the official file the extract is drawn from, by its
    repository, its commit, its path, its size and its SHA-256, and the
    size and the SHA-256 of the extract kept here."""
    assert [entry["path"] for entry in EXTRACTS] == [
        f"nist-acvp/SLH-DSA-{mode}-FIPS205.json" for mode in ("keyGen", "sigGen", "sigVer")]
    for entry in EXTRACTS:
        assert set(entry) == {"path", "extract_of", "program", "drawn", "licence", "bytes", "sha256"}, entry["path"]
        raw = (VECTORS / entry["path"]).read_bytes()
        assert len(raw) == entry["bytes"], entry["path"]
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"], entry["path"]
        assert b"\r" not in raw, entry["path"]
        origin = entry["extract_of"]
        assert set(origin) == {"upstream_path", "repository", "commit", "bytes", "sha256"}, entry["path"]
        assert origin["repository"] == "https://github.com/usnistgov/ACVP-Server", entry["path"]
        assert origin["upstream_path"] == f"gen-val/json-files/{Path(entry['path']).stem}/internalProjection.json"
        assert re.fullmatch(r"[0-9a-f]{40}", origin["commit"]) and re.fullmatch(r"[0-9a-f]{64}", origin["sha256"])
        # A part, not the whole: the official file is larger, and it is another file.
        assert origin["bytes"] > entry["bytes"] and origin["sha256"] != entry["sha256"], entry["path"]
        assert entry["program"] == "scripts/extract_vectors.py" and (ROOT / entry["program"]).is_file()
        assert re.fullmatch(r"20\d\d-\d\d-\d\d", entry["drawn"]), entry["path"]
    # One commit: the official files of the extracts were taken together.
    assert {(entry["extract_of"]["repository"], entry["extract_of"]["commit"]) for entry in EXTRACTS} == {
        ("https://github.com/usnistgov/ACVP-Server", "c719d09ba78c58c8a2083f0967c23fafb2e088bc")}
    # The official files are not here to be hashed again. What was recorded of them on the day they were
    # drawn is written here as well: changing it in the list takes changing this test, in plain sight.
    assert {Path(entry["path"]).stem: (entry["extract_of"]["bytes"], entry["extract_of"]["sha256"])
            for entry in EXTRACTS} == {
        "SLH-DSA-keyGen-FIPS205": (75294, "37e3005b8c9592ea602157e46eb7d9cd17d95455b9c5fc0c1a1a4726609c8592"),
        "SLH-DSA-sigGen-FIPS205": (38236348, "88ebee9d9aa95a38cd4ecf6c0bb63668782c3af9a931acbcd6364f86e6693347"),
        "SLH-DSA-sigVer-FIPS205": (30797642, "fc63f0985992bad1e68d24a74b3eec2b82199b4a94b06ba7195b61c44ec092d0"),
    }
    assert sum(entry["extract_of"]["bytes"] for entry in EXTRACTS) == 69_109_284       # the 69 megabytes of the pages
    assert sum(entry["bytes"] for entry in EXTRACTS) == 6_871_684
    assert not {entry["path"] for entry in COPIES} & {entry["path"] for entry in EXTRACTS}
    # The list says what such an entry is, next to what it says of the three other kinds.
    assert "A file with `extract_of` is a part of an official file: `extract_of` gives" in SOURCES["description"]


def test_an_extract_is_what_the_program_gives_from_itself():
    """The official files of the extracts are not in the repository: they
    weigh 69 megabytes. What is held without them: the program gives each
    extract again from itself, every test group of an extract is one the
    program keeps, and the groups are those of two parameter sets."""
    counted = {}
    modes = set()
    for entry in EXTRACTS:
        text = (VECTORS / entry["path"]).read_bytes().decode("utf-8")
        assert extract_vectors.extract(text) == text, entry["path"]
        document = json.loads(text)
        groups = document["testGroups"]
        assert all(extract_vectors.keeps(group) for group in groups), entry["path"]
        assert (document["algorithm"], document["revision"]) == ("SLH-DSA", "FIPS205"), entry["path"]
        assert entry["path"] == f"nist-acvp/SLH-DSA-{document['mode']}-FIPS205.json"
        counted[document["mode"]] = (len(groups), sum(len(group["tests"]) for group in groups),
                                     sorted({group["parameterSet"] for group in groups}))
        modes |= {group.get("preHash") for group in groups}
    both = ["SLH-DSA-SHAKE-192f", "SLH-DSA-SHAKE-192s"]
    assert counted == {"keyGen": (2, 20, both), "sigGen": (8, 56, both), "sigVer": (4, 56, both)}
    assert sorted(extract_vectors.KEPT_SETS) == both
    assert modes == {None, "pure", "none"}                      # no group of the pre-hash mode


def test_the_program_keeps_whole_groups_as_they_are_written_and_nothing_else(tmp_path, capsys):
    """On a small file written here, in the layout of an official one."""
    kept_one = '{"tgId": 1, "parameterSet": "SLH-DSA-SHAKE-192s",   "tests": [{"tcId": 1, "sk":  "00"}]}'
    left_set = '{"tgId": 2, "parameterSet": "SLH-DSA-SHA2-192s", "tests": [{"tcId": 2}]}'
    left_mode = '{"tgId": 3, "parameterSet": "SLH-DSA-SHAKE-192f", "preHash": "preHash", "tests": [{"tcId": 3}]}'
    kept_two = '{"tgId": 4, "parameterSet": "SLH-DSA-SHAKE-192f", "preHash": "pure", "tests": [{"tcId": 4}]}'
    kept_three = '{\n      "tgId": 5,\n      "parameterSet": "SLH-DSA-SHAKE-192f",\n      "preHash": "none"\n    }'
    head = '{\n  "vsId": 53,\n  "algorithm": "SLH-DSA",\n  "testGroups": [\n    '
    tail = "\n  ]\n}\n"
    comma = ",\n    "
    groups = (left_set, kept_one, left_mode, kept_two, kept_three)
    assert [extract_vectors.keeps(json.loads(group)) for group in groups] == [False, True, False, True, True]
    official = head + comma.join(groups) + tail
    extract = extract_vectors.extract(official)
    # Each group kept is the text of the official file, spaces included, and the text around the list is kept.
    assert extract == head + comma.join([kept_one, kept_two, kept_three]) + tail
    assert extract_vectors.extract(extract) == extract
    assert extract_vectors.extract(head + comma.join([kept_one, left_set]) + tail) == head + kept_one + tail
    assert extract_vectors.extract(head + comma.join([left_mode, kept_two]) + tail) == head + kept_two + tail
    # What is not such a file is refused.
    for bad in ('{"groups": []}',                                              # no list of test groups
                head + left_set + tail,                                         # no group to keep
                head + "7" + tail,                                              # a group that is not an object
                head + kept_one + comma + "7" + tail,                           # and one after a group that is kept
                head + kept_one + " " + kept_two + tail,                        # two groups and no comma
                head + kept_one,                                                # a list that is not closed
                head + kept_one + ",\n" + kept_two + comma + kept_three + tail,   # groups separated in two ways
                head + kept_one + tail + head + kept_one + tail,                # two lists
                head + kept_one + tail[:-2]):                                   # what is left is not a JSON text
        try:
            extract_vectors.extract(bad)
        except ValueError:
            continue
        raise AssertionError(f"extracted: {bad!r}")
    # The program reads one file and writes one, and downloads nothing.
    assert extract_vectors.main([]) == 2 and extract_vectors.main(["one"]) == 2
    assert capsys.readouterr().out.count("This program downloads nothing") == 2
    source, target = tmp_path / "official.json", tmp_path / "extract.json"
    source.write_bytes(official.encode("utf-8"))
    assert extract_vectors.main([str(source), str(target)]) == 0
    assert target.read_bytes() == extract.encode("utf-8") and source.read_bytes() == official.encode("utf-8")
    assert f"{len(extract.encode('utf-8'))} bytes" in capsys.readouterr().out
    # A file that is refused leaves no extract behind.
    source.write_bytes((head + left_set + tail).encode("utf-8"))
    try:
        extract_vectors.main([str(source), str(tmp_path / "nothing.json")])
    except ValueError:
        assert not (tmp_path / "nothing.json").exists()
    else:
        raise AssertionError("an extract was written")


def test_git_never_converts_the_line_endings_of_the_official_files():
    """A file checked out with other line endings would no longer have the
    recorded SHA-256. The three directories are marked `-text`, and they
    are the only ones: the vectors of kern/ stay text for git."""
    rules = [line.split() for line in (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()
             if line.strip() and not line.startswith("#")]
    assert sorted(rules) == sorted([f"tests/vectors/{directory}/**", "-text"] for directory in OFFICIAL)


def test_every_official_directory_comes_with_its_licence():
    readme = (VECTORS / "README.md").read_text(encoding="utf-8")
    for directory, notice in (("rfc10073", "NOTICE.md"), ("nist-acvp", "NOTICE.md"), ("wycheproof", "LICENSE")):
        assert (VECTORS / directory / notice).is_file()
        assert f"`{directory}/{notice}`" in readme
    assert "Apache License" in (VECTORS / "wycheproof" / "LICENSE").read_text(encoding="utf-8")
    nist = (VECTORS / "nist-acvp" / "NOTICE.md").read_text(encoding="utf-8")
    assert "provided that you keep intact this entire notice" in nist
    assert "National Institute of Standards and Technology" in nist
    assert "IETF Trust" in (VECTORS / "rfc10073" / "NOTICE.md").read_text(encoding="utf-8")
    # An extract is a changed work: that notice asks that the change be stated, with its date and its nature.
    assert "Modified works should carry a notice stating that you changed the software" in nist
    assert "The two files `ML-DSA-*.json` are copied unchanged." in nist
    assert "The three files `SLH-DSA-*.json` are changed, and this is the notice of\nthat change." in nist
    assert "8 December 2026 by `scripts/extract_vectors.py`" in nist and "leaves the other test groups out" in nist
    assert {entry["drawn"] for entry in EXTRACTS} == {"2026-12-08"}
    # A licence stated in the list points at a file that is there.
    for entry in COPIES + EXTRACTS:
        for named in re.findall(r"\(([\w-]+/[\w.]+)\)", entry["licence"]):
            assert (VECTORS / named).is_file(), named


def test_the_vectors_built_here_name_the_program_that_builds_them():
    built = {path: entry["generator"] for path, entry in ENTRIES.items() if "generator" in entry}
    assert set(built) == {f"kern/{name}" for name in FROZEN + tuple(KEPT)} | {
        "kern/freeze.json", "kern/schemas.json", "kern/p384_edge_cases.json"}
    for path, generator in built.items():
        for program in re.findall(r"tests/[\w/.]+\.(?:py|go)", generator):
            assert (ROOT / program).is_file(), program
        assert "bytes" not in ENTRIES[path] and "sha256" not in ENTRIES[path]      # held by their content
    assert built["kern/profile.json"] == "tests/profile_reference.py"
    assert built["kern/ed25519_edge_cases.json"] == "tests/ed25519_reference.py"
    assert built["kern/p384_edge_cases.json"] == "tests/p384_reference.py"
    assert built["kern/precompile_0x01.json"] == "tests/ed25519_reference.py"
    assert built["kern/schemas.json"] == "tests/schema_vectors.py, with tests/schema_reference.py"
    assert built["kern/signed.json"] == ("tests/signed_vectors.py, and tests/vectors/kern/profile_check.go for the "
                                         "signatures made in Go")


# ---------------------------------------------------------------------------
# The values frozen with the profile
# ---------------------------------------------------------------------------

def digest(value: object) -> str:
    """SHA-256 of a value written as JSON with sorted keys and no white
    space, in UTF-8: the same whatever the layout and the line endings of
    the file it was read from."""
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def manifest_of(document: dict) -> dict:
    """What freeze.json records of one file: a digest per member, or a
    digest per item when the member is a list."""
    return {name: [digest(item) for item in value] if isinstance(value, list) else digest(value)
            for name, value in document.items()}


def changed_since_the_freeze(frozen: dict, document: dict) -> list[str]:
    """The values a file had at the freeze and no longer has. A member that
    existed keeps its value; a list keeps its items, in their order, and
    may only grow at its end. New members are additions."""
    found = []
    for name, expected in frozen.items():
        if name not in document:
            found.append(f"{name}: gone")
        elif not isinstance(expected, list):
            if isinstance(document[name], list) or digest(document[name]) != expected:
                found.append(f"{name}: changed")
        elif not isinstance(document[name], list) or len(document[name]) < len(expected):
            found.append(f"{name}: items gone")
        else:
            found += [f"{name}[{i}]: changed" for i, item in enumerate(expected) if digest(document[name][i]) != item]
    return found


def _at(manifest: dict, where: str) -> str:
    """The digest a manifest holds at `member`, or at `member[i]`."""
    member, _, index = where.partition("[")
    return manifest[member][int(index[:-1])] if index else manifest[member]


def changed_outside_the_seventh_version(freeze: dict, name: str, document: dict) -> list[str]:
    """What a file no longer holds of the freeze, beyond what the seventh
    version of the profile lists for it: a value that changed and is not
    listed, and a listed value that is not the one the list records, the
    value of the freeze included."""
    listed = freeze["seventh_version"]["changed"].get(name, {})
    found = [what for what in changed_since_the_freeze(freeze["files"][name], document)
             if what.removesuffix(": changed") not in listed]
    manifest = manifest_of(document)
    for where, digests in listed.items():
        try:
            now = _at(manifest, where)
        except (KeyError, IndexError, TypeError):
            continue                                       # gone: said above
        if now != digests["is"]:
            found.append(f"{where}: not the value of the seventh version")
    return found


def _vectors(name: str) -> dict:
    return json.loads((VECTORS / "kern" / name).read_text(encoding="utf-8"))


# What the seventh version changes: every value that holds the address of an
# account, the witness leaf of a first transaction, or an entry of the key
# registry. The address commits to the backup key and to the public key,
# whose classical part is now a point of P-384, and they follow. And every
# value a seed gives: the derivation is another one, under a label of its
# own, so the key a contract account signs with in the Mini-EVM changes too.
SEVENTH = ("derivation[0]", "derivation[1]", "address", "witness", "evm", "state[3]", "state[4]", "state[5]",
           "state[6]", "state[7]", "state[8]", "state_registry_rule")
# And every composite signature, now of ML-DSA-65 with ECDSA on P-384, with the public key that signs them
# and the description of the file. The seed, the network and the message are those of the freeze.
SEVENTH_SIGNATURES = (("description", "public_key") + tuple(f"python[{i}]" for i in range(7))
                      + tuple(f"go[{i}]" for i in range(7)) + tuple(f"invalid[{i}]" for i in range(17)))


def test_no_value_frozen_with_the_profile_has_changed_but_those_the_seventh_version_lists():
    assert tuple(FREEZE["files"]) == FROZEN
    seventh = FREEZE["seventh_version"]
    assert {name: tuple(values) for name, values in seventh["changed"].items()} == {
        "profile.json": SEVENTH, "composite_signatures.json": SEVENTH_SIGNATURES}
    for name in FROZEN:
        document, listed = _vectors(name), seventh["changed"].get(name, {})
        # Every listed value has changed, nothing else has, and each is the one the list records.
        assert changed_since_the_freeze(FREEZE["files"][name], document) == [
            f"{where}: changed" for where in listed], name
        assert changed_outside_the_seventh_version(FREEZE, name, document) == [], name
        for where, digests in listed.items():
            assert set(digests) == {"was", "is"}
            assert _at(FREEZE["files"][name], where) == digests["was"] != digests["is"], (name, where)
    # What was added since, for rules that exist: text forms, public keys under rule 2 alone, and what the
    # seventh version says of this file; then the objects of an emergency, what outlives it, and what the
    # eighth version says.
    added = {name: sorted(set(_vectors(name)) - set(FREEZE["files"][name])) for name in FROZEN}
    assert added == {"profile.json": ["eighth_version", "emergency", "exit", "seventh_version", "text_forms"],
                     "ed25519_edge_cases.json": ["public_keys", "public_keys_rule"],
                     "composite_signatures.json": []}
    # Two lists have grown: the contexts, by the two of a backup key and by the three of the eighth version, and
    # the cases a verifier must refuse, by two that P-384 brings: a high s, and DER that is not the shortest. Every
    # other addition is a new member.
    grown = {}
    for name in FROZEN:
        document = _vectors(name)
        grown[name] = {member: len(document[member]) for member, expected in FREEZE["files"][name].items()
                       if isinstance(expected, list) and len(document[member]) != len(expected)}
    assert grown == {"profile.json": {"contexts": 12}, "ed25519_edge_cases.json": {},
                     "composite_signatures.json": {"invalid": 19}}
    assert seventh["grown"] == {"profile.json": {"contexts": 9}, "composite_signatures.json": {"invalid": 19}}


def test_the_record_of_the_freeze_is_itself_held():
    """freeze.json could be edited along with a vector. Its own digest is
    written here, with what it covers: changing a frozen value takes
    changing this test, in plain sight."""
    assert FREEZE["commit"] == "9190880e55b1e4e2162be019498cff3d521d13c7"
    assert FREEZE["frozen_on"] == "2026-11-12"
    assert digest(FREEZE["files"]) == "3e356c189f321fd933784bdc9bb3e73fd974b4f3f62f7cbd8f33b564a16033d2"
    counted = {name: (len(members), sum(len(m) if isinstance(m, list) else 1 for m in members.values()))
               for name, members in FREEZE["files"].items()}
    assert counted == {"profile.json": (17, 91), "ed25519_edge_cases.json": (3, 33),
                       "composite_signatures.json": (8, 36)}
    assert len(FREEZE["files"]["ed25519_edge_cases.json"]["cases"]) == 31
    signatures = FREEZE["files"]["composite_signatures.json"]
    assert (len(signatures["python"]), len(signatures["go"]), len(signatures["invalid"])) == (7, 7, 17)
    # The list of what the seventh version changes is held the same way: twelve values of one file, and
    # thirty-three of another, every composite signature among them.
    assert digest(FREEZE["seventh_version"]) == "faf75b6f2c6df6da40a7b9aa449fccdc73140e98820a811370f6a975f6cdae5f"
    assert sorted(FREEZE["seventh_version"]) == ["changed", "description", "grown"]
    assert len(FREEZE["seventh_version"]["changed"]["profile.json"]) == len(SEVENTH) == 12
    assert len(FREEZE["seventh_version"]["changed"]["composite_signatures.json"]) == len(SEVENTH_SIGNATURES) == 33
    note = (ROOT / "docs" / "hybrid-signatures.md").read_text(encoding="utf-8")
    assert "frozen in this sixth version, on 12 November 2026" in note
    assert "Vectors can be added for a rule that exists." in note


def test_the_vectors_kept_as_they_were_built_are_unchanged():
    """A digest of the whole file, the same whatever its layout and its
    line endings: changing one value takes changing it here, in plain
    sight."""
    assert {name: digest(_vectors(name)) for name in KEPT} == KEPT
    assert not set(KEPT) & set(FROZEN)


def test_the_note_names_every_kind_of_frozen_value_the_seventh_version_changes():
    """The list of the freeze holds twelve values of the profile vectors.
    The paragraph of the note on the frozen values names what makes each
    of them change: the address of an account, the witness leaf, an entry
    of the key registry, and a seed, which gives the two derivations and
    the key and the address of the signer of the Mini-EVM."""
    note = (ROOT / "docs" / "hybrid-signatures.md").read_text(encoding="utf-8")
    (paragraph,) = [line for line in note.splitlines() if line.startswith("**The frozen values.**")]
    named = {"derivation": "the values a seed gives", "evm": "the key and the address of the signer of the Mini-EVM",
             "address": "the address of an account", "witness": "the witness leaf",
             "state": "an entry of the key registry"}
    assert {where.partition("[")[0].removesuffix("_registry_rule") for where in SEVENTH} == set(named)
    for kind, words in named.items():
        assert words in paragraph, kind


def test_the_guard_sees_a_change_and_lets_an_addition_pass():
    original = _vectors("profile.json")
    assert changed_outside_the_seventh_version(FREEZE, "profile.json", original) == []

    def after(change) -> list[str]:
        document = copy.deepcopy(original)
        change(document)
        return changed_outside_the_seventh_version(FREEZE, "profile.json", document)

    def one_hex_digit(document):                           # one character of one digest
        value = document["hash"][0]["digest"]
        document["hash"][0]["digest"] = ("1" if value[0] != "1" else "2") + value[1:]

    assert after(one_hex_digit) == ["hash[0]: changed"]
    # A value the seventh version lists is held to the digest the list records for it.
    assert after(lambda d: d["address"].__setitem__("address", "kn1")) == [
        "address: not the value of the seventh version"]
    assert after(lambda d: d["derivation"][1].__setitem__("comment", "added")) == [
        "derivation[1]: not the value of the seventh version"]
    assert after(lambda d: d["state"][8].__setitem__("root", "00")) == [
        "state[8]: not the value of the seventh version"]
    assert after(lambda d: d["state"][2].__setitem__("root", "00")) == ["state[2]: changed"]      # not listed
    assert after(lambda d: d.pop("witness")) == ["witness: gone"]
    assert after(lambda d: d.pop("contexts")) == ["contexts: gone"]
    assert after(lambda d: d["merkle"].pop()) == ["merkle: items gone"]
    assert after(lambda d: d.__setitem__("network_id", [d["network_id"]])) == ["network_id: changed"]
    assert after(lambda d: d.__setitem__("merkle", {"roots": d["merkle"]})) == ["merkle: items gone"]
    moved = after(lambda d: d["not_canonical"].insert(0, {"why": "a new case in front", "bytes": "00"}))
    assert moved == [f"not_canonical[{i}]: changed" for i in range(24)]
    swapped = after(lambda d: d["contexts"].reverse())
    assert swapped == [f"contexts[{i}]: changed" for i in range(7)]        # there are twelve: none stays in place
    # Additions pass: a new member, a new case at the end of a list.
    assert after(lambda d: d.__setitem__("a_new_rule_covered", [1, 2, 3])) == []
    assert after(lambda d: d["not_canonical"].append({"why": "one more refusal", "bytes": "00"})) == []
    assert after(lambda d: d["text_forms"]["accepted"].pop()) == []                # added after the freeze


# ---------------------------------------------------------------------------
# The comparison with upstream (scripts/check_vectors_upstream.py), without the network
# ---------------------------------------------------------------------------

def _heads() -> dict[str, bytes]:
    """What the head of each repository answers when nothing has moved."""
    return {upstream.head_url(entry): (VECTORS / entry["path"]).read_bytes() for entry in COPIES}


def test_the_comparison_asks_for_each_official_file_at_the_head_of_its_repository():
    assert upstream.upstream_files(SOURCES) == COPIES + ORIGINS and len(ORIGINS) == 3
    assert upstream.head_url(ENTRIES["rfc10073/testvectors.json"]) == (
        "https://raw.githubusercontent.com/lamps-wg/draft-composite-sigs/HEAD/src/testvectors.json")
    assert upstream.head_url(ENTRIES["nist-acvp/ML-DSA-sigVer-FIPS204.json"]) == (
        "https://raw.githubusercontent.com/usnistgov/ACVP-Server/HEAD/"
        "gen-val/json-files/ML-DSA-sigVer-FIPS204/internalProjection.json")
    assert upstream.head_url(ENTRIES["wycheproof/LICENSE"]) == (
        "https://raw.githubusercontent.com/C2SP/wycheproof/HEAD/LICENSE")
    assert len(_heads()) == 8
    # For an extract, the official file it is drawn from.
    assert upstream.head_url(ORIGINS[1]) == (
        "https://raw.githubusercontent.com/usnistgov/ACVP-Server/HEAD/"
        "gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json")
    # The list is a file of the repository: it cannot send the program elsewhere.
    good = ENTRIES["wycheproof/LICENSE"]
    for field, value in (("repository", "https://example.org/C2SP/wycheproof"),
                         ("repository", "https://github.com/C2SP/wycheproof/../../other"),
                         ("repository", "https://github.com/C2SP"),
                         ("repository", "http://github.com/C2SP/wycheproof"),
                         ("repository", "https://github.com/C2SP/wycheproof?x=1"),
                         ("upstream_path", "../LICENSE"), ("upstream_path", "/etc/passwd"),
                         ("upstream_path", "a//b"), ("upstream_path", "a/./b"), ("upstream_path", ""),
                         ("upstream_path", "LICENSE?ref=x"), ("upstream_path", "a b")):
        try:
            upstream.head_url({**good, field: value})
        except ValueError:
            continue
        raise AssertionError(f"accepted: {field} = {value!r}")
    for address in ("http://raw.githubusercontent.com/C2SP/wycheproof/HEAD/LICENSE",
                    "https://example.org/LICENSE", "file:///etc/passwd"):
        try:
            upstream.fetch(address)                        # refused before any connection is made
        except ValueError:
            continue
        raise AssertionError(f"fetched: {address}")


def test_the_comparison_reports_a_file_that_moved_upstream_and_changes_nothing(monkeypatch, capsys, tmp_path):
    heads = _heads()
    before = {path: path.read_bytes() for path in VECTORS.rglob("*") if path.is_file()}
    # The official files of the three extracts are not in the repository: this test plays the comparison
    # on the list without them, and the next one plays it on an extract.
    copies = {**SOURCES, "files": [entry for entry in SOURCES["files"] if "extract_of" not in entry]}
    listed = tmp_path / "SOURCES.json"
    listed.write_text(json.dumps(copies), encoding="utf-8")
    monkeypatch.setattr(upstream, "SOURCES", listed)
    assert [status for _, status, _ in upstream.compare(copies, heads.__getitem__)] == ["same"] * 8
    monkeypatch.setattr(upstream, "fetch", heads.__getitem__)
    assert upstream.main([]) == 0
    assert "The 8 official files are those at the head of their repositories." in capsys.readouterr().out

    # One file has one more case upstream.
    moved = upstream.head_url(ENTRIES["wycheproof/ed25519_test.json"])
    monkeypatch.setattr(upstream, "fetch", lambda url: heads[url] + b"\n" if url == moved else heads[url])
    assert upstream.main([]) == 1
    printed = capsys.readouterr().out
    (line,) = [line for line in printed.splitlines() if line.startswith("DIFFERENT")]
    kept = ENTRIES["wycheproof/ed25519_test.json"]
    assert "wycheproof/ed25519_test.json" in line and kept["sha256"] in line and kept["commit"] in line
    assert hashlib.sha256(heads[moved] + b"\n").hexdigest() in line
    assert printed.count("same ") == 7 and "Nothing was changed." in printed

    # The same size and other bytes is a difference too.
    flipped = bytes([heads[moved][0] ^ 1]) + heads[moved][1:]
    statuses = upstream.compare(copies, lambda url: flipped if url == moved else heads[url])
    assert [status for _, status, _ in statuses].count("DIFFERENT") == 1

    # A file that cannot be fetched is not a file that is the same.
    def unreachable(url: str) -> bytes:
        if url == moved:
            raise OSError("no route to host")
        return heads[url]

    monkeypatch.setattr(upstream, "fetch", unreachable)
    assert upstream.main([]) == 2
    assert "the comparison is not complete" in capsys.readouterr().out
    # A difference is reported even when another file cannot be fetched.
    other = upstream.head_url(ENTRIES["wycheproof/LICENSE"])
    monkeypatch.setattr(upstream, "fetch", lambda url: heads[url] + b"\n" if url == other else unreachable(url))
    assert upstream.main([]) == 1
    capsys.readouterr()
    assert upstream.main(["--help"]) == 2 and "changes nothing" in capsys.readouterr().out
    # Nothing was written: the program only reads.
    assert before == {path: path.read_bytes() for path in VECTORS.rglob("*") if path.is_file()}


def test_the_comparison_asks_for_the_official_file_of_an_extract(monkeypatch, capsys):
    """An extract is nowhere upstream. What the head of its repository must
    still answer is the official file it is drawn from: the list records
    the size and the SHA-256 of that file, which is not kept. Played on a
    small file written here, then on the list of the repository with the
    three official files out of reach."""
    head = '{\n  "algorithm": "SLH-DSA",\n  "testGroups": [\n    '
    kept = '{"tgId": 1, "parameterSet": "SLH-DSA-SHAKE-192f", "tests": [{"tcId": 1}]}'
    left = '{"tgId": 2, "parameterSet": "SLH-DSA-SHA2-128s", "tests": [{"tcId": 2}]}'
    official = (head + kept + ",\n    " + left + "\n  ]\n}\n").encode("utf-8")
    extract = extract_vectors.extract(official.decode("utf-8")).encode("utf-8")
    entry = {"path": "nist-acvp/SLH-DSA-example.json",
             "extract_of": {"upstream_path": "gen-val/json-files/SLH-DSA-example/internalProjection.json",
                            "repository": "https://github.com/usnistgov/ACVP-Server", "commit": "0" * 40,
                            "bytes": len(official), "sha256": hashlib.sha256(official).hexdigest()},
             "program": "scripts/extract_vectors.py", "drawn": "2026-12-08",
             "licence": "NIST notice (nist-acvp/NOTICE.md)",
             "bytes": len(extract), "sha256": hashlib.sha256(extract).hexdigest()}
    sources = {"files": [entry]}
    (origin,) = upstream.upstream_files(sources)
    assert origin == {"path": entry["path"], **entry["extract_of"]}
    url = upstream.head_url(origin)
    assert url == ("https://raw.githubusercontent.com/usnistgov/ACVP-Server/HEAD/"
                   "gen-val/json-files/SLH-DSA-example/internalProjection.json")
    assert upstream.compare(sources, {url: official}.__getitem__) == [
        (entry["path"], "same", f"{len(official)} bytes")]
    # The extract at the head would be a difference: what is compared is the official file.
    assert [status for _, status, _ in upstream.compare(sources, {url: extract}.__getitem__)] == ["DIFFERENT"]
    # One more group upstream, of a set that is not kept: the extract would be the same, and the file moved.
    more = b',\n    {"tgId": 3, "parameterSet": "SLH-DSA-SHA2-128f", "tests": []}\n  ]\n}\n'
    moved = official.replace(b"\n  ]\n}\n", more)
    assert moved != official and extract_vectors.extract(moved.decode("utf-8")).encode("utf-8") == extract
    ((path, status, detail),) = upstream.compare(sources, {url: moved}.__getitem__)
    assert (path, status) == (entry["path"], "DIFFERENT")
    assert f"recorded: {len(official)} bytes, sha256 {entry['extract_of']['sha256']}, commit {'0' * 40}" in detail
    assert f"at the head: {len(moved)} bytes, sha256 {hashlib.sha256(moved).hexdigest()}" in detail
    # The list of the repository: its seven copies, then the official files of its three extracts.
    heads = _heads()
    asked = []

    def copies_alone(address: str) -> bytes:
        asked.append(address)
        if address not in heads:
            raise OSError("not kept in the repository")
        return heads[address]

    monkeypatch.setattr(upstream, "fetch", copies_alone)
    assert upstream.main([]) == 2
    printed = capsys.readouterr().out
    assert printed.count("same ") == 8 and "the comparison is not complete" in printed
    assert asked == list(heads) + [upstream.head_url(origin) for origin in ORIGINS] and len(asked) == 11
    for extracted in EXTRACTS:
        assert f"unreachable {extracted['path']}: OSError: not kept in the repository" in printed


def test_a_workflow_runs_the_comparison_every_month_and_can_write_nothing():
    workflow = (ROOT / ".github" / "workflows" / "vectors.yml").read_text(encoding="utf-8")
    assert re.search(r'^\s+- cron: "\d+ \d+ \d+ \* \*"', workflow, re.M)             # one day a month
    assert "workflow_dispatch:" in workflow
    assert re.search(r"^permissions:\n  contents: read\n", workflow, re.M) and "write" not in workflow
    assert "run: python scripts/check_vectors_upstream.py" in workflow
    assert "pip install" not in workflow                                           # the standard library alone
    # Actions are pinned to a commit, as in the other workflows.
    used = re.findall(r"uses: (\S+)", workflow)
    assert used and all(re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", action) for action in used)
    others = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    # The other use of the official files in the continuous integration: the Go program reads them.
    assert "run: go run profile_check.go -official .." in others
    assert "run: go run profile_check.go profile.json ed25519_edge_cases.json composite_signatures.json" in others


if __name__ == "__main__":
    # The record of the freeze, recomputed from the files of that commit in the git history.
    def at_the_freeze(name: str) -> dict:
        shown = subprocess.run(["git", "show", f"{FREEZE['commit']}:tests/vectors/kern/{name}"],
                               cwd=ROOT, capture_output=True, check=True)
        return json.loads(shown.stdout.decode("utf-8"))

    recomputed = {name: manifest_of(at_the_freeze(name)) for name in FROZEN}
    same = recomputed == FREEZE["files"]
    print(f"commit {FREEZE['commit']}: kern/freeze.json is {'what' if same else 'NOT what'} its three files give")
    sys.exit(0 if same else 1)
