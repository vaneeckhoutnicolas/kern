# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The cryptographic inventory describes the code, not an intention.

docs/cryptographic-inventory.md lists every cryptographic primitive Kern
uses, what a quantum computer would do to each, and what the planned
hybrid signatures would cost. A list like that goes stale silently: one
more hash domain or one more library, and it is wrong. These tests read
the code through its syntax tree (imports and hash calls) and compare it
with the inventory and with the formats frozen in docs/api-stability.md.

They also keep the public texts honest: while every signature is plain
Ed25519, the inventory and the README must say that no part of Kern is
post-quantum, and any other line that mentions quantum computers has to
link to the inventory, where that status is stated. The design note on
hybrid signatures is the one other page allowed to discuss the subject,
for as long as it says at its top that nothing in it is implemented.

The signature mechanism of that note, the functions of its profile, the
schemas of what is signed and what travels, the state of structure
version 1 and what a block does to it are written, in kern/composite.py,
kern/keys.py, kern/schemas.py, kern/state.py and kern/transition.py. They
count here as what they are: code the node does not use. A test fails
the day something imports them, which is the day the inventory and the
status change. kern/slhdsa.py, the signature of FIPS 205 for two
parameter sets, counts the same way.
"""

from __future__ import annotations

import ast
import json
import re
import tomllib
from pathlib import Path

from kern.crypto import (
    PREFIX_ADDRESS,
    PREFIX_PUBKEY,
    PREFIX_SIGNATURE,
    KernKeypair,
    b58check_encode,
    verify,
)
from kern.transaction import make_transfer

ROOT = Path(__file__).resolve().parent.parent
INVENTORY = ROOT / "docs" / "cryptographic-inventory.md"
DESIGN = ROOT / "docs" / "hybrid-signatures.md"
STABILITY = ROOT / "docs" / "api-stability.md"
README = ROOT / "README.md"

# The sentence the inventory and the README carry for as long as it is true.
STATUS = "No part of Kern is post-quantum today."


# ---------------------------------------------------------------------------
# Reading the code
# ---------------------------------------------------------------------------

def _sources(*packages: str) -> list[Path]:
    return [p for pkg in packages for p in sorted((ROOT / pkg).rglob("*.py"))]


def _rel(path: Path) -> str:
    return path.relative_to(ROOT).as_posix()


def _enclosing_functions(tree: ast.AST) -> dict[ast.AST, str]:
    """Name of the innermost function around every node."""
    owner: dict[ast.AST, str] = {}

    def walk(node: ast.AST, current: str) -> None:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            current = node.name
        owner[node] = current
        for child in ast.iter_child_nodes(node):
            walk(child, current)

    walk(tree, "<module>")
    return owner


def _constant_keywords(call: ast.Call) -> dict[str, object]:
    return {k.arg: (k.value.value if isinstance(k.value, ast.Constant) else ...)
            for k in call.keywords if k.arg}


def _hash_calls() -> list[dict]:
    """Every hash computation in kern/: hashlib calls, and calls of the
    blake2b256 helper of kern.crypto. The helper's own body (a key passed
    through as a variable) is skipped: its callers are what matters."""
    found = []
    for path in _sources("kern"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        owner = _enclosing_functions(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            kw = _constant_keywords(node)
            if (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                    and func.value.id == "hashlib"):
                algo = func.attr
                if algo == "new":
                    assert node.args and isinstance(node.args[0], ast.Constant), _rel(path)
                    algo = str(node.args[0].value)
                size = kw.get("digest_size")
                key = kw.get("key")
            elif isinstance(func, ast.Name) and func.id == "blake2b256":
                algo, size, key = "blake2b", 32, kw.get("key")
            else:
                continue
            if key is ...:                       # kern.crypto.blake2b256 itself
                assert owner[node] == "blake2b256", (_rel(path), owner[node])
                continue
            found.append({
                "file": _rel(path), "function": owner[node], "algo": algo,
                "bytes": size, "key": key.decode() if isinstance(key, bytes) else None,
            })
    return found


def _keyed_domains() -> dict[str, int]:
    """BLAKE2b domain key -> output size in bits, as the code has them."""
    domains: dict[str, int] = {}
    for call in _hash_calls():
        if call["key"] is None:
            continue
        assert call["algo"] == "blake2b", call
        bits = call["bytes"] * 8
        assert domains.setdefault(call["key"], bits) == bits, call
    return domains


def _imports(path: Path) -> set[str]:
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    return names


def _kern_modules(path: Path) -> set[str]:
    """The modules of the package `kern` that a file imports, each by its
    first name: `crypto` for `import kern.crypto`, `from kern.crypto import
    verify`, `from kern import crypto`, and inside the package for
    `from .crypto import verify` and `from . import crypto`."""
    parts = path.relative_to(ROOT).parts
    depth = len(parts) - 2 if parts[0] == "kern" else None        # kern/x.py: 0, kern/evm/x.py: 1
    found: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found.update(alias.name.split(".")[1] for alias in node.names
                         if alias.name.startswith("kern.") )
        elif isinstance(node, ast.ImportFrom):
            module = node.module.split(".") if node.module else []
            if node.level == 0 and module[:1] == ["kern"]:
                found.update(module[1:2] or [alias.name for alias in node.names])
            elif depth is not None and node.level == depth + 1:   # relative, and it reaches the top of the package
                found.update(module[:1] or [alias.name for alias in node.names])
    return found


def _section(text: str, heading: str) -> str:
    """The body of the markdown section whose heading starts with `heading`."""
    level = len(heading) - len(heading.lstrip("#"))
    start = text.index("\n" + heading) + 1
    end = re.compile(r"^#{1,%d} " % level, re.M).search(text, start + len(heading))
    return text[start:end.start() if end else len(text)]


def _inventory() -> str:
    return INVENTORY.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Hash functions and their domains
# ---------------------------------------------------------------------------

DOMAIN_ROW = re.compile(r"^\| `(kern\.[a-z0-9_.]+)` \| (\d+) bits \|", re.M)


def test_inventory_lists_every_hash_domain_with_its_size():
    """Both ways: a domain added to the code must be added to the table,
    and a row that no longer matches any code must go."""
    documented = {key: int(bits) for key, bits in DOMAIN_ROW.findall(_inventory())}
    assert documented == _keyed_domains()


def test_api_stability_names_only_hash_domains_that_exist():
    """It used to list kern.tx.hash, kern.block.hash and kern.trie.node,
    which the code has never used: an alternative client built from that
    table would compute different hashes."""
    section = _section(STABILITY.read_text(encoding="utf-8"), "### 2.6 Hash function")
    documented = {key: int(bits) for key, bits in DOMAIN_ROW.findall(section)}
    code = _keyed_domains()
    assert documented, "the table of section 2.6 is gone"
    assert documented == {key: code.get(key) for key in documented}
    # The identities every client must reproduce are in the frozen table.
    assert {"kern.tx", "kern.block", "kern.merkle", "kern.state", "kern.addr"} <= set(documented)
    assert "cryptographic-inventory.md" in section


def test_hash_algorithms_and_unkeyed_uses_are_the_documented_ones():
    calls = _hash_calls()
    assert {c["algo"] for c in calls} == {"blake2b", "sha256", "sha3_256", "ripemd160", "sha512", "sha3_384",
                                          "shake_256"}
    # SHA-512 and SHA3-384 are the functions of the release in preparation. Each is called in one
    # place, in two of the modules that the node does not use (section 1.7 of the inventory).
    # SHAKE256 is called in one place too, in the sixth module of that section: every hash of
    # kern/slhdsa.py is that call.
    assert [(c["file"], c["function"]) for c in calls if c["algo"] == "shake_256"] == [("kern/slhdsa.py", "_shake")]
    assert {(c["file"], c["function"]) for c in calls if c["algo"] == "sha512"} == {
        ("kern/composite.py", "message_representative")}
    assert {(c["file"], c["function"]) for c in calls if c["algo"] == "sha3_384"} == {("kern/keys.py", "H")}
    unkeyed = {(c["file"], c["function"], c["bytes"])
               for c in calls if c["algo"] == "blake2b" and c["key"] is None}
    assert unkeyed == {
        ("kern/crypto.py", "b58check_encode", 32),       # checksum, first 4 bytes
        ("kern/crypto.py", "b58check_decode", 32),
        ("kern/consensus.py", "select_proposer", 8),     # public proposer draw
        ("kern/evm/frames.py", "_precompile_blake2f", 64),   # placeholder at 0x09
    }
    inventory = _inventory()
    for name in ("BLAKE2b", "SHA-256", "SHA3-256", "RIPEMD-160", "Keccak-256",
                 "`select_proposer`", "checksum", "0x09", "SHA-512", "SHA3-384", "SHAKE256"):
        assert name in inventory, name
    # Review of 12 November 2026: collision search by a quantum computer has
    # a generic bound of its own, which the inventory used to wave away.
    assert "2^(n/3)" in inventory and "no practical gain" not in inventory


# ---------------------------------------------------------------------------
# Signatures, keys and libraries
# ---------------------------------------------------------------------------

def test_signatures_are_plain_ed25519_from_a_32_byte_seed():
    from nacl.signing import SigningKey

    seed = bytes(range(32))
    kp = KernKeypair.from_seed(seed)
    assert kp.public_key == bytes(SigningKey(seed).verify_key)     # RFC 8032 derivation
    signature = kp.sign(b"kern")
    assert (len(kp.public_key), len(signature)) == (32, 64)
    assert verify(kp.public_key, b"kern", signature)
    assert not verify(kp.public_key, b"kern", signature + b"\x00")
    assert STATUS in _inventory()
    assert STATUS in README.read_text(encoding="utf-8")


def test_only_the_listed_libraries_do_cryptography():
    watched = {"hashlib", "hmac", "secrets", "ssl", "random", "nacl", "py_ecc",
               "cryptography", "Crypto", "Cryptodome", "ecdsa", "coincurve", "blst",
               "oqs", "pqcrypto", "sha3", "blake3", "jwt", "passlib", "bcrypt"}
    users: dict[str, set[str]] = {}
    for path in _sources("kern", "kern_explorer"):
        for module in _imports(path) & watched:
            users.setdefault(module, set()).add(_rel(path))
    assert set(users) == {"hashlib", "hmac", "nacl", "py_ecc", "random", "cryptography"}
    assert users["nacl"] == {"kern/crypto.py", "kern/evm/frames.py", "kern/composite.py"}
    assert users["py_ecc"] == {"kern/evm/bn254.py", "kern/zk_claims.py"}
    assert users["random"] == {"kern/fuzzing.py"}                  # seeded test generators
    assert users["cryptography"] == {"kern/composite.py"}          # ML-DSA
    assert users["hmac"] == {"kern/keys.py", "kern/slhdsa.py"}     # key derivation; a comparison of byte strings
    assert {"kern/composite.py", "kern/keys.py", "kern/slhdsa.py"} <= users["hashlib"]
    assert _imports(ROOT / "kern" / "slhdsa.py") == {"__future__", "hashlib", "hmac"}      # and nothing else
    inventory = _inventory()
    libraries = _section(inventory, "### 1.5 Libraries")
    for module in ("nacl", "py_ecc", "random", "cryptography", "hmac"):
        for name in users[module]:
            assert f"`{name}`" in libraries, name
    assert "| `cryptography` (OpenSSL) | ML-DSA-65" in libraries and "| `hmac` (Python standard library) |" in libraries
    assert "SHA-512, SHA3-384 and SHAKE256 in three modules of section 1.7" in libraries

    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    declared = {re.split(r"[<>=!~\[ ]", d, maxsplit=1)[0].lower().replace("_", "-")
                for d in project["dependencies"]}
    known = {"pynacl", "py-ecc", "cryptography", "pycryptodome", "pycryptodomex", "ecdsa",
             "coincurve", "blspy", "liboqs-python", "pqcrypto", "pyopenssl", "blake3"}
    assert declared & known == {"pynacl", "py-ecc", "cryptography"}
    assert "PyNaCl" in inventory and "py_ecc" in inventory
    # requirements.txt, which the image and the audit of dependencies read, declares the same.
    required = {re.split(r"[<>=!~\[ ]", line, maxsplit=1)[0].lower().replace("_", "-")
                for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").split()}
    assert required == declared
    # What the modules of section 1.7 rely on is never allowed to be older: ML-DSA is in
    # `cryptography` from version 48, and PyNaCl ships a corrected libsodium from 1.6.2.
    # The lowest version allowed moves up with the releases; these are its own floors.
    lowest = {name.lower(): tuple(int(part) for part in version.split("."))
              for name, version in (re.fullmatch(r"([\w.-]+)>=([\d.]+)", d).groups()
                                    for d in project["dependencies"])}
    assert lowest["cryptography"] >= (48,) and lowest["pynacl"] >= (1, 6, 2)
    assert "from version 48" in inventory and "from version 1.6.2" in inventory and "CVE-2025-69277" in inventory


def test_the_node_does_not_use_the_modules_of_the_release_in_preparation():
    """kern/composite.py, kern/keys.py, kern/schemas.py, kern/state.py and
    kern/transition.py are in the repository and the chain still signs
    with Ed25519 and hashes with BLAKE2b: nothing imports them, apart from
    each one using those before it. The day this fails is the day the
    formats change, and the inventory with them. kern/slhdsa.py is in the
    repository the same way: it imports nothing of Kern, and one module
    imports it, kern/keys.py, which builds the backup key of an identity
    with it (seventh version of the profile). kern/transition.py asks the
    interpreter of the node what the language says of a contract: it
    imports kern/skald, and nothing imports it."""
    preparation = ("kern/composite.py", "kern/keys.py", "kern/schemas.py", "kern/state.py", "kern/transition.py",
                   "kern/slhdsa.py")
    users: dict[str, set[str]] = {}
    sources = _sources("kern", "kern_explorer", "scripts", "networks", "kern_site")
    assert len(sources) > 40 and set(preparation) <= {_rel(path) for path in sources}
    for path in sources:
        for module in _kern_modules(path) & {"composite", "keys", "schemas", "state", "transition", "slhdsa"}:
            users.setdefault(module, set()).add(_rel(path))
        if _rel(path) not in preparation:                                # nor by a name built at run time
            text = path.read_text(encoding="utf-8")
            # `kern.state` is also the key under which the chain of today hashes its state. That key is a
            # string of bytes, written once, and no name of a module.
            text = text.replace('b"kern.state"', "")
            for name in ("kern.composite", "kern.keys", "kern.schemas", "kern.state", "kern.transition",
                         "kern.slhdsa"):
                assert name not in text, (_rel(path), name)
    assert users == {"composite": {"kern/keys.py"}, "slhdsa": {"kern/keys.py"},
                     "keys": {"kern/schemas.py", "kern/state.py", "kern/transition.py"},
                     "schemas": {"kern/state.py", "kern/transition.py"}, "state": {"kern/transition.py"}}
    assert "transition" not in users                                     # the last of the chain: nothing imports it
    assert [_rel(path) for path in sources if 'b"kern.state"' in path.read_text(encoding="utf-8")] == ["kern/chain.py"]
    # The helper sees the imports the node really makes, in each of their spellings.
    assert {"crypto", "transaction"} <= _kern_modules(ROOT / "kern" / "block.py")           # from .crypto import
    assert "failpoints" in _kern_modules(ROOT / "kern" / "node.py")                         # from . import
    assert "evm" in _kern_modules(ROOT / "kern" / "fuzzing.py")                             # from kern.evm import
    assert _kern_modules(ROOT / "kern" / "keys.py") == {"composite", "nesting", "slhdsa"}     # and a helper of the node
    assert _kern_modules(ROOT / "kern" / "schemas.py") == {"keys", "nesting"}
    assert _kern_modules(ROOT / "kern" / "state.py") == {"keys", "nesting", "schemas"}
    assert _kern_modules(ROOT / "kern" / "transition.py") == {"keys", "schemas", "skald", "state"}
    assert _kern_modules(ROOT / "kern" / "slhdsa.py") == set()
    section = _section(_inventory(), "### 1.7 ")
    assert all(name in section for name in preparation)
    assert "Five modules of the release in preparation are in the repository." in section
    link = "- [`kern/transition.py`](https://github.com/vaneeckhoutnicolas/kern/blob/main/kern/transition.py)"
    assert link in section
    assert ("A sixth module is written as well, and the node does not use it either: `kern/keys.py` alone imports "
            "it, to build the backup key of an identity.") in section
    assert "Nothing in the node, the wallet, the explorer or the scripts imports them" in section
    assert "Nothing of the plan is in the node." in _inventory().split("\n## ", 1)[0]
    assert STATUS in _inventory()


# The three functions of kern/transition.py through which a block is read with a verifier its caller gives:
# the vectors, whose signatures are fillers, are read that way.
READINGS = ("apply_verified_by", "transition_verified_by", "begin_verified_by")
# What else of that module the node does not name: the class that verifies and the class a block is built with,
# which take a verifier, and four functions that the families of the vectors read one part of a block with, and
# that verify no signature. Every name of the module that begins with an underscore is not named either.
UNNAMED = ("Verifier", "Building", "charge", "first_keys", "rotate", "slash")
# Within the module, the functions that may name a reading: those that read a block with the module's verifier.
READ_WITHIN = ("apply", "transition", "apply_verified_by")
# The names a source gives the module when it does not say: those the tests and the pages use.
SPOKEN = ("transition", "kern_transition")


def _named(node: ast.AST) -> str | None:
    """The name a call or a reference uses: `f` in `f(...)` and in
    `module.f(...)`, whatever the module."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _the_module(tree: ast.AST) -> tuple[set[str], set[str]]:
    """The names a source binds to kern.transition, and those it binds to
    the package `kern`, through which `kern.transition` is reached."""
    module, package = set(SPOKEN), set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "kern.transition" and alias.asname:
                    module.add(alias.asname)
                elif alias.name == "kern" or alias.name.startswith("kern."):
                    package.add(alias.asname or "kern")
        elif isinstance(node, ast.ImportFrom) and node.module in ("kern", None) and (node.module or node.level):
            module |= {alias.asname or alias.name for alias in node.names if alias.name == "transition"}
    return module, package


def _is_the_module(node: ast.AST, module: set[str], package: set[str]) -> bool:
    if isinstance(node, ast.Name):
        return node.id in module
    return isinstance(node, ast.Attribute) and node.attr == "transition" and isinstance(node.value, ast.Name) \
        and node.value.id in package


def _from_the_module(node: ast.ImportFrom) -> bool:
    """An import of names from kern.transition, absolute or relative."""
    return node.module in ("kern.transition", "transition") and (node.module == "kern.transition" or node.level > 0)


def _reads_without_signatures(source: str, path: str = "kern/node.py") -> list[str]:
    """What in a source reads a block with a verifier other than the one of
    kern/transition.py, or could. Outside that module: a reference to one
    of READINGS, an import of one of them under any name, a call of
    `apply`, `transition` or `begin` that gives an argument `signatures`
    or `verifier`, or arguments by `**`, and a block made with `Building`
    itself; and, of the module, a name that begins with an underscore or
    one of UNNAMED, an import of such a name or of every name, `getattr`,
    `setattr`, `delattr` or `vars` on it, an assignment to an attribute
    `verifier`, and the module imported by its name as a text. Within the
    module, a reading is named only by the functions of READ_WITHIN, and
    `Building` is made only by `begin` and `begin_verified_by`. The call
    is what is looked for, not the word: `signatures` is also the member
    of a certificate, which kern/bft.py gives a certificate by that name."""
    tree = ast.parse(source)
    owner = _enclosing_functions(tree)
    within = path == "kern/transition.py"
    module, package = _the_module(tree)
    found = []

    def refuse(node: ast.AST, why: str) -> None:
        found.append(f"line {node.lineno}: {why}")

    for node in ast.walk(tree):
        if isinstance(node, (ast.Name, ast.Attribute)) and _named(node) in READINGS:
            if not (within and owner[node] in READ_WITHIN):
                refuse(node, _named(node) or "")
        if isinstance(node, ast.Call) and _named(node.func) == "Building":
            if not (within and owner[node] in ("begin", "begin_verified_by")):
                refuse(node, "a block made without `begin`")
        if within:
            continue
        if isinstance(node, ast.ImportFrom):
            names = {alias.name for alias in node.names}
            if names & set(READINGS):
                refuse(node, "import")
            if _from_the_module(node) and ("*" in names or names & set(UNNAMED)
                                           or any(name.startswith("_") for name in names)):
                refuse(node, "import of what the node does not name")
        elif isinstance(node, ast.Attribute) and _is_the_module(node.value, module, package) and (
                node.attr.startswith("_") or node.attr in UNNAMED):
            refuse(node, f"the module's {node.attr}")
        elif isinstance(node, ast.Call):
            name = _named(node.func)
            given = {keyword.arg for keyword in node.keywords}
            if name in ("apply", "transition", "begin") and ({"signatures", "verifier"} & given or None in given):
                refuse(node, f"{name} with an argument that verifies otherwise")
            if isinstance(node.func, ast.Name) and name in ("getattr", "setattr", "delattr", "vars") and node.args \
                    and _is_the_module(node.args[0], module, package):
                refuse(node, f"{name} on the module")
            if name in ("setattr", "delattr") and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) \
                    and node.args[1].value in ("verifier", "_verifier"):
                refuse(node, f"{name} of a verifier")
            if name in ("import_module", "__import__") and node.args and isinstance(node.args[0], ast.Constant) \
                    and str(node.args[0].value).endswith("transition"):
                refuse(node, "the module imported by its name")
        elif isinstance(node, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            for target in targets:
                for part in (target.elts if isinstance(target, (ast.Tuple, ast.List)) else [target]):
                    if isinstance(part, ast.Attribute) and part.attr in ("verifier", "_verifier"):
                        refuse(node, "a verifier given after the fact")
    return found


def test_nothing_in_the_node_reads_a_block_without_its_signatures():
    """kern/transition.py verifies every signature of a block in `apply`,
    `transition` and `begin`, which take no argument that turns a
    verification off. The vectors of tests/vectors/kern/schemas.json,
    whose signatures are fillers, are read through three functions apart,
    each with a verifier that the tests define. Nothing in the node, the
    explorer, the scripts or the networks names one of the three, gives
    `apply`, `transition` or `begin` an argument that would verify
    otherwise, makes a block to build without `begin`, or reaches what
    the module keeps for itself: the syntax tree of every file is read for
    the call, not for the word. The module holds no other way in: the
    verifier of a block that is built is its own, given once, and every
    function of the module that takes a verifier is private and reached
    only from the functions named for that."""
    import inspect

    from kern import transition
    for name in ("apply", "transition"):
        assert tuple(inspect.signature(getattr(transition, name)).parameters) == (
            "network_id", "state", "block", "language"), name
        assert tuple(inspect.signature(getattr(transition, name + "_verified_by")).parameters) == (
            "verifier", "network_id", "state", "block", "language"), name
    assert tuple(inspect.signature(transition.begin).parameters) == ("network_id", "state", "proposer", "language")
    assert tuple(inspect.signature(transition.begin_verified_by).parameters) == (
        "verifier", "network_id", "state", "proposer", "language")
    # The functions that take a verifier: the three readings, and private ones that only they and a block that
    # is built reach. No attribute of a block that is built is a verifier a caller would set.
    tree = ast.parse((ROOT / "kern" / "transition.py").read_text(encoding="utf-8"))
    taking = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
              and "verifier" in [argument.arg for argument in node.args.args]}
    assert taking - {"__init__"} == set(READINGS) | {"_charged", "_taken", "_operate"}
    owner = _enclosing_functions(tree)
    callers = {name: {owner[node] for node in ast.walk(tree) if isinstance(node, ast.Call)
                      and _named(node.func) == name} for name in taking if name.startswith("_")}
    building = {node.name for node in ast.walk(tree) if isinstance(node, ast.ClassDef) and node.name == "Building"
                for node in node.body if isinstance(node, ast.FunctionDef)}
    assert all(found <= {"transition_verified_by"} | building | set(callers) for found in callers.values()), callers
    assert not hasattr(transition, "_apply") and not hasattr(transition, "_transition")
    sources = _sources("kern", "kern_explorer", "scripts", "networks")
    assert len(sources) > 40 and ROOT / "kern" / "transition.py" in sources
    for path in sources:
        assert _reads_without_signatures(path.read_text(encoding="utf-8"), _rel(path)) == [], _rel(path)
    # Where the certificates of today are made, `signatures` is the name of a member: the reading sees it, and
    # it is no call of what judges a block.
    bft = (ROOT / "kern" / "bft.py").read_text(encoding="utf-8")
    assert [node for node in ast.walk(ast.parse(bft)) if isinstance(node, ast.keyword) and node.arg == "signatures"]
    # The reading sees each way of giving the argument back, or of reading a block otherwise, and lets through
    # what is not one.
    for given in ("transition.apply_verified_by(fillers, network_id, state, block)",
                  "from kern.transition import begin_verified_by as begin",
                  "from kern import transition\nread = transition.transition_verified_by",
                  "kern_transition.apply(network_id, state, block, signatures=False)",
                  "transition(network_id, state, block, None, signatures=False)",
                  "building = begin(network_id, state, proposer, verifier=lenient)",
                  "building = transition.Building(network_id, state, proposer, None, lenient)",
                  "getattr(transition, 'apply_verified_by')(fillers, n, s, b)",
                  "getattr(transition, 'apply_' + 'verified_by')(fillers, n, s, b)",
                  "vars(transition)['transition_verified_by'](fillers, n, s, b)",
                  "transition._apply(lenient, n, s, b, None)",
                  "transition._transition(lenient, n, s, b, None)",
                  "transition._VERIFIED = lenient",
                  "transition.Verifier.transaction = lambda *a: True",
                  "b = transition.begin(n, s, p)\nb.verifier = lenient",
                  "b = transition.begin(n, s, p)\nb._verifier = lenient",
                  "setattr(b, 'verifier', lenient)",
                  "transition.apply(n, s, b, **{'verifier': lenient})",
                  "transition.slash(tables, reports)",
                  "transition.rotate(n, before, txs)",
                  "transition.charge(state, proposer, txs)",
                  "transition.first_keys(n, before, txs)",
                  "from kern.transition import *\napply_verified_by(f, n, s, b)",
                  "from kern.transition import slash",
                  "from kern.transition import _transition",
                  "import kern.transition as kt\nkt._apply(lenient, n, s, b, None)",
                  "import kern.transition\nkern.transition._VERIFIED = lenient",
                  "from kern import transition as t\ngetattr(t, 'begin_verified_by')",
                  "from . import transition as engine\nengine.slash(tables, reports)",
                  "import importlib\nm = importlib.import_module('kern.transition')"):
        assert _reads_without_signatures(given), given
    for given in ("QuorumCertificate(kind=kind, level=level, round=round_, block_hash=h, signatures=signatures)",
                  "transition.apply(network_id, state, block, language)",
                  "building = transition.begin(network_id, state, proposer)",
                  "signatures = certificate.signatures",
                  "transition.header_rule(network_id, state, parent, header)",
                  "slash(tables, reports)",
                  "chain.rotate(keys)",
                  "self.verifier_url = url",
                  "getattr(config, 'apply_delay', 0)",
                  "Verifier.verify(root, address, account_state, proof)"):
        assert _reads_without_signatures(given) == [], given
    assert _reads_without_signatures("def begin(n, s, p, l=None):\n    return Building(n, s, p, l, VERIFIED)",
                                     "kern/transition.py") == []
    assert _reads_without_signatures("def apply(n, s, b, l=None):\n    return apply_verified_by(VERIFIED, n, s, b, l)",
                                     "kern/transition.py") == []
    assert _reads_without_signatures("def offer(n, s, p, l=None):\n    return Building(n, s, p, l, VERIFIED)",
                                     "kern/transition.py")
    assert _reads_without_signatures("def read(n, s, b):\n    return apply_verified_by(LENIENT, n, s, b)",
                                     "kern/transition.py")


def test_api_stability_gives_the_real_prefixes_and_lengths():
    """It gave 0x0142, 0x0d0f and 0x097f, and signatures of 100+ characters."""
    section = _section(STABILITY.read_text(encoding="utf-8"), "### 2.5 Address format")
    assert set(re.findall(r"0x[0-9a-f]+", section)) == {
        "0x" + PREFIX_ADDRESS.hex(), "0x" + PREFIX_PUBKEY.hex(), "0x" + PREFIX_SIGNATURE.hex()}
    assert 'digest_size=20, key="kern.addr"' in section
    for seed in (bytes(32), bytes(range(32)), b"\xff" * 32):
        kp = KernKeypair.from_seed(seed)
        signature = kp.sign_b58(b"kern")
        assert kp.address.startswith("kn1")
        assert kp.public_key_b58.startswith("9XY") and signature.startswith("9XZL")
        for value, what in ((kp.address, "Addresses"), (kp.public_key_b58, "Public keys"),
                            (signature, "Signatures")):
            assert re.search(rf"^{what} are [^.]*\b{len(value)} characters", section, re.M), what


# ---------------------------------------------------------------------------
# What hybrid signatures would cost
# ---------------------------------------------------------------------------

# FIPS 204, table 2: public key and signature sizes in bytes.
ML_DSA = {"ML-DSA-44": (1312, 2420), "ML-DSA-65": (1952, 3309)}
ED25519 = (32, 64)
# The classical component of the profile: a point of P-384 uncompressed, and the longest DER signature.
P384 = (97, 103)


def _encoded_length(prefix: bytes, payload_bytes: int) -> int:
    lengths = {len(b58check_encode(prefix, bytes([fill]) * payload_bytes)) for fill in (0, 0x5A, 0xFF)}
    assert len(lengths) == 1, lengths                     # does not depend on the content
    return lengths.pop()


def _reference_transfer():
    sender = KernKeypair.from_seed(bytes(range(32)))
    recipient = KernKeypair.from_seed(bytes(range(1, 33)))
    tx = make_transfer(sender, recipient.address, amount=1_000_000, nonce=1)
    tx.chain_id = "kern-devnet-placeholder"               # as the wallet does, then signs again
    tx.sign(sender)
    assert tx.verify_signature()
    return tx


def _measured_sizes() -> dict[str, list[int | None]]:
    """Rows of the cost table: today, hybrid with ML-DSA-44, hybrid with
    ML-DSA-65. A hybrid key or signature is the one of P-384, the key
    uncompressed and the signature at its longest, followed by the ML-DSA
    one, encoded as today."""
    tx = _reference_transfer()
    full = len(json.dumps(tx.to_dict(), sort_keys=True, separators=(",", ":")).encode())
    key_now, sig_now = len(tx.sender_pubkey), len(tx.signature or "")
    rows: dict[str, list[int | None]] = {
        "Public key, bytes": [ED25519[0]],
        "Signature, bytes": [ED25519[1]],
        "Public key, encoded characters": [key_now],
        "Signature, encoded characters": [sig_now],
        "Transfer, signed payload": [tx.encoded_size()],
        "Transfer, complete": [full],
        "Transfer, complete, key kept in the account": [None],
        "Certificate of 4 signatures": [4 * sig_now],
        "Certificate of 30 signatures": [30 * sig_now],
        "Certificate of 100 signatures": [100 * sig_now],
    }
    for pk, sig in ML_DSA.values():
        key_chars = _encoded_length(PREFIX_PUBKEY, P384[0] + pk)
        sig_chars = _encoded_length(PREFIX_SIGNATURE, P384[1] + sig)
        rows["Public key, bytes"].append(P384[0] + pk)
        rows["Signature, bytes"].append(P384[1] + sig)
        rows["Public key, encoded characters"].append(key_chars)
        rows["Signature, encoded characters"].append(sig_chars)
        rows["Transfer, signed payload"].append(tx.encoded_size() - key_now + key_chars)
        rows["Transfer, complete"].append(full - key_now + key_chars - sig_now + sig_chars)
        rows["Transfer, complete, key kept in the account"].append(full - key_now - sig_now + sig_chars)
        for n in (4, 30, 100):
            rows[f"Certificate of {n} signatures"].append(n * sig_chars)
    return rows


def test_the_cost_table_is_recomputed_from_the_code():
    section = _section(_inventory(), "## 4. ")
    assert list(ML_DSA) == re.findall(r"ML-DSA-\d+", section.split("\n|---", 1)[0].rsplit("\n", 1)[-1])
    for label, expected in _measured_sizes().items():
        row = re.search(rf"^\| {re.escape(label)} \|(.*)\|$", section, re.M)
        assert row, f"no row {label!r} in the cost table"
        cells = [c.strip().replace(",", "") for c in row.group(1).split("|")]
        assert [int(c) if c.isdigit() else None for c in cells] == expected, label


def test_size_accounting_leaves_the_signature_out_as_the_inventory_says():
    """The fee floor and the block size cap use encoded_size(). The inventory
    lists this as a point to settle before signatures weigh kilobytes: when
    the accounting changes, this test and that paragraph change with it."""
    tx = _reference_transfer()
    assert tx.encoded_size() == len(tx._signed_payload())
    assert (tx.signature or "").encode() not in tx._signed_payload()
    assert "`encoded_size()`" in _section(_inventory(), "## 4. ")


# ---------------------------------------------------------------------------
# Public texts
# ---------------------------------------------------------------------------

def _public_texts() -> list[Path]:
    return ([README]
            + sorted((ROOT / "docs").rglob("*.md"))
            + sorted((ROOT / "kern_site").glob("*.html"))
            + sorted((ROOT / "scripts" / "brief").glob("*.html")))


def test_every_mention_of_quantum_computers_links_to_the_inventory():
    """A sentence about quantum resistance, anywhere in the public texts,
    must send the reader to the page that states the current status. The
    design note is exempt because its first lines do exactly that: the
    seventh version of its profile is frozen and replaces the sixth, and
    neither is an implementation."""
    design = DESIGN.read_text(encoding="utf-8")
    opening = design.split("\n## ", 1)[0]
    assert "Seventh version of the profile, frozen on 25 December 2026 after its reviews" in opening
    assert "the sixth, frozen on 12 November 2026" in opening
    assert "Nothing in this note is implemented." in opening
    assert "cryptographic-inventory.md" in opening
    assert "no part of Kern is post-quantum" in opening
    loose = []
    for path in _public_texts():
        if path in (INVENTORY, DESIGN):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            text = line.lower().replace("quantum-cortex", "")      # the sibling repository
            if "quantum" in text and "cryptographic-inventory" not in text:
                loose.append(f"{_rel(path)}:{number}")
    assert not loose, loose


def test_the_inventory_can_be_found():
    assert "docs/cryptographic-inventory.md" in README.read_text(encoding="utf-8")
    nav = (ROOT / "mkdocs.yml").read_text(encoding="utf-8")
    assert re.search(r"^\s+- [^:\n]+: cryptographic-inventory\.md$", nav, re.M)
    stability = STABILITY.read_text(encoding="utf-8")
    assert "cryptographic-inventory.md" in _section(stability, "### 2.7 Signature scheme")
    # The inventory names the test that checks it, and the claims it refuses.
    inventory = _inventory()
    assert "tests/test_crypto_inventory.py" in inventory
    assert "## 5. What Kern does not claim" in inventory
    # The plan of the inventory and the design that details it point at each other,
    # and agree on what the reviews of 12 November 2026 decided.
    plan = _section(inventory, "## 3. ")
    assert "hybrid-signatures.md" in plan
    design = DESIGN.read_text(encoding="utf-8")
    for decided in ("SHA3-384", "384 bits", "HKDF-SHA-512", "32 random bytes"):
        assert decided in plan, decided
    for decided in ("SHA3-384", "384 bits", "HKDF-SHA-512", "`network_id`"):
        assert decided in design, decided
    assert "256-bit addresses" not in plan and "256 bits for the addresses" not in design
    assert re.search(r"^\s+- [^:\n]+: hybrid-signatures\.md$", nav, re.M)
