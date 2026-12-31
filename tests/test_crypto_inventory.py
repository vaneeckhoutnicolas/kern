# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""The cryptographic inventory describes the code, not an intention.

docs/cryptographic-inventory.md lists every cryptographic primitive Kern
uses, what a quantum computer would do to each, and what the signatures
cost. A list like that goes stale silently: one more hash domain or one
more library, and it is wrong. These tests read the code through its
syntax tree (imports and hash calls) and compare it with the inventory.

They also keep the public texts honest: the inventory and the README say
in the same words what the node signs and checks with, and that Kern
claims no resistance to quantum computers before a cryptographer has
reviewed the implementation. Any other line that mentions quantum
computers has to link to the inventory, where that status is stated, and
the words that would claim a resistance are refused outside the inventory
and the design note on hybrid signatures.

The signature mechanism of that note, the functions of its profile, the
schemas of what is signed and what travels, the state of structure
version 1 and what a block does to it are written, in kern/composite.py,
kern/keys.py, kern/schemas.py, kern/state.py and kern/transition.py, with
kern/slhdsa.py, the signature of FIPS 205 for two parameter sets. The
node runs on them: the files that import them are named, one by one, and
the modules of the devnet they replace are gone, with nothing that
imports them.
"""

from __future__ import annotations

import ast
import json
import re
import tomllib
from pathlib import Path

from kern import keys, schemas

ROOT = Path(__file__).resolve().parent.parent
INVENTORY = ROOT / "docs" / "cryptographic-inventory.md"
DESIGN = ROOT / "docs" / "hybrid-signatures.md"
STABILITY = ROOT / "docs" / "api-stability.md"
README = ROOT / "README.md"

# The sentences the inventory and the README carry, word for word, for as long as they are true.
STATUS = ("Every signature the node makes or checks is a composite of ML-DSA-65 and ECDSA on P-384, valid only if both "
          "are. One exception: an object of an emergency that a block carries is signed with SLH-DSA, which the node "
          "checks and never makes. No cryptographer has reviewed this implementation yet, and Kern claims no "
          "resistance to quantum computers until one has.")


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
    """Every call of hashlib in kern/ and kern_explorer/. HMAC is given its
    hash function as a name, and is no call of it."""
    found = []
    for path in _sources("kern", "kern_explorer"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        owner = _enclosing_functions(tree)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                    and func.value.id == "hashlib"):
                continue
            kw = _constant_keywords(node)
            algo = func.attr
            if algo == "new":
                assert node.args and isinstance(node.args[0], ast.Constant), _rel(path)
                algo = str(node.args[0].value)
            found.append({"file": _rel(path), "function": owner[node], "algo": algo,
                          "bytes": kw.get("digest_size"), "keyed": "key" in kw})
    return found


def _domains() -> dict[str, set[int]]:
    """Domain of `H` -> what its callers in kern/ keep of the hash, in bits:
    the 384 of a hash, or the first bytes of it, `H(...)[:n]`."""
    kept: dict[str, set[int]] = {}
    for path in _sources("kern"):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        numbers = {target.id: node.value.value for node in tree.body if isinstance(node, ast.Assign)
                   and isinstance(node.value, ast.Constant) and isinstance(node.value.value, int)
                   for target in node.targets if isinstance(target, ast.Name)}
        cut = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Call) and _named(node.value.func) == "H":
                assert not isinstance(node.slice, ast.Slice) or node.slice.lower is None, _rel(path)
                upper = getattr(node.slice, "upper", None)
                cut[node.value] = numbers[upper.id] if isinstance(upper, ast.Name) else getattr(upper, "value", None)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and _named(node.func) == "H":
                assert node.args and isinstance(node.args[0], ast.Constant), (_rel(path), node.lineno)
                kept.setdefault(str(node.args[0].value), set()).add(8 * cut.get(node, keys.HASH_BYTES))
    return kept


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
    and a row that no longer matches any code must go. The domains of the
    calls are those of the profile, and each is kept at one size."""
    rows = DOMAIN_ROW.findall(_inventory())
    documented = {domain: {int(bits)} for domain, bits in rows}
    assert len(rows) == len(documented) == len(keys.DOMAINS) == 27
    assert documented == _domains() and set(documented) == keys.DOMAINS
    assert "There are 27 domains." in _inventory()


def test_every_function_the_table_of_domains_names_is_in_its_file():
    table = [line for line in _section(_inventory(), "### 1.2 Hash functions").splitlines()
             if line.startswith("| `kern.")]
    for row in table:
        places = row.rstrip(" |").split(" | ")[-1]
        for place in places.split("; "):
            function, file = re.fullmatch(r"`(\w+)`, `(kern/\w+\.py)`", place).groups()
            source = (ROOT / file).read_text(encoding="utf-8")
            assert re.search(rf"^def {function}\(", source, re.M), place


def test_hash_algorithms_are_the_documented_ones():
    calls = _hash_calls()
    assert {c["algo"] for c in calls} == {"blake2b", "sha256", "sha3_256", "ripemd160", "sha512", "sha3_384",
                                          "shake_256"}
    # Every hash of the protocol is one call, in H. The explorer computes the checksum of an address on its own.
    assert {(c["file"], c["function"]) for c in calls if c["algo"] == "sha3_384"} == {
        ("kern/keys.py", "H"), ("kern_explorer/client.py", "is_address_of")}
    assert {(c["file"], c["function"]) for c in calls if c["algo"] == "sha512"} == {
        ("kern/composite.py", "message_representative")}
    assert [(c["file"], c["function"]) for c in calls if c["algo"] == "shake_256"] == [("kern/slhdsa.py", "_shake")]
    # BLAKE2b is called once, without a key: the placeholder at 0x09.
    assert [(c["file"], c["function"], c["bytes"], c["keyed"]) for c in calls if c["algo"] == "blake2b"] == [
        ("kern/evm/frames.py", "_precompile_blake2f", 64, False)]
    assert not any(c["keyed"] for c in calls)
    # What is left is in the Mini-EVM.
    assert {c["file"] for c in calls if c["algo"] in ("sha256", "sha3_256", "ripemd160")} == {
        "kern/evm/frames.py", "kern/evm/vm.py"}
    inventory = _inventory()
    for name in ("BLAKE2b is used nowhere else.", "SHA-256", "SHA3-256", "RIPEMD-160", "Keccak-256",
                 "`proposer_draw`", "checksum", "0x09", "SHA-512", "SHA3-384", "SHAKE256"):
        assert name in inventory, name
    # Review of 12 November 2026: collision search by a quantum computer has
    # a generic bound of its own, which the inventory used to wave away.
    assert "2^(n/3)" in inventory and "no practical gain" not in inventory


# ---------------------------------------------------------------------------
# Signatures, keys and libraries
# ---------------------------------------------------------------------------

def test_signatures_are_those_of_the_profile_from_a_32_byte_seed():
    """A key of the node is a 32-byte seed, from which the profile derives
    a hybrid key of ML-DSA-65 and of ECDSA on P-384 for one network (note,
    sections 2 and 3.2): a signature verifies with its key, on its network,
    for its purpose, and with nothing else."""
    seed, network = bytes(range(32)), bytes(range(0xA0, 0xC0))
    pair = keys.Keypair(seed, network)
    signature = pair.sign(b"kern", "kern.tx")
    assert len(pair.public_key) == keys.PUBLIC_KEY_BYTES == 1952 + 97
    assert keys.SIGNATURE_MIN_BYTES <= len(signature) <= keys.SIGNATURE_MAX_BYTES
    assert keys.verify(pair.public_key, b"kern", signature, "kern.tx", network)
    assert not keys.verify(pair.public_key, b"kern", signature, "kern.header", network)
    assert not keys.verify(pair.public_key, b"kern", signature, "kern.tx", bytes(32))
    assert not keys.verify(keys.Keypair(seed, bytes(32)).public_key, b"kern", signature, "kern.tx", network)


def _calls(name: str, *packages: str) -> set[tuple[str, str]]:
    """Where a name is called: the file, and the function around the call."""
    found = set()
    for path in _sources(*packages):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        owner = _enclosing_functions(tree)
        found |= {(_rel(path), owner[node]) for node in ast.walk(tree)
                  if isinstance(node, ast.Call) and _named(node.func) == name}
    return found


def test_every_signature_the_node_makes_or_checks_is_the_composite_one():
    """What the status says, read in the code. The libraries that sign and
    verify are imported by kern/composite.py alone (the next test). What
    that module offers but the composite is the rule for Ed25519, which one
    function calls, in the Mini-EVM, that no file of the node imports. The
    signature of FIPS 205 is that of the backup keys and of the emergency
    keys: kern/keys.py asks for it, kern/emergency.py and kern/schemas.py
    ask kern/keys.py to verify it, and no file of the node signs with it.
    And the five functions of the table of section 1.1 ask kern/keys.py,
    which asks the composite."""
    EVERYWHERE = ("kern", "kern_explorer", "scripts", "networks")
    assert _calls("ed25519_verify", *EVERYWHERE) == {
        ("kern/evm/frames.py", "_precompile_ecrecover")}
    for path in (ROOT / "kern").glob("*.py"):
        if _rel(path) not in OUTSIDE_BLOCKS:
            assert "evm" not in _kern_modules(path), _rel(path)
    source = (ROOT / "kern" / "keys.py").read_text(encoding="utf-8")
    assert set(re.findall(r"\bslhdsa\.(\w+)", source.split('"""', 2)[2])) == {
        "SLH_DSA_SHAKE_192S", "SLH_DSA_SHAKE_192F", "keygen", "sign", "verify"}
    asked = {name: {file for file, _ in _calls(name, *EVERYWHERE)} for name in ("verify_backup", "verify_emergency")}
    assert asked == {"verify_backup": {"kern/emergency.py"}, "verify_emergency": {"kern/emergency.py"}}
    for name in ("BackupKey", "EmergencyKey"):  # what signs with them: the module of the emergency alone
        assert {file for file, _ in _calls(name, *EVERYWHERE)} <= {"kern/emergency.py"}, name
    assert not any(_calls(name, *EVERYWHERE) - {("kern/emergency.py", name)} for name in ("declare", "withdraw"))
    assert set(re.findall(r"return composite\.(\w+)\(", source)) == {"verify"}
    table = _section(_inventory(), "### 1.1 Signatures")
    checked = re.findall(r"\| `(\w+)`, `kern/schemas\.py` \|$", table, re.M)
    assert checked == ["verify_transaction", "verify_rotation", "verify_header", "verify_message", "verify_batch"]
    tree = ast.parse((ROOT / "kern" / "schemas.py").read_text(encoding="utf-8"))
    asking = {owner for file, owner in _calls("verify_text", "kern") if file == "kern/schemas.py"}
    assert asking == set(checked) == {node.name for node in tree.body if isinstance(node, ast.FunctionDef)
                                      and node.name.startswith("verify_")}
    assert not any(name in _imports(path) for path in _sources("kern_explorer") for name in ("nacl", "cryptography"))


def test_the_sizes_of_section_4_are_those_of_the_code():
    network = bytes(range(32))
    one, two = (keys.Keypair(number.to_bytes(32, "big"), network) for number in (0, 1))
    signature = next(made for made in (one.sign(number.to_bytes(4, "big"), "kern.tx") for number in range(200))
                     if len(made) == keys.SIGNATURE_MAX_BYTES)
    signed = keys.signature_text(signature)
    transfer = {"kind": "transfer", "sender": one.address, "nonce": 1, "fee": 15_000, "gas_limit": 10_000,
                "chain_id": "kern-devnet", "recipient": two.address, "amount": 1_000_000, "signature": signed}
    first = {**transfer, "nonce": 0, "public_key": keys.public_key_text(one.public_key),
             "backup_key": keys.backup_key_text(one.backup_key)}
    shared = {"kind": "endorse", "level": 1_000, "round": 0, "block_hash": "ab" * 48}
    vote = {**shared, "validator": one.address, "signature": signed}

    def certificate(signers: int) -> dict:
        return {**shared, "signatures": {keys.address_from_hash(network, bytes([i]) * 48): signed
                                         for i in range(signers)}}

    for schema, value in (("transaction", transfer), ("transaction", first), ("vote", vote),
                          ("certificate", certificate(100))):
        schemas.check(schema, value, network)
    expected = {
        "Public key, bytes": len(one.public_key),
        "Signature, bytes, at its longest": len(signature),
        "Public key, characters of its text": len(first["public_key"]),
        "Signature, characters of its text, at its longest": len(signed),
        "Transfer, the first of an account, with its two keys": schemas.transaction_size(first),
        "Transfer, later ones": schemas.transaction_size(transfer),
        "Vote": len(keys.canonical_json(vote)),
        **{f"Certificate of {signers} signatures": len(keys.canonical_json(certificate(signers)))
           for signers in (4, 30, 100)},
    }
    rows = re.findall(r"^\| ([^|]+) \| ([\d,]+) \|$", _section(_inventory(), "## 4. "), re.M)
    assert {name: int(size.replace(",", "")) for name, size in rows} == expected


def test_only_the_listed_libraries_do_cryptography():
    watched = {"hashlib", "hmac", "secrets", "ssl", "random", "nacl", "py_ecc",
               "cryptography", "Crypto", "Cryptodome", "ecdsa", "coincurve", "blst",
               "oqs", "pqcrypto", "sha3", "blake3", "jwt", "passlib", "bcrypt"}
    users: dict[str, set[str]] = {}
    for path in _sources("kern", "kern_explorer"):
        for module in _imports(path) & watched:
            users.setdefault(module, set()).add(_rel(path))
    assert set(users) == {"hashlib", "hmac", "nacl", "py_ecc", "cryptography"}
    assert users["nacl"] == {"kern/composite.py"}                 # Ed25519, for precompile 0x01
    assert users["py_ecc"] == {"kern/evm/bn254.py", "kern/zk_claims.py"}
    assert users["cryptography"] == {"kern/composite.py"}         # ML-DSA and ECDSA
    assert users["hmac"] == {"kern/keys.py", "kern/slhdsa.py"}     # key derivation; a comparison of byte strings
    assert users["hashlib"] == {"kern/composite.py", "kern/keys.py", "kern/slhdsa.py", "kern/evm/frames.py",
                                "kern/evm/vm.py", "kern_explorer/client.py"}
    assert _imports(ROOT / "kern" / "slhdsa.py") == {"__future__", "hashlib", "hmac"}      # and nothing else
    inventory = _inventory()
    libraries = _section(inventory, "### 1.5 Libraries")
    for module in users:
        for name in users[module]:
            assert f"`{name}`" in libraries, name
    assert "| `cryptography` (OpenSSL) | ML-DSA-65" in libraries and "| `hmac` (Python standard library) |" in libraries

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


# The files of the node that use the modules of the release in preparation, and what each one imports: one entry
# for each file.
SWITCHED = {
    "kern/ledger.py": {"continuity", "emergency", "keys", "schemas", "state", "transition"},  # the chain of a node
    "kern/node.py": {"keys", "schemas", "state", "transition"},                 # the node
    "kern/bft.py": {"keys", "schemas", "transition"},                  # the engine of the consensus
    "kern/rpc.py": {"schemas", "state"},                                        # the door of a client
    "kern/storage.py": {"keys"},                                                # the database of a node
    "kern/network.py": {"keys", "schemas"},                                     # the door of a peer
    "kern/keyfile.py": {"keys"},                                                # the key file of an identity
    "scripts/genesis_v1.py": {"continuity", "emergency", "keys", "state"},      # the tool of a genesis
    "scripts/kern_wallet.py": {"keys", "schemas", "state"},                     # the wallet
    "scripts/generate_keys.py": {"keys"},                                       # a key file for a network
    "networks/devnet_bootstrap.py": {"keys"},                                   # the devnet
}


# The modules of the devnet that the node of structure version 1 replaces, and the fuzzer that read four of them.
RETIRED = ("crypto", "transaction", "block", "chain", "governance", "issuance", "attestation", "trie", "fuzzing")


def test_the_node_uses_the_modules_of_the_release_in_preparation():
    """kern/composite.py, kern/keys.py, kern/schemas.py, kern/state.py and
    kern/transition.py are in the repository, each one using those before
    it. kern/slhdsa.py is in the repository the same way: it imports
    nothing of Kern, and one module of them imports it, kern/keys.py,
    which builds the backup key of an identity with it (seventh version of
    the profile). kern/emergency.py, the objects of an emergency, imports
    kern/keys.py and kern/schemas.py; kern/schemas.py imports it to judge
    the objects of an emergency that a block carries, kern/state.py for the
    record of an emergency that a state retains, and kern/transition.py to
    know which validators sign nothing while a declaration of them stands.
    kern/continuity.py, the regimes of a network and the status of its
    schemes, imports the same two, and the modules that read a state import
    it. kern/transition.py asks the interpreter of the node what the
    language says of a contract: it imports kern/skald.

    Each file of the node that imports one of them is named in SWITCHED
    with the modules it imports, one entry for each file. The four
    libraries of what is hashed outside blocks import kern/keys.py and
    kern/schemas.py, and kern/evm/frames.py kern/composite.py for
    precompile 0x01: each may name what it imports, and the next test
    holds what they import. Nothing else imports the modules or names them
    in a text. Section 1.7 of the inventory presents each of them, and says
    that the node runs on them."""
    preparation = ("kern/composite.py", "kern/keys.py", "kern/schemas.py", "kern/state.py", "kern/transition.py",
                   "kern/emergency.py", "kern/continuity.py", "kern/slhdsa.py")
    switched = SWITCHED
    users: dict[str, set[str]] = {}
    sources = _sources("kern", "kern_explorer", "scripts", "networks", "kern_site")
    assert len(sources) > 40 and set(preparation) | set(switched) <= {_rel(path) for path in sources}
    for path in sources:
        allowed = OUTSIDE_BLOCKS.get(_rel(path), set())                     # held by the next test
        for module in (_kern_modules(path) & {"composite", "keys", "schemas", "state", "transition", "slhdsa",
                                              "emergency", "continuity"}) - allowed:
            users.setdefault(module, set()).add(_rel(path))
        if _rel(path) not in preparation and _rel(path) not in switched:       # nor by a name built at run time
            text = path.read_text(encoding="utf-8")
            for name in ("kern.composite", "kern.keys", "kern.schemas", "kern.state", "kern.transition",
                         "kern.slhdsa", "kern.emergency", "kern.continuity"):
                assert name not in text or name[len("kern."):] in allowed, (_rel(path), name)
    expected = {"composite": {"kern/keys.py"}, "slhdsa": {"kern/keys.py"},
                "keys": {"kern/schemas.py", "kern/state.py", "kern/transition.py", "kern/emergency.py",
                         "kern/continuity.py"},
                "schemas": {"kern/state.py", "kern/transition.py", "kern/emergency.py", "kern/continuity.py"},
                "state": {"kern/transition.py"},
                "emergency": {"kern/schemas.py", "kern/state.py", "kern/transition.py"},
                "continuity": {"kern/emergency.py", "kern/state.py", "kern/transition.py"}}
    for user, modules in switched.items():
        for module in modules:
            expected.setdefault(module, set()).add(user)
    assert users == expected
    assert users["transition"] <= set(switched)                          # the last of the chain: the node alone
    # The helper sees the imports the node really makes, in each of their spellings.
    assert {"bft", "ledger"} <= _kern_modules(ROOT / "kern" / "consensus.py")             # from .bft import
    assert "failpoints" in _kern_modules(ROOT / "kern" / "node.py")                         # from . import
    assert "node" in _kern_modules(ROOT / "scripts" / "genesis_v1.py")                      # from kern.node import
    assert _kern_modules(ROOT / "kern" / "keys.py") == {"composite", "nesting", "slhdsa"}     # and a helper of the node
    assert _kern_modules(ROOT / "kern" / "schemas.py") == {"emergency", "keys", "nesting"}    # emergency: a block
    assert _kern_modules(ROOT / "kern" / "state.py") == {"continuity", "emergency", "keys", "nesting", "schemas"}
    assert _kern_modules(ROOT / "kern" / "transition.py") == {"continuity", "emergency", "keys", "schemas",
                                                                      "skald", "state"}
    assert _kern_modules(ROOT / "kern" / "slhdsa.py") == set()
    assert _kern_modules(ROOT / "kern" / "emergency.py") == {"continuity", "keys", "nesting", "schemas"}
    assert _kern_modules(ROOT / "kern" / "continuity.py") == {"keys", "schemas"}
    section = _section(_inventory(), "### 1.7 ")
    assert "The node runs on them, and the explorer verifies no signature." in section
    assert "No node of this version conducts an emergency." in section
    assert re.findall(r"^- \[`(kern/\w+\.py)`\]", section, re.M) == list(preparation)


def test_nothing_imports_the_modules_of_the_devnet():
    """The modules of the devnet that the node of structure version 1
    replaces, kern/crypto.py, kern/transaction.py, kern/block.py,
    kern/chain.py and its engines, and kern/fuzzing.py, which read four of
    them, are gone: no source of the node, the explorer, the scripts, the
    networks, the site or the tests imports them."""
    assert [name for name in RETIRED if (ROOT / "kern" / f"{name}.py").exists()] == []
    sources = _sources("kern", "kern_explorer", "scripts", "networks", "kern_site", "tests")
    importers = sorted(f"{_rel(path)}: kern.{module}"
                       for path in sources for module in _kern_modules(path) & set(RETIRED))
    assert importers == []


# The files of the four libraries of what is hashed outside blocks (docs/api-stability.md, sections 9.19 to 9.23),
# each with the modules of Kern it imports: they hash, sign and derive through kern/keys.py and kern/schemas.py, and
# import nothing else of Kern but one another and kern/composite.py, whose rule for Ed25519 precompile 0x01 applies.
OUTSIDE_BLOCKS = {
    "kern/rollup.py": {"evm", "keys", "schemas"},
    "kern/forced_inclusion.py": {"schemas"},
    "kern/zk_claims.py": {"evm", "keys", "schemas"},
    "kern/evm/__init__.py": set(),
    "kern/evm/bisection.py": set(),
    "kern/evm/bn254.py": set(),
    "kern/evm/dynamic_gas.py": set(),
    "kern/evm/frames.py": {"composite", "schemas"},
    "kern/evm/opcodes.py": set(),
    "kern/evm/vm.py": {"keys", "schemas"},
}


def test_the_libraries_outside_blocks_use_the_modules_of_the_release_in_preparation():
    """kern/rollup.py, kern/forced_inclusion.py, kern/zk_claims.py and
    kern/evm build what is hashed outside blocks: a rollup batch, a forced
    inclusion request, a state of the Mini-EVM and a verifier key. They
    hash, sign and derive with the functions of kern/keys.py and
    kern/schemas.py, precompile 0x01 verifies with the rule for Ed25519 of
    kern/composite.py, and nothing else of Kern that hashes or signs. They
    are no part of the node, and none of them imports a module of it. The
    test before this one reads the rest, and lets each of these files name
    what the table says it imports. So the table itself is held: of the
    modules of the release in preparation, it names kern/keys.py and
    kern/schemas.py alone, and kern/composite.py for kern/evm/frames.py."""
    found = {_rel(path): _kern_modules(path) for path in _sources("kern")
             if _rel(path) in OUTSIDE_BLOCKS or _rel(path).startswith("kern/evm/")}
    assert found == OUTSIDE_BLOCKS
    others = {"composite", "state", "transition", "slhdsa"}
    assert {name: modules & others for name, modules in OUTSIDE_BLOCKS.items() if modules & others} == {
        "kern/evm/frames.py": {"composite"}}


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
    only from the functions named for that. `begin` also takes the hash of
    the parent of the block, whose last bit it
    writes for the seeds of the draws: it verifies nothing."""
    import inspect

    from kern import transition
    for name in ("apply", "transition"):
        assert tuple(inspect.signature(getattr(transition, name)).parameters) == (
            "network_id", "state", "block", "language"), name
        assert tuple(inspect.signature(getattr(transition, name + "_verified_by")).parameters) == (
            "verifier", "network_id", "state", "block", "language"), name
    assert tuple(inspect.signature(transition.begin).parameters) == (
        "network_id", "state", "proposer", "language", "objects", "parent_hash")
    assert tuple(inspect.signature(transition.begin_verified_by).parameters) == (
        "verifier", "network_id", "state", "proposer", "language", "objects", "parent_hash")
    # The functions that take a verifier: the three readings, and private ones that only they and a block that
    # is built reach. No attribute of a block that is built is a verifier a caller would set.
    tree = ast.parse((ROOT / "kern" / "transition.py").read_text(encoding="utf-8"))
    taking = {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)
              and "verifier" in [argument.arg for argument in node.args.args]}
    assert taking - {"__init__"} == set(READINGS) | {"_charged", "_rescue_rule", "_taken", "_operate"}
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


# What a key of scheme 2 or 3 signs: the function that gives its bytes, the member of the object that names the address
# it signs for, and the form of the object.
NAMES_ITS_ADDRESS = {
    ("schemas", "signed_transaction"): ("sender", "emergency transaction"),
    ("schemas", "signed_header"): ("proposer", "emergency header"),
    ("schemas", "signed_message"): ("validator", "emergency vote"),
    ("schemas", "signed_batch"): ("sequencer", "rollup batch"),
    ("emergency", "signed_message"): ("validator", "instance vote"),
    ("emergency", "signed_first_header"): ("proposer", "first emergency header"),
    ("emergency", "signed_withdrawal"): ("validator", "withdrawal"),
}


def test_everything_a_key_built_on_hash_functions_signs_names_its_address():
    """Two addresses may have one key of scheme 2 or 3, since nothing
    proves who holds the one that a declaration or a rescue names (section
    9.14). They are never taken for each other as long as the bytes that
    are signed hold the address: every verification of such a signature in
    the modules reads the bytes of one of the functions above, and each
    keeps the member that names it, which the form requires. The vote for
    the exit has no form yet: the day it has one, its line comes here."""
    from kern import emergency, keys, schemas
    read = set()
    for name in ("continuity", "emergency", "schemas", "state", "transition"):
        source = (ROOT / "kern" / f"{name}.py").read_text(encoding="utf-8")
        assert '"kern.exit"' not in source, name
        for node in ast.walk(ast.parse(source)):
            if isinstance(node, ast.Call) and _named(node.func) in ("verify_emergency", "verify_text"):
                signed = node.args[2 if _named(node.func) == "verify_emergency" else 1]
                assert isinstance(signed, ast.Call) and isinstance(signed.func, ast.Name), (name, node.lineno)
                read.add((name, signed.func.id))
    assert read == set(NAMES_ITS_ADDRESS)
    modules, holder = {"emergency": emergency, "schemas": schemas}, "kn1 the address it signs for"
    for (module, function), (member, form) in NAMES_ITS_ADDRESS.items():
        signed = getattr(modules[module], function)({member: holder, "signature": "ksig3."})
        assert json.loads(signed) == {member: holder}, function
        if form == "emergency transaction":
            forms = [schemas.transaction_of(kind, emergency.EMERGENCY_KINDS, schemas.hash_signature)
                     for kind in emergency.EMERGENCY_KINDS]
        else:
            forms = [{**schemas.SCHEMAS, **emergency.SCHEMAS}[form]]
        assert all((member, True) in [(name, required) for name, _, required in given.fields] for given in forms), form
    assert set(keys.EMERGENCY_PURPOSES[2]) | set(keys.EMERGENCY_PURPOSES[3]) == {
        "kern.tx", "kern.rotate", "kern.header", "kern.propose", "kern.preendorse", "kern.endorse", "kern.batch",
        "kern.withdraw", "kern.exit"}


# ---------------------------------------------------------------------------
# Public texts
# ---------------------------------------------------------------------------

def _public_texts() -> list[Path]:
    return ([README]
            + sorted((ROOT / "docs").rglob("*.md"))
            + sorted((ROOT / "kern_site").glob("*.html")))


def test_the_inventory_and_the_readme_say_what_the_node_signs_with_in_the_same_words():
    assert _inventory().count("> **Status.** " + STATUS) == 1
    assert (README.read_text(encoding="utf-8")).count(STATUS) == 1
    # What the status leaves out is said next to it.
    status = next(line for line in _inventory().splitlines() if line.startswith("> **Status.**"))
    for left in ("the backup key of an account is recorded by the chain, and no node of this version signs with it",
                 "the connections between peers are neither encrypted nor authenticated",
                 "precompile `0x01` of the Mini-EVM verifies Ed25519, outside the rules of a block",
                 "proofs are verified over the curve BN254, on which no block relies"):
        assert left in status, left


# What no public text says of Kern, outside the inventory and the design note, which say why.
REFUSED = ("quantum-resistant", "quantum resistant", "quantum-safe", "quantum safe", "quantum-proof", "quantum proof",
           "kern is post-quantum", "kern is post quantum")


def _loose_mentions(text: str) -> list[int]:
    """The lines of a public text that mention quantum computers and do not
    link to the inventory, or that hold one of the refused words."""
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        said = line.lower().replace("quantum-cortex", "")          # the sibling repository
        if "quantum" in said and ("cryptographic-inventory" not in said or any(word in said for word in REFUSED)):
            found.append(number)
    return found


def test_every_mention_of_quantum_computers_links_to_the_inventory():
    """A sentence about quantum resistance, anywhere in the public texts,
    must send the reader to the page that states the current status, and
    claims nothing itself. The design note is exempt because its first
    lines send the reader there: the seventh version of its profile is
    frozen and replaces the sixth, and a profile is no review of the
    implementation."""
    design = DESIGN.read_text(encoding="utf-8")
    opening = design.split("\n## ", 1)[0]
    assert "Seventh version of the profile, frozen on 25 December 2026 after its reviews" in opening
    assert "the sixth, frozen on 12 November 2026" in opening
    assert "The node follows this seventh version." in opening
    assert "cryptographic-inventory.md" in opening
    assert "Kern claims no resistance to quantum computers" in opening
    loose = []
    for path in _public_texts():
        if path in (INVENTORY, DESIGN):
            continue
        loose += [f"{_rel(path)}:{number}" for number in _loose_mentions(path.read_text(encoding="utf-8"))]
    assert not loose, loose
    # The reading refuses a word that claims, on a line that links to the inventory too.
    link = "([inventory](cryptographic-inventory.md))"
    for claim in ("Kern is quantum-resistant", "a quantum-safe chain", "Quantum-proof signatures", "Kern is post-quantum"):
        assert _loose_mentions(f"{claim} {link}") == [1], claim
    assert _loose_mentions(f"what a quantum computer would break {link}") == []
    assert _loose_mentions("what a quantum computer would break") == [1]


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
    assert "Kern will never be called quantum proof." in inventory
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
