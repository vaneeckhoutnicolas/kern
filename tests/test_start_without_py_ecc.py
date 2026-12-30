# SPDX-License-Identifier: Apache-2.0
# Copyright (C) 2026-2036 Nicolas Van Eeckhout (founder) and Kern contributors
"""A node starts whether py_ecc can be imported or not.

Nothing a node applies reads the curve BN254: no block of structure
version 1 holds a pairing, and the node does not import the Mini-EVM or
the claims that carry a proof (kern/evm and kern/zk_claims.py are read
outside blocks). `start` imports nothing of kern/evm and asks nothing of
py_ecc, and neither does the doctor of the devnet, which checks the
modules a node imports before it launches one.

The node of these tests is a real process, `python -m kern.node start`,
on a data directory that `init` made, with py_ecc refused to every import
of the process. It listens on 127.0.0.1 only, on ports drawn at random
outside the ones the system gives to outgoing connections
(node_v1.free_ports), each one probed before it is given; the test writes
them in `ports.txt` beside the log of the node."""

import ast
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))
sys.path.insert(0, str(ROOT / "scripts"))

import node_v1  # noqa: E402

# A process whose imports of py_ecc are refused, as if the library were not installed, and which notes every
# import of py_ecc and of kern/evm in a file, then runs `python -m kern.node` with the words it is given.
REFUSING = r'''
import sys
sys.path.insert(0, sys.argv[1])
NOTES = sys.argv[2]


class Refusing:
    def find_spec(self, name, path=None, target=None):
        if name == "py_ecc" or name.startswith("py_ecc.") or name == "kern.evm" or name.startswith("kern.evm."):
            with open(NOTES, "a", encoding="utf-8") as notes:
                notes.write(name + "\n")
        if name == "py_ecc" or name.startswith("py_ecc."):
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        return None


sys.meta_path.insert(0, Refusing())
from kern.node import main
sys.exit(main(sys.argv[3:]))
'''


def _health(port: int):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/chain/health", timeout=2) as answer:
            return json.loads(answer.read())
    except OSError:
        return None


def test_a_node_starts_when_py_ecc_cannot_be_imported(tmp_path):
    made = node_v1.initialised(tmp_path)
    rpc, p2p = node_v1.free_ports(2)
    (tmp_path / "ports.txt").write_text(f"rpc {rpc}\np2p {p2p}\n")
    notes = tmp_path / "imports.txt"
    log = tmp_path / "node.log"
    with open(log, "w", encoding="utf-8") as out:
        process = subprocess.Popen(
            [sys.executable, "-B", "-c", REFUSING, str(ROOT), str(notes), "start", "--data-dir", str(made.node),
             "--rpc-port", str(rpc), "--p2p-port", str(p2p), "--rpc-bind", "127.0.0.1", "--p2p-bind", "127.0.0.1"],
            cwd=ROOT, env=dict(os.environ, PYTHONPATH=str(ROOT)), stdout=out, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 120
            health = None
            while health is None and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.25)
                health = _health(rpc)
        finally:
            ended = process.poll()
            if ended is None:
                process.terminate()
                try:
                    process.wait(timeout=20)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    said = log.read_text(encoding="utf-8", errors="replace")
    assert ended is None, f"the node ended with the code {ended} before it answered:\n{said[-2000:]}"
    assert health is not None, f"the node did not answer within two minutes:\n{said[-2000:]}"
    assert health["ok"] is True and health["level"] == 0
    assert health["network_id"] == made.genesis["network_id"]
    # Nothing of the process asked for py_ecc, nor for the Mini-EVM.
    assert not notes.exists() or notes.read_text(encoding="utf-8") == ""


def test_control_the_refusing_process_refuses_py_ecc_and_notes_it(tmp_path):
    """The process of the test above does refuse py_ecc: asked for it, it
    raises the error of a library that is not installed, and notes it."""
    notes = tmp_path / "imports.txt"
    child = REFUSING.replace("from kern.node import main\nsys.exit(main(sys.argv[3:]))",
                             "import kern.evm.bn254\nprint(kern.evm.bn254.PY_ECC_AVAILABLE)")
    done = subprocess.run([sys.executable, "-B", "-c", child, str(ROOT), str(notes)], cwd=ROOT,
                          capture_output=True, text=True, timeout=120, env=dict(os.environ, PYTHONPATH=str(ROOT)))
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.split() == ["False"]
    noted = notes.read_text(encoding="utf-8").split()
    assert "kern.evm" in noted and "kern.evm.bn254" in noted and "py_ecc" in noted


def test_the_node_imports_nothing_of_the_mini_evm_nor_py_ecc():
    """kern/node.py, `start` included, imports nothing of kern/evm and
    nothing of py_ecc, in any spelling of an import."""
    tree = ast.parse((ROOT / "kern" / "node.py").read_text(encoding="utf-8"))
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            imported.add("." * node.level + module)
            imported.update("." * node.level + (module + "." if module else "") + alias.name for alias in node.names)
    assert not [name for name in imported if name.lstrip(".").split(".")[0] in ("evm", "py_ecc")
                or name.startswith(("kern.evm", "kern.zk_claims"))], sorted(imported)
    assert "PY_ECC_AVAILABLE" not in (ROOT / "kern" / "node.py").read_text(encoding="utf-8")


def _no_docker(monkeypatch, devnet):
    monkeypatch.setattr(devnet.shutil, "which", lambda name: None)
    monkeypatch.setattr(devnet.sys, "platform", "linux")


def _packages(monkeypatch, devnet, absent):
    """The check of the python packages, when the modules in `absent`
    cannot be found."""
    found = devnet.importlib.util.find_spec
    monkeypatch.setattr(devnet.importlib.util, "find_spec",
                        lambda name, *args, **named: None if name in absent else found(name, *args, **named))
    _no_docker(monkeypatch, devnet)
    (check,) = [check for check in devnet.diagnose(ports=[]) if check.name == "python packages"]
    return check


def test_the_doctor_of_the_devnet_does_not_ask_for_py_ecc(monkeypatch):
    import devnet
    check = _packages(monkeypatch, devnet, {"py_ecc"})
    assert check.ok and check.detail == "ok"


@pytest.mark.parametrize("absent", ["nacl", "aiohttp"])
def test_control_the_doctor_of_the_devnet_asks_for_the_modules_of_a_node(monkeypatch, absent):
    import devnet
    check = _packages(monkeypatch, devnet, {absent, "py_ecc"})
    assert not check.ok and absent in check.detail.split(", ")


def test_the_doctor_of_the_devnet_asks_for_cryptography(monkeypatch):
    """A key of the node signs with the two signatures of kern/composite.py,
    which `cryptography` computes: a node imports it, and does not start
    without it. The doctor says so before it launches one."""
    loaded = subprocess.run([sys.executable, "-c", "import sys, kern.node; print('cryptography' in sys.modules)"],
                            cwd=ROOT, capture_output=True, text=True, timeout=120,
                            env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert loaded.stdout.split() == ["True"], loaded.stderr
    import devnet
    check = _packages(monkeypatch, devnet, {"cryptography", "py_ecc"})
    assert not check.ok and check.detail.split(", ") == ["cryptography"]
