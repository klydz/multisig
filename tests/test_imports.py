from __future__ import annotations

import importlib.util
import os
import subprocess
import sys

import pytest


def test_top_level_import_without_optional_dependencies() -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.join(os.getcwd(), "src")
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import multisig_escrow; print(multisig_escrow.__version__)",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "0.1.3"


def test_top_level_has_no_optional_imports() -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.join(os.getcwd(), "src")
    code = (
        "import sys; import multisig_escrow; "
        "print(multisig_escrow.__version__); "
        "print(','.join(name for name in "
        "('embit', 'coincurve', 'eth_abi', 'eth_utils', 'eth_keys') "
        "if name in sys.modules))"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    lines = result.stdout.strip().splitlines()
    assert lines[0] == "0.1.3"
    assert lines[1:] == []


def test_optional_packages_fail_closed() -> None:
    env = dict(os.environ)
    env["PYTHONPATH"] = os.path.join(os.getcwd(), "src")
    for module, dependency, blocked in (
        ("multisig_escrow.bitcoin", "embit", "embit"),
        ("multisig_escrow.evm", "eth-", "eth_utils"),
    ):
        code = (
            "import sys\n"
            f"sys.modules[{blocked!r}] = None\n"
            "try:\n"
            f"    import {module}\n"
            "except Exception as exc:\n"
            "    print(type(exc).__name__, str(exc))\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        name, message = result.stdout.strip().split(" ", 1)
        assert name == "DependencyError"
        assert message.startswith(dependency)


def test_no_test_utilities_are_packaged() -> None:
    assert importlib.util.find_spec("multisig_escrow.tests") is None
    assert importlib.util.find_spec("multisig_escrow.testing") is None
    with pytest.raises(ModuleNotFoundError):
        __import__("multisig_escrow.tests")
