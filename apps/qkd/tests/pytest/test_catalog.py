import os
import subprocess

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.path.join(ROOT, "build", "bin", "qkd_example")


def run_example(*args):
    return subprocess.run([BIN, *args], capture_output=True, text=True, check=False)


def test_version():
    done = run_example("--version")
    assert done.returncode == 0
    assert done.stdout.startswith("qkd_example ")


def test_factory_gate():
    done = run_example()
    assert done.returncode == 0, done.stdout + done.stderr
    for t in range(1, 43):
        assert f"PASS T{t}\n" in done.stdout


@pytest.mark.parametrize("tc", range(1, 1001))
def test_catalog_row(tc):
    done = run_example("tc", f"{tc:04d}")
    assert done.returncode == 0, done.stdout + done.stderr
    assert f"PASS TC-{tc:04d}" in done.stdout
    assert "FAIL" not in done.stdout
