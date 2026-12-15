import os
import subprocess

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
BIN = os.path.join(ROOT, "build", "bin", "qkd_example")


def test_site_k6():
    done = subprocess.run([BIN, "site"], capture_output=True, text=True, check=False, timeout=180)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "PASS site keys" in done.stdout
    assert "FAIL" not in done.stdout
    assert "key_ID" not in done.stdout
    assert "key_ID" not in done.stderr
