from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).parents[2]


def test_module_version_command_starts() -> None:
    completed = subprocess.run(
        [sys.executable, "-m", "aurscan", "version"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert completed.returncode == 0
    assert completed.stdout.startswith("aurscan ")
    assert "Python " in completed.stdout


def test_installer_is_user_space_and_idempotent_by_design() -> None:
    installer = ROOT / "install.sh"
    assert installer.stat().st_mode & 0o111
    text = installer.read_text(encoding="utf-8")
    assert "-m venv" in text
    assert "AURSCAN_HOME" in text
    assert "AURSCAN_BIN_DIR" in text
    assert "sudo" not in text
    assert "shell=True" not in text
