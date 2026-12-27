"""Hardened, non-shell Git acquisition for AUR repositories."""

from __future__ import annotations

import re
import subprocess
import tempfile
from pathlib import Path

from aurscan.acquisition.aur_rpc import AUR_GIT


class GitAcquisitionError(RuntimeError):
    pass


def clone_package_base(package_base: str, *, workspace: Path | None = None) -> tuple[Path, str]:
    if not re.fullmatch(r"[a-z0-9][a-z0-9@._+\-]{0,99}", package_base) or ".." in package_base:
        raise GitAcquisitionError("invalid package base")
    root = Path(workspace or tempfile.mkdtemp(prefix="aurscan-", dir="/tmp"))
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    destination = root / package_base
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(root),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_OPTIONAL_LOCKS": "0",
        "LC_ALL": "C",
    }
    url = f"{AUR_GIT}/{package_base}.git"
    args = [
        "/usr/bin/git",
        "-c",
        "protocol.file.allow=never",
        "-c",
        "core.hooksPath=/dev/null",
        "clone",
        "--depth=1",
        "--no-recurse-submodules",
        "--config",
        "fetch.fsckObjects=true",
        url,
        str(destination),
    ]
    try:
        completed = subprocess.run(args, cwd=root, env=env, capture_output=True, text=True, timeout=30, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GitAcquisitionError("Git acquisition failed") from exc
    if completed.returncode != 0:
        raise GitAcquisitionError("Git acquisition failed")
    commit = _read_commit(destination)
    if commit is None:
        raise GitAcquisitionError("could not pin retrieved Git commit")
    return destination, commit


def _read_commit(repo: Path) -> str | None:
    head = repo / ".git" / "HEAD"
    if not head.is_file() or head.is_symlink():
        return None
    text = head.read_text(encoding="utf-8", errors="replace").strip()
    if text.startswith("ref: "):
        ref = repo / ".git" / text.removeprefix("ref: ")
        if ref.is_file() and not ref.is_symlink():
            text = ref.read_text(encoding="ascii", errors="ignore").strip()
    if len(text) == 40 and all(char in "0123456789abcdef" for char in text.lower()):
        return text
    return None
