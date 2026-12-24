"""Read-only installed package inventory adapter.

The adapter prefers a future libalpm binding and currently provides a fixed,
argument-vector pacman fallback. It never opens a transaction or mutates the host.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
from datetime import UTC, datetime

from aurscan.models import InstalledPackage, InventorySnapshot, Origin


class InventoryError(RuntimeError):
    pass


def _query(option: str, executable: str) -> str:
    if os.geteuid() == 0:
        raise InventoryError("normal inventory must not run as root")
    if not shutil.which(executable):
        raise InventoryError("pacman is unavailable and no libalpm adapter is installed")
    args = [executable, option, "--color", "never"]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
    try:
        completed = subprocess.run(args, env=env, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InventoryError("read-only pacman inventory failed") from exc
    if completed.returncode == 1 and option in {"-Qm", "-Qu"} and not completed.stdout and not completed.stderr:
        return ""
    if completed.returncode != 0:
        raise InventoryError("read-only pacman inventory failed")
    return completed.stdout


def pending_repo_upgrades(*, executable: str = "/usr/bin/pacman") -> dict[str, str]:
    """List available upgrades from pacman's existing sync databases."""
    return {
        fields[0]: fields[3]
        for line in _query("-Qu", executable).splitlines()
        if len(fields := line.split()) == 4 and fields[2] == "->"
    }


def inventory_from_pacman(*, executable: str = "/usr/bin/pacman", foreign_only: bool = False) -> InventorySnapshot:
    foreign = _query("-Qm", executable)
    foreign_names = {fields[0] for line in foreign.splitlines() if (fields := line.split())}
    output = foreign if foreign_only else _query("-Q", executable)
    packages: list[InstalledPackage] = []
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 2:
            origin = Origin.FOREIGN_UNKNOWN if fields[0] in foreign_names else Origin.OFFICIAL
            packages.append(InstalledPackage(name=fields[0], version=fields[1], origin=origin))
    fingerprint = hashlib.sha256((output + "\0" + foreign).encode("utf-8", "replace")).hexdigest()
    counts = {origin.value: sum(package.origin == origin for package in packages) for origin in Origin}
    return InventorySnapshot(
        fingerprint=fingerprint,
        captured_at=datetime.now(UTC),
        packages=tuple(packages),
        summary=counts,
    )
