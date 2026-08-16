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


def inventory_from_pacman(*, executable: str = "/usr/bin/pacman") -> InventorySnapshot:
    if os.geteuid() == 0:
        raise InventoryError("normal inventory must not run as root")
    if not shutil.which(executable):
        raise InventoryError("pacman is unavailable and no libalpm adapter is installed")
    args = [executable, "-Q", "--color", "never"]
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": "/nonexistent"}
    try:
        completed = subprocess.run(args, env=env, capture_output=True, text=True, timeout=15, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InventoryError("read-only pacman inventory failed") from exc
    if completed.returncode != 0:
        raise InventoryError("read-only pacman inventory failed")
    packages: list[InstalledPackage] = []
    for line in completed.stdout.splitlines():
        fields = line.split()
        if len(fields) >= 2:
            packages.append(InstalledPackage(name=fields[0], version=fields[1], origin=Origin.FOREIGN_UNKNOWN))
    fingerprint = hashlib.sha256(completed.stdout.encode("utf-8", "replace")).hexdigest()
    counts = {origin.value: sum(package.origin == origin for package in packages) for origin in Origin}
    return InventorySnapshot(
        fingerprint=fingerprint,
        captured_at=datetime.now(UTC),
        packages=tuple(packages),
        summary=counts,
    )
