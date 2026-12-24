"""Bound and hash repository reads before parsing the captured bytes."""

from __future__ import annotations

import hashlib
import os
import stat
from dataclasses import dataclass, field
from pathlib import Path

from aurscan.analysis.engine import RULESET_VERSION, analyze_recipe
from aurscan.models import CoverageState, ScanReport, ScanTarget
from aurscan.parsing.recipe import parse_recipe
from aurscan.policy.evaluator import Policy, decide
from aurscan.redaction import sanitize_text

MAX_REPOSITORY_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 10_000


class ScanInputError(ValueError):
    pass


def is_recipe_file(name: str) -> bool:
    return name in {"PKGBUILD", ".SRCINFO"} or name.endswith(".install")


@dataclass
class RecipeSnapshot:
    files: dict[str, str] = field(default_factory=dict)
    hashes: dict[str, str] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)

    def add(self, name: str, data: bytes) -> None:
        self.hashes[name] = hashlib.sha256(data).hexdigest()
        if is_recipe_file(name):
            self.files[name] = data.decode("utf-8", "replace")
            if "\ufffd" in self.files[name]:
                self.skipped.append(f"{sanitize_text(name)}: possible invalid UTF-8")


def read_regular_at(name: str, limit: int, *, dir_fd: int | None = None) -> bytes:
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ScanInputError("file is non-regular or exceeds size limit")
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise ScanInputError("file exceeds size limit")
    return data


def snapshot_local(root: Path) -> RecipeSnapshot:
    snapshot = RecipeSnapshot()
    if not root.is_dir():
        raise ScanInputError("local target is not a directory")
    total = count = 0

    def walk_error(exc: OSError) -> None:
        snapshot.skipped.append(f"could not traverse {sanitize_text(str(exc.filename))}")

    for current, dirnames, filenames, dir_fd in os.fwalk(root, follow_symlinks=False, onerror=walk_error):
        current_path = Path(current).relative_to(root)
        dirnames[:] = sorted(name for name in dirnames if name != ".git")
        count += len(dirnames) + len(filenames)
        if count > MAX_FILES:
            snapshot.skipped.append("repository entry-count limit exceeded")
            return snapshot
        if len(current_path.parts) >= 64 and dirnames:
            snapshot.skipped.append(f"ignored deep directories under {sanitize_text(str(current_path))}")
            dirnames.clear()
        for name in sorted(filenames):
            if name == ".git":
                continue
            relative = (current_path / name).as_posix()
            if relative.encode("utf-8", "replace").decode("utf-8") != relative:
                snapshot.skipped.append(f"skipped path with invalid UTF-8: {sanitize_text(relative)}")
                continue
            try:
                data = read_regular_at(name, min(MAX_FILE_BYTES, MAX_REPOSITORY_BYTES - total), dir_fd=dir_fd)
            except (OSError, ScanInputError):
                snapshot.skipped.append(f"could not read bounded regular file: {sanitize_text(relative)}")
                continue
            total += len(data)
            snapshot.add(relative, data)
    return snapshot


def _local_commit(root: Path) -> str | None:
    git = root / ".git"
    if git.is_symlink():
        return None
    try:
        text = read_regular_at(str(git / "HEAD"), 1024).decode("ascii").strip()
        if text.startswith("ref: refs/"):
            ref = git / text[5:]
            if not ref.is_relative_to(git / "refs") or ".." in ref.parts or ref.resolve() != ref:
                return None
            text = read_regular_at(str(ref), 1024).decode("ascii").strip()
    except (OSError, UnicodeError, ScanInputError):
        return None
    return text if len(text) in {40, 64} and all(char in "0123456789abcdef" for char in text) else None


def scan_snapshot(snapshot: RecipeSnapshot, target: ScanTarget, *, policy: Policy | None = None) -> ScanReport:
    if "PKGBUILD" not in snapshot.files:
        raise ScanInputError("target must contain a bounded regular PKGBUILD")
    recipe, parse_errors = parse_recipe(snapshot.files, path=target.local_path)
    findings, coverage = analyze_recipe(recipe, files=snapshot.files)
    if snapshot.skipped:
        state = CoverageState.FAILED if parse_errors else CoverageState.INCOMPLETE
        coverage = coverage.model_copy(update={"state": state, "skipped": tuple(snapshot.skipped)})
    decision, reasons = decide(findings=findings, coverage=coverage.state, policy=policy)
    return ScanReport(
        target=target,
        decision=decision,
        reasons=reasons,
        findings=findings,
        coverage=coverage,
        errors=tuple(dict.fromkeys((*parse_errors, *snapshot.skipped))),
    )


def scan_local(
    path: str | Path, *, requested: str | None = None, policy: Policy | None = None, package_base: str | None = None, commit: str | None = None
) -> ScanReport:
    root = Path(path).resolve(strict=True)
    snapshot = snapshot_local(root)
    target = ScanTarget(
        requested=sanitize_text(requested or root.name),
        local_path=sanitize_text(str(root)),
        package_base=package_base,
        commit=commit or _local_commit(root),
        file_hashes=snapshot.hashes,
        ruleset_version=RULESET_VERSION,
    )
    return scan_snapshot(snapshot, target, policy=policy)
