"""Application service for safe local repository scans."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from aurscan.analysis.engine import RULESET_VERSION, analyze_recipe
from aurscan.models import CoverageState, ScanReport, ScanTarget
from aurscan.parsing.recipe import parse_recipe
from aurscan.policy.evaluator import Policy, decide

MAX_REPOSITORY_BYTES = 50 * 1024 * 1024
MAX_FILE_BYTES = 2 * 1024 * 1024
MAX_FILES = 10_000


class ScanInputError(ValueError):
    pass


def _safe_files(root: Path) -> tuple[dict[str, str], dict[str, str], list[str]]:
    root = root.resolve(strict=True)
    if not root.is_dir():
        raise ScanInputError("local target is not a directory")
    contents: dict[str, str] = {}
    hashes: dict[str, str] = {}
    errors: list[str] = []
    total = 0
    count = 0
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        dirnames[:] = sorted(name for name in dirnames if not (current_path / name).is_symlink())
        for name in sorted(filenames):
            path = current_path / name
            relative = path.relative_to(root).as_posix()
            if path.is_symlink() or not path.is_file():
                errors.append(f"skipped non-regular or symlink path: {relative}")
                continue
            count += 1
            if count > MAX_FILES:
                errors.append("file-count limit exceeded")
                return contents, hashes, errors
            size = path.stat().st_size
            if size > MAX_FILE_BYTES:
                errors.append(f"file-size limit exceeded: {relative}")
                continue
            total += size
            if total > MAX_REPOSITORY_BYTES:
                errors.append("repository-size limit exceeded")
                return contents, hashes, errors
            data = path.read_bytes()
            hashes[relative] = hashlib.sha256(data).hexdigest()
            if relative == "PKGBUILD" or relative == ".SRCINFO" or relative.endswith(".install"):
                contents[relative] = data.decode("utf-8", "replace")
    return contents, hashes, errors


def _local_commit(root: Path) -> str | None:
    git = root / ".git"
    head = git / "HEAD"
    if not head.is_file() or head.is_symlink():
        return None
    text = head.read_text(encoding="utf-8", errors="replace").strip()
    if text.startswith("ref: "):
        ref = text[6:]
        ref_file = git / ref
        if ref_file.is_file() and not ref_file.is_symlink():
            value = ref_file.read_text(encoding="ascii", errors="ignore").strip()
            return value if len(value) == 40 and all(char in "0123456789abcdef" for char in value.lower()) else None
    return text if len(text) == 40 and all(char in "0123456789abcdef" for char in text.lower()) else None


def scan_local(path: str | Path, *, requested: str | None = None, policy: Policy | None = None) -> ScanReport:
    root = Path(path)
    contents, hashes, traversal_errors = _safe_files(root)
    if "PKGBUILD" not in contents:
        raise ScanInputError("local target must contain a bounded regular PKGBUILD")
    recipe, parse_errors = parse_recipe(root.resolve())
    findings, coverage = analyze_recipe(recipe, files=contents)
    if traversal_errors:
        coverage = coverage.model_copy(update={"state": CoverageState.INCOMPLETE, "skipped": tuple(traversal_errors)})
    all_errors = tuple(dict.fromkeys((*parse_errors, *traversal_errors)))
    decision, reasons = decide(
        findings=findings,
        coverage=coverage.state,
        errors=all_errors if coverage.state == CoverageState.FAILED else (),
        policy=policy,
    )
    target = ScanTarget(
        requested=requested or root.name,
        local_path=str(root.resolve()),
        package_base=None,
        commit=_local_commit(root.resolve()),
        file_hashes=hashes,
        ruleset_version=RULESET_VERSION,
    )
    return ScanReport(
        target=target,
        decision=decision,
        reasons=reasons,
        findings=findings,
        coverage=coverage,
        errors=all_errors,
    )
