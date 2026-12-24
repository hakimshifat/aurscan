"""Compare a working-tree scan with an existing local Git commit."""

from __future__ import annotations

import os
import re
import select
import subprocess
import time
from collections import Counter
from pathlib import Path

from aurscan.analysis.engine import RULESET_VERSION
from aurscan.models import Finding, ScanReport, ScanTarget, StrictModel
from aurscan.parsing.recipe import parse_recipe
from aurscan.redaction import safe_evidence, sanitize_text
from aurscan.scanner import MAX_FILE_BYTES, MAX_REPOSITORY_BYTES, RecipeSnapshot, ScanInputError, is_recipe_file, scan_snapshot, snapshot_local

_OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})")


class HistoryDiff(StrictModel):
    base: ScanReport
    current: ScanReport
    changed_files: tuple[str, ...]
    added_sources: tuple[str, ...]
    removed_sources: tuple[str, ...]
    changed_checksum_arrays: tuple[str, ...]
    new_findings: tuple[Finding, ...]
    removed_findings: tuple[Finding, ...]


def _git(root: Path, args: list[str], *, limit: int, deadline: float) -> bytes:
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/nonexistent",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_NO_REPLACE_OBJECTS": "1",
        "GIT_NO_LAZY_FETCH": "1",
        "GIT_OPTIONAL_LOCKS": "0",
        "LC_ALL": "C",
    }
    with subprocess.Popen(["/usr/bin/git", *args], cwd=root, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as process:
        assert process.stdout is not None
        output = bytearray()
        try:
            while len(output) <= limit:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([process.stdout], [], [], remaining)[0]:
                    raise ScanInputError("Git history inspection timed out")
                chunk = os.read(process.stdout.fileno(), min(65_536, limit + 1 - len(output)))
                if not chunk:
                    if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
                        raise ScanInputError("Git could not read the requested local commit; check the ref and clone depth")
                    return bytes(output)
                output.extend(chunk)
            raise ScanInputError("Git history output exceeded its size limit")
        except subprocess.TimeoutExpired as exc:
            raise ScanInputError("Git history inspection timed out") from exc
        finally:
            if process.poll() is None:
                process.kill()


def _baseline(root: Path, revision: str) -> tuple[RecipeSnapshot, str]:
    deadline = time.monotonic() + 20
    commit = _git(root, ["rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}"], limit=128, deadline=deadline)
    oid = commit.decode("ascii").strip()
    if not _OID.fullmatch(oid):
        raise ScanInputError("invalid baseline commit")
    tree = _git(root, ["ls-tree", "-rz", "-l", "--full-tree", oid], limit=2 * MAX_FILE_BYTES, deadline=deadline)
    snapshot = RecipeSnapshot()
    total = 0
    for row in tree.rstrip(b"\0").split(b"\0") if tree else []:
        header, raw_path = row.split(b"\t", 1)
        try:
            path = raw_path.decode("utf-8")
        except UnicodeDecodeError:
            snapshot.skipped.append("skipped baseline path with invalid UTF-8")
            continue
        if not is_recipe_file(path):
            continue
        mode, kind, object_id, size = header.split()
        if kind != b"blob" or mode not in {b"100644", b"100755"} or int(size) > min(MAX_FILE_BYTES, MAX_REPOSITORY_BYTES - total):
            snapshot.skipped.append(f"skipped baseline recipe file: {safe_evidence(path)}")
            continue
        data = _git(root, ["cat-file", "blob", object_id.decode("ascii")], limit=int(size), deadline=deadline)
        total += len(data)
        snapshot.add(path, data)
    return snapshot, oid


def _finding_difference(left: tuple[Finding, ...], right: tuple[Finding, ...]) -> tuple[Finding, ...]:
    def identity(finding: Finding) -> tuple[str, str, str | None, str]:
        return finding.rule_id, finding.title, finding.file, finding.evidence

    remaining = Counter(map(identity, right))
    result = []
    for finding in left:
        key = identity(finding)
        if remaining[key]:
            remaining[key] -= 1
        else:
            result.append(finding)
    return tuple(result)


def compare_local(path: Path, revision: str) -> HistoryDiff:
    root = path.resolve(strict=True)
    git = root / ".git"
    if git.is_symlink() or not git.is_dir():
        raise ScanInputError("provide the root of a local Git checkout with a .git directory")
    before, oid = _baseline(root, revision)
    after = snapshot_local(root)
    base_target = ScanTarget(
        requested=sanitize_text(root.name), local_path=sanitize_text(str(root)), commit=oid, file_hashes=before.hashes, ruleset_version=RULESET_VERSION
    )
    current_target = ScanTarget(
        requested=sanitize_text(root.name), local_path=sanitize_text(str(root)), file_hashes=after.hashes, ruleset_version=RULESET_VERSION
    )
    base = scan_snapshot(before, base_target)
    current = scan_snapshot(after, current_target)
    changed_files = tuple(
        safe_evidence(name) for name in sorted(before.hashes.keys() | after.files.keys()) if before.hashes.get(name) != after.hashes.get(name)
    )
    old_recipe, _ = parse_recipe(before.files, path=str(root))
    new_recipe, _ = parse_recipe(after.files, path=str(root))
    old_sources = Counter((s.architecture or "all", s.value) for s in old_recipe.sources)
    new_sources = Counter((s.architecture or "all", s.value) for s in new_recipe.sources)
    return HistoryDiff(
        base=base,
        current=current,
        changed_files=changed_files,
        added_sources=tuple(f"[{arch}] {safe_evidence(value)}" for arch, value in (new_sources - old_sources).elements()),
        removed_sources=tuple(f"[{arch}] {safe_evidence(value)}" for arch, value in (old_sources - new_sources).elements()),
        changed_checksum_arrays=tuple(
            name
            for name in sorted(old_recipe.checksums.keys() | new_recipe.checksums.keys())
            if old_recipe.checksums.get(name) != new_recipe.checksums.get(name)
        ),
        new_findings=_finding_difference(current.findings, base.findings),
        removed_findings=_finding_difference(base.findings, current.findings),
    )
