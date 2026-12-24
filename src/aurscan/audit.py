"""Read-only review of installed foreign packages and upgrade candidates."""

from __future__ import annotations

import os
import re
import subprocess
from collections.abc import Sequence
from contextlib import nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory

from aurscan.acquisition.aur_rpc import AurMetadata, AurRpcClient, AurRpcError, validate_package_name
from aurscan.acquisition.git_repo import GitAcquisitionError, clone_package_base
from aurscan.inventory.alpm import inventory_from_pacman, pending_repo_upgrades
from aurscan.models import Decision, ScanReport, StrictModel
from aurscan.policy.evaluator import Policy, exit_code
from aurscan.redaction import safe_evidence, sanitize_text
from aurscan.scanner import ScanInputError, scan_local


class AuditItem(StrictModel):
    name: str
    installed_version: str | None = None
    candidate_version: str | None = None
    source: str
    status: str
    detail: str | None = None
    report: ScanReport | None = None


class AuditReport(StrictModel):
    mode: str
    online: bool
    packages: tuple[AuditItem, ...]
    repository_upgrades: dict[str, str] = {}

    def result_code(self) -> int:
        decisions = [item.report.decision for item in self.packages if item.report is not None]
        codes = [exit_code(decision) for decision in decisions]
        if Decision.BLOCK in decisions:
            return 2
        if self.repository_upgrades or any(item.status == "unreviewed" for item in self.packages):
            codes.append(1)
        return max(codes, default=0)


def scan_aur(metadata: AurMetadata, *, policy: Policy | None = None) -> ScanReport:
    with TemporaryDirectory(prefix="aurscan-") as workspace:
        repository, commit = clone_package_base(metadata.package_base, workspace=Path(workspace))
        return scan_local(repository, requested=metadata.name, policy=policy, package_base=metadata.package_base, commit=commit)


def default_recipe_dirs() -> list[Path]:
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return [cache / "yay", cache / "paru" / "clone"]


def _cached_recipe(package: str, directories: Sequence[Path]) -> Path | None:
    for root in directories:
        candidate = root / package
        for path in (candidate, root) if root.name == package else (candidate,):
            if not path.is_symlink() and (path / "PKGBUILD").is_file():
                return path
    return None


def _compare(installed: str, candidate: str) -> int | None:
    for version in (installed, candidate):
        if not re.fullmatch(r"[A-Za-z0-9.+_:~][A-Za-z0-9.+_:~\-]{0,255}", version):
            return None
    try:
        result = subprocess.run(["/usr/bin/vercmp", installed, candidate], capture_output=True, text=True, timeout=5, check=True)
        comparison = int(result.stdout)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    return comparison if comparison in {-1, 0, 1} else None


def review_installed(names: Sequence[str], *, directories: Sequence[Path], online: bool, preflight: bool) -> AuditReport:
    snapshot = inventory_from_pacman(foreign_only=True)
    installed = {package.name: package.version for package in snapshot.packages}
    selected = list(dict.fromkeys(names)) if names else sorted(installed)
    if len(selected) > 200:
        raise ScanInputError("more than 200 foreign packages; select up to 200 by name")
    repository_upgrades = {name: version for name, version in pending_repo_upgrades().items() if not names or name in names} if preflight else {}
    items: list[AuditItem] = []
    with AurRpcClient() if online else nullcontext() as client:
        for name in selected:
            source = "local cache"
            version = installed.get(name)
            candidate_version = None
            comparison = None
            try:
                validate_package_name(name)
                if version is None:
                    if name in repository_upgrades:
                        continue
                    raise ScanInputError("package is not in the installed foreign inventory")
                local = _cached_recipe(name, directories)
                if local is not None and not (preflight and online):
                    report = scan_local(local, requested=name)
                    detail = "Cached recipe version and provenance are unverified; update availability is unknown."
                elif client is not None:
                    source = "AUR"
                    metadata = client.exact(name)
                    candidate_version = metadata.version
                    comparison = _compare(version, candidate_version) if preflight else None
                    if comparison is not None and comparison >= 0:
                        items.append(AuditItem(name=name, installed_version=version, candidate_version=candidate_version, source=source, status="no_update"))
                        continue
                    report = scan_aur(metadata)
                    detail = "Scanned current AUR recipe; the RPC version is advisory and may differ from the acquired commit."
                else:
                    raise ScanInputError("no cached recipe; pass --recipe-dir PATH or use --online")
                status = "reviewed" if not preflight or (source == "AUR" and comparison is not None) else "unreviewed"
                items.append(
                    AuditItem(
                        name=name,
                        installed_version=version,
                        candidate_version=candidate_version,
                        source=source,
                        status=status,
                        detail=detail,
                        report=report,
                    )
                )
            except (AurRpcError, GitAcquisitionError, ScanInputError, OSError) as exc:
                items.append(
                    AuditItem(
                        name=name,
                        installed_version=version,
                        candidate_version=candidate_version,
                        source=source,
                        status="unreviewed",
                        detail=safe_evidence(str(exc)),
                    )
                )
    return AuditReport(mode="preflight" if preflight else "audit", online=online, packages=tuple(items), repository_upgrades=repository_upgrades)


def audit_terminal(result: AuditReport) -> str:
    lines = [f"aurscan {result.mode} ({'online' if result.online else 'offline'})"]
    for item in result.packages:
        versions = item.installed_version or "unknown"
        if item.candidate_version:
            versions += f" -> {item.candidate_version}"
        decision = f", {item.report.decision.value}" if item.report else ""
        lines.append(f"  {sanitize_text(item.name)}  {sanitize_text(versions)}  {item.status}{decision} ({item.source})")
        if item.detail:
            lines.append(f"    {sanitize_text(item.detail)}")
        if item.report:
            lines.extend(f"    {finding.rule_id}: {sanitize_text(finding.title)}" for finding in item.report.findings)
            lines.extend(f"    Coverage: {sanitize_text(reason)}" for reason in (*item.report.coverage.unresolved, *item.report.errors)[:10])
    if not result.packages:
        lines.append("  No foreign packages to review.")
    if result.mode == "preflight":
        lines.append("Repository upgrades (cached pacman databases, archives unreviewed)")
        lines.extend(f"  {sanitize_text(name)}  {sanitize_text(version)}" for name, version in sorted(result.repository_upgrades.items()))
        if not result.repository_upgrades:
            lines.append("  None listed.")
    return "\n".join(lines) + "\n"
