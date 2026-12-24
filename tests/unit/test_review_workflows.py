from __future__ import annotations

import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest
import zstandard
from typer.testing import CliRunner

from aurscan import audit, scanner
from aurscan.cli import app
from aurscan.models import CoverageState, Decision, InstalledPackage, InventorySnapshot

RUNNER = CliRunner()
CHECKSUM = "a" * 64


def test_scan_uses_captured_bytes_and_checksums_by_architecture(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    recipe = tmp_path / "PKGBUILD"
    original = (
        "pkgver=1\n"
        "source_x86_64=(\n"
        '  "https://example.org/x-$pkgver"\n'
        ")\n"
        f"sha256sums_x86_64=('{CHECKSUM}')\n"
        "source_aarch64=('https://example.org/a')\n"
        "sha256sums_aarch64=('SKIP')\n"
    ).encode()
    recipe.write_bytes(original)
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "sample.install").write_text("post_install() { sudo true; }\n")
    capture = scanner.snapshot_local

    def capture_then_change(root: Path) -> scanner.RecipeSnapshot:
        snapshot = capture(root)
        recipe.write_text("pkgver=2\n")
        return snapshot

    monkeypatch.setattr(scanner, "snapshot_local", capture_then_change)
    report = scanner.scan_local(tmp_path)
    assert report.target.file_hashes == {"PKGBUILD": hashlib.sha256(original).hexdigest()}
    assert [(item.rule_id, item.line_start) for item in report.findings] == [("AURSCN-SRC-001", 6)]


def test_diff_compares_local_commit_and_ignores_shifted_findings(tmp_path: Path) -> None:
    def git(*args: str) -> None:
        subprocess.run(["/usr/bin/git", *args], cwd=tmp_path, check=True, capture_output=True, timeout=5)

    git("init")
    recipe = tmp_path / "PKGBUILD"
    recipe.write_text("source=('http://example.org/v1')\nsha256sums=('SKIP')\n")
    git("add", "PKGBUILD")
    git("-c", "user.name=Test", "-c", "user.email=test@example.invalid", "commit", "-m", "baseline")
    recipe.write_text("\nsource=('http://example.org/v1')\nsha256sums=('SKIP')\n")
    (tmp_path / "demo.install").write_text("post_install() { systemctl enable demo.service; }\n")

    result = RUNNER.invoke(app, ["diff", str(tmp_path), "-f", "json"])
    assert result.exit_code == 2
    report = json.loads(result.stdout)
    assert report["changed_files"] == ["PKGBUILD", "demo.install"]
    assert report["added_sources"] == []
    assert [finding["rule_id"] for finding in report["new_findings"]] == ["AURSCN-PERSIST-001"]
    assert not report["base"]["target"]["file_hashes"].keys() - {"PKGBUILD"}


@pytest.mark.parametrize("compressed", [False, True])
def test_archive_cli_reports_modes_and_embedded_hook(tmp_path: Path, compressed: bool) -> None:
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w") as tar:
        for name, payload, mode in (
            (".PKGINFO", b"pkgname = demo\n", 0o644),
            (".INSTALL", b"post_install() { systemctl enable demo.service; }\n", 0o644),
            ("usr/bin/demo", b"inert file", 0o4755),
        ):
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            member.mode = mode
            tar.addfile(member, io.BytesIO(payload))
    path = tmp_path / ("demo.pkg.tar.zst" if compressed else "demo.pkg.tar")
    path.write_bytes(zstandard.compress(raw.getvalue()) if compressed else raw.getvalue())
    result = RUNNER.invoke(app, ["scan-artifact", str(path), "--format", "json"])
    assert result.exit_code == 2, result.stdout
    report = json.loads(result.stdout)
    assert {finding["rule_id"] for finding in report["findings"]} == {"AURSCN-PKG-002", "AURSCN-PERSIST-001"}
    assert report["target"]["file_hashes"] == {path.name: hashlib.sha256(path.read_bytes()).hexdigest()}


def test_install_hook_uncertainty_affects_coverage(tmp_path: Path) -> None:
    (tmp_path / "PKGBUILD").write_text("pkgname=demo\n")
    (tmp_path / "demo.install").write_text('post_install() { echo "$(printf test)"; }\n')
    report = scanner.scan_local(tmp_path)
    assert report.coverage.state == CoverageState.INCOMPLETE
    assert report.decision == Decision.REVIEW


def test_offline_audit_continues_and_preflight_lists_cached_upgrades(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    cached = tmp_path / "cached"
    cached.mkdir()
    (cached / "PKGBUILD").write_text("pkgname=cached\n")
    snapshot = InventorySnapshot(
        fingerprint="test",
        packages=(InstalledPackage(name="missing", version="1-1"), InstalledPackage(name="cached", version="1-1")),
    )
    monkeypatch.setattr(audit, "inventory_from_pacman", lambda **_: snapshot)
    monkeypatch.setattr(audit, "default_recipe_dirs", list)
    monkeypatch.setattr(audit, "pending_repo_upgrades", lambda: {"pacman": "2-1"})
    result = RUNNER.invoke(app, ["audit", "--recipe-dir", str(tmp_path), "-f", "json"])
    assert result.exit_code == 1
    packages = json.loads(result.stdout)["packages"]
    assert [item["status"] for item in packages] == ["reviewed", "unreviewed"]
    assert packages[0]["report"]["decision"] == "pass_with_notes"
    result = RUNNER.invoke(app, ["preflight", "--recipe-dir", str(tmp_path), "-f", "json"])
    assert result.exit_code == 1
    assert json.loads(result.stdout)["repository_upgrades"] == {"pacman": "2-1"}


def test_online_preflight_scans_newer_aur_recipe_and_continues_on_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from aurscan.acquisition.aur_rpc import AurMetadata, AurRpcError

    (tmp_path / "PKGBUILD").write_text("pkgname=updated\n")
    snapshot = InventorySnapshot(
        fingerprint="test",
        packages=(
            InstalledPackage(name="missing", version="1-1"),
            InstalledPackage(name="updated", version="1-1"),
            InstalledPackage(name="current", version="2-1"),
        ),
    )

    def exact(_client: object, name: str) -> AurMetadata:
        if name == "missing":
            raise AurRpcError("exact AUR package was not found")
        return AurMetadata.model_validate({"Name": name, "PackageBase": name, "Version": "2-1", "URLPath": "/test"})

    scanned: list[str] = []

    def scan(metadata: AurMetadata) -> scanner.ScanReport:
        scanned.append(metadata.name)
        return scanner.scan_local(tmp_path, requested=metadata.name)

    monkeypatch.setattr(audit, "inventory_from_pacman", lambda **_: snapshot)
    monkeypatch.setattr(audit, "pending_repo_upgrades", dict)
    monkeypatch.setattr(audit.AurRpcClient, "exact", exact)
    monkeypatch.setattr(audit, "_compare", lambda installed, available: -1 if installed != available else 0)
    monkeypatch.setattr(audit, "scan_aur", scan)
    report = audit.review_installed([], directories=[], online=True, preflight=True)
    assert scanned == ["updated"]
    assert {package.name: package.status for package in report.packages} == {
        "current": "no_update",
        "updated": "reviewed",
        "missing": "unreviewed",
    }
