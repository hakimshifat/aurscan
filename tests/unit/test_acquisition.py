from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from aurscan.acquisition import git_repo
from aurscan.models import CoverageState
from aurscan.scanner import ScanInputError, scan_local, snapshot_local


def test_clone_pins_commit_using_fixed_git_options(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    commit = "a" * 40

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        assert args[:7] == ["/usr/bin/git", "-c", "protocol.file.allow=never", "-c", "core.hooksPath=/dev/null", "clone", "--depth=1"]
        assert "--no-recurse-submodules" in args
        assert args[-2:] == ["https://aur.archlinux.org/demo.git", str(tmp_path / "demo")]
        assert kwargs["cwd"] == tmp_path
        git = Path(args[-1]) / ".git"
        (git / "refs" / "heads").mkdir(parents=True)
        (git / "HEAD").write_text("ref: refs/heads/main\n")
        (git / "refs" / "heads" / "main").write_text(commit + "\n")
        return subprocess.CompletedProcess(args, 0)

    monkeypatch.setattr(git_repo.subprocess, "run", run)
    assert git_repo.clone_package_base("demo", workspace=tmp_path) == (tmp_path / "demo", commit)
    with pytest.raises(git_repo.GitAcquisitionError, match="invalid package base"):
        git_repo.clone_package_base("../other", workspace=tmp_path)


@pytest.mark.parametrize("returncode", [0, 1])
def test_clone_rejects_failed_or_unpinned_acquisition(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, returncode: int) -> None:
    monkeypatch.setattr(git_repo.subprocess, "run", lambda args, **_: subprocess.CompletedProcess(args, returncode))
    expected = "could not pin" if returncode == 0 else "Git acquisition failed"
    with pytest.raises(git_repo.GitAcquisitionError, match=expected):
        git_repo.clone_package_base("demo", workspace=tmp_path)


def test_snapshot_skips_nonregular_files_and_flags_invalid_encoding(tmp_path: Path) -> None:
    repo = tmp_path / "recipe"
    repo.mkdir()
    outside = tmp_path / "outside"
    outside.write_text("external data")
    (repo / "example.install").symlink_to(outside)
    (repo / "PKGBUILD").write_bytes(b"pkgname=demo\n# \xff\n")

    report = scan_local(repo)
    assert report.coverage.state == CoverageState.INCOMPLETE
    assert set(report.target.file_hashes) == {"PKGBUILD"}
    assert {"could not read bounded regular file: example.install", "PKGBUILD: possible invalid UTF-8"} <= set(report.coverage.skipped)
    with pytest.raises(ScanInputError, match="not a directory"):
        snapshot_local(outside)
