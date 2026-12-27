from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aurscan.cli import app
from aurscan.inventory import alpm
from aurscan.models import Origin

runner = CliRunner()


def test_offline_scan_reports_dynamic_recipe_without_running_it(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    target = tmp_path / "PKGBUILD"
    target.write_text(f"pkgname=demo\nexample=$(touch '{marker}')\n")
    destination = tmp_path / "reports" / "recipe.json"

    result = runner.invoke(app, ["scan", str(target), "--offline", "-f", "json", "-o", str(destination)])
    assert result.exit_code in (1, 2), result.output
    report = json.loads(destination.read_text())
    assert report["coverage"]["state"] == "incomplete"
    assert any("command_substitution" in item for item in report["coverage"]["unresolved"])
    assert not marker.exists()


def test_scan_rejects_conflicting_inputs_and_missing_recipes(tmp_path: Path) -> None:
    result = runner.invoke(app, ["scan", "demo", "--local", str(tmp_path)])
    assert result.exit_code == 3
    assert "use a positional target or --local" in result.output

    result = runner.invoke(app, ["scan", "demo", "--aur", "--offline"])
    assert result.exit_code == 3
    assert "--aur requires a package name and network access" in result.output

    result = runner.invoke(app, ["scan", "demo", "--offline"])
    assert result.exit_code == 4
    assert "--offline requires a local recipe path" in result.output

    result = runner.invoke(app, ["scan", str(tmp_path)])
    assert result.exit_code == 3
    assert "must contain a bounded regular PKGBUILD" in result.output


def test_local_scan_current_directory_and_reporting_formats(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    (tmp_path / "PKGBUILD").write_text("pkgname=demo\n")
    terminal = runner.invoke(app, ["scan"])
    assert terminal.exit_code == 0, terminal.output
    assert tmp_path.name in terminal.output

    sarif = runner.invoke(app, ["scan", "--local", str(tmp_path), "-f", "sarif"])
    assert sarif.exit_code == 0, sarif.output
    assert json.loads(sarif.output)["version"] == "2.1.0"


def test_pacman_inventory_and_cli_use_only_read_queries(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    outputs = {
        "-Q": (0, "native 2-1\nforeign 1-1\ninvalid\n", ""),
        "-Qm": (0, "foreign 1-1\n", ""),
        "-Qu": (0, "native 2-1 -> 3-1\ninvalid\n", ""),
    }

    def run(args: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        command, option, *flags = args
        assert command == "/usr/bin/pacman"
        assert flags == ["--color", "never"]
        assert kwargs["timeout"] == 15
        calls.append(option)
        code, stdout, stderr = outputs[option]
        return subprocess.CompletedProcess(args, code, stdout, stderr)

    monkeypatch.setattr(alpm.shutil, "which", lambda command: command)
    monkeypatch.setattr(alpm.subprocess, "run", run)

    snapshot = alpm.inventory_from_pacman()
    assert [(pkg.name, pkg.origin) for pkg in snapshot.packages] == [("native", Origin.OFFICIAL), ("foreign", Origin.FOREIGN_UNKNOWN)]
    assert alpm.pending_repo_upgrades() == {"native": "3-1"}
    assert calls == ["-Qm", "-Q", "-Qu"]

    result = runner.invoke(app, ["installed", "--official-only", "--package", "native"])
    assert result.exit_code == 0, result.output
    assert "native\t2-1\tofficial" in result.output
    assert "foreign\t" not in result.output
    assert runner.invoke(app, ["installed", "--official-only", "--foreign-only"]).exit_code == 3

    outputs["-Qm"] = (1, "", "")
    assert not alpm.inventory_from_pacman(foreign_only=True).packages

    outputs["-Qm"] = (1, "", "query failed")
    assert runner.invoke(app, ["installed"]).exit_code == 5


def test_diagnostics_and_rule_catalog() -> None:
    doctor = runner.invoke(app, ["doctor"])
    assert doctor.exit_code == 0, doctor.output
    assert "static scanner is ready" in doctor.output
    assert "pacman" in doctor.output

    rules = runner.invoke(app, ["rules", "list"])
    assert rules.exit_code == 0, rules.output
    assert "AURSCN-PKG-002" in rules.output
