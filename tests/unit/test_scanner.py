from __future__ import annotations

import json
from pathlib import Path

from aurscan.models import CoverageState, Decision
from aurscan.parsing.srcinfo import parse_srcinfo
from aurscan.policy.evaluator import decide
from aurscan.redaction import redact_secrets, sanitize_text
from aurscan.report.renderers import to_json, to_sarif, to_terminal
from aurscan.scanner import scan_local

ROOT = Path(__file__).parents[2]


def test_benign_fixture_has_no_findings() -> None:
    report = scan_local(ROOT / "fixtures" / "benign", requested="example-package")
    assert report.decision == Decision.PASS_WITH_NOTES
    assert report.findings == ()
    assert report.coverage.state == CoverageState.COMPLETE
    assert report.target.file_hashes["PKGBUILD"]


def test_adversarial_fixture_blocks_and_redacts() -> None:
    report = scan_local(ROOT / "fixtures" / "adversarial", requested="evil-fixture")
    ids = {finding.rule_id for finding in report.findings}
    assert report.decision == Decision.BLOCK
    assert {
        "AURSCN-SRC-001",
        "AURSCN-SRC-003",
        "AURSCN-SRC-006",
        "AURSCN-EXEC-001",
        "AURSCN-PRIV-001",
    } <= ids
    assert all("super-secret-value" not in finding.evidence for finding in report.findings)
    assert any(finding.file == "example.install" for finding in report.findings)


def test_dynamic_content_is_incomplete_not_benign(tmp_path: Path) -> None:
    (tmp_path / "PKGBUILD").write_text('pkgname=x\npkgver=1\npkgrel=1\nsource=("$URL")\nfoo=$(cat secret)\n', encoding="utf-8")
    report = scan_local(tmp_path)
    assert report.coverage.state == CoverageState.INCOMPLETE
    assert report.decision in {Decision.REVIEW, Decision.ERROR}
    assert report.coverage.unresolved


def test_srcinfo_parser_is_declarative_and_handles_split_packages() -> None:
    document = parse_srcinfo("pkgbase = base\n\tarch = x86_64\n\npkgname = one\n\tdepends = glibc\n\npkgname = two\n\tdepends = openssl\n")
    assert document.errors == ()
    assert [package.name for package in document.packages] == ["one", "two"]
    assert document.values("arch") == ("x86_64",)
    assert document.values("depends", "two") == ("openssl",)


def test_redaction_is_idempotent_and_terminal_safe() -> None:
    value = "https://example.org/a?token=secret-value\x1b]8;;https://evil.example\x07"
    once = redact_secrets(value)
    twice = redact_secrets(once)
    assert once == twice
    assert "secret-value" not in once
    assert "\x1b" not in sanitize_text(value)


def test_reports_are_parseable_and_untrusted_text_is_escaped() -> None:
    report = scan_local(ROOT / "fixtures" / "adversarial")
    payload = json.loads(to_json(report))
    assert payload["schema_version"] == "1.0.0"
    sarif = json.loads(to_sarif(report))
    assert sarif["version"] == "2.1.0"
    terminal = to_terminal(report, color=False)
    assert "super-secret-value" not in terminal
    assert "\x1b" not in terminal


def test_policy_never_passes_failed_coverage() -> None:
    decision, reasons = decide(findings=(), coverage=CoverageState.FAILED, errors=("parse",))
    assert decision == Decision.ERROR
    assert reasons
