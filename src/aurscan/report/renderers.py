"""Report renderers for terminal, JSON, and SARIF outputs."""

from __future__ import annotations

import json
import os
from typing import Any

from aurscan.models import ScanReport, Severity
from aurscan.redaction import safe_evidence, sanitize_text


def to_json(report: ScanReport) -> str:
    return report.canonical_json() + "\n"


def to_sarif(report: ScanReport) -> str:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    level_map = {
        Severity.INFO: "note",
        Severity.LOW: "note",
        Severity.MEDIUM: "warning",
        Severity.HIGH: "error",
        Severity.CRITICAL: "error",
    }
    for finding in report.findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": sanitize_text(finding.title, 200),
                "shortDescription": {"text": sanitize_text(finding.title, 200)},
                "help": {"text": sanitize_text(finding.remediation, 1_000)},
            },
        )
        result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": level_map[finding.severity],
            "message": {"text": sanitize_text(finding.explanation, 2_000)},
            "fingerprints": {"aurscan/v1": finding.fingerprint},
            "properties": {
                "severity": finding.severity.value,
                "confidence": finding.confidence.value,
            },
        }
        if finding.file:
            region: dict[str, Any] = {}
            if finding.line_start is not None:
                region["startLine"] = finding.line_start
            if finding.line_end is not None:
                region["endLine"] = finding.line_end
            result["locations"] = [{"physicalLocation": {"artifactLocation": {"uri": finding.file}, "region": region}}]
        results.append(result)
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "aurscan",
                        "version": report.tool_version,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
                "properties": {
                    "decision": report.decision.value,
                    "coverage": report.coverage.state.value,
                },
            }
        ],
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n"


def to_terminal(report: ScanReport, *, color: bool | None = None) -> str:
    use_color = (os.environ.get("NO_COLOR") is None) if color is None else color

    def decorate(value: str, code: str) -> str:
        return f"\033[{code}m{value}\033[0m" if use_color else value

    lines = [
        "aurscan static report",
        f"Target: {sanitize_text(report.target.requested, 200)}",
        f"Path: {sanitize_text(report.target.local_path, 400)}",
        f"Commit: {sanitize_text(report.target.commit or 'local-unpinned', 100)}",
        f"Decision: {decorate(report.decision.value, {'block': '31', 'review': '33', 'error': '31'}.get(report.decision.value, '32'))}",
        f"Coverage: {report.coverage.state.value}",
    ]
    if report.reasons:
        lines.append("Reasons:")
        lines.extend(f"  - {sanitize_text(reason)}" for reason in report.reasons)
    if report.findings:
        lines.append("Findings:")
        for finding in sorted(
            report.findings,
            key=lambda item: (-_severity_value(item.severity), item.rule_id, item.fingerprint),
        ):
            location = f"{finding.file}:{finding.line_start}" if finding.file and finding.line_start else (finding.file or "unknown")
            lines.append(f"  [{finding.severity.value}/{finding.confidence.value}] {finding.rule_id} {location}")
            lines.append(f"    {sanitize_text(finding.title)} — {sanitize_text(finding.explanation)}")
            lines.append(f"    Evidence: {safe_evidence(finding.evidence)}")
            lines.append(f"    Remediation: {sanitize_text(finding.remediation)}")
    if report.coverage.unresolved:
        lines.append("Unknown coverage:")
        lines.extend(f"  - {sanitize_text(item)}" for item in report.coverage.unresolved[:100])
    if report.errors:
        lines.append("Errors:")
        lines.extend(f"  - {sanitize_text(item)}" for item in report.errors)
    lines.append("Note: a pass_with_notes result is not a declaration of safety.")
    return "\n".join(lines) + "\n"


def _severity_value(severity: Severity) -> int:
    return {
        Severity.INFO: 0,
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 3,
        Severity.CRITICAL: 4,
    }[severity]
