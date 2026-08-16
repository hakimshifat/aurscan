"""Deterministic policy decisions and process exit codes."""

from __future__ import annotations

from dataclasses import dataclass

from aurscan.models import CoverageState, Decision, Finding, Severity

EXIT_CODES = {
    Decision.PASS_WITH_NOTES: 0,
    Decision.REVIEW: 1,
    Decision.BLOCK: 2,
    Decision.ERROR: 5,
}

_SEVERITY_ORDER = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True)
class Policy:
    block_severity: Severity = Severity.HIGH
    block_confidence: str = "high"
    fail_on: Severity = Severity.HIGH
    allowlist: frozenset[str] = frozenset()


def _is_blocking(finding: Finding, policy: Policy) -> bool:
    if finding.suppressed or finding.fingerprint in policy.allowlist:
        return False
    return _SEVERITY_ORDER[finding.severity] >= _SEVERITY_ORDER[policy.block_severity] and finding.confidence.value == policy.block_confidence


def decide(
    *,
    findings: tuple[Finding, ...],
    coverage: CoverageState,
    errors: tuple[str, ...] = (),
    policy: Policy | None = None,
) -> tuple[Decision, tuple[str, ...]]:
    policy = policy or Policy()
    if errors or coverage in (CoverageState.FAILED,):
        return Decision.ERROR, ("scanner or parser errors prevent a complete decision",)
    reasons: list[str] = []
    blockers = [finding for finding in findings if _is_blocking(finding, policy)]
    if blockers:
        reasons.append(f"{len(blockers)} high-confidence finding(s) meet the block threshold")
        return Decision.BLOCK, tuple(reasons)
    if coverage == CoverageState.INCOMPLETE:
        reasons.append("static coverage is incomplete or contains unresolved behavior")
    if findings:
        reasons.append(f"{len(findings)} finding(s) require review")
        return Decision.REVIEW, tuple(reasons)
    if coverage == CoverageState.INCOMPLETE:
        return Decision.REVIEW, tuple(reasons)
    return Decision.PASS_WITH_NOTES, ("no blocking finding was identified; this is not a safety certification",)


def exit_code(decision: Decision) -> int:
    return EXIT_CODES[decision]
