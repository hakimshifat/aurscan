"""Normalized domain models for aurscan.

The models deliberately separate severity, confidence, coverage, and policy decision.
They contain only bounded, redacted evidence intended for reports.
"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, cast

from pydantic import BaseModel, ConfigDict, Field


class Severity(StrEnum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Confidence(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class Decision(StrEnum):
    PASS_WITH_NOTES = "pass_with_notes"
    REVIEW = "review"
    BLOCK = "block"
    ERROR = "error"


class CoverageState(StrEnum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"
    FAILED = "failed"


class DependencyType(StrEnum):
    RUNTIME = "runtime"
    BUILD = "build"
    CHECK = "check"
    OPTIONAL = "optional"


class Origin(StrEnum):
    OFFICIAL = "official"
    AUR_CANDIDATE = "aur_candidate"
    FOREIGN_UNKNOWN = "foreign_unknown"
    VIRTUAL_PROVIDER = "virtual_provider"
    UNRESOLVED = "unresolved"
    AMBIGUOUS = "ambiguous"


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=False)


class SourceEntry(StrictModel):
    value: str
    line: int
    architecture: str | None = None
    is_vcs: bool = False
    vcs_ref: str | None = None


class ParsedRecipe(StrictModel):
    path: str
    sources: tuple[SourceEntry, ...] = ()
    checksums: dict[str, tuple[str, ...]] = {}
    validpgpkeys: tuple[str, ...] = ()
    dependencies: dict[DependencyType, tuple[str, ...]] = {}
    functions: dict[str, tuple[int, int]] = {}
    commands: tuple[CommandEvidence, ...] = ()
    unresolved: tuple[str, ...] = ()
    parser_errors: tuple[str, ...] = ()
    srcinfo_mismatches: tuple[str, ...] = ()


class CommandEvidence(StrictModel):
    file: str
    line_start: int
    line_end: int
    text: str
    function: str | None = None
    tokens: tuple[str, ...] = ()
    has_substitution: bool = False
    has_pipeline: bool = False


class Finding(StrictModel):
    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    file: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    evidence: str = ""
    explanation: str
    impact: str
    remediation: str
    references: tuple[str, ...] = ()
    fingerprint: str
    suppressed: bool = False

    @classmethod
    def create(
        cls,
        *,
        rule_id: str,
        title: str,
        category: str,
        severity: Severity,
        confidence: Confidence,
        explanation: str,
        impact: str,
        remediation: str,
        file: str | None = None,
        line_start: int | None = None,
        line_end: int | None = None,
        evidence: str = "",
        references: tuple[str, ...] = (),
    ) -> Finding:
        material = "|".join(str(value) for value in (rule_id, file or "", line_start or 0, line_end or 0, evidence[:500]))
        fingerprint = hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()[:24]
        return cls(
            rule_id=rule_id,
            title=title,
            category=category,
            severity=severity,
            confidence=confidence,
            file=file,
            line_start=line_start,
            line_end=line_end,
            evidence=evidence,
            explanation=explanation,
            impact=impact,
            remediation=remediation,
            references=references,
            fingerprint=fingerprint,
        )


class Coverage(StrictModel):
    state: CoverageState = CoverageState.COMPLETE
    inspected: tuple[str, ...] = ()
    skipped: tuple[str, ...] = ()
    unresolved: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()

    def with_unresolved(self, *items: str) -> Coverage:
        return self.model_copy(
            update={
                "state": CoverageState.INCOMPLETE,
                "unresolved": tuple(dict.fromkeys((*self.unresolved, *items))),
            }
        )


class ScanTarget(StrictModel):
    requested: str
    local_path: str
    package_base: str | None = None
    commit: str | None = None
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    file_hashes: dict[str, str] = {}
    scanner_version: str = "0.1.0"
    ruleset_version: str = "2026.08.0"


class ComponentIdentity(StrictModel):
    name: str
    version: str | None = None
    ecosystem: str | None = None
    purl: str | None = None
    mapping_method: str
    confidence: Confidence


class Advisory(StrictModel):
    advisory_id: str
    aliases: tuple[str, ...] = ()
    summary: str = ""
    severity: str | None = None
    affected: str | None = None
    fixed: str | None = None
    withdrawn: bool = False
    source: str
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(UTC))


class DependencyNode(StrictModel):
    name: str
    constraint: str | None = None
    original: str
    dependency_type: DependencyType
    origin: Origin = Origin.UNRESOLVED
    depth: int = 0
    children: tuple[str, ...] = ()


class ScanReport(StrictModel):
    schema_version: str = "1.0.0"
    tool: str = "aurscan"
    tool_version: str = "0.1.0"
    target: ScanTarget
    decision: Decision
    reasons: tuple[str, ...] = ()
    findings: tuple[Finding, ...] = ()
    coverage: Coverage = Field(default_factory=Coverage)
    dependencies: tuple[DependencyNode, ...] = ()
    advisories: tuple[Advisory, ...] = ()
    identities: tuple[ComponentIdentity, ...] = ()
    errors: tuple[str, ...] = ()
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))

    def canonical_dict(self) -> dict[str, Any]:
        return cast(dict[str, Any], json.loads(self.model_dump_json(exclude_none=True, by_alias=True)))

    def canonical_json(self) -> str:
        return json.dumps(self.canonical_dict(), sort_keys=True, separators=(",", ":"))


class InstalledPackage(StrictModel):
    name: str
    version: str
    architecture: str | None = None
    install_reason: str | None = None
    install_date: datetime | None = None
    dependencies: tuple[str, ...] = ()
    origin: Origin = Origin.FOREIGN_UNKNOWN
    available_version: str | None = None
    recipe_provenance: str = "unknown"


class InventorySnapshot(StrictModel):
    fingerprint: str
    captured_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    packages: tuple[InstalledPackage, ...] = ()
    configured_repositories: tuple[str, ...] = ()
    summary: dict[str, int] = {}


ParsedRecipe.model_rebuild()
