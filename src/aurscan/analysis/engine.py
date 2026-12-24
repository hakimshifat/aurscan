"""Versioned static rules for local AUR recipe analysis."""

from __future__ import annotations

import math
import re
from collections import Counter
from urllib.parse import urlsplit

from aurscan.models import Confidence, Coverage, Finding, ParsedRecipe, Severity
from aurscan.redaction import safe_evidence

RULESET_VERSION = "2026.12.0"


def _finding(recipe: ParsedRecipe, **kwargs: object) -> Finding:
    evidence = safe_evidence(str(kwargs.pop("evidence", "")))
    return Finding.create(**kwargs, evidence=evidence)  # type: ignore[arg-type]


def _is_remote(value: str) -> bool:
    return value.lower().startswith(("http://", "https://"))


def _domain_flags(value: str) -> list[str]:
    flags: list[str] = []
    try:
        parsed = urlsplit(value)
        host = parsed.hostname or ""
        if parsed.username or parsed.password:
            flags.append("userinfo")
        if parsed.port not in (None, 80, 443):
            flags.append("unexpected-port")
        if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host) or ":" in host:
            flags.append("ip-literal")
        ascii_host = host.encode("idna").decode("ascii")
        if ascii_host.startswith("xn--") or ".xn--" in ascii_host:
            flags.append("punycode")
        if any(
            marker in host.lower()
            for marker in (
                "bit.ly",
                "tinyurl.com",
                "t.co",
                "pastebin",
                "paste.rs",
                "raw.githubusercontent.com",
            )
        ):
            flags.append("redirect-or-paste-host")
    except ValueError:
        flags.append("malformed-url")
    return flags


def _source_findings(recipe: ParsedRecipe) -> list[Finding]:
    findings: list[Finding] = []
    counts = Counter(source.architecture for source in recipe.sources)
    indexes: Counter[str | None] = Counter()
    for source in recipe.sources:
        arch = source.architecture
        suffix = f"_{arch}" if arch else ""
        strong = next(
            (name + suffix for name in ("sha512sums", "sha256sums", "b2sums", "sha384sums") if name + suffix in recipe.checksums),
            None,
        )
        index = indexes[arch]
        indexes[arch] += 1
        value = source.value.split("::", 1)[-1]
        if value.startswith("http://"):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-SRC-003",
                    title="Plain HTTP remote source",
                    category="source_integrity",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file="PKGBUILD",
                    line_start=source.line,
                    line_end=source.line,
                    evidence=value,
                    explanation="The recipe fetches a remote source over unencrypted HTTP.",
                    impact="A network attacker could alter source bytes before the build sees them.",
                    remediation="Use HTTPS and verify the source with a strong checksum and, where feasible, a trusted signature.",
                )
            )
        if _is_remote(value) and not source.is_vcs:
            if strong is None:
                findings.append(
                    _finding(
                        recipe,
                        rule_id="AURSCN-SRC-002",
                        title="Remote source lacks strong checksum",
                        category="source_integrity",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        file="PKGBUILD",
                        line_start=source.line,
                        line_end=source.line,
                        evidence=value,
                        explanation="No SHA-2, SHA-512, BLAKE2, or equivalent strong checksum array was recovered for a remote source.",
                        impact="The retrieved archive is not cryptographically bound to the recipe.",
                        remediation="Declare a matching strong checksum for every remote source and review changes deliberately.",
                    )
                )
            elif len(recipe.checksums[strong]) != counts[arch]:
                findings.append(
                    _finding(
                        recipe,
                        rule_id="AURSCN-SRC-002",
                        title="Remote source checksum coverage is incomplete",
                        category="source_integrity",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        file="PKGBUILD",
                        line_start=source.line,
                        line_end=source.line,
                        evidence=f"{strong}={recipe.checksums[strong]!r}",
                        explanation="The recovered checksum array has a different length from the matching source array.",
                        impact="At least one source may be accepted without strong integrity verification.",
                        remediation="Provide exactly one strong checksum per source entry.",
                    )
                )
        if any(
            index < len(values) and values[index] == "SKIP"
            for name, values in recipe.checksums.items()
            if (name.endswith(suffix) if arch else "_" not in name)
        ):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-SRC-001",
                    title="Checksum verification disabled",
                    category="source_integrity",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file="PKGBUILD",
                    line_start=source.line,
                    line_end=source.line,
                    evidence="checksum array contains SKIP",
                    explanation="SKIP disables checksum verification for one or more recipe sources.",
                    impact="Source tampering can pass the package build's integrity check.",
                    remediation="Replace SKIP with a strong checksum after reviewing the intended source bytes.",
                )
            )
        if source.is_vcs and not source.vcs_ref:
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-SRC-004",
                    title="Mutable VCS reference",
                    category="source_integrity",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    file="PKGBUILD",
                    line_start=source.line,
                    line_end=source.line,
                    evidence=value,
                    explanation="The VCS source does not contain a recoverable immutable commit reference.",
                    impact="A later build may resolve different source code from the same recipe.",
                    remediation="Pin the VCS source to a full commit where reproducibility and review matter.",
                )
            )
        if any(marker in value.lower() for marker in ("/latest", "latest.", "download?", "/master", "/main")):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-SRC-005",
                    title="Potentially mutable or suspicious source URL",
                    category="source_integrity",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    file="PKGBUILD",
                    line_start=source.line,
                    line_end=source.line,
                    evidence=value,
                    explanation="The URL contains a latest-style or branch-style reference that may change over time.",
                    impact="The build input may drift without a deliberate recipe change.",
                    remediation="Prefer versioned release URLs, immutable commits, and integrity verification.",
                )
            )
        flags = _domain_flags(value)
        if flags:
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-SRC-005",
                    title="Suspicious source URL structure",
                    category="source_integrity",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    file="PKGBUILD",
                    line_start=source.line,
                    line_end=source.line,
                    evidence=f"{value} ({', '.join(flags)})",
                    explanation="The source URL uses a structure that deserves manual provenance review.",
                    impact="Redirectors, IP literals, userinfo, or look-alike domains can hide the true source or enable interception.",
                    remediation="Use a canonical upstream domain and a pinned, verifiable artifact URL.",
                )
            )
        if re.search(r"(?i)(token|secret|password|api[_-]?key|access[_-]?key)\s*=", value):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-SRC-006",
                    title="Credential-like material in source URL",
                    category="source_integrity",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.MEDIUM,
                    file="PKGBUILD",
                    line_start=source.line,
                    line_end=source.line,
                    evidence=value,
                    explanation="A source URL appears to contain credential-like query material.",
                    impact="Secrets may be exposed to source hosts, logs, cache keys, or build metadata.",
                    remediation="Remove credentials from recipe URLs and use a public, immutable source instead.",
                )
            )
    return findings


def _command_findings(recipe: ParsedRecipe) -> list[Finding]:
    findings: list[Finding] = []
    for command in recipe.commands:
        text = command.text
        lower = text.lower()
        evidence = safe_evidence(text)
        if re.search(r"\b(curl|wget|fetch)\b[^|]*\|\s*(?:[^\s|]*/)?(?:sh|bash|python|perl|ruby|php)\b", lower) or re.search(
            r"\b(base64|openssl|xxd)\b[^|]*\|\s*(?:[^\s|]*/)?(?:sh|bash)\b", lower
        ):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-EXEC-001",
                    title="Download piped or interpreted as code",
                    category="execution",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    file=command.file,
                    line_start=command.line_start,
                    line_end=command.line_end,
                    evidence=evidence,
                    explanation="A network client or decoder feeds content directly into an interpreter.",
                    impact="Untrusted remote content can execute during package processing.",
                    remediation="Vendor reviewed sources, verify them before use, and never pipe downloads into interpreters.",
                )
            )
        if re.search(r"\b(eval|source|exec)\b|\b(bash|sh)\s+-c\b", lower):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-EXEC-002",
                    title="Dynamic or indirect command execution",
                    category="execution",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file=command.file,
                    line_start=command.line_start,
                    line_end=command.line_end,
                    evidence=evidence,
                    explanation="The recipe uses a dynamic execution primitive that static analysis cannot safely resolve.",
                    impact="Runtime behavior may differ materially from the visible recipe text.",
                    remediation="Replace dynamic execution with explicit, reviewable commands or isolate the behavior for manual review.",
                )
            )
        if re.search(r"\b(sudo|su|doas|mount|umount|insmod|modprobe|nsenter|unshare)\b", lower):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-PRIV-001",
                    title="Privilege or namespace operation in recipe",
                    category="privilege",
                    severity=Severity.CRITICAL,
                    confidence=Confidence.HIGH,
                    file=command.file,
                    line_start=command.line_start,
                    line_end=command.line_end,
                    evidence=evidence,
                    explanation="The recipe contains a command associated with privilege changes, mounts, devices, or namespace boundaries.",
                    impact="Host or build isolation boundaries may be modified.",
                    remediation="Remove the operation from static package logic; if legitimate, document why and review it in an isolated environment.",
                )
            )
        if re.search(r"\b(curl|wget|fetch|nc|netcat|socat|git|ssh)\b", lower) and command.function not in (None, "pkgver"):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-NET-001",
                    title="Network access outside declared sources",
                    category="network",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file=command.file,
                    line_start=command.line_start,
                    line_end=command.line_end,
                    evidence=evidence,
                    explanation="A command appears to access the network from a build, package, or install function instead of using declared sources.",
                    impact="The effective build input may be hidden from source review and checksum coverage.",
                    remediation="Declare all source inputs in source=() and avoid network access during recipe functions.",
                )
            )
        if re.search(
            r"(^|\s)(/etc|/usr|/boot|/var|/root|/home|/etc/ssh|\.ssh|\.gnupg|known_hosts)(/|\s|$)",
            lower,
        ) and re.search(r"\b(>|>>|cp|mv|install|rm|mkdir|tee|chmod|chown)\b", lower):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-FS-001",
                    title="Direct write to sensitive host path",
                    category="filesystem",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file=command.file,
                    line_start=command.line_start,
                    line_end=command.line_end,
                    evidence=evidence,
                    explanation="The command targets a sensitive host path or credential location.",
                    impact="Building or packaging may alter host configuration or user credentials when run unsafely.",
                    remediation="Limit writes to $srcdir and $pkgdir and let package metadata describe installed files.",
                )
            )
        if (command.file.endswith(".install") or command.file == ".INSTALL") and re.search(
            r"\b(systemctl|service|crontab|update-initramfs|useradd|groupadd|udevadm)\b", lower
        ):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-PERSIST-001",
                    title="Persistence or privileged lifecycle action",
                    category="lifecycle",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file=command.file,
                    line_start=command.line_start,
                    line_end=command.line_end,
                    evidence=evidence,
                    explanation="The install hook contains a service, scheduled task, user-management, or lifecycle command.",
                    impact="Installing the package may create persistence or alter privileged system state.",
                    remediation="Prefer declarative package files and document any required lifecycle action for manual review.",
                )
            )
        if re.search(r"\b(chmod|install)\b[^\n]*(?:\b(?:[0-7]*777|[0-7]*677|[0-7]*4777)\b|a\+[rwx])", lower) or re.search(r"\b(setcap|chown)\b", lower):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-PERM-001",
                    title="Privilege-sensitive permission or ownership change",
                    category="permissions",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    file=command.file,
                    line_start=command.line_start,
                    line_end=command.line_end,
                    evidence=evidence,
                    explanation="The recipe changes permissions, capabilities, or ownership in a security-sensitive way.",
                    impact="Installed files may become writable, privileged, or executable by unintended users.",
                    remediation="Use the narrowest package file modes and avoid capabilities or setuid behavior unless essential and reviewed.",
                )
            )
        if re.search(r"\b(base64|xxd|openssl\s+enc|gzip\s+-d|zlib)\b", lower) or _looks_high_entropy(text):
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-OBF-001",
                    title="Encoded or obfuscated executable content",
                    category="obfuscation",
                    severity=Severity.HIGH,
                    confidence=Confidence.MEDIUM,
                    file=command.file,
                    line_start=command.line_start,
                    line_end=command.line_end,
                    evidence=evidence,
                    explanation="The command contains an encoding or high-entropy construction that can conceal executable behavior.",
                    impact="Reviewers may not see the effective command or payload from the recipe text alone.",
                    remediation="Replace encoded payloads with transparent source files and document their provenance.",
                )
            )
    return findings


def _looks_high_entropy(text: str) -> bool:
    longest = max((part for part in re.split(r"\s+", text) if len(part) >= 80), key=len, default="")
    if not longest:
        return False
    counts = Counter(longest)
    entropy = -sum((count / len(longest)) * math.log2(count / len(longest)) for count in counts.values())
    return entropy > 4.5 and not longest.startswith(("http://", "https://"))


def analyze_recipe(recipe: ParsedRecipe, *, files: dict[str, str] | None = None) -> tuple[tuple[Finding, ...], Coverage]:
    findings = [*_source_findings(recipe), *_command_findings(recipe)]
    if recipe.srcinfo_mismatches:
        for mismatch in recipe.srcinfo_mismatches:
            findings.append(
                _finding(
                    recipe,
                    rule_id="AURSCN-META-001",
                    title=".SRCINFO material inconsistency",
                    category="metadata",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    file=".SRCINFO",
                    line_start=1,
                    line_end=1,
                    evidence=mismatch,
                    explanation="The declarative .SRCINFO values differ from literal values recoverable from PKGBUILD.",
                    impact="Package helpers may act on stale metadata instead of the reviewed recipe.",
                    remediation="Regenerate .SRCINFO with makepkg in a trusted maintainer workflow and review the resulting diff.",
                )
            )
    coverage = Coverage(inspected=("PKGBUILD", ".SRCINFO", "install hooks", "static rule set"))
    if recipe.unresolved:
        coverage = coverage.with_unresolved(*recipe.unresolved)
    if recipe.parser_errors:
        coverage = coverage.model_copy(update={"state": "failed", "errors": tuple(recipe.parser_errors)})
    if files is not None:
        for name, content in files.items():
            if any(ord(char) < 9 for char in content):
                findings.append(
                    _finding(
                        recipe,
                        rule_id="AURSCN-OBF-001",
                        title="Control character in scanned file",
                        category="obfuscation",
                        severity=Severity.HIGH,
                        confidence=Confidence.HIGH,
                        file=name,
                        line_start=1,
                        line_end=1,
                        evidence=content[:200],
                        explanation="A scanned file contains control characters that can conceal or alter review context.",
                        impact="Terminal viewers and downstream tooling may misinterpret the file.",
                        remediation="Remove control characters and review the file as raw bytes.",
                    )
                )
    return tuple(findings), coverage


def rule_catalog() -> tuple[dict[str, str], ...]:
    return (
        {"id": "AURSCN-SRC-001", "title": "Checksum verification disabled", "severity": "high"},
        {
            "id": "AURSCN-SRC-002",
            "title": "Remote source lacks strong checksum",
            "severity": "high",
        },
        {"id": "AURSCN-SRC-003", "title": "Plain HTTP remote source", "severity": "high"},
        {"id": "AURSCN-SRC-004", "title": "Mutable VCS reference", "severity": "medium"},
        {"id": "AURSCN-SRC-005", "title": "Suspicious source URL structure", "severity": "medium"},
        {
            "id": "AURSCN-SRC-006",
            "title": "Credential-like material in source URL",
            "severity": "critical",
        },
        {
            "id": "AURSCN-EXEC-001",
            "title": "Download piped or interpreted as code",
            "severity": "critical",
        },
        {
            "id": "AURSCN-EXEC-002",
            "title": "Dynamic or indirect command execution",
            "severity": "high",
        },
        {
            "id": "AURSCN-NET-001",
            "title": "Network access outside declared sources",
            "severity": "high",
        },
        {
            "id": "AURSCN-PRIV-001",
            "title": "Privilege or namespace operation in recipe",
            "severity": "critical",
        },
        {"id": "AURSCN-FS-001", "title": "Direct write to sensitive host path", "severity": "high"},
        {
            "id": "AURSCN-PERSIST-001",
            "title": "Persistence or privileged lifecycle action",
            "severity": "high",
        },
        {
            "id": "AURSCN-PERM-001",
            "title": "Privilege-sensitive permission or ownership change",
            "severity": "high",
        },
        {
            "id": "AURSCN-OBF-001",
            "title": "Encoded or obfuscated executable content",
            "severity": "high",
        },
        {"id": "AURSCN-META-001", "title": ".SRCINFO material inconsistency", "severity": "medium"},
    )
