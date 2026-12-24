"""Inspect an existing Arch package archive without extracting member paths."""

from __future__ import annotations

import hashlib
import io
import os
import posixpath
import stat
import tarfile
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Self

import zstandard

from aurscan.analysis.engine import RULESET_VERSION, analyze_recipe
from aurscan.models import Confidence, CoverageState, Finding, ParsedRecipe, ScanReport, ScanTarget, Severity
from aurscan.parsing.bash_ast import parse_bash
from aurscan.policy.evaluator import decide
from aurscan.redaction import safe_evidence, sanitize_text
from aurscan.scanner import MAX_FILE_BYTES, MAX_FILES, ScanInputError

ARTIFACT_RULES = (
    {"id": "AURSCN-PKG-001", "title": "Unsafe or conflicting archive entry", "severity": "high"},
    {"id": "AURSCN-PKG-002", "title": "Setuid or setgid file", "severity": "high"},
    {"id": "AURSCN-PKG-003", "title": "System hook or service", "severity": "medium"},
)

MAX_ARCHIVE_BYTES = 512 * 1024 * 1024
MAX_EXPANDED_BYTES = 1024 * 1024 * 1024
_PERSISTENCE = ("usr/lib/systemd/system/", "usr/share/libalpm/hooks/", "etc/xdg/autostart/", "etc/cron.")


class _BoundedReader(io.RawIOBase):
    def __init__(self, stream: BinaryIO, limit: int, *, hash_bytes: bool = False) -> None:
        super().__init__()
        self.stream = stream
        self.remaining = limit
        self.digest = hashlib.sha256() if hash_bytes else None

    def read(self, size: int = -1) -> bytes:
        wanted = self.remaining + 1 if size < 0 else min(size, self.remaining + 1)
        data = self.stream.read(wanted)
        self.remaining -= len(data)
        if self.remaining < 0:
            raise ScanInputError("archive byte limit exceeded")
        if self.digest is not None:
            self.digest.update(data)
        return data


class _BoundedTarInfo(tarfile.TarInfo):
    @classmethod
    def frombuf(cls, buf: bytes | bytearray, encoding: str, errors: str) -> Self:
        member = super().frombuf(buf, encoding, errors)
        metadata_types = (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK, tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.SOLARIS_XHDTYPE)
        if member.size < 0 or (member.type in metadata_types and member.size > MAX_FILE_BYTES):
            raise ScanInputError("invalid or oversized tar metadata")
        if member.type == tarfile.GNUTYPE_SPARSE:
            raise ScanInputError("sparse archive entries are unsupported")
        return member


def _member_finding(rule: str, path: str, title: str, severity: Severity, impact: str) -> Finding:
    return Finding.create(
        rule_id=rule,
        title=title,
        category="archive",
        severity=severity,
        confidence=Confidence.HIGH,
        file=safe_evidence(path),
        evidence=safe_evidence(path),
        explanation=title,
        impact=impact,
        remediation="Review the archive and confirm the entry matches the package's intended purpose before installation.",
    )


def _inspect(stream: _BoundedReader, path: Path) -> tuple[list[Finding], str, list[str]]:
    findings: list[Finding] = []
    skipped: list[str] = []
    seen: set[str] = set()
    metadata = False
    hook = ""
    with tarfile.open(fileobj=stream, mode="r|", tarinfo=_BoundedTarInfo) as archive:
        for count, member in enumerate(archive, 1):
            if count > MAX_FILES:
                raise ScanInputError("archive member-count limit exceeded")
            if member.size < 0 or member.size > MAX_EXPANDED_BYTES:
                raise ScanInputError("invalid or oversized archive member")
            name = PurePosixPath(member.name).as_posix()
            if name.startswith("/") or ".." in PurePosixPath(name).parts:
                findings.append(_member_finding("AURSCN-PKG-001", name, "Unsafe archive path", Severity.HIGH, "The path can escape its install root."))
                continue
            if name in seen:
                findings.append(_member_finding("AURSCN-PKG-001", name, "Duplicate archive path", Severity.HIGH, "Multiple entries conflict."))
            seen.add(name)
            if member.isreg() and member.mode & (stat.S_ISUID | stat.S_ISGID):
                findings.append(_member_finding("AURSCN-PKG-002", name, "Setuid or setgid file", Severity.HIGH, "Execution may acquire elevated identity."))
            if member.issparse():
                raise ScanInputError("sparse archive entries are unsupported")
            if not member.isdir() and name.startswith(_PERSISTENCE):
                findings.append(
                    _member_finding("AURSCN-PKG-003", name, "System hook or service", Severity.MEDIUM, "The package can register persistent behavior.")
                )
            if member.issym() or member.islnk():
                destination = posixpath.normpath(posixpath.join(posixpath.dirname(name) if member.issym() else "", member.linkname))
                if destination == ".." or destination.startswith(("/", "../")):
                    findings.append(
                        _member_finding(
                            "AURSCN-PKG-001",
                            name,
                            "Archive link targets a host path",
                            Severity.HIGH,
                            "Installation can reference files outside the package tree.",
                        )
                    )
            if member.isdev() or member.isfifo():
                findings.append(
                    _member_finding("AURSCN-PKG-001", name, "Special file in package", Severity.HIGH, "Installation can create device nodes or named pipes.")
                )
            if name in {".INSTALL", ".PKGINFO"}:
                if not member.isreg() or member.size > MAX_FILE_BYTES or member.issparse():
                    skipped.append(f"{name}: metadata or hook could not be inspected")
                    continue
                entry = archive.extractfile(member)
                assert entry is not None
                with entry:
                    data = entry.read().decode("utf-8", "replace")
                if "\ufffd" in data:
                    skipped.append(f"{name}: possible invalid UTF-8")
                if name == ".INSTALL":
                    hook = data
                else:
                    metadata = any(line.startswith("pkgname = ") and line[10:].strip() for line in data.splitlines())
    if not metadata:
        skipped.append(f"{safe_evidence(path.name)}: missing package name in .PKGINFO")
    return findings, hook, skipped


def scan_artifact(path: Path) -> ScanReport:
    path = path.absolute()
    if not path.name.endswith((".pkg.tar.zst", ".pkg.tar")):
        raise ScanInputError("provide a .pkg.tar.zst or .pkg.tar file")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        with os.fdopen(fd, "rb") as raw:
            info = os.fstat(raw.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_ARCHIVE_BYTES:
                raise ScanInputError("archive is non-regular or exceeds size limit")
            compressed = _BoundedReader(raw, MAX_ARCHIVE_BYTES, hash_bytes=True)
            if path.name.endswith(".zst"):
                decoder = zstandard.ZstdDecompressor(max_window_size=64 * 1024)
                with decoder.stream_reader(compressed, closefd=False) as expanded:
                    bounded = _BoundedReader(expanded, MAX_EXPANDED_BYTES)
                    findings, hook, skipped = _inspect(bounded, path)
                    while bounded.read(65_536):
                        pass
            else:
                findings, hook, skipped = _inspect(compressed, path)
            while compressed.read(65_536):
                pass
    except (tarfile.TarError, zstandard.ZstdError, RecursionError) as exc:
        raise ScanInputError("invalid or unsupported package archive") from exc
    parsed = parse_bash(hook, path=".INSTALL")
    hook_findings, coverage = analyze_recipe(ParsedRecipe(path=str(path), commands=parsed.commands, unresolved=parsed.unresolved, parser_errors=parsed.errors))
    state = CoverageState.FAILED if parsed.errors else CoverageState.INCOMPLETE if skipped or parsed.unresolved else CoverageState.COMPLETE
    coverage = coverage.model_copy(update={"state": state, "inspected": ("archive member metadata", ".PKGINFO", ".INSTALL"), "skipped": tuple(skipped)})
    results = (*findings, *hook_findings)
    decision, reasons = decide(findings=results, coverage=state)
    assert compressed.digest is not None
    target = ScanTarget(
        requested=sanitize_text(path.name),
        local_path=sanitize_text(str(path)),
        file_hashes={sanitize_text(path.name): compressed.digest.hexdigest()},
        ruleset_version=RULESET_VERSION,
    )
    return ScanReport(target=target, decision=decision, reasons=reasons, findings=results, coverage=coverage, errors=tuple((*skipped, *parsed.errors)))
