"""Conservative normalization of recipe metadata for rule evaluation."""

from __future__ import annotations

from pathlib import Path

from aurscan.models import CommandEvidence, DependencyType, ParsedRecipe, SourceEntry
from aurscan.parsing.bash_ast import BashParseResult, parse_bash
from aurscan.parsing.srcinfo import SrcinfoDocument, parse_srcinfo

_CHECKSUM_NAMES = ("sha512sums", "sha256sums", "b2sums", "sha384sums", "sha1sums", "md5sums")
_DEPENDENCY_NAMES = {
    "depends": DependencyType.RUNTIME,
    "makedepends": DependencyType.BUILD,
    "checkdepends": DependencyType.CHECK,
    "optdepends": DependencyType.OPTIONAL,
}


def _first_literal(result: BashParseResult, name: str) -> tuple[str, ...]:
    return result.arrays.get(name, ())


def _source_entries(result: BashParseResult) -> tuple[SourceEntry, ...]:
    entries: list[SourceEntry] = []
    for value in _first_literal(result, "source"):
        ref = None
        base = value
        if "::" in value:
            _, base = value.split("::", 1)
        if "#" in base:
            base, fragment = base.split("#", 1)
            for part in fragment.split("&"):
                if part.startswith(("commit=", "rev=")):
                    ref = part.split("=", 1)[1]
        is_vcs = any(base.startswith(prefix) for prefix in ("git+", "hg+", "svn+", "bzr+")) or base.endswith((".git", ".hg"))
        entries.append(SourceEntry(value=value, line=1, is_vcs=is_vcs, vcs_ref=ref))
    return tuple(entries)


def _srcinfo_mismatches(result: BashParseResult, srcinfo: SrcinfoDocument | None) -> tuple[str, ...]:
    if srcinfo is None or not srcinfo.packages:
        return ()
    mismatches: list[str] = []
    for key, expected in (
        ("source", result.arrays.get("source", ())),
        ("depends", result.arrays.get("depends", ())),
    ):
        observed = srcinfo.values(key)
        if expected and observed and set(expected) != set(observed):
            mismatches.append(f"{key}: PKGBUILD literals differ from .SRCINFO")
    return tuple(mismatches)


def parse_recipe(directory: Path) -> tuple[ParsedRecipe, tuple[str, ...]]:
    pkgbuild_path = directory / "PKGBUILD"
    if not pkgbuild_path.is_file() or pkgbuild_path.is_symlink():
        raise FileNotFoundError("local repository must contain a regular PKGBUILD")
    pkgbuild = pkgbuild_path.read_text(encoding="utf-8", errors="replace")
    result = parse_bash(pkgbuild, path="PKGBUILD")
    srcinfo: SrcinfoDocument | None = None
    parse_errors: list[str] = list(result.errors)
    srcinfo_path = directory / ".SRCINFO"
    if srcinfo_path.exists() and not srcinfo_path.is_symlink():
        try:
            srcinfo = parse_srcinfo(srcinfo_path.read_text(encoding="utf-8", errors="replace"))
            parse_errors.extend(srcinfo.errors)
        except ValueError as exc:
            parse_errors.append(f".SRCINFO: {exc}")
    dependencies: dict[DependencyType, tuple[str, ...]] = {}
    for name, dependency_type in _DEPENDENCY_NAMES.items():
        dependencies[dependency_type] = _first_literal(result, name)
    checksums = {name: _first_literal(result, name) for name in _CHECKSUM_NAMES if _first_literal(result, name)}
    install_commands: list[CommandEvidence] = []
    for install_path in sorted(directory.glob("*.install")):
        if install_path.is_symlink() or not install_path.is_file():
            parse_errors.append(f"skipped unsafe install path: {install_path.name}")
            continue
        install_result = parse_bash(install_path.read_text(encoding="utf-8", errors="replace"), path=install_path.name)
        install_commands.extend(install_result.commands)
        parse_errors.extend(install_result.errors)
    unresolved = tuple(
        dict.fromkeys(
            (
                *result.unresolved,
                *(f".SRCINFO:{item}" for item in (srcinfo.errors if srcinfo else ())),
            )
        )
    )
    recipe = ParsedRecipe(
        path=str(directory),
        sources=_source_entries(result),
        checksums=checksums,
        validpgpkeys=_first_literal(result, "validpgpkeys"),
        dependencies=dependencies,
        functions=result.functions,
        commands=tuple((*result.commands, *install_commands)),
        unresolved=unresolved,
        parser_errors=tuple(parse_errors),
        srcinfo_mismatches=_srcinfo_mismatches(result, srcinfo),
    )
    return recipe, tuple(parse_errors)
