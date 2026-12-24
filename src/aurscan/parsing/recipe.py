"""Conservative normalization of recipe metadata for rule evaluation."""

from __future__ import annotations

from aurscan.models import CommandEvidence, DependencyType, ParsedRecipe, SourceEntry
from aurscan.parsing.bash_ast import BashParseResult, parse_bash
from aurscan.parsing.srcinfo import SrcinfoDocument, parse_srcinfo

CHECKSUM_NAMES = ("sha512sums", "sha256sums", "b2sums", "sha384sums", "sha1sums", "md5sums")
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
    for name, values in result.arrays.items():
        if name != "source" and not name.startswith("source_"):
            continue
        architecture = name.removeprefix("source_") if name != "source" else None
        for value, line in zip(values, result.array_lines[name], strict=True):
            base = value.split("::", 1)[-1]
            location, _, fragment = base.partition("#")
            ref = next((part.split("=", 1)[1] for part in fragment.split("&") if part.startswith(("commit=", "rev="))), None)
            is_vcs = location.startswith(("git+", "hg+", "svn+", "bzr+")) or location.endswith((".git", ".hg"))
            entries.append(SourceEntry(value=value, line=line, architecture=architecture, is_vcs=is_vcs, vcs_ref=ref))
    return tuple(entries)


def _srcinfo_mismatches(result: BashParseResult, srcinfo: SrcinfoDocument | None) -> tuple[str, ...]:
    if srcinfo is None or not srcinfo.packages:
        return ()
    mismatches: list[str] = []
    keys = {"source", "depends", *result.arrays, *srcinfo.global_fields}
    for key in sorted(keys):
        if key not in {"source", "depends"} and not key.startswith(("source_", "depends_")):
            continue
        expected = result.arrays.get(key, ())
        observed = srcinfo.values(key)
        if key in result.arrays and expected != observed:
            mismatches.append(f"{key}: PKGBUILD literals differ from .SRCINFO")
    return tuple(mismatches)


def parse_recipe(files: dict[str, str], *, path: str) -> tuple[ParsedRecipe, tuple[str, ...]]:
    result = parse_bash(files["PKGBUILD"], path="PKGBUILD")
    srcinfo: SrcinfoDocument | None = None
    parse_errors = list(result.errors)
    unresolved = list(result.unresolved)
    if ".SRCINFO" in files:
        try:
            srcinfo = parse_srcinfo(files[".SRCINFO"])
            unresolved.extend(f".SRCINFO:{item}" for item in srcinfo.errors)
        except ValueError as exc:
            parse_errors.append(f".SRCINFO: {exc}")
    dependencies = {kind: _first_literal(result, name) for name, kind in _DEPENDENCY_NAMES.items()}
    checksums = {
        name: values for name, values in result.arrays.items() if name in CHECKSUM_NAMES or any(name.startswith(f"{kind}_") for kind in CHECKSUM_NAMES)
    }
    install_commands: list[CommandEvidence] = []
    for name, content in files.items():
        if name.endswith(".install"):
            install = parse_bash(content, path=name)
            install_commands.extend(install.commands)
            parse_errors.extend(install.errors)
            unresolved.extend(install.unresolved)
    recipe = ParsedRecipe(
        path=path,
        sources=_source_entries(result),
        checksums=checksums,
        validpgpkeys=_first_literal(result, "validpgpkeys"),
        dependencies=dependencies,
        functions=result.functions,
        commands=tuple((*result.commands, *install_commands)),
        unresolved=tuple(dict.fromkeys(unresolved)),
        parser_errors=tuple(parse_errors),
        srcinfo_mismatches=_srcinfo_mismatches(result, srcinfo),
    )
    return recipe, tuple(parse_errors)
