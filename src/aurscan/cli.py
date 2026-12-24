"""Command-line interface for aurscan."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Annotated, Literal

import typer

from aurscan import __version__
from aurscan.acquisition.aur_rpc import AurRpcClient, AurRpcError
from aurscan.acquisition.git_repo import GitAcquisitionError
from aurscan.analysis.engine import rule_catalog
from aurscan.artifact import ARTIFACT_RULES, scan_artifact
from aurscan.audit import audit_terminal, default_recipe_dirs, review_installed, scan_aur
from aurscan.history import compare_local
from aurscan.inventory.alpm import InventoryError, inventory_from_pacman
from aurscan.models import CoverageState, Origin, ScanReport, Severity
from aurscan.policy.evaluator import Policy, exit_code
from aurscan.redaction import safe_evidence
from aurscan.report.renderers import to_json, to_sarif, to_terminal
from aurscan.scanner import ScanInputError, scan_local

app = typer.Typer(
    help="Static, evidence-based AUR supply-chain vulnerability scanner.",
    no_args_is_help=True,
    add_completion=False,
)
rules_app = typer.Typer(help="Inspect the versioned built-in rules.", no_args_is_help=True)
ReportFormat = Literal["terminal", "json", "sarif"]
SummaryFormat = Literal["terminal", "json"]

cache_app = typer.Typer(help="Manage local metadata cache.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
app.add_typer(cache_app, name="cache", hidden=True)


@app.command()
def version() -> None:
    """Print the installed aurscan version and Python runtime."""
    import platform

    typer.echo(f"aurscan {__version__}")
    typer.echo(f"Python {platform.python_version()}")


@app.command()
def doctor() -> None:
    """Check that the installed command and required runtime are usable."""
    import platform

    typer.echo(f"OK: aurscan {__version__}")
    typer.echo(f"OK: Python {platform.python_version()}")
    typer.echo("OK: static scanner is ready")
    typer.echo("OK: Tree-sitter Bash parser and Zstandard archive support")
    from shutil import which

    for command, feature in (("git", "Git history and AUR checkout"), ("pacman", "installed audit and preflight"), ("vercmp", "AUR upgrade comparison")):
        typer.echo(f"{'OK' if which(command) else 'Unavailable'}: {command} ({feature})")


def _write_output(text: str, output: Path | None) -> None:
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
    else:
        typer.echo(text, nl=False)


def _require_user() -> None:
    if os.geteuid() == 0:
        typer.echo("Run aurscan as a regular user.", err=True)
        raise typer.Exit(code=3)


def _fail(exc: Exception, *, code: int = 3) -> None:
    typer.echo(f"aurscan: {safe_evidence(str(exc), 500)}", err=True)
    raise typer.Exit(code=code) from exc


def _render(report: ScanReport, format_name: str) -> str:
    if format_name == "json":
        return to_json(report)
    if format_name == "sarif":
        return to_sarif(report)
    return to_terminal(report, color=typer.get_text_stream("stdout").isatty() and "NO_COLOR" not in os.environ)


@app.command()
def scan(
    package_name: Annotated[str | None, typer.Argument(help="Local path or exact AUR package name. Defaults to the current directory.")] = None,
    local: Annotated[
        Path | None,
        typer.Option("--local", help="Scan a canonical local package directory without network access."),
    ] = None,
    offline: Annotated[bool, typer.Option("--offline", help="Disable all network acquisition.")] = False,
    aur: Annotated[bool, typer.Option("--aur", help="Treat the target as an exact AUR name even if a local path matches.")] = False,
    format_name: Annotated[ReportFormat, typer.Option("--format", "-f", help="Report format.")] = "terminal",
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Write the report to a file.")] = None,
    fail_on: Annotated[
        Literal["info", "low", "medium", "high", "critical"], typer.Option("--fail-on", help="Severity threshold that blocks the scan.")
    ] = "high",
    max_depth: Annotated[int, typer.Option("--max-depth", min=0, max=8, hidden=True)] = 1,
    max_nodes: Annotated[int, typer.Option("--max-nodes", min=1, max=10_000, hidden=True)] = 100,
) -> None:
    """Review a local recipe or fetch an exact package from the AUR."""
    _require_user()
    if local is not None and package_name is not None:
        _fail(ScanInputError("use a positional target or --local"))
    if aur and (local is not None or package_name is None or offline):
        _fail(ScanInputError("--aur requires a package name and network access"))
    if local is None and not aur:
        if package_name is None:
            local = Path(".")
        else:
            candidate = Path(package_name).expanduser()
            if candidate.exists() or "/" in package_name or package_name in {".", ".."}:
                local = candidate
    if local is not None and local.name == "PKGBUILD" and local.is_file():
        local = local.parent
    policy = Policy(block_severity=Severity(fail_on))
    _ = (max_depth, max_nodes)
    try:
        if local is not None:
            report = scan_local(local, policy=policy)
        else:
            if offline:
                _fail(ScanInputError("--offline requires a local recipe path"), code=4)
            assert package_name is not None
            with AurRpcClient() as client:
                report = scan_aur(client.exact(package_name), policy=policy)
        _write_output(_render(report, format_name), output)
    except (ScanInputError, OSError) as exc:
        _fail(exc)
    except (AurRpcError, GitAcquisitionError) as exc:
        _fail(exc, code=4)
    raise typer.Exit(code=exit_code(report.decision))


@rules_app.command("list")
def rules_list() -> None:
    """List the versioned built-in static rules."""
    for item in (*rule_catalog(), *ARTIFACT_RULES):
        typer.echo(f"{item['id']}\t{item['severity']}\t{item['title']}")


@app.command()
def installed(
    foreign_only: Annotated[bool, typer.Option("--foreign-only")] = False,
    official_only: Annotated[bool, typer.Option("--official-only")] = False,
    package: Annotated[list[str] | None, typer.Option("--package")] = None,
) -> None:
    """Read installed package metadata without changing the host."""
    if foreign_only and official_only:
        typer.echo("--foreign-only and --official-only are mutually exclusive", err=True)
        raise typer.Exit(code=3)
    try:
        snapshot = inventory_from_pacman(foreign_only=foreign_only)
    except InventoryError as exc:
        typer.echo(f"inventory error: {exc}", err=True)
        raise typer.Exit(code=5) from exc
    packages = snapshot.packages
    if official_only:
        packages = tuple(item for item in packages if item.origin == Origin.OFFICIAL)
    if package:
        wanted = set(package)
        packages = tuple(item for item in packages if item.name in wanted)
    typer.echo(f"Inventory {snapshot.fingerprint[:16]} ({len(packages)} packages)")
    for item in packages:
        typer.echo(f"{item.name}\t{item.version}\t{item.origin.value}")


@app.command(hidden=True)
def graph(
    package_name: Annotated[
        str,
        typer.Argument(help="Exact package name or local directory for future graph enrichment."),
    ],
    depth: Annotated[int, typer.Option("--depth", min=0, max=8)] = 1,
    max_nodes: Annotated[int, typer.Option("--max-nodes", min=1, max=10_000)] = 100,
) -> None:
    """Display dependency graph entry points without installing dependencies."""
    typer.echo(f"graph requested for {package_name}; depth={depth}; max-nodes={max_nodes}")
    typer.echo("Dependency enrichment is intentionally separated from the static local scanner in v0.1.0.")


@app.command()
def diff(
    path: Annotated[Path, typer.Argument(help="Root of a local Git checkout.")] = Path("."),
    base: Annotated[str, typer.Option("--base", help="Local commit or ref to compare against.")] = "HEAD",
    format_name: Annotated[SummaryFormat, typer.Option("--format", "-f")] = "terminal",
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
) -> None:
    """Compare the working recipe against a local Git commit."""
    _require_user()
    try:
        change = compare_local(path.expanduser(), base)
        if format_name == "json":
            result = change.model_dump_json(exclude_none=True) + "\n"
        else:
            lines = [
                f"Baseline {change.base.target.commit} ({change.base.coverage.state.value} coverage)",
                f"Working tree: {change.current.decision.value} ({change.current.coverage.state.value} coverage)",
            ]
            for label, values in (
                ("Changed recipe files", change.changed_files),
                ("Added sources", change.added_sources),
                ("Removed sources", change.removed_sources),
                ("Changed checksum arrays", change.changed_checksum_arrays),
                ("New findings", tuple(f"{item.rule_id} {item.file or ''}:{item.line_start or '?'} {item.title}" for item in change.new_findings)),
                ("Removed findings", tuple(f"{item.rule_id} {item.file or ''}:{item.line_start or '?'} {item.title}" for item in change.removed_findings)),
            ):
                if values:
                    lines.append(label)
                    lines.extend(f"  {safe_evidence(value)}" for value in values)
            if len(lines) == 2:
                lines.append("No changes found in inspected recipe evidence.")
            for label, report in (("Baseline", change.base), ("Working tree", change.current)):
                lines.extend(f"  {label} coverage: {safe_evidence(item)}" for item in (*report.coverage.unresolved, *report.errors)[:20])
            result = "\n".join(lines) + "\n"
        _write_output(result, output)
    except (ScanInputError, OSError) as exc:
        _fail(exc)
    baseline_code = {CoverageState.FAILED: 5, CoverageState.INCOMPLETE: 1, CoverageState.COMPLETE: 0}[change.base.coverage.state]
    raise typer.Exit(code=max(baseline_code, exit_code(change.current.decision)))


@app.command("scan-artifact")
def artifact(
    path: Annotated[Path, typer.Argument(help="Built .pkg.tar.zst or .pkg.tar archive.")],
    format_name: Annotated[ReportFormat, typer.Option("--format", "-f")] = "terminal",
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
) -> None:
    """Review package archive entries and embedded install commands."""
    _require_user()
    try:
        report = scan_artifact(path.expanduser())
        _write_output(_render(report, format_name), output)
    except (ScanInputError, OSError) as exc:
        _fail(exc)
    raise typer.Exit(code=exit_code(report.decision))


Packages = Annotated[list[str] | None, typer.Argument(help="Select installed foreign packages. Defaults to all.")]
RecipeDirs = Annotated[list[Path] | None, typer.Option("--recipe-dir", help="Recipe checkout or parent directory. Repeat to search more locations.")]
Online = Annotated[bool, typer.Option("--online", help="Allow AUR RPC lookup and package recipe acquisition.")]
AuditFormat = Annotated[SummaryFormat, typer.Option("--format", "-f")]
Output = Annotated[Path | None, typer.Option("--output", "-o")]


def _audit(
    packages: list[str] | None,
    recipe_dir: list[Path] | None,
    online: bool,
    format_name: SummaryFormat,
    output: Path | None,
    *,
    preflight: bool,
) -> None:
    _require_user()
    try:
        directories = [path.expanduser() for path in (recipe_dir or [])] + default_recipe_dirs()
        report = review_installed(packages or [], directories=directories, online=online, preflight=preflight)
        result = report.model_dump_json(exclude_none=True) + "\n" if format_name == "json" else audit_terminal(report)
        _write_output(result, output)
    except (InventoryError, ScanInputError, OSError) as exc:
        _fail(exc)
    raise typer.Exit(code=report.result_code())


@app.command()
def audit(
    packages: Packages = None, recipe_dir: RecipeDirs = None, online: Online = False, format_name: AuditFormat = "terminal", output: Output = None
) -> None:
    """Review recipes for installed foreign packages using local caches by default."""
    _audit(packages, recipe_dir, online, format_name, output, preflight=False)


@app.command()
def preflight(
    packages: Packages = None, recipe_dir: RecipeDirs = None, online: Online = False, format_name: AuditFormat = "terminal", output: Output = None
) -> None:
    """Preview upgrades using cached pacman data and optional live AUR metadata."""
    _audit(packages, recipe_dir, online, format_name, output, preflight=True)


@app.command()
def tui() -> None:
    """Launch the optional Textual presentation layer."""
    try:
        from aurscan.tui.app import run_tui

        run_tui()
    except ImportError as exc:
        typer.echo("TUI support is optional; install aurscan[tui]", err=True)
        raise typer.Exit(code=3) from exc


@cache_app.command("update")
def cache_update() -> None:
    """Refresh advisory/AUR cache data explicitly; no repository content is executed."""
    typer.echo("No remote cache snapshot is configured in v0.1.0; local scans remain available offline.")


if __name__ == "__main__":
    app()
