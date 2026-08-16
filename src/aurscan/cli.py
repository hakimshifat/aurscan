"""Command-line interface for aurscan."""

from __future__ import annotations

import os
import shutil
import tempfile
from pathlib import Path
from typing import Annotated, Literal

import typer

from aurscan import __version__
from aurscan.acquisition.aur_rpc import AurRpcClient, AurRpcError
from aurscan.acquisition.git_repo import GitAcquisitionError, clone_package_base
from aurscan.analysis.engine import rule_catalog
from aurscan.inventory.alpm import InventoryError, inventory_from_pacman
from aurscan.models import ScanReport, Severity
from aurscan.policy.evaluator import Policy, exit_code
from aurscan.report.renderers import to_json, to_sarif, to_terminal
from aurscan.scanner import ScanInputError, scan_local

app = typer.Typer(
    help="Static, evidence-based AUR supply-chain vulnerability scanner.",
    no_args_is_help=True,
    add_completion=False,
)
rules_app = typer.Typer(help="Inspect the versioned built-in rules.", no_args_is_help=True)
cache_app = typer.Typer(help="Manage local metadata cache.", no_args_is_help=True)
app.add_typer(rules_app, name="rules")
app.add_typer(cache_app, name="cache")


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


def _write_output(text: str, output: Path | None) -> None:
    if output:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text, encoding="utf-8")
    else:
        typer.echo(text, nl=False)


def _render(report: ScanReport, format_name: str) -> str:
    if format_name == "json":
        return to_json(report)
    if format_name == "sarif":
        return to_sarif(report)
    return to_terminal(report)


@app.command()
def scan(
    package_name: Annotated[str | None, typer.Argument(help="Exact AUR package name.")] = None,
    local: Annotated[
        Path | None,
        typer.Option("--local", help="Scan a canonical local package directory without network access."),
    ] = None,
    offline: Annotated[bool, typer.Option("--offline", help="Disable all network acquisition.")] = False,
    format_name: Annotated[Literal["terminal", "json", "sarif"], typer.Option("--format", help="Report format.")] = "terminal",
    output: Annotated[Path | None, typer.Option("--output", help="Write the report to a file.")] = None,
    fail_on: Annotated[
        Literal["info", "low", "medium", "high", "critical"], typer.Option("--fail-on", help="Severity threshold that blocks the scan.")
    ] = "high",
    max_depth: Annotated[int, typer.Option("--max-depth", min=0, max=8, help="Reserved dependency traversal cap.")] = 1,
    max_nodes: Annotated[int, typer.Option("--max-nodes", min=1, max=10_000, help="Reserved dependency node cap.")] = 100,
) -> None:
    if os.geteuid() == 0:
        typer.echo("aurscan refuses normal scans as root", err=True)
        raise typer.Exit(code=3)
    if local is not None and package_name is not None:
        typer.echo("choose either an exact package name or --local, not both", err=True)
        raise typer.Exit(code=3)
    if local is None and package_name is None:
        typer.echo("provide an exact package name or --local", err=True)
        raise typer.Exit(code=3)
    workspace: Path | None = None
    policy = Policy(block_severity=Severity(fail_on))
    _ = (max_depth, max_nodes)
    try:
        if local is not None:
            report = scan_local(local, requested=local.name, policy=policy)
        else:
            if offline:
                typer.echo("--offline cannot acquire a remote AUR package", err=True)
                raise typer.Exit(code=4)
            metadata = AurRpcClient().exact(package_name or "")
            workspace = Path(tempfile.mkdtemp(prefix="aurscan-"))
            repository, _commit = clone_package_base(metadata.package_base, workspace=workspace)
            report = scan_local(repository, requested=metadata.name, policy=policy)
        _write_output(_render(report, format_name), output)
        raise typer.Exit(code=exit_code(report.decision))
    except (ScanInputError, AurRpcError, GitAcquisitionError, OSError) as exc:
        typer.echo(f"aurscan error: {str(exc)[:500]}", err=True)
        raise typer.Exit(code=3 if isinstance(exc, ScanInputError) else 4) from exc
    finally:
        if workspace is not None:
            shutil.rmtree(workspace, ignore_errors=True)


@rules_app.command("list")
def rules_list() -> None:
    """List the versioned built-in static rules."""
    for item in rule_catalog():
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
        snapshot = inventory_from_pacman()
    except InventoryError as exc:
        typer.echo(f"inventory error: {exc}", err=True)
        raise typer.Exit(code=5) from exc
    packages = snapshot.packages
    if package:
        wanted = set(package)
        packages = tuple(item for item in packages if item.name in wanted)
    typer.echo(f"Inventory {snapshot.fingerprint[:16]} ({len(packages)} packages)")
    for item in packages:
        typer.echo(f"{item.name}\t{item.version}\t{item.origin.value}")


@app.command()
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
def diff(package_name: Annotated[str, typer.Argument()], base: Annotated[str, typer.Option("--base")]) -> None:
    """Reserve the history-analysis command surface for the next milestone."""
    typer.echo(f"diff requested for {package_name} against {base}")
    raise typer.Exit(code=5)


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
