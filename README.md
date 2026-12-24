# aurscan

`aurscan` is a local, CLI-first, evidence-based scanner for Arch Linux AUR package recipes. It inspects `PKGBUILD`, `.install`, `.SRCINFO`, source declarations, and recipe commands **without executing repository content**. A result is a risk assessment with explicit confidence and coverage; it is never a safety certification.

I started building `aurscan` while the AUR was under attack so I could review package recipes for suspicious behavior before building them.

> **Safety invariant:** the default static path never sources, evaluates, imports, or shell-interprets a scanned recipe or downloaded source. Unresolved Bash behavior is reported as incomplete coverage rather than treated as benign.

## Quick start

Run these commands as a regular user after [installation](#installation).

| What you want to review | Command |
|---|---|
| The recipe in the current directory | `aurscan scan` |
| A local recipe checkout | `aurscan scan ./package` |
| The current recipe for an AUR package | `aurscan scan --aur package-name` |
| Changes since your last reviewed commit | `aurscan diff --base REVIEWED_COMMIT` |
| A built package file before installation | `aurscan scan-artifact ./package.pkg.tar.zst` |
| Recipes for installed foreign packages | `aurscan audit` |
| Available upgrades and AUR recipe findings | `aurscan preflight --online` |

Run `aurscan doctor` to check the available tools and `aurscan COMMAND --help` for command options. Package review uses static inspection. Dependency enrichment, advisory integration, and the installed-package dashboard remain planned.

## Installation

The easiest installation method is the repository installer. It creates an isolated Python virtual environment under your user account, installs a launcher in `~/.local/bin`, and does not require root privileges or modify system Python.

### Recommended: user installation

This repository is private, so anonymous `raw.githubusercontent.com` downloads are not available. Clone it with your authenticated GitHub CLI, inspect the installer, and run it:

```bash
gh repo clone hakimshifat/aurscan "$HOME/src/aurscan"
less "$HOME/src/aurscan/install.sh"
"$HOME/src/aurscan/install.sh"
```

The installer stores the environment in `~/.local/share/aurscan/venv` and creates `~/.local/bin/aurscan`. If `~/.local/bin` is not already on your `PATH`, run:

```bash
export PATH="$HOME/.local/bin:$PATH"
aurscan doctor
aurscan version
```

To install into a different user-owned location, set `AURSCAN_HOME` and `AURSCAN_BIN_DIR`:

```bash
AURSCAN_HOME="$HOME/.local/share/aurscan" \
AURSCAN_BIN_DIR="$HOME/.local/bin" \
"$HOME/src/aurscan/install.sh"
```

The installer is idempotent, so running it again upgrades the existing environment. It requires Python 3.12 or newer. Set `AURSCAN_PYTHON=/path/to/python3.12` if the preferred interpreter is not discoverable automatically.

### From a cloned repository

For a public fork or a checkout obtained through another trusted channel:

```bash
git clone https://github.com/hakimshifat/aurscan.git
cd aurscan
./install.sh
aurscan doctor
```

For this private repository, use `gh repo clone` as shown above. The installer detects the local `pyproject.toml` and installs from the checkout without downloading another copy.

### With pipx

If you already use [pipx](https://pipx.pypa.io/), install the latest GitHub version into an isolated environment with:

```bash
pipx install 'aurscan @ git+https://github.com/hakimshifat/aurscan.git'
aurscan doctor
```

### Developer installation

Install the development extras for tests, linting, type checking, and the optional TUI.

```bash
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
```

Common repository shortcuts are also available:

```bash
make install         # user-space installer
make install-smoke   # isolated installer verification
make test
make lint
make typecheck
make build
```

You can also launch the CLI through the Python module entry point:

```bash
python -m aurscan version
```

### Upgrade and uninstall

Upgrade an installer-managed copy by rerunning `install.sh`. To remove it, delete the isolated environment and launcher:

```bash
rm -rf "$HOME/.local/share/aurscan"
rm -f "$HOME/.local/bin/aurscan"
```

The normal installation includes Tree-sitter Bash and Zstandard support. To add the TUI, install the `tui` extra.

```bash
python -m pip install 'aurscan[tui]'
```

## Usage

### Scan a recipe

Run `aurscan scan` inside a package checkout, or pass a directory or a `PKGBUILD` path. Use `--aur` for an exact package name when a local path has the same name. Use `--offline` to require a local scan.

```bash
aurscan scan ./package --offline
aurscan scan --aur package-name
aurscan scan ./package -f json -o report.json
aurscan scan ./package -f sarif -o report.sarif
```

The report includes hashes of the captured files and the commit when available. A commit identifies the checkout's base. Use the file hashes to identify the scanned working tree, which can contain local edits.

### Review changes

```bash
aurscan diff
aurscan diff ./package --base HEAD~1
aurscan diff ./package --base REVIEWED_COMMIT -f json -o changes.json
```

`diff` compares the working tree against a local commit. The default baseline is `HEAD`. Use an older commit for changes across upgrades. It shows changed recipe files and install hooks, changed checksum arrays, added or removed sources, and findings added or removed. A finding that simply moves to another line keeps its identity in the comparison. The baseline commit must already exist in the local checkout.

### Inspect a built package

```bash
aurscan scan-artifact ./package-1.0-1-x86_64.pkg.tar.zst
```

The archive scan checks package metadata, embedded install commands, paths, permissions, and system hook or service entries. It reads archive members without extracting them. Coverage is limited to those checks and excludes binary malware analysis and signature verification.

### Audit installed recipes and preview upgrades

```bash
aurscan audit
aurscan audit package-name --recipe-dir ~/builds
aurscan audit --online -f json -o audit.json
aurscan preflight
aurscan preflight --online
```

`audit` uses pacman's installed foreign-package inventory and looks for recipes in the yay and paru caches under `${XDG_CACHE_HOME:-~/.cache}`. Repeat `--recipe-dir` to search other locations. Use `--online` to look up packages without a cached checkout. An unavailable recipe is reported per package. The audit reviews the located recipe and records its provenance as unverified for cache entries. It cannot establish which recipe produced the installed files.

`preflight` lists repository updates from the existing local pacman databases, skips upgrades marked ignored by pacman, and marks the listed archives unreviewed. With `--online`, it checks the AUR versions of installed foreign packages and scans upgrade candidates. Offline preflight can review a cached recipe, with upgrade availability shown as unknown. Both commands leave package databases, builds, and installations untouched.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Pass with notes, or no pending review reported |
| `1` | Findings or gaps require review |
| `2` | A scan produced a blocking verdict |
| `3` | Invalid input or local setup failure |
| `4` | Remote acquisition failed during a single-package scan |
| `5` | Parser or scanner error prevented a verdict |

A batch reports per-package outcomes in terminal and JSON output. Blocking findings take precedence in the batch exit code.

## Security model

All repository files are untrusted. The scanner rejects symlinked input files, bounds repository and file sizes, avoids shell invocation in static analysis, sanitizes terminal-control characters, redacts credential-like URL values, and marks parser uncertainty as incomplete coverage. A package recipe is never built, installed, synchronized, or executed by the MVP.

The tool detects high-risk indicators including disabled checksums, insecure or mutable sources, credential-bearing URLs, download-to-execution pipelines, dynamic execution, privilege operations, sensitive filesystem writes, persistence hooks, permission changes, encoded payloads, and `.SRCINFO` inconsistencies. Each finding includes a stable rule ID, severity, confidence, evidence location, remediation, and fingerprint.

## Development

```bash
python -m pytest
ruff check .
mypy src
```

The test suite uses inert fixtures. Adversarial fixtures are never executed. CI is configured to run formatting/lint checks and tests without live AUR, Arch security, or OSV dependencies.

## Limitations

Static Bash analysis cannot determine every runtime behavior. Checksums bind retrieved bytes to the recipe, not to benign intent. A pinned Git commit can still contain malicious code. Advisory databases are incomplete, and exact upstream identity mapping is difficult. The package therefore reports evidence, confidence, and coverage rather than certifying a package.

## References

[1]: https://wiki.archlinux.org/title/Aurweb_RPC_interface "ArchWiki: Aurweb RPC interface"
[2]: https://google.github.io/osv.dev/api/ "OSV API documentation"
[3]: https://security.archlinux.org/ "Arch Linux Security Tracker"
[4]: https://sarifweb.azurewebsites.net/ "SARIF specification and tools"
