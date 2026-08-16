# aurscan

`aurscan` is a local, CLI-first, evidence-based scanner for Arch Linux AUR package recipes. It inspects `PKGBUILD`, `.install`, `.SRCINFO`, source declarations, and recipe commands **without executing repository content**. A result is a risk assessment with explicit confidence and coverage; it is never a safety certification.

> **Safety invariant:** the default static path never sources, evaluates, imports, or shell-interprets a scanned recipe or downloaded source. Unresolved Bash behavior is reported as incomplete coverage rather than treated as benign.

## Current release

Version `0.1.0` implements the first complete vertical slice: bounded local repository traversal, content hashing, declarative `.SRCINFO` parsing, conservative Bash inspection, source-integrity and behavior rules, deterministic policy decisions, terminal/JSON/SARIF reports, an optional Textual shell, and a read-only pacman inventory adapter. Remote AUR acquisition and OSV adapters are included as hardened service modules, while history diff, full dependency enrichment, and installed-package batch orchestration remain explicitly marked for subsequent milestones.

| Capability | Status |
|---|---|
| Local `PKGBUILD` and `.install` scan | Implemented |
| `.SRCINFO` data parser | Implemented |
| Source/checksum/URL rules | Implemented |
| Static command and lifecycle rules | Implemented |
| Hash-pinned local report metadata | Implemented |
| JSON and SARIF output | Implemented |
| Exact AUR RPC v5 client | Implemented as service module |
| Hardened AUR Git retrieval | Implemented as service module |
| OSV exact-identity adapter | Implemented as service module |
| Read-only pacman inventory | Implemented as fallback adapter |
| Full dependency graph and history diff | Planned next milestone |
| Installed dashboard workflows | Thin optional shell only |
| Dynamic builds or host installation | Deliberately out of scope |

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

For contributors who need tests, linting, typing, and optional parser/TUI dependencies:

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

Optional dependencies are available for the TUI and Tree-sitter integration path:

```bash
python -m pip install 'aurscan[tui,ast]'
```

## Usage

Scan a local AUR checkout without network access:

```bash
aurscan scan --local ./package --offline --format terminal
aurscan scan --local ./package --format json --output report.json
aurscan scan --local ./package --format sarif --output report.sarif
```

A report is pinned to the local file hashes and, when the repository contains a readable Git `HEAD`, the current commit SHA. Exit codes are stable: `0` is `pass_with_notes`, `1` is `review`, `2` is `block`, `3` is invalid input/configuration, `4` is acquisition failure, and `5` is parser or internal failure. A `pass_with_notes` result must not be interpreted as “safe.”

The exact AUR command is available for users who explicitly allow network acquisition:

```bash
aurscan scan package-name --format json --output report.json
```

The client performs an exact package lookup and refuses an absent or ambiguous result. It uses the AUR RPC v5 response shape documented by ArchWiki [1].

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
