# Changelog

## 0.1.1

- Correct Git commit pinning for newly cloned AUR repositories.
- Fix CI coverage accounting and test scanner input, inventory, and acquisition paths.

- Parse and hash the same input snapshot. Tree-sitter handles multiline Bash syntax and architecture-specific source and checksum arrays.
- Add local Git recipe comparisons, read-only archive scans, installed-recipe audits, and an upgrade preflight.
- Support scanning the current directory or a positional path and document the common commands.

## 0.1.0 — 2026-08-16

This first release implements a bounded local AUR recipe scanner with content hashing, declarative `.SRCINFO` parsing, conservative non-executing Bash inspection, versioned static rules, deterministic policy decisions, redacted terminal/JSON/SARIF reports, a hardened AUR RPC/Git acquisition boundary, an exact-identity OSV adapter, a read-only pacman inventory fallback, an optional Textual shell, adversarial fixtures, and CI configuration.
