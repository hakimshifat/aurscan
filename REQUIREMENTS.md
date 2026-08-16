# Requirements traceability

This repository implements the first complete local-scanner vertical slice from the supplied specification. The following requirements are covered directly in v0.1.0.

| Requirement area | Implementation evidence |
|---|---|
| Static default with no recipe execution | `src/aurscan/parsing/` performs data parsing and lexical recovery only; adversarial tests assert no shell execution path. |
| Bounded local input | `src/aurscan/scanner.py` enforces regular-file, symlink, file-size, repository-size, and file-count limits. |
| `.SRCINFO` parser | `src/aurscan/parsing/srcinfo.py` handles global fields, split packages, duplicates, architecture-suffixed keys, and malformed lines as data/errors. |
| Conservative Bash analysis | `src/aurscan/parsing/bash_ast.py` recovers only literal assignments and bounded command evidence; dynamic constructs become unresolved coverage. |
| Source and behavior rules | `src/aurscan/analysis/engine.py` contains versioned source, execution, network, privilege, filesystem, lifecycle, permission, obfuscation, and metadata rules. |
| Findings and policy | `src/aurscan/models.py` and `src/aurscan/policy/evaluator.py` separate severity, confidence, coverage, and deterministic decision. |
| Redaction and safe reports | `src/aurscan/redaction.py` is applied before report serialization; JSON and SARIF are versioned and terminal content is sanitized. |
| Pinned input metadata | `ScanTarget` includes file SHA-256 hashes, scanner/ruleset versions, retrieval time, and best-effort local Git commit. |
| AUR/OSV service boundaries | `src/aurscan/acquisition/` and `src/aurscan/advisory/osv.py` expose bounded HTTPS and fixed-argument Git adapters. |
| Read-only inventory | `src/aurscan/inventory/alpm.py` uses a fixed `pacman -Q` fallback and never opens a transaction. |

The supplied specification places full dependency graph enrichment, Git history analysis, installed-package batch scans, and the complete TUI after the first local scanner milestone. Those surfaces remain clearly marked as next-milestone work rather than being overstated as complete.
