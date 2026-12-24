# Architecture

`aurscan` is organized as a local application service with untrusted-input boundaries. The CLI is a presentation adapter over the scanner, policy, and report services; the optional TUI is intentionally thin and does not duplicate scanning logic.

```text
CLI/TUI
  -> input validation and policy
  -> acquisition (local files, AUR RPC, hardened Git, cache)
  -> parsers (.SRCINFO and non-executing Bash inspection)
  -> normalized recipe model
  -> static rules and coverage tracking
  -> dependency/advisory adapters
  -> deterministic policy evaluator
  -> terminal / JSON / SARIF renderers
```

| Module | Responsibility |
|---|---|
| `models.py` | Immutable normalized entities: targets, recipes, findings, coverage, identities, advisories, inventory. |
| `parsing/` | Declarative `.SRCINFO` parsing and conservative Tree-sitter Bash inspection. |
| `analysis/engine.py` | Versioned source, command, lifecycle, permission, obfuscation, and metadata rules. |
| `scanner.py` | Bounded local traversal, hashing and parsing of the same snapshot, and report assembly. |
| `acquisition/` | Exact AUR metadata, hardened Git retrieval, and content-addressed cache. |
| `advisory/` | Exact-identity OSV adapter surface. |
| `inventory/` | Read-only installed-package inventory fallback. |
| `history.py`, `artifact.py`, `audit.py` | Local Git recipe comparisons, streamed package archive inspection, and read-only installed recipe review and upgrade preflight. |
| `graph/` | Bounded dependency graph primitives and Arch-version helper. |
| `policy/` | Explicit block/review/pass/error decision logic and exit codes. |
| `report/` | Escaped terminal output plus deterministic JSON and SARIF. |
| `tui/` | Optional presentation shell over shared application services. |

Full dependency enrichment, advisory integration, and the installed-package dashboard remain planned.
