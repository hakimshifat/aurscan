# Decisions

## D-001: Local scanner is the first complete vertical slice

The specification's implementation prompt explicitly orders foundations and a safe local scanner before remote history, dependency/advisory enrichment, installed batch scanning, and the complete TUI. Version 0.1.0 therefore ships a functional local scanner and hardened service boundaries without claiming later milestones are complete.

## D-002: Conservative lexical Bash recovery for v0.1.0

The production target calls for a real Bash AST parser. The first release exposes a parser-shaped service with bounded literal recovery and command evidence while keeping an optional Tree-sitter dependency available. Dynamic expansion, command substitution, and parser uncertainty are marked as incomplete coverage. This safer behavior was preferred over unsafe execution or optimistic inference.

## D-003: Local commit pinning is best effort

For a local directory, the scanner records a readable 40-character Git commit when available and always records SHA-256 hashes for scanned regular files. A directory without readable Git metadata is labeled `local-unpinned` in terminal reports rather than pretending to have a repository commit.

## D-004: No dynamic build worker in MVP

Building an AUR package requires a separately reviewed isolation boundary and is not needed to provide static recipe evidence. The MVP never builds or installs packages and exposes no host-mutating actions.

## D-005: Incomplete coverage cannot pass

Any unresolved dynamic behavior or traversal skip produces `review` unless a parser/internal failure requires `error`. The policy engine does not treat an empty finding list as sufficient for a pass when coverage is incomplete.
