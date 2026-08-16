# Threat model

## Assets

The scanner protects the host filesystem, user credentials, scan-result integrity, policy and cache integrity, CI availability, and user trust in findings.

## Adversaries

The relevant adversaries include a malicious or compromised AUR maintainer, a compromised upstream release host, a dependency-confusion actor, a network attacker exploiting insecure transport, and a package intentionally crafted to exploit the scanner or its report consumers.

## Trust boundaries

A user or CI job invokes the CLI and policy layer. Acquisition retrieves untrusted AUR metadata or repository content. Non-executing parsers convert that content into bounded normalized data. Rules, policy, and renderers operate on normalized data, while terminal, JSON, and SARIF consumers remain output trust boundaries because attacker-controlled strings may reach them.

## Controls in v0.1.0

| Threat | Control |
|---|---|
| Recipe executes during parsing | The scanner reads bytes and uses conservative lexical recovery only; it never invokes Bash, `source`, command substitution, or makepkg. |
| Path traversal or symlink escape | Traversal does not follow symlinked directories or files, requires regular files, and records skipped paths. |
| Parser denial of service | File, line, repository, and file-count caps are enforced before rule evaluation. |
| Remote text attacks terminal | C0/C1 controls, ANSI/OSC sequences, bidi controls, and untrusted evidence are sanitized before terminal output. |
| Secret leakage | Credential-like URL userinfo and query parameters are redacted before report serialization. |
| Insecure remote acquisition | AUR RPC and OSV adapters require HTTPS, bounded responses, timeouts, and no redirects. Git uses a fixed argument vector and isolated environment. |
| False vulnerability matches | The OSV adapter requires exact ecosystem/name/version, PURL, or commit identity; no fuzzy matches are reported as confirmed. |
| Coverage failure becomes pass | Parser errors and incomplete coverage are carried into policy evaluation; critical parser errors return `error`. |
| Host mutation | The MVP does not build, install, synchronize, remove, upgrade, or initialize an ALPM transaction. |

## Residual risk

A conservative static analyzer cannot perfectly model Bash. The current lexical fallback should be treated as a first milestone implementation; it reports unresolved dynamic constructs instead of inferring their behavior. A future Tree-sitter adapter and separate security review are required before treating parser coverage as production-complete. Dynamic builds are explicitly out of scope until a separate worker threat model is approved.
