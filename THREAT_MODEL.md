# Threat model

## Assets

The scanner protects the host filesystem, user credentials, scan-result integrity, policy and cache integrity, CI availability, and user trust in findings.

## Adversaries

The relevant adversaries include a malicious or compromised AUR maintainer, a compromised upstream release host, a dependency-confusion actor, a network attacker exploiting insecure transport, and a package intentionally crafted to exploit the scanner or its report consumers.

## Trust boundaries

A user or CI job invokes the CLI and policy layer. Acquisition retrieves untrusted AUR metadata or repository content. Non-executing parsers convert that content into bounded normalized data. Rules, policy, and renderers operate on normalized data, while terminal, JSON, and SARIF consumers remain output trust boundaries because attacker-controlled strings may reach them.

## Controls

| Threat | Control |
|---|---|
| Recipe executes during parsing | The scanner reads bytes and uses Tree-sitter syntax inspection and conservative literal recovery; it never invokes Bash, `source`, command substitution, or makepkg. |
| Path traversal or symlink escape | Traversal does not follow symlinked directories or files, requires regular files, and records skipped paths. |
| Parser denial of service | Local scans cap file size, line count, and repository traversal. Archive scans cap compressed and expanded bytes, metadata size, and member count. |
| Remote text attacks terminal | C0/C1 controls, ANSI/OSC sequences, bidi controls, and untrusted evidence are sanitized before terminal output. |
| Secret leakage | Credential-like URL userinfo and query parameters are redacted before report serialization. |
| Insecure remote acquisition | AUR RPC and OSV adapters require HTTPS, bounded responses, timeouts, and no redirects. Git uses a fixed argument vector and isolated environment. |
| False vulnerability matches | The OSV adapter requires exact ecosystem/name/version, PURL, or commit identity; no fuzzy matches are reported as confirmed. |
| Coverage failure becomes pass | Parser errors and incomplete coverage are carried into policy evaluation; critical parser errors return `error`. |
| Host mutation | The MVP does not build, install, synchronize, remove, upgrade, or initialize an ALPM transaction. |

## Residual risk

A conservative static analyzer cannot perfectly model Bash. Tree-sitter supplies syntax, and the scanner reports unresolved constructs where it cannot recover their meaning. Archive review covers member metadata and install commands. It does not establish the behavior of compiled payloads. Dynamic builds are explicitly out of scope until a separate worker threat model is approved.
