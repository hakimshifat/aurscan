# References

Accessed 2026-08-16 (UTC+6) during implementation.

1. [ArchWiki — Aurweb RPC interface](https://wiki.archlinux.org/title/Aurweb_RPC_interface). The v5 endpoint shape, exact `info` lookup, response envelope, and request limits were used for the AUR adapter.
2. [OSV API documentation](https://google.github.io/osv.dev/api/). The exact package/version and batch-query model informed the OSV adapter boundary.
3. [Arch Linux Security Tracker](https://security.archlinux.org/). This is the authoritative Arch advisory source reserved for the next enrichment milestone.
4. [SARIF specification and tools](https://sarifweb.azurewebsites.net/). The renderer targets SARIF 2.1.0-compatible structure, rule metadata, locations, levels, and fingerprints.
5. [ArchWiki — PKGBUILD](https://wiki.archlinux.org/title/PKGBUILD). Recipe files are treated as executable Bash and therefore hostile input.
6. [Arch manual — makepkg(8)](https://man.archlinux.org/man/makepkg.8). The implementation deliberately avoids invoking makepkg in the static scan path.

The external references are informational inputs only. No website instructions are executed by the scanner.
