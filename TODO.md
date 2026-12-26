# Roadmap (`TODO.md`)

## Completed in v0.1.0
- Walkabout Core dual-engine runtime (SQLite WAL + STRICT and MariaDB) with squashed schema.
- Sealed, SHA-256 signed `walkabout-core.phar` packager and auto-generated `stubs/walkabout-sdk.php`.
- Zero-unsafe Rust `walkabout` CLI (`setup`, `doctor`, `migrate`, `user`, `module list/search/install/enable/disable/remove`, atomic `update`/`rollback`, and dynamic extension CLI dispatch).
- First-party MIT module packages in `modules/` and `registry.json`: `bunyip-dns`, `chat` (human messaging + WebRTC calls, zero AI), `friends`, `reader`, `vpn`, and `web-analytics`.
- Ready-to-use `dropbear-httpd` (recommended), Apache 2.4, and PHP 8.5-FPM configs.

## Next Up (Phase 4)
- Add signed GitHub Release tarball downloads directly inside `walkabout update --channel=stable|nightly` and `walkabout module install` (remote URL mode).
- Port full UI views for each public module into `modules/<slug>/views/` using the Walkabout UI SDK.
- Migrate private studio deployments onto the exact same `walkabout-core.phar` atomic updater with private extensions mounted under `extensions/`.

## Out of Scope for Public Core
- Personal household modules, private AI personas, and studio-internal billing/operations tools remain private extensions outside the public repository.
