# Changelog

## v0.1.0 (2026-12-26)
- Initial Walkabout Core architecture: dual-engine SQLite (WAL + STRICT) and MariaDB database layer.
- Squashed Core database schema (`0001_walkabout_core`) with per-extension migration tracking.
- `ExtensionLoader` v2 with topological dependency boot ordering, prerequisite checks, and dynamic CLI discovery.
- Signed, zlib-compressed `walkabout-core.phar` packager and auto-generated `stubs/walkabout-sdk.php`.
- Native Rust `walkabout` CLI (`setup`, `doctor`, `migrate`, `user`, `module`, atomic `update`/`rollback`, and dynamic extension commands).
- Added `dropbear-httpd` (recommended), Apache 2.4, and isolated PHP 8.5-FPM deployment configs.
