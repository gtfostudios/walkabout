# Changelog

## v0.2.0 (2026-12-31)
- Added declarative Core task scheduler (`App\Core\Scheduler`) with built-in session and API token pruning, extension `manifest.json` `"schedules"` discovery, `scheduler.tasks` EventBus hook, 5-field UTC cron expressions, and per-task `flock` locking.
- Added `walkabout schedule list` and `walkabout schedule run [--task <owner:id>] [--force]` CLI commands.
- Added unified `walkabout-scheduler.service` and `walkabout-scheduler.timer` systemd units and multi-arch (`amd64`, `arm64`) `.deb`/`.rpm` packaging via `nfpm`.

## v0.1.0 (2026-12-26)
- Initial Walkabout Core architecture: dual-engine SQLite (WAL + STRICT) and MariaDB database layer.
- Squashed Core database schema (`0001_walkabout_core`) with per-extension migration tracking.
- `ExtensionLoader` v2 with topological dependency boot ordering, prerequisite checks, and dynamic CLI discovery.
- Signed, zlib-compressed `walkabout-core.phar` packager and auto-generated `stubs/walkabout-sdk.php`.
- Native Rust `walkabout` CLI (`setup`, `doctor`, `migrate`, `user`, `module`, atomic `update`/`rollback`, and dynamic extension commands).
- Added `dropbear-httpd` (recommended), Apache 2.4, and isolated PHP 8.5-FPM deployment configs.
