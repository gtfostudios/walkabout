# Walkabout CLI Reference (`walkabout`)

The `walkabout` binary is compiled from zero-unsafe Rust (`#![forbid(unsafe_code)]`) and automatically detects installed extensions in `extensions/*/manifest.json`. Commands for uninstalled modules are never shown.

## Core Commands

| Command | Description |
| :--- | :--- |
| `walkabout doctor` | Checks PHP 8.5, web server (`dropbear-httpd` vs `apache2`), `cloudflared`, core `.phar`, and discovered extensions. |
| `walkabout setup [--url <url>]` | Creates `config/config.php` with a random 256-bit secret key, initializes SQLite storage, and runs core migrations. |
| `walkabout migrate [--dry-run]` | Applies pending Core and enabled extension migrations under an exclusive file lock. |
| `walkabout db migrate-engine --to <dinkydb\|sqlite\|mysql> [options]` | Migrates data between database engines with SQLite backup, FK-safe row verification, and atomic `config.php` swap. |
| `walkabout user list` | Lists all user accounts and roles. |
| `walkabout user add <u> <email> <pass> [--admin]` | Creates a user with an Argon2id password hash. |
| `walkabout user passwd <u> <new-pass>` | Updates a user's password hash. |
| `walkabout user priv <grant\|revoke> <u> <slug>` | Grants or revokes a named privilege. |
| `walkabout user delete <u>` | Fires `user.deleted` to installed extensions and removes the user. |
| `walkabout module list` | Lists installed extensions, versions, state, and whether they provide CLI commands. |
| `walkabout module search [--registry <path\|url>]` | Lists available first-party modules, prerequisites, and install status from `registry.json`. |
| `walkabout module install <slug> [--registry <path\|url>]` | Installs a module into `extensions/<slug>/`, runs its database migrations, and prints its setup command. |
| `walkabout module enable\|disable <slug>` | Toggles `"enabled"` in `extensions/<slug>/manifest.json`. |
| `walkabout module remove <slug>` | Removes an extension directory (user data tables are preserved unless explicitly purged). |
| `walkabout update --from <phar> --version <ver>` | Atomically installs a new `walkabout-core.phar` under `releases/<ver>/`, flips `current`, and runs migrations. |
| `walkabout rollback` | Atomically flips `current` back to the previous release. |

## Dynamic Extension Commands

When an enabled extension declares `"cli": "cli.php"` in `manifest.json`, `walkabout <slug> [args...]` appears automatically in `walkabout --help` and dispatches directly to that extension.
