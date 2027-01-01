# Walkabout CLI Reference (`walkabout`)

The `walkabout` binary is compiled from zero-unsafe Rust (`#![forbid(unsafe_code)]`) with zero external crates. It auto-discovers standard install roots (`/var/www/walkabout`, `/srv/walkabout`, `/opt/walkabout`, and Windows `%ProgramData%\Walkabout`), drops privileges safely when invoked with `sudo`, and detects installed extensions in `extensions/*/manifest.json`. Commands for uninstalled modules are never shown.

## Onboarding & Diagnostics

| Command | Description |
| :--- | :--- |
| `walkabout init [options]` | Interactive first-run wizard: site config, database engine (`dinkydb`, `sqlite`, `mysql`), Google Sign-In OAuth lock-in, and opt-in stable module picker (`--modules <csv>`, `--no-modules`). |
| `walkabout auth google` | Standalone wizard to configure or re-verify Google OAuth 2.0 credentials and lock the admin account to its immutable `google_sub`. |
| `walkabout setup [--url <url>]` | Low-level config bootstrap: generates `config/config.php` with a random 256-bit secret key, initializes storage, and runs core migrations. |
| `walkabout setup-token [--rotate]` | Prints or rotates the one-time browser `/setup` claim token while `users === 0`. |
| `walkabout doctor` | Checks PHP 8.3+/8.5, DinkyDB/SQLite/MySQL runtime, web server (`dropbear-httpd` vs `apache2`), `cloudflared`, core `.phar`, scheduler, and discovered extensions. |
| `walkabout migrate [--dry-run]` | Applies pending Core and enabled extension migrations under an exclusive file lock. |
| `walkabout db migrate-engine --to <dinkydb\|sqlite\|mysql>` | Migrates all data between database engines with backup, FK-safe row copy, exact row-count verification, and atomic `config.php` swap. |
| `walkabout schedule list\|run` | Lists or executes Core and extension scheduled tasks driven by the unified timer. |

## Users & Access

| Command | Description |
| :--- | :--- |
| `walkabout user list` | Lists all user accounts, roles, and Google lock state. |
| `walkabout user add <u> <email> --password-stdin [--admin]` | Creates a user with an Argon2id password hash read from STDIN (enforces handle-only usernames). |
| `walkabout user passwd <u> --password-stdin` | Updates a user's password hash from STDIN. |
| `walkabout user unlock-password <u>` | Break-glass recovery to re-enable password sign-in for a Google-SSO-only account. |
| `walkabout user priv <grant\|revoke> <u> <slug>` | Grants or revokes a named privilege. |
| `walkabout user delete <u>` | Fires `user.deleted` to installed extensions (revoking live peers/rows) and removes the user. |

## Module Lifecycle

| Command | Description |
| :--- | :--- |
| `walkabout module search [--include-preview] [--registry <path\|url>]` | Lists stable first-party modules from `registry.json` (pass `--include-preview` to view in-progress preview modules). |
| `walkabout module info <slug>` | Shows version, maturity status, prerequisites, provenance, and installed state for a module. |
| `walkabout module list` | Lists installed extensions, versions, enabled state, and CLI availability. |
| `walkabout module install <slug> [--with-deps] [--registry <path\|url>]` | Downloads and verifies a module tarball by SHA-256 into `extensions/<slug>/`, runs its migrations, and optionally provisions local OS dependencies. |
| `walkabout module update <slug>` | Updates an installed registry module in place and runs new migrations. |
| `walkabout module enable\|disable <slug>` | Toggles instance-owned module state in `config/extensions-state.json`. |
| `walkabout module provision <slug>` | Provisions local OS dependencies declared in `manifest.json` (cross-OS Linux/Windows). |
| `walkabout module deprovision <slug>` | Stops/removes provisioned local OS packages and services for a module. |
| `walkabout module remove <slug> [--purge]` | Removes a module directory (keeps database tables by default; `--purge` backs up and drops extension-owned tables safely). |

## Core Updates & SDK Tooling

| Command | Description |
| :--- | :--- |
| `walkabout update --from <phar> --version <ver>` | Atomically installs a new `walkabout-core.phar` and `public/` assets under `releases/<ver>/`, flips `current`, and runs migrations. |
| `walkabout rollback` | Atomically flips `current` back to the previous release. |
| `walkabout sdk <search\|get\|blueprint\|new\|check\|routes\|db\|errors> [--ai\|--json]` | Inspects Walkabout UI/Core SDK components, generates scaffolds, and runs strict validation (`walkabout sdk check --strict <ext>`). |
| `walkabout mcp` | Runs the zero-dependency read-only stdio MCP server exposing Walkabout SDK docs and live introspection tools. |
| `walkabout hook post-edit` | Sub-10ms deterministic `PostToolUse` guardrail enforcing Walkabout UI, PHP, and extension-boundary rules. |

## Dynamic Extension Commands

When an enabled extension declares `"cli": "cli.php"` in `manifest.json`, `walkabout <slug> [args...]` appears automatically in `walkabout --help` and dispatches directly to that extension (for example, `walkabout vpn status --ai` or `walkabout bunyip-dns status --ai`).
