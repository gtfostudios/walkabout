# Changelog

## v0.5.11 (2027-01-01)
- Fixed short-lived sessions by adding `Session::boot()` with a single `session.lifetime` setting (default 30 days / `2592000`s, sliding expiration), isolated `<root>/storage/sessions` storage, dedicated cookie name (`walkabout_sid`), hardened cookie flags, and `Session::pruneFiles()` in `Scheduler`.
- Enforced real session revocation: `Auth::user()` now verifies the session row still exists in `sessions` (destroying revoked sessions locally instead of re-inserting them), and admin revoke actions remove backing `sess_*` files alongside DB rows.
- Added centralized `SecurityHeaders` (HSTS on HTTPS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and nonce-based `Content-Security-Policy-Report-Only` with `security.csp_mode` supporting `report-only`, `enforce`, and `off`). Added missing CSP nonces to `standalone.phtml` and `auth/setup.phtml`, and allowed `wss:`/`ws:` `connect-src` and `blob:` `frame-src`.
- Added cross-worker `POST /login` rate limiting (15/15m per IP, 5/15m per IP + identifier, HTTP `429` + `Retry-After`) backed by APCu or an `flock`-protected file fallback in `Cache::throttle()`.
- Hardened `ApiToken::verify()` to parse `expires_at` explicitly as UTC and reject deactivated (`is_active = 0`) users; tightened `GoogleOAuth` fallback `HTTP_HOST` validation and explicit HTTPS/TLS cURL flags.

## v0.5.10 (2027-01-01)
- Bundled a native `charts.js` runtime widget (bar, area, donut, and sparkline charts with theme tokens and hover tooltips) and 264 MIT-licensed country flag SVGs under `public/assets/icons/flags/` inside `walkabout-core.phar`.
- Aligned the collapsed `CollapsibleSidebar` header rail to 64px so brand and toggle controls stay centered when transitioning between expanded and icon-rail states.
- Rebuilt the Workspace Home (`/`) to a generic Option 3 layout with quick-launch module tiles, workspace overview metrics, and active session status.
- Polished Admin `Sessions`, `Users`, `Identity & SSO`, and `Modules` views with Option 3 hairline streams, compact Google-lock icon tooltips, cleaner role tags, and a sidebar placement configuration drawer in `/admin/modules`.
- Updated `walkabout-core.phar`, SDK stubs (`stubs/walkabout-sdk.php`), `docs/ai/*`, `AGENTS.md`, and bundled fallback `registry.json` (`modules-v0.2.3`, all 6 first-party modules at `0.2.1`).

## modules-v0.2.3 (2027-01-01)
- Updated all six first-party stable modules (`vpn`, `bunyip-dns`, `web-analytics`, `friends`, `reader`, and `chat`) to `0.2.1` with deterministic SHA-256 verified tarballs in `registry.json`.
- Restored visual parity across all six module UIs using Option 3 Walkabout components, native bundled `charts.js` visualizations, bundled country flag SVGs, and refined drawer, modal, and list-stream layouts.

## v0.5.9 (2027-01-01)
- Restored the `CollapsibleSidebar` navigation shell in `app.phtml` with sectioned Main and Administration navigation, accordion folders, collapsed-rail flyout popovers, mobile drawer trigger via `LayoutContext`, pinned `Command-K` modal integration, and a CSRF-protected profile footer popover.
- Added `ModuleRegistry::buildSectionedSidebarTree()` with longest-prefix active link matching, solo-folder unwrap/keep behavior, permission-filtered visibility, and bundled Lucide SVG icon resolution.
- Updated `walkabout-core.phar`, SDK stubs (`stubs/walkabout-sdk.php`), `docs/ai/*`, `AGENTS.md`, and bundled fallback `registry.json` (`modules-v0.2.2`, all 6 first-party modules marked `stable`).

## modules-v0.2.2 (2027-01-01)
- Promoted the remaining four first-party modules (`web-analytics`, `friends`, `reader`, and `chat`, all `0.2.0`) from `preview` to `stable` in `registry.json` alongside `vpn` and `bunyip-dns`.
- Rebuilt **`web-analytics` (`0.2.0`)** with `App\Core\Crypto` encrypted Cloudflare API token storage, Cloudflare GraphQL Analytics client, CLI (`status`, `setup`, `test`), and Option 3 Walkabout SDK views (`/admin/analytics`).
- Rebuilt **`friends` (`0.2.0`)** with portable DinkyDB, SQLite, and MySQL migrations, bidirectional friend requests and user blocks, `user.deleted` cleanup, and Option 3 Walkabout SDK views (`/friends`).
- Rebuilt **`reader` (`0.2.0`)** with portable DinkyDB, SQLite, and MySQL migrations, SSRF-safe feed fetching via `tucker` or pure PHP fallback, OPML import/export, scheduled polling (`tasks/poll_feeds.php`), CLI (`status`, `poll`, `add`, `fetch`), and Option 3 Walkabout SDK views (`/reader`).
- Rebuilt **`chat` (`0.2.0`)** with portable DinkyDB, SQLite, and MySQL migrations, direct and group threads, reactions, WebRTC voice/video call signaling via `cooee` (with HTTP polling fallback), neutral `EventBus` hooks, CLI (`setup-cooee`), and Option 3 Walkabout SDK views (`/chat`).

## v0.5.8 (2027-01-01)
- Added an interactive opt-in module picker to `walkabout init` (with `--modules <csv>`, `--no-modules`, and local-deps vs remote-only selection) so fresh installs start clean and activate only chosen stable modules.
- Added module maturity gating (`status: "stable"` vs `"preview"` and `has_os_deps`) in `registry.json` and `walkabout module search` (hiding preview modules by default; pass `--include-preview` to view them).
- Added the `Available` tab to `/admin/modules` (15-minute cached remote `registry.json` with offline fallback) with one-click copyable CLI install commands.
- Published `modules-v0.2.1` promoting `bunyip-dns` (`0.2.0`) to `stable` alongside `vpn` (`0.2.0`): schema v2 mode-scoped prerequisites, portable DinkyDB/SQLite/MySQL migrations with `App\Core\Crypto` encrypted node tokens, Primary + Secondary HA `MultiNodeCoordinator`, `bunyip-dns` v0.2.5 and v0.2.6+ API compatibility, `vpn.peers_changed` DNS host sync, CLI (`status`, `setup`, `sync-vpn`), and Option 3 Walkabout SDK views (`/network` tabs and `/network/settings`).

## v0.5.7 (2026-12-31)
- Added decoupled module lifecycle management, cross-OS provisioner v2, and 4-tier module removal (`keep-data`, `purge-data`, `purge-system`, `purge-all`) with deterministic module registry tarball verification and manifest v2 contract support.
- Rebuilt Module Access and Privilege Management to the Option 3 hairline stream layout with `SwitchControl` drawers and universal default-deny module access control, plus built Core Admin UIs (`Users`, `Modules`, `Sessions`, `Settings`) with exact sidebar active matching.
- Added a DB-backed `Session` tracker, bundled Floating UI tooltips, wired flash `Toast` notifications across Core pages, and added `ModuleHeader` guardrail validation (`UI-HEADER-STATUS-CHIP` and flush header checks) enforced in `walkabout sdk check --core`.
- Fixed cold-request `Setting::all()` lazy database connection initialization for `/auth/google` and redirected Google OAuth login and browser `/admin` hits cleanly to the `/` dashboard.

## v0.5.6 (2026-12-31)
- Fixed `DinkyConnection::connectServer()`, `findFfiLibrary()`, and `detectCapabilities()` under PHP-FPM `open_basedir` restrictions by invoking `DinkyDb\Client::unix()` directly instead of gating on `file_exists()` and avoiding out-of-bounds filesystem probes.
- Added `DinkyConnection::ensureServerDatabase()` with strict database identifier validation (`CREATE DATABASE IF NOT EXISTS <name>` via `'default'`), wired into opt-in `auto_create => true` DB configs, `walkabout init`, and `walkabout db migrate-engine`.
- Added first-class `walkabout db migrate-engine` (`cli/src/main.rs`, `bin/walkabout-php`, and `App\Core\Database\EngineMigrator`) supporting `--to=dinkydb|sqlite|mysql`, `--mode=auto|server|embedded`, automatic SQLite pre-migration backups, FK-safe topological row copy preserving explicit IDs, exact per-table row-count verification, and atomic `config/config.php` `db` block replacement while preserving `app.secret_key` and all other top-level sections.
- Updated `packaging/postinstall.sh`, `deploy/php-fpm/walkabout.conf`, and `scripts/install.sh` to include `:/run/dinkydb` in PHP-FPM `open_basedir`, idempotently upgrade existing `/etc/php/*/fpm/pool.d/walkabout.conf` pools, add the `walkabout` user to the `dinkydb` group when present, and cleanly reload or restart active `php*-fpm` services.
- Fixed DinkyDB SQL compatibility in the bundled `reader` module (`modules/reader/tasks/poll_feeds.php`) by replacing empty double-quoted string literal `""` with `''` in `COALESCE(last_fetched_at, '')` and using `ON CONFLICT DO NOTHING` on DinkyDB.

## v0.5.5 (2026-12-31)
- Added native DinkyDB as a first-class Walkabout Core database engine alongside SQLite and MySQL/MariaDB (`Database::driver() === 'dinkydb'`, `Database::isDinky()`, `DinkyConnection`, and `DinkyStatement`).
- Supported dual DinkyDB transports cleanly: native `dinkydb.so` (`DinkyDb\Client::unix()` / `::tcp()`) in server mode with automatic fallback to embedded `libdinkydb_ffi.so` / `dinkydb_ffi.dll` via PHP `FFI` using parameterized `dinky_exec_params_json()` bindings and PDO-compatible `:name` placeholder translation.
- Added native DinkyDB Core migrations (`0001_walkabout_core.dinky.sql`, `0002_identity_google_lock.dinky.sql`) and updated `MigrationRunner` to auto-adapt extension `.sqlite.sql` migrations on DinkyDB when an extension does not yet ship `.dinky.sql`.
- Added an interactive Database Engine picker (DinkyDB default, SQLite, MySQL/MariaDB) and non-interactive `--db-driver`/`--db-mode`/`--db-path`/`--db-socket`/`--db-name`/`--db-host`/`--db-port`/`--db-user`/`--db-pass` flags to `walkabout init`, updating only the `db` block in `config/config.php` while preserving `app.secret_key` and other sections.
- Updated `walkabout sdk check` migration parity rules to accept `.dinky.sql`, added DinkyDB runtime checks to `walkabout doctor`, and added `dinkydb` to package `Recommends`.

## v0.5.4 (2026-12-31)
- Added native OSC 8 clickable terminal hyperlinks (`Ctrl+Click` / `Cmd+Click`, automatically disabled on non-TTY pipes or `NO_COLOR`/`TERM=dumb`) to `walkabout init` and `walkabout auth google` for Google Sign-In verification, Google Auth Platform guide links, and final sign-in URLs.
- Added short-lived (10-minute) single-line OAuth redirect tokens (`/auth/google/go/{token}`, strictly constrained to Google's OAuth authorize endpoint) so terminal verification links never wrap across lines even in SSH clients without OSC 8 support.

## v0.5.3 (2026-12-31)
- Fixed `walkabout-ui.min.js` startup crash caused by ESM import hoisting running vendor widgets before `window.FloatingUIDOM` was initialized, restoring `CopyButton` clipboard copying and auto-dismissing `Toast` notifications across all Walkabout Core pages.
- Added an automated JS runtime smoke check to `scripts/build_ui_assets.sh` verifying zero top-level exceptions, `window.WalkaboutCopy`, `window.showToast`, and delegated click-to-copy behavior on every build.
- Tidied `/auth/google/cli-code` layout: widened the card (`max-w-2xl`) with tighter default padding to eliminate unnecessary line wrapping, matched the verification code font size to surrounding body copy (`14px`), and tuned copy toast auto-dismiss to 3 seconds with theme-native toast styling.

## v0.5.2 (2026-12-31)
- Bundled Walkabout's self-hosted `Google Sans Flex` and `Google Sans Code` fonts (`public/assets/css/fonts.css` + `public/assets/fonts/*.woff2`) inside `walkabout-core.phar` and loaded them in both `standalone.phtml` and `app.phtml` layouts.
- Raised readable body typography across Walkabout Core components: `Card` (`default`/`lg` subheaders now `14px`/`16px` without aggressive truncation), standard `Alert` descriptions (`14px`), and `CopyButton` (`snippet` variant now honors `'size' => 'md'|'lg'` up to `16px` monospace and uses Tailwind named group `group/copy` so enclosing `Card` hovers never leak accent color onto the copy button).
- Upgraded `/auth/google/cli-code`, `/login`, `/setup`, and `/admin/settings/identity` to readable `14px` to `16px` typography (`Card size => 'lg'`, standard `Alert`, `Kbd` command chip, and pill Google Sign-In button with the 4-color Google SVG).
- Hardened interactive `walkabout init` and `walkabout auth google` prompts to re-prompt in place on blank or invalid entries (including yes/no answers, Google Client ID/JSON paths, Client Secret, and pasted OAuth authorization codes) with `'retry'` and `'skip'` fallbacks instead of aborting back to step 1.
- Auto-synced `docs/ai/*` and `AGENTS.md` inside `build_packages.sh`, updated the Chat module's composer action to use `Button::render()`, refined `PHP-RAW-JSON-HEADER` to point at `App\Core\Controller::respondJsonOk()`/`respondJsonError()`, and registered the bundled Walkabout AI plugin via `.agents/plugins.json`.

## v0.5.1 (2026-12-31)
- Added Walkabout's standalone AI-friendly SDK toolkit inside the zero-dependency Rust `walkabout` CLI (`walkabout sdk search|get|blueprint|new|check|routes|db|errors` with Human, `--json`, and compact `--ai` TSV modes, multi-symbol Mentor Cards, and Levenshtein typo suggestions).
- Added a sub-10ms deterministic `PostToolUse` guardrail (`walkabout hook post-edit`) enforcing 31 Walkabout `UI-*`, `PHP-*`, and `EXT-*` anti-reinvention and extension-boundary rules with inline override support.
- Added a zero-dependency read-only stdio JSON-RPC 2.0 MCP server (`walkabout mcp`) exposing 7 live and static SDK tools returning compact `--ai` TSV payloads.
- Added deterministic `docs/ai/` generation (`items.tsv`, `cards.tsv`, `blueprints.tsv`, `llms.txt`, and a 3.7 KB passive `existence-map.md` spliced into `AGENTS.md`) plus a standalone public plugin under `plugin/`.

## v0.5.0 (2026-12-31)
- Bundled Walkabout Core's compiled UI stylesheet (`public/assets/css/walkabout-ui.css`, Tailwind v4 + semantic design tokens) and component JS runtime (`public/assets/js/walkabout-ui.min.js`, powering `CopyButton`, `Toast`, `Alert`, `Dialog`, `Popconfirm`, `Input` password toggle, and Floating UI) inside `walkabout-core.phar`.
- Updated `walkabout update` to extract the full `public/` tree (`index.php` + `assets/*`) atomically per release so static Core UI assets stay in lockstep with upgrades and rollbacks.
- Rebuilt `/auth/google/cli-code`, `/login`, `/setup`, `/admin/settings/identity`, and the Core layouts (`app.phtml` + `standalone.phtml`) using Walkabout's native `App\Core\Components\*` library (`Card`, `CopyButton`, `Alert`, `Input`, `Button`, `Toast`, `Theme`), including one-click copy-to-clipboard with checkmark feedback on the terminal verification code and OAuth redirect URIs.
- Printed the required Authorized redirect URI reminder directly beside the terminal verification link (even on re-runs) and normalized `Site URL` scheme/hostname to lowercase to prevent case-sensitive `redirect_uri_mismatch` errors.

## v0.4.5 (2026-12-31)
- Added step-by-step Google Auth Platform setup guides with direct console URLs, exact JavaScript origin and redirect URIs (`/auth/google/callback` and `/auth/google/cli-code`), and `client_secret_*.json` import in `walkabout init`, `walkabout auth google`, Web `/setup`, and `/admin/settings/identity`.
- Simplified terminal Google verification to a single plain-English browser link + paste-code flow using `/auth/google/cli-code` by default (preventing `redirect_uri_mismatch` on Google Web application clients) and added the standalone `sudo walkabout auth google` wizard.

## v0.4.4 (2026-12-31)
- Made Google Sign-In only (no web password prompt; random unguessable hash + `password_login_disabled = 1`) the default choice in `walkabout init` and `/setup`, and automatically hid the `/login` password form when all active users are Google-only.
- Enforced strict handle-only usernames (`^[A-Za-z][A-Za-z0-9_-]{2,31}$`) in `walkabout init`, `walkabout user add`, and `/setup`, immediately rejecting email addresses and domains (`@`, `.`) with a clear re-prompt error.
- Removed generic `Walkabout`, `http://localhost`, and `admin` auto-defaults from first-run prompts so new operators explicitly set their own site name, URL, and username.

## v0.4.3 (2026-12-31)
- Reset `TMPDIR`/`TMP`/`TEMP`/`TEMPDIR` to `/tmp` when `walkabout` drops root privileges via `runuser`, fixing PHP Phar decompression failures on hosts hardened with `libpam-tmpdir` (`/tmp/user/0`).

## v0.4.2 (2026-12-31)
- Auto-discovered standard installed Walkabout roots (`/var/www/walkabout`, `/srv/walkabout`, `/opt/walkabout`, and Windows `%ProgramData%\Walkabout` / `%LOCALAPPDATA%\Walkabout`) in the `walkabout` CLI so `walkabout init`, `walkabout setup-token`, and other commands work from any directory without `WALKABOUT_ROOT`.
- Automatically dropped privileges via `runuser` when running `sudo walkabout <cmd>` against a service-user-owned install (preventing root-owned SQLite WAL/config files) and added actionable permission guidance when invoked unprivileged.

## v0.4.1 (2026-12-31)
- Fixed Debian/Ubuntu package `postinstall.sh` to enable required PHP extensions (`phar`, `pdo`, `pdo_sqlite`, `sqlite3`, `curl`, `mbstring`) in both `fpm` and `cli` SAPIs when present in `mods-available`, restarting `php-fpm` when FPM modules change so first-run `/setup` never hits `503 Database connection failed` on hosts with stripped FPM configs.
- Added `php-curl` to Debian package `Recommends` for Google OIDC HTTPS requests.

## v0.4.0 (2026-12-31)
- Added terminal-first onboarding wizard (`walkabout init`) with hidden cross-platform password prompts (Linux/Windows) and optional terminal Google OAuth 2.0 verification (PKCE loopback + SSH copy-paste code/URL, RFC 8628 Device Flow, or deferred first-login lock-in).
- Added one-time Setup Claim Token (`walkabout setup-token [--rotate]`) printed automatically by `walkabout setup` / package installs while `users === 0`, gating the browser first-run `/setup` wizard against unauthorized takeovers and permanently returning `404` once the initial admin exists.
- Added Core Google OIDC sign-in (`/auth/google`, `/auth/google/callback`, `/auth/google/cli-code`) and `/admin/settings/identity` with encrypted client secret storage (`App\Core\Crypto`), immutable `google_sub` first-login verification & lock-in, optional web Google-SSO-only enforcement, and CLI break-glass recovery (`walkabout user unlock-password`).

## v0.3.1 (2026-12-31)
- Fixed RFC 9110 §9.3.2 `HEAD` request handling in `App\Core\Router::dispatch()` so `HEAD` requests match `GET` routes and emit identical status/headers without a response body.

## v0.3.0 (2026-12-31)
- Made the Rust `walkabout` CLI cross-platform (`linux` `amd64`/`arm64` and `windows` `x86_64`) with zero external crates and `#![forbid(unsafe_code)]`.
- Added declarative cross-platform module dependency provisioning (`walkabout module provision <slug> [--mode local|remote] [--dry-run] [-y]` and `walkabout module doctor <slug>`, plus `--with-deps` on `walkabout module install`) covering `apt`, `dnf`, `apk`, `pacman`, `winget`, `choco`, GTFO package repos, `openssh_server` (`sshd`), firewall ports (`ufw`/`firewalld`/Windows Firewall), `sysctl`, and system services.
- Added Windows `x86_64` portable release bundle packaging (`packaging/windows/install.ps1` and `uninstall.ps1`) with Windows Task Scheduler (`\Walkabout\Scheduler`) parity.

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
