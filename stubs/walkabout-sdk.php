<?php

/**
 * Walkabout Core SDK Stubs (Auto-generated - type signatures only, zero implementation).
 * Include in your IDE / static analyzer when developing Walkabout extensions.
 */

namespace App\Core {

    /**
     * Immutable typed configuration registry and path resolver for Walkabout Core.
     *
     * Works identically when running from source (`app/`) or from a sealed `walkabout-core.phar`,
     * keeping user-owned `config/`, `extensions/`, and `storage/` strictly outside the core archive.
     */
    final class Config
    {
        public static function setRootDir(string $dir): void {}
        public static function rootDir(): string {}
        public static function configPath(string $relative = 'config.php'): string {}
        public static function storagePath(string $relative = ''): string {}
        public static function extensionsDir(): string {}
        public static function load(array $config): void {}
        public static function reset(): void {}
        public static function get(string $path, mixed $default = NULL): mixed {}
        public static function has(string $path): bool {}
        public static function require(string $path): mixed {}
        public static function string(string $path, string $default = ''): string {}
        public static function int(string $path, int $default = 0): int {}
        public static function bool(string $path, bool $default = false): bool {}
        public static function section(string $key): array {}
        public static function appUrl(): string {}
        public static function appName(): string {}
    }

    /**
     * Multi-engine database layer supporting DinkyDB (native `dinkydb.so` server or embedded FFI),
     * SQLite (WAL + STRICT), and MariaDB/MySQL (InnoDB/utf8mb4).
     */
    class Database
    {
        public static function enableTelemetry(bool $enabled = true, float $slowThresholdMs = 50.0): void {}
        public static function isConnected(): bool {}
        public static function tryGetInstance(): \PDO|\App\Core\Database\DinkyConnection|null {}
        public static function driver(): string {}
        public static function isDinky(): bool {}
        public static function isSqlite(): bool {}
        public static function isMysql(): bool {}
        public static function normalizeDriver(string $driver): string {}
        public static function createConnection(array $config): \PDO|\App\Core\Database\DinkyConnection {}
        public static function connect(array $config): \PDO|\App\Core\Database\DinkyConnection {}
        public static function getInstance(): \PDO|\App\Core\Database\DinkyConnection {}
        public static function reconnect(): \PDO|\App\Core\Database\DinkyConnection {}
        public static function disconnect(): void {}
        public static function query(string $sql, array $params = array ()): \PDOStatement|\App\Core\Database\DinkyStatement {}
        public static function transaction(callable $fn): mixed {}
    }

    /**
     * Lightweight, zero-dependency event & filter bus for decoupled cross-module lifecycle hooks.
     *
     * Supports lazy `'App\\Services\\Foo::onEvent'` string listeners (autoloaded only when fired),
     * wildcard event patterns (`module.*:after`), priority ordering, and an anti-reentrancy guard
     * so recursive triggers cannot spiral into infinite loops.
     *
     * @wa-category events
     * @wa-replaces ad-hoc cross-controller static hooks
     */
    final class EventBus
    {
        public static function listen(string $event, callable|string $listener, int $priority = 10): void {}
        public static function trigger(string $event, array $payload = array ()): void {}
        public static function apply(string $filter, mixed $value, array $context = array ()): mixed {}
        public static function reset(): void {}
    }

    /**
     * Zero-coupling ExtensionLoader v2 for Walkabout Core.
     *
     * Scans `Config::extensionsDir()/<slug>/manifest.json`, overlays instance-owned enable/disable
     * state from `config/extensions-state.json` (never mutating `manifest.json`), validates
     * mode-aware cross-OS prerequisites (`requires`) without triggering `open_basedir` warnings,
     * resolves topological load order (`requires.extensions`), and wires:
     * - PSR-4 autoloading
     * - `bootstrap.php` EventBus listeners & UI/settings hooks
     * - `routes.php`, `migrations/`, `views/`, `public/` assets, and `cli.php` dynamic CLI commands
     */
    final class ExtensionLoader
    {
        public static function extensionsDir(): string {}
        public static function stateFilePath(): string {}
        public static function loadStateMap(): array {}
        public static function saveStateMap(array $state): void {}
        public static function getModuleState(string $slug): array {}
        public static function setModuleState(string $slug, bool $enabled): array {}
        public static function clearModuleState(string $slug): array {}
        public static function discoverAllManifests(): array {}
        public static function findManifest(string $slug): ?array {}
        public static function all(): array {}
        public static function checkPrerequisites(array $manifest, ?string $mode = NULL): array {}
        public static function resolveModuleMode(array $manifest, ?string $explicitMode = NULL): string {}
        public static function extractModeScopedList(mixed $raw, string $mode): array {}
        public static function isPathAllowedByOpenBasedir(string $path, ?string $openBasedirOverride = NULL): bool {}
        public static function isBinaryAvailable(string $bin, ?bool $isWindows = NULL, ?string $pathEnv = NULL, ?string $openBasedirOverride = NULL): bool {}
        public static function isServiceAvailable(string $service, ?bool $isWindows = NULL, ?string $openBasedirOverride = NULL): bool {}
        public static function registerAutoloading(): void {}
        public static function boot(): void {}
        public static function get(string $slug): ?array {}
        public static function isLoaded(string $slug): bool {}
        public static function moduleDefinitions(): array {}
        public static function routeFiles(): array {}
        public static function migrationDirs(): array {}
        public static function cliScripts(): array {}
        public static function resolveView(string $viewRef): ?string {}
        public static function mtime(): int {}
        public static function reset(): void {}
    }

    /**
     * Multi-engine (DinkyDB + SQLite + MariaDB) module registry backed by `ExtensionLoader` and `modules` table.
     * Supports sectioned sidebar trees (Main vs Administration), bundled Lucide icon resolution,
     * dynamic folder unwrapping (`solo_behavior = 'unwrap'`), and exact longest-prefix active matching.
     */
    final class ModuleRegistry
    {
        public static function all(): array {}
        public static function isActive(string $slug): bool {}
        public static function resolveModuleIcon(array $mod): string {}
        public static function resolveFolderIcon(string $folderSlug): string {}
        public static function buildSidebarTree(array $coreItems = array ()): array {}
        public static function buildSectionedSidebarTree(array $coreItems = array (), string $currentPath = '/', string $activeNavSlug = '', bool $includeHome = true): array {}
        public static function buildCommandPaletteGroups(array $sidebarTree): array {}
        public static function reset(): void {}
    }

    /**
     * Clean, zero-coupling Core HTTP router.
     * Loads only `routes/00_core.php` plus drop-in extension route files via `ExtensionLoader`.
     */
    final class Router
    {
        public static function get(string $path, callable|array $handler, array $middleware = array ()): void {}
        public static function post(string $path, callable|array $handler, array $middleware = array ()): void {}
        public static function add(string $method, string $path, callable|array $handler, array $middleware = array ()): void {}
        public static function loadRoutes(): void {}
        public static function dispatch(string $method, string $uri): void {}
        public static function redirectTo(string $url, int $status = 302): void {}
        public static function reset(): void {}
    }

    /**
     * Declarative zero-dependency task scheduler for Walkabout Core and extensions.
     *
     * Replaces ad-hoc per-module system cron jobs with one unified `walkabout schedule run` tick
     * driven by `walkabout-scheduler.timer`. Tasks are discovered from:
     *   1. Built-in Core maintenance tasks (`core:sessions-prune`, `core:tokens-prune`)
     *   2. Extension `manifest.json` `"schedules"` entries
     *   3. Dynamic `EventBus::apply('scheduler.tasks', $tasks)` filters
     *
     * Per-task non-blocking `flock()` prevents overlapping runs; run state persists in
     * `storage/scheduler-state.json` (atomic temp-file + rename) to avoid DB lock contention.
     */
    final class Scheduler
    {
        public static function tasks(): array {}
        public static function status(?int $now = NULL): array {}
        public static function run(?string $onlyTask = NULL, bool $force = false, ?int $now = NULL): array {}
        public static function matchesCron(string $expr, int $timestamp): bool {}
        public static function pruneSessions(array $context = array ()): array {}
        public static function pruneApiTokens(array $context = array ()): array {}
    }

    /**
     * Lightweight view renderer supporting both Core views (`admin/dashboard`)
     * and extension views (`@ext:<slug>/<view>`), wrapped in the Walkabout HTML shell.
     */
    final class View
    {
        public static function render(string $viewRef, array $data = array (), bool $withLayout = true, string $layout = 'app'): void {}
        public static function assetUrl(string $relPath): string {}
        public static function resolve(string $viewRef): ?string {}
    }

    /**
     * Scoped API bearer token issuer and verifier (`wlk_*` tokens).
     * Stores only SHA-256 token hashes in `user_api_tokens`.
     */
    final class ApiToken
    {
        public static function issue(int $userId, string $deviceName, array $scopes = array ( 0 => 'core',), int $ttlDays = 90, string $prefix = 'wlk_'): array {}
        public static function verify(string $rawToken, ?string $requiredScope = NULL): ?array {}
        public static function revoke(int $tokenId, int $userId): bool {}
    }
}

namespace App\Core\Database {

    /**
     * PDO-compatible DinkyDB connection supporting both native `dinkydb.so` (`DinkyDb\Client` over
     * Unix socket/TCP) and embedded `libdinkydb_ffi.so` / `dinkydb_ffi.dll` via PHP `FFI`.
     *
     * Contract: matches `crates/dinkydb-ffi/include/dinkydb.h` (`dinky_exec_params_json` + JSON envelope)
     * and `crates/dinkydb-php` (`DinkyDb\Client::unix()` / `::tcp()`).
     */
    class DinkyConnection
    {
        public static function connect(array $config): \App\Core\Database\DinkyConnection {}
        public static function detectCapabilities(?string $socket = NULL, ?string $ffiLib = NULL): array {}
        public static function validateDatabaseName(string $dbName): string {}
        public static function ensureServerDatabase(string $dbName, array $config = array ()): void {}
        public static function findFfiLibrary(?string $configured = NULL): ?string {}
        public static function translatePlaceholders(string $sql, array $params): array {}
        public function transport(): string {}
        public function prepare(string $query, array $options = array ()): \App\Core\Database\DinkyStatement {}
        public function query(string $query, ?int $fetchMode = NULL, mixed ...$fetchModeArgs): \App\Core\Database\DinkyStatement {}
        public function exec(string $statement): int|false {}
        public function lastInsertId(?string $name = NULL): string|false {}
        public function beginTransaction(): bool {}
        public function commit(): bool {}
        public function rollBack(): bool {}
        public function inTransaction(): bool {}
        public function getAttribute(int $attribute): mixed {}
        public function setAttribute(int $attribute, mixed $value): bool {}
        public function quote(string $string, int $type = 2): string|false {}
        public function errorCode(): ?string {}
        public function errorInfo(): array {}
        public function checkpoint(): int {}
        public function close(): void {}
        public function __destruct() {}
        public function executeTranslated(string $sql, array $params): array {}
    }

    /**
     * PDOStatement-compatible statement wrapper for DinkyDB (both native `dinkydb.so` and FFI embedded).
     *
     * Implements the statement surface relied upon by Walkabout Core and extensions:
     * `bindValue`, `bindParam`, `execute`, `fetch`, `fetchAll`, `fetchColumn`, `rowCount`,
     * `columnCount`, `setFetchMode`, `closeCursor`, and `IteratorAggregate`.
     *
     * @implements IteratorAggregate<int, mixed>
     */
    class DinkyStatement
    {
        public function __construct(\App\Core\Database\DinkyConnection $connection, string $sql, int $defaultFetchMode = 2) {}
        public function bindValue(string|int $param, mixed $value, int $type = 2): bool {}
        public function bindParam(string|int $param, mixed &$var, int $type = 2, int $maxLength = 0, mixed $driverOptions = NULL): bool {}
        public function execute(?array $params = NULL): bool {}
        public function setFetchMode(int $mode, mixed ...$args): bool {}
        public function fetch(int $mode = 0, int $cursorOrientation = 0, int $cursorOffset = 0): mixed {}
        public function fetchAll(int $mode = 0, mixed ...$args): array {}
        public function fetchColumn(int $column = 0): mixed {}
        public function rowCount(): int {}
        public function columnCount(): int {}
        public function closeCursor(): bool {}
        public function getIterator(): \Traversable {}
    }

    /**
     * Engine-to-engine database migrator (`walkabout db migrate-engine`) with automatic SQLite backups,
     * DinkyDB server DB auto-creation, FK-safe topological row copy preserving explicit IDs,
     * exact per-table row-count verification, and atomic `config/config.php` `'db'` block swapping.
     */
    final class EngineMigrator
    {
        public static function writeConfigDb(array $dbConfig): string {}
        public static function migrate(array $options): array {}
    }

    /**
     * Multi-engine (DinkyDB + SQLite + MariaDB) migration runner with per-extension tracking and file locking.
     *
     * Supports engine-specific SQL files (`NNNN_name.dinky.sql` / `NNNN_name.sqlite.sql` / `NNNN_name.mysql.sql`)
     * as well as PHP migration classes (`NNNN_name.php`) in both Core and `extensions/<slug>/migrations/`.
     * When running on DinkyDB, extensions that do not yet ship `.dinky.sql` automatically fall back to
     * `.sqlite.sql` with SQLite-only `STRICT` stripped and `INTEGER PRIMARY KEY` upgraded to `AUTO_INCREMENT`.
     */
    class MigrationRunner
    {
        public function __construct(\PDO|\App\Core\Database\DinkyConnection $pdo, ?string $migrationsPath = NULL) {}
        public function run(bool $dryRun = false): array {}
        public static function adaptSqliteSqlForDinky(string $sql): string {}
        public static function extractCreatedTables(string $sql): array {}
        public static function makeSqlIdempotentForHeal(string $sql, string $driver): string {}
    }
}
