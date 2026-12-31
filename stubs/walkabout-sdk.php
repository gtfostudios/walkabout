<?php

/**
 * Walkabout Core SDK Stubs (Auto-generated — type signatures only, zero implementation).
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
     * Dual-engine PDO database layer supporting SQLite (WAL + STRICT) and MariaDB/MySQL (InnoDB/utf8mb4).
     *
     * SQLite is the zero-config default for single-box appliances (e.g. Bunyip DNS UI); MariaDB is
     * supported for multi-user production deployments.
     */
    class Database
    {
        public static function enableTelemetry(bool $enabled = true, float $slowThresholdMs = 50.0): void {}
        public static function isConnected(): bool {}
        public static function tryGetInstance(): ?PDO {}
        public static function driver(): string {}
        public static function isSqlite(): bool {}
        public static function connect(array $config): PDO {}
        public static function getInstance(): PDO {}
        public static function reconnect(): PDO {}
        public static function disconnect(): void {}
        public static function query(string $sql, array $params = array ()): PDOStatement {}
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
     * Scans `Config::extensionsDir()/<slug>/manifest.json`, validates prerequisites (`requires`),
     * resolves topological load order (`requires.extensions`), and wires:
     * - PSR-4 autoloading
     * - `bootstrap.php` EventBus listeners & UI/settings hooks
     * - `routes.php`, `migrations/`, `views/`, `public/` assets, and `cli.php` dynamic CLI commands
     */
    final class ExtensionLoader
    {
        public static function extensionsDir(): string {}
        public static function all(): array {}
        public static function checkPrerequisites(array $manifest): array {}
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
     * Dual-engine (SQLite + MariaDB) module registry backed by `ExtensionLoader` and `modules` table.
     * Supports dynamic folder unwrapping (`solo_behavior = 'unwrap'`) for sidebar navigation.
     */
    final class ModuleRegistry
    {
        public static function all(): array {}
        public static function isActive(string $slug): bool {}
        public static function buildSidebarTree(array $coreItems = array ()): array {}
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
