<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn\Migrations;

use App\Core\Database\DinkyConnection;
use PDO;
use Throwable;

/**
 * Walkabout VPN Module v0.3.0 portable schema migration (DinkyDB, SQLite, MariaDB/MySQL).
 *
 * Creates `vpn_upstreams` (provider-agnostic WireGuard upstream tunnels such as PIA, Mullvad,
 * ProtonVPN, or custom WireGuard configs) and `vpn_routing_rules` (global and per-user
 * policy-based website/CIDR routing rules). Fully idempotent across all supported engines.
 */
final class VpnUpstreams
{
    private PDO|DinkyConnection $pdo;
    private string $driver;

    public function __construct(PDO|DinkyConnection $pdo)
    {
        $this->pdo = $pdo;
        $this->driver = strtolower((string)$pdo->getAttribute(PDO::ATTR_DRIVER_NAME));
    }

    public function up(): void
    {
        // 1. Ensure vpn_upstreams table and indexes exist
        $this->ensureUpstreamsTable();

        // 2. Ensure vpn_routing_rules table and indexes exist
        $this->ensureRoutingRulesTable();
    }

    private function ensureUpstreamsTable(): void
    {
        if ($this->driver === 'mysql') {
            $this->pdo->exec(<<<'SQL'
                CREATE TABLE IF NOT EXISTS vpn_upstreams (
                    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                    slug VARCHAR(64) NOT NULL,
                    name VARCHAR(160) NOT NULL,
                    provider VARCHAR(32) NOT NULL DEFAULT 'custom',
                    protocol VARCHAR(32) NOT NULL DEFAULT 'wireguard',
                    region_id VARCHAR(64) NOT NULL DEFAULT '',
                    region_name VARCHAR(160) NOT NULL DEFAULT '',
                    interface_name VARCHAR(32) NOT NULL DEFAULT '',
                    table_id INT UNSIGNED NOT NULL DEFAULT 201,
                    endpoint VARCHAR(255) NOT NULL DEFAULT '',
                    address_cidr VARCHAR(128) NOT NULL DEFAULT '',
                    peer_public_key VARCHAR(64) NOT NULL DEFAULT '',
                    dns_servers VARCHAR(255) NOT NULL DEFAULT '',
                    mtu INT UNSIGNED NOT NULL DEFAULT 1420,
                    credentials_encrypted MEDIUMTEXT NOT NULL,
                    gateway_mode VARCHAR(24) NOT NULL DEFAULT 'primary_only',
                    gateway_slug VARCHAR(64) NOT NULL DEFAULT '',
                    kill_switch TINYINT(1) NOT NULL DEFAULT 1,
                    is_enabled TINYINT(1) NOT NULL DEFAULT 1,
                    last_connected_at DATETIME NULL,
                    last_error VARCHAR(1024) NOT NULL DEFAULT '',
                    created_at DATETIME NOT NULL,
                    updated_at DATETIME NOT NULL,
                    UNIQUE KEY uq_vpn_upstreams_slug (slug),
                    KEY idx_vpn_upstreams_enabled (is_enabled)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
            return;
        }

        $idCol = $this->driver === 'dinkydb'
            ? 'id INTEGER PRIMARY KEY AUTO_INCREMENT'
            : 'id INTEGER PRIMARY KEY';
        $suffix = $this->driver === 'sqlite' ? ' STRICT' : '';

        $this->pdo->exec(<<<SQL
            CREATE TABLE IF NOT EXISTS vpn_upstreams (
                {$idCol},
                slug TEXT NOT NULL,
                name TEXT NOT NULL,
                provider TEXT NOT NULL DEFAULT 'custom',
                protocol TEXT NOT NULL DEFAULT 'wireguard',
                region_id TEXT NOT NULL DEFAULT '',
                region_name TEXT NOT NULL DEFAULT '',
                interface_name TEXT NOT NULL DEFAULT '',
                table_id INTEGER NOT NULL DEFAULT 201,
                endpoint TEXT NOT NULL DEFAULT '',
                address_cidr TEXT NOT NULL DEFAULT '',
                peer_public_key TEXT NOT NULL DEFAULT '',
                dns_servers TEXT NOT NULL DEFAULT '',
                mtu INTEGER NOT NULL DEFAULT 1420,
                credentials_encrypted TEXT NOT NULL DEFAULT '',
                gateway_mode TEXT NOT NULL DEFAULT 'primary_only',
                gateway_slug TEXT NOT NULL DEFAULT '',
                kill_switch INTEGER NOT NULL DEFAULT 1,
                is_enabled INTEGER NOT NULL DEFAULT 1,
                last_connected_at TEXT,
                last_error TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            ){$suffix}
        SQL);

        $this->execIgnoreExists('CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_upstreams_slug ON vpn_upstreams (slug)');
        $this->execIgnoreExists('CREATE INDEX IF NOT EXISTS idx_vpn_upstreams_enabled ON vpn_upstreams (is_enabled)');
    }

    private function ensureRoutingRulesTable(): void
    {
        if ($this->driver === 'mysql') {
            $this->pdo->exec(<<<'SQL'
                CREATE TABLE IF NOT EXISTS vpn_routing_rules (
                    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                    upstream_id INT UNSIGNED NOT NULL,
                    user_id INT UNSIGNED NULL,
                    name VARCHAR(160) NOT NULL,
                    preset_slug VARCHAR(64) NOT NULL DEFAULT '',
                    domains MEDIUMTEXT NOT NULL,
                    cidrs MEDIUMTEXT NOT NULL,
                    peer_ids TEXT NULL,
                    is_enabled TINYINT(1) NOT NULL DEFAULT 1,
                    created_at DATETIME NOT NULL,
                    updated_at DATETIME NOT NULL,
                    KEY idx_vpn_routing_rules_upstream_id (upstream_id),
                    KEY idx_vpn_routing_rules_user_id (user_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
            return;
        }

        $idCol = $this->driver === 'dinkydb'
            ? 'id INTEGER PRIMARY KEY AUTO_INCREMENT'
            : 'id INTEGER PRIMARY KEY';
        $suffix = $this->driver === 'sqlite' ? ' STRICT' : '';

        $this->pdo->exec(<<<SQL
            CREATE TABLE IF NOT EXISTS vpn_routing_rules (
                {$idCol},
                upstream_id INTEGER NOT NULL,
                user_id INTEGER,
                name TEXT NOT NULL,
                preset_slug TEXT NOT NULL DEFAULT '',
                domains TEXT NOT NULL DEFAULT '',
                cidrs TEXT NOT NULL DEFAULT '',
                peer_ids TEXT NOT NULL DEFAULT '[]',
                is_enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            ){$suffix}
        SQL);

        $this->execIgnoreExists('CREATE INDEX IF NOT EXISTS idx_vpn_routing_rules_upstream_id ON vpn_routing_rules (upstream_id)');
        $this->execIgnoreExists('CREATE INDEX IF NOT EXISTS idx_vpn_routing_rules_user_id ON vpn_routing_rules (user_id)');
    }

    private function execIgnoreExists(string $sql): void
    {
        try {
            $this->pdo->exec($sql);
        } catch (Throwable $e) {
            $msg = strtolower($e->getMessage());
            $benign = str_contains($msg, 'already exists')
                || str_contains($msg, 'duplicate key name')
                || str_contains($msg, 'duplicate column');
            if (!$benign) {
                throw $e;
            }
        }
    }
}

if (!class_exists(__NAMESPACE__ . '\\VpnV3', false)) {
    class_alias(VpnUpstreams::class, __NAMESPACE__ . '\\VpnV3');
}
