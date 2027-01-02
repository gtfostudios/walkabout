<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn\Migrations;

use App\Core\Database\DinkyConnection;
use PDO;
use Throwable;

/**
 * Walkabout VPN Module v0.2.4 portable schema migration (DinkyDB, SQLite, MariaDB/MySQL).
 *
 * Adds gateway placement columns (`gateway_mode`, `gateway_slug`) on `vpn_upstreams` to prevent
 * dual-gateway WireGuard handshake contention, and `peer_ids` on `vpn_routing_rules` for optional
 * single-device canary targeting.
 *
 * Invariant: Always attempts `ALTER TABLE ... ADD COLUMN` directly and ignores benign
 * already-exists/duplicate-column errors — never pre-checks via `SELECT col FROM table LIMIT 1`,
 * because DinkyDB returns an empty rowset without throwing when selecting an unknown column on an
 * empty table.
 */
final class VpnUpstreamHa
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
        if ($this->tableExists('vpn_upstreams')) {
            $modeCol = $this->driver === 'mysql'
                ? "VARCHAR(24) NOT NULL DEFAULT 'primary_only'"
                : "TEXT NOT NULL DEFAULT 'primary_only'";
            $slugCol = $this->driver === 'mysql'
                ? "VARCHAR(64) NOT NULL DEFAULT ''"
                : "TEXT NOT NULL DEFAULT ''";
            $this->execIgnoreDuplicate("ALTER TABLE vpn_upstreams ADD COLUMN gateway_mode {$modeCol}");
            $this->execIgnoreDuplicate("ALTER TABLE vpn_upstreams ADD COLUMN gateway_slug {$slugCol}");
        }

        if ($this->tableExists('vpn_routing_rules')) {
            $peerIdsCol = $this->driver === 'mysql'
                ? 'TEXT NULL'
                : "TEXT NOT NULL DEFAULT '[]'";
            $this->execIgnoreDuplicate("ALTER TABLE vpn_routing_rules ADD COLUMN peer_ids {$peerIdsCol}");
        }
    }

    private function tableExists(string $table): bool
    {
        $quoted = $this->driver === 'mysql' ? ('`' . $table . '`') : ('"' . $table . '"');
        try {
            $this->pdo->query('SELECT COUNT(*) FROM ' . $quoted)->fetchColumn();
            return true;
        } catch (Throwable) {
            return false;
        }
    }

    private function execIgnoreDuplicate(string $sql): void
    {
        try {
            $this->pdo->exec($sql);
        } catch (Throwable $e) {
            $msg = strtolower($e->getMessage());
            $benign = str_contains($msg, 'already exists')
                || str_contains($msg, 'duplicate column')
                || str_contains($msg, 'duplicate key');
            if (!$benign) {
                throw $e;
            }
        }
    }
}
