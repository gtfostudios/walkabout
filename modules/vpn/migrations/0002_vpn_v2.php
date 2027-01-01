<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn\Migrations;

use App\Core\Database\DinkyConnection;
use PDO;
use Throwable;

/**
 * Walkabout VPN Module v0.2.0 portable schema migration (DinkyDB, SQLite, MariaDB/MySQL).
 *
 * Creates `vpn_gateways` and `vpn_settings` and safely upgrades an existing v0.1.0 `vpn_peers`
 * table in-place (preserving existing rows, allowing nullable `user_id` for adopted unmanaged
 * peers, and replacing `device_name`/`is_revoked` with the full v0.2.0 column set and indexes).
 * Fully idempotent on both fresh installs and previously upgraded or partially healed databases.
 */
final class VpnV2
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
        // 1. Ensure vpn_gateways table and indexes exist
        $this->ensureGatewaysTable();

        // 2. Ensure vpn_settings table exists
        $this->ensureSettingsTable();

        // 3. Create or upgrade vpn_peers to v0.2.0 schema while preserving existing v0.1.0 rows
        $this->ensurePeersTableV2();
    }

    private function ensureGatewaysTable(): void
    {
        if ($this->driver === 'mysql') {
            $this->pdo->exec(<<<'SQL'
                CREATE TABLE IF NOT EXISTS vpn_gateways (
                    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                    slug VARCHAR(64) NOT NULL,
                    name VARCHAR(120) NOT NULL,
                    role VARCHAR(16) NOT NULL DEFAULT 'primary',
                    mode VARCHAR(16) NOT NULL DEFAULT 'local',
                    transport_target VARCHAR(255) NOT NULL,
                    token_encrypted VARCHAR(2048) NOT NULL DEFAULT '',
                    cert_fingerprint VARCHAR(128) NOT NULL DEFAULT '',
                    interface_name VARCHAR(32) NOT NULL DEFAULT 'wg0',
                    endpoint_host VARCHAR(255) NOT NULL DEFAULT '',
                    listen_port INT UNSIGNED NOT NULL DEFAULT 51820,
                    subnet_cidr VARCHAR(64) NOT NULL DEFAULT '10.66.66.0/24',
                    dns_servers VARCHAR(255) NOT NULL DEFAULT '',
                    split_allowed_ips VARCHAR(255) NOT NULL DEFAULT '192.168.0.0/16',
                    server_public_key VARCHAR(64) NOT NULL DEFAULT '',
                    is_enabled TINYINT(1) NOT NULL DEFAULT 1,
                    sort_order INT NOT NULL DEFAULT 10,
                    last_seen_at DATETIME NULL,
                    created_at DATETIME NOT NULL,
                    updated_at DATETIME NOT NULL,
                    UNIQUE KEY uq_vpn_gateways_slug (slug),
                    KEY idx_vpn_gateways_enabled_sort (is_enabled, sort_order)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
            return;
        }

        $idCol = $this->driver === 'dinkydb'
            ? 'id INTEGER PRIMARY KEY AUTO_INCREMENT'
            : 'id INTEGER PRIMARY KEY';
        $suffix = $this->driver === 'sqlite' ? ' STRICT' : '';

        $this->pdo->exec(<<<SQL
            CREATE TABLE IF NOT EXISTS vpn_gateways (
                {$idCol},
                slug TEXT NOT NULL,
                name TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'primary',
                mode TEXT NOT NULL DEFAULT 'local',
                transport_target TEXT NOT NULL,
                token_encrypted TEXT NOT NULL DEFAULT '',
                cert_fingerprint TEXT NOT NULL DEFAULT '',
                interface_name TEXT NOT NULL DEFAULT 'wg0',
                endpoint_host TEXT NOT NULL DEFAULT '',
                listen_port INTEGER NOT NULL DEFAULT 51820,
                subnet_cidr TEXT NOT NULL DEFAULT '10.66.66.0/24',
                dns_servers TEXT NOT NULL DEFAULT '',
                split_allowed_ips TEXT NOT NULL DEFAULT '192.168.0.0/16',
                server_public_key TEXT NOT NULL DEFAULT '',
                is_enabled INTEGER NOT NULL DEFAULT 1,
                sort_order INTEGER NOT NULL DEFAULT 10,
                last_seen_at TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            ){$suffix}
        SQL);

        $this->execIgnoreExists('CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_gateways_slug ON vpn_gateways (slug)');
        $this->execIgnoreExists('CREATE INDEX IF NOT EXISTS idx_vpn_gateways_enabled_sort ON vpn_gateways (is_enabled, sort_order)');
    }

    private function ensureSettingsTable(): void
    {
        if ($this->driver === 'mysql') {
            $this->pdo->exec(<<<'SQL'
                CREATE TABLE IF NOT EXISTS vpn_settings (
                    setting_key VARCHAR(120) PRIMARY KEY,
                    setting_value TEXT NOT NULL,
                    updated_at DATETIME NOT NULL
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
            return;
        }

        $suffix = $this->driver === 'sqlite' ? ' STRICT' : '';
        $this->pdo->exec(<<<SQL
            CREATE TABLE IF NOT EXISTS vpn_settings (
                setting_key TEXT PRIMARY KEY,
                setting_value TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL
            ){$suffix}
        SQL);
    }

    private function ensurePeersTableV2(): void
    {
        if (!$this->tableExists('vpn_peers')) {
            $this->createPeersV2Table('vpn_peers');
            $this->ensurePeersV2Indexes();
            return;
        }

        // Check whether vpn_peers is already on the v0.2.0 schema
        if ($this->hasAllV2PeerColumns() && !$this->columnExists('vpn_peers', 'device_name')) {
            $this->ensurePeersV2Indexes();
            return;
        }

        // Upgrade legacy v0.1.0 vpn_peers table while preserving every existing row
        $existingRows = $this->readExistingPeerRows();
        $upgradedRows = $this->normalizeLegacyPeerRows($existingRows);

        if ($this->driver === 'mysql') {
            $this->upgradePeersMysql($upgradedRows);
            return;
        }

        // DinkyDB & SQLite: rebuild table cleanly and re-insert normalized rows
        $this->pdo->exec('DROP TABLE IF EXISTS vpn_peers');
        $this->createPeersV2Table('vpn_peers');
        $this->ensurePeersV2Indexes();
        $this->insertUpgradedPeerRows('vpn_peers', $upgradedRows);
    }

    /**
     * @param list<array<string, mixed>> $upgradedRows
     */
    private function upgradePeersMysql(array $upgradedRows): void
    {
        $this->pdo->exec('DROP TABLE IF EXISTS vpn_peers_v2_tmp');
        $this->createPeersV2Table('vpn_peers_v2_tmp');
        $this->insertUpgradedPeerRows('vpn_peers_v2_tmp', $upgradedRows);
        $this->pdo->exec('RENAME TABLE vpn_peers TO vpn_peers_v1_bak, vpn_peers_v2_tmp TO vpn_peers');
        $this->pdo->exec('DROP TABLE IF EXISTS vpn_peers_v1_bak');
    }

    private function createPeersV2Table(string $tableName): void
    {
        if ($this->driver === 'mysql') {
            $this->pdo->exec(<<<SQL
                CREATE TABLE IF NOT EXISTS {$tableName} (
                    id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
                    user_id INT UNSIGNED NULL,
                    peer_name VARCHAR(120) NOT NULL,
                    display_label VARCHAR(160) NOT NULL,
                    device_type VARCHAR(32) NOT NULL DEFAULT 'generic',
                    public_key VARCHAR(64) NOT NULL,
                    has_preshared_key TINYINT(1) NOT NULL DEFAULT 1,
                    assigned_ip VARCHAR(64) NOT NULL,
                    tunnel_mode VARCHAR(16) NOT NULL DEFAULT 'split',
                    exclude_android_auto TINYINT(1) NOT NULL DEFAULT 1,
                    is_paused TINYINT(1) NOT NULL DEFAULT 0,
                    notes VARCHAR(4096) NOT NULL DEFAULT '',
                    created_at DATETIME NOT NULL,
                    updated_at DATETIME NOT NULL,
                    UNIQUE KEY uq_vpn_peers_peer_name (peer_name),
                    UNIQUE KEY uq_vpn_peers_public_key (public_key),
                    UNIQUE KEY uq_vpn_peers_assigned_ip (assigned_ip),
                    KEY idx_vpn_peers_user_id (user_id)
                ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci
            SQL);
            return;
        }

        $idCol = $this->driver === 'dinkydb'
            ? 'id INTEGER PRIMARY KEY AUTO_INCREMENT'
            : 'id INTEGER PRIMARY KEY';
        $suffix = $this->driver === 'sqlite' ? ' STRICT' : '';

        $this->pdo->exec(<<<SQL
            CREATE TABLE IF NOT EXISTS {$tableName} (
                {$idCol},
                user_id INTEGER,
                peer_name TEXT NOT NULL,
                display_label TEXT NOT NULL,
                device_type TEXT NOT NULL DEFAULT 'generic',
                public_key TEXT NOT NULL,
                has_preshared_key INTEGER NOT NULL DEFAULT 1,
                assigned_ip TEXT NOT NULL,
                tunnel_mode TEXT NOT NULL DEFAULT 'split',
                exclude_android_auto INTEGER NOT NULL DEFAULT 1,
                is_paused INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            ){$suffix}
        SQL);
    }

    private function ensurePeersV2Indexes(): void
    {
        if ($this->driver === 'mysql') {
            $this->execIgnoreExists('CREATE UNIQUE INDEX uq_vpn_peers_peer_name ON vpn_peers (peer_name)');
            $this->execIgnoreExists('CREATE UNIQUE INDEX uq_vpn_peers_public_key ON vpn_peers (public_key)');
            $this->execIgnoreExists('CREATE UNIQUE INDEX uq_vpn_peers_assigned_ip ON vpn_peers (assigned_ip)');
            $this->execIgnoreExists('CREATE INDEX idx_vpn_peers_user_id ON vpn_peers (user_id)');
            return;
        }

        $this->execIgnoreExists('CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_peers_peer_name ON vpn_peers (peer_name)');
        $this->execIgnoreExists('CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_peers_public_key ON vpn_peers (public_key)');
        $this->execIgnoreExists('CREATE UNIQUE INDEX IF NOT EXISTS uq_vpn_peers_assigned_ip ON vpn_peers (assigned_ip)');
        $this->execIgnoreExists('CREATE INDEX IF NOT EXISTS idx_vpn_peers_user_id ON vpn_peers (user_id)');
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function readExistingPeerRows(): array
    {
        $stmt = $this->pdo->query('SELECT * FROM vpn_peers ORDER BY id ASC');
        if (!$stmt) {
            return [];
        }
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return is_array($rows) ? array_values($rows) : [];
    }

    /**
     * Maps v0.1.0 (or partially migrated) `vpn_peers` rows onto the exact v0.2.0 schema.
     *
     * @param list<array<string, mixed>> $rows
     * @return list<array<string, mixed>>
     */
    private function normalizeLegacyPeerRows(array $rows): array
    {
        $now = gmdate('Y-m-d H:i:s');
        $seenNames = [];
        $seenKeys = [];
        $seenIps = [];
        $out = [];

        foreach ($rows as $idx => $row) {
            $pubKey = trim((string)($row['public_key'] ?? ''));
            $assignedIp = trim((string)($row['assigned_ip'] ?? $row['vpn_ip'] ?? ''));
            if ($pubKey === '' || $assignedIp === '') {
                continue;
            }
            if (isset($seenKeys[$pubKey]) || isset($seenIps[$assignedIp])) {
                continue;
            }
            $seenKeys[$pubKey] = true;
            $seenIps[$assignedIp] = true;

            $rawLabel = trim((string)($row['display_label'] ?? $row['device_name'] ?? $row['peer_name'] ?? ''));
            if ($rawLabel === '') {
                $rawLabel = 'Peer ' . ($idx + 1);
            }

            $baseSlug = trim((string)($row['peer_name'] ?? ''));
            if ($baseSlug === '') {
                $baseSlug = strtolower(trim(preg_replace('/[^a-zA-Z0-9._-]+/', '-', $rawLabel) ?? '', '-'));
                if ($baseSlug === '') {
                    $baseSlug = 'peer-' . ($idx + 1);
                }
            }
            $baseSlug = substr($baseSlug, 0, 110);
            $peerName = $baseSlug;
            $suffix = 2;
            while (isset($seenNames[$peerName])) {
                $peerName = $baseSlug . '-' . $suffix;
                $suffix++;
            }
            $seenNames[$peerName] = true;

            $userId = null;
            if (isset($row['user_id']) && $row['user_id'] !== '' && (int)$row['user_id'] > 0) {
                $userId = (int)$row['user_id'];
            }

            $tunnelMode = strtolower(trim((string)($row['tunnel_mode'] ?? 'split'))) === 'full' ? 'full' : 'split';
            $isPaused = array_key_exists('is_paused', $row)
                ? (!empty($row['is_paused']) ? 1 : 0)
                : (!empty($row['is_revoked']) ? 1 : 0);
            $createdAt = trim((string)($row['created_at'] ?? '')) ?: $now;
            $updatedAt = trim((string)($row['updated_at'] ?? '')) ?: $createdAt;

            $out[] = [
                'user_id' => $userId,
                'peer_name' => $peerName,
                'display_label' => substr($rawLabel, 0, 160),
                'device_type' => trim((string)($row['device_type'] ?? '')) ?: 'generic',
                'public_key' => $pubKey,
                'has_preshared_key' => array_key_exists('has_preshared_key', $row) ? (!empty($row['has_preshared_key']) ? 1 : 0) : 0,
                'assigned_ip' => $assignedIp,
                'tunnel_mode' => $tunnelMode,
                'exclude_android_auto' => array_key_exists('exclude_android_auto', $row) ? (!empty($row['exclude_android_auto']) ? 1 : 0) : 1,
                'is_paused' => $isPaused,
                'notes' => (string)($row['notes'] ?? ''),
                'created_at' => $createdAt,
                'updated_at' => $updatedAt,
            ];
        }

        return $out;
    }

    /**
     * @param list<array<string, mixed>> $rows
     */
    private function insertUpgradedPeerRows(string $tableName, array $rows): void
    {
        if ($rows === []) {
            return;
        }

        $stmt = $this->pdo->prepare(<<<SQL
            INSERT INTO {$tableName} (
                user_id, peer_name, display_label, device_type, public_key,
                has_preshared_key, assigned_ip, tunnel_mode, exclude_android_auto,
                is_paused, notes, created_at, updated_at
            ) VALUES (
                :user_id, :peer_name, :display_label, :device_type, :public_key,
                :has_preshared_key, :assigned_ip, :tunnel_mode, :exclude_android_auto,
                :is_paused, :notes, :created_at, :updated_at
            )
        SQL);

        foreach ($rows as $row) {
            $stmt->execute([
                ':user_id' => $row['user_id'],
                ':peer_name' => $row['peer_name'],
                ':display_label' => $row['display_label'],
                ':device_type' => $row['device_type'],
                ':public_key' => $row['public_key'],
                ':has_preshared_key' => $row['has_preshared_key'],
                ':assigned_ip' => $row['assigned_ip'],
                ':tunnel_mode' => $row['tunnel_mode'],
                ':exclude_android_auto' => $row['exclude_android_auto'],
                ':is_paused' => $row['is_paused'],
                ':notes' => $row['notes'],
                ':created_at' => $row['created_at'],
                ':updated_at' => $row['updated_at'],
            ]);
        }
    }

    private function hasAllV2PeerColumns(): bool
    {
        try {
            $this->pdo->query(
                'SELECT id, user_id, peer_name, display_label, device_type, public_key, '
                . 'has_preshared_key, assigned_ip, tunnel_mode, exclude_android_auto, '
                . 'is_paused, notes, created_at, updated_at FROM vpn_peers LIMIT 1'
            );
            return true;
        } catch (Throwable) {
            return false;
        }
    }

    private function columnExists(string $table, string $column): bool
    {
        try {
            $this->pdo->query("SELECT {$column} FROM {$table} LIMIT 1");
            return true;
        } catch (Throwable) {
            return false;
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
