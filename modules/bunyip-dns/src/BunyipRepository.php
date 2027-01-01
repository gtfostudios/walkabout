<?php

declare(strict_types=1);

namespace WalkaboutExt\BunyipDns;

use App\Core\Crypto;
use App\Core\Database;
use App\Core\Database\DinkyConnection;
use App\Core\ExtensionLoader;
use InvalidArgumentException;
use PDO;
use RuntimeException;

/**
 * Portable multi-engine repository (DinkyDB, SQLite, MariaDB/MySQL) for Bunyip DNS
 * nodes (`bunyip_nodes`) and module settings (`bunyip_settings`).
 *
 * Security invariants:
 * - Encrypts node API passwords/tokens at rest via `App\Core\Crypto` (`v2:` AEAD envelope).
 * - Strips `api_token_enc` from all sanitized node records exposed to views or JSON responses.
 * - Owns only `bunyip_nodes` and `bunyip_settings`; reads `vpn_peers` strictly read-only.
 */
final class BunyipRepository
{
    public const string TOKEN_CRYPTO_CONTEXT = 'bunyip-dns-node-token';

    /** @var list<string> */
    public const array ALLOWED_ROLES = ['primary', 'secondary', 'standalone'];

    /** @var array<string, string> */
    public const array DEFAULT_SETTINGS = [
        'bunyip_mode' => '',
        'vpn_dns_sync_enabled' => '0',
        'vpn_dns_domain' => 'vpn.lan',
    ];

    private PDO|DinkyConnection|null $db;
    private string $tokenContext;

    public function __construct(
        PDO|DinkyConnection|null $db = null,
        string $tokenContext = self::TOKEN_CRYPTO_CONTEXT
    ) {
        $this->db = $db;
        $this->tokenContext = $tokenContext;
    }

    public function db(): PDO|DinkyConnection
    {
        return $this->db ?? Database::getInstance();
    }

    public static function utcNow(): string
    {
        return gmdate('Y-m-d H:i:s');
    }

    // -------------------------------------------------------------------------
    // Token Encryption & Sanitization
    // -------------------------------------------------------------------------

    public function encryptToken(string $plainToken): string
    {
        $trimmed = trim($plainToken);
        if ($trimmed === '') {
            return '';
        }
        return Crypto::encrypt($trimmed, $this->tokenContext);
    }

    public function decryptToken(string $encryptedToken): string
    {
        $trimmed = trim($encryptedToken);
        if ($trimmed === '') {
            return '';
        }
        $plain = Crypto::decrypt($trimmed, $this->tokenContext);
        if ($plain === null && $this->tokenContext !== 'default') {
            $plain = Crypto::decrypt($trimmed);
        }
        return $plain ?? '';
    }

    /**
     * Strip encrypted secret ciphertext before passing node rows to HTML views or JSON responses.
     *
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    public static function sanitizeNode(array $row): array
    {
        $enc = trim((string)($row['api_token_enc'] ?? ''));
        $hasToken = isset($row['has_token']) ? (bool)$row['has_token'] : ($enc !== '');
        return [
            'id' => (int)($row['id'] ?? 0),
            'name' => (string)($row['name'] ?? ''),
            'role' => (string)($row['role'] ?? 'standalone'),
            'base_url' => (string)($row['base_url'] ?? ''),
            'verify_tls' => !empty($row['verify_tls']),
            'is_enabled' => !empty($row['is_enabled']),
            'has_token' => $hasToken,
            'sort_order' => (int)($row['sort_order'] ?? 10),
            'last_seen_at' => isset($row['last_seen_at']) && $row['last_seen_at'] !== '' ? (string)$row['last_seen_at'] : null,
            'last_error' => isset($row['last_error']) && $row['last_error'] !== '' ? (string)$row['last_error'] : null,
            'created_at' => (string)($row['created_at'] ?? ''),
            'updated_at' => (string)($row['updated_at'] ?? ''),
        ];
    }

    // -------------------------------------------------------------------------
    // Nodes CRUD
    // -------------------------------------------------------------------------

    /**
     * @return list<array<string, mixed>>
     */
    public function listNodes(bool $enabledOnly = false, bool $includeEncrypted = false): array
    {
        $sql = 'SELECT id, name, role, base_url, api_token_enc, verify_tls, is_enabled,
                       sort_order, last_seen_at, last_error, created_at, updated_at
                FROM bunyip_nodes';
        if ($enabledOnly) {
            $sql .= ' WHERE is_enabled = 1';
        }
        $sql .= ' ORDER BY sort_order ASC, id ASC';

        $stmt = $this->db()->query($sql);
        $rows = $stmt ? $stmt->fetchAll(PDO::FETCH_ASSOC) : [];
        $out = [];
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            $out[] = $includeEncrypted ? $this->hydrateInternalNode($row) : self::sanitizeNode($row);
        }
        return $out;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findNodeById(int $id, bool $includeEncrypted = false): ?array
    {
        if ($id <= 0) {
            return null;
        }
        $stmt = $this->db()->prepare(
            'SELECT id, name, role, base_url, api_token_enc, verify_tls, is_enabled,
                    sort_order, last_seen_at, last_error, created_at, updated_at
             FROM bunyip_nodes WHERE id = :id LIMIT 1'
        );
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row)) {
            return null;
        }
        return $includeEncrypted ? $this->hydrateInternalNode($row) : self::sanitizeNode($row);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findNodeByBaseUrl(string $baseUrl, bool $includeEncrypted = false): ?array
    {
        $norm = BunyipApiClient::normalizeBaseUrl($baseUrl);
        $stmt = $this->db()->prepare(
            'SELECT id, name, role, base_url, api_token_enc, verify_tls, is_enabled,
                    sort_order, last_seen_at, last_error, created_at, updated_at
             FROM bunyip_nodes WHERE base_url = :url LIMIT 1'
        );
        $stmt->execute([':url' => $norm]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row)) {
            return null;
        }
        return $includeEncrypted ? $this->hydrateInternalNode($row) : self::sanitizeNode($row);
    }

    /**
     * Create or update a Bunyip DNS node record.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed> Sanitized node row
     */
    public function saveNode(array $data): array
    {
        $id = isset($data['id']) && is_numeric($data['id']) ? (int)$data['id'] : 0;
        $existing = $id > 0 ? $this->findNodeById($id, true) : null;
        if ($id > 0 && $existing === null) {
            throw new RuntimeException('Bunyip DNS node not found.', 404);
        }

        $name = trim((string)($data['name'] ?? ($existing['name'] ?? '')));
        if ($name === '' || strlen($name) > 120) {
            throw new InvalidArgumentException('Node name is required and must be 120 characters or fewer.', 422);
        }

        $role = strtolower(trim((string)($data['role'] ?? ($existing['role'] ?? 'standalone'))));
        if (!in_array($role, self::ALLOWED_ROLES, true)) {
            throw new InvalidArgumentException('Node role must be primary, secondary, or standalone.', 422);
        }

        $baseUrl = BunyipApiClient::normalizeBaseUrl((string)($data['base_url'] ?? ($existing['base_url'] ?? '')));

        // Reject duplicate base_url across different node IDs cleanly.
        $dup = $this->findNodeByBaseUrl($baseUrl, false);
        if ($dup !== null && (int)$dup['id'] !== $id) {
            throw new InvalidArgumentException('A Bunyip DNS node with that base URL already exists.', 409);
        }

        $clearToken = !empty($data['clear_token']);
        $plainToken = isset($data['api_token']) ? trim((string)$data['api_token']) : '';
        if ($clearToken) {
            $tokenEnc = '';
        } elseif ($plainToken !== '') {
            $tokenEnc = $this->encryptToken($plainToken);
        } elseif ($existing !== null) {
            $tokenEnc = (string)($existing['api_token_enc'] ?? '');
        } else {
            $tokenEnc = '';
        }

        $verifyTls = array_key_exists('verify_tls', $data)
            ? (!empty($data['verify_tls']) ? 1 : 0)
            : ($existing !== null ? (!empty($existing['verify_tls']) ? 1 : 0) : 1);

        $isEnabled = array_key_exists('is_enabled', $data)
            ? (!empty($data['is_enabled']) ? 1 : 0)
            : ($existing !== null ? (!empty($existing['is_enabled']) ? 1 : 0) : 1);

        $defaultSort = $role === 'primary' ? 10 : ($role === 'secondary' ? 20 : 15);
        $sortOrder = isset($data['sort_order']) && is_numeric($data['sort_order'])
            ? max(0, min(9999, (int)$data['sort_order']))
            : ($existing !== null ? (int)$existing['sort_order'] : $defaultSort);

        $now = self::utcNow();
        $conn = $this->db();

        if ($existing !== null) {
            $stmt = $conn->prepare(
                'UPDATE bunyip_nodes
                 SET name = :name, role = :role, base_url = :url, api_token_enc = :tok,
                     verify_tls = :tls, is_enabled = :enabled, sort_order = :sort, updated_at = :upd
                 WHERE id = :id'
            );
            $stmt->execute([
                ':name' => $name,
                ':role' => $role,
                ':url' => $baseUrl,
                ':tok' => $tokenEnc,
                ':tls' => $verifyTls,
                ':enabled' => $isEnabled,
                ':sort' => $sortOrder,
                ':upd' => $now,
                ':id' => $id,
            ]);
            return $this->findNodeById($id, false) ?? self::sanitizeNode($existing);
        }

        $stmt = $conn->prepare(
            'INSERT INTO bunyip_nodes
             (name, role, base_url, api_token_enc, verify_tls, is_enabled, sort_order, last_seen_at, last_error, created_at, updated_at)
             VALUES (:name, :role, :url, :tok, :tls, :enabled, :sort, NULL, :err, :created, :updated)'
        );
        $stmt->execute([
            ':name' => $name,
            ':role' => $role,
            ':url' => $baseUrl,
            ':tok' => $tokenEnc,
            ':tls' => $verifyTls,
            ':enabled' => $isEnabled,
            ':sort' => $sortOrder,
            ':err' => '',
            ':created' => $now,
            ':updated' => $now,
        ]);

        $newId = (int)$conn->lastInsertId();
        $saved = $newId > 0 ? $this->findNodeById($newId, false) : $this->findNodeByBaseUrl($baseUrl, false);
        if ($saved === null) {
            throw new RuntimeException('Failed to reload saved Bunyip DNS node.', 500);
        }
        return $saved;
    }

    public function deleteNode(int $id): bool
    {
        if ($id <= 0) {
            return false;
        }
        $stmt = $this->db()->prepare('DELETE FROM bunyip_nodes WHERE id = :id');
        $stmt->execute([':id' => $id]);
        return $stmt->rowCount() > 0;
    }

    public function touchNodeHealth(int $id, ?string $lastSeenAt, string $lastError): void
    {
        if ($id <= 0) {
            return;
        }
        $truncatedError = substr(trim($lastError), 0, 500);
        $now = self::utcNow();
        if ($lastSeenAt !== null) {
            $stmt = $this->db()->prepare(
                'UPDATE bunyip_nodes SET last_seen_at = :seen, last_error = :err, updated_at = :upd WHERE id = :id'
            );
            $stmt->execute([
                ':seen' => $lastSeenAt,
                ':err' => $truncatedError,
                ':upd' => $now,
                ':id' => $id,
            ]);
        } else {
            $stmt = $this->db()->prepare(
                'UPDATE bunyip_nodes SET last_error = :err, updated_at = :upd WHERE id = :id'
            );
            $stmt->execute([
                ':err' => $truncatedError,
                ':upd' => $now,
                ':id' => $id,
            ]);
        }
    }

    // -------------------------------------------------------------------------
    // Settings CRUD
    // -------------------------------------------------------------------------

    /**
     * @return array<string, string>
     */
    public function getSettings(): array
    {
        $settings = self::DEFAULT_SETTINGS;
        try {
            $stmt = $this->db()->query('SELECT setting_key, setting_value FROM bunyip_settings');
            $rows = $stmt ? $stmt->fetchAll(PDO::FETCH_ASSOC) : [];
            foreach ($rows as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $k = trim((string)($row['setting_key'] ?? ''));
                if ($k !== '') {
                    $settings[$k] = (string)($row['setting_value'] ?? '');
                }
            }
        } catch (\Throwable) {
            // Return defaults if migrations have not run yet.
        }
        return $settings;
    }

    public function getSetting(string $key, string $default = ''): string
    {
        $settings = $this->getSettings();
        return array_key_exists($key, $settings) ? $settings[$key] : $default;
    }

    public function setSetting(string $key, string $value): void
    {
        $cleanKey = trim($key);
        if ($cleanKey === '' || strlen($cleanKey) > 128) {
            throw new InvalidArgumentException('Invalid setting key.', 422);
        }
        $now = self::utcNow();
        $conn = $this->db();

        $check = $conn->prepare('SELECT 1 FROM bunyip_settings WHERE setting_key = :k LIMIT 1');
        $check->execute([':k' => $cleanKey]);
        if ($check->fetchColumn() !== false) {
            $upd = $conn->prepare(
                'UPDATE bunyip_settings SET setting_value = :v, updated_at = :u WHERE setting_key = :k'
            );
            $upd->execute([':v' => $value, ':u' => $now, ':k' => $cleanKey]);
        } else {
            $ins = $conn->prepare(
                'INSERT INTO bunyip_settings (setting_key, setting_value, updated_at) VALUES (:k, :v, :u)'
            );
            $ins->execute([':k' => $cleanKey, ':v' => $value, ':u' => $now]);
        }
    }

    /**
     * @param array<string, string> $values
     */
    public function saveSettings(array $values): void
    {
        foreach ($values as $k => $v) {
            $this->setSetting((string)$k, (string)$v);
        }
    }

    // -------------------------------------------------------------------------
    // Read-Only VPN Peer Lookup (for VPN DNS Host Sync)
    // -------------------------------------------------------------------------

    /**
     * Read active (non-paused, non-revoked) WireGuard peers from `vpn_peers` when installed.
     * Supports both VPN v0.2.0 (`peer_name`, `display_label`, `is_paused`) and v0.1.0 (`device_name`, `is_revoked`).
     *
     * @return list<array{name: string, ip: string}>
     */
    public function listActiveVpnPeers(): array
    {
        $conn = $this->db();
        // Try v0.2.0 schema first, then fall back to v0.1.0 schema.
        try {
            $stmt = $conn->query(
                'SELECT peer_name, display_label, assigned_ip, is_paused FROM vpn_peers WHERE is_paused = 0 ORDER BY id ASC'
            );
            $rows = $stmt ? $stmt->fetchAll(PDO::FETCH_ASSOC) : [];
            $out = [];
            foreach ($rows as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $name = trim((string)($row['peer_name'] ?? $row['display_label'] ?? ''));
                $ip = trim((string)($row['assigned_ip'] ?? ''));
                if ($name !== '' && $ip !== '') {
                    $out[] = ['name' => $name, 'ip' => $ip];
                }
            }
            return $out;
        } catch (\Throwable) {
            // Fall through to v0.1.0 check.
        }

        try {
            $stmt = $conn->query(
                'SELECT device_name, assigned_ip, is_revoked FROM vpn_peers WHERE is_revoked = 0 ORDER BY id ASC'
            );
            $rows = $stmt ? $stmt->fetchAll(PDO::FETCH_ASSOC) : [];
            $out = [];
            foreach ($rows as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $name = trim((string)($row['device_name'] ?? ''));
                $ip = trim((string)($row['assigned_ip'] ?? ''));
                if ($name !== '' && $ip !== '') {
                    $out[] = ['name' => $name, 'ip' => $ip];
                }
            }
            return $out;
        } catch (\Throwable) {
            return [];
        }
    }

    public function isVpnModuleAvailable(): bool
    {
        if (class_exists(ExtensionLoader::class) && ExtensionLoader::isLoaded('vpn')) {
            return true;
        }
        try {
            $stmt = $this->db()->query('SELECT 1 FROM vpn_peers LIMIT 1');
            return $stmt !== false;
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private function hydrateInternalNode(array $row): array
    {
        $sanitized = self::sanitizeNode($row);
        $sanitized['api_token_enc'] = (string)($row['api_token_enc'] ?? '');
        return $sanitized;
    }
}
