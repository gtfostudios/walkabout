<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn;

use App\Core\Crypto;
use App\Core\Database;
use App\Core\Database\DinkyConnection;
use InvalidArgumentException;
use PDO;
use RuntimeException;
use WalkaboutExt\Vpn\Driver\MultiGatewayCoordinator;

/**
 * Portable multi-engine repository (DinkyDB, SQLite, MariaDB/MySQL) for VPN gateways,
 * peers, settings, IPv4 subnet allocation, and encrypted gateway bearer tokens.
 *
 * Contract: owns only `vpn_gateways`, `vpn_peers`, and `vpn_settings`; reads Core `users`
 * and privilege tables read-only without ever mutating Core schema.
 */
final class VpnRepository
{
    /** Domain separation context for encrypted upstream provider secrets. */
    public const string UPSTREAM_SECRET_CRYPTO_CONTEXT = 'vpn-upstream-secret';

    /** @var array<string, string> */
    public const array DEFAULT_SETTINGS = [
        'default_dns' => '',
        'default_split_cidrs' => '192.168.0.0/16',
        'max_devices_per_user' => '5',
        'home_wifi_ssid' => '',
        'dns_sync_enabled' => '0',
        'ddns_enabled' => '0',
        'ddns_provider' => '',
        'ddns_hostname' => '',
        'allow_user_routing' => '1',
    ];

    /** @var list<string> */
    public const array ALLOWED_DEVICE_TYPES = [
        'android',
        'ios',
        'windows',
        'macos',
        'linux',
        'generic',
    ];

    private PDO|DinkyConnection|null $db;
    private string $tokenContext;

    public function __construct(
        PDO|DinkyConnection|null $db = null,
        string $tokenContext = MultiGatewayCoordinator::TOKEN_CRYPTO_CONTEXT
    ) {
        $this->db = $db;
        $this->tokenContext = $tokenContext;
    }

    public function db(): PDO|DinkyConnection
    {
        return $this->db ?? Database::getInstance();
    }

    /**
     * Run a callback inside a database transaction on the active connection.
     *
     * @template T
     * @param callable(PDO|DinkyConnection): T $fn
     * @return T
     */
    public function transaction(callable $fn): mixed
    {
        if ($this->db === null) {
            return Database::transaction($fn);
        }
        $conn = $this->db;
        $alreadyInTx = $conn->inTransaction();
        if (!$alreadyInTx) {
            $conn->beginTransaction();
        }
        try {
            $result = $fn($conn);
            if (!$alreadyInTx) {
                $conn->commit();
            }
            return $result;
        } catch (\Throwable $e) {
            if (!$alreadyInTx && $conn->inTransaction()) {
                $conn->rollBack();
            }
            throw $e;
        }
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
     * Strip encrypted secret ciphertext before passing gateway records to HTML views or API responses.
     *
     * @param array<string, mixed> $gateway
     * @return array<string, mixed>
     */
    public static function sanitizeGatewayForView(array $gateway): array
    {
        $hasToken = trim((string)($gateway['token_encrypted'] ?? '')) !== '';
        unset($gateway['token_encrypted']);
        $gateway['has_token'] = $hasToken;
        return $gateway;
    }

    /**
     * Encrypt upstream provider credentials/keys as JSON using `App\Core\Crypto`
     * under the dedicated `'vpn-upstream-secret'` domain context.
     *
     * @param array<string, mixed> $secrets
     */
    public function encryptUpstreamSecrets(array $secrets): string
    {
        if ($secrets === []) {
            return '';
        }
        $json = \json_encode($secrets, JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        return Crypto::encrypt($json, self::UPSTREAM_SECRET_CRYPTO_CONTEXT);
    }

    /**
     * Decrypt `credentials_encrypted` from a `vpn_upstreams` row back into an associative array.
     *
     * @return array<string, mixed>
     */
    public function decryptUpstreamSecrets(string $encrypted): array
    {
        $trimmed = trim($encrypted);
        if ($trimmed === '') {
            return [];
        }
        $plain = Crypto::decrypt($trimmed, self::UPSTREAM_SECRET_CRYPTO_CONTEXT);
        if ($plain === null) {
            $plain = Crypto::decrypt($trimmed);
        }
        if ($plain === null || trim($plain) === '') {
            return [];
        }
        try {
            $decoded = \json_decode($plain, true, 32, JSON_THROW_ON_ERROR);
            return is_array($decoded) ? $decoded : [];
        } catch (\JsonException) {
            return [];
        }
    }

    /**
     * Strip encrypted secrets (and any transient key material) before returning an upstream record to views/APIs.
     *
     * @param array<string, mixed> $upstream
     * @return array<string, mixed>
     */
    public static function sanitizeUpstream(array $upstream): array
    {
        $hasCredentials = trim((string)($upstream['credentials_encrypted'] ?? '')) !== '';
        unset(
            $upstream['credentials_encrypted'],
            $upstream['private_key'],
            $upstream['preshared_key'],
            $upstream['pia_password'],
            $upstream['pia_token'],
            $upstream['gateway_configs'],
            $upstream['gateway_wg_configs']
        );
        $upstream['has_credentials'] = $hasCredentials;
        return $upstream;
    }

    // -------------------------------------------------------------------------
    // Gateways CRUD (`vpn_gateways`)
    // -------------------------------------------------------------------------

    /**
     * @return list<array<string, mixed>>
     */
    public function listGateways(bool $onlyEnabled = false): array
    {
        $sql = 'SELECT id, slug, name, role, mode, transport_target, token_encrypted, cert_fingerprint,
                       interface_name, endpoint_host, listen_port, subnet_cidr, dns_servers,
                       split_allowed_ips, server_public_key, is_enabled, sort_order, last_seen_at,
                       created_at, updated_at
                FROM vpn_gateways';
        if ($onlyEnabled) {
            $sql .= ' WHERE is_enabled = 1';
        }
        $sql .= ' ORDER BY CASE WHEN role = \'primary\' THEN 0 ELSE 1 END, sort_order ASC, id ASC';

        $stmt = $this->db()->prepare($sql);
        $stmt->execute();
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map([self::class, 'normalizeGatewayRow'], $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findGatewayById(int $id): ?array
    {
        if ($id <= 0) {
            return null;
        }
        $stmt = $this->db()->prepare(
            'SELECT id, slug, name, role, mode, transport_target, token_encrypted, cert_fingerprint,
                    interface_name, endpoint_host, listen_port, subnet_cidr, dns_servers,
                    split_allowed_ips, server_public_key, is_enabled, sort_order, last_seen_at,
                    created_at, updated_at
             FROM vpn_gateways WHERE id = :id LIMIT 1'
        );
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::normalizeGatewayRow($row) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findGatewayBySlug(string $slug): ?array
    {
        $clean = strtolower(trim($slug));
        if ($clean === '') {
            return null;
        }
        $stmt = $this->db()->prepare(
            'SELECT id, slug, name, role, mode, transport_target, token_encrypted, cert_fingerprint,
                    interface_name, endpoint_host, listen_port, subnet_cidr, dns_servers,
                    split_allowed_ips, server_public_key, is_enabled, sort_order, last_seen_at,
                    created_at, updated_at
             FROM vpn_gateways WHERE slug = :slug LIMIT 1'
        );
        $stmt->execute([':slug' => $clean]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::normalizeGatewayRow($row) : null;
    }

    /**
     * Return the active primary gateway (falling back to first enabled gateway).
     *
     * @return array<string, mixed>|null
     */
    public function getPrimaryGateway(): ?array
    {
        $enabled = $this->listGateways(true);
        if ($enabled !== []) {
            foreach ($enabled as $gw) {
                if (($gw['role'] ?? '') === 'primary') {
                    return $gw;
                }
            }
            return $enabled[0];
        }
        $all = $this->listGateways(false);
        return $all[0] ?? null;
    }

    /**
     * Create or update a gateway record. Preserves existing encrypted bearer token when updating
     * unless a new plaintext token is provided or `clear_token` is explicitly truthy.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function saveGateway(array $data): array
    {
        $now = self::utcNow();
        $id = isset($data['id']) && is_numeric($data['id']) ? (int)$data['id'] : 0;
        $slug = strtolower(trim((string)($data['slug'] ?? '')));

        $existing = null;
        if ($id > 0) {
            $existing = $this->findGatewayById($id);
        } elseif ($slug !== '') {
            $existing = $this->findGatewayBySlug($slug);
        }

        if ($slug === '' && $existing !== null) {
            $slug = (string)$existing['slug'];
        }
        if ($slug === '' || preg_match('/^[a-z0-9][a-z0-9_-]{0,63}$/', $slug) !== 1) {
            throw new InvalidArgumentException('Gateway slug must match ^[a-z0-9][a-z0-9_-]{0,63}$.', 422);
        }

        $name = trim((string)($data['name'] ?? ($existing['name'] ?? '')));
        if ($name === '') {
            $name = ucfirst($slug);
        }
        $role = strtolower(trim((string)($data['role'] ?? ($existing['role'] ?? 'primary'))));
        if (!in_array($role, ['primary', 'secondary'], true)) {
            throw new InvalidArgumentException('Gateway role must be primary or secondary.', 422);
        }

        $mode = strtolower(trim((string)($data['mode'] ?? ($existing['mode'] ?? 'local'))));
        if (!in_array($mode, ['local', 'remote'], true)) {
            throw new InvalidArgumentException('Gateway mode must be local or remote.', 422);
        }

        $transportTarget = trim((string)($data['transport_target'] ?? ($existing['transport_target'] ?? '')));
        if ($transportTarget === '') {
            throw new InvalidArgumentException('Gateway transport_target is required.', 422);
        }

        $interfaceName = trim((string)($data['interface_name'] ?? ($existing['interface_name'] ?? 'wg0')));
        if ($interfaceName === '') {
            $interfaceName = 'wg0';
        }
        $endpointHost = trim((string)($data['endpoint_host'] ?? ($existing['endpoint_host'] ?? '')));
        $listenPort = isset($data['listen_port'])
            ? (int)$data['listen_port']
            : (int)($existing['listen_port'] ?? 51820);
        if ($listenPort < 1 || $listenPort > 65535) {
            throw new InvalidArgumentException('Gateway listen_port must be between 1 and 65535.', 422);
        }

        $subnetCidr = trim((string)($data['subnet_cidr'] ?? ($existing['subnet_cidr'] ?? '10.66.66.0/24')));
        $dnsServers = trim((string)($data['dns_servers'] ?? ($existing['dns_servers'] ?? '')));
        $splitAllowedIps = trim((string)($data['split_allowed_ips'] ?? ($existing['split_allowed_ips'] ?? '192.168.0.0/16')));
        $certFingerprint = trim((string)($data['cert_fingerprint'] ?? ($existing['cert_fingerprint'] ?? '')));
        $serverPublicKey = trim((string)($data['server_public_key'] ?? ($existing['server_public_key'] ?? '')));
        $isEnabled = array_key_exists('is_enabled', $data)
            ? (self::toBool($data['is_enabled']) ? 1 : 0)
            : (int)($existing['is_enabled'] ?? 1);
        $sortOrder = array_key_exists('sort_order', $data)
            ? (int)$data['sort_order']
            : (int)($existing['sort_order'] ?? ($role === 'primary' ? 10 : 20));

        // 1. Encrypt bearer token if newly supplied; otherwise preserve existing ciphertext.
        $tokenEncrypted = (string)($existing['token_encrypted'] ?? '');
        $plainToken = '';
        if (isset($data['bearer_token']) && is_string($data['bearer_token']) && trim($data['bearer_token']) !== '') {
            $plainToken = trim($data['bearer_token']);
        } elseif (isset($data['token']) && is_string($data['token']) && trim($data['token']) !== '') {
            $plainToken = trim($data['token']);
        }
        if (!empty($data['clear_token'])) {
            $tokenEncrypted = '';
        } elseif ($plainToken !== '') {
            $tokenEncrypted = $this->encryptToken($plainToken);
        } elseif (isset($data['token_encrypted']) && is_string($data['token_encrypted'])) {
            $tokenEncrypted = trim($data['token_encrypted']);
        }

        // 2. Enforce slug uniqueness when renaming or creating.
        $slugConflict = $this->findGatewayBySlug($slug);
        if ($slugConflict !== null && ($existing === null || (int)$slugConflict['id'] !== (int)$existing['id'])) {
            throw new RuntimeException("A gateway with slug '{$slug}' already exists.", 409);
        }

        if ($existing !== null) {
            $stmt = $this->db()->prepare(
                'UPDATE vpn_gateways
                 SET slug = :slug, name = :name, role = :role, mode = :mode,
                     transport_target = :transport, token_encrypted = :token,
                     cert_fingerprint = :fp, interface_name = :iface,
                     endpoint_host = :ep, listen_port = :port, subnet_cidr = :subnet,
                     dns_servers = :dns, split_allowed_ips = :split,
                     server_public_key = :pubkey, is_enabled = :enabled,
                     sort_order = :sort, updated_at = :updated
                 WHERE id = :id'
            );
            $stmt->execute([
                ':slug' => $slug,
                ':name' => $name,
                ':role' => $role,
                ':mode' => $mode,
                ':transport' => $transportTarget,
                ':token' => $tokenEncrypted,
                ':fp' => $certFingerprint,
                ':iface' => $interfaceName,
                ':ep' => $endpointHost,
                ':port' => $listenPort,
                ':subnet' => $subnetCidr,
                ':dns' => $dnsServers,
                ':split' => $splitAllowedIps,
                ':pubkey' => $serverPublicKey,
                ':enabled' => $isEnabled,
                ':sort' => $sortOrder,
                ':updated' => $now,
                ':id' => (int)$existing['id'],
            ]);
            return $this->findGatewayById((int)$existing['id']) ?? $existing;
        }

        $stmt = $this->db()->prepare(
            'INSERT INTO vpn_gateways
             (slug, name, role, mode, transport_target, token_encrypted, cert_fingerprint,
              interface_name, endpoint_host, listen_port, subnet_cidr, dns_servers,
              split_allowed_ips, server_public_key, is_enabled, sort_order, last_seen_at,
              created_at, updated_at)
             VALUES
             (:slug, :name, :role, :mode, :transport, :token, :fp,
              :iface, :ep, :port, :subnet, :dns,
              :split, :pubkey, :enabled, :sort, :seen,
              :created, :updated)'
        );
        $stmt->execute([
            ':slug' => $slug,
            ':name' => $name,
            ':role' => $role,
            ':mode' => $mode,
            ':transport' => $transportTarget,
            ':token' => $tokenEncrypted,
            ':fp' => $certFingerprint,
            ':iface' => $interfaceName,
            ':ep' => $endpointHost,
            ':port' => $listenPort,
            ':subnet' => $subnetCidr,
            ':dns' => $dnsServers,
            ':split' => $splitAllowedIps,
            ':pubkey' => $serverPublicKey,
            ':enabled' => $isEnabled,
            ':sort' => $sortOrder,
            ':seen' => null,
            ':created' => $now,
            ':updated' => $now,
        ]);

        $newId = (int)$this->db()->lastInsertId();
        $saved = $newId > 0 ? $this->findGatewayById($newId) : $this->findGatewayBySlug($slug);
        if ($saved === null) {
            throw new RuntimeException('Failed to reload saved gateway record.', 500);
        }
        return $saved;
    }

    /**
     * Non-destructively update runtime metadata discovered from live daemon status or adoption.
     *
     * @param array{server_public_key?: string, listen_port?: int, subnet_cidr?: string, last_seen_at?: string} $meta
     */
    public function updateGatewayRuntimeMeta(int $id, array $meta): void
    {
        $existing = $this->findGatewayById($id);
        if ($existing === null) {
            return;
        }
        $now = self::utcNow();
        $pubkey = trim((string)($meta['server_public_key'] ?? ''));
        $port = isset($meta['listen_port']) && (int)$meta['listen_port'] >= 1 && (int)$meta['listen_port'] <= 65535
            ? (int)$meta['listen_port']
            : (int)$existing['listen_port'];
        $subnet = trim((string)($meta['subnet_cidr'] ?? ''));
        $lastSeen = trim((string)($meta['last_seen_at'] ?? $now));

        $stmt = $this->db()->prepare(
            'UPDATE vpn_gateways
             SET server_public_key = :pubkey,
                 listen_port = :port,
                 subnet_cidr = :subnet,
                 last_seen_at = :seen,
                 updated_at = :updated
             WHERE id = :id'
        );
        $stmt->execute([
            ':pubkey' => $pubkey !== '' ? $pubkey : (string)$existing['server_public_key'],
            ':port' => $port,
            ':subnet' => $subnet !== '' ? $subnet : (string)$existing['subnet_cidr'],
            ':seen' => $lastSeen !== '' ? $lastSeen : $now,
            ':updated' => $now,
            ':id' => $id,
        ]);
    }

    public function deleteGateway(int $id): bool
    {
        if ($id <= 0) {
            return false;
        }
        $stmt = $this->db()->prepare('DELETE FROM vpn_gateways WHERE id = :id');
        $stmt->execute([':id' => $id]);
        return $stmt->rowCount() > 0;
    }

    // -------------------------------------------------------------------------
    // Peers CRUD (`vpn_peers`)
    // -------------------------------------------------------------------------

    /**
     * @return list<array<string, mixed>>
     */
    public function listAllPeers(): array
    {
        $sql = 'SELECT p.id, p.user_id, p.peer_name, p.display_label, p.device_type,
                       p.public_key, p.has_preshared_key, p.assigned_ip, p.tunnel_mode,
                       p.exclude_android_auto, p.is_paused, p.notes, p.created_at, p.updated_at,
                       u.username AS owner_username,
                       u.display_name AS owner_display_name,
                       u.email AS owner_email
                FROM vpn_peers p
                LEFT JOIN users u ON u.id = p.user_id
                ORDER BY p.id ASC';
        $stmt = $this->db()->prepare($sql);
        $stmt->execute();
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map([self::class, 'normalizePeerRow'], $rows);
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function listPeersByUser(int $userId): array
    {
        if ($userId <= 0) {
            return [];
        }
        $stmt = $this->db()->prepare(
            'SELECT id, user_id, peer_name, display_label, device_type,
                    public_key, has_preshared_key, assigned_ip, tunnel_mode,
                    exclude_android_auto, is_paused, notes, created_at, updated_at
             FROM vpn_peers
             WHERE user_id = :uid
             ORDER BY id ASC'
        );
        $stmt->execute([':uid' => $userId]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map([self::class, 'normalizePeerRow'], $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findPeerById(int $id): ?array
    {
        if ($id <= 0) {
            return null;
        }
        $stmt = $this->db()->prepare(
            'SELECT p.id, p.user_id, p.peer_name, p.display_label, p.device_type,
                    p.public_key, p.has_preshared_key, p.assigned_ip, p.tunnel_mode,
                    p.exclude_android_auto, p.is_paused, p.notes, p.created_at, p.updated_at,
                    u.username AS owner_username,
                    u.display_name AS owner_display_name,
                    u.email AS owner_email
             FROM vpn_peers p
             LEFT JOIN users u ON u.id = p.user_id
             WHERE p.id = :id LIMIT 1'
        );
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::normalizePeerRow($row) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findPeerByPublicKey(string $publicKey): ?array
    {
        $key = trim($publicKey);
        if ($key === '') {
            return null;
        }
        $stmt = $this->db()->prepare(
            'SELECT id, user_id, peer_name, display_label, device_type,
                    public_key, has_preshared_key, assigned_ip, tunnel_mode,
                    exclude_android_auto, is_paused, notes, created_at, updated_at
             FROM vpn_peers WHERE public_key = :pk LIMIT 1'
        );
        $stmt->execute([':pk' => $key]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::normalizePeerRow($row) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findPeerByName(string $peerName): ?array
    {
        $name = trim($peerName);
        if ($name === '') {
            return null;
        }
        $stmt = $this->db()->prepare(
            'SELECT id, user_id, peer_name, display_label, device_type,
                    public_key, has_preshared_key, assigned_ip, tunnel_mode,
                    exclude_android_auto, is_paused, notes, created_at, updated_at
             FROM vpn_peers WHERE peer_name = :name LIMIT 1'
        );
        $stmt->execute([':name' => $name]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::normalizePeerRow($row) : null;
    }

    public function countPeersByUser(int $userId): int
    {
        if ($userId <= 0) {
            return 0;
        }
        $stmt = $this->db()->prepare('SELECT COUNT(*) FROM vpn_peers WHERE user_id = :uid');
        $stmt->execute([':uid' => $userId]);
        return (int)$stmt->fetchColumn();
    }

    /**
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function createPeer(array $data): array
    {
        $now = self::utcNow();
        $userId = isset($data['user_id']) && is_numeric($data['user_id']) && (int)$data['user_id'] > 0
            ? (int)$data['user_id']
            : null;
        $peerName = trim((string)($data['peer_name'] ?? ''));
        $displayLabel = trim((string)($data['display_label'] ?? $peerName));
        $deviceType = strtolower(trim((string)($data['device_type'] ?? 'generic')));
        if (!in_array($deviceType, self::ALLOWED_DEVICE_TYPES, true)) {
            $deviceType = 'generic';
        }
        $publicKey = trim((string)($data['public_key'] ?? ''));
        $hasPsk = array_key_exists('has_preshared_key', $data)
            ? (self::toBool($data['has_preshared_key']) ? 1 : 0)
            : 1;
        $assignedIp = self::stripCidrMask(trim((string)($data['assigned_ip'] ?? '')));
        $tunnelMode = strtolower(trim((string)($data['tunnel_mode'] ?? 'split')));
        if (!in_array($tunnelMode, ['split', 'full'], true)) {
            $tunnelMode = 'split';
        }
        $excludeAndroidAuto = array_key_exists('exclude_android_auto', $data)
            ? (self::toBool($data['exclude_android_auto']) ? 1 : 0)
            : 1;
        $isPaused = array_key_exists('is_paused', $data)
            ? (self::toBool($data['is_paused']) ? 1 : 0)
            : 0;
        $notes = trim((string)($data['notes'] ?? ''));
        $createdAt = trim((string)($data['created_at'] ?? $now));
        if ($createdAt === '') {
            $createdAt = $now;
        }

        $stmt = $this->db()->prepare(
            'INSERT INTO vpn_peers
             (user_id, peer_name, display_label, device_type, public_key, has_preshared_key,
              assigned_ip, tunnel_mode, exclude_android_auto, is_paused, notes, created_at, updated_at)
             VALUES
             (:uid, :pname, :label, :dtype, :pk, :psk,
              :ip, :mode, :aa, :paused, :notes, :created, :updated)'
        );
        $stmt->execute([
            ':uid' => $userId,
            ':pname' => $peerName,
            ':label' => $displayLabel,
            ':dtype' => $deviceType,
            ':pk' => $publicKey,
            ':psk' => $hasPsk,
            ':ip' => $assignedIp,
            ':mode' => $tunnelMode,
            ':aa' => $excludeAndroidAuto,
            ':paused' => $isPaused,
            ':notes' => $notes,
            ':created' => $createdAt,
            ':updated' => $now,
        ]);

        $id = (int)$this->db()->lastInsertId();
        $saved = $id > 0 ? $this->findPeerById($id) : $this->findPeerByPublicKey($publicKey);
        if ($saved === null) {
            throw new RuntimeException('Failed to reload created VPN peer.', 500);
        }
        return $saved;
    }

    /**
     * @param array<string, mixed> $fields
     * @return array<string, mixed>|null
     */
    public function updatePeer(int $id, array $fields): ?array
    {
        $existing = $this->findPeerById($id);
        if ($existing === null) {
            return null;
        }

        $allowed = [
            'user_id',
            'peer_name',
            'display_label',
            'device_type',
            'public_key',
            'has_preshared_key',
            'assigned_ip',
            'tunnel_mode',
            'exclude_android_auto',
            'is_paused',
            'notes',
        ];
        $sets = [];
        $params = [':id' => $id];
        foreach ($allowed as $col) {
            if (!array_key_exists($col, $fields)) {
                continue;
            }
            $val = $fields[$col];
            if ($col === 'user_id') {
                $val = ($val !== null && is_numeric($val) && (int)$val > 0) ? (int)$val : null;
            } elseif ($col === 'assigned_ip') {
                $val = self::stripCidrMask(trim((string)$val));
            } elseif (in_array($col, ['has_preshared_key', 'exclude_android_auto', 'is_paused'], true)) {
                $val = self::toBool($val) ? 1 : 0;
            } else {
                $val = trim((string)$val);
            }
            $sets[] = $col . ' = :' . $col;
            $params[':' . $col] = $val;
        }
        if ($sets === []) {
            return $existing;
        }
        $sets[] = 'updated_at = :updated_at';
        $params[':updated_at'] = self::utcNow();

        $sql = 'UPDATE vpn_peers SET ' . implode(', ', $sets) . ' WHERE id = :id';
        $stmt = $this->db()->prepare($sql);
        $stmt->execute($params);

        return $this->findPeerById($id);
    }

    public function deletePeer(int $id): bool
    {
        if ($id <= 0) {
            return false;
        }
        $stmt = $this->db()->prepare('DELETE FROM vpn_peers WHERE id = :id');
        $stmt->execute([':id' => $id]);
        return $stmt->rowCount() > 0;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function assignPeerOwner(int $peerId, ?int $userId): ?array
    {
        return $this->updatePeer($peerId, ['user_id' => $userId]);
    }

    // -------------------------------------------------------------------------
    // Atomic IPv4 Allocation & Collision-Safe Peer Slugger
    // -------------------------------------------------------------------------

    /**
     * Allocate the lowest unused IPv4 host address (starting at .2 through broadcast - 1)
     * inside `$subnetCidr`. Always call inside a transaction to avoid concurrent collisions.
     */
    public function allocateNextIp(string $subnetCidr): string
    {
        $parts = explode('/', trim($subnetCidr), 2);
        if (count($parts) !== 2 || !ctype_digit($parts[1])) {
            throw new InvalidArgumentException("Invalid IPv4 subnet CIDR: {$subnetCidr}", 422);
        }
        $prefix = (int)$parts[1];
        $baseLong = ip2long($parts[0]);
        if ($baseLong === false || $prefix < 16 || $prefix > 30) {
            throw new InvalidArgumentException("Unsupported IPv4 subnet CIDR (expected /16../30): {$subnetCidr}", 422);
        }

        $mask = $prefix === 0 ? 0 : (~((1 << (32 - $prefix)) - 1)) & 0xFFFFFFFF;
        $network = ($baseLong & $mask) & 0xFFFFFFFF;
        $broadcast = ($network | (~$mask & 0xFFFFFFFF)) & 0xFFFFFFFF;

        // Collect all currently assigned IPs (normalizing any stored /32 suffix).
        $stmt = $this->db()->prepare('SELECT assigned_ip FROM vpn_peers');
        $stmt->execute();
        $used = [];
        while (($raw = $stmt->fetchColumn()) !== false) {
            $clean = self::stripCidrMask(trim((string)$raw));
            if ($clean !== '') {
                $used[$clean] = true;
            }
        }

        // Reserve network (.0), gateway (.1), and broadcast; scan host offsets >= 2.
        $firstHost = $network + 2;
        $lastHost = $broadcast - 1;
        for ($ipLong = $firstHost; $ipLong <= $lastHost; $ipLong++) {
            $candidate = long2ip($ipLong);
            if ($candidate !== false && !isset($used[$candidate])) {
                return $candidate;
            }
        }

        throw new RuntimeException("VPN subnet {$subnetCidr} has no available IP addresses.", 409);
    }

    /**
     * Generate a collision-safe lowercase `<username>-<device>` peer identifier.
     */
    public function generateUniquePeerName(?string $username, string $displayLabel): string
    {
        $userSlug = self::slugify((string)$username, 32);
        $deviceSlug = self::slugify($displayLabel, 64);
        if ($deviceSlug === '') {
            $deviceSlug = 'device';
        }
        $base = $userSlug !== '' ? ($userSlug . '-' . $deviceSlug) : ('peer-' . $deviceSlug);
        $base = substr($base, 0, 100);

        $candidate = $base;
        $suffix = 2;
        while ($this->findPeerByName($candidate) !== null) {
            $tag = '-' . $suffix;
            $candidate = substr($base, 0, 100 - strlen($tag)) . $tag;
            $suffix++;
            if ($suffix > 9999) {
                throw new RuntimeException('Unable to allocate a unique peer name.', 500);
            }
        }
        return $candidate;
    }

    // -------------------------------------------------------------------------
    // Settings (`vpn_settings`)
    // -------------------------------------------------------------------------

    /**
     * @return array<string, string>
     */
    public function getSettings(): array
    {
        $settings = self::DEFAULT_SETTINGS;
        $stmt = $this->db()->prepare('SELECT setting_key, setting_value FROM vpn_settings');
        $stmt->execute();
        while ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
            if (!is_array($row)) {
                continue;
            }
            $k = (string)($row['setting_key'] ?? '');
            if ($k !== '') {
                $settings[$k] = (string)($row['setting_value'] ?? '');
            }
        }
        return $settings;
    }

    public function getSetting(string $key, string $default = ''): string
    {
        $stmt = $this->db()->prepare(
            'SELECT setting_value FROM vpn_settings WHERE setting_key = :k LIMIT 1'
        );
        $stmt->execute([':k' => $key]);
        $val = $stmt->fetchColumn();
        if ($val === false || $val === null) {
            return self::DEFAULT_SETTINGS[$key] ?? $default;
        }
        return (string)$val;
    }

    /**
     * Upsert allowlisted settings keys portably across DinkyDB, SQLite, and MySQL.
     *
     * @param array<string, mixed> $values
     * @return array<string, string>
     */
    public function saveSettings(array $values): array
    {
        $now = self::utcNow();
        $this->transaction(function (PDO|DinkyConnection $conn) use ($values, $now): void {
            foreach (self::DEFAULT_SETTINGS as $key => $_default) {
                if (!array_key_exists($key, $values)) {
                    continue;
                }
                $raw = $values[$key];
                if ($key === 'max_devices_per_user') {
                    $num = max(1, min(100, (int)$raw));
                    $clean = (string)$num;
                } elseif (in_array($key, ['dns_sync_enabled', 'ddns_enabled', 'allow_user_routing'], true)) {
                    $clean = self::toBool($raw) ? '1' : '0';
                } else {
                    $clean = trim((string)$raw);
                }

                $check = $conn->prepare('SELECT 1 FROM vpn_settings WHERE setting_key = :k LIMIT 1');
                $check->execute([':k' => $key]);
                if ($check->fetchColumn() !== false) {
                    $upd = $conn->prepare(
                        'UPDATE vpn_settings SET setting_value = :v, updated_at = :u WHERE setting_key = :k'
                    );
                    $upd->execute([':v' => $clean, ':u' => $now, ':k' => $key]);
                } else {
                    $ins = $conn->prepare(
                        'INSERT INTO vpn_settings (setting_key, setting_value, updated_at) VALUES (:k, :v, :u)'
                    );
                    $ins->execute([':k' => $key, ':v' => $clean, ':u' => $now]);
                }
            }
        });

        return $this->getSettings();
    }

    /**
     * Persist an individual setting or cache entry (e.g., `pia_regions_cache`) in `vpn_settings`.
     */
    public function setSetting(string $key, string $value): void
    {
        $cleanKey = trim($key);
        if ($cleanKey === '' || strlen($cleanKey) > 120) {
            throw new InvalidArgumentException('Invalid vpn_settings key.', 422);
        }
        $now = self::utcNow();
        $conn = $this->db();
        $check = $conn->prepare('SELECT 1 FROM vpn_settings WHERE setting_key = :k LIMIT 1');
        $check->execute([':k' => $cleanKey]);
        if ($check->fetchColumn() !== false) {
            $upd = $conn->prepare(
                'UPDATE vpn_settings SET setting_value = :v, updated_at = :u WHERE setting_key = :k'
            );
            $upd->execute([':v' => $value, ':u' => $now, ':k' => $cleanKey]);
        } else {
            $ins = $conn->prepare(
                'INSERT INTO vpn_settings (setting_key, setting_value, updated_at) VALUES (:k, :v, :u)'
            );
            $ins->execute([':k' => $cleanKey, ':v' => $value, ':u' => $now]);
        }
    }

    // -------------------------------------------------------------------------
    // Upstreams CRUD (`vpn_upstreams`)
    // -------------------------------------------------------------------------

    /**
     * @return list<array<string, mixed>>
     */
    public function listUpstreams(bool $onlyEnabled = false): array
    {
        $sql = 'SELECT id, slug, name, provider, protocol, region_id, region_name,
                       interface_name, table_id, endpoint, address_cidr, peer_public_key,
                       dns_servers, mtu, credentials_encrypted, gateway_mode, gateway_slug,
                       kill_switch, is_enabled, last_connected_at, last_error, created_at, updated_at
                FROM vpn_upstreams';
        if ($onlyEnabled) {
            $sql .= ' WHERE is_enabled = 1';
        }
        $sql .= ' ORDER BY id ASC';

        $stmt = $this->db()->prepare($sql);
        $stmt->execute();
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map([self::class, 'normalizeUpstreamRow'], $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findUpstreamById(int $id): ?array
    {
        if ($id <= 0) {
            return null;
        }
        $stmt = $this->db()->prepare(
            'SELECT id, slug, name, provider, protocol, region_id, region_name,
                    interface_name, table_id, endpoint, address_cidr, peer_public_key,
                    dns_servers, mtu, credentials_encrypted, gateway_mode, gateway_slug,
                    kill_switch, is_enabled, last_connected_at, last_error, created_at, updated_at
             FROM vpn_upstreams WHERE id = :id LIMIT 1'
        );
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::normalizeUpstreamRow($row) : null;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findUpstreamBySlug(string $slug): ?array
    {
        $clean = strtolower(trim($slug));
        if ($clean === '') {
            return null;
        }
        $stmt = $this->db()->prepare(
            'SELECT id, slug, name, provider, protocol, region_id, region_name,
                    interface_name, table_id, endpoint, address_cidr, peer_public_key,
                    dns_servers, mtu, credentials_encrypted, gateway_mode, gateway_slug,
                    kill_switch, is_enabled, last_connected_at, last_error, created_at, updated_at
             FROM vpn_upstreams WHERE slug = :slug LIMIT 1'
        );
        $stmt->execute([':slug' => $clean]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::normalizeUpstreamRow($row) : null;
    }

    /**
     * Allocate the lowest unused Linux policy-routing table ID in `201..250`.
     */
    public function allocateTableId(): int
    {
        $stmt = $this->db()->prepare('SELECT table_id FROM vpn_upstreams');
        $stmt->execute();
        $used = [];
        while (($val = $stmt->fetchColumn()) !== false) {
            $tid = (int)$val;
            if ($tid >= 200 && $tid <= 250) {
                $used[$tid] = true;
            }
        }

        for ($candidate = 201; $candidate <= 250; $candidate++) {
            if (!isset($used[$candidate])) {
                return $candidate;
            }
        }

        throw new RuntimeException('All upstream routing table IDs (201..250) are currently allocated.', 409);
    }

    /**
     * Create or update a `vpn_upstreams` row, preserving existing encrypted secrets when omitted on update.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function upsertUpstream(array $data): array
    {
        $now = self::utcNow();
        $id = isset($data['id']) && is_numeric($data['id']) ? (int)$data['id'] : 0;
        $rawSlug = strtolower(trim((string)($data['slug'] ?? '')));

        $existing = null;
        if ($id > 0) {
            $existing = $this->findUpstreamById($id);
        } elseif ($rawSlug !== '') {
            $existing = $this->findUpstreamBySlug($rawSlug);
        }

        $name = trim((string)($data['name'] ?? ($existing['name'] ?? '')));
        if ($name === '') {
            $name = $rawSlug !== '' ? ucfirst($rawSlug) : 'Upstream VPN';
        }
        $name = substr($name, 0, 160);

        $slug = $rawSlug !== '' ? $rawSlug : (string)($existing['slug'] ?? '');
        if ($slug === '') {
            $slug = $this->generateUniqueUpstreamSlug($name);
        }
        if (preg_match('/^[a-z0-9][a-z0-9_-]{0,47}$/', $slug) !== 1) {
            throw new InvalidArgumentException('Upstream slug must match ^[a-z0-9][a-z0-9_-]{0,47}$.', 422);
        }

        $slugConflict = $this->findUpstreamBySlug($slug);
        if ($slugConflict !== null && ($existing === null || (int)$slugConflict['id'] !== (int)$existing['id'])) {
            throw new RuntimeException("An upstream provider with slug '{$slug}' already exists.", 409);
        }

        $provider = strtolower(trim((string)($data['provider'] ?? ($existing['provider'] ?? 'custom'))));
        $protocol = strtolower(trim((string)($data['protocol'] ?? ($existing['protocol'] ?? 'wireguard'))));
        if ($protocol === '') {
            $protocol = 'wireguard';
        }

        $regionId = trim((string)($data['region_id'] ?? ($existing['region_id'] ?? '')));
        $regionName = trim((string)($data['region_name'] ?? ($existing['region_name'] ?? '')));

        $tableId = isset($data['table_id']) && is_numeric($data['table_id']) && (int)$data['table_id'] > 0
            ? (int)$data['table_id']
            : ($existing !== null ? (int)$existing['table_id'] : $this->allocateTableId());
        if ($tableId < 200 || $tableId > 250) {
            throw new InvalidArgumentException('Upstream table_id must be between 200 and 250.', 422);
        }

        $interfaceName = trim((string)($data['interface_name'] ?? ($existing['interface_name'] ?? '')));
        if ($interfaceName === '') {
            $interfaceName = 'wgu' . $tableId;
        }
        if (!WireGuardKeygen::isValidInterfaceName($interfaceName)) {
            throw new InvalidArgumentException("Invalid upstream interface name '{$interfaceName}'.", 422);
        }

        $endpoint = trim((string)($data['endpoint'] ?? ($existing['endpoint'] ?? '')));
        $addressCidr = trim((string)($data['address_cidr'] ?? ($existing['address_cidr'] ?? '')));
        $peerPublicKey = trim((string)($data['peer_public_key'] ?? ($existing['peer_public_key'] ?? '')));

        $rawDns = $data['dns_servers'] ?? ($existing['dns_servers'] ?? '');
        $dnsServers = is_array($rawDns)
            ? implode(', ', array_values(array_filter(array_map('trim', array_map('strval', $rawDns)))))
            : trim((string)$rawDns);

        $mtu = isset($data['mtu']) && is_numeric($data['mtu']) && (int)$data['mtu'] > 0
            ? (int)$data['mtu']
            : (int)($existing['mtu'] ?? 1420);
        if ($mtu < 576 || $mtu > 9000) {
            throw new InvalidArgumentException('Upstream MTU must be between 576 and 9000.', 422);
        }

        $credentialsEncrypted = (string)($existing['credentials_encrypted'] ?? '');
        if (isset($data['secrets']) && is_array($data['secrets'])) {
            $credentialsEncrypted = $this->encryptUpstreamSecrets($data['secrets']);
        } elseif (isset($data['credentials_encrypted']) && is_string($data['credentials_encrypted'])) {
            $credentialsEncrypted = trim($data['credentials_encrypted']);
        }

        $gatewayMode = strtolower(trim((string)($data['gateway_mode'] ?? ($existing['gateway_mode'] ?? 'primary_only'))));
        if (!in_array($gatewayMode, ['primary_only', 'per_gateway', 'gateway'], true)) {
            $gatewayMode = 'primary_only';
        }
        $gatewaySlug = strtolower(trim((string)($data['gateway_slug'] ?? ($existing['gateway_slug'] ?? ''))));
        if ($gatewayMode !== 'gateway') {
            $gatewaySlug = '';
        }

        $killSwitch = array_key_exists('kill_switch', $data)
            ? (self::toBool($data['kill_switch']) ? 1 : 0)
            : (int)($existing['kill_switch'] ?? 1);
        $isEnabled = array_key_exists('is_enabled', $data)
            ? (self::toBool($data['is_enabled']) ? 1 : 0)
            : (int)($existing['is_enabled'] ?? 1);
        $lastConnectedAt = array_key_exists('last_connected_at', $data)
            ? ($data['last_connected_at'] !== null && trim((string)$data['last_connected_at']) !== ''
                ? trim((string)$data['last_connected_at'])
                : null)
            : ($existing['last_connected_at'] ?? null);
        $lastError = array_key_exists('last_error', $data)
            ? substr(trim((string)$data['last_error']), 0, 1000)
            : (string)($existing['last_error'] ?? '');

        if ($existing !== null) {
            $stmt = $this->db()->prepare(
                'UPDATE vpn_upstreams
                 SET slug = :slug, name = :name, provider = :provider, protocol = :protocol,
                     region_id = :rid, region_name = :rname, interface_name = :iface,
                     table_id = :tid, endpoint = :ep, address_cidr = :cidr,
                     peer_public_key = :pk, dns_servers = :dns, mtu = :mtu,
                     credentials_encrypted = :creds, gateway_mode = :gmode, gateway_slug = :gslug,
                     kill_switch = :ks, is_enabled = :enabled,
                     last_connected_at = :lca, last_error = :lerr, updated_at = :updated
                 WHERE id = :id'
            );
            $stmt->execute([
                ':slug' => $slug,
                ':name' => $name,
                ':provider' => $provider,
                ':protocol' => $protocol,
                ':rid' => $regionId,
                ':rname' => $regionName,
                ':iface' => $interfaceName,
                ':tid' => $tableId,
                ':ep' => $endpoint,
                ':cidr' => $addressCidr,
                ':pk' => $peerPublicKey,
                ':dns' => $dnsServers,
                ':mtu' => $mtu,
                ':creds' => $credentialsEncrypted,
                ':gmode' => $gatewayMode,
                ':gslug' => $gatewaySlug,
                ':ks' => $killSwitch,
                ':enabled' => $isEnabled,
                ':lca' => $lastConnectedAt,
                ':lerr' => $lastError,
                ':updated' => $now,
                ':id' => (int)$existing['id'],
            ]);
            return $this->findUpstreamById((int)$existing['id']) ?? $existing;
        }

        $stmt = $this->db()->prepare(
            'INSERT INTO vpn_upstreams
             (slug, name, provider, protocol, region_id, region_name, interface_name,
              table_id, endpoint, address_cidr, peer_public_key, dns_servers, mtu,
              credentials_encrypted, gateway_mode, gateway_slug, kill_switch, is_enabled,
              last_connected_at, last_error, created_at, updated_at)
             VALUES
             (:slug, :name, :provider, :protocol, :rid, :rname, :iface,
              :tid, :ep, :cidr, :pk, :dns, :mtu,
              :creds, :gmode, :gslug, :ks, :enabled,
              :lca, :lerr, :created, :updated)'
        );
        $stmt->execute([
            ':slug' => $slug,
            ':name' => $name,
            ':provider' => $provider,
            ':protocol' => $protocol,
            ':rid' => $regionId,
            ':rname' => $regionName,
            ':iface' => $interfaceName,
            ':tid' => $tableId,
            ':ep' => $endpoint,
            ':cidr' => $addressCidr,
            ':pk' => $peerPublicKey,
            ':dns' => $dnsServers,
            ':mtu' => $mtu,
            ':creds' => $credentialsEncrypted,
            ':gmode' => $gatewayMode,
            ':gslug' => $gatewaySlug,
            ':ks' => $killSwitch,
            ':enabled' => $isEnabled,
            ':lca' => $lastConnectedAt,
            ':lerr' => $lastError,
            ':created' => $now,
            ':updated' => $now,
        ]);

        $newId = (int)$this->db()->lastInsertId();
        $saved = $newId > 0 ? $this->findUpstreamById($newId) : $this->findUpstreamBySlug($slug);
        if ($saved === null) {
            throw new RuntimeException('Failed to reload saved upstream record.', 500);
        }
        return $saved;
    }

    public function deleteUpstream(int $id): bool
    {
        if ($id <= 0) {
            return false;
        }
        $stmt = $this->db()->prepare('DELETE FROM vpn_upstreams WHERE id = :id');
        $stmt->execute([':id' => $id]);
        return $stmt->rowCount() > 0;
    }

    public function updateUpstreamStatus(int $id, ?string $lastConnectedAt, string $lastError = ''): void
    {
        if ($id <= 0) {
            return;
        }
        $stmt = $this->db()->prepare(
            'UPDATE vpn_upstreams
             SET last_connected_at = :lca, last_error = :lerr, updated_at = :updated
             WHERE id = :id'
        );
        $stmt->execute([
            ':lca' => $lastConnectedAt,
            ':lerr' => substr(trim($lastError), 0, 1000),
            ':updated' => self::utcNow(),
            ':id' => $id,
        ]);
    }

    // -------------------------------------------------------------------------
    // Routing Rules CRUD (`vpn_routing_rules`)
    // -------------------------------------------------------------------------

    /**
     * List routing rules enriched with upstream metadata (and owner username when present).
     *
     * Filter semantics:
     * - `$userId === null && $includeGlobal === true`: all rules (global + every user).
     * - `$userId === null && $includeGlobal === false`: personal rules only (`user_id IS NOT NULL`).
     * - `$userId > 0 && $includeGlobal === true`: global rules plus rules owned by `$userId`.
     * - `$userId > 0 && $includeGlobal === false`: only rules owned by `$userId`.
     *
     * @return list<array<string, mixed>>
     */
    public function listRoutingRules(
        ?int $userId = null,
        bool $includeGlobal = true,
        bool $onlyEnabled = false
    ): array {
        $sql = 'SELECT r.id, r.upstream_id, r.user_id, r.name, r.preset_slug,
                       r.domains, r.cidrs, r.peer_ids, r.is_enabled, r.created_at, r.updated_at,
                       u.name AS upstream_name, u.slug AS upstream_slug,
                       u.provider AS upstream_provider, u.is_enabled AS upstream_enabled,
                       usr.username AS owner_username, usr.display_name AS owner_display_name
                FROM vpn_routing_rules r
                LEFT JOIN vpn_upstreams u ON u.id = r.upstream_id
                LEFT JOIN users usr ON usr.id = r.user_id';

        $where = [];
        $params = [];

        if ($userId !== null && $userId > 0) {
            if ($includeGlobal) {
                $where[] = '(r.user_id IS NULL OR r.user_id = :uid)';
            } else {
                $where[] = 'r.user_id = :uid';
            }
            $params[':uid'] = $userId;
        } elseif (!$includeGlobal) {
            $where[] = 'r.user_id IS NOT NULL';
        }

        if ($onlyEnabled) {
            $where[] = 'r.is_enabled = 1';
        }

        if ($where !== []) {
            $sql .= ' WHERE ' . implode(' AND ', $where);
        }
        $sql .= ' ORDER BY CASE WHEN r.user_id IS NULL THEN 0 ELSE 1 END, r.id ASC';

        $stmt = $this->db()->prepare($sql);
        $stmt->execute($params);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return array_map([self::class, 'normalizeRoutingRuleRow'], $rows);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findRoutingRuleById(int $id): ?array
    {
        if ($id <= 0) {
            return null;
        }
        $stmt = $this->db()->prepare(
            'SELECT r.id, r.upstream_id, r.user_id, r.name, r.preset_slug,
                    r.domains, r.cidrs, r.peer_ids, r.is_enabled, r.created_at, r.updated_at,
                    u.name AS upstream_name, u.slug AS upstream_slug,
                    u.provider AS upstream_provider, u.is_enabled AS upstream_enabled,
                    usr.username AS owner_username, usr.display_name AS owner_display_name
             FROM vpn_routing_rules r
             LEFT JOIN vpn_upstreams u ON u.id = r.upstream_id
             LEFT JOIN users usr ON usr.id = r.user_id
             WHERE r.id = :id LIMIT 1'
        );
        $stmt->execute([':id' => $id]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::normalizeRoutingRuleRow($row) : null;
    }

    /**
     * Create or update a routing rule row.
     *
     * @param array<string, mixed> $data
     * @return array<string, mixed>
     */
    public function saveRoutingRule(array $data): array
    {
        $now = self::utcNow();
        $id = isset($data['id']) && is_numeric($data['id']) ? (int)$data['id'] : 0;
        $existing = $id > 0 ? $this->findRoutingRuleById($id) : null;

        $upstreamId = isset($data['upstream_id']) && is_numeric($data['upstream_id'])
            ? (int)$data['upstream_id']
            : (int)($existing['upstream_id'] ?? 0);
        if ($upstreamId <= 0) {
            throw new InvalidArgumentException('A valid upstream_id is required for a routing rule.', 422);
        }

        if (array_key_exists('user_id', $data)) {
            $rawUid = $data['user_id'];
            $userId = ($rawUid !== null && $rawUid !== '' && is_numeric($rawUid) && (int)$rawUid > 0)
                ? (int)$rawUid
                : null;
        } else {
            $userId = $existing['user_id'] ?? null;
        }

        $name = trim((string)($data['name'] ?? ($existing['name'] ?? '')));
        if ($name === '') {
            throw new InvalidArgumentException('Routing rule name is required.', 422);
        }
        $name = substr($name, 0, 160);

        $presetSlug = trim((string)($data['preset_slug'] ?? ($existing['preset_slug'] ?? '')));

        $domainsList = array_key_exists('domains', $data)
            ? (is_array($data['domains']) ? array_values(array_map('strval', $data['domains'])) : self::decodeRuleList((string)$data['domains']))
            : (is_array($existing['domains'] ?? null) ? $existing['domains'] : []);
        $cidrsList = array_key_exists('cidrs', $data)
            ? (is_array($data['cidrs']) ? array_values(array_map('strval', $data['cidrs'])) : self::decodeRuleList((string)$data['cidrs']))
            : (is_array($existing['cidrs'] ?? null) ? $existing['cidrs'] : []);

        $domainsJson = \json_encode(array_values($domainsList), JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $cidrsJson = \json_encode(array_values($cidrsList), JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

        $peerIdsList = array_key_exists('peer_ids', $data)
            ? self::normalizePeerIds($data['peer_ids'])
            : (is_array($existing['peer_ids'] ?? null) ? self::normalizePeerIds($existing['peer_ids']) : []);
        if ($userId === null) {
            $peerIdsList = [];
        }
        $peerIdsJson = \json_encode($peerIdsList, JSON_THROW_ON_ERROR);

        $isEnabled = array_key_exists('is_enabled', $data)
            ? (self::toBool($data['is_enabled']) ? 1 : 0)
            : (int)($existing['is_enabled'] ?? 1);

        if ($existing !== null) {
            $stmt = $this->db()->prepare(
                'UPDATE vpn_routing_rules
                 SET upstream_id = :uid_up, user_id = :user_id, name = :name,
                     preset_slug = :preset, domains = :domains, cidrs = :cidrs,
                     peer_ids = :peer_ids, is_enabled = :enabled, updated_at = :updated
                 WHERE id = :id'
            );
            $stmt->execute([
                ':uid_up' => $upstreamId,
                ':user_id' => $userId,
                ':name' => $name,
                ':preset' => $presetSlug,
                ':domains' => $domainsJson,
                ':cidrs' => $cidrsJson,
                ':peer_ids' => $peerIdsJson,
                ':enabled' => $isEnabled,
                ':updated' => $now,
                ':id' => (int)$existing['id'],
            ]);
            return $this->findRoutingRuleById((int)$existing['id']) ?? $existing;
        }

        $stmt = $this->db()->prepare(
            'INSERT INTO vpn_routing_rules
             (upstream_id, user_id, name, preset_slug, domains, cidrs, peer_ids, is_enabled, created_at, updated_at)
             VALUES
             (:uid_up, :user_id, :name, :preset, :domains, :cidrs, :peer_ids, :enabled, :created, :updated)'
        );
        $stmt->execute([
            ':uid_up' => $upstreamId,
            ':user_id' => $userId,
            ':name' => $name,
            ':preset' => $presetSlug,
            ':domains' => $domainsJson,
            ':cidrs' => $cidrsJson,
            ':peer_ids' => $peerIdsJson,
            ':enabled' => $isEnabled,
            ':created' => $now,
            ':updated' => $now,
        ]);

        $newId = (int)$this->db()->lastInsertId();
        $saved = $newId > 0 ? $this->findRoutingRuleById($newId) : null;
        if ($saved === null) {
            throw new RuntimeException('Failed to reload saved routing rule.', 500);
        }
        return $saved;
    }

    public function deleteRoutingRule(int $id): bool
    {
        if ($id <= 0) {
            return false;
        }
        $stmt = $this->db()->prepare('DELETE FROM vpn_routing_rules WHERE id = :id');
        $stmt->execute([':id' => $id]);
        return $stmt->rowCount() > 0;
    }

    public function deleteRoutingRulesByUpstream(int $upstreamId): int
    {
        if ($upstreamId <= 0) {
            return 0;
        }
        $stmt = $this->db()->prepare('DELETE FROM vpn_routing_rules WHERE upstream_id = :uid');
        $stmt->execute([':uid' => $upstreamId]);
        return $stmt->rowCount();
    }

    public function hasAnyUserRoutingRules(): bool
    {
        try {
            $stmt = $this->db()->prepare('SELECT 1 FROM vpn_routing_rules WHERE user_id IS NOT NULL LIMIT 1');
            $stmt->execute();
            return $stmt->fetchColumn() !== false;
        } catch (\Throwable) {
            return false;
        }
    }

    private function generateUniqueUpstreamSlug(string $name): string
    {
        $base = self::slugify($name, 40);
        if ($base === '' || preg_match('/^[a-z0-9]/', $base) !== 1) {
            $base = 'upstream';
        }
        $candidate = $base;
        $suffix = 2;
        while ($this->findUpstreamBySlug($candidate) !== null) {
            $tag = '-' . $suffix;
            $candidate = substr($base, 0, 48 - strlen($tag)) . $tag;
            $suffix++;
            if ($suffix > 999) {
                throw new RuntimeException('Unable to allocate a unique upstream slug.', 500);
            }
        }
        return $candidate;
    }

    // -------------------------------------------------------------------------
    // Read-Only Core User & Privilege Lookups
    // -------------------------------------------------------------------------

    /**
     * @return list<array<string, mixed>>
     */
    public function listUsers(): array
    {
        $stmt = $this->db()->prepare(
            'SELECT id, username, display_name, email, is_active, is_admin
             FROM users
             ORDER BY username ASC'
        );
        $stmt->execute();
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        $out = [];
        foreach ($rows as $row) {
            if (!is_array($row)) {
                continue;
            }
            $out[] = [
                'id' => (int)($row['id'] ?? 0),
                'username' => (string)($row['username'] ?? ''),
                'display_name' => (string)($row['display_name'] ?? ($row['username'] ?? '')),
                'email' => (string)($row['email'] ?? ''),
                'is_active' => !empty($row['is_active']),
                'is_admin' => !empty($row['is_admin']),
            ];
        }
        return $out;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findUserById(int $userId): ?array
    {
        if ($userId <= 0) {
            return null;
        }
        $stmt = $this->db()->prepare(
            'SELECT id, username, display_name, email, is_active, is_admin
             FROM users WHERE id = :id LIMIT 1'
        );
        $stmt->execute([':id' => $userId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row)) {
            return null;
        }
        return [
            'id' => (int)($row['id'] ?? 0),
            'username' => (string)($row['username'] ?? ''),
            'display_name' => (string)($row['display_name'] ?? ($row['username'] ?? '')),
            'email' => (string)($row['email'] ?? ''),
            'is_active' => !empty($row['is_active']),
            'is_admin' => !empty($row['is_admin']),
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findUserByUsernameOrEmail(?string $username, ?string $email): ?array
    {
        $cleanUser = strtolower(trim((string)$username));
        $cleanEmail = strtolower(trim((string)$email));
        if ($cleanUser === '' && $cleanEmail === '') {
            return null;
        }
        foreach ($this->listUsers() as $u) {
            if ($cleanUser !== '' && strtolower((string)$u['username']) === $cleanUser) {
                return $u;
            }
            if ($cleanEmail !== '' && strtolower((string)$u['email']) === $cleanEmail) {
                return $u;
            }
        }
        return null;
    }

    /**
     * Check whether a user still holds any active VPN privilege (or admin role).
     */
    public function userHasAnyVpnPrivilege(int $userId): bool
    {
        return $this->userHasVpnPrivilege($userId, ['vpn_split', 'vpn_full', 'vpn_admin']);
    }

    /**
     * Check whether an active user holds any of the supplied VPN privilege slugs (or is a Core admin).
     *
     * @param list<string> $privSlugs
     */
    public function userHasVpnPrivilege(int $userId, array $privSlugs): bool
    {
        $user = $this->findUserById($userId);
        if ($user === null || empty($user['is_active'])) {
            return false;
        }
        if (!empty($user['is_admin'])) {
            return true;
        }

        $allowed = ['vpn_split', 'vpn_full', 'vpn_admin'];
        $cleanSlugs = array_values(array_intersect($allowed, $privSlugs));
        if ($cleanSlugs === []) {
            return false;
        }

        $quoted = implode(', ', array_map(static fn (string $s): string => "'" . $s . "'", $cleanSlugs));
        $sql = "SELECT 1 FROM user_privileges up
                INNER JOIN privileges p ON p.id = up.privilege_id
                WHERE up.user_id = :u1 AND p.slug IN ({$quoted})
                UNION
                SELECT 1 FROM user_privilege_groups upg
                INNER JOIN privilege_group_items pgi ON pgi.group_id = upg.group_id
                INNER JOIN privileges p2 ON p2.id = pgi.privilege_id
                WHERE upg.user_id = :u2 AND p2.slug IN ({$quoted})
                LIMIT 1";
        $stmt = $this->db()->prepare($sql);
        $stmt->execute([':u1' => $userId, ':u2' => $userId]);
        return $stmt->fetchColumn() !== false;
    }

    /**
     * @return list<int>
     */
    public function listUserIdsInPrivilegeGroup(int $groupId): array
    {
        if ($groupId <= 0) {
            return [];
        }
        $stmt = $this->db()->prepare('SELECT user_id FROM user_privilege_groups WHERE group_id = :g');
        $stmt->execute([':g' => $groupId]);
        $ids = [];
        while (($val = $stmt->fetchColumn()) !== false) {
            $uid = (int)$val;
            if ($uid > 0) {
                $ids[] = $uid;
            }
        }
        return array_values(array_unique($ids));
    }

    // -------------------------------------------------------------------------
    // Internal Normalization Helpers
    // -------------------------------------------------------------------------

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function normalizeGatewayRow(array $row): array
    {
        return [
            'id' => (int)($row['id'] ?? 0),
            'slug' => (string)($row['slug'] ?? ''),
            'name' => (string)($row['name'] ?? ''),
            'role' => (string)($row['role'] ?? 'primary'),
            'mode' => (string)($row['mode'] ?? 'local'),
            'transport_target' => (string)($row['transport_target'] ?? ''),
            'token_encrypted' => (string)($row['token_encrypted'] ?? ''),
            'cert_fingerprint' => (string)($row['cert_fingerprint'] ?? ''),
            'interface_name' => (string)($row['interface_name'] ?? 'wg0'),
            'endpoint_host' => (string)($row['endpoint_host'] ?? ''),
            'listen_port' => (int)($row['listen_port'] ?? 51820),
            'subnet_cidr' => (string)($row['subnet_cidr'] ?? '10.66.66.0/24'),
            'dns_servers' => (string)($row['dns_servers'] ?? ''),
            'split_allowed_ips' => (string)($row['split_allowed_ips'] ?? '192.168.0.0/16'),
            'server_public_key' => (string)($row['server_public_key'] ?? ''),
            'is_enabled' => !empty($row['is_enabled']) ? 1 : 0,
            'sort_order' => (int)($row['sort_order'] ?? 10),
            'last_seen_at' => isset($row['last_seen_at']) && $row['last_seen_at'] !== null ? (string)$row['last_seen_at'] : null,
            'created_at' => (string)($row['created_at'] ?? ''),
            'updated_at' => (string)($row['updated_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function normalizePeerRow(array $row): array
    {
        $out = [
            'id' => (int)($row['id'] ?? 0),
            'user_id' => isset($row['user_id']) && $row['user_id'] !== null && (int)$row['user_id'] > 0
                ? (int)$row['user_id']
                : null,
            'peer_name' => (string)($row['peer_name'] ?? ''),
            'display_label' => (string)($row['display_label'] ?? ''),
            'device_type' => (string)($row['device_type'] ?? 'generic'),
            'public_key' => (string)($row['public_key'] ?? ''),
            'has_preshared_key' => !empty($row['has_preshared_key']) ? 1 : 0,
            'assigned_ip' => self::stripCidrMask((string)($row['assigned_ip'] ?? '')),
            'tunnel_mode' => (string)($row['tunnel_mode'] ?? 'split'),
            'exclude_android_auto' => !empty($row['exclude_android_auto']) ? 1 : 0,
            'is_paused' => !empty($row['is_paused']) ? 1 : 0,
            'notes' => (string)($row['notes'] ?? ''),
            'created_at' => (string)($row['created_at'] ?? ''),
            'updated_at' => (string)($row['updated_at'] ?? ''),
        ];
        if (array_key_exists('owner_username', $row)) {
            $out['owner_username'] = $row['owner_username'] !== null ? (string)$row['owner_username'] : null;
            $out['owner_display_name'] = $row['owner_display_name'] !== null ? (string)$row['owner_display_name'] : null;
            $out['owner_email'] = $row['owner_email'] !== null ? (string)$row['owner_email'] : null;
        }
        return $out;
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function normalizeUpstreamRow(array $row): array
    {
        return [
            'id' => (int)($row['id'] ?? 0),
            'slug' => (string)($row['slug'] ?? ''),
            'name' => (string)($row['name'] ?? ''),
            'provider' => (string)($row['provider'] ?? 'custom'),
            'protocol' => (string)($row['protocol'] ?? 'wireguard'),
            'region_id' => (string)($row['region_id'] ?? ''),
            'region_name' => (string)($row['region_name'] ?? ''),
            'interface_name' => (string)($row['interface_name'] ?? ''),
            'table_id' => (int)($row['table_id'] ?? 201),
            'endpoint' => (string)($row['endpoint'] ?? ''),
            'address_cidr' => (string)($row['address_cidr'] ?? ''),
            'peer_public_key' => (string)($row['peer_public_key'] ?? ''),
            'dns_servers' => (string)($row['dns_servers'] ?? ''),
            'mtu' => (int)($row['mtu'] ?? 1420),
            'credentials_encrypted' => (string)($row['credentials_encrypted'] ?? ''),
            'gateway_mode' => in_array((string)($row['gateway_mode'] ?? ''), ['primary_only', 'per_gateway', 'gateway'], true)
                ? (string)$row['gateway_mode']
                : 'primary_only',
            'gateway_slug' => strtolower(trim((string)($row['gateway_slug'] ?? ''))),
            'kill_switch' => !empty($row['kill_switch']) ? 1 : 0,
            'is_enabled' => !empty($row['is_enabled']) ? 1 : 0,
            'last_connected_at' => isset($row['last_connected_at']) && $row['last_connected_at'] !== null
                ? (string)$row['last_connected_at']
                : null,
            'last_error' => (string)($row['last_error'] ?? ''),
            'created_at' => (string)($row['created_at'] ?? ''),
            'updated_at' => (string)($row['updated_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @return array<string, mixed>
     */
    private static function normalizeRoutingRuleRow(array $row): array
    {
        $userId = isset($row['user_id']) && $row['user_id'] !== null && (int)$row['user_id'] > 0
            ? (int)$row['user_id']
            : null;
        $out = [
            'id' => (int)($row['id'] ?? 0),
            'upstream_id' => (int)($row['upstream_id'] ?? 0),
            'upstream_name' => (string)($row['upstream_name'] ?? ''),
            'upstream_slug' => (string)($row['upstream_slug'] ?? ''),
            'upstream_provider' => (string)($row['upstream_provider'] ?? ''),
            'upstream_enabled' => !empty($row['upstream_enabled']) ? 1 : 0,
            'user_id' => $userId,
            'scope' => $userId === null ? 'global' : 'user',
            'name' => (string)($row['name'] ?? ''),
            'preset_slug' => (string)($row['preset_slug'] ?? ''),
            'domains' => self::decodeRuleList((string)($row['domains'] ?? '')),
            'cidrs' => self::decodeRuleList((string)($row['cidrs'] ?? '')),
            'peer_ids' => $userId === null ? [] : self::normalizePeerIds($row['peer_ids'] ?? '[]'),
            'is_enabled' => !empty($row['is_enabled']) ? 1 : 0,
            'created_at' => (string)($row['created_at'] ?? ''),
            'updated_at' => (string)($row['updated_at'] ?? ''),
        ];
        if (array_key_exists('owner_username', $row)) {
            $out['owner_username'] = $row['owner_username'] !== null ? (string)$row['owner_username'] : null;
            $out['owner_display_name'] = $row['owner_display_name'] !== null ? (string)$row['owner_display_name'] : null;
        }
        return $out;
    }

    /**
     * @return list<string>
     */
    private static function decodeRuleList(string $raw): array
    {
        $trimmed = trim($raw);
        if ($trimmed === '') {
            return [];
        }
        if (str_starts_with($trimmed, '[')) {
            try {
                $decoded = \json_decode($trimmed, true, 16, JSON_THROW_ON_ERROR);
                if (is_array($decoded)) {
                    return array_values(array_filter(array_map('trim', array_map('strval', $decoded))));
                }
            } catch (\JsonException) {
                // Fall back to newline/comma splitting below.
            }
        }
        $parts = preg_split('/[\s,;]+/', $trimmed) ?: [];
        return array_values(array_filter(array_map('trim', $parts)));
    }

    /**
     * Normalize a list (array or JSON/CSV string) of positive peer IDs into a sorted unique `list<int>`.
     *
     * @return list<int>
     */
    public static function normalizePeerIds(mixed $raw): array
    {
        $items = [];
        if (is_array($raw)) {
            $items = $raw;
        } elseif (is_string($raw)) {
            $trimmed = trim($raw);
            if ($trimmed === '') {
                return [];
            }
            if (str_starts_with($trimmed, '[')) {
                try {
                    $decoded = \json_decode($trimmed, true, 16, JSON_THROW_ON_ERROR);
                    if (is_array($decoded)) {
                        $items = $decoded;
                    }
                } catch (\JsonException) {
                    $items = preg_split('/[\s,;]+/', $trimmed) ?: [];
                }
            } else {
                $items = preg_split('/[\s,;]+/', $trimmed) ?: [];
            }
        }

        $ids = [];
        foreach ($items as $item) {
            if (is_int($item) || (is_string($item) && ctype_digit(trim($item)))) {
                $val = (int)$item;
                if ($val > 0) {
                    $ids[$val] = $val;
                }
            }
        }
        ksort($ids);
        return array_values($ids);
    }

    public static function stripCidrMask(string $ipOrCidr): string
    {
        $pos = strpos($ipOrCidr, '/');
        return $pos === false ? trim($ipOrCidr) : trim(substr($ipOrCidr, 0, $pos));
    }

    public static function slugify(string $value, int $maxLen = 64): string
    {
        $lower = strtolower(trim($value));
        $slug = preg_replace('/[^a-z0-9]+/', '-', $lower) ?? '';
        $slug = trim($slug, '-');
        return substr($slug, 0, $maxLen);
    }

    public static function toBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if (is_int($value) || is_float($value)) {
            return (int)$value !== 0;
        }
        $s = strtolower(trim((string)$value));
        return in_array($s, ['1', 'true', 'yes', 'on'], true);
    }

    public static function utcNow(): string
    {
        return gmdate('Y-m-d H:i:s');
    }
}
