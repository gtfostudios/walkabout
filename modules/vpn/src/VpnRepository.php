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
                } elseif ($key === 'dns_sync_enabled' || $key === 'ddns_enabled') {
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
        $user = $this->findUserById($userId);
        if ($user === null || empty($user['is_active'])) {
            return false;
        }
        if (!empty($user['is_admin'])) {
            return true;
        }

        $sql = "SELECT 1 FROM user_privileges up
                INNER JOIN privileges p ON p.id = up.privilege_id
                WHERE up.user_id = :u1 AND p.slug IN ('vpn_split', 'vpn_full', 'vpn_admin')
                UNION
                SELECT 1 FROM user_privilege_groups upg
                INNER JOIN privilege_group_items pgi ON pgi.group_id = upg.group_id
                INNER JOIN privileges p2 ON p2.id = pgi.privilege_id
                WHERE upg.user_id = :u2 AND p2.slug IN ('vpn_split', 'vpn_full', 'vpn_admin')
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
