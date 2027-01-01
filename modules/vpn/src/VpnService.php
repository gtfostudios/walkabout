<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn;

use App\Core\Config;
use App\Core\Database;
use App\Core\Database\DinkyConnection;
use App\Core\EventBus;
use App\Core\Setting;
use Closure;
use InvalidArgumentException;
use PDO;
use RuntimeException;
use WalkaboutExt\Vpn\Driver\MultiGatewayCoordinator;
use WalkaboutExt\Vpn\Driver\VpnDriverInterface;

/**
 * Core VPN business logic service: peer lifecycle, anti-IDOR ownership checks,
 * atomic device-cap enforcement, multi-gateway HA fan-out and telemetry merge,
 * non-destructive gateway adoption, and generic legacy database import.
 */
final class VpnService
{
    private VpnRepository $repo;

    /** @var (Closure(array<string, mixed>, string): VpnDriverInterface)|null */
    private ?Closure $driverFactory;

    /**
     * @param (Closure(array<string, mixed>, string): VpnDriverInterface)|null $driverFactory
     */
    public function __construct(?VpnRepository $repo = null, ?Closure $driverFactory = null)
    {
        $this->repo = $repo ?? new VpnRepository();
        $this->driverFactory = $driverFactory;
    }

    public function repository(): VpnRepository
    {
        return $this->repo;
    }

    /**
     * Build a MultiGatewayCoordinator for the supplied gateways (defaults to all enabled gateways).
     *
     * @param list<array<string, mixed>>|null $gateways
     */
    public function buildCoordinator(?array $gateways = null): MultiGatewayCoordinator
    {
        $list = $gateways ?? $this->repo->listGateways(true);
        return new MultiGatewayCoordinator($list, $this->driverFactory);
    }

    // -------------------------------------------------------------------------
    // Live Gateway Status & Telemetry Enrichment
    // -------------------------------------------------------------------------

    /**
     * Return all configured gateways sanitized for views and enriched with live daemon health/status.
     *
     * @return list<array<string, mixed>>
     */
    public function getGatewaysWithStatus(bool $onlyEnabled = false): array
    {
        $rawGateways = $this->repo->listGateways($onlyEnabled);
        $out = [];

        foreach ($rawGateways as $gw) {
            $sanitized = VpnRepository::sanitizeGatewayForView($gw);
            $sanitized['online'] = false;
            $sanitized['running'] = false;
            $sanitized['peer_count'] = 0;
            $sanitized['active_peer_count'] = 0;
            $sanitized['latency_ms'] = null;
            $sanitized['status_error'] = null;
            $sanitized['daemon_version'] = null;

            if (empty($gw['is_enabled'])) {
                $out[] = $sanitized;
                continue;
            }

            $probe = $this->probeGatewayRow($gw);
            $sanitized['online'] = $probe['ok'];
            $sanitized['running'] = (bool)($probe['status']['running'] ?? false);
            $sanitized['peer_count'] = (int)($probe['status']['peer_count'] ?? 0);
            $sanitized['active_peer_count'] = (int)($probe['status']['active_peer_count'] ?? 0);
            $sanitized['latency_ms'] = $probe['latency_ms'];
            $sanitized['status_error'] = $probe['error'];
            $sanitized['daemon_version'] = isset($probe['health']['version']) ? (string)$probe['health']['version'] : null;

            $livePubkey = trim((string)($probe['status']['public_key'] ?? ''));
            if ($livePubkey !== '' && $sanitized['server_public_key'] === '') {
                $sanitized['server_public_key'] = $livePubkey;
            }
            $out[] = $sanitized;
        }

        return $out;
    }

    /**
     * Merge live HA daemon telemetry (online flag, freshest handshake, summed RX/TX, per-gateway IPs)
     * onto a list of peer rows without failing if one or more gateways are unreachable.
     *
     * @param list<array<string, mixed>> $peers
     * @param list<array<string, mixed>>|null $enabledGateways
     * @return list<array<string, mixed>>
     */
    public function enrichPeersWithTelemetry(array $peers, ?array $enabledGateways = null): array
    {
        $gateways = $enabledGateways ?? $this->repo->listGateways(true);
        $telemetryByKey = [];

        if ($gateways !== [] && $peers !== []) {
            try {
                $coord = $this->buildCoordinator($gateways);
                $live = $coord->listPeers();
                $livePeers = is_array($live['peers'] ?? null) ? $live['peers'] : [];
                foreach ($livePeers as $lp) {
                    if (!is_array($lp)) {
                        continue;
                    }
                    $pk = (string)($lp['public_key'] ?? '');
                    if ($pk !== '') {
                        $telemetryByKey[$pk] = $lp;
                    }
                }
            } catch (\Throwable) {
                // Degrade gracefully when gateways are offline.
            }
        }

        $enriched = [];
        foreach ($peers as $peer) {
            $pk = (string)($peer['public_key'] ?? '');
            $t = $telemetryByKey[$pk] ?? null;

            $gatewayIps = [];
            $primaryIp = (string)($peer['assigned_ip'] ?? '');
            foreach ($gateways as $gw) {
                $slug = (string)($gw['slug'] ?? 'primary');
                $subnet = (string)($gw['subnet_cidr'] ?? '');
                if ($primaryIp !== '' && $subnet !== '' && WireGuardKeygen::isValidCidr($subnet)) {
                    try {
                        $gatewayIps[$slug] = WireGuardKeygen::mapIpToSubnet($primaryIp, $subnet);
                    } catch (\Throwable) {
                        $gatewayIps[$slug] = $primaryIp;
                    }
                } elseif ($primaryIp !== '') {
                    $gatewayIps[$slug] = $primaryIp;
                }
            }

            $peer['online'] = is_array($t) ? !empty($t['online']) : false;
            $peer['latest_handshake'] = is_array($t) ? (int)($t['latest_handshake'] ?? 0) : 0;
            $peer['rx_bytes'] = is_array($t) ? (int)($t['rx_bytes'] ?? 0) : 0;
            $peer['tx_bytes'] = is_array($t) ? (int)($t['tx_bytes'] ?? 0) : 0;
            $peer['gateway_ips'] = $gatewayIps;
            $peer['gateway_telemetry'] = is_array($t) && is_array($t['gateways'] ?? null) ? $t['gateways'] : [];
            $enriched[] = $peer;
        }

        return $enriched;
    }

    // -------------------------------------------------------------------------
    // Peer Lifecycle: Create, Rotate, Pause, Resume, Delete, Assign
    // -------------------------------------------------------------------------

    /**
     * Provision a new WireGuard peer across all enabled gateways and return one-time configs and QR SVGs.
     *
     * @param array<string, mixed> $actorUser
     * @param array<string, mixed> $input
     * @return array{
     *   peer: array<string, mixed>,
     *   config_primary: string,
     *   qr_svg_primary: string,
     *   config_secondary: ?string,
     *   qr_svg_secondary: ?string,
     *   gateway_warnings: list<string>
     * }
     */
    public function createPeer(
        array $actorUser,
        array $input,
        bool $canManageAll = false,
        bool $canFull = false,
        bool $canSplit = true
    ): array {
        // 1. Validate inputs and enforce split/full privilege boundaries.
        $displayLabel = trim((string)($input['display_label'] ?? ($input['device_name'] ?? '')));
        if ($displayLabel === '' || strlen($displayLabel) > 120) {
            throw new InvalidArgumentException('Device label is required and must be 120 characters or fewer.', 422);
        }

        $deviceType = strtolower(trim((string)($input['device_type'] ?? 'generic')));
        if (!in_array($deviceType, VpnRepository::ALLOWED_DEVICE_TYPES, true)) {
            throw new InvalidArgumentException('Unsupported device type.', 422);
        }

        $tunnelMode = strtolower(trim((string)($input['tunnel_mode'] ?? 'split')));
        if (!in_array($tunnelMode, ['split', 'full'], true)) {
            throw new InvalidArgumentException('Tunnel mode must be split or full.', 422);
        }
        if ($tunnelMode === 'full' && !$canFull && !$canManageAll) {
            throw new RuntimeException('You do not have permission to create full-tunnel VPN peers.', 403);
        }
        if ($tunnelMode === 'split' && !$canSplit && !$canFull && !$canManageAll) {
            throw new RuntimeException('You do not have permission to create VPN peers.', 403);
        }

        $excludeAndroidAuto = array_key_exists('exclude_android_auto', $input)
            ? VpnRepository::toBool($input['exclude_android_auto'])
            : ($deviceType === 'android');
        $notes = trim((string)($input['notes'] ?? ''));

        // 2. Resolve target peer owner (self-service always binds to actor; admins may specify user_id or null).
        $actorId = (int)($actorUser['id'] ?? 0);
        $targetUserId = $actorId > 0 ? $actorId : null;
        if ($canManageAll && array_key_exists('user_id', $input)) {
            $rawUid = $input['user_id'];
            if ($rawUid === null || $rawUid === '' || (is_numeric($rawUid) && (int)$rawUid <= 0)) {
                $targetUserId = null;
            } else {
                $targetUser = $this->repo->findUserById((int)$rawUid);
                if ($targetUser === null) {
                    throw new InvalidArgumentException('Selected owner user does not exist.', 422);
                }
                $targetUserId = (int)$targetUser['id'];
            }
        }

        $ownerUsername = null;
        if ($targetUserId !== null) {
            $owner = $targetUserId === $actorId ? $actorUser : $this->repo->findUserById($targetUserId);
            $ownerUsername = is_array($owner) ? (string)($owner['username'] ?? '') : null;
        }

        // 3. Require at least one enabled gateway.
        $gateways = $this->repo->listGateways(true);
        if ($gateways === []) {
            throw new RuntimeException('No enabled VPN gateways are configured.', 503);
        }
        $primaryGw = $this->selectPrimaryGateway($gateways);
        $secondaryGw = $this->selectSecondaryGateway($gateways, (int)$primaryGw['id']);

        // 4. Generate WireGuard Curve25519 keypair + PSK strictly in memory.
        $keys = WireGuardKeygen::generateKeypair();
        $privateKey = (string)$keys['private_key'];
        $publicKey = (string)$keys['public_key'];
        $presharedKey = (string)$keys['preshared_key'];

        // 5. Enforce device cap and allocate IP atomically inside a DB transaction.
        $settings = $this->repo->getSettings();
        $maxDevices = max(1, (int)($settings['max_devices_per_user'] ?? 5));

        $peer = $this->repo->transaction(function () use (
            $targetUserId,
            $canManageAll,
            $maxDevices,
            $primaryGw,
            $ownerUsername,
            $displayLabel,
            $deviceType,
            $publicKey,
            $tunnelMode,
            $excludeAndroidAuto,
            $notes
        ): array {
            if ($targetUserId !== null && !$canManageAll) {
                $currentCount = $this->repo->countPeersByUser($targetUserId);
                if ($currentCount >= $maxDevices) {
                    throw new RuntimeException(
                        "Device limit reached ({$currentCount}/{$maxDevices}). Remove an old device before adding another.",
                        409
                    );
                }
            }
            $assignedIp = $this->repo->allocateNextIp((string)$primaryGw['subnet_cidr']);
            $peerName = $this->repo->generateUniquePeerName($ownerUsername, $displayLabel);

            return $this->repo->createPeer([
                'user_id' => $targetUserId,
                'peer_name' => $peerName,
                'display_label' => $displayLabel,
                'device_type' => $deviceType,
                'public_key' => $publicKey,
                'has_preshared_key' => 1,
                'assigned_ip' => $assignedIp,
                'tunnel_mode' => $tunnelMode,
                'exclude_android_auto' => $excludeAndroidAuto ? 1 : 0,
                'is_paused' => 0,
                'notes' => $notes,
            ]);
        });

        // 6. Fan out peer upsert to all enabled gateways; roll back DB row if every gateway fails.
        $coord = $this->buildCoordinator($gateways);
        $fanout = $coord->upsertPeer([
            'public_key' => $publicKey,
            'preshared_key' => $presharedKey,
            'allowed_ips' => [(string)$peer['assigned_ip'] . '/32'],
            'persistent_keepalive' => 25,
            'comment' => (string)$peer['peer_name'],
        ]);

        $warnings = $this->extractCoordinatorWarnings($fanout);
        $succeededCount = $this->countCoordinatorSuccesses($fanout);
        if ($succeededCount === 0) {
            $this->repo->deletePeer((int)$peer['id']);
            $detail = $warnings !== [] ? implode('; ', $warnings) : 'All VPN gateways rejected the peer upsert.';
            throw new RuntimeException('Failed to provision peer on VPN gateway: ' . $detail, 502);
        }

        // 7. Render one-time WireGuard client configs and inline QR SVGs (keys never stored).
        $primaryGw = $this->ensureGatewayServerPublicKey($primaryGw);
        if ($secondaryGw !== null) {
            $secondaryGw = $this->ensureGatewayServerPublicKey($secondaryGw);
        }
        $rendered = $this->renderPeerConfigs($primaryGw, $secondaryGw, $peer, $privateKey, $presharedKey, $settings);

        EventBus::trigger('vpn.peers_changed', [
            'action' => 'created',
            'peer_id' => (int)$peer['id'],
            'user_id' => $peer['user_id'],
            'public_key' => $publicKey,
        ]);

        return [
            'peer' => $peer,
            'config_primary' => $rendered['config_primary'],
            'qr_svg_primary' => $rendered['qr_svg_primary'],
            'config_secondary' => $rendered['config_secondary'],
            'qr_svg_secondary' => $rendered['qr_svg_secondary'],
            'gateway_warnings' => $warnings,
        ];
    }

    /**
     * Rotate keys and/or update peer settings (`tunnel_mode`, `exclude_android_auto`, `display_label`).
     * Always generates a fresh keypair so the exported client `.conf` never drifts from DB state.
     *
     * @param array<string, mixed> $actorUser
     * @param array<string, mixed> $input
     * @return array{
     *   peer: array<string, mixed>,
     *   config_primary: string,
     *   qr_svg_primary: string,
     *   config_secondary: ?string,
     *   qr_svg_secondary: ?string,
     *   gateway_warnings: list<string>
     * }
     */
    public function rotatePeer(
        int $peerId,
        array $actorUser,
        array $input,
        bool $canManageAll = false,
        bool $canFull = false
    ): array {
        $peer = $this->requireAccessiblePeer($peerId, $actorUser, $canManageAll);

        $displayLabel = array_key_exists('display_label', $input)
            ? trim((string)$input['display_label'])
            : (string)$peer['display_label'];
        if ($displayLabel === '' || strlen($displayLabel) > 120) {
            throw new InvalidArgumentException('Device label is required and must be 120 characters or fewer.', 422);
        }

        $deviceType = array_key_exists('device_type', $input)
            ? strtolower(trim((string)$input['device_type']))
            : (string)$peer['device_type'];
        if (!in_array($deviceType, VpnRepository::ALLOWED_DEVICE_TYPES, true)) {
            throw new InvalidArgumentException('Unsupported device type.', 422);
        }

        $tunnelMode = array_key_exists('tunnel_mode', $input)
            ? strtolower(trim((string)$input['tunnel_mode']))
            : (string)$peer['tunnel_mode'];
        if (!in_array($tunnelMode, ['split', 'full'], true)) {
            throw new InvalidArgumentException('Tunnel mode must be split or full.', 422);
        }
        if ($tunnelMode === 'full' && !$canFull && !$canManageAll) {
            throw new RuntimeException('You do not have permission to use full-tunnel mode.', 403);
        }

        $excludeAndroidAuto = array_key_exists('exclude_android_auto', $input)
            ? VpnRepository::toBool($input['exclude_android_auto'])
            : !empty($peer['exclude_android_auto']);
        $notes = array_key_exists('notes', $input)
            ? trim((string)$input['notes'])
            : (string)$peer['notes'];

        $gateways = $this->repo->listGateways(true);
        if ($gateways === []) {
            throw new RuntimeException('No enabled VPN gateways are configured.', 503);
        }
        $primaryGw = $this->selectPrimaryGateway($gateways);
        $secondaryGw = $this->selectSecondaryGateway($gateways, (int)$primaryGw['id']);

        // 1. Always generate a brand-new keypair + PSK on rotate/settings change to eliminate client config drift.
        $oldPublicKey = (string)$peer['public_key'];
        $keys = WireGuardKeygen::generateKeypair();
        $privateKey = (string)$keys['private_key'];
        $newPublicKey = (string)$keys['public_key'];
        $presharedKey = (string)$keys['preshared_key'];

        // 2. Push the new key to all gateways first, then remove the old key.
        $coord = $this->buildCoordinator($gateways);
        $upsertRes = $coord->upsertPeer([
            'public_key' => $newPublicKey,
            'preshared_key' => $presharedKey,
            'allowed_ips' => [(string)$peer['assigned_ip'] . '/32'],
            'persistent_keepalive' => 25,
            'comment' => (string)$peer['peer_name'],
        ]);
        $warnings = $this->extractCoordinatorWarnings($upsertRes);
        if ($this->countCoordinatorSuccesses($upsertRes) === 0) {
            $detail = $warnings !== [] ? implode('; ', $warnings) : 'All VPN gateways rejected key rotation.';
            throw new RuntimeException('Failed to rotate peer key on VPN gateway: ' . $detail, 502);
        }

        if ($oldPublicKey !== '' && $oldPublicKey !== $newPublicKey) {
            $rmRes = $coord->removePeer($oldPublicKey);
            $warnings = array_values(array_merge($warnings, $this->extractCoordinatorWarnings($rmRes)));
        }

        // 3. Persist updated peer record (rotating activates the peer with its fresh key).
        $updated = $this->repo->updatePeer($peerId, [
            'display_label' => $displayLabel,
            'device_type' => $deviceType,
            'public_key' => $newPublicKey,
            'has_preshared_key' => 1,
            'tunnel_mode' => $tunnelMode,
            'exclude_android_auto' => $excludeAndroidAuto ? 1 : 0,
            'is_paused' => 0,
            'notes' => $notes,
        ]);
        if ($updated === null) {
            throw new RuntimeException('Peer disappeared during rotation.', 404);
        }

        $settings = $this->repo->getSettings();
        $primaryGw = $this->ensureGatewayServerPublicKey($primaryGw);
        if ($secondaryGw !== null) {
            $secondaryGw = $this->ensureGatewayServerPublicKey($secondaryGw);
        }
        $rendered = $this->renderPeerConfigs($primaryGw, $secondaryGw, $updated, $privateKey, $presharedKey, $settings);

        EventBus::trigger('vpn.peers_changed', [
            'action' => 'rotated',
            'peer_id' => $peerId,
            'user_id' => $updated['user_id'],
            'public_key' => $newPublicKey,
            'old_public_key' => $oldPublicKey,
        ]);

        return [
            'peer' => $updated,
            'config_primary' => $rendered['config_primary'],
            'qr_svg_primary' => $rendered['qr_svg_primary'],
            'config_secondary' => $rendered['config_secondary'],
            'qr_svg_secondary' => $rendered['qr_svg_secondary'],
            'gateway_warnings' => $warnings,
        ];
    }

    /**
     * @param array<string, mixed> $actorUser
     * @return array{peer: array<string, mixed>, gateway_warnings: list<string>}
     */
    public function pausePeer(int $peerId, array $actorUser, bool $canManageAll = false): array
    {
        $peer = $this->requireAccessiblePeer($peerId, $actorUser, $canManageAll);
        $gateways = $this->repo->listGateways(true);
        $warnings = [];

        if ($gateways !== []) {
            $res = $this->buildCoordinator($gateways)->pausePeer((string)$peer['public_key']);
            $warnings = $this->extractCoordinatorWarnings($res);
            if ($this->countCoordinatorSuccesses($res) === 0) {
                $detail = $warnings !== [] ? implode('; ', $warnings) : 'All gateways failed to pause peer.';
                throw new RuntimeException('Failed to pause peer: ' . $detail, 502);
            }
        }

        $updated = $this->repo->updatePeer($peerId, ['is_paused' => 1]) ?? $peer;

        EventBus::trigger('vpn.peers_changed', [
            'action' => 'paused',
            'peer_id' => $peerId,
            'user_id' => $updated['user_id'],
            'public_key' => $updated['public_key'],
        ]);

        return ['peer' => $updated, 'gateway_warnings' => $warnings];
    }

    /**
     * @param array<string, mixed> $actorUser
     * @return array{peer: array<string, mixed>, gateway_warnings: list<string>}
     */
    public function resumePeer(int $peerId, array $actorUser, bool $canManageAll = false): array
    {
        $peer = $this->requireAccessiblePeer($peerId, $actorUser, $canManageAll);
        $gateways = $this->repo->listGateways(true);
        $warnings = [];

        if ($gateways !== []) {
            $res = $this->buildCoordinator($gateways)->resumePeer((string)$peer['public_key']);
            $warnings = $this->extractCoordinatorWarnings($res);
            if ($this->countCoordinatorSuccesses($res) === 0) {
                $detail = $warnings !== [] ? implode('; ', $warnings) : 'All gateways failed to resume peer.';
                throw new RuntimeException('Failed to resume peer: ' . $detail, 502);
            }
        }

        $updated = $this->repo->updatePeer($peerId, ['is_paused' => 0]) ?? $peer;

        EventBus::trigger('vpn.peers_changed', [
            'action' => 'resumed',
            'peer_id' => $peerId,
            'user_id' => $updated['user_id'],
            'public_key' => $updated['public_key'],
        ]);

        return ['peer' => $updated, 'gateway_warnings' => $warnings];
    }

    /**
     * @param array<string, mixed> $actorUser
     * @return array{deleted: bool, gateway_warnings: list<string>}
     */
    public function deletePeer(int $peerId, array $actorUser, bool $canManageAll = false): array
    {
        $peer = $this->requireAccessiblePeer($peerId, $actorUser, $canManageAll);
        $gateways = $this->repo->listGateways(true);
        $warnings = [];

        if ($gateways !== []) {
            $res = $this->buildCoordinator($gateways)->removePeer((string)$peer['public_key']);
            $warnings = $this->extractCoordinatorWarnings($res);
        }

        $deleted = $this->repo->deletePeer($peerId);

        EventBus::trigger('vpn.peers_changed', [
            'action' => 'deleted',
            'peer_id' => $peerId,
            'user_id' => $peer['user_id'],
            'public_key' => $peer['public_key'],
        ]);

        return ['deleted' => $deleted, 'gateway_warnings' => $warnings];
    }

    /**
     * Admin-only reassignment of a peer (including unassigned adopted peers) to a Walkabout user.
     *
     * @return array<string, mixed>
     */
    public function assignPeerOwner(int $peerId, ?int $userId): array
    {
        $peer = $this->repo->findPeerById($peerId);
        if ($peer === null) {
            throw new RuntimeException('VPN peer not found.', 404);
        }
        if ($userId !== null && $userId > 0) {
            $user = $this->repo->findUserById($userId);
            if ($user === null) {
                throw new InvalidArgumentException('Target user does not exist.', 422);
            }
        } else {
            $userId = null;
        }

        $updated = $this->repo->assignPeerOwner($peerId, $userId);
        if ($updated === null) {
            throw new RuntimeException('Failed to update peer owner.', 500);
        }

        EventBus::trigger('vpn.peers_changed', [
            'action' => 'assigned',
            'peer_id' => $peerId,
            'user_id' => $userId,
            'public_key' => $updated['public_key'],
        ]);

        return $updated;
    }

    // -------------------------------------------------------------------------
    // Lifecycle Hooks: User Deletion & Module Privilege Revocation
    // -------------------------------------------------------------------------

    /**
     * Revoke all VPN peers owned by `$userId` from live gateways (deleting DB rows when `$deleteFromDb`
     * is true for `user.deleted`, or pausing them on gateways + DB when `$deleteFromDb` is false).
     *
     * @return array{affected: int, warnings: list<string>}
     */
    public function revokeUserPeers(int $userId, bool $deleteFromDb = true): array
    {
        if ($userId <= 0) {
            return ['affected' => 0, 'warnings' => []];
        }
        $peers = $this->repo->listPeersByUser($userId);
        if ($peers === []) {
            return ['affected' => 0, 'warnings' => []];
        }

        $gateways = $this->repo->listGateways(true);
        $coord = $gateways !== [] ? $this->buildCoordinator($gateways) : null;
        $warnings = [];
        $affected = 0;

        foreach ($peers as $peer) {
            $pk = (string)$peer['public_key'];
            $pid = (int)$peer['id'];

            if ($deleteFromDb) {
                if ($coord !== null && $pk !== '') {
                    try {
                        $res = $coord->removePeer($pk);
                        $warnings = array_merge($warnings, $this->extractCoordinatorWarnings($res));
                    } catch (\Throwable $e) {
                        $warnings[] = $e->getMessage();
                    }
                }
                $this->repo->deletePeer($pid);
                $affected++;
            } else {
                if (!empty($peer['is_paused'])) {
                    continue;
                }
                if ($coord !== null && $pk !== '') {
                    try {
                        $res = $coord->pausePeer($pk);
                        $warnings = array_merge($warnings, $this->extractCoordinatorWarnings($res));
                    } catch (\Throwable $e) {
                        $warnings[] = $e->getMessage();
                    }
                }
                $this->repo->updatePeer($pid, ['is_paused' => 1]);
                $affected++;
            }
        }

        if ($affected > 0) {
            EventBus::trigger('vpn.peers_changed', [
                'action' => $deleteFromDb ? 'user_revoked' : 'user_paused',
                'user_id' => $userId,
                'affected' => $affected,
            ]);
        }

        return ['affected' => $affected, 'warnings' => array_values($warnings)];
    }

    /**
     * EventBus handler for `module.access.changed`. When a user loses all remaining VPN
     * privileges (`vpn_split`, `vpn_full`, `vpn_admin`), immediately pauses their live peers.
     *
     * @param array<string, mixed> $event
     * @return array{checked_users: int, affected_peers: int}
     */
    public function handleModuleAccessChanged(array $event): array
    {
        $slug = strtolower(trim((string)($event['module'] ?? $event['slug'] ?? '')));
        if ($slug !== 'vpn') {
            return ['checked_users' => 0, 'affected_peers' => 0];
        }

        $userIds = [];
        if (isset($event['user_id']) && is_numeric($event['user_id']) && (int)$event['user_id'] > 0) {
            $userIds[] = (int)$event['user_id'];
        } elseif (isset($event['group_id']) && is_numeric($event['group_id']) && (int)$event['group_id'] > 0) {
            $userIds = $this->repo->listUserIdsInPrivilegeGroup((int)$event['group_id']);
        }

        $affected = 0;
        foreach ($userIds as $uid) {
            if (!$this->repo->userHasAnyVpnPrivilege($uid)) {
                $res = $this->revokeUserPeers($uid, false);
                $affected += $res['affected'];
            }
        }

        return ['checked_users' => count($userIds), 'affected_peers' => $affected];
    }

    // -------------------------------------------------------------------------
    // Gateway Management: Validation, Test, Non-Destructive Adopt
    // -------------------------------------------------------------------------

    /**
     * Validate and save a gateway record, returning the sanitized row.
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function saveGateway(array $input): array
    {
        $mode = strtolower(trim((string)($input['mode'] ?? 'local')));
        $target = trim((string)($input['transport_target'] ?? ($input['daemon_url'] ?? '')));
        $interfaceName = trim((string)($input['interface_name'] ?? 'wg0'));
        $subnet = trim((string)($input['subnet_cidr'] ?? '10.66.66.0/24'));
        $endpointHost = trim((string)($input['endpoint_host'] ?? ''));
        $listenPort = isset($input['listen_port']) && $input['listen_port'] !== ''
            ? (int)$input['listen_port']
            : 51820;
        $certFingerprint = trim((string)($input['cert_fingerprint'] ?? ''));

        self::validateTransportTarget($mode, $target);
        if (!WireGuardKeygen::isValidInterfaceName($interfaceName)) {
            throw new InvalidArgumentException("Invalid WireGuard interface name: {$interfaceName}", 422);
        }
        if (!WireGuardKeygen::isValidCidr($subnet)) {
            throw new InvalidArgumentException("Invalid subnet CIDR: {$subnet}", 422);
        }
        if ($listenPort < 1 || $listenPort > 65535) {
            throw new InvalidArgumentException('Listen port must be between 1 and 65535.', 422);
        }
        if ($endpointHost !== '') {
            self::validateEndpointHost($endpointHost);
        }
        if ($certFingerprint !== '') {
            $hex = str_replace(':', '', strtolower($certFingerprint));
            if (preg_match('/^[0-9a-f]{64}$/', $hex) !== 1) {
                throw new InvalidArgumentException('Certificate fingerprint must be a 64-character SHA-256 hex digest.', 422);
            }
            $input['cert_fingerprint'] = $hex;
        }

        $input['mode'] = $mode;
        $input['transport_target'] = self::normalizeTransportTarget($mode, $target);
        $input['interface_name'] = $interfaceName;
        $input['subnet_cidr'] = $subnet;
        $input['endpoint_host'] = $endpointHost;
        $input['listen_port'] = $listenPort;

        $saved = $this->repo->saveGateway($input);
        $this->syncEffectiveMode();
        return VpnRepository::sanitizeGatewayForView($saved);
    }

    /**
     * Delete a gateway record and synchronize the effective module mode metadata.
     */
    public function deleteGateway(int $gatewayId): bool
    {
        $deleted = $this->repo->deleteGateway($gatewayId);
        if ($deleted) {
            $this->syncEffectiveMode();
        }
        return $deleted;
    }

    /**
     * Determine the effective VPN execution mode from currently enabled gateways:
     * - 'local' if any enabled gateway runs in local mode
     * - 'remote' if enabled gateways exist and all run in remote mode
     * - null when zero enabled gateways exist (unconfigured)
     *
     * @param list<array<string, mixed>>|null $gateways
     */
    public function resolveEffectiveMode(?array $gateways = null): ?string
    {
        $rows = $gateways ?? $this->repo->listGateways(true);
        $hasEnabled = false;
        foreach ($rows as $gw) {
            if (!is_array($gw)) {
                continue;
            }
            if (array_key_exists('is_enabled', $gw) && empty($gw['is_enabled'])) {
                continue;
            }
            $hasEnabled = true;
            if (strtolower(trim((string)($gw['mode'] ?? 'local'))) === 'local') {
                return 'local';
            }
        }
        return $hasEnabled ? 'remote' : null;
    }

    /**
     * Synchronize the effective VPN mode to Core `system_settings` (`vpn_mode`)
     * and non-secret `config/vpn.php` so ExtensionLoader and CLI status reflect
     * currently enabled gateways.
     *
     * @return ?string 'local', 'remote', or null when unconfigured
     */
    public function syncEffectiveMode(): ?string
    {
        $mode = $this->resolveEffectiveMode();
        $this->syncSystemSettingMode($mode);
        $this->syncConfigFileMode($mode);
        return $mode;
    }

    /**
     * Test connectivity and measure round-trip latency against a single gateway.
     *
     * @return array{ok: bool, status: array<string, mixed>, latency_ms: float, error: ?string}
     */
    public function testGateway(int $gatewayId): array
    {
        $gw = $this->repo->findGatewayById($gatewayId);
        if ($gw === null) {
            throw new RuntimeException('VPN gateway not found.', 404);
        }
        $probe = $this->probeGatewayRow($gw);

        if ($probe['ok']) {
            $meta = ['last_seen_at' => VpnRepository::utcNow()];
            $livePubkey = trim((string)($probe['status']['public_key'] ?? ''));
            if ($livePubkey !== '' && WireGuardKeygen::isValidKey($livePubkey)) {
                $meta['server_public_key'] = $livePubkey;
            }
            $livePort = (int)($probe['status']['listen_port'] ?? 0);
            if ($livePort >= 1 && $livePort <= 65535 && (int)$gw['listen_port'] <= 0) {
                $meta['listen_port'] = $livePort;
            }
            $this->repo->updateGatewayRuntimeMeta($gatewayId, $meta);
        }

        return [
            'ok' => $probe['ok'],
            'status' => $probe['status'],
            'latency_ms' => $probe['latency_ms'],
            'error' => $probe['error'],
        ];
    }

    /**
     * Non-destructively adopt a live WireGuard gateway's public key/port and import unknown
     * live peers into `vpn_peers` (idempotent on `public_key`, unassigned until an admin assigns them).
     *
     * @return array{
     *   ok: bool,
     *   dry_run: bool,
     *   imported_count: int,
     *   existing_count: int,
     *   gateway: array<string, mixed>,
     *   peers_preview: list<array<string, mixed>>
     * }
     */
    public function adoptGateway(int $gatewayId, bool $dryRun = false): array
    {
        $gw = $this->repo->findGatewayById($gatewayId);
        if ($gw === null) {
            throw new RuntimeException('VPN gateway not found.', 404);
        }

        $driver = $this->createSingleDriver($gw);
        $snap = $driver->adopt();
        if (empty($snap['ok'])) {
            $msg = (string)($snap['message'] ?? ($snap['error'] ?? 'Daemon adopt endpoint returned an error.'));
            throw new RuntimeException('Gateway adoption failed: ' . $msg, 502);
        }

        // 1. Update gateway metadata non-destructively (pubkey, listen_port, subnet if empty).
        $livePubkey = trim((string)($snap['public_key'] ?? ''));
        $livePort = isset($snap['listen_port']) && is_numeric($snap['listen_port']) ? (int)$snap['listen_port'] : 0;
        $liveAddrCidr = trim((string)($snap['address_cidr'] ?? ''));
        $derivedSubnet = self::addressCidrToNetworkCidr($liveAddrCidr);

        if (!$dryRun) {
            $meta = ['last_seen_at' => VpnRepository::utcNow()];
            if ($livePubkey !== '' && WireGuardKeygen::isValidKey($livePubkey)) {
                $meta['server_public_key'] = $livePubkey;
            }
            if ($livePort >= 1 && $livePort <= 65535) {
                $meta['listen_port'] = $livePort;
            }
            if ($derivedSubnet !== '' && trim((string)$gw['subnet_cidr']) === '') {
                $meta['subnet_cidr'] = $derivedSubnet;
            }
            $this->repo->updateGatewayRuntimeMeta($gatewayId, $meta);
        }

        // 2. Collect both active live peers and paused peers from the daemon snapshot.
        $candidates = [];
        foreach (is_array($snap['peers'] ?? null) ? $snap['peers'] : [] as $p) {
            if (is_array($p)) {
                $p['_adopted_paused'] = 0;
                $candidates[] = $p;
            }
        }
        foreach (is_array($snap['paused_peers'] ?? null) ? $snap['paused_peers'] : [] as $p) {
            if (is_array($p)) {
                $p['_adopted_paused'] = 1;
                $candidates[] = $p;
            }
        }

        $importedCount = 0;
        $existingCount = 0;
        $preview = [];
        $dryRunUsedIps = [];
        $dryRunUsedNames = [];

        foreach ($candidates as $item) {
            $pk = trim((string)($item['public_key'] ?? ''));
            if ($pk === '' || !WireGuardKeygen::isValidKey($pk)) {
                continue;
            }
            if ($this->repo->findPeerByPublicKey($pk) !== null) {
                $existingCount++;
                $preview[] = [
                    'public_key' => $pk,
                    'status' => 'existing',
                ];
                continue;
            }

            $allowedIps = is_array($item['allowed_ips'] ?? null) ? $item['allowed_ips'] : [];
            $assignedIp = self::extractFirstIpv4($allowedIps);
            if ($assignedIp === '') {
                $assignedIp = $this->allocateNextIpWithReserved((string)$gw['subnet_cidr'], $dryRunUsedIps);
            }
            $dryRunUsedIps[$assignedIp] = true;

            $comment = trim((string)($item['comment'] ?? ''));
            $displayLabel = $comment !== '' ? substr($comment, 0, 120) : ('Adopted ' . substr($pk, 0, 8));
            $peerName = $this->generateUniquePeerNameWithReserved(
                null,
                $comment !== '' ? $comment : ('adopted-' . substr($pk, 0, 8)),
                $dryRunUsedNames
            );
            $dryRunUsedNames[$peerName] = true;
            $isPaused = !empty($item['_adopted_paused']) ? 1 : 0;
            $hasPsk = !empty($item['has_preshared_key']) ? 1 : 0;

            if (!$dryRun) {
                $this->repo->createPeer([
                    'user_id' => null,
                    'peer_name' => $peerName,
                    'display_label' => $displayLabel,
                    'device_type' => 'generic',
                    'public_key' => $pk,
                    'has_preshared_key' => $hasPsk,
                    'assigned_ip' => $assignedIp,
                    'tunnel_mode' => 'split',
                    'exclude_android_auto' => 1,
                    'is_paused' => $isPaused,
                    'notes' => 'Adopted from gateway ' . (string)$gw['slug'],
                ]);
            }
            $importedCount++;
            $preview[] = [
                'public_key' => $pk,
                'peer_name' => $peerName,
                'display_label' => $displayLabel,
                'assigned_ip' => $assignedIp,
                'is_paused' => $isPaused,
                'status' => $dryRun ? 'would_import' : 'imported',
            ];
        }

        if (!$dryRun && $importedCount > 0) {
            EventBus::trigger('vpn.peers_changed', [
                'action' => 'adopted',
                'gateway_id' => $gatewayId,
                'imported_count' => $importedCount,
            ]);
        }

        $refreshedGw = $this->repo->findGatewayById($gatewayId) ?? $gw;
        return [
            'ok' => true,
            'dry_run' => $dryRun,
            'imported_count' => $importedCount,
            'existing_count' => $existingCount,
            'gateway' => VpnRepository::sanitizeGatewayForView($refreshedGw),
            'peers_preview' => $preview,
        ];
    }

    // -------------------------------------------------------------------------
    // Generic Legacy Database Importer (SQLite or DinkyDB, idempotent on public_key)
    // -------------------------------------------------------------------------

    /**
     * Read `vpn_peers`, `vpn_settings`, and `users` from an existing legacy SQLite or DinkyDB
     * database, mapping peer owners by username/email cleanly and skipping existing public keys.
     *
     * @return array{
     *   ok: bool,
     *   dry_run: bool,
     *   source_path: string,
     *   source_driver: string,
     *   peers_found: int,
     *   peers_imported: int,
     *   peers_existing: int,
     *   peers_skipped_revoked: int,
     *   settings_imported: int,
     *   peer_details: list<array<string, mixed>>,
     *   warnings: list<string>
     * }
     */
    public function importLegacyDatabase(string $sourcePath, bool $dryRun = false): array
    {
        $cleanPath = trim($sourcePath);
        if ($cleanPath === '') {
            throw new InvalidArgumentException('Source database path is required.', 422);
        }

        [$srcConn, $sourceDriver] = $this->openLegacySourceConnection($cleanPath);
        $warnings = [];

        try {
            // 1. Load legacy users map (supports both `id` and `user_id` primary keys).
            $legacyUsers = [];
            try {
                $uStmt = $srcConn->prepare('SELECT * FROM users');
                $uStmt->execute();
                foreach ($uStmt->fetchAll(PDO::FETCH_ASSOC) as $uRow) {
                    if (!is_array($uRow)) {
                        continue;
                    }
                    $uid = (int)($uRow['id'] ?? $uRow['user_id'] ?? 0);
                    if ($uid > 0) {
                        $legacyUsers[$uid] = [
                            'username' => trim((string)($uRow['username'] ?? '')),
                            'email' => trim((string)($uRow['email'] ?? '')),
                            'display_name' => trim((string)($uRow['display_name'] ?? '')),
                        ];
                    }
                }
            } catch (\Throwable $e) {
                $warnings[] = 'Legacy users table not readable (peers will be imported unassigned): ' . $e->getMessage();
            }

            // 2. Load and map legacy `vpn_peers` rows.
            $legacyPeers = [];
            try {
                $pStmt = $srcConn->prepare('SELECT * FROM vpn_peers');
                $pStmt->execute();
                $legacyPeers = $pStmt->fetchAll(PDO::FETCH_ASSOC);
            } catch (\Throwable $e) {
                $warnings[] = 'Legacy vpn_peers table not found or unreadable: ' . $e->getMessage();
            }

            $peersImported = 0;
            $peersExisting = 0;
            $peersSkippedRevoked = 0;
            $details = [];
            $dryRunUsedIps = [];
            $dryRunUsedNames = [];

            foreach ($legacyPeers as $row) {
                if (!is_array($row)) {
                    continue;
                }
                if (!empty($row['is_revoked']) || strtolower((string)($row['status'] ?? '')) === 'revoked') {
                    $peersSkippedRevoked++;
                    continue;
                }

                $pk = trim((string)($row['public_key'] ?? ''));
                if ($pk === '' || !WireGuardKeygen::isValidKey($pk)) {
                    $warnings[] = 'Skipped legacy peer row with invalid or empty public_key.';
                    continue;
                }

                if ($this->repo->findPeerByPublicKey($pk) !== null) {
                    $peersExisting++;
                    $details[] = [
                        'public_key' => $pk,
                        'status' => 'existing',
                    ];
                    continue;
                }

                // Resolve Walkabout owner by matching legacy username or email.
                $legacyUid = isset($row['user_id']) && is_numeric($row['user_id']) ? (int)$row['user_id'] : 0;
                $legacyUser = $legacyUid > 0 ? ($legacyUsers[$legacyUid] ?? null) : null;
                $matchedUser = null;
                if (is_array($legacyUser)) {
                    $matchedUser = $this->repo->findUserByUsernameOrEmail(
                        $legacyUser['username'],
                        $legacyUser['email']
                    );
                }

                $rawLabel = trim((string)($row['display_label'] ?? $row['device_name'] ?? $row['label'] ?? $row['peer_name'] ?? ''));
                if ($rawLabel === '') {
                    $rawLabel = 'Imported ' . substr($pk, 0, 8);
                }
                $rawPeerName = trim((string)($row['peer_name'] ?? $row['device_name'] ?? $rawLabel));
                $peerName = $this->generateUniquePeerNameWithReserved(
                    $matchedUser !== null ? (string)$matchedUser['username'] : ($legacyUser['username'] ?? null),
                    $rawPeerName,
                    $dryRunUsedNames
                );
                $dryRunUsedNames[$peerName] = true;

                // Support legacy `vpn_ip` alongside `assigned_ip`, `ip_address`, and `allowed_ip`.
                $assignedIp = VpnRepository::stripCidrMask(
                    trim((string)($row['assigned_ip'] ?? $row['vpn_ip'] ?? $row['ip_address'] ?? $row['allowed_ip'] ?? ''))
                );
                if ($assignedIp === '' || isset($dryRunUsedIps[$assignedIp])) {
                    $primary = $this->repo->getPrimaryGateway();
                    $subnet = is_array($primary) ? (string)$primary['subnet_cidr'] : '10.66.66.0/24';
                    $assignedIp = $this->allocateNextIpWithReserved($subnet, $dryRunUsedIps);
                }
                $dryRunUsedIps[$assignedIp] = true;

                $rawDeviceType = strtolower(trim((string)($row['device_type'] ?? '')));
                $deviceType = ($rawDeviceType !== '' && in_array($rawDeviceType, VpnRepository::ALLOWED_DEVICE_TYPES, true))
                    ? $rawDeviceType
                    : self::guessDeviceType($rawLabel);
                $tunnelMode = strtolower(trim((string)($row['tunnel_mode'] ?? $row['mode'] ?? 'split')));
                if (!in_array($tunnelMode, ['split', 'full'], true)) {
                    $tunnelMode = 'split';
                }
                $excludeAa = array_key_exists('exclude_android_auto', $row)
                    ? (VpnRepository::toBool($row['exclude_android_auto']) ? 1 : 0)
                    : 1;
                $isPaused = !empty($row['is_paused']) || strtolower((string)($row['status'] ?? '')) === 'paused' ? 1 : 0;
                $hasPsk = array_key_exists('has_preshared_key', $row)
                    ? (VpnRepository::toBool($row['has_preshared_key']) ? 1 : 0)
                    : (trim((string)($row['preshared_key'] ?? '')) !== '' ? 1 : 0);
                $notes = trim((string)($row['notes'] ?? $row['comment'] ?? ''));
                $createdAt = trim((string)($row['created_at'] ?? ''));

                if (!$dryRun) {
                    $this->repo->createPeer([
                        'user_id' => $matchedUser !== null ? (int)$matchedUser['id'] : null,
                        'peer_name' => $peerName,
                        'display_label' => substr($rawLabel, 0, 120),
                        'device_type' => $deviceType,
                        'public_key' => $pk,
                        'has_preshared_key' => $hasPsk,
                        'assigned_ip' => $assignedIp,
                        'tunnel_mode' => $tunnelMode,
                        'exclude_android_auto' => $excludeAa,
                        'is_paused' => $isPaused,
                        'notes' => $notes,
                        'created_at' => $createdAt,
                    ]);
                }

                $peersImported++;
                $details[] = [
                    'public_key' => $pk,
                    'peer_name' => $peerName,
                    'display_label' => $rawLabel,
                    'assigned_ip' => $assignedIp,
                    'tunnel_mode' => $tunnelMode,
                    'mapped_user' => $matchedUser !== null ? (string)$matchedUser['username'] : null,
                    'legacy_user' => is_array($legacyUser) ? $legacyUser['username'] : null,
                    'status' => $dryRun ? 'would_import' : 'imported',
                ];
            }

            // 3. Load and map legacy `vpn_settings` rows (supports key/value and single-row layouts).
            $settingsMap = [];
            try {
                $sStmt = $srcConn->prepare('SELECT * FROM vpn_settings');
                $sStmt->execute();
                $sRows = $sStmt->fetchAll(PDO::FETCH_ASSOC);
                foreach ($sRows as $sRow) {
                    if (!is_array($sRow)) {
                        continue;
                    }
                    if (array_key_exists('setting_key', $sRow) || array_key_exists('key', $sRow)) {
                        $k = trim((string)($sRow['setting_key'] ?? $sRow['key'] ?? ''));
                        $v = (string)($sRow['setting_value'] ?? $sRow['value'] ?? '');
                        if (array_key_exists($k, VpnRepository::DEFAULT_SETTINGS)) {
                            $settingsMap[$k] = $v;
                        }
                    } else {
                        foreach (VpnRepository::DEFAULT_SETTINGS as $allowedKey => $_def) {
                            if (array_key_exists($allowedKey, $sRow) && $sRow[$allowedKey] !== null) {
                                $settingsMap[$allowedKey] = (string)$sRow[$allowedKey];
                            }
                        }
                    }
                }
            } catch (\Throwable) {
                // Legacy DB may not contain a vpn_settings table; safe to ignore.
            }

            $settingsImported = count($settingsMap);
            if (!$dryRun && $settingsMap !== []) {
                $this->repo->saveSettings($settingsMap);
            }
        } finally {
            if ($srcConn instanceof DinkyConnection) {
                $srcConn->close();
            }
        }

        if (!$dryRun && $peersImported > 0) {
            EventBus::trigger('vpn.peers_changed', [
                'action' => 'legacy_imported',
                'imported_count' => $peersImported,
            ]);
        }

        return [
            'ok' => true,
            'dry_run' => $dryRun,
            'source_path' => $cleanPath,
            'source_driver' => $sourceDriver,
            'peers_found' => count($legacyPeers),
            'peers_imported' => $peersImported,
            'peers_existing' => $peersExisting,
            'peers_skipped_revoked' => $peersSkippedRevoked,
            'settings_imported' => $settingsImported,
            'peer_details' => $details,
            'warnings' => $warnings,
        ];
    }

    // -------------------------------------------------------------------------
    // Validation Helpers (reused by VpnController and cli.php)
    // -------------------------------------------------------------------------

    public static function validateTransportTarget(string $mode, string $target): void
    {
        $clean = trim($target);
        if ($clean === '') {
            throw new InvalidArgumentException('Daemon transport target is required.', 422);
        }
        if (preg_match('/[\r\n\0]/', $clean) === 1) {
            throw new InvalidArgumentException('Transport target contains invalid control characters.', 422);
        }
        if ($mode === 'remote') {
            if (!str_starts_with(strtolower($clean), 'https://')) {
                throw new InvalidArgumentException('Remote gateways require an https:// daemon URL.', 422);
            }
            $parts = parse_url($clean);
            if (!is_array($parts) || empty($parts['host'])) {
                throw new InvalidArgumentException('Remote daemon URL must include a valid host.', 422);
            }
            return;
        }

        // Local mode: Unix socket (`unix://...` or `/...`) or Windows named pipe (`\\.\pipe\...`).
        $isUnix = str_starts_with($clean, 'unix://') || str_starts_with($clean, '/');
        $isPipe = str_starts_with($clean, '\\\\.\\pipe\\');
        if (!$isUnix && !$isPipe) {
            throw new InvalidArgumentException(
                'Local gateways require a unix:// socket path, absolute socket path, or \\\\.\\pipe\\ named pipe.',
                422
            );
        }
    }

    public static function normalizeTransportTarget(string $mode, string $target): string
    {
        $clean = trim($target);
        if ($mode === 'local' && str_starts_with($clean, '/')) {
            return 'unix://' . $clean;
        }
        return rtrim($clean, '/');
    }

    public static function validateEndpointHost(string $host): void
    {
        $clean = trim($host);
        if ($clean === '' || strlen($clean) > 253) {
            throw new InvalidArgumentException('Invalid endpoint host.', 422);
        }
        if (preg_match('/[\s\/\\\\:@]/', $clean) === 1) {
            throw new InvalidArgumentException('Endpoint host must be a bare hostname or IP without scheme or port.', 422);
        }
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    /**
     * Persist or clear `vpn_mode` inside Core `system_settings` when that table exists.
     */
    private function syncSystemSettingMode(?string $mode): void
    {
        $conn = $this->repo->db();
        try {
            if ($mode === null) {
                $del = $conn->prepare('DELETE FROM system_settings WHERE setting_key = :k');
                foreach (['vpn_mode', 'vpn.mode', 'module.vpn.mode'] as $staleKey) {
                    $del->execute([':k' => $staleKey]);
                }
            } else {
                $now = VpnRepository::utcNow();
                $check = $conn->prepare('SELECT 1 FROM system_settings WHERE setting_key = :k LIMIT 1');
                $check->execute([':k' => 'vpn_mode']);
                if ($check->fetchColumn() !== false) {
                    $upd = $conn->prepare(
                        'UPDATE system_settings SET setting_value = :v, updated_at = :u WHERE setting_key = :k'
                    );
                    $upd->execute([':v' => $mode, ':u' => $now, ':k' => 'vpn_mode']);
                } else {
                    $ins = $conn->prepare(
                        'INSERT INTO system_settings (setting_key, setting_value, updated_at) VALUES (:k, :v, :u)'
                    );
                    $ins->execute([':k' => 'vpn_mode', ':v' => $mode, ':u' => $now]);
                }
            }
            if (class_exists(Setting::class)) {
                Setting::reset();
            }
        } catch (\Throwable) {
            // Ignore cleanly when Core system_settings table is absent in isolated contexts.
        }
    }

    /**
     * Atomically persist or clear non-secret `mode` metadata inside `config/vpn.php`.
     */
    private function syncConfigFileMode(?string $mode): void
    {
        try {
            $cfgFile = Config::configPath('vpn.php');
        } catch (\Throwable) {
            return;
        }
        if ($cfgFile === '') {
            return;
        }

        $existing = [];
        if (is_file($cfgFile)) {
            try {
                $loaded = require $cfgFile;
                if (is_array($loaded)) {
                    $existing = $loaded;
                }
            } catch (\Throwable) {
                $existing = [];
            }
        }

        if ($mode === null) {
            unset($existing['mode']);
            if ($existing === [] || array_keys($existing) === ['updated_at']) {
                if (is_file($cfgFile)) {
                    @unlink($cfgFile);
                }
                if (function_exists('opcache_invalidate')) {
                    @opcache_invalidate($cfgFile, true);
                }
                return;
            }
            $existing['updated_at'] = gmdate('Y-m-d\TH:i:s\Z');
        } else {
            $existing['mode'] = $mode;
            $existing['updated_at'] = gmdate('Y-m-d\TH:i:s\Z');
        }

        $dir = dirname($cfgFile);
        if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
            return;
        }
        $export = "<?php\ndeclare(strict_types=1);\nreturn " . var_export($existing, true) . ";\n";
        $tmpFile = $dir . DIRECTORY_SEPARATOR . '.vpn.php.tmp.' . bin2hex(random_bytes(6));
        if (@file_put_contents($tmpFile, $export, LOCK_EX) === false) {
            return;
        }
        @chmod($tmpFile, 0640);
        if (!@rename($tmpFile, $cfgFile)) {
            @unlink($tmpFile);
            return;
        }
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate($cfgFile, true);
        }
    }

    /**
     * Enforce strict anti-IDOR ownership check on peer operations.
     *
     * @param array<string, mixed> $actorUser
     * @return array<string, mixed>
     */
    private function requireAccessiblePeer(int $peerId, array $actorUser, bool $canManageAll): array
    {
        $peer = $this->repo->findPeerById($peerId);
        if ($peer === null) {
            throw new RuntimeException('VPN peer not found.', 404);
        }
        $actorId = (int)($actorUser['id'] ?? 0);
        if (!$canManageAll && ($actorId <= 0 || (int)($peer['user_id'] ?? 0) !== $actorId)) {
            throw new RuntimeException('You do not have permission to manage this VPN peer.', 403);
        }
        return $peer;
    }

    /**
     * @param list<array<string, mixed>> $gateways
     * @return array<string, mixed>
     */
    private function selectPrimaryGateway(array $gateways): array
    {
        foreach ($gateways as $gw) {
            if (($gw['role'] ?? '') === 'primary') {
                return $gw;
            }
        }
        return $gateways[0];
    }

    /**
     * @param list<array<string, mixed>> $gateways
     * @return array<string, mixed>|null
     */
    private function selectSecondaryGateway(array $gateways, int $primaryId): ?array
    {
        foreach ($gateways as $gw) {
            if ((int)($gw['id'] ?? 0) !== $primaryId) {
                return $gw;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $primaryGw
     * @param array<string, mixed>|null $secondaryGw
     * @param array<string, mixed> $peer
     * @param array<string, string> $settings
     * @return array{
     *   config_primary: string,
     *   qr_svg_primary: string,
     *   config_secondary: ?string,
     *   qr_svg_secondary: ?string
     * }
     */
    private function renderPeerConfigs(
        array $primaryGw,
        ?array $secondaryGw,
        array $peer,
        string $privateKey,
        string $presharedKey,
        array $settings
    ): array {
        $primaryMerged = $this->applyDefaultGatewayConfig($primaryGw, $settings);
        $configPrimary = WireGuardKeygen::renderClientConfig($primaryMerged, $peer, $privateKey, $presharedKey);
        $qrPrimary = QrSvg::render($configPrimary);

        $configSecondary = null;
        $qrSecondary = null;
        if ($secondaryGw !== null) {
            $secondaryMerged = $this->applyDefaultGatewayConfig($secondaryGw, $settings);
            $secondaryPeer = $peer;
            $secondarySubnet = (string)($secondaryMerged['subnet_cidr'] ?? '');
            if ($secondarySubnet !== '' && WireGuardKeygen::isValidCidr($secondarySubnet)) {
                $secondaryPeer['assigned_ip'] = WireGuardKeygen::mapIpToSubnet(
                    (string)$peer['assigned_ip'],
                    $secondarySubnet
                );
            }
            $configSecondary = WireGuardKeygen::renderClientConfig($secondaryMerged, $secondaryPeer, $privateKey, $presharedKey);
            $qrSecondary = QrSvg::render($configSecondary);
        }

        return [
            'config_primary' => $configPrimary,
            'qr_svg_primary' => $qrPrimary,
            'config_secondary' => $configSecondary,
            'qr_svg_secondary' => $qrSecondary,
        ];
    }

    /**
     * @param array<string, mixed> $gw
     * @param array<string, string> $settings
     * @return array<string, mixed>
     */
    private function applyDefaultGatewayConfig(array $gw, array $settings): array
    {
        if (trim((string)($gw['dns_servers'] ?? '')) === '' && trim((string)($settings['default_dns'] ?? '')) !== '') {
            $gw['dns_servers'] = $settings['default_dns'];
        }
        if (trim((string)($gw['split_allowed_ips'] ?? '')) === '' && trim((string)($settings['default_split_cidrs'] ?? '')) !== '') {
            $gw['split_allowed_ips'] = $settings['default_split_cidrs'];
        }
        return $gw;
    }

    /**
     * If a gateway row does not yet have `server_public_key` stored, query live `/v1/status`
     * to discover and persist it so `.conf` rendering works immediately after setup.
     *
     * @param array<string, mixed> $gw
     * @return array<string, mixed>
     */
    private function ensureGatewayServerPublicKey(array $gw): array
    {
        $existing = trim((string)($gw['server_public_key'] ?? ''));
        if ($existing !== '' && WireGuardKeygen::isValidKey($existing)) {
            return $gw;
        }
        $probe = $this->probeGatewayRow($gw);
        $livePubkey = trim((string)($probe['status']['public_key'] ?? ''));
        if ($livePubkey !== '' && WireGuardKeygen::isValidKey($livePubkey)) {
            $gw['server_public_key'] = $livePubkey;
            $gwId = (int)($gw['id'] ?? 0);
            if ($gwId > 0) {
                $this->repo->updateGatewayRuntimeMeta($gwId, ['server_public_key' => $livePubkey]);
            }
        }
        return $gw;
    }

    /**
     * @param array<string, mixed> $gw
     */
    private function createSingleDriver(array $gw): VpnDriverInterface
    {
        if ($this->driverFactory !== null) {
            $token = $this->repo->decryptToken((string)($gw['token_encrypted'] ?? ''));
            return ($this->driverFactory)($gw, $token);
        }
        $coord = $this->buildCoordinator([$gw]);
        return $coord->driverFor($gw);
    }

    /**
     * @param array<string, mixed> $gw
     * @return array{ok: bool, health: array<string, mixed>, status: array<string, mixed>, latency_ms: float, error: ?string}
     */
    private function probeGatewayRow(array $gw): array
    {
        $t0 = hrtime(true);
        try {
            $driver = $this->createSingleDriver($gw);
            $health = $driver->health();
            $status = $driver->status();
            $latencyMs = round((hrtime(true) - $t0) / 1e6, 2);

            $ok = !empty($health['ok']) && !empty($status['ok']);
            $err = null;
            if (!$ok) {
                $err = (string)($status['message'] ?? $health['message'] ?? $status['error'] ?? $health['error'] ?? 'Gateway probe failed.');
            }
            return [
                'ok' => $ok,
                'health' => $health,
                'status' => $status,
                'latency_ms' => $latencyMs,
                'error' => $err,
            ];
        } catch (\Throwable $e) {
            return [
                'ok' => false,
                'health' => [],
                'status' => [],
                'latency_ms' => round((hrtime(true) - $t0) / 1e6, 2),
                'error' => $e->getMessage(),
            ];
        }
    }

    /**
     * Open a standalone legacy SQLite or DinkyDB connection without using raw `new PDO()`.
     *
     * @return array{0: PDO|DinkyConnection, 1: string}
     */
    private function openLegacySourceConnection(string $sourcePath): array
    {
        $isDinkyExt = str_ends_with(strtolower($sourcePath), '.dinky');

        if ($isDinkyExt) {
            $embeddedErr = null;
            if (is_file($sourcePath) && is_readable($sourcePath)) {
                try {
                    $conn = Database::createConnection([
                        'driver' => 'dinkydb',
                        'mode' => 'embedded',
                        'path' => $sourcePath,
                    ]);
                    return [$conn, 'dinkydb-embedded'];
                } catch (\Throwable $e) {
                    $embeddedErr = $e;
                }
            }
            // Fall back to DinkyDB server mode when the `.dinky` file is managed by dinkydb.service.
            $dbName = basename($sourcePath, '.dinky');
            try {
                $conn = Database::createConnection([
                    'driver' => 'dinkydb',
                    'mode' => 'server',
                    'name' => $dbName,
                ]);
                return [$conn, 'dinkydb-server'];
            } catch (\Throwable $serverErr) {
                $msg = $embeddedErr !== null
                    ? ('embedded: ' . $embeddedErr->getMessage() . '; server: ' . $serverErr->getMessage())
                    : $serverErr->getMessage();
                throw new RuntimeException("Unable to open legacy DinkyDB '{$sourcePath}': {$msg}", 422, $serverErr);
            }
        }

        if (!is_file($sourcePath) || !is_readable($sourcePath)) {
            throw new InvalidArgumentException("Source database file not found or not readable: {$sourcePath}", 422);
        }

        $conn = Database::createConnection([
            'driver' => 'sqlite',
            'path' => $sourcePath,
        ]);
        return [$conn, 'sqlite'];
    }

    /**
     * @param array<string, mixed> $fanout
     * @return list<string>
     */
    private function extractCoordinatorWarnings(array $fanout): array
    {
        if (isset($fanout['warnings']) && is_array($fanout['warnings'])) {
            return array_values(array_map('strval', $fanout['warnings']));
        }
        $warnings = [];
        $results = is_array($fanout['results'] ?? null) ? $fanout['results'] : [];
        foreach ($results as $slug => $entry) {
            if (!is_array($entry)) {
                continue;
            }
            if (empty($entry['ok'])) {
                $err = (string)($entry['error'] ?? $entry['message'] ?? 'unknown error');
                $warnings[] = $slug . ': ' . $err;
            }
        }
        return $warnings;
    }

    /**
     * @param array<string, mixed> $fanout
     */
    private function countCoordinatorSuccesses(array $fanout): int
    {
        $results = is_array($fanout['results'] ?? null) ? $fanout['results'] : [];
        $ok = 0;
        foreach ($results as $entry) {
            if (is_array($entry) && !empty($entry['ok'])) {
                $ok++;
            }
        }
        return $ok;
    }

    /**
     * Convert an interface CIDR like `10.66.66.1/24` to its network CIDR `10.66.66.0/24`.
     */
    private static function addressCidrToNetworkCidr(string $addrCidr): string
    {
        $parts = explode('/', trim($addrCidr), 2);
        if (count($parts) !== 2 || !ctype_digit($parts[1])) {
            return '';
        }
        $prefix = (int)$parts[1];
        $long = ip2long($parts[0]);
        if ($long === false || $prefix < 8 || $prefix > 30) {
            return '';
        }
        $mask = (~((1 << (32 - $prefix)) - 1)) & 0xFFFFFFFF;
        $net = long2ip(($long & $mask) & 0xFFFFFFFF);
        return $net !== false ? ($net . '/' . $prefix) : '';
    }

    /**
     * @param list<mixed> $allowedIps
     */
    private static function extractFirstIpv4(array $allowedIps): string
    {
        foreach ($allowedIps as $entry) {
            $ip = VpnRepository::stripCidrMask(trim((string)$entry));
            if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                return $ip;
            }
        }
        return '';
    }

    /**
     * Allocate the next unused IPv4 host address while also skipping in-memory reserved IPs
     * (prevents duplicate fallback previews during `--dry-run` adopt/import loops).
     *
     * @param array<string, bool> $reservedIps
     */
    private function allocateNextIpWithReserved(string $subnetCidr, array $reservedIps): string
    {
        $parts = explode('/', trim($subnetCidr), 2);
        if (count($parts) !== 2 || !ctype_digit($parts[1])) {
            return $this->repo->allocateNextIp($subnetCidr);
        }
        $prefix = (int)$parts[1];
        $baseLong = ip2long($parts[0]);
        if ($baseLong === false || $prefix < 16 || $prefix > 30) {
            return $this->repo->allocateNextIp($subnetCidr);
        }

        $mask = (~((1 << (32 - $prefix)) - 1)) & 0xFFFFFFFF;
        $network = ($baseLong & $mask) & 0xFFFFFFFF;
        $broadcast = ($network | (~$mask & 0xFFFFFFFF)) & 0xFFFFFFFF;

        $used = $reservedIps;
        foreach ($this->repo->listAllPeers() as $existingPeer) {
            $clean = VpnRepository::stripCidrMask((string)($existingPeer['assigned_ip'] ?? ''));
            if ($clean !== '') {
                $used[$clean] = true;
            }
        }

        for ($ipLong = $network + 2; $ipLong <= $broadcast - 1; $ipLong++) {
            $candidate = long2ip($ipLong);
            if ($candidate !== false && !isset($used[$candidate])) {
                return $candidate;
            }
        }
        throw new RuntimeException("VPN subnet {$subnetCidr} has no available IP addresses.", 409);
    }

    /**
     * Generate a collision-safe peer slug while avoiding names already reserved in-memory during `--dry-run`.
     *
     * @param array<string, bool> $reservedNames
     */
    private function generateUniquePeerNameWithReserved(
        ?string $username,
        string $displayLabel,
        array $reservedNames
    ): string {
        $base = $this->repo->generateUniquePeerName($username, $displayLabel);
        if (!isset($reservedNames[$base])) {
            return $base;
        }
        $suffix = 2;
        while (true) {
            $tag = '-' . $suffix;
            $candidate = substr($base, 0, 100 - strlen($tag)) . $tag;
            if (!isset($reservedNames[$candidate]) && $this->repo->findPeerByName($candidate) === null) {
                return $candidate;
            }
            $suffix++;
            if ($suffix > 9999) {
                throw new RuntimeException('Unable to allocate a unique peer name.', 500);
            }
        }
    }

    private static function guessDeviceType(string $label): string
    {
        $lower = strtolower($label);
        if (str_contains($lower, 'pixel') || str_contains($lower, 'android') || str_contains($lower, 'galaxy')) {
            return 'android';
        }
        if (str_contains($lower, 'iphone') || str_contains($lower, 'ipad') || str_contains($lower, 'ios')) {
            return 'ios';
        }
        if (str_contains($lower, 'mac') || str_contains($lower, 'osx')) {
            return 'macos';
        }
        if (str_contains($lower, 'win') || str_contains($lower, 'surface')) {
            return 'windows';
        }
        if (str_contains($lower, 'linux') || str_contains($lower, 'ubuntu') || str_contains($lower, 'debian')) {
            return 'linux';
        }
        return 'generic';
    }
}
