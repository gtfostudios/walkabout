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

    private ?PiaClient $piaClient;

    /**
     * @param (Closure(array<string, mixed>, string): VpnDriverInterface)|null $driverFactory
     */
    public function __construct(
        ?VpnRepository $repo = null,
        ?Closure $driverFactory = null,
        ?PiaClient $piaClient = null
    ) {
        $this->repo = $repo ?? new VpnRepository();
        $this->driverFactory = $driverFactory;
        $this->piaClient = $piaClient;
    }

    private function piaClient(): PiaClient
    {
        return $this->piaClient ??= new PiaClient();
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

        $warnings = array_values(array_merge($warnings, $this->syncRoutingRulesIfNeeded()));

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

        $warnings = array_values(array_merge($warnings, $this->syncRoutingRulesIfNeeded()));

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

        $warnings = array_values(array_merge($warnings, $this->syncRoutingRulesIfNeeded()));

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

        $warnings = array_values(array_merge($warnings, $this->syncRoutingRulesIfNeeded()));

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

        $warnings = array_values(array_merge($warnings, $this->syncRoutingRulesIfNeeded()));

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

        $this->syncRoutingRulesIfNeeded();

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
            $warnings = array_merge($warnings, $this->syncRoutingRulesIfNeeded());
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
    // Upstream VPN Providers & Policy-Based Smart Routing
    // -------------------------------------------------------------------------

    /**
     * @return array<string, array{
     *     slug: string,
     *     name: string,
     *     auth_mode: string,
     *     description: string,
     *     docs_hint: string
     * }>
     */
    public function getProviderCatalog(): array
    {
        return UpstreamProviderCatalog::providers();
    }

    /**
     * @return array<string, array{
     *     slug: string,
     *     name: string,
     *     category: string,
     *     description: string,
     *     domains: list<string>,
     *     cidrs: list<string>
     * }>
     */
    public function getServicePresets(): array
    {
        return UpstreamProviderCatalog::servicePresets();
    }

    /**
     * List all configured upstream VPN tunnels sanitized for views/APIs and enriched
     * with live daemon status (degrades gracefully when gateways are offline).
     *
     * @return list<array<string, mixed>>
     */
    public function listUpstreamsWithStatus(): array
    {
        $rows = $this->repo->listUpstreams(false);
        $liveBySlug = [];

        if ($rows !== []) {
            $gateways = $this->repo->listGateways(true);
            if ($gateways !== []) {
                try {
                    $live = $this->buildCoordinator($gateways)->listUpstreams();
                    $liveBySlug = is_array($live['upstreams_by_slug'] ?? null) ? $live['upstreams_by_slug'] : [];
                } catch (\Throwable) {
                    // Degrade gracefully when gateways are unreachable or older than v0.3.
                }
            }
        }

        $out = [];
        foreach ($rows as $row) {
            $secrets = $this->repo->decryptUpstreamSecrets((string)($row['credentials_encrypted'] ?? ''));
            $configuredGateways = [];
            if (isset($secrets['gateway_configs']) && is_array($secrets['gateway_configs'])) {
                foreach ($secrets['gateway_configs'] as $gwKey => $gwCfg) {
                    if (is_string($gwKey) && is_array($gwCfg) && !empty($gwCfg['private_key'])) {
                        $configuredGateways[] = strtolower(trim($gwKey));
                    }
                }
            }
            $sanitized = VpnRepository::sanitizeUpstream($row);
            $sanitized['configured_gateways'] = array_values(array_unique($configuredGateways));
            $slug = (string)$sanitized['slug'];
            $liveStatus = is_array($liveBySlug[$slug] ?? null) ? $liveBySlug[$slug] : null;

            $sanitized['online'] = is_array($liveStatus) ? !empty($liveStatus['online']) : false;
            $sanitized['running'] = is_array($liveStatus) ? !empty($liveStatus['running']) : false;
            $sanitized['rx_bytes'] = is_array($liveStatus) ? (int)($liveStatus['rx_bytes'] ?? 0) : 0;
            $sanitized['tx_bytes'] = is_array($liveStatus) ? (int)($liveStatus['tx_bytes'] ?? 0) : 0;
            $sanitized['latest_handshake'] = is_array($liveStatus) ? (int)($liveStatus['latest_handshake'] ?? 0) : 0;
            $sanitized['gateways'] = is_array($liveStatus) && is_array($liveStatus['gateways'] ?? null)
                ? $liveStatus['gateways']
                : [];
            $out[] = $sanitized;
        }

        return $out;
    }

    /**
     * Fetch WireGuard-capable PIA regions, caching the JSON payload in `vpn_settings`
     * (`pia_regions_cache`) for 1 hour unless `$forceRefresh` is true.
     *
     * @return list<array{
     *     id: string,
     *     name: string,
     *     country: string,
     *     wg_ip: string,
     *     wg_cn: string,
     *     meta_ip: string,
     *     meta_cn: string
     * }>
     */
    public function fetchPiaRegions(bool $forceRefresh = false): array
    {
        if (!$forceRefresh) {
            $cachedRaw = $this->repo->getSetting('pia_regions_cache', '');
            if ($cachedRaw !== '') {
                try {
                    $cached = \json_decode($cachedRaw, true, 32, JSON_THROW_ON_ERROR);
                    if (
                        is_array($cached)
                        && isset($cached['fetched_at'], $cached['regions'])
                        && is_int($cached['fetched_at'])
                        && is_array($cached['regions'])
                        && $cached['regions'] !== []
                        && (time() - $cached['fetched_at']) < 3600
                    ) {
                        return array_values($cached['regions']);
                    }
                } catch (\JsonException) {
                    // Corrupt cache entry: refresh below.
                }
            }
        }

        $regions = $this->piaClient()->fetchRegions();
        $cachePayload = \json_encode([
            'fetched_at' => time(),
            'regions' => $regions,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
        $this->repo->setSetting('pia_regions_cache', $cachePayload);

        return $regions;
    }

    /**
     * Create or update an upstream VPN provider (PIA native API, WireGuard `.conf` paste,
     * or manual WireGuard fields), persist encrypted credentials, push to enabled gateways,
     * and re-sync policy-based routing rules.
     *
     * @param array<string, mixed> $input
     * @return array{
     *     upstream: array<string, mixed>,
     *     sync: array<string, mixed>,
     *     routing_sync: array<string, mixed>
     * }
     */
    public function saveUpstream(array $input): array
    {
        // 1. Locate existing upstream (when editing) and validate provider & metadata
        $id = isset($input['id']) && is_numeric($input['id']) ? (int)$input['id'] : 0;
        $rawSlug = strtolower(trim((string)($input['slug'] ?? '')));
        $existing = null;
        if ($id > 0) {
            $existing = $this->repo->findUpstreamById($id);
            if ($existing === null) {
                throw new RuntimeException('Upstream VPN provider not found.', 404);
            }
        } elseif ($rawSlug !== '') {
            $existing = $this->repo->findUpstreamBySlug($rawSlug);
        }

        $provider = strtolower(trim((string)($input['provider'] ?? ($existing['provider'] ?? 'custom'))));
        if (!UpstreamProviderCatalog::isValidProvider($provider)) {
            throw new InvalidArgumentException("Unsupported upstream VPN provider '{$provider}'.", 422);
        }

        $name = trim((string)($input['name'] ?? ($existing['name'] ?? '')));
        if ($name === '' || strlen($name) > 160) {
            throw new InvalidArgumentException('Upstream name is required and must be 160 characters or fewer.', 422);
        }

        $tableId = isset($input['table_id']) && is_numeric($input['table_id']) && (int)$input['table_id'] > 0
            ? (int)$input['table_id']
            : ($existing !== null ? (int)$existing['table_id'] : $this->repo->allocateTableId());
        if ($tableId < 200 || $tableId > 250) {
            throw new InvalidArgumentException('Upstream routing table_id must be between 200 and 250.', 422);
        }

        $interfaceName = trim((string)($input['interface_name'] ?? ($existing['interface_name'] ?? '')));
        if ($interfaceName === '') {
            $interfaceName = 'wgu' . $tableId;
        }
        if (!WireGuardKeygen::isValidInterfaceName($interfaceName)) {
            throw new InvalidArgumentException("Invalid upstream WireGuard interface name '{$interfaceName}'.", 422);
        }
        $allGateways = $this->repo->listGateways(false);
        foreach ($allGateways as $gw) {
            if (strcasecmp((string)($gw['interface_name'] ?? ''), $interfaceName) === 0) {
                throw new InvalidArgumentException(
                    "Upstream interface '{$interfaceName}' conflicts with primary gateway interface.",
                    422
                );
            }
        }

        // Resolve gateway placement mode to prevent dual-gateway WireGuard key contention.
        $rawGwConfigsInput = isset($input['gateway_wg_configs']) && is_array($input['gateway_wg_configs'])
            ? $input['gateway_wg_configs']
            : [];
        $hasSecondaryConfInput = false;
        foreach ($rawGwConfigsInput as $gwConfVal) {
            if (is_string($gwConfVal) && trim($gwConfVal) !== '' && trim($gwConfVal) !== '__clear__') {
                $hasSecondaryConfInput = true;
                break;
            }
        }

        $rawGatewayMode = array_key_exists('gateway_mode', $input)
            ? strtolower(trim((string)($input['gateway_mode'] ?? '')))
            : '';
        if ($rawGatewayMode !== '') {
            if (!in_array($rawGatewayMode, ['primary_only', 'per_gateway', 'gateway'], true)) {
                throw new InvalidArgumentException(
                    "Invalid gateway_mode '{$rawGatewayMode}'; expected primary_only, per_gateway, or gateway.",
                    422
                );
            }
            $gatewayMode = $rawGatewayMode;
        } elseif ($existing !== null) {
            $gatewayMode = (string)($existing['gateway_mode'] ?? 'primary_only');
        } elseif ($provider === 'pia' || $hasSecondaryConfInput) {
            $gatewayMode = 'per_gateway';
        } else {
            $gatewayMode = 'primary_only';
        }

        $gatewaySlug = array_key_exists('gateway_slug', $input)
            ? strtolower(trim((string)($input['gateway_slug'] ?? '')))
            : (string)($existing['gateway_slug'] ?? '');
        if ($gatewayMode === 'gateway') {
            if ($gatewaySlug === '') {
                throw new InvalidArgumentException('A target gateway_slug is required when gateway_mode is gateway.', 422);
            }
            $matchedGw = false;
            foreach ($allGateways as $gw) {
                if (strtolower(trim((string)($gw['slug'] ?? ''))) === $gatewaySlug) {
                    $matchedGw = true;
                    break;
                }
            }
            if (!$matchedGw) {
                throw new InvalidArgumentException("Target gateway '{$gatewaySlug}' does not exist.", 422);
            }
        } else {
            $gatewaySlug = '';
        }

        $enabledGateways = $this->repo->listGateways(true);

        $existingSecrets = $existing !== null
            ? $this->repo->decryptUpstreamSecrets((string)($existing['credentials_encrypted'] ?? ''))
            : [];

        $regionId = trim((string)($input['region_id'] ?? ($existing['region_id'] ?? '')));
        $regionName = trim((string)($input['region_name'] ?? ($existing['region_name'] ?? '')));
        $endpoint = trim((string)($input['endpoint'] ?? ($existing['endpoint'] ?? '')));
        $addressCidr = trim((string)($input['address_cidr'] ?? ($existing['address_cidr'] ?? '')));
        $peerPublicKey = trim((string)($input['peer_public_key'] ?? ($existing['peer_public_key'] ?? '')));
        $dnsList = array_key_exists('dns_servers', $input)
            ? UpstreamProviderCatalog::parseDnsServersList($input['dns_servers'])
            : UpstreamProviderCatalog::parseDnsServersList((string)($existing['dns_servers'] ?? ''));
        $mtu = isset($input['mtu']) && is_numeric($input['mtu']) && (int)$input['mtu'] > 0
            ? (int)$input['mtu']
            : (int)($existing['mtu'] ?? 1420);
        $keepalive = isset($input['persistent_keepalive']) && $input['persistent_keepalive'] !== '' && $input['persistent_keepalive'] !== null
            ? (int)$input['persistent_keepalive']
            : (isset($existingSecrets['persistent_keepalive']) ? (int)$existingSecrets['persistent_keepalive'] : 25);

        $secrets = $existingSecrets;

        // 2. Resolve WireGuard config & secrets based on provider mode (PIA API vs .conf paste vs manual)
        if ($provider === 'pia') {
            $piaUser = trim((string)($input['pia_username'] ?? ''));
            if ($piaUser === '') {
                $piaUser = trim((string)($existingSecrets['pia_username'] ?? ''));
            }
            $piaPass = (string)($input['pia_password'] ?? '');
            if ($piaPass === '') {
                $piaPass = (string)($existingSecrets['pia_password'] ?? '');
            }

            $existingGwConfigs = isset($existingSecrets['gateway_configs']) && is_array($existingSecrets['gateway_configs'])
                ? $existingSecrets['gateway_configs']
                : [];
            $missingHaGwKey = $gatewayMode === 'per_gateway' && count($enabledGateways) > 1 && (static function () use ($enabledGateways, $existingGwConfigs): bool {
                foreach ($enabledGateways as $gw) {
                    $gwSlugKey = strtolower(trim((string)($gw['slug'] ?? '')));
                    if ($gwSlugKey !== '' && empty($existingGwConfigs[$gwSlugKey]['private_key'])) {
                        return true;
                    }
                }
                return false;
            })();

            $needsProvision = $existing === null
                || ($existing['provider'] ?? '') !== 'pia'
                || trim((string)($input['pia_username'] ?? '')) !== ''
                || (string)($input['pia_password'] ?? '') !== ''
                || ($regionId !== '' && strcasecmp($regionId, (string)($existing['region_id'] ?? '')) !== 0)
                || empty($existingSecrets['private_key'])
                || $missingHaGwKey;

            if ($needsProvision) {
                if ($piaUser === '' || $piaPass === '' || $regionId === '') {
                    throw new InvalidArgumentException(
                        'PIA provisioning requires pia_username, pia_password, and region_id.',
                        422
                    );
                }
                $cachedRegions = null;
                try {
                    $cachedRegions = $this->fetchPiaRegions(false);
                } catch (\Throwable) {
                    $cachedRegions = null;
                }

                // In per_gateway HA mode, mint a distinct PIA WireGuard keypair per enabled gateway so
                // multiple gateways (e.g. primary + secondary) never contend on the same WireGuard session.
                $targetGwSlugs = [];
                if ($gatewayMode === 'per_gateway' && $enabledGateways !== []) {
                    foreach ($enabledGateways as $gw) {
                        $s = strtolower(trim((string)($gw['slug'] ?? '')));
                        if ($s !== '') {
                            $targetGwSlugs[] = $s;
                        }
                    }
                }

                $gwConfigs = [];
                $primaryProv = null;
                if ($targetGwSlugs !== []) {
                    foreach ($targetGwSlugs as $idx => $gwSlugKey) {
                        $prov = $this->piaClient()->provision($piaUser, $piaPass, $regionId, $cachedRegions);
                        if ($idx === 0) {
                            $primaryProv = $prov;
                        }
                        $gwConfigs[$gwSlugKey] = [
                            'private_key' => $prov['private_key'],
                            'preshared_key' => null,
                            'address_cidr' => $prov['address_cidr'],
                            'peer_public_key' => $prov['peer_public_key'],
                            'endpoint' => $prov['endpoint'],
                            'dns_servers' => $prov['dns_servers'],
                            'mtu' => $mtu,
                            'persistent_keepalive' => $keepalive,
                            'pia_token' => $prov['token'],
                            'pia_token_expires_at' => $prov['token_expires_at'],
                            'pia_server_cn' => $prov['server_cn'],
                            'pia_wg_ip' => $prov['wg_ip'],
                        ];
                    }
                } else {
                    $primaryProv = $this->piaClient()->provision($piaUser, $piaPass, $regionId, $cachedRegions);
                }

                $endpoint = $primaryProv['endpoint'];
                $addressCidr = $primaryProv['address_cidr'];
                $peerPublicKey = $primaryProv['peer_public_key'];
                $dnsList = $primaryProv['dns_servers'];
                $regionId = $primaryProv['region_id'];
                $regionName = $regionName !== '' ? $regionName : $primaryProv['region_name'];

                $secrets = [
                    'private_key' => $primaryProv['private_key'],
                    'preshared_key' => null,
                    'persistent_keepalive' => $keepalive,
                    'pia_username' => $piaUser,
                    'pia_password' => $piaPass,
                    'pia_token' => $primaryProv['token'],
                    'pia_token_expires_at' => $primaryProv['token_expires_at'],
                    'pia_server_cn' => $primaryProv['server_cn'],
                    'pia_wg_ip' => $primaryProv['wg_ip'],
                    'gateway_configs' => $gwConfigs,
                ];
            }
        } elseif (isset($input['wg_config']) && is_string($input['wg_config']) && trim($input['wg_config']) !== '') {
            $parsed = UpstreamProviderCatalog::parseWireGuardConfig($input['wg_config']);
            $endpoint = $parsed['endpoint'];
            $addressCidr = $parsed['address_cidr'];
            $peerPublicKey = $parsed['peer_public_key'];
            $dnsList = $parsed['dns_servers'];
            $mtu = $parsed['mtu'];
            $keepalive = $parsed['persistent_keepalive'] ?? 25;

            $secrets = [
                'private_key' => $parsed['private_key'],
                'preshared_key' => $parsed['preshared_key'],
                'persistent_keepalive' => $keepalive,
                'gateway_configs' => isset($existingSecrets['gateway_configs']) && is_array($existingSecrets['gateway_configs'])
                    ? $existingSecrets['gateway_configs']
                    : [],
            ];
        } else {
            $privateKey = trim((string)($input['private_key'] ?? ''));
            if ($privateKey === '') {
                $privateKey = trim((string)($existingSecrets['private_key'] ?? ''));
            }
            if (!WireGuardKeygen::isValidKey($privateKey)) {
                throw new InvalidArgumentException('A valid WireGuard private_key or wg_config is required.', 422);
            }

            $presharedKey = isset($existingSecrets['preshared_key']) && is_string($existingSecrets['preshared_key'])
                ? $existingSecrets['preshared_key']
                : null;
            if (array_key_exists('preshared_key', $input)) {
                $rawPsk = trim((string)($input['preshared_key'] ?? ''));
                if ($rawPsk === '') {
                    $presharedKey = null;
                } elseif (!WireGuardKeygen::isValidKey($rawPsk)) {
                    throw new InvalidArgumentException('Invalid WireGuard preshared_key.', 422);
                } else {
                    $presharedKey = $rawPsk;
                }
            }

            if (!WireGuardKeygen::isValidKey($peerPublicKey)) {
                throw new InvalidArgumentException('A valid WireGuard peer_public_key is required.', 422);
            }
            if (!WireGuardKeygen::isValidCidr($addressCidr)) {
                throw new InvalidArgumentException('A valid WireGuard address_cidr is required.', 422);
            }
            $endpoint = UpstreamProviderCatalog::validateEndpoint($endpoint);

            $secrets = [
                'private_key' => $privateKey,
                'preshared_key' => $presharedKey,
                'persistent_keepalive' => $keepalive,
                'gateway_configs' => isset($existingSecrets['gateway_configs']) && is_array($existingSecrets['gateway_configs'])
                    ? $existingSecrets['gateway_configs']
                    : [],
            ];
        }

        // Parse optional per-gateway WireGuard .conf overrides for static providers (e.g. Proton/Mullvad Key #2 on secondary).
        if ($provider !== 'pia' && $rawGwConfigsInput !== []) {
            $gwConfigs = isset($secrets['gateway_configs']) && is_array($secrets['gateway_configs'])
                ? $secrets['gateway_configs']
                : [];
            foreach ($rawGwConfigsInput as $gwSlugRaw => $rawConf) {
                $gwKey = strtolower(trim((string)$gwSlugRaw));
                if ($gwKey === '') {
                    continue;
                }
                if ($rawConf === null || (is_string($rawConf) && trim($rawConf) === '__clear__')) {
                    unset($gwConfigs[$gwKey]);
                    continue;
                }
                if (!is_string($rawConf) || trim($rawConf) === '') {
                    continue;
                }
                $parsedGw = UpstreamProviderCatalog::parseWireGuardConfig($rawConf);
                $gwConfigs[$gwKey] = [
                    'private_key' => $parsedGw['private_key'],
                    'preshared_key' => $parsedGw['preshared_key'],
                    'address_cidr' => $parsedGw['address_cidr'],
                    'peer_public_key' => $parsedGw['peer_public_key'],
                    'endpoint' => $parsedGw['endpoint'],
                    'dns_servers' => $parsedGw['dns_servers'],
                    'mtu' => $parsedGw['mtu'],
                    'persistent_keepalive' => $parsedGw['persistent_keepalive'] ?? 25,
                ];
            }
            $secrets['gateway_configs'] = $gwConfigs;
        }

        if ($mtu < 576 || $mtu > 9000) {
            throw new InvalidArgumentException('Upstream MTU must be between 576 and 9000.', 422);
        }

        $killSwitch = array_key_exists('kill_switch', $input)
            ? VpnRepository::toBool($input['kill_switch'])
            : ($existing !== null ? !empty($existing['kill_switch']) : true);
        $isEnabled = array_key_exists('is_enabled', $input)
            ? VpnRepository::toBool($input['is_enabled'])
            : ($existing !== null ? !empty($existing['is_enabled']) : true);

        // 3. Persist encrypted upstream row in database
        $saved = $this->repo->upsertUpstream([
            'id' => $existing !== null ? (int)$existing['id'] : null,
            'slug' => $rawSlug !== '' ? $rawSlug : ($existing['slug'] ?? ''),
            'name' => $name,
            'provider' => $provider,
            'protocol' => 'wireguard',
            'region_id' => $regionId,
            'region_name' => $regionName,
            'interface_name' => $interfaceName,
            'table_id' => $tableId,
            'endpoint' => $endpoint,
            'address_cidr' => $addressCidr,
            'peer_public_key' => $peerPublicKey,
            'dns_servers' => implode(', ', $dnsList),
            'mtu' => $mtu,
            'secrets' => $secrets,
            'gateway_mode' => $gatewayMode,
            'gateway_slug' => $gatewaySlug,
            'kill_switch' => $killSwitch ? 1 : 0,
            'is_enabled' => $isEnabled ? 1 : 0,
        ]);

        // 4. Push tunnel config to enabled gateways and record sync status
        $gwSync = $this->pushUpstreamToGateways($saved, $secrets);
        $this->recordUpstreamSyncOutcome((int)$saved['id'], $gwSync, $isEnabled);

        // 5. Re-sync policy-based routing rules across gateways
        $routingSync = $this->syncAllRoutingRules();

        $reloaded = $this->repo->findUpstreamById((int)$saved['id']) ?? $saved;
        return [
            'upstream' => VpnRepository::sanitizeUpstream($reloaded),
            'sync' => $gwSync,
            'routing_sync' => $routingSync,
        ];
    }

    /**
     * Enable or disable an upstream tunnel and synchronize gateways + routing rules.
     *
     * @return array{
     *     upstream: array<string, mixed>,
     *     sync: array<string, mixed>,
     *     routing_sync: array<string, mixed>
     * }
     */
    public function toggleUpstream(int $upstreamId, bool $enabled): array
    {
        $existing = $this->repo->findUpstreamById($upstreamId);
        if ($existing === null) {
            throw new RuntimeException('Upstream VPN provider not found.', 404);
        }

        $updated = $this->repo->upsertUpstream([
            'id' => $upstreamId,
            'is_enabled' => $enabled ? 1 : 0,
        ]);

        $secrets = $this->repo->decryptUpstreamSecrets((string)($updated['credentials_encrypted'] ?? ''));
        $gwSync = $this->pushUpstreamToGateways($updated, $secrets);
        $this->recordUpstreamSyncOutcome($upstreamId, $gwSync, $enabled);

        $routingSync = $this->syncAllRoutingRules();
        $reloaded = $this->repo->findUpstreamById($upstreamId) ?? $updated;

        return [
            'upstream' => VpnRepository::sanitizeUpstream($reloaded),
            'sync' => $gwSync,
            'routing_sync' => $routingSync,
        ];
    }

    /**
     * Re-provision a PIA upstream keypair/token (or re-push a static WireGuard upstream config)
     * to all enabled gateways.
     *
     * @return array{
     *     upstream: array<string, mixed>,
     *     sync: array<string, mixed>,
     *     routing_sync: array<string, mixed>
     * }
     */
    public function refreshUpstream(int $upstreamId): array
    {
        $upstream = $this->repo->findUpstreamById($upstreamId);
        if ($upstream === null) {
            throw new RuntimeException('Upstream VPN provider not found.', 404);
        }

        $secrets = $this->repo->decryptUpstreamSecrets((string)($upstream['credentials_encrypted'] ?? ''));

        if (($upstream['provider'] ?? '') === 'pia') {
            $piaUser = trim((string)($secrets['pia_username'] ?? ''));
            $piaPass = (string)($secrets['pia_password'] ?? '');
            $regionId = trim((string)($upstream['region_id'] ?? ''));
            if ($piaUser === '' || $piaPass === '' || $regionId === '') {
                throw new InvalidArgumentException(
                    'Stored PIA credentials or region_id are missing; edit the upstream to re-enter them.',
                    422
                );
            }

            $cachedRegions = null;
            try {
                $cachedRegions = $this->fetchPiaRegions(false);
            } catch (\Throwable) {
                $cachedRegions = null;
            }
            $enabledGateways = $this->repo->listGateways(true);
            $gatewayMode = (string)($upstream['gateway_mode'] ?? 'per_gateway');
            $keepalive = isset($secrets['persistent_keepalive']) ? (int)$secrets['persistent_keepalive'] : 25;
            $mtu = (int)($upstream['mtu'] ?? 1420);

            $targetGwSlugs = [];
            if ($gatewayMode === 'per_gateway' && $enabledGateways !== []) {
                foreach ($enabledGateways as $gw) {
                    $s = strtolower(trim((string)($gw['slug'] ?? '')));
                    if ($s !== '') {
                        $targetGwSlugs[] = $s;
                    }
                }
            }

            $gwConfigs = [];
            $primaryProv = null;
            if ($targetGwSlugs !== []) {
                foreach ($targetGwSlugs as $idx => $gwSlugKey) {
                    $prov = $this->piaClient()->provision($piaUser, $piaPass, $regionId, $cachedRegions);
                    if ($idx === 0) {
                        $primaryProv = $prov;
                    }
                    $gwConfigs[$gwSlugKey] = [
                        'private_key' => $prov['private_key'],
                        'preshared_key' => null,
                        'address_cidr' => $prov['address_cidr'],
                        'peer_public_key' => $prov['peer_public_key'],
                        'endpoint' => $prov['endpoint'],
                        'dns_servers' => $prov['dns_servers'],
                        'mtu' => $mtu,
                        'persistent_keepalive' => $keepalive,
                        'pia_token' => $prov['token'],
                        'pia_token_expires_at' => $prov['token_expires_at'],
                        'pia_server_cn' => $prov['server_cn'],
                        'pia_wg_ip' => $prov['wg_ip'],
                    ];
                }
            } else {
                $primaryProv = $this->piaClient()->provision($piaUser, $piaPass, $regionId, $cachedRegions);
            }

            $secrets['private_key'] = $primaryProv['private_key'];
            $secrets['pia_token'] = $primaryProv['token'];
            $secrets['pia_token_expires_at'] = $primaryProv['token_expires_at'];
            $secrets['pia_server_cn'] = $primaryProv['server_cn'];
            $secrets['pia_wg_ip'] = $primaryProv['wg_ip'];
            $secrets['gateway_configs'] = $gwConfigs;

            $upstream = $this->repo->upsertUpstream([
                'id' => $upstreamId,
                'endpoint' => $primaryProv['endpoint'],
                'address_cidr' => $primaryProv['address_cidr'],
                'peer_public_key' => $primaryProv['peer_public_key'],
                'dns_servers' => implode(', ', $primaryProv['dns_servers']),
                'region_id' => $primaryProv['region_id'],
                'region_name' => $upstream['region_name'] !== '' ? $upstream['region_name'] : $primaryProv['region_name'],
                'secrets' => $secrets,
            ]);
        }

        $gwSync = $this->pushUpstreamToGateways($upstream, $secrets);
        $this->recordUpstreamSyncOutcome($upstreamId, $gwSync, !empty($upstream['is_enabled']));

        $routingSync = $this->syncAllRoutingRules();
        $reloaded = $this->repo->findUpstreamById($upstreamId) ?? $upstream;

        return [
            'upstream' => VpnRepository::sanitizeUpstream($reloaded),
            'sync' => $gwSync,
            'routing_sync' => $routingSync,
        ];
    }

    /**
     * Refresh enabled PIA upstreams whose 24-hour key/token expires within 4 hours
     * (or all enabled PIA upstreams when `$force` is true).
     *
     * @return array{ok: bool, checked: int, refreshed: int, skipped: int, errors: list<string>}
     */
    public function refreshPiaUpstreams(bool $force = false): array
    {
        $upstreams = $this->repo->listUpstreams(true);
        $checked = 0;
        $refreshed = 0;
        $skipped = 0;
        $errors = [];

        foreach ($upstreams as $u) {
            if (($u['provider'] ?? '') !== 'pia') {
                continue;
            }
            $checked++;

            $secrets = $this->repo->decryptUpstreamSecrets((string)($u['credentials_encrypted'] ?? ''));
            $expiresAt = trim((string)($secrets['pia_token_expires_at'] ?? ''));
            $expiresTs = $expiresAt !== '' ? strtotime($expiresAt) : false;

            $needsRefresh = $force
                || $expiresTs === false
                || ($expiresTs - time()) <= 14400; // <= 4 hours remaining

            if (!$needsRefresh) {
                $skipped++;
                continue;
            }

            try {
                $this->refreshUpstream((int)$u['id']);
                $refreshed++;
            } catch (\Throwable $e) {
                $errMsg = (string)$u['slug'] . ': ' . $e->getMessage();
                $errors[] = $errMsg;
                $this->repo->updateUpstreamStatus(
                    (int)$u['id'],
                    $u['last_connected_at'] ?? null,
                    $e->getMessage()
                );
            }
        }

        return [
            'ok' => $errors === [],
            'checked' => $checked,
            'refreshed' => $refreshed,
            'skipped' => $skipped,
            'errors' => $errors,
        ];
    }

    /**
     * Delete an upstream tunnel from gateways, remove its routing rules, and re-sync gateways.
     *
     * @return array{deleted: bool, slug: string, sync: array<string, mixed>, routing_sync: array<string, mixed>}
     */
    public function deleteUpstream(int $upstreamId): array
    {
        $upstream = $this->repo->findUpstreamById($upstreamId);
        if ($upstream === null) {
            throw new RuntimeException('Upstream VPN provider not found.', 404);
        }

        $slug = (string)$upstream['slug'];
        $gateways = $this->repo->listGateways(true);
        $gwSync = ['ok' => true, 'all_ok' => true, 'results' => [], 'warnings' => []];
        if ($gateways !== []) {
            $gwSync = $this->buildCoordinator($gateways)->removeUpstream($slug);
        }

        $this->repo->deleteRoutingRulesByUpstream($upstreamId);
        $deleted = $this->repo->deleteUpstream($upstreamId);
        $routingSync = $this->syncAllRoutingRules();

        return [
            'deleted' => $deleted,
            'slug' => $slug,
            'sync' => $gwSync,
            'routing_sync' => $routingSync,
        ];
    }

    /**
     * List routing rules visible for `$userId` (or all rules when `$userId` is null).
     *
     * @return list<array<string, mixed>>
     */
    public function listRoutingRules(?int $userId = null, bool $includeGlobal = true): array
    {
        return $this->repo->listRoutingRules($userId, $includeGlobal, false);
    }

    /**
     * Create or update a global or personal website/CIDR routing rule and push to gateways.
     *
     * @param array<string, mixed> $input
     * @param array<string, mixed> $actorUser
     * @return array{rule: array<string, mixed>, sync: array<string, mixed>}
     */
    public function saveRoutingRule(array $input, array $actorUser, bool $canManageAll = false): array
    {
        $actorId = (int)($actorUser['id'] ?? 0);
        $isAdmin = $canManageAll
            || !empty($actorUser['is_admin'])
            || ($actorId > 0 && $this->repo->userHasVpnPrivilege($actorId, ['vpn_admin']));

        $id = isset($input['id']) && is_numeric($input['id']) ? (int)$input['id'] : 0;
        $existing = null;
        if ($id > 0) {
            $existing = $this->repo->findRoutingRuleById($id);
            if ($existing === null) {
                throw new RuntimeException('Routing rule not found.', 404);
            }
        }

        // 1. Resolve scope and enforce strict privilege / allow_user_routing / anti-IDOR boundaries
        $scope = strtolower(trim((string)($input['scope'] ?? '')));
        if ($scope === '') {
            if ($existing !== null) {
                $scope = $existing['user_id'] === null ? 'global' : 'user';
            } else {
                $scope = 'user';
            }
        }
        if (!in_array($scope, ['user', 'global'], true)) {
            throw new InvalidArgumentException("Routing rule scope must be 'user' or 'global'.", 422);
        }

        if ($existing !== null) {
            $existingIsGlobal = $existing['user_id'] === null;
            if ($existingIsGlobal && !$isAdmin) {
                throw new RuntimeException('Only VPN administrators can modify global routing rules.', 403);
            }
            if (!$existingIsGlobal && !$isAdmin && (int)$existing['user_id'] !== $actorId) {
                throw new RuntimeException('You do not have permission to modify this routing rule.', 403);
            }
        }

        if ($scope === 'global') {
            if (!$isAdmin) {
                throw new RuntimeException('Only VPN administrators can manage global routing rules.', 403);
            }
            $targetUserId = null;
        } else {
            if (!$isAdmin) {
                if ($this->repo->getSetting('allow_user_routing', '1') !== '1') {
                    throw new RuntimeException('Personal website routing is disabled by the administrator.', 403);
                }
                if ($actorId <= 0 || !$this->repo->userHasVpnPrivilege($actorId, ['vpn_full', 'vpn_admin'])) {
                    throw new RuntimeException('Full-tunnel VPN privilege (vpn_full) is required for personal routing rules.', 403);
                }
                $targetUserId = $actorId;
            } else {
                if (isset($input['user_id']) && is_numeric($input['user_id']) && (int)$input['user_id'] > 0) {
                    $targetUserId = (int)$input['user_id'];
                } elseif ($existing !== null && $existing['user_id'] !== null) {
                    $targetUserId = (int)$existing['user_id'];
                } elseif ($actorId > 0) {
                    $targetUserId = $actorId;
                } else {
                    throw new InvalidArgumentException('A valid user_id is required for a personal routing rule.', 422);
                }
            }
        }

        // 2. Validate upstream target and expand optional preset
        $upstreamId = isset($input['upstream_id']) && is_numeric($input['upstream_id'])
            ? (int)$input['upstream_id']
            : (int)($existing['upstream_id'] ?? 0);
        $upstream = $this->repo->findUpstreamById($upstreamId);
        if ($upstream === null) {
            throw new InvalidArgumentException('Selected upstream VPN provider does not exist.', 422);
        }

        $presetSlug = strtolower(trim((string)($input['preset_slug'] ?? ($existing['preset_slug'] ?? ''))));
        $preset = null;
        if ($presetSlug !== '') {
            $preset = UpstreamProviderCatalog::getPreset($presetSlug);
            if ($preset === null) {
                throw new InvalidArgumentException("Unknown service preset '{$presetSlug}'.", 422);
            }
        }

        $name = trim((string)($input['name'] ?? ''));
        if ($name === '' && $preset !== null) {
            $name = $preset['name'];
        } elseif ($name === '' && $existing !== null) {
            $name = (string)$existing['name'];
        }
        if ($name === '' || strlen($name) > 160) {
            throw new InvalidArgumentException('Routing rule name is required and must be 160 characters or fewer.', 422);
        }

        $rawDomains = array_key_exists('domains', $input)
            ? $input['domains']
            : ($existing !== null ? $existing['domains'] : []);
        $rawCidrs = array_key_exists('cidrs', $input)
            ? $input['cidrs']
            : ($existing !== null ? $existing['cidrs'] : []);

        $domains = UpstreamProviderCatalog::parseDomainsList(is_array($rawDomains) ? $rawDomains : (string)$rawDomains);
        $cidrs = UpstreamProviderCatalog::parseCidrsList(is_array($rawCidrs) ? $rawCidrs : (string)$rawCidrs);

        if ($preset !== null) {
            foreach ($preset['domains'] as $pd) {
                if (!in_array($pd, $domains, true)) {
                    $domains[] = $pd;
                }
            }
            foreach ($preset['cidrs'] as $pc) {
                if (!in_array($pc, $cidrs, true)) {
                    $cidrs[] = $pc;
                }
            }
        }

        if ($domains === [] && $cidrs === []) {
            throw new InvalidArgumentException('Provide at least one domain, CIDR, or service preset.', 422);
        }

        // Validate optional per-device peer_ids filter (anti-IDOR: every selected peer must belong to $targetUserId)
        $peerIds = [];
        if ($scope === 'user') {
            $rawPeerIds = array_key_exists('peer_ids', $input)
                ? $input['peer_ids']
                : ($existing !== null && ($existing['user_id'] ?? null) === $targetUserId ? ($existing['peer_ids'] ?? []) : []);
            $peerIds = VpnRepository::normalizePeerIds($rawPeerIds);
            if ($peerIds !== []) {
                $ownedPeerIds = [];
                foreach ($this->repo->listPeersByUser((int)$targetUserId) as $ownedPeer) {
                    $ownedPeerIds[(int)$ownedPeer['id']] = true;
                }
                foreach ($peerIds as $pid) {
                    if (!isset($ownedPeerIds[$pid])) {
                        throw new RuntimeException(
                            'Selected device does not belong to the target user.',
                            403
                        );
                    }
                }
            }
        }

        $isEnabled = array_key_exists('is_enabled', $input)
            ? VpnRepository::toBool($input['is_enabled'])
            : ($existing !== null ? !empty($existing['is_enabled']) : true);

        // 3. Persist routing rule and push updated PBR rule set to gateways
        $saved = $this->repo->saveRoutingRule([
            'id' => $existing !== null ? (int)$existing['id'] : null,
            'upstream_id' => $upstreamId,
            'user_id' => $targetUserId,
            'name' => $name,
            'preset_slug' => $presetSlug,
            'domains' => $domains,
            'cidrs' => $cidrs,
            'peer_ids' => $peerIds,
            'is_enabled' => $isEnabled ? 1 : 0,
        ]);

        $sync = $this->syncAllRoutingRules();

        return [
            'rule' => $saved,
            'sync' => $sync,
        ];
    }

    /**
     * Toggle a routing rule's enabled state and push updated PBR rules to gateways.
     *
     * @param array<string, mixed> $actorUser
     * @return array{rule: array<string, mixed>, sync: array<string, mixed>}
     */
    public function toggleRoutingRule(
        int $ruleId,
        bool $enabled,
        array $actorUser,
        bool $canManageAll = false
    ): array {
        $rule = $this->requireAccessibleRoutingRule($ruleId, $actorUser, $canManageAll, $enabled);

        $updated = $this->repo->saveRoutingRule([
            'id' => (int)$rule['id'],
            'is_enabled' => $enabled ? 1 : 0,
        ]);
        $sync = $this->syncAllRoutingRules();

        return [
            'rule' => $updated,
            'sync' => $sync,
        ];
    }

    /**
     * Delete a routing rule and push updated PBR rules to gateways.
     *
     * @param array<string, mixed> $actorUser
     * @return array{deleted: bool, sync: array<string, mixed>}
     */
    public function deleteRoutingRule(
        int $ruleId,
        array $actorUser,
        bool $canManageAll = false
    ): array {
        $rule = $this->requireAccessibleRoutingRule($ruleId, $actorUser, $canManageAll, false);
        $deleted = $this->repo->deleteRoutingRule((int)$rule['id']);
        $sync = $this->syncAllRoutingRules();

        return [
            'deleted' => $deleted,
            'sync' => $sync,
        ];
    }

    /**
     * Resolve all enabled global and personal routing rules against active non-paused peer IPs
     * and synchronize the full PBR rule set to all enabled gateways (`POST /v1/routing/sync`).
     *
     * @return array{ok: bool, all_ok: bool, applied_rules: int, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function syncAllRoutingRules(): array
    {
        $gateways = $this->repo->listGateways(true);
        if ($gateways === []) {
            return [
                'ok' => true,
                'all_ok' => true,
                'applied_rules' => 0,
                'results' => [],
                'warnings' => [],
            ];
        }

        // 1. Collect active (non-paused) peer IPs per user and per peer ID formatted as host CIDRs (/32 or /128)
        $activeIpsByUser = [];
        $activeIpByPeerId = [];
        $activeOwnerByPeerId = [];
        foreach ($this->repo->listAllPeers() as $peer) {
            $uid = $peer['user_id'] ?? null;
            if ($uid === null || (int)$uid <= 0 || !empty($peer['is_paused'])) {
                continue;
            }
            $ip = VpnRepository::stripCidrMask((string)($peer['assigned_ip'] ?? ''));
            if ($ip === '' || filter_var($ip, FILTER_VALIDATE_IP) === false) {
                continue;
            }
            $hostCidr = $ip . (str_contains($ip, ':') ? '/128' : '/32');
            $uidInt = (int)$uid;
            $pidInt = (int)($peer['id'] ?? 0);
            if ($pidInt > 0) {
                $activeIpByPeerId[$pidInt] = $hostCidr;
                $activeOwnerByPeerId[$pidInt] = $uidInt;
            }
            if (!isset($activeIpsByUser[$uidInt])) {
                $activeIpsByUser[$uidInt] = [];
            }
            if (!in_array($hostCidr, $activeIpsByUser[$uidInt], true)) {
                $activeIpsByUser[$uidInt][] = $hostCidr;
            }
        }

        // 2. Map each enabled upstream to the gateway slug(s) where its tunnel is actually placed
        $upstreamActiveGateways = [];
        foreach ($this->repo->listUpstreams(true) as $upRow) {
            $upSecrets = $this->repo->decryptUpstreamSecrets((string)($upRow['credentials_encrypted'] ?? ''));
            [$payloadsByGw] = $this->resolveUpstreamGatewayPayloads($upRow, $upSecrets, $gateways);
            $upstreamActiveGateways[(string)$upRow['slug']] = array_keys($payloadsByGw);
        }

        // 3. Build gateway-filtered rule payloads (skip personal rules with 0 active matching peers so they never widen to global)
        $enabledRules = $this->repo->listRoutingRules(null, true, true);
        $rulesByGateway = [];
        foreach ($gateways as $gw) {
            $gwSlugKey = strtolower(trim((string)($gw['slug'] ?? '')));
            if ($gwSlugKey === '') {
                $gwSlugKey = 'gw-' . (string)($gw['id'] ?? '0');
            }
            $rulesByGateway[$gwSlugKey] = [];
        }
        $appliedCount = 0;

        foreach ($enabledRules as $rule) {
            $upstreamSlug = trim((string)($rule['upstream_slug'] ?? ''));
            if ($upstreamSlug === '' || empty($rule['upstream_enabled'])) {
                continue;
            }
            $targetGwSlugs = $upstreamActiveGateways[$upstreamSlug] ?? [];
            if ($targetGwSlugs === []) {
                continue;
            }

            $userId = $rule['user_id'] ?? null;
            $sourceIps = [];
            $scope = 'global';

            if ($userId !== null && (int)$userId > 0) {
                $scope = 'user';
                $uidInt = (int)$userId;
                $selectedPeerIds = VpnRepository::normalizePeerIds($rule['peer_ids'] ?? []);
                if ($selectedPeerIds !== []) {
                    foreach ($selectedPeerIds as $pid) {
                        if (($activeOwnerByPeerId[$pid] ?? 0) === $uidInt && isset($activeIpByPeerId[$pid])) {
                            $cidr = $activeIpByPeerId[$pid];
                            if (!in_array($cidr, $sourceIps, true)) {
                                $sourceIps[] = $cidr;
                            }
                        }
                    }
                } else {
                    $sourceIps = $activeIpsByUser[$uidInt] ?? [];
                }
                if ($sourceIps === []) {
                    // Fail closed: never emit a user-scoped rule with empty source_ips.
                    continue;
                }
            }

            $rulePayload = [
                'id' => (string)$rule['id'],
                'upstream_slug' => $upstreamSlug,
                'scope' => $scope,
                'source_ips' => $sourceIps,
                'domains' => array_values($rule['domains']),
                'cidrs' => array_values($rule['cidrs']),
                'enabled' => true,
            ];
            $appliedCount++;

            foreach ($targetGwSlugs as $gwSlugKey) {
                if (isset($rulesByGateway[$gwSlugKey])) {
                    $rulesByGateway[$gwSlugKey][] = $rulePayload;
                }
            }
        }

        $res = $this->buildCoordinator($gateways)->syncRoutingRulesPerGateway($rulesByGateway);
        $res['applied_rules'] = $appliedCount;
        return $res;
    }

    /**
     * Push a single upstream tunnel configuration to its target gateway(s) without duplicating
     * a static WireGuard private key across multiple active gateways.
     *
     * @param array<string, mixed> $upstream
     * @param array<string, mixed> $secrets
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    private function pushUpstreamToGateways(array $upstream, array $secrets): array
    {
        $gateways = $this->repo->listGateways(true);
        if ($gateways === []) {
            return [
                'ok' => true,
                'all_ok' => true,
                'results' => [],
                'warnings' => [],
            ];
        }

        [$payloadsBySlug, $removeOnSlugs, $placementWarnings] = $this->resolveUpstreamGatewayPayloads(
            $upstream,
            $secrets,
            $gateways
        );

        $res = $this->buildCoordinator($gateways)->upsertUpstreamPerGateway(
            $payloadsBySlug,
            (string)$upstream['slug'],
            $removeOnSlugs
        );
        if ($placementWarnings !== []) {
            $res['warnings'] = array_values(array_merge($placementWarnings, $res['warnings']));
        }
        return $res;
    }

    /**
     * Resolve per-gateway daemon upsert payloads and non-target cleanup slugs for an upstream.
     *
     * @param array<string, mixed> $upstream
     * @param array<string, mixed> $secrets
     * @param list<array<string, mixed>> $gateways Enabled gateways sorted primary-first.
     * @return array{0: array<string, array<string, mixed>>, 1: list<string>, 2: list<string>}
     */
    private function resolveUpstreamGatewayPayloads(array $upstream, array $secrets, array $gateways): array
    {
        $payloadsBySlug = [];
        $removeOnSlugs = [];
        $warnings = [];

        if ($gateways === []) {
            return [$payloadsBySlug, $removeOnSlugs, $warnings];
        }

        $mode = (string)($upstream['gateway_mode'] ?? 'primary_only');
        $pinnedSlug = strtolower(trim((string)($upstream['gateway_slug'] ?? '')));
        $gwConfigs = isset($secrets['gateway_configs']) && is_array($secrets['gateway_configs'])
            ? $secrets['gateway_configs']
            : [];

        $baseDns = UpstreamProviderCatalog::parseDnsServersList((string)($upstream['dns_servers'] ?? ''));
        $basePayload = [
            'slug' => (string)$upstream['slug'],
            'interface' => (string)$upstream['interface_name'],
            'table_id' => (int)$upstream['table_id'],
            'private_key' => (string)($secrets['private_key'] ?? ''),
            'address_cidr' => (string)$upstream['address_cidr'],
            'peer_public_key' => (string)$upstream['peer_public_key'],
            'endpoint' => (string)$upstream['endpoint'],
            'dns_servers' => $baseDns,
            'mtu' => (int)($upstream['mtu'] ?? 1420),
            'persistent_keepalive' => isset($secrets['persistent_keepalive']) ? (int)$secrets['persistent_keepalive'] : 25,
            'kill_switch' => !empty($upstream['kill_switch']),
            'enabled' => !empty($upstream['is_enabled']),
        ];
        if (isset($secrets['preshared_key']) && is_string($secrets['preshared_key']) && $secrets['preshared_key'] !== '') {
            $basePayload['preshared_key'] = $secrets['preshared_key'];
        }

        foreach ($gateways as $idx => $gw) {
            $gwSlug = strtolower(trim((string)($gw['slug'] ?? '')));
            if ($gwSlug === '') {
                $gwSlug = 'gw-' . (string)($gw['id'] ?? '0');
            }

            if ($mode === 'primary_only') {
                if ($idx === 0) {
                    $payloadsBySlug[$gwSlug] = $basePayload;
                } else {
                    $removeOnSlugs[] = $gwSlug;
                }
                continue;
            }

            if ($mode === 'gateway') {
                if ($gwSlug === $pinnedSlug) {
                    $payloadsBySlug[$gwSlug] = $basePayload;
                } else {
                    $removeOnSlugs[] = $gwSlug;
                }
                continue;
            }

            // per_gateway HA mode: each gateway gets its own distinct WireGuard config/key.
            $gwOverride = isset($gwConfigs[$gwSlug]) && is_array($gwConfigs[$gwSlug]) ? $gwConfigs[$gwSlug] : null;
            if ($gwOverride !== null && !empty($gwOverride['private_key'])) {
                $overrideDns = is_array($gwOverride['dns_servers'] ?? null)
                    ? array_values(array_map('strval', $gwOverride['dns_servers']))
                    : UpstreamProviderCatalog::parseDnsServersList((string)($gwOverride['dns_servers'] ?? ''));
                $p = [
                    'slug' => (string)$upstream['slug'],
                    'interface' => (string)$upstream['interface_name'],
                    'table_id' => (int)$upstream['table_id'],
                    'private_key' => (string)$gwOverride['private_key'],
                    'address_cidr' => (string)($gwOverride['address_cidr'] ?? $upstream['address_cidr']),
                    'peer_public_key' => (string)($gwOverride['peer_public_key'] ?? $upstream['peer_public_key']),
                    'endpoint' => (string)($gwOverride['endpoint'] ?? $upstream['endpoint']),
                    'dns_servers' => $overrideDns,
                    'mtu' => (int)($gwOverride['mtu'] ?? $upstream['mtu'] ?? 1420),
                    'persistent_keepalive' => isset($gwOverride['persistent_keepalive'])
                        ? (int)$gwOverride['persistent_keepalive']
                        : (isset($secrets['persistent_keepalive']) ? (int)$secrets['persistent_keepalive'] : 25),
                    'kill_switch' => !empty($upstream['kill_switch']),
                    'enabled' => !empty($upstream['is_enabled']),
                ];
                if (!empty($gwOverride['preshared_key']) && is_string($gwOverride['preshared_key'])) {
                    $p['preshared_key'] = $gwOverride['preshared_key'];
                }
                $payloadsBySlug[$gwSlug] = $p;
            } elseif ($idx === 0) {
                $payloadsBySlug[$gwSlug] = $basePayload;
            } else {
                // Never duplicate a static WireGuard private key onto a secondary gateway (prevents handshake bouncing).
                $removeOnSlugs[] = $gwSlug;
                if (!empty($upstream['is_enabled'])) {
                    $warnings[] = "Gateway '{$gwSlug}' skipped: add a separate WireGuard .conf for '{$gwSlug}' to enable collision-free HA.";
                }
            }
        }

        return [$payloadsBySlug, $removeOnSlugs, $warnings];
    }

    /**
     * @param array<string, mixed> $gwSync
     */
    private function recordUpstreamSyncOutcome(int $upstreamId, array $gwSync, bool $enabled): void
    {
        $warnings = $this->extractCoordinatorWarnings($gwSync);
        $hasResults = !empty($gwSync['results']);
        $succeeded = $this->countCoordinatorSuccesses($gwSync);

        if (!$hasResults) {
            return;
        }
        if ($succeeded > 0 && $enabled) {
            $this->repo->updateUpstreamStatus($upstreamId, VpnRepository::utcNow(), implode('; ', $warnings));
        } elseif ($warnings !== []) {
            $existing = $this->repo->findUpstreamById($upstreamId);
            $this->repo->updateUpstreamStatus(
                $upstreamId,
                $existing['last_connected_at'] ?? null,
                implode('; ', $warnings)
            );
        } elseif (!$enabled) {
            $existing = $this->repo->findUpstreamById($upstreamId);
            $this->repo->updateUpstreamStatus($upstreamId, $existing['last_connected_at'] ?? null, '');
        }
    }

    /**
     * Enforce ownership, `vpn_full`/`vpn_admin`, and `allow_user_routing` checks on an existing routing rule.
     *
     * @param array<string, mixed> $actorUser
     * @return array<string, mixed>
     */
    private function requireAccessibleRoutingRule(
        int $ruleId,
        array $actorUser,
        bool $canManageAll,
        bool $requireUserRoutingEnabled
    ): array {
        $rule = $this->repo->findRoutingRuleById($ruleId);
        if ($rule === null) {
            throw new RuntimeException('Routing rule not found.', 404);
        }

        $actorId = (int)($actorUser['id'] ?? 0);
        $isAdmin = $canManageAll
            || !empty($actorUser['is_admin'])
            || ($actorId > 0 && $this->repo->userHasVpnPrivilege($actorId, ['vpn_admin']));

        if ($rule['user_id'] === null) {
            if (!$isAdmin) {
                throw new RuntimeException('Only VPN administrators can manage global routing rules.', 403);
            }
            return $rule;
        }

        if (!$isAdmin) {
            if ($actorId <= 0 || (int)$rule['user_id'] !== $actorId) {
                throw new RuntimeException('You do not have permission to manage this routing rule.', 403);
            }
            if ($requireUserRoutingEnabled && $this->repo->getSetting('allow_user_routing', '1') !== '1') {
                throw new RuntimeException('Personal website routing is disabled by the administrator.', 403);
            }
            if (!$this->repo->userHasVpnPrivilege($actorId, ['vpn_full', 'vpn_admin'])) {
                throw new RuntimeException('Full-tunnel VPN privilege (vpn_full) is required for personal routing rules.', 403);
            }
        }

        return $rule;
    }

    /**
     * Re-sync gateway routing rules after peer lifecycle changes if any user-scoped routing rules exist.
     * Never throws so peer mutations still succeed even if routing sync returns partial warnings.
     *
     * @return list<string>
     */
    private function syncRoutingRulesIfNeeded(): array
    {
        if (!$this->repo->hasAnyUserRoutingRules()) {
            return [];
        }
        try {
            $res = $this->syncAllRoutingRules();
            return $this->extractCoordinatorWarnings($res);
        } catch (\Throwable $e) {
            return ['Routing rule sync warning: ' . $e->getMessage()];
        }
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
