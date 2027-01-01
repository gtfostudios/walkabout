<?php

declare(strict_types=1);

use App\Core\Database;
use App\Core\EventBus;
use WalkaboutExt\Vpn\VpnRepository;
use WalkaboutExt\Vpn\VpnService;

EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = ['id' => 'ext-vpn', 'label' => 'VPN', 'url' => '/vpn'];
    return $items;
});

EventBus::listen('user.deleted', static function (array $payload): void {
    $uid = (int)($payload['user_id'] ?? 0);
    if ($uid <= 0 || !Database::isConnected()) {
        return;
    }
    try {
        (new VpnService())->revokeUserPeers($uid, true);
    } catch (\Throwable) {
        // Never block Core user deletion if the VPN daemon is temporarily offline.
    }
});

EventBus::listen('module.access.changed', static function (array $event): void {
    $slug = strtolower(trim((string)($event['module'] ?? $event['slug'] ?? '')));
    if ($slug !== 'vpn' || !Database::isConnected()) {
        return;
    }
    try {
        (new VpnService())->handleModuleAccessChanged($event);
    } catch (\Throwable) {
        // Never break Core privilege updates if a gateway daemon is unreachable.
    }
});

EventBus::listen('scheduler.tasks', static function (array $tasks): array {
    if (!Database::isConnected()) {
        return $tasks;
    }
    try {
        $repo = new VpnRepository();
        $ddnsEnabled = $repo->getSetting('ddns_enabled', '0');
        $ddnsHostname = $repo->getSetting('ddns_hostname', '');
        if ($ddnsEnabled === '1' && $ddnsHostname !== '') {
            $tasks[] = [
                'key' => 'vpn:ddns-sync',
                'owner' => 'vpn',
                'id' => 'ddns-sync',
                'description' => 'Sync VPN dynamic DNS hostname endpoint metadata',
                'interval_seconds' => 300,
                'handler' => static function (): array {
                    $svc = new VpnService();
                    $hostname = $svc->repository()->getSetting('ddns_hostname', '');
                    $provider = $svc->repository()->getSetting('ddns_provider', '');
                    return [
                        'ok' => true,
                        'hostname' => $hostname,
                        'provider' => $provider,
                        'checked_at' => gmdate('Y-m-d\TH:i:s\Z'),
                    ];
                },
            ];
        }

        // Register hourly PIA WireGuard key/token auto-refresh when any enabled PIA upstream exists.
        try {
            $hasEnabledPia = false;
            foreach ($repo->listUpstreams(true) as $upstream) {
                if (($upstream['provider'] ?? '') === 'pia') {
                    $hasEnabledPia = true;
                    break;
                }
            }
            if ($hasEnabledPia) {
                $tasks[] = [
                    'key' => 'vpn:pia-refresh',
                    'owner' => 'vpn',
                    'id' => 'pia-refresh',
                    'description' => 'Refresh Private Internet Access (PIA) WireGuard keys before 24h expiry',
                    'interval_seconds' => 3600,
                    'handler' => static function (): array {
                        return (new VpnService())->refreshPiaUpstreams();
                    },
                ];
            }
        } catch (\Throwable) {
            // Skip cleanly if vpn_upstreams migration (VpnV3) has not been applied yet.
        }
    } catch (\Throwable) {
        // Skip scheduling cleanly if VPN tables are not migrated yet.
    }
    return $tasks;
});
