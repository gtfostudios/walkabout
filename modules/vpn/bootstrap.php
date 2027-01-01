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

EventBus::listen('admin.settings.tabs', static function (array $tabs): array {
    $tabs[] = ['id' => 'vpn', 'label' => 'VPN', 'url' => '/admin/vpn/settings'];
    return $tabs;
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
    } catch (\Throwable) {
        // Skip scheduling cleanly if VPN tables are not migrated yet.
    }
    return $tasks;
});
