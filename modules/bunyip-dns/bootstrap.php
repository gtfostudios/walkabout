<?php

declare(strict_types=1);

use App\Core\Database;
use App\Core\EventBus;
use WalkaboutExt\BunyipDns\BunyipService;

EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = [
        'id' => 'ext-bunyip-dns',
        'label' => 'Bunyip DNS',
        'url' => '/network',
    ];
    $items[] = [
        'id' => 'ext-bunyip-dns-blocklists',
        'label' => 'Bunyip DNS: Blocklists & Rules',
        'url' => '/network?tab=blocklists',
    ];
    $items[] = [
        'id' => 'ext-bunyip-dns-records',
        'label' => 'Bunyip DNS: Local DNS & CNAMEs',
        'url' => '/network?tab=dns',
    ];
    $items[] = [
        'id' => 'ext-bunyip-dns-dhcp',
        'label' => 'Bunyip DNS: DHCP Leases & Devices',
        'url' => '/network?tab=dhcp',
    ];
    $items[] = [
        'id' => 'ext-bunyip-dns-settings',
        'label' => 'Bunyip DNS: Settings & Nodes',
        'url' => '/network/settings',
    ];
    return $items;
});

EventBus::listen('vpn.peers_changed', static function (array $payload = []): void {
    if (!Database::isConnected()) {
        return;
    }
    try {
        $explicitPeers = isset($payload['peers']) && is_array($payload['peers'])
            ? $payload['peers']
            : null;
        (new BunyipService())->syncVpnPeersToDns($explicitPeers, false);
    } catch (\Throwable) {
        // Never block VPN peer lifecycle operations if a DNS node is temporarily unreachable.
    }
});
