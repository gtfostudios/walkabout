<?php

declare(strict_types=1);

use App\Core\Database;
use App\Core\EventBus;
use WalkaboutExt\Torrents\TorrentsService;

EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = ['id' => 'ext-torrents', 'label' => 'Torrents (dinkybt)', 'url' => '/torrents'];
    $items[] = ['id' => 'ext-torrents-ipfilter', 'label' => 'Torrents: IPFilter & Blocklists', 'url' => '/torrents/ipfilter'];
    return $items;
});

EventBus::listen('scheduler.tasks', static function (array $tasks): array {
    if (!Database::isConnected()) {
        return $tasks;
    }
    $tasks[] = [
        'key' => 'torrents:ipfilter-refresh',
        'owner' => 'torrents',
        'id' => 'ipfilter-refresh',
        'description' => 'Trigger dinkybt IPFilter blocklist refresh',
        'interval_seconds' => 14400,
        'handler' => static function (): array {
            try {
                return (new TorrentsService())->refreshIpFilter(false);
            } catch (\Throwable $e) {
                return ['ok' => false, 'error' => $e->getMessage()];
            }
        },
    ];
    return $tasks;
});
