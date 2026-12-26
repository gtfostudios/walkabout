<?php

declare(strict_types=1);

use App\Core\EventBus;

EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = ['id' => 'ext-vpn', 'label' => 'VPN', 'url' => '/vpn'];
    return $items;
});
