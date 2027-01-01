<?php

declare(strict_types=1);

use App\Core\EventBus;

EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = [
        'id' => 'ext-web-analytics',
        'label' => 'Web Analytics',
        'url' => '/admin/analytics',
    ];
    return $items;
});

EventBus::listen('admin.settings.tabs', static function (array $tabs): array {
    $tabs[] = [
        'id' => 'web-analytics',
        'label' => 'Web Analytics',
        'url' => '/admin/analytics',
    ];
    return $tabs;
});
