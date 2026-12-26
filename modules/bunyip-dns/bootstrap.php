<?php

declare(strict_types=1);

use App\Core\EventBus;

EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = ['id' => 'ext-bunyip-dns', 'label' => 'Bunyip DNS', 'url' => '/network'];
    return $items;
});

EventBus::listen('admin.settings.tabs', static function (array $tabs): array {
    $tabs[] = ['id' => 'bunyip-dns', 'label' => 'Bunyip DNS'];
    return $tabs;
});
