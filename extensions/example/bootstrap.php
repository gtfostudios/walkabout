<?php

declare(strict_types=1);

use App\Core\EventBus;

// Example EventBus hook: adds a command palette item when this extension is enabled.
EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = ['id' => 'ext-example', 'label' => 'Example Module', 'url' => '/example'];
    return $items;
});
