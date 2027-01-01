<?php

declare(strict_types=1);

use App\Core\Database;
use App\Core\EventBus;
use WalkaboutExt\Reader\ReaderService;

EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = [
        'id' => 'ext-reader',
        'label' => 'Reader',
        'url' => '/reader',
    ];
    $items[] = [
        'id' => 'ext-reader-unread',
        'label' => 'Reader: Unread Items',
        'url' => '/reader?view=unread',
    ];
    $items[] = [
        'id' => 'ext-reader-starred',
        'label' => 'Reader: Starred Items',
        'url' => '/reader?view=starred',
    ];
    return $items;
});

EventBus::listen('user.deleted', static function (array $payload): void {
    $uid = (int)($payload['user_id'] ?? 0);
    if ($uid <= 0) {
        return;
    }
    try {
        $db = Database::tryGetInstance() ?? Database::getInstance();
        (new ReaderService($db))->deleteUserData($uid);
    } catch (\Throwable) {
        // Never block Core user deletion if Reader tables are not migrated yet.
    }
});
