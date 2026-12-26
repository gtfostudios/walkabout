<?php

declare(strict_types=1);

use App\Core\Database;
use App\Core\EventBus;

EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = ['id' => 'ext-friends', 'label' => 'Friends', 'url' => '/friends'];
    return $items;
});

EventBus::listen('user.deleted', static function (array $payload): void {
    $uid = (int)($payload['user_id'] ?? 0);
    if ($uid <= 0 || !Database::isConnected()) {
        return;
    }
    Database::query('DELETE FROM user_friends WHERE user_id = :u OR friend_user_id = :f', [':u' => $uid, ':f' => $uid]);
    Database::query('DELETE FROM user_blocks WHERE user_id = :u OR blocked_user_id = :b', [':u' => $uid, ':b' => $uid]);
});
