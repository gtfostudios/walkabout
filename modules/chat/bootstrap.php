<?php

declare(strict_types=1);

use App\Core\Database;
use App\Core\EventBus;

// Clean pure-human Chat extension hooks (zero AI coupling; private extensions subscribe via EventBus).
EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = ['id' => 'ext-chat', 'label' => 'Chat', 'url' => '/chat'];
    return $items;
});

EventBus::listen('admin.settings.tabs', static function (array $tabs): array {
    $tabs[] = ['id' => 'chat-calls', 'label' => 'Chat & Calls (TURN)'];
    return $tabs;
});

EventBus::listen('user.deleted', static function (array $payload): void {
    $uid = (int)($payload['user_id'] ?? 0);
    if ($uid <= 0 || !Database::isConnected()) {
        return;
    }
    Database::query('DELETE FROM chat_members WHERE user_id = :u', [':u' => $uid]);
});
