<?php

declare(strict_types=1);

use App\Core\Database;
use App\Core\EventBus;

// Clean pure-human Chat extension hooks (zero AI coupling; private extensions subscribe via EventBus).
EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = [
        'id' => 'ext-chat',
        'label' => 'Chat',
        'url' => '/chat',
    ];
    return $items;
});

EventBus::listen('admin.settings.tabs', static function (array $tabs): array {
    $tabs[] = [
        'id' => 'chat-calls',
        'label' => 'Chat & Calls (TURN)',
    ];
    return $tabs;
});

EventBus::listen('user.deleted', static function (array $payload): void {
    $uid = (int)($payload['user_id'] ?? 0);
    if ($uid <= 0 || !Database::isConnected()) {
        return;
    }

    try {
        Database::query('DELETE FROM chat_reactions WHERE user_id = :u', [':u' => $uid]);
        Database::query('DELETE FROM chat_members WHERE user_id = :u', [':u' => $uid]);
        Database::query(
            'UPDATE chat_messages SET sender_user_id = NULL WHERE sender_user_id = :u',
            [':u' => $uid]
        );
        try {
            Database::query(
                'UPDATE chat_attachments SET uploader_user_id = NULL WHERE uploader_user_id = :u',
                [':u' => $uid]
            );
        } catch (\Throwable) {
            // Ignore if attachment table migration has not been applied yet.
        }
        Database::query(
            "UPDATE chat_calls SET status = 'ended', ended_at = :ts WHERE caller_user_id = :u AND ended_at IS NULL",
            [':ts' => gmdate('Y-m-d H:i:s'), ':u' => $uid]
        );
    } catch (\Throwable) {
        // Ignore cleanup failures if chat tables have not been migrated yet.
    }
});
