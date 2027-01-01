<?php

declare(strict_types=1);

use App\Core\Database;
use App\Core\EventBus;
use WalkaboutExt\Friends\FriendsService;

EventBus::listen('nav.command_palette', static function (array $items): array {
    $items[] = [
        'id' => 'ext-friends',
        'label' => 'Friends',
        'url' => '/friends',
    ];
    return $items;
});

EventBus::listen('user.deleted', static function (array $payload): void {
    $uid = (int)($payload['user_id'] ?? 0);
    if ($uid <= 0 || !Database::isConnected()) {
        return;
    }
    try {
        (new FriendsService())->cleanupUserData($uid);
    } catch (\Throwable) {
        // Safe no-op if extension tables have not been migrated yet.
    }
});

// Shared cross-module EventBus filters consumed by chat and future social extensions.
// Contract: never throw when DB is disconnected or friends tables do not exist yet.
EventBus::listen('friends.is_blocked', static function (array $ctx): array {
    if (!empty($ctx['blocked'])) {
        return $ctx;
    }
    $userId = (int)($ctx['user_id'] ?? 0);
    $otherUserId = (int)($ctx['other_user_id'] ?? 0);
    if ($userId <= 0 || $otherUserId <= 0 || $userId === $otherUserId || !Database::isConnected()) {
        return $ctx;
    }
    try {
        if ((new FriendsService())->isBlocked($userId, $otherUserId)) {
            $ctx['blocked'] = true;
        }
    } catch (\Throwable) {
        // Safe no-op when schema is unavailable.
    }
    return $ctx;
});

EventBus::listen('friends.are_friends', static function (array $ctx): array {
    if (!empty($ctx['are_friends'])) {
        return $ctx;
    }
    $userId = (int)($ctx['user_id'] ?? 0);
    $otherUserId = (int)($ctx['other_user_id'] ?? 0);
    if ($userId <= 0 || $otherUserId <= 0 || $userId === $otherUserId || !Database::isConnected()) {
        return $ctx;
    }
    try {
        if ((new FriendsService())->areFriends($userId, $otherUserId)) {
            $ctx['are_friends'] = true;
        }
    } catch (\Throwable) {
        // Safe no-op when schema is unavailable.
    }
    return $ctx;
});

EventBus::listen('friends.list_ids', static function (array $ctx): array {
    $userId = (int)($ctx['user_id'] ?? 0);
    $existingFriends = is_array($ctx['friend_ids'] ?? null) ? array_map('intval', $ctx['friend_ids']) : [];
    $existingBlocked = is_array($ctx['blocked_ids'] ?? null) ? array_map('intval', $ctx['blocked_ids']) : [];

    if ($userId <= 0 || !Database::isConnected()) {
        $ctx['friend_ids'] = array_values(array_unique($existingFriends));
        $ctx['blocked_ids'] = array_values(array_unique($existingBlocked));
        return $ctx;
    }

    try {
        $lists = (new FriendsService())->getFriendAndBlockedIds($userId);
        $friendIds = array_values(array_unique(array_merge($existingFriends, $lists['friend_ids'])));
        $blockedIds = array_values(array_unique(array_merge($existingBlocked, $lists['blocked_ids'])));
        sort($friendIds);
        sort($blockedIds);
        $ctx['friend_ids'] = $friendIds;
        $ctx['blocked_ids'] = $blockedIds;
    } catch (\Throwable) {
        // Safe no-op when schema is unavailable.
    }

    return $ctx;
});

EventBus::listen('friends.privacy_check', static function (array $ctx): array {
    $ownerId = (int)($ctx['owner_user_id'] ?? $ctx['user_id'] ?? 0);
    $viewerId = (int)($ctx['viewer_user_id'] ?? $ctx['other_user_id'] ?? 0);
    if ($ownerId <= 0 || $viewerId <= 0 || $ownerId === $viewerId || !Database::isConnected()) {
        return $ctx;
    }

    try {
        $map = (new FriendsService())->getPrivacyOverridesMap($ownerId, [$viewerId]);
        if (isset($map[$viewerId])) {
            $ctx['privacy'] = $map[$viewerId];
        }
    } catch (\Throwable) {
        // Safe no-op when schema is unavailable.
    }

    return $ctx;
});
