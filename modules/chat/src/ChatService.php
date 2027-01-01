<?php

declare(strict_types=1);

namespace WalkaboutExt\Chat;

use App\Core\EventBus;
use App\Core\Json;
use InvalidArgumentException;
use RuntimeException;

/**
 * Pure-human Chat business service for DMs, group threads, reactions, WebRTC call signaling,
 * optional `friends` EventBus blocking checks, and extension hooks (`chat.message.created`,
 * `chat.thread.participants`, `chat.ui.composer_actions`).
 */
final class ChatService
{
    public const int MAX_TITLE_LENGTH = 160;
    public const int MAX_BODY_LENGTH = 4000;
    public const int MAX_EMOJI_BYTES = 32;
    public const int PREVIEW_LENGTH = 120;

    private ChatRepository $repo;
    private ChatConfig $config;

    public function __construct(?ChatRepository $repo = null, ?ChatConfig $config = null)
    {
        $this->repo = $repo ?? new ChatRepository();
        $this->config = $config ?? new ChatConfig();
    }

    public function config(): ChatConfig
    {
        return $this->config;
    }

    public function repository(): ChatRepository
    {
        return $this->repo;
    }

    // -------------------------------------------------------------------------
    // Optional Friends EventBus Integration
    // -------------------------------------------------------------------------

    /**
     * Check whether either user has blocked the other via optional `friends.is_blocked` filter.
     * Gracefully returns false when the `friends` module is not installed.
     */
    public function isBlocked(int $userId, int $otherUserId): bool
    {
        if ($userId <= 0 || $otherUserId <= 0 || $userId === $otherUserId) {
            return false;
        }

        try {
            $res = EventBus::apply('friends.is_blocked', [
                'user_id' => $userId,
                'other_user_id' => $otherUserId,
                'blocked' => false,
            ]);
            return is_array($res) && !empty($res['blocked']);
        } catch (\Throwable) {
            return false;
        }
    }

    /**
     * Return user IDs blocked in either direction via optional `friends.list_ids` filter.
     *
     * @return list<int>
     */
    public function blockedUserIds(int $userId): array
    {
        if ($userId <= 0) {
            return [];
        }

        try {
            $res = EventBus::apply('friends.list_ids', [
                'user_id' => $userId,
                'friend_ids' => [],
                'blocked_ids' => [],
            ]);
            if (!is_array($res) || !isset($res['blocked_ids']) || !is_array($res['blocked_ids'])) {
                return [];
            }
            $ids = [];
            foreach ($res['blocked_ids'] as $rawId) {
                $intId = (int)$rawId;
                if ($intId > 0) {
                    $ids[$intId] = $intId;
                }
            }
            return array_values($ids);
        } catch (\Throwable) {
            return [];
        }
    }

    // -------------------------------------------------------------------------
    // Users & Threads
    // -------------------------------------------------------------------------

    /**
     * List active users available to start a DM or group chat, excluding self and blocked users.
     *
     * @return list<array{id: int, username: string, display_name: string}>
     */
    public function listAvailableUsers(int $currentUserId): array
    {
        $all = $this->repo->listActiveUsers($currentUserId);
        $blockedSet = array_flip($this->blockedUserIds($currentUserId));

        $visible = [];
        foreach ($all as $u) {
            $uid = $u['id'];
            if (isset($blockedSet[$uid]) || $this->isBlocked($currentUserId, $uid)) {
                continue;
            }
            $visible[] = $u;
        }
        return $visible;
    }

    /**
     * List all threads for a user, enriched with members, unread counts, and previews.
     *
     * @return list<array{
     *   id: int,
     *   thread_type: string,
     *   title: string,
     *   display_title: string,
     *   unread_count: int,
     *   last_message_preview: string,
     *   last_message_at: string,
     *   members: list<array{id: int, username: string, display_name: string, role: string}>
     * }>
     */
    public function listThreadsForUser(int $userId): array
    {
        $rawThreads = $this->repo->listRawThreadsForUser($userId);
        if ($rawThreads === []) {
            return [];
        }

        $threadIds = array_map(static fn (array $t): int => (int)$t['id'], $rawThreads);
        $membersByThread = $this->repo->listMembersByThreadIds($threadIds);
        $latestByThread = $this->repo->latestMessagesByThreadIds($threadIds);
        $unreadByThread = $this->repo->unreadCountsByThreadIds($userId, $threadIds);

        // Batch-fetch member presence in one query across all threads (zero N+1).
        $allMemberIds = [];
        foreach ($membersByThread as $mList) {
            foreach ($mList as $m) {
                $allMemberIds[] = (int)$m['id'];
            }
        }
        $presenceByUser = $this->repo->fetchPresenceByUserIds($allMemberIds);

        $threads = [];
        foreach ($rawThreads as $raw) {
            $tid = (int)$raw['id'];
            $threads[] = $this->formatThread(
                $raw,
                $userId,
                $membersByThread[$tid] ?? [],
                $latestByThread[$tid] ?? null,
                $unreadByThread[$tid] ?? 0,
                $presenceByUser
            );
        }

        usort($threads, static function (array $a, array $b): int {
            $cmp = strcmp($b['last_message_at'], $a['last_message_at']);
            return $cmp !== 0 ? $cmp : ($b['id'] <=> $a['id']);
        });

        return $threads;
    }

    /**
     * Load one formatted thread if the user is a member, or null otherwise.
     *
     * @return array{
     *   id: int,
     *   thread_type: string,
     *   title: string,
     *   display_title: string,
     *   unread_count: int,
     *   last_message_preview: string,
     *   last_message_at: string,
     *   members: list<array{id: int, username: string, display_name: string, role: string}>
     * }|null
     */
    public function getThreadForUser(int $threadId, int $userId): ?array
    {
        $raw = $this->repo->findRawThreadForUser($threadId, $userId);
        if ($raw === null) {
            return null;
        }
        $members = $this->repo->listMembersByThreadIds([$threadId])[$threadId] ?? [];
        $latest = $this->repo->latestMessagesByThreadIds([$threadId])[$threadId] ?? null;
        $unread = $this->repo->unreadCountsByThreadIds($userId, [$threadId])[$threadId] ?? 0;
        $memberIds = array_map(static fn (array $m): int => (int)$m['id'], $members);
        $presenceByUser = $this->repo->fetchPresenceByUserIds($memberIds);

        return $this->formatThread($raw, $userId, $members, $latest, $unread, $presenceByUser);
    }

    /**
     * Find an existing DM with `$otherUserId` or create one if allowed.
     *
     * @return array<string, mixed>
     */
    public function findOrCreateDm(int $userId, int $otherUserId): array
    {
        if ($otherUserId <= 0 || $otherUserId === $userId) {
            throw new InvalidArgumentException('Select another user to start a direct message.', 422);
        }

        $users = $this->repo->findActiveUsersByIds([$otherUserId]);
        if (!isset($users[$otherUserId])) {
            throw new RuntimeException('Selected user was not found.', 404);
        }

        if ($this->isBlocked($userId, $otherUserId)) {
            throw new RuntimeException('Cannot start a direct message with a blocked user.', 403);
        }

        $existingId = $this->repo->findExistingDmThreadId($userId, $otherUserId);
        if ($existingId !== null) {
            $existing = $this->getThreadForUser($existingId, $userId);
            if ($existing !== null) {
                return $existing;
            }
        }

        $newId = $this->repo->createThread('dm', '', $userId, [
            ['user_id' => $userId, 'role' => 'owner'],
            ['user_id' => $otherUserId, 'role' => 'member'],
        ]);

        return $this->getThreadForUser($newId, $userId) ?? [
            'id' => $newId,
            'thread_type' => 'dm',
            'title' => '',
            'display_title' => $users[$otherUserId]['display_name'],
            'unread_count' => 0,
            'last_message_preview' => '',
            'last_message_at' => ChatRepository::utcNow(),
            'members' => [],
        ];
    }

    /**
     * Create a DM (idempotent) or a new group thread.
     *
     * @param list<int>|string $memberIdsInput
     * @return array<string, mixed>
     */
    public function createThread(int $creatorId, string $type, string $title, array|string $memberIdsInput): array
    {
        $cleanType = strtolower(trim($type));
        if (!in_array($cleanType, ['dm', 'group'], true)) {
            throw new InvalidArgumentException('Thread type must be dm or group.', 422);
        }

        $otherIds = self::parseMemberIds($memberIdsInput, $creatorId);
        if ($cleanType === 'dm') {
            if (count($otherIds) !== 1) {
                throw new InvalidArgumentException('Direct messages require exactly one recipient.', 422);
            }
            return $this->findOrCreateDm($creatorId, $otherIds[0]);
        }

        // 1. Validate group recipients and block status
        if ($otherIds === []) {
            throw new InvalidArgumentException('Select at least one member for the group chat.', 422);
        }

        $activeUsers = $this->repo->findActiveUsersByIds($otherIds);
        $eligible = [];
        $hadBlocked = false;
        foreach ($otherIds as $oid) {
            if (!isset($activeUsers[$oid])) {
                continue;
            }
            if ($this->isBlocked($creatorId, $oid)) {
                $hadBlocked = true;
                continue;
            }
            $eligible[] = $oid;
        }

        if ($eligible === []) {
            if ($hadBlocked) {
                throw new RuntimeException('Cannot create a group chat with blocked users.', 403);
            }
            throw new InvalidArgumentException('No valid active members were selected.', 422);
        }

        // 2. Sanitize title and persist group thread + members
        $cleanTitle = self::truncateUtf8(trim($title), self::MAX_TITLE_LENGTH);
        if ($cleanTitle === '') {
            $cleanTitle = 'Group Chat';
        }

        $members = [['user_id' => $creatorId, 'role' => 'owner']];
        foreach ($eligible as $oid) {
            $members[] = ['user_id' => $oid, 'role' => 'member'];
        }

        $threadId = $this->repo->createThread('group', $cleanTitle, $creatorId, $members);
        return $this->getThreadForUser($threadId, $creatorId)
            ?? throw new RuntimeException('Failed to load newly created thread.', 500);
    }

    // -------------------------------------------------------------------------
    // Messages, Reactions, Read Receipts
    // -------------------------------------------------------------------------

    /**
     * List formatted messages in a thread (supports incremental `?after_id=` polling and `?q=` search).
     *
     * @return list<array{
     *   id: int,
     *   thread_id: int,
     *   sender_type: string,
     *   sender_user_id: ?int,
     *   sender_name: string,
     *   body: string,
     *   edited_at: ?string,
     *   created_at: string,
     *   reply_to_id: ?int,
     *   reply_to: ?array{id: int, sender_name: string, body_preview: string, deleted: bool},
     *   reactions: list<array{emoji: string, count: int, reacted_by_me: bool}>
     * }>
     */
    public function listMessages(int $threadId, int $userId, int $afterId = 0, int $limit = 100, string $search = ''): array
    {
        $this->assertMember($threadId, $userId);
        $rawMessages = $this->repo->listRawMessages($threadId, max(0, $afterId), $limit, $search);
        if ($rawMessages === []) {
            return [];
        }

        $senderIds = [];
        $messageIds = [];
        $replyIds = [];
        foreach ($rawMessages as $m) {
            $messageIds[] = (int)$m['id'];
            if (isset($m['sender_user_id']) && is_numeric($m['sender_user_id'])) {
                $senderIds[] = (int)$m['sender_user_id'];
            }
            $rid = self::extractReplyToId($m['metadata_json'] ?? '{}');
            if ($rid !== null) {
                $replyIds[] = $rid;
            }
        }

        $replyRowsById = $replyIds !== [] ? $this->repo->findRawMessagesByIds($threadId, $replyIds) : [];
        foreach ($replyRowsById as $rm) {
            if (isset($rm['sender_user_id']) && is_numeric($rm['sender_user_id'])) {
                $senderIds[] = (int)$rm['sender_user_id'];
            }
        }

        $usersById = $this->repo->findUsersByIds($senderIds);
        $reactionsByMsg = $this->repo->listReactionsByMessageIds($messageIds, $userId);

        $out = [];
        foreach ($rawMessages as $m) {
            $mid = (int)$m['id'];
            $out[] = $this->formatMessage($m, $usersById, $reactionsByMsg[$mid] ?? [], $replyRowsById);
        }
        return $out;
    }

    /**
     * Send a message in a thread (with optional `reply_to_id`) and trigger `chat.message.created` EventBus event.
     *
     * @return array<string, mixed>
     */
    public function sendMessage(int $threadId, int $userId, string $body, ?int $replyToId = null): array
    {
        // 1. Verify membership and DM block status
        $thread = $this->repo->findRawThreadForUser($threadId, $userId);
        if ($thread === null) {
            throw new RuntimeException('Thread not found or access denied.', 403);
        }

        if ((string)($thread['thread_type'] ?? 'dm') === 'dm') {
            $members = $this->repo->listMembersByThreadIds([$threadId])[$threadId] ?? [];
            foreach ($members as $member) {
                if ($member['id'] !== $userId && $this->isBlocked($userId, $member['id'])) {
                    throw new RuntimeException('Messaging is blocked between these users.', 403);
                }
            }
        }

        // 2. Validate body and optional reply target (must belong to same thread)
        $cleanBody = trim(str_replace("\r\n", "\n", $body));
        if ($cleanBody === '') {
            throw new InvalidArgumentException('Message body cannot be empty.', 422);
        }
        if (strlen($cleanBody) > self::MAX_BODY_LENGTH) {
            throw new InvalidArgumentException('Message exceeds maximum length of ' . self::MAX_BODY_LENGTH . ' bytes.', 422);
        }

        $replyRowsById = [];
        $metadataJson = '{}';
        if ($replyToId !== null && $replyToId > 0) {
            $target = $this->repo->findRawMessage($replyToId);
            if (
                $target === null
                || (int)$target['thread_id'] !== $threadId
                || ($target['deleted_at'] !== null && (string)$target['deleted_at'] !== '')
            ) {
                throw new InvalidArgumentException('Replied message was not found in this thread.', 422);
            }
            $replyRowsById[$replyToId] = $target;
            $metadataJson = Json::encode(['reply_to_id' => $replyToId]);
        }

        // 3. Persist message, touch thread, and advance sender's read receipt
        $row = $this->repo->insertMessage($threadId, $userId, $cleanBody, 'user', $metadataJson);
        $messageId = (int)$row['id'];
        $this->repo->touchThread($threadId, (string)$row['created_at']);
        $this->repo->updateLastReadMessageId($threadId, $userId, $messageId);

        // 4. Notify EventBus listeners (e.g. private extensions) without letting listener failures break delivery
        try {
            EventBus::trigger('chat.message.created', [
                'thread_id' => $threadId,
                'message_id' => $messageId,
                'sender_user_id' => $userId,
                'body' => $cleanBody,
                'reply_to_id' => ($replyToId !== null && $replyToId > 0) ? $replyToId : null,
            ]);
        } catch (\Throwable) {
            // Listener isolation: message is already stored cleanly.
        }

        $senderIds = [$userId];
        foreach ($replyRowsById as $rm) {
            if (isset($rm['sender_user_id']) && is_numeric($rm['sender_user_id'])) {
                $senderIds[] = (int)$rm['sender_user_id'];
            }
        }
        $users = $this->repo->findUsersByIds($senderIds);
        return $this->formatMessage($row, $users, [], $replyRowsById);
    }

    /**
     * Edit an existing message body (own messages only) and set `edited_at`.
     *
     * @return array<string, mixed>
     */
    public function editMessage(int $messageId, int $userId, string $body): array
    {
        $cleanBody = trim(str_replace("\r\n", "\n", $body));
        if ($cleanBody === '') {
            throw new InvalidArgumentException('Message body cannot be empty.', 422);
        }
        if (strlen($cleanBody) > self::MAX_BODY_LENGTH) {
            throw new InvalidArgumentException('Message exceeds maximum length of ' . self::MAX_BODY_LENGTH . ' bytes.', 422);
        }

        $msg = $this->repo->findRawMessage($messageId);
        if ($msg === null || ($msg['deleted_at'] !== null && (string)$msg['deleted_at'] !== '')) {
            throw new RuntimeException('Message not found.', 404);
        }

        $threadId = (int)$msg['thread_id'];
        $this->assertMember($threadId, $userId);

        $senderId = isset($msg['sender_user_id']) && is_numeric($msg['sender_user_id'])
            ? (int)$msg['sender_user_id']
            : null;
        if ($senderId !== $userId) {
            throw new RuntimeException('You can only edit your own messages.', 403);
        }

        $editedAt = $this->repo->updateMessageBody($messageId, $cleanBody);
        $msg['body'] = $cleanBody;
        $msg['edited_at'] = $editedAt;

        $replyRowsById = [];
        $senderIds = [$userId];
        $replyToId = self::extractReplyToId($msg['metadata_json'] ?? '{}');
        if ($replyToId !== null) {
            $replyRowsById = $this->repo->findRawMessagesByIds($threadId, [$replyToId]);
            foreach ($replyRowsById as $rm) {
                if (isset($rm['sender_user_id']) && is_numeric($rm['sender_user_id'])) {
                    $senderIds[] = (int)$rm['sender_user_id'];
                }
            }
        }

        $users = $this->repo->findUsersByIds($senderIds);
        $reactions = $this->repo->listReactionsByMessageIds([$messageId], $userId)[$messageId] ?? [];
        return $this->formatMessage($msg, $users, $reactions, $replyRowsById);
    }

    /**
     * Toggle an emoji reaction on a message and return the updated aggregated reaction list.
     *
     * @return array{thread_id: int, reactions: list<array{emoji: string, count: int, reacted_by_me: bool}>}
     */
    public function toggleReaction(int $messageId, int $userId, string $emoji): array
    {
        $cleanEmoji = trim($emoji);
        if ($cleanEmoji === '' || strlen($cleanEmoji) > self::MAX_EMOJI_BYTES || preg_match('/[\x00-\x1F\x7F]/', $cleanEmoji) === 1) {
            throw new InvalidArgumentException('Invalid reaction emoji.', 422);
        }

        $msg = $this->repo->findRawMessage($messageId);
        if ($msg === null || ($msg['deleted_at'] !== null && (string)$msg['deleted_at'] !== '')) {
            throw new RuntimeException('Message not found.', 404);
        }

        $threadId = (int)$msg['thread_id'];
        $this->assertMember($threadId, $userId);

        $this->repo->toggleReaction($messageId, $userId, $cleanEmoji);
        $reactions = $this->repo->listReactionsByMessageIds([$messageId], $userId)[$messageId] ?? [];

        return [
            'thread_id' => $threadId,
            'reactions' => $reactions,
        ];
    }

    /**
     * Soft-delete a message (allowed for message author or administrator).
     *
     * @return int Thread ID owning the deleted message
     */
    public function deleteMessage(int $messageId, int $userId, bool $isAdmin = false): int
    {
        $msg = $this->repo->findRawMessage($messageId);
        if ($msg === null) {
            throw new RuntimeException('Message not found.', 404);
        }

        $threadId = (int)$msg['thread_id'];
        $senderId = isset($msg['sender_user_id']) && is_numeric($msg['sender_user_id'])
            ? (int)$msg['sender_user_id']
            : null;

        if (!$isAdmin) {
            $this->assertMember($threadId, $userId);
            if ($senderId !== $userId) {
                throw new RuntimeException('You can only delete your own messages.', 403);
            }
        }

        $this->repo->softDeleteMessage($messageId);
        return $threadId;
    }

    /**
     * Advance the user's `last_read_message_id` for a thread.
     */
    public function markRead(int $threadId, int $userId, ?int $upToMessageId = null): void
    {
        $this->assertMember($threadId, $userId);
        $latestId = $this->repo->latestMessageId($threadId);
        if ($latestId <= 0) {
            return;
        }
        $target = ($upToMessageId !== null && $upToMessageId > 0)
            ? min($upToMessageId, $latestId)
            : $latestId;
        $this->repo->updateLastReadMessageId($threadId, $userId, $target);
    }

    // -------------------------------------------------------------------------
    // WebRTC Calls (Cooee Signaling)
    // -------------------------------------------------------------------------

    /**
     * Start an audio or video call in a thread and return call + Cooee signaling details.
     *
     * @return array{call: array<string, mixed>, signaling: array<string, mixed>}
     */
    public function startCall(int $threadId, int $userId, string $callType = 'audio'): array
    {
        $cleanType = strtolower(trim($callType));
        if (!in_array($cleanType, ['audio', 'video'], true)) {
            throw new InvalidArgumentException('Call type must be audio or video.', 422);
        }

        $thread = $this->repo->findRawThreadForUser($threadId, $userId);
        if ($thread === null) {
            throw new RuntimeException('Thread not found or access denied.', 403);
        }

        if ((string)($thread['thread_type'] ?? 'dm') === 'dm') {
            $members = $this->repo->listMembersByThreadIds([$threadId])[$threadId] ?? [];
            foreach ($members as $member) {
                if ($member['id'] !== $userId && $this->isBlocked($userId, $member['id'])) {
                    throw new RuntimeException('Cannot start a call with a blocked user.', 403);
                }
            }
        }

        $call = $this->repo->insertCall($threadId, $userId, $cleanType);
        $signaling = $this->config->buildSignalingPayload((int)$call['id'], $threadId, $userId, $cleanType);

        return [
            'call' => $call,
            'signaling' => $signaling,
        ];
    }

    /**
     * End an active call (allowed for call starter, thread member, or admin).
     *
     * @return array<string, mixed>
     */
    public function endCall(int $callId, int $userId, bool $isAdmin = false): array
    {
        $call = $this->repo->findCall($callId);
        if ($call === null) {
            throw new RuntimeException('Call not found.', 404);
        }

        $threadId = (int)$call['thread_id'];
        if (!$isAdmin && (int)$call['caller_user_id'] !== $userId && !$this->repo->isMember($threadId, $userId)) {
            throw new RuntimeException('You do not have permission to end this call.', 403);
        }

        $this->repo->endCall($callId);
        return $this->repo->findCall($callId) ?? $call;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function activeCallForThread(int $threadId): ?array
    {
        return $this->repo->findActiveCallForThread($threadId);
    }

    // -------------------------------------------------------------------------
    // Internal Formatting & Validation Helpers
    // -------------------------------------------------------------------------

    private function assertMember(int $threadId, int $userId): void
    {
        if ($threadId <= 0 || !$this->repo->isMember($threadId, $userId)) {
            throw new RuntimeException('Thread not found or access denied.', 403);
        }
    }

    /**
     * @param array<string, mixed> $raw
     * @param list<array{id: int, username: string, display_name: string, role: string}> $members
     * @param array{id: int, thread_id: int, body: string, created_at: string}|null $latest
     * @return array{
     *   id: int,
     *   thread_type: string,
     *   title: string,
     *   display_title: string,
     *   unread_count: int,
     *   last_message_preview: string,
     *   last_message_at: string,
     *   members: list<array{id: int, username: string, display_name: string, role: string}>
     * }
     */
    private function formatThread(
        array $raw,
        int $viewerUserId,
        array $members,
        ?array $latest,
        int $unreadCount,
        array $presenceByUser = []
    ): array {
        $type = (string)($raw['thread_type'] ?? 'dm') === 'group' ? 'group' : 'dm';
        $title = trim((string)($raw['title'] ?? ''));

        $enrichedMembers = [];
        $partnerPresence = null;
        foreach ($members as $member) {
            $mid = (int)$member['id'];
            $pres = $presenceByUser[$mid]['presence'] ?? 'offline';
            $lastActive = $presenceByUser[$mid]['last_active_at'] ?? null;
            $member['presence'] = $pres;
            $member['last_active_at'] = $lastActive;
            $enrichedMembers[] = $member;
            if ($type === 'dm' && $mid !== $viewerUserId && $partnerPresence === null) {
                $partnerPresence = $pres;
            }
        }
        if ($type === 'dm' && $partnerPresence === null) {
            $partnerPresence = 'offline';
        }

        if ($type === 'dm') {
            $displayTitle = $title;
            if ($displayTitle === '') {
                foreach ($enrichedMembers as $member) {
                    if ($member['id'] !== $viewerUserId) {
                        $displayTitle = $member['display_name'];
                        break;
                    }
                }
            }
            if ($displayTitle === '') {
                $displayTitle = 'Direct Message';
            }
        } else {
            if ($title !== '') {
                $displayTitle = $title;
            } else {
                $names = array_map(static fn (array $m): string => $m['display_name'], array_slice($enrichedMembers, 0, 3));
                $displayTitle = $names !== [] ? implode(', ', $names) : 'Group Chat';
            }
        }

        $preview = '';
        if ($latest !== null) {
            $singleLine = trim((string)(preg_replace('/\s+/', ' ', $latest['body']) ?? $latest['body']));
            $preview = self::truncateUtf8($singleLine, self::PREVIEW_LENGTH);
        }

        $lastAt = $latest !== null && $latest['created_at'] !== ''
            ? $latest['created_at']
            : (string)($raw['updated_at'] ?? $raw['created_at'] ?? '');

        return [
            'id' => (int)$raw['id'],
            'thread_type' => $type,
            'title' => $title,
            'display_title' => $displayTitle,
            'unread_count' => max(0, $unreadCount),
            'last_message_preview' => $preview,
            'last_message_at' => $lastAt,
            'partner_presence' => $partnerPresence,
            'members' => $enrichedMembers,
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @param array<int, array{id: int, username: string, display_name: string}> $usersById
     * @param list<array{emoji: string, count: int, reacted_by_me: bool}> $reactions
     * @param array<int, array<string, mixed>> $replyRowsById
     * @return array{
     *   id: int,
     *   thread_id: int,
     *   sender_type: string,
     *   sender_user_id: ?int,
     *   sender_name: string,
     *   body: string,
     *   edited_at: ?string,
     *   created_at: string,
     *   reply_to_id: ?int,
     *   reply_to: ?array{id: int, sender_name: string, body_preview: string, deleted: bool},
     *   reactions: list<array{emoji: string, count: int, reacted_by_me: bool}>
     * }
     */
    private function formatMessage(
        array $row,
        array $usersById,
        array $reactions,
        array $replyRowsById = []
    ): array {
        $senderType = (string)($row['sender_type'] ?? 'user');
        $senderUid = isset($row['sender_user_id']) && is_numeric($row['sender_user_id'])
            ? (int)$row['sender_user_id']
            : null;

        $senderName = self::resolveSenderName($senderType, $senderUid, $usersById);

        $editedAt = isset($row['edited_at']) && (string)$row['edited_at'] !== ''
            ? (string)$row['edited_at']
            : null;

        $replyToId = self::extractReplyToId($row['metadata_json'] ?? '{}');
        $replyTo = null;
        if ($replyToId !== null) {
            if (isset($replyRowsById[$replyToId])) {
                $target = $replyRowsById[$replyToId];
                $tDeleted = isset($target['deleted_at']) && (string)$target['deleted_at'] !== '';
                $tSenderUid = isset($target['sender_user_id']) && is_numeric($target['sender_user_id'])
                    ? (int)$target['sender_user_id']
                    : null;
                $tSenderName = self::resolveSenderName(
                    (string)($target['sender_type'] ?? 'user'),
                    $tSenderUid,
                    $usersById
                );
                $rawPreview = $tDeleted
                    ? 'Message deleted'
                    : trim((string)(preg_replace('/\s+/', ' ', (string)($target['body'] ?? '')) ?? ''));
                $replyTo = [
                    'id' => $replyToId,
                    'sender_name' => $tSenderName,
                    'body_preview' => self::truncateUtf8($rawPreview, 100),
                    'deleted' => $tDeleted,
                ];
            } else {
                $replyTo = [
                    'id' => $replyToId,
                    'sender_name' => 'Message',
                    'body_preview' => 'Original message unavailable',
                    'deleted' => true,
                ];
            }
        }

        return [
            'id' => (int)$row['id'],
            'thread_id' => (int)$row['thread_id'],
            'sender_type' => $senderType,
            'sender_user_id' => $senderUid,
            'sender_name' => $senderName,
            'body' => (string)($row['body'] ?? ''),
            'edited_at' => $editedAt,
            'created_at' => (string)($row['created_at'] ?? ''),
            'reply_to_id' => $replyToId,
            'reply_to' => $replyTo,
            'reactions' => $reactions,
        ];
    }

    /**
     * @param array<int, array{id: int, username: string, display_name: string}> $usersById
     */
    private static function resolveSenderName(string $senderType, ?int $senderUid, array $usersById): string
    {
        if ($senderUid !== null && isset($usersById[$senderUid])) {
            return $usersById[$senderUid]['display_name'];
        }
        if ($senderType !== 'user' && $senderType !== '') {
            return ucfirst($senderType);
        }
        return 'Deleted User';
    }

    private static function extractReplyToId(mixed $metadataJson): ?int
    {
        if (!is_string($metadataJson) || trim($metadataJson) === '' || trim($metadataJson) === '{}') {
            return null;
        }
        $decoded = Json::tryDecode($metadataJson, [], true);
        if (!is_array($decoded)) {
            return null;
        }
        $raw = $decoded['reply_to_id'] ?? null;
        return is_numeric($raw) && (int)$raw > 0 ? (int)$raw : null;
    }

    /**
     * @param list<mixed>|string $input
     * @return list<int>
     */
    public static function parseMemberIds(array|string $input, int $excludeUserId = 0): array
    {
        $rawList = is_string($input) ? explode(',', $input) : $input;
        $out = [];
        foreach ($rawList as $item) {
            if (is_string($item) && str_contains($item, ',')) {
                foreach (explode(',', $item) as $part) {
                    $id = (int)trim($part);
                    if ($id > 0 && $id !== $excludeUserId) {
                        $out[$id] = $id;
                    }
                }
                continue;
            }
            $id = (int)$item;
            if ($id > 0 && $id !== $excludeUserId) {
                $out[$id] = $id;
            }
        }
        return array_values($out);
    }

    private static function truncateUtf8(string $text, int $maxChars): string
    {
        if (function_exists('mb_strlen') && function_exists('mb_substr')) {
            if (mb_strlen($text, 'UTF-8') <= $maxChars) {
                return $text;
            }
            return rtrim(mb_substr($text, 0, max(1, $maxChars - 3), 'UTF-8')) . '...';
        }
        if (strlen($text) <= $maxChars) {
            return $text;
        }
        return rtrim(substr($text, 0, max(1, $maxChars - 3))) . '...';
    }
}
