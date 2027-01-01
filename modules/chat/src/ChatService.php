<?php

declare(strict_types=1);

namespace WalkaboutExt\Chat;

use App\Core\Config;
use App\Core\EventBus;
use App\Core\FileStore;
use App\Core\Json;
use InvalidArgumentException;
use RuntimeException;

/**
 * Pure-human Chat business service for DMs, group threads, reactions, media attachments,
 * WebRTC call signaling, optional `friends` EventBus blocking checks, and extension hooks
 * (`chat.message.created`, `chat.thread.participants`, `chat.ui.composer_actions`).
 */
final class ChatService
{
    public const int MAX_TITLE_LENGTH = 160;
    public const int MAX_BODY_LENGTH = 4000;
    public const int MAX_EMOJI_BYTES = 32;
    public const int PREVIEW_LENGTH = 120;
    public const int MAX_ATTACHMENT_BYTES = 10_485_760;

    /** @var array<string, string> Strict binary MIME => safe storage extension allowlist (no SVG/HTML/scripts). */
    public const array ALLOWED_ATTACHMENT_MIMES = [
        'image/jpeg' => 'jpg',
        'image/png' => 'png',
        'image/gif' => 'gif',
        'image/webp' => 'webp',
        'application/pdf' => 'pdf',
        'text/plain' => 'txt',
        'text/csv' => 'csv',
        'application/zip' => 'zip',
        'audio/mpeg' => 'mp3',
        'audio/ogg' => 'ogg',
        'audio/wav' => 'wav',
        'video/mp4' => 'mp4',
        'video/webm' => 'webm',
    ];

    /** @var list<string> */
    public const array IMAGE_MIMES = [
        'image/jpeg',
        'image/png',
        'image/gif',
        'image/webp',
    ];

    /** @var list<string> MIME types permitted for Content-Disposition: inline preview. */
    public const array INLINE_SAFE_MIMES = [
        'image/jpeg',
        'image/png',
        'image/gif',
        'image/webp',
        'application/pdf',
        'audio/mpeg',
        'audio/ogg',
        'audio/wav',
        'video/mp4',
        'video/webm',
    ];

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
        $attachmentsByMsg = $this->repo->listAttachmentsByMessageIds($messageIds);

        $out = [];
        foreach ($rawMessages as $m) {
            $mid = (int)$m['id'];
            $out[] = $this->formatMessage(
                $m,
                $usersById,
                $reactionsByMsg[$mid] ?? [],
                $replyRowsById,
                $attachmentsByMsg[$mid] ?? []
            );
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
        $attachments = $this->repo->listAttachmentsByMessageIds([$messageId])[$messageId] ?? [];
        return $this->formatMessage($msg, $users, $reactions, $replyRowsById, $attachments);
    }

    // -------------------------------------------------------------------------
    // Media Attachments (FileStore + Auth-Gated Download)
    // -------------------------------------------------------------------------

    public static function attachmentStorageDir(): string
    {
        return Config::storagePath('chat/attachments');
    }

    public static function sanitizeOriginalFilename(string $raw, string $fallbackExt = 'bin'): string
    {
        $base = basename(str_replace('\\', '/', trim($raw)));
        $clean = preg_replace('/[\x00-\x1F\x7F"\\\\\/<>:|?*]+/', '_', $base) ?? '';
        $clean = trim(preg_replace('/\s+/', ' ', $clean) ?? '');
        if ($clean === '' || $clean === '.' || $clean === '..') {
            $safeExt = preg_replace('/[^a-z0-9]/i', '', $fallbackExt) ?: 'bin';
            return 'attachment.' . strtolower($safeExt);
        }
        if (strlen($clean) > 160) {
            $ext = pathinfo($clean, PATHINFO_EXTENSION);
            $stem = pathinfo($clean, PATHINFO_FILENAME);
            $clean = substr($stem, 0, max(1, 155 - strlen($ext))) . ($ext !== '' ? '.' . $ext : '');
        }
        return $clean;
    }

    /**
     * Validate and store an uploaded attachment into extension-scoped storage, create a chat
     * message with optional caption and reply target, and link the attachment row.
     *
     * @param array<string, mixed> $fileEntry Single normalized `$_FILES` entry
     * @return array{message: array<string, mixed>, attachment: array<string, mixed>}
     */
    public function uploadAttachment(
        int $threadId,
        int $userId,
        array $fileEntry,
        string $caption = '',
        ?int $replyToId = null
    ): array {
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

        // 2. Validate optional caption and reply target
        $cleanCaption = trim(str_replace("\r\n", "\n", $caption));
        if (strlen($cleanCaption) > self::MAX_BODY_LENGTH) {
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

        // 3. Validate binary MIME, size limit, and store upload safely outside webroot
        $stored = $this->storeValidatedAttachment($fileEntry);
        if (empty($stored['ok'])) {
            throw new InvalidArgumentException((string)($stored['error'] ?? 'Unable to store attachment.'), 422);
        }

        $mime = (string)($stored['mime'] ?? 'application/octet-stream');
        $ext = self::ALLOWED_ATTACHMENT_MIMES[$mime] ?? 'bin';
        $originalName = self::sanitizeOriginalFilename((string)($fileEntry['name'] ?? ''), $ext);
        $isImage = in_array($mime, self::IMAGE_MIMES, true);

        // 4. Persist message + attachment row (unlink stored file if DB insert fails)
        try {
            $msgRow = $this->repo->insertMessage($threadId, $userId, $cleanCaption, 'user', $metadataJson);
            $messageId = (int)$msgRow['id'];
            $attRow = $this->repo->insertAttachment(
                $threadId,
                $messageId,
                $userId,
                (string)$stored['filename'],
                $originalName,
                $mime,
                (int)($stored['size'] ?? 0),
                $isImage
            );
            $this->repo->touchThread($threadId, (string)$msgRow['created_at']);
            $this->repo->updateLastReadMessageId($threadId, $userId, $messageId);
        } catch (\Throwable $e) {
            if (!empty($stored['path']) && is_file((string)$stored['path'])) {
                @unlink((string)$stored['path']);
            }
            throw $e;
        }

        $formattedAttachment = self::formatAttachment($attRow);

        try {
            EventBus::trigger('chat.message.created', [
                'thread_id' => $threadId,
                'message_id' => $messageId,
                'sender_user_id' => $userId,
                'body' => $cleanCaption,
                'reply_to_id' => ($replyToId !== null && $replyToId > 0) ? $replyToId : null,
                'attachments' => [$formattedAttachment],
            ]);
        } catch (\Throwable) {
            // Listener isolation: message and attachment are stored cleanly.
        }

        $senderIds = [$userId];
        foreach ($replyRowsById as $rm) {
            if (isset($rm['sender_user_id']) && is_numeric($rm['sender_user_id'])) {
                $senderIds[] = (int)$rm['sender_user_id'];
            }
        }
        $users = $this->repo->findUsersByIds($senderIds);
        $formattedMessage = $this->formatMessage($msgRow, $users, [], $replyRowsById, [$attRow]);

        return [
            'message' => $formattedMessage,
            'attachment' => $formattedAttachment,
        ];
    }

    /**
     * Authorize thread membership and resolve the contained disk path for an attachment download.
     *
     * @return array{
     *   attachment: array<string, mixed>,
     *   path: string,
     *   mime: string,
     *   disposition: string,
     *   filename: string,
     *   size: int
     * }
     */
    public function resolveAttachmentForDownload(
        int $attachmentId,
        int $userId,
        bool $requestInline = false
    ): array {
        $att = $this->repo->findAttachment($attachmentId);
        if ($att === null) {
            throw new RuntimeException('Attachment not found.', 404);
        }

        $threadId = (int)$att['thread_id'];
        $this->assertMember($threadId, $userId);

        $msg = $this->repo->findRawMessage((int)$att['message_id']);
        if ($msg === null || ($msg['deleted_at'] !== null && (string)$msg['deleted_at'] !== '')) {
            throw new RuntimeException('Attachment not found.', 404);
        }

        $resolved = FileStore::resolveContained(self::attachmentStorageDir(), (string)$att['storage_filename']);
        if ($resolved === null || !is_file($resolved)) {
            throw new RuntimeException('Attachment file is unavailable.', 404);
        }

        $mime = (string)$att['mime_type'];
        if (!array_key_exists($mime, self::ALLOWED_ATTACHMENT_MIMES)) {
            $mime = 'application/octet-stream';
        }
        $inlineOk = $requestInline && in_array($mime, self::INLINE_SAFE_MIMES, true);

        return [
            'attachment' => self::formatAttachment($att),
            'path' => $resolved,
            'mime' => $mime,
            'disposition' => $inlineOk ? 'inline' : 'attachment',
            'filename' => self::sanitizeOriginalFilename((string)$att['original_name']),
            'size' => (int)(@filesize($resolved) ?: $att['file_size']),
        ];
    }

    /**
     * Store a validated upload using `FileStore::storeUpload()` when `NativeMime` is available,
     * with a deterministic binary-magic + `FileStore::writeAtomic()` fallback for Core builds
     * where `App\Core\NativeMime` is absent.
     *
     * @param array<string, mixed> $fileEntry
     * @return array{ok: bool, path?: string, filename?: string, mime?: string, size?: int, error?: string}
     */
    private function storeValidatedAttachment(array $fileEntry): array
    {
        $destDir = self::attachmentStorageDir();
        if (class_exists('App\\Core\\NativeMime')) {
            return FileStore::storeUpload(
                $fileEntry,
                $destDir,
                self::ALLOWED_ATTACHMENT_MIMES,
                self::MAX_ATTACHMENT_BYTES,
                'chat_'
            );
        }

        // 1. Validate upload transport state, SAPI provenance, and real disk byte size
        $errCode = (int)($fileEntry['error'] ?? UPLOAD_ERR_NO_FILE);
        if ($errCode !== UPLOAD_ERR_OK) {
            return ['ok' => false, 'error' => 'File upload did not complete cleanly.'];
        }

        $tmpPath = (string)($fileEntry['tmp_name'] ?? '');
        if ($tmpPath === '' || !is_file($tmpPath)) {
            return ['ok' => false, 'error' => 'Uploaded temporary file is missing.'];
        }

        $isCli = (PHP_SAPI === 'cli' || PHP_SAPI === 'phpdbg');
        if (!$isCli && !is_uploaded_file($tmpPath)) {
            return ['ok' => false, 'error' => 'Invalid upload source.'];
        }

        $size = (int)(@filesize($tmpPath) ?: 0);
        if ($size <= 0) {
            return ['ok' => false, 'error' => 'Uploaded file is empty.'];
        }
        if ($size > self::MAX_ATTACHMENT_BYTES) {
            return ['ok' => false, 'error' => 'File exceeds the 10 MB size limit.'];
        }

        // 2. Inspect actual file bytes (never trust client filename or MIME header)
        $bytes = @file_get_contents($tmpPath);
        if (!is_string($bytes) || $bytes === '') {
            return ['ok' => false, 'error' => 'Unable to read uploaded file.'];
        }
        $mime = self::sniffBinaryMime($bytes, (string)($fileEntry['name'] ?? ''));
        if (!array_key_exists($mime, self::ALLOWED_ATTACHMENT_MIMES)) {
            return ['ok' => false, 'error' => sprintf('Unsupported file type (%s).', $mime)];
        }

        // 3. Persist atomically with random filename and 0640 permissions via FileStore
        $ext = self::ALLOWED_ATTACHMENT_MIMES[$mime];
        $filename = 'chat_' . bin2hex(random_bytes(16)) . '.' . $ext;
        $destPath = rtrim($destDir, '/\\') . DIRECTORY_SEPARATOR . $filename;
        try {
            FileStore::writeAtomic($destPath, $bytes, 0640, 0750);
        } catch (\Throwable) {
            return ['ok' => false, 'error' => 'Failed to save uploaded file.'];
        }

        return [
            'ok' => true,
            'path' => $destPath,
            'filename' => $filename,
            'mime' => $mime,
            'size' => strlen($bytes),
        ];
    }

    /**
     * Deterministic binary magic-byte MIME sniffer (rejects HTML/SVG/XML/PHP even when disguised).
     */
    private static function sniffBinaryMime(string $bytes, string $clientName = ''): string
    {
        $len = strlen($bytes);
        if ($len >= 8 && str_starts_with($bytes, "\x89PNG\r\n\x1A\n")) {
            return 'image/png';
        }
        if ($len >= 3 && str_starts_with($bytes, "\xFF\xD8\xFF")) {
            return 'image/jpeg';
        }
        if ($len >= 6 && (str_starts_with($bytes, 'GIF87a') || str_starts_with($bytes, 'GIF89a'))) {
            return 'image/gif';
        }
        if ($len >= 12 && substr($bytes, 0, 4) === 'RIFF' && substr($bytes, 8, 4) === 'WEBP') {
            return 'image/webp';
        }
        if ($len >= 12 && substr($bytes, 0, 4) === 'RIFF' && substr($bytes, 8, 4) === 'WAVE') {
            return 'audio/wav';
        }
        if ($len >= 5 && str_starts_with($bytes, '%PDF-')) {
            return 'application/pdf';
        }
        if ($len >= 4 && str_starts_with($bytes, "PK\x03\x04")) {
            return 'application/zip';
        }
        if ($len >= 4 && str_starts_with($bytes, 'OggS')) {
            return 'audio/ogg';
        }
        if ($len >= 3 && (str_starts_with($bytes, 'ID3') || (ord($bytes[0]) === 0xFF && (ord($bytes[1]) & 0xE0) === 0xE0))) {
            return 'audio/mpeg';
        }
        if ($len >= 4 && str_starts_with($bytes, "\x1A\x45\xDF\xA3")) {
            return 'video/webm';
        }
        if ($len >= 12 && substr($bytes, 4, 4) === 'ftyp') {
            return 'video/mp4';
        }

        // Plain UTF-8 text / CSV check: reject binary NUL bytes and markup/script payloads
        if (!str_contains($bytes, "\x00")) {
            $head = ltrim(substr($bytes, 0, 512));
            if (preg_match('/^(?:<\?php|<\?xml|<!doctype|<html|<svg|<script\b)/i', $head) === 1) {
                return 'text/html';
            }
            if (preg_match('/^[\t\n\r\x20-\x7E\x80-\xFF]+$/', substr($bytes, 0, 4096)) === 1) {
                $ext = strtolower((string)pathinfo($clientName, PATHINFO_EXTENSION));
                return $ext === 'csv' ? 'text/csv' : 'text/plain';
            }
        }

        return 'application/octet-stream';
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
        $call = $this->enrichCallWithCaller($call);
        $signaling = $this->config->buildSignalingPayload((int)$call['id'], $threadId, $userId, $cleanType);

        return [
            'call' => $call,
            'signaling' => $signaling,
        ];
    }

    /**
     * Join/answer a ringing or active call in a thread the user belongs to.
     *
     * @return array{call: array<string, mixed>, signaling: array<string, mixed>}
     */
    public function joinCall(int $callId, int $userId): array
    {
        $call = $this->repo->findCall($callId);
        if ($call === null) {
            throw new RuntimeException('Call not found.', 404);
        }

        $threadId = (int)$call['thread_id'];
        $this->assertMember($threadId, $userId);

        if ($call['ended_at'] !== null || !in_array($call['status'], ['ringing', 'active'], true)) {
            throw new RuntimeException('This call has already ended.', 409);
        }

        if ($call['status'] === 'ringing') {
            $this->repo->updateCallStatus($callId, 'active', false);
            $call = $this->repo->findCall($callId) ?? $call;
        }

        $call = $this->enrichCallWithCaller($call);
        $signaling = $this->config->buildSignalingPayload($callId, $threadId, $userId, (string)$call['call_type']);

        return [
            'call' => $call,
            'signaling' => $signaling,
        ];
    }

    /**
     * Decline a ringing call (allowed for thread members or admin).
     *
     * @return array<string, mixed>
     */
    public function declineCall(int $callId, int $userId, bool $isAdmin = false): array
    {
        $call = $this->repo->findCall($callId);
        if ($call === null) {
            throw new RuntimeException('Call not found.', 404);
        }

        $threadId = (int)$call['thread_id'];
        if (!$isAdmin && !$this->repo->isMember($threadId, $userId)) {
            throw new RuntimeException('You do not have permission to decline this call.', 403);
        }

        $this->repo->updateCallStatus($callId, 'declined', true);
        return $this->enrichCallWithCaller($this->repo->findCall($callId) ?? $call);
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
        return $this->enrichCallWithCaller($this->repo->findCall($callId) ?? $call);
    }

    /**
     * @return array<string, mixed>|null
     */
    public function activeCallForThread(int $threadId): ?array
    {
        $call = $this->repo->findActiveCallForThread($threadId);
        return $call !== null ? $this->enrichCallWithCaller($call) : null;
    }

    /**
     * Return the newest ringing incoming call from another participant across the user's threads.
     *
     * @return array<string, mixed>|null
     */
    public function incomingCallForUser(int $userId): ?array
    {
        $call = $this->repo->findIncomingCallForUser($userId);
        return $call !== null ? $this->enrichCallWithCaller($call) : null;
    }

    /**
     * @return array<string, mixed>
     */
    public function callConfigForUser(int $userId, bool $canCall): array
    {
        return $this->config->buildClientCallConfig($userId, $canCall);
    }

    /**
     * @param array<string, mixed> $call
     * @return array<string, mixed>
     */
    private function enrichCallWithCaller(array $call): array
    {
        $callerId = (int)($call['caller_user_id'] ?? 0);
        $users = $callerId > 0 ? $this->repo->findUsersByIds([$callerId]) : [];
        $call['caller_name'] = $users[$callerId]['display_name'] ?? 'Participant';
        return $call;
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
            $preview = $singleLine !== '' ? self::truncateUtf8($singleLine, self::PREVIEW_LENGTH) : '[Attachment]';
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
     * @param list<array<string, mixed>> $rawAttachments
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
     *   reactions: list<array{emoji: string, count: int, reacted_by_me: bool}>,
     *   attachments: list<array<string, mixed>>
     * }
     */
    private function formatMessage(
        array $row,
        array $usersById,
        array $reactions,
        array $replyRowsById = [],
        array $rawAttachments = []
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

        $formattedAttachments = [];
        foreach ($rawAttachments as $att) {
            $formattedAttachments[] = self::formatAttachment($att);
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
            'attachments' => $formattedAttachments,
        ];
    }

    /**
     * @param array<string, mixed> $att
     * @return array{
     *   id: int,
     *   message_id: int,
     *   thread_id: int,
     *   original_name: string,
     *   mime_type: string,
     *   file_size: int,
     *   is_image: bool,
     *   inline_previewable: bool,
     *   url: string,
     *   inline_url: string,
     *   created_at: string
     * }
     */
    private static function formatAttachment(array $att): array
    {
        $id = (int)($att['id'] ?? 0);
        $mime = (string)($att['mime_type'] ?? 'application/octet-stream');
        $url = '/api/chat/attachments/' . $id;
        return [
            'id' => $id,
            'message_id' => (int)($att['message_id'] ?? 0),
            'thread_id' => (int)($att['thread_id'] ?? 0),
            'original_name' => (string)($att['original_name'] ?? 'attachment'),
            'mime_type' => $mime,
            'file_size' => max(0, (int)($att['file_size'] ?? 0)),
            'is_image' => !empty($att['is_image']),
            'inline_previewable' => in_array($mime, self::INLINE_SAFE_MIMES, true),
            'url' => $url,
            'inline_url' => $url . '?inline=1',
            'created_at' => (string)($att['created_at'] ?? ''),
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
