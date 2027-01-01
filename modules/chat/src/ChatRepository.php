<?php

declare(strict_types=1);

namespace WalkaboutExt\Chat;

use App\Core\Database;
use App\Core\Database\DinkyConnection;
use PDO;

/**
 * Portable multi-engine repository (DinkyDB, SQLite, MariaDB/MySQL) for the Chat module.
 *
 * Security invariants:
 * - Owns only `chat_threads`, `chat_members`, `chat_messages`, `chat_reactions`, `chat_calls`.
 * - Reads `users` strictly read-only.
 * - Uses batched queries (`IN (?, ...)`) to prevent N+1 query loops.
 */
final class ChatRepository
{
    public const int PRESENCE_ONLINE_SECONDS = 300;
    public const int PRESENCE_AWAY_SECONDS = 1800;

    private PDO|DinkyConnection|null $db;

    public function __construct(PDO|DinkyConnection|null $db = null)
    {
        $this->db = $db;
    }

    public function db(): PDO|DinkyConnection
    {
        return $this->db ?? Database::getInstance();
    }

    public static function utcNow(): string
    {
        return gmdate('Y-m-d H:i:s');
    }

    // -------------------------------------------------------------------------
    // Users (Read-Only)
    // -------------------------------------------------------------------------

    /**
     * List all active users ordered by display name / username.
     *
     * @return list<array{id: int, username: string, display_name: string}>
     */
    public function listActiveUsers(int $excludeUserId = 0): array
    {
        $sql = 'SELECT id, username, display_name FROM users WHERE is_active = 1';
        $params = [];
        if ($excludeUserId > 0) {
            $sql .= ' AND id != :uid';
            $params[':uid'] = $excludeUserId;
        }
        $sql .= ' ORDER BY username ASC, id ASC';

        $stmt = $this->db()->prepare($sql);
        $stmt->execute($params);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        $out = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $out[] = self::formatUserSummary($row);
        }
        return $out;
    }

    /**
     * Fetch active users by ID list.
     *
     * @param list<int> $userIds
     * @return array<int, array{id: int, username: string, display_name: string}>
     */
    public function findActiveUsersByIds(array $userIds): array
    {
        $clean = self::uniquePositiveInts($userIds);
        if ($clean === []) {
            return [];
        }

        $placeholders = self::placeholders(count($clean));
        $stmt = $this->db()->prepare(
            "SELECT id, username, display_name FROM users WHERE is_active = 1 AND id IN ({$placeholders})"
        );
        $stmt->execute($clean);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        $map = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $formatted = self::formatUserSummary($row);
            $map[$formatted['id']] = $formatted;
        }
        return $map;
    }

    /**
     * Fetch users by ID list regardless of active flag (for historical message senders).
     *
     * @param list<int> $userIds
     * @return array<int, array{id: int, username: string, display_name: string}>
     */
    public function findUsersByIds(array $userIds): array
    {
        $clean = self::uniquePositiveInts($userIds);
        if ($clean === []) {
            return [];
        }

        $placeholders = self::placeholders(count($clean));
        $stmt = $this->db()->prepare(
            "SELECT id, username, display_name FROM users WHERE id IN ({$placeholders})"
        );
        $stmt->execute($clean);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        $map = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $formatted = self::formatUserSummary($row);
            $map[$formatted['id']] = $formatted;
        }
        return $map;
    }

    /**
     * Batch-resolve presence (`online`, `away`, `offline`) for user IDs from Core
     * `sessions.last_activity_at`. Gracefully defaults to `offline` if `sessions` is unavailable.
     *
     * @param list<int> $userIds
     * @return array<int, array{presence: string, last_active_at: ?int}>
     */
    public function fetchPresenceByUserIds(array $userIds): array
    {
        $clean = self::uniquePositiveInts($userIds);
        if ($clean === []) {
            return [];
        }

        $result = [];
        foreach ($clean as $uid) {
            $result[$uid] = ['presence' => 'offline', 'last_active_at' => null];
        }

        try {
            $placeholders = self::placeholders(count($clean));
            $stmt = $this->db()->prepare(
                "SELECT user_id, MAX(last_activity_at) AS last_seen
                 FROM sessions
                 WHERE user_id IN ({$placeholders})
                 GROUP BY user_id"
            );
            $stmt->execute($clean);
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
            $now = time();

            foreach (is_array($rows) ? $rows : [] as $row) {
                $uid = (int)($row['user_id'] ?? 0);
                $lastSeen = isset($row['last_seen']) && is_numeric($row['last_seen'])
                    ? (int)$row['last_seen']
                    : 0;
                if ($uid <= 0 || $lastSeen <= 0) {
                    continue;
                }
                $age = max(0, $now - $lastSeen);
                $state = $age <= self::PRESENCE_ONLINE_SECONDS
                    ? 'online'
                    : ($age <= self::PRESENCE_AWAY_SECONDS ? 'away' : 'offline');
                $result[$uid] = [
                    'presence' => $state,
                    'last_active_at' => $lastSeen,
                ];
            }
        } catch (\Throwable) {
            // Graceful offline default if sessions table is absent in minimal test schemas.
        }

        return $result;
    }

    /**
     * Fetch raw threads a user belongs to along with that user's `last_read_message_id`.
     *
     * @return list<array<string, mixed>>
     */
    public function listRawThreadsForUser(int $userId): array
    {
        $stmt = $this->db()->prepare(
            'SELECT t.id, t.thread_type, t.title, t.created_by, t.created_at, t.updated_at,
                    cm.role AS my_role, cm.last_read_message_id
             FROM chat_threads t
             INNER JOIN chat_members cm ON cm.thread_id = t.id
             WHERE cm.user_id = :uid
             ORDER BY t.updated_at DESC, t.id DESC'
        );
        $stmt->execute([':uid' => $userId]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return is_array($rows) ? $rows : [];
    }

    /**
     * Fetch a single thread row for a member, or null if not found / not a member.
     *
     * @return array<string, mixed>|null
     */
    public function findRawThreadForUser(int $threadId, int $userId): ?array
    {
        $stmt = $this->db()->prepare(
            'SELECT t.id, t.thread_type, t.title, t.created_by, t.created_at, t.updated_at,
                    cm.role AS my_role, cm.last_read_message_id
             FROM chat_threads t
             INNER JOIN chat_members cm ON cm.thread_id = t.id
             WHERE t.id = :tid AND cm.user_id = :uid
             LIMIT 1'
        );
        $stmt->execute([':tid' => $threadId, ':uid' => $userId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $row : null;
    }

    public function isMember(int $threadId, int $userId): bool
    {
        $stmt = $this->db()->prepare(
            'SELECT 1 FROM chat_members WHERE thread_id = :tid AND user_id = :uid LIMIT 1'
        );
        $stmt->execute([':tid' => $threadId, ':uid' => $userId]);
        return $stmt->fetchColumn() !== false;
    }

    /**
     * Batch-load member records (with user details) grouped by `thread_id`.
     *
     * @param list<int> $threadIds
     * @return array<int, list<array{id: int, username: string, display_name: string, role: string}>>
     */
    public function listMembersByThreadIds(array $threadIds): array
    {
        $clean = self::uniquePositiveInts($threadIds);
        if ($clean === []) {
            return [];
        }

        $placeholders = self::placeholders(count($clean));
        $stmt = $this->db()->prepare(
            "SELECT cm.thread_id, cm.user_id, cm.role, u.username, u.display_name
             FROM chat_members cm
             INNER JOIN users u ON u.id = cm.user_id
             WHERE cm.thread_id IN ({$placeholders})
             ORDER BY cm.joined_at ASC, cm.user_id ASC"
        );
        $stmt->execute($clean);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        $grouped = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $tid = (int)$row['thread_id'];
            $summary = self::formatUserSummary([
                'id' => $row['user_id'],
                'username' => $row['username'] ?? '',
                'display_name' => $row['display_name'] ?? '',
            ]);
            $grouped[$tid][] = [
                'id' => $summary['id'],
                'username' => $summary['username'],
                'display_name' => $summary['display_name'],
                'role' => (string)($row['role'] ?? 'member'),
            ];
        }
        return $grouped;
    }

    /**
     * Find an existing 1-to-1 DM thread between two users, if any.
     */
    public function findExistingDmThreadId(int $userA, int $userB): ?int
    {
        $stmt = $this->db()->prepare(
            "SELECT t.id
             FROM chat_threads t
             INNER JOIN chat_members cm ON cm.thread_id = t.id
             WHERE t.thread_type = 'dm' AND cm.user_id = :uid
             ORDER BY t.id ASC"
        );
        $stmt->execute([':uid' => $userA]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        if (!is_array($rows) || $rows === []) {
            return null;
        }

        $candidateIds = array_map(static fn (array $r): int => (int)$r['id'], $rows);
        $placeholders = self::placeholders(count($candidateIds));
        $mStmt = $this->db()->prepare(
            "SELECT thread_id, user_id FROM chat_members WHERE thread_id IN ({$placeholders})"
        );
        $mStmt->execute($candidateIds);
        $memberRows = $mStmt->fetchAll(PDO::FETCH_ASSOC);

        $byThread = [];
        foreach (is_array($memberRows) ? $memberRows : [] as $mr) {
            $byThread[(int)$mr['thread_id']][] = (int)$mr['user_id'];
        }

        $target = [$userA, $userB];
        sort($target);

        foreach ($candidateIds as $tid) {
            $members = $byThread[$tid] ?? [];
            sort($members);
            if ($members === $target) {
                return $tid;
            }
        }
        return null;
    }

    /**
     * Create a new thread and add its initial members atomically.
     *
     * @param list<array{user_id: int, role: string}> $members
     */
    public function createThread(string $type, string $title, int $createdBy, array $members): int
    {
        $now = self::utcNow();
        $db = $this->db();

        $inTx = method_exists($db, 'inTransaction') && $db->inTransaction();
        if (!$inTx) {
            $db->beginTransaction();
        }
        try {
            $stmt = $db->prepare(
                'INSERT INTO chat_threads (thread_type, title, created_by, created_at, updated_at)
                 VALUES (:type, :title, :created_by, :created_at, :updated_at)'
            );
            $stmt->execute([
                ':type' => $type,
                ':title' => $title,
                ':created_by' => $createdBy,
                ':created_at' => $now,
                ':updated_at' => $now,
            ]);
            $threadId = (int)$db->lastInsertId();

            $mStmt = $db->prepare(
                'INSERT INTO chat_members (thread_id, user_id, role, last_read_message_id, joined_at)
                 VALUES (:tid, :uid, :role, NULL, :joined_at)'
            );
            foreach ($members as $member) {
                $mStmt->execute([
                    ':tid' => $threadId,
                    ':uid' => (int)$member['user_id'],
                    ':role' => (string)$member['role'],
                    ':joined_at' => $now,
                ]);
            }

            if (!$inTx) {
                $db->commit();
            }
            return $threadId;
        } catch (\Throwable $e) {
            if (!$inTx && $db->inTransaction()) {
                $db->rollBack();
            }
            throw $e;
        }
    }

    public function touchThread(int $threadId, ?string $timestamp = null): void
    {
        $stmt = $this->db()->prepare(
            'UPDATE chat_threads SET updated_at = :ts WHERE id = :tid'
        );
        $stmt->execute([
            ':ts' => $timestamp ?? self::utcNow(),
            ':tid' => $threadId,
        ]);
    }

    /**
     * Batch-load the latest non-deleted message per thread.
     *
     * @param list<int> $threadIds
     * @return array<int, array{id: int, thread_id: int, body: string, created_at: string}>
     */
    public function latestMessagesByThreadIds(array $threadIds): array
    {
        $clean = self::uniquePositiveInts($threadIds);
        if ($clean === []) {
            return [];
        }

        $placeholders = self::placeholders(count($clean));
        $maxStmt = $this->db()->prepare(
            "SELECT thread_id, MAX(id) AS max_id
             FROM chat_messages
             WHERE deleted_at IS NULL AND thread_id IN ({$placeholders})
             GROUP BY thread_id"
        );
        $maxStmt->execute($clean);
        $maxRows = $maxStmt->fetchAll(PDO::FETCH_ASSOC);

        $msgIds = [];
        foreach (is_array($maxRows) ? $maxRows : [] as $r) {
            $mid = (int)($r['max_id'] ?? 0);
            if ($mid > 0) {
                $msgIds[] = $mid;
            }
        }
        if ($msgIds === []) {
            return [];
        }

        $msgPh = self::placeholders(count($msgIds));
        $stmt = $this->db()->prepare(
            "SELECT id, thread_id, body, created_at
             FROM chat_messages
             WHERE id IN ({$msgPh})"
        );
        $stmt->execute($msgIds);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        $out = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $tid = (int)$row['thread_id'];
            $out[$tid] = [
                'id' => (int)$row['id'],
                'thread_id' => $tid,
                'body' => (string)($row['body'] ?? ''),
                'created_at' => (string)($row['created_at'] ?? ''),
            ];
        }
        return $out;
    }

    /**
     * Batch-compute unread counts per thread for a given user.
     *
     * @param list<int> $threadIds
     * @return array<int, int>
     */
    public function unreadCountsByThreadIds(int $userId, array $threadIds): array
    {
        $clean = self::uniquePositiveInts($threadIds);
        if ($clean === []) {
            return [];
        }

        $placeholders = self::placeholders(count($clean));
        $sql = "SELECT m.thread_id, COUNT(*) AS unread_cnt
                FROM chat_messages m
                INNER JOIN chat_members cm ON cm.thread_id = m.thread_id AND cm.user_id = ?
                WHERE m.deleted_at IS NULL
                  AND m.thread_id IN ({$placeholders})
                  AND (cm.last_read_message_id IS NULL OR m.id > cm.last_read_message_id)
                  AND (m.sender_user_id IS NULL OR m.sender_user_id != ?)
                GROUP BY m.thread_id";

        $params = array_merge([$userId], $clean, [$userId]);
        $stmt = $this->db()->prepare($sql);
        $stmt->execute($params);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        $counts = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $counts[(int)$row['thread_id']] = (int)$row['unread_cnt'];
        }
        return $counts;
    }

    public function latestMessageId(int $threadId): int
    {
        $stmt = $this->db()->prepare(
            'SELECT MAX(id) FROM chat_messages WHERE thread_id = :tid AND deleted_at IS NULL'
        );
        $stmt->execute([':tid' => $threadId]);
        $val = $stmt->fetchColumn();
        return is_numeric($val) ? (int)$val : 0;
    }

    public function updateLastReadMessageId(int $threadId, int $userId, int $messageId): void
    {
        if ($messageId <= 0) {
            return;
        }
        $stmt = $this->db()->prepare(
            'UPDATE chat_members
             SET last_read_message_id = :mid
             WHERE thread_id = :tid
               AND user_id = :uid
               AND (last_read_message_id IS NULL OR last_read_message_id < :mid_check)'
        );
        $stmt->execute([
            ':mid' => $messageId,
            ':tid' => $threadId,
            ':uid' => $userId,
            ':mid_check' => $messageId,
        ]);
    }

    // -------------------------------------------------------------------------
    // Messages & Reactions
    // -------------------------------------------------------------------------

    /**
     * Fetch non-deleted messages for a thread with optional incremental `after_id` cursor
     * and optional case-insensitive substring `search` filter.
     *
     * @return list<array<string, mixed>>
     */
    public function listRawMessages(int $threadId, int $afterId = 0, int $limit = 100, string $search = ''): array
    {
        $safeLimit = max(1, min(200, $limit));
        $sql = 'SELECT id, thread_id, sender_type, sender_user_id, body, metadata_json, edited_at, created_at
                FROM chat_messages
                WHERE thread_id = :tid AND deleted_at IS NULL';
        $params = [':tid' => $threadId];

        if ($afterId > 0) {
            $sql .= ' AND id > :after_id';
            $params[':after_id'] = $afterId;
        }
        $cleanSearch = trim($search);
        if ($cleanSearch !== '') {
            $sql .= ' AND LOWER(body) LIKE :search';
            $params[':search'] = '%' . strtolower($cleanSearch) . '%';
        }
        $sql .= ' ORDER BY id ASC LIMIT ' . $safeLimit;

        $stmt = $this->db()->prepare($sql);
        $stmt->execute($params);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        return is_array($rows) ? $rows : [];
    }

    /**
     * Batch-load referenced messages within a single thread (used to resolve quoted reply previews).
     *
     * @param list<int> $messageIds
     * @return array<int, array<string, mixed>>
     */
    public function findRawMessagesByIds(int $threadId, array $messageIds): array
    {
        $clean = self::uniquePositiveInts($messageIds);
        if ($threadId <= 0 || $clean === []) {
            return [];
        }

        $placeholders = self::placeholders(count($clean));
        $stmt = $this->db()->prepare(
            "SELECT id, thread_id, sender_type, sender_user_id, body, deleted_at, created_at
             FROM chat_messages
             WHERE thread_id = ? AND id IN ({$placeholders})"
        );
        $stmt->execute(array_merge([$threadId], $clean));
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        $map = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $map[(int)$row['id']] = $row;
        }
        return $map;
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findRawMessage(int $messageId): ?array
    {
        $stmt = $this->db()->prepare(
            'SELECT id, thread_id, sender_type, sender_user_id, body, metadata_json, edited_at, deleted_at, created_at
             FROM chat_messages
             WHERE id = :id
             LIMIT 1'
        );
        $stmt->execute([':id' => $messageId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $row : null;
    }

    /**
     * Insert a new message and return its full row.
     *
     * @return array<string, mixed>
     */
    public function insertMessage(
        int $threadId,
        ?int $senderUserId,
        string $body,
        string $senderType = 'user',
        string $metadataJson = '{}'
    ): array {
        $now = self::utcNow();
        $db = $this->db();
        $stmt = $db->prepare(
            'INSERT INTO chat_messages (thread_id, sender_type, sender_user_id, body, metadata_json, edited_at, deleted_at, created_at)
             VALUES (:tid, :stype, :suid, :body, :meta, NULL, NULL, :ts)'
        );
        $stmt->execute([
            ':tid' => $threadId,
            ':stype' => $senderType,
            ':suid' => $senderUserId,
            ':body' => $body,
            ':meta' => $metadataJson,
            ':ts' => $now,
        ]);
        $id = (int)$db->lastInsertId();

        return [
            'id' => $id,
            'thread_id' => $threadId,
            'sender_type' => $senderType,
            'sender_user_id' => $senderUserId,
            'body' => $body,
            'metadata_json' => $metadataJson,
            'edited_at' => null,
            'deleted_at' => null,
            'created_at' => $now,
        ];
    }

    public function updateMessageBody(int $messageId, string $body): string
    {
        $now = self::utcNow();
        $stmt = $this->db()->prepare(
            'UPDATE chat_messages SET body = :body, edited_at = :ts WHERE id = :id AND deleted_at IS NULL'
        );
        $stmt->execute([
            ':body' => $body,
            ':ts' => $now,
            ':id' => $messageId,
        ]);
        return $now;
    }

    public function softDeleteMessage(int $messageId): void
    {
        $stmt = $this->db()->prepare(
            'UPDATE chat_messages SET deleted_at = :ts WHERE id = :id AND deleted_at IS NULL'
        );
        $stmt->execute([
            ':ts' => self::utcNow(),
            ':id' => $messageId,
        ]);
    }

    /**
     * Toggle a user's emoji reaction on a message; returns true if added, false if removed.
     */
    public function toggleReaction(int $messageId, int $userId, string $emoji): bool
    {
        $stmt = $this->db()->prepare(
            'SELECT id FROM chat_reactions WHERE message_id = :mid AND user_id = :uid AND emoji = :emoji LIMIT 1'
        );
        $stmt->execute([
            ':mid' => $messageId,
            ':uid' => $userId,
            ':emoji' => $emoji,
        ]);
        $existingId = $stmt->fetchColumn();

        if ($existingId !== false) {
            $del = $this->db()->prepare('DELETE FROM chat_reactions WHERE id = :id');
            $del->execute([':id' => (int)$existingId]);
            return false;
        }

        $ins = $this->db()->prepare(
            'INSERT INTO chat_reactions (message_id, user_id, emoji, created_at)
             VALUES (:mid, :uid, :emoji, :ts)'
        );
        $ins->execute([
            ':mid' => $messageId,
            ':uid' => $userId,
            ':emoji' => $emoji,
            ':ts' => self::utcNow(),
        ]);
        return true;
    }

    /**
     * Batch-load aggregated reactions grouped by `message_id`.
     *
     * @param list<int> $messageIds
     * @return array<int, list<array{emoji: string, count: int, reacted_by_me: bool}>>
     */
    public function listReactionsByMessageIds(array $messageIds, int $viewerUserId): array
    {
        $clean = self::uniquePositiveInts($messageIds);
        if ($clean === []) {
            return [];
        }

        $placeholders = self::placeholders(count($clean));
        $stmt = $this->db()->prepare(
            "SELECT message_id, user_id, emoji
             FROM chat_reactions
             WHERE message_id IN ({$placeholders})
             ORDER BY id ASC"
        );
        $stmt->execute($clean);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        /** @var array<int, array<string, array{emoji: string, count: int, reacted_by_me: bool}>> $acc */
        $acc = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $mid = (int)$row['message_id'];
            $uid = (int)$row['user_id'];
            $emoji = (string)$row['emoji'];
            if (!isset($acc[$mid][$emoji])) {
                $acc[$mid][$emoji] = [
                    'emoji' => $emoji,
                    'count' => 0,
                    'reacted_by_me' => false,
                ];
            }
            $acc[$mid][$emoji]['count']++;
            if ($uid === $viewerUserId) {
                $acc[$mid][$emoji]['reacted_by_me'] = true;
            }
        }

        $out = [];
        foreach ($acc as $mid => $byEmoji) {
            $out[$mid] = array_values($byEmoji);
        }
        return $out;
    }

    // -------------------------------------------------------------------------
    // Attachments
    // -------------------------------------------------------------------------

    /**
     * Insert a stored attachment row linked to a chat message.
     *
     * @return array<string, mixed>
     */
    public function insertAttachment(
        int $threadId,
        int $messageId,
        ?int $uploaderUserId,
        string $storageFilename,
        string $originalName,
        string $mimeType,
        int $fileSize,
        bool $isImage
    ): array {
        $now = self::utcNow();
        $db = $this->db();
        $stmt = $db->prepare(
            'INSERT INTO chat_attachments
             (thread_id, message_id, uploader_user_id, storage_filename, original_name, mime_type, file_size, is_image, created_at)
             VALUES (:tid, :mid, :uid, :sf, :on, :mime, :sz, :img, :ts)'
        );
        $stmt->execute([
            ':tid' => $threadId,
            ':mid' => $messageId,
            ':uid' => $uploaderUserId,
            ':sf' => $storageFilename,
            ':on' => $originalName,
            ':mime' => $mimeType,
            ':sz' => $fileSize,
            ':img' => $isImage ? 1 : 0,
            ':ts' => $now,
        ]);
        $id = (int)$db->lastInsertId();

        return [
            'id' => $id,
            'thread_id' => $threadId,
            'message_id' => $messageId,
            'uploader_user_id' => $uploaderUserId,
            'storage_filename' => $storageFilename,
            'original_name' => $originalName,
            'mime_type' => $mimeType,
            'file_size' => $fileSize,
            'is_image' => $isImage,
            'created_at' => $now,
        ];
    }

    /**
     * Find a single attachment row by ID.
     *
     * @return array<string, mixed>|null
     */
    public function findAttachment(int $attachmentId): ?array
    {
        if ($attachmentId <= 0) {
            return null;
        }
        try {
            $stmt = $this->db()->prepare(
                'SELECT id, thread_id, message_id, uploader_user_id, storage_filename, original_name, mime_type, file_size, is_image, created_at
                 FROM chat_attachments
                 WHERE id = :id
                 LIMIT 1'
            );
            $stmt->execute([':id' => $attachmentId]);
            $row = $stmt->fetch(PDO::FETCH_ASSOC);
            return is_array($row) ? self::formatAttachmentRow($row) : null;
        } catch (\Throwable) {
            return null;
        }
    }

    /**
     * Batch-load attachments grouped by `message_id` (avoids N+1 queries on timeline loads).
     *
     * @param list<int> $messageIds
     * @return array<int, list<array<string, mixed>>>
     */
    public function listAttachmentsByMessageIds(array $messageIds): array
    {
        $clean = self::uniquePositiveInts($messageIds);
        if ($clean === []) {
            return [];
        }

        try {
            $placeholders = self::placeholders(count($clean));
            $stmt = $this->db()->prepare(
                "SELECT id, thread_id, message_id, uploader_user_id, storage_filename, original_name, mime_type, file_size, is_image, created_at
                 FROM chat_attachments
                 WHERE message_id IN ({$placeholders})
                 ORDER BY id ASC"
            );
            $stmt->execute($clean);
            $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        } catch (\Throwable) {
            return [];
        }

        $out = [];
        foreach (is_array($rows) ? $rows : [] as $row) {
            $mid = (int)$row['message_id'];
            $out[$mid][] = self::formatAttachmentRow($row);
        }
        return $out;
    }

    // -------------------------------------------------------------------------
    // Calls
    // -------------------------------------------------------------------------

    /**
     * @return array<string, mixed>
     */
    public function insertCall(int $threadId, int $callerUserId, string $callType): array
    {
        $now = self::utcNow();
        $db = $this->db();
        $stmt = $db->prepare(
            'INSERT INTO chat_calls (thread_id, caller_user_id, call_type, status, started_at, ended_at)
             VALUES (:tid, :uid, :ctype, :status, :started_at, NULL)'
        );
        $stmt->execute([
            ':tid' => $threadId,
            ':uid' => $callerUserId,
            ':ctype' => $callType,
            ':status' => 'ringing',
            ':started_at' => $now,
        ]);
        $id = (int)$db->lastInsertId();

        return [
            'id' => $id,
            'thread_id' => $threadId,
            'caller_user_id' => $callerUserId,
            'call_type' => $callType,
            'status' => 'ringing',
            'started_at' => $now,
            'ended_at' => null,
        ];
    }

    /**
     * @return array<string, mixed>|null
     */
    public function findCall(int $callId): ?array
    {
        $stmt = $this->db()->prepare(
            'SELECT id, thread_id, caller_user_id, call_type, status, started_at, ended_at
             FROM chat_calls
             WHERE id = :id
             LIMIT 1'
        );
        $stmt->execute([':id' => $callId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::formatCallRow($row) : null;
    }

    /**
     * Return the newest active (non-ended) call for a thread, or null.
     *
     * @return array<string, mixed>|null
     */
    public function findActiveCallForThread(int $threadId): ?array
    {
        $stmt = $this->db()->prepare(
            "SELECT id, thread_id, caller_user_id, call_type, status, started_at, ended_at
             FROM chat_calls
             WHERE thread_id = :tid AND ended_at IS NULL AND status IN ('ringing', 'active')
             ORDER BY id DESC
             LIMIT 1"
        );
        $stmt->execute([':tid' => $threadId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::formatCallRow($row) : null;
    }

    public function updateCallStatus(int $callId, string $status, bool $markEnded = false): void
    {
        if ($markEnded) {
            $stmt = $this->db()->prepare(
                'UPDATE chat_calls SET status = :st, ended_at = :ts WHERE id = :id AND ended_at IS NULL'
            );
            $stmt->execute([
                ':st' => $status,
                ':ts' => self::utcNow(),
                ':id' => $callId,
            ]);
            return;
        }

        $stmt = $this->db()->prepare(
            'UPDATE chat_calls SET status = :st WHERE id = :id AND ended_at IS NULL'
        );
        $stmt->execute([
            ':st' => $status,
            ':id' => $callId,
        ]);
    }

    /**
     * Find the newest ringing incoming call for a user across all threads they belong to.
     *
     * @return array<string, mixed>|null
     */
    public function findIncomingCallForUser(int $userId): ?array
    {
        if ($userId <= 0) {
            return null;
        }
        $stmt = $this->db()->prepare(
            "SELECT c.id, c.thread_id, c.caller_user_id, c.call_type, c.status, c.started_at, c.ended_at
             FROM chat_calls c
             INNER JOIN chat_members m ON m.thread_id = c.thread_id
             WHERE m.user_id = :uid
               AND c.caller_user_id <> :uid2
               AND c.ended_at IS NULL
               AND c.status = 'ringing'
             ORDER BY c.id DESC
             LIMIT 1"
        );
        $stmt->execute([':uid' => $userId, ':uid2' => $userId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? self::formatCallRow($row) : null;
    }

    public function endCall(int $callId): void
    {
        $stmt = $this->db()->prepare(
            "UPDATE chat_calls SET status = 'ended', ended_at = :ts WHERE id = :id AND ended_at IS NULL"
        );
        $stmt->execute([
            ':ts' => self::utcNow(),
            ':id' => $callId,
        ]);
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    /**
     * @param array<string, mixed> $row
     * @return array{id: int, username: string, display_name: string}
     */
    public static function formatUserSummary(array $row): array
    {
        $username = trim((string)($row['username'] ?? ''));
        $display = trim((string)($row['display_name'] ?? ''));
        return [
            'id' => (int)($row['id'] ?? 0),
            'username' => $username,
            'display_name' => $display !== '' ? $display : $username,
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @return array{
     *   id: int,
     *   thread_id: int,
     *   message_id: int,
     *   uploader_user_id: ?int,
     *   storage_filename: string,
     *   original_name: string,
     *   mime_type: string,
     *   file_size: int,
     *   is_image: bool,
     *   created_at: string
     * }
     */
    private static function formatAttachmentRow(array $row): array
    {
        $uploader = isset($row['uploader_user_id']) && is_numeric($row['uploader_user_id'])
            ? (int)$row['uploader_user_id']
            : null;
        return [
            'id' => (int)$row['id'],
            'thread_id' => (int)$row['thread_id'],
            'message_id' => (int)$row['message_id'],
            'uploader_user_id' => $uploader,
            'storage_filename' => (string)($row['storage_filename'] ?? ''),
            'original_name' => (string)($row['original_name'] ?? 'attachment'),
            'mime_type' => (string)($row['mime_type'] ?? 'application/octet-stream'),
            'file_size' => max(0, (int)($row['file_size'] ?? 0)),
            'is_image' => !empty($row['is_image']),
            'created_at' => (string)($row['created_at'] ?? ''),
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @return array{id: int, thread_id: int, caller_user_id: int, call_type: string, status: string, started_at: string, ended_at: ?string}
     */
    private static function formatCallRow(array $row): array
    {
        $ended = isset($row['ended_at']) && (string)$row['ended_at'] !== '' ? (string)$row['ended_at'] : null;
        return [
            'id' => (int)$row['id'],
            'thread_id' => (int)$row['thread_id'],
            'caller_user_id' => (int)$row['caller_user_id'],
            'call_type' => (string)($row['call_type'] ?? 'audio'),
            'status' => (string)($row['status'] ?? 'ringing'),
            'started_at' => (string)($row['started_at'] ?? ''),
            'ended_at' => $ended,
        ];
    }

    /**
     * @param list<int> $ids
     * @return list<int>
     */
    private static function uniquePositiveInts(array $ids): array
    {
        $out = [];
        foreach ($ids as $id) {
            $int = (int)$id;
            if ($int > 0) {
                $out[$int] = $int;
            }
        }
        return array_values($out);
    }

    private static function placeholders(int $count): string
    {
        return implode(', ', array_fill(0, max(1, $count), '?'));
    }
}
