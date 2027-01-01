<?php

declare(strict_types=1);

namespace WalkaboutExt\Friends;

use App\Core\Database;
use App\Core\Database\DinkyConnection;
use InvalidArgumentException;
use PDO;
use RuntimeException;

/**
 * Portable multi-engine (DinkyDB, SQLite, MariaDB) social graph service for the Friends module.
 *
 * Owns `user_friends` and `user_blocks` queries and mutations. Uses standard ANSI SQL with
 * distinct named parameters so every query executes identically across DinkyDB, SQLite, and MySQL.
 */
final class FriendsService
{
    public const int PRESENCE_ONLINE_SECONDS = 300;
    public const int PRESENCE_AWAY_SECONDS = 1800;

    private PDO|DinkyConnection|null $db;

    public function __construct(PDO|DinkyConnection|null $db = null)
    {
        $this->db = $db;
    }

    private function conn(): PDO|DinkyConnection
    {
        return $this->db ?? Database::getInstance();
    }

    // -------------------------------------------------------------------------
    // Relationship & Graph Predicates (used by EventBus hooks & controllers)
    // -------------------------------------------------------------------------

    /**
     * Returns true if either user has blocked the other in `user_blocks`.
     */
    public function isBlocked(int $userId, int $otherUserId): bool
    {
        if ($userId <= 0 || $otherUserId <= 0 || $userId === $otherUserId) {
            return false;
        }

        $stmt = $this->conn()->prepare(
            'SELECT 1
             FROM user_blocks
             WHERE (user_id = :a1 AND blocked_user_id = :b1)
                OR (user_id = :b2 AND blocked_user_id = :a2)
             LIMIT 1'
        );
        $stmt->execute([
            ':a1' => $userId,
            ':b1' => $otherUserId,
            ':b2' => $otherUserId,
            ':a2' => $userId,
        ]);

        return $stmt->fetchColumn() !== false;
    }

    /**
     * Returns true if `$blockerId` has specifically blocked `$blockedId`.
     */
    public function hasBlocked(int $blockerId, int $blockedId): bool
    {
        if ($blockerId <= 0 || $blockedId <= 0 || $blockerId === $blockedId) {
            return false;
        }

        $stmt = $this->conn()->prepare(
            'SELECT 1 FROM user_blocks WHERE user_id = :u AND blocked_user_id = :b LIMIT 1'
        );
        $stmt->execute([':u' => $blockerId, ':b' => $blockedId]);

        return $stmt->fetchColumn() !== false;
    }

    /**
     * Returns true if an accepted friendship exists between the two users.
     */
    public function areFriends(int $userId, int $otherUserId): bool
    {
        if ($userId <= 0 || $otherUserId <= 0 || $userId === $otherUserId) {
            return false;
        }

        $stmt = $this->conn()->prepare(
            "SELECT 1
             FROM user_friends
             WHERE status = 'accepted'
               AND ((user_id = :a1 AND friend_user_id = :b1)
                 OR (user_id = :b2 AND friend_user_id = :a2))
             LIMIT 1"
        );
        $stmt->execute([
            ':a1' => $userId,
            ':b1' => $otherUserId,
            ':b2' => $otherUserId,
            ':a2' => $userId,
        ]);

        return $stmt->fetchColumn() !== false;
    }

    /**
     * Returns deduplicated lists of accepted friend user IDs and bidirectional blocked user IDs.
     *
     * @return array{friend_ids: list<int>, blocked_ids: list<int>}
     */
    public function getFriendAndBlockedIds(int $userId): array
    {
        if ($userId <= 0) {
            return ['friend_ids' => [], 'blocked_ids' => []];
        }

        $conn = $this->conn();

        // 1. Collect accepted friend IDs in a single query.
        $fStmt = $conn->prepare(
            "SELECT user_id, friend_user_id
             FROM user_friends
             WHERE status = 'accepted' AND (user_id = :u1 OR friend_user_id = :u2)"
        );
        $fStmt->execute([':u1' => $userId, ':u2' => $userId]);
        $friendMap = [];
        foreach ($fStmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
            $a = (int)($row['user_id'] ?? 0);
            $b = (int)($row['friend_user_id'] ?? 0);
            $other = $a === $userId ? $b : $a;
            if ($other > 0 && $other !== $userId) {
                $friendMap[$other] = true;
            }
        }

        // 2. Collect blocked IDs in both directions in a single query.
        $bStmt = $conn->prepare(
            'SELECT user_id, blocked_user_id
             FROM user_blocks
             WHERE user_id = :u1 OR blocked_user_id = :u2'
        );
        $bStmt->execute([':u1' => $userId, ':u2' => $userId]);
        $blockedMap = [];
        foreach ($bStmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
            $a = (int)($row['user_id'] ?? 0);
            $b = (int)($row['blocked_user_id'] ?? 0);
            $other = $a === $userId ? $b : $a;
            if ($other > 0 && $other !== $userId) {
                $blockedMap[$other] = true;
            }
        }

        $friendIds = array_keys($friendMap);
        $blockedIds = array_keys($blockedMap);
        sort($friendIds);
        sort($blockedIds);

        return [
            'friend_ids' => $friendIds,
            'blocked_ids' => $blockedIds,
        ];
    }

    // -------------------------------------------------------------------------
    // Queries & Listings (Zero N+1)
    // -------------------------------------------------------------------------

    /**
     * Returns badge/tab counts for a user without N+1 queries.
     *
     * @return array{friends: int, incoming: int, outgoing: int, blocked: int}
     */
    public function getCounts(int $userId): array
    {
        if ($userId <= 0) {
            return ['friends' => 0, 'incoming' => 0, 'outgoing' => 0, 'blocked' => 0];
        }

        $conn = $this->conn();

        $fStmt = $conn->prepare(
            "SELECT
                SUM(CASE WHEN uf.status = 'accepted' THEN 1 ELSE 0 END) AS friends_count,
                SUM(CASE WHEN uf.status = 'pending' AND uf.friend_user_id = :u1 THEN 1 ELSE 0 END) AS incoming_count,
                SUM(CASE WHEN uf.status = 'pending' AND uf.user_id = :u2 THEN 1 ELSE 0 END) AS outgoing_count
             FROM user_friends uf
             INNER JOIN users u ON u.id = CASE WHEN uf.user_id = :u3 THEN uf.friend_user_id ELSE uf.user_id END
             WHERE (uf.user_id = :u4 OR uf.friend_user_id = :u5)
               AND u.is_active = 1"
        );
        $fStmt->execute([
            ':u1' => $userId,
            ':u2' => $userId,
            ':u3' => $userId,
            ':u4' => $userId,
            ':u5' => $userId,
        ]);
        $fRow = $fStmt->fetch(PDO::FETCH_ASSOC) ?: [];

        $bStmt = $conn->prepare(
            'SELECT COUNT(*)
             FROM user_blocks ub
             INNER JOIN users u ON u.id = ub.blocked_user_id
             WHERE ub.user_id = :u1'
        );
        $bStmt->execute([':u1' => $userId]);
        $blockedCount = (int)$bStmt->fetchColumn();

        return [
            'friends' => (int)($fRow['friends_count'] ?? 0),
            'incoming' => (int)($fRow['incoming_count'] ?? 0),
            'outgoing' => (int)($fRow['outgoing_count'] ?? 0),
            'blocked' => $blockedCount,
        ];
    }

    /**
     * Lists accepted friends for `$userId`, optionally filtered by username/display_name.
     *
     * @return list<array<string, mixed>>
     */
    public function listFriends(int $userId, string $search = ''): array
    {
        if ($userId <= 0) {
            return [];
        }

        $q = trim($search);
        $params = [
            ':u1' => $userId,
            ':u2' => $userId,
            ':u3' => $userId,
        ];
        $searchClause = '';
        if ($q !== '') {
            $like = '%' . strtolower($q) . '%';
            $searchClause = ' AND (LOWER(u.username) LIKE :q1 OR LOWER(u.display_name) LIKE :q2)';
            $params[':q1'] = $like;
            $params[':q2'] = $like;
        }

        $sql = "SELECT
                    uf.id AS relation_id,
                    uf.updated_at AS since,
                    u.id,
                    u.username,
                    u.display_name,
                    u.avatar_url
                FROM user_friends uf
                INNER JOIN users u ON u.id = CASE WHEN uf.user_id = :u1 THEN uf.friend_user_id ELSE uf.user_id END
                WHERE uf.status = 'accepted'
                  AND (uf.user_id = :u2 OR uf.friend_user_id = :u3)
                  AND u.is_active = 1{$searchClause}
                ORDER BY LOWER(CASE WHEN u.display_name <> '' THEN u.display_name ELSE u.username END) ASC, u.id ASC";

        $stmt = $this->conn()->prepare($sql);
        $stmt->execute($params);

        $rawRows = $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
        $userIds = array_map(static fn (array $r): int => (int)($r['id'] ?? 0), $rawRows);
        $presenceMap = $this->fetchPresenceByUserIds($userIds);

        $rows = [];
        foreach ($rawRows as $row) {
            $uid = (int)($row['id'] ?? 0);
            $pres = $presenceMap[$uid] ?? ['presence' => 'offline', 'last_active_at' => null];
            $rows[] = self::formatUserRow($row, [
                'relation_id' => (int)($row['relation_id'] ?? 0),
                'since' => (string)($row['since'] ?? ''),
                'presence' => $pres['presence'],
                'last_active_at' => $pres['last_active_at'],
            ]);
        }

        return $rows;
    }

    /**
     * Lists incoming pending friend requests received by `$userId`.
     *
     * @return list<array<string, mixed>>
     */
    public function listIncomingRequests(int $userId): array
    {
        if ($userId <= 0) {
            return [];
        }

        $stmt = $this->conn()->prepare(
            "SELECT
                uf.id AS relation_id,
                uf.created_at AS requested_at,
                u.id,
                u.username,
                u.display_name,
                u.avatar_url
             FROM user_friends uf
             INNER JOIN users u ON u.id = uf.user_id
             WHERE uf.friend_user_id = :u1
               AND uf.status = 'pending'
               AND u.is_active = 1
             ORDER BY uf.created_at DESC, uf.id DESC"
        );
        $stmt->execute([':u1' => $userId]);

        $rows = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
            $rows[] = self::formatUserRow($row, [
                'relation_id' => (int)($row['relation_id'] ?? 0),
                'direction' => 'incoming',
                'requested_at' => (string)($row['requested_at'] ?? ''),
            ]);
        }

        return $rows;
    }

    /**
     * Lists outgoing pending friend requests sent by `$userId`.
     *
     * @return list<array<string, mixed>>
     */
    public function listOutgoingRequests(int $userId): array
    {
        if ($userId <= 0) {
            return [];
        }

        $stmt = $this->conn()->prepare(
            "SELECT
                uf.id AS relation_id,
                uf.created_at AS requested_at,
                u.id,
                u.username,
                u.display_name,
                u.avatar_url
             FROM user_friends uf
             INNER JOIN users u ON u.id = uf.friend_user_id
             WHERE uf.user_id = :u1
               AND uf.status = 'pending'
               AND u.is_active = 1
             ORDER BY uf.created_at DESC, uf.id DESC"
        );
        $stmt->execute([':u1' => $userId]);

        $rows = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
            $rows[] = self::formatUserRow($row, [
                'relation_id' => (int)($row['relation_id'] ?? 0),
                'direction' => 'outgoing',
                'requested_at' => (string)($row['requested_at'] ?? ''),
            ]);
        }

        return $rows;
    }

    /**
     * Lists users blocked by `$userId`.
     *
     * @return list<array<string, mixed>>
     */
    public function listBlockedUsers(int $userId): array
    {
        if ($userId <= 0) {
            return [];
        }

        $stmt = $this->conn()->prepare(
            'SELECT
                ub.created_at AS blocked_at,
                u.id,
                u.username,
                u.display_name,
                u.avatar_url
             FROM user_blocks ub
             INNER JOIN users u ON u.id = ub.blocked_user_id
             WHERE ub.user_id = :u1
             ORDER BY ub.created_at DESC, u.id ASC'
        );
        $stmt->execute([':u1' => $userId]);

        $rows = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
            $rows[] = self::formatUserRow($row, [
                'blocked_at' => (string)($row['blocked_at'] ?? ''),
            ]);
        }

        return $rows;
    }

    /**
     * Searches eligible active users (excluding self and any blocked accounts in either direction).
     * Annotates every candidate with its current relationship status in one batched query.
     *
     * @return list<array<string, mixed>>
     */
    public function searchEligibleUsers(int $userId, string $query = '', int $limit = 30): array
    {
        if ($userId <= 0) {
            return [];
        }

        $limit = max(1, min(100, $limit));
        $q = trim($query);
        $conn = $this->conn();

        // 1. Fetch eligible active users excluding self and any blocked pair.
        $params = [
            ':me1' => $userId,
            ':me2' => $userId,
            ':me3' => $userId,
        ];
        $searchClause = '';
        if ($q !== '') {
            $like = '%' . strtolower($q) . '%';
            $searchClause = ' AND (LOWER(u.username) LIKE :q1 OR LOWER(u.display_name) LIKE :q2)';
            $params[':q1'] = $like;
            $params[':q2'] = $like;
        }

        $sql = "SELECT u.id, u.username, u.display_name, u.avatar_url
                FROM users u
                WHERE u.is_active = 1
                  AND u.id <> :me1
                  AND NOT EXISTS (
                      SELECT 1 FROM user_blocks ub
                      WHERE (ub.user_id = u.id AND ub.blocked_user_id = :me2)
                         OR (ub.user_id = :me3 AND ub.blocked_user_id = u.id)
                  ){$searchClause}
                ORDER BY LOWER(CASE WHEN u.display_name <> '' THEN u.display_name ELSE u.username END) ASC, u.id ASC
                LIMIT {$limit}";

        $stmt = $conn->prepare($sql);
        $stmt->execute($params);
        $candidates = $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
        if ($candidates === []) {
            return [];
        }

        // 2. Batch-load current user's friendship rows once to avoid N+1 per candidate.
        $relStmt = $conn->prepare(
            'SELECT user_id, friend_user_id, status
             FROM user_friends
             WHERE user_id = :u1 OR friend_user_id = :u2'
        );
        $relStmt->execute([':u1' => $userId, ':u2' => $userId]);
        $relationMap = [];
        foreach ($relStmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $rel) {
            $senderId = (int)($rel['user_id'] ?? 0);
            $receiverId = (int)($rel['friend_user_id'] ?? 0);
            $status = (string)($rel['status'] ?? '');
            $otherId = $senderId === $userId ? $receiverId : $senderId;
            if ($otherId <= 0) {
                continue;
            }
            if ($status === 'accepted') {
                $relationMap[$otherId] = 'friend';
            } elseif ($status === 'pending') {
                $relationMap[$otherId] = $senderId === $userId ? 'outgoing' : 'incoming';
            }
        }

        $candidateIds = array_map(static fn (array $r): int => (int)($r['id'] ?? 0), $candidates);
        $presenceMap = $this->fetchPresenceByUserIds($candidateIds);

        $results = [];
        foreach ($candidates as $row) {
            $cid = (int)($row['id'] ?? 0);
            $pres = $presenceMap[$cid] ?? ['presence' => 'offline', 'last_active_at' => null];
            $results[] = self::formatUserRow($row, [
                'relationship' => $relationMap[$cid] ?? 'none',
                'presence' => $pres['presence'],
                'last_active_at' => $pres['last_active_at'],
            ]);
        }

        return $results;
    }

    // -------------------------------------------------------------------------
    // State Transitions (Mutations)
    // -------------------------------------------------------------------------

    /**
     * Sends a friend request from `$userId` to `$targetUserId`.
     * Auto-accepts if `$targetUserId` already has an incoming pending request to `$userId`.
     *
     * @return array{status: string, message: string, target_user_id: int}
     */
    public function sendRequest(int $userId, int $targetUserId): array
    {
        if ($targetUserId <= 0) {
            throw new InvalidArgumentException('A valid target user is required.', 400);
        }
        if ($userId === $targetUserId) {
            throw new InvalidArgumentException('You cannot send a friend request to yourself.', 400);
        }

        $target = $this->findActiveUser($targetUserId);
        if ($target === null) {
            throw new RuntimeException('User not found.', 404);
        }

        if ($this->hasBlocked($userId, $targetUserId)) {
            throw new RuntimeException('Unblock this user before sending a friend request.', 403);
        }
        if ($this->isBlocked($userId, $targetUserId)) {
            throw new RuntimeException('Unable to send a friend request to this user.', 403);
        }

        $conn = $this->conn();
        $existing = $this->findRelationBetween($userId, $targetUserId);
        $now = gmdate('Y-m-d H:i:s');

        if ($existing !== null) {
            $status = (string)($existing['status'] ?? '');
            if ($status === 'accepted') {
                throw new RuntimeException('You are already friends with this user.', 409);
            }
            if ((int)$existing['user_id'] === $userId) {
                throw new RuntimeException('A friend request is already pending.', 409);
            }

            // Mutual request: target already requested current user, so accept immediately.
            $upd = $conn->prepare(
                "UPDATE user_friends
                 SET status = 'accepted', updated_at = :now
                 WHERE id = :id"
            );
            $upd->execute([':now' => $now, ':id' => (int)$existing['id']]);

            return [
                'status' => 'accepted',
                'message' => 'Friend request accepted.',
                'target_user_id' => $targetUserId,
            ];
        }

        $ins = $conn->prepare(
            "INSERT INTO user_friends (user_id, friend_user_id, status, created_at, updated_at)
             VALUES (:u, :f, 'pending', :c, :upd)"
        );
        $ins->execute([
            ':u' => $userId,
            ':f' => $targetUserId,
            ':c' => $now,
            ':upd' => $now,
        ]);

        return [
            'status' => 'pending',
            'message' => 'Friend request sent.',
            'target_user_id' => $targetUserId,
        ];
    }

    /**
     * Accepts an incoming pending friend request from `$requesterUserId` to `$userId`.
     *
     * @return array{status: string, message: string, target_user_id: int}
     */
    public function acceptRequest(int $userId, int $requesterUserId): array
    {
        if ($requesterUserId <= 0 || $requesterUserId === $userId) {
            throw new InvalidArgumentException('A valid requester user is required.', 400);
        }
        if ($this->isBlocked($userId, $requesterUserId)) {
            throw new RuntimeException('Cannot accept a request while a block is active.', 403);
        }

        $conn = $this->conn();
        $now = gmdate('Y-m-d H:i:s');
        $stmt = $conn->prepare(
            "UPDATE user_friends
             SET status = 'accepted', updated_at = :now
             WHERE user_id = :req AND friend_user_id = :me AND status = 'pending'"
        );
        $stmt->execute([
            ':now' => $now,
            ':req' => $requesterUserId,
            ':me' => $userId,
        ]);

        if ($stmt->rowCount() === 0) {
            if ($this->areFriends($userId, $requesterUserId)) {
                throw new RuntimeException('You are already friends with this user.', 409);
            }
            throw new RuntimeException('Pending friend request not found.', 404);
        }

        return [
            'status' => 'accepted',
            'message' => 'Friend request accepted.',
            'target_user_id' => $requesterUserId,
        ];
    }

    /**
     * Declines an incoming pending friend request sent by `$requesterUserId`.
     *
     * @return array{status: string, message: string, target_user_id: int}
     */
    public function declineRequest(int $userId, int $requesterUserId): array
    {
        if ($requesterUserId <= 0 || $requesterUserId === $userId) {
            throw new InvalidArgumentException('A valid requester user is required.', 400);
        }

        $stmt = $this->conn()->prepare(
            "DELETE FROM user_friends
             WHERE user_id = :req AND friend_user_id = :me AND status = 'pending'"
        );
        $stmt->execute([
            ':req' => $requesterUserId,
            ':me' => $userId,
        ]);

        if ($stmt->rowCount() === 0) {
            throw new RuntimeException('Pending friend request not found.', 404);
        }

        return [
            'status' => 'declined',
            'message' => 'Friend request declined.',
            'target_user_id' => $requesterUserId,
        ];
    }

    /**
     * Cancels an outgoing pending friend request sent by `$userId` to `$targetUserId`.
     *
     * @return array{status: string, message: string, target_user_id: int}
     */
    public function cancelRequest(int $userId, int $targetUserId): array
    {
        if ($targetUserId <= 0 || $targetUserId === $userId) {
            throw new InvalidArgumentException('A valid target user is required.', 400);
        }

        $stmt = $this->conn()->prepare(
            "DELETE FROM user_friends
             WHERE user_id = :me AND friend_user_id = :target AND status = 'pending'"
        );
        $stmt->execute([
            ':me' => $userId,
            ':target' => $targetUserId,
        ]);

        if ($stmt->rowCount() === 0) {
            throw new RuntimeException('Outgoing friend request not found.', 404);
        }

        return [
            'status' => 'cancelled',
            'message' => 'Friend request cancelled.',
            'target_user_id' => $targetUserId,
        ];
    }

    /**
     * Removes an accepted friendship between `$userId` and `$friendUserId`.
     *
     * @return array{status: string, message: string, target_user_id: int}
     */
    public function removeFriend(int $userId, int $friendUserId): array
    {
        if ($friendUserId <= 0 || $friendUserId === $userId) {
            throw new InvalidArgumentException('A valid friend user is required.', 400);
        }

        $stmt = $this->conn()->prepare(
            "DELETE FROM user_friends
             WHERE status = 'accepted'
               AND ((user_id = :a1 AND friend_user_id = :b1)
                 OR (user_id = :b2 AND friend_user_id = :a2))"
        );
        $stmt->execute([
            ':a1' => $userId,
            ':b1' => $friendUserId,
            ':b2' => $friendUserId,
            ':a2' => $userId,
        ]);

        if ($stmt->rowCount() === 0) {
            throw new RuntimeException('Friendship not found.', 404);
        }

        return [
            'status' => 'removed',
            'message' => 'Friend removed.',
            'target_user_id' => $friendUserId,
        ];
    }

    /**
     * Blocks `$targetUserId` for `$userId` and removes any existing friendship or pending request.
     *
     * @return array{status: string, message: string, target_user_id: int, removed_relations: int}
     */
    public function blockUser(int $userId, int $targetUserId): array
    {
        if ($targetUserId <= 0) {
            throw new InvalidArgumentException('A valid target user is required.', 400);
        }
        if ($userId === $targetUserId) {
            throw new InvalidArgumentException('You cannot block yourself.', 400);
        }

        if ($this->findUserExists($targetUserId) === false) {
            throw new RuntimeException('User not found.', 404);
        }

        $conn = $this->conn();
        $startedTx = false;
        if (!$conn->inTransaction()) {
            $conn->beginTransaction();
            $startedTx = true;
        }

        try {
            // 1. Remove any friendship or pending request in either direction.
            $del = $conn->prepare(
                'DELETE FROM user_friends
                 WHERE (user_id = :a1 AND friend_user_id = :b1)
                    OR (user_id = :b2 AND friend_user_id = :a2)'
            );
            $del->execute([
                ':a1' => $userId,
                ':b1' => $targetUserId,
                ':b2' => $targetUserId,
                ':a2' => $userId,
            ]);
            $removed = $del->rowCount();

            // 2. Insert block record idempotently (portable across DinkyDB, SQLite, MySQL).
            if (!$this->hasBlocked($userId, $targetUserId)) {
                $ins = $conn->prepare(
                    'INSERT INTO user_blocks (user_id, blocked_user_id, created_at)
                     VALUES (:u, :b, :now)'
                );
                $ins->execute([
                    ':u' => $userId,
                    ':b' => $targetUserId,
                    ':now' => gmdate('Y-m-d H:i:s'),
                ]);
            }

            if ($startedTx) {
                $conn->commit();
            }
        } catch (\Throwable $e) {
            if ($startedTx && $conn->inTransaction()) {
                $conn->rollBack();
            }
            throw $e;
        }

        return [
            'status' => 'blocked',
            'message' => 'User blocked.',
            'target_user_id' => $targetUserId,
            'removed_relations' => $removed,
        ];
    }

    /**
     * Unblocks `$targetUserId` for `$userId`.
     *
     * @return array{status: string, message: string, target_user_id: int}
     */
    public function unblockUser(int $userId, int $targetUserId): array
    {
        if ($targetUserId <= 0 || $targetUserId === $userId) {
            throw new InvalidArgumentException('A valid target user is required.', 400);
        }

        $stmt = $this->conn()->prepare(
            'DELETE FROM user_blocks WHERE user_id = :u AND blocked_user_id = :b'
        );
        $stmt->execute([
            ':u' => $userId,
            ':b' => $targetUserId,
        ]);

        if ($stmt->rowCount() === 0) {
            throw new RuntimeException('User is not blocked.', 404);
        }

        return [
            'status' => 'unblocked',
            'message' => 'User unblocked.',
            'target_user_id' => $targetUserId,
        ];
    }

    /**
     * Cleans up all friendship and block rows for a deleted user.
     */
    public function cleanupUserData(int $userId): void
    {
        if ($userId <= 0) {
            return;
        }

        $conn = $this->conn();
        $conn->prepare('DELETE FROM user_friends WHERE user_id = :u1 OR friend_user_id = :u2')
            ->execute([':u1' => $userId, ':u2' => $userId]);
        $conn->prepare('DELETE FROM user_blocks WHERE user_id = :u1 OR blocked_user_id = :u2')
            ->execute([':u1' => $userId, ':u2' => $userId]);
    }

    // -------------------------------------------------------------------------
    // Presence & Internal Helpers
    // -------------------------------------------------------------------------

    /**
     * Batch-resolves presence state (`online`, `away`, `offline`) for a set of user IDs
     * from Core `sessions.last_activity_at`. Gracefully defaults to `offline` if the
     * `sessions` table is unavailable or empty.
     *
     * @param list<int> $userIds
     * @return array<int, array{presence: string, last_active_at: ?int}>
     */
    public function fetchPresenceByUserIds(array $userIds): array
    {
        $cleanIds = [];
        foreach ($userIds as $id) {
            $uid = (int)$id;
            if ($uid > 0) {
                $cleanIds[$uid] = $uid;
            }
        }
        $cleanList = array_values($cleanIds);
        if ($cleanList === []) {
            return [];
        }

        $result = [];
        foreach ($cleanList as $uid) {
            $result[$uid] = ['presence' => 'offline', 'last_active_at' => null];
        }

        try {
            $placeholders = implode(', ', array_fill(0, count($cleanList), '?'));
            $stmt = $this->conn()->prepare(
                "SELECT user_id, MAX(last_activity_at) AS last_seen
                 FROM sessions
                 WHERE user_id IN ({$placeholders})
                 GROUP BY user_id"
            );
            $stmt->execute($cleanList);
            $now = time();

            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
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
            // Graceful offline default when sessions table is not present or unreadable.
        }

        return $result;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findActiveUser(int $userId): ?array
    {
        $stmt = $this->conn()->prepare(
            'SELECT id, username, display_name, avatar_url FROM users WHERE id = :id AND is_active = 1 LIMIT 1'
        );
        $stmt->execute([':id' => $userId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $row : null;
    }

    private function findUserExists(int $userId): bool
    {
        $stmt = $this->conn()->prepare('SELECT 1 FROM users WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $userId]);
        return $stmt->fetchColumn() !== false;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function findRelationBetween(int $userA, int $userB): ?array
    {
        $stmt = $this->conn()->prepare(
            'SELECT id, user_id, friend_user_id, status
             FROM user_friends
             WHERE (user_id = :a1 AND friend_user_id = :b1)
                OR (user_id = :b2 AND friend_user_id = :a2)
             LIMIT 1'
        );
        $stmt->execute([
            ':a1' => $userA,
            ':b1' => $userB,
            ':b2' => $userB,
            ':a2' => $userA,
        ]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        return is_array($row) ? $row : null;
    }

    /**
     * @param array<string, mixed> $row
     * @param array<string, mixed> $extra
     * @return array<string, mixed>
     */
    private static function formatUserRow(array $row, array $extra = []): array
    {
        $username = trim((string)($row['username'] ?? ''));
        $displayName = trim((string)($row['display_name'] ?? ''));
        $label = $displayName !== '' ? $displayName : $username;

        $parts = preg_split('/\s+/', $label) ?: [];
        $initials = '';
        foreach ($parts as $part) {
            if ($part !== '') {
                $initials .= strtoupper(mb_substr($part, 0, 1));
                if (strlen($initials) >= 2) {
                    break;
                }
            }
        }
        if ($initials === '') {
            $initials = '?';
        }

        return array_merge([
            'id' => (int)($row['id'] ?? 0),
            'username' => $username,
            'display_name' => $displayName,
            'label' => $label,
            'initials' => $initials,
            'avatar_url' => trim((string)($row['avatar_url'] ?? '')),
        ], $extra);
    }
}
