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

    /** @var array{show_online_status: bool, allow_direct_messages: bool, show_activity: bool, muted: bool} */
    public const array DEFAULT_PRIVACY = [
        'show_online_status' => true,
        'allow_direct_messages' => true,
        'show_activity' => true,
        'muted' => false,
    ];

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
     * @return array{friends: int, incoming: int, outgoing: int, suggestions: int, blocked: int}
     */
    public function getCounts(int $userId): array
    {
        if ($userId <= 0) {
            return ['friends' => 0, 'incoming' => 0, 'outgoing' => 0, 'suggestions' => 0, 'blocked' => 0];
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
            'suggestions' => count($this->listPeopleYouMayKnow($userId, 50)),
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
        $hiddenPresence = $this->getUsersHidingOnlineStatusFrom($userIds, $userId);
        $mutualMap = $this->getMutualFriendsMap($userId, $userIds);
        $privacyMap = $this->getPrivacyOverridesMap($userId, $userIds);

        $rows = [];
        foreach ($rawRows as $row) {
            $uid = (int)($row['id'] ?? 0);
            $pres = !empty($hiddenPresence[$uid])
                ? ['presence' => 'offline', 'last_active_at' => null]
                : ($presenceMap[$uid] ?? ['presence' => 'offline', 'last_active_at' => null]);
            $mutual = $mutualMap[$uid] ?? ['count' => 0, 'friends' => []];
            $privacy = $privacyMap[$uid] ?? self::defaultPrivacyPayload();
            $rows[] = self::formatUserRow($row, [
                'relation_id' => (int)($row['relation_id'] ?? 0),
                'since' => (string)($row['since'] ?? ''),
                'presence' => $pres['presence'],
                'last_active_at' => $pres['last_active_at'],
                'mutual_count' => $mutual['count'],
                'mutual_friends' => $mutual['friends'],
                'privacy' => $privacy,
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

        $rawRows = $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
        $userIds = array_map(static fn (array $r): int => (int)($r['id'] ?? 0), $rawRows);
        $mutualMap = $this->getMutualFriendsMap($userId, $userIds);

        $rows = [];
        foreach ($rawRows as $row) {
            $uid = (int)($row['id'] ?? 0);
            $mutual = $mutualMap[$uid] ?? ['count' => 0, 'friends' => []];
            $rows[] = self::formatUserRow($row, [
                'relation_id' => (int)($row['relation_id'] ?? 0),
                'direction' => 'incoming',
                'requested_at' => (string)($row['requested_at'] ?? ''),
                'mutual_count' => $mutual['count'],
                'mutual_friends' => $mutual['friends'],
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

        $rawRows = $stmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
        $userIds = array_map(static fn (array $r): int => (int)($r['id'] ?? 0), $rawRows);
        $mutualMap = $this->getMutualFriendsMap($userId, $userIds);

        $rows = [];
        foreach ($rawRows as $row) {
            $uid = (int)($row['id'] ?? 0);
            $mutual = $mutualMap[$uid] ?? ['count' => 0, 'friends' => []];
            $rows[] = self::formatUserRow($row, [
                'relation_id' => (int)($row['relation_id'] ?? 0),
                'direction' => 'outgoing',
                'requested_at' => (string)($row['requested_at'] ?? ''),
                'mutual_count' => $mutual['count'],
                'mutual_friends' => $mutual['friends'],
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
        $hiddenPresence = $this->getUsersHidingOnlineStatusFrom($candidateIds, $userId);
        $mutualMap = $this->getMutualFriendsMap($userId, $candidateIds);

        $results = [];
        foreach ($candidates as $row) {
            $cid = (int)($row['id'] ?? 0);
            $pres = !empty($hiddenPresence[$cid])
                ? ['presence' => 'offline', 'last_active_at' => null]
                : ($presenceMap[$cid] ?? ['presence' => 'offline', 'last_active_at' => null]);
            $mutual = $mutualMap[$cid] ?? ['count' => 0, 'friends' => []];
            $results[] = self::formatUserRow($row, [
                'relationship' => $relationMap[$cid] ?? 'none',
                'presence' => $pres['presence'],
                'last_active_at' => $pres['last_active_at'],
                'mutual_count' => $mutual['count'],
                'mutual_friends' => $mutual['friends'],
            ]);
        }

        return $results;
    }

    // -------------------------------------------------------------------------
    // Mutual Friends & People You May Know (2nd-Degree Graph, Zero N+1)
    // -------------------------------------------------------------------------

    /**
     * Batch-computes mutual accepted friends between `$userId` and each user ID in `$targetUserIds`.
     *
     * @param list<int> $targetUserIds
     * @return array<int, array{count: int, friends: list<array<string, mixed>>}>
     */
    public function getMutualFriendsMap(int $userId, array $targetUserIds, int $previewLimit = 4): array
    {
        $cleanTargets = [];
        foreach ($targetUserIds as $tid) {
            $id = (int)$tid;
            if ($id > 0 && $id !== $userId) {
                $cleanTargets[$id] = true;
            }
        }
        if ($userId <= 0 || $cleanTargets === []) {
            return [];
        }

        $result = [];
        foreach (array_keys($cleanTargets) as $tid) {
            $result[$tid] = ['count' => 0, 'friends' => []];
        }

        // 1. Load current user's accepted active friends (full display metadata in 1 query).
        $myFriendsById = $this->fetchActiveFriendProfiles($userId);
        if ($myFriendsById === []) {
            return $result;
        }

        // 2. Fetch accepted edges touching any of `$userId`'s friends in 1 batched query.
        $myFriendIds = array_keys($myFriendsById);
        $edges = $this->fetchAcceptedEdgesTouching($myFriendIds);

        // 3. Accumulate mutual friends for each requested target.
        /** @var array<int, array<int, true>> $mutualSets */
        $mutualSets = [];
        foreach ($edges as [$a, $b]) {
            if ($a <= 0 || $b <= 0 || $a === $b) {
                continue;
            }
            if (isset($myFriendsById[$a]) && isset($cleanTargets[$b])) {
                $mutualSets[$b][$a] = true;
            }
            if (isset($myFriendsById[$b]) && isset($cleanTargets[$a])) {
                $mutualSets[$a][$b] = true;
            }
        }

        $limit = max(0, min(25, $previewLimit));
        foreach ($mutualSets as $tid => $mSet) {
            $profiles = [];
            foreach (array_keys($mSet) as $mId) {
                if (isset($myFriendsById[$mId])) {
                    $profiles[] = $myFriendsById[$mId];
                }
            }
            usort($profiles, static function (array $x, array $y): int {
                $cmp = strcmp(strtolower((string)$x['label']), strtolower((string)$y['label']));
                return $cmp !== 0 ? $cmp : ((int)$x['id'] <=> (int)$y['id']);
            });
            $result[$tid] = [
                'count' => count($profiles),
                'friends' => $limit > 0 ? array_slice($profiles, 0, $limit) : [],
            ];
        }

        return $result;
    }

    /**
     * Returns mutual accepted friends between `$userId` and `$otherUserId`.
     *
     * @return array{count: int, friends: list<array<string, mixed>>}
     */
    public function getMutualFriends(int $userId, int $otherUserId, int $previewLimit = 10): array
    {
        if ($userId <= 0 || $otherUserId <= 0 || $userId === $otherUserId) {
            return ['count' => 0, 'friends' => []];
        }
        $map = $this->getMutualFriendsMap($userId, [$otherUserId], $previewLimit);
        return $map[$otherUserId] ?? ['count' => 0, 'friends' => []];
    }

    /**
     * Recommends 2nd-degree People You May Know (PYMK) ranked by mutual friend count.
     * Excludes self, existing accepted friends, pending requests (either direction),
     * blocked users (either direction), and inactive accounts.
     *
     * @return list<array<string, mixed>>
     */
    public function listPeopleYouMayKnow(int $userId, int $limit = 20, int $previewLimit = 4): array
    {
        if ($userId <= 0) {
            return [];
        }

        $limit = max(1, min(100, $limit));
        $previewLimit = max(1, min(10, $previewLimit));
        $conn = $this->conn();

        // 1. Load active accepted friends of `$userId`.
        $myFriendsById = $this->fetchActiveFriendProfiles($userId);
        if ($myFriendsById === []) {
            return [];
        }

        // 2. Build exclusion set: self + all existing relations (accepted/pending) + bidirectional blocks.
        $excluded = [$userId => true];
        $relStmt = $conn->prepare(
            'SELECT user_id, friend_user_id FROM user_friends WHERE user_id = :u1 OR friend_user_id = :u2'
        );
        $relStmt->execute([':u1' => $userId, ':u2' => $userId]);
        foreach ($relStmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
            $a = (int)($row['user_id'] ?? 0);
            $b = (int)($row['friend_user_id'] ?? 0);
            $other = $a === $userId ? $b : $a;
            if ($other > 0) {
                $excluded[$other] = true;
            }
        }

        $blkStmt = $conn->prepare(
            'SELECT user_id, blocked_user_id FROM user_blocks WHERE user_id = :u1 OR blocked_user_id = :u2'
        );
        $blkStmt->execute([':u1' => $userId, ':u2' => $userId]);
        foreach ($blkStmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
            $a = (int)($row['user_id'] ?? 0);
            $b = (int)($row['blocked_user_id'] ?? 0);
            $other = $a === $userId ? $b : $a;
            if ($other > 0) {
                $excluded[$other] = true;
            }
        }

        // 3. Traverse 2nd-degree accepted edges from `$myFriendsById`.
        $edges = $this->fetchAcceptedEdgesTouching(array_keys($myFriendsById));
        /** @var array<int, array<int, true>> $candidateMutuals */
        $candidateMutuals = [];
        foreach ($edges as [$a, $b]) {
            if ($a <= 0 || $b <= 0 || $a === $b) {
                continue;
            }
            if (isset($myFriendsById[$a]) && !isset($excluded[$b])) {
                $candidateMutuals[$b][$a] = true;
            }
            if (isset($myFriendsById[$b]) && !isset($excluded[$a])) {
                $candidateMutuals[$a][$b] = true;
            }
        }

        if ($candidateMutuals === []) {
            return [];
        }

        // 4. Batch-load active candidate user rows and presence.
        $candidateIds = array_keys($candidateMutuals);
        $placeholders = implode(', ', array_fill(0, count($candidateIds), '?'));
        $uStmt = $conn->prepare(
            "SELECT id, username, display_name, avatar_url
             FROM users
             WHERE is_active = 1 AND id IN ({$placeholders})"
        );
        $uStmt->execute($candidateIds);
        $activeCandidates = $uStmt->fetchAll(PDO::FETCH_ASSOC) ?: [];
        if ($activeCandidates === []) {
            return [];
        }

        $activeIds = array_map(static fn (array $r): int => (int)($r['id'] ?? 0), $activeCandidates);
        $presenceMap = $this->fetchPresenceByUserIds($activeIds);
        $hiddenPresence = $this->getUsersHidingOnlineStatusFrom($activeIds, $userId);

        // 5. Assemble and rank candidates by mutual_count DESC, label ASC, id ASC.
        $suggestions = [];
        foreach ($activeCandidates as $row) {
            $cid = (int)($row['id'] ?? 0);
            $mIds = array_keys($candidateMutuals[$cid] ?? []);
            if ($mIds === []) {
                continue;
            }
            $mutualProfiles = [];
            foreach ($mIds as $mId) {
                if (isset($myFriendsById[$mId])) {
                    $mutualProfiles[] = $myFriendsById[$mId];
                }
            }
            usort($mutualProfiles, static function (array $x, array $y): int {
                $cmp = strcmp(strtolower((string)$x['label']), strtolower((string)$y['label']));
                return $cmp !== 0 ? $cmp : ((int)$x['id'] <=> (int)$y['id']);
            });

            $pres = !empty($hiddenPresence[$cid])
                ? ['presence' => 'offline', 'last_active_at' => null]
                : ($presenceMap[$cid] ?? ['presence' => 'offline', 'last_active_at' => null]);

            $suggestions[] = self::formatUserRow($row, [
                'relationship' => 'none',
                'presence' => $pres['presence'],
                'last_active_at' => $pres['last_active_at'],
                'mutual_count' => count($mutualProfiles),
                'mutual_friends' => array_slice($mutualProfiles, 0, $previewLimit),
            ]);
        }

        usort($suggestions, static function (array $x, array $y): int {
            $countCmp = ((int)$y['mutual_count']) <=> ((int)$x['mutual_count']);
            if ($countCmp !== 0) {
                return $countCmp;
            }
            $nameCmp = strcmp(strtolower((string)$x['label']), strtolower((string)$y['label']));
            return $nameCmp !== 0 ? $nameCmp : ((int)$x['id'] <=> (int)$y['id']);
        });

        return array_slice($suggestions, 0, $limit);
    }

    // -------------------------------------------------------------------------
    // Per-Friend Privacy Overrides (Extension-Owned Sidecar Table)
    // -------------------------------------------------------------------------

    /**
     * Batch-loads per-friend privacy overrides owned by `$userId`.
     * Gracefully falls back to defaults if the sidecar table has not been migrated yet.
     *
     * @param list<int> $friendUserIds
     * @return array<int, array{show_online_status: bool, allow_direct_messages: bool, show_activity: bool, muted: bool, has_custom: bool, updated_at: ?string}>
     */
    public function getPrivacyOverridesMap(int $userId, array $friendUserIds): array
    {
        $cleanIds = [];
        foreach ($friendUserIds as $id) {
            $fid = (int)$id;
            if ($fid > 0 && $fid !== $userId) {
                $cleanIds[$fid] = $fid;
            }
        }
        $cleanList = array_values($cleanIds);
        if ($userId <= 0 || $cleanList === []) {
            return [];
        }

        $result = [];
        foreach ($cleanList as $fid) {
            $result[$fid] = self::defaultPrivacyPayload();
        }

        try {
            $placeholders = implode(', ', array_fill(0, count($cleanList), '?'));
            $stmt = $this->conn()->prepare(
                "SELECT friend_user_id, show_online_status, allow_direct_messages, show_activity, muted, updated_at
                 FROM friend_privacy_overrides
                 WHERE user_id = ? AND friend_user_id IN ({$placeholders})"
            );
            $stmt->execute(array_merge([$userId], $cleanList));

            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
                $fid = (int)($row['friend_user_id'] ?? 0);
                if ($fid <= 0) {
                    continue;
                }
                $result[$fid] = self::formatPrivacyRow($row);
            }
        } catch (\Throwable) {
            // Safe fallback to defaults if migration 0002 has not been applied yet.
        }

        return $result;
    }

    /**
     * Retrieves per-friend privacy settings for an accepted friend.
     *
     * @return array{friend_user_id: int, privacy: array{show_online_status: bool, allow_direct_messages: bool, show_activity: bool, muted: bool, has_custom: bool, updated_at: ?string}}
     */
    public function getFriendPrivacy(int $userId, int $friendUserId): array
    {
        if ($friendUserId <= 0 || $friendUserId === $userId) {
            throw new InvalidArgumentException('A valid friend user is required.', 400);
        }
        if (!$this->areFriends($userId, $friendUserId)) {
            throw new RuntimeException('Friendship not found.', 404);
        }

        $map = $this->getPrivacyOverridesMap($userId, [$friendUserId]);
        return [
            'friend_user_id' => $friendUserId,
            'privacy' => $map[$friendUserId] ?? self::defaultPrivacyPayload(),
        ];
    }

    /**
     * Creates or updates per-friend privacy overrides for an accepted friend.
     * Omitted keys retain their current stored value (or default when no row exists).
     * Passing `reset => true` restores all defaults and removes the override row.
     *
     * @param array<string, mixed> $input
     * @return array{status: string, message: string, target_user_id: int, privacy: array{show_online_status: bool, allow_direct_messages: bool, show_activity: bool, muted: bool, has_custom: bool, updated_at: ?string}}
     */
    public function updateFriendPrivacy(int $userId, int $friendUserId, array $input): array
    {
        if ($friendUserId <= 0 || $friendUserId === $userId) {
            throw new InvalidArgumentException('A valid friend user is required.', 400);
        }
        if (!$this->areFriends($userId, $friendUserId)) {
            throw new RuntimeException('Friendship not found.', 404);
        }

        $conn = $this->conn();
        if (array_key_exists('reset', $input) && self::toBool($input['reset'], false)) {
            $del = $conn->prepare(
                'DELETE FROM friend_privacy_overrides WHERE user_id = :u AND friend_user_id = :f'
            );
            $del->execute([':u' => $userId, ':f' => $friendUserId]);

            return [
                'status' => 'reset',
                'message' => 'Friend privacy reset to defaults.',
                'target_user_id' => $friendUserId,
                'privacy' => self::defaultPrivacyPayload(),
            ];
        }

        $currentMap = $this->getPrivacyOverridesMap($userId, [$friendUserId]);
        $current = $currentMap[$friendUserId] ?? self::defaultPrivacyPayload();

        $next = [
            'show_online_status' => array_key_exists('show_online_status', $input)
                ? self::toBool($input['show_online_status'], $current['show_online_status'])
                : $current['show_online_status'],
            'allow_direct_messages' => array_key_exists('allow_direct_messages', $input)
                ? self::toBool($input['allow_direct_messages'], $current['allow_direct_messages'])
                : $current['allow_direct_messages'],
            'show_activity' => array_key_exists('show_activity', $input)
                ? self::toBool($input['show_activity'], $current['show_activity'])
                : $current['show_activity'],
            'muted' => array_key_exists('muted', $input)
                ? self::toBool($input['muted'], $current['muted'])
                : $current['muted'],
        ];

        $now = gmdate('Y-m-d H:i:s');
        $existsStmt = $conn->prepare(
            'SELECT 1 FROM friend_privacy_overrides WHERE user_id = :u AND friend_user_id = :f LIMIT 1'
        );
        $existsStmt->execute([':u' => $userId, ':f' => $friendUserId]);
        $rowExists = $existsStmt->fetchColumn() !== false;

        if ($rowExists) {
            $upd = $conn->prepare(
                'UPDATE friend_privacy_overrides
                 SET show_online_status = :online,
                     allow_direct_messages = :dm,
                     show_activity = :act,
                     muted = :muted,
                     updated_at = :now
                 WHERE user_id = :u AND friend_user_id = :f'
            );
            $upd->execute([
                ':online' => $next['show_online_status'] ? 1 : 0,
                ':dm' => $next['allow_direct_messages'] ? 1 : 0,
                ':act' => $next['show_activity'] ? 1 : 0,
                ':muted' => $next['muted'] ? 1 : 0,
                ':now' => $now,
                ':u' => $userId,
                ':f' => $friendUserId,
            ]);
        } else {
            $ins = $conn->prepare(
                'INSERT INTO friend_privacy_overrides
                    (user_id, friend_user_id, show_online_status, allow_direct_messages, show_activity, muted, updated_at)
                 VALUES (:u, :f, :online, :dm, :act, :muted, :now)'
            );
            $ins->execute([
                ':u' => $userId,
                ':f' => $friendUserId,
                ':online' => $next['show_online_status'] ? 1 : 0,
                ':dm' => $next['allow_direct_messages'] ? 1 : 0,
                ':act' => $next['show_activity'] ? 1 : 0,
                ':muted' => $next['muted'] ? 1 : 0,
                ':now' => $now,
            ]);
        }

        return [
            'status' => 'updated',
            'message' => 'Friend privacy preferences saved.',
            'target_user_id' => $friendUserId,
            'privacy' => self::formatPrivacyRow([
                'show_online_status' => $next['show_online_status'] ? 1 : 0,
                'allow_direct_messages' => $next['allow_direct_messages'] ? 1 : 0,
                'show_activity' => $next['show_activity'] ? 1 : 0,
                'muted' => $next['muted'] ? 1 : 0,
                'updated_at' => $now,
            ]),
        ];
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

        $this->deletePrivacyOverridesBetween($userId, $friendUserId);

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
            $this->deletePrivacyOverridesBetween($userId, $targetUserId);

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
        try {
            $conn->prepare('DELETE FROM friend_privacy_overrides WHERE user_id = :u1 OR friend_user_id = :u2')
                ->execute([':u1' => $userId, ':u2' => $userId]);
        } catch (\Throwable) {
            // Safe no-op if migration 0002 is not present yet.
        }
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

    /**
     * Loads `$userId`'s active accepted friends keyed by friend user ID.
     *
     * @return array<int, array<string, mixed>>
     */
    private function fetchActiveFriendProfiles(int $userId): array
    {
        $stmt = $this->conn()->prepare(
            "SELECT u.id, u.username, u.display_name, u.avatar_url
             FROM user_friends uf
             INNER JOIN users u ON u.id = CASE WHEN uf.user_id = :u1 THEN uf.friend_user_id ELSE uf.user_id END
             WHERE uf.status = 'accepted'
               AND (uf.user_id = :u2 OR uf.friend_user_id = :u3)
               AND u.is_active = 1"
        );
        $stmt->execute([
            ':u1' => $userId,
            ':u2' => $userId,
            ':u3' => $userId,
        ]);

        $map = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
            $uid = (int)($row['id'] ?? 0);
            if ($uid > 0 && $uid !== $userId) {
                $map[$uid] = self::formatUserRow($row);
            }
        }

        return $map;
    }

    /**
     * Fetches all accepted friendship edges touching any user ID in `$userIds`.
     *
     * @param list<int> $userIds
     * @return list<array{0: int, 1: int}>
     */
    private function fetchAcceptedEdgesTouching(array $userIds): array
    {
        $clean = array_values(array_unique(array_filter(array_map('intval', $userIds), static fn (int $id): bool => $id > 0)));
        if ($clean === []) {
            return [];
        }

        $placeholders = implode(', ', array_fill(0, count($clean), '?'));
        $stmt = $this->conn()->prepare(
            "SELECT user_id, friend_user_id
             FROM user_friends
             WHERE status = 'accepted'
               AND (user_id IN ({$placeholders}) OR friend_user_id IN ({$placeholders}))"
        );
        $stmt->execute(array_merge($clean, $clean));

        $edges = [];
        foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
            $edges[] = [(int)($row['user_id'] ?? 0), (int)($row['friend_user_id'] ?? 0)];
        }

        return $edges;
    }

    /**
     * Returns a lookup map of owner user IDs who have hidden their online status from `$viewerUserId`.
     *
     * @param list<int> $ownerUserIds
     * @return array<int, true>
     */
    private function getUsersHidingOnlineStatusFrom(array $ownerUserIds, int $viewerUserId): array
    {
        $clean = array_values(array_unique(array_filter(array_map('intval', $ownerUserIds), static fn (int $id): bool => $id > 0)));
        if ($viewerUserId <= 0 || $clean === []) {
            return [];
        }

        try {
            $placeholders = implode(', ', array_fill(0, count($clean), '?'));
            $stmt = $this->conn()->prepare(
                "SELECT user_id
                 FROM friend_privacy_overrides
                 WHERE friend_user_id = ?
                   AND show_online_status = 0
                   AND user_id IN ({$placeholders})"
            );
            $stmt->execute(array_merge([$viewerUserId], $clean));

            $hidden = [];
            foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) ?: [] as $row) {
                $uid = (int)($row['user_id'] ?? 0);
                if ($uid > 0) {
                    $hidden[$uid] = true;
                }
            }
            return $hidden;
        } catch (\Throwable) {
            return [];
        }
    }

    private function deletePrivacyOverridesBetween(int $userA, int $userB): void
    {
        try {
            $stmt = $this->conn()->prepare(
                'DELETE FROM friend_privacy_overrides
                 WHERE (user_id = :a1 AND friend_user_id = :b1)
                    OR (user_id = :b2 AND friend_user_id = :a2)'
            );
            $stmt->execute([
                ':a1' => $userA,
                ':b1' => $userB,
                ':b2' => $userB,
                ':a2' => $userA,
            ]);
        } catch (\Throwable) {
            // Safe no-op if migration 0002 is not present yet.
        }
    }

    /**
     * @return array{show_online_status: bool, allow_direct_messages: bool, show_activity: bool, muted: bool, has_custom: bool, updated_at: ?string}
     */
    private static function defaultPrivacyPayload(): array
    {
        return [
            'show_online_status' => self::DEFAULT_PRIVACY['show_online_status'],
            'allow_direct_messages' => self::DEFAULT_PRIVACY['allow_direct_messages'],
            'show_activity' => self::DEFAULT_PRIVACY['show_activity'],
            'muted' => self::DEFAULT_PRIVACY['muted'],
            'has_custom' => false,
            'updated_at' => null,
        ];
    }

    /**
     * @param array<string, mixed> $row
     * @return array{show_online_status: bool, allow_direct_messages: bool, show_activity: bool, muted: bool, has_custom: bool, updated_at: ?string}
     */
    private static function formatPrivacyRow(array $row): array
    {
        $showOnline = (int)($row['show_online_status'] ?? 1) === 1;
        $allowDm = (int)($row['allow_direct_messages'] ?? 1) === 1;
        $showActivity = (int)($row['show_activity'] ?? 1) === 1;
        $muted = (int)($row['muted'] ?? 0) === 1;
        $hasCustom = (
            $showOnline !== self::DEFAULT_PRIVACY['show_online_status']
            || $allowDm !== self::DEFAULT_PRIVACY['allow_direct_messages']
            || $showActivity !== self::DEFAULT_PRIVACY['show_activity']
            || $muted !== self::DEFAULT_PRIVACY['muted']
        );

        return [
            'show_online_status' => $showOnline,
            'allow_direct_messages' => $allowDm,
            'show_activity' => $showActivity,
            'muted' => $muted,
            'has_custom' => $hasCustom,
            'updated_at' => isset($row['updated_at']) && trim((string)$row['updated_at']) !== ''
                ? (string)$row['updated_at']
                : null,
        ];
    }

    private static function toBool(mixed $value, bool $fallback): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if (is_int($value) || is_float($value)) {
            return (int)$value !== 0;
        }
        if (is_string($value)) {
            $norm = strtolower(trim($value));
            if (in_array($norm, ['1', 'true', 'on', 'yes'], true)) {
                return true;
            }
            if (in_array($norm, ['0', 'false', 'off', 'no', ''], true)) {
                return false;
            }
        }
        return $fallback;
    }
}
