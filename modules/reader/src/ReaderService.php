<?php

declare(strict_types=1);

namespace WalkaboutExt\Reader;

use App\Core\Database;
use App\Core\Database\DinkyConnection;
use InvalidArgumentException;
use PDO;
use RuntimeException;

/**
 * Multi-user RSS, Atom, and JSON Feed reader service.
 *
 * Portable across DinkyDB, SQLite, and MariaDB/MySQL. Uses `reader_item_states` for
 * per-user unread and starred flags and avoids N+1 queries when listing feeds and items.
 */
final class ReaderService
{
    public const array VALID_VIEWS = ['unread', 'starred', 'all'];
    public const int MAX_OPML_IMPORT_FEEDS = 300;

    private PDO|DinkyConnection|null $db;
    private FeedFetcher $fetcher;

    public function __construct(PDO|DinkyConnection|null $db = null, ?FeedFetcher $fetcher = null)
    {
        $this->db = $db;
        $this->fetcher = $fetcher ?? new FeedFetcher();
    }

    public function fetcher(): FeedFetcher
    {
        return $this->fetcher;
    }

    /**
     * Subscribe a user to a feed URL, reusing any existing `reader_sources` row.
     *
     * @param array{
     *   folder?: string,
     *   folder_name?: string,
     *   custom_title?: string,
     *   title?: string,
     *   site_url?: string,
     *   format?: string,
     *   skip_poll?: bool,
     *   skip_dns?: bool
     * } $options
     * @return array<string, mixed>
     */
    public function subscribe(int $userId, string $feedUrl, array $options = []): array
    {
        if ($userId <= 0) {
            throw new InvalidArgumentException('Valid user ID is required.', 422);
        }

        $feedUrl = trim($feedUrl);
        if (!empty($options['skip_dns'])) {
            if (!FeedFetcher::isSafeHttpUrl($feedUrl)) {
                throw new InvalidArgumentException('Feed URL must be a valid http:// or https:// address.', 422);
            }
        } else {
            $checked = $this->fetcher->assertSafeFeedUrl($feedUrl);
            $feedUrl = $checked['url'];
        }

        $folderName = self::normalizeFolderName((string)($options['folder'] ?? $options['folder_name'] ?? ''));
        $customTitle = mb_substr(trim((string)($options['custom_title'] ?? '')), 0, 191);
        $fallbackTitle = mb_substr(trim((string)($options['title'] ?? '')), 0, 255);
        $fallbackSiteUrl = trim((string)($options['site_url'] ?? ''));
        if ($fallbackSiteUrl !== '' && !FeedFetcher::isSafeHttpUrl($fallbackSiteUrl)) {
            $fallbackSiteUrl = '';
        }
        $fallbackFormat = strtolower(trim((string)($options['format'] ?? 'rss')));
        if (!in_array($fallbackFormat, ['rss', 'atom', 'json_feed'], true)) {
            $fallbackFormat = 'rss';
        }

        $db = $this->db();
        $now = gmdate('Y-m-d H:i:s');

        // 1. Reuse or create the shared `reader_sources` record.
        $srcStmt = $db->prepare('SELECT id, feed_url, title, site_url, format, last_fetched_at FROM reader_sources WHERE feed_url = :url LIMIT 1');
        $srcStmt->execute([':url' => $feedUrl]);
        $source = $srcStmt->fetch(PDO::FETCH_ASSOC);

        if (!is_array($source)) {
            $initialTitle = $fallbackTitle !== ''
                ? $fallbackTitle
                : (string)(parse_url($feedUrl, PHP_URL_HOST) ?? 'Subscribed Feed');
            $insSrc = $db->prepare(
                'INSERT INTO reader_sources (feed_url, title, site_url, format, last_fetched_at, created_at)
                 VALUES (:url, :title, :site_url, :format, NULL, :created_at)'
            );
            $insSrc->execute([
                ':url' => mb_substr($feedUrl, 0, 512),
                ':title' => mb_substr($initialTitle, 0, 255),
                ':site_url' => mb_substr($fallbackSiteUrl, 0, 512),
                ':format' => $fallbackFormat,
                ':created_at' => $now,
            ]);
            $sourceId = (int)$db->lastInsertId();
            if ($sourceId <= 0) {
                $srcStmt->execute([':url' => $feedUrl]);
                $source = $srcStmt->fetch(PDO::FETCH_ASSOC);
                $sourceId = is_array($source) ? (int)$source['id'] : 0;
            }
        } else {
            $sourceId = (int)$source['id'];
        }

        if ($sourceId <= 0) {
            throw new RuntimeException('Failed to create feed source record.');
        }

        // 2. Create or update the user's subscription row.
        $subStmt = $db->prepare('SELECT id, folder_name, custom_title FROM reader_subscriptions WHERE user_id = :uid AND source_id = :sid LIMIT 1');
        $subStmt->execute([':uid' => $userId, ':sid' => $sourceId]);
        $existingSub = $subStmt->fetch(PDO::FETCH_ASSOC);
        $alreadySubscribed = is_array($existingSub);

        if ($alreadySubscribed) {
            $nextFolder = array_key_exists('folder', $options) || array_key_exists('folder_name', $options)
                ? $folderName
                : (string)$existingSub['folder_name'];
            $nextCustom = array_key_exists('custom_title', $options)
                ? $customTitle
                : (string)$existingSub['custom_title'];
            $updSub = $db->prepare('UPDATE reader_subscriptions SET folder_name = :folder, custom_title = :custom WHERE id = :id');
            $updSub->execute([
                ':folder' => $nextFolder,
                ':custom' => $nextCustom,
                ':id' => (int)$existingSub['id'],
            ]);
            $subscriptionId = (int)$existingSub['id'];
        } else {
            $insSub = $db->prepare(
                'INSERT INTO reader_subscriptions (user_id, source_id, folder_name, custom_title, is_muted, created_at)
                 VALUES (:uid, :sid, :folder, :custom, 0, :created_at)'
            );
            $insSub->execute([
                ':uid' => $userId,
                ':sid' => $sourceId,
                ':folder' => $folderName,
                ':custom' => $customTitle,
                ':created_at' => $now,
            ]);
            $subscriptionId = (int)$db->lastInsertId();
        }

        // 3. Optionally poll initial items immediately so the user sees fresh articles right away.
        $pollResult = null;
        $pollError = null;
        if (empty($options['skip_poll'])) {
            try {
                $pollResult = $this->pollSource($sourceId);
            } catch (\Throwable $e) {
                $pollError = $e->getMessage();
            }
        }

        $refreshedSrcStmt = $db->prepare('SELECT id, feed_url, title, site_url, format, last_fetched_at FROM reader_sources WHERE id = :id LIMIT 1');
        $refreshedSrcStmt->execute([':id' => $sourceId]);
        $sourceRow = $refreshedSrcStmt->fetch(PDO::FETCH_ASSOC) ?: [];

        return [
            'subscription_id' => $subscriptionId,
            'source_id' => $sourceId,
            'feed_url' => (string)($sourceRow['feed_url'] ?? $feedUrl),
            'title' => (string)($sourceRow['title'] ?? $fallbackTitle),
            'site_url' => (string)($sourceRow['site_url'] ?? $fallbackSiteUrl),
            'format' => (string)($sourceRow['format'] ?? $fallbackFormat),
            'folder_name' => $folderName,
            'custom_title' => $customTitle,
            'already_subscribed' => $alreadySubscribed,
            'items_added' => is_array($pollResult) ? (int)($pollResult['items_added'] ?? 0) : 0,
            'poll_error' => $pollError,
        ];
    }

    /**
     * Unsubscribe a user from a feed source, clean up per-user states, and prune orphaned sources.
     */
    public function unsubscribe(int $userId, int $sourceId): bool
    {
        if ($userId <= 0 || $sourceId <= 0) {
            return false;
        }

        $db = $this->db();
        $check = $db->prepare('SELECT id FROM reader_subscriptions WHERE user_id = :uid AND source_id = :sid LIMIT 1');
        $check->execute([':uid' => $userId, ':sid' => $sourceId]);
        if ($check->fetch(PDO::FETCH_ASSOC) === false) {
            return false;
        }

        // Remove per-user read/star states for items belonging to this source.
        $itemIdsStmt = $db->prepare('SELECT id FROM reader_items WHERE source_id = :sid');
        $itemIdsStmt->execute([':sid' => $sourceId]);
        $itemIds = $itemIdsStmt->fetchAll(PDO::FETCH_COLUMN);
        if (!empty($itemIds)) {
            $delState = $db->prepare('DELETE FROM reader_item_states WHERE user_id = :uid AND item_id = :iid');
            foreach ($itemIds as $iid) {
                $delState->execute([':uid' => $userId, ':iid' => (int)$iid]);
            }
        }

        $delSub = $db->prepare('DELETE FROM reader_subscriptions WHERE user_id = :uid AND source_id = :sid');
        $delSub->execute([':uid' => $userId, ':sid' => $sourceId]);

        // Prune source if no users remain subscribed to it.
        $remStmt = $db->prepare('SELECT COUNT(*) FROM reader_subscriptions WHERE source_id = :sid');
        $remStmt->execute([':sid' => $sourceId]);
        if ((int)$remStmt->fetchColumn() === 0) {
            $delItems = $db->prepare('DELETE FROM reader_items WHERE source_id = :sid');
            $delItems->execute([':sid' => $sourceId]);
            $delSrc = $db->prepare('DELETE FROM reader_sources WHERE id = :sid');
            $delSrc->execute([':sid' => $sourceId]);
        }

        return true;
    }

    /**
     * Organize a subscribed feed into a folder or rename its custom title.
     *
     * @param array{folder_name?: string, custom_title?: string, is_muted?: bool} $fields
     */
    public function updateSubscription(int $userId, int $sourceId, array $fields): bool
    {
        if ($userId <= 0 || $sourceId <= 0) {
            return false;
        }

        $db = $this->db();
        $stmt = $db->prepare('SELECT id, folder_name, custom_title, is_muted FROM reader_subscriptions WHERE user_id = :uid AND source_id = :sid LIMIT 1');
        $stmt->execute([':uid' => $userId, ':sid' => $sourceId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row)) {
            return false;
        }

        $folder = array_key_exists('folder_name', $fields)
            ? self::normalizeFolderName((string)$fields['folder_name'])
            : (string)$row['folder_name'];
        $custom = array_key_exists('custom_title', $fields)
            ? mb_substr(trim((string)$fields['custom_title']), 0, 191)
            : (string)$row['custom_title'];
        $muted = array_key_exists('is_muted', $fields)
            ? (!empty($fields['is_muted']) ? 1 : 0)
            : (int)$row['is_muted'];

        $upd = $db->prepare('UPDATE reader_subscriptions SET folder_name = :folder, custom_title = :custom, is_muted = :muted WHERE id = :id');
        $upd->execute([
            ':folder' => $folder,
            ':custom' => $custom,
            ':muted' => $muted,
            ':id' => (int)$row['id'],
        ]);
        return true;
    }

    /**
     * List all subscribed feeds for a user with unread and total item counts (zero N+1).
     *
     * @return list<array<string, mixed>>
     */
    public function listFeeds(int $userId): array
    {
        if ($userId <= 0) {
            return [];
        }

        $db = $this->db();
        // Batch query 1: load all subscribed feeds with source metadata (zero N+1).
        $subSql = 'SELECT
                    sub.id AS subscription_id,
                    sub.source_id,
                    sub.folder_name,
                    sub.custom_title,
                    sub.is_muted,
                    sub.created_at AS subscribed_at,
                    src.feed_url,
                    src.title AS source_title,
                    src.site_url,
                    src.format,
                    src.last_fetched_at
                FROM reader_subscriptions sub
                INNER JOIN reader_sources src ON src.id = sub.source_id
                WHERE sub.user_id = :uid
                ORDER BY sub.folder_name ASC, src.title ASC, sub.id ASC';

        $stmt = $db->prepare($subSql);
        $stmt->execute([':uid' => $userId]);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
        if ($rows === []) {
            return [];
        }

        // Batch query 2: aggregate total & unread item counts per source in a single pass.
        $countSql = 'SELECT
                        i.source_id,
                        COUNT(i.id) AS total_count,
                        COALESCE(SUM(CASE WHEN COALESCE(st.is_read, 0) = 0 THEN 1 ELSE 0 END), 0) AS unread_count
                    FROM reader_subscriptions sub
                    INNER JOIN reader_items i ON i.source_id = sub.source_id
                    LEFT JOIN reader_item_states st ON st.item_id = i.id AND st.user_id = sub.user_id
                    WHERE sub.user_id = :uid
                    GROUP BY i.source_id';
        $countStmt = $db->prepare($countSql);
        $countStmt->execute([':uid' => $userId]);
        $countsBySource = [];
        foreach ($countStmt->fetchAll(PDO::FETCH_ASSOC) as $cRow) {
            $countsBySource[(int)$cRow['source_id']] = [
                'total' => (int)($cRow['total_count'] ?? 0),
                'unread' => (int)($cRow['unread_count'] ?? 0),
            ];
        }

        $feeds = [];
        foreach ($rows as $row) {
            $sid = (int)$row['source_id'];
            $custom = trim((string)($row['custom_title'] ?? ''));
            $srcTitle = trim((string)($row['source_title'] ?? ''));
            $displayTitle = $custom !== '' ? $custom : ($srcTitle !== '' ? $srcTitle : (string)$row['feed_url']);
            $feeds[] = [
                'subscription_id' => (int)$row['subscription_id'],
                'source_id' => $sid,
                'feed_url' => (string)$row['feed_url'],
                'title' => $srcTitle,
                'custom_title' => $custom,
                'display_title' => $displayTitle,
                'site_url' => (string)($row['site_url'] ?? ''),
                'format' => (string)($row['format'] ?? 'rss'),
                'folder_name' => (string)($row['folder_name'] ?? ''),
                'is_muted' => (int)($row['is_muted'] ?? 0) === 1,
                'last_fetched_at' => $row['last_fetched_at'] !== null ? (string)$row['last_fetched_at'] : null,
                'total_count' => $countsBySource[$sid]['total'] ?? 0,
                'unread_count' => $countsBySource[$sid]['unread'] ?? 0,
            ];
        }

        return $feeds;
    }

    /**
     * Summarize distinct folders with feed and unread counts from the user's feed list.
     *
     * @param list<array<string, mixed>>|null $feeds
     * @return list<array{name: string, feed_count: int, unread_count: int}>
     */
    public function listFolders(int $userId, ?array $feeds = null): array
    {
        $list = $feeds ?? $this->listFeeds($userId);
        $byName = [];
        foreach ($list as $feed) {
            $folder = trim((string)($feed['folder_name'] ?? ''));
            if ($folder === '') {
                continue;
            }
            if (!isset($byName[$folder])) {
                $byName[$folder] = [
                    'name' => $folder,
                    'feed_count' => 0,
                    'unread_count' => 0,
                ];
            }
            $byName[$folder]['feed_count']++;
            $byName[$folder]['unread_count'] += (int)($feed['unread_count'] ?? 0);
        }
        ksort($byName, SORT_NATURAL | SORT_FLAG_CASE);
        return array_values($byName);
    }

    /**
     * Return aggregate counts (`unread`, `starred`, `all`) for a user's subscribed feeds in one query.
     *
     * @return array{unread: int, starred: int, all: int}
     */
    public function getCounts(int $userId): array
    {
        if ($userId <= 0) {
            return ['unread' => 0, 'starred' => 0, 'all' => 0];
        }

        $db = $this->db();
        $sql = 'SELECT
                    COUNT(i.id) AS total_count,
                    COALESCE(SUM(CASE WHEN COALESCE(st.is_read, 0) = 0 THEN 1 ELSE 0 END), 0) AS unread_count,
                    COALESCE(SUM(CASE WHEN COALESCE(st.is_starred, 0) = 1 THEN 1 ELSE 0 END), 0) AS starred_count
                FROM reader_subscriptions sub
                INNER JOIN reader_items i ON i.source_id = sub.source_id
                LEFT JOIN reader_item_states st ON st.item_id = i.id AND st.user_id = sub.user_id
                WHERE sub.user_id = :uid';
        $stmt = $db->prepare($sql);
        $stmt->execute([':uid' => $userId]);
        $row = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($row)) {
            return ['unread' => 0, 'starred' => 0, 'all' => 0];
        }

        return [
            'unread' => (int)($row['unread_count'] ?? 0),
            'starred' => (int)($row['starred_count'] ?? 0),
            'all' => (int)($row['total_count'] ?? 0),
        ];
    }

    /**
     * List items for a user filtered by `view=unread|starred|all`, `folder`, `source_id`, and `q`.
     *
     * @param array{
     *   view?: string,
     *   folder?: string,
     *   source_id?: int,
     *   q?: string,
     *   limit?: int,
     *   offset?: int
     * } $filters
     * @return list<array<string, mixed>>
     */
    public function listItems(int $userId, array $filters = []): array
    {
        if ($userId <= 0) {
            return [];
        }

        $view = strtolower(trim((string)($filters['view'] ?? 'unread')));
        if (!in_array($view, self::VALID_VIEWS, true)) {
            $view = 'unread';
        }
        $folder = trim((string)($filters['folder'] ?? ''));
        $sourceId = max(0, (int)($filters['source_id'] ?? 0));
        $query = trim((string)($filters['q'] ?? ''));
        $limit = max(1, min(200, (int)($filters['limit'] ?? 50)));
        $offset = max(0, (int)($filters['offset'] ?? 0));

        $where = ['sub.user_id = :uid'];
        $params = [':uid' => $userId];

        if ($view === 'unread') {
            $where[] = 'COALESCE(st.is_read, 0) = 0';
        } elseif ($view === 'starred') {
            $where[] = 'COALESCE(st.is_starred, 0) = 1';
        }

        if ($folder !== '') {
            $where[] = 'sub.folder_name = :folder';
            $params[':folder'] = $folder;
        }

        if ($sourceId > 0) {
            $where[] = 'sub.source_id = :sid';
            $params[':sid'] = $sourceId;
        }

        if ($query !== '') {
            $needle = '%' . mb_strtolower($query) . '%';
            $where[] = '(LOWER(i.title) LIKE :q1 OR LOWER(i.summary) LIKE :q2 OR LOWER(src.title) LIKE :q3)';
            $params[':q1'] = $needle;
            $params[':q2'] = $needle;
            $params[':q3'] = $needle;
        }

        $sql = 'SELECT
                    i.id,
                    i.source_id,
                    i.guid,
                    i.title,
                    i.link_url,
                    i.summary,
                    i.published_at,
                    i.created_at,
                    src.feed_url,
                    src.title AS source_title,
                    src.site_url,
                    src.format,
                    sub.folder_name,
                    sub.custom_title,
                    COALESCE(st.is_read, 0) AS is_read,
                    COALESCE(st.is_starred, 0) AS is_starred
                FROM reader_subscriptions sub
                INNER JOIN reader_sources src ON src.id = sub.source_id
                INNER JOIN reader_items i ON i.source_id = sub.source_id
                LEFT JOIN reader_item_states st ON st.item_id = i.id AND st.user_id = sub.user_id
                WHERE ' . implode(' AND ', $where) . '
                ORDER BY i.published_at DESC, i.id DESC
                LIMIT ' . $limit . ' OFFSET ' . $offset;

        $stmt = $this->db()->prepare($sql);
        $stmt->execute($params);
        $rows = $stmt->fetchAll(PDO::FETCH_ASSOC);

        $items = [];
        foreach ($rows as $row) {
            $custom = trim((string)($row['custom_title'] ?? ''));
            $srcTitle = trim((string)($row['source_title'] ?? ''));
            $displaySource = $custom !== '' ? $custom : ($srcTitle !== '' ? $srcTitle : (string)$row['feed_url']);
            $summaryHtml = (string)($row['summary'] ?? '');
            $items[] = [
                'id' => (int)$row['id'],
                'source_id' => (int)$row['source_id'],
                'source_title' => $displaySource,
                'folder_name' => (string)($row['folder_name'] ?? ''),
                'feed_url' => (string)$row['feed_url'],
                'site_url' => (string)($row['site_url'] ?? ''),
                'format' => (string)($row['format'] ?? 'rss'),
                'guid' => (string)$row['guid'],
                'title' => (string)$row['title'],
                'link_url' => (string)($row['link_url'] ?? ''),
                'summary' => $summaryHtml,
                'excerpt' => FeedFetcher::plainExcerpt($summaryHtml, 240),
                'published_at' => (string)$row['published_at'],
                'is_read' => (int)($row['is_read'] ?? 0) === 1,
                'is_starred' => (int)($row['is_starred'] ?? 0) === 1,
            ];
        }

        return $items;
    }

    /**
     * Mark a single item read or unread for `$userId`.
     *
     * @return array{item_id: int, is_read: bool, is_starred: bool}
     */
    public function setItemRead(int $userId, int $itemId, bool $isRead): array
    {
        $this->assertUserOwnsItem($userId, $itemId);
        return $this->upsertItemState($userId, $itemId, $isRead, null);
    }

    /**
     * Toggle or explicitly set the starred state of an item for `$userId`.
     *
     * @return array{item_id: int, is_read: bool, is_starred: bool}
     */
    public function toggleItemStar(int $userId, int $itemId, ?bool $starred = null): array
    {
        $this->assertUserOwnsItem($userId, $itemId);
        return $this->upsertItemState($userId, $itemId, null, $starred, $starred === null);
    }

    /**
     * Mark all unread items as read for `$userId`, optionally scoped by `source_id` or `folder`.
     *
     * @param array{source_id?: int, folder?: string} $scope
     */
    public function markAllRead(int $userId, array $scope = []): int
    {
        if ($userId <= 0) {
            return 0;
        }

        $where = ['sub.user_id = :uid', 'COALESCE(st.is_read, 0) = 0'];
        $params = [':uid' => $userId];

        $sourceId = max(0, (int)($scope['source_id'] ?? 0));
        if ($sourceId > 0) {
            $where[] = 'sub.source_id = :sid';
            $params[':sid'] = $sourceId;
        }

        $folder = trim((string)($scope['folder'] ?? ''));
        if ($folder !== '') {
            $where[] = 'sub.folder_name = :folder';
            $params[':folder'] = $folder;
        }

        $db = $this->db();
        $sql = 'SELECT i.id AS item_id, st.item_id AS state_item_id
                FROM reader_subscriptions sub
                INNER JOIN reader_items i ON i.source_id = sub.source_id
                LEFT JOIN reader_item_states st ON st.item_id = i.id AND st.user_id = sub.user_id
                WHERE ' . implode(' AND ', $where);

        $stmt = $db->prepare($sql);
        $stmt->execute($params);
        $targets = $stmt->fetchAll(PDO::FETCH_ASSOC);
        if ($targets === []) {
            return 0;
        }

        $now = gmdate('Y-m-d H:i:s');
        $upd = $db->prepare('UPDATE reader_item_states SET is_read = 1, updated_at = :ts WHERE user_id = :uid AND item_id = :iid');
        $ins = $db->prepare(
            'INSERT INTO reader_item_states (user_id, item_id, is_read, is_starred, updated_at)
             VALUES (:uid, :iid, 1, 0, :ts)'
        );

        $updatedCount = 0;
        foreach ($targets as $row) {
            $iid = (int)$row['item_id'];
            if ($row['state_item_id'] !== null) {
                $upd->execute([':ts' => $now, ':uid' => $userId, ':iid' => $iid]);
            } else {
                $ins->execute([':uid' => $userId, ':iid' => $iid, ':ts' => $now]);
            }
            $updatedCount++;
        }

        return $updatedCount;
    }

    /**
     * Poll a single feed source by ID, upserting new items and updating source metadata.
     *
     * @return array{source_id: int, engine: string, items_added: int, items_seen: int}
     */
    public function pollSource(int $sourceId, ?int $now = null): array
    {
        $db = $this->db();
        $stmt = $db->prepare('SELECT id, feed_url, title, site_url, format FROM reader_sources WHERE id = :id LIMIT 1');
        $stmt->execute([':id' => $sourceId]);
        $src = $stmt->fetch(PDO::FETCH_ASSOC);
        if (!is_array($src)) {
            throw new InvalidArgumentException('Feed source not found.', 404);
        }

        $feedUrl = trim((string)($src['feed_url'] ?? ''));
        $fetched = $this->fetcher->fetch($feedUrl);
        $nowIso = gmdate('Y-m-d H:i:s', $now ?? time());

        $insStmt = $db->prepare($this->insertIgnoreItemSql());
        $added = 0;
        foreach ($fetched['items'] as $item) {
            $insStmt->execute([
                ':sid' => $sourceId,
                ':guid' => $item['guid'],
                ':title' => $item['title'],
                ':link' => $item['link_url'],
                ':summary' => $item['summary'],
                ':pub' => $item['published_at'],
                ':created' => $nowIso,
            ]);
            if ($insStmt->rowCount() > 0) {
                $added++;
            }
        }

        $curTitle = trim((string)($src['title'] ?? ''));
        $fetchedTitle = trim((string)($fetched['title'] ?? ''));
        $hostTitle = (string)(parse_url($feedUrl, PHP_URL_HOST) ?? '');
        $nextTitle = ($curTitle === '' || $curTitle === $hostTitle) && $fetchedTitle !== ''
            ? $fetchedTitle
            : ($curTitle !== '' ? $curTitle : $fetchedTitle);

        $nextSiteUrl = trim((string)($fetched['site_url'] ?? ''));
        if ($nextSiteUrl === '') {
            $nextSiteUrl = trim((string)($src['site_url'] ?? ''));
        }
        $nextFormat = trim((string)($fetched['format'] ?? ''));
        if ($nextFormat === '') {
            $nextFormat = (string)($src['format'] ?? 'rss');
        }

        $updSrc = $db->prepare(
            'UPDATE reader_sources
             SET title = :title, site_url = :site_url, format = :format, last_fetched_at = :ts
             WHERE id = :id'
        );
        $updSrc->execute([
            ':title' => mb_substr($nextTitle, 0, 255),
            ':site_url' => mb_substr($nextSiteUrl, 0, 512),
            ':format' => mb_substr($nextFormat, 0, 24),
            ':ts' => $nowIso,
            ':id' => $sourceId,
        ]);

        return [
            'source_id' => $sourceId,
            'engine' => (string)$fetched['engine'],
            'items_added' => $added,
            'items_seen' => count($fetched['items']),
        ];
    }

    /**
     * Poll subscribed sources (either for one user or globally across all sources).
     *
     * @return array{sources: int, items_added: int, errors: int, engine: string}
     */
    public function pollAllSources(?int $userId = null, int $limit = 25, ?int $now = null): array
    {
        $limit = max(1, min(100, $limit));
        $db = $this->db();

        if ($userId !== null && $userId > 0) {
            $stmt = $db->prepare(
                "SELECT src.id
                 FROM reader_sources src
                 INNER JOIN reader_subscriptions sub ON sub.source_id = src.id
                 WHERE sub.user_id = :uid
                 ORDER BY COALESCE(src.last_fetched_at, '') ASC, src.id ASC
                 LIMIT {$limit}"
            );
            $stmt->execute([':uid' => $userId]);
        } else {
            $stmt = $db->query(
                "SELECT id
                 FROM reader_sources
                 ORDER BY COALESCE(last_fetched_at, '') ASC, id ASC
                 LIMIT {$limit}"
            );
        }

        $sourceIds = array_map('intval', $stmt->fetchAll(PDO::FETCH_COLUMN));
        $added = 0;
        $errors = 0;
        $engine = $this->fetcher->findTuckerBinary() !== null ? 'tucker' : 'php';

        foreach ($sourceIds as $sid) {
            try {
                $res = $this->pollSource($sid, $now);
                $added += (int)$res['items_added'];
                $engine = (string)$res['engine'];
            } catch (\Throwable) {
                $errors++;
            }
        }

        return [
            'sources' => count($sourceIds),
            'items_added' => $added,
            'errors' => $errors,
            'engine' => $engine,
        ];
    }

    /**
     * Export all of a user's subscriptions as a standards-compliant OPML 2.0 XML document.
     */
    public function exportOpml(int $userId): string
    {
        $feeds = $this->listFeeds($userId);

        $unfoldered = [];
        $byFolder = [];
        foreach ($feeds as $feed) {
            $folder = trim((string)($feed['folder_name'] ?? ''));
            if ($folder === '') {
                $unfoldered[] = $feed;
            } else {
                $byFolder[$folder][] = $feed;
            }
        }
        ksort($byFolder, SORT_NATURAL | SORT_FLAG_CASE);

        $esc = static fn (string $v): string => htmlspecialchars($v, ENT_XML1 | ENT_QUOTES, 'UTF-8');
        $renderFeed = static function (array $feed, string $indent) use ($esc): string {
            $label = (string)$feed['display_title'];
            $xmlUrl = (string)$feed['feed_url'];
            $htmlUrl = (string)$feed['site_url'];
            return $indent . '<outline type="rss"'
                . ' text="' . $esc($label) . '"'
                . ' title="' . $esc($label) . '"'
                . ' xmlUrl="' . $esc($xmlUrl) . '"'
                . ($htmlUrl !== '' ? ' htmlUrl="' . $esc($htmlUrl) . '"' : '')
                . ' />';
        };

        $lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<opml version="2.0">',
            '  <head>',
            '    <title>Walkabout Reader Subscriptions</title>',
            '    <dateCreated>' . gmdate(DATE_RSS) . '</dateCreated>',
            '  </head>',
            '  <body>',
        ];

        foreach ($unfoldered as $feed) {
            $lines[] = $renderFeed($feed, '    ');
        }

        foreach ($byFolder as $folderName => $folderFeeds) {
            $lines[] = '    <outline text="' . $esc($folderName) . '" title="' . $esc($folderName) . '">';
            foreach ($folderFeeds as $feed) {
                $lines[] = $renderFeed($feed, '      ');
            }
            $lines[] = '    </outline>';
        }

        $lines[] = '  </body>';
        $lines[] = '</opml>';

        return implode("\n", $lines) . "\n";
    }

    /**
     * Import subscriptions from an OPML 2.0 XML document for `$userId`.
     *
     * @return array{imported: int, existing: int, skipped: int, truncated: int}
     */
    public function importOpml(int $userId, string $xmlContent, bool $fetchNow = false, bool $skipDns = false): array
    {
        if ($userId <= 0) {
            throw new InvalidArgumentException('Valid user ID is required.', 422);
        }

        $xmlContent = trim($xmlContent);
        if ($xmlContent === '') {
            throw new InvalidArgumentException('OPML document is empty.', 422);
        }

        $imported = 0;
        $existing = 0;
        $skipped = 0;
        $truncated = 0;

        $entries = $this->extractOpmlEntries($xmlContent);
        foreach ($entries as $entry) {
            if (($imported + $existing + $skipped) >= self::MAX_OPML_IMPORT_FEEDS) {
                $truncated++;
                continue;
            }
            try {
                $res = $this->subscribe($userId, $entry['xml_url'], [
                    'folder_name' => $entry['folder_name'],
                    'title' => $entry['title'],
                    'site_url' => $entry['site_url'],
                    'skip_poll' => !$fetchNow,
                    'skip_dns' => $skipDns,
                ]);
                if (!empty($res['already_subscribed'])) {
                    $existing++;
                } else {
                    $imported++;
                }
            } catch (\Throwable) {
                $skipped++;
            }
        }

        return [
            'imported' => $imported,
            'existing' => $existing,
            'skipped' => $skipped,
            'truncated' => $truncated,
        ];
    }

    /**
     * Extract flat feed entries with folder names from OPML 2.0 XML.
     * Uses `SimpleXMLElement` when available, with a pure-PHP stack parser fallback.
     *
     * @return list<array{xml_url: string, site_url: string, title: string, folder_name: string}>
     */
    private function extractOpmlEntries(string $xmlContent): array
    {
        if (function_exists('simplexml_load_string')) {
            $prevUseErrors = libxml_use_internal_errors(true);
            $xml = simplexml_load_string($xmlContent, \SimpleXMLElement::class, LIBXML_NONET | LIBXML_NOCDATA);
            libxml_clear_errors();
            libxml_use_internal_errors($prevUseErrors);

            if ($xml === false || !isset($xml->body)) {
                throw new InvalidArgumentException('Invalid OPML 2.0 XML document.', 422);
            }

            $entries = [];
            $walk = static function (\SimpleXMLElement $node, string $folderName) use (&$entries, &$walk): void {
                foreach ($node->outline ?? [] as $outline) {
                    $xmlUrl = trim((string)($outline['xmlUrl'] ?? ''));
                    $label = trim((string)($outline['title'] ?? $outline['text'] ?? ''));
                    if ($xmlUrl !== '') {
                        $entries[] = [
                            'xml_url' => $xmlUrl,
                            'site_url' => trim((string)($outline['htmlUrl'] ?? '')),
                            'title' => $label,
                            'folder_name' => $folderName,
                        ];
                        continue;
                    }
                    if (count($outline->outline ?? []) > 0) {
                        $nextFolder = $label !== '' ? self::normalizeFolderName($label) : $folderName;
                        $walk($outline, $nextFolder);
                    }
                }
            };
            $walk($xml->body, '');
            return $entries;
        }

        if (preg_match('/<opml\b/i', $xmlContent) !== 1 || preg_match('/<body\b[^>]*>(.*?)<\/body>/is', $xmlContent, $bodyMatch) !== 1) {
            throw new InvalidArgumentException('Invalid OPML 2.0 XML document.', 422);
        }

        $body = $bodyMatch[1];
        $entries = [];
        $folderStack = [];

        if (preg_match_all('/<(\/?)outline\b([^>]*?)(\/?)>/is', $body, $tokens, PREG_SET_ORDER)) {
            foreach ($tokens as $tok) {
                $isClose = $tok[1] === '/';
                $attrStr = $tok[2];
                $isSelfClose = $tok[3] === '/';

                if ($isClose) {
                    array_pop($folderStack);
                    continue;
                }

                $attrs = FeedFetcher::parseXmlAttributes($attrStr);
                $xmlUrl = trim((string)($attrs['xmlurl'] ?? ''));
                $label = trim((string)($attrs['title'] ?? $attrs['text'] ?? ''));
                $currentFolder = $folderStack !== [] ? (string)end($folderStack) : '';

                if ($xmlUrl !== '') {
                    $entries[] = [
                        'xml_url' => $xmlUrl,
                        'site_url' => trim((string)($attrs['htmlurl'] ?? '')),
                        'title' => $label,
                        'folder_name' => $currentFolder,
                    ];
                    if (!$isSelfClose) {
                        $folderStack[] = $currentFolder;
                    }
                } elseif (!$isSelfClose) {
                    $nextFolder = $label !== '' ? self::normalizeFolderName($label) : $currentFolder;
                    $folderStack[] = $nextFolder;
                }
            }
        }

        return $entries;
    }

    /**
     * Clean up all per-user Reader records when a Walkabout user is deleted.
     *
     * @return array{states_deleted: int, subscriptions_deleted: int}
     */
    public function deleteUserData(int $userId): array
    {
        if ($userId <= 0) {
            return ['states_deleted' => 0, 'subscriptions_deleted' => 0];
        }

        $db = $this->db();
        $delStates = $db->prepare('DELETE FROM reader_item_states WHERE user_id = :uid');
        $delStates->execute([':uid' => $userId]);
        $statesDeleted = $delStates->rowCount();

        $delSubs = $db->prepare('DELETE FROM reader_subscriptions WHERE user_id = :uid');
        $delSubs->execute([':uid' => $userId]);
        $subsDeleted = $delSubs->rowCount();

        return [
            'states_deleted' => $statesDeleted,
            'subscriptions_deleted' => $subsDeleted,
        ];
    }

    /**
     * Return high-level database statistics for CLI status output.
     *
     * @return array{sources: int, subscriptions: int, items: int, states: int}
     */
    public function getStats(): array
    {
        $db = $this->db();
        return [
            'sources' => (int)$db->query('SELECT COUNT(*) FROM reader_sources')->fetchColumn(),
            'subscriptions' => (int)$db->query('SELECT COUNT(*) FROM reader_subscriptions')->fetchColumn(),
            'items' => (int)$db->query('SELECT COUNT(*) FROM reader_items')->fetchColumn(),
            'states' => (int)$db->query('SELECT COUNT(*) FROM reader_item_states')->fetchColumn(),
        ];
    }

    private function db(): PDO|DinkyConnection
    {
        if ($this->db !== null) {
            return $this->db;
        }
        return Database::getInstance();
    }

    private function assertUserOwnsItem(int $userId, int $itemId): void
    {
        if ($userId <= 0 || $itemId <= 0) {
            throw new InvalidArgumentException('Item not found.', 404);
        }

        $stmt = $this->db()->prepare(
            'SELECT i.id
             FROM reader_items i
             INNER JOIN reader_subscriptions sub ON sub.source_id = i.source_id
             WHERE i.id = :iid AND sub.user_id = :uid
             LIMIT 1'
        );
        $stmt->execute([':iid' => $itemId, ':uid' => $userId]);
        if ($stmt->fetch(PDO::FETCH_ASSOC) === false) {
            throw new InvalidArgumentException('Item not found in your subscriptions.', 404);
        }
    }

    /**
     * Portable read/star state upsert across DinkyDB, SQLite, and MySQL.
     *
     * @return array{item_id: int, is_read: bool, is_starred: bool}
     */
    private function upsertItemState(
        int $userId,
        int $itemId,
        ?bool $isRead,
        ?bool $isStarred,
        bool $toggleStar = false
    ): array {
        $db = $this->db();
        $now = gmdate('Y-m-d H:i:s');

        $sel = $db->prepare('SELECT is_read, is_starred FROM reader_item_states WHERE user_id = :uid AND item_id = :iid LIMIT 1');
        $sel->execute([':uid' => $userId, ':iid' => $itemId]);
        $existing = $sel->fetch(PDO::FETCH_ASSOC);

        if (is_array($existing)) {
            $nextRead = $isRead !== null ? ($isRead ? 1 : 0) : (int)$existing['is_read'];
            $nextStar = $toggleStar
                ? ((int)$existing['is_starred'] === 1 ? 0 : 1)
                : ($isStarred !== null ? ($isStarred ? 1 : 0) : (int)$existing['is_starred']);
            $upd = $db->prepare(
                'UPDATE reader_item_states
                 SET is_read = :r, is_starred = :s, updated_at = :ts
                 WHERE user_id = :uid AND item_id = :iid'
            );
            $upd->execute([
                ':r' => $nextRead,
                ':s' => $nextStar,
                ':ts' => $now,
                ':uid' => $userId,
                ':iid' => $itemId,
            ]);
        } else {
            $nextRead = $isRead !== null ? ($isRead ? 1 : 0) : 0;
            $nextStar = $toggleStar ? 1 : ($isStarred !== null ? ($isStarred ? 1 : 0) : 0);
            $ins = $db->prepare(
                'INSERT INTO reader_item_states (user_id, item_id, is_read, is_starred, updated_at)
                 VALUES (:uid, :iid, :r, :s, :ts)'
            );
            $ins->execute([
                ':uid' => $userId,
                ':iid' => $itemId,
                ':r' => $nextRead,
                ':s' => $nextStar,
                ':ts' => $now,
            ]);
        }

        return [
            'item_id' => $itemId,
            'is_read' => $nextRead === 1,
            'is_starred' => $nextStar === 1,
        ];
    }

    private function insertIgnoreItemSql(): string
    {
        $db = $this->db();
        if ($db instanceof DinkyConnection || Database::isDinky()) {
            return 'INSERT INTO reader_items (source_id, guid, title, link_url, summary, published_at, created_at)
                    VALUES (:sid, :guid, :title, :link, :summary, :pub, :created)
                    ON CONFLICT DO NOTHING';
        }
        $driver = '';
        if ($db instanceof PDO) {
            $driver = strtolower((string)$db->getAttribute(PDO::ATTR_DRIVER_NAME));
        }
        if ($driver === 'sqlite' || Database::isSqlite()) {
            return 'INSERT OR IGNORE INTO reader_items (source_id, guid, title, link_url, summary, published_at, created_at)
                    VALUES (:sid, :guid, :title, :link, :summary, :pub, :created)';
        }
        return 'INSERT IGNORE INTO reader_items (source_id, guid, title, link_url, summary, published_at, created_at)
                VALUES (:sid, :guid, :title, :link, :summary, :pub, :created)';
    }

    public static function normalizeFolderName(string $raw): string
    {
        $clean = trim((string)preg_replace('/\s+/', ' ', $raw));
        return mb_substr($clean, 0, 120);
    }
}
