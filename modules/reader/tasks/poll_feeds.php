<?php

declare(strict_types=1);

use App\Core\Database;

/**
 * Scheduled task handler for `reader:poll-feeds`.
 *
 * Fetches subscribed sources from `reader_sources` using the standalone `tucker` CLI
 * and upserts parsed items into `reader_items`.
 *
 * @param array<string, mixed> $context
 * @return array<string, mixed>
 */
return static function (array $context = []): array {
    $findBin = static function (string $name): string {
        $isWin = PHP_OS_FAMILY === 'Windows';
        $candidates = $isWin ? [$name . '.exe', $name] : [$name];
        $dirs = explode(PATH_SEPARATOR, (string)getenv('PATH'));
        if (!$isWin) {
            $dirs = array_merge(['/usr/local/bin', '/usr/bin', '/bin'], $dirs);
        }
        foreach ($dirs as $dir) {
            $dir = rtrim(trim($dir), "\\/");
            if ($dir === '') {
                continue;
            }
            foreach ($candidates as $cand) {
                $full = $dir . DIRECTORY_SEPARATOR . $cand;
                if (is_file($full) && ($isWin || is_executable($full))) {
                    return $full;
                }
            }
        }
        return '';
    };

    $tuckerBin = $findBin('tucker');
    if ($tuckerBin === '') {
        return ['sources' => 0, 'items_added' => 0, 'skipped' => 'tucker binary not installed'];
    }

    if (!Database::isConnected()) {
        return ['sources' => 0, 'items_added' => 0, 'skipped' => 'database not connected'];
    }

    $pdo = Database::getInstance();
    $sources = $pdo->query("SELECT id, feed_url FROM reader_sources ORDER BY COALESCE(last_fetched_at, '') ASC LIMIT 25")
        ->fetchAll(PDO::FETCH_ASSOC);

    if (empty($sources)) {
        return ['sources' => 0, 'items_added' => 0];
    }

    $nowIso = gmdate('Y-m-d H:i:s', (int)($context['now'] ?? time()));
    $added = 0;
    $errors = 0;

    if (Database::isDinky()) {
        $insertSql = 'INSERT INTO reader_items (source_id, guid, title, link_url, summary, published_at, created_at)
           VALUES (:sid, :guid, :title, :link, :summary, :pub, :created)
           ON CONFLICT DO NOTHING';
    } elseif (Database::isSqlite()) {
        $insertSql = 'INSERT OR IGNORE INTO reader_items (source_id, guid, title, link_url, summary, published_at, created_at)
           VALUES (:sid, :guid, :title, :link, :summary, :pub, :created)';
    } else {
        $insertSql = 'INSERT IGNORE INTO reader_items (source_id, guid, title, link_url, summary, published_at, created_at)
           VALUES (:sid, :guid, :title, :link, :summary, :pub, :created)';
    }
    $insStmt = $pdo->prepare($insertSql);
    $updStmt = $pdo->prepare('UPDATE reader_sources SET last_fetched_at = :ts WHERE id = :id');

    foreach ($sources as $src) {
        $feedUrl = trim((string)($src['feed_url'] ?? ''));
        $sourceId = (int)($src['id'] ?? 0);
        if ($sourceId <= 0 || (!str_starts_with($feedUrl, 'http://') && !str_starts_with($feedUrl, 'https://'))) {
            continue;
        }

        $proc = proc_open(
            [$tuckerBin, 'fetch', $feedUrl, '--format', 'json'],
            [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
            $pipes
        );
        if (!is_resource($proc)) {
            $errors++;
            continue;
        }
        fclose($pipes[0]);
        $stdout = (string)stream_get_contents($pipes[1]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);

        if ($code !== 0 || $stdout === '') {
            $errors++;
            continue;
        }

        $decoded = json_decode($stdout, true);
        if (!is_array($decoded)) {
            $errors++;
            continue;
        }

        $items = is_array($decoded['items'] ?? null) ? $decoded['items'] : (is_array($decoded['entries'] ?? null) ? $decoded['entries'] : []);
        foreach ($items as $item) {
            if (!is_array($item)) {
                continue;
            }
            $guid = trim((string)($item['id'] ?? $item['guid'] ?? $item['link'] ?? $item['url'] ?? ''));
            $title = trim((string)($item['title'] ?? ''));
            if ($guid === '' || $title === '') {
                continue;
            }
            $link = trim((string)($item['link'] ?? $item['url'] ?? ''));
            $summary = mb_substr(trim((string)($item['summary'] ?? $item['description'] ?? '')), 0, 1000);
            $pub = trim((string)($item['published'] ?? $item['published_at'] ?? $item['updated'] ?? $nowIso));

            $insStmt->execute([
                ':sid' => $sourceId,
                ':guid' => $guid,
                ':title' => $title,
                ':link' => $link,
                ':summary' => $summary,
                ':pub' => $pub !== '' ? $pub : $nowIso,
                ':created' => $nowIso,
            ]);
            if ($insStmt->rowCount() > 0) {
                $added++;
            }
        }

        $updStmt->execute([':ts' => $nowIso, ':id' => $sourceId]);
    }

    return [
        'sources' => count($sources),
        'items_added' => $added,
        'errors' => $errors,
    ];
};
