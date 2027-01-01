<?php

declare(strict_types=1);

use App\Core\Database;
use WalkaboutExt\Reader\FeedFetcher;
use WalkaboutExt\Reader\ReaderService;

/**
 * Scheduled task handler for `reader:poll-feeds`.
 *
 * Polls subscribed RSS, Atom, and JSON feeds using `FeedFetcher` (`tucker` CLI when available,
 * with automatic SSRF-safe pure-PHP fallback) and upserts items via `ReaderService`.
 *
 * @param array<string, mixed> $context
 * @return array<string, mixed>
 */
return static function (array $context = []): array {
    $now = isset($context['now']) && is_numeric($context['now']) ? (int)$context['now'] : time();
    $limit = isset($context['limit']) && is_numeric($context['limit'])
        ? max(1, min(100, (int)$context['limit']))
        : 25;

    $fetcher = ($context['fetcher'] ?? null) instanceof FeedFetcher ? $context['fetcher'] : new FeedFetcher();

    if (($context['service'] ?? null) instanceof ReaderService) {
        return $context['service']->pollAllSources(null, $limit, $now);
    }

    try {
        // Lazily initialize DB connection when invoked from CLI or scheduler.
        $db = Database::tryGetInstance() ?? Database::getInstance();
    } catch (\Throwable $e) {
        return [
            'sources' => 0,
            'items_added' => 0,
            'errors' => 0,
            'skipped' => 'database not connected: ' . $e->getMessage(),
        ];
    }

    $service = new ReaderService($db, $fetcher);
    return $service->pollAllSources(null, $limit, $now);
};
