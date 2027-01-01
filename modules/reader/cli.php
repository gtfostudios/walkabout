<?php

declare(strict_types=1);

use App\Core\Database;
use App\Core\Json;
use WalkaboutExt\Reader\FeedFetcher;
use WalkaboutExt\Reader\ReaderService;

/**
 * Dynamic CLI handler invoked by `walkabout reader <status|poll|add|fetch>`.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $printUsage = static function ($stream): void {
        fwrite($stream, "Usage: walkabout reader <subcommand> [options]\n\n");
        fwrite($stream, "Subcommands:\n");
        fwrite($stream, "  status [--json|--ai]                          Show fetcher engine, feed counts, and schedule\n");
        fwrite($stream, "  poll [--limit=N] [--json|--ai]                Poll subscribed feeds now\n");
        fwrite($stream, "  add <url> --user=<id> [--folder=<name>]       Subscribe a user to an RSS, Atom, or JSON feed\n");
        fwrite($stream, "      [--title=<name>] [--json|--ai]\n");
        fwrite($stream, "  fetch <url> [--json]                          Fetch and inspect a single feed without saving\n");
    };

    $sub = isset($args[0]) ? strtolower(trim((string)$args[0])) : 'status';
    if (in_array($sub, ['-h', '--help', 'help'], true)) {
        $printUsage(STDOUT);
        return 0;
    }

    $fetcher = new FeedFetcher();

    // -------------------------------------------------------------------------
    // 1. status [--json|--ai]
    // -------------------------------------------------------------------------
    if ($sub === 'status') {
        $format = 'human';
        for ($i = 1, $n = count($args); $i < $n; $i++) {
            if ($args[$i] === '--json') {
                $format = 'json';
            } elseif ($args[$i] === '--ai') {
                $format = 'ai';
            } else {
                fwrite(STDERR, "Unknown flag for status: {$args[$i]}\n");
                return 1;
            }
        }

        $tuckerBin = $fetcher->findTuckerBinary();
        $engine = $tuckerBin !== null ? 'tucker' : 'php';
        $stats = ['sources' => 0, 'subscriptions' => 0, 'items' => 0, 'states' => 0];
        $note = null;

        try {
            // Lazily open the Core DB connection when invoked via `walkabout-php ext:exec`.
            $db = Database::tryGetInstance() ?? Database::getInstance();
            $stats = (new ReaderService($db, $fetcher))->getStats();
        } catch (\Throwable $e) {
            $note = $e->getMessage();
        }

        $payload = [
            'ok' => true,
            'engine' => $engine,
            'tucker_binary' => $tuckerBin,
            'sources' => $stats['sources'],
            'subscriptions' => $stats['subscriptions'],
            'items' => $stats['items'],
            'states' => $stats['states'],
            'schedule' => 'reader:poll-feeds (every 900s)',
            'note' => $note,
        ];

        if ($format === 'json') {
            echo Json::encodePretty($payload) . "\n";
            return 0;
        }
        if ($format === 'ai') {
            echo sprintf(
                "@reader cmd=status engine=%s tucker=%s sources=%d subs=%d items=%d states=%d interval_s=900\n",
                $engine,
                $tuckerBin !== null ? 'present' : 'absent',
                $stats['sources'],
                $stats['subscriptions'],
                $stats['items'],
                $stats['states']
            );
            if ($note !== null) {
                echo "note\t{$note}\n";
            }
            return 0;
        }

        echo "Reader module status:\n";
        echo '  Fetcher:       ' . ($tuckerBin !== null ? "tucker ({$tuckerBin})" : 'PHP fallback (tucker not installed)') . "\n";
        echo "  Sources:       {$stats['sources']}\n";
        echo "  Subscriptions: {$stats['subscriptions']}\n";
        echo "  Items:         {$stats['items']}\n";
        echo "  Item States:   {$stats['states']}\n";
        echo "  Scheduler:     reader:poll-feeds (every 900s)\n";
        if ($note !== null) {
            echo "  Note:          {$note}\n";
        }
        return 0;
    }

    // -------------------------------------------------------------------------
    // 2. poll [--limit=N] [--json|--ai]
    // -------------------------------------------------------------------------
    if ($sub === 'poll') {
        $format = 'human';
        $limit = 25;
        for ($i = 1, $n = count($args); $i < $n; $i++) {
            $arg = $args[$i];
            if ($arg === '--json') {
                $format = 'json';
            } elseif ($arg === '--ai') {
                $format = 'ai';
            } elseif (str_starts_with($arg, '--limit=')) {
                $limit = max(1, min(100, (int)substr($arg, 8)));
            } elseif ($arg === '--limit' && isset($args[$i + 1])) {
                $limit = max(1, min(100, (int)$args[++$i]));
            } else {
                fwrite(STDERR, "Unknown flag for poll: {$arg}\n");
                return 1;
            }
        }

        $task = require __DIR__ . '/tasks/poll_feeds.php';
        $res = is_callable($task)
            ? $task(['now' => time(), 'limit' => $limit, 'fetcher' => $fetcher])
            : ['sources' => 0, 'items_added' => 0, 'errors' => 1, 'skipped' => 'task handler missing'];

        $payload = ['ok' => true, 'poll' => $res];
        if ($format === 'json') {
            echo Json::encodePretty($payload) . "\n";
            return 0;
        }
        if ($format === 'ai') {
            echo sprintf(
                "@reader cmd=poll engine=%s sources=%d items_added=%d errors=%d\n",
                (string)($res['engine'] ?? 'php'),
                (int)($res['sources'] ?? 0),
                (int)($res['items_added'] ?? 0),
                (int)($res['errors'] ?? 0)
            );
            return 0;
        }

        echo sprintf(
            "Polled %d source(s) via %s: %d new item(s), %d error(s).\n",
            (int)($res['sources'] ?? 0),
            (string)($res['engine'] ?? 'php'),
            (int)($res['items_added'] ?? 0),
            (int)($res['errors'] ?? 0)
        );
        return 0;
    }

    // -------------------------------------------------------------------------
    // 3. add <url> --user=<id> [--folder=<name>] [--title=<name>] [--json|--ai]
    // -------------------------------------------------------------------------
    if ($sub === 'add') {
        $url = '';
        $userId = 0;
        $folder = '';
        $customTitle = '';
        $format = 'human';

        for ($i = 1, $n = count($args); $i < $n; $i++) {
            $arg = $args[$i];
            if ($arg === '--json') {
                $format = 'json';
            } elseif ($arg === '--ai') {
                $format = 'ai';
            } elseif (str_starts_with($arg, '--user=')) {
                $userId = (int)substr($arg, 7);
            } elseif ($arg === '--user' && isset($args[$i + 1])) {
                $userId = (int)$args[++$i];
            } elseif (str_starts_with($arg, '--folder=')) {
                $folder = trim(substr($arg, 9));
            } elseif ($arg === '--folder' && isset($args[$i + 1])) {
                $folder = trim($args[++$i]);
            } elseif (str_starts_with($arg, '--title=')) {
                $customTitle = trim(substr($arg, 8));
            } elseif ($arg === '--title' && isset($args[$i + 1])) {
                $customTitle = trim($args[++$i]);
            } elseif (!str_starts_with($arg, '-') && $url === '') {
                $url = trim($arg);
            } else {
                fwrite(STDERR, "Unknown argument for add: {$arg}\n");
                return 1;
            }
        }

        if ($url === '' || $userId <= 0) {
            fwrite(STDERR, "Usage: walkabout reader add <http(s)://feed-url> --user=<id> [--folder=<name>] [--title=<name>] [--json|--ai]\n");
            return 1;
        }
        try {
            $db = Database::tryGetInstance() ?? Database::getInstance();
            $service = new ReaderService($db, $fetcher);
            $result = $service->subscribe($userId, $url, [
                'folder_name' => $folder,
                'custom_title' => $customTitle,
            ]);
        } catch (\Throwable $e) {
            if ($format === 'json') {
                echo Json::encodePretty(['ok' => false, 'error' => $e->getMessage()]) . "\n";
            } elseif ($format === 'ai') {
                echo "@reader cmd=add ok=0 error=" . str_replace(["\r", "\n"], ' ', $e->getMessage()) . "\n";
            } else {
                fwrite(STDERR, "Error: {$e->getMessage()}\n");
            }
            return 1;
        }

        if ($format === 'json') {
            echo Json::encodePretty(['ok' => true, 'subscription' => $result]) . "\n";
            return 0;
        }
        if ($format === 'ai') {
            echo sprintf(
                "@reader cmd=add ok=1 user_id=%d source_id=%d sub_id=%d already=%d items_added=%d format=%s\n",
                $userId,
                (int)$result['source_id'],
                (int)$result['subscription_id'],
                !empty($result['already_subscribed']) ? 1 : 0,
                (int)$result['items_added'],
                (string)$result['format']
            );
            return 0;
        }

        echo sprintf(
            "Subscribed user #%d to %s (source #%d, %d new item(s)).\n",
            $userId,
            (string)$result['title'] !== '' ? (string)$result['title'] : (string)$result['feed_url'],
            (int)$result['source_id'],
            (int)$result['items_added']
        );
        return 0;
    }

    // -------------------------------------------------------------------------
    // 4. fetch <url> [--json]
    // -------------------------------------------------------------------------
    if ($sub === 'fetch') {
        $url = trim((string)($args[1] ?? ''));
        if ($url === '' || !FeedFetcher::isSafeHttpUrl($url)) {
            fwrite(STDERR, "Usage: walkabout reader fetch <http(s)://feed-url>\n");
            return 1;
        }

        try {
            $fetched = $fetcher->fetch($url, 25);
            echo Json::encodePretty(['ok' => true, 'feed' => $fetched]) . "\n";
            return 0;
        } catch (\Throwable $e) {
            fwrite(STDERR, "Fetch failed: {$e->getMessage()}\n");
            return 1;
        }
    }

    fwrite(STDERR, "Unknown subcommand: {$sub}\n\n");
    $printUsage(STDERR);
    return 1;
};
