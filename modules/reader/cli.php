<?php

declare(strict_types=1);

use App\Core\Database;

/**
 * Dynamic CLI handler invoked by `walkabout reader <status|fetch <url>|poll>`.
 * Delegates feed fetching and parsing to the standalone `tucker` Rust CLI.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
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

    $sub = $args[0] ?? 'status';
    $tuckerBin = $findBin('tucker');

    if ($sub === 'fetch') {
        $url = trim((string)($args[1] ?? ''));
        if ($url === '' || (!str_starts_with($url, 'http://') && !str_starts_with($url, 'https://'))) {
            fwrite(STDERR, "Usage: walkabout reader fetch <http(s)://feed-url>\n");
            return 1;
        }
        if ($tuckerBin === '') {
            fwrite(STDERR, "Missing prerequisite: run `walkabout module provision reader` or install tucker from https://github.com/gtfostudios/tucker\n");
            return 1;
        }
        $proc = proc_open(
            [$tuckerBin, 'fetch', $url, '--format', 'json'],
            [0 => STDIN, 1 => STDOUT, 2 => STDERR],
            $pipes
        );
        return is_resource($proc) ? proc_close($proc) : 1;
    }

    if ($sub === 'poll') {
        $task = require __DIR__ . '/tasks/poll_feeds.php';
        $res = is_callable($task) ? $task(['now' => time()]) : ['error' => 'task handler missing'];
        echo json_encode(['ok' => true, 'poll' => $res], JSON_PRETTY_PRINT) . "\n";
        return 0;
    }

    $sources = 0;
    $items = 0;
    if (Database::isConnected()) {
        try {
            $pdo = Database::getInstance();
            $sources = (int)$pdo->query('SELECT COUNT(*) FROM reader_sources')->fetchColumn();
            $items = (int)$pdo->query('SELECT COUNT(*) FROM reader_items')->fetchColumn();
        } catch (\Throwable) {
            // Table may not exist yet prior to migrate
        }
    }

    echo "Reader module status:\n";
    echo '  tucker CLI:  ' . ($tuckerBin !== '' ? $tuckerBin : 'not installed (run `walkabout module provision reader`)') . "\n";
    echo "  Sources:     {$sources}\n";
    echo "  Items:       {$items}\n";
    echo "  Scheduler:   reader:poll-feeds (every 900s)\n";
    return 0;
};
