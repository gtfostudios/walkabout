<?php

declare(strict_types=1);

use App\Core\Config;
use App\Core\Database;
use App\Core\ExtensionLoader;
use App\Core\Json;
use App\Core\Setting;
use WalkaboutExt\Chat\ChatConfig;

/**
 * Dynamic CLI handler invoked by `walkabout chat <status|setup-cooee|setup-cloudflare>`.
 *
 * Security invariants:
 * - Unknown subcommands and flags fail closed with exit code 1.
 * - Binary/file checks respect PHP `open_basedir` via `ExtensionLoader::isPathAllowedByOpenBasedir()`.
 * - Cooee HTTP health probes release cURL handles via `unset($ch)` for PHP 8.5 compatibility.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $printUsage = static function ($stream): void {
        fwrite($stream, "Usage: walkabout chat <subcommand> [options]\n\n");
        fwrite($stream, "Subcommands:\n");
        fwrite($stream, "  status [--json|--ai]                          Check Cooee connectivity and TURN config\n");
        fwrite($stream, "  setup-cooee [--mode local|remote] [--url ...] Configure Cooee WebSocket signaling\n");
        fwrite($stream, "  setup-cloudflare [options]                    Configure Cloudflare TURN relay\n");
    };

    $sub = isset($args[0]) ? strtolower(trim((string)$args[0])) : 'status';
    if (in_array($sub, ['-h', '--help', 'help'], true)) {
        $printUsage(STDOUT);
        return 0;
    }

    $chatCfgFile = Config::configPath('chat.php');
    $turnCfgFile = Config::configPath('cloudflare_turn.php');
    $configHelper = new ChatConfig();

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

        $cooeeBin = ChatConfig::findCooeeBinary();
        $status = $configHelper->cooeeStatus(false);
        $probe = $status['configured']
            ? $configHelper->probeCooee($status['ws_url'])
            : [
                'online' => false,
                'health_url' => '',
                'status_code' => 0,
                'latency_ms' => null,
                'version' => null,
                'error' => null,
            ];

        $payload = [
            'ok' => true,
            'host_os' => strtolower(PHP_OS_FAMILY),
            'cooee_binary' => $cooeeBin !== '' ? $cooeeBin : null,
            'configured' => $status['configured'],
            'online' => $probe['online'],
            'ws_url' => $status['ws_url'],
            'health_url' => $probe['health_url'],
            'cooee_version' => $probe['version'],
            'latency_ms' => $probe['latency_ms'],
            'probe_error' => $probe['error'],
            'turn_configured' => $status['turn_configured'],
            'turn_url' => $status['turn_url'],
        ];

        if ($format === 'json') {
            echo Json::encodePretty($payload) . "\n";
            return 0;
        }

        if ($format === 'ai') {
            echo sprintf(
                "@chat cmd=status host_os=%s bin=%s configured=%d online=%d turn=%d latency_ms=%s version=%s ws_url=%s\n",
                $payload['host_os'],
                $cooeeBin !== '' ? 'present' : 'absent',
                $payload['configured'] ? 1 : 0,
                $payload['online'] ? 1 : 0,
                $payload['turn_configured'] ? 1 : 0,
                $payload['latency_ms'] !== null ? (string)$payload['latency_ms'] : '-',
                $payload['cooee_version'] ?? '-',
                $payload['ws_url'] !== '' ? $payload['ws_url'] : '-'
            );
            if ($payload['probe_error'] !== null && $payload['probe_error'] !== '') {
                echo "error\t{$payload['probe_error']}\n";
            }
            return 0;
        }

        echo "Chat module status:\n";
        echo '  cooee binary:     ' . ($cooeeBin !== '' ? $cooeeBin : 'not installed locally (optional if remote)') . "\n";
        echo '  Signaling URL:    ' . ($payload['ws_url'] !== '' ? $payload['ws_url'] : 'not configured (run `walkabout chat setup-cooee`)') . "\n";
        if ($payload['configured']) {
            $state = $payload['online']
                ? ('online' . ($payload['latency_ms'] !== null ? ' (' . $payload['latency_ms'] . ' ms)' : ''))
                : ('offline' . ($payload['probe_error'] !== null ? ' (' . $payload['probe_error'] . ')' : ''));
            echo '  Cooee health:     ' . $state . "\n";
        }
        echo '  TURN relay:       ' . ($payload['turn_configured'] ? ($payload['turn_url'] !== '' ? $payload['turn_url'] : 'configured') : 'optional') . "\n";
        return 0;
    }

    // -------------------------------------------------------------------------
    // 2. setup-cooee [--mode local|remote] [--url ws://...]
    // -------------------------------------------------------------------------
    if ($sub === 'setup-cooee') {
        $mode = PHP_OS_FAMILY === 'Windows' ? 'remote' : 'local';
        $url = '';
        for ($i = 1, $n = count($args); $i < $n; $i++) {
            $arg = (string)$args[$i];
            if ($arg === '--mode' && isset($args[$i + 1])) {
                $mode = strtolower(trim((string)$args[++$i]));
            } elseif (str_starts_with($arg, '--mode=')) {
                $mode = strtolower(trim(substr($arg, 7)));
            } elseif ($arg === '--url' && isset($args[$i + 1])) {
                $url = trim((string)$args[++$i]);
            } elseif (str_starts_with($arg, '--url=')) {
                $url = trim(substr($arg, 6));
            } else {
                fwrite(STDERR, "Unknown flag for setup-cooee: {$arg}\n");
                return 1;
            }
        }

        if ($url === '' && function_exists('posix_isatty') && @posix_isatty(STDIN)) {
            $defaultUrl = 'ws://127.0.0.1:8085/ws';
            echo "Cooee WebSocket signaling URL [{$defaultUrl}]: ";
            $line = fgets(STDIN);
            $entered = is_string($line) ? trim($line) : '';
            $url = $entered !== '' ? $entered : $defaultUrl;
        }

        if ($url === '') {
            echo "Chat Real-Time Signaling Setup (cooee)\n";
            echo "  1. Local Linux install: walkabout module provision chat --mode local\n";
            echo "  2. Configure endpoint:  walkabout chat setup-cooee --mode=local --url=ws://127.0.0.1:8085/ws\n";
            echo "     or remote relay:     walkabout chat setup-cooee --mode=remote --url=wss://chat.example.com/ws\n";
            echo "  Config target:          {$chatCfgFile}\n";
            return 0;
        }

        if (!in_array($mode, ['local', 'remote'], true)) {
            fwrite(STDERR, "Invalid --mode '{$mode}' (expected 'local' or 'remote')\n");
            return 1;
        }

        try {
            $normUrl = ChatConfig::normalizeCooeeUrl($url);
        } catch (\InvalidArgumentException $e) {
            fwrite(STDERR, $e->getMessage() . "\n");
            return 1;
        }

        if (ExtensionLoader::isPathAllowedByOpenBasedir($chatCfgFile)) {
            $dir = dirname($chatCfgFile);
            if (!is_dir($dir)) {
                mkdir($dir, 0750, true);
            }
            $export = "<?php\ndeclare(strict_types=1);\nreturn " . var_export([
                'mode' => $mode,
                'signaling_url' => $normUrl,
                'updated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            ], true) . ";\n";
            file_put_contents($chatCfgFile, $export);
            @chmod($chatCfgFile, 0640);
        }

        if (Database::isConnected()) {
            try {
                Setting::set(ChatConfig::SETTING_COOEE_URL, $normUrl);
            } catch (\Throwable) {
                // Config file is already saved; DB setting sync is best-effort.
            }
        }

        echo "Saved Chat signaling config (mode={$mode}, url={$normUrl}) to {$chatCfgFile}\n";
        return 0;
    }

    // -------------------------------------------------------------------------
    // 3. setup-cloudflare [--token-id <id>] [--api-token <tok>|--api-token-stdin]
    // -------------------------------------------------------------------------
    if ($sub === 'setup-cloudflare') {
        $tokenId = '';
        $apiToken = '';
        $tokenStdin = false;

        for ($i = 1, $n = count($args); $i < $n; $i++) {
            $arg = (string)$args[$i];
            if ($arg === '--token-id' && isset($args[$i + 1])) {
                $tokenId = trim((string)$args[++$i]);
            } elseif (str_starts_with($arg, '--token-id=')) {
                $tokenId = trim(substr($arg, 11));
            } elseif ($arg === '--api-token' && isset($args[$i + 1])) {
                $apiToken = trim((string)$args[++$i]);
            } elseif (str_starts_with($arg, '--api-token=')) {
                $apiToken = trim(substr($arg, 12));
            } elseif ($arg === '--api-token-stdin') {
                $tokenStdin = true;
            } else {
                fwrite(STDERR, "Unknown flag for setup-cloudflare: {$arg}\n");
                return 1;
            }
        }
        if ($tokenStdin) {
            $raw = stream_get_contents(STDIN);
            $apiToken = is_string($raw) ? rtrim($raw, "\r\n") : '';
        }

        if ($tokenId === '' || $apiToken === '') {
            echo "Chat WebRTC Voice/Video - Cloudflare TURN Setup\n";
            echo "  1. Create a TURN Token ID and API Token in Cloudflare Dashboard -> Calls -> TURN.\n";
            echo "  2. Run: walkabout chat setup-cloudflare --token-id <id> --api-token-stdin\n";
            echo "  Config target: {$turnCfgFile}\n";
            return 0;
        }

        if (ExtensionLoader::isPathAllowedByOpenBasedir($turnCfgFile)) {
            $dir = dirname($turnCfgFile);
            if (!is_dir($dir)) {
                mkdir($dir, 0750, true);
            }
            $export = "<?php\ndeclare(strict_types=1);\nreturn " . var_export([
                'turn_token_id' => $tokenId,
                'turn_api_token' => $apiToken,
                'updated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            ], true) . ";\n";
            file_put_contents($turnCfgFile, $export);
            @chmod($turnCfgFile, 0640);
        }
        echo "Saved Cloudflare TURN config to {$turnCfgFile}\n";
        return 0;
    }

    fwrite(STDERR, "Unknown chat subcommand: {$sub}\n");
    $printUsage(STDERR);
    return 1;
};
