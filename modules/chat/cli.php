<?php

declare(strict_types=1);

use App\Core\Config;

/**
 * Dynamic CLI handler invoked by `walkabout chat <status|setup-cooee|setup-cloudflare>`.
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
    $chatCfgFile = Config::configPath('chat.php');
    $turnCfgFile = Config::configPath('cloudflare_turn.php');

    if ($sub === 'setup-cooee') {
        $mode = PHP_OS_FAMILY === 'Windows' ? 'remote' : 'local';
        $url = '';
        for ($i = 1, $n = count($args); $i < $n; $i++) {
            if ($args[$i] === '--mode' && isset($args[$i + 1])) {
                $mode = strtolower(trim($args[++$i]));
            } elseif ($args[$i] === '--url' && isset($args[$i + 1])) {
                $url = trim($args[++$i]);
            }
        }

        if ($url === '') {
            echo "Chat Real-Time Signaling Setup (cooee)\n";
            echo "  1. Local Linux install: walkabout module provision chat --mode local\n";
            echo "  2. Configure endpoint:  walkabout chat setup-cooee --mode local --url ws://127.0.0.1:8085/ws\n";
            echo "     or remote relay:     walkabout chat setup-cooee --mode remote --url wss://chat.example.com/ws\n";
            echo "  Config target:          {$chatCfgFile}\n";
            return 0;
        }
        if (!in_array($mode, ['local', 'remote'], true)) {
            fwrite(STDERR, "Invalid --mode '{$mode}' (expected 'local' or 'remote')\n");
            return 1;
        }
        if (!str_starts_with($url, 'ws://') && !str_starts_with($url, 'wss://')) {
            fwrite(STDERR, "Invalid --url (must start with ws:// or wss://)\n");
            return 1;
        }

        $dir = dirname($chatCfgFile);
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }
        $export = "<?php\ndeclare(strict_types=1);\nreturn " . var_export([
            'mode' => $mode,
            'signaling_url' => $url,
            'updated_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ], true) . ";\n";
        file_put_contents($chatCfgFile, $export);
        @chmod($chatCfgFile, 0640);
        echo "Saved Chat signaling config (mode={$mode}, url={$url}) to {$chatCfgFile}\n";
        return 0;
    }

    if ($sub === 'setup-cloudflare') {
        $tokenId = '';
        $apiToken = '';
        $tokenStdin = false;

        for ($i = 1, $n = count($args); $i < $n; $i++) {
            if ($args[$i] === '--token-id' && isset($args[$i + 1])) {
                $tokenId = trim($args[++$i]);
            } elseif ($args[$i] === '--api-token' && isset($args[$i + 1])) {
                $apiToken = trim($args[++$i]);
            } elseif ($args[$i] === '--api-token-stdin') {
                $tokenStdin = true;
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
        echo "Saved Cloudflare TURN config to {$turnCfgFile}\n";
        return 0;
    }

    $cooeeBin = $findBin('cooee');
    $chatCfg = is_file($chatCfgFile) ? (require $chatCfgFile) : null;
    echo "Chat module status:\n";
    echo '  cooee binary:     ' . ($cooeeBin !== '' ? $cooeeBin : 'not installed (run `walkabout module provision chat`)') . "\n";
    echo '  Signaling config: ' . (is_array($chatCfg) ? ((string)($chatCfg['signaling_url'] ?? 'configured')) : 'not configured (run `walkabout chat setup-cooee`)') . "\n";
    echo '  Cloudflare TURN:  ' . (is_file($turnCfgFile) ? 'configured' : 'optional (run `walkabout chat setup-cloudflare`)') . "\n";
    return 0;
};
