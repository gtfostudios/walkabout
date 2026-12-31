<?php

declare(strict_types=1);

use App\Core\Config;

/**
 * Dynamic CLI handler invoked by `walkabout bunyip-dns <status|setup>`.
 * Supports both local Linux daemon and remote HTTP API mode (Linux & Windows).
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $sub = $args[0] ?? 'status';
    $cfgFile = Config::configPath('bunyip_dns.php');

    if ($sub === 'setup') {
        $mode = 'local';
        $url = '';
        $token = '';
        $tokenStdin = false;

        for ($i = 1, $n = count($args); $i < $n; $i++) {
            if ($args[$i] === '--mode' && isset($args[$i + 1])) {
                $mode = strtolower(trim($args[++$i]));
            } elseif ($args[$i] === '--url' && isset($args[$i + 1])) {
                $url = trim($args[++$i]);
            } elseif ($args[$i] === '--token' && isset($args[$i + 1])) {
                $token = trim($args[++$i]);
            } elseif ($args[$i] === '--token-stdin') {
                $tokenStdin = true;
            } elseif (!str_starts_with($args[$i], '--') && $url === '') {
                $url = trim($args[$i]);
            }
        }

        if ($tokenStdin) {
            $raw = stream_get_contents(STDIN);
            $token = is_string($raw) ? rtrim($raw, "\r\n") : '';
        }

        if (!in_array($mode, ['local', 'remote'], true)) {
            fwrite(STDERR, "Invalid --mode '{$mode}' (expected 'local' or 'remote')\n");
            return 1;
        }

        if ($url === '') {
            echo "Bunyip DNS Setup\n";
            echo "  Local mode (Linux):  walkabout bunyip-dns setup --mode local --url http://127.0.0.1:8080/api\n";
            echo "  Remote mode (Any OS): walkabout bunyip-dns setup --mode remote --url http://<dns-host>:8080/api [--token-stdin]\n";
            echo "  OS provisioning:     walkabout module provision bunyip-dns --mode local|remote\n";
            echo "  Config target:       {$cfgFile}\n";
            return 0;
        }

        if (!str_starts_with($url, 'http://') && !str_starts_with($url, 'https://')) {
            fwrite(STDERR, "Invalid --url (must start with http:// or https://)\n");
            return 1;
        }

        $dir = dirname($cfgFile);
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }

        $existing = is_file($cfgFile) ? (require $cfgFile) : [];
        if (!is_array($existing)) {
            $existing = [];
        }
        $data = [
            'mode' => $mode,
            'api_url' => rtrim($url, '/'),
            'api_token' => $token !== '' ? $token : (string)($existing['api_token'] ?? ''),
            'updated_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];

        $export = "<?php\ndeclare(strict_types=1);\nreturn " . var_export($data, true) . ";\n";
        file_put_contents($cfgFile, $export);
        @chmod($cfgFile, 0640);
        echo "Saved Bunyip DNS config (mode={$mode}, api_url={$data['api_url']}) to {$cfgFile}\n";
        return 0;
    }

    $cfg = is_file($cfgFile) ? (require $cfgFile) : null;
    echo "Bunyip DNS module status:\n";
    echo '  Host OS:     ' . strtolower(PHP_OS_FAMILY) . "\n";
    if (!is_array($cfg)) {
        echo "  Config:      not configured (run `walkabout bunyip-dns setup`)\n";
        return 0;
    }
    $mode = (string)($cfg['mode'] ?? 'local');
    $apiUrl = (string)($cfg['api_url'] ?? '');
    $hasTok = trim((string)($cfg['api_token'] ?? '')) !== '';
    echo "  Mode:        {$mode}\n";
    echo "  API URL:     {$apiUrl}\n";
    echo '  API Token:   ' . ($hasTok ? 'configured' : 'none') . "\n";

    if ($apiUrl !== '' && function_exists('curl_init')) {
        $ch = curl_init($apiUrl . '/health');
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => 2,
            CURLOPT_TIMEOUT => 3,
        ]);
        curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);
        echo '  Reachable:   ' . ($code > 0 ? "HTTP {$code}" : "unreachable ({$err})") . "\n";
    }
    return 0;
};
