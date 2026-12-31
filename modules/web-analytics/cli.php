<?php

declare(strict_types=1);

use App\Core\Config;

/**
 * Dynamic CLI handler invoked by `walkabout web-analytics <status|setup>`.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $sub = $args[0] ?? 'status';
    $cfgFile = Config::configPath('cloudflare_analytics.php');

    if ($sub === 'setup') {
        $zone = '';
        $zoneId = '';
        $token = '';
        $tokenStdin = false;

        for ($i = 1, $n = count($args); $i < $n; $i++) {
            if ($args[$i] === '--domain' && isset($args[$i + 1])) {
                $zone = trim($args[++$i]);
            } elseif ($args[$i] === '--zone-id' && isset($args[$i + 1])) {
                $zoneId = trim($args[++$i]);
            } elseif ($args[$i] === '--token' && isset($args[$i + 1])) {
                $token = trim($args[++$i]);
            } elseif ($args[$i] === '--token-stdin') {
                $tokenStdin = true;
            }
        }
        if ($tokenStdin) {
            $raw = stream_get_contents(STDIN);
            $token = is_string($raw) ? rtrim($raw, "\r\n") : '';
        }

        if ($zone === '' || $zoneId === '' || $token === '') {
            echo "Cloudflare Web Analytics Setup\n";
            echo "  1. Create a least-privilege Cloudflare API token with ONLY: Zone -> Analytics -> Read.\n";
            echo "  2. Run: walkabout web-analytics setup --domain example.com --zone-id <id> --token-stdin\n";
            echo "  Config file target: {$cfgFile}\n";
            return 0;
        }
        $dir = dirname($cfgFile);
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }

        $existing = is_file($cfgFile) ? (require $cfgFile) : [];
        $zones = is_array($existing['zones'] ?? null) ? $existing['zones'] : [];
        $zones[$zone] = $zoneId;

        $export = "<?php\ndeclare(strict_types=1);\nreturn " . var_export([
            'api_token' => $token,
            'zones' => $zones,
            'updated_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ], true) . ";\n";
        file_put_contents($cfgFile, $export);
        @chmod($cfgFile, 0640);
        echo "Saved Cloudflare Analytics config for {$zone} to {$cfgFile}\n";
        return 0;
    }

    $cfg = is_file($cfgFile) ? (require $cfgFile) : null;
    if (!is_array($cfg)) {
        echo "Web Analytics module: not configured (run `walkabout web-analytics setup`)\n";
        return 0;
    }
    $zones = is_array($cfg['zones'] ?? null) ? array_keys($cfg['zones']) : [];
    echo "Web Analytics module: configured\n";
    echo '  Zones: ' . (empty($zones) ? 'none' : implode(', ', $zones)) . "\n";
    return 0;
};
