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
        for ($i = 1; $i < count($args); $i++) {
            if ($args[$i] === '--domain' && isset($args[$i + 1])) {
                $zone = trim($args[++$i]);
            } elseif ($args[$i] === '--zone-id' && isset($args[$i + 1])) {
                $zoneId = trim($args[++$i]);
            } elseif ($args[$i] === '--token' && isset($args[$i + 1])) {
                $token = trim($args[++$i]);
            }
        }
        if ($zone === '' || $zoneId === '' || $token === '') {
            echo "Cloudflare Web Analytics Setup\n";
            echo "  1. Create a least-privilege Cloudflare API token with ONLY: Zone -> Analytics -> Read.\n";
            echo "  2. Run: walkabout web-analytics setup --domain example.com --zone-id <id> --token <token>\n";
            echo "  Config file target: {$cfgFile}\n";
            return 0;
        }
        $dir = dirname($cfgFile);
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }
        $export = "<?php\ndeclare(strict_types=1);\nreturn " . var_export([
            'api_token' => $token,
            'zones' => [$zone => $zoneId],
        ], true) . ";\n";
        file_put_contents($cfgFile, $export);
        @chmod($cfgFile, 0640);
        echo "Saved Cloudflare Analytics config for {$zone} to {$cfgFile}\n";
        return 0;
    }

    $configured = is_file($cfgFile) ? 'configured' : 'not configured (run `walkabout web-analytics setup`)';
    echo "Web Analytics module: {$configured}\n";
    return 0;
};
