<?php

declare(strict_types=1);

use App\Core\Json;
use WalkaboutExt\WebAnalytics\AnalyticsConfig;
use WalkaboutExt\WebAnalytics\CloudflareAnalyticsClient;

/**
 * Dynamic CLI handler invoked by `walkabout web-analytics <status|setup|test>`.
 *
 * Security invariants:
 * - API tokens are encrypted at rest in `App\Core\Setting` via `App\Core\Crypto`.
 * - Tokens are never printed in status, JSON, or AI output.
 * - Unknown subcommands fail closed with usage on STDERR and exit code 1.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $printUsage = static function ($stream): void {
        fwrite($stream, "Usage: walkabout web-analytics <subcommand> [options]\n\n");
        fwrite($stream, "Subcommands:\n");
        fwrite($stream, "  status [--json|--ai]             Show Cloudflare Web Analytics configuration status\n");
        fwrite($stream, "  setup [options]                  Configure Zone ID and encrypted API token\n");
        fwrite($stream, "  test [--json|--ai]               Verify Cloudflare GraphQL API connectivity\n\n");
        fwrite($stream, "Setup options:\n");
        fwrite($stream, "  --zones=<id:domain,...>          Comma-separated zone_id:domain entries (multi-zone)\n");
        fwrite($stream, "  --zone-id=<id>                   Single Cloudflare Zone ID (backward-compatible)\n");
        fwrite($stream, "  --zone-name=<label>              Optional domain or display label\n");
        fwrite($stream, "  --token=<token>                  Cloudflare API token (Zone -> Analytics -> Read)\n");
        fwrite($stream, "  --token-stdin                    Read API token from STDIN\n");
        fwrite($stream, "  --test                           Verify connectivity immediately after saving\n");
        fwrite($stream, "  --clear                          Clear saved configuration and cache\n");
    };

    $readPrompt = static function (string $label, bool $secret = false): string {
        fwrite(STDOUT, $label);
        if ($secret && PHP_OS_FAMILY !== 'Windows' && function_exists('shell_exec')) {
            @shell_exec('stty -echo');
            $line = fgets(STDIN);
            @shell_exec('stty echo');
            fwrite(STDOUT, "\n");
            return is_string($line) ? trim($line) : '';
        }
        $line = fgets(STDIN);
        return is_string($line) ? trim($line) : '';
    };

    $sub = isset($args[0]) ? strtolower(trim((string)$args[0])) : 'status';
    if (in_array($sub, ['-h', '--help', 'help'], true)) {
        $printUsage(STDOUT);
        return 0;
    }

    $config = new AnalyticsConfig();
    $client = new CloudflareAnalyticsClient($config);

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

        $state = $config->publicState();
        $payload = [
            'ok' => true,
            'module' => 'web-analytics',
            'configured' => $state['configured'],
            'source' => $state['source'],
            'zone_id' => $state['zone_id'],
            'zone_name' => $state['zone_name'],
            'zones' => $state['zones'],
            'has_token' => $state['has_token'],
            'token_mask' => $state['token_mask'],
            'supported_ranges' => CloudflareAnalyticsClient::ALLOWED_RANGES,
        ];

        if ($format === 'json') {
            echo Json::encodePretty($payload) . "\n";
            return 0;
        }

        if ($format === 'ai') {
            echo sprintf(
                "@web-analytics cmd=status configured=%d source=%s zone_id=%s zone_name=%s zones=%d has_token=%d mask=%s\n",
                $state['configured'] ? 1 : 0,
                $state['source'],
                $state['zone_id'] !== '' ? $state['zone_id'] : '-',
                $state['zone_name'] !== '' ? $state['zone_name'] : '-',
                count($state['zones']),
                $state['has_token'] ? 1 : 0,
                $state['token_mask'] !== '' ? $state['token_mask'] : '-'
            );
            return 0;
        }

        echo "Web Analytics module status:\n";
        echo '  Configured: ' . ($state['configured'] ? 'yes' : 'no') . "\n";
        echo '  Source:     ' . $state['source'] . "\n";
        echo '  Zone ID:    ' . ($state['zone_id'] !== '' ? $state['zone_id'] : 'not set') . "\n";
        echo '  Zone Name:  ' . ($state['zone_name'] !== '' ? $state['zone_name'] : 'not set') . "\n";
        echo '  Zones:      ' . count($state['zones']) . "\n";
        echo '  API Token:  ' . ($state['has_token'] ? 'stored (' . $state['token_mask'] . ')' : 'not set') . "\n";
        if (!$state['configured']) {
            echo "  Next step:  run `walkabout web-analytics setup`\n";
        }
        return 0;
    }

    // -------------------------------------------------------------------------
    // 2. setup (interactive or flags)
    // -------------------------------------------------------------------------
    if ($sub === 'setup') {
        $zonesInput = '';
        $zoneId = '';
        $zoneName = '';
        $token = '';
        $tokenStdin = false;
        $runTest = false;
        $clear = false;

        for ($i = 1, $n = count($args); $i < $n; $i++) {
            $arg = (string)$args[$i];
            if ($arg === '-h' || $arg === '--help') {
                $printUsage(STDOUT);
                return 0;
            }
            if (str_starts_with($arg, '--zones=')) {
                $zonesInput = trim(substr($arg, strlen('--zones=')));
            } elseif ($arg === '--zones' && isset($args[$i + 1])) {
                $zonesInput = trim((string)$args[++$i]);
            } elseif (str_starts_with($arg, '--zone-id=')) {
                $zoneId = trim(substr($arg, strlen('--zone-id=')));
            } elseif ($arg === '--zone-id' && isset($args[$i + 1])) {
                $zoneId = trim((string)$args[++$i]);
            } elseif (str_starts_with($arg, '--zone-name=')) {
                $zoneName = trim(substr($arg, strlen('--zone-name=')));
            } elseif ($arg === '--zone-name' && isset($args[$i + 1])) {
                $zoneName = trim((string)$args[++$i]);
            } elseif (str_starts_with($arg, '--domain=')) {
                $zoneName = trim(substr($arg, strlen('--domain=')));
            } elseif ($arg === '--domain' && isset($args[$i + 1])) {
                $zoneName = trim((string)$args[++$i]);
            } elseif (str_starts_with($arg, '--token=')) {
                $token = trim(substr($arg, strlen('--token=')));
            } elseif ($arg === '--token' && isset($args[$i + 1])) {
                $token = trim((string)$args[++$i]);
            } elseif ($arg === '--token-stdin') {
                $tokenStdin = true;
            } elseif ($arg === '--test') {
                $runTest = true;
            } elseif ($arg === '--clear') {
                $clear = true;
            } else {
                fwrite(STDERR, "Unknown flag for setup: {$arg}\n");
                return 1;
            }
        }

        if ($clear) {
            $config->clear(true);
            $client->invalidateCache();
            echo "Cleared Cloudflare Web Analytics configuration.\n";
            return 0;
        }

        if ($tokenStdin) {
            $raw = stream_get_contents(STDIN);
            $token = is_string($raw) ? rtrim($raw, "\r\n") : '';
        }

        $isTty = function_exists('stream_isatty') && @stream_isatty(STDIN);
        if ($zonesInput === '' && $zoneId === '' && $token === '' && !$tokenStdin && $isTty) {
            echo "Cloudflare Web Analytics Setup\n";
            echo "Create a read-only Cloudflare API token with ONLY: Zone -> Analytics -> Read.\n\n";
            $existing = $config->publicState();
            $defaultZoneId = $existing['zone_id'];
            $defaultZoneName = $existing['zone_name'];

            $zoneIdInput = $readPrompt(
                $defaultZoneId !== '' ? "Cloudflare Zone ID [{$defaultZoneId}]: " : 'Cloudflare Zone ID: '
            );
            $zoneId = $zoneIdInput !== '' ? $zoneIdInput : $defaultZoneId;

            $zoneNameInput = $readPrompt(
                $defaultZoneName !== '' ? "Zone Label [{$defaultZoneName}]: " : 'Zone Label (optional, e.g. example.com): '
            );
            $zoneName = $zoneNameInput !== '' ? $zoneNameInput : $defaultZoneName;

            $tokenPrompt = $existing['has_token']
                ? 'Cloudflare API Token (leave blank to keep stored token): '
                : 'Cloudflare API Token: ';
            $token = $readPrompt($tokenPrompt, true);
        }

        if ($zonesInput === '' && $zoneId === '') {
            fwrite(STDERR, "Cloudflare Web Analytics setup requires --zones or --zone-id and --token (or --token-stdin).\n");
            fwrite(STDERR, "Example: walkabout web-analytics setup --zones=<id1>:example.com,<id2>:docs.example.com --token=<token>\n");
            return 1;
        }

        try {
            $config->save($zoneId, $zoneName, $token !== '' ? $token : null, $zonesInput !== '' ? $zonesInput : null);
            $client->invalidateCache();
        } catch (\Throwable $e) {
            fwrite(STDERR, 'Setup failed: ' . $e->getMessage() . "\n");
            return 1;
        }

        $saved = $config->publicState();
        echo sprintf(
            "Saved encrypted Cloudflare Web Analytics configuration for %d zone(s) (primary: %s).\n",
            count($saved['zones']),
            $saved['zone_name'] !== '' ? $saved['zone_name'] : $saved['zone_id']
        );

        if ($runTest) {
            $probe = $client->testConnection();
            if ($probe['ok']) {
                echo $probe['message'] . "\n";
                return 0;
            }
            fwrite(STDERR, 'Connectivity test failed: ' . (string)($probe['error'] ?? 'Unknown error') . "\n");
            return 1;
        }

        return 0;
    }

    // -------------------------------------------------------------------------
    // 3. test [--json|--ai]
    // -------------------------------------------------------------------------
    if ($sub === 'test') {
        $format = 'human';
        for ($i = 1, $n = count($args); $i < $n; $i++) {
            if ($args[$i] === '--json') {
                $format = 'json';
            } elseif ($args[$i] === '--ai') {
                $format = 'ai';
            } else {
                fwrite(STDERR, "Unknown flag for test: {$args[$i]}\n");
                return 1;
            }
        }

        $probe = $client->testConnection();

        if ($format === 'json') {
            echo Json::encodePretty($probe) . "\n";
            return $probe['ok'] ? 0 : 1;
        }

        if ($format === 'ai') {
            echo sprintf(
                "@web-analytics cmd=test ok=%d zone_id=%s latency_ms=%d error=%s\n",
                $probe['ok'] ? 1 : 0,
                $probe['zone_id'] !== '' ? $probe['zone_id'] : '-',
                (int)$probe['latency_ms'],
                $probe['error'] !== null ? str_replace(["\r", "\n", "\t"], ' ', $probe['error']) : '-'
            );
            return $probe['ok'] ? 0 : 1;
        }

        if ($probe['ok']) {
            echo 'OK: ' . $probe['message'] . "\n";
            return 0;
        }
        fwrite(STDERR, 'FAIL: ' . (string)($probe['error'] ?? 'Cloudflare API test failed.') . "\n");
        return 1;
    }

    fwrite(STDERR, "Unknown subcommand: {$sub}\n\n");
    $printUsage(STDERR);
    return 1;
};
