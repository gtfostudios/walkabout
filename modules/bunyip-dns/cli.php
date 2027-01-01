<?php

declare(strict_types=1);

use App\Core\Config;
use App\Core\Json;
use WalkaboutExt\BunyipDns\BunyipApiClient;
use WalkaboutExt\BunyipDns\BunyipRepository;
use WalkaboutExt\BunyipDns\BunyipService;

/**
 * Dynamic CLI handler invoked by `walkabout bunyip-dns <status|setup|sync-vpn>`.
 *
 * Security invariants:
 * - Unknown subcommands fail closed with usage on STDERR and exit code 1.
 * - API passwords/tokens are encrypted at rest inside `bunyip_nodes.api_token_enc` via `App\Core\Crypto`.
 * - `config/bunyip_dns.php` stores only non-secret mode metadata.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $printUsage = static function ($stream): void {
        fwrite($stream, "Usage: walkabout bunyip-dns <subcommand> [options]\n\n");
        fwrite($stream, "Subcommands:\n");
        fwrite($stream, "  status [--json|--ai]             Show Bunyip DNS nodes, health, blocking, and mode\n");
        fwrite($stream, "  setup [options]                  Non-destructively configure local or remote HA nodes\n");
        fwrite($stream, "  sync-vpn [--force] [--json|--ai] Sync WireGuard VPN peer hostnames to Bunyip DNS\n");
    };

    $findBin = static function (string $name): string {
        $isWin = PHP_OS_FAMILY === 'Windows';
        $candidates = $isWin ? [$name . '.exe', $name] : [$name];
        $dirs = explode(PATH_SEPARATOR, (string)getenv('PATH'));
        if (!$isWin) {
            $dirs = array_merge(['/usr/local/bin', '/usr/bin', '/bin', '/usr/sbin', '/sbin'], $dirs);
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

    $sub = isset($args[0]) ? strtolower(trim((string)$args[0])) : 'status';
    if (in_array($sub, ['-h', '--help', 'help'], true)) {
        $printUsage(STDOUT);
        return 0;
    }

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

        $binPath = $findBin('bunyip-dns');
        $cfgFile = Config::configPath('bunyip_dns.php');
        $cfg = is_file($cfgFile) ? (require $cfgFile) : null;
        $cfgMode = is_array($cfg) && is_string($cfg['mode'] ?? null)
            ? strtolower(trim((string)$cfg['mode']))
            : '';
        $mode = in_array($cfgMode, ['local', 'remote'], true) ? $cfgMode : 'unconfigured';

        $nodes = [];
        $settings = BunyipRepository::DEFAULT_SETTINGS;
        $warnings = [];
        $dbNote = null;

        try {
            $svc = new BunyipService();
            $probed = $svc->probeNodes(true);
            $nodes = $probed['nodes'];
            $warnings = $probed['warnings'];
            $settings = $svc->getSettings();
            $effectiveMode = $svc->resolveEffectiveMode($nodes);
            $mode = $effectiveMode ?? 'unconfigured';
        } catch (\Throwable $e) {
            $dbNote = $e->getMessage();
        }

        $onlineCount = count(array_filter($nodes, static fn (array $n): bool => !empty($n['online'])));
        $enabledCount = count(array_filter($nodes, static fn (array $n): bool => !empty($n['is_enabled'])));

        $payload = [
            'ok' => true,
            'host_os' => strtolower(PHP_OS_FAMILY),
            'mode' => $mode,
            'bunyip_binary' => $binPath !== '' ? $binPath : null,
            'nodes_total' => count($nodes),
            'nodes_enabled' => $enabledCount,
            'nodes_online' => $onlineCount,
            'vpn_dns_sync_enabled' => ($settings['vpn_dns_sync_enabled'] ?? '0') === '1',
            'vpn_dns_domain' => (string)($settings['vpn_dns_domain'] ?? 'vpn.lan'),
            'nodes' => $nodes,
            'warnings' => $warnings,
            'note' => $dbNote,
        ];

        if ($format === 'json') {
            echo Json::encodePretty($payload) . "\n";
            return 0;
        }

        if ($format === 'ai') {
            echo sprintf(
                "@bunyip-dns cmd=status mode=%s host_os=%s bin=%s nodes=%d enabled=%d online=%d vpn_sync=%s vpn_domain=%s\n",
                $mode,
                $payload['host_os'],
                $binPath !== '' ? 'present' : 'absent',
                count($nodes),
                $enabledCount,
                $onlineCount,
                $payload['vpn_dns_sync_enabled'] ? '1' : '0',
                $payload['vpn_dns_domain']
            );
            foreach ($nodes as $n) {
                echo sprintf(
                    "node\tid=%d\tname=%s\trole=%s\tenabled=%d\tonline=%d\tversion=%s\tlatency_ms=%s\turl=%s\n",
                    (int)$n['id'],
                    (string)$n['name'],
                    (string)$n['role'],
                    !empty($n['is_enabled']) ? 1 : 0,
                    !empty($n['online']) ? 1 : 0,
                    (string)($n['version'] ?? '-'),
                    isset($n['latency_ms']) ? (string)$n['latency_ms'] : '-',
                    (string)$n['base_url']
                );
            }
            if ($dbNote !== null) {
                echo "note\t{$dbNote}\n";
            }
            return 0;
        }

        echo "Bunyip DNS module status:\n";
        echo '  Host OS:      ' . $payload['host_os'] . "\n";
        echo '  Mode:         ' . $mode . "\n";
        echo '  Binary:       ' . ($binPath !== '' ? $binPath : 'not installed locally') . "\n";
        echo sprintf("  Nodes:        %d configured (%d enabled, %d online)\n", count($nodes), $enabledCount, $onlineCount);
        echo sprintf("  VPN DNS Sync: %s (%s)\n", $payload['vpn_dns_sync_enabled'] ? 'enabled' : 'disabled', $payload['vpn_dns_domain']);
        foreach ($nodes as $n) {
            $state = empty($n['is_enabled'])
                ? 'disabled'
                : (!empty($n['online'])
                    ? sprintf('online (v%s, %dms)', (string)($n['version'] ?? '?'), (int)($n['latency_ms'] ?? 0))
                    : ('offline: ' . (string)($n['error'] ?? 'unreachable')));
            echo sprintf("  - [%s] %s (%s): %s\n", (string)$n['role'], (string)$n['name'], (string)$n['base_url'], $state);
        }
        if ($dbNote !== null) {
            echo "  Note:         {$dbNote}\n";
        }
        return 0;
    }

    // -------------------------------------------------------------------------
    // 2. setup [options]
    // -------------------------------------------------------------------------
    if ($sub === 'setup') {
        $mode = '';
        $name = '';
        $role = '';
        $url = '';
        $secondaryUrl = '';
        $secondaryName = 'Secondary DNS';
        $token = '';
        $tokenStdin = false;
        $verifyTls = true;
        $vpnSync = null;
        $vpnDomain = null;

        for ($i = 1, $n = count($args); $i < $n; $i++) {
            $arg = $args[$i];
            if ($arg === '--mode' && isset($args[$i + 1])) {
                $mode = strtolower(trim($args[++$i]));
            } elseif ($arg === '--name' && isset($args[$i + 1])) {
                $name = trim($args[++$i]);
            } elseif ($arg === '--role' && isset($args[$i + 1])) {
                $role = strtolower(trim($args[++$i]));
            } elseif ($arg === '--url' && isset($args[$i + 1])) {
                $url = trim($args[++$i]);
            } elseif ($arg === '--secondary-url' && isset($args[$i + 1])) {
                $secondaryUrl = trim($args[++$i]);
            } elseif ($arg === '--secondary-name' && isset($args[$i + 1])) {
                $secondaryName = trim($args[++$i]);
            } elseif ($arg === '--token' && isset($args[$i + 1])) {
                $token = trim($args[++$i]);
            } elseif ($arg === '--token-stdin') {
                $tokenStdin = true;
            } elseif ($arg === '--no-verify-tls') {
                $verifyTls = false;
            } elseif ($arg === '--vpn-sync' && isset($args[$i + 1])) {
                $vpnSync = strtolower(trim($args[++$i]));
            } elseif ($arg === '--vpn-domain' && isset($args[$i + 1])) {
                $vpnDomain = trim($args[++$i]);
            } elseif (!str_starts_with($arg, '--') && $url === '') {
                $url = trim($arg);
            } else {
                fwrite(STDERR, "Unknown or incomplete option for setup: {$arg}\n");
                return 1;
            }
        }

        if ($tokenStdin) {
            $raw = stream_get_contents(STDIN);
            $token = is_string($raw) ? rtrim($raw, "\r\n") : '';
        }

        if ($mode !== '' && !in_array($mode, ['local', 'remote'], true)) {
            fwrite(STDERR, "Invalid --mode '{$mode}' (expected 'local' or 'remote').\n");
            return 1;
        }

        if ($url === '' && $vpnSync === null && $vpnDomain === null) {
            echo "Bunyip DNS Setup\n";
            echo "  Local standalone: walkabout bunyip-dns setup --mode local --url http://127.0.0.1:8080\n";
            echo "  Remote single:    walkabout bunyip-dns setup --mode remote --name \"DNS Primary\" --url http://<dns-host>:8080 [--token-stdin]\n";
            echo "  Remote HA pair:   walkabout bunyip-dns setup --mode remote --url http://<primary>:8080 --secondary-url http://<secondary>:8080\n";
            echo "  VPN DNS sync:     walkabout bunyip-dns setup --vpn-sync on --vpn-domain vpn.lan\n";
            return 0;
        }

        try {
            $svc = new BunyipService();
            $repo = $svc->repository();

            if ($url !== '') {
                $normUrl = BunyipApiClient::normalizeBaseUrl($url);
                $existing = $repo->findNodeByBaseUrl($normUrl, false);
                $nodeRole = $role !== '' ? $role : ($secondaryUrl !== '' ? 'primary' : 'standalone');
                $nodeName = $name !== '' ? $name : ($nodeRole === 'primary' ? 'Primary DNS' : 'Bunyip DNS');

                $nodeData = [
                    'id' => $existing !== null ? (int)$existing['id'] : 0,
                    'name' => $nodeName,
                    'role' => $nodeRole,
                    'base_url' => $normUrl,
                    'verify_tls' => $verifyTls,
                    'is_enabled' => true,
                ];
                if ($token !== '') {
                    $nodeData['api_token'] = $token;
                }

                $saved = $svc->saveNode($nodeData);
                echo sprintf(
                    "Saved node #%d '%s' (%s) -> %s\n",
                    (int)$saved['id'],
                    (string)$saved['name'],
                    (string)$saved['role'],
                    (string)$saved['base_url']
                );
            }

            if ($secondaryUrl !== '') {
                $normSec = BunyipApiClient::normalizeBaseUrl($secondaryUrl);
                $existingSec = $repo->findNodeByBaseUrl($normSec, false);
                $secData = [
                    'id' => $existingSec !== null ? (int)$existingSec['id'] : 0,
                    'name' => $secondaryName !== '' ? $secondaryName : 'Secondary DNS',
                    'role' => 'secondary',
                    'base_url' => $normSec,
                    'verify_tls' => $verifyTls,
                    'is_enabled' => true,
                ];
                if ($token !== '') {
                    $secData['api_token'] = $token;
                }
                $savedSec = $svc->saveNode($secData);
                echo sprintf(
                    "Saved secondary node #%d '%s' -> %s\n",
                    (int)$savedSec['id'],
                    (string)$savedSec['name'],
                    (string)$savedSec['base_url']
                );
            }

            if ($mode !== '') {
                $svc->syncEffectiveMode($mode);
            }

            if ($vpnSync !== null || $vpnDomain !== null) {
                $current = $svc->getSettings();
                $syncOn = $vpnSync !== null
                    ? in_array($vpnSync, ['1', 'on', 'true', 'yes', 'enabled'], true)
                    : (($current['vpn_dns_sync_enabled'] ?? '0') === '1');
                $dom = $vpnDomain !== null ? $vpnDomain : (string)($current['vpn_dns_domain'] ?? 'vpn.lan');
                $savedSettings = $svc->saveSettings([
                    'vpn_dns_sync_enabled' => $syncOn,
                    'vpn_dns_domain' => $dom,
                ]);
                echo sprintf(
                    "Updated VPN DNS sync: enabled=%s domain=%s\n",
                    $savedSettings['vpn_dns_sync_enabled'],
                    $savedSettings['vpn_dns_domain']
                );
            }

            return 0;
        } catch (\Throwable $e) {
            fwrite(STDERR, "Setup failed: {$e->getMessage()}\n");
            return 1;
        }
    }

    // -------------------------------------------------------------------------
    // 3. sync-vpn [--force] [--json|--ai]
    // -------------------------------------------------------------------------
    if ($sub === 'sync-vpn') {
        $force = false;
        $format = 'human';
        for ($i = 1, $n = count($args); $i < $n; $i++) {
            if ($args[$i] === '--force') {
                $force = true;
            } elseif ($args[$i] === '--json') {
                $format = 'json';
            } elseif ($args[$i] === '--ai') {
                $format = 'ai';
            } else {
                fwrite(STDERR, "Unknown flag for sync-vpn: {$args[$i]}\n");
                return 1;
            }
        }

        try {
            $svc = new BunyipService();
            $res = $svc->syncVpnPeersToDns(null, $force);

            if ($format === 'json') {
                echo Json::encodePretty($res) . "\n";
                return !empty($res['ok']) ? 0 : 1;
            }

            if ($format === 'ai') {
                echo sprintf(
                    "@bunyip-dns cmd=sync-vpn ok=%d skipped=%d reason=%s synced=%d domain=%s succeeded=%d failed=%d\n",
                    !empty($res['ok']) ? 1 : 0,
                    !empty($res['skipped']) ? 1 : 0,
                    (string)($res['reason'] ?? 'none'),
                    (int)($res['synced_count'] ?? 0),
                    (string)($res['domain'] ?? 'vpn.lan'),
                    (int)($res['succeeded'] ?? 0),
                    (int)($res['failed'] ?? 0)
                );
                return !empty($res['ok']) ? 0 : 1;
            }

            if (!empty($res['skipped'])) {
                echo sprintf("VPN DNS sync skipped (%s).\n", (string)($res['reason'] ?? 'skipped'));
                return 0;
            }

            echo sprintf(
                "Synced %d VPN peer host(s) under .%s (%d succeeded, %d failed).\n",
                (int)($res['synced_count'] ?? 0),
                (string)($res['domain'] ?? 'vpn.lan'),
                (int)($res['succeeded'] ?? 0),
                (int)($res['failed'] ?? 0)
            );
            foreach ((array)($res['warnings'] ?? []) as $w) {
                fwrite(STDERR, "  Warning: {$w}\n");
            }
            return !empty($res['ok']) ? 0 : 1;
        } catch (\Throwable $e) {
            fwrite(STDERR, "VPN DNS sync failed: {$e->getMessage()}\n");
            return 1;
        }
    }

    fwrite(STDERR, "Unknown subcommand: {$sub}\n\n");
    $printUsage(STDERR);
    return 1;
};
