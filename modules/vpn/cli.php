<?php

declare(strict_types=1);

use App\Core\Config;
use App\Core\Json;
use WalkaboutExt\Vpn\VpnRepository;
use WalkaboutExt\Vpn\VpnService;
use WalkaboutExt\Vpn\WireGuardKeygen;

/**
 * Dynamic CLI handler invoked by `walkabout vpn <status|setup|adopt|import-legacy>`.
 *
 * Security invariants:
 * - Unknown subcommands fail closed with usage on STDERR and exit code 1.
 * - `config/vpn.php` stores only non-secret mode metadata via atomic temp-file + rename.
 * - Gateway bearer tokens are encrypted at rest inside DB `vpn_gateways.token_encrypted`.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $printUsage = static function ($stream): void {
        fwrite($stream, "Usage: walkabout vpn <subcommand> [options]\n\n");
        fwrite($stream, "Subcommands:\n");
        fwrite($stream, "  status [--json|--ai]                          Show VPN gateways, daemon health, and peer counts\n");
        fwrite($stream, "  setup [options]                               Configure module mode and upsert a gateway\n");
        fwrite($stream, "  adopt [--gateway <slug>] [--dry-run] [--json] Non-destructively adopt live WireGuard peers\n");
        fwrite($stream, "  import-legacy --source-db <path> [--dry-run]  Import peers/settings from legacy SQLite or DinkyDB\n");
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

    /**
     * Write `config/vpn.php` atomically with non-secret mode metadata only.
     *
     * @param array<string, mixed> $data
     */
    $writeConfigAtomic = static function (string $cfgFile, array $data): void {
        $dir = dirname($cfgFile);
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }
        $export = "<?php\ndeclare(strict_types=1);\nreturn " . var_export($data, true) . ";\n";
        $tmpFile = $dir . DIRECTORY_SEPARATOR . '.vpn.php.tmp.' . bin2hex(random_bytes(6));
        if (file_put_contents($tmpFile, $export, LOCK_EX) === false) {
            throw new RuntimeException("Failed to write temporary config file: {$tmpFile}");
        }
        @chmod($tmpFile, 0640);
        if (!rename($tmpFile, $cfgFile)) {
            @unlink($tmpFile);
            throw new RuntimeException("Failed to atomically replace config file: {$cfgFile}");
        }
    };

    $sub = isset($args[0]) ? strtolower(trim((string)$args[0])) : 'status';
    $cfgFile = Config::configPath('vpn.php');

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

        $wg = $findBin('wg');
        $cfg = is_file($cfgFile) ? (require $cfgFile) : null;
        $mode = is_array($cfg) ? (string)($cfg['mode'] ?? 'local') : 'unconfigured';

        $gateways = [];
        $peerTotal = 0;
        $peerPaused = 0;
        $peerOnline = 0;
        $dbNote = null;

        try {
            $svc = new VpnService();
            $gateways = $svc->getGatewaysWithStatus(false);
            $peers = $svc->repository()->listAllPeers();
            $enriched = $svc->enrichPeersWithTelemetry($peers);
            $peerTotal = count($enriched);
            foreach ($enriched as $p) {
                if (!empty($p['is_paused'])) {
                    $peerPaused++;
                }
                if (!empty($p['online'])) {
                    $peerOnline++;
                }
            }
        } catch (\Throwable $e) {
            $dbNote = $e->getMessage();
        }

        $payload = [
            'ok' => true,
            'host_os' => strtolower(PHP_OS_FAMILY),
            'mode' => $mode,
            'wg_binary' => $wg !== '' ? $wg : null,
            'gateways_total' => count($gateways),
            'gateways_online' => count(array_filter($gateways, static fn (array $g): bool => !empty($g['online']))),
            'peers_total' => $peerTotal,
            'peers_online' => $peerOnline,
            'peers_paused' => $peerPaused,
            'gateways' => $gateways,
            'warning' => $dbNote,
        ];

        if ($format === 'json') {
            echo Json::encodePretty($payload) . "\n";
            return 0;
        }

        if ($format === 'ai') {
            echo sprintf(
                "vpn status os=%s mode=%s gateways=%d online_gateways=%d peers=%d online_peers=%d paused_peers=%d\n",
                $payload['host_os'],
                $payload['mode'],
                $payload['gateways_total'],
                $payload['gateways_online'],
                $payload['peers_total'],
                $payload['peers_online'],
                $payload['peers_paused']
            );
            if ($gateways !== []) {
                echo "slug\trole\tmode\tonline\tendpoint\tsubnet\tpeers\tlatency_ms\n";
                foreach ($gateways as $gw) {
                    echo sprintf(
                        "%s\t%s\t%s\t%s\t%s:%d\t%s\t%d\t%s\n",
                        (string)$gw['slug'],
                        (string)$gw['role'],
                        (string)$gw['mode'],
                        !empty($gw['online']) ? 'up' : 'down',
                        (string)($gw['endpoint_host'] ?: '-'),
                        (int)$gw['listen_port'],
                        (string)$gw['subnet_cidr'],
                        (int)($gw['peer_count'] ?? 0),
                        $gw['latency_ms'] !== null ? (string)$gw['latency_ms'] : '-'
                    );
                }
            }
            if ($dbNote !== null) {
                echo "warning=" . $dbNote . "\n";
            }
            return 0;
        }

        echo "VPN module status:\n";
        echo '  Host OS:     ' . $payload['host_os'] . "\n";
        echo '  Mode:        ' . $payload['mode'] . "\n";
        echo '  wg binary:   ' . ($wg !== '' ? $wg : 'not installed') . "\n";
        echo sprintf("  Gateways:    %d configured (%d online)\n", $payload['gateways_total'], $payload['gateways_online']);
        echo sprintf("  Peers:       %d total (%d online, %d paused)\n", $peerTotal, $peerOnline, $peerPaused);
        foreach ($gateways as $gw) {
            $state = !empty($gw['online']) ? 'ONLINE' : 'OFFLINE';
            echo sprintf(
                "    - [%s] %s (%s/%s) %s:%d subnet=%s\n",
                $state,
                (string)$gw['slug'],
                (string)$gw['role'],
                (string)$gw['mode'],
                (string)($gw['endpoint_host'] ?: 'unset'),
                (int)$gw['listen_port'],
                (string)$gw['subnet_cidr']
            );
        }
        if ($dbNote !== null) {
            echo "  Note:        {$dbNote}\n";
        }
        return 0;
    }

    // -------------------------------------------------------------------------
    // 2. setup [...]
    // -------------------------------------------------------------------------
    if ($sub === 'setup') {
        $mode = PHP_OS_FAMILY === 'Windows' ? 'remote' : 'local';
        $slug = 'primary';
        $name = '';
        $role = 'primary';
        $daemonUrl = '';
        $token = '';
        $certFingerprint = '';
        $endpointRaw = '';
        $listenPort = 51820;
        $portExplicit = false;
        $iface = 'wg0';
        $subnet = '10.66.66.0/24';
        $dns = '';
        $splitCidrs = '';
        $hasFlags = false;

        $requireNext = static function (array $argv, int &$idx, string $flag): string {
            if (!isset($argv[$idx + 1])) {
                throw new InvalidArgumentException("Missing value for {$flag}");
            }
            return trim((string)$argv[++$idx]);
        };

        try {
            for ($i = 1, $n = count($args); $i < $n; $i++) {
                $flag = (string)$args[$i];
                $hasFlags = true;
                switch ($flag) {
                    case '--mode':
                        $mode = strtolower($requireNext($args, $i, $flag));
                        break;
                    case '--slug':
                        $slug = strtolower($requireNext($args, $i, $flag));
                        break;
                    case '--name':
                        $name = $requireNext($args, $i, $flag);
                        break;
                    case '--role':
                        $role = strtolower($requireNext($args, $i, $flag));
                        break;
                    case '--daemon-url':
                        $daemonUrl = $requireNext($args, $i, $flag);
                        break;
                    case '--token':
                        $token = $requireNext($args, $i, $flag);
                        break;
                    case '--cert-fingerprint':
                        $certFingerprint = $requireNext($args, $i, $flag);
                        break;
                    case '--endpoint':
                        $endpointRaw = $requireNext($args, $i, $flag);
                        break;
                    case '--port':
                        $rawPort = $requireNext($args, $i, $flag);
                        if (!ctype_digit($rawPort) || (int)$rawPort < 1 || (int)$rawPort > 65535) {
                            throw new InvalidArgumentException("Invalid --port '{$rawPort}' (expected integer 1..65535).");
                        }
                        $listenPort = (int)$rawPort;
                        $portExplicit = true;
                        break;
                    case '--interface':
                        $iface = $requireNext($args, $i, $flag);
                        break;
                    case '--subnet':
                        $subnet = $requireNext($args, $i, $flag);
                        break;
                    case '--dns':
                        $dns = $requireNext($args, $i, $flag);
                        break;
                    case '--split-cidrs':
                        $splitCidrs = $requireNext($args, $i, $flag);
                        break;
                    default:
                        throw new InvalidArgumentException("Unknown option for setup: {$flag}");
                }
            }
        } catch (InvalidArgumentException $e) {
            fwrite(STDERR, $e->getMessage() . "\n");
            return 1;
        }

        if (!$hasFlags) {
            echo "Walkabout VPN Setup\n";
            echo "  Local Linux gateway:\n";
            echo "    walkabout vpn setup --mode local --slug primary --name \"Primary Gateway\" \\\n";
            echo "      --daemon-url unix:///run/walkabout-vpn/control.sock --endpoint vpn.example.com --port 51820 \\\n";
            echo "      --subnet 10.66.66.0/24 --dns 10.66.66.1 --split-cidrs 192.168.0.0/16\n";
            echo "  Remote HTTPS gateway:\n";
            echo "    walkabout vpn setup --mode remote --slug secondary --role secondary --name \"Secondary Gateway\" \\\n";
            echo "      --daemon-url https://gw2.example.com:8443 --token <bearer> --endpoint gw2.example.com --port 51820 \\\n";
            echo "      --subnet 10.66.67.0/24\n";
            return 0;
        }

        if (!in_array($mode, ['local', 'remote'], true)) {
            fwrite(STDERR, "Invalid --mode '{$mode}' (expected 'local' or 'remote').\n");
            return 1;
        }
        if ($mode === 'local' && PHP_OS_FAMILY === 'Windows') {
            fwrite(STDERR, "Local Linux Unix-socket gateway setup requires Linux or a Windows named pipe.\n");
        }
        if (!in_array($role, ['primary', 'secondary'], true)) {
            fwrite(STDERR, "Invalid --role '{$role}' (expected 'primary' or 'secondary').\n");
            return 1;
        }
        if (preg_match('/^[a-z0-9][a-z0-9_-]{0,63}$/', $slug) !== 1) {
            fwrite(STDERR, "Invalid --slug '{$slug}' (expected ^[a-z0-9][a-z0-9_-]{0,63}$).\n");
            return 1;
        }

        // Parse optional host:port in --endpoint cleanly.
        $endpointHost = $endpointRaw;
        if ($endpointRaw !== '' && str_contains($endpointRaw, ':') && !str_contains($endpointRaw, '://')) {
            $lastColon = strrpos($endpointRaw, ':');
            if ($lastColon !== false) {
                $maybePort = substr($endpointRaw, $lastColon + 1);
                if (ctype_digit($maybePort) && (int)$maybePort >= 1 && (int)$maybePort <= 65535) {
                    $endpointHost = substr($endpointRaw, 0, $lastColon);
                    if (!$portExplicit) {
                        $listenPort = (int)$maybePort;
                    }
                } else {
                    fwrite(STDERR, "Invalid port in --endpoint '{$endpointRaw}' (expected 1..65535).\n");
                    return 1;
                }
            }
        }

        if ($daemonUrl === '' && $mode === 'local') {
            $daemonUrl = PHP_OS_FAMILY === 'Windows'
                ? '\\\\.\\pipe\\walkabout-vpn'
                : 'unix:///run/walkabout-vpn/control.sock';
        }

        try {
            VpnService::validateTransportTarget($mode, $daemonUrl);
            if (!WireGuardKeygen::isValidInterfaceName($iface)) {
                throw new InvalidArgumentException("Invalid WireGuard interface name: {$iface}");
            }
            if (!WireGuardKeygen::isValidCidr($subnet)) {
                throw new InvalidArgumentException("Invalid --subnet CIDR: {$subnet}");
            }
            if ($endpointHost !== '') {
                VpnService::validateEndpointHost($endpointHost);
            }

            // 1. Atomically write non-secret mode metadata to `config/vpn.php`.
            $writeConfigAtomic($cfgFile, [
                'mode' => $mode,
                'updated_at' => gmdate('Y-m-d\TH:i:s\Z'),
            ]);

            // 2. Upsert gateway row in DB (encrypting bearer token inside vpn_gateways.token_encrypted).
            $svc = new VpnService();
            $gw = $svc->saveGateway([
                'slug' => $slug,
                'name' => $name !== '' ? $name : ucfirst($slug),
                'role' => $role,
                'mode' => $mode,
                'transport_target' => $daemonUrl,
                'bearer_token' => $token,
                'cert_fingerprint' => $certFingerprint,
                'interface_name' => $iface,
                'endpoint_host' => $endpointHost,
                'listen_port' => $listenPort,
                'subnet_cidr' => $subnet,
                'dns_servers' => $dns,
                'split_allowed_ips' => $splitCidrs !== '' ? $splitCidrs : '192.168.0.0/16',
                'is_enabled' => 1,
            ]);

            $settingsUpdate = [];
            if ($dns !== '') {
                $settingsUpdate['default_dns'] = $dns;
            }
            if ($splitCidrs !== '') {
                $settingsUpdate['default_split_cidrs'] = $splitCidrs;
            }
            if ($settingsUpdate !== []) {
                $svc->repository()->saveSettings($settingsUpdate);
            }

            echo sprintf(
                "Configured VPN gateway '%s' (role=%s, mode=%s, subnet=%s, endpoint=%s:%d)\n",
                (string)$gw['slug'],
                (string)$gw['role'],
                (string)$gw['mode'],
                (string)$gw['subnet_cidr'],
                (string)($gw['endpoint_host'] ?: 'unset'),
                (int)$gw['listen_port']
            );
            return 0;
        } catch (\Throwable $e) {
            fwrite(STDERR, 'Setup failed: ' . $e->getMessage() . "\n");
            return 1;
        }
    }

    // -------------------------------------------------------------------------
    // 3. adopt [--gateway <slug>] [--dry-run] [--json]
    // -------------------------------------------------------------------------
    if ($sub === 'adopt') {
        $gwSlug = '';
        $dryRun = false;
        $asJson = false;

        for ($i = 1, $n = count($args); $i < $n; $i++) {
            if ($args[$i] === '--gateway' && isset($args[$i + 1])) {
                $gwSlug = strtolower(trim((string)$args[++$i]));
            } elseif ($args[$i] === '--dry-run') {
                $dryRun = true;
            } elseif ($args[$i] === '--json') {
                $asJson = true;
            } else {
                fwrite(STDERR, "Unknown option for adopt: {$args[$i]}\n");
                return 1;
            }
        }

        try {
            $svc = new VpnService();
            $gw = $gwSlug !== ''
                ? $svc->repository()->findGatewayBySlug($gwSlug)
                : $svc->repository()->getPrimaryGateway();
            if ($gw === null) {
                fwrite(STDERR, "No matching VPN gateway found. Run `walkabout vpn setup` first.\n");
                return 1;
            }

            $res = $svc->adoptGateway((int)$gw['id'], $dryRun);
            if ($asJson) {
                echo Json::encodePretty($res) . "\n";
                return 0;
            }

            $prefix = $dryRun ? '[DRY RUN] ' : '';
            echo sprintf(
                "%sAdopted gateway '%s': imported=%d existing=%d\n",
                $prefix,
                (string)$gw['slug'],
                (int)$res['imported_count'],
                (int)$res['existing_count']
            );
            foreach ($res['peers_preview'] as $item) {
                echo sprintf(
                    "  - %s (%s) %s\n",
                    (string)($item['peer_name'] ?? $item['public_key']),
                    (string)($item['assigned_ip'] ?? '-'),
                    (string)($item['status'] ?? '')
                );
            }
            return 0;
        } catch (\Throwable $e) {
            fwrite(STDERR, 'Adopt failed: ' . $e->getMessage() . "\n");
            return 1;
        }
    }

    // -------------------------------------------------------------------------
    // 4. import-legacy --source-db <path> [--dry-run] [--json]
    // -------------------------------------------------------------------------
    if ($sub === 'import-legacy') {
        $sourceDb = '';
        $dryRun = false;
        $asJson = false;

        for ($i = 1, $n = count($args); $i < $n; $i++) {
            if ($args[$i] === '--source-db' && isset($args[$i + 1])) {
                $sourceDb = trim((string)$args[++$i]);
            } elseif ($args[$i] === '--dry-run') {
                $dryRun = true;
            } elseif ($args[$i] === '--json') {
                $asJson = true;
            } else {
                fwrite(STDERR, "Unknown option for import-legacy: {$args[$i]}\n");
                return 1;
            }
        }

        if ($sourceDb === '') {
            fwrite(STDERR, "Usage: walkabout vpn import-legacy --source-db <path> [--dry-run] [--json]\n");
            return 1;
        }

        try {
            $svc = new VpnService();
            $res = $svc->importLegacyDatabase($sourceDb, $dryRun);
            if ($asJson) {
                echo Json::encodePretty($res) . "\n";
                return 0;
            }

            $prefix = $dryRun ? '[DRY RUN] ' : '';
            echo sprintf(
                "%sLegacy VPN import (%s): found=%d imported=%d existing=%d skipped_revoked=%d settings=%d\n",
                $prefix,
                (string)$res['source_driver'],
                (int)$res['peers_found'],
                (int)$res['peers_imported'],
                (int)$res['peers_existing'],
                (int)$res['peers_skipped_revoked'],
                (int)$res['settings_imported']
            );
            foreach ($res['peer_details'] as $detail) {
                $owner = $detail['mapped_user'] !== null
                    ? ('owner=' . (string)$detail['mapped_user'])
                    : 'owner=unassigned';
                echo sprintf(
                    "  - %s (%s, %s, %s) [%s]\n",
                    (string)($detail['display_label'] ?? $detail['public_key']),
                    (string)($detail['assigned_ip'] ?? '-'),
                    (string)($detail['tunnel_mode'] ?? 'split'),
                    $owner,
                    (string)($detail['status'] ?? '')
                );
            }
            foreach ($res['warnings'] as $warn) {
                echo "  Warning: {$warn}\n";
            }
            return 0;
        } catch (\Throwable $e) {
            fwrite(STDERR, 'Legacy import failed: ' . $e->getMessage() . "\n");
            return 1;
        }
    }

    // Strict fail-closed behavior for unknown subcommands.
    fwrite(STDERR, "Unknown vpn subcommand: {$sub}\n\n");
    $printUsage(STDERR);
    return 1;
};
