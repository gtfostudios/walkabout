<?php

declare(strict_types=1);

use App\Core\Config;

/**
 * Dynamic CLI handler invoked by `walkabout vpn <status|setup>`.
 * Supports local Linux WireGuard gateways and remote mode on Linux & Windows.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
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

    $sub = $args[0] ?? 'status';
    $cfgFile = Config::configPath('vpn.php');

    if ($sub === 'setup') {
        $mode = PHP_OS_FAMILY === 'Windows' ? 'remote' : 'local';
        $endpoint = '';
        $iface = 'wg0';
        $daemonUrl = '';
        $remoteHost = '';
        $listenPort = 51820;
        $hasFlags = false;

        for ($i = 1, $n = count($args); $i < $n; $i++) {
            if ($args[$i] === '--mode' && isset($args[$i + 1])) {
                $mode = strtolower(trim($args[++$i]));
                $hasFlags = true;
            } elseif ($args[$i] === '--endpoint' && isset($args[$i + 1])) {
                $endpoint = trim($args[++$i]);
                $hasFlags = true;
            } elseif ($args[$i] === '--interface' && isset($args[$i + 1])) {
                $iface = trim($args[++$i]);
                $hasFlags = true;
            } elseif ($args[$i] === '--daemon-url' && isset($args[$i + 1])) {
                $daemonUrl = trim($args[++$i]);
                $hasFlags = true;
            } elseif ($args[$i] === '--remote-host' && isset($args[$i + 1])) {
                $remoteHost = trim($args[++$i]);
                $hasFlags = true;
            } elseif ($args[$i] === '--port' && isset($args[$i + 1])) {
                $listenPort = max(1, min(65535, (int)$args[++$i]));
                $hasFlags = true;
            }
        }

        if (!$hasFlags) {
            echo "Walkabout VPN Setup\n";
            echo "  1. Provision OS prerequisites first:\n";
            echo "     Linux gateway: walkabout module provision vpn --mode local [--include-optional]\n";
            echo "     Windows/remote: walkabout module provision vpn --mode remote\n";
            echo "  2. Configure module:\n";
            echo "     walkabout vpn setup --mode local --endpoint vpn.example.com:51820 --interface wg0\n";
            echo "     walkabout vpn setup --mode remote --daemon-url http://<gateway>:8090 --endpoint vpn.example.com:51820\n";
            echo "  Config target: {$cfgFile}\n";
            return 0;
        }

        if (!in_array($mode, ['local', 'remote'], true)) {
            fwrite(STDERR, "Invalid --mode '{$mode}' (expected 'local' or 'remote')\n");
            return 1;
        }
        if ($mode === 'local' && PHP_OS_FAMILY === 'Windows') {
            fwrite(STDERR, "Local WireGuard server hosting requires Linux. Use `--mode remote` on Windows.\n");
            return 1;
        }
        if (!preg_match('/^[a-zA-Z0-9_-]{1,15}$/', $iface)) {
            fwrite(STDERR, "Invalid WireGuard interface name: {$iface}\n");
            return 1;
        }

        $dir = dirname($cfgFile);
        if (!is_dir($dir)) {
            mkdir($dir, 0750, true);
        }

        $data = [
            'mode' => $mode,
            'interface' => $iface,
            'listen_port' => $listenPort,
            'endpoint' => $endpoint,
            'daemon_url' => $daemonUrl,
            'remote_host' => $remoteHost,
            'updated_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
        $export = "<?php\ndeclare(strict_types=1);\nreturn " . var_export($data, true) . ";\n";
        file_put_contents($cfgFile, $export);
        @chmod($cfgFile, 0640);
        echo "Saved VPN config (mode={$mode}, interface={$iface}, endpoint={$endpoint}) to {$cfgFile}\n";
        return 0;
    }

    $wg = $findBin('wg');
    $qr = $findBin('qrencode');
    $cfg = is_file($cfgFile) ? (require $cfgFile) : null;

    echo "VPN module status:\n";
    echo '  Host OS:     ' . strtolower(PHP_OS_FAMILY) . "\n";
    echo '  wg binary:   ' . ($wg !== '' ? $wg : 'MISSING') . "\n";
    echo '  qrencode:    ' . ($qr !== '' ? $qr : 'MISSING') . "\n";
    if (is_array($cfg)) {
        echo '  Mode:        ' . (string)($cfg['mode'] ?? 'local') . "\n";
        echo '  Interface:   ' . (string)($cfg['interface'] ?? 'wg0') . "\n";
        echo '  Endpoint:    ' . ((string)($cfg['endpoint'] ?? '') !== '' ? (string)$cfg['endpoint'] : 'not set') . "\n";
        if (!empty($cfg['daemon_url'])) {
            echo '  Daemon URL:  ' . (string)$cfg['daemon_url'] . "\n";
        }
    } else {
        echo "  Config:      not configured (run `walkabout vpn setup`)\n";
    }
    if ($wg === '' || $qr === '') {
        echo "  Tip:         run `walkabout module doctor vpn` to see platform provisioning steps.\n";
    }
    return 0;
};
