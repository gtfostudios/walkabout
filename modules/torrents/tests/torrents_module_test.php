<?php

declare(strict_types=1);

/**
 * Offline unit tests for the Walkabout Torrents (`dinkybt`) module.
 */

$moduleRoot = dirname(__DIR__);
$coreCandidates = array_filter([
    dirname($moduleRoot, 3) . '/walkabout-src/app',
    dirname($moduleRoot, 2) . '/app',
    (string)(getenv('WALKABOUT_CORE_APP_DIR') ?: ''),
]);
$coreAppDir = null;
foreach ($coreCandidates as $cand) {
    if (is_file($cand . '/Core/Autoloader.php')) {
        $coreAppDir = $cand;
        break;
    }
}
if ($coreAppDir === null) {
    fwrite(STDERR, "FAIL: Unable to locate Walkabout Core app/Core/Autoloader.php\n");
    exit(1);
}

require_once $coreAppDir . '/Core/Autoloader.php';
\App\Core\Autoloader::register($coreAppDir);

require_once $moduleRoot . '/migrations/0001_torrents_init.php';
require_once $moduleRoot . '/src/DinkyBtClient.php';
require_once $moduleRoot . '/src/TorrentsRepository.php';
require_once $moduleRoot . '/src/TorrentsService.php';
require_once $moduleRoot . '/src/TorrentsController.php';

use App\Core\Config;
use App\Core\Database;
use WalkaboutExt\Torrents\DinkyBtClient;
use WalkaboutExt\Torrents\Migrations\TorrentsInit;
use WalkaboutExt\Torrents\TorrentsController;
use WalkaboutExt\Torrents\TorrentsRepository;
use WalkaboutExt\Torrents\TorrentsService;

$passed = 0;
$failed = 0;

function assertTrue(bool $cond, string $label): void
{
    global $passed, $failed;
    if ($cond) {
        $passed++;
    } else {
        $failed++;
        fwrite(STDERR, "FAIL: {$label}\n");
    }
}

function assertSame(mixed $expected, mixed $actual, string $label): void
{
    global $passed, $failed;
    if ($expected === $actual) {
        $passed++;
    } else {
        $failed++;
        fwrite(STDERR, "FAIL: {$label} (expected " . var_export($expected, true) . ', got ' . var_export($actual, true) . ")\n");
    }
}

// 1. Setup temporary DB via Walkabout Core Database API (DinkyDB preferred, SQLite fallback)
$tmpDir = sys_get_temp_dir() . '/walkabout_torrents_test_' . bin2hex(random_bytes(4));
mkdir($tmpDir . '/storage', 0755, true);
$useDinky = !extension_loaded('pdo_sqlite');
$dbPath = $tmpDir . '/storage/' . ($useDinky ? 'test.dinky' : 'test.sqlite');
$dbCfg = $useDinky
    ? ['driver' => 'dinkydb', 'mode' => 'embedded', 'path' => $dbPath]
    : ['driver' => 'sqlite', 'path' => $dbPath];

Config::reset();
Config::setRootDir($tmpDir);
Config::load([
    'app' => [
        'name' => 'Walkabout Torrents Test',
        'url' => 'https://example.test',
        'secret_key' => str_repeat('torrents-secret-key-', 3),
    ],
    'db' => $dbCfg,
]);
Database::disconnect();
$conn = Database::connect($dbCfg);
(new TorrentsInit($conn))->up();
// Idempotent second up()
(new TorrentsInit($conn))->up();

$repo = new TorrentsRepository($conn);
assertSame('/run/dinkybt/control.sock', $repo->getSetting('socket_path', '/run/dinkybt/control.sock'), 'default socket setting');
$repo->setSetting('socket_path', '/run/dinkybt/custom.sock');
assertSame('/run/dinkybt/custom.sock', $repo->getSetting('socket_path'), 'persisted socket setting');
$repo->setSetting('socket_path', '/run/dinkybt/control.sock');
assertSame('/run/dinkybt/control.sock', $repo->getSetting('socket_path'), 'updated socket setting');

// 2. Mock DinkyBtClient transport
$calls = [];
$mockClient = new DinkyBtClient('/run/dinkybt/control.sock', '', 5, function (string $method, string $path, ?array $payload) use (&$calls): array {
    $calls[] = [$method, $path, $payload];
    if ($method === 'GET' && $path === '/v1/summary') {
        return ['status' => 200, 'body' => ['bind_interface' => 'wg-torrent', 'torrents_total' => 1, 'peers_connected' => 4]];
    }
    if ($method === 'GET' && $path === '/v1/torrents') {
        return ['status' => 200, 'body' => ['torrents' => [['info_hash' => str_repeat('a', 40), 'name' => 'Ubuntu ISO', 'state' => 'Downloading']]]];
    }
    if ($method === 'POST' && $path === '/v1/torrents') {
        return ['status' => 200, 'body' => ['info_hash' => str_repeat('b', 40), 'name' => 'Added']];
    }
    if ($method === 'POST' && $path === '/v1/ipfilter/refresh') {
        return ['status' => 200, 'body' => ['v4_ranges' => 145000, 'disconnected_peers' => 2]];
    }
    if ($method === 'POST' && $path === '/v1/ipfilter/settings') {
        return ['status' => 200, 'body' => ['apply_to_trackers' => $payload['apply_to_trackers'] ?? false]];
    }
    if ($method === 'POST' && $path === '/v1/ipfilter/bans') {
        return ['status' => 200, 'body' => ['ip_or_cidr' => $payload['ip'] ?? '']];
    }
    return ['status' => 200, 'body' => ['ok' => true]];
});

$service = new TorrentsService($repo, $mockClient);

// 3. Dashboard state & validation
$dash = $service->dashboardState();
assertTrue($dash['online'], 'dashboard online');
assertSame('wg-torrent', $dash['summary']['bind_interface'], 'dashboard bind interface');
assertSame(1, count($dash['torrents']), 'dashboard torrents count');

$added = $service->addTorrent([
    'magnet' => 'magnet:?xt=urn:btih:' . str_repeat('a', 40) . '&dn=Ubuntu',
    'category' => 'linux',
    'sequential' => '1',
]);
assertSame(str_repeat('b', 40), $added['info_hash'], 'add magnet succeeds');

$threw = false;
try {
    $service->addTorrent(['magnet' => 'http://evil.example/file.torrent']);
} catch (InvalidArgumentException) {
    $threw = true;
}
assertTrue($threw, 'reject non-magnet URI');

$threw = false;
try {
    $service->saveSettings(['socket_path' => '/run/dinkybt/control.sock', 'daemon_url' => 'https://203.0.113.99:9091']);
} catch (InvalidArgumentException) {
    $threw = true;
}
assertTrue($threw, 'reject public internet daemon_url override');

$threw = false;
try {
    $service->saveSettings(['socket_path' => '/run/dinkybt/control.sock', 'daemon_url' => 'http://10.20.30.40:9091']);
} catch (InvalidArgumentException) {
    $threw = true;
}
assertTrue($threw, 'reject remote LAN daemon_url without Bearer token');

$service->saveSettings([
    'socket_path' => '/run/dinkybt/control.sock',
    'daemon_url' => 'http://10.20.30.40:9091',
    'daemon_token' => 'test-lan-bridge-token-0123456789',
    'default_category' => 'media',
    'auto_refresh_secs' => '10',
]);
assertSame('media', $service->settings()['default_category'], 'saved default_category');
assertSame('1', $service->settings()['daemon_token_configured'], 'daemon_token marked configured');
assertTrue(!array_key_exists('daemon_token', $service->settings()), 'raw daemon_token never echoed in settings()');

// Remote LAN bridge routes VPN status & apply through DinkyBtClient
$remoteCalls = [];
$remoteClient = new DinkyBtClient('/run/dinkybt/control.sock', 'http://10.20.30.40:9091', 5, function (string $method, string $path, ?array $payload) use (&$remoteCalls): array {
    $remoteCalls[] = [$method, $path, $payload];
    if ($method === 'GET' && $path === '/v1/vpn/status') {
        return ['status' => 200, 'body' => ['ok' => true, 'configured' => true, 'netns_active' => true, 'endpoint' => '198.51.100.10:51820']];
    }
    if ($method === 'POST' && $path === '/v1/vpn/apply') {
        return ['status' => 200, 'body' => ['ok' => true, 'configured' => true, 'netns_active' => true, 'endpoint' => '198.51.100.10:51820']];
    }
    return ['status' => 200, 'body' => ['ok' => true]];
}, 'test-lan-bridge-token-0123456789');
$remoteSvc = new TorrentsService($repo, $remoteClient);
$remoteVpn = $remoteSvc->vpnTunnelStatus();
assertTrue(!empty($remoteVpn['netns_active']), 'remote bridge returns VPN status');
$remoteApplied = $remoteSvc->saveVpnTunnelConfig("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 198.51.100.10:51820\n");
assertTrue(!empty($remoteApplied['netns_active']), 'remote bridge applies VPN config');
assertSame('/v1/vpn/apply', $remoteCalls[1][1], 'remote apply called /v1/vpn/apply');

// 4. IPFilter service checks
$ref = $service->refreshIpFilter();
assertSame(145000, $ref['v4_ranges'], 'ipfilter refresh forwarded');
$ipfSet = $service->saveIpFilterSettings(true, "192.168.1.0/24\n# comment\n203.0.113.5/32");
assertTrue($ipfSet['apply_to_trackers'], 'ipfilter settings forwarded');

$threw = false;
try {
    $service->banPeer('not-an-ip', 'bad', 24);
} catch (InvalidArgumentException) {
    $threw = true;
}
assertTrue($threw, 'reject invalid ban IP');

$banned = $service->banPeer('203.0.113.77', 'vampire peer', 48);
assertSame('203.0.113.77', $banned['ip_or_cidr'], 'valid ban IP succeeds');

// 5. Controller CSRF & Privilege gates
$lastStatus = 0;
$lastBody = [];
$controller = new TorrentsController(
    $service,
    function (int $status, array $body) use (&$lastStatus, &$lastBody): void {
        $lastStatus = $status;
        $lastBody = $body;
    },
    null,
    fn () => ['id' => 2, 'is_admin' => false],
    fn (string $priv) => $priv === 'torrents_view',
    fn () => ['magnet' => 'magnet:?xt=urn:btih:' . str_repeat('a', 40)],
    fn () => 'valid-csrf'
);

$controller->addTorrent();
assertSame(403, $lastStatus, 'view-only user blocked from adding torrent');

$adminController = new TorrentsController(
    $service,
    function (int $status, array $body) use (&$lastStatus, &$lastBody): void {
        $lastStatus = $status;
        $lastBody = $body;
    },
    null,
    fn () => ['id' => 1, 'is_admin' => true],
    fn () => true,
    fn () => ['magnet' => 'magnet:?xt=urn:btih:' . str_repeat('a', 40)],
    fn () => ''
);
$adminController->addTorrent();
assertSame(403, $lastStatus, 'empty CSRF token rejected');

$adminOkController = new TorrentsController(
    $service,
    function (int $status, array $body) use (&$lastStatus, &$lastBody): void {
        $lastStatus = $status;
        $lastBody = $body;
    },
    null,
    fn () => ['id' => 1, 'is_admin' => true],
    fn () => true,
    fn () => ['magnet' => 'magnet:?xt=urn:btih:' . str_repeat('a', 40)],
    fn () => 'valid-csrf'
);
$adminOkController->addTorrent();
assertSame(200, $lastStatus, 'admin with valid CSRF succeeds');
assertTrue(!empty($lastBody['ok']), 'admin add response ok=true');

// 5. WireGuard tunnel config validation & safe privileged helper handoff
$capturedStdin = null;
$vpnSvc = new TorrentsService(
    $repo,
    null,
    static function (string $arg, ?string $stdin) use (&$capturedStdin): array {
        $capturedStdin = $stdin;
        return [
            'code' => 0,
            'stdout' => json_encode([
                'ok' => true,
                'configured' => true,
                'endpoint' => '198.51.100.10:51820',
                'address' => '10.2.0.2/32',
                'dns' => '10.2.0.1',
                'netns_active' => true,
                'daemon_state' => 'active',
            ]),
            'stderr' => '',
        ];
    }
);

$postUpRejected = false;
try {
    $vpnSvc->saveVpnTunnelConfig("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.2.0.2/32\nPostUp = id\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nEndpoint = 198.51.100.10:51820\n");
} catch (InvalidArgumentException) {
    $postUpRejected = true;
}
assertTrue($postUpRejected, 'PostUp directive rejected in wg-torrent config');

$appliedVpn = $vpnSvc->saveVpnTunnelConfig("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\n[Peer]\nPublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\nAllowedIPs = 0.0.0.0/0\nEndpoint = 198.51.100.10:51820\n");
assertTrue(!empty($appliedVpn['netns_active']), 'valid WireGuard config applies cleanly');
assertTrue(!array_key_exists('private_key', $appliedVpn), 'PrivateKey never echoed in response');
assertTrue(is_string($capturedStdin) && str_contains($capturedStdin, '[Peer]'), 'helper receives config over stdin');

Database::disconnect();
@unlink($dbPath);
@rmdir($tmpDir . '/storage');
@rmdir($tmpDir);

echo "torrents_module_test: {$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
