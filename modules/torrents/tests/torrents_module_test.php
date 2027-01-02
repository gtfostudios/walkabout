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
require_once $moduleRoot . '/src/MediaNameCleaner.php';
require_once $moduleRoot . '/src/TorrentsPresenter.php';
require_once $moduleRoot . '/src/TorrentsRepository.php';
require_once $moduleRoot . '/src/TorrentsService.php';
require_once $moduleRoot . '/src/TorrentsController.php';

use App\Core\Config;
use App\Core\Database;
use WalkaboutExt\Torrents\DinkyBtClient;
use WalkaboutExt\Torrents\MediaNameCleaner;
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

// Bare BitTorrent v1 (40-hex / 32-base32) and v2 (64-hex) info-hashes normalize to magnet URIs and preserve paused=true
$service->addTorrent(['magnet' => str_repeat('A', 40), 'paused' => true]);
$lastAddCall = $calls[count($calls) - 1];
assertSame('magnet:?xt=urn:btih:' . str_repeat('a', 40), $lastAddCall[2]['magnet'] ?? null, '40-hex info-hash normalizes to btih magnet');
assertSame(true, $lastAddCall[2]['paused'] ?? null, 'paused=true forwarded on addTorrent');

$service->addTorrent(['magnet' => str_repeat('a', 32), 'paused' => '1']);
$lastAddCall = $calls[count($calls) - 1];
assertSame('magnet:?xt=urn:btih:' . str_repeat('A', 32), $lastAddCall[2]['magnet'] ?? null, '32-base32 info-hash normalizes to btih magnet');
assertSame(true, $lastAddCall[2]['paused'] ?? null, 'paused="1" forwarded as true');

$service->addTorrent(['magnet' => str_repeat('F', 64), 'paused' => true]);
$lastAddCall = $calls[count($calls) - 1];
assertSame('magnet:?xt=urn:btmh:1220' . str_repeat('f', 64), $lastAddCall[2]['magnet'] ?? null, '64-hex v2 info-hash normalizes to btmh magnet');

// Hash-bearing torrent download URLs forward BOTH torrent_url (VPN-isolated fetch) AND magnet fallback
$service->addTorrent(['magnet' => 'https://yts.pw/torrent/download/FF7941D3F475E084F91FFB6ED2B48AA2A0D7FD4C', 'paused' => true]);
$lastAddCall = $calls[count($calls) - 1];
assertSame('https://yts.pw/torrent/download/FF7941D3F475E084F91FFB6ED2B48AA2A0D7FD4C', $lastAddCall[2]['torrent_url'] ?? null, 'torrent download URL forwarded as torrent_url for VPN fetch');
assertSame('magnet:?xt=urn:btih:ff7941d3f475e084f91ffb6ed2b48aa2a0d7fd4c', $lastAddCall[2]['magnet'] ?? null, 'torrent download URL with 40-hex hash also provides btih magnet fallback');
assertSame(true, $lastAddCall[2]['paused'] ?? null, 'paused=true preserved for torrent hash URL');

assertSame(
    'magnet:?xt=urn:btih:ff7941d3f475e084f91ffb6ed2b48aa2a0d7fd4c',
    TorrentsService::extractMagnetFromInput('https://itorrents.org/torrent/FF7941D3F475E084F91FFB6ED2B48AA2A0D7FD4C.torrent'),
    '.torrent URL with 40-hex hash normalizes to btih magnet'
);
assertSame(
    null,
    TorrentsService::extractMagnetFromInput('https://github.com/org/repo/commit/ff7941d3f475e084f91ffb6ed2b48aa2a0d7fd4c'),
    'non-torrent commit URL is not misclassified as torrent hash URL'
);

// Flix-derived MediaNameCleaner tests
$ytsClean = MediaNameCleaner::cleanTorrentName('Hadestown The Musical (2026) [1080p] [WEBRip] [x265] [10bit] [5.1] [YTS.GG - YTS.BZ]');
assertSame('Hadestown The Musical (2026)', $ytsClean['display'], 'MediaNameCleaner strips YTS bracket soup to Title (Year)');
assertTrue($ytsClean['cleaned'], 'MediaNameCleaner marks YTS title as cleaned');
assertSame(['1080p', 'WEBRip', 'x265'], $ytsClean['tags'], 'MediaNameCleaner extracts top 3 quality badges');

$tvClean = MediaNameCleaner::cleanTorrentName('The.Bear.S03E02.Next.1080p.WEB-DL.x265-GRP.mkv');
assertSame('The Bear S03E02 — Next', $tvClean['display'], 'MediaNameCleaner formats TV episodes cleanly');

$isoClean = MediaNameCleaner::cleanTorrentName('ubuntu-24.04.1-desktop-amd64.iso');
assertSame('ubuntu-24.04.1-desktop-amd64.iso', $isoClean['display'], 'MediaNameCleaner leaves ISO filenames untouched');
assertTrue(!$isoClean['cleaned'], 'MediaNameCleaner does not flag ISO as cleaned');

assertSame(
    'Onwards And Sideways (2026).mp4',
    MediaNameCleaner::cleanMediaFilename('Onwards And Sideways (2026) [1080p]/Onwards.And.Sideways.2026.1080p.WEBRip.x265-[YTS.GG].mp4', 'Onwards And Sideways (2026)'),
    'MediaNameCleaner cleans video filename inside bundle'
);

$threw = false;
try {
    $service->addTorrent(['magnet' => 'http://127.0.0.1/internal.torrent']);
} catch (InvalidArgumentException) {
    $threw = true;
}
assertTrue($threw, 'reject localhost/private torrent_url');

$threw = false;
try {
    $service->addTorrent(['magnet' => 'ftp://evil.example/file.torrent']);
} catch (InvalidArgumentException) {
    $threw = true;
}
assertTrue($threw, 'reject non-http/magnet URI');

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

// Parameterized routes receive associative $params arrays from Walkabout Core Router::dispatch()
$feedBody = ['enabled' => true];
$paramController = new TorrentsController(
    $service,
    function (int $status, array $body) use (&$lastStatus, &$lastBody): void {
        $lastStatus = $status;
        $lastBody = $body;
    },
    null,
    fn () => ['id' => 1, 'is_admin' => true],
    fn () => true,
    function () use (&$feedBody): array {
        return $feedBody;
    },
    fn () => 'valid-csrf'
);
$hash40 = str_repeat('a', 40);
$paramController->toggleFeed(['id' => 'level1']);
assertSame(200, $lastStatus, 'toggleFeed accepts Router $params array');
assertSame('/v1/ipfilter/feeds/level1/toggle', $calls[count($calls) - 1][1], 'toggleFeed calls daemon endpoint');
assertSame(true, $calls[count($calls) - 1][2]['enabled'] ?? null, 'toggleFeed forwards enabled=true');

$paramController->deleteFeed(['id' => 'custom-list']);
assertSame(200, $lastStatus, 'deleteFeed accepts Router $params array');
assertSame('/v1/ipfilter/feeds/custom-list/delete', $calls[count($calls) - 1][1], 'deleteFeed calls daemon endpoint');

$paramController->pauseTorrent(['hash' => $hash40]);
assertSame(200, $lastStatus, 'pauseTorrent accepts Router $params array');
assertSame('/v1/torrents/' . $hash40 . '/pause', $calls[count($calls) - 1][1], 'pauseTorrent calls daemon endpoint');

$paramController->resumeTorrent(['hash' => $hash40]);
assertSame(200, $lastStatus, 'resumeTorrent accepts Router $params array');
assertSame('/v1/torrents/' . $hash40 . '/resume', $calls[count($calls) - 1][1], 'resumeTorrent calls daemon endpoint');

$feedBody = ['sequential' => true];
$paramController->updateTorrentOptions(['hash' => $hash40]);
assertSame(200, $lastStatus, 'updateTorrentOptions accepts Router $params array');
assertSame('/v1/torrents/' . $hash40 . '/options', $calls[count($calls) - 1][1], 'updateTorrentOptions calls daemon endpoint');

$feedBody = ['resume' => true];
$paramController->trustTorrent(['hash' => $hash40]);
assertSame(200, $lastStatus, 'trustTorrent accepts Router $params array');
assertSame('/v1/torrents/' . $hash40 . '/trust', $calls[count($calls) - 1][1], 'trustTorrent calls daemon endpoint');

$feedBody = ['delete_files' => false];
$paramController->removeTorrent(['hash' => $hash40]);
assertSame(200, $lastStatus, 'removeTorrent accepts Router $params array');
assertSame('/v1/torrents/' . $hash40 . '/remove', $calls[count($calls) - 1][1], 'removeTorrent calls daemon endpoint');

$feedBody = ['priorities' => ['0' => 1, '2' => 0]];
$paramController->updateTorrentFiles(['hash' => $hash40]);
assertSame(200, $lastStatus, 'updateTorrentFiles accepts Router $params array');
assertSame('/v1/torrents/' . $hash40 . '/files', $calls[count($calls) - 1][1], 'updateTorrentFiles calls daemon /files endpoint');

// Flix staging lifecycle: active conversion shows status; confirmed ingested+converted auto-removes and emits processed_events
$removedHashes = [];
$stagingClient = new DinkyBtClient('/run/dinkybt/control.sock', '', 5, function (string $method, string $path, ?array $payload) use (&$removedHashes): array {
    if ($method === 'GET' && $path === '/v1/summary') {
        return ['status' => 200, 'body' => ['bind_interface' => 'wg-torrent', 'torrents_total' => 2]];
    }
    if ($method === 'GET' && $path === '/v1/torrents') {
        return [
            'status' => 200,
            'body' => [
                'torrents' => [
                    [
                        'info_hash' => str_repeat('c', 40),
                        'name' => 'Hadestown The Musical (2026) [1080p] [WEBRip] [YTS.GG]',
                        'state' => 'Paused',
                        'progress' => 1.0,
                        'completed_at_unix' => 1700000100,
                        'files' => [['index' => 0, 'path' => 'Hadestown.mp4', 'length' => 1000000, 'progress' => 1.0, 'priority' => 1]],
                    ],
                    [
                        'info_hash' => str_repeat('d', 40),
                        'name' => 'Onwards And Sideways (2026) [1080p] [YTS.GG]',
                        'state' => 'Paused',
                        'progress' => 1.0,
                        'completed_at_unix' => 1700000200,
                        'files' => [['index' => 0, 'path' => 'Onwards.mp4', 'length' => 2000000, 'progress' => 1.0, 'priority' => 1]],
                    ],
                ],
            ],
        ];
    }
    if ($method === 'POST' && str_ends_with($path, '/remove')) {
        $removedHashes[] = [$path, $payload['delete_files'] ?? null];
        return ['status' => 200, 'body' => ['ok' => true]];
    }
    return ['status' => 200, 'body' => ['ok' => true]];
});
$stagingSvc = new TorrentsService($repo, $stagingClient, null, static fn (): array => [
    'enabled' => true,
    'running' => false,
    'pending' => [],
    'recent' => [
        ['title' => 'Hadestown The Musical (2026)', 'source_dir' => 'Hadestown The Musical (2026)', 'source_name' => 'Hadestown.mp4', 'library' => 'musicals', 'rel_path' => 'Musicals/Hadestown The Musical (2026).mp4', 'conversion_queued' => false, 'status' => 'ingested'],
    ],
    'converting_active' => [
        'title' => 'Onwards And Sideways (2026)',
        'rel_path' => 'Movies/Onwards And Sideways (2026).mp4',
        'progress_pct' => 42.4,
    ],
    'converting_queued' => [],
    'converting_recent' => [],
]);
$stagedDash = $stagingSvc->dashboardState();
assertSame(1, count($stagedDash['processed_events']), 'ingested torrent emits processed_events');
assertSame('Hadestown The Musical (2026)', $stagedDash['processed_events'][0]['name'], 'processed event uses cleaned display name');
assertSame(1, count($removedHashes), 'ingested torrent auto-removed from dinkybt');
assertSame(false, $removedHashes[0][1], 'auto-remove preserves files (delete_files=false)');
assertSame(1, count($stagedDash['torrents']), 'converting torrent remains visible while converting');
assertSame('Converting for Flix (42%)', $stagedDash['torrents'][0]['staging']['label'] ?? null, 'converting torrent displays live Flix progress');

// Sorting: active downloading at top, paused incomplete middle, completed/staging at bottom
$presentedSorted = \WalkaboutExt\Torrents\TorrentsPresenter::presentDashboard([
    'online' => true,
    'error' => null,
    'summary' => [],
    'torrents' => [
        ['info_hash' => str_repeat('1', 40), 'name' => 'Done Movie (2026)', 'state' => 'Paused', 'progress' => 1.0, 'completed_at_unix' => 100, 'has_metadata' => true],
        ['info_hash' => str_repeat('2', 40), 'name' => 'Paused Movie (2026)', 'state' => 'Paused', 'progress' => 0.2, 'has_metadata' => true],
        ['info_hash' => str_repeat('3', 40), 'name' => 'Active Movie (2026)', 'state' => 'Downloading', 'progress' => 0.5, 'download_rate_bps' => 500000, 'has_metadata' => true],
    ],
]);
assertSame(str_repeat('3', 40), $presentedSorted['torrents'][0]['hash'], 'downloading torrent sorted first');
assertSame(str_repeat('2', 40), $presentedSorted['torrents'][1]['hash'], 'paused incomplete torrent sorted middle');
assertSame(str_repeat('1', 40), $presentedSorted['torrents'][2]['hash'], 'completed torrent sorted last');

// AJAX JSON state endpoints (/torrents/api/state, /torrents/api/ipfilter, /torrents/api/settings)
$paramController->apiState();
assertSame(200, $lastStatus, 'apiState returns 200');
assertTrue(isset($lastBody['prepared']['torrents']) && is_array($lastBody['prepared']['torrents']), 'apiState includes prepared AJAX payload');
assertSame('wg-torrent', $lastBody['prepared']['summary']['bind_interface'] ?? null, 'apiState prepared summary exposes bind_interface');

$paramController->apiIpFilter();
assertSame(200, $lastStatus, 'apiIpFilter returns 200 for admin');
assertTrue(isset($lastBody['stats']['v4_label']) && is_array($lastBody['feeds']), 'apiIpFilter returns formatted stats and feeds');

$paramController->apiSettings();
assertSame(200, $lastStatus, 'apiSettings returns 200 for admin');
assertTrue(isset($lastBody['vpn']['badge_label']) && isset($lastBody['diagnostics']['bind_interface']), 'apiSettings returns vpn and diagnostics payloads');

$controller->apiIpFilter();
assertSame(403, $lastStatus, 'apiIpFilter rejects view-only user');
$controller->apiSettings();
assertSame(403, $lastStatus, 'apiSettings rejects view-only user');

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

// 6. View rendering, icon existence, ButtonGroup hygiene, and component contracts
if (is_file($coreAppDir . '/Core/helpers.php')) {
    require_once $coreAppDir . '/Core/helpers.php';
}

$manifestJson = json_decode((string)file_get_contents($moduleRoot . '/manifest.json'), true, 512, JSON_THROW_ON_ERROR);
assertTrue(is_array($manifestJson), 'manifest.json parses as JSON');
$navIcon = (string)($manifestJson['nav']['icon'] ?? '');
assertTrue($navIcon !== '' && \App\Core\Components\Icon::exists($navIcon), "manifest nav icon '{$navIcon}' exists in Core Lucide set");
$topIcon = (string)($manifestJson['icon'] ?? '');
assertTrue($topIcon !== '' && \App\Core\Components\Icon::exists($topIcon), "manifest top-level icon '{$topIcon}' exists in Core Lucide set");
assertSame('/torrents/settings', (string)($manifestJson['settings_route'] ?? ''), 'manifest declares settings_route');

// Verify every Icon::render('<slug>') literal in views resolves to a bundled Core SVG.
$viewFiles = glob($moduleRoot . '/views/*.phtml') ?: [];
assertTrue(count($viewFiles) === 3, 'all 3 torrents views discovered');
foreach ($viewFiles as $vf) {
    $src = (string)file_get_contents($vf);
    preg_match_all("/Icon::render\\(\\s*'([a-z0-9_-]+)'/i", $src, $matches);
    foreach (array_unique($matches[1]) as $slug) {
        assertTrue(\App\Core\Components\Icon::exists($slug), basename($vf) . " Icon::render('{$slug}') exists in Core");
    }
    assertTrue(!str_contains($src, 'data-drawer-open'), basename($vf) . ' uses data-dialog-trigger instead of data-drawer-open');
    assertTrue(!str_contains($src, 'window.location.reload('), basename($vf) . ' performs full AJAX updates with zero page reloads');
    assertTrue(!str_contains($src, 'window.confirm('), basename($vf) . ' uses Walkabout Dialog instead of blocking window.confirm');
    assertTrue(preg_match('/(?<![a-zA-Z0-9_-])alert\s*\(/', $src) === 0, basename($vf) . ' uses showToast instead of blocking alert()');
    assertTrue(!str_contains($src, 'var(--border-subtle)') && !str_contains($src, 'var(--text-secondary)'), basename($vf) . ' uses valid Walkabout semantic token classes instead of undefined var(--border-subtle)/var(--text-secondary)');
}

$renderView = static function (string $file, array $vars): string {
    extract($vars, EXTR_SKIP);
    ob_start();
    include $file;
    return (string)ob_get_clean();
};

$indexHtml = $renderView($moduleRoot . '/views/index.phtml', [
    'online' => false,
    'daemonError' => 'Socket unreachable test error',
    'summary' => [
        'global_download_rate_bps' => 1048576,
        'global_upload_rate_bps' => 524288,
        'peers_connected' => 4,
        'torrents_total' => 1,
        'bind_interface' => 'wg-torrent',
        'natpmp_lease' => ['tcp_port' => 54321, 'external_ip' => '198.51.100.2'],
        'ipfilter' => ['static_v4_ranges' => 120, 'static_v6_ranges' => 0, 'dynamic_ban_count' => 2, 'hit_counts' => ['peer_incoming' => 5]],
    ],
    'torrents' => [
        [
            'info_hash' => str_repeat('a', 40),
            'name' => 'Ubuntu ISO',
            'state' => 'Downloading',
            'progress' => 0.42,
            'total_size' => 2147483648,
            'download_rate_bps' => 1048576,
            'upload_rate_bps' => 65536,
            'ratio' => 0.15,
            'peers_connected' => 4,
            'sequential' => false,
            'private' => false,
            'category' => 'linux',
            'has_metadata' => true,
            'file_count' => 2,
            'pieces_total' => 512,
            'files' => [
                ['path' => 'Ubuntu/ubuntu.iso', 'length' => 2147480000, 'progress' => 0.42],
                ['path' => 'Ubuntu/SHA256SUMS', 'length' => 3648, 'progress' => 1.0],
            ],
        ],
    ],
    'settings' => ['auto_refresh_secs' => '5'],
    'canManage' => true,
    'canAdmin' => true,
    'csrfToken' => 'test-csrf',
]);

assertTrue(str_contains($indexHtml, 'ui-button-group-sm'), 'index.phtml uses ui-button-group-sm for icon-sm groups');
assertTrue(!str_contains($indexHtml, 'ui-button-group-default'), 'index.phtml does not stretch icon-sm buttons with ui-button-group-default');
assertTrue(!str_contains($indexHtml, '>download-cloud<'), 'index.phtml ModuleHeader icon renders SVG, not raw slug text');
assertTrue(!str_contains($indexHtml, '>arrow-down<') && !str_contains($indexHtml, '>layers<'), 'index.phtml Stat::strip renders SVG icons, not raw slug text');
assertTrue(str_contains($indexHtml, 'Socket unreachable test error'), 'index.phtml offline Alert renders description');
assertTrue(str_contains($indexHtml, 'id="hdr-vpn-indicator"') && str_contains($indexHtml, 'ProtonVPN Tunnel Active'), 'index.phtml renders header VPN indicator chip with structured multi-line tooltip');
assertTrue(!str_contains($indexHtml, 'dinkybt online'), 'index.phtml removes redundant dinkybt online status ribbon');
assertTrue(str_contains($indexHtml, 'data-dialog-trigger="dinkybt-add-drawer"'), 'index.phtml Add drawer uses data-dialog-trigger');
assertTrue(str_contains($indexHtml, 'data-can-manage="1"'), 'index.phtml exposes data-can-manage="1" for managers');
assertTrue(str_contains($indexHtml, 'id="dinkybt-quick-upload"') && str_contains($indexHtml, 'data-file-upload="true"'), 'index.phtml renders FileUpload dropzone on main workspace');
assertTrue(str_contains($indexHtml, 'id="dinkybt-torrents-loading"') && str_contains($indexHtml, 'backdrop-blur-md'), 'index.phtml renders centered glass LoadingOverlay');
assertTrue(str_contains($indexHtml, 'extractMagnetFromUrl'), 'index.phtml extracts info-hash from torrent download URLs on Ctrl+V');
assertTrue(str_contains($indexHtml, 'id="dinkybt-inspector"') && str_contains($indexHtml, 'ui-list-segmented'), 'index.phtml renders Option 2 master-detail split workspace with M3E segmented list and inspector');
assertTrue(str_contains($indexHtml, 'id="ins-close-btn"') && str_contains($indexHtml, 'id="dinkybt-right-dropzone"'), 'index.phtml renders dismissible Inspector with full-height dropzone');
assertTrue(str_contains($indexHtml, 'data-role="play-btn"') && str_contains($indexHtml, 'data-role="pause-btn"'), 'index.phtml renders Play/Pause 2-button icon toggle');
assertTrue(str_contains($indexHtml, 'placeholder="Search"') && !str_contains($indexHtml, 'Search queue...'), 'index.phtml SearchField placeholder says Search');
assertTrue(str_contains($indexHtml, 'ev.detail.value'), 'index.phtml listens to SegmentedControl CustomEvent detail.value');
assertTrue(str_contains($indexHtml, 'Enable Sequential Download') && str_contains($indexHtml, 'rarest-first'), 'index.phtml renders descriptive multi-line Sequential Download tooltip');
assertTrue(str_contains($indexHtml, "document.addEventListener('paste'") && str_contains($indexHtml, 'paused: true'), 'index.phtml wires global Ctrl+V paste handler adding torrents paused');
assertTrue(preg_match('/<[^>]*\baria-label="[^"]*"[^>]*\baria-label="/i', $indexHtml) === 0, 'index.phtml has no duplicate aria-label attributes');

$emptyIndexHtml = $renderView($moduleRoot . '/views/index.phtml', [
    'online' => true,
    'daemonError' => null,
    'summary' => [],
    'torrents' => [],
    'settings' => [],
    'canManage' => true,
    'canAdmin' => true,
    'csrfToken' => 'test-csrf',
]);
assertTrue(str_contains($emptyIndexHtml, 'Add Torrent / Magnet'), 'empty index.phtml renders EmptyState CTA button');

$ipfilterHtml = $renderView($moduleRoot . '/views/ipfilter.phtml', [
    'online' => false,
    'daemonError' => 'IPFilter offline test error',
    'ipfilter' => ['stats' => ['static_v4_ranges' => 10, 'static_v6_ranges' => 2, 'dynamic_ban_count' => 1, 'hit_counts' => ['peer_incoming' => 3], 'recent_bans' => []], 'feeds' => [], 'allowlist_cidrs' => []],
    'csrfToken' => 'test-csrf',
]);
assertTrue(!str_contains($ipfilterHtml, 'ui-button-group-default'), 'ipfilter.phtml uses ui-button-group-sm');
assertTrue(!str_contains($ipfilterHtml, '>list-filter<') && !str_contains($ipfilterHtml, '>ban<'), 'ipfilter.phtml Stat::strip renders SVG icons');
assertTrue(str_contains($ipfilterHtml, 'IPFilter offline test error'), 'ipfilter.phtml offline Alert renders description');
assertTrue(str_contains($ipfilterHtml, 'id="dinkybt-ipfilter-loading"') && str_contains($ipfilterHtml, 'backdrop-blur-md'), 'ipfilter.phtml renders centered glass LoadingOverlay');
assertTrue(str_contains($ipfilterHtml, 'runWithOverlay'), 'ipfilter.phtml wires LoadingOverlay to feed toggle and refresh actions');
assertTrue(preg_match('/<[^>]*\baria-label="[^"]*"[^>]*\baria-label="/i', $ipfilterHtml) === 0, 'ipfilter.phtml has no duplicate aria-label attributes');

$settingsHtml = $renderView($moduleRoot . '/views/settings.phtml', [
    'activeTab' => 'connection',
    'online' => true,
    'daemonError' => null,
    'summary' => ['security' => ['stop_seeding_on_complete' => true, 'auto_hash_check' => true, 'malwarebazaar_configured' => false]],
    'vpnStatus' => ['configured' => true, 'netns_active' => true, 'endpoint' => '198.51.100.10:51820', 'address' => '10.2.0.2/32', 'dns' => '10.2.0.1', 'daemon_state' => 'active'],
    'settings' => [],
    'csrfToken' => 'test-csrf',
]);
assertTrue(str_contains($settingsHtml, 'Tunnel Active'), 'settings.phtml connection tab renders VPN header_extra Chip');
assertTrue(str_contains($settingsHtml, 'ui-tabs') && str_contains($settingsHtml, '/torrents/settings/limits'), 'settings.phtml renders canonical underlined Tabs navigation');
assertTrue(str_contains($settingsHtml, 'Back to Torrents') && str_contains($ipfilterHtml, 'Back to Torrents'), 'settings and ipfilter views render Back to Torrents link');
assertTrue(preg_match('/<[^>]*\baria-label="[^"]*"[^>]*\baria-label="/i', $settingsHtml) === 0, 'settings.phtml has no duplicate aria-label attributes');

$settingsLimitsHtml = $renderView($moduleRoot . '/views/settings.phtml', [
    'activeTab' => 'limits',
    'online' => true,
    'daemonError' => null,
    'summary' => [
        'global_download_limit_bps' => 5242880,
        'global_upload_limit_bps' => 0,
        'security' => ['stop_seeding_on_complete' => true, 'auto_hash_check' => true, 'malwarebazaar_configured' => false],
    ],
    'vpnStatus' => ['configured' => true, 'netns_active' => true],
    'settings' => [],
    'csrfToken' => 'test-csrf',
]);
assertTrue(str_contains($settingsLimitsHtml, 'Global Bandwidth Speed Limits') && str_contains($settingsLimitsHtml, 'dinkybt-limits-form'), 'settings.phtml limits tab renders Speed Limits card');
assertTrue(str_contains($settingsLimitsHtml, 'Team Cymru MHR Active'), 'settings.phtml limits tab renders Threat Intel header_extra Chip');
assertTrue(preg_match('/<[^>]*\baria-label="[^"]*"[^>]*\baria-label="/i', $settingsLimitsHtml) === 0, 'settings.phtml limits tab has no duplicate aria-label attributes');

Database::disconnect();
@unlink($dbPath);
@rmdir($tmpDir . '/storage');
@rmdir($tmpDir);

echo "torrents_module_test: {$passed} passed, {$failed} failed\n";
exit($failed === 0 ? 0 : 1);
