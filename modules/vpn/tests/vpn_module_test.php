<?php

declare(strict_types=1);

/**
 * Comprehensive unit and integration test suite for the Walkabout VPN extension.
 *
 * Covers: QrSvg, WireGuardKeygen, MultiGatewayCoordinator HA fan-out and telemetry merge,
 * VpnRepository, VpnService (lifecycle, tunnel_mode rotation, anti-IDOR, device cap, adopt,
 * legacy import, user.deleted, module.access.changed), VpnController (auth, CSRF, no-store
 * headers), bootstrap hooks, and CLI subcommands.
 *
 * Usage: php modules/vpn/tests/vpn_module_test.php
 */

use App\Core\Config;
use App\Core\Crypto;
use App\Core\CSRF;
use App\Core\Database;
use App\Core\Database\DinkyConnection;
use App\Core\EventBus;
use App\Core\ExtensionLoader;
use App\Core\Setting;
use WalkaboutExt\Vpn\Driver\MultiGatewayCoordinator;
use WalkaboutExt\Vpn\Driver\VpnDriverInterface;
use WalkaboutExt\Vpn\QrSvg;
use WalkaboutExt\Vpn\VpnController;
use WalkaboutExt\Vpn\VpnRepository;
use WalkaboutExt\Vpn\VpnService;
use WalkaboutExt\Vpn\WireGuardKeygen;

// -------------------------------------------------------------------------
// 1. Bootstrap Walkabout Core & VPN Extension Autoloading
// -------------------------------------------------------------------------

$moduleRoot = dirname(__DIR__);
$coreCandidates = [
    dirname($moduleRoot, 3) . '/walkabout-src/app',
    dirname($moduleRoot, 2) . '/app',
    '/var/www/walkabout-dev/current/app',
];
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

spl_autoload_register(static function (string $class) use ($moduleRoot): void {
    $prefix = 'WalkaboutExt\\Vpn\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = $moduleRoot . '/src/' . $rel . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

// -------------------------------------------------------------------------
// 2. Minimal Test Harness & In-Memory Mock Driver
// -------------------------------------------------------------------------

$testsPassed = 0;
$testsFailed = 0;

function assertTrue(bool $cond, string $message): void
{
    global $testsPassed, $testsFailed;
    if ($cond) {
        $testsPassed++;
        return;
    }
    $testsFailed++;
    fwrite(STDERR, "  [FAIL] {$message}\n");
}

function assertSame(mixed $expected, mixed $actual, string $message): void
{
    if ($expected === $actual) {
        assertTrue(true, $message);
        return;
    }
    assertTrue(
        false,
        $message . ' (expected ' . var_export($expected, true) . ', got ' . var_export($actual, true) . ')'
    );
}

function assertThrows(callable $fn, string $expectedClass, ?int $expectedCode, string $message): void
{
    try {
        $fn();
        assertTrue(false, $message . ' (no exception thrown)');
    } catch (\Throwable $e) {
        $classOk = $e instanceof $expectedClass;
        $codeOk = $expectedCode === null || (int)$e->getCode() === $expectedCode;
        assertTrue(
            $classOk && $codeOk,
            $message . ' (got ' . get_class($e) . ' code=' . $e->getCode() . ': ' . $e->getMessage() . ')'
        );
    }
}

final class MockVpnDriver implements VpnDriverInterface
{
    public string $slug;
    public string $publicKey;
    public int $listenPort;
    public string $addressCidr;
    public bool $failMutations = false;
    public bool $failReads = false;

    /** @var list<array<string, mixed>> */
    public array $upserts = [];

    /** @var list<string> */
    public array $removed = [];

    /** @var list<string> */
    public array $paused = [];

    /** @var list<string> */
    public array $resumed = [];

    /** @var list<array<string, mixed>> */
    public array $livePeers = [];

    /** @var list<array<string, mixed>> */
    public array $pausedPeers = [];

    public string $receivedToken = '';

    public function __construct(string $slug, string $publicKey, int $listenPort = 51820, string $addressCidr = '10.66.66.1/24')
    {
        $this->slug = $slug;
        $this->publicKey = $publicKey;
        $this->listenPort = $listenPort;
        $this->addressCidr = $addressCidr;
    }

    public function health(): array
    {
        if ($this->failReads) {
            throw new RuntimeException("Mock gateway {$this->slug} offline");
        }
        return ['ok' => true, 'version' => '0.1.0', 'os' => 'linux', 'arch' => 'x86_64', 'uptime_secs' => 120];
    }

    public function status(): array
    {
        if ($this->failReads) {
            throw new RuntimeException("Mock gateway {$this->slug} offline");
        }
        return [
            'ok' => true,
            'interface' => 'wg0',
            'running' => true,
            'adopted' => false,
            'public_key' => $this->publicKey,
            'listen_port' => $this->listenPort,
            'address_cidr' => $this->addressCidr,
            'peer_count' => count($this->livePeers),
            'active_peer_count' => count(array_filter($this->livePeers, static fn (array $p): bool => !empty($p['online']))),
        ];
    }

    public function listPeers(): array
    {
        if ($this->failReads) {
            throw new RuntimeException("Mock gateway {$this->slug} offline");
        }
        return [
            'ok' => true,
            'interface' => 'wg0',
            'peers' => $this->livePeers,
            'paused_peers' => $this->pausedPeers,
        ];
    }

    public function adopt(): array
    {
        if ($this->failReads) {
            throw new RuntimeException("Mock gateway {$this->slug} offline");
        }
        return [
            'ok' => true,
            'adopted' => true,
            'interface' => 'wg0',
            'running' => true,
            'public_key' => $this->publicKey,
            'listen_port' => $this->listenPort,
            'address_cidr' => $this->addressCidr,
            'peers' => $this->livePeers,
            'paused_peers' => $this->pausedPeers,
        ];
    }

    public function upsertPeer(array $payload): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} mutation failed");
        }
        $this->upserts[] = $payload;
        return ['ok' => true, 'action' => 'upserted', 'public_key' => $payload['public_key']];
    }

    public function removePeer(string $publicKey): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} remove failed");
        }
        $this->removed[] = $publicKey;
        return ['ok' => true, 'action' => 'removed', 'public_key' => $publicKey];
    }

    public function pausePeer(string $publicKey): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} pause failed");
        }
        $this->paused[] = $publicKey;
        return ['ok' => true, 'action' => 'paused', 'public_key' => $publicKey];
    }

    public function resumePeer(string $publicKey): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} resume failed");
        }
        $this->resumed[] = $publicKey;
        return ['ok' => true, 'action' => 'resumed', 'public_key' => $publicKey];
    }

    public function syncPeers(array $peers, bool $prune = false): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} sync failed");
        }
        return ['ok' => true, 'synced' => count($peers), 'prune' => $prune];
    }

    public function listUpstreams(): array
    {
        if ($this->failReads) {
            throw new RuntimeException("Mock gateway {$this->slug} offline");
        }
        return [
            'ok' => true,
            'upstreams' => [],
            'routing' => [
                'rule_count' => 0,
                'resolved_v4_count' => 0,
                'resolved_v6_count' => 0,
                'last_refresh_at' => null,
                'nft_table' => 'walkabout_vpn_pbr',
            ],
        ];
    }

    public function upsertUpstream(array $payload): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} upstream upsert failed");
        }
        return ['ok' => true, 'upstream' => ['slug' => (string)($payload['slug'] ?? '')]];
    }

    public function removeUpstream(string $slug): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} upstream remove failed");
        }
        return ['ok' => true, 'removed' => $slug];
    }

    public function syncRoutingRules(array $rules): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} routing sync failed");
        }
        return [
            'ok' => true,
            'applied_rules' => count($rules),
            'resolved_v4_count' => 0,
            'resolved_v6_count' => 0,
            'warnings' => [],
        ];
    }
}

// -------------------------------------------------------------------------
// 3. Setup Temp Workspace & Portable Database (DinkyDB Embedded or SQLite)
// -------------------------------------------------------------------------

$tmpDir = sys_get_temp_dir() . '/walkabout-vpn-test-' . bin2hex(random_bytes(6));
mkdir($tmpDir . '/config', 0750, true);
mkdir($tmpDir . '/storage', 0750, true);

$dinkyCaps = class_exists(DinkyConnection::class) ? DinkyConnection::detectCapabilities() : ['embedded_ready' => false];
$useDinky = !empty($dinkyCaps['embedded_ready']);
if (!$useDinky && !extension_loaded('pdo_sqlite')) {
    fwrite(STDERR, "FAIL: Neither DinkyDB FFI nor pdo_sqlite is available.\n");
    exit(1);
}

$dbPath = $tmpDir . '/storage/' . ($useDinky ? 'test.dinky' : 'test.sqlite');
$dbCfg = $useDinky
    ? ['driver' => 'dinkydb', 'mode' => 'embedded', 'path' => $dbPath]
    : ['driver' => 'sqlite', 'path' => $dbPath];

Config::reset();
Config::setRootDir($tmpDir);
Config::load([
    'app' => [
        'name' => 'Walkabout Test',
        'url' => 'https://example.test',
        'secret_key' => str_repeat('test-key-', 6),
    ],
    'db' => $dbCfg,
]);

Database::disconnect();
$conn = Database::connect($dbCfg);

$execSqlStatements = static function (\PDO|DinkyConnection $db, string $sql): void {
    foreach (explode(';', $sql) as $stmt) {
        $lines = array_filter(
            explode("\n", $stmt),
            static fn (string $l): bool => !str_starts_with(ltrim($l), '--')
        );
        $clean = trim(implode("\n", $lines));
        if ($clean !== '') {
            $db->exec($clean);
        }
    }
};

$pkDef = $useDinky ? 'INTEGER PRIMARY KEY AUTO_INCREMENT' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
$execSqlStatements($conn, <<<SQL
CREATE TABLE users (
    id {$pkDef},
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL DEFAULT '',
    display_name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'user',
    is_active INTEGER NOT NULL DEFAULT 1,
    is_admin INTEGER NOT NULL DEFAULT 0,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    language TEXT NOT NULL DEFAULT 'en'
);
CREATE TABLE privileges (
    id {$pkDef},
    slug TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL
);
CREATE TABLE user_privileges (
    user_id INTEGER NOT NULL,
    privilege_id INTEGER NOT NULL
);
CREATE TABLE privilege_groups (
    id {$pkDef},
    name TEXT NOT NULL
);
CREATE TABLE privilege_group_items (
    group_id INTEGER NOT NULL,
    privilege_id INTEGER NOT NULL
);
CREATE TABLE user_privilege_groups (
    user_id INTEGER NOT NULL,
    group_id INTEGER NOT NULL
);
CREATE TABLE system_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
SQL);

$migrationFile = $moduleRoot . '/migrations/' . ($useDinky ? '0001_vpn.dinky.sql' : '0001_vpn.sqlite.sql');
$migrationSql = file_get_contents($migrationFile);
assertTrue(is_string($migrationSql) && $migrationSql !== '', 'Loaded VPN migration: ' . basename($migrationFile));
$execSqlStatements($conn, (string)$migrationSql);

$v2MigrationFile = $moduleRoot . '/migrations/0002_vpn_v2.php';
assertTrue(is_file($v2MigrationFile), 'Found 0002_vpn_v2.php migration');
require_once $v2MigrationFile;
assertTrue(class_exists(\WalkaboutExt\Vpn\Migrations\VpnV2::class), 'Loaded WalkaboutExt\\Vpn\\Migrations\\VpnV2');
(new \WalkaboutExt\Vpn\Migrations\VpnV2($conn))->up();
// Verify idempotency by running up() a second time.
(new \WalkaboutExt\Vpn\Migrations\VpnV2($conn))->up();

// Seed test users and privileges.
$execSqlStatements($conn, "
    INSERT INTO users (id, username, email, display_name, is_active, is_admin) VALUES (1, 'admin', 'admin@example.test', 'Admin User', 1, 1);
    INSERT INTO users (id, username, email, display_name, is_active, is_admin) VALUES (2, 'alice', 'alice@example.test', 'Alice', 1, 0);
    INSERT INTO users (id, username, email, display_name, is_active, is_admin) VALUES (3, 'bob', 'bob@example.test', 'Bob', 1, 0);
    INSERT INTO users (id, username, email, display_name, is_active, is_admin) VALUES (4, 'carol', 'carol@example.test', 'Carol', 1, 0);
    INSERT INTO privileges (id, slug, name) VALUES (1, 'vpn_split', 'Split-Tunnel VPN');
    INSERT INTO privileges (id, slug, name) VALUES (2, 'vpn_full', 'Full-Tunnel VPN');
    INSERT INTO privileges (id, slug, name) VALUES (3, 'vpn_admin', 'VPN Admin');
    INSERT INTO user_privileges (user_id, privilege_id) VALUES (2, 1);
    INSERT INTO user_privileges (user_id, privilege_id) VALUES (2, 2);
    INSERT INTO user_privileges (user_id, privilege_id) VALUES (3, 1);
");

// -------------------------------------------------------------------------
// 4. Test QrSvg
// -------------------------------------------------------------------------

echo "Running QrSvg tests...\n";
$svgShort = QrSvg::render('https://example.test/vpn');
assertTrue(str_starts_with($svgShort, '<svg '), 'QrSvg outputs SVG element');
assertTrue(str_contains($svgShort, 'xmlns="http://www.w3.org/2000/svg"'), 'QrSvg includes XML namespace');
assertTrue(str_contains($svgShort, '<path '), 'QrSvg emits compact path element');

$longPayload = str_repeat("[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", 12);
$svgLong = QrSvg::render($longPayload);
assertTrue(str_contains($svgLong, '<svg ') && str_contains($svgLong, '</svg>'), 'QrSvg handles ~900-byte payload cleanly');
assertThrows(static fn () => QrSvg::render(''), InvalidArgumentException::class, null, 'QrSvg rejects empty payload');

// -------------------------------------------------------------------------
// 5. Test WireGuardKeygen
// -------------------------------------------------------------------------

echo "Running WireGuardKeygen tests...\n";
$kp = WireGuardKeygen::generateKeypair();
assertTrue(WireGuardKeygen::isValidKey($kp['private_key']), 'Generated private_key is valid');
assertTrue(WireGuardKeygen::isValidKey($kp['public_key']), 'Generated public_key is valid');
assertTrue(WireGuardKeygen::isValidKey($kp['preshared_key']), 'Generated preshared_key is valid');
assertSame($kp['public_key'], WireGuardKeygen::derivePublicKey($kp['private_key']), 'derivePublicKey matches generateKeypair');

assertTrue(!WireGuardKeygen::isValidKey('not-a-key'), 'Rejects invalid key');
assertTrue(WireGuardKeygen::isValidCidr('10.66.66.0/24'), 'Accepts valid IPv4 CIDR');
assertTrue(!WireGuardKeygen::isValidCidr('10.66.66.0/99'), 'Rejects invalid prefix CIDR');
assertTrue(WireGuardKeygen::isValidInterfaceName('wg0'), 'Accepts wg0 interface name');
assertTrue(!WireGuardKeygen::isValidInterfaceName('wg0;rm -rf /'), 'Rejects shell metachar interface name');

assertSame('10.66.67.2', WireGuardKeygen::mapIpToSubnet('10.66.66.2', '10.66.67.0/24'), 'mapIpToSubnet maps host .2 to secondary /24');
assertSame('10.66.67.42', WireGuardKeygen::mapIpToSubnet('10.66.66.42/32', '10.66.67.0/24'), 'mapIpToSubnet strips /32 and maps host .42');

$gwServerKeys = WireGuardKeygen::generateKeypair();
$gw2ServerKeys = WireGuardKeygen::generateKeypair();

$sampleGw = [
    'server_public_key' => $gwServerKeys['public_key'],
    'endpoint_host' => 'vpn.example.test',
    'listen_port' => 51820,
    'subnet_cidr' => '10.66.66.0/24',
    'dns_servers' => '10.66.66.1',
    'split_allowed_ips' => '192.168.0.0/16',
];
$androidSplitConf = WireGuardKeygen::renderClientConfig($sampleGw, [
    'assigned_ip' => '10.66.66.2',
    'tunnel_mode' => 'split',
    'device_type' => 'android',
    'exclude_android_auto' => 1,
], $kp['private_key'], $kp['preshared_key']);

assertTrue(str_contains($androidSplitConf, 'ExcludedApplications = com.google.android.projection.gearhead'), 'Android split config includes Android Auto bypass');
assertTrue(str_contains($androidSplitConf, 'PersistentKeepalive = 25'), 'Client config includes PersistentKeepalive = 25');
assertTrue(str_contains($androidSplitConf, '192.168.0.0/16') && !str_contains($androidSplitConf, '0.0.0.0/0'), 'Split mode routes LAN CIDRs without 0.0.0.0/0');

$androidNoAaFullConf = WireGuardKeygen::renderClientConfig($sampleGw, [
    'assigned_ip' => '10.66.66.2',
    'tunnel_mode' => 'full',
    'device_type' => 'android',
    'exclude_android_auto' => 0,
], $kp['private_key'], $kp['preshared_key']);
assertTrue(!str_contains($androidNoAaFullConf, 'ExcludedApplications'), 'Omits ExcludedApplications when exclude_android_auto = 0');
assertTrue(str_contains($androidNoAaFullConf, 'AllowedIPs = 0.0.0.0/0, ::/0'), 'Full mode emits 0.0.0.0/0, ::/0');

// -------------------------------------------------------------------------
// 6. Test MultiGatewayCoordinator HA Fan-Out & Telemetry Merge
// -------------------------------------------------------------------------

echo "Running MultiGatewayCoordinator HA tests...\n";
$repo = new VpnRepository($conn);
$primaryGw = $repo->saveGateway([
    'slug' => 'primary',
    'name' => 'Primary Gateway',
    'role' => 'primary',
    'mode' => 'local',
    'transport_target' => 'unix:///run/walkabout-vpn/control.sock',
    'interface_name' => 'wg0',
    'endpoint_host' => 'gw1.example.test',
    'listen_port' => 51820,
    'subnet_cidr' => '10.66.66.0/24',
    'dns_servers' => '10.66.66.1',
    'split_allowed_ips' => '192.168.0.0/16',
    'server_public_key' => $gwServerKeys['public_key'],
    'is_enabled' => 1,
]);
$secondaryBearer = 'unit-test-bearer-' . str_repeat('0', 12);
$secondaryGw = $repo->saveGateway([
    'slug' => 'secondary',
    'name' => 'Secondary Gateway',
    'role' => 'secondary',
    'mode' => 'remote',
    'transport_target' => 'https://gw2.example.test:8443',
    'bearer_token' => $secondaryBearer,
    'interface_name' => 'wg0',
    'endpoint_host' => 'gw2.example.test',
    'listen_port' => 51820,
    'subnet_cidr' => '10.66.67.0/24',
    'dns_servers' => '10.66.67.1',
    'split_allowed_ips' => '192.168.0.0/16',
    'server_public_key' => $gw2ServerKeys['public_key'],
    'is_enabled' => 1,
]);

assertTrue(str_starts_with((string)$secondaryGw['token_encrypted'], 'v2:'), 'Gateway bearer token encrypted with Crypto v2 envelope');
$sanitizedSecondary = VpnRepository::sanitizeGatewayForView($secondaryGw);
assertTrue(!array_key_exists('token_encrypted', $sanitizedSecondary) && $sanitizedSecondary['has_token'] === true, 'sanitizeGatewayForView masks token_encrypted and sets has_token');

// Updating gateway without bearer_token preserves encrypted token.
$secondaryUpdated = $repo->saveGateway([
    'id' => $secondaryGw['id'],
    'name' => 'Secondary HA Gateway',
    'bearer_token' => '',
]);
assertSame($secondaryGw['token_encrypted'], $secondaryUpdated['token_encrypted'], 'Blank bearer_token preserves existing encrypted token');

$mockPrimary = new MockVpnDriver('primary', $gwServerKeys['public_key'], 51820, '10.66.66.1/24');
$mockSecondary = new MockVpnDriver('secondary', $gw2ServerKeys['public_key'], 51820, '10.66.67.1/24');

$drivers = [
    'primary' => $mockPrimary,
    'secondary' => $mockSecondary,
];
$driverFactory = static function (array $gw, string $token) use ($drivers, $mockPrimary, $mockSecondary): VpnDriverInterface {
    $slug = (string)($gw['slug'] ?? 'primary');
    $drv = $drivers[$slug] ?? ((($gw['mode'] ?? 'local') === 'remote') ? $mockSecondary : $mockPrimary);
    $drv->receivedToken = $token;
    return $drv;
};

$coord = new MultiGatewayCoordinator($repo->listGateways(true), $driverFactory);
$fanoutRes = $coord->upsertPeer([
    'public_key' => $kp['public_key'],
    'preshared_key' => $kp['preshared_key'],
    'allowed_ips' => ['10.66.66.2/32'],
    'persistent_keepalive' => 25,
    'comment' => 'ha-test-peer',
]);
assertTrue($fanoutRes['ok'] && $fanoutRes['all_ok'], 'MultiGatewayCoordinator fans out upsertPeer to both gateways');
assertSame($secondaryBearer, $mockSecondary->receivedToken, 'Coordinator decrypts and supplies remote bearer token');
assertSame(['10.66.66.2/32'], $mockPrimary->upserts[0]['allowed_ips'], 'Primary receives 10.66.66.2/32');
assertSame(['10.66.67.2/32'], $mockSecondary->upserts[0]['allowed_ips'], 'Secondary automatically receives mapped 10.66.67.2/32');

// Merged telemetry: freshest handshake, online-on-any, summed RX/TX.
$mockPrimary->livePeers = [[
    'public_key' => $kp['public_key'],
    'has_preshared_key' => true,
    'endpoint' => '203.0.113.10:51820',
    'allowed_ips' => ['10.66.66.2/32'],
    'latest_handshake' => 1700000100,
    'rx_bytes' => 1000,
    'tx_bytes' => 2000,
    'online' => false,
]];
$mockSecondary->livePeers = [[
    'public_key' => $kp['public_key'],
    'has_preshared_key' => true,
    'endpoint' => '203.0.113.11:51820',
    'allowed_ips' => ['10.66.67.2/32'],
    'latest_handshake' => 1700000500,
    'rx_bytes' => 3000,
    'tx_bytes' => 4000,
    'online' => true,
]];
$merged = $coord->listPeers();
assertTrue($merged['ok'] && $merged['all_ok'], 'listPeers succeeds across both gateways');
$mergedPeer = $merged['peers_by_key'][$kp['public_key']] ?? null;
assertTrue(is_array($mergedPeer), 'Merged telemetry contains peer entry');
assertSame(true, $mergedPeer['online'] ?? null, 'Merged telemetry marks peer online if online on ANY gateway');
assertSame(1700000500, $mergedPeer['latest_handshake'] ?? null, 'Merged telemetry picks freshest handshake');
assertSame(4000, $mergedPeer['rx_bytes'] ?? null, 'Merged telemetry sums rx_bytes across gateways');
assertSame(6000, $mergedPeer['tx_bytes'] ?? null, 'Merged telemetry sums tx_bytes across gateways');

// Partial failure isolation.
$mockSecondary->failMutations = true;
$partialRes = $coord->pausePeer($kp['public_key']);
assertTrue($partialRes['ok'] && !$partialRes['all_ok'], 'Partial failure succeeds on primary and reports all_ok=false');
assertTrue(count($partialRes['warnings']) === 1, 'Partial failure reports secondary warning');
$mockSecondary->failMutations = false;

// Reset mock tracking before VpnService tests.
$mockPrimary->upserts = [];
$mockPrimary->removed = [];
$mockPrimary->paused = [];
$mockPrimary->resumed = [];
$mockPrimary->livePeers = [];
$mockSecondary->upserts = [];
$mockSecondary->removed = [];
$mockSecondary->paused = [];
$mockSecondary->resumed = [];
$mockSecondary->livePeers = [];

// -------------------------------------------------------------------------
// 7. Test VpnService Lifecycle, Rotation Drift Fix, Anti-IDOR & Device Cap
// -------------------------------------------------------------------------

echo "Running VpnService lifecycle, rotation, anti-IDOR, and cap tests...\n";
$repo->saveSettings(['max_devices_per_user' => '2']);
$service = new VpnService($repo, $driverFactory);

$eventsFired = [];
EventBus::reset();
EventBus::listen('vpn.peers_changed', static function (array $payload) use (&$eventsFired): void {
    $eventsFired[] = $payload;
});

$alice = $repo->findUserById(2);
$bob = $repo->findUserById(3);
$admin = $repo->findUserById(1);
assertTrue($alice !== null && $bob !== null && $admin !== null, 'Test users loaded');

// Split-only Bob cannot create a full-tunnel peer.
assertThrows(
    static fn () => $service->createPeer($bob, [
        'display_label' => 'Bob Laptop',
        'device_type' => 'linux',
        'tunnel_mode' => 'full',
    ], false, false, true),
    RuntimeException::class,
    403,
    'Split-only user is forbidden from creating full-tunnel peer'
);

// Alice creates her first Android split peer.
$created1 = $service->createPeer($alice, [
    'display_label' => 'Phone',
    'device_type' => 'android',
    'tunnel_mode' => 'split',
    'exclude_android_auto' => true,
], false, true, true);

assertSame('alice-phone', $created1['peer']['peer_name'], 'Slugger creates alice-phone');
assertSame('10.66.66.2', $created1['peer']['assigned_ip'], 'Allocator assigns first host .2');
assertTrue(str_contains($created1['config_primary'], 'Address = 10.66.66.2/32'), 'Primary config contains .66.2');
assertTrue(str_contains((string)$created1['config_secondary'], 'Address = 10.66.67.2/32'), 'Secondary config maps IP to .67.2');
assertTrue(str_contains($created1['qr_svg_primary'], '<svg '), 'Primary QR SVG rendered');
assertTrue(str_contains((string)$created1['qr_svg_secondary'], '<svg '), 'Secondary QR SVG rendered');
assertTrue(!array_key_exists('private_key', $created1['peer']), 'Private key is never stored on peer record');

// Alice creates a second peer with same label -> collision-safe slugger appends -2.
$created2 = $service->createPeer($alice, [
    'display_label' => 'Phone',
    'device_type' => 'ios',
    'tunnel_mode' => 'split',
], false, true, true);
assertSame('alice-phone-2', $created2['peer']['peer_name'], 'Collision-safe slugger creates alice-phone-2');
assertSame('10.66.66.3', $created2['peer']['assigned_ip'], 'Allocator assigns next host .3');

// 3rd device hits device cap (max_devices_per_user = 2).
assertThrows(
    static fn () => $service->createPeer($alice, [
        'display_label' => 'Tablet',
        'device_type' => 'ios',
        'tunnel_mode' => 'split',
    ], false, true, true),
    RuntimeException::class,
    409,
    'Device cap enforces max_devices_per_user=2 with 409 conflict'
);

// Anti-IDOR: Bob cannot rotate, pause, resume, or delete Alice's peer.
$alicePeerId = (int)$created1['peer']['id'];
assertThrows(
    static fn () => $service->rotatePeer($alicePeerId, $bob, ['display_label' => 'Hijacked'], false, false),
    RuntimeException::class,
    403,
    'Anti-IDOR blocks Bob from rotating Alice peer'
);
assertThrows(
    static fn () => $service->pausePeer($alicePeerId, $bob, false),
    RuntimeException::class,
    403,
    'Anti-IDOR blocks Bob from pausing Alice peer'
);
assertThrows(
    static fn () => $service->deletePeer($alicePeerId, $bob, false),
    RuntimeException::class,
    403,
    'Anti-IDOR blocks Bob from deleting Alice peer'
);

// Rotate peer changing tunnel_mode split -> full & exclude_android_auto 1 -> 0:
// MUST rotate public_key so client config NEVER drifts from DB!
$oldPubKey = (string)$created1['peer']['public_key'];
$rotated = $service->rotatePeer($alicePeerId, $alice, [
    'tunnel_mode' => 'full',
    'exclude_android_auto' => false,
    'display_label' => 'Phone Full',
], false, true);

assertTrue($rotated['peer']['public_key'] !== $oldPubKey, 'Rotating with tunnel_mode change always generates a new public_key');
assertSame('full', $rotated['peer']['tunnel_mode'], 'Rotated peer persists tunnel_mode=full');
assertSame(0, $rotated['peer']['exclude_android_auto'], 'Rotated peer persists exclude_android_auto=0');
assertTrue(str_contains($rotated['config_primary'], 'AllowedIPs = 0.0.0.0/0, ::/0'), 'Fresh rotated config reflects full-tunnel AllowedIPs');
assertTrue(!str_contains($rotated['config_primary'], 'ExcludedApplications'), 'Fresh rotated config omits ExcludedApplications');
assertTrue(in_array($oldPubKey, $mockPrimary->removed, true), 'Old public key removed from primary gateway during rotate');
assertTrue(in_array($oldPubKey, $mockSecondary->removed, true), 'Old public key removed from secondary gateway during rotate');

// Pause, Resume, Delete peer.
$pausedRes = $service->pausePeer($alicePeerId, $alice, false);
assertSame(1, $pausedRes['peer']['is_paused'], 'pausePeer sets is_paused=1');
assertTrue(in_array($rotated['peer']['public_key'], $mockPrimary->paused, true), 'pausePeer notifies primary daemon');

$resumedRes = $service->resumePeer($alicePeerId, $alice, false);
assertSame(0, $resumedRes['peer']['is_paused'], 'resumePeer sets is_paused=0');
assertTrue(in_array($rotated['peer']['public_key'], $mockPrimary->resumed, true), 'resumePeer notifies primary daemon');

$delRes = $service->deletePeer((int)$created2['peer']['id'], $alice, false);
assertTrue($delRes['deleted'] === true, 'deletePeer deletes peer from DB');
assertSame(null, $repo->findPeerById((int)$created2['peer']['id']), 'Deleted peer no longer in DB');
assertTrue(count($eventsFired) >= 5, 'EventBus vpn.peers_changed fired for peer lifecycle events');

// -------------------------------------------------------------------------
// 8. Test Non-Destructive Adopt & Assign Owner
// -------------------------------------------------------------------------

echo "Running non-destructive adopt and owner assignment tests...\n";
$adoptedKey1 = WireGuardKeygen::generateKeypair()['public_key'];
$adoptedKey2 = WireGuardKeygen::generateKeypair()['public_key'];

$mockPrimary->livePeers = [
    [
        'public_key' => $adoptedKey1,
        'has_preshared_key' => true,
        'allowed_ips' => ['10.66.66.20/32'],
        'comment' => 'living-room-tv',
        'online' => true,
        'latest_handshake' => 1700000900,
        'rx_bytes' => 500,
        'tx_bytes' => 700,
    ],
];
$mockPrimary->pausedPeers = [
    [
        'public_key' => $adoptedKey2,
        'allowed_ips' => ['10.66.66.21/32'],
        'comment' => 'spare-laptop',
        'paused_at' => 1700000800,
    ],
];

$adoptDry = $service->adoptGateway((int)$primaryGw['id'], true);
assertSame(2, $adoptDry['imported_count'], 'Dry-run adopt previews 2 unknown peers');
assertSame(null, $repo->findPeerByPublicKey($adoptedKey1), 'Dry-run adopt does not mutate DB');

$adoptReal = $service->adoptGateway((int)$primaryGw['id'], false);
assertSame(2, $adoptReal['imported_count'], 'Real adopt imports 2 unknown peers');
$adoptedPeer1 = $repo->findPeerByPublicKey($adoptedKey1);
$adoptedPeer2 = $repo->findPeerByPublicKey($adoptedKey2);
assertTrue($adoptedPeer1 !== null && $adoptedPeer1['user_id'] === null, 'Adopted peer 1 starts unassigned');
assertSame('10.66.66.20', $adoptedPeer1['assigned_ip'], 'Adopted peer 1 preserves IP 10.66.66.20');
assertTrue($adoptedPeer2 !== null && $adoptedPeer2['is_paused'] === 1, 'Adopted paused peer 2 preserves is_paused=1');

// Second adopt is idempotent.
$adoptRepeat = $service->adoptGateway((int)$primaryGw['id'], false);
assertSame(0, $adoptRepeat['imported_count'], 'Repeated adopt imports 0 duplicates');
assertSame(2, $adoptRepeat['existing_count'], 'Repeated adopt counts 2 existing peers');

// Admin assigns adopted peer to Bob.
$assigned = $service->assignPeerOwner((int)$adoptedPeer1['id'], 3);
assertSame(3, $assigned['user_id'], 'Admin assigns adopted peer to Bob');

// -------------------------------------------------------------------------
// 9. Test Generic Legacy Database Importer
// -------------------------------------------------------------------------

echo "Running legacy database importer tests...\n";
$legacyDbPath = $tmpDir . '/storage/' . ($useDinky ? 'legacy.dinky' : 'legacy.sqlite');
$legacyConn = Database::createConnection(
    $useDinky
        ? ['driver' => 'dinkydb', 'mode' => 'embedded', 'path' => $legacyDbPath]
        : ['driver' => 'sqlite', 'path' => $legacyDbPath]
);
$execSqlStatements($legacyConn, <<<SQL
CREATE TABLE users (
    id {$pkDef},
    username TEXT NOT NULL,
    email TEXT NOT NULL
);
CREATE TABLE vpn_peers (
    id {$pkDef},
    user_id INTEGER,
    device_name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    assigned_ip TEXT NOT NULL,
    tunnel_mode TEXT NOT NULL DEFAULT 'split',
    is_revoked INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL
);
CREATE TABLE vpn_settings (
    setting_key TEXT PRIMARY KEY,
    setting_value TEXT NOT NULL
);
SQL);

$legKey1 = WireGuardKeygen::generateKeypair()['public_key'];
$legKey2 = WireGuardKeygen::generateKeypair()['public_key'];
$legKeyRevoked = WireGuardKeygen::generateKeypair()['public_key'];

$execSqlStatements($legacyConn, "
    INSERT INTO users (id, username, email) VALUES (10, 'alice', 'alice@example.test');
    INSERT INTO users (id, username, email) VALUES (11, 'unknown_old', 'unknown@example.test');
");
$legacyConn->prepare(
    "INSERT INTO vpn_peers (user_id, device_name, public_key, assigned_ip, tunnel_mode, is_revoked, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
)->execute([10, 'Pixel 9 Pro', $legKey1, '10.66.66.50/32', 'full', 0, '2026-01-01 00:00:00']);
$legacyConn->prepare(
    "INSERT INTO vpn_peers (user_id, device_name, public_key, assigned_ip, tunnel_mode, is_revoked, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
)->execute([11, 'Guest Laptop', $legKey2, '10.66.66.51', 'split', 0, '2026-01-02 00:00:00']);
$legacyConn->prepare(
    "INSERT INTO vpn_peers (user_id, device_name, public_key, assigned_ip, tunnel_mode, is_revoked, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)"
)->execute([10, 'Old Revoked', $legKeyRevoked, '10.66.66.52', 'split', 1, '2025-12-01 00:00:00']);
$legacyConn->exec("INSERT INTO vpn_settings (setting_key, setting_value) VALUES ('home_wifi_ssid', 'ExampleHomeWiFi')");
if ($legacyConn instanceof DinkyConnection) {
    $legacyConn->close();
}
$legacyConn = null;

$impDry = $service->importLegacyDatabase($legacyDbPath, true);
assertSame($useDinky ? 'dinkydb-embedded' : 'sqlite', $impDry['source_driver'], 'Legacy importer detects source driver');
assertSame(3, $impDry['peers_found'], 'Legacy dry-run finds 3 legacy rows');
assertSame(2, $impDry['peers_imported'], 'Legacy dry-run previews 2 active peers');
assertSame(1, $impDry['peers_skipped_revoked'], 'Legacy dry-run skips 1 revoked peer');
assertSame(null, $repo->findPeerByPublicKey($legKey1), 'Legacy dry-run leaves target DB untouched');

$impReal = $service->importLegacyDatabase($legacyDbPath, false);
assertSame(2, $impReal['peers_imported'], 'Legacy import inserts 2 active peers');
$importedAlicePeer = $repo->findPeerByPublicKey($legKey1);
assertTrue($importedAlicePeer !== null && $importedAlicePeer['user_id'] === 2, 'Legacy peer mapped to Alice by username');
assertSame('android', $importedAlicePeer['device_type'], 'Legacy Pixel device inferred as android');
assertSame('10.66.66.50', $importedAlicePeer['assigned_ip'], 'Legacy IP stripped of /32');
$importedUnmapped = $repo->findPeerByPublicKey($legKey2);
assertTrue($importedUnmapped !== null && $importedUnmapped['user_id'] === null, 'Unknown legacy user imports cleanly as unassigned');
assertSame('ExampleHomeWiFi', $repo->getSetting('home_wifi_ssid'), 'Legacy vpn_settings imported');

// Second import is idempotent.
$impRepeat = $service->importLegacyDatabase($legacyDbPath, false);
assertSame(0, $impRepeat['peers_imported'], 'Repeated legacy import is idempotent (0 new)');
assertSame(2, $impRepeat['peers_existing'], 'Repeated legacy import reports 2 existing');

// Regression: legacy schema using `vpn_ip` column + distinct fallback IPs during `--dry-run`.
$legacyVpnIpPath = $tmpDir . '/storage/' . ($useDinky ? 'legacy-vpn-ip.dinky' : 'legacy-vpn-ip.sqlite');
$legacyVpnIpConn = Database::createConnection(
    $useDinky
        ? ['driver' => 'dinkydb', 'mode' => 'embedded', 'path' => $legacyVpnIpPath]
        : ['driver' => 'sqlite', 'path' => $legacyVpnIpPath]
);
$execSqlStatements($legacyVpnIpConn, <<<SQL
CREATE TABLE users (
    id {$pkDef},
    username TEXT NOT NULL,
    email TEXT NOT NULL
);
CREATE TABLE vpn_peers (
    id {$pkDef},
    user_id INTEGER,
    device_name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    vpn_ip TEXT NOT NULL DEFAULT '',
    tunnel_mode TEXT NOT NULL DEFAULT 'split',
    created_at TEXT NOT NULL
);
SQL);
$vpnIpKey1 = WireGuardKeygen::generateKeypair()['public_key'];
$vpnIpKey2 = WireGuardKeygen::generateKeypair()['public_key'];
$vpnIpKey3 = WireGuardKeygen::generateKeypair()['public_key'];
$vpnIpKey4 = WireGuardKeygen::generateKeypair()['public_key'];
$execSqlStatements($legacyVpnIpConn, "INSERT INTO users (id, username, email) VALUES (20, 'alice', 'alice@example.test');");
$insVpnIp = $legacyVpnIpConn->prepare(
    "INSERT INTO vpn_peers (user_id, device_name, public_key, vpn_ip, tunnel_mode, created_at) VALUES (?, ?, ?, ?, ?, ?)"
);
$insVpnIp->execute([20, 'Pixel A', $vpnIpKey1, '10.66.66.60', 'split', '2026-01-03 00:00:00']);
$insVpnIp->execute([20, 'Pixel B', $vpnIpKey2, '10.66.66.61/32', 'full', '2026-01-04 00:00:00']);
$insVpnIp->execute([20, 'Fallback A', $vpnIpKey3, '', 'split', '2026-01-05 00:00:00']);
$insVpnIp->execute([20, 'Fallback B', $vpnIpKey4, '', 'split', '2026-01-06 00:00:00']);
if ($legacyVpnIpConn instanceof DinkyConnection) {
    $legacyVpnIpConn->close();
}
$legacyVpnIpConn = null;

$impVpnIpDry = $service->importLegacyDatabase($legacyVpnIpPath, true);
assertSame(4, $impVpnIpDry['peers_imported'], 'Legacy vpn_ip dry-run previews all 4 peers');
$dryIps = array_map(static fn (array $d): string => (string)($d['assigned_ip'] ?? ''), $impVpnIpDry['peer_details']);
assertSame('10.66.66.60', $dryIps[0] ?? null, 'Legacy dry-run preserves vpn_ip 10.66.66.60');
assertSame('10.66.66.61', $dryIps[1] ?? null, 'Legacy dry-run preserves and strips vpn_ip 10.66.66.61/32');
assertTrue(
    ($dryIps[2] ?? '') !== '' && ($dryIps[3] ?? '') !== '' && $dryIps[2] !== $dryIps[3],
    'Legacy dry-run assigns distinct fallback IPs without duplicating across peers'
);
$dryNames = array_map(static fn (array $d): string => (string)($d['peer_name'] ?? ''), $impVpnIpDry['peer_details']);
assertSame(count($dryNames), count(array_unique($dryNames)), 'Legacy dry-run assigns distinct peer names');

// -------------------------------------------------------------------------
// 10. Test EventBus Hooks (`module.access.changed`, `user.deleted`, `bootstrap.php`)
// -------------------------------------------------------------------------

echo "Running bootstrap and lifecycle hook tests...\n";
// Test module.access.changed: remove Bob's vpn_split privilege, verify his assigned peer is paused!
$bobPeerBefore = $repo->findPeerByPublicKey($adoptedKey1);
assertSame(0, $bobPeerBefore['is_paused'], 'Bob peer starts active before privilege revocation');
$conn->exec('DELETE FROM user_privileges WHERE user_id = 3');
$revResult = $service->handleModuleAccessChanged(['module' => 'vpn', 'user_id' => 3, 'privileges' => []]);
assertSame(1, $revResult['affected_peers'], 'module.access.changed pauses Bob peer when all VPN privileges removed');
$bobPeerAfter = $repo->findPeerByPublicKey($adoptedKey1);
assertSame(1, $bobPeerAfter['is_paused'], 'Bob peer marked is_paused=1 after privilege loss');

// Also verify `slug => 'vpn'` payload alias works and Alice (who still has vpn_split/vpn_full) is unaffected.
$aliceCheck = $service->handleModuleAccessChanged(['slug' => 'vpn', 'user_id' => 2]);
assertSame(0, $aliceCheck['affected_peers'], 'Users retaining VPN privileges are not paused');

// Test user.deleted revokes and deletes all peers for Alice.
$alicePeersBefore = count($repo->listPeersByUser(2));
assertTrue($alicePeersBefore >= 2, 'Alice owns at least 2 peers before user.deleted');
$delUserRes = $service->revokeUserPeers(2, true);
assertSame($alicePeersBefore, $delUserRes['affected'], 'revokeUserPeers removes all of Alice peers');
assertSame(0, count($repo->listPeersByUser(2)), 'Alice has 0 peers left in DB after user.deleted');

// Load bootstrap.php and verify nav/settings/scheduler hooks.
EventBus::reset();
require $moduleRoot . '/bootstrap.php';

$cmdItems = EventBus::apply('nav.command_palette', []);
assertTrue(is_array($cmdItems) && count($cmdItems) === 1 && $cmdItems[0]['url'] === '/vpn', 'bootstrap registers nav.command_palette');

$settingsTabs = EventBus::apply('admin.settings.tabs', []);
assertSame([], $settingsTabs, 'bootstrap does not add redundant stub tab to Core admin.settings.tabs');

$tasksDisabled = EventBus::apply('scheduler.tasks', []);
assertSame([], $tasksDisabled, 'scheduler.tasks omits DDNS task when ddns_enabled=0');

$repo->saveSettings(['ddns_enabled' => '1', 'ddns_hostname' => 'vpn.example.test', 'ddns_provider' => 'cloudflare']);
$tasksEnabled = EventBus::apply('scheduler.tasks', []);
assertTrue(count($tasksEnabled) === 1 && $tasksEnabled[0]['key'] === 'vpn:ddns-sync', 'scheduler.tasks registers vpn:ddns-sync when enabled');

// -------------------------------------------------------------------------
// 11. Test VpnController (Auth, CSRF, No-Store Headers, Masked Gateway Tokens)
// -------------------------------------------------------------------------

echo "Running VpnController auth, CSRF, and header tests...\n";
$validCsrf = bin2hex(random_bytes(32));
$_SESSION['_walkabout_csrf_token'] = $validCsrf;

$lastJson = null;
$captureJson = static function (int $status, array $payload, array $headers) use (&$lastJson): void {
    $lastJson = ['status' => $status, 'payload' => $payload, 'headers' => $headers];
};
$lastView = null;
$captureView = static function (string $view, array $data, int $status) use (&$lastView): void {
    $lastView = ['view' => $view, 'data' => $data, 'status' => $status];
};

// 11a. Unauthenticated POST -> 401.
$ctrlAnon = new VpnController(
    $service,
    $captureJson,
    $captureView,
    static fn (): ?array => null,
    static fn (string $s): bool => false,
    static fn (): array => ['display_label' => 'Anon'],
    static fn (): ?string => $validCsrf
);
$ctrlAnon->createPeer();
assertSame(401, $lastJson['status'] ?? null, 'Unauthenticated POST /vpn/peers returns 401');

// 11b. Authenticated user with invalid CSRF -> 403.
$ctrlBadCsrf = new VpnController(
    $service,
    $captureJson,
    $captureView,
    static fn (): ?array => $alice,
    static fn (string $s): bool => in_array($s, ['vpn_split', 'vpn_full'], true),
    static fn (): array => ['display_label' => 'Laptop', 'device_type' => 'linux', 'tunnel_mode' => 'split'],
    static fn (): ?string => 'invalid-csrf-token'
);
$ctrlBadCsrf->createPeer();
assertSame(403, $lastJson['status'] ?? null, 'Invalid CSRF token returns 403');

// 11c. Non-admin hitting GET /admin/vpn -> 403 HTML view.
$ctrlNonAdmin = new VpnController(
    $service,
    $captureJson,
    $captureView,
    static fn (): ?array => $alice,
    static fn (string $s): bool => in_array($s, ['vpn_split', 'vpn_full'], true),
    static fn (): array => [],
    static fn (): ?string => $validCsrf
);
$ctrlNonAdmin->admin();
assertSame(403, $lastView['status'] ?? null, 'Non-admin GET /admin/vpn returns 403');

// 11d. Authorized POST /vpn/peers returns 200 JSON + `Cache-Control: no-store, private` + QR SVG.
$ctrlAlice = new VpnController(
    $service,
    $captureJson,
    $captureView,
    static fn (): ?array => $alice,
    static fn (string $s): bool => in_array($s, ['vpn_split', 'vpn_full'], true),
    static fn (): array => [
        'display_label' => 'Work Laptop',
        'device_type' => 'linux',
        'tunnel_mode' => 'split',
    ],
    static fn (): ?string => $validCsrf
);
$ctrlAlice->createPeer();
assertSame(200, $lastJson['status'] ?? null, 'Authorized POST /vpn/peers returns 200');
assertSame(true, $lastJson['payload']['ok'] ?? null, 'POST /vpn/peers returns ok=true');
assertSame('no-store, private', $lastJson['headers']['Cache-Control'] ?? null, 'POST /vpn/peers sets Cache-Control: no-store, private');
assertTrue(str_contains((string)($lastJson['payload']['qr_svg_primary'] ?? ''), '<svg '), 'POST /vpn/peers includes qr_svg_primary');

// 11e. Authorized POST /vpn/peers/{id}/rotate sets `Cache-Control: no-store, private`.
$newPeerId = (int)($lastJson['payload']['peer']['id'] ?? 0);
$ctrlAliceRotate = new VpnController(
    $service,
    $captureJson,
    $captureView,
    static fn (): ?array => $alice,
    static fn (string $s): bool => in_array($s, ['vpn_split', 'vpn_full'], true),
    static fn (): array => ['tunnel_mode' => 'full'],
    static fn (): ?string => $validCsrf
);
$ctrlAliceRotate->rotatePeer(['id' => (string)$newPeerId]);
assertSame(200, $lastJson['status'] ?? null, 'POST /vpn/peers/{id}/rotate returns 200');
assertSame('no-store, private', $lastJson['headers']['Cache-Control'] ?? null, 'POST /vpn/peers/{id}/rotate sets Cache-Control: no-store, private');

// 11f. Admin POST /admin/vpn/gateways masks token_encrypted in response.
$ctrlAdminGw = new VpnController(
    $service,
    $captureJson,
    $captureView,
    static fn (): ?array => $admin,
    static fn (string $s): bool => true,
    static fn (): array => [
        'slug' => 'tertiary',
        'name' => 'Tertiary Gateway',
        'role' => 'secondary',
        'mode' => 'remote',
        'transport_target' => 'https://gw3.example.test:8443',
        'bearer_token' => 'unit-test-gw3-' . str_repeat('0', 10),
        'endpoint_host' => 'gw3.example.test',
        'listen_port' => 51820,
        'subnet_cidr' => '10.66.68.0/24',
    ],
    static fn (): ?string => $validCsrf
);
$ctrlAdminGw->saveGateway();
assertSame(200, $lastJson['status'] ?? null, 'Admin POST /admin/vpn/gateways returns 200');
assertSame(true, $lastJson['payload']['gateway']['has_token'] ?? null, 'saveGateway returns has_token=true');
assertTrue(!array_key_exists('token_encrypted', $lastJson['payload']['gateway'] ?? []), 'saveGateway never returns token_encrypted');

// -------------------------------------------------------------------------
// 12. Test CLI Handler (`cli.php`)
// -------------------------------------------------------------------------

echo "Running CLI subcommand tests...\n";
$cliHandler = require $moduleRoot . '/cli.php';
assertTrue(is_callable($cliHandler), 'cli.php returns callable handler');

// Unknown subcommand exits 1.
ob_start();
$rcUnknown = $cliHandler(['bogus-subcommand']);
ob_end_clean();
assertSame(1, $rcUnknown, 'CLI rejects unknown subcommand with exit code 1');

// Invalid port exits 1.
ob_start();
$rcBadPort = $cliHandler(['setup', '--mode', 'local', '--port', '99999']);
ob_end_clean();
assertSame(1, $rcBadPort, 'CLI rejects out-of-range --port 99999');

// Plain http:// on remote mode exits 1.
ob_start();
$rcHttp = $cliHandler(['setup', '--mode', 'remote', '--daemon-url', 'http://gw.example.test:8443']);
ob_end_clean();
assertSame(1, $rcHttp, 'CLI rejects insecure http:// daemon-url in remote mode');

// Valid setup writes atomic config/vpn.php with NO secret token and encrypts token in DB.
$cliBearer = 'unit-test-cli-' . str_repeat('0', 10);
ob_start();
$rcSetup = $cliHandler([
    'setup',
    '--mode', 'remote',
    '--slug', 'cli-gw',
    '--name', 'CLI Remote Gateway',
    '--role', 'secondary',
    '--daemon-url', 'https://cli-gw.example.test:8443',
    '--token', $cliBearer,
    '--endpoint', 'cli-gw.example.test:51821',
    '--subnet', '10.66.69.0/24',
]);
$setupOut = (string)ob_get_clean();
assertSame(0, $rcSetup, 'CLI setup succeeds with exit code 0');
assertTrue(str_contains($setupOut, 'cli-gw'), 'CLI setup prints configured gateway slug');

$cfgRaw = (string)file_get_contents($tmpDir . '/config/vpn.php');
assertTrue(!str_contains($cfgRaw, $cliBearer), 'config/vpn.php never stores raw bearer tokens');
$cfgLoaded = require $tmpDir . '/config/vpn.php';
// Primary local gateway from earlier tests is still enabled, so effective mode remains 'local'.
assertSame('local', $cfgLoaded['mode'] ?? null, 'config/vpn.php syncs effective mode to local while an enabled local gateway exists');
assertSame('local', Setting::get('vpn_mode'), 'system_settings vpn_mode syncs to local while an enabled local gateway exists');
$cliGwRow = $repo->findGatewayBySlug('cli-gw');
assertTrue($cliGwRow !== null && str_starts_with((string)$cliGwRow['token_encrypted'], 'v2:'), 'CLI setup stores encrypted token in vpn_gateways');
assertSame(51821, $cliGwRow['listen_port'] ?? null, 'CLI setup parses endpoint host:port cleanly');

// `status --json` and `status --ai`.
ob_start();
$rcJson = $cliHandler(['status', '--json']);
$statusJsonOut = (string)ob_get_clean();
assertSame(0, $rcJson, 'CLI status --json exits 0');
$decodedStatus = json_decode($statusJsonOut, true);
assertTrue(is_array($decodedStatus) && !empty($decodedStatus['ok']), 'CLI status --json emits valid JSON');

ob_start();
$rcAi = $cliHandler(['status', '--ai']);
$statusAiOut = (string)ob_get_clean();
assertSame(0, $rcAi, 'CLI status --ai exits 0');
assertTrue(str_starts_with($statusAiOut, 'vpn status '), 'CLI status --ai emits compact AI summary');

// `import-legacy --dry-run --json`.
ob_start();
$rcImport = $cliHandler(['import-legacy', '--source-db', $legacyDbPath, '--dry-run', '--json']);
$importOut = (string)ob_get_clean();
assertSame(0, $rcImport, 'CLI import-legacy --dry-run --json exits 0');
$decodedImport = json_decode($importOut, true);
assertTrue(is_array($decodedImport) && ($decodedImport['ok'] ?? false) === true, 'CLI import-legacy outputs valid JSON report');

// -------------------------------------------------------------------------
// 13. Test ModuleHeader Guardrail & Mode-Aware Prerequisite Sync
// -------------------------------------------------------------------------

echo "Running ModuleHeader guardrail and mode-aware prerequisite sync tests...\n";

// 13a. Assert zero Chip::render / Badge::render / StatusDot::render or meta chips inside ModuleHeader::render across all 3 VPN views.
foreach (['index.phtml', 'admin.phtml', 'settings.phtml'] as $viewName) {
    $viewPath = $moduleRoot . '/views/' . $viewName;
    $src = (string)file_get_contents($viewPath);
    assertTrue(str_contains($src, 'ModuleHeader::render('), "{$viewName} renders ModuleHeader");
    assertTrue(!str_contains($src, '$headerMetaChip'), "{$viewName} does not build a ModuleHeader status chip");

    $offset = 0;
    while (($pos = strpos($src, 'ModuleHeader::render(', $offset)) !== false) {
        $start = $pos + strlen('ModuleHeader::render(');
        $depth = 1;
        $len = strlen($src);
        $i = $start;
        while ($i < $len && $depth > 0) {
            $ch = $src[$i];
            if ($ch === '(') {
                $depth++;
            } elseif ($ch === ')') {
                $depth--;
            }
            $i++;
        }
        $callArgs = substr($src, $start, max(0, $i - $start - 1));
        assertTrue(!str_contains($callArgs, 'Chip::render'), "{$viewName} ModuleHeader::render contains no Chip::render");
        assertTrue(!str_contains($callArgs, 'Badge::render'), "{$viewName} ModuleHeader::render contains no Badge::render");
        assertTrue(!str_contains($callArgs, 'StatusDot::render'), "{$viewName} ModuleHeader::render contains no StatusDot::render");
        assertTrue(preg_match('/[\'"]meta[\'"]\s*=>/', $callArgs) !== 1, "{$viewName} ModuleHeader::render does not pass a meta status chip");
        $offset = $i;
    }
}

// 13b. Delete all configured gateways -> effective mode clears to unconfigured, zero local prerequisite warnings.
$ctrlAdminPages = new VpnController(
    $service,
    $captureJson,
    $captureView,
    static fn (): ?array => $admin,
    static fn (string $s): bool => true,
    static fn (): array => [],
    static fn (): ?string => $validCsrf
);

foreach ($repo->listGateways(false) as $existingGw) {
    $ctrlAdminPages->deleteGateway(['id' => (string)$existingGw['id']]);
    assertSame(200, $lastJson['status'] ?? null, 'Admin deleteGateway succeeds for ' . (string)$existingGw['slug']);
}

assertSame(null, $service->resolveEffectiveMode(), '0 configured gateways resolves effective mode to null');
assertSame(null, Setting::get('vpn_mode'), '0 configured gateways clears vpn_mode from system_settings');
assertTrue(!is_file($tmpDir . '/config/vpn.php'), '0 configured gateways removes stale config/vpn.php mode override');

$ctrlAdminPages->index();
$indexPrereqsEmpty = $lastView['data']['prereqs'] ?? [];
assertSame(true, $indexPrereqsEmpty['ok'] ?? null, '0 gateways /vpn has prereqs ok=true');
assertSame('unconfigured', $indexPrereqsEmpty['mode'] ?? null, '0 gateways /vpn reports mode=unconfigured');
assertSame([], $indexPrereqsEmpty['missing'] ?? null, '0 gateways /vpn emits zero local wg/walkabout-vpn warnings');

$ctrlAdminPages->admin();
$adminPrereqsEmpty = $lastView['data']['prereqs'] ?? [];
assertSame(true, $adminPrereqsEmpty['ok'] ?? null, '0 gateways /admin/vpn has prereqs ok=true');
assertSame([], $adminPrereqsEmpty['missing'] ?? null, '0 gateways /admin/vpn emits zero local warnings');

$ctrlAdminPages->settings();
$settingsPrereqsEmpty = $lastView['data']['prereqs'] ?? [];
assertSame(true, $settingsPrereqsEmpty['ok'] ?? null, '0 gateways /admin/vpn/settings has prereqs ok=true');
assertSame([], $settingsPrereqsEmpty['missing'] ?? null, '0 gateways /admin/vpn/settings emits zero local warnings');

// Even if a stale config/vpn.php with mode=local exists on disk while 0 gateways are configured,
// VpnController must never surface local wg/walkabout-vpn warnings.
file_put_contents($tmpDir . '/config/vpn.php', "<?php\nreturn ['mode' => 'local'];\n");
$ctrlAdminPages->index();
$stalePrereqsEmpty = $lastView['data']['prereqs'] ?? [];
assertSame(true, $stalePrereqsEmpty['ok'] ?? null, '0 gateways ignores stale local config override');
assertSame([], $stalePrereqsEmpty['missing'] ?? null, '0 gateways with stale config emits zero local warnings');

// 13c. Configure remote-only gateway -> vpn_mode = remote, zero local prerequisite warnings.
$remoteOnlyGw = $service->saveGateway([
    'slug' => 'remote-only',
    'name' => 'Remote Only Gateway',
    'role' => 'primary',
    'mode' => 'remote',
    'transport_target' => 'https://remote-only.example.test:8443',
    'bearer_token' => 'unit-test-remote-only-token',
    'endpoint_host' => 'remote-only.example.test',
    'listen_port' => 51820,
    'subnet_cidr' => '10.66.70.0/24',
    'is_enabled' => 1,
]);
assertSame('remote', $service->resolveEffectiveMode(), 'Remote-only gateway resolves effective mode to remote');
assertSame('remote', Setting::get('vpn_mode'), 'Remote-only gateway persists vpn_mode=remote in system_settings');
$remoteCfgLoaded = require $tmpDir . '/config/vpn.php';
assertSame('remote', $remoteCfgLoaded['mode'] ?? null, 'Remote-only gateway persists mode=remote in config/vpn.php');

$ctrlAdminPages->index();
$remotePrereqs = $lastView['data']['prereqs'] ?? [];
assertSame(true, $remotePrereqs['ok'] ?? null, 'Remote-only gateway has prereqs ok=true');
assertSame('remote', $remotePrereqs['mode'] ?? null, 'Remote-only gateway reports mode=remote');
assertSame([], $remotePrereqs['missing'] ?? null, 'Remote-only gateway emits zero local wg/walkabout-vpn warnings');

// 13d. Configure a local gateway -> vpn_mode = local, checks local prerequisites properly.
$localGw = $service->saveGateway([
    'slug' => 'local-primary',
    'name' => 'Local Primary Gateway',
    'role' => 'primary',
    'mode' => 'local',
    'transport_target' => 'unix:///run/walkabout-vpn/control.sock',
    'endpoint_host' => 'local.example.test',
    'listen_port' => 51820,
    'subnet_cidr' => '10.66.71.0/24',
    'is_enabled' => 1,
]);
assertSame('local', $service->resolveEffectiveMode(), 'Local gateway resolves effective mode to local');
assertSame('local', Setting::get('vpn_mode'), 'Local gateway persists vpn_mode=local in system_settings');
$localCfgLoaded = require $tmpDir . '/config/vpn.php';
assertSame('local', $localCfgLoaded['mode'] ?? null, 'Local gateway persists mode=local in config/vpn.php');

$vpnManifest = json_decode((string)file_get_contents($moduleRoot . '/manifest.json'), true);
assertTrue(is_array($vpnManifest), 'Loaded modules/vpn/manifest.json for prerequisite check');
assertTrue(
    is_string($vpnManifest['version'] ?? null) && version_compare($vpnManifest['version'], '0.2.3', '>='),
    'VPN manifest version is SemVer >= 0.2.3'
);

foreach (['index.phtml', 'admin.phtml'] as $kpiViewName) {
    $kpiSrc = (string)file_get_contents($moduleRoot . '/views/' . $kpiViewName);
    assertTrue(str_contains($kpiSrc, 'Stat::strip('), "{$kpiViewName} renders top Stat::strip KPIs");
    assertTrue(str_contains($kpiSrc, 'data-vpn-action="refresh-page"'), "{$kpiViewName} renders ModuleHeader Refresh button");
    assertTrue(str_contains($kpiSrc, '$healthWarnings'), "{$kpiViewName} renders degraded gateway/DNS/DDNS warning Alert");
}
$expectedLocalPrereqs = ExtensionLoader::checkPrerequisites($vpnManifest, 'local');
$ctrlAdminPages->settings();
$localPrereqs = $lastView['data']['prereqs'] ?? [];
assertSame('local', $localPrereqs['mode'] ?? null, 'Local gateway reports mode=local');
assertSame($expectedLocalPrereqs['ok'], $localPrereqs['ok'] ?? null, 'Local gateway ok matches ExtensionLoader local check');
assertSame($expectedLocalPrereqs['missing'], $localPrereqs['missing'] ?? null, 'Local gateway missing list matches ExtensionLoader local check');

// Verify local mode strictly checks local bins & services using a guaranteed-missing binary/service manifest.
$syntheticManifest = $vpnManifest;
$syntheticManifest['requires']['bins'] = ['local' => ['walkabout-nonexistent-wg-bin'], 'remote' => []];
$syntheticManifest['requires']['services'] = ['local' => ['walkabout-nonexistent-vpn-svc'], 'remote' => []];
$syntheticLocal = ExtensionLoader::checkPrerequisites($syntheticManifest, 'local');
assertSame(false, $syntheticLocal['ok'], 'Local mode fails prerequisites when local bin/service is missing');
assertTrue(in_array('bin:walkabout-nonexistent-wg-bin', $syntheticLocal['missing'], true), 'Local mode flags missing local binary');
assertTrue(in_array('service:walkabout-nonexistent-vpn-svc', $syntheticLocal['missing'], true), 'Local mode flags missing local service');
$syntheticRemote = ExtensionLoader::checkPrerequisites($syntheticManifest, 'remote');
assertSame(true, $syntheticRemote['ok'], 'Remote mode passes prerequisites when remote bins/services are empty');
assertSame([], $syntheticRemote['missing'], 'Remote mode ignores local-only bin/service requirements');

// 13e. Delete local gateway -> transitions cleanly back to remote; delete remote -> clears to unconfigured.
assertTrue($service->deleteGateway((int)$localGw['id']), 'deleteGateway removes local gateway');
assertSame('remote', Setting::get('vpn_mode'), 'Deleting local gateway restores vpn_mode=remote');
$afterLocalDelCfg = require $tmpDir . '/config/vpn.php';
assertSame('remote', $afterLocalDelCfg['mode'] ?? null, 'Deleting local gateway updates config/vpn.php to remote');

assertTrue($service->deleteGateway((int)$remoteOnlyGw['id']), 'deleteGateway removes last remote gateway');
assertSame(null, Setting::get('vpn_mode'), 'Deleting last gateway clears vpn_mode from system_settings');
assertTrue(!is_file($tmpDir . '/config/vpn.php'), 'Deleting last gateway clears config/vpn.php');

// -------------------------------------------------------------------------
// 14. Cleanup & Summary
// -------------------------------------------------------------------------

Database::disconnect();
foreach (glob($tmpDir . '/storage/*') ?: [] as $f) {
    @unlink($f);
}
@unlink($tmpDir . '/config/vpn.php');
@rmdir($tmpDir . '/config');
@rmdir($tmpDir . '/storage');
@rmdir($tmpDir);

echo sprintf("\nVPN module tests: %d passed, %d failed\n", $testsPassed, $testsFailed);
exit($testsFailed === 0 ? 0 : 1);
