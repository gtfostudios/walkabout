<?php

declare(strict_types=1);

/**
 * Comprehensive zero-network unit & integration test suite for Walkabout VPN
 * Upstream Providers & Smart Routing.
 *
 * Covers:
 * 1. VpnV3 migration idempotency on SQLite (and DinkyDB when embedded FFI is ready).
 * 2. UpstreamProviderCatalog: provider metadata, WireGuard .conf parsing/validation,
 *    curated service presets, and domain/CIDR normalization & rejection.
 * 3. PiaClient: mocked HTTP transport for fetchToken, fetchRegions (signature stripping
 *    & WG/meta filtering), registerWireGuardKey, and end-to-end provision().
 * 4. VpnRepository: upstream CRUD, table_id allocation (201..250), Crypto at-rest
 *    encryption & sanitizeUpstream secret stripping, routing rule CRUD.
 * 5. VpnService: PIA & WireGuard .conf saveUpstream fan-out, global vs personal routing
 *    rules with strict active non-paused peer IP resolution, allow_user_routing &
 *    privilege enforcement, toggle/refresh/delete upstream, refreshPiaUpstreams, and
 *    automatic routing re-sync on peer create/pause/resume/delete.
 * 6. VpnController: CSRF rejection, privilege gates (vpn_admin / vpn_full),
 *    Cache-Control: no-store, private headers, zero secret leakage, routes & manifest.
 * 7. Contract parity: LocalDaemonDriver / RemoteDaemonDriver paths vs Rust daemon api.rs.
 *
 * Usage: php modules/vpn/tests/vpn_upstream_test.php
 */

use App\Core\Config;
use App\Core\Crypto;
use App\Core\Database;
use App\Core\Database\DinkyConnection;
use App\Core\EventBus;
use WalkaboutExt\Vpn\Driver\LocalDaemonDriver;
use WalkaboutExt\Vpn\Driver\RemoteDaemonDriver;
use WalkaboutExt\Vpn\Driver\VpnDriverInterface;
use WalkaboutExt\Vpn\PiaClient;
use WalkaboutExt\Vpn\UpstreamProviderCatalog;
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
// 2. Minimal Test Harness & In-Memory Mock Upstream Driver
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

/**
 * Normalize an IP or /32 CIDR string down to its bare IPv4 address for assertions.
 */
function stripHostMask(string $ipOrCidr): string
{
    $slash = strpos($ipOrCidr, '/');
    return $slash === false ? trim($ipOrCidr) : trim(substr($ipOrCidr, 0, $slash));
}

/**
 * Verify a serialized payload/response contains zero sensitive secret strings or key fields.
 *
 * @param array<string, mixed> $payload
 * @param list<string> $forbiddenSecrets
 */
function assertNoSecretLeakage(array $payload, array $forbiddenSecrets, string $context): void
{
    $json = (string)json_encode($payload, JSON_UNESCAPED_SLASHES);
    assertTrue(!str_contains($json, 'credentials_encrypted'), "{$context}: omits credentials_encrypted field");
    assertTrue(!str_contains($json, '"private_key"'), "{$context}: omits private_key field");
    assertTrue(!str_contains($json, '"preshared_key"'), "{$context}: omits preshared_key field");
    assertTrue(!str_contains($json, '"pia_password"'), "{$context}: omits pia_password field");
    foreach ($forbiddenSecrets as $idx => $secret) {
        if ($secret !== '') {
            assertTrue(!str_contains($json, $secret), "{$context}: does not leak secret #{$idx}");
        }
    }
}

final class MockUpstreamVpnDriver implements VpnDriverInterface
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

    /** @var list<array<string, mixed>> */
    public array $upsertedUpstreams = [];

    /** @var list<string> */
    public array $removedUpstreams = [];

    /** @var list<list<array<string, mixed>>> */
    public array $syncedRoutingBatches = [];

    /** @var array<string, array<string, mixed>> */
    public array $liveUpstreamsBySlug = [];

    public string $receivedToken = '';

    public function __construct(
        string $slug,
        string $publicKey,
        int $listenPort = 51820,
        string $addressCidr = '10.66.66.1/24'
    ) {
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
        return ['ok' => true, 'version' => '0.2.0', 'os' => 'linux', 'arch' => 'x86_64', 'uptime_secs' => 300];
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
            throw new RuntimeException("Mock gateway {$this->slug} peer mutation failed");
        }
        $this->upserts[] = $payload;
        return ['ok' => true, 'action' => 'upserted', 'public_key' => $payload['public_key']];
    }

    public function removePeer(string $publicKey): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} peer remove failed");
        }
        $this->removed[] = $publicKey;
        return ['ok' => true, 'action' => 'removed', 'public_key' => $publicKey];
    }

    public function pausePeer(string $publicKey): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} peer pause failed");
        }
        $this->paused[] = $publicKey;
        return ['ok' => true, 'action' => 'paused', 'public_key' => $publicKey];
    }

    public function resumePeer(string $publicKey): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} peer resume failed");
        }
        $this->resumed[] = $publicKey;
        return ['ok' => true, 'action' => 'resumed', 'public_key' => $publicKey];
    }

    public function syncPeers(array $peers, bool $prune = false): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} peer sync failed");
        }
        return ['ok' => true, 'synced' => count($peers), 'prune' => $prune];
    }

    public function listUpstreams(): array
    {
        if ($this->failReads) {
            throw new RuntimeException("Mock gateway {$this->slug} listUpstreams failed");
        }
        return [
            'ok' => true,
            'upstreams' => array_values($this->liveUpstreamsBySlug),
            'routing' => [
                'rule_count' => $this->syncedRoutingBatches === []
                    ? 0
                    : count($this->syncedRoutingBatches[array_key_last($this->syncedRoutingBatches)]),
                'resolved_v4_count' => 6,
                'resolved_v6_count' => 2,
                'last_refresh_at' => gmdate('c'),
                'nft_table' => 'walkabout_vpn_pbr',
            ],
        ];
    }

    public function upsertUpstream(array $payload): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} upsertUpstream failed");
        }
        $this->upsertedUpstreams[] = $payload;
        $slug = (string)($payload['slug'] ?? '');
        $tableId = (int)($payload['table_id'] ?? 201);
        $enabled = array_key_exists('enabled', $payload) ? (bool)$payload['enabled'] : true;
        $publicView = [
            'slug' => $slug,
            'interface' => (string)($payload['interface'] ?? ('wgu' . $tableId)),
            'table_id' => $tableId,
            'fwmark' => 0x200 + ($tableId - 200),
            'enabled' => $enabled,
            'kill_switch' => array_key_exists('kill_switch', $payload) ? (bool)$payload['kill_switch'] : true,
            'endpoint' => (string)($payload['endpoint'] ?? ''),
            'peer_public_key' => (string)($payload['peer_public_key'] ?? ''),
            'address_cidr' => (string)($payload['address_cidr'] ?? ''),
            'dns_servers' => (array)($payload['dns_servers'] ?? []),
            'running' => $enabled,
            'online' => $enabled,
            'latest_handshake' => $enabled ? 1700001234 : 0,
            'rx_bytes' => $enabled ? ($this->slug === 'primary' ? 12000 : 8000) : 0,
            'tx_bytes' => $enabled ? ($this->slug === 'primary' ? 34000 : 16000) : 0,
        ];
        if ($slug !== '') {
            $this->liveUpstreamsBySlug[$slug] = $publicView;
        }
        return ['ok' => true, 'upstream' => $publicView];
    }

    public function removeUpstream(string $slug): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} removeUpstream failed");
        }
        $this->removedUpstreams[] = $slug;
        unset($this->liveUpstreamsBySlug[$slug]);
        return ['ok' => true, 'removed' => $slug];
    }

    public function syncRoutingRules(array $rules): array
    {
        if ($this->failMutations) {
            throw new RuntimeException("Mock gateway {$this->slug} syncRoutingRules failed");
        }
        $this->syncedRoutingBatches[] = $rules;
        return [
            'ok' => true,
            'applied_rules' => count($rules),
            'resolved_v4_count' => count($rules) * 2,
            'resolved_v6_count' => count($rules),
            'warnings' => [],
        ];
    }

    /**
     * @return list<array<string, mixed>>|null
     */
    public function lastSyncedRules(): ?array
    {
        if ($this->syncedRoutingBatches === []) {
            return null;
        }
        return $this->syncedRoutingBatches[array_key_last($this->syncedRoutingBatches)];
    }
}

// -------------------------------------------------------------------------
// 3. Setup Temp Workspace & Verify VpnV3 Migration Idempotency
// -------------------------------------------------------------------------

echo "Running VpnV3 migration idempotency tests...\n";

$tmpDir = sys_get_temp_dir() . '/walkabout-vpn-upstream-test-' . bin2hex(random_bytes(6));
mkdir($tmpDir . '/config', 0750, true);
mkdir($tmpDir . '/storage', 0750, true);

$dinkyCaps = class_exists(DinkyConnection::class) ? DinkyConnection::detectCapabilities() : ['embedded_ready' => false];
$hasDinky = !empty($dinkyCaps['embedded_ready']);
$hasSqlite = extension_loaded('pdo_sqlite');
if (!$hasDinky && !$hasSqlite) {
    fwrite(STDERR, "FAIL: Neither DinkyDB FFI nor pdo_sqlite is available.\n");
    exit(1);
}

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

$v2MigrationFile = $moduleRoot . '/migrations/0002_vpn_v2.php';
$v3MigrationFile = $moduleRoot . '/migrations/0003_vpn_upstreams.php';
assertTrue(is_file($v2MigrationFile), 'Found 0002_vpn_v2.php migration');
assertTrue(is_file($v3MigrationFile), 'Found 0003_vpn_upstreams.php migration');
require_once $v2MigrationFile;
require_once $v3MigrationFile;
assertTrue(class_exists(\WalkaboutExt\Vpn\Migrations\VpnV3::class), 'Loaded WalkaboutExt\\Vpn\\Migrations\\VpnV3');

$bootstrapCoreSchema = static function (\PDO|DinkyConnection $db, bool $isDinky) use ($execSqlStatements, $moduleRoot): void {
    $pkDef = $isDinky ? 'INTEGER PRIMARY KEY AUTO_INCREMENT' : 'INTEGER PRIMARY KEY AUTOINCREMENT';
    $execSqlStatements($db, <<<SQL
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

    $v1File = $moduleRoot . '/migrations/' . ($isDinky ? '0001_vpn.dinky.sql' : '0001_vpn.sqlite.sql');
    $execSqlStatements($db, (string)file_get_contents($v1File));
    (new \WalkaboutExt\Vpn\Migrations\VpnV2($db))->up();
};

$verifyVpnV3OnConnection = static function (\PDO|DinkyConnection $db, string $engineLabel): void {
    // 1. Run VpnV3::up() twice to confirm strict idempotency on an empty schema.
    (new \WalkaboutExt\Vpn\Migrations\VpnV3($db))->up();
    (new \WalkaboutExt\Vpn\Migrations\VpnV3($db))->up();

    // 2. Insert a probe row into both vpn_upstreams and vpn_routing_rules with all expected columns.
    $now = gmdate('Y-m-d H:i:s');
    $insUp = $db->prepare(
        "INSERT INTO vpn_upstreams (
            slug, name, provider, protocol, region_id, region_name, interface_name, table_id,
            endpoint, address_cidr, peer_public_key, dns_servers, mtu, credentials_encrypted,
            kill_switch, is_enabled, last_connected_at, last_error, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    );
    $insUp->execute([
        'probe-upstream', 'Probe Upstream', 'mullvad', 'wireguard', 'gb-lon', 'London', 'wgu201', 201,
        '198.51.100.10:51820', '10.64.0.2/32', str_repeat('A', 43) . '=', '10.64.0.1', 1420, '',
        1, 1, null, '', $now, $now,
    ]);
    $upId = (int)$db->lastInsertId();
    assertTrue($upId > 0, "{$engineLabel}: inserted row into vpn_upstreams");

    $insRule = $db->prepare(
        "INSERT INTO vpn_routing_rules (
            upstream_id, user_id, name, preset_slug, domains, cidrs, is_enabled, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)"
    );
    $insRule->execute([
        $upId, null, 'Probe Rule', 'privacy-check', 'ipleak.net', '198.51.100.0/24', 1, $now, $now,
    ]);
    $ruleId = (int)$db->lastInsertId();
    assertTrue($ruleId > 0, "{$engineLabel}: inserted row into vpn_routing_rules");

    // 3. Re-run VpnV3::up() a 3rd time and confirm existing rows remain intact.
    (new \WalkaboutExt\Vpn\Migrations\VpnV3($db))->up();
    $upCount = (int)$db->query('SELECT COUNT(*) FROM vpn_upstreams')->fetchColumn();
    $ruleCount = (int)$db->query('SELECT COUNT(*) FROM vpn_routing_rules')->fetchColumn();
    assertSame(1, $upCount, "{$engineLabel}: VpnV3 3rd run preserves vpn_upstreams rows");
    assertSame(1, $ruleCount, "{$engineLabel}: VpnV3 3rd run preserves vpn_routing_rules rows");
};

// 3a. Explicitly test VpnV3 on SQLite when pdo_sqlite is available.
if ($hasSqlite) {
    $sqliteProbePath = $tmpDir . '/storage/v3-probe.sqlite';
    $sqliteProbe = Database::createConnection(['driver' => 'sqlite', 'path' => $sqliteProbePath]);
    $bootstrapCoreSchema($sqliteProbe, false);
    $verifyVpnV3OnConnection($sqliteProbe, 'SQLite');
    $sqliteProbe = null;
}

// 3b. Explicitly test VpnV3 on DinkyDB when embedded FFI is available.
if ($hasDinky) {
    $dinkyProbePath = $tmpDir . '/storage/v3-probe.dinky';
    $dinkyProbe = Database::createConnection(['driver' => 'dinkydb', 'mode' => 'embedded', 'path' => $dinkyProbePath]);
    $bootstrapCoreSchema($dinkyProbe, true);
    $verifyVpnV3OnConnection($dinkyProbe, 'DinkyDB');
    if ($dinkyProbe instanceof DinkyConnection) {
        $dinkyProbe->close();
    }
    $dinkyProbe = null;
}

// 3c. Initialize primary test database & Walkabout Config for remaining suites.
$useDinky = $hasDinky;
$dbPath = $tmpDir . '/storage/' . ($useDinky ? 'main.dinky' : 'main.sqlite');
$dbCfg = $useDinky
    ? ['driver' => 'dinkydb', 'mode' => 'embedded', 'path' => $dbPath]
    : ['driver' => 'sqlite', 'path' => $dbPath];

Config::reset();
Config::setRootDir($tmpDir);
Config::load([
    'app' => [
        'name' => 'Walkabout Upstream Test',
        'url' => 'https://example.test',
        'secret_key' => str_repeat('upstream-secret-key-', 3),
    ],
    'db' => $dbCfg,
]);

Database::disconnect();
$conn = Database::connect($dbCfg);
$bootstrapCoreSchema($conn, $useDinky);
(new \WalkaboutExt\Vpn\Migrations\VpnV3($conn))->up();

// Seed users and privileges:
//   1 = admin (is_admin=1), 2 = alice (vpn_split + vpn_full), 3 = bob (vpn_split only), 4 = carol (no VPN privs)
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
// 4. Test UpstreamProviderCatalog (WireGuard .conf, Presets, Domains/CIDRs)
// -------------------------------------------------------------------------

echo "Running UpstreamProviderCatalog tests...\n";

$mullvadClientKp = WireGuardKeygen::generateKeypair();
$mullvadPeerKp = WireGuardKeygen::generateKeypair();

$mullvadConf = <<<CONF
# Mullvad WireGuard Configuration
[Interface]
PrivateKey = {$mullvadClientKp['private_key']}
Address = 10.64.12.34/32, fc00:bbbb:bbbb:bb01::1:2/128
DNS = 10.64.0.1
MTU = 1380

[Peer]
PublicKey = {$mullvadPeerKp['public_key']}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = 193.138.218.74:51820
CONF;

$parsedMullvad = UpstreamProviderCatalog::parseWireGuardConfig($mullvadConf);
assertSame($mullvadClientKp['private_key'], $parsedMullvad['private_key'] ?? null, 'Mullvad .conf parses PrivateKey');
assertSame($mullvadPeerKp['public_key'], $parsedMullvad['peer_public_key'] ?? null, 'Mullvad .conf parses Peer PublicKey');
assertSame('193.138.218.74:51820', $parsedMullvad['endpoint'] ?? null, 'Mullvad .conf parses Endpoint');
assertTrue(str_contains((string)($parsedMullvad['address_cidr'] ?? ''), '10.64.12.34/32'), 'Mullvad .conf parses Address CIDR');
assertSame(1380, (int)($parsedMullvad['mtu'] ?? 0), 'Mullvad .conf parses MTU 1380');
$mullvadDns = $parsedMullvad['dns_servers'] ?? '';
$mullvadDnsStr = is_array($mullvadDns) ? implode(',', $mullvadDns) : (string)$mullvadDns;
assertTrue(str_contains($mullvadDnsStr, '10.64.0.1'), 'Mullvad .conf parses DNS 10.64.0.1');

// ProtonVPN .conf with PresharedKey, hostname endpoint, and PersistentKeepalive
$protonClientKp = WireGuardKeygen::generateKeypair();
$protonPeerKp = WireGuardKeygen::generateKeypair();
$protonConf = <<<CONF
[Interface]
# Key for proton-uk
PrivateKey = {$protonClientKp['private_key']}
Address = 10.2.0.2/32
DNS = 10.2.0.1

[Peer]
PublicKey = {$protonPeerKp['public_key']}
PresharedKey = {$protonClientKp['preshared_key']}
AllowedIPs = 0.0.0.0/0
Endpoint = uk-01.protonvpn.net:51820
PersistentKeepalive = 25
CONF;

$parsedProton = UpstreamProviderCatalog::parseWireGuardConfig($protonConf);
assertSame($protonClientKp['private_key'], $parsedProton['private_key'] ?? null, 'ProtonVPN .conf parses PrivateKey');
assertSame($protonClientKp['preshared_key'], $parsedProton['preshared_key'] ?? null, 'ProtonVPN .conf parses PresharedKey');
assertSame($protonPeerKp['public_key'], $parsedProton['peer_public_key'] ?? null, 'ProtonVPN .conf parses Peer PublicKey');
assertSame('uk-01.protonvpn.net:51820', $parsedProton['endpoint'] ?? null, 'ProtonVPN .conf parses hostname Endpoint');
assertSame(25, (int)($parsedProton['persistent_keepalive'] ?? 0), 'ProtonVPN .conf parses PersistentKeepalive = 25');

// Minimal Custom .conf (no optional DNS, MTU, PSK, or Keepalive)
$customClientKp = WireGuardKeygen::generateKeypair();
$customPeerKp = WireGuardKeygen::generateKeypair();
$customConf = <<<CONF
[Interface]
PrivateKey = {$customClientKp['private_key']}
Address = 10.99.0.2/32

[Peer]
PublicKey = {$customPeerKp['public_key']}
Endpoint = 203.0.113.55:51820
CONF;

$parsedCustom = UpstreamProviderCatalog::parseWireGuardConfig($customConf);
assertSame($customClientKp['private_key'], $parsedCustom['private_key'] ?? null, 'Custom .conf parses PrivateKey');
assertSame('203.0.113.55:51820', $parsedCustom['endpoint'] ?? null, 'Custom .conf parses Endpoint');
assertTrue(empty($parsedCustom['preshared_key']), 'Custom .conf leaves PresharedKey empty when omitted');

// Reject malformed keys, missing endpoints, bad endpoints, and empty configs.
assertThrows(
    static fn () => UpstreamProviderCatalog::parseWireGuardConfig(''),
    InvalidArgumentException::class,
    null,
    'parseWireGuardConfig rejects empty config'
);
assertThrows(
    static fn () => UpstreamProviderCatalog::parseWireGuardConfig(
        "[Interface]\nPrivateKey = not-a-valid-key\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {$customPeerKp['public_key']}\nEndpoint = 203.0.113.55:51820"
    ),
    InvalidArgumentException::class,
    null,
    'parseWireGuardConfig rejects malformed PrivateKey'
);
assertThrows(
    static fn () => UpstreamProviderCatalog::parseWireGuardConfig(
        "[Interface]\nPrivateKey = {$customClientKp['private_key']}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = bogus-pubkey\nEndpoint = 203.0.113.55:51820"
    ),
    InvalidArgumentException::class,
    null,
    'parseWireGuardConfig rejects malformed Peer PublicKey'
);
assertThrows(
    static fn () => UpstreamProviderCatalog::parseWireGuardConfig(
        "[Interface]\nPrivateKey = {$customClientKp['private_key']}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {$customPeerKp['public_key']}\nAllowedIPs = 0.0.0.0/0"
    ),
    InvalidArgumentException::class,
    null,
    'parseWireGuardConfig rejects missing Endpoint'
);
assertThrows(
    static fn () => UpstreamProviderCatalog::parseWireGuardConfig(
        "[Interface]\nPrivateKey = {$customClientKp['private_key']}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {$customPeerKp['public_key']}\nEndpoint = evil.example:51820;rm -rf /"
    ),
    InvalidArgumentException::class,
    null,
    'parseWireGuardConfig rejects shell metacharacters in Endpoint'
);
assertThrows(
    static fn () => UpstreamProviderCatalog::parseWireGuardConfig(
        "[Interface]\nPrivateKey = {$customClientKp['private_key']}\nAddress = 10.2.0.2/32\n[Peer]\nPublicKey = {$customPeerKp['public_key']}\nPresharedKey = invalid-psk\nEndpoint = 203.0.113.55:51820"
    ),
    InvalidArgumentException::class,
    null,
    'parseWireGuardConfig rejects malformed PresharedKey'
);

// Curated service presets lookup.
$presets = UpstreamProviderCatalog::SERVICE_PRESETS;
$expectedPresetSlugs = [
    'bbc-iplayer', 'netflix', 'youtube', 'reddit', 'x-twitter', 'openai',
    'claude', 'spotify', 'twitch', 'disney-plus', 'prime-video',
    'au-free-tv', 'stan-au', 'kayo-binge-au', 'privacy-check',
];
foreach ($expectedPresetSlugs as $presetSlug) {
    $preset = $presets[$presetSlug] ?? null;
    assertTrue(is_array($preset), "SERVICE_PRESETS contains '{$presetSlug}'");
    if (is_array($preset)) {
        assertSame($presetSlug, $preset['slug'] ?? null, "Preset '{$presetSlug}' carries matching slug");
        assertTrue(is_string($preset['name'] ?? null) && $preset['name'] !== '', "Preset '{$presetSlug}' has name");
        assertTrue(is_array($preset['domains'] ?? null) && count($preset['domains']) > 0, "Preset '{$presetSlug}' has domains");
        assertTrue(is_array($preset['cidrs'] ?? null), "Preset '{$presetSlug}' has cidrs list");
    }
}

// Verify Full Public Internet exit preset (valid CIDRs, excludes LAN & VPN subnets)
$fullExitPreset = $presets['all-public-internet'] ?? null;
assertTrue(is_array($fullExitPreset), "SERVICE_PRESETS contains 'all-public-internet'");
$fullExitCidrs = UpstreamProviderCatalog::parseCidrsList((array)($fullExitPreset['cidrs'] ?? []));
assertTrue(count($fullExitCidrs) >= 50, 'all-public-internet contains full public IPv4/IPv6 CIDR set');
$ipv4InCidr = static function (string $ip, string $cidr): bool {
    if (str_contains($cidr, ':')) {
        return false;
    }
    [$net, $prefix] = explode('/', $cidr, 2);
    $ipLong = ip2long($ip);
    $netLong = ip2long($net);
    $mask = $prefix === '0' ? 0 : (~((1 << (32 - (int)$prefix)) - 1));
    return ($ipLong & $mask) === ($netLong & $mask);
};
foreach (['192.168.86.5', '10.66.66.1', '10.66.67.2', '172.16.5.1', '127.0.0.1'] as $privateIp) {
    $matchedPrivate = false;
    foreach ($fullExitCidrs as $c) {
        if ($ipv4InCidr($privateIp, $c)) {
            $matchedPrivate = true;
            break;
        }
    }
    assertTrue(!$matchedPrivate, "all-public-internet excludes private/LAN IP {$privateIp}");
}
$matchedPublic = false;
foreach ($fullExitCidrs as $c) {
    if ($ipv4InCidr('1.1.1.1', $c)) {
        $matchedPublic = true;
        break;
    }
}
assertTrue($matchedPublic, 'all-public-internet includes public IP 1.1.1.1');
$privacyDomains = $presets['privacy-check']['domains'] ?? [];
assertTrue(in_array('ipleak.net', $privacyDomains, true), 'privacy-check preset includes ipleak.net');
assertTrue(in_array('ifconfig.me', $privacyDomains, true), 'privacy-check preset includes ifconfig.me');
assertTrue(in_array('ipinfo.io', $privacyDomains, true), 'privacy-check preset includes ipinfo.io');

// Domain & CIDR parsing/validation helpers.
$normDomains = UpstreamProviderCatalog::parseDomainsList("  BBC.CO.UK, bbc.co.uk\n  news.bbc.co.uk  \n");
assertSame(['bbc.co.uk', 'news.bbc.co.uk'], $normDomains, 'parseDomainsList trims, lowercases, and deduplicates domains');
assertSame([], UpstreamProviderCatalog::parseDomainsList("   \n , "), 'parseDomainsList returns empty list on blank input');

assertThrows(
    static fn () => UpstreamProviderCatalog::parseDomainsList('evil.com;rm -rf /'),
    InvalidArgumentException::class,
    null,
    'parseDomainsList rejects shell metacharacters'
);
assertThrows(
    static fn () => UpstreamProviderCatalog::parseDomainsList('not a valid domain!'),
    InvalidArgumentException::class,
    null,
    'parseDomainsList rejects spaces and punctuation'
);

$normCidrs = UpstreamProviderCatalog::parseCidrsList(" 198.51.100.0/24, 198.51.100.0/24\n2001:db8::/32 ");
assertSame(['198.51.100.0/24', '2001:db8::/32'], $normCidrs, 'parseCidrsList normalizes and deduplicates IPv4/IPv6 CIDRs');
assertSame([], UpstreamProviderCatalog::parseCidrsList(" \n "), 'parseCidrsList returns empty list on blank input');

assertThrows(
    static fn () => UpstreamProviderCatalog::parseCidrsList('10.0.0.0/99'),
    InvalidArgumentException::class,
    null,
    'parseCidrsList rejects out-of-range prefix length'
);
assertThrows(
    static fn () => UpstreamProviderCatalog::parseCidrsList('not-a-cidr'),
    InvalidArgumentException::class,
    null,
    'parseCidrsList rejects malformed CIDR'
);

// -------------------------------------------------------------------------
// 5. Test PiaClient (Mocked HTTP Transport — Zero Real Network Calls)
// -------------------------------------------------------------------------

echo "Running PiaClient mocked HTTP transport tests...\n";

$piaServerKp = WireGuardKeygen::generateKeypair();
$piaMockToken = 'pia-unit-test-token-' . bin2hex(random_bytes(8));
$piaMockRequests = [];
$piaForceTokenError = false;
$piaProvisionCounter = 0;

$piaRegionsJson = json_encode([
    'groups' => ['wg' => [['name' => 'wg', 'ports' => [1337]]]],
    'regions' => [
        [
            'id' => 'uk_london',
            'name' => 'UK London',
            'country' => 'GB',
            'dns' => 'uk-london.privacy.network',
            'servers' => [
                'wg' => [['ip' => '198.51.100.42', 'cn' => 'london401']],
                'meta' => [['ip' => '198.51.100.41', 'cn' => 'london401']],
            ],
        ],
        [
            'id' => 'us_east',
            'name' => 'US East',
            'country' => 'US',
            'dns' => 'us-east.privacy.network',
            'servers' => [
                'wg' => [['ip' => '203.0.113.77', 'cn' => 'useast402']],
                'meta' => [['ip' => '203.0.113.76', 'cn' => 'useast402']],
            ],
        ],
        [
            // Region without WireGuard servers — must be filtered out.
            'id' => 'legacy_ovpn_only',
            'name' => 'Legacy OpenVPN Only',
            'country' => 'ZZ',
            'servers' => [
                'ovpnudp' => [['ip' => '192.0.2.10', 'cn' => 'legacy01']],
            ],
        ],
    ],
], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
// PIA appends a blank line followed by a base64 signature line after the JSON object.
$piaRegionsRawPayload = $piaRegionsJson . "\n\nMEUCIQDMockSignatureLineAfterBlankLine==\n";

$mockPiaHttp = static function (mixed ...$args) use (
    &$piaMockRequests,
    &$piaForceTokenError,
    &$piaProvisionCounter,
    $piaServerKp,
    $piaMockToken,
    $piaRegionsRawPayload
): array {
    // Support both ($method, $url, $options) and ($url, $options) call shapes.
    $method = 'GET';
    $url = '';
    $options = [];
    if (isset($args[0]) && is_array($args[0])) {
        $method = strtoupper((string)($args[0]['method'] ?? 'GET'));
        $url = (string)($args[0]['url'] ?? '');
        $options = $args[0];
    } elseif (isset($args[0]) && is_string($args[0]) && str_starts_with($args[0], 'http')) {
        $url = $args[0];
        $options = is_array($args[1] ?? null) ? $args[1] : [];
        $method = strtoupper((string)($options['method'] ?? 'GET'));
    } else {
        $method = strtoupper((string)($args[0] ?? 'GET'));
        $url = (string)($args[1] ?? '');
        $options = is_array($args[2] ?? null) ? $args[2] : [];
    }

    $piaMockRequests[] = ['method' => $method, 'url' => $url, 'options' => $options];

    // 1. Token endpoint
    if (str_contains($url, '/api/client/v2/token')) {
        if ($piaForceTokenError) {
            return [
                'status' => 401,
                'status_code' => 401,
                'code' => 401,
                'body' => '{"error":"invalid_credentials"}',
                'headers' => [],
            ];
        }
        $piaProvisionCounter++;
        return [
            'status' => 200,
            'status_code' => 200,
            'code' => 200,
            'body' => (string)json_encode(['token' => $piaMockToken . '-' . $piaProvisionCounter]),
            'headers' => ['content-type' => 'application/json'],
        ];
    }

    // 2. Serverlist v6 endpoint (with trailing signature)
    if (str_contains($url, '/vpninfo/servers/v6')) {
        return [
            'status' => 200,
            'status_code' => 200,
            'code' => 200,
            'body' => $piaRegionsRawPayload,
            'headers' => ['content-type' => 'text/plain'],
        ];
    }

    // 3. WireGuard addKey endpoint
    if (str_contains($url, ':1337/addKey')) {
        $queryStr = (string)(parse_url($url, PHP_URL_QUERY) ?? '');
        parse_str($queryStr, $q);
        $clientPub = (string)($q['pubkey'] ?? '');
        $host = (string)(parse_url($url, PHP_URL_HOST) ?? 'london401');
        $serverIp = $host === 'useast402' ? '203.0.113.77' : '198.51.100.42';

        return [
            'status' => 200,
            'status_code' => 200,
            'code' => 200,
            'body' => (string)json_encode([
                'status' => 'OK',
                'server_key' => $piaServerKp['public_key'],
                'server_port' => 1337,
                'server_ip' => $serverIp,
                'server_vip' => '10.0.0.1',
                'peer_ip' => '10.33.44.55',
                'peer_pubkey' => $clientPub,
                'dns_servers' => ['10.0.0.243', '10.0.0.242'],
            ]),
            'headers' => ['content-type' => 'application/json'],
        ];
    }

    return [
        'status' => 404,
        'status_code' => 404,
        'code' => 404,
        'body' => '{"error":"unexpected_mock_url"}',
        'headers' => [],
    ];
};

$piaClient = new PiaClient($mockPiaHttp);

// 5a. fetchToken() success & 401 failure
$tokRes = $piaClient->fetchToken('p1234567', 'unit-test-pia-secret');
assertTrue(str_starts_with((string)($tokRes['token'] ?? ''), $piaMockToken), 'PiaClient::fetchToken returns token from API');
assertTrue(is_string($tokRes['expires_at'] ?? null) && $tokRes['expires_at'] !== '', 'PiaClient::fetchToken returns expires_at');
assertSame('POST', $piaMockRequests[0]['method'] ?? null, 'PiaClient::fetchToken sends POST request');

$piaForceTokenError = true;
assertThrows(
    static fn () => $piaClient->fetchToken('p1234567', 'wrong-password'),
    RuntimeException::class,
    null,
    'PiaClient::fetchToken raises RuntimeException on HTTP 401'
);
$piaForceTokenError = false;

// 5b. fetchRegions() strips trailing signature and filters non-WG regions
$regions = $piaClient->fetchRegions();
assertSame(2, count($regions), 'PiaClient::fetchRegions strips signature and filters out non-WG regions');
$regionsById = [];
foreach ($regions as $r) {
    $regionsById[(string)$r['id']] = $r;
}
assertTrue(isset($regionsById['uk_london']) && isset($regionsById['us_east']), 'fetchRegions includes uk_london and us_east');
assertTrue(!isset($regionsById['legacy_ovpn_only']), 'fetchRegions excludes regions without WG servers');
assertSame('198.51.100.42', $regionsById['uk_london']['wg_ip'] ?? null, 'uk_london exposes wg_ip');
assertSame('london401', $regionsById['uk_london']['wg_cn'] ?? null, 'uk_london exposes wg_cn');

// 5c. registerWireGuardKey()
$probeWgKp = WireGuardKeygen::generateKeypair();
$regRes = $piaClient->registerWireGuardKey('198.51.100.42', 'london401', $tokRes['token'], $probeWgKp['public_key']);
assertSame($piaServerKp['public_key'], $regRes['server_key'] ?? null, 'registerWireGuardKey returns server_key');
assertSame('198.51.100.42', $regRes['server_ip'] ?? null, 'registerWireGuardKey returns server_ip');
assertSame(1337, (int)($regRes['server_port'] ?? 0), 'registerWireGuardKey returns server_port 1337');
assertSame('10.33.44.55', $regRes['peer_ip'] ?? null, 'registerWireGuardKey returns peer_ip');
assertSame(['10.0.0.243', '10.0.0.242'], $regRes['dns_servers'] ?? null, 'registerWireGuardKey returns dns_servers');

// 5d. End-to-end provision() without real network calls
$provisioned = $piaClient->provision('p1234567', 'unit-test-pia-secret', 'uk_london', $regions);
assertTrue(WireGuardKeygen::isValidKey((string)($provisioned['private_key'] ?? '')), 'provision generates valid WireGuard private_key');
assertSame(
    WireGuardKeygen::derivePublicKey((string)$provisioned['private_key']),
    $provisioned['public_key'] ?? null,
    'provision public_key matches derived private_key'
);
assertSame('10.33.44.55/32', $provisioned['address_cidr'] ?? null, 'provision formats peer_ip as /32 address_cidr');
assertSame($piaServerKp['public_key'], $provisioned['peer_public_key'] ?? null, 'provision returns peer_public_key');
assertSame('198.51.100.42:1337', $provisioned['endpoint'] ?? null, 'provision formats server_ip:server_port endpoint');
assertSame('uk_london', $provisioned['region_id'] ?? null, 'provision preserves region_id');
assertSame('UK London', $provisioned['region_name'] ?? null, 'provision populates region_name');
assertTrue(!empty($provisioned['token']) && !empty($provisioned['token_expires_at']), 'provision includes token and expiry metadata');

assertThrows(
    static fn () => $piaClient->provision('p1234567', 'unit-test-pia-secret', 'nonexistent_region', $regions),
    \Throwable::class,
    null,
    'provision rejects unknown region_id'
);

// -------------------------------------------------------------------------
// 6. Test VpnRepository (Upstreams CRUD, table_id 201..250, Crypto, Rules)
// -------------------------------------------------------------------------

echo "Running VpnRepository upstream & routing rule tests...\n";

$repo = new VpnRepository($conn);
assertSame('1', VpnRepository::DEFAULT_SETTINGS['allow_user_routing'] ?? null, 'DEFAULT_SETTINGS includes allow_user_routing = 1');

// 6a. Secret encryption at rest via App\Core\Crypto ('vpn-upstream-secret' context)
$secretBundle = [
    'private_key' => $mullvadClientKp['private_key'],
    'preshared_key' => $protonClientKp['preshared_key'],
    'pia_password' => 'very-sensitive-pia-pass-999',
];
$encryptedSecrets = $repo->encryptUpstreamSecrets($secretBundle);
assertTrue($encryptedSecrets !== '' && str_starts_with($encryptedSecrets, 'v2:'), 'Upstream secrets encrypted with Crypto v2 envelope');
assertTrue(!str_contains($encryptedSecrets, $mullvadClientKp['private_key']), 'Ciphertext does not contain plaintext private_key');
assertTrue(!str_contains($encryptedSecrets, 'very-sensitive-pia-pass-999'), 'Ciphertext does not contain plaintext pia_password');

$decryptedSecrets = $repo->decryptUpstreamSecrets($encryptedSecrets);
assertSame($secretBundle['private_key'], $decryptedSecrets['private_key'] ?? null, 'decryptUpstreamSecrets restores private_key');
assertSame($secretBundle['pia_password'], $decryptedSecrets['pia_password'] ?? null, 'decryptUpstreamSecrets restores pia_password');

// Direct verification of Crypto domain separation context ('vpn-upstream-secret').
$directPlain = Crypto::decrypt($encryptedSecrets, 'vpn-upstream-secret');
assertTrue(is_string($directPlain) && str_contains($directPlain, 'very-sensitive-pia-pass-999'), 'Crypto context is vpn-upstream-secret');

// 6b. table_id allocation (201..250) and Upstream CRUD
$firstTableId = $repo->allocateTableId();
assertSame(201, $firstTableId, 'First allocated table_id is 201');

$upRow1 = $repo->upsertUpstream([
    'slug' => 'repo-mullvad-uk',
    'name' => 'Mullvad UK',
    'provider' => 'mullvad',
    'protocol' => 'wireguard',
    'region_id' => 'gb-lon',
    'region_name' => 'London',
    'interface_name' => 'wgu201',
    'table_id' => $firstTableId,
    'endpoint' => '193.138.218.74:51820',
    'address_cidr' => '10.64.12.34/32',
    'peer_public_key' => $mullvadPeerKp['public_key'],
    'dns_servers' => '10.64.0.1',
    'mtu' => 1380,
    'credentials_encrypted' => $encryptedSecrets,
    'kill_switch' => 1,
    'is_enabled' => 1,
]);
assertTrue((int)($upRow1['id'] ?? 0) > 0, 'upsertUpstream creates upstream row');
assertSame('repo-mullvad-uk', $upRow1['slug'] ?? null, 'upsertUpstream persists slug');
assertSame(201, (int)($upRow1['table_id'] ?? 0), 'upsertUpstream persists table_id=201');

$foundById = $repo->findUpstreamById((int)$upRow1['id']);
$foundBySlug = $repo->findUpstreamBySlug('repo-mullvad-uk');
assertSame($upRow1['id'], $foundById['id'] ?? null, 'findUpstreamById locates upstream');
assertSame($upRow1['id'], $foundBySlug['id'] ?? null, 'findUpstreamBySlug locates upstream');

// sanitizeUpstream strips credentials_encrypted and sets has_credentials
$sanitizedUp1 = VpnRepository::sanitizeUpstream($upRow1);
assertTrue(!array_key_exists('credentials_encrypted', $sanitizedUp1), 'sanitizeUpstream strips credentials_encrypted');
assertSame(true, $sanitizedUp1['has_credentials'] ?? null, 'sanitizeUpstream sets has_credentials=true when populated');
$sanitizedNoCreds = VpnRepository::sanitizeUpstream(array_merge($upRow1, ['credentials_encrypted' => '']));
assertSame(false, $sanitizedNoCreds['has_credentials'] ?? null, 'sanitizeUpstream sets has_credentials=false when empty');

// Next table_id allocates 202
$secondTableId = $repo->allocateTableId();
assertSame(202, $secondTableId, 'Second allocated table_id skips 201 and returns 202');

$upRow2 = $repo->upsertUpstream([
    'slug' => 'repo-proton-ch',
    'name' => 'Proton CH',
    'provider' => 'protonvpn',
    'interface_name' => 'wgu202',
    'table_id' => $secondTableId,
    'endpoint' => 'ch-01.protonvpn.net:51820',
    'address_cidr' => '10.2.0.2/32',
    'peer_public_key' => $protonPeerKp['public_key'],
    'dns_servers' => '10.2.0.1',
    'mtu' => 1420,
    'credentials_encrypted' => '',
    'kill_switch' => 1,
    'is_enabled' => 1,
]);
assertSame(2, count($repo->listUpstreams()), 'listUpstreams returns both upstreams');
assertTrue($repo->allocateTableId() >= 203 && $repo->allocateTableId() <= 250, 'allocateTableId stays within 201..250');

// updateUpstreamStatus updates last_connected_at & last_error
$repo->updateUpstreamStatus((int)$upRow1['id'], '2026-06-01 12:00:00', '');
$afterStatus = $repo->findUpstreamById((int)$upRow1['id']);
assertSame('2026-06-01 12:00:00', $afterStatus['last_connected_at'] ?? null, 'updateUpstreamStatus persists last_connected_at');

// 6c. Routing Rule CRUD
$repoGlobalRule = $repo->saveRoutingRule([
    'upstream_id' => (int)$upRow1['id'],
    'user_id' => null,
    'name' => 'Global Privacy Check',
    'preset_slug' => 'privacy-check',
    'domains' => 'ipleak.net,ifconfig.me',
    'cidrs' => '198.51.100.0/24',
    'is_enabled' => 1,
]);
assertTrue((int)($repoGlobalRule['id'] ?? 0) > 0, 'saveRoutingRule inserts global rule');
assertTrue(array_key_exists('user_id', $repoGlobalRule) && $repoGlobalRule['user_id'] === null, 'Global routing rule has user_id=null');

$repoAliceRule = $repo->saveRoutingRule([
    'upstream_id' => (int)$upRow1['id'],
    'user_id' => 2,
    'name' => 'Alice Streaming',
    'preset_slug' => '',
    'domains' => 'netflix.com',
    'cidrs' => '',
    'is_enabled' => 1,
]);
assertSame(2, (int)($repoAliceRule['user_id'] ?? 0), 'Personal routing rule stores user_id=2');
assertSame($repoAliceRule['id'], $repo->findRoutingRuleById((int)$repoAliceRule['id'])['id'] ?? null, 'findRoutingRuleById locates rule');

$alicePlusGlobal = $repo->listRoutingRules(2, true);
assertSame(2, count($alicePlusGlobal), 'listRoutingRules(2, true) returns Alice personal + global rules');
$aliceOnly = $repo->listRoutingRules(2, false);
assertSame(1, count($aliceOnly), 'listRoutingRules(2, false) returns only Alice personal rules');
$bobPlusGlobal = $repo->listRoutingRules(3, true);
assertSame(1, count($bobPlusGlobal), 'listRoutingRules(3, true) excludes Alice personal rules');

// Cleanup repo test rows before VpnService tests
$repo->deleteRoutingRule((int)$repoAliceRule['id']);
assertSame(null, $repo->findRoutingRuleById((int)$repoAliceRule['id']), 'deleteRoutingRule removes rule');
$repo->deleteRoutingRulesByUpstream((int)$upRow1['id']);
assertSame(0, count($repo->listRoutingRules()), 'deleteRoutingRulesByUpstream removes remaining rules for upstream');
$repo->deleteUpstream((int)$upRow1['id']);
$repo->deleteUpstream((int)$upRow2['id']);
assertSame(0, count($repo->listUpstreams()), 'deleteUpstream removes repo test upstreams');
assertSame(201, $repo->allocateTableId(), 'allocateTableId reuses 201 after deletion');

// -------------------------------------------------------------------------
// 7. Test VpnService (Mocked Drivers + Mocked PiaClient)
// -------------------------------------------------------------------------

echo "Running VpnService upstream & smart routing tests...\n";

$gw1Keys = WireGuardKeygen::generateKeypair();
$gw2Keys = WireGuardKeygen::generateKeypair();

$repo->saveGateway([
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
    'server_public_key' => $gw1Keys['public_key'],
    'is_enabled' => 1,
]);
$repo->saveGateway([
    'slug' => 'secondary',
    'name' => 'Secondary Gateway',
    'role' => 'secondary',
    'mode' => 'remote',
    'transport_target' => 'https://gw2.example.test:8443',
    'bearer_token' => 'unit-test-ha-bearer-secret',
    'interface_name' => 'wg0',
    'endpoint_host' => 'gw2.example.test',
    'listen_port' => 51820,
    'subnet_cidr' => '10.66.67.0/24',
    'dns_servers' => '10.66.67.1',
    'split_allowed_ips' => '192.168.0.0/16',
    'server_public_key' => $gw2Keys['public_key'],
    'is_enabled' => 1,
]);

$mockPrimary = new MockUpstreamVpnDriver('primary', $gw1Keys['public_key'], 51820, '10.66.66.1/24');
$mockSecondary = new MockUpstreamVpnDriver('secondary', $gw2Keys['public_key'], 51820, '10.66.67.1/24');
$driverFactory = static function (array $gw, string $token) use ($mockPrimary, $mockSecondary): VpnDriverInterface {
    $drv = (($gw['slug'] ?? '') === 'secondary') ? $mockSecondary : $mockPrimary;
    $drv->receivedToken = $token;
    return $drv;
};

$service = new VpnService($repo, $driverFactory, $piaClient);

// 7a. Catalog & Presets surface
$catalog = $service->getProviderCatalog();
foreach (['pia', 'mullvad', 'protonvpn', 'ivpn', 'surfshark', 'nordvpn', 'windscribe', 'airvpn', 'custom'] as $provSlug) {
    assertTrue(isset($catalog[$provSlug]), "getProviderCatalog exposes '{$provSlug}'");
}
assertSame('pia_api', $catalog['pia']['auth_mode'] ?? null, 'PIA provider auth_mode is pia_api');
assertSame('wireguard_conf', $catalog['mullvad']['auth_mode'] ?? null, 'Mullvad provider auth_mode is wireguard_conf');
assertTrue(count($service->getServicePresets()) >= 12, 'getServicePresets returns curated presets');

// 7b. fetchPiaRegions() caching & force refresh
$reqBeforeRegions = count($piaMockRequests);
$svcRegions1 = $service->fetchPiaRegions(false);
assertSame(2, count($svcRegions1), 'service->fetchPiaRegions returns 2 WG regions');
$reqAfterFirst = count($piaMockRequests);
assertSame($reqBeforeRegions + 1, $reqAfterFirst, 'First fetchPiaRegions issues 1 HTTP call');
$svcRegionsCached = $service->fetchPiaRegions(false);
assertSame(2, count($svcRegionsCached), 'Cached fetchPiaRegions returns 2 regions');
assertSame($reqAfterFirst, count($piaMockRequests), 'Second fetchPiaRegions hits vpn_settings cache without HTTP call');
$service->fetchPiaRegions(true);
assertSame($reqAfterFirst + 1, count($piaMockRequests), 'fetchPiaRegions(true) bypasses cache and refreshes');

// 7c. saveUpstream() for WireGuard .conf -> defaults safely to primary_only (no duplicate static key on secondary!)
$savedMullvad = $service->saveUpstream([
    'name' => 'Mullvad London',
    'provider' => 'mullvad',
    'wg_config' => $mullvadConf,
    'kill_switch' => true,
    'is_enabled' => true,
]);
$mullvadUp = $savedMullvad['upstream'] ?? [];
$mullvadUpId = (int)($mullvadUp['id'] ?? 0);
assertTrue($mullvadUpId > 0, 'saveUpstream(mullvad .conf) persists upstream');
assertNoSecretLeakage($savedMullvad, [$mullvadClientKp['private_key']], 'saveUpstream(mullvad) response');
assertSame(true, $mullvadUp['has_credentials'] ?? null, 'saveUpstream(mullvad) sets has_credentials=true');
assertSame('primary_only', $mullvadUp['gateway_mode'] ?? null, 'Single static .conf defaults safely to primary_only');
assertSame(1, count($mockPrimary->upsertedUpstreams), 'saveUpstream(mullvad) pushes upsertUpstream to primary gateway');
assertSame(0, count($mockSecondary->upsertedUpstreams), 'saveUpstream(mullvad primary_only) does NOT duplicate static key onto secondary gateway');

// 7c-2. Upgrading Mullvad to per_gateway HA with a distinct secondary .conf pushes unique keys to primary & secondary
$mullvadSecClientKp = WireGuardKeygen::generateKeyPair();
$mullvadSecConf = "[Interface]\nPrivateKey = {$mullvadSecClientKp['private_key']}\nAddress = 10.64.0.99/32\nDNS = 10.64.0.1\nMTU = 1420\n\n[Peer]\nPublicKey = {$mullvadPeerKp['public_key']}\nEndpoint = 193.138.218.74:51820\nAllowedIPs = 0.0.0.0/0\n";
$savedMullvadHa = $service->saveUpstream([
    'id' => $mullvadUpId,
    'name' => 'Mullvad London',
    'provider' => 'mullvad',
    'gateway_mode' => 'per_gateway',
    'gateway_wg_configs' => ['secondary' => $mullvadSecConf],
    'kill_switch' => true,
    'is_enabled' => true,
]);
assertNoSecretLeakage($savedMullvadHa, [$mullvadClientKp['private_key'], $mullvadSecClientKp['private_key']], 'saveUpstream(mullvad HA) response');
assertSame('per_gateway', $savedMullvadHa['upstream']['gateway_mode'] ?? null, 'Mullvad upgraded to per_gateway HA');
assertSame(2, count($mockPrimary->upsertedUpstreams), 'Mullvad HA pushes primary key to primary gateway');
assertSame(1, count($mockSecondary->upsertedUpstreams), 'Mullvad HA pushes dedicated secondary key to secondary gateway');
assertSame($mullvadClientKp['private_key'], $mockPrimary->upsertedUpstreams[1]['private_key'] ?? null, 'Primary keeps primary WG key');
assertSame($mullvadSecClientKp['private_key'], $mockSecondary->upsertedUpstreams[0]['private_key'] ?? null, 'Secondary receives distinct WG key (zero handshake contention)');

$mullvadWire = $mockPrimary->upsertedUpstreams[0];
foreach (['slug', 'interface', 'table_id', 'private_key', 'address_cidr', 'peer_public_key', 'endpoint', 'dns_servers', 'mtu', 'kill_switch', 'enabled'] as $reqKey) {
    assertTrue(array_key_exists($reqKey, $mullvadWire), "upsertUpstream payload includes required daemon key '{$reqKey}'");
}
assertSame($mullvadClientKp['private_key'], $mullvadWire['private_key'] ?? null, 'Daemon receives decrypted private_key');
assertSame($mullvadPeerKp['public_key'], $mullvadWire['peer_public_key'] ?? null, 'Daemon receives peer_public_key');
assertSame('193.138.218.74:51820', $mullvadWire['endpoint'] ?? null, 'Daemon receives endpoint');
assertSame(true, $mullvadWire['kill_switch'] ?? null, 'Daemon receives kill_switch=true');
assertSame(true, $mullvadWire['enabled'] ?? null, 'Daemon receives enabled=true');

// 7d. saveUpstream() for PIA -> defaults to per_gateway HA and auto-mints distinct WireGuard keypairs per gateway
$piaPasswordSecret = 'pia-ultra-secret-pass-42';
$savedPia = $service->saveUpstream([
    'name' => 'PIA UK London',
    'provider' => 'pia',
    'region_id' => 'uk_london',
    'pia_username' => 'p9876543',
    'pia_password' => $piaPasswordSecret,
    'kill_switch' => true,
    'is_enabled' => true,
]);
$piaUp = $savedPia['upstream'] ?? [];
$piaUpId = (int)($piaUp['id'] ?? 0);
assertTrue($piaUpId > 0, 'saveUpstream(pia) persists upstream');
assertSame('pia', $piaUp['provider'] ?? null, 'PIA upstream provider stored as pia');
assertSame('per_gateway', $piaUp['gateway_mode'] ?? null, 'PIA upstream defaults to per_gateway HA');
assertSame('uk_london', $piaUp['region_id'] ?? null, 'PIA upstream stores region_id');
assertSame('198.51.100.42:1337', $piaUp['endpoint'] ?? null, 'PIA upstream stores provisioned endpoint');
assertNoSecretLeakage($savedPia, [$piaPasswordSecret, $piaMockToken], 'saveUpstream(pia) response');
assertSame(3, count($mockPrimary->upsertedUpstreams), 'saveUpstream(pia) pushes upsertUpstream to primary gateway');
assertSame(2, count($mockSecondary->upsertedUpstreams), 'saveUpstream(pia) auto-provisions distinct key on secondary gateway');

$piaWirePrimary = $mockPrimary->upsertedUpstreams[2];
$piaWireSecondary = $mockSecondary->upsertedUpstreams[1];
assertTrue(WireGuardKeygen::isValidKey((string)($piaWirePrimary['private_key'] ?? '')), 'PIA upsertUpstream sends generated WG private_key to primary daemon');
assertTrue(WireGuardKeygen::isValidKey((string)($piaWireSecondary['private_key'] ?? '')), 'PIA upsertUpstream sends generated WG private_key to secondary daemon');
assertTrue(
    ($piaWirePrimary['private_key'] ?? '') !== ($piaWireSecondary['private_key'] ?? ''),
    'PIA per_gateway HA assigns distinct private keys to primary and secondary gateways'
);
assertSame('198.51.100.42:1337', $piaWirePrimary['endpoint'] ?? null, 'PIA upsertUpstream sends endpoint to daemon');

// 7e. listUpstreamsWithStatus() merges live gateway stats and strips secrets
$liveUpstreams = $service->listUpstreamsWithStatus();
assertSame(2, count($liveUpstreams), 'listUpstreamsWithStatus returns both upstreams');
assertNoSecretLeakage(['upstreams' => $liveUpstreams], [$piaPasswordSecret, $mullvadClientKp['private_key']], 'listUpstreamsWithStatus');
$liveById = [];
foreach ($liveUpstreams as $u) {
    $liveById[(int)$u['id']] = $u;
}
assertSame(true, $liveById[$piaUpId]['online'] ?? null, 'listUpstreamsWithStatus reports online=true');
assertSame(true, $liveById[$piaUpId]['running'] ?? null, 'listUpstreamsWithStatus reports running=true');
// Primary reports 12000 rx + secondary reports 8000 rx = 20000 summed across HA gateways
assertTrue((int)($liveById[$piaUpId]['rx_bytes'] ?? 0) >= 12000, 'listUpstreamsWithStatus merges live rx_bytes');

// 7f. Seed peers for Alice (vpn_full) and Bob (vpn_split only) to verify routing source_ips resolution
$admin = $repo->findUserById(1);
$alice = $repo->findUserById(2);
$bob = $repo->findUserById(3);
assertTrue($admin !== null && $alice !== null && $bob !== null, 'Loaded admin, alice, bob users');

$alicePeer1 = $service->createPeer($alice, [
    'display_label' => 'Alice Phone',
    'device_type' => 'android',
    'tunnel_mode' => 'full',
], false, true, true);
$alicePeer2 = $service->createPeer($alice, [
    'display_label' => 'Alice Laptop',
    'device_type' => 'linux',
    'tunnel_mode' => 'full',
], false, true, true);
$bobPeer1 = $service->createPeer($bob, [
    'display_label' => 'Bob Phone',
    'device_type' => 'ios',
    'tunnel_mode' => 'split',
], false, false, true);

$aliceIp1 = (string)$alicePeer1['peer']['assigned_ip']; // 10.66.66.2
$aliceIp2 = (string)$alicePeer2['peer']['assigned_ip']; // 10.66.66.3
$bobIp1 = (string)$bobPeer1['peer']['assigned_ip'];     // 10.66.66.4

// Pause Alice's second peer so ONLY $aliceIp1 is active non-paused!
$service->pausePeer((int)$alicePeer2['peer']['id'], $alice, false);

// 7g. saveRoutingRule() — Global admin rule vs Personal vpn_full rule vs rejections
$mockPrimary->syncedRoutingBatches = [];
$globalRuleRes = $service->saveRoutingRule([
    'upstream_id' => $piaUpId,
    'scope' => 'global',
    'name' => 'UK BBC iPlayer',
    'preset_slug' => 'bbc-iplayer',
    'is_enabled' => true,
], $admin, true);
$globalRule = $globalRuleRes['rule'] ?? $globalRuleRes;
$globalRuleId = (int)($globalRule['id'] ?? 0);
assertTrue($globalRuleId > 0, 'Admin creates global routing rule with preset');

$batchAfterGlobal = $mockPrimary->lastSyncedRules();
assertTrue(is_array($batchAfterGlobal) && count($batchAfterGlobal) === 1, 'Global rule synced to primary gateway');
assertSame('global', $batchAfterGlobal[0]['scope'] ?? null, 'Synced global rule has scope=global');
assertSame([], $batchAfterGlobal[0]['source_ips'] ?? null, 'Synced global rule has empty source_ips');
assertTrue(count((array)($batchAfterGlobal[0]['domains'] ?? [])) > 0, 'Preset expands into domains array in sync payload');

// Non-admin Alice CANNOT create a global rule (403).
assertThrows(
    static fn () => $service->saveRoutingRule([
        'upstream_id' => $piaUpId,
        'scope' => 'global',
        'name' => 'Unauthorized Global',
        'domains' => 'example.com',
    ], $alice, false),
    RuntimeException::class,
    403,
    'Non-admin user cannot create global routing rule'
);

// Split-only Bob (lacks vpn_full) CANNOT create a personal routing rule (403).
assertThrows(
    static fn () => $service->saveRoutingRule([
        'upstream_id' => $piaUpId,
        'scope' => 'user',
        'name' => 'Bob Rule',
        'domains' => 'example.com',
    ], $bob, false),
    RuntimeException::class,
    403,
    'User lacking vpn_full cannot create personal routing rule'
);

// When allow_user_routing='0', even vpn_full Alice CANNOT create a personal rule (403).
$repo->saveSettings(['allow_user_routing' => '0']);
assertThrows(
    static fn () => $service->saveRoutingRule([
        'upstream_id' => $piaUpId,
        'scope' => 'user',
        'name' => 'Blocked Personal Rule',
        'domains' => 'example.com',
    ], $alice, false),
    RuntimeException::class,
    403,
    'Personal routing rule rejected when allow_user_routing=0'
);
$repo->saveSettings(['allow_user_routing' => '1']);

// Personal rule for Alice (vpn_full + allow_user_routing='1') SUCCEEDS and resolves source_ips
// STRICTLY to Alice's active non-paused peer IPs!
$mockPrimary->syncedRoutingBatches = [];
$aliceRuleRes = $service->saveRoutingRule([
    'upstream_id' => $mullvadUpId,
    'scope' => 'user',
    'name' => 'Alice Streaming',
    'domains' => "Netflix.com\nfast.com",
    'cidrs' => '198.51.100.0/24',
    'is_enabled' => true,
], $alice, false);
$aliceRule = $aliceRuleRes['rule'] ?? $aliceRuleRes;
$aliceRuleId = (int)($aliceRule['id'] ?? 0);
assertTrue($aliceRuleId > 0, 'Alice (vpn_full) creates personal routing rule');

$findSyncedRuleById = static function (?array $batch, int $ruleId): ?array {
    if (!is_array($batch)) {
        return null;
    }
    foreach ($batch as $item) {
        if ((int)($item['id'] ?? 0) === $ruleId) {
            return $item;
        }
    }
    return null;
};

$syncedAliceRule = $findSyncedRuleById($mockPrimary->lastSyncedRules(), $aliceRuleId);
assertTrue($syncedAliceRule !== null, 'Alice personal rule included in gateway routing sync');
$aliceSyncedIps = array_map('stripHostMask', (array)($syncedAliceRule['source_ips'] ?? []));
assertSame([$aliceIp1], $aliceSyncedIps, 'Personal rule source_ips resolves strictly to Alice active non-paused peer IP');
assertTrue(!in_array($aliceIp2, $aliceSyncedIps, true), 'Paused peer IP is excluded from personal rule source_ips');
assertTrue(!in_array($bobIp1, $aliceSyncedIps, true), 'Other user peer IP is excluded from personal rule source_ips');
assertSame(['netflix.com', 'fast.com'], $syncedAliceRule['domains'] ?? null, 'Personal rule domains normalized in sync payload');
assertSame(['198.51.100.0/24'], $syncedAliceRule['cidrs'] ?? null, 'Personal rule cidrs included in sync payload');

// Secondary HA gateway automatically maps Alice's source_ips to its 10.66.67.0/24 subnet.
$syncedAliceSecondary = $findSyncedRuleById($mockSecondary->lastSyncedRules(), $aliceRuleId);
assertTrue($syncedAliceSecondary !== null, 'Alice personal rule synced to secondary HA gateway');
$secondarySyncedIps = array_map('stripHostMask', (array)($syncedAliceSecondary['source_ips'] ?? []));
assertSame(['10.66.67.2'], $secondarySyncedIps, 'Secondary HA gateway maps personal rule source_ips onto 10.66.67.0/24');

// 7g-2. Single-device canary targeting (`peer_ids`): resume Alice peer 2, target ONLY peer 2, verify peer 1 is untouched
$service->resumePeer((int)$alicePeer2['peer']['id'], $alice, false);
$canaryRuleRes = $service->saveRoutingRule([
    'upstream_id' => $piaUpId,
    'scope' => 'user',
    'peer_ids' => [(int)$alicePeer2['peer']['id']],
    'name' => 'Canary Single Device',
    'domains' => 'ipleak.net',
    'is_enabled' => true,
], $alice, false);
$canaryRuleId = (int)($canaryRuleRes['rule']['id'] ?? 0);
assertTrue($canaryRuleId > 0, 'Alice creates single-device canary routing rule');
$syncedCanary = $findSyncedRuleById($mockPrimary->lastSyncedRules(), $canaryRuleId);
assertTrue($syncedCanary !== null, 'Canary rule included in gateway routing sync');
$canaryIps = array_map('stripHostMask', (array)($syncedCanary['source_ips'] ?? []));
assertSame([$aliceIp2], $canaryIps, 'Canary peer_ids restricts source_ips strictly to selected device only');

// Anti-IDOR on peer_ids: Alice cannot target Bob's peer ID (403)
assertThrows(
    static fn () => $service->saveRoutingRule([
        'upstream_id' => $piaUpId,
        'scope' => 'user',
        'peer_ids' => [(int)$bobPeer1['peer']['id']],
        'name' => 'Cross-User Peer Target',
        'domains' => 'example.com',
    ], $alice, false),
    RuntimeException::class,
    403,
    'Anti-IDOR blocks targeting another user peer_id in routing rule'
);
$service->deleteRoutingRule($canaryRuleId, $alice, false);
$service->pausePeer((int)$alicePeer2['peer']['id'], $alice, false);

// 7g-3. Verify 0004_vpn_upstream_ha + 0005_vpn_upstream_ha_repair are idempotent AND upgrade an empty pre-HA table!
require_once __DIR__ . '/../migrations/0004_vpn_upstream_ha.php';
require_once __DIR__ . '/../migrations/0005_vpn_upstream_ha_repair.php';
(new \WalkaboutExt\Vpn\Migrations\VpnUpstreamHa($repo->db()))->up();
(new \WalkaboutExt\Vpn\Migrations\VpnUpstreamHaRepair($repo->db()))->up();
assertTrue(true, 'VpnUpstreamHa and VpnUpstreamHaRepair run idempotently without error');

$emptyUpgradePath = $tmpDir . '/storage/empty-ha-upgrade.' . ($useDinky ? 'dinky' : 'sqlite');
$emptyUpgradeDb = Database::createConnection(
    $useDinky
        ? ['driver' => 'dinkydb', 'mode' => 'embedded', 'path' => $emptyUpgradePath]
        : ['driver' => 'sqlite', 'path' => $emptyUpgradePath]
);
$idPkSql = $useDinky ? 'id INTEGER PRIMARY KEY AUTO_INCREMENT' : 'id INTEGER PRIMARY KEY';
$emptyUpgradeDb->exec("CREATE TABLE vpn_upstreams ({$idPkSql}, slug TEXT NOT NULL, name TEXT NOT NULL)");
$emptyUpgradeDb->exec("CREATE TABLE vpn_routing_rules ({$idPkSql}, upstream_id INTEGER NOT NULL, name TEXT NOT NULL)");
(new \WalkaboutExt\Vpn\Migrations\VpnUpstreamHaRepair($emptyUpgradeDb))->up();
(new \WalkaboutExt\Vpn\Migrations\VpnUpstreamHaRepair($emptyUpgradeDb))->up();
$emptyUpgradeDb->exec("INSERT INTO vpn_upstreams (slug, name, gateway_mode, gateway_slug) VALUES ('test-up', 'Test', 'primary_only', '')");
$emptyUpgradeDb->exec("INSERT INTO vpn_routing_rules (upstream_id, name, peer_ids) VALUES (1, 'Rule', '[1]')");
$upCheck = $emptyUpgradeDb->query("SELECT gateway_mode, gateway_slug FROM vpn_upstreams WHERE slug = 'test-up'")->fetch(PDO::FETCH_ASSOC);
assertSame('primary_only', $upCheck['gateway_mode'] ?? null, 'VpnUpstreamHaRepair adds gateway_mode to previously empty vpn_upstreams table');
if ($emptyUpgradeDb instanceof DinkyConnection) {
    $emptyUpgradeDb->close();
}
$emptyUpgradeDb = null;

// Anti-IDOR: Bob cannot toggle or delete Alice's routing rule (403).
assertThrows(
    static fn () => $service->toggleRoutingRule($aliceRuleId, false, $bob, false),
    RuntimeException::class,
    403,
    'Anti-IDOR blocks Bob from toggling Alice routing rule'
);
assertThrows(
    static fn () => $service->deleteRoutingRule($aliceRuleId, $bob, false),
    RuntimeException::class,
    403,
    'Anti-IDOR blocks Bob from deleting Alice routing rule'
);

// 7h. Automatic routing rule re-sync when a user peer is resumed, paused, added, or deleted!
$mockPrimary->syncedRoutingBatches = [];
$service->resumePeer((int)$alicePeer2['peer']['id'], $alice, false);
assertTrue(count($mockPrimary->syncedRoutingBatches) >= 1, 'Resuming Alice peer automatically triggers syncRoutingRules');
$resumedSyncedIps = array_map('stripHostMask', (array)($findSyncedRuleById($mockPrimary->lastSyncedRules(), $aliceRuleId)['source_ips'] ?? []));
sort($resumedSyncedIps);
$expectedBothIps = [$aliceIp1, $aliceIp2];
sort($expectedBothIps);
assertSame($expectedBothIps, $resumedSyncedIps, 'After resuming peer2, Alice rule source_ips includes both active IPs');

$mockPrimary->syncedRoutingBatches = [];
$alicePeer3 = $service->createPeer($alice, [
    'display_label' => 'Alice Tablet',
    'device_type' => 'ios',
    'tunnel_mode' => 'full',
], false, true, true);
$aliceIp3 = (string)$alicePeer3['peer']['assigned_ip'];
assertTrue(count($mockPrimary->syncedRoutingBatches) >= 1, 'Adding Alice peer automatically triggers syncRoutingRules');
$addedSyncedIps = array_map('stripHostMask', (array)($findSyncedRuleById($mockPrimary->lastSyncedRules(), $aliceRuleId)['source_ips'] ?? []));
assertTrue(in_array($aliceIp3, $addedSyncedIps, true), 'Newly created peer IP appears in synced personal rule source_ips');

$mockPrimary->syncedRoutingBatches = [];
$service->pausePeer((int)$alicePeer3['peer']['id'], $alice, false);
assertTrue(count($mockPrimary->syncedRoutingBatches) >= 1, 'Pausing Alice peer automatically triggers syncRoutingRules');
$pausedSyncedIps = array_map('stripHostMask', (array)($findSyncedRuleById($mockPrimary->lastSyncedRules(), $aliceRuleId)['source_ips'] ?? []));
assertTrue(!in_array($aliceIp3, $pausedSyncedIps, true), 'Paused peer3 IP removed from synced personal rule source_ips');

$mockPrimary->syncedRoutingBatches = [];
$service->deletePeer((int)$alicePeer2['peer']['id'], $alice, false);
assertTrue(count($mockPrimary->syncedRoutingBatches) >= 1, 'Deleting Alice peer automatically triggers syncRoutingRules');
$deletedSyncedIps = array_map('stripHostMask', (array)($findSyncedRuleById($mockPrimary->lastSyncedRules(), $aliceRuleId)['source_ips'] ?? []));
assertSame([$aliceIp1], $deletedSyncedIps, 'Deleted peer2 IP removed from synced personal rule source_ips');

// 7i. toggleUpstream(), refreshUpstream(), refreshPiaUpstreams(), and deleteUpstream()
$upsertsBeforeToggle = count($mockPrimary->upsertedUpstreams);
$service->toggleUpstream($mullvadUpId, false);
$mullvadAfterDisable = $repo->findUpstreamById($mullvadUpId);
assertSame(0, (int)($mullvadAfterDisable['is_enabled'] ?? 1), 'toggleUpstream(false) marks is_enabled=0 in DB');
assertTrue(count($mockPrimary->upsertedUpstreams) > $upsertsBeforeToggle, 'toggleUpstream(false) pushes state to gateway');
$lastDisablePush = $mockPrimary->upsertedUpstreams[array_key_last($mockPrimary->upsertedUpstreams)];
assertSame(false, $lastDisablePush['enabled'] ?? null, 'toggleUpstream(false) sends enabled=false to daemon');

$service->toggleUpstream($mullvadUpId, true);
$mullvadAfterEnable = $repo->findUpstreamById($mullvadUpId);
assertSame(1, (int)($mullvadAfterEnable['is_enabled'] ?? 0), 'toggleUpstream(true) restores is_enabled=1 in DB');

// Force expiring token timestamp on PIA upstream (< 4 hours left) to verify refreshPiaUpstreams(false)
$piaRawRow = $repo->findUpstreamById($piaUpId);
assertTrue($piaRawRow !== null, 'PIA upstream row loaded for expiry test');
$piaDec = $repo->decryptUpstreamSecrets((string)$piaRawRow['credentials_encrypted']);
$piaDec['pia_token_expires_at'] = gmdate('Y-m-d\TH:i:s\Z', time() + 1800); // 30 min left (< 4h)
$repo->upsertUpstream(array_merge($piaRawRow, [
    'credentials_encrypted' => $repo->encryptUpstreamSecrets($piaDec),
]));

$piaReqsBeforeRefresh = count($piaMockRequests);
$upsertsBeforeRefresh = count($mockPrimary->upsertedUpstreams);
$refreshSummary = $service->refreshPiaUpstreams(false);
assertTrue(count($piaMockRequests) > $piaReqsBeforeRefresh, 'refreshPiaUpstreams(false) re-provisions PIA upstream expiring within 4h');
assertTrue(count($mockPrimary->upsertedUpstreams) > $upsertsBeforeRefresh, 'refreshPiaUpstreams pushes refreshed key/config to gateways');
assertTrue(is_array($refreshSummary), 'refreshPiaUpstreams returns summary array');

// Second non-forced refresh immediately after should skip because new token is fresh (~24h)
$piaReqsAfterFirstRefresh = count($piaMockRequests);
$service->refreshPiaUpstreams(false);
assertSame($piaReqsAfterFirstRefresh, count($piaMockRequests), 'refreshPiaUpstreams(false) skips fresh PIA tokens (>4h remaining)');

// Forced refresh always re-provisions
$service->refreshPiaUpstreams(true);
assertTrue(count($piaMockRequests) > $piaReqsAfterFirstRefresh, 'refreshPiaUpstreams(true) forces PIA re-provisioning');

// Verify bootstrap.php registers vpn:pia-refresh scheduler task when an enabled PIA upstream exists
EventBus::reset();
require $moduleRoot . '/bootstrap.php';
$schedTasksWithPia = EventBus::apply('scheduler.tasks', []);
$hasPiaRefreshTask = false;
foreach ($schedTasksWithPia as $t) {
    if (($t['key'] ?? '') === 'vpn:pia-refresh') {
        $hasPiaRefreshTask = true;
    }
}
assertTrue($hasPiaRefreshTask, 'bootstrap registers scheduler task vpn:pia-refresh when enabled PIA upstream exists');

// deleteUpstream removes upstream from gateways, deletes DB row + linked rules, and re-syncs routing
$mullvadSlug = (string)$mullvadUp['slug'];
$mockPrimary->syncedRoutingBatches = [];
$service->deleteUpstream($mullvadUpId);
assertTrue(in_array($mullvadSlug, $mockPrimary->removedUpstreams, true), 'deleteUpstream calls removeUpstream on primary gateway');
assertTrue(in_array($mullvadSlug, $mockSecondary->removedUpstreams, true), 'deleteUpstream calls removeUpstream on secondary gateway');
assertSame(null, $repo->findUpstreamById($mullvadUpId), 'deleteUpstream deletes upstream from DB');
assertSame(null, $repo->findRoutingRuleById($aliceRuleId), 'deleteUpstream cascades deletion of routing rules targeting it');
assertTrue(count($mockPrimary->syncedRoutingBatches) >= 1, 'deleteUpstream triggers routing re-sync');

// -------------------------------------------------------------------------
// 8. Test VpnController (CSRF, Privileges, no-store Headers, Zero Leakage)
// -------------------------------------------------------------------------

echo "Running VpnController upstream & routing security tests...\n";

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

$makeCtrl = static function (?array $user, array $privs, array $body, ?string $csrf) use (
    $service,
    $captureJson,
    $captureView
): VpnController {
    return new VpnController(
        $service,
        $captureJson,
        $captureView,
        static fn (): ?array => $user,
        static fn (string $s): bool => in_array($s, $privs, true),
        static fn (): array => $body,
        static fn (): ?string => $csrf
    );
};

$carol = $repo->findUserById(4);
assertTrue($carol !== null, 'Loaded Carol (no VPN privileges)');

// 8a. /admin/vpn/upstreams privilege & CSRF gates
$makeCtrl(null, [], ['name' => 'Anon'], $validCsrf)->saveUpstream();
assertSame(401, $lastJson['status'] ?? null, 'Unauthenticated POST /admin/vpn/upstreams returns 401');

$makeCtrl($alice, ['vpn_split', 'vpn_full'], ['name' => 'NonAdmin', 'provider' => 'mullvad', 'wg_config' => $mullvadConf], $validCsrf)->saveUpstream();
assertSame(403, $lastJson['status'] ?? null, 'Non-admin (vpn_full) POST /admin/vpn/upstreams returns 403');

$makeCtrl($admin, ['vpn_admin'], ['name' => 'BadCsrf', 'provider' => 'mullvad', 'wg_config' => $mullvadConf], 'bad-csrf')->saveUpstream();
assertSame(403, $lastJson['status'] ?? null, 'Invalid CSRF on POST /admin/vpn/upstreams returns 403');

// Admin GET /admin/vpn/upstreams/pia-regions
$makeCtrl($alice, ['vpn_split', 'vpn_full'], [], $validCsrf)->piaRegions();
assertSame(403, $lastJson['status'] ?? null, 'Non-admin GET /admin/vpn/upstreams/pia-regions returns 403');

$makeCtrl($admin, ['vpn_admin'], [], $validCsrf)->piaRegions();
assertSame(200, $lastJson['status'] ?? null, 'Admin GET /admin/vpn/upstreams/pia-regions returns 200');
assertSame('no-store, private', $lastJson['headers']['Cache-Control'] ?? null, 'GET pia-regions sets Cache-Control: no-store, private');
assertTrue(is_array($lastJson['payload']['regions'] ?? null) && count($lastJson['payload']['regions']) === 2, 'GET pia-regions returns regions list');

// Admin valid POST /admin/vpn/upstreams -> 200, no-store header, zero secret leakage
$makeCtrl($admin, ['vpn_admin'], [
    'name' => 'Controller Proton UK',
    'provider' => 'protonvpn',
    'wg_config' => $protonConf,
    'kill_switch' => true,
    'is_enabled' => true,
], $validCsrf)->saveUpstream();
assertSame(200, $lastJson['status'] ?? null, 'Admin POST /admin/vpn/upstreams returns 200');
assertSame('no-store, private', $lastJson['headers']['Cache-Control'] ?? null, 'POST /admin/vpn/upstreams sets Cache-Control: no-store, private');
assertNoSecretLeakage(
    (array)($lastJson['payload'] ?? []),
    [$protonClientKp['private_key'], $protonClientKp['preshared_key']],
    'POST /admin/vpn/upstreams JSON response'
);
$ctrlUpId = (int)($lastJson['payload']['upstream']['id'] ?? 0);
assertTrue($ctrlUpId > 0, 'Controller saveUpstream returns created upstream id');

// Toggle & Refresh upstream controller endpoints (privilege, CSRF, headers)
$makeCtrl($alice, ['vpn_full'], ['enabled' => false], $validCsrf)->toggleUpstream(['id' => (string)$ctrlUpId]);
assertSame(403, $lastJson['status'] ?? null, 'Non-admin POST /admin/vpn/upstreams/{id}/toggle returns 403');

$makeCtrl($admin, ['vpn_admin'], ['enabled' => false], 'wrong-csrf')->toggleUpstream(['id' => (string)$ctrlUpId]);
assertSame(403, $lastJson['status'] ?? null, 'Bad CSRF POST /admin/vpn/upstreams/{id}/toggle returns 403');

$makeCtrl($admin, ['vpn_admin'], ['enabled' => false], $validCsrf)->toggleUpstream(['id' => (string)$ctrlUpId]);
assertSame(200, $lastJson['status'] ?? null, 'Admin POST /admin/vpn/upstreams/{id}/toggle returns 200');
assertSame('no-store, private', $lastJson['headers']['Cache-Control'] ?? null, 'POST toggleUpstream sets Cache-Control: no-store, private');

$makeCtrl($admin, ['vpn_admin'], [], $validCsrf)->refreshUpstream(['id' => (string)$ctrlUpId]);
assertSame(200, $lastJson['status'] ?? null, 'Admin POST /admin/vpn/upstreams/{id}/refresh returns 200');
assertSame('no-store, private', $lastJson['headers']['Cache-Control'] ?? null, 'POST refreshUpstream sets Cache-Control: no-store, private');
assertNoSecretLeakage(
    (array)($lastJson['payload'] ?? []),
    [$protonClientKp['private_key'], $protonClientKp['preshared_key']],
    'POST /admin/vpn/upstreams/{id}/refresh JSON response'
);

// 8b. /vpn/routing privilege & CSRF gates
$makeCtrl(null, [], ['upstream_id' => $piaUpId, 'name' => 'Anon'], $validCsrf)->saveRoutingRule();
assertSame(401, $lastJson['status'] ?? null, 'Unauthenticated POST /vpn/routing returns 401');

$makeCtrl($carol, [], ['upstream_id' => $piaUpId, 'name' => 'NoPriv', 'domains' => 'example.com'], $validCsrf)->saveRoutingRule();
assertSame(403, $lastJson['status'] ?? null, 'User with no VPN privileges POST /vpn/routing returns 403');

$makeCtrl($bob, ['vpn_split'], ['upstream_id' => $piaUpId, 'name' => 'SplitOnly', 'domains' => 'example.com'], $validCsrf)->saveRoutingRule();
assertSame(403, $lastJson['status'] ?? null, 'Split-only user POST /vpn/routing returns 403');

$makeCtrl($alice, ['vpn_split', 'vpn_full'], ['upstream_id' => $piaUpId, 'name' => 'BadCsrf', 'domains' => 'example.com'], 'bad-csrf')->saveRoutingRule();
assertSame(403, $lastJson['status'] ?? null, 'Bad CSRF POST /vpn/routing returns 403');

$makeCtrl($alice, ['vpn_split', 'vpn_full'], [
    'upstream_id' => $piaUpId,
    'scope' => 'global',
    'name' => 'Escalated Global',
    'domains' => 'example.com',
], $validCsrf)->saveRoutingRule();
assertSame(403, $lastJson['status'] ?? null, 'Non-admin vpn_full attempting global scope via POST /vpn/routing returns 403');

// Valid personal rule by Alice (vpn_full)
$makeCtrl($alice, ['vpn_split', 'vpn_full'], [
    'upstream_id' => $piaUpId,
    'scope' => 'user',
    'name' => 'Alice Privacy Check',
    'preset_slug' => 'privacy-check',
    'is_enabled' => true,
], $validCsrf)->saveRoutingRule();
assertSame(200, $lastJson['status'] ?? null, 'Alice (vpn_full) POST /vpn/routing personal rule returns 200');
$ctrlRuleId = (int)($lastJson['payload']['rule']['id'] ?? 0);
assertTrue($ctrlRuleId > 0, 'Controller saveRoutingRule returns created rule id');

// Toggle & Delete routing rule endpoints
$makeCtrl($alice, ['vpn_split', 'vpn_full'], ['enabled' => false], 'bad-csrf')->toggleRoutingRule(['id' => (string)$ctrlRuleId]);
assertSame(403, $lastJson['status'] ?? null, 'Bad CSRF POST /vpn/routing/{id}/toggle returns 403');

$makeCtrl($alice, ['vpn_split', 'vpn_full'], ['enabled' => false], $validCsrf)->toggleRoutingRule(['id' => (string)$ctrlRuleId]);
assertSame(200, $lastJson['status'] ?? null, 'Alice POST /vpn/routing/{id}/toggle returns 200');

$makeCtrl($bob, ['vpn_split'], [], $validCsrf)->deleteRoutingRule(['id' => (string)$ctrlRuleId]);
assertSame(403, $lastJson['status'] ?? null, 'Bob cannot delete Alice routing rule via POST /vpn/routing/{id}/delete');

$makeCtrl($alice, ['vpn_split', 'vpn_full'], [], $validCsrf)->deleteRoutingRule(['id' => (string)$ctrlRuleId]);
assertSame(200, $lastJson['status'] ?? null, 'Alice deletes own routing rule via POST /vpn/routing/{id}/delete');

// Admin deletes controller upstream
$makeCtrl($admin, ['vpn_admin'], [], $validCsrf)->deleteUpstream(['id' => (string)$ctrlUpId]);
assertSame(200, $lastJson['status'] ?? null, 'Admin POST /admin/vpn/upstreams/{id}/delete returns 200');

// 8c. Verify routes.php & manifest.json registrations
$routesSrc = (string)file_get_contents($moduleRoot . '/routes.php');
foreach ([
    '/admin/vpn/upstreams/pia-regions',
    '/admin/vpn/upstreams',
    '/admin/vpn/upstreams/{id}/toggle',
    '/admin/vpn/upstreams/{id}/refresh',
    '/admin/vpn/upstreams/{id}/delete',
    '/vpn/routing',
    '/vpn/routing/{id}/toggle',
    '/vpn/routing/{id}/delete',
] as $routePath) {
    assertTrue(str_contains($routesSrc, $routePath), "routes.php registers '{$routePath}'");
}

$manifest = json_decode((string)file_get_contents($moduleRoot . '/manifest.json'), true);
$uninstallTables = is_array($manifest['uninstall']['tables'] ?? null) ? $manifest['uninstall']['tables'] : [];
assertTrue(in_array('vpn_upstreams', $uninstallTables, true), 'manifest.json lists vpn_upstreams in uninstall.tables');
assertTrue(in_array('vpn_routing_rules', $uninstallTables, true), 'manifest.json lists vpn_routing_rules in uninstall.tables');

// 8d. Verify index/admin/settings views receive upstreams, routingRules, providers, servicePresets without secrets
$makeCtrl($alice, ['vpn_split', 'vpn_full'], [], $validCsrf)->index();
assertSame(200, $lastView['status'] ?? null, 'GET /vpn renders 200');
assertTrue(is_array($lastView['data']['upstreams'] ?? null), 'GET /vpn supplies upstreams');
assertTrue(is_array($lastView['data']['routingRules'] ?? null), 'GET /vpn supplies routingRules');
assertTrue(is_array($lastView['data']['providers'] ?? null), 'GET /vpn supplies providers');
assertTrue(is_array($lastView['data']['servicePresets'] ?? null), 'GET /vpn supplies servicePresets');
assertNoSecretLeakage((array)($lastView['data'] ?? []), [$piaPasswordSecret, $piaMockToken], 'GET /vpn view data');

$makeCtrl($admin, ['vpn_admin'], [], $validCsrf)->settings();
assertSame(200, $lastView['status'] ?? null, 'GET /admin/vpn/settings renders 200');
assertTrue(is_array($lastView['data']['upstreams'] ?? null), 'GET /admin/vpn/settings supplies upstreams');
assertNoSecretLeakage((array)($lastView['data'] ?? []), [$piaPasswordSecret, $piaMockToken], 'GET /admin/vpn/settings view data');

// -------------------------------------------------------------------------
// 9. Contract Parity Check: PHP Drivers <-> Rust Daemon `src/api.rs`
// -------------------------------------------------------------------------

echo "Running PHP driver <-> Rust daemon contract parity checks...\n";

foreach ([LocalDaemonDriver::class, RemoteDaemonDriver::class] as $driverClass) {
    $ref = new ReflectionClass($driverClass);
    foreach (['listUpstreams', 'upsertUpstream', 'removeUpstream', 'syncRoutingRules'] as $methodName) {
        assertTrue($ref->hasMethod($methodName), "{$driverClass} implements {$methodName}()");
    }
}

$localDriverSrc = (string)file_get_contents($moduleRoot . '/src/Driver/LocalDaemonDriver.php');
$remoteDriverSrc = (string)file_get_contents($moduleRoot . '/src/Driver/RemoteDaemonDriver.php');
$rustApiPath = '/home/newlander/projects/walkabout-vpn/src/api.rs';
assertTrue(is_file($rustApiPath), 'Located Rust companion daemon src/api.rs');
$rustApiSrc = is_file($rustApiPath) ? (string)file_get_contents($rustApiPath) : '';

$requiredDaemonEndpoints = [
    ['GET', '/v1/upstreams'],
    ['POST', '/v1/upstreams'],
    ['POST', '/v1/upstreams/remove'],
    ['POST', '/v1/routing/sync'],
];

foreach ($requiredDaemonEndpoints as [$httpMethod, $httpPath]) {
    assertTrue(
        str_contains($localDriverSrc, "'{$httpPath}'") || str_contains($localDriverSrc, "\"{$httpPath}\""),
        "LocalDaemonDriver references {$httpMethod} {$httpPath}"
    );
    assertTrue(
        str_contains($remoteDriverSrc, "'{$httpPath}'") || str_contains($remoteDriverSrc, "\"{$httpPath}\""),
        "RemoteDaemonDriver references {$httpMethod} {$httpPath}"
    );
    assertTrue(
        preg_match('/\(\s*"' . preg_quote($httpMethod, '/') . '"\s*,\s*"' . preg_quote($httpPath, '/') . '"\s*\)/', $rustApiSrc) === 1,
        "Rust daemon src/api.rs handles ({$httpMethod}, {$httpPath})"
    );
}

// -------------------------------------------------------------------------
// 10. Cleanup & Summary
// -------------------------------------------------------------------------

Database::disconnect();
foreach (glob($tmpDir . '/storage/*') ?: [] as $f) {
    @unlink($f);
}
@unlink($tmpDir . '/config/vpn.php');
@rmdir($tmpDir . '/config');
@rmdir($tmpDir . '/storage');
@rmdir($tmpDir);

echo sprintf("\nVPN upstream & routing tests: %d passed, %d failed\n", $testsPassed, $testsFailed);
exit($testsFailed === 0 ? 0 : 1);
