<?php

declare(strict_types=1);

/**
 * Unit and contract test suite for the Walkabout Bunyip DNS extension.
 *
 * Covers: manifest v2 & mode-scoped prereqs, portable SQL migrations, BunyipApiClient
 * (unauthenticated, /api/auth session + CSRF, 401 re-login, Bearer fallback, secret redaction),
 * BunyipRepository (Crypto AEAD token round-trip, sanitization), MultiNodeCoordinator
 * (HA merged reads, failover, fan-out mutations, partial-failure reporting),
 * BunyipService (mode sync, validation, vpn.peers_changed host sync),
 * BunyipController (auth, RBAC access_network vs network_super_admin, CSRF, HTML/JSON),
 * bootstrap EventBus hooks, and CLI subcommands.
 *
 * Usage: php modules/bunyip-dns/tests/bunyip_dns_test.php
 */

use App\Core\Config;
use App\Core\Crypto;
use App\Core\CSRF;
use App\Core\Database;
use App\Core\Database\DinkyConnection;
use App\Core\EventBus;
use App\Core\ExtensionLoader;
use App\Core\Json;
use WalkaboutExt\BunyipDns\BunyipApiClient;
use WalkaboutExt\BunyipDns\BunyipController;
use WalkaboutExt\BunyipDns\BunyipRepository;
use WalkaboutExt\BunyipDns\BunyipService;
use WalkaboutExt\BunyipDns\MultiNodeCoordinator;

// -------------------------------------------------------------------------
// 1. Bootstrap Walkabout Core & Bunyip DNS Autoloading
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
    $prefix = 'WalkaboutExt\\BunyipDns\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = $moduleRoot . '/src/' . $rel . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

// Configure test application encryption secret via env (never a real secret).
putenv('WALKABOUT_APP_KEY=test-only-bunyip-dns-unit-key-0123456789abcdef');

// -------------------------------------------------------------------------
// 2. Minimal Test Harness & Mock HTTP Bunyip Node Simulator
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
 * Stateful in-memory Bunyip DNS v0.2.5 HTTP API simulator for unit tests.
 */
final class FakeBunyipNode
{
    public string $name;
    public ?string $password;
    public ?string $bearerToken;
    public bool $failAll = false;
    public bool $failMutations = false;
    public bool $expireNextSession = false;

    public string $activeSid = '';
    public string $activeCsrf = '';
    public int $authCalls = 0;

    public bool $blockingActive = true;
    public ?int $blockingTimer = null;
    public int $totalQueries = 1200;
    public int $blockedQueries = 300;
    public int $cachedQueries = 400;
    public int $forwardedQueries = 500;
    public int $domainsBlocked = 85000;

    /** @var list<array<string, mixed>> */
    public array $queries = [];
    /** @var list<array<string, mixed>> */
    public array $adlists = [];
    /** @var list<array<string, mixed>> */
    public array $domainRules = [];
    /** @var list<string> */
    public array $dnsHosts = ['10.0.0.20 nas.lan'];
    /** @var list<string> */
    public array $cnameRecords = ['files.lan,nas.lan'];
    public string $dnsDomain = 'lan';
    /** @var list<array<string, mixed>> */
    public array $dhcpLeases = [];
    /** @var list<string> */
    public array $dhcpHosts = ['02:00:5e:00:53:01,10.0.0.20,nas'];
    /** @var list<array<string, mixed>> */
    public array $networkDevices = [];

    /** @var list<array{method: string, path: string, headers: array<string, string>, body: ?string}> */
    public array $requests = [];

    public function __construct(string $name, ?string $password = null, ?string $bearerToken = null)
    {
        $this->name = $name;
        $this->password = $password;
        $this->bearerToken = $bearerToken;
        $this->adlists = [
            [
                'id' => 1,
                'address' => 'https://example.org/blocklist.txt',
                'type' => 'block',
                'comment' => 'Default blocklist',
                'enabled' => true,
                'number' => 85000,
                'status' => 1,
                'date_added' => 1700000000,
                'date_updated' => 1700003600,
            ],
        ];
        $this->domainRules = [
            [
                'id' => 1,
                'domain' => 'ads.example.net',
                'type' => 'deny',
                'kind' => 'exact',
                'comment' => 'Tracker',
                'enabled' => true,
                'date_added' => 1700000000,
            ],
        ];
    }

    /**
     * @return Closure(string, string, array<string, string>, ?string, int, int, bool): array{status: int, body: string, error: string, latency_ms: int}
     */
    public function transport(): Closure
    {
        return function (
            string $method,
            string $url,
            array $headers,
            ?string $body,
            int $timeout,
            int $connectTimeout,
            bool $verifyTls
        ): array {
            $parsed = parse_url($url);
            $path = (string)($parsed['path'] ?? '/');
            $queryStr = (string)($parsed['query'] ?? '');
            $query = [];
            if ($queryStr !== '') {
                parse_str($queryStr, $query);
            }
            $this->requests[] = [
                'method' => $method,
                'path' => $path,
                'headers' => $headers,
                'body' => $body,
            ];

            if ($this->failAll) {
                return ['status' => 0, 'body' => '', 'error' => 'Failed to connect to host', 'latency_ms' => 5];
            }

            if ($method === 'GET' && $path === '/health') {
                return $this->json(200, [
                    'status' => 'ok',
                    'service' => 'bunyip-dns',
                    'version' => '0.2.5',
                    'uptime_seconds' => 3600,
                    'blocking_active' => $this->blockingActive,
                    'dhcp_active' => true,
                    'dhcp_leases' => count($this->dhcpLeases),
                    'blocklist_domains' => $this->domainsBlocked,
                    'total_queries' => $this->totalQueries,
                    'blocked_queries' => $this->blockedQueries,
                ]);
            }

            if ($method === 'POST' && $path === '/api/auth') {
                $this->authCalls++;
                $data = $body !== null ? Json::decodeArray($body) : [];
                $pw = (string)($data['password'] ?? '');
                if ($this->password === null && $this->bearerToken === null) {
                    return $this->json(200, [
                        'session' => ['valid' => true, 'sid' => null, 'csrf' => null, 'validity' => 1800],
                    ]);
                }
                if ($this->password !== null && hash_equals($this->password, $pw)) {
                    $this->activeSid = 'sid-' . $this->authCalls . '-abcdef';
                    $this->activeCsrf = 'csrf-' . $this->authCalls . '-123456';
                    return $this->json(200, [
                        'session' => [
                            'valid' => true,
                            'sid' => $this->activeSid,
                            'csrf' => $this->activeCsrf,
                            'validity' => 1800,
                        ],
                    ]);
                }
                return $this->json(401, [
                    'session' => ['valid' => false, 'sid' => null, 'csrf' => null, 'message' => 'password incorrect'],
                    'error' => ['key' => 'unauthorized', 'message' => 'Invalid credentials'],
                ]);
            }

            // Auth check on /api/*
            $authErr = $this->checkAuth($method, $headers);
            if ($authErr !== null) {
                return $authErr;
            }

            if ($this->failMutations && !in_array($method, ['GET', 'HEAD'], true)) {
                return $this->json(500, ['error' => ['key' => 'internal', 'message' => 'Simulated node write failure']]);
            }

            if ($method === 'GET' && $path === '/api/v1/version') {
                return $this->json(200, ['name' => 'bunyip-dns', 'version' => '0.2.5', 'schema_version' => 1]);
            }

            if ($method === 'GET' && $path === '/api/stats/summary') {
                $pct = $this->totalQueries > 0 ? ($this->blockedQueries * 100.0) / $this->totalQueries : 0.0;
                return $this->json(200, [
                    'queries' => [
                        'total' => $this->totalQueries,
                        'blocked' => $this->blockedQueries,
                        'percent_blocked' => $pct,
                        'unique_domains' => 312,
                        'forwarded' => $this->forwardedQueries,
                        'cached' => $this->cachedQueries,
                    ],
                    'clients' => ['active' => 14, 'total' => 18],
                    'blocklist' => [
                        'domains_being_blocked' => $this->domainsBlocked,
                        'last_update' => 1700003600,
                    ],
                ]);
            }

            if ($path === '/api/dns/blocking') {
                if ($method === 'GET') {
                    return $this->json(200, [
                        'blocking' => $this->blockingActive ? 'enabled' : 'disabled',
                        'timer' => $this->blockingTimer,
                    ]);
                }
                if ($method === 'POST') {
                    $data = $body !== null ? Json::decodeArray($body) : [];
                    $this->blockingActive = !empty($data['blocking']);
                    $this->blockingTimer = isset($data['timer']) && is_numeric($data['timer']) ? (int)$data['timer'] : null;
                    return $this->json(200, [
                        'blocking' => $this->blockingActive ? 'enabled' : 'disabled',
                        'timer' => $this->blockingTimer,
                    ]);
                }
            }

            if ($method === 'GET' && $path === '/api/queries') {
                return $this->json(200, [
                    'queries' => $this->queries,
                    'cursor' => 100,
                    'recordsTotal' => count($this->queries),
                    'recordsFiltered' => count($this->queries),
                ]);
            }

            if ($method === 'POST' && $path === '/api/v1/blocklist/update') {
                return $this->json(200, ['status' => 'ok', 'unique_keys' => $this->domainsBlocked, 'elapsed_ms' => 42]);
            }

            if ($path === '/api/lists') {
                if ($method === 'GET') {
                    return $this->json(200, ['lists' => $this->adlists]);
                }
                if ($method === 'POST') {
                    $data = $body !== null ? Json::decodeArray($body) : [];
                    $entry = [
                        'id' => count($this->adlists) + 1,
                        'address' => (string)($data['address'] ?? ''),
                        'type' => (string)($query['type'] ?? 'block'),
                        'comment' => (string)($data['comment'] ?? ''),
                        'enabled' => !empty($data['enabled']),
                        'number' => 0,
                        'status' => 0,
                        'date_updated' => 0,
                    ];
                    $this->adlists[] = $entry;
                    return $this->json(201, ['lists' => [$entry]]);
                }
            }

            if (str_starts_with($path, '/api/lists/')) {
                $addr = rawurldecode(substr($path, strlen('/api/lists/')));
                if ($method === 'PUT') {
                    $data = $body !== null ? Json::decodeArray($body) : [];
                    foreach ($this->adlists as &$l) {
                        if ($l['address'] === $addr) {
                            if (array_key_exists('enabled', $data)) {
                                $l['enabled'] = (bool)$data['enabled'];
                            }
                            return $this->json(200, ['lists' => [$l]]);
                        }
                    }
                    return $this->json(404, ['error' => ['key' => 'not_found', 'message' => 'Adlist not found']]);
                }
                if ($method === 'DELETE') {
                    $this->adlists = array_values(array_filter($this->adlists, static fn (array $l): bool => $l['address'] !== $addr));
                    return ['status' => 204, 'body' => '', 'error' => '', 'latency_ms' => 2];
                }
            }

            if ($method === 'GET' && $path === '/api/domains') {
                return $this->json(200, ['domains' => $this->domainRules]);
            }

            if (preg_match('#^/api/domains/(allow|deny)/(exact|regex)$#', $path, $m) && $method === 'POST') {
                $data = $body !== null ? Json::decodeArray($body) : [];
                $rule = [
                    'id' => count($this->domainRules) + 1,
                    'domain' => (string)($data['domain'] ?? ''),
                    'type' => $m[1],
                    'kind' => $m[2],
                    'comment' => (string)($data['comment'] ?? ''),
                    'enabled' => true,
                    'date_added' => 1700000000,
                ];
                $this->domainRules[] = $rule;
                return $this->json(201, ['domains' => [$rule]]);
            }

            if (preg_match('#^/api/domains/(allow|deny)/(exact|regex)/(.+)$#', $path, $m) && $method === 'DELETE') {
                $dom = rawurldecode($m[3]);
                $this->domainRules = array_values(array_filter(
                    $this->domainRules,
                    static fn (array $r): bool => !($r['type'] === $m[1] && $r['kind'] === $m[2] && $r['domain'] === $dom)
                ));
                return ['status' => 204, 'body' => '', 'error' => '', 'latency_ms' => 2];
            }

            if ($method === 'GET' && $path === '/api/config/dns/hosts') {
                return $this->json(200, ['config' => ['dns' => ['hosts' => $this->dnsHosts]]]);
            }
            if ($method === 'GET' && $path === '/api/config/dns/cnameRecords') {
                return $this->json(200, ['config' => ['dns' => ['cnameRecords' => $this->cnameRecords]]]);
            }
            if ($method === 'GET' && $path === '/api/config/dns/domain') {
                return $this->json(200, ['config' => ['dns' => ['domain' => ['name' => $this->dnsDomain, 'local' => true]]]]);
            }
            if ($method === 'PATCH' && $path === '/api/config/dns') {
                $data = $body !== null ? Json::decodeArray($body) : [];
                $dns = $data['config']['dns'] ?? [];
                if (isset($dns['hosts']) && is_array($dns['hosts'])) {
                    $this->dnsHosts = array_values($dns['hosts']);
                }
                if (isset($dns['cnameRecords']) && is_array($dns['cnameRecords'])) {
                    $this->cnameRecords = array_values($dns['cnameRecords']);
                }
                return $this->json(200, ['config' => ['dns' => ['hosts' => $this->dnsHosts, 'cnameRecords' => $this->cnameRecords]]]);
            }

            if ($method === 'GET' && $path === '/api/dhcp/leases') {
                return $this->json(200, ['leases' => $this->dhcpLeases]);
            }
            if ($method === 'GET' && $path === '/api/config/dhcp/hosts') {
                return $this->json(200, ['config' => ['dhcp' => ['hosts' => $this->dhcpHosts]]]);
            }
            if ($method === 'PATCH' && $path === '/api/config/dhcp') {
                $data = $body !== null ? Json::decodeArray($body) : [];
                if (isset($data['config']['dhcp']['hosts']) && is_array($data['config']['dhcp']['hosts'])) {
                    $this->dhcpHosts = array_values($data['config']['dhcp']['hosts']);
                }
                return $this->json(200, ['config' => ['dhcp' => ['hosts' => $this->dhcpHosts]]]);
            }
            if ($method === 'GET' && $path === '/api/network/devices') {
                return $this->json(200, ['devices' => $this->networkDevices]);
            }

            return $this->json(404, ['error' => ['key' => 'not_found', 'message' => 'Unknown endpoint ' . $path]]);
        };
    }

    /**
     * @param array<string, string> $headers
     * @return array{status: int, body: string, error: string, latency_ms: int}|null
     */
    private function checkAuth(string $method, array $headers): ?array
    {
        if ($this->password === null && $this->bearerToken === null) {
            return null;
        }
        $lower = array_change_key_case($headers, CASE_LOWER);
        $auth = $lower['authorization'] ?? '';
        $sid = $lower['x-bunyip-sid'] ?? '';
        if (str_starts_with($auth, 'Bearer ')) {
            $sid = substr($auth, 7);
        }

        if ($this->expireNextSession && $this->activeSid !== '' && $sid === $this->activeSid) {
            $this->expireNextSession = false;
            return $this->json(401, ['error' => ['key' => 'unauthorized', 'message' => 'Session expired']]);
        }

        if ($this->bearerToken !== null && hash_equals($this->bearerToken, $sid)) {
            return null;
        }

        if ($this->activeSid === '' || !hash_equals($this->activeSid, $sid)) {
            return $this->json(401, ['error' => ['key' => 'unauthorized', 'message' => 'Invalid or expired session']]);
        }

        if (!in_array($method, ['GET', 'HEAD', 'OPTIONS'], true)) {
            $csrf = $lower['x-bunyip-csrf'] ?? '';
            if ($csrf === '' || !hash_equals($this->activeCsrf, $csrf)) {
                return $this->json(401, ['error' => ['key' => 'unauthorized', 'message' => 'Missing or invalid CSRF header']]);
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array{status: int, body: string, error: string, latency_ms: int}
     */
    private function json(int $status, array $payload): array
    {
        return [
            'status' => $status,
            'body' => Json::encode($payload),
            'error' => '',
            'latency_ms' => 4,
        ];
    }
}

$tmpRoot = sys_get_temp_dir() . '/walkabout-bunyip-test-' . bin2hex(random_bytes(6));
mkdir($tmpRoot . '/config', 0750, true);
mkdir($tmpRoot . '/storage', 0750, true);
register_shutdown_function(static function () use ($tmpRoot): void {
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmpRoot, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $file) {
        if ($file->isDir()) {
            @rmdir($file->getPathname());
        } else {
            @unlink($file->getPathname());
        }
    }
    @rmdir($tmpRoot);
});

$dinkyCaps = class_exists(DinkyConnection::class) ? DinkyConnection::detectCapabilities() : ['embedded_ready' => false];
$useDinky = !empty($dinkyCaps['embedded_ready']);
if (!$useDinky && !extension_loaded('pdo_sqlite')) {
    fwrite(STDERR, "FAIL: Neither DinkyDB FFI nor pdo_sqlite is available.\n");
    exit(1);
}

Config::reset();
Config::setRootDir($tmpRoot);
Config::load([
    'app' => [
        'name' => 'Walkabout Bunyip Test',
        'url' => 'https://example.test',
        'secret_key' => 'test-only-bunyip-dns-unit-key-0123456789abcdef',
    ],
]);

/**
 * Execute a multi-statement SQL file cleanly across DinkyDB and SQLite.
 */
function execSqlBatch(PDO|DinkyConnection $db, string $sql): void
{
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
}

/**
 * Create a fresh isolated DinkyDB (or SQLite fallback) database with Bunyip DNS migrations,
 * Core system_settings, and vpn_peers.
 */
function createTestDb(string $moduleRoot, string $tmpRoot, bool $useDinky, string $tag): PDO|DinkyConnection
{
    $dbPath = $tmpRoot . '/storage/' . $tag . ($useDinky ? '.dinky' : '.sqlite');
    $dbCfg = $useDinky
        ? ['driver' => 'dinkydb', 'mode' => 'embedded', 'path' => $dbPath]
        : ['driver' => 'sqlite', 'path' => $dbPath];
    $conn = Database::createConnection($dbCfg);

    $migFile = $moduleRoot . '/migrations/' . ($useDinky ? '0001_bunyip_dns.dinky.sql' : '0001_bunyip_dns.sqlite.sql');
    $sql = file_get_contents($migFile);
    assertTrue(is_string($sql) && $sql !== '', 'Migration file exists and is non-empty');
    execSqlBatch($conn, (string)$sql);

    $pkDef = $useDinky ? 'INTEGER PRIMARY KEY AUTO_INCREMENT' : 'INTEGER PRIMARY KEY';
    $strict = $useDinky ? '' : ' STRICT';

    execSqlBatch($conn, <<<SQL
        CREATE TABLE system_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        ){$strict};
        CREATE TABLE vpn_peers (
            id {$pkDef},
            peer_name TEXT NOT NULL,
            display_label TEXT NOT NULL,
            assigned_ip TEXT NOT NULL,
            is_paused INTEGER NOT NULL DEFAULT 0
        ){$strict};
    SQL);

    return $conn;
}

// =========================================================================
// TEST 1: Manifest v2 & Mode-Scoped Prerequisites
// =========================================================================
echo "1. Testing manifest.json v2 & mode-scoped prerequisites...\n";

$manifestRaw = file_get_contents($moduleRoot . '/manifest.json');
$manifest = is_string($manifestRaw) ? Json::decodeArray($manifestRaw) : [];
assertSame('bunyip-dns', $manifest['slug'] ?? null, 'manifest slug is bunyip-dns');
assertSame('0.2.2', $manifest['version'] ?? null, 'manifest version is 0.2.2');
// Verify optional 4th-column per-host DHCP gateway parsing preserves backward compat
$p3 = \WalkaboutExt\BunyipDns\MultiNodeCoordinator::parseDhcpHostLine('aa:bb:cc:dd:ee:01,10.0.0.20,desktop');
assertSame('', $p3['router'] ?? null, '3-field DHCP host has empty router');
$p4 = \WalkaboutExt\BunyipDns\MultiNodeCoordinator::parseDhcpHostLine('aa:bb:cc:dd:ee:02,10.0.0.30,living-tv,10.0.0.4');
assertSame('10.0.0.4', $p4['router'] ?? null, '4-field DHCP host parses custom router');
assertSame('stable', $manifest['status'] ?? null, 'manifest status is stable');
assertSame(true, $manifest['has_os_deps'] ?? null, 'manifest has_os_deps is true');
assertSame('/network/settings', $manifest['settings_route'] ?? null, 'manifest settings_route is /network/settings');
assertSame('/network', $manifest['nav_url'] ?? null, 'manifest nav_url is /network');
assertSame(['bunyip-dns'], $manifest['requires']['bins']['local'] ?? null, 'local bins requires bunyip-dns');
assertSame([], $manifest['requires']['bins']['remote'] ?? null, 'remote bins is empty');
assertSame(['bunyip-dns'], $manifest['requires']['services']['local'] ?? null, 'local services requires bunyip-dns');
assertSame([], $manifest['requires']['services']['remote'] ?? null, 'remote services is empty');
assertSame(['bunyip_nodes', 'bunyip_settings'], $manifest['uninstall']['tables'] ?? null, 'uninstall declares owned tables');

$remotePrereqs = ExtensionLoader::checkPrerequisites($manifest, 'remote');
assertSame(true, (bool)($remotePrereqs['ok'] ?? false), 'remote mode prerequisites pass without local binary');
assertSame([], (array)($remotePrereqs['missing'] ?? []), 'remote mode has zero missing prerequisites');

// Verify all 3 portable migration SQL files exist and have both tables.
foreach (['dinky', 'sqlite', 'mysql'] as $engine) {
    $migFile = $moduleRoot . '/migrations/0001_bunyip_dns.' . $engine . '.sql';
    assertTrue(is_file($migFile), "migration file exists for {$engine}");
    $migContent = (string)file_get_contents($migFile);
    assertTrue(str_contains($migContent, 'CREATE TABLE IF NOT EXISTS bunyip_nodes'), "{$engine} migration creates bunyip_nodes");
    assertTrue(str_contains($migContent, 'CREATE TABLE IF NOT EXISTS bunyip_settings'), "{$engine} migration creates bunyip_settings");
}

// =========================================================================
// TEST 2: BunyipApiClient Auth Modes, Re-Login, URL Normalization & Redaction
// =========================================================================
echo "2. Testing BunyipApiClient auth, CSRF, Bearer fallback, and redaction...\n";

assertSame('http://10.0.0.53:8080', BunyipApiClient::normalizeBaseUrl('http://10.0.0.53:8080/api/'), 'normalizeBaseUrl strips /api/');
assertSame('https://dns.example.lan:8443', BunyipApiClient::normalizeBaseUrl('https://dns.example.lan:8443/'), 'normalizeBaseUrl strips trailing slash');
assertThrows(static fn () => BunyipApiClient::normalizeBaseUrl('ftp://invalid.host'), InvalidArgumentException::class, 422, 'rejects non-http scheme');

// 2a. Unauthenticated local node
$openNode = new FakeBunyipNode('Local Open');
$openClient = new BunyipApiClient('http://127.0.0.1:8080/api', '', true, 5, 2, $openNode->transport());
$health = $openClient->health();
assertSame('ok', $health['status'] ?? null, 'open node /health returns ok');
assertSame(0, $openNode->authCalls, 'open node does not call /api/auth');
$blk = $openClient->setBlocking(false, 300);
assertSame('disabled', $blk['blocking'], 'open node setBlocking pauses');
assertSame(300, $blk['timer'], 'open node pause timer preserved');

// 2b. Authenticated node with password -> /api/auth session + CSRF on writes + 401 re-login
$pwNode = new FakeBunyipNode('Auth Node', 's3cr3t-passphrase');
$pwClient = new BunyipApiClient('http://10.0.0.53:8080', 's3cr3t-passphrase', true, 5, 2, $pwNode->transport());
$ver = $pwClient->version();
assertSame('0.2.5', $ver['version'] ?? null, 'session auth GET /api/v1/version succeeds');
assertSame(1, $pwNode->authCalls, 'session auth called /api/auth once');
$blk2 = $pwClient->setBlocking(false, 600);
assertSame('disabled', $blk2['blocking'], 'session auth POST includes X-Bunyip-CSRF and succeeds');

// Simulate expired session -> automatic re-login and retry
$pwNode->expireNextSession = true;
$statsAfterExpiry = $pwClient->statsSummary();
assertSame(1200, (int)($statsAfterExpiry['queries']['total'] ?? 0), 'auto re-login succeeds after 401 session expiry');
assertSame(2, $pwNode->authCalls, 're-authenticated once after session expiry');

// 2c. Pre-minted Bearer SID fallback
$bearerNode = new FakeBunyipNode('Bearer Node', 'different-password', 'pre-minted-sid-token-999');
$bearerClient = new BunyipApiClient('http://10.0.0.54:8080', 'pre-minted-sid-token-999', true, 5, 2, $bearerNode->transport());
$verBearer = $bearerClient->version();
assertSame('0.2.5', $verBearer['version'] ?? null, 'pre-minted Bearer SID fallback succeeds when /api/auth returns 401');

// 2c-legacy. Deployed Bunyip DNS v0.2.5 compatibility (X-FTL-SID/X-FTL-CSRF only, /api/info/version, /api/action/gravity)
$legacyRequests = [];
$legacyClient = new BunyipApiClient(
    'http://10.0.0.56:8080',
    'legacy-v025-pass',
    true,
    5,
    2,
    static function (string $method, string $url, array $headers, ?string $body) use (&$legacyRequests): array {
        $path = (string)(parse_url($url, PHP_URL_PATH) ?? '/');
        $lower = array_change_key_case($headers, CASE_LOWER);
        $legacyRequests[] = ['method' => $method, 'path' => $path, 'headers' => $lower];

        if ($method === 'GET' && $path === '/health') {
            return ['status' => 200, 'body' => Json::encode(['status' => 'ok', 'service' => 'bunyip-dns']), 'error' => '', 'latency_ms' => 3];
        }
        if ($method === 'POST' && $path === '/api/auth') {
            return [
                'status' => 200,
                'body' => Json::encode(['session' => ['valid' => true, 'sid' => 'ftl-sid-1', 'csrf' => 'ftl-csrf-1', 'validity' => 1800]]),
                'error' => '',
                'latency_ms' => 2,
            ];
        }
        // Strictly require X-FTL-SID on all /api/* and X-FTL-CSRF on writes (matches live v0.2.5).
        if (($lower['x-ftl-sid'] ?? '') !== 'ftl-sid-1') {
            return ['status' => 401, 'body' => Json::encode(['error' => ['message' => 'Missing X-FTL-SID header']]), 'error' => '', 'latency_ms' => 1];
        }
        if (!in_array($method, ['GET', 'HEAD'], true) && ($lower['x-ftl-csrf'] ?? '') !== 'ftl-csrf-1') {
            return ['status' => 401, 'body' => Json::encode(['error' => ['message' => 'Missing X-FTL-CSRF header']]), 'error' => '', 'latency_ms' => 1];
        }
        if ($path === '/api/v1/version' || $path === '/api/v1/blocklist/update') {
            return ['status' => 404, 'body' => Json::encode(['error' => ['message' => 'Not Found']]), 'error' => '', 'latency_ms' => 1];
        }
        if ($method === 'GET' && $path === '/api/info/version') {
            return [
                'status' => 200,
                'body' => Json::encode(['version' => ['core' => ['local' => ['version' => 'bunyip-dns-0.2.5', 'branch' => 'rust']]]]),
                'error' => '',
                'latency_ms' => 2,
            ];
        }
        if ($method === 'POST' && $path === '/api/action/gravity') {
            return ['status' => 200, 'body' => Json::encode(['status' => 'ok', 'gravity_entries' => 42000]), 'error' => '', 'latency_ms' => 15];
        }
        return ['status' => 404, 'body' => '{}', 'error' => '', 'latency_ms' => 1];
    }
);
$legacyConn = $legacyClient->testConnection();
assertSame(true, $legacyConn['ok'], 'v0.2.5 compat testConnection succeeds via X-FTL-SID + /api/info/version fallback');
assertSame('0.2.5', $legacyConn['version'], 'v0.2.5 compat extracts nested version.core.local.version cleanly');
$legacyGrav = $legacyClient->triggerBlocklistUpdate();
assertSame('ok', $legacyGrav['status'] ?? null, 'v0.2.5 compat triggerBlocklistUpdate falls back to /api/action/gravity with X-FTL-CSRF');
assertSame(42000, $legacyGrav['gravity_entries'] ?? null, 'v0.2.5 compat gravity payload returned');

// 2d. Secret redaction in transport error messages
$secretLeakClient = new BunyipApiClient(
    'http://10.0.0.55:8080',
    'super-secret-token-xyz',
    true,
    5,
    2,
    static fn (): array => [
        'status' => 0,
        'body' => '',
        'error' => 'Simulated failure echoing super-secret-token-xyz in diagnostics',
        'latency_ms' => 1,
    ]
);
try {
    $secretLeakClient->health();
    assertTrue(false, 'expected exception on transport error');
} catch (RuntimeException $e) {
    assertTrue(!str_contains($e->getMessage(), 'super-secret-token-xyz'), 'error message redacts secret credential');
    assertTrue(str_contains($e->getMessage(), '[redacted]'), 'error message replaces secret with [redacted]');
}

// =========================================================================
// TEST 3: BunyipRepository & Crypto AEAD Token Round-Trip
// =========================================================================
echo "3. Testing BunyipRepository & Crypto token round-trip...\n";

$pdo = createTestDb($moduleRoot, $tmpRoot, $useDinky, 'repo');
$repo = new BunyipRepository($pdo);

$savedNode = $repo->saveNode([
    'name' => 'Primary DNS',
    'role' => 'primary',
    'base_url' => 'http://10.0.0.53:8080/api/',
    'api_token' => 'my-node-api-password',
    'verify_tls' => true,
    'is_enabled' => true,
]);
assertSame('http://10.0.0.53:8080', $savedNode['base_url'], 'repo normalizes base_url');
assertSame(true, $savedNode['has_token'], 'sanitized node reports has_token=true');
assertTrue(!array_key_exists('api_token_enc', $savedNode), 'sanitized node strips api_token_enc');

$internalNode = $repo->findNodeById((int)$savedNode['id'], true);
assertTrue(is_array($internalNode), 'internal node lookup succeeds');
$cipher = (string)($internalNode['api_token_enc'] ?? '');
assertTrue(str_starts_with($cipher, Crypto::ENVELOPE_PREFIX), 'token is encrypted with Crypto v2: AEAD envelope');
assertTrue(!str_contains($cipher, 'my-node-api-password'), 'ciphertext does not contain plaintext password');
assertSame('my-node-api-password', $repo->decryptToken($cipher), 'Crypto decrypt round-trip matches plaintext');

// Updating node with blank api_token preserves existing secret; clear_token clears it.
$repo->saveNode([
    'id' => (int)$savedNode['id'],
    'name' => 'Primary DNS Renamed',
    'role' => 'primary',
    'base_url' => 'http://10.0.0.53:8080',
    'api_token' => '',
    'verify_tls' => true,
    'is_enabled' => true,
]);
$afterKeep = $repo->findNodeById((int)$savedNode['id'], true);
assertSame('my-node-api-password', $repo->decryptToken((string)($afterKeep['api_token_enc'] ?? '')), 'blank api_token preserves existing secret on edit');

$repo->saveNode([
    'id' => (int)$savedNode['id'],
    'name' => 'Primary DNS Renamed',
    'role' => 'primary',
    'base_url' => 'http://10.0.0.53:8080',
    'clear_token' => true,
    'verify_tls' => true,
    'is_enabled' => true,
]);
$afterClear = $repo->findNodeById((int)$savedNode['id'], false);
assertSame(false, $afterClear['has_token'] ?? null, 'clear_token removes encrypted token');

// Duplicate URL rejection
assertThrows(
    static fn () => $repo->saveNode([
        'name' => 'Duplicate',
        'role' => 'secondary',
        'base_url' => 'http://10.0.0.53:8080',
    ]),
    InvalidArgumentException::class,
    409,
    'duplicate base_url rejected with 409'
);

// =========================================================================
// TEST 4: MultiNodeCoordinator HA Merged Reads & Partial-Failure Fan-Out
// =========================================================================
echo "4. Testing MultiNodeCoordinator HA merge, failover, and partial-failure fan-out...\n";

$primaryFake = new FakeBunyipNode('Primary DNS', 'pw-primary');
$primaryFake->totalQueries = 1000;
$primaryFake->blockedQueries = 250;
$primaryFake->queries = [
    [
        'id' => 10,
        'time' => 1700001000.5,
        'type' => 'A',
        'status' => 'BLOCKLIST',
        'domain' => 'ads.example.com',
        'client' => ['ip' => '10.0.0.101', 'name' => 'laptop.lan'],
        'reply' => ['type' => 'IP', 'time' => 0.0012],
    ],
];
$primaryFake->dhcpLeases = [
    ['expires' => 1700090000, 'hwaddr' => '02:00:5e:00:53:10', 'ip' => '10.0.0.101', 'name' => 'laptop', 'clientid' => 'cid1'],
];
$primaryFake->networkDevices = [
    ['hwaddr' => '02:00:5e:00:53:10', 'interface' => 'eth0', 'firstSeen' => 1700000000, 'lastQuery' => 1700001000, 'numQueries' => 80, 'ips' => [['ip' => '10.0.0.101', 'name' => 'laptop.lan']]],
];

$secondaryFake = new FakeBunyipNode('Secondary DNS', 'pw-secondary');
$secondaryFake->totalQueries = 500;
$secondaryFake->blockedQueries = 50;
$secondaryFake->queries = [
    [
        'id' => 20,
        'time' => 1700002000.5,
        'type' => 'AAAA',
        'status' => 'FORWARDED',
        'domain' => 'docs.example.org',
        'client' => ['ip' => '10.0.0.102', 'name' => 'phone.lan'],
        'reply' => ['type' => 'IP', 'time' => 0.015],
    ],
];
$secondaryFake->dhcpLeases = [
    ['expires' => 1700090000, 'hwaddr' => '02:00:5e:00:53:10', 'ip' => '10.0.0.101', 'name' => 'laptop', 'clientid' => 'cid1'],
    ['expires' => 1700095000, 'hwaddr' => '02:00:5e:00:53:11', 'ip' => '10.0.0.102', 'name' => 'phone', 'clientid' => 'cid2'],
];
$secondaryFake->networkDevices = [
    ['hwaddr' => '02:00:5e:00:53:10', 'interface' => 'eth0', 'firstSeen' => 1700000000, 'lastQuery' => 1700002000, 'numQueries' => 20, 'ips' => [['ip' => '10.0.0.101', 'name' => 'laptop.lan']]],
];

$fakeByUrl = [
    'http://10.0.0.53:8080' => $primaryFake,
    'http://10.0.0.54:8080' => $secondaryFake,
];
$clientFactory = static function (array $node) use (&$fakeByUrl): BunyipApiClient {
    $url = (string)$node['base_url'];
    $fake = $fakeByUrl[$url] ?? throw new RuntimeException("No mock node for {$url}");
    return new BunyipApiClient($url, (string)($node['api_token'] ?? ''), true, 5, 2, $fake->transport());
};

$haNodes = [
    ['id' => 1, 'name' => 'Primary DNS', 'role' => 'primary', 'base_url' => 'http://10.0.0.53:8080', 'api_token' => 'pw-primary', 'verify_tls' => true, 'is_enabled' => true, 'sort_order' => 10],
    ['id' => 2, 'name' => 'Secondary DNS', 'role' => 'secondary', 'base_url' => 'http://10.0.0.54:8080', 'api_token' => 'pw-secondary', 'verify_tls' => true, 'is_enabled' => true, 'sort_order' => 20],
];

$coord = new MultiNodeCoordinator($haNodes, $clientFactory);
$probed = $coord->probeAllNodes();
assertSame(2, count($probed['nodes']), 'probed both HA nodes');
assertTrue(!empty($probed['nodes'][0]['online']) && !empty($probed['nodes'][1]['online']), 'both HA nodes online');

$sb = $coord->fetchSummaryAndBlocking($probed['nodes']);
assertSame(1500, $sb['summary']['total_queries'], 'merged total_queries sums both HA nodes');
assertSame(300, $sb['summary']['blocked_queries'], 'merged blocked_queries sums both HA nodes');
assertSame(20.0, $sb['summary']['percent_blocked'], 'merged percent_blocked computed accurately');
assertSame('enabled', $sb['blocking']['status'], 'unified blocking status is enabled');

$qRes = $coord->fetchQueries(['limit' => 20]);
assertSame(2, count($qRes['queries']), 'merged query log contains queries from both nodes');
assertSame('docs.example.org', $qRes['queries'][0]['domain'], 'merged queries sorted descending by time');
assertSame('Secondary DNS', $qRes['queries'][0]['node_name'], 'query row carries node_name');
assertSame(true, $qRes['queries'][1]['is_blocked'], 'BLOCKLIST query marked is_blocked=true');

$dhcpRes = $coord->fetchDhcpAndDevices();
assertSame(2, count($dhcpRes['dhcpLeases']), 'DHCP leases deduplicated across primary and secondary');
assertSame(1, count($dhcpRes['networkDevices']), 'network devices deduplicated by MAC');
assertSame(100, $dhcpRes['networkDevices'][0]['num_queries'], 'device num_queries summed across HA nodes');

// Fan-out mutation succeeds on both nodes
$dnsAdd = $coord->addDnsHost('10.0.0.30', 'media.lan');
assertSame(true, $dnsAdd['all_ok'], 'addDnsHost succeeds on both HA nodes');
assertSame(2, $dnsAdd['succeeded'], 'addDnsHost succeeded count is 2');
assertTrue(in_array('10.0.0.30 media.lan', $primaryFake->dnsHosts, true), 'primary has new DNS host');
assertTrue(in_array('10.0.0.30 media.lan', $secondaryFake->dnsHosts, true), 'secondary has new DNS host');

// Partial failure: Secondary fails write while Primary succeeds
$secondaryFake->failMutations = true;
$partial = $coord->addCnameRecord('tv.lan', 'media.lan');
assertSame(true, $partial['ok'], 'partial failure reports ok=true when 1 node succeeds');
assertSame(false, $partial['all_ok'], 'partial failure reports all_ok=false');
assertSame(1, $partial['succeeded'], 'partial failure succeeded=1');
assertSame(1, $partial['failed'], 'partial failure failed=1');
assertSame(1, count($partial['warnings']), 'partial failure surfaces warning without silently dropping');
assertTrue(in_array('tv.lan,media.lan', $primaryFake->cnameRecords, true), 'primary received CNAME');
assertTrue(!in_array('tv.lan,media.lan', $secondaryFake->cnameRecords, true), 'secondary did not receive CNAME');
$secondaryFake->failMutations = false;

// =========================================================================
// TEST 5: BunyipService Mode Sync & vpn.peers_changed Host Sync
// =========================================================================
echo "5. Testing BunyipService mode sync & vpn.peers_changed integration...\n";

$pdo2 = createTestDb($moduleRoot, $tmpRoot, $useDinky, 'service');
$repo2 = new BunyipRepository($pdo2);
$svc = new BunyipService($repo2, $clientFactory, '');

// Initially unconfigured (0 nodes)
assertSame(null, $svc->resolveEffectiveMode(), '0 nodes resolves to null (unconfigured)');

// Save remote primary + secondary -> mode becomes 'remote'
$svc->saveNode([
    'name' => 'Primary DNS',
    'role' => 'primary',
    'base_url' => 'http://10.0.0.53:8080',
    'api_token' => 'pw-primary',
    'is_enabled' => true,
]);
$svc->saveNode([
    'name' => 'Secondary DNS',
    'role' => 'secondary',
    'base_url' => 'http://10.0.0.54:8080',
    'api_token' => 'pw-secondary',
    'is_enabled' => true,
]);
assertSame('remote', $svc->resolveEffectiveMode(), 'remote nodes resolve effective mode to remote');
assertSame('remote', $repo2->getSetting('bunyip_mode'), 'bunyip_settings.bunyip_mode synced to remote');
$sysMode = (string)$pdo2->query("SELECT setting_value FROM system_settings WHERE setting_key = 'bunyip_dns_mode'")->fetchColumn();
assertSame('remote', $sysMode, 'Core system_settings.bunyip_dns_mode synced to remote');

// Add a local loopback node -> mode switches to 'local'
$localNode = $svc->saveNode([
    'name' => 'Local DNS',
    'role' => 'standalone',
    'base_url' => 'http://127.0.0.1:8080',
    'is_enabled' => true,
]);
assertSame('local', $svc->resolveEffectiveMode(), 'loopback node switches effective mode to local');
$svc->deleteNode((int)$localNode['id']);
assertSame('remote', $svc->resolveEffectiveMode(), 'deleting local node restores remote mode');

// Populate vpn_peers (2 active + 1 paused)
$pdo2->exec("INSERT INTO vpn_peers (peer_name, display_label, assigned_ip, is_paused) VALUES ('alice-laptop', 'Alice Laptop', '10.66.66.2/32', 0)");
$pdo2->exec("INSERT INTO vpn_peers (peer_name, display_label, assigned_ip, is_paused) VALUES ('Bob Phone!', 'Bob Phone', '10.66.66.3/32', 0)");
$pdo2->exec("INSERT INTO vpn_peers (peer_name, display_label, assigned_ip, is_paused) VALUES ('paused-tablet', 'Paused Tablet', '10.66.66.4/32', 1)");

// Sync disabled by default -> safe no-op
$syncDisabled = $svc->syncVpnPeersToDns();
assertSame(true, $syncDisabled['skipped'], 'VPN DNS sync safely no-ops when disabled');

// Seed an existing stale *.vpn.lan record on Primary to verify replacement without touching LAN records
$primaryFake->dnsHosts = ['10.0.0.20 nas.lan', '10.66.66.99 old-peer.vpn.lan'];
$secondaryFake->dnsHosts = ['10.0.0.20 nas.lan'];

$svc->saveSettings(['vpn_dns_sync_enabled' => true, 'vpn_dns_domain' => 'vpn.lan']);
$syncRes = $svc->syncVpnPeersToDns();
assertSame(false, $syncRes['skipped'], 'VPN DNS sync executes when enabled');
assertSame(true, $syncRes['all_ok'], 'VPN DNS sync fans out cleanly to both HA nodes');
assertSame(2, $syncRes['synced_count'], 'syncs only 2 active peers (ignores paused peer)');
assertTrue(in_array('10.0.0.20 nas.lan', $primaryFake->dnsHosts, true), 'preserves manual LAN host untouched');
assertTrue(!in_array('10.66.66.99 old-peer.vpn.lan', $primaryFake->dnsHosts, true), 'prunes stale *.vpn.lan host');
assertTrue(in_array('10.66.66.2 alice-laptop.vpn.lan', $primaryFake->dnsHosts, true), 'primary gets alice-laptop.vpn.lan');
assertTrue(in_array('10.66.66.3 bob-phone.vpn.lan', $secondaryFake->dnsHosts, true), 'secondary gets sanitized bob-phone.vpn.lan');

// Test bootstrap.php EventBus registration (`nav.command_palette` & `vpn.peers_changed`)
require $moduleRoot . '/bootstrap.php';
$palette = EventBus::apply('nav.command_palette', []);
$paletteIds = array_column($palette, 'id');
assertTrue(in_array('ext-bunyip-dns', $paletteIds, true), 'bootstrap registers nav.command_palette entry');
assertTrue(in_array('ext-bunyip-dns-settings', $paletteIds, true), 'bootstrap registers settings command palette entry');

// Trigger vpn.peers_changed when Database is not connected -> safe no-op without throwing
EventBus::trigger('vpn.peers_changed', ['action' => 'created', 'peer_id' => 1]);
assertTrue(true, 'vpn.peers_changed listener safely no-ops when Database is disconnected');

// =========================================================================
// TEST 6: BunyipController Access Guards, CSRF, View Contract & JSON Mode
// =========================================================================
echo "6. Testing BunyipController RBAC, CSRF, view contract, and JSON responses...\n";

if (session_status() === PHP_SESSION_NONE) {
    $_SESSION = [];
}
$validCsrf = bin2hex(random_bytes(32));
$_SESSION['_walkabout_csrf_token'] = $validCsrf;

$lastJson = null;
$lastView = null;
$lastRedirect = null;
$lastFlash = null;

$makeController = static function (
    ?array $user,
    array $privs,
    array $query = [],
    array $body = [],
    ?string $csrf = null,
    bool $wantsJson = false
) use ($svc, &$lastJson, &$lastView, &$lastRedirect, &$lastFlash): BunyipController {
    $lastJson = null;
    $lastView = null;
    $lastRedirect = null;
    $lastFlash = null;
    return new BunyipController(
        $svc,
        static function (int $status, array $payload, array $headers) use (&$lastJson): void {
            $lastJson = ['status' => $status, 'payload' => $payload, 'headers' => $headers];
        },
        static function (string $view, array $data, int $status) use (&$lastView): void {
            $lastView = ['view' => $view, 'data' => $data, 'status' => $status];
        },
        static function (string $url) use (&$lastRedirect): void {
            $lastRedirect = $url;
        },
        static fn (): ?array => $user,
        static fn (string $slug): bool => in_array($slug, $privs, true),
        static fn (): array => $body,
        static fn (): array => $query,
        static fn (): ?string => $csrf,
        static fn (): bool => $wantsJson,
        static function (string $msg, string $type) use (&$lastFlash): void {
            $lastFlash = ['message' => $msg, 'type' => $type];
        }
    );
};

// 6a. Unauthenticated user -> redirects to /login (HTML) or 401 (JSON)
$makeController(null, [])->index();
assertSame('/login', $lastRedirect, 'unauthenticated GET /network redirects to /login');

$makeController(null, [], [], [], null, true)->index();
assertSame(401, $lastJson['status'] ?? null, 'unauthenticated JSON GET /network returns 401');

// 6b. Authenticated user with zero network privileges -> 403
$basicUser = ['id' => 7, 'username' => 'guest', 'is_admin' => 0];
$makeController($basicUser, [])->index();
assertSame(403, $lastView['status'] ?? null, 'user lacking access_network gets 403 on GET /network');

// 6c. Viewer with `access_network` only -> 200 on GET /network, 403 on settings & POST mutations
$viewerUser = ['id' => 8, 'username' => 'viewer', 'is_admin' => 0];
$makeController($viewerUser, ['access_network'], ['tab' => 'overview'])->index();
assertSame(200, $lastView['status'] ?? null, 'access_network user can view GET /network');
assertSame('@ext:bunyip-dns/index', $lastView['view'] ?? null, 'renders @ext:bunyip-dns/index');
assertSame(true, $lastView['data']['fullBleed'] ?? null, 'passes fullBleed=true to index view');
assertSame('bunyip-dns', $lastView['data']['activeNavSlug'] ?? null, 'passes activeNavSlug=bunyip-dns');
assertSame(true, $lastView['data']['canView'] ?? null, 'passes canView=true');
assertSame(false, $lastView['data']['canAdmin'] ?? null, 'passes canAdmin=false for viewer');
assertSame('remote', $lastView['data']['mode'] ?? null, 'passes mode=remote for remote HA nodes');
assertSame(true, (bool)($lastView['data']['prereqs']['ok'] ?? false), 'remote mode prereqs.ok is true');

$makeController($viewerUser, ['access_network'])->settings();
assertSame(403, $lastView['status'] ?? null, 'access_network user gets 403 on GET /network/settings');

$makeController($viewerUser, ['access_network'], [], ['enabled' => '0'], $validCsrf, true)->toggleBlocking();
assertSame(403, $lastJson['status'] ?? null, 'access_network user gets 403 on POST /network/blocking');

// 6d. Admin with bad CSRF -> 403
$adminUser = ['id' => 1, 'username' => 'admin', 'is_admin' => 1];
$makeController($adminUser, ['network_super_admin'], [], ['enabled' => '0'], 'bad-csrf-token', true)->toggleBlocking();
assertSame(403, $lastJson['status'] ?? null, 'POST with invalid CSRF rejected with 403');

// 6e. Admin with valid CSRF -> succeeds and returns JSON / redirect+flash
$makeController($adminUser, ['network_super_admin'], [], ['enabled' => '0', 'timer' => '300'], $validCsrf, true)->toggleBlocking();
assertSame(200, $lastJson['status'] ?? null, 'admin POST /network/blocking with valid CSRF returns 200 JSON');
assertSame(true, $lastJson['payload']['all_ok'] ?? null, 'blocking pause fanned out to all HA nodes');
assertSame(false, $primaryFake->blockingActive, 'primary blocking paused');
assertSame(false, $secondaryFake->blockingActive, 'secondary blocking paused');

// 6f. Partial failure returns 207 JSON & warning flash for HTML
$secondaryFake->failMutations = true;
$makeController($adminUser, ['network_super_admin'], [], ['enabled' => '1'], $validCsrf, true)->toggleBlocking();
assertSame(207, $lastJson['status'] ?? null, 'partial failure returns HTTP 207 JSON');
assertSame(true, $lastJson['payload']['partial'] ?? null, 'partial failure marks partial=true');

$makeController($adminUser, ['network_super_admin'], [], ['enabled' => '1'], $validCsrf, false)->toggleBlocking();
assertSame('warning', $lastFlash['type'] ?? null, 'partial failure sets warning flash in HTML mode');
assertSame('/network?tab=overview', $lastRedirect, 'HTML POST redirects back to overview tab');
$secondaryFake->failMutations = false;

// 6g. GET /network/settings view contract
$makeController($adminUser, ['network_super_admin'])->settings();
assertSame(200, $lastView['status'] ?? null, 'admin GET /network/settings returns 200');
assertSame('@ext:bunyip-dns/settings', $lastView['view'] ?? null, 'renders @ext:bunyip-dns/settings');
assertSame(true, $lastView['data']['fullBleed'] ?? null, 'settings view passes fullBleed=true');
assertSame('bunyip-dns', $lastView['data']['activeNavSlug'] ?? null, 'settings view passes activeNavSlug=bunyip-dns');
assertSame(2, count((array)($lastView['data']['nodes'] ?? [])), 'settings view passes configured nodes');
foreach ((array)($lastView['data']['nodes'] ?? []) as $n) {
    assertTrue(!array_key_exists('api_token_enc', $n), 'settings view never leaks api_token_enc');
}

// 6h. Overview analytics aggregation + view/PHP 8.5 invariants (v0.2.1)
$sampleBaseTs = 1700000000;
$sampleQueries = [
    ['time' => $sampleBaseTs, 'domain' => 'ads.example.com', 'client_ip' => '10.0.0.10', 'client_name' => 'laptop', 'is_blocked' => true],
    ['time' => $sampleBaseTs + 10, 'domain' => 'ads.example.com', 'client_ip' => '10.0.0.10', 'client_name' => 'laptop', 'is_blocked' => true],
    ['time' => $sampleBaseTs + 20, 'domain' => 'tracker.example.net', 'client_ip' => '10.0.0.20', 'client_name' => 'phone', 'is_blocked' => true],
    ['time' => $sampleBaseTs + 120, 'domain' => 'docs.example.org', 'client_ip' => '10.0.0.10', 'client_name' => 'laptop', 'is_blocked' => false],
    ['time' => $sampleBaseTs + 180, 'domain' => 'api.example.org', 'client_ip' => '10.0.0.30', 'client_name' => '', 'is_blocked' => false],
];
$overviewSummary = BunyipService::summarizeOverviewQueries($sampleQueries);
assertTrue(count($overviewSummary['querySeries']) >= 2, 'summarizeOverviewQueries produces >=2 timeseries buckets');
assertSame('ads.example.com', $overviewSummary['topBlocked'][0]['domain'] ?? null, 'topBlocked ranks most-blocked domain first');
assertSame(2, $overviewSummary['topBlocked'][0]['count'] ?? null, 'topBlocked counts blocked hits accurately');
assertSame('laptop', $overviewSummary['topClients'][0]['client'] ?? null, 'topClients ranks busiest client first');
assertSame(3, $overviewSummary['topClients'][0]['total'] ?? null, 'topClients sums total queries per client');
assertSame(2, $overviewSummary['topClients'][0]['blocked'] ?? null, 'topClients sums blocked queries per client');

$indexViewSrc = (string)file_get_contents($moduleRoot . '/views/index.phtml');
assertTrue(str_contains($indexViewSrc, 'Chart::render('), 'index.phtml renders Core Chart::render() timeseries');
assertTrue(str_contains($indexViewSrc, 'data-dialog-trigger="bunyip-dhcp-drawer"'), 'index.phtml uses data-dialog-trigger for DHCP reservation drawer');
assertTrue(str_contains($indexViewSrc, 'data-bunyip-reserve-lease="1"'), 'index.phtml provides 1-click Reserve IP action on active DHCP leases');
assertTrue(str_contains($indexViewSrc, 'id="bunyip-query-autorefresh"') || str_contains($indexViewSrc, "'id' => 'bunyip-query-autorefresh'"), 'index.phtml includes 10s live auto-refresh toggle');
assertTrue(!str_contains($indexViewSrc, "Chip::render(") || !preg_match("/Chip::render\([^;]+'destructive'/", $indexViewSrc), 'index.phtml uses Chip error variant instead of destructive');
$apiClientSrc = (string)file_get_contents($moduleRoot . '/src/BunyipApiClient.php');
assertTrue(!str_contains($apiClientSrc, 'curl_close('), 'BunyipApiClient avoids deprecated PHP 8.5 curl_close()');

// =========================================================================
// TEST 7: CLI Subcommands (`status`, unknown subcommand)
// =========================================================================
echo "7. Testing cli.php subcommands...\n";

$cliHandler = require $moduleRoot . '/cli.php';
assertTrue(is_callable($cliHandler), 'cli.php returns a callable handler');

ob_start();
$codeJson = $cliHandler(['status', '--json']);
$outJson = (string)ob_get_clean();
assertSame(0, $codeJson, 'cli status --json exits 0');
$decodedCli = Json::tryDecode($outJson, null, true);
assertTrue(is_array($decodedCli) && !empty($decodedCli['ok']), 'cli status --json prints valid JSON');

ob_start();
$codeAi = $cliHandler(['status', '--ai']);
$outAi = (string)ob_get_clean();
assertSame(0, $codeAi, 'cli status --ai exits 0');
assertTrue(str_starts_with($outAi, '@bunyip-dns cmd=status '), 'cli status --ai outputs canonical @bunyip-dns line');

ob_start();
$codeBad = $cliHandler(['does-not-exist']);
ob_end_clean();
assertSame(1, $codeBad, 'cli unknown subcommand fails closed with exit code 1');

// =========================================================================
// Summary
// =========================================================================
echo sprintf("\nResults: %d passed, %d failed\n", $testsPassed, $testsFailed);
exit($testsFailed > 0 ? 1 : 0);
