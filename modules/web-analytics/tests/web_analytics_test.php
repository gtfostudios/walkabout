<?php

declare(strict_types=1);

/**
 * Unit and contract test suite for the Walkabout Web Analytics module.
 *
 * Covers: manifest contract, AnalyticsConfig (Crypto AEAD round-trip, masking,
 * fallback config file, validation, clear), CloudflareAnalyticsClient (GraphQL
 * payload parsing for 24h/7d/30d, cache hit math, caching & bypass, adaptive
 * fallback, unconfigured & offline handling, secret scrubbing, testConnection),
 * AnalyticsController (auth, RBAC web_analytics_admin vs is_admin, CSRF, JSON
 * and HTML view rendering), EventBus bootstrap hooks, and CLI subcommands.
 *
 * Usage: php modules/web-analytics/tests/web_analytics_test.php
 */

use App\Core\Cache;
use App\Core\Config;
use App\Core\CSRF;
use App\Core\EventBus;
use WalkaboutExt\WebAnalytics\AnalyticsConfig;
use WalkaboutExt\WebAnalytics\AnalyticsController;
use WalkaboutExt\WebAnalytics\AnalyticsPresenter;
use WalkaboutExt\WebAnalytics\CloudflareAnalyticsClient;

// -------------------------------------------------------------------------
// 1. Bootstrap Walkabout Core & Web Analytics Autoloading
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

// Load Core global helpers (e(), csrf_field(), csrf_token(), csp_nonce(), __()) if present.
$helpersFile = $coreAppDir . '/Core/helpers.php';
if (is_file($helpersFile)) {
    require_once $helpersFile;
}

spl_autoload_register(static function (string $class) use ($moduleRoot): void {
    $prefix = 'WalkaboutExt\\WebAnalytics\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = $moduleRoot . '/src/' . $rel . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

// Configure deterministic test encryption key (test-only value, never a real secret).
putenv('WALKABOUT_APP_KEY=test-only-web-analytics-unit-key-0123456789abcdef');

// -------------------------------------------------------------------------
// 2. Minimal Test Harness & Temp Workspace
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

function assertThrows(callable $fn, string $expectedClass, string $message): void
{
    try {
        $fn();
        assertTrue(false, $message . ' (no exception thrown)');
    } catch (\Throwable $e) {
        assertTrue(
            $e instanceof $expectedClass,
            $message . ' (got ' . get_class($e) . ': ' . $e->getMessage() . ')'
        );
    }
}

$tmpRoot = sys_get_temp_dir() . '/wa-web-analytics-test-' . bin2hex(random_bytes(4));
mkdir($tmpRoot . '/config', 0750, true);
mkdir($tmpRoot . '/storage/cache/web-analytics', 0750, true);
Config::setRootDir($tmpRoot);

register_shutdown_function(static function () use ($tmpRoot): void {
    if (!is_dir($tmpRoot)) {
        return;
    }
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmpRoot, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $entry) {
        if ($entry->isDir()) {
            @rmdir($entry->getPathname());
        } else {
            @unlink($entry->getPathname());
        }
    }
    @rmdir($tmpRoot);
});

// -------------------------------------------------------------------------
// 3. Manifest Contract Checks
// -------------------------------------------------------------------------

$manifestRaw = file_get_contents($moduleRoot . '/manifest.json');
$manifest = is_string($manifestRaw) ? json_decode($manifestRaw, true) : null;
assertTrue(is_array($manifest), 'manifest.json parses as valid JSON');
assertSame('web-analytics', $manifest['slug'] ?? null, 'manifest slug is web-analytics');
assertSame('0.2.1', $manifest['version'] ?? null, 'manifest version is 0.2.1');
assertSame('stable', $manifest['status'] ?? null, 'manifest status is stable');
assertSame('WalkaboutExt\\WebAnalytics\\', $manifest['namespace'] ?? null, 'manifest namespace matches');
assertTrue(
    in_array('web_analytics_admin', (array)($manifest['module']['privileges'] ?? []), true),
    'manifest declares web_analytics_admin privilege'
);

// -------------------------------------------------------------------------
// 4. AnalyticsConfig Tests (Setting + Crypto + Fallback File + Clear)
// -------------------------------------------------------------------------

$store = [];
$getter = static function (string $k, mixed $default = null) use (&$store): mixed {
    return array_key_exists($k, $store) ? $store[$k] : $default;
};
$setter = static function (string $k, string $v) use (&$store): void {
    $store[$k] = $v;
};
$fallbackFile = $tmpRoot . '/config/cloudflare_analytics.php';

$config = new AnalyticsConfig($getter, $setter, $fallbackFile);
assertTrue(!$config->isConfigured(), 'AnalyticsConfig starts unconfigured');
assertSame('none', $config->publicState()['source'], 'unconfigured source is none');

// Validation checks
assertThrows(
    static fn () => $config->save('bad id!', 'example.com', 'cf-test-token-1234567890'),
    InvalidArgumentException::class,
    'invalid Zone ID throws InvalidArgumentException'
);
assertThrows(
    static fn () => $config->save('0123456789abcdef0123456789abcdef', 'bad host!', 'cf-test-token-1234567890'),
    InvalidArgumentException::class,
    'invalid Zone Name throws InvalidArgumentException'
);
assertThrows(
    static fn () => $config->save('0123456789abcdef0123456789abcdef', 'example.com', ''),
    InvalidArgumentException::class,
    'missing API token on initial save throws InvalidArgumentException'
);

// Save with encryption
$sampleZoneId = '0123456789abcdef0123456789abcdef';
$sampleToken = 'cf_unit_test_secret_token_9876';
$config->save($sampleZoneId, 'Example.COM', $sampleToken);

assertTrue($config->isConfigured(), 'AnalyticsConfig is configured after save');
assertTrue(
    isset($store[AnalyticsConfig::SETTING_TOKEN_ENC])
    && $store[AnalyticsConfig::SETTING_TOKEN_ENC] !== $sampleToken
    && str_starts_with($store[AnalyticsConfig::SETTING_TOKEN_ENC], 'v2:'),
    'API token is stored encrypted with v2: AEAD envelope, never plaintext'
);
assertSame('example.com', $store[AnalyticsConfig::SETTING_ZONE_NAME], 'zone name normalized to lowercase');

$loaded = $config->load();
assertSame('database', $loaded['source'], 'source is database');
assertSame($sampleToken, $loaded['api_token'], 'encrypted token decrypts cleanly');

$pub = $config->publicState();
assertTrue(!array_key_exists('api_token', $pub), 'publicState omits raw api_token');
assertTrue($pub['has_token'], 'publicState reports has_token=true');
assertSame('****9876', $pub['token_mask'], 'publicState masks token to last 4 chars');

// Updating zone name while leaving token blank preserves existing token
$config->save($sampleZoneId, 'docs.example.com', null);
assertSame('docs.example.com', $config->load()['zone_name'], 'zone name updated');
assertSame($sampleToken, $config->load()['api_token'], 'existing encrypted token preserved when omitted');

// Clear removes DB settings
$config->clear(true);
assertTrue(!$config->isConfigured(), 'AnalyticsConfig unconfigured after clear');
assertSame('', $store[AnalyticsConfig::SETTING_TOKEN_ENC], 'encrypted token cleared in settings store');

// Fallback file support (legacy zones map shape)
file_put_contents(
    $fallbackFile,
    "<?php\nreturn ['api_token' => 'fallback_token_5544', 'zones' => ['legacy.example.com' => 'fedcba9876543210fedcba9876543210']];\n"
);
$fallbackState = $config->load();
assertTrue($fallbackState['configured'], 'fallback config file activates configuration');
assertSame('config_file', $fallbackState['source'], 'source reports config_file');
assertSame('fedcba9876543210fedcba9876543210', $fallbackState['zone_id'], 'fallback zone_id extracted');
assertSame('legacy.example.com', $fallbackState['zone_name'], 'fallback zone_name extracted');
assertSame('****5544', $fallbackState['token_mask'], 'fallback token masked cleanly');

// Clear removes fallback file too
$config->clear(true);
assertTrue(!is_file($fallbackFile), 'clear(true) removes writable fallback file');
assertTrue(!$config->isConfigured(), 'unconfigured after clearing fallback file');

// -------------------------------------------------------------------------
// 5. CloudflareAnalyticsClient: Math, Range Normalization & GraphQL Parsing
// -------------------------------------------------------------------------

assertSame('24h', CloudflareAnalyticsClient::normalizeRange('24h'), 'normalizeRange 24h');
assertSame('24h', CloudflareAnalyticsClient::normalizeRange('1d'), 'normalizeRange 1d alias');
assertSame('7d', CloudflareAnalyticsClient::normalizeRange('7d'), 'normalizeRange 7d');
assertSame('30d', CloudflareAnalyticsClient::normalizeRange('30d'), 'normalizeRange 30d');
assertSame('7d', CloudflareAnalyticsClient::normalizeRange('invalid'), 'normalizeRange invalid falls back to 7d');

assertSame(0.0, CloudflareAnalyticsClient::computeCacheHitPct(0, 0), 'cache hit pct handles 0/0');
assertSame(0.0, CloudflareAnalyticsClient::computeCacheHitPct(0, 500), 'cache hit pct handles 0/500');
assertSame(75.5, CloudflareAnalyticsClient::computeCacheHitPct(755, 1000), 'cache hit pct rounds to 1 decimal');
assertSame(100.0, CloudflareAnalyticsClient::computeCacheHitPct(1200, 1000), 'cache hit pct clamps to 100.0');

$dailyPrimaryData = [
    'viewer' => [
        'zones' => [
            [
                'httpRequests1dGroups' => [
                    [
                        'dimensions' => ['date' => '2026-12-29'],
                        'uniq' => ['uniques' => 420],
                        'sum' => [
                            'requests' => 4000,
                            'pageViews' => 1100,
                            'cachedRequests' => 3000,
                            'bytes' => 52_428_800,
                            'cachedBytes' => 41_943_040,
                            'threats' => 12,
                            'countryMap' => [
                                ['clientCountryName' => 'AU', 'requests' => 2500, 'threats' => 2],
                                ['clientCountryName' => 'US', 'requests' => 1500, 'threats' => 10],
                            ],
                            'responseStatusMap' => [
                                ['edgeResponseStatus' => 200, 'requests' => 3700],
                                ['edgeResponseStatus' => 304, 'requests' => 200],
                                ['edgeResponseStatus' => 404, 'requests' => 90],
                                ['edgeResponseStatus' => 502, 'requests' => 10],
                            ],
                        ],
                    ],
                    [
                        'dimensions' => ['date' => '2026-12-30'],
                        'uniq' => ['uniques' => 580],
                        'sum' => [
                            'requests' => 6000,
                            'pageViews' => 1900,
                            'cachedRequests' => 4500,
                            'bytes' => 104_857_600,
                            'cachedBytes' => 83_886_080,
                            'threats' => 8,
                            'countryMap' => [
                                ['clientCountryName' => 'AU', 'requests' => 3500, 'threats' => 1],
                                ['clientCountryName' => 'DE', 'requests' => 2500, 'threats' => 7],
                            ],
                            'responseStatusMap' => [
                                ['edgeResponseStatus' => 200, 'requests' => 5700],
                                ['edgeResponseStatus' => 404, 'requests' => 280],
                                ['edgeResponseStatus' => 500, 'requests' => 20],
                            ],
                        ],
                    ],
                ],
            ],
        ],
    ],
];

$adaptiveData = [
    'viewer' => [
        'zones' => [
            [
                'httpRequestsAdaptiveGroups' => [
                    ['count' => 3200, 'dimensions' => ['clientRequestPath' => '/'], 'sum' => ['edgeResponseBytes' => 32_000_000]],
                    ['count' => 1800, 'dimensions' => ['clientRequestPath' => '/api/v1/status'], 'sum' => ['edgeResponseBytes' => 1_800_000]],
                ],
                'firewallEventsAdaptiveGroups' => [
                    ['count' => 14, 'dimensions' => ['action' => 'block', 'source' => 'waf']],
                    ['count' => 6, 'dimensions' => ['action' => 'managed_challenge', 'source' => 'botFight']],
                ],
            ],
        ],
    ],
];

$parsed = CloudflareAnalyticsClient::parseGraphqlPayload(
    $dailyPrimaryData,
    '7d',
    $sampleZoneId,
    'example.com',
    $adaptiveData
);

assertSame(10000, $parsed['totals']['requests'], 'parsed total requests summed across days');
assertSame(7500, $parsed['totals']['cached_requests'], 'parsed cached requests summed');
assertSame(75.0, $parsed['totals']['cache_hit_pct'], 'parsed cache hit ratio is 75.0%');
assertSame(1000, $parsed['totals']['uniques'], 'parsed unique visitors summed');
assertSame(20, $parsed['totals']['threats'], 'parsed threats summed');
assertSame(20, $parsed['totals']['waf_events'], 'parsed WAF events summed');
assertSame(80.0, $parsed['totals']['bandwidth_saved_pct'], 'parsed bandwidth saved pct is 80.0%');
assertSame(9400, $parsed['status_buckets']['2xx'], 'status bucket 2xx');
assertSame(200, $parsed['status_buckets']['3xx'], 'status bucket 3xx');
assertSame(370, $parsed['status_buckets']['4xx'], 'status bucket 4xx');
assertSame(30, $parsed['status_buckets']['5xx'], 'status bucket 5xx');
assertSame('AU', $parsed['top_countries'][0]['country'], 'top country sorted descending');
assertSame(6000, $parsed['top_countries'][0]['requests'], 'top country requests aggregated');
assertSame('/', $parsed['top_paths'][0]['path'], 'top path parsed');
assertSame(3200, $parsed['top_paths'][0]['requests'], 'top path request count');
assertSame(2, count($parsed['series']), 'time series has 2 daily points');

// Hourly 24h parsing check
$hourlyData = [
    'viewer' => [
        'zones' => [
            [
                'httpRequests1hGroups' => [
                    [
                        'dimensions' => ['datetime' => '2026-12-30T08:00:00Z'],
                        'uniq' => ['uniques' => 50],
                        'sum' => [
                            'requests' => 500,
                            'pageViews' => 120,
                            'cachedRequests' => 400,
                            'bytes' => 5_000_000,
                            'cachedBytes' => 4_000_000,
                            'threats' => 1,
                            'countryMap' => [['clientCountryName' => 'US', 'requests' => 500, 'threats' => 1]],
                            'responseStatusMap' => [['edgeResponseStatus' => 200, 'requests' => 500]],
                        ],
                    ],
                ],
            ],
        ],
    ],
];
$parsedHourly = CloudflareAnalyticsClient::parseGraphqlPayload($hourlyData, '24h', $sampleZoneId, 'example.com');
assertSame('08:00', $parsedHourly['series'][0]['label'], 'hourly 24h series formats HH:MM label');
assertSame(80.0, $parsedHourly['totals']['cache_hit_pct'], 'hourly cache hit ratio');

// -------------------------------------------------------------------------
// 6. Client Unconfigured Fallback, Caching, Adaptive Graceful Skip & Offline
// -------------------------------------------------------------------------

Cache::clearMemory();
$httpCalls = 0;
$transportMode = 'ok';
$mockTransport = static function (string $url, array $headers, string $body) use (
    &$httpCalls,
    &$transportMode,
    $dailyPrimaryData,
    $adaptiveData,
    $hourlyData,
    $sampleToken
): array {
    $httpCalls++;
    if ($transportMode === 'offline') {
        return ['status' => 0, 'body' => '', 'error' => 'Could not resolve host with token ' . $sampleToken];
    }
    $req = json_decode($body, true);
    $queryStr = (string)($req['query'] ?? '');
    if (str_contains($queryStr, 'httpRequestsAdaptiveGroups')) {
        if ($transportMode === 'free_plan') {
            return [
                'status' => 200,
                'body' => json_encode(['errors' => [['message' => 'not authorized for adaptive dataset']]]),
                'error' => '',
            ];
        }
        return ['status' => 200, 'body' => json_encode(['data' => $adaptiveData]), 'error' => ''];
    }
    if (str_contains($queryStr, 'httpRequests1hGroups')) {
        return ['status' => 200, 'body' => json_encode(['data' => $hourlyData]), 'error' => ''];
    }
    return ['status' => 200, 'body' => json_encode(['data' => $dailyPrimaryData]), 'error' => ''];
};

$cacheDir = $tmpRoot . '/storage/cache/web-analytics';
$client = new CloudflareAnalyticsClient($config, $mockTransport, 300, $cacheDir);

// Unconfigured fallback makes zero HTTP calls
$unconfRes = $client->fetchSummary('7d');
assertTrue(!$unconfRes['ok'], 'unconfigured fetchSummary returns ok=false');
assertTrue(!$unconfRes['configured'], 'unconfigured fetchSummary reports configured=false');
assertSame(0, $httpCalls, 'unconfigured fetchSummary makes zero HTTP calls');

// Configure & fetch (cold cache -> 2 HTTP calls: primary + adaptive)
$config->save($sampleZoneId, 'example.com', $sampleToken);
$firstFetch = $client->fetchSummary('7d', false);
assertTrue($firstFetch['ok'], 'configured fetchSummary succeeds');
assertTrue(!$firstFetch['cached'], 'first fetch is live (cached=false)');
assertSame(2, $httpCalls, 'cold fetch runs primary + adaptive GraphQL queries');
assertSame(10000, $firstFetch['summary']['totals']['requests'], 'live fetch returns parsed totals');

// Second fetch hits cache (zero extra HTTP calls)
$secondFetch = $client->fetchSummary('7d', false);
assertTrue($secondFetch['ok'], 'cached fetchSummary succeeds');
assertTrue($secondFetch['cached'], 'second fetch is served from cache');
assertSame(2, $httpCalls, 'warm cache makes zero additional HTTP calls');

// Force refresh bypasses cache
$refreshFetch = $client->fetchSummary('7d', true);
assertTrue($refreshFetch['ok'] && !$refreshFetch['cached'], 'forceRefresh bypasses cache');
assertSame(4, $httpCalls, 'forceRefresh executes fresh GraphQL calls');

// Free plan adaptive error still succeeds with core metrics
$client->invalidateCache();
$transportMode = 'free_plan';
$freeFetch = $client->fetchSummary('7d', true);
assertTrue($freeFetch['ok'], 'Free-plan adaptive dataset error still returns ok=true');
assertSame([], $freeFetch['summary']['top_paths'], 'top_paths degrades gracefully to []');
assertSame(10000, $freeFetch['summary']['totals']['requests'], 'core totals intact on Free plan');

// Offline error handling scrubs API token
$client->invalidateCache();
$transportMode = 'offline';
$offlineFetch = $client->fetchSummary('7d', true);
assertTrue(!$offlineFetch['ok'] && $offlineFetch['offline'], 'offline fetch reports ok=false, offline=true');
assertTrue(
    is_string($offlineFetch['error']) && !str_contains($offlineFetch['error'], $sampleToken),
    'offline error scrubs API token'
);

// testConnection checks
$transportMode = 'ok';
$probeOk = $client->testConnection();
assertTrue($probeOk['ok'], 'testConnection succeeds when API reachable');

$transportMode = 'offline';
$probeFail = $client->testConnection();
assertTrue(!$probeFail['ok'], 'testConnection fails cleanly when offline');
assertTrue(
    is_string($probeFail['error']) && !str_contains($probeFail['error'], $sampleToken),
    'testConnection scrubs secret from error'
);

// -------------------------------------------------------------------------
// 7. AnalyticsController Tests (Auth, RBAC, CSRF, JSON & HTML View)
// -------------------------------------------------------------------------

$transportMode = 'ok';
$client->invalidateCache();

$lastJsonStatus = 0;
$lastJsonPayload = [];
$lastViewRef = '';
$lastViewData = [];
$lastViewStatus = 0;
$lastRedirect = '';
$lastFlash = [];

$makeController = static function (
    ?array $user,
    array $privs = [],
    array $query = [],
    array $body = [],
    ?string $csrf = null,
    bool $wantsJson = true
) use (
    $config,
    $client,
    &$lastJsonStatus,
    &$lastJsonPayload,
    &$lastViewRef,
    &$lastViewData,
    &$lastViewStatus,
    &$lastRedirect,
    &$lastFlash
): AnalyticsController {
    $lastJsonStatus = 0;
    $lastJsonPayload = [];
    $lastViewRef = '';
    $lastViewData = [];
    $lastViewStatus = 0;
    $lastRedirect = '';
    $lastFlash = [];

    return new AnalyticsController(
        $config,
        $client,
        static function (int $status, array $payload) use (&$lastJsonStatus, &$lastJsonPayload): void {
            $lastJsonStatus = $status;
            $lastJsonPayload = $payload;
        },
        static function (string $view, array $data, int $status) use (&$lastViewRef, &$lastViewData, &$lastViewStatus): void {
            $lastViewRef = $view;
            $lastViewData = $data;
            $lastViewStatus = $status;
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

// Unauthenticated -> 401 JSON
$ctrl = $makeController(null, [], ['format' => 'json'], [], null, true);
$ctrl->index();
assertSame(401, $lastJsonStatus, 'unauthenticated JSON request returns 401');

// Authenticated without privilege -> 403 JSON
$ctrl = $makeController(['id' => 2, 'username' => 'member', 'is_admin' => 0], [], ['format' => 'json'], [], null, true);
$ctrl->index();
assertSame(403, $lastJsonStatus, 'user without web_analytics_admin returns 403');

// Delegated web_analytics_admin user -> 200 JSON (no secret leaked)
$ctrl = $makeController(
    ['id' => 3, 'username' => 'analyst', 'is_admin' => 0],
    ['web_analytics_admin'],
    ['range' => '24h', 'format' => 'json'],
    [],
    null,
    true
);
$ctrl->index();
assertSame(200, $lastJsonStatus, 'web_analytics_admin user gets 200 JSON');
assertTrue(!empty($lastJsonPayload['ok']), 'JSON payload has ok=true');
assertSame('24h', $lastJsonPayload['range'] ?? null, 'JSON payload respects range=24h');
assertSame(500, $lastJsonPayload['summary']['totals']['requests'] ?? null, 'JSON payload includes 24h totals');
$jsonSerialized = json_encode($lastJsonPayload);
assertTrue(
    is_string($jsonSerialized) && !str_contains($jsonSerialized, $sampleToken),
    'JSON response never exposes Cloudflare API token'
);

// POST /admin/analytics/settings rejects invalid CSRF
$validCsrf = CSRF::token();
$ctrl = $makeController(
    ['id' => 1, 'username' => 'admin', 'is_admin' => 1],
    [],
    [],
    ['zone_id' => $sampleZoneId, 'api_token' => $sampleToken],
    'invalid-csrf-token',
    true
);
$ctrl->saveSettings();
assertSame(403, $lastJsonStatus, 'POST settings rejects invalid CSRF token');

// POST /admin/analytics/settings saves encrypted config with valid CSRF
$ctrl = $makeController(
    ['id' => 1, 'username' => 'admin', 'is_admin' => 1],
    [],
    [],
    [
        'action' => 'save',
        'zone_id' => 'abcdef0123456789abcdef0123456789',
        'zone_name' => 'app.example.com',
        'api_token' => 'new_secret_token_4321',
    ],
    $validCsrf,
    true
);
$ctrl->saveSettings();
assertSame(200, $lastJsonStatus, 'POST settings save returns 200 JSON');
assertTrue(!empty($lastJsonPayload['saved']), 'POST settings save reports saved=true');
assertSame('****4321', $lastJsonPayload['config']['token_mask'] ?? null, 'POST settings masks updated token');

// POST /admin/analytics/refresh bypasses cache
$ctrl = $makeController(
    ['id' => 1, 'username' => 'admin', 'is_admin' => 1],
    [],
    [],
    ['range' => '7d'],
    $validCsrf,
    true
);
$ctrl->refresh();
assertSame(200, $lastJsonStatus, 'POST refresh returns 200 JSON');
assertSame(false, $lastJsonPayload['cached'] ?? null, 'POST refresh returns fresh non-cached summary');

// HTML render smoke test for views/index.phtml (configured state)
$ctrl = $makeController(
    ['id' => 1, 'username' => 'admin', 'is_admin' => 1],
    [],
    ['range' => '7d'],
    [],
    null,
    false
);
$ctrl->index();
assertSame('@ext:web-analytics/index', $lastViewRef, 'HTML GET renders @ext:web-analytics/index');
assertTrue(!empty($lastViewData['fullBleed']), 'controller passes fullBleed=true for flush ModuleHeader');

ob_start();
(static function (string $__file, array $__data): void {
    extract($__data, EXTR_SKIP);
    require $__file;
})($moduleRoot . '/views/index.phtml', $lastViewData);
$renderedConfiguredHtml = (string)ob_get_clean();

assertTrue(str_contains($renderedConfiguredHtml, 'ui-module-header'), 'rendered HTML contains ModuleHeader');
assertTrue(str_contains($renderedConfiguredHtml, 'wa-range-control'), 'rendered HTML contains SegmentedControl');
assertTrue(str_contains($renderedConfiguredHtml, 'wa-settings-drawer'), 'rendered HTML contains Settings Drawer');
assertTrue(str_contains($renderedConfiguredHtml, 'data-dialog-trigger="wa-settings-drawer"'), 'rendered HTML binds data-dialog-trigger for Settings Drawer');
assertTrue(!str_contains($renderedConfiguredHtml, 'data-open-dialog'), 'rendered HTML does not use legacy data-open-dialog attribute');
assertTrue(str_contains($renderedConfiguredHtml, '****4321'), 'rendered HTML shows masked token indicator');
assertTrue(!str_contains($renderedConfiguredHtml, 'new_secret_token_4321'), 'rendered HTML never exposes raw token');
assertTrue(str_contains($renderedConfiguredHtml, '/admin/modules/web-analytics/access'), 'admin sees Privileges header link');
assertTrue(!str_contains($renderedConfiguredHtml, "\u{2014}") && !str_contains($renderedConfiguredHtml, "\u{2013}"), 'rendered HTML has zero em/en dashes');

// POST /admin/analytics/settings clear action & unconfigured HTML render smoke test
$ctrl = $makeController(
    ['id' => 1, 'username' => 'admin', 'is_admin' => 1],
    [],
    [],
    ['action' => 'clear'],
    $validCsrf,
    true
);
$ctrl->saveSettings();
assertSame(200, $lastJsonStatus, 'POST clear returns 200 JSON');
assertTrue(!empty($lastJsonPayload['cleared']), 'POST clear reports cleared=true');
assertTrue(!$config->isConfigured(), 'config is unconfigured after POST clear');

$ctrl = $makeController(
    ['id' => 1, 'username' => 'admin', 'is_admin' => 1],
    [],
    [],
    [],
    null,
    false
);
$ctrl->index();
ob_start();
(static function (string $__file, array $__data): void {
    extract($__data, EXTR_SKIP);
    require $__file;
})($moduleRoot . '/views/index.phtml', $lastViewData);
$renderedUnconfiguredHtml = (string)ob_get_clean();
assertTrue(
    str_contains($renderedUnconfiguredHtml, 'Cloudflare Web Analytics Not Configured'),
    'unconfigured view renders graceful EmptyState'
);

// Regression tests for Accept content negotiation (browser Accept containing both text/html and application/json)
$origAccept = $_SERVER['HTTP_ACCEPT'] ?? null;
$origContentType = $_SERVER['CONTENT_TYPE'] ?? null;
try {
    unset($_SERVER['CONTENT_TYPE']);

    // 1. Browser Accept listing text/html alongside application/json must render HTML.
    $_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml,application/json,*/*;q=0.8';
    $lastJsonStatus = 0;
    $lastViewRef = '';
    $negCtrl = new AnalyticsController(
        $config,
        $client,
        static function (int $status, array $payload) use (&$lastJsonStatus, &$lastJsonPayload): void {
            $lastJsonStatus = $status;
            $lastJsonPayload = $payload;
        },
        static function (string $view, array $data, int $status) use (&$lastViewRef, &$lastViewData, &$lastViewStatus): void {
            $lastViewRef = $view;
            $lastViewData = $data;
            $lastViewStatus = $status;
        },
        static function (string $url) use (&$lastRedirect): void {
            $lastRedirect = $url;
        },
        static fn (): array => ['id' => 1, 'username' => 'admin', 'is_admin' => 1],
        static fn (string $slug): bool => true,
        static fn (): array => [],
        static fn (): array => []
    );
    $negCtrl->index();
    assertSame('@ext:web-analytics/index', $lastViewRef, 'Accept text/html,...,application/json renders HTML view');
    assertSame(0, $lastJsonStatus, 'Accept text/html,...,application/json does not emit JSON');

    // 2. Explicit Accept: application/json returns JSON.
    $_SERVER['HTTP_ACCEPT'] = 'application/json';
    $lastJsonStatus = 0;
    $lastViewRef = '';
    $negCtrl->index();
    assertSame(200, $lastJsonStatus, 'Accept application/json returns JSON 200');
    assertSame('', $lastViewRef, 'Accept application/json does not render HTML view');

    // 3. Explicit higher q-weight for application/json returns JSON.
    $_SERVER['HTTP_ACCEPT'] = 'text/html;q=0.5, application/json;q=0.9';
    $lastJsonStatus = 0;
    $lastViewRef = '';
    $negCtrl->index();
    assertSame(200, $lastJsonStatus, 'Accept with higher q for application/json returns JSON');

    // 4. Wildcard Accept: */* defaults to HTML.
    $_SERVER['HTTP_ACCEPT'] = '*/*';
    $lastJsonStatus = 0;
    $lastViewRef = '';
    $negCtrl->index();
    assertSame('@ext:web-analytics/index', $lastViewRef, 'Accept */* renders HTML view');

    // 5. ?format=json overrides browser Accept header.
    $_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml,application/json,*/*;q=0.8';
    $lastJsonStatus = 0;
    $lastViewRef = '';
    $negFmtCtrl = new AnalyticsController(
        $config,
        $client,
        static function (int $status, array $payload) use (&$lastJsonStatus, &$lastJsonPayload): void {
            $lastJsonStatus = $status;
            $lastJsonPayload = $payload;
        },
        static function (string $view, array $data, int $status) use (&$lastViewRef, &$lastViewData, &$lastViewStatus): void {
            $lastViewRef = $view;
            $lastViewData = $data;
            $lastViewStatus = $status;
        },
        static function (string $url) use (&$lastRedirect): void {
            $lastRedirect = $url;
        },
        static fn (): array => ['id' => 1, 'username' => 'admin', 'is_admin' => 1],
        static fn (string $slug): bool => true,
        static fn (): array => [],
        static fn (): array => ['format' => 'json']
    );
    $negFmtCtrl->index();
    assertSame(200, $lastJsonStatus, '?format=json returns JSON even with browser Accept header');
} finally {
    if ($origAccept === null) {
        unset($_SERVER['HTTP_ACCEPT']);
    } else {
        $_SERVER['HTTP_ACCEPT'] = $origAccept;
    }
    if ($origContentType === null) {
        unset($_SERVER['CONTENT_TYPE']);
    } else {
        $_SERVER['CONTENT_TYPE'] = $origContentType;
    }
}

// -------------------------------------------------------------------------
// 8. Bootstrap EventBus & CLI Subcommand Checks
// -------------------------------------------------------------------------

require $moduleRoot . '/bootstrap.php';
$paletteItems = EventBus::apply('nav.command_palette', []);
$hasPalette = false;
foreach ($paletteItems as $item) {
    if (is_array($item) && ($item['url'] ?? '') === '/admin/analytics') {
        $hasPalette = true;
        break;
    }
}
assertTrue($hasPalette, 'bootstrap registers nav.command_palette entry');

$cliHandler = require $moduleRoot . '/cli.php';
assertTrue(is_callable($cliHandler), 'cli.php returns callable handler');

ob_start();
$codeJson = $cliHandler(['status', '--json']);
$statusJsonOut = (string)ob_get_clean();
assertSame(0, $codeJson, 'cli status --json exits 0');
$statusDecoded = json_decode($statusJsonOut, true);
assertTrue(is_array($statusDecoded) && ($statusDecoded['module'] ?? '') === 'web-analytics', 'cli status --json outputs module payload');

ob_start();
$codeAi = $cliHandler(['status', '--ai']);
$statusAiOut = (string)ob_get_clean();
assertSame(0, $codeAi, 'cli status --ai exits 0');
assertTrue(str_starts_with($statusAiOut, '@web-analytics cmd=status '), 'cli status --ai outputs @web-analytics header');

ob_start();
$codeBad = $cliHandler(['unknown-subcommand']);
ob_end_clean();
assertSame(1, $codeBad, 'cli unknown subcommand fails closed with exit 1');

// -------------------------------------------------------------------------
// 9. AnalyticsPresenter & View Rendering Checks
// -------------------------------------------------------------------------

$us = AnalyticsPresenter::resolveCountry('US');
assertSame('US', $us['code'], 'resolveCountry maps US ISO code');
assertSame('United States', $us['name'], 'resolveCountry maps US to United States');
assertTrue($us['is_iso'], 'resolveCountry marks US as ISO country');

$au = AnalyticsPresenter::resolveCountry('au');
assertSame('AU', $au['code'], 'resolveCountry uppercases lowercase ISO code');
assertSame('Australia', $au['name'], 'resolveCountry maps AU to Australia');

$tor = AnalyticsPresenter::resolveCountry('T1');
assertSame('Tor Network', $tor['name'], 'resolveCountry maps T1 to Tor Network');
assertTrue(!$tor['is_iso'], 'resolveCountry does not treat T1 as ISO flag code');

$unk = AnalyticsPresenter::resolveCountry('XX');
assertSame('Unknown', $unk['name'], 'resolveCountry maps XX to Unknown');
assertTrue(!$unk['is_iso'], 'resolveCountry does not treat XX as ISO flag code');

$byName = AnalyticsPresenter::resolveCountry('United Kingdom');
assertSame('GB', $byName['code'], 'resolveCountry resolves full country name to ISO code');
assertTrue($byName['is_iso'], 'resolveCountry marks resolved country name as ISO');

$s200 = AnalyticsPresenter::describeStatus(200);
assertSame('Loaded normally', $s200['label'], 'describeStatus 200 has plain-English label');
assertSame('success', $s200['variant'], 'describeStatus 200 uses success variant');

$s301 = AnalyticsPresenter::describeStatus(301);
assertSame('Moved permanently', $s301['label'], 'describeStatus 301 has plain-English label');
assertSame('info', $s301['variant'], 'describeStatus 301 uses info variant');

$s403 = AnalyticsPresenter::describeStatus(403);
assertSame('Blocked for safety', $s403['label'], 'describeStatus 403 has plain-English label');
assertSame('warning', $s403['variant'], 'describeStatus 403 uses warning variant');

$s404 = AnalyticsPresenter::describeStatus(404);
assertSame('Page not found', $s404['label'], 'describeStatus 404 has plain-English label');

$s500 = AnalyticsPresenter::describeStatus(500);
assertSame('Server error', $s500['label'], 'describeStatus 500 has plain-English label');
assertSame('error', $s500['variant'], 'describeStatus 500 uses error variant (not destructive)');

$s522 = AnalyticsPresenter::describeStatus(522);
assertSame('Origin connection issue', $s522['label'], 'describeStatus 522 describes Cloudflare origin issue');
assertSame('error', $s522['variant'], 'describeStatus 522 uses error variant');

$s499 = AnalyticsPresenter::describeStatus(499);
assertSame('Client closed early', $s499['label'], 'describeStatus 499 describes early disconnect');
assertSame('secondary', $s499['variant'], 'describeStatus 499 uses secondary variant');

$chartPoints = AnalyticsPresenter::buildTimeseriesChartData([
    ['label' => 'May 01', 'requests' => 1200, 'cached_requests' => 900, 'threats' => 3],
    ['label' => 'May 02', 'requests' => 1500, 'cached_requests' => 1100, 'threats' => 5],
]);
assertSame(2, count($chartPoints), 'buildTimeseriesChartData preserves chronological points');
assertSame(900, $chartPoints[0]['cached'], 'buildTimeseriesChartData maps cached_requests to cached');
assertSame(5, $chartPoints[1]['threats'], 'buildTimeseriesChartData maps threats');

$outcomeSegs = AnalyticsPresenter::buildStatusOutcomeSegments(['2xx' => 900, '3xx' => 50, '4xx' => 40, '5xx' => 10]);
assertSame(4, count($outcomeSegs), 'buildStatusOutcomeSegments returns all 4 HTTP buckets');
assertSame(90.0, $outcomeSegs[0]['pct'], 'buildStatusOutcomeSegments calculates 2xx percentage');
assertSame('danger', $outcomeSegs[3]['tone'], 'buildStatusOutcomeSegments marks 5xx with danger tone');

// Render views/index.phtml with realistic populated summary to verify Chart, Flag, status labels, and CSP hygiene.
$viewHtml = (static function (string $viewPath): string {
    $isAdmin = true;
    $canAdmin = true;
    $configured = true;
    $activeRange = '7d';
    $csrfToken = 'test-csrf-token';
    $configState = [
        'configured' => true,
        'source' => 'database',
        'zone_id' => '0123456789abcdef0123456789abcdef',
        'zone_name' => 'example.com',
        'has_token' => true,
        'token_mask' => '****7890',
    ];
    $summary = [
        'cached' => false,
        'totals' => [
            'requests' => 2700,
            'cached_requests' => 2000,
            'cache_hit_pct' => 74.1,
            'bytes' => 52428800,
            'cached_bytes' => 36700160,
            'uniques' => 420,
            'threats' => 8,
            'waf_events' => 2,
        ],
        'status_buckets' => ['2xx' => 2500, '3xx' => 100, '4xx' => 90, '5xx' => 10],
        'top_paths' => [
            ['path' => '/docs/getting-started-with-a-very-long-url-segment', 'requests' => 1200, 'share_pct' => 44.4, 'bytes' => 10485760],
        ],
        'top_countries' => [
            ['country' => 'US', 'requests' => 1800, 'share_pct' => 66.7, 'threats' => 5],
            ['country' => 'AU', 'requests' => 900, 'share_pct' => 33.3, 'threats' => 3],
        ],
        'status_codes' => [
            ['code' => 200, 'class' => '2xx', 'requests' => 2500, 'share_pct' => 92.6, 'last_seen' => '2026-05-02'],
            ['code' => 404, 'class' => '4xx', 'requests' => 90, 'share_pct' => 3.3, 'last_seen' => '2026-05-02'],
            ['code' => 500, 'class' => '5xx', 'requests' => 10, 'share_pct' => 0.4, 'last_seen' => '2026-05-02'],
        ],
        'series' => [
            ['timestamp' => '2026-05-01', 'label' => 'May 01', 'requests' => 1200, 'cached_requests' => 900, 'cache_hit_pct' => 75.0, 'bytes' => 20971520, 'uniques' => 190, 'threats' => 3],
            ['timestamp' => '2026-05-02', 'label' => 'May 02', 'requests' => 1500, 'cached_requests' => 1100, 'cache_hit_pct' => 73.3, 'bytes' => 31457280, 'uniques' => 230, 'threats' => 5],
        ],
    ];
    $error = null;
    ob_start();
    require $viewPath;
    return (string)ob_get_clean();
})($moduleRoot . '/views/index.phtml');

assertTrue(str_contains($viewHtml, 'data-chart-container'), 'rendered view includes Chart::render container');
assertTrue(str_contains($viewHtml, 'id="wa-traffic-chart"'), 'rendered view includes timeseries chart id');
assertTrue(str_contains($viewHtml, '/assets/icons/flags/US.svg'), 'rendered view renders Flag::render for US');
assertTrue(str_contains($viewHtml, 'United States'), 'rendered view renders full country name for US');
assertTrue(str_contains($viewHtml, 'Australia'), 'rendered view renders full country name for AU');
assertTrue(str_contains($viewHtml, 'Traffic Share'), 'rendered view renders Traffic Share column');
assertTrue(str_contains($viewHtml, 'Loaded normally'), 'rendered view includes plain-English 200 status label');
assertTrue(str_contains($viewHtml, 'Page not found'), 'rendered view includes plain-English 404 status label');
assertTrue(str_contains($viewHtml, 'Server error'), 'rendered view includes plain-English 500 status label');
assertTrue(str_contains($viewHtml, 'How requests were handled'), 'rendered view renders SegmentedCapacityBar outcome summary');
assertTrue(str_contains($viewHtml, 'whitespace-normal'), 'rendered view allows wrapping on wide table cells');

$viewSrc = (string)file_get_contents($moduleRoot . '/views/index.phtml');
assertTrue(!preg_match('/\bon[a-z]+\s*=/i', $viewSrc), 'views/index.phtml has zero inline event handlers');
assertTrue(!preg_match('/\bstyle\s*=/i', $viewSrc), 'views/index.phtml has zero inline style attributes');

// -------------------------------------------------------------------------
// Summary
// -------------------------------------------------------------------------

echo sprintf("web-analytics tests: %d passed, %d failed\n", $testsPassed, $testsFailed);
exit($testsFailed > 0 ? 1 : 0);
