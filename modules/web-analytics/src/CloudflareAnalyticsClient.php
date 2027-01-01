<?php

declare(strict_types=1);

namespace WalkaboutExt\WebAnalytics;

use App\Core\Cache;
use App\Core\Config;
use App\Core\Json;
use Closure;
use RuntimeException;

/**
 * Cloudflare GraphQL Analytics API client for the Walkabout Web Analytics module.
 *
 * Fetches zone traffic metrics (requests, cached requests, cache hit ratio, bandwidth,
 * unique visitors, threats/WAF events, top paths, top countries, HTTP status breakdown,
 * and time series) across 24h, 7d, and 30d windows with APCu + file caching.
 */
final class CloudflareAnalyticsClient
{
    public const string GRAPHQL_URL = 'https://api.cloudflare.com/client/v4/graphql';
    public const string CACHE_PREFIX = 'ext:web-analytics:v1:';
    public const int DEFAULT_CACHE_TTL = 300;
    public const string DEFAULT_RANGE = '7d';

    /** @var list<string> */
    public const array ALLOWED_RANGES = ['24h', '7d', '30d'];

    private AnalyticsConfig $config;
    private int $cacheTtl;
    private ?string $fileCacheDir;

    /** @var (Closure(string, list<string>, string): array{status: int, body: string, error: string})|null */
    private ?Closure $httpTransport;

    /**
     * @param (Closure(string, list<string>, string): array{status: int, body: string, error: string})|null $httpTransport
     */
    public function __construct(
        ?AnalyticsConfig $config = null,
        ?Closure $httpTransport = null,
        int $cacheTtl = self::DEFAULT_CACHE_TTL,
        ?string $fileCacheDir = null
    ) {
        $this->config = $config ?? new AnalyticsConfig();
        $this->httpTransport = $httpTransport;
        $this->cacheTtl = max(0, $cacheTtl);
        $this->fileCacheDir = $fileCacheDir ?? Config::storagePath('cache/web-analytics');
    }

    /**
     * Normalize requested time window into one of `24h`, `7d`, or `30d`.
     */
    public static function normalizeRange(string $range): string
    {
        return match (strtolower(trim($range))) {
            '24h', '1d', '1' => '24h',
            '30d', '30' => '30d',
            default => self::DEFAULT_RANGE,
        };
    }

    /**
     * Compute cache hit percentage rounded to one decimal place.
     */
    public static function computeCacheHitPct(int $cachedRequests, int $totalRequests): float
    {
        if ($totalRequests <= 0) {
            return 0.0;
        }
        $clamped = max(0, min($cachedRequests, $totalRequests));
        return round(($clamped / $totalRequests) * 100.0, 1);
    }

    /**
     * Fetch zone analytics summary for `24h`, `7d`, or `30d`, returning a structured result
     * without leaking credentials when unconfigured or offline.
     *
     * @return array{
     *   ok: bool,
     *   configured: bool,
     *   offline: bool,
     *   cached: bool,
     *   range: string,
     *   summary: array<string, mixed>|null,
     *   error: string|null
     * }
     */
    public function fetchSummary(string $range = self::DEFAULT_RANGE, bool $forceRefresh = false): array
    {
        $normRange = self::normalizeRange($range);
        $cfg = $this->config->load();

        if (!$cfg['configured']) {
            return [
                'ok' => false,
                'configured' => false,
                'offline' => false,
                'cached' => false,
                'range' => $normRange,
                'summary' => null,
                'error' => 'Cloudflare Web Analytics is not configured.',
            ];
        }

        $zoneId = $cfg['zone_id'];
        $zoneName = $cfg['zone_name'];
        $apiToken = $cfg['api_token'];
        $cacheKey = $this->buildCacheKey($zoneId, $normRange);

        // 1. Return warm APCu/memory or disk cache entry unless refresh is forced.
        if (!$forceRefresh && $this->cacheTtl > 0) {
            $cached = $this->readCache($cacheKey, $zoneId, $normRange);
            if ($cached !== null) {
                $cached['cached'] = true;
                return [
                    'ok' => true,
                    'configured' => true,
                    'offline' => false,
                    'cached' => true,
                    'range' => $normRange,
                    'summary' => $cached,
                    'error' => null,
                ];
            }
        }

        // 2. Query Cloudflare GraphQL primary dataset (1h groups for 24h, 1d groups for 7d/30d).
        [$since, $until, $sinceIso, $untilIso] = $this->buildWindowBounds($normRange);

        try {
            if ($normRange === '24h') {
                $primaryData = $this->executeGraphql(
                    $apiToken,
                    self::hourlyTrafficQuery(),
                    [
                        'zoneTag' => $zoneId,
                        'since' => $sinceIso,
                        'until' => $untilIso,
                    ]
                );
            } else {
                $primaryData = $this->executeGraphql(
                    $apiToken,
                    self::dailyTrafficQuery(),
                    [
                        'zoneTag' => $zoneId,
                        'since' => $since,
                        'until' => $until,
                    ]
                );
            }

            // 3. Best-effort adaptive query for Top Paths and WAF events (gracefully skipped on plan limits).
            $adaptiveData = null;
            try {
                $adaptiveData = $this->executeGraphql(
                    $apiToken,
                    self::adaptiveBreakdownQuery(),
                    [
                        'zoneTag' => $zoneId,
                        'since' => $sinceIso,
                        'until' => $untilIso,
                    ]
                );
            } catch (\Throwable) {
                $adaptiveData = null;
            }

            $summary = self::parseGraphqlPayload(
                $primaryData,
                $normRange,
                $zoneId,
                $zoneName,
                $adaptiveData,
                $normRange === '24h' ? $sinceIso : $since,
                $normRange === '24h' ? $untilIso : $until
            );

            if ($this->cacheTtl > 0) {
                $this->writeCache($cacheKey, $zoneId, $normRange, $summary);
            }

            return [
                'ok' => true,
                'configured' => true,
                'offline' => false,
                'cached' => false,
                'range' => $normRange,
                'summary' => $summary,
                'error' => null,
            ];
        } catch (\Throwable $e) {
            return [
                'ok' => false,
                'configured' => true,
                'offline' => true,
                'cached' => false,
                'range' => $normRange,
                'summary' => null,
                'error' => self::scrubSecret($e->getMessage(), $apiToken),
            ];
        }
    }

    /**
     * Probe Cloudflare GraphQL connectivity and token permissions for the configured or supplied zone.
     *
     * @return array{
     *   ok: bool,
     *   zone_id: string,
     *   latency_ms: int,
     *   message: string,
     *   error: string|null
     * }
     */
    public function testConnection(?string $zoneId = null, ?string $apiToken = null): array
    {
        $cfg = $this->config->load();
        $resolvedZoneId = $zoneId !== null && trim($zoneId) !== '' ? trim($zoneId) : $cfg['zone_id'];
        $resolvedToken = $apiToken !== null && trim($apiToken) !== '' ? trim($apiToken) : $cfg['api_token'];

        if ($resolvedZoneId === '' || $resolvedToken === '') {
            return [
                'ok' => false,
                'zone_id' => $resolvedZoneId,
                'latency_ms' => 0,
                'message' => '',
                'error' => 'Zone ID and Cloudflare API token are required before testing connectivity.',
            ];
        }

        $today = gmdate('Y-m-d');
        $yesterday = gmdate('Y-m-d', time() - 86400);
        $started = microtime(true);

        try {
            $data = $this->executeGraphql(
                $resolvedToken,
                self::connectivityProbeQuery(),
                [
                    'zoneTag' => $resolvedZoneId,
                    'since' => $yesterday,
                    'until' => $today,
                ]
            );
            $latencyMs = (int)round((microtime(true) - $started) * 1000.0);
            $zones = $data['viewer']['zones'] ?? null;
            if (!is_array($zones) || $zones === []) {
                return [
                    'ok' => false,
                    'zone_id' => $resolvedZoneId,
                    'latency_ms' => $latencyMs,
                    'message' => '',
                    'error' => 'Cloudflare API returned no matching zone. Verify Zone ID and Zone Analytics Read permission.',
                ];
            }

            return [
                'ok' => true,
                'zone_id' => $resolvedZoneId,
                'latency_ms' => $latencyMs,
                'message' => sprintf('Connected to Cloudflare GraphQL API (%d ms).', $latencyMs),
                'error' => null,
            ];
        } catch (\Throwable $e) {
            $latencyMs = (int)round((microtime(true) - $started) * 1000.0);
            return [
                'ok' => false,
                'zone_id' => $resolvedZoneId,
                'latency_ms' => $latencyMs,
                'message' => '',
                'error' => self::scrubSecret($e->getMessage(), $resolvedToken),
            ];
        }
    }

    /**
     * Invalidate cached analytics responses in both `App\Core\Cache` and local file cache.
     */
    public function invalidateCache(): void
    {
        Cache::forgetPrefix(self::CACHE_PREFIX);

        if ($this->fileCacheDir !== null && $this->fileCacheDir !== '' && is_dir($this->fileCacheDir)) {
            $files = glob(rtrim($this->fileCacheDir, '/') . '/*.json');
            if (is_array($files)) {
                foreach ($files as $file) {
                    if (is_file($file)) {
                        @unlink($file);
                    }
                }
            }
        }
    }

    /**
     * Parse raw Cloudflare GraphQL `data` payloads into the normalized summary structure.
     *
     * @param array<string, mixed> $primaryData
     * @param array<string, mixed>|null $adaptiveData
     * @return array<string, mixed>
     */
    public static function parseGraphqlPayload(
        array $primaryData,
        string $range,
        string $zoneId,
        string $zoneName = '',
        ?array $adaptiveData = null,
        ?string $since = null,
        ?string $until = null
    ): array {
        $normRange = self::normalizeRange($range);
        $zoneNode = is_array($primaryData['viewer']['zones'][0] ?? null)
            ? $primaryData['viewer']['zones'][0]
            : [];

        $groups = [];
        if (is_array($zoneNode['httpRequests1hGroups'] ?? null)) {
            $groups = $zoneNode['httpRequests1hGroups'];
        } elseif (is_array($zoneNode['httpRequests1dGroups'] ?? null)) {
            $groups = $zoneNode['httpRequests1dGroups'];
        }

        // 1. Aggregate totals, time series, country map, and HTTP status breakdown.
        $totals = [
            'requests' => 0,
            'page_views' => 0,
            'uniques' => 0,
            'cached_requests' => 0,
            'cache_hit_pct' => 0.0,
            'bytes' => 0,
            'cached_bytes' => 0,
            'bandwidth_saved_pct' => 0.0,
            'threats' => 0,
            'waf_events' => 0,
        ];

        $series = [];
        /** @var array<string, array{country: string, requests: int, threats: int}> $countries */
        $countries = [];
        $statusBuckets = ['2xx' => 0, '3xx' => 0, '4xx' => 0, '5xx' => 0];
        /** @var array<int, array{code: int, class: string, requests: int, last_seen: string}> $statusCodes */
        $statusCodes = [];

        foreach ($groups as $group) {
            if (!is_array($group)) {
                continue;
            }
            $dims = is_array($group['dimensions'] ?? null) ? $group['dimensions'] : [];
            $ts = (string)($dims['datetime'] ?? $dims['date'] ?? '');
            $sum = is_array($group['sum'] ?? null) ? $group['sum'] : [];
            $uniq = is_array($group['uniq'] ?? null) ? $group['uniq'] : [];

            $reqs = max(0, (int)($sum['requests'] ?? 0));
            $pageViews = max(0, (int)($sum['pageViews'] ?? 0));
            $uniques = max(0, (int)($uniq['uniques'] ?? 0));
            $cachedReqs = max(0, (int)($sum['cachedRequests'] ?? 0));
            $bytes = max(0, (int)($sum['bytes'] ?? 0));
            $cachedBytes = max(0, (int)($sum['cachedBytes'] ?? 0));
            $threats = max(0, (int)($sum['threats'] ?? 0));

            $totals['requests'] += $reqs;
            $totals['page_views'] += $pageViews;
            $totals['uniques'] += $uniques;
            $totals['cached_requests'] += $cachedReqs;
            $totals['bytes'] += $bytes;
            $totals['cached_bytes'] += $cachedBytes;
            $totals['threats'] += $threats;

            $series[] = [
                'timestamp' => $ts,
                'label' => self::formatSeriesLabel($ts, $normRange),
                'requests' => $reqs,
                'cached_requests' => $cachedReqs,
                'cache_hit_pct' => self::computeCacheHitPct($cachedReqs, $reqs),
                'bytes' => $bytes,
                'uniques' => $uniques,
                'page_views' => $pageViews,
                'threats' => $threats,
            ];

            foreach ((array)($sum['countryMap'] ?? []) as $c) {
                if (!is_array($c)) {
                    continue;
                }
                $cc = trim((string)($c['clientCountryName'] ?? ''));
                if ($cc === '') {
                    $cc = 'Unknown';
                }
                if (!isset($countries[$cc])) {
                    $countries[$cc] = ['country' => $cc, 'requests' => 0, 'threats' => 0];
                }
                $countries[$cc]['requests'] += max(0, (int)($c['requests'] ?? 0));
                $countries[$cc]['threats'] += max(0, (int)($c['threats'] ?? 0));
            }

            foreach ((array)($sum['responseStatusMap'] ?? []) as $s) {
                if (!is_array($s)) {
                    continue;
                }
                $code = (int)($s['edgeResponseStatus'] ?? 0);
                $count = max(0, (int)($s['requests'] ?? 0));
                if ($code <= 0 || $count <= 0) {
                    continue;
                }
                $bucket = self::classifyStatusCode($code);
                if (isset($statusBuckets[$bucket])) {
                    $statusBuckets[$bucket] += $count;
                }
                if (!isset($statusCodes[$code])) {
                    $statusCodes[$code] = [
                        'code' => $code,
                        'class' => $bucket,
                        'requests' => 0,
                        'last_seen' => $ts,
                    ];
                }
                $statusCodes[$code]['requests'] += $count;
                if ($ts !== '' && strcmp($ts, $statusCodes[$code]['last_seen']) >= 0) {
                    $statusCodes[$code]['last_seen'] = $ts;
                }
            }
        }

        // 2. Finalize ratio calculations.
        $totals['cache_hit_pct'] = self::computeCacheHitPct($totals['cached_requests'], $totals['requests']);
        $totals['bandwidth_saved_pct'] = self::computeCacheHitPct($totals['cached_bytes'], $totals['bytes']);

        // 3. Sort top countries and attach traffic share percentages.
        $countryRows = array_values($countries);
        usort($countryRows, static fn (array $a, array $b): int => $b['requests'] <=> $a['requests']);
        $topCountries = [];
        foreach (array_slice($countryRows, 0, 15) as $row) {
            $row['share_pct'] = self::computeCacheHitPct($row['requests'], $totals['requests']);
            $topCountries[] = $row;
        }

        // 4. Sort HTTP status codes and attach share percentages.
        $statusCodeRows = array_values($statusCodes);
        usort($statusCodeRows, static fn (array $a, array $b): int => $b['requests'] <=> $a['requests']);
        $totalStatusRequests = array_sum(array_column($statusCodeRows, 'requests'));
        $statusDenominator = $totalStatusRequests > 0 ? $totalStatusRequests : $totals['requests'];
        foreach ($statusCodeRows as &$row) {
            $row['share_pct'] = self::computeCacheHitPct($row['requests'], $statusDenominator);
        }
        unset($row);

        // 5. Parse optional adaptive top paths and WAF events (either in adaptiveData or primaryData).
        $adaptiveZone = is_array($adaptiveData['viewer']['zones'][0] ?? null)
            ? $adaptiveData['viewer']['zones'][0]
            : $zoneNode;

        $pathMap = [];
        foreach ((array)($adaptiveZone['httpRequestsAdaptiveGroups'] ?? []) as $pg) {
            if (!is_array($pg)) {
                continue;
            }
            $rawPath = trim((string)($pg['dimensions']['clientRequestPath'] ?? ''));
            if ($rawPath === '') {
                $rawPath = '/';
            }
            $count = max(0, (int)($pg['count'] ?? 0));
            $bytes = max(0, (int)($pg['sum']['edgeResponseBytes'] ?? 0));
            if ($count <= 0) {
                continue;
            }
            if (!isset($pathMap[$rawPath])) {
                $pathMap[$rawPath] = ['path' => $rawPath, 'requests' => 0, 'bytes' => 0];
            }
            $pathMap[$rawPath]['requests'] += $count;
            $pathMap[$rawPath]['bytes'] += $bytes;
        }
        $pathRows = array_values($pathMap);
        usort($pathRows, static fn (array $a, array $b): int => $b['requests'] <=> $a['requests']);
        $topPaths = [];
        $pathDenominator = $totals['requests'] > 0
            ? $totals['requests']
            : array_sum(array_column($pathRows, 'requests'));
        foreach (array_slice($pathRows, 0, 15) as $row) {
            $row['share_pct'] = self::computeCacheHitPct($row['requests'], $pathDenominator);
            $topPaths[] = $row;
        }

        $wafEvents = [];
        $wafTotal = 0;
        foreach ((array)($adaptiveZone['firewallEventsAdaptiveGroups'] ?? []) as $fw) {
            if (!is_array($fw)) {
                continue;
            }
            $events = max(0, (int)($fw['count'] ?? 0));
            if ($events <= 0) {
                continue;
            }
            $wafTotal += $events;
            $wafEvents[] = [
                'action' => trim((string)($fw['dimensions']['action'] ?? 'unknown')),
                'source' => trim((string)($fw['dimensions']['source'] ?? 'waf')),
                'events' => $events,
            ];
        }
        usort($wafEvents, static fn (array $a, array $b): int => $b['events'] <=> $a['events']);
        $totals['waf_events'] = $wafTotal;

        $resolvedSince = $since ?? ($series !== [] ? (string)$series[0]['timestamp'] : gmdate('Y-m-d'));
        $resolvedUntil = $until ?? ($series !== [] ? (string)$series[count($series) - 1]['timestamp'] : gmdate('Y-m-d'));

        return [
            'zone_id' => $zoneId,
            'zone_name' => $zoneName !== '' ? $zoneName : $zoneId,
            'range' => $normRange,
            'since' => $resolvedSince,
            'until' => $resolvedUntil,
            'fetched_at' => gmdate('Y-m-d\TH:i:s\Z'),
            'cached' => false,
            'totals' => $totals,
            'status_buckets' => $statusBuckets,
            'status_codes' => $statusCodeRows,
            'top_paths' => $topPaths,
            'top_countries' => $topCountries,
            'waf_events' => $wafEvents,
            'series' => $series,
        ];
    }

    /**
     * @param array<string, mixed> $variables
     * @return array<string, mixed>
     */
    private function executeGraphql(string $apiToken, string $query, array $variables): array
    {
        $payload = json_encode([
            'query' => $query,
            'variables' => $variables,
        ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

        $headers = [
            'Authorization: Bearer ' . $apiToken,
            'Content-Type: application/json',
            'Accept: application/json',
        ];

        $response = $this->sendHttpPost(self::GRAPHQL_URL, $headers, $payload);
        if ($response['error'] !== '') {
            throw new RuntimeException('Cloudflare GraphQL request failed: ' . $response['error']);
        }

        $decoded = Json::tryDecode($response['body'], null, true);
        if (!is_array($decoded)) {
            throw new RuntimeException(sprintf('Unexpected Cloudflare GraphQL response (HTTP %d).', $response['status']));
        }

        if (!empty($decoded['errors']) && is_array($decoded['errors'])) {
            $first = $decoded['errors'][0] ?? [];
            $msg = is_array($first) && isset($first['message'])
                ? trim((string)$first['message'])
                : sprintf('Cloudflare GraphQL error (HTTP %d).', $response['status']);
            throw new RuntimeException($msg !== '' ? $msg : 'Cloudflare GraphQL returned an error.');
        }

        if ($response['status'] >= 400) {
            throw new RuntimeException(sprintf('Cloudflare GraphQL HTTP %d error.', $response['status']));
        }

        $data = $decoded['data'] ?? null;
        return is_array($data) ? $data : [];
    }

    /**
     * @param list<string> $headers
     * @return array{status: int, body: string, error: string}
     */
    private function sendHttpPost(string $url, array $headers, string $body): array
    {
        if ($this->httpTransport !== null) {
            return ($this->httpTransport)($url, $headers, $body);
        }

        if (!function_exists('curl_init')) {
            throw new RuntimeException('PHP cURL extension is required for Cloudflare Analytics.');
        }

        $ch = curl_init($url);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize cURL client.');
        }

        curl_setopt_array($ch, [
            CURLOPT_POST => true,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_POSTFIELDS => $body,
            CURLOPT_CONNECTTIMEOUT => 6,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_USERAGENT => 'Walkabout-WebAnalytics/0.2.0',
        ]);

        $raw = curl_exec($ch);
        $err = curl_error($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        // Release the cURL handle via unset() for PHP 8.5 compatibility.
        unset($ch);

        if ($raw === false) {
            return ['status' => $status, 'body' => '', 'error' => $err !== '' ? $err : 'Connection failed.'];
        }

        return ['status' => $status, 'body' => (string)$raw, 'error' => ''];
    }

    /**
     * @return array{0: string, 1: string, 2: string, 3: string} [sinceDate, untilDate, sinceIso, untilIso]
     */
    private function buildWindowBounds(string $range): array
    {
        $now = time();
        $seconds = match ($range) {
            '24h' => 86400,
            '30d' => 30 * 86400,
            default => 7 * 86400,
        };
        $start = $now - $seconds;
        return [
            gmdate('Y-m-d', $start),
            gmdate('Y-m-d', $now),
            gmdate('Y-m-d\TH:i:s\Z', $start),
            gmdate('Y-m-d\TH:i:s\Z', $now),
        ];
    }

    private function buildCacheKey(string $zoneId, string $range): string
    {
        return self::CACHE_PREFIX . 'summary:' . hash('sha256', $zoneId) . ':' . $range;
    }

    private function fileCachePath(string $zoneId, string $range): ?string
    {
        if ($this->fileCacheDir === null || $this->fileCacheDir === '') {
            return null;
        }
        return rtrim($this->fileCacheDir, '/') . '/' . hash('sha256', $zoneId . ':' . $range) . '.json';
    }

    /**
     * @return array<string, mixed>|null
     */
    private function readCache(string $cacheKey, string $zoneId, string $range): ?array
    {
        $hit = Cache::get($cacheKey);
        if (is_array($hit) && isset($hit['totals'], $hit['series'])) {
            return $hit;
        }

        $file = $this->fileCachePath($zoneId, $range);
        if ($file === null || !is_file($file) || !is_readable($file)) {
            return null;
        }
        $mtime = (int)@filemtime($file);
        if ($mtime <= 0 || (time() - $mtime) >= $this->cacheTtl) {
            return null;
        }
        $raw = @file_get_contents($file);
        if (!is_string($raw) || $raw === '') {
            return null;
        }
        $decoded = Json::tryDecode($raw, null, true);
        if (!is_array($decoded) || !isset($decoded['totals'], $decoded['series'])) {
            return null;
        }

        Cache::set($cacheKey, $decoded, $this->cacheTtl);
        return $decoded;
    }

    /**
     * @param array<string, mixed> $summary
     */
    private function writeCache(string $cacheKey, string $zoneId, string $range, array $summary): void
    {
        Cache::set($cacheKey, $summary, $this->cacheTtl);

        $file = $this->fileCachePath($zoneId, $range);
        if ($file === null) {
            return;
        }
        $dir = dirname($file);
        if (!is_dir($dir)) {
            @mkdir($dir, 0750, true);
        }
        if (!is_dir($dir) || !is_writable($dir)) {
            return;
        }
        $encoded = json_encode($summary, JSON_UNESCAPED_SLASHES);
        if (is_string($encoded)) {
            @file_put_contents($file, $encoded, LOCK_EX);
            @chmod($file, 0640);
        }
    }

    private static function classifyStatusCode(int $code): string
    {
        return match (true) {
            $code >= 200 && $code < 300 => '2xx',
            $code >= 300 && $code < 400 => '3xx',
            $code >= 400 && $code < 500 => '4xx',
            $code >= 500 => '5xx',
            default => 'other',
        };
    }

    private static function formatSeriesLabel(string $timestamp, string $range): string
    {
        if ($timestamp === '') {
            return '';
        }
        if ($range === '24h') {
            try {
                return (new \DateTimeImmutable($timestamp))->format('H:i');
            } catch (\Throwable) {
                return $timestamp;
            }
        }
        try {
            return (new \DateTimeImmutable($timestamp))->format('M j');
        } catch (\Throwable) {
            return $timestamp;
        }
    }

    private static function scrubSecret(string $message, string $secret): string
    {
        $clean = trim($message);
        if ($secret !== '' && str_contains($clean, $secret)) {
            $clean = str_replace($secret, '[redacted]', $clean);
        }
        return $clean !== '' ? $clean : 'Cloudflare GraphQL request failed.';
    }

    private static function dailyTrafficQuery(): string
    {
        return <<<'GQL'
query ZoneTrafficDaily($zoneTag: string!, $since: Date!, $until: Date!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      httpRequests1dGroups(
        limit: 35
        orderBy: [date_ASC]
        filter: { date_geq: $since, date_leq: $until }
      ) {
        dimensions { date }
        uniq { uniques }
        sum {
          requests
          pageViews
          cachedRequests
          bytes
          cachedBytes
          threats
          countryMap { clientCountryName requests threats }
          responseStatusMap { edgeResponseStatus requests }
        }
      }
    }
  }
}
GQL;
    }

    private static function hourlyTrafficQuery(): string
    {
        return <<<'GQL'
query ZoneTrafficHourly($zoneTag: string!, $since: Time!, $until: Time!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      httpRequests1hGroups(
        limit: 25
        orderBy: [datetime_ASC]
        filter: { datetime_geq: $since, datetime_leq: $until }
      ) {
        dimensions { datetime }
        uniq { uniques }
        sum {
          requests
          pageViews
          cachedRequests
          bytes
          cachedBytes
          threats
          countryMap { clientCountryName requests threats }
          responseStatusMap { edgeResponseStatus requests }
        }
      }
    }
  }
}
GQL;
    }

    private static function adaptiveBreakdownQuery(): string
    {
        return <<<'GQL'
query ZoneAdaptiveBreakdown($zoneTag: string!, $since: Time!, $until: Time!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      httpRequestsAdaptiveGroups(
        limit: 15
        orderBy: [count_DESC]
        filter: { datetime_geq: $since, datetime_leq: $until }
      ) {
        count
        dimensions { clientRequestPath }
        sum { edgeResponseBytes }
      }
      firewallEventsAdaptiveGroups(
        limit: 10
        orderBy: [count_DESC]
        filter: { datetime_geq: $since, datetime_leq: $until }
      ) {
        count
        dimensions { action source }
      }
    }
  }
}
GQL;
    }

    private static function connectivityProbeQuery(): string
    {
        return <<<'GQL'
query ZoneProbe($zoneTag: string!, $since: Date!, $until: Date!) {
  viewer {
    zones(filter: { zoneTag: $zoneTag }) {
      httpRequests1dGroups(
        limit: 1
        filter: { date_geq: $since, date_leq: $until }
      ) {
        dimensions { date }
      }
    }
  }
}
GQL;
    }
}
