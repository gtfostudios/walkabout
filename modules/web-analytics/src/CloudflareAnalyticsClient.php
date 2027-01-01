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
    public const string ALL_ZONES = 'all';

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
     * Resolve a requested zone parameter (`all`, zone ID, or zone domain name) against configured zones.
     *
     * @param list<array{id: string, name: string}> $zones
     * @return array{
     *   mode: string,
     *   zone_key: string,
     *   zone_id: string,
     *   zone_name: string,
     *   targets: list<array{id: string, name: string}>
     * }
     */
    public static function resolveZoneSelection(array $zones, ?string $requestedZone = null): array
    {
        if ($zones === []) {
            return [
                'mode' => 'none',
                'zone_key' => '',
                'zone_id' => '',
                'zone_name' => '',
                'targets' => [],
            ];
        }

        $req = trim((string)($requestedZone ?? ''));
        if (strtolower($req) === self::ALL_ZONES && count($zones) > 1) {
            return [
                'mode' => 'all',
                'zone_key' => self::ALL_ZONES,
                'zone_id' => self::ALL_ZONES,
                'zone_name' => sprintf('All Zones (%d)', count($zones)),
                'targets' => $zones,
            ];
        }

        if ($req !== '') {
            $reqLower = strtolower($req);
            foreach ($zones as $z) {
                $id = (string)$z['id'];
                $name = (string)$z['name'];
                if ($id === $req || strtolower($name) === $reqLower) {
                    return [
                        'mode' => 'single',
                        'zone_key' => $id,
                        'zone_id' => $id,
                        'zone_name' => $name !== '' ? $name : $id,
                        'targets' => [$z],
                    ];
                }
            }
        }

        $first = $zones[0];
        return [
            'mode' => 'single',
            'zone_key' => $first['id'],
            'zone_id' => $first['id'],
            'zone_name' => $first['name'] !== '' ? $first['name'] : $first['id'],
            'targets' => [$first],
        ];
    }

    /**
     * Fetch zone analytics summary for `24h`, `7d`, or `30d`, supporting single-zone selection
     * and "All Zones" (`zone='all'`) aggregation without leaking credentials.
     *
     * @return array{
     *   ok: bool,
     *   configured: bool,
     *   offline: bool,
     *   cached: bool,
     *   range: string,
     *   zone: string,
     *   summary: array<string, mixed>|null,
     *   error: string|null
     * }
     */
    public function fetchSummary(
        string $range = self::DEFAULT_RANGE,
        bool $forceRefresh = false,
        ?string $zone = null
    ): array {
        $normRange = self::normalizeRange($range);
        $cfg = $this->config->load();

        if (!$cfg['configured']) {
            return [
                'ok' => false,
                'configured' => false,
                'offline' => false,
                'cached' => false,
                'range' => $normRange,
                'zone' => '',
                'summary' => null,
                'error' => 'Cloudflare Web Analytics is not configured.',
            ];
        }

        $selection = self::resolveZoneSelection($cfg['zones'], $zone);
        $apiToken = $cfg['api_token'];

        if ($selection['mode'] === 'all') {
            $summaries = [];
            $errors = [];
            $allCached = true;

            foreach ($selection['targets'] as $target) {
                $res = $this->fetchSingleZoneSummary(
                    $target['id'],
                    $target['name'],
                    $normRange,
                    $forceRefresh,
                    $apiToken
                );
                if (!empty($res['ok']) && is_array($res['summary'] ?? null)) {
                    $summaries[] = $res['summary'];
                    if (empty($res['cached'])) {
                        $allCached = false;
                    }
                } elseif (!empty($res['error'])) {
                    $errors[] = sprintf('%s: %s', $target['name'], (string)$res['error']);
                }
            }

            if ($summaries === []) {
                return [
                    'ok' => false,
                    'configured' => true,
                    'offline' => true,
                    'cached' => false,
                    'range' => $normRange,
                    'zone' => self::ALL_ZONES,
                    'summary' => null,
                    'error' => $errors !== [] ? implode(' | ', $errors) : 'Unable to fetch analytics for configured zones.',
                ];
            }

            $aggregated = self::aggregateSummaries($summaries, $normRange);
            $aggregated['cached'] = $allCached;

            return [
                'ok' => true,
                'configured' => true,
                'offline' => false,
                'cached' => $allCached,
                'range' => $normRange,
                'zone' => self::ALL_ZONES,
                'summary' => $aggregated,
                'error' => $errors !== [] ? ('Partial zone errors: ' . implode(' | ', $errors)) : null,
            ];
        }

        $target = $selection['targets'][0];
        return $this->fetchSingleZoneSummary(
            $target['id'],
            $target['name'],
            $normRange,
            $forceRefresh,
            $apiToken
        );
    }

    /**
     * Fetch a single configured zone summary with APCu + file caching.
     *
     * @return array{
     *   ok: bool,
     *   configured: bool,
     *   offline: bool,
     *   cached: bool,
     *   range: string,
     *   zone: string,
     *   summary: array<string, mixed>|null,
     *   error: string|null
     * }
     */
    private function fetchSingleZoneSummary(
        string $zoneId,
        string $zoneName,
        string $normRange,
        bool $forceRefresh,
        string $apiToken
    ): array {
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
                    'zone' => $zoneId,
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

            // 3. Best-effort adaptive query for Top Paths, Referrers, and WAF events (gracefully skipped on plan limits).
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
                'zone' => $zoneId,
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
                'zone' => $zoneId,
                'summary' => null,
                'error' => self::scrubSecret($e->getMessage(), $apiToken),
            ];
        }
    }

    /**
     * Combine multiple per-zone summaries into one All-Zones aggregate summary.
     *
     * @param list<array<string, mixed>> $summaries
     * @return array<string, mixed>
     */
    public static function aggregateSummaries(array $summaries, string $range): array
    {
        $normRange = self::normalizeRange($range);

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

        $statusBuckets = ['2xx' => 0, '3xx' => 0, '4xx' => 0, '5xx' => 0];
        /** @var array<int, array{code: int, class: string, requests: int, last_seen: string}> $statusCodes */
        $statusCodes = [];
        /** @var array<string, array{country: string, requests: int, threats: int}> $countries */
        $countries = [];
        /** @var array<string, array{path: string, requests: int, bytes: int}> $paths */
        $paths = [];
        /** @var array<string, array{host: string, requests: int}> $referrers */
        $referrers = [];
        /** @var array<string, array{action: string, source: string, events: int}> $wafMap */
        $wafMap = [];
        /** @var array<string, array{timestamp: string, label: string, requests: int, cached_requests: int, bytes: int, uniques: int, page_views: int, threats: int}> $seriesMap */
        $seriesMap = [];

        $since = '';
        $until = '';
        $fetchedAt = '';
        $zonesIncluded = [];

        // 1. Fold totals, series, countries, status codes, paths, referrers, and WAF events.
        foreach ($summaries as $summary) {
            $t = is_array($summary['totals'] ?? null) ? $summary['totals'] : [];
            $reqs = max(0, (int)($t['requests'] ?? 0));

            $totals['requests'] += $reqs;
            $totals['page_views'] += max(0, (int)($t['page_views'] ?? 0));
            $totals['uniques'] += max(0, (int)($t['uniques'] ?? 0));
            $totals['cached_requests'] += max(0, (int)($t['cached_requests'] ?? 0));
            $totals['bytes'] += max(0, (int)($t['bytes'] ?? 0));
            $totals['cached_bytes'] += max(0, (int)($t['cached_bytes'] ?? 0));
            $totals['threats'] += max(0, (int)($t['threats'] ?? 0));
            $totals['waf_events'] += max(0, (int)($t['waf_events'] ?? 0));

            $zonesIncluded[] = [
                'id' => (string)($summary['zone_id'] ?? ''),
                'name' => (string)($summary['zone_name'] ?? ''),
                'requests' => $reqs,
            ];

            $sSince = (string)($summary['since'] ?? '');
            if ($sSince !== '' && ($since === '' || strcmp($sSince, $since) < 0)) {
                $since = $sSince;
            }
            $sUntil = (string)($summary['until'] ?? '');
            if ($sUntil !== '' && ($until === '' || strcmp($sUntil, $until) > 0)) {
                $until = $sUntil;
            }
            $sFetched = (string)($summary['fetched_at'] ?? '');
            if ($sFetched !== '' && ($fetchedAt === '' || strcmp($sFetched, $fetchedAt) > 0)) {
                $fetchedAt = $sFetched;
            }

            foreach (['2xx', '3xx', '4xx', '5xx'] as $bucket) {
                $statusBuckets[$bucket] += max(0, (int)($summary['status_buckets'][$bucket] ?? 0));
            }

            foreach ((array)($summary['status_codes'] ?? []) as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $code = (int)($row['code'] ?? 0);
                $cnt = max(0, (int)($row['requests'] ?? 0));
                if ($code <= 0 || $cnt <= 0) {
                    continue;
                }
                $lastSeen = (string)($row['last_seen'] ?? '');
                if (!isset($statusCodes[$code])) {
                    $statusCodes[$code] = [
                        'code' => $code,
                        'class' => (string)($row['class'] ?? self::classifyStatusCode($code)),
                        'requests' => 0,
                        'last_seen' => $lastSeen,
                    ];
                }
                $statusCodes[$code]['requests'] += $cnt;
                if ($lastSeen !== '' && strcmp($lastSeen, $statusCodes[$code]['last_seen']) >= 0) {
                    $statusCodes[$code]['last_seen'] = $lastSeen;
                }
            }

            foreach ((array)($summary['top_countries'] ?? []) as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $cc = trim((string)($row['country'] ?? ''));
                if ($cc === '') {
                    $cc = 'Unknown';
                }
                if (!isset($countries[$cc])) {
                    $countries[$cc] = ['country' => $cc, 'requests' => 0, 'threats' => 0];
                }
                $countries[$cc]['requests'] += max(0, (int)($row['requests'] ?? 0));
                $countries[$cc]['threats'] += max(0, (int)($row['threats'] ?? 0));
            }

            foreach ((array)($summary['top_paths'] ?? []) as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $path = trim((string)($row['path'] ?? ''));
                if ($path === '') {
                    continue;
                }
                if (!isset($paths[$path])) {
                    $paths[$path] = ['path' => $path, 'requests' => 0, 'bytes' => 0];
                }
                $paths[$path]['requests'] += max(0, (int)($row['requests'] ?? 0));
                $paths[$path]['bytes'] += max(0, (int)($row['bytes'] ?? 0));
            }

            foreach ((array)($summary['top_referrers'] ?? []) as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $host = strtolower(trim((string)($row['host'] ?? '')));
                if ($host === '') {
                    continue;
                }
                if (!isset($referrers[$host])) {
                    $referrers[$host] = ['host' => $host, 'requests' => 0];
                }
                $referrers[$host]['requests'] += max(0, (int)($row['requests'] ?? 0));
            }

            foreach ((array)($summary['waf_events'] ?? []) as $row) {
                if (!is_array($row)) {
                    continue;
                }
                $action = trim((string)($row['action'] ?? 'unknown'));
                $source = trim((string)($row['source'] ?? 'waf'));
                $events = max(0, (int)($row['events'] ?? 0));
                if ($events <= 0) {
                    continue;
                }
                $key = $action . '|' . $source;
                if (!isset($wafMap[$key])) {
                    $wafMap[$key] = ['action' => $action, 'source' => $source, 'events' => 0];
                }
                $wafMap[$key]['events'] += $events;
            }

            foreach ((array)($summary['series'] ?? []) as $pt) {
                if (!is_array($pt)) {
                    continue;
                }
                $ts = trim((string)($pt['timestamp'] ?? ''));
                $lbl = trim((string)($pt['label'] ?? self::formatSeriesLabel($ts, $normRange)));
                $key = $ts !== '' ? $ts : $lbl;
                if ($key === '') {
                    continue;
                }
                if (!isset($seriesMap[$key])) {
                    $seriesMap[$key] = [
                        'timestamp' => $ts,
                        'label' => $lbl !== '' ? $lbl : $key,
                        'requests' => 0,
                        'cached_requests' => 0,
                        'bytes' => 0,
                        'uniques' => 0,
                        'page_views' => 0,
                        'threats' => 0,
                    ];
                }
                $seriesMap[$key]['requests'] += max(0, (int)($pt['requests'] ?? 0));
                $seriesMap[$key]['cached_requests'] += max(0, (int)($pt['cached_requests'] ?? 0));
                $seriesMap[$key]['bytes'] += max(0, (int)($pt['bytes'] ?? 0));
                $seriesMap[$key]['uniques'] += max(0, (int)($pt['uniques'] ?? 0));
                $seriesMap[$key]['page_views'] += max(0, (int)($pt['page_views'] ?? 0));
                $seriesMap[$key]['threats'] += max(0, (int)($pt['threats'] ?? 0));
            }
        }

        // 2. Recompute percentages and sort merged breakdowns.
        $totals['cache_hit_pct'] = self::computeCacheHitPct($totals['cached_requests'], $totals['requests']);
        $totals['bandwidth_saved_pct'] = self::computeCacheHitPct($totals['cached_bytes'], $totals['bytes']);

        ksort($seriesMap);
        $series = [];
        foreach ($seriesMap as $pt) {
            $pt['cache_hit_pct'] = self::computeCacheHitPct($pt['cached_requests'], $pt['requests']);
            $series[] = $pt;
        }

        $countryRows = array_values($countries);
        usort($countryRows, static fn (array $a, array $b): int => $b['requests'] <=> $a['requests']);
        $topCountries = [];
        foreach (array_slice($countryRows, 0, 15) as $row) {
            $row['share_pct'] = self::computeCacheHitPct($row['requests'], $totals['requests']);
            $topCountries[] = $row;
        }

        $statusCodeRows = array_values($statusCodes);
        usort($statusCodeRows, static fn (array $a, array $b): int => $b['requests'] <=> $a['requests']);
        $totalStatusReqs = array_sum(array_column($statusCodeRows, 'requests'));
        $statusDenom = $totalStatusReqs > 0 ? $totalStatusReqs : $totals['requests'];
        foreach ($statusCodeRows as &$row) {
            $row['share_pct'] = self::computeCacheHitPct($row['requests'], $statusDenom);
        }
        unset($row);

        $pathRows = array_values($paths);
        usort($pathRows, static fn (array $a, array $b): int => $b['requests'] <=> $a['requests']);
        $pathDenom = $totals['requests'] > 0
            ? $totals['requests']
            : array_sum(array_column($pathRows, 'requests'));
        $topPaths = [];
        foreach (array_slice($pathRows, 0, 15) as $row) {
            $row['share_pct'] = self::computeCacheHitPct($row['requests'], $pathDenom);
            $topPaths[] = $row;
        }

        $refRows = array_values($referrers);
        usort($refRows, static fn (array $a, array $b): int => $b['requests'] <=> $a['requests']);
        $refDenom = array_sum(array_column($refRows, 'requests'));
        $topReferrers = [];
        foreach (array_slice($refRows, 0, 15) as $row) {
            $row['share_pct'] = self::computeCacheHitPct($row['requests'], $refDenom > 0 ? $refDenom : $totals['requests']);
            $topReferrers[] = $row;
        }

        $wafEvents = array_values($wafMap);
        usort($wafEvents, static fn (array $a, array $b): int => $b['events'] <=> $a['events']);

        return [
            'zone_id' => self::ALL_ZONES,
            'zone_name' => sprintf('All Zones (%d)', count($summaries)),
            'zone_count' => count($summaries),
            'zones_included' => $zonesIncluded,
            'range' => $normRange,
            'since' => $since !== '' ? $since : gmdate('Y-m-d'),
            'until' => $until !== '' ? $until : gmdate('Y-m-d'),
            'fetched_at' => $fetchedAt !== '' ? $fetchedAt : gmdate('Y-m-d\TH:i:s\Z'),
            'cached' => false,
            'totals' => $totals,
            'status_buckets' => $statusBuckets,
            'status_codes' => $statusCodeRows,
            'top_paths' => $topPaths,
            'top_referrers' => $topReferrers,
            'top_countries' => $topCountries,
            'waf_events' => $wafEvents,
            'series' => $series,
        ];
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

        $refMap = [];
        foreach ((array)($adaptiveZone['topReferrers'] ?? []) as $rg) {
            if (!is_array($rg)) {
                continue;
            }
            $host = strtolower(trim((string)($rg['dimensions']['clientRefererHost'] ?? '')));
            $count = max(0, (int)($rg['count'] ?? 0));
            if ($host === '' || $count <= 0) {
                continue;
            }
            if (!isset($refMap[$host])) {
                $refMap[$host] = ['host' => $host, 'requests' => 0];
            }
            $refMap[$host]['requests'] += $count;
        }
        $refRows = array_values($refMap);
        usort($refRows, static fn (array $a, array $b): int => $b['requests'] <=> $a['requests']);
        $topReferrers = [];
        $refDenominator = array_sum(array_column($refRows, 'requests'));
        foreach (array_slice($refRows, 0, 15) as $row) {
            $row['share_pct'] = self::computeCacheHitPct($row['requests'], $refDenominator > 0 ? $refDenominator : $totals['requests']);
            $topReferrers[] = $row;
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
            'top_referrers' => $topReferrers,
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
            CURLOPT_USERAGENT => 'Walkabout-WebAnalytics/0.2.2',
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
      topReferrers: httpRequestsAdaptiveGroups(
        limit: 15
        orderBy: [count_DESC]
        filter: { datetime_geq: $since, datetime_leq: $until }
      ) {
        count
        dimensions { clientRefererHost }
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
