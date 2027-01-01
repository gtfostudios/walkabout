<?php

declare(strict_types=1);

namespace WalkaboutExt\WebAnalytics;

use App\Core\Components\Flag;

/**
 * View presentation helpers for Walkabout Web Analytics.
 *
 * Maps Cloudflare country codes, HTTP status codes, and interval series into
 * human-readable labels, semantic Walkabout SDK variants, and Chart::render() payloads.
 */
final class AnalyticsPresenter
{
    /**
     * Built-in ISO 3166-1 alpha-2 fallback names for environments without PHP `intl`.
     *
     * @var array<string, string>
     */
    private const array ISO_FALLBACK_NAMES = [
        'AD' => 'Andorra',
        'AF' => 'Afghanistan',
        'AL' => 'Albania',
        'AM' => 'Armenia',
        'AO' => 'Angola',
        'AZ' => 'Azerbaijan',
        'BA' => 'Bosnia and Herzegovina',
        'BD' => 'Bangladesh',
        'BH' => 'Bahrain',
        'BO' => 'Bolivia',
        'BY' => 'Belarus',
        'CY' => 'Cyprus',
        'DO' => 'Dominican Republic',
        'DZ' => 'Algeria',
        'EC' => 'Ecuador',
        'ET' => 'Ethiopia',
        'FJ' => 'Fiji',
        'GE' => 'Georgia',
        'GH' => 'Ghana',
        'GT' => 'Guatemala',
        'IQ' => 'Iraq',
        'IR' => 'Iran',
        'JM' => 'Jamaica',
        'JO' => 'Jordan',
        'KH' => 'Cambodia',
        'KW' => 'Kuwait',
        'KZ' => 'Kazakhstan',
        'LB' => 'Lebanon',
        'LK' => 'Sri Lanka',
        'MD' => 'Moldova',
        'ME' => 'Montenegro',
        'MK' => 'North Macedonia',
        'MM' => 'Myanmar',
        'MN' => 'Mongolia',
        'MT' => 'Malta',
        'MU' => 'Mauritius',
        'NP' => 'Nepal',
        'OM' => 'Oman',
        'PA' => 'Panama',
        'PR' => 'Puerto Rico',
        'PY' => 'Paraguay',
        'QA' => 'Qatar',
        'RU' => 'Russia',
        'SN' => 'Senegal',
        'SV' => 'El Salvador',
        'TN' => 'Tunisia',
        'TZ' => 'Tanzania',
        'UG' => 'Uganda',
        'UZ' => 'Uzbekistan',
        'VE' => 'Venezuela',
    ];

    /**
     * Resolve a Cloudflare country code or region string into an ISO code and human name.
     *
     * @return array{code: string, name: string, is_iso: bool}
     */
    public static function resolveCountry(string $raw): array
    {
        $clean = trim($raw);
        if ($clean === '') {
            return ['code' => '', 'name' => 'Unknown', 'is_iso' => false];
        }

        $upper = strtoupper($clean);
        if ($upper === 'XX' || $upper === 'UNKNOWN') {
            return ['code' => '', 'name' => 'Unknown', 'is_iso' => false];
        }

        // Cloudflare special non-country network codes.
        if ($upper === 'T1') {
            return ['code' => 'T1', 'name' => 'Tor Network', 'is_iso' => false];
        }
        if ($upper === 'A1') {
            return ['code' => 'A1', 'name' => 'Anonymous Proxy', 'is_iso' => false];
        }
        if ($upper === 'A2') {
            return ['code' => 'A2', 'name' => 'Satellite Provider', 'is_iso' => false];
        }

        // 1. Standard 2-letter ISO 3166-1 alpha-2 code (Cloudflare default).
        if (preg_match('/^[A-Z]{2}$/', $upper) === 1) {
            $name = self::isoCountryName($upper);
            return [
                'code' => $upper,
                'name' => $name,
                'is_iso' => true,
            ];
        }

        // 2. Full country name or alias resolved via Core Flag helper.
        if (class_exists(Flag::class)) {
            $resolved = Flag::resolveCode($clean);
            if ($resolved !== '' && preg_match('/^[A-Z]{2}$/', $resolved) === 1) {
                return [
                    'code' => $resolved,
                    'name' => self::isoCountryName($resolved),
                    'is_iso' => true,
                ];
            }
        }

        return ['code' => '', 'name' => $clean, 'is_iso' => false];
    }

    /**
     * Resolve a plain-English label, description, and Walkabout Chip variant for an HTTP status code.
     *
     * @return array{label: string, description: string, variant: string, bucket: string}
     */
    public static function describeStatus(int $code): array
    {
        $bucket = match (true) {
            $code >= 200 && $code < 300 => '2xx',
            $code >= 300 && $code < 400 => '3xx',
            $code >= 400 && $code < 500 => '4xx',
            $code >= 500 && $code < 600 => '5xx',
            default => 'other',
        };

        [$label, $description, $variant] = match ($code) {
            200 => ['Loaded normally', 'Page, image, or data loaded cleanly for a visitor.', 'success'],
            201 => ['Created', 'A form or API request created a resource successfully.', 'success'],
            204 => ['Completed (no content)', 'Action succeeded with nothing to display back.', 'success'],
            206 => ['Partial content', 'Streaming chunk for video, audio, or a large download.', 'success'],
            301 => ['Moved permanently', 'Automatically redirected to the canonical web address.', 'info'],
            302, 303, 307, 308 => ['Redirected', 'Normal navigation bounce (such as signing in or switching pages).', 'info'],
            304 => ['Not modified (cached)', 'Browser reused its local cached copy for a faster load.', 'info'],
            400 => ['Invalid request', 'A browser or automated client sent a malformed request.', 'warning'],
            401 => ['Sign-in required', 'Protected area rejected an unauthenticated request.', 'warning'],
            403 => ['Blocked for safety', 'Security rules or permissions turned away a request or bot.', 'warning'],
            404 => ['Page not found', 'Often bots probing missing paths or a broken link.', 'warning'],
            405 => ['Method not allowed', 'Request used an unsupported HTTP verb for that endpoint.', 'warning'],
            408, 499 => ['Client closed early', 'Visitor disconnected before the response finished loading.', 'secondary'],
            429 => ['Rate limited', 'Too many rapid requests from the same source were slowed down.', 'warning'],
            500 => ['Server error', 'Application failed while handling the request.', 'error'],
            502 => ['Bad gateway', 'Origin server was briefly unavailable (often during a restart).', 'error'],
            503 => ['Temporarily offline', 'Site was briefly busy or in maintenance.', 'error'],
            504 => ['Gateway timeout', 'Origin server did not respond in time.', 'error'],
            520, 521, 522, 523, 524, 525, 526, 530 => [
                'Origin connection issue',
                'Network or TLS hiccup between edge and origin server.',
                'error',
            ],
            default => match ($bucket) {
                '5xx' => ['Server error', 'Unexpected problem on the server side.', 'error'],
                '4xx' => ['Blocked or not found', 'Request could not be completed or was turned away.', 'warning'],
                '3xx' => ['Redirected', 'Sent the visitor to another web address.', 'info'],
                '2xx' => ['Loaded normally', 'Request succeeded.', 'success'],
                default => ['Other response', 'Informational or non-standard HTTP status code.', 'secondary'],
            },
        };

        return [
            'label' => $label,
            'description' => $description,
            'variant' => $variant,
            'bucket' => $bucket,
        ];
    }

    /**
     * Build Walkabout Combobox options for configured zones, prepending "All Zones"
     * aggregate mode whenever more than one zone is configured.
     *
     * @param list<array{id: string, name: string}> $zones
     * @return list<array{value: string, label: string}>
     */
    public static function buildZoneOptions(array $zones): array
    {
        $options = [];
        $validZones = [];
        foreach ($zones as $zone) {
            $id = trim((string)($zone['id'] ?? ''));
            if ($id === '') {
                continue;
            }
            $name = trim((string)($zone['name'] ?? ''));
            $validZones[] = [
                'id' => $id,
                'name' => $name !== '' ? $name : $id,
            ];
        }

        if (count($validZones) > 1) {
            $options[] = [
                'value' => CloudflareAnalyticsClient::ALL_ZONES,
                'label' => sprintf('All Zones (%d)', count($validZones)),
            ];
        }

        foreach ($validZones as $zone) {
            $options[] = [
                'value' => $zone['id'],
                'label' => $zone['name'],
            ];
        }

        return $options;
    }

    /**
     * Build chronological data points for Walkabout Core `Chart::render()`.
     *
     * @param array<int, array<string, mixed>> $series
     * @return list<array{label: string, requests: int, cached: int, threats: int}>
     */
    public static function buildTimeseriesChartData(array $series): array
    {
        $points = [];
        foreach ($series as $point) {
            if (!is_array($point)) {
                continue;
            }
            $label = trim((string)($point['label'] ?? $point['timestamp'] ?? ''));
            if ($label === '') {
                continue;
            }
            $points[] = [
                'label' => $label,
                'requests' => max(0, (int)($point['requests'] ?? 0)),
                'cached' => max(0, (int)($point['cached_requests'] ?? 0)),
                'threats' => max(0, (int)($point['threats'] ?? 0)),
            ];
        }
        return $points;
    }

    /**
     * Build outcome distribution segments for the Status Codes overview bar.
     *
     * @param array<string, mixed> $statusBuckets
     * @return list<array{key: string, label: string, count: int, pct: float, tone: string}>
     */
    public static function buildStatusOutcomeSegments(array $statusBuckets): array
    {
        $defs = [
            ['key' => '2xx', 'label' => 'Loaded fine', 'tone' => 'success'],
            ['key' => '3xx', 'label' => 'Redirects', 'tone' => 'info'],
            ['key' => '4xx', 'label' => 'Blocked or missing', 'tone' => 'warning'],
            ['key' => '5xx', 'label' => 'Server errors', 'tone' => 'danger'],
        ];

        $total = 0;
        foreach ($defs as $def) {
            $total += max(0, (int)($statusBuckets[$def['key']] ?? 0));
        }
        $denominator = max(1, $total);

        $segments = [];
        foreach ($defs as $def) {
            $count = max(0, (int)($statusBuckets[$def['key']] ?? 0));
            $segments[] = [
                'key' => $def['key'],
                'label' => $def['label'],
                'count' => $count,
                'pct' => round(($count / $denominator) * 100.0, 1),
                'tone' => $def['tone'],
            ];
        }
        return $segments;
    }

    private static function isoCountryName(string $code): string
    {
        if (class_exists(Flag::class)) {
            $fromFlag = Flag::getName($code);
            if ($fromFlag !== '' && $fromFlag !== $code) {
                return $fromFlag;
            }
        }

        if (class_exists(\Locale::class)) {
            $fromIntl = \Locale::getDisplayRegion('-' . $code, 'en');
            if (is_string($fromIntl) && $fromIntl !== '' && strtoupper($fromIntl) !== $code) {
                return $fromIntl;
            }
        }

        return self::ISO_FALLBACK_NAMES[$code] ?? $code;
    }
}
