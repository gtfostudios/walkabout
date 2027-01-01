<?php

declare(strict_types=1);

namespace WalkaboutExt\Reader;

use App\Core\ExtensionLoader;
use App\Core\HtmlSanitizer;
use App\Core\Json;
use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * SSRF-safe RSS 2.0, Atom 1.0, and JSON Feed 1.1 fetcher and parser.
 *
 * Uses the `tucker` CLI binary when safely available outside `open_basedir` restrictions,
 * and falls back transparently to pure-PHP cURL (with connect-time IP pinning and manual
 * redirect SSRF validation) plus `SimpleXMLElement` / JSON Feed 1.1 parsing.
 */
final class FeedFetcher
{
    public const string USER_AGENT = 'WalkaboutReader/1.0';
    public const int MAX_BODY_BYTES = 4194304; // 4 MiB
    public const int MAX_REDIRECTS = 3;
    public const int DEFAULT_MAX_ITEMS = 50;
    public const int MAX_SUMMARY_CHARS = 4000;

    /** @var (Closure(string): list<string>)|null */
    private ?Closure $dnsResolver;

    /** @var (Closure(string, array<string, string>, list<string>): array<string, mixed>)|null */
    private ?Closure $httpTransport;

    private ?string $tuckerBinOverride;

    /** @var (Closure(string, string, int): array{exit_code: int, stdout: string, stderr: string})|null */
    private ?Closure $tuckerRunner;

    /**
     * @param (Closure(string): list<string>)|null $dnsResolver
     * @param (Closure(string, array<string, string>, list<string>): array<string, mixed>)|null $httpTransport
     * @param (Closure(string, string, int): array{exit_code: int, stdout: string, stderr: string})|null $tuckerRunner
     */
    public function __construct(
        ?Closure $dnsResolver = null,
        ?Closure $httpTransport = null,
        ?string $tuckerBinOverride = null,
        ?Closure $tuckerRunner = null
    ) {
        $this->dnsResolver = $dnsResolver;
        $this->httpTransport = $httpTransport;
        $this->tuckerBinOverride = $tuckerBinOverride;
        $this->tuckerRunner = $tuckerRunner;
    }

    /**
     * Validate that a URL is syntactically valid and uses `http` or `https`.
     */
    public static function isSafeHttpUrl(string $url): bool
    {
        $url = trim($url);
        if ($url === '' || strlen($url) > 2048 || preg_match('/[\x00-\x1F\x7F]/', $url) === 1) {
            return false;
        }
        if (filter_var($url, FILTER_VALIDATE_URL) === false) {
            return false;
        }
        $parts = parse_url($url);
        if (!is_array($parts)) {
            return false;
        }
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        $host = trim((string)($parts['host'] ?? ''));
        if (($scheme !== 'http' && $scheme !== 'https') || $host === '') {
            return false;
        }
        // Reject embedded credentials in feed URLs to prevent confusion attacks.
        if (isset($parts['user']) || isset($parts['pass'])) {
            return false;
        }
        return true;
    }

    /**
     * Return true only if `$ip` is a globally routable public IPv4 or IPv6 address.
     */
    public static function isPublicIp(string $ip): bool
    {
        $ip = trim($ip, "[] \t\n\r\0\x0B");
        if ($ip === '') {
            return false;
        }

        // Unwrap IPv4-mapped IPv6 addresses (e.g. ::ffff:127.0.0.1).
        if (stripos($ip, '::ffff:') === 0) {
            $mapped = substr($ip, 7);
            if (filter_var($mapped, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
                $ip = $mapped;
            }
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false) {
            return false;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            $long = ip2long($ip);
            if ($long === false) {
                return false;
            }
            // Reject CGNAT 100.64.0.0/10, loopback 127.0.0.0/8, 0.0.0.0/8, link-local 169.254.0.0/16, multicast/reserved >= 224.0.0.0
            if (($long & 0xFFC00000) === 0x64400000) {
                return false;
            }
            if (($long & 0xFF000000) === 0x7F000000 || ($long & 0xFF000000) === 0x00000000) {
                return false;
            }
            if (($long & 0xFFFF0000) === 0xA9FE0000) {
                return false;
            }
            $firstOctet = ($long >> 24) & 0xFF;
            if ($firstOctet >= 224) {
                return false;
            }
            return true;
        }

        $packed = @inet_pton($ip);
        if ($packed === false || strlen($packed) !== 16) {
            return false;
        }
        $first = ord($packed[0]);
        $second = ord($packed[1]);
        // Reject IPv6 ULA (fc00::/7), link-local (fe80::/10), site-local (fec0::/10), multicast (ff00::/8)
        if (($first & 0xFE) === 0xFC) {
            return false;
        }
        if ($first === 0xFE && ($second & 0xC0) === 0x80) {
            return false;
        }
        if ($first === 0xFE && ($second & 0xC0) === 0xC0) {
            return false;
        }
        if ($first === 0xFF) {
            return false;
        }
        return true;
    }

    /**
     * Resolve a URL's host and verify every resolved IP is globally routable (SSRF guard).
     *
     * @param (callable(string): list<string>)|null $dnsResolver
     * @return list<string>|null
     */
    public static function resolveSafePublicIps(string $url, ?callable $dnsResolver = null): ?array
    {
        if (!self::isSafeHttpUrl($url)) {
            return null;
        }

        $parts = parse_url(trim($url));
        if (!is_array($parts)) {
            return null;
        }
        $host = strtolower(trim((string)($parts['host'] ?? ''), '[]'));
        $host = rtrim($host, '.');
        if (
            $host === ''
            || $host === 'localhost'
            || str_ends_with($host, '.localhost')
            || str_ends_with($host, '.local')
            || str_ends_with($host, '.internal')
            || str_ends_with($host, '.lan')
            || str_ends_with($host, '.home.arpa')
            || str_ends_with($host, '.localdomain')
        ) {
            return null;
        }

        if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
            return self::isPublicIp($host) ? [$host] : null;
        }

        $ips = [];
        if ($dnsResolver !== null) {
            $resolved = $dnsResolver($host);
            foreach ($resolved as $ip) {
                $clean = trim((string)$ip);
                if ($clean !== '') {
                    $ips[] = $clean;
                }
            }
        } else {
            $records = @dns_get_record($host, DNS_A | DNS_AAAA);
            if (is_array($records)) {
                foreach ($records as $rec) {
                    if (!empty($rec['ip'])) {
                        $ips[] = (string)$rec['ip'];
                    } elseif (!empty($rec['ipv6'])) {
                        $ips[] = (string)$rec['ipv6'];
                    }
                }
            }
            if ($ips === []) {
                $fallback = @gethostbynamel($host);
                if (is_array($fallback)) {
                    $ips = $fallback;
                }
            }
        }

        $ips = array_values(array_unique($ips));
        if ($ips === []) {
            return null;
        }

        foreach ($ips as $ip) {
            if (!self::isPublicIp($ip)) {
                return null;
            }
        }

        return $ips;
    }

    /**
     * Validate a feed URL against scheme and SSRF constraints and return normalized target metadata.
     *
     * @param (callable(string): list<string>)|null $dnsResolver
     * @return array{url: string, scheme: string, host: string, port: int, ips: list<string>}
     */
    public function assertSafeFeedUrl(string $url, ?callable $dnsResolver = null): array
    {
        $normalized = trim($url);
        if (!self::isSafeHttpUrl($normalized)) {
            throw new InvalidArgumentException('Feed URL must be a valid http:// or https:// address.', 422);
        }

        $resolver = $dnsResolver ?? $this->dnsResolver;
        $ips = self::resolveSafePublicIps($normalized, $resolver);
        if ($ips === null || $ips === []) {
            throw new InvalidArgumentException('Feed URL is blocked by SSRF protection (loopback, private, or unresolvable host).', 422);
        }

        $parts = parse_url($normalized);
        $scheme = strtolower((string)($parts['scheme'] ?? 'https'));
        $host = strtolower(trim((string)($parts['host'] ?? ''), '[]'));
        $port = isset($parts['port']) ? (int)$parts['port'] : ($scheme === 'https' ? 443 : 80);

        return [
            'url' => $normalized,
            'scheme' => $scheme,
            'host' => $host,
            'port' => $port,
            'ips' => $ips,
        ];
    }

    /**
     * Check whether probing `$path` is permitted under PHP's `open_basedir` restriction.
     */
    public static function isPathAllowedByOpenBasedir(string $path, ?string $openBasedirOverride = null): bool
    {
        if (class_exists(ExtensionLoader::class) && method_exists(ExtensionLoader::class, 'isPathAllowedByOpenBasedir')) {
            return ExtensionLoader::isPathAllowedByOpenBasedir($path, $openBasedirOverride);
        }

        $raw = $openBasedirOverride !== null ? $openBasedirOverride : (string)ini_get('open_basedir');
        $raw = trim($raw);
        if ($raw === '') {
            return true;
        }

        $normPath = str_replace('\\', '/', $path);
        foreach (explode(PATH_SEPARATOR, $raw) as $dir) {
            $dir = rtrim(str_replace('\\', '/', trim($dir)), '/');
            if ($dir === '') {
                continue;
            }
            if ($normPath === $dir || str_starts_with($normPath, $dir . '/')) {
                return true;
            }
        }
        return false;
    }

    /**
     * Locate the `tucker` CLI binary safely without triggering `open_basedir` warnings.
     */
    public function findTuckerBinary(?string $openBasedirOverride = null): ?string
    {
        if ($this->tuckerBinOverride !== null) {
            $trimmed = trim($this->tuckerBinOverride);
            return $trimmed !== '' ? $trimmed : null;
        }

        $isWin = PHP_OS_FAMILY === 'Windows';
        $candidates = $isWin ? ['tucker.exe', 'tucker'] : ['tucker'];
        $dirs = [];
        if (!$isWin) {
            $dirs = ['/usr/local/bin', '/usr/bin', '/bin'];
        }
        $pathEnv = (string)getenv('PATH');
        if ($pathEnv !== '') {
            $dirs = array_merge($dirs, explode(PATH_SEPARATOR, $pathEnv));
        }

        $seen = [];
        foreach ($dirs as $dir) {
            $dir = rtrim(trim($dir), "\\/");
            if ($dir === '' || isset($seen[$dir])) {
                continue;
            }
            $seen[$dir] = true;
            foreach ($candidates as $cand) {
                $full = $dir . DIRECTORY_SEPARATOR . $cand;
                if (!self::isPathAllowedByOpenBasedir($full, $openBasedirOverride)) {
                    continue;
                }
                if (@is_file($full) && ($isWin || @is_executable($full))) {
                    return $full;
                }
            }
        }

        // Only probe `command -v tucker` when open_basedir is unrestricted and proc_open is available.
        $openBasedir = $openBasedirOverride !== null ? $openBasedirOverride : (string)ini_get('open_basedir');
        if (!$isWin && trim($openBasedir) === '' && self::isProcOpenAvailable()) {
            $proc = @proc_open(
                ['sh', '-c', 'command -v tucker 2>/dev/null'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes
            );
            if (is_resource($proc)) {
                fclose($pipes[0]);
                $out = trim((string)stream_get_contents($pipes[1]));
                fclose($pipes[1]);
                fclose($pipes[2]);
                $code = proc_close($proc);
                if ($code === 0 && $out !== '' && self::isPathAllowedByOpenBasedir($out, $openBasedirOverride) && @is_file($out) && @is_executable($out)) {
                    return $out;
                }
            }
        }

        return null;
    }

    /**
     * Fetch and parse a remote RSS, Atom, or JSON Feed 1.1 document.
     *
     * @return array{
     *   engine: string,
     *   feed_url: string,
     *   title: string,
     *   site_url: string,
     *   format: string,
     *   items: list<array{guid: string, title: string, link_url: string, summary: string, published_at: string}>
     * }
     */
    public function fetch(string $url, int $maxItems = self::DEFAULT_MAX_ITEMS): array
    {
        $maxItems = max(1, min(200, $maxItems));
        // 1. Always enforce SSRF guard before invoking tucker or cURL.
        $target = $this->assertSafeFeedUrl($url);

        // 2. Try `tucker` CLI when available and no mock HTTP transport is injected.
        $tuckerBin = $this->httpTransport === null ? $this->findTuckerBinary() : null;
        if ($tuckerBin !== null) {
            $tuckerResult = $this->fetchViaTucker($tuckerBin, $target['url'], $maxItems);
            if ($tuckerResult !== null) {
                return $tuckerResult;
            }
        }

        // 3. Fall back to pure-PHP SSRF-pinned cURL + XML/JSON Feed parser.
        $response = $this->fetchViaHttp($target);
        return $this->parseFeedBody(
            $response['body'],
            $response['effective_url'],
            $response['content_type'],
            $maxItems
        );
    }

    /**
     * Parse raw RSS 2.0, RSS 1.0, Atom 1.0, or JSON Feed 1.0/1.1 bytes into a normalized payload.
     *
     * @return array{
     *   engine: string,
     *   feed_url: string,
     *   title: string,
     *   site_url: string,
     *   format: string,
     *   items: list<array{guid: string, title: string, link_url: string, summary: string, published_at: string}>
     * }
     */
    public function parseFeedBody(
        string $body,
        string $feedUrl,
        string $contentType = '',
        int $maxItems = self::DEFAULT_MAX_ITEMS
    ): array {
        $trimmed = ltrim($body, "\xEF\xBB\xBF \t\r\n");
        if ($trimmed === '') {
            throw new RuntimeException('Feed returned an empty response body.');
        }

        $ctLower = strtolower($contentType);
        $looksJson = str_starts_with($trimmed, '{') || str_contains($ctLower, 'json');
        if ($looksJson) {
            $decoded = Json::tryDecode($trimmed, null, true);
            if (is_array($decoded)) {
                return $this->parseJsonFeed($decoded, $feedUrl, $maxItems);
            }
            if (str_starts_with($trimmed, '{')) {
                throw new RuntimeException('Unable to parse JSON feed payload.');
            }
        }

        return $this->parseXmlFeed($trimmed, $feedUrl, $maxItems);
    }

    /**
     * Sanitize untrusted feed HTML summaries via `App\Core\HtmlSanitizer`,
     * with a strict allowlist fallback when `HtmlSanitizer` dependencies are unavailable.
     */
    public static function sanitizeSummary(string $rawHtml): string
    {
        $rawHtml = trim($rawHtml);
        if ($rawHtml === '') {
            return '';
        }

        $clean = null;
        if (class_exists(HtmlSanitizer::class)) {
            try {
                $clean = HtmlSanitizer::clean($rawHtml, [
                    'allowed_tags' => [
                        'p', 'br', 'strong', 'b', 'em', 'i', 'u', 'code', 'pre',
                        'blockquote', 'ul', 'ol', 'li', 'a', 'hr',
                    ],
                    'allow_images' => false,
                    'allow_external_images' => false,
                    'allow_links' => true,
                    'force_blank_links' => true,
                ]);
            } catch (\Throwable) {
                $clean = null;
            }
        }

        if (!is_string($clean)) {
            $clean = self::fallbackSanitizeHtml($rawHtml);
        }

        if (mb_strlen($clean) > self::MAX_SUMMARY_CHARS) {
            $plain = self::plainExcerpt($clean, 1000);
            return '<p>' . htmlspecialchars($plain, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</p>';
        }

        return trim($clean);
    }

    /**
     * Convert sanitized HTML into a concise plain-text excerpt.
     */
    public static function plainExcerpt(string $html, int $maxLength = 260): string
    {
        $text = null;
        if (class_exists(HtmlSanitizer::class)) {
            try {
                $text = HtmlSanitizer::toPlainText($html);
            } catch (\Throwable) {
                $text = null;
            }
        }

        if (!is_string($text)) {
            $stripped = self::dropDangerousSubtrees($html);
            $stripped = (string)preg_replace('/<[^>]+>/', ' ', $stripped);
            $text = html_entity_decode($stripped, ENT_QUOTES | ENT_HTML5, 'UTF-8');
        }

        $text = trim((string)preg_replace('/\s+/', ' ', $text));
        if ($text === '') {
            return '';
        }
        if (mb_strlen($text) <= $maxLength) {
            return $text;
        }
        return rtrim(mb_substr($text, 0, max(1, $maxLength - 3))) . '...';
    }

    /**
     * Normalize any RSS/Atom/ISO-8601 timestamp string into UTC `Y-m-d H:i:s`.
     */
    public static function normalizeTimestamp(?string $raw, ?int $fallbackNow = null): string
    {
        $raw = trim((string)$raw);
        if ($raw !== '') {
            $ts = strtotime($raw);
            if ($ts !== false && $ts > 0) {
                return gmdate('Y-m-d H:i:s', $ts);
            }
        }
        return gmdate('Y-m-d H:i:s', $fallbackNow ?? time());
    }

    /**
     * Resolve a potentially relative link against a base feed URL and allow only `http`/`https`.
     */
    public static function resolveItemLink(string $link, string $baseUrl): string
    {
        $link = trim($link);
        if ($link === '') {
            return '';
        }

        if (preg_match('#^https?://#i', $link) === 1) {
            return self::isSafeHttpUrl($link) ? $link : '';
        }

        if (str_starts_with($link, '//')) {
            $scheme = strtolower((string)(parse_url($baseUrl, PHP_URL_SCHEME) ?? 'https'));
            $candidate = $scheme . ':' . $link;
            return self::isSafeHttpUrl($candidate) ? $candidate : '';
        }

        // Reject non-HTTP schemes like javascript:, data:, file:, mailto:
        if (preg_match('/^[a-zA-Z][a-zA-Z0-9+.-]*:/', $link) === 1) {
            return '';
        }

        $base = parse_url($baseUrl);
        if (!is_array($base) || empty($base['scheme']) || empty($base['host'])) {
            return '';
        }

        $origin = strtolower((string)$base['scheme']) . '://' . (string)$base['host'];
        if (isset($base['port'])) {
            $origin .= ':' . (int)$base['port'];
        }

        if (str_starts_with($link, '/')) {
            $candidate = $origin . $link;
        } else {
            $basePath = (string)($base['path'] ?? '/');
            $dir = rtrim(substr($basePath, 0, (int)strrpos($basePath, '/') + 1), '/');
            $candidate = $origin . ($dir !== '' ? $dir : '') . '/' . $link;
        }

        return self::isSafeHttpUrl($candidate) ? $candidate : '';
    }

    /**
     * Execute `tucker fetch` and normalize its JSON output.
     *
     * @return array{
     *   engine: string,
     *   feed_url: string,
     *   title: string,
     *   site_url: string,
     *   format: string,
     *   items: list<array{guid: string, title: string, link_url: string, summary: string, published_at: string}>
     * }|null
     */
    private function fetchViaTucker(string $tuckerBin, string $url, int $maxItems): ?array
    {
        if ($this->tuckerRunner !== null) {
            $run = ($this->tuckerRunner)($tuckerBin, $url, $maxItems);
            $code = (int)$run['exit_code'];
            $stdout = (string)$run['stdout'];
        } else {
            if (!self::isProcOpenAvailable()) {
                return null;
            }
            $proc = @proc_open(
                [$tuckerBin, 'fetch', $url, '--format', 'json', '--max-items', (string)$maxItems, '--include-html'],
                [0 => ['pipe', 'r'], 1 => ['pipe', 'w'], 2 => ['pipe', 'w']],
                $pipes
            );
            if (!is_resource($proc)) {
                return null;
            }
            fclose($pipes[0]);
            $stdout = (string)stream_get_contents($pipes[1]);
            fclose($pipes[1]);
            fclose($pipes[2]);
            $code = proc_close($proc);
        }

        if ($code !== 0 || trim($stdout) === '') {
            return null;
        }

        $decoded = Json::tryDecode($stdout, null, true);
        if (!is_array($decoded)) {
            return null;
        }
        if (array_key_exists('ok', $decoded) && empty($decoded['ok'])) {
            return null;
        }

        $rawItems = is_array($decoded['items'] ?? null)
            ? $decoded['items']
            : (is_array($decoded['entries'] ?? null) ? $decoded['entries'] : []);

        $finalUrl = trim((string)($decoded['final_url'] ?? $url));
        if ($finalUrl === '' || !self::isSafeHttpUrl($finalUrl)) {
            $finalUrl = $url;
        }

        $title = trim((string)($decoded['title'] ?? ''));
        if ($title === '') {
            $title = (string)(parse_url($finalUrl, PHP_URL_HOST) ?? 'Subscribed Feed');
        }
        $siteUrl = trim((string)($decoded['site_url'] ?? $decoded['home_page_url'] ?? ''));
        if ($siteUrl !== '' && !self::isSafeHttpUrl($siteUrl)) {
            $siteUrl = '';
        }

        $format = strtolower(trim((string)($decoded['format'] ?? 'rss')));
        if (!in_array($format, ['rss', 'atom', 'json_feed'], true)) {
            $format = 'rss';
        }

        $items = [];
        foreach ($rawItems as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $link = self::resolveItemLink((string)($entry['url'] ?? $entry['link'] ?? ''), $finalUrl);
            $itemTitle = trim((string)($entry['title'] ?? ''));
            $guid = trim((string)($entry['guid'] ?? $entry['id'] ?? $link));
            if ($guid === '' && $itemTitle !== '') {
                $guid = hash('sha256', $finalUrl . '|' . $itemTitle);
            }
            if ($guid === '' || $itemTitle === '') {
                continue;
            }
            $rawSummary = trim((string)($entry['content_html'] ?? $entry['summary'] ?? $entry['description'] ?? ''));
            $items[] = [
                'guid' => mb_substr($guid, 0, 255),
                'title' => mb_substr($itemTitle, 0, 255),
                'link_url' => mb_substr($link, 0, 512),
                'summary' => self::sanitizeSummary($rawSummary),
                'published_at' => self::normalizeTimestamp((string)($entry['published_at'] ?? $entry['published'] ?? $entry['updated'] ?? '')),
            ];
            if (count($items) >= $maxItems) {
                break;
            }
        }

        return [
            'engine' => 'tucker',
            'feed_url' => $finalUrl,
            'title' => mb_substr($title, 0, 255),
            'site_url' => mb_substr($siteUrl, 0, 512),
            'format' => $format,
            'items' => $items,
        ];
    }

    /**
     * Fetch a feed body via pure-PHP cURL (or injected transport) with per-hop SSRF validation.
     *
     * @param array{url: string, scheme: string, host: string, port: int, ips: list<string>} $target
     * @return array{effective_url: string, content_type: string, body: string}
     */
    private function fetchViaHttp(array $target): array
    {
        $currentTarget = $target;
        $headers = [
            'Accept' => 'application/feed+json, application/json, application/atom+xml, application/rss+xml, application/xml, text/xml;q=0.9, */*;q=0.5',
            'User-Agent' => self::USER_AGENT,
        ];

        for ($hop = 0; $hop <= self::MAX_REDIRECTS; $hop++) {
            if ($this->httpTransport !== null) {
                $resp = ($this->httpTransport)($currentTarget['url'], $headers, $currentTarget['ips']);
            } else {
                $resp = $this->curlRequest($currentTarget, $headers);
            }

            $status = (int)($resp['status'] ?? 0);
            $respHeaders = [];
            foreach ((array)($resp['headers'] ?? []) as $k => $v) {
                $respHeaders[strtolower((string)$k)] = trim((string)$v);
            }

            if ($status >= 300 && $status < 400 && !empty($respHeaders['location'])) {
                if ($hop >= self::MAX_REDIRECTS) {
                    throw new RuntimeException('Too many redirects while fetching feed.');
                }
                $nextUrl = self::resolveItemLink($respHeaders['location'], $currentTarget['url']);
                if ($nextUrl === '') {
                    throw new RuntimeException('Feed redirected to an invalid or unsupported URL.');
                }
                $currentTarget = $this->assertSafeFeedUrl($nextUrl);
                continue;
            }

            if ($status < 200 || $status >= 300) {
                throw new RuntimeException("Feed server returned HTTP {$status}.");
            }

            $effectiveUrl = trim((string)($resp['effective_url'] ?? $currentTarget['url']));
            return [
                'effective_url' => $effectiveUrl !== '' ? $effectiveUrl : $currentTarget['url'],
                'content_type' => (string)($respHeaders['content-type'] ?? ''),
                'body' => (string)($resp['body'] ?? ''),
            ];
        }

        throw new RuntimeException('Too many redirects while fetching feed.');
    }

    /**
     * Perform a single SSRF-pinned cURL GET request.
     * Note: PHP 8.5 deprecates `curl_close()`; handles are released via `unset($ch)`.
     *
     * @param array{url: string, scheme: string, host: string, port: int, ips: list<string>} $target
     * @param array<string, string> $headers
     * @return array{status: int, headers: array<string, string>, body: string, effective_url: string}
     */
    private function curlRequest(array $target, array $headers): array
    {
        if (!function_exists('curl_init')) {
            throw new RuntimeException('PHP cURL extension is required for feed fetching.');
        }

        $ch = curl_init($target['url']);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize cURL handle.');
        }

        $headerLines = [];
        foreach ($headers as $name => $val) {
            $headerLines[] = $name . ': ' . $val;
        }

        $respHeaders = [];
        $body = '';
        $overflow = false;
        $pinnedIp = $target['ips'][0];
        $resolveEntry = sprintf('%s:%d:%s', $target['host'], $target['port'], $pinnedIp);

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => false,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => 8,
            CURLOPT_TIMEOUT => 15,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_ENCODING => '',
            CURLOPT_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_REDIR_PROTOCOLS => CURLPROTO_HTTP | CURLPROTO_HTTPS,
            CURLOPT_RESOLVE => [$resolveEntry],
            CURLOPT_HEADERFUNCTION => static function ($curl, string $line) use (&$respHeaders): int {
                $pos = strpos($line, ':');
                if ($pos !== false) {
                    $key = strtolower(trim(substr($line, 0, $pos)));
                    $val = trim(substr($line, $pos + 1));
                    if ($key !== '') {
                        $respHeaders[$key] = $val;
                    }
                }
                return strlen($line);
            },
            CURLOPT_WRITEFUNCTION => static function ($curl, string $chunk) use (&$body, &$overflow): int {
                $len = strlen($chunk);
                if (strlen($body) + $len > self::MAX_BODY_BYTES) {
                    $overflow = true;
                    return 0;
                }
                $body .= $chunk;
                return $len;
            },
        ]);

        $ok = curl_exec($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        $err = curl_error($ch);
        unset($ch);

        if ($overflow) {
            throw new RuntimeException('Feed payload exceeded maximum allowed size (4 MiB).');
        }
        if ($ok === false) {
            throw new RuntimeException('Feed request failed: ' . ($err !== '' ? $err : 'network error'));
        }

        return [
            'status' => $status,
            'headers' => $respHeaders,
            'body' => $body,
            'effective_url' => $target['url'],
        ];
    }

    /**
     * Parse JSON Feed 1.0 / 1.1 document.
     *
     * @param array<string, mixed> $decoded
     * @return array{
     *   engine: string,
     *   feed_url: string,
     *   title: string,
     *   site_url: string,
     *   format: string,
     *   items: list<array{guid: string, title: string, link_url: string, summary: string, published_at: string}>
     * }
     */
    private function parseJsonFeed(array $decoded, string $feedUrl, int $maxItems): array
    {
        $ver = (string)($decoded['version'] ?? '');
        $rawItems = $decoded['items'] ?? null;
        if (!str_contains($ver, 'jsonfeed.org') && !is_array($rawItems)) {
            throw new RuntimeException('JSON document is not a valid JSON Feed 1.0/1.1 payload.');
        }

        $title = trim((string)($decoded['title'] ?? ''));
        if ($title === '') {
            $title = (string)(parse_url($feedUrl, PHP_URL_HOST) ?? 'JSON Feed');
        }
        $siteUrl = self::resolveItemLink((string)($decoded['home_page_url'] ?? ''), $feedUrl);

        $items = [];
        foreach (is_array($rawItems) ? $rawItems : [] as $entry) {
            if (!is_array($entry)) {
                continue;
            }
            $link = self::resolveItemLink((string)($entry['url'] ?? $entry['external_url'] ?? ''), $feedUrl);
            $itemTitle = trim((string)($entry['title'] ?? ''));
            $contentHtml = trim((string)($entry['content_html'] ?? ''));
            $contentText = trim((string)($entry['content_text'] ?? ''));
            $summaryRaw = trim((string)($entry['summary'] ?? ''));
            if ($summaryRaw === '') {
                $summaryRaw = $contentHtml !== ''
                    ? $contentHtml
                    : ($contentText !== '' ? '<p>' . htmlspecialchars($contentText, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</p>' : '');
            }
            if ($itemTitle === '' && $contentText !== '') {
                $itemTitle = self::plainExcerpt($contentText, 120);
            }
            $guid = trim((string)($entry['id'] ?? $link));
            if ($guid === '' && $itemTitle !== '') {
                $guid = hash('sha256', $feedUrl . '|' . $itemTitle);
            }
            if ($guid === '' || $itemTitle === '') {
                continue;
            }
            $items[] = [
                'guid' => mb_substr($guid, 0, 255),
                'title' => mb_substr($itemTitle, 0, 255),
                'link_url' => mb_substr($link, 0, 512),
                'summary' => self::sanitizeSummary($summaryRaw),
                'published_at' => self::normalizeTimestamp((string)($entry['date_published'] ?? $entry['date_modified'] ?? '')),
            ];
            if (count($items) >= $maxItems) {
                break;
            }
        }

        return [
            'engine' => 'php',
            'feed_url' => $feedUrl,
            'title' => mb_substr($title, 0, 255),
            'site_url' => mb_substr($siteUrl, 0, 512),
            'format' => 'json_feed',
            'items' => $items,
        ];
    }

    /**
     * Parse Atom 1.0, RSS 2.0, or RSS 1.0 (RDF) XML feed.
     * Uses `SimpleXMLElement` when `ext-simplexml` is loaded, with a pure-PHP XML fallback.
     *
     * @return array{
     *   engine: string,
     *   feed_url: string,
     *   title: string,
     *   site_url: string,
     *   format: string,
     *   items: list<array{guid: string, title: string, link_url: string, summary: string, published_at: string}>
     * }
     */
    private function parseXmlFeed(string $xmlBody, string $feedUrl, int $maxItems): array
    {
        if (function_exists('simplexml_load_string')) {
            $prevUseErrors = libxml_use_internal_errors(true);
            $xml = simplexml_load_string($xmlBody, \SimpleXMLElement::class, LIBXML_NONET | LIBXML_NOCDATA);
            libxml_clear_errors();
            libxml_use_internal_errors($prevUseErrors);

            if ($xml === false) {
                throw new RuntimeException('Unable to parse feed XML (invalid RSS or Atom document).');
            }

            $rootName = strtolower($xml->getName());
            if ($rootName === 'feed') {
                return $this->parseAtomXml($xml, $feedUrl, $maxItems);
            }

            if ($rootName === 'rss' || $rootName === 'rdf' || isset($xml->channel)) {
                return $this->parseRssXml($xml, $feedUrl, $maxItems);
            }

            throw new RuntimeException('Unsupported XML feed root element: ' . $rootName);
        }

        return $this->parseXmlFeedPurePhp($xmlBody, $feedUrl, $maxItems);
    }

    /**
     * Zero-extension pure-PHP RSS 2.0 / Atom 1.0 / RDF XML parser fallback.
     *
     * @return array{
     *   engine: string,
     *   feed_url: string,
     *   title: string,
     *   site_url: string,
     *   format: string,
     *   items: list<array{guid: string, title: string, link_url: string, summary: string, published_at: string}>
     * }
     */
    private function parseXmlFeedPurePhp(string $xmlBody, string $feedUrl, int $maxItems): array
    {
        // Strip XML comments and processing instructions without touching CDATA blocks.
        $clean = (string)preg_replace('/<!--.*?-->/s', '', $xmlBody);
        if (preg_match('/<([a-zA-Z0-9_:-]+)[\s>]/', ltrim($clean), $rootMatch) !== 1) {
            throw new RuntimeException('Unable to parse feed XML (invalid RSS or Atom document).');
        }

        // Skip leading XML declarations and DOCTYPE prologs to find the root element name.
        $withoutDecl = (string)preg_replace('/^\s*(?:<\?xml[^>]*\?>\s*|<!DOCTYPE[^>]*>\s*)+/i', '', $clean);
        if (preg_match('/<([a-zA-Z0-9_:-]+)[\s>]/', ltrim($withoutDecl), $rootMatch) !== 1) {
            throw new RuntimeException('Unable to parse feed XML (invalid RSS or Atom document).');
        }
        $rootTag = strtolower($rootMatch[1]);
        $localRoot = str_contains($rootTag, ':') ? substr($rootTag, (int)strrpos($rootTag, ':') + 1) : $rootTag;

        if ($localRoot === 'feed') {
            $headerPart = (string)preg_replace('/<entry\b.*$/is', '', $withoutDecl);
            $title = self::extractXmlTagText($headerPart, ['title']);
            if ($title === '') {
                $title = (string)(parse_url($feedUrl, PHP_URL_HOST) ?? 'Atom Feed');
            }
            $siteUrl = self::extractAtomLink($headerPart, $feedUrl);

            $items = [];
            if (preg_match_all('/<entry\b[^>]*>(.*?)<\/entry>/is', $withoutDecl, $entries)) {
                foreach ($entries[1] as $entryXml) {
                    $itemTitle = self::extractXmlTagText($entryXml, ['title']);
                    $link = self::extractAtomLink($entryXml, $feedUrl);
                    $guid = self::extractXmlTagText($entryXml, ['id']);
                    if ($guid === '') {
                        $guid = $link !== '' ? $link : ($itemTitle !== '' ? hash('sha256', $feedUrl . '|' . $itemTitle) : '');
                    }
                    if ($guid === '' || $itemTitle === '') {
                        continue;
                    }
                    $rawSummary = self::extractXmlTagText($entryXml, ['summary', 'content']);
                    $pub = self::extractXmlTagText($entryXml, ['published', 'updated']);
                    $items[] = [
                        'guid' => mb_substr($guid, 0, 255),
                        'title' => mb_substr($itemTitle, 0, 255),
                        'link_url' => mb_substr($link, 0, 512),
                        'summary' => self::sanitizeSummary($rawSummary),
                        'published_at' => self::normalizeTimestamp($pub),
                    ];
                    if (count($items) >= $maxItems) {
                        break;
                    }
                }
            }

            return [
                'engine' => 'php',
                'feed_url' => $feedUrl,
                'title' => mb_substr($title, 0, 255),
                'site_url' => mb_substr($siteUrl, 0, 512),
                'format' => 'atom',
                'items' => $items,
            ];
        }

        if ($localRoot === 'rss' || $localRoot === 'rdf' || preg_match('/<channel\b/i', $withoutDecl) === 1) {
            $headerPart = (string)preg_replace('/<item\b.*$/is', '', $withoutDecl);
            $title = self::extractXmlTagText($headerPart, ['title']);
            if ($title === '') {
                $title = (string)(parse_url($feedUrl, PHP_URL_HOST) ?? 'RSS Feed');
            }
            $siteUrl = self::resolveItemLink(self::extractXmlTagText($headerPart, ['link']), $feedUrl);

            $items = [];
            if (preg_match_all('/<item\b[^>]*>(.*?)<\/item>/is', $withoutDecl, $itemMatches)) {
                foreach ($itemMatches[1] as $itemXml) {
                    $itemTitle = self::extractXmlTagText($itemXml, ['title']);
                    $link = self::resolveItemLink(self::extractXmlTagText($itemXml, ['link']), $feedUrl);
                    $guid = self::extractXmlTagText($itemXml, ['guid']);
                    if ($guid === '') {
                        $guid = $link !== '' ? $link : ($itemTitle !== '' ? hash('sha256', $feedUrl . '|' . $itemTitle) : '');
                    }
                    if ($guid === '' || $itemTitle === '') {
                        continue;
                    }
                    $rawSummary = self::extractXmlTagText($itemXml, ['description', 'content:encoded']);
                    $pub = self::extractXmlTagText($itemXml, ['pubDate', 'dc:date']);
                    $items[] = [
                        'guid' => mb_substr($guid, 0, 255),
                        'title' => mb_substr($itemTitle, 0, 255),
                        'link_url' => mb_substr($link, 0, 512),
                        'summary' => self::sanitizeSummary($rawSummary),
                        'published_at' => self::normalizeTimestamp($pub),
                    ];
                    if (count($items) >= $maxItems) {
                        break;
                    }
                }
            }

            return [
                'engine' => 'php',
                'feed_url' => $feedUrl,
                'title' => mb_substr($title, 0, 255),
                'site_url' => mb_substr($siteUrl, 0, 512),
                'format' => 'rss',
                'items' => $items,
            ];
        }

        throw new RuntimeException('Unsupported XML feed root element: ' . $localRoot);
    }

    /**
     * Extract decoded text or CDATA content from the first matching XML tag in `$candidates`.
     *
     * @param list<string> $candidates
     */
    private static function extractXmlTagText(string $xmlChunk, array $candidates): string
    {
        foreach ($candidates as $tag) {
            $quoted = preg_quote($tag, '/');
            if (preg_match('/<' . $quoted . '(?:\s[^>]*)?>(.*?)<\/' . $quoted . '>/is', $xmlChunk, $m) === 1) {
                $val = trim($m[1]);
                if (preg_match('/^<!\[CDATA\[(.*)\]\]>$/s', $val, $cdata) === 1) {
                    return trim($cdata[1]);
                }
                return trim(html_entity_decode($val, ENT_QUOTES | ENT_XML1 | ENT_HTML5, 'UTF-8'));
            }
        }
        return '';
    }

    private static function extractAtomLink(string $xmlChunk, string $feedUrl): string
    {
        $fallback = '';
        if (preg_match_all('/<link\b([^>]*?)\/?>/is', $xmlChunk, $matches)) {
            foreach ($matches[1] as $attrStr) {
                $attrs = self::parseXmlAttributes($attrStr);
                $href = trim((string)($attrs['href'] ?? ''));
                if ($href === '') {
                    continue;
                }
                $rel = strtolower(trim((string)($attrs['rel'] ?? 'alternate')));
                $resolved = self::resolveItemLink($href, $feedUrl);
                if ($resolved === '') {
                    continue;
                }
                if ($rel === 'alternate') {
                    return $resolved;
                }
                if ($fallback === '') {
                    $fallback = $resolved;
                }
            }
        }
        return $fallback;
    }

    /**
     * Parse XML tag attributes into a lowercase-keyed map.
     *
     * @return array<string, string>
     */
    public static function parseXmlAttributes(string $attrString): array
    {
        $attrs = [];
        if (preg_match_all('/([a-zA-Z0-9_:-]+)\s*=\s*(?:"([^"]*)"|\'([^\']*)\')/', $attrString, $m, PREG_SET_ORDER)) {
            foreach ($m as $pair) {
                $key = strtolower($pair[1]);
                $val = $pair[2] !== '' ? $pair[2] : ($pair[3] ?? '');
                $attrs[$key] = html_entity_decode($val, ENT_QUOTES | ENT_XML1 | ENT_HTML5, 'UTF-8');
            }
        }
        return $attrs;
    }

    private static function dropDangerousSubtrees(string $html): string
    {
        $tags = 'script|style|iframe|frame|frameset|object|embed|applet|svg|math|template|noscript|form';
        return (string)preg_replace('/<(' . $tags . ')\b[^>]*>.*?<\/\1>/is', '', $html);
    }

    /**
     * Strict allowlist HTML sanitizer fallback used only if `App\Core\HtmlSanitizer` throws.
     */
    private static function fallbackSanitizeHtml(string $html): string
    {
        $clean = self::dropDangerousSubtrees($html);
        $allowed = [
            'p', 'br', 'strong', 'b', 'em', 'i', 'u', 'code', 'pre',
            'blockquote', 'ul', 'ol', 'li', 'a', 'hr',
        ];
        $voidTags = ['br' => true, 'hr' => true];

        $result = (string)preg_replace_callback(
            '/<(\/?)([a-zA-Z][a-zA-Z0-9]*)([^>]*)>/',
            static function (array $m) use ($allowed, $voidTags): string {
                $closing = $m[1] === '/';
                $tag = strtolower($m[2]);
                if (!in_array($tag, $allowed, true)) {
                    return '';
                }
                if ($closing) {
                    return isset($voidTags[$tag]) ? '' : '</' . $tag . '>';
                }
                if ($tag === 'a') {
                    $attrs = self::parseXmlAttributes($m[3]);
                    $href = trim((string)($attrs['href'] ?? ''));
                    if ($href !== '' && self::isSafeHttpUrl($href)) {
                        $safeHref = htmlspecialchars($href, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
                        return '<a href="' . $safeHref . '" target="_blank" rel="noopener noreferrer">';
                    }
                    return '<a>';
                }
                return isset($voidTags[$tag]) ? '<' . $tag . '>' : '<' . $tag . '>';
            },
            $clean
        );

        return trim($result);
    }

    /**
     * @return array{
     *   engine: string,
     *   feed_url: string,
     *   title: string,
     *   site_url: string,
     *   format: string,
     *   items: list<array{guid: string, title: string, link_url: string, summary: string, published_at: string}>
     * }
     */
    private function parseAtomXml(\SimpleXMLElement $xml, string $feedUrl, int $maxItems): array
    {
        $namespaces = $xml->getNamespaces(true);
        $defaultNs = $namespaces[''] ?? null;
        $root = is_string($defaultNs) && $defaultNs !== '' ? $xml->children($defaultNs) : $xml;

        $title = trim((string)($root->title ?? ''));
        if ($title === '') {
            $title = (string)(parse_url($feedUrl, PHP_URL_HOST) ?? 'Atom Feed');
        }

        $siteUrl = '';
        foreach ($root->link ?? [] as $lnk) {
            $attrs = $lnk->attributes();
            $rel = strtolower(trim((string)($attrs['rel'] ?? 'alternate')));
            $href = trim((string)($attrs['href'] ?? ''));
            if ($href !== '' && ($rel === 'alternate' || $siteUrl === '')) {
                $siteUrl = self::resolveItemLink($href, $feedUrl);
                if ($rel === 'alternate' && $siteUrl !== '') {
                    break;
                }
            }
        }

        $items = [];
        foreach ($root->entry ?? [] as $entry) {
            $entryNode = is_string($defaultNs) && $defaultNs !== '' ? $entry->children($defaultNs) : $entry;
            $itemTitle = trim((string)($entryNode->title ?? ''));
            $link = '';
            foreach ($entryNode->link ?? [] as $lnk) {
                $attrs = $lnk->attributes();
                $rel = strtolower(trim((string)($attrs['rel'] ?? 'alternate')));
                $href = trim((string)($attrs['href'] ?? ''));
                if ($href !== '' && ($rel === 'alternate' || $link === '')) {
                    $link = self::resolveItemLink($href, $feedUrl);
                    if ($rel === 'alternate' && $link !== '') {
                        break;
                    }
                }
            }
            $guid = trim((string)($entryNode->id ?? $link));
            if ($guid === '' && $itemTitle !== '') {
                $guid = hash('sha256', $feedUrl . '|' . $itemTitle);
            }
            if ($guid === '' || $itemTitle === '') {
                continue;
            }
            $rawSummary = trim((string)($entryNode->summary ?? ''));
            if ($rawSummary === '') {
                $rawSummary = trim((string)($entryNode->content ?? ''));
            }
            $pub = trim((string)($entryNode->published ?? $entryNode->updated ?? ''));

            $items[] = [
                'guid' => mb_substr($guid, 0, 255),
                'title' => mb_substr($itemTitle, 0, 255),
                'link_url' => mb_substr($link, 0, 512),
                'summary' => self::sanitizeSummary($rawSummary),
                'published_at' => self::normalizeTimestamp($pub),
            ];
            if (count($items) >= $maxItems) {
                break;
            }
        }

        return [
            'engine' => 'php',
            'feed_url' => $feedUrl,
            'title' => mb_substr($title, 0, 255),
            'site_url' => mb_substr($siteUrl, 0, 512),
            'format' => 'atom',
            'items' => $items,
        ];
    }

    /**
     * @return array{
     *   engine: string,
     *   feed_url: string,
     *   title: string,
     *   site_url: string,
     *   format: string,
     *   items: list<array{guid: string, title: string, link_url: string, summary: string, published_at: string}>
     * }
     */
    private function parseRssXml(\SimpleXMLElement $xml, string $feedUrl, int $maxItems): array
    {
        $namespaces = $xml->getNamespaces(true);
        $channel = $xml->channel ?? $xml;
        $title = trim((string)($channel->title ?? ''));
        if ($title === '') {
            $title = (string)(parse_url($feedUrl, PHP_URL_HOST) ?? 'RSS Feed');
        }
        $siteUrl = self::resolveItemLink((string)($channel->link ?? ''), $feedUrl);

        $itemNodes = [];
        foreach ($channel->item ?? [] as $it) {
            $itemNodes[] = $it;
        }
        // RSS 1.0 (RDF) places <item> directly under the root element.
        if ($itemNodes === [] && isset($xml->item)) {
            foreach ($xml->item as $it) {
                $itemNodes[] = $it;
            }
        }

        $contentNs = $namespaces['content'] ?? 'http://purl.org/rss/1.0/modules/content/';
        $dcNs = $namespaces['dc'] ?? 'http://purl.org/dc/elements/1.1/';

        $items = [];
        foreach ($itemNodes as $item) {
            $itemTitle = trim((string)($item->title ?? ''));
            $link = self::resolveItemLink((string)($item->link ?? ''), $feedUrl);
            $guid = trim((string)($item->guid ?? $link));
            if ($guid === '' && $itemTitle !== '') {
                $guid = hash('sha256', $feedUrl . '|' . $itemTitle);
            }
            if ($guid === '' || $itemTitle === '') {
                continue;
            }

            $rawSummary = trim((string)($item->description ?? ''));
            if ($rawSummary === '') {
                $contentChildren = $item->children($contentNs);
                $rawSummary = trim((string)($contentChildren->encoded ?? ''));
            }

            $pub = trim((string)($item->pubDate ?? ''));
            if ($pub === '') {
                $dcChildren = $item->children($dcNs);
                $pub = trim((string)($dcChildren->date ?? ''));
            }

            $items[] = [
                'guid' => mb_substr($guid, 0, 255),
                'title' => mb_substr($itemTitle, 0, 255),
                'link_url' => mb_substr($link, 0, 512),
                'summary' => self::sanitizeSummary($rawSummary),
                'published_at' => self::normalizeTimestamp($pub),
            ];
            if (count($items) >= $maxItems) {
                break;
            }
        }

        return [
            'engine' => 'php',
            'feed_url' => $feedUrl,
            'title' => mb_substr($title, 0, 255),
            'site_url' => mb_substr($siteUrl, 0, 512),
            'format' => 'rss',
            'items' => $items,
        ];
    }

    private static function isProcOpenAvailable(): bool
    {
        if (!function_exists('proc_open')) {
            return false;
        }
        $disabled = array_map('trim', explode(',', (string)ini_get('disable_functions')));
        return !in_array('proc_open', $disabled, true);
    }
}
