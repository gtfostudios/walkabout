<?php

declare(strict_types=1);

namespace WalkaboutExt\BunyipDns;

use App\Core\Json;
use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * HTTP client for the Bunyip DNS v0.2.5 REST API.
 *
 * Security invariants:
 * - Supports both passwordless loopback/LAN nodes and authenticated nodes via
 *   `POST /api/auth` (`X-Bunyip-SID` / `Authorization: Bearer` + `X-Bunyip-CSRF` on writes)
 *   with automatic Bearer SID fallback when a pre-minted token is supplied.
 * - Never includes passwords, session IDs, or CSRF tokens in exceptions or logs.
 * - Enforces strict connect and request timeouts and configurable TLS verification.
 */
final class BunyipApiClient
{
    public const int DEFAULT_CONNECT_TIMEOUT = 2;
    public const int DEFAULT_TIMEOUT = 5;
    public const int BLOCKLIST_UPDATE_TIMEOUT = 25;

    private string $baseUrl;
    private string $credential;
    private bool $verifyTls;
    private int $timeout;
    private int $connectTimeout;

    /** @var (Closure(string, string, array<string, string>, ?string, int, int, bool): array{status: int, body: string, error: string, latency_ms: int})|null */
    private ?Closure $transport;

    /** @var 'unknown'|'none'|'session'|'bearer' */
    private string $authMode = 'unknown';
    private string $sessionSid = '';
    private string $sessionCsrf = '';

    /**
     * @param (Closure(string, string, array<string, string>, ?string, int, int, bool): array{status: int, body: string, error: string, latency_ms: int})|null $transport
     */
    public function __construct(
        string $baseUrl,
        string $credential = '',
        bool $verifyTls = true,
        int $timeout = self::DEFAULT_TIMEOUT,
        int $connectTimeout = self::DEFAULT_CONNECT_TIMEOUT,
        ?Closure $transport = null
    ) {
        $this->baseUrl = self::normalizeBaseUrl($baseUrl);
        $this->credential = trim($credential);
        $this->verifyTls = $verifyTls;
        $this->timeout = max(1, $timeout);
        $this->connectTimeout = max(1, $connectTimeout);
        $this->transport = $transport;
    }

    /**
     * Normalize a node base URL to `scheme://host[:port]` without a trailing `/api` or `/`.
     */
    public static function normalizeBaseUrl(string $raw): string
    {
        $clean = trim($raw);
        if ($clean === '') {
            throw new InvalidArgumentException('Bunyip DNS node URL is required.', 422);
        }
        $lower = strtolower($clean);
        if (!str_starts_with($lower, 'http://') && !str_starts_with($lower, 'https://')) {
            throw new InvalidArgumentException('Bunyip DNS node URL must start with http:// or https://.', 422);
        }
        $parts = parse_url($clean);
        if (!is_array($parts) || empty($parts['host'])) {
            throw new InvalidArgumentException('Bunyip DNS node URL is missing a valid host.', 422);
        }
        $clean = rtrim($clean, '/');
        if (str_ends_with(strtolower($clean), '/api')) {
            $clean = substr($clean, 0, -4);
        }
        return rtrim($clean, '/');
    }

    public function baseUrl(): string
    {
        return $this->baseUrl;
    }

    // -------------------------------------------------------------------------
    // Health, Auth & Version
    // -------------------------------------------------------------------------

    /**
     * GET /health (unauthenticated on Bunyip DNS).
     *
     * @return array<string, mixed>
     */
    public function health(): array
    {
        $res = $this->rawRequest('GET', '/health', [], null, $this->timeout);
        if ($res['error'] !== '') {
            throw new RuntimeException('Connection failed: ' . $this->redactSecret($res['error']), 502);
        }
        if ($res['status'] < 200 || $res['status'] >= 300) {
            throw new RuntimeException($this->extractErrorMessage($res['status'], $res['body']), 502);
        }
        $data = Json::decodeArray($res['body']);
        $data['latency_ms'] = $res['latency_ms'];
        return $data;
    }

    /**
     * Verify authentication works against `/api/v1/version` (falling back to `/api/info/version`
     * on older Bunyip DNS v0.2.5 builds) plus `/health` metadata.
     *
     * @return array{ok: bool, health: array<string, mixed>, version: ?string, auth_ok: bool, latency_ms: int}
     */
    public function testConnection(): array
    {
        $health = $this->health();
        $version = isset($health['version']) && is_string($health['version']) ? $health['version'] : null;

        // Verify authenticated endpoint access when credentials are configured or daemon requires auth.
        $verPayload = $this->version();
        if ($version === null) {
            $version = self::extractVersionString($verPayload);
        }

        return [
            'ok' => true,
            'health' => $health,
            'version' => $version,
            'auth_ok' => true,
            'latency_ms' => (int)($health['latency_ms'] ?? 0),
        ];
    }

    /**
     * GET /api/v1/version (falls back to GET /api/info/version on HTTP 404 for v0.2.5 compatibility).
     *
     * @return array<string, mixed>
     */
    public function version(): array
    {
        try {
            return $this->requestJson('GET', '/api/v1/version');
        } catch (RuntimeException $e) {
            if ((int)$e->getCode() === 404) {
                return $this->requestJson('GET', '/api/info/version');
            }
            throw $e;
        }
    }

    // -------------------------------------------------------------------------
    // Stats, Blocking & Query Log
    // -------------------------------------------------------------------------

    /**
     * GET /api/stats/summary
     *
     * @return array<string, mixed>
     */
    public function statsSummary(): array
    {
        return $this->requestJson('GET', '/api/stats/summary');
    }

    /**
     * GET /api/dns/blocking
     *
     * @return array{blocking: string, timer: ?int}
     */
    public function getBlocking(): array
    {
        $data = $this->requestJson('GET', '/api/dns/blocking');
        $state = strtolower(trim((string)($data['blocking'] ?? 'unknown')));
        $timer = isset($data['timer']) && is_numeric($data['timer']) ? (int)$data['timer'] : null;
        return [
            'blocking' => $state,
            'timer' => $timer,
        ];
    }

    /**
     * POST /api/dns/blocking
     *
     * @return array{blocking: string, timer: ?int}
     */
    public function setBlocking(bool $enabled, ?int $timerSeconds = null): array
    {
        $payload = ['blocking' => $enabled];
        if (!$enabled && $timerSeconds !== null && $timerSeconds > 0) {
            $payload['timer'] = $timerSeconds;
        } else {
            $payload['timer'] = null;
        }
        $data = $this->requestJson('POST', '/api/dns/blocking', $payload);
        return [
            'blocking' => strtolower(trim((string)($data['blocking'] ?? ($enabled ? 'enabled' : 'disabled')))),
            'timer' => isset($data['timer']) && is_numeric($data['timer']) ? (int)$data['timer'] : null,
        ];
    }

    /**
     * GET /api/queries
     *
     * @param array<string, scalar> $params
     * @return array<string, mixed>
     */
    public function getQueries(array $params = []): array
    {
        $query = [];
        foreach (['length', 'start', 'cursor', 'upstream', 'domain', 'client_ip', 'client_name', 'from', 'until'] as $k) {
            if (isset($params[$k]) && (string)$params[$k] !== '') {
                $query[$k] = (string)$params[$k];
            }
        }
        $path = '/api/queries' . ($query !== [] ? ('?' . http_build_query($query)) : '');
        return $this->requestJson('GET', $path);
    }

    // -------------------------------------------------------------------------
    // Blocklists & Domain Rules
    // -------------------------------------------------------------------------

    /**
     * GET /api/lists
     *
     * @return list<array<string, mixed>>
     */
    public function getLists(?string $type = null): array
    {
        $path = '/api/lists';
        if ($type !== null && in_array(strtolower($type), ['block', 'allow'], true)) {
            $path .= '?type=' . rawurlencode(strtolower($type));
        }
        $data = $this->requestJson('GET', $path);
        return array_values(array_filter(
            (array)($data['lists'] ?? []),
            static fn (mixed $item): bool => is_array($item)
        ));
    }

    /**
     * POST /api/lists?type=block|allow
     *
     * @return array<string, mixed>
     */
    public function addList(string $address, string $type = 'block', string $comment = '', bool $enabled = true): array
    {
        $normType = strtolower(trim($type)) === 'allow' ? 'allow' : 'block';
        return $this->requestJson('POST', '/api/lists?type=' . $normType, [
            'address' => trim($address),
            'comment' => trim($comment),
            'enabled' => $enabled,
        ]);
    }

    /**
     * PUT /api/lists/{address}?type=block|allow
     *
     * @param array<string, mixed> $patch
     * @return array<string, mixed>
     */
    public function updateList(string $address, string $type, array $patch): array
    {
        $normType = strtolower(trim($type)) === 'allow' ? 'allow' : 'block';
        $encoded = rawurlencode(trim($address));
        return $this->requestJson('PUT', '/api/lists/' . $encoded . '?type=' . $normType, $patch);
    }

    /**
     * DELETE /api/lists/{address}?type=block|allow
     */
    public function deleteList(string $address, string $type = 'block'): void
    {
        $normType = strtolower(trim($type)) === 'allow' ? 'allow' : 'block';
        $encoded = rawurlencode(trim($address));
        $this->requestJson('DELETE', '/api/lists/' . $encoded . '?type=' . $normType);
    }

    /**
     * POST /api/v1/blocklist/update (falls back to POST /api/action/gravity on HTTP 404 for v0.2.5 compatibility).
     *
     * @return array<string, mixed>
     */
    public function triggerBlocklistUpdate(): array
    {
        try {
            return $this->requestJson('POST', '/api/v1/blocklist/update', null, self::BLOCKLIST_UPDATE_TIMEOUT);
        } catch (RuntimeException $e) {
            if ((int)$e->getCode() === 404) {
                return $this->requestJson('POST', '/api/action/gravity', null, self::BLOCKLIST_UPDATE_TIMEOUT);
            }
            throw $e;
        }
    }

    /**
     * GET /api/domains (or filtered by rule_type/kind)
     *
     * @return list<array<string, mixed>>
     */
    public function getDomainRules(?string $ruleType = null, ?string $kind = null): array
    {
        $path = '/api/domains';
        if ($ruleType !== null && $kind !== null) {
            $path .= '/' . rawurlencode(strtolower($ruleType)) . '/' . rawurlencode(strtolower($kind));
        }
        $data = $this->requestJson('GET', $path);
        return array_values(array_filter(
            (array)($data['domains'] ?? []),
            static fn (mixed $item): bool => is_array($item)
        ));
    }

    /**
     * POST /api/domains/{rule_type}/{kind}
     *
     * @return array<string, mixed>
     */
    public function addDomainRule(
        string $ruleType,
        string $kind,
        string $domain,
        string $comment = '',
        bool $enabled = true
    ): array {
        $rt = strtolower(trim($ruleType));
        $kd = strtolower(trim($kind));
        return $this->requestJson('POST', '/api/domains/' . rawurlencode($rt) . '/' . rawurlencode($kd), [
            'domain' => trim($domain),
            'comment' => trim($comment),
            'enabled' => $enabled,
        ]);
    }

    /**
     * DELETE /api/domains/{rule_type}/{kind}/{domain}
     */
    public function deleteDomainRule(string $ruleType, string $kind, string $domain): void
    {
        $rt = strtolower(trim($ruleType));
        $kd = strtolower(trim($kind));
        $dom = rawurlencode(trim($domain));
        $this->requestJson('DELETE', '/api/domains/' . rawurlencode($rt) . '/' . rawurlencode($kd) . '/' . $dom);
    }

    // -------------------------------------------------------------------------
    // Local DNS Hosts, CNAMEs & Domain
    // -------------------------------------------------------------------------

    /**
     * GET /api/config/dns/hosts
     *
     * @return list<string>
     */
    public function getDnsHosts(): array
    {
        $data = $this->requestJson('GET', '/api/config/dns/hosts');
        $raw = $data['config']['dns']['hosts'] ?? [];
        return self::normalizeStringList($raw);
    }

    /**
     * PATCH /api/config/dns (config.dns.hosts)
     *
     * @param list<string> $hosts
     * @return list<string>
     */
    public function setDnsHosts(array $hosts): array
    {
        $data = $this->requestJson('PATCH', '/api/config/dns', [
            'config' => ['dns' => ['hosts' => array_values($hosts)]],
        ]);
        return self::normalizeStringList($data['config']['dns']['hosts'] ?? $hosts);
    }

    /**
     * GET /api/config/dns/cnameRecords
     *
     * @return list<string>
     */
    public function getCnameRecords(): array
    {
        $data = $this->requestJson('GET', '/api/config/dns/cnameRecords');
        $raw = $data['config']['dns']['cnameRecords'] ?? [];
        return self::normalizeStringList($raw);
    }

    /**
     * PATCH /api/config/dns (config.dns.cnameRecords)
     *
     * @param list<string> $cnames
     * @return list<string>
     */
    public function setCnameRecords(array $cnames): array
    {
        $data = $this->requestJson('PATCH', '/api/config/dns', [
            'config' => ['dns' => ['cnameRecords' => array_values($cnames)]],
        ]);
        return self::normalizeStringList($data['config']['dns']['cnameRecords'] ?? $cnames);
    }

    /**
     * GET /api/config/dns/domain
     */
    public function getDnsDomain(): string
    {
        $data = $this->requestJson('GET', '/api/config/dns/domain');
        $dom = $data['config']['dns']['domain']['name'] ?? 'lan';
        return is_string($dom) && trim($dom) !== '' ? trim($dom) : 'lan';
    }

    // -------------------------------------------------------------------------
    // DHCP Leases, Static Hosts & Network Devices
    // -------------------------------------------------------------------------

    /**
     * GET /api/dhcp/leases
     *
     * @return list<array<string, mixed>>
     */
    public function getDhcpLeases(): array
    {
        $data = $this->requestJson('GET', '/api/dhcp/leases');
        return array_values(array_filter(
            (array)($data['leases'] ?? []),
            static fn (mixed $item): bool => is_array($item)
        ));
    }

    /**
     * GET /api/config/dhcp/hosts
     *
     * @return list<string>
     */
    public function getDhcpHosts(): array
    {
        $data = $this->requestJson('GET', '/api/config/dhcp/hosts');
        $raw = $data['config']['dhcp']['hosts'] ?? [];
        return self::normalizeStringList($raw);
    }

    /**
     * PATCH /api/config/dhcp (config.dhcp.hosts)
     *
     * @param list<string> $hosts
     * @return list<string>
     */
    public function setDhcpHosts(array $hosts): array
    {
        $data = $this->requestJson('PATCH', '/api/config/dhcp', [
            'config' => ['dhcp' => ['hosts' => array_values($hosts)]],
        ]);
        return self::normalizeStringList($data['config']['dhcp']['hosts'] ?? $hosts);
    }

    /**
     * GET /api/network/devices
     *
     * @return list<array<string, mixed>>
     */
    public function getNetworkDevices(int $maxDevices = 200): array
    {
        $limit = max(1, min(512, $maxDevices));
        $data = $this->requestJson('GET', '/api/network/devices?max_devices=' . $limit);
        return array_values(array_filter(
            (array)($data['devices'] ?? []),
            static fn (mixed $item): bool => is_array($item)
        ));
    }

    // -------------------------------------------------------------------------
    // Authenticated JSON Request & Session Negotiation
    // -------------------------------------------------------------------------

    /**
     * @param array<string, mixed>|null $jsonBody
     * @return array<string, mixed>
     */
    private function requestJson(
        string $method,
        string $path,
        ?array $jsonBody = null,
        ?int $timeoutOverride = null,
        bool $allowRelogin = true
    ): array {
        $upperMethod = strtoupper($method);
        $this->ensureAuthenticated();

        $headers = $this->buildAuthHeaders($upperMethod);
        $bodyStr = null;
        if ($jsonBody !== null) {
            $headers['Content-Type'] = 'application/json';
            $bodyStr = Json::encode($jsonBody);
        }

        $res = $this->rawRequest($upperMethod, $path, $headers, $bodyStr, $timeoutOverride ?? $this->timeout);
        if ($res['error'] !== '') {
            throw new RuntimeException('Connection failed: ' . $this->redactSecret($res['error']), 502);
        }

        // Retry once after session expiration by refreshing the `/api/auth` session.
        if ($res['status'] === 401 && $allowRelogin && $this->credential !== '' && $this->authMode === 'session') {
            $this->authMode = 'unknown';
            $this->sessionSid = '';
            $this->sessionCsrf = '';
            return $this->requestJson($upperMethod, $path, $jsonBody, $timeoutOverride, false);
        }

        if ($res['status'] === 204) {
            return [];
        }

        if ($res['status'] < 200 || $res['status'] >= 300) {
            $code = ($res['status'] === 401 || $res['status'] === 403) ? 401 : ($res['status'] >= 400 && $res['status'] < 500 ? $res['status'] : 502);
            throw new RuntimeException($this->extractErrorMessage($res['status'], $res['body']), $code);
        }

        if (trim($res['body']) === '') {
            return [];
        }

        $decoded = Json::tryDecode($res['body'], null, true);
        if (!is_array($decoded)) {
            throw new RuntimeException('Bunyip DNS node returned non-JSON response.', 502);
        }
        return $decoded;
    }

    /**
     * Negotiate session credentials (`POST /api/auth`) once per client lifecycle when a secret is set.
     */
    private function ensureAuthenticated(): void
    {
        if ($this->authMode !== 'unknown') {
            return;
        }
        if ($this->credential === '') {
            $this->authMode = 'none';
            return;
        }

        $body = Json::encode(['password' => $this->credential]);
        $res = $this->rawRequest(
            'POST',
            '/api/auth',
            ['Content-Type' => 'application/json'],
            $body,
            $this->timeout
        );

        if ($res['error'] !== '') {
            throw new RuntimeException('Authentication request failed: ' . $this->redactSecret($res['error']), 502);
        }

        if ($res['status'] >= 200 && $res['status'] < 300) {
            $decoded = Json::decodeArray($res['body']);
            $session = is_array($decoded['session'] ?? null) ? $decoded['session'] : [];
            $sid = is_string($session['sid'] ?? null) ? trim($session['sid']) : '';
            $csrf = is_string($session['csrf'] ?? null) ? trim($session['csrf']) : '';
            if ($sid !== '') {
                $this->authMode = 'session';
                $this->sessionSid = $sid;
                $this->sessionCsrf = $csrf;
                return;
            }
            if (!empty($session['valid'])) {
                // Daemon is running in passwordless mode.
                $this->authMode = 'none';
                return;
            }
        }

        // If password login was rejected, fall back to treating the configured secret as a pre-minted Bearer SID.
        if ($res['status'] === 401 || $res['status'] === 403) {
            $this->authMode = 'bearer';
            return;
        }

        throw new RuntimeException($this->extractErrorMessage($res['status'], $res['body']), 502);
    }

    /**
     * Send both native (`Authorization: Bearer`, `X-Bunyip-SID`/`X-Bunyip-CSRF`) and v0.2.5
     * compatibility headers (`X-FTL-SID`/`X-FTL-CSRF`) so both v0.2.5 and v0.2.6+ daemons authenticate.
     *
     * @return array<string, string>
     */
    private function buildAuthHeaders(string $method): array
    {
        $headers = ['Accept' => 'application/json'];
        if ($this->authMode === 'session' && $this->sessionSid !== '') {
            $headers['Authorization'] = 'Bearer ' . $this->sessionSid;
            $headers['X-Bunyip-SID'] = $this->sessionSid;
            $headers['X-FTL-SID'] = $this->sessionSid;
            if (!in_array($method, ['GET', 'HEAD', 'OPTIONS'], true) && $this->sessionCsrf !== '') {
                $headers['X-Bunyip-CSRF'] = $this->sessionCsrf;
                $headers['X-FTL-CSRF'] = $this->sessionCsrf;
            }
        } elseif ($this->authMode === 'bearer' && $this->credential !== '') {
            $headers['Authorization'] = 'Bearer ' . $this->credential;
            $headers['X-Bunyip-SID'] = $this->credential;
            $headers['X-FTL-SID'] = $this->credential;
        }
        return $headers;
    }

    /**
     * Execute an HTTP request using either the injected test transport or ext-curl.
     *
     * @param array<string, string> $headers
     * @return array{status: int, body: string, error: string, latency_ms: int}
     */
    private function rawRequest(
        string $method,
        string $path,
        array $headers,
        ?string $body,
        int $timeout
    ): array {
        $url = $this->baseUrl . '/' . ltrim($path, '/');

        if ($this->transport !== null) {
            return ($this->transport)($method, $url, $headers, $body, $timeout, $this->connectTimeout, $this->verifyTls);
        }

        if (!function_exists('curl_init')) {
            throw new RuntimeException('PHP curl extension is required to reach Bunyip DNS.', 500);
        }

        $ch = curl_init($url);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize HTTP client.', 500);
        }

        $headerLines = [];
        foreach ($headers as $k => $v) {
            $headerLines[] = $k . ': ' . $v;
        }

        $opts = [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CONNECTTIMEOUT => $this->connectTimeout,
            CURLOPT_TIMEOUT => $timeout,
            CURLOPT_HTTPHEADER => $headerLines,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_SSL_VERIFYPEER => $this->verifyTls,
            CURLOPT_SSL_VERIFYHOST => $this->verifyTls ? 2 : 0,
        ];
        if ($body !== null) {
            $opts[CURLOPT_POSTFIELDS] = $body;
        }
        curl_setopt_array($ch, $opts);

        $started = microtime(true);
        $rawBody = curl_exec($ch);
        $latencyMs = (int)round((microtime(true) - $started) * 1000);
        $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);

        return [
            'status' => $status,
            'body' => is_string($rawBody) ? $rawBody : '',
            'error' => $err,
            'latency_ms' => max(0, $latencyMs),
        ];
    }

    private function extractErrorMessage(int $status, string $body): string
    {
        $decoded = Json::tryDecode($body, null, true);
        if (is_array($decoded)) {
            $errMsg = $decoded['error']['message'] ?? $decoded['session']['message'] ?? null;
            if (is_string($errMsg) && trim($errMsg) !== '') {
                return sprintf('Bunyip DNS API error (HTTP %d): %s', $status, $this->redactSecret(trim($errMsg)));
            }
        }
        if ($status === 401) {
            return 'Bunyip DNS authentication failed (HTTP 401). Check node API password or token.';
        }
        return sprintf('Bunyip DNS API returned HTTP %d.', $status);
    }

    private function redactSecret(string $text): string
    {
        $clean = $text;
        foreach ([$this->credential, $this->sessionSid, $this->sessionCsrf] as $secret) {
            if ($secret !== '' && strlen($secret) >= 4) {
                $clean = str_replace($secret, '[redacted]', $clean);
            }
        }
        return $clean;
    }

    /**
     * Extract a clean version string from either v1 (`/api/v1/version`) or `/api/info/version` payloads.
     *
     * @param array<string, mixed> $payload
     */
    public static function extractVersionString(array $payload): ?string
    {
        if (isset($payload['version']) && is_string($payload['version']) && trim($payload['version']) !== '') {
            return trim($payload['version']);
        }
        if (isset($payload['bunyip']['version']) && is_string($payload['bunyip']['version']) && trim($payload['bunyip']['version']) !== '') {
            return trim($payload['bunyip']['version']);
        }
        $coreVer = $payload['version']['core']['local']['version'] ?? null;
        if (is_string($coreVer) && trim($coreVer) !== '') {
            return trim(preg_replace('/^bunyip-dns-/', '', trim($coreVer)) ?? trim($coreVer));
        }
        $ftlVer = $payload['version']['ftl']['local']['version'] ?? null;
        if (is_string($ftlVer) && trim($ftlVer) !== '') {
            return ltrim(trim($ftlVer), 'v');
        }
        return null;
    }

    /**
     * @return list<string>
     */
    private static function normalizeStringList(mixed $raw): array
    {
        if (!is_array($raw)) {
            return [];
        }
        $out = [];
        foreach ($raw as $item) {
            if (is_string($item) && trim($item) !== '') {
                $out[] = trim($item);
            }
        }
        return $out;
    }
}
