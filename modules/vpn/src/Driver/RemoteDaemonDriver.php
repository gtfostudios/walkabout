<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn\Driver;

use InvalidArgumentException;
use RuntimeException;

/**
 * Remote HTTPS client for a `walkabout-vpn` gateway daemon (`/v1/*` JSON API).
 *
 * Enforces `https://` strictly (SSRF guard), sends `Authorization: Bearer <token>`,
 * disables redirects, enforces bounded connect/request timeouts, and supports optional
 * leaf certificate SHA-256 fingerprint pinning verified BEFORE transmitting credentials.
 */
final class RemoteDaemonDriver implements VpnDriverInterface
{
    private const int MAX_RESPONSE_BYTES = 4194304; // 4 MiB
    private const string USER_AGENT = 'walkabout-vpn-client/0.2';

    private string $baseUrl;
    private string $host;
    private string $hostHeader;
    private int $port;
    private string $basePath;
    private string $bearerToken;
    private string $certFingerprint;
    private float $timeoutSeconds;
    private float $connectTimeoutSeconds;

    /**
     * @param string $baseUrl HTTPS base URL (e.g. `https://gateway.example.net:9443`).
     * @param string $bearerToken Daemon remote bearer token.
     * @param string $certFingerprint Optional 64-char hex SHA-256 leaf cert pin (colons/`sha256:` prefix tolerated).
     * @param float $timeoutSeconds Total request timeout in seconds.
     * @param float $connectTimeoutSeconds TCP/TLS connect timeout in seconds.
     */
    public function __construct(
        string $baseUrl,
        string $bearerToken,
        string $certFingerprint = '',
        float $timeoutSeconds = 8.0,
        float $connectTimeoutSeconds = 4.0
    ) {
        $parsed = self::parseStrictHttpsUrl($baseUrl);
        $this->baseUrl = $parsed['base_url'];
        $this->host = $parsed['host'];
        $this->hostHeader = $parsed['host_header'];
        $this->port = $parsed['port'];
        $this->basePath = $parsed['base_path'];

        $token = trim($bearerToken);
        if ($token === '' || preg_match('/[\r\n\0]/', $token) === 1) {
            throw new InvalidArgumentException('RemoteDaemonDriver requires a valid Bearer token.');
        }
        $this->bearerToken = $token;

        $this->certFingerprint = self::normalizeFingerprint($certFingerprint);
        $this->timeoutSeconds = max(1.0, min(60.0, $timeoutSeconds));
        $this->connectTimeoutSeconds = max(0.5, min($this->timeoutSeconds, $connectTimeoutSeconds));
    }

    public function health(): array
    {
        return $this->request('GET', '/v1/health');
    }

    public function status(): array
    {
        return $this->request('GET', '/v1/status');
    }

    public function listPeers(): array
    {
        return $this->request('GET', '/v1/peers');
    }

    public function adopt(): array
    {
        return $this->request('POST', '/v1/adopt', []);
    }

    public function upsertPeer(array $payload): array
    {
        $body = LocalDaemonDriver::normalizeUpsertPayload($payload);
        return $this->request('POST', '/v1/peers', $body);
    }

    public function removePeer(string $publicKey): array
    {
        return $this->request('POST', '/v1/peers/remove', ['public_key' => $publicKey]);
    }

    public function pausePeer(string $publicKey): array
    {
        return $this->request('POST', '/v1/peers/pause', ['public_key' => $publicKey]);
    }

    public function resumePeer(string $publicKey): array
    {
        return $this->request('POST', '/v1/peers/resume', ['public_key' => $publicKey]);
    }

    public function syncPeers(array $peers, bool $prune = false): array
    {
        $normalized = [];
        foreach ($peers as $peer) {
            $normalized[] = LocalDaemonDriver::normalizeUpsertPayload($peer);
        }

        return $this->request('POST', '/v1/peers/sync', [
            'peers' => $normalized,
            'prune' => $prune,
        ]);
    }

    public function listUpstreams(): array
    {
        return $this->request('GET', '/v1/upstreams');
    }

    public function upsertUpstream(array $payload): array
    {
        $body = LocalDaemonDriver::normalizeUpsertUpstreamPayload($payload);
        return $this->request('POST', '/v1/upstreams', $body);
    }

    public function removeUpstream(string $slug): array
    {
        return $this->request('POST', '/v1/upstreams/remove', ['slug' => $slug]);
    }

    public function syncRoutingRules(array $rules): array
    {
        return $this->request('POST', '/v1/routing/sync', [
            'rules' => array_values($rules),
        ]);
    }

    /**
     * Validates an `https://` daemon URL strictly to block SSRF schemes, userinfo, and parser differentials.
     *
     * @return array{base_url: string, host: string, host_header: string, port: int, base_path: string}
     */
    public static function parseStrictHttpsUrl(string $rawUrl): array
    {
        $url = trim($rawUrl);
        if ($url === '' || preg_match('/[\s\r\n\0\\\\@#?]/', $url) === 1) {
            throw new InvalidArgumentException("Invalid remote daemon URL '{$rawUrl}'.");
        }

        // Enforce strict https:// scheme only (rejects http://, file://, gopher://, ftp://, php://, etc.)
        if (preg_match(
            '/^https:\/\/(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?(\/[A-Za-z0-9._~\/-]*)?$/i',
            $url,
            $m
        ) !== 1) {
            throw new InvalidArgumentException(
                "Remote daemon URL must be a valid https:// endpoint without credentials or query strings."
            );
        }

        $rawHost = $m[1];
        $port = isset($m[2]) && $m[2] !== '' ? (int)$m[2] : 443;
        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException("Remote daemon port {$port} is out of range (1..65535).");
        }

        $basePath = isset($m[3]) ? rtrim($m[3], '/') : '';
        if (str_contains($basePath, '..')) {
            throw new InvalidArgumentException('Remote daemon URL path must not contain traversal segments.');
        }

        // Strip brackets for SNI / peer_name, keep brackets for TCP socket & Host header
        $cleanHost = (str_starts_with($rawHost, '[') && str_ends_with($rawHost, ']'))
            ? substr($rawHost, 1, -1)
            : $rawHost;

        if (str_starts_with($rawHost, '[')) {
            if (@inet_pton($cleanHost) === false) {
                throw new InvalidArgumentException("Invalid IPv6 host literal '{$rawHost}'.");
            }
        } elseif ($cleanHost === '' || str_starts_with($cleanHost, '.') || str_ends_with($cleanHost, '.') || str_contains($cleanHost, '..')) {
            throw new InvalidArgumentException("Invalid remote daemon hostname '{$cleanHost}'.");
        }

        $hostHeader = $port === 443 ? $rawHost : ($rawHost . ':' . $port);
        $canonicalBase = 'https://' . $hostHeader . $basePath;

        return [
            'base_url' => $canonicalBase,
            'host' => $cleanHost,
            'host_header' => $hostHeader,
            'port' => $port,
            'base_path' => $basePath,
        ];
    }

    /**
     * Normalizes an optional SHA-256 certificate fingerprint (accepts hex with colons or `sha256:` prefix).
     */
    public static function normalizeFingerprint(string $fingerprint): string
    {
        $clean = trim($fingerprint);
        if ($clean === '') {
            return '';
        }

        if (stripos($clean, 'sha256:') === 0) {
            $clean = substr($clean, 7);
        }
        $clean = strtolower(str_replace([':', ' ', '-'], '', $clean));
        if (strlen($clean) !== 64 || !ctype_xdigit($clean)) {
            throw new InvalidArgumentException(
                'Certificate fingerprint must be a 64-character hex SHA-256 digest.'
            );
        }

        return $clean;
    }

    /**
     * @param ?array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $payload = null): array
    {
        // When leaf certificate pinning is configured, use direct TLS stream so the SHA-256 pin is
        // verified immediately after the TLS handshake and BEFORE sending the Authorization header.
        if ($this->certFingerprint !== '') {
            return $this->requestViaTlsStream($method, $path, $payload, true);
        }

        if (extension_loaded('curl')) {
            return $this->requestViaCurl($method, $path, $payload);
        }

        return $this->requestViaTlsStream($method, $path, $payload, false);
    }

    /**
     * @param ?array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function requestViaCurl(string $method, string $path, ?array $payload): array
    {
        $url = $this->baseUrl . $path;
        $ch = curl_init($url);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize cURL handle for remote VPN daemon.');
        }

        $headers = [
            'Accept: application/json',
            'Authorization: Bearer ' . $this->bearerToken,
            'User-Agent: ' . self::USER_AGENT,
        ];

        $opts = [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_MAXREDIRS => 0,
            CURLOPT_SSL_VERIFYPEER => true,
            CURLOPT_SSL_VERIFYHOST => 2,
            CURLOPT_CONNECTTIMEOUT_MS => (int)round($this->connectTimeoutSeconds * 1000),
            CURLOPT_TIMEOUT_MS => (int)round($this->timeoutSeconds * 1000),
            CURLOPT_HTTP_VERSION => CURL_HTTP_VERSION_1_1,
        ];

        if ($payload !== null) {
            $bodyJson = \json_encode(
                $payload === [] ? (object)[] : $payload,
                JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR
            );
            $headers[] = 'Content-Type: application/json';
            $opts[CURLOPT_POSTFIELDS] = $bodyJson;
        }

        $opts[CURLOPT_HTTPHEADER] = $headers;
        curl_setopt_array($ch, $opts);

        $responseBody = curl_exec($ch);
        $curlErrno = curl_errno($ch);
        $curlError = curl_error($ch);
        $statusCode = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        unset($ch);

        if ($responseBody === false || $curlErrno !== 0) {
            throw new RuntimeException(
                "Remote VPN daemon request to {$this->hostHeader} failed: {$curlError} (cURL {$curlErrno})."
            );
        }

        if (strlen((string)$responseBody) > self::MAX_RESPONSE_BYTES) {
            throw new RuntimeException('Remote VPN daemon response exceeded maximum size limit.');
        }

        return LocalDaemonDriver::decodeDaemonJson($statusCode, (string)$responseBody);
    }

    /**
     * Direct TLS stream transport used for pre-auth leaf cert pinning (and as non-cURL fallback).
     *
     * @param ?array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function requestViaTlsStream(string $method, string $path, ?array $payload, bool $pinned): array
    {
        $sslOptions = [
            'SNI_enabled' => true,
            'peer_name' => $this->host,
            'capture_peer_cert' => $pinned,
            'crypto_method' => STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_3_CLIENT,
        ];

        if ($pinned) {
            // Self-signed LAN gateways rely on exact SHA-256 leaf pinning checked right after handshake.
            $sslOptions['verify_peer'] = false;
            $sslOptions['verify_peer_name'] = false;
            $sslOptions['allow_self_signed'] = true;
        } else {
            $sslOptions['verify_peer'] = true;
            $sslOptions['verify_peer_name'] = true;
            $sslOptions['allow_self_signed'] = false;
        }

        $context = stream_context_create(['ssl' => $sslOptions]);
        $targetHost = str_contains($this->host, ':') ? "[{$this->host}]" : $this->host;
        $endpoint = "tls://{$targetHost}:{$this->port}";

        $errno = 0;
        $errstr = '';
        $stream = @stream_socket_client(
            $endpoint,
            $errno,
            $errstr,
            $this->connectTimeoutSeconds,
            STREAM_CLIENT_CONNECT,
            $context
        );
        if (!is_resource($stream)) {
            $detail = $errstr !== '' ? $errstr : 'TLS connection failed';
            throw new RuntimeException(
                "Unable to connect to remote VPN daemon {$this->hostHeader}: {$detail} (errno {$errno})."
            );
        }

        $deadline = microtime(true) + $this->timeoutSeconds;

        try {
            // 1. Verify pinned leaf certificate SHA-256 BEFORE transmitting Bearer token
            if ($pinned) {
                $params = stream_context_get_params($stream);
                $peerCert = $params['options']['ssl']['peer_certificate'] ?? null;
                if ($peerCert === null) {
                    throw new RuntimeException('Remote VPN daemon did not present a TLS certificate.');
                }
                $actualFp = openssl_x509_fingerprint($peerCert, 'sha256');
                if (!is_string($actualFp) || !hash_equals($this->certFingerprint, strtolower($actualFp))) {
                    throw new RuntimeException(
                        "Remote VPN daemon TLS certificate fingerprint mismatch for {$this->hostHeader}."
                    );
                }
            }

            // 2. Transmit HTTP/1.1 request and parse response
            $sec = (int)floor($this->timeoutSeconds);
            $usec = (int)round(($this->timeoutSeconds - $sec) * 1_000_000);
            stream_set_timeout($stream, $sec, $usec);

            $fullPath = $this->basePath . $path;
            $rawRequest = LocalDaemonDriver::buildHttp1Request(
                $method,
                $fullPath,
                $this->hostHeader,
                $payload,
                ['Authorization: Bearer ' . $this->bearerToken]
            );
            LocalDaemonDriver::writeAll($stream, $rawRequest, $deadline);

            [$statusCode, $body] = LocalDaemonDriver::readHttp1Response($stream, $deadline, self::MAX_RESPONSE_BYTES);
            return LocalDaemonDriver::decodeDaemonJson($statusCode, $body);
        } finally {
            fclose($stream);
        }
    }
}
