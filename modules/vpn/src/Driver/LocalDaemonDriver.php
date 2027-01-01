<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn\Driver;

use InvalidArgumentException;
use RuntimeException;

/**
 * HTTP/1.1 JSON client for a local `walkabout-vpn` control daemon over Unix socket or Windows Named Pipe.
 */
final class LocalDaemonDriver implements VpnDriverInterface
{
    private const int MAX_RESPONSE_BYTES = 4194304; // 4 MiB
    private const string USER_AGENT = 'walkabout-vpn-client/0.2';

    private string $transportTarget;
    private bool $isNamedPipe;
    private float $timeoutSeconds;

    /**
     * @param string $transportTarget Unix socket path (`unix:///run/walkabout-vpn/control.sock` or `/run/...`)
     *                                or Windows Named Pipe (`\\.\pipe\walkabout-vpn`).
     * @param float $timeoutSeconds Read/write/connect timeout in seconds.
     */
    public function __construct(
        string $transportTarget = 'unix:///run/walkabout-vpn/control.sock',
        float $timeoutSeconds = 5.0
    ) {
        $target = trim($transportTarget);
        if ($target === '' || preg_match('/[\r\n\0]/', $target) === 1) {
            throw new InvalidArgumentException('Invalid local daemon transport target.');
        }

        if (str_starts_with($target, '\\\\.\\pipe\\')) {
            $this->isNamedPipe = true;
            $this->transportTarget = $target;
        } elseif (str_starts_with($target, 'unix://')) {
            $path = substr($target, 7);
            if ($path === '' || !str_starts_with($path, '/')) {
                throw new InvalidArgumentException("Invalid Unix socket URI '{$transportTarget}'.");
            }
            $this->isNamedPipe = false;
            $this->transportTarget = $path;
        } elseif (str_starts_with($target, '/')) {
            $this->isNamedPipe = false;
            $this->transportTarget = $target;
        } else {
            throw new InvalidArgumentException(
                "LocalDaemonDriver requires a Unix socket path or Windows Named Pipe; got '{$transportTarget}'."
            );
        }

        $this->timeoutSeconds = max(0.5, min(60.0, $timeoutSeconds));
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
        $body = self::normalizeUpsertPayload($payload);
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
            $normalized[] = self::normalizeUpsertPayload($peer);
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
        $body = self::normalizeUpsertUpstreamPayload($payload);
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
     * Normalizes an upstream tunnel payload to match `walkabout-vpn`'s `POST /v1/upstreams` JSON schema.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public static function normalizeUpsertUpstreamPayload(array $payload): array
    {
        $out = [
            'slug' => (string)($payload['slug'] ?? ''),
            'private_key' => (string)($payload['private_key'] ?? ''),
            'address_cidr' => (string)($payload['address_cidr'] ?? ''),
            'peer_public_key' => (string)($payload['peer_public_key'] ?? ''),
            'endpoint' => (string)($payload['endpoint'] ?? ''),
        ];

        if (isset($payload['interface']) && is_string($payload['interface']) && trim($payload['interface']) !== '') {
            $out['interface'] = trim($payload['interface']);
        }
        if (isset($payload['table_id']) && $payload['table_id'] !== null && (int)$payload['table_id'] > 0) {
            $out['table_id'] = (int)$payload['table_id'];
        }
        if (isset($payload['preshared_key']) && is_string($payload['preshared_key']) && trim($payload['preshared_key']) !== '') {
            $out['preshared_key'] = trim($payload['preshared_key']);
        }
        if (isset($payload['dns_servers']) && is_array($payload['dns_servers'])) {
            $out['dns_servers'] = array_values(array_map('strval', $payload['dns_servers']));
        }
        if (isset($payload['mtu']) && $payload['mtu'] !== null && (int)$payload['mtu'] > 0) {
            $out['mtu'] = (int)$payload['mtu'];
        }
        if (isset($payload['persistent_keepalive']) && $payload['persistent_keepalive'] !== null) {
            $out['persistent_keepalive'] = (int)$payload['persistent_keepalive'];
        }
        if (array_key_exists('kill_switch', $payload)) {
            $out['kill_switch'] = (bool)$payload['kill_switch'];
        }
        if (array_key_exists('enabled', $payload)) {
            $out['enabled'] = (bool)$payload['enabled'];
        }

        return $out;
    }

    /**
     * Normalizes an upsert payload to match `walkabout-vpn`'s `UpsertPeerRequest` JSON schema.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public static function normalizeUpsertPayload(array $payload): array
    {
        $out = [
            'public_key' => (string)($payload['public_key'] ?? ''),
            'allowed_ips' => array_values(array_map('strval', (array)($payload['allowed_ips'] ?? []))),
        ];

        if (isset($payload['preshared_key']) && is_string($payload['preshared_key']) && $payload['preshared_key'] !== '') {
            $out['preshared_key'] = $payload['preshared_key'];
        }
        if (isset($payload['persistent_keepalive']) && $payload['persistent_keepalive'] !== null) {
            $out['persistent_keepalive'] = (int)$payload['persistent_keepalive'];
        }
        if (isset($payload['comment']) && is_string($payload['comment']) && trim($payload['comment']) !== '') {
            $out['comment'] = trim($payload['comment']);
        }

        return $out;
    }

    /**
     * @param ?array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $payload = null): array
    {
        $stream = $this->openStream();
        $deadline = microtime(true) + $this->timeoutSeconds;

        try {
            $sec = (int)floor($this->timeoutSeconds);
            $usec = (int)round(($this->timeoutSeconds - $sec) * 1_000_000);
            stream_set_timeout($stream, $sec, $usec);

            $rawRequest = self::buildHttp1Request($method, $path, 'localhost', $payload);
            self::writeAll($stream, $rawRequest, $deadline);

            [$statusCode, $body] = self::readHttp1Response($stream, $deadline, self::MAX_RESPONSE_BYTES);
            return self::decodeDaemonJson($statusCode, $body);
        } finally {
            fclose($stream);
        }
    }

    /**
     * @return resource
     */
    private function openStream()
    {
        if ($this->isNamedPipe) {
            $fh = @fopen($this->transportTarget, 'r+b');
            if (!is_resource($fh)) {
                throw new RuntimeException(
                    "Unable to open local VPN daemon named pipe '{$this->transportTarget}'."
                );
            }
            return $fh;
        }

        $errno = 0;
        $errstr = '';
        $stream = @stream_socket_client(
            'unix://' . $this->transportTarget,
            $errno,
            $errstr,
            $this->timeoutSeconds
        );
        if (!is_resource($stream)) {
            $detail = $errstr !== '' ? $errstr : 'connection failed';
            throw new RuntimeException(
                "Unable to connect to local VPN daemon socket '{$this->transportTarget}': {$detail} (errno {$errno})."
            );
        }

        return $stream;
    }

    /**
     * Builds a clean HTTP/1.1 request message with `Connection: close`.
     *
     * @param ?array<string, mixed> $payload
     * @param list<string> $extraHeaders
     */
    public static function buildHttp1Request(
        string $method,
        string $path,
        string $hostHeader,
        ?array $payload = null,
        array $extraHeaders = []
    ): string {
        $body = '';
        if ($payload !== null) {
            $encoded = \json_encode(
                $payload === [] ? (object)[] : $payload,
                JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR
            );
            $body = $encoded;
        }

        $headers = [
            "{$method} {$path} HTTP/1.1",
            "Host: {$hostHeader}",
            'User-Agent: ' . self::USER_AGENT,
            'Accept: application/json',
            'Connection: close',
        ];

        foreach ($extraHeaders as $header) {
            $headers[] = $header;
        }

        if ($payload !== null) {
            $headers[] = 'Content-Type: application/json';
            $headers[] = 'Content-Length: ' . strlen($body);
        }

        return implode("\r\n", $headers) . "\r\n\r\n" . $body;
    }

    /**
     * Writes an entire buffer to a stream before `$deadline`.
     *
     * @param resource $stream
     */
    public static function writeAll($stream, string $data, float $deadline): void
    {
        $total = strlen($data);
        $written = 0;

        while ($written < $total) {
            if (microtime(true) > $deadline) {
                throw new RuntimeException('Timed out writing request to VPN daemon.');
            }
            $n = @fwrite($stream, substr($data, $written));
            if ($n === false || $n === 0) {
                $meta = stream_get_meta_data($stream);
                if (!empty($meta['timed_out'])) {
                    throw new RuntimeException('Timed out writing request to VPN daemon.');
                }
                throw new RuntimeException('Failed writing request to VPN daemon.');
            }
            $written += $n;
        }
        @fflush($stream);
    }

    /**
     * Reads and parses an HTTP/1.1 response (supports Content-Length, chunked TE, and EOF framing).
     *
     * @param resource $stream
     * @return array{0: int, 1: string} [statusCode, decodedBody]
     */
    public static function readHttp1Response($stream, float $deadline, int $maxBytes): array
    {
        // 1. Read response headers up to CRLFCRLF
        $buffer = '';
        $headerEnd = false;

        while ($headerEnd === false) {
            if (microtime(true) > $deadline) {
                throw new RuntimeException('Timed out reading response headers from VPN daemon.');
            }
            $chunk = @fread($stream, 8192);
            if ($chunk === false) {
                throw new RuntimeException('Error reading response from VPN daemon.');
            }
            if ($chunk === '') {
                $meta = stream_get_meta_data($stream);
                if (!empty($meta['timed_out'])) {
                    throw new RuntimeException('Timed out reading response headers from VPN daemon.');
                }
                if (feof($stream)) {
                    break;
                }
                continue;
            }
            $buffer .= $chunk;
            if (strlen($buffer) > $maxBytes) {
                throw new RuntimeException('VPN daemon response exceeded maximum size limit.');
            }
            $headerEnd = strpos($buffer, "\r\n\r\n");
        }

        if ($headerEnd === false) {
            throw new RuntimeException('Malformed HTTP response from VPN daemon (missing header terminator).');
        }

        $headerBlock = substr($buffer, 0, $headerEnd);
        $bodyBuf = substr($buffer, $headerEnd + 4);

        // 2. Parse status line and lowercased headers
        $lines = explode("\r\n", $headerBlock);
        $statusLine = array_shift($lines) ?? '';
        if (preg_match('/^HTTP\/1\.[01]\s+(\d{3})\b/', $statusLine, $m) !== 1) {
            throw new RuntimeException("Malformed HTTP status line from VPN daemon: '{$statusLine}'.");
        }
        $statusCode = (int)$m[1];

        $headers = [];
        foreach ($lines as $line) {
            $colon = strpos($line, ':');
            if ($colon === false) {
                continue;
            }
            $name = strtolower(trim(substr($line, 0, $colon)));
            $val = trim(substr($line, $colon + 1));
            $headers[$name] = isset($headers[$name]) ? ($headers[$name] . ', ' . $val) : $val;
        }

        // 3. Read body according to framing mode
        $transferEncoding = strtolower($headers['transfer-encoding'] ?? '');
        if (str_contains($transferEncoding, 'chunked')) {
            $body = self::readChunkedBody($stream, $bodyBuf, $deadline, $maxBytes);
        } elseif (isset($headers['content-length']) && ctype_digit($headers['content-length'])) {
            $expectedLen = (int)$headers['content-length'];
            if ($expectedLen > $maxBytes) {
                throw new RuntimeException('VPN daemon Content-Length exceeds maximum size limit.');
            }
            while (strlen($bodyBuf) < $expectedLen) {
                if (microtime(true) > $deadline) {
                    throw new RuntimeException('Timed out reading response body from VPN daemon.');
                }
                $need = min(8192, $expectedLen - strlen($bodyBuf));
                $chunk = @fread($stream, $need);
                if ($chunk === false || ($chunk === '' && feof($stream))) {
                    break;
                }
                if ($chunk === '') {
                    $meta = stream_get_meta_data($stream);
                    if (!empty($meta['timed_out'])) {
                        throw new RuntimeException('Timed out reading response body from VPN daemon.');
                    }
                    continue;
                }
                $bodyBuf .= $chunk;
            }
            $body = substr($bodyBuf, 0, $expectedLen);
        } else {
            while (!feof($stream)) {
                if (microtime(true) > $deadline) {
                    throw new RuntimeException('Timed out reading response body from VPN daemon.');
                }
                $chunk = @fread($stream, 8192);
                if ($chunk === false) {
                    break;
                }
                if ($chunk === '') {
                    $meta = stream_get_meta_data($stream);
                    if (!empty($meta['timed_out'])) {
                        throw new RuntimeException('Timed out reading response body from VPN daemon.');
                    }
                    continue;
                }
                $bodyBuf .= $chunk;
                if (strlen($bodyBuf) > $maxBytes) {
                    throw new RuntimeException('VPN daemon response body exceeded maximum size limit.');
                }
            }
            $body = $bodyBuf;
        }

        return [$statusCode, $body];
    }

    /**
     * @param resource $stream
     */
    private static function readChunkedBody($stream, string $initialBuf, float $deadline, int $maxBytes): string
    {
        $raw = $initialBuf;
        $out = '';

        while (true) {
            // Ensure chunk-size line ending in CRLF is buffered
            while (($crlf = strpos($raw, "\r\n")) === false) {
                if (microtime(true) > $deadline) {
                    throw new RuntimeException('Timed out reading chunked response from VPN daemon.');
                }
                $piece = @fread($stream, 8192);
                if ($piece === false || ($piece === '' && feof($stream))) {
                    throw new RuntimeException('Unexpected EOF while reading chunked response from VPN daemon.');
                }
                $raw .= $piece;
                if (strlen($raw) + strlen($out) > $maxBytes) {
                    throw new RuntimeException('Chunked response exceeded maximum size limit.');
                }
            }

            $sizeLine = substr($raw, 0, $crlf);
            $raw = substr($raw, $crlf + 2);
            // Strip optional chunk extensions (`;...`)
            $semi = strpos($sizeLine, ';');
            if ($semi !== false) {
                $sizeLine = substr($sizeLine, 0, $semi);
            }
            $sizeHex = trim($sizeLine);
            if ($sizeHex === '' || !ctype_xdigit($sizeHex)) {
                throw new RuntimeException('Malformed chunk size in VPN daemon response.');
            }
            $chunkLen = (int)hexdec($sizeHex);
            if ($chunkLen === 0) {
                break;
            }
            if (strlen($out) + $chunkLen > $maxBytes) {
                throw new RuntimeException('Chunked response exceeded maximum size limit.');
            }

            $needBytes = $chunkLen + 2; // chunk data + trailing CRLF
            while (strlen($raw) < $needBytes) {
                if (microtime(true) > $deadline) {
                    throw new RuntimeException('Timed out reading chunk data from VPN daemon.');
                }
                $piece = @fread($stream, min(8192, $needBytes - strlen($raw)));
                if ($piece === false || ($piece === '' && feof($stream))) {
                    throw new RuntimeException('Unexpected EOF inside chunk data from VPN daemon.');
                }
                $raw .= $piece;
            }

            $out .= substr($raw, 0, $chunkLen);
            $raw = substr($raw, $needBytes);
        }

        return $out;
    }

    /**
     * Decodes a `walkabout-vpn` JSON response and raises on HTTP or API errors.
     *
     * @return array<string, mixed>
     */
    public static function decodeDaemonJson(int $statusCode, string $body): array
    {
        try {
            $decoded = \json_decode($body, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new RuntimeException(
                "Invalid JSON response from VPN daemon (HTTP {$statusCode}): " . $e->getMessage(),
                $statusCode
            );
        }

        if (!is_array($decoded)) {
            throw new RuntimeException("Unexpected non-object JSON response from VPN daemon (HTTP {$statusCode}).", $statusCode);
        }

        if ($statusCode >= 400 || (($decoded['ok'] ?? false) !== true)) {
            $errCode = is_string($decoded['error'] ?? null) ? $decoded['error'] : 'daemon_error';
            $errMsg = is_string($decoded['message'] ?? null) ? $decoded['message'] : "HTTP {$statusCode}";
            throw new RuntimeException("VPN daemon error [{$errCode}]: {$errMsg}", $statusCode);
        }

        return $decoded;
    }
}
