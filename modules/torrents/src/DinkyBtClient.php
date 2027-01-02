<?php

declare(strict_types=1);

namespace WalkaboutExt\Torrents;

use Closure;
use RuntimeException;

/**
 * HTTP-over-Unix-domain-socket (or loopback HTTP) client for the local `dinkybt` daemon.
 *
 * Security boundary: defaults to `/run/dinkybt/control.sock` so the daemon remains inside
 * an isolated WireGuard `netns` with zero LAN/VPN TCP exposure.
 */
final class DinkyBtClient
{
    public const DEFAULT_SOCKET_PATH = '/run/dinkybt/control.sock';

    private string $socketPath;
    private string $baseUrl;
    private int $timeoutSeconds;

    /** @var (Closure(string, string, ?array<string, mixed>): array{status: int, body: array<string, mixed>})|null */
    private ?Closure $transport;

    /**
     * @param (Closure(string, string, ?array<string, mixed>): array{status: int, body: array<string, mixed>})|null $transport
     */
    public function __construct(
        string $socketPath = self::DEFAULT_SOCKET_PATH,
        string $baseUrl = '',
        int $timeoutSeconds = 10,
        ?Closure $transport = null
    ) {
        $this->socketPath = trim($socketPath) !== '' ? trim($socketPath) : self::DEFAULT_SOCKET_PATH;
        $this->baseUrl = rtrim(trim($baseUrl), '/');
        $this->timeoutSeconds = max(1, min(60, $timeoutSeconds));
        $this->transport = $transport;
    }

    /** @return array<string, mixed> */
    public function health(): array
    {
        return $this->request('GET', '/v1/health');
    }

    /** @return array<string, mixed> */
    public function summary(): array
    {
        return $this->request('GET', '/v1/summary');
    }

    /** @return list<array<string, mixed>> */
    public function listTorrents(): array
    {
        $res = $this->request('GET', '/v1/torrents');
        $items = $res['torrents'] ?? $res;
        return is_array($items) ? array_values(array_filter($items, 'is_array')) : [];
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function addTorrent(array $payload): array
    {
        return $this->request('POST', '/v1/torrents', $payload);
    }

    /** @return array<string, mixed> */
    public function pauseTorrent(string $hash): array
    {
        return $this->request('POST', '/v1/torrents/' . rawurlencode($hash) . '/pause', []);
    }

    /** @return array<string, mixed> */
    public function resumeTorrent(string $hash): array
    {
        return $this->request('POST', '/v1/torrents/' . rawurlencode($hash) . '/resume', []);
    }

    /**
     * @param array<string, mixed> $options
     * @return array<string, mixed>
     */
    public function updateTorrentOptions(string $hash, array $options): array
    {
        return $this->request('POST', '/v1/torrents/' . rawurlencode($hash) . '/options', $options);
    }

    /** @return array<string, mixed> */
    public function trustTorrent(string $hash, bool $resume = false): array
    {
        return $this->request('POST', '/v1/torrents/' . rawurlencode($hash) . '/trust', [
            'resume' => $resume,
        ]);
    }

    /** @return array<string, mixed> */
    public function securityPolicy(): array
    {
        return $this->request('GET', '/v1/security');
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function saveSecurityPolicy(array $payload): array
    {
        return $this->request('POST', '/v1/security', $payload);
    }

    /** @return array<string, mixed> */
    public function removeTorrent(string $hash, bool $deleteFiles = false): array
    {
        return $this->request('POST', '/v1/torrents/' . rawurlencode($hash) . '/remove', [
            'delete_files' => $deleteFiles,
        ]);
    }

    /** @return array<string, mixed> */
    public function setGlobalLimits(int $downloadLimitBps, int $uploadLimitBps): array
    {
        return $this->request('POST', '/v1/limits', [
            'download_limit_bps' => max(0, $downloadLimitBps),
            'upload_limit_bps' => max(0, $uploadLimitBps),
        ]);
    }

    /** @return array<string, mixed> */
    public function ipFilterStatus(): array
    {
        return $this->request('GET', '/v1/ipfilter');
    }

    /**
     * @param array<string, mixed> $feed
     * @return array<string, mixed>
     */
    public function saveFeed(array $feed): array
    {
        return $this->request('POST', '/v1/ipfilter/feeds', $feed);
    }

    /** @return array<string, mixed> */
    public function toggleFeed(string $id, bool $enabled): array
    {
        return $this->request('POST', '/v1/ipfilter/feeds/' . rawurlencode($id) . '/toggle', [
            'enabled' => $enabled,
        ]);
    }

    /** @return array<string, mixed> */
    public function deleteFeed(string $id): array
    {
        return $this->request('POST', '/v1/ipfilter/feeds/' . rawurlencode($id) . '/delete', []);
    }

    /** @return array<string, mixed> */
    public function refreshIpFilter(bool $force = true): array
    {
        return $this->request('POST', '/v1/ipfilter/refresh', [
            'force' => $force,
        ]);
    }

    /**
     * @param list<string> $allowlistCidrs
     * @return array<string, mixed>
     */
    public function saveIpFilterSettings(bool $applyToTrackers, array $allowlistCidrs): array
    {
        return $this->request('POST', '/v1/ipfilter/settings', [
            'apply_to_trackers' => $applyToTrackers,
            'allowlist_cidrs' => array_values($allowlistCidrs),
        ]);
    }

    /** @return array<string, mixed> */
    public function banPeer(string $ip, string $reason, int $durationSecs): array
    {
        return $this->request('POST', '/v1/ipfilter/bans', [
            'ip' => $ip,
            'reason' => $reason,
            'duration_secs' => max(60, $durationSecs),
        ]);
    }

    /** @return array<string, mixed> */
    public function unbanPeer(string $ipOrCidr): array
    {
        return $this->request('POST', '/v1/ipfilter/unban', [
            'ip_or_cidr' => $ipOrCidr,
        ]);
    }

    /**
     * @param array<string, mixed>|null $payload
     * @return array<string, mixed>
     */
    public function request(string $method, string $path, ?array $payload = null): array
    {
        $method = strtoupper($method);
        if ($this->transport !== null) {
            $resp = ($this->transport)($method, $path, $payload);
            $status = (int)($resp['status'] ?? 500);
            $body = is_array($resp['body'] ?? null) ? $resp['body'] : [];
            if ($status < 200 || $status >= 300) {
                $msg = (string)($body['error'] ?? ('dinkybt HTTP ' . $status));
                throw new RuntimeException($msg);
            }
            return $body;
        }

        if (!function_exists('curl_init')) {
            throw new RuntimeException('PHP curl extension is required to reach dinkybt.');
        }

        $useUnix = $this->baseUrl === '';
        if ($useUnix && self::isPathAllowedByOpenBasedir($this->socketPath) && !file_exists($this->socketPath)) {
            throw new RuntimeException('dinkybt daemon socket not found at ' . $this->socketPath);
        }

        $url = $useUnix ? ('http://localhost' . $path) : ($this->baseUrl . $path);
        $ch = curl_init($url);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize curl handle.');
        }

        $headers = ['Accept: application/json'];
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
        curl_setopt($ch, CURLOPT_CUSTOMREQUEST, $method);
        curl_setopt($ch, CURLOPT_TIMEOUT, $this->timeoutSeconds);
        curl_setopt($ch, CURLOPT_CONNECTTIMEOUT, min(3, $this->timeoutSeconds));

        if ($useUnix) {
            curl_setopt($ch, CURLOPT_UNIX_SOCKET_PATH, $this->socketPath);
        }

        if ($payload !== null) {
            $json = json_encode($payload, JSON_UNESCAPED_SLASHES);
            if ($json === false) {
                unset($ch);
                throw new RuntimeException('Failed to encode request JSON.');
            }
            $headers[] = 'Content-Type: application/json';
            curl_setopt($ch, CURLOPT_POSTFIELDS, $json);
        }
        curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);

        $raw = curl_exec($ch);
        $errno = curl_errno($ch);
        $err = curl_error($ch);
        $status = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        unset($ch);

        if ($errno !== 0 || !is_string($raw)) {
            throw new RuntimeException('dinkybt unreachable: ' . ($err !== '' ? $err : 'connection failed'));
        }

        $decoded = json_decode($raw, true);
        if (!is_array($decoded)) {
            throw new RuntimeException('Invalid JSON response from dinkybt (HTTP ' . $status . ').');
        }
        if ($status < 200 || $status >= 300) {
            $msg = (string)($decoded['error'] ?? ('dinkybt returned HTTP ' . $status));
            throw new RuntimeException($msg);
        }
        return $decoded;
    }

    /**
     * Checks whether PHP's `open_basedir` permits calling `file_exists()` on `$path`, avoiding
     * spurious PHP warnings when libcurl connects directly to a Unix socket outside `open_basedir`.
     */
    private static function isPathAllowedByOpenBasedir(string $path): bool
    {
        $raw = trim((string)ini_get('open_basedir'));
        if ($raw === '') {
            return true;
        }
        foreach (explode(PATH_SEPARATOR, $raw) as $prefix) {
            $prefix = rtrim(trim($prefix), '/');
            if ($prefix === '') {
                continue;
            }
            if ($path === $prefix || str_starts_with($path, $prefix . '/')) {
                return true;
            }
        }
        return false;
    }
}
