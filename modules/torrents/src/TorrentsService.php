<?php

declare(strict_types=1);

namespace WalkaboutExt\Torrents;

use InvalidArgumentException;

final class TorrentsService
{
    public const WG_HELPER_PATH = '/usr/libexec/dinkybt/apply-wg-config';
    public const WG_HELPER_SOCKET = '/run/dinkybt/wg-helper.sock';

    private TorrentsRepository $repo;
    private ?DinkyBtClient $clientOverride;

    /** @var (\Closure(string, ?string): array{code: int, stdout: string, stderr: string})|null */
    private ?\Closure $wgHelperRunner;

    /** @var (\Closure(string, string): ?array<string, mixed>)|null */
    private ?\Closure $stagingFetcher;

    /**
     * @param (\Closure(string, ?string): array{code: int, stdout: string, stderr: string})|null $wgHelperRunner
     * @param (\Closure(string, string): ?array<string, mixed>)|null $stagingFetcher
     */
    public function __construct(
        ?TorrentsRepository $repo = null,
        ?DinkyBtClient $client = null,
        ?\Closure $wgHelperRunner = null,
        ?\Closure $stagingFetcher = null
    ) {
        $this->repo = $repo ?? new TorrentsRepository();
        $this->clientOverride = $client;
        $this->wgHelperRunner = $wgHelperRunner;
        $this->stagingFetcher = $stagingFetcher;
    }

    public function repository(): TorrentsRepository
    {
        return $this->repo;
    }

    public function client(): DinkyBtClient
    {
        if ($this->clientOverride !== null) {
            return $this->clientOverride;
        }
        $socketPath = $this->repo->getSetting('socket_path', DinkyBtClient::DEFAULT_SOCKET_PATH);
        $daemonUrl = $this->repo->getSetting('daemon_url', '');
        $daemonToken = $this->repo->getSetting('daemon_token', '');
        return new DinkyBtClient($socketPath, $daemonUrl, 25, null, $daemonToken);
    }

    /** @return array<string, string> */
    public function settings(): array
    {
        $stored = $this->repo->allSettings();
        return [
            'socket_path' => $stored['socket_path'] ?? DinkyBtClient::DEFAULT_SOCKET_PATH,
            'daemon_url' => $stored['daemon_url'] ?? '',
            'daemon_token_configured' => trim((string)($stored['daemon_token'] ?? '')) !== '' ? '1' : '0',
            'media_ingest_url' => $stored['media_ingest_url'] ?? '',
            'media_ingest_token_configured' => trim((string)($stored['media_ingest_token'] ?? '')) !== '' ? '1' : '0',
            'media_ingest_label' => ($stored['media_ingest_label'] ?? '') !== '' ? $stored['media_ingest_label'] : 'Flix',
            'default_category' => $stored['default_category'] ?? '',
            'auto_refresh_secs' => $stored['auto_refresh_secs'] ?? '5',
        ];
    }

    /** @param array<string, mixed> $input */
    public function saveSettings(array $input): void
    {
        $socketPath = trim((string)($input['socket_path'] ?? DinkyBtClient::DEFAULT_SOCKET_PATH));
        if ($socketPath === '' || str_contains($socketPath, "\0") || !str_starts_with($socketPath, '/')) {
            throw new InvalidArgumentException('Socket path must be an absolute Unix path.');
        }

        $daemonUrl = trim((string)($input['daemon_url'] ?? ''));
        $isLoopback = false;
        if ($daemonUrl !== '') {
            $parsed = parse_url($daemonUrl);
            $scheme = strtolower((string)($parsed['scheme'] ?? ''));
            $host = strtolower(trim((string)($parsed['host'] ?? ''), '[]'));
            if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
                throw new InvalidArgumentException('Daemon URL must be a valid http(s):// loopback or private LAN address.');
            }
            $isLoopback = in_array($host, ['127.0.0.1', 'localhost', '::1'], true);
            if (!$isLoopback && !self::isPrivateLanHost($host)) {
                throw new InvalidArgumentException('Daemon URL is restricted to loopback or private RFC1918 LAN addresses.');
            }
        }

        $existingToken = trim($this->repo->getSetting('daemon_token', ''));
        $clearToken = self::toBool($input['clear_daemon_token'] ?? false);
        $incomingToken = trim((string)($input['daemon_token'] ?? ''));
        if ($incomingToken !== '' && (strlen($incomingToken) < 16 || strlen($incomingToken) > 256 || preg_match('/[\x00-\x1f\x7f]/', $incomingToken) === 1)) {
            throw new InvalidArgumentException('Bridge Bearer token must be 16–256 printable characters.');
        }
        $effectiveToken = $clearToken ? '' : ($incomingToken !== '' ? $incomingToken : $existingToken);
        if ($daemonUrl !== '' && !$isLoopback && $effectiveToken === '') {
            throw new InvalidArgumentException('A Bearer token is required when connecting to a remote LAN dinkybt bridge.');
        }

        $defaultCategory = self::sanitizeCategory((string)($input['default_category'] ?? ''));
        $refresh = max(2, min(60, (int)($input['auto_refresh_secs'] ?? 5)));

        $mediaIngestUrl = array_key_exists('media_ingest_url', $input)
            ? trim((string)$input['media_ingest_url'])
            : trim($this->repo->getSetting('media_ingest_url', ''));
        if ($mediaIngestUrl !== '') {
            $mp = parse_url($mediaIngestUrl);
            $ms = strtolower((string)($mp['scheme'] ?? ''));
            $mh = strtolower(trim((string)($mp['host'] ?? ''), '[]'));
            if (!in_array($ms, ['http', 'https'], true) || $mh === '') {
                throw new InvalidArgumentException('Media ingest URL must be a valid http(s):// loopback or private LAN address.');
            }
            $mLoop = in_array($mh, ['127.0.0.1', 'localhost', '::1'], true);
            if (!$mLoop && !self::isPrivateLanHost($mh)) {
                throw new InvalidArgumentException('Media ingest URL is restricted to loopback or private RFC1918 LAN addresses.');
            }
            $mediaIngestUrl = rtrim($mediaIngestUrl, '/');
        }
        $clearIngestToken = self::toBool($input['clear_media_ingest_token'] ?? false);
        $incomingIngestToken = trim((string)($input['media_ingest_token'] ?? ''));
        if ($incomingIngestToken !== '' && (strlen($incomingIngestToken) > 256 || preg_match('/[\x00-\x1f\x7f]/', $incomingIngestToken) === 1)) {
            throw new InvalidArgumentException('Media ingest token contains invalid characters.');
        }
        $mediaIngestLabel = array_key_exists('media_ingest_label', $input)
            ? trim((string)$input['media_ingest_label'])
            : trim($this->repo->getSetting('media_ingest_label', 'Flix'));
        if ($mediaIngestLabel === '' || strlen($mediaIngestLabel) > 32) {
            $mediaIngestLabel = 'Flix';
        }

        $this->repo->setSetting('socket_path', $socketPath);
        $this->repo->setSetting('daemon_url', $daemonUrl);
        if ($clearToken || $incomingToken !== '') {
            $this->repo->setSetting('daemon_token', $effectiveToken);
        }
        $this->repo->setSetting('media_ingest_url', $mediaIngestUrl);
        if ($clearIngestToken || $incomingIngestToken !== '') {
            $this->repo->setSetting('media_ingest_token', $clearIngestToken ? '' : $incomingIngestToken);
        }
        $this->repo->setSetting('media_ingest_label', $mediaIngestLabel);
        $this->repo->setSetting('default_category', $defaultCategory);
        $this->repo->setSetting('auto_refresh_secs', (string)$refresh);
    }

    /** @return array<string, mixed> */
    public function vpnTunnelStatus(): array
    {
        $client = $this->client();
        if ($this->wgHelperRunner === null && $client->isRemote()) {
            try {
                $decoded = $client->vpnStatus();
                $decoded['available'] = true;
                return $decoded;
            } catch (\Throwable $e) {
                return [
                    'available' => false,
                    'configured' => false,
                    'netns_active' => false,
                    'netns_state' => 'error',
                    'daemon_state' => 'unknown',
                    'endpoint' => '',
                    'address' => '',
                    'dns' => '',
                    'peer_public_key' => '',
                    'handshake_age_secs' => null,
                    'error' => $e->getMessage(),
                ];
            }
        }

        $res = $this->runWgHelper('--status', null);
        $decoded = json_decode($res['stdout'], true);
        if ($res['code'] !== 0 || !is_array($decoded)) {
            $errMsg = trim($res['stderr']);
            $missing = str_contains($errMsg, 'No such file') || str_contains($errMsg, 'command not found');
            return [
                'available' => !$missing,
                'configured' => false,
                'netns_active' => false,
                'netns_state' => $missing ? 'unavailable' : 'error',
                'daemon_state' => $missing ? 'unavailable' : 'unknown',
                'endpoint' => '',
                'address' => '',
                'dns' => '',
                'peer_public_key' => '',
                'handshake_age_secs' => null,
                'error' => $errMsg !== '' ? $errMsg : 'Unable to read tunnel status.',
            ];
        }
        $decoded['available'] = true;
        return $decoded;
    }

    /**
     * Validates a ProtonVPN / WireGuard `.conf` and hands it over stdin to the locked-down
     * privileged helper so `PrivateKey` is never logged, passed in argv, or returned to the UI.
     *
     * @return array<string, mixed>
     */
    public function saveVpnTunnelConfig(string $rawConfig): array
    {
        $normalized = str_replace(["\r\n", "\r"], "\n", trim($rawConfig));
        if ($normalized === '' || strlen($normalized) > 32768) {
            throw new InvalidArgumentException('WireGuard configuration must be between 1 byte and 32 KiB.');
        }

        $hasInterface = false;
        $hasPeer = false;
        $hasPrivateKey = false;
        $hasAddress = false;
        $hasPublicKey = false;
        $hasEndpoint = false;
        $section = '';

        foreach (explode("\n", $normalized) as $idx => $line) {
            $trimmed = trim($line);
            if ($trimmed === '' || str_starts_with($trimmed, '#') || str_starts_with($trimmed, ';')) {
                continue;
            }
            if (str_starts_with($trimmed, '[') && str_ends_with($trimmed, ']')) {
                $section = strtolower(trim(substr($trimmed, 1, -1)));
                if ($section === 'interface') {
                    $hasInterface = true;
                } elseif ($section === 'peer') {
                    $hasPeer = true;
                } else {
                    throw new InvalidArgumentException('Unsupported WireGuard section on line ' . ($idx + 1) . '.');
                }
                continue;
            }
            if (!str_contains($trimmed, '=') || $section === '') {
                throw new InvalidArgumentException('Malformed WireGuard directive on line ' . ($idx + 1) . '.');
            }
            [$key, $val] = array_map('trim', explode('=', $trimmed, 2));
            $kl = strtolower($key);
            if (in_array($kl, ['postup', 'postdown', 'preup', 'predown', 'saveconfig', 'table'], true)) {
                throw new InvalidArgumentException("Directive '{$key}' is not permitted in isolated netns config.");
            }
            if (preg_match('/[\x00-\x1f\x7f`$;&|<>]/', $val) === 1) {
                throw new InvalidArgumentException("Unsafe characters in '{$key}'.");
            }
            if ($section === 'interface' && $kl === 'privatekey') {
                $hasPrivateKey = true;
            } elseif ($section === 'interface' && $kl === 'address') {
                $hasAddress = true;
            } elseif ($section === 'peer' && $kl === 'publickey') {
                $hasPublicKey = true;
            } elseif ($section === 'peer' && $kl === 'endpoint') {
                $hasEndpoint = true;
            }
        }

        if (!$hasInterface || !$hasPrivateKey || !$hasAddress || !$hasPeer || !$hasPublicKey || !$hasEndpoint) {
            throw new InvalidArgumentException('WireGuard config must include [Interface] (PrivateKey, Address) and [Peer] (PublicKey, Endpoint).');
        }

        $client = $this->client();
        if ($this->wgHelperRunner === null && $client->isRemote()) {
            $decoded = $client->applyVpnConfig($normalized . "\n");
            if (empty($decoded['ok'])) {
                throw new \RuntimeException((string)($decoded['error'] ?? 'Failed to apply WireGuard tunnel configuration on remote bridge.'));
            }
            $decoded['available'] = true;
            return $decoded;
        }

        $res = $this->runWgHelper('--apply', $normalized . "\n");
        $decoded = json_decode($res['stdout'], true);
        if ($res['code'] !== 0 || !is_array($decoded) || empty($decoded['ok'])) {
            $err = (is_array($decoded) && !empty($decoded['error']))
                ? (string)$decoded['error']
                : (trim($res['stderr']) !== '' ? trim($res['stderr']) : 'Failed to apply WireGuard tunnel configuration.');
            throw new \RuntimeException($err);
        }
        $decoded['available'] = true;
        return $decoded;
    }

    /** @return array{code: int, stdout: string, stderr: string} */
    private function runWgHelper(string $arg, ?string $stdin): array
    {
        if ($this->wgHelperRunner !== null) {
            return ($this->wgHelperRunner)($arg, $stdin);
        }

        // 1. Prefer the systemd socket-activated Unix socket (works cleanly under hardened PHP-FPM
        //    with NoNewPrivileges=true / RestrictNamespaces=true without requiring SUID sudo).
        $errno = 0;
        $errstr = '';
        $sock = @stream_socket_client('unix://' . self::WG_HELPER_SOCKET, $errno, $errstr, 3.0);
        if (is_resource($sock)) {
            stream_set_timeout($sock, 25);
            $header = ($arg === '--status') ? "STATUS\n" : "APPLY\n";
            fwrite($sock, $header . ($stdin ?? ''));
            @stream_socket_shutdown($sock, STREAM_SHUT_WR);
            $out = (string)stream_get_contents($sock);
            fclose($sock);
            return ['code' => 0, 'stdout' => $out, 'stderr' => ''];
        }

        // 2. Fallback for CLI/non-hardened environments where sudoers is permitted.
        $cmd = ['sudo', '-n', self::WG_HELPER_PATH, $arg];
        $descriptors = [
            0 => ['pipe', 'r'],
            1 => ['pipe', 'w'],
            2 => ['pipe', 'w'],
        ];
        $proc = @proc_open($cmd, $descriptors, $pipes);
        if (!is_resource($proc)) {
            return ['code' => 1, 'stdout' => '', 'stderr' => 'Unable to reach dinkybt WireGuard helper socket or sudo helper.'];
        }
        if ($stdin !== null) {
            fwrite($pipes[0], $stdin);
        }
        fclose($pipes[0]);
        $stdout = (string)stream_get_contents($pipes[1]);
        $stderr = (string)stream_get_contents($pipes[2]);
        fclose($pipes[1]);
        fclose($pipes[2]);
        $code = proc_close($proc);
        return ['code' => $code, 'stdout' => $stdout, 'stderr' => $stderr];
    }

    /** @return array{online: bool, error: ?string, summary: array<string, mixed>, torrents: list<array<string, mixed>>, processed_events: list<array<string, mixed>>} */
    public function dashboardState(): array
    {
        try {
            $client = $this->client();
            $summary = $client->summary();
            $torrents = $client->listTorrents();
            $processedEvents = [];
            $stagingSnapshot = $this->fetchStagingSnapshot();
            if ($stagingSnapshot !== null && !empty($torrents)) {
                [$torrents, $processedEvents] = $this->reconcileStagingLifecycle($client, $torrents, $stagingSnapshot);
                if (!empty($processedEvents) && isset($summary['torrents_total'])) {
                    $summary['torrents_total'] = count($torrents);
                }
            }
            return [
                'online' => true,
                'error' => null,
                'summary' => $summary,
                'torrents' => $torrents,
                'processed_events' => $processedEvents,
            ];
        } catch (\Throwable $e) {
            return [
                'online' => false,
                'error' => $e->getMessage(),
                'summary' => [],
                'torrents' => [],
                'processed_events' => [],
            ];
        }
    }

    /**
     * Queries the optional local/LAN media staging service (`/api/ingest/status`) with a tight timeout
     * so `/torrents` never stalls if the media ingest daemon is offline or unconfigured.
     *
     * @return ?array<string, mixed>
     */
    private function fetchStagingSnapshot(): ?array
    {
        $url = trim($this->repo->getSetting('media_ingest_url', ''));
        $token = trim($this->repo->getSetting('media_ingest_token', ''));

        if ($this->stagingFetcher !== null) {
            return ($this->stagingFetcher)($url, $token);
        }
        if ($url === '' || !function_exists('curl_init')) {
            return null;
        }
        $endpoint = rtrim($url, '/') . '/api/ingest/status';
        $ch = curl_init($endpoint);
        if ($ch === false) {
            return null;
        }
        $headers = ['Accept: application/json'];
        if ($token !== '') {
            $headers[] = 'Authorization: Bearer ' . $token;
        }
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_CONNECTTIMEOUT_MS => 700,
            CURLOPT_TIMEOUT_MS => 1500,
        ]);
        $raw = curl_exec($ch);
        $code = (int)curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);
        if (!is_string($raw) || $code < 200 || $code >= 300) {
            return null;
        }
        try {
            $decoded = json_decode($raw, true, 512, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return null;
        }
        return is_array($decoded) ? $decoded : null;
    }

    /**
     * Annotates completed media torrents with live staging/conversion status and auto-removes
     * torrents whose files have finished moving & converting into the media library.
     *
     * @param list<array<string, mixed>> $torrents
     * @param array<string, mixed> $staging
     * @return array{0: list<array<string, mixed>>, 1: list<array<string, mixed>>}
     */
    private function reconcileStagingLifecycle(DinkyBtClient $client, array $torrents, array $staging): array
    {
        $targetLabel = trim($this->repo->getSetting('media_ingest_label', 'Flix'));
        if ($targetLabel === '') {
            $targetLabel = 'Flix';
        }
        $running = !empty($staging['running']);
        $pending = is_array($staging['pending'] ?? null) ? $staging['pending'] : [];
        $recent = is_array($staging['recent'] ?? null) ? $staging['recent'] : [];
        $convActive = is_array($staging['converting_active'] ?? null) ? $staging['converting_active'] : null;
        $convQueued = is_array($staging['converting_queued'] ?? null) ? $staging['converting_queued'] : [];
        $convRecent = is_array($staging['converting_recent'] ?? null) ? $staging['converting_recent'] : [];

        $remaining = [];
        $processed = [];

        foreach ($torrents as $t) {
            $hash = (string)($t['info_hash'] ?? '');
            $progress = (float)($t['progress'] ?? 0.0);
            $completedAt = $t['completed_at_unix'] ?? null;
            $isCompleted = ($completedAt !== null && (int)$completedAt > 0) || $progress >= 0.999;

            if (!$isCompleted || !self::hasVideoFile($t)) {
                $remaining[] = $t;
                continue;
            }

            $rawName = (string)($t['name'] ?? '');
            $cleanInfo = MediaNameCleaner::cleanTorrentName($rawName);
            $displayName = $cleanInfo['display'] !== '' ? $cleanInfo['display'] : $rawName;
            $keys = self::stagingMatchKeys($t, $displayName);

            // 1. Actively converting
            if ($convActive !== null && self::matchesAnyKey($keys, [(string)($convActive['title'] ?? ''), (string)($convActive['rel_path'] ?? '')])) {
                $pct = (int)round((float)($convActive['progress_pct'] ?? 0.0));
                $t['staging'] = [
                    'phase' => 'converting',
                    'label' => 'Converting for ' . $targetLabel . ($pct > 0 ? (' (' . $pct . '%)') : '…'),
                    'progress' => $pct,
                    'target' => $targetLabel,
                ];
                $remaining[] = $t;
                continue;
            }

            // 2. Queued for conversion
            $inConvertQueue = false;
            foreach ($convQueued as $job) {
                if (is_array($job) && self::matchesAnyKey($keys, [(string)($job['title'] ?? ''), (string)($job['rel_path'] ?? '')])) {
                    $inConvertQueue = true;
                    break;
                }
            }
            if ($inConvertQueue) {
                $t['staging'] = [
                    'phase' => 'queued',
                    'label' => 'Queued for ' . $targetLabel,
                    'target' => $targetLabel,
                ];
                $remaining[] = $t;
                continue;
            }

            // 3. Sitting in complete_dir waiting for quiescence or actively moving
            $inPending = false;
            foreach ($pending as $p) {
                if (is_array($p) && self::matchesAnyKey($keys, [(string)($p['name'] ?? '')])) {
                    $inPending = true;
                    break;
                }
            }
            if ($inPending) {
                $t['staging'] = [
                    'phase' => $running ? 'moving' : 'staging',
                    'label' => $running ? ('Moving to ' . $targetLabel . '…') : ('Staging for ' . $targetLabel . '…'),
                    'target' => $targetLabel,
                ];
                $remaining[] = $t;
                continue;
            }

            // 4. Confirmed ingested into target library — check if conversion is also done
            $matchedIngest = null;
            foreach ($recent as $rec) {
                if (!is_array($rec) || strtolower((string)($rec['status'] ?? '')) !== 'ingested') {
                    continue;
                }
                if (self::matchesAnyKey($keys, [
                    (string)($rec['title'] ?? ''),
                    (string)($rec['source_dir'] ?? ''),
                    (string)($rec['source_name'] ?? ''),
                    (string)($rec['rel_path'] ?? ''),
                ])) {
                    $matchedIngest = $rec;
                    break;
                }
            }

            if ($matchedIngest !== null) {
                $needsConv = !empty($matchedIngest['conversion_queued']);
                $convFinished = !$needsConv;
                $convFailed = false;
                if ($needsConv) {
                    $recRel = (string)($matchedIngest['rel_path'] ?? '');
                    $recTitle = (string)($matchedIngest['title'] ?? '');
                    foreach ($convRecent as $cj) {
                        if (!is_array($cj)) {
                            continue;
                        }
                        if (self::matchesAnyKey($keys, [(string)($cj['title'] ?? ''), (string)($cj['rel_path'] ?? '')])
                            || ($recRel !== '' && (string)($cj['rel_path'] ?? '') === $recRel)
                            || ($recTitle !== '' && self::normalizeMatchKey((string)($cj['title'] ?? '')) === self::normalizeMatchKey($recTitle))
                        ) {
                            $st = strtolower((string)($cj['status'] ?? ''));
                            if ($st === 'completed') {
                                $convFinished = true;
                            } elseif ($st === 'failed' || $st === 'cancelled') {
                                $convFailed = true;
                            }
                            break;
                        }
                    }
                }

                if ($convFinished && $hash !== '') {
                    try {
                        // Files have already been moved & converted into the media library; drop entry only.
                        $client->removeTorrent($hash, false);
                        $processed[] = [
                            'hash' => $hash,
                            'name' => $displayName,
                            'library' => (string)($matchedIngest['library'] ?? ''),
                            'target' => $targetLabel,
                        ];
                        continue;
                    } catch (\Throwable) {
                        // Fall through and keep visible if removal failed transiently.
                    }
                } elseif ($convFailed) {
                    $t['staging'] = [
                        'phase' => 'error',
                        'label' => $targetLabel . ' convert failed',
                        'target' => $targetLabel,
                    ];
                } else {
                    $t['staging'] = [
                        'phase' => 'converting',
                        'label' => 'Processing for ' . $targetLabel . '…',
                        'target' => $targetLabel,
                    ];
                }
            }

            $remaining[] = $t;
        }

        return [$remaining, $processed];
    }

    /** @param array<string, mixed> $t */
    private static function hasVideoFile(array $t): bool
    {
        $files = is_array($t['files'] ?? null) ? $t['files'] : [];
        if (empty($files)) {
            $name = strtolower((string)($t['name'] ?? ''));
            return preg_match('/\.(?:mp4|mkv|m4v|mov|avi|webm)$/', $name) === 1;
        }
        foreach ($files as $f) {
            if (!is_array($f)) {
                continue;
            }
            $prio = array_key_exists('priority', $f) ? (int)$f['priority'] : 1;
            if ($prio === 0) {
                continue;
            }
            $path = strtolower((string)($f['path'] ?? ''));
            if (preg_match('/\.(?:mp4|mkv|m4v|mov|avi|webm)$/', $path) === 1) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param array<string, mixed> $t
     * @return list<string>
     */
    private static function stagingMatchKeys(array $t, string $displayName): array
    {
        $raw = [];
        $raw[] = $displayName;
        $raw[] = (string)($t['name'] ?? '');
        $savePath = (string)($t['save_path'] ?? '');
        if ($savePath !== '') {
            $raw[] = basename(str_replace('\\', '/', $savePath));
        }
        $files = is_array($t['files'] ?? null) ? $t['files'] : [];
        foreach ($files as $f) {
            if (!is_array($f)) {
                continue;
            }
            $path = (string)($f['path'] ?? '');
            if (preg_match('/\.(?:mp4|mkv|m4v|mov|avi|webm)$/i', $path) === 1) {
                $base = basename(str_replace('\\', '/', $path));
                $raw[] = $base;
                $raw[] = (string)preg_replace('/\.[^.]+$/', '', $base);
            }
        }
        $keys = [];
        foreach ($raw as $cand) {
            $norm = self::normalizeMatchKey($cand);
            if ($norm !== '' && strlen($norm) >= 4) {
                $keys[$norm] = true;
            }
        }
        return array_keys($keys);
    }

    /**
     * @param list<string> $torrentKeys
     * @param list<string> $candidates
     */
    private static function matchesAnyKey(array $torrentKeys, array $candidates): bool
    {
        if (empty($torrentKeys)) {
            return false;
        }
        foreach ($candidates as $cand) {
            $base = basename(str_replace('\\', '/', $cand));
            $stem = (string)preg_replace('/\.[^.]+$/', '', $base);
            foreach ([$cand, $base, $stem] as $variant) {
                $norm = self::normalizeMatchKey($variant);
                if ($norm === '' || strlen($norm) < 4) {
                    continue;
                }
                foreach ($torrentKeys as $tk) {
                    if ($tk === $norm || str_contains($tk, $norm) || str_contains($norm, $tk)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private static function normalizeMatchKey(string $raw): string
    {
        $clean = MediaNameCleaner::cleanTorrentName($raw)['display'];
        $s = strtolower($clean !== '' ? $clean : $raw);
        return (string)preg_replace('/[^a-z0-9]+/', '', $s);
    }

    /** @return array{online: bool, error: ?string, ipfilter: array<string, mixed>} */
    public function ipFilterState(): array
    {
        try {
            return [
                'online' => true,
                'error' => null,
                'ipfilter' => $this->client()->ipFilterStatus(),
            ];
        } catch (\Throwable $e) {
            return [
                'online' => false,
                'error' => $e->getMessage(),
                'ipfilter' => [],
            ];
        }
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function addTorrent(array $input): array
    {
        $magnet = trim((string)($input['magnet'] ?? ''));
        $torrentB64 = trim((string)($input['torrent_b64'] ?? ''));
        $torrentUrl = trim((string)($input['torrent_url'] ?? ''));

        if ($magnet === '' && $torrentB64 === '' && $torrentUrl === '') {
            throw new InvalidArgumentException('Provide a magnet link, torrent URL, or .torrent file.');
        }

        // If a torrent download URL was pasted into the magnet field, route it through
        // dinkybt-daemon's VPN-isolated torrent_url fetcher (with optional magnet fallback).
        if ($magnet !== '' && $torrentUrl === '' && preg_match('#^https?://#i', $magnet) === 1) {
            $torrentUrl = $magnet;
            $magnet = self::extractMagnetFromInput($torrentUrl) ?? '';
        }

        if ($torrentUrl !== '') {
            self::validateTorrentUrl($torrentUrl);
            if ($magnet === '') {
                $magnet = self::extractMagnetFromInput($torrentUrl) ?? '';
            }
        }

        // Normalize bare BitTorrent v1/v2 info-hashes into magnet URIs.
        if ($magnet !== '' && !str_starts_with(strtolower($magnet), 'magnet:?')) {
            $normalized = self::extractMagnetFromInput($magnet);
            if ($normalized === null) {
                throw new InvalidArgumentException('Magnet URI must start with "magnet:?" (or be a valid BitTorrent info-hash).');
            }
            $magnet = $normalized;
        }
        if ($torrentB64 !== '' && base64_decode($torrentB64, true) === false) {
            throw new InvalidArgumentException('Invalid base64 .torrent payload.');
        }

        $category = self::sanitizeCategory((string)($input['category'] ?? $this->repo->getSetting('default_category', '')));
        $tagsRaw = trim((string)($input['tags'] ?? ''));
        $tags = $tagsRaw === '' ? [] : array_values(array_filter(array_map('trim', explode(',', $tagsRaw))));

        $payload = [
            'category' => $category !== '' ? $category : null,
            'tags' => $tags,
            'paused' => self::toBool($input['paused'] ?? false),
            'sequential' => self::toBool($input['sequential'] ?? false),
            'first_last_priority' => self::toBool($input['first_last_priority'] ?? false),
        ];
        if ($torrentB64 !== '') {
            $payload['torrent_b64'] = $torrentB64;
        } else {
            if ($torrentUrl !== '') {
                $payload['torrent_url'] = $torrentUrl;
            }
            if ($magnet !== '') {
                $payload['magnet'] = $magnet;
            }
        }

        return $this->client()->addTorrent($payload);
    }

    /** @return array<string, mixed> */
    public function pauseTorrent(string $hash): array
    {
        return $this->client()->pauseTorrent(self::validateInfoHash($hash));
    }

    /** @return array<string, mixed> */
    public function resumeTorrent(string $hash): array
    {
        return $this->client()->resumeTorrent(self::validateInfoHash($hash));
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function updateTorrentOptions(string $hash, array $input): array
    {
        $hash = self::validateInfoHash($hash);
        $patch = [];
        if (array_key_exists('sequential', $input)) {
            $patch['sequential'] = self::toBool($input['sequential']);
        }
        if (array_key_exists('first_last_priority', $input)) {
            $patch['first_last_priority'] = self::toBool($input['first_last_priority']);
        }
        if (array_key_exists('category', $input)) {
            $cat = self::sanitizeCategory((string)$input['category']);
            $patch['category'] = $cat !== '' ? $cat : null;
        }
        if (array_key_exists('download_limit_bps', $input)) {
            $patch['download_limit_bps'] = max(0, (int)$input['download_limit_bps']);
        }
        if (array_key_exists('upload_limit_bps', $input)) {
            $patch['upload_limit_bps'] = max(0, (int)$input['upload_limit_bps']);
        }
        return $this->client()->updateTorrentOptions($hash, $patch);
    }

    /**
     * Updates per-file download priorities (`0` = skip, `1` = normal, `6` = high) for a torrent.
     *
     * @param array<int|string, mixed> $priorities
     * @return array<string, mixed>
     */
    public function updateTorrentFiles(string $hash, array $priorities): array
    {
        $hash = self::validateInfoHash($hash);
        if (empty($priorities)) {
            throw new InvalidArgumentException('Provide at least one file priority entry.');
        }
        $normalized = [];
        foreach ($priorities as $idx => $rawPrio) {
            if (!is_numeric($idx) || (int)$idx < 0) {
                throw new InvalidArgumentException('File index must be a non-negative integer.');
            }
            $p = (int)$rawPrio;
            $normalized[(int)$idx] = $p <= 0 ? 0 : ($p >= 6 ? 6 : 1);
        }
        return $this->client()->setFilePriorities($hash, $normalized);
    }

    /** @return array<string, mixed> */
    public function trustTorrent(string $hash, bool $resume = false): array
    {
        return $this->client()->trustTorrent(self::validateInfoHash($hash), $resume);
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function saveSecuritySettings(array $input): array
    {
        $payload = [
            'stop_seeding_on_complete' => !array_key_exists('stop_seeding_on_complete', $input) || !empty($input['stop_seeding_on_complete']),
            'auto_hash_check' => !empty($input['auto_hash_check']),
            'auto_pause_on_high_threat' => !empty($input['auto_pause_on_high_threat']),
            'clear_malwarebazaar_key' => !empty($input['clear_malwarebazaar_key']),
        ];
        $key = trim((string)($input['malwarebazaar_auth_key'] ?? ''));
        if ($key !== '') {
            if (strlen($key) > 256 || preg_match('/[\x00-\x1f\x7f]/', $key) === 1) {
                throw new InvalidArgumentException('Invalid MalwareBazaar Auth-Key format.');
            }
            $payload['malwarebazaar_auth_key'] = $key;
        }
        return $this->client()->saveSecurityPolicy($payload);
    }

    /** @return array<string, mixed> */
    public function removeTorrent(string $hash, bool $deleteFiles): array
    {
        return $this->client()->removeTorrent(self::validateInfoHash($hash), $deleteFiles);
    }

    /** @return array<string, mixed> */
    public function saveGlobalLimits(int $downloadKib, int $uploadKib): array
    {
        $downBps = max(0, $downloadKib) * 1024;
        $upBps = max(0, $uploadKib) * 1024;
        return $this->client()->setGlobalLimits($downBps, $upBps);
    }

    /**
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function saveFeed(array $input): array
    {
        $name = trim((string)($input['name'] ?? ''));
        $url = trim((string)($input['url'] ?? ''));
        if ($name === '' || strlen($name) > 80) {
            throw new InvalidArgumentException('Feed name must be 1–80 characters.');
        }
        if (!preg_match('#^https?://[^\s]+$#i', $url)) {
            throw new InvalidArgumentException('Feed URL must be a valid http(s):// address.');
        }
        $refreshHours = max(1, min(168, (int)($input['refresh_hours'] ?? 24)));
        return $this->client()->saveFeed([
            'id' => trim((string)($input['id'] ?? '')) !== '' ? trim((string)$input['id']) : null,
            'name' => $name,
            'url' => $url,
            'enabled' => self::toBool($input['enabled'] ?? true),
            'refresh_interval_secs' => $refreshHours * 3600,
        ]);
    }

    /** @return array<string, mixed> */
    public function toggleFeed(string $id, bool $enabled): array
    {
        return $this->client()->toggleFeed(self::validateFeedId($id), $enabled);
    }

    /** @return array<string, mixed> */
    public function deleteFeed(string $id): array
    {
        return $this->client()->deleteFeed(self::validateFeedId($id));
    }

    /** @return array<string, mixed> */
    public function refreshIpFilter(bool $force = true): array
    {
        return $this->client()->refreshIpFilter($force);
    }

    /** @return array<string, mixed> */
    public function saveIpFilterSettings(bool $applyToTrackers, string $allowlistRaw): array
    {
        $cidrs = [];
        foreach (preg_split('/[\r\n,]+/', $allowlistRaw) ?: [] as $line) {
            $token = trim($line);
            if ($token === '' || str_starts_with($token, '#')) {
                continue;
            }
            if (!preg_match('/^[0-9a-fA-F:.\/]+$/', $token)) {
                throw new InvalidArgumentException('Invalid CIDR/IP allowlist entry: ' . $token);
            }
            $cidrs[] = $token;
        }
        return $this->client()->saveIpFilterSettings($applyToTrackers, $cidrs);
    }

    /** @return array<string, mixed> */
    public function banPeer(string $ip, string $reason, int $durationHours): array
    {
        $ip = trim($ip);
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            throw new InvalidArgumentException('Invalid IPv4 or IPv6 address.');
        }
        $reason = trim($reason) !== '' ? substr(trim($reason), 0, 160) : 'Manual ban from Walkabout';
        $secs = max(1, min(24 * 365, $durationHours)) * 3600;
        return $this->client()->banPeer($ip, $reason, $secs);
    }

    /** @return array<string, mixed> */
    public function unbanPeer(string $ipOrCidr): array
    {
        $target = trim($ipOrCidr);
        if ($target === '' || !preg_match('/^[0-9a-fA-F:.\/]+$/', $target)) {
            throw new InvalidArgumentException('Invalid IP or CIDR target.');
        }
        return $this->client()->unbanPeer($target);
    }

    /**
     * Validates a remote `.torrent` download URL before handing it to `dinkybt-daemon`
     * (which fetches it strictly inside the isolated `wg-torrent` WireGuard netns).
     */
    public static function validateTorrentUrl(string $raw): string
    {
        $clean = trim($raw);
        $parts = parse_url($clean);
        if (!is_array($parts)) {
            throw new InvalidArgumentException('Invalid torrent URL.');
        }
        $scheme = strtolower((string)($parts['scheme'] ?? ''));
        $host = strtolower(trim((string)($parts['host'] ?? ''), '[]'));
        if (!in_array($scheme, ['http', 'https'], true) || $host === '') {
            throw new InvalidArgumentException('Torrent URL must use http:// or https://.');
        }
        if ($host === 'localhost' || str_ends_with($host, '.local') || str_ends_with($host, '.internal') || self::isPrivateLanHost($host)) {
            throw new InvalidArgumentException('Torrent URL cannot target localhost or private LAN addresses.');
        }
        return $clean;
    }

    /**
     * Converts a bare BitTorrent v1/v2 info-hash or a torrent download URL containing an embedded
     * info-hash (e.g. `https://yts.pw/torrent/download/<40-hex>` or `.../<40-hex>.torrent`) into a
     * magnet URI without performing any host-side HTTP request (preserving `wg-torrent` isolation).
     */
    public static function extractMagnetFromInput(string $raw): ?string
    {
        $clean = trim($raw);
        if ($clean === '') {
            return null;
        }
        if (str_starts_with(strtolower($clean), 'magnet:?')) {
            return $clean;
        }
        if (preg_match('/^[0-9a-fA-F]{40}$/', $clean) === 1) {
            return 'magnet:?xt=urn:btih:' . strtolower($clean);
        }
        if (preg_match('/^[A-Za-z2-7]{32}$/', $clean) === 1) {
            return 'magnet:?xt=urn:btih:' . strtoupper($clean);
        }
        if (preg_match('/^[0-9a-fA-F]{64}$/', $clean) === 1) {
            return 'magnet:?xt=urn:btmh:1220' . strtolower($clean);
        }
        if (preg_match('#^https?://#i', $clean) === 1) {
            $parts = parse_url($clean);
            if (!is_array($parts)) {
                return null;
            }
            $haystack = (string)($parts['path'] ?? '') . '?' . (string)($parts['query'] ?? '');
            if (preg_match('/(?:torrent|download|magnet|btih|info_?hash|[?&]hash=|\.torrent)/i', $haystack) !== 1) {
                return null;
            }
            if (preg_match('/(?:^|[\/=?&])([0-9a-fA-F]{64})(?:\.torrent)?(?:$|[\/&#?])/i', $haystack, $m) === 1) {
                return 'magnet:?xt=urn:btmh:1220' . strtolower($m[1]);
            }
            if (preg_match('/(?:^|[\/=?&])([0-9a-fA-F]{40})(?:\.torrent)?(?:$|[\/&#?])/i', $haystack, $m) === 1) {
                return 'magnet:?xt=urn:btih:' . strtolower($m[1]);
            }
        }
        return null;
    }

    public static function validateInfoHash(string $hash): string
    {
        $clean = strtolower(trim($hash));
        if (!preg_match('/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/', $clean)) {
            throw new InvalidArgumentException('Invalid torrent info hash.');
        }
        return $clean;
    }

    public static function validateFeedId(string $id): string
    {
        $clean = trim($id);
        if (!preg_match('/^[a-zA-Z0-9._-]{1,64}$/', $clean)) {
            throw new InvalidArgumentException('Invalid blocklist feed ID.');
        }
        return $clean;
    }

    public static function sanitizeCategory(string $raw): string
    {
        $clean = trim($raw);
        if ($clean === '') {
            return '';
        }
        if (!preg_match('/^[a-zA-Z0-9_-]{1,40}$/', $clean)) {
            throw new InvalidArgumentException('Category must use letters, digits, hyphens, or underscores (max 40 chars).');
        }
        return $clean;
    }

    private static function isPrivateLanHost(string $host): bool
    {
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            return filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
        }
        if (filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) === false;
        }
        return false;
    }

    private static function toBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        if (is_int($value) || is_float($value)) {
            return (int)$value !== 0;
        }
        return in_array(strtolower(trim((string)$value)), ['1', 'true', 'yes', 'on'], true);
    }
}
