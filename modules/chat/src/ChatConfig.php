<?php

declare(strict_types=1);

namespace WalkaboutExt\Chat;

use App\Core\Config;
use App\Core\Crypto;
use App\Core\Database;
use App\Core\ExtensionLoader;
use App\Core\Json;
use App\Core\Setting;
use Closure;
use InvalidArgumentException;

/**
 * Configuration and signaling probe helper for the Walkabout Chat module.
 *
 * Security invariants:
 * - TURN shared secrets are encrypted at rest via `App\Core\Crypto` (`chat_turn_secret_enc`)
 *   and never exposed in plaintext to views, JSON payloads, or CLI status output.
 * - Binary and file probes check `ExtensionLoader::isPathAllowedByOpenBasedir()` first so
 *   PHP-FPM `open_basedir` pools never emit warnings.
 * - HTTP probes release cURL handles via `unset($ch)` for PHP 8.5 compatibility.
 */
final class ChatConfig
{
    public const string SETTING_COOEE_URL = 'chat_cooee_url';
    public const string SETTING_STUN_URL = 'chat_stun_url';
    public const string SETTING_TURN_URL = 'chat_turn_url';
    public const string SETTING_TURN_SECRET_ENC = 'chat_turn_secret_enc';
    public const string CRYPTO_CONTEXT = 'chat-turn-secret';

    /** @var (Closure(string, int, int): array{status: int, body: string, error: string, latency_ms: int})|null */
    private ?Closure $httpProbe;

    /**
     * @param (Closure(string, int, int): array{status: int, body: string, error: string, latency_ms: int})|null $httpProbe
     */
    public function __construct(?Closure $httpProbe = null)
    {
        $this->httpProbe = $httpProbe;
    }

    /**
     * Normalize a Cooee signaling URL (`ws://` or `wss://`). Empty string clears configuration.
     */
    public static function normalizeCooeeUrl(string $raw): string
    {
        $clean = trim($raw);
        if ($clean === '') {
            return '';
        }
        if (preg_match('/[\x00-\x1F\x7F\s]/', $clean) === 1) {
            throw new InvalidArgumentException('Cooee URL cannot contain whitespace or control characters.', 422);
        }

        $lower = strtolower($clean);
        if (str_starts_with($lower, 'http://')) {
            $clean = 'ws://' . substr($clean, 7);
        } elseif (str_starts_with($lower, 'https://')) {
            $clean = 'wss://' . substr($clean, 8);
        } elseif (!str_starts_with($lower, 'ws://') && !str_starts_with($lower, 'wss://')) {
            throw new InvalidArgumentException('Cooee signaling URL must start with ws:// or wss://.', 422);
        }

        $parts = parse_url($clean);
        if (!is_array($parts) || empty($parts['host'])) {
            throw new InvalidArgumentException('Cooee signaling URL is missing a valid host.', 422);
        }

        $path = (string)($parts['path'] ?? '');
        if ($path === '' || $path === '/') {
            return rtrim($clean, '/') . '/ws';
        }
        return rtrim($clean, '/');
    }

    /**
     * Normalize an optional WebRTC STUN URL (`stun:` or `stuns:`). Empty string clears configuration.
     */
    public static function normalizeStunUrl(string $raw): string
    {
        $clean = trim($raw);
        if ($clean === '') {
            return '';
        }
        if (preg_match('/[\x00-\x1F\x7F\s]/', $clean) === 1) {
            throw new InvalidArgumentException('STUN URL cannot contain whitespace or control characters.', 422);
        }

        $lower = strtolower($clean);
        if (!str_starts_with($lower, 'stun:') && !str_starts_with($lower, 'stuns:')) {
            throw new InvalidArgumentException('STUN URL must start with stun: or stuns:.', 422);
        }
        return $clean;
    }

    /**
     * Normalize an optional WebRTC TURN/STUN URL. Empty string clears configuration.
     */
    public static function normalizeTurnUrl(string $raw): string
    {
        $clean = trim($raw);
        if ($clean === '') {
            return '';
        }
        if (preg_match('/[\x00-\x1F\x7F\s]/', $clean) === 1) {
            throw new InvalidArgumentException('TURN URL cannot contain whitespace or control characters.', 422);
        }

        $lower = strtolower($clean);
        $allowed = ['turn:', 'turns:', 'stun:', 'stuns:', 'http://', 'https://'];
        $ok = false;
        foreach ($allowed as $prefix) {
            if (str_starts_with($lower, $prefix)) {
                $ok = true;
                break;
            }
        }
        if (!$ok) {
            throw new InvalidArgumentException(
                'TURN URL must start with turn:, turns:, stun:, stuns:, http://, or https://.',
                422
            );
        }
        return $clean;
    }

    /**
     * Derive the Cooee HTTP `/health` endpoint from a `ws://` or `wss://` signaling URL.
     */
    public static function deriveHealthUrl(string $wsUrl): string
    {
        $trimmed = trim($wsUrl);
        if ($trimmed === '') {
            return '';
        }
        $parts = parse_url($trimmed);
        if (!is_array($parts) || empty($parts['host'])) {
            return '';
        }
        $scheme = strtolower((string)($parts['scheme'] ?? 'ws')) === 'wss' ? 'https' : 'http';
        $host = (string)$parts['host'];
        $port = isset($parts['port']) ? ':' . (int)$parts['port'] : '';
        return $scheme . '://' . $host . $port . '/health';
    }

    public function getCooeeUrl(): string
    {
        $fromSetting = $this->readSetting(self::SETTING_COOEE_URL);
        if ($fromSetting !== '') {
            return $fromSetting;
        }
        $fileCfg = $this->loadPhpConfigFile('chat.php');
        $fromFile = is_array($fileCfg) ? trim((string)($fileCfg['signaling_url'] ?? '')) : '';
        return $fromFile;
    }

    public function getStunUrl(): string
    {
        return $this->readSetting(self::SETTING_STUN_URL);
    }

    public function getTurnUrl(): string
    {
        return $this->readSetting(self::SETTING_TURN_URL);
    }

    public function hasTurnSecret(): bool
    {
        if ($this->readSetting(self::SETTING_TURN_SECRET_ENC) !== '') {
            return true;
        }
        $cfCfg = $this->loadPhpConfigFile('cloudflare_turn.php');
        return is_array($cfCfg) && trim((string)($cfCfg['turn_api_token'] ?? '')) !== '';
    }

    public function getTurnSecret(): string
    {
        $enc = $this->readSetting(self::SETTING_TURN_SECRET_ENC);
        if ($enc !== '') {
            try {
                $plain = Crypto::decrypt($enc, self::CRYPTO_CONTEXT);
                if ($plain !== null && $plain !== '') {
                    return $plain;
                }
            } catch (\Throwable) {
                return '';
            }
        }
        $cfCfg = $this->loadPhpConfigFile('cloudflare_turn.php');
        if (is_array($cfCfg)) {
            return trim((string)($cfCfg['turn_api_token'] ?? ''));
        }
        return '';
    }

    /**
     * Persist Cooee, STUN, and TURN settings in `App\Core\Setting` with encrypted TURN secret.
     *
     * @return array{configured: bool, online: bool, ws_url: string, stun_configured: bool, stun_url: string, turn_configured: bool, turn_url: string}
     */
    public function saveSettings(
        string $cooeeUrl,
        string $turnUrl,
        ?string $turnSecret = null,
        bool $clearTurnSecret = false,
        ?string $stunUrl = null
    ): array {
        $normCooee = self::normalizeCooeeUrl($cooeeUrl);
        $normTurn = self::normalizeTurnUrl($turnUrl);
        $normStun = $stunUrl !== null ? self::normalizeStunUrl($stunUrl) : null;

        Setting::set(self::SETTING_COOEE_URL, $normCooee);
        Setting::set(self::SETTING_TURN_URL, $normTurn);
        if ($normStun !== null) {
            Setting::set(self::SETTING_STUN_URL, $normStun);
        }

        if ($clearTurnSecret) {
            Setting::set(self::SETTING_TURN_SECRET_ENC, '');
        } elseif ($turnSecret !== null && trim($turnSecret) !== '') {
            $enc = Crypto::encrypt(trim($turnSecret), self::CRYPTO_CONTEXT);
            Setting::set(self::SETTING_TURN_SECRET_ENC, $enc);
        }

        return $this->cooeeStatus(false);
    }

    /**
     * Return Cooee, STUN, and TURN configuration plus optional live `/health` status.
     *
     * @return array{configured: bool, online: bool, ws_url: string, stun_configured: bool, stun_url: string, turn_configured: bool, turn_url: string}
     */
    public function cooeeStatus(bool $probe = true): array
    {
        $wsUrl = $this->getCooeeUrl();
        $stunUrl = $this->getStunUrl();
        $turnUrl = $this->getTurnUrl();
        $configured = $wsUrl !== '';
        $stunConfigured = $stunUrl !== '';
        $turnConfigured = $turnUrl !== '' || $this->hasTurnSecret();
        $online = false;

        if ($configured && $probe) {
            $result = $this->probeCooee($wsUrl);
            $online = $result['online'];
        }

        return [
            'configured' => $configured,
            'online' => $online,
            'ws_url' => $wsUrl,
            'stun_configured' => $stunConfigured,
            'stun_url' => $stunUrl,
            'turn_configured' => $turnConfigured,
            'turn_url' => $turnUrl,
        ];
    }

    /**
     * Probe Cooee HTTP `/health` endpoint safely with bounded timeouts.
     *
     * @return array{online: bool, health_url: string, status_code: int, latency_ms: ?int, version: ?string, error: ?string}
     */
    public function probeCooee(string $wsUrl): array
    {
        $healthUrl = self::deriveHealthUrl($wsUrl);
        if ($healthUrl === '') {
            return [
                'online' => false,
                'health_url' => '',
                'status_code' => 0,
                'latency_ms' => null,
                'version' => null,
                'error' => 'Signaling URL is not configured.',
            ];
        }

        $res = $this->performHttpGet($healthUrl, 1, 2);
        if ($res['error'] !== '') {
            return [
                'online' => false,
                'health_url' => $healthUrl,
                'status_code' => $res['status'],
                'latency_ms' => $res['latency_ms'],
                'version' => null,
                'error' => $res['error'],
            ];
        }

        $online = $res['status'] >= 200 && $res['status'] < 300;
        $data = $res['body'] !== '' ? Json::decodeArray($res['body']) : [];
        $version = isset($data['version']) && is_string($data['version']) ? $data['version'] : null;

        return [
            'online' => $online,
            'health_url' => $healthUrl,
            'status_code' => $res['status'],
            'latency_ms' => $res['latency_ms'],
            'version' => $version,
            'error' => $online ? null : ('HTTP ' . $res['status']),
        ];
    }

    /**
     * Build WebRTC ICE server entries from configured STUN/TURN URLs (never exposes raw secrets).
     *
     * @return list<array<string, mixed>>
     */
    public function buildIceServers(int $userId, int $expiresAt): array
    {
        $iceServers = [];
        $stunUrl = $this->getStunUrl();
        if ($stunUrl !== '') {
            $iceServers[] = ['urls' => [$stunUrl]];
        }

        $turnUrl = $this->getTurnUrl();
        if ($turnUrl !== '') {
            $entry = ['urls' => [$turnUrl]];
            $turnSecret = $this->getTurnSecret();
            if ($turnSecret !== '') {
                // RFC/coturn time-limited REST credential format (username = expiry:uid, credential = base64(HMAC-SHA1))
                $turnUser = ($expiresAt + 3300) . ':' . $userId;
                $entry['username'] = $turnUser;
                $entry['credential'] = base64_encode(hash_hmac('sha1', $turnUser, $turnSecret, true));
            }
            $iceServers[] = $entry;
        }

        return $iceServers;
    }

    /**
     * Build safe client WebRTC call configuration for `GET /api/calls/config`.
     *
     * @return array<string, mixed>
     */
    public function buildClientCallConfig(int $userId, bool $canCall): array
    {
        $status = $this->cooeeStatus(false);
        $expiresAt = time() + 300;
        return [
            'configured' => $status['configured'],
            'can_call' => $canCall && $status['configured'],
            'ws_url' => $status['ws_url'],
            'stun_configured' => $status['stun_configured'],
            'stun_url' => $status['stun_url'],
            'turn_configured' => $status['turn_configured'],
            'ice_servers' => $this->buildIceServers($userId, $expiresAt),
        ];
    }

    /**
     * Build WebRTC signaling room metadata for an initiated or joined call (never exposes raw secrets).
     *
     * @return array<string, mixed>
     */
    public function buildSignalingPayload(int $callId, int $threadId, int $userId, string $callType): array
    {
        $status = $this->cooeeStatus(false);
        $room = 'chat-thread-' . $threadId . '-call-' . $callId;
        $expiresAt = time() + 300;

        $ticket = null;
        try {
            $payload = $room . ':' . $userId . ':' . $expiresAt;
            $ticket = $expiresAt . '.' . Crypto::hmac($payload, 'chat-cooee-ticket');
        } catch (\Throwable) {
            // App secret key may be unset in minimal dev setups; omit ticket gracefully.
            $ticket = null;
        }

        return [
            'room' => $room,
            'ws_url' => $status['ws_url'],
            'call_type' => $callType,
            'configured' => $status['configured'],
            'stun_configured' => $status['stun_configured'],
            'turn_configured' => $status['turn_configured'],
            'ice_servers' => $this->buildIceServers($userId, $expiresAt),
            'ticket' => $ticket,
            'expires_at' => gmdate('Y-m-d\TH:i:s\Z', $expiresAt),
        ];
    }

    /**
     * Locate the `cooee` binary safely without triggering `open_basedir` warnings.
     */
    public static function findCooeeBinary(): string
    {
        $isWin = PHP_OS_FAMILY === 'Windows';
        $candidates = $isWin ? ['cooee.exe', 'cooee'] : ['cooee'];
        $dirs = explode(PATH_SEPARATOR, (string)getenv('PATH'));
        if (!$isWin) {
            $dirs = array_merge(['/usr/local/bin', '/usr/bin', '/bin'], $dirs);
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
                if (!ExtensionLoader::isPathAllowedByOpenBasedir($full)) {
                    continue;
                }
                if (is_file($full) && ($isWin || is_executable($full))) {
                    return $full;
                }
            }
        }
        return '';
    }

    private function readSetting(string $key): string
    {
        if (!Database::isConnected()) {
            return '';
        }
        try {
            $val = Setting::get($key, '');
            return is_scalar($val) ? trim((string)$val) : '';
        } catch (\Throwable) {
            return '';
        }
    }

    /**
     * @return array<string, mixed>|null
     */
    private function loadPhpConfigFile(string $relative): ?array
    {
        try {
            $path = Config::configPath($relative);
        } catch (\Throwable) {
            return null;
        }
        if ($path === '' || !ExtensionLoader::isPathAllowedByOpenBasedir($path) || !is_file($path)) {
            return null;
        }
        $loaded = require $path;
        return is_array($loaded) ? $loaded : null;
    }

    /**
     * @return array{status: int, body: string, error: string, latency_ms: int}
     */
    private function performHttpGet(string $url, int $connectTimeout, int $timeout): array
    {
        if ($this->httpProbe !== null) {
            return ($this->httpProbe)($url, $connectTimeout, $timeout);
        }

        if (!function_exists('curl_init')) {
            return [
                'status' => 0,
                'body' => '',
                'error' => 'PHP cURL extension is unavailable.',
                'latency_ms' => 0,
            ];
        }

        $start = microtime(true);
        $ch = curl_init($url);
        if ($ch === false) {
            return [
                'status' => 0,
                'body' => '',
                'error' => 'Failed to initialize HTTP probe.',
                'latency_ms' => 0,
            ];
        }

        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_FOLLOWLOCATION => false,
            CURLOPT_CONNECTTIMEOUT => max(1, $connectTimeout),
            CURLOPT_TIMEOUT => max(1, $timeout),
            CURLOPT_HTTPHEADER => ['Accept: application/json'],
        ]);

        $body = curl_exec($ch);
        $errno = curl_errno($ch);
        $err = $errno !== 0 ? curl_error($ch) : '';
        $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
        // Release cURL handle cleanly via unset for PHP 8.5 compatibility.
        unset($ch);

        $latencyMs = (int)round((microtime(true) - $start) * 1000);
        return [
            'status' => $status,
            'body' => is_string($body) ? $body : '',
            'error' => $err,
            'latency_ms' => $latencyMs,
        ];
    }
}
