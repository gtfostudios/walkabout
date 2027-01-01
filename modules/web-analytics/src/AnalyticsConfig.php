<?php

declare(strict_types=1);

namespace WalkaboutExt\WebAnalytics;

use App\Core\Config;
use App\Core\Crypto;
use App\Core\Setting;
use Closure;
use InvalidArgumentException;

/**
 * Configuration store for Cloudflare Web Analytics.
 *
 * Reads credentials from `App\Core\Setting` with `App\Core\Crypto` AEAD encryption for
 * the API token, falling back to `config/cloudflare_analytics.php` when DB settings are
 * unset. Never persists plaintext tokens in the database or exposes tokens in public state.
 */
final class AnalyticsConfig
{
    public const string SETTING_ZONE_ID = 'web_analytics_zone_id';
    public const string SETTING_ZONE_NAME = 'web_analytics_zone_name';
    public const string SETTING_TOKEN_ENC = 'web_analytics_api_token_enc';
    public const string TOKEN_CRYPTO_CONTEXT = 'web-analytics-cf-token';

    /** @var (Closure(string, mixed): mixed)|null */
    private ?Closure $settingGetter;

    /** @var (Closure(string, string): void)|null */
    private ?Closure $settingSetter;

    private ?string $fallbackFilePath;
    private string $tokenContext;

    /**
     * @param (Closure(string, mixed): mixed)|null $settingGetter
     * @param (Closure(string, string): void)|null $settingSetter
     */
    public function __construct(
        ?Closure $settingGetter = null,
        ?Closure $settingSetter = null,
        ?string $fallbackFilePath = null,
        string $tokenContext = self::TOKEN_CRYPTO_CONTEXT
    ) {
        $this->settingGetter = $settingGetter;
        $this->settingSetter = $settingSetter;
        $this->fallbackFilePath = $fallbackFilePath;
        $this->tokenContext = $tokenContext;
    }

    /**
     * Encrypt a plaintext Cloudflare API token via Walkabout Core AEAD Crypto.
     */
    public function encryptToken(string $plainToken): string
    {
        $trimmed = trim($plainToken);
        if ($trimmed === '') {
            return '';
        }
        return Crypto::encrypt($trimmed, $this->tokenContext);
    }

    /**
     * Decrypt a stored Cloudflare API token envelope.
     */
    public function decryptToken(string $encryptedToken): string
    {
        $trimmed = trim($encryptedToken);
        if ($trimmed === '') {
            return '';
        }
        $plain = Crypto::decrypt($trimmed, $this->tokenContext);
        if ($plain === null && $this->tokenContext !== 'default') {
            $plain = Crypto::decrypt($trimmed);
        }
        return $plain ?? '';
    }

    /**
     * Return a masked display string for an API token without revealing secret material.
     */
    public static function maskToken(string $plainToken): string
    {
        $trimmed = trim($plainToken);
        if ($trimmed === '') {
            return '';
        }
        if (strlen($trimmed) >= 8) {
            return '****' . substr($trimmed, -4);
        }
        return '****';
    }

    /**
     * Validate and normalize a Cloudflare Zone ID.
     */
    public static function validateZoneId(string $zoneId): string
    {
        $clean = trim($zoneId);
        if ($clean === '') {
            throw new InvalidArgumentException('Cloudflare Zone ID is required.');
        }
        if (!preg_match('/^[A-Za-z0-9_-]{8,64}$/', $clean)) {
            throw new InvalidArgumentException('Cloudflare Zone ID must be 8 to 64 alphanumeric characters.');
        }
        return $clean;
    }

    /**
     * Validate and normalize an optional human-readable zone label or hostname.
     */
    public static function validateZoneName(string $zoneName): string
    {
        $clean = strtolower(trim($zoneName));
        if ($clean === '') {
            return '';
        }
        if (strlen($clean) > 253 || !preg_match('/^[a-z0-9._-]+$/', $clean)) {
            throw new InvalidArgumentException('Zone name may only contain letters, digits, dots, hyphens, and underscores.');
        }
        return $clean;
    }

    /**
     * Load internal configuration including decrypted API token (never pass directly to views/JSON).
     *
     * @return array{
     *   configured: bool,
     *   source: string,
     *   zone_id: string,
     *   zone_name: string,
     *   api_token: string,
     *   has_token: bool,
     *   token_mask: string
     * }
     */
    public function load(): array
    {
        // 1. Prefer encrypted settings stored in App\Core\Setting.
        $dbZoneId = trim((string)$this->getSetting(self::SETTING_ZONE_ID, ''));
        $dbZoneName = trim((string)$this->getSetting(self::SETTING_ZONE_NAME, ''));
        $dbTokenEnc = trim((string)$this->getSetting(self::SETTING_TOKEN_ENC, ''));
        $dbToken = $dbTokenEnc !== '' ? $this->decryptToken($dbTokenEnc) : '';

        if ($dbZoneId !== '' && $dbToken !== '') {
            return [
                'configured' => true,
                'source' => 'database',
                'zone_id' => $dbZoneId,
                'zone_name' => $dbZoneName !== '' ? $dbZoneName : $dbZoneId,
                'api_token' => $dbToken,
                'has_token' => true,
                'token_mask' => self::maskToken($dbToken),
            ];
        }

        // 2. Fall back to config/cloudflare_analytics.php if present and readable.
        $fallback = $this->loadFallbackFile();
        if ($fallback !== null) {
            return [
                'configured' => true,
                'source' => 'config_file',
                'zone_id' => $fallback['zone_id'],
                'zone_name' => $fallback['zone_name'],
                'api_token' => $fallback['api_token'],
                'has_token' => true,
                'token_mask' => self::maskToken($fallback['api_token']),
            ];
        }

        // 3. Return partial/unconfigured state cleanly.
        return [
            'configured' => false,
            'source' => 'none',
            'zone_id' => $dbZoneId,
            'zone_name' => $dbZoneName,
            'api_token' => '',
            'has_token' => $dbToken !== '',
            'token_mask' => self::maskToken($dbToken),
        ];
    }

    /**
     * Safe configuration summary stripped of plaintext and ciphertext tokens for HTML views and JSON.
     *
     * @return array{
     *   configured: bool,
     *   source: string,
     *   zone_id: string,
     *   zone_name: string,
     *   has_token: bool,
     *   token_mask: string
     * }
     */
    public function publicState(): array
    {
        $cfg = $this->load();
        return [
            'configured' => $cfg['configured'],
            'source' => $cfg['source'],
            'zone_id' => $cfg['zone_id'],
            'zone_name' => $cfg['zone_name'],
            'has_token' => $cfg['has_token'],
            'token_mask' => $cfg['token_mask'],
        ];
    }

    public function isConfigured(): bool
    {
        return $this->load()['configured'];
    }

    /**
     * Save Zone ID, optional Zone Name, and encrypted API token into `App\Core\Setting`.
     * When `$plainToken` is omitted/blank, preserves any existing configured token and encrypts it into DB.
     */
    public function save(string $zoneId, string $zoneName = '', ?string $plainToken = null): void
    {
        $cleanZoneId = self::validateZoneId($zoneId);
        $cleanZoneName = self::validateZoneName($zoneName);
        $cleanToken = $plainToken !== null ? trim($plainToken) : '';

        if ($cleanToken === '') {
            $existing = $this->load();
            $cleanToken = $existing['api_token'];
        }
        if ($cleanToken === '') {
            throw new InvalidArgumentException('Cloudflare API token is required.');
        }

        $encryptedToken = $this->encryptToken($cleanToken);
        $this->setSetting(self::SETTING_ZONE_ID, $cleanZoneId);
        $this->setSetting(self::SETTING_ZONE_NAME, $cleanZoneName);
        $this->setSetting(self::SETTING_TOKEN_ENC, $encryptedToken);
    }

    /**
     * Clear stored settings (and remove the legacy fallback config file when writable).
     */
    public function clear(bool $removeFallbackFile = true): void
    {
        $this->setSetting(self::SETTING_ZONE_ID, '');
        $this->setSetting(self::SETTING_ZONE_NAME, '');
        $this->setSetting(self::SETTING_TOKEN_ENC, '');

        if ($removeFallbackFile) {
            $path = $this->fallbackPath();
            if ($path !== '' && is_file($path) && is_writable($path)) {
                @unlink($path);
            }
        }
    }

    public function fallbackPath(): string
    {
        if ($this->fallbackFilePath !== null) {
            return $this->fallbackFilePath;
        }
        return Config::configPath('cloudflare_analytics.php');
    }

    /**
     * @return array{zone_id: string, zone_name: string, api_token: string}|null
     */
    private function loadFallbackFile(): ?array
    {
        $path = $this->fallbackPath();
        if ($path === '' || !is_file($path) || !is_readable($path)) {
            return null;
        }

        $raw = require $path;
        if (!is_array($raw)) {
            return null;
        }

        $token = trim((string)($raw['api_token'] ?? ''));
        if ($token === '') {
            return null;
        }

        $zoneId = trim((string)($raw['zone_id'] ?? ''));
        $zoneName = trim((string)($raw['zone_name'] ?? ''));

        if ($zoneId === '' && is_array($raw['zones'] ?? null) && $raw['zones'] !== []) {
            $firstKey = array_key_first($raw['zones']);
            if ($firstKey !== null) {
                $zoneId = trim((string)$raw['zones'][$firstKey]);
                if ($zoneName === '' && is_string($firstKey)) {
                    $zoneName = trim($firstKey);
                }
            }
        }

        if ($zoneId === '') {
            return null;
        }

        return [
            'zone_id' => $zoneId,
            'zone_name' => $zoneName !== '' ? strtolower($zoneName) : $zoneId,
            'api_token' => $token,
        ];
    }

    private function getSetting(string $key, mixed $default = null): mixed
    {
        if ($this->settingGetter !== null) {
            return ($this->settingGetter)($key, $default);
        }
        return Setting::get($key, $default);
    }

    private function setSetting(string $key, string $value): void
    {
        if ($this->settingSetter !== null) {
            ($this->settingSetter)($key, $value);
            return;
        }
        Setting::set($key, $value);
    }
}
