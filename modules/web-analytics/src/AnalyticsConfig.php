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
    public const string SETTING_ZONES = 'web_analytics_zones';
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
     * Parse a multi-zone configuration string (newline-, comma-, or semicolon-separated
     * `zone_id:domain` or bare `zone_id` entries) into a deduplicated, validated zone list.
     *
     * @return list<array{id: string, name: string}>
     */
    public static function parseZonesInput(string $raw): array
    {
        $trimmed = trim($raw);
        if ($trimmed === '') {
            throw new InvalidArgumentException('At least one Cloudflare Zone ID is required.');
        }

        $entries = preg_split('/[\r\n,;]+/', $trimmed);
        if (!is_array($entries)) {
            throw new InvalidArgumentException('Unable to parse Cloudflare zones list.');
        }

        /** @var array<string, array{id: string, name: string}> $byId */
        $byId = [];
        foreach ($entries as $entry) {
            $item = trim($entry);
            if ($item === '') {
                continue;
            }

            if (str_contains($item, ':')) {
                [$rawId, $rawName] = explode(':', $item, 2);
            } elseif (str_contains($item, '=')) {
                [$rawId, $rawName] = explode('=', $item, 2);
            } else {
                $rawId = $item;
                $rawName = '';
            }

            $cleanId = self::validateZoneId($rawId);
            $cleanName = self::validateZoneName($rawName);
            $displayName = $cleanName !== '' ? $cleanName : $cleanId;

            if (!isset($byId[$cleanId])) {
                $byId[$cleanId] = ['id' => $cleanId, 'name' => $displayName];
            } elseif ($cleanName !== '') {
                $byId[$cleanId]['name'] = $cleanName;
            }
        }

        if ($byId === []) {
            throw new InvalidArgumentException('At least one Cloudflare Zone ID is required.');
        }

        return array_values($byId);
    }

    /**
     * Format a normalized zone list into one `zone_id:domain` entry per line for forms.
     *
     * @param list<array{id: string, name: string}> $zones
     */
    public static function formatZonesText(array $zones): string
    {
        $lines = [];
        foreach ($zones as $zone) {
            $id = trim((string)($zone['id'] ?? ''));
            if ($id === '') {
                continue;
            }
            $name = trim((string)($zone['name'] ?? ''));
            $lines[] = ($name !== '' && $name !== $id) ? ($id . ':' . $name) : $id;
        }
        return implode("\n", $lines);
    }

    /**
     * Load internal configuration including decrypted API token (never pass directly to views/JSON).
     *
     * @return array{
     *   configured: bool,
     *   source: string,
     *   zone_id: string,
     *   zone_name: string,
     *   zones: list<array{id: string, name: string}>,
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
        $dbZonesRaw = trim((string)$this->getSetting(self::SETTING_ZONES, ''));
        $dbTokenEnc = trim((string)$this->getSetting(self::SETTING_TOKEN_ENC, ''));
        $dbToken = $dbTokenEnc !== '' ? $this->decryptToken($dbTokenEnc) : '';

        $dbZones = $this->decodeStoredZones($dbZonesRaw, $dbZoneId, $dbZoneName);

        if ($dbZones !== [] && $dbToken !== '') {
            $primary = $dbZones[0];
            return [
                'configured' => true,
                'source' => 'database',
                'zone_id' => $primary['id'],
                'zone_name' => $primary['name'],
                'zones' => $dbZones,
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
                'zones' => $fallback['zones'],
                'api_token' => $fallback['api_token'],
                'has_token' => true,
                'token_mask' => self::maskToken($fallback['api_token']),
            ];
        }

        // 3. Return partial/unconfigured state cleanly.
        return [
            'configured' => false,
            'source' => 'none',
            'zone_id' => $dbZones !== [] ? $dbZones[0]['id'] : $dbZoneId,
            'zone_name' => $dbZones !== [] ? $dbZones[0]['name'] : $dbZoneName,
            'zones' => $dbZones,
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
     *   zones: list<array{id: string, name: string}>,
     *   zones_text: string,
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
            'zones' => $cfg['zones'],
            'zones_text' => self::formatZonesText($cfg['zones']),
            'has_token' => $cfg['has_token'],
            'token_mask' => $cfg['token_mask'],
        ];
    }

    public function isConfigured(): bool
    {
        return $this->load()['configured'];
    }

    /**
     * Save one or more zones and encrypted API token into `App\Core\Setting`.
     * When `$zonesInput` is supplied, parses `zone_id:domain` entries (newline or comma separated)
     * while keeping legacy `web_analytics_zone_id`/`web_analytics_zone_name` synchronized to the first zone.
     * When `$plainToken` is omitted/blank, preserves any existing configured token and encrypts it into DB.
     */
    public function save(
        string $zoneId,
        string $zoneName = '',
        ?string $plainToken = null,
        ?string $zonesInput = null
    ): void {
        if ($zonesInput !== null && trim($zonesInput) !== '') {
            $zones = self::parseZonesInput($zonesInput);
            $primaryId = $zones[0]['id'];
            $primaryName = $zones[0]['name'] !== $primaryId ? $zones[0]['name'] : '';
        } else {
            $primaryId = self::validateZoneId($zoneId);
            $primaryName = self::validateZoneName($zoneName);
            $zones = [[
                'id' => $primaryId,
                'name' => $primaryName !== '' ? $primaryName : $primaryId,
            ]];
        }

        $cleanToken = $plainToken !== null ? trim($plainToken) : '';

        if ($cleanToken === '') {
            $existing = $this->load();
            $cleanToken = $existing['api_token'];
        }
        if ($cleanToken === '') {
            throw new InvalidArgumentException('Cloudflare API token is required.');
        }

        $encryptedToken = $this->encryptToken($cleanToken);
        $zonesJson = json_encode($zones, JSON_UNESCAPED_SLASHES);
        $this->setSetting(self::SETTING_ZONE_ID, $primaryId);
        $this->setSetting(self::SETTING_ZONE_NAME, $primaryName);
        $this->setSetting(self::SETTING_ZONES, is_string($zonesJson) ? $zonesJson : '[]');
        $this->setSetting(self::SETTING_TOKEN_ENC, $encryptedToken);
    }

    /**
     * Clear stored settings (and remove the legacy fallback config file when writable).
     */
    public function clear(bool $removeFallbackFile = true): void
    {
        $this->setSetting(self::SETTING_ZONE_ID, '');
        $this->setSetting(self::SETTING_ZONE_NAME, '');
        $this->setSetting(self::SETTING_ZONES, '');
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
     * Decode stored zones JSON/text with backward-compatible fallback to single `zone_id`.
     *
     * @return list<array{id: string, name: string}>
     */
    private function decodeStoredZones(string $zonesRaw, string $legacyZoneId, string $legacyZoneName): array
    {
        /** @var array<string, array{id: string, name: string}> $byId */
        $byId = [];

        if ($zonesRaw !== '') {
            $decoded = json_decode($zonesRaw, true);
            if (is_array($decoded)) {
                foreach ($decoded as $item) {
                    if (!is_array($item)) {
                        continue;
                    }
                    $id = trim((string)($item['id'] ?? ''));
                    $name = strtolower(trim((string)($item['name'] ?? '')));
                    if ($id === '' || isset($byId[$id])) {
                        continue;
                    }
                    $byId[$id] = ['id' => $id, 'name' => $name !== '' ? $name : $id];
                }
            } else {
                try {
                    foreach (self::parseZonesInput($zonesRaw) as $z) {
                        $byId[$z['id']] = $z;
                    }
                } catch (InvalidArgumentException) {
                    // Ignore malformed legacy text and fall back to single zone_id below.
                }
            }
        }

        if ($byId === []) {
            if ($legacyZoneId !== '') {
                $normName = strtolower(trim($legacyZoneName));
                $byId[$legacyZoneId] = [
                    'id' => $legacyZoneId,
                    'name' => $normName !== '' ? $normName : $legacyZoneId,
                ];
            }
        }

        return array_values($byId);
    }

    /**
     * @return array{
     *   zone_id: string,
     *   zone_name: string,
     *   zones: list<array{id: string, name: string}>,
     *   api_token: string
     * }|null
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

        /** @var array<string, array{id: string, name: string}> $zonesById */
        $zonesById = [];

        if (is_array($raw['zones'] ?? null)) {
            foreach ($raw['zones'] as $key => $val) {
                if (is_array($val)) {
                    $id = trim((string)($val['id'] ?? $val['zone_id'] ?? ''));
                    $name = strtolower(trim((string)($val['name'] ?? $val['zone_name'] ?? '')));
                    if ($id !== '' && !isset($zonesById[$id])) {
                        $zonesById[$id] = ['id' => $id, 'name' => $name !== '' ? $name : $id];
                    }
                } elseif (is_string($val)) {
                    $id = trim($val);
                    $name = is_string($key) ? strtolower(trim($key)) : '';
                    if ($id !== '' && !isset($zonesById[$id])) {
                        $zonesById[$id] = ['id' => $id, 'name' => $name !== '' ? $name : $id];
                    }
                }
            }
        }

        $zoneId = trim((string)($raw['zone_id'] ?? ''));
        $zoneName = strtolower(trim((string)($raw['zone_name'] ?? '')));
        if ($zoneId !== '' && !isset($zonesById[$zoneId])) {
            $zonesById = array_merge(
                [$zoneId => ['id' => $zoneId, 'name' => $zoneName !== '' ? $zoneName : $zoneId]],
                $zonesById
            );
        }

        if ($zonesById === []) {
            return null;
        }

        $zones = array_values($zonesById);
        return [
            'zone_id' => $zones[0]['id'],
            'zone_name' => $zones[0]['name'],
            'zones' => $zones,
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
