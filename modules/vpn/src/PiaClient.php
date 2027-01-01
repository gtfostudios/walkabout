<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn;

use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * Native Private Internet Access (PIA) WireGuard provisioning client.
 *
 * Orchestrates PIA's documented 3-step WireGuard flow:
 * 1. Fetch a 24-hour auth token (`POST /api/client/v2/token`).
 * 2. Discover WireGuard-enabled regions (`GET /vpninfo/servers/v6`, stripping trailing signature).
 * 3. Register an ephemeral Curve25519 public key against the region's WG endpoint on port 1337
 *    pinned to PIA's bundled RSA-4096 CA certificate via `CURLOPT_RESOLVE` + `CURLOPT_CAINFO`.
 */
final class PiaClient
{
    public const string TOKEN_URL = 'https://www.privateinternetaccess.com/api/client/v2/token';
    public const string SERVERS_URL = 'https://serverlist.piaservers.net/vpninfo/servers/v6';
    public const int WG_API_PORT = 1337;
    private const int TOKEN_TTL_SECONDS = 86400;
    private const string USER_AGENT = 'walkabout-vpn-pia/0.3';

    /**
     * Official PIA RSA-4096 root CA (`ca.rsa.4096.crt` from pia-foss/manual-connections)
     * used to verify per-node WireGuard `:1337/addKey` TLS handshakes without disabling TLS verification.
     */
    public const string PIA_CA_CERT_PEM = <<<'PEM'
-----BEGIN CERTIFICATE-----
MIIHqzCCBZOgAwIBAgIJAJ0u+vODZJntMA0GCSqGSIb3DQEBDQUAMIHoMQswCQYD
VQQGEwJVUzELMAkGA1UECBMCQ0ExEzARBgNVBAcTCkxvc0FuZ2VsZXMxIDAeBgNV
BAoTF1ByaXZhdGUgSW50ZXJuZXQgQWNjZXNzMSAwHgYDVQQLExdQcml2YXRlIElu
dGVybmV0IEFjY2VzczEgMB4GA1UEAxMXUHJpdmF0ZSBJbnRlcm5ldCBBY2Nlc3Mx
IDAeBgNVBCkTF1ByaXZhdGUgSW50ZXJuZXQgQWNjZXNzMS8wLQYJKoZIhvcNAQkB
FiBzZWN1cmVAcHJpdmF0ZWludGVybmV0YWNjZXNzLmNvbTAeFw0xNDA0MTcxNzQw
MzNaFw0zNDA0MTIxNzQwMzNaMIHoMQswCQYDVQQGEwJVUzELMAkGA1UECBMCQ0Ex
EzARBgNVBAcTCkxvc0FuZ2VsZXMxIDAeBgNVBAoTF1ByaXZhdGUgSW50ZXJuZXQg
QWNjZXNzMSAwHgYDVQQLExdQcml2YXRlIEludGVybmV0IEFjY2VzczEgMB4GA1UE
AxMXUHJpdmF0ZSBJbnRlcm5ldCBBY2Nlc3MxIDAeBgNVBCkTF1ByaXZhdGUgSW50
ZXJuZXQgQWNjZXNzMS8wLQYJKoZIhvcNAQkBFiBzZWN1cmVAcHJpdmF0ZWludGVy
bmV0YWNjZXNzLmNvbTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALVk
hjumaqBbL8aSgj6xbX1QPTfTd1qHsAZd2B97m8Vw31c/2yQgZNf5qZY0+jOIHULN
De4R9TIvyBEbvnAg/OkPw8n/+ScgYOeH876VUXzjLDBnDb8DLr/+w9oVsuDeFJ9K
V2UFM1OYX0SnkHnrYAN2QLF98ESK4NCSU01h5zkcgmQ+qKSfA9Ny0/UpsKPBFqsQ
25NvjDWFhCpeqCHKUJ4Be27CDbSl7lAkBuHMPHJs8f8xPgAbHRXZOxVCpayZ2SND
fCwsnGWpWFoMGvdMbygngCn6jA/W1VSFOlRlfLuuGe7QFfDwA0jaLCxuWt/BgZyl
p7tAzYKR8lnWmtUCPm4+BtjyVDYtDCiGBD9Z4P13RFWvJHw5aapx/5W/CuvVyI7p
Kwvc2IT+KPxCUhH1XI8ca5RN3C9NoPJJf6qpg4g0rJH3aaWkoMRrYvQ+5PXXYUzj
tRHImghRGd/ydERYoAZXuGSbPkm9Y/p2X8unLcW+F0xpJD98+ZI+tzSsI99Zs5wi
jSUGYr9/j18KHFTMQ8n+1jauc5bCCegN27dPeKXNSZ5riXFL2XX6BkY68y58UaNz
meGMiUL9BOV1iV+PMb7B7PYs7oFLjAhh0EdyvfHkrh/ZV9BEhtFa7yXp8XR0J6vz
1YV9R6DYJmLjOEbhU8N0gc3tZm4Qz39lIIG6w3FDAgMBAAGjggFUMIIBUDAdBgNV
HQ4EFgQUrsRtyWJftjpdRM0+925Y6Cl08SUwggEfBgNVHSMEggEWMIIBEoAUrsRt
yWJftjpdRM0+925Y6Cl08SWhge6kgeswgegxCzAJBgNVBAYTAlVTMQswCQYDVQQI
EwJDQTETMBEGA1UEBxMKTG9zQW5nZWxlczEgMB4GA1UEChMXUHJpdmF0ZSBJbnRl
cm5ldCBBY2Nlc3MxIDAeBgNVBAsTF1ByaXZhdGUgSW50ZXJuZXQgQWNjZXNzMSAw
HgYDVQQDExdQcml2YXRlIEludGVybmV0IEFjY2VzczEgMB4GA1UEKRMXUHJpdmF0
ZSBJbnRlcm5ldCBBY2Nlc3MxLzAtBgkqhkiG9w0BCQEWIHNlY3VyZUBwcml2YXRl
aW50ZXJuZXRhY2Nlc3MuY29tggkAnS7684Nkme0wDAYDVR0TBAUwAwEB/zANBgkq
hkiG9w0BAQ0FAAOCAgEAJsfhsPk3r8kLXLxY+v+vHzbr4ufNtqnL9/1Uuf8NrsCt
pXAoyZ0YqfbkWx3NHTZ7OE9ZRhdMP/RqHQE1p4N4Sa1nZKhTKasV6KhHDqSCt/dv
Em89xWm2MVA7nyzQxVlHa9AkcBaemcXEiyT19XdpiXOP4Vhs+J1R5m8zQOxZlV1G
tF9vsXmJqWZpOVPmZ8f35BCsYPvv4yMewnrtAC8PFEK/bOPeYcKN50bol22QYaZu
LfpkHfNiFTnfMh8sl/ablPyNY7DUNiP5DRcMdIwmfGQxR5WEQoHL3yPJ42LkB5zs
6jIm26DGNXfwura/mi105+ENH1CaROtRYwkiHb08U6qLXXJz80mWJkT90nr8Asj3
5xN2cUppg74nG3YVav/38P48T56hG1NHbYF5uOCske19F6wi9maUoto/3vEr0rnX
JUp2KODmKdvBI7co245lHBABWikk8VfejQSlCtDBXn644ZMtAdoxKNfR2WTFVEwJ
iyd1Fzx0yujuiXDROLhISLQDRjVVAvawrAtLZWYK31bY7KlezPlQnl/D9Asxe85l
8jO5+0LdJ6VyOs/Hd4w52alDW/MFySDZSfQHMTIc30hLBJ8OnCEIvluVQQ2UQvoW
+no177N9L2Y+M9TcTA62ZyMXShHQGeh20rb4kK8f+iFX8NxtdHVSkxMEFSfDDyQ=
-----END CERTIFICATE-----
PEM;

    /** @var (Closure(string, string, array<string, mixed>): mixed)|null */
    private ?Closure $httpClient;

    private string $caCertPem;
    private int $timeoutSeconds;

    /**
     * @param (Closure(string, string, array<string, mixed>): mixed)|null $httpClient
     *        Optional HTTP transport override for deterministic unit tests.
     *        Signature: `fn(string $method, string $url, array $options): array{status: int, body: string}`
     * @param ?string $caCertPem Optional custom CA PEM override (defaults to bundled PIA RSA-4096 CA).
     * @param int $timeoutSeconds Bounded per-request timeout in seconds.
     */
    public function __construct(
        ?Closure $httpClient = null,
        ?string $caCertPem = null,
        int $timeoutSeconds = 15
    ) {
        $this->httpClient = $httpClient;
        $this->caCertPem = ($caCertPem !== null && trim($caCertPem) !== '')
            ? trim($caCertPem)
            : self::PIA_CA_CERT_PEM;
        $this->timeoutSeconds = max(3, min(60, $timeoutSeconds));
    }

    /**
     * Authenticate with PIA and obtain a 24-hour API token.
     *
     * @return array{token: string, expires_at: string}
     */
    public function fetchToken(string $username, string $password): array
    {
        $user = trim($username);
        if ($user === '' || $password === '') {
            throw new InvalidArgumentException('PIA username and password are required.', 422);
        }

        $resp = $this->httpRequest('POST', self::TOKEN_URL, [
            'form' => [
                'username' => $user,
                'password' => $password,
            ],
        ]);

        if ($resp['status'] < 200 || $resp['status'] >= 300) {
            throw new RuntimeException(
                'PIA authentication failed (HTTP ' . $resp['status'] . '). Check your PIA username and password.',
                502
            );
        }

        $decoded = self::decodeJsonObject($resp['body'], 'PIA token response');
        $token = trim((string)($decoded['token'] ?? ''));
        if ($token === '') {
            throw new RuntimeException('PIA token response did not contain a valid token.', 502);
        }

        $expiresAt = trim((string)($decoded['expires_at'] ?? ''));
        if ($expiresAt === '' || strtotime($expiresAt) === false) {
            $expiresAt = gmdate('Y-m-d\TH:i:s\Z', time() + self::TOKEN_TTL_SECONDS);
        }

        return [
            'token' => $token,
            'expires_at' => $expiresAt,
        ];
    }

    /**
     * Fetch PIA's v6 server list and return WireGuard-capable regions.
     *
     * PIA appends a blank line followed by a base64 signature after the JSON payload;
     * this method strips the signature cleanly before JSON decoding.
     *
     * @return list<array{
     *     id: string,
     *     name: string,
     *     country: string,
     *     wg_ip: string,
     *     wg_cn: string,
     *     meta_ip: string,
     *     meta_cn: string
     * }>
     */
    public function fetchRegions(): array
    {
        $resp = $this->httpRequest('GET', self::SERVERS_URL, []);
        if ($resp['status'] < 200 || $resp['status'] >= 300) {
            throw new RuntimeException('Failed to fetch PIA server list (HTTP ' . $resp['status'] . ').', 502);
        }

        // Strip trailing PIA signature after the first blank line (`\n\n` or `\r\n\r\n`)
        $parts = preg_split('/\r?\n\r?\n/', trim($resp['body']), 2);
        $jsonBody = is_array($parts) ? trim($parts[0]) : trim($resp['body']);

        $decoded = self::decodeJsonObject($jsonBody, 'PIA server list');
        $rawRegions = is_array($decoded['regions'] ?? null) ? $decoded['regions'] : [];

        $regions = [];
        foreach ($rawRegions as $region) {
            if (!is_array($region)) {
                continue;
            }
            $servers = is_array($region['servers'] ?? null) ? $region['servers'] : [];
            $wgList = is_array($servers['wg'] ?? null) ? $servers['wg'] : [];
            $metaList = is_array($servers['meta'] ?? null) ? $servers['meta'] : [];

            $wgNode = is_array($wgList[0] ?? null) ? $wgList[0] : null;
            $metaNode = is_array($metaList[0] ?? null) ? $metaList[0] : null;
            if ($wgNode === null || $metaNode === null) {
                continue;
            }

            $id = trim((string)($region['id'] ?? ''));
            $name = trim((string)($region['name'] ?? ''));
            $country = strtoupper(trim((string)($region['country'] ?? '')));
            $wgIp = trim((string)($wgNode['ip'] ?? ''));
            $wgCn = trim((string)($wgNode['cn'] ?? ''));
            $metaIp = trim((string)($metaNode['ip'] ?? ''));
            $metaCn = trim((string)($metaNode['cn'] ?? ''));

            if ($id === '' || $name === '' || $wgIp === '' || $wgCn === '' || $metaIp === '' || $metaCn === '') {
                continue;
            }
            if (filter_var($wgIp, FILTER_VALIDATE_IP) === false || filter_var($metaIp, FILTER_VALIDATE_IP) === false) {
                continue;
            }

            $regions[] = [
                'id' => $id,
                'name' => $name,
                'country' => $country,
                'wg_ip' => $wgIp,
                'wg_cn' => $wgCn,
                'meta_ip' => $metaIp,
                'meta_cn' => $metaCn,
            ];
        }

        usort($regions, static fn (array $a, array $b): int => strcasecmp($a['name'], $b['name']));
        return $regions;
    }

    /**
     * Register a WireGuard public key on a PIA WireGuard node via `:1337/addKey`.
     *
     * @return array{
     *     server_key: string,
     *     server_ip: string,
     *     server_port: int,
     *     peer_ip: string,
     *     dns_servers: list<string>
     * }
     */
    public function registerWireGuardKey(
        string $wgIp,
        string $wgCn,
        string $token,
        string $publicKey
    ): array {
        $cleanIp = trim($wgIp);
        $cleanCn = trim($wgCn);
        $cleanToken = trim($token);
        $cleanPub = trim($publicKey);

        if (filter_var($cleanIp, FILTER_VALIDATE_IP) === false) {
            throw new InvalidArgumentException("Invalid PIA WireGuard server IP '{$wgIp}'.", 422);
        }
        if ($cleanCn === '' || preg_match('/^[A-Za-z0-9._-]+$/', $cleanCn) !== 1) {
            throw new InvalidArgumentException("Invalid PIA WireGuard server CN '{$wgCn}'.", 422);
        }
        if ($cleanToken === '') {
            throw new InvalidArgumentException('PIA token is required to register a WireGuard key.', 422);
        }
        if (!WireGuardKeygen::isValidKey($cleanPub)) {
            throw new InvalidArgumentException('Invalid WireGuard public key for PIA registration.', 422);
        }

        $url = sprintf(
            'https://%s:%d/addKey?pt=%s&pubkey=%s',
            $cleanCn,
            self::WG_API_PORT,
            rawurlencode($cleanToken),
            rawurlencode($cleanPub)
        );

        $resp = $this->httpRequest('GET', $url, [
            'resolve' => ["{$cleanCn}:" . self::WG_API_PORT . ":{$cleanIp}"],
            'ca_pem' => $this->caCertPem,
        ]);

        if ($resp['status'] < 200 || $resp['status'] >= 300) {
            throw new RuntimeException(
                "PIA WireGuard addKey failed on {$cleanCn} (HTTP {$resp['status']}).",
                502
            );
        }

        $decoded = self::decodeJsonObject($resp['body'], 'PIA addKey response');
        if (strtoupper(trim((string)($decoded['status'] ?? ''))) !== 'OK') {
            $detail = trim((string)($decoded['message'] ?? 'unknown error'));
            throw new RuntimeException("PIA WireGuard addKey rejected request: {$detail}", 502);
        }

        $serverKey = trim((string)($decoded['server_key'] ?? ''));
        if (!WireGuardKeygen::isValidKey($serverKey)) {
            throw new RuntimeException('PIA addKey returned an invalid server_key.', 502);
        }

        $serverIp = trim((string)($decoded['server_ip'] ?? $cleanIp));
        if (filter_var($serverIp, FILTER_VALIDATE_IP) === false) {
            $serverIp = $cleanIp;
        }

        $serverPort = isset($decoded['server_port']) && is_numeric($decoded['server_port'])
            ? (int)$decoded['server_port']
            : self::WG_API_PORT;
        if ($serverPort < 1 || $serverPort > 65535) {
            throw new RuntimeException("PIA addKey returned an invalid server_port ({$serverPort}).", 502);
        }

        $peerIp = trim((string)($decoded['peer_ip'] ?? ''));
        $peerIpClean = VpnRepository::stripCidrMask($peerIp);
        if (filter_var($peerIpClean, FILTER_VALIDATE_IP) === false) {
            throw new RuntimeException("PIA addKey returned an invalid peer_ip '{$peerIp}'.", 502);
        }

        $rawDns = is_array($decoded['dns_servers'] ?? null) ? $decoded['dns_servers'] : [];
        $dnsServers = [];
        foreach ($rawDns as $dns) {
            $ip = trim((string)$dns);
            if ($ip !== '' && @inet_pton($ip) !== false && !in_array($ip, $dnsServers, true)) {
                $dnsServers[] = $ip;
            }
        }

        return [
            'server_key' => $serverKey,
            'server_ip' => $serverIp,
            'server_port' => $serverPort,
            'peer_ip' => $peerIpClean,
            'dns_servers' => $dnsServers,
        ];
    }

    /**
     * End-to-end PIA WireGuard provisioning: generate keypair, fetch token, look up region,
     * and register public key against the region's WireGuard node.
     *
     * @param list<array<string, mixed>>|null $regions Optional pre-fetched regions list.
     * @return array{
     *     private_key: string,
     *     public_key: string,
     *     address_cidr: string,
     *     peer_public_key: string,
     *     endpoint: string,
     *     dns_servers: list<string>,
     *     region_id: string,
     *     region_name: string,
     *     token: string,
     *     token_expires_at: string,
     *     server_cn: string,
     *     wg_ip: string
     * }
     */
    public function provision(
        string $username,
        string $password,
        string $regionId,
        ?array $regions = null
    ): array {
        $wantedRegion = trim($regionId);
        if ($wantedRegion === '') {
            throw new InvalidArgumentException('PIA region_id is required.', 422);
        }

        // 1. Authenticate and fetch a fresh 24-hour PIA token
        $tokenData = $this->fetchToken($username, $password);

        // 2. Locate target region in supplied list or live PIA server list
        $regionList = $regions ?? $this->fetchRegions();
        $matched = null;
        foreach ($regionList as $r) {
            if (!is_array($r)) {
                continue;
            }
            if (strcasecmp((string)($r['id'] ?? ''), $wantedRegion) === 0) {
                $matched = $r;
                break;
            }
        }
        if ($matched === null) {
            throw new InvalidArgumentException("PIA region '{$wantedRegion}' was not found or lacks WireGuard support.", 422);
        }

        $wgIp = (string)($matched['wg_ip'] ?? '');
        $wgCn = (string)($matched['wg_cn'] ?? '');

        // 3. Generate ephemeral Curve25519 keypair and register public key
        $keypair = WireGuardKeygen::generateKeypair();
        $reg = $this->registerWireGuardKey($wgIp, $wgCn, $tokenData['token'], $keypair['public_key']);

        $peerIp = $reg['peer_ip'];
        $addressCidr = str_contains($peerIp, '/')
            ? $peerIp
            : ($peerIp . (str_contains($peerIp, ':') ? '/128' : '/32'));

        $serverHost = str_contains($reg['server_ip'], ':')
            ? '[' . $reg['server_ip'] . ']'
            : $reg['server_ip'];
        $endpoint = $serverHost . ':' . $reg['server_port'];

        return [
            'private_key' => $keypair['private_key'],
            'public_key' => $keypair['public_key'],
            'address_cidr' => $addressCidr,
            'peer_public_key' => $reg['server_key'],
            'endpoint' => $endpoint,
            'dns_servers' => $reg['dns_servers'],
            'region_id' => (string)$matched['id'],
            'region_name' => (string)($matched['name'] ?? $matched['id']),
            'token' => $tokenData['token'],
            'token_expires_at' => $tokenData['expires_at'],
            'server_cn' => $wgCn,
            'wg_ip' => $wgIp,
        ];
    }

    /**
     * Dispatch an HTTPS request via the injected mock transport or PHP cURL.
     *
     * @param array<string, mixed> $options
     * @return array{status: int, body: string}
     */
    private function httpRequest(string $method, string $url, array $options): array
    {
        if ($this->httpClient !== null) {
            $raw = ($this->httpClient)($method, $url, $options);
            if (is_string($raw)) {
                return ['status' => 200, 'body' => $raw];
            }
            if (is_array($raw)) {
                $status = (int)($raw['status'] ?? $raw['status_code'] ?? 200);
                $body = (string)($raw['body'] ?? '');
                return ['status' => $status, 'body' => $body];
            }
            throw new RuntimeException('Custom PIA HTTP transport returned an unsupported response type.', 500);
        }

        if (!extension_loaded('curl')) {
            throw new RuntimeException('PHP ext-curl is required for live PIA API requests.', 500);
        }

        $ch = curl_init($url);
        if ($ch === false) {
            throw new RuntimeException('Failed to initialize cURL handle for PIA API request.', 500);
        }

        $tmpCaFile = null;
        try {
            $opts = [
                CURLOPT_RETURNTRANSFER => true,
                CURLOPT_CUSTOMREQUEST => $method,
                CURLOPT_PROTOCOLS => CURLPROTO_HTTPS,
                CURLOPT_FOLLOWLOCATION => false,
                CURLOPT_MAXREDIRS => 0,
                CURLOPT_SSL_VERIFYPEER => true,
                CURLOPT_SSL_VERIFYHOST => 2,
                CURLOPT_CONNECTTIMEOUT => min(8, $this->timeoutSeconds),
                CURLOPT_TIMEOUT => $this->timeoutSeconds,
                CURLOPT_USERAGENT => self::USER_AGENT,
                CURLOPT_HTTPHEADER => ['Accept: application/json'],
            ];

            if (isset($options['form']) && is_array($options['form'])) {
                $opts[CURLOPT_POST] = true;
                $opts[CURLOPT_POSTFIELDS] = http_build_query($options['form'], '', '&', PHP_QUERY_RFC3986);
                $opts[CURLOPT_HTTPHEADER][] = 'Content-Type: application/x-www-form-urlencoded';
            }

            if (isset($options['resolve']) && is_array($options['resolve']) && $options['resolve'] !== []) {
                $opts[CURLOPT_RESOLVE] = array_values(array_map('strval', $options['resolve']));
            }

            if (isset($options['ca_pem']) && is_string($options['ca_pem']) && trim($options['ca_pem']) !== '') {
                $tmpCaFile = tempnam(sys_get_temp_dir(), 'walkabout-pia-ca-');
                if ($tmpCaFile === false) {
                    throw new RuntimeException('Failed to allocate temporary CA bundle for PIA TLS verification.', 500);
                }
                @chmod($tmpCaFile, 0600);
                if (file_put_contents($tmpCaFile, $options['ca_pem']) === false) {
                    throw new RuntimeException('Failed to write temporary PIA CA certificate bundle.', 500);
                }
                $opts[CURLOPT_CAINFO] = $tmpCaFile;
            }

            curl_setopt_array($ch, $opts);
            $body = curl_exec($ch);
            $errno = curl_errno($ch);
            $error = curl_error($ch);
            $status = (int)curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
            unset($ch);

            if ($body === false || $errno !== 0) {
                throw new RuntimeException("PIA API request failed: {$error} (cURL {$errno}).", 502);
            }

            return [
                'status' => $status,
                'body' => (string)$body,
            ];
        } finally {
            if ($tmpCaFile !== null && is_file($tmpCaFile)) {
                @unlink($tmpCaFile);
            }
        }
    }

    /**
     * @return array<string, mixed>
     */
    private static function decodeJsonObject(string $body, string $label): array
    {
        try {
            $decoded = \json_decode($body, true, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException $e) {
            throw new RuntimeException("Invalid JSON in {$label}: " . $e->getMessage(), 502);
        }

        if (!is_array($decoded)) {
            throw new RuntimeException("Unexpected non-object JSON in {$label}.", 502);
        }
        return $decoded;
    }
}
