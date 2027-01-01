<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn;

use InvalidArgumentException;
use RuntimeException;

/**
 * In-memory WireGuard Curve25519 key generator, strict validators, subnet mapper, and `.conf` renderer.
 *
 * Uses `ext-sodium` (`sodium_crypto_scalarmult_base`) with RFC 7748 clamping and wipes raw binary
 * key buffers with `sodium_memzero()` immediately after encoding. Private keys are never persisted.
 */
final class WireGuardKeygen
{
    private const string ANDROID_AUTO_PACKAGE = 'com.google.android.projection.gearhead';

    /**
     * Generates a WireGuard-compatible X25519 keypair plus a 256-bit preshared key in memory.
     *
     * @return array{private_key: string, public_key: string, preshared_key: string}
     * @throws RuntimeException When ext-sodium is unavailable.
     */
    public static function generateKeypair(): array
    {
        if (!function_exists('sodium_crypto_scalarmult_base')) {
            throw new RuntimeException('PHP ext-sodium is required for WireGuard key generation.');
        }

        $rawPrivate = random_bytes(32);
        $rawPublic = '';
        $rawPsk = random_bytes(32);

        try {
            // RFC 7748 scalar clamping matching `wg genkey`
            $rawPrivate[0] = chr(ord($rawPrivate[0]) & 248);
            $rawPrivate[31] = chr((ord($rawPrivate[31]) & 127) | 64);

            $rawPublic = sodium_crypto_scalarmult_base($rawPrivate);

            return [
                'private_key' => base64_encode($rawPrivate),
                'public_key' => base64_encode($rawPublic),
                'preshared_key' => base64_encode($rawPsk),
            ];
        } finally {
            sodium_memzero($rawPrivate);
            if ($rawPublic !== '') {
                sodium_memzero($rawPublic);
            }
            sodium_memzero($rawPsk);
        }
    }

    /**
     * Derives the base64 WireGuard public key from an existing base64 private key.
     *
     * @throws InvalidArgumentException When $privateKey is not a valid 44-char WireGuard key.
     * @throws RuntimeException When ext-sodium is unavailable.
     */
    public static function derivePublicKey(string $privateKey): string
    {
        if (!self::isValidKey($privateKey)) {
            throw new InvalidArgumentException('Invalid WireGuard private key.');
        }
        if (!function_exists('sodium_crypto_scalarmult_base')) {
            throw new RuntimeException('PHP ext-sodium is required for WireGuard key derivation.');
        }

        $rawPrivate = base64_decode($privateKey, true);
        if (!is_string($rawPrivate) || strlen($rawPrivate) !== 32) {
            throw new InvalidArgumentException('Invalid WireGuard private key length.');
        }

        $rawPublic = '';
        try {
            $rawPublic = sodium_crypto_scalarmult_base($rawPrivate);
            return base64_encode($rawPublic);
        } finally {
            sodium_memzero($rawPrivate);
            if ($rawPublic !== '') {
                sodium_memzero($rawPublic);
            }
        }
    }

    /**
     * Validates a WireGuard Curve25519 key (private, public, or preshared).
     * Requires exact 44-char canonical standard base64 decoding to 32 non-zero bytes.
     */
    public static function isValidKey(string $key): bool
    {
        if (strlen($key) !== 44 || !str_ends_with($key, '=')) {
            return false;
        }
        if (preg_match('/^[A-Za-z0-9+\/]{43}=$/', $key) !== 1) {
            return false;
        }

        $raw = base64_decode($key, true);
        if (!is_string($raw) || strlen($raw) !== 32) {
            return false;
        }
        // Reject non-canonical trailing bits
        if (base64_encode($raw) !== $key) {
            return false;
        }
        // Reject all-zero key
        if ($raw === str_repeat("\0", 32)) {
            return false;
        }

        return true;
    }

    /**
     * Validates an IPv4 or IPv6 CIDR string (e.g. `10.66.66.0/24`, `fd00::1/128`).
     */
    public static function isValidCidr(string $cidr): bool
    {
        if ($cidr === '' || preg_match('/[\s,]/', $cidr) === 1) {
            return false;
        }

        $parts = explode('/', $cidr);
        if (count($parts) !== 2) {
            return false;
        }

        [$ip, $prefixStr] = $parts;
        if ($ip === '' || $prefixStr === '' || !ctype_digit($prefixStr)) {
            return false;
        }
        if (strlen($prefixStr) > 1 && str_starts_with($prefixStr, '0')) {
            return false;
        }

        $packed = @inet_pton($ip);
        if (!is_string($packed)) {
            return false;
        }

        $prefix = (int)$prefixStr;
        $maxPrefix = strlen($packed) === 4 ? 32 : 128;

        return $prefix >= 0 && $prefix <= $maxPrefix;
    }

    /**
     * Validates a Linux/Windows WireGuard interface name (`^[A-Za-z0-9_=+.-]{1,15}$`, not `.` or `..`).
     */
    public static function isValidInterfaceName(string $iface): bool
    {
        if ($iface === '' || strlen($iface) > 15 || $iface === '.' || $iface === '..') {
            return false;
        }
        return preg_match('/^[A-Za-z0-9_=+.-]{1,15}$/', $iface) === 1;
    }

    /**
     * Maps the host offset of a primary peer IP onto a target gateway subnet CIDR.
     *
     * Example: `mapIpToSubnet('10.66.66.2', '10.66.67.0/24')` returns `'10.66.67.2'`.
     * Supports both IPv4 and IPv6 addresses/subnets and strips any `/prefix` on `$primaryIp`.
     *
     * @throws InvalidArgumentException When the IP or target subnet is invalid or families mismatch.
     */
    public static function mapIpToSubnet(string $primaryIp, string $targetSubnetCidr): string
    {
        $cleanPrimary = trim($primaryIp);
        if (str_contains($cleanPrimary, '/')) {
            [$cleanPrimary] = explode('/', $cleanPrimary, 2);
        }

        $primaryPacked = @inet_pton($cleanPrimary);
        if (!is_string($primaryPacked)) {
            throw new InvalidArgumentException("Invalid primary IP address '{$primaryIp}'.");
        }

        if (!self::isValidCidr($targetSubnetCidr)) {
            throw new InvalidArgumentException("Invalid target subnet CIDR '{$targetSubnetCidr}'.");
        }

        [$targetIp, $prefixStr] = explode('/', $targetSubnetCidr, 2);
        $targetPacked = @inet_pton($targetIp);
        if (!is_string($targetPacked) || strlen($targetPacked) !== strlen($primaryPacked)) {
            throw new InvalidArgumentException(
                "Address family mismatch between '{$primaryIp}' and '{$targetSubnetCidr}'."
            );
        }

        $byteLen = strlen($primaryPacked);
        $prefix = (int)$prefixStr;
        $mapped = str_repeat("\0", $byteLen);

        for ($i = 0; $i < $byteLen; $i++) {
            $bitsInByte = max(0, min(8, $prefix - ($i * 8)));
            $netMask = $bitsInByte === 0 ? 0x00 : ((0xFF << (8 - $bitsInByte)) & 0xFF);
            $hostMask = (~$netMask) & 0xFF;

            $netByte = ord($targetPacked[$i]) & $netMask;
            $hostByte = ord($primaryPacked[$i]) & $hostMask;
            $mapped[$i] = chr($netByte | $hostByte);
        }

        $result = @inet_ntop($mapped);
        if (!is_string($result)) {
            throw new InvalidArgumentException('Failed to format mapped IP address.');
        }

        return $result;
    }

    /**
     * Renders a complete WireGuard client `.conf` file for a gateway and peer pair.
     *
     * @param array<string, mixed> $gateway Gateway row (`server_public_key`, `endpoint_host`, `listen_port`,
     *                                      `subnet_cidr`, `dns_servers`, `split_allowed_ips`).
     * @param array<string, mixed> $peer Peer row (`assigned_ip`, `tunnel_mode`, `device_type`,
     *                                   `exclude_android_auto`, optional `persistent_keepalive`).
     * @throws InvalidArgumentException On invalid keys, IPs, endpoints, or control-char injection.
     */
    public static function renderClientConfig(
        array $gateway,
        array $peer,
        string $privateKey,
        ?string $presharedKey = null
    ): string {
        // 1. Validate cryptographic keys and required gateway/peer fields fail-closed
        if (!self::isValidKey($privateKey)) {
            throw new InvalidArgumentException('Invalid client private key.');
        }
        if ($presharedKey !== null && $presharedKey !== '' && !self::isValidKey($presharedKey)) {
            throw new InvalidArgumentException('Invalid preshared key.');
        }

        $serverPubKey = trim((string)($gateway['server_public_key'] ?? ''));
        if (!self::isValidKey($serverPubKey)) {
            throw new InvalidArgumentException('Gateway server_public_key is missing or invalid.');
        }

        $endpointHost = trim((string)($gateway['endpoint_host'] ?? ''));
        if ($endpointHost === '' || preg_match('/[\s\r\n\0]/', $endpointHost) === 1) {
            throw new InvalidArgumentException('Gateway endpoint_host is missing or invalid.');
        }

        $listenPort = (int)($gateway['listen_port'] ?? 51820);
        if ($listenPort < 1 || $listenPort > 65535) {
            throw new InvalidArgumentException('Gateway listen_port must be between 1 and 65535.');
        }

        // 2. Resolve peer interface address (mapped onto gateway subnet when configured)
        $assignedIp = trim((string)($peer['assigned_ip'] ?? ''));
        if ($assignedIp === '') {
            throw new InvalidArgumentException('Peer assigned_ip is required.');
        }
        $subnetCidr = trim((string)($gateway['subnet_cidr'] ?? ''));
        if ($subnetCidr !== '' && self::isValidCidr($subnetCidr)) {
            $clientIp = self::mapIpToSubnet($assignedIp, $subnetCidr);
        } else {
            $clientIp = str_contains($assignedIp, '/') ? explode('/', $assignedIp, 2)[0] : $assignedIp;
        }
        $packedIp = @inet_pton($clientIp);
        if (!is_string($packedIp)) {
            throw new InvalidArgumentException("Invalid peer assigned_ip '{$assignedIp}'.");
        }
        $addressCidr = $clientIp . (strlen($packedIp) === 4 ? '/32' : '/128');

        // 3. Build [Interface] lines
        $interfaceLines = [
            '[Interface]',
            'PrivateKey = ' . $privateKey,
            'Address = ' . $addressCidr,
        ];

        $dnsList = self::parseValidDnsList((string)($gateway['dns_servers'] ?? ''));
        if ($dnsList !== []) {
            $interfaceLines[] = 'DNS = ' . implode(', ', $dnsList);
        }

        $deviceType = strtolower(trim((string)($peer['device_type'] ?? 'generic')));
        $excludeAndroidAuto = !empty($peer['exclude_android_auto']);
        if ($deviceType === 'android' && $excludeAndroidAuto) {
            $interfaceLines[] = 'ExcludedApplications = ' . self::ANDROID_AUTO_PACKAGE;
        }

        // 4. Build [Peer] AllowedIPs and Endpoint
        $tunnelMode = strtolower(trim((string)($peer['tunnel_mode'] ?? 'split')));
        if ($tunnelMode === 'full') {
            $allowedIps = ['0.0.0.0/0', '::/0'];
        } else {
            $allowedIps = self::buildSplitAllowedIps($subnetCidr, (string)($gateway['split_allowed_ips'] ?? ''));
        }

        // Wrap bare IPv6 literals in brackets for Endpoint
        $formattedHost = (str_contains($endpointHost, ':') && !str_starts_with($endpointHost, '['))
            ? '[' . $endpointHost . ']'
            : $endpointHost;

        $peerLines = [
            '[Peer]',
            'PublicKey = ' . $serverPubKey,
        ];
        if ($presharedKey !== null && $presharedKey !== '') {
            $peerLines[] = 'PresharedKey = ' . $presharedKey;
        }
        $peerLines[] = 'Endpoint = ' . $formattedHost . ':' . $listenPort;
        $peerLines[] = 'AllowedIPs = ' . implode(', ', $allowedIps);

        $keepalive = isset($peer['persistent_keepalive']) ? (int)$peer['persistent_keepalive'] : 25;
        if ($keepalive > 0 && $keepalive <= 65535) {
            $peerLines[] = 'PersistentKeepalive = ' . $keepalive;
        }

        return implode("\n", $interfaceLines) . "\n\n" . implode("\n", $peerLines) . "\n";
    }

    /**
     * @return list<string>
     */
    private static function parseValidDnsList(string $rawDns): array
    {
        $trimmed = trim($rawDns);
        if ($trimmed === '') {
            return [];
        }

        $valid = [];
        foreach (explode(',', $trimmed) as $entry) {
            $ip = trim($entry);
            if ($ip === '') {
                continue;
            }
            if (@inet_pton($ip) === false) {
                throw new InvalidArgumentException("Invalid DNS server IP '{$ip}'.");
            }
            if (!in_array($ip, $valid, true)) {
                $valid[] = $ip;
            }
        }

        return $valid;
    }

    /**
     * @return list<string>
     */
    private static function buildSplitAllowedIps(string $subnetCidr, string $rawSplitCidrs): array
    {
        $cidrs = [];

        if ($subnetCidr !== '' && self::isValidCidr($subnetCidr)) {
            $cidrs[] = $subnetCidr;
        }

        if (trim($rawSplitCidrs) !== '') {
            foreach (explode(',', $rawSplitCidrs) as $entry) {
                $cidr = trim($entry);
                if ($cidr === '') {
                    continue;
                }
                if (!self::isValidCidr($cidr)) {
                    throw new InvalidArgumentException("Invalid split_allowed_ips CIDR '{$cidr}'.");
                }
                if (!in_array($cidr, $cidrs, true)) {
                    $cidrs[] = $cidr;
                }
            }
        }

        if ($cidrs === []) {
            throw new InvalidArgumentException('Split tunnel requires at least one valid subnet_cidr or split_allowed_ips entry.');
        }

        return $cidrs;
    }
}
