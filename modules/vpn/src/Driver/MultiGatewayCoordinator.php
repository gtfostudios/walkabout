<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn\Driver;

use App\Core\Crypto;
use RuntimeException;
use Throwable;
use WalkaboutExt\Vpn\WireGuardKeygen;

/**
 * Multi-gateway HA coordinator for fan-out peer mutations and merged live telemetry.
 *
 * Accepts gateway DB rows, decrypts bearer tokens via `App\Core\Crypto`, maps peer IPs onto each
 * gateway's subnet CIDR via `WireGuardKeygen::mapIpToSubnet()`, isolates partial gateway failures,
 * and merges peer telemetry (freshest handshake, online-on-any, summed RX/TX, per-gateway map).
 */
final class MultiGatewayCoordinator
{
    /** Domain separation context used with `App\Core\Crypto` for gateway bearer tokens. */
    public const string TOKEN_CRYPTO_CONTEXT = 'vpn-gateway-token';

    /** @var list<array<string, mixed>> */
    private array $gateways = [];

    /** @var ?callable(array<string, mixed>, string): VpnDriverInterface */
    private $driverFactory;

    /** @var array<string, VpnDriverInterface> */
    private array $drivers = [];

    /**
     * @param list<array<string, mixed>> $gateways Gateway rows from `vpn_gateways`.
     * @param ?callable(array<string, mixed>, string): VpnDriverInterface $driverFactory Optional factory for tests.
     */
    public function __construct(array $gateways, ?callable $driverFactory = null)
    {
        $enabled = [];
        foreach ($gateways as $gw) {
            if (!is_array($gw)) {
                continue;
            }
            if (array_key_exists('is_enabled', $gw) && empty($gw['is_enabled'])) {
                continue;
            }
            $enabled[] = $gw;
        }

        // Sort primary first, then sort_order ASC, then id ASC for deterministic ordering
        usort($enabled, static function (array $a, array $b): int {
            $aPrimary = (($a['role'] ?? '') === 'primary') ? 0 : 1;
            $bPrimary = (($b['role'] ?? '') === 'primary') ? 0 : 1;
            if ($aPrimary !== $bPrimary) {
                return $aPrimary <=> $bPrimary;
            }
            $aOrder = (int)($a['sort_order'] ?? 10);
            $bOrder = (int)($b['sort_order'] ?? 10);
            if ($aOrder !== $bOrder) {
                return $aOrder <=> $bOrder;
            }
            return (int)($a['id'] ?? 0) <=> (int)($b['id'] ?? 0);
        });

        $this->gateways = $enabled;
        $this->driverFactory = $driverFactory;
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function gateways(): array
    {
        return $this->gateways;
    }

    /**
     * @return ?array<string, mixed>
     */
    public function primaryGateway(): ?array
    {
        return $this->gateways[0] ?? null;
    }

    /**
     * Builds or returns a cached `VpnDriverInterface` instance for a gateway row.
     *
     * @param array<string, mixed> $gateway
     */
    public function driverFor(array $gateway): VpnDriverInterface
    {
        $slug = self::gatewaySlug($gateway);
        if (isset($this->drivers[$slug])) {
            return $this->drivers[$slug];
        }

        $token = self::resolveGatewayToken($gateway);

        if ($this->driverFactory !== null) {
            $driver = ($this->driverFactory)($gateway, $token);
        } else {
            $mode = strtolower(trim((string)($gateway['mode'] ?? 'local')));
            $target = trim((string)($gateway['transport_target'] ?? ''));

            if ($mode === 'remote' || str_starts_with(strtolower($target), 'https://')) {
                $fingerprint = trim((string)($gateway['cert_fingerprint'] ?? ''));
                $driver = new RemoteDaemonDriver($target, $token, $fingerprint);
            } else {
                $driver = new LocalDaemonDriver($target !== '' ? $target : 'unix:///run/walkabout-vpn/control.sock');
            }
        }

        $this->drivers[$slug] = $driver;
        return $driver;
    }

    /**
     * Checks `/v1/health` across all enabled gateways.
     *
     * @return array{ok: bool, all_ok: bool, gateways: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function health(): array
    {
        return $this->fanOutRead(static fn (VpnDriverInterface $driver): array => $driver->health());
    }

    /**
     * Checks `/v1/status` across all enabled gateways, measuring per-gateway latency in milliseconds.
     *
     * @return array{ok: bool, all_ok: bool, gateways: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function status(): array
    {
        return $this->fanOutRead(static fn (VpnDriverInterface $driver): array => $driver->status());
    }

    /**
     * Tests a single gateway by slug and returns status + latency_ms cleanly without throwing.
     *
     * @return array{ok: bool, status: ?array<string, mixed>, latency_ms: int, error: ?string}
     */
    public function testGateway(string $slug): array
    {
        $gateway = $this->findGatewayBySlug($slug);
        if ($gateway === null) {
            return [
                'ok' => false,
                'status' => null,
                'latency_ms' => 0,
                'error' => "Gateway '{$slug}' not found or disabled.",
            ];
        }

        $startNs = hrtime(true);
        try {
            $status = $this->driverFor($gateway)->status();
            $latencyMs = (int)round((hrtime(true) - $startNs) / 1_000_000);
            return [
                'ok' => true,
                'status' => $status,
                'latency_ms' => $latencyMs,
                'error' => null,
            ];
        } catch (Throwable $e) {
            $latencyMs = (int)round((hrtime(true) - $startNs) / 1_000_000);
            return [
                'ok' => false,
                'status' => null,
                'latency_ms' => $latencyMs,
                'error' => $e->getMessage(),
            ];
        }
    }

    /**
     * Performs a read-only `/v1/adopt` snapshot against a specific gateway (or primary by default).
     *
     * @return array<string, mixed>
     */
    public function adopt(?string $gatewaySlug = null): array
    {
        $gateway = $gatewaySlug !== null && $gatewaySlug !== ''
            ? $this->findGatewayBySlug($gatewaySlug)
            : $this->primaryGateway();

        if ($gateway === null) {
            throw new RuntimeException(
                $gatewaySlug !== null && $gatewaySlug !== ''
                    ? "Gateway '{$gatewaySlug}' not found or disabled."
                    : 'No enabled VPN gateways configured.'
            );
        }

        return $this->driverFor($gateway)->adopt();
    }

    /**
     * Queries `/v1/peers` on every enabled gateway and merges telemetry per `public_key`.
     *
     * Merge rules:
     * - `online`: true if online on ANY gateway
     * - `latest_handshake`: freshest (maximum) Unix timestamp across gateways
     * - `rx_bytes` / `tx_bytes`: summed across all gateways
     * - `gateways`: per-gateway breakdown keyed by gateway slug
     *
     * @return array{
     *     ok: bool,
     *     all_ok: bool,
     *     peers: list<array<string, mixed>>,
     *     peers_by_key: array<string, array<string, mixed>>,
     *     paused_peers: list<array<string, mixed>>,
     *     paused_by_key: array<string, array<string, mixed>>,
     *     gateways: array<string, array<string, mixed>>,
     *     warnings: list<string>
     * }
     */
    public function listPeers(): array
    {
        $mergedPeers = [];
        $mergedPaused = [];
        $gatewayResults = [];
        $warnings = [];
        $successCount = 0;

        foreach ($this->gateways as $gw) {
            $slug = self::gatewaySlug($gw);
            $startNs = hrtime(true);

            try {
                $resp = $this->driverFor($gw)->listPeers();
                $latencyMs = (int)round((hrtime(true) - $startNs) / 1_000_000);
                $successCount++;

                $gwPeers = is_array($resp['peers'] ?? null) ? $resp['peers'] : [];
                $gwPaused = is_array($resp['paused_peers'] ?? null) ? $resp['paused_peers'] : [];

                $gatewayResults[$slug] = [
                    'ok' => true,
                    'slug' => $slug,
                    'name' => (string)($gw['name'] ?? $slug),
                    'role' => (string)($gw['role'] ?? 'secondary'),
                    'latency_ms' => $latencyMs,
                    'peer_count' => count($gwPeers),
                    'paused_count' => count($gwPaused),
                ];

                // 1. Merge active peer telemetry
                foreach ($gwPeers as $peer) {
                    if (!is_array($peer) || empty($peer['public_key'])) {
                        continue;
                    }
                    $pk = (string)$peer['public_key'];
                    $handshake = (int)($peer['latest_handshake'] ?? 0);
                    $rx = (int)($peer['rx_bytes'] ?? 0);
                    $tx = (int)($peer['tx_bytes'] ?? 0);
                    $online = (bool)($peer['online'] ?? false);
                    $endpoint = isset($peer['endpoint']) && is_string($peer['endpoint']) ? $peer['endpoint'] : null;
                    $allowedIps = is_array($peer['allowed_ips'] ?? null) ? array_values($peer['allowed_ips']) : [];

                    if (!isset($mergedPeers[$pk])) {
                        $mergedPeers[$pk] = [
                            'public_key' => $pk,
                            'has_preshared_key' => (bool)($peer['has_preshared_key'] ?? false),
                            'endpoint' => $endpoint,
                            'allowed_ips' => $allowedIps,
                            'latest_handshake' => $handshake,
                            'rx_bytes' => $rx,
                            'tx_bytes' => $tx,
                            'persistent_keepalive' => isset($peer['persistent_keepalive']) ? (int)$peer['persistent_keepalive'] : null,
                            'online' => $online,
                            'comment' => isset($peer['comment']) && is_string($peer['comment']) ? $peer['comment'] : null,
                            'gateways' => [],
                        ];
                    } else {
                        $mergedPeers[$pk]['has_preshared_key'] = $mergedPeers[$pk]['has_preshared_key']
                            || (bool)($peer['has_preshared_key'] ?? false);
                        $mergedPeers[$pk]['online'] = $mergedPeers[$pk]['online'] || $online;
                        $mergedPeers[$pk]['rx_bytes'] += $rx;
                        $mergedPeers[$pk]['tx_bytes'] += $tx;

                        if ($handshake > $mergedPeers[$pk]['latest_handshake']) {
                            $mergedPeers[$pk]['latest_handshake'] = $handshake;
                            if ($endpoint !== null) {
                                $mergedPeers[$pk]['endpoint'] = $endpoint;
                            }
                        } elseif ($mergedPeers[$pk]['endpoint'] === null && $endpoint !== null) {
                            $mergedPeers[$pk]['endpoint'] = $endpoint;
                        }

                        if ($mergedPeers[$pk]['comment'] === null && isset($peer['comment']) && is_string($peer['comment'])) {
                            $mergedPeers[$pk]['comment'] = $peer['comment'];
                        }
                    }

                    $mergedPeers[$pk]['gateways'][$slug] = [
                        'online' => $online,
                        'latest_handshake' => $handshake,
                        'rx_bytes' => $rx,
                        'tx_bytes' => $tx,
                        'endpoint' => $endpoint,
                        'allowed_ips' => $allowedIps,
                        'paused' => false,
                    ];
                }

                // 2. Merge paused peer records
                foreach ($gwPaused as $paused) {
                    if (!is_array($paused) || empty($paused['public_key'])) {
                        continue;
                    }
                    $pk = (string)$paused['public_key'];
                    if (!isset($mergedPaused[$pk])) {
                        $mergedPaused[$pk] = [
                            'public_key' => $pk,
                            'allowed_ips' => is_array($paused['allowed_ips'] ?? null) ? array_values($paused['allowed_ips']) : [],
                            'comment' => isset($paused['comment']) && is_string($paused['comment']) ? $paused['comment'] : null,
                            'paused_at' => (int)($paused['paused_at'] ?? 0),
                            'gateways' => [],
                        ];
                    }
                    $mergedPaused[$pk]['gateways'][$slug] = [
                        'paused' => true,
                        'paused_at' => (int)($paused['paused_at'] ?? 0),
                        'allowed_ips' => is_array($paused['allowed_ips'] ?? null) ? array_values($paused['allowed_ips']) : [],
                    ];
                }
            } catch (Throwable $e) {
                $latencyMs = (int)round((hrtime(true) - $startNs) / 1_000_000);
                $warnings[] = "Gateway '{$slug}' unreachable: " . $e->getMessage();
                $gatewayResults[$slug] = [
                    'ok' => false,
                    'slug' => $slug,
                    'name' => (string)($gw['name'] ?? $slug),
                    'role' => (string)($gw['role'] ?? 'secondary'),
                    'latency_ms' => $latencyMs,
                    'error' => $e->getMessage(),
                ];
            }
        }

        return [
            'ok' => $successCount > 0,
            'all_ok' => count($this->gateways) > 0 && $successCount === count($this->gateways),
            'peers' => array_values($mergedPeers),
            'peers_by_key' => $mergedPeers,
            'paused_peers' => array_values($mergedPaused),
            'paused_by_key' => $mergedPaused,
            'gateways' => $gatewayResults,
            'warnings' => $warnings,
        ];
    }

    /**
     * Fans out `upsertPeer` to all enabled gateways, mapping peer host IPs onto each gateway's subnet CIDR.
     *
     * @param array{
     *     public_key: string,
     *     allowed_ips: list<string>,
     *     preshared_key?: ?string,
     *     persistent_keepalive?: ?int,
     *     comment?: ?string
     * } $payload
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function upsertPeer(array $payload): array
    {
        return $this->fanOutMutation(function (VpnDriverInterface $driver, array $gw) use ($payload): array {
            $mappedPayload = $this->mapPeerPayloadForGateway($payload, $gw);
            return $driver->upsertPeer($mappedPayload);
        });
    }

    /**
     * Fans out `removePeer` across all enabled gateways.
     *
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function removePeer(string $publicKey): array
    {
        return $this->fanOutMutation(
            static fn (VpnDriverInterface $driver): array => $driver->removePeer($publicKey)
        );
    }

    /**
     * Fans out `pausePeer` across all enabled gateways.
     *
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function pausePeer(string $publicKey): array
    {
        return $this->fanOutMutation(
            static fn (VpnDriverInterface $driver): array => $driver->pausePeer($publicKey)
        );
    }

    /**
     * Fans out `resumePeer` across all enabled gateways.
     *
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function resumePeer(string $publicKey): array
    {
        return $this->fanOutMutation(
            static fn (VpnDriverInterface $driver): array => $driver->resumePeer($publicKey)
        );
    }

    /**
     * Fans out `syncPeers` across all enabled gateways, mapping each peer's host IPs onto each gateway's subnet.
     *
     * @param list<array{
     *     public_key: string,
     *     allowed_ips: list<string>,
     *     preshared_key?: ?string,
     *     persistent_keepalive?: ?int,
     *     comment?: ?string
     * }> $peers
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function syncPeers(array $peers, bool $prune = false): array
    {
        return $this->fanOutMutation(function (VpnDriverInterface $driver, array $gw) use ($peers, $prune): array {
            $mappedPeers = [];
            foreach ($peers as $peer) {
                $mappedPeers[] = $this->mapPeerPayloadForGateway($peer, $gw);
            }
            return $driver->syncPeers($mappedPeers, $prune);
        });
    }

    /**
     * Queries `/v1/upstreams` on every enabled gateway and merges live status per upstream slug.
     *
     * @return array{
     *     ok: bool,
     *     all_ok: bool,
     *     upstreams: list<array<string, mixed>>,
     *     upstreams_by_slug: array<string, array<string, mixed>>,
     *     gateways: array<string, array<string, mixed>>,
     *     warnings: list<string>
     * }
     */
    public function listUpstreams(): array
    {
        $mergedUpstreams = [];
        $gatewayResults = [];
        $warnings = [];
        $successCount = 0;

        foreach ($this->gateways as $gw) {
            $gwSlug = self::gatewaySlug($gw);
            $startNs = hrtime(true);

            try {
                $resp = $this->driverFor($gw)->listUpstreams();
                $latencyMs = (int)round((hrtime(true) - $startNs) / 1_000_000);
                $successCount++;

                $gwUpstreams = is_array($resp['upstreams'] ?? null) ? $resp['upstreams'] : [];
                $routingMeta = is_array($resp['routing'] ?? null) ? $resp['routing'] : null;

                $gatewayResults[$gwSlug] = [
                    'ok' => true,
                    'slug' => $gwSlug,
                    'name' => (string)($gw['name'] ?? $gwSlug),
                    'role' => (string)($gw['role'] ?? 'secondary'),
                    'latency_ms' => $latencyMs,
                    'upstream_count' => count($gwUpstreams),
                    'routing' => $routingMeta,
                ];

                foreach ($gwUpstreams as $u) {
                    if (!is_array($u) || empty($u['slug'])) {
                        continue;
                    }
                    $uSlug = (string)$u['slug'];
                    $online = (bool)($u['online'] ?? false);
                    $running = (bool)($u['running'] ?? false);
                    $handshake = (int)($u['latest_handshake'] ?? 0);
                    $rx = (int)($u['rx_bytes'] ?? 0);
                    $tx = (int)($u['tx_bytes'] ?? 0);

                    if (!isset($mergedUpstreams[$uSlug])) {
                        $mergedUpstreams[$uSlug] = [
                            'slug' => $uSlug,
                            'interface' => (string)($u['interface'] ?? ''),
                            'table_id' => (int)($u['table_id'] ?? 0),
                            'fwmark' => (int)($u['fwmark'] ?? 0),
                            'enabled' => (bool)($u['enabled'] ?? false),
                            'kill_switch' => (bool)($u['kill_switch'] ?? true),
                            'endpoint' => (string)($u['endpoint'] ?? ''),
                            'peer_public_key' => (string)($u['peer_public_key'] ?? ''),
                            'address_cidr' => (string)($u['address_cidr'] ?? ''),
                            'dns_servers' => is_array($u['dns_servers'] ?? null) ? array_values($u['dns_servers']) : [],
                            'running' => $running,
                            'online' => $online,
                            'latest_handshake' => $handshake,
                            'rx_bytes' => $rx,
                            'tx_bytes' => $tx,
                            'gateways' => [],
                        ];
                    } else {
                        $mergedUpstreams[$uSlug]['running'] = $mergedUpstreams[$uSlug]['running'] || $running;
                        $mergedUpstreams[$uSlug]['online'] = $mergedUpstreams[$uSlug]['online'] || $online;
                        $mergedUpstreams[$uSlug]['rx_bytes'] += $rx;
                        $mergedUpstreams[$uSlug]['tx_bytes'] += $tx;
                        if ($handshake > $mergedUpstreams[$uSlug]['latest_handshake']) {
                            $mergedUpstreams[$uSlug]['latest_handshake'] = $handshake;
                        }
                    }

                    $mergedUpstreams[$uSlug]['gateways'][$gwSlug] = [
                        'running' => $running,
                        'online' => $online,
                        'latest_handshake' => $handshake,
                        'rx_bytes' => $rx,
                        'tx_bytes' => $tx,
                    ];
                }
            } catch (Throwable $e) {
                $latencyMs = (int)round((hrtime(true) - $startNs) / 1_000_000);
                $warnings[] = "Gateway '{$gwSlug}' upstream status failed: " . $e->getMessage();
                $gatewayResults[$gwSlug] = [
                    'ok' => false,
                    'slug' => $gwSlug,
                    'name' => (string)($gw['name'] ?? $gwSlug),
                    'role' => (string)($gw['role'] ?? 'secondary'),
                    'latency_ms' => $latencyMs,
                    'error' => $e->getMessage(),
                ];
            }
        }

        return [
            'ok' => $successCount > 0,
            'all_ok' => count($this->gateways) > 0 && $successCount === count($this->gateways),
            'upstreams' => array_values($mergedUpstreams),
            'upstreams_by_slug' => $mergedUpstreams,
            'gateways' => $gatewayResults,
            'warnings' => $warnings,
        ];
    }

    /**
     * Fans out `upsertUpstream` across all enabled gateways.
     *
     * @param array<string, mixed> $payload
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function upsertUpstream(array $payload): array
    {
        return $this->fanOutMutation(
            static fn (VpnDriverInterface $driver): array => $driver->upsertUpstream($payload)
        );
    }

    /**
     * Applies per-gateway upstream payloads cleanly (avoiding duplicate WireGuard key contention
     * across active-active HA gateways) and optionally removes the upstream slug from non-target gateways.
     *
     * @param array<string, array<string, mixed>> $payloadsByGatewaySlug Map of gateway slug => upsert payload.
     * @param string $upstreamSlug Upstream slug to tear down on gateways listed in `$removeOnSlugs`.
     * @param list<string> $removeOnSlugs Gateway slugs where the upstream should be removed if present.
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function upsertUpstreamPerGateway(
        array $payloadsByGatewaySlug,
        string $upstreamSlug = '',
        array $removeOnSlugs = []
    ): array {
        $results = [];
        $warnings = [];
        $targetCount = 0;
        $successCount = 0;

        foreach ($this->gateways as $gw) {
            $slug = self::gatewaySlug($gw);
            if (isset($payloadsByGatewaySlug[$slug])) {
                $targetCount++;
                try {
                    $data = $this->driverFor($gw)->upsertUpstream($payloadsByGatewaySlug[$slug]);
                    $successCount++;
                    $results[$slug] = [
                        'ok' => true,
                        'slug' => $slug,
                        'role' => (string)($gw['role'] ?? 'secondary'),
                        'action' => 'upsert',
                        'data' => $data,
                    ];
                } catch (Throwable $e) {
                    $warnings[] = "Gateway '{$slug}' upstream upsert failed: " . $e->getMessage();
                    $results[$slug] = [
                        'ok' => false,
                        'slug' => $slug,
                        'role' => (string)($gw['role'] ?? 'secondary'),
                        'action' => 'upsert',
                        'error' => $e->getMessage(),
                    ];
                }
                continue;
            }

            if ($upstreamSlug !== '' && in_array($slug, $removeOnSlugs, true)) {
                try {
                    $data = $this->driverFor($gw)->removeUpstream($upstreamSlug);
                    $results[$slug] = [
                        'ok' => true,
                        'slug' => $slug,
                        'role' => (string)($gw['role'] ?? 'secondary'),
                        'action' => 'removed',
                        'data' => $data,
                    ];
                } catch (Throwable $e) {
                    $msg = strtolower($e->getMessage());
                    // Ignore benign "not found" when tearing down from a non-target gateway.
                    if (str_contains($msg, 'not found') || str_contains($msg, '404')) {
                        $results[$slug] = [
                            'ok' => true,
                            'slug' => $slug,
                            'role' => (string)($gw['role'] ?? 'secondary'),
                            'action' => 'absent',
                        ];
                    } else {
                        $warnings[] = "Gateway '{$slug}' upstream cleanup failed: " . $e->getMessage();
                        $results[$slug] = [
                            'ok' => false,
                            'slug' => $slug,
                            'role' => (string)($gw['role'] ?? 'secondary'),
                            'action' => 'remove',
                            'error' => $e->getMessage(),
                        ];
                    }
                }
            }
        }

        return [
            'ok' => $targetCount === 0 ? true : ($successCount > 0),
            'all_ok' => $targetCount === 0 ? true : ($successCount === $targetCount),
            'results' => $results,
            'warnings' => $warnings,
        ];
    }

    /**
     * Fans out `removeUpstream` across all enabled gateways.
     *
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function removeUpstream(string $slug): array
    {
        return $this->fanOutMutation(
            static fn (VpnDriverInterface $driver): array => $driver->removeUpstream($slug)
        );
    }

    /**
     * Fans out `syncRoutingRules` across all enabled gateways, mapping each rule's `source_ips`
     * onto each gateway's configured WireGuard subnet CIDR.
     *
     * @param list<array<string, mixed>> $rules
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function syncRoutingRules(array $rules): array
    {
        return $this->fanOutMutation(function (VpnDriverInterface $driver, array $gw) use ($rules): array {
            $mappedRules = [];
            foreach ($rules as $rule) {
                $mappedRules[] = $this->mapRoutingRuleForGateway($rule, $gw);
            }
            return $driver->syncRoutingRules($mappedRules);
        });
    }

    /**
     * Fans out gateway-filtered routing rules (`gateway_slug => list<rule>`) so gateways only
     * receive PBR rules for upstreams actually active on that gateway.
     *
     * @param array<string, list<array<string, mixed>>> $rulesByGatewaySlug
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    public function syncRoutingRulesPerGateway(array $rulesByGatewaySlug): array
    {
        return $this->fanOutMutation(function (VpnDriverInterface $driver, array $gw) use ($rulesByGatewaySlug): array {
            $slug = self::gatewaySlug($gw);
            $rules = $rulesByGatewaySlug[$slug] ?? [];
            $mappedRules = [];
            foreach ($rules as $rule) {
                $mappedRules[] = $this->mapRoutingRuleForGateway($rule, $gw);
            }
            return $driver->syncRoutingRules($mappedRules);
        });
    }

    /**
     * Maps per-user peer `source_ips` in a routing rule onto `$gateway['subnet_cidr']`.
     *
     * @param array<string, mixed> $rule
     * @param array<string, mixed> $gateway
     * @return array<string, mixed>
     */
    private function mapRoutingRuleForGateway(array $rule, array $gateway): array
    {
        $sourceIps = is_array($rule['source_ips'] ?? null) ? $rule['source_ips'] : [];
        if ($sourceIps === []) {
            return $rule;
        }

        $targetSubnet = trim((string)($gateway['subnet_cidr'] ?? ''));
        if ($targetSubnet === '' || !WireGuardKeygen::isValidCidr($targetSubnet)) {
            return $rule;
        }

        $targetIsV4 = !str_contains($targetSubnet, ':');
        $mapped = [];
        foreach ($sourceIps as $entry) {
            $raw = trim((string)$entry);
            if ($raw === '') {
                continue;
            }
            $hasSuffix = str_contains($raw, '/');
            [$ip, $suffix] = $hasSuffix ? explode('/', $raw, 2) : [$raw, ''];
            $isV4 = !str_contains($ip, ':');
            if ($isV4 === $targetIsV4 && (!$hasSuffix || ($targetIsV4 && $suffix === '32') || (!$targetIsV4 && $suffix === '128'))) {
                $newIp = WireGuardKeygen::mapIpToSubnet($ip, $targetSubnet);
                $mapped[] = $hasSuffix ? ($newIp . '/' . $suffix) : $newIp;
            } else {
                $mapped[] = $raw;
            }
        }

        $copy = $rule;
        $copy['source_ips'] = $mapped;
        return $copy;
    }

    /**
     * Maps host CIDRs (`/32` IPv4 or `/128` IPv6) inside `$payload['allowed_ips']` onto `$gateway['subnet_cidr']`.
     *
     * @param array<string, mixed> $payload
     * @param array<string, mixed> $gateway
     * @return array<string, mixed>
     */
    private function mapPeerPayloadForGateway(array $payload, array $gateway): array
    {
        $targetSubnet = trim((string)($gateway['subnet_cidr'] ?? ''));
        if ($targetSubnet === '' || !WireGuardKeygen::isValidCidr($targetSubnet)) {
            return $payload;
        }

        $targetIsV4 = !str_contains($targetSubnet, ':');
        $allowedIps = (array)($payload['allowed_ips'] ?? []);
        $mapped = [];

        foreach ($allowedIps as $entry) {
            $cidr = trim((string)$entry);
            if ($cidr === '') {
                continue;
            }

            if (str_contains($cidr, '/')) {
                [$ip, $prefixStr] = explode('/', $cidr, 2);
                $isHostCidr = ($targetIsV4 && $prefixStr === '32' && !str_contains($ip, ':'))
                    || (!$targetIsV4 && $prefixStr === '128' && str_contains($ip, ':'));
                if ($isHostCidr) {
                    $newIp = WireGuardKeygen::mapIpToSubnet($ip, $targetSubnet);
                    $mapped[] = $newIp . '/' . $prefixStr;
                } else {
                    $mapped[] = $cidr;
                }
            } else {
                $entryIsV4 = !str_contains($cidr, ':');
                if ($entryIsV4 === $targetIsV4) {
                    $newIp = WireGuardKeygen::mapIpToSubnet($cidr, $targetSubnet);
                    $mapped[] = $newIp . ($targetIsV4 ? '/32' : '/128');
                } else {
                    $mapped[] = $cidr;
                }
            }
        }

        $copy = $payload;
        $copy['allowed_ips'] = $mapped;
        return $copy;
    }

    /**
     * @param callable(VpnDriverInterface, array<string, mixed>): array<string, mixed> $fn
     * @return array{ok: bool, all_ok: bool, gateways: array<string, array<string, mixed>>, warnings: list<string>}
     */
    private function fanOutRead(callable $fn): array
    {
        $results = [];
        $warnings = [];
        $successCount = 0;

        foreach ($this->gateways as $gw) {
            $slug = self::gatewaySlug($gw);
            $startNs = hrtime(true);
            try {
                $data = $fn($this->driverFor($gw), $gw);
                $latencyMs = (int)round((hrtime(true) - $startNs) / 1_000_000);
                $successCount++;
                $results[$slug] = [
                    'ok' => true,
                    'slug' => $slug,
                    'name' => (string)($gw['name'] ?? $slug),
                    'role' => (string)($gw['role'] ?? 'secondary'),
                    'latency_ms' => $latencyMs,
                    'data' => $data,
                ];
            } catch (Throwable $e) {
                $latencyMs = (int)round((hrtime(true) - $startNs) / 1_000_000);
                $warnings[] = "Gateway '{$slug}' failed: " . $e->getMessage();
                $results[$slug] = [
                    'ok' => false,
                    'slug' => $slug,
                    'name' => (string)($gw['name'] ?? $slug),
                    'role' => (string)($gw['role'] ?? 'secondary'),
                    'latency_ms' => $latencyMs,
                    'error' => $e->getMessage(),
                ];
            }
        }

        return [
            'ok' => $successCount > 0,
            'all_ok' => count($this->gateways) > 0 && $successCount === count($this->gateways),
            'gateways' => $results,
            'warnings' => $warnings,
        ];
    }

    /**
     * @param callable(VpnDriverInterface, array<string, mixed>): array<string, mixed> $fn
     * @return array{ok: bool, all_ok: bool, results: array<string, array<string, mixed>>, warnings: list<string>}
     */
    private function fanOutMutation(callable $fn): array
    {
        $results = [];
        $warnings = [];
        $successCount = 0;

        foreach ($this->gateways as $gw) {
            $slug = self::gatewaySlug($gw);
            try {
                $data = $fn($this->driverFor($gw), $gw);
                $successCount++;
                $results[$slug] = [
                    'ok' => true,
                    'slug' => $slug,
                    'role' => (string)($gw['role'] ?? 'secondary'),
                    'data' => $data,
                ];
            } catch (Throwable $e) {
                $warnings[] = "Gateway '{$slug}' mutation failed: " . $e->getMessage();
                $results[$slug] = [
                    'ok' => false,
                    'slug' => $slug,
                    'role' => (string)($gw['role'] ?? 'secondary'),
                    'error' => $e->getMessage(),
                ];
            }
        }

        return [
            'ok' => $successCount > 0,
            'all_ok' => count($this->gateways) > 0 && $successCount === count($this->gateways),
            'results' => $results,
            'warnings' => $warnings,
        ];
    }

    /**
     * @return ?array<string, mixed>
     */
    private function findGatewayBySlug(string $slug): ?array
    {
        foreach ($this->gateways as $gw) {
            if (self::gatewaySlug($gw) === $slug) {
                return $gw;
            }
        }
        return null;
    }

    /**
     * @param array<string, mixed> $gateway
     */
    private static function gatewaySlug(array $gateway): string
    {
        $slug = trim((string)($gateway['slug'] ?? ''));
        if ($slug !== '') {
            return $slug;
        }
        return 'gw-' . (string)($gateway['id'] ?? '0');
    }

    /**
     * Decrypts `token_encrypted` using `App\Core\Crypto::decrypt()`.
     *
     * Supports both `self::TOKEN_CRYPTO_CONTEXT` and `'default'` contexts so callers using either
     * domain label decrypt cleanly, and falls back to an in-memory `$gateway['token']` for tests.
     *
     * @param array<string, mixed> $gateway
     */
    private static function resolveGatewayToken(array $gateway): string
    {
        $encrypted = trim((string)($gateway['token_encrypted'] ?? ''));
        if ($encrypted !== '' && str_starts_with($encrypted, 'v2:')) {
            if (!class_exists(Crypto::class)) {
                throw new RuntimeException('App\\Core\\Crypto is required to decrypt gateway token.');
            }
            $plain = Crypto::decrypt($encrypted, self::TOKEN_CRYPTO_CONTEXT);
            if ($plain === null) {
                $plain = Crypto::decrypt($encrypted, 'default');
            }
            if ($plain === null) {
                throw new RuntimeException(
                    "Unable to decrypt token_encrypted for gateway '" . self::gatewaySlug($gateway) . "'."
                );
            }
            return $plain;
        }

        if (isset($gateway['token']) && is_string($gateway['token']) && trim($gateway['token']) !== '') {
            return trim($gateway['token']);
        }

        return '';
    }
}
