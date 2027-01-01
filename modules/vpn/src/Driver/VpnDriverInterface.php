<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn\Driver;

/**
 * Contract for communicating with a `walkabout-vpn` v0.1+ control daemon (`/v1/*` JSON API).
 */
interface VpnDriverInterface
{
    /**
     * GET /v1/health
     *
     * @return array<string, mixed>
     */
    public function health(): array;

    /**
     * GET /v1/status
     *
     * @return array<string, mixed>
     */
    public function status(): array;

    /**
     * GET /v1/peers
     *
     * @return array<string, mixed>
     */
    public function listPeers(): array;

    /**
     * POST /v1/adopt (read-only snapshot of live interface, config metadata, and peers)
     *
     * @return array<string, mixed>
     */
    public function adopt(): array;

    /**
     * POST /v1/peers
     *
     * @param array{
     *     public_key: string,
     *     allowed_ips: list<string>,
     *     preshared_key?: ?string,
     *     persistent_keepalive?: ?int,
     *     comment?: ?string
     * } $payload
     * @return array<string, mixed>
     */
    public function upsertPeer(array $payload): array;

    /**
     * POST /v1/peers/remove
     *
     * @return array<string, mixed>
     */
    public function removePeer(string $publicKey): array;

    /**
     * POST /v1/peers/pause
     *
     * @return array<string, mixed>
     */
    public function pausePeer(string $publicKey): array;

    /**
     * POST /v1/peers/resume
     *
     * @return array<string, mixed>
     */
    public function resumePeer(string $publicKey): array;

    /**
     * POST /v1/peers/sync
     *
     * @param list<array{
     *     public_key: string,
     *     allowed_ips: list<string>,
     *     preshared_key?: ?string,
     *     persistent_keepalive?: ?int,
     *     comment?: ?string
     * }> $peers
     * @return array<string, mixed>
     */
    public function syncPeers(array $peers, bool $prune = false): array;

    /**
     * GET /v1/upstreams
     *
     * @return array<string, mixed>
     */
    public function listUpstreams(): array;

    /**
     * POST /v1/upstreams
     *
     * @param array{
     *     slug: string,
     *     interface?: ?string,
     *     table_id?: ?int,
     *     private_key: string,
     *     address_cidr: string,
     *     peer_public_key: string,
     *     preshared_key?: ?string,
     *     endpoint: string,
     *     dns_servers?: list<string>,
     *     mtu?: ?int,
     *     persistent_keepalive?: ?int,
     *     kill_switch?: bool,
     *     enabled?: bool
     * } $payload
     * @return array<string, mixed>
     */
    public function upsertUpstream(array $payload): array;

    /**
     * POST /v1/upstreams/remove
     *
     * @return array<string, mixed>
     */
    public function removeUpstream(string $slug): array;

    /**
     * POST /v1/routing/sync
     *
     * @param list<array{
     *     id: string|int,
     *     upstream_slug: string,
     *     scope: string,
     *     source_ips: list<string>,
     *     domains: list<string>,
     *     cidrs: list<string>,
     *     enabled: bool
     * }> $rules
     * @return array<string, mixed>
     */
    public function syncRoutingRules(array $rules): array;
}
