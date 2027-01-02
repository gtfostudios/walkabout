<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn\Migrations;

use App\Core\Database\DinkyConnection;
use PDO;

/**
 * Idempotent repair migration for installations that ran v0.2.4's `0004_vpn_upstream_ha` while
 * `vpn_upstreams`/`vpn_routing_rules` were empty on DinkyDB (where a `SELECT` pre-check masked
 * missing columns). Safely delegates to the fixed `VpnUpstreamHa` migration.
 */
final class VpnUpstreamHaRepair
{
    private PDO|DinkyConnection $pdo;

    public function __construct(PDO|DinkyConnection $pdo)
    {
        $this->pdo = $pdo;
    }

    public function up(): void
    {
        require_once __DIR__ . '/0004_vpn_upstream_ha.php';
        (new VpnUpstreamHa($this->pdo))->up();
    }
}
