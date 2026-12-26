<?php

declare(strict_types=1);

use App\Core\Config;

/**
 * Dynamic CLI handler invoked by `walkabout chat <status|setup-cloudflare>`.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $sub = $args[0] ?? 'status';
    if ($sub === 'setup-cloudflare') {
        $cfgFile = Config::configPath('cloudflare_turn.php');
        echo "Chat WebRTC Voice/Video - Cloudflare TURN & Tunnel Setup\n";
        echo "  Prerequisites: cloudflared (optional for Tunnel) + Cloudflare Calls TURN key.\n";
        echo "  1. Create a TURN Token ID and API Token in Cloudflare Dashboard -> Calls -> TURN.\n";
        echo "  2. Run: walkabout chat setup-cloudflare --token-id <id> --api-token <token>\n";
        echo "     (or configure self-hosted coturn / STUN in {$cfgFile}).\n";
        return 0;
    }

    echo "Chat module active (human messaging + WebRTC calls; zero AI dependencies).\n";
    return 0;
};
