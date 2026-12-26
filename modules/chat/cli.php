<?php

declare(strict_types=1);

use App\Core\Config;

/**
 * Dynamic CLI handler invoked by `walkabout chat <status|setup-cloudflare|setup-cooee>`.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $sub = $args[0] ?? 'status';
    if ($sub === 'setup-cloudflare') {
        $cfgFile = Config::configPath('cloudflare_turn.php');
        echo "Chat WebRTC Voice/Video - Cloudflare TURN & Tunnel Setup\n";
        echo "  Prerequisites: cooee (WebSocket/WebRTC signaling) + Cloudflare Calls TURN key.\n";
        echo "  1. Create a TURN Token ID and API Token in Cloudflare Dashboard -> Calls -> TURN.\n";
        echo "  2. Run: walkabout chat setup-cloudflare --token-id <id> --api-token <token>\n";
        echo "     (or configure self-hosted coturn / STUN in {$cfgFile}).\n";
        return 0;
    }

    if ($sub === 'setup-cooee') {
        echo "Chat Real-Time Signaling Setup (cooee)\n";
        echo "  1. Install cooee from https://github.com/gtfostudios/cooee\n";
        echo "  2. Enable cooee.service on 127.0.0.1:8085 and proxy /ws via dropbear-httpd or Apache 2.4.\n";
        return 0;
    }

    $hasCooee = is_executable('/usr/local/bin/cooee') || is_executable('/usr/bin/cooee');
    echo 'Chat module active (cooee signaling relay: ' . ($hasCooee ? 'installed' : 'not installed - run `walkabout chat setup-cooee`') . ").\n";
    return 0;
};
