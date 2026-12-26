<?php

declare(strict_types=1);

/**
 * Dynamic CLI handler invoked by `walkabout vpn <status|setup>`.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $sub = $args[0] ?? 'status';
    echo "VPN module ({$sub}): requires companion WireGuard VPN daemon and 'qrencode'.\n";
    return 0;
};
