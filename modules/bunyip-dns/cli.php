<?php

declare(strict_types=1);

use App\Core\Config;

/**
 * Dynamic CLI handler invoked by `walkabout bunyip-dns <status|setup>`.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $sub = $args[0] ?? 'status';
    if ($sub === 'setup') {
        $url = $args[1] ?? 'http://127.0.0.1:8080/api';
        $cfgFile = Config::configPath('bunyip_dns.php');
        echo "Bunyip DNS setup:\n";
        echo "  1. Ensure the bunyip-dns daemon is running (https://github.com/gtfostudios/bunyip-dns).\n";
        echo "  2. API URL: {$url}\n";
        echo "  3. Config path: {$cfgFile}\n";
        return 0;
    }

    echo "Bunyip DNS extension active (requires bunyip-dns daemon).\n";
    return 0;
};
