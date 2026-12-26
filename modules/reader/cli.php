<?php

declare(strict_types=1);

/**
 * Dynamic CLI handler invoked by `walkabout reader <status|fetch>`.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $sub = $args[0] ?? 'status';
    echo "Reader module CLI invoked (subcommand: {$sub}, User-Agent: WalkaboutReader/1.0)\n";
    return 0;
};
