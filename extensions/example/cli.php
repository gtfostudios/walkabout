<?php

declare(strict_types=1);

/**
 * Dynamic CLI handler invoked by `walkabout example [args...]`.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $sub = $args[0] ?? 'status';
    echo "Example module CLI invoked (subcommand: {$sub})\n";
    return 0;
};
