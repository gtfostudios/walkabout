<?php

declare(strict_types=1);

/**
 * Dynamic CLI handler invoked by `walkabout reader <status|fetch <url>>`.
 * Delegates feed fetching and parsing to the standalone `tucker` Rust CLI.
 *
 * @param list<string> $args
 */
return static function (array $args): int {
    $sub = $args[0] ?? 'status';
    $tuckerBin = is_executable('/usr/local/bin/tucker') ? '/usr/local/bin/tucker'
        : (is_executable('/usr/bin/tucker') ? '/usr/bin/tucker' : '');

    if ($sub === 'fetch') {
        $url = trim((string)($args[1] ?? ''));
        if ($url === '') {
            fwrite(STDERR, "Usage: walkabout reader fetch <feed-url>\n");
            return 1;
        }
        if ($tuckerBin === '') {
            fwrite(STDERR, "Missing prerequisite: install tucker from https://github.com/gtfostudios/tucker\n");
            return 1;
        }
        $proc = proc_open(
            [$tuckerBin, 'fetch', $url, '--format', 'json'],
            [0 => STDIN, 1 => STDOUT, 2 => STDERR],
            $pipes
        );
        return is_resource($proc) ? proc_close($proc) : 1;
    }

    echo 'Reader module active (tucker parser CLI: '
        . ($tuckerBin !== '' ? $tuckerBin : 'not installed - see https://github.com/gtfostudios/tucker')
        . ").\n";
    return 0;
};
