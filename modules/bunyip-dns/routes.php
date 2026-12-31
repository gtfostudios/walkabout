<?php

declare(strict_types=1);

use App\Core\Config;
use App\Core\Router;
use App\Core\View;

Router::get('/network', static function (): void {
    $cfgFile = Config::configPath('bunyip_dns.php');
    $cfg = is_file($cfgFile) ? (require $cfgFile) : null;
    View::render('@ext:bunyip-dns/index', [
        'title' => 'Bunyip DNS',
        'mode' => is_array($cfg) ? (string)($cfg['mode'] ?? 'local') : '',
        'apiUrl' => is_array($cfg) ? (string)($cfg['api_url'] ?? '') : '',
    ]);
}, ['auth']);
