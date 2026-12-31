<?php

declare(strict_types=1);

use App\Core\Config;
use App\Core\ExtensionLoader;
use App\Core\Router;
use App\Core\View;

Router::get('/vpn', static function (): void {
    $manifest = ExtensionLoader::get('vpn') ?? [];
    $prereqs = ExtensionLoader::checkPrerequisites($manifest);
    $cfgFile = Config::configPath('vpn.php');
    $cfg = is_file($cfgFile) ? (require $cfgFile) : null;
    View::render('@ext:vpn/index', [
        'title' => 'VPN',
        'prereqs' => $prereqs,
        'vpnConfig' => is_array($cfg) ? $cfg : null,
    ]);
}, ['auth']);
