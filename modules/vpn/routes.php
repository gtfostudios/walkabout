<?php

declare(strict_types=1);

use App\Core\ExtensionLoader;
use App\Core\Router;
use App\Core\View;

Router::get('/vpn', static function (): void {
    $manifest = ExtensionLoader::get('vpn') ?? [];
    $prereqs = ExtensionLoader::checkPrerequisites($manifest);
    View::render('@ext:vpn/index', ['title' => 'VPN', 'prereqs' => $prereqs]);
}, ['auth']);
