<?php

declare(strict_types=1);

use App\Core\Config;
use App\Core\Router;
use App\Core\View;

Router::get('/admin/analytics', static function (): void {
    $configured = is_file(Config::configPath('cloudflare_analytics.php'));
    View::render('@ext:web-analytics/index', ['title' => 'Web Analytics', 'configured' => $configured]);
}, ['admin']);
