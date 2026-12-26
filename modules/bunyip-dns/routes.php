<?php

declare(strict_types=1);

use App\Core\Router;
use App\Core\View;

Router::get('/network', static function (): void {
    View::render('@ext:bunyip-dns/index', ['title' => 'Bunyip DNS']);
}, ['auth']);
