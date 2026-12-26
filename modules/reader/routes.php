<?php

declare(strict_types=1);

use App\Core\Router;
use App\Core\View;

Router::get('/reader', static function (): void {
    View::render('@ext:reader/index', ['title' => 'Reader']);
}, ['auth']);
