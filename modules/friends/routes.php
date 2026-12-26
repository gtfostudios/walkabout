<?php

declare(strict_types=1);

use App\Core\ModuleRegistry;
use App\Core\Router;
use App\Core\View;

Router::get('/friends', static function (): void {
    View::render('@ext:friends/index', [
        'title' => 'Friends',
        'chatActive' => ModuleRegistry::isActive('chat'),
    ]);
}, ['auth']);
