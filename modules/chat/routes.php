<?php

declare(strict_types=1);

use App\Core\EventBus;
use App\Core\Router;
use App\Core\View;

Router::get('/chat', static function (): void {
    $composerActions = EventBus::apply('chat.ui.composer_actions', []);
    $extraParticipants = EventBus::apply('chat.thread.participants', []);
    View::render('@ext:chat/index', [
        'title' => 'Chat',
        'composerActions' => is_array($composerActions) ? $composerActions : [],
        'extraParticipants' => is_array($extraParticipants) ? $extraParticipants : [],
    ]);
}, ['auth']);
