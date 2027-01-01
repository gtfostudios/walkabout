<?php

declare(strict_types=1);

use App\Core\Router;
use WalkaboutExt\Chat\ChatController;

// All Chat routes require authentication; granular privilege checks
// (`chat_use`, `chat_calls`, and admin for settings) plus CSRF checks on POSTs
// are enforced inside ChatController.
Router::get('/chat', [ChatController::class, 'index'], ['auth']);

Router::get('/api/chat/threads', [ChatController::class, 'listThreads'], ['auth']);
Router::post('/api/chat/threads', [ChatController::class, 'createThread'], ['auth']);
Router::get('/api/chat/threads/{id}/messages', [ChatController::class, 'listMessages'], ['auth']);
Router::post('/api/chat/threads/{id}/messages', [ChatController::class, 'sendMessage'], ['auth']);
Router::post('/api/chat/threads/{id}/attachments', [ChatController::class, 'uploadAttachment'], ['auth']);
Router::get('/api/chat/attachments/{id}', [ChatController::class, 'downloadAttachment'], ['auth']);
Router::post('/api/chat/messages/{id}/edit', [ChatController::class, 'editMessage'], ['auth']);
Router::post('/api/chat/messages/{id}/react', [ChatController::class, 'toggleReaction'], ['auth']);
Router::post('/api/chat/messages/{id}/delete', [ChatController::class, 'deleteMessage'], ['auth']);
Router::post('/api/chat/threads/{id}/read', [ChatController::class, 'markRead'], ['auth']);

Router::get('/api/calls/config', [ChatController::class, 'callConfig'], ['auth']);
Router::post('/api/calls/start', [ChatController::class, 'startCall'], ['auth']);
Router::post('/api/calls/{id}/join', [ChatController::class, 'joinCall'], ['auth']);
Router::post('/api/calls/{id}/decline', [ChatController::class, 'declineCall'], ['auth']);
Router::post('/api/calls/{id}/end', [ChatController::class, 'endCall'], ['auth']);

Router::post('/admin/chat/settings', [ChatController::class, 'saveSettings'], ['auth']);
