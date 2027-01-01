<?php

declare(strict_types=1);

use App\Core\Router;
use WalkaboutExt\Reader\ReaderController;

// All Reader routes require authentication; `reader_use` privilege (admins and `reader_admin`
// always allowed) and CSRF validation are enforced in ReaderController.
Router::get('/reader', [ReaderController::class, 'index'], ['auth']);

Router::get('/api/v1/reader/discover', [ReaderController::class, 'discover'], ['auth']);
Router::post('/api/v1/reader/subscribe', [ReaderController::class, 'subscribe'], ['auth']);
Router::post('/api/v1/reader/unsubscribe', [ReaderController::class, 'unsubscribe'], ['auth']);
Router::post('/api/v1/reader/item/read', [ReaderController::class, 'markItemRead'], ['auth']);
Router::post('/api/v1/reader/item/star', [ReaderController::class, 'toggleItemStar'], ['auth']);
Router::post('/api/v1/reader/mark-all-read', [ReaderController::class, 'markAllRead'], ['auth']);
Router::post('/api/v1/reader/poll', [ReaderController::class, 'poll'], ['auth']);
Router::post('/api/v1/reader/opml/import', [ReaderController::class, 'importOpml'], ['auth']);
Router::get('/api/v1/reader/opml/export', [ReaderController::class, 'exportOpml'], ['auth']);
