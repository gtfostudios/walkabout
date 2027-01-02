<?php

declare(strict_types=1);

use App\Core\Router;
use WalkaboutExt\Torrents\TorrentsController;

Router::get('/torrents', [TorrentsController::class, 'index'], ['auth']);
Router::get('/torrents/ipfilter', [TorrentsController::class, 'ipfilter'], ['auth']);
Router::get('/torrents/settings', [TorrentsController::class, 'settings'], ['auth']);
Router::get('/torrents/settings/limits', [TorrentsController::class, 'settingsLimits'], ['auth']);
Router::get('/torrents/api/state', [TorrentsController::class, 'apiState'], ['auth']);
Router::get('/torrents/api/ipfilter', [TorrentsController::class, 'apiIpFilter'], ['auth']);
Router::get('/torrents/api/settings', [TorrentsController::class, 'apiSettings'], ['auth']);

Router::post('/torrents/add', [TorrentsController::class, 'addTorrent'], ['auth']);
Router::post('/torrents/{hash}/pause', [TorrentsController::class, 'pauseTorrent'], ['auth']);
Router::post('/torrents/{hash}/resume', [TorrentsController::class, 'resumeTorrent'], ['auth']);
Router::post('/torrents/{hash}/options', [TorrentsController::class, 'updateTorrentOptions'], ['auth']);
Router::post('/torrents/{hash}/files', [TorrentsController::class, 'updateTorrentFiles'], ['auth']);
Router::post('/torrents/{hash}/trust', [TorrentsController::class, 'trustTorrent'], ['auth']);
Router::post('/torrents/{hash}/remove', [TorrentsController::class, 'removeTorrent'], ['auth']);
Router::post('/torrents/limits', [TorrentsController::class, 'saveLimits'], ['auth']);

Router::post('/torrents/ipfilter/feeds', [TorrentsController::class, 'saveFeed'], ['auth']);
Router::post('/torrents/ipfilter/feeds/{id}/toggle', [TorrentsController::class, 'toggleFeed'], ['auth']);
Router::post('/torrents/ipfilter/feeds/{id}/delete', [TorrentsController::class, 'deleteFeed'], ['auth']);
Router::post('/torrents/ipfilter/refresh', [TorrentsController::class, 'refreshIpFilter'], ['auth']);
Router::post('/torrents/ipfilter/settings', [TorrentsController::class, 'saveIpFilterSettings'], ['auth']);
Router::post('/torrents/ipfilter/bans', [TorrentsController::class, 'banPeer'], ['auth']);
Router::post('/torrents/ipfilter/unban', [TorrentsController::class, 'unbanPeer'], ['auth']);

Router::post('/torrents/settings', [TorrentsController::class, 'saveSettings'], ['auth']);
Router::post('/torrents/settings/vpn', [TorrentsController::class, 'saveVpnConfig'], ['auth']);
Router::post('/torrents/settings/security', [TorrentsController::class, 'saveSecuritySettings'], ['auth']);
