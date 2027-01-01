<?php

declare(strict_types=1);

use App\Core\Router;
use WalkaboutExt\Friends\FriendsController;

// All Friends routes require authentication; granular `use_friends` privilege
// (admins always allowed) and POST CSRF checks are enforced in FriendsController.
Router::get('/friends', [FriendsController::class, 'index'], ['auth']);

Router::get('/api/friends/search', [FriendsController::class, 'search'], ['auth']);
Router::get('/api/friends/suggestions', [FriendsController::class, 'suggestions'], ['auth']);
Router::get('/api/friends/privacy/{id}', [FriendsController::class, 'getPrivacy'], ['auth']);
Router::post('/api/friends/privacy', [FriendsController::class, 'updatePrivacy'], ['auth']);
Router::post('/api/friends/privacy/{id}', [FriendsController::class, 'updatePrivacy'], ['auth']);
Router::post('/api/friends/request', [FriendsController::class, 'sendRequest'], ['auth']);
Router::post('/api/friends/accept', [FriendsController::class, 'acceptRequest'], ['auth']);
Router::post('/api/friends/decline', [FriendsController::class, 'declineRequest'], ['auth']);
Router::post('/api/friends/cancel', [FriendsController::class, 'cancelRequest'], ['auth']);
Router::post('/api/friends/remove', [FriendsController::class, 'removeFriend'], ['auth']);
Router::post('/api/friends/block', [FriendsController::class, 'blockUser'], ['auth']);
Router::post('/api/friends/unblock', [FriendsController::class, 'unblockUser'], ['auth']);
