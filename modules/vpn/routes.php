<?php

declare(strict_types=1);

use App\Core\Router;
use WalkaboutExt\Vpn\VpnController;

// All VPN routes require authentication; fine-grained privilege checks
// (`vpn_split`, `vpn_full`, `vpn_admin`, or admin) are enforced in VpnController.
Router::get('/vpn', [VpnController::class, 'index'], ['auth']);
Router::get('/admin/vpn', [VpnController::class, 'admin'], ['auth']);
Router::get('/admin/vpn/settings', [VpnController::class, 'settings'], ['auth']);

Router::post('/vpn/peers', [VpnController::class, 'createPeer'], ['auth']);
Router::post('/vpn/peers/{id}/rotate', [VpnController::class, 'rotatePeer'], ['auth']);
Router::post('/vpn/peers/{id}/pause', [VpnController::class, 'pausePeer'], ['auth']);
Router::post('/vpn/peers/{id}/resume', [VpnController::class, 'resumePeer'], ['auth']);
Router::post('/vpn/peers/{id}/delete', [VpnController::class, 'deletePeer'], ['auth']);

Router::post('/admin/vpn/peers/{id}/assign', [VpnController::class, 'assignPeerOwner'], ['auth']);
Router::post('/admin/vpn/gateways', [VpnController::class, 'saveGateway'], ['auth']);
Router::post('/admin/vpn/gateways/{id}/delete', [VpnController::class, 'deleteGateway'], ['auth']);
Router::post('/admin/vpn/gateways/{id}/test', [VpnController::class, 'testGateway'], ['auth']);
Router::post('/admin/vpn/gateways/{id}/adopt', [VpnController::class, 'adoptGateway'], ['auth']);
Router::post('/admin/vpn/settings', [VpnController::class, 'saveSettings'], ['auth']);

Router::get('/admin/vpn/upstreams/pia-regions', [VpnController::class, 'piaRegions'], ['auth']);
Router::post('/admin/vpn/upstreams', [VpnController::class, 'saveUpstream'], ['auth']);
Router::post('/admin/vpn/upstreams/{id}/toggle', [VpnController::class, 'toggleUpstream'], ['auth']);
Router::post('/admin/vpn/upstreams/{id}/refresh', [VpnController::class, 'refreshUpstream'], ['auth']);
Router::post('/admin/vpn/upstreams/{id}/delete', [VpnController::class, 'deleteUpstream'], ['auth']);

Router::post('/vpn/routing', [VpnController::class, 'saveRoutingRule'], ['auth']);
Router::post('/vpn/routing/{id}/toggle', [VpnController::class, 'toggleRoutingRule'], ['auth']);
Router::post('/vpn/routing/{id}/delete', [VpnController::class, 'deleteRoutingRule'], ['auth']);
