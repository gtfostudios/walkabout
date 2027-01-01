<?php

declare(strict_types=1);

use App\Core\Router;
use WalkaboutExt\BunyipDns\BunyipController;

// All Bunyip DNS routes require authentication; granular privilege checks
// (`access_network` for read views, `network_super_admin` or `is_admin` for settings and mutations)
// are enforced in BunyipController.
Router::get('/network', [BunyipController::class, 'index'], ['auth']);
Router::get('/network/settings', [BunyipController::class, 'settings'], ['auth']);

Router::post('/network/blocking', [BunyipController::class, 'toggleBlocking'], ['auth']);
Router::post('/network/blocklists/update', [BunyipController::class, 'updateBlocklists'], ['auth']);
Router::post('/network/blocklists', [BunyipController::class, 'addBlocklist'], ['auth']);
Router::post('/network/blocklists/toggle', [BunyipController::class, 'toggleBlocklist'], ['auth']);
Router::post('/network/blocklists/delete', [BunyipController::class, 'deleteBlocklist'], ['auth']);

Router::post('/network/rules', [BunyipController::class, 'addDomainRule'], ['auth']);
Router::post('/network/rules/delete', [BunyipController::class, 'deleteDomainRule'], ['auth']);

Router::post('/network/dns/hosts', [BunyipController::class, 'addDnsHost'], ['auth']);
Router::post('/network/dns/hosts/delete', [BunyipController::class, 'deleteDnsHost'], ['auth']);
Router::post('/network/dns/cnames', [BunyipController::class, 'addCname'], ['auth']);
Router::post('/network/dns/cnames/delete', [BunyipController::class, 'deleteCname'], ['auth']);

Router::post('/network/dhcp/hosts', [BunyipController::class, 'addDhcpHost'], ['auth']);
Router::post('/network/dhcp/hosts/delete', [BunyipController::class, 'deleteDhcpHost'], ['auth']);

Router::post('/network/settings/nodes', [BunyipController::class, 'saveNode'], ['auth']);
Router::post('/network/settings/nodes/{id}/delete', [BunyipController::class, 'deleteNode'], ['auth']);
Router::post('/network/settings/nodes/{id}/test', [BunyipController::class, 'testNode'], ['auth']);
Router::post('/network/settings', [BunyipController::class, 'saveSettings'], ['auth']);
Router::post('/network/settings/sync-vpn', [BunyipController::class, 'syncVpnNow'], ['auth']);
