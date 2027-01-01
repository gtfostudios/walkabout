<?php

declare(strict_types=1);

use App\Core\Auth;
use App\Core\Config;
use App\Core\ExtensionLoader;
use App\Core\Router;
use App\Core\View;

Router::get('/vpn', static function (): void {
    $manifest = ExtensionLoader::get('vpn') ?? [];
    $prereqs = ExtensionLoader::checkPrerequisites($manifest);
    $cfgFile = Config::configPath('vpn.php');
    $cfg = is_file($cfgFile) ? (require $cfgFile) : null;
    View::render('@ext:vpn/index', [
        'title' => 'VPN',
        'fullBleed' => true,
        'prereqs' => $prereqs,
        'vpnConfig' => is_array($cfg) ? $cfg : null,
        'canFull' => Auth::hasPrivilege('vpn_full'),
        'canSplit' => Auth::hasPrivilege('vpn_split'),
        'canAdmin' => Auth::hasPrivilege('vpn_admin'),
    ]);
}, ['priv:vpn_split|vpn_full|vpn_admin']);

Router::get('/admin/vpn/settings', static function (): void {
    $cfgFile = Config::configPath('vpn.php');
    $cfg = is_file($cfgFile) ? (require $cfgFile) : null;
    View::render('@ext:vpn/settings', [
        'title' => 'VPN Settings',
        'fullBleed' => true,
        'vpnConfig' => is_array($cfg) ? $cfg : null,
    ]);
}, ['admin']);
