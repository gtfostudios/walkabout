<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn;

use App\Core\Alert;
use App\Core\Auth;
use App\Core\Controller;
use App\Core\CSRF;
use App\Core\ExtensionLoader;
use App\Core\Json;
use App\Core\Request;
use App\Core\Router;
use App\Core\View;
use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * HTTP controller for the Walkabout VPN extension (`/vpn`, `/admin/vpn`, `/admin/vpn/settings`,
 * and JSON peer/gateway management endpoints).
 *
 * Security boundaries:
 * - Enforces granular privilege checks (`vpn_split`, `vpn_full`, `vpn_admin`, or `is_admin`).
 * - Verifies CSRF tokens (`X-CSRF-Token` header or `csrf_token` field) on every POST endpoint.
 * - Marks key/QR responses with `Cache-Control: no-store, private`.
 * - Never exposes raw or encrypted gateway bearer tokens to HTML views or JSON responses.
 */
final class VpnController extends Controller
{
    private VpnService $service;

    /** @var (Closure(int, array<string, mixed>, array<string, string>): void)|null */
    private ?Closure $jsonResponder;

    /** @var (Closure(string, array<string, mixed>, int): void)|null */
    private ?Closure $viewResponder;

    /** @var (Closure(): ?array<string, mixed>)|null */
    private ?Closure $userResolver;

    /** @var (Closure(string): bool)|null */
    private ?Closure $privilegeChecker;

    /** @var (Closure(): array<string, mixed>)|null */
    private ?Closure $bodyResolver;

    /** @var (Closure(): ?string)|null */
    private ?Closure $csrfResolver;

    /**
     * @param (Closure(int, array<string, mixed>, array<string, string>): void)|null $jsonResponder
     * @param (Closure(string, array<string, mixed>, int): void)|null $viewResponder
     * @param (Closure(): ?array<string, mixed>)|null $userResolver
     * @param (Closure(string): bool)|null $privilegeChecker
     * @param (Closure(): array<string, mixed>)|null $bodyResolver
     * @param (Closure(): ?string)|null $csrfResolver
     */
    public function __construct(
        ?VpnService $service = null,
        ?Closure $jsonResponder = null,
        ?Closure $viewResponder = null,
        ?Closure $userResolver = null,
        ?Closure $privilegeChecker = null,
        ?Closure $bodyResolver = null,
        ?Closure $csrfResolver = null
    ) {
        $this->service = $service ?? new VpnService();
        $this->jsonResponder = $jsonResponder;
        $this->viewResponder = $viewResponder;
        $this->userResolver = $userResolver;
        $this->privilegeChecker = $privilegeChecker;
        $this->bodyResolver = $bodyResolver;
        $this->csrfResolver = $csrfResolver;
    }

    // -------------------------------------------------------------------------
    // Page Views (GET)
    // -------------------------------------------------------------------------

    /**
     * GET /vpn - Self-service VPN workspace.
     *
     * @param array<string, string> $params
     */
    public function index(array $params = []): void
    {
        $user = $this->currentUser();
        if ($user === null) {
            Router::redirectTo('/login');
            return;
        }

        $isAdmin = !empty($user['is_admin']);
        $canAdmin = $isAdmin || $this->hasPriv('vpn_admin');
        $canFull = $canAdmin || $this->hasPriv('vpn_full');
        $canSplit = $canFull || $this->hasPriv('vpn_split');

        if (!$canSplit && !$canFull && !$canAdmin) {
            $this->renderForbiddenHtml('You do not have permission to access the VPN module.');
            return;
        }

        $error = null;
        $gateways = [];
        $peers = [];
        $settings = VpnRepository::DEFAULT_SETTINGS;
        try {
            $gateways = $this->service->getGatewaysWithStatus(true);
            $rawPeers = $this->service->repository()->listPeersByUser((int)$user['id']);
            $peers = $this->service->enrichPeersWithTelemetry($rawPeers);
            $settings = $this->service->repository()->getSettings();
        } catch (\Throwable $e) {
            $error = $e->getMessage();
        }

        $upstreams = $this->safeLoadUpstreams();
        $routingRules = $this->safeLoadRoutingRules((int)$user['id'], true);
        $providers = $this->safeProviderCatalog();
        $servicePresets = $this->safeServicePresets();

        $this->renderPage('@ext:vpn/index', [
            'title' => 'VPN',
            'fullBleed' => true,
            'activeNavSlug' => 'vpn',
            'user' => $user,
            'isAdmin' => $isAdmin,
            'canSplit' => $canSplit,
            'canFull' => $canFull,
            'canAdmin' => $canAdmin,
            'gateways' => $gateways,
            'peers' => $peers,
            'upstreams' => $upstreams,
            'routingRules' => $routingRules,
            'providers' => $providers,
            'servicePresets' => $servicePresets,
            'settings' => $settings,
            'csrfToken' => CSRF::token(),
            'prereqs' => $this->loadPrereqs($gateways),
            'flash' => $this->consumeFlashMessage(),
            'error' => $error,
        ]);
    }

    /**
     * GET /admin/vpn - Admin fleet gateways & all peers workspace.
     *
     * @param array<string, string> $params
     */
    public function admin(array $params = []): void
    {
        $user = $this->currentUser();
        if ($user === null) {
            Router::redirectTo('/login');
            return;
        }

        $isAdmin = !empty($user['is_admin']);
        $canAdmin = $isAdmin || $this->hasPriv('vpn_admin');
        if (!$canAdmin) {
            $this->renderForbiddenHtml('VPN administrator privileges are required to view all peers and gateways.');
            return;
        }

        $error = null;
        $gateways = [];
        $peers = [];
        $users = [];
        $settings = VpnRepository::DEFAULT_SETTINGS;
        try {
            $gateways = $this->service->getGatewaysWithStatus(false);
            $rawPeers = $this->service->repository()->listAllPeers();
            $peers = $this->service->enrichPeersWithTelemetry($rawPeers);
            $users = $this->service->repository()->listUsers();
            $settings = $this->service->repository()->getSettings();
        } catch (\Throwable $e) {
            $error = $e->getMessage();
        }

        $upstreams = $this->safeLoadUpstreams();
        $routingRules = $this->safeLoadRoutingRules(null, true);
        $providers = $this->safeProviderCatalog();
        $servicePresets = $this->safeServicePresets();

        $this->renderPage('@ext:vpn/admin', [
            'title' => 'VPN Administration',
            'fullBleed' => true,
            'activeNavSlug' => 'vpn',
            'user' => $user,
            'isAdmin' => $isAdmin,
            'canAdmin' => $canAdmin,
            'canFull' => true,
            'canSplit' => true,
            'gateways' => $gateways,
            'peers' => $peers,
            'users' => $users,
            'upstreams' => $upstreams,
            'routingRules' => $routingRules,
            'providers' => $providers,
            'servicePresets' => $servicePresets,
            'settings' => $settings,
            'csrfToken' => CSRF::token(),
            'prereqs' => $this->loadPrereqs($gateways),
            'flash' => $this->consumeFlashMessage(),
            'error' => $error,
        ]);
    }

    /**
     * GET /admin/vpn/settings - Admin gateways & general VPN settings workspace.
     *
     * @param array<string, string> $params
     */
    public function settings(array $params = []): void
    {
        $user = $this->currentUser();
        if ($user === null) {
            Router::redirectTo('/login');
            return;
        }

        $isAdmin = !empty($user['is_admin']);
        $canAdmin = $isAdmin || $this->hasPriv('vpn_admin');
        if (!$canAdmin) {
            $this->renderForbiddenHtml('VPN administrator privileges are required to manage VPN settings.');
            return;
        }

        $error = null;
        $gateways = [];
        $settings = VpnRepository::DEFAULT_SETTINGS;
        try {
            $gateways = $this->service->getGatewaysWithStatus(false);
            $settings = $this->service->repository()->getSettings();
        } catch (\Throwable $e) {
            $error = $e->getMessage();
        }

        $upstreams = $this->safeLoadUpstreams();
        $routingRules = $this->safeLoadRoutingRules(null, true);
        $providers = $this->safeProviderCatalog();
        $servicePresets = $this->safeServicePresets();

        $this->renderPage('@ext:vpn/settings', [
            'title' => 'VPN Settings',
            'fullBleed' => true,
            'activeNavSlug' => 'vpn',
            'user' => $user,
            'isAdmin' => $isAdmin,
            'canAdmin' => $canAdmin,
            'gateways' => $gateways,
            'upstreams' => $upstreams,
            'routingRules' => $routingRules,
            'providers' => $providers,
            'servicePresets' => $servicePresets,
            'settings' => $settings,
            'csrfToken' => CSRF::token(),
            'prereqs' => $this->loadPrereqs($gateways),
            'flash' => $this->consumeFlashMessage(),
            'error' => $error,
        ]);
    }

    // -------------------------------------------------------------------------
    // Peer Mutations (POST JSON)
    // -------------------------------------------------------------------------

    /**
     * POST /vpn/peers - Create a new peer and return one-time `.conf` + QR SVG.
     *
     * @param array<string, string> $params
     */
    public function createPeer(array $params = []): void
    {
        $user = $this->requireAuthenticatedJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $isAdmin = !empty($user['is_admin']);
        $canAdmin = $isAdmin || $this->hasPriv('vpn_admin');
        $canFull = $canAdmin || $this->hasPriv('vpn_full');
        $canSplit = $canFull || $this->hasPriv('vpn_split');
        if (!$canSplit && !$canFull && !$canAdmin) {
            $this->emitJsonError('You do not have permission to create VPN peers.', 403);
            return;
        }

        // Prevent non-admins from passing an arbitrary user_id.
        if (!$canAdmin && array_key_exists('user_id', $body) && (int)$body['user_id'] !== (int)$user['id']) {
            $this->emitJsonError('Only VPN administrators can create peers for other users.', 403);
            return;
        }

        try {
            $result = $this->service->createPeer($user, $body, $canAdmin, $canFull, $canSplit);
            $this->emitJsonOk($result, 200, true);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /vpn/peers/{id}/rotate - Rotate peer keys (and optional tunnel_mode/label) with one-time QR.
     *
     * @param array<string, string> $params
     */
    public function rotatePeer(array $params = []): void
    {
        $user = $this->requireAuthenticatedJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $peerId = (int)($params['id'] ?? 0);
        if ($peerId <= 0) {
            $this->emitJsonError('Invalid peer ID.', 400);
            return;
        }

        $isAdmin = !empty($user['is_admin']);
        $canAdmin = $isAdmin || $this->hasPriv('vpn_admin');
        $canFull = $canAdmin || $this->hasPriv('vpn_full');
        $canSplit = $canFull || $this->hasPriv('vpn_split');
        if (!$canSplit && !$canFull && !$canAdmin) {
            $this->emitJsonError('You do not have permission to manage VPN peers.', 403);
            return;
        }

        try {
            $result = $this->service->rotatePeer($peerId, $user, $body, $canAdmin, $canFull);
            $this->emitJsonOk($result, 200, true);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /vpn/peers/{id}/pause
     *
     * @param array<string, string> $params
     */
    public function pausePeer(array $params = []): void
    {
        $user = $this->requireAuthenticatedJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $peerId = (int)($params['id'] ?? 0);
        if ($peerId <= 0) {
            $this->emitJsonError('Invalid peer ID.', 400);
            return;
        }

        $canAdmin = !empty($user['is_admin']) || $this->hasPriv('vpn_admin');
        if (!$canAdmin && !$this->hasPriv('vpn_split') && !$this->hasPriv('vpn_full')) {
            $this->emitJsonError('You do not have permission to pause VPN peers.', 403);
            return;
        }

        try {
            $res = $this->service->pausePeer($peerId, $user, $canAdmin);
            $this->emitJsonOk($res);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /vpn/peers/{id}/resume
     *
     * @param array<string, string> $params
     */
    public function resumePeer(array $params = []): void
    {
        $user = $this->requireAuthenticatedJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $peerId = (int)($params['id'] ?? 0);
        if ($peerId <= 0) {
            $this->emitJsonError('Invalid peer ID.', 400);
            return;
        }

        $canAdmin = !empty($user['is_admin']) || $this->hasPriv('vpn_admin');
        if (!$canAdmin && !$this->hasPriv('vpn_split') && !$this->hasPriv('vpn_full')) {
            $this->emitJsonError('You do not have permission to resume VPN peers.', 403);
            return;
        }

        try {
            $res = $this->service->resumePeer($peerId, $user, $canAdmin);
            $this->emitJsonOk($res);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /vpn/peers/{id}/delete
     *
     * @param array<string, string> $params
     */
    public function deletePeer(array $params = []): void
    {
        $user = $this->requireAuthenticatedJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $peerId = (int)($params['id'] ?? 0);
        if ($peerId <= 0) {
            $this->emitJsonError('Invalid peer ID.', 400);
            return;
        }

        $canAdmin = !empty($user['is_admin']) || $this->hasPriv('vpn_admin');
        if (!$canAdmin && !$this->hasPriv('vpn_split') && !$this->hasPriv('vpn_full')) {
            $this->emitJsonError('You do not have permission to delete VPN peers.', 403);
            return;
        }

        try {
            $res = $this->service->deletePeer($peerId, $user, $canAdmin);
            $this->emitJsonOk(['gateway_warnings' => $res['gateway_warnings']]);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    // -------------------------------------------------------------------------
    // Admin Mutations: Peer Assignment, Gateways, Settings (POST)
    // -------------------------------------------------------------------------

    /**
     * POST /admin/vpn/peers/{id}/assign
     *
     * @param array<string, string> $params
     */
    public function assignPeerOwner(array $params = []): void
    {
        $user = $this->requireAdminJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $peerId = (int)($params['id'] ?? 0);
        if ($peerId <= 0) {
            $this->emitJsonError('Invalid peer ID.', 400);
            return;
        }

        $rawUid = $body['user_id'] ?? null;
        $targetUserId = ($rawUid !== null && $rawUid !== '' && is_numeric($rawUid) && (int)$rawUid > 0)
            ? (int)$rawUid
            : null;

        try {
            $peer = $this->service->assignPeerOwner($peerId, $targetUserId);
            $this->emitJsonOk(['peer' => $peer]);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /admin/vpn/gateways
     *
     * @param array<string, string> $params
     */
    public function saveGateway(array $params = []): void
    {
        $user = $this->requireAdminJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        try {
            $gateway = $this->service->saveGateway($body);
            $this->emitJsonOk(['gateway' => $gateway]);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /admin/vpn/gateways/{id}/delete
     *
     * @param array<string, string> $params
     */
    public function deleteGateway(array $params = []): void
    {
        $user = $this->requireAdminJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $gwId = (int)($params['id'] ?? 0);
        if ($gwId <= 0) {
            $this->emitJsonError('Invalid gateway ID.', 400);
            return;
        }

        try {
            $deleted = $this->service->deleteGateway($gwId);
            if (!$deleted) {
                $this->emitJsonError('VPN gateway not found.', 404);
                return;
            }
            $this->emitJsonOk([]);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /admin/vpn/gateways/{id}/test
     *
     * @param array<string, string> $params
     */
    public function testGateway(array $params = []): void
    {
        $user = $this->requireAdminJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $gwId = (int)($params['id'] ?? 0);
        if ($gwId <= 0) {
            $this->emitJsonError('Invalid gateway ID.', 400);
            return;
        }

        try {
            $result = $this->service->testGateway($gwId);
            $this->emitJsonOk($result);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /admin/vpn/gateways/{id}/adopt
     *
     * @param array<string, string> $params
     */
    public function adoptGateway(array $params = []): void
    {
        $user = $this->requireAdminJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $gwId = (int)($params['id'] ?? 0);
        if ($gwId <= 0) {
            $this->emitJsonError('Invalid gateway ID.', 400);
            return;
        }

        try {
            $result = $this->service->adoptGateway($gwId, false);
            $this->emitJsonOk([
                'imported_count' => $result['imported_count'],
                'existing_count' => $result['existing_count'],
                'gateway' => $result['gateway'],
            ]);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /admin/vpn/settings
     *
     * @param array<string, string> $params
     */
    public function saveSettings(array $params = []): void
    {
        $wantsJson = $this->expectsJson();
        $user = $this->currentUser();
        if ($user === null) {
            if ($wantsJson) {
                $this->emitJsonError('Authentication required.', 401);
            } else {
                Router::redirectTo('/login');
            }
            return;
        }
        if (empty($user['is_admin']) && !$this->hasPriv('vpn_admin')) {
            if ($wantsJson) {
                $this->emitJsonError('VPN administrator privileges are required.', 403);
            } else {
                $this->renderForbiddenHtml('VPN administrator privileges are required.');
            }
            return;
        }

        $body = $this->readRequestBody();
        if (!$this->verifyCsrfToken($body)) {
            if ($wantsJson) {
                $this->emitJsonError('Invalid or missing CSRF token.', 403);
            } else {
                $this->renderForbiddenHtml('Invalid or missing CSRF token.');
            }
            return;
        }

        // Normalize boolean toggles when posted from HTML forms (unchecked switches may be omitted).
        if (!$wantsJson) {
            $body['dns_sync_enabled'] = !empty($body['dns_sync_enabled']) ? '1' : '0';
            $body['ddns_enabled'] = !empty($body['ddns_enabled']) ? '1' : '0';
            $body['allow_user_routing'] = !empty($body['allow_user_routing']) ? '1' : '0';
        } elseif (array_key_exists('allow_user_routing', $body)) {
            $body['allow_user_routing'] = filter_var($body['allow_user_routing'], FILTER_VALIDATE_BOOL) ? '1' : '0';
        }

        try {
            $saved = $this->service->repository()->saveSettings($body);
            if ($wantsJson) {
                $this->emitJsonOk(['settings' => $saved]);
                return;
            }
            if (class_exists(Alert::class)) {
                Alert::flash('VPN settings saved.', 'success', 'toast');
            }
            Router::redirectTo('/admin/vpn/settings');
        } catch (\Throwable $e) {
            if ($wantsJson) {
                $this->handleExceptionJson($e);
                return;
            }
            if (class_exists(Alert::class)) {
                Alert::flash($e->getMessage(), 'error', 'toast');
            }
            Router::redirectTo('/admin/vpn/settings');
        }
    }

    // -------------------------------------------------------------------------
    // Upstream VPN Providers (Admin JSON)
    // -------------------------------------------------------------------------

    /**
     * GET /admin/vpn/upstreams/pia-regions
     *
     * @param array<string, string> $params
     */
    public function piaRegions(array $params = []): void
    {
        $user = $this->requireAdminJson();
        if ($user === null) {
            return;
        }

        $forceRefresh = isset($_GET['refresh']) && $_GET['refresh'] !== '' && $_GET['refresh'] !== '0';

        try {
            $regions = $this->service->fetchPiaRegions($forceRefresh);
            $this->emitJsonOk(['regions' => $regions], 200, true);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /admin/vpn/upstreams
     *
     * @param array<string, string> $params
     */
    public function saveUpstream(array $params = []): void
    {
        $user = $this->requireAdminJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        try {
            $result = $this->service->saveUpstream($body);
            $this->emitJsonOk($this->sanitizeUpstreamPayload($result), 200, true);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /admin/vpn/upstreams/{id}/toggle
     *
     * @param array<string, string> $params
     */
    public function toggleUpstream(array $params = []): void
    {
        $user = $this->requireAdminJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $upstreamId = (int)($params['id'] ?? 0);
        if ($upstreamId <= 0) {
            $this->emitJsonError('Invalid upstream provider ID.', 400);
            return;
        }

        $rawEnabled = $body['enabled'] ?? $body['is_enabled'] ?? null;
        if ($rawEnabled === null) {
            $this->emitJsonError('Missing enabled flag.', 422);
            return;
        }
        $enabled = filter_var($rawEnabled, FILTER_VALIDATE_BOOL);

        try {
            $result = $this->service->toggleUpstream($upstreamId, $enabled);
            $this->emitJsonOk($this->sanitizeUpstreamPayload($result), 200, true);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /admin/vpn/upstreams/{id}/refresh
     *
     * @param array<string, string> $params
     */
    public function refreshUpstream(array $params = []): void
    {
        $user = $this->requireAdminJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $upstreamId = (int)($params['id'] ?? 0);
        if ($upstreamId <= 0) {
            $this->emitJsonError('Invalid upstream provider ID.', 400);
            return;
        }

        try {
            $result = $this->service->refreshUpstream($upstreamId);
            $this->emitJsonOk($this->sanitizeUpstreamPayload($result), 200, true);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /admin/vpn/upstreams/{id}/delete
     *
     * @param array<string, string> $params
     */
    public function deleteUpstream(array $params = []): void
    {
        $user = $this->requireAdminJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $upstreamId = (int)($params['id'] ?? 0);
        if ($upstreamId <= 0) {
            $this->emitJsonError('Invalid upstream provider ID.', 400);
            return;
        }

        try {
            $result = $this->service->deleteUpstream($upstreamId);
            $this->emitJsonOk($this->sanitizeUpstreamPayload($result), 200, true);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    // -------------------------------------------------------------------------
    // Website / Service Routing Rules (POST JSON)
    // -------------------------------------------------------------------------

    /**
     * POST /vpn/routing
     *
     * @param array<string, string> $params
     */
    public function saveRoutingRule(array $params = []): void
    {
        $user = $this->requireAuthenticatedJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $canAdmin = !empty($user['is_admin']) || $this->hasPriv('vpn_admin');
        $canFull = $canAdmin || $this->hasPriv('vpn_full');
        if (!$canFull) {
            $this->emitJsonError('Full-tunnel VPN or administrator privileges are required to manage routing rules.', 403);
            return;
        }

        $scope = strtolower(trim((string)($body['scope'] ?? 'user')));
        if ($scope === 'global' && !$canAdmin) {
            $this->emitJsonError('Only VPN administrators can manage global routing rules.', 403);
            return;
        }

        try {
            $result = $this->service->saveRoutingRule($body, $user, $canAdmin);
            $this->emitJsonOk($result);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /vpn/routing/{id}/toggle
     *
     * @param array<string, string> $params
     */
    public function toggleRoutingRule(array $params = []): void
    {
        $user = $this->requireAuthenticatedJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $ruleId = (int)($params['id'] ?? 0);
        if ($ruleId <= 0) {
            $this->emitJsonError('Invalid routing rule ID.', 400);
            return;
        }

        $canAdmin = !empty($user['is_admin']) || $this->hasPriv('vpn_admin');
        $canFull = $canAdmin || $this->hasPriv('vpn_full');
        if (!$canFull) {
            $this->emitJsonError('Full-tunnel VPN or administrator privileges are required to manage routing rules.', 403);
            return;
        }

        $rawEnabled = $body['enabled'] ?? $body['is_enabled'] ?? null;
        if ($rawEnabled === null) {
            $this->emitJsonError('Missing enabled flag.', 422);
            return;
        }
        $enabled = filter_var($rawEnabled, FILTER_VALIDATE_BOOL);

        try {
            $result = $this->service->toggleRoutingRule($ruleId, $enabled, $user, $canAdmin);
            $this->emitJsonOk($result);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    /**
     * POST /vpn/routing/{id}/delete
     *
     * @param array<string, string> $params
     */
    public function deleteRoutingRule(array $params = []): void
    {
        $user = $this->requireAuthenticatedJson();
        if ($user === null) {
            return;
        }
        $body = $this->readRequestBody();
        if (!$this->verifyCsrfJson($body)) {
            return;
        }

        $ruleId = (int)($params['id'] ?? 0);
        if ($ruleId <= 0) {
            $this->emitJsonError('Invalid routing rule ID.', 400);
            return;
        }

        $canAdmin = !empty($user['is_admin']) || $this->hasPriv('vpn_admin');
        $canFull = $canAdmin || $this->hasPriv('vpn_full');
        if (!$canFull) {
            $this->emitJsonError('Full-tunnel VPN or administrator privileges are required to manage routing rules.', 403);
            return;
        }

        try {
            $result = $this->service->deleteRoutingRule($ruleId, $user, $canAdmin);
            $this->emitJsonOk($result);
        } catch (\Throwable $e) {
            $this->handleExceptionJson($e);
        }
    }

    // -------------------------------------------------------------------------
    // Internal Auth, CSRF, Input, and Response Helpers
    // -------------------------------------------------------------------------

    /**
     * @return array<string, mixed>|null
     */
    private function currentUser(): ?array
    {
        if ($this->userResolver !== null) {
            return ($this->userResolver)();
        }
        return Auth::user();
    }

    private function hasPriv(string $slug): bool
    {
        if ($this->privilegeChecker !== null) {
            return ($this->privilegeChecker)($slug);
        }
        return Auth::hasPrivilege($slug);
    }

    /**
     * @return array<string, mixed>|null
     */
    private function requireAuthenticatedJson(): ?array
    {
        $user = $this->currentUser();
        if ($user === null) {
            $this->emitJsonError('Authentication required.', 401);
            return null;
        }
        return $user;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function requireAdminJson(): ?array
    {
        $user = $this->requireAuthenticatedJson();
        if ($user === null) {
            return null;
        }
        if (empty($user['is_admin']) && !$this->hasPriv('vpn_admin')) {
            $this->emitJsonError('VPN administrator privileges are required.', 403);
            return null;
        }
        return $user;
    }

    /**
     * @return array<string, mixed>
     */
    private function readRequestBody(): array
    {
        if ($this->bodyResolver !== null) {
            return ($this->bodyResolver)();
        }
        $req = new Request();
        if ($req->isBodyTooLarge()) {
            $this->emitJsonError('Payload too large.', 413);
            return [];
        }
        if ($req->isMalformedJson()) {
            $this->emitJsonError('Invalid JSON payload.', 400);
            return [];
        }
        $body = $req->body();
        if ($body !== []) {
            return $body;
        }
        $raw = file_get_contents('php://input', false, null, 0, 1048576);
        if (is_string($raw) && trim($raw) !== '') {
            $decoded = Json::tryDecode($raw, null, true);
            if (is_array($decoded)) {
                return $decoded;
            }
        }
        return $_POST;
    }

    /**
     * @param array<string, mixed> $body
     */
    private function verifyCsrfToken(array $body): bool
    {
        $submitted = null;
        if ($this->csrfResolver !== null) {
            $submitted = ($this->csrfResolver)();
        } else {
            $header = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? null;
            if (is_string($header) && trim($header) !== '') {
                $submitted = trim($header);
            } elseif (isset($body['csrf_token']) && is_string($body['csrf_token'])) {
                $submitted = trim($body['csrf_token']);
            }
        }
        return CSRF::verify($submitted);
    }

    /**
     * @param array<string, mixed> $body
     */
    private function verifyCsrfJson(array $body): bool
    {
        if (!$this->verifyCsrfToken($body)) {
            $this->emitJsonError('Invalid or missing CSRF token.', 403);
            return false;
        }
        return true;
    }

    private function expectsJson(): bool
    {
        if ($this->jsonResponder !== null) {
            return true;
        }
        $contentType = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? ''));
        $xhr = strtolower((string)($_SERVER['HTTP_X_REQUESTED_WITH'] ?? ''));
        if (str_contains($contentType, 'application/json') || $xhr === 'xmlhttprequest') {
            return true;
        }
        $accept = trim((string)($_SERVER['HTTP_ACCEPT'] ?? ''));
        if ($accept !== '' && (new Request())->negotiateContentType(['text/html', 'application/json']) === 'application/json') {
            return true;
        }
        return false;
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function emitJsonOk(array $payload, int $status = 200, bool $sensitiveNoStore = false): void
    {
        if (!array_key_exists('ok', $payload)) {
            $payload = ['ok' => true] + $payload;
        }
        $cacheControl = $sensitiveNoStore
            ? 'no-store, private'
            : 'no-store, no-cache, must-revalidate, max-age=0';

        if ($this->jsonResponder !== null) {
            ($this->jsonResponder)($status, $payload, [
                'Content-Type' => 'application/json; charset=utf-8',
                'Cache-Control' => $cacheControl,
                'X-Content-Type-Options' => 'nosniff',
            ]);
            return;
        }

        if ($sensitiveNoStore && !headers_sent()) {
            // Ensure key/QR responses always flush with exact `Cache-Control: no-store, private`.
            header_register_callback(static function (): void {
                header('Cache-Control: no-store, private', true);
            });
        }
        $this->respondJsonOk($payload, $status);
    }

    /**
     * @param array<string, mixed> $extra
     */
    private function emitJsonError(string $message, int $status = 400, array $extra = []): void
    {
        $payload = array_merge(['ok' => false, 'error' => $message], $extra);
        if ($this->jsonResponder !== null) {
            ($this->jsonResponder)($status, $payload, [
                'Content-Type' => 'application/json; charset=utf-8',
                'Cache-Control' => 'no-store, private',
                'X-Content-Type-Options' => 'nosniff',
            ]);
            return;
        }
        $this->respondJsonError($message, $status, $extra);
    }

    private function handleExceptionJson(\Throwable $e): void
    {
        $code = (int)$e->getCode();
        if ($e instanceof InvalidArgumentException) {
            $status = ($code >= 400 && $code < 500) ? $code : 422;
        } elseif ($e instanceof RuntimeException && in_array($code, [400, 401, 403, 404, 409, 422, 502, 503], true)) {
            $status = $code;
        } else {
            $status = 500;
        }
        $this->emitJsonError($e->getMessage(), $status);
    }

    /**
     * @param array<string, mixed> $data
     */
    private function renderPage(string $viewRef, array $data, int $status = 200): void
    {
        if ($this->viewResponder !== null) {
            ($this->viewResponder)($viewRef, $data, $status);
            return;
        }
        if ($status !== 200) {
            http_response_code($status);
        }
        View::render($viewRef, $data);
    }

    private function renderForbiddenHtml(string $message): void
    {
        $this->renderPage('errors/forbidden', [
            'title' => 'Access Denied',
            'message' => $message,
            'fullBleed' => false,
        ], 403);
    }

    /**
     * Evaluate VPN prerequisites against the active gateway mode:
     * - 'local' when any enabled gateway runs locally (strictly checks local bins/services)
     * - 'remote' when enabled gateways exist and all run remotely (skips local bins/services)
     * - null / 'unconfigured' when 0 enabled gateways exist (checks only base PHP/module deps)
     *
     * @param list<array<string, mixed>>|null $gateways
     * @return array<string, mixed>
     */
    private function loadPrereqs(?array $gateways = null): array
    {
        $effectiveMode = $this->service->resolveEffectiveMode($gateways);
        $manifest = ExtensionLoader::get('vpn');
        if (!is_array($manifest)) {
            $manifestFile = dirname(__DIR__) . '/manifest.json';
            $raw = is_file($manifestFile) ? @file_get_contents($manifestFile) : false;
            $decoded = is_string($raw) ? Json::tryDecode($raw, null, true) : null;
            if (!is_array($decoded)) {
                return [
                    'ok' => true,
                    'mode' => $effectiveMode ?? 'unconfigured',
                    'missing' => [],
                ];
            }
            $manifest = $decoded;
        }

        $prereqs = ExtensionLoader::checkPrerequisites($manifest, $effectiveMode);
        if ($effectiveMode === null) {
            // When zero gateways are enabled, only base PHP/module requirements may warn;
            // never surface local-only bin/service warnings before a local gateway is configured.
            $baseMissing = array_values(array_filter(
                (array)($prereqs['missing'] ?? []),
                static fn (mixed $item): bool => is_string($item)
                    && (str_starts_with($item, 'php-ext:') || str_starts_with($item, 'extension:'))
            ));
            $prereqs['mode'] = 'unconfigured';
            $prereqs['missing'] = $baseMissing;
            $prereqs['ok'] = empty($baseMissing);
        }

        return $prereqs;
    }

    private function consumeFlashMessage(): ?string
    {
        // Flash notifications are rendered once by layouts/app.phtml via Alert::renderFlash().
        return null;
    }

    /**
     * Load upstream VPN providers with live status without breaking page renders when daemons are offline.
     *
     * @return list<array<string, mixed>>
     */
    private function safeLoadUpstreams(): array
    {
        if (!method_exists($this->service, 'listUpstreamsWithStatus')) {
            return [];
        }
        try {
            $raw = $this->service->listUpstreamsWithStatus();
            if (!is_array($raw)) {
                return [];
            }
            return array_values(array_map(
                fn (mixed $item): array => is_array($item) ? $this->sanitizeUpstreamPayload($item) : [],
                array_filter($raw, 'is_array')
            ));
        } catch (\Throwable) {
            return [];
        }
    }

    /**
     * Load routing rules safely without breaking page renders when upstream schema or daemon is unavailable.
     *
     * @return list<array<string, mixed>>
     */
    private function safeLoadRoutingRules(?int $userId, bool $includeGlobal): array
    {
        if (!method_exists($this->service, 'listRoutingRules')) {
            return [];
        }
        try {
            $raw = $this->service->listRoutingRules($userId, $includeGlobal);
            return is_array($raw) ? array_values(array_filter($raw, 'is_array')) : [];
        } catch (\Throwable) {
            return [];
        }
    }

    /**
     * @return array<string, array<string, mixed>>
     */
    private function safeProviderCatalog(): array
    {
        if (!method_exists($this->service, 'getProviderCatalog')) {
            return [];
        }
        try {
            $raw = $this->service->getProviderCatalog();
            return is_array($raw) ? $raw : [];
        } catch (\Throwable) {
            return [];
        }
    }

    /**
     * @return list<array<string, mixed>>
     */
    private function safeServicePresets(): array
    {
        if (!method_exists($this->service, 'getServicePresets')) {
            return [];
        }
        try {
            $raw = $this->service->getServicePresets();
            return is_array($raw) ? array_values(array_filter($raw, 'is_array')) : [];
        } catch (\Throwable) {
            return [];
        }
    }

    /**
     * Defense-in-depth secret scrubbing: strip any raw or encrypted upstream credential fields
     * before emitting JSON or passing records to views.
     *
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    private function sanitizeUpstreamPayload(array $payload): array
    {
        static $secretKeys = [
            'credentials_encrypted',
            'token_encrypted',
            'private_key',
            'preshared_key',
            'pia_password',
            'pia_token',
            'bearer_token',
            'password',
            'token',
            'gateway_configs',
            'gateway_wg_configs',
        ];

        $clean = [];
        foreach ($payload as $k => $v) {
            if (is_string($k) && in_array($k, $secretKeys, true)) {
                continue;
            }
            $clean[$k] = is_array($v) ? $this->sanitizeUpstreamPayload($v) : $v;
        }
        return $clean;
    }
}
