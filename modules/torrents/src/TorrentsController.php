<?php

declare(strict_types=1);

namespace WalkaboutExt\Torrents;

use App\Core\Auth;
use App\Core\Controller;
use App\Core\CSRF;
use App\Core\Json;
use App\Core\Request;
use App\Core\View;
use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * HTTP controller for the Walkabout Torrents (`dinkybt`) extension.
 *
 * Security boundaries:
 * - Enforces granular privileges (`torrents_view`, `torrents_manage`, `torrents_admin`, or admin).
 * - Verifies CSRF tokens on every POST route.
 * - Restricts `.torrent` uploads to 4 MiB and passes them in-memory to `dinkybt` over Unix socket.
 */
final class TorrentsController extends Controller
{
    private const MAX_TORRENT_UPLOAD_BYTES = 4 * 1024 * 1024;

    private TorrentsService $service;

    /** @var (Closure(int, array<string, mixed>): void)|null */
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
     * @param (Closure(int, array<string, mixed>): void)|null $jsonResponder
     * @param (Closure(string, array<string, mixed>, int): void)|null $viewResponder
     * @param (Closure(): ?array<string, mixed>)|null $userResolver
     * @param (Closure(string): bool)|null $privilegeChecker
     * @param (Closure(): array<string, mixed>)|null $bodyResolver
     * @param (Closure(): ?string)|null $csrfResolver
     */
    public function __construct(
        ?TorrentsService $service = null,
        ?Closure $jsonResponder = null,
        ?Closure $viewResponder = null,
        ?Closure $userResolver = null,
        ?Closure $privilegeChecker = null,
        ?Closure $bodyResolver = null,
        ?Closure $csrfResolver = null
    ) {
        $this->service = $service ?? new TorrentsService();
        $this->jsonResponder = $jsonResponder;
        $this->viewResponder = $viewResponder;
        $this->userResolver = $userResolver;
        $this->privilegeChecker = $privilegeChecker;
        $this->bodyResolver = $bodyResolver;
        $this->csrfResolver = $csrfResolver;
    }

    public function index(): void
    {
        if (!$this->requirePrivilege(['torrents_view', 'torrents_manage', 'torrents_admin'])) {
            return;
        }
        $state = $this->service->dashboardState();
        $this->renderView('index', [
            'pageTitle' => 'Torrents',
            'fullBleed' => true,
            'online' => $state['online'],
            'daemonError' => $state['error'],
            'summary' => $state['summary'],
            'torrents' => $state['torrents'],
            'settings' => $this->service->settings(),
            'canManage' => $this->hasAnyPrivilege(['torrents_manage', 'torrents_admin']),
            'canAdmin' => $this->hasAnyPrivilege(['torrents_admin']),
            'csrfToken' => csrf_token(),
        ]);
    }

    public function ipfilter(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'])) {
            return;
        }
        $state = $this->service->ipFilterState();
        $this->renderView('ipfilter', [
            'pageTitle' => 'Torrents IPFilter & Blocklists',
            'fullBleed' => true,
            'online' => $state['online'],
            'daemonError' => $state['error'],
            'ipfilter' => $state['ipfilter'],
            'canAdmin' => true,
            'csrfToken' => csrf_token(),
        ]);
    }

    public function settings(): void
    {
        $this->renderSettingsTab('connection', 'Torrents Settings');
    }

    public function settingsLimits(): void
    {
        $this->renderSettingsTab('limits', 'Torrents Speed & Security');
    }

    private function renderSettingsTab(string $activeTab, string $pageTitle): void
    {
        if (!$this->requirePrivilege(['torrents_admin'])) {
            return;
        }
        $state = $this->service->dashboardState();
        $this->renderView('settings', [
            'pageTitle' => $pageTitle,
            'fullBleed' => true,
            'activeTab' => $activeTab,
            'online' => $state['online'],
            'daemonError' => $state['error'],
            'summary' => $state['summary'],
            'vpnStatus' => $this->service->vpnTunnelStatus(),
            'settings' => $this->service->settings(),
            'canAdmin' => true,
            'csrfToken' => csrf_token(),
        ]);
    }

    public function apiState(): void
    {
        if (!$this->requirePrivilege(['torrents_view', 'torrents_manage', 'torrents_admin'], true)) {
            return;
        }
        $state = $this->service->dashboardState();
        $state['prepared'] = TorrentsPresenter::presentDashboard($state, $this->service->settings());
        $this->sendJson(200, $state);
    }

    public function apiIpFilter(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true)) {
            return;
        }
        $this->sendJson(200, TorrentsPresenter::presentIpFilter($this->service->ipFilterState()));
    }

    public function apiSettings(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true)) {
            return;
        }
        $this->sendJson(200, TorrentsPresenter::presentSettings(
            $this->service->dashboardState(),
            $this->service->vpnTunnelStatus(),
            $this->service->settings()
        ));
    }

    public function addTorrent(): void
    {
        if (!$this->requirePrivilege(['torrents_manage', 'torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $body = $this->readBody();
        if (empty($body['torrent_b64']) && isset($_FILES['torrent_file']['tmp_name']) && is_uploaded_file($_FILES['torrent_file']['tmp_name'])) {
            $size = (int)($_FILES['torrent_file']['size'] ?? 0);
            if ($size <= 0 || $size > self::MAX_TORRENT_UPLOAD_BYTES) {
                $this->sendJson(422, ['ok' => false, 'error' => 'Torrent file must be between 1 byte and 4 MiB.']);
                return;
            }
            $raw = file_get_contents($_FILES['torrent_file']['tmp_name']);
            if ($raw === false) {
                $this->sendJson(400, ['ok' => false, 'error' => 'Could not read uploaded .torrent file.']);
                return;
            }
            $body['torrent_b64'] = base64_encode($raw);
        }
        $this->runJsonAction(fn () => ['ok' => true, 'torrent' => $this->service->addTorrent($body)]);
    }

    public function pauseTorrent(array|string $params = []): void
    {
        if (!$this->requirePrivilege(['torrents_manage', 'torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $hash = $this->extractRouteParam($params, 'hash');
        $this->runJsonAction(fn () => ['ok' => true, 'result' => $this->service->pauseTorrent($hash)]);
    }

    public function resumeTorrent(array|string $params = []): void
    {
        if (!$this->requirePrivilege(['torrents_manage', 'torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $hash = $this->extractRouteParam($params, 'hash');
        $this->runJsonAction(fn () => ['ok' => true, 'result' => $this->service->resumeTorrent($hash)]);
    }

    public function updateTorrentOptions(array|string $params = []): void
    {
        if (!$this->requirePrivilege(['torrents_manage', 'torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $hash = $this->extractRouteParam($params, 'hash');
        $body = $this->readBody();
        $this->runJsonAction(fn () => ['ok' => true, 'torrent' => $this->service->updateTorrentOptions($hash, $body)]);
    }

    public function updateTorrentFiles(array|string $params = []): void
    {
        if (!$this->requirePrivilege(['torrents_manage', 'torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $hash = $this->extractRouteParam($params, 'hash');
        $body = $this->readBody();
        $priorities = is_array($body['priorities'] ?? null) ? $body['priorities'] : [];
        $this->runJsonAction(fn () => ['ok' => true, 'torrent' => $this->service->updateTorrentFiles($hash, $priorities)]);
    }

    public function trustTorrent(array|string $params = []): void
    {
        if (!$this->requirePrivilege(['torrents_manage', 'torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $hash = $this->extractRouteParam($params, 'hash');
        $body = $this->readBody();
        $resume = !empty($body['resume']);
        $this->runJsonAction(fn () => ['ok' => true, 'torrent' => $this->service->trustTorrent($hash, $resume)]);
    }

    public function removeTorrent(array|string $params = []): void
    {
        if (!$this->requirePrivilege(['torrents_manage', 'torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $hash = $this->extractRouteParam($params, 'hash');
        $body = $this->readBody();
        $deleteFiles = !empty($body['delete_files']);
        $this->runJsonAction(fn () => ['ok' => true, 'result' => $this->service->removeTorrent($hash, $deleteFiles)]);
    }

    public function saveLimits(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $body = $this->readBody();
        $downKib = (int)($body['download_limit_kib'] ?? 0);
        $upKib = (int)($body['upload_limit_kib'] ?? 0);
        $this->runJsonAction(fn () => ['ok' => true, 'limits' => $this->service->saveGlobalLimits($downKib, $upKib)]);
    }

    public function saveFeed(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $body = $this->readBody();
        $this->runJsonAction(fn () => ['ok' => true, 'feed' => $this->service->saveFeed($body)]);
    }

    public function toggleFeed(array|string $params = []): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $id = $this->extractRouteParam($params, 'id');
        $body = $this->readBody();
        $enabled = !empty($body['enabled']);
        $this->runJsonAction(fn () => ['ok' => true, 'feed' => $this->service->toggleFeed($id, $enabled)]);
    }

    public function deleteFeed(array|string $params = []): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $id = $this->extractRouteParam($params, 'id');
        $this->runJsonAction(fn () => ['ok' => true, 'result' => $this->service->deleteFeed($id)]);
    }

    public function refreshIpFilter(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $this->runJsonAction(fn () => ['ok' => true, 'refresh' => $this->service->refreshIpFilter()]);
    }

    public function saveIpFilterSettings(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $body = $this->readBody();
        $applyToTrackers = !empty($body['apply_to_trackers']);
        $allowlistRaw = (string)($body['allowlist_cidrs'] ?? '');
        $this->runJsonAction(fn () => ['ok' => true, 'ipfilter' => $this->service->saveIpFilterSettings($applyToTrackers, $allowlistRaw)]);
    }

    public function banPeer(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $body = $this->readBody();
        $ip = (string)($body['ip'] ?? '');
        $reason = (string)($body['reason'] ?? '');
        $hours = (int)($body['duration_hours'] ?? 24);
        $this->runJsonAction(fn () => ['ok' => true, 'ban' => $this->service->banPeer($ip, $reason, $hours)]);
    }

    public function unbanPeer(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $body = $this->readBody();
        $target = (string)($body['ip_or_cidr'] ?? '');
        $this->runJsonAction(fn () => ['ok' => true, 'result' => $this->service->unbanPeer($target)]);
    }

    public function saveSettings(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $body = $this->readBody();
        $this->runJsonAction(function () use ($body): array {
            $this->service->saveSettings($body);
            return ['ok' => true, 'settings' => $this->service->settings()];
        });
    }

    public function saveVpnConfig(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $body = $this->readBody();
        $rawConfig = (string)($body['wg_config'] ?? '');
        if (trim($rawConfig) === '' && isset($_FILES['wg_file']['tmp_name']) && is_uploaded_file($_FILES['wg_file']['tmp_name'])) {
            $size = (int)($_FILES['wg_file']['size'] ?? 0);
            if ($size <= 0 || $size > 32768) {
                $this->sendJson(422, ['ok' => false, 'error' => 'WireGuard .conf file must be under 32 KiB.']);
                return;
            }
            $fileBytes = file_get_contents($_FILES['wg_file']['tmp_name']);
            if ($fileBytes === false) {
                $this->sendJson(400, ['ok' => false, 'error' => 'Could not read uploaded .conf file.']);
                return;
            }
            $rawConfig = $fileBytes;
        }
        $this->runJsonAction(fn () => ['ok' => true, 'vpn' => $this->service->saveVpnTunnelConfig($rawConfig)]);
    }

    public function saveSecuritySettings(): void
    {
        if (!$this->requirePrivilege(['torrents_admin'], true) || !$this->requireCsrf()) {
            return;
        }
        $body = $this->readBody();
        $this->runJsonAction(fn () => ['ok' => true, 'security' => $this->service->saveSecuritySettings($body)]);
    }

    /**
     * Walkabout Core Router::dispatch() passes matched placeholders as an associative array.
     *
     * @param array<string, mixed>|string $params
     */
    private function extractRouteParam(array|string $params, string $key): string
    {
        if (is_string($params)) {
            return $params;
        }
        return trim((string)($params[$key] ?? ''));
    }

    /** @param Closure(): array<string, mixed> $fn */
    private function runJsonAction(Closure $fn): void
    {
        try {
            $this->sendJson(200, $fn());
        } catch (InvalidArgumentException $e) {
            $this->sendJson(422, ['ok' => false, 'error' => $e->getMessage()]);
        } catch (RuntimeException $e) {
            $this->sendJson(502, ['ok' => false, 'error' => $e->getMessage()]);
        } catch (\Throwable $e) {
            $this->sendJson(500, ['ok' => false, 'error' => $e->getMessage()]);
        }
    }

    /** @param list<string> $privileges */
    private function requirePrivilege(array $privileges, bool $asJson = false): bool
    {
        $user = $this->currentUser();
        if ($user === null) {
            if ($asJson) {
                $this->sendJson(401, ['ok' => false, 'error' => 'Authentication required.']);
            } else {
                http_response_code(401);
            }
            return false;
        }
        if ($this->hasAnyPrivilege($privileges)) {
            return true;
        }
        if ($asJson) {
            $this->sendJson(403, ['ok' => false, 'error' => 'Insufficient Torrents permissions.']);
        } else {
            http_response_code(403);
        }
        return false;
    }

    /** @param list<string> $privileges */
    private function hasAnyPrivilege(array $privileges): bool
    {
        $user = $this->currentUser();
        if ($user !== null && !empty($user['is_admin'])) {
            return true;
        }
        foreach ($privileges as $priv) {
            if ($this->privilegeChecker !== null) {
                if (($this->privilegeChecker)($priv)) {
                    return true;
                }
            } elseif (Auth::isAdmin() || Auth::hasPrivilege($priv)) {
                return true;
            }
        }
        return false;
    }

    /** @return ?array<string, mixed> */
    private function currentUser(): ?array
    {
        if ($this->userResolver !== null) {
            return ($this->userResolver)();
        }
        return Auth::user();
    }

    private function requireCsrf(): bool
    {
        $token = $this->csrfResolver !== null
            ? ($this->csrfResolver)()
            : (string)($_SERVER['HTTP_X_CSRF_TOKEN'] ?? $_POST['csrf_token'] ?? '');

        if ($this->csrfResolver !== null) {
            if ($token === null || $token === '') {
                $this->sendJson(403, ['ok' => false, 'error' => 'Invalid CSRF token.']);
                return false;
            }
            return true;
        }

        if (!CSRF::verify($token)) {
            $this->sendJson(403, ['ok' => false, 'error' => 'Invalid CSRF token.']);
            return false;
        }
        return true;
    }

    /** @return array<string, mixed> */
    private function readBody(): array
    {
        if ($this->bodyResolver !== null) {
            return ($this->bodyResolver)();
        }
        $contentType = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
        if (str_contains($contentType, 'application/json')) {
            $raw = file_get_contents('php://input');
            if (is_string($raw) && trim($raw) !== '') {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    return $decoded;
                }
            }
        }
        return $_POST;
    }

    /** @param array<string, mixed> $data */
    private function renderView(string $name, array $data, int $status = 200): void
    {
        if ($this->viewResponder !== null) {
            ($this->viewResponder)($name, $data, $status);
            return;
        }
        if ($status !== 200) {
            http_response_code($status);
        }
        View::render('@ext:torrents/' . $name, $data);
    }

    /** @param array<string, mixed> $payload */
    private function sendJson(int $status, array $payload): void
    {
        if ($this->jsonResponder !== null) {
            ($this->jsonResponder)($status, $payload);
            return;
        }
        if ($status >= 400 && isset($payload['error'])) {
            $extra = $payload;
            unset($extra['ok'], $extra['error']);
            $this->respondJsonError((string)$payload['error'], $status, $extra);
            return;
        }
        $this->respondJsonOk($payload, $status);
    }
}
