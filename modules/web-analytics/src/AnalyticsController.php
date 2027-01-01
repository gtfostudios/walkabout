<?php

declare(strict_types=1);

namespace WalkaboutExt\WebAnalytics;

use App\Core\Alert;
use App\Core\Auth;
use App\Core\Controller;
use App\Core\CSRF;
use App\Core\Json;
use App\Core\Request;
use App\Core\Router;
use App\Core\View;
use Closure;
use InvalidArgumentException;

/**
 * HTTP controller for the Walkabout Web Analytics module (`/admin/analytics`,
 * `/admin/analytics/settings`, and `/admin/analytics/refresh`).
 *
 * Security boundaries:
 * - Requires authentication plus global admin (`is_admin`) or `web_analytics_admin` privilege.
 * - Verifies CSRF tokens on every POST route (`csrf_token` field or `X-CSRF-Token` header).
 * - Never exposes plaintext or encrypted Cloudflare API tokens in HTML views or JSON output.
 */
final class AnalyticsController extends Controller
{
    public const string PRIVILEGE_ADMIN = 'web_analytics_admin';

    private AnalyticsConfig $config;
    private CloudflareAnalyticsClient $client;

    /** @var (Closure(int, array<string, mixed>, array<string, string>): void)|null */
    private ?Closure $jsonResponder;

    /** @var (Closure(string, array<string, mixed>, int): void)|null */
    private ?Closure $viewResponder;

    /** @var (Closure(string): void)|null */
    private ?Closure $redirectResponder;

    /** @var (Closure(): ?array<string, mixed>)|null */
    private ?Closure $userResolver;

    /** @var (Closure(string): bool)|null */
    private ?Closure $privilegeChecker;

    /** @var (Closure(): array<string, mixed>)|null */
    private ?Closure $bodyResolver;

    /** @var (Closure(): array<string, mixed>)|null */
    private ?Closure $queryResolver;

    /** @var (Closure(): ?string)|null */
    private ?Closure $csrfResolver;

    /** @var (Closure(): bool)|null */
    private ?Closure $wantsJsonResolver;

    /** @var (Closure(string, string): void)|null */
    private ?Closure $flashRecorder;

    /**
     * @param (Closure(int, array<string, mixed>, array<string, string>): void)|null $jsonResponder
     * @param (Closure(string, array<string, mixed>, int): void)|null $viewResponder
     * @param (Closure(string): void)|null $redirectResponder
     * @param (Closure(): ?array<string, mixed>)|null $userResolver
     * @param (Closure(string): bool)|null $privilegeChecker
     * @param (Closure(): array<string, mixed>)|null $bodyResolver
     * @param (Closure(): array<string, mixed>)|null $queryResolver
     * @param (Closure(): ?string)|null $csrfResolver
     * @param (Closure(): bool)|null $wantsJsonResolver
     * @param (Closure(string, string): void)|null $flashRecorder
     */
    public function __construct(
        ?AnalyticsConfig $config = null,
        ?CloudflareAnalyticsClient $client = null,
        ?Closure $jsonResponder = null,
        ?Closure $viewResponder = null,
        ?Closure $redirectResponder = null,
        ?Closure $userResolver = null,
        ?Closure $privilegeChecker = null,
        ?Closure $bodyResolver = null,
        ?Closure $queryResolver = null,
        ?Closure $csrfResolver = null,
        ?Closure $wantsJsonResolver = null,
        ?Closure $flashRecorder = null
    ) {
        $this->config = $config ?? new AnalyticsConfig();
        $this->client = $client ?? new CloudflareAnalyticsClient($this->config);
        $this->jsonResponder = $jsonResponder;
        $this->viewResponder = $viewResponder;
        $this->redirectResponder = $redirectResponder;
        $this->userResolver = $userResolver;
        $this->privilegeChecker = $privilegeChecker;
        $this->bodyResolver = $bodyResolver;
        $this->queryResolver = $queryResolver;
        $this->csrfResolver = $csrfResolver;
        $this->wantsJsonResolver = $wantsJsonResolver;
        $this->flashRecorder = $flashRecorder;
    }

    /**
     * GET /admin/analytics?zone=<id|all>&range=24h|7d|30d[&format=json]
     *
     * @param array<string, string> $params
     */
    public function index(array $params = []): void
    {
        $user = $this->requireAuthorizedUser();
        if ($user === null) {
            return;
        }

        $isAdmin = !empty($user['is_admin']);
        $query = $this->requestQuery();
        $range = CloudflareAnalyticsClient::normalizeRange((string)($query['range'] ?? CloudflareAnalyticsClient::DEFAULT_RANGE));
        $requestedZone = trim((string)($query['zone'] ?? ''));
        $csrfToken = CSRF::token();

        // Release session lock before external Cloudflare GraphQL I/O.
        $this->closeSessionLock();

        $publicConfig = $this->config->publicState();
        $selection = CloudflareAnalyticsClient::resolveZoneSelection(
            $publicConfig['zones'],
            $requestedZone !== '' ? $requestedZone : null
        );
        $activeZone = $selection['zone_key'];

        $result = $this->client->fetchSummary($range, false, $activeZone !== '' ? $activeZone : null);
        $summary = is_array($result['summary'] ?? null) ? $result['summary'] : null;
        $error = ($publicConfig['configured'] && !empty($result['error'])) ? (string)$result['error'] : null;

        if ($this->wantsJson()) {
            $this->emitJsonOk([
                'configured' => $publicConfig['configured'],
                'range' => $range,
                'zone' => $activeZone,
                'zones' => $publicConfig['zones'],
                'cached' => !empty($result['cached']),
                'offline' => !empty($result['offline']),
                'config' => $publicConfig,
                'summary' => $summary,
                'error' => $error,
            ]);
            return;
        }

        $this->renderPage('@ext:web-analytics/index', [
            'title' => 'Web Analytics',
            'fullBleed' => true,
            'activeNavSlug' => 'web-analytics',
            'user' => $user,
            'isAdmin' => $isAdmin,
            'canAdmin' => true,
            'csrfToken' => $csrfToken,
            'activeRange' => $range,
            'activeZone' => $activeZone,
            'zones' => $publicConfig['zones'],
            'configState' => $publicConfig,
            'configured' => $publicConfig['configured'],
            'summary' => $summary,
            'error' => $error,
        ]);
    }

    /**
     * POST /admin/analytics/settings
     *
     * Supports saving single or multiple Cloudflare zones + encrypted API Token,
     * testing connectivity, and clearing stored credentials (`action=clear`).
     *
     * @param array<string, string> $params
     */
    public function saveSettings(array $params = []): void
    {
        $user = $this->requireAuthorizedUser();
        if ($user === null) {
            return;
        }
        if (!$this->verifyCsrfToken()) {
            $this->denyCsrf('/admin/analytics');
            return;
        }

        $body = $this->requestBody();
        $range = CloudflareAnalyticsClient::normalizeRange((string)($body['range'] ?? CloudflareAnalyticsClient::DEFAULT_RANGE));
        $requestedZone = trim((string)($body['zone'] ?? ''));
        $action = strtolower(trim((string)($body['action'] ?? 'save')));
        $returnUrl = $this->buildAnalyticsUrl($range, $requestedZone);

        // 1. Clear stored credentials and cached responses.
        if ($action === 'clear') {
            $this->config->clear(true);
            $this->client->invalidateCache();
            $publicConfig = $this->config->publicState();

            if ($this->wantsJson()) {
                $this->emitJsonOk([
                    'cleared' => true,
                    'config' => $publicConfig,
                ]);
                return;
            }

            $this->recordFlash('Cloudflare Web Analytics configuration cleared.', 'success');
            $this->redirectTo($this->buildAnalyticsUrl($range));
            return;
        }

        $zonesInput = trim((string)($body['zones'] ?? ''));
        $zoneId = trim((string)($body['zone_id'] ?? ''));
        $zoneName = trim((string)($body['zone_name'] ?? ''));
        $apiToken = trim((string)($body['api_token'] ?? ''));

        // 2. Test connectivity without overwriting saved settings.
        if ($action === 'test') {
            $testZoneId = $zoneId;
            if ($zonesInput !== '') {
                try {
                    $parsedZones = AnalyticsConfig::parseZonesInput($zonesInput);
                    $testZoneId = $parsedZones[0]['id'];
                } catch (InvalidArgumentException $e) {
                    if ($this->wantsJson()) {
                        $this->emitJsonError($e->getMessage(), 422);
                        return;
                    }
                    $this->recordFlash($e->getMessage(), 'error');
                    $this->redirectTo($returnUrl);
                    return;
                }
            }

            $this->closeSessionLock();
            $probe = $this->client->testConnection(
                $testZoneId !== '' ? $testZoneId : null,
                $apiToken !== '' ? $apiToken : null
            );

            if ($this->wantsJson()) {
                if ($probe['ok']) {
                    $this->emitJsonOk(['connection' => $probe]);
                } else {
                    $this->emitJsonError((string)($probe['error'] ?? 'Connection test failed.'), 400, ['connection' => $probe]);
                }
                return;
            }

            if ($probe['ok']) {
                $this->recordFlash($probe['message'], 'success');
            } else {
                $this->recordFlash((string)($probe['error'] ?? 'Cloudflare API connectivity test failed.'), 'warning');
            }
            $this->redirectTo($returnUrl);
            return;
        }

        // 3. Validate and save settings with encrypted API token.
        try {
            $this->config->save(
                $zoneId,
                $zoneName,
                $apiToken !== '' ? $apiToken : null,
                $zonesInput !== '' ? $zonesInput : null
            );
            $this->client->invalidateCache();
        } catch (InvalidArgumentException $e) {
            if ($this->wantsJson()) {
                $this->emitJsonError($e->getMessage(), 422);
                return;
            }
            $this->recordFlash($e->getMessage(), 'error');
            $this->redirectTo($returnUrl);
            return;
        }

        $this->closeSessionLock();
        $probe = $this->client->testConnection();
        $publicConfig = $this->config->publicState();
        $nextSelection = CloudflareAnalyticsClient::resolveZoneSelection(
            $publicConfig['zones'],
            $requestedZone !== '' ? $requestedZone : null
        );
        $savedReturnUrl = $this->buildAnalyticsUrl($range, $nextSelection['zone_key']);

        if ($this->wantsJson()) {
            $this->emitJsonOk([
                'saved' => true,
                'zone' => $nextSelection['zone_key'],
                'config' => $publicConfig,
                'connection' => $probe,
            ]);
            return;
        }

        if ($probe['ok']) {
            $this->recordFlash('Cloudflare Web Analytics settings saved and verified.', 'success');
        } else {
            $this->recordFlash(
                'Settings saved, but Cloudflare API verification failed: ' . (string)($probe['error'] ?? 'Unknown error.'),
                'warning'
            );
        }
        $this->redirectTo($savedReturnUrl);
        return;
    }

    /**
     * POST /admin/analytics/refresh
     *
     * Bypasses cache and fetches fresh metrics from Cloudflare GraphQL.
     *
     * @param array<string, string> $params
     */
    public function refresh(array $params = []): void
    {
        $user = $this->requireAuthorizedUser();
        if ($user === null) {
            return;
        }
        if (!$this->verifyCsrfToken()) {
            $this->denyCsrf('/admin/analytics');
            return;
        }

        $body = $this->requestBody();
        $query = $this->requestQuery();
        $range = CloudflareAnalyticsClient::normalizeRange((string)($body['range'] ?? $query['range'] ?? CloudflareAnalyticsClient::DEFAULT_RANGE));
        $requestedZone = trim((string)($body['zone'] ?? $query['zone'] ?? ''));

        $publicConfig = $this->config->publicState();
        $selection = CloudflareAnalyticsClient::resolveZoneSelection(
            $publicConfig['zones'],
            $requestedZone !== '' ? $requestedZone : null
        );
        $activeZone = $selection['zone_key'];
        $returnUrl = $this->buildAnalyticsUrl($range, $activeZone);

        $this->closeSessionLock();
        $result = $this->client->fetchSummary($range, true, $activeZone !== '' ? $activeZone : null);

        if ($this->wantsJson()) {
            if (!empty($result['ok'])) {
                $this->emitJsonOk([
                    'range' => $range,
                    'zone' => $activeZone,
                    'cached' => false,
                    'summary' => $result['summary'],
                ]);
            } else {
                $status = !empty($result['configured']) ? 502 : 400;
                $this->emitJsonError((string)($result['error'] ?? 'Refresh failed.'), $status, [
                    'configured' => !empty($result['configured']),
                    'offline' => !empty($result['offline']),
                    'range' => $range,
                    'zone' => $activeZone,
                ]);
            }
            return;
        }

        if (!empty($result['ok'])) {
            $this->recordFlash('Analytics refreshed from Cloudflare.', 'success');
        } else {
            $this->recordFlash((string)($result['error'] ?? 'Unable to refresh analytics.'), 'warning');
        }
        $this->redirectTo($returnUrl);
        return;
    }

    // -------------------------------------------------------------------------
    // Internal Auth, CSRF, and Response Helpers
    // -------------------------------------------------------------------------

    /**
     * @return array<string, mixed>|null
     */
    private function requireAuthorizedUser(): ?array
    {
        $user = $this->currentUser();
        if ($user === null) {
            if ($this->wantsJson()) {
                $this->emitJsonError('Authentication required.', 401);
            } elseif ($this->redirectResponder !== null) {
                ($this->redirectResponder)('/login');
            } else {
                Router::redirectTo('/login', 302);
                exit;
            }
            return null;
        }

        $isAdmin = !empty($user['is_admin']);
        $canAdmin = $isAdmin || $this->hasPriv(self::PRIVILEGE_ADMIN);
        if (!$canAdmin) {
            $message = 'You do not have permission to access Web Analytics.';
            if ($this->wantsJson()) {
                $this->emitJsonError($message, 403);
            } else {
                $this->renderPage('errors/forbidden', [
                    'title' => 'Access Denied',
                    'message' => $message,
                    'fullBleed' => false,
                ], 403);
            }
            return null;
        }

        return $user;
    }

    private function denyCsrf(string $redirectFallback): void
    {
        if ($this->wantsJson()) {
            $this->emitJsonError('Invalid or missing CSRF token.', 403);
            return;
        }
        $this->recordFlash('Invalid or expired security token. Please try again.', 'error');
        $this->redirectTo($redirectFallback);
    }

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
     * @return array<string, mixed>
     */
    private function requestBody(): array
    {
        if ($this->bodyResolver !== null) {
            return ($this->bodyResolver)();
        }
        $ct = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
        if (str_contains($ct, 'application/json')) {
            $raw = file_get_contents('php://input');
            $decoded = is_string($raw) ? Json::tryDecode($raw, [], true) : [];
            return is_array($decoded) ? $decoded : [];
        }
        return $_POST;
    }

    /**
     * @return array<string, mixed>
     */
    private function requestQuery(): array
    {
        if ($this->queryResolver !== null) {
            return ($this->queryResolver)();
        }
        return $_GET;
    }

    private function verifyCsrfToken(): bool
    {
        if ($this->csrfResolver !== null) {
            $submitted = ($this->csrfResolver)();
            return CSRF::verify($submitted);
        }
        $headerToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? null;
        if (is_string($headerToken) && trim($headerToken) !== '') {
            return CSRF::verify(trim($headerToken));
        }
        $body = $this->requestBody();
        $fieldToken = isset($body['csrf_token']) && is_string($body['csrf_token']) ? trim($body['csrf_token']) : null;
        return CSRF::verify($fieldToken);
    }

    private function wantsJson(): bool
    {
        if ($this->wantsJsonResolver !== null) {
            return ($this->wantsJsonResolver)();
        }
        $query = $this->requestQuery();
        if (strtolower(trim((string)($query['format'] ?? ''))) === 'json') {
            return true;
        }
        $accept = trim((string)($_SERVER['HTTP_ACCEPT'] ?? ''));
        if ($accept !== '' && (new Request())->negotiateContentType(['text/html', 'application/json']) === 'application/json') {
            return true;
        }
        $ct = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
        return str_contains($ct, 'application/json');
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function emitJsonOk(array $payload, int $status = 200): void
    {
        $full = array_merge(['ok' => true], $payload);
        if ($this->jsonResponder !== null) {
            ($this->jsonResponder)($status, $full, [
                'Content-Type' => 'application/json; charset=utf-8',
                'Cache-Control' => 'no-store, private',
                'X-Content-Type-Options' => 'nosniff',
            ]);
            return;
        }
        $this->respondJsonOk($full, $status);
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

    private function recordFlash(string $message, string $type = 'info'): void
    {
        if ($this->flashRecorder !== null) {
            ($this->flashRecorder)($message, $type);
            return;
        }
        Alert::flash($message, $type);
    }

    private function buildAnalyticsUrl(string $range, string $zone = ''): string
    {
        $query = [];
        if ($zone !== '') {
            $query['zone'] = $zone;
        }
        $query['range'] = $range;
        return '/admin/analytics?' . http_build_query($query, '', '&', PHP_QUERY_RFC3986);
    }

    private function redirectTo(string $url): void
    {
        if ($this->redirectResponder !== null) {
            ($this->redirectResponder)($url);
            return;
        }
        Router::redirectTo($url, 302);
    }
}
