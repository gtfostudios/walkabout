<?php

declare(strict_types=1);

namespace WalkaboutExt\Reader;

use App\Core\Alert;
use App\Core\Auth;
use App\Core\Controller;
use App\Core\CSRF;
use App\Core\Json;
use App\Core\Router;
use App\Core\View;
use Closure;
use InvalidArgumentException;

/**
 * HTTP controller for the Walkabout Reader extension (`/reader` and `/api/v1/reader/*`).
 *
 * Security boundaries:
 * - Enforces authentication plus `reader_use` privilege (admins and `reader_admin` always allowed).
 * - Verifies CSRF tokens (`X-CSRF-Token` header or `csrf_token` field) on every POST endpoint.
 * - Releases the PHP session lock prior to outbound feed network polling.
 */
final class ReaderController extends Controller
{
    private ReaderService $service;

    /** @var (Closure(int, array<string, mixed>, array<string, string>): void)|null */
    private ?Closure $jsonResponder;

    /** @var (Closure(string, array<string, mixed>, int): void)|null */
    private ?Closure $viewResponder;

    /** @var (Closure(string): void)|null */
    private ?Closure $redirectResponder;

    /** @var (Closure(int, string, array<string, string>): void)|null */
    private ?Closure $rawResponder;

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
     * @param (Closure(int, string, array<string, string>): void)|null $rawResponder
     * @param (Closure(): ?array<string, mixed>)|null $userResolver
     * @param (Closure(string): bool)|null $privilegeChecker
     * @param (Closure(): array<string, mixed>)|null $bodyResolver
     * @param (Closure(): array<string, mixed>)|null $queryResolver
     * @param (Closure(): ?string)|null $csrfResolver
     * @param (Closure(): bool)|null $wantsJsonResolver
     * @param (Closure(string, string): void)|null $flashRecorder
     */
    public function __construct(
        ?ReaderService $service = null,
        ?Closure $jsonResponder = null,
        ?Closure $viewResponder = null,
        ?Closure $redirectResponder = null,
        ?Closure $rawResponder = null,
        ?Closure $userResolver = null,
        ?Closure $privilegeChecker = null,
        ?Closure $bodyResolver = null,
        ?Closure $queryResolver = null,
        ?Closure $csrfResolver = null,
        ?Closure $wantsJsonResolver = null,
        ?Closure $flashRecorder = null
    ) {
        $this->service = $service ?? new ReaderService();
        $this->jsonResponder = $jsonResponder;
        $this->viewResponder = $viewResponder;
        $this->redirectResponder = $redirectResponder;
        $this->rawResponder = $rawResponder;
        $this->userResolver = $userResolver;
        $this->privilegeChecker = $privilegeChecker;
        $this->bodyResolver = $bodyResolver;
        $this->queryResolver = $queryResolver;
        $this->csrfResolver = $csrfResolver;
        $this->wantsJsonResolver = $wantsJsonResolver;
        $this->flashRecorder = $flashRecorder;
    }

    /**
     * GET /reader?view=unread|starred|all&folder=...&source=...&q=...&format=json
     *
     * @param array<string, string> $params
     */
    public function index(array $params = []): void
    {
        $user = $this->requireReaderAccess();
        if ($user === null) {
            return;
        }

        $uid = (int)$user['id'];
        $isAdmin = !empty($user['is_admin']);
        $canAdmin = $isAdmin || $this->hasPriv('reader_admin');

        $query = $this->requestQuery();
        $rawView = strtolower(trim((string)($query['view'] ?? 'unread')));
        $view = in_array($rawView, ReaderService::VALID_VIEWS, true) ? $rawView : 'unread';
        $folder = trim((string)($query['folder'] ?? ''));
        $sourceId = max(0, (int)($query['source'] ?? $query['source_id'] ?? 0));
        $search = trim((string)($query['q'] ?? ''));
        $limit = max(10, min(200, (int)($query['limit'] ?? 50)));
        $offset = max(0, (int)($query['offset'] ?? 0));

        $filters = [
            'view' => $view,
            'folder' => $folder,
            'source_id' => $sourceId,
            'q' => $search,
            'limit' => $limit,
            'offset' => $offset,
        ];

        $feeds = $this->service->listFeeds($uid);
        $folders = $this->service->listFolders($uid, $feeds);
        $counts = $this->service->getCounts($uid);
        $items = $this->service->listItems($uid, $filters);
        $tuckerBin = $this->service->fetcher()->findTuckerBinary();
        $selectedItemId = max(0, (int)($query['item'] ?? 0));

        if ($this->wantsJson()) {
            $this->emitJsonOk([
                'view' => $view,
                'filters' => $filters,
                'counts' => $counts,
                'folders' => $folders,
                'feeds' => $feeds,
                'items' => $items,
                'fetcher' => [
                    'engine' => $tuckerBin !== null ? 'tucker' : 'php',
                    'tucker_available' => $tuckerBin !== null,
                ],
            ]);
            return;
        }

        $subscribedUrls = array_values(array_map(
            static fn (array $feed): string => (string)($feed['feed_url'] ?? ''),
            $feeds
        ));
        $discoverCategories = DiscoverCatalog::categories();
        $discoverFeeds = DiscoverCatalog::filter('', '', $subscribedUrls);

        $this->renderPage('@ext:reader/index', [
            'title' => 'Reader',
            'fullBleed' => true,
            'activeNavSlug' => 'reader',
            'user' => $user,
            'isAdmin' => $isAdmin,
            'canAdmin' => $canAdmin,
            'csrfToken' => CSRF::token(),
            'view' => $view,
            'filters' => $filters,
            'counts' => $counts,
            'folders' => $folders,
            'feeds' => $feeds,
            'items' => $items,
            'selectedItemId' => $selectedItemId,
            'discoverCategories' => $discoverCategories,
            'discoverFeeds' => $discoverFeeds,
            'tuckerAvailable' => $tuckerBin !== null,
        ]);
    }

    /**
     * GET /api/v1/reader/discover?category=<slug>&q=<search>
     *
     * @param array<string, string> $params
     */
    public function discover(array $params = []): void
    {
        $user = $this->requireReaderAccess();
        if ($user === null) {
            return;
        }

        $uid = (int)$user['id'];
        $query = $this->requestQuery();
        $category = trim((string)($query['category'] ?? ''));
        $search = trim((string)($query['q'] ?? ''));

        $feeds = $this->service->listFeeds($uid);
        $subscribedUrls = array_values(array_map(
            static fn (array $feed): string => (string)($feed['feed_url'] ?? ''),
            $feeds
        ));

        $catalogFeeds = DiscoverCatalog::filter($category, $search, $subscribedUrls);
        $this->emitJsonOk([
            'category' => $category !== '' ? strtolower($category) : 'all',
            'q' => $search,
            'categories' => DiscoverCatalog::categories(),
            'feeds' => $catalogFeeds,
            'total' => count($catalogFeeds),
        ]);
    }

    /**
     * POST /api/v1/reader/subscribe
     *
     * @param array<string, string> $params
     */
    public function subscribe(array $params = []): void
    {
        $user = $this->requireReaderAccess();
        if ($user === null || !$this->requireCsrf()) {
            return;
        }

        $body = $this->requestBody();
        $feedUrl = trim((string)($body['feed_url'] ?? $body['url'] ?? ''));
        $folder = trim((string)($body['folder'] ?? $body['folder_name'] ?? ''));
        $customTitle = trim((string)($body['custom_title'] ?? $body['title'] ?? ''));

        $this->closeSessionLock();

        try {
            $result = $this->service->subscribe((int)$user['id'], $feedUrl, [
                'folder_name' => $folder,
                'custom_title' => $customTitle,
            ]);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['subscription' => $result], 201);
                return;
            }
            $msg = !empty($result['already_subscribed'])
                ? 'Feed subscription updated.'
                : 'Subscribed to ' . ((string)$result['title'] !== '' ? (string)$result['title'] : $feedUrl) . '.';
            $this->recordFlash($msg, 'success');
            $this->redirectTo('/reader');
            return;
        } catch (InvalidArgumentException $e) {
            $this->handleActionError($e->getMessage(), $e->getCode() >= 400 ? (int)$e->getCode() : 422);
        } catch (\Throwable $e) {
            $this->handleActionError($e->getMessage(), 500);
        }
    }

    /**
     * POST /api/v1/reader/unsubscribe
     *
     * @param array<string, string> $params
     */
    public function unsubscribe(array $params = []): void
    {
        $user = $this->requireReaderAccess();
        if ($user === null || !$this->requireCsrf()) {
            return;
        }

        $body = $this->requestBody();
        $sourceId = max(0, (int)($body['source_id'] ?? $body['id'] ?? 0));
        if ($sourceId <= 0) {
            $this->handleActionError('A valid source_id is required.', 422);
            return;
        }

        $removed = $this->service->unsubscribe((int)$user['id'], $sourceId);
        if (!$removed) {
            $this->handleActionError('Feed subscription not found.', 404);
            return;
        }

        if ($this->wantsJson()) {
            $this->emitJsonOk(['source_id' => $sourceId, 'unsubscribed' => true]);
            return;
        }
        $this->recordFlash('Unsubscribed from feed.', 'success');
        $this->redirectTo('/reader');
        return;
    }

    /**
     * POST /api/v1/reader/item/read
     *
     * @param array<string, string> $params
     */
    public function markItemRead(array $params = []): void
    {
        $user = $this->requireReaderAccess();
        if ($user === null || !$this->requireCsrf()) {
            return;
        }

        $body = $this->requestBody();
        $itemId = max(0, (int)($body['item_id'] ?? $body['id'] ?? 0));
        $isRead = self::parseBool($body['is_read'] ?? $body['read'] ?? true, true);

        try {
            $state = $this->service->setItemRead((int)$user['id'], $itemId, $isRead);
            $counts = $this->service->getCounts((int)$user['id']);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['state' => $state, 'counts' => $counts]);
                return;
            }
            $this->redirectTo('/reader');
            return;
        } catch (InvalidArgumentException $e) {
            $this->handleActionError($e->getMessage(), $e->getCode() >= 400 ? (int)$e->getCode() : 404);
        }
    }

    /**
     * POST /api/v1/reader/item/star
     *
     * @param array<string, string> $params
     */
    public function toggleItemStar(array $params = []): void
    {
        $user = $this->requireReaderAccess();
        if ($user === null || !$this->requireCsrf()) {
            return;
        }

        $body = $this->requestBody();
        $itemId = max(0, (int)($body['item_id'] ?? $body['id'] ?? 0));
        $explicit = array_key_exists('is_starred', $body)
            ? self::parseBool($body['is_starred'], true)
            : (array_key_exists('starred', $body) ? self::parseBool($body['starred'], true) : null);

        try {
            $state = $this->service->toggleItemStar((int)$user['id'], $itemId, $explicit);
            $counts = $this->service->getCounts((int)$user['id']);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['state' => $state, 'counts' => $counts]);
                return;
            }
            $this->redirectTo('/reader');
            return;
        } catch (InvalidArgumentException $e) {
            $this->handleActionError($e->getMessage(), $e->getCode() >= 400 ? (int)$e->getCode() : 404);
        }
    }

    /**
     * POST /api/v1/reader/mark-all-read
     *
     * @param array<string, string> $params
     */
    public function markAllRead(array $params = []): void
    {
        $user = $this->requireReaderAccess();
        if ($user === null || !$this->requireCsrf()) {
            return;
        }

        $body = $this->requestBody();
        $scope = [
            'source_id' => max(0, (int)($body['source_id'] ?? 0)),
            'folder' => trim((string)($body['folder'] ?? $body['folder_name'] ?? '')),
        ];

        $marked = $this->service->markAllRead((int)$user['id'], $scope);
        $counts = $this->service->getCounts((int)$user['id']);

        if ($this->wantsJson()) {
            $this->emitJsonOk(['marked_read' => $marked, 'counts' => $counts]);
            return;
        }
        $this->recordFlash("Marked {$marked} items as read.", 'success');
        $this->redirectTo('/reader');
        return;
    }

    /**
     * POST /api/v1/reader/poll
     *
     * @param array<string, string> $params
     */
    public function poll(array $params = []): void
    {
        $user = $this->requireReaderAccess();
        if ($user === null || !$this->requireCsrf()) {
            return;
        }

        $body = $this->requestBody();
        $scope = strtolower(trim((string)($body['scope'] ?? 'user')));
        $canGlobal = !empty($user['is_admin']) || $this->hasPriv('reader_admin');
        $targetUserId = ($scope === 'all' && $canGlobal) ? null : (int)$user['id'];

        $this->closeSessionLock();

        try {
            $result = $this->service->pollAllSources($targetUserId, 25);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['poll' => $result]);
                return;
            }
            $this->recordFlash(
                sprintf('Polled %d feed(s), added %d new item(s).', (int)$result['sources'], (int)$result['items_added']),
                'success'
            );
            $this->redirectTo('/reader');
            return;
        } catch (\Throwable $e) {
            $this->handleActionError($e->getMessage(), 500);
        }
    }

    /**
     * POST /api/v1/reader/opml/import
     *
     * @param array<string, string> $params
     */
    public function importOpml(array $params = []): void
    {
        $user = $this->requireReaderAccess();
        if ($user === null || !$this->requireCsrf()) {
            return;
        }

        $body = $this->requestBody();
        $xmlContent = trim((string)($body['opml'] ?? $body['xml'] ?? ''));

        if ($xmlContent === '' && isset($_FILES['opml_file']) && is_array($_FILES['opml_file'])) {
            $tmp = (string)($_FILES['opml_file']['tmp_name'] ?? '');
            $err = (int)($_FILES['opml_file']['error'] ?? UPLOAD_ERR_NO_FILE);
            if ($err === UPLOAD_ERR_OK && $tmp !== '' && is_file($tmp)) {
                $loaded = @file_get_contents($tmp);
                if (is_string($loaded)) {
                    $xmlContent = trim($loaded);
                }
            }
        }

        if ($xmlContent === '') {
            $this->handleActionError('Please paste OPML 2.0 XML content to import.', 422);
            return;
        }
        if (strlen($xmlContent) > 2 * 1024 * 1024) {
            $this->handleActionError('OPML file exceeds the 2 MiB maximum size.', 422);
            return;
        }

        $this->closeSessionLock();

        try {
            $result = $this->service->importOpml((int)$user['id'], $xmlContent, false);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['import' => $result]);
                return;
            }
            $this->recordFlash(
                sprintf('OPML import complete: %d added, %d existing, %d skipped.', $result['imported'], $result['existing'], $result['skipped']),
                'success'
            );
            $this->redirectTo('/reader');
            return;
        } catch (InvalidArgumentException $e) {
            $this->handleActionError($e->getMessage(), 422);
        } catch (\Throwable $e) {
            $this->handleActionError($e->getMessage(), 500);
        }
    }

    /**
     * GET /api/v1/reader/opml/export
     *
     * @param array<string, string> $params
     */
    public function exportOpml(array $params = []): void
    {
        $user = $this->requireReaderAccess();
        if ($user === null) {
            return;
        }

        $xml = $this->service->exportOpml((int)$user['id']);
        $headers = [
            'Content-Type' => 'application/xml; charset=utf-8',
            'Content-Disposition' => 'attachment; filename="reader-subscriptions.opml"',
            'Cache-Control' => 'no-store, private',
            'X-Content-Type-Options' => 'nosniff',
        ];

        if ($this->rawResponder !== null) {
            ($this->rawResponder)(200, $xml, $headers);
            return;
        }

        http_response_code(200);
        foreach ($headers as $name => $value) {
            header($name . ': ' . $value);
        }
        echo $xml;
    }

    // -------------------------------------------------------------------------
    // Auth, CSRF, and Response Helpers
    // -------------------------------------------------------------------------

    /**
     * @return array<string, mixed>|null
     */
    private function requireReaderAccess(): ?array
    {
        $user = $this->currentUser();
        if (!is_array($user) || (int)($user['id'] ?? 0) <= 0) {
            if ($this->wantsJson()) {
                $this->emitJsonError('Authentication required.', 401);
                return null;
            }
            if ($this->redirectResponder !== null) {
                ($this->redirectResponder)('/login');
                return null;
            }
            Router::redirectTo('/login', 302);
            exit;
        }

        $isAdmin = !empty($user['is_admin']);
        if (!$isAdmin && !$this->hasPriv('reader_admin') && !$this->hasPriv('reader_use')) {
            if ($this->wantsJson()) {
                $this->emitJsonError('You do not have permission to access Reader.', 403);
            } else {
                $this->renderPage('errors/forbidden', [
                    'title' => 'Access Denied',
                    'message' => 'You do not have permission to access Reader.',
                    'fullBleed' => false,
                ], 403);
            }
            return null;
        }

        return $user;
    }

    private function requireCsrf(): bool
    {
        if ($this->verifyCsrfToken()) {
            return true;
        }
        if ($this->wantsJson()) {
            $this->emitJsonError('Invalid or missing CSRF token.', 403);
        } else {
            $this->recordFlash('Invalid or expired form token. Please try again.', 'error');
            $this->redirectTo('/reader');
        }
        return false;
    }

    private function handleActionError(string $message, int $status): void
    {
        if ($this->wantsJson()) {
            $this->emitJsonError($message, $status);
            return;
        }
        $this->recordFlash($message, 'error');
        $this->redirectTo('/reader');
        return;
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
            return CSRF::verify(($this->csrfResolver)());
        }
        $headerToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? null;
        if (is_string($headerToken) && trim($headerToken) !== '') {
            return CSRF::verify(trim($headerToken));
        }
        $body = $this->requestBody();
        $fieldToken = isset($body['csrf_token']) && is_string($body['csrf_token']) ? trim($body['csrf_token']) : null;
        return CSRF::verify($fieldToken);
    }

    /**
     * Quality-weighted RFC 9110 `Accept` negotiation.
     * Returns true only when `application/json` (or `*+json`) has a strictly higher quality
     * than `text/html` / `application/xhtml+xml` (so browser headers listing both favor HTML).
     */
    public static function acceptPrefersJson(string $accept): bool
    {
        $accept = strtolower(trim($accept));
        if ($accept === '' || !str_contains($accept, 'json')) {
            return false;
        }

        $jsonQ = -1.0;
        $htmlQ = -1.0;
        foreach (explode(',', $accept) as $part) {
            $segments = array_map('trim', explode(';', trim($part)));
            $media = $segments[0] ?? '';
            if ($media === '') {
                continue;
            }
            $q = 1.0;
            for ($i = 1, $n = count($segments); $i < $n; $i++) {
                if (str_starts_with($segments[$i], 'q=')) {
                    $parsed = (float)substr($segments[$i], 2);
                    $q = max(0.0, min(1.0, $parsed));
                    break;
                }
            }
            if ($media === 'application/json' || str_ends_with($media, '+json')) {
                $jsonQ = max($jsonQ, $q);
            } elseif ($media === 'text/html' || $media === 'application/xhtml+xml') {
                $htmlQ = max($htmlQ, $q);
            }
        }

        if ($jsonQ <= 0.0) {
            return false;
        }
        return $htmlQ < 0.0 ? true : ($jsonQ > $htmlQ);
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
        $ct = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
        if (str_contains($ct, 'application/json')) {
            return true;
        }
        $accept = (string)($_SERVER['HTTP_ACCEPT'] ?? '');
        return self::acceptPrefersJson($accept);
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

    private function emitJsonError(string $message, int $status = 400): void
    {
        $payload = ['ok' => false, 'error' => $message];
        if ($this->jsonResponder !== null) {
            ($this->jsonResponder)($status, $payload, [
                'Content-Type' => 'application/json; charset=utf-8',
                'Cache-Control' => 'no-store, private',
                'X-Content-Type-Options' => 'nosniff',
            ]);
            return;
        }
        $this->respondJsonError($message, $status);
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

    private function redirectTo(string $url): void
    {
        if ($this->redirectResponder !== null) {
            ($this->redirectResponder)($url);
            return;
        }
        Router::redirectTo($url);
    }

    private static function parseBool(mixed $value, bool $default): bool
    {
        if ($value === null) {
            return $default;
        }
        if (is_bool($value)) {
            return $value;
        }
        $str = strtolower(trim((string)$value));
        if (in_array($str, ['1', 'true', 'yes', 'on'], true)) {
            return true;
        }
        if (in_array($str, ['0', 'false', 'no', 'off', ''], true)) {
            return false;
        }
        return $default;
    }
}
