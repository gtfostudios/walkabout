<?php

declare(strict_types=1);

namespace WalkaboutExt\Friends;

use App\Core\Alert;
use App\Core\Auth;
use App\Core\Controller;
use App\Core\CSRF;
use App\Core\ErrorPage;
use App\Core\ExtensionLoader;
use App\Core\Json;
use App\Core\ModuleRegistry;
use App\Core\Router;
use App\Core\View;
use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * HTTP controller for the Walkabout Friends extension (`/friends` and `/api/friends/*`).
 *
 * Security boundaries:
 * - Enforces authentication and the `use_friends` privilege (administrators always pass).
 * - Verifies CSRF tokens (`X-CSRF-Token` header or `csrf_token` field) on every POST endpoint.
 * - Supports progressive enhancement: JSON for fetch/XHR/`?format=json` callers and
 *   `Alert::flash()` + safe `/friends` redirects for standard HTML form POSTs.
 */
final class FriendsController extends Controller
{
    private const VALID_TABS = ['friends', 'requests', 'suggestions', 'find', 'blocked'];

    private FriendsService $service;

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

    /** @var (Closure(): bool)|null */
    private ?Closure $chatActiveResolver;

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
     * @param (Closure(): bool)|null $chatActiveResolver
     */
    public function __construct(
        ?FriendsService $service = null,
        ?Closure $jsonResponder = null,
        ?Closure $viewResponder = null,
        ?Closure $redirectResponder = null,
        ?Closure $userResolver = null,
        ?Closure $privilegeChecker = null,
        ?Closure $bodyResolver = null,
        ?Closure $queryResolver = null,
        ?Closure $csrfResolver = null,
        ?Closure $wantsJsonResolver = null,
        ?Closure $flashRecorder = null,
        ?Closure $chatActiveResolver = null
    ) {
        $this->service = $service ?? new FriendsService();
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
        $this->chatActiveResolver = $chatActiveResolver;
    }

    // -------------------------------------------------------------------------
    // GET Views & Search API
    // -------------------------------------------------------------------------

    /**
     * GET /friends?tab=friends|requests|find|blocked&q=...&format=json
     *
     * @param array<string, string> $params
     */
    public function index(array $params = []): void
    {
        $user = $this->authorizeUser();
        if ($user === null) {
            return;
        }

        $userId = (int)$user['id'];
        $isAdmin = !empty($user['is_admin']);
        $query = $this->requestQuery();

        $rawTab = strtolower(trim((string)($query['tab'] ?? 'friends')));
        $activeTab = in_array($rawTab, self::VALID_TABS, true) ? $rawTab : 'friends';
        $q = trim((string)($query['q'] ?? ''));

        $counts = ['friends' => 0, 'incoming' => 0, 'outgoing' => 0, 'suggestions' => 0, 'blocked' => 0];
        $friends = [];
        $incoming = [];
        $outgoing = [];
        $suggestions = [];
        $candidates = [];
        $blocked = [];
        $error = '';

        try {
            $counts = $this->service->getCounts($userId);
            if ($activeTab === 'friends') {
                $friends = $this->service->listFriends($userId, $q);
            } elseif ($activeTab === 'requests') {
                $incoming = $this->service->listIncomingRequests($userId);
                $outgoing = $this->service->listOutgoingRequests($userId);
            } elseif ($activeTab === 'suggestions') {
                $suggestions = $this->service->listPeopleYouMayKnow($userId, 30);
            } elseif ($activeTab === 'find') {
                $candidates = $this->service->searchEligibleUsers($userId, $q, 40);
            } elseif ($activeTab === 'blocked') {
                $blocked = $this->service->listBlockedUsers($userId);
            }
        } catch (\Throwable $e) {
            $error = $e->getMessage();
        }

        $chatActive = $this->isChatActive();

        if ($this->wantsJson()) {
            $this->emitJsonOk([
                'tab' => $activeTab,
                'query' => $q,
                'chat_active' => $chatActive,
                'counts' => $counts,
                'friends' => $friends,
                'incoming_requests' => $incoming,
                'outgoing_requests' => $outgoing,
                'suggestions' => $suggestions,
                'candidates' => $candidates,
                'blocked' => $blocked,
                'error' => $error !== '' ? $error : null,
            ]);
            return;
        }

        $this->renderPage('@ext:friends/index', [
            'title' => 'Friends',
            'fullBleed' => true,
            'activeNavSlug' => 'friends',
            'user' => $user,
            'isAdmin' => $isAdmin,
            'activeTab' => $activeTab,
            'searchQuery' => $q,
            'chatActive' => $chatActive,
            'counts' => $counts,
            'friends' => $friends,
            'incomingRequests' => $incoming,
            'outgoingRequests' => $outgoing,
            'suggestions' => $suggestions,
            'candidates' => $candidates,
            'blockedUsers' => $blocked,
            'csrfToken' => CSRF::token(),
            'error' => $error,
        ]);
    }

    /**
     * GET /api/friends/search?q=...&limit=...
     *
     * @param array<string, string> $params
     */
    public function search(array $params = []): void
    {
        $user = $this->authorizeUser(true);
        if ($user === null) {
            return;
        }

        $query = $this->requestQuery();
        $q = trim((string)($query['q'] ?? ''));
        $limit = max(1, min(50, (int)($query['limit'] ?? 25)));

        try {
            $users = $this->service->searchEligibleUsers((int)$user['id'], $q, $limit);
            $this->emitJsonOk([
                'query' => $q,
                'count' => count($users),
                'users' => $users,
            ]);
        } catch (\Throwable $e) {
            $this->emitJsonError($e->getMessage(), 500);
        }
    }

    /**
     * GET /api/friends/suggestions?limit=...
     *
     * @param array<string, string> $params
     */
    public function suggestions(array $params = []): void
    {
        $user = $this->authorizeUser(true);
        if ($user === null) {
            return;
        }

        $query = $this->requestQuery();
        $limit = max(1, min(50, (int)($query['limit'] ?? 20)));

        try {
            $suggestions = $this->service->listPeopleYouMayKnow((int)$user['id'], $limit);
            $this->emitJsonOk([
                'count' => count($suggestions),
                'suggestions' => $suggestions,
            ]);
        } catch (\Throwable $e) {
            $this->emitJsonError($e->getMessage(), 500);
        }
    }

    /**
     * GET /api/friends/privacy/{id}
     *
     * @param array<string, string> $params
     */
    public function getPrivacy(array $params = []): void
    {
        $user = $this->authorizeUser(true);
        if ($user === null) {
            return;
        }

        $query = $this->requestQuery();
        $friendUserId = isset($params['id']) && is_numeric($params['id'])
            ? (int)$params['id']
            : (isset($query['friend_user_id']) && is_numeric($query['friend_user_id']) ? (int)$query['friend_user_id'] : 0);

        try {
            $result = $this->service->getFriendPrivacy((int)$user['id'], $friendUserId);
            $this->emitJsonOk($result);
        } catch (InvalidArgumentException|RuntimeException $e) {
            $code = (int)$e->getCode();
            $status = in_array($code, [400, 403, 404, 409], true) ? $code : 400;
            $this->emitJsonError($e->getMessage(), $status);
        } catch (\Throwable) {
            $this->emitJsonError('Unable to load friend privacy settings.', 500);
        }
    }

    /**
     * POST /api/friends/privacy or POST /api/friends/privacy/{id}
     *
     * @param array<string, string> $params
     */
    public function updatePrivacy(array $params = []): void
    {
        $user = $this->authorizeUser();
        if ($user === null) {
            return;
        }

        $body = $this->requestBody();
        $returnTo = $this->resolveReturnTo($body, '/friends?tab=friends');

        if (!$this->verifyCsrfToken($body)) {
            if ($this->wantsJson()) {
                $this->emitJsonError('Invalid or expired CSRF token.', 403);
            } else {
                $this->recordFlash('Invalid or expired security token. Please try again.', 'error');
                $this->redirectTo($returnTo);
            }
            return;
        }

        $friendUserId = isset($params['id']) && is_numeric($params['id'])
            ? (int)$params['id']
            : $this->extractTargetUserId($body);

        try {
            $result = $this->service->updateFriendPrivacy((int)$user['id'], $friendUserId, $body);
            if ($this->wantsJson()) {
                $this->emitJsonOk($result);
            } else {
                $this->recordFlash((string)($result['message'] ?? 'Privacy updated.'), 'success');
                $this->redirectTo($returnTo);
            }
        } catch (InvalidArgumentException|RuntimeException $e) {
            $code = (int)$e->getCode();
            $status = in_array($code, [400, 403, 404, 409], true) ? $code : 400;
            if ($this->wantsJson()) {
                $this->emitJsonError($e->getMessage(), $status);
            } else {
                $this->recordFlash($e->getMessage(), 'error');
                $this->redirectTo($returnTo);
            }
        } catch (\Throwable) {
            if ($this->wantsJson()) {
                $this->emitJsonError('Unable to save privacy preferences.', 500);
            } else {
                $this->recordFlash('Unable to save privacy preferences.', 'error');
                $this->redirectTo($returnTo);
            }
        }
    }

    // -------------------------------------------------------------------------
    // POST Mutations (CSRF-verified, dual JSON / flash+redirect)
    // -------------------------------------------------------------------------

    /**
     * POST /api/friends/request
     *
     * @param array<string, string> $params
     */
    public function sendRequest(array $params = []): void
    {
        $this->handleMutation(
            fn (int $uid, int $targetId): array => $this->service->sendRequest($uid, $targetId),
            '/friends?tab=find'
        );
    }

    /**
     * POST /api/friends/accept
     *
     * @param array<string, string> $params
     */
    public function acceptRequest(array $params = []): void
    {
        $this->handleMutation(
            fn (int $uid, int $targetId): array => $this->service->acceptRequest($uid, $targetId),
            '/friends?tab=requests'
        );
    }

    /**
     * POST /api/friends/decline
     *
     * @param array<string, string> $params
     */
    public function declineRequest(array $params = []): void
    {
        $this->handleMutation(
            fn (int $uid, int $targetId): array => $this->service->declineRequest($uid, $targetId),
            '/friends?tab=requests'
        );
    }

    /**
     * POST /api/friends/cancel
     *
     * @param array<string, string> $params
     */
    public function cancelRequest(array $params = []): void
    {
        $this->handleMutation(
            fn (int $uid, int $targetId): array => $this->service->cancelRequest($uid, $targetId),
            '/friends?tab=requests'
        );
    }

    /**
     * POST /api/friends/remove
     *
     * @param array<string, string> $params
     */
    public function removeFriend(array $params = []): void
    {
        $this->handleMutation(
            fn (int $uid, int $targetId): array => $this->service->removeFriend($uid, $targetId),
            '/friends?tab=friends'
        );
    }

    /**
     * POST /api/friends/block
     *
     * @param array<string, string> $params
     */
    public function blockUser(array $params = []): void
    {
        $this->handleMutation(
            fn (int $uid, int $targetId): array => $this->service->blockUser($uid, $targetId),
            '/friends?tab=blocked'
        );
    }

    /**
     * POST /api/friends/unblock
     *
     * @param array<string, string> $params
     */
    public function unblockUser(array $params = []): void
    {
        $this->handleMutation(
            fn (int $uid, int $targetId): array => $this->service->unblockUser($uid, $targetId),
            '/friends?tab=blocked'
        );
    }

    // -------------------------------------------------------------------------
    // Shared Mutation Pipeline & Security Helpers
    // -------------------------------------------------------------------------

    /**
     * @param callable(int, int): array<string, mixed> $action
     */
    private function handleMutation(callable $action, string $defaultRedirect): void
    {
        $user = $this->authorizeUser();
        if ($user === null) {
            return;
        }

        $body = $this->requestBody();
        $returnTo = $this->resolveReturnTo($body, $defaultRedirect);

        if (!$this->verifyCsrfToken($body)) {
            if ($this->wantsJson()) {
                $this->emitJsonError('Invalid or expired CSRF token.', 403);
            } else {
                $this->recordFlash('Invalid or expired security token. Please try again.', 'error');
                $this->redirectTo($returnTo);
            }
            return;
        }

        $targetId = $this->extractTargetUserId($body);
        $userId = (int)$user['id'];

        try {
            $result = $action($userId, $targetId);
            $counts = $this->service->getCounts($userId);

            if ($this->wantsJson()) {
                $this->emitJsonOk(array_merge($result, ['counts' => $counts]));
            } else {
                $this->recordFlash((string)($result['message'] ?? 'Updated.'), 'success');
                $this->redirectTo($returnTo);
            }
        } catch (InvalidArgumentException|RuntimeException $e) {
            $code = (int)$e->getCode();
            $status = in_array($code, [400, 403, 404, 409], true) ? $code : 400;

            if ($this->wantsJson()) {
                $this->emitJsonError($e->getMessage(), $status);
            } else {
                $this->recordFlash($e->getMessage(), 'error');
                $this->redirectTo($returnTo);
            }
        } catch (\Throwable $e) {
            if ($this->wantsJson()) {
                $this->emitJsonError('Unable to complete request.', 500);
            } else {
                $this->recordFlash('Unable to complete request.', 'error');
                $this->redirectTo($returnTo);
            }
        }
    }

    /**
     * Enforces authentication and the `use_friends` privilege (admins always allowed).
     *
     * @return array<string, mixed>|null
     */
    private function authorizeUser(bool $forceJson = false): ?array
    {
        $user = $this->currentUser();
        if ($user === null) {
            if ($forceJson || $this->wantsJson()) {
                $this->emitJsonError('Authentication required.', 401);
            } else {
                $this->redirectTo('/login', true);
            }
            return null;
        }

        $allowed = !empty($user['is_admin']) || $this->hasPriv('use_friends');
        if (!$allowed) {
            $message = 'You do not have permission to use Friends.';
            if ($forceJson || $this->wantsJson()) {
                $this->emitJsonError($message, 403);
            } else {
                $this->renderForbiddenHtml($message);
            }
            return null;
        }

        return $user;
    }

    private function renderForbiddenHtml(string $message): void
    {
        if ($this->viewResponder !== null) {
            ($this->viewResponder)('error/403', ['title' => 'Access Denied', 'message' => $message], 403);
            return;
        }
        if (class_exists(ErrorPage::class)) {
            ErrorPage::render(403, 'Access Denied', $message);
            return;
        }
        http_response_code(403);
        echo htmlspecialchars($message, ENT_QUOTES, 'UTF-8');
    }

    /**
     * @param array<string, mixed> $body
     */
    private function extractTargetUserId(array $body): int
    {
        foreach (['target_user_id', 'user_id', 'friend_user_id'] as $key) {
            if (isset($body[$key]) && is_numeric($body[$key])) {
                return (int)$body[$key];
            }
        }
        return 0;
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

    private function isChatActive(): bool
    {
        if ($this->chatActiveResolver !== null) {
            return ($this->chatActiveResolver)();
        }
        if (class_exists(ExtensionLoader::class) && ExtensionLoader::isLoaded('chat')) {
            return true;
        }
        return ModuleRegistry::isActive('chat');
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

    /**
     * @param array<string, mixed> $body
     */
    private function verifyCsrfToken(array $body): bool
    {
        if ($this->csrfResolver !== null) {
            $submitted = ($this->csrfResolver)();
            return CSRF::verify($submitted);
        }
        $headerToken = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? null;
        if (is_string($headerToken) && trim($headerToken) !== '') {
            return CSRF::verify(trim($headerToken));
        }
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
        $ct = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
        if (str_contains($ct, 'application/json')) {
            return true;
        }
        $xhr = strtolower((string)($_SERVER['HTTP_X_REQUESTED_WITH'] ?? ''));
        if ($xhr === 'xmlhttprequest') {
            return true;
        }
        return self::acceptPrefersJson((string)($_SERVER['HTTP_ACCEPT'] ?? ''));
    }

    /**
     * Returns true only when the HTTP `Accept` header explicitly prefers JSON over HTML
     * (handles browsers/clients that send both `text/html` and `application/json` at equal weight).
     */
    public static function acceptPrefersJson(string $accept): bool
    {
        $accept = trim($accept);
        if ($accept === '') {
            return false;
        }

        $jsonQ = 0.0;
        $htmlQ = 0.0;

        foreach (explode(',', $accept) as $part) {
            $segments = array_map('trim', explode(';', trim($part)));
            $media = strtolower($segments[0] ?? '');
            if ($media === '') {
                continue;
            }
            $q = 1.0;
            for ($i = 1, $len = count($segments); $i < $len; $i++) {
                if (preg_match('/^q\s*=\s*([0-9]+(?:\.[0-9]+)?)$/i', $segments[$i], $m) === 1) {
                    $q = max(0.0, min(1.0, (float)$m[1]));
                    break;
                }
            }
            if ($media === 'application/json' || str_ends_with($media, '+json')) {
                $jsonQ = max($jsonQ, $q);
            } elseif ($media === 'text/html' || $media === 'application/xhtml+xml') {
                $htmlQ = max($htmlQ, $q);
            }
        }

        return $jsonQ > 0.0 && $jsonQ > $htmlQ;
    }

    /**
     * @param array<string, mixed> $body
     */
    private function resolveReturnTo(array $body, string $fallback): string
    {
        $raw = trim((string)($body['return_to'] ?? ''));
        if (
            $raw !== ''
            && str_starts_with($raw, '/friends')
            && !str_contains($raw, "\r")
            && !str_contains($raw, "\n")
            && !str_starts_with($raw, '//')
        ) {
            return $raw;
        }
        return $fallback;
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

    private function redirectTo(string $url, bool $terminate = false): void
    {
        if ($this->redirectResponder !== null) {
            ($this->redirectResponder)($url);
            return;
        }
        Router::redirectTo($url, 302);
        if ($terminate) {
            exit;
        }
    }
}
