<?php

declare(strict_types=1);

namespace WalkaboutExt\Chat;

use App\Core\Alert;
use App\Core\Auth;
use App\Core\Controller;
use App\Core\CSRF;
use App\Core\EventBus;
use App\Core\FileStore;
use App\Core\Json;
use App\Core\Router;
use App\Core\View;
use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * HTTP & JSON API controller for the Walkabout Chat extension (`/chat`, `/api/chat/*`,
 * `/api/calls/*`, and `/admin/chat/settings`).
 *
 * Security invariants:
 * - Enforces authentication and granular privileges (`chat_use`, `chat_calls`, admin for settings).
 * - Verifies CSRF tokens (`X-CSRF-Token` header or `csrf_token` field) on every POST endpoint.
 * - Supports both AJAX JSON (`Accept: application/json` / `?format=json` / JSON Content-Type)
 *   and plain HTML `<form method="post">` progressive enhancement.
 * - Never exposes encrypted or plaintext TURN secrets in views or JSON responses.
 */
final class ChatController extends Controller
{
    private ChatService $service;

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

    /** @var (Closure(): array<string, mixed>)|null */
    private ?Closure $filesResolver;

    /** @var (Closure(int, array<string, string>, string): void)|null */
    private ?Closure $binaryResponder;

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
     * @param (Closure(): array<string, mixed>)|null $filesResolver
     * @param (Closure(int, array<string, string>, string): void)|null $binaryResponder
     */
    public function __construct(
        ?ChatService $service = null,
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
        ?Closure $filesResolver = null,
        ?Closure $binaryResponder = null
    ) {
        $this->service = $service ?? new ChatService();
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
        $this->filesResolver = $filesResolver;
        $this->binaryResponder = $binaryResponder;
    }

    // -------------------------------------------------------------------------
    // GET /chat Workspace View (HTML or JSON)
    // -------------------------------------------------------------------------

    /**
     * GET /chat (supports `?thread=<id>`, `?dm=<user_id>`, `?format=json`).
     *
     * @param array<string, string> $params
     */
    public function index(array $params = []): void
    {
        // 1. Authenticate and check chat_use privilege
        $user = $this->requireChatUser();
        if ($user === null) {
            return;
        }

        $uid = (int)$user['id'];
        $isAdmin = !empty($user['is_admin']);
        $query = $this->requestQuery();

        // 2. Handle `?dm=<user_id>` quick-start shortcut (and optional `&call=audio|video`)
        if (isset($query['dm']) && is_numeric($query['dm']) && (int)$query['dm'] > 0) {
            $targetUserId = (int)$query['dm'];
            $rawCall = strtolower(trim((string)($query['call'] ?? '')));
            $requestedCall = in_array($rawCall, ['audio', 'video'], true) ? $rawCall : '';
            try {
                $thread = $this->service->findOrCreateDm($uid, $targetUserId);
                if ($this->wantsJson()) {
                    $this->emitJsonOk(['thread' => $thread, 'requested_call' => $requestedCall !== '' ? $requestedCall : null]);
                    return;
                }
                $dest = '/chat?thread=' . (int)$thread['id'];
                if ($requestedCall !== '') {
                    $dest .= '&start_call=' . $requestedCall;
                }
                $this->redirectTo($dest);
                return;
            } catch (InvalidArgumentException|RuntimeException $e) {
                $code = $this->normalizeErrorCode($e->getCode(), 400);
                if ($this->wantsJson()) {
                    $this->emitJsonError($e->getMessage(), $code);
                    return;
                }
                $this->recordFlash($e->getMessage(), 'error');
                $this->redirectTo('/chat');
                return;
            }
        }

        // 3. Resolve threads, active thread, and messages
        $threads = $this->service->listThreadsForUser($uid);
        $requestedThreadId = isset($query['thread']) && is_numeric($query['thread']) ? (int)$query['thread'] : 0;

        $activeThread = null;
        if ($requestedThreadId > 0) {
            foreach ($threads as $t) {
                if ((int)$t['id'] === $requestedThreadId) {
                    $activeThread = $t;
                    break;
                }
            }
        }
        if ($activeThread === null && $threads !== []) {
            $activeThread = $threads[0];
        }

        $messages = [];
        if ($activeThread !== null) {
            $activeId = (int)$activeThread['id'];
            $this->service->markRead($activeId, $uid);
            $activeThread['unread_count'] = 0;
            foreach ($threads as &$threadRef) {
                if ((int)$threadRef['id'] === $activeId) {
                    $threadRef['unread_count'] = 0;
                    break;
                }
            }
            unset($threadRef);
            $messages = $this->service->listMessages($activeId, $uid);
        }

        // 4. Collect template context and EventBus overlay slots
        $currentUser = $this->formatCurrentUser($user);
        $users = $this->service->listAvailableUsers($uid);

        $hookContext = [
            'user' => $currentUser,
            'thread' => $activeThread,
        ];
        $rawComposerActions = EventBus::apply('chat.ui.composer_actions', [], $hookContext);
        $rawExtraParticipants = EventBus::apply('chat.thread.participants', [], $hookContext);
        $composerActions = is_array($rawComposerActions) ? array_values($rawComposerActions) : [];
        $extraParticipants = is_array($rawExtraParticipants) ? array_values($rawExtraParticipants) : [];

        $cooeeStatus = $this->service->config()->cooeeStatus(true);
        $hasCallPrivilege = ($isAdmin || $this->hasPriv('chat_calls'));
        $canCall = $hasCallPrivilege && !empty($cooeeStatus['configured']);
        $activeCall = $activeThread !== null ? $this->service->activeCallForThread((int)$activeThread['id']) : null;
        $incomingCall = $this->service->incomingCallForUser($uid);
        $csrfToken = $this->resolveCurrentCsrfToken();
        $rawStartCall = strtolower(trim((string)($query['start_call'] ?? '')));
        $autoStartCall = in_array($rawStartCall, ['audio', 'video'], true) ? $rawStartCall : '';

        $viewData = [
            'title' => 'Chat',
            'activeNavSlug' => 'chat',
            'fullBleed' => true,
            'currentUser' => $currentUser,
            'threads' => $threads,
            'activeThread' => $activeThread,
            'messages' => $messages,
            'users' => $users,
            'composerActions' => $composerActions,
            'extraParticipants' => $extraParticipants,
            'cooeeStatus' => $cooeeStatus,
            'hasCallPrivilege' => $hasCallPrivilege,
            'canCall' => $canCall,
            'activeCall' => $activeCall,
            'incomingCall' => $incomingCall,
            'autoStartCall' => $autoStartCall,
            'attachmentMaxBytes' => ChatService::MAX_ATTACHMENT_BYTES,
            'attachmentAccept' => implode(',', array_keys(ChatService::ALLOWED_ATTACHMENT_MIMES)),
            'csrfToken' => $csrfToken,
        ];

        if ($this->wantsJson()) {
            $this->emitJsonOk($viewData);
            return;
        }

        $this->renderPage('@ext:chat/index', $viewData);
    }

    // -------------------------------------------------------------------------
    // Thread APIs
    // -------------------------------------------------------------------------

    /**
     * GET /api/chat/threads -> {"ok": true, "threads": [...]}
     *
     * @param array<string, string> $params
     */
    public function listThreads(array $params = []): void
    {
        $user = $this->requireChatUser(true);
        if ($user === null) {
            return;
        }

        $uid = (int)$user['id'];
        $threads = $this->service->listThreadsForUser($uid);
        $incomingCall = $this->service->incomingCallForUser($uid);
        $this->emitJsonOk([
            'threads' => $threads,
            'incoming_call' => $incomingCall,
        ]);
    }

    /**
     * POST /api/chat/threads (`type=dm|group`, `title`, `member_ids`)
     *
     * @param array<string, string> $params
     */
    public function createThread(array $params = []): void
    {
        $user = $this->requireChatUser();
        if ($user === null || !$this->requireCsrf('/chat')) {
            return;
        }

        $body = $this->requestBody();
        $type = strtolower(trim((string)($body['type'] ?? $body['thread_type'] ?? 'dm')));
        $title = (string)($body['title'] ?? '');
        $rawMembers = $body['member_ids'] ?? $body['member_id'] ?? [];
        if (!is_array($rawMembers)) {
            $rawMembers = (string)$rawMembers;
        }

        try {
            $thread = $this->service->createThread((int)$user['id'], $type, $title, $rawMembers);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['thread' => $thread]);
                return;
            }
            $this->redirectTo('/chat?thread=' . (int)$thread['id']);
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, '/chat');
        }
    }

    // -------------------------------------------------------------------------
    // Message, Reaction & Read Receipt APIs
    // -------------------------------------------------------------------------

    /**
     * GET /api/chat/threads/{id}/messages?after_id=0 -> {"ok": true, "messages": [...], "active_call": ?array}
     *
     * @param array<string, string> $params
     */
    public function listMessages(array $params = []): void
    {
        $user = $this->requireChatUser(true);
        if ($user === null) {
            return;
        }

        $threadId = (int)($params['id'] ?? 0);
        $query = $this->requestQuery();
        $afterId = isset($query['after_id']) && is_numeric($query['after_id']) ? max(0, (int)$query['after_id']) : 0;
        $search = trim((string)($query['q'] ?? ''));

        try {
            $messages = $this->service->listMessages($threadId, (int)$user['id'], $afterId, 100, $search);
            $activeCall = $this->service->activeCallForThread($threadId);
            $this->emitJsonOk([
                'messages' => $messages,
                'active_call' => $activeCall,
            ]);
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->emitJsonError($e->getMessage(), $this->normalizeErrorCode($e->getCode(), 400));
        }
    }

    /**
     * POST /api/chat/threads/{id}/messages (`body`, optional `reply_to_id`)
     *
     * @param array<string, string> $params
     */
    public function sendMessage(array $params = []): void
    {
        $threadId = (int)($params['id'] ?? 0);
        $fallback = $threadId > 0 ? '/chat?thread=' . $threadId : '/chat';

        $user = $this->requireChatUser();
        if ($user === null || !$this->requireCsrf($fallback)) {
            return;
        }

        $body = $this->requestBody();
        $text = (string)($body['body'] ?? '');
        $rawReplyId = $body['reply_to_id'] ?? null;
        $replyToId = is_numeric($rawReplyId) && (int)$rawReplyId > 0 ? (int)$rawReplyId : null;

        // Progressive enhancement: support multipart attachment submitted via the main composer form
        $uploadedFile = $this->extractUploadedFile();
        if ($uploadedFile !== null) {
            try {
                $result = $this->service->uploadAttachment($threadId, (int)$user['id'], $uploadedFile, $text, $replyToId);
                if ($this->wantsJson()) {
                    $this->emitJsonOk([
                        'message' => $result['message'],
                        'attachment' => $result['attachment'],
                    ]);
                    return;
                }
                $this->redirectTo($fallback);
                return;
            } catch (InvalidArgumentException|RuntimeException $e) {
                $this->handleMutationError($e, $fallback);
                return;
            }
        }

        try {
            $message = $this->service->sendMessage($threadId, (int)$user['id'], $text, $replyToId);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['message' => $message]);
                return;
            }
            $this->redirectTo($fallback);
            return;
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, $fallback);
        }
    }

    /**
     * POST /api/chat/threads/{id}/attachments (`attachment`/`file`, optional `body` & `reply_to_id`)
     *
     * @param array<string, string> $params
     */
    public function uploadAttachment(array $params = []): void
    {
        $threadId = (int)($params['id'] ?? 0);
        $fallback = $threadId > 0 ? '/chat?thread=' . $threadId : '/chat';

        $user = $this->requireChatUser();
        if ($user === null || !$this->requireCsrf($fallback)) {
            return;
        }

        $uploadedFile = $this->extractUploadedFile();
        if ($uploadedFile === null) {
            $this->handleMutationError(new InvalidArgumentException('Please choose a file to attach.', 422), $fallback);
            return;
        }

        $body = $this->requestBody();
        $caption = (string)($body['body'] ?? '');
        $rawReplyId = $body['reply_to_id'] ?? null;
        $replyToId = is_numeric($rawReplyId) && (int)$rawReplyId > 0 ? (int)$rawReplyId : null;

        try {
            $result = $this->service->uploadAttachment($threadId, (int)$user['id'], $uploadedFile, $caption, $replyToId);
            if ($this->wantsJson()) {
                $this->emitJsonOk([
                    'message' => $result['message'],
                    'attachment' => $result['attachment'],
                ]);
                return;
            }
            $this->redirectTo($fallback);
            return;
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, $fallback);
        }
    }

    /**
     * GET /api/chat/attachments/{id}[?inline=1] (thread-membership gated download / inline preview)
     *
     * @param array<string, string> $params
     */
    public function downloadAttachment(array $params = []): void
    {
        $attachmentId = (int)($params['id'] ?? 0);
        $user = $this->requireChatUser();
        if ($user === null) {
            return;
        }

        $query = $this->requestQuery();
        $wantInline = self::parseBool($query['inline'] ?? false);

        try {
            $resolved = $this->service->resolveAttachmentForDownload($attachmentId, (int)$user['id'], $wantInline);
        } catch (InvalidArgumentException|RuntimeException $e) {
            $code = $this->normalizeErrorCode($e->getCode(), 404);
            if ($this->wantsJson()) {
                $this->emitJsonError($e->getMessage(), $code);
                return;
            }
            $this->renderPage('errors/forbidden', [
                'title' => $code === 404 ? 'Not Found' : 'Access Denied',
                'message' => $e->getMessage(),
                'fullBleed' => false,
            ], $code);
            return;
        }

        $safeName = str_replace('"', '', $resolved['filename']);
        $headers = [
            'Content-Type' => $resolved['mime'],
            'Content-Length' => (string)$resolved['size'],
            'Content-Disposition' => $resolved['disposition'] . '; filename="' . $safeName . '"',
            'X-Content-Type-Options' => 'nosniff',
            'Cache-Control' => 'private, max-age=3600',
            'Content-Security-Policy' => "default-src 'none'; sandbox",
        ];

        $this->emitBinaryFile($resolved['path'], $headers);
    }

    /**
     * POST /api/chat/messages/{id}/edit (`body`)
     *
     * @param array<string, string> $params
     */
    public function editMessage(array $params = []): void
    {
        $messageId = (int)($params['id'] ?? 0);
        $user = $this->requireChatUser();
        if ($user === null || !$this->requireCsrf('/chat')) {
            return;
        }

        $body = $this->requestBody();
        $text = (string)($body['body'] ?? '');

        try {
            $message = $this->service->editMessage($messageId, (int)$user['id'], $text);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['message' => $message]);
                return;
            }
            $this->redirectTo('/chat?thread=' . (int)$message['thread_id']);
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, '/chat');
        }
    }

    /**
     * POST /api/chat/messages/{id}/react (`emoji`)
     *
     * @param array<string, string> $params
     */
    public function toggleReaction(array $params = []): void
    {
        $messageId = (int)($params['id'] ?? 0);
        $user = $this->requireChatUser();
        if ($user === null || !$this->requireCsrf('/chat')) {
            return;
        }

        $body = $this->requestBody();
        $emoji = (string)($body['emoji'] ?? '');

        try {
            $result = $this->service->toggleReaction($messageId, (int)$user['id'], $emoji);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['reactions' => $result['reactions']]);
                return;
            }
            $this->redirectTo('/chat?thread=' . $result['thread_id']);
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, '/chat');
        }
    }

    /**
     * POST /api/chat/messages/{id}/delete
     *
     * @param array<string, string> $params
     */
    public function deleteMessage(array $params = []): void
    {
        $messageId = (int)($params['id'] ?? 0);
        $user = $this->requireChatUser();
        if ($user === null || !$this->requireCsrf('/chat')) {
            return;
        }

        try {
            $threadId = $this->service->deleteMessage($messageId, (int)$user['id'], !empty($user['is_admin']));
            if ($this->wantsJson()) {
                $this->emitJsonOk([]);
                return;
            }
            $this->redirectTo('/chat?thread=' . $threadId);
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, '/chat');
        }
    }

    /**
     * POST /api/chat/threads/{id}/read
     *
     * @param array<string, string> $params
     */
    public function markRead(array $params = []): void
    {
        $threadId = (int)($params['id'] ?? 0);
        $fallback = $threadId > 0 ? '/chat?thread=' . $threadId : '/chat';

        $user = $this->requireChatUser();
        if ($user === null || !$this->requireCsrf($fallback)) {
            return;
        }

        $body = $this->requestBody();
        $rawUpTo = $body['message_id'] ?? $body['last_read_message_id'] ?? null;
        $upTo = is_numeric($rawUpTo) && (int)$rawUpTo > 0 ? (int)$rawUpTo : null;

        try {
            $this->service->markRead($threadId, (int)$user['id'], $upTo);
            if ($this->wantsJson()) {
                $this->emitJsonOk([]);
                return;
            }
            $this->redirectTo($fallback);
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, $fallback);
        }
    }

    // -------------------------------------------------------------------------
    // WebRTC Call Signaling APIs
    // -------------------------------------------------------------------------

    /**
     * GET /api/calls/config -> safe WebRTC signaling & ICE configuration (no raw secrets).
     *
     * @param array<string, string> $params
     */
    public function callConfig(array $params = []): void
    {
        $user = $this->requireChatUser(true);
        if ($user === null) {
            return;
        }

        $canCall = !empty($user['is_admin']) || $this->hasPriv('chat_calls');
        $cfg = $this->service->callConfigForUser((int)$user['id'], $canCall);
        $this->emitJsonOk($cfg);
    }

    /**
     * POST /api/calls/start (`thread_id`, `call_type=audio|video`)
     *
     * @param array<string, string> $params
     */
    public function startCall(array $params = []): void
    {
        $user = $this->requireAuthenticatedUser();
        if ($user === null) {
            return;
        }

        $isAdmin = !empty($user['is_admin']);
        if (!$isAdmin && !$this->hasPriv('chat_calls')) {
            $this->denyAccess('You do not have permission to start voice or video calls.');
            return;
        }
        if (!$this->requireCsrf('/chat')) {
            return;
        }

        $body = $this->requestBody();
        $threadId = isset($body['thread_id']) && is_numeric($body['thread_id']) ? (int)$body['thread_id'] : 0;
        $callType = (string)($body['call_type'] ?? 'audio');
        $fallback = $threadId > 0 ? '/chat?thread=' . $threadId : '/chat';

        try {
            $result = $this->service->startCall($threadId, (int)$user['id'], $callType);
            if ($this->wantsJson()) {
                $this->emitJsonOk([
                    'call' => $result['call'],
                    'signaling' => $result['signaling'],
                ]);
                return;
            }
            $this->recordFlash('Call started.', 'success');
            $this->redirectTo($fallback);
            return;
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, $fallback);
        }
    }

    /**
     * POST /api/calls/{id}/join (callee joins ringing/active call and receives signaling ticket)
     *
     * @param array<string, string> $params
     */
    public function joinCall(array $params = []): void
    {
        $callId = (int)($params['id'] ?? 0);
        $user = $this->requireAuthenticatedUser();
        if ($user === null) {
            return;
        }

        $isAdmin = !empty($user['is_admin']);
        if (!$isAdmin && !$this->hasPriv('chat_calls')) {
            $this->denyAccess('You do not have permission to join voice or video calls.');
            return;
        }
        if (!$this->requireCsrf('/chat')) {
            return;
        }

        try {
            $result = $this->service->joinCall($callId, (int)$user['id']);
            if ($this->wantsJson()) {
                $this->emitJsonOk([
                    'call' => $result['call'],
                    'signaling' => $result['signaling'],
                ]);
                return;
            }
            $this->redirectTo('/chat?thread=' . (int)$result['call']['thread_id']);
            return;
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, '/chat');
        }
    }

    /**
     * POST /api/calls/{id}/decline
     *
     * @param array<string, string> $params
     */
    public function declineCall(array $params = []): void
    {
        $callId = (int)($params['id'] ?? 0);
        $user = $this->requireChatUser();
        if ($user === null || !$this->requireCsrf('/chat')) {
            return;
        }

        try {
            $call = $this->service->declineCall($callId, (int)$user['id'], !empty($user['is_admin']));
            if ($this->wantsJson()) {
                $this->emitJsonOk(['call' => $call]);
                return;
            }
            $this->redirectTo('/chat?thread=' . (int)$call['thread_id']);
            return;
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, '/chat');
        }
    }

    /**
     * POST /api/calls/{id}/end
     *
     * @param array<string, string> $params
     */
    public function endCall(array $params = []): void
    {
        $callId = (int)($params['id'] ?? 0);
        $user = $this->requireChatUser();
        if ($user === null || !$this->requireCsrf('/chat')) {
            return;
        }

        try {
            $call = $this->service->endCall($callId, (int)$user['id'], !empty($user['is_admin']));
            if ($this->wantsJson()) {
                $this->emitJsonOk([]);
                return;
            }
            $this->redirectTo('/chat?thread=' . (int)$call['thread_id']);
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, '/chat');
        }
    }

    // -------------------------------------------------------------------------
    // Admin Settings
    // -------------------------------------------------------------------------

    /**
     * POST /admin/chat/settings (admin only, CSRF)
     *
     * @param array<string, string> $params
     */
    public function saveSettings(array $params = []): void
    {
        $user = $this->requireAuthenticatedUser();
        if ($user === null) {
            return;
        }
        if (empty($user['is_admin'])) {
            $this->denyAccess('Administrator privileges are required to update Chat settings.');
            return;
        }
        if (!$this->requireCsrf('/chat')) {
            return;
        }

        $body = $this->requestBody();
        $cooeeUrl = (string)($body['chat_cooee_url'] ?? '');
        $stunUrl = array_key_exists('chat_stun_url', $body) ? (string)$body['chat_stun_url'] : null;
        $turnUrl = (string)($body['chat_turn_url'] ?? '');
        $turnSecret = array_key_exists('chat_turn_secret', $body) ? (string)$body['chat_turn_secret'] : null;
        $clearSecret = self::parseBool($body['clear_turn_secret'] ?? false);

        try {
            $status = $this->service->config()->saveSettings($cooeeUrl, $turnUrl, $turnSecret, $clearSecret, $stunUrl);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['cooeeStatus' => $status]);
                return;
            }
            $this->recordFlash('Chat signaling settings saved.', 'success');
            $this->redirectTo('/chat');
            return;
        } catch (InvalidArgumentException|RuntimeException $e) {
            $this->handleMutationError($e, '/chat');
        }
    }

    // -------------------------------------------------------------------------
    // Auth, CSRF, and Response Helpers
    // -------------------------------------------------------------------------

    /**
     * @return array<string, mixed>|null
     */
    private function requireAuthenticatedUser(bool $forceJson = false): ?array
    {
        $user = $this->currentUser();
        if ($user === null) {
            if ($forceJson || $this->wantsJson()) {
                $this->emitJsonError('Authentication required.', 401);
            } else {
                $this->redirectTo('/login');
            }
            return null;
        }
        return $user;
    }

    /**
     * @return array<string, mixed>|null
     */
    private function requireChatUser(bool $forceJson = false): ?array
    {
        $user = $this->requireAuthenticatedUser($forceJson);
        if ($user === null) {
            return null;
        }
        $isAdmin = !empty($user['is_admin']);
        if (!$isAdmin && !$this->hasPriv('chat_use')) {
            $this->denyAccess('You do not have permission to use Chat.', $forceJson);
            return null;
        }
        return $user;
    }

    private function requireCsrf(string $fallbackUrl): bool
    {
        if ($this->verifyCsrfToken()) {
            return true;
        }
        if ($this->wantsJson()) {
            $this->emitJsonError('Invalid or missing CSRF token.', 403);
            return false;
        }
        $this->recordFlash('Your session token expired. Please try again.', 'error');
        $this->redirectTo($fallbackUrl);
        return false;
    }

    private function denyAccess(string $message, bool $forceJson = false): void
    {
        if ($forceJson || $this->wantsJson()) {
            $this->emitJsonError($message, 403);
            return;
        }
        $this->renderPage('errors/forbidden', [
            'title' => 'Access Denied',
            'message' => $message,
            'fullBleed' => false,
        ], 403);
    }

    private function handleMutationError(\Throwable $e, string $fallbackUrl): void
    {
        $code = $this->normalizeErrorCode($e->getCode(), 400);
        if ($this->wantsJson()) {
            $this->emitJsonError($e->getMessage(), $code);
            return;
        }
        $this->recordFlash($e->getMessage(), 'error');
        $this->redirectTo($fallbackUrl);
    }

    private function normalizeErrorCode(int|string $raw, int $default): int
    {
        $code = (int)$raw;
        return ($code >= 400 && $code <= 599) ? $code : $default;
    }

    /**
     * @param array<string, mixed> $user
     * @return array{id: int, username: string, display_name: string, is_admin: bool}
     */
    private function formatCurrentUser(array $user): array
    {
        $summary = ChatRepository::formatUserSummary($user);
        return [
            'id' => $summary['id'],
            'username' => $summary['username'],
            'display_name' => $summary['display_name'],
            'is_admin' => !empty($user['is_admin']),
        ];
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

    private function resolveCurrentCsrfToken(): string
    {
        if (function_exists('csrf_token')) {
            return (string)csrf_token();
        }
        return CSRF::token();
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
        $xrw = strtolower(trim((string)($_SERVER['HTTP_X_REQUESTED_WITH'] ?? '')));
        if ($xrw === 'xmlhttprequest') {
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
     * Determine whether an HTTP `Accept` header prefers `application/json` over HTML.
     * Mixed browser headers listing `text/html` ahead of `application/json` resolve to HTML (`false`),
     * while `application/json` alone or with a higher `q=` weight resolves to JSON (`true`).
     */
    public static function acceptPrefersJson(string $accept): bool
    {
        $trimmed = trim($accept);
        if ($trimmed === '') {
            return false;
        }

        $jsonQ = -1.0;
        $jsonPos = PHP_INT_MAX;
        $htmlQ = -1.0;
        $htmlPos = PHP_INT_MAX;

        $idx = 0;
        foreach (explode(',', $trimmed) as $part) {
            $segments = array_map('trim', explode(';', trim($part)));
            $media = strtolower($segments[0] ?? '');
            if ($media === '') {
                $idx++;
                continue;
            }
            $q = 1.0;
            for ($i = 1, $n = count($segments); $i < $n; $i++) {
                if (str_starts_with(strtolower($segments[$i]), 'q=')) {
                    $q = max(0.0, min(1.0, (float)substr($segments[$i], 2)));
                }
            }
            if ($q <= 0.0) {
                $idx++;
                continue;
            }

            if ($media === 'application/json' || str_ends_with($media, '+json')) {
                if ($q > $jsonQ) {
                    $jsonQ = $q;
                    $jsonPos = $idx;
                }
            } elseif ($media === 'text/html' || $media === 'application/xhtml+xml') {
                if ($q > $htmlQ) {
                    $htmlQ = $q;
                    $htmlPos = $idx;
                }
            }
            $idx++;
        }

        if ($jsonQ < 0.0) {
            return false;
        }
        if ($htmlQ < 0.0) {
            return true;
        }
        if ($jsonQ > $htmlQ) {
            return true;
        }
        return $jsonQ === $htmlQ && $jsonPos < $htmlPos;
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

    private function redirectTo(string $url): void
    {
        if ($this->redirectResponder !== null) {
            ($this->redirectResponder)($url);
            return;
        }
        if ($url === '/login') {
            Router::redirectTo('/login', 302);
            exit;
        }
        Router::redirectTo($url);
    }

    /**
     * Extract a single uploaded file entry from `attachment` or `file` via `FileStore::normalizeFiles()`.
     *
     * @return array{name: string, type: string, tmp_name: string, error: int, size: int}|null
     */
    private function extractUploadedFile(): ?array
    {
        $files = $this->filesResolver !== null ? ($this->filesResolver)() : $_FILES;
        $rawField = $files['attachment'] ?? $files['file'] ?? null;
        if (!is_array($rawField)) {
            return null;
        }
        $normalized = FileStore::normalizeFiles($rawField);
        if ($normalized === []) {
            return null;
        }
        $first = $normalized[0];
        if ((int)$first['error'] === UPLOAD_ERR_NO_FILE) {
            return null;
        }
        return $first;
    }

    /**
     * Stream an authorized attachment file with strict security headers.
     *
     * @param array<string, string> $headers
     */
    private function emitBinaryFile(string $path, array $headers): void
    {
        if ($this->binaryResponder !== null) {
            ($this->binaryResponder)(200, $headers, $path);
            return;
        }
        if (!headers_sent()) {
            http_response_code(200);
            foreach ($headers as $name => $value) {
                header($name . ': ' . $value, true);
            }
        }
        readfile($path);
    }

    private static function parseBool(mixed $value): bool
    {
        if (is_bool($value)) {
            return $value;
        }
        $str = strtolower(trim((string)$value));
        return in_array($str, ['1', 'true', 'yes', 'on'], true);
    }
}
