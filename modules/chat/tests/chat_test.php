<?php

declare(strict_types=1);

/**
 * Unit and contract test suite for the Walkabout Chat extension.
 *
 * Covers: manifest v2 & portable migrations (DinkyDB/SQLite/MySQL), DM & group creation,
 * message send/poll/react/soft-delete/read receipts, optional `friends.is_blocked` &
 * `friends.list_ids` EventBus gating, `chat.message.created` / `chat.thread.participants` /
 * `chat.ui.composer_actions` hooks, WebRTC call start/end + `chat_calls` privilege gating,
 * encrypted TURN settings via `App\Core\Crypto`, `user.deleted` cleanup, and CLI commands.
 *
 * Usage: php modules/chat/tests/chat_test.php
 */

use App\Core\Config;
use App\Core\Crypto;
use App\Core\CSRF;
use App\Core\Database;
use App\Core\Database\DinkyConnection;
use App\Core\EventBus;
use App\Core\Json;
use App\Core\Setting;
use WalkaboutExt\Chat\ChatConfig;
use WalkaboutExt\Chat\ChatController;
use WalkaboutExt\Chat\ChatRepository;
use WalkaboutExt\Chat\ChatService;

// -------------------------------------------------------------------------
// 1. Bootstrap Walkabout Core & Chat Autoloading
// -------------------------------------------------------------------------

$moduleRoot = dirname(__DIR__);
$coreCandidates = [
    dirname($moduleRoot, 3) . '/walkabout-src/app',
    dirname($moduleRoot, 2) . '/app',
    '/var/www/walkabout-dev/current/app',
];
$coreAppDir = null;
foreach ($coreCandidates as $cand) {
    if (is_file($cand . '/Core/Autoloader.php')) {
        $coreAppDir = $cand;
        break;
    }
}
if ($coreAppDir === null) {
    fwrite(STDERR, "FAIL: Unable to locate Walkabout Core app/Core/Autoloader.php\n");
    exit(1);
}

require_once $coreAppDir . '/Core/Autoloader.php';
\App\Core\Autoloader::register($coreAppDir);

spl_autoload_register(static function (string $class) use ($moduleRoot): void {
    $prefix = 'WalkaboutExt\\Chat\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = $moduleRoot . '/src/' . $rel . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

// Configure test-only encryption key via env (never a real secret).
putenv('WALKABOUT_APP_KEY=test-only-chat-module-unit-key-0123456789abcdef');

// -------------------------------------------------------------------------
// 2. Minimal Test Harness & Temporary Database Setup
// -------------------------------------------------------------------------

$testsPassed = 0;
$testsFailed = 0;

function assertTrue(bool $cond, string $message): void
{
    global $testsPassed, $testsFailed;
    if ($cond) {
        $testsPassed++;
        return;
    }
    $testsFailed++;
    fwrite(STDERR, "  [FAIL] {$message}\n");
}

function assertSame(mixed $expected, mixed $actual, string $message): void
{
    if ($expected === $actual) {
        assertTrue(true, $message);
        return;
    }
    assertTrue(
        false,
        $message . ' (expected ' . var_export($expected, true) . ', got ' . var_export($actual, true) . ')'
    );
}

function assertThrows(callable $fn, string $expectedClass, ?int $expectedCode, string $message): void
{
    try {
        $fn();
        assertTrue(false, $message . ' (no exception thrown)');
    } catch (\Throwable $e) {
        $classOk = $e instanceof $expectedClass;
        $codeOk = $expectedCode === null || (int)$e->getCode() === $expectedCode;
        assertTrue(
            $classOk && $codeOk,
            $message . ' (got ' . $e::class . ' code=' . $e->getCode() . ' msg=' . $e->getMessage() . ')'
        );
    }
}

$tmpRoot = sys_get_temp_dir() . '/walkabout-chat-test-' . bin2hex(random_bytes(6));
mkdir($tmpRoot . '/config', 0750, true);
mkdir($tmpRoot . '/storage', 0750, true);
register_shutdown_function(static function () use ($tmpRoot): void {
    if (!is_dir($tmpRoot)) {
        return;
    }
    $it = new RecursiveIteratorIterator(
        new RecursiveDirectoryIterator($tmpRoot, FilesystemIterator::SKIP_DOTS),
        RecursiveIteratorIterator::CHILD_FIRST
    );
    foreach ($it as $file) {
        if ($file->isDir()) {
            @rmdir($file->getPathname());
        } else {
            @unlink($file->getPathname());
        }
    }
    @rmdir($tmpRoot);
});

Config::reset();
Config::setRootDir($tmpRoot);

$dinkyCaps = class_exists(DinkyConnection::class)
    ? DinkyConnection::detectCapabilities()
    : ['embedded_ready' => false];
$useDinky = !empty($dinkyCaps['embedded_ready']);
if (!$useDinky && !extension_loaded('pdo_sqlite')) {
    fwrite(STDERR, "FAIL: Neither DinkyDB FFI nor pdo_sqlite is available.\n");
    exit(1);
}

if ($useDinky) {
    $dbPath = $tmpRoot . '/storage/chat_test.dinky';
    Database::connect([
        'driver' => 'dinkydb',
        'mode' => 'embedded',
        'database' => $dbPath,
        'path' => $dbPath,
    ]);
} else {
    Database::connect([
        'driver' => 'sqlite',
        'database' => ':memory:',
    ]);
}

$db = Database::getInstance();

// Create minimal Core `users` and `system_settings` tables matching Core migrations
if ($useDinky) {
    $db->exec(<<<'SQL'
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTO_INCREMENT,
            username TEXT NOT NULL,
            email TEXT NOT NULL,
            password_hash TEXT NOT NULL DEFAULT '',
            display_name TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT 'user',
            is_active INTEGER NOT NULL DEFAULT 1,
            is_admin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS system_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );
    SQL);
    $chatMigrationSql = (string)file_get_contents($moduleRoot . '/migrations/0001_chat.dinky.sql')
        . "\n"
        . (string)file_get_contents($moduleRoot . '/migrations/0002_chat_attachments.dinky.sql');
} else {
    $db->exec(<<<'SQL'
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            email TEXT NOT NULL,
            password_hash TEXT NOT NULL DEFAULT '',
            display_name TEXT NOT NULL DEFAULT '',
            role TEXT NOT NULL DEFAULT 'user',
            is_active INTEGER NOT NULL DEFAULT 1,
            is_admin INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        ) STRICT;
        CREATE TABLE IF NOT EXISTS system_settings (
            setting_key TEXT PRIMARY KEY,
            setting_value TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        ) STRICT;
    SQL);
    $chatMigrationSql = (string)file_get_contents($moduleRoot . '/migrations/0001_chat.sqlite.sql')
        . "\n"
        . (string)file_get_contents($moduleRoot . '/migrations/0002_chat_attachments.sqlite.sql');
}

// Execute migration statements cleanly
foreach (array_filter(array_map('trim', explode(';', $chatMigrationSql))) as $stmtSql) {
    $cleaned = trim((string)preg_replace('/^\s*--.*$/m', '', $stmtSql));
    if ($cleaned !== '') {
        $db->exec($cleaned . ';');
    }
}

// Seed 4 test users: Alice (admin), Bob (user), Carol (user), Dave (user)
$now = gmdate('Y-m-d H:i:s');
$insUser = $db->prepare(
    'INSERT INTO users (username, email, password_hash, display_name, role, is_active, is_admin, created_at, updated_at)
     VALUES (:u, :e, :p, :d, :r, 1, :a, :c, :up)'
);
$seedUsers = [
    ['alice', 'alice@example.test', 'Alice Admin', 'admin', 1],
    ['bob', 'bob@example.test', 'Bob Builder', 'user', 0],
    ['carol', 'carol@example.test', 'Carol Coder', 'user', 0],
    ['dave', 'dave@example.test', '', 'user', 0],
];
$userIds = [];
foreach ($seedUsers as [$uname, $email, $dname, $role, $isAdmin]) {
    $insUser->execute([
        ':u' => $uname,
        ':e' => $email,
        ':p' => 'hash',
        ':d' => $dname,
        ':r' => $role,
        ':a' => $isAdmin,
        ':c' => $now,
        ':up' => $now,
    ]);
    $userIds[$uname] = (int)$db->lastInsertId();
}

$aliceId = $userIds['alice'];
$bobId = $userIds['bob'];
$carolId = $userIds['carol'];
$daveId = $userIds['dave'];

// -------------------------------------------------------------------------
// 3. Test Manifest & Migration Files
// -------------------------------------------------------------------------

echo "Running Chat extension test suite (" . ($useDinky ? 'DinkyDB embedded' : 'SQLite') . ")...\n";

$manifest = Json::decodeArray((string)file_get_contents($moduleRoot . '/manifest.json'));
assertSame('chat', $manifest['slug'] ?? null, 'Manifest slug is chat');
assertSame('0.2.2', $manifest['version'] ?? null, 'Manifest version is 0.2.2');
assertSame('WalkaboutExt\\Chat\\', $manifest['namespace'] ?? null, 'Manifest namespace matches PSR-4');
assertTrue(is_array($manifest['requires']['bins'] ?? null) && isset($manifest['requires']['bins']['remote']), 'Manifest bins are mode-scoped');
assertTrue(is_file($moduleRoot . '/migrations/0001_chat.dinky.sql'), '0001_chat.dinky.sql exists');
assertTrue(is_file($moduleRoot . '/migrations/0001_chat.sqlite.sql'), '0001_chat.sqlite.sql exists');
assertTrue(is_file($moduleRoot . '/migrations/0001_chat.mysql.sql'), '0001_chat.mysql.sql exists');
assertTrue(is_file($moduleRoot . '/migrations/0002_chat_attachments.dinky.sql'), '0002_chat_attachments.dinky.sql exists');
assertTrue(is_file($moduleRoot . '/migrations/0002_chat_attachments.sqlite.sql'), '0002_chat_attachments.sqlite.sql exists');
assertTrue(is_file($moduleRoot . '/migrations/0002_chat_attachments.mysql.sql'), '0002_chat_attachments.mysql.sql exists');

// -------------------------------------------------------------------------
// 4. DM Creation, Group Creation, Messages, Reactions, Read Receipts, Delete
// -------------------------------------------------------------------------

$mockProbe = static fn (string $url, int $ct, int $t): array => [
    'status' => 200,
    'body' => Json::encode(['status' => 'online', 'version' => '0.1.2']),
    'error' => '',
    'latency_ms' => 3,
];
$chatConfig = new ChatConfig($mockProbe);
$chatRepo = new ChatRepository($db);
$chatService = new ChatService($chatRepo, $chatConfig);

EventBus::reset();

// 4a. Available users (no friends module loaded -> graceful no-op, excludes self)
$availForAlice = $chatService->listAvailableUsers($aliceId);
assertSame(3, count($availForAlice), 'Alice sees 3 other active users when friends is absent');
$daveSummary = null;
foreach ($availForAlice as $u) {
    if ($u['id'] === $daveId) {
        $daveSummary = $u;
    }
}
assertSame('dave', $daveSummary['display_name'] ?? null, 'Empty display_name falls back to username');

// 4b. DM creation + idempotent find-or-create
$dm1 = $chatService->findOrCreateDm($aliceId, $bobId);
assertSame('dm', $dm1['thread_type'], 'DM thread has thread_type=dm');
assertSame('Bob Builder', $dm1['display_title'], 'DM display_title resolves to other participant');
assertSame(2, count($dm1['members']), 'DM has 2 members');

$dm1Again = $chatService->findOrCreateDm($bobId, $aliceId);
assertSame($dm1['id'], $dm1Again['id'], 'DM find-or-create is symmetric and idempotent');
assertSame('Alice Admin', $dm1Again['display_title'], 'DM display_title adapts to viewer');

// 4c. Group thread creation (array & comma-separated member_ids)
$group = $chatService->createThread($aliceId, 'group', 'Ops Room', "{$bobId}, {$carolId}");
assertSame('group', $group['thread_type'], 'Group thread has thread_type=group');
assertSame('Ops Room', $group['display_title'], 'Group display_title uses title');
assertSame(3, count($group['members']), 'Group thread has 3 members');

// 4d. Message send + `chat.message.created` EventBus trigger + unread counts + polling
$createdEvents = [];
EventBus::listen('chat.message.created', static function (array $payload) use (&$createdEvents): void {
    $createdEvents[] = $payload;
});

$msg1 = $chatService->sendMessage($dm1['id'], $aliceId, 'Hello Bob!');
assertSame($dm1['id'], $msg1['thread_id'], 'Message belongs to DM thread');
assertSame('user', $msg1['sender_type'], 'Message sender_type is user');
assertSame($aliceId, $msg1['sender_user_id'], 'Message sender_user_id matches Alice');
assertSame('Alice Admin', $msg1['sender_name'], 'Message sender_name matches Alice');
assertSame('Hello Bob!', $msg1['body'], 'Message body matches');
assertSame(1, count($createdEvents), 'chat.message.created triggered once');
assertSame($msg1['id'], $createdEvents[0]['message_id'] ?? null, 'Event payload has message_id');
assertSame('Hello Bob!', $createdEvents[0]['body'] ?? null, 'Event payload has body');

$msg2 = $chatService->sendMessage($dm1['id'], $aliceId, 'Second message');

// Unread count for Bob should be 2, for Alice should be 0
$bobThreads = $chatService->listThreadsForUser($bobId);
$bobDm = null;
foreach ($bobThreads as $t) {
    if ($t['id'] === $dm1['id']) {
        $bobDm = $t;
    }
}
assertSame(2, $bobDm['unread_count'] ?? -1, 'Bob has 2 unread messages in DM');
assertSame('Second message', $bobDm['last_message_preview'] ?? '', 'DM preview shows latest message');

// Incremental polling via after_id
$afterMsg1 = $chatService->listMessages($dm1['id'], $bobId, $msg1['id']);
assertSame(1, count($afterMsg1), 'after_id polling returns only newer messages');
assertSame($msg2['id'], $afterMsg1[0]['id'], 'after_id returned msg2');

// Mark read clears Bob's unread count
$chatService->markRead($dm1['id'], $bobId);
$bobDmAfterRead = $chatService->getThreadForUser($dm1['id'], $bobId);
assertSame(0, $bobDmAfterRead['unread_count'] ?? -1, 'markRead resets Bob unread_count to 0');

// 4e. Reactions toggle (multi-user)
$r1 = $chatService->toggleReaction($msg1['id'], $bobId, '👍');
assertSame(1, count($r1['reactions']), 'Bob added thumbs-up reaction');
assertSame(1, $r1['reactions'][0]['count'], 'Reaction count is 1');
assertSame(true, $r1['reactions'][0]['reacted_by_me'], 'reacted_by_me is true for Bob');

$r2 = $chatService->toggleReaction($msg1['id'], $aliceId, '👍');
assertSame(2, $r2['reactions'][0]['count'], 'Alice adding same emoji increments count to 2');
assertSame(true, $r2['reactions'][0]['reacted_by_me'], 'reacted_by_me is true for Alice');

// Toggle off for Bob
$r3 = $chatService->toggleReaction($msg1['id'], $bobId, '👍');
assertSame(1, $r3['reactions'][0]['count'], 'Bob toggling off decrements count to 1');
assertSame(false, $r3['reactions'][0]['reacted_by_me'], 'reacted_by_me is false for Bob after toggle off');

// 4f. Inline edit, reply/quote persistence, and in-thread search
$editedMsg1 = $chatService->editMessage($msg1['id'], $aliceId, 'Hello Bob (edited)!');
assertSame('Hello Bob (edited)!', $editedMsg1['body'], 'Alice edited her own message');
assertTrue(!empty($editedMsg1['edited_at']), 'Edited message records edited_at timestamp');

assertThrows(
    static fn () => $chatService->editMessage($msg1['id'], $bobId, 'Hijack edit'),
    RuntimeException::class,
    403,
    'Bob cannot edit Alice message'
);

$replyMsg = $chatService->sendMessage($dm1['id'], $bobId, 'Got it, thanks!', $msg1['id']);
assertSame($msg1['id'], $replyMsg['reply_to_id'] ?? null, 'Reply message persists reply_to_id');
assertSame('Alice Admin', $replyMsg['reply_to']['sender_name'] ?? null, 'Reply message resolves quoted sender_name');
assertSame('Hello Bob (edited)!', $replyMsg['reply_to']['body_preview'] ?? null, 'Reply message resolves quoted body_preview');

assertThrows(
    static fn () => $chatService->sendMessage($group['id'], $aliceId, 'Cross-thread reply', $msg1['id']),
    InvalidArgumentException::class,
    422,
    'Cross-thread reply_to_id is rejected with 422'
);

$searchHits = $chatService->listMessages($dm1['id'], $aliceId, 0, 100, 'thanks');
assertSame(1, count($searchHits), 'In-thread server search matches reply message');
assertSame($replyMsg['id'], $searchHits[0]['id'] ?? null, 'In-thread server search returned expected message');

// Clean up replyMsg so downstream count assertions stay exact
$chatService->deleteMessage($replyMsg['id'], $bobId, false);

// 4g. Soft-delete message permissions
assertThrows(
    static fn () => $chatService->deleteMessage($msg1['id'], $bobId, false),
    RuntimeException::class,
    403,
    'Bob cannot delete Alice message'
);

$chatService->deleteMessage($msg2['id'], $aliceId, false);
$remaining = $chatService->listMessages($dm1['id'], $aliceId);
assertSame(1, count($remaining), 'Soft-deleted message is hidden from listMessages');
assertSame($msg1['id'], $remaining[0]['id'], 'Non-deleted msg1 remains visible');

// Bob sends a message and Admin Alice can delete it
$bobMsg = $chatService->sendMessage($dm1['id'], $bobId, 'Bob note');
$chatService->deleteMessage($bobMsg['id'], $aliceId, true);
assertSame(1, count($chatService->listMessages($dm1['id'], $bobId)), 'Admin can soft-delete another user message');

// -------------------------------------------------------------------------
// 5. Optional `friends.is_blocked` & `friends.list_ids` EventBus Gating
// -------------------------------------------------------------------------

EventBus::listen('friends.is_blocked', static function (array $ctx) use ($aliceId, $daveId): array {
    $a = (int)($ctx['user_id'] ?? 0);
    $b = (int)($ctx['other_user_id'] ?? 0);
    if (($a === $aliceId && $b === $daveId) || ($a === $daveId && $b === $aliceId)) {
        $ctx['blocked'] = true;
    }
    return $ctx;
});

EventBus::listen('friends.list_ids', static function (array $ctx) use ($aliceId, $daveId): array {
    $uid = (int)($ctx['user_id'] ?? 0);
    if ($uid === $aliceId) {
        $ctx['blocked_ids'][] = $daveId;
    } elseif ($uid === $daveId) {
        $ctx['blocked_ids'][] = $aliceId;
    }
    return $ctx;
});

$availWithBlock = $chatService->listAvailableUsers($aliceId);
$availIds = array_map(static fn (array $u): int => $u['id'], $availWithBlock);
assertTrue(!in_array($daveId, $availIds, true), 'Blocked user Dave is excluded from available users');
assertTrue(in_array($bobId, $availIds, true), 'Non-blocked user Bob remains available');

assertThrows(
    static fn () => $chatService->findOrCreateDm($aliceId, $daveId),
    RuntimeException::class,
    403,
    'Creating DM with blocked user fails with 403'
);

// Also test blocking an existing DM blocks new messages
EventBus::listen('friends.is_blocked', static function (array $ctx) use ($aliceId, $bobId): array {
    $a = (int)($ctx['user_id'] ?? 0);
    $b = (int)($ctx['other_user_id'] ?? 0);
    if (($a === $aliceId && $b === $bobId) || ($a === $bobId && $b === $aliceId)) {
        $ctx['blocked'] = true;
    }
    return $ctx;
});
assertThrows(
    static fn () => $chatService->sendMessage($dm1['id'], $aliceId, 'Blocked attempt'),
    RuntimeException::class,
    403,
    'Sending message in existing DM when blocked fails with 403'
);

// Reset EventBus before controller/overlay/call tests
EventBus::reset();

// -------------------------------------------------------------------------
// 6. EventBus Overlay Hooks (external overlay extension) + Controller Contract Tests
// -------------------------------------------------------------------------

EventBus::listen('chat.thread.participants', static function (array $participants): array {
    $participants[] = ['id' => 'persona:default', 'name' => 'Private Persona Overlay'];
    return $participants;
});
EventBus::listen('chat.ui.composer_actions', static function (array $actions): array {
    $actions[] = ['id' => 'persona-reply', 'label' => 'Ask Persona'];
    return $actions;
});

// Initialize session CSRF token cleanly for controller tests
if (session_status() === PHP_SESSION_NONE) {
    $_SESSION = [];
}
$validCsrf = bin2hex(random_bytes(32));
$_SESSION['_walkabout_csrf_token'] = $validCsrf;

$lastJson = null;
$lastView = null;
$lastRedirect = null;
$lastFlash = null;

$makeController = static function (
    array $user,
    array $privs = [],
    array $query = [],
    array $body = [],
    ?string $csrf = null,
    bool $wantsJson = false
) use (
    $chatService,
    &$lastJson,
    &$lastView,
    &$lastRedirect,
    &$lastFlash
): ChatController {
    $lastJson = null;
    $lastView = null;
    $lastRedirect = null;
    $lastFlash = null;

    return new ChatController(
        service: $chatService,
        jsonResponder: static function (int $status, array $payload, array $headers) use (&$lastJson): void {
            $lastJson = ['status' => $status, 'payload' => $payload, 'headers' => $headers];
        },
        viewResponder: static function (string $viewRef, array $data, int $status) use (&$lastView): void {
            $lastView = ['view' => $viewRef, 'data' => $data, 'status' => $status];
        },
        redirectResponder: static function (string $url) use (&$lastRedirect): void {
            $lastRedirect = $url;
        },
        userResolver: static fn (): array => $user,
        privilegeChecker: static fn (string $slug): bool => in_array($slug, $privs, true),
        bodyResolver: static fn (): array => $body,
        queryResolver: static fn (): array => $query,
        csrfResolver: static fn (): ?string => $csrf,
        wantsJsonResolver: static fn (): bool => $wantsJson,
        flashRecorder: static function (string $msg, string $type) use (&$lastFlash): void {
            $lastFlash = ['message' => $msg, 'type' => $type];
        }
    );
};

$aliceUser = ['id' => $aliceId, 'username' => 'alice', 'display_name' => 'Alice Admin', 'is_admin' => 1];
$bobUser = ['id' => $bobId, 'username' => 'bob', 'display_name' => 'Bob Builder', 'is_admin' => 0];

// 6a. Admin settings save (non-admin 403, bad CSRF 403, valid admin saves encrypted secret)
$ctrlBobSettings = $makeController(
    $bobUser,
    ['chat_use'],
    [],
    ['chat_cooee_url' => 'ws://127.0.0.1:8085/ws'],
    $validCsrf,
    true
);
$ctrlBobSettings->saveSettings();
assertSame(403, $lastJson['status'] ?? 0, 'Non-admin cannot save chat settings');

$ctrlBadCsrf = $makeController(
    $aliceUser,
    [],
    [],
    ['chat_cooee_url' => 'ws://127.0.0.1:8085/ws'],
    'invalid-csrf-token',
    true
);
$ctrlBadCsrf->saveSettings();
assertSame(403, $lastJson['status'] ?? 0, 'Invalid CSRF rejected on saveSettings');

$ctrlSaveSettings = $makeController(
    $aliceUser,
    [],
    [],
    [
        'chat_cooee_url' => 'ws://127.0.0.1:8085/ws',
        'chat_turn_url' => 'turn:turn.example.test:3478',
        'chat_turn_secret' => 'super-secret-turn-key-123',
    ],
    $validCsrf,
    true
);
$ctrlSaveSettings->saveSettings();
assertSame(200, $lastJson['status'] ?? 0, 'Admin saveSettings returns 200');
assertSame(true, $lastJson['payload']['cooeeStatus']['configured'] ?? false, 'Cooee marked configured');
assertSame(true, $lastJson['payload']['cooeeStatus']['turn_configured'] ?? false, 'TURN marked configured');
assertSame('turn:turn.example.test:3478', $lastJson['payload']['cooeeStatus']['turn_url'] ?? '', 'TURN URL exposed cleanly');

// Verify TURN secret is encrypted at rest and never plaintext in DB
Setting::reset();
$rawStoredSecret = (string)Setting::get(ChatConfig::SETTING_TURN_SECRET_ENC, '');
assertTrue(str_starts_with($rawStoredSecret, Crypto::ENVELOPE_PREFIX), 'TURN secret stored as Crypto v2 envelope');
assertTrue(!str_contains($rawStoredSecret, 'super-secret-turn-key-123'), 'Plaintext TURN secret never stored in DB');
assertSame('super-secret-turn-key-123', $chatConfig->getTurnSecret(), 'TURN secret decrypts cleanly');

// Saving settings again with empty chat_turn_secret preserves existing secret
$ctrlUpdateUrlOnly = $makeController(
    $aliceUser,
    [],
    [],
    [
        'chat_cooee_url' => 'wss://signal.example.test/ws',
        'chat_turn_url' => 'turns:turn.example.test:5349',
        'chat_turn_secret' => '',
    ],
    $validCsrf,
    true
);
$ctrlUpdateUrlOnly->saveSettings();
assertSame('super-secret-turn-key-123', $chatConfig->getTurnSecret(), 'Empty turn secret field preserves existing encrypted secret');

// 6b. GET /chat renders exact view contract
$ctrlIndex = $makeController($aliceUser, [], ['thread' => (string)$dm1['id']], [], null, false);
$ctrlIndex->index();
assertSame('@ext:chat/index', $lastView['view'] ?? null, 'GET /chat renders @ext:chat/index');
$vData = $lastView['data'] ?? [];
assertSame('Chat', $vData['title'] ?? null, 'View title is Chat');
assertSame('chat', $vData['activeNavSlug'] ?? null, 'View activeNavSlug is chat');
assertSame(true, $vData['fullBleed'] ?? null, 'View passes fullBleed=true');
assertSame($aliceId, $vData['currentUser']['id'] ?? null, 'View passes currentUser');
assertSame(true, $vData['currentUser']['is_admin'] ?? null, 'View currentUser has is_admin');
assertSame($dm1['id'], $vData['activeThread']['id'] ?? null, 'View selects ?thread=<id>');
assertSame('persona-reply', $vData['composerActions'][0]['id'] ?? null, 'View passes composerActions from EventBus');
assertSame('persona:default', $vData['extraParticipants'][0]['id'] ?? null, 'View passes extraParticipants from EventBus');
assertSame(true, $vData['cooeeStatus']['online'] ?? false, 'View passes cooeeStatus online=true');
assertSame('turns:turn.example.test:5349', $vData['cooeeStatus']['turn_url'] ?? '', 'View passes cooeeStatus turn_url');
assertSame(true, $vData['canCall'] ?? false, 'Admin canCall=true when Cooee configured');
assertTrue(is_string($vData['csrfToken'] ?? null) && strlen((string)$vData['csrfToken']) === 64, 'View passes csrfToken');

// 6c. GET /chat?dm=<user_id> redirects to /chat?thread=<id> (and preserves call=audio|video)
$ctrlDmRedirect = $makeController($aliceUser, [], ['dm' => (string)$carolId], [], null, false);
$ctrlDmRedirect->index();
assertTrue(
    is_string($lastRedirect) && str_starts_with($lastRedirect, '/chat?thread='),
    'GET /chat?dm=<user_id> redirects to /chat?thread=<id>'
);

$ctrlDmCallRedirect = $makeController($aliceUser, [], ['dm' => (string)$carolId, 'call' => 'video'], [], null, false);
$ctrlDmCallRedirect->index();
assertTrue(
    is_string($lastRedirect) && str_contains($lastRedirect, '&start_call=video'),
    'GET /chat?dm=<user_id>&call=video redirects with &start_call=video'
);

// 6c2. Edit message controller endpoint + presence check + view render check
$ctrlEdit = $makeController($aliceUser, [], [], ['body' => 'Hello Bob (via controller)!'], $validCsrf, true);
$ctrlEdit->editMessage(['id' => (string)$msg1['id']]);
assertSame(200, $lastJson['status'] ?? 0, 'POST /api/chat/messages/{id}/edit returns 200');
assertSame('Hello Bob (via controller)!', $lastJson['payload']['message']['body'] ?? '', 'Controller edit updates body');
assertTrue(!empty($lastJson['payload']['message']['edited_at'] ?? null), 'Controller edit returns edited_at');

// Presence check with sessions table present
$db->exec("
    CREATE TABLE IF NOT EXISTS sessions (
        id TEXT PRIMARY KEY,
        user_id INTEGER,
        ip_address TEXT NOT NULL DEFAULT '',
        user_agent TEXT NOT NULL DEFAULT '',
        payload TEXT NOT NULL DEFAULT '',
        last_activity_at INTEGER NOT NULL,
        created_at TEXT NOT NULL
    );
");
$db->prepare('INSERT INTO sessions (id, user_id, payload, last_activity_at, created_at) VALUES (:id, :uid, :p, :act, :c)')
    ->execute([':id' => 'sess-bob', ':uid' => $bobId, ':p' => '{}', ':act' => time() - 30, ':c' => $now]);

$dmWithPresence = $chatService->getThreadForUser($dm1['id'], $aliceId);
assertSame('online', $dmWithPresence['partner_presence'] ?? null, 'DM partner_presence resolves to online from sessions table');

// Render views/index.phtml cleanly and verify 0.2.1 UI landmarks
require_once $coreAppDir . '/Core/helpers.php';
$renderChatView = static function (array $vars) use ($moduleRoot): string {
    $fn = static function (string $__file, array $__vars): string {
        extract($__vars, EXTR_SKIP);
        ob_start();
        require $__file;
        return (string)ob_get_clean();
    };
    return $fn($moduleRoot . '/views/index.phtml', $vars);
};
$chatHtml = $renderChatView(array_merge($vData, [
    'threads' => $chatService->listThreadsForUser($aliceId),
    'activeThread' => $dmWithPresence,
    'messages' => $chatService->listMessages($dm1['id'], $aliceId),
]));
assertTrue(str_contains($chatHtml, 'chat-msg-search-toggle') && str_contains($chatHtml, 'chat-msg-search-bar'), 'Chat view renders in-thread search toggle and bar');
assertTrue(str_contains($chatHtml, 'chat-reply-preview') && str_contains($chatHtml, 'data-reply-msg-id'), 'Chat view renders reply preview bar and reply buttons');
assertTrue(str_contains($chatHtml, 'data-edit-msg-id') && str_contains($chatHtml, '(edited)'), 'Chat view renders inline edit trigger and edited marker');
assertTrue(str_contains($chatHtml, 'data-thread-presence='), 'Chat view renders left-rail DM presence StatusDot');
assertTrue(str_contains($chatHtml, 'chat-call-dialog') && str_contains($chatHtml, 'chat-incoming-call-banner'), 'Chat view renders live WebRTC call modal and incoming call banner');
assertTrue(str_contains($chatHtml, 'chat-attachment-panel') && str_contains($chatHtml, 'chat-attach-toggle-btn'), 'Chat view renders attachment uploader controls');
assertTrue(str_contains($chatHtml, 'chat-media-preview-dialog'), 'Chat view mounts native Dialog for attachment previews');
assertTrue(str_contains($chatHtml, 'chat-setting-stun-url'), 'Chat settings drawer renders configurable STUN URL input');
assertTrue(!str_contains($chatHtml, 'lg:col-span-'), 'Chat view uses compiled responsive layout classes (zero lg:col-span-*)');

// 6d. Call start/end & `chat_calls` privilege gating
$ctrlBobNoCall = $makeController(
    $bobUser,
    ['chat_use'],
    [],
    ['thread_id' => $dm1['id'], 'call_type' => 'audio'],
    $validCsrf,
    true
);
$ctrlBobNoCall->startCall();
assertSame(403, $lastJson['status'] ?? 0, 'User without chat_calls privilege gets 403 on startCall');

$ctrlBobWithCall = $makeController(
    $bobUser,
    ['chat_use', 'chat_calls'],
    [],
    ['thread_id' => $dm1['id'], 'call_type' => 'video'],
    $validCsrf,
    true
);
$ctrlBobWithCall->startCall();
assertSame(200, $lastJson['status'] ?? 0, 'User with chat_calls privilege starts call');
$callId = (int)($lastJson['payload']['call']['id'] ?? 0);
assertTrue($callId > 0, 'Call row created with positive ID');
assertSame('video', $lastJson['payload']['call']['call_type'] ?? '', 'Call type is video');
assertSame('wss://signal.example.test/ws', $lastJson['payload']['signaling']['ws_url'] ?? '', 'Signaling includes ws_url');
$signalingJson = Json::encode($lastJson['payload']['signaling'] ?? []);
assertTrue(!str_contains($signalingJson, 'super-secret-turn-key-123'), 'Signaling payload never leaks raw TURN secret');
assertTrue(!empty($lastJson['payload']['signaling']['ice_servers'][0]['credential'] ?? ''), 'Signaling generates ephemeral TURN credential');

// GET /api/chat/threads/{id}/messages returns active_call
$ctrlPoll = $makeController($bobUser, ['chat_use'], ['after_id' => '0'], [], null, true);
$ctrlPoll->listMessages(['id' => (string)$dm1['id']]);
assertSame(200, $lastJson['status'] ?? 0, 'listMessages returns 200');
assertSame($callId, $lastJson['payload']['active_call']['id'] ?? 0, 'listMessages exposes active_call');

// POST /api/calls/{id}/end ends the call
$ctrlEnd = $makeController($bobUser, ['chat_use', 'chat_calls'], [], [], $validCsrf, true);
$ctrlEnd->endCall(['id' => (string)$callId]);
assertSame(200, $lastJson['status'] ?? 0, 'endCall returns 200');
assertSame(null, $chatService->activeCallForThread($dm1['id']), 'active_call is null after endCall');

// 6d2. WebRTC STUN config, GET /api/calls/config, incoming call detection, join & decline
$ctrlSaveStun = $makeController(
    $aliceUser,
    [],
    [],
    [
        'chat_cooee_url' => 'wss://signal.example.test/ws',
        'chat_stun_url' => 'stun:stun.example.test:3478',
        'chat_turn_url' => 'turns:turn.example.test:5349',
        'chat_turn_secret' => '',
    ],
    $validCsrf,
    true
);
$ctrlSaveStun->saveSettings();
assertSame(200, $lastJson['status'] ?? 0, 'Admin can save configurable STUN URL');
assertSame('stun:stun.example.test:3478', $lastJson['payload']['cooeeStatus']['stun_url'] ?? '', 'STUN URL persisted cleanly');

assertThrows(
    static fn () => ChatConfig::normalizeStunUrl('http://not-a-stun.example.test'),
    \InvalidArgumentException::class,
    422,
    'Invalid STUN scheme rejected with 422'
);

$ctrlCallCfg = $makeController($bobUser, ['chat_use', 'chat_calls'], [], [], null, true);
$ctrlCallCfg->callConfig();
assertSame(200, $lastJson['status'] ?? 0, 'GET /api/calls/config returns 200');
assertSame(true, $lastJson['payload']['configured'] ?? false, 'callConfig reports configured=true');
assertSame(true, $lastJson['payload']['can_call'] ?? false, 'callConfig reports can_call=true for privileged user');
assertSame(true, $lastJson['payload']['stun_configured'] ?? false, 'callConfig reports stun_configured=true');
assertSame(2, count($lastJson['payload']['ice_servers'] ?? []), 'callConfig builds both STUN and TURN ICE entries');
$cfgJson = Json::encode($lastJson['payload'] ?? []);
assertTrue(!str_contains($cfgJson, 'super-secret-turn-key-123'), 'callConfig never leaks raw TURN secret');

// Bob starts a call -> Alice sees incoming call -> Carol (non-member) cannot join -> Alice joins -> Alice ends
$ctrlBobStart2 = $makeController(
    $bobUser,
    ['chat_use', 'chat_calls'],
    [],
    ['thread_id' => $dm1['id'], 'call_type' => 'audio'],
    $validCsrf,
    true
);
$ctrlBobStart2->startCall();
$callId2 = (int)($lastJson['payload']['call']['id'] ?? 0);
assertTrue($callId2 > 0, 'Second call started by Bob');

$incomingForAlice = $chatService->incomingCallForUser($aliceId);
assertSame($callId2, $incomingForAlice['id'] ?? 0, 'Alice detects incoming ringing call from Bob');
assertSame('Bob Builder', $incomingForAlice['caller_name'] ?? '', 'Incoming call includes caller_name');
assertSame(null, $chatService->incomingCallForUser($bobId), 'Caller does not see own call as incoming');

$carolUser = ['id' => $carolId, 'username' => 'carol', 'display_name' => 'Carol Coder', 'is_admin' => 0];
$ctrlCarolJoin = $makeController($carolUser, ['chat_use', 'chat_calls'], [], [], $validCsrf, true);
$ctrlCarolJoin->joinCall(['id' => (string)$callId2]);
assertSame(403, $lastJson['status'] ?? 0, 'Non-member cannot join another thread call');

$ctrlAliceJoin = $makeController($aliceUser, ['chat_use', 'chat_calls'], [], [], $validCsrf, true);
$ctrlAliceJoin->joinCall(['id' => (string)$callId2]);
assertSame(200, $lastJson['status'] ?? 0, 'Thread member Alice joins ringing call');
assertSame('active', $lastJson['payload']['call']['status'] ?? '', 'Joined call transitions to active');
assertTrue(!empty($lastJson['payload']['signaling']['room'] ?? ''), 'Join returns signaling room');
assertSame(null, $chatService->incomingCallForUser($aliceId), 'Active call is no longer reported as ringing incoming');

$ctrlAliceEnd2 = $makeController($aliceUser, [], [], [], $validCsrf, true);
$ctrlAliceEnd2->endCall(['id' => (string)$callId2]);
assertSame(200, $lastJson['status'] ?? 0, 'Joined call ended cleanly');

// Start a third call and test POST /api/calls/{id}/decline
$ctrlBobStart3 = $makeController(
    $bobUser,
    ['chat_use', 'chat_calls'],
    [],
    ['thread_id' => $dm1['id'], 'call_type' => 'video'],
    $validCsrf,
    true
);
$ctrlBobStart3->startCall();
$callId3 = (int)($lastJson['payload']['call']['id'] ?? 0);
$ctrlAliceDecline = $makeController($aliceUser, [], [], [], $validCsrf, true);
$ctrlAliceDecline->declineCall(['id' => (string)$callId3]);
assertSame(200, $lastJson['status'] ?? 0, 'POST /api/calls/{id}/decline returns 200');
assertSame('declined', $lastJson['payload']['call']['status'] ?? '', 'Declined call status is declined');
assertSame(null, $chatService->activeCallForThread($dm1['id']), 'Declined call clears active call');

// 6d3. Media Attachments: upload validation, MIME allowlist, size cap, storage, auth download & inline safety
$lastBinary = null;
$makeAttachmentCtrl = static function (
    ?array $user,
    array $privs,
    array $query,
    array $body,
    ?string $csrf,
    bool $wantsJson,
    array $files = []
) use ($chatService, &$lastJson, &$lastView, &$lastRedirect, &$lastBinary): ChatController {
    $lastJson = null;
    $lastView = null;
    $lastRedirect = null;
    $lastBinary = null;
    return new ChatController(
        service: $chatService,
        jsonResponder: static function (int $status, array $payload) use (&$lastJson): void {
            $lastJson = ['status' => $status, 'payload' => $payload];
        },
        viewResponder: static function (string $viewRef, array $data, int $status) use (&$lastView): void {
            $lastView = ['view' => $viewRef, 'data' => $data, 'status' => $status];
        },
        redirectResponder: static function (string $url) use (&$lastRedirect): void {
            $lastRedirect = $url;
        },
        userResolver: static fn (): ?array => $user,
        privilegeChecker: static fn (string $slug): bool => in_array($slug, $privs, true),
        bodyResolver: static fn (): array => $body,
        queryResolver: static fn (): array => $query,
        csrfResolver: static fn (): ?string => $csrf,
        wantsJsonResolver: static fn (): bool => $wantsJson,
        filesResolver: static fn (): array => $files,
        binaryResponder: static function (int $status, array $headers, string $path) use (&$lastBinary): void {
            $lastBinary = ['status' => $status, 'headers' => $headers, 'path' => $path];
        }
    );
};

// Minimal valid 1x1 PNG binary
$pngBytes = base64_decode(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
    true
);
assertTrue(is_string($pngBytes) && strlen($pngBytes) > 20, 'Valid test PNG payload constructed');

$pngTmp = $tmpRoot . '/upload_test.png';
file_put_contents($pngTmp, $pngBytes);

// CSRF failure on attachment upload -> 403
$ctrlAttBadCsrf = $makeAttachmentCtrl(
    $aliceUser,
    ['chat_use'],
    [],
    ['body' => 'Should fail CSRF'],
    'bad-csrf',
    true,
    ['attachment' => ['name' => 'photo.png', 'type' => 'image/png', 'tmp_name' => $pngTmp, 'error' => UPLOAD_ERR_OK, 'size' => strlen($pngBytes)]]
);
$ctrlAttBadCsrf->uploadAttachment(['id' => (string)$dm1['id']]);
assertSame(403, $lastJson['status'] ?? 0, 'Attachment upload rejects invalid CSRF with 403');

// Valid PNG upload -> 200, stored outside webroot under storage/chat/attachments
$ctrlAttPng = $makeAttachmentCtrl(
    $aliceUser,
    ['chat_use'],
    [],
    ['body' => 'Look at this screenshot'],
    $validCsrf,
    true,
    ['attachment' => ['name' => '../../evil/photo "test".png', 'type' => 'image/png', 'tmp_name' => $pngTmp, 'error' => UPLOAD_ERR_OK, 'size' => strlen($pngBytes)]]
);
$ctrlAttPng->uploadAttachment(['id' => (string)$dm1['id']]);
assertSame(200, $lastJson['status'] ?? 0, 'Valid PNG attachment upload returns 200');
$pngAtt = $lastJson['payload']['attachment'] ?? [];
$pngMsg = $lastJson['payload']['message'] ?? [];
$pngAttId = (int)($pngAtt['id'] ?? 0);
assertTrue($pngAttId > 0, 'Attachment row created with positive ID');
assertSame(true, $pngAtt['is_image'] ?? false, 'PNG attachment flagged as is_image=true');
assertSame('image/png', $pngAtt['mime_type'] ?? '', 'Detected real binary MIME is image/png');
assertSame('photo _test_.png', $pngAtt['original_name'] ?? '', 'Original filename is sanitized against path traversal & quotes');
assertSame($pngAttId, $pngMsg['attachments'][0]['id'] ?? 0, 'Message payload embeds attachment metadata');

// Disallowed MIME (disguised HTML/SVG claiming to be .png) -> rejected with 422
$svgTmp = $tmpRoot . '/evil.png';
file_put_contents($svgTmp, '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');
$ctrlAttSvg = $makeAttachmentCtrl(
    $aliceUser,
    ['chat_use'],
    [],
    [],
    $validCsrf,
    true,
    ['attachment' => ['name' => 'fake.png', 'type' => 'image/png', 'tmp_name' => $svgTmp, 'error' => UPLOAD_ERR_OK, 'size' => filesize($svgTmp)]]
);
$ctrlAttSvg->uploadAttachment(['id' => (string)$dm1['id']]);
assertSame(422, $lastJson['status'] ?? 0, 'Disguised SVG/HTML payload rejected by binary MIME allowlist');

// Oversized attachment (>10 MiB) -> rejected with 422
$bigTmp = $tmpRoot . '/oversized.txt';
$bigFh = fopen($bigTmp, 'wb');
assertTrue($bigFh !== false, 'Created temporary oversized test file');
fseek($bigFh, ChatService::MAX_ATTACHMENT_BYTES + 1024);
fwrite($bigFh, 'x');
fclose($bigFh);
$ctrlAttBig = $makeAttachmentCtrl(
    $aliceUser,
    ['chat_use'],
    [],
    [],
    $validCsrf,
    true,
    ['attachment' => ['name' => 'huge.txt', 'type' => 'text/plain', 'tmp_name' => $bigTmp, 'error' => UPLOAD_ERR_OK, 'size' => filesize($bigTmp)]]
);
$ctrlAttBig->uploadAttachment(['id' => (string)$dm1['id']]);
assertSame(422, $lastJson['status'] ?? 0, 'Attachment exceeding MAX_ATTACHMENT_BYTES rejected with 422');
@unlink($bigTmp);

// Text attachment upload with empty body (file-only message)
$txtTmp = $tmpRoot . '/notes.txt';
file_put_contents($txtTmp, "Hello attachment world\nLine 2\n");
$ctrlAttTxt = $makeAttachmentCtrl(
    $bobUser,
    ['chat_use'],
    [],
    ['body' => ''],
    $validCsrf,
    true,
    ['attachment' => ['name' => 'notes.txt', 'type' => 'text/plain', 'tmp_name' => $txtTmp, 'error' => UPLOAD_ERR_OK, 'size' => filesize($txtTmp)]]
);
$ctrlAttTxt->uploadAttachment(['id' => (string)$dm1['id']]);
assertSame(200, $lastJson['status'] ?? 0, 'File-only text attachment upload succeeds with empty body');
$txtAttId = (int)($lastJson['payload']['attachment']['id'] ?? 0);
assertSame(false, $lastJson['payload']['attachment']['is_image'] ?? true, 'Text file flagged is_image=false');

// Authorized download (Bob is member of dm1) -> 200 with strict security headers
$ctrlDlBobInline = $makeAttachmentCtrl($bobUser, ['chat_use'], ['inline' => '1'], [], null, true);
$ctrlDlBobInline->downloadAttachment(['id' => (string)$pngAttId]);
assertSame(200, $lastBinary['status'] ?? 0, 'Thread member Bob can download PNG inline');
assertSame('image/png', $lastBinary['headers']['Content-Type'] ?? '', 'Download sets real Content-Type');
assertTrue(str_starts_with((string)($lastBinary['headers']['Content-Disposition'] ?? ''), 'inline;'), 'PNG inline=1 uses Content-Disposition: inline');
assertSame('nosniff', $lastBinary['headers']['X-Content-Type-Options'] ?? '', 'Download sets X-Content-Type-Options: nosniff');
assertSame("default-src 'none'; sandbox", $lastBinary['headers']['Content-Security-Policy'] ?? '', 'Download sets sandboxed CSP header');
assertTrue(is_file((string)($lastBinary['path'] ?? '')), 'Resolved attachment path exists inside chat storage');

// Text file forced to attachment disposition even when ?inline=1 requested
$ctrlDlTxtInline = $makeAttachmentCtrl($aliceUser, ['chat_use'], ['inline' => '1'], [], null, true);
$ctrlDlTxtInline->downloadAttachment(['id' => (string)$txtAttId]);
assertSame(200, $lastBinary['status'] ?? 0, 'Thread member Alice can download text attachment');
assertTrue(str_starts_with((string)($lastBinary['headers']['Content-Disposition'] ?? ''), 'attachment;'), 'Non-inline-safe text/plain forces Content-Disposition: attachment');

// Unauthorized download (Carol is NOT a member of Alice-Bob DM) -> 403
$ctrlDlCarol = $makeAttachmentCtrl($carolUser, ['chat_use'], [], [], null, true);
$ctrlDlCarol->downloadAttachment(['id' => (string)$pngAttId]);
assertSame(403, $lastJson['status'] ?? 0, 'Non-member Carol receives 403 on attachment download');
assertSame(null, $lastBinary, 'Non-member never receives attachment binary');

// Soft-deleting parent message hides attachment (404)
$chatService->deleteMessage((int)$pngMsg['id'], $aliceId, true);
$ctrlDlDeleted = $makeAttachmentCtrl($bobUser, ['chat_use'], [], [], null, true);
$ctrlDlDeleted->downloadAttachment(['id' => (string)$pngAttId]);
assertSame(404, $lastJson['status'] ?? 0, 'Attachment of soft-deleted message returns 404');

// 6e. Content negotiation (`Accept` header prefers HTML on mixed browser Accept)
assertSame(
    false,
    ChatController::acceptPrefersJson('text/html,application/xhtml+xml,application/json,*/*;q=0.8'),
    'Mixed browser Accept header with text/html first prefers HTML over JSON'
);
assertSame(
    true,
    ChatController::acceptPrefersJson('application/json'),
    'Pure application/json Accept header prefers JSON'
);
assertSame(
    true,
    ChatController::acceptPrefersJson('application/json, text/html;q=0.5'),
    'Higher q= application/json prefers JSON'
);
assertSame(
    true,
    ChatController::acceptPrefersJson('text/html;q=0.5, application/json;q=0.9'),
    'Explicit higher q= for application/json prefers JSON'
);
assertSame(
    false,
    ChatController::acceptPrefersJson('text/html,application/xhtml+xml,*/*;q=0.8'),
    'Standard HTML Accept header does not prefer JSON'
);

// End-to-end controller negotiation check using live $_SERVER['HTTP_ACCEPT']
$prevAccept = $_SERVER['HTTP_ACCEPT'] ?? null;
$prevCt = $_SERVER['CONTENT_TYPE'] ?? null;
$prevXrw = $_SERVER['HTTP_X_REQUESTED_WITH'] ?? null;
unset($_SERVER['CONTENT_TYPE'], $_SERVER['HTTP_X_REQUESTED_WITH']);

$negView = null;
$negJson = null;
$makeRealNegCtrl = static function (array $query = []) use ($chatService, $aliceUser, &$negView, &$negJson): ChatController {
    $negView = null;
    $negJson = null;
    return new ChatController(
        service: $chatService,
        jsonResponder: static function (int $status, array $payload) use (&$negJson): void {
            $negJson = ['status' => $status, 'payload' => $payload];
        },
        viewResponder: static function (string $viewRef, array $data, int $status) use (&$negView): void {
            $negView = ['view' => $viewRef, 'data' => $data, 'status' => $status];
        },
        userResolver: static fn (): array => $aliceUser,
        queryResolver: static fn (): array => $query
    );
};

$_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml,application/json,*/*;q=0.8';
$makeRealNegCtrl()->index();
assertSame('@ext:chat/index', $negView['view'] ?? null, 'Mixed browser Accept renders HTML view');
assertSame(null, $negJson, 'Mixed browser Accept does not emit JSON');

$_SERVER['HTTP_ACCEPT'] = 'application/json';
$makeRealNegCtrl()->index();
assertSame(200, $negJson['status'] ?? 0, 'Accept: application/json emits JSON response');
assertSame(null, $negView, 'Accept: application/json does not render HTML view');

$_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml,application/json,*/*;q=0.8';
$makeRealNegCtrl(['format' => 'json'])->index();
assertSame(200, $negJson['status'] ?? 0, '?format=json overrides browser Accept and emits JSON');

if ($prevAccept === null) {
    unset($_SERVER['HTTP_ACCEPT']);
} else {
    $_SERVER['HTTP_ACCEPT'] = $prevAccept;
}
if ($prevCt !== null) {
    $_SERVER['CONTENT_TYPE'] = $prevCt;
}
if ($prevXrw !== null) {
    $_SERVER['HTTP_X_REQUESTED_WITH'] = $prevXrw;
}

// -------------------------------------------------------------------------
// 7. Bootstrap Hooks & `user.deleted` Cleanup
// -------------------------------------------------------------------------

EventBus::reset();
require $moduleRoot . '/bootstrap.php';

$palette = EventBus::apply('nav.command_palette', []);
assertTrue(is_array($palette) && count($palette) === 1 && ($palette[0]['url'] ?? '') === '/chat', 'bootstrap registers nav.command_palette');

$tabs = EventBus::apply('admin.settings.tabs', []);
assertTrue(is_array($tabs) && count($tabs) === 1 && ($tabs[0]['id'] ?? '') === 'chat-calls', 'bootstrap registers admin.settings.tabs');

EventBus::trigger('user.deleted', ['user_id' => $carolId]);
$carolMembers = $db->prepare('SELECT COUNT(*) FROM chat_members WHERE user_id = :u');
$carolMembers->execute([':u' => $carolId]);
assertSame(0, (int)$carolMembers->fetchColumn(), 'user.deleted removes chat_members rows');

// -------------------------------------------------------------------------
// 8. CLI Handler Tests (`status --json`, `status --ai`, `setup-cooee`)
// -------------------------------------------------------------------------

$cliHandler = require $moduleRoot . '/cli.php';
assertTrue(is_callable($cliHandler), 'cli.php returns a callable');

ob_start();
$codeSetup = $cliHandler(['setup-cooee', '--mode=remote', '--url=wss://cli.example.test/ws']);
$outSetup = (string)ob_get_clean();
assertSame(0, $codeSetup, 'cli setup-cooee exits 0');
assertTrue(str_contains($outSetup, 'wss://cli.example.test/ws'), 'cli setup-cooee echoes saved URL');
assertTrue(is_file($tmpRoot . '/config/chat.php'), 'cli setup-cooee writes config/chat.php');

// Point setting to empty to verify offline-safe status --json and --ai formatting
Setting::set(ChatConfig::SETTING_COOEE_URL, '');
unlink($tmpRoot . '/config/chat.php');

ob_start();
$codeJson = $cliHandler(['status', '--json']);
$outJson = (string)ob_get_clean();
assertSame(0, $codeJson, 'cli status --json exits 0');
$decodedCli = Json::decodeArray($outJson);
assertSame(true, $decodedCli['ok'] ?? false, 'cli status --json returns ok=true');
assertSame(false, $decodedCli['configured'] ?? true, 'cli status --json reports configured=false');

ob_start();
$codeAi = $cliHandler(['status', '--ai']);
$outAi = (string)ob_get_clean();
assertSame(0, $codeAi, 'cli status --ai exits 0');
assertTrue(str_starts_with($outAi, '@chat cmd=status '), 'cli status --ai starts with @chat header');

// -------------------------------------------------------------------------
// Summary
// -------------------------------------------------------------------------

echo sprintf("Chat test results: %d passed, %d failed.\n", $testsPassed, $testsFailed);
exit($testsFailed === 0 ? 0 : 1);
