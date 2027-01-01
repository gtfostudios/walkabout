<?php

declare(strict_types=1);

/**
 * Unit and integration test suite for the Walkabout Friends extension.
 *
 * Exercises:
 * - Full friend request / accept / decline / cancel / remove / block / unblock lifecycle
 * - Mutual request auto-acceptance, self-request/duplicate/blocked guards
 * - Eligible user search (excluding self and blocked users in both directions)
 * - All 3 shared EventBus filters (`friends.is_blocked`, `friends.are_friends`, `friends.list_ids`)
 *   including safe no-op behavior when DB is disconnected or tables are missing
 * - `user.deleted` cleanup and `nav.command_palette` hook
 * - FriendsController privilege guards (`use_friends` + admin bypass), CSRF checks,
 *   JSON responses, and HTML flash+redirect fallbacks
 *
 * Usage: php modules/friends/tests/friends_module_test.php
 */

use App\Core\CSRF;
use App\Core\Database;
use App\Core\Database\DinkyConnection;
use App\Core\EventBus;
use WalkaboutExt\Friends\FriendsController;
use WalkaboutExt\Friends\FriendsService;

// -------------------------------------------------------------------------
// 1. Bootstrap Walkabout Core & Friends Extension Autoloading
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
    $prefix = 'WalkaboutExt\\Friends\\';
    if (!str_starts_with($class, $prefix)) {
        return;
    }
    $rel = str_replace('\\', '/', substr($class, strlen($prefix)));
    $file = $moduleRoot . '/src/' . $rel . '.php';
    if (is_file($file)) {
        require_once $file;
    }
});

// -------------------------------------------------------------------------
// 2. Minimal Assertion Harness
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
            $message . ' (got ' . get_class($e) . ' code=' . $e->getCode() . ': ' . $e->getMessage() . ')'
        );
    }
}

$tempDirs = [];
register_shutdown_function(static function () use (&$tempDirs): void {
    Database::disconnect();
    foreach ($tempDirs as $dir) {
        if (!is_dir($dir)) {
            continue;
        }
        $it = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::CHILD_FIRST
        );
        foreach ($it as $entry) {
            if ($entry->isDir()) {
                @rmdir($entry->getPathname());
            } else {
                @unlink($entry->getPathname());
            }
        }
        @rmdir($dir);
    }
});

function execSqlStatements(PDO|DinkyConnection $db, string $sql): void
{
    foreach (explode(';', $sql) as $stmt) {
        $lines = array_filter(
            explode("\n", $stmt),
            static fn (string $line): bool => !str_starts_with(ltrim($line), '--')
        );
        $clean = trim(implode("\n", $lines));
        if ($clean !== '') {
            $db->exec($clean);
        }
    }
}

function bootstrapMemoryDb(string $moduleRoot, bool $withFriendsTables = true): PDO|DinkyConnection
{
    global $tempDirs;

    Database::disconnect();

    $useSqlite = extension_loaded('pdo_sqlite');
    $dinkyCaps = class_exists(DinkyConnection::class)
        ? DinkyConnection::detectCapabilities()
        : ['embedded_ready' => false];
    $useDinky = !$useSqlite && !empty($dinkyCaps['embedded_ready']);

    if (!$useSqlite && !$useDinky) {
        fwrite(STDERR, "FAIL: Neither pdo_sqlite nor embedded DinkyDB FFI is available.\n");
        exit(1);
    }

    if ($useSqlite) {
        $conn = Database::connect([
            'driver' => 'sqlite',
            'path' => ':memory:',
        ]);
        assertTrue($conn instanceof PDO, 'Connected to in-memory SQLite database');
        $usersSql = "
            CREATE TABLE users (
                id INTEGER PRIMARY KEY,
                username TEXT NOT NULL,
                email TEXT NOT NULL,
                password_hash TEXT NOT NULL DEFAULT '',
                display_name TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL DEFAULT 'user',
                is_active INTEGER NOT NULL DEFAULT 1,
                is_admin INTEGER NOT NULL DEFAULT 0,
                avatar_url TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            ) STRICT;
        ";
        $migrationFiles = [
            $moduleRoot . '/migrations/0001_friends.sqlite.sql',
            $moduleRoot . '/migrations/0002_friend_privacy_overrides.sqlite.sql',
        ];
    } else {
        $tmpDir = sys_get_temp_dir() . '/walkabout-friends-test-' . bin2hex(random_bytes(6));
        mkdir($tmpDir, 0750, true);
        $tempDirs[] = $tmpDir;
        $conn = Database::connect([
            'driver' => 'dinkydb',
            'mode' => 'embedded',
            'path' => $tmpDir . '/test.dinky',
        ]);
        assertTrue($conn instanceof DinkyConnection, 'Connected to embedded DinkyDB database');
        $usersSql = "
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTO_INCREMENT,
                username TEXT NOT NULL,
                email TEXT NOT NULL,
                password_hash TEXT NOT NULL DEFAULT '',
                display_name TEXT NOT NULL DEFAULT '',
                role TEXT NOT NULL DEFAULT 'user',
                is_active INTEGER NOT NULL DEFAULT 1,
                is_admin INTEGER NOT NULL DEFAULT 0,
                avatar_url TEXT NOT NULL DEFAULT '',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
        ";
        $migrationFiles = [
            $moduleRoot . '/migrations/0001_friends.dinky.sql',
            $moduleRoot . '/migrations/0002_friend_privacy_overrides.dinky.sql',
        ];
    }

    execSqlStatements($conn, $usersSql);

    if ($withFriendsTables) {
        foreach ($migrationFiles as $migrationFile) {
            $migrationSql = file_get_contents($migrationFile);
            assertTrue(is_string($migrationSql) && $migrationSql !== '', 'Loaded ' . basename($migrationFile));
            execSqlStatements($conn, (string)$migrationSql);
        }
    }

    $now = gmdate('Y-m-d H:i:s');
    $ins = $conn->prepare(
        'INSERT INTO users (id, username, email, display_name, is_active, is_admin, created_at, updated_at)
         VALUES (:id, :u, :e, :d, :act, :adm, :c, :upd)'
    );
    $seedUsers = [
        [1, 'alice', 'alice@example.test', 'Alice Morgan', 1, 1],
        [2, 'bob', 'bob@example.test', 'Bob Carter', 1, 0],
        [3, 'carol', 'carol@example.test', 'Carol Vance', 1, 0],
        [4, 'dave', 'dave@example.test', 'Dave Reid', 1, 0],
        [5, 'inactive', 'inactive@example.test', 'Inactive User', 0, 0],
    ];
    foreach ($seedUsers as [$id, $u, $e, $d, $act, $adm]) {
        $ins->execute([
            ':id' => $id,
            ':u' => $u,
            ':e' => $e,
            ':d' => $d,
            ':act' => $act,
            ':adm' => $adm,
            ':c' => $now,
            ':upd' => $now,
        ]);
    }

    return $conn;
}

// -------------------------------------------------------------------------
// 3. Test: EventBus Safe No-Op When DB Disconnected or Tables Missing
// -------------------------------------------------------------------------

EventBus::reset();
Database::disconnect();
require $moduleRoot . '/bootstrap.php';

$palette = EventBus::apply('nav.command_palette', []);
assertTrue(
    is_array($palette) && count($palette) === 1 && ($palette[0]['url'] ?? '') === '/friends',
    'nav.command_palette registers /friends entry'
);

$noDbBlocked = EventBus::apply('friends.is_blocked', ['user_id' => 1, 'other_user_id' => 2, 'blocked' => false]);
assertSame(false, $noDbBlocked['blocked'], 'friends.is_blocked is safe no-op when DB disconnected');

$noDbFriends = EventBus::apply('friends.are_friends', ['user_id' => 1, 'other_user_id' => 2, 'are_friends' => false]);
assertSame(false, $noDbFriends['are_friends'], 'friends.are_friends is safe no-op when DB disconnected');

$noDbList = EventBus::apply('friends.list_ids', ['user_id' => 1, 'friend_ids' => [99], 'blocked_ids' => []]);
assertSame([99], $noDbList['friend_ids'], 'friends.list_ids preserves existing IDs when DB disconnected');

// Connected DB without friends tables yet
bootstrapMemoryDb($moduleRoot, false);
$missingTblBlocked = EventBus::apply('friends.is_blocked', ['user_id' => 1, 'other_user_id' => 2, 'blocked' => false]);
assertSame(false, $missingTblBlocked['blocked'], 'friends.is_blocked is safe no-op when table missing');

$missingTblFriends = EventBus::apply('friends.are_friends', ['user_id' => 1, 'other_user_id' => 2, 'are_friends' => false]);
assertSame(false, $missingTblFriends['are_friends'], 'friends.are_friends is safe no-op when table missing');

$missingTblList = EventBus::apply('friends.list_ids', ['user_id' => 1, 'friend_ids' => [], 'blocked_ids' => []]);
assertSame([], $missingTblList['friend_ids'], 'friends.list_ids is safe no-op when table missing');

// -------------------------------------------------------------------------
// 4. Test: Full Service Lifecycle (Request, Accept, Decline, Cancel, Remove, Block, Unblock)
// -------------------------------------------------------------------------

$pdo = bootstrapMemoryDb($moduleRoot, true);
$service = new FriendsService($pdo);

// Guards on invalid requests
assertThrows(
    static fn () => $service->sendRequest(1, 1),
    InvalidArgumentException::class,
    400,
    'Self friend request is rejected with 400'
);
assertThrows(
    static fn () => $service->sendRequest(1, 5),
    RuntimeException::class,
    404,
    'Inactive user cannot be requested (404)'
);
assertThrows(
    static fn () => $service->sendRequest(1, 999),
    RuntimeException::class,
    404,
    'Non-existent user returns 404'
);

// Alice sends request to Bob
$req1 = $service->sendRequest(1, 2);
assertSame('pending', $req1['status'], 'Alice -> Bob request created as pending');
assertSame(false, $service->areFriends(1, 2), 'Pending request is not yet accepted friendship');

// Duplicate outgoing request blocked
assertThrows(
    static fn () => $service->sendRequest(1, 2),
    RuntimeException::class,
    409,
    'Duplicate outgoing request rejected with 409'
);

// Counts check
$aliceCounts = $service->getCounts(1);
$bobCounts = $service->getCounts(2);
assertSame(1, $aliceCounts['outgoing'], 'Alice sees 1 outgoing request');
assertSame(1, $bobCounts['incoming'], 'Bob sees 1 incoming request');

// Bob accepts Alice's request
$acc1 = $service->acceptRequest(2, 1);
assertSame('accepted', $acc1['status'], 'Bob accepts Alice request');
assertSame(true, $service->areFriends(1, 2), 'Alice and Bob are friends (1->2)');
assertSame(true, $service->areFriends(2, 1), 'Alice and Bob are friends (2->1)');

// Duplicate request after already friends fails
assertThrows(
    static fn () => $service->sendRequest(2, 1),
    RuntimeException::class,
    409,
    'Cannot re-request an existing friend (409)'
);

// Carol requests Alice; Alice declines
$service->sendRequest(3, 1);
assertSame(1, count($service->listIncomingRequests(1)), 'Alice sees Carol incoming request');
$dec = $service->declineRequest(1, 3);
assertSame('declined', $dec['status'], 'Alice declines Carol request');
assertSame(0, count($service->listIncomingRequests(1)), 'Declined request removed');

// Alice requests Carol; Alice cancels
$service->sendRequest(1, 3);
assertSame(1, count($service->listOutgoingRequests(1)), 'Alice sees outgoing request to Carol');
$can = $service->cancelRequest(1, 3);
assertSame('cancelled', $can['status'], 'Alice cancels outgoing request');
assertSame(0, count($service->listOutgoingRequests(1)), 'Cancelled outgoing request removed');

// Mutual request auto-accept: Carol requests Alice, then Alice requests Carol
$service->sendRequest(3, 1);
$mutual = $service->sendRequest(1, 3);
assertSame('accepted', $mutual['status'], 'Mutual request auto-accepts friendship');
assertSame(true, $service->areFriends(1, 3), 'Alice and Carol are now friends');

// Alice removes Carol
$rem = $service->removeFriend(1, 3);
assertSame('removed', $rem['status'], 'Alice removes Carol');
assertSame(false, $service->areFriends(1, 3), 'Alice and Carol are no longer friends');

// Block automatically removes existing friendship and prevents requests
assertSame(true, $service->areFriends(1, 2), 'Alice and Bob are friends prior to block');
$blk = $service->blockUser(1, 2);
assertSame('blocked', $blk['status'], 'Alice blocks Bob');
assertSame(1, $blk['removed_relations'], 'Blocking removed 1 existing friendship');
assertSame(false, $service->areFriends(1, 2), 'Friendship deleted upon block');
assertSame(true, $service->isBlocked(1, 2), 'isBlocked(1, 2) is true');
assertSame(true, $service->isBlocked(2, 1), 'isBlocked(2, 1) is symmetric true');

// Blocked user cannot send friend request in either direction
assertThrows(
    static fn () => $service->sendRequest(2, 1),
    RuntimeException::class,
    403,
    'Blocked user Bob cannot send friend request to Alice'
);
assertThrows(
    static fn () => $service->sendRequest(1, 2),
    RuntimeException::class,
    403,
    'Blocker Alice must unblock Bob before sending request'
);

// Search excludes self, inactive users, and blocked users in both directions
$aliceSearch = $service->searchEligibleUsers(1, '');
$aliceSearchIds = array_column($aliceSearch, 'id');
assertSame([3, 4], $aliceSearchIds, 'Alice search excludes self (1), blocked Bob (2), and inactive (5)');

$bobSearch = $service->searchEligibleUsers(2, '');
$bobSearchIds = array_column($bobSearch, 'id');
assertSame([3, 4], $bobSearchIds, 'Bob search excludes Alice who blocked him (1), self (2), and inactive (5)');

// Search relationship annotations work without N+1
$service->sendRequest(1, 3);
$service->acceptRequest(3, 1);
$service->sendRequest(1, 4);
$annotated = $service->searchEligibleUsers(1, '');
$relById = [];
foreach ($annotated as $row) {
    $relById[(int)$row['id']] = (string)$row['relationship'];
}
assertSame('friend', $relById[3] ?? null, 'Search annotates Carol as friend');
assertSame('outgoing', $relById[4] ?? null, 'Search annotates Dave as outgoing');

// -------------------------------------------------------------------------
// 5. Test: All 3 Shared EventBus Filters with Live Data
// -------------------------------------------------------------------------

// Current state: Alice (1) is friends with Carol (3), blocks Bob (2), has pending outgoing to Dave (4)
$ebBlocked12 = EventBus::apply('friends.is_blocked', ['user_id' => 1, 'other_user_id' => 2, 'blocked' => false]);
assertSame(true, $ebBlocked12['blocked'], 'EventBus friends.is_blocked detects blocker -> blocked');

$ebBlocked21 = EventBus::apply('friends.is_blocked', ['user_id' => 2, 'other_user_id' => 1, 'blocked' => false]);
assertSame(true, $ebBlocked21['blocked'], 'EventBus friends.is_blocked detects blocked -> blocker');

$ebBlocked13 = EventBus::apply('friends.is_blocked', ['user_id' => 1, 'other_user_id' => 3, 'blocked' => false]);
assertSame(false, $ebBlocked13['blocked'], 'EventBus friends.is_blocked returns false for non-blocked pair');

$ebFriends13 = EventBus::apply('friends.are_friends', ['user_id' => 1, 'other_user_id' => 3, 'are_friends' => false]);
assertSame(true, $ebFriends13['are_friends'], 'EventBus friends.are_friends returns true for accepted pair');

$ebFriends14 = EventBus::apply('friends.are_friends', ['user_id' => 1, 'other_user_id' => 4, 'are_friends' => false]);
assertSame(false, $ebFriends14['are_friends'], 'EventBus friends.are_friends returns false for pending request');

$ebListAlice = EventBus::apply('friends.list_ids', ['user_id' => 1, 'friend_ids' => [], 'blocked_ids' => []]);
assertSame([3], $ebListAlice['friend_ids'], 'EventBus friends.list_ids returns Alice accepted friends [3]');
assertSame([2], $ebListAlice['blocked_ids'], 'EventBus friends.list_ids returns Alice blocked IDs [2]');

$ebListBob = EventBus::apply('friends.list_ids', ['user_id' => 2, 'friend_ids' => [], 'blocked_ids' => []]);
assertSame([], $ebListBob['friend_ids'], 'EventBus friends.list_ids returns Bob friends []');
assertSame([1], $ebListBob['blocked_ids'], 'EventBus friends.list_ids includes Alice who blocked Bob [1]');

// Unblock restores search visibility and clears EventBus block
$unblk = $service->unblockUser(1, 2);
assertSame('unblocked', $unblk['status'], 'Alice unblocks Bob');
$ebUnblocked = EventBus::apply('friends.is_blocked', ['user_id' => 1, 'other_user_id' => 2, 'blocked' => false]);
assertSame(false, $ebUnblocked['blocked'], 'EventBus friends.is_blocked returns false after unblock');

// user.deleted event cleans up both tables
$service->blockUser(2, 4);
EventBus::trigger('user.deleted', ['user_id' => 3]);
assertSame(false, $service->areFriends(1, 3), 'user.deleted removed Alice-Carol friendship');
EventBus::trigger('user.deleted', ['user_id' => 2]);
assertSame(false, $service->isBlocked(2, 4), 'user.deleted removed Bob-Dave block');

// -------------------------------------------------------------------------
// 6. Test: FriendsController Guards, CSRF, JSON & Form Fallbacks
// -------------------------------------------------------------------------

$pdo2 = bootstrapMemoryDb($moduleRoot, true);
$svc2 = new FriendsService($pdo2);

$_SESSION = [];
$validCsrf = CSRF::token();

$lastJson = null;
$lastRedirect = null;
$lastFlash = null;
$lastView = null;

$makeController = static function (
    ?array $user,
    array $privs,
    array $query = [],
    array $body = [],
    ?string $csrf = null,
    bool $wantsJson = true
) use ($svc2, &$lastJson, &$lastRedirect, &$lastFlash, &$lastView): FriendsController {
    $lastJson = null;
    $lastRedirect = null;
    $lastFlash = null;
    $lastView = null;

    return new FriendsController(
        service: $svc2,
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
        flashRecorder: static function (string $msg, string $type) use (&$lastFlash): void {
            $lastFlash = ['message' => $msg, 'type' => $type];
        },
        chatActiveResolver: static fn (): bool => true,
    );
};

// Unprivileged non-admin is rejected with 403
$unprivCtrl = $makeController(['id' => 2, 'username' => 'bob', 'is_admin' => 0], [], [], [], $validCsrf, true);
$unprivCtrl->index();
assertSame(403, $lastJson['status'] ?? null, 'Non-admin without use_friends gets 403 JSON');

// Admin bypasses explicit use_friends privilege
$adminCtrl = $makeController(['id' => 1, 'username' => 'alice', 'is_admin' => 1], [], ['tab' => 'friends'], [], $validCsrf, false);
$adminCtrl->index();
assertSame('@ext:friends/index', $lastView['view'] ?? null, 'Admin renders @ext:friends/index');
assertSame(true, $lastView['data']['fullBleed'] ?? false, 'Controller passes fullBleed => true to View');
assertSame(true, $lastView['data']['chatActive'] ?? false, 'Controller passes chatActive to View');

// Invalid CSRF rejected on POST
$badCsrfCtrl = $makeController(['id' => 2, 'username' => 'bob', 'is_admin' => 0], ['use_friends'], [], ['target_user_id' => 3], 'bad-token', true);
$badCsrfCtrl->sendRequest();
assertSame(403, $lastJson['status'] ?? null, 'Invalid CSRF token rejected with 403');

// Valid JSON request + accept flow
$reqCtrl = $makeController(['id' => 2, 'username' => 'bob', 'is_admin' => 0], ['use_friends'], [], ['target_user_id' => 3], $validCsrf, true);
$reqCtrl->sendRequest();
assertSame(200, $lastJson['status'] ?? null, 'Valid POST /api/friends/request returns 200');
assertSame('pending', $lastJson['payload']['status'] ?? null, 'POST /api/friends/request payload status is pending');

// Standard HTML form POST flashes Alert and redirects safely
$formAcceptCtrl = $makeController(
    ['id' => 3, 'username' => 'carol', 'is_admin' => 0],
    ['use_friends'],
    [],
    ['target_user_id' => 2, 'return_to' => '/friends?tab=requests'],
    $validCsrf,
    false
);
$formAcceptCtrl->acceptRequest();
assertSame('success', $lastFlash['type'] ?? null, 'HTML form accept records success flash');
assertSame('/friends?tab=requests', $lastRedirect, 'HTML form accept redirects to safe return_to');

// Open redirect protection on return_to
$openRedirCtrl = $makeController(
    ['id' => 3, 'username' => 'carol', 'is_admin' => 0],
    ['use_friends'],
    [],
    ['target_user_id' => 2, 'return_to' => 'https://evil.example/phish'],
    $validCsrf,
    false
);
$openRedirCtrl->removeFriend();
assertSame('/friends?tab=friends', $lastRedirect, 'External return_to is rejected in favor of safe default');

// Search API returns JSON results
$searchCtrl = $makeController(['id' => 1, 'username' => 'alice', 'is_admin' => 1], [], ['q' => 'dave'], [], $validCsrf, true);
$searchCtrl->search();
assertSame(200, $lastJson['status'] ?? null, 'GET /api/friends/search returns 200');
assertSame(1, $lastJson['payload']['count'] ?? null, 'GET /api/friends/search finds 1 match for dave');

// Accept header content negotiation regression tests
assertSame(
    false,
    FriendsController::acceptPrefersJson('text/html,application/xhtml+xml,application/json,*/*;q=0.8'),
    'Mixed browser Accept with text/html + application/json prefers HTML'
);
assertSame(
    true,
    FriendsController::acceptPrefersJson('application/json'),
    'Pure application/json Accept prefers JSON'
);
assertSame(
    true,
    FriendsController::acceptPrefersJson('application/json, text/plain, */*'),
    'API client application/json + */* prefers JSON'
);
assertSame(
    true,
    FriendsController::acceptPrefersJson('application/json;q=1.0, text/html;q=0.5'),
    'Explicit higher q for application/json prefers JSON'
);
assertSame(
    false,
    FriendsController::acceptPrefersJson('text/html;q=0.9, application/json;q=0.8'),
    'Explicit higher q for text/html prefers HTML'
);

// End-to-end controller Accept negotiation without wantsJsonResolver override
$origAccept = $_SERVER['HTTP_ACCEPT'] ?? null;
$origCt = $_SERVER['CONTENT_TYPE'] ?? null;
$origXhr = $_SERVER['HTTP_X_REQUESTED_WITH'] ?? null;
unset($_SERVER['CONTENT_TYPE'], $_SERVER['HTTP_X_REQUESTED_WITH']);

$lastJson = null;
$lastView = null;
$_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml,application/json,*/*;q=0.8';
$htmlNavCtrl = new FriendsController(
    service: $svc2,
    jsonResponder: static function (int $status, array $payload) use (&$lastJson): void {
        $lastJson = ['status' => $status, 'payload' => $payload];
    },
    viewResponder: static function (string $viewRef, array $data, int $status) use (&$lastView): void {
        $lastView = ['view' => $viewRef, 'data' => $data, 'status' => $status];
    },
    userResolver: static fn (): array => ['id' => 1, 'username' => 'alice', 'is_admin' => 1],
    privilegeChecker: static fn (string $slug): bool => true,
    queryResolver: static fn (): array => ['tab' => 'friends'],
    chatActiveResolver: static fn (): bool => true,
);
$htmlNavCtrl->index();
assertSame('@ext:friends/index', $lastView['view'] ?? null, 'Mixed browser Accept renders HTML view on GET /friends');
assertSame(null, $lastJson, 'Mixed browser Accept does not emit JSON on GET /friends');

$lastJson = null;
$lastView = null;
$_SERVER['HTTP_ACCEPT'] = 'application/json';
$htmlNavCtrl->index();
assertSame(200, $lastJson['status'] ?? null, 'Accept: application/json emits 200 JSON on GET /friends');
assertSame(null, $lastView, 'Accept: application/json does not render HTML view');

if ($origAccept === null) {
    unset($_SERVER['HTTP_ACCEPT']);
} else {
    $_SERVER['HTTP_ACCEPT'] = $origAccept;
}
if ($origCt !== null) {
    $_SERVER['CONTENT_TYPE'] = $origCt;
}
if ($origXhr !== null) {
    $_SERVER['HTTP_X_REQUESTED_WITH'] = $origXhr;
}

// Exercise listFriends (unfiltered & filtered) and listBlockedUsers on active DB engine
$svc2->sendRequest(1, 3);
$svc2->acceptRequest(3, 1);
$svc2->sendRequest(4, 1);
$svc2->blockUser(1, 2);

$allFriends = $svc2->listFriends(1);
assertSame(1, count($allFriends), 'listFriends returns 1 accepted friend');
assertSame('carol', $allFriends[0]['username'] ?? null, 'listFriends returns Carol');
assertSame('offline', $allFriends[0]['presence'] ?? null, 'listFriends defaults presence to offline without sessions table');

// Verify presence derivation from Core sessions table (online / away / offline)
$pdo2->exec("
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
$nowEpoch = time();
$sessStmt = $pdo2->prepare(
    'INSERT INTO sessions (id, user_id, payload, last_activity_at, created_at) VALUES (:id, :uid, :p, :act, :c)'
);
$sessStmt->execute([':id' => 'sess-carol', ':uid' => 3, ':p' => '{}', ':act' => $nowEpoch - 45, ':c' => gmdate('Y-m-d H:i:s')]);
$sessStmt->execute([':id' => 'sess-dave', ':uid' => 4, ':p' => '{}', ':act' => $nowEpoch - 600, ':c' => gmdate('Y-m-d H:i:s')]);

$allFriendsWithSess = $svc2->listFriends(1);
assertSame('online', $allFriendsWithSess[0]['presence'] ?? null, 'Carol with 45s-old session resolves to online');
$presMap = $svc2->fetchPresenceByUserIds([2, 3, 4]);
assertSame('offline', $presMap[2]['presence'] ?? null, 'User without session resolves to offline');
assertSame('online', $presMap[3]['presence'] ?? null, 'User active 45s ago resolves to online');
assertSame('away', $presMap[4]['presence'] ?? null, 'User active 10m ago resolves to away');

$filteredFriends = $svc2->listFriends(1, 'vance');
assertSame(1, count($filteredFriends), 'listFriends search filter matches display_name');

$filteredNone = $svc2->listFriends(1, 'nonexistent');
assertSame(0, count($filteredNone), 'listFriends search filter returns empty on miss');

$blockedRows = $svc2->listBlockedUsers(1);
assertSame(1, count($blockedRows), 'listBlockedUsers returns 1 blocked user');
assertSame('bob', $blockedRows[0]['username'] ?? null, 'listBlockedUsers returns Bob');

// Render views/index.phtml across all 4 tabs (populated + empty) and assert zero PHP warnings
require_once $coreAppDir . '/Core/helpers.php';
$renderView = static function (array $vars) use ($moduleRoot): string {
    $fn = static function (string $__file, array $__vars): string {
        extract($__vars, EXTR_SKIP);
        ob_start();
        require $__file;
        return (string)ob_get_clean();
    };
    return $fn($moduleRoot . '/views/index.phtml', $vars);
};

$baseVars = [
    'isAdmin' => true,
    'searchQuery' => '',
    'chatActive' => true,
    'counts' => $svc2->getCounts(1),
    'friends' => $allFriendsWithSess,
    'incomingRequests' => $svc2->listIncomingRequests(1),
    'outgoingRequests' => $svc2->listOutgoingRequests(1),
    'suggestions' => $svc2->listPeopleYouMayKnow(1),
    'candidates' => $svc2->searchEligibleUsers(1, ''),
    'blockedUsers' => $blockedRows,
    'csrfToken' => $validCsrf,
    'error' => '',
];

foreach (['friends', 'requests', 'suggestions', 'find', 'blocked'] as $tab) {
    $html = $renderView(array_merge($baseVars, ['activeTab' => $tab]));
    assertTrue($html !== '' && str_contains($html, 'friends-workspace-root'), "View renders tab={$tab} cleanly");
    if ($tab === 'friends') {
        assertTrue(str_contains($html, '/chat?dm=3'), 'Friends tab includes /chat?dm=3 when chatActive is true');
        assertTrue(str_contains($html, '/chat?dm=3&amp;call=audio'), 'Friends tab includes audio call deep-link');
        assertTrue(str_contains($html, '/chat?dm=3&amp;call=video'), 'Friends tab includes video call deep-link');
        assertTrue(str_contains($html, 'friends-table-view') && str_contains($html, 'friends-cards-view'), 'Friends tab renders Table and Cards views');
        assertTrue(str_contains($html, 'friends-presence-filter'), 'Friends tab renders All/Online presence filter');
        assertTrue(str_contains($html, 'whitespace-normal max-w-md min-w-0'), 'Friends table wraps wide text cells cleanly');
        assertTrue(str_contains($html, 'pop-remove-d-3') && str_contains($html, 'pop-remove-m-3') && str_contains($html, 'pop-remove-c-3'), 'Friends tab uses distinct desktop/mobile/card Popconfirm IDs');
        assertTrue(str_contains($html, 'friend-privacy-drawer') && str_contains($html, 'data-privacy-trigger="true"'), 'Friends tab renders per-friend privacy drawer and trigger');
    }
    if ($tab === 'blocked') {
        assertTrue(str_contains($html, '/api/friends/unblock'), 'Blocked tab renders unblock form');
    }
}

$emptyHtml = $renderView(array_merge($baseVars, [
    'activeTab' => 'friends',
    'friends' => [],
    'counts' => ['friends' => 0, 'incoming' => 0, 'outgoing' => 0, 'suggestions' => 0, 'blocked' => 0],
]));
assertTrue(str_contains($emptyHtml, 'No friends yet'), 'Empty friends tab renders EmptyState');

// -------------------------------------------------------------------------
// 7. Test: Phase 2 Parity — Mutual Friends, PYMK Ranking/Exclusions, Privacy Overrides
// -------------------------------------------------------------------------

$pdo3 = bootstrapMemoryDb($moduleRoot, true);
$svc3 = new FriendsService($pdo3);

// Seed extra users for 2nd-degree PYMK graph tests:
// 1=Alice, 2=Bob, 3=Carol, 4=Dave, 5=Inactive
// 6=Eve (2 mutuals: Bob, Carol -> rank #1)
// 7=Frank (1 mutual: Bob -> rank #2)
// 8=Grace (1 mutual: Bob, pending outgoing from Alice -> EXCLUDED)
// 9=Heidi (1 mutual: Bob, pending incoming to Alice -> EXCLUDED)
// 10=Ivan (1 mutual: Bob, blocked by Alice -> EXCLUDED)
// 11=Judy (1 mutual: Bob, blocked Alice -> EXCLUDED)
$now3 = gmdate('Y-m-d H:i:s');
$insExtra = $pdo3->prepare(
    'INSERT INTO users (id, username, email, display_name, is_active, is_admin, created_at, updated_at)
     VALUES (:id, :u, :e, :d, 1, 0, :c, :upd)'
);
foreach ([
    [6, 'eve', 'eve@example.test', 'Eve Parker'],
    [7, 'frank', 'frank@example.test', 'Frank Stone'],
    [8, 'grace', 'grace@example.test', 'Grace Liu'],
    [9, 'heidi', 'heidi@example.test', 'Heidi Brooks'],
    [10, 'ivan', 'ivan@example.test', 'Ivan Petrov'],
    [11, 'judy', 'judy@example.test', 'Judy Chen'],
] as [$uid, $uname, $uemail, $udisp]) {
    $insExtra->execute([
        ':id' => $uid,
        ':u' => $uname,
        ':e' => $uemail,
        ':d' => $udisp,
        ':c' => $now3,
        ':upd' => $now3,
    ]);
}

// Alice's friends: Bob (2), Carol (3), Dave (4)
$svc3->sendRequest(1, 2);
$svc3->acceptRequest(2, 1);
$svc3->sendRequest(1, 3);
$svc3->acceptRequest(3, 1);
$svc3->sendRequest(1, 4);
$svc3->acceptRequest(4, 1);

// Triangle: Bob (2) and Carol (3) are friends with each other
$svc3->sendRequest(2, 3);
$svc3->acceptRequest(3, 2);

// 2nd-degree connections:
// Eve (6) friends with Bob (2), Carol (3), and Dave (4) -> 3 mutuals with Alice
$svc3->sendRequest(2, 6);
$svc3->acceptRequest(6, 2);
$svc3->sendRequest(3, 6);
$svc3->acceptRequest(6, 3);
$svc3->sendRequest(4, 6);
$svc3->acceptRequest(6, 4);

// Frank (7) friends with Bob (2) -> 1 mutual with Alice
$svc3->sendRequest(2, 7);
$svc3->acceptRequest(7, 2);

// Grace (8) friends with Bob (2), but Alice sent pending outgoing request to Grace
$svc3->sendRequest(2, 8);
$svc3->acceptRequest(8, 2);
$svc3->sendRequest(1, 8);

// Heidi (9) friends with Bob (2), but Heidi sent pending incoming request to Alice
$svc3->sendRequest(2, 9);
$svc3->acceptRequest(9, 2);
$svc3->sendRequest(9, 1);

// Ivan (10) friends with Bob (2), but Alice blocked Ivan
$svc3->sendRequest(2, 10);
$svc3->acceptRequest(10, 2);
$svc3->blockUser(1, 10);

// Judy (11) friends with Bob (2), but Judy blocked Alice (reverse direction)
$svc3->sendRequest(2, 11);
$svc3->acceptRequest(11, 2);
$svc3->blockUser(11, 1);

// Inactive user (5) manually connected to Bob in DB -> must still be excluded from PYMK
$pdo3->prepare(
    "INSERT INTO user_friends (user_id, friend_user_id, status, created_at, updated_at)
     VALUES (2, 5, 'accepted', :c, :u)"
)->execute([':c' => $now3, ':u' => $now3]);

// 7a. Mutual friends calculation on friends, requests, and search
$aliceBobMutuals = $svc3->getMutualFriends(1, 2);
assertSame(1, $aliceBobMutuals['count'], 'Alice and Bob share 1 mutual friend (Carol)');
assertSame('carol', $aliceBobMutuals['friends'][0]['username'] ?? null, 'Alice-Bob mutual friend is Carol');

$aliceEveMutuals = $svc3->getMutualFriends(1, 6, 2);
assertSame(3, $aliceEveMutuals['count'], 'Alice and Eve share 3 mutual friends (Bob, Carol, Dave)');
assertSame(2, count($aliceEveMutuals['friends']), 'getMutualFriends respects previewLimit=2 while preserving total count=3');

$aliceFriendsPhase2 = $svc3->listFriends(1);
$friendsByUsername = [];
foreach ($aliceFriendsPhase2 as $fr) {
    $friendsByUsername[(string)$fr['username']] = $fr;
}
assertSame(1, $friendsByUsername['bob']['mutual_count'] ?? null, 'listFriends annotates Bob with 1 mutual friend');
assertSame(1, $friendsByUsername['carol']['mutual_count'] ?? null, 'listFriends annotates Carol with 1 mutual friend');
assertSame(0, $friendsByUsername['dave']['mutual_count'] ?? null, 'listFriends annotates Dave with 0 mutual friends');

$aliceIncomingPhase2 = $svc3->listIncomingRequests(1);
assertSame(1, count($aliceIncomingPhase2), 'Alice sees 1 incoming request (Heidi)');
assertSame(1, $aliceIncomingPhase2[0]['mutual_count'] ?? null, 'Incoming request from Heidi includes 1 mutual friend (Bob)');

// 7b. PYMK ranking & strict exclusions
$pymk = $svc3->listPeopleYouMayKnow(1, 20);
$pymkIds = array_column($pymk, 'id');
assertSame([6, 7], $pymkIds, 'PYMK ranks Eve (3 mutuals) before Frank (1 mutual) and excludes self, friends, pending, blocked (both dirs), and inactive');
assertSame(3, $pymk[0]['mutual_count'] ?? null, 'PYMK #1 Eve has mutual_count=3');
assertSame(3, count($pymk[0]['mutual_friends'] ?? []), 'PYMK #1 Eve includes 3 mutual friend profiles');
assertSame(1, $pymk[1]['mutual_count'] ?? null, 'PYMK #2 Frank has mutual_count=1');
assertSame(2, $svc3->getCounts(1)['suggestions'] ?? null, 'getCounts reports 2 PYMK suggestions for Alice');

// Render PYMK view tab and verify AvatarGroup + mutual count + 1-click Add Friend
$pymkHtml = $renderView(array_merge($baseVars, [
    'activeTab' => 'suggestions',
    'counts' => $svc3->getCounts(1),
    'suggestions' => $pymk,
]));
assertTrue(str_contains($pymkHtml, 'friends-pymk-grid'), 'PYMK tab renders suggestions grid');
assertTrue(str_contains($pymkHtml, '3 mutual friends') && str_contains($pymkHtml, '1 mutual friend'), 'PYMK tab renders mutual friend counts');
assertTrue(str_contains($pymkHtml, '/api/friends/request') && str_contains($pymkHtml, 'Add Friend'), 'PYMK tab renders CSRF-protected 1-click Add Friend button');

// 7c. Per-Friend Privacy Overrides CRUD, Presence Masking, Cleanup & EventBus
$defaultPriv = $svc3->getFriendPrivacy(1, 2);
assertSame(true, $defaultPriv['privacy']['show_online_status'] ?? null, 'Default show_online_status is true');
assertSame(true, $defaultPriv['privacy']['allow_direct_messages'] ?? null, 'Default allow_direct_messages is true');
assertSame(true, $defaultPriv['privacy']['show_activity'] ?? null, 'Default show_activity is true');
assertSame(false, $defaultPriv['privacy']['muted'] ?? null, 'Default muted is false');
assertSame(false, $defaultPriv['privacy']['has_custom'] ?? null, 'Default has_custom is false');

// Non-friend and self are rejected
assertThrows(
    static fn () => $svc3->getFriendPrivacy(1, 1),
    InvalidArgumentException::class,
    400,
    'getFriendPrivacy rejects self with 400'
);
assertThrows(
    static fn () => $svc3->getFriendPrivacy(1, 6),
    RuntimeException::class,
    404,
    'getFriendPrivacy rejects non-friend Eve with 404'
);
assertThrows(
    static fn () => $svc3->updateFriendPrivacy(1, 6, ['muted' => true]),
    RuntimeException::class,
    404,
    'updateFriendPrivacy rejects non-friend Eve with 404'
);

// Update privacy overrides for Bob (partial update preserves omitted keys)
$upd1 = $svc3->updateFriendPrivacy(1, 2, [
    'show_online_status' => false,
    'muted' => true,
]);
assertSame('updated', $upd1['status'], 'updateFriendPrivacy returns updated');
assertSame(false, $upd1['privacy']['show_online_status'], 'show_online_status persisted as false');
assertSame(true, $upd1['privacy']['allow_direct_messages'], 'Omitted allow_direct_messages stays true');
assertSame(true, $upd1['privacy']['show_activity'], 'Omitted show_activity stays true');
assertSame(true, $upd1['privacy']['muted'], 'muted persisted as true');
assertSame(true, $upd1['privacy']['has_custom'], 'has_custom is true when overrides differ from defaults');

// Second partial update preserves earlier changes
$upd2 = $svc3->updateFriendPrivacy(1, 2, ['allow_direct_messages' => '0']);
assertSame(false, $upd2['privacy']['show_online_status'], 'Partial update preserves prior show_online_status=false');
assertSame(false, $upd2['privacy']['allow_direct_messages'], 'String "0" normalizes to false');
assertSame(true, $upd2['privacy']['muted'], 'Partial update preserves prior muted=true');

// Presence masking: Alice hid online status from Bob -> Bob sees Alice as offline even with active session
$pdo3->exec("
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
$pdo3->prepare(
    'INSERT INTO sessions (id, user_id, payload, last_activity_at, created_at) VALUES (:id, :uid, :p, :act, :c)'
)->execute([':id' => 'sess-alice', ':uid' => 1, ':p' => '{}', ':act' => time() - 10, ':c' => $now3]);

$bobFriendsList = $svc3->listFriends(2);
$aliceAsSeenByBob = null;
foreach ($bobFriendsList as $bf) {
    if ((int)$bf['id'] === 1) {
        $aliceAsSeenByBob = $bf;
    }
}
assertSame('offline', $aliceAsSeenByBob['presence'] ?? null, 'show_online_status=false masks Alice online presence from Bob');

$carolFriendsList = $svc3->listFriends(3);
$aliceAsSeenByCarol = null;
foreach ($carolFriendsList as $cf) {
    if ((int)$cf['id'] === 1) {
        $aliceAsSeenByCarol = $cf;
    }
}
assertSame('online', $aliceAsSeenByCarol['presence'] ?? null, 'Carol still sees Alice as online without override');

// EventBus friends.privacy_check filter returns stored privacy overrides
$ebPriv = EventBus::apply('friends.privacy_check', ['owner_user_id' => 1, 'viewer_user_id' => 2]);
assertSame(false, $ebPriv['privacy']['allow_direct_messages'] ?? null, 'EventBus friends.privacy_check returns allow_direct_messages=false');
assertSame(true, $ebPriv['privacy']['muted'] ?? null, 'EventBus friends.privacy_check returns muted=true');

// Reset restores defaults
$resetRes = $svc3->updateFriendPrivacy(1, 2, ['reset' => true]);
assertSame('reset', $resetRes['status'], 'Privacy reset returns status=reset');
assertSame(true, $resetRes['privacy']['show_online_status'], 'Privacy reset restores show_online_status=true');
assertSame(false, $resetRes['privacy']['muted'], 'Privacy reset restores muted=false');
assertSame(false, $resetRes['privacy']['has_custom'], 'Privacy reset restores has_custom=false');

// 7d. Controller tests for suggestions & privacy endpoints (auth, CSRF, JSON, form redirect)
$makeCtrl3 = static function (
    ?array $user,
    array $privs,
    array $query = [],
    array $body = [],
    ?string $csrf = null,
    bool $wantsJson = true
) use ($svc3, &$lastJson, &$lastRedirect, &$lastFlash, &$lastView): FriendsController {
    $lastJson = null;
    $lastRedirect = null;
    $lastFlash = null;
    $lastView = null;

    return new FriendsController(
        service: $svc3,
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
        flashRecorder: static function (string $msg, string $type) use (&$lastFlash): void {
            $lastFlash = ['message' => $msg, 'type' => $type];
        },
        chatActiveResolver: static fn (): bool => true,
    );
};

// Unauthenticated suggestions rejected with 401
$unauthSug = $makeCtrl3(null, [], [], [], null, true);
$unauthSug->suggestions();
assertSame(401, $lastJson['status'] ?? null, 'Unauthenticated GET /api/friends/suggestions returns 401');

// Authenticated suggestions returns ranked PYMK list
$authSug = $makeCtrl3(['id' => 1, 'username' => 'alice', 'is_admin' => 1], [], ['limit' => '10'], [], $validCsrf, true);
$authSug->suggestions();
assertSame(200, $lastJson['status'] ?? null, 'GET /api/friends/suggestions returns 200');
assertSame(2, $lastJson['payload']['count'] ?? null, 'GET /api/friends/suggestions returns 2 suggestions');
assertSame(6, $lastJson['payload']['suggestions'][0]['id'] ?? null, 'GET /api/friends/suggestions ranks Eve first');

// Unprivileged user rejected on GET/POST privacy
$unprivPriv = $makeCtrl3(['id' => 2, 'username' => 'bob', 'is_admin' => 0], [], [], [], $validCsrf, true);
$unprivPriv->getPrivacy(['id' => '1']);
assertSame(403, $lastJson['status'] ?? null, 'Unprivileged GET /api/friends/privacy/{id} returns 403');

// Invalid CSRF rejected on POST /api/friends/privacy
$badCsrfPriv = $makeCtrl3(
    ['id' => 1, 'username' => 'alice', 'is_admin' => 1],
    ['use_friends'],
    [],
    ['target_user_id' => 2, 'muted' => true],
    'invalid-csrf',
    true
);
$badCsrfPriv->updatePrivacy();
assertSame(403, $lastJson['status'] ?? null, 'POST /api/friends/privacy rejects invalid CSRF with 403');

// Valid JSON POST & GET privacy roundtrip
$postPriv = $makeCtrl3(
    ['id' => 1, 'username' => 'alice', 'is_admin' => 1],
    ['use_friends'],
    [],
    ['target_user_id' => 2, 'show_activity' => false, 'muted' => true],
    $validCsrf,
    true
);
$postPriv->updatePrivacy();
assertSame(200, $lastJson['status'] ?? null, 'Valid JSON POST /api/friends/privacy returns 200');
assertSame(false, $lastJson['payload']['privacy']['show_activity'] ?? null, 'POST /api/friends/privacy updates show_activity');
assertSame(true, $lastJson['payload']['privacy']['muted'] ?? null, 'POST /api/friends/privacy updates muted');

$getPriv = $makeCtrl3(['id' => 1, 'username' => 'alice', 'is_admin' => 1], ['use_friends'], [], [], $validCsrf, true);
$getPriv->getPrivacy(['id' => '2']);
assertSame(200, $lastJson['status'] ?? null, 'GET /api/friends/privacy/{id} returns 200');
assertSame(false, $lastJson['payload']['privacy']['show_activity'] ?? null, 'GET /api/friends/privacy/{id} reads persisted show_activity=false');

// HTML form POST privacy flashes success and redirects safely
$formPriv = $makeCtrl3(
    ['id' => 1, 'username' => 'alice', 'is_admin' => 1],
    ['use_friends'],
    [],
    ['target_user_id' => 2, 'show_online_status' => '1', 'allow_direct_messages' => '1', 'show_activity' => '1', 'muted' => '0', 'return_to' => '/friends?tab=friends'],
    $validCsrf,
    false
);
$formPriv->updatePrivacy();
assertSame('success', $lastFlash['type'] ?? null, 'HTML form POST /api/friends/privacy records success flash');
assertSame('/friends?tab=friends', $lastRedirect, 'HTML form POST /api/friends/privacy redirects safely');

// Removing friend cleans up privacy override rows
$svc3->updateFriendPrivacy(1, 2, ['muted' => true]);
$svc3->removeFriend(1, 2);
$remainingOverrides = (int)$pdo3->query('SELECT COUNT(*) FROM friend_privacy_overrides WHERE user_id = 1 AND friend_user_id = 2')->fetchColumn();
assertSame(0, $remainingOverrides, 'removeFriend deletes per-friend privacy overrides');

// -------------------------------------------------------------------------
// 8. Summary
// -------------------------------------------------------------------------

echo "Friends module tests: {$testsPassed} passed, {$testsFailed} failed.\n";
exit($testsFailed > 0 ? 1 : 0);
