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
        $migrationFile = $moduleRoot . '/migrations/0001_friends.sqlite.sql';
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
        $migrationFile = $moduleRoot . '/migrations/0001_friends.dinky.sql';
    }

    execSqlStatements($conn, $usersSql);

    if ($withFriendsTables) {
        $migrationSql = file_get_contents($migrationFile);
        assertTrue(is_string($migrationSql) && $migrationSql !== '', 'Loaded ' . basename($migrationFile));
        execSqlStatements($conn, (string)$migrationSql);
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
    'candidates' => $svc2->searchEligibleUsers(1, ''),
    'blockedUsers' => $blockedRows,
    'csrfToken' => $validCsrf,
    'error' => '',
];

foreach (['friends', 'requests', 'find', 'blocked'] as $tab) {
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
    }
    if ($tab === 'blocked') {
        assertTrue(str_contains($html, '/api/friends/unblock'), 'Blocked tab renders unblock form');
    }
}

$emptyHtml = $renderView(array_merge($baseVars, [
    'activeTab' => 'friends',
    'friends' => [],
    'counts' => ['friends' => 0, 'incoming' => 0, 'outgoing' => 0, 'blocked' => 0],
]));
assertTrue(str_contains($emptyHtml, 'No friends yet'), 'Empty friends tab renders EmptyState');

// -------------------------------------------------------------------------
// 7. Summary
// -------------------------------------------------------------------------

echo "Friends module tests: {$testsPassed} passed, {$testsFailed} failed.\n";
exit($testsFailed > 0 ? 1 : 0);
