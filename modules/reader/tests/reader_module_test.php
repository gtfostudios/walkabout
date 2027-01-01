<?php

declare(strict_types=1);

/**
 * Unit and contract test suite for the Walkabout Reader extension (v0.2.2).
 *
 * Covers: manifest & portable SQL migrations (SQLite + DinkyDB when available),
 * FeedFetcher SSRF guard, open_basedir-safe tucker discovery, RSS 2.0 / Atom 1.0 /
 * JSON Feed 1.1 / tucker JSON parsing + HtmlSanitizer scrubbing, multi-user
 * ReaderService (subscribe, folders, per-user read/star states, mark-all-read,
 * search, unsubscribe, user.deleted cleanup), OPML 2.0 roundtrip, DiscoverCatalog
 * curated public feed filtering, ReaderController RBAC/CSRF/JSON/HTML/Discover/OPML
 * endpoints, 3-pane view rendering, tasks/poll_feeds.php, and cli.php.
 *
 * Usage: php modules/reader/tests/reader_module_test.php
 */

use App\Core\CSRF;
use App\Core\Database;
use App\Core\Database\DinkyConnection;
use App\Core\EventBus;
use App\Core\Json;
use WalkaboutExt\Reader\DiscoverCatalog;
use WalkaboutExt\Reader\FeedFetcher;
use WalkaboutExt\Reader\ReaderController;
use WalkaboutExt\Reader\ReaderService;

// -------------------------------------------------------------------------
// 1. Bootstrap Walkabout Core & Reader Autoloading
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
    $prefix = 'WalkaboutExt\\Reader\\';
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
// 2. Minimal Test Harness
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

function assertThrows(callable $fn, string $expectedClass, string $message): void
{
    try {
        $fn();
        assertTrue(false, $message . ' (no exception thrown)');
    } catch (\Throwable $e) {
        assertTrue(
            $e instanceof $expectedClass,
            $message . ' (got ' . get_class($e) . ': ' . $e->getMessage() . ')'
        );
    }
}

function execSqlBatch(PDO|DinkyConnection $db, string $sql): void
{
    foreach (explode(';', $sql) as $stmt) {
        $lines = array_filter(
            explode("\n", $stmt),
            static fn (string $l): bool => !str_starts_with(ltrim($l), '--')
        );
        $clean = trim(implode("\n", $lines));
        if ($clean !== '') {
            $db->exec($clean);
        }
    }
}

function createTestDb(string $moduleRoot, string $tmpDir, bool $useDinky, string $tag): PDO|DinkyConnection
{
    $dbPath = $tmpDir . '/' . $tag . ($useDinky ? '.dinky' : '.sqlite');
    $cfg = $useDinky
        ? ['driver' => 'dinkydb', 'mode' => 'embedded', 'path' => $dbPath]
        : ['driver' => 'sqlite', 'path' => $dbPath];
    $conn = Database::createConnection($cfg);

    $pkDef = $useDinky ? 'INTEGER PRIMARY KEY AUTO_INCREMENT' : 'INTEGER PRIMARY KEY';
    $strict = $useDinky ? '' : ' STRICT';
    execSqlBatch($conn, <<<SQL
        CREATE TABLE IF NOT EXISTS users (
            id {$pkDef},
            username TEXT NOT NULL,
            email TEXT NOT NULL,
            created_at TEXT NOT NULL
        ){$strict};
        INSERT INTO users (id, username, email, created_at) VALUES (1, 'alice', 'alice@example.com', '2026-01-01 00:00:00');
        INSERT INTO users (id, username, email, created_at) VALUES (2, 'bob', 'bob@example.com', '2026-01-01 00:00:00');
    SQL);

    $migFile = $moduleRoot . '/migrations/' . ($useDinky ? '0001_reader.dinky.sql' : '0001_reader.sqlite.sql');
    $sql = file_get_contents($migFile);
    assertTrue(is_string($sql) && $sql !== '', "Migration file readable for {$tag}");
    execSqlBatch($conn, (string)$sql);

    return $conn;
}

$tmpDir = sys_get_temp_dir() . '/walkabout_reader_test_' . bin2hex(random_bytes(4));
mkdir($tmpDir, 0770, true);

try {
    // =========================================================================
    // TEST 1: Manifest & Portable Migration Files
    // =========================================================================
    echo "1. Testing manifest.json and portable migrations...\n";

    $manifest = Json::decodeArray((string)file_get_contents($moduleRoot . '/manifest.json'));
    assertSame('reader', $manifest['slug'] ?? null, 'manifest slug is reader');
    assertSame('0.2.2', $manifest['version'] ?? null, 'manifest version is 0.2.2');
    assertTrue(
        in_array('reader_item_states', (array)($manifest['uninstall']['tables'] ?? []), true),
        'manifest uninstall.tables includes reader_item_states'
    );
    assertSame('poll-feeds', $manifest['schedules'][0]['id'] ?? null, 'manifest declares poll-feeds schedule');

    foreach (['dinky', 'sqlite', 'mysql'] as $engine) {
        $path = $moduleRoot . '/migrations/0001_reader.' . $engine . '.sql';
        assertTrue(is_file($path), "{$engine} migration exists");
        $content = (string)file_get_contents($path);
        foreach (['reader_sources', 'reader_subscriptions', 'reader_items', 'reader_item_states'] as $tbl) {
            assertTrue(str_contains($content, "CREATE TABLE IF NOT EXISTS {$tbl}"), "{$engine} defines {$tbl}");
        }
    }

    // =========================================================================
    // TEST 2: FeedFetcher SSRF Guard & open_basedir-Safe Discovery
    // =========================================================================
    echo "2. Testing FeedFetcher SSRF guard and open_basedir safety...\n";

    $publicDns = static fn (string $host): array => match ($host) {
        'feeds.example.com', 'blog.example.org', 'news.example.net' => ['93.184.216.34'],
        'rebind.example.test' => ['93.184.216.34', '127.0.0.1'],
        'private.example.test' => ['10.0.0.5'],
        'metadata.example.test' => ['169.254.169.254'],
        'ipv6pub.example.test' => ['2606:2800:220:1:248:1893:25c8:1946'],
        'ipv6ula.example.test' => ['fd12:3456:789a::1'],
        default => [],
    };

    $ssrfFetcher = new FeedFetcher($publicDns, null, '');

    assertTrue(FeedFetcher::isSafeHttpUrl('https://feeds.example.com/rss.xml'), 'valid https URL accepted');
    assertTrue(!FeedFetcher::isSafeHttpUrl('file:///etc/passwd'), 'file:// scheme rejected');
    assertTrue(!FeedFetcher::isSafeHttpUrl('ftp://feeds.example.com/feed.xml'), 'ftp:// scheme rejected');
    assertTrue(!FeedFetcher::isSafeHttpUrl('javascript:alert(1)'), 'javascript: scheme rejected');
    assertTrue(!FeedFetcher::isSafeHttpUrl('https://user:pass@feeds.example.com/rss.xml'), 'credentials in URL rejected');

    assertTrue(FeedFetcher::isPublicIp('93.184.216.34'), 'public IPv4 accepted');
    assertTrue(FeedFetcher::isPublicIp('2606:2800:220:1:248:1893:25c8:1946'), 'public IPv6 accepted');
    assertTrue(!FeedFetcher::isPublicIp('127.0.0.1'), 'loopback IPv4 blocked');
    assertTrue(!FeedFetcher::isPublicIp('10.1.2.3'), 'RFC1918 10/8 blocked');
    assertTrue(!FeedFetcher::isPublicIp('172.16.5.4'), 'RFC1918 172.16/12 blocked');
    assertTrue(!FeedFetcher::isPublicIp('192.168.1.10'), 'RFC1918 192.168/16 blocked');
    assertTrue(!FeedFetcher::isPublicIp('169.254.169.254'), 'link-local metadata IP blocked');
    assertTrue(!FeedFetcher::isPublicIp('100.64.0.1'), 'CGNAT 100.64/10 blocked');
    assertTrue(!FeedFetcher::isPublicIp('::1'), 'IPv6 loopback blocked');
    assertTrue(!FeedFetcher::isPublicIp('::ffff:127.0.0.1'), 'IPv4-mapped loopback blocked');
    assertTrue(!FeedFetcher::isPublicIp('fe80::1'), 'IPv6 link-local blocked');
    assertTrue(!FeedFetcher::isPublicIp('fc00::1'), 'IPv6 ULA blocked');

    $okTarget = $ssrfFetcher->assertSafeFeedUrl('https://feeds.example.com/rss.xml');
    assertSame(['93.184.216.34'], $okTarget['ips'], 'public DNS resolved safely');

    $okV6 = $ssrfFetcher->assertSafeFeedUrl('https://ipv6pub.example.test/atom.xml');
    assertSame(['2606:2800:220:1:248:1893:25c8:1946'], $okV6['ips'], 'public IPv6 DNS resolved safely');

    foreach ([
        'http://127.0.0.1/feed.xml',
        'http://localhost/feed.xml',
        'http://sub.localhost/feed.xml',
        'http://router.local/feed.xml',
        'http://service.internal/feed.xml',
        'http://192.168.1.50/rss',
        'http://169.254.169.254/latest/meta-data/',
        'https://rebind.example.test/feed.xml',
        'https://private.example.test/feed.xml',
        'https://metadata.example.test/feed.xml',
        'https://ipv6ula.example.test/feed.xml',
    ] as $blockedUrl) {
        assertThrows(
            static fn () => $ssrfFetcher->assertSafeFeedUrl($blockedUrl),
            InvalidArgumentException::class,
            "SSRF guard blocks {$blockedUrl}"
        );
    }

    // Redirect SSRF guard check
    $redirFetcher = new FeedFetcher(
        $publicDns,
        static fn (string $url, array $headers, array $ips): array => [
            'status' => 302,
            'headers' => ['Location' => 'http://169.254.169.254/latest/meta-data/'],
            'body' => '',
        ],
        ''
    );
    assertThrows(
        static fn () => $redirFetcher->fetch('https://feeds.example.com/redirect'),
        InvalidArgumentException::class,
        'SSRF guard blocks redirect to cloud metadata IP'
    );

    // open_basedir safe binary check
    $probeFetcher = new FeedFetcher($publicDns);
    assertSame(null, $probeFetcher->findTuckerBinary($tmpDir), 'open_basedir restriction safely suppresses probing outside allowed dir');

    // =========================================================================
    // TEST 3: RSS 2.0, Atom 1.0, JSON Feed 1.1 & Tucker CLI Parsing
    // =========================================================================
    echo "3. Testing RSS 2.0, Atom 1.0, JSON Feed 1.1, and tucker parsing...\n";

    $rssXml = <<<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/">
  <channel>
    <title>Example Engineering RSS</title>
    <link>https://feeds.example.com</link>
    <item>
      <guid>rss-item-1</guid>
      <title>First RSS Post</title>
      <link>/posts/first</link>
      <description><![CDATA[<p>Safe <strong>bold</strong> text</p><script>alert(1)</script><img src="x" onerror="alert(2)">]]></description>
      <pubDate>Wed, 01 Apr 2026 12:00:00 GMT</pubDate>
    </item>
    <item>
      <guid>rss-item-2</guid>
      <title>Unsafe Link Post</title>
      <link>javascript:alert(9)</link>
      <content:encoded><![CDATA[<p>Fallback content encoded <a href="https://feeds.example.com/a">link</a></p>]]></content:encoded>
      <pubDate>Wed, 02 Apr 2026 14:30:00 GMT</pubDate>
    </item>
  </channel>
</rss>
XML;

    $parsedRss = $ssrfFetcher->parseFeedBody($rssXml, 'https://feeds.example.com/rss.xml', 'application/rss+xml');
    assertSame('rss', $parsedRss['format'], 'RSS 2.0 detected');
    assertSame('Example Engineering RSS', $parsedRss['title'], 'RSS channel title extracted');
    assertSame(2, count($parsedRss['items']), 'RSS parsed 2 items');
    assertSame('https://feeds.example.com/posts/first', $parsedRss['items'][0]['link_url'], 'relative RSS link resolved');
    assertTrue(!str_contains($parsedRss['items'][0]['summary'], '<script'), 'RSS summary stripped <script>');
    assertTrue(!str_contains($parsedRss['items'][0]['summary'], 'onerror'), 'RSS summary stripped onerror');
    assertTrue(str_contains($parsedRss['items'][0]['summary'], '<strong>bold</strong>'), 'RSS summary kept safe formatting');
    assertSame('', $parsedRss['items'][1]['link_url'], 'javascript: link rejected');
    assertSame('2026-04-01 12:00:00', $parsedRss['items'][0]['published_at'], 'RSS pubDate normalized to UTC');

    $atomXml = <<<'XML'
<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <title>Example Atom Log</title>
  <link rel="alternate" href="https://blog.example.org/" />
  <entry>
    <id>urn:uuid:atom-1</id>
    <title>Atom Release Notes</title>
    <link rel="alternate" href="/releases/1" />
    <updated>2026-04-03T08:15:00Z</updated>
    <summary type="html">&lt;p&gt;Atom summary &lt;em&gt;ok&lt;/em&gt;&lt;/p&gt;&lt;iframe src="https://evil.example"&gt;&lt;/iframe&gt;</summary>
  </entry>
</feed>
XML;

    $parsedAtom = $ssrfFetcher->parseFeedBody($atomXml, 'https://blog.example.org/atom.xml', 'application/atom+xml');
    assertSame('atom', $parsedAtom['format'], 'Atom 1.0 detected');
    assertSame('Example Atom Log', $parsedAtom['title'], 'Atom title extracted');
    assertSame('https://blog.example.org/', $parsedAtom['site_url'], 'Atom site_url extracted');
    assertSame(1, count($parsedAtom['items']), 'Atom parsed 1 entry');
    assertSame('https://blog.example.org/releases/1', $parsedAtom['items'][0]['link_url'], 'Atom relative link resolved');
    assertTrue(!str_contains($parsedAtom['items'][0]['summary'], '<iframe'), 'Atom summary stripped <iframe>');
    assertSame('2026-04-03 08:15:00', $parsedAtom['items'][0]['published_at'], 'Atom timestamp normalized');

    $jsonFeed = json_encode([
        'version' => 'https://jsonfeed.org/version/1.1',
        'title' => 'Example JSON Feed',
        'home_page_url' => 'https://news.example.net',
        'items' => [
            [
                'id' => 'jf-100',
                'title' => 'JSON Feed 1.1 Launch',
                'url' => 'https://news.example.net/articles/100',
                'content_html' => '<p>Hello <b>JSON</b></p><script>bad()</script>',
                'date_published' => '2026-04-04T10:00:00Z',
            ],
        ],
    ], JSON_THROW_ON_ERROR);

    $parsedJson = $ssrfFetcher->parseFeedBody($jsonFeed, 'https://news.example.net/feed.json', 'application/feed+json');
    assertSame('json_feed', $parsedJson['format'], 'JSON Feed 1.1 detected');
    assertSame('Example JSON Feed', $parsedJson['title'], 'JSON Feed title extracted');
    assertSame(1, count($parsedJson['items']), 'JSON Feed parsed 1 item');
    assertSame('jf-100', $parsedJson['items'][0]['guid'], 'JSON Feed guid extracted');
    assertTrue(!str_contains($parsedJson['items'][0]['summary'], '<script'), 'JSON Feed summary stripped <script>');

    // Mock `tucker` CLI execution
    $tuckerFetcher = new FeedFetcher(
        $publicDns,
        null,
        '/usr/bin/tucker',
        static fn (string $bin, string $url, int $max): array => [
            'exit_code' => 0,
            'stdout' => json_encode([
                'ok' => true,
                'final_url' => $url,
                'status' => 200,
                'items' => [
                    [
                        'guid' => 'tucker-1',
                        'title' => 'Fetched by Tucker',
                        'url' => 'https://feeds.example.com/tucker-1',
                        'summary' => '<p>Fast Rust parse</p><script>nope()</script>',
                        'published_at' => '2026-04-05 09:00:00',
                    ],
                ],
            ], JSON_THROW_ON_ERROR),
            'stderr' => '',
        ]
    );
    $tuckerOut = $tuckerFetcher->fetch('https://feeds.example.com/rss.xml');
    assertSame('tucker', $tuckerOut['engine'], 'FeedFetcher prefers tucker when available');
    assertSame(1, count($tuckerOut['items']), 'tucker output parsed 1 item');
    assertTrue(!str_contains($tuckerOut['items'][0]['summary'], '<script'), 'tucker output summary sanitized');

    // =========================================================================
    // TEST 4: Multi-User ReaderService + OPML Roundtrip (DinkyDB & SQLite)
    // =========================================================================
    $engines = [];
    if (in_array('sqlite', PDO::getAvailableDrivers(), true)) {
        $engines[] = ['dinky' => false, 'label' => 'SQLite'];
    }
    try {
        $caps = DinkyConnection::detectCapabilities();
        if (!empty($caps['embedded_ready'])) {
            $engines[] = ['dinky' => true, 'label' => 'DinkyDB'];
        }
    } catch (\Throwable) {
        // Skip DinkyDB if embedded library is unavailable.
    }
    assertTrue($engines !== [], 'At least one database driver (DinkyDB or SQLite) is available');
    $primaryUseDinky = $engines[0]['dinky'];

    $mockTransport = static function (string $url, array $headers, array $ips) use ($rssXml, $atomXml, $jsonFeed): array {
        if (str_contains($url, 'rss.xml')) {
            return ['status' => 200, 'headers' => ['Content-Type' => 'application/rss+xml'], 'body' => $rssXml, 'effective_url' => $url];
        }
        if (str_contains($url, 'atom.xml')) {
            return ['status' => 200, 'headers' => ['Content-Type' => 'application/atom+xml'], 'body' => $atomXml, 'effective_url' => $url];
        }
        if (str_contains($url, 'feed.json')) {
            return ['status' => 200, 'headers' => ['Content-Type' => 'application/feed+json'], 'body' => $jsonFeed, 'effective_url' => $url];
        }
        return ['status' => 404, 'headers' => [], 'body' => ''];
    };

    foreach ($engines as $eng) {
        echo "4. Testing ReaderService, OPML roundtrip, and isolation on {$eng['label']}...\n";
        $db = createTestDb($moduleRoot, $tmpDir, $eng['dinky'], strtolower($eng['label']));
        $fetcher = new FeedFetcher($publicDns, $mockTransport, '');
        $svc = new ReaderService($db, $fetcher);

        // Subscribe user 1 to RSS & Atom in folders
        $sub1 = $svc->subscribe(1, 'https://feeds.example.com/rss.xml', ['folder' => 'Engineering']);
        assertSame(false, $sub1['already_subscribed'], "{$eng['label']}: user 1 initial RSS subscribe");
        assertSame(2, $sub1['items_added'], "{$eng['label']}: initial poll ingested 2 RSS items");

        $sub2 = $svc->subscribe(1, 'https://blog.example.org/atom.xml', ['folder' => 'Releases']);
        assertSame(1, $sub2['items_added'], "{$eng['label']}: initial poll ingested 1 Atom item");

        // User 2 subscribes to the SAME RSS source (shared reader_sources row)
        $subUser2 = $svc->subscribe(2, 'https://feeds.example.com/rss.xml', ['folder' => 'Daily']);
        assertSame($sub1['source_id'], $subUser2['source_id'], "{$eng['label']}: shared source reused across users");
        assertSame(0, $subUser2['items_added'], "{$eng['label']}: duplicate items ignored on shared source");

        // Feeds list & counts (zero N+1)
        $feedsU1 = $svc->listFeeds(1);
        assertSame(2, count($feedsU1), "{$eng['label']}: user 1 has 2 feeds");
        $countsU1 = $svc->getCounts(1);
        assertSame(3, $countsU1['unread'], "{$eng['label']}: user 1 starts with 3 unread items");
        assertSame(0, $countsU1['starred'], "{$eng['label']}: user 1 starts with 0 starred items");

        // User 1 marks first RSS item read & stars second RSS item
        $itemsU1 = $svc->listItems(1, ['view' => 'unread', 'source_id' => $sub1['source_id']]);
        assertSame(2, count($itemsU1), "{$eng['label']}: source filter returns 2 RSS items");
        $firstItemId = (int)$itemsU1[0]['id'];
        $secondItemId = (int)$itemsU1[1]['id'];

        $readState = $svc->setItemRead(1, $firstItemId, true);
        assertSame(true, $readState['is_read'], "{$eng['label']}: item marked read");

        $starState = $svc->toggleItemStar(1, $secondItemId);
        assertSame(true, $starState['is_starred'], "{$eng['label']}: item starred");

        // Verify per-user isolation: user 2 still sees both RSS items unread & unstarred!
        $countsU2 = $svc->getCounts(2);
        assertSame(2, $countsU2['unread'], "{$eng['label']}: user 2 unread count unaffected by user 1");
        assertSame(0, $countsU2['starred'], "{$eng['label']}: user 2 starred count unaffected by user 1");

        // Filter views: unread, starred, folder, search q
        assertSame(2, count($svc->listItems(1, ['view' => 'unread'])), "{$eng['label']}: user 1 has 2 unread left");
        assertSame(1, count($svc->listItems(1, ['view' => 'starred'])), "{$eng['label']}: user 1 has 1 starred item");
        assertSame(1, count($svc->listItems(1, ['view' => 'all', 'folder' => 'Releases'])), "{$eng['label']}: folder filter works");
        assertSame(1, count($svc->listItems(1, ['view' => 'all', 'q' => 'Atom Release'])), "{$eng['label']}: search filter works");

        // Mark all read scoped to folder preserves starred flag
        $markedFolder = $svc->markAllRead(1, ['folder' => 'Engineering']);
        assertSame(1, $markedFolder, "{$eng['label']}: markAllRead(folder=Engineering) marked remaining 1 unread item");
        assertSame(1, $svc->getCounts(1)['unread'], "{$eng['label']}: Releases item remains unread");
        assertSame(1, $svc->getCounts(1)['starred'], "{$eng['label']}: starred flag preserved after markAllRead");

        // OPML 2.0 roundtrip
        $svc->subscribe(1, 'https://news.example.net/feed.json', ['folder' => '']);
        $opmlXml = $svc->exportOpml(1);
        assertTrue(str_contains($opmlXml, '<opml version="2.0">'), "{$eng['label']}: OPML 2.0 header emitted");
        assertTrue(str_contains($opmlXml, 'Engineering'), "{$eng['label']}: OPML includes folder name");
        assertTrue(str_contains($opmlXml, 'https://news.example.net/feed.json'), "{$eng['label']}: OPML includes JSON Feed URL");

        // Append an SSRF-blocked feed into OPML and verify importer skips it cleanly
        $opmlWithSsrf = str_replace(
            '</body>',
            '  <outline type="rss" text="Bad" xmlUrl="http://127.0.0.1/secret.xml" />' . "\n  </body>",
            $opmlXml
        );
        $importRes = $svc->importOpml(2, $opmlWithSsrf, false);
        assertSame(2, $importRes['imported'], "{$eng['label']}: OPML imported 2 new feeds for user 2");
        assertSame(1, $importRes['existing'], "{$eng['label']}: OPML recognized 1 already-subscribed feed");
        assertSame(1, $importRes['skipped'], "{$eng['label']}: OPML skipped SSRF-blocked loopback feed");

        // Unsubscribe & user.deleted cleanup
        assertTrue($svc->unsubscribe(1, $sub1['source_id']), "{$eng['label']}: user 1 unsubscribed from RSS");
        assertSame(1, count($svc->listItems(2, ['view' => 'all', 'source_id' => $sub1['source_id']]) ?: []) >= 1 ? 1 : 0, "{$eng['label']}: shared source preserved for user 2");

        $deletedU2 = $svc->deleteUserData(2);
        assertTrue($deletedU2['subscriptions_deleted'] >= 3, "{$eng['label']}: deleteUserData removed user 2 subscriptions");
        assertSame(0, count($svc->listFeeds(2)), "{$eng['label']}: user 2 has 0 feeds after cleanup");
    }

    // =========================================================================
    // TEST 5: ReaderController RBAC, CSRF, JSON, HTML & OPML Endpoints
    // =========================================================================
    echo "5. Testing ReaderController RBAC, CSRF, and API endpoints...\n";

    $ctrlDb = createTestDb($moduleRoot, $tmpDir, $primaryUseDinky, 'controller');
    $ctrlFetcher = new FeedFetcher($publicDns, $mockTransport, '');
    $ctrlService = new ReaderService($ctrlDb, $ctrlFetcher);

    if (session_status() !== PHP_SESSION_ACTIVE) {
        @session_start();
    }
    $validCsrf = CSRF::token();

    $lastJson = null;
    $lastView = null;
    $lastRaw = null;
    $currentUser = null;
    $privs = [];
    $reqBody = [];
    $reqQuery = [];
    $reqCsrf = null;
    $reqWantsJson = true;

    $controller = new ReaderController(
        $ctrlService,
        static function (int $status, array $payload, array $headers) use (&$lastJson): void {
            $lastJson = ['status' => $status, 'payload' => $payload, 'headers' => $headers];
        },
        static function (string $view, array $data, int $status) use (&$lastView): void {
            $lastView = ['view' => $view, 'data' => $data, 'status' => $status];
        },
        static function (string $url): void {},
        static function (int $status, string $body, array $headers) use (&$lastRaw): void {
            $lastRaw = ['status' => $status, 'body' => $body, 'headers' => $headers];
        },
        static function () use (&$currentUser): ?array {
            return $currentUser;
        },
        static function (string $slug) use (&$privs): bool {
            return in_array($slug, $privs, true);
        },
        static function () use (&$reqBody): array {
            return $reqBody;
        },
        static function () use (&$reqQuery): array {
            return $reqQuery;
        },
        static function () use (&$reqCsrf): ?string {
            return $reqCsrf;
        },
        static function () use (&$reqWantsJson): bool {
            return $reqWantsJson;
        },
        static function (string $msg, string $type): void {}
    );

    // 5a. Unauthenticated denied
    $controller->index();
    assertSame(401, $lastJson['status'] ?? null, 'unauthenticated GET /reader returns 401');

    // 5b. Authenticated user without reader_use denied
    $currentUser = ['id' => 1, 'username' => 'alice', 'is_admin' => 0];
    $privs = [];
    $controller->index();
    assertSame(403, $lastJson['status'] ?? null, 'user lacking reader_use gets 403');

    // 5c. User with reader_use allowed; HTML render passes fullBleed => true and Discover catalog
    $privs = ['reader_use'];
    $reqWantsJson = false;
    $controller->index();
    assertSame('@ext:reader/index', $lastView['view'] ?? null, 'HTML GET /reader renders @ext:reader/index');
    assertSame(true, $lastView['data']['fullBleed'] ?? null, 'HTML GET /reader passes fullBleed => true');
    assertTrue(count($lastView['data']['discoverCategories'] ?? []) === 5, 'HTML GET /reader passes 5 discoverCategories');
    assertTrue(count($lastView['data']['discoverFeeds'] ?? []) >= 20, 'HTML GET /reader passes >=20 discoverFeeds');
    assertTrue(!array_key_exists('data', $lastView['data'] ?? []), 'HTML GET /reader never passes reserved data key');

    // 5d. POST subscribe enforces CSRF
    $reqWantsJson = true;
    $reqBody = ['feed_url' => 'https://feeds.example.com/rss.xml', 'folder' => 'Tech'];
    $reqCsrf = 'invalid-token';
    $controller->subscribe();
    assertSame(403, $lastJson['status'] ?? null, 'POST subscribe rejects invalid CSRF token');

    $reqCsrf = $validCsrf;
    $controller->subscribe();
    assertSame(201, $lastJson['status'] ?? null, 'POST subscribe succeeds with valid CSRF');
    assertSame(2, $lastJson['payload']['subscription']['items_added'] ?? null, 'POST subscribe polled 2 items');

    // 5e. GET /reader?format=json returns items and feeds
    $reqQuery = ['view' => 'unread', 'format' => 'json'];
    $controller->index();
    assertSame(200, $lastJson['status'] ?? null, 'GET /reader?format=json returns 200');
    assertSame(2, count($lastJson['payload']['items'] ?? []), 'JSON index returns 2 unread items');

    // 5f. GET /api/v1/reader/opml/export returns OPML XML
    $controller->exportOpml();
    assertSame(200, $lastRaw['status'] ?? null, 'OPML export returns 200');
    assertTrue(str_contains((string)($lastRaw['body'] ?? ''), '<opml version="2.0">'), 'OPML export returns valid OPML 2.0 XML');

    // 5g. Content negotiation regression tests (mixed browser Accept vs application/json)
    assertSame(false, ReaderController::acceptPrefersJson('text/html,application/xhtml+xml,application/json,*/*;q=0.8'), 'browser Accept listing text/html and application/json prefers HTML');
    assertSame(true, ReaderController::acceptPrefersJson('application/json'), 'explicit Accept: application/json prefers JSON');
    assertSame(true, ReaderController::acceptPrefersJson('text/html;q=0.5, application/json;q=0.9'), 'higher q= for JSON prefers JSON');
    assertSame(false, ReaderController::acceptPrefersJson('text/html;q=0.9, application/json;q=0.8'), 'higher q= for HTML prefers HTML');
    assertSame(false, ReaderController::acceptPrefersJson('text/html, */*;q=0.8'), 'standard HTML Accept prefers HTML');

    $negJson = null;
    $negView = null;
    $negQuery = [];
    $negCtrl = new ReaderController(
        $ctrlService,
        static function (int $status, array $payload, array $headers) use (&$negJson): void {
            $negJson = ['status' => $status, 'payload' => $payload];
        },
        static function (string $view, array $data, int $status) use (&$negView): void {
            $negView = ['view' => $view, 'status' => $status];
        },
        static function (string $url): void {},
        null,
        static fn (): array => ['id' => 1, 'username' => 'alice', 'is_admin' => 0],
        static fn (string $slug): bool => $slug === 'reader_use',
        static fn (): array => [],
        static function () use (&$negQuery): array {
            return $negQuery;
        },
        null,
        null
    );
    $prevAccept = $_SERVER['HTTP_ACCEPT'] ?? null;
    $prevCt = $_SERVER['CONTENT_TYPE'] ?? null;
    try {
        $_SERVER['CONTENT_TYPE'] = '';
        $_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml,application/json,*/*;q=0.8';
        $negJson = null;
        $negView = null;
        $negCtrl->index();
        assertSame('@ext:reader/index', $negView['view'] ?? null, 'live mixed browser Accept renders HTML view');
        assertSame(null, $negJson, 'live mixed browser Accept does not emit JSON');

        $_SERVER['HTTP_ACCEPT'] = 'application/json';
        $negJson = null;
        $negView = null;
        $negCtrl->index();
        assertSame(200, $negJson['status'] ?? null, 'live Accept: application/json emits JSON');
        assertSame(null, $negView, 'live Accept: application/json does not render HTML view');

        $_SERVER['HTTP_ACCEPT'] = 'text/html,application/xhtml+xml,application/json,*/*;q=0.8';
        $negQuery = ['format' => 'json'];
        $negJson = null;
        $negView = null;
        $negCtrl->index();
        assertSame(200, $negJson['status'] ?? null, 'explicit ?format=json overrides browser Accept header');
    } finally {
        if ($prevAccept === null) {
            unset($_SERVER['HTTP_ACCEPT']);
        } else {
            $_SERVER['HTTP_ACCEPT'] = $prevAccept;
        }
        if ($prevCt === null) {
            unset($_SERVER['CONTENT_TYPE']);
        } else {
            $_SERVER['CONTENT_TYPE'] = $prevCt;
        }
    }

    // =========================================================================
    // TEST 6: Scheduled Task & Bootstrap Hook
    // =========================================================================
    echo "6. Testing tasks/poll_feeds.php and bootstrap user.deleted hook...\n";

    $dbPathForTask = $tmpDir . '/task' . ($primaryUseDinky ? '.dinky' : '.sqlite');
    Database::connect(
        $primaryUseDinky
            ? ['driver' => 'dinkydb', 'mode' => 'embedded', 'path' => $dbPathForTask]
            : ['driver' => 'sqlite', 'path' => $dbPathForTask]
    );
    $taskDb = Database::getInstance();
    $taskPk = $primaryUseDinky ? 'INTEGER PRIMARY KEY AUTO_INCREMENT' : 'INTEGER PRIMARY KEY';
    $taskStrict = $primaryUseDinky ? '' : ' STRICT';
    execSqlBatch($taskDb, <<<SQL
        CREATE TABLE users (id {$taskPk}, username TEXT NOT NULL, email TEXT NOT NULL, created_at TEXT NOT NULL){$taskStrict};
        INSERT INTO users (id, username, email, created_at) VALUES (1, 'alice', 'alice@example.com', '2026-01-01 00:00:00');
    SQL);
    execSqlBatch($taskDb, (string)file_get_contents($moduleRoot . '/migrations/' . ($primaryUseDinky ? '0001_reader.dinky.sql' : '0001_reader.sqlite.sql')));

    $taskSvc = new ReaderService($taskDb, $ctrlFetcher);
    $taskSvc->subscribe(1, 'https://blog.example.org/atom.xml', ['skip_poll' => true]);
    assertSame(0, $taskSvc->getCounts(1)['all'], 'before poll task, 0 items exist');

    $pollTask = require $moduleRoot . '/tasks/poll_feeds.php';
    $pollOut = $pollTask(['now' => time(), 'fetcher' => $ctrlFetcher, 'service' => $taskSvc]);
    assertSame(1, $pollOut['sources'] ?? null, 'poll_feeds polled 1 source');
    assertSame(1, $pollOut['items_added'] ?? null, 'poll_feeds added 1 item');

    EventBus::reset();
    require $moduleRoot . '/bootstrap.php';
    $palette = EventBus::apply('nav.command_palette', []);
    assertTrue(count($palette) >= 3, 'bootstrap registered command palette items');

    EventBus::trigger('user.deleted', ['user_id' => 1]);
    assertSame(0, count($taskSvc->listFeeds(1)), 'user.deleted hook cleaned up user subscriptions');

    // CLI smoke check (status --ai and unknown subcommand)
    $cliHandler = require $moduleRoot . '/cli.php';
    ob_start();
    $codeOk = $cliHandler(['status', '--ai']);
    $aiOut = (string)ob_get_clean();
    assertSame(0, $codeOk, 'cli status --ai exits 0');
    assertTrue(str_contains($aiOut, '@reader cmd=status'), 'cli status --ai emits structured header');

    $codeBad = $cliHandler(['nonexistent-cmd']);
    assertSame(1, $codeBad, 'cli unknown subcommand exits 1');

    // =========================================================================
    // TEST 7: DiscoverCatalog, /api/v1/reader/discover, and 3-Pane View Render
    // =========================================================================
    echo "7. Testing DiscoverCatalog, discover API endpoint, and 3-pane HTML render...\n";

    $cats = DiscoverCatalog::categories();
    assertSame(5, count($cats), 'DiscoverCatalog defines 5 categories');
    $catSlugs = array_column($cats, 'slug');
    foreach (['tech', 'open-source', 'science', 'design', 'world-news'] as $expectedSlug) {
        assertTrue(in_array($expectedSlug, $catSlugs, true), "DiscoverCatalog includes {$expectedSlug} category");
    }

    $allCatalog = DiscoverCatalog::all();
    assertTrue(count($allCatalog) >= 20, 'DiscoverCatalog has at least 20 curated public starter feeds');
    foreach ($allCatalog as $entry) {
        assertTrue(
            str_starts_with($entry['feed_url'], 'https://') && FeedFetcher::isSafeHttpUrl($entry['feed_url']),
            "DiscoverCatalog URL is safe https:// ({$entry['id']})"
        );
    }

    $techOnly = DiscoverCatalog::filter('tech');
    assertTrue(count($techOnly) >= 4, 'DiscoverCatalog filters by tech category');
    foreach ($techOnly as $entry) {
        assertSame('tech', $entry['category'], 'tech filter returns only tech entries');
    }

    $rustMatches = DiscoverCatalog::filter('', 'rust');
    assertTrue(count($rustMatches) >= 1, 'DiscoverCatalog search query matches Rust Blog');
    assertSame('rust-blog', $rustMatches[0]['id'] ?? null, 'DiscoverCatalog search returns rust-blog');

    $annotated = DiscoverCatalog::filter('open-source', '', ['https://blog.rust-lang.org/feed.xml/']);
    $rustAnnotated = array_values(array_filter($annotated, static fn (array $e): bool => $e['id'] === 'rust-blog'));
    assertSame(true, $rustAnnotated[0]['subscribed'] ?? null, 'DiscoverCatalog annotates normalized subscribed URLs');

    // 7b. Controller /api/v1/reader/discover RBAC & filtering
    $lastJson = null;
    $currentUser = null;
    $privs = [];
    $reqWantsJson = true;
    $reqQuery = [];
    $controller->discover();
    assertSame(401, $lastJson['status'] ?? null, 'unauthenticated GET /api/v1/reader/discover returns 401');

    $currentUser = ['id' => 1, 'username' => 'alice', 'is_admin' => 0];
    $privs = [];
    $controller->discover();
    assertSame(403, $lastJson['status'] ?? null, 'user lacking reader_use gets 403 on discover');

    $privs = ['reader_use'];
    $reqQuery = ['category' => 'science', 'q' => 'nasa'];
    $controller->discover();
    assertSame(200, $lastJson['status'] ?? null, 'GET /api/v1/reader/discover returns 200');
    assertSame('science', $lastJson['payload']['category'] ?? null, 'discover echoes category');
    assertSame(1, $lastJson['payload']['total'] ?? null, 'discover filters science + nasa to 1 feed');
    assertSame('nasa-breaking', $lastJson['payload']['feeds'][0]['id'] ?? null, 'discover returns NASA Breaking News');

    // 7c. Render 3-pane views/index.phtml and verify SplitPane, TreeView, Discover Dialog, and HtmlSanitizer
    $helpersFile = $coreAppDir . '/Core/helpers.php';
    if (is_file($helpersFile)) {
        require_once $helpersFile;
    }
    $viewVars = [
        'isAdmin' => false,
        'canAdmin' => false,
        'csrfToken' => $validCsrf,
        'view' => 'unread',
        'filters' => ['view' => 'unread', 'folder' => '', 'source_id' => 0, 'q' => '', 'limit' => 50, 'offset' => 0],
        'counts' => ['unread' => 2, 'starred' => 1, 'all' => 2],
        'folders' => [['name' => 'Tech', 'feed_count' => 1, 'unread_count' => 2]],
        'feeds' => [[
            'source_id' => 10,
            'display_title' => 'Example Tech',
            'title' => 'Example Tech',
            'feed_url' => 'https://feeds.example.com/rss.xml',
            'folder_name' => 'Tech',
            'format' => 'rss',
            'unread_count' => 2,
        ]],
        'items' => [[
            'id' => 101,
            'source_id' => 10,
            'source_title' => 'Example Tech',
            'folder_name' => 'Tech',
            'feed_url' => 'https://feeds.example.com/rss.xml',
            'site_url' => 'https://example.com',
            'format' => 'rss',
            'title' => 'Hello 3-Pane World',
            'link_url' => 'https://example.com/post-101',
            'summary' => '<script>alert("xss")</script><p>Safe sanitized <strong>body</strong>.</p>',
            'excerpt' => 'Safe sanitized body.',
            'published_at' => '2026-01-01 12:00:00',
            'is_read' => false,
            'is_starred' => true,
        ]],
        'selectedItemId' => 101,
        'discoverCategories' => DiscoverCatalog::categories(),
        'discoverFeeds' => DiscoverCatalog::filter('', '', ['https://feeds.example.com/rss.xml']),
        'tuckerAvailable' => false,
    ];
    ob_start();
    (static function (string $__viewPath, array $__vars): void {
        extract($__vars, EXTR_SKIP);
        require $__viewPath;
    })($moduleRoot . '/views/index.phtml', $viewVars);
    $renderedHtml = (string)ob_get_clean();

    assertTrue(str_contains($renderedHtml, '@container'), '3-pane workspace root declares @container for SplitPane rail');
    assertTrue(str_contains($renderedHtml, 'ui-split-pane-workspace'), '3-pane view renders SplitPane workspace');
    assertTrue(str_contains($renderedHtml, 'ui-tree-view'), '3-pane view renders TreeView navigation rail');
    assertTrue(str_contains($renderedHtml, 'id="reader-list-pane"'), '3-pane view renders middle article list pane');
    assertTrue(str_contains($renderedHtml, 'id="reader-inline-pane"'), '3-pane view renders right inline article reader pane');
    assertTrue(str_contains($renderedHtml, 'id="reader-discover-dialog"'), '3-pane view renders Discover Feeds dialog');
    assertTrue(str_contains($renderedHtml, 'data-discover-subscribe="1"'), 'Discover dialog renders 1-click Subscribe buttons');
    assertTrue(str_contains($renderedHtml, 'Safe sanitized'), 'Inline reader renders sanitized article prose');
    assertTrue(!str_contains($renderedHtml, 'alert("xss")'), 'Inline reader strips untrusted script tags via HtmlSanitizer');
} finally {
    Database::disconnect();
    // Clean up temporary directory
    if (is_dir($tmpDir)) {
        foreach (glob($tmpDir . '/*') ?: [] as $f) {
            @unlink($f);
        }
        @rmdir($tmpDir);
    }
}

echo "\nSummary: {$testsPassed} passed, {$testsFailed} failed.\n";
exit($testsFailed > 0 ? 1 : 0);
