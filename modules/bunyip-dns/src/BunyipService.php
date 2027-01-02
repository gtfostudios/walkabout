<?php

declare(strict_types=1);

namespace WalkaboutExt\BunyipDns;

use App\Core\Config;
use App\Core\Setting;
use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * Business logic, validation, mode synchronization, multi-node coordination,
 * and WireGuard VPN DNS host sync for the Walkabout Bunyip DNS extension.
 */
final class BunyipService
{
    private BunyipRepository $repo;

    /** @var (Closure(array<string, mixed>): BunyipApiClient)|null */
    private ?Closure $clientFactory;

    /** @var string|null Explicit path to non-secret mode config file ('' disables file write in tests) */
    private ?string $configFilePath;

    /**
     * @param (Closure(array<string, mixed>): BunyipApiClient)|null $clientFactory
     */
    public function __construct(
        ?BunyipRepository $repo = null,
        ?Closure $clientFactory = null,
        ?string $configFilePath = null
    ) {
        $this->repo = $repo ?? new BunyipRepository();
        $this->clientFactory = $clientFactory;
        $this->configFilePath = $configFilePath;
    }

    public function repository(): BunyipRepository
    {
        return $this->repo;
    }

    // -------------------------------------------------------------------------
    // Node Management & Mode Sync
    // -------------------------------------------------------------------------

    /**
     * @return list<array<string, mixed>>
     */
    public function listNodes(bool $enabledOnly = false): array
    {
        return $this->repo->listNodes($enabledOnly, false);
    }

    /**
     * Upsert a Bunyip DNS node and automatically synchronize effective mode (`local` vs `remote`).
     *
     * @param array<string, mixed> $input
     * @return array<string, mixed>
     */
    public function saveNode(array $input): array
    {
        $saved = $this->repo->saveNode($input);
        $this->syncEffectiveMode();
        return $saved;
    }

    /**
     * Delete a Bunyip DNS node and synchronize effective mode metadata.
     */
    public function deleteNode(int $id): bool
    {
        $deleted = $this->repo->deleteNode($id);
        $this->syncEffectiveMode();
        return $deleted;
    }

    /**
     * Probe connectivity and authentication against a single configured node by ID.
     *
     * @return array{ok: bool, node: array<string, mixed>, version: ?string, latency_ms: ?int, error: ?string}
     */
    public function testNodeById(int $id): array
    {
        $internal = $this->repo->findNodeById($id, true);
        if ($internal === null) {
            throw new RuntimeException('Bunyip DNS node not found.', 404);
        }
        $hydrated = $this->hydrateNodeWithPlainToken($internal);
        $client = $this->makeClient($hydrated);

        try {
            $res = $client->testConnection();
            $this->repo->touchNodeHealth($id, BunyipRepository::utcNow(), '');
            $fresh = $this->repo->findNodeById($id, false) ?? BunyipRepository::sanitizeNode($internal);
            return [
                'ok' => true,
                'node' => $fresh,
                'version' => $res['version'],
                'latency_ms' => $res['latency_ms'],
                'error' => null,
            ];
        } catch (\Throwable $e) {
            $this->repo->touchNodeHealth($id, null, $e->getMessage());
            $fresh = $this->repo->findNodeById($id, false) ?? BunyipRepository::sanitizeNode($internal);
            return [
                'ok' => false,
                'node' => $fresh,
                'version' => null,
                'latency_ms' => null,
                'error' => $e->getMessage(),
            ];
        }
    }

    /**
     * Determine effective execution mode from enabled nodes:
     * - `'local'` if any enabled node targets loopback (`127.0.0.1`, `localhost`, `::1`)
     * - `'remote'` if enabled nodes exist and all target non-loopback addresses
     * - `null` when zero enabled nodes exist (`unconfigured`)
     *
     * @param list<array<string, mixed>>|null $nodes
     */
    public function resolveEffectiveMode(?array $nodes = null): ?string
    {
        $list = $nodes ?? $this->repo->listNodes(true, false);
        $enabled = array_values(array_filter(
            $list,
            static fn (array $n): bool => !empty($n['is_enabled'])
        ));
        if ($enabled === []) {
            return null;
        }
        foreach ($enabled as $node) {
            if (self::isLoopbackUrl((string)($node['base_url'] ?? ''))) {
                return 'local';
            }
        }
        return 'remote';
    }

    /**
     * Synchronize effective mode to `bunyip_settings`, Core `system_settings`, and non-secret `config/bunyip_dns.php`
     * so Walkabout Core's mode-aware `ExtensionLoader` never emits false local binary/service warnings in remote mode.
     */
    public function syncEffectiveMode(?string $overrideMode = null): ?string
    {
        $mode = $overrideMode;
        if ($mode !== null) {
            $norm = strtolower(trim($mode));
            if (!in_array($norm, ['local', 'remote'], true)) {
                throw new InvalidArgumentException('Mode must be local or remote.', 422);
            }
            $mode = $norm;
        } else {
            $mode = $this->resolveEffectiveMode();
        }

        try {
            $this->repo->setSetting('bunyip_mode', $mode ?? '');
        } catch (\Throwable) {
            // Ignore when bunyip_settings table is not yet created.
        }

        $this->syncSystemSettingMode($mode);
        $this->syncConfigFileMode($mode);

        return $mode;
    }

    // -------------------------------------------------------------------------
    // Settings
    // -------------------------------------------------------------------------

    /**
     * @return array<string, string>
     */
    public function getSettings(): array
    {
        return $this->repo->getSettings();
    }

    /**
     * Validate and save module settings (`vpn_dns_sync_enabled`, `vpn_dns_domain`).
     *
     * @param array<string, mixed> $input
     * @return array<string, string>
     */
    public function saveSettings(array $input): array
    {
        $syncEnabled = !empty($input['vpn_dns_sync_enabled']) ? '1' : '0';
        $rawDomain = trim((string)($input['vpn_dns_domain'] ?? 'vpn.lan'));
        $domain = self::normalizeDomainSuffix($rawDomain === '' ? 'vpn.lan' : $rawDomain);

        $this->repo->saveSettings([
            'vpn_dns_sync_enabled' => $syncEnabled,
            'vpn_dns_domain' => $domain,
        ]);

        return $this->repo->getSettings();
    }

    // -------------------------------------------------------------------------
    // Dashboard & Tab Data Loading
    // -------------------------------------------------------------------------

    /**
     * Probe nodes and persist last_seen_at / last_error health stamps.
     *
     * @return array{nodes: list<array<string, mixed>>, warnings: list<string>}
     */
    public function probeNodes(bool $includeDisabled = false): array
    {
        $coordinator = $this->buildCoordinator($includeDisabled);
        $probed = $coordinator->probeAllNodes($includeDisabled);

        foreach ($probed['nodes'] as $node) {
            if (empty($node['is_enabled'])) {
                continue;
            }
            $id = (int)($node['id'] ?? 0);
            if ($id <= 0) {
                continue;
            }
            try {
                if (!empty($node['online'])) {
                    $this->repo->touchNodeHealth($id, BunyipRepository::utcNow(), '');
                } elseif (is_string($node['error'] ?? null) && $node['error'] !== '') {
                    $this->repo->touchNodeHealth($id, null, $node['error']);
                }
            } catch (\Throwable) {
                // Non-fatal health stamp failure.
            }
        }

        return $probed;
    }

    /**
     * Load all view data for a given dashboard tab (`overview`, `blocklists`, `dns`, `dhcp`).
     *
     * @param array{q?: string, status?: string, client?: string, limit?: int} $filters
     * @return array<string, mixed>
     */
    public function loadDashboardTab(string $tab, array $filters = []): array
    {
        $validTabs = ['overview', 'blocklists', 'dns', 'dhcp'];
        $activeTab = in_array($tab, $validTabs, true) ? $tab : 'overview';

        $allNodes = $this->repo->listNodes(false, true);
        $enabledInternal = array_values(array_filter(
            $allNodes,
            static fn (array $n): bool => !empty($n['is_enabled'])
        ));
        $settings = $this->repo->getSettings();
        $vpnDnsDomain = self::normalizeDomainSuffix(
            trim((string)($settings['vpn_dns_domain'] ?? '')) ?: 'vpn.lan'
        );

        $emptySummary = [
            'total_queries' => 0,
            'blocked_queries' => 0,
            'percent_blocked' => 0.0,
            'cached_queries' => 0,
            'forwarded_queries' => 0,
            'unique_domains' => 0,
            'active_clients' => 0,
            'domains_being_blocked' => 0,
            'blocklist_last_update' => 0,
            'dhcp_leases_count' => 0,
            'nodes_online' => 0,
            'nodes_total' => count($enabledInternal),
        ];
        $emptyBlocking = [
            'enabled' => false,
            'status' => 'unknown',
            'timer' => null,
        ];

        $result = [
            'activeTab' => $activeTab,
            'totalNodesCount' => count($allNodes),
            'hasNodes' => count($enabledInternal) > 0,
            'nodes' => [],
            'settings' => $settings,
            'summary' => $emptySummary,
            'blocking' => $emptyBlocking,
            'queries' => [],
            'querySeries' => [],
            'topBlocked' => [],
            'topClients' => [],
            'adlists' => [],
            'domainRules' => [],
            'dnsHosts' => [],
            'cnameRecords' => [],
            'dnsDomain' => 'lan',
            'vpnDnsSyncEnabled' => ($settings['vpn_dns_sync_enabled'] ?? '0') === '1',
            'vpnDnsDomain' => $vpnDnsDomain,
            'dhcpLeases' => [],
            'dhcpHosts' => [],
            'networkDevices' => [],
            'warnings' => [],
        ];

        if ($enabledInternal === []) {
            return $result;
        }

        $hydrated = array_map([$this, 'hydrateNodeWithPlainToken'], $enabledInternal);
        $coordinator = new MultiNodeCoordinator($hydrated, $this->clientFactory);

        // 1. Probe node health strip on every tab
        $probed = $coordinator->probeAllNodes(false);
        $result['nodes'] = $probed['nodes'];
        $warnings = $probed['warnings'];

        foreach ($probed['nodes'] as $node) {
            $id = (int)($node['id'] ?? 0);
            if ($id <= 0) {
                continue;
            }
            try {
                if (!empty($node['online'])) {
                    $this->repo->touchNodeHealth($id, BunyipRepository::utcNow(), '');
                } elseif (is_string($node['error'] ?? null) && $node['error'] !== '') {
                    $this->repo->touchNodeHealth($id, null, $node['error']);
                }
            } catch (\Throwable) {
                // Non-fatal.
            }
        }

        // 2. Fetch tab-specific datasets
        if ($activeTab === 'overview') {
            $sb = $coordinator->fetchSummaryAndBlocking($probed['nodes']);
            $result['summary'] = $sb['summary'];
            $result['blocking'] = $sb['blocking'];
            array_push($warnings, ...$sb['warnings']);

            $displayLimit = max(10, min(500, (int)($filters['limit'] ?? 50)));
            $hasFilter = trim((string)($filters['q'] ?? '')) !== ''
                || trim((string)($filters['client'] ?? '')) !== ''
                || (string)($filters['status'] ?? 'all') !== 'all';
            $fetchFilters = $filters;
            if (!$hasFilter && $displayLimit < 200) {
                $fetchFilters['limit'] = 200;
            }

            $qRes = $coordinator->fetchQueries($fetchFilters);
            $allOverviewQueries = $qRes['queries'];
            $result['queries'] = array_slice($allOverviewQueries, 0, $displayLimit);
            $overviewAnalytics = self::summarizeOverviewQueries($allOverviewQueries);
            $result['querySeries'] = $overviewAnalytics['querySeries'];
            $result['topBlocked'] = $overviewAnalytics['topBlocked'];
            $result['topClients'] = $overviewAnalytics['topClients'];
            array_push($warnings, ...$qRes['warnings']);
        } elseif ($activeTab === 'blocklists') {
            $bl = $coordinator->fetchBlocklistsAndRules();
            $result['adlists'] = $bl['adlists'];
            $result['domainRules'] = $bl['domainRules'];
            array_push($warnings, ...$bl['warnings']);
        } elseif ($activeTab === 'dns') {
            $dns = $coordinator->fetchDnsRecords($vpnDnsDomain);
            $result['dnsHosts'] = $dns['dnsHosts'];
            $result['cnameRecords'] = $dns['cnameRecords'];
            $result['dnsDomain'] = $dns['dnsDomain'];
            array_push($warnings, ...$dns['warnings']);
        } elseif ($activeTab === 'dhcp') {
            $dhcp = $coordinator->fetchDhcpAndDevices();
            $result['dhcpLeases'] = $dhcp['dhcpLeases'];
            $result['dhcpHosts'] = $dhcp['dhcpHosts'];
            $result['networkDevices'] = $dhcp['networkDevices'];
            array_push($warnings, ...$dhcp['warnings']);
        }

        $result['warnings'] = array_values(array_unique($warnings));
        return $result;
    }

    /**
     * Derive timeseries query volume, top blocked domains, and top active clients
     * from a loaded sample of normalized Bunyip DNS query rows.
     *
     * @param list<array<string, mixed>> $queries
     * @return array{
     *   querySeries: list<array{bucket: string, permitted: int, blocked: int}>,
     *   topBlocked: list<array{domain: string, count: int, share: float}>,
     *   topClients: list<array{client: string, ip: string, total: int, blocked: int, share: float}>
     * }
     */
    public static function summarizeOverviewQueries(array $queries): array
    {
        if ($queries === []) {
            return [
                'querySeries' => [],
                'topBlocked' => [],
                'topClients' => [],
            ];
        }

        // 1. Aggregate top blocked domains, top clients, and valid timestamps in one pass.
        $blockedCounts = [];
        $totalBlocked = 0;
        $clientStats = [];
        $totalClientsQueries = 0;
        $timestamps = [];

        foreach ($queries as $row) {
            if (!is_array($row)) {
                continue;
            }
            $isBlocked = !empty($row['is_blocked']);
            $domain = trim((string)($row['domain'] ?? ''));
            $clientIp = trim((string)($row['client_ip'] ?? ''));
            $clientName = trim((string)($row['client_name'] ?? ''));
            $ts = is_numeric($row['time'] ?? null) ? (int)floor((float)$row['time']) : 0;
            if ($ts > 0) {
                $timestamps[] = ['ts' => $ts, 'blocked' => $isBlocked];
            }

            if ($isBlocked) {
                $totalBlocked++;
                if ($domain !== '') {
                    $blockedCounts[$domain] = ($blockedCounts[$domain] ?? 0) + 1;
                }
            }

            $clientKey = $clientIp !== '' ? $clientIp : $clientName;
            if ($clientKey !== '') {
                $totalClientsQueries++;
                if (!isset($clientStats[$clientKey])) {
                    $clientStats[$clientKey] = [
                        'client' => ($clientName !== '' && $clientName !== $clientIp) ? $clientName : $clientKey,
                        'ip' => $clientIp !== '' ? $clientIp : $clientKey,
                        'total' => 0,
                        'blocked' => 0,
                    ];
                } elseif ($clientName !== '' && $clientName !== $clientIp && $clientStats[$clientKey]['client'] === $clientStats[$clientKey]['ip']) {
                    $clientStats[$clientKey]['client'] = $clientName;
                }
                $clientStats[$clientKey]['total']++;
                if ($isBlocked) {
                    $clientStats[$clientKey]['blocked']++;
                }
            }
        }

        // 2. Sort top blocked domains (count DESC, domain ASC) and cap at 5.
        uksort($blockedCounts, static function (string $a, string $b) use ($blockedCounts): int {
            $cmp = $blockedCounts[$b] <=> $blockedCounts[$a];
            return $cmp !== 0 ? $cmp : strcmp($a, $b);
        });
        $topBlocked = [];
        foreach (array_slice($blockedCounts, 0, 5, true) as $dom => $cnt) {
            $topBlocked[] = [
                'domain' => $dom,
                'count' => $cnt,
                'share' => $totalBlocked > 0 ? round(($cnt * 100.0) / $totalBlocked, 1) : 0.0,
            ];
        }

        // 3. Sort top clients (total DESC, client ASC) and cap at 5.
        $clientList = array_values($clientStats);
        usort($clientList, static function (array $a, array $b): int {
            $cmp = $b['total'] <=> $a['total'];
            return $cmp !== 0 ? $cmp : strcmp($a['client'], $b['client']);
        });
        $topClients = [];
        foreach (array_slice($clientList, 0, 5) as $cl) {
            $topClients[] = [
                'client' => $cl['client'],
                'ip' => $cl['ip'],
                'total' => $cl['total'],
                'blocked' => $cl['blocked'],
                'share' => $totalClientsQueries > 0 ? round(($cl['total'] * 100.0) / $totalClientsQueries, 1) : 0.0,
            ];
        }

        // 4. Bucket timestamps into chronological slices for Chart::render('area').
        $querySeries = [];
        if ($timestamps !== []) {
            $minTs = PHP_INT_MAX;
            $maxTs = 0;
            foreach ($timestamps as $t) {
                if ($t['ts'] < $minTs) {
                    $minTs = $t['ts'];
                }
                if ($t['ts'] > $maxTs) {
                    $maxTs = $t['ts'];
                }
            }
            $span = max(0, $maxTs - $minTs);
            if ($span <= 900) {
                $step = 60;
                $fmt = 'H:i';
            } elseif ($span <= 7200) {
                $step = 300;
                $fmt = 'H:i';
            } elseif ($span <= 43200) {
                $step = 1800;
                $fmt = 'H:i';
            } elseif ($span <= 86400) {
                $step = 3600;
                $fmt = 'H:00';
            } else {
                $step = 7200;
                $fmt = 'M j H:00';
            }

            $buckets = [];
            $startSlot = (int)(floor($minTs / $step) * $step);
            $endSlot = (int)(floor($maxTs / $step) * $step);
            // Fill contiguous empty buckets only when total slots stay compact (<= 24 points).
            $slotCount = $step > 0 ? (int)(($endSlot - $startSlot) / $step) + 1 : 1;
            if ($slotCount >= 2 && $slotCount <= 24) {
                for ($slot = $startSlot; $slot <= $endSlot; $slot += $step) {
                    $buckets[$slot] = ['permitted' => 0, 'blocked' => 0];
                }
            }

            foreach ($timestamps as $t) {
                $slot = (int)(floor($t['ts'] / $step) * $step);
                if (!isset($buckets[$slot])) {
                    $buckets[$slot] = ['permitted' => 0, 'blocked' => 0];
                }
                if ($t['blocked']) {
                    $buckets[$slot]['blocked']++;
                } else {
                    $buckets[$slot]['permitted']++;
                }
            }
            ksort($buckets);

            foreach ($buckets as $slot => $counts) {
                $querySeries[] = [
                    'bucket' => date($fmt, $slot),
                    'permitted' => $counts['permitted'],
                    'blocked' => $counts['blocked'],
                ];
            }
        }

        return [
            'querySeries' => $querySeries,
            'topBlocked' => $topBlocked,
            'topClients' => $topClients,
        ];
    }

    // -------------------------------------------------------------------------
    // Validated Multi-Node Mutations
    // -------------------------------------------------------------------------

    /**
     * @return array<string, mixed>
     */
    public function setBlocking(bool $enabled, ?int $timerSeconds = null): array
    {
        if ($timerSeconds !== null && ($timerSeconds < 0 || $timerSeconds > 86400)) {
            throw new InvalidArgumentException('Pause timer must be between 0 and 86400 seconds.', 422);
        }
        $coord = $this->requireEnabledCoordinator();
        return $coord->setBlocking($enabled, $timerSeconds);
    }

    /**
     * @return array<string, mixed>
     */
    public function triggerBlocklistUpdate(): array
    {
        return $this->requireEnabledCoordinator()->triggerBlocklistUpdate();
    }

    /**
     * @return array<string, mixed>
     */
    public function addBlocklist(string $address, string $type = 'block', string $comment = '', bool $enabled = true): array
    {
        $cleanAddr = trim($address);
        self::validateListUrl($cleanAddr);
        $normType = strtolower(trim($type)) === 'allow' ? 'allow' : 'block';
        return $this->requireEnabledCoordinator()->addBlocklist($cleanAddr, $normType, trim($comment), $enabled);
    }

    /**
     * @return array<string, mixed>
     */
    public function toggleBlocklist(string $address, string $type, bool $enabled, ?string $comment = null): array
    {
        $cleanAddr = trim($address);
        self::validateListUrl($cleanAddr);
        $normType = strtolower(trim($type)) === 'allow' ? 'allow' : 'block';
        return $this->requireEnabledCoordinator()->toggleBlocklist($cleanAddr, $normType, $enabled, $comment);
    }

    /**
     * @return array<string, mixed>
     */
    public function deleteBlocklist(string $address, string $type = 'block'): array
    {
        $cleanAddr = trim($address);
        if ($cleanAddr === '') {
            throw new InvalidArgumentException('Blocklist URL is required.', 422);
        }
        $normType = strtolower(trim($type)) === 'allow' ? 'allow' : 'block';
        return $this->requireEnabledCoordinator()->deleteBlocklist($cleanAddr, $normType);
    }

    /**
     * @return array<string, mixed>
     */
    public function addDomainRule(string $ruleType, string $kind, string $domain, string $comment = ''): array
    {
        $rt = strtolower(trim($ruleType));
        $kd = strtolower(trim($kind));
        $dom = trim($domain);
        if (!in_array($rt, ['allow', 'deny'], true)) {
            throw new InvalidArgumentException('Rule type must be allow or deny.', 422);
        }
        if (!in_array($kd, ['exact', 'regex'], true)) {
            throw new InvalidArgumentException('Rule kind must be exact or regex.', 422);
        }
        self::validateDomainRule($kd, $dom);
        return $this->requireEnabledCoordinator()->addDomainRule($rt, $kd, $dom, trim($comment));
    }

    /**
     * @return array<string, mixed>
     */
    public function deleteDomainRule(string $ruleType, string $kind, string $domain): array
    {
        $rt = strtolower(trim($ruleType));
        $kd = strtolower(trim($kind));
        $dom = trim($domain);
        if (!in_array($rt, ['allow', 'deny'], true) || !in_array($kd, ['exact', 'regex'], true) || $dom === '') {
            throw new InvalidArgumentException('Valid rule type, kind, and domain are required.', 422);
        }
        return $this->requireEnabledCoordinator()->deleteDomainRule($rt, $kd, $dom);
    }

    /**
     * @return array<string, mixed>
     */
    public function addDnsHost(string $ip, string $hostname): array
    {
        $cleanIp = trim($ip);
        $cleanHost = strtolower(rtrim(trim($hostname), '.'));
        if (filter_var($cleanIp, FILTER_VALIDATE_IP) === false) {
            throw new InvalidArgumentException('A valid IPv4 or IPv6 address is required.', 422);
        }
        self::validateHostname($cleanHost);
        return $this->requireEnabledCoordinator()->addDnsHost($cleanIp, $cleanHost);
    }

    /**
     * @return array<string, mixed>
     */
    public function deleteDnsHost(string $entry = '', string $ip = '', string $hostname = ''): array
    {
        $cleanEntry = trim($entry);
        $cleanIp = trim($ip);
        $cleanHost = strtolower(rtrim(trim($hostname), '.'));
        if ($cleanEntry === '' && $cleanHost === '') {
            throw new InvalidArgumentException('DNS host entry or hostname is required.', 422);
        }
        return $this->requireEnabledCoordinator()->deleteDnsHost($cleanEntry, $cleanIp !== '' ? $cleanIp : null, $cleanHost !== '' ? $cleanHost : null);
    }

    /**
     * @return array<string, mixed>
     */
    public function addCnameRecord(string $alias, string $target, ?int $ttl = null): array
    {
        $cleanAlias = strtolower(rtrim(trim($alias), '.'));
        $cleanTarget = strtolower(rtrim(trim($target), '.'));
        self::validateHostname($cleanAlias);
        self::validateHostname($cleanTarget);
        if ($cleanAlias === $cleanTarget) {
            throw new InvalidArgumentException('CNAME alias and target must be different hostnames.', 422);
        }
        if ($ttl !== null && ($ttl < 0 || $ttl > 86400 * 7)) {
            throw new InvalidArgumentException('CNAME TTL must be between 0 and 604800 seconds.', 422);
        }
        return $this->requireEnabledCoordinator()->addCnameRecord($cleanAlias, $cleanTarget, $ttl);
    }

    /**
     * @return array<string, mixed>
     */
    public function deleteCnameRecord(string $entry = '', string $alias = '', string $target = ''): array
    {
        $cleanEntry = trim($entry);
        $cleanAlias = strtolower(rtrim(trim($alias), '.'));
        $cleanTarget = strtolower(rtrim(trim($target), '.'));
        if ($cleanEntry === '' && $cleanAlias === '') {
            throw new InvalidArgumentException('CNAME entry or alias is required.', 422);
        }
        return $this->requireEnabledCoordinator()->deleteCnameRecord($cleanEntry, $cleanAlias !== '' ? $cleanAlias : null, $cleanTarget !== '' ? $cleanTarget : null);
    }

    /**
     * @return array<string, mixed>
     */
    public function addDhcpHost(string $mac, string $ip, string $hostname = '', string $router = ''): array
    {
        $cleanMac = strtolower(trim($mac));
        $cleanIp = trim($ip);
        $cleanHost = trim($hostname);
        $cleanRouter = trim($router);
        if (!preg_match('/^[0-9a-f]{2}(:[0-9a-f]{2}){5}$/', $cleanMac)) {
            throw new InvalidArgumentException('MAC address must use colon-separated hex format (e.g. 02:00:5e:00:53:01).', 422);
        }
        if (filter_var($cleanIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            throw new InvalidArgumentException('DHCP static reservation requires a valid IPv4 address.', 422);
        }
        if ($cleanHost !== '') {
            self::validateHostname($cleanHost);
        }
        if ($cleanRouter !== '' && filter_var($cleanRouter, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
            throw new InvalidArgumentException('Custom gateway override must be a valid IPv4 address.', 422);
        }
        return $this->requireEnabledCoordinator()->addDhcpHost($cleanMac, $cleanIp, $cleanHost, $cleanRouter);
    }

    /**
     * @return array<string, mixed>
     */
    public function deleteDhcpHost(string $entry = '', string $mac = '', string $ip = ''): array
    {
        $cleanEntry = trim($entry);
        $cleanMac = strtolower(trim($mac));
        $cleanIp = trim($ip);
        if ($cleanEntry === '' && $cleanMac === '') {
            throw new InvalidArgumentException('DHCP reservation entry or MAC address is required.', 422);
        }
        return $this->requireEnabledCoordinator()->deleteDhcpHost($cleanEntry, $cleanMac !== '' ? $cleanMac : null, $cleanIp !== '' ? $cleanIp : null);
    }

    // -------------------------------------------------------------------------
    // VPN Peer -> Bunyip DNS Local Host Sync
    // -------------------------------------------------------------------------

    /**
     * Sync active WireGuard VPN peer hostnames and IPs into Bunyip DNS local hosts across enabled nodes.
     * Safely no-ops when `vpn_dns_sync_enabled` is off or no enabled Bunyip DNS nodes exist.
     *
     * @param list<array{name?: string, peer_name?: string, device_name?: string, ip?: string, assigned_ip?: string}>|null $explicitPeers
     * @return array<string, mixed>
     */
    public function syncVpnPeersToDns(?array $explicitPeers = null, bool $force = false): array
    {
        $settings = $this->repo->getSettings();
        if (!$force && ($settings['vpn_dns_sync_enabled'] ?? '0') !== '1') {
            return [
                'ok' => true,
                'all_ok' => true,
                'skipped' => true,
                'reason' => 'disabled',
                'synced_count' => 0,
                'results' => [],
                'warnings' => [],
            ];
        }

        $enabled = $this->repo->listNodes(true, true);
        if ($enabled === []) {
            return [
                'ok' => true,
                'all_ok' => true,
                'skipped' => true,
                'reason' => 'no_nodes',
                'synced_count' => 0,
                'results' => [],
                'warnings' => [],
            ];
        }

        $domain = self::normalizeDomainSuffix(
            trim((string)($settings['vpn_dns_domain'] ?? '')) ?: 'vpn.lan'
        );
        $rawPeers = $explicitPeers ?? $this->repo->listActiveVpnPeers();

        // Build deduplicated `<sanitized-label>.<domain> => <ip>` map.
        $desiredMap = [];
        foreach ($rawPeers as $peer) {
            if (!is_array($peer)) {
                continue;
            }
            $rawName = trim((string)($peer['name'] ?? $peer['peer_name'] ?? $peer['device_name'] ?? ''));
            $rawIp = trim((string)($peer['ip'] ?? $peer['assigned_ip'] ?? ''));
            if ($rawName === '' || $rawIp === '') {
                continue;
            }
            // Strip CIDR prefix (e.g. `10.66.66.2/32` -> `10.66.66.2`).
            $ip = explode('/', $rawIp, 2)[0];
            if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
                continue;
            }
            $label = self::sanitizeDnsLabel($rawName);
            if ($label === '') {
                continue;
            }
            $fqdn = $label . '.' . $domain;
            if (isset($desiredMap[$fqdn]) && $desiredMap[$fqdn] !== $ip) {
                $suffixNum = 2;
                while (isset($desiredMap[$label . '-' . $suffixNum . '.' . $domain])) {
                    $suffixNum++;
                }
                $fqdn = $label . '-' . $suffixNum . '.' . $domain;
            }
            $desiredMap[$fqdn] = $ip;
        }

        $hydrated = array_map([$this, 'hydrateNodeWithPlainToken'], $enabled);
        $coord = new MultiNodeCoordinator($hydrated, $this->clientFactory);
        $res = $coord->syncManagedDnsHosts($domain, $desiredMap);
        $res['skipped'] = false;
        $res['domain'] = $domain;
        $res['synced_count'] = count($desiredMap);
        return $res;
    }

    // -------------------------------------------------------------------------
    // Validators & Helpers
    // -------------------------------------------------------------------------

    public static function isLoopbackUrl(string $url): bool
    {
        $host = strtolower(trim((string)(parse_url($url, PHP_URL_HOST) ?? '')));
        $host = trim($host, '[]');
        return in_array($host, ['127.0.0.1', 'localhost', '::1'], true)
            || str_starts_with($host, '127.');
    }

    public static function normalizeDomainSuffix(string $raw): string
    {
        $clean = strtolower(trim(trim($raw), '.'));
        if ($clean === '') {
            throw new InvalidArgumentException('DNS domain suffix cannot be empty.', 422);
        }
        self::validateHostname($clean);
        return $clean;
    }

    public static function sanitizeDnsLabel(string $raw): string
    {
        $lower = strtolower(trim($raw));
        $clean = preg_replace('/[^a-z0-9-]+/', '-', $lower) ?? '';
        $clean = preg_replace('/-+/', '-', $clean) ?? '';
        $clean = trim($clean, '-');
        if (strlen($clean) > 63) {
            $clean = rtrim(substr($clean, 0, 63), '-');
        }
        return $clean;
    }

    public static function validateHostname(string $host): void
    {
        if ($host === '' || strlen($host) > 253) {
            throw new InvalidArgumentException('Hostname must be between 1 and 253 characters.', 422);
        }
        $labels = explode('.', $host);
        foreach ($labels as $label) {
            if ($label === '' || strlen($label) > 63 || !preg_match('/^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$/', $label)) {
                throw new InvalidArgumentException('Invalid DNS hostname format.', 422);
            }
        }
    }

    public static function validateDomainRule(string $kind, string $domain): void
    {
        if ($domain === '' || strlen($domain) > 512) {
            throw new InvalidArgumentException('Domain rule value is required.', 422);
        }
        if ($kind === 'exact') {
            $clean = strtolower(rtrim($domain, '.'));
            self::validateHostname($clean);
            return;
        }
        // Validate regex syntax cleanly without emitting PHP warnings.
        $escaped = str_replace('/', '\/', $domain);
        if (@preg_match('/' . $escaped . '/i', '') === false) {
            throw new InvalidArgumentException('Invalid regular expression syntax.', 422);
        }
    }

    public static function validateListUrl(string $url): void
    {
        $lower = strtolower($url);
        if (!str_starts_with($lower, 'http://') && !str_starts_with($lower, 'https://')) {
            throw new InvalidArgumentException('Blocklist URL must start with http:// or https://.', 422);
        }
        $parts = parse_url($url);
        if (!is_array($parts) || empty($parts['host'])) {
            throw new InvalidArgumentException('Blocklist URL is missing a valid host.', 422);
        }
    }

    private function buildCoordinator(bool $includeDisabled = false): MultiNodeCoordinator
    {
        $nodes = $this->repo->listNodes(!$includeDisabled, true);
        $hydrated = array_map([$this, 'hydrateNodeWithPlainToken'], $nodes);
        return new MultiNodeCoordinator($hydrated, $this->clientFactory);
    }

    private function requireEnabledCoordinator(): MultiNodeCoordinator
    {
        $enabled = $this->repo->listNodes(true, true);
        if ($enabled === []) {
            throw new RuntimeException('No enabled Bunyip DNS nodes are configured.', 422);
        }
        $hydrated = array_map([$this, 'hydrateNodeWithPlainToken'], $enabled);
        return new MultiNodeCoordinator($hydrated, $this->clientFactory);
    }

    /**
     * @param array<string, mixed> $internalNode
     * @return array<string, mixed>
     */
    private function hydrateNodeWithPlainToken(array $internalNode): array
    {
        $enc = (string)($internalNode['api_token_enc'] ?? '');
        $internalNode['api_token'] = $enc !== '' ? $this->repo->decryptToken($enc) : '';
        return $internalNode;
    }

    /**
     * @param array<string, mixed> $hydratedNode
     */
    private function makeClient(array $hydratedNode): BunyipApiClient
    {
        if ($this->clientFactory !== null) {
            return ($this->clientFactory)($hydratedNode);
        }
        return new BunyipApiClient(
            (string)$hydratedNode['base_url'],
            (string)($hydratedNode['api_token'] ?? ''),
            !empty($hydratedNode['verify_tls'])
        );
    }

    /**
     * Persist or clear mode keys inside Core `system_settings` when that table exists.
     */
    private function syncSystemSettingMode(?string $mode): void
    {
        $conn = $this->repo->db();
        $keys = ['bunyip_dns_mode', 'bunyip_mode'];
        $staleKeys = [
            'bunyip_dns_mode',
            'bunyip_dns.mode',
            'module.bunyip_dns.mode',
            'bunyip-dns_mode',
            'bunyip-dns.mode',
            'module.bunyip-dns.mode',
            'bunyip_mode',
        ];

        try {
            if ($mode === null) {
                $del = $conn->prepare('DELETE FROM system_settings WHERE setting_key = :k');
                foreach ($staleKeys as $k) {
                    $del->execute([':k' => $k]);
                }
            } else {
                $now = BunyipRepository::utcNow();
                foreach ($keys as $k) {
                    $check = $conn->prepare('SELECT 1 FROM system_settings WHERE setting_key = :k LIMIT 1');
                    $check->execute([':k' => $k]);
                    if ($check->fetchColumn() !== false) {
                        $upd = $conn->prepare(
                            'UPDATE system_settings SET setting_value = :v, updated_at = :u WHERE setting_key = :k'
                        );
                        $upd->execute([':v' => $mode, ':u' => $now, ':k' => $k]);
                    } else {
                        $ins = $conn->prepare(
                            'INSERT INTO system_settings (setting_key, setting_value, updated_at) VALUES (:k, :v, :u)'
                        );
                        $ins->execute([':k' => $k, ':v' => $mode, ':u' => $now]);
                    }
                }
            }
            if (class_exists(Setting::class)) {
                Setting::reset();
            }
        } catch (\Throwable) {
            // Ignore cleanly when Core system_settings table is absent in isolated contexts.
        }
    }

    /**
     * Atomically persist or clear non-secret `mode` metadata inside `config/bunyip_dns.php`.
     * Never writes API passwords or tokens to the flat config file.
     */
    private function syncConfigFileMode(?string $mode): void
    {
        if ($this->configFilePath === '') {
            return;
        }
        try {
            $cfgFile = $this->configFilePath ?? Config::configPath('bunyip_dns.php');
        } catch (\Throwable) {
            return;
        }
        if ($cfgFile === '') {
            return;
        }

        if ($mode === null) {
            if (is_file($cfgFile)) {
                @unlink($cfgFile);
            }
            return;
        }

        $dir = dirname($cfgFile);
        if (!is_dir($dir) && !@mkdir($dir, 0750, true) && !is_dir($dir)) {
            return;
        }

        $payload = [
            'mode' => $mode,
            'updated_at' => gmdate('Y-m-d\TH:i:s\Z'),
        ];
        $export = "<?php\ndeclare(strict_types=1);\nreturn " . var_export($payload, true) . ";\n";
        $tmp = $cfgFile . '.tmp.' . getmypid() . '.' . bin2hex(random_bytes(4));
        if (@file_put_contents($tmp, $export, LOCK_EX) === false) {
            return;
        }
        @chmod($tmp, 0640);
        if (!@rename($tmp, $cfgFile)) {
            @unlink($tmp);
        }
    }
}
