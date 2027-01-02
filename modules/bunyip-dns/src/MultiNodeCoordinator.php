<?php

declare(strict_types=1);

namespace WalkaboutExt\BunyipDns;

use Closure;

/**
 * Coordinates reads and mutations across 1 local node or Primary+Secondary HA Bunyip DNS nodes.
 *
 * Guarantees:
 * - Reads merge KPIs, recent queries, DHCP leases, and discovered devices across healthy nodes,
 *   and fail over cleanly from Primary to Secondary for config lists (adlists, rules, DNS hosts).
 * - Mutations fan out across ALL enabled nodes and return detailed per-node outcomes so partial
 *   failures are always surfaced and never silently dropped.
 */
final class MultiNodeCoordinator
{
    /** @var list<array<string, mixed>> */
    private array $nodes;

    /** @var Closure(array<string, mixed>): BunyipApiClient */
    private Closure $clientFactory;

    /** @var array<int, BunyipApiClient> */
    private array $clients = [];

    /**
     * @param list<array<string, mixed>> $nodes Internal node rows (including decrypted `api_token` or `api_token_enc`)
     * @param (Closure(array<string, mixed>): BunyipApiClient)|null $clientFactory
     */
    public function __construct(array $nodes, ?Closure $clientFactory = null)
    {
        // Order primary first, then sort_order ASC, then id ASC.
        usort($nodes, static function (array $a, array $b): int {
            $ra = ($a['role'] ?? 'standalone') === 'primary' ? 0 : (($a['role'] ?? '') === 'standalone' ? 1 : 2);
            $rb = ($b['role'] ?? 'standalone') === 'primary' ? 0 : (($b['role'] ?? '') === 'standalone' ? 1 : 2);
            if ($ra !== $rb) {
                return $ra <=> $rb;
            }
            $sa = (int)($a['sort_order'] ?? 10);
            $sb = (int)($b['sort_order'] ?? 10);
            if ($sa !== $sb) {
                return $sa <=> $sb;
            }
            return ((int)($a['id'] ?? 0)) <=> ((int)($b['id'] ?? 0));
        });

        $this->nodes = array_values($nodes);
        $this->clientFactory = $clientFactory ?? static function (array $node): BunyipApiClient {
            return new BunyipApiClient(
                (string)$node['base_url'],
                (string)($node['api_token'] ?? ''),
                !empty($node['verify_tls'])
            );
        };
    }

    /**
     * @return list<array<string, mixed>>
     */
    public function enabledNodes(): array
    {
        return array_values(array_filter(
            $this->nodes,
            static fn (array $n): bool => !empty($n['is_enabled'])
        ));
    }

    // -------------------------------------------------------------------------
    // Health Probes & Merged Reads
    // -------------------------------------------------------------------------

    /**
     * Probe `/health` on every node (only enabled nodes are contacted over HTTP).
     *
     * @return array{nodes: list<array<string, mixed>>, warnings: list<string>}
     */
    public function probeAllNodes(bool $includeDisabled = false): array
    {
        $warnings = [];
        $out = [];
        foreach ($this->nodes as $node) {
            $enabled = !empty($node['is_enabled']);
            if (!$enabled && !$includeDisabled) {
                continue;
            }
            $row = BunyipRepository::sanitizeNode($node);
            $row['online'] = false;
            $row['latency_ms'] = null;
            $row['version'] = null;
            $row['uptime_seconds'] = null;
            $row['blocking_active'] = null;
            $row['dhcp_active'] = false;
            $row['dhcp_leases'] = 0;
            $row['blocklist_domains'] = 0;
            $row['total_queries'] = 0;
            $row['blocked_queries'] = 0;
            $row['error'] = null;

            if (!$enabled) {
                $out[] = $row;
                continue;
            }

            try {
                $health = $this->clientFor($node)->health();
                $row['online'] = strtolower((string)($health['status'] ?? 'ok')) === 'ok';
                $row['latency_ms'] = isset($health['latency_ms']) ? (int)$health['latency_ms'] : null;
                $row['version'] = isset($health['version']) ? (string)$health['version'] : null;
                $row['uptime_seconds'] = isset($health['uptime_seconds']) ? (int)$health['uptime_seconds'] : null;
                $row['blocking_active'] = array_key_exists('blocking_active', $health) ? (bool)$health['blocking_active'] : null;
                $row['dhcp_active'] = !empty($health['dhcp_active']);
                $row['dhcp_leases'] = (int)($health['dhcp_leases'] ?? 0);
                $row['blocklist_domains'] = (int)($health['blocklist_domains'] ?? $health['gravity_domains'] ?? 0);
                $row['total_queries'] = (int)($health['total_queries'] ?? 0);
                $row['blocked_queries'] = (int)($health['blocked_queries'] ?? 0);
            } catch (\Throwable $e) {
                $row['error'] = $e->getMessage();
                $warnings[] = sprintf('%s: %s', (string)$node['name'], $e->getMessage());
            }

            $out[] = $row;
        }

        return ['nodes' => $out, 'warnings' => $warnings];
    }

    /**
     * Fetch and merge `/api/stats/summary` and `/api/dns/blocking` across all enabled nodes.
     *
     * @param list<array<string, mixed>> $probedNodes Optional already-probed nodes to fold DHCP lease counts
     * @return array{summary: array<string, mixed>, blocking: array{enabled: bool, status: string, timer: ?int}, warnings: list<string>}
     */
    public function fetchSummaryAndBlocking(array $probedNodes = []): array
    {
        $enabled = $this->enabledNodes();
        $totalQueries = 0;
        $blockedQueries = 0;
        $cachedQueries = 0;
        $forwardedQueries = 0;
        $uniqueDomains = 0;
        $activeClients = 0;
        $domainsBeingBlocked = 0;
        $blocklistLastUpdate = 0;
        $nodesOnline = 0;

        $blockingStates = [];
        $blockingTimer = null;
        $warnings = [];

        foreach ($enabled as $node) {
            $client = $this->clientFor($node);
            $nodeSucceeded = false;

            try {
                $stats = $client->statsSummary();
                $nodeSucceeded = true;
                $q = is_array($stats['queries'] ?? null) ? $stats['queries'] : [];
                $c = is_array($stats['clients'] ?? null) ? $stats['clients'] : [];
                $bl = is_array($stats['blocklist'] ?? null)
                    ? $stats['blocklist']
                    : (is_array($stats['gravity'] ?? null) ? $stats['gravity'] : []);

                $totalQueries += (int)($q['total'] ?? 0);
                $blockedQueries += (int)($q['blocked'] ?? 0);
                $cachedQueries += (int)($q['cached'] ?? 0);
                $forwardedQueries += (int)($q['forwarded'] ?? 0);
                $uniqueDomains = max($uniqueDomains, (int)($q['unique_domains'] ?? 0));
                $activeClients = max($activeClients, (int)($c['active'] ?? $c['total'] ?? 0));
                $domainsBeingBlocked = max($domainsBeingBlocked, (int)($bl['domains_being_blocked'] ?? 0));
                $blocklistLastUpdate = max($blocklistLastUpdate, (int)($bl['last_update'] ?? 0));
            } catch (\Throwable $e) {
                $warnings[] = sprintf('%s (stats): %s', (string)$node['name'], $e->getMessage());
            }

            try {
                $blk = $client->getBlocking();
                $nodeSucceeded = true;
                $state = $blk['blocking'];
                if ($state === 'enabled' || $state === 'disabled') {
                    $blockingStates[] = $state;
                }
                if ($blk['timer'] !== null) {
                    $blockingTimer = $blockingTimer === null ? $blk['timer'] : min($blockingTimer, $blk['timer']);
                }
            } catch (\Throwable $e) {
                $warnings[] = sprintf('%s (blocking): %s', (string)$node['name'], $e->getMessage());
            }

            if ($nodeSucceeded) {
                $nodesOnline++;
            }
        }

        $dhcpLeasesCount = 0;
        foreach ($probedNodes as $pn) {
            if (!empty($pn['online']) && !empty($pn['dhcp_active'])) {
                $dhcpLeasesCount = max($dhcpLeasesCount, (int)($pn['dhcp_leases'] ?? 0));
            }
        }

        $percentBlocked = $totalQueries > 0
            ? round(($blockedQueries * 100.0) / $totalQueries, 1)
            : 0.0;

        $uniqueStates = array_values(array_unique($blockingStates));
        if (count($uniqueStates) === 1) {
            $blockingStatus = $uniqueStates[0];
            $blockingEnabled = $blockingStatus === 'enabled';
        } elseif (count($uniqueStates) > 1) {
            $blockingStatus = 'partial';
            $blockingEnabled = true;
        } else {
            $blockingStatus = 'unknown';
            $blockingEnabled = false;
        }

        return [
            'summary' => [
                'total_queries' => $totalQueries,
                'blocked_queries' => $blockedQueries,
                'percent_blocked' => $percentBlocked,
                'cached_queries' => $cachedQueries,
                'forwarded_queries' => $forwardedQueries,
                'unique_domains' => $uniqueDomains,
                'active_clients' => $activeClients,
                'domains_being_blocked' => $domainsBeingBlocked,
                'blocklist_last_update' => $blocklistLastUpdate,
                'dhcp_leases_count' => $dhcpLeasesCount,
                'nodes_online' => $nodesOnline,
                'nodes_total' => count($enabled),
            ],
            'blocking' => [
                'enabled' => $blockingEnabled,
                'status' => $blockingStatus,
                'timer' => $blockingTimer,
            ],
            'warnings' => $warnings,
        ];
    }

    /**
     * Fetch, normalize, merge, and sort recent queries across all enabled nodes.
     *
     * @param array{q?: string, status?: string, client?: string, limit?: int} $filters
     * @return array{queries: list<array<string, mixed>>, warnings: list<string>}
     */
    public function fetchQueries(array $filters = []): array
    {
        $limit = max(1, min(500, (int)($filters['limit'] ?? 50)));
        $params = ['length' => $limit];

        $qDomain = trim((string)($filters['q'] ?? ''));
        if ($qDomain !== '') {
            $params['domain'] = $qDomain;
        }

        $statusFilter = strtolower(trim((string)($filters['status'] ?? 'all')));
        if (in_array($statusFilter, ['blocklist', 'permitted'], true)) {
            $params['upstream'] = $statusFilter;
        }

        $clientFilter = trim((string)($filters['client'] ?? ''));
        if ($clientFilter !== '') {
            if (filter_var($clientFilter, FILTER_VALIDATE_IP) !== false || preg_match('/^[0-9a-fA-F:.]+$/', $clientFilter)) {
                $params['client_ip'] = $clientFilter;
            } else {
                $params['client_name'] = $clientFilter;
            }
        }

        $merged = [];
        $warnings = [];
        foreach ($this->enabledNodes() as $node) {
            try {
                $res = $this->clientFor($node)->getQueries($params);
                $rows = is_array($res['queries'] ?? null) ? $res['queries'] : [];
                foreach ($rows as $row) {
                    if (!is_array($row)) {
                        continue;
                    }
                    $status = strtoupper((string)($row['status'] ?? 'UNKNOWN'));
                    $isBlocked = in_array($status, [
                        'BLOCKLIST', 'GRAVITY', 'REGEX', 'DENYLIST', 'BLOCKLIST_CNAME', 'GRAVITY_CNAME',
                        'BLACKLIST', 'BLACKLIST_CNAME', 'EXTERNAL_BLOCKED_IP', 'EXTERNAL_BLOCKED_NULL',
                    ], true);

                    $client = is_array($row['client'] ?? null) ? $row['client'] : [];
                    $reply = is_array($row['reply'] ?? null) ? $row['reply'] : [];
                    $replySec = is_numeric($reply['time'] ?? null) ? (float)$reply['time'] : 0.0;

                    $merged[] = [
                        'id' => (int)($row['id'] ?? 0),
                        'time' => is_numeric($row['time'] ?? null) ? (float)$row['time'] : 0.0,
                        'type' => (string)($row['type'] ?? 'A'),
                        'status' => $status,
                        'is_blocked' => $isBlocked,
                        'domain' => (string)($row['domain'] ?? ''),
                        'cname' => isset($row['cname']) && is_string($row['cname']) ? $row['cname'] : null,
                        'client_ip' => (string)($client['ip'] ?? ''),
                        'client_name' => isset($client['name']) && is_string($client['name']) && $client['name'] !== ''
                            ? $client['name']
                            : null,
                        'reply_type' => (string)($reply['type'] ?? ''),
                        'reply_ms' => round($replySec * 1000.0, 2),
                        'upstream' => isset($row['upstream']) && is_string($row['upstream']) ? $row['upstream'] : null,
                        'node_name' => (string)$node['name'],
                    ];
                }
            } catch (\Throwable $e) {
                $warnings[] = sprintf('%s (queries): %s', (string)$node['name'], $e->getMessage());
            }
        }

        usort($merged, static fn (array $a, array $b): int => ($b['time'] <=> $a['time']) ?: ($b['id'] <=> $a['id']));
        return [
            'queries' => array_slice($merged, 0, $limit),
            'warnings' => $warnings,
        ];
    }

    /**
     * Fetch adlists and allow/deny domain rules from primary (failing over to secondary if needed).
     *
     * @return array{adlists: list<array<string, mixed>>, domainRules: list<array<string, mixed>>, warnings: list<string>}
     */
    public function fetchBlocklistsAndRules(): array
    {
        $warnings = [];
        $adlists = [];
        $domainRules = [];
        $gotLists = false;
        $gotRules = false;

        foreach ($this->enabledNodes() as $node) {
            $client = $this->clientFor($node);
            if (!$gotLists) {
                try {
                    foreach ($client->getLists() as $row) {
                        $adlists[] = [
                            'id' => (int)($row['id'] ?? 0),
                            'address' => (string)($row['address'] ?? ''),
                            'type' => strtolower((string)($row['type'] ?? 'block')) === 'allow' ? 'allow' : 'block',
                            'comment' => (string)($row['comment'] ?? ''),
                            'enabled' => !empty($row['enabled']),
                            'number' => (int)($row['number'] ?? 0),
                            'status' => (int)($row['status'] ?? 0),
                            'date_updated' => (int)($row['date_updated'] ?? 0),
                        ];
                    }
                    $gotLists = true;
                } catch (\Throwable $e) {
                    $warnings[] = sprintf('%s (adlists): %s', (string)$node['name'], $e->getMessage());
                }
            }

            if (!$gotRules) {
                try {
                    foreach ($client->getDomainRules() as $row) {
                        $domainRules[] = [
                            'id' => (int)($row['id'] ?? 0),
                            'domain' => (string)($row['domain'] ?? ''),
                            'type' => strtolower((string)($row['type'] ?? $row['rule_type'] ?? 'deny')) === 'allow' ? 'allow' : 'deny',
                            'kind' => strtolower((string)($row['kind'] ?? 'exact')) === 'regex' ? 'regex' : 'exact',
                            'comment' => (string)($row['comment'] ?? ''),
                            'enabled' => array_key_exists('enabled', $row) ? (bool)$row['enabled'] : true,
                            'date_added' => (int)($row['date_added'] ?? 0),
                        ];
                    }
                    $gotRules = true;
                } catch (\Throwable $e) {
                    $warnings[] = sprintf('%s (rules): %s', (string)$node['name'], $e->getMessage());
                }
            }

            if ($gotLists && $gotRules) {
                break;
            }
        }

        return [
            'adlists' => $adlists,
            'domainRules' => $domainRules,
            'warnings' => $warnings,
        ];
    }

    /**
     * Fetch local DNS hosts, CNAME records, and local domain from primary (with failover).
     *
     * @return array{dnsHosts: list<array<string, mixed>>, cnameRecords: list<array<string, mixed>>, dnsDomain: string, warnings: list<string>}
     */
    public function fetchDnsRecords(string $vpnDnsDomain = 'vpn.lan'): array
    {
        $warnings = [];
        $rawHosts = [];
        $rawCnames = [];
        $dnsDomain = 'lan';
        $gotHosts = false;
        $gotCnames = false;
        $gotDomain = false;

        foreach ($this->enabledNodes() as $node) {
            $client = $this->clientFor($node);
            if (!$gotHosts) {
                try {
                    $rawHosts = $client->getDnsHosts();
                    $gotHosts = true;
                } catch (\Throwable $e) {
                    $warnings[] = sprintf('%s (dns hosts): %s', (string)$node['name'], $e->getMessage());
                }
            }
            if (!$gotCnames) {
                try {
                    $rawCnames = $client->getCnameRecords();
                    $gotCnames = true;
                } catch (\Throwable $e) {
                    $warnings[] = sprintf('%s (cnames): %s', (string)$node['name'], $e->getMessage());
                }
            }
            if (!$gotDomain) {
                try {
                    $dnsDomain = $client->getDnsDomain();
                    $gotDomain = true;
                } catch (\Throwable $e) {
                    $warnings[] = sprintf('%s (dns domain): %s', (string)$node['name'], $e->getMessage());
                }
            }
            if ($gotHosts && $gotCnames && $gotDomain) {
                break;
            }
        }

        $vpnSuffix = '.' . strtolower(ltrim(trim($vpnDnsDomain), '.'));
        $dnsHosts = [];
        foreach ($rawHosts as $entry) {
            $parsed = self::parseDnsHostLine($entry);
            if ($parsed === null) {
                continue;
            }
            $parsed['is_vpn_managed'] = $vpnSuffix !== '.'
                && str_ends_with(strtolower($parsed['hostname']), $vpnSuffix);
            $dnsHosts[] = $parsed;
        }

        $cnameRecords = [];
        foreach ($rawCnames as $entry) {
            $parsed = self::parseCnameLine($entry);
            if ($parsed !== null) {
                $cnameRecords[] = $parsed;
            }
        }

        return [
            'dnsHosts' => $dnsHosts,
            'cnameRecords' => $cnameRecords,
            'dnsDomain' => $dnsDomain,
            'warnings' => $warnings,
        ];
    }

    /**
     * Fetch active DHCP leases, static DHCP hosts, and discovered network devices across nodes.
     *
     * @return array{dhcpLeases: list<array<string, mixed>>, dhcpHosts: list<array<string, mixed>>, networkDevices: list<array<string, mixed>>, warnings: list<string>}
     */
    public function fetchDhcpAndDevices(): array
    {
        $warnings = [];
        $leasesByKey = [];
        $devicesByKey = [];
        $rawDhcpHosts = [];
        $gotDhcpHosts = false;

        foreach ($this->enabledNodes() as $node) {
            $client = $this->clientFor($node);
            $nodeName = (string)$node['name'];

            try {
                foreach ($client->getDhcpLeases() as $lease) {
                    $ip = trim((string)($lease['ip'] ?? ''));
                    $mac = strtolower(trim((string)($lease['hwaddr'] ?? '')));
                    if ($ip === '' && $mac === '') {
                        continue;
                    }
                    $key = $ip . '|' . $mac;
                    $expires = (int)($lease['expires'] ?? 0);
                    if (!isset($leasesByKey[$key]) || $expires > $leasesByKey[$key]['expires']) {
                        $leasesByKey[$key] = [
                            'ip' => $ip,
                            'hwaddr' => $mac,
                            'name' => trim((string)($lease['name'] ?? '')),
                            'expires' => $expires,
                            'clientid' => trim((string)($lease['clientid'] ?? '')),
                            'node_name' => $nodeName,
                        ];
                    }
                }
            } catch (\Throwable $e) {
                $warnings[] = sprintf('%s (dhcp leases): %s', $nodeName, $e->getMessage());
            }

            if (!$gotDhcpHosts) {
                try {
                    $rawDhcpHosts = $client->getDhcpHosts();
                    $gotDhcpHosts = true;
                } catch (\Throwable $e) {
                    $warnings[] = sprintf('%s (dhcp hosts): %s', $nodeName, $e->getMessage());
                }
            }

            try {
                foreach ($client->getNetworkDevices(200) as $dev) {
                    $mac = strtolower(trim((string)($dev['hwaddr'] ?? '')));
                    $ips = is_array($dev['ips'] ?? null) ? $dev['ips'] : [];
                    $firstIp = is_array($ips[0] ?? null) ? $ips[0] : [];
                    $ip = trim((string)($firstIp['ip'] ?? ''));
                    $name = isset($firstIp['name']) && is_string($firstIp['name']) && $firstIp['name'] !== ''
                        ? $firstIp['name']
                        : null;
                    $key = $mac !== '' ? $mac : $ip;
                    if ($key === '') {
                        continue;
                    }
                    $numQueries = (int)($dev['numQueries'] ?? 0);
                    $lastQuery = (int)($dev['lastQuery'] ?? 0);
                    $firstSeen = (int)($dev['firstSeen'] ?? 0);
                    if (!isset($devicesByKey[$key])) {
                        $devicesByKey[$key] = [
                            'hwaddr' => $mac,
                            'ip' => $ip,
                            'name' => $name,
                            'interface' => (string)($dev['interface'] ?? ''),
                            'num_queries' => $numQueries,
                            'last_query' => $lastQuery,
                            'first_seen' => $firstSeen,
                            'node_name' => $nodeName,
                        ];
                    } else {
                        $devicesByKey[$key]['num_queries'] += $numQueries;
                        $devicesByKey[$key]['last_query'] = max($devicesByKey[$key]['last_query'], $lastQuery);
                        if ($devicesByKey[$key]['name'] === null && $name !== null) {
                            $devicesByKey[$key]['name'] = $name;
                        }
                    }
                }
            } catch (\Throwable $e) {
                $warnings[] = sprintf('%s (network devices): %s', $nodeName, $e->getMessage());
            }
        }

        $dhcpLeases = array_values($leasesByKey);
        usort($dhcpLeases, static fn (array $a, array $b): int => ip2long($a['ip']) <=> ip2long($b['ip']));

        $dhcpHosts = [];
        foreach ($rawDhcpHosts as $entry) {
            $parsed = self::parseDhcpHostLine($entry);
            if ($parsed !== null) {
                $dhcpHosts[] = $parsed;
            }
        }

        $networkDevices = array_values($devicesByKey);
        usort($networkDevices, static fn (array $a, array $b): int => ($b['last_query'] <=> $a['last_query']) ?: ($b['num_queries'] <=> $a['num_queries']));

        return [
            'dhcpLeases' => $dhcpLeases,
            'dhcpHosts' => $dhcpHosts,
            'networkDevices' => $networkDevices,
            'warnings' => $warnings,
        ];
    }

    // -------------------------------------------------------------------------
    // Multi-Node Fan-Out Mutations (Partial-Failure Safe)
    // -------------------------------------------------------------------------

    /**
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function setBlocking(bool $enabled, ?int $timerSeconds = null): array
    {
        return $this->fanOut(
            static fn (BunyipApiClient $c): array => $c->setBlocking($enabled, $timerSeconds)
        );
    }

    /**
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function triggerBlocklistUpdate(): array
    {
        return $this->fanOut(
            static fn (BunyipApiClient $c): array => $c->triggerBlocklistUpdate()
        );
    }

    /**
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function addBlocklist(string $address, string $type = 'block', string $comment = '', bool $enabled = true): array
    {
        return $this->fanOut(
            static fn (BunyipApiClient $c): array => $c->addList($address, $type, $comment, $enabled)
        );
    }

    /**
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function toggleBlocklist(string $address, string $type, bool $enabled, ?string $comment = null): array
    {
        $patch = ['enabled' => $enabled];
        if ($comment !== null) {
            $patch['comment'] = $comment;
        }
        return $this->fanOut(
            static fn (BunyipApiClient $c): array => $c->updateList($address, $type, $patch)
        );
    }

    /**
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function deleteBlocklist(string $address, string $type = 'block'): array
    {
        return $this->fanOut(static function (BunyipApiClient $c) use ($address, $type): array {
            $c->deleteList($address, $type);
            return ['deleted' => $address];
        });
    }

    /**
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function addDomainRule(string $ruleType, string $kind, string $domain, string $comment = ''): array
    {
        return $this->fanOut(
            static fn (BunyipApiClient $c): array => $c->addDomainRule($ruleType, $kind, $domain, $comment, true)
        );
    }

    /**
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function deleteDomainRule(string $ruleType, string $kind, string $domain): array
    {
        return $this->fanOut(static function (BunyipApiClient $c) use ($ruleType, $kind, $domain): array {
            $c->deleteDomainRule($ruleType, $kind, $domain);
            return ['deleted' => $domain];
        });
    }

    /**
     * Add or replace a local A/AAAA DNS host record (`"IP hostname"`) across all enabled nodes.
     *
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function addDnsHost(string $ip, string $hostname): array
    {
        $cleanIp = trim($ip);
        $cleanHost = strtolower(rtrim(trim($hostname), '.'));
        $line = $cleanIp . ' ' . $cleanHost;

        return $this->fanOut(static function (BunyipApiClient $c) use ($cleanIp, $cleanHost, $line): array {
            $hosts = $c->getDnsHosts();
            $filtered = [];
            foreach ($hosts as $existing) {
                $p = self::parseDnsHostLine($existing);
                if ($p !== null && strtolower($p['hostname']) === $cleanHost && $p['ip'] === $cleanIp) {
                    continue;
                }
                $filtered[] = $existing;
            }
            $filtered[] = $line;
            return ['hosts' => $c->setDnsHosts($filtered)];
        });
    }

    /**
     * Remove a local A/AAAA DNS host record across all enabled nodes.
     *
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function deleteDnsHost(string $entry, ?string $ip = null, ?string $hostname = null): array
    {
        $cleanEntry = trim($entry);
        $cleanIp = $ip !== null ? trim($ip) : '';
        $cleanHost = $hostname !== null ? strtolower(rtrim(trim($hostname), '.')) : '';

        return $this->fanOut(static function (BunyipApiClient $c) use ($cleanEntry, $cleanIp, $cleanHost): array {
            $hosts = $c->getDnsHosts();
            $kept = [];
            foreach ($hosts as $existing) {
                if ($cleanEntry !== '' && trim($existing) === $cleanEntry) {
                    continue;
                }
                $p = self::parseDnsHostLine($existing);
                if ($p !== null && $cleanHost !== '' && strtolower($p['hostname']) === $cleanHost) {
                    if ($cleanIp === '' || $p['ip'] === $cleanIp) {
                        continue;
                    }
                }
                $kept[] = $existing;
            }
            return ['hosts' => $c->setDnsHosts($kept)];
        });
    }

    /**
     * Add or replace a CNAME record (`"alias,target[,ttl]"`) across all enabled nodes.
     *
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function addCnameRecord(string $alias, string $target, ?int $ttl = null): array
    {
        $cleanAlias = strtolower(rtrim(trim($alias), '.'));
        $cleanTarget = strtolower(rtrim(trim($target), '.'));
        $line = $cleanAlias . ',' . $cleanTarget . ($ttl !== null && $ttl > 0 ? (',' . $ttl) : '');

        return $this->fanOut(static function (BunyipApiClient $c) use ($cleanAlias, $line): array {
            $cnames = $c->getCnameRecords();
            $filtered = [];
            foreach ($cnames as $existing) {
                $p = self::parseCnameLine($existing);
                if ($p !== null && strtolower($p['alias']) === $cleanAlias) {
                    continue;
                }
                $filtered[] = $existing;
            }
            $filtered[] = $line;
            return ['cnameRecords' => $c->setCnameRecords($filtered)];
        });
    }

    /**
     * Delete a CNAME record across all enabled nodes.
     *
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function deleteCnameRecord(string $entry, ?string $alias = null, ?string $target = null): array
    {
        $cleanEntry = trim($entry);
        $cleanAlias = $alias !== null ? strtolower(rtrim(trim($alias), '.')) : '';
        $cleanTarget = $target !== null ? strtolower(rtrim(trim($target), '.')) : '';

        return $this->fanOut(static function (BunyipApiClient $c) use ($cleanEntry, $cleanAlias, $cleanTarget): array {
            $cnames = $c->getCnameRecords();
            $kept = [];
            foreach ($cnames as $existing) {
                if ($cleanEntry !== '' && trim($existing) === $cleanEntry) {
                    continue;
                }
                $p = self::parseCnameLine($existing);
                if ($p !== null && $cleanAlias !== '' && strtolower($p['alias']) === $cleanAlias) {
                    if ($cleanTarget === '' || strtolower($p['target']) === $cleanTarget) {
                        continue;
                    }
                }
                $kept[] = $existing;
            }
            return ['cnameRecords' => $c->setCnameRecords($kept)];
        });
    }

    /**
     * Add or replace a static DHCP host reservation (`"MAC,IP[,hostname]"`) across all enabled nodes.
     *
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function addDhcpHost(string $mac, string $ip, string $hostname = '', string $router = ''): array
    {
        $cleanMac = strtolower(trim($mac));
        $cleanIp = trim($ip);
        $cleanHost = trim($hostname);
        $cleanRouter = trim($router);
        // Preserve standard 2/3-field format when no custom gateway is set; emit 4th column only when overridden.
        if ($cleanRouter !== '') {
            $line = $cleanMac . ',' . $cleanIp . ',' . $cleanHost . ',' . $cleanRouter;
        } else {
            $line = $cleanMac . ',' . $cleanIp . ($cleanHost !== '' ? (',' . $cleanHost) : '');
        }

        return $this->fanOut(static function (BunyipApiClient $c) use ($cleanMac, $cleanIp, $line): array {
            $hosts = $c->getDhcpHosts();
            $filtered = [];
            foreach ($hosts as $existing) {
                $p = self::parseDhcpHostLine($existing);
                if ($p !== null && (strtolower($p['mac']) === $cleanMac || $p['ip'] === $cleanIp)) {
                    continue;
                }
                $filtered[] = $existing;
            }
            $filtered[] = $line;
            return ['hosts' => $c->setDhcpHosts($filtered)];
        });
    }

    /**
     * Delete a static DHCP host reservation across all enabled nodes.
     *
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function deleteDhcpHost(string $entry, ?string $mac = null, ?string $ip = null): array
    {
        $cleanEntry = trim($entry);
        $cleanMac = $mac !== null ? strtolower(trim($mac)) : '';
        $cleanIp = $ip !== null ? trim($ip) : '';

        return $this->fanOut(static function (BunyipApiClient $c) use ($cleanEntry, $cleanMac, $cleanIp): array {
            $hosts = $c->getDhcpHosts();
            $kept = [];
            foreach ($hosts as $existing) {
                if ($cleanEntry !== '' && trim($existing) === $cleanEntry) {
                    continue;
                }
                $p = self::parseDhcpHostLine($existing);
                if ($p !== null && $cleanMac !== '' && strtolower($p['mac']) === $cleanMac) {
                    if ($cleanIp === '' || $p['ip'] === $cleanIp) {
                        continue;
                    }
                }
                $kept[] = $existing;
            }
            return ['hosts' => $c->setDhcpHosts($kept)];
        });
    }

    /**
     * Replace only VPN-managed local DNS hosts (`*.<domainSuffix>`) on every enabled node while
     * preserving all manually configured LAN host entries untouched.
     *
     * @param array<string, string> $desiredHosts Map of `fqdn => ip`
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    public function syncManagedDnsHosts(string $domainSuffix, array $desiredHosts): array
    {
        $suffix = '.' . strtolower(ltrim(trim($domainSuffix), '.'));
        $desiredLines = [];
        ksort($desiredHosts);
        foreach ($desiredHosts as $fqdn => $ip) {
            $desiredLines[] = trim($ip) . ' ' . strtolower(trim($fqdn));
        }

        return $this->fanOut(static function (BunyipApiClient $c) use ($suffix, $desiredLines): array {
            $existing = $c->getDnsHosts();
            $preserved = [];
            foreach ($existing as $line) {
                $p = self::parseDnsHostLine($line);
                if ($p !== null && $suffix !== '.' && str_ends_with(strtolower($p['hostname']), $suffix)) {
                    continue;
                }
                $preserved[] = $line;
            }
            $merged = array_values(array_merge($preserved, $desiredLines));
            $saved = $c->setDnsHosts($merged);
            return ['synced_count' => count($desiredLines), 'total_hosts' => count($saved)];
        });
    }

    // -------------------------------------------------------------------------
    // Line Parsers & Fan-Out Helper
    // -------------------------------------------------------------------------

    /**
     * Parse `"10.0.0.20 workstation.lan [alias...]"` into structured components.
     *
     * @return array{entry: string, ip: string, hostname: string, aliases: list<string>}|null
     */
    public static function parseDnsHostLine(string $line): ?array
    {
        $trimmed = trim($line);
        if ($trimmed === '' || str_starts_with($trimmed, '#')) {
            return null;
        }
        $parts = preg_split('/\s+/', $trimmed);
        if (!is_array($parts) || count($parts) < 2) {
            return null;
        }
        return [
            'entry' => $trimmed,
            'ip' => $parts[0],
            'hostname' => $parts[1],
            'aliases' => count($parts) > 2 ? array_slice($parts, 2) : [],
        ];
    }

    /**
     * Parse `"alias.lan,target.lan[,300]"` into structured components.
     *
     * @return array{entry: string, alias: string, target: string, ttl: ?int}|null
     */
    public static function parseCnameLine(string $line): ?array
    {
        $trimmed = trim($line);
        if ($trimmed === '' || str_starts_with($trimmed, '#')) {
            return null;
        }
        $parts = array_map('trim', explode(',', $trimmed));
        if (count($parts) < 2 || $parts[0] === '' || $parts[1] === '') {
            return null;
        }
        $ttl = isset($parts[2]) && is_numeric($parts[2]) ? (int)$parts[2] : null;
        return [
            'entry' => $trimmed,
            'alias' => $parts[0],
            'target' => $parts[1],
            'ttl' => $ttl,
        ];
    }

    /**
     * Parse `"02:00:5e:00:53:01,10.0.0.20[,workstation]"` into structured components.
     *
     * @return array{entry: string, mac: string, ip: string, hostname: string}|null
     */
    public static function parseDhcpHostLine(string $line): ?array
    {
        $trimmed = trim($line);
        if ($trimmed === '' || str_starts_with($trimmed, '#')) {
            return null;
        }
        $parts = array_map('trim', explode(',', $trimmed));
        if (count($parts) < 2 || $parts[0] === '' || $parts[1] === '') {
            return null;
        }
        return [
            'entry' => $trimmed,
            'mac' => strtolower($parts[0]),
            'ip' => $parts[1],
            'hostname' => $parts[2] ?? '',
            'router' => $parts[3] ?? '',
        ];
    }

    /**
     * Execute `$operation` against every enabled node, collecting per-node outcomes and warnings.
     *
     * @param Closure(BunyipApiClient): array<string, mixed> $operation
     * @return array{ok: bool, all_ok: bool, succeeded: int, failed: int, results: list<array<string, mixed>>, warnings: list<string>}
     */
    private function fanOut(Closure $operation): array
    {
        $enabled = $this->enabledNodes();
        $results = [];
        $warnings = [];
        $succeeded = 0;
        $failed = 0;

        foreach ($enabled as $node) {
            $nodeId = (int)($node['id'] ?? 0);
            $nodeName = (string)($node['name'] ?? ('node-' . $nodeId));
            try {
                $data = $operation($this->clientFor($node));
                $succeeded++;
                $results[] = [
                    'node_id' => $nodeId,
                    'node_name' => $nodeName,
                    'ok' => true,
                    'data' => $data,
                    'error' => null,
                ];
            } catch (\Throwable $e) {
                $failed++;
                $err = $e->getMessage();
                $warnings[] = sprintf('%s: %s', $nodeName, $err);
                $results[] = [
                    'node_id' => $nodeId,
                    'node_name' => $nodeName,
                    'ok' => false,
                    'data' => null,
                    'error' => $err,
                ];
            }
        }

        return [
            'ok' => $succeeded > 0,
            'all_ok' => $succeeded > 0 && $failed === 0,
            'succeeded' => $succeeded,
            'failed' => $failed,
            'results' => $results,
            'warnings' => $warnings,
        ];
    }

    /**
     * @param array<string, mixed> $node
     */
    private function clientFor(array $node): BunyipApiClient
    {
        $id = (int)($node['id'] ?? 0);
        $cacheKey = $id > 0 ? $id : crc32((string)($node['base_url'] ?? ''));
        if (!isset($this->clients[$cacheKey])) {
            $this->clients[$cacheKey] = ($this->clientFactory)($node);
        }
        return $this->clients[$cacheKey];
    }
}
