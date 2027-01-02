<?php

declare(strict_types=1);

namespace WalkaboutExt\BunyipDns;

use App\Core\Alert;
use App\Core\Auth;
use App\Core\Controller;
use App\Core\CSRF;
use App\Core\ExtensionLoader;
use App\Core\Json;
use App\Core\Request;
use App\Core\Router;
use App\Core\View;
use Closure;
use InvalidArgumentException;
use RuntimeException;

/**
 * HTTP controller for the Walkabout Bunyip DNS extension (`/network`, `/network/settings`,
 * and multi-node DNS/blocklist/DHCP management actions).
 *
 * Security boundaries:
 * - Enforces authentication and granular privilege checks:
 *   `access_network` (read-only dashboard & query log) vs `network_super_admin` / `is_admin`
 *   (settings and all mutations).
 * - Verifies CSRF tokens (`csrf_token` field or `X-CSRF-Token` header) on every POST endpoint.
 * - Never exposes raw or encrypted node API tokens to HTML views or JSON responses.
 */
final class BunyipController extends Controller
{
    private BunyipService $service;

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
        ?BunyipService $service = null,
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
        $this->service = $service ?? new BunyipService();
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

    // -------------------------------------------------------------------------
    // GET Views & JSON Endpoints
    // -------------------------------------------------------------------------

    /**
     * GET /network?tab=overview|blocklists|dns|dhcp
     *
     * @param array<string, string> $params
     */
    public function index(array $params = []): void
    {
        $user = $this->requireAuthenticatedUser();
        if ($user === null) {
            return;
        }

        $isAdmin = !empty($user['is_admin']);
        $canAdmin = $isAdmin || $this->hasPriv('network_super_admin');
        $canView = $canAdmin || $this->hasPriv('access_network');

        if (!$canView) {
            $this->denyAccess('You do not have permission to view Bunyip DNS.');
            return;
        }

        $query = $this->requestQuery();
        $rawTab = strtolower(trim((string)($query['tab'] ?? 'overview')));
        $tab = in_array($rawTab, ['overview', 'blocklists', 'dns', 'dhcp'], true) ? $rawTab : 'overview';

        $rawStatus = strtolower(trim((string)($query['status'] ?? 'all')));
        $statusFilter = in_array($rawStatus, ['all', 'blocklist', 'permitted'], true) ? $rawStatus : 'all';
        $filters = [
            'q' => trim((string)($query['q'] ?? '')),
            'status' => $statusFilter,
            'client' => trim((string)($query['client'] ?? '')),
            'limit' => max(10, min(500, (int)($query['limit'] ?? 50))),
        ];

        $this->closeSessionLock();

        $error = null;
        $dash = [
            'activeTab' => $tab,
            'totalNodesCount' => 0,
            'hasNodes' => false,
            'nodes' => [],
            'settings' => BunyipRepository::DEFAULT_SETTINGS,
            'summary' => [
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
                'nodes_total' => 0,
            ],
            'blocking' => ['enabled' => false, 'status' => 'unknown', 'timer' => null],
            'queries' => [],
            'querySeries' => [],
            'topBlocked' => [],
            'topClients' => [],
            'adlists' => [],
            'domainRules' => [],
            'dnsHosts' => [],
            'cnameRecords' => [],
            'dnsDomain' => 'lan',
            'vpnDnsSyncEnabled' => false,
            'vpnDnsDomain' => 'vpn.lan',
            'dhcpLeases' => [],
            'dhcpHosts' => [],
            'networkDevices' => [],
            'warnings' => [],
        ];

        try {
            $dash = $this->service->loadDashboardTab($tab, $filters);
        } catch (\Throwable $e) {
            $error = $e->getMessage();
        }

        $prereqs = $this->loadPrereqs($dash['nodes']);
        $mode = (string)($prereqs['mode'] ?? 'unconfigured');

        if ($this->wantsJson()) {
            $this->emitJsonOk([
                'tab' => $dash['activeTab'],
                'mode' => $mode,
                'has_nodes' => $dash['hasNodes'],
                'nodes' => $dash['nodes'],
                'summary' => $dash['summary'],
                'blocking' => $dash['blocking'],
                'filters' => $filters,
                'queries' => $dash['queries'],
                'query_series' => $dash['querySeries'] ?? [],
                'top_blocked' => $dash['topBlocked'] ?? [],
                'top_clients' => $dash['topClients'] ?? [],
                'adlists' => $dash['adlists'],
                'domain_rules' => $dash['domainRules'],
                'dns_hosts' => $dash['dnsHosts'],
                'cname_records' => $dash['cnameRecords'],
                'dns_domain' => $dash['dnsDomain'],
                'dhcp_leases' => $dash['dhcpLeases'],
                'dhcp_hosts' => $dash['dhcpHosts'],
                'network_devices' => $dash['networkDevices'],
                'warnings' => $dash['warnings'],
                'error' => $error,
            ]);
            return;
        }

        $this->renderPage('@ext:bunyip-dns/index', [
            'title' => 'Bunyip DNS',
            'fullBleed' => true,
            'activeNavSlug' => 'bunyip-dns',
            'user' => $user,
            'isAdmin' => $isAdmin,
            'canAdmin' => $canAdmin,
            'canView' => $canView,
            'activeTab' => $dash['activeTab'],
            'csrfToken' => CSRF::token(),
            'prereqs' => $prereqs,
            'mode' => $mode,
            'hasNodes' => $dash['hasNodes'],
            'totalNodesCount' => $dash['totalNodesCount'],
            'nodes' => $dash['nodes'],
            'settings' => $dash['settings'],
            'summary' => $dash['summary'],
            'blocking' => $dash['blocking'],
            'filters' => $filters,
            'queries' => $dash['queries'],
            'querySeries' => $dash['querySeries'] ?? [],
            'topBlocked' => $dash['topBlocked'] ?? [],
            'topClients' => $dash['topClients'] ?? [],
            'adlists' => $dash['adlists'],
            'domainRules' => $dash['domainRules'],
            'dnsHosts' => $dash['dnsHosts'],
            'cnameRecords' => $dash['cnameRecords'],
            'dnsDomain' => $dash['dnsDomain'],
            'vpnDnsSyncEnabled' => $dash['vpnDnsSyncEnabled'],
            'vpnDnsDomain' => $dash['vpnDnsDomain'],
            'dhcpLeases' => $dash['dhcpLeases'],
            'dhcpHosts' => $dash['dhcpHosts'],
            'networkDevices' => $dash['networkDevices'],
            'warnings' => $dash['warnings'],
            'error' => $error,
        ]);
    }

    /**
     * GET /network/settings
     *
     * @param array<string, string> $params
     */
    public function settings(array $params = []): void
    {
        $user = $this->requireAuthenticatedUser();
        if ($user === null) {
            return;
        }

        $isAdmin = !empty($user['is_admin']);
        $canAdmin = $isAdmin || $this->hasPriv('network_super_admin');
        if (!$canAdmin) {
            $this->denyAccess('Bunyip DNS administrator privileges are required to manage settings.');
            return;
        }

        $this->closeSessionLock();

        $error = null;
        $nodes = [];
        $warnings = [];
        $settings = BunyipRepository::DEFAULT_SETTINGS;
        $vpnModuleActive = false;

        try {
            $probed = $this->service->probeNodes(true);
            $nodes = $probed['nodes'];
            $warnings = $probed['warnings'];
            $settings = $this->service->getSettings();
            $vpnModuleActive = $this->service->repository()->isVpnModuleAvailable();
        } catch (\Throwable $e) {
            $error = $e->getMessage();
        }

        $prereqs = $this->loadPrereqs($nodes);
        $mode = (string)($prereqs['mode'] ?? 'unconfigured');

        if ($this->wantsJson()) {
            $this->emitJsonOk([
                'mode' => $mode,
                'nodes' => $nodes,
                'settings' => $settings,
                'vpn_module_active' => $vpnModuleActive,
                'warnings' => $warnings,
                'error' => $error,
            ]);
            return;
        }

        $this->renderPage('@ext:bunyip-dns/settings', [
            'title' => 'Bunyip DNS Settings',
            'fullBleed' => true,
            'activeNavSlug' => 'bunyip-dns',
            'user' => $user,
            'isAdmin' => $isAdmin,
            'canAdmin' => $canAdmin,
            'csrfToken' => CSRF::token(),
            'prereqs' => $prereqs,
            'mode' => $mode,
            'nodes' => $nodes,
            'settings' => $settings,
            'vpnModuleActive' => $vpnModuleActive,
            'warnings' => $warnings,
            'error' => $error,
        ]);
    }

    // -------------------------------------------------------------------------
    // POST Mutations (Admin / network_super_admin + CSRF)
    // -------------------------------------------------------------------------

    /**
     * POST /network/blocking
     *
     * @param array<string, string> $params
     */
    public function toggleBlocking(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $enabled = self::parseBool($body['enabled'] ?? $body['blocking'] ?? null, true);
        $rawTimer = $body['timer'] ?? null;
        $timer = ($rawTimer !== null && $rawTimer !== '' && is_numeric($rawTimer)) ? (int)$rawTimer : null;
        if ($timer !== null && $timer <= 0) {
            $timer = null;
        }

        $this->runFanOutAction(
            fn (): array => $this->service->setBlocking($enabled, $timer),
            $enabled ? 'DNS blocking enabled' : ($timer !== null ? "DNS blocking paused for {$timer}s" : 'DNS blocking disabled'),
            $this->resolveReturnTo($body, '/network?tab=overview')
        );
    }

    /**
     * POST /network/blocklists/update
     *
     * @param array<string, string> $params
     */
    public function updateBlocklists(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $this->runFanOutAction(
            fn (): array => $this->service->triggerBlocklistUpdate(),
            'Blocklist update completed',
            $this->resolveReturnTo($body, '/network?tab=blocklists')
        );
    }

    /**
     * POST /network/blocklists
     *
     * @param array<string, string> $params
     */
    public function addBlocklist(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $address = trim((string)($body['address'] ?? ''));
        $listType = trim((string)($body['list_type'] ?? $body['type'] ?? 'block'));
        $comment = trim((string)($body['comment'] ?? ''));
        $enabled = self::parseBool($body['enabled'] ?? '1', true);

        $this->runFanOutAction(
            fn (): array => $this->service->addBlocklist($address, $listType, $comment, $enabled),
            'Blocklist added',
            $this->resolveReturnTo($body, '/network?tab=blocklists')
        );
    }

    /**
     * POST /network/blocklists/toggle
     *
     * @param array<string, string> $params
     */
    public function toggleBlocklist(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $address = trim((string)($body['address'] ?? ''));
        $listType = trim((string)($body['list_type'] ?? $body['type'] ?? 'block'));
        $enabled = self::parseBool($body['enabled'] ?? null, true);
        $comment = array_key_exists('comment', $body) ? trim((string)$body['comment']) : null;

        $this->runFanOutAction(
            fn (): array => $this->service->toggleBlocklist($address, $listType, $enabled, $comment),
            $enabled ? 'Blocklist enabled' : 'Blocklist disabled',
            $this->resolveReturnTo($body, '/network?tab=blocklists')
        );
    }

    /**
     * POST /network/blocklists/delete
     *
     * @param array<string, string> $params
     */
    public function deleteBlocklist(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $address = trim((string)($body['address'] ?? ''));
        $listType = trim((string)($body['list_type'] ?? $body['type'] ?? 'block'));

        $this->runFanOutAction(
            fn (): array => $this->service->deleteBlocklist($address, $listType),
            'Blocklist removed',
            $this->resolveReturnTo($body, '/network?tab=blocklists')
        );
    }

    /**
     * POST /network/rules
     *
     * @param array<string, string> $params
     */
    public function addDomainRule(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $domain = trim((string)($body['domain'] ?? ''));
        $ruleType = trim((string)($body['rule_type'] ?? $body['type'] ?? 'deny'));
        $kind = trim((string)($body['kind'] ?? 'exact'));
        $comment = trim((string)($body['comment'] ?? ''));

        $this->runFanOutAction(
            fn (): array => $this->service->addDomainRule($ruleType, $kind, $domain, $comment),
            sprintf('Domain rule added (%s %s)', strtolower($ruleType), $domain),
            $this->resolveReturnTo($body, '/network?tab=blocklists')
        );
    }

    /**
     * POST /network/rules/delete
     *
     * @param array<string, string> $params
     */
    public function deleteDomainRule(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $domain = trim((string)($body['domain'] ?? ''));
        $ruleType = trim((string)($body['rule_type'] ?? $body['type'] ?? 'deny'));
        $kind = trim((string)($body['kind'] ?? 'exact'));

        $this->runFanOutAction(
            fn (): array => $this->service->deleteDomainRule($ruleType, $kind, $domain),
            'Domain rule removed',
            $this->resolveReturnTo($body, '/network?tab=blocklists')
        );
    }

    /**
     * POST /network/dns/hosts
     *
     * @param array<string, string> $params
     */
    public function addDnsHost(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $ip = trim((string)($body['ip'] ?? ''));
        $hostname = trim((string)($body['hostname'] ?? ''));

        $this->runFanOutAction(
            fn (): array => $this->service->addDnsHost($ip, $hostname),
            'Local DNS host saved',
            $this->resolveReturnTo($body, '/network?tab=dns')
        );
    }

    /**
     * POST /network/dns/hosts/delete
     *
     * @param array<string, string> $params
     */
    public function deleteDnsHost(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $entry = trim((string)($body['entry'] ?? ''));
        $ip = trim((string)($body['ip'] ?? ''));
        $hostname = trim((string)($body['hostname'] ?? ''));

        $this->runFanOutAction(
            fn (): array => $this->service->deleteDnsHost($entry, $ip, $hostname),
            'Local DNS host removed',
            $this->resolveReturnTo($body, '/network?tab=dns')
        );
    }

    /**
     * POST /network/dns/cnames
     *
     * @param array<string, string> $params
     */
    public function addCname(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $alias = trim((string)($body['alias'] ?? ''));
        $target = trim((string)($body['target'] ?? ''));
        $rawTtl = $body['ttl'] ?? null;
        $ttl = ($rawTtl !== null && $rawTtl !== '' && is_numeric($rawTtl)) ? (int)$rawTtl : null;

        $this->runFanOutAction(
            fn (): array => $this->service->addCnameRecord($alias, $target, $ttl),
            'CNAME record saved',
            $this->resolveReturnTo($body, '/network?tab=dns')
        );
    }

    /**
     * POST /network/dns/cnames/delete
     *
     * @param array<string, string> $params
     */
    public function deleteCname(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $entry = trim((string)($body['entry'] ?? ''));
        $alias = trim((string)($body['alias'] ?? ''));
        $target = trim((string)($body['target'] ?? ''));

        $this->runFanOutAction(
            fn (): array => $this->service->deleteCnameRecord($entry, $alias, $target),
            'CNAME record removed',
            $this->resolveReturnTo($body, '/network?tab=dns')
        );
    }

    /**
     * POST /network/dhcp/hosts
     *
     * @param array<string, string> $params
     */
    public function addDhcpHost(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $mac = trim((string)($body['mac'] ?? ''));
        $ip = trim((string)($body['ip'] ?? ''));
        $hostname = trim((string)($body['hostname'] ?? ''));
        $router = trim((string)($body['router'] ?? ''));

        $this->runFanOutAction(
            fn (): array => $this->service->addDhcpHost($mac, $ip, $hostname, $router),
            'Static DHCP reservation saved',
            $this->resolveReturnTo($body, '/network?tab=dhcp')
        );
    }

    /**
     * POST /network/dhcp/hosts/delete
     *
     * @param array<string, string> $params
     */
    public function deleteDhcpHost(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $entry = trim((string)($body['entry'] ?? ''));
        $mac = trim((string)($body['mac'] ?? ''));
        $ip = trim((string)($body['ip'] ?? ''));

        $this->runFanOutAction(
            fn (): array => $this->service->deleteDhcpHost($entry, $mac, $ip),
            'Static DHCP reservation removed',
            $this->resolveReturnTo($body, '/network?tab=dhcp')
        );
    }

    // -------------------------------------------------------------------------
    // Settings & Node CRUD Actions
    // -------------------------------------------------------------------------

    /**
     * POST /network/settings/nodes
     *
     * @param array<string, string> $params
     */
    public function saveNode(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $returnTo = $this->resolveReturnTo($body, '/network/settings');

        try {
            $input = [
                'id' => isset($body['id']) && is_numeric($body['id']) ? (int)$body['id'] : 0,
                'name' => trim((string)($body['name'] ?? '')),
                'role' => trim((string)($body['role'] ?? 'standalone')),
                'base_url' => trim((string)($body['base_url'] ?? '')),
                'api_token' => (string)($body['api_token'] ?? ''),
                'clear_token' => self::parseBool($body['clear_token'] ?? '0', false),
                'verify_tls' => self::parseBool($body['verify_tls'] ?? '0', false),
                'is_enabled' => self::parseBool($body['is_enabled'] ?? '0', false),
            ];
            if (isset($body['sort_order']) && $body['sort_order'] !== '' && is_numeric($body['sort_order'])) {
                $input['sort_order'] = (int)$body['sort_order'];
            }

            $node = $this->service->saveNode($input);
            $msg = sprintf('Saved Bunyip DNS node "%s".', (string)$node['name']);
            if ($this->wantsJson()) {
                $this->emitJsonOk(['message' => $msg, 'node' => $node]);
                return;
            }
            $this->recordFlash($msg, 'success');
            $this->redirectTo($returnTo);
        } catch (\Throwable $e) {
            $this->handleActionError($e, $returnTo);
        }
    }

    /**
     * POST /network/settings/nodes/{id}/delete
     *
     * @param array<string, string> $params
     */
    public function deleteNode(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $returnTo = $this->resolveReturnTo($body, '/network/settings');
        $id = (int)($params['id'] ?? $body['id'] ?? 0);

        try {
            if ($id <= 0) {
                throw new InvalidArgumentException('Invalid node ID.', 422);
            }
            $deleted = $this->service->deleteNode($id);
            if (!$deleted) {
                throw new RuntimeException('Bunyip DNS node not found.', 404);
            }
            $msg = 'Bunyip DNS node deleted.';
            if ($this->wantsJson()) {
                $this->emitJsonOk(['message' => $msg, 'deleted' => true]);
                return;
            }
            $this->recordFlash($msg, 'success');
            $this->redirectTo($returnTo);
        } catch (\Throwable $e) {
            $this->handleActionError($e, $returnTo);
        }
    }

    /**
     * POST /network/settings/nodes/{id}/test
     *
     * @param array<string, string> $params
     */
    public function testNode(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $returnTo = $this->resolveReturnTo($body, '/network/settings');
        $id = (int)($params['id'] ?? $body['id'] ?? 0);

        try {
            if ($id <= 0) {
                throw new InvalidArgumentException('Invalid node ID.', 422);
            }
            $this->closeSessionLock();
            $res = $this->service->testNodeById($id);
            if ($this->wantsJson()) {
                if ($res['ok']) {
                    $this->emitJsonOk($res);
                } else {
                    $this->emitJsonError((string)($res['error'] ?? 'Node test failed.'), 502, $res);
                }
                return;
            }
            if ($res['ok']) {
                $ver = $res['version'] !== null ? (' v' . $res['version']) : '';
                $ms = $res['latency_ms'] !== null ? (' (' . $res['latency_ms'] . ' ms)') : '';
                $this->recordFlash(sprintf('Connected to %s%s%s.', (string)$res['node']['name'], $ver, $ms), 'success');
            } else {
                $this->recordFlash(sprintf('Connection test failed for %s: %s', (string)$res['node']['name'], (string)$res['error']), 'error');
            }
            $this->redirectTo($returnTo);
        } catch (\Throwable $e) {
            $this->handleActionError($e, $returnTo);
        }
    }

    /**
     * POST /network/settings
     *
     * @param array<string, string> $params
     */
    public function saveSettings(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $returnTo = $this->resolveReturnTo($body, '/network/settings');

        try {
            $saved = $this->service->saveSettings([
                'vpn_dns_sync_enabled' => self::parseBool($body['vpn_dns_sync_enabled'] ?? '0', false),
                'vpn_dns_domain' => (string)($body['vpn_dns_domain'] ?? 'vpn.lan'),
            ]);
            $msg = 'Bunyip DNS settings saved.';
            if ($this->wantsJson()) {
                $this->emitJsonOk(['message' => $msg, 'settings' => $saved]);
                return;
            }
            $this->recordFlash($msg, 'success');
            $this->redirectTo($returnTo);
        } catch (\Throwable $e) {
            $this->handleActionError($e, $returnTo);
        }
    }

    /**
     * POST /network/settings/sync-vpn
     *
     * @param array<string, string> $params
     */
    public function syncVpnNow(array $params = []): void
    {
        if (!$this->requireAdminPost()) {
            return;
        }
        $body = $this->requestBody();
        $returnTo = $this->resolveReturnTo($body, '/network/settings');

        try {
            $this->closeSessionLock();
            $res = $this->service->syncVpnPeersToDns(null, true);
            if (!empty($res['skipped'])) {
                $msg = 'VPN DNS sync skipped: no enabled Bunyip DNS nodes configured.';
                if ($this->wantsJson()) {
                    $this->emitJsonOk(['message' => $msg] + $res);
                    return;
                }
                $this->recordFlash($msg, 'warning');
                $this->redirectTo($returnTo);
                return;
            }

            $count = (int)($res['synced_count'] ?? 0);
            $msg = sprintf('Synced %d VPN peer DNS host(s) under .%s.', $count, (string)($res['domain'] ?? 'vpn.lan'));
            $this->finishFanOutResponse($res, $msg, $returnTo);
        } catch (\Throwable $e) {
            $this->handleActionError($e, $returnTo);
        }
    }

    // -------------------------------------------------------------------------
    // Internal Auth, CSRF, Fan-Out & Response Helpers
    // -------------------------------------------------------------------------

    /**
     * @return array<string, mixed>|null
     */
    private function requireAuthenticatedUser(): ?array
    {
        $user = $this->currentUser();
        if ($user === null) {
            if ($this->wantsJson()) {
                $this->emitJsonError('Authentication required.', 401);
            } else {
                $this->redirectTo('/login');
            }
            return null;
        }
        return $user;
    }

    private function requireAdminPost(): bool
    {
        $user = $this->requireAuthenticatedUser();
        if ($user === null) {
            return false;
        }

        $isAdmin = !empty($user['is_admin']);
        $canAdmin = $isAdmin || $this->hasPriv('network_super_admin');
        if (!$canAdmin) {
            $this->denyAccess('Bunyip DNS administrator privileges are required for this action.');
            return false;
        }

        if (!$this->verifyCsrfToken()) {
            if ($this->wantsJson()) {
                $this->emitJsonError('Invalid or missing CSRF token.', 403);
            } else {
                $this->recordFlash('Invalid or expired security token. Please try again.', 'error');
                $this->redirectTo('/network');
            }
            return false;
        }

        return true;
    }

    /**
     * @param Closure(): array<string, mixed> $fn
     */
    private function runFanOutAction(Closure $fn, string $successLabel, string $returnTo): void
    {
        try {
            $this->closeSessionLock();
            $res = $fn();
            $this->finishFanOutResponse($res, $successLabel, $returnTo);
        } catch (\Throwable $e) {
            $this->handleActionError($e, $returnTo);
        }
    }

    /**
     * @param array<string, mixed> $res
     */
    private function finishFanOutResponse(array $res, string $successLabel, string $returnTo): void
    {
        $ok = !empty($res['ok']);
        $allOk = !empty($res['all_ok']);
        $succeeded = (int)($res['succeeded'] ?? 0);
        $failed = (int)($res['failed'] ?? 0);
        $warnings = is_array($res['warnings'] ?? null) ? $res['warnings'] : [];

        if ($allOk) {
            $msg = sprintf('%s (%d/%d node%s).', $successLabel, $succeeded, $succeeded, $succeeded === 1 ? '' : 's');
            if ($this->wantsJson()) {
                $this->emitJsonOk(['message' => $msg] + $res);
                return;
            }
            $this->recordFlash($msg, 'success');
            $this->redirectTo($returnTo);
            return;
        }

        if ($ok && $failed > 0) {
            $msg = sprintf(
                '%s on %d node(s), failed on %d: %s',
                $successLabel,
                $succeeded,
                $failed,
                implode('; ', $warnings)
            );
            if ($this->wantsJson()) {
                $this->emitJsonOk(['message' => $msg, 'partial' => true] + $res, 207);
                return;
            }
            $this->recordFlash($msg, 'warning');
            $this->redirectTo($returnTo);
            return;
        }

        $errMsg = $warnings !== [] ? implode('; ', $warnings) : 'All Bunyip DNS nodes failed to apply the change.';
        if ($this->wantsJson()) {
            $this->emitJsonError($errMsg, 502, $res);
            return;
        }
        $this->recordFlash($errMsg, 'error');
        $this->redirectTo($returnTo);
    }

    private function handleActionError(\Throwable $e, string $returnTo): void
    {
        $code = (int)$e->getCode();
        if ($e instanceof InvalidArgumentException) {
            $status = ($code >= 400 && $code < 500) ? $code : 422;
        } elseif ($e instanceof RuntimeException && in_array($code, [400, 401, 403, 404, 409, 422, 502, 503], true)) {
            $status = $code;
        } else {
            $status = 500;
        }

        if ($this->wantsJson()) {
            $this->emitJsonError($e->getMessage(), $status);
            return;
        }
        $this->recordFlash($e->getMessage(), 'error');
        $this->redirectTo($returnTo);
    }

    private function denyAccess(string $message): void
    {
        if ($this->wantsJson()) {
            $this->emitJsonError($message, 403);
            return;
        }
        $this->renderPage('errors/forbidden', [
            'title' => 'Access Denied',
            'message' => $message,
            'fullBleed' => false,
        ], 403);
    }

    /**
     * Evaluate Bunyip DNS prerequisites against active node mode:
     * - `'local'` if any enabled node targets loopback
     * - `'remote'` if enabled nodes exist and all are remote (zero false local binary warnings)
     * - `'unconfigured'` if zero enabled nodes exist (base PHP/module checks only)
     *
     * @param list<array<string, mixed>>|null $nodes
     * @return array<string, mixed>
     */
    private function loadPrereqs(?array $nodes = null): array
    {
        $effectiveMode = $this->service->resolveEffectiveMode($nodes);
        $manifest = ExtensionLoader::get('bunyip-dns');
        if (!is_array($manifest)) {
            $manifestFile = dirname(__DIR__) . '/manifest.json';
            $raw = is_file($manifestFile) ? @file_get_contents($manifestFile) : false;
            $decoded = is_string($raw) ? Json::tryDecode($raw, null, true) : null;
            if (!is_array($decoded)) {
                return [
                    'ok' => true,
                    'mode' => $effectiveMode ?? 'unconfigured',
                    'missing' => [],
                ];
            }
            $manifest = $decoded;
        }

        $prereqs = ExtensionLoader::checkPrerequisites($manifest, $effectiveMode);
        if ($effectiveMode === null) {
            $baseMissing = array_values(array_filter(
                (array)($prereqs['missing'] ?? []),
                static fn (mixed $item): bool => is_string($item)
                    && (str_starts_with($item, 'php-ext:') || str_starts_with($item, 'extension:'))
            ));
            $prereqs['mode'] = 'unconfigured';
            $prereqs['missing'] = $baseMissing;
            $prereqs['ok'] = empty($baseMissing);
        }

        return $prereqs;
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
        $ct = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
        if (str_contains($ct, 'application/json')) {
            return true;
        }
        $accept = trim((string)($_SERVER['HTTP_ACCEPT'] ?? ''));
        if ($accept !== '' && (new Request())->negotiateContentType(['text/html', 'application/json']) === 'application/json') {
            return true;
        }
        return false;
    }

    /**
     * @param array<string, mixed> $body
     */
    private function resolveReturnTo(array $body, string $fallback): string
    {
        $raw = trim((string)($body['return_to'] ?? ''));
        if ($raw !== '' && str_starts_with($raw, '/network') && !str_contains($raw, "\r") && !str_contains($raw, "\n")) {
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
        if (in_array($str, ['1', 'true', 'yes', 'on', 'enabled'], true)) {
            return true;
        }
        if (in_array($str, ['0', 'false', 'no', 'off', 'disabled', ''], true)) {
            return false;
        }
        return $default;
    }
}
