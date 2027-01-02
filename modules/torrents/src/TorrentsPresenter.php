<?php

declare(strict_types=1);

namespace WalkaboutExt\Torrents;

/**
 * Shared server-side view & JSON API presenter for the Walkabout Torrents module.
 * Keeps SSR views and `/torrents/api/*` AJAX payloads strictly identical.
 */
final class TorrentsPresenter
{
    public static function formatBytes(int $bytes): string
    {
        if (function_exists('format_bytes')) {
            return format_bytes($bytes);
        }
        if ($bytes <= 0) {
            return '0 B';
        }
        $units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
        $pow = (int)floor(log((float)$bytes, 1024));
        $pow = max(0, min($pow, count($units) - 1));
        $val = $bytes / (1024 ** $pow);
        return ($pow === 0 ? (string)$bytes : number_format($val, $val >= 100 ? 0 : 1)) . ' ' . $units[$pow];
    }

    public static function formatRate(int $bps): string
    {
        if ($bps <= 0) {
            return '0 B/s';
        }
        return self::formatBytes($bps) . '/s';
    }

    /**
     * @param array<string, mixed> $state
     * @param array<string, string> $settings
     * @return array<string, mixed>
     */
    public static function presentDashboard(array $state, array $settings = []): array
    {
        $online = !empty($state['online']);
        $error = is_string($state['error'] ?? null) ? $state['error'] : null;
        $summary = is_array($state['summary'] ?? null) ? $state['summary'] : [];
        $torrents = is_array($state['torrents'] ?? null) ? $state['torrents'] : [];
        $processedEvents = is_array($state['processed_events'] ?? null) ? array_values($state['processed_events']) : [];

        $downRate = (int)($summary['global_download_rate_bps'] ?? 0);
        $upRate = (int)($summary['global_upload_rate_bps'] ?? 0);
        $downLimitBps = (int)($summary['global_download_limit_bps'] ?? 0);
        $upLimitBps = (int)($summary['global_upload_limit_bps'] ?? 0);
        $peersConnected = (int)($summary['peers_connected'] ?? 0);
        $torrentsTotal = (int)($summary['torrents_total'] ?? count($torrents));
        $bindIface = (string)($summary['bind_interface'] ?? 'unbound');
        $vpnActive = $bindIface !== '' && $bindIface !== 'unbound';
        $natpmp = is_array($summary['natpmp_lease'] ?? null) ? $summary['natpmp_lease'] : [];
        $natpmpPort = $natpmp['tcp_port'] ?? null;
        $natpmpIp = (string)($natpmp['external_ip'] ?? '');
        $ipf = is_array($summary['ipfilter'] ?? null) ? $summary['ipfilter'] : [];
        $ipfRanges = (int)($ipf['static_v4_ranges'] ?? 0) + (int)($ipf['static_v6_ranges'] ?? 0);
        $ipfHitsMap = is_array($ipf['hit_counts'] ?? null) ? $ipf['hit_counts'] : [];
        $ipfHits = (int)($ipfHitsMap['peer_incoming'] ?? 0)
            + (int)($ipfHitsMap['peer_outgoing'] ?? 0)
            + (int)($ipfHitsMap['dht'] ?? 0)
            + (int)($ipfHitsMap['pex'] ?? 0)
            + (int)($ipfHitsMap['tracker'] ?? 0)
            + (int)($ipfHitsMap['web_seed'] ?? 0);
        $ipfBans = (int)($ipf['dynamic_ban_count'] ?? 0);
        $refreshSecs = max(2, min(60, (int)($settings['auto_refresh_secs'] ?? 5)));

        $preparedTorrents = [];
        $counts = ['all' => 0, 'downloading' => 0, 'paused' => 0, 'seeding' => 0];

        foreach ($torrents as $t) {
            if (!is_array($t)) {
                continue;
            }
            $hash = (string)($t['info_hash'] ?? '');
            $rawName = (string)($t['name'] ?? $hash);
            $cleaned = MediaNameCleaner::cleanTorrentName($rawName);
            $tState = (string)($t['state'] ?? 'Unknown');
            $stateLower = strtolower($tState);
            $progressPct = round(((float)($t['progress'] ?? 0.0)) * 100.0, 1);
            $sizeBytes = (int)($t['total_size'] ?? 0);
            $piecesTotal = (int)($t['pieces_total'] ?? 0);
            $rawFiles = is_array($t['files'] ?? null) ? array_values(array_filter($t['files'], 'is_array')) : [];
            $fileCount = (int)($t['file_count'] ?? count($rawFiles));
            $hasMeta = array_key_exists('has_metadata', $t)
                ? !empty($t['has_metadata'])
                : ($sizeBytes > 0 || $fileCount > 0 || $piecesTotal > 0);
            $tDown = (int)($t['download_rate_bps'] ?? 0);
            $tUp = (int)($t['upload_rate_bps'] ?? 0);
            $ratio = number_format((float)($t['ratio'] ?? 0.0), 2);
            $peers = (int)($t['peers_connected'] ?? 0);
            $isPaused = $stateLower === 'paused';
            $isSeq = !empty($t['sequential']);
            $isPrivate = !empty($t['private']);
            $category = (string)($t['category'] ?? '');
            $addedAt = (int)($t['added_at_unix'] ?? 0);
            $completedAt = isset($t['completed_at_unix']) && $t['completed_at_unix'] !== null ? (int)$t['completed_at_unix'] : null;
            $isCompleted = ($completedAt !== null && $completedAt > 0) || ($hasMeta && $progressPct >= 99.95);
            $staging = is_array($t['staging'] ?? null) ? $t['staging'] : null;
            $threat = is_array($t['threat'] ?? null) ? $t['threat'] : [];
            $threatLevel = strtolower((string)($threat['level'] ?? 'none'));
            $threatDismissed = !empty($threat['dismissed']);
            $threatReasons = array_values(array_map('strval', is_array($threat['reasons'] ?? null) ? $threat['reasons'] : []));
            $malwarePeersBlocked = (int)($threat['malware_peers_blocked'] ?? 0);
            $hashScanStatus = strtolower((string)($threat['hash_scan_status'] ?? 'idle'));
            $hashFilesChecked = (int)($threat['hash_files_checked'] ?? 0);
            $showThreatWarning = !$threatDismissed && in_array($threatLevel, ['low', 'medium', 'high'], true);

            $filterBucket = match ($stateLower) {
                'downloading', 'metadata', 'checking', 'moving' => 'downloading',
                'seeding' => 'seeding',
                'paused' => 'paused',
                default => 'all',
            };
            $counts['all']++;
            if (isset($counts[$filterBucket])) {
                $counts[$filterBucket]++;
            }

            $stateVariant = match ($stateLower) {
                'seeding' => 'success',
                'downloading', 'metadata', 'checking' => 'info',
                'paused' => 'neutral',
                'error' => 'error',
                default => 'warning',
            };

            $cleanFiles = [];
            $selectedCount = 0;
            $wantedSum = 0;
            foreach ($rawFiles as $idx => $rf) {
                $fileIdx = array_key_exists('index', $rf) ? (int)$rf['index'] : $idx;
                $origPath = (string)($rf['path'] ?? '');
                $flen = (int)($rf['length'] ?? 0);
                $fprog = round(((float)($rf['progress'] ?? 0.0)) * 100.0, 1);
                $prio = array_key_exists('priority', $rf) ? (int)$rf['priority'] : 1;
                $wanted = $prio > 0;
                if ($wanted) {
                    $selectedCount++;
                    $wantedSum += $flen;
                }
                $displayFile = MediaNameCleaner::cleanMediaFilename($origPath, $cleaned['cleaned'] ? $cleaned['display'] : null);
                $cleanFiles[] = [
                    'index' => $fileIdx,
                    'display' => $displayFile !== '' ? $displayFile : $origPath,
                    'path' => $origPath,
                    'length' => $flen,
                    'size_label' => self::formatBytes($flen),
                    'progress' => $fprog,
                    'priority' => $prio,
                    'wanted' => $wanted,
                ];
            }
            $wantedSize = array_key_exists('wanted_size', $t) ? (int)$t['wanted_size'] : ($wantedSum > 0 ? $wantedSum : $sizeBytes);

            // Sort bucket: 0 = actively downloading/checking/metadata, 1 = paused incomplete, 2 = completed/seeding, 3 = staging for media library
            $sortBucket = 1;
            if ($staging !== null) {
                $sortBucket = 3;
            } elseif ($isCompleted || $stateLower === 'seeding') {
                $sortBucket = 2;
            } elseif (in_array($stateLower, ['downloading', 'metadata', 'checking', 'moving'], true)) {
                $sortBucket = 0;
            }

            $preparedTorrents[] = [
                'hash' => $hash,
                'display_name' => $cleaned['display'],
                'raw_name' => $rawName,
                'was_cleaned' => $cleaned['cleaned'],
                'tags' => $cleaned['tags'],
                'state' => $tState,
                'state_lower' => $stateLower,
                'state_variant' => $stateVariant,
                'filter_bucket' => $filterBucket,
                'sort_bucket' => $sortBucket,
                'is_completed' => $isCompleted,
                'staging' => $staging,
                'progress' => $progressPct,
                'size_bytes' => $sizeBytes,
                'size_label' => self::formatBytes($sizeBytes),
                'wanted_size' => $wantedSize,
                'wanted_size_label' => self::formatBytes($wantedSize),
                'pieces_total' => $piecesTotal,
                'file_count' => $fileCount,
                'selected_file_count' => $selectedCount,
                'files' => $cleanFiles,
                'has_metadata' => $hasMeta,
                'down_bps' => $tDown,
                'down_label' => self::formatRate($tDown),
                'up_bps' => $tUp,
                'up_label' => self::formatRate($tUp),
                'ratio' => $ratio,
                'peers' => $peers,
                'is_paused' => $isPaused,
                'sequential' => $isSeq,
                'private' => $isPrivate,
                'category' => $category,
                'added_at_unix' => $addedAt,
                'completed_at_unix' => $completedAt,
                'threat_level' => $threatLevel,
                'show_threat' => $showThreatWarning,
                'threat_reasons' => $threatReasons,
                'malware_peers_blocked' => $malwarePeersBlocked,
                'hash_scan_status' => $hashScanStatus,
                'hash_files_checked' => $hashFilesChecked,
            ];
        }

        // Active downloads at top, paused incomplete in middle, completed & staging at bottom.
        usort($preparedTorrents, static function (array $a, array $b): int {
            $cmp = $a['sort_bucket'] <=> $b['sort_bucket'];
            if ($cmp !== 0) {
                return $cmp;
            }
            if ($a['sort_bucket'] === 0) {
                $rateCmp = $b['down_bps'] <=> $a['down_bps'];
                if ($rateCmp !== 0) {
                    return $rateCmp;
                }
                $progCmp = $b['progress'] <=> $a['progress'];
                if ($progCmp !== 0) {
                    return $progCmp;
                }
            }
            $timeCmp = $b['added_at_unix'] <=> $a['added_at_unix'];
            if ($timeCmp !== 0) {
                return $timeCmp;
            }
            return strcmp((string)$a['display_name'], (string)$b['display_name']);
        });

        return [
            'online' => $online,
            'error' => $error,
            'refresh_secs' => $refreshSecs,
            'counts' => $counts,
            'processed_events' => $processedEvents,
            'summary' => [
                'down_rate_bps' => $downRate,
                'down_rate_label' => self::formatRate($downRate),
                'down_limit_bps' => $downLimitBps,
                'down_limit_kib' => (int)floor($downLimitBps / 1024),
                'down_cap_label' => $downLimitBps > 0 ? ('Cap ' . self::formatRate($downLimitBps)) : 'Unlimited',
                'up_rate_bps' => $upRate,
                'up_rate_label' => self::formatRate($upRate),
                'up_limit_bps' => $upLimitBps,
                'up_limit_kib' => (int)floor($upLimitBps / 1024),
                'up_cap_label' => $upLimitBps > 0 ? ('Cap ' . self::formatRate($upLimitBps)) : 'Unlimited',
                'torrents_total' => $torrentsTotal,
                'peers_connected' => $peersConnected,
                'peers_label' => $peersConnected . ' peers connected',
                'bind_interface' => $bindIface !== '' ? $bindIface : 'unbound',
                'vpn_active' => $vpnActive,
                'vpn_chip_label' => $vpnActive ? 'VPN' : 'VPN Off',
                'vpn_tooltip' => $vpnActive
                    ? ("ProtonVPN Tunnel Active\nInterface: " . $bindIface
                        . "\n" . ($natpmpPort !== null
                            ? ('NAT-PMP: :' . (int)$natpmpPort . ($natpmpIp !== '' ? ' (' . $natpmpIp . ')' : ''))
                            : 'NAT-PMP: idle')
                        . "\n---\nIPFilter: " . number_format($ipfRanges) . ' ranges · ' . number_format($ipfBans) . ' active bans')
                    : ("VPN Tunnel Inactive\nInterface: unbound\n---\nConfigure WireGuard in Torrents Settings to route swarm traffic over ProtonVPN."),
                'natpmp_label' => $natpmpPort !== null
                    ? ('NAT-PMP :' . (int)$natpmpPort . ($natpmpIp !== '' ? ' (' . $natpmpIp . ')' : ''))
                    : 'NAT-PMP idle',
                'ipf_ranges' => $ipfRanges,
                'ipf_bans' => $ipfBans,
                'ipf_hits' => $ipfHits,
                'ipf_hits_label' => number_format($ipfHits),
                'ipf_bans_label' => number_format($ipfBans) . ' active behavioral bans',
                'ipf_chip_label' => 'IPFilter: ' . number_format($ipfRanges) . ' ranges · ' . number_format($ipfBans) . ' bans',
            ],
            'torrents' => $preparedTorrents,
        ];
    }

    /**
     * @param array<string, mixed> $state
     * @return array<string, mixed>
     */
    public static function presentIpFilter(array $state): array
    {
        $online = !empty($state['online']);
        $error = is_string($state['error'] ?? null) ? $state['error'] : null;
        $ipfilter = is_array($state['ipfilter'] ?? null) ? $state['ipfilter'] : [];

        $stats = is_array($ipfilter['stats'] ?? null) ? $ipfilter['stats'] : [];
        $rawFeeds = is_array($ipfilter['feeds'] ?? null) ? $ipfilter['feeds'] : [];
        $allowlist = array_values(array_map('strval', is_array($ipfilter['allowlist_cidrs'] ?? null) ? $ipfilter['allowlist_cidrs'] : []));
        $rawBans = is_array($stats['recent_bans'] ?? null) ? $stats['recent_bans'] : [];

        $v4Ranges = (int)($stats['static_v4_ranges'] ?? 0);
        $v6Ranges = (int)($stats['static_v6_ranges'] ?? 0);
        $activeBans = (int)($stats['dynamic_ban_count'] ?? 0);
        $applyToTrackers = !empty($stats['apply_to_trackers']);
        $hitsMap = is_array($stats['hit_counts'] ?? null) ? $stats['hit_counts'] : [];
        $totalHits = (int)($hitsMap['peer_incoming'] ?? 0)
            + (int)($hitsMap['peer_outgoing'] ?? 0)
            + (int)($hitsMap['dht'] ?? 0)
            + (int)($hitsMap['pex'] ?? 0)
            + (int)($hitsMap['tracker'] ?? 0)
            + (int)($hitsMap['web_seed'] ?? 0);

        $feeds = [];
        foreach ($rawFeeds as $feed) {
            if (!is_array($feed)) {
                continue;
            }
            $fid = (string)($feed['id'] ?? '');
            $feeds[] = [
                'id' => $fid,
                'name' => (string)($feed['name'] ?? $fid),
                'url' => (string)($feed['url'] ?? ''),
                'enabled' => !empty($feed['enabled']),
                'is_preset' => !empty($feed['is_preset']),
                'rules_loaded' => (int)($feed['rules_loaded'] ?? 0),
                'rules_label' => number_format((int)($feed['rules_loaded'] ?? 0)) . ' rules',
                'warning' => is_string($feed['warning'] ?? null) ? $feed['warning'] : '',
                'last_error' => is_string($feed['last_error'] ?? null) ? $feed['last_error'] : '',
            ];
        }

        $bans = [];
        foreach ($rawBans as $ban) {
            if (!is_array($ban)) {
                continue;
            }
            $bans[] = [
                'ip_or_cidr' => (string)($ban['ip_or_cidr'] ?? ''),
                'rule_name' => (string)($ban['rule_name'] ?? 'manual'),
                'reason' => (string)($ban['reason'] ?? ''),
            ];
        }

        return [
            'online' => $online,
            'error' => $error,
            'stats' => [
                'v4_ranges' => $v4Ranges,
                'v4_label' => number_format($v4Ranges),
                'v6_ranges' => $v6Ranges,
                'v6_label' => number_format($v6Ranges),
                'active_bans' => $activeBans,
                'bans_label' => number_format($activeBans),
                'total_hits' => $totalHits,
                'hits_label' => number_format($totalHits),
                'apply_to_trackers' => $applyToTrackers,
            ],
            'feeds' => $feeds,
            'allowlist_cidrs' => $allowlist,
            'bans' => $bans,
        ];
    }

    /**
     * @param array<string, mixed> $dashState
     * @param array<string, mixed> $vpnStatus
     * @param array<string, string> $settings
     * @return array<string, mixed>
     */
    public static function presentSettings(array $dashState, array $vpnStatus, array $settings): array
    {
        $online = !empty($dashState['online']);
        $error = is_string($dashState['error'] ?? null) ? $dashState['error'] : null;
        $summary = is_array($dashState['summary'] ?? null) ? $dashState['summary'] : [];
        $natpmp = is_array($summary['natpmp_lease'] ?? null) ? $summary['natpmp_lease'] : [];
        $security = is_array($summary['security'] ?? null) ? $summary['security'] : [];

        $vpnConfigured = !empty($vpnStatus['configured']);
        $vpnActive = !empty($vpnStatus['netns_active']);
        $handshakeAge = isset($vpnStatus['handshake_age_secs']) && is_int($vpnStatus['handshake_age_secs'])
            ? ($vpnStatus['handshake_age_secs'] . 's ago')
            : 'none';
        $daemonState = (string)($vpnStatus['daemon_state'] ?? 'unknown');

        $mbConfigured = !empty($security['malwarebazaar_configured']);
        $downLimitBps = (int)($summary['global_download_limit_bps'] ?? 0);
        $upLimitBps = (int)($summary['global_upload_limit_bps'] ?? 0);

        return [
            'online' => $online,
            'error' => $error,
            'limits' => [
                'download_limit_kib' => (int)floor($downLimitBps / 1024),
                'upload_limit_kib' => (int)floor($upLimitBps / 1024),
                'download_cap_label' => $downLimitBps > 0 ? self::formatRate($downLimitBps) : 'Unlimited',
                'upload_cap_label' => $upLimitBps > 0 ? self::formatRate($upLimitBps) : 'Unlimited',
            ],
            'vpn' => [
                'configured' => $vpnConfigured,
                'netns_active' => $vpnActive,
                'badge_label' => $vpnActive ? 'Tunnel Active' : ($vpnConfigured ? 'Configured (Stopped)' : 'Not Configured'),
                'badge_variant' => $vpnActive ? 'success' : ($vpnConfigured ? 'warning' : 'neutral'),
                'endpoint' => (string)(($vpnStatus['endpoint'] ?? '') !== '' ? $vpnStatus['endpoint'] : '—'),
                'address' => (string)(($vpnStatus['address'] ?? '') !== '' ? $vpnStatus['address'] : '—'),
                'dns' => (string)(($vpnStatus['dns'] ?? '') !== '' ? $vpnStatus['dns'] : '10.2.0.1 (default)'),
                'handshake_daemon' => $handshakeAge . ' · ' . $daemonState,
            ],
            'security' => [
                'stop_seeding_on_complete' => array_key_exists('stop_seeding_on_complete', $security) ? !empty($security['stop_seeding_on_complete']) : true,
                'auto_hash_check' => array_key_exists('auto_hash_check', $security) ? !empty($security['auto_hash_check']) : true,
                'auto_pause_on_high_threat' => !empty($security['auto_pause_on_high_threat']),
                'malwarebazaar_configured' => $mbConfigured,
                'badge_label' => $mbConfigured ? 'Cymru MHR + MalwareBazaar' : 'Team Cymru MHR Active',
            ],
            'diagnostics' => [
                'peer_id' => (string)($summary['peer_id'] ?? '—'),
                'bind_interface' => (string)($summary['bind_interface'] ?? 'unbound'),
                'listen_port' => (string)($summary['listen_port'] ?? '—'),
                'natpmp_ip' => (string)($natpmp['external_ip'] ?? 'not mapped'),
                'natpmp_ports' => ($natpmp['tcp_port'] ?? '—') . ' / ' . ($natpmp['udp_port'] ?? '—'),
                'natpmp_error' => (string)($natpmp['error'] ?? 'None'),
            ],
            'settings' => $settings,
        ];
    }
}
