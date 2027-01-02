<?php

declare(strict_types=1);

namespace WalkaboutExt\Vpn;

use InvalidArgumentException;

/**
 * Upstream VPN provider metadata catalog, WireGuard `.conf` parser, curated service presets,
 * and strict domain/CIDR normalization helpers.
 */
final class UpstreamProviderCatalog
{
    /**
     * Supported upstream VPN providers keyed by canonical slug.
     *
     * @var array<string, array{
     *     slug: string,
     *     name: string,
     *     auth_mode: string,
     *     description: string,
     *     docs_hint: string
     * }>
     */
    public const array PROVIDERS = [
        'pia' => [
            'slug' => 'pia',
            'name' => 'Private Internet Access (PIA)',
            'auth_mode' => 'pia_api',
            'description' => 'Native PIA WireGuard API with automatic region discovery and 24-hour key rotation.',
            'docs_hint' => 'Sign in with your PIA p-number username and password, then pick any PIA WireGuard region.',
        ],
        'mullvad' => [
            'slug' => 'mullvad',
            'name' => 'Mullvad',
            'auth_mode' => 'wireguard_conf',
            'description' => 'Import a WireGuard `.conf` exported from Mullvad Account -> WireGuard configuration.',
            'docs_hint' => 'Generate a WireGuard configuration file in your Mullvad dashboard and paste its contents below.',
        ],
        'protonvpn' => [
            'slug' => 'protonvpn',
            'name' => 'ProtonVPN',
            'auth_mode' => 'wireguard_conf',
            'description' => 'Import a router/Linux WireGuard `.conf` generated in the Proton VPN account portal.',
            'docs_hint' => 'In Proton VPN -> Downloads -> WireGuard configuration, choose Router and paste the generated `.conf`.',
        ],
        'ivpn' => [
            'slug' => 'ivpn',
            'name' => 'IVPN',
            'auth_mode' => 'wireguard_conf',
            'description' => 'Import a WireGuard `.conf` downloaded from the IVPN Client Area.',
            'docs_hint' => 'Generate a WireGuard keypair and download a server `.conf` from IVPN -> WireGuard Config.',
        ],
        'surfshark' => [
            'slug' => 'surfshark',
            'name' => 'Surfshark',
            'auth_mode' => 'wireguard_conf',
            'description' => 'Import a manual WireGuard `.conf` created in Surfshark -> VPN -> Manual setup.',
            'docs_hint' => 'Choose Router -> WireGuard in your Surfshark dashboard, pick a location, and paste the `.conf`.',
        ],
        'nordvpn' => [
            'slug' => 'nordvpn',
            'name' => 'NordVPN',
            'auth_mode' => 'wireguard_conf',
            'description' => 'Import a NordLynx WireGuard `.conf` or enter extracted private key, server key, and endpoint.',
            'docs_hint' => 'Paste a NordLynx WireGuard `.conf` (typically Address 10.5.0.2/32 and port 51820) or fill manual fields.',
        ],
        'windscribe' => [
            'slug' => 'windscribe',
            'name' => 'Windscribe',
            'auth_mode' => 'wireguard_conf',
            'description' => 'Import a WireGuard `.conf` generated from Windscribe My Account -> Config Generators.',
            'docs_hint' => 'Open Windscribe Config Generators -> WireGuard, pick a location/port, and paste the `.conf`.',
        ],
        'airvpn' => [
            'slug' => 'airvpn',
            'name' => 'AirVPN',
            'auth_mode' => 'wireguard_conf',
            'description' => 'Import a WireGuard `.conf` built with the AirVPN Config Generator.',
            'docs_hint' => 'Select Linux/Router + WireGuard in AirVPN Client Area -> Config Generator and paste the `.conf`.',
        ],
        'custom' => [
            'slug' => 'custom',
            'name' => 'Custom WireGuard',
            'auth_mode' => 'wireguard_conf',
            'description' => 'Any self-hosted VPS, commercial provider, or remote WireGuard endpoint.',
            'docs_hint' => 'Paste a standard WireGuard `.conf` (`[Interface]` + `[Peer]`) or fill in the manual fields.',
        ],
    ];

    /**
     * Curated routing presets keyed by slug for one-click website & service routing.
     *
     * @var array<string, array{
     *     slug: string,
     *     name: string,
     *     category: string,
     *     description: string,
     *     domains: list<string>,
     *     cidrs: list<string>
     * }>
     */
    public const array SERVICE_PRESETS = [
        'bbc-iplayer' => [
            'slug' => 'bbc-iplayer',
            'name' => 'BBC iPlayer',
            'category' => 'Streaming',
            'description' => 'BBC iPlayer web, app, and UK media delivery CDNs.',
            'domains' => [
                'bbc.co.uk',
                'bbc.com',
                'bbci.co.uk',
                'bbcverticals.com',
                'bbcfmt.hs.llnwd.net',
                'aod-hls-uk-live.akamaized.net',
                'vs-hls-uk-live.akamaized.net',
                'vod-hls-uk-live.akamaized.net',
            ],
            'cidrs' => [],
        ],
        'netflix' => [
            'slug' => 'netflix',
            'name' => 'Netflix',
            'category' => 'Streaming',
            'description' => 'Netflix web, apps, Open Connect video CDNs, and Fast.com.',
            'domains' => [
                'netflix.com',
                'nflxvideo.net',
                'nflximg.net',
                'nflximg.com',
                'nflxext.com',
                'nflxso.net',
                'fast.com',
            ],
            'cidrs' => [],
        ],
        'youtube' => [
            'slug' => 'youtube',
            'name' => 'YouTube',
            'category' => 'Streaming',
            'description' => 'YouTube site, short links, thumbnails, and video playback domains.',
            'domains' => [
                'youtube.com',
                'youtu.be',
                'googlevideo.com',
                'ytimg.com',
                'ggpht.com',
                'youtube-nocookie.com',
            ],
            'cidrs' => [],
        ],
        'reddit' => [
            'slug' => 'reddit',
            'name' => 'Reddit',
            'category' => 'Social',
            'description' => 'Reddit web, old.reddit.com, media, and static asset hosts.',
            'domains' => [
                'reddit.com',
                'redd.it',
                'redditmedia.com',
                'redditstatic.com',
                'reddituploads.com',
                'old.reddit.com',
            ],
            'cidrs' => [],
        ],
        'x-twitter' => [
            'slug' => 'x-twitter',
            'name' => 'X / Twitter',
            'category' => 'Social',
            'description' => 'X.com, Twitter.com, shortener links, and media CDNs.',
            'domains' => [
                'x.com',
                'twitter.com',
                'twimg.com',
                't.co',
                'abs.twimg.com',
                'video.twimg.com',
            ],
            'cidrs' => [],
        ],
        'openai' => [
            'slug' => 'openai',
            'name' => 'OpenAI / ChatGPT',
            'category' => 'AI',
            'description' => 'ChatGPT web/app, OpenAI API, and static/user content domains.',
            'domains' => [
                'openai.com',
                'chatgpt.com',
                'oaistatic.com',
                'oaiusercontent.com',
                'api.openai.com',
            ],
            'cidrs' => [],
        ],
        'claude' => [
            'slug' => 'claude',
            'name' => 'Claude / Anthropic',
            'category' => 'AI',
            'description' => 'Claude web/app and Anthropic API endpoints.',
            'domains' => [
                'claude.ai',
                'anthropic.com',
                'api.anthropic.com',
            ],
            'cidrs' => [],
        ],
        'spotify' => [
            'slug' => 'spotify',
            'name' => 'Spotify',
            'category' => 'Streaming',
            'description' => 'Spotify streaming, web player, and CDN hosts.',
            'domains' => [
                'spotify.com',
                'scdn.co',
                'spotifycdn.com',
                'spoti.fi',
            ],
            'cidrs' => [],
        ],
        'twitch' => [
            'slug' => 'twitch',
            'name' => 'Twitch',
            'category' => 'Streaming',
            'description' => 'Twitch web, HLS video edge servers, and static assets.',
            'domains' => [
                'twitch.tv',
                'ttvnw.net',
                'jtvnw.net',
                'twitchcdn.net',
            ],
            'cidrs' => [],
        ],
        'disney-plus' => [
            'slug' => 'disney-plus',
            'name' => 'Disney+',
            'category' => 'Streaming',
            'description' => 'Disney+ web, app, and BAMTech/DSS streaming domains.',
            'domains' => [
                'disneyplus.com',
                'disney-plus.net',
                'bamgrid.com',
                'dssott.com',
                'disneystreaming.com',
            ],
            'cidrs' => [],
        ],
        'prime-video' => [
            'slug' => 'prime-video',
            'name' => 'Prime Video',
            'category' => 'Streaming',
            'description' => 'Amazon Prime Video portal and AIV streaming CDNs.',
            'domains' => [
                'primevideo.com',
                'aiv-cdn.net',
                'aiv-delivery.net',
                'pv-cdn.net',
                'atv-ext.amazon.com',
            ],
            'cidrs' => [],
        ],
        'au-free-tv' => [
            'slug' => 'au-free-tv',
            'name' => 'Australian Free-to-Air TV',
            'category' => 'Australia TV',
            'description' => 'ABC iview, SBS On Demand, 9Now, 7plus, and 10 Play streaming portals and APIs.',
            'domains' => [
                'iview.abc.net.au',
                'api.iview.abc.net.au',
                'cdn.iview.abc.net.au',
                'abc.net.au',
                'sbs.com.au',
                'www.sbs.com.au',
                'ondemand.sbs.com.au',
                '9now.com.au',
                'www.9now.com.au',
                'tv-api.9now.com.au',
                'web-api.9now.com.au',
                '7plus.com.au',
                'www.7plus.com.au',
                'component-cdn.swm.digital',
                'med-api.7plus.com.au',
                '10play.com.au',
                'www.10play.com.au',
                'vod.ten.com.au',
            ],
            'cidrs' => [],
        ],
        'stan-au' => [
            'slug' => 'stan-au',
            'name' => 'Stan (Australia)',
            'category' => 'Australia TV',
            'description' => 'Stan Australia streaming web, app, and playback endpoints.',
            'domains' => [
                'stan.com.au',
                'www.stan.com.au',
                'play.stan.com.au',
                'api.stan.com.au',
                'stan.video',
            ],
            'cidrs' => [],
        ],
        'kayo-binge-au' => [
            'slug' => 'kayo-binge-au',
            'name' => 'Kayo Sports & Binge (AU)',
            'category' => 'Australia TV',
            'description' => 'Kayo Sports, Binge, and Streamotion Australia streaming & auth endpoints.',
            'domains' => [
                'kayosports.com.au',
                'www.kayosports.com.au',
                'binge.com.au',
                'www.binge.com.au',
                'streamotion.com.au',
                'auth.streamotion.com.au',
                'foxtel.com.au',
            ],
            'cidrs' => [],
        ],
        'all-public-internet' => [
            'slug' => 'all-public-internet',
            'name' => 'All Public Internet (Torrent / Full Exit)',
            'category' => 'Full Exit',
            'description' => 'Routes all public IPv4/IPv6 internet traffic through the upstream VPN while keeping LAN and VPN subnets direct. Best paired with specific target devices.',
            'domains' => [],
            'cidrs' => [
                '1.0.0.0/8',
                '2.0.0.0/7',
                '4.0.0.0/6',
                '8.0.0.0/7',
                '11.0.0.0/8',
                '12.0.0.0/6',
                '16.0.0.0/4',
                '32.0.0.0/3',
                '64.0.0.0/3',
                '96.0.0.0/6',
                '100.0.0.0/10',
                '100.128.0.0/9',
                '101.0.0.0/8',
                '102.0.0.0/7',
                '104.0.0.0/5',
                '112.0.0.0/5',
                '120.0.0.0/6',
                '124.0.0.0/7',
                '126.0.0.0/8',
                '128.0.0.0/3',
                '160.0.0.0/5',
                '168.0.0.0/8',
                '169.0.0.0/9',
                '169.128.0.0/10',
                '169.192.0.0/11',
                '169.224.0.0/12',
                '169.240.0.0/13',
                '169.248.0.0/14',
                '169.252.0.0/15',
                '169.255.0.0/16',
                '170.0.0.0/7',
                '172.0.0.0/12',
                '172.32.0.0/11',
                '172.64.0.0/10',
                '172.128.0.0/9',
                '173.0.0.0/8',
                '174.0.0.0/7',
                '176.0.0.0/4',
                '192.0.0.0/9',
                '192.128.0.0/11',
                '192.160.0.0/13',
                '192.169.0.0/16',
                '192.170.0.0/15',
                '192.172.0.0/14',
                '192.176.0.0/12',
                '192.192.0.0/10',
                '193.0.0.0/8',
                '194.0.0.0/7',
                '196.0.0.0/6',
                '200.0.0.0/5',
                '208.0.0.0/4',
                '2000::/3',
            ],
        ],
        'privacy-check' => [
            'slug' => 'privacy-check',
            'name' => 'IP / Leak Check',
            'category' => 'Diagnostics',
            'description' => 'Verify your upstream egress IP and DNS routing with common IP check tools.',
            'domains' => [
                'ipleak.net',
                'ifconfig.me',
                'ipinfo.io',
                'whatismyipaddress.com',
            ],
            'cidrs' => [],
        ],
    ];

    /**
     * @return array<string, array{
     *     slug: string,
     *     name: string,
     *     auth_mode: string,
     *     description: string,
     *     docs_hint: string
     * }>
     */
    public static function providers(): array
    {
        return self::PROVIDERS;
    }

    /**
     * @return array{slug: string, name: string, auth_mode: string, description: string, docs_hint: string}|null
     */
    public static function getProvider(string $slug): ?array
    {
        $key = strtolower(trim($slug));
        return self::PROVIDERS[$key] ?? null;
    }

    public static function isValidProvider(string $slug): bool
    {
        return isset(self::PROVIDERS[strtolower(trim($slug))]);
    }

    /**
     * @return array<string, array{
     *     slug: string,
     *     name: string,
     *     category: string,
     *     description: string,
     *     domains: list<string>,
     *     cidrs: list<string>
     * }>
     */
    public static function servicePresets(): array
    {
        return self::SERVICE_PRESETS;
    }

    /**
     * @return array{slug: string, name: string, category: string, description: string, domains: list<string>, cidrs: list<string>}|null
     */
    public static function getPreset(string $slug): ?array
    {
        $key = strtolower(trim($slug));
        return self::SERVICE_PRESETS[$key] ?? null;
    }

    /**
     * Parse and strictly validate a standard WireGuard `.conf` (`[Interface]` and `[Peer]` sections).
     *
     * @return array{
     *     private_key: string,
     *     address_cidr: string,
     *     dns_servers: list<string>,
     *     mtu: int,
     *     peer_public_key: string,
     *     preshared_key: ?string,
     *     endpoint: string,
     *     persistent_keepalive: ?int
     * }
     * @throws InvalidArgumentException On missing or invalid keys, addresses, endpoints, DNS, or MTU.
     */
    public static function parseWireGuardConfig(string $rawConf): array
    {
        $trimmed = trim($rawConf);
        if ($trimmed === '') {
            throw new InvalidArgumentException('WireGuard configuration cannot be empty.', 422);
        }
        if (strlen($trimmed) > 65536) {
            throw new InvalidArgumentException('WireGuard configuration exceeds maximum size (64 KiB).', 422);
        }

        // 1. Parse [Interface] and first [Peer] section lines cleanly
        $section = '';
        $peerCount = 0;
        $iface = [];
        $peer = [];

        $lines = preg_split('/\r\n|\r|\n/', $trimmed) ?: [];
        foreach ($lines as $rawLine) {
            $line = trim($rawLine);
            if ($line === '' || str_starts_with($line, '#') || str_starts_with($line, ';')) {
                continue;
            }

            if (preg_match('/^\[([A-Za-z]+)\]$/', $line, $secMatch) === 1) {
                $secName = strtolower($secMatch[1]);
                if ($secName === 'peer') {
                    $peerCount++;
                }
                $section = $secName;
                continue;
            }

            $eqPos = strpos($line, '=');
            if ($eqPos === false) {
                continue;
            }
            $key = strtolower(trim(substr($line, 0, $eqPos)));
            $val = trim(substr($line, $eqPos + 1));

            // Strip inline comments preceded by whitespace (`# ...` or `; ...`)
            $commentSplit = preg_split('/\s+[#;]/', $val, 2);
            if (is_array($commentSplit)) {
                $val = trim($commentSplit[0]);
            }

            if ($section === 'interface' && !array_key_exists($key, $iface)) {
                $iface[$key] = $val;
            } elseif ($section === 'peer' && $peerCount === 1 && !array_key_exists($key, $peer)) {
                $peer[$key] = $val;
            }
        }

        // 2. Validate required [Interface] fields
        $privateKey = $iface['privatekey'] ?? '';
        if (!WireGuardKeygen::isValidKey($privateKey)) {
            throw new InvalidArgumentException('WireGuard config has a missing or invalid [Interface] PrivateKey.', 422);
        }

        $rawAddress = $iface['address'] ?? '';
        $addressCidr = self::parsePrimaryAddressCidr($rawAddress);

        $dnsServers = self::parseDnsServersList($iface['dns'] ?? '');

        $mtu = 1420;
        if (isset($iface['mtu']) && $iface['mtu'] !== '') {
            if (!ctype_digit($iface['mtu'])) {
                throw new InvalidArgumentException("Invalid WireGuard MTU '{$iface['mtu']}'.", 422);
            }
            $mtuVal = (int)$iface['mtu'];
            if ($mtuVal < 576 || $mtuVal > 9000) {
                throw new InvalidArgumentException('WireGuard MTU must be between 576 and 9000.', 422);
            }
            $mtu = $mtuVal;
        }

        // 3. Validate required [Peer] fields
        $peerPublicKey = $peer['publickey'] ?? '';
        if (!WireGuardKeygen::isValidKey($peerPublicKey)) {
            throw new InvalidArgumentException('WireGuard config has a missing or invalid [Peer] PublicKey.', 422);
        }

        $presharedKey = null;
        if (isset($peer['presharedkey']) && $peer['presharedkey'] !== '') {
            if (!WireGuardKeygen::isValidKey($peer['presharedkey'])) {
                throw new InvalidArgumentException('WireGuard config has an invalid [Peer] PresharedKey.', 422);
            }
            $presharedKey = $peer['presharedkey'];
        }

        $endpoint = self::validateEndpoint($peer['endpoint'] ?? '');

        $keepalive = null;
        if (isset($peer['persistentkeepalive']) && $peer['persistentkeepalive'] !== '') {
            if (!ctype_digit($peer['persistentkeepalive'])) {
                throw new InvalidArgumentException('WireGuard PersistentKeepalive must be an integer (0..65535).', 422);
            }
            $kaVal = (int)$peer['persistentkeepalive'];
            if ($kaVal < 0 || $kaVal > 65535) {
                throw new InvalidArgumentException('WireGuard PersistentKeepalive must be between 0 and 65535.', 422);
            }
            $keepalive = $kaVal;
        }

        return [
            'private_key' => $privateKey,
            'address_cidr' => $addressCidr,
            'dns_servers' => $dnsServers,
            'mtu' => $mtu,
            'peer_public_key' => $peerPublicKey,
            'preshared_key' => $presharedKey,
            'endpoint' => $endpoint,
            'persistent_keepalive' => $keepalive,
        ];
    }

    /**
     * Validate a WireGuard `host:port` or `[ipv6]:port` endpoint strictly.
     *
     * @throws InvalidArgumentException On invalid host, port, or control characters.
     */
    public static function validateEndpoint(string $rawEndpoint): string
    {
        $endpoint = trim($rawEndpoint);
        if ($endpoint === '' || strlen($endpoint) > 255 || preg_match('/[\s\r\n\0\/\\\\@]/', $endpoint) === 1) {
            throw new InvalidArgumentException('WireGuard [Peer] Endpoint is missing or invalid.', 422);
        }

        if (str_starts_with($endpoint, '[')) {
            if (preg_match('/^\[([0-9a-fA-F:]+)\]:(\d{1,5})$/', $endpoint, $m) !== 1) {
                throw new InvalidArgumentException("Invalid IPv6 WireGuard Endpoint '{$endpoint}'.", 422);
            }
            $ip = $m[1];
            $port = (int)$m[2];
            if (@inet_pton($ip) === false || !str_contains($ip, ':')) {
                throw new InvalidArgumentException("Invalid IPv6 address in Endpoint '{$endpoint}'.", 422);
            }
            if ($port < 1 || $port > 65535) {
                throw new InvalidArgumentException("WireGuard Endpoint port must be 1..65535; got {$port}.", 422);
            }
            return "[{$ip}]:{$port}";
        }

        $colonPos = strrpos($endpoint, ':');
        if ($colonPos === false) {
            throw new InvalidArgumentException("WireGuard Endpoint must include ':port' (got '{$endpoint}').", 422);
        }
        $host = substr($endpoint, 0, $colonPos);
        $portStr = substr($endpoint, $colonPos + 1);
        if ($host === '' || !ctype_digit($portStr)) {
            throw new InvalidArgumentException("Invalid WireGuard Endpoint '{$endpoint}'.", 422);
        }
        $port = (int)$portStr;
        if ($port < 1 || $port > 65535) {
            throw new InvalidArgumentException("WireGuard Endpoint port must be 1..65535; got {$port}.", 422);
        }

        $isIpv4 = filter_var($host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false;
        $isHost = preg_match('/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/', $host) === 1;
        if (!$isIpv4 && !$isHost) {
            throw new InvalidArgumentException("Invalid hostname or IP in WireGuard Endpoint '{$endpoint}'.", 422);
        }

        return "{$host}:{$port}";
    }

    /**
     * Normalize and strictly validate a list of DNS server IPs (accepts comma/newline string or array).
     *
     * @param string|list<string> $input
     * @return list<string>
     */
    public static function parseDnsServersList(string|array $input): array
    {
        $tokens = self::tokenizeListInput($input);
        $out = [];
        foreach ($tokens as $tok) {
            if (@inet_pton($tok) === false) {
                throw new InvalidArgumentException("Invalid DNS server IP '{$tok}'.", 422);
            }
            if (!in_array($tok, $out, true)) {
                $out[] = $tok;
            }
        }
        return $out;
    }

    /**
     * Normalize and strictly validate a list of domains (accepts comma/newline/whitespace string or array).
     *
     * @param string|list<string> $input
     * @return list<string>
     */
    public static function parseDomainsList(string|array $input): array
    {
        $tokens = self::tokenizeListInput($input);
        $out = [];

        foreach ($tokens as $raw) {
            $domain = strtolower(trim($raw));
            // Strip optional wildcard prefix (`*.example.com`) and trailing FQDN dot (`example.com.`)
            if (str_starts_with($domain, '*.')) {
                $domain = substr($domain, 2);
            }
            $domain = rtrim($domain, '.');

            if ($domain === '' || strlen($domain) > 253) {
                throw new InvalidArgumentException("Invalid domain name '{$raw}'.", 422);
            }
            if (!str_contains($domain, '.')) {
                throw new InvalidArgumentException("Domain '{$raw}' must be a fully qualified domain name.", 422);
            }
            if (filter_var($domain, FILTER_VALIDATE_IP) !== false) {
                throw new InvalidArgumentException("'{$raw}' is an IP address; add IP ranges in the CIDRs field instead.", 422);
            }
            if (preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/', $domain) !== 1) {
                throw new InvalidArgumentException("Invalid domain name '{$raw}'.", 422);
            }
            if (!in_array($domain, $out, true)) {
                $out[] = $domain;
            }
        }

        return $out;
    }

    /**
     * Normalize and strictly validate a list of IPv4/IPv6 CIDRs (bare IPs auto-normalize to `/32` or `/128`).
     *
     * @param string|list<string> $input
     * @return list<string>
     */
    public static function parseCidrsList(string|array $input): array
    {
        $tokens = self::tokenizeListInput($input);
        $out = [];

        foreach ($tokens as $raw) {
            $entry = trim($raw);
            if (!str_contains($entry, '/')) {
                $packed = @inet_pton($entry);
                if (!is_string($packed)) {
                    throw new InvalidArgumentException("Invalid CIDR or IP address '{$raw}'.", 422);
                }
                $entry .= strlen($packed) === 4 ? '/32' : '/128';
            }

            if (!WireGuardKeygen::isValidCidr($entry)) {
                throw new InvalidArgumentException("Invalid CIDR '{$raw}'.", 422);
            }

            if (!in_array($entry, $out, true)) {
                $out[] = $entry;
            }
        }

        return $out;
    }

    /**
     * Parse `[Interface] Address` (supporting comma-separated IPv4/IPv6 entries) and return the primary CIDR.
     */
    private static function parsePrimaryAddressCidr(string $rawAddress): string
    {
        $entries = self::tokenizeListInput($rawAddress);
        if ($entries === []) {
            throw new InvalidArgumentException('WireGuard config is missing [Interface] Address.', 422);
        }

        $firstValid = null;
        $firstIpv4 = null;

        foreach ($entries as $entry) {
            $cidr = $entry;
            if (!str_contains($cidr, '/')) {
                $packed = @inet_pton($cidr);
                if (!is_string($packed)) {
                    throw new InvalidArgumentException("Invalid [Interface] Address '{$entry}'.", 422);
                }
                $cidr .= strlen($packed) === 4 ? '/32' : '/128';
            }
            if (!WireGuardKeygen::isValidCidr($cidr)) {
                throw new InvalidArgumentException("Invalid [Interface] Address CIDR '{$entry}'.", 422);
            }
            if ($firstValid === null) {
                $firstValid = $cidr;
            }
            if ($firstIpv4 === null && !str_contains($cidr, ':')) {
                $firstIpv4 = $cidr;
            }
        }

        return $firstIpv4 ?? (string)$firstValid;
    }

    /**
     * @param string|list<string> $input
     * @return list<string>
     */
    private static function tokenizeListInput(string|array $input): array
    {
        $rawItems = is_array($input)
            ? $input
            : (preg_split('/[\s,;]+/', $input) ?: []);

        $tokens = [];
        foreach ($rawItems as $item) {
            $clean = trim((string)$item);
            if ($clean !== '') {
                $tokens[] = $clean;
            }
        }
        return $tokens;
    }
}
