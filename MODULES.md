# Walkabout First-Party Modules

Walkabout Core starts blank by design. Install only the modules you need from `registry.json` using the `walkabout` CLI, or build your own extensions under `extensions/<slug>/` using [docs/EXTENSIONS.md](docs/EXTENSIONS.md).

All first-party public modules below are dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).

---

## Available Modules (`v0.1.0`)

| Module | Category | Prerequisites | Setup Command | Summary |
| :--- | :--- | :--- | :--- | :--- |
| **`bunyip-dns`** | Infrastructure | [`bunyip-dns`](https://github.com/gtfostudios/bunyip-dns) daemon | `walkabout bunyip-dns setup` | Live DNS query log, blocklists, local DNS records, and DHCP device management. |
| **`chat`** | Communications | [`cooee`](https://github.com/gtfostudios/cooee) signaling relay; optional Cloudflare TURN or `coturn` for voice/video | `walkabout chat setup-cooee` / `setup-cloudflare` | Direct messaging, group chats, and WebRTC voice/video calls with neutral `EventBus` hooks. |
| **`friends`** | Social | None (Core only) | None | Friend requests, user blocks, and social connections; integrates with `chat` when installed. |
| **`reader`** | Productivity | [`tucker`](https://github.com/gtfostudios/tucker) Rust feed CLI | `walkabout reader status` | RSS, Atom, and JSON feed reader powered by the SSRF-safe `tucker` parser (`walkabout reader fetch <url>`). |
| **`vpn`** | Security | `qrencode`, companion WireGuard VPN daemon | `walkabout vpn setup` | Self-service WireGuard VPN peer provisioning with QR codes. |
| **`web-analytics`** | Infrastructure | Cloudflare Analytics Read API token | `walkabout web-analytics setup` | Cookie-free traffic, cache hit ratio, and threat metrics via Cloudflare GraphQL Analytics. |
| **`example`** | Reference | None (Core only) | None | Minimal starter extension demonstrating `manifest.json`, `EventBus` hooks, and dynamic CLI commands. |

---

## Managing Modules via CLI

```bash
# Browse available modules and their prerequisites
walkabout module search

# Install a module (copies into extensions/<slug>/ and runs its migrations)
walkabout module install bunyip-dns

# List installed modules and check which provide CLI commands
walkabout module list

# Enable, disable, or uninstall a module
walkabout module disable reader
walkabout module enable reader
walkabout module remove reader
```

## Database Isolation

Every module that stores data owns its own tables under `modules/<slug>/migrations/` (both `*.sqlite.sql` and `*.mysql.sql`) and tracks them per `extension_slug` in the `migrations` table. Modules never alter Walkabout Core tables or another module's tables.
