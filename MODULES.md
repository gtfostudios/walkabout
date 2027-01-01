# Walkabout First-Party Modules

Walkabout Core starts blank by design. Every module is opt-in and default-deny (only administrators have access until you grant privileges to other users from the module's Access panel). Install only what you need during `sudo walkabout init`, from the CLI, or by browsing **Modules -> Available** at `/admin/modules`.

All first-party public modules below are dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).

---

## Stable Modules (`modules-v0.2.2`)

All six first-party public modules are stable and appear by default in `walkabout init`, `walkabout module search`, and `/admin/modules?tab=available`.

| Module | Version | Category | Prerequisites | Setup Command | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`vpn`** | `0.2.0` | Security | [`walkabout-vpn`](https://github.com/gtfostudios/walkabout-vpn) daemon (local Unix socket / Windows Named Pipe, or remote HA HTTPS gateways) | `walkabout vpn setup` | Self-service WireGuard VPN peer provisioning with pure-PHP SVG QR codes, Android Auto split-tunnel presets, multi-gateway HA fan-out, and automatic revocation on user/access removal. |
| **`bunyip-dns`** | `0.2.0` | Infrastructure | [`bunyip-dns`](https://github.com/gtfostudios/bunyip-dns) daemon (standalone local node or remote Primary + Secondary HA nodes) | `walkabout bunyip-dns setup` | Live HA DNS query log, ad-blocking controls, blocklists, allow/deny rules, local DNS & CNAME records, DHCP leases/reservations, and automatic `vpn.peers_changed` WireGuard host sync. |
| **`web-analytics`** | `0.2.0` | Infrastructure | Cloudflare Analytics Read API token | `walkabout web-analytics setup` | Cookie-free traffic, bandwidth, cache hit ratio, country breakdown, and threat metrics powered by Cloudflare GraphQL Analytics with encrypted token storage. |
| **`friends`** | `0.2.0` | Social | None (Core only) | None | Friend requests, accepted contacts, user search, and bidirectional user blocking that integrates with `chat` when installed. |
| **`reader`** | `0.2.0` | Productivity | Optional [`tucker`](https://github.com/gtfostudios/tucker) Rust feed CLI (falls back to built-in SSRF-safe PHP fetcher) | `walkabout reader status` | RSS 2.0, Atom, and JSON Feed reader with folders, unread counts, starred items, OPML import/export, and scheduled feed polling. |
| **`chat`** | `0.2.0` | Communications | Optional [`cooee`](https://github.com/gtfostudios/cooee) signaling relay (falls back to HTTP polling) and optional TURN for voice/video | `walkabout chat setup-cooee` | Direct messaging, group chats, message reactions, and WebRTC voice/video calling with neutral `EventBus` hooks for companion extensions. |

A minimal starter template is also included in `modules/example/` for extension authors. Future in-progress modules use `"status": "preview"` and can be inspected with `walkabout module search --include-preview`.

---

## Managing Modules via CLI

```bash
# Browse stable modules (add --include-preview to include preview modules)
walkabout module search

# Inspect a module's version, prerequisites, and install origin
walkabout module info bunyip-dns

# Install a module (downloads SHA-256 verified tarball and runs migrations)
# Add --with-deps when hosting the companion daemon on the same machine
sudo walkabout module install bunyip-dns
sudo walkabout module install vpn --with-deps

# List installed modules and update a module from the registry
walkabout module list
sudo walkabout module update bunyip-dns

# 4-tier lifecycle: disable, remove (keeps tables), remove --purge (backs up & drops tables), or deprovision OS deps
sudo walkabout module disable bunyip-dns
sudo walkabout module enable bunyip-dns
sudo walkabout module remove bunyip-dns
sudo walkabout module remove bunyip-dns --purge
sudo walkabout module deprovision vpn
```

## Database Isolation

Every module that stores data owns its own tables under `modules/<slug>/migrations/` (`*.dinky.sql`, `*.sqlite.sql`, and `*.mysql.sql`) and tracks them per `extension_slug` in the `migrations` table. Modules never alter Walkabout Core tables or another module's tables, and removing a module never touches Core tables.
