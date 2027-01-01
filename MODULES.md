# Walkabout First-Party Modules

Walkabout Core starts blank by design. Every module is opt-in and default-deny (only administrators have access until you grant privileges to other users from the module's Access panel). Install only what you need during `sudo walkabout init`, from the CLI, or by browsing **Modules -> Available** at `/admin/modules`.

All first-party public modules below are dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).

---

## Stable Modules (`modules-v0.2.1`)

Stable modules appear by default in `walkabout init`, `walkabout module search`, and `/admin/modules?tab=available`.

| Module | Version | Category | Prerequisites | Setup Command | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`vpn`** | `0.2.0` | Security | [`walkabout-vpn`](https://github.com/gtfostudios/walkabout-vpn) daemon (local Unix socket / Windows Named Pipe, or remote HA HTTPS gateways) | `walkabout vpn setup` | Self-service WireGuard VPN peer provisioning with pure-PHP SVG QR codes, Android Auto split-tunnel presets, multi-gateway HA fan-out, and automatic revocation on user/access removal. |
| **`bunyip-dns`** | `0.2.0` | Infrastructure | [`bunyip-dns`](https://github.com/gtfostudios/bunyip-dns) daemon (standalone local node or remote Primary + Secondary HA nodes) | `walkabout bunyip-dns setup` | Live HA DNS query log, ad-blocking controls, blocklists, allow/deny rules, local DNS & CNAME records, DHCP leases/reservations, and automatic `vpn.peers_changed` WireGuard host sync. |

---

## Preview Modules (In Progress)

Preview modules are hidden from default search output until their full Option 3 UI and end-to-end verification are complete. Inspect them anytime with `walkabout module search --include-preview`.

| Module | Category | Prerequisites | Summary |
| :--- | :--- | :--- | :--- |
| **`chat`** | Communications | [`cooee`](https://github.com/gtfostudios/cooee) signaling relay; optional TURN for voice/video | Direct messaging, group chats, and WebRTC voice/video calls with neutral `EventBus` hooks. |
| **`friends`** | Social | None (Core only) | Friend requests, user blocks, and social connections; integrates with `chat` when installed. |
| **`reader`** | Productivity | [`tucker`](https://github.com/gtfostudios/tucker) Rust feed CLI | RSS, Atom, and JSON feed reader powered by the SSRF-safe `tucker` parser. |
| **`web-analytics`** | Infrastructure | Cloudflare Analytics Read API token | Cookie-free traffic, cache hit ratio, and threat metrics via Cloudflare GraphQL Analytics. |

A minimal starter template is also included in `modules/example/` for extension authors.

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
