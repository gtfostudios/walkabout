# Roadmap (`TODO.md`)

## Shipped (`v0.1.0` to `v0.5.8` & `modules-v0.2.2`)
- Walkabout Core multi-engine runtime supporting **DinkyDB (default)**, **SQLite WAL**, and **MariaDB/MySQL**, plus `walkabout db migrate-engine` for atomic engine switches.
- Sealed `walkabout-core.phar` + compiled UI asset bundle, atomic `update`/`rollback`, signed APT repository (`https://apt.gtfostudios.com`), `.rpm` packages, and portable Windows `x86_64` bundles.
- Terminal-first onboarding (`walkabout init`) with Google Sign-In OAuth lock-in, OSC 8 clickable links, handle-only usernames, and an opt-in stable module picker.
- Decoupled module lifecycle (`extensions-state.json`, SHA-256 verified GitHub Release module tarballs, `status: stable|preview` gating, cross-OS dependency provisioner, 4-tier safe removal, and `/admin/modules` Available tab).
- Option 3 Walkabout UI SDK Core Admin panels (`User Directory`, `Active Sessions`, `Identity & SSO`, `Modules`, `Module Access & Privileges`, `Site Settings`) with strict `walkabout sdk check` guardrails and stdio `walkabout mcp` server.
- All six first-party **stable** modules (`0.2.0`): **`vpn`** (WireGuard HA daemon + pure-PHP SVG QR codes), **`bunyip-dns`** (multi-node HA DNS/DHCP console + `vpn.peers_changed` sync), **`web-analytics`** (Cloudflare GraphQL traffic & cache metrics), **`friends`** (friend requests & user blocks), **`reader`** (RSS/Atom/JSON feed reader via `tucker` or PHP fallback), and **`chat`** (direct/group messaging + WebRTC calls via `cooee` with neutral `EventBus` hooks).

## Next Up
- Add direct signed release channel fetching inside `walkabout update --channel=stable` for non-APT hosts.
- Polish Windows Service installation and unprivileged upgrade ergonomics for `walkabout` and `walkabout-vpn`.

## Out of Scope for Public Core
- Personal household modules, private AI personas, and studio-internal operations tools remain private extensions outside the public repository.
