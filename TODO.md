# Roadmap (`TODO.md`)

## Shipped (`v0.1.0` to `v0.5.8` & `modules-v0.2.1`)
- Walkabout Core multi-engine runtime supporting **DinkyDB (default)**, **SQLite WAL**, and **MariaDB/MySQL**, plus `walkabout db migrate-engine` for atomic engine switches.
- Sealed `walkabout-core.phar` + compiled UI asset bundle, atomic `update`/`rollback`, signed APT repository (`https://apt.gtfostudios.com`), `.rpm` packages, and portable Windows `x86_64` bundles.
- Terminal-first onboarding (`walkabout init`) with Google Sign-In OAuth lock-in, OSC 8 clickable links, handle-only usernames, and an opt-in stable module picker.
- Decoupled module lifecycle (`extensions-state.json`, SHA-256 verified GitHub Release module tarballs, `status: stable|preview` gating, cross-OS dependency provisioner, 4-tier safe removal, and `/admin/modules` Available tab).
- Option 3 Walkabout UI SDK Core Admin panels (`User Directory`, `Active Sessions`, `Identity & SSO`, `Modules`, `Module Access & Privileges`, `Site Settings`) with strict `walkabout sdk check` guardrails and stdio `walkabout mcp` server.
- First-party **stable** modules: **`vpn` (`0.2.0`)** (with standalone `walkabout-vpn` HA daemon and pure-PHP SVG QR codes) and **`bunyip-dns` (`0.2.0`)** (multi-node HA DNS/DHCP console with `vpn.peers_changed` host sync).

## Next Up
- Rebuild and promote the 4 remaining public `preview` modules to `stable` one by one with full Option 3 Walkabout SDK UIs and automated verification:
  - `web-analytics` (Cloudflare GraphQL traffic & cache metrics)
  - `chat` (human messaging + WebRTC calls via `cooee`, zero AI)
  - `friends` (friend requests, blocks, and `chat` integration)
  - `reader` (RSS/Atom/JSON feed reader via `tucker`)
- Add direct signed release channel fetching inside `walkabout update --channel=stable` for non-APT hosts.
- Polish Windows Service installation and unprivileged upgrade ergonomics for `walkabout` and `walkabout-vpn`.

## Out of Scope for Public Core
- Personal household modules, private AI personas, and studio-internal operations tools remain private extensions outside the public repository.
