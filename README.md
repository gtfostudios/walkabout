# Walkabout

A fast, lightweight, modular PHP 8.3+ web framework and admin shell built for low-memory hardware, from Raspberry Pis and old laptops to desktops and small VPS boxes.

Walkabout ships as a minimal core paired with a zero-unsafe Rust CLI (`walkabout`) and optional Rust companion services (`dropbear-httpd`, `bunyip-dns`, `sinbin`, `cooee`, `tucker`). No Docker required, no heavy framework bloat, and built around strict security defaults, low RAM usage, and RFC compliance.

**Current status:** Pre-1.0 (`v0.3.0`) | **Core License:** Source-Available Non-Commercial (`LICENSE-CORE`) | **Extensions, SDK & Configs:** Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE)

[Install](INSTALL.md) | [Modules](MODULES.md) | [CLI Commands](COMMANDS.md) | [Extensions](docs/EXTENSIONS.md) | [Benchmarks](BENCHMARKS.md) | [Testing](TESTING.md) | [SDK Stubs](stubs/walkabout-sdk.php) | [AI Agent Guide](AGENTS.md) | [Security](SECURITY.md) | [Roadmap](TODO.md) | [Changelog](CHANGELOG.md)

---

## Built for Real Hardware (Not Just 8 GB Cloud VMs)

Most self-hosted stacks assume you have 4 GB of spare RAM and a container orchestrator to babysit. We built Walkabout and its companion suite to run smoothly on hardware people already own, from an old laptop or spare desktop to a Raspberry Pi or small VPS:

- **Walkabout (`walkabout-core.phar` + `walkabout` CLI):** Minimal PHP 8.5 core (~16 tables on SQLite WAL or MariaDB), atomic one-step updates with pre-swap smoke tests and instant rollback, and opt-in modules for DNS, chat, RSS reading, VPN, and web analytics.
- **[dropbear-httpd](https://github.com/gtfostudios/dropbear-httpd):** Zero-unsafe Rust web server (`#![forbid(unsafe_code)]`) reading Apache 2.4 configs and `.htaccess` rules, with HTTP/1.1, HTTP/2, and HTTP/3 support in ~20 MiB of RAM, strict RFC 9112/3986 parsing, and active tracking against upstream HTTP and Apache CVEs.
- **[bunyip-dns](https://github.com/gtfostudios/bunyip-dns):** Single Rust binary combining a recursive DNSSEC resolver, blocklist engine, split-horizon local DNS, DoT/DoH transport, DHCPv4 server, and Pi-hole v6 API.
- **[sinbin](https://github.com/gtfostudios/sinbin):** Rootless Rust intrusion-ban daemon reading logs and `journald`, enforcing timed kernel `nftables` bans backed by SQLite.
- **[cooee](https://github.com/gtfostudios/cooee):** Lightweight Rust WebSocket, SSE, WebRTC signaling, and async push relay for live chat and calls.
- **[tucker](https://github.com/gtfostudios/tucker):** Fast, SSRF-safe Rust CLI for fetching and parsing RSS 2.0, Atom, and JSON Feeds into structured JSON.

Pick the whole suite or install just one piece (for example, Walkabout Core plus the `bunyip-dns` UI). Every service stays small, respects standard configs and RFCs, and keeps your data in plain local files you control.

*(One honest trade-off: `dropbear-httpd`, `bunyip-dns`, `sinbin`, `cooee`, `tucker`, and all Walkabout extensions, SDK stubs, and deploy configs are dual-licensed MIT or Apache-2.0; Walkabout Core itself uses a source-available non-commercial license.)*

---

## Directory Layout on Disk

```text
/var/www/walkabout/
  current -> releases/0.1.0/   # Atomic release symlink (walkabout-core.phar + public/index.php)
  releases/                    # Previous releases kept for instant rollback
  config/config.php            # Your local config (mode 0640, untouched by updates)
  extensions/<slug>/           # Installed public or custom modules
  storage/                     # SQLite database, pre-update snapshots, logs, locks
```

## Quickstart

Prebuilt Debian/Ubuntu (`.deb`), Fedora/RHEL (`.rpm`), and portable Windows (`x86_64` `.zip`) packages are published on [GitHub Releases](https://github.com/gtfostudios/walkabout/releases).

```bash
# 1. Inspect environment (PHP 8.3+, web server, scheduler, companion services)
walkabout doctor

# 2. Browse and install first-party modules (with automatic OS dependency provisioning)
walkabout module search
sudo walkabout module install bunyip-dns --with-deps

# 3. Create an admin user without putting the password in shell argv
printf '%s' 'strong-passphrase' | walkabout user add admin admin@example.com --password-stdin --admin
```

See [INSTALL.md](INSTALL.md) for full setup and [docs/EXTENSIONS.md](docs/EXTENSIONS.md) to build your own module (or point your AI coding assistant at [AGENTS.md](AGENTS.md) and [stubs/walkabout-sdk.php](stubs/walkabout-sdk.php)).
