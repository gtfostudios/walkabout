# Walkabout

A fast, lightweight, modular PHP 8.3+ web framework and admin shell built for low-memory hardware, from Raspberry Pis and old laptops to desktops and small VPS boxes.

Walkabout ships as a minimal core paired with a zero-unsafe Rust CLI (`walkabout`) and optional Rust companion services (`dropbear-httpd`, `walkabout-vpn`, `bunyip-dns`, `sinbin`, `cooee`, `tucker`). No Docker required, no heavy framework bloat, and built around strict security defaults, low RAM usage, and RFC compliance.

**Current status:** Pre-1.0 (`v0.5.8`) | **Core License:** Source-Available Non-Commercial (`LICENSE-CORE`) | **Extensions, SDK & Configs:** Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE)

[Install](INSTALL.md) | [Modules](MODULES.md) | [CLI Commands](COMMANDS.md) | [Extensions](docs/EXTENSIONS.md) | [Benchmarks](BENCHMARKS.md) | [Testing](TESTING.md) | [SDK Stubs](stubs/walkabout-sdk.php) | [AI Agent Guide](AGENTS.md) | [Security](SECURITY.md) | [Roadmap](TODO.md) | [Changelog](CHANGELOG.md)

---

## Built for Real Hardware (Not Just 8 GB Cloud VMs)

Most self-hosted stacks assume you have 4 GB of spare RAM and a container orchestrator to babysit. We built Walkabout and its companion suite to run smoothly on hardware people already own, from an old laptop or spare desktop to a Raspberry Pi or small VPS:

- **Walkabout (`walkabout-core.phar` + `walkabout` CLI):** Minimal PHP 8.3+ core (PHP 8.5 recommended) supporting DinkyDB (default), SQLite WAL, and MariaDB/MySQL, with atomic one-step updates, instant rollback, Google Sign-In lock-in, default-deny module access control, and opt-in first-party modules.
- **[dropbear-httpd](https://github.com/gtfostudios/dropbear-httpd):** Zero-unsafe Rust web server (`#![forbid(unsafe_code)]`) reading Apache 2.4 configs and `.htaccess` rules, with HTTP/1.1, HTTP/2, and HTTP/3 support in ~20 MiB of RAM, strict RFC 9112/3986 parsing, and active tracking against upstream HTTP and Apache CVEs.
- **[walkabout-vpn](https://github.com/gtfostudios/walkabout-vpn):** Standalone, non-destructive WireGuard control daemon (Linux Unix socket, Windows Named Pipe, and optional TLS remote HTTPS for multi-gateway HA) that adopts existing `wg0.conf` setups without dropping active tunnels.
- **[bunyip-dns](https://github.com/gtfostudios/bunyip-dns):** Single Rust binary combining a recursive DNSSEC resolver, blocklist engine, split-horizon local DNS, DoT/DoH transport, DHCPv4 server, and Pi-hole v6 compatible API.
- **[sinbin](https://github.com/gtfostudios/sinbin):** Rootless Rust intrusion-ban daemon reading logs and `journald`, enforcing timed kernel `nftables` bans backed by SQLite.
- **[cooee](https://github.com/gtfostudios/cooee):** Lightweight Rust WebSocket, SSE, WebRTC signaling, and async push relay for live chat and calls.
- **[tucker](https://github.com/gtfostudios/tucker):** Fast, SSRF-safe Rust CLI for fetching and parsing RSS 2.0, Atom, and JSON Feeds into structured JSON.

Walkabout Core starts blank on purpose. Pick the whole suite or install just the modules you want (for example, Walkabout Core plus `vpn` and `bunyip-dns`). Every service stays small, respects standard configs and RFCs, and keeps your data in local files you control.

*(One honest trade-off: `dropbear-httpd`, `walkabout-vpn`, `bunyip-dns`, `sinbin`, `cooee`, `tucker`, and all Walkabout extensions, SDK stubs, and deploy configs are dual-licensed MIT or Apache-2.0; Walkabout Core itself uses a source-available non-commercial license.)*

---

## Directory Layout on Disk

```text
/var/www/walkabout/
  current -> releases/0.5.8/   # Atomic release symlink (walkabout-core.phar + public/)
  releases/                    # Previous releases kept for instant rollback
  config/config.php            # Your local config (mode 0640, untouched by updates)
  config/extensions-state.json # Instance-owned enabled/disabled module state
  extensions/<slug>/           # Installed public or custom modules
  storage/                     # Database files, pre-update snapshots, logs, locks
```

## Quickstart (Debian / Ubuntu APT)

Prebuilt Debian/Ubuntu (`.deb`), Fedora/RHEL (`.rpm`), and portable Windows (`x86_64` `.zip`) packages are published on [GitHub Releases](https://github.com/gtfostudios/walkabout/releases) and the signed APT repository at `https://apt.gtfostudios.com`.

```bash
# 1. Add the signed GTFO Studios APT repository
sudo install -d -m 0755 /usr/share/keyrings
curl -fsSL https://apt.gtfostudios.com/gtfo-archive-keyring.gpg \
  | sudo tee /usr/share/keyrings/gtfo-archive-keyring.gpg >/dev/null
cat <<'EOF' | sudo tee /etc/apt/sources.list.d/gtfo.sources >/dev/null
Types: deb
URIs: https://apt.gtfostudios.com/
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/gtfo-archive-keyring.gpg
EOF

# 2. Install Walkabout Core and dropbear-httpd
sudo apt-get update
sudo apt-get install -y dropbear-httpd walkabout

# 3. Run the interactive onboarding wizard
#    (chooses DinkyDB / SQLite / MariaDB, sets up Google Sign-In lock-in,
#     and lets you opt in to stable modules like vpn or bunyip-dns)
sudo walkabout init
```

You can also browse and add modules at any time from the terminal or from `/admin/modules`:

```bash
# List stable first-party modules (add --include-preview to inspect in-progress modules)
walkabout module search

# Install a module (add --with-deps when hosting the companion daemon locally)
sudo walkabout module install vpn
sudo walkabout module install bunyip-dns
```

See [INSTALL.md](INSTALL.md) for full setup (including database engine migration via `walkabout db migrate-engine`) and [docs/EXTENSIONS.md](docs/EXTENSIONS.md) to build your own module (or point your AI coding assistant at [AGENTS.md](AGENTS.md) and [stubs/walkabout-sdk.php](stubs/walkabout-sdk.php)).
