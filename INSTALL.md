# Installing Walkabout

Walkabout runs on Linux (x86_64 and ARM64) with PHP 8.3+ (PHP 8.5 recommended) and either [dropbear-httpd](https://github.com/gtfostudios/dropbear-httpd) (recommended) or Apache HTTP Server 2.4. Portable Windows `x86_64` bundles are also published on [GitHub Releases](https://github.com/gtfostudios/walkabout/releases).

## Prerequisites

- Linux (`x86_64` or `arm64`) or Windows (`x86_64`)
- PHP 8.3+ (PHP 8.5 recommended) with `phar`, `pdo`, `curl`, and `mbstring`
- Database engine: **DinkyDB** (default, native `dinkydb` server or embedded FFI), **SQLite** (`pdo_sqlite`, WAL + STRICT mode), or **MariaDB / MySQL** (`pdo_mysql`)
- Web server: `dropbear-httpd` (recommended, ~20 MiB RAM, native HTTP/3) or Apache 2.4
- Optional: `cloudflared` if exposing Walkabout via Cloudflare Tunnel

## Quick Install via APT (Recommended on Debian / Ubuntu)

Add the signed GTFO Studios APT repository once:

```bash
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
```

Install Walkabout Core (CLI, sealed `walkabout-core.phar`, compiled UI assets, unified scheduler timer) and `dropbear-httpd`:

```bash
sudo apt-get update
sudo apt-get install -y dropbear-httpd walkabout
```

Run the interactive onboarding wizard from any directory (the `walkabout` CLI auto-discovers `/var/www/walkabout` and drops privileges to the `walkabout` service user automatically):

```bash
sudo walkabout init
```

During `walkabout init`, you will:

1. Enter your site name, public URL, and admin handle (handle-only username, never an email address).
2. Choose your database engine (**DinkyDB** default, **SQLite**, or **MariaDB / MySQL**).
3. Configure Google Sign-In OAuth 2.0 (with clickable OSC 8 terminal links to Google Auth Platform, exact redirect URI reminders, `client_secret_*.json` import, and immediate immutable `google_sub` verification and lock-in).
4. Optionally pick which stable first-party modules to install right away (`vpn`, `bunyip-dns`), choosing either remote-only mode (connecting to companion daemons on other hosts) or local dependency installation (`--with-deps`).

For unattended installs, `walkabout init` also accepts non-interactive flags (`--db-driver`, `--modules <csv>`, `--no-modules`, and database connection flags).

Verify your installation and scheduled tasks at any time:

```bash
sudo walkabout doctor
sudo walkabout schedule list
```

## Switching Database Engines Later

If you start on SQLite or MariaDB and want to switch engines later (for example, moving from SQLite to DinkyDB), run the built-in engine migrator:

```bash
sudo walkabout db migrate-engine --to dinkydb
# Supported targets: dinkydb | sqlite | mysql
```

The migrator creates a pre-migration backup, copies rows in foreign-key order while preserving explicit IDs, checks exact per-table row counts, and swaps only the `db` section of `config/config.php` atomically without touching `app.secret_key`.

## Script Install (Other Linux Distros)

```bash
git clone https://github.com/gtfostudios/walkabout.git
cd walkabout
sudo bash scripts/install.sh /var/www/walkabout

sudo walkabout init
sudo walkabout doctor
```

## Web Server Configuration

1. Install the isolated PHP 8.5-FPM pool from [deploy/php-fpm/walkabout.conf](deploy/php-fpm/walkabout.conf) to `/etc/php/8.5/fpm/pool.d/walkabout.conf` and reload `php8.5-fpm`. (The Debian package configures this pool and `open_basedir` automatically.)
2. **Recommended (`dropbear-httpd`):** Copy [deploy/dropbear-httpd/walkabout.conf](deploy/dropbear-httpd/walkabout.conf) into `/etc/dropbear-httpd/sites-enabled/` and reload `dropbear-httpd`.
3. **Fallback (Apache 2.4):** Copy [deploy/apache2/walkabout.conf](deploy/apache2/walkabout.conf) into `/etc/apache2/sites-available/`, enable it with `a2ensite walkabout`, and reload `apache2`.

## Upgrades and Rollback

When installed via APT, upgrades replace `walkabout-core.phar` and `public/` atomically and run pending migrations without touching `config/`, `storage/`, or `extensions/`:

```bash
sudo apt-get update
sudo apt-get install -y --only-upgrade walkabout
```

For manual `.phar` updates or instant rollback to the previous release:

```bash
sudo walkabout update --from ./walkabout-core.phar --version 0.5.8
sudo walkabout rollback
```
