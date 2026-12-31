# Installing Walkabout

Walkabout runs on Linux with PHP 8.3+ (PHP 8.4/8.5 recommended) and either [dropbear-httpd](https://github.com/gtfostudios/dropbear-httpd) (recommended) or Apache HTTP Server 2.4.

## Prerequisites

- Linux (x86_64 or ARM64)
- PHP 8.3+ with `pdo_sqlite` (default) or `pdo_mysql` (MariaDB) - installed automatically by `scripts/install.sh --auto-install` on Ubuntu, Debian 13+, Fedora, and Alpine
- `dropbear-httpd` (recommended, ~20 MiB RAM, native HTTP/3) or Apache 2.4
- Optional: `cloudflared` if exposing Walkabout via Cloudflare Tunnel

## Quick Install (APT - Recommended on Ubuntu/Debian)

```bash
# Install Walkabout Core CLI, sealed PHAR, unified scheduler timer, and dropbear-httpd
sudo apt-get update
sudo apt-get install -y dropbear-httpd walkabout

# Verify your environment and built-in scheduled tasks
sudo -u walkabout WALKABOUT_ROOT=/var/www/walkabout walkabout doctor
sudo -u walkabout WALKABOUT_ROOT=/var/www/walkabout walkabout schedule list

# Create your first admin account (password read from STDIN)
printf '%s' 'strong-passphrase' | sudo -u walkabout WALKABOUT_ROOT=/var/www/walkabout walkabout user add admin admin@example.com --password-stdin --admin
```

## Script Install (Any Linux Distro)

```bash
# Clone and run the installer (auto-installs PHP 8.3+, walkabout CLI, walkabout-core.phar, and dropbear-httpd)
git clone https://github.com/gtfostudios/walkabout.git
cd walkabout
sudo bash scripts/install.sh /var/www/walkabout

# Verify your environment
WALKABOUT_ROOT=/var/www/walkabout walkabout doctor
```

## Web Server Configuration

1. Install the isolated PHP 8.5-FPM pool from [deploy/php-fpm/walkabout.conf](deploy/php-fpm/walkabout.conf) to `/etc/php/8.5/fpm/pool.d/walkabout.conf` and reload `php8.5-fpm`.
2. **Recommended (`dropbear-httpd`):** Copy [deploy/dropbear-httpd/walkabout.conf](deploy/dropbear-httpd/walkabout.conf) into `/etc/dropbear-httpd/sites-enabled/` and reload `dropbear-httpd`.
3. **Fallback (Apache 2.4):** Copy [deploy/apache2/walkabout.conf](deploy/apache2/walkabout.conf) into `/etc/apache2/sites-available/`, enable it with `a2ensite walkabout`, and reload `apache2`.

## Atomic Updates and Rollback

```bash
# Apply a downloaded core release atomically (never touches config/, storage/, or extensions/)
WALKABOUT_ROOT=/var/www/walkabout walkabout update --from ./walkabout-core.phar --version 0.1.1

# Instant rollback to the previous release
WALKABOUT_ROOT=/var/www/walkabout walkabout rollback
```
