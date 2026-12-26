#!/usr/bin/env bash
set -euo pipefail

# Walkabout Linux Installer (prefers dropbear-httpd, supports Apache 2.4).
# Safe to re-run; never overwrites existing config/config.php.

TARGET="${1:-/var/www/walkabout}"
WA_USER="walkabout"

echo "=== Walkabout Installer ==="
echo "Target directory: ${TARGET}"

# 1. Verify PHP >= 8.3 and required extensions
if ! command -v php >/dev/null 2>&1; then
    echo "ERROR: PHP 8.3+ is required (php-cli, php-fpm, php-sqlite3 or php-mysql)." >&2
    exit 1
fi
PHP_VER="$(php -r 'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION;')"
if ! php -r 'exit(version_compare(PHP_VERSION, "8.3.0", ">=") ? 0 : 1);'; then
    echo "ERROR: PHP 8.3+ required, found PHP ${PHP_VER}." >&2
    exit 1
fi
for ext in pdo phar zlib; do
    if ! php -m | grep -iq "^${ext}$"; then
        echo "ERROR: Missing required PHP extension: ${ext}" >&2
        exit 1
    fi
done
echo "PHP ${PHP_VER} and core extensions verified."

# 2. Create dedicated unprivileged system user if running as root
if [ "$(id -u)" -eq 0 ] && ! id -u "${WA_USER}" >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin "${WA_USER}"
    echo "Created system user '${WA_USER}'."
fi

# 3. Create hardened directory layout + managed-release sentinel
mkdir -p "${TARGET}"/{config,extensions,releases,storage,storage/locks}
touch "${TARGET}/.walkabout-managed-release"

if [ "$(id -u)" -eq 0 ]; then
    chown -R "${WA_USER}:${WA_USER}" "${TARGET}"
    chmod 0750 "${TARGET}" "${TARGET}/config" "${TARGET}/extensions" "${TARGET}/releases" "${TARGET}/storage" "${TARGET}/storage/locks"
fi

# 4. Detect web server & companion suite tools
if command -v dropbear-httpd >/dev/null 2>&1; then
    echo "Web server: dropbear-httpd detected (recommended)."
    echo "  Config: deploy/dropbear-httpd/walkabout.conf"
elif command -v apache2 >/dev/null 2>&1 || command -v httpd >/dev/null 2>&1; then
    echo "Web server: Apache 2.4 detected (supported)."
    echo "  Config: deploy/apache2/walkabout.conf (requires mod_headers, mod_proxy_fcgi)"
    echo "  Tip: Try dropbear-httpd (https://github.com/gtfostudios/dropbear-httpd) for ~8x lower RAM usage."
else
    echo "Web server: none detected. Install dropbear-httpd (recommended) or apache2."
fi

if ! command -v cloudflared >/dev/null 2>&1; then
    echo "Optional: cloudflared not found (only needed for Cloudflare Tunnel ingress; TURN and Web Analytics use HTTPS APIs directly)."
fi

if command -v walkabout >/dev/null 2>&1; then
    if [ -f "${TARGET}/current/walkabout-core.phar" ] || [ -f "${TARGET}/walkabout-core.phar" ]; then
        WALKABOUT_ROOT="${TARGET}" walkabout setup
    else
        echo "Next: install Walkabout Core with: WALKABOUT_ROOT=${TARGET} walkabout update --channel stable"
    fi
    WALKABOUT_ROOT="${TARGET}" walkabout doctor
else
    echo "Next: install the 'walkabout' binary into /usr/local/bin/walkabout and run:"
    echo "  WALKABOUT_ROOT=${TARGET} walkabout setup"
fi
