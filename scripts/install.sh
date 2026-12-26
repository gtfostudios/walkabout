#!/usr/bin/env bash
set -euo pipefail

# Walkabout Linux Bootstrap Installer (prefers dropbear-httpd, supports Apache 2.4).
# Detects OS distro, optionally installs PHP 8.3+ and DB extensions, creates the isolated
# `walkabout` user, and initializes /var/www/walkabout safely (never overwrites config.php).
#
# Usage:
#   sudo bash scripts/install.sh [target_dir] [--auto-install] [--db sqlite|mariadb] [--bin <walkabout>] [--phar <walkabout-core.phar>]

TARGET="/var/www/walkabout"
AUTO_INSTALL=0
DB_ENGINE="sqlite"
BIN_SRC=""
PHAR_SRC=""
WA_USER="walkabout"

while [ $# -gt 0 ]; do
    case "$1" in
        --auto-install|-y) AUTO_INSTALL=1; shift ;;
        --db) DB_ENGINE="${2:-sqlite}"; shift 2 ;;
        --bin) BIN_SRC="${2:-}"; shift 2 ;;
        --phar) PHAR_SRC="${2:-}"; shift 2 ;;
        -h|--help)
            echo "Usage: sudo bash scripts/install.sh [target_dir] [--auto-install] [--db sqlite|mariadb] [--bin <path>] [--phar <path>]"
            exit 0
            ;;
        *) TARGET="$1"; shift ;;
    esac
done

detect_os() {
    if [ -r /etc/os-release ]; then
        # shellcheck disable=SC1091
        . /etc/os-release
        OS_ID="${ID:-unknown}"
        OS_LIKE="${ID_LIKE:-}"
        OS_VER="${VERSION_ID:-}"
    else
        OS_ID="unknown"
        OS_LIKE=""
        OS_VER=""
    fi
}

install_php_packages() {
    local db="$1"
    echo "Installing PHP 8.3+ prerequisites for ${OS_ID} (db=${db})..."
    case "${OS_ID}" in
        ubuntu|debian)
            if [ "${OS_ID}" = "debian" ] && [ "${OS_VER}" = "12" ]; then
                echo "NOTE: Debian 12 ships PHP 8.2 by default. Add packages.sury.org for PHP 8.3+ or upgrade to Debian 13." >&2
                exit 1
            fi
            local pkgs="php-cli php-fpm php-curl coreutils"
            if [ "${db}" = "mariadb" ] || [ "${db}" = "mysql" ]; then
                pkgs="${pkgs} php-mysql"
            else
                pkgs="${pkgs} php-sqlite3"
            fi
            apt-get update -qq
            # shellcheck disable=SC2086
            DEBIAN_FRONTEND=noninteractive apt-get install -y -qq ${pkgs}
            ;;
        fedora|rhel|rocky|almalinux)
            local pkgs="php-cli php-fpm php-pdo php-curl"
            if [ "${db}" = "mariadb" ] || [ "${db}" = "mysql" ]; then
                pkgs="${pkgs} php-mysqlnd"
            fi
            # shellcheck disable=SC2086
            dnf install -y -q ${pkgs}
            ;;
        alpine)
            local pkgs="bash shadow coreutils php83 php83-fpm php83-phar php83-pdo php83-curl php83-session php83-openssl"
            if [ "${db}" = "mariadb" ] || [ "${db}" = "mysql" ]; then
                pkgs="${pkgs} php83-pdo_mysql"
            else
                pkgs="${pkgs} php83-pdo_sqlite"
            fi
            # shellcheck disable=SC2086
            apk add --no-cache -q ${pkgs}
            if [ ! -e /usr/bin/php ] && [ -x /usr/bin/php83 ]; then
                ln -sf /usr/bin/php83 /usr/bin/php
            fi
            ;;
        *)
            echo "ERROR: Unsupported distro '${OS_ID}' for automatic package installation. Install PHP 8.3+ (cli, fpm, pdo_sqlite/pdo_mysql, curl) manually." >&2
            exit 1
            ;;
    esac
}

php_ready() {
    command -v php >/dev/null 2>&1 || return 1
    php -r 'exit(version_compare(PHP_VERSION, "8.3.0", ">=") ? 0 : 1);' || return 1
    local db_ext="pdo_sqlite"
    if [ "${DB_ENGINE}" = "mariadb" ] || [ "${DB_ENGINE}" = "mysql" ]; then
        db_ext="pdo_mysql"
    fi
    for ext in pdo phar zlib "${db_ext}"; do
        php -m | grep -iq "^${ext}$" || return 1
    done
    return 0
}

detect_os
echo "=== Walkabout Installer ==="
echo "OS: ${OS_ID} ${OS_VER} | Target: ${TARGET} | DB: ${DB_ENGINE}"

# 1. Verify or install PHP >= 8.3 + required extensions
if ! php_ready; then
    if [ "$(id -u)" -ne 0 ]; then
        echo "ERROR: PHP 8.3+ and required extensions are missing. Re-run with sudo and --auto-install." >&2
        exit 1
    fi
    if [ "${AUTO_INSTALL}" -eq 1 ]; then
        install_php_packages "${DB_ENGINE}"
    else
        read -r -p "PHP 8.3+ or required extensions are missing. Install automatically now? [Y/n] " ans
        case "${ans:-Y}" in
            [Yy]*) install_php_packages "${DB_ENGINE}" ;;
            *) echo "Aborted. Install PHP 8.3+ manually and re-run."; exit 1 ;;
        esac
    fi
fi

if ! php_ready; then
    echo "ERROR: PHP 8.3+ prerequisite check still failed after installation." >&2
    exit 1
fi
PHP_VER="$(php -r 'echo PHP_VERSION;')"
echo "PHP ${PHP_VER} and core extensions verified."

# 2. Create dedicated unprivileged system user if running as root
if [ "$(id -u)" -eq 0 ] && ! id -u "${WA_USER}" >/dev/null 2>&1; then
    NOLOGIN="/usr/sbin/nologin"
    [ -x "${NOLOGIN}" ] || NOLOGIN="/sbin/nologin"
    useradd --system --no-create-home --shell "${NOLOGIN}" "${WA_USER}"
    echo "Created system user '${WA_USER}'."
fi

# 3. Create hardened directory layout + managed-release sentinel
mkdir -p "${TARGET}"/{config,extensions,releases,storage,storage/locks}
touch "${TARGET}/.walkabout-managed-release"

# 4. Install static walkabout CLI binary if provided
if [ -n "${BIN_SRC}" ] && [ -f "${BIN_SRC}" ]; then
    cp "${BIN_SRC}" /usr/local/bin/walkabout
    chmod 0755 /usr/local/bin/walkabout
    echo "Installed /usr/local/bin/walkabout."
fi

# 5. Install initial walkabout-core.phar release if provided
if [ -n "${PHAR_SRC}" ] && [ -f "${PHAR_SRC}" ] && command -v walkabout >/dev/null 2>&1; then
    WALKABOUT_ROOT="${TARGET}" walkabout update --from "${PHAR_SRC}" --version 0.1.0
    WALKABOUT_ROOT="${TARGET}" walkabout setup
fi

if [ "$(id -u)" -eq 0 ]; then
    chown -R "${WA_USER}:${WA_USER}" "${TARGET}"
    chmod 0750 "${TARGET}" "${TARGET}/config" "${TARGET}/extensions" "${TARGET}/releases" "${TARGET}/storage" "${TARGET}/storage/locks"
fi

# 6. Report web server & companion tools
if command -v dropbear-httpd >/dev/null 2>&1; then
    echo "Web server: dropbear-httpd detected (recommended) -> deploy/dropbear-httpd/walkabout.conf"
elif command -v apache2 >/dev/null 2>&1 || command -v httpd >/dev/null 2>&1; then
    echo "Web server: Apache 2.4 detected -> deploy/apache2/walkabout.conf"
    echo "  Tip: Try dropbear-httpd (https://github.com/gtfostudios/dropbear-httpd) for ~8x lower RAM usage."
else
    echo "Web server: none detected. Install dropbear-httpd (recommended) or apache2."
fi

if command -v walkabout >/dev/null 2>&1; then
    WALKABOUT_ROOT="${TARGET}" walkabout doctor
fi
