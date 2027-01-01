#!/usr/bin/env bash
set -euo pipefail

# Walkabout Linux Bootstrap Installer (dropbear-httpd recommended default, Apache 2.4 supported).
# Detects OS distro, installs PHP 8.3+ and DB extensions, optionally installs and wires
# dropbear-httpd or Apache 2.4 + an isolated PHP-FPM pool, and initializes /var/www/walkabout.
#
# Usage:
#   sudo bash scripts/install.sh [target_dir] [--auto-install] [--db sqlite|mariadb] \
#     [--webserver dropbear|apache|none] [--bin <walkabout>] [--phar <walkabout-core.phar>] \
#     [--dropbear-bin <dropbear-httpd>]

TARGET="/var/www/walkabout"
AUTO_INSTALL=0
DB_ENGINE="sqlite"
WEBSERVER=""
BIN_SRC=""
PHAR_SRC=""
DROPBEAR_BIN_SRC=""
WA_USER="walkabout"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

while [ $# -gt 0 ]; do
    case "$1" in
        --auto-install|-y) AUTO_INSTALL=1; shift ;;
        --db) DB_ENGINE="${2:-sqlite}"; shift 2 ;;
        --webserver) WEBSERVER="${2:-dropbear}"; shift 2 ;;
        --bin) BIN_SRC="${2:-}"; shift 2 ;;
        --phar) PHAR_SRC="${2:-}"; shift 2 ;;
        --dropbear-bin) DROPBEAR_BIN_SRC="${2:-}"; shift 2 ;;
        -h|--help)
            echo "Usage: sudo bash scripts/install.sh [target_dir] [--auto-install] [--db sqlite|mariadb] [--webserver dropbear|apache|none] [--bin <path>] [--phar <path>] [--dropbear-bin <path>]"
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
        OS_VER="${VERSION_ID:-}"
    else
        OS_ID="unknown"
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
            local pkgs="php-cli php-fpm php-curl coreutils curl"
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
            local pkgs="php-cli php-fpm php-pdo php-curl curl"
            if [ "${db}" = "mariadb" ] || [ "${db}" = "mysql" ]; then
                pkgs="${pkgs} php-mysqlnd"
            fi
            # shellcheck disable=SC2086
            dnf install -y -q ${pkgs}
            ;;
        alpine)
            local pkgs="bash shadow coreutils curl php83 php83-fpm php83-phar php83-pdo php83-curl php83-session php83-openssl"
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
            echo "ERROR: Unsupported distro '${OS_ID}' for automatic package installation." >&2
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

configure_php_fpm_pool() {
    local web_group="$1"
    local php_mm
    php_mm="$(php -r 'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION;')"
    FPM_SOCK="/run/php/php${php_mm}-fpm-walkabout.sock"
    local pool_dir=""

    if [ -d "/etc/php/${php_mm}/fpm/pool.d" ]; then
        pool_dir="/etc/php/${php_mm}/fpm/pool.d"
        mkdir -p /run/php
    elif [ -d "/etc/php-fpm.d" ]; then
        pool_dir="/etc/php-fpm.d"
        FPM_SOCK="/run/php-fpm/walkabout.sock"
        mkdir -p /run/php-fpm
    elif [ -d "/etc/php83/php-fpm.d" ]; then
        pool_dir="/etc/php83/php-fpm.d"
        FPM_SOCK="/run/php-fpm-walkabout.sock"
    fi

    if [ -n "${pool_dir}" ]; then
        cat > "${pool_dir}/walkabout.conf" <<EOF
[walkabout]
user = ${WA_USER}
group = ${WA_USER}
listen = ${FPM_SOCK}
listen.owner = ${WA_USER}
listen.group = ${web_group}
listen.mode = 0660

pm = ondemand
pm.max_children = 8
pm.process_idle_timeout = 30s

env[WALKABOUT_ROOT] = ${TARGET}
php_admin_value[open_basedir] = ${TARGET}:/tmp:/run/dinkydb
php_admin_flag[expose_php] = off
php_admin_flag[display_errors] = off
php_admin_flag[log_errors] = on
EOF
        echo "Configured isolated PHP-FPM pool at ${pool_dir}/walkabout.conf (socket: ${FPM_SOCK})."
    fi
}

install_dropbear() {
    echo ""
    echo "Installing dropbear-httpd (recommended Rust web server)..."
    echo "  Why dropbear-httpd:"
    echo "  - Written in memory-safe Rust (#![forbid(unsafe_code)]) with strict RFC 9112/3986 parsing."
    echo "  - Reads Apache 2.4 configs and .htaccess rules while using ~20 MiB RAM (~8x to 13x less than Apache)."
    echo "  - ~2x faster on PHP-FPM with native HTTP/2 and HTTP/3, actively patched against upstream HTTP/Apache CVEs."

    if [ -n "${DROPBEAR_BIN_SRC}" ] && [ -f "${DROPBEAR_BIN_SRC}" ]; then
        cp "${DROPBEAR_BIN_SRC}" /usr/local/bin/dropbear-httpd
        chmod 0755 /usr/local/bin/dropbear-httpd
        echo "Installed /usr/local/bin/dropbear-httpd from local binary."
    elif ! command -v dropbear-httpd >/dev/null 2>&1; then
        local arch
        arch="$(uname -m)"
        local rel_url="https://github.com/gtfostudios/dropbear-httpd/releases/latest/download/dropbear-httpd-linux-${arch}"
        echo "Downloading dropbear-httpd (${arch}) from GitHub Releases..."
        if curl -fsSL -o /usr/local/bin/dropbear-httpd "${rel_url}"; then
            chmod 0755 /usr/local/bin/dropbear-httpd
            echo "Installed /usr/local/bin/dropbear-httpd."
        else
            echo "NOTE: Pre-built binary not found at ${rel_url}. Build from https://github.com/gtfostudios/dropbear-httpd or pass --dropbear-bin." >&2
            return 1
        fi
    fi

    local web_group="www-data"
    getent group "${web_group}" >/dev/null 2>&1 || web_group="${WA_USER}"
    configure_php_fpm_pool "${web_group}"

    mkdir -p /etc/dropbear-httpd/sites-enabled /var/log/dropbear-httpd
    if [ ! -f /etc/dropbear-httpd/dropbear.conf ]; then
        cat > /etc/dropbear-httpd/dropbear.conf <<EOF
Listen 80
ErrorLog /var/log/dropbear-httpd/error.log
IncludeOptional /etc/dropbear-httpd/sites-enabled/*.conf
EOF
    fi

    # Disable default placeholder vhost if present so Walkabout serves as the default site
    if [ -L /etc/dropbear-httpd/sites-enabled/000-default.conf ] || [ -f /etc/dropbear-httpd/sites-enabled/000-default.conf ]; then
        rm -f /etc/dropbear-httpd/sites-enabled/000-default.conf
        echo "Disabled /etc/dropbear-httpd/sites-enabled/000-default.conf."
    fi

    cat > /etc/dropbear-httpd/sites-enabled/walkabout.conf <<EOF
<VirtualHost *:80>
    ServerName localhost
    DocumentRoot ${TARGET}/current/public

    <Directory ${TARGET}/current/public>
        AllowOverride None
        Require all granted
        RewriteEngine On
        RewriteCond %{REQUEST_FILENAME} !-f
        RewriteCond %{REQUEST_FILENAME} !-d
        RewriteRule ^ /index.php [L]
    </Directory>

    <FilesMatch "^\.">
        Require all denied
    </FilesMatch>

    <FilesMatch "\.php$">
        SetHandler "proxy:unix:${FPM_SOCK}|fcgi://localhost"
    </FilesMatch>

    Header always set X-Content-Type-Options "nosniff"
    # X-Frame-Options is emitted by Core SecurityHeaders so embed routes can override it cleanly.
    Header always set Referrer-Policy "strict-origin-when-cross-origin"
</VirtualHost>
EOF
    echo "Wrote /etc/dropbear-httpd/sites-enabled/walkabout.conf."

    # Grant dropbear-httpd read/traverse access to Walkabout docroot and PHP-FPM socket
    if [ -d /etc/systemd/system ] && systemctl list-unit-files dropbear-httpd.service >/dev/null 2>&1; then
        local sup_groups="${web_group}"
        if [ "${WA_USER}" != "${web_group}" ]; then
            sup_groups="${web_group} ${WA_USER}"
        fi
        install -d -m 0755 /etc/systemd/system/dropbear-httpd.service.d
        cat > /etc/systemd/system/dropbear-httpd.service.d/10-walkabout.conf <<EOF
[Service]
SupplementaryGroups=${sup_groups}
EOF
        echo "Configured dropbear-httpd.service drop-in (SupplementaryGroups=${sup_groups})."
        if command -v dropbear-httpd >/dev/null 2>&1; then
            dropbear-httpd test-config -f /etc/dropbear-httpd/dropbear.conf
        fi
        systemctl daemon-reload
        if systemctl is-active --quiet dropbear-httpd.service; then
            systemctl restart dropbear-httpd.service
        fi
    fi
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
echo "PHP $(php -r 'echo PHP_VERSION;') and core extensions verified."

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

# 4. Install static walkabout CLI binary (local --bin or auto-download from GitHub Releases)
if [ -n "${BIN_SRC}" ] && [ -f "${BIN_SRC}" ]; then
    cp "${BIN_SRC}" /usr/local/bin/walkabout
    chmod 0755 /usr/local/bin/walkabout
    echo "Installed /usr/local/bin/walkabout from local binary."
elif ! command -v walkabout >/dev/null 2>&1; then
    ARCH="$(uname -m)"
    case "${ARCH}" in
        x86_64|amd64) BIN_ASSET="walkabout-linux-x86_64" ;;
        aarch64|arm64) BIN_ASSET="walkabout-linux-aarch64" ;;
        *)
            echo "ERROR: Unsupported architecture '${ARCH}' for pre-built walkabout binary." >&2
            exit 1
            ;;
    esac
    REL_BASE="https://github.com/gtfostudios/walkabout/releases/latest/download"
    TMP_BIN="$(mktemp)"
    TMP_SHA="$(mktemp)"
    echo "Downloading ${BIN_ASSET} from GitHub Releases..."
    curl -fsSL -o "${TMP_BIN}" "${REL_BASE}/${BIN_ASSET}"
    curl -fsSL -o "${TMP_SHA}" "${REL_BASE}/${BIN_ASSET}.sha256"
    EXPECTED_SHA="$(awk '{print $1}' "${TMP_SHA}")"
    ACTUAL_SHA="$(sha256sum "${TMP_BIN}" | awk '{print $1}')"
    rm -f "${TMP_SHA}"
    if [ -z "${EXPECTED_SHA}" ] || [ "${EXPECTED_SHA}" != "${ACTUAL_SHA}" ]; then
        rm -f "${TMP_BIN}"
        echo "ERROR: SHA-256 verification failed for ${BIN_ASSET}." >&2
        exit 1
    fi
    install -m 0755 "${TMP_BIN}" /usr/local/bin/walkabout
    rm -f "${TMP_BIN}"
    echo "Installed /usr/local/bin/walkabout (SHA-256 verified)."
fi

# 5. Install initial walkabout-core.phar release (local --phar or GitHub Releases)
if command -v walkabout >/dev/null 2>&1; then
    if [ -n "${PHAR_SRC}" ] && [ -f "${PHAR_SRC}" ]; then
        WALKABOUT_ROOT="${TARGET}" walkabout update --from "${PHAR_SRC}" --version 0.1.0
    elif [ ! -f "${TARGET}/current/walkabout-core.phar" ]; then
        WALKABOUT_ROOT="${TARGET}" walkabout update --channel stable
    fi
    WALKABOUT_ROOT="${TARGET}" walkabout setup
fi

# 5. Choose & configure web server (dropbear-httpd is the encouraged default)
if [ -z "${WEBSERVER}" ]; then
    if [ "${AUTO_INSTALL}" -eq 1 ]; then
        WEBSERVER="dropbear"
    else
        echo ""
        echo "Select a web server for Walkabout:"
        echo "  [1] dropbear-httpd (Recommended default) - Memory-safe Rust Apache 2.4 replacement"
        echo "      ~20 MiB RAM (8x to 13x less than Apache), ~2x faster PHP-FPM, HTTP/2 + HTTP/3,"
        echo "      strict RFC parsing, actively patched against upstream HTTP/Apache CVEs."
        echo "  [2] Apache HTTP Server 2.4 (supported fallback)"
        echo "  [3] Skip web server setup (configure manually later)"
        read -r -p "Choice [1]: " ws_choice
        case "${ws_choice:-1}" in
            2) WEBSERVER="apache" ;;
            3) WEBSERVER="none" ;;
            *) WEBSERVER="dropbear" ;;
        esac
    fi
fi

if [ "$(id -u)" -eq 0 ]; then
    case "${WEBSERVER}" in
        dropbear)
            install_dropbear || true
            ;;
        apache)
            configure_php_fpm_pool "www-data"
            echo "Apache 2.4 selected: copy ${REPO_ROOT}/deploy/apache2/walkabout.conf into sites-available and enable mod_headers + mod_proxy_fcgi."
            ;;
        none)
            echo "Skipped web server setup (--webserver none)."
            ;;
    esac

    chown -R "${WA_USER}:${WA_USER}" "${TARGET}"
    chmod 0750 "${TARGET}" "${TARGET}/config" "${TARGET}/extensions" "${TARGET}/releases" "${TARGET}/storage" "${TARGET}/storage/locks"
fi

# 6. Offer to create the first admin user during interactive installs
if [ "${AUTO_INSTALL}" -eq 0 ] && [ -t 0 ] && command -v walkabout >/dev/null 2>&1; then
    USER_COUNT="$(WALKABOUT_ROOT="${TARGET}" walkabout user list 2>/dev/null | grep -c '"username"' || true)"
    if [ "${USER_COUNT}" -eq 0 ]; then
        echo ""
        echo "No Walkabout users exist yet. Create your first admin account:"
        read -r -p "  Admin username [admin]: " admin_user
        admin_user="${admin_user:-admin}"
        while true; do
            read -r -p "  Admin email (e.g. you@gmail.com): " admin_email
            if [[ "${admin_email}" == *@*.* ]]; then
                break
            fi
            echo "  Please enter a valid email address (used for login and notifications)."
        done
        while true; do
            read -r -s -p "  Admin password: " admin_pass
            echo ""
            read -r -s -p "  Confirm password: " admin_pass2
            echo ""
            if [ -z "${admin_pass}" ]; then
                echo "  Password cannot be empty."
            elif [ "${admin_pass}" != "${admin_pass2}" ]; then
                echo "  Passwords do not match. Try again."
            else
                break
            fi
        done
        printf '%s' "${admin_pass}" | WALKABOUT_ROOT="${TARGET}" walkabout user add "${admin_user}" "${admin_email}" --password-stdin --admin
        unset admin_pass admin_pass2
    fi
fi

if command -v walkabout >/dev/null 2>&1; then
    WALKABOUT_ROOT="${TARGET}" walkabout doctor
fi
