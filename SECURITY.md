# Security Policy

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities. Report them privately via GitHub Security Advisories on this repository.

## Security Posture

- **Isolated runtime:** Run PHP-FPM under a dedicated unprivileged `walkabout` user with `open_basedir` restricted to `/var/www/walkabout:/tmp:/run/dinkydb`.
- **Signed core archive:** `walkabout-core.phar` is distributed with a SHA-256 digest and verified during updates.
- **Prepared statements only:** Both SQLite and MariaDB queries use native PDO prepared statements (`ATTR_EMULATE_PREPARES = false`).
- **Argon2id passwords and hashed tokens:** API tokens and password reset tokens are stored only as SHA-256 hashes.
