# Testing Walkabout

Walkabout is verified across multiple Linux distributions, both `glibc` and `musl`, inside 256 MiB memory-capped containers before every release.

## 1. Multi-Distro 256 MiB Container Matrix

Every run starts from a bare official container image with zero PHP or web server pre-installed and executes `scripts/install.sh --auto-install`:

| Container (`--memory=256m`) | Libc | PHP Version | Verified Checks | Result |
| :--- | :--- | :--- | :--- | :--- |
| **Ubuntu 24.04** | glibc | `8.3.6` | Auto-install PHP + `dropbear-httpd`, live `HTTP 200` on `/api/health` & `/login`, 28 SQLite tables, `0` FK errors, Auth + CSRF + all 6 module HTML routes | **PASS** |
| **Alpine 3.20** | musl | `8.3.36` | Auto-install PHP 8.3, exact same 525 KB static `walkabout` binary, 28 SQLite tables, `0` FK errors, Auth + CSRF + all 6 module HTML routes | **PASS** |
| **Debian 13 (Trixie)** | glibc | `8.4.29` | Full install, 6 modules installed from `registry.json`, 28 SQLite tables, `0` FK errors, Auth + CSRF + all 6 module HTML routes | **PASS** |

## 2. Security & Rollback Regression Suite

Verified on both ARM64 and x86_64:
- **Path traversal blocks:** `walkabout module remove "../../etc"`, `walkabout module remove ""`, and `walkabout update --version "../evil"` all exit non-zero and leave disk untouched.
- **Corrupt archive rejection:** Invalid `.phar` files fail the pre-swap PHP boot smoke test before `current` is touched.
- **Automatic rollback:** Missing DB driver or failing migration automatically flips `current` back to the previous release.
- **Secret hygiene:** `walkabout user add --password-stdin` keeps passwords out of `/proc/<pid>/cmdline`, and `config/config.php` is created with mode `0640`.
- **Zero-leak gate:** `leak_gate.sh` and `gitleaks` confirm zero private hostnames, zero private modules, and zero secrets across the public repository.
