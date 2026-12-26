# Walkabout Benchmarks

All numbers below were measured on real Linux x86_64 and ARM64 hosts and inside rootless 256 MiB Podman containers running the exact `scripts/install.sh --auto-install --webserver dropbear` stack.

## Live Stack Memory Footprint (256 MiB Ubuntu 24.04 Container)

Measured after serving live HTTP requests (`GET /api/health` and `GET /login`) through `dropbear-httpd` -> `php-fpm8.3` (`pm = ondemand`) -> `walkabout-core.phar` -> SQLite (`WAL` + `STRICT`):

| Component | Measured Size / RSS | Notes |
| :--- | ---: | :--- |
| **`walkabout` CLI (`x86_64-unknown-linux-musl`)** | **525 KB** binary / **1.8 MiB** peak RSS | Zero external Rust crates, `#![forbid(unsafe_code)]`, `0.00s` `doctor` run |
| **`walkabout-core.phar` (zlib + SHA-256)** | **470.8 KB** (197 files) | Single atomic release archive |
| **`dropbear-httpd` v0.3.30** | **13.1 MiB** RSS | Serving HTTP/1.1 + FastCGI + security headers |
| **`php-fpm8.3` (master + workers)** | **~38 MiB** total RSS | Isolated `walkabout` pool with `open_basedir` |
| **Entire Live Stack Total** | **~51 MiB** RAM | Leaves ~200 MiB headroom inside a 256 MiB container |

*(One honest trade-off: `pm = ondemand` keeps idle memory very low on Raspberry Pis and small VMs at the cost of a brief one-time worker spawn on the first request after idle timeout.)*

## Reproducing Locally

```bash
# Measure CLI binary size and doctor RSS
ls -lh /usr/local/bin/walkabout
/usr/bin/time -f "wall=%es max_rss=%M KB" walkabout doctor

# Inspect live web server + PHP-FPM memory
ps -eo pid,comm,rss --sort=-rss | head -n 10
```
