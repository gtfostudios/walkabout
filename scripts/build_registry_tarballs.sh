#!/usr/bin/env bash
set -euo pipefail

# Walkabout Module Registry Packager & Integrity Checker.
# Packages modules/<slug>/ into bit-for-bit deterministic .tar.gz archives,
# computes SHA-256 checksums, and updates or verifies registry.json.
#
# Usage:
#   scripts/build_registry_tarballs.sh [OPTIONS]
#
# Options:
#   --output-dir <dir>     Write tarballs to <dir>/modules/ and registry.json to
#                          <dir>/registry.json (defaults to <repo>/dist and <repo>/registry.json)
#   --registry-out <path>  Override output/target path for registry.json
#   --base-url <url>       Base URL or local path prefix for tarball_url
#                          (default: https://github.com/gtfostudios/walkabout/releases/download/modules-v<release>/)
#   --release <version>    Release version for the default GitHub Releases base URL
#   --mtime <epoch>        Normalized Unix mtime for archive members (default: SOURCE_DATE_EPOCH or 1704067200)
#   --updated-at <date>    Override updated_at YYYY-MM-DD in registry.json
#   --check                Verify archive safety, reproducibility, and registry.json parity without modifying git
#   -h, --help             Show this help message

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

OUTPUT_DIR=""
REGISTRY_OUT=""
BASE_URL=""
RELEASE_VERSION=""
MTIME="${SOURCE_DATE_EPOCH:-1704067200}"
UPDATED_AT=""
CHECK_ONLY=0

usage() {
    sed -n '3,21p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
    case "$1" in
        --output-dir)
            OUTPUT_DIR="${2:-}"
            shift 2
            ;;
        --registry-out)
            REGISTRY_OUT="${2:-}"
            shift 2
            ;;
        --base-url)
            BASE_URL="${2:-}"
            shift 2
            ;;
        --release)
            RELEASE_VERSION="${2:-}"
            shift 2
            ;;
        --mtime)
            MTIME="${2:-}"
            shift 2
            ;;
        --updated-at)
            UPDATED_AT="${2:-}"
            shift 2
            ;;
        --check)
            CHECK_ONLY=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
done

if ! command -v python3 >/dev/null 2>&1; then
    echo "Error: python3 is required to build deterministic module archives and registry.json." >&2
    exit 1
fi

TMP_WORK_DIR=""
cleanup() {
    if [ -n "${TMP_WORK_DIR}" ] && [ -d "${TMP_WORK_DIR}" ]; then
        rm -rf "${TMP_WORK_DIR}"
    fi
}
trap cleanup EXIT

if [ "${CHECK_ONLY}" -eq 1 ] && [ -z "${OUTPUT_DIR}" ]; then
    TMP_WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/walkabout-reg-check.XXXXXX")"
    EFFECTIVE_OUT_DIR="${TMP_WORK_DIR}"
elif [ -n "${OUTPUT_DIR}" ]; then
    EFFECTIVE_OUT_DIR="${OUTPUT_DIR}"
else
    EFFECTIVE_OUT_DIR="${REPO_ROOT}/dist"
fi

if [ -n "${REGISTRY_OUT}" ]; then
    EFFECTIVE_REG_PATH="${REGISTRY_OUT}"
elif [ "${CHECK_ONLY}" -eq 1 ]; then
    EFFECTIVE_REG_PATH="${REPO_ROOT}/registry.json"
elif [ -n "${OUTPUT_DIR}" ]; then
    EFFECTIVE_REG_PATH="${OUTPUT_DIR}/registry.json"
else
    EFFECTIVE_REG_PATH="${REPO_ROOT}/registry.json"
fi

python3 - \
    "${REPO_ROOT}" \
    "${EFFECTIVE_OUT_DIR}" \
    "${EFFECTIVE_REG_PATH}" \
    "${BASE_URL}" \
    "${RELEASE_VERSION}" \
    "${MTIME}" \
    "${UPDATED_AT}" \
    "${CHECK_ONLY}" <<'PY'
import datetime
import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import stat
import sys
import tarfile
import tempfile

(
    repo_root,
    out_dir,
    registry_path,
    base_url,
    release_version,
    mtime_raw,
    updated_at_arg,
    check_only_raw,
) = sys.argv[1:9]

check_only = check_only_raw == "1"
try:
    fixed_mtime = int(mtime_raw)
except ValueError:
    sys.exit(f"Error: invalid --mtime value: {mtime_raw!r}")

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[.-][0-9A-Za-z.-]+)?$")
SKIP_NAMES = {".DS_Store"}


def parse_semver_key(ver: str) -> tuple[int, int, int, str]:
    core = ver.split("-", 1)[0].split("+", 1)[0]
    parts = core.split(".")
    nums = [int(p) if p.isdigit() else 0 for p in (parts + ["0", "0", "0"])[:3]]
    return (nums[0], nums[1], nums[2], ver)


def format_requires_summary(manifest: dict) -> str:
    """Derive a concise human-readable requires string from manifest.json."""
    req = manifest.get("requires")
    if not isinstance(req, dict):
        return "none"

    parts: list[str] = []

    def append_scoped(label: str, val) -> None:
        if isinstance(val, list):
            items = [str(x).strip() for x in val if str(x).strip()]
            if items:
                parts.append(f"{label}: {', '.join(items)}")
        elif isinstance(val, dict):
            for mode in ("local", "remote"):
                mvals = val.get(mode)
                if isinstance(mvals, list):
                    items = [str(x).strip() for x in mvals if str(x).strip()]
                    if items:
                        parts.append(f"{label}({mode}): {', '.join(items)}")

    append_scoped("bins", req.get("bins"))
    append_scoped("services", req.get("services"))

    exts = req.get("extensions")
    if isinstance(exts, list):
        items = [str(x).strip() for x in exts if str(x).strip()]
        if items:
            parts.append(f"modules: {', '.join(items)}")

    php_exts = req.get("php_extensions")
    if isinstance(php_exts, list):
        items = [str(x).strip() for x in php_exts if str(x).strip()]
        non_pdo = [x for x in items if x != "pdo"]
        if non_pdo:
            parts.append(f"php: {', '.join(items)}")

    return "; ".join(parts) if parts else "none"


def collect_module_entries(module_dir: str) -> list[tuple[str, str, bool]]:
    """Walk module_dir deterministically and fail-closed on symlinks or special files."""
    entries: list[tuple[str, str, bool]] = []

    def walk(rel_dir: str) -> None:
        abs_dir = os.path.join(module_dir, rel_dir) if rel_dir else module_dir
        names = sorted(os.listdir(abs_dir), key=lambda s: s.encode("utf-8"))
        for name in names:
            if name in SKIP_NAMES:
                continue
            abs_path = os.path.join(abs_dir, name)
            rel_path = posixpath.join(rel_dir, name) if rel_dir else name

            if rel_path.startswith("/") or ".." in rel_path.split("/"):
                raise ValueError(f"Unsafe archive path: {rel_path!r}")

            st = os.lstat(abs_path)
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Symlink forbidden in module archive: {rel_path}")
            if stat.S_ISDIR(st.st_mode):
                entries.append((rel_path, abs_path, True))
                walk(rel_path)
            elif stat.S_ISREG(st.st_mode):
                entries.append((rel_path, abs_path, False))
            else:
                raise ValueError(f"Unsupported non-regular file in module archive: {rel_path}")

    walk("")
    return entries


def build_deterministic_tar_gz(module_dir: str, dest_path: str) -> str:
    """Create a reproducible root-relative .tar.gz archive and return its SHA-256 hex."""
    entries = collect_module_entries(module_dir)
    if not any(rel == "manifest.json" and not is_dir for rel, _, is_dir in entries):
        raise ValueError(f"Module missing root manifest.json: {module_dir}")

    os.makedirs(os.path.dirname(dest_path), exist_ok=True)
    tmp_path = f"{dest_path}.tmp.{os.getpid()}"

    with open(tmp_path, "wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw_out, compresslevel=9, mtime=0) as gz:
            with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
                for rel_path, abs_path, is_dir in entries:
                    st = os.lstat(abs_path)
                    ti = tarfile.TarInfo(name=rel_path)
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    ti.mtime = fixed_mtime
                    if is_dir:
                        ti.type = tarfile.DIRTYPE
                        ti.mode = 0o755
                        ti.size = 0
                        tf.addfile(ti)
                    else:
                        ti.type = tarfile.REGTYPE
                        ti.mode = 0o755 if (st.st_mode & 0o100) else 0o644
                        with open(abs_path, "rb") as src_f:
                            data = src_f.read()
                        ti.size = len(data)
                        tf.addfile(ti, io.BytesIO(data))

    os.replace(tmp_path, dest_path)

    h = hashlib.sha256()
    with open(dest_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_tarball(archive_path: str, expected_sha: str) -> None:
    """Verify archive checksum, member safety, root manifest.json, and clean extraction."""
    h = hashlib.sha256()
    with open(archive_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    actual_sha = h.hexdigest()
    if actual_sha != expected_sha:
        raise ValueError(f"SHA-256 mismatch for {archive_path}: {actual_sha} != {expected_sha}")

    has_manifest = False
    with tarfile.open(archive_path, mode="r:gz") as tf:
        members = tf.getmembers()
        for m in members:
            name = m.name
            if name.startswith("/") or name.startswith("./") or ".." in name.split("/"):
                raise ValueError(f"Unsafe member path in {archive_path}: {name!r}")
            if m.issym() or m.islnk():
                raise ValueError(f"Link member forbidden in {archive_path}: {name!r}")
            if not (m.isdir() or m.isreg()):
                raise ValueError(f"Special member forbidden in {archive_path}: {name!r}")
            if name == "manifest.json" and m.isreg():
                has_manifest = True
        if not has_manifest:
            raise ValueError(f"Archive missing root manifest.json: {archive_path}")

        with tempfile.TemporaryDirectory(prefix="walkabout-extract-") as extract_dir:
            for m in members:
                target = os.path.normpath(os.path.join(extract_dir, m.name))
                if not (target == extract_dir or target.startswith(extract_dir + os.sep)):
                    raise ValueError(f"Extraction path escapes root: {m.name!r}")
                if m.isdir():
                    os.makedirs(target, exist_ok=True)
                else:
                    os.makedirs(os.path.dirname(target), exist_ok=True)
                    src = tf.extractfile(m)
                    if src is None:
                        raise ValueError(f"Could not read member {m.name!r}")
                    with open(target, "wb") as out_f:
                        out_f.write(src.read())
            with open(os.path.join(extract_dir, "manifest.json"), "r", encoding="utf-8") as mf:
                json.load(mf)


# 1. Discover and validate all modules under modules/<slug>/
modules_root = os.path.join(repo_root, "modules")
if not os.path.isdir(modules_root):
    sys.exit(f"Error: modules directory not found at {modules_root}")

discovered: list[tuple[str, str, dict]] = []
for entry in sorted(os.listdir(modules_root), key=lambda s: s.encode("utf-8")):
    mod_dir = os.path.join(modules_root, entry)
    if not os.path.isdir(mod_dir):
        continue
    manifest_file = os.path.join(mod_dir, "manifest.json")
    if not os.path.isfile(manifest_file):
        continue
    if not SLUG_RE.match(entry):
        sys.exit(f"Error: invalid module directory slug: {entry!r}")

    with open(manifest_file, "r", encoding="utf-8") as mf:
        manifest = json.load(mf)

    slug = str(manifest.get("slug", "")).strip()
    version = str(manifest.get("version", "")).strip()
    name = str(manifest.get("name", "")).strip()
    if slug != entry:
        sys.exit(f"Error: manifest slug {slug!r} does not match directory {entry!r}")
    if not SEMVER_RE.match(version):
        sys.exit(f"Error: invalid version {version!r} in {manifest_file}")
    if not name:
        sys.exit(f"Error: missing name in {manifest_file}")

    discovered.append((slug, mod_dir, manifest))

if not discovered:
    sys.exit("Error: no modules with manifest.json found under modules/")

# 2. Resolve base URL for tarball_url
if not release_version:
    release_version = max(
        (str(m["version"]).strip() for _, _, m in discovered),
        key=parse_semver_key,
    )

if base_url:
    effective_base_url = base_url.rstrip("/") + "/"
else:
    effective_base_url = (
        f"https://github.com/gtfostudios/walkabout/releases/download/"
        f"modules-v{release_version}/"
    )

# 3. Package every module into deterministic .tar.gz and verify integrity
tar_out_dir = os.path.join(out_dir, "modules")
os.makedirs(tar_out_dir, exist_ok=True)

registry_modules: list[dict] = []
checksum_lines: list[str] = []

for slug, mod_dir, manifest in discovered:
    version = str(manifest["version"]).strip()
    filename = f"walkabout-module-{slug}-{version}.tar.gz"
    tarball_path = os.path.join(tar_out_dir, filename)

    sha256_hex = build_deterministic_tar_gz(mod_dir, tarball_path)
    verify_tarball(tarball_path, sha256_hex)

    if check_only:
        # Prove bit-for-bit reproducibility on a second build pass.
        with tempfile.TemporaryDirectory(prefix="walkabout-repro-") as repro_dir:
            repro_path = os.path.join(repro_dir, filename)
            repro_sha = build_deterministic_tar_gz(mod_dir, repro_path)
            if repro_sha != sha256_hex:
                sys.exit(
                    f"Error: non-deterministic tarball for {slug}: {sha256_hex} != {repro_sha}"
                )

    mod_meta = manifest.get("module") if isinstance(manifest.get("module"), dict) else {}
    description = str(
        mod_meta.get("description") or manifest.get("description") or ""
    ).strip()
    license_id = str(manifest.get("license") or "MIT").strip()
    setup_cmd = str(manifest.get("setup_command") or "").strip()
    status_raw = str(manifest.get("status") or "stable").strip().lower()
    if status_raw not in ("stable", "preview"):
        sys.exit(f"Error: invalid status {status_raw!r} in modules/{slug}/manifest.json (expected 'stable' or 'preview')")
    prov = manifest.get("provision") if isinstance(manifest.get("provision"), dict) else {}
    has_os_deps = bool(
        prov.get("packages") or prov.get("gtfo_packages") or prov.get("capabilities")
    )

    registry_modules.append(
        {
            "slug": slug,
            "name": str(manifest["name"]).strip(),
            "version": version,
            "status": status_raw,
            "has_os_deps": has_os_deps,
            "license": license_id,
            "path": f"modules/{slug}",
            "tarball_url": f"{effective_base_url}{filename}",
            "sha256": sha256_hex,
            "requires": format_requires_summary(manifest),
            "setup_command": setup_cmd,
            "description": description,
        }
    )
    checksum_lines.append(f"{sha256_hex}  {filename}")

# Write SHA256SUMS alongside tarballs
sums_path = os.path.join(tar_out_dir, "SHA256SUMS")
with open(sums_path, "w", encoding="utf-8", newline="\n") as sf:
    sf.write("\n".join(checksum_lines) + "\n")

# 4. Compare in --check mode or write registry.json atomically
existing_reg = None
if os.path.isfile(registry_path):
    with open(registry_path, "r", encoding="utf-8") as rf:
        existing_reg = json.load(rf)

if check_only:
    if existing_reg is None:
        sys.exit(f"Error: registry.json not found at {registry_path}")
    if existing_reg.get("schema_version") != 1:
        sys.exit(
            f"Error: unexpected schema_version in {registry_path}: {existing_reg.get('schema_version')!r}"
        )
    existing_modules = existing_reg.get("modules")
    if existing_modules != registry_modules:
        print(f"Error: {registry_path} is out of sync with built module tarballs.", file=sys.stderr)
        existing_by_slug = {
            m.get("slug"): m for m in (existing_modules or []) if isinstance(m, dict)
        }
        for mod in registry_modules:
            cur = existing_by_slug.get(mod["slug"])
            if cur != mod:
                print(f"  Mismatch for module '{mod['slug']}':", file=sys.stderr)
                for key in mod:
                    if not cur or cur.get(key) != mod[key]:
                        print(
                            f"    {key}: existing={cur.get(key) if cur else None!r} expected={mod[key]!r}",
                            file=sys.stderr,
                        )
        sys.exit(1)
    print(f"OK: verified {len(registry_modules)} deterministic module tarballs and {registry_path}.")
    sys.exit(0)

if updated_at_arg:
    updated_at = updated_at_arg
elif existing_reg and existing_reg.get("modules") == registry_modules and existing_reg.get("updated_at"):
    updated_at = str(existing_reg["updated_at"])
elif "SOURCE_DATE_EPOCH" in os.environ:
    updated_at = datetime.datetime.fromtimestamp(
        fixed_mtime, tz=datetime.timezone.utc
    ).strftime("%Y-%m-%d")
else:
    updated_at = datetime.datetime.now(tz=datetime.timezone.utc).strftime("%Y-%m-%d")

payload = {
    "schema_version": 1,
    "updated_at": updated_at,
    "modules": registry_modules,
}

reg_parent = os.path.dirname(os.path.abspath(registry_path))
os.makedirs(reg_parent, exist_ok=True)
tmp_reg = f"{registry_path}.tmp.{os.getpid()}"
with open(tmp_reg, "w", encoding="utf-8", newline="\n") as out_f:
    json.dump(payload, out_f, indent=2, ensure_ascii=False)
    out_f.write("\n")
os.replace(tmp_reg, registry_path)

print(f"Built {len(registry_modules)} module tarballs in {tar_out_dir}")
print(f"Wrote {registry_path}")
PY
