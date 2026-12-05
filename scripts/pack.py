#!/usr/bin/env python3
"""
Package luci-app-geoip-guard into a universal .tar.gz archive with LF line endings and POSIX modes,
and copy LF-normalized install.sh / uninstall.sh helpers into the output directory.

Usage:
  python3 scripts/pack.py [--version 1.3.0] [--output-dir dist]
"""
import argparse
import io
import os
import tarfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT, "luci-app-geoip-guard")
SCRIPTS_DIR = os.path.join(ROOT, "scripts")
DEFAULT_DIST_DIR = os.path.join(ROOT, "dist")
VERSION_FILE = os.path.join(ROOT, "VERSION")
PKG_NAME = "luci-app-geoip-guard"

EXEC_PATHS = {
    "etc/init.d/geoip_guard",
    "usr/libexec/geoip-guard/geoip-guard.uc",
    "usr/libexec/geoip-guard/log-collector.uc",
    "usr/libexec/geoip-guard/portal.uc",
    "usr/libexec/rpcd/luci.geoip_guard",
    "www/geoip-portal/cgi-bin/api",
}


def read_default_version() -> str:
    if os.path.isfile(VERSION_FILE):
        with open(VERSION_FILE, "r", encoding="utf-8") as f:
            ver = f.read().strip()
            if ver:
                return ver
    return "1.3.0"


def copy_helper_script(name: str, out_dir: str) -> None:
    src = os.path.join(SCRIPTS_DIR, name)
    if not os.path.isfile(src):
        return
    with open(src, "rb") as f:
        data = f.read().replace(b"\r\n", b"\n")
    dst = os.path.join(out_dir, name)
    with open(dst, "wb") as f:
        f.write(data)
    try:
        os.chmod(dst, 0o755)
    except OSError:
        pass


def main() -> None:
    parser = argparse.ArgumentParser(description="Package luci-app-geoip-guard into universal .tar.gz")
    parser.add_argument("--version", default="", help="Archive version (e.g. 1.3.0)")
    parser.add_argument("--output-dir", default=DEFAULT_DIST_DIR, help="Output directory (default: dist)")
    parser.add_argument("--no-scripts", action="store_true", help="Do not copy install.sh / uninstall.sh to output-dir")
    args = parser.parse_args()

    ver = (args.version or read_default_version()).strip().lstrip("vV")
    out_dir = os.path.abspath(args.output_dir)
    os.makedirs(out_dir, exist_ok=True)
    tar_path = os.path.join(out_dir, f"{PKG_NAME}-{ver}.tar.gz")
    mtime = int(os.environ.get("SOURCE_DATE_EPOCH") or time.time())

    count = 0
    with tarfile.open(tar_path, "w:gz", format=tarfile.GNU_FORMAT) as tf:
        for dirpath, dirnames, filenames in os.walk(SRC_DIR):
            dirnames.sort()
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, SRC_DIR).replace(os.sep, "/")
                with open(full, "rb") as f:
                    data = f.read()
                if not rel.endswith(".dat"):
                    data = data.replace(b"\r\n", b"\n")
                ti = tarfile.TarInfo(name=rel)
                ti.size = len(data)
                ti.mode = 0o755 if rel in EXEC_PATHS else 0o644
                ti.uid = 0
                ti.gid = 0
                ti.uname = "root"
                ti.gname = "root"
                ti.mtime = mtime
                tf.addfile(ti, io.BytesIO(data))
                count += 1

    if not args.no_scripts:
        copy_helper_script("install.sh", out_dir)
        copy_helper_script("uninstall.sh", out_dir)

    print(f"Packed {count} files -> {tar_path} ({os.path.getsize(tar_path):,} bytes)")


if __name__ == "__main__":
    main()
