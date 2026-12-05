#!/usr/bin/env python3
"""
Build a genuine OpenWrt / ImmortalWrt 23.05 & 24.10 opkg .ipk package in pure Python
(zero SDK or Docker dependency):
  dist/luci-app-geoip-guard_<version>_all.ipk

Usage:
  python3 scripts/build_ipk.py [--version 1.3.0-1] [--output-dir dist]
"""
import argparse
import io
import os
import re
import tarfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT, "luci-app-geoip-guard")
DEFAULT_DIST_DIR = os.path.join(ROOT, "dist")
VERSION_FILE = os.path.join(ROOT, "VERSION")
PKG_NAME = "luci-app-geoip-guard"
REPO_URL = "https://github.com/meesii/luci-app-geoip-guard"

EXEC_PATHS = {
    "etc/init.d/geoip_guard",
    "usr/libexec/geoip-guard/geoip-guard.uc",
    "usr/libexec/geoip-guard/log-collector.uc",
    "usr/libexec/geoip-guard/portal.uc",
    "usr/libexec/rpcd/luci.geoip_guard",
    "www/geoip-portal/cgi-bin/api",
}

POSTINST = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
CUR_V4="$(uci -q get geoip_guard.global.db_url || true)"
if [ -z "$CUR_V4" ] || [ "$CUR_V4" = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ipv4_source.txt" ]; then
\tuci set geoip_guard.global.db_url='https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb'
\tuci commit geoip_guard >/dev/null 2>&1 || true
fi
if [ -z "$(uci -q get geoip_guard.global.db_url_v6 || true)" ]; then
\tuci set geoip_guard.global.db_url_v6='https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb'
\tuci commit geoip_guard >/dev/null 2>&1 || true
fi
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
/etc/init.d/geoip_guard enable >/dev/null 2>&1 || true
/etc/init.d/geoip_guard restart >/dev/null 2>&1 || true
exit 0
"""

PRERM = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
if [ -x /etc/init.d/geoip_guard ]; then
\t/etc/init.d/geoip_guard stop >/dev/null 2>&1 || true
\t/etc/init.d/geoip_guard disable >/dev/null 2>&1 || true
fi
nft delete table inet geoip_guard >/dev/null 2>&1 || true
if uci -q get firewall.geoip_guard_portal >/dev/null 2>&1; then
\tuci delete firewall.geoip_guard_portal >/dev/null 2>&1 || true
\tuci commit firewall >/dev/null 2>&1 || true
\t/sbin/fw4 reload >/dev/null 2>&1 || true
fi
rm -rf /tmp/geoip-guard /tmp/luci-indexcache* /tmp/luci-modulecache
exit 0
"""

POSTRM = """#!/bin/sh
[ -n "${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
"""


def read_default_version() -> str:
    if os.path.isfile(VERSION_FILE):
        with open(VERSION_FILE, "r", encoding="utf-8") as f:
            ver = f.read().strip()
            if ver:
                return ver
    return "1.3.0"


def normalize_ipk_version(raw: str) -> str:
    v = raw.strip().lstrip("vV")
    if re.search(r"-r\d+$", v):
        return re.sub(r"-r(\d+)$", r"-\1", v)
    if re.search(r"-\d+$", v):
        return v
    return f"{v}-1"


def make_tar_info(name: str, is_dir: bool, mode: int, size: int, mtime: int) -> tarfile.TarInfo:
    ti = tarfile.TarInfo(name=name)
    ti.type = tarfile.DIRTYPE if is_dir else tarfile.REGTYPE
    ti.mode = mode
    ti.size = 0 if is_dir else size
    ti.uid = 0
    ti.gid = 0
    ti.uname = "root"
    ti.gname = "root"
    ti.mtime = mtime
    return ti


def build_data_tar_gz(mtime: int) -> tuple[bytes, int, int]:
    buf = io.BytesIO()
    dirs_seen = set()
    total_size = 0
    file_count = 0

    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        tf.addfile(make_tar_info("./", True, 0o755, 0, mtime))
        for dirpath, dirnames, filenames in os.walk(SRC_DIR):
            dirnames.sort()
            rel_dir = os.path.relpath(dirpath, SRC_DIR).replace(os.sep, "/")
            if rel_dir != ".":
                dir_entry = f"./{rel_dir}/"
                if dir_entry not in dirs_seen:
                    dirs_seen.add(dir_entry)
                    tf.addfile(make_tar_info(dir_entry, True, 0o755, 0, mtime))
            for fn in sorted(filenames):
                full = os.path.join(dirpath, fn)
                rel = os.path.relpath(full, SRC_DIR).replace(os.sep, "/")
                with open(full, "rb") as f:
                    data = f.read()
                if not rel.endswith(".dat"):
                    data = data.replace(b"\r\n", b"\n")
                mode = 0o755 if rel in EXEC_PATHS else 0o644
                tf.addfile(make_tar_info(f"./{rel}", False, mode, len(data), mtime), io.BytesIO(data))
                total_size += len(data)
                file_count += 1

    return buf.getvalue(), total_size, file_count


def build_control_tar_gz(pkg_ver: str, installed_size: int, mtime: int) -> bytes:
    control_txt = (
        f"Package: {PKG_NAME}\n"
        f"Version: {pkg_ver}\n"
        f"Depends: luci-base, firewall4, ucode, uhttpd\n"
        f"Section: luci\n"
        f"Category: LuCI\n"
        f"Architecture: all\n"
        f"Installed-Size: {installed_size}\n"
        f"License: MIT\n"
        f"Maintainer: meesii\n"
        f"Source: {REPO_URL}\n"
        f"Description: OpenWrt dual-stack IPv4/IPv6 city-level IP geolocation firewall\n"
        f" (ip2region xdb + nftables) with external temporary-allow web portal.\n"
    )
    conffiles_txt = "/etc/config/geoip_guard\n"

    entries = [
        ("./control", control_txt.encode("utf-8"), 0o644),
        ("./conffiles", conffiles_txt.encode("utf-8"), 0o644),
        ("./postinst", POSTINST.encode("utf-8"), 0o755),
        ("./prerm", PRERM.encode("utf-8"), 0o755),
        ("./postrm", POSTRM.encode("utf-8"), 0o755),
    ]

    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        tf.addfile(make_tar_info("./", True, 0o755, 0, mtime))
        for name, data, mode in entries:
            tf.addfile(make_tar_info(name, False, mode, len(data), mtime), io.BytesIO(data))
    return buf.getvalue()


def main() -> None:
    parser = argparse.ArgumentParser(description="Build OpenWrt 23.05/24.10 opkg .ipk package")
    parser.add_argument("--version", default="", help="Package version (e.g. 1.3.0 or 1.3.0-1)")
    parser.add_argument("--output-dir", default=DEFAULT_DIST_DIR, help="Output directory (default: dist)")
    args = parser.parse_args()

    pkg_ver = normalize_ipk_version(args.version or read_default_version())
    out_dir = os.path.abspath(args.output_dir)
    os.makedirs(out_dir, exist_ok=True)
    ipk_path = os.path.join(out_dir, f"{PKG_NAME}_{pkg_ver}_all.ipk")

    mtime = int(os.environ.get("SOURCE_DATE_EPOCH") or time.time())
    data_tgz, installed_size, file_count = build_data_tar_gz(mtime)
    control_tgz = build_control_tar_gz(pkg_ver, installed_size, mtime)
    debian_binary = b"2.0\n"

    with tarfile.open(ipk_path, mode="w:gz", format=tarfile.GNU_FORMAT) as tf:
        tf.addfile(make_tar_info("./debian-binary", False, 0o644, len(debian_binary), mtime), io.BytesIO(debian_binary))
        tf.addfile(make_tar_info("./data.tar.gz", False, 0o644, len(data_tgz), mtime), io.BytesIO(data_tgz))
        tf.addfile(make_tar_info("./control.tar.gz", False, 0o644, len(control_tgz), mtime), io.BytesIO(control_tgz))

    print(
        f"Built {ipk_path} ({os.path.getsize(ipk_path):,} bytes, "
        f"{file_count} files, installed_size={installed_size:,} bytes)"
    )


if __name__ == "__main__":
    main()
