#!/usr/bin/env python3
"""
Build a genuine OpenWrt / ImmortalWrt 25.12+ v3 .apk package using official `apk mkpkg`
(apk-tools 3.x), either natively when apk-tools 3.x is installed or inside an `alpine:edge`
Docker container.

Usage:
  python3 scripts/build_apk.py [--version 1.3.0-r1] [--output-dir dist] [--image alpine:edge]
"""
import argparse
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC_DIR = os.path.join(ROOT, "luci-app-geoip-guard")
DEFAULT_DIST_DIR = os.path.join(ROOT, "dist")
VERSION_FILE = os.path.join(ROOT, "VERSION")
PKG_NAME = "luci-app-geoip-guard"
REPO_URL = "https://github.com/meesii/luci-app-geoip-guard"

BUILD_SH = r"""set -eu
TMP_WORK="$(mktemp -d)"
trap 'rm -rf "$TMP_WORK"' EXIT

STAGE="$TMP_WORK/stage"
SCRIPTS="$TMP_WORK/scripts"
mkdir -p "$STAGE" "$SCRIPTS"
cp -a "$SRC_DIR/." "$STAGE/"

# Normalize LF line endings for all non-.dat files
find "$STAGE" -type f ! -name '*.dat' -exec sed -i 's/\r$//' {} +

# Set exact POSIX permissions
find "$STAGE" -type d -exec chmod 755 {} +
find "$STAGE" -type f -exec chmod 644 {} +
chmod 755 \
  "$STAGE/etc/init.d/geoip_guard" \
  "$STAGE/usr/libexec/geoip-guard/geoip-guard.uc" \
  "$STAGE/usr/libexec/geoip-guard/log-collector.uc" \
  "$STAGE/usr/libexec/geoip-guard/portal.uc" \
  "$STAGE/usr/libexec/rpcd/luci.geoip_guard" \
  "$STAGE/www/geoip-portal/cgi-bin/api"

if [ "$(id -u)" = "0" ]; then
  chown -R 0:0 "$STAGE"
fi

cat << 'EOF' > "$SCRIPTS/post-install"
#!/bin/sh
# Migrate legacy txt default URL to xdb and set default v6 xdb URL if missing
CUR_V4="$(uci -q get geoip_guard.global.db_url || true)"
if [ -z "$CUR_V4" ] || [ "$CUR_V4" = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ipv4_source.txt" ]; then
	uci set geoip_guard.global.db_url='https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb'
	uci commit geoip_guard >/dev/null 2>&1 || true
fi
if [ -z "$(uci -q get geoip_guard.global.db_url_v6 || true)" ]; then
	uci set geoip_guard.global.db_url_v6='https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb'
	uci commit geoip_guard >/dev/null 2>&1 || true
fi
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
/etc/init.d/geoip_guard enable >/dev/null 2>&1 || true
/etc/init.d/geoip_guard restart >/dev/null 2>&1 || true
exit 0
EOF

cat << 'EOF' > "$SCRIPTS/pre-deinstall"
#!/bin/sh
if [ -x /etc/init.d/geoip_guard ]; then
	/etc/init.d/geoip_guard stop >/dev/null 2>&1 || true
	/etc/init.d/geoip_guard disable >/dev/null 2>&1 || true
fi
nft delete table inet geoip_guard >/dev/null 2>&1 || true
if uci -q get firewall.geoip_guard_portal >/dev/null 2>&1; then
	uci delete firewall.geoip_guard_portal >/dev/null 2>&1 || true
	uci commit firewall >/dev/null 2>&1 || true
	/sbin/fw4 reload >/dev/null 2>&1 || true
fi
rm -rf /tmp/geoip-guard /tmp/luci-indexcache* /tmp/luci-modulecache
exit 0
EOF

cat << 'EOF' > "$SCRIPTS/post-deinstall"
#!/bin/sh
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
EOF
chmod 755 "$SCRIPTS"/*

apk mkpkg \
  --compat 3.0.0 \
  --files "$STAGE" \
  --info "name:luci-app-geoip-guard" \
  --info "version:${PKG_VER}" \
  --info "description:OpenWrt dual-stack IPv4/IPv6 city-level IP geolocation firewall (ip2region xdb + nftables) with external temp-allow portal" \
  --info "arch:noarch" \
  --info "license:MIT" \
  --info "origin:luci-app-geoip-guard" \
  --info "url:${REPO_URL}" \
  --info "depends:luci-base firewall4 ucode uhttpd" \
  --script "post-install:$SCRIPTS/post-install" \
  --script "post-upgrade:$SCRIPTS/post-install" \
  --script "pre-deinstall:$SCRIPTS/pre-deinstall" \
  --script "post-deinstall:$SCRIPTS/post-deinstall" \
  --output "${DIST_DIR}/luci-app-geoip-guard-${PKG_VER}.apk"
"""


def read_default_version() -> str:
    if os.path.isfile(VERSION_FILE):
        with open(VERSION_FILE, "r", encoding="utf-8") as f:
            ver = f.read().strip()
            if ver:
                return ver
    return "1.3.0"


def normalize_apk_version(raw: str) -> str:
    v = raw.strip().lstrip("vV")
    if re.search(r"-r\d+$", v):
        normalized = v
    elif re.search(r"-\d+$", v):
        normalized = re.sub(r"-(\d+)$", r"-r\1", v)
    else:
        normalized = f"{v}-r1"
    if not re.match(r"^[0-9]+(\.[0-9]+)*(_(alpha|beta|pre|rc|p)[0-9]*)?(-r[0-9]+)$", normalized):
        raise ValueError(f"Invalid apk version format: {raw!r} -> {normalized!r}")
    return normalized


def has_native_apk_mkpkg() -> bool:
    if not shutil.which("apk"):
        return False
    res = subprocess.run(["apk", "mkpkg", "--help"], capture_output=True, text=True)
    return res.returncode == 0


def main() -> None:
    parser = argparse.ArgumentParser(description="Build OpenWrt 25.12+ .apk v3 package")
    parser.add_argument("--version", default="", help="Package version (e.g. 1.3.0 or 1.3.0-r1)")
    parser.add_argument("--output-dir", default=DEFAULT_DIST_DIR, help="Output directory (default: dist)")
    parser.add_argument("--image", default="alpine:edge", help="Docker image with apk-tools 3.x (default: alpine:edge)")
    parser.add_argument("--native", action="store_true", help="Force native apk mkpkg instead of Docker")
    args = parser.parse_args()

    pkg_ver = normalize_apk_version(args.version or read_default_version())
    out_dir = os.path.abspath(args.output_dir)
    os.makedirs(out_dir, exist_ok=True)
    apk_filename = f"{PKG_NAME}-{pkg_ver}.apk"
    apk_path = os.path.join(out_dir, apk_filename)

    use_native = args.native or has_native_apk_mkpkg()
    if use_native:
        env = os.environ.copy()
        env.update({
            "SRC_DIR": SRC_DIR,
            "DIST_DIR": out_dir,
            "PKG_VER": pkg_ver,
            "REPO_URL": REPO_URL,
        })
        res = subprocess.run(["sh", "-c", BUILD_SH], env=env, capture_output=True, text=True)
    else:
        cmd = [
            "docker", "run", "--rm",
            "-e", "SRC_DIR=/src",
            "-e", "DIST_DIR=/dist",
            "-e", f"PKG_VER={pkg_ver}",
            "-e", f"REPO_URL={REPO_URL}",
            "-v", f"{SRC_DIR}:/src:ro",
            "-v", f"{out_dir}:/dist",
            args.image,
            "sh", "-c", BUILD_SH,
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)

    if res.returncode != 0:
        if res.stdout:
            print("STDOUT:", res.stdout)
        if res.stderr:
            print("STDERR:", res.stderr, file=sys.stderr)
        sys.exit(res.returncode)

    if not os.path.isfile(apk_path):
        print(f"ERROR: Expected APK not found at {apk_path}", file=sys.stderr)
        sys.exit(1)

    with open(apk_path, "rb") as f:
        magic = f.read(4)
    if magic != b"ADBd":
        print(f"ERROR: Unexpected APK v3 header {magic!r} (expected b'ADBd')", file=sys.stderr)
        sys.exit(1)

    print(f"Built {apk_path} ({os.path.getsize(apk_path):,} bytes, format=ADBv3)")


if __name__ == "__main__":
    main()
