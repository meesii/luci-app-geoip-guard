#!/usr/bin/env python3
"""
Compile ip2region_v4.xdb and ip2region_v6.xdb into compact China-only city-level databases:
  - cn_ip.dat:  fixed-width 26-byte ASCII lines (IPv4):
      HHHHHHHH,HHHHHHHH,RRR,III\n
  - cn_ip6.dat: fixed-width 74-byte ASCII lines (IPv6):
      32hex,32hex,RRR,III\n
  - regions.json: unified province->cities tree, regions, isps, v4/v6 counts & metadata.

Usage:
  # Compile from local data/ip2region_v4.xdb & data/ip2region_v6.xdb
  python3 scripts/build_db.py

  # Compile from explicit paths (legacy positional syntax supported)
  python3 scripts/build_db.py path/to/v4.xdb path/to/v6.xdb path/to/out_dir

  # Download latest upstream ip2region xdb files and compile directly
  python3 scripts/build_db.py --download
"""
import argparse
import collections
import datetime
import json
import os
import struct
import sys
import tempfile
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_V4_PATH = os.path.join(ROOT, "data", "ip2region_v4.xdb")
DEFAULT_V6_PATH = os.path.join(ROOT, "data", "ip2region_v6.xdb")
DEFAULT_OUT_DIR = os.path.join(ROOT, "luci-app-geoip-guard", "usr", "share", "geoip-guard")

DEFAULT_V4_URL = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb"
DEFAULT_V6_URL = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb"


def download_file(url: str, dest: str) -> None:
    print(f"Downloading {url} ...")
    req = urllib.request.Request(url, headers={"User-Agent": "luci-app-geoip-guard-builder"})
    with urllib.request.urlopen(req, timeout=120) as resp, open(dest, "wb") as out:
        while True:
            chunk = resp.read(65536)
            if not chunk:
                break
            out.write(chunk)
    print(f"Saved {dest} ({os.path.getsize(dest):,} bytes)")


def parse_xdb(path: str):
    with open(path, "rb") as f:
        buf = f.read()
    ver, idx_pol, created_at, start_ptr, end_ptr, ip_ver, ptr_bytes = struct.unpack_from("<HHIIIHH", buf, 0)
    is_v6 = (ip_ver == 6)
    rec_size = 38 if is_v6 else 14
    n = (end_ptr - start_ptr) // rec_size + 1
    rows = []
    for i in range(n):
        off = start_ptr + i * rec_size
        if is_v6:
            s_int = int.from_bytes(buf[off:off + 16], "big")
            e_int = int.from_bytes(buf[off + 16:off + 32], "big")
            dlen, dptr = struct.unpack_from("<HI", buf, off + 32)
        else:
            s_int, e_int, dlen, dptr = struct.unpack_from("<IIHI", buf, off)
        reg = buf[dptr:dptr + dlen].decode("utf-8", errors="replace")
        parts = reg.split("|")
        if len(parts) < 4 or parts[0] != "中国":
            continue
        prov = parts[1] if parts[1] and parts[1] != "0" else "未知省份"
        city = parts[2] if parts[2] and parts[2] != "0" else prov
        isp = parts[3] if parts[3] and parts[3] != "0" else "未知运营商"
        rows.append((s_int, e_int, prov, city, isp))
    rows.sort(key=lambda x: (x[0], x[1]))
    merged = []
    for r in rows:
        s_int, e_int, prov, city, isp = r
        if (
            merged
            and merged[-1][2] == prov
            and merged[-1][3] == city
            and merged[-1][4] == isp
            and merged[-1][1] + 1 >= s_int
        ):
            merged[-1] = (merged[-1][0], max(merged[-1][1], e_int), prov, city, isp)
        else:
            merged.append(r)
    return merged


def build(v4_path: str, v6_path: str, out_dir: str) -> None:
    os.makedirs(out_dir, exist_ok=True)
    v4_rows = parse_xdb(v4_path)
    v6_rows = parse_xdb(v6_path)

    if len(v4_rows) < 1000:
        raise RuntimeError(f"Too few China IPv4 records parsed ({len(v4_rows)}), aborting.")
    if len(v6_rows) < 100:
        raise RuntimeError(f"Too few China IPv6 records parsed ({len(v6_rows)}), aborting.")

    prov_cities = collections.defaultdict(set)
    isp_map = {}
    isp_list = []

    for rows in (v4_rows, v6_rows):
        for _, _, prov, city, isp in rows:
            prov_cities[prov].add(city)
            if isp not in isp_map:
                isp_map[isp] = len(isp_list)
                isp_list.append(isp)

    tree = {}
    region_map = {}
    region_list = []
    for prov in sorted(prov_cities.keys()):
        cities = sorted(prov_cities[prov])
        tree[prov] = cities
        for city in cities:
            region_map[(prov, city)] = len(region_list)
            region_list.append([prov, city])

    assert len(region_list) < 4096, f"Too many regions: {len(region_list)}"
    assert len(isp_list) < 4096, f"Too many ISPs: {len(isp_list)}"

    dat4_path = os.path.join(out_dir, "cn_ip.dat")
    with open(dat4_path, "w", encoding="ascii", newline="\n") as f:
        for s_int, e_int, prov, city, isp in v4_rows:
            rid = region_map[(prov, city)]
            iid = isp_map[isp]
            f.write(f"{s_int:08x},{e_int:08x},{rid:03x},{iid:03x}\n")

    dat6_path = os.path.join(out_dir, "cn_ip6.dat")
    with open(dat6_path, "w", encoding="ascii", newline="\n") as f:
        for s_int, e_int, prov, city, isp in v6_rows:
            rid = region_map[(prov, city)]
            iid = isp_map[isp]
            f.write(f"{s_int:032x},{e_int:032x},{rid:03x},{iid:03x}\n")

    meta = {
        "version": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d"),
        "source": "ip2region xdb (China v4+v6)",
        "record_len": 26,
        "record_len_v6": 74,
        "count": len(v4_rows),
        "count_v6": len(v6_rows),
        "province_count": len(tree),
        "city_count": len(region_list),
        "tree": tree,
        "regions": region_list,
        "isps": isp_list,
    }
    meta_path = os.path.join(out_dir, "regions.json")
    with open(meta_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(meta, f, ensure_ascii=False, separators=(",", ":"))

    print(f"Built {dat4_path} ({os.path.getsize(dat4_path):,} bytes, {len(v4_rows):,} v4 records)")
    print(f"Built {dat6_path} ({os.path.getsize(dat6_path):,} bytes, {len(v6_rows):,} v6 records)")
    print(
        f"Built {meta_path} ({os.path.getsize(meta_path):,} bytes, "
        f"{len(tree)} provinces, {len(region_list)} cities, {len(isp_list)} ISPs)"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Compile ip2region v4+v6 .xdb into compact GeoIP Guard databases")
    parser.add_argument("positional", nargs="*", help="[v4_xdb] [v6_xdb] [out_dir]")
    parser.add_argument("--download", action="store_true", help="Download latest ip2region v4/v6 xdb before compiling")
    parser.add_argument("--v4-url", default=DEFAULT_V4_URL, help="IPv4 xdb download URL (used with --download)")
    parser.add_argument("--v6-url", default=DEFAULT_V6_URL, help="IPv6 xdb download URL (used with --download)")
    parser.add_argument("--out-dir", default="", help="Output directory (default: luci-app-geoip-guard/usr/share/geoip-guard)")
    args = parser.parse_args()

    out_dir = args.out_dir or (args.positional[2] if len(args.positional) > 2 else DEFAULT_OUT_DIR)

    if args.download:
        with tempfile.TemporaryDirectory(prefix="geoip_xdb_") as tmp:
            v4_path = os.path.join(tmp, "ip2region_v4.xdb")
            v6_path = os.path.join(tmp, "ip2region_v6.xdb")
            download_file(args.v4_url, v4_path)
            download_file(args.v6_url, v6_path)
            build(v4_path, v6_path, out_dir)
    else:
        v4_path = args.positional[0] if len(args.positional) > 0 else DEFAULT_V4_PATH
        v6_path = args.positional[1] if len(args.positional) > 1 else DEFAULT_V6_PATH
        build(v4_path, v6_path, out_dir)


if __name__ == "__main__":
    main()
