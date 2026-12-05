#!/bin/sh
set -e

TAR_FILE="${1:-}"
if [ -z "$TAR_FILE" ]; then
	for f in ./luci-app-geoip-guard-*.tar.gz; do
		if [ -f "$f" ]; then
			TAR_FILE="$f"
		fi
	done
fi

if [ -z "$TAR_FILE" ] || [ ! -f "$TAR_FILE" ]; then
	echo "错误：未找到安装包（用法：sh install.sh ./luci-app-geoip-guard-<version>.tar.gz）"
	exit 1
fi

echo "==> 检查运行环境..."
for bin in /usr/bin/ucode /usr/sbin/nft /usr/sbin/uhttpd; do
	if [ ! -x "$bin" ]; then
		echo "错误：缺少必要组件 $bin（需要 OpenWrt/ImmortalWrt 23.05+ firewall4 环境）"
		exit 1
	fi
done

# Backup existing config if upgrading
CFG_BAK=""
if [ -f /etc/config/geoip_guard ]; then
	CFG_BAK="/tmp/geoip_guard.cfg.bak.$$"
	cp /etc/config/geoip_guard "$CFG_BAK"
fi

echo "==> 解压安装文件 ($TAR_FILE)..."
tar -xzf "$TAR_FILE" -C /

if [ -n "$CFG_BAK" ] && [ -f "$CFG_BAK" ]; then
	echo "==> 保留已有配置文件 /etc/config/geoip_guard"
	mv "$CFG_BAK" /etc/config/geoip_guard
fi

chmod +x /etc/init.d/geoip_guard \
	/usr/libexec/geoip-guard/geoip-guard.uc \
	/usr/libexec/geoip-guard/log-collector.uc \
	/usr/libexec/geoip-guard/portal.uc \
	/usr/libexec/rpcd/luci.geoip_guard \
	/www/geoip-portal/cgi-bin/api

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

echo "==> 清理 LuCI 缓存并重启服务..."
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
/etc/init.d/rpcd restart
/etc/init.d/geoip_guard enable
/etc/init.d/geoip_guard restart

echo ""
echo "✔ GeoIP Guard 安装完成！"
echo "  请刷新 OpenWrt LuCI 网页 → 网络 → IP归属地拦截 进行配置。"
