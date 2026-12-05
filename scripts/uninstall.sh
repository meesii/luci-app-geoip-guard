#!/bin/sh
set -e

echo "==> 停止并禁用 GeoIP Guard 服务..."
if [ -x /etc/init.d/geoip_guard ]; then
	/etc/init.d/geoip_guard stop 2>/dev/null || true
	/etc/init.d/geoip_guard disable 2>/dev/null || true
fi

nft delete table inet geoip_guard 2>/dev/null || true

# Remove managed firewall portal rule if present
if uci -q get firewall.geoip_guard_portal >/dev/null 2>&1; then
	uci delete firewall.geoip_guard_portal
	uci commit firewall
	/sbin/fw4 reload 2>/dev/null || true
fi

echo "==> 移除插件文件..."
rm -f /etc/init.d/geoip_guard
rm -f /usr/libexec/rpcd/luci.geoip_guard
rm -f /usr/share/luci/menu.d/luci-app-geoip-guard.json
rm -f /usr/share/rpcd/acl.d/luci-app-geoip-guard.json
rm -rf /usr/libexec/geoip-guard
rm -rf /usr/share/geoip-guard
rm -rf /www/luci-static/resources/view/geoip_guard
rm -rf /www/geoip-portal
rm -rf /tmp/geoip-guard

if [ "$1" = "--purge" ]; then
	rm -f /etc/config/geoip_guard
	rm -rf /etc/geoip-guard
	echo "  已同时删除配置文件 /etc/config/geoip_guard 与历史访问日志 /etc/geoip-guard"
else
	echo "  已保留配置文件 /etc/config/geoip_guard 与日志（如需一并删除请加 --purge 参数）"
fi

rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
/etc/init.d/rpcd restart 2>/dev/null || true

echo "✔ GeoIP Guard 卸载完成。"
