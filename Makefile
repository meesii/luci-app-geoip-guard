include $(TOPDIR)/rules.mk

PKG_NAME:=luci-app-geoip-guard
PKG_VERSION:=1.3.0
PKG_RELEASE:=1

PKG_LICENSE:=MIT
PKG_LICENSE_FILES:=LICENSE
PKG_MAINTAINER:=meesii <https://github.com/meesii/luci-app-geoip-guard>

include $(INCLUDE_DIR)/package.mk

define Package/luci-app-geoip-guard
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=Dual-stack IPv4/IPv6 city-level GeoIP firewall with temp-allow portal
  URL:=https://github.com/meesii/luci-app-geoip-guard
  DEPENDS:=+luci-base +firewall4 +ucode +uhttpd
  PKGARCH:=all
endef

define Package/luci-app-geoip-guard/description
  OpenWrt / ImmortalWrt dual-stack IPv4/IPv6 city-level IP geolocation firewall
  powered by ip2region offline databases, nftables, and ucode, with an external
  temporary-allow web portal and 30-day access audit logging.
endef

define Package/luci-app-geoip-guard/conffiles
/etc/config/geoip_guard
endef

define Build/Compile
endef

define Package/luci-app-geoip-guard/install
	$(CP) ./luci-app-geoip-guard/* $(1)/
	$(CHMOD) 0755 \
		$(1)/etc/init.d/geoip_guard \
		$(1)/usr/libexec/geoip-guard/geoip-guard.uc \
		$(1)/usr/libexec/geoip-guard/log-collector.uc \
		$(1)/usr/libexec/geoip-guard/portal.uc \
		$(1)/usr/libexec/rpcd/luci.geoip_guard \
		$(1)/www/geoip-portal/cgi-bin/api
endef

define Package/luci-app-geoip-guard/postinst
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
CUR_V4="$$(uci -q get geoip_guard.global.db_url)"
if [ -z "$$CUR_V4" ] || [ "$$CUR_V4" = "https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ipv4_source.txt" ]; then
	uci set geoip_guard.global.db_url='https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb'
	uci commit geoip_guard >/dev/null 2>&1 || true
fi
if [ -z "$$(uci -q get geoip_guard.global.db_url_v6)" ]; then
	uci set geoip_guard.global.db_url_v6='https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb'
	uci commit geoip_guard >/dev/null 2>&1 || true
fi
rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
/etc/init.d/geoip_guard enable >/dev/null 2>&1 || true
/etc/init.d/geoip_guard restart >/dev/null 2>&1 || true
exit 0
endef

define Package/luci-app-geoip-guard/prerm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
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
endef

define Package/luci-app-geoip-guard/postrm
#!/bin/sh
[ -n "$${IPKG_INSTROOT}" ] && exit 0
/etc/init.d/rpcd restart >/dev/null 2>&1 || true
exit 0
endef

$(eval $(call BuildPackage,luci-app-geoip-guard))
