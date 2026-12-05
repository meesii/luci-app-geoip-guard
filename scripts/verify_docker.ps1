$ErrorActionPreference = "Stop"

# Recreate ephemeral WAN/LAN containers with NET_ADMIN
docker rm -f geoip-sim-wan geoip-sim-lan 2>$null | Out-Null
docker run -d --name geoip-sim-wan --network none --cap-add NET_ADMIN immortalwrt/rootfs:x86-64-openwrt-25.12 sleep 600 | Out-Null
docker run -d --name geoip-sim-lan --network none --cap-add NET_ADMIN immortalwrt/rootfs:x86-64-openwrt-25.12 sleep 600 | Out-Null

$pidR = docker inspect -f '{{.State.Pid}}' openwrt-geoip-test
$pidW = docker inspect -f '{{.State.Pid}}' geoip-sim-wan
$pidL = docker inspect -f '{{.State.Pid}}' geoip-sim-lan
Write-Host "PIDs -> Router:$pidR WAN:$pidW LAN:$pidL"

# Clean old veths inside router if any, then wire fresh pairs
wsl -d kiri -u root sh -c "
nsenter -t $pidR -n /sbin/ip link del vwan_r 2>/dev/null || true
nsenter -t $pidR -n /sbin/ip link del vlan_r 2>/dev/null || true
/sbin/ip link del vwan_r 2>/dev/null || true
/sbin/ip link del vlan_r 2>/dev/null || true
/sbin/ip link add vwan_r type veth peer name vwan_c
/sbin/ip link add vlan_r type veth peer name vlan_s
/sbin/ip link set vwan_r netns $pidR
/sbin/ip link set vwan_c netns $pidW
/sbin/ip link set vlan_r netns $pidR
/sbin/ip link set vlan_s netns $pidL
echo 'Veth pairs wired!'
"

docker exec openwrt-geoip-test sh -c '
sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip addr flush dev vwan_r; ip link set vwan_r up
ip addr add 10.200.0.1/24 dev vwan_r
ip addr flush dev vlan_r; ip link set vlan_r up
ip addr add 192.168.100.1/24 dev vlan_r
for ip in 119.29.29.29 14.17.22.40 115.239.211.112 114.114.114.114 8.8.8.8; do
  ip route replace $ip/32 via 10.200.0.2 dev vwan_r
done
'

docker exec geoip-sim-wan sh -c '
ip link set lo up
ip link set vwan_c up
ip addr add 10.200.0.2/24 dev vwan_c
for ip in 119.29.29.29 14.17.22.40 115.239.211.112 114.114.114.114 8.8.8.8; do
  ip addr add $ip/32 dev vwan_c
done
ip route replace default via 10.200.0.1 dev vwan_c
'

docker exec geoip-sim-lan sh -c '
ip link set lo up
ip link set vlan_s up
ip addr add 192.168.100.10/24 dev vlan_s
ip addr add 192.168.100.25/24 dev vlan_s
ip route replace default via 192.168.100.1 dev vlan_s
/usr/sbin/uhttpd -h /www -p 192.168.100.10:8080 -p 192.168.100.10:9000 -p 192.168.100.25:443 -p 192.168.100.25:8005 -p 192.168.100.25:8099
'

Write-Host "`n=== 1. Real TCP Kernel-Level Packet Interception Tests ==="
wsl -d kiri -u root nsenter -t $pidW -n python3 -c "
import socket, sys

tests = [
    ('119.29.29.29',    '192.168.100.10', 8080, 'BLOCK', 'Rule1 黑名单(单IP+单端口): 北京 -> .10:8080'),
    ('14.17.22.40',     '192.168.100.10', 8080, 'BLOCK', 'Rule1 黑名单(单IP+单端口): 深圳 -> .10:8080'),
    ('115.239.211.112', '192.168.100.10', 8080, 'ALLOW', 'Rule1 黑名单放行: 杭州 -> .10:8080'),
    ('115.239.211.112', '192.168.100.25', 443,  'ALLOW', 'Rule2 白名单(IP段+多端口/范围): 杭州 -> .25:443'),
    ('115.239.211.112', '192.168.100.25', 8005, 'ALLOW', 'Rule2 白名单(IP段+多端口/范围): 杭州 -> .25:8005'),
    ('119.29.29.29',    '192.168.100.25', 8005, 'BLOCK', 'Rule2 白名单拦截: 北京 -> .25:8005'),
    ('8.8.8.8',         '192.168.100.25', 443,  'BLOCK', 'Rule2 白名单拦截: 海外 -> .25:443'),
    ('119.29.29.29',    '192.168.100.25', 8099, 'ALLOW', 'Rule2 端口范围外放行: 北京 -> .25:8099'),
    ('10.200.0.2',      '192.168.100.25', 443,  'ALLOW', '私有地址自动豁免: 10.200.0.2 -> .25:443'),
    ('114.114.114.114', '192.168.100.10', 9000, 'BLOCK', 'Rule3 省级黑名单(CIDR): 江苏南京 -> .10:9000'),
    ('119.29.29.29',    '192.168.100.10', 9000, 'ALLOW', 'Rule3 省级黑名单放行: 北京 -> .10:9000'),
]

for src, dst, port, expect, desc in tests:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.2)
    s.bind((src, 0))
    try:
        s.connect((dst, port))
        actual = 'ALLOW'
    except Exception:
        actual = 'BLOCK'
    finally:
        s.close()
    if actual != expect:
        print(f'[FAIL] {desc} ({src} -> {dst}:{port}) => got {actual}, expected {expect}')
        sys.exit(1)
    print(f'[PASS] {desc} ({src} -> {dst}:{port}) => {actual}')
"

Write-Host "`n=== 2. Live Temporary Allow & Revoke Real Traffic Test ==="
docker exec openwrt-geoip-test ucode /usr/libexec/geoip-guard/geoip-guard.uc temp-add 119.29.29.29 300 "实时放行验证"
wsl -d kiri -u root nsenter -t $pidW -n python3 -c "
import socket, sys
for dst, port in [('192.168.100.10', 8080), ('192.168.100.25', 8005)]:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(1.5)
    s.bind(('119.29.29.29', 0))
    s.connect((dst, port))
    s.close()
    print(f'[PASS] 临时放行实时生效: 119.29.29.29(北京) -> {dst}:{port} => ALLOW')
"
docker exec openwrt-geoip-test ucode /usr/libexec/geoip-guard/geoip-guard.uc temp-del 119.29.29.29
wsl -d kiri -u root nsenter -t $pidW -n python3 -c "
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.settimeout(1.2)
s.bind(('119.29.29.29', 0))
try:
    s.connect(('192.168.100.10', 8080))
    print('[FAIL] Expected BLOCK after temp-del')
    sys.exit(1)
except Exception:
    print('[PASS] 撤销临时放行后恢复拦截: 119.29.29.29(北京) -> 192.168.100.10:8080 => BLOCK')
finally:
    s.close()
"

Write-Host "`n=== 3. Live nftables Hit Counters via ubus ==="
docker exec openwrt-geoip-test ubus call luci.geoip_guard status

# Cleanup ephemeral sim containers
docker rm -f geoip-sim-wan geoip-sim-lan 2>$null | Out-Null
