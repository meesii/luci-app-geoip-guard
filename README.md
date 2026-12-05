<div align="center">

# GeoIP Guard (`luci-app-geoip-guard`)

**专为 OpenWrt / ImmortalWrt 打造的 IPv4/IPv6 双栈市级 IP 归属地防火墙与对外临时放行门户**

基于 `firewall4` (`nftables`) + `ucode` + `ip2region` 离线数据库 · 纯脚本零架构依赖 · 内核级线速拦截

[![Latest Release](https://img.shields.io/github/v/release/meesii/luci-app-geoip-guard?style=flat-square&logo=github)](https://github.com/meesii/luci-app-geoip-guard/releases)
[![Build & Release](https://img.shields.io/github/actions/workflow/status/meesii/luci-app-geoip-guard/build-and-release.yml?style=flat-square&logo=githubactions&label=Build%20%26%20Release)](https://github.com/meesii/luci-app-geoip-guard/actions/workflows/build-and-release.yml)
[![OpenWrt](https://img.shields.io/badge/OpenWrt%20%2F%20ImmortalWrt-23.05%20%7C%2024.10%20%7C%2025.12-00B5E2?style=flat-square&logo=openwrt)](https://openwrt.org/)
[![Arch](https://img.shields.io/badge/Arch-noarch%20%2F%20all-6366F1?style=flat-square)](#环境要求)
[![License](https://img.shields.io/github/license/meesii/luci-app-geoip-guard?style=flat-square)](LICENSE)

[核心特性](#核心特性) · [架构原理](#架构原理) · [安装指南](#安装指南) · [快速上手](#快速上手) · [对外放行门户](#对外临时放行门户) · [自动构建与发布](#本地构建与-github-actions-发布)

</div>

---

## 项目简介

家庭宽带拥有公网 IPv4 或 IPv6 后，将 NAS、远程桌面、自建面板或路由器端口暴露到公网时，常面临来自海外与异地云机房的持续扫描和暴力破解。

**GeoIP Guard** 是一款面向现代 **OpenWrt / ImmortalWrt (`firewall4` + `ucode`)** 系统的轻量级 LuCI 安全插件。它在路由器内核 `nftables` 层按**国内省/市归属地**与**运营商属性**对入站/转发流量进行线速过滤，并内置一套独立的**远程临时放行网页门户**——外出出差或跨城移动时，无需提前开放全网端口，打开门户验证身份即可一键将当前公网 IP 临时加入内核白名单，到期自动失效。

---

## 核心特性

### 1. 国内精确到地级市 · IPv4 / IPv6 双栈离线库
- **极简离线索引**：基于 [`ip2region`](https://github.com/lionsoul2014/ip2region) 官方 `v4 + v6` `.xdb` 编译为紧凑定长二分索引库（IPv4 26 字节定长 + IPv6 74 字节定长），内置覆盖 **37 省 / 485 市 / 1,716 运营商**（IPv4 `65,321` 条 + IPv6 `9,401` 条）。
- **轻量零依赖**：纯 `ucode` + 原生 LuCI JS 视图实现，安装包仅约 **560 KB**，不依赖 MaxMind 账号、无需外部 GeoIP 二进制或数据库守护进程，全架构（`x86_64` / `aarch64` / `arm` / `mips` / `riscv64`）通用。
- **一键后台热更新**：支持在 LuCI 界面直接异步下载最新 `.xdb`（兼容 `.txt`）并原生解析重建索引，自动平滑重载 `nftables` 规则。

### 2. 三种拦截模式 + 基础运营商过滤
- **黑名单模式 (`blacklist`)**：拦截指定省/市的外部请求，放行其他地区。
- **白名单模式 (`whitelist`)**：仅放行所选省/市，默认拦截其余所有国内异地与海外访问。
  - 支持开启 **「仅放行基础运营商」**：在白名单模式下自动识别并仅放行电信、联通、移动、广电等民用宽带与蜂窝网络，过滤同城阿里云、腾讯云、华为云、AWS、BGP/IDC 等云厂商机房扫描。
- **零信任严格模式 (`block_all` · 仅临时放行)**：默认拦截**全部**外部 IPv4/IPv6 入站流量，仅允许通过临时放行白名单的 IP 访问，适合高敏感端口（如 SSH、管理面板）。

### 3. 精细化目标匹配与无侵入内核架构
- **灵活目标规则**：
  - 内网目标 IPv4 支持单 IP（`192.168.1.100`）、CIDR（`192.168.1.0/24`）、IP 范围（`192.168.1.10-192.168.1.50`）、逗号分隔多目标或全部内网。
  - 内网目标 IPv6 支持按前缀/地址匹配，也可留空按端口全局匹配（天然适配运营商动态 IPv6 前缀）。
  - 支持单端口、多端口、端口范围混合写法（如 `443,5000,8000-8010`），支持 `TCP` / `UDP` / `TCP+UDP`。
  - 支持选择生效链路：`forward`（转发到内网主机/NAS）、`input`（访问路由器本机）或 `both`（两者均生效）；动作支持静默丢弃（`drop`）或主动拒绝（`reject`）。
- **无侵入共存**：挂载独立 `table inet geoip_guard`（`priority -5`），自动放行 `established,related` 已建连接以及内网私有/保留地址（RFC1918 / CGNAT / ULA / Link-Local），不修改 `fw4` 规则链，与 OpenClash、PassWall、Nikki 等透明代理插件和平共存。

### 4. 独立对外临时放行门户（`GeoIP Guard · 远程通行`）
- 独立 `uhttpd` 实例监听自定义双栈端口（默认 `8899`），可选自动配置 `fw4` WAN 入站放行，并在 `geoip_guard` `input` 链中自动豁免门户端口，防止误配置将自己锁在门外。
- **安全认证**：加盐 `SHA-256` 密码哈希存储（配置中不留明文）、`HttpOnly; SameSite=Lax` 会话 Cookie（2 小时有效期）、单 IP 连续失败 5 次自动锁定 10 分钟防爆破限流、可选信任 `X-Forwarded-For`（适配 Nginx / Caddy / Lucky 反向代理）。
- **便捷操作**：自动识别访客公网 IPv4/IPv6 与归属地，**一键临时放行当前 IP**（30 分钟 / 1 小时 / 4 小时 / 12 小时 / 24 小时 / 7 天），由 `nftables` 原生 `timeout` 集合内核态自动过期清除；支持查看/撤销放行名单、查看规则命中数、启停总开关或单条规则、查看日志与模拟测试。

### 5. 30 天访问审计与诊断工具
- 后台轻量守护进程 `log-collector.uc` 实时采集内核拦截与放行记录（内置 15 秒同源去重与每日条数上限保护），按天落盘至 `/etc/geoip-guard/logs/YYYY-MM-DD.tsv`，支持按 `7 / 15 / 30 / 60` 天自动清理。
- LuCI 后台支持按动作（拦截/放行）、规则、时间范围、关键词（IP / 城市 / 端口）检索，并在日志列表中**一键临时放行 1 小时**。
- 内置 **IP 归属地查询与规则模拟**工具与**实时 `nftables` 规则表预览**（自动折叠大型 IP 集合）。

---

## 架构原理

```mermaid
flowchart LR
    WAN["外部入站流量<br/>(IPv4 / IPv6)"] --> Table["table inet geoip_guard<br/>hook forward / input (priority -5)"]

    subgraph Kernel["内核态 nftables 过滤链路"]
        Table --> CT{"已建立连接 / 内网地址 /<br/>@temp_allow(_v6)?"}
        CT -- "是" --> Accept1["return (放行至 fw4)"]
        CT -- "否" --> Rules{"匹配省市规则集合<br/>blacklist / whitelist / block_all"}
        Rules -- "命中拦截" --> Drop["counter + log + drop/reject"]
        Rules -- "允许通过" --> Accept2["可选放行日志 + return"]
    end

    Accept1 --> FW4["OpenWrt fw4 防火墙"] --> LAN["内网 NAS / 服务 / 路由器"]
    Accept2 --> FW4
    Drop -. "syslog [GeoIP-Guard]" .-> Collector["log-collector.uc<br/>按天去重落盘 TSV"]
    Accept2 -. "syslog [GeoIP-Allow]" .-> Collector

    Mobile["外出手机 / 笔记本"] -- "HTTPS / HTTP :8899" --> Portal["独立 uhttpd 门户<br/>(portal.uc)"]
    Portal -- "鉴权通过 -> temp-add" --> Engine["geoip-guard.uc"]
    Engine -- "nft add element ... timeout" --> CT
```

---

## 环境要求

| 项目 | 要求 |
| --- | --- |
| **固件系统** | OpenWrt / ImmortalWrt **23.05 / 24.10 / 25.12+**（需使用 `firewall4` / `nftables`） |
| **系统依赖** | `luci-base`、`firewall4`、`ucode`、`uhttpd`（均为官方固件默认预装组件） |
| **CPU 架构** | 全架构通用（`noarch` / `all`），支持 x86_64、ARM64、ARMv7、MIPS、RISC-V 等 |
| **存储空间** | 安装包约 `560 KB`，解压后占用约 `2.5 MB` |

> **注意**：不支持使用旧版 `firewall3` (`iptables`) 的 OpenWrt 21.02 及更早版本。

---

## 安装指南

请前往 [GitHub Releases](https://github.com/meesii/luci-app-geoip-guard/releases) 页面下载对应系统版本的安装包（所有发行版均附带 `SHA256SUMS.txt` 校验文件）。

### 方式一：OpenWrt / ImmortalWrt 25.12+（`.apk`，推荐）

```sh
# 1. 下载最新 .apk（请将版本号替换为 Releases 页面中的实际版本）
wget -O /tmp/luci-app-geoip-guard-1.3.0-r1.apk \
  https://github.com/meesii/luci-app-geoip-guard/releases/download/v1.3.0/luci-app-geoip-guard-1.3.0-r1.apk

# 2. 安装或覆盖升级（自动保留 /etc/config/geoip_guard 配置）
apk add --allow-untrusted /tmp/luci-app-geoip-guard-1.3.0-r1.apk
```

卸载：
```sh
apk del luci-app-geoip-guard
```

### 方式二：OpenWrt / ImmortalWrt 23.05 / 24.10（`.ipk`，推荐）

```sh
# 1. 下载最新 .ipk
wget -O /tmp/luci-app-geoip-guard_1.3.0-1_all.ipk \
  https://github.com/meesii/luci-app-geoip-guard/releases/download/v1.3.0/luci-app-geoip-guard_1.3.0-1_all.ipk

# 2. 安装或升级（自动保留 /etc/config/geoip_guard 配置）
opkg install /tmp/luci-app-geoip-guard_1.3.0-1_all.ipk
```

卸载：
```sh
opkg remove luci-app-geoip-guard
```

### 方式三：通用脚本安装（`.tar.gz` + `install.sh`）

适用于所有搭载 `firewall4 + ucode + uhttpd` 的定制固件：

```sh
cd /tmp
wget https://github.com/meesii/luci-app-geoip-guard/releases/download/v1.3.0/luci-app-geoip-guard-1.3.0.tar.gz
wget https://github.com/meesii/luci-app-geoip-guard/releases/download/v1.3.0/install.sh
sh install.sh ./luci-app-geoip-guard-1.3.0.tar.gz
```

卸载（加上 `--purge` 会同时清除配置文件与历史访问日志）：
```sh
wget -O /tmp/uninstall.sh https://github.com/meesii/luci-app-geoip-guard/releases/download/v1.3.0/uninstall.sh
sh /tmp/uninstall.sh
# 或彻底清除配置与日志：
sh /tmp/uninstall.sh --purge
```

### 方式四：集成到 OpenWrt / ImmortalWrt 源码编译

本仓库根目录已提供标准 OpenWrt `Makefile`，可直接拉取到固件源码树中编译打包：

```sh
git clone https://github.com/meesii/luci-app-geoip-guard.git package/luci-app-geoip-guard
make menuconfig   # LuCI -> 3. Applications -> luci-app-geoip-guard
make package/luci-app-geoip-guard/compile V=s
```

---

## 快速上手

安装完成后，刷新 OpenWrt LuCI 网页，进入 **网络 → IP归属地拦截**。

### 典型使用场景

| 场景 | 拦截模式 | 目标内网 IP / 端口 | 归属地与高级选项 |
| --- | --- | --- | --- |
| **仅允许本市家庭宽带访问 NAS** | `白名单` | `192.168.1.100` · `5000,5001` | 选择所在城市（如 `浙江省/杭州市`），勾选 **仅放行基础运营商** |
| **全端口防护内网 IPv6 服务** | `白名单` | IPv4 填内网 IP，IPv6 留空 · `443,8443` | 勾选 **同时防护 IPv6**，动态 IPv6 前缀变更无需改规则 |
| **高敏端口零信任访问（SSH/面板）** | `仅临时放行` | `192.168.1.10` · `22,8006` | 外部默认全拦截，需要访问时通过门户一键放行当前公网 IP |
| **屏蔽高频扫描地区** | `黑名单` | 留空（全部内网） · 留空（全部端口） | 添加需要屏蔽的省份或城市 |

### 配置注意事项

> [!IMPORTANT]
> **关于端口转发（DNAT）的目标端口与目标 IP**：
> `table inet geoip_guard` 的 `forward` 链运行在 `prerouting` DNAT 之后，因此规则中的 **内网目标 IP** 与 **目标端口** 应填写**转发后的内网设备 IP 与内网服务端口**（而不是 WAN 侧映射端口）。

> [!TIP]
> 配置完规则后，建议先打开 **临时放行与测试 → IP 归属地查询与规则模拟**，输入常用公网 IP 与端口验证匹配逻辑，确认无误后再开启总开关。

---

## 对外临时放行门户

在 **规则与设置 → 全局与门户设置 → 对外临时放行门户** 标签页中：

1. 勾选 **启用对外放行门户**，设置监听端口（默认 `8899`，建议改为自定义高位端口）。
2. 设置 **登录账号** 与强 **登录密码**（保存应用后会自动转换为随机加盐 `SHA-256` 哈希并清除明文配置）。
3. 勾选 **自动放行 WAN 端口**（如需通过 Nginx / Caddy / Lucky 反代并启用 HTTPS，可取消自动放行 WAN 端口，并勾选 **信任 X-Forwarded-For**）。
4. 外出时访问 `http(s)://<你的域名或公网IP>:<门户端口>`，登录后点击 **一键临时放行本机 IP** 即可在指定时长内畅通访问受保护服务。

---

## 命令行工具（CLI）

核心引擎支持直接通过 SSH 调用（返回标准 JSON，方便脚本或监控系统集成）：

```sh
# 查看运行状态、规则命中统计与离线库信息
ucode /usr/libexec/geoip-guard/geoip-guard.uc status

# 重载并应用 nftables 规则
ucode /usr/libexec/geoip-guard/geoip-guard.uc apply

# 查询任意 IPv4 / IPv6 归属地与运营商
ucode /usr/libexec/geoip-guard/geoip-guard.uc lookup 119.29.29.29
ucode /usr/libexec/geoip-guard/geoip-guard.uc lookup 2400:3200::1

# 模拟流量判定（参数：源IP 目标IP 目标端口 协议）
ucode /usr/libexec/geoip-guard/geoip-guard.uc test 119.29.29.29 192.168.1.100 5000 tcp

# 管理临时放行白名单（单位：秒）
ucode /usr/libexec/geoip-guard/geoip-guard.uc temp-list
ucode /usr/libexec/geoip-guard/geoip-guard.uc temp-add 119.29.29.29 3600 "出差临时访问"
ucode /usr/libexec/geoip-guard/geoip-guard.uc temp-del 119.29.29.29

# 在线更新离线 IP 库（下载并编译最新 ip2region v4+v6 .xdb）
ucode /usr/libexec/geoip-guard/geoip-guard.uc update-db

# 查看当前生效的 nftables 规则表（自动折叠大集合）
ucode /usr/libexec/geoip-guard/geoip-guard.uc nft-dump
```

---

## 项目结构

```text
luci-app-geoip-guard/
├── .github/workflows/
│   ├── build-and-release.yml          # CI 校验 + 自动构建 .apk/.ipk/.tar.gz 并发布 Release
│   └── update-geoip-db.yml            # 每月自动同步上游 ip2region 离线库
├── luci-app-geoip-guard/              # OpenWrt 根文件系统插件 payload
│   ├── etc/
│   │   ├── config/geoip_guard         # UCI 默认配置
│   │   └── init.d/geoip_guard         # procd 服务脚本（引擎 + 日志采集 + 门户 uhttpd）
│   ├── usr/
│   │   ├── libexec/geoip-guard/
│   │   │   ├── geoip-guard.uc         # 核心规则编译、nftables 管理、xdb 在线更新引擎
│   │   │   ├── log-collector.uc       # 实时日志采集、去重、归属地反查与按天落盘守护进程
│   │   │   └── portal.uc              # 对外临时放行门户 CGI API 与鉴权/限流逻辑
│   │   ├── libexec/rpcd/
│   │   │   └── luci.geoip_guard       # ubus / rpcd 接口
│   │   └── share/
│   │       ├── geoip-guard/           # 编译后的精简离线库 (cn_ip.dat / cn_ip6.dat / regions.json)
│   │       ├── luci/menu.d/           # LuCI 菜单定义
│   │       └── rpcd/acl.d/            # LuCI RPC 权限声明
│   └── www/
│       ├── geoip-portal/              # 对外临时放行独立网页门户
│       └── luci-static/resources/view/geoip_guard/
│           ├── rules.js               # LuCI 主配置与规则管理视图
│           └── tools.js               # LuCI 访问记录、临时放行、模拟测试与规则表视图
├── scripts/
│   ├── build_apk.py                   # 构建 OpenWrt 25.12+ .apk (ADBv3)
│   ├── build_ipk.py                   # 纯 Python 构建 OpenWrt 23.05/24.10 .ipk (opkg)
│   ├── pack.py                        # 打包通用 .tar.gz 及安装/卸载脚本
│   ├── build_db.py                    # 从 ip2region .xdb 编译紧凑离线库（支持 --download）
│   ├── install.sh                     # 通用安装脚本
│   └── uninstall.sh                   # 通用卸载脚本（支持 --purge）
├── Makefile                           # OpenWrt Buildroot / SDK 编译脚本
├── VERSION                            # 默认构建版本号
└── LICENSE                            # MIT 开源许可证
```

---

## 本地构建与 GitHub Actions 发布

### 本地一键构建产物

```bash
# 1. （可选）拉取最新 ip2region v4+v6 .xdb 并重新编译离线库
python3 scripts/build_db.py --download

# 2. 构建 OpenWrt 25.12+ .apk（需要 Docker 或原生 apk-tools 3.x）
python3 scripts/build_apk.py --version 1.3.0-r1 --output-dir dist

# 3. 构建 OpenWrt 23.05 / 24.10 .ipk（纯 Python，无任何外部依赖）
python3 scripts/build_ipk.py --version 1.3.0-1 --output-dir dist

# 4. 打包通用 .tar.gz 及安装/卸载脚本
python3 scripts/pack.py --version 1.3.0 --output-dir dist
```

### GitHub Actions 自动构建与发布

仓库已内置两套完整的 GitHub Actions 工作流：

1. **自动构建与发布（`.github/workflows/build-and-release.yml`）**
   - **代码推送 / PR**：每次推送到 `main` / `master` 或提交 PR 时自动执行语法校验、离线库完整性检查、全格式打包（`.apk` + `.ipk` + `.tar.gz` + `install.sh` + `uninstall.sh` + `SHA256SUMS.txt`）并上传为 Actions Artifacts。
   - **打 Tag 自动发版**：推送任意 `v*` 标签即可自动构建并创建/更新对应的 **GitHub Release**，自动附带全部产物、下载安装命令、内置离线库统计与 SHA-256 校验表：
     ```bash
     git tag v1.3.0
     git push origin v1.3.0
     ```
   - **手动触发发版 (`workflow_dispatch`)**：也可在 GitHub 仓库的 **Actions → Build and Release → Run workflow** 中自定义版本号、勾选「构建前拉取最新离线库 (`refresh_db`)」及「直接发布 Release (`create_release`)」。
2. **离线 IP 库定期更新（`.github/workflows/update-geoip-db.yml`）**
   - 每月 1 日 `02:00 UTC` 自动拉取上游最新 `ip2region_v4.xdb` / `ip2region_v6.xdb` 并重新编译；仅当中国区 IP 数据实际发生变化时自动提交到仓库（也可随时手动触发）。

---

## 致谢

- [`lionsoul2014/ip2region`](https://github.com/lionsoul2014/ip2region) —— 提供高精度开源离线 IPv4 / IPv6 归属地数据库。
- [OpenWrt](https://openwrt.org/) & [ImmortalWrt](https://immortalwrt.org/) —— 优秀的开源路由器生态系统与 `firewall4` / `ucode` 框架。

## 开源协议

本项目基于 [MIT License](LICENSE) 开源，欢迎提交 Issue 与 Pull Request。
