#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

const DATA_DIR = '/usr/share/geoip-guard';
const DAT4_PATH = DATA_DIR + '/cn_ip.dat';
const DAT6_PATH = DATA_DIR + '/cn_ip6.dat';
const META_PATH = DATA_DIR + '/regions.json';
const RUN_DIR = '/tmp/geoip-guard';
const LOG_DIR = '/etc/geoip-guard/logs';
const RULESET_PATH = RUN_DIR + '/ruleset.nft';
const TEMP_ALLOW_PATH = RUN_DIR + '/temp_allow.json';
const UPDATE_STATUS_PATH = RUN_DIR + '/update_status.json';
const REC4_LEN = 26;
const REC6_LEN = 74;

const DEFAULT_V4_URL = 'https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb';
const DEFAULT_V6_URL = 'https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb';

function ensure_run_dir() {
	fs.mkdir(RUN_DIR, 0o700);
	fs.mkdir(RUN_DIR + '/sessions', 0o700);
}

function read_json(path, fallback) {
	let raw = fs.readfile(path);
	if (!raw) return fallback;
	try { return json(raw); } catch (e) { return fallback; }
}

function write_json(path, obj) {
	ensure_run_dir();
	let tmp = path + '.tmp.' + time();
	fs.writefile(tmp, sprintf('%J', obj));
	fs.rename(tmp, path);
}

// --- IPv4 helpers ---
function ip_to_int(ip) {
	if (type(ip) != 'string') return null;
	let m = match(trim(ip), /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
	if (!m) return null;
	let a = int(m[1]), b = int(m[2]), c = int(m[3]), d = int(m[4]);
	if (a > 255 || b > 255 || c > 255 || d > 255) return null;
	return (a * 16777216) + (b * 65536) + (c * 256) + d;
}

function int_to_ip(n) {
	return sprintf('%d.%d.%d.%d', (n >> 24) & 255, (n >> 16) & 255, (n >> 8) & 255, n & 255);
}

function is_private_v4(n) {
	let a = (n >> 24) & 255;
	let b = (n >> 16) & 255;
	if (a == 10 || a == 127) return true;
	if (a == 169 && b == 254) return true;
	if (a == 172 && b >= 16 && b <= 31) return true;
	if (a == 192 && b == 168) return true;
	if (a == 100 && b >= 64 && b <= 127) return true;
	return false;
}

// --- IPv6 helpers (pure 32-char lowercase hex for exact 128-bit ordering in ucode) ---
function ipv6_to_hex(ip) {
	if (type(ip) != 'string') return null;
	let s = lc(trim(ip));
	// Strip zone index (%eth0) if any
	let z = index(s, '%');
	if (z >= 0) s = substr(s, 0, z);
	if (index(s, ':') < 0) return null;

	// Handle IPv4-embedded suffix (e.g. ::ffff:1.2.3.4)
	let m4 = match(s, /^(.*:)(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
	if (m4) {
		let v4 = ip_to_int(m4[2]);
		if (v4 == null) return null;
		s = m4[1] + sprintf('%04x:%04x', (v4 >> 16) & 0xffff, v4 & 0xffff);
	}

	let parts = split(s, '::');
	if (length(parts) > 2) return null;

	let groups = [];
	if (length(parts) == 2) {
		let left = parts[0] ? split(parts[0], ':') : [];
		let right = parts[1] ? split(parts[1], ':') : [];
		let missing = 8 - length(left) - length(right);
		if (missing < 1) return null;
		for (let g in left) push(groups, g);
		for (let i = 0; i < missing; i++) push(groups, '0');
		for (let g in right) push(groups, g);
	} else {
		groups = split(s, ':');
		if (length(groups) != 8) return null;
	}

	let out = '';
	for (let g in groups) {
		if (!match(g, /^[0-9a-f]{1,4}$/)) return null;
		out += sprintf('%04x', hex(g));
	}
	return out;
}

function hex_to_ipv6(h32) {
	return substr(h32, 0, 4) + ':' + substr(h32, 4, 4) + ':' +
	       substr(h32, 8, 4) + ':' + substr(h32, 12, 4) + ':' +
	       substr(h32, 16, 4) + ':' + substr(h32, 20, 4) + ':' +
	       substr(h32, 24, 4) + ':' + substr(h32, 28, 4);
}

function is_private_v6(h32) {
	if (h32 == '00000000000000000000000000000000') return true;
	if (h32 == '00000000000000000000000000000001') return true;
	let p2 = substr(h32, 0, 2);
	let p3 = substr(h32, 0, 3);
	// fc00::/7 (fc.. or fd..), fe80::/10 (fe8..feb), ff00::/8 (multicast)
	if (p2 == 'fc' || p2 == 'fd' || p2 == 'ff') return true;
	if (p3 == 'fe8' || p3 == 'fe9' || p3 == 'fea' || p3 == 'feb') return true;
	return false;
}

function normalize_ip(ip_str) {
	if (type(ip_str) != 'string') return null;
	let s = trim(ip_str);
	// Unwrap IPv4-mapped IPv6 ::ffff:a.b.c.d
	let mm = match(lc(s), /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
	if (mm) s = mm[1];
	let v4 = ip_to_int(s);
	if (v4 != null) return { family: 4, ip: int_to_ip(v4), val: v4 };
	let v6 = ipv6_to_hex(s);
	if (v6 != null) return { family: 6, ip: s, val: v6 };
	return null;
}

function shell_quote(s) {
	return "'" + replace('' + s, "'", "'\\''") + "'";
}

function run_cmd(cmd) {
	let p = fs.popen(cmd + ' 2>&1', 'r');
	if (!p) return { code: -1, out: '' };
	let out = p.read('all') || '';
	let code = p.close();
	return { code: code, out: out };
}

function sha256_str(s) {
	let tmp = RUN_DIR + '/.h_' + time() + '_' + (clock()[1] || 0);
	ensure_run_dir();
	fs.writefile(tmp, s);
	let r = run_cmd('/usr/bin/sha256sum ' + shell_quote(tmp));
	fs.unlink(tmp);
	let m = match(r.out, /^([0-9a-f]{64})/);
	return m ? m[1] : null;
}

function random_hex(nbytes) {
	let f = fs.open('/dev/urandom', 'r');
	if (!f) return sprintf('%08x%08x', time(), clock()[1] || 12345);
	let buf = f.read(nbytes);
	f.close();
	let out = '';
	for (let i = 0; i < length(buf); i++) out += sprintf('%02x', ord(buf, i));
	return out;
}

function hash_password(plain) {
	let salt = random_hex(12);
	let h = sha256_str(salt + ':' + plain);
	return 'sha256:' + salt + ':' + h;
}

function verify_password(plain, stored) {
	if (!stored || !plain) return false;
	let parts = split(stored, ':');
	if (length(parts) != 3 || parts[0] != 'sha256') return false;
	let h = sha256_str(parts[1] + ':' + plain);
	return h != null && h == parts[2];
}

function load_meta() {
	return read_json(META_PATH, null);
}

// Binary search for BOTH IPv4 (cn_ip.dat) and IPv6 (cn_ip6.dat)
function lookup_ip(ip_str) {
	let norm = normalize_ip(ip_str);
	if (!norm) {
		return { ok: false, error: '无效的 IPv4 / IPv6 地址' };
	}
	if ((norm.family == 4 && is_private_v4(norm.val)) || (norm.family == 6 && is_private_v6(norm.val))) {
		return {
			ok: true,
			ip: norm.ip,
			family: norm.family,
			found: true,
			is_private: true,
			country: '内网',
			province: '局域网/保留地址',
			city: '局域网/保留地址',
			isp: '内网IP',
			region: '内网/局域网'
		};
	}

	let meta = load_meta();
	if (!meta) return { ok: false, error: '离线数据库未找到' };

	if (norm.family == 4) {
		let f = fs.open(DAT4_PATH, 'r');
		if (!f) return { ok: false, error: '无法打开 IPv4 离线库' };
		let lo = 0, hi = (meta.count || 0) - 1, found = null;
		while (lo <= hi) {
			let mid = (lo + hi) >> 1;
			f.seek(mid * REC4_LEN, 0);
			let line = f.read(REC4_LEN);
			if (!line || length(line) < 25) break;
			let s_int = hex(substr(line, 0, 8));
			let e_int = hex(substr(line, 9, 8));
			if (norm.val < s_int) hi = mid - 1;
			else if (norm.val > e_int) lo = mid + 1;
			else {
				let rid = hex(substr(line, 18, 3));
				let iid = hex(substr(line, 22, 3));
				let reg = meta.regions[rid] || ['未知省份', '未知城市'];
				let isp = meta.isps[iid] || '未知运营商';
				found = {
					ok: true, ip: norm.ip, family: 4, found: true, is_private: false,
					country: '中国', province: reg[0], city: reg[1], isp: isp,
					region: reg[0] + '/' + reg[1]
				};
				break;
			}
		}
		f.close();
		if (found) return found;
	} else {
		let f = fs.open(DAT6_PATH, 'r');
		if (f && (meta.count_v6 || 0) > 0) {
			let lo = 0, hi = meta.count_v6 - 1, found = null;
			while (lo <= hi) {
				let mid = (lo + hi) >> 1;
				f.seek(mid * REC6_LEN, 0);
				let line = f.read(REC6_LEN);
				if (!line || length(line) < 73) break;
				let s_hex = substr(line, 0, 32);
				let e_hex = substr(line, 33, 32);
				if (norm.val < s_hex) hi = mid - 1;
				else if (norm.val > e_hex) lo = mid + 1;
				else {
					let rid = hex(substr(line, 66, 3));
					let iid = hex(substr(line, 70, 3));
					let reg = meta.regions[rid] || ['未知省份', '未知城市'];
					let isp = meta.isps[iid] || '未知运营商';
					found = {
						ok: true, ip: norm.ip, family: 6, found: true, is_private: false,
						country: '中国', province: reg[0], city: reg[1], isp: isp,
						region: reg[0] + '/' + reg[1]
					};
					break;
				}
			}
			f.close();
			if (found) return found;
		} else if (f) {
			f.close();
		}
	}

	return {
		ok: true,
		ip: norm.ip,
		family: norm.family,
		found: false,
		is_private: false,
		country: '海外/未收录',
		province: '海外/未知',
		city: '海外/未知',
		isp: '未知',
		region: '海外/未知'
	};
}

// Parse target_ips (IPv4)
function parse_ip_specs(spec_str) {
	if (!spec_str) return { any: true, nft_items: [], intervals: [] };
	let s = trim(spec_str);
	if (s == '' || s == 'any' || s == '0.0.0.0/0' || s == '*') {
		return { any: true, nft_items: [], intervals: [] };
	}
	let tokens = split(replace(s, /[,; \t\r\n]+/g, ' '), ' ');
	let nft_items = [];
	let intervals = [];
	for (let tok in tokens) {
		tok = trim(tok);
		if (!tok) continue;
		if (index(tok, '/') >= 0) {
			let parts = split(tok, '/');
			if (length(parts) != 2) continue;
			let base = ip_to_int(parts[0]);
			let mask = int(parts[1]);
			if (base == null || mask < 0 || mask > 32) continue;
			let host_bits = 32 - mask;
			let size = (host_bits == 32) ? 4294967296 : (1 << host_bits);
			let start = (mask == 0) ? 0 : (base & (~(size - 1) & 0xffffffff));
			let end = start + size - 1;
			push(nft_items, int_to_ip(start) + '/' + mask);
			push(intervals, [start, end]);
		} else if (index(tok, '-') >= 0) {
			let parts = split(tok, '-');
			if (length(parts) != 2) continue;
			let a = ip_to_int(parts[0]);
			let b = ip_to_int(parts[1]);
			if (a == null || b == null || a > b) continue;
			push(nft_items, int_to_ip(a) + '-' + int_to_ip(b));
			push(intervals, [a, b]);
		} else {
			let a = ip_to_int(tok);
			if (a == null) continue;
			push(nft_items, int_to_ip(a));
			push(intervals, [a, a]);
		}
	}
	if (length(nft_items) == 0) return { any: true, nft_items: [], intervals: [] };
	return { any: false, nft_items: nft_items, intervals: intervals };
}

// Parse optional target_ip6s (IPv6 single, CIDR, or suffix like ::1234:5678/::ffff:ffff)
function parse_ip6_specs(spec_str) {
	if (!spec_str) return { any: true, nft_items: [] };
	let s = trim(spec_str);
	if (s == '' || s == 'any' || s == '::/0' || s == '*') {
		return { any: true, nft_items: [] };
	}
	let tokens = split(replace(s, /[,; \t\r\n]+/g, ' '), ' ');
	let nft_items = [];
	for (let tok in tokens) {
		tok = trim(tok);
		if (!tok) continue;
		if (match(tok, /^[0-9a-fA-F:]+(\/\d{1,3})?$/)) {
			push(nft_items, tok);
		}
	}
	if (length(nft_items) == 0) return { any: true, nft_items: [] };
	return { any: false, nft_items: nft_items };
}

function parse_port_specs(spec_str) {
	if (!spec_str) return { any: true, nft_items: [], intervals: [] };
	let s = trim(spec_str);
	if (s == '' || s == 'any' || s == '*') {
		return { any: true, nft_items: [], intervals: [] };
	}
	let tokens = split(replace(s, /[,; \t\r\n]+/g, ' '), ' ');
	let nft_items = [];
	let intervals = [];
	for (let tok in tokens) {
		tok = trim(tok);
		if (!tok) continue;
		if (index(tok, '-') >= 0) {
			let parts = split(tok, '-');
			if (length(parts) != 2) continue;
			let a = int(parts[0]), b = int(parts[1]);
			if (a < 1 || b > 65535 || a > b) continue;
			push(nft_items, sprintf('%d-%d', a, b));
			push(intervals, [a, b]);
		} else {
			let p = int(tok);
			if (p < 1 || p > 65535) continue;
			push(nft_items, sprintf('%d', p));
			push(intervals, [p, p]);
		}
	}
	if (length(nft_items) == 0) return { any: true, nft_items: [], intervals: [] };
	return { any: false, nft_items: nft_items, intervals: intervals };
}

function load_temp_allow() {
	let now = time();
	let list = read_json(TEMP_ALLOW_PATH, []);
	if (type(list) != 'array') list = [];
	let active = [];
	let changed = false;
	for (let item in list) {
		if (item && item.ip && item.expire_at && item.expire_at > now) {
			item.remaining = item.expire_at - now;
			if (!item.family) {
				let n = normalize_ip(item.ip);
				item.family = n ? n.family : 4;
			}
			push(active, item);
		} else {
			changed = true;
		}
	}
	if (changed) write_json(TEMP_ALLOW_PATH, active);
	return active;
}

function load_config() {
	let cur = uci.cursor();
	let global = cur.get_all('geoip_guard', 'global') || {};
	let rules = [];
	cur.foreach('geoip_guard', 'rule', (s) => {
		let regions = s.regions || [];
		if (type(regions) == 'string') regions = [regions];
		push(rules, {
			id: s['.name'],
			enabled: s.enabled == '1',
			name: s.name || s['.name'],
			mode: (s.mode == 'whitelist' || s.mode == 'block_all') ? s.mode : 'blacklist',
			action: (s.action == 'reject') ? 'reject' : 'drop',
			scope: s.scope || 'forward',
			target_ips: s.target_ips || '',
			target_ip6s: s.target_ip6s || '',
			ipv6: s.ipv6 != '0',
			residential_only: s.residential_only == '1',
			proto: s.proto || 'tcpudp',
			ports: s.ports || '',
			log: s.log != '0',
			log_allow: s.log_allow != '0',
			regions: regions
		});
	});
	return { global: global, rules: rules };
}

function sync_portal_password() {
	let cur = uci.cursor();
	let plain = cur.get('geoip_guard', 'global', 'portal_pass');
	if (plain && length(plain) > 0) {
		let hashed = hash_password(plain);
		cur.set('geoip_guard', 'global', 'portal_pass_hash', hashed);
		cur.delete('geoip_guard', 'global', 'portal_pass');
		cur.commit('geoip_guard');
	}
}

function sync_portal_firewall(global) {
	let cur = uci.cursor();
	let want = (global.portal_enabled == '1' && global.portal_open_wan != '0');
	let port = global.portal_port || '8899';
	let existing = cur.get_all('firewall', 'geoip_guard_portal');
	let changed = false;

	if (want) {
		if (!existing || existing.dest_port != port || existing.enabled == '0' || existing.family == 'ipv4') {
			cur.set('firewall', 'geoip_guard_portal', 'rule');
			cur.set('firewall', 'geoip_guard_portal', 'name', 'Allow-GeoIP-Guard-Portal');
			cur.set('firewall', 'geoip_guard_portal', 'src', 'wan');
			cur.set('firewall', 'geoip_guard_portal', 'proto', 'tcp');
			cur.set('firewall', 'geoip_guard_portal', 'dest_port', port);
			cur.set('firewall', 'geoip_guard_portal', 'target', 'ACCEPT');
			cur.set('firewall', 'geoip_guard_portal', 'enabled', '1');
			cur.delete('firewall', 'geoip_guard_portal', 'family');
			cur.commit('firewall');
			changed = true;
		}
	} else if (existing) {
		cur.delete('firewall', 'geoip_guard_portal');
		cur.commit('firewall');
		changed = true;
	}
	if (changed && fs.access('/sbin/fw4', 'x')) {
		run_cmd('/sbin/fw4 reload');
	}
}

function resolve_rule_rids(rule_regions, meta) {
	let rids = {};
	for (let sel in rule_regions) {
		sel = trim(sel);
		if (!sel) continue;
		if (index(sel, '/') >= 0) {
			let parts = split(sel, '/');
			let prov = parts[0], city = parts[1];
			for (let i = 0; i < length(meta.regions); i++) {
				if (meta.regions[i][0] == prov && meta.regions[i][1] == city) {
					rids[sprintf('%03x', i)] = true;
				}
			}
		} else {
			for (let i = 0; i < length(meta.regions); i++) {
				if (meta.regions[i][0] == sel) {
					rids[sprintf('%03x', i)] = true;
				}
			}
		}
	}
	return rids;
}

function is_residential_isp(isp_name) {
	if (!isp_name) return false;
	let s = lc(isp_name);
	// Exclude known cloud / IDC / datacenter keywords first
	if (match(s, /(阿里云|腾讯云|华为云|百度云|金山云|京东云|火山|字节|ucloud|aws|azure|google|oracle|cloudflare|digitalocean|linode|vultr|数据中心|机房|idc|bgp|云服务器|科技|网络有限公司|信息有限公司)/)) {
		return false;
	}
	// Match China's residential & mobile telecom carriers
	if (match(s, /(电信|联通|移动|广电|铁通|长城宽带|鹏博士|方正宽带|华数|天威|歌华|珠江宽频)/)) {
		return true;
	}
	return false;
}

function build_residential_iids(meta) {
	let map = {};
	let isps = (meta && meta.isps) || [];
	for (let i = 0; i < length(isps); i++) {
		if (is_residential_isp(isps[i])) {
			map[sprintf('%03x', i)] = true;
		}
	}
	return map;
}

function cmd_apply() {
	ensure_run_dir();
	sync_portal_password();
	let cfg = load_config();
	sync_portal_firewall(cfg.global);

	if (cfg.global.enabled != '1') {
		run_cmd('nft delete table inet geoip_guard');
		return { ok: true, enabled: false, message: 'GeoIP Guard 已关闭，规则已清理' };
	}

	let meta = load_meta();
	if (!meta) return { ok: false, error: '离线 IP 数据库缺失，请先更新数据库' };

	let res_iids = build_residential_iids(meta);
	let active_rules = [];
	let rid_to_rules = {};
	let rule_ranges4 = [];
	let rule_ranges6 = [];

	for (let i = 0; i < length(cfg.rules); i++) {
		let r = cfg.rules[i];
		if (!r.enabled) continue;
		if (r.mode == 'block_all') {
			// Zero-trust strict mode: blocks ALL external IPs unless in @temp_allow, no regions required!
			push(active_rules, r);
			push(rule_ranges4, []);
			push(rule_ranges6, []);
			continue;
		}
		if (length(r.regions) == 0) {
			// Empty blacklist with log_allow enabled acts as an observe/log-only rule (logs all matching requests without blocking)
			if (r.mode == 'blacklist' && r.log_allow) {
				push(active_rules, r);
				push(rule_ranges4, []);
				push(rule_ranges6, []);
			}
			continue;
		}
		let rids = resolve_rule_rids(r.regions, meta);
		if (length(keys(rids)) == 0) continue;
		let idx = length(active_rules);
		push(active_rules, r);
		push(rule_ranges4, []);
		push(rule_ranges6, []);
		for (let rid_hex in keys(rids)) {
			if (!rid_to_rules[rid_hex]) rid_to_rules[rid_hex] = [];
			push(rid_to_rules[rid_hex], idx);
		}
	}

	// Single linear pass over cn_ip.dat (IPv4)
	if (length(keys(rid_to_rules)) > 0) {
		let f4 = fs.open(DAT4_PATH, 'r');
		if (!f4) return { ok: false, error: '无法读取 cn_ip.dat' };
		while (true) {
			let line = f4.read('line');
			if (!line) break;
			if (length(line) < 25) continue;
			let targets = rid_to_rules[substr(line, 18, 3)];
			if (!targets) continue;
			let iid_hex = substr(line, 22, 3);
			let is_res = res_iids[iid_hex] ? true : false;
			let s_int = hex(substr(line, 0, 8));
			let e_int = hex(substr(line, 9, 8));
			for (let ridx in targets) {
				if (active_rules[ridx].residential_only && !is_res) continue;
				let lst = rule_ranges4[ridx];
				let n = length(lst);
				if (n > 0 && lst[n - 1][1] + 1 >= s_int) {
					if (e_int > lst[n - 1][1]) lst[n - 1][1] = e_int;
				} else {
					push(lst, [s_int, e_int]);
				}
			}
		}
		f4.close();

		// Single linear pass over cn_ip6.dat (IPv6)
		let f6 = fs.open(DAT6_PATH, 'r');
		if (f6) {
			while (true) {
				let line = f6.read('line');
				if (!line) break;
				if (length(line) < 73) continue;
				let targets = rid_to_rules[substr(line, 66, 3)];
				if (!targets) continue;
				let iid_hex = substr(line, 70, 3);
				let is_res = res_iids[iid_hex] ? true : false;
				let s_hex = substr(line, 0, 32);
				let e_hex = substr(line, 33, 32);
				for (let ridx in targets) {
					if (!active_rules[ridx].ipv6) continue;
					if (active_rules[ridx].residential_only && !is_res) continue;
					push(rule_ranges6[ridx], [s_hex, e_hex]);
				}
			}
			f6.close();
		}
	}

	let lines = [];
	push(lines, 'table inet geoip_guard');
	push(lines, 'flush table inet geoip_guard');
	push(lines, 'table inet geoip_guard {');

	push(lines, '\tset private_v4 {');
	push(lines, '\t\ttype ipv4_addr');
	push(lines, '\t\tflags interval');
	push(lines, '\t\telements = { 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10 }');
	push(lines, '\t}');

	push(lines, '\tset private_v6 {');
	push(lines, '\t\ttype ipv6_addr');
	push(lines, '\t\tflags interval');
	push(lines, '\t\telements = { ::1/128, fc00::/7, fe80::/10 }');
	push(lines, '\t}');

	let temp_list = load_temp_allow();
	let temp_v4 = [], temp_v6 = [];
	for (let t in temp_list) {
		if (t.remaining <= 1) continue;
		if (t.family == 6) push(temp_v6, sprintf('%s timeout %ds', t.ip, t.remaining));
		else push(temp_v4, sprintf('%s timeout %ds', t.ip, t.remaining));
	}

	push(lines, '\tset temp_allow {');
	push(lines, '\t\ttype ipv4_addr');
	push(lines, '\t\tflags timeout');
	if (length(temp_v4) > 0) push(lines, '\t\telements = { ' + join(', ', temp_v4) + ' }');
	push(lines, '\t}');

	push(lines, '\tset temp_allow_v6 {');
	push(lines, '\t\ttype ipv6_addr');
	push(lines, '\t\tflags timeout');
	if (length(temp_v6) > 0) push(lines, '\t\telements = { ' + join(', ', temp_v6) + ' }');
	push(lines, '\t}');

	for (let idx = 0; idx < length(active_rules); idx++) {
		let r = active_rules[idx];
		let safe_id = replace(r.id, /[^a-zA-Z0-9_]/g, '_');
		push(lines, sprintf('\tcounter cnt_%s {}', safe_id));
		if (r.mode == 'block_all' || (r.mode == 'blacklist' && length(r.regions) == 0)) continue;

		// IPv4 set
		push(lines, sprintf('\tset set_%s {', safe_id));
		push(lines, '\t\ttype ipv4_addr');
		push(lines, '\t\tflags interval');
		push(lines, '\t\tauto-merge');
		let r4 = rule_ranges4[idx];
		if (length(r4) > 0) {
			let elems = [];
			for (let rg in r4) {
				push(elems, (rg[0] == rg[1]) ? int_to_ip(rg[0]) : (int_to_ip(rg[0]) + '-' + int_to_ip(rg[1])));
			}
			push(lines, '\t\telements = { ' + join(', ', elems) + ' }');
		}
		push(lines, '\t}');

		// IPv6 set (if rule has ipv6 enabled)
		if (r.ipv6) {
			push(lines, sprintf('\tset set6_%s {', safe_id));
			push(lines, '\t\ttype ipv6_addr');
			push(lines, '\t\tflags interval');
			push(lines, '\t\tauto-merge');
			let r6 = rule_ranges6[idx];
			if (length(r6) > 0) {
				let elems6 = [];
				for (let rg in r6) {
					push(elems6, (rg[0] == rg[1]) ? hex_to_ipv6(rg[0]) : (hex_to_ipv6(rg[0]) + '-' + hex_to_ipv6(rg[1])));
				}
				push(lines, '\t\telements = { ' + join(', ', elems6) + ' }');
			}
			push(lines, '\t}');
		}
	}

	let wan_ifaces = [];
	if (cfg.global.wan_ifaces && trim(cfg.global.wan_ifaces) != '') {
		for (let iface in split(replace(trim(cfg.global.wan_ifaces), /[,; \t\r\n]+/g, ' '), ' ')) {
			if (match(iface, /^[a-zA-Z0-9._-]+$/)) push(wan_ifaces, '"' + iface + '"');
		}
	}

	let portal_port = (cfg.global.portal_enabled == '1' && cfg.global.portal_port) ? int(cfg.global.portal_port) : 0;

	function nft_supports(rule_snippet) {
		let probe = RUN_DIR + '/.probe.nft';
		fs.writefile(probe, 'table inet _geoip_probe {\n\tchain c {\n\t\t' + rule_snippet + '\n\t}\n}\n');
		let r = run_cmd('nft -c -f ' + shell_quote(probe));
		fs.unlink(probe);
		return r.code == 0;
	}
	let has_ct = nft_supports('ct state established,related,invalid return');
	let has_tcp_syn_only = nft_supports('meta l4proto tcp tcp flags & (fin|syn|rst|ack) != syn return');
	let has_limit_log = nft_supports('limit rate 10/minute log prefix "[GeoIP-Guard] " drop');
	let has_log = has_limit_log || nft_supports('log prefix "[GeoIP-Guard] " drop');
	let has_reject = nft_supports('reject');

	function build_proto_port(r) {
		let port_spec = parse_port_specs(r.ports);
		let port_expr = '';
		if (!port_spec.any) {
			port_expr = (length(port_spec.nft_items) == 1) ? port_spec.nft_items[0] : ('{ ' + join(', ', port_spec.nft_items) + ' }');
		}
		if (r.proto == 'tcp') return port_expr ? ('tcp dport ' + port_expr) : 'meta l4proto tcp';
		if (r.proto == 'udp') return port_expr ? ('udp dport ' + port_expr) : 'meta l4proto udp';
		return port_expr ? ('meta l4proto { tcp, udp } th dport ' + port_expr) : 'meta l4proto { tcp, udp }';
	}

	function emit_chain(chain_name, hook_name) {
		push(lines, sprintf('\tchain %s {', chain_name));
		push(lines, sprintf('\t\ttype filter hook %s priority -5; policy accept;', hook_name));
		if (has_ct) push(lines, '\t\tct state established,related,invalid return');
		if (has_tcp_syn_only) push(lines, '\t\tmeta l4proto tcp tcp flags & (fin|syn|rst|ack) != syn return');
		push(lines, '\t\tip saddr @private_v4 return');
		push(lines, '\t\tip6 saddr @private_v6 return');
		if (has_limit_log) {
			push(lines, '\t\tip saddr @temp_allow limit rate 10/minute log prefix "[GeoIP-Allow:temp] " return');
			push(lines, '\t\tip6 saddr @temp_allow_v6 limit rate 10/minute log prefix "[GeoIP-Allow:temp] " return');
		} else if (has_log) {
			push(lines, '\t\tip saddr @temp_allow log prefix "[GeoIP-Allow:temp] " return');
			push(lines, '\t\tip6 saddr @temp_allow_v6 log prefix "[GeoIP-Allow:temp] " return');
		}
		push(lines, '\t\tip saddr @temp_allow return');
		push(lines, '\t\tip6 saddr @temp_allow_v6 return');
		if (length(wan_ifaces) > 0) {
			push(lines, (length(wan_ifaces) == 1)
				? ('\t\tiifname != ' + wan_ifaces[0] + ' return')
				: ('\t\tiifname != { ' + join(', ', wan_ifaces) + ' } return'));
		}
		if (chain_name == 'input' && portal_port >= 1 && portal_port <= 65535) {
			push(lines, sprintf('\t\ttcp dport %d return', portal_port));
		}

		for (let idx = 0; idx < length(active_rules); idx++) {
			let r = active_rules[idx];
			if (r.scope != 'both' && r.scope != chain_name) continue;
			let safe_id = replace(r.id, /[^a-zA-Z0-9_]/g, '_');
			let pp = build_proto_port(r);
			let act = (r.action == 'reject' && has_reject) ? 'reject' : 'drop';
			let log_expr = '';
			let allow_log_expr = '';
			if (r.log) {
				if (has_limit_log) log_expr = sprintf('limit rate 10/minute log prefix "[GeoIP-Guard:%s] "', safe_id);
				else if (has_log) log_expr = sprintf('log prefix "[GeoIP-Guard:%s] "', safe_id);
			}
			if (r.log_allow && r.mode != 'block_all') {
				if (has_limit_log) allow_log_expr = sprintf('limit rate 10/minute log prefix "[GeoIP-Allow:%s] "', safe_id);
				else if (has_log) allow_log_expr = sprintf('log prefix "[GeoIP-Allow:%s] "', safe_id);
			}

			let is_empty_blacklist = (r.mode == 'blacklist' && length(r.regions) == 0);

			// 1. IPv4 rule
			let ip4_spec = parse_ip_specs(r.target_ips);
			let daddr4 = '';
			if (!ip4_spec.any) {
				daddr4 = (length(ip4_spec.nft_items) == 1) ? ('ip daddr ' + ip4_spec.nft_items[0]) : ('ip daddr { ' + join(', ', ip4_spec.nft_items) + ' }');
			}

			if (!is_empty_blacklist) {
				let match4 = [];
				if (r.mode == 'whitelist') push(match4, sprintf('ip saddr != @set_%s', safe_id));
				else if (r.mode == 'blacklist') push(match4, sprintf('ip saddr @set_%s', safe_id));
				else if (!daddr4) push(match4, 'meta nfproto ipv4');
				if (daddr4) push(match4, daddr4);
				push(match4, pp);
				let match4_str = join(' ', match4);

				// Separate rate-limited log rule so limit never skips the actual drop/reject
				if (log_expr) {
					push(lines, '\t\t' + match4_str + ' ' + log_expr);
				}
				push(lines, '\t\t' + match4_str + sprintf(' counter name cnt_%s %s', safe_id, act));
			}

			// Optional allow logging for IPv4 packets that passed this rule
			if (allow_log_expr) {
				let a4 = [];
				if (is_empty_blacklist) {
					if (!daddr4) push(a4, 'meta nfproto ipv4');
				} else if (r.mode == 'whitelist') {
					push(a4, sprintf('ip saddr @set_%s', safe_id));
				} else {
					push(a4, sprintf('ip saddr != @set_%s', safe_id));
				}
				if (daddr4) push(a4, daddr4);
				push(a4, pp);
				push(a4, allow_log_expr);
				push(lines, '\t\t' + join(' ', a4));
			}

			// 2. IPv6 rule (if enabled)
			if (r.ipv6) {
				let ip6_spec = parse_ip6_specs(r.target_ip6s);
				let daddr6 = '';
				if (!ip6_spec.any) {
					daddr6 = (length(ip6_spec.nft_items) == 1) ? ('ip6 daddr ' + ip6_spec.nft_items[0]) : ('ip6 daddr { ' + join(', ', ip6_spec.nft_items) + ' }');
				}

				if (!is_empty_blacklist) {
					let match6 = [];
					if (r.mode == 'whitelist') push(match6, sprintf('ip6 saddr != @set6_%s', safe_id));
					else if (r.mode == 'blacklist') push(match6, sprintf('ip6 saddr @set6_%s', safe_id));
					else if (!daddr6) push(match6, 'meta nfproto ipv6');
					if (daddr6) push(match6, daddr6);
					push(match6, pp);
					let match6_str = join(' ', match6);

					if (log_expr) {
						push(lines, '\t\t' + match6_str + ' ' + log_expr);
					}
					push(lines, '\t\t' + match6_str + sprintf(' counter name cnt_%s %s', safe_id, act));
				}

				if (allow_log_expr) {
					let a6 = [];
					if (is_empty_blacklist) {
						if (!daddr6) push(a6, 'meta nfproto ipv6');
					} else if (r.mode == 'whitelist') {
						push(a6, sprintf('ip6 saddr @set6_%s', safe_id));
					} else {
						push(a6, sprintf('ip6 saddr != @set6_%s', safe_id));
					}
					if (daddr6) push(a6, daddr6);
					push(a6, pp);
					push(a6, allow_log_expr);
					push(lines, '\t\t' + join(' ', a6));
				}
			}
		}
		push(lines, '\t}');
	}

	emit_chain('forward', 'forward');
	emit_chain('input', 'input');
	push(lines, '}');

	fs.writefile(RULESET_PATH, join('\n', lines) + '\n');
	let res = run_cmd('nft -f ' + shell_quote(RULESET_PATH));
	if (res.code != 0) {
		return { ok: false, error: 'nftables 规则加载失败: ' + res.out };
	}

	return {
		ok: true,
		enabled: true,
		active_rules: length(active_rules),
		temp_allow_count: length(temp_list)
	};
}

function cmd_stop() {
	run_cmd('nft delete table inet geoip_guard');
	return { ok: true, stopped: true };
}

function get_nft_counters() {
	let res = run_cmd('nft -j list counters table inet geoip_guard');
	if (res.code != 0) return { active: false, counters: {} };
	let counters = {};
	try {
		let obj = json(res.out);
		for (let item in (obj.nftables || [])) {
			if (item.counter && item.counter.name) {
				counters[item.counter.name] = {
					packets: item.counter.packets || 0,
					bytes: item.counter.bytes || 0
				};
			}
		}
		return { active: true, counters: counters };
	} catch (e) {
		return { active: false, counters: {} };
	}
}

function cmd_status() {
	let cfg = load_config();
	let meta = load_meta();
	let nft_info = get_nft_counters();
	let temp_list = load_temp_allow();

	let total_packets = 0, total_bytes = 0;
	let rule_stats = {};
	for (let r in cfg.rules) {
		let safe_id = replace(r.id, /[^a-zA-Z0-9_]/g, '_');
		let c = nft_info.counters['cnt_' + safe_id] || { packets: 0, bytes: 0 };
		rule_stats[r.id] = c;
		total_packets += c.packets;
		total_bytes += c.bytes;
	}

	return {
		ok: true,
		enabled: cfg.global.enabled == '1',
		nft_active: nft_info.active,
		rule_count: length(cfg.rules),
		enabled_rule_count: length(filter(cfg.rules, r => r.enabled)),
		total_packets: total_packets,
		total_bytes: total_bytes,
		rule_stats: rule_stats,
		temp_allow_count: length(temp_list),
		portal: {
			enabled: cfg.global.portal_enabled == '1',
			port: cfg.global.portal_port || '8899',
			user: cfg.global.portal_user || 'admin',
			has_password: (cfg.global.portal_pass_hash && length(cfg.global.portal_pass_hash) > 0) ? true : false
		},
		db: meta ? {
			version: meta.version,
			source: meta.source,
			count: meta.count || 0,
			count_v6: meta.count_v6 || 0,
			province_count: meta.province_count,
			city_count: meta.city_count
		} : null
	};
}

function cmd_temp_add(ip_str, ttl_str, remark) {
	let norm = normalize_ip(ip_str);
	if (!norm) return { ok: false, error: '无效的 IPv4 / IPv6 地址' };
	let ttl = int(ttl_str) || 3600;
	if (ttl < 60) ttl = 60;
	if (ttl > 30 * 86400) ttl = 30 * 86400;

	let lk = lookup_ip(norm.ip);
	let now = time();
	let list = load_temp_allow();
	let next = [];
	for (let item in list) {
		if (item.ip != norm.ip) push(next, item);
	}
	let entry = {
		ip: norm.ip,
		family: norm.family,
		region: lk.ok ? lk.region : '未知',
		isp: lk.ok ? lk.isp : '',
		remark: remark || '',
		created_at: now,
		expire_at: now + ttl,
		ttl: ttl,
		remaining: ttl
	};
	push(next, entry);
	write_json(TEMP_ALLOW_PATH, next);

	let set_name = (norm.family == 6) ? 'temp_allow_v6' : 'temp_allow';
	run_cmd(sprintf('nft delete element inet geoip_guard %s { %s }', set_name, norm.ip));
	let res = run_cmd(sprintf('nft add element inet geoip_guard %s { %s timeout %ds }', set_name, norm.ip, ttl));
	return { ok: true, entry: entry, nft_applied: res.code == 0 };
}

function cmd_temp_del(ip_str) {
	let norm = normalize_ip(ip_str);
	if (!norm) return { ok: false, error: '无效的 IPv4 / IPv6 地址' };
	let list = load_temp_allow();
	let next = filter(list, item => item.ip != norm.ip);
	write_json(TEMP_ALLOW_PATH, next);
	let set_name = (norm.family == 6) ? 'temp_allow_v6' : 'temp_allow';
	run_cmd(sprintf('nft delete element inet geoip_guard %s { %s }', set_name, norm.ip));
	return { ok: true, removed: norm.ip };
}

function val_in_intervals(v, intervals) {
	for (let iv in intervals) {
		if (v >= iv[0] && v <= iv[1]) return true;
	}
	return false;
}

function cmd_test(ip_str, dst_ip_str, port_str, proto_str) {
	let lk = lookup_ip(ip_str);
	if (!lk.ok) return lk;

	let cfg = load_config();
	if (lk.is_private) {
		return { ok: true, lookup: lk, verdict: 'allow', reason: '内网/保留 IP 默认放行' };
	}

	let temp_list = load_temp_allow();
	for (let t in temp_list) {
		if (t.ip == lk.ip) {
			return { ok: true, lookup: lk, verdict: 'allow', reason: sprintf('已命中临时放行名单（剩余 %d 秒）', t.remaining) };
		}
	}

	if (cfg.global.enabled != '1') {
		return { ok: true, lookup: lk, verdict: 'allow', reason: '全局拦截开关未开启' };
	}

	let dst_norm = dst_ip_str ? normalize_ip(dst_ip_str) : null;
	let port_num = port_str ? int(port_str) : 0;
	let proto = proto_str ? lc(proto_str) : 'tcp';

	for (let r in cfg.rules) {
		if (!r.enabled) continue;
		if (r.mode != 'block_all' && length(r.regions) == 0) continue;
		if (lk.family == 6 && !r.ipv6) continue;

		if (lk.family == 4) {
			let ip_spec = parse_ip_specs(r.target_ips);
			if (!ip_spec.any && dst_norm && dst_norm.family == 4 && !val_in_intervals(dst_norm.val, ip_spec.intervals)) {
				continue;
			}
		}

		if (r.proto != 'tcpudp' && r.proto != proto) continue;

		let port_spec = parse_port_specs(r.ports);
		if (!port_spec.any && port_num > 0 && !val_in_intervals(port_num, port_spec.intervals)) {
			continue;
		}

		if (r.mode == 'block_all') {
			return {
				ok: true,
				lookup: lk,
				verdict: 'block',
				action: r.action,
				matched_rule: { id: r.id, name: r.name, mode: r.mode },
				reason: sprintf('命中严格拦截规则 [%s]（仅允许临时放行 IP）', r.name)
			};
		}

		let in_region = false;
		if (lk.found) {
			for (let sel in r.regions) {
				if (sel == lk.province || sel == lk.region) {
					in_region = true;
					break;
				}
			}
		}
		if (in_region && r.residential_only && !is_residential_isp(lk.isp)) {
			in_region = false;
		}

		let blocked = (r.mode == 'blacklist') ? in_region : !in_region;
		if (blocked) {
			return {
				ok: true,
				lookup: lk,
				verdict: 'block',
				action: r.action,
				matched_rule: { id: r.id, name: r.name, mode: r.mode },
				reason: (r.mode == 'blacklist')
					? sprintf('命中黑名单规则 [%s]（归属地 %s 在拦截列表内）', r.name, lk.region)
					: sprintf('命中白名单规则 [%s]（%s 不在放行条件内）', r.name, lk.region + (r.residential_only ? (' / ' + lk.isp) : ''))
			};
		}
	}

	return { ok: true, lookup: lk, verdict: 'allow', reason: '未命中任何拦截规则，允许通过' };
}

function cmd_nft_dump() {
	let res = run_cmd('nft list table inet geoip_guard');
	if (res.code != 0) return { ok: true, active: false, content: '（当前未加载 nftables 规则表）' };
	let out_lines = [];
	let in_elems = false;
	let elem_count = 0;
	for (let line in split(res.out, '\n')) {
		if (!in_elems && index(line, 'elements = {') >= 0) {
			if (index(line, '}') >= 0) {
				let commas = length(split(line, ','));
				push(out_lines, (commas > 8) ? sprintf('\t\telements = { ... 共 %d 个 IP 段 ... }', commas) : line);
			} else {
				in_elems = true;
				elem_count = length(split(line, ','));
			}
		} else if (in_elems) {
			elem_count += length(split(line, ','));
			if (index(line, '}') >= 0) {
				in_elems = false;
				push(out_lines, sprintf('\t\telements = { ... 共约 %d 个 IP 段 ... }', elem_count));
			}
		} else {
			push(out_lines, line);
		}
	}
	return { ok: true, active: true, content: join('\n', out_lines) };
}

function cmd_logs() {
	let res = run_cmd('logread -e "GeoIP-" | tail -n 80');
	return { ok: true, logs: res.out || '' };
}

function cmd_records(rule_filter, query_str, days_str, limit_str, verdict_filter) {
	let days = int(days_str) || 30;
	if (days < 1) days = 1;
	if (days > 90) days = 90;
	let limit = int(limit_str) || 100;
	if (limit < 10) limit = 10;
	if (limit > 500) limit = 500;
	let rf = trim(rule_filter || '');
	let vf = trim(verdict_filter || '');
	let q = lc(trim(query_str || ''));

	let now = time();
	let tm_cut = localtime(now - (days * 86400));
	let cutoff = sprintf('%04d-%02d-%02d', tm_cut.year, tm_cut.mon, tm_cut.mday);

	let files = fs.lsdir(LOG_DIR) || [];
	let day_files = [];
	let total_bytes = 0;
	for (let fn in files) {
		let m = match(fn, /^(\d{4}-\d{2}-\d{2})\.tsv$/);
		if (!m) continue;
		let st = fs.stat(LOG_DIR + '/' + fn);
		if (st) total_bytes += (st.size || 0);
		if (m[1] >= cutoff) push(day_files, fn);
	}
	sort(day_files, (a, b) => (a > b) ? -1 : (a < b ? 1 : 0));

	let records = [];
	let total_matched = 0;
	for (let fn in day_files) {
		let content = fs.readfile(LOG_DIR + '/' + fn);
		if (!content) continue;
		let lines = split(content, '\n');
		for (let i = length(lines) - 1; i >= 0; i--) {
			let line = lines[i];
			if (!line) continue;
			let p = split(line, '\t');
			if (length(p) < 10) continue;
			let v = (length(p) >= 11 && p[10] == 'allow') ? 'allow' : 'block';
			if (vf && v != vf) continue;
			if (rf && p[1] != rf && p[2] != rf) continue;
			if (q && index(lc(line), q) < 0) continue;
			total_matched++;
			if (length(records) < limit) {
				push(records, {
					ts: int(p[0]),
					rule_id: p[1],
					rule_name: p[2],
					mode: p[3],
					src_ip: p[4],
					region: p[5],
					isp: p[6],
					dst_ip: p[7],
					proto: p[8],
					dport: p[9],
					verdict: v
				});
			}
		}
	}

	let cfg = load_config();
	let rules_opt = [];
	for (let r in cfg.rules) push(rules_opt, { id: r.id, name: r.name });

	return {
		ok: true,
		records: records,
		total_matched: total_matched,
		days: days,
		retention_days: int(cfg.global.log_retention_days || '30'),
		file_count: length(day_files),
		total_bytes: total_bytes,
		rules: rules_opt
	};
}

function cmd_clear_records() {
	let files = fs.lsdir(LOG_DIR) || [];
	let removed = 0;
	for (let fn in files) {
		if (match(fn, /^\d{4}-\d{2}-\d{2}\.tsv$/)) {
			fs.unlink(LOG_DIR + '/' + fn);
			removed++;
		}
	}
	return { ok: true, removed_files: removed };
}

// --- Native .xdb + .txt parser in ucode for online DB updates ---
function read_u16_le(s, off) {
	return ord(s, off) | (ord(s, off + 1) << 8);
}

function read_u32_le(s, off) {
	return ord(s, off) + (ord(s, off + 1) * 256) + (ord(s, off + 2) * 65536) + (ord(s, off + 3) * 16777216);
}

function bytes_to_hex(s, off, len) {
	let out = '';
	for (let i = 0; i < len; i++) out += sprintf('%02x', ord(s, off + i));
	return out;
}

function parse_source_file(path, expect_v6) {
	let f = fs.open(path, 'r');
	if (!f) return null;
	let hdr = f.read(256);
	if (!hdr || length(hdr) < 20) { f.close(); return null; }

	// Detect binary .xdb: version byte 2 or 3 (LE uint16), index_policy == 1, ip_ver in (0, 4, 6)
	let ver = read_u16_le(hdr, 0);
	let pol = read_u16_le(hdr, 2);
	let is_xdb = (ver == 2 || ver == 3) && pol == 1;
	let rows = [];

	if (is_xdb) {
		let start_ptr = read_u32_le(hdr, 8);
		let end_ptr = read_u32_le(hdr, 12);
		let ip_ver = read_u16_le(hdr, 16);
		let is_v6 = (ip_ver == 6) || expect_v6;
		let rec_size = is_v6 ? 38 : 14;
		let total = int((end_ptr - start_ptr) / rec_size) + 1;

		// Read data region into memory (bytes 256 .. start_ptr) for fast region lookups
		// Wait: data region is small (~200KB-3MB) and starts right after 256B header + 512KB vector index!
		// Even simpler: cache region strings by dptr in a map so we only seek once per unique region (~2000 times total)!
		let region_cache = {};
		let chunk_recs = 4096;
		let chunk_bytes = chunk_recs * rec_size;
		let processed = 0;

		while (processed < total) {
			let batch = total - processed;
			if (batch > chunk_recs) batch = chunk_recs;
			f.seek(start_ptr + processed * rec_size, 0);
			let buf = f.read(batch * rec_size);
			if (!buf) break;
			let got = int(length(buf) / rec_size);
			for (let i = 0; i < got; i++) {
				let off = i * rec_size;
				let dlen = is_v6 ? read_u16_le(buf, off + 32) : read_u16_le(buf, off + 8);
				let dptr = is_v6 ? read_u32_le(buf, off + 34) : read_u32_le(buf, off + 10);
				let parsed = region_cache[dptr];
				if (!(dptr in region_cache)) {
					f.seek(dptr, 0);
					let reg = f.read(dlen) || '';
					let parts = split(reg, '|');
					if (length(parts) >= 4 && parts[0] == '中国') {
						let prov = (!parts[1] || parts[1] == '0') ? '未知省份' : parts[1];
						let city = (!parts[2] || parts[2] == '0') ? prov : parts[2];
						let isp = (!parts[3] || parts[3] == '0') ? '未知运营商' : parts[3];
						parsed = [prov, city, isp];
					} else {
						parsed = null;
					}
					region_cache[dptr] = parsed;
				}
				if (!parsed) continue;
				if (is_v6) {
					let s_hex = bytes_to_hex(buf, off, 16);
					let e_hex = bytes_to_hex(buf, off + 16, 16);
					push(rows, [s_hex, e_hex, parsed[0], parsed[1], parsed[2]]);
				} else {
					let s_int = read_u32_le(buf, off);
					let e_int = read_u32_le(buf, off + 4);
					push(rows, [s_int, e_int, parsed[0], parsed[1], parsed[2]]);
				}
			}
			processed += got;
		}
		f.close();
		return { is_v6: is_v6, rows: rows };
	}

	// Plain text ipv4_source.txt / ipv6_source.txt fallback
	f.seek(0, 0);
	while (true) {
		let line = f.read('line');
		if (!line) break;
		let parts = split(trim(line), '|');
		if (length(parts) < 6 || parts[2] != '中国') continue;
		let prov = (!parts[3] || parts[3] == '0') ? '未知省份' : parts[3];
		let city = (!parts[4] || parts[4] == '0') ? prov : parts[4];
		let isp = (!parts[5] || parts[5] == '0') ? '未知运营商' : parts[5];
		if (expect_v6) {
			let s_hex = ipv6_to_hex(parts[0]);
			let e_hex = ipv6_to_hex(parts[1]);
			if (s_hex && e_hex) push(rows, [s_hex, e_hex, prov, city, isp]);
		} else {
			let s_int = ip_to_int(parts[0]);
			let e_int = ip_to_int(parts[1]);
			if (s_int != null && e_int != null) push(rows, [s_int, e_int, prov, city, isp]);
		}
	}
	f.close();
	return { is_v6: expect_v6, rows: rows };
}

function download_file(url, dest) {
	if (!match(url, /^https?:\/\/[^ \t\r\n'"]+$/)) {
		return { ok: false, error: '无效的数据库下载 URL: ' + url };
	}
	let cmd = fs.access('/usr/bin/curl', 'x')
		? sprintf('/usr/bin/curl -fsSL --connect-timeout 15 --max-time 120 -o %s %s', shell_quote(dest), shell_quote(url))
		: sprintf('/bin/uclient-fetch -T 90 -O %s %s', shell_quote(dest), shell_quote(url));
	let res = run_cmd(cmd);
	if (res.code != 0) return { ok: false, error: '下载失败: ' + res.out };
	return { ok: true };
}

function set_update_status(obj) {
	write_json(UPDATE_STATUS_PATH, obj);
}

function cmd_update_db(custom_v4, custom_v6) {
	ensure_run_dir();
	let started = time();
	let cfg = load_config();
	let url4 = (custom_v4 && trim(custom_v4) != '') ? trim(custom_v4) : (cfg.global.db_url || DEFAULT_V4_URL);
	let url6 = (custom_v6 && trim(custom_v6) != '') ? trim(custom_v6) : (cfg.global.db_url_v6 || DEFAULT_V6_URL);

	function fail(msg) {
		let res = { ok: false, state: 'error', error: msg, finished_at: time() };
		set_update_status(res);
		return res;
	}

	set_update_status({ ok: true, state: 'running', stage: '正在下载 IPv4 离线库...', started_at: started });
	let dl4 = RUN_DIR + '/dl_v4.tmp';
	let r4 = download_file(url4, dl4);
	if (!r4.ok) return fail(r4.error);

	set_update_status({ ok: true, state: 'running', stage: '正在解析 IPv4 离线库...', started_at: started });
	let p4 = parse_source_file(dl4, false);
	fs.unlink(dl4);
	if (!p4 || length(p4.rows) < 1000) {
		return fail('IPv4 数据库格式异常或中国记录数过少');
	}

	let v6_rows = [];
	if (url6 && trim(url6) != '') {
		set_update_status({ ok: true, state: 'running', stage: '正在下载 IPv6 离线库...', started_at: started });
		let dl6 = RUN_DIR + '/dl_v6.tmp';
		let r6 = download_file(url6, dl6);
		if (r6.ok) {
			set_update_status({ ok: true, state: 'running', stage: '正在解析 IPv6 离线库...', started_at: started });
			let p6 = parse_source_file(dl6, true);
			fs.unlink(dl6);
			if (p6 && length(p6.rows) > 100) v6_rows = p6.rows;
		} else {
			fs.unlink(dl6);
		}
	}

	set_update_status({ ok: true, state: 'running', stage: '正在合并索引并写入离线库...', started_at: started });

	// Sort & merge IPv4
	let rows4 = p4.rows;
	sort(rows4, (a, b) => (a[0] != b[0]) ? (a[0] - b[0]) : (a[1] - b[1]));
	let merged4 = [];
	for (let r in rows4) {
		let n = length(merged4);
		if (n > 0 && merged4[n - 1][2] == r[2] && merged4[n - 1][3] == r[3] && merged4[n - 1][4] == r[4] && merged4[n - 1][1] + 1 >= r[0]) {
			if (r[1] > merged4[n - 1][1]) merged4[n - 1][1] = r[1];
		} else {
			push(merged4, r);
		}
	}

	// Sort IPv6
	if (length(v6_rows) > 0) {
		sort(v6_rows, (a, b) => (a[0] < b[0]) ? -1 : ((a[0] > b[0]) ? 1 : ((a[1] < b[1]) ? -1 : (a[1] > b[1] ? 1 : 0))));
	}

	// Unified region & ISP tables
	let prov_cities = {};
	let isp_map = {};
	let isp_list = [];
	for (let r in merged4) {
		if (!prov_cities[r[2]]) prov_cities[r[2]] = {};
		prov_cities[r[2]][r[3]] = true;
		if (isp_map[r[4]] == null) { isp_map[r[4]] = length(isp_list); push(isp_list, r[4]); }
	}
	for (let r in v6_rows) {
		if (!prov_cities[r[2]]) prov_cities[r[2]] = {};
		prov_cities[r[2]][r[3]] = true;
		if (isp_map[r[4]] == null) { isp_map[r[4]] = length(isp_list); push(isp_list, r[4]); }
	}

	let tree = {};
	let region_map = {};
	let region_list = [];
	let provs = sort(keys(prov_cities));
	for (let p in provs) {
		let cities = sort(keys(prov_cities[p]));
		tree[p] = cities;
		for (let c in cities) {
			region_map[p + '/' + c] = length(region_list);
			push(region_list, [p, c]);
		}
	}

	fs.mkdir(DATA_DIR, 0o755);
	let tmp4 = DAT4_PATH + '.tmp';
	let out4 = fs.open(tmp4, 'w');
	if (!out4) return { ok: false, error: '无法写入 IPv4 数据库文件' };
	for (let r in merged4) {
		out4.write(sprintf('%08x,%08x,%03x,%03x\n', r[0], r[1], region_map[r[2] + '/' + r[3]], isp_map[r[4]]));
	}
	out4.close();

	if (length(v6_rows) > 0) {
		let tmp6 = DAT6_PATH + '.tmp';
		let out6 = fs.open(tmp6, 'w');
		if (out6) {
			for (let r in v6_rows) {
				out6.write(sprintf('%s,%s,%03x,%03x\n', r[0], r[1], region_map[r[2] + '/' + r[3]], isp_map[r[4]]));
			}
			out6.close();
			fs.rename(tmp6, DAT6_PATH);
		}
	}

	let tm = localtime(time());
	let ver = sprintf('%04d-%02d-%02d', tm.year, tm.mon, tm.mday);
	let meta = {
		version: ver,
		source: 'ip2region xdb (China v4+v6)',
		record_len: REC4_LEN,
		record_len_v6: REC6_LEN,
		count: length(merged4),
		count_v6: length(v6_rows),
		province_count: length(provs),
		city_count: length(region_list),
		tree: tree,
		regions: region_list,
		isps: isp_list
	};
	fs.writefile(META_PATH + '.tmp', sprintf('%J', meta));
	fs.rename(tmp4, DAT4_PATH);
	fs.rename(META_PATH + '.tmp', META_PATH);

	if (cfg.global.enabled == '1') {
		set_update_status({ ok: true, state: 'running', stage: '正在重载 nftables 规则...', started_at: started });
		cmd_apply();
	}

	let done_res = {
		ok: true,
		state: 'done',
		version: ver,
		count: length(merged4),
		count_v6: length(v6_rows),
		province_count: length(provs),
		city_count: length(region_list),
		finished_at: time()
	};
	set_update_status(done_res);
	return done_res;
}

function cmd_update_status() {
	let st = read_json(UPDATE_STATUS_PATH, null);
	if (!st) return { ok: true, state: 'idle' };
	return st;
}

function cmd_set_auth(user, plain_pass) {
	let cur = uci.cursor();
	if (user && trim(user) != '') cur.set('geoip_guard', 'global', 'portal_user', trim(user));
	if (plain_pass && length(plain_pass) > 0) {
		cur.set('geoip_guard', 'global', 'portal_pass_hash', hash_password(plain_pass));
		cur.delete('geoip_guard', 'global', 'portal_pass');
	}
	cur.commit('geoip_guard');
	return { ok: true };
}

function cmd_verify_auth(user, plain_pass) {
	let cfg = load_config();
	let expected_user = cfg.global.portal_user || 'admin';
	let stored = cfg.global.portal_pass_hash || '';
	if (!stored) return { ok: false, error: '后台尚未设置门户密码，请先在 LuCI 后台配置' };
	if (user != expected_user) return { ok: false, error: '账号或密码错误' };
	if (!verify_password(plain_pass, stored)) return { ok: false, error: '账号或密码错误' };
	return { ok: true };
}

// CLI dispatch
let cmd = ARGV[0] || 'status';
let result;

if (cmd == 'apply') result = cmd_apply();
else if (cmd == 'stop') result = cmd_stop();
else if (cmd == 'status') result = cmd_status();
else if (cmd == 'lookup') result = lookup_ip(ARGV[1]);
else if (cmd == 'test') result = cmd_test(ARGV[1], ARGV[2], ARGV[3], ARGV[4]);
else if (cmd == 'temp-list') result = { ok: true, list: load_temp_allow() };
else if (cmd == 'temp-add') result = cmd_temp_add(ARGV[1], ARGV[2], ARGV[3]);
else if (cmd == 'temp-del') result = cmd_temp_del(ARGV[1]);
else if (cmd == 'update-db') result = cmd_update_db(ARGV[1], ARGV[2]);
else if (cmd == 'update-status') result = cmd_update_status();
else if (cmd == 'nft-dump') result = cmd_nft_dump();
else if (cmd == 'logs') result = cmd_logs();
else if (cmd == 'records') result = cmd_records(ARGV[1], ARGV[2], ARGV[3], ARGV[4], ARGV[5]);
else if (cmd == 'clear-records') result = cmd_clear_records();
else if (cmd == 'regions') {
	let meta = load_meta();
	result = meta ? { ok: true, tree: meta.tree, version: meta.version, province_count: meta.province_count, city_count: meta.city_count } : { ok: false, error: '数据库未就绪' };
}
else if (cmd == 'set-auth') result = cmd_set_auth(ARGV[1], ARGV[2]);
else if (cmd == 'verify-auth') result = cmd_verify_auth(ARGV[1], ARGV[2]);
else result = { ok: false, error: 'Unknown command: ' + cmd };

print(sprintf('%J\n', result));
exit(result && result.ok === false ? 1 : 0);
