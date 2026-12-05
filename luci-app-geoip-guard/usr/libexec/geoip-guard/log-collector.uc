#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

const DATA_DIR = '/usr/share/geoip-guard';
const DAT4_PATH = DATA_DIR + '/cn_ip.dat';
const DAT6_PATH = DATA_DIR + '/cn_ip6.dat';
const META_PATH = DATA_DIR + '/regions.json';
const LOG_DIR = '/etc/geoip-guard/logs';
const REC4_LEN = 26;
const REC6_LEN = 74;
const MAX_LINES_PER_DAY = 5000;

function read_json(path, fallback) {
	let raw = fs.readfile(path);
	if (!raw) return fallback;
	try { return json(raw); } catch (e) { return fallback; }
}

function ip_to_int(ip) {
	let m = match(trim(ip || ''), /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
	if (!m) return null;
	let a = int(m[1]), b = int(m[2]), c = int(m[3]), d = int(m[4]);
	if (a > 255 || b > 255 || c > 255 || d > 255) return null;
	return (a * 16777216) + (b * 65536) + (c * 256) + d;
}

function ipv6_to_hex(ip) {
	let s = lc(trim(ip || ''));
	if (index(s, ':') < 0) return null;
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

let cached_meta = null;
let cached_meta_ts = 0;
function get_meta() {
	let now = time();
	if (!cached_meta || (now - cached_meta_ts) > 300) {
		cached_meta = read_json(META_PATH, null);
		cached_meta_ts = now;
	}
	return cached_meta;
}

function lookup_region(ip_str) {
	let meta = get_meta();
	if (!meta) return ['未知', ''];
	let v4 = ip_to_int(ip_str);
	if (v4 != null) {
		let f = fs.open(DAT4_PATH, 'r');
		if (!f) return ['未知', ''];
		let lo = 0, hi = (meta.count || 0) - 1;
		while (lo <= hi) {
			let mid = (lo + hi) >> 1;
			f.seek(mid * REC4_LEN, 0);
			let line = f.read(REC4_LEN);
			if (!line || length(line) < 25) break;
			let s_int = hex(substr(line, 0, 8));
			let e_int = hex(substr(line, 9, 8));
			if (v4 < s_int) hi = mid - 1;
			else if (v4 > e_int) lo = mid + 1;
			else {
				let reg = meta.regions[hex(substr(line, 18, 3))] || ['未知', '未知'];
				let isp = meta.isps[hex(substr(line, 22, 3))] || '';
				f.close();
				return [reg[0] + '/' + reg[1], isp];
			}
		}
		f.close();
		return ['海外/未知', ''];
	}
	let v6 = ipv6_to_hex(ip_str);
	if (v6 != null && (meta.count_v6 || 0) > 0) {
		let f = fs.open(DAT6_PATH, 'r');
		if (!f) return ['未知', ''];
		let lo = 0, hi = meta.count_v6 - 1;
		while (lo <= hi) {
			let mid = (lo + hi) >> 1;
			f.seek(mid * REC6_LEN, 0);
			let line = f.read(REC6_LEN);
			if (!line || length(line) < 73) break;
			let s_hex = substr(line, 0, 32);
			let e_hex = substr(line, 33, 32);
			if (v6 < s_hex) hi = mid - 1;
			else if (v6 > e_hex) lo = mid + 1;
			else {
				let reg = meta.regions[hex(substr(line, 66, 3))] || ['未知', '未知'];
				let isp = meta.isps[hex(substr(line, 70, 3))] || '';
				f.close();
				return [reg[0] + '/' + reg[1], isp];
			}
		}
		f.close();
		return ['海外/未知', ''];
	}
	return ['未知', ''];
}

let rule_map = {};
let rule_map_ts = 0;
let retention_days = 30;

function refresh_rules() {
	let now = time();
	if ((now - rule_map_ts) < 30 && length(keys(rule_map)) > 0) return;
	let cur = uci.cursor();
	let rd = int(cur.get('geoip_guard', 'global', 'log_retention_days') || '30');
	if (rd < 1) rd = 1;
	if (rd > 90) rd = 90;
	retention_days = rd;
	let m = {};
	cur.foreach('geoip_guard', 'rule', (s) => {
		let safe_id = replace(s['.name'], /[^a-zA-Z0-9_]/g, '_');
		m[safe_id] = {
			id: s['.name'],
			name: replace(s.name || s['.name'], /[\t\r\n]/g, ' '),
			mode: s.mode || 'blacklist'
		};
	});
	rule_map = m;
	rule_map_ts = now;
}

function today_str(ts) {
	let tm = localtime(ts);
	return sprintf('%04d-%02d-%02d', tm.year, tm.mon, tm.mday);
}

let last_prune_day = '';
function prune_old_logs(now) {
	let today = today_str(now);
	if (last_prune_day == today) return;
	last_prune_day = today;

	fs.mkdir('/etc/geoip-guard', 0o755);
	fs.mkdir(LOG_DIR, 0o755);

	let cutoff = today_str(now - (retention_days * 86400));
	let files = fs.lsdir(LOG_DIR) || [];
	for (let fn in files) {
		let m = match(fn, /^(\d{4}-\d{2}-\d{2})\.tsv$/);
		if (m && m[1] < cutoff) {
			fs.unlink(LOG_DIR + '/' + fn);
		}
	}
}

let day_line_counts = {};
function append_record(ts, verdict, rule_id, src_ip, dst_ip, proto, dport) {
	refresh_rules();
	prune_old_logs(ts);

	let day = today_str(ts);
	let path = LOG_DIR + '/' + day + '.tsv';
	if (!fs.stat(path)) {
		day_line_counts[day] = 0;
	} else if (day_line_counts[day] == null) {
		let existing = fs.readfile(path);
		day_line_counts[day] = existing ? length(split(existing, '\n')) : 0;
	}
	if (day_line_counts[day] >= MAX_LINES_PER_DAY) return;

	let rinfo;
	if (rule_id == 'temp') {
		rinfo = { id: 'temp', name: '临时放行白名单', mode: 'temp_allow' };
	} else {
		rinfo = rule_map[rule_id] || { id: rule_id, name: rule_id, mode: 'blacklist' };
	}
	let reg = lookup_region(src_ip);
	let line = sprintf('%d\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n',
		ts,
		rinfo.id,
		rinfo.name,
		rinfo.mode,
		src_ip,
		replace(reg[0], /[\t\r\n]/g, ' '),
		replace(reg[1], /[\t\r\n]/g, ' '),
		dst_ip,
		proto,
		dport,
		verdict
	);

	let f = fs.open(path, 'a');
	if (f) {
		f.write(line);
		f.close();
		day_line_counts[day]++;
	}
}

// Deduplicate identical (rule_id, src_ip, dst_ip, dport) bursts within 15 seconds
let recent_seen = {};
function should_record(key, now) {
	let prev = recent_seen[key];
	if (prev && (now - prev) < 15) return false;
	recent_seen[key] = now;
	// Periodic cleanup of recent_seen map
	if (length(keys(recent_seen)) > 500) {
		for (let k in keys(recent_seen)) {
			if ((now - recent_seen[k]) > 60) delete recent_seen[k];
		}
	}
	return true;
}

fs.mkdir('/etc/geoip-guard', 0o755);
fs.mkdir(LOG_DIR, 0o755);
refresh_rules();
prune_old_logs(time());

// Follow live kernel/syslog GeoIP-Guard & GeoIP-Allow events via logread -f
let p = fs.popen('/sbin/logread -f -e "GeoIP-"', 'r');
if (!p) exit(1);

while (true) {
	let line = p.read('line');
	if (!line) break;
	let rm = match(line, /\[GeoIP-(Guard|Allow):([a-zA-Z0-9_]+)\]/);
	if (!rm) continue;
	let sm = match(line, /SRC=([0-9a-fA-F:.]+)/);
	let dm = match(line, /DST=([0-9a-fA-F:.]+)/);
	if (!sm || !dm) continue;
	let pm = match(line, /PROTO=([A-Za-z0-9]+)/);
	let dpm = match(line, /DPT=(\d+)/);

	let verdict = (rm[1] == 'Allow') ? 'allow' : 'block';
	let rule_id = rm[2];
	let src_ip = sm[1];
	let dst_ip = dm[1];
	let proto = pm ? pm[1] : '-';
	let dport = dpm ? dpm[1] : '-';
	let now = time();
	let key = verdict + '|' + rule_id + '|' + src_ip + '|' + dst_ip + '|' + dport;

	if (should_record(key, now)) {
		append_record(now, verdict, rule_id, src_ip, dst_ip, proto, dport);
	}
}
p.close();
