#!/usr/bin/ucode
'use strict';

import * as fs from 'fs';
import * as uci from 'uci';

const ENGINE = '/usr/libexec/geoip-guard/geoip-guard.uc';
const RUN_DIR = '/tmp/geoip-guard';
const SESS_DIR = RUN_DIR + '/sessions';
const RATE_FILE = RUN_DIR + '/rate_limit.json';
const SESSION_TTL = 7200;

function ensure_dirs() {
	fs.mkdir(RUN_DIR, 0o700);
	fs.mkdir(SESS_DIR, 0o700);
}

function shell_quote(s) {
	return "'" + replace('' + s, "'", "'\\''") + "'";
}

function call_engine(args) {
	let parts = ['/usr/bin/ucode', ENGINE];
	for (let a in args) push(parts, shell_quote(a));
	let p = fs.popen(join(' ', parts) + ' 2>&1', 'r');
	if (!p) return { ok: false, error: '引擎执行失败' };
	let out = p.read('all') || '';
	p.close();
	try {
		return json(out);
	} catch (e) {
		return { ok: false, error: '引擎输出异常: ' + substr(out, 0, 200) };
	}
}

function random_hex(nbytes) {
	let f = fs.open('/dev/urandom', 'r');
	if (!f) return sprintf('%08x%08x', time(), clock()[1] || 99999);
	let buf = f.read(nbytes);
	f.close();
	let out = '';
	for (let i = 0; i < length(buf); i++) out += sprintf('%02x', ord(buf, i));
	return out;
}

function read_json_file(path, fallback) {
	let raw = fs.readfile(path);
	if (!raw) return fallback;
	try { return json(raw); } catch (e) { return fallback; }
}

function write_json_file(path, obj) {
	ensure_dirs();
	let tmp = path + '.tmp.' + time();
	fs.writefile(tmp, sprintf('%J', obj));
	fs.rename(tmp, path);
}

function parse_query(qs) {
	let out = {};
	if (!qs) return out;
	for (let pair in split(qs, '&')) {
		let idx = index(pair, '=');
		if (idx > 0) {
			out[substr(pair, 0, idx)] = substr(pair, idx + 1);
		}
	}
	return out;
}

function get_cookie(name) {
	let hdr = getenv('HTTP_COOKIE') || '';
	for (let part in split(hdr, ';')) {
		part = trim(part);
		let idx = index(part, '=');
		if (idx > 0 && substr(part, 0, idx) == name) {
			return substr(part, idx + 1);
		}
	}
	return null;
}

function get_client_ip(global) {
	let ip = getenv('REMOTE_ADDR') || '127.0.0.1';
	if (global && global.portal_trust_xff == '1') {
		let xff = getenv('HTTP_X_FORWARDED_FOR') || '';
		if (xff) {
			let first = trim(split(xff, ',')[0]);
			if (match(first, /^[0-9a-fA-F:.]+$/)) ip = first;
		}
	}
	// Strip IPv4-mapped IPv6 prefix ::ffff:
	let m = match(lc(ip), /^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
	if (m) ip = m[1];
	return ip;
}

function check_rate_limit(ip) {
	let now = time();
	let data = read_json_file(RATE_FILE, {});
	let rec = data[ip];
	if (rec && rec.locked_until && rec.locked_until > now) {
		return { allowed: false, wait: rec.locked_until - now };
	}
	return { allowed: true };
}

function record_login_fail(ip) {
	let now = time();
	let data = read_json_file(RATE_FILE, {});
	let rec = data[ip] || { fails: [] };
	let recent = filter(rec.fails || [], t => (now - t) < 300);
	push(recent, now);
	rec.fails = recent;
	if (length(recent) >= 5) {
		rec.locked_until = now + 600;
		rec.fails = [];
	}
	data[ip] = rec;
	write_json_file(RATE_FILE, data);
}

function clear_login_fail(ip) {
	let data = read_json_file(RATE_FILE, {});
	if (data[ip]) {
		delete data[ip];
		write_json_file(RATE_FILE, data);
	}
}

function get_session() {
	let sid = get_cookie('geoip_sid');
	if (!sid || !match(sid, /^[0-9a-f]{32,64}$/)) return null;
	let path = SESS_DIR + '/' + sid + '.json';
	let sess = read_json_file(path, null);
	if (!sess || !sess.expire_at || sess.expire_at < time()) {
		fs.unlink(path);
		return null;
	}
	return { sid: sid, data: sess };
}

function send_json(obj, status_line, extra_headers) {
	if (status_line) print('Status: ' + status_line + '\r\n');
	print('Content-Type: application/json; charset=utf-8\r\n');
	print('Cache-Control: no-store\r\n');
	if (extra_headers) {
		for (let h in extra_headers) print(h + '\r\n');
	}
	print('\r\n');
	print(sprintf('%J', obj));
}

function read_post_json() {
	let len = int(getenv('CONTENT_LENGTH') || '0');
	if (len <= 0 || len > 65536) return {};
	let raw = fs.stdin.read(len);
	if (!raw) return {};
	try { return json(raw); } catch (e) { return {}; }
}

ensure_dirs();
let cur = uci.cursor();
let global = cur.get_all('geoip_guard', 'global') || {};
let client_ip = get_client_ip(global);
let qs = parse_query(getenv('QUERY_STRING') || '');
let action = qs.action || 'me';
let body = (getenv('REQUEST_METHOD') == 'POST') ? read_post_json() : {};
let sess = get_session();

if (action == 'me') {
	let lk = call_engine(['lookup', client_ip]);
	let has_pass = (global.portal_pass_hash && length(global.portal_pass_hash) > 0) ? true : false;
	send_json({
		ok: true,
		authenticated: sess != null,
		portal_configured: has_pass,
		client_ip: client_ip,
		lookup: lk,
		default_ttl: int(global.portal_default_ttl || '3600')
	});
	exit(0);
}

if (action == 'login') {
	let rl = check_rate_limit(client_ip);
	if (!rl.allowed) {
		send_json({ ok: false, error: sprintf('登录失败次数过多，请 %d 秒后重试', rl.wait) }, '429 Too Many Requests');
		exit(0);
	}
	let user = trim('' + (body.user || ''));
	let pass = '' + (body.pass || '');
	let v = call_engine(['verify-auth', user, pass]);
	if (!v.ok) {
		record_login_fail(client_ip);
		send_json({ ok: false, error: v.error || '账号或密码错误' }, '401 Unauthorized');
		exit(0);
	}
	clear_login_fail(client_ip);
	let sid = random_hex(24);
	write_json_file(SESS_DIR + '/' + sid + '.json', {
		user: user,
		ip: client_ip,
		created_at: time(),
		expire_at: time() + SESSION_TTL
	});
	send_json({ ok: true, user: user }, '200 OK', [
		sprintf('Set-Cookie: geoip_sid=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax', sid, SESSION_TTL)
	]);
	exit(0);
}

if (action == 'logout') {
	if (sess) fs.unlink(SESS_DIR + '/' + sess.sid + '.json');
	send_json({ ok: true }, '200 OK', [
		'Set-Cookie: geoip_sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax'
	]);
	exit(0);
}

// All actions below require authentication
if (!sess) {
	send_json({ ok: false, error: '未登录或会话已过期' }, '401 Unauthorized');
	exit(0);
}

if (action == 'dashboard') {
	let st = call_engine(['status']);
	let tl = call_engine(['temp-list']);
	let lk = call_engine(['lookup', client_ip]);
	let rec = call_engine(['records', '', '', '30', '20']);
	let rules = [];
	cur.foreach('geoip_guard', 'rule', (s) => {
		let regions = s.regions || [];
		if (type(regions) == 'string') regions = [regions];
		let stat = (st.rule_stats && st.rule_stats[s['.name']]) ? st.rule_stats[s['.name']] : { packets: 0, bytes: 0 };
		push(rules, {
			id: s['.name'],
			enabled: s.enabled == '1',
			name: s.name || s['.name'],
			mode: s.mode || 'blacklist',
			action: s.action || 'drop',
			scope: s.scope || 'forward',
			target_ips: s.target_ips || '全部内网',
			proto: s.proto || 'tcpudp',
			ports: s.ports || '全部端口',
			regions: regions,
			packets: stat.packets,
			bytes: stat.bytes
		});
	});
	send_json({
		ok: true,
		user: sess.data.user,
		client_ip: client_ip,
		lookup: lk,
		status: st,
		temp_list: tl.list || [],
		rules: rules,
		records: rec.records || []
	});
} else if (action == 'allow_self') {
	let ttl = '' + (int(body.ttl) || int(global.portal_default_ttl || '3600'));
	let remark = trim('' + (body.remark || '门户本机一键放行'));
	send_json(call_engine(['temp-add', client_ip, ttl, remark]));
} else if (action == 'temp_add') {
	let ip = trim('' + (body.ip || ''));
	let ttl = '' + (int(body.ttl) || 3600);
	let remark = trim('' + (body.remark || '门户手动添加'));
	send_json(call_engine(['temp-add', ip, ttl, remark]));
} else if (action == 'temp_del') {
	let ip = trim('' + (body.ip || ''));
	send_json(call_engine(['temp-del', ip]));
} else if (action == 'toggle_global') {
	let en = body.enabled ? '1' : '0';
	cur.set('geoip_guard', 'global', 'enabled', en);
	cur.commit('geoip_guard');
	send_json(call_engine(['apply']));
} else if (action == 'toggle_rule') {
	let id = trim('' + (body.id || ''));
	if (!match(id, /^[a-zA-Z0-9_]+$/)) {
		send_json({ ok: false, error: '无效规则 ID' }, '400 Bad Request');
		exit(0);
	}
	let en = body.enabled ? '1' : '0';
	cur.set('geoip_guard', id, 'enabled', en);
	cur.commit('geoip_guard');
	send_json(call_engine(['apply']));
} else if (action == 'test_ip') {
	let ip = trim('' + (body.ip || client_ip));
	let dst_ip = trim('' + (body.dst_ip || ''));
	let port = trim('' + (body.port || ''));
	let proto = trim('' + (body.proto || 'tcp'));
	send_json(call_engine(['test', ip, dst_ip, port, proto]));
} else {
	send_json({ ok: false, error: '未知操作: ' + action }, '400 Bad Request');
}
