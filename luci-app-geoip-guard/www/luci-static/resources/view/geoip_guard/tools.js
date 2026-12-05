'use strict';
'require view';
'require rpc';
'require ui';

var callTempList = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'temp_list',
	expect: {}
});

var callTempAdd = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'temp_add',
	params: ['ip', 'ttl', 'remark'],
	expect: {}
});

var callTempDel = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'temp_del',
	params: ['ip'],
	expect: {}
});

var callTest = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'test',
	params: ['ip', 'dst_ip', 'port', 'proto'],
	expect: {}
});

var callRecords = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'records',
	params: ['rule_id', 'query', 'days', 'limit', 'verdict'],
	expect: {}
});

var callClearRecords = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'clear_records',
	expect: {}
});

var callNftDump = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'nft_dump',
	expect: {}
});

function formatDuration(sec) {
	sec = Math.max(0, Number(sec) || 0);
	var d = Math.floor(sec / 86400);
	var h = Math.floor((sec % 86400) / 3600);
	var m = Math.floor((sec % 3600) / 60);
	var s = sec % 60;
	var parts = [];
	if (d > 0) parts.push(d + '天');
	if (h > 0) parts.push(h + '小时');
	if (m > 0) parts.push(m + '分');
	if (parts.length === 0 || s > 0) parts.push(s + '秒');
	return parts.join(' ');
}

function formatTime(ts) {
	if (!ts) return '-';
	var d = new Date(Number(ts) * 1000);
	function pad(n) { return n < 10 ? ('0' + n) : ('' + n); }
	return pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + ' ' +
		pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
}

function formatBytes(bytes) {
	bytes = Number(bytes) || 0;
	if (bytes < 1024) return bytes + ' B';
	if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
	return (bytes / 1048576).toFixed(2) + ' MB';
}

var TOOLS_CSS = [
	'.gt-wrap { max-width: 1200px; }',
	'.gt-card { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px 18px; margin-bottom: 16px; }',
	'.gt-card-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 12px; }',
	'.gt-card h3 { margin: 0; font-size: 15px; font-weight: 600; }',
	'.gt-meta { font-size: 12px; color: #64748b; }',
	'.gt-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 12px; }',
	'.gt-code { max-height: 300px; overflow: auto; background: #121212; color: #f7f8f8; border: 1px solid #383b3f; padding: 12px 14px; border-radius: 8px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; line-height: 1.5; }',
	'.gt-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; font-variant-numeric: tabular-nums; }',
	'.gt-pill { display: inline-block; padding: 1px 7px; border-radius: 999px; font-size: 11px; font-weight: 500; margin-left: 6px; }',
	'.gt-pill-wl { background: #eef2ff; color: #4338ca; border: 1px solid #c7d2fe; }',
	'.gt-pill-bl { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }',
	'.gt-pill-ok { background: #ecfdf5; color: #15803d; border: 1px solid #bbf7d0; }',
	'.gt-rec-wrap { max-height: 440px; overflow: auto; }',
	'@media (prefers-color-scheme: dark) { .gt-card { background: #16181d; border-color: #2e3238; } .gt-meta { color: #94a3b8; } }'
].join('\n');

return view.extend({
	load: function() {
		return Promise.all([
			callRecords('', '', 30, 100, ''),
			callTempList(),
			callNftDump()
		]);
	},

	render: function(data) {
		var recResp = data[0] || {};
		var tempList = (data[1] && data[1].list) || [];
		var nftDump = (data[2] && data[2].content) || '';

		// --- 1. Interception Records (30-day persistent log) ---
		var recMeta = E('span', { class: 'gt-meta' }, '');
		var recTbody = E('tbody', {});
		var recVerdictSelect = E('select', { class: 'cbi-input-select', style: 'width:auto;' }, [
			E('option', { value: '' }, '全部动作'),
			E('option', { value: 'block' }, '仅拦截'),
			E('option', { value: 'allow' }, '仅放行')
		]);
		var recRuleSelect = E('select', { class: 'cbi-input-select', style: 'width:auto;min-width:130px;' }, [
			E('option', { value: '' }, '全部规则'),
			E('option', { value: 'temp' }, '临时放行白名单')
		].concat((recResp.rules || []).map(function(r) {
			return E('option', { value: r.id }, r.name);
		})));
		var recDaysSelect = E('select', { class: 'cbi-input-select', style: 'width:auto;' }, [
			E('option', { value: '1' }, '近 24 小时'),
			E('option', { value: '7' }, '近 7 天'),
			E('option', { value: '30', selected: 'selected' }, '近 30 天')
		]);
		var recQueryInput = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '搜索 IP / 城市 / 端口...', style: 'min-width:190px;' });

		var tempTableBody = E('tbody', {});
		function renderTempRows(list) {
			tempTableBody.innerHTML = '';
			if (!list || list.length === 0) {
				tempTableBody.appendChild(E('tr', { class: 'tr' }, [
					E('td', { class: 'td', colspan: 5, style: 'text-align:center;color:#64748b;padding:16px;' }, '当前没有生效中的临时放行 IP')
				]));
				return;
			}
			list.forEach(function(item) {
				tempTableBody.appendChild(E('tr', { class: 'tr' }, [
					E('td', { class: 'td gt-mono' }, item.ip),
					E('td', { class: 'td' }, (item.region || '未知') + (item.isp ? (' · ' + item.isp) : '')),
					E('td', { class: 'td' }, item.remark || '-'),
					E('td', { class: 'td gt-mono', style: 'white-space:nowrap;' }, formatDuration(item.remaining)),
					E('td', { class: 'td', style: 'white-space:nowrap;' }, E('button', {
						class: 'btn cbi-button cbi-button-remove',
						click: function() {
							callTempDel(item.ip).then(function() {
								return callTempList();
							}).then(function(res) {
								renderTempRows((res && res.list) || []);
								ui.addNotification(null, E('p', '已撤销临时放行：' + item.ip), 'info');
							});
						}
					}, '撤销'))
				]));
			});
		}

		function renderRecords(resp) {
			var list = (resp && resp.records) || [];
			recMeta.textContent = '共命中 ' + (resp.total_matched || 0) + ' 条（保留 ' + (resp.retention_days || 30) + ' 天 · 占用 ' + formatBytes(resp.total_bytes || 0) + '）';
			recTbody.innerHTML = '';
			if (list.length === 0) {
				recTbody.appendChild(E('tr', { class: 'tr' }, [
					E('td', { class: 'td', colspan: 7, style: 'text-align:center;color:#64748b;padding:20px;' }, '暂无符合条件的访问记录')
				]));
				return;
			}
			list.forEach(function(rec) {
				var isAllow = rec.verdict === 'allow';
				var verdictPill = isAllow
					? E('span', { class: 'gt-pill gt-pill-ok', style: 'margin-left:0;' }, '放行')
					: E('span', { class: 'gt-pill gt-pill-bl', style: 'margin-left:0;' }, '拦截');
				var actBtn = isAllow
					? E('span', { class: 'gt-meta' }, '-')
					: E('button', {
						class: 'btn cbi-button cbi-button-action',
						click: function() {
							callTempAdd(rec.src_ip, 3600, '从拦截记录放行').then(function(r) {
								if (r && r.ok) {
									ui.addNotification(null, E('p', '已临时放行 ' + rec.src_ip + '（1 小时）'), 'info');
									return callTempList().then(function(r2) { renderTempRows((r2 && r2.list) || []); });
								}
							});
						}
					}, '放行 1 小时');
				recTbody.appendChild(E('tr', { class: 'tr' }, [
					E('td', { class: 'td gt-mono', style: 'white-space:nowrap;' }, formatTime(rec.ts)),
					E('td', { class: 'td', style: 'white-space:nowrap;' }, verdictPill),
					E('td', { class: 'td', style: 'white-space:nowrap;' }, rec.rule_name || rec.rule_id),
					E('td', { class: 'td gt-mono' }, rec.src_ip),
					E('td', { class: 'td' }, (rec.region || '未知') + (rec.isp ? (' · ' + rec.isp) : '')),
					E('td', { class: 'td gt-mono', style: 'white-space:nowrap;' }, rec.dst_ip + ':' + rec.dport + ' (' + rec.proto + ')'),
					E('td', { class: 'td', style: 'white-space:nowrap;' }, actBtn)
				]));
			});
		}

		function reloadRecords() {
			return callRecords(
				recRuleSelect.value,
				recQueryInput.value.trim(),
				parseInt(recDaysSelect.value, 10),
				100,
				recVerdictSelect.value
			).then(renderRecords);
		}

		recVerdictSelect.addEventListener('change', reloadRecords);
		recRuleSelect.addEventListener('change', reloadRecords);
		recDaysSelect.addEventListener('change', reloadRecords);
		renderRecords(recResp);
		renderTempRows(tempList);

		var recordsSection = E('div', { class: 'gt-card' }, [
			E('div', { class: 'gt-card-head' }, [
				E('h3', {}, '访问记录（拦截 & 放行）'),
				recMeta
			]),
			E('div', { class: 'gt-bar' }, [
				recVerdictSelect,
				recRuleSelect,
				recDaysSelect,
				recQueryInput,
				E('button', { class: 'btn cbi-button cbi-button-apply', click: reloadRecords }, '查询 / 刷新'),
				E('button', {
					class: 'btn cbi-button cbi-button-remove',
					click: function() {
						if (!window.confirm('确定清空所有历史访问记录吗？')) return;
						callClearRecords().then(function() {
							ui.addNotification(null, E('p', '历史记录已清空'), 'info');
							return reloadRecords();
						});
					}
				}, '清空记录')
			]),
			E('div', { class: 'gt-rec-wrap' }, [
				E('table', { class: 'table' }, [
					E('thead', {}, E('tr', { class: 'tr table-titles' }, [
						E('th', { class: 'th' }, '时间'),
						E('th', { class: 'th' }, '动作'),
						E('th', { class: 'th' }, '命中规则'),
						E('th', { class: 'th' }, '来源 IP'),
						E('th', { class: 'th' }, '归属地 / 运营商'),
						E('th', { class: 'th' }, '目标内网与端口'),
						E('th', { class: 'th' }, '操作')
					])),
					recTbody
				])
			])
		]);

		// --- 2. Temp-Allow List ---
		var addIpInput = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '外部 IPv4 / IPv6 地址', style: 'min-width:210px;' });
		var addTtlSelect = E('select', { class: 'cbi-input-select', style: 'width:auto;' }, [
			E('option', { value: '1800' }, '30 分钟'),
			E('option', { value: '3600', selected: 'selected' }, '1 小时'),
			E('option', { value: '14400' }, '4 小时'),
			E('option', { value: '43200' }, '12 小时'),
			E('option', { value: '86400' }, '24 小时'),
			E('option', { value: '604800' }, '7 天')
		]);
		var addRemarkInput = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '备注（可选）', style: 'min-width:160px;' });

		var tempSection = E('div', { class: 'gt-card' }, [
			E('div', { class: 'gt-card-head' }, [
				E('h3', {}, '临时放行白名单'),
				E('span', { class: 'gt-meta' }, '到期由 nftables 自动移除')
			]),
			E('div', { class: 'gt-bar' }, [
				addIpInput,
				addTtlSelect,
				addRemarkInput,
				E('button', {
					class: 'btn cbi-button cbi-button-add',
					click: function() {
						var ip = addIpInput.value.trim();
						if (!ip) return;
						callTempAdd(ip, parseInt(addTtlSelect.value, 10), addRemarkInput.value.trim()).then(function(res) {
							if (res && res.ok) {
								addIpInput.value = '';
								addRemarkInput.value = '';
								return callTempList().then(function(r2) {
									renderTempRows((r2 && r2.list) || []);
									ui.addNotification(null, E('p', '已添加临时放行：' + ip), 'info');
								});
							} else {
								ui.addNotification(null, E('p', '添加失败：' + ((res && res.error) || '未知错误')), 'error');
							}
						});
					}
				}, '+ 添加临时放行')
			]),
			E('table', { class: 'table' }, [
				E('thead', {}, E('tr', { class: 'tr table-titles' }, [
					E('th', { class: 'th' }, 'IP 地址'),
					E('th', { class: 'th' }, '归属地'),
					E('th', { class: 'th' }, '备注'),
					E('th', { class: 'th' }, '剩余有效期'),
					E('th', { class: 'th' }, '操作')
				])),
				tempTableBody
			])
		]);

		// --- 3. IP Lookup & Rule Simulation Tool ---
		var testIpInput = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '源公网 IPv4 / IPv6', style: 'min-width:200px;' });
		var testDstInput = E('input', { type: 'text', class: 'cbi-input-text', placeholder: '目标内网 IP（可选），如 192.168.1.100', style: 'min-width:190px;' });
		var testPortInput = E('input', { type: 'text', class: 'cbi-input-text', style: 'width:110px;', placeholder: '端口（可选）' });
		var testProtoSelect = E('select', { class: 'cbi-input-select', style: 'width:auto;' }, [
			E('option', { value: 'tcp' }, 'TCP'),
			E('option', { value: 'udp' }, 'UDP')
		]);
		var testResultBox = E('div', {});

		var testSection = E('div', { class: 'gt-card' }, [
			E('div', { class: 'gt-card-head' }, [E('h3', {}, 'IP 归属地查询与规则模拟')]),
			E('div', { class: 'gt-bar' }, [
				testIpInput,
				testDstInput,
				testPortInput,
				testProtoSelect,
				E('button', {
					class: 'btn cbi-button cbi-button-apply',
					click: function() {
						var ip = testIpInput.value.trim();
						if (!ip) return;
						testResultBox.innerHTML = '';
						testResultBox.appendChild(E('p', { class: 'spinning' }, '正在查询...'));
						callTest(ip, testDstInput.value.trim(), testPortInput.value.trim(), testProtoSelect.value).then(function(res) {
							testResultBox.innerHTML = '';
							if (!res || !res.ok) {
								testResultBox.appendChild(E('div', { class: 'alert-message warning' }, (res && res.error) || '查询失败'));
								return;
							}
							var lk = res.lookup || {};
							var isBlock = res.verdict === 'block';
							testResultBox.appendChild(E('div', {
								style: 'padding:12px 14px;border-radius:8px;border:1px solid ' + (isBlock ? '#fecaca' : '#bbf7d0') + ';background:' + (isBlock ? '#fef2f2' : '#ecfdf5') + ';'
							}, [
								E('div', { style: 'font-weight:600;margin-bottom:4px;color:' + (isBlock ? '#b91c1c' : '#15803d') + ';' },
									isBlock ? ('✖ 判定结果：拦截 (' + (res.action || 'drop') + ')') : '✔ 判定结果：放行'),
								E('div', { style: 'font-size:13px;' }, 'IP 归属地：' + (lk.country || '') + ' / ' + (lk.province || '') + ' / ' + (lk.city || '') + '（' + (lk.isp || '未知') + '）'),
								E('div', { style: 'font-size:13px;margin-top:2px;color:#475569;' }, '说明：' + (res.reason || ''))
							]));
						});
					}
				}, '开始查询与模拟')
			]),
			testResultBox
		]);

		// --- 4. Active nftables dump ---
		var nftPre = E('pre', { class: 'gt-code' }, nftDump);
		var diagSection = E('div', { class: 'gt-card' }, [
			E('div', { class: 'gt-card-head' }, [
				E('h3', {}, '当前生效的 nftables 规则表 (table inet geoip_guard)'),
				E('button', {
					class: 'btn cbi-button',
					click: function() {
						callNftDump().then(function(r) {
							nftPre.textContent = (r && r.content) || '';
						});
					}
				}, '刷新规则表')
			]),
			nftPre
		]);

		return E('div', { class: 'gt-wrap' }, [
			E('style', {}, TOOLS_CSS),
			E('h2', { style: 'margin:0 0 14px 0;font-size:20px;font-weight:600;' }, '拦截记录、临时放行与测试'),
			recordsSection,
			tempSection,
			testSection,
			diagSection
		]);
	},

	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
