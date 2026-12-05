'use strict';
'require view';
'require form';
'require rpc';
'require uci';
'require ui';

var callStatus = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'status',
	expect: {}
});

var callRegions = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'regions',
	expect: {}
});

var callApply = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'apply',
	expect: {}
});

var callUpdateDb = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'update_db',
	params: ['url', 'url_v6'],
	expect: {}
});

var callUpdateStatus = rpc.declare({
	object: 'luci.geoip_guard',
	method: 'update_status',
	expect: {}
});

function formatBytes(bytes) {
	bytes = Number(bytes) || 0;
	if (bytes < 1024) return bytes + ' B';
	if (bytes < 1048576) return (bytes / 1024).toFixed(1) + ' KB';
	if (bytes < 1073741824) return (bytes / 1048576).toFixed(2) + ' MB';
	return (bytes / 1073741824).toFixed(2) + ' GB';
}

function validateIpSpecs(section_id, value) {
	if (!value || value.trim() === '' || value.trim() === 'any' || value.trim() === '*')
		return true;
	var tokens = value.trim().split(/[,;\s]+/);
	var ipRe = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;
	function validIp(s) {
		var m = ipRe.exec(s);
		if (!m) return false;
		return +m[1] <= 255 && +m[2] <= 255 && +m[3] <= 255 && +m[4] <= 255;
	}
	for (var i = 0; i < tokens.length; i++) {
		var t = tokens[i];
		if (!t) continue;
		if (t.indexOf('/') >= 0) {
			var p = t.split('/');
			if (p.length !== 2 || !validIp(p[0]) || !/^\d{1,2}$/.test(p[1]) || +p[1] > 32)
				return '无效 CIDR 格式: ' + t;
		} else if (t.indexOf('-') >= 0) {
			var r = t.split('-');
			if (r.length !== 2 || !validIp(r[0]) || !validIp(r[1]))
				return '无效 IP 范围格式: ' + t;
		} else if (!validIp(t)) {
			return '无效 IPv4 地址: ' + t;
		}
	}
	return true;
}

function validatePortSpecs(section_id, value) {
	if (!value || value.trim() === '' || value.trim() === 'any' || value.trim() === '*')
		return true;
	var tokens = value.trim().split(/[,;\s]+/);
	for (var i = 0; i < tokens.length; i++) {
		var t = tokens[i];
		if (!t) continue;
		if (t.indexOf('-') >= 0) {
			var r = t.split('-');
			if (r.length !== 2 || !/^\d+$/.test(r[0]) || !/^\d+$/.test(r[1]))
				return '无效端口范围: ' + t;
			var a = +r[0], b = +r[1];
			if (a < 1 || b > 65535 || a > b)
				return '端口范围必须在 1-65535 且起始不大于结束: ' + t;
		} else {
			if (!/^\d+$/.test(t) || +t < 1 || +t > 65535)
				return '无效端口: ' + t;
		}
	}
	return true;
}

var SCOPED_CSS = [
	'.geoip-wrap { max-width: 1200px; }',
	'.geoip-head { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 16px; }',
	'.geoip-head h2 { margin: 0 0 4px 0; font-size: 20px; font-weight: 600; letter-spacing: -0.01em; }',
	'.geoip-head p { margin: 0; font-size: 13px; color: #64748b; }',
	'.geoip-actions { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }',
	'.geoip-kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 10px; margin-bottom: 18px; }',
	'.geoip-kpi { background: #ffffff; border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px 14px; }',
	'.geoip-kpi-label { font-size: 12px; color: #64748b; margin-bottom: 4px; }',
	'.geoip-kpi-val { font-size: 14px; font-weight: 600; color: #0f172a; font-variant-numeric: tabular-nums; }',
	'.geoip-kpi-sub { font-size: 11px; color: #64748b; margin-top: 2px; }',
	'.geoip-pill { display: inline-flex; align-items: center; gap: 5px; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 500; white-space: nowrap; }',
	'.geoip-pill-ok { background: #ecfdf5; color: #15803d; border: 1px solid #bbf7d0; }',
	'.geoip-pill-warn { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }',
	'.geoip-pill-off { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }',
	'.geoip-pill-wl { background: #eef2ff; color: #4338ca; border: 1px solid #c7d2fe; }',
	'.geoip-pill-bl { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }',
	'.geoip-pill-st { background: #fffbeb; color: #b45309; border: 1px solid #fde68a; }',
	'.geoip-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; font-variant-numeric: tabular-nums; }',
	'.geoip-nowrap { white-space: nowrap; }',
	'.geoip-wrap .cbi-section-table .th, .geoip-wrap .cbi-section-table .td { vertical-align: middle; }',
	'.geoip-wrap .cbi-section-table .th { white-space: nowrap; }',
	'.geoip-wrap .cbi-value-field input[type="text"], .geoip-wrap .cbi-value-field select { width: 260px; max-width: 100%; box-sizing: border-box; }',
	'.geoip-wrap .cbi-value-field .control-group { display: inline-flex; width: 260px; max-width: 100%; }',
	'.geoip-wrap .cbi-value-field .control-group input[type="password"], .geoip-wrap .cbi-value-field .control-group input[type="text"] { flex: 1; min-width: 0; width: auto; }',
	'.geoip-wrap [data-name="db_url"] .cbi-value-field input[type="text"], .geoip-wrap [data-name="db_url_v6"] .cbi-value-field input[type="text"] { width: 480px; max-width: 100%; }',
	'.geoip-tag { display: inline-flex; align-items: center; gap: 6px; background: #eef2ff; color: #312e81; border: 1px solid #c7d2fe; border-radius: 6px; padding: 3px 9px; font-size: 12px; font-weight: 500; }',
	'.geoip-tag a { color: #dc2626; font-weight: 700; text-decoration: none; cursor: pointer; line-height: 1; }',
	'.geoip-picker-box { width: 100%; max-width: 480px; }',
	'.geoip-tags-area { display: flex; flex-wrap: wrap; gap: 6px; align-items: center; min-height: 40px; padding: 8px 10px; margin-bottom: 10px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; }',
	'.geoip-search-wrap { position: relative; margin-bottom: 8px; }',
	'.geoip-search-input { width: 100% !important; max-width: 100% !important; box-sizing: border-box; }',
	'.geoip-search-results { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }',
	'.geoip-search-chip { display: inline-flex; align-items: center; gap: 4px; padding: 3px 9px; border-radius: 6px; border: 1px solid #cbd5e1; background: #ffffff; color: #1e293b; font-size: 12px; cursor: pointer; }',
	'.geoip-search-chip:hover { border-color: #6366f1; color: #4338ca; background: #eef2ff; }',
	'.geoip-picker-bar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }',
	'.geoip-picker-bar select { flex: 1 1 130px; min-width: 130px; width: auto !important; max-width: none !important; }',
	'.geoip-picker-bar button { flex-shrink: 0; }',
	/* Rule Edit Modal polish (LuCI renders modal under document.body) */
	'div.modal.cbi-modal { max-width: 720px !important; width: 92vw !important; border-radius: 10px !important; }',
	'div.modal.cbi-modal .cbi-value { margin-bottom: 14px; }',
	'div.modal.cbi-modal .cbi-value-title { width: 140px; padding-right: 16px; font-weight: 500; color: #334155; }',
	'div.modal.cbi-modal .cbi-value-field { flex: 1; min-width: 0; }',
	'div.modal.cbi-modal .cbi-value-field input[type="text"], div.modal.cbi-modal .cbi-value-field input[type="password"], div.modal.cbi-modal .cbi-value-field select { width: 100%; max-width: 480px; min-height: 34px; border-radius: 6px; box-sizing: border-box; }',
	'div.modal.cbi-modal .cbi-value-description { max-width: 480px; font-size: 12px; color: #64748b; margin-top: 5px; line-height: 1.5; }',
	'@media (prefers-color-scheme: dark) {',
	'  .geoip-kpi { background: #16181d; border-color: #2e3238; }',
	'  .geoip-kpi-val { color: #f1f5f9; }',
	'  .geoip-kpi-label, .geoip-kpi-sub, .geoip-head p { color: #94a3b8; }',
	'  .geoip-tags-area { background: #16181d; border-color: #2e3238; }',
	'  .geoip-search-chip { background: #1f2329; border-color: #383b3f; color: #e2e8f0; }',
	'}'
].join('\n');

return view.extend({
	load: function() {
		return Promise.all([
			uci.load('geoip_guard'),
			callStatus(),
			callRegions()
		]);
	},

	render: function(data) {
		var status = data[1] || {};
		var regionsResp = data[2] || {};
		var regionTree = regionsResp.tree || {};
		var provinces = Object.keys(regionTree).sort();

		var statusPill = status.nft_active
			? E('span', { class: 'geoip-pill geoip-pill-ok' }, '● 运行中')
			: (status.enabled
				? E('span', { class: 'geoip-pill geoip-pill-warn' }, '● 待加载')
				: E('span', { class: 'geoip-pill geoip-pill-off' }, '○ 未启用'));

		var dbTitle = status.db ? ('v' + status.db.version) : '未就绪';
		var dbSub = status.db
			? (status.db.province_count + ' 省 / ' + status.db.city_count + ' 市 · v4:' + status.db.count + ' / v6:' + (status.db.count_v6 || 0))
			: '请点击更新离线库';

		var portalEnabled = status.portal && status.portal.enabled;
		var portalTitle = portalEnabled ? ('端口 ' + status.portal.port) : '未启用';
		var portalSub = portalEnabled
			? (status.portal.has_password ? '已设密码 · 账号 ' + status.portal.user : '⚠ 尚未设置密码')
			: '可在下方门户标签页开启';

		var headerEl = E('div', { class: 'geoip-head' }, [
			E('div', {}, [
				E('h2', {}, 'IP 归属地拦截'),
				E('p', {}, '按国内省/市归属地控制外部入站访问')
			]),
			E('div', { class: 'geoip-actions' }, [
				E('button', {
					class: 'btn cbi-button cbi-button-apply',
					click: ui.createHandlerFn(this, function() {
						return callApply().then(function() {
							ui.addNotification(null, E('p', '规则与服务已重载'), 'info');
							window.location.reload();
						});
					})
				}, '重载规则'),
				E('button', {
					class: 'btn cbi-button cbi-button-action',
					click: ui.createHandlerFn(this, function() {
						var stageEl = E('p', { class: 'spinning' }, '正在启动后台更新任务...');
						ui.showModal('正在更新离线 IP 库', [stageEl]);
						return callUpdateDb('', '').then(function(startRes) {
							if (!startRes || !startRes.ok) {
								ui.hideModal();
								ui.addNotification(null, E('p', '启动更新失败：' + ((startRes && startRes.error) || '未知错误')), 'error');
								return;
							}
							return new Promise(function(resolve) {
								var tries = 0;
								var timer = window.setInterval(function() {
									tries++;
									callUpdateStatus().then(function(st) {
										if (st && st.state === 'running') {
											stageEl.textContent = st.stage || '正在后台下载并编译离线库...';
											if (tries > 120) {
												window.clearInterval(timer);
												ui.hideModal();
												ui.addNotification(null, E('p', '后台更新耗时较长，请稍后刷新页面查看结果'), 'warning');
												resolve();
											}
										} else if (st && st.state === 'done') {
											window.clearInterval(timer);
											ui.hideModal();
											ui.addNotification(null, E('p', '离线库更新成功：' + st.province_count + ' 省 / ' + st.city_count + ' 市（v4: ' + st.count + ' / v6: ' + (st.count_v6 || 0) + '）'), 'info');
											window.location.reload();
											resolve();
										} else if (st && st.state === 'error') {
											window.clearInterval(timer);
											ui.hideModal();
											ui.addNotification(null, E('p', '更新失败：' + (st.error || '未知错误')), 'error');
											resolve();
										}
									}).catch(function() {
										if (tries > 120) {
											window.clearInterval(timer);
											ui.hideModal();
											resolve();
										}
									});
								}, 1500);
							});
						}).catch(function(err) {
							ui.hideModal();
							ui.addNotification(null, E('p', '更新请求失败：' + err.message), 'error');
						});
					})
				}, '更新离线库')
			])
		]);

		var kpiGrid = E('div', { class: 'geoip-kpi-grid' }, [
			E('div', { class: 'geoip-kpi' }, [
				E('div', { class: 'geoip-kpi-label' }, '运行状态'),
				E('div', { class: 'geoip-kpi-val' }, statusPill),
				E('div', { class: 'geoip-kpi-sub' }, status.nft_active ? 'table inet geoip_guard 已挂载' : '当前未拦截外部流量')
			]),
			E('div', { class: 'geoip-kpi' }, [
				E('div', { class: 'geoip-kpi-label' }, '生效规则 / 累计拦截'),
				E('div', { class: 'geoip-kpi-val' }, (status.enabled_rule_count || 0) + ' / ' + (status.rule_count || 0) + ' 条'),
				E('div', { class: 'geoip-kpi-sub' }, '已拦截 ' + (status.total_packets || 0) + ' 包 (' + formatBytes(status.total_bytes || 0) + ')')
			]),
			E('div', { class: 'geoip-kpi' }, [
				E('div', { class: 'geoip-kpi-label' }, '临时放行白名单'),
				E('div', { class: 'geoip-kpi-val' }, (status.temp_allow_count || 0) + ' 个 IP'),
				E('div', { class: 'geoip-kpi-sub' }, '到期由 nftables 自动移除')
			]),
			E('div', { class: 'geoip-kpi' }, [
				E('div', { class: 'geoip-kpi-label' }, '对外临时放行门户'),
				E('div', { class: 'geoip-kpi-val' }, portalTitle),
				E('div', { class: 'geoip-kpi-sub' }, portalSub)
			]),
			E('div', { class: 'geoip-kpi' }, [
				E('div', { class: 'geoip-kpi-label' }, 'ip2region 离线库'),
				E('div', { class: 'geoip-kpi-val' }, dbTitle),
				E('div', { class: 'geoip-kpi-sub' }, dbSub)
			])
		]);

		// UCI Form Map (no duplicate title, since we render clean headerEl above)
		var m = new form.Map('geoip_guard');

		var s = m.section(form.NamedSection, 'global', 'global', '全局与门户设置');
		s.tab('general', '基本设置');
		s.tab('portal', '对外临时放行门户');

		var o;
		o = s.taboption('general', form.Flag, 'enabled', '启用 IP 归属地拦截');
		o.rmempty = false;

		o = s.taboption('general', form.Value, 'wan_ifaces', '限定入站接口');
		o.placeholder = '留空自动（如 pppoe-wan, eth1）';

		o = s.taboption('general', form.ListValue, 'log_retention_days', '拦截记录保留天数');
		o.value('7', '7 天');
		o.value('15', '15 天');
		o.value('30', '30 天（推荐）');
		o.value('60', '60 天');
		o.default = '30';

		o = s.taboption('general', form.Value, 'db_url', 'IPv4 离线库地址 (.xdb / .txt)');
		o.default = 'https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb';

		o = s.taboption('general', form.Value, 'db_url_v6', 'IPv6 离线库地址 (.xdb / .txt)');
		o.default = 'https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb';

		// Portal settings tab
		o = s.taboption('portal', form.Flag, 'portal_enabled', '启用对外放行门户');
		o.rmempty = false;

		o = s.taboption('portal', form.Value, 'portal_port', '监听端口');
		o.datatype = 'port';
		o.default = '8899';
		o.depends('portal_enabled', '1');

		o = s.taboption('portal', form.Flag, 'portal_open_wan', '自动放行 WAN 端口');
		o.default = '1';
		o.depends('portal_enabled', '1');

		o = s.taboption('portal', form.Value, 'portal_user', '登录账号');
		o.default = 'admin';
		o.depends('portal_enabled', '1');

		o = s.taboption('portal', form.Value, 'portal_pass', '登录密码');
		o.password = true;
		o.rmempty = true;
		o.placeholder = (status.portal && status.portal.has_password) ? '留空保持原密码' : '请设置门户密码';
		o.depends('portal_enabled', '1');

		o = s.taboption('portal', form.ListValue, 'portal_default_ttl', '默认放行时长');
		o.value('1800', '30 分钟');
		o.value('3600', '1 小时');
		o.value('14400', '4 小时');
		o.value('43200', '12 小时');
		o.value('86400', '24 小时');
		o.value('604800', '7 天');
		o.default = '3600';
		o.depends('portal_enabled', '1');

		o = s.taboption('portal', form.Flag, 'portal_trust_xff', '信任 X-Forwarded-For（反代用）');
		o.default = '0';
		o.depends('portal_enabled', '1');

		// Custom Province/City cascade + instant search picker
		var allRegionEntries = [];
		provinces.forEach(function(p) {
			allRegionEntries.push({ label: p + '（全省）', value: p });
			(regionTree[p] || []).forEach(function(c) {
				if (c !== p) allRegionEntries.push({ label: p + '/' + c, value: p + '/' + c });
			});
		});

		var RegionPicker = form.DynamicList.extend({
			renderWidget: function(section_id, option_index, cfgvalue) {
				var vals = Array.isArray(cfgvalue) ? cfgvalue.slice() : (cfgvalue ? [cfgvalue] : []);
				var container = E('div', { class: 'geoip-picker-box' });
				var tagsBox = E('div', { class: 'geoip-tags-area' });
				var hiddenInput = E('input', { type: 'hidden', id: this.cbid(section_id), value: vals.join('\n') });

				function addEntry(entry) {
					if (entry && vals.indexOf(entry) < 0) {
						vals.push(entry);
						syncTags();
					}
				}

				function syncTags() {
					tagsBox.innerHTML = '';
					if (vals.length === 0) {
						tagsBox.appendChild(E('span', { style: 'color:#64748b;font-size:12px;' }, '尚未选择地区，可搜索城市一键添加或从下方下拉选择'));
					} else {
						vals.forEach(function(item, idx) {
							tagsBox.appendChild(E('span', { class: 'geoip-tag' }, [
								E('span', {}, item.indexOf('/') >= 0 ? item : (item + '（全省）')),
								E('a', {
									href: '#',
									title: '移除',
									click: function(ev) {
										ev.preventDefault();
										vals.splice(idx, 1);
										syncTags();
									}
								}, '×')
							]));
						});
					}
					hiddenInput.value = vals.join('\n');
				}

				// Instant city search
				var searchInput = E('input', {
					type: 'text',
					class: 'cbi-input-text geoip-search-input',
					placeholder: '快速搜索省/市（如：深圳、杭州、北京、广东）...'
				});
				var searchResults = E('div', { class: 'geoip-search-results' });

				searchInput.addEventListener('input', function() {
					var q = searchInput.value.trim();
					searchResults.innerHTML = '';
					if (!q) return;
					var matched = allRegionEntries.filter(function(item) {
						return item.label.indexOf(q) >= 0 || item.value.indexOf(q) >= 0;
					}).slice(0, 10);
					if (matched.length === 0) {
						searchResults.appendChild(E('span', { style: 'font-size:12px;color:#94a3b8;' }, '未找到匹配省/市'));
						return;
					}
					matched.forEach(function(item) {
						searchResults.appendChild(E('button', {
							type: 'button',
							class: 'geoip-search-chip',
							click: function(ev) {
								ev.preventDefault();
								addEntry(item.value);
								searchInput.value = '';
								searchResults.innerHTML = '';
							}
						}, '+ ' + item.label));
					});
				});

				var provSelect = E('select', { class: 'cbi-input-select' }, [
					E('option', { value: '' }, '-- 选择省份 --')
				].concat(provinces.map(function(p) {
					return E('option', { value: p }, p);
				})));

				var citySelect = E('select', { class: 'cbi-input-select' }, [
					E('option', { value: '' }, '-- 全部城市 (全省) --')
				]);

				provSelect.addEventListener('change', function() {
					citySelect.innerHTML = '';
					citySelect.appendChild(E('option', { value: '' }, '-- 全部城市 (全省) --'));
					(regionTree[provSelect.value] || []).forEach(function(c) {
						citySelect.appendChild(E('option', { value: c }, c));
					});
				});

				var addBtn = E('button', {
					type: 'button',
					class: 'btn cbi-button cbi-button-add',
					click: function(ev) {
						ev.preventDefault();
						var p = provSelect.value;
						if (!p) return;
						var c = citySelect.value;
						addEntry(c ? (p + '/' + c) : p);
					}
				}, '+ 添加');

				syncTags();
				container.appendChild(tagsBox);
				container.appendChild(E('div', { class: 'geoip-search-wrap' }, [searchInput, searchResults]));
				container.appendChild(E('div', { class: 'geoip-picker-bar' }, [provSelect, citySelect, addBtn]));
				container.appendChild(hiddenInput);
				return container;
			},

			formvalue: function(section_id) {
				var el = document.getElementById(this.cbid(section_id));
				if (!el || !el.value) return [];
				return el.value.split('\n').map(function(x) { return x.trim(); }).filter(Boolean);
			}
		});

		// Rules GridSection (anonymous=true + 2 clean modal tabs!)
		var rs = m.section(form.GridSection, 'rule', '拦截规则列表');
		rs.addremove = true;
		rs.anonymous = true;
		rs.sortable = true;
		rs.nodescriptions = true;
		rs.addbtntitle = '新增拦截规则';
		rs.modaltitle = function(section_id) {
			var n = uci.get('geoip_guard', section_id, 'name');
			return n ? ('编辑规则：' + n) : '新增拦截规则';
		};
		rs.tab('basic', '规则与地区');
		rs.tab('advanced', '链路与高级');

		o = rs.taboption('basic', form.Flag, 'enabled', '启用');
		o.editable = true;
		o.default = '1';
		o.rmempty = false;

		o = rs.taboption('basic', form.Value, 'name', '规则名称');
		o.rmempty = false;
		o.placeholder = '如：仅允许杭州市访问 NAS';

		o = rs.taboption('basic', form.ListValue, 'mode', '拦截模式');
		o.value('blacklist', '黑名单（拦截所选地区）');
		o.value('whitelist', '白名单（仅放行所选地区）');
		o.value('block_all', '仅临时放行（默认拦截所有外部）');
		o.default = 'blacklist';
		o.textvalue = function(section_id) {
			var v = uci.get('geoip_guard', section_id, 'mode') || 'blacklist';
			if (v === 'block_all') return E('span', { class: 'geoip-pill geoip-pill-st' }, '仅临时放行');
			return v === 'whitelist'
				? E('span', { class: 'geoip-pill geoip-pill-wl' }, '白名单')
				: E('span', { class: 'geoip-pill geoip-pill-bl' }, '黑名单');
		};

		o = rs.taboption('basic', form.Flag, 'residential_only', '仅放行基础运营商（拦截云厂商/机房）');
		o.default = '0';
		o.depends('mode', 'whitelist');
		o.modalonly = true;

		o = rs.taboption('basic', form.Value, 'target_ips', '内网目标 IP / IP段');
		o.placeholder = '单 IP / CIDR / 范围，逗号分隔，留空=全部';
		o.validate = validateIpSpecs;
		o.textvalue = function(section_id) {
			var v = uci.get('geoip_guard', section_id, 'target_ips') || '全部内网';
			return E('span', { class: 'geoip-mono' }, v);
		};

		o = rs.taboption('basic', form.ListValue, 'proto', '协议');
		o.value('tcpudp', 'TCP / UDP');
		o.value('tcp', 'TCP');
		o.value('udp', 'UDP');
		o.default = 'tcpudp';
		o.modalonly = true;

		o = rs.taboption('basic', form.Value, 'ports', '目标端口 / 范围');
		o.placeholder = '如 443,5000,8000-8010（填内网端口，留空=全部）';
		o.validate = validatePortSpecs;
		o.textvalue = function(section_id) {
			var p = (uci.get('geoip_guard', section_id, 'proto') || 'tcpudp').toLowerCase();
			var pLabel = (p === 'tcpudp') ? 'TCP/UDP' : p.toUpperCase();
			var pts = uci.get('geoip_guard', section_id, 'ports') || '全部端口';
			return E('span', { class: 'geoip-mono geoip-nowrap' }, pLabel + ' · ' + pts);
		};

		o = rs.taboption('basic', RegionPicker, 'regions', '归属地（省 / 市）');
		o.depends('mode', 'blacklist');
		o.depends('mode', 'whitelist');
		o.textvalue = function(section_id) {
			var mval = uci.get('geoip_guard', section_id, 'mode') || 'blacklist';
			if (mval === 'block_all') return '全部外部拦截（仅临时放行）';
			var list = uci.get('geoip_guard', section_id, 'regions') || [];
			if (!Array.isArray(list)) list = [list];
			if (list.length === 0) return (mval === 'blacklist') ? '（未选择 · 仅记录请求）' : '（未选择）';
			var suffix = (mval === 'whitelist' && uci.get('geoip_guard', section_id, 'residential_only') === '1') ? ' · 仅民用运营商' : '';
			if (list.length <= 2) return list.join('、') + suffix;
			return list.slice(0, 2).join('、') + ' 等 ' + list.length + ' 项' + suffix;
		};

		o = rs.taboption('advanced', form.Flag, 'ipv6', '同时防护 IPv6');
		o.default = '1';
		o.rmempty = false;
		o.modalonly = true;

		o = rs.taboption('advanced', form.Value, 'target_ip6s', '内网目标 IPv6');
		o.placeholder = '留空=按端口匹配所有内网 IPv6（推荐动态前缀）';
		o.depends('ipv6', '1');
		o.modalonly = true;

		o = rs.taboption('advanced', form.ListValue, 'scope', '生效链路');
		o.value('forward', '转发到内网 (forward，防护内网 NAS)');
		o.value('input', '访问路由器本机 (input)');
		o.value('both', '两者均生效 (forward + input)');
		o.default = 'forward';
		o.modalonly = true;

		o = rs.taboption('advanced', form.ListValue, 'action', '拦截动作');
		o.value('drop', '静默丢弃 (drop)');
		o.value('reject', '主动拒绝 (reject)');
		o.default = 'drop';
		o.modalonly = true;

		o = rs.taboption('advanced', form.Flag, 'log', '记录拦截日志');
		o.default = '1';
		o.rmempty = false;
		o.modalonly = true;

		o = rs.taboption('advanced', form.Flag, 'log_allow', '记录放行日志');
		o.default = '1';
		o.rmempty = false;
		o.modalonly = true;

		o = rs.option(form.DummyValue, '_hits', '已拦截');
		o.modalonly = false;
		o.textvalue = function(section_id) {
			var st = (status.rule_stats && status.rule_stats[section_id]) || { packets: 0, bytes: 0 };
			return E('span', { class: 'geoip-mono geoip-nowrap' }, st.packets + ' 包 (' + formatBytes(st.bytes) + ')');
		};

		return m.render().then(function(mapEl) {
			return E('div', { class: 'geoip-wrap' }, [
				E('style', {}, SCOPED_CSS),
				headerEl,
				kpiGrid,
				mapEl
			]);
		});
	}
});
