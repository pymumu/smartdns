/*************************************************************************
 *
 * Copyright (C) 2018-2026 Ruilin Peng (Nick) <pymumu@gmail.com>.
 *
 * smartdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * smartdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */


'use strict';
'require fs';
'require uci';
'require form';
'require view';
'require poll';
'require ui';
'require dom';

var statusHelper = '/usr/libexec/smartdns-status';
var subscriptionScript = '/usr/share/smartdns/subscription.sh';

// The helper prints "<state> <port> <Web UI address>", "updating" while a list
// is downloaded and "list <section> <domains> <time> <failure>" for every list, see package/luci/files/root/usr/libexec/smartdns-status.
function getStatus() {
	return L.resolveDefault(fs.exec_direct(statusHelper), '').then(function (res) {
		var lines = String(res).trim().split('\n');
		var f = lines[0].trim().split(' ');
		var status = { state: f[0], port: f[1], ui: f[2], lists: {}, updating: false };
		lines.slice(1).forEach(function (line) {
			var d = line.split(' ');
			if (d[0] === 'list') {
				status.lists[d[1]] = { count: +d[2], time: +d[3], error: d[4] };
			} else if (d[0] === 'updating') {
				status.updating = true;
			}
		});
		return status;
	});
}

// the OpenWrt feed package, then the packages of this project
function uiPluginInstalled() {
	return fs.stat('/usr/lib/smartdns_ui.so').catch(function () {
		return fs.stat('/usr/lib/smartdns/smartdns_ui.so');
	}).catch(function () {
		return fs.stat('/usr/lib64/smartdns/smartdns_ui.so');
	}).then(function () { return true; }).catch(function () { return false; });
}

var statusStyles = {
	working: ['green', _('Working'), _('Port %s answers')],
	starting: ['blue', _('Starting'), _('SmartDNS is running and has not answered yet.')],
	fallback: ['orange', _('dnsmasq has taken over'),
		_('SmartDNS stopped answering, dnsmasq serves DNS again. SmartDNS is started again automatically.')],
	silent: ['red', _('Not answering'),
		_('Please check the system logs and check if the configuration is valid.')],
	unchecked: ['gray', _('Running'), _('Bound to a device, the answer cannot be checked from here.')],
	disabled: ['gray', _('Disabled'), '']
};

var listErrors = {
	download: _('Download failed'),
	html: _('An HTML page instead of a list'),
	empty: _('No domains in the file'),
	url: _('The address is not http or https')
};

function listCount(list) {
	return list && list.time ? list.count.toLocaleString() : '—';
}

function listState(list, enabled) {
	if (!enabled)
		return E('span', {}, _('Disabled'));
	if (!list)
		return E('span', {}, _('Not downloaded yet'));
	var time = list.time ? new Date(list.time * 1000).toLocaleString() + ' ' : '';
	if (list.error === '-')
		return E('span', {}, [time, E('span', { 'style': 'color:green' }, _('OK'))]);
	return E('span', {}, [time, E('span', { 'style': 'color:#b3261e' }, [listErrors[list.error] || list.error,
		list.time ? ' ' + _('(the old list is kept)') : ''])]);
}

function warning(text) {
	return E('span', { 'style': 'color:#a15c00' }, text);
}

function tags(names) {
	return E('span', {}, names.map(function (name) {
		return E('span', { 'style': 'display:inline-block;padding:0 .5em;margin:0 .3em .2em 0;border-radius:3px;'
			+ 'background:rgba(128,128,128,.18);white-space:nowrap' }, name);
	}));
}

function basename(path) {
	return String(path).replace(/^.*\//, '');
}

// line ends as "\n", no empty lines at the end
function normalize(text) {
	text = String(text || '').replace(/\r\n/g, '\n').replace(/\s+$/, '');
	return text ? text + '\n' : '';
}

function validateSpeedCheck(section_id, value) {
	if (value == "" || value == "none")
		return true;

	var check_mode = value.split(",")
	for (var i = 0; i < check_mode.length; i++) {
		if (check_mode[i] == "ping")
			continue;

		if (check_mode[i].indexOf("tcp:") == 0) {
			if (check_mode[i].split(":")[1] == "")
				return _("TCP port is empty");

			continue;
		}

		return _("Speed check mode is invalid.");
	}

	return true;
}

function validateNames(pattern, message) {
	return function (section_id, value) {
		if (value == "")
			return true;

		return value.split(",").every(function (name) { return name.match(pattern) }) || message;
	};
}

var validateIpset = validateNames(/^(#[46]:)?[a-zA-Z0-9\-_]+$/, _("ipset name format error, format: [#[4|6]:]ipsetname"));
var validateNftset = validateNames(/^#[46]:[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+$/,
	_("NFTset name format error, format: [#[4|6]:[family#table#set]]"));

function validateUrl(section_id, value) {
	return value == "" || /^https?:\/\/\S+$/.test(value) || _("URL format error, format: http:// or https://");
}

function validateServerGroup(section_id, value) {
	// "luci-..." names the servers a resolution group got on this page
	return value == "" || value.indexOf('luci-') === 0
		|| uci.sections('smartdns', 'server').some(function (server) { return server.server_group == value })
		|| _('Server Group %s does not exist').format(value);
}

function serverGroupNames() {
	var names = new Set();
	uci.sections('smartdns', 'server').forEach(function (server) {
		if (server.server_group != undefined)
			names.add(server.server_group);
	});
	return Array.from(names);
}

// an option of a section, on a tab when the section has tabs
function add(s, tab, cls, name, title, description) {
	return tab ? s.taboption(tab, cls, name, title, description) : s.option(cls, name, title, description);
}

function addFlag(s, tab, name, title, description, def) {
	var o = add(s, tab, form.Flag, name, title, description);
	o.default = def ? o.enabled : o.disabled;
	o.rmempty = false;
	return o;
}

function addSpeedCheck(s, tab, emptyLabel, withNone) {
	var o = add(s, tab, form.Value, "speed_check_mode", _("Speed Check Mode"), _("SmartDNS speed check mode."));
	o.placeholder = emptyLabel;
	o.value("", emptyLabel);
	o.value("ping,tcp:80,tcp:443");
	o.value("ping,tcp:443,tcp:80");
	o.value("tcp:80,tcp:443,ping");
	o.value("tcp:443,tcp:80,ping");
	if (withNone)
		o.value("none", _("None"));
	o.validate = validateSpeedCheck;
	return o;
}

function addSets(s, tab, prefix) {
	var o = add(s, tab, form.Value, prefix + "ipset_name", _("IPset Name"), _("IPset name."));
	o.validate = validateIpset;
	o = add(s, tab, form.Value, prefix + "nftset_name", _("NFTset Name"), _("NFTset name, format: [#[4|6]:[family#table#set]]"));
	o.validate = validateNftset;
}

function addFileUpload(s, tab, name, title, description, directory) {
	var o = add(s, tab, form.FileUpload, name, title, description);
	o.root_directory = "/etc/smartdns/" + directory;
	o.editable = true;
	return o;
}

// yes/no/follow as the domain rules have it
function addDualstack(s, tab) {
	var o = add(s, tab, form.ListValue, "dualstack_ip_selection", _("Dual-stack IP Selection"),
		_("Select the faster one of IPv4 and IPv6."));
	o.value("", _("Default"));
	o.value("yes", _("Yes"));
	o.value("no", _("No"));
	return o;
}

function addIncludeFiles(s, tab) {
	var o = add(s, tab, form.DynamicList, "conf_files", _("Include Config Files"),
		_("Include other config files from /etc/smartdns/conf.d or custom path, they can be downloaded automatically on the Files and Proxy page."));
	uci.sections('smartdns', 'download-file').forEach(function (file) {
		if (file.type == 'config')
			o.value(file.name);
	});
	return o;
}

// a text area that edits a file; the file is written only when the text was changed
function addTextFile(s, tab, name, path, title, description) {
	var o = add(s, tab, form.TextValue, name, title, description);
	o.rows = 10;
	o.monospace = true;
	o.isFile = true;
	o.load = function () {
		return L.resolveDefault(fs.read(path), '').then(normalize);
	};
	o.parse = function (section_id) {
		if (!this.isActive(section_id))
			return Promise.resolve();
		var value = normalize(this.formvalue(section_id));
		return value === this.cfgvalue(section_id) ? Promise.resolve() : fs.write(path, value);
	};
	return o;
}

// A page that is only saved must leave the configuration as it was: an option is written or removed only when what the
// form shows differs from the saved value (or from the default of an option that is not set). Hidden values stay.
function keepSettings(section) {
	section.children.forEach(function (o) {
		if (o.subsection)
			return keepSettings(o.subsection);

		o.retain = true;
		if (o.isFile || !o.parse)
			return;

		var parse = o.parse;
		o.parse = function (section_id) {
			if (this.isActive(section_id) && this.isValid(section_id)) {
				var saved = this.cfgvalue(section_id);
				if (saved == null)
					saved = this.default != null ? this.default : (this.keylist ? this.keylist[0] : '');
				var shown = this.formvalue(section_id);
				if (JSON.stringify(L.toArray(saved).map(String)) === JSON.stringify(L.toArray(shown).map(String)))
					return Promise.resolve();
			}
			return parse.apply(this, arguments);
		};
	});
}

// A new entry is enabled, with the values the start script expects. A named one keeps its id when it is saved, so
// the dialog of a group stays on it while its servers are added.
function addWithDefaults(section, values, named) {
	section.handleAdd = function () {
		var section_id = uci.add('smartdns', this.sectiontype,
			named ? 'g' + Math.floor(Math.random() * 0xffffffff).toString(16) : null);
		for (var key in values)
			uci.set('smartdns', section_id, key, values[key]);
		this.map.addedSection = section_id;
		return this.renderMoreOptionsModal(section_id);
	};
}

function gridSection(parent, tab, name, type, title, description) {
	var o = parent.taboption(tab, form.SectionValue, name, form.GridSection, type, title, description);
	var s = o.subsection;
	s.addremove = true;
	s.anonymous = true;
	s.sortable = true;
	return s;
}

// a column of a table that has no option of its own
function addColumn(s, name, title, textvalue) {
	var o = s.option(form.DummyValue, name, title);
	o.modalonly = false;
	o.textvalue = textvalue;
	return o;
}

function addHeading(s, tab, name, title) {
	var o = add(s, tab, form.DummyValue, name);
	o.render = function () {
		return E('h4', {}, title);
	};
}

// The servers of the upstream list, on the General tab and in a resolution group. owner: the group's section.
function addServerOptions(s, owner) {
	var o;

	s.modaltitle = function (section_id) {
		var name = uci.get('smartdns', section_id, 'name');
		return _('Upstream Servers') + (name ? ' » ' + name : '');
	};

	s.tab('general', _('General Settings'));
	s.tab('advanced', _('Advanced Settings'));

	// enable flag;
	o = s.taboption("general", form.Flag, "enabled", _("Enable"));
	o.rmempty = false;
	o.default = o.enabled;
	o.editable = true;

	// name;
	o = s.taboption("general", form.Value, "name", _("Name"));

	// type;
	o = s.taboption("general", form.ListValue, "type", _("Type"));
	o.value("udp", _("UDP"));
	o.value("tcp", _("TCP"));
	o.value("tls", _("DoT"));
	o.value("https", _("DoH"));
	o.value("quic", _("DoQ"));
	o.value("h3", _("DoH3"));
	o.default = "udp";
	o.textvalue = function (section_id) {
		return this.vallist[this.keylist.indexOf(this.cfgvalue(section_id) || this.default)];
	};

	// IP address;
	o = s.taboption("general", form.Value, "ip", _("Address"));
	o.datatype = "or(ipaddr, string)";
	o.rmempty = false;

	// port;
	o = s.taboption("general", form.Value, "port", _("Port"));
	o.placeholder = _("Default");
	o.datatype = "port";
	o.modalonly = true;
	o.depends("type", "udp");
	o.depends("type", "tcp");
	o.depends("type", "tls");
	o.depends("type", "quic");

	// server group, a group's table only holds its own
	if (!owner) {
		o = s.taboption("general", form.Value, "server_group", _("Server Group"))
		o.placeholder = _("Default");
		o.textvalue = function (section_id) {
			var group = this.cfgvalue(section_id);
			if (!group)
				return _("Default");
			if (uci.get('smartdns', section_id, 'exclude_default_group') === '1')
				return group;
			return E('span', {}, [group, ' ', warning(_('also used for other domains'))]);
		};
		o.datatype = "hostname";
		serverGroupNames().forEach(L.bind(o.value, o));
	}

	// certificate and host name options, shown for the types that use them
	o = s.taboption("general", form.DummyValue, "_cert_title");
	o.modalonly = true;
	o.render = function (option_index, section_id) {
		return E("div", { "class": "cbi-value", "id": "cbi-" + this.map.config + "-" + section_id + "-" + this.option,
			"data-name": this.option, "data-field": this.cbid(section_id), "data-depends": this.transformDepList(section_id) },
			E("h4", {}, _("Certificate and Host Name")));
	};
	o.depends("type", "tls");
	o.depends("type", "https");
	o.depends("type", "quic");
	o.depends("type", "h3");
	// certificate verify
	o = s.taboption("general", form.Flag, "no_check_certificate", _("Skip Certificate Check"),
		_("Do not check certificate."))
	o.default = o.disabled
	o.modalonly = true;
	o.depends("type", "tls")
	o.depends("type", "https")
	o.depends("type", "quic")
	o.depends("type", "h3")

	// TLS host verify
	o = s.taboption("general", form.Value, "tls_host_verify", _("TLS Hostname Verify"),
		_("Set TLS hostname to verify."))
	o.default = ""
	o.placeholder = _("Automatic by address")
	o.datatype = "string"
	o.modalonly = true;
	o.depends("type", "tls")
	o.depends("type", "https")
	o.depends("type", "quic")
	o.depends("type", "h3")

	// SNI host name
	o = s.taboption("general", form.Value, "host_name", _("TLS SNI Name"),
		_("Set the server name indication (SNI) for queries, '-' disables it."))
	o.default = ""
	o.placeholder = _("Automatic by address")
	o.modalonly = true;
	o.depends("type", "tls")
	o.depends("type", "https")
	o.depends("type", "quic")
	o.depends("type", "h3")

	// http host
	o = s.taboption("general", form.Value, "http_host", _("HTTP Host"),
		_("Set the HTTP host used for the query. Use this parameter when the host of the URL address is an IP address."))
	o.default = ""
	o.placeholder = _("Automatic by address")
	o.datatype = "hostname"
	o.modalonly = true;
	o.depends("type", "https")
	o.depends("type", "h3")

	// SPKI pin
	o = s.taboption("general", form.Value, "spki_pin", _("TLS SPKI Pinning"),
		_("Used to verify the TLS server. The value is a Base64 encoded SPKI fingerprint, leave it blank to skip this check."))
	o.default = ""
	o.datatype = "string"
	o.modalonly = true;
	o.depends("type", "tls")
	o.depends("type", "https")
	o.depends("type", "quic")
	o.depends("type", "h3")

	// Advanced Options
	o = s.taboption("advanced", form.Flag, "exclude_default_group", _("Exclude Default Group"), _("Exclude the DNS server from the default group."))
	o.default = o.disabled;
	o.editable = true;
	o.modalonly = true;

	// blacklist_ip
	o = s.taboption("advanced", form.Flag, "blacklist_ip", _("IP Blacklist Filtering"),
		_("Filter IP addresses with the blacklist."))
	o.default = o.disabled
	o.modalonly = true;

	// anti answer forgery
	o = s.taboption("advanced", form.Flag, "check_edns", _("Anti Answer Forgery"),
		_("Detect forged answers. Turn this off if DNS does not work properly."))
	o.default = o.disabled
	o.modalonly = true;
	o.depends("type", "udp")

	// mark
	o = s.taboption("advanced", form.Value, "set_mark", _("Marking Packets"),
		_("Set mark on packets."))
	o.datatype = "uinteger"
	o.modalonly = true;

	// use proxy
	o = s.taboption("advanced", form.Flag, "use_proxy", _("Use Proxy"),
		_("Use proxy to connect to upstream DNS server."))
	o.default = o.disabled
	if (owner)
		o.editable = true;
	else
		o.modalonly = true;
	o.validate = function (section_id, value) {
		var flag = this.formvalue(section_id);
		if (flag == "0") {
			return true;
		}

		var proxy_server = uci.sections("smartdns", "smartdns")[0].proxy_server;
		var server_type = this.section.formvalue(section_id, "type") || uci.get("smartdns", section_id, "type");
		if (proxy_server == "" || proxy_server == undefined) {
			return _("Please set proxy server first.");
		}

		if ((server_type == "udp" || server_type == "quic" || server_type == "h3")
			&& !proxy_server.match(/^(socks5):\/\//)) {
			return _("Only socks5 proxy support UDP, QUIC and HTTP3 server.");
		}

		return true;
	}

	// other args
	o = s.taboption("advanced", form.Value, "addition_arg", _("Additional Server Args"),
		_("Additional arguments for upstream DNS servers."))
	o.modalonly = true;
}


// ---- fixed addresses: address.conf as a table ----

var addressLine = /^\s*address\s+\/([^\/\s:#]+)\/([0-9a-fA-F.:,]+)\s*$/;

function isAddressList(value) {
	return value.split(',').every(function (ip) { return /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F]*:[0-9a-fA-F:.]*)$/.test(ip) });
}

// The "address /domain/ip" lines are rows of a table, every other line stays where it is.
var CBIAddressTable = form.TextValue.extend({
	__name__: 'CBI.AddressTable',
	isFile: true,

	load: function () {
		return L.resolveDefault(fs.read('/etc/smartdns/address.conf'), '');
	},

	renderWidget: function (section_id, option_index, content) {
		var box = E('div', { 'id': this.cbid(section_id) });
		var lines, rows, body, textarea, asText = false;

		var row = function (domain, ip, line) {
			var r = { line: line, domain: domain, ip: ip, deleted: false };
			r.domainInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': domain, 'data-name': 'domain' });
			r.ipInput = E('input', { 'type': 'text', 'class': 'cbi-input-text', 'value': ip, 'data-name': 'ip' });
			r.node = E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td', 'data-title': _('Domain') }, r.domainInput),
				E('td', { 'class': 'td', 'data-title': _('IP Addresses') }, r.ipInput),
				E('td', { 'class': 'td' }, E('button', { 'class': 'btn cbi-button cbi-button-remove', 'click': function (ev) {
					ev.preventDefault();
					r.deleted = true;
					r.node.parentNode.removeChild(r.node);
				} }, _('Delete')))
			]);
			rows.push(r);
			body.appendChild(r.node);
		};

		// the table's content as a file: the text it was made of when no row was touched
		var tableText = function () {
			var replaced = {}, added = [], changed = false;
			rows.forEach(function (r) {
				var domain = r.domainInput.value.trim(), ip = r.ipInput.value.trim();
				var text = r.deleted || (!domain && !ip) ? null : 'address /' + domain + '/' + ip;
				var same = !r.deleted && domain === r.domain && ip === r.ip;
				changed = changed || (r.line != null ? !same : text != null);
				if (r.line == null) {
					if (text != null)
						added.push(text);
				} else if (!same) {
					replaced[r.line] = text;
				}
			});
			if (!changed)
				return content;
			var out = [];
			lines.forEach(function (line, i) {
				if (!(i in replaced))
					out.push(line);
				else if (replaced[i] != null)
					out.push(replaced[i]);
			});
			return normalize(out.concat(added).join('\n'));
		};

		var render = function () {
			dom.content(box, []);
			var toggle = E('button', { 'class': 'btn cbi-button', 'click': function (ev) {
				ev.preventDefault();
				content = asText ? textarea.value : tableText();
				asText = !asText;
				render();
			} }, asText ? _('Show as table') : _('Edit as text'));
			if (asText) {
				textarea = E('textarea', { 'rows': 15, 'style': 'width:100%;font-family:monospace' }, [content]);
				box.appendChild(textarea);
			} else {
				rows = [];
				lines = content ? content.replace(/\n$/, '').split('\n') : [];
				body = E('tbody', { 'class': 'tbody' });
				box.appendChild(E('table', { 'class': 'table' }, [
					E('thead', { 'class': 'thead' }, E('tr', { 'class': 'tr table-titles' }, [
						E('th', { 'class': 'th' }, _('Domain')), E('th', { 'class': 'th' }, _('IP Addresses')), E('th', { 'class': 'th' })])),
					body
				]));
				lines.forEach(function (line, i) {
					var found = addressLine.exec(line);
					if (found && isAddressList(found[2]))
						row(found[1], found[2], i);
				});
				box.appendChild(E('button', { 'class': 'btn cbi-button cbi-button-add', 'click': function (ev) {
					ev.preventDefault();
					row('', '', null);
				} }, _('Add')));
				box.appendChild(document.createTextNode(' '));
			}
			box.appendChild(toggle);
		};

		render();
		this.current = function () {
			return asText ? textarea.value : tableText();
		};
		this.invalid = function () {
			return !asText && rows.some(function (r) {
				var domain = r.domainInput.value.trim(), ip = r.ipInput.value.trim();
				return !r.deleted && (domain !== r.domain || ip !== r.ip) && (domain || ip)
					&& !(/^[^\/\s]+$/.test(domain) && isAddressList(ip));
			});
		};
		return box;
	},

	parse: function (section_id) {
		if (!this.isActive(section_id))
			return Promise.resolve();
		if (this.invalid())
			return Promise.reject(new TypeError(_('Fixed addresses: every row needs a domain and an IP address.')));
		var value = this.current();
		return normalize(value) === normalize(this.cfgvalue(section_id)) ? Promise.resolve()
			: fs.write('/etc/smartdns/address.conf', value.replace(/\r\n/g, '\n'));
	}
});

// ---- resolution groups ----

// The DNS forwarding of the earlier layout is one more group while it holds something.
var forwardingOptions = ['server_group', 'speed_check_mode', 'dualstack_ip_selection', 'ipset_name', 'nftset_name',
	'addition_flag', 'forwarding_domain_set_file'];

function isForwarding(section_id) {
	return uci.get('smartdns', section_id, '.type') === 'domain-rule';
}

// The empty entry the start script creates is not a group. Earlier pages wrote their defaults into it.
function isGroup(section) {
	return section.enabled === '1' || section.force_aaaa_soa === '1' || ['name', 'match', 'client_addr', 'client_addr_file',
		'server_group', 'speed_check_mode', 'ipset_name', 'nftset_name', 'conf_files', 'block_domain_set_file']
		.some(function (key) { return section[key] != null });
}

function groupServers(group) {
	return group ? uci.sections('smartdns', 'server').filter(function (server) { return server.server_group === group }) : [];
}

// The servers only a resolution group uses are edited there.
function usedByGroupOnly(section_id) {
	var server = uci.get('smartdns', section_id);
	return server.exclude_default_group === '1' && uci.sections('smartdns').some(function (s) {
		return (s['.type'] === 'client-rule' || s['.type'] === 'domain-rule') && s.server_group === server.server_group;
	});
}

// the servers this page made for a group go with it
function removeOwnServers(section_id) {
	var group = uci.get('smartdns', section_id, 'server_group') || '';
	var shared = uci.sections('smartdns').some(function (s) {
		return s['.name'] !== section_id && (s['.type'] === 'client-rule' || s['.type'] === 'domain-rule') && s.server_group === group;
	});
	if (group.indexOf('luci-') === 0 && !shared)
		groupServers(group).forEach(function (server) {
			uci.remove('smartdns', server['.name']);
		});
}

function matchSummary(section_id, status, forwarding) {
	var get = function (key) { return uci.get('smartdns', section_id, key) };
	var file, count, devices;

	if (isForwarding(section_id)) {
		count = forwarding.split('\n').filter(function (line) { return /^\s*[^#\s]/.test(line) }).length;
		file = get('forwarding_domain_set_file');
		return _('Domains: %s').format([count || (file ? null : 0), file && basename(file)].filter(function (v) { return v != null }).join(', '));
	}

	if (get('match') !== 'domain') {
		devices = L.toArray(get('client_addr'));
		file = get('client_addr_file');
		if (!devices.length && !file)
			return warning(_('No devices, the group has no effect'));
		return _('Devices: %s').format((devices.length === 1 ? devices : [devices.length || null])
			.concat(file ? basename(file) : null).filter(function (v) { return v != null }).join(', '));
	}

	var domains = L.toArray(get('domain'));
	var url = get('domain_url');
	var list = url && status.lists[section_id];
	file = get('domain_file');
	if (!domains.length && !url && !file)
		return warning(_('No domains, the group has no effect'));
	count = domains.length + (list ? list.count : 0);
	var names = [domains.length === 1 && !url ? domains[0] : (count || null), file && basename(file)]
		.filter(function (v) { return v != null }).join(', ');
	return (get('domain_scope') === 'outside' ? _('Domains outside the list: %s') : _('Domains in the list: %s')).format(names || '—');
}

function upstreamSummary(section_id) {
	var servers = groupServers(uci.get('smartdns', section_id, 'server_group')).filter(function (server) {
		return server.enabled !== '0';
	});
	if (!servers.length)
		return _('Default');
	var proxy = servers.some(function (server) { return server.use_proxy === '1' });
	return (proxy ? _('%d servers, via proxy') : _('%d servers')).format(servers.length);
}

function settingSummary(section_id) {
	var get = function (key) { return uci.get('smartdns', section_id, key) };
	var names = [];
	if (get('speed_check_mode') === 'none')
		names.push(_('No speed test'));
	else if (get('speed_check_mode'))
		names.push(_('Speed test %s').format(get('speed_check_mode')));
	if (get('force_aaaa_soa') === '1')
		names.push(_('No IPv6'));
	if (!isForwarding(section_id) && get('block_domain_set_file'))
		names.push(_('Extra blocking'));
	return tags(names.length ? names : [_('Default')]);
}

function addUpstreamTab(s, section_id) {
	var forwarding = isForwarding(section_id);
	var current = function () {
		return uci.get('smartdns', section_id, 'server_group') || 'luci-' + section_id;
	};
	var o;

	o = s.taboption('upstream', form.Value, 'server_group', _('Server Group'),
		_('Servers added here are only used by this group. Without servers the default ones are used.'));
	o.placeholder = _('Default');
	o.datatype = 'hostname';
	o.validate = validateServerGroup;
	serverGroupNames().forEach(L.bind(o.value, o));
	var groupOption = o;

	o = s.taboption('upstream', form.SectionValue, '__group_servers__', form.GridSection, 'server', null,
		_('The proxy server is set in Advanced, Files and Proxy.'));
	var servers = o.subsection;
	servers.addremove = true;
	servers.anonymous = true;
	servers.sortable = true;
	servers.filter = function (server_id) {
		return uci.get('smartdns', server_id, 'server_group') === current();
	};
	addServerOptions(servers, forwarding ? 'forwarding' : section_id);
	// the first server names the group
	servers.handleAdd = function () {
		var element = groupOption.getUIElement(section_id);
		var group = element.getValue() || current();
		element.setValue(group);
		uci.set('smartdns', section_id, 'server_group', group);
		var server = uci.add('smartdns', 'server');
		uci.set('smartdns', server, 'enabled', '1');
		uci.set('smartdns', server, 'type', 'udp');
		uci.set('smartdns', server, 'server_group', group);
		uci.set('smartdns', server, 'exclude_default_group', '1');
		this.map.addedSection = server;
		return this.renderMoreOptionsModal(server);
	};
}

function addOptionsTab(s, section_id) {
	var o;

	addSpeedCheck(s, 'options', _('Follow global'), true);

	if (isForwarding(section_id)) {
		addDualstack(s, 'options');
		addFlag(s, 'options', 'force_aaaa_soa', _('Disable IPv6 Addresses'), null, false);
		addSets(s, 'options', '');
		s.taboption('options', form.Value, 'addition_flag', _('Additional Rule Flags'),
			_('Additional flags for rules, see the help of domain-rule.'));
		return;
	}

	addFlag(s, 'options', 'force_aaaa_soa', _('Disable IPv6 Addresses'), null, false);
	addFlag(s, 'options', 'force_https_soa', _('Disable HTTPS Records'), null, true);
	o = s.taboption('options', form.ListValue, 'dualstack_ip_selection', _('Dual-stack IP Selection'),
		_('Select the faster one of IPv4 and IPv6.'));
	o.value('default', _('Follow global'));
	o.value('1', _('Yes'));
	o.value('0', _('No'));
	// a device group without the option has the selection off
	o.load = function (sid) {
		return uci.get('smartdns', sid, 'dualstack_ip_selection') || (uci.get('smartdns', sid, 'match') === 'domain' ? 'default' : '0');
	};
	addSets(s, 'options', '');
	addIncludeFiles(s, 'options');
	s.taboption('options', form.Value, 'group_flags', _('Additional Rule Flags'),
		_('Additional flags for rules, see the help of domain-rule.'));
}

function addGroupMatchTab(s) {
	var o;

	addFlag(s, 'match', 'enabled', _('Enable'), null, false);
	s.taboption('match', form.Value, 'name', _('Name'));

	o = s.taboption('match', form.ListValue, 'match', _('Match By'));
	o.widget = 'radio';
	o.value('domain', _('Domain'));
	o.value('client', _('Device'));
	o.default = 'client';

	o = s.taboption('match', form.ListValue, 'domain_scope', _('Range'),
		_('Outside the list: the listed domains use the default settings, every other domain uses this group.'));
	o.widget = 'radio';
	o.value('inside', _('Domains in the list'));
	o.value('outside', _('Domains outside the list'));
	o.default = 'inside';
	o.depends('match', 'domain');

	o = s.taboption('match', form.TextValue, 'domain', _('Domains'), _('One domain per line, subdomains are included.'));
	o.rows = 6;
	o.monospace = true;
	o.depends('match', 'domain');
	o.load = function (sid) {
		return L.toArray(uci.get('smartdns', sid, 'domain')).join('\n');
	};
	o.write = function (sid, value) {
		uci.set('smartdns', sid, 'domain', value.split(/\s+/).filter(Boolean));
	};
	o.validate = function (sid, value) {
		return String(value).split(/\s+/).every(function (domain) { return /^[^\/'"#]*$/.test(domain) }) || _('Invalid domain.');
	};

	o = addFileUpload(s, 'match', 'domain_file', _('Domain List File'), null, 'domain-set');
	o.depends('match', 'domain');

	o = s.taboption('match', form.Value, 'domain_url', _('Subscription URL'),
		_('Updated at the update time on the Ad Blocking tab.'));
	o.placeholder = 'https://';
	o.validate = validateUrl;
	o.depends('match', 'domain');

	o = s.taboption('match', form.DynamicList, "client_addr", _("Client Address"),
		_("If a client address is specified, only that client will apply this rule. You can enter an IP address, such as 1.2.3.4, or a MAC address, such as aa:bb:cc:dd:ee:ff."));
	o.depends('match', 'client');
	o.validate = function (section_id, value) {
		return value == ""
			|| /^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(\/([0-9]|[1-2][0-9]|3[0-2]))?$/.test(value)
			|| /^([a-fA-F0-9]*:){1,7}[a-fA-F0-9]*(\/([0-9]|[1-9][0-9]|1[0-1][0-9]|12[0-8]))?$/.test(value)
			|| /^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/.test(value)
			|| _("Client address format error, please input IP address or MAC address.");
	};

	o = addFileUpload(s, 'match', 'client_addr_file', _("Client Address File"),
		_("Upload client address file, same as Client Address function."), 'ip-set');
	o.depends('match', 'client');
}

function addGroups(ms, status, forwarding) {
	var s = gridSection(ms, 'groups', '__groups__', 'client-rule', null,
		_('Give some domains or devices their own upstream servers and settings. Everything else uses the default settings. '
			+ 'When several groups match: a group by device wins over a group by domain; of two groups with the same domain '
			+ 'or device the lower one in the list wins, but a longer domain or a smaller subnet wins over a shorter or larger one. '
			+ 'Block lists and fixed addresses do not apply to the devices of a group by device.'));
	var holds = function (section) {
		return forwardingOptions.some(function (key) { return section[key] })
			|| section.force_aaaa_soa === '1' || (section['.index'] != null && /^\s*[^#\s]/m.test(forwarding));
	};

	s.addbtntitle = _('Add Group');
	s.cfgsections = function () {
		var groups = uci.sections('smartdns', 'client-rule').filter(isGroup);
		// the list file belongs to the first section
		return groups.concat(uci.sections('smartdns', 'domain-rule').filter(holds).slice(0, 1))
			.map(function (section) { return section['.name'] });
	};
	s.modaltitle = function (section_id) {
		if (isForwarding(section_id))
			return _('Resolution Groups') + ' » ' + _('DNS Forwarding');
		var name = uci.get('smartdns', section_id, 'name');
		return _('Resolution Groups') + (name ? ' » ' + name : '');
	};

	var o = s.option(form.Flag, 'enabled', _('Enable'));
	o.editable = true;
	o.modalonly = false;
	o.rmempty = false;
	var render = o.render, parse = o.parse;
	o.render = function (option_index, section_id) {
		if (isForwarding(section_id))
			return E('td', { 'class': 'td cbi-value-field', 'data-title': _('Enable') }, '—');
		return render.apply(this, arguments);
	};
	o.parse = function (section_id) {
		return isForwarding(section_id) ? Promise.resolve() : parse.apply(this, arguments);
	};

	addColumn(s, '_name', _('Name'), function (section_id) {
		return isForwarding(section_id) ? _('DNS Forwarding') : uci.get('smartdns', section_id, 'name') || '—';
	});
	addColumn(s, '_match', _('Match'), function (section_id) { return matchSummary(section_id, status, forwarding) });
	addColumn(s, '_upstream', _('Upstream Servers'), upstreamSummary);
	addColumn(s, '_settings', _('Settings'), settingSummary);

	addWithDefaults(s, { enabled: '1', match: 'domain', dualstack_ip_selection: 'default' }, true);

	s.addModalOptions = function (modal, section_id) {
		var o;

		modal.tab('match', _('Match'));
		modal.tab('upstream', _('Upstream Servers'));
		modal.tab('options', _('Resolution Options'));

		if (isForwarding(section_id)) {
			addTextFile(modal, 'match', 'domain_forwarding_list', '/etc/smartdns/domain-forwarding.list', _('Domain List'),
				_('Configure forwarding domain name list.'));
			addFileUpload(modal, 'match', 'forwarding_domain_set_file', _('Domain List File'),
				_('Upload domain list file, or configure automatic download on the Files and Proxy page.'), 'domain-set');
		} else {
			modal.tab('block', _('Blocking'));
			addGroupMatchTab(modal);
			addFileUpload(modal, 'block', 'block_domain_set_file', _('Extra Block List File'), _('Only for this group.'), 'domain-set');
		}
		addUpstreamTab(modal, section_id);
		addOptionsTab(modal, section_id);
		keepSettings(modal);
	};

	var removeGroup = s.handleRemove;
	s.handleRemove = function (section_id, ev) {
		if (!isForwarding(section_id)) {
			removeOwnServers(section_id);
			return removeGroup.apply(this, arguments);
		}
		// the section also holds the block list, only the forwarding goes
		forwardingOptions.concat('force_aaaa_soa').forEach(function (key) {
			uci.unset('smartdns', section_id, key);
		});
		removeOwnServers(section_id);
		forwarding = '';
		return fs.write('/etc/smartdns/domain-forwarding.list', '').then(L.bind(function () {
			return this.map.save(null, true);
		}, this));
	};

	var cancel = s.handleModalCancel;
	s.handleModalCancel = function (modalMap, ev, isSaving) {
		if (!isSaving && this.map.addedSection)
			removeOwnServers(this.map.addedSection);
		return cancel.apply(this, arguments);
	};
}

// ---- ad blocking ----

function addSubscriptions(ms, status) {
	var s = gridSection(ms, 'block', '__subscriptions__', 'block-subscription', _('Subscriptions'),
		_('Domain lists, hosts files and AdGuard rules are recognised. Only rules for whole domains are used. '
			+ 'Downloaded after saving and applying.'));
	var o;

	o = s.option(form.Flag, 'enabled', _('Enable'));
	o.editable = true;
	o.rmempty = false;
	o.default = o.enabled;

	o = s.option(form.Value, 'name', _('Name'));
	o.textvalue = function (section_id) {
		return E('span', {}, [this.cfgvalue(section_id) || '—', E('br'),
			E('small', { 'style': 'word-break:break-all' }, uci.get('smartdns', section_id, 'url') || '')]);
	};

	o = s.option(form.Value, 'url', _('URL'));
	o.modalonly = true;
	o.rmempty = false;
	o.validate = validateUrl;
	o.write = function (section_id) {
		// the first subscription turns the daily update on, unless it was turned off on this page
		var main = uci.sections('smartdns', 'smartdns')[0];
		if (main && main.enable_auto_update == null && uci.sections('smartdns', 'block-subscription').length === 1)
			uci.set('smartdns', main['.name'], 'enable_auto_update', '1');
		return form.Value.prototype.write.apply(this, arguments);
	};

	addColumn(s, '_count', _('Domain Count'), function (section_id) {
		return E('span', { 'data-list-count': section_id }, listCount(status.lists[section_id]));
	});
	addColumn(s, '_state', _('Last Update'), function (section_id) {
		return E('span', { 'data-list-state': section_id },
			listState(status.lists[section_id], uci.get('smartdns', section_id, 'enabled') !== '0'));
	});

	addWithDefaults(s, { enabled: '1' });

	o = ms.taboption('block', form.Button, '_update_lists', _('Update Lists'));
	o.inputtitle = _('Update now');
	o.inputstyle = 'apply';
	o.onclick = function () {
		return fs.exec(subscriptionScript, ['update'])
			.catch(function (e) { ui.addNotification(null, E('p', e.message), 'error') });
	};
}

function addUpdateTime(s, tab, prefix) {
	var o, auto = prefix + 'enable_auto_update';

	o = add(s, tab, form.Flag, auto, _("Enable Auto Update"), _("Update automatically every day or every week."));
	o.ucioption = 'enable_auto_update';
	o.default = o.disabled;
	o.rmempty = false;

	o = add(s, tab, form.ListValue, prefix + 'auto_update_week_time', _("Update Time (Every Week)"));
	o.ucioption = 'auto_update_week_time';
	o.value('*', _('Every Day'));
	[_('Every Sunday'), _('Every Monday'), _('Every Tuesday'), _('Every Wednesday'), _('Every Thursday'), _('Every Friday'),
		_('Every Saturday')].forEach(function (day, i) {
		o.value(String(i), day);
	});
	o.default = "*";
	o.depends(auto, '1');

	o = add(s, tab, form.ListValue, prefix + 'auto_update_day_time', _("Update Time (Every Day)"),
		_('Used by the downloaded files, the subscriptions and the groups.'));
	o.ucioption = 'auto_update_day_time';
	for (var i = 0; i < 24; i++)
		o.value(String(i), i + ':00');
	o.default = '5';
	o.depends(auto, '1');
}

// ---- rule lists ----

function ruleTags(section_id, names) {
	var get = function (key) { return uci.get('smartdns', section_id, key) };
	if (get('speed_check_mode'))
		names.push(get('speed_check_mode') === 'none' ? _('No speed test') : _('Speed test %s').format(get('speed_check_mode')));
	if (get('server_group'))
		names.push(_('Server Group %s').format(get('server_group')));
	if (get('dualstack_ip_selection') === 'yes' || get('dualstack_ip_selection') === 'no')
		names.push(_('Dual-stack %s').format(get('dualstack_ip_selection') === 'yes' ? _('Yes') : _('No')));
	if (get('ipset_name'))
		names.push('IPset');
	if (get('nftset_name'))
		names.push('NFTset');
	if (get('addition_flag'))
		names.push(get('addition_flag'));
	return names;
}

// "Force AAAA SOA" of earlier pages is the IPv6 part of "Block domain"
function blockType(section_id) {
	var type = uci.get('smartdns', section_id, 'block_domain_type') || 'none';
	if (uci.get('smartdns', section_id, 'force_aaaa_soa') !== '1')
		return type;
	return type === 'ipv4' || type === 'all' ? 'all' : 'ipv6';
}

var blockNames = { all: 'IPv4/IPv6', ipv4: 'IPv4', ipv6: 'IPv6' };

function addDomainRuleList(parent) {
	var s = gridSection(parent, 'rules', '__domain-rule-list__', 'domain-rule-list', null,
		_('Set blocking, speed test and other rules for a list of domains. For own upstream servers use a resolution group.'));
	var o;

	o = s.option(form.Flag, "enabled", _("Enable"));
	o.rmempty = false;
	o.default = o.disabled;
	o.editable = true;

	o = s.option(form.Value, "name", _("Domain Rule Name"));

	o = addFileUpload(s, null, "domain_list_file", _("Domain List File"),
		_("Upload domain list file, or configure automatic download on the Files and Proxy page."), 'domain-set');
	o.editable = false;
	o.textvalue = function (section_id) {
		var file = this.cfgvalue(section_id);
		return file ? basename(file) : warning(_('No file selected, the rule has no effect'));
	};

	addColumn(s, '_rules', _('Rules'), function (section_id) {
		var names = [];
		if (blockType(section_id) !== 'none')
			names.push(_('Block %s').format(blockNames[blockType(section_id)]));
		ruleTags(section_id, names);
		return names.length ? tags(names) : warning(_('No action, the rule has no effect'));
	});

	o = s.option(form.Value, "server_group", _("Server Group"), _("DNS server group to use, such as office, home."))
	o.placeholder = _("Default")
	o.datatype = "hostname"
	o.modalonly = true;
	serverGroupNames().forEach(L.bind(o.value, o));
	o.validate = validateServerGroup;

	o = s.option(form.ListValue, "block_domain_type", _("Block domain"), _("Block domain."));
	o.value("none", _("None"));
	o.value("all", "IPv4/IPv6");
	o.value("ipv4", "IPv4");
	o.value("ipv6", "IPv6");
	o.modalonly = true;
	o.load = blockType;
	o.write = function (section_id, value) {
		uci.set('smartdns', section_id, 'block_domain_type', value);
		uci.unset('smartdns', section_id, 'force_aaaa_soa');
	};

	o = addDualstack(s, null);
	o.modalonly = true;

	o = addSpeedCheck(s, null, _("Default"), true);
	o.modalonly = true;

	o = s.option(form.Value, "ipset_name", _("IPset Name"), _("IPset name."));
	o.validate = validateIpset;
	o.modalonly = true;

	o = s.option(form.Value, "nftset_name", _("NFTset Name"), _("NFTset name, format: [#[4|6]:[family#table#set]]"));
	o.validate = validateNftset;
	o.modalonly = true;

	o = s.option(form.Value, "addition_flag", _("Additional Rule Flags"),
		_("Additional flags for rules, see the help of domain-rule."))
	o.modalonly = true;

	addWithDefaults(s, { enabled: '1' });
}

function addIpRuleList(parent) {
	var s = gridSection(parent, 'ip', '__ip-rule-list__', 'ip-rule-list', _('IP Rule List'),
		_('Set rules for specific IP addresses.'));
	var o;

	o = s.option(form.Flag, "enabled", _("Enable"));
	o.rmempty = false;
	o.default = o.disabled;
	o.editable = true;

	o = s.option(form.Value, "name", _("IP Rule Name"));

	addColumn(s, '_addresses', _('IP Addresses'), function (section_id) {
		var file = uci.get('smartdns', section_id, 'ip_set_file');
		var names = L.toArray(uci.get('smartdns', section_id, 'ip_addr')).concat(file ? basename(file) : []);
		return names.length ? names.join(', ') : warning(_('No addresses, the rule has no effect'));
	});
	addColumn(s, '_rules', _('Rules'), function (section_id) {
		var names = [];
		[['whitelist_ip', _('Whitelist IP')], ['blacklist_ip', _('Blacklist IP')], ['ignore_ip', _('Ignore IP')],
			['bogus_nxdomain', _('Bogus nxdomain')]].forEach(function (flag) {
			if (uci.get('smartdns', section_id, flag[0]) === '1')
				names.push(flag[1]);
		});
		if (uci.get('smartdns', section_id, 'ip_alias'))
			names.push(_('IP alias'));
		ruleTags(section_id, names);
		return names.length ? tags(names) : warning(_('No action, the rule has no effect'));
	});

	o = addFileUpload(s, null, "ip_set_file", _("IP Set File"), _("Upload IP set file."), 'ip-set');
	o.modalonly = true;

	o = s.option(form.DynamicList, "ip_addr", _("IP Addresses"), _("IP addresses, CIDR format."));
	o.datatype = "ipaddr"
	o.modalonly = true;

	[["whitelist_ip", _("Whitelist IP"), _("Whitelist IP Rule, Accept IP addresses within the range.")],
		["blacklist_ip", _("Blacklist IP"), _("Blacklist IP Rule, Decline IP addresses within the range.")],
		["ignore_ip", _("Ignore IP"), _("Do not use these IP addresses.")],
		["bogus_nxdomain", _("Bogus nxdomain"), _("Return SOA when the requested result contains a specified IP address.")]
	].forEach(function (flag) {
		o = s.option(form.Flag, flag[0], flag[1], flag[2]);
		o.modalonly = true;
	});

	o = s.option(form.DynamicList, "ip_alias", _("IP alias"), _("IP Address Mapping, Can be used for CDN acceleration with Anycast IP, such as Cloudflare's CDN."));
	o.datatype = 'ipaddr("nomask")';
	o.modalonly = true;

	o = s.option(form.Value, "addition_flag", _("Additional Rule Flags"),
		_("Additional flags for rules, see the help of ip-rule."))
	o.modalonly = true;

	addWithDefaults(s, { enabled: '1' });
}

return view.extend({
	load: function () {
		return Promise.all([
			uci.load('smartdns'),
			uiPluginInstalled(),
			getStatus(),
			L.resolveDefault(fs.read('/etc/smartdns/domain-forwarding.list'), ''),
		]);
	},
	render: function (stats) {
		var m, s, ms, o;
		var uiInstalled = stats[1];
		var status = stats[2];
		var forwarding = stats[3] || '';

		m = new form.Map('smartdns', _('SmartDNS'));
		m.title = _("SmartDNS Server");
		m.description = _("SmartDNS is a local high-performance DNS server, supports finding fastest IP, "
			+ "supports ad filtering, and supports avoiding DNS poisoning.");

		s = m.section(form.NamedSection, '_status');
		s.anonymous = true;
		s.render = function () {
			var box = E('div', { 'style': 'display:flex;flex-wrap:wrap;align-items:center;gap:1em;padding:.6em 1em;'
				+ 'border:1px solid rgba(128,128,128,.4);border-left:4px solid gray;border-radius:3px;background:rgba(128,128,128,.08)' });
			var uiEnabled = uiInstalled && uci.get_first('smartdns', 'smartdns', 'ui') === '1';
			var uiAddress;
			var update = function () {
				return getStatus().then(function (res) {
					uiAddress = res.ui;
					var st = statusStyles[res.state] || statusStyles.silent;
					box.style.borderLeftColor = st[0];
					dom.content(box.firstChild, E('span', { 'style': 'display:inline-block;width:12px;height:12px;border-radius:50%;background:' + st[0] }));
					dom.content(box.childNodes[1], [E('strong', {}, st[1]), ' ', st[2].format(res.port)]);
					document.querySelectorAll('[data-list-count]').forEach(function (node) {
						dom.content(node, listCount(res.lists[node.getAttribute('data-list-count')]));
					});
					document.querySelectorAll('[data-list-state]').forEach(function (node) {
						var section_id = node.getAttribute('data-list-state');
						dom.content(node, res.updating ? _('Updating ...')
							: listState(res.lists[section_id], uci.get('smartdns', section_id, 'enabled') !== '0'));
					});
				});
			};

			box.appendChild(E('span'));
			box.appendChild(E('span', { 'style': 'flex:1' }, _('Collecting data ...')));
			if (uiEnabled)
				box.appendChild(E('button', {
					'class': 'btn cbi-button cbi-button-action important',
					'click': function () {
						// "https://[::]:6080": the address SmartDNS listens on, opened on the host of this page
						var m = /^(https?):\/\/.*?(:\d+)?\/?$/.exec(uiAddress) ||
							[null, 'http', ':' + (uci.get_first('smartdns', 'smartdns', 'ui_port') || '6080')];
						window.open(m[1] + '://' + window.location.hostname + (m[2] || '') + '/', '_blank', 'noopener');
					}
				}, [_('Open Web UI')]));
			box.appendChild(E('button', {
				'class': 'btn cbi-button',
				'click': ui.createHandlerFn(this, function () {
					return fs.exec('/etc/init.d/smartdns', ['restart']).then(update)
						.catch(function (e) { ui.addNotification(null, E('p', e.message), 'error') });
				})
			}, [_('Restart Service')]));
			poll.add(update, 10);

			return E('div', { 'class': 'cbi-section' }, [box]);
		};

		ms = m.section(form.TypedSection, "smartdns");
		ms.anonymous = true;

		ms.tab("general", _("General Settings"));
		ms.tab("block", _("Ad Blocking"));
		ms.tab("groups", _("Resolution Groups"));
		ms.tab("domain", _("Domain Rules"));
		ms.tab("resolution", _("Resolution and Cache"));
		ms.tab("advanced", _("Advanced Settings"));

		///////////////////////////////////////
		// General
		///////////////////////////////////////
		o = addFlag(ms, "general", "enabled", _("Enable"), _("Enable or disable the SmartDNS server."), false);

		// Port;
		o = ms.taboption("general", form.Value, "port", _("Local Port"),
			_("SmartDNS local server port, SmartDNS will be automatically set as main DNS when the port is 53."));
		o.placeholder = 53;
		o.default = 53;
		o.datatype = "port";

		// auto-conf-dnsmasq;
		addFlag(ms, "general", "auto_set_dnsmasq", _("Automatically Set dnsmasq"),
			_("With port 53 SmartDNS replaces the DNS of dnsmasq, with another port it is the upstream of dnsmasq. "
				+ "When SmartDNS does not answer, dnsmasq is restored automatically."), true);

		if (uiInstalled) {
			o = ms.taboption("general", form.Flag, "ui", _("Enable Web UI"));
			o.default = o.disabled;

			o = ms.taboption("general", form.Value, "ui_port", _("Web UI Port"));
			o.placeholder = 6080;
			o.default = 6080;
			o.datatype = "port";
			o.depends('ui', '1');

			o = ms.taboption("general", form.Value, "ui_log_dir", _("Web UI Log Directory"),
				_("Directory of the query log database, for example on a USB disk. Empty means /var/lib/smartdns, in RAM and lost at a reboot. "
					+ "Changing it starts an empty log in the new place."));
			o.placeholder = "/var/lib/smartdns";
			o.depends('ui', '1');
		}

		s = gridSection(ms, "general", "__servers__", "server", _("Upstream Servers"),
			_("Upstream DNS servers. UDP, TCP, DoT, DoH, DoQ and DoH3 are supported. Please configure several servers."));
		s.filter = function (section_id) {
			return !usedByGroupOnly(section_id);
		};
		addServerOptions(s, null);
		addWithDefaults(s, { enabled: '1', type: 'udp' });

		///////////////////////////////////////
		// Ad blocking
		///////////////////////////////////////
		addSubscriptions(ms, status);
		addUpdateTime(ms, "block", "_block_");

		// the section of the earlier domain rules holds the own block list
		o = ms.taboption("block", form.SectionValue, "__block__", form.TypedSection, "domain-rule", _("Own Lists"));
		s = o.subsection;
		s.anonymous = true;
		addTextFile(s, null, "domain_block_list", '/etc/smartdns/domain-block.list', _("Blocked Domains"),
			_('One domain per line, subdomains are included.'));
		addFileUpload(s, null, "block_domain_set_file", _("Blocked Domains File"), _("Upload domain list file."), 'domain-set');
		addTextFile(s, null, "_domain_allow_list", '/etc/smartdns/domain-allow.list', _("Allowed Domains"),
			_('Never blocked by the subscriptions and lists above, with their subdomains.'));

		///////////////////////////////////////
		// Resolution groups
		///////////////////////////////////////
		addGroups(ms, status, forwarding);

		///////////////////////////////////////
		// Domain rules
		///////////////////////////////////////
		o = ms.taboption("domain", form.SectionValue, "__domain__", form.TypedSection, "smartdns");
		s = o.subsection;
		s.anonymous = true;
		s.tab('address', _('Fixed Addresses'), _('Domains that always resolve to the given addresses, such as a NAS at home. Subdomains are included.'));
		s.tab('rules', _('Rule List'));
		s.taboption('address', CBIAddressTable, '_address_conf');
		addDomainRuleList(s);

		///////////////////////////////////////
		// Resolution and cache
		///////////////////////////////////////
		addHeading(ms, "resolution", "_speed_title", _("Speed Test"));

		o = ms.taboption("resolution", form.Flag, "_speed_check", _("Test speed and choose the fastest IP"),
			_("Off: the result of the upstream server is returned as it is."));
		o.rmempty = false;
		o.default = o.enabled;
		o.load = function (section_id) {
			return uci.get('smartdns', section_id, 'speed_check_mode') === 'none' ? '0' : '1';
		};
		o.write = function (section_id, value) {
			if (value === '0')
				uci.set('smartdns', section_id, 'speed_check_mode', 'none');
			else
				uci.unset('smartdns', section_id, 'speed_check_mode');
		};
		o.remove = function () {};

		o = addSpeedCheck(ms, "resolution", _("Default"), false);
		o.load = function (section_id) {
			var mode = uci.get('smartdns', section_id, 'speed_check_mode');
			return mode === 'none' ? '' : mode;
		};
		o.depends('_speed_check', '1');

		// response mode;
		o = ms.taboption("resolution", form.ListValue, "response_mode", _("Response Mode"),
			_("SmartDNS response mode, First Ping: return the first ping IP, Fastest IP: return the fastest IP, Fastest Response: return the fastest DNS response."));
		o.value("", _("Default"));
		o.value("first-ping", _("First Ping"));
		o.value("fastest-ip", _("Fastest IP"));
		o.value("fastest-response", _("Fastest Response"));
		o.depends('_speed_check', '1');

		// Support DualStack ip selection;
		o = addFlag(ms, "resolution", "dualstack_ip_selection", _("Dual-stack IP Selection"),
			_("Select the faster one of IPv4 and IPv6."), false);
		o.depends('_speed_check', '1');

		addHeading(ms, "resolution", "_cache_title", _("Cache"));

		// cache-size;
		ms.taboption("resolution", form.Value, "cache_size", _("Cache Size"), _("DNS cache size, 0 disables the cache."));
		addFlag(ms, "resolution", "cache_persist", _("Cache Persist"), _("Write cache to disk on exit and load on startup."), false);
		addFlag(ms, "resolution", "serve_expired", _("Serve Expired"),
			_("Attempts to serve old responses from cache with a TTL of 0 in the response without waiting for the actual resolution to finish."), true);
		addFlag(ms, "resolution", "prefetch_domain", _("Domain Prefetch"),
			_("Enable domain prefetch, accelerate domain response speed."), false);

		addHeading(ms, "resolution", "_record_title", _("Record Types"));
		addFlag(ms, "resolution", "force_aaaa_soa", _("Disable IPv6 Addresses"), null, false);
		addFlag(ms, "resolution", "force_https_soa", _("Disable HTTPS Records"), null, true);

		addHeading(ms, "resolution", "_ttl_title", "TTL");
		ms.taboption("resolution", form.Value, "rr_ttl", _("Domain TTL"), _("TTL for all domain results."));
		o = ms.taboption("resolution", form.Value, "rr_ttl_min", _("Domain TTL Min"), _("Minimum TTL for all domain results."));
		o.placeholder = "600";
		ms.taboption("resolution", form.Value, "rr_ttl_max", _("Domain TTL Max"), _("Maximum TTL for all domain results."));
		ms.taboption("resolution", form.Value, "rr_ttl_reply_max", _("Reply Domain TTL Max"), _("Maximum TTL in replies to clients."));

		///////////////////////////////////////
		// Advanced
		///////////////////////////////////////
		o = ms.taboption("advanced", form.SectionValue, "__advanced__", form.TypedSection, "smartdns");
		s = o.subsection;
		s.anonymous = true;

		s.tab("listen", _("Listening Services"));
		s.tab("seconddns", _("Second Server Settings"));
		s.tab("localnames", _("Local Names"));
		s.tab("ip", _("IP Rules"));
		s.tab("sets", _("IPset / NFTset"));
		s.tab("files", _("Files and Proxy"), _("Download domain list files for domain-rule and include config files, please refresh the page after download to take effect."));
		s.tab("logs", _("Logs"));
		s.tab("custom", _("Custom Settings"), _("SmartDNS custom settings, see the configuration guide for the options."));

		// Listening services
		// server name;
		o = s.taboption("listen", form.Value, "server_name", _("Server Name"), _("SmartDNS server name."));
		o.placeholder = "server name";
		o.datatype = "hostname";
		o.rempty = true;

		// Enable TCP server;
		o = s.taboption("listen", form.Flag, "tcp_server", _("TCP Server"), _("Enable the TCP DNS server."));
		o.rmempty = false;
		o.default = o.enabled;

		// Support IPV6;
		o = s.taboption("listen", form.Flag, "ipv6_server", _("IPv6 Server"), _("Enable the IPv6 DNS server."));
		o.rmempty = false;
		o.default = o.enabled;

		// Enable DOT server;
		o = s.taboption("listen", form.Flag, "tls_server", _("DoT Server"), _("Enable the DoT DNS server."));
		o.rmempty = false;
		o.default = o.disabled;

		o = s.taboption("listen", form.Value, "tls_server_port", _("DoT Server Port"), _("SmartDNS DoT server port."));
		o.placeholder = 853;
		o.default = 853;
		o.datatype = "port";
		o.rempty = false;
		o.depends('tls_server', '1');

		// Enable DOH server;
		o = s.taboption("listen", form.Flag, "doh_server", _("DoH Server"), _("Enable the DoH DNS server."));
		o.rmempty = false;
		o.default = o.disabled;

		o = s.taboption("listen", form.Value, "doh_server_port", _("DoH Server Port"), _("SmartDNS DoH server port."));
		o.placeholder = 843;
		o.default = 843;
		o.datatype = "port";
		o.rempty = false;
		o.depends('doh_server', '1');

		o = s.taboption("listen", form.Flag, "ddr", _("DDR"), _("Enable Discovery of Designated Resolvers for enabled local DNS services."));
		o.rmempty = true;
		o.default = o.disabled;

		o = s.taboption("listen", form.Value, "bind_cert", _("Server Cert"), _("Server certificate file path."));
		o.datatype = "string";
		o.placeholder = "/var/etc/smartdns/smartdns/smartdns-cert.pem"
		o.rempty = true;
		o.depends('tls_server', '1');
		o.depends('doh_server', '1');
	
		o = s.taboption("listen", form.Value, "bind_cert_key", _("Server Cert Key"), _("Server certificate key file path."));
		o.datatype = "string";
		o.placeholder = "/var/etc/smartdns/smartdns/smartdns-key.pem"
		o.rempty = false;
		o.depends('tls_server', '1');
		o.depends('doh_server', '1');

		o = s.taboption("listen", form.Value, "bind_cert_key_pass", _("Server Cert Key Pass"), _("Server certificate key file password."));
		o.datatype = "string";
		o.rempty = false;
		o.depends('tls_server', '1');
		o.depends('doh_server', '1');

		// bind to device;
		o = s.taboption("listen", form.Flag, "bind_device", _("Bind Device"), _("Listen only on the specified interfaces."));
		o.rmempty = false;
		o.default = o.disabled;

		// bind device name;
		o = s.taboption("listen", form.Value, "bind_device_name", _("Bind Device Name"), _("Name of the device to listen on."));
		o.placeholder = _("Default");
		o.rempty = true;
		o.datatype = "string";

		// other args
		o = s.taboption("listen", form.Value, "server_flags", _("Additional Server Args"),
			_("Additional server args, refer to the help description of the bind option."))
		o.default = ""
		o.rempty = true

		// Second server
		///////////////////////////////////////
		// second dns server;
		///////////////////////////////////////
		// Enable;
		o = s.taboption("seconddns", form.Flag, "seconddns_enabled", _("Enable"),
			_("Enable or disable second DNS server."));
		o.default = o.disabled;
		o.rempty = true;

		// Port;
		o = s.taboption("seconddns", form.Value, "seconddns_port", _("Local Port"), _("SmartDNS local server port."));
		o.placeholder = 6553;
		o.default = 6553;
		o.datatype = "port";
		o.rempty = false;

		// Enable TCP server;
		o = s.taboption("seconddns", form.Flag, "seconddns_tcp_server", _("TCP Server"), _("Enable the TCP DNS server."));
		o.rmempty = false;
		o.default = o.enabled;

		// dns server group;
		o = s.taboption("seconddns", form.Value, "seconddns_server_group", _("Server Group"),
			_("Query through a specific DNS server group, such as office, home."));
		o.rmempty = true;
		o.placeholder = _("Default");
		o.datatype = "hostname";
		o.rempty = true;

		o = s.taboption("seconddns", form.Flag, "seconddns_no_speed_check", _("Skip Speed Check"),
			_("Do not check speed."));
		o.rmempty = true;
		o.default = o.disabled;

		// skip address rules;
		o = s.taboption("seconddns", form.Flag, "seconddns_no_rule_addr", _("Skip Address Rules"),
			_("Skip address rules."));
		o.rmempty = true;
		o.default = o.disabled;

		// skip name server rules;
		o = s.taboption("seconddns", form.Flag, "seconddns_no_rule_nameserver", _("Skip Nameserver Rules"),
			_("Skip nameserver rules."));
		o.rmempty = true;
		o.default = o.disabled;

		// skip ipset rules;
		o = s.taboption("seconddns", form.Flag, "seconddns_no_rule_ipset", _("Skip IPset Rules"),
			_("Skip IPset rules."));
		o.rmempty = true;
		o.default = o.disabled;

		// skip soa address rule;
		o = s.taboption("seconddns", form.Flag, "seconddns_no_rule_soa", _("Skip Address SOA Rules"),
			_("Skip address SOA rules."));
		o.rmempty = true;
		o.default = o.disabled;

		o = s.taboption("seconddns", form.Flag, "seconddns_no_dualstack_selection", _("Skip Dual-stack Selection"),
			_("Skip dual-stack selection."));
		o.rmempty = true;
		o.default = o.disabled;

		// skip cache;
		o = s.taboption("seconddns", form.Flag, "seconddns_no_cache", _("Skip Cache"), _("Skip cache."));
		o.rmempty = true;
		o.default = o.disabled;

		// Force AAAA SOA
		o = s.taboption("seconddns", form.Flag, "seconddns_force_aaaa_soa", _("Force AAAA SOA"), _("Force AAAA SOA."));
		o.rmempty = true;
		o.default = o.disabled;
		
		// Force HTTPS SOA
		o = s.taboption("seconddns", form.Flag, "seconddns_force_https_soa", _("Force HTTPS SOA"), _("Force HTTPS SOA."));
		o.rmempty = true;
		o.default = o.disabled;

		o = s.taboption("seconddns", form.Flag, "seconddns_no_ip_alias", _("Skip IP Alias"));
		o.rmempty = true;
		o.default = o.disabled;

		addSets(s, "seconddns", "seconddns_");

		// other args
		o = s.taboption("seconddns", form.Value, "seconddns_server_flags", _("Additional Server Args"),
			_("Additional server args, refer to the help description of the bind option."))
		o.default = ""
		o.rempty = true

		for (var i = 0; i < s.children.length; i++) {
			if (s.children[i].tab == 'seconddns' && s.children[i].option != 'seconddns_enabled') {
				s.children[i].depends('seconddns_enabled', '1');
			}
		}

		// Local names
		// resolve local hostname;
		o = s.taboption("localnames", form.Flag, "resolve_local_hostnames", _("Resolve Local Hostnames"), _("Resolve local hostnames by reading dnsmasq or odhcpd lease files."));
		o.rmempty = false;
		o.default = o.enabled;

		// resolve local network hostname via mDNS;
		o = s.taboption("localnames", form.Flag, "mdns_lookup", _("mDNS Lookup"), _("Resolve local network hostnames via mDNS."));
		o.rmempty = true;
		o.default = o.disabled;

		var download_files = uci.sections('smartdns', 'download-file');
		o = s.taboption("localnames", form.DynamicList, "hosts_files", _("Hosts File"), _("Include hosts file."));
		o.rmempty = true;
		for (var i = 0; i < download_files.length; i++) {
			if (download_files[i].type == undefined) {
				continue;
			}

			if (download_files[i].type != 'other') {
				continue
			}

			o.value(download_files[i].name);
		}

		///////////////////////////////////////
		// DNS64 Settings
		///////////////////////////////////////
		o = s.taboption("localnames", form.Value, "dns64", _("DNS64"));
		o.placeholder = "64:ff9b::/96";
		o.datatype = "ip6addr";
		o.rempty = true;

		// IP rules
		addIpRuleList(s);
		addTextFile(s, "ip", "blackip_ip_conf", '/etc/smartdns/blacklist-ip.conf', _("IP Blacklist"),
			_("Configure IP blacklists that will be filtered from the results of specific DNS server."));

		// IPset / NFTset
		addSets(s, "sets", "");

		// Ipset no speed.
		o = s.taboption("sets", form.Value, "ipset_no_speed", _("No Speed IPset Name"),
			_("IPset name, the domain result is added to this IPset when the speed check fails."));
		o.validate = validateIpset;

		// NFTset no speed.
		o = s.taboption("sets", form.Value, "nftset_no_speed", _("No Speed NFTset Name"),
			_("NFTset name, the domain result is added to this NFTset when the speed check fails, format: [#[4|6]:[family#table#set]]"));
		o.validate = validateNftset;

		// Files and proxy
		addIncludeFiles(s, "files");

		o = s.taboption("files", form.FileUpload, "upload_conf_file", _("Upload Config File"),
			_("Upload SmartDNS config file to /etc/smartdns/conf.d"));
		o.rmempty = true
		o.datatype = "file"
		o.rempty = true
		o.root_directory = "/etc/smartdns/conf.d"

		o = s.taboption("files", form.FileUpload, "upload_list_file", _("Upload Domain List File"),
			_("Upload domain list file to /etc/smartdns/domain-set"));
		o.rmempty = true
		o.datatype = "file"
		o.rempty = true
		o.root_directory = "/etc/smartdns/domain-set"

		o = s.taboption("files", form.FileUpload, "upload_other_file", _("Upload Other File"));
		o.rmempty = true
		o.datatype = "file"
		o.rempty = true
		o.root_directory = "/etc/smartdns/download"

		o = s.taboption('files', form.DummyValue, "_update", _("Update Files"));
		o.renderWidget = function () {
			return E('button', {
				'class': 'btn cbi-button cbi-button-apply',
				'id': 'btn_update',
				'click': ui.createHandlerFn(this, function () {
					return fs.exec('/etc/init.d/smartdns', ['updatefiles'])
						.catch(function (e) { ui.addNotification(null, E('p', e.message), 'error') });
				})
			}, [_("Update")]);
		}

		addUpdateTime(s, "files", "");

		o = s.taboption('files', form.SectionValue, '__files__', form.GridSection, 'download-file', _('Download Files'),
			_('List of files to download.'));

		var ss = o.subsection, so;

		ss.addremove = true;
		ss.anonymous = true;
		ss.sortable = true;

		so = ss.option(form.Value, 'name', _('File Name'));
		so.rmempty = true;
		so.datatype = 'file';

		so = ss.option(form.Value, 'url', _('URL'));
		so.rmempty = true;
		so.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			if (!value.match(/^(http|https|ftp|sftp):\/\//)) {
				return _("URL format error, format: http:// or https://");
			}

			return true;
		}

		so = ss.option(form.ListValue, "type", _("File Type"));
		so.value("list", _("Domain list (/etc/smartdns/domain-set)"));
		so.value("config", _("SmartDNS config (/etc/smartdns/conf.d)"));
		so.value("ip-set", _("IP set file (/etc/smartdns/ip-set)"));
		so.value("other", _("Other file (/etc/smartdns/download)"));
		so.default = "list";
		so.rempty = false;

		so = ss.option(form.Value, 'desc', _('Description'));
		so.rmempty = true;
		so.datatype = 'string';
		addWithDefaults(ss, { type: 'list' });

		o = s.taboption("files", form.Value, "proxy_server", _("Proxy Server"), _("Proxy Server URL, format: [socks5|http]://user:pass@ip:port."));
		o.datatype = 'string';
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			if (!value.match(/^(socks5|http):\/\//)) {
				return _("Proxy server URL format error, format: [socks5|http]://user:pass@ip:port.");
			}

			return true;
		}

		// Logs
		o = s.taboption("logs", form.ListValue, "log_level", _("Log Level"));
		o.rmempty = true;
		o.placeholder = _("Default");
		o.value("", _("Default"));
		o.value("debug");
		o.value("info");
		o.value("notice");
		o.value("warn");
		o.value("error");
		o.value("fatal");
		o.value("off");

		o = s.taboption("logs", form.ListValue, "log_output_mode", _("Log Output Mode"));
		o.rmempty = true;
		o.default = "file";
		o.value("file", _("file"));
		o.value("syslog", _("syslog"));
	
		o = s.taboption("logs", form.Value, "log_size", _("Log Size"));
		o.rmempty = true;
		o.placeholder = _("Default");
		o.depends("log_output_mode", "file");

		o = s.taboption("logs", form.Value, "log_num", _("Log Number"));
		o.rmempty = true;
		o.placeholder = _("Default");
		o.depends("log_output_mode", "file");

		o = s.taboption("logs", form.Value, "log_file", _("Log File"))
		o.rmempty = true
		o.placeholder = "/var/log/smartdns/smartdns.log"
		o.depends("log_output_mode", "file");

		o = s.taboption("logs", form.Flag, "enable_audit_log", _("Enable Audit Log"));
		o.rmempty = true;
		o.default = o.disabled;
		o.rempty = true;

		o = s.taboption("logs", form.ListValue, "audit_log_output_mode", _("Audit Log Output Mode"));
		o.rmempty = true;
		o.default = "file";
		o.value("file", _("file"));
		o.value("syslog", _("syslog"));
		o.depends("enable_audit_log", "1");

		o = s.taboption("logs", form.Value, "audit_log_size", _("Audit Log Size"));
		o.rmempty = true;
		o.placeholder = _("Default");
		o.depends({"enable_audit_log":"1", "audit_log_output_mode":"file"});

		o = s.taboption("logs", form.Value, "audit_log_num", _("Audit Log Number"));
		o.rmempty = true;
		o.placeholder = _("Default");
		o.depends({"enable_audit_log":"1", "audit_log_output_mode":"file"});

		o = s.taboption("logs", form.Value, "audit_log_file", _("Audit Log File"))
		o.rmempty = true
		o.placeholder = "/var/log/smartdns/smartdns-audit.log"
		o.depends({"enable_audit_log":"1", "audit_log_output_mode":"file"});

		o = s.taboption("logs", form.Flag, "coredump", _("Generate Coredump"),
			_("Generate a coredump file when SmartDNS crashes, located at /tmp/smartdns.xxx.core."));
		o.rmempty = true;
		o.default = o.disabled;

		// Custom settings and support
		addTextFile(s, "custom", "custom_conf", '/etc/smartdns/custom.conf', "").rows = 20;

		o = s.taboption("custom", form.DummyValue, "_support_title");
		o.render = function () {
			return E('div', {}, [E('h4', {}, _("Technical Support")), E('div', { 'class': 'cbi-section-descr' },
				_("If you like this software, please buy me a cup of coffee."))]);
		};

		o = s.taboption("custom", form.Button, "web");
		o.title = _("SmartDNS Official Website");
		o.inputtitle = _("Open Website");
		o.inputstyle = "apply";
		o.onclick = function () {
			window.open("https://smartdns.github.io/smartdns", '_blank');
		};

		o = s.taboption("custom", form.Button, "report");
		o.title = _("Report bugs");
		o.inputtitle = _("Report bugs");
		o.inputstyle = "apply";
		o.onclick = function () {
			window.open("https://github.com/smartdns/smartdns/issues", '_blank');
		};

		o = s.taboption("custom", form.Button, "Donate");
		o.title = _("Donate to SmartDNS");
		o.inputtitle = _("Donate");
		o.inputstyle = "apply";
		o.onclick = function () {
			window.open("https://smartdns.github.io/smartdns/#donate", '_blank');
		};

		keepSettings(ms);

		return m.render();
	}
});
