/*************************************************************************
 *
 * Copyright (C) 2018-2025 Ruilin Peng (Nick) <pymumu@gmail.com>.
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

// The helper prints "<state> <port> <Web UI address>", see package/luci/files/root/usr/libexec/smartdns-status.
function getStatus() {
	return L.resolveDefault(fs.exec_direct(statusHelper), '').then(function (res) {
		var f = String(res).trim().split(' ');
		return { state: f[0], port: f[1], ui: f[2] };
	});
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

return view.extend({
	load: function () {
		return Promise.all([
			uci.load('smartdns'),
			// the OpenWrt feed package, then the packages of this project
			fs.stat('/usr/lib/smartdns_ui.so').catch(function () {
				return fs.stat('/usr/lib64/smartdns/smartdns_ui.so');
			}).then(function () { return true; }).catch(function () { return false; }),
		]);
	},
	render: function (stats) {
		var m, s, ms, o;
		var ss, so;
		var servers, download_files;
		var uiInstalled = stats[1];

		m = new form.Map('smartdns', _('SmartDNS'));
		m.title = _("SmartDNS Server");
		m.description = _("SmartDNS is a local high-performance DNS server, supports finding fastest IP, "
			+ "supports ad filtering, and supports avoiding DNS poisoning.");

		s = m.section(form.NamedSection, '_status');
		s.anonymous = true;
		s.render = function () {
			var box = E('div', { 'style': 'display:flex;align-items:center;gap:1em;padding:.6em 1em;border:1px solid rgba(128,128,128,.4);'
				+ 'border-left:4px solid gray;border-radius:3px;background:rgba(128,128,128,.08)' });
			var uiEnabled = uci.get_first('smartdns', 'smartdns', 'ui') === '1';
			var hint = !uiEnabled ? _('Enable the Web UI in SmartDNS settings.') :
				(!uiInstalled ? _('Install the smartdns-ui package to use the Web UI.') : null);
			var uiAddress;
			var update = function () {
				return getStatus().then(function (res) {
					uiAddress = res.ui;
					var st = statusStyles[res.state] || statusStyles.silent;
					box.style.borderLeftColor = st[0];
					dom.content(box.firstChild, E('span', { 'style': 'display:inline-block;width:12px;height:12px;border-radius:50%;background:' + st[0] }));
					dom.content(box.childNodes[1], [E('strong', {}, st[1]), ' ', st[2].format(res.port)]);
				});
			};

			box.appendChild(E('span'));
			box.appendChild(E('span', { 'style': 'flex:1' }, _('Collecting data ...')));
			box.appendChild(E('button', {
				'class': 'btn cbi-button cbi-button-action important',
				'disabled': (!uiEnabled || !uiInstalled) ? '' : null,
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

			return E('div', { 'class': 'cbi-section' }, [box, hint ? E('div', { 'class': 'cbi-value-description' }, [hint]) : '']);
		};

		ms = m.section(form.TypedSection, "smartdns");
		ms.anonymous = true;

		ms.tab("general", _("General Settings"));
		ms.tab("domain", _("Domain Rules"));
		ms.tab("ip", _("IP Rules"));
		ms.tab("client", _("Client Rules"));
		ms.tab("advanced", _("Advanced Settings"));
		ms.tab("custom", _("Custom Settings"));

		///////////////////////////////////////
		// General
		///////////////////////////////////////
		s = ms;
		o = s.taboption("general", form.Flag, "enabled", _("Enable"), _("Enable or disable the SmartDNS server."));
		o.rmempty = false;
		o.default = o.disabled;

		// Port;
		o = s.taboption("general", form.Value, "port", _("Local Port"),
			_("SmartDNS local server port, SmartDNS will be automatically set as main DNS when the port is 53."));
		o.placeholder = 53;
		o.default = 53;
		o.datatype = "port";
		o.rempty = false;

		// auto-conf-dnsmasq;
		o = s.taboption("general", form.Flag, "auto_set_dnsmasq", _("Automatically Set dnsmasq"),
			_("With port 53 SmartDNS replaces the DNS of dnsmasq, with another port it is the upstream of dnsmasq. "
				+ "When SmartDNS does not answer, dnsmasq is restored automatically."));
		o.rmempty = false;
		o.default = o.enabled;

		o = s.taboption("general", form.Flag, "ui", _("Enable Web UI"));
		o.rmempty = true;
		o.default = o.disabled;

		o = s.taboption("general", form.Value, "ui_port", _("Web UI Port"));
		o.placeholder = 6080;
		o.default = 6080;
		o.datatype = "port";
		o.rempty = true;
		o.depends('ui', '1');
		o.retain = true;

		o = s.taboption("general", form.Value, "ui_log_dir", _("Web UI Log Directory"),
			_("Directory of the query log database, for example on a USB disk. Empty means /var/lib/smartdns, in RAM and lost at a reboot. "
				+ "Changing it starts an empty log in the new place."));
		o.placeholder = "/var/lib/smartdns";
		o.depends('ui', '1');
		o.retain = true;

		o = ms.taboption("general", form.SectionValue, "__servers__", form.GridSection, "server", _("Upstream Servers"),
			_("Upstream DNS servers. UDP, TCP, DoT, DoH, DoQ and DoH3 are supported. Please configure several servers, including foreign ones."));
		s = o.subsection;
		s.anonymous = true;
		s.addremove = true;
		s.sortable = true;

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
		o.placeholder = "udp";
		o.value("udp", _("UDP"));
		o.value("tcp", _("TCP"));
		o.value("tls", _("DoT"));
		o.value("https", _("DoH"));
		o.value("quic", _("DoQ"));
		o.value("h3", _("DoH3"));
		o.default = "udp";
		o.rempty = false;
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
		o.rempty = true;
		o.modalonly = true;
		o.depends("type", "udp");
		o.depends("type", "tcp");
		o.depends("type", "tls");
		o.depends("type", "quic");

		// server group
		o = s.taboption("general", form.Value, "server_group", _("Server Group"))
		o.rmempty = true;
		o.placeholder = _("Default");
		o.textvalue = function (section_id) {
			return this.cfgvalue(section_id) || _("Default");
		};
		o.datatype = "hostname";
		o.rempty = true;
		servers = uci.sections('smartdns', 'server');
		var groupnames = new Set();
		for (var i = 0; i < servers.length; i++) {
			if (servers[i].server_group == undefined) {
				continue;
			}
			groupnames.add(servers[i].server_group);
		}

		for (const groupname of groupnames) {
			o.value(groupname);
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
		o.rmempty = true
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
		o.rempty = true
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
		o.rempty = true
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
		o.rempty = true
		o.modalonly = true;
		o.depends("type", "https")
		o.depends("type", "h3")

		// SPKI pin
		o = s.taboption("general", form.Value, "spki_pin", _("TLS SPKI Pinning"),
			_("Used to verify the TLS server. The value is a Base64 encoded SPKI fingerprint, leave it blank to skip this check."))
		o.default = ""
		o.datatype = "string"
		o.rempty = true
		o.modalonly = true;
		o.depends("type", "tls")
		o.depends("type", "https")
		o.depends("type", "quic")
		o.depends("type", "h3")

		// Advanced Options
		o = s.taboption("advanced", form.Flag, "exclude_default_group", _("Exclude Default Group"), _("Exclude the DNS server from the default group."))
		o.rmempty = true;
		o.default = o.disabled;
		o.editable = true;
		o.modalonly = true;

		// blacklist_ip
		o = s.taboption("advanced", form.Flag, "blacklist_ip", _("IP Blacklist Filtering"),
			_("Filter IP addresses with the blacklist."))
		o.rmempty = true
		o.default = o.disabled
		o.modalonly = true;

		// anti answer forgery
		o = s.taboption("advanced", form.Flag, "check_edns", _("Anti Answer Forgery"),
			_("Detect forged answers. Turn this off if DNS does not work properly."))
		o.rmempty = true
		o.default = o.disabled
		o.modalonly = true;
		o.depends("type", "udp")

		// mark
		o = s.taboption("advanced", form.Value, "set_mark", _("Marking Packets"),
			_("Set mark on packets."))
		o.default = ""
		o.rempty = true
		o.datatype = "uinteger"
		o.modalonly = true;

		// use proxy
		o = s.taboption("advanced", form.Flag, "use_proxy", _("Use Proxy"),
			_("Use proxy to connect to upstream DNS server."))
		o.default = o.disabled
		o.modalonly = true;
		o.optional = true;
		o.rempty = true;
		o.validate = function (section_id, value) {
			var flag = this.formvalue(section_id);
			if (flag == "0") {
				return true;
			}

			var proxy_server = uci.sections("smartdns", "smartdns")[0].proxy_server;
			var server_type = this.section.formvalue(section_id, "type");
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
		o.default = ""
		o.rempty = true
		o.modalonly = true;

		////////////////
		// domain rules;
		////////////////
		o = ms.taboption("domain", form.SectionValue, "__domain-rule__", form.TypedSection, "domain-rule", _("Domain Rules"), _("Domain Rules Settings"));
		s = o.subsection;
		s.anonymous = true;
		s.nodescriptions = true;

		s.tab("forwarding", _("DNS Forwarding Settings"));
		s.tab("block", _("DNS Block Settings"));
		s.tab("domain-rule-list", _("Domain Rule List"), _("Set rules for specific domains."));
		s.tab("domain-address", _("Domain Address"), _("Set the IP address of specific domains."));

		///////////////////////////////////////
		// domain forwarding;
		///////////////////////////////////////
		o = s.taboption("forwarding", form.Value, "server_group", _("Server Group"), _("DNS server group to use, such as office, home."))
		o.rmempty = true
		o.placeholder = _("Default")
		o.datatype = "hostname"
		o.rempty = true
		for (const groupname of groupnames) {
			o.value(groupname);
		}
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var val = uci.sections('smartdns', 'server');
			for (var i = 0; i < val.length; i++) {
				if (value == val[i].server_group) {
					return true;
				}
			}

			return _('Server Group %s does not exist').format(value);

		}

		// Speed check mode;
		o = s.taboption("forwarding", form.Value, "speed_check_mode", _("Speed Check Mode"), _("SmartDNS speed check mode."));
		o.rmempty = true;
		o.placeholder = _("Default");
		o.value("", _("Default"));
		o.value("ping,tcp:80,tcp:443");
		o.value("ping,tcp:443,tcp:80");
		o.value("tcp:80,tcp:443,ping");
		o.value("tcp:443,tcp:80,ping");
		o.value("none", _("None"));
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			if (value == "none") {
				return true;
			}

			var check_mode = value.split(",")
			for (var i = 0; i < check_mode.length; i++) {
				if (check_mode[i] == "ping") {
					continue;
				}

				if (check_mode[i].indexOf("tcp:") == 0) {
					var port = check_mode[i].split(":")[1];
					if (port == "") {
						return _("TCP port is empty");
					}

					continue;
				}

				return _("Speed check mode is invalid.");
			}

			return true;
		}

		// Support DualStack ip selection;
		o = s.taboption("forwarding", form.ListValue, "dualstack_ip_selection", _("Dual-stack IP Selection"),
			_("Select the faster one of IPv4 and IPv6."));
		o.rmempty = true;
		o.default = "default";
		o.modalonly = true;
		o.value("", _("Default"));
		o.value("yes", _("Yes"));
		o.value("no", _("No"));

		o = s.taboption("forwarding", form.Flag, "force_aaaa_soa", _("Force AAAA SOA"), _("Force AAAA SOA."));
		o.rmempty = true;
		o.default = o.disabled;

		o = s.taboption("forwarding", form.Value, "ipset_name", _("IPset Name"), _("IPset name."));
		o.rmempty = true;
		o.datatype = "string";
		o.rempty = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var ipset = value.split(",")
			for (var i = 0; i < ipset.length; i++) {
				if (!ipset[i].match(/^(#[4|6]:)?[a-zA-Z0-9\-_]+$/)) {
					return _("ipset name format error, format: [#[4|6]:]ipsetname");
				}
			}

			return true;
		}

		o = s.taboption("forwarding", form.Value, "nftset_name", _("NFTset Name"), _("NFTset name, format: [#[4|6]:[family#table#set]]"));
		o.rmempty = true;
		o.datatype = "string";
		o.rempty = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var nftset = value.split(",")
			for (var i = 0; i < nftset.length; i++) {
				if (!nftset[i].match(/^#[4|6]:[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+$/)) {
					return _("NFTset name format error, format: [#[4|6]:[family#table#set]]");
				}
			}

			return true;
		}

		// other args
		o = s.taboption("forwarding", form.Value, "addition_flag", _("Additional Rule Flags"),
			_("Additional flags for rules, see the help of domain-rule."))
		o.default = ""
		o.rempty = true
		o.modalonly = true;

		o = s.taboption("forwarding", form.FileUpload, "forwarding_domain_set_file", _("Domain List File"),
			_("Upload domain list file, or configure automatic download on the Files and Proxy page."));
		o.rmempty = true
		o.datatype = "file"
		o.rempty = true
		o.editable = true
		o.root_directory = "/etc/smartdns/domain-set"

		o = s.taboption("forwarding", form.TextValue, "domain_forwarding_list",
			_("Domain List"), _("Configure forwarding domain name list."));
		o.rows = 10;
		o.cols = 64;
		o.monospace = true;
		o.cfgvalue = function (section_id) {
			return fs.trimmed('/etc/smartdns/domain-forwarding.list').catch(function (e) {
				return "";
			});
		};
		o.write = function (section_id, formvalue) {
			return this.cfgvalue(section_id).then(function (value) {
				if (value == formvalue) {
					return
				}
				return fs.write('/etc/smartdns/domain-forwarding.list', formvalue.trim().replace(/\r\n/g, '\n') + '\n');
			});
		};

		///////////////////////////////////////
		// domain block;
		///////////////////////////////////////
		o = s.taboption("block", form.FileUpload, "block_domain_set_file", _("Domain List File"), _("Upload domain list file."));
		o.rmempty = true
		o.datatype = "file"
		o.rempty = true
		o.editable = true
		o.root_directory = "/etc/smartdns/domain-set"

		o = s.taboption("block", form.TextValue, "domain_block_list",
			_("Domain List"), _("Configure block domain list."));
		o.rows = 10;
		o.cols = 64;
		o.cfgvalue = function (section_id) {
			return fs.trimmed('/etc/smartdns/domain-block.list').catch(function (e) {
				return "";
			});
		};
		o.write = function (section_id, formvalue) {
			return this.cfgvalue(section_id).then(function (value) {
				if (value == formvalue) {
					return
				}
				return fs.write('/etc/smartdns/domain-block.list', formvalue.trim().replace(/\r\n/g, '\n') + '\n');
			});
		};

		///////////////////////////////////////
		// domain rule list;
		///////////////////////////////////////
		o = s.taboption('domain-rule-list', form.SectionValue, '__domain-rule-list__', form.GridSection, 'domain-rule-list', _('Domain Rule List'),
			_('Configure domain rule list.'));

		ss = o.subsection;

		ss.addremove = true;
		ss.anonymous = true;
		ss.sortable = true;

		// enable flag;
		so = ss.option(form.Flag, "enabled", _("Enable"));
		so.rmempty = false;
		so.default = so.enabled;
		so.editable = true;

		// name;
		so = ss.option(form.Value, "name", _("Domain Rule Name"));

		so = ss.option(form.Value, "server_group", _("Server Group"), _("DNS server group to use, such as office, home."))
		so.rmempty = true
		so.placeholder = _("Default")
		so.datatype = "hostname"
		so.rempty = true
		for (const groupname of groupnames) {
			so.value(groupname);
		}
		so.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var val = uci.sections('smartdns', 'server');
			for (var i = 0; i < val.length; i++) {
				if (value == val[i].server_group) {
					return true;
				}
			}

			return _('Server Group %s does not exist').format(value);

		}

		so = ss.option(form.FileUpload, "domain_list_file", _("Domain List File"),
			_("Upload domain list file, or configure automatic download on the Files and Proxy page."));
		so.rmempty = true
		so.datatype = "file"
		so.rempty = true
		so.root_directory = "/etc/smartdns/domain-set"

		so = ss.option(form.ListValue, "block_domain_type", _("Block domain"), _("Block domain."));
		so.rmempty = true;
		so.value("none", _("None"));
		so.value("all", "IPv4/IPv6");
		so.value("ipv4", "IPv4");
		so.value("ipv6", "IPv6");
		so.modalonly = true;

		// Support DualStack ip selection;
		so = ss.option(form.ListValue, "dualstack_ip_selection", _("Dual-stack IP Selection"),
			_("Select the faster one of IPv4 and IPv6."));
		so.rmempty = true;
		so.default = "default";
		so.modalonly = true;
		so.value("", _("Default"));
		so.value("yes", _("Yes"));
		so.value("no", _("No"));

		so = ss.option(form.Value, "speed_check_mode", _("Speed Check Mode"), _("SmartDNS speed check mode."));
		so.rmempty = true;
		so.placeholder = _("Default");
		so.modalonly = true;
		so.value("", _("Default"));
		so.value("ping,tcp:80,tcp:443");
		so.value("ping,tcp:443,tcp:80");
		so.value("tcp:80,tcp:443,ping");
		so.value("tcp:443,tcp:80,ping");
		so.value("none", _("None"));
		so.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			if (value == "none") {
				return true;
			}

			var check_mode = value.split(",")
			for (var i = 0; i < check_mode.length; i++) {
				if (check_mode[i] == "ping") {
					continue;
				}

				if (check_mode[i].indexOf("tcp:") == 0) {
					var port = check_mode[i].split(":")[1];
					if (port == "") {
						return _("TCP port is empty");
					}

					continue;
				}

				return _("Speed check mode is invalid.");
			}

			return true;
		}

		so = ss.option(form.Flag, "force_aaaa_soa", _("Force AAAA SOA"), _("Force AAAA SOA."));
		so.rmempty = true;
		so.default = so.disabled;
		so.modalonly = true;


		so = ss.option(form.Value, "ipset_name", _("IPset Name"), _("IPset name."));
		so.rmempty = true;
		so.datatype = "hostname";
		so.rempty = true;
		so.modalonly = true;

		so = ss.option(form.Value, "nftset_name", _("NFTset Name"), _("NFTset name, format: [#[4|6]:[family#table#set]]"));
		so.rmempty = true;
		so.datatype = "string";
		so.rempty = true;
		so.modalonly = true;
		so.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var nftset = value.split(",")
			for (var i = 0; i < nftset.length; i++) {
				if (!nftset[i].match(/#[4|6]:[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+$/)) {
					return _("NFTset name format error, format: [#[4|6]:[family#table#set]]");
				}
			}

			return true;
		}

		// other args
		so = ss.option(form.Value, "addition_flag", _("Additional Rule Flags"),
			_("Additional flags for rules, see the help of domain-rule."))
		so.default = ""
		so.rempty = true
		so.modalonly = true;

		///////////////////////////////////////
		// domain address
		///////////////////////////////////////
		o = s.taboption("domain-address", form.TextValue, "address_conf",
			"",
			_("Specify an IP address to return for any host in the given domains, Queries in the domains are never "
				+ "forwarded and always replied to with the specified IP address which may be IPv4 or IPv6."));
		o.rows = 20;
		o.cfgvalue = function (section_id) {
			return fs.trimmed('/etc/smartdns/address.conf');
		};
		o.write = function (section_id, formvalue) {
			return this.cfgvalue(section_id).then(function (value) {
				if (value == formvalue) {
					return
				}
				return fs.write('/etc/smartdns/address.conf', formvalue.trim().replace(/\r\n/g, '\n') + '\n');
			});
		};

		////////////////
		// ip rules;
		////////////////
		o = ms.taboption("ip", form.SectionValue, "__ip-rule__", form.TypedSection, "ip-rule", _("IP Rules"), _("IP Rules Settings"));
		s = o.subsection;
		s.anonymous = true;
		s.nodescriptions = true;

		s.tab("ip-rule-list", _("IP Rule List"), _("Set rules for specific IP addresses."));
		s.tab("blackip-list", _("IP Blacklist"), _("Set the IP blacklist."));

		///////////////////////////////////////
		// ip rule list;
		///////////////////////////////////////
		o = s.taboption('ip-rule-list', form.SectionValue, '__ip-rule-list__', form.GridSection, 'ip-rule-list', _('IP Rule List'),
			_('Configure IP rule list.'));

		ss = o.subsection;

		ss.addremove = true;
		ss.anonymous = true;
		ss.sortable = true;

		// enable flag;
		so = ss.option(form.Flag, "enabled", _("Enable"));
		so.rmempty = false;
		so.default = so.enabled;
		so.editable = true;

		// name;
		so = ss.option(form.Value, "name", _("IP Rule Name"));
		so.rmempty = true;
		so.datatype = "string";

		so = ss.option(form.FileUpload, "ip_set_file", _("IP Set File"), _("Upload IP set file."));
		so.rmempty = true
		so.datatype = "file"
		so.modalonly = true;
		so.root_directory = "/etc/smartdns/ip-set"

		so = ss.option(form.DynamicList, "ip_addr", _("IP Addresses"), _("IP addresses, CIDR format."));
		so.rmempty = true;
		so.datatype = "ipaddr"
		so.modalonly = true;

		so = ss.option(form.Flag, "whitelist_ip", _("Whitelist IP"), _("Whitelist IP Rule, Accept IP addresses within the range."));
		so.rmempty = true;
		so.default = so.disabled;
		so.modalonly = true;

		so = ss.option(form.Flag, "blacklist_ip", _("Blacklist IP"), _("Blacklist IP Rule, Decline IP addresses within the range."));
		so.rmempty = true;
		so.default = so.disabled;
		so.modalonly = true;

		so = ss.option(form.Flag, "ignore_ip", _("Ignore IP"), _("Do not use these IP addresses."));
		so.rmempty = true;
		so.default = so.disabled;
		so.modalonly = true;

		so = ss.option(form.Flag, "bogus_nxdomain", _("Bogus nxdomain"), _("Return SOA when the requested result contains a specified IP address."));
		so.rmempty = true;
		so.default = so.disabled;
		so.modalonly = true;

		so = ss.option(form.DynamicList, "ip_alias", _("IP alias"), _("IP Address Mapping, Can be used for CDN acceleration with Anycast IP, such as Cloudflare's CDN."));
		so.rmempty = true;
		so.datatype = 'ipaddr("nomask")';
		so.modalonly = true;

		// other args
		so = ss.option(form.Value, "addition_flag", _("Additional Rule Flags"),
			_("Additional flags for rules, see the help of ip-rule."))
		so.default = ""
		so.rempty = true
		so.modalonly = true;
		///////////////////////////////////////
		// IP Blacklist;
		///////////////////////////////////////
		// blacklist;
		o = s.taboption("blackip-list", form.TextValue, "blackip_ip_conf",
			"", _("Configure IP blacklists that will be filtered from the results of specific DNS server."));
		o.rows = 20;
		o.cfgvalue = function (section_id) {
			return fs.trimmed('/etc/smartdns/blacklist-ip.conf');
		};
		o.write = function (section_id, formvalue) {
			return this.cfgvalue(section_id).then(function (value) {
				if (value == formvalue) {
					return
				}
				return fs.write('/etc/smartdns/blacklist-ip.conf', formvalue.trim().replace(/\r\n/g, '\n') + '\n');
			});
		};

		////////////////
		// client rules;
		////////////////
		o = ms.taboption("client", form.SectionValue, "__client-rule__", form.TypedSection, "client-rule", _("Client Rules"), _("Client rules, can be used for parental control."));
		s = o.subsection;
		s.anonymous = true;
		s.nodescriptions = true;

		s.tab("basic", _('Basic Settings'));
		s.tab("advanced", _('Advanced Settings'));
		s.tab("block", _("DNS Block Settings"));

		o = s.taboption("basic", form.Flag, "enabled", _("Enable"));
		o.rmempty = false;
		o.default = o.disabled;

		o = s.taboption("basic", form.DynamicList, "client_addr", _("Client Address"), 
		_("If a client address is specified, only that client will apply this rule. You can enter an IP address, such as 1.2.3.4, or a MAC address, such as aa:bb:cc:dd:ee:ff."));
		o.rempty = true
		o.rmempty = true;
		o.modalonly = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			if (value.match(/^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)(\/([0-9]|[1-2][0-9]|3[0-2]))?$/)) {
				return true;
			}

			if (value.match(/^([a-fA-F0-9]*:){1,7}[a-fA-F0-9]*(\/([0-9]|[1-9][0-9]|1[0-1][0-9]|12[0-8]))?$/)) {
				return true;
			}

			if (value.match(/^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$/)) {
				return true;
			}
			
			return _("Client address format error, please input IP address or MAC address.");
		}

		o = s.taboption("basic", form.FileUpload, "client_addr_file", _("Client Address File"),
			_("Upload client address file, same as Client Address function."));
		o.rmempty = true
		o.datatype = "file"
		o.rempty = true
		o.modalonly = true;
		o.root_directory = "/etc/smartdns/ip-set"
		
		o = s.taboption("basic", form.Value, "server_group", _("Server Group"), _("DNS server group to use, such as office, home."))
		o.rmempty = true
		o.placeholder = _("Default")
		o.datatype = "hostname"
		o.rempty = true
		for (const groupname of groupnames) {
			o.value(groupname);
		}
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var val = uci.sections('smartdns', 'server');
			for (var i = 0; i < val.length; i++) {
				if (value == val[i].server_group) {
					return true;
				}
			}

			return _('Server Group %s does not exist').format(value);

		}

		// Speed check mode;
		o = s.taboption("advanced", form.Value, "speed_check_mode", _("Speed Check Mode"), _("SmartDNS speed check mode."));
		o.rmempty = true;
		o.placeholder = _("Default");
		o.value("", _("Default"));
		o.value("ping,tcp:80,tcp:443");
		o.value("ping,tcp:443,tcp:80");
		o.value("tcp:80,tcp:443,ping");
		o.value("tcp:443,tcp:80,ping");
		o.value("none", _("None"));
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			if (value == "none") {
				return true;
			}

			var check_mode = value.split(",")
			for (var i = 0; i < check_mode.length; i++) {
				if (check_mode[i] == "ping") {
					continue;
				}

				if (check_mode[i].indexOf("tcp:") == 0) {
					var port = check_mode[i].split(":")[1];
					if (port == "") {
						return _("TCP port is empty");
					}

					continue;
				}

				return _("Speed check mode is invalid.");
			}

			return true;
		}

		// Support DualStack ip selection;
		o = s.taboption("advanced", form.Flag, "dualstack_ip_selection", _("Dual-stack IP Selection"),
			_("Select the faster one of IPv4 and IPv6."));
		o.rmempty = false;
		o.default = o.enabled;

		// Force AAAA SOA
		o = s.taboption("advanced", form.Flag, "force_aaaa_soa", _("Force AAAA SOA"), _("Force AAAA SOA."));
		o.rmempty = true;
		o.default = o.disabled;

		// Force HTTPS SOA
		o = s.taboption("advanced", form.Flag, "force_https_soa", _("Force HTTPS SOA"), _("Force HTTPS SOA."));
		o.rmempty = false;
		o.default = o.enabled;

		// ipset name;
		o = s.taboption("advanced", form.Value, "ipset_name", _("IPset Name"), _("IPset name."));
		o.rmempty = true;
		o.datatype = "string";
		o.rempty = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var ipset = value.split(",")
			for (var i = 0; i < ipset.length; i++) {
				if (!ipset[i].match(/^(#[4|6]:)?[a-zA-Z0-9\-_]+$/)) {
					return _("ipset name format error, format: [#[4|6]:]ipsetname");
				}
			}

			return true;
		}
		
		// NFTset name;
		o = s.taboption("advanced", form.Value, "nftset_name", _("NFTset Name"), _("NFTset name, format: [#[4|6]:[family#table#set]]"));
		o.rmempty = true;
		o.datatype = "string";
		o.rempty = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var nftset = value.split(",")
			for (var i = 0; i < nftset.length; i++) {
				if (!nftset[i].match(/^#[4|6]:[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+$/)) {
					return _("NFTset name format error, format: [#[4|6]:[family#table#set]]");
				}
			}

			return true;
		}

		// include config
		download_files = uci.sections('smartdns', 'download-file');
		o = s.taboption("advanced", form.DynamicList, "conf_files", _("Include Config Files<br>/etc/smartdns/conf.d"),
			_("Include other config files from /etc/smartdns/conf.d or custom path, they can be downloaded automatically on the Files and Proxy page."));
		for (var i = 0; i < download_files.length; i++) {
			if (download_files[i].type == undefined) {
				continue;
			}

			if (download_files[i].type != 'config') {
				continue
			}

			o.value(download_files[i].name);
		}

		o = s.taboption("block", form.FileUpload, "block_domain_set_file", _("Domain List File"), _("Upload domain list file."));
		o.rmempty = true
		o.datatype = "file"
		o.rempty = true
		o.editable = true
		o.root_directory = "/etc/smartdns/domain-set"


		///////////////////////////////////////
		// Advanced
		///////////////////////////////////////
		o = ms.taboption("advanced", form.SectionValue, "__advanced__", form.TypedSection, "smartdns");
		s = o.subsection;
		s.anonymous = true;

		s.tab("resolution", _("Resolution and Cache"));
		s.tab("listen", _("Listening Services"));
		s.tab("seconddns", _("Second Server Settings"));
		s.tab("localnames", _("Local Names"));
		s.tab("sets", _("IPset / NFTset"));
		s.tab("files", _("Files and Proxy"), _("Download domain list files for domain-rule and include config files, please refresh the page after download to take effect."));
		s.tab("logs", _("Logs"));

		// Resolution and cache
		// Speed check mode;
		o = s.taboption("resolution", form.Value, "speed_check_mode", _("Speed Check Mode"), _("SmartDNS speed check mode."));
		o.rmempty = true;
		o.placeholder = _("Default");
		o.value("", _("Default"));
		o.value("ping,tcp:80,tcp:443");
		o.value("ping,tcp:443,tcp:80");
		o.value("tcp:80,tcp:443,ping");
		o.value("tcp:443,tcp:80,ping");
		o.value("none", _("None"));
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			if (value == "none") {
				return true;
			}

			var check_mode = value.split(",")
			for (var i = 0; i < check_mode.length; i++) {
				if (check_mode[i] == "ping") {
					continue;
				}

				if (check_mode[i].indexOf("tcp:") == 0) {
					var port = check_mode[i].split(":")[1];
					if (port == "") {
						return _("TCP port is empty");
					}

					continue;
				}

				return _("Speed check mode is invalid.");
			}

			return true;
		}

		// response mode;
		o = s.taboption("resolution", form.ListValue, "response_mode", _("Response Mode"),
			_("SmartDNS response mode, First Ping: return the first ping IP, Fastest IP: return the fastest IP, Fastest Response: return the fastest DNS response."));
		o.rmempty = true;
		o.placeholder = _("Default");
		o.value("", _("Default"));
		o.value("first-ping", _("First Ping"));
		o.value("fastest-ip", _("Fastest IP"));
		o.value("fastest-response", _("Fastest Response"));

		// Support DualStack ip selection;
		o = s.taboption("resolution", form.Flag, "dualstack_ip_selection", _("Dual-stack IP Selection"),
			_("Select the faster one of IPv4 and IPv6."));
		o.rmempty = false;
		o.default = o.enabled;

		// Domain prefetch load ;
		o = s.taboption("resolution", form.Flag, "prefetch_domain", _("Domain Prefetch"),
			_("Enable domain prefetch, accelerate domain response speed."));
		o.rmempty = true;
		o.default = o.disabled;

		// Domain Serve expired
		o = s.taboption("resolution", form.Flag, "serve_expired", _("Serve Expired"),
			_("Attempts to serve old responses from cache with a TTL of 0 in the response without waiting for the actual resolution to finish."));
		o.rmempty = false;
		o.default = o.enabled;

		// cache-size;
		o = s.taboption("resolution", form.Value, "cache_size", _("Cache Size"), _("DNS cache size, 0 disables the cache."));
		o.rempty = true;

		// cache-persist;
		o = s.taboption("resolution", form.Flag, "cache_persist", _("Cache Persist"), _("Write cache to disk on exit and load on startup."));
		o.rmempty = false;
		o.default = o.enabled;

		// Force AAAA SOA
		o = s.taboption("resolution", form.Flag, "force_aaaa_soa", _("Force AAAA SOA"), _("Force AAAA SOA."));
		o.rmempty = true;
		o.default = o.disabled;

		// Force HTTPS SOA
		o = s.taboption("resolution", form.Flag, "force_https_soa", _("Force HTTPS SOA"), _("Force HTTPS SOA."));
		o.rmempty = false;
		o.default = o.enabled;

		// rr-ttl;
		o = s.taboption("resolution", form.Value, "rr_ttl", _("Domain TTL"), _("TTL for all domain results."));
		o.rempty = true;

		// rr-ttl-min;
		o = s.taboption("resolution", form.Value, "rr_ttl_min", _("Domain TTL Min"),
			_("Minimum TTL for all domain results."));
		o.rempty = true;
		o.placeholder = "600";
		o.default = 600;
		o.optional = true;

		// rr-ttl-max;
		o = s.taboption("resolution", form.Value, "rr_ttl_max", _("Domain TTL Max"),
			_("Maximum TTL for all domain results."));
		o.rempty = true;

		// rr-ttl-reply-max;
		o = s.taboption("resolution", form.Value, "rr_ttl_reply_max", _("Reply Domain TTL Max"),
			_("Maximum TTL in replies to clients."));
		o.rempty = true;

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
		o.default = o.enabled;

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

		o = s.taboption("seconddns", form.Value, "seconddns_ipset_name", _("IPset Name"), _("IPset name."));
		o.rmempty = true;
		o.datatype = "string";
		o.rempty = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var ipset = value.split(",")
			for (var i = 0; i < ipset.length; i++) {
				if (!ipset[i].match(/^(#[4|6]:)?[a-zA-Z0-9\-_]+$/)) {
					return _("ipset name format error, format: [#[4|6]:]ipsetname");
				}
			}

			return true;
		}

		o = s.taboption("seconddns", form.Value, "seconddns_nftset_name", _("NFTset Name"), _("NFTset name, format: [#[4|6]:[family#table#set]]"));
		o.rmempty = true;
		o.datatype = "string";
		o.rempty = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var nftset = value.split(",")
			for (var i = 0; i < nftset.length; i++) {
				if (!nftset[i].match(/^#[4|6]:[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+$/)) {
					return _("NFTset name format error, format: [#[4|6]:[family#table#set]]");
				}
			}

			return true;
		}

		// other args
		o = s.taboption("seconddns", form.Value, "seconddns_server_flags", _("Additional Server Args"),
			_("Additional server args, refer to the help description of the bind option."))
		o.default = ""
		o.rempty = true

		for (var i = 0; i < s.children.length; i++) {
			if (s.children[i].tab == 'seconddns' && s.children[i].option != 'seconddns_enabled') {
				s.children[i].depends('seconddns_enabled', '1');
				s.children[i].retain = true;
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

		// IPset / NFTset
		// ipset name;
		o = s.taboption("sets", form.Value, "ipset_name", _("IPset Name"), _("IPset name."));
		o.rmempty = true;
		o.datatype = "string";
		o.rempty = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var ipset = value.split(",")
			for (var i = 0; i < ipset.length; i++) {
				if (!ipset[i].match(/^(#[4|6]:)?[a-zA-Z0-9\-_]+$/)) {
					return _("ipset name format error, format: [#[4|6]:]ipsetname");
				}
			}

			return true;
		}

		// Ipset no speed.
		o = s.taboption("sets", form.Value, "ipset_no_speed", _("No Speed IPset Name"),
			_("IPset name, the domain result is added to this IPset when the speed check fails."));
		o.rmempty = true;
		o.datatype = "string";
		o.rempty = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var ipset = value.split(",")
			for (var i = 0; i < ipset.length; i++) {
				if (!ipset[i].match(/^(#[4|6]:)?[a-zA-Z0-9\-_]+$/)) {
					return _("ipset name format error, format: [#[4|6]:]ipsetname");
				}
			}

			return true;
		}
		
		// NFTset name;
		o = s.taboption("sets", form.Value, "nftset_name", _("NFTset Name"), _("NFTset name, format: [#[4|6]:[family#table#set]]"));
		o.rmempty = true;
		o.datatype = "string";
		o.rempty = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var nftset = value.split(",")
			for (var i = 0; i < nftset.length; i++) {
				if (!nftset[i].match(/^#[4|6]:[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+$/)) {
					return _("NFTset name format error, format: [#[4|6]:[family#table#set]]");
				}
			}

			return true;
		}

		// NFTset no speed.
		o = s.taboption("sets", form.Value, "nftset_no_speed", _("No Speed NFTset Name"),
			_("NFTset name, the domain result is added to this NFTset when the speed check fails, format: [#[4|6]:[family#table#set]]"));
		o.rmempty = true;
		o.datatype = "string";
		o.rempty = true;
		o.validate = function (section_id, value) {
			if (value == "") {
				return true;
			}

			var nftset = value.split(",")
			for (var i = 0; i < nftset.length; i++) {
				if (!nftset[i].match(/^#[4|6]:[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+#[a-zA-Z0-9\-_]+$/)) {
					return _("NFTset name format error, format: [#[4|6]:[family#table#set]]");
				}
			}

			return true;
		}

		// Files and proxy
		// include config
		download_files = uci.sections('smartdns', 'download-file');
		o = s.taboption("files", form.DynamicList, "conf_files", _("Include Config Files<br>/etc/smartdns/conf.d"),
			_("Include other config files from /etc/smartdns/conf.d or custom path, they can be downloaded automatically on the Files and Proxy page."));
		for (var i = 0; i < download_files.length; i++) {
			if (download_files[i].type == undefined) {
				continue;
			}

			if (download_files[i].type != 'config') {
				continue
			}

			o.value(download_files[i].name);
		}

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

		o = s.taboption("files", form.Flag, "enable_auto_update", _("Enable Auto Update"), _("Update automatically every day or every week."));
		o.rmempty = true;
		o.default = o.disabled;
		o.rempty = true;

		o = s.taboption("files", form.ListValue, "auto_update_week_time", _("Update Time (Every Week)"));
		o.value('*', _('Every Day'));
		o.value('1', _('Every Monday'));
		o.value('2', _('Every Tuesday'));
		o.value('3', _('Every Wednesday'));
		o.value('4', _('Every Thursday'));
		o.value('5', _('Every Friday'));
		o.value('6', _('Every Saturday'));
		o.value('0', _('Every Sunday'));
		o.default = "*";
		o.depends('enable_auto_update', '1');

		o = s.taboption('files', form.ListValue, 'auto_update_day_time', _("Update Time (Every Day)"));
		for (var i = 0; i < 24; i++)
			o.value(i, i + ':00');
		o.default = '5';
		o.depends('enable_auto_update', '1');

		o = s.taboption('files', form.SectionValue, '__files__', form.GridSection, 'download-file', _('Download Files'),
			_('List of files to download.'));

		ss = o.subsection;

		ss.addremove = true;
		ss.anonymous = true;
		ss.sortable = true;

		so = ss.option(form.Value, 'name', _('File Name'));
		so.rmempty = true;
		so.datatype = 'file';

		so = ss.option(form.Value, 'url', _('URL'));
		so.rmempty = true;
		so.datatype = 'string';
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
		o.placeholder = _("file");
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
		o.placeholder = _("file");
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

		///////////////////////////////////////
		// custom settings;
		///////////////////////////////////////
		o = ms.taboption("custom", form.TextValue, "custom_conf",
			"", _("SmartDNS custom settings, see the configuration guide for the options."));
		o.rows = 20;
		o.cfgvalue = function (section_id) {
			return fs.trimmed('/etc/smartdns/custom.conf');
		};
		o.write = function (section_id, formvalue) {
			return this.cfgvalue(section_id).then(function (value) {
				if (value == formvalue) {
					return
				}
				return fs.write('/etc/smartdns/custom.conf', formvalue.trim().replace(/\r\n/g, '\n') + '\n');
			});
		};

		////////////////
		// Support
		////////////////
		o = ms.taboption("custom", form.SectionValue, "__support__", form.TypedSection, "smartdns", _("Technical Support"),
			_("If you like this software, please buy me a cup of coffee."));
		s = o.subsection;
		s.anonymous = true;

		o = s.option(form.Button, "web");
		o.title = _("SmartDNS Official Website");
		o.inputtitle = _("Open Website");
		o.inputstyle = "apply";
		o.onclick = function () {
			window.open("https://pymumu.github.io/smartdns", '_blank');
		};

		o = s.option(form.Button, "report");
		o.title = _("Report bugs");
		o.inputtitle = _("Report bugs");
		o.inputstyle = "apply";
		o.onclick = function () {
			window.open("https://github.com/pymumu/smartdns/issues", '_blank');
		};

		o = s.option(form.Button, "Donate");
		o.title = _("Donate to SmartDNS");
		o.inputtitle = _("Donate");
		o.inputstyle = "apply";
		o.onclick = function () {
			window.open("https://pymumu.github.io/smartdns/#donate", '_blank');
		};

		return m.render();
	}
});
