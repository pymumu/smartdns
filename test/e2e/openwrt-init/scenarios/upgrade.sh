# The previous version's takeover is active when this version starts: no saved options.
# The mode does not change; undo uses the defaults the previous version used.
setup 53

# What the previous version leaves behind in port 53 mode: dnsmasq port 0, the dhcp option, and old_* in smartdns.
legacy_main() {
	uci set "$DM.port=0"
	uci add_list dhcp.lan.dhcp_option=6,192.168.1.1
	uci commit dhcp
	/etc/init.d/dnsmasq restart
	sd_set old_port 53
	sd_set old_enabled 1
	sd_set old_auto_set_dnsmasq 1
	uci commit smartdns
}
# The same in forward mode on port 5353.
legacy_forward() {
	uci -q delete "$DM.port"
	uci -q delete dhcp.lan.dhcp_option
	uci -q delete "$DM.server"
	uci add_list "$DM.server=127.0.0.1#5353"
	uci set "$DM.noresolv=1"
	uci set "$DM.rebind_protection=0"
	uci set "$DM.domainneeded=0"
	uci commit dhcp
	/etc/init.d/dnsmasq restart
	sd_set port 5353
	sd_set old_port 5353
	uci commit smartdns
}
defaults_back() {
	[ -z "$(dm port)" ] && [ -z "$(dm server)" ] && [ -z "$(dm noresolv)" ] && [ "$(dm rebind_protection)" = 1 ] &&
		[ "$(dm domainneeded)" = 1 ] && [ -z "$(uci -q get dhcp.lan.dhcp_option)" ]
}

legacy_main
$INIT start
same "main: SmartDNS answers" 1.2.3.4 "$(answers 53 sd.example)"
same "main: dnsmasq stays off DNS" 0 "$(dm port)"
check "main: nothing saved, the takeover is not ours" test ! -e "$ORIG"
same "main: one dhcp option" 6,192.168.1.1 "$(uci -q get dhcp.lan.dhcp_option)"
$INIT stop
check "main: undo uses the defaults" defaults_back
same "main: dnsmasq answers again" 9.9.9.9 "$(wait_until 10 has_answer 53 fb.example; answers 53 fb.example)"

# stop without a start in between
legacy_main
$INIT stop
check "main, stop only: undo uses the defaults" defaults_back

legacy_forward
$INIT start
same "forward: dnsmasq forwards" 1.2.3.4 "$(answers 53 sd.example)"
same "forward: server unchanged" 127.0.0.1#5353 "$(dm server)"
check "forward: nothing saved" test ! -e "$ORIG"
$INIT stop
check "forward: undo uses the defaults" defaults_back
same "forward: dnsmasq answers again" 9.9.9.9 "$(wait_until 10 has_answer 53 fb.example; answers 53 fb.example)"

legacy_forward
$INIT stop
check "forward, stop only: undo uses the defaults" defaults_back

# Other servers stand beside ours: ours is removed, they stay, the options come back.
others_left() {
	[ "$(dm server)" = "127.0.0.1#15353 /corp.example/10.9.9.9" ] && [ -z "$(dm noresolv)" ] &&
		[ "$(dm rebind_protection)" = 1 ] && [ "$(dm domainneeded)" = 1 ]
}
add_others() {
	uci add_list "$DM.server=127.0.0.1#15353"
	uci add_list "$DM.server=/corp.example/10.9.9.9"
	uci commit dhcp
}
legacy_forward
add_others
$INIT stop
check "other servers, stop only: ours removed, theirs kept" others_left

legacy_forward
add_others
$INIT start
sd_set enabled 0
uci commit smartdns
$INIT reload
check "other servers, turned off: ours removed, theirs kept" others_left
same "other servers, turned off: dnsmasq answers again" 9.9.9.9 "$(wait_until 10 has_answer 53 fb.example; answers 53 fb.example)"
sd_set enabled 1
uci commit smartdns

# The old redirect option keeps its meaning: none = leave dnsmasq alone.
sd_set port 53
sd_set redirect none
uci commit smartdns
$INIT start
same "redirect none: auto_set_dnsmasq becomes 0" 0 "$(uci -q get smartdns.@smartdns[0].auto_set_dnsmasq)"
same "redirect none: option removed" "" "$(uci -q get smartdns.@smartdns[0].redirect)"
same "redirect none: dnsmasq not touched" "" "$(dm port)"
check "redirect none: no health check without a takeover" no_health
$INIT stop
