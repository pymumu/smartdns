# SmartDNS no longer starts at boot: whatever ended it, DNS is back with dnsmasq after the next boot, also when it was
# disabled while running and never stopped. Without a takeover nothing of dnsmasq is changed.
SCRIPT=/etc/uci-defaults/90-smartdns-dnsmasq
# the defaults of the rootfs are not under test
rm -f /etc/uci-defaults/*
apply_defaults() { sh -c "$(sed -n '/^uci_apply_defaults()/,/^}/p' /etc/init.d/boot); uci_apply_defaults"; }

# the power goes: no stop runs, the processes and the files in RAM are gone
power_cut() {
	ubus call service delete '{"name":"smartdns"}' > /dev/null
	wait_until 10 test -z "$(sd_pid)"
	rm -f "$STATE"
	/etc/init.d/dnsmasq stop
}
# a boot: the one-time scripts, then the start scripts in their order
boot_router() {
	apply_defaults
	for s in $(cd /etc/rc.d && ls | grep -E '^S[0-9]+(smartdns|dnsmasq)$'); do
		"/etc/rc.d/$s" boot
	done
	wait_until 10 up 53
}

# record_syncs: from here on, every sync notes which saved options are still there and copies /etc/config/dhcp
record_syncs() {
	rm -f /bin/sync /tmp/syncs
	cat > /bin/sync <<'SYNC'
#!/bin/sh
echo $(cd /etc/smartdns && ls | grep _original) >> /tmp/syncs
cp /etc/config/dhcp /tmp/dhcp.synced
SYNC
	chmod 755 /bin/sync
}

# dnsmasq_serves <what>: after a boot without SmartDNS
dnsmasq_serves() {
	check "$1: SmartDNS is not running" test -z "$(sd_pid)"
	check "$1: /etc/config/dhcp is as it was" dhcp_same
	check "$1: no saved DNS options are left" test ! -e "$ORIG"
	check "$1: the one-time script is gone" test ! -e "$SCRIPT"
	same "$1: dnsmasq answers" 9.9.9.9 "$(answers 53 fb.example)"
}

setup 53
snapshot
for port in 53 5353; do
	sd_set port "$port"
	uci commit smartdns
	$INIT enable
	start_working
	check "port $port, enabled: no one-time script" test ! -e "$SCRIPT"
	cp /etc/config/dhcp /tmp/dhcp.taken

	$INIT disable
	check "port $port, disabled: not enabled" test "$($INIT enabled; echo $?)" != 0
	check "port $port, disabled: SmartDNS goes on" test -n "$(sd_pid)"
	check "port $port, disabled: the takeover goes on" cmp -s /etc/config/dhcp /tmp/dhcp.taken
	sysupgrade -b /tmp/a.tgz 2> /dev/null
	check "port $port, disabled: a backup leaves the one-time script" test -e "$SCRIPT"

	# enabled again: SmartDNS starts at the boot and keeps the takeover
	$INIT enable
	power_cut
	apply_defaults
	check "port $port, enabled again: the takeover stays" cmp -s /etc/config/dhcp /tmp/dhcp.taken
	check "port $port, enabled again: the one-time script is gone" test ! -e "$SCRIPT"

	$INIT disable
	boot_router
	dnsmasq_serves "port $port, disabled"

	# started by hand, still not enabled
	start_working
	power_cut
	boot_router
	dnsmasq_serves "port $port, started by hand"

	# stopped after all: nothing is left to do at the boot
	$INIT enable
	start_working
	$INIT disable
	record_syncs
	$INIT stop
	check "port $port, disabled and stopped: /etc/config/dhcp is as it was" dhcp_same
	check "port $port, disabled and stopped: no one-time script is left" test ! -e "$SCRIPT"
	# a power cut now or a moment ago: the saved options go only once the restored ones are on the disk
	same "port $port, stop: the saved options outlast the write to the disk" \
		"dnsmasq_original" "$(tr '\n' ',' < /tmp/syncs | sed 's/,$//')"
	check "port $port, stop: the restored options are on the disk" cmp -s /etc/config/dhcp /tmp/dhcp.synced
done

# the user runs SmartDNS beside dnsmasq and has settings of his own that look like ours
sd_set auto_set_dnsmasq 0
uci commit smartdns
$INIT start
uci set "$DM.port=0"
uci commit dhcp
cp /etc/config/dhcp /tmp/dhcp.user
$INIT disable
check "no takeover: no one-time script" test ! -e "$SCRIPT"
$INIT stop
check "no takeover: /etc/config/dhcp is untouched" cmp -s /etc/config/dhcp /tmp/dhcp.user
