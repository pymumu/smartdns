# Firmware flash with kept settings while SmartDNS has taken over dnsmasq: the backup holds a one-time script that gives dnsmasq its
# options back at the first boot when SmartDNS is not installed again. sysupgrade makes the real backup; the script is run with
# the real uci_apply_defaults of /etc/init.d/boot.
SCRIPT=/etc/uci-defaults/90-smartdns-dnsmasq
RESTORE=/usr/share/smartdns/dnsmasq-restore.sh
# the first boot's shell does not stop on unset variables
uci_apply_defaults() { sh -c "$(sed -n '/^uci_apply_defaults()/,/^}/p' /etc/init.d/boot); uci_apply_defaults"; }

# the defaults of the rootfs are not under test, they only add noise
rm -f /etc/uci-defaults/*
$INIT enable
dnsmasq_config() { uci show dhcp | sort; }

in_archive() { tar -tzf "$1" | grep -qx "${2#/}"; }
# the takeover is undone on the config only: dnsmasq starts after the script
no_smartdns() {
	ubus call service delete '{"name":"smartdns"}' > /dev/null
	wait_until 10 test -z "$(sd_pid)"
}
installed() { cp /tmp/init.saved "$INIT"; mkdir -p "${RESTORE%/*}"; cp /tmp/restore.saved "$RESTORE"; }
removed() { cp "$INIT" /tmp/init.saved; cp "$RESTORE" /tmp/restore.saved; rm -f "$INIT" "$RESTORE"; }

# flash <what>: back up in the takeover state, then boot with the archive restored over the new firmware
flash() {
	local what="$1"
	$INIT start
	check "$what: the takeover saved the options" test -f "$ORIG"
	cp "$ORIG" /tmp/orig.first
	sysupgrade -l 2> /dev/null > /tmp/list
	check "$what: list shows the script" grep -qx "$SCRIPT" /tmp/list
	check "$what: list does not make it" test ! -e "$SCRIPT"
	sysupgrade -b /tmp/a.tgz > /tmp/a.out 2> /tmp/a.err
	same "$what: backup exit status" 0 $?
	check "$what: the script is in the archive" in_archive /tmp/a.tgz "$SCRIPT"
	check "$what: the saved options are in the archive" in_archive /tmp/a.tgz "$ORIG"
	check "$what: the dnsmasq config is in the archive" in_archive /tmp/a.tgz /etc/config/dhcp
	check "$what: the script is not left on the system" test ! -e "$SCRIPT"
	same "$what: nothing from SmartDNS on stderr" 0 "$(grep -c smartdns /tmp/a.err)"
	sysupgrade -b - > /tmp/s.tgz 2> /dev/null
	check "$what: stdout archive is clean" gzip -t /tmp/s.tgz
	check "$what: stdout archive holds the script" in_archive /tmp/s.tgz "$SCRIPT"
	check "$what: stdout archive: script is not left either" test ! -e "$SCRIPT"

	# SmartDNS is installed again after the flash: the script does nothing
	no_smartdns
	dnsmasq_config > /tmp/dhcp.taken
	rm -f /tmp/dnsmasq.calls
	tar -xzf /tmp/a.tgz -C /
	uci_apply_defaults
	check "$what, installed: the script is removed" test ! -e "$SCRIPT"
	check "$what, installed: the saved options stay" cmp -s "$ORIG" /tmp/orig.first
	check "$what, installed: dnsmasq config is unchanged" test "$(dnsmasq_config)" = "$(cat /tmp/dhcp.taken)"

	# the new firmware has no SmartDNS
	removed
	rm -f /tmp/dnsmasq.calls
	tar -xzf /tmp/a.tgz -C /
	check "$what, flashed: the script is back" test -e "$SCRIPT"
	/etc/init.d/dnsmasq stop
	uci_apply_defaults
	check "$what, flashed: dnsmasq config is as before the takeover" dhcp_same
	check "$what, flashed: saved options are gone" test ! -e "$ORIG"
	check "$what, flashed: the script is removed" test ! -e "$SCRIPT"
	same "$what, flashed: dnsmasq is not restarted by the script" 0 "$(dnsmasq_restarts)"
	/etc/init.d/dnsmasq start
	wait_until 10 has_answer 53 fb.example
	same "$what, flashed: dnsmasq answers" 9.9.9.9 "$(answers 53 fb.example)"
	installed
}

# Port 53: dnsmasq stops serving DNS.
setup 53
uci set "$DM.noresolv=0"
uci add_list "$DM.server=/corp.example/10.9.9.9#5353"
uci commit dhcp
/etc/init.d/dnsmasq restart
wait_until 10 has_answer 53 fb.example
snapshot
flash "port 53"
rm -f /tmp/dnsmasq.calls
$INIT stop

# Another port: dnsmasq forwards to SmartDNS. The user had options of his own.
sd_set port 5353
uci commit smartdns
rollback
uci delete "$DM.server"
uci add_list "$DM.server=/corp.example/10.9.9.9#5353"
uci add_list "$DM.server=192.0.2.99"
uci commit dhcp
snapshot
rm -f /tmp/dnsmasq.calls
flash "forward"
rm -f /tmp/dnsmasq.calls

# no takeover: no script
$INIT start
sd_set auto_set_dnsmasq 0
uci commit smartdns
$INIT restart
check "no takeover: no saved options" test ! -e "$ORIG"
sysupgrade -b /tmp/a.tgz 2> /tmp/a.err
same "no takeover: exit status" 0 $?
check "no takeover: no script in the archive" test -z "$(tar -tzf /tmp/a.tgz | grep uci-defaults/90-smartdns)"
sysupgrade -l 2> /dev/null > /tmp/list
check "no takeover: the list has no script" test -z "$(grep 90-smartdns /tmp/list)"

# with a database: its copy and the script are both made and both removed
sd_set auto_set_dnsmasq 1
uci commit smartdns
$INIT restart
echo settings > /etc/smartdns/smartdns.db
sysupgrade -b /tmp/a.tgz 2> /tmp/a.err
same "database: exit status" 0 $?
check "database: the copy is in the archive" in_archive /tmp/a.tgz /etc/smartdns/smartdns.db.system-backup
check "database: the script is in the archive" in_archive /tmp/a.tgz "$SCRIPT"
check "database: the copy is removed" test ! -e /etc/smartdns/smartdns.db.system-backup
check "database: the script is removed" test ! -e "$SCRIPT"
rm -f /etc/smartdns/smartdns.db

# the script cannot be written: the backup goes on without it, one line on stderr
mkdir "$SCRIPT"
sysupgrade -b /tmp/a.tgz 2> /tmp/a.err
same "no script: exit status" 0 $?
check "no script: the archive is made" gzip -t /tmp/a.tgz
check "no script: custom.conf is in the archive" in_archive /tmp/a.tgz /etc/smartdns/custom.conf
same "no script: one line on stderr" 1 "$(grep -c '^smartdns:' /tmp/a.err)"
sysupgrade -b - > /tmp/s.tgz 2> /dev/null
check "no script, stdout archive: clean" gzip -t /tmp/s.tgz
rmdir "$SCRIPT"
