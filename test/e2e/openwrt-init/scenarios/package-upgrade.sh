# The package scripts and the takeover. opkg runs the old package's prerm, which stops the service, and then the new
# postinst; apk runs the new package's post-upgrade only. A removal gives DNS back to dnsmasq.
setup 53
snapshot
INFO=/usr/lib/opkg/info
SCRIPT=/etc/uci-defaults/90-smartdns-dnsmasq
rm -f /etc/uci-defaults/*

changed() { has_sd && [ "$(sd_pid)" != "$1" ]; }
taken() { [ "$(dm port)" = 0 ]; }
started() {
	$INIT enable
	$INIT start
	wait_state 20 working
}

started
PKG_UPGRADE=1 sh $INFO/smartdns.prerm
check "opkg: prerm gives DNS back" dhcp_same
check "opkg: no one-time script is left" test ! -e "$SCRIPT"
PKG_UPGRADE=1 sh $INFO/smartdns.postinst
check "opkg: enabled" $INIT enabled
check "opkg: DNS is taken over again" wait_until 20 taken

check "apk: running" wait_state 20 working
before=$(sd_pid)
APK_SCRIPT=post-upgrade sh $INFO/smartdns.postinst
check "apk: restarted" wait_until 10 changed "$before"
check "apk: DNS is taken over" taken
cp "$ORIG" /tmp/orig.first
$INIT stop
check "apk: stop gives DNS back" dhcp_same

# apk calls the script with a name default_prerm finds no file list for: the script stops the service itself
started
cp $INFO/smartdns.prerm /tmp/pre-deinstall
APK_SCRIPT=pre-deinstall sh /tmp/pre-deinstall
check "apk remove: stopped" eval '! has_sd'
check "apk remove: dnsmasq config is back" dhcp_same
check "apk remove: nothing saved" test ! -e "$ORIG"
check "apk remove: no one-time script" test ! -e "$SCRIPT"

started
sh $INFO/smartdns.prerm remove
check "opkg remove: disabled" eval '! $INIT enabled'
check "opkg remove: stopped" eval '! has_sd'
check "opkg remove: dnsmasq config is back" dhcp_same
check "opkg remove: no one-time script" test ! -e "$SCRIPT"
