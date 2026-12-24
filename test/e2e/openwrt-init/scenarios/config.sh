# The generated smartdns.conf of an existing configuration does not change: golden/*.conf were made by the init script
# as it was before the dnsmasq options were saved. adblock's conf_files entry is written as before.
setup 53
mkdir -p /etc/smartdns/conf.d /etc/smartdns/download
for f in /etc/smartdns/adb_list.overall /etc/smartdns/conf.d/relative.conf /etc/smartdns/client-extra.conf \
	/etc/smartdns/hosts.txt /etc/smartdns/download/relative-hosts /etc/smartdns/ip-rule.set \
	/etc/smartdns/ip-rule-list.set /etc/smartdns/client.set; do
	: > "$f"
done

# generate <uci file>: the config the service writes for it
generate() {
	cp "$1" /etc/config/smartdns
	$INIT start >/dev/null 2>&1
	cp /var/etc/smartdns/smartdns.conf /tmp/generated.conf
	$INIT stop >/dev/null 2>&1
}

printf "config smartdns\n\toption enabled '1'\n" > /tmp/minimal.uci
for name in minimal full; do
	src=/tmp/minimal.uci
	[ "$name" = "full" ] && src=/mnt/test/full-options.uci
	generate "$src"
	check "$name: config unchanged" cmp /tmp/generated.conf "/mnt/test/golden/$name.conf"
done
check "adblock conf_files entry is in the config" grep -qx "conf-file '/etc/smartdns/adb_list.overall'" /tmp/generated.conf
