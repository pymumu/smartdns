# The smartdns-ui package is not installed: with the Web UI switched on SmartDNS still starts, without any Web UI line,
# and says why.
logger_path=$(command -v logger)
rm -f "$logger_path"
printf '#!/bin/sh\necho "$*" >> /tmp/logger.calls\n' > "$logger_path"
chmod 755 "$logger_path"
CONF=/var/etc/smartdns/smartdns.conf

rm -f /usr/lib/smartdns_ui.so
setup 53
sd_set ui 1
uci commit smartdns

: > /tmp/logger.calls
$INIT start > /dev/null 2>&1
check "plugin missing: SmartDNS runs" wait_until 10 has_sd
check "plugin missing: no plugin line" test -z "$(grep -E '^(plugin|smartdns-ui\.|data-dir)' "$CONF")"
check "plugin missing: no data directory made" test ! -e /etc/smartdns/data
same "plugin missing: one line logged" 1 "$(grep -c 'smartdns-ui package is not installed' /tmp/logger.calls)"
$INIT stop > /dev/null 2>&1

for dir in /usr/lib /usr/lib/smartdns /usr/lib64/smartdns; do
	mkdir -p $dir
	: > $dir/smartdns_ui.so
	: > /tmp/logger.calls
	$INIT start > /dev/null 2>&1
	same "plugin in $dir: its plugin line" 'plugin smartdns_ui.so' "$(grep '^plugin ' "$CONF")"
	same "plugin in $dir: nothing logged" 0 "$(grep -c 'smartdns-ui package' /tmp/logger.calls)"
	$INIT stop > /dev/null 2>&1
	rm -f $dir/smartdns_ui.so
done
