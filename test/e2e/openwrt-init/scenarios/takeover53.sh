# On port 53: dnsmasq stops serving DNS, keeps DHCP.
setup 53
# originals that are set (noresolv, a server list) and one that is not (port)
uci set "$DM.noresolv=0"
uci add_list "$DM.server=/corp.example/10.9.9.9#5353"
uci commit dhcp
/etc/init.d/dnsmasq restart
wait_until 10 has_answer 53 fb.example
snapshot

$INIT start
same "main: SmartDNS answers on 53" 1.2.3.4 "$(answers 53 sd.example)"
same "main: dnsmasq port is 0" 0 "$(dm port)"
check "main: saved options are in /etc/smartdns" test -f "$ORIG"
same "main: saved noresolv" 0 "$(saved noresolv)"
same "main: saved rebind_protection" 1 "$(saved rebind_protection)"
same "main: saved server" "/corp.example/10.9.9.9#5353" "$(saved server)"
check "main: port was not set, nothing saved for it" test -z "$(saved port)"
same "main: dhcp option added" 6,192.168.1.1 "$(uci -q get dhcp.lan.dhcp_option)"
same "main: dhcp option recorded" 6,192.168.1.1 "$(saved dhcp_option)"
same "main: no option for all networks with only a LAN" "" "$(dm dhcp_option)"
check "main: /etc/config/smartdns holds no saved dnsmasq options" test -z "$(grep -l 'corp.example' /etc/config/smartdns)"

cp "$ORIG" /tmp/orig.first
restarts=$(dnsmasq_restarts)
$INIT restart
$INIT restart
same "main: a restart does not restart dnsmasq" "$restarts" "$(dnsmasq_restarts)"
check "main: saved options survive two restarts" cmp -s "$ORIG" /tmp/orig.first
same "main: still one dhcp option after two restarts" 6,192.168.1.1 "$(uci -q get dhcp.lan.dhcp_option)"
same "main: still port 0" 0 "$(dm port)"

$INIT stop
check "stop: dnsmasq config is back as it was" dhcp_same
check "stop: saved options removed" test ! -e "$ORIG"
check "stop: health check ended" no_health
check "stop: state file removed" test ! -e "$STATE"
same "stop: dnsmasq answers again" 9.9.9.9 "$(wait_until 10 has_answer 53 fb.example; answers 53 fb.example)"

# Another package sets the port to 1053 while we run: we leave it, but still remove our dhcp option.
$INIT start
uci set "$DM.port=1053"
uci commit dhcp
$INIT stop
same "other: changed port stays" 1053 "$(dm port)"
same "other: our dhcp option is removed" "" "$(uci -q get dhcp.lan.dhcp_option)"
check "other: saved options removed" test ! -e "$ORIG"
rollback

# A guest network: dnsmasq names the router as DNS server there too.
cat >> /etc/config/dhcp <<'DHCP'

config dhcp 'guest'
	option interface 'guest'
	option ignore '1'
DHCP
$INIT start
same "guest without DHCP: no option for all networks" "" "$(dm dhcp_option)"
$INIT stop
uci delete dhcp.guest.ignore
uci commit dhcp
cp /tmp/dhcp.show /tmp/dhcp.show.lan
uci show dhcp > /tmp/dhcp.show
$INIT start
$INIT restart
same "guest: one option for all networks" 6,0.0.0.0 "$(dm dhcp_option)"
check "guest: dnsmasq has the option" grep -qx 'dhcp-option=6,0.0.0.0' /var/etc/dnsmasq.conf.*
$INIT stop
check "guest, stop: dnsmasq config is back as it was" dhcp_same
uci add_list "$DM.dhcp_option=6,0.0.0.0"
uci commit dhcp
uci show dhcp > /tmp/dhcp.show
$INIT start
$INIT stop
check "guest, stop: the same option of the user stays" dhcp_same
cp /tmp/dhcp.show.lan /tmp/dhcp.show
rollback

# Undo by switching auto_set_dnsmasq off, by disabling, by removing the package.
$INIT start
sd_set auto_set_dnsmasq 0
uci commit smartdns
$INIT reload
check "auto_set_dnsmasq off: dnsmasq config is back" dhcp_same
check "auto_set_dnsmasq off: no health check any more" no_health
sd_set auto_set_dnsmasq 1
uci commit smartdns
$INIT start
sd_set enabled 0
uci commit smartdns
$INIT reload
check "disabled: dnsmasq config is back" dhcp_same
check "disabled: no health check" no_health
sd_set enabled 1
uci commit smartdns
$INIT enable
$INIT start
sh /usr/lib/opkg/info/smartdns.prerm remove
check "package removal: dnsmasq config is back" dhcp_same
check "package removal: no health check" no_health
check "package removal: service no longer enabled" eval '! $INIT enabled'
