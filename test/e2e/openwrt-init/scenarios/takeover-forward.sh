# On another port: dnsmasq forwards to SmartDNS.
setup 5353
# originals: a server list, domainneeded and rebind_protection set, noresolv not set
uci add_list "$DM.server=/corp.example/10.9.9.9#5353"
uci commit dhcp
/etc/init.d/dnsmasq restart
wait_until 10 has_answer 53 fb.example
snapshot

$INIT start
same "forward: dnsmasq forwards to SmartDNS" 1.2.3.4 "$(answers 53 sd.example)"
same "forward: server" "127.0.0.1#5353" "$(dm server)"
same "forward: noresolv" 1 "$(dm noresolv)"
same "forward: rebind_protection" 0 "$(dm rebind_protection)"
same "forward: domainneeded" 0 "$(dm domainneeded)"
same "forward: dnsmasq still has its port" "" "$(dm port)"
same "forward: saved server" "/corp.example/10.9.9.9#5353" "$(saved server)"
check "forward: noresolv was not set, nothing saved for it" test -z "$(saved noresolv)"
same "forward: saved rebind_protection" 1 "$(saved rebind_protection)"
same "forward: no dhcp option added" "" "$(uci -q get dhcp.lan.dhcp_option)"

cp "$ORIG" /tmp/orig.first
restarts=$(dnsmasq_restarts)
$INIT restart
$INIT restart
same "forward: a restart does not restart dnsmasq" "$restarts" "$(dnsmasq_restarts)"
check "forward: saved options survive two restarts" cmp -s "$ORIG" /tmp/orig.first
same "forward: still forwarding after two restarts" 127.0.0.1#5353 "$(dm server)"

# Port change: the old forwarding is undone, the new one is set, the saved options stay the first ones.
sd_set port 5454
uci commit smartdns
$INIT reload
same "port change: new server" "127.0.0.1#5454" "$(dm server)"
check "port change: saved options are the first ones" cmp -s "$ORIG" /tmp/orig.first
same "port change: forwarding works" 1.2.3.4 "$(answers 53 sd.example)"
sd_set port 5353
uci commit smartdns
$INIT reload

$INIT stop
check "stop: dnsmasq config is back as it was" dhcp_same
check "stop: saved options removed" test ! -e "$ORIG"
check "stop: health check ended" no_health
same "stop: dnsmasq answers again" 9.9.9.9 "$(answers 53 fb.example)"

# Another package changes noresolv and rebind_protection while we run: its values stay, ours are undone.
$INIT start
uci set "$DM.noresolv=0"
uci set "$DM.rebind_protection=1"
uci commit dhcp
$INIT stop
same "other: noresolv stays" 0 "$(dm noresolv)"
same "other: rebind_protection stays" 1 "$(dm rebind_protection)"
same "other: server is back" "/corp.example/10.9.9.9#5353" "$(dm server)"
same "other: domainneeded is back" 1 "$(dm domainneeded)"
rollback

# Another package replaces the server list: it stays, the other options are undone.
$INIT start
uci delete "$DM.server"
uci add_list "$DM.server=8.8.4.4"
uci commit dhcp
$INIT stop
same "other server list: stays" 8.8.4.4 "$(dm server)"
same "other server list: noresolv undone" "" "$(dm noresolv)"
same "other server list: domainneeded undone" 1 "$(dm domainneeded)"
rollback

# Server values with spaces and '#' come back as they were (dnsmasq itself may refuse them).
uci delete "$DM.server"
uci add_list "$DM.server=1.1.1.1#53 two words"
uci add_list "$DM.server=/a.example/9.9.9.9#5300"
uci add_list "$DM.server=it's"
uci commit dhcp
snapshot
$INIT start
same "odd server values: replaced while forwarding" 127.0.0.1#5353 "$(dm server)"
$INIT stop
check "odd server values: restored exactly" dhcp_same
