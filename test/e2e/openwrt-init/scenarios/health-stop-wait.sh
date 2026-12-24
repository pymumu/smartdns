# A stop while the health check waits for its retry ends it, and nothing is applied again later.
setup 5353
snapshot
start_working
hang_smartdns
check "fallback" wait_state 60 fallback
sleep 10
$INIT stop
check "stop: health check ended" no_health
sleep 75
check "after the retry time: no SmartDNS" test -z "$(sd_pid)"
check "after the retry time: no health check" no_health
check "after the retry time: dnsmasq config is as it was" dhcp_same
check "after the retry time: nothing saved" test ! -e "$ORIG"
check "after the retry time: no state file" test ! -e "$STATE"
check "after the retry time: nothing listens on 5353" eval '! up 5353'
