# A SmartDNS that runs but does not answer yet is still loading, not a failure.
# The process holds itself stopped at its start until released, standing in for a long load.
setup 53
snapshot
sed -i 's|^exec |kill -STOP $$; exec |' /usr/sbin/smartdns
$INIT start
sleep 45
check "loading: SmartDNS process exists" test -n "$(sd_pid)"
check "loading: no fallback" eval '! is_state fallback'
check "loading: no state yet" test ! -e "$STATE"
same "loading: takeover still active" 0 "$(dm port)"
check "loading: nothing answers" eval '! up 53'
kill -CONT "$(sd_pid)"
check "loaded: SmartDNS answers" wait_state 30 working
same "loaded: sd.example" 1.2.3.4 "$(answers 53 sd.example)"
$INIT stop
check "stop: dnsmasq config is back" dhcp_same
