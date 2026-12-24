# The health check's retry and a user stop race for the service lock; whoever wins, the stop has the last word.
setup 5353
snapshot
start_working
hang_smartdns
check "fallback" wait_state 60 fallback
f1=$(since)
# hold the lock across the retry time (60 s after the fallback)
sleep $((f1 + 50 - $(date +%s)))
( exec 9> /var/lock/procd_smartdns.lock; flock 9; sleep 28 ) &
sleep $((f1 + 64 - $(date +%s)))
$INIT stop &
stop_pid=$!
sleep $((f1 + 80 - $(date +%s)))
wait "$stop_pid"
sleep 12
check "after the race: no SmartDNS" test -z "$(sd_pid)"
check "after the race: no health check" no_health
check "after the race: dnsmasq config is as it was" dhcp_same
check "after the race: nothing saved" test ! -e "$ORIG"
check "after the race: no state file" test ! -e "$STATE"
check "after the race: nothing listens on 5353" eval '! up 5353'
