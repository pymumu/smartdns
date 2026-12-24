# A killed SmartDNS, port 53.
# procd respawns a killed SmartDNS; only after it gives up (retry exhausted) is there no process.
setup 53
foreign_smartdns
snapshot
export respawn_timeout=1 respawn_retry=2
$INIT start
check "start: SmartDNS answers" wait_state 25 working
unset respawn_timeout respawn_retry
# the start itself writes the old_* options; from here on nothing may change the file
md5sum /etc/config/smartdns > /tmp/smartdns.md5
check "start: health check runs" test -n "$(health_pid)"
check "start: took over" test "$(dm port)" = 0

# kill it until procd gives up
n=0
while [ -n "$(sd_pid)" ] && [ "$n" -lt 8 ]; do
	kill -9 "$(sd_pid)"
	n=$((n + 1))
	sleep 3
done
check "killed: procd gave up" test -z "$(sd_pid)"
restarts=$(dnsmasq_restarts)
check "killed: fallback within a minute" wait_state 60 fallback
since=$(read -r _ s < $STATE; echo $s)
check "fallback: state file has the time" test "$since" -ge "$(( $(date +%s) - 60 ))"
check "fallback: dnsmasq config is back" dhcp_same
check "fallback: saved options removed" test ! -e "$ORIG"
same "fallback: dnsmasq answers again" 9.9.9.9 "$(wait_until 10 has_answer 53 fb.example; answers 53 fb.example)"
same "fallback: dnsmasq restarted once" 1 "$(( $(dnsmasq_restarts) - restarts ))"
check "fallback: the other SmartDNS is untouched" alive "$foreign"
check "fallback: other SmartDNS still answers" up 5599
check "fallback: health check keeps running" test -n "$(health_pid)"
check "fallback: /etc/config/smartdns not written" md5sum -cs /tmp/smartdns.md5

# The retry starts SmartDNS again after 60 seconds and takes over again.
check "retry: SmartDNS answers again" wait_state 100 working
now_since=$(read -r _ s < $STATE; echo $s)
check "retry: about a minute after the fallback" test "$((now_since - since))" -ge 55
same "retry: takeover applied again" 0 "$(dm port)"
check "retry: originals saved again" test -f "$ORIG"
check "retry: /etc/config/smartdns unchanged" md5sum -cs /tmp/smartdns.md5
$INIT stop
check "stop: dnsmasq config is back" dhcp_same
check "stop: the other SmartDNS is untouched" alive "$foreign"
kill "$foreign"
