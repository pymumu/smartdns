# A hung SmartDNS (SIGSTOP), port 5353 (dnsmasq forwards).
setup 5353
foreign_smartdns
snapshot
start_working
same "start: dnsmasq forwards" 127.0.0.1#5353 "$(dm server)"
pid=$(sd_pid)
restarts=$(dnsmasq_restarts)
hang_smartdns
t0=$(date +%s)
check "hung: fallback" wait_state 60 fallback
same "hung: the LuCI status says so" fallback "$(/usr/libexec/smartdns-status | cut -d' ' -f1)"
# SIGTERM does nothing to a stopped process and procd would wait term_timeout (60 s): it must be killed
check "hung: fallback does not wait for term_timeout" test "$(( $(date +%s) - t0 ))" -lt 45
check "hung: SmartDNS is gone" eval '! alive "$pid"'
check "hung: no SmartDNS instance" test -z "$(sd_pid)"
check "fallback: dnsmasq config is back" dhcp_same
same "fallback: dnsmasq answers again" 9.9.9.9 "$(wait_until 10 has_answer 53 fb.example; answers 53 fb.example)"
same "fallback: dnsmasq restarted once" 1 "$(( $(dnsmasq_restarts) - restarts ))"
check "fallback: the other SmartDNS is untouched" alive "$foreign"
check "fallback: health check keeps running" test -n "$(health_pid)"
$INIT stop
check "stop: health check ended" no_health
check "stop: state file removed" test ! -e "$STATE"
kill "$foreign"
