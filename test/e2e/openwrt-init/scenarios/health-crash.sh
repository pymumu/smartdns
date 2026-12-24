# Before the first answer a missing process is a failure. SmartDNS exits on a bad log-level;
# procd gives up, the fallback follows, and the retry works once the config is fixed.
setup 53
snapshot
printf 'address /sd.example/1.2.3.4\nlog-level bogus\n' > /etc/smartdns/custom.conf
export respawn_timeout=1 respawn_retry=2
$INIT start
unset respawn_timeout respawn_retry
check "bad config: SmartDNS exits and procd gives up" wait_until 30 eval '[ -z "$(sd_pid)" ]'
check "bad config: fallback" wait_state 60 fallback
f1=$(since)
check "fallback: dnsmasq config is back" dhcp_same
same "fallback: dnsmasq answers" 9.9.9.9 "$(wait_until 10 has_answer 53 fb.example; answers 53 fb.example)"
printf 'address /sd.example/1.2.3.4\n' > /etc/smartdns/custom.conf
check "fixed: retry brings SmartDNS back" wait_state 100 working
check "fixed: about a minute after the fallback" test "$(( $(since) - f1 ))" -ge 55
same "fixed: takeover applied again" 0 "$(dm port)"
$INIT stop
