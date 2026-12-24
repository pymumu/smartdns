# The retry comes after 60 s, the next one after 120 s when the retried SmartDNS fails again.
setup 5353
start_working
hang_smartdns
check "first failure: fallback" wait_state 60 fallback
f1=$(since)
check "first retry: SmartDNS started again" wait_until 100 has_sd
r1=$(date +%s)
check "first retry about 60 s after the fallback" test "$((r1 - f1))" -ge 55 -a "$((r1 - f1))" -le 75
check "first retry: SmartDNS answers" wait_state 30 working
same "first retry: takeover applied again" 127.0.0.1#5353 "$(dm server)"
hang_smartdns
check "second failure: fallback" wait_state 60 fallback
f2=$(since)
check "second retry: SmartDNS started again" wait_until 200 has_sd
r2=$(date +%s)
check "second retry about 120 s after the fallback" test "$((r2 - f2))" -ge 115 -a "$((r2 - f2))" -le 135
$INIT stop
