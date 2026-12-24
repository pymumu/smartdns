# A retry that answers and stays healthy for a minute resets the wait to 60 s.
setup 5353
start_working
hang_smartdns
check "first failure: fallback" wait_state 60 fallback
f1=$(since)
check "first retry: SmartDNS started again" wait_until 100 has_sd
check "first retry: SmartDNS answers" wait_state 30 working
sleep 70
hang_smartdns
check "second failure: fallback" wait_state 60 fallback
f2=$(since)
check "second retry: SmartDNS started again" wait_until 100 has_sd
r2=$(date +%s)
check "second retry about 60 s after the fallback, not 120 s" test "$((r2 - f2))" -ge 55 -a "$((r2 - f2))" -le 75
$INIT stop
