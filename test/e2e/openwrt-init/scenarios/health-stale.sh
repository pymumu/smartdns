# The health check decided on a fallback, but waits for the service lock behind a reload that replaces the
# hung process: after taking the lock it must see the new process and leave it alone.
# (A respawn by procd stands in for the reload: the pid changes while the lock is held elsewhere.)
setup 5353
snapshot
start_working
( exec 9> /var/lock/procd_smartdns.lock; flock 9; sleep 42 ) &
sleep 1
old=$(sd_pid)
hang_smartdns
# 3 misses in a row take 15 to 20 s; the health check is now stuck on the lock
sleep 28
check "waiting for the lock: still no fallback" eval '! is_state fallback'
kill -9 "$old"
replaced() { [ -n "$(sd_pid)" ] && [ "$(sd_pid)" != "$old" ]; }
check "the process was replaced" wait_until 20 replaced
wait_until 20 has_answer 5353 sd.example
new=$(sd_pid)
# the lock is released after about 42 s
sleep 30
same "after the lock: the new process still runs" "$new" "$(sd_pid)"
check "after the lock: no fallback" eval '! is_state fallback'
same "after the lock: takeover still active" 127.0.0.1#5353 "$(dm server)"
check "after the lock: SmartDNS answers" wait_state 20 working
$INIT stop
