# The nslookup of OpenWrt 21.02 has no -type and takes a port only as address#port. The health check must still tell a
# SmartDNS that answers, also without a working upstream, from one that is hung.
mkdir -p /opt/real
ln -s /bin/busybox /opt/real/nslookup
rm /usr/bin/nslookup
cat > /usr/bin/nslookup <<'SH'
#!/bin/sh
[ $# -gt 0 ] || { echo "Usage: nslookup HOST [DNS_SERVER]" >&2; exit 1; }
case "$1" in -*) echo "nslookup: invalid number '${1#-t}'" >&2; exit 1 ;; esac
case "$2" in *:*) echo "Invalid NS server address \"$2\": Resource temporarily unavailable" >&2; exit 1 ;; esac
exec /opt/real/nslookup "$1" "$(echo "$2" | tr '#' ':')"
SH
chmod 755 /usr/bin/nslookup
# the helpers of the test keep the real one
nslookup() { /opt/real/nslookup "$@"; }

setup 5353
snapshot
start_working
started=$(since)
sleep 25
same "dead upstream: still working, no fallback in between" "working $started" "$(cat "$STATE")"
pid=$(sd_pid)
hang_smartdns
check "hung: fallback" wait_state 60 fallback
check "hung: SmartDNS is gone" eval '! alive "$pid"'
check "fallback: dnsmasq config is back" dhcp_same
$INIT stop
