# Helpers for the scenarios; sourced inside the chroot by boot.sh. Output is TAP-like.
INIT=/etc/init.d/smartdns
STATE=/var/run/smartdns.state
ORIG=/etc/smartdns/dnsmasq_original
DM="dhcp.@dnsmasq[0]"
fails=0

pass() { echo "ok - $*"; }
fail() { echo "not ok - $*"; fails=$((fails + 1)); }
# check <description> <command...>
check() {
	local desc="$1"
	shift
	if "$@"; then pass "$desc"; else fail "$desc"; fi
}
# same <description> <expected> <actual>
same() {
	if [ "$2" = "$3" ]; then pass "$1"; else fail "$1: expected '$2', got '$3'"; fi
}
finish() {
	echo "# $fails failed"
	[ "$fails" -eq 0 ]
	exit
}

# wait_until <seconds> <command...>
wait_until() {
	local n="$1"
	shift
	while ! "$@"; do
		n=$((n - 1))
		[ "$n" -gt 0 ] || return 1
		sleep 1
	done
}

now() { read -r up _ < /proc/uptime; echo "${up%.*}"; }
dm() { uci -q get "$DM.$1"; }
sd_set() { uci -q set "smartdns.@smartdns[0].$1=$2"; }
sd_pid() { ubus call service list '{"name":"smartdns"}' | jsonfilter -e '@.smartdns.instances.smartdns.pid'; }
health_pid() { ubus call service list '{"name":"smartdns"}' | jsonfilter -e '@.smartdns.instances.health.pid'; }
dnsmasq_pid() { ubus call service list '{"name":"dnsmasq"}' | jsonfilter -e '@.dnsmasq.instances.*.pid'; }
dnsmasq_restarts() { grep -c '^restart$' /tmp/dnsmasq.calls 2>/dev/null; true; }
alive() { [ -n "$1" ] && [ -d "/proc/$1" ] && ! grep -q '^State:.*Z' "/proc/$1/status"; }
# answers <port> <name> [type]: the first address of the answer, empty without one
has_answer() { [ -n "$(answers "$@")" ]; }
has_sd() { [ -n "$(sd_pid)" ]; }
answers() { nslookup -type="${3:-a}" "$2" "127.0.0.1:$1" 2>/dev/null | sed -n '/^Name:/,$s/^Address: *//p' | head -1; }
state_word() { read -r word _ 2>/dev/null < "$STATE" && echo "$word"; }

CONF=/var/etc/smartdns/smartdns.conf

# Install the test's dnsmasq and SmartDNS configuration; $1 is the SmartDNS port.
# dnsmasq answers fb.example itself, SmartDNS answers sd.example without a working upstream.
setup() {
	cat > /etc/config/dhcp <<'DHCP'
config dnsmasq
	option domainneeded '1'
	option rebind_protection '1'
	option leasefile '/tmp/dhcp.leases'
	option resolvfile '/tmp/resolv.conf.d/resolv.conf.auto'
	option nonwildcard '1'
	list address '/fb.example/9.9.9.9'

config dhcp 'lan'
	option interface 'lan'
	option start '100'
	option limit '150'
	option leasetime '12h'
DHCP
	printf 'address /sd.example/1.2.3.4\n' > /etc/smartdns/custom.conf
	# The only upstream is a dead address, like a router whose WAN is down.
	echo 'nameserver 192.0.2.53' > /tmp/resolv.conf.d/resolv.conf.auto
	cat > /etc/config/smartdns <<CONF
config smartdns
	option enabled '1'
	option port '$1'
	option log_level 'error'

config domain-rule
CONF
	/etc/init.d/dnsmasq start
	wait_until 10 has_answer 53 fb.example
}

# snapshot saves /etc/config/dhcp; rollback puts it back and restarts dnsmasq
snapshot() { uci export dhcp > /tmp/dhcp.snapshot; uci show dhcp > /tmp/dhcp.show; }
rollback() {
	uci import dhcp < /tmp/dhcp.snapshot
	uci commit dhcp
	/etc/init.d/dnsmasq restart
	wait_until 10 has_answer 53 fb.example
}
# the options may come back in another order, the values must be the same
dhcp_same() { uci show dhcp | sort > /tmp/dhcp.now; sort /tmp/dhcp.show > /tmp/dhcp.then; cmp -s /tmp/dhcp.then /tmp/dhcp.now; }
saved() { uci -c /etc/smartdns -q get "dnsmasq_original.saved.$1"; }
# The health check instance and process are gone.
no_health() { [ -z "$(health_pid)" ] && ! ps | grep -q '[h]ealthcheck'; }

is_state() { [ "$(state_word)" = "$1" ]; }
wait_state() { wait_until "$1" is_state "$2"; }
# up <port>: something answers DNS there (SmartDNS itself answers "local")
up() { nslookup -type=soa local "127.0.0.1:$1" > /dev/null 2>&1; }
# Another package's SmartDNS (PassWall runs /usr/sbin/smartdns too), outside procd.
foreign_smartdns() {
	printf 'bind :5599\ncache-size 0\n' > /tmp/foreign.conf
	setsid /usr/sbin/smartdns -f -p /tmp/foreign.pid -c /tmp/foreign.conf > /dev/null 2>&1 &
	wait_until 10 up 5599
	foreign=$(cat /tmp/foreign.pid)
}

since() { read -r _ s 2>/dev/null < "$STATE" && echo "$s"; }
hang_smartdns() { kill -STOP "$(sd_pid)"; }
# start_working [env]: start the service and wait for the first answer
start_working() {
	$INIT start
	wait_state 20 working
}
