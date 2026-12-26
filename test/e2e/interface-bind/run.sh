#!/usr/bin/env bash
#
# Copyright (C) 2018-2026 Ruilin Peng (Nick) <pymumu@gmail.com>.
#
# smartdns is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# smartdns is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

# Listeners bound to an interface that appears late and is created again, as on
# a router whose DNS service starts before its network.
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "${SMARTDNS_TEST_NETNS:-}" != 1 ]]; then
    exec env SMARTDNS_TEST_NETNS=1 unshare -Urnm sh -c \
        'mount -t tmpfs tmpfs /run && ip link set lo up && exec bash "$@"' run "$0" "$@"
fi
BIN="${SMARTDNS_BIN:-$DIR/../../../src/smartdns}"
TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/sdns-ifbind.XXXXXX")
SD_PID=""

cleanup() {
    local status=$?
    if [[ -n "$SD_PID" ]]; then
        kill "$SD_PID" 2>/dev/null || true
        wait "$SD_PID" 2>/dev/null || true
    fi
    if (( status != 0 )); then
        tail -n 40 "$TMP_DIR/log" >&2 || true
    fi
    ip netns del ib-cli 2>/dev/null || true
    rm -rf "$TMP_DIR"
    return $status
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() {
    printf 'FAIL: %s\n' "$*" >&2
    exit 1
}
cli() { ip netns exec ib-cli "$@"; }

# The client behind the interface; new devices every time, as a reload does it.
create_lan() {
    ip link add lan0 type veth peer name c0 netns ib-cli
    ip link set lan0 up
    ip -n ib-cli link set c0 up
    ip -n ib-cli addr add 192.168.5.2/24 dev c0
    ip -n ib-cli -6 addr add fd00:5::2/64 dev c0 nodad
}

address_lan() {
    ip addr replace 192.168.5.1/24 dev lan0
    ip -6 addr replace fd00:5::1/64 dev lan0 nodad
}

# query ARGS...; prints the answer, nothing while there is none.
query() {
    cli dig +short +tries=1 +time=1 "$@" name.test A 2>/dev/null | grep -v '^;' || true
}

# The listeners bound to every address, over IPv4 and IPv6.
query_any() {
    echo "udp=$(query @192.168.5.1) udp6=$(query @fd00:5::1) tcp=$(query +tcp @192.168.5.1)" \
        "dot=$(query +tls -p 853 @192.168.5.1) doh=$(query +https -p 443 @192.168.5.1)"
}
ANY_OK="udp=192.0.2.9 udp6=192.0.2.9 tcp=192.0.2.9 dot=192.0.2.9 doh=192.0.2.9"

# wait_for WHAT EXPECTED COMMAND...: within two seconds.
wait_for() {
    local what="$1" expected="$2" start got
    shift 2
    start=$(date +%s%N)
    until got=$("$@") && [[ "$got" == "$expected" ]]; do
        (( ($(date +%s%N) - start) / 1000000 < 2000 )) || fail "$what: $got"
        sleep 0.1
    done
    echo "   $what: open after $(( ($(date +%s%N) - start) / 1000000 )) ms"
}

command -v dig >/dev/null || fail "dig is required"
ip netns add ib-cli
ip -n ib-cli link set lo up
cat > "$TMP_DIR/conf" <<CONF
bind [::]:53@lan0
bind-tcp [::]:53@lan0
bind-tls [::]:853@lan0
bind-https [::]:443@lan0
bind 192.168.5.1:5353@lan0
address /name.test/192.0.2.9
server 127.0.0.1:1
speed-check-mode none
data-dir $TMP_DIR
cache-persist no
log-level info
log-file $TMP_DIR/log
log-num 1
CONF
"$BIN" -f -p "$TMP_DIR/pid" -c "$TMP_DIR/conf" > "$TMP_DIR/out" 2>&1 &
SD_PID=$!
sleep 1

echo "-- the interface is missing: the daemon waits"
kill -0 "$SD_PID" 2>/dev/null || fail "the daemon stopped: $(cat "$TMP_DIR/out")"

echo "-- the interface appears, then its address"
create_lan
sleep 0.5
address_lan
wait_for "every address" "$ANY_OK" query_any
wait_for "one address" 192.0.2.9 query -p 5353 @192.168.5.1

echo "-- the address is removed and set again"
ip addr del 192.168.5.1/24 dev lan0
sleep 0.5
address_lan
wait_for "every address" "$ANY_OK" query_any
wait_for "one address" 192.0.2.9 query -p 5353 @192.168.5.1

echo "-- the interface is deleted and created again"
ip link del lan0
sleep 0.5
create_lan
address_lan
wait_for "every address" "$ANY_OK" query_any
wait_for "one address" 192.0.2.9 query -p 5353 @192.168.5.1

echo "-- deleted and created again at once"
ip link del lan0
create_lan
address_lan
wait_for "every address" "$ANY_OK" query_any

kill -0 "$SD_PID" 2>/dev/null || fail "the daemon stopped"
echo "PASS: interface bind"
