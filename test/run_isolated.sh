#!/bin/sh
# Run the C test suite in a private network namespace (rootless) so fixed test
# ports can never collide with sockets of other processes on the host, e.g. a
# running smartdns whose ephemeral upstream port happens to equal a test port.
# Usage: test/run_isolated.sh [gtest args...]
cd "$(dirname "$0")" || exit 1
# Tests that need a non-loopback address (GetAvailableIPAddresses) get a dummy
# interface with one IPv4 and one IPv6 address; default routes over it make
# unreachable targets time out (silently dropped) as on a real network.
# A /tmp of its own: parallel runs would delete each other's generated certificate.
exec unshare -Urnm sh -c 'mount -t tmpfs tmpfs /tmp && ip link set lo up &&
	ip link add sdtest0 type dummy && ip link set sdtest0 up &&
	ip addr add 10.199.0.1/24 dev sdtest0 && ip -6 addr add fd99:5d75::1/64 dev sdtest0 nodad &&
	ip route add default dev sdtest0 && ip -6 route add default dev sdtest0 &&
	exec ./test.bin "$@"' run_isolated "$@"
