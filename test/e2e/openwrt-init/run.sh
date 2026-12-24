#!/bin/sh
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

# OpenWrt init script test: the real OpenWrt userland (uci, ubusd, procd, dnsmasq, busybox) from the official
# armsr/armv8 rootfs, chrooted inside rootless namespaces, with the smartdns binary of the build.
# One sandbox per scenario, run in parallel. Usage: run.sh [scenario...]   (default: all in scenarios/)
# Environment: SMARTDNS_BIN (default: src/smartdns), OPENWRT_ROOTFS (rootfs tarball, downloaded when unset),
# J (scenarios at a time, default 4). Exit 77 (skip) when the host is not aarch64 or a tool or file is missing.
set -u
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
base=$(CDPATH= cd -- "$here/../../.." && pwd)
version=25.12.6
name="openwrt-$version-armsr-armv8-rootfs.tar.gz"
sha256=8fcb00eb886d9add37e111a4ec43d47d57aa74742281c6a8f348a7a7ec37edb7
netns="unshare --user --map-root-user --mount --net --pid --fork --kill-child"
skip() { echo "SKIP: $*"; exit 77; }

[ "$(uname -m)" = aarch64 ] || skip 'the armsr/armv8 rootfs runs on aarch64 hosts only'
for tool in unshare tar sha256sum ldd timeout; do
	command -v "$tool" >/dev/null || skip "$tool required"
done
bin="${SMARTDNS_BIN:-$base/src/smartdns}"
[ -x "$bin" ] || skip "smartdns binary $bin missing"
$netns true 2>/dev/null || skip 'unprivileged user namespaces unavailable'

tarball="${OPENWRT_ROOTFS:-${XDG_CACHE_HOME:-$HOME/.cache}/smartdns-test/$name}"
if [ ! -f "$tarball" ]; then
	command -v curl >/dev/null || skip "$tarball missing and curl not available"
	mkdir -p "$(dirname "$tarball")"
	curl -fsSL -o "$tarball.part" "https://downloads.openwrt.org/releases/$version/targets/armsr/armv8/$name" ||
		{ rm -f "$tarball.part"; skip 'rootfs download failed'; }
	mv "$tarball.part" "$tarball"
fi
echo "$sha256  $tarball" | sha256sum -c >/dev/null 2>&1 || { echo "FAIL: sha256 of $tarball differs from the pinned one"; exit 1; }

scenarios="$*"
[ -n "$scenarios" ] || scenarios=$(cd "$here/scenarios" && for f in *.sh; do echo "${f%.sh}"; done)
log=$(mktemp -d "${TMPDIR:-/tmp}/openwrt-init-logs.XXXXXX") || exit 1
trap 'kill $(jobs -p) 2>/dev/null; rm -rf "$log"' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
jobs=${J:-4}
for s in $scenarios; do
	while [ "$(jobs -p | wc -l)" -ge "$jobs" ]; do sleep 1; done
	# the sandbox ends in exec, so its files go into $log and are removed with it
	TMPDIR="$log" timeout 600 $netns sh "$here/sandbox.sh" "$s" "$tarball" "$bin" > "$log/$s.log" 2>&1 &
	echo "$! $s" >> "$log/pids"
done
failed=0
while read -r pid s; do
	wait "$pid"
	status=$?
	echo "=== $s"
	grep -v '^uci: Entry not found$\|^$' "$log/$s.log"
	[ "$status" -eq 0 ] || { echo "FAIL: $s (exit $status)"; failed=1; }
done < "$log/pids"
exit $failed
