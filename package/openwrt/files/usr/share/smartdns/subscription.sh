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

# Domain lists downloaded by URL: the block-subscription sections and the domain_url of resolution groups.
#   fetch [new]   download and convert; succeeds when a list changed. new: only lists that are missing or whose URL changed
#   apply [new]   fetch, then reload SmartDNS when a list changed
#   update        apply in the background
# Per section id, in /etc/smartdns/subscription:
#   <id>.list     the blocked (or grouped) domains, one per line
#   <id>.allow    the exceptions of the list
#   <id>.status   "<domains> <time of the last good download> <failure of the last one or -> <URL>"

. /lib/functions.sh

DIR="/etc/smartdns/subscription"
UPDATING="/var/run/smartdns.updating"
LOCK="/var/run/smartdns.subscription.lock"

# Plain domain lists, hosts files and AdGuard rules. Only rules for whole domains are taken. Prints their number,
# exits 2 for an HTML page.
CONVERT='
function take(domain, file) {
	domain = tolower(domain)
	sub(/\.$/, "", domain)
	if (domain !~ /^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/ || domain ~ /^[0-9.]+$/ ||
		domain ~ /^(localhost|localhost\.localdomain|local|broadcasthost|ip6-.*)$/)
		return
	print domain > file
	# the exceptions of a list are not counted: an exception alone does not make a list
	if (file == block)
		count++
}
# "domain^", with no modifier that narrows the rule
function adguard(rule, file,    at) {
	at = index(rule, "$")
	if (at) {
		if (substr(rule, at + 1) !~ /^(important|all)(,(important|all))*$/)
			return
		rule = substr(rule, 1, at - 1)
	}
	if (sub(/\^$/, "", rule))
		take(rule, file)
}
{ sub(/\r$/, ""); sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "") }
/^$/ || /^[!#[]/ { next }
/^</ {
	if (tolower($0) ~ /^<(!doctype|html|head|\?xml)/) { html = 1; exit }
	next
}
/^@@\|\|/ { adguard(substr($0, 5), allow); next }
/^\|\|/ { adguard(substr($0, 3), block); next }
NF > 1 && ($1 == "0.0.0.0" || $1 == "127.0.0.1" || $1 == "::" || $1 == "::1") {
	for (i = 2; i <= NF && $i !~ /^#/; i++)
		take($i, block)
	next
}
{
	sub(/[ \t]+#.*$/, "")
	if (NF == 1 && index($0, "."))
		take($0, block)
}
END {
	if (html)
		exit 2
	print count + 0
}'

# fetch_list <section id> <URL>
fetch_list()
{
	local id="$1" url="$2"
	local tmp="$DIR/.$1" count="0" good="0" old_count="0" old_time="0" old_url="" error="-" part ret

	[ ! -f "$DIR/$id.status" ] || read -r old_count old_time _ old_url < "$DIR/$id.status"
	[ "$NEW_ONLY" != "1" ] || [ "$url" != "$old_url" ] || [ ! -f "$DIR/$id.list" ] || return

	echo "$id" > "$UPDATING"
	case "$url" in
	http://* | https://*)
		rm -f "$tmp".*
		: > "$tmp.list"
		: > "$tmp.allow"
		count="$({ wget -q -T 60 -O - "$url" || : > "$tmp.failed"; } | awk -v block="$tmp.list" -v allow="$tmp.allow" "$CONVERT")"
		ret=$?
		if [ "$ret" = 2 ]; then
			error="html"
		elif [ "$ret" != 0 ] || [ -e "$tmp.failed" ]; then
			error="download"
		elif [ "$count" = 0 ]; then
			error="empty"
		fi
		;;
	*)
		error="url"
		;;
	esac

	if [ "$error" = "-" ]; then
		for part in list allow; do
			cmp -s "$tmp.$part" "$DIR/$id.$part" && continue
			mv "$tmp.$part" "$DIR/$id.$part" && CHANGED="1"
		done
		old_count="$count"
		old_time="$(date +%s)"
	else
		logger -t smartdns "cannot update the list of $id ($error), the old one stays"
	fi
	rm -f "$tmp".*
	echo "$old_count $old_time $error $url" > "$DIR/$id.status"
}

# block_source and group_source: note the section in WANTED, then download it when it is enabled
block_source()
{
	local section="$1" url enabled

	config_get url "$section" "url" ""
	config_get_bool enabled "$section" "enabled" "1"
	[ -n "$url" ] || return
	WANTED="$WANTED $section "
	[ "$enabled" != "1" ] || [ "$SERVICE_ENABLED" != "1" ] || fetch_list "$section" "$url"
}

group_source()
{
	local section="$1" url match enabled

	config_get url "$section" "domain_url" ""
	config_get match "$section" "match" "client"
	config_get_bool enabled "$section" "enabled" "0"
	[ -n "$url" ] && [ "$match" = "domain" ] || return
	WANTED="$WANTED $section "
	[ "$enabled" != "1" ] || [ "$SERVICE_ENABLED" != "1" ] || fetch_list "$section" "$url"
}

main_section()
{
	config_get_bool SERVICE_ENABLED "$1" "enabled" "0"
}

# succeeds when a list changed
fetch()
{
	local file name

	NEW_ONLY="0"
	[ "$1" != "new" ] || NEW_ONLY="1"
	CHANGED="0"
	WANTED=""
	SERVICE_ENABLED="0"

	# one download at a time, each run reads the configuration as it is then
	exec 9> "$LOCK"
	flock 9
	mkdir -p "$DIR"
	config_load "smartdns"
	config_foreach main_section "smartdns"
	config_foreach block_source "block-subscription"
	config_foreach group_source "client-rule"

	# a removed subscription takes its files with it
	for file in "$DIR"/*; do
		[ -e "$file" ] || continue
		name="${file##*/}"
		case "$WANTED" in
		*" ${name%%.*} "*) ;;
		*) rm -f "$file" ;;
		esac
	done
	rm -f "$UPDATING"
	exec 9>&-
	[ "$CHANGED" = "1" ]
}

case "$1" in
fetch)
	fetch "$2"
	;;
apply)
	# a stopped service is not started by a download
	fetch "$2" && [ -n "$(ubus call service list '{"name":"smartdns"}' | jsonfilter -e '@.smartdns.instances.smartdns.pid')" ] &&
		/etc/init.d/smartdns reload
	;;
update)
	"$0" apply < /dev/null > /dev/null 2>&1 &
	;;
*)
	echo "Usage: $0 fetch|apply [new] | update"
	exit 1
	;;
esac
