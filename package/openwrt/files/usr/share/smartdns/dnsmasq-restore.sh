# Copyright (C) 2018-2026 Ruilin Peng (Nick) <pymumu@gmail.com>.

# smartdns is free software under the GPLv3 (or later).
# Distributed without any warranty; see the license for details.
# Full license: http://www.gnu.org/licenses/

# Undo the dnsmasq takeover of SmartDNS. Sourced by /etc/init.d/smartdns, and copied into the one-time script
# for a boot without SmartDNS (write_boot_restore).

SMARTDNS_CONF_DIR="/etc/smartdns"
# uci package $SMARTDNS_CONF_DIR/dnsmasq_original: the dnsmasq options as they were before the takeover
SMARTDNS_ORIG_PKG="dnsmasq_original"
SMARTDNS_ORIG="$SMARTDNS_CONF_DIR/$SMARTDNS_ORIG_PKG"
DNSMASQ="dhcp.@dnsmasq[0]"
SMARTDNS_BOOT_RESTORE="/etc/uci-defaults/90-smartdns-dnsmasq"

orig_uci()
{
	uci -c "$SMARTDNS_CONF_DIR" -q "$@"
}

# Commit the restored options, then remove the saved ones ($1). Each step is on the disk before the next: after a
# power cut in between, the next stop or boot restores again.
commit_restored()
{
	uci commit dhcp
	sync
	rm -f "$1"
}

# Put a dnsmasq option back, unless it no longer has the value we set ($2).
# Without saved options the takeover is from an older version: use its defaults ($3).
restore_dnsmasq()
{
	local opt="$1" ours="$2" dflt="$3" verb="set" v

	[ "$(uci -q get "$DNSMASQ.$opt")" = "$ours" ] || return
	uci -q delete "$DNSMASQ.$opt"
	[ -e "$SMARTDNS_ORIG" ] || {
		[ -z "$dflt" ] || uci -q set "$DNSMASQ.$opt=$dflt"
		return
	}
	[ "$opt" = "server" ] && verb="add_list"
	eval "set -- $(orig_uci show "$SMARTDNS_ORIG_PKG.saved.$opt" | sed 's/^[^=]*=//')"
	for v; do
		uci -q "$verb" "$DNSMASQ.$opt=$v"
	done
}

stop_forward_dnsmasq()
{
	local OLD_PORT="$1"
	local norestart="$2"
	local defer_restart="$3"
	addr="127.0.0.1#$OLD_PORT"
	if [ -e "$SMARTDNS_ORIG" ]; then
		restore_dnsmasq server "$addr"
	else
		# a takeover of an older version: servers of the user may stand beside ours, they stay
		uci -q get "$DNSMASQ.server" | tr ' ' '\n' | grep -Fqx "$addr" || return
		uci -q del_list "$DNSMASQ.server=$addr"
	fi

	restore_dnsmasq noresolv 1
	restore_dnsmasq rebind_protection 0 1
	restore_dnsmasq domainneeded 0 1
	commit_restored "$SMARTDNS_ORIG"
	[ "$norestart" != "1" ] && restart_dnsmasq "$defer_restart"
}

stop_main_dns()
{
	local norestart="$1"
	local dhcp_option dhcp_option_all
	dnsmasq_port="$(uci -q get dhcp.@dnsmasq[0].port)"
	redir_dns="$(uci -q get dhcp.@dnsmasq[0].old_dns_redirect)"
	[ -e "$SMARTDNS_ORIG" ] || [ "$dnsmasq_port" = "0" ] || return

	if [ -e "$SMARTDNS_ORIG" ]; then
		dhcp_option="$(orig_uci get "$SMARTDNS_ORIG_PKG.saved.dhcp_option")"
		dhcp_option_all="$(orig_uci get "$SMARTDNS_ORIG_PKG.saved.dhcp_option_all")"
	else
		dhcp_option="6,$(uci -q get network.lan.ipaddr | sed 's/\/.*//g')"
	fi

	uci_batch=""
	[ "$redir_dns" = "1" ] && [ "$dnsmasq_port" = "0" ] && {
		uci_batch="$uci_batch set dhcp.@dnsmasq[0].dns_redirect=1\n"
		uci_batch="$uci_batch delete dhcp.@dnsmasq[0].old_dns_redirect\n"
	}
	[ -z "$dhcp_option" ] || uci_batch="$uci_batch del_list dhcp.lan.dhcp_option=\"$dhcp_option\"\n"
	[ -z "$dhcp_option_all" ] || uci_batch="$uci_batch del_list $DNSMASQ.dhcp_option=\"$dhcp_option_all\"\n"
	echo -e "$uci_batch" | uci batch -q -
	restore_dnsmasq port 0
	commit_restored "$SMARTDNS_ORIG"
	[ "$norestart" != "1" ] && /etc/init.d/dnsmasq restart
}

# Undo what is still taken over, for a boot without SmartDNS. dnsmasq is not running yet, so it is not restarted.
# Without saved options nothing is changed: SmartDNS was not in charge of dnsmasq.
restore_takeover()
{
	local port

	[ -e "$SMARTDNS_ORIG" ] || return 0
	# the old port tells the kind of takeover, as in the init script
	port="$(uci -q get smartdns.@smartdns[0].old_port)"
	if [ "$port" = 53 ]; then stop_main_dns 1; else stop_forward_dnsmasq "$port" 1; fi
}

taken_over()
{
	[ -e "$SMARTDNS_ORIG" ]
}

# The one-time script: OpenWrt runs it at the next boot, before dnsmasq starts, and removes it. It gives DNS back,
# unless SmartDNS starts at that boot.
write_boot_restore()
{
	(
		echo '/etc/init.d/smartdns enabled 2> /dev/null && exit 0'
		cat /usr/share/smartdns/dnsmasq-restore.sh
		echo 'restore_takeover'
		echo 'exit 0'
	) > "$SMARTDNS_BOOT_RESTORE" 2> /dev/null || {
		rm -f "$SMARTDNS_BOOT_RESTORE"
		return 1
	}
	# a power cut may follow at once: an empty script would be run and removed
	sync
}
