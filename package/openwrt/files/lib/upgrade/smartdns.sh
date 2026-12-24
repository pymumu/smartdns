# Copyright (C) 2018-2026 Ruilin Peng (Nick) <pymumu@gmail.com>.

# smartdns is free software under the GPLv3 (or later).
# Distributed without any warranty; see the license for details.
# Full license: http://www.gnu.org/licenses/

# System backup of the SmartDNS settings database. sysupgrade sources this file
# and calls the hook below with the file that lists what the archive will hold.
# keep.d keeps all of /etc/smartdns; the live database and the logs are taken
# out of that list, and a copy of the settings database is put in. The plugin
# puts the copy in place at its next start. The database is not in WAL mode,
# so the plain file holds everything, a password included.
#
# While SmartDNS takes over dnsmasq (/etc/smartdns/dnsmasq_original exists), the backup also holds a one-time
# script. If the firmware is flashed and SmartDNS does not start with it, the script gives the options back at
# the first boot, so the router has DNS.

SMARTDNS_BACKUP_SKIP="smartdns.db smartdns.db-journal smartdns.db-wal smartdns.db-shm smartdns.db.new
	smartdns-log.db smartdns-log.db-journal smartdns-log.db-wal smartdns-log.db-shm
	smartdns.db.system-backup smartdns.db.system-backup.local smartdns.db.system-backup.unusable"
SMARTDNS_BACKUP_DNSMASQ_SAVED="/etc/smartdns/dnsmasq_original"
SMARTDNS_BACKUP_DNSMASQ_RESTORE="/usr/share/smartdns/dnsmasq-restore.sh"
SMARTDNS_BACKUP_DNSMASQ_SCRIPT="/etc/uci-defaults/90-smartdns-dnsmasq"
smartdns_backup_copies=""
smartdns_backup_script_made=""

# Copies and marks are deleted when sysupgrade ends, the copy first.
smartdns_backup_cleanup() {
	local copy

	for copy in $smartdns_backup_copies; do
		rm -f "$copy"
		rm -f "$copy.local"
	done
	[ -z "$smartdns_backup_script_made" ] || rm -f "$SMARTDNS_BACKUP_DNSMASQ_SCRIPT"
}

# smartdns_backup_dnsmasq <list>: add the one-time script to the list; it is made unless the backup only lists
smartdns_backup_dnsmasq() {
	local list="$1"

	[ -e "$SMARTDNS_BACKUP_DNSMASQ_SAVED" ] || return 0
	if [ "${CONF_BACKUP_LIST:-0}" != 1 ]; then
		# one that waits for the next boot of this system stays when sysupgrade ends
		[ -e "$SMARTDNS_BACKUP_DNSMASQ_SCRIPT" ] || smartdns_backup_script_made=1
		(. "$SMARTDNS_BACKUP_DNSMASQ_RESTORE" && write_boot_restore) || {
			# stdout may be the archive
			echo "smartdns: cannot write $SMARTDNS_BACKUP_DNSMASQ_SCRIPT, it is left out of the backup" >&2
			return 0
		}
	fi
	echo "$SMARTDNS_BACKUP_DNSMASQ_SCRIPT" >> "$list"
}

# smartdns_backup_copy <database>: the mark exists while the copy is made
smartdns_backup_copy() {
	local db="$1"
	local copy="$1.system-backup"

	rm -f "$copy"
	rm -f "$copy.local"
	smartdns_backup_copies="$smartdns_backup_copies $copy"
	# not `: >`: a failing redirection of a special built-in ends the shell, and sysupgrade with it
	touch "$copy.local" > /dev/null 2>&1 || return 1
	( umask 077; cp "$db" "$copy" ) > /dev/null 2>&1
}

# $1 is the list of files sysupgrade will archive, one absolute path per line.
smartdns_backup_conffiles() {
	local list="$1"
	local dirs="/etc/smartdns"
	local dbs db ui_dir

	dbs="$(grep '/smartdns\.db$' "$list")"
	ui_dir="$(uci -q get 'smartdns.@smartdns[0].ui_data_dir' 2> /dev/null)"
	ui_dir="${ui_dir%/}"
	case "$ui_dir" in
	/etc/smartdns | /etc/smartdns/* | "") ;;
	/etc/*)
		[ -f "$ui_dir/smartdns.db" ] && dbs="$dbs
$ui_dir/smartdns.db"
		;;
	esac
	for db in $dbs; do
		dirs="$dirs ${db%/*}"
	done

	awk -v dirs="$dirs" -v skip="$SMARTDNS_BACKUP_SKIP" '
		BEGIN {
			n = split(dirs, dir, " ")
			split(skip, names, " ")
			for (i in names)
				skipped[names[i]] = 1
		}
		{
			base = $0
			sub(/.*\//, "", base)
			for (i = 1; i <= n; i++) {
				prefix = dir[i] "/"
				if (substr($0, 1, length(prefix)) == prefix && base in skipped)
					next
			}
			print
		}' "$list" > "$list.smartdns" && mv "$list.smartdns" "$list"
	rm -f "$list.smartdns"

	# sysupgrade -l only lists, it makes no copy.
	if [ "${CONF_BACKUP_LIST:-0}" != 1 ] && { [ -n "$dbs" ] || [ -e "$SMARTDNS_BACKUP_DNSMASQ_SAVED" ]; }; then
		trap smartdns_backup_cleanup EXIT
		trap 'exit 1' HUP INT QUIT TERM
	fi
	for db in $(echo "$dbs" | sort -u); do
		[ -f "$db" ] || continue
		if [ "${CONF_BACKUP_LIST:-0}" = 1 ] || smartdns_backup_copy "$db"; then
			echo "$db.system-backup" >> "$list"
		else
			rm -f "$db.system-backup"
			rm -f "$db.system-backup.local"
			# stdout may be the archive
			echo "smartdns: cannot copy $db, it is left out of the backup" >&2
		fi
	done
	smartdns_backup_dnsmasq "$list"
	return 0
}

sysupgrade_init_conffiles="${sysupgrade_init_conffiles:-} smartdns_backup_conffiles"
