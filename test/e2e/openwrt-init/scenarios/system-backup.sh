# System backup: the real sysupgrade runs the hook of /lib/upgrade/smartdns.sh, which puts a copy of the Web UI's
# database into the archive.
SD=/etc/smartdns
DATA=$SD/data
# The state of a router with the Web UI: settings next to files that must stay out, and another package with the same names.
fresh() {
	rm -rf "$SD/data" "$SD/conf.d" /etc/mydata /etc/otherpkg /tmp/ramdata /tmp/*.tgz /tmp/*.err
	mkdir -p "$DATA" "$SD/conf.d" /etc/otherpkg/backups /tmp/ramdata
	for f in smartdns.db smartdns.db-wal smartdns.db-shm smartdns-log.db; do
		echo "$f" > "$DATA/$f"
	done
	echo settings > "$DATA/smartdns.db"
	echo unusable > "$DATA/smartdns.db.system-backup.unusable"
	echo cert > "$DATA/smartdns-root-ca.pem"
	echo rule > "$SD/conf.d/rule.conf"
	echo mine > /etc/otherpkg/backups/mine
	echo /etc/otherpkg/ > /etc/sysupgrade.conf
	uci -q delete smartdns.@smartdns[0].ui_data_dir
	uci -q commit smartdns
}
# a copy that was set aside by the plugin stays where it is, it is only never backed up
copies() { find /etc /tmp/ramdata -name '*.system-backup*' ! -name '*.unusable' 2> /dev/null; }
list() { sysupgrade -l 2> /dev/null; }
in_list() { list | grep -qx "$1"; }
in_archive() { tar -tzf "$1" | grep -qx "${2#/}"; }
member() { tar -xzOf "$1" "${2#/}"; }
none_left() { [ -z "$(copies)" ]; }

stays_out() {
	local what="$1" file="$2"
	check "$what: $file is not backed up" test -z "$(list | grep -x "$file")"
}
keeps() {
	check "$1: $2 is backed up" in_list "$2"
}
common_list() {
	local what="$1"
	keeps "$what" "$SD/custom.conf"
	keeps "$what" "$SD/conf.d/rule.conf"
	keeps "$what" "$DATA/smartdns-root-ca.pem"
	keeps "$what" /etc/otherpkg/backups/mine
	for f in smartdns.db smartdns.db-wal smartdns.db-shm smartdns-log.db; do
		stays_out "$what" "$DATA/$f"
	done
	stays_out "$what" "$DATA/smartdns.db.system-backup.unusable"
}

# list: no copy is made, the list shows where it would be
fresh
common_list "list"
keeps "list" "$DATA/smartdns.db.system-backup"
check "list: no copy and no mark are made" none_left

# archive: the copy is in it, the live files are not
fresh
sysupgrade -b /tmp/a.tgz > /tmp/a.out 2> /tmp/a.err
same "archive: exit status" 0 $?
same "archive: holds the copy of the database" settings "$(member /tmp/a.tgz "$DATA/smartdns.db.system-backup")"
for f in smartdns.db smartdns.db-wal smartdns.db-shm smartdns-log.db smartdns.db.system-backup.local smartdns.db.system-backup.unusable; do
	check "archive: without $f" test -z "$(tar -tzf /tmp/a.tgz | grep -x "${DATA#/}/$f")"
done
check "archive: with custom.conf" in_archive /tmp/a.tgz "$SD/custom.conf"
check "archive: with the other package's backups/" in_archive /tmp/a.tgz /etc/otherpkg/backups/mine
check "archive: copy and mark are gone afterwards" none_left
check "archive: the live database is untouched" test "$(cat "$DATA/smartdns.db")" = settings
same "archive: a copy set aside earlier is untouched" unusable "$(cat "$DATA/smartdns.db.system-backup.unusable")"
check "archive: no takeover, no one-time script" test -z "$(tar -tzf /tmp/a.tgz | grep uci-defaults/90-smartdns)"

# stdout is the archive
fresh
sysupgrade -b - > /tmp/s.tgz 2> /tmp/s.err
same "stdout archive: exit status" 0 $?
check "stdout archive: is a clean archive" gzip -t /tmp/s.tgz
check "stdout archive: holds the copy" in_archive /tmp/s.tgz "$DATA/smartdns.db.system-backup"
same "stdout archive: nothing on stderr either" "" "$(cat /tmp/s.err)"
check "stdout archive: copy and mark are gone afterwards" none_left

# only the owner may read the copy
fresh
. /lib/upgrade/smartdns.sh
smartdns_backup_copy "$DATA/smartdns.db"
check "copy: mode 600" test -n "$(find "$DATA/smartdns.db.system-backup" -type f -perm 600)"
rm -f "$DATA"/smartdns.db.system-backup*

# no Web UI: no database, nothing is made
fresh
rm -f "$DATA/smartdns.db"
sysupgrade -b /tmp/a.tgz 2> /tmp/a.err
same "no UI: exit status" 0 $?
same "no UI: nothing from SmartDNS on stderr" 0 "$(grep -c smartdns /tmp/a.err)"
check "no UI: no copy in the archive" test -z "$(tar -tzf /tmp/a.tgz | grep system-backup)"
check "no UI: custom.conf is in the archive" in_archive /tmp/a.tgz "$SD/custom.conf"
check "no UI: nothing was made" none_left
same "no UI: sourcing the file does nothing else" "smartdns_backup_conffiles" "$(sh -c '. /lib/upgrade/smartdns.sh; echo $sysupgrade_init_conffiles' | tr -d ' ')"

# the data directory in RAM is not backed up and nothing is made there
fresh
rm -f "$DATA/smartdns.db"
echo ram > /tmp/ramdata/smartdns.db
uci set smartdns.@smartdns[0].ui_data_dir=/tmp/ramdata
uci commit smartdns
sysupgrade -b /tmp/a.tgz 2> /tmp/a.err
same "RAM: exit status" 0 $?
check "RAM: no copy in the archive" test -z "$(tar -tzf /tmp/a.tgz | grep system-backup)"
check "RAM: nothing was made" none_left
same "RAM: the database is untouched" ram "$(cat /tmp/ramdata/smartdns.db)"

# ui_data_dir under /etc, outside /etc/smartdns: only the copy is added
fresh
rm -f "$DATA/smartdns.db"
mkdir -p /etc/mydata
echo mydb > /etc/mydata/smartdns.db
echo other > /etc/mydata/other.txt
uci set smartdns.@smartdns[0].ui_data_dir=/etc/mydata/
uci commit smartdns
keeps "etc data dir" /etc/mydata/smartdns.db.system-backup
stays_out "etc data dir" /etc/mydata/smartdns.db
stays_out "etc data dir" /etc/mydata/other.txt
sysupgrade -b /tmp/a.tgz 2> /tmp/a.err
same "etc data dir: exit status" 0 $?
same "etc data dir: the copy is in the archive" mydb "$(member /tmp/a.tgz /etc/mydata/smartdns.db.system-backup)"
check "etc data dir: other files there are not" test -z "$(tar -tzf /tmp/a.tgz | grep mydata/other)"
check "etc data dir: nothing is left" none_left

# data-dir set in custom.conf, UCI still the default
fresh
mkdir -p $SD/mine
echo own > $SD/mine/smartdns.db
rm -f "$DATA/smartdns.db"
echo "data-dir $SD/mine" >> $SD/custom.conf
keeps "custom.conf data-dir" "$SD/mine/smartdns.db.system-backup"
stays_out "custom.conf data-dir" "$SD/mine/smartdns.db"
sysupgrade -b /tmp/a.tgz 2> /tmp/a.err
same "custom.conf data-dir: the copy is in the archive" own "$(member /tmp/a.tgz "$SD/mine/smartdns.db.system-backup")"
check "custom.conf data-dir: nothing is left" none_left
rm -rf $SD/mine
sed -i '/^data-dir/d' $SD/custom.conf
