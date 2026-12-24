# Other packages beside the page: adblock adds its list to conf_files, PassWall runs its own SmartDNS from
# /usr/sbin/smartdns. What they wrote stays through changes and reloads, and their process is left alone.
lists_setup
mkdir -p /tmp/smartdns /tmp/www
printf 'address /ads.example/#\naddress /tracker.example/#\n' > /tmp/smartdns/adb_list.overall
mkdir -p /etc/smartdns/conf.d
printf 'address /external.example/10.9.9.9\n' > /etc/smartdns/conf.d/extra.conf
printf '# written by another package\naddress /other.example/9.9.9.9\n' > /etc/smartdns/custom.conf
uci batch <<'UCI'
add_list smartdns.@smartdns[0].conf_files='/tmp/smartdns/adb_list.overall'
add_list smartdns.@smartdns[0].conf_files='/etc/smartdns/conf.d/extra.conf'
set smartdns.@smartdns[0].unknown_option='keep me'
set smartdns.theirs=foreign-section
set smartdns.theirs.a='b'
commit smartdns
UCI
foreign_smartdns
start_working
gets ads.example ""
gets external.example 10.9.9.9
gets other.example 9.9.9.9

# the external entries as UCI shows them
theirs() { uci show smartdns | grep -E "conf_files|unknown_option|theirs"; md5sum /etc/smartdns/custom.conf; }
before=$(theirs)

# what the page adds: a subscription, allowed domains and a group
uhttpd -p 127.0.0.1:8080 -h /tmp/www
echo mine.example > /tmp/www/list.txt
upstream 5602 10.0.0.2
add_server 5602 luci-g1
uci batch <<'UCI'
set smartdns.sub=block-subscription
set smartdns.sub.url='http://127.0.0.1:8080/list.txt'
set smartdns.g1=client-rule
set smartdns.g1.enabled='1'
set smartdns.g1.match='domain'
set smartdns.g1.server_group='luci-g1'
add_list smartdns.g1.domain='group.example'
commit smartdns
UCI
printf 'www.ads.example\ntracker.example\n' > /etc/smartdns/domain-allow.list
$INIT reload
check "the subscription is loaded" wait_until 20 grep -q block-subscription-sub "$CONF"
gets mine.example ""
gets ads.example ""
gets group.example 10.0.0.2
# an allowed domain wins over adblock's entries too, for a subdomain and for a domain it lists itself
gets www.ads.example 10.0.0.1
gets tracker.example 10.0.0.1

uci delete smartdns.sub
uci commit smartdns
$INIT reload
gets mine.example 10.0.0.1
gets ads.example ""
same "their entries are unchanged" "$before" "$(theirs)"
$INIT restart
wait_until 10 gets_now ads.example ""
check "their SmartDNS process is not touched" alive "$foreign"

# the packages remove their entries
uci batch <<'UCI'
del_list smartdns.@smartdns[0].conf_files='/tmp/smartdns/adb_list.overall'
del_list smartdns.@smartdns[0].conf_files='/etc/smartdns/conf.d/extra.conf'
commit smartdns
UCI
$INIT reload
gets ads.example 10.0.0.1
gets external.example 10.0.0.1
$INIT stop
check "their SmartDNS process survives stop" alive "$foreign"
