# Resolution groups: matched by domain, by domains outside a list and by device; which one wins, with real answers.
# A group writes only its own force-qtype-SOA and dual-stack choice.
lists_setup
upstream 5602 10.0.0.2
upstream 5603 10.0.0.3
sd_set force_aaaa_soa 1
add_server 5602 luci-web
add_server 5603 luci-kids
uci batch <<'UCI'
set smartdns.web=client-rule
set smartdns.web.enabled='1'
set smartdns.web.match='domain'
set smartdns.web.server_group='luci-web'
set smartdns.web.dualstack_ip_selection='1'
add_list smartdns.web.domain='in.example'
set smartdns.kids=client-rule
set smartdns.kids.enabled='1'
set smartdns.kids.server_group='luci-kids'
set smartdns.kids.force_https_soa='0'
add_list smartdns.kids.client_addr='192.168.1.1'
set smartdns.nothing=client-rule
set smartdns.nothing.enabled='1'
set smartdns.nothing.match='domain'
set smartdns.nothing.domain_scope='outside'
commit smartdns
UCI
start_working

block() { sed -n "/^group-begin $1\$/,/^group-end/p" "$CONF" | sed 's/ *$//'; }
same "domain group" "group-begin domain-group-web
domain-set -name domain-group-web-1 -file '/var/etc/smartdns/group-web.list'
group-match -domain domain-set:domain-group-web-1
nameserver luci-web
dualstack-ip-selection yes
force-qtype-SOA -
force-qtype-SOA  65
group-end" "$(block domain-group-web)"
same "device group: no type of the global settings or of another group" "group-begin client-group-kids
client-rules 192.168.1.1
nameserver luci-kids
dualstack-ip-selection no
force-qtype-SOA -
group-end" "$(block client-group-kids)"
check "a group without a domain is left out" test -z "$(grep nothing "$CONF")"

# from_device <name>: the answer a query from 192.168.1.1 gets
from_device() { nslookup -type=a "$1" 192.168.1.1:5353 2>/dev/null | sed -n '/^Name:/,$s/^Address: *//p' | head -1; }
gets a.in.example 10.0.0.2
gets other.example 10.0.0.1
same "device group" 10.0.0.3 "$(from_device other.example)"
same "the upper of a domain and a device group wins: domain" 10.0.0.2 "$(from_device a.in.example)"
uci reorder smartdns.kids=0
uci commit smartdns
$INIT reload
wait_until 10 gets_now other.example 10.0.0.1
same "the upper of a domain and a device group wins: device" 10.0.0.3 "$(from_device a.in.example)"

# outside the list: everything not listed, except what another group names
upstream 5604 10.0.0.4
add_server 5604 luci-out
uci batch <<'UCI'
set smartdns.out=client-rule
set smartdns.out.enabled='1'
set smartdns.out.match='domain'
set smartdns.out.domain_scope='outside'
set smartdns.out.server_group='luci-out'
add_list smartdns.out.domain='home.example'
commit smartdns
UCI
$INIT reload
wait_until 10 gets_now other.example 10.0.0.4
gets other.example 10.0.0.4
gets www.home.example 10.0.0.1
gets a.in.example 10.0.0.2

# the settings for domain forwarding of older versions still apply beside the groups
uci batch <<'UCI'
set smartdns.@domain-rule[0].server_group='luci-kids'
commit smartdns
UCI
echo fwd.example > /etc/smartdns/domain-forwarding.list
uci delete smartdns.out
uci commit smartdns
$INIT reload
gets fwd.example 10.0.0.3
