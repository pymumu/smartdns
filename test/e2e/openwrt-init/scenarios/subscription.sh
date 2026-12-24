# Block lists and group lists downloaded by URL, from a web server in the sandbox.
lists_setup
upstream 5602 10.0.0.2
add_server 5602 luci-remote
DIR=/etc/smartdns/subscription
mkdir -p /tmp/www
uhttpd -p 127.0.0.1:8080 -h /tmp/www
printf '# comment\r\nplain.example\r\n  UPPER.Example. \r\n\nlocalhost\n10.1.2.3\nbad domain.example\n' > /tmp/www/plain.txt
printf '127.0.0.1 localhost\n0.0.0.0 zero.example two.example # ads\n127.0.0.1\tloop.example\n::1 six.example\n192.168.1.1 keep.example\n' > /tmp/www/hosts.txt
cat > /tmp/www/adguard.txt <<'LIST'
[Adblock Plus 2.0]
! title
||guard.example^
||important.example^$important
||all.example^$all,important
||client.example^$client=10.0.0.9
||third.example^$third-party
||path.example/banner
||wild*.example^
/regex\.example/
example.com##.banner
@@||good.guard.example^
LIST
echo group.example > /tmp/www/group.txt
for id in plain hosts adguard; do
	uci set "smartdns.$id=block-subscription"
	uci set "smartdns.$id.url=http://127.0.0.1:8080/$id.txt"
done
uci batch <<'UCI'
set smartdns.remote=client-rule
set smartdns.remote.enabled='1'
set smartdns.remote.match='domain'
set smartdns.remote.server_group='luci-remote'
set smartdns.remote.domain_url='http://127.0.0.1:8080/group.txt'
commit smartdns
UCI
start_working

listed() { tr '\n' ' ' < "$DIR/$1"; }
status_of() { read -r count _ error _ < "$DIR/$1.status"; echo "$count $error"; }
loaded() { grep -q "block-subscription-adguard" "$CONF" && grep -q "domain-group-remote" "$CONF"; }
check "lists are downloaded after the start and loaded" wait_until 20 loaded
same "plain list" "plain.example upper.example " "$(listed plain.list)"
same "hosts file" "zero.example two.example loop.example six.example " "$(listed hosts.list)"
same "AdGuard rules" "guard.example important.example all.example " "$(listed adguard.list)"
same "AdGuard exceptions" "good.guard.example " "$(listed adguard.allow)"
same "status" "3 -" "$(status_of adguard)"
same "the page reads count and failure" "list adguard 3 -" "$(/usr/libexec/smartdns-status | awk '$2 == "adguard" { print $1, $2, $3, $5 }')"

gets x.plain.example ""
gets two.example ""
gets guard.example ""
gets good.guard.example 10.0.0.1
gets other.example 10.0.0.1
gets group.example 10.0.0.2

printf 'plain.example\n' > /etc/smartdns/domain-allow.list
$INIT reload
gets x.plain.example 10.0.0.1
gets guard.example ""

# a failed download keeps the old list
rm /tmp/www/plain.txt
printf '<!DOCTYPE html>\n<html>login.example</html>\n' > /tmp/www/hosts.txt
echo '! nothing here' > /tmp/www/adguard.txt
uci set smartdns.group=block-subscription
uci set 'smartdns.group.url=file:///etc/passwd'
uci commit smartdns
/usr/share/smartdns/subscription.sh fetch
same "download failed" "2 download" "$(status_of plain)"
same "an HTML page is a failure" "4 html" "$(status_of hosts)"
same "a list without a domain is a failure" "3 empty" "$(status_of adguard)"
same "only http and https" "0 url" "$(status_of group)"
same "the old list stays" "plain.example upper.example " "$(listed plain.list)"

# "Update files" of the page and cron
printf 'plain.example\nnew.example\n' > /tmp/www/plain.txt
$INIT updatefiles > /dev/null 2>&1
gets new.example ""

# what the page sets with the first subscription: updated every day at 5:00
sd_set enable_auto_update 1
uci commit smartdns
$INIT reload
same "daily update" "0 5 * * * /etc/init.d/smartdns updatefiles" "$(grep smartdns /etc/crontabs/root)"

uci delete smartdns.plain
uci set smartdns.remote.domain_url=
uci commit smartdns
$INIT reload
/usr/share/smartdns/subscription.sh fetch
check "a removed subscription takes its files with it" test -z "$(ls "$DIR" | grep -E '^(plain|remote)\.')"
$INIT reload
gets new.example 10.0.0.1

# a server that does not answer (br-lan is a dummy link): neither the start nor a later reload waits for it
uci set 'smartdns.hosts.url=http://192.168.1.250/list'
uci commit smartdns
began=$(now)
$INIT restart
wait_until 10 gets_now other.example 10.0.0.1
check "the service starts while the download waits" test "$(($(now) - began))" -lt 15
check "the download is running" wait_until 5 test -e /var/run/smartdns.updating
began=$(now)
$INIT reload
check "reload does not wait for it" test "$(($(now) - began))" -lt 10
$INIT updatefiles > /dev/null 2>&1 &
sleep 2
began=$(now)
$INIT reload
check "nor while files are updated" test "$(($(now) - began))" -lt 10
