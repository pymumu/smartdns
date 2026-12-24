#!/bin/sh
# Runs inside the chroot as the first process: start ubusd and procd (the real ones), then the scenario.
set -u
unset TMPDIR
mkdir -p /var/run /var/lock /var/log /var/etc /tmp/resolv.conf.d
echo "nameserver 127.0.0.1" > /tmp/resolv.conf
ubusd &
until ubus list >/dev/null 2>&1; do sleep 1; done
procd -S > /tmp/procd.log 2>&1 &
until ubus list service >/dev/null 2>&1; do sleep 1; done
# Count the restarts of dnsmasq: the spy only logs, then runs the real init script.
mkdir -p /opt/real
mv /etc/init.d/dnsmasq /opt/real/dnsmasq
printf '#!/bin/sh\necho "$1" >> /tmp/dnsmasq.calls\nexec /opt/real/dnsmasq "$@"\n' > /etc/init.d/dnsmasq
chmod 755 /etc/init.d/dnsmasq
. /mnt/test/lib.sh
. "/mnt/test/scenarios/$1.sh"
finish
