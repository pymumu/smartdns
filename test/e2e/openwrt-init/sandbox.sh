#!/bin/sh
# Runs inside the namespaces of run.sh: unpack a fresh OpenWrt rootfs, boot its real ubusd and procd, run one scenario.
# Usage: sandbox.sh <scenario file> <rootfs tarball> <smartdns binary>
set -eu
scenario="$1"
tarball="$2"
bin="$3"
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/openwrt-init.XXXXXX")
root="$tmp/root"
mkdir "$root"
tar -xzf "$tarball" -C "$root"

# The smartdns binary is built for the host libc: run it with the host loader and libraries.
mkdir -p "$root/opt/host/lib"
interp=
for lib in $(ldd "$bin" | sed -n 's/.*=> \(\/[^ ]*\) .*/\1/p;s/^[[:space:]]*\(\/[^ ]*\) (0x.*/\1/p'); do
	cp -L "$lib" "$root/opt/host/lib/"
	case "$lib" in */ld-linux*) interp="$(basename "$lib")" ;; esac
done
cp "$bin" "$root/opt/host/smartdns"
cat > "$root/usr/sbin/smartdns" <<EOF
#!/bin/sh
exec /opt/host/lib/$interp --library-path /opt/host/lib /opt/host/smartdns "\$@"
EOF
chmod 755 "$root/usr/sbin/smartdns"

mount --make-rprivate /
mount -t proc proc "$root/proc"
# A sticky /dev would refuse writes to the bind-mounted device nodes.
mount -t tmpfs -o mode=755 tmpfs "$root/dev"
for node in null zero urandom random full tty; do
	touch "$root/dev/$node"
	mount --bind "/dev/$node" "$root/dev/$node"
done
mount -t tmpfs tmpfs "$root/tmp"
mkdir -p "$root/mnt/test"
mount --bind "$here" "$root/mnt/test"
ip link set lo up
ip link add br-lan type dummy
ip addr add 192.168.1.1/24 dev br-lan
ip link set br-lan up

cat > "$root/etc/config/network" <<'EOF'
config interface 'lan'
	option device 'br-lan'
	option proto 'static'
	option ipaddr '192.168.1.1/24'
EOF
cp "$here/../../../package/openwrt/files/etc/init.d/smartdns" "$root/etc/init.d/smartdns"
chmod 755 "$root/etc/init.d/smartdns"
mkdir -p "$root/usr/share/smartdns"
cp "$here/../../../package/openwrt/files/usr/share/smartdns/dnsmasq-restore.sh" "$root/usr/share/smartdns/dnsmasq-restore.sh"
cp "$here/../../../package/openwrt/files/usr/share/smartdns/subscription.sh" "$root/usr/share/smartdns/subscription.sh"
cp "$here/../../../package/openwrt/files/lib/upgrade/smartdns.sh" "$root/lib/upgrade/smartdns.sh"
cp "$here/../../../package/openwrt/files/lib/upgrade/keep.d/smartdns" "$root/lib/upgrade/keep.d/smartdns"
# The Web UI plugin file, as the smartdns-ui package installs it: the scenarios that turn the UI on expect it.
: > "$root/usr/lib/smartdns_ui.so"
mkdir -p "$root/usr/libexec"
cp "$here/../../../package/luci/files/root/usr/libexec/smartdns-status" "$root/usr/libexec/smartdns-status"
mkdir -p "$root/etc/smartdns"
cp "$here/../../../package/openwrt/files/etc/config/smartdns" "$root/etc/config/smartdns"
for f in address.conf blacklist-ip.conf custom.conf domain-block.list domain-forwarding.list; do
	cp "$here/../../../package/openwrt/$f" "$root/etc/smartdns/$f"
done
# The user namespace maps only root and forbids setgroups: dnsmasq must not drop privileges (-d).
sed -i 's/-C \$CONFIGFILE -k /-C $CONFIGFILE -k -d /;s/^\tchown dnsmasq:dnsmasq .*/\t:/' "$root/etc/init.d/dnsmasq"
# ujail cannot nest namespaces here; procd then runs jailed services (dnsmasq) directly.
rm -f "$root/sbin/ujail"
# The package scripts where opkg keeps them, with the file list default_prerm and default_postinst read.
info="$root/usr/lib/opkg/info"
mkdir -p "$info"
cp "$here/../../../package/openwrt/control/prerm" "$info/smartdns.prerm"
cp "$here/../../../package/openwrt/control/postinst" "$info/smartdns.postinst"
echo /etc/init.d/smartdns > "$info/smartdns.list"

exec chroot "$root" /bin/sh /mnt/test/boot.sh "$scenario"
