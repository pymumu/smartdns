# DHCP server plugin

DHCPv4, DHCPv6 and router advertisements for one interface. Off unless enabled.
Build with `make WITH_DHCP=1`. It needs only smartdns and smartdns.conf.

## Example

```
plugin dhcp_server.so
# names of the leases in DNS and reverse DNS, same path as dhcp_server.lease-file
dnsmasq-lease-file /var/lib/smartdns/dhcp.leases
# makes name.lan resolve, not only name
local-domain lan

dhcp_server.enable yes
dhcp_server.interface br-lan
dhcp_server.lease-time 43200
dhcp_server.ipv4.range 192.168.1.100-192.168.1.249
dhcp_server.ipv4.domain-name lan
dhcp_server.ipv4.static-lease 02:00:00:00:00:01,192.168.1.10,nas;02:00:00:00:00:02,192.168.1.11
dhcp_server.ipv6.enable yes
dhcp_server.ipv6.mode managed,slaac,pd
```

A key is given once in smartdns.conf: of repeated lines only the last one counts
(the core keeps one value per plugin key). Lists are separated with `;` on one
line, and a line is limited to 4096 or 8192 bytes, about 90 or 180 reservations.
Long lists go into a file of their own, where repeated lines add up:

```
dhcp_server.conf-file /etc/smartdns/dhcp-hosts.conf
```

```
# /etc/smartdns/dhcp-hosts.conf: only dhcp_server list keys, # starts a comment
dhcp_server.ipv4.static-lease 02:00:00:00:00:01,192.168.1.10,nas
dhcp_server.ipv4.static-lease 02:00:00:00:00:02,192.168.1.11
```

Each kind of reservation is limited to 1000 entries, and 1000 leases (IPv4, IPv6
and delegated prefixes together) are held at a time. Unknown `dhcp_server.` keys
in smartdns.conf are ignored.

## Options (prefix `dhcp_server.`)

| Option | Value | Default |
| --- | --- | --- |
| enable | yes/no | no |
| interface | name | required |
| lease-time | seconds, at least 120 | 3600 |
| lease-file | absolute path | /var/lib/smartdns/dhcp.leases |
| conf-file | absolute path of a file with further list lines | none |
| ipv4.enable | yes/no | yes |
| ipv4.range | start-end; ... | required for IPv4 |
| ipv4.subnet | mask or /bits | of the interface |
| ipv4.gateway | address | the interface address |
| ipv4.dns-server | address,... | the interface address |
| ipv4.domain-name, ipv4.domain-search, ipv4.ntp-server | | none |
| ipv4.option | code,value; ... (`hex:..`, text, addresses, bytes) | none |
| ipv4.static-lease | mac,address[,name]; ... | none |
| ipv4.conflict-detect | yes/no, ping before offering a new address | yes |
| ipv6.enable | yes/no | no |
| ipv6.mode | slaac, ra-stateless, managed, hybrid, pd (comma separated) | hybrid with a range, else ra-stateless |
| ipv6.range | one start-end, limits the interface ids; `::x-::y` uses the prefixes of the interface | ids from hostid-length |
| ipv6.hostid-length | 12-64 bits, the ids are 0x100 .. 2^bits-1 | 12 |
| ipv6.prefix | prefix/len (at most 64); ... , instead of those of the interface | of the interface |
| ipv6.dns-server | address,... (`::x` is put into every prefix) | the link local address |
| ipv6.domain-search | domain,... | none |
| ipv6.static-lease | mac,address[,name]; ... | none |
| ipv6.static-lease-duid | duid,iaid in hex,address[,name]; ... | none |
| ipv6.static-pd | duid,iaid in hex,prefix/len (/33 to /64); ... | none |
| ipv6.pd-prefix-len | 33-64, the longest prefix delegated and the default | 62 |
| ipv6.ra-mtu | 1280-65535 | none |
| ipv6.server-duid | hex with colons | that of the lease file, else DUID-LL of the interface |
| ipv6.odhcpd-lease-file | absolute path, imported while there is no IPv6 lease | none |

A setting that does not validate leaves DHCP stopped with an error in the log;
DNS keeps running. An interface that is not ready yet is retried.

## Replacing dnsmasq (IPv4)

Same address for the same device: allocation by hardware address, client
identification (client-id first), reservations and the IPv4 lease lines follow
dnsmasq 2.90 in authoritative mode. Point `lease-file` at a copy of dnsmasq's
lease file, or at the file itself after stopping dnsmasq; the way back works too.

Differences, on purpose:

- A REQUEST that names another server is not answered (dnsmasq sends a NAK).
- Replies go to port 68 of the broadcast address or of `ciaddr`, never to the
  datagram's source; no unicast to an address the client does not have yet.
- The names `wpad` and `localhost` are not accepted from clients.
- Relayed requests, BOOTP and netboot options are not supported.

## IPv6

Addresses and delegated prefixes are chosen as odhcpd chooses them, so devices
keep their addresses when this replaces odhcpd. A lease remembers the interface
id (or the subnet number of a delegated prefix), not a full address: every usable
prefix is offered with that id, and after the upstream prefix changes the id
stays. A prefix that is gone is announced for up to two hours with preferred
lifetime 0. Lifetimes follow those of the upstream prefix, capped by
`lease-time`. Without a default route the router lifetime is 0.

Delegated prefixes get a route (protocol number 212) over the client's link local
address. It is removed with the lease, and routes left over from a crash are
removed at the next start. Adding routes needs CAP_NET_ADMIN: when smartdns
runs as another user the capability has to be kept.

To take over from odhcpd, stop it and set `ipv6.odhcpd-lease-file` to its lease
file (`/tmp/odhcpd.leases`; OpenWrt 23.05 to 25.12 format). The interface name
in that file must be the one served. Clients renew with unchanged addresses and
prefixes.

Differences from odhcpd:

- A prefix hint that is free is honoured.
- CONFIRM with addresses of this link is answered Success even without a binding
  (RFC 8415 18.3.3); odhcpd is silent.
- No rapid commit, no relay, no NDP proxy, one interface.
- At most 1000 leases.

## Lease file

IPv4 lines are dnsmasq's. IPv6 lines have dnsmasq's shape too, `expiry iaid
address name duid` with one line per prefix, after a `duid` line with the server
identifier. A delegated prefix is written as `prefix/len`, which dnsmasq skips
with a warning.

## DNS names

The core reads `dnsmasq-lease-file` every 60 seconds and only once the file is
30 seconds old, so a new name resolves within about 90 seconds. Expiry-only
changes are written every quarter of the lease time (at most 300 seconds).
