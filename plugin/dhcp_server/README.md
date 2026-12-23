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
dhcp_server.ipv6.range ::100-::1ff
```

A key is given once: of repeated lines only the last one counts. Lists are
separated with `;` on one line (a trailing `\` continues the line). Unknown
`dhcp_server.` keys are ignored. A line is limited by the core to 4096 or 8192
bytes, about 90 or 180 reservations.

## Options (prefix `dhcp_server.`)

| Option | Value | Default |
| --- | --- | --- |
| enable | yes/no | no |
| interface | name | required |
| lease-time | seconds, at least 120 | 3600 |
| lease-file | absolute path | /var/lib/smartdns/dhcp.leases |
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
| ipv6.range | start-end; `::x-::y` uses the prefixes of the interface | none |
| ipv6.prefix | prefix/len; ... | none |
| ipv6.dns-server | address,... (`::x` is put into every prefix) | the link local address |
| ipv6.domain-search | domain,... | none |
| ipv6.static-lease | mac,address[,name]; ... | none |
| ipv6.static-lease-duid | duid,iaid,address[,name]; ... | none |
| ipv6.static-pd | duid,iaid,prefix/len; ... | none |
| ipv6.pd-prefix-len | bits | 64 |
| ipv6.ra-mtu | 1280-65535 | none |
| ipv6.server-duid | hex with colons | DUID-LL of the interface |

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

IPv6 addresses and the IPv6 lines of the lease file are NOT dnsmasq compatible;
dnsmasq's `duid` and IPv6 lines are dropped when the file is rewritten. IPv6
allocation is going to follow odhcpd and is not yet.

## DNS names

The core reads `dnsmasq-lease-file` every 60 seconds and only once the file is
30 seconds old, so a new name resolves within about 90 seconds. Expiry-only
changes are written every quarter of the lease time (at most 300 seconds).
