/*************************************************************************
 *
 * Copyright (C) 2018-2026 Ruilin Peng (Nick) <pymumu@gmail.com>.
 *
 * smartdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * smartdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

/*
 * DHCPv6 bindings. A lease keeps the interface id of an address, or the subnet
 * id of a delegated prefix, and is combined with every prefix of the link, so
 * it survives a change of the prefix. The id a client gets and the lease file
 * that can be taken over follow the behaviour of OpenWrt's odhcpd.
 */

#include "dhcp_server.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

/* a deprecated prefix is advertised for at most this long (RFC 7084 L-13) */
#define DHCP_DEPRECATED_TIME 7200
/* the id pool of odhcpd starts here */
#define DHCP_POOL_START 0x100
#define DHCP_ASSIGN_TRIES 100

static int64_t _monotonic(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return now.tv_sec;
}

void dhcpv6_clear_host_bits(struct in6_addr *addr, int prefix_len)
{
	for (int bit = prefix_len; bit < 128; bit++) {
		addr->s6_addr[bit / 8] &= (uint8_t)~(0x80U >> (bit % 8));
	}
}

int dhcpv6_addr_in_prefix(const struct in6_addr *addr, const struct in6_addr *prefix, int prefix_len)
{
	struct in6_addr a = *addr;
	struct in6_addr b = *prefix;

	dhcpv6_clear_host_bits(&a, prefix_len);
	dhcpv6_clear_host_bits(&b, prefix_len);
	return IN6_ARE_ADDR_EQUAL(&a, &b);
}

/* the lower 64 bits */
uint64_t dhcpv6_suffix(const struct in6_addr *addr)
{
	uint64_t value = 0;

	for (int i = 8; i < 16; i++) {
		value = (value << 8) | addr->s6_addr[i];
	}
	return value;
}

void dhcpv6_address(struct in6_addr *out, const struct in6_addr *prefix, uint64_t suffix)
{
	*out = *prefix;
	for (int i = 15; i >= 8; i--) {
		out->s6_addr[i] = (uint8_t)suffix;
		suffix >>= 8;
	}
}

/* The subnet id is the lower half of the upper 64 bits, below the length of the parent. */
static uint32_t _subnet_of(const struct in6_addr *addr)
{
	uint32_t word = 0;

	memcpy(&word, &addr->s6_addr[4], sizeof(word));
	return ntohl(word);
}

int dhcpv6_delegated(struct in6_addr *out, const struct dhcp_prefix *parent, const struct dhcp_lease *lease)
{
	uint32_t mask = 0;
	uint32_t word = 0;

	if (parent->len < 32 || parent->len >= lease->prefix_len) {
		return -1;
	}

	mask = parent->len == 32 ? UINT32_MAX : (1U << (64 - parent->len)) - 1;
	word = htonl(_subnet_of(&parent->prefix) | (lease->subnet & mask));
	*out = parent->prefix;
	memcpy(&out->s6_addr[4], &word, sizeof(word));
	dhcpv6_clear_host_bits(out, lease->prefix_len);
	return 0;
}

/* prefixes --------------------------------------------------------------- */

uint32_t dhcp_prefix_preferred(const struct dhcp_server *srv, const struct dhcp_prefix *prefix)
{
	uint32_t valid = dhcp_prefix_valid(srv, prefix);
	int64_t left = prefix->preferred_until - _monotonic();

	if (left <= 0) {
		return 0;
	}
	return left < valid ? (uint32_t)left : valid;
}

/* A deprecated prefix is not valid either: netifd keeps the address of a lost line on the interface that way. */
uint32_t dhcp_prefix_valid(const struct dhcp_server *srv, const struct dhcp_prefix *prefix)
{
	int64_t now = _monotonic();
	int64_t left = prefix->valid_until - now;

	if (left <= 0 || prefix->preferred_until <= now) {
		return 0;
	}
	return left < srv->conf.lease_time ? (uint32_t)left : srv->conf.lease_time;
}

struct dhcp_prefix_list {
	struct dhcp_prefix items[DHCP_MAX_PREFIXES];
	int count;
};

static void _add_prefix(struct dhcp_prefix_list *list, const struct in6_addr *addr, int len, int64_t preferred,
						int64_t valid)
{
	struct dhcp_prefix item = {.prefix = *addr, .len = len, .preferred_until = preferred, .valid_until = valid};

	dhcpv6_clear_host_bits(&item.prefix, len);
	for (int i = 0; i < list->count; i++) {
		if (list->items[i].len == len && IN6_ARE_ADDR_EQUAL(&list->items[i].prefix, &item.prefix)) {
			/* several addresses of one prefix: the longest living one */
			if (preferred > list->items[i].preferred_until) {
				list->items[i] = item;
			}
			return;
		}
	}

	if (list->count < DHCP_MAX_PREFIXES) {
		list->items[list->count++] = item;
	}
}

static int64_t _until(uint32_t lifetime)
{
	return lifetime == UINT32_MAX ? INT64_MAX : _monotonic() + lifetime;
}

/* One address of the served interface as netlink reports it. */
static void _interface_address(struct dhcp_prefix_list *list, int ifindex, struct nlmsghdr *nlh)
{
	struct ifaddrmsg *ifa = NLMSG_DATA(nlh);
	struct rtattr *attr = IFA_RTA(ifa);
	int len = (int)IFA_PAYLOAD(nlh);
	struct in6_addr addr = {0};
	uint32_t flags = ifa->ifa_flags;
	uint32_t preferred = UINT32_MAX;
	uint32_t valid = UINT32_MAX;

	if (ifa->ifa_family != AF_INET6 || (int)ifa->ifa_index != ifindex || ifa->ifa_prefixlen > 64) {
		return;
	}

	for (; RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
		if (attr->rta_type == IFA_ADDRESS && RTA_PAYLOAD(attr) >= sizeof(addr)) {
			memcpy(&addr, RTA_DATA(attr), sizeof(addr));
		} else if (attr->rta_type == IFA_CACHEINFO && RTA_PAYLOAD(attr) >= sizeof(struct ifa_cacheinfo)) {
			const struct ifa_cacheinfo *cache = RTA_DATA(attr);
			preferred = cache->ifa_prefered;
			valid = cache->ifa_valid;
		} else if (attr->rta_type == IFA_FLAGS && RTA_PAYLOAD(attr) >= sizeof(flags)) {
			memcpy(&flags, RTA_DATA(attr), sizeof(flags));
		}
	}

	if (IN6_IS_ADDR_UNSPECIFIED(&addr) || IN6_IS_ADDR_LOOPBACK(&addr) || IN6_IS_ADDR_MULTICAST(&addr) ||
		IN6_IS_ADDR_LINKLOCAL(&addr) || (flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED | IFA_F_TEMPORARY)) != 0) {
		return;
	}

	_add_prefix(list, &addr, ifa->ifa_prefixlen,
				(flags & IFA_F_DEPRECATED) != 0 || preferred == 0 ? 0 : _until(preferred), _until(valid));
}

/* Dumps the IPv6 addresses or routes of the kernel, 0 on success. */
static int _netlink_dump(int type, void (*handle)(struct nlmsghdr *nlh, void *arg), void *arg)
{
	struct {
		struct nlmsghdr nlh;
		struct rtmsg body;
	} req = {0};
	char buf[8192];
	int ret = -1;
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);

	if (fd < 0) {
		return -1;
	}

	req.nlh.nlmsg_len = sizeof(req);
	req.nlh.nlmsg_type = (uint16_t)type;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.body.rtm_family = AF_INET6;
	if (send(fd, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) {
		goto out;
	}

	while (1) {
		ssize_t len = recv(fd, buf, sizeof(buf), 0);
		if (len <= 0) {
			goto out;
		}

		for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, (size_t)len); nlh = NLMSG_NEXT(nlh, len)) {
			if (nlh->nlmsg_type == NLMSG_DONE) {
				ret = 0;
				goto out;
			}
			if (nlh->nlmsg_type == NLMSG_ERROR) {
				goto out;
			}
			handle(nlh, arg);
		}
	}

out:
	close(fd);
	return ret;
}

struct address_scan {
	struct dhcp_prefix_list list;
	int ifindex;
};

static void _scan_address(struct nlmsghdr *nlh, void *arg)
{
	struct address_scan *scan = arg;

	if (nlh->nlmsg_type == RTM_NEWADDR) {
		_interface_address(&scan->list, scan->ifindex, nlh);
	}
}

struct route_scan {
	struct dhcp_server *srv;
	int has_default;
};

static void _route_change(struct dhcp_server *srv, int type, const struct in6_addr *dst, int len,
						  const struct in6_addr *gateway);

/* Looks for the default route and removes delegation routes no lease stands behind. */
static void _scan_route(struct nlmsghdr *nlh, void *arg)
{
	struct route_scan *scan = arg;
	struct dhcp_server *srv = scan->srv;
	struct rtmsg *route = NLMSG_DATA(nlh);
	struct rtattr *attr = RTM_RTA(route);
	int len = (int)RTM_PAYLOAD(nlh);
	struct in6_addr dst = {0};
	uint32_t table = route->rtm_table;
	struct in6_addr gateway = {0};
	int oif = 0;

	if (nlh->nlmsg_type != RTM_NEWROUTE || route->rtm_family != AF_INET6) {
		return;
	}

	for (; RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
		if (attr->rta_type == RTA_DST && RTA_PAYLOAD(attr) >= sizeof(dst)) {
			memcpy(&dst, RTA_DATA(attr), sizeof(dst));
		} else if (attr->rta_type == RTA_GATEWAY && RTA_PAYLOAD(attr) >= sizeof(gateway)) {
			memcpy(&gateway, RTA_DATA(attr), sizeof(gateway));
		} else if (attr->rta_type == RTA_OIF && RTA_PAYLOAD(attr) >= sizeof(oif)) {
			memcpy(&oif, RTA_DATA(attr), sizeof(oif));
		} else if (attr->rta_type == RTA_TABLE && RTA_PAYLOAD(attr) >= sizeof(table)) {
			memcpy(&table, RTA_DATA(attr), sizeof(table));
		}
	}

	if (route->rtm_dst_len == 0) {
		scan->has_default |= route->rtm_type == RTN_UNICAST && table == RT_TABLE_MAIN && oif != srv->ifindex;
		return;
	}

	if (!srv->leases_loaded || route->rtm_protocol != DHCP_ROUTE_PROTO || oif != srv->ifindex) {
		return;
	}

	for (struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		for (int i = 0; lease->is_pd && lease->active && i < srv->prefix_count; i++) {
			struct in6_addr wanted;
			if (route->rtm_dst_len == lease->prefix_len && dhcpv6_delegated(&wanted, &srv->prefixes[i], lease) == 0 &&
				IN6_ARE_ADDR_EQUAL(&wanted, &dst)) {
				/* one with another gateway is replaced */
				if (IN6_IS_ADDR_UNSPECIFIED(&lease->router) || IN6_ARE_ADDR_EQUAL(&lease->router, &gateway)) {
					lease->routed |= 1U << i;
				}
				return;
			}
		}
	}

	_route_change(srv, RTM_DELROUTE, &dst, route->rtm_dst_len, NULL);
}

static void _attr(struct nlmsghdr *nlh, int type, const void *data, size_t len)
{
	struct rtattr *attr = (struct rtattr *)((char *)nlh + NLMSG_ALIGN(nlh->nlmsg_len));

	attr->rta_type = (unsigned short)type;
	attr->rta_len = (unsigned short)RTA_LENGTH(len);
	memcpy(RTA_DATA(attr), data, len);
	nlh->nlmsg_len = NLMSG_ALIGN(nlh->nlmsg_len) + RTA_ALIGN(attr->rta_len);
}

static void _route_change(struct dhcp_server *srv, int type, const struct in6_addr *dst, int len,
						  const struct in6_addr *gateway)
{
	struct {
		struct nlmsghdr nlh;
		struct rtmsg route;
		char attrs[128];
	} req = {0};
	int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);

	req.nlh.nlmsg_len = NLMSG_LENGTH(sizeof(req.route));
	req.nlh.nlmsg_type = (uint16_t)type;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | (type == RTM_NEWROUTE ? NLM_F_CREATE | NLM_F_REPLACE : 0);
	req.route.rtm_family = AF_INET6;
	req.route.rtm_dst_len = (unsigned char)len;
	req.route.rtm_table = RT_TABLE_MAIN;
	req.route.rtm_protocol = DHCP_ROUTE_PROTO;
	req.route.rtm_type = RTN_UNICAST;
	req.route.rtm_scope = RT_SCOPE_UNIVERSE;
	_attr(&req.nlh, RTA_DST, dst, sizeof(*dst));
	_attr(&req.nlh, RTA_OIF, &srv->ifindex, sizeof(srv->ifindex));
	if (gateway != NULL) {
		_attr(&req.nlh, RTA_GATEWAY, gateway, sizeof(*gateway));
	}

	if (fd < 0 || send(fd, &req, req.nlh.nlmsg_len, 0) < 0) {
		tlog(TLOG_WARN, "dhcp: change route failed: %s", strerror(errno));
	}
	if (fd >= 0) {
		close(fd);
	}
}

void dhcp_routes_sync(struct dhcp_server *srv)
{
	struct route_scan scan = {.srv = srv};

	srv->routes_dirty = 0;
	for (struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		lease->routed = 0;
	}

	if (_netlink_dump(RTM_GETROUTE, _scan_route, &scan) != 0) {
		return;
	}
	srv->has_default_route = scan.has_default;

	for (struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		/* the router of a lease read from the file is not known, its route is still there unless we rebooted */
		if (!lease->is_pd || !lease->active || IN6_IS_ADDR_UNSPECIFIED(&lease->router)) {
			continue;
		}

		for (int i = 0; i < srv->prefix_count; i++) {
			struct in6_addr dst;
			if ((lease->routed & (1U << i)) == 0 && dhcpv6_delegated(&dst, &srv->prefixes[i], lease) == 0) {
				_route_change(srv, RTM_NEWROUTE, &dst, lease->prefix_len, &lease->router);
			}
		}
	}
}

/*
 * The prefix a delegation is written to the lease file with: the largest one,
 * whose address holds the whole subnet id.
 */
static const struct dhcp_prefix *_delegation_parent(const struct dhcp_server *srv, const struct dhcp_lease *lease)
{
	const struct dhcp_prefix *parent = NULL;
	struct in6_addr addr;

	for (int i = 0; i < srv->prefix_count; i++) {
		const struct dhcp_prefix *prefix = &srv->prefixes[i];
		if (dhcp_prefix_preferred(srv, prefix) != 0 && dhcpv6_delegated(&addr, prefix, lease) == 0 &&
			(parent == NULL || prefix->len < parent->len)) {
			parent = prefix;
		}
	}

	return parent;
}

/* The subnet id in the address of a delegation, without the bits of the prefix it is from. */
static uint32_t _delegation_subnet(const struct dhcp_server *srv, const struct in6_addr *addr)
{
	uint32_t subnet = _subnet_of(addr);

	for (int i = 0; i < srv->prefix_count; i++) {
		const struct dhcp_prefix *prefix = &srv->prefixes[i];
		if (prefix->len > 32 && dhcpv6_addr_in_prefix(addr, &prefix->prefix, prefix->len)) {
			return subnet & ((1U << (64 - prefix->len)) - 1);
		}
	}

	return subnet;
}

/*
 * Reads the prefixes of the link again. A prefix that is gone stays for a
 * while with lifetimes 0, so that hosts stop using it (RFC 9096).
 * Returns 1 when hosts have to be told.
 */
int dhcp_prefixes_refresh(struct dhcp_server *srv)
{
	struct address_scan scan = {.ifindex = srv->ifindex};
	struct dhcp_prefix_list *now_list = &scan.list;
	int64_t now = _monotonic();
	int default_route = srv->has_default_route;
	int changed = 0;

	for (int i = 0; i < srv->conf.ipv6_prefix_count; i++) {
		_add_prefix(now_list, &srv->conf.ipv6_prefixes[i].prefix, srv->conf.ipv6_prefixes[i].len, INT64_MAX, INT64_MAX);
	}
	if (srv->conf.ipv6_range && !srv->conf.ipv6_constructor) {
		_add_prefix(now_list, &srv->conf.range_start6, 64, INT64_MAX, INT64_MAX);
	}
	/* without a configured prefix, the ones of the interface are served */
	if (now_list->count == 0 && _netlink_dump(RTM_GETADDR, _scan_address, &scan) != 0) {
		return 0;
	}

	for (int i = 0; i < srv->prefix_count; i++) {
		const struct dhcp_prefix *old = &srv->prefixes[i];
		int found = 0;

		for (int j = 0; j < now_list->count; j++) {
			if (old->len == now_list->items[j].len && IN6_ARE_ADDR_EQUAL(&old->prefix, &now_list->items[j].prefix)) {
				changed |= (old->preferred_until > now) != (now_list->items[j].preferred_until > now);
				found = 1;
			}
		}

		if (!found && old->valid_until > now) {
			int64_t until =
				old->valid_until < now + DHCP_DEPRECATED_TIME ? old->valid_until : now + DHCP_DEPRECATED_TIME;
			changed |= old->preferred_until != 0;
			_add_prefix(now_list, &old->prefix, old->len, 0, old->preferred_until == 0 ? old->valid_until : until);
		}
	}
	changed |= now_list->count != srv->prefix_count;

	memcpy(srv->prefixes, now_list->items, sizeof(srv->prefixes));
	srv->prefix_count = now_list->count;
	dhcp_routes_sync(srv);
	if (changed) {
		/* the lease file names the addresses */
		srv->leases_changed = 1;
	}

	return changed || default_route != srv->has_default_route;
}

/* 1 when the address belongs to a prefix clients may use. */
int dhcpv6_on_link(const struct dhcp_server *srv, const struct in6_addr *addr)
{
	for (int i = 0; i < srv->prefix_count; i++) {
		if (dhcp_prefix_preferred(srv, &srv->prefixes[i]) != 0 &&
			dhcpv6_addr_in_prefix(addr, &srv->prefixes[i].prefix, srv->prefixes[i].len)) {
			return 1;
		}
	}

	return 0;
}

/* bindings --------------------------------------------------------------- */

static int _same_client(const struct dhcp_lease *lease, const uint8_t *duid, int duid_len)
{
	return lease->duid_len == duid_len && memcmp(lease->duid, duid, (size_t)duid_len) == 0;
}

struct dhcp_lease *dhcpv6_find_lease(struct dhcp_server *srv, int is_pd, const uint8_t *duid, int duid_len,
									 uint32_t iaid)
{
	time_t now = time(NULL);

	for (struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		if (lease->is_ipv6 && lease->is_pd == is_pd && lease->iaid == iaid && _same_client(lease, duid, duid_len) &&
			(lease->expires == 0 || lease->expires > now)) {
			return lease;
		}
	}

	return NULL;
}

/* DUID-LLT and DUID-LL of ethernet carry the hardware address */
static const uint8_t *_duid_mac(const uint8_t *duid, int duid_len)
{
	if (duid_len == 14 && duid[0] == 0 && duid[1] == 1) {
		return duid + 8;
	}
	if (duid_len == 10 && duid[0] == 0 && duid[1] == 3) {
		return duid + 4;
	}
	return NULL;
}

static struct dhcp_static_lease6 *_static_of_client(struct dhcp_server *srv, const uint8_t *duid, int duid_len,
													uint32_t iaid)
{
	const uint8_t *mac = _duid_mac(duid, duid_len);

	for (struct dhcp_static_lease6 *fixed = srv->conf.static_leases6; fixed != NULL; fixed = fixed->next) {
		if (fixed->duid_len == duid_len && duid_len > 0 && memcmp(fixed->duid, duid, (size_t)duid_len) == 0 &&
			(!fixed->has_iaid || fixed->iaid == iaid)) {
			return fixed;
		}
	}
	for (struct dhcp_static_lease6 *fixed = srv->conf.static_leases6; fixed != NULL; fixed = fixed->next) {
		if (fixed->has_mac && mac != NULL && memcmp(fixed->mac, mac, 6) == 0) {
			return fixed;
		}
	}

	return NULL;
}

/* interface identifiers that must not be assigned, RFC 5453 */
static int _reserved_suffix(uint64_t suffix)
{
	return suffix == 0 || (suffix & 0xffffffffff000000ULL) == 0x02005efffe000000ULL ||
		   (suffix & 0xffffffffffffff80ULL) == 0xfdffffffffffff80ULL;
}

static struct dhcp_lease *_lease_of_suffix(struct dhcp_server *srv, uint64_t suffix)
{
	time_t now = time(NULL);

	for (struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		if (lease->is_ipv6 && !lease->is_pd && lease->suffix == suffix &&
			(lease->expires == 0 || lease->expires > now)) {
			return lease;
		}
	}

	return NULL;
}

/* where the search for a free id starts: odhcpd seeds jrand48 with the last bytes of the DUID */
static uint64_t _start_value(const uint8_t *duid, int duid_len)
{
	uint8_t bytes[6] = {0};
	unsigned short state[3];
	int len = duid_len < (int)sizeof(bytes) ? duid_len : (int)sizeof(bytes);
	uint64_t high = 0;
	uint64_t low = 0;

	memcpy(bytes, duid + duid_len - len, (size_t)len);
	for (int i = 0; i < 3; i++) {
		state[i] = (unsigned short)(bytes[2 * i] | bytes[2 * i + 1] << 8);
	}
	high = (uint32_t)jrand48(state);
	low = (uint32_t)jrand48(state);
	return high << 32 | low;
}

static int _pick_suffix(struct dhcp_server *srv, const uint8_t *duid, int duid_len, uint64_t *suffix)
{
	uint64_t start = DHCP_POOL_START;
	uint64_t end = srv->conf.hostid_len >= 64 ? UINT64_MAX : (1ULL << srv->conf.hostid_len) - 1;
	uint64_t size = 0;
	uint64_t id = 0;

	if (srv->conf.ipv6_range) {
		start = dhcpv6_suffix(&srv->conf.range_start6);
		end = dhcpv6_suffix(&srv->conf.range_end6);
	}
	size = end - start + 1;
	id = start + (size != 0 ? _start_value(duid, duid_len) % size : _start_value(duid, duid_len));

	for (int i = 0; i < DHCP_ASSIGN_TRIES; i++, id++) {
		struct dhcp_static_lease6 *fixed = srv->conf.static_leases6;

		if (id > end || id < start) {
			id = start;
		}
		while (fixed != NULL && dhcpv6_suffix(&fixed->addr) != id) {
			fixed = fixed->next;
		}
		if (fixed != NULL || _reserved_suffix(id) || _lease_of_suffix(srv, id) != NULL) {
			continue;
		}

		*suffix = id;
		return 0;
	}

	return -1;
}

/* Length of the longest usable parent of delegations, 0 when there is none. */
static int _pd_parent(struct dhcp_server *srv)
{
	int parent = 0;

	for (int i = 0; i < srv->prefix_count; i++) {
		if (srv->prefixes[i].len < 64 && srv->prefixes[i].len > parent &&
			dhcp_prefix_preferred(srv, &srv->prefixes[i]) != 0) {
			parent = srv->prefixes[i].len;
		}
	}
	if (parent <= 32) {
		return 0;
	}

	srv->pd_space = 1ULL << (64 - parent);
	return parent;
}

/* subnet is an id within pd_space; the ids of leases and reservations carry the bits above it. */
static int _subnet_free(struct dhcp_server *srv, uint32_t subnet, uint32_t size, const struct dhcp_lease *self)
{
	uint32_t mask = (uint32_t)(srv->pd_space - 1);
	time_t now = time(NULL);

	for (struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		if (lease != self && lease->is_pd && lease->prefix_len > 32 && (lease->expires == 0 || lease->expires > now)) {
			uint64_t other = 1ULL << (64 - lease->prefix_len);
			uint32_t id = lease->subnet & mask;
			if (subnet < id + other && id < (uint64_t)subnet + size) {
				return 0;
			}
		}
	}

	for (struct dhcp_static_pd *fixed = srv->conf.static_pds; fixed != NULL; fixed = fixed->next) {
		uint64_t other = 1ULL << (64 - fixed->prefix_len);
		uint32_t id = _subnet_of(&fixed->prefix) & mask;
		if (subnet < id + other && id < (uint64_t)subnet + size) {
			return 0;
		}
	}

	return 1;
}

/* A smaller parent prefix can fold two delegations into one block, or one into the link itself. */
static int _delegation_fits(struct dhcp_server *srv, const struct dhcp_lease *lease)
{
	int parent = _pd_parent(srv);
	uint32_t subnet = 0;

	if (parent == 0) {
		return 1;
	}

	subnet = lease->subnet & (uint32_t)(srv->pd_space - 1);
	return lease->prefix_len > parent && subnet != 0 &&
		   _subnet_free(srv, subnet, 1U << (64 - lease->prefix_len), lease);
}

/*
 * Subnet id and length of a new delegation: the hint of the client when it is
 * free, else the first free block of the requested size, else of a smaller one.
 * The first block is left for the link itself.
 */
static int _pick_subnet(struct dhcp_server *srv, struct dhcp_lease *lease, const struct in6_addr *hint, int length)
{
	int parent = _pd_parent(srv);

	if (parent == 0) {
		return -1;
	}

	if (length <= 0 || length < srv->conf.ipv6_pd_prefix_len) {
		length = srv->conf.ipv6_pd_prefix_len;
	}
	length = length > 64 ? 64 : length;
	length = length <= parent ? parent + 1 : length;

	for (; length <= 64; length++) {
		uint32_t size = 1U << (64 - length);
		uint32_t wanted = hint != NULL ? _subnet_of(hint) & (uint32_t)(srv->pd_space - 1) : 0;

		lease->prefix_len = length;
		if (wanted != 0 && wanted % size == 0 && wanted + (uint64_t)size <= srv->pd_space &&
			_subnet_free(srv, wanted, size, lease)) {
			lease->subnet = wanted;
			return 0;
		}

		for (uint64_t subnet = size; subnet + size <= srv->pd_space; subnet += size) {
			if (_subnet_free(srv, (uint32_t)subnet, size, lease)) {
				lease->subnet = (uint32_t)subnet;
				return 0;
			}
		}
	}

	return -1;
}

/*
 * The binding of a client, made when there is none. commit: the client may use
 * it, else it is only held for the request that follows an advertisement.
 */
struct dhcp_lease *dhcpv6_assign(struct dhcp_server *srv, int is_pd, const uint8_t *duid, int duid_len, uint32_t iaid,
								 const struct in6_addr *hint, int hint_len, int commit)
{
	struct dhcp_lease *lease = dhcpv6_find_lease(srv, is_pd, duid, duid_len, iaid);
	struct dhcp_static_lease6 *fixed = is_pd ? NULL : _static_of_client(srv, duid, duid_len, iaid);
	struct dhcp_static_pd *fixed_pd = is_pd ? srv->conf.static_pds : NULL;

	while (fixed_pd != NULL && (fixed_pd->duid_len != duid_len || fixed_pd->iaid != iaid ||
								memcmp(fixed_pd->duid, duid, (size_t)duid_len) != 0)) {
		fixed_pd = fixed_pd->next;
	}

	if (lease != NULL && ((fixed != NULL && lease->suffix != dhcpv6_suffix(&fixed->addr)) ||
						  (fixed_pd != NULL && (lease->subnet != _subnet_of(&fixed_pd->prefix) ||
												lease->prefix_len != fixed_pd->prefix_len)) ||
						  (is_pd && fixed_pd == NULL && !_delegation_fits(srv, lease)))) {
		dhcp_remove_lease(srv, lease);
		lease = NULL;
	}

	if (lease == NULL) {
		if (fixed != NULL) {
			struct dhcp_lease *holder = _lease_of_suffix(srv, dhcpv6_suffix(&fixed->addr));
			/* the same machine with another interface takes its reservation along */
			if (holder != NULL && _static_of_client(srv, holder->duid, holder->duid_len, holder->iaid) != fixed) {
				return NULL;
			}
			if (holder != NULL) {
				dhcp_remove_lease(srv, holder);
			}
		}

		lease = dhcp_lease_new(srv, 1);
		if (lease == NULL) {
			return NULL;
		}
		lease->active = 0;
		lease->is_pd = is_pd;
		lease->iaid = iaid;
		lease->duid_len = duid_len;
		memcpy(lease->duid, duid, (size_t)duid_len);

		if (fixed_pd != NULL) {
			lease->subnet = _subnet_of(&fixed_pd->prefix);
			lease->prefix_len = fixed_pd->prefix_len;
		} else if (is_pd) {
			if (_pick_subnet(srv, lease, hint, hint_len) != 0) {
				dhcp_remove_lease(srv, lease);
				return NULL;
			}
		} else if (fixed != NULL) {
			lease->suffix = dhcpv6_suffix(&fixed->addr);
			lease->prefix_len = 128;
			dhcp_lease_set_name(srv, lease, fixed->hostname);
		} else {
			lease->prefix_len = 128;
			if (_pick_suffix(srv, duid, duid_len, &lease->suffix) != 0) {
				dhcp_remove_lease(srv, lease);
				return NULL;
			}
		}
	}

	if (commit && !lease->active) {
		lease->active = 1;
		srv->leases_changed = 1;
	}
	if (commit || !lease->active) {
		lease->expires = time(NULL) + (commit ? srv->conf.lease_time : DHCPV6_ADVERTISE_HOLD);
		lease->loaded = 0;
		srv->leases_touched = 1;
	}

	return lease;
}

/* The address was found in use: keep it out of the pool for an hour. */
void dhcpv6_decline(struct dhcp_server *srv, struct dhcp_lease *lease)
{
	if (_static_of_client(srv, lease->duid, lease->duid_len, lease->iaid) != NULL) {
		dhcp_remove_lease(srv, lease);
		return;
	}

	memset(lease->duid, 0, sizeof(lease->duid));
	lease->duid_len = 0;
	lease->hostname[0] = '\0';
	lease->active = 0;
	lease->expires = time(NULL) + DHCP_DECLINE_TIME;
	lease->loaded = 0;
	srv->leases_changed = 1;
}

/* lease file ------------------------------------------------------------- */

static void _print_duid(FILE *fp, const uint8_t *duid, int len)
{
	for (int i = 0; i < len; i++) {
		fprintf(fp, "%s%02x", i > 0 ? ":" : "", duid[i]);
	}
}

/*
 * dnsmasq's lines, "duid <server>" and "<expiry> <iaid> <address> <name> <duid>",
 * one per prefix. A delegation is written the same way with "address/length",
 * which dnsmasq skips.
 */
void dhcpv6_write_leases(struct dhcp_server *srv, FILE *fp)
{
	if (srv->conf.server_duid_len > 0 && srv->conf.enable_ip6) {
		fputs("duid ", fp);
		_print_duid(fp, srv->conf.server_duid, srv->conf.server_duid_len);
		fputc('\n', fp);
	}

	for (struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		const struct dhcp_prefix *parent = lease->is_pd ? _delegation_parent(srv, lease) : NULL;
		int written = 0;

		if (!lease->is_ipv6 || !lease->active) {
			continue;
		}

		for (int i = 0; i <= srv->prefix_count; i++) {
			struct in6_addr addr = lease->ipv6;
			char ip[INET6_ADDRSTRLEN] = {0};

			/* the address of the file stays while no prefix is known */
			if (i == srv->prefix_count) {
				if (written) {
					break;
				}
			} else if (dhcp_prefix_preferred(srv, &srv->prefixes[i]) == 0) {
				continue;
			} else if (lease->is_pd) {
				if (&srv->prefixes[i] != parent || dhcpv6_delegated(&addr, parent, lease) != 0) {
					continue;
				}
			} else {
				dhcpv6_address(&addr, &srv->prefixes[i].prefix, lease->suffix);
			}

			inet_ntop(AF_INET6, &addr, ip, sizeof(ip));
			fprintf(fp, "%lu %u %s", (unsigned long)lease->expires, lease->iaid, ip);
			if (lease->is_pd) {
				fprintf(fp, "/%d", lease->prefix_len);
			}
			fprintf(fp, " %s ", lease->hostname[0] != '\0' ? lease->hostname : "*");
			_print_duid(fp, lease->duid, lease->duid_len);
			fputc('\n', fp);
			lease->ipv6 = addr;
			written = 1;
		}
	}
}

int dhcpv6_parse_duid(const char *text, uint8_t *duid, int max)
{
	int count = 0;

	while (*text != '\0') {
		unsigned int byte = 0;
		int used = 0;

		if (count >= max || !isxdigit((unsigned char)*text) || sscanf(text, "%2x%n", &byte, &used) != 1) {
			return -1;
		}
		duid[count++] = (uint8_t)byte;
		text += used;
		if (*text == ':') {
			text++;
		} else if (*text != '\0' && !isxdigit((unsigned char)*text)) {
			return -1;
		}
	}

	return count;
}

/* Adds a lease read from a file, unless the binding is already there. */
static void _load_lease(struct dhcp_server *srv, const struct dhcp_lease *item, const char *name)
{
	struct dhcp_lease *lease = NULL;

	if (item->duid_len <= 0 || item->prefix_len <= 0 || item->prefix_len > 128 ||
		(item->is_pd && (item->prefix_len <= 32 || item->prefix_len > 64)) || (!item->is_pd && item->suffix == 0) ||
		dhcpv6_find_lease(srv, item->is_pd, item->duid, item->duid_len, item->iaid) != NULL) {
		return;
	}

	lease = dhcp_lease_new(srv, 1);
	if (lease != NULL) {
		struct dhcp_lease *next = lease->next;
		*lease = *item;
		lease->next = next;
		lease->is_ipv6 = 1;
		lease->active = 1;
		lease->loaded = 1;
		dhcp_clean_name(lease->hostname, sizeof(lease->hostname), name, strcmp(name, "*") == 0 ? 0 : strlen(name));
	}
}

/* One IPv6 line of the lease file; address may carry "/length". */
void dhcpv6_load_line(struct dhcp_server *srv, time_t expires, const char *iaid, char *address, const char *name,
					  const char *duid)
{
	struct dhcp_lease item = {.expires = expires, .prefix_len = 128};
	char *slash = strchr(address, '/');
	char *end = NULL;

	if (slash != NULL) {
		*slash = '\0';
		item.is_pd = 1;
		item.prefix_len = atoi(slash + 1);
	}

	/* temporary addresses ("T<iaid>") are not served */
	item.iaid = (uint32_t)strtoul(iaid, &end, 10);
	if (!isdigit((unsigned char)iaid[0]) || *end != '\0' || inet_pton(AF_INET6, address, &item.ipv6) != 1) {
		return;
	}

	item.suffix = item.is_pd ? 0 : dhcpv6_suffix(&item.ipv6);
	item.subnet = item.is_pd ? _delegation_subnet(srv, &item.ipv6) : 0;
	item.duid_len = dhcpv6_parse_duid(duid, item.duid, sizeof(item.duid));
	_load_lease(srv, &item, name);
}

/*
 * Takes over the bindings of odhcpd:
 * "# <interface> <duid> <iaid hex> <name|-> <expiry|-1> <id hex> <length> [<address>/<length> ...]"
 */
void dhcpv6_import_odhcpd(struct dhcp_server *srv, const char *path)
{
	char line[2048];
	time_t now = time(NULL);
	FILE *fp = fopen(path, "re");
	int count = 0;

	if (fp == NULL) {
		tlog(TLOG_DEBUG, "dhcp: no odhcpd lease file %s: %s", path, strerror(errno));
		return;
	}

	while (fgets(line, sizeof(line), fp) != NULL) {
		char ifname[IF_NAMESIZE] = {0};
		char duid[2 * DHCP_DUID_LEN + 1] = {0};
		char name[256] = {0};
		unsigned int iaid = 0;
		long long expires = 0;
		unsigned long long id = 0;
		int length = 0;
		struct dhcp_lease item = {0};

		/* IPv4 lines have "ipv4" where the iaid is and do not scan */
		if (sscanf(line, "# %15s %256s %x %255s %lld %llx %d", ifname, duid, &iaid, name, &expires, &id, &length) !=
				7 ||
			strcmp(ifname, srv->conf.ifname) != 0 || (expires >= 0 && expires <= (long long)now)) {
			continue;
		}

		item.iaid = iaid;
		item.expires = expires < 0 ? 0 : (time_t)expires;
		item.prefix_len = length;
		item.is_pd = length <= 64;
		item.suffix = item.is_pd ? 0 : id;
		item.subnet = item.is_pd ? (uint32_t)id : 0;
		item.duid_len = dhcpv6_parse_duid(duid, item.duid, sizeof(item.duid));
		_load_lease(srv, &item, strcmp(name, "-") == 0 ? "*" : name);
		count++;
	}

	fclose(fp);
	tlog(TLOG_INFO, "dhcp: took over %d IPv6 leases from %s", count, path);
	srv->leases_changed = 1;
}
