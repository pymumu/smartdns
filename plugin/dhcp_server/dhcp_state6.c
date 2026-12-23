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

/* DHCPv6 address and prefix allocation, and the prefixes taken from the interface. */

#include "dhcp_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_addr.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <unistd.h>

#define DHCPV6_ADVERTISE_HOLD 60

static int dhcp_lease_expired(const struct dhcp_lease *lease, time_t now)
{
	return lease->expires != 0 && lease->expires <= now;
}

struct dhcpv6_prefix_candidate {
	struct in6_addr addr;
	struct in6_addr prefix;
	unsigned int preferred;
	unsigned int valid;
	int ifindex;
	int prefix_len;
	int score;
	int found;
};

struct dhcpv6_prefix_candidates {
	struct dhcpv6_prefix_candidate items[DHCP_MAX_IPV6_PREFIXES];
	int count;
};

static struct dhcp_lease *dhcp_find_v6_lease_in_range(struct dhcp_server *srv, const uint8_t *duid, int duid_len,
													  uint32_t iaid, const struct dhcp_ipv6_range *range);
static struct dhcp_lease *dhcp_find_v6_lease_in_prefix(struct dhcp_server *srv, const uint8_t *duid, int duid_len,
													   uint32_t iaid, const struct dhcp_ipv6_range *range);
static struct dhcp_lease *dhcp_find_v6_lease_by_addr(struct dhcp_server *srv, const struct in6_addr *addr);
static uint64_t dhcpv6_addr_tail64(const struct in6_addr *addr);
static void dhcpv6_set_addr_tail64(struct in6_addr *addr, uint64_t value);
static void dhcpv6_set_prefix_index(struct in6_addr *addr, int parent_len, int delegated_len, uint64_t index);
static int dhcpv6_addr_in_range(struct dhcp_server *srv, const struct in6_addr *addr);
static int dhcpv6_addr_in_any_range(struct dhcp_server *srv, const struct in6_addr *addr);
static int dhcpv6_addr_is_ula(const struct in6_addr *addr);
static int dhcpv6_addr_is_global_unicast(const struct in6_addr *addr);
static int dhcpv6_prefix_candidate_score(const struct in6_addr *addr, unsigned int flags, unsigned int preferred,
										 int prefix_len);
static int dhcpv6_prefix_equal(const struct in6_addr *a, const struct in6_addr *b, int prefix_len);
static void dhcpv6_insert_constructor_candidate(struct dhcpv6_prefix_candidates *candidates,
												struct dhcpv6_prefix_candidate *candidate);
static void dhcpv6_consider_constructor_addr(struct dhcp_server *srv, struct dhcpv6_prefix_candidates *candidates,
											 const struct ifaddrmsg *ifa, struct in6_addr *addr, unsigned int flags,
											 unsigned int preferred, unsigned int valid);
static void dhcpv6_process_addr_msg(struct dhcp_server *srv, struct dhcpv6_prefix_candidates *candidates,
									struct nlmsghdr *nlh);
static int dhcpv6_select_constructor_prefixes(struct dhcp_server *srv, struct dhcpv6_prefix_candidates *candidates);
static struct dhcp_static_lease6 *dhcp_find_static_lease6_by_client(struct dhcp_server *srv, const uint8_t *duid,
																	int duid_len, uint32_t iaid);
static uint32_t dhcpv6_client_hash(const uint8_t *duid, int duid_len, uint32_t iaid);
static struct dhcp_lease *dhcp_add_v6_lease_ex(struct dhcp_server *srv, const struct in6_addr *addr,
											   const uint8_t *duid, int duid_len, uint32_t iaid, const char *hostname,
											   int active, int is_pd, int prefix_len);
static struct dhcp_lease *dhcp_add_v6_lease(struct dhcp_server *srv, const struct in6_addr *addr, const uint8_t *duid,
											int duid_len, uint32_t iaid, const char *hostname, int active);
static struct dhcp_lease *dhcp_add_v6_pd_lease(struct dhcp_server *srv, const struct in6_addr *prefix,
											   const uint8_t *duid, int duid_len, uint32_t iaid, int prefix_len,
											   int active);
static int dhcp_static_lease6_addr_for_range(struct dhcp_static_lease6 *static_lease,
											 const struct dhcp_ipv6_range *range, struct in6_addr *addr);
static int dhcp_static_lease6_matches_addr(struct dhcp_server *srv, const uint8_t *duid, int duid_len, uint32_t iaid,
										   const struct in6_addr *addr);
static int dhcpv6_pd_prefix_in_config(struct dhcp_server *srv, const struct in6_addr *prefix, int prefix_len);
static int dhcpv6_pd_prefix_equal(const struct in6_addr *a, const struct in6_addr *b, int prefix_len);
static int dhcpv6_pd_prefix_available(struct dhcp_server *srv, const struct in6_addr *prefix, int prefix_len,
									  const uint8_t *duid, int duid_len, uint32_t iaid);
static struct dhcp_static_pd *dhcp_find_static_pd(struct dhcp_server *srv, const uint8_t *duid, int duid_len,
												  uint32_t iaid);
static int dhcp_allocate_static_ipv6_in_range(struct dhcp_server *srv, struct dhcp_ipv6_range *range,
											  const uint8_t *duid, int duid_len, uint32_t iaid, struct in6_addr *addr,
											  int active);
static int dhcp_allocate_ipv6_in_range(struct dhcp_server *srv, struct dhcp_ipv6_range *range, const uint8_t *duid,
									   int duid_len, uint32_t iaid, struct in6_addr *addr, int active);
static int dhcp_allocate_ipv6(struct dhcp_server *srv, const uint8_t *duid, int duid_len, uint32_t iaid,
							  struct in6_addr *addr, int active);
static int dhcp_allocate_ipv6_pd_from_parent(struct dhcp_server *srv, struct dhcp_ipv6_range *parent,
											 const uint8_t *duid, int duid_len, uint32_t iaid,
											 const struct in6_addr *requested_prefix, int requested_prefix_len,
											 struct in6_addr *prefix, int *prefix_len, int active);

struct dhcp_lease *dhcp_find_v6_lease(struct dhcp_server *srv, const uint8_t *duid, int duid_len, uint32_t iaid)
{
	time_t now = time(NULL);
	for (struct dhcp_lease *l = srv->leases; l; l = l->next) {
		if (l->is_ipv6 && !l->is_pd && l->iaid == iaid && l->duid_len == duid_len && !dhcp_lease_expired(l, now) &&
			memcmp(l->duid, duid, (size_t)duid_len) == 0) {
			return l;
		}
	}
	return NULL;
}

struct dhcp_lease *dhcp_find_v6_pd_lease(struct dhcp_server *srv, const uint8_t *duid, int duid_len, uint32_t iaid)
{
	time_t now = time(NULL);

	for (struct dhcp_lease *l = srv->leases; l; l = l->next) {
		if (l->is_ipv6 && l->is_pd && l->iaid == iaid && l->duid_len == duid_len && !dhcp_lease_expired(l, now) &&
			memcmp(l->duid, duid, (size_t)duid_len) == 0) {
			return l;
		}
	}

	return NULL;
}

static struct dhcp_lease *dhcp_find_v6_lease_in_range(struct dhcp_server *srv, const uint8_t *duid, int duid_len,
													  uint32_t iaid, const struct dhcp_ipv6_range *range)
{
	time_t now = time(NULL);

	for (struct dhcp_lease *l = srv->leases; l; l = l->next) {
		if (l->is_ipv6 && !l->is_pd && l->iaid == iaid && l->duid_len == duid_len && !dhcp_lease_expired(l, now) &&
			memcmp(l->duid, duid, (size_t)duid_len) == 0 && dhcpv6_addr_cmp(&l->ipv6, &range->start) >= 0 &&
			dhcpv6_addr_cmp(&l->ipv6, &range->end) <= 0) {
			return l;
		}
	}

	return NULL;
}

int dhcpv6_addr_in_prefix(const struct in6_addr *addr, const struct in6_addr *prefix, int prefix_len)
{
	struct in6_addr addr_prefix = *addr;
	struct in6_addr normalized_prefix = *prefix;

	if (prefix_len <= 0 || prefix_len > 128) {
		return 0;
	}

	dhcpv6_clear_host_bits(&addr_prefix, prefix_len);
	dhcpv6_clear_host_bits(&normalized_prefix, prefix_len);
	return memcmp(&addr_prefix, &normalized_prefix, sizeof(addr_prefix)) == 0;
}

static struct dhcp_lease *dhcp_find_v6_lease_in_prefix(struct dhcp_server *srv, const uint8_t *duid, int duid_len,
													   uint32_t iaid, const struct dhcp_ipv6_range *range)
{
	time_t now = time(NULL);

	for (struct dhcp_lease *l = srv->leases; l; l = l->next) {
		if (l->is_ipv6 && !l->is_pd && l->iaid == iaid && l->duid_len == duid_len && !dhcp_lease_expired(l, now) &&
			memcmp(l->duid, duid, (size_t)duid_len) == 0 &&
			dhcpv6_addr_in_prefix(&l->ipv6, &range->prefix, range->prefix_len)) {
			return l;
		}
	}

	return NULL;
}

static struct dhcp_lease *dhcp_find_v6_lease_by_addr(struct dhcp_server *srv, const struct in6_addr *addr)
{
	time_t now = time(NULL);
	for (struct dhcp_lease *l = srv->leases; l; l = l->next) {
		if (l->is_ipv6 && !l->is_pd && !dhcp_lease_expired(l, now) && memcmp(&l->ipv6, addr, sizeof(*addr)) == 0) {
			return l;
		}
	}
	return NULL;
}

static uint64_t dhcpv6_addr_tail64(const struct in6_addr *addr)
{
	uint64_t value = 0;
	for (int i = 8; i < 16; i++) {
		value = (value << 8) | addr->s6_addr[i];
	}
	return value;
}

static void dhcpv6_set_addr_tail64(struct in6_addr *addr, uint64_t value)
{
	for (int i = 15; i >= 8; i--) {
		addr->s6_addr[i] = value & 0xff;
		value >>= 8;
	}
}

static void dhcpv6_set_prefix_index(struct in6_addr *addr, int parent_len, int delegated_len, uint64_t index)
{
	for (int bit = delegated_len - 1; bit >= parent_len; bit--) {
		uint8_t mask = (uint8_t)(1U << (7 - (bit % 8)));

		if ((index & 1U) != 0) {
			addr->s6_addr[bit / 8] |= mask;
		} else {
			addr->s6_addr[bit / 8] &= (uint8_t)~mask;
		}
		index >>= 1;
	}
}

int dhcpv6_addr_cmp(const struct in6_addr *a, const struct in6_addr *b)
{
	return memcmp(a->s6_addr, b->s6_addr, sizeof(a->s6_addr));
}

static int dhcpv6_addr_in_range(struct dhcp_server *srv, const struct in6_addr *addr)
{
	return dhcpv6_addr_cmp(addr, &srv->conf.start_ip6) >= 0 && dhcpv6_addr_cmp(addr, &srv->conf.end_ip6) <= 0;
}

static int dhcpv6_addr_in_any_range(struct dhcp_server *srv, const struct in6_addr *addr)
{
	if (srv->conf.ipv6_range_count == 0) {
		return dhcpv6_addr_in_range(srv, addr);
	}

	for (int i = 0; i < srv->conf.ipv6_range_count; i++) {
		struct dhcp_ipv6_range *range = &srv->conf.ipv6_ranges[i];
		if (range->valid && dhcpv6_addr_cmp(addr, &range->start) >= 0 && dhcpv6_addr_cmp(addr, &range->end) <= 0) {
			return 1;
		}
	}

	return 0;
}

static int dhcpv6_addr_is_ula(const struct in6_addr *addr)
{
	return (addr->s6_addr[0] & 0xfe) == 0xfc;
}

static int dhcpv6_addr_is_global_unicast(const struct in6_addr *addr)
{
	return (addr->s6_addr[0] & 0xe0) == 0x20;
}

void dhcpv6_clear_host_bits(struct in6_addr *addr, int prefix_len)
{
	for (int bit = prefix_len; bit < 128; bit++) {
		addr->s6_addr[bit / 8] &= (uint8_t)~(1U << (7 - (bit % 8)));
	}
}

int dhcpv6_build_addr_from_prefix(struct in6_addr *out, const struct in6_addr *prefix, int prefix_len,
								  const struct in6_addr *host)
{
	if (prefix_len < 0 || prefix_len > 64) {
		return -1;
	}

	*out = *prefix;
	dhcpv6_clear_host_bits(out, prefix_len);
	for (int bit = prefix_len; bit < 128; bit++) {
		uint8_t mask = (uint8_t)(1U << (7 - (bit % 8)));
		if ((host->s6_addr[bit / 8] & mask) != 0) {
			out->s6_addr[bit / 8] |= mask;
		}
	}
	return 0;
}

static int dhcpv6_prefix_candidate_score(const struct in6_addr *addr, unsigned int flags, unsigned int preferred,
										 int prefix_len)
{
	if (prefix_len <= 0 || prefix_len > 64) {
		return -1;
	}

	if (IN6_IS_ADDR_UNSPECIFIED(addr) || IN6_IS_ADDR_LOOPBACK(addr) || IN6_IS_ADDR_MULTICAST(addr) ||
		IN6_IS_ADDR_LINKLOCAL(addr)) {
		return -1;
	}

	if ((flags & (IFA_F_TENTATIVE | IFA_F_DEPRECATED | IFA_F_TEMPORARY)) != 0) {
		return -1;
	}

	if (preferred == 0) {
		return -1;
	}

	if (dhcpv6_addr_is_global_unicast(addr)) {
		return 300;
	}

	if (dhcpv6_addr_is_ula(addr)) {
		return 200;
	}

	return 100;
}

static int dhcpv6_prefix_equal(const struct in6_addr *a, const struct in6_addr *b, int prefix_len)
{
	struct in6_addr prefix_a = *a;
	struct in6_addr prefix_b = *b;

	dhcpv6_clear_host_bits(&prefix_a, prefix_len);
	dhcpv6_clear_host_bits(&prefix_b, prefix_len);
	return memcmp(&prefix_a, &prefix_b, sizeof(prefix_a)) == 0;
}

static void dhcpv6_insert_constructor_candidate(struct dhcpv6_prefix_candidates *candidates,
												struct dhcpv6_prefix_candidate *candidate)
{
	int insert_at = candidates->count;

	for (int i = 0; i < candidates->count; i++) {
		struct dhcpv6_prefix_candidate *old = &candidates->items[i];

		if (old->prefix_len == candidate->prefix_len &&
			dhcpv6_prefix_equal(&old->prefix, &candidate->prefix, candidate->prefix_len)) {
			if (candidate->score > old->score ||
				(candidate->score == old->score && candidate->preferred > old->preferred)) {
				*old = *candidate;
			}
			return;
		}

		if (candidate->score > old->score ||
			(candidate->score == old->score && candidate->preferred > old->preferred)) {
			insert_at = i;
			break;
		}
	}

	if (candidates->count >= DHCP_MAX_IPV6_PREFIXES) {
		tlog(TLOG_WARN, "Ignore extra DHCPv6 constructor prefix because the maximum is %d", DHCP_MAX_IPV6_PREFIXES);
		return;
	}

	for (int i = candidates->count; i > insert_at; i--) {
		candidates->items[i] = candidates->items[i - 1];
	}
	candidates->items[insert_at] = *candidate;
	candidates->count++;
}

static void dhcpv6_consider_constructor_addr(struct dhcp_server *srv, struct dhcpv6_prefix_candidates *candidates,
											 const struct ifaddrmsg *ifa, struct in6_addr *addr, unsigned int flags,
											 unsigned int preferred, unsigned int valid)
{
	struct dhcpv6_prefix_candidate candidate;
	int score = 0;
	int target_ifindex = 0;

	if (srv->conf.ifname[0] != '\0') {
		target_ifindex = if_nametoindex(srv->conf.ifname);
		if (target_ifindex <= 0 || ifa->ifa_index != (unsigned int)target_ifindex) {
			return;
		}
	}

	score = dhcpv6_prefix_candidate_score(addr, flags, preferred, ifa->ifa_prefixlen);
	if (score < 0) {
		return;
	}

	memset(&candidate, 0, sizeof(candidate));
	candidate.addr = *addr;
	candidate.prefix = *addr;
	dhcpv6_clear_host_bits(&candidate.prefix, ifa->ifa_prefixlen);
	candidate.ifindex = ifa->ifa_index;
	candidate.prefix_len = ifa->ifa_prefixlen;
	candidate.preferred = preferred;
	candidate.valid = valid;
	candidate.score = score;
	candidate.found = 1;
	dhcpv6_insert_constructor_candidate(candidates, &candidate);
}

static void dhcpv6_process_addr_msg(struct dhcp_server *srv, struct dhcpv6_prefix_candidates *candidates,
									struct nlmsghdr *nlh)
{
	struct ifaddrmsg *ifa = NLMSG_DATA(nlh);
	struct rtattr *attr = IFA_RTA(ifa);
	int len = IFA_PAYLOAD(nlh);
	struct in6_addr addr;
	int have_addr = 0;
	unsigned int flags = ifa->ifa_flags;
	unsigned int preferred = UINT32_MAX;
	unsigned int valid = UINT32_MAX;

	if (ifa->ifa_family != AF_INET6) {
		return;
	}

	memset(&addr, 0, sizeof(addr));
	for (; RTA_OK(attr, len); attr = RTA_NEXT(attr, len)) {
		if ((attr->rta_type == IFA_LOCAL || attr->rta_type == IFA_ADDRESS) && RTA_PAYLOAD(attr) >= sizeof(addr)) {
			memcpy(&addr, RTA_DATA(attr), sizeof(addr));
			have_addr = 1;
		} else if (attr->rta_type == IFA_CACHEINFO && RTA_PAYLOAD(attr) >= sizeof(struct ifa_cacheinfo)) {
			const struct ifa_cacheinfo *cache = RTA_DATA(attr);
			preferred = cache->ifa_prefered;
			valid = cache->ifa_valid;
		} else if (attr->rta_type == IFA_FLAGS && RTA_PAYLOAD(attr) >= sizeof(flags)) {
			memcpy(&flags, RTA_DATA(attr), sizeof(flags));
		}
	}

	if (have_addr) {
		dhcpv6_consider_constructor_addr(srv, candidates, ifa, &addr, flags, preferred, valid);
	}
}

static int dhcpv6_select_constructor_prefixes(struct dhcp_server *srv, struct dhcpv6_prefix_candidates *candidates)
{
	int fd = -1;
	int ret = -1;
	uint32_t seq = (uint32_t)time(NULL);
	struct sockaddr_nl sa;
	struct {
		struct nlmsghdr nlh;
		struct ifaddrmsg ifa;
	} req;
	char buf[8192];

	memset(candidates, 0, sizeof(*candidates));
	memset(&sa, 0, sizeof(sa));
	memset(&req, 0, sizeof(req));

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0) {
		tlog(TLOG_WARN, "Failed to open netlink route socket for DHCPv6 constructor: %s", strerror(errno));
		goto out;
	}

	sa.nl_family = AF_NETLINK;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
		tlog(TLOG_WARN, "Failed to bind netlink route socket for DHCPv6 constructor: %s", strerror(errno));
		goto out;
	}

	req.nlh.nlmsg_len = sizeof(req);
	req.nlh.nlmsg_type = RTM_GETADDR;
	req.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	req.nlh.nlmsg_seq = seq;
	req.ifa.ifa_family = AF_INET6;

	if (send(fd, &req, sizeof(req), 0) != (ssize_t)sizeof(req)) {
		tlog(TLOG_WARN, "Failed to request IPv6 addresses from netlink: %s", strerror(errno));
		goto out;
	}

	for (;;) {
		ssize_t len = recv(fd, buf, sizeof(buf), 0);
		if (len < 0) {
			if (errno == EINTR) {
				continue;
			}
			tlog(TLOG_WARN, "Failed to receive IPv6 addresses from netlink: %s", strerror(errno));
			goto out;
		}

		for (struct nlmsghdr *nlh = (struct nlmsghdr *)buf; NLMSG_OK(nlh, (unsigned int)len);
			 nlh = NLMSG_NEXT(nlh, len)) {
			if (nlh->nlmsg_seq != seq) {
				continue;
			}

			if (nlh->nlmsg_type == NLMSG_DONE) {
				ret = candidates->count > 0 ? 0 : -1;
				goto out;
			}

			if (nlh->nlmsg_type == NLMSG_ERROR) {
				struct nlmsgerr *err = NLMSG_DATA(nlh);
				if (err->error != 0) {
					tlog(TLOG_WARN, "Netlink IPv6 address dump failed: %s", strerror(-err->error));
					goto out;
				}
				continue;
			}

			if (nlh->nlmsg_type == RTM_NEWADDR) {
				dhcpv6_process_addr_msg(srv, candidates, nlh);
			}
		}
	}

out:
	if (fd >= 0) {
		close(fd);
	}

	return ret;
}

int dhcp_refresh_ipv6_constructor(struct dhcp_server *srv)
{
	struct dhcpv6_prefix_candidates candidates;
	struct in6_addr start;
	struct in6_addr end;
	char prefix_str[INET6_ADDRSTRLEN] = {0};
	int changed = 0;

	if (!srv->conf.ipv6_constructor) {
		return 0;
	}

	if (dhcpv6_select_constructor_prefixes(srv, &candidates) != 0) {
		if (srv->conf.ipv6_constructor_ready) {
			tlog(TLOG_WARN, "No usable IPv6 prefix remains for DHCPv6 constructor on interface %s",
				 srv->conf.ifname[0] ? srv->conf.ifname : "<any>");
		}
		srv->conf.ipv6_range_count = 0;
		srv->conf.ipv6_prefix_count = 0;
		srv->conf.ipv6_constructor_ready = 0;
		return -1;
	}

	srv->conf.ipv6_range_count = 0;
	srv->conf.ipv6_prefix_count = 0;
	for (int i = 0; i < candidates.count; i++) {
		struct dhcpv6_prefix_candidate *candidate = &candidates.items[i];

		if (dhcpv6_build_addr_from_prefix(&start, &candidate->prefix, candidate->prefix_len,
										  &srv->conf.constructor_start_host6) != 0 ||
			dhcpv6_build_addr_from_prefix(&end, &candidate->prefix, candidate->prefix_len,
										  &srv->conf.constructor_end_host6) != 0 ||
			dhcpv6_addr_cmp(&start, &end) > 0) {
			tlog(TLOG_WARN, "Invalid DHCPv6 constructor range on interface %s",
				 srv->conf.ifname[0] ? srv->conf.ifname : "<any>");
			continue;
		}

		if (i == 0 && (!srv->conf.ipv6_constructor_ready || dhcpv6_addr_cmp(&srv->conf.start_ip6, &start) != 0 ||
					   dhcpv6_addr_cmp(&srv->conf.end_ip6, &end) != 0 ||
					   dhcpv6_addr_cmp(&srv->conf.prefix6, &candidate->prefix) != 0 ||
					   srv->conf.ipv6_constructor_prefix_len != candidate->prefix_len)) {
			changed = 1;
		}

		dhcp_add_ipv6_range(&srv->conf, &start, &end, candidate->prefix_len);
		dhcp_add_ipv6_prefix(&srv->conf, &candidate->prefix, candidate->prefix_len);
	}

	if (srv->conf.ipv6_range_count == 0) {
		srv->conf.ipv6_constructor_ready = 0;
		return -1;
	}

	if (changed || !srv->conf.ipv6_constructor_ready) {
		inet_ntop(AF_INET6, &srv->conf.prefix6, prefix_str, sizeof(prefix_str));
		tlog(TLOG_INFO, "DHCPv6 constructor selected %d prefix(es), primary %s/%d on interface %s",
			 srv->conf.ipv6_prefix_count, prefix_str, srv->conf.prefix6_len,
			 srv->conf.ifname[0] ? srv->conf.ifname : "<any>");
	}

	srv->conf.ipv6_constructor_prefix_len = srv->conf.prefix6_len;
	srv->conf.ipv6_constructor_ready = 1;
	return 0;
}

void dhcp_add_ipv6_range(struct dhcp_conf *conf, const struct in6_addr *start, const struct in6_addr *end,
						 int prefix_len)
{
	struct dhcp_ipv6_range *range = NULL;
	struct in6_addr prefix = *start;

	if (conf->ipv6_range_count >= DHCP_MAX_IPV6_PREFIXES) {
		return;
	}

	if (prefix_len <= 0 || prefix_len > 128) {
		prefix_len = 64;
	}
	dhcpv6_clear_host_bits(&prefix, prefix_len);

	range = &conf->ipv6_ranges[conf->ipv6_range_count++];
	memset(range, 0, sizeof(*range));
	range->start = *start;
	range->end = *end;
	range->prefix = prefix;
	range->prefix_len = prefix_len;
	range->valid = 1;

	if (conf->ipv6_range_count == 1) {
		conf->start_ip6 = *start;
		conf->end_ip6 = *end;
		conf->prefix6 = prefix;
		conf->prefix6_len = prefix_len;
	}
}

void dhcp_add_ipv6_prefix(struct dhcp_conf *conf, const struct in6_addr *prefix, int prefix_len)
{
	struct dhcp_ipv6_range *item = NULL;
	struct in6_addr network = *prefix;

	if (conf->ipv6_prefix_count >= DHCP_MAX_IPV6_PREFIXES) {
		return;
	}

	dhcpv6_clear_host_bits(&network, prefix_len);
	item = &conf->ipv6_prefixes[conf->ipv6_prefix_count++];
	memset(item, 0, sizeof(*item));
	item->prefix = network;
	item->prefix_len = prefix_len;
	item->valid = 1;

	if (conf->ipv6_prefix_count == 1) {
		conf->prefix6 = network;
		conf->prefix6_len = prefix_len;
	}
}

static struct dhcp_static_lease6 *dhcp_find_static_lease6_by_client(struct dhcp_server *srv, const uint8_t *duid,
																	int duid_len, uint32_t iaid)
{
	uint8_t mac[6] = {0};
	int has_mac = 0;

	if (duid_len >= 10 && duid[0] == 0x00 && duid[1] == 0x03 && duid[2] == 0x00 && duid[3] == 0x01) {
		memcpy(mac, duid + 4, sizeof(mac));
		has_mac = 1;
	} else if (duid_len >= 14 && duid[0] == 0x00 && duid[1] == 0x01 && duid[2] == 0x00 && duid[3] == 0x01) {
		memcpy(mac, duid + 8, sizeof(mac));
		has_mac = 1;
	}

	for (struct dhcp_static_lease6 *lease = srv->conf.static_leases6; lease; lease = lease->next) {
		if (lease->duid_len > 0 && lease->duid_len == duid_len && memcmp(lease->duid, duid, (size_t)duid_len) == 0 &&
			(!lease->has_iaid || lease->iaid == iaid)) {
			return lease;
		}
	}

	for (struct dhcp_static_lease6 *lease = srv->conf.static_leases6; has_mac && lease; lease = lease->next) {
		if (lease->has_mac && memcmp(lease->mac, mac, sizeof(mac)) == 0) {
			return lease;
		}
	}

	return NULL;
}

static uint32_t dhcpv6_client_hash(const uint8_t *duid, int duid_len, uint32_t iaid)
{
	uint32_t j = iaid;

	for (int i = 0; i < duid_len; i++) {
		j = duid[i] + (j << 6) + (j << 16) - j;
	}

	if (j == 0) {
		j = 1;
	}

	return j;
}

static struct dhcp_lease *dhcp_add_v6_lease_ex(struct dhcp_server *srv, const struct in6_addr *addr,
											   const uint8_t *duid, int duid_len, uint32_t iaid, const char *hostname,
											   int active, int is_pd, int prefix_len)
{
	struct dhcp_lease *lease = dhcp_lease_new(srv, 1);

	if (lease == NULL) {
		return NULL;
	}

	lease->is_pd = is_pd;
	lease->prefix_len = prefix_len;
	lease->active = active;
	lease->iaid = iaid;
	lease->ipv6 = *addr;
	memcpy(lease->duid, duid, (size_t)duid_len);
	lease->duid_len = duid_len;
	lease->expires = time(NULL) + (active ? srv->conf.lease_time : DHCPV6_ADVERTISE_HOLD);
	if (hostname != NULL && hostname[0] != '\0') {
		safe_strncpy(lease->hostname, hostname, sizeof(lease->hostname) - 1);
	}
	srv->leases_changed |= active;

	return lease;
}

static struct dhcp_lease *dhcp_add_v6_lease(struct dhcp_server *srv, const struct in6_addr *addr, const uint8_t *duid,
											int duid_len, uint32_t iaid, const char *hostname, int active)
{
	return dhcp_add_v6_lease_ex(srv, addr, duid, duid_len, iaid, hostname, active, 0, 128);
}

static struct dhcp_lease *dhcp_add_v6_pd_lease(struct dhcp_server *srv, const struct in6_addr *prefix,
											   const uint8_t *duid, int duid_len, uint32_t iaid, int prefix_len,
											   int active)
{
	return dhcp_add_v6_lease_ex(srv, prefix, duid, duid_len, iaid, NULL, active, 1, prefix_len);
}

static int dhcp_static_lease6_addr_for_range(struct dhcp_static_lease6 *static_lease,
											 const struct dhcp_ipv6_range *range, struct in6_addr *addr)
{
	if (static_lease->prefix_relative) {
		if (dhcpv6_build_addr_from_prefix(addr, &range->prefix, range->prefix_len, &static_lease->addr) != 0) {
			return -1;
		}
		return 0;
	}

	if (!dhcpv6_addr_in_prefix(&static_lease->addr, &range->prefix, range->prefix_len)) {
		return -1;
	}

	*addr = static_lease->addr;
	return 0;
}

static int dhcp_static_lease6_matches_addr(struct dhcp_server *srv, const uint8_t *duid, int duid_len, uint32_t iaid,
										   const struct in6_addr *addr)
{
	struct dhcp_static_lease6 *static_lease = dhcp_find_static_lease6_by_client(srv, duid, duid_len, iaid);

	if (static_lease == NULL) {
		return 0;
	}

	if (srv->conf.ipv6_range_count <= 0) {
		return !static_lease->prefix_relative && dhcpv6_addr_cmp(&static_lease->addr, addr) == 0;
	}

	for (int i = 0; i < srv->conf.ipv6_range_count; i++) {
		struct dhcp_ipv6_range *range = &srv->conf.ipv6_ranges[i];
		struct in6_addr static_addr;

		if (!range->valid) {
			continue;
		}

		if (dhcp_static_lease6_addr_for_range(static_lease, range, &static_addr) == 0 &&
			dhcpv6_addr_cmp(&static_addr, addr) == 0) {
			return 1;
		}
	}

	return 0;
}

static int dhcpv6_pd_prefix_in_config(struct dhcp_server *srv, const struct in6_addr *prefix, int prefix_len)
{
	if (prefix_len <= 0 || prefix_len > 128) {
		return 0;
	}

	if (srv->conf.ipv6_prefix_count > 0) {
		for (int i = 0; i < srv->conf.ipv6_prefix_count; i++) {
			struct dhcp_ipv6_range *parent = &srv->conf.ipv6_prefixes[i];

			if (!parent->valid || parent->prefix_len > prefix_len) {
				continue;
			}
			if (dhcpv6_addr_in_prefix(prefix, &parent->prefix, parent->prefix_len)) {
				return 1;
			}
		}
		return 0;
	}

	if (srv->conf.prefix6_len <= 0 || srv->conf.prefix6_len > prefix_len) {
		return 0;
	}

	return dhcpv6_addr_in_prefix(prefix, &srv->conf.prefix6, srv->conf.prefix6_len);
}

static int dhcpv6_pd_prefix_equal(const struct in6_addr *a, const struct in6_addr *b, int prefix_len)
{
	struct in6_addr prefix_a = *a;
	struct in6_addr prefix_b = *b;

	dhcpv6_clear_host_bits(&prefix_a, prefix_len);
	dhcpv6_clear_host_bits(&prefix_b, prefix_len);
	return memcmp(&prefix_a, &prefix_b, sizeof(prefix_a)) == 0;
}

static int dhcpv6_pd_prefix_available(struct dhcp_server *srv, const struct in6_addr *prefix, int prefix_len,
									  const uint8_t *duid, int duid_len, uint32_t iaid)
{
	time_t now = time(NULL);

	if (!dhcpv6_pd_prefix_in_config(srv, prefix, prefix_len)) {
		return 0;
	}

	for (struct dhcp_lease *lease = srv->leases; lease; lease = lease->next) {
		if (!lease->is_ipv6 || !lease->is_pd || lease->prefix_len != prefix_len || dhcp_lease_expired(lease, now) ||
			!dhcpv6_pd_prefix_equal(&lease->ipv6, prefix, prefix_len)) {
			continue;
		}

		if (lease->iaid == iaid && lease->duid_len == duid_len && memcmp(lease->duid, duid, (size_t)duid_len) == 0) {
			return 1;
		}

		return 0;
	}

	return 1;
}

static struct dhcp_static_pd *dhcp_find_static_pd(struct dhcp_server *srv, const uint8_t *duid, int duid_len,
												  uint32_t iaid)
{
	for (struct dhcp_static_pd *pd = srv->conf.static_pds; pd; pd = pd->next) {
		if (pd->iaid == iaid && pd->duid_len == duid_len && memcmp(pd->duid, duid, (size_t)duid_len) == 0) {
			return pd;
		}
	}

	return NULL;
}

static int dhcp_allocate_static_ipv6_in_range(struct dhcp_server *srv, struct dhcp_ipv6_range *range,
											  const uint8_t *duid, int duid_len, uint32_t iaid, struct in6_addr *addr,
											  int active)
{
	struct dhcp_static_lease6 *static_lease = dhcp_find_static_lease6_by_client(srv, duid, duid_len, iaid);
	struct dhcp_lease *lease = NULL;
	struct dhcp_lease *addr_lease = NULL;
	const char *lease_hostname = NULL;
	struct in6_addr static_addr;

	if (static_lease == NULL) {
		return 1;
	}

	if (dhcp_static_lease6_addr_for_range(static_lease, range, &static_addr) != 0) {
		return 1;
	}

	addr_lease = dhcp_find_v6_lease_by_addr(srv, &static_addr);
	if (addr_lease != NULL && (addr_lease->iaid != iaid || addr_lease->duid_len != duid_len ||
							   memcmp(addr_lease->duid, duid, (size_t)duid_len) != 0)) {
		char ip_str[INET6_ADDRSTRLEN] = {0};
		inet_ntop(AF_INET6, &static_addr, ip_str, sizeof(ip_str));
		tlog(TLOG_WARN, "DHCPv6 static lease address %s is already used by another client", ip_str);
		return -1;
	}

	lease = dhcp_find_v6_lease_in_prefix(srv, duid, duid_len, iaid, range);
	if (lease != NULL && dhcpv6_addr_cmp(&lease->ipv6, &static_addr) != 0) {
		dhcp_remove_lease(srv, lease);
		lease = NULL;
	}

	lease_hostname = static_lease->hostname[0] ? static_lease->hostname : NULL;
	if (lease == NULL) {
		lease = dhcp_add_v6_lease(srv, &static_addr, duid, duid_len, iaid, lease_hostname, active);
	} else {
		if (active && !lease->active) {
			lease->active = 1;
			srv->leases_changed = 1;
		}
		lease->expires = time(NULL) + srv->conf.lease_time;
		if (lease_hostname != NULL) {
			safe_strncpy(lease->hostname, lease_hostname, sizeof(lease->hostname) - 1);
		}
		srv->leases_touched = 1;
	}

	if (lease == NULL) {
		return -1;
	}

	*addr = static_addr;
	return 0;
}

static int dhcp_allocate_ipv6_in_range(struct dhcp_server *srv, struct dhcp_ipv6_range *range, const uint8_t *duid,
									   int duid_len, uint32_t iaid, struct in6_addr *addr, int active)
{
	if (!srv->conf.enable_ip6)
		return -1;

	if (duid_len <= 0 || (size_t)duid_len > sizeof(((struct dhcp_lease *)0)->duid)) {
		return -1;
	}

	if ((srv->conf.ipv6_flags & DHCP_IPV6_F_MANAGED) == 0) {
		return -1;
	}

	if (srv->conf.ipv6_constructor && !srv->conf.ipv6_constructor_ready) {
		return -1;
	}

	int static_ret = dhcp_allocate_static_ipv6_in_range(srv, range, duid, duid_len, iaid, addr, active);
	if (static_ret <= 0) {
		return static_ret;
	}

	// Check existing lease
	struct dhcp_lease *lease = dhcp_find_v6_lease_in_range(srv, duid, duid_len, iaid, range);
	if (lease != NULL) {
		if (dhcpv6_addr_cmp(&lease->ipv6, &range->start) < 0 || dhcpv6_addr_cmp(&lease->ipv6, &range->end) > 0) {
			char old_addr[INET6_ADDRSTRLEN] = {0};
			inet_ntop(AF_INET6, &lease->ipv6, old_addr, sizeof(old_addr));
			tlog(TLOG_INFO, "Drop DHCPv6 lease %s because it is outside the current address range", old_addr);
			dhcp_remove_lease(srv, lease);
			lease = NULL;
		}
	}

	if (lease != NULL) {
		if (active) {
			srv->leases_changed |= !lease->active;
			srv->leases_touched = 1;
			lease->active = 1;
			lease->expires = time(NULL) + srv->conf.lease_time;
		}
		*addr = lease->ipv6;
		return 0;
	}

	uint64_t start_part = dhcpv6_addr_tail64(&range->start);
	uint64_t end_part = dhcpv6_addr_tail64(&range->end);
	if (end_part < start_part) {
		return -1;
	}

	uint64_t range_size = end_part - start_part + 1;
	uint32_t hash = dhcpv6_client_hash(duid, duid_len, iaid);

	for (uint64_t attempt = 0; attempt < range_size; attempt++) {
		uint64_t offset = (hash + srv->addr_epoch6 + attempt) % range_size;
		struct in6_addr candidate = range->start;
		dhcpv6_set_addr_tail64(&candidate, start_part + offset);

		if (dhcp_find_v6_lease_by_addr(srv, &candidate) == NULL) {
			*addr = candidate;
			return dhcp_add_v6_lease(srv, &candidate, duid, duid_len, iaid, NULL, active) != NULL ? 0 : -1;
		}
	}

	return -1;
}

static int dhcp_allocate_ipv6(struct dhcp_server *srv, const uint8_t *duid, int duid_len, uint32_t iaid,
							  struct in6_addr *addr, int active)
{
	struct dhcp_ipv6_range fallback_range;
	struct dhcp_ipv6_range *range = NULL;

	if (srv->conf.ipv6_range_count > 0) {
		range = &srv->conf.ipv6_ranges[0];
	} else {
		memset(&fallback_range, 0, sizeof(fallback_range));
		fallback_range.start = srv->conf.start_ip6;
		fallback_range.end = srv->conf.end_ip6;
		fallback_range.valid = 1;
		range = &fallback_range;
	}

	return dhcp_allocate_ipv6_in_range(srv, range, duid, duid_len, iaid, addr, active);
}

int dhcp_allocate_ipv6_all(struct dhcp_server *srv, const uint8_t *duid, int duid_len, uint32_t iaid,
						   struct in6_addr *addrs, int max_addrs, int active)
{
	int count = 0;

	if ((srv->conf.ipv6_flags & DHCP_IPV6_F_MANAGED) == 0) {
		return -1;
	}

	if (srv->conf.ipv6_range_count <= 0) {
		return dhcp_allocate_ipv6(srv, duid, duid_len, iaid, addrs, active) == 0 ? 1 : -1;
	}

	for (int i = 0; i < srv->conf.ipv6_range_count && count < max_addrs; i++) {
		struct dhcp_ipv6_range *range = &srv->conf.ipv6_ranges[i];
		if (!range->valid) {
			continue;
		}

		if (dhcp_allocate_ipv6_in_range(srv, range, duid, duid_len, iaid, &addrs[count], active) == 0) {
			count++;
		}
	}

	return count > 0 ? count : -1;
}

static int dhcp_allocate_ipv6_pd_from_parent(struct dhcp_server *srv, struct dhcp_ipv6_range *parent,
											 const uint8_t *duid, int duid_len, uint32_t iaid,
											 const struct in6_addr *requested_prefix, int requested_prefix_len,
											 struct in6_addr *prefix, int *prefix_len, int active)
{
	struct dhcp_lease *lease = NULL;
	struct dhcp_static_pd *static_pd = NULL;
	int delegated_len = srv->conf.ipv6_pd_prefix_len > 0 ? srv->conf.ipv6_pd_prefix_len : 64;
	int variable_bits = delegated_len - parent->prefix_len;
	uint64_t prefix_count = 1;
	uint64_t max_attempts = 0;
	uint32_t hash = 0;

	if (!parent->valid || parent->prefix_len <= 0 || parent->prefix_len > 128) {
		return -1;
	}
	if (delegated_len < parent->prefix_len || delegated_len > 128) {
		return -1;
	}

	static_pd = dhcp_find_static_pd(srv, duid, duid_len, iaid);
	if (static_pd != NULL && static_pd->prefix_len == delegated_len &&
		dhcpv6_pd_prefix_available(srv, &static_pd->prefix, static_pd->prefix_len, duid, duid_len, iaid)) {
		lease = dhcp_find_v6_pd_lease(srv, duid, duid_len, iaid);
		if (lease != NULL && (!dhcpv6_pd_prefix_equal(&lease->ipv6, &static_pd->prefix, delegated_len) ||
							  lease->prefix_len != delegated_len)) {
			dhcp_remove_lease(srv, lease);
			lease = NULL;
		}
		if (lease == NULL &&
			dhcp_add_v6_pd_lease(srv, &static_pd->prefix, duid, duid_len, iaid, delegated_len, active) == NULL) {
			return -1;
		}
		if (lease != NULL) {
			if (active && !lease->active) {
				lease->active = 1;
				srv->leases_changed = 1;
			}
			lease->expires = time(NULL) + srv->conf.lease_time;
			srv->leases_touched = 1;
		}
		*prefix = static_pd->prefix;
		*prefix_len = delegated_len;
		return 0;
	}

	lease = dhcp_find_v6_pd_lease(srv, duid, duid_len, iaid);
	if (lease != NULL) {
		if (lease->prefix_len == delegated_len &&
			dhcpv6_pd_prefix_available(srv, &lease->ipv6, lease->prefix_len, duid, duid_len, iaid)) {
			if (active) {
				srv->leases_changed |= !lease->active;
				srv->leases_touched = 1;
				lease->active = 1;
				lease->expires = time(NULL) + srv->conf.lease_time;
			}
			*prefix = lease->ipv6;
			*prefix_len = lease->prefix_len;
			return 0;
		}

		dhcp_remove_lease(srv, lease);
	}

	if (requested_prefix != NULL && requested_prefix_len == delegated_len &&
		dhcpv6_pd_prefix_available(srv, requested_prefix, requested_prefix_len, duid, duid_len, iaid)) {
		struct in6_addr candidate = *requested_prefix;

		dhcpv6_clear_host_bits(&candidate, delegated_len);
		if (dhcp_add_v6_pd_lease(srv, &candidate, duid, duid_len, iaid, delegated_len, active) == NULL) {
			return -1;
		}
		*prefix = candidate;
		*prefix_len = delegated_len;
		return 0;
	}

	if (variable_bits >= 64) {
		prefix_count = UINT64_MAX;
	} else {
		prefix_count = 1ULL << variable_bits;
	}
	/* every lease can occupy one prefix only */
	max_attempts = prefix_count > DHCP_MAX_LEASES + 1 ? DHCP_MAX_LEASES + 1 : prefix_count;

	hash = dhcpv6_client_hash(duid, duid_len, iaid);
	for (uint64_t attempt = 0; attempt < max_attempts; attempt++) {
		uint64_t index = (hash + srv->addr_epoch6 + attempt) % prefix_count;
		struct in6_addr candidate = parent->prefix;

		dhcpv6_clear_host_bits(&candidate, parent->prefix_len);
		dhcpv6_set_prefix_index(&candidate, parent->prefix_len, delegated_len, index);
		dhcpv6_clear_host_bits(&candidate, delegated_len);

		if (dhcpv6_pd_prefix_available(srv, &candidate, delegated_len, duid, duid_len, iaid)) {
			if (dhcp_add_v6_pd_lease(srv, &candidate, duid, duid_len, iaid, delegated_len, active) == NULL) {
				return -1;
			}
			*prefix = candidate;
			*prefix_len = delegated_len;
			return 0;
		}
	}

	return -1;
}

int dhcp_allocate_ipv6_pd(struct dhcp_server *srv, const uint8_t *duid, int duid_len, uint32_t iaid,
						  const struct in6_addr *requested_prefix, int requested_prefix_len, struct in6_addr *prefix,
						  int *prefix_len, int active)
{
	struct dhcp_ipv6_range fallback_prefix;

	if (!srv->conf.enable_ip6 || (srv->conf.ipv6_flags & DHCP_IPV6_F_PD) == 0) {
		return -1;
	}

	if (duid_len <= 0 || (size_t)duid_len > sizeof(((struct dhcp_lease *)0)->duid)) {
		return -1;
	}

	if (srv->conf.ipv6_constructor && !srv->conf.ipv6_constructor_ready) {
		return -1;
	}

	if (srv->conf.ipv6_prefix_count > 0) {
		for (int i = 0; i < srv->conf.ipv6_prefix_count; i++) {
			struct dhcp_ipv6_range *parent = &srv->conf.ipv6_prefixes[i];

			if (dhcp_allocate_ipv6_pd_from_parent(srv, parent, duid, duid_len, iaid, requested_prefix,
												  requested_prefix_len, prefix, prefix_len, active) == 0) {
				return 0;
			}
		}
		return -1;
	}

	memset(&fallback_prefix, 0, sizeof(fallback_prefix));
	fallback_prefix.prefix = srv->conf.prefix6;
	fallback_prefix.prefix_len = srv->conf.prefix6_len;
	fallback_prefix.valid = srv->conf.prefix6_len > 0;

	return dhcp_allocate_ipv6_pd_from_parent(srv, &fallback_prefix, duid, duid_len, iaid, requested_prefix,
											 requested_prefix_len, prefix, prefix_len, active);
}

int dhcp_ipv6_lease_valid(struct dhcp_server *srv, const struct dhcp_lease *lease)
{
	if (!srv->conf.enable_ip6 || (srv->conf.ipv6_constructor && !srv->conf.ipv6_constructor_ready)) {
		return 0;
	}

	if (lease->is_pd) {
		return dhcpv6_pd_prefix_available(srv, &lease->ipv6, lease->prefix_len, lease->duid, lease->duid_len,
										  lease->iaid) > 0 ||
			   dhcp_find_v6_pd_lease(srv, lease->duid, lease->duid_len, lease->iaid) == lease;
	}

	return dhcpv6_addr_in_any_range(srv, &lease->ipv6) ||
		   dhcp_static_lease6_matches_addr(srv, lease->duid, lease->duid_len, lease->iaid, &lease->ipv6);
}

void dhcp_ipv6_prefix_changed(struct dhcp_server *srv)
{
	struct dhcp_lease *lease = srv->leases;

	if (!srv->conf.ipv6_constructor) {
		return;
	}

	dhcp_refresh_ipv6_constructor(srv);
	while (lease != NULL) {
		struct dhcp_lease *next = lease->next;
		if (lease->is_ipv6 && !(lease->is_pd ? srv->conf.ipv6_constructor_ready &&
												   dhcpv6_pd_prefix_in_config(srv, &lease->ipv6, lease->prefix_len)
											 : dhcp_ipv6_lease_valid(srv, lease))) {
			char ip_str[INET6_ADDRSTRLEN] = {0};
			inet_ntop(AF_INET6, &lease->ipv6, ip_str, sizeof(ip_str));
			tlog(TLOG_INFO, "dhcp: drop lease %s, the prefix changed", ip_str);
			dhcp_remove_lease(srv, lease);
		}
		lease = next;
	}
	dhcp_send_ra(srv, NULL);
}
