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

/* DHCPv6 messages and router advertisements. */

#include "dhcp_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/icmp6.h>
#include <sys/socket.h>

#define DHCPV6_SOLICIT 1
#define DHCPV6_ADVERTISE 2
#define DHCPV6_REQUEST 3
#define DHCPV6_CONFIRM 4
#define DHCPV6_RENEW 5
#define DHCPV6_REBIND 6
#define DHCPV6_REPLY 7
#define DHCPV6_RELEASE 8
#define DHCPV6_DECLINE 9
#define DHCPV6_INFORMATION_REQUEST 11

#define DHCPV6_OPT_CLIENTID 1
#define DHCPV6_OPT_SERVERID 2
#define DHCPV6_OPT_IA_NA 3
#define DHCPV6_OPT_IAADDR 5
#define DHCPV6_OPT_ORO 6
#define DHCPV6_OPT_AUTH 11
#define DHCPV6_OPT_STATUS_CODE 13
#define DHCPV6_OPT_RECONF_ACCEPT 20
#define DHCPV6_OPT_DNS_SERVERS 23
#define DHCPV6_OPT_DOMAIN_LIST 24
#define DHCPV6_OPT_IA_PD 25
#define DHCPV6_OPT_IA_PREFIX 26
#define DHCPV6_OPT_CLIENT_FQDN 39

#define DHCPV6_STATUS_SUCCESS 0
#define DHCPV6_STATUS_NO_ADDRS 2
#define DHCPV6_STATUS_NO_BINDING 3
#define DHCPV6_STATUS_NOT_ON_LINK 4
#define DHCPV6_STATUS_NO_PREFIX 6

/* IA options of one message that are answered */
#define DHCPV6_MAX_IAS 8

#define DHCP_ND_RA_FLAG_MANAGED 0x80
#define DHCP_ND_RA_FLAG_OTHER 0x40
#define DHCP_ND_OPT_PI_FLAG_ONLINK 0x80
#define DHCP_ND_OPT_PI_FLAG_AUTO 0x40
#define DHCP_ND_OPT_PI 3
#define DHCP_ND_OPT_MTU 5
#define DHCP_ND_OPT_RDNSS 25
#define DHCP_ND_OPT_DNSSL 31

static void _put16(uint8_t *ptr, uint16_t value)
{
	value = htons(value);
	memcpy(ptr, &value, sizeof(value));
}

static void _put32(uint8_t *ptr, uint32_t value)
{
	value = htonl(value);
	memcpy(ptr, &value, sizeof(value));
}

static uint16_t _get16(const uint8_t *ptr)
{
	return (uint16_t)((ptr[0] << 8) | ptr[1]);
}

static const uint8_t *dhcpv6_find_option(const uint8_t *options, size_t len, uint16_t code, uint16_t *opt_len);
static size_t dhcpv6_encode_domain_list(uint8_t *buf, size_t buf_len, const char *domain_search);

static void dhcp_send_v6_packet(struct dhcp_server *srv, const void *buf, size_t len, const struct sockaddr_in6 *from)
{
	struct sockaddr_in6 to = *from;

	/* clients listen on their port; the source port of the request does not matter */
	to.sin6_port = htons(DHCPV6_PORT_CLIENT);
	if (sendto(srv->sock6, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
		tlog(TLOG_WARN, "dhcp: send DHCPv6 reply failed: %s", strerror(errno));
	}
}

static int _dns_servers6(struct dhcp_server *srv, struct in6_addr *dns6, int max_dns)
{
	static const uint8_t zero[8] = {0};
	const struct dhcp_conf *conf = &srv->conf;
	int count = 0;

	/* without configuration this host is the resolver */
	if (conf->dns_server6_count == 0) {
		if (!IN6_IS_ADDR_UNSPECIFIED(&srv->server_ip6) && max_dns > 0) {
			dns6[count++] = srv->server_ip6;
		}
		return count;
	}

	for (int i = 0; i < conf->dns_server6_count && count < max_dns; i++) {
		const struct in6_addr *configured = &conf->dns_servers6[i];

		/* an interface id is combined with every prefix */
		if (memcmp(configured->s6_addr, zero, sizeof(zero)) == 0 && !IN6_IS_ADDR_UNSPECIFIED(configured)) {
			for (int j = 0; j < srv->prefix_count && count < max_dns; j++) {
				if (dhcp_prefix_preferred(srv, &srv->prefixes[j]) != 0) {
					dhcpv6_address(&dns6[count++], &srv->prefixes[j].prefix, dhcpv6_suffix(configured));
				}
			}
			continue;
		}

		dns6[count++] = *configured;
	}

	return count;
}

static const uint8_t *dhcpv6_find_option(const uint8_t *options, size_t len, uint16_t code, uint16_t *opt_len)
{
	size_t offset = 0;
	while (offset + 4 <= len) {
		uint16_t c = 0;
		uint16_t l = 0;
		memcpy(&c, options + offset, sizeof(c));
		memcpy(&l, options + offset + 2, sizeof(l));
		c = ntohs(c);
		l = ntohs(l);
		if (offset + 4 + l > len) {
			return NULL;
		}
		if (c == code) {
			if (opt_len)
				*opt_len = l;
			return options + offset + 4;
		}
		offset += 4 + l;
	}
	return NULL;
}

static uint8_t *dhcpv6_add_option(uint8_t *ptr, uint8_t *end, uint16_t code, uint16_t len, const void *data)
{
	if (ptr == NULL || end == NULL || ptr > end || (size_t)(end - ptr) < 4U + len) {
		return NULL;
	}

	_put16(ptr, code);
	ptr += 2;
	_put16(ptr, len);
	ptr += 2;
	if (len > 0 && data) {
		memcpy(ptr, data, len);
		ptr += len;
	}
	return ptr;
}

static int dhcpv6_option_requested(const uint8_t *options, size_t len, uint16_t code)
{
	uint16_t oro_len = 0;
	const uint8_t *oro = dhcpv6_find_option(options, len, DHCPV6_OPT_ORO, &oro_len);
	if (oro == NULL) {
		return 0;
	}

	for (uint16_t offset = 0; offset + 2 <= oro_len; offset += 2) {
		if (_get16(oro + offset) == code) {
			return 1;
		}
	}

	return 0;
}

static size_t dhcpv6_encode_domain_name(uint8_t *buf, size_t buf_len, const char *domain)
{
	char domain_buf[256];
	char *name = domain_buf;
	uint8_t *ptr = buf;

	if (safe_strncpy(domain_buf, domain, sizeof(domain_buf) - 1) == NULL) {
		return 0;
	}

	name = dhcp_trim(name);
	if (name[0] == '\0') {
		return 0;
	}

	size_t name_len = strlen(name);
	if (name_len > 0 && name[name_len - 1] == '.') {
		name[name_len - 1] = '\0';
	}

	while (name[0] != '\0') {
		char *dot = strchr(name, '.');
		size_t label_len = dot != NULL ? (size_t)(dot - name) : strlen(name);

		if (label_len == 0 || label_len > 63 || (size_t)(ptr - buf) + 1 + label_len + 1 > buf_len) {
			return 0;
		}

		*ptr++ = (uint8_t)label_len;
		memcpy(ptr, name, label_len);
		ptr += label_len;

		if (dot == NULL) {
			break;
		}
		name = dot + 1;
	}

	if ((size_t)(ptr - buf) + 1 > buf_len) {
		return 0;
	}
	*ptr++ = 0;
	return (size_t)(ptr - buf);
}

static size_t dhcpv6_encode_domain_list(uint8_t *buf, size_t buf_len, const char *domain_search)
{
	char search_buf[256];
	char *saveptr = NULL;
	uint8_t *ptr = buf;

	if (safe_strncpy(search_buf, domain_search, sizeof(search_buf) - 1) == NULL) {
		return 0;
	}

	for (char *item = strtok_r(search_buf, ",;", &saveptr); item != NULL; item = strtok_r(NULL, ",;", &saveptr)) {
		size_t len = dhcpv6_encode_domain_name(ptr, buf_len - (size_t)(ptr - buf), item);
		if (len == 0) {
			return 0;
		}
		ptr += len;
	}

	return (size_t)(ptr - buf);
}

static uint8_t *dhcpv6_add_dns_servers_option(uint8_t *opt, uint8_t *end, struct dhcp_server *srv)
{
	struct in6_addr dns6[DHCP_MAX_IPV6_DNS_SERVERS + 1];
	int dns_count = _dns_servers6(srv, dns6, (int)(sizeof(dns6) / sizeof(dns6[0])));

	if (dns_count == 0) {
		return opt;
	}

	return dhcpv6_add_option(opt, end, DHCPV6_OPT_DNS_SERVERS, (uint16_t)(dns_count * sizeof(dns6[0])), dns6);
}

static uint8_t *dhcpv6_add_domain_list_option(uint8_t *opt, uint8_t *end, struct dhcp_server *srv)
{
	uint8_t domain_data[256];
	size_t domain_len = 0;

	if (srv->conf.domain_search[0] == '\0') {
		return opt;
	}

	domain_len = dhcpv6_encode_domain_list(domain_data, sizeof(domain_data), srv->conf.domain_search);
	if (domain_len == 0 || domain_len > UINT16_MAX) {
		return opt;
	}

	return dhcpv6_add_option(opt, end, DHCPV6_OPT_DOMAIN_LIST, (uint16_t)domain_len, domain_data);
}

/* the DNS options the client asked for */
static uint8_t *dhcpv6_add_requested_options(uint8_t *opt, uint8_t *end, struct dhcp_server *srv,
											 const struct dhcpv6_packet *packet, size_t len)
{
	size_t options_len = len - sizeof(struct dhcpv6_packet);

	if (dhcpv6_option_requested(packet->options, options_len, DHCPV6_OPT_DNS_SERVERS)) {
		opt = dhcpv6_add_dns_servers_option(opt, end, srv);
	}

	if (dhcpv6_option_requested(packet->options, options_len, DHCPV6_OPT_DOMAIN_LIST)) {
		opt = dhcpv6_add_domain_list_option(opt, end, srv);
	}

	return opt;
}

static uint8_t *dhcp_ra_add_prefix_option(uint8_t *ptr, const struct dhcp_prefix *prefix, uint32_t valid_lifetime,
										  uint32_t preferred_lifetime, int autonomous)
{
	*ptr++ = DHCP_ND_OPT_PI;
	*ptr++ = 4;
	/* hosts only configure themselves in a /64 (RFC 4862). The LAN is the first one of a larger prefix, the
	 * others are for delegation and not on this link. */
	*ptr++ = 64;
	*ptr++ = DHCP_ND_OPT_PI_FLAG_ONLINK | (autonomous ? DHCP_ND_OPT_PI_FLAG_AUTO : 0);
	_put32(ptr, valid_lifetime);
	ptr += 4;
	_put32(ptr, preferred_lifetime);
	ptr += 4;
	memset(ptr, 0, 4);
	ptr += 4;
	memcpy(ptr, &prefix->prefix, sizeof(prefix->prefix));
	ptr += sizeof(prefix->prefix);
	return ptr;
}

static uint8_t *dhcp_ra_add_rdnss_option(uint8_t *ptr, struct in6_addr *dns6, int dns_count, uint32_t lifetime)
{
	if (dns_count <= 0) {
		return ptr;
	}

	*ptr++ = DHCP_ND_OPT_RDNSS;
	*ptr++ = (uint8_t)(1 + dns_count * 2);
	memset(ptr, 0, 2);
	ptr += 2;
	_put32(ptr, lifetime);
	ptr += 4;
	memcpy(ptr, dns6, (size_t)dns_count * sizeof(dns6[0]));
	ptr += (size_t)dns_count * sizeof(dns6[0]);
	return ptr;
}

static uint8_t *dhcp_ra_add_mtu_option(uint8_t *ptr, uint32_t mtu)
{
	if (mtu == 0) {
		return ptr;
	}

	*ptr++ = DHCP_ND_OPT_MTU;
	*ptr++ = 1;
	memset(ptr, 0, 2);
	ptr += 2;
	_put32(ptr, mtu);
	ptr += 4;
	return ptr;
}

static uint8_t *dhcp_ra_add_dnssl_option(uint8_t *ptr, const char *domain_search, uint32_t lifetime)
{
	uint8_t domain_data[256];
	size_t domain_len = 0;
	size_t option_len = 0;
	size_t padded_len = 0;

	if (domain_search[0] == '\0') {
		return ptr;
	}

	domain_len = dhcpv6_encode_domain_list(domain_data, sizeof(domain_data), domain_search);
	if (domain_len == 0) {
		return ptr;
	}

	option_len = 8 + domain_len;
	padded_len = (option_len + 7) & ~((size_t)7);
	if (padded_len > 255 * 8) {
		return ptr;
	}

	*ptr++ = DHCP_ND_OPT_DNSSL;
	*ptr++ = (uint8_t)(padded_len / 8);
	memset(ptr, 0, 2);
	ptr += 2;
	_put32(ptr, lifetime);
	ptr += 4;
	memcpy(ptr, domain_data, domain_len);
	ptr += domain_len;
	memset(ptr, 0, padded_len - option_len);
	ptr += padded_len - option_len;
	return ptr;
}

static size_t dhcp_build_ra_packet(struct dhcp_server *srv, uint8_t *buf, size_t buf_len)
{
	struct nd_router_advert *ra = (struct nd_router_advert *)buf;
	uint8_t *ptr = buf + sizeof(*ra);
	uint32_t lifetime = srv->conf.lease_time > 0 ? srv->conf.lease_time : 1800;
	struct in6_addr dns6[DHCP_MAX_IPV6_DNS_SERVERS + 1];
	int dns_count = 0;
	int autonomous = (srv->conf.ipv6_flags & DHCP_IPV6_F_SLAAC) != 0;

	if (buf_len < sizeof(*ra) + 64) {
		return 0;
	}

	memset(buf, 0, buf_len);
	ra->nd_ra_type = ND_ROUTER_ADVERT;
	ra->nd_ra_code = 0;
	ra->nd_ra_curhoplimit = 64;
	if ((srv->conf.ipv6_flags & DHCP_IPV6_F_MANAGED) != 0) {
		ra->nd_ra_flags_reserved |= DHCP_ND_RA_FLAG_MANAGED;
	}
	if ((srv->conf.ipv6_flags & DHCP_IPV6_F_OTHER_CONFIG) != 0 || srv->conf.dns_server6_count > 0 ||
		srv->conf.domain_search[0] != '\0') {
		ra->nd_ra_flags_reserved |= DHCP_ND_RA_FLAG_OTHER;
	}
	/* without a way out this is not a router to use */
	ra->nd_ra_router_lifetime = htons(srv->has_default_route ? 1800 : 0);
	ra->nd_ra_reachable = 0;
	ra->nd_ra_retransmit = 0;

	for (int i = 0; i < srv->prefix_count; i++) {
		const struct dhcp_prefix *prefix = &srv->prefixes[i];
		/* a deprecated prefix has preferred lifetime 0, hosts stop using its addresses */
		uint32_t valid = dhcp_prefix_valid(srv, prefix);

		if (valid != 0 && ptr + 32 <= buf + buf_len) {
			ptr = dhcp_ra_add_prefix_option(ptr, prefix, valid, dhcp_prefix_preferred(srv, prefix), autonomous);
		}
	}

	if (srv->conf.ra_mtu > 0 && ptr + 8 <= buf + buf_len) {
		ptr = dhcp_ra_add_mtu_option(ptr, srv->conf.ra_mtu);
	}

	dns_count = _dns_servers6(srv, dns6, (int)(sizeof(dns6) / sizeof(dns6[0])));
	if (dns_count > 0 && ptr + 8 + dns_count * 16 <= buf + buf_len) {
		ptr = dhcp_ra_add_rdnss_option(ptr, dns6, dns_count, lifetime);
	}

	if (srv->conf.domain_search[0] != '\0' && ptr + 264 <= buf + buf_len) {
		ptr = dhcp_ra_add_dnssl_option(ptr, srv->conf.domain_search, lifetime);
	}

	return (size_t)(ptr - buf);
}

void dhcp_send_ra(struct dhcp_server *srv, const struct sockaddr_in6 *to)
{
	struct sockaddr_in6 all = {0};
	uint8_t buf[1232];
	size_t len = 0;

	if (srv->ra_sock < 0) {
		return;
	}

	if (to == NULL) {
		all.sin6_family = AF_INET6;
		all.sin6_scope_id = (uint32_t)srv->ifindex;
		inet_pton(AF_INET6, "ff02::1", &all.sin6_addr);
		to = &all;
		srv->last_ra_time = time(NULL);
	}

	len = dhcp_build_ra_packet(srv, buf, sizeof(buf));
	if (len > 0 && sendto(srv->ra_sock, buf, len, 0, (const struct sockaddr *)to, sizeof(*to)) < 0) {
		tlog(TLOG_DEBUG, "dhcp: send router advertisement failed: %s", strerror(errno));
	}
}

/* RFC 4704: the first label of the name the client wants. */
static void _set_client_name(struct dhcp_server *srv, const struct dhcpv6_packet *packet, size_t options_len,
							 const uint8_t *duid, int duid_len)
{
	uint16_t len = 0;
	const uint8_t *ia = NULL;
	uint16_t ia_len = 0;
	uint32_t iaid = 0;
	const uint8_t *fqdn = dhcpv6_find_option(packet->options, options_len, DHCPV6_OPT_CLIENT_FQDN, &len);
	struct dhcp_lease *lease = NULL;
	char name[DHCP_NAME_LEN] = {0};

	ia = dhcpv6_find_option(packet->options, options_len, DHCPV6_OPT_IA_NA, &ia_len);
	if (ia != NULL && ia_len >= 12) {
		memcpy(&iaid, ia, sizeof(iaid));
		lease = dhcpv6_find_lease(srv, 0, duid, duid_len, ntohl(iaid));
	}

	if (fqdn == NULL || len < 3 || lease == NULL || fqdn[1] > len - 2) {
		return;
	}

	dhcp_clean_name(name, sizeof(name), fqdn + 2, fqdn[1]);
	for (struct dhcp_static_lease6 *fixed = srv->conf.static_leases6; fixed != NULL; fixed = fixed->next) {
		if (strcasecmp(fixed->hostname, name) == 0) {
			return;
		}
	}
	for (int i = 0; i < srv->conf.static_count; i++) {
		if (strcasecmp(srv->conf.statics[i].hostname, name) == 0) {
			return;
		}
	}

	/* a reservation keeps its name */
	if (lease->hostname[0] != '\0') {
		for (struct dhcp_static_lease6 *fixed = srv->conf.static_leases6; fixed != NULL; fixed = fixed->next) {
			if (strcasecmp(fixed->hostname, lease->hostname) == 0) {
				return;
			}
		}
	}

	dhcp_lease_set_name(srv, lease, name);
}

/* A request being answered. */
struct dhcpv6_exchange {
	struct dhcp_server *srv;
	uint8_t type;
	const uint8_t *duid;
	int duid_len;
	const struct sockaddr_in6 *from;
};

static uint8_t *_add_status(uint8_t *opt, uint8_t *end, uint16_t status)
{
	uint8_t data[2];

	_put16(data, status);
	return dhcpv6_add_option(opt, end, DHCPV6_OPT_STATUS_CODE, sizeof(data), data);
}

/* The next address or prefix the client put into its IA, 0 when there is none left. */
static int _next_item(const uint8_t *ia, size_t ia_len, size_t *offset, int is_pd, struct in6_addr *addr,
					  int *prefix_len)
{
	while (*offset + 4 <= ia_len) {
		uint16_t code = _get16(ia + *offset);
		size_t len = _get16(ia + *offset + 2);
		const uint8_t *data = ia + *offset + 4;

		if (len > ia_len - *offset - 4) {
			return 0;
		}
		*offset += 4 + len;

		if (!is_pd && code == DHCPV6_OPT_IAADDR && len >= 24) {
			memcpy(addr, data, sizeof(*addr));
			*prefix_len = 128;
			return 1;
		}
		if (is_pd && code == DHCPV6_OPT_IA_PREFIX && len >= 25 && data[8] <= 128) {
			*prefix_len = data[8];
			memcpy(addr, data + 9, sizeof(*addr));
			return 1;
		}
	}

	return 0;
}

static uint8_t *_add_item(uint8_t *ptr, uint8_t *end, int is_pd, const struct in6_addr *addr, int prefix_len,
						  uint32_t preferred, uint32_t valid)
{
	uint8_t data[25];

	if (!is_pd) {
		memcpy(data, addr, 16);
		_put32(data + 16, preferred);
		_put32(data + 20, valid);
		return dhcpv6_add_option(ptr, end, DHCPV6_OPT_IAADDR, 24, data);
	}

	_put32(data, preferred);
	_put32(data + 4, valid);
	data[8] = (uint8_t)prefix_len;
	memcpy(data + 9, addr, 16);
	return dhcpv6_add_option(ptr, end, DHCPV6_OPT_IA_PREFIX, 25, data);
}

/*
 * One IA of the reply: what the binding is worth on every prefix, or why there
 * is none. Returns the new end of the reply.
 */
static uint8_t *_answer_ia(struct dhcpv6_exchange *x, uint8_t *opt, uint8_t *end, int is_pd, const uint8_t *ia,
						   size_t ia_len)
{
	struct dhcp_server *srv = x->srv;
	struct in6_addr current[DHCP_MAX_PREFIXES];
	struct in6_addr item;
	uint8_t body[1024];
	uint8_t *ptr = body + 12;
	uint8_t *body_end = body + sizeof(body);
	struct dhcp_lease *lease = NULL;
	uint32_t iaid = 0;
	uint32_t shortest = UINT32_MAX;
	size_t offset = 12;
	int prefix_len = 0;
	int count = 0;
	uint16_t status = is_pd ? DHCPV6_STATUS_NO_PREFIX : DHCPV6_STATUS_NO_ADDRS;
	int served = (srv->conf.ipv6_flags & (is_pd ? DHCP_IPV6_F_PD : DHCP_IPV6_F_MANAGED)) != 0;

	memcpy(&iaid, ia, sizeof(iaid));
	iaid = ntohl(iaid);
	memset(body, 0, 12);
	_put32(body, iaid);

	lease = dhcpv6_find_lease(srv, is_pd, x->duid, x->duid_len, iaid);
	if (x->type == DHCPV6_RELEASE || x->type == DHCPV6_DECLINE) {
		if (lease != NULL) {
			if (x->type == DHCPV6_RELEASE || is_pd) {
				dhcp_remove_lease(srv, lease);
			} else {
				dhcpv6_decline(srv, lease);
			}
			return opt;
		}
		status = DHCPV6_STATUS_NO_BINDING;
		goto errout;
	}

	/* RFC 8415 18.3.4: a renewal does not create a binding */
	if (x->type == DHCPV6_RENEW && lease == NULL) {
		status = DHCPV6_STATUS_NO_BINDING;
		goto errout;
	}

	if (x->type == DHCPV6_REQUEST) {
		while (_next_item(ia, ia_len, &offset, is_pd, &item, &prefix_len)) {
			if (!IN6_IS_ADDR_UNSPECIFIED(&item) && !dhcpv6_on_link(srv, &item) && !is_pd) {
				status = DHCPV6_STATUS_NOT_ON_LINK;
				goto errout;
			}
		}
	}

	if (served) {
		struct in6_addr hint = {0};
		int hint_len = 0;
		offset = 12;
		if (is_pd && !_next_item(ia, ia_len, &offset, is_pd, &hint, &hint_len)) {
			hint_len = 0;
		}
		lease = dhcpv6_assign(srv, is_pd, x->duid, x->duid_len, iaid, &hint, hint_len, x->type != DHCPV6_SOLICIT);
	}
	if (lease == NULL || !served) {
		goto errout;
	}

	for (int i = 0; i < srv->prefix_count; i++) {
		struct dhcp_prefix *prefix = &srv->prefixes[i];
		uint32_t preferred = dhcp_prefix_preferred(srv, prefix);

		if (preferred == 0) {
			continue;
		}
		if (!is_pd) {
			dhcpv6_address(&current[count], &prefix->prefix, lease->suffix);
		} else if (dhcpv6_delegated(&current[count], prefix, lease) != 0) {
			continue;
		}
		ptr = _add_item(ptr, body_end, is_pd, &current[count], lease->prefix_len, preferred,
						dhcp_prefix_valid(srv, prefix));
		shortest = preferred < shortest ? preferred : shortest;
		count++;
	}

	if (is_pd && count > 0 && x->type != DHCPV6_SOLICIT) {
		lease->router = x->from->sin6_addr;
		srv->routes_dirty = 1;
	}

	/* what the client still holds and no longer fits gets lifetime 0, as after a prefix change */
	offset = 12;
	while ((x->type == DHCPV6_RENEW || x->type == DHCPV6_REBIND) &&
		   _next_item(ia, ia_len, &offset, is_pd, &item, &prefix_len)) {
		int i = 0;
		while (i < count && !IN6_ARE_ADDR_EQUAL(&current[i], &item)) {
			i++;
		}
		if (i == count) {
			ptr = _add_item(ptr, body_end, is_pd, &item, prefix_len, 0, 0);
		}
	}
	if (ptr == body + 12) {
		goto errout;
	}

	if (count > 0) {
		_put32(body + 4, shortest / 2 > 0 ? shortest / 2 : 1);
		_put32(body + 8, shortest / 10 * 8 > 0 ? shortest / 10 * 8 : 1);
	}
	goto out;

errout:
	ptr = _add_status(ptr, body_end, status);

out:
	if (ptr == NULL) {
		return NULL;
	}
	return dhcpv6_add_option(opt, end, is_pd ? DHCPV6_OPT_IA_PD : DHCPV6_OPT_IA_NA, (uint16_t)(ptr - body), body);
}

/* RFC 8415 18.3.3: -1 when there is nothing to judge, else 1 when every address fits the link. */
static int _confirm(struct dhcp_server *srv, const uint8_t *options, size_t len)
{
	int result = -1;
	int prefixes = 0;

	for (int i = 0; i < srv->prefix_count; i++) {
		prefixes += dhcp_prefix_preferred(srv, &srv->prefixes[i]) != 0;
	}
	if (prefixes == 0) {
		return -1;
	}

	for (size_t offset = 0; offset + 4 <= len;) {
		uint16_t code = _get16(options + offset);
		size_t opt_len = _get16(options + offset + 2);
		const uint8_t *data = options + offset + 4;
		struct in6_addr addr;
		size_t item = 12;
		int prefix_len = 0;

		if (opt_len > len - offset - 4) {
			break;
		}
		offset += 4 + opt_len;

		while (code == DHCPV6_OPT_IA_NA && _next_item(data, opt_len, &item, 0, &addr, &prefix_len)) {
			if (!dhcpv6_on_link(srv, &addr)) {
				return 0;
			}
			result = 1;
		}
	}

	return result;
}

/* Lets a client that accepts it be told to renew, with the key that proves it was this server. */
static uint8_t *_add_reconfigure(struct dhcpv6_exchange *x, uint8_t *opt, uint8_t *end, const uint8_t *options,
								 size_t options_len)
{
	uint8_t auth[DHCPV6_RECONF_AUTH_LEN];
	int accept = dhcpv6_find_option(options, options_len, DHCPV6_OPT_RECONF_ACCEPT, NULL) != NULL;

	/* clients say it when they ask for a binding, not every one repeats it when renewing */
	if (!accept && (x->type == DHCPV6_RENEW || x->type == DHCPV6_REBIND)) {
		dhcpv6_reconf_renewed(x->srv, x->duid, x->duid_len, &x->from->sin6_addr);
		return opt;
	}

	if (x->type != DHCPV6_SOLICIT &&
		dhcpv6_reconf_answered(x->srv, x->duid, x->duid_len, &x->from->sin6_addr, accept, auth) == 0) {
		opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_AUTH, sizeof(auth), auth);
	}

	return accept ? dhcpv6_add_option(opt, end, DHCPV6_OPT_RECONF_ACCEPT, 0, NULL) : opt;
}

static void _answer(struct dhcpv6_exchange *x, const struct dhcpv6_packet *packet, size_t len)
{
	struct dhcp_server *srv = x->srv;
	const uint8_t *options = packet->options;
	size_t options_len = len - sizeof(*packet);
	uint8_t buf[1232];
	struct dhcpv6_packet *reply = (struct dhcpv6_packet *)buf;
	uint8_t *end = buf + sizeof(buf);
	uint8_t *opt = reply->options;
	int ias = 0;

	reply->msg_type = x->type == DHCPV6_SOLICIT ? DHCPV6_ADVERTISE : DHCPV6_REPLY;
	memcpy(reply->transaction_id, packet->transaction_id, sizeof(reply->transaction_id));
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_SERVERID, (uint16_t)srv->conf.server_duid_len, srv->conf.server_duid);
	if (x->duid != NULL) {
		opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_CLIENTID, (uint16_t)x->duid_len, x->duid);
	}

	if (x->type == DHCPV6_CONFIRM) {
		int on_link = _confirm(srv, options, options_len);
		if (on_link < 0) {
			return;
		}
		opt = _add_status(opt, end, on_link ? DHCPV6_STATUS_SUCCESS : DHCPV6_STATUS_NOT_ON_LINK);
	} else if (x->type == DHCPV6_INFORMATION_REQUEST) {
		opt = dhcpv6_add_requested_options(opt, end, srv, packet, len);
	} else {
		/* without DHCPv6 addresses or delegation the advertisements alone configure hosts */
		if ((srv->conf.ipv6_flags & (DHCP_IPV6_F_MANAGED | DHCP_IPV6_F_PD)) == 0) {
			return;
		}

		for (size_t offset = 0; offset + 4 <= options_len && ias < DHCPV6_MAX_IAS;) {
			uint16_t code = _get16(options + offset);
			size_t opt_len = _get16(options + offset + 2);
			const uint8_t *data = options + offset + 4;

			if (opt_len > options_len - offset - 4) {
				break;
			}
			offset += 4 + opt_len;
			if ((code == DHCPV6_OPT_IA_NA || code == DHCPV6_OPT_IA_PD) && opt_len >= 12) {
				opt = _answer_ia(x, opt, end, code == DHCPV6_OPT_IA_PD, data, opt_len);
				ias++;
			}
		}

		if (ias == 0) {
			return;
		}

		if (x->type == DHCPV6_RELEASE || x->type == DHCPV6_DECLINE) {
			opt = _add_status(opt, end, DHCPV6_STATUS_SUCCESS);
		} else {
			if (x->type != DHCPV6_SOLICIT) {
				_set_client_name(srv, packet, options_len, x->duid, x->duid_len);
			}
			opt = dhcpv6_add_requested_options(opt, end, srv, packet, len);
			opt = _add_reconfigure(x, opt, end, options, options_len);
		}
	}

	if (opt == NULL) {
		tlog(TLOG_WARN, "dhcp: DHCPv6 reply does not fit, dropped");
		return;
	}

	/* the leases are on disk and their routes set before the client is told to use them */
	if (x->type != DHCPV6_SOLICIT) {
		dhcp_leases_flush(srv);
		if (srv->routes_dirty) {
			dhcp_routes_sync(srv);
		}
	}
	dhcp_send_v6_packet(srv, buf, (size_t)(opt - buf), x->from);
}

static int dhcpv6_server_id_matches(struct dhcp_server *srv, const uint8_t *server_id, uint16_t server_id_len)
{
	return server_id_len == srv->conf.server_duid_len &&
		   memcmp(server_id, srv->conf.server_duid, (size_t)srv->conf.server_duid_len) == 0;
}

void dhcp_handle_v6_packet(struct dhcp_server *srv, const void *buf, size_t len, const struct sockaddr_in6 *from)
{
	const struct dhcpv6_packet *packet = buf;
	const uint8_t *client_id = NULL;
	const uint8_t *server_id = NULL;
	uint16_t client_id_len = 0;
	uint16_t server_id_len = 0;
	size_t options_len = 0;
	struct dhcpv6_exchange x = {0};

	/* only clients on this link, relays are not supported */
	if (len < sizeof(*packet) || !IN6_IS_ADDR_LINKLOCAL(&from->sin6_addr)) {
		return;
	}
	options_len = len - sizeof(*packet);

	client_id = dhcpv6_find_option(packet->options, options_len, DHCPV6_OPT_CLIENTID, &client_id_len);
	server_id = dhcpv6_find_option(packet->options, options_len, DHCPV6_OPT_SERVERID, &server_id_len);
	/* only an information request may come without a client identifier */
	if (client_id_len > DHCP_DUID_LEN ||
		((client_id == NULL || client_id_len == 0) && packet->msg_type != DHCPV6_INFORMATION_REQUEST)) {
		return;
	}

	switch (packet->msg_type) {
	case DHCPV6_SOLICIT:
	case DHCPV6_CONFIRM:
	case DHCPV6_REBIND:
		if (server_id != NULL) {
			return;
		}
		break;
	case DHCPV6_INFORMATION_REQUEST:
		if (server_id != NULL && !dhcpv6_server_id_matches(srv, server_id, server_id_len)) {
			return;
		}
		break;
	default:
		if (server_id == NULL || !dhcpv6_server_id_matches(srv, server_id, server_id_len)) {
			return;
		}
		break;
	}

	switch (packet->msg_type) {
	case DHCPV6_SOLICIT:
	case DHCPV6_REQUEST:
	case DHCPV6_CONFIRM:
	case DHCPV6_RENEW:
	case DHCPV6_REBIND:
	case DHCPV6_RELEASE:
	case DHCPV6_DECLINE:
	case DHCPV6_INFORMATION_REQUEST:
		break;
	default:
		return;
	}

	x.srv = srv;
	x.type = packet->msg_type;
	x.duid = client_id;
	x.duid_len = client_id_len;
	x.from = from;
	_answer(&x, packet, len);
}
