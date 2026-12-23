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
#define DHCPV6_INFORMATION_REQUEST 11

#define DHCPV6_OPT_CLIENTID 1
#define DHCPV6_OPT_SERVERID 2
#define DHCPV6_OPT_IA_NA 3
#define DHCPV6_OPT_IAADDR 5
#define DHCPV6_OPT_ORO 6
#define DHCPV6_OPT_STATUS_CODE 13
#define DHCPV6_OPT_DNS_SERVERS 23
#define DHCPV6_OPT_DOMAIN_LIST 24
#define DHCPV6_OPT_IA_PD 25
#define DHCPV6_OPT_IA_PREFIX 26
#define DHCPV6_OPT_CLIENT_FQDN 39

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

static void _set_client_name(struct dhcp_server *srv, const struct dhcpv6_packet *packet, size_t options_len,
							 const uint8_t *duid, int duid_len, uint32_t iaid);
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
		static const uint8_t zero[8] = {0};
		int expanded = 0;

		/* an interface id is combined with every prefix */
		if (memcmp(configured->s6_addr, zero, sizeof(zero)) == 0 && !IN6_IS_ADDR_UNSPECIFIED(configured)) {
			for (int j = 0; j < conf->ipv6_prefix_count && count < max_dns; j++) {
				if (dhcpv6_build_addr_from_prefix(&dns6[count], &conf->ipv6_prefixes[j].prefix,
												  conf->ipv6_prefixes[j].prefix_len, configured) == 0) {
					count++;
					expanded = 1;
				}
			}
			for (int j = 0; !expanded && j < conf->ipv6_range_count && count < max_dns; j++) {
				if (dhcpv6_build_addr_from_prefix(&dns6[count], &conf->ipv6_ranges[j].prefix,
												  conf->ipv6_ranges[j].prefix_len, configured) == 0) {
					count++;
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

static int dhcpv6_addr_on_link(struct dhcp_server *srv, const struct in6_addr *addr)
{
	for (int i = 0; i < srv->conf.ipv6_prefix_count; i++) {
		struct dhcp_ipv6_range *prefix = &srv->conf.ipv6_prefixes[i];
		if (prefix->valid && dhcpv6_addr_in_prefix(addr, &prefix->prefix, prefix->prefix_len)) {
			return 1;
		}
	}

	for (int i = 0; i < srv->conf.ipv6_range_count; i++) {
		struct dhcp_ipv6_range *range = &srv->conf.ipv6_ranges[i];
		if (range->valid && dhcpv6_addr_in_prefix(addr, &range->prefix, range->prefix_len)) {
			return 1;
		}
	}

	return srv->conf.ipv6_range_count == 0 && dhcpv6_addr_cmp(addr, &srv->conf.start_ip6) >= 0 &&
		   dhcpv6_addr_cmp(addr, &srv->conf.end_ip6) <= 0;
}

static int dhcpv6_confirm_addresses_on_link(struct dhcp_server *srv, const struct dhcpv6_packet *packet, size_t len)
{
	size_t options_len = len - sizeof(struct dhcpv6_packet);
	size_t offset = 0;
	int found = 0;

	while (offset + 4 <= options_len) {
		uint16_t code = 0;
		uint16_t opt_len = 0;
		const uint8_t *opt = packet->options + offset;

		memcpy(&code, opt, sizeof(code));
		memcpy(&opt_len, opt + 2, sizeof(opt_len));
		code = ntohs(code);
		opt_len = ntohs(opt_len);
		if (offset + 4 + opt_len > options_len) {
			return 0;
		}

		if (code == DHCPV6_OPT_IA_NA && opt_len >= 12) {
			size_t ia_offset = 12;
			while (ia_offset + 4 <= opt_len) {
				uint16_t sub_code = 0;
				uint16_t sub_len = 0;
				const uint8_t *sub = opt + 4 + ia_offset;

				memcpy(&sub_code, sub, sizeof(sub_code));
				memcpy(&sub_len, sub + 2, sizeof(sub_len));
				sub_code = ntohs(sub_code);
				sub_len = ntohs(sub_len);
				if (ia_offset + 4 + sub_len > opt_len) {
					return 0;
				}

				if (sub_code == DHCPV6_OPT_IAADDR && sub_len >= 16) {
					struct in6_addr addr;
					memcpy(&addr, sub + 4, sizeof(addr));
					found = 1;
					if (!dhcpv6_addr_on_link(srv, &addr)) {
						return 0;
					}
				}

				ia_offset += 4 + sub_len;
			}
		}

		offset += 4 + opt_len;
	}

	return found;
}

static int dhcpv6_send_status_reply(struct dhcp_server *srv, const struct dhcpv6_packet *packet,
									const struct sockaddr_in6 *from, const uint8_t *client_id, uint16_t client_id_len,
									uint16_t status_code, const char *status_msg)
{
	char reply_buf[1024];
	struct dhcpv6_packet *reply = (struct dhcpv6_packet *)reply_buf;
	uint8_t status_data[128];
	uint8_t *opt = NULL;
	uint8_t *end = (uint8_t *)reply_buf + sizeof(reply_buf);
	size_t msg_len = status_msg != NULL ? strlen(status_msg) : 0;

	if (msg_len > sizeof(status_data) - 2) {
		msg_len = sizeof(status_data) - 2;
	}

	memset(reply, 0, sizeof(*reply));
	reply->msg_type = DHCPV6_REPLY;
	memcpy(reply->transaction_id, packet->transaction_id, 3);
	opt = reply->options;
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_SERVERID, (uint16_t)srv->conf.server_duid_len, srv->conf.server_duid);
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_CLIENTID, client_id_len, client_id);

	_put16(status_data, status_code);
	if (msg_len > 0) {
		memcpy(status_data + 2, status_msg, msg_len);
	}
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_STATUS_CODE, (uint16_t)(2 + msg_len), status_data);
	if (opt == NULL) {
		tlog(TLOG_WARN, "Drop DHCPv6 status reply because reply options exceed the buffer");
		return -1;
	}

	dhcp_send_v6_packet(srv, reply_buf, (size_t)(opt - (uint8_t *)reply), from);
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

static uint8_t *dhcp_ra_add_prefix_option(uint8_t *ptr, struct dhcp_ipv6_range *prefix, uint32_t valid_lifetime,
										  uint32_t preferred_lifetime, int autonomous)
{
	*ptr++ = DHCP_ND_OPT_PI;
	*ptr++ = 4;
	*ptr++ = (uint8_t)prefix->prefix_len;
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
	ra->nd_ra_router_lifetime = htons(1800);
	ra->nd_ra_reachable = 0;
	ra->nd_ra_retransmit = 0;

	for (int i = 0; i < srv->conf.ipv6_prefix_count; i++) {
		if (!srv->conf.ipv6_prefixes[i].valid || ptr + 32 > buf + buf_len) {
			continue;
		}
		ptr = dhcp_ra_add_prefix_option(ptr, &srv->conf.ipv6_prefixes[i], lifetime, lifetime, autonomous);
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

static uint8_t *dhcpv6_build_ia_na_multi(uint8_t *ptr, uint8_t *end, uint32_t iaid, struct in6_addr *addrs,
										 int addr_count, uint32_t lease_time)
{
	uint8_t ia_na_opts[512];
	uint8_t *ia_ptr = ia_na_opts;

	if (addr_count <= 0) {
		return ptr;
	}
	if ((size_t)addr_count > (sizeof(ia_na_opts) - 12) / 28) {
		return NULL;
	}

	// IAID
	_put32(ia_ptr, iaid);
	ia_ptr += 4;
	// T1, T2
	_put32(ia_ptr, lease_time / 2);
	ia_ptr += 4;
	_put32(ia_ptr, lease_time / 8 * 7);
	ia_ptr += 4;

	for (int i = 0; i < addr_count; i++) {
		// IAADDR option inside IA_NA
		_put16(ia_ptr, DHCPV6_OPT_IAADDR);
		ia_ptr += 2;
		_put16(ia_ptr, 24); // Length of IAADDR data
		ia_ptr += 2;
		memcpy(ia_ptr, &addrs[i], 16); // IPv6 address
		ia_ptr += 16;
		_put32(ia_ptr, lease_time); // Preferred lifetime
		ia_ptr += 4;
		_put32(ia_ptr, lease_time); // Valid lifetime
		ia_ptr += 4;
	}

	return dhcpv6_add_option(ptr, end, DHCPV6_OPT_IA_NA, (uint16_t)(ia_ptr - ia_na_opts), ia_na_opts);
}

static uint8_t *dhcpv6_build_ia_pd(uint8_t *ptr, uint8_t *end, uint32_t iaid, struct in6_addr *prefix, int prefix_len,
								   uint32_t lease_time)
{
	uint8_t ia_pd_opts[128];
	uint8_t *ia_ptr = ia_pd_opts;

	// IAID
	_put32(ia_ptr, iaid);
	ia_ptr += 4;
	// T1, T2
	_put32(ia_ptr, lease_time / 2);
	ia_ptr += 4;
	_put32(ia_ptr, lease_time / 8 * 7);
	ia_ptr += 4;

	// IAPREFIX option inside IA_PD
	_put16(ia_ptr, DHCPV6_OPT_IA_PREFIX);
	ia_ptr += 2;
	_put16(ia_ptr, 25); // Length of IAPREFIX data (4 + 4 + 1 + 16)
	ia_ptr += 2;
	_put32(ia_ptr, lease_time); // Preferred lifetime
	ia_ptr += 4;
	_put32(ia_ptr, lease_time); // Valid lifetime
	ia_ptr += 4;
	*(uint8_t *)ia_ptr = prefix_len; // Prefix length
	ia_ptr += 1;
	memcpy(ia_ptr, prefix, 16); // Prefix
	ia_ptr += 16;

	return dhcpv6_add_option(ptr, end, DHCPV6_OPT_IA_PD, (uint16_t)(ia_ptr - ia_pd_opts), ia_pd_opts);
}

static uint32_t dhcpv6_get_iaid(const struct dhcpv6_packet *packet, size_t len)
{
	uint16_t ia_na_len = 0;
	const uint8_t *ia_na =
		dhcpv6_find_option(packet->options, len - sizeof(struct dhcpv6_packet), DHCPV6_OPT_IA_NA, &ia_na_len);

	if (ia_na == NULL) {
		ia_na = dhcpv6_find_option(packet->options, len - sizeof(struct dhcpv6_packet), DHCPV6_OPT_IA_PD, &ia_na_len);
	}

	if (ia_na == NULL || ia_na_len < 12) {
		return 0;
	}

	uint32_t iaid = 0;
	memcpy(&iaid, ia_na, sizeof(iaid));
	return ntohl(iaid);
}

static int dhcpv6_get_requested_pd_prefix(const struct dhcpv6_packet *packet, size_t len, struct in6_addr *prefix,
										  int *prefix_len)
{
	uint16_t ia_pd_len = 0;
	const uint8_t *ia_pd =
		dhcpv6_find_option(packet->options, len - sizeof(struct dhcpv6_packet), DHCPV6_OPT_IA_PD, &ia_pd_len);

	if (ia_pd == NULL || ia_pd_len < 12) {
		return -1;
	}

	for (size_t offset = 12; offset + 4 <= ia_pd_len;) {
		uint16_t code = 0;
		uint16_t opt_len = 0;
		const uint8_t *opt = ia_pd + offset;

		memcpy(&code, opt, sizeof(code));
		memcpy(&opt_len, opt + 2, sizeof(opt_len));
		code = ntohs(code);
		opt_len = ntohs(opt_len);
		if (offset + 4 + opt_len > ia_pd_len) {
			return -1;
		}

		if (code == DHCPV6_OPT_IA_PREFIX && opt_len >= 25) {
			*prefix_len = opt[12];
			if (*prefix_len <= 0 || *prefix_len > 128) {
				return -1;
			}
			memcpy(prefix, opt + 13, sizeof(*prefix));
			dhcpv6_clear_host_bits(prefix, *prefix_len);
			return 0;
		}

		offset += 4 + opt_len;
	}

	return -1;
}

static int dhcpv6_server_id_matches(struct dhcp_server *srv, const uint8_t *server_id, uint16_t server_id_len)
{
	return server_id_len == srv->conf.server_duid_len &&
		   memcmp(server_id, srv->conf.server_duid, (size_t)srv->conf.server_duid_len) == 0;
}

static int dhcp_handle_v6_solicit(struct dhcp_server *srv, const struct dhcpv6_packet *packet, size_t len,
								  const struct sockaddr_in6 *from, const uint8_t *client_id, uint16_t client_id_len)
{
	struct in6_addr addrs[DHCP_MAX_IPV6_PREFIXES];
	struct in6_addr pd_prefix;
	int addr_count = 0;
	int pd_prefix_len = 0;
	int pd_only = (srv->conf.ipv6_flags & DHCP_IPV6_F_PD) != 0 && (srv->conf.ipv6_flags & DHCP_IPV6_F_MANAGED) == 0;
	uint32_t iaid = dhcpv6_get_iaid(packet, len);
	struct in6_addr requested_pd_prefix;
	int requested_pd_prefix_len = 0;
	struct in6_addr *requested_pd = NULL;

	if (dhcpv6_get_requested_pd_prefix(packet, len, &requested_pd_prefix, &requested_pd_prefix_len) == 0) {
		requested_pd = &requested_pd_prefix;
	}

	if ((srv->conf.ipv6_flags & DHCP_IPV6_F_MANAGED) == 0 && !pd_only) {
		tlog(TLOG_DEBUG, "Ignore DHCPv6 SOLICIT in SLAAC/stateless mode");
		return 0;
	}

	if (srv->conf.ipv6_constructor && !srv->conf.ipv6_constructor_ready) {
		tlog(TLOG_DEBUG, "Ignore DHCPv6 SOLICIT because constructor prefix is not ready");
		return 0;
	}

	if (pd_only) {
		if (dhcp_allocate_ipv6_pd(srv, client_id, client_id_len, iaid, requested_pd, requested_pd_prefix_len,
								  &pd_prefix, &pd_prefix_len, 0) != 0) {
			return 0;
		}
	} else {
		addr_count = dhcp_allocate_ipv6_all(srv, client_id, client_id_len, iaid, addrs, DHCP_MAX_IPV6_PREFIXES, 0);
	}

	if (!pd_only && addr_count <= 0) {
		return 0; // No IP available
	}

	char reply_buf[1024];
	struct dhcpv6_packet *reply = (struct dhcpv6_packet *)reply_buf;
	reply->msg_type = DHCPV6_ADVERTISE;
	memcpy(reply->transaction_id, packet->transaction_id, 3);

	uint8_t *opt = reply->options;
	uint8_t *end = (uint8_t *)reply_buf + sizeof(reply_buf);

	// Server ID (use MAC as DUID-LL)
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_SERVERID, (uint16_t)srv->conf.server_duid_len, srv->conf.server_duid);

	// Client ID
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_CLIENTID, client_id_len, client_id);
	opt = dhcpv6_add_requested_options(opt, end, srv, packet, len);

	// Build response based on IPv6 mode
	if (pd_only) {
		opt = dhcpv6_build_ia_pd(opt, end, iaid, &pd_prefix, pd_prefix_len, srv->conf.lease_time);

		char ip_str[INET6_ADDRSTRLEN];
		inet_ntop(AF_INET6, &pd_prefix, ip_str, sizeof(ip_str));
		tlog(TLOG_INFO, "Sent DHCPv6 ADVERTISE (PD) to client with prefix %s/%d", ip_str, pd_prefix_len);
	} else {
		// CENTRALIZED mode: send full address
		opt = dhcpv6_build_ia_na_multi(opt, end, iaid, addrs, addr_count, srv->conf.lease_time);

		char ip_str[INET6_ADDRSTRLEN];
		inet_ntop(AF_INET6, &addrs[0], ip_str, sizeof(ip_str));
		tlog(TLOG_INFO, "Sent DHCPv6 ADVERTISE (Centralized) to client for %d IP(s), primary %s", addr_count, ip_str);
	}

	if (opt == NULL) {
		tlog(TLOG_WARN, "Drop DHCPv6 ADVERTISE because reply options exceed the buffer");
		return -1;
	}

	size_t reply_len = opt - (uint8_t *)reply;
	dhcp_send_v6_packet(srv, reply_buf, reply_len, from);

	return 0;
}

static int dhcp_handle_v6_request(struct dhcp_server *srv, const struct dhcpv6_packet *packet, size_t len,
								  const struct sockaddr_in6 *from, const uint8_t *client_id, uint16_t client_id_len)
{
	struct in6_addr addrs[DHCP_MAX_IPV6_PREFIXES];
	struct in6_addr pd_prefix;
	int addr_count = 0;
	int pd_prefix_len = 0;
	int pd_only = (srv->conf.ipv6_flags & DHCP_IPV6_F_PD) != 0 && (srv->conf.ipv6_flags & DHCP_IPV6_F_MANAGED) == 0;
	uint32_t iaid = dhcpv6_get_iaid(packet, len);
	struct in6_addr requested_pd_prefix;
	int requested_pd_prefix_len = 0;
	struct in6_addr *requested_pd = NULL;

	if (dhcpv6_get_requested_pd_prefix(packet, len, &requested_pd_prefix, &requested_pd_prefix_len) == 0) {
		requested_pd = &requested_pd_prefix;
	}

	if ((srv->conf.ipv6_flags & DHCP_IPV6_F_MANAGED) == 0 && !pd_only) {
		tlog(TLOG_DEBUG, "Ignore DHCPv6 address request in SLAAC/stateless mode");
		return 0;
	}

	if (srv->conf.ipv6_constructor && !srv->conf.ipv6_constructor_ready) {
		tlog(TLOG_DEBUG, "Ignore DHCPv6 REQUEST because constructor prefix is not ready");
		return 0;
	}

	if (pd_only) {
		if (dhcp_allocate_ipv6_pd(srv, client_id, client_id_len, iaid, requested_pd, requested_pd_prefix_len,
								  &pd_prefix, &pd_prefix_len, 1) != 0) {
			return 0;
		}
	} else {
		addr_count = dhcp_allocate_ipv6_all(srv, client_id, client_id_len, iaid, addrs, DHCP_MAX_IPV6_PREFIXES, 1);
	}

	if (!pd_only && addr_count <= 0) {
		return 0; // No IP available
	}

	char reply_buf[1024];
	struct dhcpv6_packet *reply = (struct dhcpv6_packet *)reply_buf;
	reply->msg_type = DHCPV6_REPLY;
	memcpy(reply->transaction_id, packet->transaction_id, 3);

	uint8_t *opt = reply->options;
	uint8_t *end = (uint8_t *)reply_buf + sizeof(reply_buf);

	// Server ID
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_SERVERID, (uint16_t)srv->conf.server_duid_len, srv->conf.server_duid);

	// Client ID
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_CLIENTID, client_id_len, client_id);
	opt = dhcpv6_add_requested_options(opt, end, srv, packet, len);

	if (!pd_only) {
		_set_client_name(srv, packet, len - sizeof(*packet), client_id, client_id_len, iaid);
	}
	/* the leases are on disk before the client is told to use them */
	dhcp_leases_flush(srv);

	if (pd_only) {
		opt = dhcpv6_build_ia_pd(opt, end, iaid, &pd_prefix, pd_prefix_len, srv->conf.lease_time);
		if (opt == NULL) {
			tlog(TLOG_WARN, "Drop DHCPv6 REPLY because reply options exceed the buffer");
			return -1;
		}

		size_t reply_len = opt - (uint8_t *)reply;
		dhcp_send_v6_packet(srv, reply_buf, reply_len, from);

		char prefix_str[INET6_ADDRSTRLEN];
		inet_ntop(AF_INET6, &pd_prefix, prefix_str, sizeof(prefix_str));
		tlog(TLOG_INFO, "Sent DHCPv6 REPLY (PD) to client with prefix %s/%d", prefix_str, pd_prefix_len);
		return 0;
	}

	opt = dhcpv6_build_ia_na_multi(opt, end, iaid, addrs, addr_count, srv->conf.lease_time);
	if (opt == NULL) {
		tlog(TLOG_WARN, "Drop DHCPv6 REPLY because reply options exceed the buffer");
		return -1;
	}

	size_t reply_len = opt - (uint8_t *)reply;
	dhcp_send_v6_packet(srv, reply_buf, reply_len, from);

	char ip_str[INET6_ADDRSTRLEN];
	inet_ntop(AF_INET6, &addrs[0], ip_str, sizeof(ip_str));
	tlog(TLOG_INFO, "Sent DHCPv6 REPLY to client for %d IP(s), primary %s", addr_count, ip_str);

	return 0;
}

static int dhcp_handle_v6_confirm(struct dhcp_server *srv, const struct dhcpv6_packet *packet, size_t len,
								  const struct sockaddr_in6 *from, const uint8_t *client_id, uint16_t client_id_len)
{
	if (dhcpv6_confirm_addresses_on_link(srv, packet, len)) {
		tlog(TLOG_INFO, "Sent DHCPv6 CONFIRM success reply");
		return dhcpv6_send_status_reply(srv, packet, from, client_id, client_id_len, 0, "Success");
	}

	tlog(TLOG_INFO, "Sent DHCPv6 CONFIRM NotOnLink reply");
	return dhcpv6_send_status_reply(srv, packet, from, client_id, client_id_len, 4, "Not on link");
}

static int dhcp_handle_v6_release(struct dhcp_server *srv, const struct dhcpv6_packet *packet, size_t len,
								  const struct sockaddr_in6 *from, const uint8_t *client_id, uint16_t client_id_len)
{
	// Find lease and remove it
	uint32_t iaid = dhcpv6_get_iaid(packet, len);
	struct dhcp_lease *lease = NULL;
	int release_pd =
		dhcpv6_find_option(packet->options, len - sizeof(struct dhcpv6_packet), DHCPV6_OPT_IA_PD, NULL) != NULL;

	while ((lease = release_pd ? dhcp_find_v6_pd_lease(srv, client_id, client_id_len, iaid)
							   : dhcp_find_v6_lease(srv, client_id, client_id_len, iaid)) != NULL) {
		char ip_str[INET6_ADDRSTRLEN];
		inet_ntop(AF_INET6, &lease->ipv6, ip_str, sizeof(ip_str));
		tlog(TLOG_INFO, "Client released IPv6 %s%s", ip_str, lease->is_pd ? " prefix" : "");
		dhcp_remove_lease(srv, lease);
	}

	char reply_buf[1024];
	struct dhcpv6_packet *reply = (struct dhcpv6_packet *)reply_buf;
	reply->msg_type = DHCPV6_REPLY;
	memcpy(reply->transaction_id, packet->transaction_id, 3);

	uint8_t *opt = reply->options;
	uint8_t *end = (uint8_t *)reply_buf + sizeof(reply_buf);

	// Server ID
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_SERVERID, (uint16_t)srv->conf.server_duid_len, srv->conf.server_duid);

	// Client ID
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_CLIENTID, client_id_len, client_id);

	// Status Code Success
	uint16_t status_code = 0; // Success
	char *status_msg = "Release success";
	uint8_t status_data[64];
	_put16(status_data, status_code);
	strcpy((char *)(status_data + 2), status_msg);
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_STATUS_CODE, (uint16_t)(2 + strlen(status_msg)), status_data);
	if (opt == NULL) {
		tlog(TLOG_WARN, "Drop DHCPv6 RELEASE reply because reply options exceed the buffer");
		return -1;
	}

	size_t reply_len = opt - (uint8_t *)reply;
	dhcp_send_v6_packet(srv, reply_buf, reply_len, from);

	return 0;
}

static int dhcp_handle_v6_information_request(struct dhcp_server *srv, const struct dhcpv6_packet *packet, size_t len,
											  const struct sockaddr_in6 *from, const uint8_t *client_id,
											  uint16_t client_id_len)
{
	char reply_buf[1024];
	struct dhcpv6_packet *reply = (struct dhcpv6_packet *)reply_buf;
	reply->msg_type = DHCPV6_REPLY;
	memcpy(reply->transaction_id, packet->transaction_id, 3);

	uint8_t *opt = reply->options;
	uint8_t *end = (uint8_t *)reply_buf + sizeof(reply_buf);
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_SERVERID, (uint16_t)srv->conf.server_duid_len, srv->conf.server_duid);
	opt = dhcpv6_add_option(opt, end, DHCPV6_OPT_CLIENTID, client_id_len, client_id);

	opt = dhcpv6_add_requested_options(opt, end, srv, packet, len);

	if (opt == NULL) {
		tlog(TLOG_WARN, "Drop DHCPv6 INFORMATION-REQUEST reply because reply options exceed the buffer");
		return -1;
	}

	size_t reply_len = opt - (uint8_t *)reply;
	dhcp_send_v6_packet(srv, reply_buf, reply_len, from);
	tlog(TLOG_INFO, "Sent DHCPv6 INFORMATION-REQUEST reply to client");
	return 0;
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
							 const uint8_t *duid, int duid_len, uint32_t iaid)
{
	uint16_t len = 0;
	const uint8_t *fqdn = dhcpv6_find_option(packet->options, options_len, DHCPV6_OPT_CLIENT_FQDN, &len);
	struct dhcp_lease *lease = dhcp_find_v6_lease(srv, duid, duid_len, iaid);
	char name[DHCP_NAME_LEN] = {0};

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

void dhcp_handle_v6_packet(struct dhcp_server *srv, const void *buf, size_t len, const struct sockaddr_in6 *from)
{
	const struct dhcpv6_packet *packet = buf;
	const uint8_t *client_id = NULL;
	const uint8_t *server_id = NULL;
	uint16_t client_id_len = 0;
	uint16_t server_id_len = 0;
	size_t options_len = 0;

	/* only clients on this link, relays are not supported */
	if (len < sizeof(*packet) || !IN6_IS_ADDR_LINKLOCAL(&from->sin6_addr)) {
		return;
	}
	options_len = len - sizeof(*packet);

	client_id = dhcpv6_find_option(packet->options, options_len, DHCPV6_OPT_CLIENTID, &client_id_len);
	server_id = dhcpv6_find_option(packet->options, options_len, DHCPV6_OPT_SERVERID, &server_id_len);
	if (client_id == NULL || client_id_len == 0 || client_id_len > DHCP_DUID_LEN) {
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
		dhcp_handle_v6_solicit(srv, packet, len, from, client_id, client_id_len);
		break;
	case DHCPV6_CONFIRM:
		dhcp_handle_v6_confirm(srv, packet, len, from, client_id, client_id_len);
		break;
	case DHCPV6_REQUEST:
	case DHCPV6_RENEW:
	case DHCPV6_REBIND:
		dhcp_handle_v6_request(srv, packet, len, from, client_id, client_id_len);
		break;
	case DHCPV6_INFORMATION_REQUEST:
		dhcp_handle_v6_information_request(srv, packet, len, from, client_id, client_id_len);
		break;
	case DHCPV6_RELEASE:
		dhcp_handle_v6_release(srv, packet, len, from, client_id, client_id_len);
		break;
	default:
		break;
	}
}
