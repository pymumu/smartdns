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

#include "dhcp_server.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <strings.h>

#define DHCP_DEFAULT_LEASE_TIME 3600
#define DHCP_DEFAULT_LEASE_FILE "/var/lib/smartdns/dhcp.leases"

static int _parse_bool(const char *value, int *result)
{
	if (strcasecmp(value, "yes") == 0 || strcasecmp(value, "true") == 0 || strcmp(value, "1") == 0) {
		*result = 1;
		return 0;
	}

	if (strcasecmp(value, "no") == 0 || strcasecmp(value, "false") == 0 || strcmp(value, "0") == 0) {
		*result = 0;
		return 0;
	}

	return -1;
}

static int _parse_number(const char *value, long min, long max, long *result)
{
	char *end = NULL;

	errno = 0;
	*result = strtol(value, &end, 10);
	if (errno != 0 || end == value || *end != '\0' || *result < min || *result > max) {
		return -1;
	}

	return 0;
}

static int _parse_ipv4(const char *value, uint32_t *addr)
{
	return inet_pton(AF_INET, value, addr) == 1 && *addr != 0 ? 0 : -1;
}

char *dhcp_trim(char *str)
{
	char *end = NULL;

	while (isspace((unsigned char)*str)) {
		str++;
	}

	end = str + strlen(str);
	while (end > str && isspace((unsigned char)end[-1])) {
		*--end = '\0';
	}

	return str;
}

void dhcp_clean_name(char *name, size_t name_len, const void *data, size_t data_len)
{
	const unsigned char *in = data;
	size_t len = 0;

	/* dnsmasq legal_hostname(): letters and digits, '-' and '_' after the first, the domain is cut off. */
	for (; len < data_len && in[len] != '\0' && in[len] != '.'; len++) {
		if (len + 1 >= name_len || len >= 63 ||
			(isalnum(in[len]) == 0 && (len == 0 || (in[len] != '-' && in[len] != '_')))) {
			len = 0;
			break;
		}
		name[len] = (char)in[len];
	}
	name[len] = '\0';

	/* Names that redirect other hosts' traffic when they resolve to a client. */
	if (strcasecmp(name, "wpad") == 0 || strcasecmp(name, "localhost") == 0) {
		name[0] = '\0';
	}
}

/* Splits at ',' into at most max trimmed fields, returns the field count or -1. */
static int _split(char *value, char **fields, int max)
{
	int count = 0;
	char *next = value;

	while (next != NULL) {
		char *comma = NULL;
		if (count >= max) {
			return -1;
		}

		comma = strchr(next, ',');
		if (comma != NULL) {
			*comma++ = '\0';
		}
		fields[count++] = dhcp_trim(next);
		next = comma;
	}

	return count;
}

static int _parse_mac(const char *value, uint8_t mac[6])
{
	unsigned int byte[6] = {0};
	char tail = '\0';

	if (sscanf(value, "%2x:%2x:%2x:%2x:%2x:%2x%c", &byte[0], &byte[1], &byte[2], &byte[3], &byte[4], &byte[5], &tail) !=
		6) {
		return -1;
	}

	for (int i = 0; i < 6; i++) {
		mac[i] = (uint8_t)byte[i];
	}

	return 0;
}

static int _parse_hex(const char *value, uint8_t *data, int max)
{
	int count = 0;

	while (*value != '\0') {
		unsigned int byte = 0;
		if (count > 0 && *value == ':') {
			value++;
		}

		if (!isxdigit((unsigned char)value[0]) || !isxdigit((unsigned char)value[1]) || count >= max ||
			sscanf(value, "%2x", &byte) != 1) {
			return -1;
		}
		data[count++] = (uint8_t)byte;
		value += 2;
	}

	return count > 0 ? count : -1;
}

static int _parse_prefix6(char *value, struct in6_addr *prefix, int *prefix_len)
{
	char *slash = strchr(value, '/');
	long len = 0;

	if (slash == NULL) {
		return -1;
	}
	*slash = '\0';

	if (_parse_number(slash + 1, 1, 128, &len) != 0 || inet_pton(AF_INET6, value, prefix) != 1) {
		return -1;
	}

	*prefix_len = (int)len;
	dhcpv6_clear_host_bits(prefix, *prefix_len);
	return 0;
}

static int _host_only(const struct in6_addr *addr)
{
	static const uint8_t zero[8] = {0};

	return memcmp(addr->s6_addr, zero, sizeof(zero)) == 0;
}

static int _set_enable(struct dhcp_conf *conf, char *value)
{
	return _parse_bool(value, &conf->enable);
}

static int _set_interface(struct dhcp_conf *conf, char *value)
{
	if (strlen(value) >= sizeof(conf->ifname)) {
		return -1;
	}

	safe_strncpy(conf->ifname, value, sizeof(conf->ifname));
	return 0;
}

static int _set_lease_time(struct dhcp_conf *conf, char *value)
{
	long seconds = 0;

	if (_parse_number(value, DHCP_MIN_LEASE_TIME, 365 * 86400L, &seconds) != 0) {
		return -1;
	}

	conf->lease_time = (uint32_t)seconds;
	return 0;
}

static int _set_lease_file(struct dhcp_conf *conf, char *value)
{
	if (value[0] != '/' || strlen(value) >= sizeof(conf->lease_file) - 4) {
		return -1;
	}

	safe_strncpy(conf->lease_file, value, sizeof(conf->lease_file));
	return 0;
}

static int _set_ipv4_enable(struct dhcp_conf *conf, char *value)
{
	return _parse_bool(value, &conf->enable_ip4);
}

static int _set_ipv4_range(struct dhcp_conf *conf, char *value)
{
	char *dash = strchr(value, '-');
	uint32_t start = 0;
	uint32_t end = 0;

	if (dash == NULL || conf->range_count >= DHCP_MAX_RANGES) {
		return -1;
	}
	*dash = '\0';

	if (_parse_ipv4(dhcp_trim(value), &start) != 0 || _parse_ipv4(dhcp_trim(dash + 1), &end) != 0) {
		return -1;
	}

	start = ntohl(start);
	end = ntohl(end);
	if (start > end || end - start >= 1U << 24) {
		return -1;
	}

	for (int i = 0; i < conf->range_count; i++) {
		if (start <= conf->ranges[i].end && end >= conf->ranges[i].start) {
			return -1;
		}
	}

	conf->ranges[conf->range_count].start = start;
	conf->ranges[conf->range_count].end = end;
	conf->range_count++;
	return 0;
}

static int _set_ipv4_subnet(struct dhcp_conf *conf, char *value)
{
	long bits = 0;
	uint32_t mask = 0;

	if (_parse_number(value[0] == '/' ? value + 1 : value, 1, 32, &bits) == 0) {
		conf->subnet = htonl(0xffffffffU << (32 - bits));
		return 0;
	}

	if (_parse_ipv4(value, &conf->subnet) != 0) {
		return -1;
	}

	mask = ntohl(conf->subnet);
	return (~mask & (~mask + 1)) == 0 ? 0 : -1;
}

static int _set_ipv4_gateway(struct dhcp_conf *conf, char *value)
{
	return _parse_ipv4(value, &conf->gateway);
}

static int _set_address_list(char *value, uint32_t *addrs, int *count, int max)
{
	char *fields[DHCP_MAX_DNS + DHCP_MAX_NTP];
	int num = _split(value, fields, max);

	if (num <= 0) {
		return -1;
	}

	for (int i = 0; i < num; i++) {
		if (_parse_ipv4(fields[i], &addrs[i]) != 0) {
			return -1;
		}
	}

	*count = num;
	return 0;
}

static int _set_ipv4_dns(struct dhcp_conf *conf, char *value)
{
	return _set_address_list(value, conf->dns, &conf->dns_count, DHCP_MAX_DNS);
}

static int _set_ipv4_ntp(struct dhcp_conf *conf, char *value)
{
	return _set_address_list(value, conf->ntp, &conf->ntp_count, DHCP_MAX_NTP);
}

static int _set_domain(char *out, size_t out_len, const char *value)
{
	/* Each label is checked when the list is encoded; here only the characters. */
	for (const char *p = value; *p != '\0'; p++) {
		if (isalnum((unsigned char)*p) == 0 && strchr("-_., ", *p) == NULL) {
			return -1;
		}
	}

	if (strlen(value) >= out_len) {
		return -1;
	}

	safe_strncpy(out, value, out_len);
	return 0;
}

static int _set_domain_name(struct dhcp_conf *conf, char *value)
{
	return _set_domain(conf->domain_name, sizeof(conf->domain_name), value);
}

static int _set_domain_search(struct dhcp_conf *conf, char *value)
{
	return _set_domain(conf->domain_search, sizeof(conf->domain_search), value);
}

/* RFC 3442, "network/len,router" pairs or "default,router". */
static int _parse_routes(char *value, uint8_t *data, int max)
{
	char *fields[32];
	int num = _split(value, fields, 32);
	int len = 0;

	if (num <= 0 || num % 2 != 0) {
		return -1;
	}

	for (int i = 0; i < num; i += 2) {
		uint32_t dest = 0;
		uint32_t router = 0;
		long bits = 0;
		int bytes = 0;

		if (strcmp(fields[i], "default") != 0) {
			char *slash = strchr(fields[i], '/');
			if (slash == NULL) {
				return -1;
			}
			*slash = '\0';
			if (_parse_number(slash + 1, 0, 32, &bits) != 0 || inet_pton(AF_INET, fields[i], &dest) != 1) {
				return -1;
			}
		}

		bytes = (int)(bits + 7) / 8;
		if (inet_pton(AF_INET, fields[i + 1], &router) != 1 || len + 1 + bytes + 4 > max) {
			return -1;
		}

		data[len++] = (uint8_t)bits;
		memcpy(data + len, &dest, (size_t)bytes);
		len += bytes;
		memcpy(data + len, &router, 4);
		len += 4;
	}

	return len;
}

/* code,value: "hex:..", classless routes (121, 249), text (15, 60, 66, 67, 252) or a list of IPv4 addresses or bytes.
 */
static int _parse_option_value(int code, char *value, uint8_t *data, int max)
{
	char *fields[64];
	int num = 0;
	uint32_t addr = 0;

	if (strncmp(value, "hex:", 4) == 0) {
		return _parse_hex(value + 4, data, max);
	}

	if (code == 121 || code == 249) {
		return _parse_routes(value, data, max);
	}

	if (code == 15 || code == 60 || code == 66 || code == 67 || code == 252) {
		size_t len = strlen(value);
		if (len == 0 || len > (size_t)max) {
			return -1;
		}
		memcpy(data, value, len);
		return (int)len;
	}

	num = _split(value, fields, 63);
	if (num <= 0) {
		return -1;
	}

	if (inet_pton(AF_INET, fields[0], &addr) == 1) {
		for (int i = 0; i < num; i++) {
			if (inet_pton(AF_INET, fields[i], &addr) != 1 || (i + 1) * 4 > max) {
				return -1;
			}
			memcpy(data + i * 4, &addr, 4);
		}
		return num * 4;
	}

	for (int i = 0; i < num; i++) {
		long byte = 0;
		if (_parse_number(fields[i], 0, 255, &byte) != 0) {
			return -1;
		}
		data[i] = (uint8_t)byte;
	}

	return num;
}

static int _set_ipv4_option(struct dhcp_conf *conf, char *value)
{
	char *comma = strchr(value, ',');
	struct dhcp_ipv4_option *option = NULL;
	long code = 0;
	int len = 0;

	if (comma == NULL) {
		return -1;
	}
	*comma = '\0';

	/* These are part of the protocol exchange and written by the server itself. */
	if (_parse_number(dhcp_trim(value), 1, 254, &code) != 0 || (code >= 50 && code <= 59) || code == 61 || code == 82 ||
		conf->option_count >= 64) {
		return -1;
	}

	for (int i = 0; i < conf->option_count; i++) {
		if (conf->options[i].code == code) {
			return -1;
		}
	}

	option = realloc(conf->options, sizeof(*option) * (size_t)(conf->option_count + 1));
	if (option == NULL) {
		return -1;
	}
	conf->options = option;
	option += conf->option_count;

	len = _parse_option_value((int)code, dhcp_trim(comma + 1), option->data, sizeof(option->data));
	if (len <= 0) {
		return -1;
	}

	option->code = (uint8_t)code;
	option->len = (uint8_t)len;
	conf->option_count++;
	return 0;
}

static int _set_static_name(char *name, size_t name_len, const char *value)
{
	dhcp_clean_name(name, name_len, value, strlen(value));

	/* A reservation name is written by the administrator: a rejected one is a mistake. */
	return strcmp(name, value) == 0 ? 0 : -1;
}

static int _set_ipv4_static(struct dhcp_conf *conf, char *value)
{
	char *fields[3];
	int num = _split(value, fields, 3);
	struct dhcp_static_lease item = {0};
	struct dhcp_static_lease *statics = NULL;

	if (num < 2 || conf->static_count >= DHCP_MAX_STATIC || _parse_mac(fields[0], item.mac) != 0 ||
		_parse_ipv4(fields[1], &item.ip) != 0 ||
		(num == 3 && _set_static_name(item.hostname, sizeof(item.hostname), fields[2]) != 0)) {
		return -1;
	}

	/* .0 and .255 of a class C network are never used, as in dnsmasq. */
	if (IN_CLASSC(ntohl(item.ip)) && ((ntohl(item.ip) & 0xff) == 0 || (ntohl(item.ip) & 0xff) == 0xff)) {
		return -1;
	}

	for (int i = 0; i < conf->static_count; i++) {
		if (conf->statics[i].ip == item.ip || memcmp(conf->statics[i].mac, item.mac, 6) == 0) {
			return -1;
		}
	}

	statics = realloc(conf->statics, sizeof(*statics) * (size_t)(conf->static_count + 1));
	if (statics == NULL) {
		return -1;
	}

	conf->statics = statics;
	conf->statics[conf->static_count++] = item;
	return 0;
}

static int _set_conflict_detect(struct dhcp_conf *conf, char *value)
{
	return _parse_bool(value, &conf->conflict_detect);
}

static int _set_ipv6_enable(struct dhcp_conf *conf, char *value)
{
	return _parse_bool(value, &conf->enable_ip6);
}

static int _set_ipv6_mode(struct dhcp_conf *conf, char *value)
{
	static const struct {
		const char *name;
		unsigned int flags;
	} modes[] = {
		{"slaac", DHCP_IPV6_F_SLAAC},     {"ra-stateless", DHCP_IPV6_F_SLAAC | DHCP_IPV6_F_OTHER_CONFIG},
		{"managed", DHCP_IPV6_F_MANAGED}, {"hybrid", DHCP_IPV6_F_SLAAC | DHCP_IPV6_F_MANAGED},
		{"pd", DHCP_IPV6_F_PD},
	};
	char *fields[5];
	int num = _split(value, fields, 5);

	if (num <= 0) {
		return -1;
	}

	for (int i = 0; i < num; i++) {
		size_t mode = 0;
		while (mode < sizeof(modes) / sizeof(modes[0]) && strcasecmp(fields[i], modes[mode].name) != 0) {
			mode++;
		}

		if (mode == sizeof(modes) / sizeof(modes[0])) {
			return -1;
		}
		conf->ipv6_flags |= modes[mode].flags;
	}

	return 0;
}

static int _set_ipv6_range(struct dhcp_conf *conf, char *value)
{
	char *dash = strchr(value, '-');
	struct in6_addr start;
	struct in6_addr end;

	/* one range: it gives the interface ids of every prefix */
	if (dash == NULL || conf->ipv6_range) {
		return -1;
	}
	*dash = '\0';

	if (inet_pton(AF_INET6, dhcp_trim(value), &start) != 1 || inet_pton(AF_INET6, dhcp_trim(dash + 1), &end) != 1 ||
		memcmp(&start, &end, sizeof(start)) > 0 || memcmp(&start, &end, 8) != 0) {
		return -1;
	}

	/* A range of interface ids only takes its prefix from the addresses of the interface. */
	conf->ipv6_range = 1;
	conf->ipv6_constructor = _host_only(&start);
	conf->range_start6 = start;
	conf->range_end6 = end;
	return 0;
}

static int _set_ipv6_prefix(struct dhcp_conf *conf, char *value)
{
	struct in6_addr prefix;
	int len = 0;

	if (conf->ipv6_prefix_count >= DHCP_MAX_IPV6_PREFIXES || _parse_prefix6(value, &prefix, &len) != 0 || len > 64) {
		return -1;
	}

	dhcpv6_clear_host_bits(&prefix, len);
	conf->ipv6_prefixes[conf->ipv6_prefix_count].prefix = prefix;
	conf->ipv6_prefixes[conf->ipv6_prefix_count].len = len;
	conf->ipv6_prefix_count++;
	return 0;
}

static int _set_hostid_length(struct dhcp_conf *conf, char *value)
{
	long len = 0;

	/* the limits of odhcpd */
	if (_parse_number(value, 12, 64, &len) != 0) {
		return -1;
	}

	conf->hostid_len = (int)len;
	return 0;
}

static int _set_odhcpd_lease_file(struct dhcp_conf *conf, char *value)
{
	if (value[0] != '/' || strlen(value) >= sizeof(conf->odhcpd_lease_file)) {
		return -1;
	}

	safe_strncpy(conf->odhcpd_lease_file, value, sizeof(conf->odhcpd_lease_file));
	return 0;
}

static int _set_ipv6_dns(struct dhcp_conf *conf, char *value)
{
	char *fields[DHCP_MAX_IPV6_DNS_SERVERS];
	int num = _split(value, fields, DHCP_MAX_IPV6_DNS_SERVERS);

	if (num <= 0) {
		return -1;
	}

	for (int i = 0; i < num; i++) {
		if (inet_pton(AF_INET6, fields[i], &conf->dns_servers6[i]) != 1) {
			return -1;
		}
	}

	conf->dns_server6_count = num;
	return 0;
}

static int _add_static6(struct dhcp_conf *conf, struct dhcp_static_lease6 *item, const char *addr, const char *name)
{
	struct dhcp_static_lease6 *lease = NULL;

	if (conf->static6_count >= DHCP_MAX_STATIC || inet_pton(AF_INET6, addr, &item->addr) != 1 ||
		(name != NULL && _set_static_name(item->hostname, sizeof(item->hostname), name) != 0)) {
		return -1;
	}
	item->prefix_relative = _host_only(&item->addr);

	for (lease = conf->static_leases6; lease != NULL; lease = lease->next) {
		if (memcmp(&lease->addr, &item->addr, sizeof(item->addr)) == 0 ||
			(item->has_mac && lease->has_mac && memcmp(lease->mac, item->mac, 6) == 0) ||
			(item->duid_len > 0 && lease->duid_len == item->duid_len && lease->iaid == item->iaid &&
			 memcmp(lease->duid, item->duid, (size_t)item->duid_len) == 0)) {
			return -1;
		}
	}

	lease = malloc(sizeof(*lease));
	if (lease == NULL) {
		return -1;
	}

	*lease = *item;
	lease->next = conf->static_leases6;
	conf->static_leases6 = lease;
	conf->static6_count++;
	return 0;
}

static int _set_ipv6_static(struct dhcp_conf *conf, char *value)
{
	char *fields[3];
	int num = _split(value, fields, 3);
	struct dhcp_static_lease6 item = {0};

	if (num < 2 || _parse_mac(fields[0], item.mac) != 0) {
		return -1;
	}

	item.has_mac = 1;
	return _add_static6(conf, &item, fields[1], num == 3 ? fields[2] : NULL);
}

static int _parse_iaid(const char *value, uint32_t *iaid)
{
	char *end = NULL;
	unsigned long id = strtoul(value, &end, 16);

	if (end == value || *end != '\0' || id > UINT32_MAX) {
		return -1;
	}

	*iaid = (uint32_t)id;
	return 0;
}

static int _set_ipv6_static_duid(struct dhcp_conf *conf, char *value)
{
	char *fields[4];
	int num = _split(value, fields, 4);
	struct dhcp_static_lease6 item = {0};

	if (num < 3 || _parse_iaid(fields[1], &item.iaid) != 0) {
		return -1;
	}

	item.duid_len = _parse_hex(fields[0], item.duid, sizeof(item.duid));
	if (item.duid_len <= 0) {
		return -1;
	}

	item.has_iaid = 1;
	return _add_static6(conf, &item, fields[2], num == 4 ? fields[3] : NULL);
}

static int _set_ipv6_static_pd(struct dhcp_conf *conf, char *value)
{
	char *fields[3];
	int num = _split(value, fields, 3);
	struct dhcp_static_pd item = {0};
	struct dhcp_static_pd *pd = NULL;

	if (num != 3 || conf->static6_count >= DHCP_MAX_STATIC || _parse_iaid(fields[1], &item.iaid) != 0 ||
		_parse_prefix6(fields[2], &item.prefix, &item.prefix_len) != 0 || item.prefix_len <= 32 ||
		item.prefix_len > 64) {
		return -1;
	}

	item.duid_len = _parse_hex(fields[0], item.duid, sizeof(item.duid));
	if (item.duid_len <= 0) {
		return -1;
	}

	pd = malloc(sizeof(*pd));
	if (pd == NULL) {
		return -1;
	}

	*pd = item;
	pd->next = conf->static_pds;
	conf->static_pds = pd;
	conf->static6_count++;
	return 0;
}

static int _set_pd_prefix_len(struct dhcp_conf *conf, char *value)
{
	long len = 0;

	if (_parse_number(value, 33, 64, &len) != 0) {
		return -1;
	}

	conf->ipv6_pd_prefix_len = (int)len;
	return 0;
}

static int _set_ra_mtu(struct dhcp_conf *conf, char *value)
{
	long mtu = 0;

	if (_parse_number(value, 1280, 65535, &mtu) != 0) {
		return -1;
	}

	conf->ra_mtu = (uint32_t)mtu;
	return 0;
}

static int _set_server_duid(struct dhcp_conf *conf, char *value)
{
	conf->server_duid_len = _parse_hex(value, conf->server_duid, sizeof(conf->server_duid));

	conf->server_duid_set = 1;
	return conf->server_duid_len >= 2 ? 0 : -1;
}

static int _set_conf_file(struct dhcp_conf *conf, char *value);

#define DHCP_KEY_PREFIX "dhcp_server."

static const struct {
	int list;
	int (*set)(struct dhcp_conf *conf, char *value);
} dhcp_keys[] = {
	{0, _set_enable},
	{0, _set_interface},
	{0, _set_lease_time},
	{0, _set_lease_file},
	{0, _set_ipv4_enable},
	{1, _set_ipv4_range},
	{0, _set_ipv4_subnet},
	{0, _set_ipv4_gateway},
	{0, _set_ipv4_dns},
	{0, _set_domain_name},
	{0, _set_domain_search},
	{0, _set_ipv4_ntp},
	{1, _set_ipv4_option},
	{1, _set_ipv4_static},
	{0, _set_conflict_detect},
	{0, _set_ipv6_enable},
	{0, _set_ipv6_mode},
	{1, _set_ipv6_range},
	{1, _set_ipv6_prefix},
	{0, _set_ipv6_dns},
	{0, _set_domain_search},
	{1, _set_ipv6_static},
	{1, _set_ipv6_static_duid},
	{1, _set_ipv6_static_pd},
	{0, _set_pd_prefix_len},
	{0, _set_ra_mtu},
	{0, _set_server_duid},
	{0, _set_hostid_length},
	{0, _set_odhcpd_lease_file},
	{0, _set_conf_file},
};

const char *const dhcp_key_names[] = {
	DHCP_KEY_PREFIX "enable",
	DHCP_KEY_PREFIX "interface",
	DHCP_KEY_PREFIX "lease-time",
	DHCP_KEY_PREFIX "lease-file",
	DHCP_KEY_PREFIX "ipv4.enable",
	DHCP_KEY_PREFIX "ipv4.range",
	DHCP_KEY_PREFIX "ipv4.subnet",
	DHCP_KEY_PREFIX "ipv4.gateway",
	DHCP_KEY_PREFIX "ipv4.dns-server",
	DHCP_KEY_PREFIX "ipv4.domain-name",
	DHCP_KEY_PREFIX "ipv4.domain-search",
	DHCP_KEY_PREFIX "ipv4.ntp-server",
	DHCP_KEY_PREFIX "ipv4.option",
	DHCP_KEY_PREFIX "ipv4.static-lease",
	DHCP_KEY_PREFIX "ipv4.conflict-detect",
	DHCP_KEY_PREFIX "ipv6.enable",
	DHCP_KEY_PREFIX "ipv6.mode",
	DHCP_KEY_PREFIX "ipv6.range",
	DHCP_KEY_PREFIX "ipv6.prefix",
	DHCP_KEY_PREFIX "ipv6.dns-server",
	DHCP_KEY_PREFIX "ipv6.domain-search",
	DHCP_KEY_PREFIX "ipv6.static-lease",
	DHCP_KEY_PREFIX "ipv6.static-lease-duid",
	DHCP_KEY_PREFIX "ipv6.static-pd",
	DHCP_KEY_PREFIX "ipv6.pd-prefix-len",
	DHCP_KEY_PREFIX "ipv6.ra-mtu",
	DHCP_KEY_PREFIX "ipv6.server-duid",
	DHCP_KEY_PREFIX "ipv6.hostid-length",
	DHCP_KEY_PREFIX "ipv6.odhcpd-lease-file",
	DHCP_KEY_PREFIX "conf-file",
};

const int dhcp_key_count = sizeof(dhcp_keys) / sizeof(dhcp_keys[0]);
_Static_assert(sizeof(dhcp_key_names) / sizeof(dhcp_key_names[0]) == sizeof(dhcp_keys) / sizeof(dhcp_keys[0]),
			   "a name and a parser for every key");

/*
 * The core keeps one value per key, so a long list cannot repeat its line in
 * smartdns.conf. In this file it can: "dhcp_server.<list option> <value>".
 */
static int _set_conf_file(struct dhcp_conf *conf, char *value)
{
	char line[1024];
	FILE *fp = fopen(value, "re");
	int line_no = 0;
	int ret = -1;

	if (fp == NULL) {
		tlog(TLOG_ERROR, "dhcp: open %s failed: %s", value, strerror(errno));
		return -1;
	}

	while (fgets(line, sizeof(line), fp) != NULL) {
		char *name = dhcp_trim(line);
		char *arg = NULL;
		char *saveptr = NULL;
		int key = 0;

		line_no++;
		if (name[0] == '\0' || name[0] == '#') {
			continue;
		}

		arg = strpbrk(name, " \t");
		if (arg == NULL) {
			goto out;
		}
		*arg++ = '\0';
		key = dhcp_key_find(name);
		if (key < 0 || !dhcp_keys[key].list) {
			goto out;
		}

		for (char *item = strtok_r(arg, ";", &saveptr); item != NULL; item = strtok_r(NULL, ";", &saveptr)) {
			item = dhcp_trim(item);
			if (item[0] != '\0' && dhcp_keys[key].set(conf, item) != 0) {
				goto out;
			}
		}
	}
	ret = 0;

out:
	if (ret != 0) {
		tlog(TLOG_ERROR, "dhcp: %s line %d is not a valid list option", value, line_no);
	}
	fclose(fp);
	return ret;
}

int dhcp_key_is_list(int key)
{
	return dhcp_keys[key].list;
}

int dhcp_key_find(const char *name)
{
	for (int i = 0; name != NULL && i < dhcp_key_count; i++) {
		if (strcmp(dhcp_key_names[i], name) == 0) {
			return i;
		}
	}

	return -1;
}

int dhcp_settings_add(struct dhcp_settings *settings, int key, const char *value)
{
	struct dhcp_setting *items = realloc(settings->items, sizeof(*items) * (size_t)(settings->count + 1));
	char *copy = NULL;

	if (items == NULL) {
		return -1;
	}
	settings->items = items;

	copy = strdup(value);
	if (copy == NULL) {
		return -1;
	}

	items[settings->count].key = key;
	items[settings->count].value = copy;
	settings->count++;
	return 0;
}

void dhcp_settings_remove(struct dhcp_settings *settings, int index)
{
	free(settings->items[index].value);
	settings->count--;
	memmove(&settings->items[index], &settings->items[index + 1],
			sizeof(settings->items[0]) * (size_t)(settings->count - index));
}

int dhcp_settings_copy(struct dhcp_settings *to, const struct dhcp_settings *from)
{
	memset(to, 0, sizeof(*to));
	for (int i = 0; i < from->count; i++) {
		if (dhcp_settings_add(to, from->items[i].key, from->items[i].value) != 0) {
			dhcp_settings_free(to);
			return -1;
		}
	}

	return 0;
}

void dhcp_settings_free(struct dhcp_settings *settings)
{
	for (int i = 0; i < settings->count; i++) {
		free(settings->items[i].value);
	}
	free(settings->items);
	memset(settings, 0, sizeof(*settings));
}

int dhcp_settings_load(struct dhcp_settings *settings)
{
	for (int key = 0; key < dhcp_key_count; key++) {
		const char *value = smartdns_plugin_get_config(dhcp_key_names[key]);
		char *copy = NULL;
		char *saveptr = NULL;
		int ret = 0;

		if (value == NULL) {
			continue;
		}

		if (!dhcp_keys[key].list) {
			ret = dhcp_settings_add(settings, key, value);
		} else {
			copy = strdup(value);
			if (copy == NULL) {
				return -1;
			}

			for (char *item = strtok_r(copy, ";", &saveptr); item != NULL && ret == 0;
				 item = strtok_r(NULL, ";", &saveptr)) {
				item = dhcp_trim(item);
				if (item[0] != '\0') {
					ret = dhcp_settings_add(settings, key, item);
				}
			}
			free(copy);
		}

		if (ret != 0) {
			return -1;
		}
	}

	return 0;
}

void dhcp_conf_free(struct dhcp_conf *conf)
{
	while (conf->static_leases6 != NULL) {
		struct dhcp_static_lease6 *next = conf->static_leases6->next;
		free(conf->static_leases6);
		conf->static_leases6 = next;
	}

	while (conf->static_pds != NULL) {
		struct dhcp_static_pd *next = conf->static_pds->next;
		free(conf->static_pds);
		conf->static_pds = next;
	}

	free(conf->options);
	free(conf->statics);
	memset(conf, 0, sizeof(*conf));
}

int dhcp_conf_parse(struct dhcp_conf *conf, const struct dhcp_settings *settings, char *err, size_t err_len)
{
	memset(conf, 0, sizeof(*conf));
	conf->lease_time = DHCP_DEFAULT_LEASE_TIME;
	safe_strncpy(conf->lease_file, DHCP_DEFAULT_LEASE_FILE, sizeof(conf->lease_file));
	conf->enable_ip4 = 1;
	conf->conflict_detect = 1;
	conf->ipv6_pd_prefix_len = 62;
	conf->hostid_len = 12;

	for (int i = 0; i < settings->count; i++) {
		const struct dhcp_setting *setting = &settings->items[i];
		char *copy = strdup(setting->value);
		int ret = -1;

		if (copy != NULL) {
			char *value = dhcp_trim(copy);
			ret = value[0] != '\0' ? dhcp_keys[setting->key].set(conf, value) : -1;
			free(copy);
		}

		if (ret != 0) {
			snprintf(err, err_len, "invalid or conflicting value '%s' of %s", setting->value,
					 dhcp_key_names[setting->key]);
			goto errout;
		}
	}

	if (!conf->enable) {
		return 0;
	}

	if (conf->ifname[0] == '\0') {
		snprintf(err, err_len, "dhcp_server.interface is required");
		goto errout;
	}

	if (conf->enable_ip4 && conf->range_count == 0) {
		snprintf(err, err_len, "dhcp_server.ipv4.range is required");
		goto errout;
	}

	if (!conf->enable_ip6) {
		conf->ipv6_flags = 0;
	} else if (conf->ipv6_flags == 0) {
		conf->ipv6_flags =
			conf->ipv6_range ? DHCP_IPV6_F_SLAAC | DHCP_IPV6_F_MANAGED : DHCP_IPV6_F_SLAAC | DHCP_IPV6_F_OTHER_CONFIG;
	}

	if (!conf->enable_ip4 && !conf->enable_ip6) {
		snprintf(err, err_len, "both IPv4 and IPv6 are disabled");
		goto errout;
	}

	return 0;

errout:
	dhcp_conf_free(conf);
	return -1;
}

int dhcp_conf_apply_interface(struct dhcp_conf *conf, uint32_t addr, uint32_t mask, char *err, size_t err_len)
{
	char ip[INET_ADDRSTRLEN] = {0};
	uint32_t net = 0;

	if (conf->subnet == 0) {
		conf->subnet = mask;
	}
	if (conf->gateway == 0) {
		conf->gateway = addr;
	}
	if (conf->dns_count == 0) {
		conf->dns[0] = addr;
		conf->dns_count = 1;
	}

	mask = ntohl(conf->subnet);
	net = ntohl(addr) & mask;
	for (int i = 0; i < conf->range_count; i++) {
		if ((conf->ranges[i].start & mask) != net || (conf->ranges[i].end & mask) != net) {
			snprintf(err, err_len, "range %d is not in the subnet of interface %s", i + 1, conf->ifname);
			return -1;
		}
	}

	for (int i = 0; i < conf->static_count; i++) {
		uint32_t ip4 = conf->statics[i].ip;
		if ((ntohl(ip4) & mask) != net || ip4 == addr || ip4 == conf->gateway) {
			inet_ntop(AF_INET, &ip4, ip, sizeof(ip));
			snprintf(err, err_len, "reservation %s is not a free address in the subnet of interface %s", ip,
					 conf->ifname);
			return -1;
		}
	}

	return 0;
}
