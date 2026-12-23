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
 * Leases, the lease file and IPv4 address allocation. Allocation, client
 * identification and the IPv4 lease lines behave as in dnsmasq (2.90,
 * dhcp.c, lease.c, rfc2131.c), so replacing it keeps every device's address.
 */

#include "dhcp_server.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <net/if_arp.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static int _lease_expired(const struct dhcp_lease *lease, time_t now)
{
	return lease->expires != 0 && lease->expires <= now;
}

struct dhcp_lease *dhcp_lease_new(struct dhcp_server *srv, int is_ipv6)
{
	struct dhcp_lease *lease = NULL;
	int count = 0;

	for (lease = srv->leases; lease != NULL; lease = lease->next) {
		count += lease->is_ipv6 == is_ipv6;
	}

	if (count >= DHCP_MAX_LEASES) {
		return NULL;
	}

	lease = calloc(1, sizeof(*lease));
	if (lease == NULL) {
		return NULL;
	}

	lease->is_ipv6 = is_ipv6;
	lease->active = 1;
	lease->next = srv->leases;
	srv->leases = lease;
	return lease;
}

static void _lease_free(struct dhcp_lease *lease)
{
	free(lease->clid);
	free(lease);
}

void dhcp_remove_lease(struct dhcp_server *srv, struct dhcp_lease *lease)
{
	for (struct dhcp_lease **p = &srv->leases; *p != NULL; p = &(*p)->next) {
		if (*p != lease) {
			continue;
		}

		*p = lease->next;
		srv->leases_changed |= lease->active;
		_lease_free(lease);
		return;
	}
}

void dhcp_leases_free(struct dhcp_server *srv)
{
	while (srv->leases != NULL) {
		struct dhcp_lease *next = srv->leases->next;
		_lease_free(srv->leases);
		srv->leases = next;
	}
}

void dhcp_leases_prune(struct dhcp_server *srv, time_t now)
{
	struct dhcp_lease **p = &srv->leases;

	while (*p != NULL) {
		struct dhcp_lease *lease = *p;
		if (!_lease_expired(lease, now)) {
			p = &lease->next;
			continue;
		}

		*p = lease->next;
		srv->leases_changed |= lease->active;
		_lease_free(lease);
	}
}

/*
 * The wall clock was set while running, typically by NTP on a router without
 * RTC. Leases granted by this process keep their remaining time. Stamps read
 * from the lease file are wall time of an earlier run: they are not measured
 * against this clock, shifting them by years would keep them forever.
 */
void dhcp_leases_clock_jump(struct dhcp_server *srv, time_t delta)
{
	for (struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		if (lease->expires != 0 && !lease->loaded) {
			lease->expires += delta;
			srv->leases_changed = 1;
		}
	}
	for (int i = 0; i < DHCP_PING_MAX; i++) {
		srv->pings[i].time += srv->pings[i].time != 0 ? delta : 0;
	}
	for (int i = 0; i < srv->conf.static_count; i++) {
		srv->conf.statics[i].declined += srv->conf.statics[i].declined != 0 ? delta : 0;
	}
	srv->leases_saved += delta;
	srv->last_ra_time += delta;
}

void dhcp_lease_set_name(struct dhcp_server *srv, struct dhcp_lease *lease, const char *name)
{
	if (name == NULL || name[0] == '\0' || strcasecmp(lease->hostname, name) == 0) {
		return;
	}

	/* A name belongs to one client, the newest one (per family: dual stack hosts have both). */
	for (struct dhcp_lease *other = srv->leases; other != NULL; other = other->next) {
		if (other != lease && other->is_ipv6 == lease->is_ipv6 && strcasecmp(other->hostname, name) == 0) {
			other->hostname[0] = '\0';
		}
	}

	safe_strncpy(lease->hostname, name, sizeof(lease->hostname));
	srv->leases_changed = 1;
}

static void _print_hex(FILE *fp, const uint8_t *data, int len)
{
	for (int i = 0; i < len; i++) {
		fprintf(fp, "%s%02x", i > 0 ? ":" : "", data[i]);
	}
}

static void _write_lease(FILE *fp, const struct dhcp_lease *lease)
{
	char ip[INET6_ADDRSTRLEN] = {0};
	const char *name = lease->hostname[0] != '\0' ? lease->hostname : "*";

	inet_ntop(lease->is_ipv6 ? AF_INET6 : AF_INET, lease->is_ipv6 ? (const void *)&lease->ipv6 : &lease->ip, ip,
			  sizeof(ip));
	fprintf(fp, "%lu ", (unsigned long)lease->expires);

	if (lease->is_ipv6) {
		_print_hex(fp, lease->duid, lease->duid_len);
		if (lease->is_pd) {
			fprintf(fp, " %s %s pd:%08x/%d\n", ip, name, lease->iaid, lease->prefix_len);
		} else {
			fprintf(fp, " %s %s iaid:%08x\n", ip, name, lease->iaid);
		}
		return;
	}

	/* dnsmasq: "<expiry> [<htype>-]<mac> <address> <name|*> <client-id|*>" */
	if (lease->htype != ARPHRD_ETHER || lease->hlen == 0) {
		fprintf(fp, "%.2x-", lease->htype);
	}
	_print_hex(fp, lease->hwaddr, lease->hlen);
	fprintf(fp, " %s %s ", ip, name);
	if (lease->clid_len > 0) {
		_print_hex(fp, lease->clid, lease->clid_len);
	} else {
		fputc('*', fp);
	}
	fputc('\n', fp);
}

static void _make_parent_dirs(const char *path)
{
	char dir[sizeof(((struct dhcp_conf *)0)->lease_file)];

	safe_strncpy(dir, path, sizeof(dir));
	for (char *p = dir + 1; *p != '\0'; p++) {
		if (*p == '/') {
			*p = '\0';
			mkdir(dir, 0755);
			*p = '/';
		}
	}
}

void dhcp_leases_save(struct dhcp_server *srv)
{
	char tmp[sizeof(srv->conf.lease_file) + 8];
	FILE *fp = NULL;

	snprintf(tmp, sizeof(tmp), "%s.tmp", srv->conf.lease_file);
	fp = fopen(tmp, "we");
	if (fp == NULL && errno == ENOENT) {
		_make_parent_dirs(srv->conf.lease_file);
		fp = fopen(tmp, "we");
	}

	if (fp == NULL) {
		goto errout;
	}

	for (struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		if (lease->active) {
			_write_lease(fp, lease);
		}
	}

	if (fclose(fp) != 0 || rename(tmp, srv->conf.lease_file) != 0) {
		goto errout;
	}

	srv->leases_changed = 0;
	srv->leases_touched = 0;
	srv->leases_saved = time(NULL);
	return;

errout:
	tlog(TLOG_ERROR, "dhcp: write lease file %s failed: %s", srv->conf.lease_file, strerror(errno));
	unlink(tmp);
	srv->leases_saved = time(NULL);
}

void dhcp_leases_flush(struct dhcp_server *srv)
{
	/* The DNS side rereads the file only once it is 30s old, so renewals must not rewrite it every time. */
	time_t interval = srv->conf.lease_time / 4 < 300 ? srv->conf.lease_time / 4 : 300;

	if (srv->leases_changed ||
		(srv->leases_touched && llabs((long long)(time(NULL) - srv->leases_saved)) >= interval)) {
		dhcp_leases_save(srv);
	}
}

static int _parse_colon_hex(const char *text, uint8_t *data, int max)
{
	int count = 0;

	while (*text != '\0') {
		unsigned int byte = 0;
		int used = 0;

		if (count >= max || !isxdigit((unsigned char)*text) || sscanf(text, "%2x%n", &byte, &used) != 1) {
			return -1;
		}
		data[count++] = (uint8_t)byte;
		text += used;
		if (*text == ':') {
			text++;
		} else if (*text != '\0') {
			return -1;
		}
	}

	return count;
}

static void _load_v4(struct dhcp_server *srv, time_t expires, const char *mac, uint32_t ip, const char *name,
					 const char *clid_text)
{
	uint8_t hwaddr[16] = {0};
	uint8_t clid[DHCP_CLID_LEN];
	unsigned int htype = ARPHRD_ETHER;
	struct dhcp_lease *lease = NULL;
	int hlen = 0;
	int clid_len = 0;

	if (strlen(mac) >= 3 && mac[2] == '-') {
		if (sscanf(mac, "%2x-", &htype) != 1) {
			return;
		}
		mac += 3;
	}

	hlen = _parse_colon_hex(mac, hwaddr, sizeof(hwaddr));
	if (strcmp(clid_text, "*") != 0) {
		clid_len = _parse_colon_hex(clid_text, clid, sizeof(clid));
	}

	if (hlen < 0 || clid_len < 0 || dhcp4_lease_by_ip(srv, ip) != NULL) {
		return;
	}

	lease = dhcp_lease_new(srv, 0);
	if (lease == NULL) {
		return;
	}

	lease->ip = ip;
	lease->expires = expires;
	lease->loaded = 1;
	lease->htype = (uint8_t)htype;
	lease->hlen = (uint8_t)hlen;
	memcpy(lease->hwaddr, hwaddr, (size_t)hlen);
	if (clid_len > 0) {
		lease->clid = malloc((size_t)clid_len);
		if (lease->clid != NULL) {
			memcpy(lease->clid, clid, (size_t)clid_len);
			lease->clid_len = clid_len;
		}
	}
	dhcp_clean_name(lease->hostname, sizeof(lease->hostname), name, strcmp(name, "*") == 0 ? 0 : strlen(name));
}

static void _load_v6(struct dhcp_server *srv, time_t expires, const char *duid_text, const struct in6_addr *addr,
					 const char *name, const char *id)
{
	struct dhcp_lease item = {0};
	struct dhcp_lease *lease = NULL;

	item.is_ipv6 = 1;
	item.ipv6 = *addr;
	item.prefix_len = 128;
	if (sscanf(id, "pd:%x/%d", &item.iaid, &item.prefix_len) == 2) {
		item.is_pd = 1;
	} else if (sscanf(id, "iaid:%x", &item.iaid) != 1) {
		return;
	}

	item.duid_len = _parse_colon_hex(duid_text, item.duid, sizeof(item.duid));
	if (item.duid_len <= 0 || !dhcp_ipv6_lease_valid(srv, &item)) {
		return;
	}

	lease = dhcp_lease_new(srv, 1);
	if (lease == NULL) {
		return;
	}

	item.active = 1;
	item.expires = expires;
	item.next = lease->next;
	*lease = item;
	dhcp_clean_name(lease->hostname, sizeof(lease->hostname), name, strcmp(name, "*") == 0 ? 0 : strlen(name));
}

void dhcp_leases_load(struct dhcp_server *srv)
{
	char line[1600];
	time_t now = time(NULL);
	FILE *fp = fopen(srv->conf.lease_file, "re");

	if (fp == NULL) {
		if (errno != ENOENT) {
			tlog(TLOG_ERROR, "dhcp: read lease file %s failed: %s", srv->conf.lease_file, strerror(errno));
		}
		return;
	}

	while (fgets(line, sizeof(line), fp) != NULL) {
		char expiry[32] = {0};
		char id[400] = {0};
		char ip[INET6_ADDRSTRLEN] = {0};
		char name[256] = {0};
		char extra[800] = {0};
		char *end = NULL;
		unsigned long long expires = 0;
		struct in6_addr addr;

		/* a cut off line is not a lease */
		if (strchr(line, '\n') == NULL) {
			int c = 0;
			while ((c = fgetc(fp)) != EOF && c != '\n') {
			}
			continue;
		}

		if (sscanf(line, "%31s %399s %45s %255s %799s", expiry, id, ip, name, extra) != 5) {
			continue;
		}

		if (strcmp(expiry, "infinite") != 0) {
			expires = strtoull(expiry, &end, 10);
			if (!isdigit((unsigned char)expiry[0]) || *end != '\0' ||
				(expires != 0 && expires <= (unsigned long long)now)) {
				continue;
			}
		}

		if (strchr(ip, ':') == NULL) {
			if (inet_pton(AF_INET, ip, &addr) == 1) {
				uint32_t ip4 = 0;
				memcpy(&ip4, &addr, sizeof(ip4));
				_load_v4(srv, (time_t)expires, id, ip4, name, extra);
			}
		} else if (inet_pton(AF_INET6, ip, &addr) == 1) {
			_load_v6(srv, (time_t)expires, id, &addr, name, extra);
		}
	}

	fclose(fp);
}

static int _same_hwaddr(const struct dhcp_lease *lease, const struct dhcp_client *client)
{
	return client->hlen != 0 && lease->hlen == client->hlen && lease->htype == client->htype &&
		   memcmp(lease->hwaddr, client->hwaddr, client->hlen) == 0;
}

struct dhcp_lease *dhcp4_lease_by_client(struct dhcp_server *srv, const struct dhcp_client *client)
{
	struct dhcp_lease *lease = NULL;

	/* The client-id identifies; the hardware address only when the lease or the request has no client-id. */
	for (lease = srv->leases; lease != NULL && client->clid_len > 0; lease = lease->next) {
		if (!lease->is_ipv6 && lease->clid_len == client->clid_len &&
			memcmp(lease->clid, client->clid, (size_t)client->clid_len) == 0) {
			return lease;
		}
	}

	for (lease = srv->leases; lease != NULL; lease = lease->next) {
		if (!lease->is_ipv6 && (lease->clid_len == 0 || client->clid_len == 0) && _same_hwaddr(lease, client)) {
			return lease;
		}
	}

	return NULL;
}

struct dhcp_lease *dhcp4_lease_by_ip(struct dhcp_server *srv, uint32_t ip)
{
	for (struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		if (!lease->is_ipv6 && lease->ip == ip) {
			return lease;
		}
	}

	return NULL;
}

struct dhcp_static_lease *dhcp4_static_by_client(struct dhcp_server *srv, const struct dhcp_client *client)
{
	if (client->htype != ARPHRD_ETHER || client->hlen != 6) {
		return NULL;
	}

	for (int i = 0; i < srv->conf.static_count; i++) {
		if (memcmp(srv->conf.statics[i].mac, client->hwaddr, 6) == 0) {
			return &srv->conf.statics[i];
		}
	}

	return NULL;
}

static struct dhcp_static_lease *_static_by_ip(struct dhcp_server *srv, uint32_t ip)
{
	for (int i = 0; i < srv->conf.static_count; i++) {
		if (srv->conf.statics[i].ip == ip) {
			return &srv->conf.statics[i];
		}
	}

	return NULL;
}

static int _server_address(struct dhcp_server *srv, uint32_t ip)
{
	return ip == srv->server_ip || ip == srv->conf.gateway;
}

/* In a dynamic range and not an address of the server. */
static int _available(struct dhcp_server *srv, uint32_t ip)
{
	uint32_t addr = ntohl(ip);

	for (int i = 0; i < srv->conf.range_count; i++) {
		if (addr >= srv->conf.ranges[i].start && addr <= srv->conf.ranges[i].end) {
			return !_server_address(srv, ip);
		}
	}

	return 0;
}

/* 1 when the address may be offered: it did not answer recently, or probing is off or rate limited. */
static int _probe_free(struct dhcp_server *srv, uint32_t ip)
{
	time_t now = time(NULL);
	struct dhcp_ping_result *slot = NULL;

	if (!srv->conf.conflict_detect) {
		return 1;
	}

	for (int i = 0; i < DHCP_PING_MAX; i++) {
		if (llabs((long long)(now - srv->pings[i].time)) > DHCP_PING_CACHE_TIME) {
			slot = &srv->pings[i];
		} else if (srv->pings[i].ip == ip) {
			return 1;
		}
	}

	if (slot == NULL) {
		return 1;
	}

	if (dhcp_ping(srv, ip)) {
		return 0;
	}

	slot->ip = ip;
	slot->time = now;
	return 1;
}

static uint32_t _allocate(struct dhcp_server *srv, const uint8_t *hwaddr, int hw_len)
{
	uint32_t hash = 0;

	/* SDBM over the hardware address, 0 is not used */
	for (int i = 0; i < hw_len; i++) {
		hash = hwaddr[i] + (hash << 6) + (hash << 16) - hash;
	}
	if (hash == 0) {
		hash = 1;
	}

	for (int i = 0; i < srv->conf.range_count; i++) {
		uint32_t first = srv->conf.ranges[i].start;
		uint32_t last = srv->conf.ranges[i].end;
		uint32_t start = first + (hash + srv->addr_epoch[i]) % (last - first + 1);
		uint32_t addr = start;

		do {
			uint32_t ip = htonl(addr);
			/* .0 and .255 in class C space break Windows clients */
			int usable = !IN_CLASSC(addr) || ((addr & 0xff) != 0 && (addr & 0xff) != 0xff);

			if (usable && !_server_address(srv, ip) && dhcp4_lease_by_ip(srv, ip) == NULL &&
				_static_by_ip(srv, ip) == NULL) {
				if (_probe_free(srv, ip)) {
					return ip;
				}

				/* in use: move the start so this address is not tried first again */
				tlog(TLOG_WARN, "dhcp: %u.%u.%u.%u answers ping, not offered", addr >> 24, (addr >> 16) & 0xff,
					 (addr >> 8) & 0xff, addr & 0xff);
				srv->addr_epoch[i]++;
			}

			addr = addr == last ? first : addr + 1;
		} while (addr != start);
	}

	return 0;
}

static int _declined(const struct dhcp_static_lease *fixed)
{
	return fixed->declined != 0 && llabs((long long)(time(NULL) - fixed->declined)) < DHCP_DECLINE_BACKOFF;
}

uint32_t dhcp4_offer(struct dhcp_server *srv, const struct dhcp_client *client, uint32_t requested)
{
	struct dhcp_lease *lease = dhcp4_lease_by_client(srv, client);
	struct dhcp_static_lease *fixed = dhcp4_static_by_client(srv, client);
	const uint8_t *hwaddr = client->hwaddr;
	int hw_len = client->hlen;

	if (fixed != NULL) {
		struct dhcp_lease *holder = dhcp4_lease_by_ip(srv, fixed->ip);
		if (holder != NULL && holder != lease && !_same_hwaddr(holder, client)) {
			tlog(TLOG_WARN, "dhcp: reservation not used, the address is leased to another client");
		} else if (!_declined(fixed)) {
			return fixed->ip;
		}
	}

	if (lease != NULL && _available(srv, lease->ip) && _static_by_ip(srv, lease->ip) == NULL) {
		return lease->ip;
	}

	if (requested != 0 && _available(srv, requested) && dhcp4_lease_by_ip(srv, requested) == NULL &&
		_static_by_ip(srv, requested) == NULL && _probe_free(srv, requested)) {
		return requested;
	}

	if (hw_len == 0 && client->clid_len > 3 && client->clid[0] == client->htype) {
		hwaddr = client->clid + 1;
		hw_len = client->clid_len - 1;
	}

	return hw_len > 0 ? _allocate(srv, hwaddr, hw_len) : 0;
}

const char *dhcp4_commit(struct dhcp_server *srv, const struct dhcp_client *client, uint32_t addr, int selecting,
						 uint32_t lease_time, const char *name, struct dhcp_lease **result)
{
	struct dhcp_lease *lease = dhcp4_lease_by_client(srv, client);
	struct dhcp_static_lease *fixed = dhcp4_static_by_client(srv, client);
	struct dhcp_static_lease *owner = _static_by_ip(srv, addr);
	struct dhcp_lease *holder = NULL;
	int created = 0;

	*result = NULL;

	/* The client chose another address than the one it holds. */
	if (lease != NULL && lease->ip != addr && selecting) {
		dhcp_remove_lease(srv, lease);
		lease = NULL;
	}

	if (lease != NULL && lease->ip != addr) {
		return "wrong address";
	}

	if ((ntohl(addr) & ntohl(srv->conf.subnet)) != (ntohl(srv->server_ip) & ntohl(srv->conf.subnet))) {
		return "wrong network";
	}

	if (!_available(srv, addr) && (fixed == NULL || fixed->ip != addr)) {
		return "address not available";
	}

	if (!selecting && fixed != NULL && fixed->ip != addr && !_declined(fixed)) {
		holder = dhcp4_lease_by_ip(srv, fixed->ip);
		if (holder == NULL || holder == lease) {
			return "static lease available";
		}
	}

	if (owner != NULL && owner != fixed) {
		return "address reserved";
	}

	holder = dhcp4_lease_by_ip(srv, addr);
	if (lease == NULL && holder != NULL) {
		/* a reserved client may take over its address from an earlier client-id of the same hardware */
		if (fixed == NULL || fixed->ip != addr || !_same_hwaddr(holder, client)) {
			return "address in use";
		}
		lease = holder;
	}

	if (client->hlen == 0 && client->clid_len == 0) {
		return "no unique-id";
	}

	if (lease == NULL) {
		lease = dhcp_lease_new(srv, 0);
		if (lease == NULL) {
			return "no leases left";
		}
		lease->ip = addr;
		created = 1;
	}

	if (client->clid_len > 0 &&
		(lease->clid_len != client->clid_len || memcmp(lease->clid, client->clid, (size_t)client->clid_len) != 0)) {
		uint8_t *clid = malloc((size_t)client->clid_len);
		if (clid != NULL) {
			memcpy(clid, client->clid, (size_t)client->clid_len);
			free(lease->clid);
			lease->clid = clid;
			lease->clid_len = client->clid_len;
			created = 1;
		}
	}

	if (lease->hlen != client->hlen || lease->htype != client->htype ||
		memcmp(lease->hwaddr, client->hwaddr, client->hlen) != 0) {
		lease->htype = client->htype;
		lease->hlen = client->hlen;
		memcpy(lease->hwaddr, client->hwaddr, client->hlen);
		created = 1;
	}

	/* The administrator's names: a reservation keeps its name, nobody else can claim it. */
	if (fixed != NULL && fixed->hostname[0] != '\0') {
		name = fixed->hostname;
	} else {
		for (int i = 0; name != NULL && i < srv->conf.static_count; i++) {
			if (strcasecmp(srv->conf.statics[i].hostname, name) == 0) {
				name = NULL;
			}
		}
	}
	dhcp_lease_set_name(srv, lease, name);

	lease->expires = time(NULL) + lease_time;
	lease->loaded = 0;
	srv->leases_changed |= created;
	srv->leases_touched = 1;
	*result = lease;
	return NULL;
}

void dhcp4_decline(struct dhcp_server *srv, const struct dhcp_client *client, uint32_t addr)
{
	struct dhcp_lease *lease = dhcp4_lease_by_client(srv, client);
	struct dhcp_static_lease *fixed = dhcp4_static_by_client(srv, client);

	if (lease != NULL && lease->ip == addr) {
		dhcp_remove_lease(srv, lease);
	}

	if (fixed != NULL && fixed->ip == addr) {
		tlog(TLOG_WARN, "dhcp: reserved address declined, not used for %d seconds", DHCP_DECLINE_BACKOFF);
		fixed->declined = time(NULL);
		return;
	}

	/* make sure this host gets a different address next time */
	for (int i = 0; i < DHCP_MAX_RANGES; i++) {
		srv->addr_epoch[i]++;
	}
}
