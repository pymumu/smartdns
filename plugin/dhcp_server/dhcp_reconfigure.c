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
 * Reconfigure (RFC 8415 18.3.11 and 20.4): when a prefix of the link is lost or
 * new, clients that accept it are told to renew at once. Otherwise they would
 * use an address that no longer works until they renew by themselves. The keys
 * live in memory only: after a restart a client gets a new one with its next
 * reply.
 */

#include "dhcp_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>

#define DHCPV6_RENEW 5
#define DHCPV6_RECONFIGURE 10
#define DHCPV6_OPT_CLIENTID 1
#define DHCPV6_OPT_SERVERID 2
#define DHCPV6_OPT_AUTH 11
#define DHCPV6_OPT_RECONF_MSG 19
#define DHCPV6_PORT_CLIENT 546
#define RECONF_TIMEOUT 2 /* REC_TIMEOUT, doubled with every retry */
#define RECONF_TRIES 8   /* REC_MAX_RC */
#define AUTH_TYPE_KEY 1
#define AUTH_TYPE_HMAC 2
#define MD5_LEN 16
#define MD5_BLOCK 64

struct dhcpv6_reconf {
	uint8_t duid[DHCP_DUID_LEN];
	int duid_len;
	struct in6_addr addr;
	uint8_t key[MD5_LEN];
	int tries_left; /* 0: nothing to tell */
	int delay;
	int64_t next_time;
	struct dhcpv6_reconf *next;
};

static const uint32_t md5_table[64] = {
	0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
	0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
	0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
	0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
	0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
	0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
	0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
	0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
};

static void _md5_block(uint32_t state[4], const uint8_t *data)
{
	static const uint8_t shifts[4][4] = {{7, 12, 17, 22}, {5, 9, 14, 20}, {4, 11, 16, 23}, {6, 10, 15, 21}};
	uint32_t a = state[0];
	uint32_t b = state[1];
	uint32_t c = state[2];
	uint32_t d = state[3];

	for (int i = 0; i < 64; i++) {
		uint32_t f = 0;
		int word = 0;
		int shift = shifts[i / 16][i % 4];

		switch (i / 16) {
		case 0:
			f = (b & c) | (~b & d);
			word = i;
			break;
		case 1:
			f = (d & b) | (~d & c);
			word = (5 * i + 1) % 16;
			break;
		case 2:
			f = b ^ c ^ d;
			word = (3 * i + 5) % 16;
			break;
		default:
			f = c ^ (b | ~d);
			word = (7 * i) % 16;
			break;
		}

		const uint8_t *in = data + (size_t)word * 4;
		f +=
			a + md5_table[i] + ((uint32_t)in[0] | (uint32_t)in[1] << 8 | (uint32_t)in[2] << 16 | (uint32_t)in[3] << 24);
		a = d;
		d = c;
		c = b;
		b += f << shift | f >> (32 - shift);
	}

	state[0] += a;
	state[1] += b;
	state[2] += c;
	state[3] += d;
}

/* MD5 of one block followed by data. */
static void _md5(uint8_t out[MD5_LEN], const uint8_t block[MD5_BLOCK], const uint8_t *data, size_t len)
{
	uint32_t state[4] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476};
	uint8_t tail[2 * MD5_BLOCK] = {0};
	uint64_t bits = (uint64_t)(MD5_BLOCK + len) * 8;
	size_t rest = len % MD5_BLOCK;
	size_t tail_len = rest < 56 ? MD5_BLOCK : 2 * MD5_BLOCK;

	_md5_block(state, block);
	for (size_t i = 0; i + MD5_BLOCK <= len; i += MD5_BLOCK) {
		_md5_block(state, data + i);
	}

	memcpy(tail, data + len - rest, rest);
	tail[rest] = 0x80;
	for (int i = 0; i < 8; i++) {
		tail[tail_len - 8 + i] = (uint8_t)(bits >> (8 * i));
	}
	for (size_t i = 0; i < tail_len; i += MD5_BLOCK) {
		_md5_block(state, tail + i);
	}

	for (int i = 0; i < MD5_LEN; i++) {
		out[i] = (uint8_t)(state[i / 4] >> (8 * (i % 4)));
	}
}

static void _hmac_md5(uint8_t out[MD5_LEN], const uint8_t key[MD5_LEN], const uint8_t *data, size_t len)
{
	uint8_t inner[MD5_BLOCK];
	uint8_t outer[MD5_BLOCK];
	uint8_t digest[MD5_LEN];

	memset(inner, 0x36, sizeof(inner));
	memset(outer, 0x5c, sizeof(outer));
	for (int i = 0; i < MD5_LEN; i++) {
		inner[i] ^= key[i];
		outer[i] ^= key[i];
	}
	_md5(digest, inner, data, len);
	_md5(out, outer, digest, sizeof(digest));
}

static int64_t _monotonic(void)
{
	struct timespec ts = {0};

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec;
}

/* The data of an authentication option with a key or a digest (value). */
static void _put_auth(struct dhcp_server *srv, uint8_t out[DHCPV6_RECONF_AUTH_LEN], uint8_t type,
					  const uint8_t value[MD5_LEN])
{
	struct timespec ts = {0};
	uint64_t replay = 0;

	/* clients drop what does not rise, also after a restart of this server */
	clock_gettime(CLOCK_REALTIME, &ts);
	replay = (uint64_t)ts.tv_sec * 1000000 + (uint64_t)ts.tv_nsec / 1000;
	if (replay <= srv->reconf_replay) {
		replay = srv->reconf_replay + 1;
	}
	srv->reconf_replay = replay;

	out[0] = 3; /* protocol: reconfigure key */
	out[1] = 1; /* algorithm: HMAC-MD5 */
	out[2] = 0; /* replay detection: a rising counter */
	for (int i = 0; i < 8; i++) {
		out[3 + i] = (uint8_t)(replay >> (56 - 8 * i));
	}
	out[11] = type;
	memcpy(out + 12, value, MD5_LEN);
}

static int _has_lease(const struct dhcp_server *srv, const uint8_t *duid, int duid_len)
{
	for (const struct dhcp_lease *lease = srv->leases; lease != NULL; lease = lease->next) {
		if (lease->is_ipv6 && lease->active && lease->duid_len == duid_len &&
			memcmp(lease->duid, duid, (size_t)duid_len) == 0) {
			return 1;
		}
	}

	return 0;
}

void dhcpv6_reconf_renewed(struct dhcp_server *srv, const uint8_t *duid, int duid_len, const struct in6_addr *addr)
{
	for (struct dhcpv6_reconf *client = srv->reconfs; client != NULL; client = client->next) {
		if (client->duid_len == duid_len && memcmp(client->duid, duid, (size_t)duid_len) == 0) {
			client->addr = *addr;
			client->tries_left = 0;
		}
	}
}

int dhcpv6_reconf_answered(struct dhcp_server *srv, const uint8_t *duid, int duid_len, const struct in6_addr *addr,
						   int accept, uint8_t auth[DHCPV6_RECONF_AUTH_LEN])
{
	struct dhcpv6_reconf **link = &srv->reconfs;
	struct dhcpv6_reconf *client = NULL;

	while (*link != NULL && ((*link)->duid_len != duid_len || memcmp((*link)->duid, duid, (size_t)duid_len) != 0)) {
		link = &(*link)->next;
	}
	client = *link;

	if (!accept || !_has_lease(srv, duid, duid_len)) {
		if (client != NULL) {
			*link = client->next;
			free(client);
		}
		return -1;
	}

	if (client == NULL) {
		client = calloc(1, sizeof(*client));
		if (client == NULL || getrandom(client->key, sizeof(client->key), 0) != (ssize_t)sizeof(client->key)) {
			free(client);
			return -1;
		}
		memcpy(client->duid, duid, (size_t)duid_len);
		client->duid_len = duid_len;
		*link = client;
	}

	client->addr = *addr;
	/* it has just been told how things are */
	client->tries_left = 0;
	_put_auth(srv, auth, AUTH_TYPE_KEY, client->key);
	return 0;
}

void dhcpv6_reconf_start(struct dhcp_server *srv)
{
	for (struct dhcpv6_reconf *client = srv->reconfs; client != NULL; client = client->next) {
		client->tries_left = RECONF_TRIES;
		client->delay = RECONF_TIMEOUT;
		client->next_time = 0;
	}
}

static uint8_t *_put_option(uint8_t *ptr, uint16_t code, const void *data, size_t len)
{
	ptr[0] = (uint8_t)(code >> 8);
	ptr[1] = (uint8_t)code;
	ptr[2] = (uint8_t)(len >> 8);
	ptr[3] = (uint8_t)len;
	memcpy(ptr + 4, data, len);
	return ptr + 4 + len;
}

static void _send(struct dhcp_server *srv, const struct dhcpv6_reconf *client)
{
	static const uint8_t zero[MD5_LEN] = {0};
	const uint8_t renew = DHCPV6_RENEW;
	uint8_t buf[4 + 2 * (4 + DHCP_DUID_LEN) + 5 + 4 + DHCPV6_RECONF_AUTH_LEN] = {DHCPV6_RECONFIGURE};
	uint8_t auth[DHCPV6_RECONF_AUTH_LEN];
	uint8_t *ptr = buf + 4; /* the transaction id is 0 */
	struct sockaddr_in6 to = {.sin6_family = AF_INET6,
							  .sin6_port = htons(DHCPV6_PORT_CLIENT),
							  .sin6_addr = client->addr,
							  .sin6_scope_id = (uint32_t)srv->ifindex};

	ptr = _put_option(ptr, DHCPV6_OPT_SERVERID, srv->conf.server_duid, (size_t)srv->conf.server_duid_len);
	ptr = _put_option(ptr, DHCPV6_OPT_CLIENTID, client->duid, (size_t)client->duid_len);
	ptr = _put_option(ptr, DHCPV6_OPT_RECONF_MSG, &renew, 1);
	_put_auth(srv, auth, AUTH_TYPE_HMAC, zero);
	ptr = _put_option(ptr, DHCPV6_OPT_AUTH, auth, sizeof(auth));
	/* the digest is the end of the message and covers it with the digest being zero */
	_hmac_md5(auth, client->key, buf, (size_t)(ptr - buf));
	memcpy(ptr - MD5_LEN, auth, MD5_LEN);

	if (sendto(srv->sock6, buf, (size_t)(ptr - buf), 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
		tlog(TLOG_DEBUG, "dhcp: send reconfigure failed: %s", strerror(errno));
	}
}

void dhcpv6_reconf_run(struct dhcp_server *srv)
{
	struct dhcpv6_reconf **link = &srv->reconfs;
	int64_t now = _monotonic();

	while (*link != NULL && srv->sock6 >= 0) {
		struct dhcpv6_reconf *client = *link;

		if (client->tries_left > 0 && client->next_time <= now) {
			if (!_has_lease(srv, client->duid, client->duid_len)) {
				*link = client->next;
				free(client);
				continue;
			}
			_send(srv, client);
			client->tries_left--;
			client->next_time = now + client->delay;
			client->delay *= 2;
		}
		link = &client->next;
	}
}

void dhcpv6_reconf_free(struct dhcp_server *srv)
{
	while (srv->reconfs != NULL) {
		struct dhcpv6_reconf *client = srv->reconfs;
		srv->reconfs = client->next;
		free(client);
	}
}
