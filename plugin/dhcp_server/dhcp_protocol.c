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

/* DHCPv4 messages. The answers follow dnsmasq in authoritative mode. */

#include "dhcp_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if_arp.h>
#include <sys/socket.h>

#define DHCPDISCOVER 1
#define DHCPOFFER 2
#define DHCPREQUEST 3
#define DHCPDECLINE 4
#define DHCPACK 5
#define DHCPNAK 6
#define DHCPRELEASE 7
#define DHCPINFORM 8

#define DHCP_MAGIC 0x63825363
/* BOOTP minimum, some clients drop shorter replies */
#define DHCP_MIN_REPLY 300

struct dhcp_request {
	int type;
	uint32_t requested;
	uint32_t server_id;
	uint32_t lease_time;
	uint8_t overload;
	char name[DHCP_NAME_LEN];
	int has_fqdn;
	struct dhcp_client client;
};

/* The options of one area. Returns -1 when an option runs past it. */
static int _parse_options(struct dhcp_request *request, const uint8_t *opt, size_t len, int main_area)
{
	size_t i = 0;

	while (i < len) {
		uint8_t code = opt[i++];
		uint8_t olen = 0;
		const uint8_t *value = NULL;

		if (code == 0) {
			continue;
		}
		if (code == 255) {
			return 0;
		}
		if (i >= len) {
			return -1;
		}
		olen = opt[i++];
		if (olen > len - i) {
			return -1;
		}
		value = opt + i;
		i += olen;

		switch (code) {
		case 12:
			if (!request->has_fqdn) {
				dhcp_clean_name(request->name, sizeof(request->name), value, olen);
			}
			break;
		case 50:
			if (olen == 4) {
				memcpy(&request->requested, value, 4);
			}
			break;
		case 51:
			if (olen == 4) {
				memcpy(&request->lease_time, value, 4);
				request->lease_time = ntohl(request->lease_time);
			}
			break;
		case 52:
			if (olen == 1 && main_area) {
				request->overload = value[0];
			}
			break;
		case 53:
			if (olen == 1) {
				request->type = value[0];
			}
			break;
		case 54:
			if (olen == 4) {
				memcpy(&request->server_id, value, 4);
			}
			break;
		case 61:
			if (olen > 0) {
				request->client.clid_len = olen;
				memcpy(request->client.clid, value, olen);
			}
			break;
		case 81:
			/* client FQDN: flags, two result bytes, then the name as text or as DNS labels */
			if (olen > 3) {
				const uint8_t *name = value + 3;
				size_t name_len = olen - 3U;
				if ((value[0] & 0x04) != 0) {
					name_len = name[0] < name_len ? name[0] : 0;
					name++;
				}
				dhcp_clean_name(request->name, sizeof(request->name), name, name_len);
				request->has_fqdn = 1;
			}
			break;
		default:
			break;
		}
	}

	return 0;
}

static uint8_t *_add_option(uint8_t *opt, const uint8_t *end, uint8_t code, size_t len, const void *data)
{
	if (len > 255 || (size_t)(end - opt) < len + 3) {
		return opt;
	}

	*opt++ = code;
	*opt++ = (uint8_t)len;
	memcpy(opt, data, len);
	return opt + len;
}

/* Comma separated domains as DNS labels (RFC 3397, 1035). Returns 0 when one does not fit. */
static size_t _encode_domains(uint8_t *out, size_t out_len, const char *list)
{
	size_t len = 0;
	size_t label = 0;

	for (const char *p = list;; p++) {
		if (*p == '.' || *p == ',' || *p == ' ' || *p == '\0') {
			if (label > 0) {
				out[len - label - 1] = (uint8_t)label;
				label = 0;
			}
			/* end of a domain */
			if (*p != '.' && len > 0 && out[len - 1] != 0) {
				if (len >= out_len) {
					return 0;
				}
				out[len++] = 0;
			}
			if (*p == '\0') {
				return len;
			}
			continue;
		}

		if (len + 2 > out_len || label >= 63) {
			return 0;
		}
		if (label == 0) {
			len++;
		}
		out[len++] = (uint8_t)*p;
		label++;
	}
}

static int _configured(const struct dhcp_server *srv, uint8_t code)
{
	for (int i = 0; i < srv->conf.option_count; i++) {
		if (srv->conf.options[i].code == code) {
			return 1;
		}
	}

	return 0;
}

static uint8_t *_add_config_options(struct dhcp_server *srv, uint8_t *opt, const uint8_t *end)
{
	const struct dhcp_conf *conf = &srv->conf;
	uint32_t broadcast = srv->server_ip | ~conf->subnet;
	uint8_t domains[255];
	size_t len = 0;

	/* the administrator's options replace the defaults */
	if (!_configured(srv, 1)) {
		opt = _add_option(opt, end, 1, 4, &conf->subnet);
	}
	if (!_configured(srv, 28)) {
		opt = _add_option(opt, end, 28, 4, &broadcast);
	}
	if (!_configured(srv, 3)) {
		opt = _add_option(opt, end, 3, 4, &conf->gateway);
	}
	if (!_configured(srv, 6)) {
		opt = _add_option(opt, end, 6, (size_t)conf->dns_count * 4, conf->dns);
	}
	if (conf->domain_name[0] != '\0' && !_configured(srv, 15)) {
		opt = _add_option(opt, end, 15, strlen(conf->domain_name), conf->domain_name);
	}
	if (conf->ntp_count > 0 && !_configured(srv, 42)) {
		opt = _add_option(opt, end, 42, (size_t)conf->ntp_count * 4, conf->ntp);
	}
	if (conf->domain_search[0] != '\0' && !_configured(srv, 119)) {
		len = _encode_domains(domains, sizeof(domains), conf->domain_search);
		if (len > 0) {
			opt = _add_option(opt, end, 119, len, domains);
		}
	}

	for (int i = 0; i < conf->option_count; i++) {
		opt = _add_option(opt, end, conf->options[i].code, conf->options[i].len, conf->options[i].data);
	}

	return opt;
}

static int _in_subnet(const struct dhcp_server *srv, uint32_t addr)
{
	return ((addr ^ srv->server_ip) & srv->conf.subnet) == 0;
}

/* lease_time 0: no lease (NAK and INFORM) */
static void _reply(struct dhcp_server *srv, const struct dhcp_packet *request, int type, uint32_t yiaddr,
				   uint32_t lease_time)
{
	uint8_t buf[1472] = {0};
	struct dhcp_packet *reply = (struct dhcp_packet *)buf;
	const uint8_t *end = buf + sizeof(buf) - 1;
	uint8_t *opt = reply->options;
	uint8_t msg_type = (uint8_t)type;
	uint32_t times[3] = {htonl(lease_time), htonl(lease_time / 2), htonl(lease_time / 8 * 7)};
	struct sockaddr_in to = {0};
	size_t len = 0;

	reply->op = 2;
	reply->htype = request->htype;
	reply->hlen = request->hlen;
	reply->xid = request->xid;
	reply->flags = request->flags;
	reply->yiaddr = yiaddr;
	reply->cookie = htonl(DHCP_MAGIC);
	memcpy(reply->chaddr, request->chaddr, sizeof(reply->chaddr));
	if (type != DHCPNAK) {
		reply->siaddr = srv->server_ip;
		reply->ciaddr = type == DHCPACK ? request->ciaddr : 0;
	} else {
		reply->flags |= htons(0x8000);
	}

	opt = _add_option(opt, end, 53, 1, &msg_type);
	opt = _add_option(opt, end, 54, 4, &srv->server_ip);
	if (type != DHCPNAK) {
		if (lease_time != 0) {
			opt = _add_option(opt, end, 51, 4, &times[0]);
			opt = _add_option(opt, end, 58, 4, &times[1]);
			opt = _add_option(opt, end, 59, 4, &times[2]);
		}
		opt = _add_config_options(srv, opt, end);
	}
	*opt++ = 255;

	len = (size_t)(opt - buf);
	if (len < DHCP_MIN_REPLY) {
		len = DHCP_MIN_REPLY;
	}

	/* Only to an address of this network or to the broadcast address, never to the source of the datagram. */
	to.sin_family = AF_INET;
	to.sin_port = htons(DHCP_PORT_CLIENT);
	to.sin_addr.s_addr = INADDR_BROADCAST;
	if (type != DHCPNAK && request->ciaddr != 0 && _in_subnet(srv, request->ciaddr)) {
		to.sin_addr.s_addr = request->ciaddr;
	}

	if (sendto(srv->sock4, buf, len, 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
		tlog(TLOG_WARN, "dhcp: send reply failed: %s", strerror(errno));
	}
}

static uint32_t _lease_time(const struct dhcp_server *srv, const struct dhcp_request *request)
{
	uint32_t time = srv->conf.lease_time;
	uint32_t wanted = request->lease_time;

	if (wanted != 0 && wanted < time) {
		time = wanted < DHCP_MIN_LEASE_TIME ? DHCP_MIN_LEASE_TIME : wanted;
	}

	return time;
}

static void _log_reply(const char *what, const struct dhcp_request *request, uint32_t ip, const char *detail)
{
	const uint8_t *mac = request->client.hwaddr;
	char ip_str[INET_ADDRSTRLEN] = {0};

	inet_ntop(AF_INET, &ip, ip_str, sizeof(ip_str));
	tlog(TLOG_INFO, "dhcp: %s %s to %02x:%02x:%02x:%02x:%02x:%02x %s", what, ip_str, mac[0], mac[1], mac[2], mac[3],
		 mac[4], mac[5], detail);
}

static void _handle_request(struct dhcp_server *srv, const struct dhcp_packet *packet, struct dhcp_request *request,
							int unicast)
{
	struct dhcp_lease *lease = dhcp4_lease_by_client(srv, &request->client);
	const char *refused = NULL;
	uint32_t addr = request->requested;
	uint32_t time = _lease_time(srv, request);
	int selecting = 0;

	/* The client took another server's offer; answering would disturb it. */
	if (request->server_id != 0 && request->server_id != srv->server_ip) {
		return;
	}

	if (addr != 0) {
		selecting = request->server_id != 0;
		if (!selecting && lease != NULL && lease->ip != addr) {
			refused = "wrong address";
		}
	} else {
		/* renewing or rebinding */
		addr = packet->ciaddr;
		if (addr == 0) {
			return;
		}

		if (lease != NULL && lease->ip != addr) {
			/* a rebinding client may hold a lease of another server */
			if (!unicast) {
				return;
			}
			refused = "lease not found";
		}
	}

	if (refused == NULL) {
		refused = dhcp4_commit(srv, &request->client, addr, selecting, time, request->name, &lease);
	}

	if (refused != NULL) {
		_log_reply("NAK", request, addr, refused);
		_reply(srv, packet, DHCPNAK, 0, 0);
		return;
	}

	/* the lease is on disk before the client is told to use it */
	dhcp_leases_flush(srv);
	_log_reply("ACK", request, addr, lease->hostname);
	_reply(srv, packet, DHCPACK, addr, time);
}

void dhcp_handle_v4_packet(struct dhcp_server *srv, const void *buf, size_t len, uint32_t dst)
{
	const struct dhcp_packet *packet = buf;
	struct dhcp_request request = {0};
	struct dhcp_lease *lease = NULL;
	uint32_t addr = 0;

	if (len < sizeof(*packet) || packet->op != 1 || packet->hlen > sizeof(packet->chaddr) ||
		packet->cookie != htonl(DHCP_MAGIC)) {
		return;
	}

	/* relayed requests are not supported */
	if (packet->giaddr != 0) {
		return;
	}

	if (_parse_options(&request, packet->options, len - sizeof(*packet), 1) != 0 ||
		((request.overload & 1) != 0 && _parse_options(&request, packet->file, sizeof(packet->file), 0) != 0) ||
		((request.overload & 2) != 0 && _parse_options(&request, packet->sname, sizeof(packet->sname), 0) != 0)) {
		return;
	}

	request.client.htype = packet->htype;
	request.client.hlen = packet->hlen;
	memcpy(request.client.hwaddr, packet->chaddr, packet->hlen);

	/* a request without client-id gets the one seen before */
	if (request.client.hlen == 0 && request.client.clid_len == 0) {
		return;
	}

	switch (request.type) {
	case DHCPDISCOVER:
		addr = dhcp4_offer(srv, &request.client, request.requested);
		if (addr == 0) {
			tlog(TLOG_WARN, "dhcp: no address available");
			return;
		}
		_log_reply("OFFER", &request, addr, request.name);
		_reply(srv, packet, DHCPOFFER, addr, _lease_time(srv, &request));
		break;
	case DHCPREQUEST:
		_handle_request(srv, packet, &request, dst == srv->server_ip);
		break;
	case DHCPDECLINE:
		if (request.server_id != srv->server_ip || request.requested == 0) {
			return;
		}
		_log_reply("DECLINE of", &request, request.requested, "");
		dhcp4_decline(srv, &request.client, request.requested);
		break;
	case DHCPRELEASE:
		lease = dhcp4_lease_by_client(srv, &request.client);
		if (request.server_id != srv->server_ip || lease == NULL || lease->ip != packet->ciaddr) {
			return;
		}
		_log_reply("RELEASE of", &request, lease->ip, "");
		dhcp_remove_lease(srv, lease);
		break;
	case DHCPINFORM:
		if (packet->ciaddr != 0 && _in_subnet(srv, packet->ciaddr)) {
			_reply(srv, packet, DHCPACK, 0, 0);
		}
		break;
	default:
		break;
	}
}
