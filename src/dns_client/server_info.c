/*************************************************************************
 *
 * Copyright (C) 2018-2025 Ruilin Peng (Nick) <pymumu@gmail.com>.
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

#define _GNU_SOURCE

#include "server_info.h"
#include "wake_event.h"
#include "client_socket.h"
#include "client_tls.h"
#include "conn_stream.h"
#include "ecs.h"
#include "group.h"
#include "pending_server.h"

#include "smartdns/fast_ping.h"
#include "smartdns/lib/stringutil.h"
#include "smartdns/util.h"

#include <net/if.h>
#include <pthread.h>
#include <sys/epoll.h>

unsigned int dns_client_server_result_flag(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return 0;
	}

	return server_info->flags.result_flag;
}

const char *dns_client_get_server_ip(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return NULL;
	}

	return server_info->ip;
}

dns_server_security_status dns_client_get_server_security_status(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return DNS_CLIENT_SERVER_SECURITY_UNKNOW;
	}

	return server_info->security_status;
}

const char *dns_client_get_server_host(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return NULL;
	}

	return server_info->host;
}

int dns_client_get_server_port(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return 0;
	}

	return server_info->port;
}

static inline void _dns_server_inc_server_num(struct dns_server_info *server_info)
{
	if (server_info->type == DNS_SERVER_MDNS) {
		return;
	}

	atomic_inc(&client.dns_server_num);
}

static inline void _dns_server_dec_server_num(struct dns_server_info *server_info)
{
	if (server_info->type == DNS_SERVER_MDNS) {
		return;
	}

	atomic_dec(&client.dns_server_num);
}

void _dns_server_inc_prohibit_server_num(struct dns_server_info *server_info)
{
	if (server_info->type == DNS_SERVER_MDNS) {
		return;
	}

	atomic_inc(&client.dns_server_prohibit_num);
}

void _dns_server_dec_prohibit_server_num(struct dns_server_info *server_info)
{
	if (server_info->type == DNS_SERVER_MDNS) {
		return;
	}

	atomic_dec(&client.dns_server_prohibit_num);
}

dns_server_type_t dns_client_get_server_type(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return DNS_SERVER_TYPE_END;
	}

	return server_info->type;
}

struct dns_server_stats *dns_client_get_server_stats(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return NULL;
	}

	return &server_info->stats;
}

int dns_client_server_is_alive(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return 0;
	}

	return atomic_read(&server_info->is_alive);
}

static void _dns_client_server_free(struct dns_server_info *server_info)
{
	pthread_mutex_lock(&client.server_list_lock);
	if (!list_empty(&server_info->list)) {
		list_del_init(&server_info->list);
		_dns_server_dec_server_num(server_info);
	}
	pthread_mutex_unlock(&client.server_list_lock);

	list_del_init(&server_info->check_list);
	_dns_client_server_close(server_info);
	pthread_mutex_destroy(&server_info->lock);
	free(server_info);
}

void dns_client_server_info_get(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return;
	}

	atomic_inc(&server_info->refcnt);
}

void dns_client_server_info_release(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return;
	}

	int refcnt = atomic_dec_return(&server_info->refcnt);
	if (refcnt > 0) {
		return;
	}

	_dns_client_server_free(server_info);
}

static void _dns_client_server_info_remove(struct dns_server_info *server_info)
{
	if (server_info == NULL) {
		return;
	}

	pthread_mutex_lock(&client.server_list_lock);
	/* Retirement owns the list reference once the server leaves the active list. */
	if (atomic_read(&server_info->retired) || list_empty(&server_info->list)) {
		pthread_mutex_unlock(&client.server_list_lock);
		return;
	}
	list_del_init(&server_info->list);
	_dns_server_dec_server_num(server_info);
	pthread_mutex_unlock(&client.server_list_lock);

	_dns_client_server_close(server_info);
	dns_client_server_info_release(server_info);
}

int dns_client_get_server_info_lists(struct dns_server_info **server_info, int max_server_num)
{
	struct dns_server_info *server = NULL;
	struct dns_server_info *tmp = NULL;
	int i = 0;

	if (server_info == NULL) {
		return -1;
	}

	pthread_mutex_lock(&client.server_list_lock);
	list_for_each_entry_safe(server, tmp, &client.dns_server_list, list)
	{
		if (i >= max_server_num) {
			break;
		}

		server_info[i] = server;
		dns_client_server_info_get(server_info[i]);
		i++;
	}
	pthread_mutex_unlock(&client.server_list_lock);

	return i;
}

/* check whether server exists */
static int _dns_client_server_exist(const char *server_ip, int port, dns_server_type_t server_type,
									struct client_dns_server_flags *flags)
{
	struct dns_server_info *server_info = NULL;
	struct dns_server_info *tmp = NULL;
	pthread_mutex_lock(&client.server_list_lock);
	list_for_each_entry_safe(server_info, tmp, &client.dns_server_list, list)
	{
		if (server_info->port != port || server_info->type != server_type) {
			continue;
		}

		if (memcmp(&server_info->flags, flags, sizeof(*flags)) != 0) {
			continue;
		}

		if (strcmp(server_info->ip, server_ip) != 0 && strcmp(server_info->host, server_ip) != 0) {
			continue;
		}

		pthread_mutex_unlock(&client.server_list_lock);
		return 0;
	}

	pthread_mutex_unlock(&client.server_list_lock);
	return -1;
}

/* get server control block by ip and port, type */
struct dns_server_info *_dns_client_get_server(const char *server_ip, int port, dns_server_type_t server_type,
											   const struct client_dns_server_flags *flags)
{
	struct dns_server_info *server_info = NULL;
	struct dns_server_info *tmp = NULL;
	struct dns_server_info *server_info_return = NULL;

	if (server_ip == NULL) {
		return NULL;
	}

	pthread_mutex_lock(&client.server_list_lock);
	list_for_each_entry_safe(server_info, tmp, &client.dns_server_list, list)
	{
		if (server_info->port != port || server_info->type != server_type) {
			continue;
		}

		if (strncmp(server_info->ip, server_ip, DNS_HOSTNAME_LEN) != 0) {
			continue;
		}

		if (memcmp(&server_info->flags, flags, sizeof(*flags)) != 0) {
			continue;
		}

		dns_client_server_info_get(server_info);
		server_info_return = server_info;
		break;
	}

	pthread_mutex_unlock(&client.server_list_lock);

	return server_info_return;
}

/* add dns server information */
int _dns_client_server_add(const char *server_ip, const char *server_host, int port, dns_server_type_t server_type,
						   struct client_dns_server_flags *flags)
{
	struct dns_server_info *server_info = NULL;
	struct addrinfo *gai = NULL;
	int spki_data_len = 0;
	char port_s[8];
	int sock_type = 0;
	char skip_check_cert = 0;
	char ifname[IFNAMSIZ * 2] = {0};
	char default_is_alive = 0;

	switch (server_type) {
	case DNS_SERVER_UDP:
		sock_type = SOCK_DGRAM;
		break;
	case DNS_SERVER_HTTP3: {
		struct client_dns_server_flag_https *flag_https = &flags->https;
		spki_data_len = flag_https->spi_len;
		if (flag_https->httphost[0] == 0) {
			if (server_host) {
				safe_strncpy(flag_https->httphost, server_host, DNS_MAX_CNAME_LEN);
			} else {
				set_http_host(server_ip, port, DEFAULT_DNS_HTTPS_PORT, flag_https->httphost);
			}
		}
		sock_type = SOCK_DGRAM;
		skip_check_cert = flag_https->skip_check_cert;
	} break;
	case DNS_SERVER_HTTPS: {
		struct client_dns_server_flag_https *flag_https = &flags->https;
		spki_data_len = flag_https->spi_len;
		if (flag_https->httphost[0] == 0) {
			if (server_host) {
				safe_strncpy(flag_https->httphost, server_host, DNS_MAX_CNAME_LEN);
			} else {
				set_http_host(server_ip, port, DEFAULT_DNS_HTTPS_PORT, flag_https->httphost);
			}
		}
		sock_type = SOCK_STREAM;
		skip_check_cert = flag_https->skip_check_cert;
	} break;
	case DNS_SERVER_QUIC: {
		struct client_dns_server_flag_tls *flag_tls = &flags->tls;
		spki_data_len = flag_tls->spi_len;
		sock_type = SOCK_DGRAM;
		skip_check_cert = flag_tls->skip_check_cert;
	} break;
	case DNS_SERVER_TLS: {
		struct client_dns_server_flag_tls *flag_tls = &flags->tls;
		spki_data_len = flag_tls->spi_len;
		sock_type = SOCK_STREAM;
		skip_check_cert = flag_tls->skip_check_cert;
	} break;
	case DNS_SERVER_TCP:
		sock_type = SOCK_STREAM;
		break;
	case DNS_SERVER_MDNS: {
		if (flags->ifname[0] == '\0') {
			tlog(TLOG_ERROR, "mdns server must set ifname.");
			return -1;
		}
		sock_type = SOCK_DGRAM;
		default_is_alive = 1;
	} break;
	default:
		return -1;
		break;
	}

	if (spki_data_len > DNS_SERVER_SPKI_LEN) {
		tlog(TLOG_ERROR, "spki data length is invalid.");
		return -1;
	}

	/* if server exist, return */
	if (_dns_client_server_exist(server_ip, port, server_type, flags) == 0) {
		return 0;
	}

	snprintf(port_s, sizeof(port_s), "%d", port);
	gai = _dns_client_getaddr(server_ip, port_s, sock_type, 0);
	if (gai == NULL) {
		tlog(TLOG_DEBUG, "get address failed, %s:%d", server_ip, port);
		goto errout;
	}

	server_info = zalloc(1, sizeof(*server_info));
	if (server_info == NULL) {
		goto errout;
	}

	safe_strncpy(server_info->ip, server_ip, sizeof(server_info->ip));
	server_info->port = port;
	server_info->ai_family = gai->ai_family;
	server_info->ai_addrlen = gai->ai_addrlen;
	server_info->type = server_type;
	server_info->fd = -1;
	server_info->status = DNS_SERVER_STATUS_INIT;
	server_info->skip_check_cert = skip_check_cert;
	server_info->prohibit = 0;
	server_info->so_mark = flags->set_mark;
	server_info->drop_packet_latency_ms = flags->drop_packet_latency_ms;
	server_info->security_status = DNS_CLIENT_SERVER_SECURITY_UNKNOW;

	atomic_set(&server_info->refcnt, 0);
	atomic_set(&server_info->is_alive, default_is_alive);
	INIT_LIST_HEAD(&server_info->check_list);
	INIT_LIST_HEAD(&server_info->list);
	safe_strncpy(server_info->proxy_name, flags->proxyname, sizeof(server_info->proxy_name));
	if (server_host && server_host[0]) {
		safe_strncpy(server_info->host, server_host, sizeof(server_info->host));
	} else {
		safe_strncpy(server_info->host, server_ip, sizeof(server_info->host));
	}

	pthread_mutexattr_t attr;
	pthread_mutexattr_init(&attr);
	pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&server_info->lock, &attr);
	pthread_mutexattr_destroy(&attr);

	memcpy(&server_info->flags, flags, sizeof(server_info->flags));
	INIT_LIST_HEAD(&server_info->list);
	INIT_LIST_HEAD(&server_info->conn_stream_list);
	INIT_LIST_HEAD(&server_info->http2_pending_stream_list);

	if (_dns_client_server_add_ecs(server_info, flags) != 0) {
		tlog(TLOG_ERROR, "add %s ecs failed.", server_ip);
		goto errout;
	}

	/* if server type is TLS, create ssl context */
	if (server_type == DNS_SERVER_TLS || server_type == DNS_SERVER_HTTPS || server_type == DNS_SERVER_QUIC ||
		server_type == DNS_SERVER_HTTP3) {
		if (server_type == DNS_SERVER_QUIC || server_type == DNS_SERVER_HTTP3) {
			server_info->ssl_ctx = _ssl_ctx_get(1);
		} else {
			server_info->ssl_ctx = _ssl_ctx_get(0);
		}
		if (server_info->ssl_ctx == NULL) {
			tlog(TLOG_ERROR, "init ssl failed.");
			goto errout;
		}

		if (client.ssl_verify_skip) {
			server_info->skip_check_cert = 1;
		}
	}

	/* safe address info */
	if (gai->ai_addrlen > sizeof(server_info->in6)) {
		tlog(TLOG_ERROR, "addr len invalid, %d, %zd, %d", gai->ai_addrlen, sizeof(server_info->addr),
			 server_info->ai_family);
		goto errout;
	}
	memcpy(&server_info->addr, gai->ai_addr, gai->ai_addrlen);

	/* add to list */
	pthread_mutex_lock(&client.server_list_lock);
	list_add(&server_info->list, &client.dns_server_list);
	dns_client_server_info_get(server_info);
	dns_client_server_info_get(server_info);
	_dns_server_inc_server_num(server_info);
	pthread_mutex_unlock(&client.server_list_lock);
	freeaddrinfo(gai);
	gai = NULL;

	/* exclude this server from default group */
	if ((server_info->flags.server_flag & SERVER_FLAG_EXCLUDE_DEFAULT) == 0) {
		if (_dns_client_add_to_group(DNS_SERVER_GROUP_DEFAULT, server_info) != 0) {
			tlog(TLOG_ERROR, "add server %s to default group failed.", server_ip);
			_dns_client_server_info_remove(server_info);
			dns_client_server_info_release(server_info);
			return -1;
		}
	}

	if (flags->ifname[0]) {
		snprintf(ifname, sizeof(ifname), "@%s", flags->ifname);
	}

	tlog(TLOG_INFO, "add server %s:%d%s, type: %s", server_ip, port, ifname,
		 _dns_server_get_type_string(server_info->type));
	dns_client_server_info_release(server_info);

	return 0;
errout:
	if (server_info) {
		pthread_mutex_destroy(&server_info->lock);
		free(server_info);
	}

	if (gai) {
		freeaddrinfo(gai);
	}

	return -1;
}

const char *_dns_server_get_type_string(dns_server_type_t type)
{
	const char *type_str = "";

	switch (type) {
	case DNS_SERVER_UDP:
		type_str = "udp";
		break;
	case DNS_SERVER_TCP:
		type_str = "tcp";
		break;
	case DNS_SERVER_TLS:
		type_str = "tls";
		break;
	case DNS_SERVER_HTTPS:
		type_str = "https";
		break;
	case DNS_SERVER_MDNS:
		type_str = "mdns";
		break;
	case DNS_SERVER_HTTP3:
		type_str = "http3";
		break;
	case DNS_SERVER_QUIC:
		type_str = "quic";
		break;
	default:
		break;
	}

	return type_str;
}

void _dns_client_server_close(struct dns_server_info *server_info)
{
	_dns_client_close_socket(server_info);

	if (server_info->ssl_session) {
		SSL_SESSION_free(server_info->ssl_session);
		server_info->ssl_session = NULL;
	}

	server_info->ssl_ctx = NULL;
}

/* remove all servers information */
void _dns_client_server_remove_all(void)
{
	struct dns_server_info *server_info = NULL;
	struct dns_server_info *tmp = NULL;
	LIST_HEAD(free_list);

	pthread_mutex_lock(&client.server_list_lock);
	list_for_each_entry_safe(server_info, tmp, &client.dns_server_list, list)
	{
		list_add(&server_info->check_list, &free_list);
		dns_client_server_info_get(server_info);
	}
	pthread_mutex_unlock(&client.server_list_lock);

	list_for_each_entry_safe(server_info, tmp, &free_list, check_list)
	{
		list_del_init(&server_info->check_list);
		_dns_client_server_info_remove(server_info);
		dns_client_server_info_release(server_info);
	}
}

/* Keep servers referenced until the worker has consumed the epoll batch. */
void _dns_client_retire_servers(void)
{
	struct dns_server_info *server, *tmp;
	LIST_HEAD(retired);
	pthread_mutex_lock(&client.server_list_lock);
	list_splice_init(&client.retired_servers, &retired);
	pthread_mutex_unlock(&client.server_list_lock);
	list_for_each_entry_safe(server, tmp, &retired, list)
	{
		list_del_init(&server->list);
		_dns_client_server_close(server);
		dns_client_server_info_release(server);
	}
}

static int _dns_client_server_remove(const char *ip, int port, dns_server_type_t type)
{
	struct dns_server_info *server, *tmp;
	int removed = 0;
	pthread_mutex_lock(&client.server_list_lock);
	list_for_each_entry_safe(server, tmp, &client.dns_server_list, list)
	{
		if (server->port != port || server->type != type || (strcmp(server->ip, ip) != 0 && strcmp(server->host, ip) != 0)) {
			continue;
		}
		atomic_set(&server->retired, 1);
		_dns_client_remove_server_from_groups(server);
		_dns_server_dec_server_num(server);
		list_move_tail(&server->list, &client.retired_servers);
		removed = 1;
	}
	pthread_mutex_unlock(&client.server_list_lock);
	if (removed) {
		_dns_client_do_wakeup_event();
	}
	return removed ? 0 : -1;
}

void _dns_client_check_servers(void)
{
	struct dns_server_info *server_info = NULL;
	struct dns_server_info *tmp = NULL;
	static unsigned int second_count = 0;

	second_count++;
	if (second_count % 10 != 0) {
		return;
	}

	pthread_mutex_lock(&client.server_list_lock);
	list_for_each_entry_safe(server_info, tmp, &client.dns_server_list, list)
	{
		dns_stats_server_stats_avg_time_update(&server_info->stats);
		if (server_info->type != DNS_SERVER_UDP) {
			continue;
		}

		if (server_info->last_send - 600 > server_info->last_recv) {
			server_info->recv_buff.len = 0;
			server_info->send_buff.len = 0;
			tlog(TLOG_DEBUG, "server %s may failure.", server_info->ip);
			_dns_client_close_socket(server_info);
		}
	}
	pthread_mutex_unlock(&client.server_list_lock);
}

int dns_client_add_server(const char *server_ip, int port, dns_server_type_t server_type,
						  struct client_dns_server_flags *flags)
{
	return _dns_client_add_server_pending(server_ip, NULL, port, server_type, flags, 1);
}

/* TCP would retransmit on such a connection for many minutes and never get an answer. */
void dns_client_close_local_addr(const unsigned char *addr, int addr_len)
{
	struct dns_server_info *server_info = NULL;

	pthread_mutex_lock(&client.server_list_lock);
	list_for_each_entry(server_info, &client.dns_server_list, list)
	{
		struct sockaddr_storage local = {0};
		socklen_t local_len = sizeof(local);
		const void *local_addr = NULL;

		pthread_mutex_lock(&server_info->lock);
		int ret = getsockname(server_info->fd, (struct sockaddr *)&local, &local_len);
		pthread_mutex_unlock(&server_info->lock);
		if (ret != 0) {
			continue;
		}

		if (local.ss_family == AF_INET && addr_len == DNS_RR_A_LEN) {
			local_addr = &((struct sockaddr_in *)&local)->sin_addr;
		} else if (local.ss_family == AF_INET6 && addr_len == DNS_RR_AAAA_LEN) {
			local_addr = &((struct sockaddr_in6 *)&local)->sin6_addr;
		}

		if (local_addr != NULL && memcmp(local_addr, addr, addr_len) == 0) {
			tlog(TLOG_INFO, "local address of the connection to server %s is gone, close it.", server_info->ip);
			_dns_client_close_socket(server_info);
		}
	}
	pthread_mutex_unlock(&client.server_list_lock);
}

int dns_client_remove_server(const char *server_ip, int port, dns_server_type_t server_type)
{
	if (server_ip == NULL) {
		return -1;
	}
	int pending = _dns_client_remove_pending_server(server_ip, port, server_type);
	int ret = _dns_client_server_remove(server_ip, port, server_type);
	return pending ? 0 : ret;
}

int dns_server_num(void)
{
	return atomic_read(&client.dns_server_num);
}

int dns_server_alive_num(void)
{
	return atomic_read(&client.dns_server_num) - atomic_read(&client.dns_server_prohibit_num);
}
