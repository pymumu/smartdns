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

#include "pending_server.h"
#include "group.h"
#include "server_info.h"
#include "wake_event.h"

#include "smartdns/dns_server.h"
#include "smartdns/lib/stringutil.h"
#include "smartdns/util.h"

#include <pthread.h>

static LIST_HEAD(pending_servers);
static pthread_mutex_t pending_server_mutex = PTHREAD_MUTEX_INITIALIZER;
static atomic_t dns_client_has_bootstrap_dns;

/* get addr info */
struct addrinfo *_dns_client_getaddr(const char *host, char *port, int type, int protocol)
{
	struct addrinfo hints;
	struct addrinfo *result = NULL;
	int ret = 0;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = type;
	hints.ai_protocol = protocol;

	ret = getaddrinfo(host, port, &hints, &result);
	if (ret != 0) {
		tlog(TLOG_WARN, "get addr info failed. %s\n", gai_strerror(ret));
		tlog(TLOG_WARN, "host = %s, port = %s, type = %d, protocol = %d", host, port, type, protocol);
		goto errout;
	}

	return result;
errout:
	if (result) {
		freeaddrinfo(result);
	}
	return NULL;
}

static int _dns_client_resolv_ip_by_host(const char *host, char *ip, int ip_len)
{
	struct addrinfo *gai = NULL;
	gai = _dns_client_getaddr(host, NULL, SOCK_STREAM, 0);
	if (gai == NULL) {
		return -1;
	}

	if (get_host_by_addr(ip, ip_len, gai->ai_addr) == NULL) {
		freeaddrinfo(gai);
		return -1;
	}

	freeaddrinfo(gai);
	return 0;
}

int _dns_client_add_to_pending_group(const char *group_name, const char *server_ip, int port,
									 dns_server_type_t server_type, const struct client_dns_server_flags *flags)
{
	if (group_name == NULL || server_ip == NULL) {
		return -1;
	}

	struct dns_server_pending_group *group = zalloc(1, sizeof(*group));
	if (group == NULL) {
		return -1;
	}
	safe_strncpy(group->group_name, group_name, sizeof(group->group_name));

	pthread_mutex_lock(&pending_server_mutex);
	struct dns_server_pending *pending;
	list_for_each_entry(pending, &pending_servers, list)
	{
		if (pending->port == port && pending->type == server_type && strcmp(pending->host, server_ip) == 0 &&
			memcmp(&pending->flags, flags, sizeof(*flags)) == 0) {
			list_add_tail(&group->list, &pending->group_list);
			pthread_mutex_unlock(&pending_server_mutex);
			return 0;
		}
	}
	pthread_mutex_unlock(&pending_server_mutex);
	free(group);
	return -1;
}

static void _dns_client_server_pending_get(struct dns_server_pending *pending)
{
	if (atomic_inc_return(&pending->refcnt) <= 0) {
		BUG("pending ref is invalid");
	}
}

static void _dns_client_server_pending_release(struct dns_server_pending *pending)
{
	struct dns_server_pending_group *group = NULL;
	struct dns_server_pending_group *tmp = NULL;

	int refcnt = atomic_dec_return(&pending->refcnt);

	if (refcnt) {
		if (refcnt < 0) {
			BUG("BUG: pending refcnt is %d", refcnt);
		}
		return;
	}

	pthread_mutex_lock(&pending_server_mutex);
	list_for_each_entry_safe(group, tmp, &pending->group_list, list)
	{
		list_del_init(&group->list);
		free(group);
	}

	list_del_init(&pending->list);
	pthread_mutex_unlock(&pending_server_mutex);
	free(pending);
}

static void _dns_client_server_pending_remove(struct dns_server_pending *pending)
{
	pthread_mutex_lock(&pending_server_mutex);
	list_del_init(&pending->list);
	pthread_mutex_unlock(&pending_server_mutex);
	_dns_client_server_pending_release(pending);
}

static int _dns_client_server_pending(const char *server_ip, int port, dns_server_type_t server_type,
									  const struct client_dns_server_flags *flags)
{
	struct dns_server_pending *pending = NULL;

	pending = zalloc(1, sizeof(*pending));
	if (pending == NULL) {
		tlog(TLOG_ERROR, "malloc failed");
		goto errout;
	}

	safe_strncpy(pending->host, server_ip, DNS_HOSTNAME_LEN);
	pending->port = port;
	pending->type = server_type;
	pending->ping_time_v4 = -1;
	pending->ping_time_v6 = -1;
	pending->ipv4[0] = 0;
	pending->ipv6[0] = 0;
	pending->has_v4 = 0;
	pending->has_v6 = 0;
	_dns_client_server_pending_get(pending);
	INIT_LIST_HEAD(&pending->group_list);
	INIT_LIST_HEAD(&pending->retry_list);
	memcpy(&pending->flags, flags, sizeof(struct client_dns_server_flags));

	pthread_mutex_lock(&pending_server_mutex);
	list_add_tail(&pending->list, &pending_servers);
	atomic_set(&client.run_period, 1);
	pthread_mutex_unlock(&pending_server_mutex);

	_dns_client_do_wakeup_event();

	return 0;
errout:
	if (pending) {
		free(pending);
	}

	return -1;
}

int _dns_client_add_server_pending(const char *server_ip, const char *server_host, int port,
								   dns_server_type_t server_type, struct client_dns_server_flags *flags, int is_pending)
{
	int ret = 0;
	char server_ip_tmp[DNS_HOSTNAME_LEN] = {0};

	if (server_type >= DNS_SERVER_TYPE_END) {
		tlog(TLOG_ERROR, "server type is invalid.");
		return -1;
	}

	if (check_is_ipaddr(server_ip) && is_pending) {
		ret = _dns_client_server_pending(server_ip, port, server_type, flags);
		if (ret == 0) {
			tlog(TLOG_INFO, "add pending server %s", server_ip);
			return 0;
		}
	} else if (check_is_ipaddr(server_ip) && is_pending == 0) {
		if (_dns_client_resolv_ip_by_host(server_ip, server_ip_tmp, sizeof(server_ip_tmp)) != 0) {
			tlog(TLOG_ERROR, "resolve %s failed.", server_ip);
			return -1;
		}

		tlog(TLOG_INFO, "resolve %s to %s.", server_ip, server_ip_tmp);
		server_ip = server_ip_tmp;
	}

	/* add server */
	ret = _dns_client_server_add(server_ip, server_host, port, server_type, flags);
	if (ret != 0) {
		goto errout;
	}

	if ((flags->server_flag & SERVER_FLAG_EXCLUDE_DEFAULT) == 0 || dns_conf_exist_bootstrap_dns) {
		atomic_set(&dns_client_has_bootstrap_dns, 1);
	}

	return 0;
errout:
	return -1;
}

static int _dns_client_pending_server_resolve(const struct dns_result *result, void *user_ptr)
{
	struct dns_server_pending *pending = user_ptr;
	int ret = 0;
	int has_soa = 0;

	if (result->rtcode == DNS_RC_NXDOMAIN || result->has_soa == 1 || result->rtcode == DNS_RC_REFUSED ||
		(result->rtcode == DNS_RC_NOERROR && result->ip_num == 0 && result->ip == NULL)) {
		has_soa = 1;
	}

	pthread_mutex_lock(&pending_server_mutex);
	if (result->addr_type == DNS_T_A) {
		pending->query_v4 = 0;
		pending->ping_time_v4 = -1;
		if (result->rtcode == DNS_RC_NOERROR && result->ip_num > 0) {
			pending->has_v4 = 1;
			pending->ping_time_v4 = result->ping_time;
			pending->has_soa_v4 = 0;
			safe_strncpy(pending->ipv4, result->ip, DNS_HOSTNAME_LEN);
		} else if (has_soa) {
			pending->has_v4 = 0;
			pending->ping_time_v4 = -1;
			pending->has_soa_v4 = 1;
		}
	} else if (result->addr_type == DNS_T_AAAA) {
		pending->query_v6 = 0;
		pending->ping_time_v6 = -1;
		if (result->rtcode == DNS_RC_NOERROR && result->ip_num > 0) {
			pending->has_v6 = 1;
			pending->ping_time_v6 = result->ping_time;
			pending->has_soa_v6 = 0;
			safe_strncpy(pending->ipv6, result->ip, DNS_HOSTNAME_LEN);
		} else if (has_soa) {
			pending->has_v6 = 0;
			pending->ping_time_v6 = -1;
			pending->has_soa_v6 = 1;
		}
	} else {
		ret = -1;
	}

	pthread_mutex_unlock(&pending_server_mutex);
	_dns_client_server_pending_release(pending);
	return ret;
}

/* add server to group */
int _dns_client_add_to_group_pending(const char *group_name, const char *server_ip, int port,
									 dns_server_type_t server_type, const struct client_dns_server_flags *flags,
									 int is_pending)
{
	struct dns_server_info *server_info = NULL;

	if (group_name == NULL || server_ip == NULL) {
		return -1;
	}

	server_info = _dns_client_get_server(server_ip, port, server_type, flags);
	if (server_info == NULL) {
		if (is_pending == 0) {
			tlog(TLOG_ERROR, "add server %s:%d to group %s failed", server_ip, port, group_name);
			return -1;
		}
		return _dns_client_add_to_pending_group(group_name, server_ip, port, server_type, flags);
	}

	int ret = _dns_client_add_to_group(group_name, server_info);
	dns_client_server_info_release(server_info);
	return ret;
}

static int _dns_client_add_pendings(struct dns_server_pending *pending, const char *ip)
{
	struct dns_server_pending_group *group = NULL;
	struct dns_server_pending_group *tmp = NULL;
	char ip_tmp[DNS_HOSTNAME_LEN] = {0};

	if (check_is_ipaddr(ip) != 0) {
		if (_dns_client_resolv_ip_by_host(ip, ip_tmp, sizeof(ip_tmp)) != 0) {
			tlog(TLOG_WARN, "resolv %s failed.", ip);
			return -1;
		}

		tlog(TLOG_INFO, "resolv %s to %s.", ip, ip_tmp);

		ip = ip_tmp;
	}

	if (!pending->published) {
		if (_dns_client_add_server_pending(ip, pending->host, pending->port, pending->type, &pending->flags, 0) != 0) {
			return -1;
		}
		pending->published = 1;
		safe_strncpy(pending->resolved_ip, ip, sizeof(pending->resolved_ip));
	}

	list_for_each_entry_safe(group, tmp, &pending->group_list, list)
	{
		if (_dns_client_add_to_group_pending(group->group_name, pending->resolved_ip, pending->port, pending->type, &pending->flags, 0) !=
			0) {
			return -1;
		}

		list_del_init(&group->list);
		free(group);
	}

	return 0;
}

void _dns_client_remove_all_pending_servers(void)
{
	atomic_set(&dns_client_has_bootstrap_dns, 0);
	struct dns_server_pending *pending = NULL;
	struct dns_server_pending *tmp = NULL;
	LIST_HEAD(remove_list);

	pthread_mutex_lock(&pending_server_mutex);
	list_for_each_entry_safe(pending, tmp, &pending_servers, list)
	{
		list_del_init(&pending->list);
		list_add(&pending->retry_list, &remove_list);
		_dns_client_server_pending_get(pending);
	}
	pthread_mutex_unlock(&pending_server_mutex);

	list_for_each_entry_safe(pending, tmp, &remove_list, retry_list)
	{
		list_del_init(&pending->retry_list);
		_dns_client_server_pending_remove(pending);
		_dns_client_server_pending_release(pending);
	}
}

int _dns_client_remove_pending_server(const char *host, int port, dns_server_type_t type)
{
	struct dns_server_pending *pending, *tmp;
	LIST_HEAD(removed);
	pthread_mutex_lock(&pending_server_mutex);
	list_for_each_entry_safe(pending, tmp, &pending_servers, list)
	{
		if (pending->port == port && pending->type == type && strcmp(pending->host, host) == 0) {
			list_move_tail(&pending->list, &removed);
		}
	}
	int found = !list_empty(&removed);
	while (!list_empty(&removed)) {
		pending = list_first_entry(&removed, struct dns_server_pending, list);
		list_del_init(&pending->list);
		pthread_mutex_unlock(&pending_server_mutex);
		_dns_client_server_pending_release(pending);
		pthread_mutex_lock(&pending_server_mutex);
	}
	pthread_mutex_unlock(&pending_server_mutex);
	return found;
}

static void _dns_client_start_pending_query(struct dns_server_pending *pending, dns_type_t type, unsigned int *active)
{
	pthread_mutex_lock(&pending_server_mutex);
	if (*active || list_empty(&pending->list)) {
		pthread_mutex_unlock(&pending_server_mutex);
		return;
	}
	*active = 1;
	_dns_client_server_pending_get(pending);
	pthread_mutex_unlock(&pending_server_mutex);

	if (dns_server_query(pending->host, type, NULL, _dns_client_pending_server_resolve, pending) != 0) {
		pthread_mutex_lock(&pending_server_mutex);
		*active = 0;
		pthread_mutex_unlock(&pending_server_mutex);
		_dns_client_server_pending_release(pending);
	}
}

void _dns_client_add_pending_servers(void)
{
#ifdef TEST
	const int delay_value = 1;
#else
	const int delay_value = 3;
#endif
	static int delay = 0;
	struct dns_server_pending *pending, *tmp;
	LIST_HEAD(work);

	if (++delay < delay_value) {
		return;
	}
	delay = 0;

	pthread_mutex_lock(&pending_server_mutex);
	atomic_set(&client.run_period, !list_empty(&pending_servers));
	list_for_each_entry(pending, &pending_servers, list)
	{
		list_add_tail(&pending->retry_list, &work);
		_dns_client_server_pending_get(pending);
	}
	pthread_mutex_unlock(&pending_server_mutex);

	list_for_each_entry_safe(pending, tmp, &work, retry_list)
	{
		list_del_init(&pending->retry_list);
		int bootstrap = atomic_read(&dns_client_has_bootstrap_dns) && dns_server_num() > 0;
		if (bootstrap) {
			_dns_client_start_pending_query(pending, DNS_T_A, &pending->query_v4);
			_dns_client_start_pending_query(pending, DNS_T_AAAA, &pending->query_v6);
		}

		char ip[DNS_HOSTNAME_LEN] = {0};
		if (!bootstrap) {
			_dns_client_resolv_ip_by_host(pending->host, ip, sizeof(ip));
		}
		pthread_mutex_lock(&pending_server_mutex);
		if (bootstrap) {
			if (pending->has_v4 && (!pending->has_v6 || pending->ping_time_v4 <= pending->ping_time_v6)) {
				safe_strncpy(ip, pending->ipv4, sizeof(ip));
			} else if (pending->has_v6) {
				safe_strncpy(ip, pending->ipv6, sizeof(ip));
			}
		}
		int added = !list_empty(&pending->list) && (ip[0] || pending->published) && _dns_client_add_pendings(pending, ip) == 0;
		if (added) {
			list_del_init(&pending->list);
		}
		pthread_mutex_unlock(&pending_server_mutex);
		if (added) {
			_dns_client_server_pending_release(pending);
		}
		_dns_client_server_pending_release(pending);
	}
}
