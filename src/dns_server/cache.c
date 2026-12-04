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

#include "cache.h"
#include "answer.h"
#include "context.h"
#include "dns_server.h"
#include "prefetch.h"
#include "request.h"
#include "rules.h"
#include "soa.h"

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <string.h>
#include <sys/wait.h>

int _dns_server_expired_cache_ttl(struct dns_cache *cache, int serve_expired_ttl)
{
	return cache->info.insert_time + cache->info.ttl + serve_expired_ttl - time(NULL);
}

static int _dns_cache_is_specify_packet(int qtype)
{
	switch (qtype) {
	case DNS_T_PTR:
	case DNS_T_HTTPS:
	case DNS_T_TXT:
	case DNS_T_SRV:
	case DNS_T_CAA:
		break;
	default:
		return -1;
		break;
	}

	return 0;
}

static int _dns_server_get_cache_timeout(struct dns_request *request, struct dns_cache_key *cache_key, int ttl)
{
	int timeout = 0;
	int prefetch_time = 0;
	int is_serve_expired = request->conf->dns_serve_expired;

	if (request->rcode != DNS_RC_NOERROR) {
		return ttl + 1;
	}

	if (request->is_mdns_lookup == 1) {
		return ttl + 1;
	}

	if (request->conf->dns_prefetch) {
		prefetch_time = 1;
	}

	if ((request->prefetch_flags & PREFETCH_FLAGS_NOPREFETCH)) {
		prefetch_time = 0;
	}

	if (request->edns0_do == 1) {
		prefetch_time = 0;
	}

	if (request->no_serve_expired) {
		is_serve_expired = 0;
	}

	if (prefetch_time == 1) {
		if (is_serve_expired) {
			timeout = request->conf->dns_serve_expired_prefetch_time;
			if (timeout == 0) {
				timeout = request->conf->dns_serve_expired_ttl / 2;
				if (timeout == 0 || timeout > EXPIRED_DOMAIN_PREFETCH_TIME) {
					timeout = EXPIRED_DOMAIN_PREFETCH_TIME;
				}
			}

			if ((request->prefetch_flags & PREFETCH_FLAGS_EXPIRED) == 0) {
				timeout += ttl;
			} else if (cache_key != NULL) {
				struct dns_cache *old_cache = dns_cache_lookup(cache_key);
				if (old_cache) {
					time_t next_ttl = _dns_server_expired_cache_ttl(old_cache, request->conf->dns_serve_expired_ttl) -
									  old_cache->info.ttl + ttl;
					if (next_ttl < timeout) {
						timeout = next_ttl;
					}
					dns_cache_release(old_cache);
				}
			}
		} else {
			timeout = ttl - 3;
		}
	} else {
		timeout = ttl;
		if (is_serve_expired) {
			timeout += request->conf->dns_serve_expired_ttl;
		}

		timeout += 3;
	}

	if (timeout <= 0) {
		timeout = 1;
	}

	return timeout;
}

int _dns_server_request_update_cache(struct dns_request *request, int speed, dns_type_t qtype,
									 struct dns_cache_data *cache_data, int cache_ttl)
{
	int ttl = 0;
	int ret = -1;

	if (qtype != DNS_T_A && qtype != DNS_T_AAAA && qtype != DNS_T_HTTPS) {
		goto errout;
	}

	if (cache_ttl > 0) {
		ttl = cache_ttl;
	} else {
		ttl = _dns_server_get_conf_ttl(request, request->ip_ttl);
	}

	tlog(TLOG_DEBUG, "cache %s qtype: %d ttl: %d\n", request->domain, qtype, ttl);

	/* if doing prefetch, update cache only */
	struct dns_cache_key cache_key;
	cache_key.dns_group_name = request->dns_group_name;
	cache_key.domain = request->domain;
	cache_key.qtype = request->qtype;
	cache_key.query_flag = request->server_flags;

	if (request->prefetch) {
		/* no prefetch for mdns request */
		if (request->is_mdns_lookup) {
			ret = 0;
			goto errout;
		}

		if (dns_cache_replace(&cache_key, request->rcode, ttl, speed,
							  _dns_server_get_cache_timeout(request, &cache_key, ttl),
							  !(request->prefetch_flags & PREFETCH_FLAGS_EXPIRED), cache_data) != 0) {
			ret = 0;
			goto errout;
		}
	} else {
		/* insert result to cache */
		if (dns_cache_insert(&cache_key, request->rcode, ttl, speed, _dns_server_get_cache_timeout(request, NULL, ttl),
							 cache_data) != 0) {
			ret = -1;
			goto errout;
		}
	}

	return 0;
errout:
	if (cache_data) {
		dns_cache_data_put(cache_data);
	}
	return ret;
}

int _dns_cache_packet(struct dns_server_post_context *context)
{
	struct dns_request *request = context->request;
	int ret = -1;

	struct dns_cache_data *cache_packet = dns_cache_new_data_packet(context->inpacket, context->inpacket_len);
	if (cache_packet == NULL) {
		goto errout;
	}

	/* if doing prefetch, update cache only */
	struct dns_cache_key cache_key;
	cache_key.dns_group_name = request->dns_group_name;
	cache_key.domain = request->domain;
	cache_key.qtype = context->qtype;
	cache_key.query_flag = request->server_flags;

	if (request->prefetch) {
		/* no prefetch for mdns request */
		if (request->is_mdns_lookup) {
			ret = 0;
			goto errout;
		}

		if (dns_cache_replace(&cache_key, request->rcode, request->ip_ttl, -1,
							  _dns_server_get_cache_timeout(request, &cache_key, request->ip_ttl),
							  !(request->prefetch_flags & PREFETCH_FLAGS_EXPIRED), cache_packet) != 0) {
			ret = 0;
			goto errout;
		}
	} else {
		/* insert result to cache */
		if (dns_cache_insert(&cache_key, request->rcode, request->ip_ttl, -1,
							 _dns_server_get_cache_timeout(request, NULL, request->ip_ttl), cache_packet) != 0) {
			ret = -1;
			goto errout;
		}
	}

	return 0;
errout:
	if (cache_packet) {
		dns_cache_data_put(cache_packet);
	}

	return ret;
}

int _dns_cache_specify_packet(struct dns_server_post_context *context)
{
	if (_dns_cache_is_specify_packet(context->qtype) != 0) {
		return 0;
	}

	return _dns_cache_packet(context);
}

int _dns_cache_try_keep_old_cache(struct dns_request *request)
{
	struct dns_cache_key cache_key;
	char domain[DNS_MAX_CNAME_LEN];
	char dns_group_name[DNS_GROUP_NAME_LEN];

	safe_strncpy(domain, request->domain, sizeof(domain));
	safe_strncpy(dns_group_name, request->dns_group_name, sizeof(dns_group_name));

	cache_key.dns_group_name = dns_group_name;
	cache_key.domain = domain;
	cache_key.qtype = request->qtype;
	cache_key.query_flag = request->server_flags;
	return dns_cache_update_timer(&cache_key, DNS_SERVER_TMOUT_TTL);
}

static int _dns_server_process_cache_packet(struct dns_request *request, struct dns_cache_data *data,
											const struct dns_cache_info *info, time_t ttl)
{
	struct dns_server_post_context context;
	_dns_server_post_context_init(&context, request);

	unsigned char wire[DNS_PACKSIZE];
	if (data->head.size <= 0 || data->head.size > (ssize_t)sizeof(wire)) {
		return -1;
	}
	context.inpacket = wire;
	context.inpacket_maxlen = sizeof(wire);
	memcpy(context.inpacket, data->data, data->head.size);
	context.inpacket_len = data->head.size;
	if (dns_decode(context.packet, context.packet_maxlen, context.inpacket, context.inpacket_len) != 0) {
		return -1;
	}
	if (request->edns0_do && !(dns_get_OPT_option(context.packet) & DNS_OPT_FLAG_DO)) {
		return -1;
	}

	request->ping_time = info->speed;
	request->is_cache_reply = 1;
	request->rcode = context.packet->head.rcode;
	context.do_cache = 0;
	context.do_ipset = ttl <= 0 || !info->is_visited;
	context.do_audit = 1;
	context.do_reply = 1;
	context.is_cache_reply = 1;
	context.reply_ttl = ttl > 0 ? ttl : request->conf->dns_serve_expired_reply_ttl;
	return _dns_server_reply_passthrough(&context);
}

int _dns_server_process_cache(struct dns_request *request)
{
	struct dns_cache *dns_cache = NULL;
	struct dns_cache *dualstack_dns_cache = NULL;
	struct dns_cache_data *packet = NULL;
	struct dns_cache_info info;
	const time_t now = time(NULL);
	int ret = -1;

	if (request->no_cache || request->has_ecs || _dns_server_has_bind_flag(request, BIND_FLAG_NO_CACHE) == 0) {
		goto out;
	}

	struct dns_cache_key cache_key;
	cache_key.dns_group_name = request->dns_group_name;
	cache_key.domain = request->domain;
	cache_key.qtype = request->qtype;
	cache_key.query_flag = request->server_flags;

	dns_cache = dns_cache_lookup(&cache_key);
	if (dns_cache == NULL) {
		goto out;
	}

	packet = dns_cache_get_snapshot(dns_cache, &info);
	int serve_expired = request->no_serve_expired || !request->conf->dns_serve_expired ?
		0 : request->conf->dns_serve_expired_ttl;
	time_t ttl = packet != NULL ? info.insert_time + info.ttl - now : 0;
	if (packet == NULL || ttl + serve_expired <= 0) {
		goto out;
	}

	if (request->qtype == DNS_T_A && request->conf->dns_dualstack_ip_allow_force_AAAA == 0) {
		goto reply_cache;
	}

	if (request->qtype != DNS_T_A && request->qtype != DNS_T_AAAA) {
		goto reply_cache;
	}

	if (request->dualstack_selection) {
		int dualstack_qtype = 0;
		if (request->qtype == DNS_T_A) {
			dualstack_qtype = DNS_T_AAAA;
		} else if (request->qtype == DNS_T_AAAA) {
			dualstack_qtype = DNS_T_A;
		} else {
			goto reply_cache;
		}

		if (_dns_server_is_dns64_request(request) == 1) {
			goto reply_cache;
		}

		cache_key.qtype = dualstack_qtype;
		dualstack_dns_cache = dns_cache_lookup(&cache_key);
		if (dualstack_dns_cache == NULL && request->cname[0] != '\0') {
			cache_key.domain = request->cname;
			dualstack_dns_cache = dns_cache_lookup(&cache_key);
		}

		struct dns_cache_info dualstack_info;
		struct dns_cache_data *dualstack_packet = dualstack_dns_cache != NULL ?
			dns_cache_get_snapshot(dualstack_dns_cache, &dualstack_info) : NULL;
		if (dualstack_packet != NULL) {
			dns_cache_data_put(dualstack_packet);
			time_t dualstack_ttl = dualstack_info.insert_time + dualstack_info.ttl - now;
			if (dualstack_info.speed <= 0 || dualstack_ttl + serve_expired <= 0) {
				goto reply_cache;
			}
			if ((dualstack_info.speed + (request->conf->dns_dualstack_ip_selection_threshold * 10)) <
					info.speed ||
				info.speed < 0) {
				tlog(TLOG_DEBUG, "cache result: %s, qtype: %d, force %s preferred, id: %d, time1: %d, time2: %d",
					 request->domain, request->qtype, request->qtype == DNS_T_AAAA ? "IPv4" : "IPv6", request->id,
					 info.speed, dualstack_info.speed);
				request->ip_ttl = dualstack_ttl > 0 ? dualstack_ttl : request->conf->dns_serve_expired_reply_ttl;
				ret = _dns_server_reply_SOA(DNS_RC_NOERROR, request);
				goto out_update_cache;
			}
		}
	}

reply_cache:
	ret = _dns_server_process_cache_packet(request, packet, &info, ttl);
	if (ret != 0) {
		goto out;
	}

out_update_cache:
	if (ttl <= 0) {
		struct dns_server_query_option dns_query_options;
		int prefetch_flags = 0;
		dns_query_options.server_flags = request->server_flags;
		dns_query_options.dns_group_name = request->dns_group_name;
		if (request->conn == NULL) {
			dns_query_options.server_flags = dns_cache_get_query_flag(dns_cache);
			dns_query_options.dns_group_name = dns_cache_get_dns_group_name(dns_cache);
		}

		dns_query_options.ecs_enable_flag = 0;

		if (request->edns0_do) {
			dns_query_options.ecs_enable_flag |= DNS_QUEY_OPTION_EDNS0_DO;
			prefetch_flags |= PREFETCH_FLAGS_NOPREFETCH;
		}

		_dns_server_prefetch_request(request->domain, request->qtype, &dns_query_options, prefetch_flags);
	} else {
		dns_cache_update(dns_cache);
	}

out:
	if (packet != NULL) {
		dns_cache_data_put(packet);
	}

	if (dns_cache) {
		dns_cache_release(dns_cache);
	}

	if (dualstack_dns_cache) {
		dns_cache_release(dualstack_dns_cache);
		dualstack_dns_cache = NULL;
	}

	return ret;
}

static int cache_persist_enabled;

#define CACHE_CHECKPOINT_TIMEOUT 30
#define CACHE_CHECKPOINT_KILL_GRACE_MS 1000

static int _dns_server_cache_reap_checkpoint(void)
{
	int status = 0;
	pid_t ret = waitpid(server.cache_save_pid, &status, WNOHANG);
	if (ret == 0 || (ret < 0 && errno == EINTR)) {
		return 0;
	}

	if (ret < 0) {
		tlog(TLOG_ERROR, "waitpid failed, errno %d, error info '%s'", errno, strerror(errno));
	} else if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
		tlog(TLOG_WARN, "save cache failed.");
	}
	server.cache_save_pid = 0;
	return 1;
}

void _dns_server_cache_wait_checkpoint(void)
{
	if (server.cache_save_pid <= 0) {
		return;
	}

	time_t remaining = server.cache_save_time + CACHE_CHECKPOINT_TIMEOUT - time(NULL);
	if (remaining > CACHE_CHECKPOINT_TIMEOUT) {
		remaining = CACHE_CHECKPOINT_TIMEOUT;
	}
	unsigned long start = get_tick_count();
	while (_dns_server_cache_reap_checkpoint() == 0) {
		if (remaining <= 0 || get_tick_count() - start >= (unsigned long)remaining * 1000) {
			kill(server.cache_save_pid, SIGKILL);
			start = get_tick_count();
			while (_dns_server_cache_reap_checkpoint() == 0) {
				if (get_tick_count() - start >= CACHE_CHECKPOINT_KILL_GRACE_MS) {
					tlog(TLOG_WARN, "cache checkpoint did not exit after SIGKILL");
					break;
				}
				usleep(10000);
			}
			return;
		}
		usleep(100000);
	}
}

void _dns_server_save_cache_to_file(void)
{
	time_t now;
	int check_time = dns_conf.cache_checkpoint_time;

	if (!cache_persist_enabled || dns_conf.cachesize <= 0 || dns_conf.cache_checkpoint_time <= 0) {
		return;
	}

	time(&now);
	if (server.cache_save_pid > 0 && _dns_server_cache_reap_checkpoint() == 0) {
		if (now - server.cache_save_time >= CACHE_CHECKPOINT_TIMEOUT) {
			kill(server.cache_save_pid, SIGKILL);
		}
		return;
	}

	if (check_time < 120) {
		check_time = 120;
	}

	if (now - check_time < server.cache_save_time) {
		return;
	}

	/* server is busy, skip*/
	pthread_mutex_lock(&server.request_list_lock);
	if (!list_empty(&server.request_list)) {
		pthread_mutex_unlock(&server.request_list_lock);
		return;
	}
	pthread_mutex_unlock(&server.request_list_lock);

	server.cache_save_time = now;

	int pid = fork();
	if (pid == 0) {
		/* child process */
		for (int i = 3; i < 1024; i++) {
			close(i);
		}

		tlog_setlevel(TLOG_OFF);
		_exit(_dns_server_cache_save(1) == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
	} else if (pid < 0) {
		tlog(TLOG_DEBUG, "fork failed, errno %d, error info '%s'", errno, strerror(errno));
		return;
	}

	server.cache_save_pid = pid;
}

static dns_cache_tmout_action_t _dns_server_cache_expired(struct dns_cache *dns_cache)
{
	if (dns_cache->info.rcode != DNS_RC_NOERROR) {
		return DNS_CACHE_TMOUT_ACTION_DEL;
	}

	struct dns_conf_group *conf_group = dns_server_get_rule_group(dns_cache->info.dns_group_name);

	if (conf_group->dns_prefetch == 1) {
		if (conf_group->dns_serve_expired == 1) {
			return _dns_server_prefetch_expired_domain(conf_group, dns_cache);
		} else {
			return _dns_server_prefetch_domain(conf_group, dns_cache);
		}
	}

	return DNS_CACHE_TMOUT_ACTION_DEL;
}

int _dns_server_cache_init(void)
{
	if (dns_cache_init(dns_conf.cachesize, dns_conf.cache_max_memsize, _dns_server_cache_expired) != 0) {
		tlog(TLOG_ERROR, "init cache failed.");
		return -1;
	}

	const char *dns_cache_file = dns_conf_get_cache_dir();
	cache_persist_enabled = dns_conf.cache_persist == 1;
	if (dns_conf.cache_persist == 2) {
		char directory[PATH_MAX];
		safe_strncpy(directory, dns_cache_file, sizeof(directory));
		uint64_t freespace = get_free_space(dir_name(directory));
		if (freespace >= CACHE_AUTO_ENABLE_SIZE) {
			tlog(TLOG_INFO, "auto enable cache persist.");
			cache_persist_enabled = 1;
		}
	}

	if (dns_conf.cachesize <= 0 || !cache_persist_enabled) {
		return 0;
	}

	if (dns_cache_load(dns_cache_file) != 0) {
		tlog(TLOG_WARN, "Load cache failed.");
		return 0;
	}

	return 0;
}

int _dns_server_cache_save(int check_lock)
{
	const char *dns_cache_file = dns_conf_get_cache_dir();

	if (dns_conf.cache_persist == 2 && !cache_persist_enabled) {
		return 0;
	}

	if (dns_conf.cache_persist == 0 || dns_conf.cachesize <= 0) {
		if (access(dns_cache_file, F_OK) == 0) {
			unlink(dns_cache_file);
		}
		return 0;
	}

	if (dns_cache_save(dns_cache_file, check_lock) != 0) {
		tlog(TLOG_WARN, "save cache failed.");
		return -1;
	}

	return 0;
}
