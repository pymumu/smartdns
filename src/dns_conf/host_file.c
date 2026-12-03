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

#include "host_file.h"
#include "local_domain.h"
#include "ptr.h"
#include "set_file.h"
#include "smartdns/lib/stringutil.h"
#include "smartdns/util.h"

#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

struct dns_hosts_table dns_hosts_table;
int dns_hosts_record_num;

/* Patterns are resolved while their owning configuration file is being parsed. */
struct dns_hosts_file_pattern {
	struct list_head list;
	char path[DNS_MAX_PATH];
};

struct dns_hosts_file {
	struct list_head list;
	char path[DNS_MAX_PATH];
	struct stat st;
	FILE *fp;
};

static LIST_HEAD(hosts_file_patterns);
static LIST_HEAD(hosts_files);

static void _conf_hosts_files_free(struct list_head *files)
{
	struct dns_hosts_file *file, *tmp;
	list_for_each_entry_safe(file, tmp, files, list)
	{
		list_del(&file->list);
		if (file->fp) {
			fclose(file->fp);
		}
		free(file);
	}
}

static int _conf_hosts_file_collect(const char *path, void *priv)
{
	struct dns_hosts_file *file = zalloc(1, sizeof(*file));
	if (file == NULL || strlen(path) >= sizeof(file->path) || stat(path, &file->st) != 0) {
		free(file);
		return -1;
	}
	safe_strncpy(file->path, path, sizeof(file->path));
	list_add_tail(&file->list, (struct list_head *)priv);
	return 0;
}

static int _conf_hosts_file_same(const struct stat *a, const struct stat *b)
{
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino && a->st_size == b->st_size &&
		   a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
		   a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static int _conf_hosts_file_add(const char *file, void *priv)
{
	FILE *fp = priv;
	char line[MAX_LINE_LEN];
	char ip[DNS_MAX_IPLEN];
	char hostname[DNS_MAX_CNAME_LEN];
	int ret = 0;
	int line_no = 0;

	if (fp == NULL) {
		fp = fopen(file, "r");
	}
	if (fp == NULL) {
		tlog(TLOG_WARN, "open file %s error, %s", file, strerror(errno));
		return -1;
	}

	line_no = 0;
	while (fgets(line, MAX_LINE_LEN, fp)) {
		line_no++;
		int is_ptr_add = 0;

		char *token = strtok(line, " \t\n");
		if (token == NULL) {
			continue;
		}

		safe_strncpy(ip, token, sizeof(ip) - 1);
		if (ip[0] == '#') {
			continue;
		}

		while ((token = strtok(NULL, " \t\n")) != NULL) {
			safe_strncpy(hostname, token, sizeof(hostname) - 1);
			char *skip_hostnames[] = {
				"*",
			};

			int skip = 0;
			for (size_t i = 0; i < sizeof(skip_hostnames) / sizeof(skip_hostnames[0]); i++) {
				if (strncmp(hostname, skip_hostnames[i], DNS_MAX_CNAME_LEN - 1) == 0) {
					skip = 1;
					break;
				}
			}

			if (skip == 1) {
				continue;
			}

			ret = _conf_host_add(hostname, ip, DNS_HOST_TYPE_HOST, DNS_HOSTS_FILE_DYNAMIC);
			if (ret != 0) {
				tlog(TLOG_WARN, "add hosts-file failed at '%s:%d'.", file, line_no);
				continue;
			}

			if (is_ptr_add == 1) {
				continue;
			}

			ret = _conf_ptr_add(hostname, ip, DNS_HOSTS_FILE_DYNAMIC);
			if (ret != 0) {
				tlog(TLOG_WARN, "add hosts-file failed at '%s:%d'.", file, line_no);
				continue;
			}

			is_ptr_add = 1;
		}
	}

	fclose(fp);

	return 0;
}

static int _conf_hosts_files_load(struct list_head *files, int reload)
{
	struct dns_hosts_file *file;
	/* Open all files first so an open failure leaves the previous records intact. */
	list_for_each_entry(file, files, list)
	{
		file->fp = fopen(file->path, "r");
		if (file->fp == NULL) {
			tlog(TLOG_WARN, "open hosts file %s failed, %s", file->path, strerror(errno));
			return -1;
		}
	}
	if (reload) {
		_config_ptr_table_destroy(DNS_HOSTS_FILE_DYNAMIC);
		_config_host_table_destroy(DNS_HOSTS_FILE_DYNAMIC);
	}
	list_for_each_entry(file, files, list)
	{
		_conf_hosts_file_add(file->path, file->fp);
		file->fp = NULL;
	}
	return 0;
}

int _config_hosts_file(void *data, int argc, char *argv[])
{
	char path[PATH_MAX], cwd[PATH_MAX];
	LIST_HEAD(files);
	int ret = -1;
	if (argc <= 1) {
		return -1;
	}

	struct dns_hosts_file_pattern *pattern = zalloc(1, sizeof(*pattern));
	if (pattern == NULL) {
		return -1;
	}
	conf_get_conf_fullpath(argv[1], path, sizeof(path));
	if (path[0] == '/') {
		ret = snprintf(pattern->path, sizeof(pattern->path), "%s", path);
	} else if (getcwd(cwd, sizeof(cwd)) != NULL) {
		ret = snprintf(pattern->path, sizeof(pattern->path), "%s/%s", cwd, path);
	}
	if (ret < 0 || ret >= (int)sizeof(pattern->path) ||
		_config_foreach_file(pattern->path, _conf_hosts_file_collect, &files) != 0 ||
		_conf_hosts_files_load(&files, 0) != 0) {
		_conf_hosts_files_free(&files);
		free(pattern);
		return -1;
	}

	list_splice_tail_init(&files, &hosts_files);
	list_add_tail(&pattern->list, &hosts_file_patterns);
	return 0;
}

int _conf_hosts_file_update(time_t now)
{
	LIST_HEAD(files);
	struct dns_hosts_file_pattern *pattern;
	struct dns_hosts_file *file;
	struct list_head *old = hosts_files.next;
	int changed = 0;
	int ret = -1;

	list_for_each_entry(pattern, &hosts_file_patterns, list)
	{
		if (_config_foreach_file(pattern->path, _conf_hosts_file_collect, &files) != 0) {
			goto out;
		}
	}
	list_for_each_entry(file, &files, list)
	{
		struct dns_hosts_file *previous = list_entry(old, struct dns_hosts_file, list);
		if (old == &hosts_files || strcmp(file->path, previous->path) != 0 ||
			!_conf_hosts_file_same(&file->st, &previous->st)) {
			changed = 1;
			if (now - file->st.st_mtime < 30) {
				goto out;
			}
		}
		if (old != &hosts_files) {
			old = old->next;
		}
	}
	if ((!changed && old == &hosts_files) || _conf_hosts_files_load(&files, 1) != 0) {
		goto out;
	}

	_conf_hosts_files_free(&hosts_files);
	list_splice_tail_init(&files, &hosts_files);
	ret = 0;
out:
	_conf_hosts_files_free(&files);
	return ret;
}

void _config_host_table_init(void)
{
	hash_init(dns_hosts_table.hosts);
}

void _config_host_table_destroy(int only_dynamic)
{
	struct dns_hosts *host = NULL;
	struct hlist_node *tmp = NULL;
	unsigned long i = 0;

	dns_hosts_record_num = 0;
	hash_for_each_safe(dns_hosts_table.hosts, i, tmp, host, node)
	{
		if (only_dynamic != 0 && host->is_dynamic != only_dynamic) {
			dns_hosts_record_num++;
			continue;
		}

		hlist_del_init(&host->node);
		free(host);
	}

	if (only_dynamic == 0) {
		struct dns_hosts_file_pattern *pattern, *next;
		list_for_each_entry_safe(pattern, next, &hosts_file_patterns, list)
		{
			list_del(&pattern->list);
			free(pattern);
		}
		_conf_hosts_files_free(&hosts_files);
	}
}

static struct dns_hosts *_dns_conf_get_hosts(const char *hostname, int dns_type)
{
	uint32_t key = 0;
	struct dns_hosts *host = NULL;

	key = hash_string_case(hostname);
	key = jhash(&dns_type, sizeof(dns_type), key);
	hash_for_each_possible(dns_hosts_table.hosts, host, node, key)
	{
		if (host->dns_type != dns_type) {
			continue;
		}
		if (strncasecmp(host->domain, hostname, DNS_MAX_CNAME_LEN) != 0) {
			continue;
		}

		return host;
	}

	host = zalloc(1, sizeof(*host));
	if (host == NULL) {
		goto errout;
	}

	safe_strncpy(host->domain, hostname, DNS_MAX_CNAME_LEN);
	host->dns_type = dns_type;
	host->is_soa = 1;
	hash_add(dns_hosts_table.hosts, &host->node, key);

	return host;
errout:
	if (host) {
		free(host);
	}

	return NULL;
}

static int _conf_host_expand_local_domain(struct dns_hosts *host)
{
	struct dns_hosts *host_expand = NULL;
	const char *local_domain = dns_conf_get_local_domain();
	char domain[DNS_MAX_CNAME_LEN] = {0};
	int ret;

	if (local_domain == NULL || local_domain[0] == '\0') {
		return 0;
	}

	if (strstr(host->domain, ".") != NULL) {
		// already has domain, skip
		return 0;
	}

	ret = snprintf(domain, sizeof(domain), "%s.%s", host->domain, local_domain);
	if (ret < 0 || ret >= (int)sizeof(domain)) {
		tlog(TLOG_WARN, "expand host %s with local domain %s failed, too long.", host->domain, local_domain);
		return -1;
	}

	host_expand = _dns_conf_get_hosts(domain, host->dns_type);
	if (host_expand == NULL) {
		goto errout;
	}

	host_expand->is_soa = host->is_soa;
	host_expand->is_dynamic = host->is_dynamic;
	host_expand->host_type = host->host_type;
	memcpy(host_expand->ipv6_addr, host->ipv6_addr, DNS_RR_AAAA_LEN);

	dns_hosts_record_num++;

	return 0;

errout:
	return -1;
}

int _conf_host_add(const char *hostname, const char *ip, dns_hosts_type host_type, int is_dynamic)
{
	struct dns_hosts *host = NULL;
	struct dns_hosts *host_other __attribute__((unused));

	struct sockaddr_storage addr;
	socklen_t addr_len = sizeof(addr);
	int dns_type = 0;
	int dns_type_other = 0;

	if (getaddr_by_host(ip, (struct sockaddr *)&addr, &addr_len) != 0) {
		goto errout;
	}

	switch (addr.ss_family) {
	case AF_INET:
		dns_type = DNS_T_A;
		dns_type_other = DNS_T_AAAA;
		break;
	case AF_INET6: {
		struct sockaddr_in6 *addr_in6 = NULL;
		addr_in6 = (struct sockaddr_in6 *)&addr;
		if (IN6_IS_ADDR_V4MAPPED(&addr_in6->sin6_addr)) {
			dns_type = DNS_T_A;
			dns_type_other = DNS_T_AAAA;
		} else {
			dns_type = DNS_T_AAAA;
			dns_type_other = DNS_T_A;
		}
	} break;
	default:
		goto errout;
		break;
	}

	host = _dns_conf_get_hosts(hostname, dns_type);
	if (host == NULL) {
		goto errout;
	}

	if (host->is_soa == 0 && ((is_dynamic != 0 && host->is_dynamic == 0) ||
							  (is_dynamic == 1 && host->is_dynamic == DNS_HOSTS_FILE_DYNAMIC))) {
		/* already set fixed PTR, skip */
		return 0;
	}

	/* add this to return SOA when addr is not exist */
	host_other = _dns_conf_get_hosts(hostname, dns_type_other);
	if (host_other == NULL) {
		goto errout;
	}
	/* Remove the hosts file's SOA placeholders and local-domain expansions on reload, too. */
	if (host_other->is_soa && is_dynamic == DNS_HOSTS_FILE_DYNAMIC) {
		host_other->is_dynamic = is_dynamic;
	}
	host->is_dynamic = is_dynamic;
	host->host_type = host_type;

	switch (addr.ss_family) {
	case AF_INET: {
		struct sockaddr_in *addr_in = NULL;
		addr_in = (struct sockaddr_in *)&addr;
		memcpy(host->ipv4_addr, &addr_in->sin_addr.s_addr, 4);
		host->is_soa = 0;
	} break;
	case AF_INET6: {
		struct sockaddr_in6 *addr_in6 = NULL;
		addr_in6 = (struct sockaddr_in6 *)&addr;
		if (IN6_IS_ADDR_V4MAPPED(&addr_in6->sin6_addr)) {
			memcpy(host->ipv4_addr, addr_in6->sin6_addr.s6_addr + 12, 4);
		} else {
			memcpy(host->ipv6_addr, addr_in6->sin6_addr.s6_addr, 16);
		}
		host->is_soa = 0;
	} break;
	default:
		goto errout;
	}

	dns_hosts_record_num += 2;

	_conf_host_expand_local_domain(host);
	_conf_host_expand_local_domain(host_other);

	return 0;

errout:
	return -1;
}
