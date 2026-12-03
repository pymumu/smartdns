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

#include "group.h"
#include "pending_server.h"
#include "server_info.h"

#include "smartdns/util.h"

/* get server group by name */
struct dns_server_group *_dns_client_get_group(const char *group_name)
{
	uint32_t key = 0;
	struct dns_server_group *group = NULL;
	struct hlist_node *tmp = NULL;

	if (group_name == NULL) {
		return NULL;
	}

	key = hash_string(group_name);
	hash_for_each_possible_safe(client.group, group, tmp, node, key)
	{
		if (strncmp(group->group_name, group_name, DNS_GROUP_NAME_LEN) != 0) {
			continue;
		}

		return group;
	}

	return NULL;
}

/* get server group by name */
struct dns_server_group *_dns_client_get_dnsserver_group(const char *group_name)
{
	struct dns_server_group *group = _dns_client_get_group(group_name);

	if (group == NULL) {
		goto use_default;
	} else {
		if (list_empty(&group->head)) {
			tlog(TLOG_DEBUG, "server group %s not exist, use default server group.", group_name);
			goto use_default;
		}
	}

	return group;

use_default:
	return _dns_client_get_group(DNS_SERVER_GROUP_DEFAULT);
}

/* The caller holds server_list_lock. */
struct dns_server_group *_dns_client_get_query_group(struct dns_query_struct *query)
{
	struct dns_server_group *fallback = atomic_read(&query->retry_count) == 1 ? _dns_client_get_group("fallback") : NULL;
	return fallback != NULL ? fallback : _dns_client_get_dnsserver_group(query->server_group_name);
}

/* add server to group */
int _dns_client_add_to_group(const char *group_name, struct dns_server_info *server_info)
{
	struct dns_server_group *group = NULL;
	int ret = -1;
	struct dns_server_group_member *group_member = NULL;

	pthread_mutex_lock(&client.server_list_lock);
	group = _dns_client_get_group(group_name);
	if (group == NULL || atomic_read(&server_info->retired)) {
		tlog(TLOG_ERROR, "group %s not exist.", group_name);
		goto out;
	}

	group_member = zalloc(1, sizeof(*group_member));
	if (group_member == NULL) {
		tlog(TLOG_ERROR, "malloc memory failed.");
		goto out;
	}
	group_member->server = server_info;
	dns_client_server_info_get(server_info);
	list_add(&group_member->list, &group->head);

	ret = 0;
out:
	pthread_mutex_unlock(&client.server_list_lock);
	return ret;
}

int dns_client_add_to_group(const char *group_name, const char *server_ip, int port, dns_server_type_t server_type,
							struct client_dns_server_flags *flags)
{
	return _dns_client_add_to_group_pending(group_name, server_ip, port, server_type, flags, 1);
}

/* free group member */
static int _dns_client_remove_member(struct dns_server_group_member *group_member)
{
	if (group_member == NULL) {
		return -1;
	}

	if (group_member->server) {
		dns_client_server_info_release(group_member->server);
	}

	list_del_init(&group_member->list);
	free(group_member);

	return 0;
}

static int _dns_client_remove_from_group(struct dns_server_group *group, struct dns_server_info *server_info)
{
	struct dns_server_group_member *group_member = NULL;
	struct dns_server_group_member *tmp = NULL;

	list_for_each_entry_safe(group_member, tmp, &group->head, list)
	{
		if (group_member->server != server_info) {
			continue;
		}

		_dns_client_remove_member(group_member);
	}

	return 0;
}

int _dns_client_remove_server_from_groups(struct dns_server_info *server_info)
{
	struct dns_server_group *group = NULL;
	struct hlist_node *tmp = NULL;
	unsigned long i = 0;

	hash_for_each_safe(client.group, i, tmp, group, node)
	{
		_dns_client_remove_from_group(group, server_info);
	}

	return 0;
}

int dns_client_remove_from_group(const char *group_name, const char *server_ip, int port, dns_server_type_t server_type,
								 struct client_dns_server_flags *flags)
{
	struct dns_server_info *server_info = _dns_client_get_server(server_ip, port, server_type, flags);
	if (server_info == NULL) {
		return -1;
	}

	pthread_mutex_lock(&client.server_list_lock);
	struct dns_server_group *group = _dns_client_get_group(group_name);
	int ret = group != NULL ? _dns_client_remove_from_group(group, server_info) : -1;
	pthread_mutex_unlock(&client.server_list_lock);
	dns_client_server_info_release(server_info);
	return ret;
}

int dns_client_add_group(const char *group_name)
{
	if (group_name == NULL || strlen(group_name) >= DNS_GROUP_NAME_LEN) {
		return -1;
	}

	pthread_mutex_lock(&client.server_list_lock);
	if (_dns_client_get_group(group_name) != NULL) {
		pthread_mutex_unlock(&client.server_list_lock);
		return 0;
	}
	struct dns_server_group *group = zalloc(1, sizeof(*group));
	if (group == NULL) {
		pthread_mutex_unlock(&client.server_list_lock);
		return -1;
	}
	INIT_LIST_HEAD(&group->head);
	safe_strncpy(group->group_name, group_name, sizeof(group->group_name));
	hash_add(client.group, &group->node, hash_string(group_name));
	pthread_mutex_unlock(&client.server_list_lock);
	return 0;
}

static int _dns_client_remove_group(struct dns_server_group *group)
{
	struct dns_server_group_member *group_member = NULL;
	struct dns_server_group_member *tmp = NULL;

	if (group == NULL) {
		return 0;
	}

	list_for_each_entry_safe(group_member, tmp, &group->head, list)
	{
		_dns_client_remove_member(group_member);
	}

	hash_del(&group->node);
	free(group);

	return 0;
}

int dns_client_remove_group(const char *name)
{
	if (name == NULL || strcmp(name, DNS_SERVER_GROUP_DEFAULT) == 0) {
		return -1;
	}
	pthread_mutex_lock(&client.server_list_lock);
	_dns_client_remove_group(_dns_client_get_group(name));
	pthread_mutex_unlock(&client.server_list_lock);
	return 0;
}

void _dns_client_group_remove_all(void)
{
	struct dns_server_group *group = NULL;
	struct hlist_node *tmp = NULL;
	unsigned long i = 0;

	hash_for_each_safe(client.group, i, tmp, group, node)
	{
		_dns_client_remove_group(group);
	}
}