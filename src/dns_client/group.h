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

#ifndef _DNS_CLIENT_GROUP_
#define _DNS_CLIENT_GROUP_

#include "dns_client.h"

#ifdef __cplusplus
extern "C" {
#endif /*__cplusplus */

int _dns_client_remove_server_from_groups(struct dns_server_info *server_info);

void _dns_client_group_remove_all(void);

struct dns_server_group *_dns_client_get_dnsserver_group(const char *group_name);

struct dns_server_group *_dns_client_get_query_group(struct dns_query_struct *query);

int _dns_client_add_to_group(const char *group_name, struct dns_server_info *server_info);

struct dns_server_group *_dns_client_get_group(const char *group_name);

#ifdef __cplusplus
}
#endif /*__cplusplus */
#endif
