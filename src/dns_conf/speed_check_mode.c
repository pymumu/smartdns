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

#include "speed_check_mode.h"
#include "dns_conf_group.h"
#include "smartdns/lib/stringutil.h"
#include "smartdns/util.h"

#include <errno.h>
#include <string.h>

static int dns_has_cap_ping = 0;
int dns_has_raw_cap = 0;
int dns_ping_cap_force_enable = 0;

static void _dns_conf_speed_check_mode_verify_orders(struct dns_domain_check_orders *check_orders);

int _config_speed_check_mode_parser(struct dns_domain_check_orders *check_orders, const char *mode)
{
	struct dns_domain_check_orders candidate = {0};
	char buffer[DNS_MAX_OPT_LEN];
	char *next = buffer;
	int order = 0;
	int count = 0;

	if (strlen(mode) >= sizeof(buffer)) {
		return -1;
	}
	safe_strncpy(buffer, mode, sizeof(buffer));
	for (char *field = strsep(&next, ","); field != NULL; field = strsep(&next, ",")) {
		DOMAIN_CHECK_TYPE type;
		int port = 0;
		char *port_str = strchr(field, ':');

		if (++count > DOMAIN_CHECK_NUM) {
			return -1;
		}
		if (port_str != NULL) {
			*port_str++ = '\0';
		}
		if (strcmp(field, "none") == 0 && port_str == NULL && next == NULL) {
			break;
		}
		if (strcmp(field, "ping") == 0 && port_str == NULL) {
			if (dns_has_cap_ping == 0) {
				continue;
			}
			type = DOMAIN_CHECK_ICMP;
		} else if (strcmp(field, "tcp") == 0 || strcmp(field, "tcp-syn") == 0) {
			type = strcmp(field, "tcp") == 0 ? DOMAIN_CHECK_TCP : DOMAIN_CHECK_TCP_SYN;
			port = 80;
			if (port_str != NULL) {
				char *end = NULL;
				long value = strtol(port_str, &end, 10);
				if (end == port_str || *end != '\0' || value <= 0 || value > 65535) {
					return -1;
				}
				port = value;
			}
		} else {
			return -1;
		}

		candidate.orders[order].type = type;
		candidate.orders[order++].tcp_port = port;
	}
	_dns_conf_speed_check_mode_verify_orders(&candidate);
	memcpy(check_orders->orders, candidate.orders, sizeof(candidate.orders));
	return 0;
}

int _config_speed_check_mode(void *data, int argc, char *argv[])
{
	if (argc <= 1) {
		return -1;
	}

	return _config_speed_check_mode_parser(&_config_current_rule_group()->check_orders, argv[1]);
}

static void _dns_conf_speed_check_mode_verify_orders(struct dns_domain_check_orders *check_orders)
{
	int count = 0;
	int fallback = 0;
	for (int i = 0; i < DOMAIN_CHECK_NUM; i++) {
		struct dns_domain_check_order item = check_orders->orders[i];
		if (item.type == DOMAIN_CHECK_ICMP) {
			if (dns_has_cap_ping == 0) {
				continue;
			}
			dns_conf.has_icmp_check = 1;
		} else if (item.type == DOMAIN_CHECK_TCP_SYN) {
			if (dns_has_raw_cap == 0) {
				item.type = DOMAIN_CHECK_TCP;
				fallback = 1;
			} else {
				dns_conf.has_tcp_syn_check = 1;
			}
		}
		if (item.type == DOMAIN_CHECK_TCP) {
			dns_conf.has_tcp_check = 1;
		}
		check_orders->orders[count++] = item;
	}
	memset(&check_orders->orders[count], 0, (DOMAIN_CHECK_NUM - count) * sizeof(check_orders->orders[0]));
	if (fallback) {
		tlog(TLOG_WARN,
			 "tcp-syn speed check fallback to tcp mode because smartdns does not have network raw privileges");
	}
}

int _dns_conf_speed_check_mode_verify(void)
{
	struct dns_conf_group *group;
	unsigned long bucket = 0;
	hash_for_each(dns_conf_rule.group, bucket, group, node)
	{
		_dns_conf_speed_check_mode_verify_orders(&group->check_orders);
	}
	return 0;
}

int _dns_ping_cap_check(void)
{
	int has_ping = 0;
	int has_raw_cap = 0;

	has_raw_cap = has_network_raw_cap();
	has_ping = has_unprivileged_ping();
	if (has_ping == 0) {
		if (errno == EACCES && has_raw_cap == 0) {
			tlog(TLOG_WARN, "unprivileged ping is disabled, please enable by setting net.ipv4.ping_group_range");
		}
	}

	if (has_ping == 1 || has_raw_cap == 1) {
		dns_has_cap_ping = 1;
	}

	if (dns_ping_cap_force_enable) {
		dns_has_cap_ping = 1;
	}

	dns_has_raw_cap = has_raw_cap;

	return 0;
}
