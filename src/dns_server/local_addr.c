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

#include "local_addr.h"
#include "dns_server.h"
#include "smartdns/dns_client.h"

#include <errno.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <pthread.h>

static pthread_rwlock_t local_addr_cache_lock = PTHREAD_RWLOCK_INITIALIZER;

static void _dns_server_local_addr_cache_add(unsigned char *netaddr, int netaddr_len, int prefix_len)
{
	prefix_t prefix;
	struct local_addr_cache_item *addr_cache_item = NULL;
	radix_node_t *node = NULL;

	if (prefix_from_blob(netaddr, netaddr_len, prefix_len, &prefix) == NULL) {
		return;
	}

	pthread_rwlock_wrlock(&local_addr_cache_lock);
	if (server.local_addr_cache.addr == NULL) {
		goto out_unlock;
	}

	node = radix_lookup(server.local_addr_cache.addr, &prefix);
	if (node == NULL) {
		goto errout;
	}

	if (node->data == NULL) {
		addr_cache_item = zalloc(1, sizeof(struct local_addr_cache_item));
		if (addr_cache_item == NULL) {
			goto out_unlock;
		}
	} else {
		addr_cache_item = node->data;
	}

	addr_cache_item->ip_addr_len = netaddr_len;
	memcpy(addr_cache_item->ip_addr, netaddr, netaddr_len);
	addr_cache_item->mask_len = prefix_len;
	node->data = addr_cache_item;
	pthread_rwlock_unlock(&local_addr_cache_lock);
	return;
errout:
	if (addr_cache_item) {
		free(addr_cache_item);
	}
out_unlock:
	pthread_rwlock_unlock(&local_addr_cache_lock);
}

static void _dns_server_local_addr_cache_del(unsigned char *netaddr, int netaddr_len, int prefix_len)
{
	radix_node_t *node = NULL;
	prefix_t prefix;

	if (prefix_from_blob(netaddr, netaddr_len, prefix_len, &prefix) == NULL) {
		return;
	}

	pthread_rwlock_wrlock(&local_addr_cache_lock);
	if (server.local_addr_cache.addr == NULL) {
		goto out_unlock;
	}

	node = radix_search_exact(server.local_addr_cache.addr, &prefix);
	if (node == NULL) {
		goto out_unlock;
	}

	if (node->data != NULL) {
		free(node->data);
	}

	node->data = NULL;
	radix_remove(server.local_addr_cache.addr, node);
out_unlock:
	pthread_rwlock_unlock(&local_addr_cache_lock);
}

int _dns_server_local_addr_cache_is_exact(unsigned char *addr, int addr_len)
{
	prefix_t prefix;
	radix_node_t *node = NULL;
	struct local_addr_cache_item *addr_cache_item = NULL;
	int is_exact = 0;

	if (prefix_from_blob(addr, addr_len, addr_len * 8, &prefix) == NULL) {
		return 0;
	}

	pthread_rwlock_rdlock(&local_addr_cache_lock);
	if (server.local_addr_cache.addr != NULL) {
		node = radix_search_best(server.local_addr_cache.addr, &prefix);
		if (node != NULL && node->data != NULL) {
			addr_cache_item = node->data;
			is_exact = addr_cache_item->mask_len == addr_len * 8;
		}
	}
	pthread_rwlock_unlock(&local_addr_cache_lock);

	return is_exact;
}

void _dns_server_process_local_addr_cache(int fd_netlink, struct epoll_event *event, unsigned long now)
{
	char buffer[1024 * 8];
	struct iovec iov = {buffer, sizeof(buffer)};
	struct sockaddr_nl sa;
	struct msghdr msg;
	struct nlmsghdr *nh;

	memset(&msg, 0, sizeof(msg));
	msg.msg_name = &sa;
	msg.msg_namelen = sizeof(sa);
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;

	while (1) {
		ssize_t len = recvmsg(fd_netlink, &msg, 0);
		if (len == -1) {
			break;
		}

		for (nh = (struct nlmsghdr *)buffer; NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len)) {
			if (nh->nlmsg_type == NLMSG_DONE) {
				break;
			}

			if (nh->nlmsg_type == NLMSG_ERROR) {
				break;
			}

			if (nh->nlmsg_type != RTM_NEWADDR && nh->nlmsg_type != RTM_DELADDR) {
				continue;
			}
			server.local_addr_cache.changed = 1;

			struct ifaddrmsg *ifa = (struct ifaddrmsg *)NLMSG_DATA(nh);
			struct rtattr *rth = IFA_RTA(ifa);
			int rtl = IFA_PAYLOAD(nh);
			struct rtattr *local = NULL;

			while (rtl && RTA_OK(rth, rtl)) {
				/* on a point-to-point line IFA_ADDRESS is the peer */
				if (rth->rta_type == IFA_LOCAL || (rth->rta_type == IFA_ADDRESS && local == NULL)) {
					local = rth;
				}

				if (rth->rta_type == IFA_ADDRESS) {
					unsigned char *netaddr = RTA_DATA(rth);
					int netaddr_len = 0;

					if (ifa->ifa_family == AF_INET) {
						netaddr_len = 4;
					} else if (ifa->ifa_family == AF_INET6) {
						netaddr_len = 16;
					} else {
						continue;
					}

					if (nh->nlmsg_type == RTM_NEWADDR) {
						_dns_server_local_addr_cache_add(netaddr, netaddr_len, netaddr_len * 8);
						_dns_server_local_addr_cache_add(netaddr, netaddr_len, ifa->ifa_prefixlen);
					} else {
						_dns_server_local_addr_cache_del(netaddr, netaddr_len, netaddr_len * 8);
						_dns_server_local_addr_cache_del(netaddr, netaddr_len, ifa->ifa_prefixlen);
					}
				}
				rth = RTA_NEXT(rth, rtl);
			}

			if (nh->nlmsg_type == RTM_DELADDR && local != NULL) {
				dns_client_close_local_addr(RTA_DATA(local), RTA_PAYLOAD(local));
			}
		}
	}
}

static void _dns_server_local_addr_cache_item_free(radix_node_t *node, void *cbctx)
{
	struct local_addr_cache_item *cache_item = NULL;
	if (node == NULL) {
		return;
	}

	if (node->data == NULL) {
		return;
	}

	cache_item = node->data;
	free(cache_item);
	node->data = NULL;
}

int _dns_server_local_addr_cache_destroy(void)
{
	int fd_netlink = -1;

	pthread_rwlock_wrlock(&local_addr_cache_lock);
	if (server.local_addr_cache.addr) {
		Destroy_Radix(server.local_addr_cache.addr, _dns_server_local_addr_cache_item_free, NULL);
		server.local_addr_cache.addr = NULL;
	}
	fd_netlink = server.local_addr_cache.fd_netlink;
	server.local_addr_cache.fd_netlink = -1;
	pthread_rwlock_unlock(&local_addr_cache_lock);

	if (fd_netlink >= 0) {
		close(fd_netlink);
	}

	return 0;
}

int _dns_server_local_addr_cache_init(void)
{
	int fd = -1;
	radix_tree_t *addr_tree = NULL;
	struct sockaddr_nl sa;

	_dns_server_local_addr_cache_destroy();

	fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
	if (fd < 0) {
		tlog(TLOG_WARN, "create netlink socket failed, %s", strerror(errno));
		goto errout;
	}

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	sa.nl_groups = RTMGRP_IPV6_IFADDR | RTMGRP_IPV4_IFADDR;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) == -1) {
		tlog(TLOG_WARN, "bind netlink socket failed, %s", strerror(errno));
		goto errout;
	}

	struct epoll_event event;
	memset(&event, 0, sizeof(event));
	event.events = EPOLLIN | EPOLLERR;
	event.data.fd = fd;
	if (epoll_ctl(server.epoll_fd, EPOLL_CTL_ADD, fd, &event) != 0) {
		tlog(TLOG_ERROR, "set eventfd failed, %s\n", strerror(errno));
		goto errout;
	}

	addr_tree = New_Radix();
	if (addr_tree == NULL) {
		tlog(TLOG_ERROR, "create local address radix tree failed");
		goto errout;
	}

	struct {
		struct nlmsghdr nh;
		struct rtgenmsg gen;
	} request;

	memset(&request, 0, sizeof(request));
	request.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtgenmsg));
	request.nh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	request.nh.nlmsg_type = RTM_GETADDR;
	request.gen.rtgen_family = AF_UNSPEC;

	if (send(fd, &request, request.nh.nlmsg_len, 0) < 0) {
		tlog(TLOG_WARN, "send netlink request failed, %s", strerror(errno));
		goto errout;
	}

	pthread_rwlock_wrlock(&local_addr_cache_lock);
	server.local_addr_cache.fd_netlink = fd;
	server.local_addr_cache.addr = addr_tree;
	pthread_rwlock_unlock(&local_addr_cache_lock);
	return 0;
errout:
	if (addr_tree != NULL) {
		Destroy_Radix(addr_tree, NULL, NULL);
	}
	if (fd >= 0) {
		close(fd);
	}

	return -1;
}
