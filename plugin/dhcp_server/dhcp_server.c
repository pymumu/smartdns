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
 * The service: one thread that owns every socket and all state of one
 * interface. A new configuration is applied by stopping and starting it, so
 * nothing needs a lock while packets are handled.
 */

#include "dhcp_server.h"

#include <arpa/inet.h>
#include <errno.h>
#include <ifaddrs.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if_arp.h>
#include <netinet/icmp6.h>
#include <netinet/ip_icmp.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

#define DHCP_RA_INTERVAL 300 /* at most */
/* sleeping or wireless hosts miss a single multicast packet */
#define DHCP_RA_REPEAT 2
#define DHCP_RA_REPEAT_INTERVAL 10
#define DHCP_OPEN_RETRY 5
#define DHCP_PREFIX_REFRESH 10

static struct dhcp_server server;
static struct dhcp_settings settings;
static pthread_t thread;
static int running;

static uint16_t _checksum(const void *data, size_t len)
{
	const uint16_t *words = data;
	uint32_t sum = 0;

	for (size_t i = 0; i < len / 2; i++) {
		sum += words[i];
	}
	sum = (sum >> 16) + (sum & 0xffff);
	sum += sum >> 16;
	return (uint16_t)~sum;
}

static int64_t _now_ms(void)
{
	struct timespec now;

	clock_gettime(CLOCK_MONOTONIC, &now);
	return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int _bind_device(int fd, const char *ifname)
{
	return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t)strlen(ifname) + 1);
}

int dhcp_ping(struct dhcp_server *srv, uint32_t addr)
{
	struct icmphdr echo = {0};
	struct sockaddr_in to = {0};
	int64_t end = _now_ms() + DHCP_PING_WAIT_MS;
	int in_use = 0;
	int fd = socket(AF_INET, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMP);

	if (fd < 0 || _bind_device(fd, srv->conf.ifname) != 0) {
		tlog(TLOG_WARN, "dhcp: address probe socket failed: %s", strerror(errno));
		goto out;
	}

	echo.type = ICMP_ECHO;
	echo.un.echo.id = (uint16_t)getpid();
	echo.un.echo.sequence = (uint16_t)end;
	echo.checksum = _checksum(&echo, sizeof(echo));
	to.sin_family = AF_INET;
	to.sin_addr.s_addr = addr;
	if (sendto(fd, &echo, sizeof(echo), 0, (struct sockaddr *)&to, sizeof(to)) < 0) {
		goto out;
	}

	while (!in_use) {
		struct pollfd wait = {.fd = fd, .events = POLLIN};
		uint8_t buf[128];
		struct sockaddr_in from = {0};
		socklen_t from_len = sizeof(from);
		int64_t left = end - _now_ms();
		ssize_t len = 0;
		size_t ip_len = 0;

		if (left <= 0 || poll(&wait, 1, (int)left) <= 0) {
			break;
		}

		len = recvfrom(fd, buf, sizeof(buf), MSG_DONTWAIT, (struct sockaddr *)&from, &from_len);
		if (len <= 0 || from.sin_addr.s_addr != addr) {
			continue;
		}

		ip_len = (size_t)(buf[0] & 0x0f) * 4;
		if ((size_t)len >= ip_len + sizeof(echo)) {
			struct icmphdr reply;
			memcpy(&reply, buf + ip_len, sizeof(reply));
			in_use = reply.type == ICMP_ECHOREPLY && reply.un.echo.id == echo.un.echo.id &&
					 reply.un.echo.sequence == echo.un.echo.sequence;
		}
	}

out:
	if (fd >= 0) {
		close(fd);
	}

	return in_use;
}

/* what the sockets and the advertised addresses depend on */
struct dhcp_interface {
	int ifindex;
	uint32_t addr;
	uint32_t mask;
	struct in6_addr link_local;
};

static int _scan_interface(const struct dhcp_conf *conf, struct dhcp_interface *found)
{
	struct ifaddrs *list = NULL;

	memset(found, 0, sizeof(*found));
	found->ifindex = (int)if_nametoindex(conf->ifname);
	if (found->ifindex <= 0 || getifaddrs(&list) != 0) {
		return -1;
	}

	for (struct ifaddrs *ifa = list; ifa != NULL; ifa = ifa->ifa_next) {
		if (ifa->ifa_addr == NULL || strcmp(ifa->ifa_name, conf->ifname) != 0) {
			continue;
		}

		if (ifa->ifa_addr->sa_family == AF_INET6) {
			const struct in6_addr *ip6 = &((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;
			if (IN6_IS_ADDR_LINKLOCAL(ip6)) {
				found->link_local = *ip6;
			}
		} else if (ifa->ifa_addr->sa_family == AF_INET && ifa->ifa_netmask != NULL) {
			uint32_t ip = ((struct sockaddr_in *)ifa->ifa_addr)->sin_addr.s_addr;
			uint32_t netmask = ((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr.s_addr;
			/* with several addresses, the one of the network the ranges are in */
			if (found->addr == 0 ||
				(conf->range_count > 0 && (ntohl(ip) & ntohl(netmask)) == (conf->ranges[0].start & ntohl(netmask)))) {
				found->addr = ip;
				found->mask = netmask;
			}
		}
	}
	freeifaddrs(list);
	return 0;
}

/* Addresses and hardware address of the served interface. */
static int _read_interface(struct dhcp_server *srv, char *err, size_t err_len)
{
	struct dhcp_interface found;
	struct ifreq request = {0};
	int fd = -1;

	if (_scan_interface(&srv->conf, &found) != 0) {
		snprintf(err, err_len, "interface %s is not available", srv->conf.ifname);
		return -1;
	}
	srv->ifindex = found.ifindex;
	srv->server_ip = found.addr;
	srv->server_mask = found.mask;
	srv->server_ip6 = found.link_local;

	if (srv->conf.enable_ip4 && found.addr == 0) {
		snprintf(err, err_len, "interface %s has no IPv4 address", srv->conf.ifname);
		return -1;
	}

	if (srv->conf.enable_ip6 && srv->conf.server_duid_len == 0) {
		/* DUID-LL of the interface, stable over restarts */
		static const uint8_t header[4] = {0x00, 0x03, 0x00, 0x01};
		safe_strncpy(request.ifr_name, srv->conf.ifname, sizeof(request.ifr_name));
		fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		if (fd < 0 || ioctl(fd, SIOCGIFHWADDR, &request) != 0 || request.ifr_hwaddr.sa_family != ARPHRD_ETHER) {
			snprintf(err, err_len, "interface %s has no ethernet address, set dhcp_server.ipv6.server-duid",
					 srv->conf.ifname);
			if (fd >= 0) {
				close(fd);
			}
			return -1;
		}
		close(fd);
		memcpy(srv->conf.server_duid, header, sizeof(header));
		memcpy(srv->conf.server_duid + 4, request.ifr_hwaddr.sa_data, 6);
		srv->conf.server_duid_len = 10;
	}

	return 0;
}

static void _close_sockets(struct dhcp_server *srv)
{
	int *fds[] = {&srv->sock4, &srv->sock6, &srv->ra_sock, &srv->netlink_fd};

	for (size_t i = 0; i < sizeof(fds) / sizeof(fds[0]); i++) {
		if (*fds[i] >= 0) {
			close(*fds[i]);
			*fds[i] = -1;
		}
	}
}

/* A socket that only ever sees and sends traffic of the served interface. */
static int _open_udp(struct dhcp_server *srv, int family, int port)
{
	struct sockaddr_in addr4 = {.sin_family = AF_INET, .sin_port = htons((uint16_t)port)};
	struct sockaddr_in6 addr6 = {.sin6_family = AF_INET6, .sin6_port = htons((uint16_t)port)};
	int on = 1;
	int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);

	if (fd < 0 || _bind_device(fd, srv->conf.ifname) != 0) {
		goto errout;
	}

	if (family == AF_INET) {
		if (setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on)) != 0 ||
			setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on)) != 0 ||
			bind(fd, (struct sockaddr *)&addr4, sizeof(addr4)) != 0) {
			goto errout;
		}
	} else {
		struct ipv6_mreq group = {.ipv6mr_interface = (unsigned int)srv->ifindex};
		inet_pton(AF_INET6, "ff02::1:2", &group.ipv6mr_multiaddr);
		if (setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on)) != 0 ||
			setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &group, sizeof(group)) != 0 ||
			bind(fd, (struct sockaddr *)&addr6, sizeof(addr6)) != 0) {
			goto errout;
		}
	}

	return fd;

errout:
	if (fd >= 0) {
		int error = errno;
		close(fd);
		errno = error;
	}

	return -1;
}

static int _open_ra(struct dhcp_server *srv)
{
	struct icmp6_filter filter;
	struct ipv6_mreq group = {.ipv6mr_interface = (unsigned int)srv->ifindex};
	int hops = 255;
	int on = 1;
	int fd = socket(AF_INET6, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_ICMPV6);

	ICMP6_FILTER_SETBLOCKALL(&filter);
	ICMP6_FILTER_SETPASS(ND_ROUTER_SOLICIT, &filter);
	inet_pton(AF_INET6, "ff02::2", &group.ipv6mr_multiaddr);
	if (fd < 0 || _bind_device(fd, srv->conf.ifname) != 0 ||
		setsockopt(fd, IPPROTO_ICMPV6, ICMP6_FILTER, &filter, sizeof(filter)) != 0 ||
		setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)) != 0 ||
		setsockopt(fd, IPPROTO_IPV6, IPV6_UNICAST_HOPS, &hops, sizeof(hops)) != 0 ||
		setsockopt(fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on)) != 0 ||
		setsockopt(fd, IPPROTO_IPV6, IPV6_JOIN_GROUP, &group, sizeof(group)) != 0) {
		if (fd >= 0) {
			close(fd);
		}
		return -1;
	}

	return fd;
}

static int _open(struct dhcp_server *srv, char *err, size_t err_len)
{
	const char *what = "";

	if (_read_interface(srv, err, err_len) != 0) {
		return -1;
	}

	if (srv->conf.enable_ip4) {
		if (dhcp_conf_apply_interface(&srv->conf, srv->server_ip, srv->server_mask, err, err_len) != 0) {
			return -1;
		}

		what = "IPv4 port 67";
		srv->sock4 = _open_udp(srv, AF_INET, DHCP_PORT_SERVER);
		if (srv->sock4 < 0) {
			goto errout;
		}
	}

	if (srv->conf.enable_ip6) {
		what = "IPv6 port 547";
		srv->sock6 = _open_udp(srv, AF_INET6, DHCPV6_PORT_SERVER);
		if (srv->sock6 < 0) {
			goto errout;
		}

		what = "router advertisement socket";
		srv->ra_sock = _open_ra(srv);
		if (srv->ra_sock < 0) {
			goto errout;
		}

		struct sockaddr_nl groups = {.nl_family = AF_NETLINK, .nl_groups = RTMGRP_IPV6_IFADDR | RTMGRP_IPV6_ROUTE};
		what = "netlink socket";
		srv->netlink_fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE);
		if (srv->netlink_fd < 0 || bind(srv->netlink_fd, (struct sockaddr *)&groups, sizeof(groups)) != 0) {
			goto errout;
		}
		dhcp_prefixes_refresh(srv);
	}

	tlog(TLOG_INFO, "dhcp: serving %s%s%s", srv->conf.ifname, srv->conf.enable_ip4 ? " DHCPv4" : "",
		 srv->conf.enable_ip6 ? " DHCPv6/RA" : "");
	return 0;

errout:
	snprintf(err, err_len, "%s on %s: %s", what, srv->conf.ifname, strerror(errno));
	_close_sockets(srv);
	return -1;
}

static int _is_open(const struct dhcp_server *srv)
{
	return srv->sock4 >= 0 || srv->sock6 >= 0;
}

static void _receive_v4(struct dhcp_server *srv)
{
	/* aligned for the packet structure */
	union {
		struct dhcp_packet packet;
		uint8_t data[1500];
	} buf;
	char control[CMSG_SPACE(sizeof(struct in_pktinfo))];
	struct iovec iov = {.iov_base = buf.data, .iov_len = sizeof(buf.data)};
	struct msghdr msg = {.msg_iov = &iov, .msg_iovlen = 1, .msg_control = control, .msg_controllen = sizeof(control)};
	ssize_t len = recvmsg(srv->sock4, &msg, MSG_DONTWAIT);
	uint32_t dst = 0;

	if (len <= 0 || (msg.msg_flags & MSG_TRUNC) != 0) {
		return;
	}

	for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
		if (cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO) {
			struct in_pktinfo info;
			memcpy(&info, CMSG_DATA(cmsg), sizeof(info));
			dst = info.ipi_addr.s_addr;
		}
	}

	dhcp_handle_v4_packet(srv, buf.data, (size_t)len, dst);
}

static void _receive_v6(struct dhcp_server *srv)
{
	uint8_t buf[1500];
	struct sockaddr_in6 from = {0};
	socklen_t from_len = sizeof(from);
	ssize_t len = recvfrom(srv->sock6, buf, sizeof(buf), MSG_DONTWAIT | MSG_TRUNC, (struct sockaddr *)&from, &from_len);

	if (len > 0 && (size_t)len <= sizeof(buf)) {
		dhcp_handle_v6_packet(srv, buf, (size_t)len, &from);
	}
}

static void _receive_rs(struct dhcp_server *srv)
{
	uint8_t buf[256];
	char control[CMSG_SPACE(sizeof(int))];
	struct sockaddr_in6 from = {0};
	struct iovec iov = {.iov_base = buf, .iov_len = sizeof(buf)};
	struct msghdr msg = {.msg_name = &from,
						 .msg_namelen = sizeof(from),
						 .msg_iov = &iov,
						 .msg_iovlen = 1,
						 .msg_control = control,
						 .msg_controllen = sizeof(control)};
	ssize_t len = recvmsg(srv->ra_sock, &msg, MSG_DONTWAIT);
	int hops = 0;

	for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); len > 0 && cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
		if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_HOPLIMIT) {
			memcpy(&hops, CMSG_DATA(cmsg), sizeof(hops));
		}
	}

	/* RFC 4861 6.1.1: hop limit 255 proves the sender is on the link */
	if (len < (ssize_t)sizeof(struct nd_router_solicit) || hops != 255 || buf[0] != ND_ROUTER_SOLICIT || buf[1] != 0) {
		return;
	}

	if (IN6_IS_ADDR_LINKLOCAL(&from.sin6_addr)) {
		dhcp_send_ra(srv, &from);
	} else if (IN6_IS_ADDR_UNSPECIFIED(&from.sin6_addr) && llabs((long long)(time(NULL) - srv->last_ra_time)) >= 3) {
		dhcp_send_ra(srv, NULL);
	}
}

static void _receive_netlink(struct dhcp_server *srv)
{
	char buf[4096];

	/* any address or route change: read the prefixes again */
	while (recv(srv->netlink_fd, buf, sizeof(buf), MSG_DONTWAIT) > 0) {
	}
	if (dhcp_prefixes_refresh(srv)) {
		dhcp_send_ra(srv, NULL);
		srv->ra_repeat = DHCP_RA_REPEAT;
	}
}

/*
 * A network restart deletes the interface and creates it again, or gives it
 * another address. Sockets and defaults then belong to what is gone.
 */
static void _follow_interface(struct dhcp_server *srv)
{
	struct dhcp_interface found;
	struct dhcp_conf conf;
	char err[256] = {0};

	if (_scan_interface(&srv->conf, &found) == 0 && found.ifindex == srv->ifindex && found.addr == srv->server_ip &&
		found.mask == srv->server_mask && IN6_ARE_ADDR_EQUAL(&found.link_local, &srv->server_ip6)) {
		return;
	}

	tlog(TLOG_INFO, "dhcp: %s changed", srv->conf.ifname);
	_close_sockets(srv);
	/* the settings give the configuration without what came from the old interface */
	if (dhcp_conf_parse(&conf, &settings, err, sizeof(err)) != 0) {
		tlog(TLOG_ERROR, "dhcp: %s", err);
		return;
	}
	memcpy(conf.server_duid, srv->conf.server_duid, sizeof(conf.server_duid));
	conf.server_duid_len = srv->conf.server_duid_len;
	dhcp_conf_free(&srv->conf);
	srv->conf = conf;
}

/* Returns the wall time the leases now agree with. */
static time_t _follow_clock(struct dhcp_server *srv)
{
	time_t now = time(NULL);
	int64_t offset = (int64_t)now - _now_ms() / 1000;

	if (llabs((long long)(offset - srv->clock_offset)) > DHCP_CLOCK_JUMP) {
		tlog(TLOG_INFO, "dhcp: clock set by %lld seconds", (long long)(offset - srv->clock_offset));
		dhcp_leases_clock_jump(srv, (time_t)(offset - srv->clock_offset));
		srv->clock_offset = offset;
	}

	return now;
}

/* Addresses live as long as a lease: they are refreshed well before that. */
static time_t _ra_interval(const struct dhcp_server *srv)
{
	if (srv->ra_repeat > 0) {
		return DHCP_RA_REPEAT_INTERVAL;
	}
	return srv->conf.lease_time / 3 < DHCP_RA_INTERVAL ? srv->conf.lease_time / 3 : DHCP_RA_INTERVAL;
}

static void *_thread(void *arg)
{
	struct dhcp_server *srv = arg;
	char logged[256] = {0};
	time_t last_second = 0;
	time_t last_open = time(NULL);
	time_t last_refresh = last_open;

	while (1) {
		struct pollfd fds[] = {
			{.fd = srv->event_fd, .events = POLLIN},   {.fd = srv->sock4, .events = POLLIN},
			{.fd = srv->sock6, .events = POLLIN},      {.fd = srv->ra_sock, .events = POLLIN},
			{.fd = srv->netlink_fd, .events = POLLIN},
		};
		time_t now = 0;

		if (poll(fds, sizeof(fds) / sizeof(fds[0]), 1000) < 0 && errno != EINTR) {
			tlog(TLOG_ERROR, "dhcp: poll failed: %s", strerror(errno));
			break;
		}

		if (fds[0].revents != 0) {
			break;
		}
		/* before anything looks at an expiry time */
		_follow_clock(srv);
		if (fds[1].revents != 0) {
			_receive_v4(srv);
		}
		if (fds[2].revents != 0) {
			_receive_v6(srv);
		}
		if (fds[3].revents != 0) {
			_receive_rs(srv);
		}
		if (fds[4].revents != 0) {
			_receive_netlink(srv);
		}

		/* the clock can be set since the check above */
		now = _follow_clock(srv);
		if (now == last_second) {
			continue;
		}
		last_second = now;

		if (_is_open(srv)) {
			_follow_interface(srv);
			if (!_is_open(srv)) {
				last_open = now - DHCP_OPEN_RETRY;
			}
		}

		if (!_is_open(srv)) {
			char err[256] = {0};
			if (llabs((long long)(now - last_open)) < DHCP_OPEN_RETRY) {
				continue;
			}
			last_open = now;
			if (_open(srv, err, sizeof(err)) == 0) {
				dhcp_send_ra(srv, NULL);
			} else if (strcmp(err, logged) != 0) {
				tlog(TLOG_ERROR, "dhcp: %s", err);
				safe_strncpy(logged, err, sizeof(logged));
			}
			continue;
		}

		dhcp_leases_prune(srv, now);
		/* deprecated prefixes run out without an event */
		if (srv->netlink_fd >= 0 && llabs((long long)(now - last_refresh)) >= DHCP_PREFIX_REFRESH) {
			last_refresh = now;
			_receive_netlink(srv);
		}
		if (srv->routes_dirty && srv->netlink_fd >= 0) {
			dhcp_routes_sync(srv);
		}
		if (srv->ra_sock >= 0 && llabs((long long)(now - srv->last_ra_time)) >= _ra_interval(srv)) {
			srv->ra_repeat -= srv->ra_repeat > 0;
			dhcp_send_ra(srv, NULL);
		}
		dhcp_leases_flush(srv);
	}

	return NULL;
}

static void _stop(int drop_routes)
{
	uint64_t wake = 1;

	if (running) {
		if (write(server.event_fd, &wake, sizeof(wake)) != (ssize_t)sizeof(wake)) {
			tlog(TLOG_ERROR, "dhcp: stop failed: %s", strerror(errno));
		}
		pthread_join(thread, NULL);
		running = 0;

		if (server.leases_changed || server.leases_touched) {
			dhcp_leases_save(&server);
		}
		/* without prefixes no delegation is wanted: its routes go */
		if (drop_routes && server.netlink_fd >= 0) {
			server.prefix_count = 0;
			dhcp_routes_sync(&server);
		}
		close(server.event_fd);
		_close_sockets(&server);
		dhcp_leases_free(&server);
	}

	dhcp_conf_free(&server.conf);
}

/* Takes ownership of conf. */
static int _start(struct dhcp_conf *conf)
{
	char err[256] = {0};

	memset(&server, 0, sizeof(server));
	server.conf = *conf;
	server.sock4 = server.sock6 = server.ra_sock = server.netlink_fd = server.event_fd = -1;

	if (!server.conf.enable) {
		return 0;
	}

	server.event_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
	if (server.event_fd < 0) {
		goto errout;
	}

	/* an interface that is not ready yet is opened later by the thread */
	if (_open(&server, err, sizeof(err)) != 0) {
		tlog(TLOG_ERROR, "dhcp: %s", err);
	}
	server.clock_offset = (int64_t)time(NULL) - _now_ms() / 1000;
	/* after the constructor prefixes are known, which decide whether a v6 lease still fits */
	dhcp_leases_load(&server);
	server.leases_loaded = 1;
	if (server.netlink_fd >= 0) {
		dhcp_routes_sync(&server);
	}

	if (pthread_create(&thread, NULL, _thread, &server) != 0) {
		goto errout;
	}
	running = 1;

	if (server.sock6 >= 0) {
		dhcp_send_ra(&server, NULL);
	}

	return 0;

errout:
	tlog(TLOG_ERROR, "dhcp: start failed: %s", strerror(errno));
	if (server.event_fd >= 0) {
		close(server.event_fd);
	}
	_close_sockets(&server);
	dhcp_leases_free(&server);
	dhcp_conf_free(&server.conf);
	return -1;
}

const struct dhcp_settings *dhcp_service_settings(void)
{
	return &settings;
}

int dhcp_service_apply(const struct dhcp_settings *wanted, char *err, size_t err_len)
{
	struct dhcp_conf conf;
	struct dhcp_settings copy;

	if (dhcp_conf_parse(&conf, wanted, err, err_len) != 0) {
		return -1;
	}

	if (dhcp_settings_copy(&copy, wanted) != 0) {
		snprintf(err, err_len, "out of memory");
		dhcp_conf_free(&conf);
		return -1;
	}

	_stop(!conf.enable || !conf.enable_ip6 || (conf.ipv6_flags & DHCP_IPV6_F_PD) == 0 ||
		  strcmp(conf.ifname, server.conf.ifname) != 0);
	dhcp_settings_free(&settings);
	settings = copy;

	if (_start(&conf) != 0) {
		snprintf(err, err_len, "start of the DHCP service failed");
		return -1;
	}

	return 0;
}

int dns_plugin_init(struct dns_plugin *plugin)
{
	struct dhcp_settings loaded = {0};
	char err[256] = {0};

	if (dhcp_provider_init != NULL && dhcp_provider_init() != 0) {
		return -1;
	}

	/* A wrong DHCP setting must not take the DNS server down with it. */
	if (dhcp_settings_load(&loaded) != 0) {
		tlog(TLOG_ERROR, "dhcp: reading the configuration failed");
	} else if (dhcp_service_apply(&loaded, err, sizeof(err)) != 0) {
		tlog(TLOG_ERROR, "dhcp: not started, %s", err);
		/* keep them so the configuration can be corrected at runtime */
		dhcp_settings_free(&settings);
		settings = loaded;
		return 0;
	}

	dhcp_settings_free(&loaded);
	return 0;
}

int dns_plugin_exit(struct dns_plugin *plugin)
{
	/* routes stay, the leases they belong to are kept */
	_stop(0);
	dhcp_settings_free(&settings);
	return 0;
}

unsigned int dns_plugin_api_version(void)
{
	return SMARTDNS_PLUGIN_API_VERSION;
}
