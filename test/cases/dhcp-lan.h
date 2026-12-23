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

/* A veth pair to a second network namespace and a DHCPv4 client in it. */

#ifndef SMARTDNS_TEST_DHCP_LAN_H
#define SMARTDNS_TEST_DHCP_LAN_H

#include "gtest/gtest.h"

#include <algorithm>
#include <arpa/inet.h>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <ifaddrs.h>
#include <limits.h>
#include <net/if.h>
#include <netinet/icmp6.h>
#include <netinet/in.h>
#include <poll.h>
#include <random>
#include <sched.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <thread>
#include <unistd.h>

using Bytes = std::vector<uint8_t>;

namespace dhcptest
{

static const char *const SERVER_IP = "10.66.0.1";

inline bool Isolated()
{
	struct ifaddrs *list = nullptr;
	bool dummy = false;
	bool other = false;

	if (getuid() != 0 || getifaddrs(&list) != 0) {
		return false;
	}

	for (struct ifaddrs *ifa = list; ifa != nullptr; ifa = ifa->ifa_next) {
		std::string name = ifa->ifa_name;
		dummy |= name == "sdtest0";
		other |= name != "lo" && name != "sdtest0" && name.rfind("sdh", 0) != 0;
	}
	freeifaddrs(list);
	return dummy && !other;
}

inline std::string PluginPath()
{
	char self[PATH_MAX] = {0};
	char resolved[PATH_MAX] = {0};

	if (readlink("/proc/self/exe", self, sizeof(self) - 1) <= 0) {
		return "";
	}

	std::string dir = std::string(self).substr(0, std::string(self).rfind('/'));
	for (const char *relative : {"/../dhcp/dhcp_server.so", "/../plugin/dhcp_server/dhcp_server.so"}) {
		if (realpath((dir + relative).c_str(), resolved) != nullptr) {
			return resolved;
		}
	}

	return "";
}

inline bool Sh(const std::string &command)
{
	return system(command.c_str()) == 0;
}

/* A veth pair, the peer in its own namespace where the client sockets live. */
class Lan
{
  public:
	/* a second pair needs its own letter and subnet */
	explicit Lan(const std::string &tag = "", const std::string &subnet = "10.66.0") : tag_(tag), subnet_(subnet) {}

	bool Start()
	{
		std::string id = std::to_string(getpid() % 100000) + tag_;
		server_if = "sdh" + id + "s";
		client_if = "sdh" + id + "c";
		if (!Sh("ip link add " + server_if + " type veth peer name " + client_if) ||
			!Sh("ip link set " + client_if + " address 02:66:00:00:00:02") ||
			!Sh("ip link set " + server_if + " address 02:66:00:00:00:01")) {
			return false;
		}

		bool ok = false;
		std::thread([&] {
			if (unshare(CLONE_NEWNET) == 0) {
				netns_ = open("/proc/thread-self/ns/net", O_RDONLY | O_CLOEXEC);
				ok = netns_ >= 0;
			}
		}).join();
		if (!ok || !Sh("ip link set " + client_if + " netns /proc/" + std::to_string(getpid()) + "/fd/" +
					   std::to_string(netns_))) {
			return false;
		}

		if (!Sh("ip addr add " + subnet_ + ".1/24 dev " + server_if) ||
			!Sh("ip -6 addr add " + std::string(tag_.empty() ? "fd66" : "fd67") + "::1/64 dev " + server_if +
				" nodad") ||
			!Sh("ip link set " + server_if + " up")) {
			return false;
		}

		return InClient([&] {
			/* lets the kernel accept replies while the interface has no address (rp_filter) */
			return Sh("ip link set lo up && ip link set " + client_if + " up && ip route add default dev " +
					  client_if) &&
				   OpenSockets();
		});
	}

	~Lan()
	{
		Remove();
	}

	/* deletes the pair with its client sockets, Start() makes a new one */
	void Remove()
	{
		for (int *fd : {&v4, &v6, &netns_}) {
			if (*fd >= 0) {
				close(*fd);
				*fd = -1;
			}
		}
		Sh("ip link del " + server_if + " 2>/dev/null");
	}

	bool InClient(const std::function<bool()> &action)
	{
		bool ok = false;
		std::thread([&] { ok = setns(netns_, CLONE_NEWNET) == 0 && action(); }).join();
		return ok;
	}

	std::string server_if;
	std::string client_if;
	int v4{-1};
	int v6{-1};
	unsigned int client_index{0};

  private:
	int Socket(int family, int port)
	{
		int on = 1;
		int fd = socket(family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
		setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, client_if.c_str(), client_if.size() + 1);
		if (family == AF_INET) {
			struct sockaddr_in addr = {};
			addr.sin_family = AF_INET;
			addr.sin_port = htons(port);
			setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on));
			return bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 ? fd : -1;
		}

		struct sockaddr_in6 addr = {};
		addr.sin6_family = AF_INET6;
		addr.sin6_port = htons(port);
		setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
		return bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0 ? fd : -1;
	}

	bool OpenSockets()
	{
		client_index = if_nametoindex(client_if.c_str());
		v4 = Socket(AF_INET, 68);
		v6 = Socket(AF_INET6, 546);
		return v4 >= 0 && v6 >= 0;
	}

	std::string tag_;
	std::string subnet_;
	int netns_{-1};
};

struct Message {
	uint8_t type{0};
	uint32_t yiaddr{0};
	uint32_t siaddr{0};
	std::map<int, Bytes> options;

	std::string Address() const
	{
		char text[INET_ADDRSTRLEN] = {0};
		inet_ntop(AF_INET, &yiaddr, text, sizeof(text));
		return text;
	}

	std::string Option(int code) const
	{
		char text[INET_ADDRSTRLEN] = {0};
		auto it = options.find(code);
		if (it == options.end() || it->second.size() < 4) {
			return "";
		}
		inet_ntop(AF_INET, it->second.data(), text, sizeof(text));
		return text;
	}
};

struct Request {
	uint8_t type{1};
	uint8_t mac[6] = {0x02, 0, 0, 0, 0, 0x10};
	std::string requested;
	std::string server_id;
	std::string ciaddr;
	std::string name;
	Bytes clid;
	Bytes extra;      /* raw options */
	std::string dest; /* broadcast when empty */
	uint32_t giaddr{0};
	uint32_t cookie{0x63825363};
	uint8_t hlen{6};
};

inline void AddOption(Bytes &out, uint8_t code, const void *data, size_t len)
{
	out.push_back(code);
	out.push_back(len);
	out.insert(out.end(), (const uint8_t *)data, (const uint8_t *)data + len);
}

inline void AddAddress(Bytes &out, uint8_t code, const std::string &ip)
{
	uint32_t addr = inet_addr(ip.c_str());
	AddOption(out, code, &addr, 4);
}

inline Bytes Encode(const Request &request, uint32_t xid)
{
	Bytes packet(240, 0);
	packet[0] = 1;
	packet[1] = 1;
	packet[2] = request.hlen;
	memcpy(&packet[4], &xid, 4);
	if (!request.ciaddr.empty()) {
		uint32_t addr = inet_addr(request.ciaddr.c_str());
		memcpy(&packet[12], &addr, 4);
	}
	memcpy(&packet[24], &request.giaddr, 4);
	memcpy(&packet[28], request.mac, 6);
	uint32_t cookie = htonl(request.cookie);
	memcpy(&packet[236], &cookie, 4);

	AddOption(packet, 53, &request.type, 1);
	if (!request.requested.empty()) {
		AddAddress(packet, 50, request.requested);
	}
	if (!request.server_id.empty()) {
		AddAddress(packet, 54, request.server_id);
	}
	if (!request.name.empty()) {
		AddOption(packet, 12, request.name.data(), request.name.size());
	}
	if (!request.clid.empty()) {
		AddOption(packet, 61, request.clid.data(), request.clid.size());
	}
	packet.insert(packet.end(), request.extra.begin(), request.extra.end());
	packet.push_back(255);
	return packet;
}

class DhcpClient
{
  public:
	explicit DhcpClient(Lan &lan) : lan_(lan) {}

	void Send(const Request &request)
	{
		Bytes packet = Encode(request, ++xid_);
		struct sockaddr_in to = {};
		to.sin_family = AF_INET;
		to.sin_port = htons(67);
		to.sin_addr.s_addr = request.dest.empty() ? INADDR_BROADCAST : inet_addr(request.dest.c_str());
		ASSERT_EQ(sendto(lan_.v4, packet.data(), packet.size(), 0, (struct sockaddr *)&to, sizeof(to)),
				  (ssize_t)packet.size());
	}

	bool Receive(Message &message, int timeout_ms = 1500)
	{
		const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
		while (true) {
			auto left = std::chrono::duration_cast<std::chrono::milliseconds>(end - std::chrono::steady_clock::now());
			struct pollfd wait = {lan_.v4, POLLIN, 0};
			if (left.count() <= 0 || poll(&wait, 1, left.count()) <= 0) {
				return false;
			}

			Bytes data(1600);
			ssize_t len = recv(lan_.v4, data.data(), data.size(), 0);
			if (len < 241 || data[0] != 2 || memcmp(&data[4], &xid_, 4) != 0) {
				continue;
			}

			message = Message();
			memcpy(&message.yiaddr, &data[16], 4);
			memcpy(&message.siaddr, &data[20], 4);
			for (ssize_t i = 240; i < len && data[i] != 255;) {
				int code = data[i++];
				if (code == 0) {
					continue;
				}
				int olen = data[i++];
				message.options[code] = Bytes(data.begin() + i, data.begin() + i + olen);
				i += olen;
			}
			message.type = message.options[53].empty() ? 0 : message.options[53][0];
			return true;
		}
	}

	Message Exchange(const Request &request)
	{
		Message message;
		Send(request);
		Receive(message);
		return message;
	}

	/* DISCOVER and REQUEST, returns the acknowledged address or "". */
	std::string Lease(Request request)
	{
		request.type = 1;
		Message offer = Exchange(request);
		if (offer.type != 2) {
			return "";
		}
		request.type = 3;
		request.requested = offer.Address();
		request.server_id = offer.Option(54);
		Message ack = Exchange(request);
		return ack.type == 5 ? ack.Address() : "";
	}

  private:
	Lan &lan_;
	uint32_t xid_{0x1000};
};

inline Request Client(int id, const std::string &name = "")
{
	Request request;
	request.mac[4] = id >> 8;
	request.mac[5] = id & 0xff;
	request.name = name;
	return request;
}

} // namespace dhcptest

#endif
