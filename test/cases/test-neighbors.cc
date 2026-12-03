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

#include <arpa/inet.h>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <future>
#include <linux/neighbour.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <sys/wait.h>
#include <unistd.h>

#include "gtest/gtest.h"
#include "smartdns/util.h"

namespace {

int BuildIpv4Neighbor(uint8_t *buffer, size_t buffer_size, unsigned short state, const uint8_t *mac, size_t mac_len)
{
	if (buffer_size < NLMSG_SPACE(sizeof(struct ndmsg)) + RTA_SPACE(4) + RTA_SPACE(mac_len)) {
		return -1;
	}

	std::memset(buffer, 0, buffer_size);
	auto *nlh = reinterpret_cast<struct nlmsghdr *>(buffer);
	nlh->nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
	nlh->nlmsg_type = RTM_NEWNEIGH;
	auto *ndm = reinterpret_cast<struct ndmsg *>(NLMSG_DATA(nlh));
	ndm->ndm_family = AF_INET;
	ndm->ndm_state = state;

	auto *rta = reinterpret_cast<struct rtattr *>(buffer + NLMSG_ALIGN(nlh->nlmsg_len));
	const uint8_t address[] = {192, 0, 2, 1};
	rta->rta_type = NDA_DST;
	rta->rta_len = RTA_LENGTH(sizeof(address));
	std::memcpy(RTA_DATA(rta), address, sizeof(address));
	nlh->nlmsg_len = NLMSG_ALIGN(nlh->nlmsg_len) + RTA_ALIGN(rta->rta_len);

	rta = reinterpret_cast<struct rtattr *>(buffer + NLMSG_ALIGN(nlh->nlmsg_len));
	rta->rta_type = NDA_LLADDR;
	rta->rta_len = RTA_LENGTH(mac_len);
	std::memcpy(RTA_DATA(rta), mac, mac_len);
	nlh->nlmsg_len = NLMSG_ALIGN(nlh->nlmsg_len) + RTA_ALIGN(rta->rta_len);
	return nlh->nlmsg_len;
}

} // namespace

TEST(Neighbors, ParseNeighborAcceptsVerifiedNonZeroMac)
{
	uint8_t message[256];
	const uint8_t mac[] = {1, 2, 3, 4, 5, 6};
	ASSERT_GT(BuildIpv4Neighbor(message, sizeof(message), NUD_REACHABLE, mac, sizeof(mac)), 0);

	const uint8_t *address = nullptr;
	const uint8_t *parsed_mac = nullptr;
	int address_len = 0;
	ASSERT_EQ(netlink_parse_neighbor(reinterpret_cast<struct nlmsghdr *>(message), &address, &address_len, &parsed_mac), 0);
	ASSERT_EQ(address_len, 4);
	EXPECT_EQ(std::memcmp(address, "\xC0\x00\x02\x01", 4), 0);
	EXPECT_EQ(std::memcmp(parsed_mac, mac, sizeof(mac)), 0);
}

TEST(Neighbors, ParseNeighborRejectsZeroOrShortMac)
{
	uint8_t message[256];
	const uint8_t zero_mac[] = {0, 0, 0, 0, 0, 0};
	ASSERT_GT(BuildIpv4Neighbor(message, sizeof(message), NUD_STALE, zero_mac, sizeof(zero_mac)), 0);
	const uint8_t *address = nullptr;
	const uint8_t *mac = nullptr;
	int address_len = 0;
	EXPECT_NE(netlink_parse_neighbor(reinterpret_cast<struct nlmsghdr *>(message), &address, &address_len, &mac), 0);

	const uint8_t short_mac[] = {1, 2, 3, 4, 5};
	ASSERT_GT(BuildIpv4Neighbor(message, sizeof(message), NUD_STALE, short_mac, sizeof(short_mac)), 0);
	EXPECT_NE(netlink_parse_neighbor(reinterpret_cast<struct nlmsghdr *>(message), &address, &address_len, &mac), 0);
}

TEST(Neighbors, ParseNeighborRejectsUnverifiedState)
{
	uint8_t message[256];
	const uint8_t mac[] = {1, 2, 3, 4, 5, 6};
	ASSERT_GT(BuildIpv4Neighbor(message, sizeof(message), NUD_INCOMPLETE, mac, sizeof(mac)), 0);

	const uint8_t *address = nullptr;
	const uint8_t *parsed_mac = nullptr;
	int address_len = 0;
	EXPECT_NE(netlink_parse_neighbor(reinterpret_cast<struct nlmsghdr *>(message), &address, &address_len, &parsed_mac), 0);
}

TEST(Neighbors, ConcurrentDumpsEachReadTheirOwnReplies)
{
	if (if_nametoindex("sdtest0") == 0) {
		GTEST_SKIP() << "requires test/run_isolated.sh";
	}
	ASSERT_EQ(std::system("ip neigh replace 10.199.0.2 lladdr 02:00:00:00:00:02 nud permanent dev sdtest0"), 0);

	struct {
		std::promise<void> entered;
		std::promise<void> resume;
	} first_callback;
	auto entered = first_callback.entered.get_future();
	auto first = std::async(std::launch::async, [&] {
		return netlink_get_neighbors(
			AF_INET, nullptr, 0,
			[](const uint8_t *, int, const uint8_t *, void *arg) {
				auto *callback = static_cast<decltype(first_callback) *>(arg);
				callback->entered.set_value();
				callback->resume.get_future().wait();
				return 1;
			},
			&first_callback);
	});
	EXPECT_EQ(entered.wait_for(std::chrono::seconds(1)), std::future_status::ready);

	std::promise<void> second_started;
	auto started = second_started.get_future();
	auto second = std::async(std::launch::async, [&] {
		second_started.set_value();
		return netlink_get_neighbors(
			AF_INET, nullptr, 0, [](const uint8_t *, int, const uint8_t *, void *) { return 1; }, nullptr);
	});
	started.wait();
	EXPECT_EQ(second.wait_for(std::chrono::milliseconds(150)), std::future_status::timeout);
	first_callback.resume.set_value();
	EXPECT_EQ(first.get(), 1);
	EXPECT_EQ(second.get(), 1);
	EXPECT_EQ(std::system("ip neigh del 10.199.0.2 dev sdtest0"), 0);
}

thread_local int (*override_socket)(int, int, int);

extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int domain, int type, int protocol)
{
	if (override_socket != nullptr) {
		return override_socket(domain, type, protocol);
	}
	return __real_socket(domain, type, protocol);
}

static thread_local bool opened_neighbor_socket;

TEST(Neighbors, ReusesNetlinkSocketOnDescriptorZero)
{
	const char *worker = "SMARTDNS_TEST_NEIGHBOR_FD_ZERO";
	if (getenv(worker) == nullptr) {
		pid_t pid = fork();
		ASSERT_GE(pid, 0);
		if (pid == 0) {
			setenv(worker, "1", 1);
			execl("/proc/self/exe", "test.bin", "--gtest_filter=Neighbors.ReusesNetlinkSocketOnDescriptorZero",
				  static_cast<char *>(nullptr));
			_exit(127);
		}
		int status = 0;
		ASSERT_EQ(waitpid(pid, &status, 0), pid);
		ASSERT_TRUE(WIFEXITED(status));
		EXPECT_EQ(WEXITSTATUS(status), 0);
		return;
	}

	ASSERT_EQ(close(STDIN_FILENO), 0);
	int pair[2];
	ASSERT_EQ(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair), 0);
	ASSERT_EQ(pair[0], STDIN_FILENO);
	struct nlmsghdr done = {};
	done.nlmsg_len = sizeof(done);
	done.nlmsg_type = NLMSG_DONE;
	for (int sequence : {1, 2}) {
		done.nlmsg_seq = sequence;
		ASSERT_EQ(write(pair[1], &done, sizeof(done)), sizeof(done));
	}
	override_socket = [](int domain, int, int protocol) {
		EXPECT_EQ(domain, AF_NETLINK);
		EXPECT_EQ(protocol, NETLINK_ROUTE);
		if (opened_neighbor_socket) {
			errno = EMFILE;
			return -1;
		}
		opened_neighbor_socket = true;
		return STDIN_FILENO;
	};
	auto ignore = [](const uint8_t *, int, const uint8_t *, void *) { return 0; };
	EXPECT_EQ(netlink_get_neighbors(AF_INET, nullptr, 0, ignore, nullptr), 0);
	ASSERT_GE(fcntl(STDIN_FILENO, F_GETFD), 0);
	EXPECT_EQ(netlink_get_neighbors(AF_INET, nullptr, 0, ignore, nullptr), 0);
	override_socket = nullptr;
	close(pair[1]);
}
