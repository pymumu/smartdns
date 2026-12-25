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

#include "client.h"
#include "server.h"
#include "smartdns/lib/nftset.h"
#include "gtest/gtest.h"
#include <arpa/inet.h>
#include <atomic>
#include <cstdio>
#include <future>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <poll.h>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <vector>

/*
 * These tests talk to the kernel's nftables. They need CAP_NET_ADMIN and are skipped otherwise;
 * run them in a private network namespace: unshare -Urn ./test.bin --gtest_filter='NftSet.*'
 */
class NftSet : public ::testing::Test
{
  protected:
	void SetUp() override
	{
		system("nft delete table inet smartdns_test >/dev/null 2>&1");
		if (system("nft add table inet smartdns_test >/dev/null 2>&1") != 0 ||
			system("nft add set inet smartdns_test s '{ type ipv4_addr; flags interval, timeout; }' >/dev/null 2>&1") !=
				0) {
			GTEST_SKIP() << "nftables not usable (needs CAP_NET_ADMIN, e.g. unshare -Urn)";
		}
	}

	void TearDown() override { system("nft delete table inet smartdns_test >/dev/null 2>&1"); }

	static std::string Elements()
	{
		std::string out;
		FILE *fp = popen("nft list set inet smartdns_test s 2>&1", "r");
		char line[512];
		while (fp && fgets(line, sizeof(line), fp)) {
			out += line;
		}
		if (fp) {
			pclose(fp);
		}
		return out;
	}

	/* Runs in a child: nftset keeps its netlink socket process-wide, and servers forked from this process
	 * later close inherited descriptors, so test.bin itself must never open it. */
	static int Add(const char *ip, unsigned long timeout)
	{
		unsigned char addr[4];
		inet_pton(AF_INET, ip, addr);
		pid_t pid = fork();
		if (pid == 0) {
			_exit(nftset_add("inet", "smartdns_test", "s", addr, 4, timeout) == 0 ? 0 : 1);
		}
		int status = 0;
		if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
			return -2;
		}
		return WEXITSTATUS(status) == 0 ? 0 : -1;
	}

	static int AddConcurrent(const std::vector<std::string> &ips, unsigned long timeout)
	{
		pid_t pid = fork();
		if (pid == 0) {
			std::atomic<int> failures{0};
			std::vector<std::thread> workers;
			workers.reserve(ips.size());
			for (const auto &ip : ips) {
				workers.emplace_back([&failures, ip, timeout]() {
					unsigned char addr[4];
					if (inet_pton(AF_INET, ip.c_str(), addr) != 1 ||
						nftset_add("inet", "smartdns_test", "s", addr, sizeof(addr), timeout) != 0) {
						failures.fetch_add(1);
					}
				});
			}
			for (auto &worker : workers) {
				worker.join();
			}
			_exit(failures.load() == 0 ? 0 : 1);
		}

		int status = 0;
		if (pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status)) {
			return -2;
		}
		return WEXITSTATUS(status) == 0 ? 0 : -1;
	}
};

TEST_F(NftSet, ConcurrentAddsKeepRepliesAssociated)
{
	std::vector<std::string> ips;
	for (int i = 1; i <= 16; i++) {
		ips.push_back("10.0." + std::to_string(i) + ".1");
	}
	ASSERT_EQ(AddConcurrent(ips, 30), 0);

	std::string elements;
	for (int retry = 0; retry < 20; retry++) {
		elements = Elements();
		bool all_present = true;
		for (const auto &ip : ips) {
			if (elements.find(ip) == std::string::npos) {
				all_present = false;
				break;
			}
		}
		if (all_present) {
			break;
		}
		usleep(50 * 1000);
	}
	for (const auto &ip : ips) {
		EXPECT_NE(elements.find(ip), std::string::npos) << elements;
	}
}

TEST_F(NftSet, ReAddRefreshesTimeout)
{
	ASSERT_EQ(Add("10.0.0.4", 3), 0);
	sleep(2);
	ASSERT_EQ(Add("10.0.0.4", 3), 0);
	sleep(2);
	/* 4s after the first add: only alive if the second add refreshed the 3s timeout */
	EXPECT_NE(Elements().find("10.0.0.4"), std::string::npos) << Elements();
}

TEST_F(NftSet, LastByteOfOctetCanBeAdded)
{
	ASSERT_EQ(Add("10.0.0.255", 30), 0);
	EXPECT_NE(Elements().find("10.0.0.255"), std::string::npos) << Elements();
}

TEST_F(NftSet, ExpiryLeavesNoStrayRange)
{
	ASSERT_EQ(Add("10.0.0.4", 2), 0);
	sleep(3);
	ASSERT_EQ(Add("10.0.0.20", 30), 0);
	std::string elements = Elements();
	EXPECT_EQ(elements.find("10.0.0.4"), std::string::npos) << elements;
	EXPECT_EQ(elements.find("-"), std::string::npos) << elements;
	EXPECT_NE(elements.find("10.0.0.20"), std::string::npos) << elements;
}

TEST_F(NftSet, StaticRangeIsKept)
{
	ASSERT_EQ(system("nft add element inet smartdns_test s '{ 10.0.1.0/24 }'"), 0);
	ASSERT_EQ(Add("10.0.2.0", 2), 0);
	ASSERT_EQ(Add("10.0.0.254", 2), 0);
	/* covered by the static range: the refresh must not split or remove it */
	Add("10.0.1.5", 30);
	sleep(3);
	std::string elements = Elements();
	EXPECT_NE(elements.find("10.0.1.0/24"), std::string::npos) << elements;
	EXPECT_EQ(elements.find("10.0.2.0"), std::string::npos) << elements;
	EXPECT_EQ(elements.find("10.0.0.254"), std::string::npos) << elements;
	EXPECT_EQ(elements.find("10.0.1.5"), std::string::npos) << elements;
}

/* With serve-expired the cached answer is still replied after its TTL, so the address must stay in the set
 * that long too: element timeout = 3 * TTL + serve-expired-ttl. */
TEST_F(NftSet, TimeoutCoversServeExpired)
{
	ASSERT_EQ(system("ip link set lo up"), 0);
	smartdns::MockServer server_upstream;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "10.0.3.1", 10);
		return smartdns::SERVER_REQUEST_OK;
	});

	ASSERT_TRUE(server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053
speed-check-mode none
nftset-timeout yes
serve-expired yes
serve-expired-ttl 600
rr-ttl-max 10
nftset /a.com/#4:inet#smartdns_test#s
)"""));

	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com A", 60053));
	std::string elements;
	for (int i = 0; i < 20; i++) {
		elements = Elements();
		if (elements.find("10.0.3.1") != std::string::npos) {
			break;
		}
		usleep(100 * 1000);
	}
	/* 3 * 10s + 600s */
	EXPECT_NE(elements.find("10.0.3.1 timeout 10m30s"), std::string::npos) << elements;
}

/* A refresh never shortens an element: another answer, possibly of another record type, may have promised
 * the address for longer, and is still being served from the cache. */
TEST_F(NftSet, RefreshNeverShortensTimeout)
{
	ASSERT_EQ(Add("10.0.0.5", 30), 0);
	ASSERT_EQ(Add("10.0.0.5", 3), 0);
	sleep(4);
	std::string elements = Elements();
	EXPECT_NE(elements.find("10.0.0.5"), std::string::npos) << elements;
}

TEST_F(NftSet, PermanentElementIsKept)
{
	ASSERT_EQ(system("nft add element inet smartdns_test s '{ 10.0.0.6 }'"), 0);
	ASSERT_EQ(Add("10.0.0.6", 3), 0);
	sleep(4);
	std::string elements = Elements();
	EXPECT_NE(elements.find("10.0.0.6"), std::string::npos) << elements;
	EXPECT_EQ(elements.find("10.0.0.6 timeout"), std::string::npos) << elements;
}

/* The addresses of an HTTPS record's ipv4hint are kept as long as those of an A record: by the TTL after
 * rr-ttl-min/rr-ttl-max, which is how long the answer is cached, not the upstream's raw TTL. */
TEST_F(NftSet, HttpsHintTimeoutUsesConfiguredTtl)
{
	ASSERT_EQ(system("ip link set lo up"), 0);
	smartdns::MockServer server_upstream;

	/* two HTTPS records, as Cloudflare-hosted names have: the second one used to put the raw TTL back */
	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_HTTPS) {
			return smartdns::SERVER_REQUEST_SOA;
		}
		for (int i = 0; i < 2; i++) {
			struct dns_rr_nested svcparam_buffer;
			dns_add_HTTPS_start(&svcparam_buffer, request->response_packet, DNS_RRS_AN, request->domain.c_str(), 5,
								i + 1, ".");
			unsigned char add_v4[] = {10, 0, 4, (unsigned char)(i + 1)};
			unsigned char *addr[1] = {add_v4};
			dns_HTTPS_add_ipv4hint(&svcparam_buffer, addr, 1);
			dns_add_HTTPS_end(&svcparam_buffer);
		}
		return smartdns::SERVER_REQUEST_OK;
	});

	for (const char *mode : {"first-ping", "fastest-response"}) {
		ASSERT_EQ(system("nft flush set inet smartdns_test s"), 0);
		smartdns::Server server;
		ASSERT_TRUE(server.Start(std::string("response-mode ") + mode + R"""(
bind [::]:60053
server 127.0.0.1:61053
speed-check-mode none
nftset-timeout yes
serve-expired no
rr-ttl-min 100
nftset /a.com/#4:inet#smartdns_test#s
)"""));

		smartdns::Client client;
		ASSERT_TRUE(client.Query("a.com HTTPS", 60053));
		std::string elements;
		for (int i = 0; i < 20; i++) {
			elements = Elements();
			if (elements.find("10.0.4.2") != std::string::npos) {
				break;
			}
			usleep(100 * 1000);
		}
		/* 3 * 100s, the cached answer's TTL, not 3 * 5s */
		EXPECT_NE(elements.find("10.0.4.1 timeout 5m"), std::string::npos) << mode << elements;
		EXPECT_NE(elements.find("10.0.4.2 timeout 5m"), std::string::npos) << mode << elements;
	}
}

namespace
{
thread_local bool time_out_element_lookup;
thread_local bool element_lookup_sent;

struct RefreshRace {
	std::promise<void> long_sending;
	std::promise<void> short_reached_lock_or_send;
	std::promise<void> allow_long_send;
	std::promise<void> long_finished;
	std::atomic<bool> short_ready{false};

	void SignalShort()
	{
		if (!short_ready.exchange(true)) {
			short_reached_lock_or_send.set_value();
		}
	}
};
thread_local RefreshRace *refresh_race;
thread_local bool long_refresh;

bool IsNftMessage(const void *buffer, size_t size, unsigned short type)
{
	if (size < sizeof(struct nlmsghdr)) {
		return false;
	}
	struct nlmsghdr header;
	memcpy(&header, buffer, sizeof(header));
	return header.nlmsg_type == (NFNL_SUBSYS_NFTABLES << 8 | type);
}
} // namespace

extern "C" ssize_t __real_send(int fd, const void *buffer, size_t size, int flags);
extern "C" ssize_t __wrap_send(int fd, const void *buffer, size_t size, int flags)
{
	if (time_out_element_lookup && IsNftMessage(buffer, size, NFT_MSG_GETSETELEM)) {
		element_lookup_sent = true;
	}
	struct nlmsghdr header = {};
	if (refresh_race != nullptr && size >= sizeof(header)) {
		memcpy(&header, buffer, sizeof(header));
		if (header.nlmsg_type == NFNL_MSG_BATCH_BEGIN) {
			if (long_refresh) {
				refresh_race->long_sending.set_value();
				refresh_race->allow_long_send.get_future().wait();
			} else {
				refresh_race->SignalShort();
				refresh_race->long_finished.get_future().wait();
			}
		}
	}
	return __real_send(fd, buffer, size, flags);
}

extern "C" int __real_poll(struct pollfd *fds, nfds_t count, int timeout);
extern "C" int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout)
{
	if (element_lookup_sent) {
		element_lookup_sent = false;
		return 0;
	}
	return __real_poll(fds, count, timeout);
}

TEST_F(NftSet, LookupTimeoutPreservesAnExistingElement)
{
	ASSERT_EQ(Add("10.0.0.9", 60), 0);
	const unsigned char ip[] = {10, 0, 0, 9};
	ASSERT_EXIT(
		{
			time_out_element_lookup = true;
			int ret = nftset_add("inet", "smartdns_test", "s", ip, sizeof(ip), 10);
			_exit(ret == -1 && errno == ETIMEDOUT && !element_lookup_sent ? 0 : 1);
		},
		::testing::ExitedWithCode(0), "");
	auto elements = Elements();
	EXPECT_NE(elements.find("10.0.0.9 timeout 1m"), std::string::npos) << elements;
}

extern "C" int __real_pthread_mutex_lock(pthread_mutex_t *mutex);
thread_local void (*observe_mutex_lock)(pthread_mutex_t *);
extern "C" int __wrap_pthread_mutex_lock(pthread_mutex_t *mutex)
{
	if (observe_mutex_lock != nullptr) {
		observe_mutex_lock(mutex);
	}
	if (refresh_race != nullptr && !long_refresh && !refresh_race->short_ready) {
		int ret = pthread_mutex_trylock(mutex);
		if (ret == 0) {
			return 0;
		}
		if (ret == EBUSY) {
			refresh_race->SignalShort();
		}
	}
	return __real_pthread_mutex_lock(mutex);
}

TEST_F(NftSet, ConcurrentRefreshRetainsLongerExpiration)
{
	ASSERT_EQ(Add("10.0.0.11", 5), 0);
	const unsigned char ip[] = {10, 0, 0, 11};
	auto run_race = [&]() {
		RefreshRace race;
		auto long_sending = race.long_sending.get_future();
		auto short_ready = race.short_reached_lock_or_send.get_future();
		int long_result = -1;
		int short_result = -1;
		std::thread longer([&]() {
			refresh_race = &race;
			long_refresh = true;
			long_result = nftset_add("inet", "smartdns_test", "s", ip, sizeof(ip), 60);
			refresh_race = nullptr;
			race.long_finished.set_value();
		});
		bool long_at_send = long_sending.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
		std::thread shorter([&]() {
			refresh_race = &race;
			short_result = nftset_add("inet", "smartdns_test", "s", ip, sizeof(ip), 10);
			refresh_race = nullptr;
		});
		bool short_at_lock_or_send = short_ready.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
		race.allow_long_send.set_value();
		longer.join();
		shorter.join();
		return long_at_send && short_at_lock_or_send && long_result == 0 && short_result == 0;
	};
	ASSERT_EXIT(_exit(run_race() ? 0 : 1), ::testing::ExitedWithCode(0), "");
	auto elements = Elements();
	EXPECT_NE(elements.find("10.0.0.11 timeout 1m"), std::string::npos) << elements;
}
