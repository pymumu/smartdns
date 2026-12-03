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

#include "client.h"
#include "include/utils.h"
#include "server.h"
#include "smartdns/dns.h"
#include "smartdns/dns_client.h"
#include "gtest/gtest.h"
#include <chrono>
#include <thread>

#include "dns_client/group.h"
#include "dns_client/server_info.h"

class BootStrap : public ::testing::Test
{
  protected:
	virtual void SetUp() {}
	virtual void TearDown() {}
};

TEST_F(BootStrap, bootstrap)
{
	smartdns::MockServer server_upstream;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	server_upstream2.Start("udp://0.0.0.0:62053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "127.0.0.1", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	server.Start(R"""(bind [::]:60053
server udp://127.0.0.1:62053 -bootstrap-dns
server udp://example.com:61053 -group test
)""");
	smartdns::Client client;
	usleep(2500000);
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}


TEST_F(BootStrap, RemovingAnUpstreamLeavesOtherGroupsUsable)
{
	smartdns::Server resolver(smartdns::Server::CREATE_MODE_THREAD);
	ASSERT_TRUE(resolver.Start("bind 127.0.0.1:60053\nserver 127.0.0.1:62053\n"));
	struct client_dns_server_flags flags = {};
	ASSERT_EQ(dns_client_add_group("retire-test"), 0);
	ASSERT_EQ(dns_client_add_server("127.0.0.1", 62054, DNS_SERVER_UDP, &flags), 0);
	ASSERT_EQ(dns_client_add_to_group("retire-test", "127.0.0.1", 62054, DNS_SERVER_UDP, &flags), 0);
	ASSERT_EQ(dns_client_remove_server("127.0.0.1", 62054, DNS_SERVER_UDP), 0);
	EXPECT_EQ(dns_client_remove_server("127.0.0.1", 62054, DNS_SERVER_UDP), -1);
	EXPECT_EQ(dns_client_remove_group("retire-test"), 0);
	EXPECT_EQ(dns_client_remove_server("127.0.0.1", 62053, DNS_SERVER_UDP), 0);
}

static thread_local struct dns_server_info **retire_during_add;

extern "C" int __real__dns_client_add_to_group(const char *, struct dns_server_info *);
extern "C" int __wrap__dns_client_add_to_group(const char *group, struct dns_server_info *upstream)
{
	if (retire_during_add != nullptr) {
		*retire_during_add = upstream;
		/* Two pins let the test detect a lost reference without touching freed memory. */
		dns_client_server_info_get(upstream);
		dns_client_server_info_get(upstream);
		EXPECT_EQ(dns_client_remove_server(upstream->ip, upstream->port, upstream->type), 0);
		auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
		while (atomic_read(&upstream->refcnt) > 3 && std::chrono::steady_clock::now() < deadline) {
			std::this_thread::yield();
		}
		EXPECT_EQ(atomic_read(&upstream->refcnt), 3);
	}
	return __real__dns_client_add_to_group(group, upstream);
}

TEST_F(BootStrap, AddRollbackDoesNotReleaseRetiredUpstream)
{
	ASSERT_EQ(dns_client_init(), 0);
	Defer
	{
		dns_client_exit();
	};
	struct dns_server_info *upstream = nullptr;
	retire_during_add = &upstream;
	struct client_dns_server_flags flags = {};
	int ret = dns_client_add_server("127.0.0.1", 62054, DNS_SERVER_UDP, &flags);
	retire_during_add = nullptr;

	EXPECT_EQ(ret, -1);
	ASSERT_NE(upstream, nullptr);
	int refs = atomic_read(&upstream->refcnt);
	EXPECT_EQ(refs, 2);
	for (int i = 0; i < (std::min)(refs, 2); i++) {
		dns_client_server_info_release(upstream);
	}
	EXPECT_EQ(dns_client_remove_server("127.0.0.1", 62054, DNS_SERVER_UDP), -1);
}
