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
#include "smartdns/dns.h"
#include "include/utils.h"
#include "server.h"
#include "gtest/gtest.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>

#include "dns_server/cname.h"

class IPRule : public ::testing::Test
{
  protected:
	virtual void SetUp() {}
	virtual void TearDown() {}
};

TEST_F(IPRule, white_list)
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

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "4.5.6.7", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	/* this ip will be discard, but is reachable */
	server.MockPing(PING_TYPE_ICMP, "1.2.3.4", 60, 10);

	server.Start(R"""(bind [::]:60053
server udp://127.0.0.1:61053 -whitelist-ip
server udp://127.0.0.1:62053 -whitelist-ip
whitelist-ip 4.5.6.7/24
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "4.5.6.7");
}

TEST_F(IPRule, white_list_not_in)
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

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "9.10.11.12", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	/* this ip will be discard, but is reachable */
	server.MockPing(PING_TYPE_ICMP, "1.2.3.4", 60, 10);

	server.Start(R"""(bind [::]:60053
server udp://127.0.0.1:61053 -whitelist-ip
server udp://127.0.0.1:62053 -whitelist-ip
whitelist-ip 4.5.6.7/24
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 0);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
}

TEST_F(IPRule, black_list)
{
	smartdns::MockServer server_upstream;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		usleep(800000);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	server_upstream2.Start("udp://0.0.0.0:62053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "4.5.6.7", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	/* this ip will be discard, but is reachable */
	server.MockPing(PING_TYPE_ICMP, "4.5.6.7", 60, 10);

	server.Start(R"""(bind [::]:60053
server udp://127.0.0.1:61053 -blacklist-ip
server udp://127.0.0.1:62053 -blacklist-ip
blacklist-ip 4.5.6.7/24
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(IPRule, ignore_ip)
{
	smartdns::MockServer server_upstream;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 611);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "4.5.6.7", 611);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "7.8.9.10", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	/* this ip will be discard, but is reachable */
	server.MockPing(PING_TYPE_ICMP, "1.2.3.4", 60, 10);
	server.MockPing(PING_TYPE_ICMP, "4.5.6.7", 60, 90);
	server.MockPing(PING_TYPE_ICMP, "7.8.9.10", 60, 40);

	server.Start(R"""(bind [::]:60053
server udp://127.0.0.1:61053 -blacklist-ip
ignore-ip 1.2.3.0/24
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "7.8.9.10");
}

TEST_F(IPRule, ignore_ip_set)
{
	smartdns::MockServer server_upstream;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;
	std::string file = "/tmp/smartdns_test_ip_set.list" + smartdns::GenerateRandomString(5);
	std::ofstream ofs(file);
	ASSERT_TRUE(ofs.is_open());
	Defer
	{
		ofs.close();
		unlink(file.c_str());
	};

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 611);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "4.5.6.7", 611);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "7.8.9.10", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	/* this ip will be discard, but is reachable */
	server.MockPing(PING_TYPE_ICMP, "1.2.3.4", 60, 10);
	server.MockPing(PING_TYPE_ICMP, "4.5.6.7", 60, 90);
	server.MockPing(PING_TYPE_ICMP, "7.8.9.10", 60, 40);

	std::string ipset_list = R"""(
1.2.3.0/24
4.5.6.0/24
)""";
	ofs.write(ipset_list.c_str(), ipset_list.length());
	ofs.flush();

	server.Start(R"""(bind [::]:60053
server udp://127.0.0.1:61053 -blacklist-ip
ip-set -name ip-list -file )""" +
				 file + R"""(
ignore-ip ip-set:ip-list
speed-check-mode none
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "7.8.9.10");
}


TEST_F(IPRule, ignore_all_ip)
{
	smartdns::MockServer server_upstream;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 611);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "4.5.6.7", 611);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "7.8.9.10", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	/* this ip will be discard, but is reachable */
	server.MockPing(PING_TYPE_ICMP, "1.2.3.4", 60, 10);
	server.MockPing(PING_TYPE_ICMP, "4.5.6.7", 60, 90);
	server.MockPing(PING_TYPE_ICMP, "7.8.9.10", 60, 40);

	server.Start(R"""(bind [::]:60053
server udp://127.0.0.1:61053 -blacklist-ip
ignore-ip 0.0.0.0/0
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 0);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
}

TEST_F(IPRule, no_ignore_ip_by_domain)
{
	smartdns::MockServer server_upstream;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 611);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "4.5.6.7", 611);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "7.8.9.10", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	/* this ip will be discard, but is reachable */
	server.MockPing(PING_TYPE_ICMP, "1.2.3.4", 60, 10);
	server.MockPing(PING_TYPE_ICMP, "4.5.6.7", 60, 90);
	server.MockPing(PING_TYPE_ICMP, "7.8.9.10", 60, 40);

	server.Start(R"""(bind [::]:60053
server udp://127.0.0.1:61053 -blacklist-ip
ignore-ip 0.0.0.0/0
domain-rules /b.com/ -no-ignore-ip
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 0);
	EXPECT_EQ(client.GetStatus(), "NOERROR");

	ASSERT_TRUE(client.Query("b.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "b.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(IPRule, ip_alias_ip_set)
{
	smartdns::MockServer server_upstream;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;
	std::string file = "/tmp/smartdns_test_ip_set.list" + smartdns::GenerateRandomString(5);
	std::string file_ip = "/tmp/smartdns_test_ip_set_ip.list" + smartdns::GenerateRandomString(5);
	std::ofstream ofs(file);
	std::ofstream ofs_ip(file_ip);
	ASSERT_TRUE(ofs.is_open());
	ASSERT_TRUE(ofs_ip.is_open());
	Defer
	{
		ofs.close();
		unlink(file.c_str());
		ofs_ip.close();
		unlink(file_ip.c_str());
	};

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 611);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "4.5.6.7", 611);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "7.8.9.10", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	server.MockPing(PING_TYPE_ICMP, "1.2.3.4", 60, 10);
	server.MockPing(PING_TYPE_ICMP, "4.5.6.7", 60, 90);
	server.MockPing(PING_TYPE_ICMP, "7.8.9.10", 60, 40);

	std::string ipset_list = R"""(
1.2.3.0/24
4.5.6.0/24
7.8.9.0/24
)""";
	ofs.write(ipset_list.c_str(), ipset_list.length());
	ofs.flush();

	std::string ipset_list_ip = R"""(
1.1.1.1
)""";
	ofs_ip.write(ipset_list_ip.c_str(), ipset_list_ip.length());
	ofs_ip.flush();

	server.Start(R"""(bind [::]:60053
server udp://127.0.0.1:61053 -blacklist-ip
ip-set -name ip-list -file )""" +
				 file + R"""(
ip-set -name ip-list-ip -file )""" +
				 file_ip + R"""(
ip-alias ip-set:ip-list ip-set:ip-list-ip
speed-check-mode none
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.1.1.1");
}

TEST_F(IPRule, cname_replaces_address_without_cname_and_uses_source_ttl)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->domain == "target.test") {
			smartdns::MockServer::AddIP(request, request->domain.c_str(),
										request->qtype == DNS_T_A ? "203.0.113.9" : "2001:db8:1::9", 300);
		} else {
			smartdns::MockServer::AddIP(request, request->domain.c_str(),
										request->qtype == DNS_T_A ? "192.0.2.1" : "2001:db8::1", 77);
		}
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:60053
server 127.0.0.1:61053
speed-check-mode none
dualstack-ip-selection no
cache-size 0
rr-ttl-min 1
ip-rules 192.0.2.1/32 -cname target.test
ip-rules 2001:db8::1/128 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("source.test A", 60053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "203.0.113.9");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 77);
	ASSERT_TRUE(client.Query("source.test AAAA", 60053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "2001:db8:1::9");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 77);
}

TEST_F(IPRule, cname_keeps_unmatched_address_and_falls_back_without_target_address)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->domain == "target.test") {
			return smartdns::SERVER_REQUEST_SOA;
		}
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 80);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "198.51.100.2", 80);
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:60053
server 127.0.0.1:61053
speed-check-mode none
dualstack-ip-selection no
cache-size 0
rr-ttl-min 1
ip-rules 192.0.2.1/32 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("mixed.test A", 60053));
	ASSERT_EQ(client.GetAnswerNum(), 2);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.1");
	EXPECT_EQ(client.GetAnswer()[1].GetData(), "198.51.100.2");
}

TEST_F(IPRule, cname_child_does_not_recurse_and_target_is_cached)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	std::atomic<int> target_queries(0);
	ASSERT_TRUE(
		upstream.Start("udp://127.0.0.1:61053", [&target_queries](struct smartdns::ServerRequestContext *request) {
			if (request->domain == "target.test") {
				target_queries++;
				smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.99", 300);
			} else {
				smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 90);
			}
			return smartdns::SERVER_REQUEST_OK;
		}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:60053
server 127.0.0.1:61053
speed-check-mode none
dualstack-ip-selection no
cache-size 1024
rr-ttl-min 1
ip-rules 192.0.2.0/24 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("one.test A", 60053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.99");
	ASSERT_TRUE(client.Query("two.test A", 60053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.99");
	EXPECT_EQ(target_queries.load(), 1);
}

TEST_F(IPRule, CnameRewritesEachAddressWithItsOwnTarget)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:61053", [](struct smartdns::ServerRequestContext *request) {
		bool ipv4 = request->qtype == DNS_T_A;
		if (request->domain == "first-target.test") {
			/* One replacement is also the source address of another rule. */
			smartdns::MockServer::AddIP(request, request->domain.c_str(), ipv4 ? "192.0.2.2" : "2001:db8::2", 300);
		} else if (request->domain == "second-target.test") {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), ipv4 ? "203.0.113.2" : "2001:db8:1::2", 300);
		} else {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), ipv4 ? "192.0.2.1" : "2001:db8::1", 77);
			smartdns::MockServer::AddIP(request, request->domain.c_str(), ipv4 ? "192.0.2.2" : "2001:db8::2", 77);
		}
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:60053
server 127.0.0.1:61053
speed-check-mode none
dualstack-ip-selection no
cache-size 0
rr-ttl-min 1
ip-rules 192.0.2.1/32 -cname first-target.test
ip-rules 192.0.2.2/32 -cname second-target.test
ip-rules 2001:db8::1/128 -cname first-target.test
ip-rules 2001:db8::2/128 -cname second-target.test
)"));

	smartdns::Client client;
	for (bool ipv4 : {true, false}) {
		ASSERT_TRUE(client.Query(ipv4 ? "source.test A" : "source.test AAAA", 60053));
		ASSERT_EQ(client.GetAnswerNum(), 2);
		std::vector<std::string> answers;
		for (auto &answer : client.GetAnswer()) {
			EXPECT_EQ(answer.GetTTL(), 77);
			EXPECT_EQ(answer.GetName(), "source.test");
			answers.push_back(answer.GetData());
		}
		auto first = ipv4 ? "192.0.2.2" : "2001:db8::2";
		auto second = ipv4 ? "203.0.113.2" : "2001:db8:1::2";
		EXPECT_NE(std::find(answers.begin(), answers.end(), first), answers.end());
		EXPECT_NE(std::find(answers.begin(), answers.end(), second), answers.end());
	}
}

namespace
{
struct CnamePingOverlap {
	std::mutex lock;
	std::condition_variable changed;
	bool source_ping_lookup = false;
	bool replacement_started = false;
	bool source_entry_locked = false;
};
std::atomic<CnamePingOverlap *> cname_ping_overlap;
} // namespace

extern "C" void dns_server_test_ip_rule_cname_event(struct dns_request *request, enum ip_rule_cname_test_event event)
{
	auto *overlap = cname_ping_overlap.load();
	if (overlap == nullptr || strcmp(request->domain, "ping-overlap.test") != 0) {
		return;
	}

	std::unique_lock<std::mutex> lock(overlap->lock);
	if (event == IP_RULE_CNAME_TEST_PING_LOOKUP) {
		overlap->source_ping_lookup = true;
		overlap->changed.notify_all();
		overlap->changed.wait_for(lock, std::chrono::seconds(2), [&]() { return overlap->replacement_started; });
	} else {
		int ret = pthread_mutex_trylock(&request->ip_map_lock);
		if (ret == 0) {
			pthread_mutex_unlock(&request->ip_map_lock);
		}
		overlap->source_entry_locked = ret == EBUSY && overlap->source_ping_lookup;
		overlap->replacement_started = true;
		overlap->changed.notify_all();
	}
}

TEST_F(IPRule, CnameReplacementWaitsForSourcePingLookup)
{
	CnamePingOverlap overlap;
	cname_ping_overlap.store(&overlap);
	Defer
	{
		cname_ping_overlap.store(nullptr);
	};
	smartdns::MockServer upstream;
	smartdns::Server server(smartdns::Server::CREATE_MODE_THREAD);
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:61053", [&](struct smartdns::ServerRequestContext *request) {
		if (request->domain == "target.test") {
			std::unique_lock<std::mutex> lock(overlap.lock);
			overlap.changed.wait_for(lock, std::chrono::seconds(2), [&]() { return overlap.source_ping_lookup; });
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "203.0.113.9", 300);
		} else {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 77);
		}
		return smartdns::SERVER_REQUEST_OK;
	}));
	server.MockPing(PING_TYPE_ICMP, "192.0.2.1", 60, 60);
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:60053
server 127.0.0.1:61053
speed-check-mode ping
domain-rules /target.test/ -speed-check-mode none
dualstack-ip-selection no
cache-size 0
rr-ttl-min 1
ip-rules 192.0.2.1/32 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("ping-overlap.test A", 60053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "203.0.113.9");
	std::lock_guard<std::mutex> lock(overlap.lock);
	EXPECT_TRUE(overlap.replacement_started);
	EXPECT_TRUE(overlap.source_entry_locked);
}

TEST_F(IPRule, cname_keeps_originals_when_target_servfails)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->domain == "target.test") {
			return smartdns::SERVER_REQUEST_ERROR;
		}
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 300);
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:60053
server 127.0.0.1:61053
speed-check-mode none
dualstack-ip-selection no
cache-size 0
rr-ttl-min 1
ip-rules 192.0.2.1/32 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("source.test A", 60053));
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.1");
}

TEST_F(IPRule, cname_replies_originals_when_target_never_answers)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->domain == "target.test") {
			return smartdns::SERVER_REQUEST_NO_RESPONSE;
		}
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 300);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "198.51.100.2", 300);
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:60053
server 127.0.0.1:61053
speed-check-mode none
dualstack-ip-selection no
cache-size 0
rr-ttl-min 1
ip-rules 192.0.2.1/32 -cname target.test
)"));
	smartdns::Client client;
	auto begin = std::chrono::steady_clock::now();
	ASSERT_TRUE(client.Query("source.test A", 60053));
	auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - begin);
	EXPECT_LT(elapsed.count(), 1500);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	ASSERT_EQ(client.GetAnswerNum(), 2);
	std::vector<std::string> addresses;
	for (auto &answer : client.GetAnswer()) {
		EXPECT_LE(answer.GetTTL(), 5);
		addresses.push_back(answer.GetData());
	}
	std::sort(addresses.begin(), addresses.end());
	EXPECT_EQ(addresses, (std::vector<std::string>{"192.0.2.1", "198.51.100.2"}));
}

TEST_F(IPRule, cname_late_target_result_does_not_reply_twice_and_next_query_retries)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	std::atomic<int> target_queries(0);
	ASSERT_TRUE(
		upstream.Start("udp://127.0.0.1:61053", [&target_queries](struct smartdns::ServerRequestContext *request) {
			if (request->domain == "target.test") {
				/* The first target lookup answers only after the rewrite deadline. */
				if (target_queries++ == 0) {
					usleep(900 * 1000);
				}
				smartdns::MockServer::AddIP(request, request->domain.c_str(), "203.0.113.9", 300);
				return smartdns::SERVER_REQUEST_OK;
			}
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 300);
			return smartdns::SERVER_REQUEST_OK;
		}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:60053
server 127.0.0.1:61053
speed-check-mode none
dualstack-ip-selection no
cache-size 1024
rr-ttl-min 1
ip-rules 192.0.2.1/32 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("source.test A", 60053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.1");
	EXPECT_LE(client.GetAnswer()[0].GetTTL(), 5);

	/* Let the late target result arrive and the short fallback TTL expire. */
	sleep(6);
	ASSERT_TRUE(client.Query("source.test A", 60053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "203.0.113.9");
}

TEST_F(IPRule, cname_replaces_with_target_when_target_answers_in_time)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->domain == "target.test") {
			usleep(100 * 1000);
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "203.0.113.9", 300);
		} else {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 300);
		}
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:60053
server 127.0.0.1:61053
speed-check-mode none
dualstack-ip-selection no
cache-size 0
rr-ttl-min 1
ip-rules 192.0.2.1/32 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("source.test A", 60053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "203.0.113.9");
}

TEST_F(IPRule, IpRuleCnameRefreshesExpiredAnswersWithTargetAddresses)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	std::atomic<int> source_queries(0);
	std::atomic<int> target_queries(0);
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:24714", [&](smartdns::ServerRequestContext *request) {
		/* The first answers do not match the rule and expire quickly. */
		if (request->domain == "target.test") {
			if (target_queries++ == 0) {
				smartdns::MockServer::AddIP(request, request->domain.c_str(), "198.51.100.9", 1);
			} else {
				/* The target itself resolves into the rewritten range. */
				smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.9", 300);
			}
			return smartdns::SERVER_REQUEST_OK;
		}
		if (source_queries++ == 0) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "198.51.100.2", 1);
		} else {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 300);
		}
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:24614
server 127.0.0.1:24714
speed-check-mode none
dualstack-ip-selection no
cache-size 1024
serve-expired yes
serve-expired-ttl 600
rr-ttl-min 1
ip-rules 192.0.2.0/24 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("target.test A", 24614));
	ASSERT_TRUE(client.Query("source.test A", 24614));
	sleep(3);

	/* Both entries are expired; each query starts a background refresh. */
	ASSERT_TRUE(client.Query("target.test A", 24614));
	usleep(200 * 1000);
	ASSERT_TRUE(client.Query("source.test A", 24614));
	sleep(2);

	for (const char *query : {"target.test A", "source.test A"}) {
		ASSERT_TRUE(client.Query(query, 24614));
		ASSERT_EQ(client.GetAnswerNum(), 1) << query;
		EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.9") << query;
		EXPECT_GT(client.GetAnswer()[0].GetTTL(), 5) << query;
	}
}

TEST_F(IPRule, IpRuleCnameSlowTargetIsAppliedWithinTwoSeconds)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:24715", [](smartdns::ServerRequestContext *request) {
		if (request->domain == "target.test") {
			usleep(900 * 1000);
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "203.0.113.9", 300);
		} else {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 300);
		}
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:24615
server 127.0.0.1:24715
speed-check-mode none
dualstack-ip-selection no
cache-size 1024
serve-expired yes
serve-expired-ttl 600
rr-ttl-min 1
ip-rules 192.0.2.1/32 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("source.test A", 24615));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.1");
	EXPECT_LE(client.GetAnswer()[0].GetTTL(), 5);

	usleep(1000 * 1000);
	ASSERT_TRUE(client.Query("source.test A", 24615));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "203.0.113.9");
}

TEST_F(IPRule, IpRuleCnameRefreshDoesNotWaitForSilentUpstreams)
{
	smartdns::MockServer upstream;
	smartdns::MockServer silent;
	smartdns::Server server;
	ASSERT_TRUE(silent.Start("udp://127.0.0.1:24719",
							 [](smartdns::ServerRequestContext *) { return smartdns::SERVER_REQUEST_NO_RESPONSE; }));
	std::atomic<int> generation(1);
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:24718", [&](smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}
		if (request->domain == "target.test") {
			usleep(300 * 1000);
			smartdns::MockServer::AddIP(request, request->domain.c_str(),
										("203.0.113." + std::to_string(generation)).c_str(), 1);
		} else {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 1);
		}
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:24618
server 127.0.0.1:24718
server 127.0.0.1:24719
speed-check-mode none
dualstack-ip-selection no
cache-size 1024
serve-expired yes
serve-expired-ttl 600
prefetch-domain no
rr-ttl-min 1
ip-rules 192.0.2.1/32 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("source.test A", 24618));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "203.0.113.1");
	/* The first query ends at the first retry check (500 ms), not after all retries (2 s). */
	EXPECT_LT(client.GetQueryTime(), 1000);

	sleep(3);
	generation = 2;
	ASSERT_TRUE(client.Query("source.test A", 24618));
	usleep(1200 * 1000);
	ASSERT_TRUE(client.Query("source.test A", 24618));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "203.0.113.2");
}

TEST_F(IPRule, IpRuleCnameKeepsBlacklistedAddressesOut)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:24720", [](smartdns::ServerRequestContext *request) {
		if (request->domain == "target.test") {
			return smartdns::SERVER_REQUEST_SOA;
		}
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 300);
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "198.51.100.1", 300);
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:24620
server 127.0.0.1:24720 -blacklist-ip
speed-check-mode none
dualstack-ip-selection no
blacklist-ip 198.51.100.0/24
ip-rules 192.0.2.1/32 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("source.test A", 24620));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.1");
}

TEST_F(IPRule, IpRuleCnameRefreshesExpiredAnswersWithDualstackSelection)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	std::atomic<bool> in_range(false);
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:24716", [&](smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A && request->qtype != DNS_T_AAAA) {
			return smartdns::SERVER_REQUEST_SOA;
		}
		bool ipv4 = request->qtype == DNS_T_A;
		bool target = request->domain == "target.test";
		/* The first answers do not match the rules and expire quickly. Later both families of the
		 * target resolve into the rewritten ranges. */
		std::string address =
			ipv4 ? (in_range ? "192.0.2." : "198.51.100.") : (in_range ? "2001:db8::" : "2001:db8:1::");
		smartdns::MockServer::AddIP(request, request->domain.c_str(), (address + (target ? "9" : "1")).c_str(),
									in_range ? 300 : 1);
		return smartdns::SERVER_REQUEST_OK;
	}));
	for (const char *address : {"192.0.2.1", "192.0.2.9", "198.51.100.1", "198.51.100.9"}) {
		server.MockPing(PING_TYPE_ICMP, address, 60, 10);
	}
	for (const char *address : {"2001:db8::1", "2001:db8::9", "2001:db8:1::1", "2001:db8:1::9"}) {
		server.MockPing(PING_TYPE_ICMP, address, 60, 12);
	}
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:24616
server 127.0.0.1:24716
speed-check-mode ping
dualstack-ip-selection yes
cache-size 1024
serve-expired yes
serve-expired-ttl 600
rr-ttl-min 1
ip-rules 192.0.2.0/24 -cname target.test
ip-rules 2001:db8::/64 -cname target.test
)"));
	smartdns::Client client;
	ASSERT_TRUE(client.Query("target.test A", 24616));
	ASSERT_TRUE(client.Query("source.test A", 24616));
	sleep(3);

	in_range = true;
	ASSERT_TRUE(client.Query("target.test A", 24616));
	ASSERT_TRUE(client.Query("source.test A", 24616));
	sleep(3);

	for (const char *query : {"target.test A", "source.test A"}) {
		ASSERT_TRUE(client.Query(query, 24616));
		ASSERT_EQ(client.GetAnswerNum(), 1) << query;
		EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.9") << query;
		EXPECT_GT(client.GetAnswer()[0].GetTTL(), 5) << query;
	}
}
