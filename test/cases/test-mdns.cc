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
#include "smartdns/dns_client.h"
#include "include/utils.h"
#include "server.h"
#include "gtest/gtest.h"
#include <fstream>

#include <arpa/inet.h>
#include <atomic>
#include <iterator>
#include <sys/socket.h>
#include <unistd.h>

#include "dns_conf/dns_conf_group.h"
#include "dns_server/dns_server.h"
#include "dns_server/request.h"
#include "dns_server/request_pending.h"

class mDNS : public ::testing::Test
{
  protected:
	virtual void SetUp() {}
	virtual void TearDown() {}
};

TEST(mDNS, StalePendingOwnerReleasesWaiters)
{
	std::atomic<int> owner_result{-1};
	std::atomic<int> waiter_result{-1};
	smartdns::MockServer upstream;
	smartdns::Server resolver(smartdns::Server::CREATE_MODE_THREAD);
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:62063", [](struct smartdns::ServerRequestContext *) {
		return smartdns::SERVER_REQUEST_NO_RESPONSE;
	}));
	ASSERT_TRUE(resolver.Start(R"(
bind 127.0.0.1:62062
server 127.0.0.1:62063
dualstack-ip-selection no
cache-size 0
)"));

	auto callback = [](const struct dns_result *result, void *user) {
		static_cast<std::atomic<int> *>(user)->store(result->rtcode);
		return 0;
	};
	const char *name = "stale-pending.test";
	ASSERT_EQ(dns_server_query(name, DNS_T_A, nullptr, callback, &owner_result), 0);
	ASSERT_EQ(dns_server_query(name, DNS_T_A, nullptr, callback, &waiter_result), 0);
	const auto now = get_tick_count();
	_dns_server_expire_pending(now);
	EXPECT_EQ(waiter_result.load(), -1);
	_dns_server_expire_pending(now + 60000);
	EXPECT_EQ(waiter_result.load(), DNS_RC_SERVFAIL);
	EXPECT_EQ(owner_result.load(), -1);
}

TEST(mDNS, AbandonedPendingOwnerReleasesWaiters)
{
	ASSERT_EQ(_config_rule_group_init(), 0);
	Defer
	{
		_config_rule_group_destroy();
	};
	ASSERT_EQ(pthread_mutex_init(&::server.request_list_lock, nullptr), 0);
	Defer
	{
		pthread_mutex_destroy(&::server.request_list_lock);
	};
	int waiter_result = -1;
	auto *owner = _dns_server_new_request();
	ASSERT_NE(owner, nullptr);
	Defer
	{
		if (owner) {
			_dns_server_request_release_complete(owner, 0);
		}
	};
	auto *waiter = _dns_server_new_request();
	ASSERT_NE(waiter, nullptr);
	Defer
	{
		_dns_server_request_release_complete(waiter, 0);
	};
	owner->qtype = waiter->qtype = DNS_T_A;
	strcpy(owner->domain, "abandoned-pending.test");
	strcpy(waiter->domain, owner->domain);
	_dns_server_request_set_callback(
		waiter,
		[](const struct dns_result *result, void *user) {
			*static_cast<int *>(user) = result->rtcode;
			return 0;
		},
		&waiter_result);

	EXPECT_EQ(_dns_server_set_to_pending_list(owner), -1);
	ASSERT_EQ(_dns_server_set_to_pending_list(waiter), 0);
	EXPECT_EQ(waiter_result, -1);
	_dns_server_request_release_complete(owner, 0);
	owner = nullptr;
	EXPECT_EQ(waiter_result, DNS_RC_SERVFAIL);
	EXPECT_TRUE(list_empty(&waiter->pending_list));
}

TEST(mDNS, DualstackCompanionFinishingFirstKeepsTheAnswer)
{
	constexpr int client_port = 62065;
	std::atomic<int> upstream_a{0};
	smartdns::MockServer upstream;
	smartdns::Server server(smartdns::Server::CREATE_MODE_THREAD);
	auto reply = [&](struct smartdns::ServerRequestContext *request) {
		// Only the retry of the A query is answered, after the companion has finished.
		if (request->qtype == DNS_T_A && upstream_a.fetch_add(1) == 0) {
			return smartdns::SERVER_REQUEST_NO_RESPONSE;
		}
		const char *ip = request->qtype == DNS_T_A ? "192.0.2.10" : "2001:db8::10";
		return upstream.AddIP(request, request->domain.c_str(), ip, 60) ? smartdns::SERVER_REQUEST_OK
																		: smartdns::SERVER_REQUEST_ERROR;
	};
	ASSERT_TRUE(upstream.Start("udp://" DNS_MDNS_IP ":" + std::to_string(DNS_MDNS_PORT), reply));
	server.MockPing(PING_TYPE_ICMP, "192.0.2.10", 60, 10);
	server.MockPing(PING_TYPE_ICMP, "2001:db8::10", 60, 10);
	ASSERT_TRUE(server.Start("bind 127.0.0.1:" + std::to_string(client_port) + R"""(
wait-for-runtime-upstreams yes
mdns-lookup yes
dualstack-ip-selection yes
speed-check-mode ping
response-mode first-ping
cache-size 0
log-level warn
)"""));

	smartdns::Client client;
	ASSERT_TRUE(client.Query("slow.local A +tries=1 +time=5", client_port));
	EXPECT_GT(upstream_a.load(), 1);
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.10");
}

TEST(mDNS, ImmediateDualstackDrainsPendingWaiters)
{
	constexpr char domain[] = "pending-fast.local";
	constexpr int client_port = 62064;
	constexpr int query_count = 32;
	constexpr int rounds = 16;
	std::atomic<int> upstream_a{0};
	std::atomic<int> upstream_aaaa{0};
	smartdns::MockServer upstream;
	smartdns::Server server(smartdns::Server::CREATE_MODE_THREAD);
	auto reply = [&](struct smartdns::ServerRequestContext *request) {
		if (request->domain != domain) {
			return smartdns::SERVER_REQUEST_ERROR;
		}
		const char *ip;
		if (request->qtype == DNS_T_A) {
			upstream_a.fetch_add(1);
			ip = "192.0.2.10";
		} else if (request->qtype == DNS_T_AAAA) {
			upstream_aaaa.fetch_add(1);
			ip = "2001:db8::10";
		} else {
			return smartdns::SERVER_REQUEST_ERROR;
		}
		return upstream.AddIP(request, domain, ip, 60) ? smartdns::SERVER_REQUEST_OK : smartdns::SERVER_REQUEST_ERROR;
	};
	ASSERT_TRUE(upstream.Start("udp://" DNS_MDNS_IP ":" + std::to_string(DNS_MDNS_PORT), reply));
	server.MockPing(PING_TYPE_ICMP, "192.0.2.10", 60, 20);
	server.MockPing(PING_TYPE_ICMP, "2001:db8::10", 60, 50);
	ASSERT_TRUE(server.Start("bind 127.0.0.1:" + std::to_string(client_port) + R"""(
mdns-lookup yes
dualstack-ip-selection yes
speed-check-mode ping
response-mode first-ping
cache-size 0
log-level warn
)"""));

	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(fd, 0);
	Defer
	{
		close(fd);
	};
	struct sockaddr_in address = {};
	address.sin_family = AF_INET;
	address.sin_port = htons(client_port);
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ASSERT_EQ(connect(fd, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)), 0);
	const struct timeval timeout = {2, 0};
	ASSERT_EQ(setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)), 0);

	unsigned char packet_buffer[DNS_PACKSIZE];
	auto *packet = reinterpret_cast<struct dns_packet *>(packet_buffer);
	unsigned char wire[512];
	for (int round = 0; round < rounds; round++) {
		SCOPED_TRACE(round);
		const int first_id = round * query_count;
		struct dns_head head = {};
		head.rd = 1;
		ASSERT_EQ(dns_packet_init(packet, sizeof(packet_buffer), &head), 0);
		ASSERT_EQ(dns_add_domain(packet, domain, DNS_T_A, DNS_C_IN), 0);
		// Send the entire burst before receiving any replies.
		for (int i = 0; i < query_count; i++) {
			packet->head.id = first_id + i;
			const int length = dns_encode(wire, sizeof(wire), packet);
			ASSERT_GT(length, 0);
			ASSERT_EQ(send(fd, wire, length, 0), length);
		}

		bool received[query_count] = {};
		for (int i = 0; i < query_count; i++) {
			const int length = recv(fd, wire, sizeof(wire), 0);
			ASSERT_GT(length, 0);
			ASSERT_GE(dns_decode_head_only(packet, sizeof(packet_buffer), wire, length), 0);
			ASSERT_GE(packet->head.id, first_id);
			ASSERT_LT(packet->head.id, first_id + query_count);
			const int index = packet->head.id - first_id;
			EXPECT_FALSE(received[index]);
			received[index] = true;
			EXPECT_EQ(packet->head.qr, DNS_QR_ANSWER);
			EXPECT_EQ(packet->head.rcode, DNS_RC_NOERROR);
			EXPECT_EQ(packet->head.ancount, 1);
		}

		// Let both query types finish before reusing the name in the next burst.
		for (int waited = 0; waited < 2000 && atomic_read(&::server.request_num) != 0; waited += 10) {
			usleep(10 * 1000);
		}
		ASSERT_EQ(atomic_read(&::server.request_num), 0);
	}

	EXPECT_GT(upstream_a.load(), 0);
	EXPECT_LT(upstream_a.load(), rounds * query_count) << "The burst should queue pending waiters";
	EXPECT_GT(upstream_aaaa.load(), 0) << "The A queries should launch a dual-stack companion";
	pthread_mutex_lock(&::server.request_pending_lock);
	EXPECT_TRUE(__hash_empty(::server.request_pending, std::size(::server.request_pending)));
	pthread_mutex_unlock(&::server.request_pending_lock);
}

TEST(mDNS, query)
{
	smartdns::MockServer server_upstream1;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;

	std::string listen_url = "udp://";
	listen_url += DNS_MDNS_IP;
	listen_url += ":" + std::to_string(DNS_MDNS_PORT);

	server_upstream1.Start(listen_url.c_str(), [](struct smartdns::ServerRequestContext *request) {
		std::string domain = request->domain;
		if (request->domain.length() == 0) {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		if (request->qtype == DNS_T_A) {
			unsigned char addr[][4] = {{1, 2, 3, 4}};
			dns_add_A(request->response_packet, DNS_RRS_AN, domain.c_str(), 61, addr[0]);
		} else if (request->qtype == DNS_T_AAAA) {
			unsigned char addr[][16] = {{1, 2, 3, 4, 5, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}};
			dns_add_AAAA(request->response_packet, DNS_RRS_AN, domain.c_str(), 61, addr[0]);
		} else {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		return smartdns::SERVER_REQUEST_OK;
	});

	server_upstream2.Start("udp://0.0.0.0:61053",
						   [](struct smartdns::ServerRequestContext *request) { return smartdns::SERVER_REQUEST_SOA; });

	server.MockPing(PING_TYPE_ICMP, "1.2.3.4", 60, 100);
	server.MockPing(PING_TYPE_ICMP, "102:304:500::1", 60, 100);

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053
dualstack-ip-selection no
mdns-lookup yes
group-begin test
address -
)""");
	smartdns::Client client;

	ASSERT_TRUE(client.Query("b.com A", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 0);
	EXPECT_EQ(client.GetStatus(), "NXDOMAIN");

	ASSERT_TRUE(client.Query("host A", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 2);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "host");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "host.local.");
	EXPECT_EQ(client.GetAnswer()[1].GetName(), "host.local");
	EXPECT_EQ(client.GetAnswer()[1].GetData(), "1.2.3.4");

	ASSERT_TRUE(client.Query("host A", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 2);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "host");
	EXPECT_GT(client.GetAnswer()[0].GetTTL(), 59);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "host.local.");
	EXPECT_EQ(client.GetAnswer()[1].GetName(), "host.local");
	EXPECT_EQ(client.GetAnswer()[1].GetData(), "1.2.3.4");

	ASSERT_TRUE(client.Query("host AAAA", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 2);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "host");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "host.local.");
	EXPECT_EQ(client.GetAnswer()[1].GetName(), "host.local");
	EXPECT_EQ(client.GetAnswer()[1].GetData(), "102:304:500::1");

	ASSERT_TRUE(client.Query("host.local A", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "host.local");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST(mDNS, ptr)
{
	smartdns::MockServer server_upstream1;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;

	std::string listen_url = "udp://";
	listen_url += DNS_MDNS_IP;
	listen_url += ":" + std::to_string(DNS_MDNS_PORT);

	server_upstream1.Start(listen_url.c_str(), [](struct smartdns::ServerRequestContext *request) {
		std::string domain = request->domain;
		if (request->domain.length() == 0) {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		if (request->qtype != DNS_T_PTR) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		dns_add_PTR(request->response_packet, DNS_RRS_AN, domain.c_str(), 61, "host.local");

		return smartdns::SERVER_REQUEST_OK;
	});

	server_upstream2.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		return smartdns::SERVER_REQUEST_ERROR;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053
dualstack-ip-selection no
mdns-lookup yes
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("-x 127.0.0.9", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "9.0.0.127.in-addr.arpa");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "host.local.");
}
