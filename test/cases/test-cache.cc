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
#include "smartdns/timer.h"
#include "gtest/gtest.h"
#include <atomic>
#include <chrono>
#include <fcntl.h>
#include <fstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <vector>

#include "dns_server/cache.h"
#include "dns_server/dns_server.h"

/* clang-format off */
#include "smartdns/dns_cache.h"
/* clang-format on */

class Cache : public ::testing::Test
{
  protected:
	void SetUp() override {}

	void TearDown() override {}
};

TEST_F(Cache, min)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		std::string domain = request->domain;
		if (request->domain.length() == 0) {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		if (request->qtype == DNS_T_A) {
			unsigned char addr[4] = {1, 2, 3, 4};
			dns_add_A(request->response_packet, DNS_RRS_AN, domain.c_str(), 0, addr);
		} else if (request->qtype == DNS_T_AAAA) {
			unsigned char addr[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
			dns_add_AAAA(request->response_packet, DNS_RRS_AN, domain.c_str(), 0, addr);
		} else {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		request->response_packet->head.rcode = DNS_RC_NOERROR;
		return smartdns::SERVER_REQUEST_OK;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053
cache-size 1
rr-ttl-min 1
speed-check-mode none
response-mode fastest-response
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(Cache, update_timer_after_destroy)
{
	struct dns_cache_key cache_key;

	ASSERT_EQ(dns_cache_init(16, 0, NULL), 0);
	dns_cache_destroy();

	cache_key.domain = "shutdown.example";
	cache_key.qtype = DNS_T_A;
	cache_key.dns_group_name = "";
	cache_key.query_flag = 0;

	EXPECT_EQ(dns_cache_update_timer(&cache_key, 300), -1);
}

TEST_F(Cache, max_reply_ttl)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		std::string domain = request->domain;
		if (request->domain.length() == 0) {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		if (request->qtype == DNS_T_A) {
			unsigned char addr[4] = {1, 2, 3, 4};
			dns_add_A(request->response_packet, DNS_RRS_AN, domain.c_str(), 0, addr);
		} else if (request->qtype == DNS_T_AAAA) {
			unsigned char addr[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
			dns_add_AAAA(request->response_packet, DNS_RRS_AN, domain.c_str(), 0, addr);
		} else {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		request->response_packet->head.rcode = DNS_RC_NOERROR;
		return smartdns::SERVER_REQUEST_OK;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053
cache-size 1
rr-ttl-min 600
rr-ttl-reply-max 5
speed-check-mode none
response-mode fastest-response
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 5);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");

	sleep(1);

	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 5);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(Cache, max_reply_ttl_expired)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		std::string domain = request->domain;
		if (request->domain.length() == 0) {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		if (request->qtype == DNS_T_A) {
			unsigned char addr[4] = {1, 2, 3, 4};
			dns_add_A(request->response_packet, DNS_RRS_AN, domain.c_str(), 0, addr);
		} else if (request->qtype == DNS_T_AAAA) {
			unsigned char addr[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
			dns_add_AAAA(request->response_packet, DNS_RRS_AN, domain.c_str(), 0, addr);
		} else {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		request->response_packet->head.rcode = DNS_RC_NOERROR;
		return smartdns::SERVER_REQUEST_OK;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053
cache-size 1
rr-ttl-min 600
rr-ttl-reply-max 6
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 3);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");

	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_GE(client.GetAnswer()[0].GetTTL(), 5);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(Cache, prefetch)
{
	smartdns::MockServer server_upstream;
	smartdns::MockServer server_upstream1;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "9.10.11.12", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	server_upstream1.Start("udp://0.0.0.0:62053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	server_upstream2.Start("udp://0.0.0.0:63053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		smartdns::MockServer::AddIP(request, request->domain.c_str(), "5.6.7.8", 611);
		return smartdns::SERVER_REQUEST_OK;
	});

	server.MockPing(PING_TYPE_ICMP, "1.2.3.4", 60, 100);
	server.MockPing(PING_TYPE_ICMP, "5.6.7.8", 60, 110);
	server.MockPing(PING_TYPE_ICMP, "9.10.11.12", 60, 110);

	server.Start(R"""(bind [::]:60053
bind [::]:60153 -group g1
server 127.0.0.1:61053
server 127.0.0.1:62053 -group g1 -exclude-default-group
server 127.0.0.1:63053 -group g2
prefetch-domain yes
rr-ttl-max 2
serve-expired no
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");

	ASSERT_TRUE(client.Query("a.com", 60153));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");

	sleep(1);

	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 2);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");

	sleep(1);

	ASSERT_TRUE(client.Query("a.com", 60153));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(Cache, nocache)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		std::string domain = request->domain;
		if (request->domain.length() == 0) {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		usleep(15000);

		if (request->qtype == DNS_T_A) {
			unsigned char addr[4] = {1, 2, 3, 4};
			dns_add_A(request->response_packet, DNS_RRS_AN, domain.c_str(), 0, addr);
		} else if (request->qtype == DNS_T_AAAA) {
			unsigned char addr[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
			dns_add_AAAA(request->response_packet, DNS_RRS_AN, domain.c_str(), 0, addr);
		} else {
			return smartdns::SERVER_REQUEST_ERROR;
		}

		request->response_packet->head.rcode = DNS_RC_NOERROR;
		return smartdns::SERVER_REQUEST_OK;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053
cache-size 100
rr-ttl-min 600
rr-ttl-reply-max 5
domain-rules /a.com/ --no-cache
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 5);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");

	ASSERT_TRUE(client.Query("a.com", 60053));
	EXPECT_GT(client.GetQueryTime(), 10);
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 5);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(Cache, save_file)
{
	smartdns::MockServer server_upstream;
	auto cache_file = "/tmp/smartdns_cache." + smartdns::GenerateRandomString(10);
	std::string conf = R"""(
bind [::]:60053@lo
server 127.0.0.1:62053
cache-persist yes
dualstack-ip-selection no
)""";

	conf += "cache-file " + cache_file;
	Defer
	{
		unlink(cache_file.c_str());
	};

	server_upstream.Start("udp://0.0.0.0:62053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4");
			return smartdns::SERVER_REQUEST_OK;
		}
		return smartdns::SERVER_REQUEST_SOA;
	});
	{
		smartdns::Server server;
		server.Start(conf);
		smartdns::Client client;

		ASSERT_TRUE(client.Query("a.com", 60053));
		std::cout << client.GetResult() << std::endl;
		ASSERT_EQ(client.GetAnswerNum(), 1);
		EXPECT_EQ(client.GetStatus(), "NOERROR");
		EXPECT_LT(client.GetQueryTime(), 100);
		EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 3);
		EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
		server.Stop();
		usleep(200 * 1000);
	}

	ASSERT_EQ(access(cache_file.c_str(), F_OK), 0);

	std::fstream fs(cache_file, std::ios::in);
	struct dns_cache_file head;
	memset(&head, 0, sizeof(head));
	fs.read((char *)&head, sizeof(head));
	EXPECT_EQ(head.magic, MAGIC_NUMBER);
	EXPECT_EQ(head.cache_number, 1);
}

TEST_F(Cache, corrupt_file)
{
	smartdns::MockServer server_upstream;
	auto cache_file = "/tmp/smartdns_cache." + smartdns::GenerateRandomString(10);
	std::string conf = R"""(
bind [::]:60053@lo
server 127.0.0.1:62053
dualstack-ip-selection no
cache-persist yes
)""";

	conf += "cache-file " + cache_file;
	Defer
	{
		unlink(cache_file.c_str());
	};

	server_upstream.Start("udp://0.0.0.0:62053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4");
			return smartdns::SERVER_REQUEST_OK;
		}
		return smartdns::SERVER_REQUEST_SOA;
	});
	{
		smartdns::Server server;
		server.Start(conf);
		smartdns::Client client;

		ASSERT_TRUE(client.Query("a.com", 60053));
		std::cout << client.GetResult() << std::endl;
		ASSERT_EQ(client.GetAnswerNum(), 1);
		EXPECT_EQ(client.GetStatus(), "NOERROR");
		EXPECT_LT(client.GetQueryTime(), 100);
		EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 3);
		EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
		server.Stop();
		usleep(200 * 1000);
	}

	ASSERT_EQ(access(cache_file.c_str(), F_OK), 0);

	int fd = open(cache_file.c_str(), O_RDWR);
	ASSERT_NE(fd, -1);
	srandom(time(NULL));
	off_t file_size = lseek(fd, 0, SEEK_END);
	off_t offset = random() % (file_size - 300);
	std::cout << "try make corrupt at " << offset << ", file size: " << file_size << std::endl;
	lseek(fd, offset, SEEK_SET);
	for (int i = 0; i < 300; i++) {
		unsigned char c = random() % 256;
		write(fd, &c, 1);
	}
	close(fd);
	{
		smartdns::Server server;
		server.Start(conf);
		smartdns::Client client;

		ASSERT_TRUE(client.Query("a.com", 60053));
		std::cout << client.GetResult() << std::endl;
		ASSERT_EQ(client.GetAnswerNum(), 1);
		EXPECT_EQ(client.GetStatus(), "NOERROR");
		EXPECT_LT(client.GetQueryTime(), 100);
		EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 3);
		EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
		server.Stop();
		usleep(200 * 1000);
	}
}

TEST_F(Cache, invalid_data_size_file)
{
	smartdns::MockServer server_upstream;
	auto cache_file = "/tmp/smartdns_cache." + smartdns::GenerateRandomString(10);
	std::string conf = R"""(
bind [::]:60053@lo
server 127.0.0.1:62053
dualstack-ip-selection no
cache-persist yes
)""";

	conf += "cache-file " + cache_file;
	Defer
	{
		unlink(cache_file.c_str());
	};

	struct dns_cache_file file_head;
	memset(&file_head, 0, sizeof(file_head));
	file_head.magic = MAGIC_NUMBER;
	snprintf(file_head.version, sizeof(file_head.version), "%s", dns_cache_file_version());
	file_head.cache_number = 1;

	struct dns_cache_record record;
	memset(&record, 0, sizeof(record));
	record.magic = MAGIC_RECORD;

	struct dns_cache_data_head data_head;
	memset(&data_head, 0, sizeof(data_head));
	data_head.magic = MAGIC_CACHE_DATA;
	data_head.size = -1;

	int fd = open(cache_file.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0640);
	ASSERT_NE(fd, -1);
	ASSERT_EQ(write(fd, &file_head, sizeof(file_head)), (ssize_t)sizeof(file_head));
	ASSERT_EQ(write(fd, &record, sizeof(record)), (ssize_t)sizeof(record));
	ASSERT_EQ(write(fd, &data_head, sizeof(data_head)), (ssize_t)sizeof(data_head));
	close(fd);

	server_upstream.Start("udp://0.0.0.0:62053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4");
			return smartdns::SERVER_REQUEST_OK;
		}
		return smartdns::SERVER_REQUEST_SOA;
	});

	smartdns::Server server;
	server.Start(conf);
	smartdns::Client client;

	ASSERT_TRUE(client.Query("a.com", 60053));
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(Cache, truncated_data_file)
{
	smartdns::MockServer server_upstream;
	auto cache_file = "/tmp/smartdns_cache." + smartdns::GenerateRandomString(10);
	std::string conf = R"""(
bind [::]:60053@lo
server 127.0.0.1:62053
dualstack-ip-selection no
cache-persist yes
)""";

	conf += "cache-file " + cache_file;
	Defer
	{
		unlink(cache_file.c_str());
	};

	struct dns_cache_file file_head;
	memset(&file_head, 0, sizeof(file_head));
	file_head.magic = MAGIC_NUMBER;
	snprintf(file_head.version, sizeof(file_head.version), "%s", dns_cache_file_version());
	file_head.cache_number = 1;

	struct dns_cache_record record;
	memset(&record, 0, sizeof(record));
	record.magic = MAGIC_RECORD;

	struct dns_cache_data_head data_head;
	memset(&data_head, 0, sizeof(data_head));
	data_head.magic = MAGIC_CACHE_DATA;
	data_head.size = 4;

	int fd = open(cache_file.c_str(), O_CREAT | O_TRUNC | O_WRONLY, 0640);
	ASSERT_NE(fd, -1);
	ASSERT_EQ(write(fd, &file_head, sizeof(file_head)), (ssize_t)sizeof(file_head));
	ASSERT_EQ(write(fd, &record, sizeof(record)), (ssize_t)sizeof(record));
	ASSERT_EQ(write(fd, &data_head, sizeof(data_head)), (ssize_t)sizeof(data_head));
	close(fd);

	server_upstream.Start("udp://0.0.0.0:62053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4");
			return smartdns::SERVER_REQUEST_OK;
		}
		return smartdns::SERVER_REQUEST_SOA;
	});

	smartdns::Server server;
	server.Start(conf);
	smartdns::Client client;

	ASSERT_TRUE(client.Query("a.com", 60053));
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(Cache, cname)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		std::string domain = request->domain;
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}

		if (domain == "a.com") {
			unsigned char addr[4] = {1, 2, 3, 4};
			dns_add_domain(request->response_packet, domain.c_str(), DNS_T_A, DNS_C_IN);
			dns_add_CNAME(request->response_packet, DNS_RRS_AN, domain.c_str(), 300, "cdn.other.example");
			/* The additional section is not an independent cache response for the CNAME target. */
			dns_add_A(request->response_packet, DNS_RRS_NR, "cdn.other.example", 300, addr);
		} else if (domain == "cdn.other.example") {
			unsigned char addr[4] = {5, 6, 7, 8};
			dns_add_A(request->response_packet, DNS_RRS_AN, domain.c_str(), 300, addr);
		} else {
			return smartdns::SERVER_REQUEST_SOA;
		}

		request->response_packet->head.rcode = DNS_RC_NOERROR;
		return smartdns::SERVER_REQUEST_OK;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053
cache-size 100
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com A", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 2);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_GE(client.GetAnswer()[0].GetTTL(), 3);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "cdn.other.example.");
	EXPECT_EQ(client.GetAnswer()[1].GetName(), "cdn.other.example");
	EXPECT_GE(client.GetAnswer()[1].GetTTL(), 3);
	EXPECT_EQ(client.GetAnswer()[1].GetData(), "1.2.3.4");

	/* A CNAME response must not pre-populate the independent target cache key. */
	ASSERT_TRUE(client.Query("cdn.other.example A", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "cdn.other.example");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "5.6.7.8");
}

namespace {
bool WriteCacheFixture(const std::string &path, int ttl, std::initializer_list<std::pair<const char *, time_t>> entries)
{
	struct dns_cache_file header = {};
	header.magic = MAGIC_NUMBER;
	snprintf(header.version, sizeof(header.version), "%s", dns_cache_file_version());
	header.cache_number = entries.size();
	std::ofstream file(path, std::ios::binary);
	file.write(reinterpret_cast<const char *>(&header), sizeof(header));
	for (const auto &[domain, time] : entries) {
		struct dns_cache_record record = {};
		record.magic = MAGIC_RECORD;
		snprintf(record.info.domain, sizeof(record.info.domain), "%s", domain);
		record.info.qtype = DNS_T_A;
		record.info.ttl = ttl;
		record.info.speed = -1;
		record.info.timeout = 120;
		record.info.insert_time = record.info.replace_time = time;

		unsigned char packet_buffer[DNS_PACKSIZE], wire[DNS_IN_PACKSIZE];
		auto *packet = reinterpret_cast<dns_packet *>(packet_buffer);
		struct dns_head head = {};
		head.qr = DNS_QR_ANSWER;
		unsigned char addr[] = {192, 0, 2, 1};
		if (dns_packet_init(packet, sizeof(packet_buffer), &head) != 0 ||
			dns_add_domain(packet, domain, DNS_T_A, DNS_C_IN) != 0 ||
			dns_add_A(packet, DNS_RRS_AN, domain, ttl, addr) != 0) {
			return false;
		}
		struct dns_cache_data_head data = {};
		data.magic = MAGIC_CACHE_DATA;
		data.size = dns_encode(wire, sizeof(wire), packet);
		if (data.size <= 0) {
			return false;
		}
		file.write(reinterpret_cast<const char *>(&record), sizeof(record));
		file.write(reinterpret_cast<const char *>(&data), sizeof(data));
		file.write(reinterpret_cast<const char *>(wire), data.size);
	}
	file.close();
	return file.good();
}

}

TEST_F(Cache, ExplicitEcsBypassesReadsAndWrites)
{
	std::atomic<int> queries{0};
	smartdns::MockServer upstream;
	smartdns::Server server;
	ASSERT_TRUE(upstream.Start("udp://0.0.0.0:61053", [&](smartdns::ServerRequestContext *request) {
		queries++;
		int count = 0;
		struct dns_opt_ecs ecs = {};
		auto *rrs = dns_get_rrs_start(request->packet, DNS_RRS_OPT, &count);
		for (; rrs != nullptr; rrs = dns_get_rrs_next(request->packet, rrs)) {
			if (rrs->type == DNS_OPT_T_ECS) {
				EXPECT_EQ(dns_get_OPT_ECS(rrs, &ecs), 0);
				break;
			}
		}
		std::string ip = "192.0.2." + std::to_string(ecs.source_prefix == 0 ? 1 : ecs.addr[0]);
		smartdns::MockServer::AddIP(request, request->domain, ip, 60);
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:60053
server 127.0.0.1:61053
cache-size 100
speed-check-mode none
dualstack-ip-selection no
prefetch-domain no
)"));

	auto query = [](const char *command, const char *ip) {
		smartdns::Client client;
		ASSERT_TRUE(client.Query(command, 60053));
		ASSERT_EQ(client.GetAnswerNum(), 1);
		EXPECT_EQ(client.GetAnswer()[0].GetData(), ip);
	};
	query("ecs-cache.test A", "192.0.2.1");
	query("ecs-cache.test A +subnet=2.0.0.0/24", "192.0.2.2");
	query("ecs-cache.test A +subnet=3.0.0.0/24", "192.0.2.3");
	query("ecs-cache.test A", "192.0.2.1");
	query("ecs-first.test A +subnet=2.0.0.0/24", "192.0.2.2");
	query("ecs-first.test A", "192.0.2.1");
	EXPECT_EQ(queries.load(), 5);
}


TEST_F(Cache, HitKeepsSharedWirePacketUnchanged)
{
	smartdns::TempFile file;
	ASSERT_TRUE(file.Write(""));
	ASSERT_TRUE(WriteCacheFixture(file.GetPath(), 60, {{"cached-wire.test", time(nullptr) - 15}}));
	smartdns::Server server(smartdns::Server::CREATE_MODE_THREAD);
	ASSERT_TRUE(server.Start("bind 127.0.0.1:60053\ncache-size 100\ncache-persist yes\nspeed-check-mode none\n"
							 "dualstack-ip-selection no\ncache-file " +
							 file.GetPath() + "\n"));

	struct dns_cache_key key = {"cached-wire.test", DNS_T_A, "", 0};
	struct dns_cache *cache = dns_cache_lookup(&key);
	ASSERT_NE(cache, nullptr);
	Defer
	{
		dns_cache_release(cache);
	};
	auto *packet = dns_cache_get_data(cache);
	ASSERT_NE(packet, nullptr);
	Defer
	{
		dns_cache_data_put(packet);
	};
	std::vector<unsigned char> original(packet->data, packet->data + packet->head.size);

	for (const char *name : {"cached-wire.test", "CaChEd-WiRe.test"}) {
		smartdns::Client client;
		ASSERT_TRUE(client.Query(std::string(name) + " A +qid=4242", 60053));
		ASSERT_EQ(client.GetAnswerNum(), 1);
		EXPECT_EQ(client.GetAnswer()[0].GetName(), name);
		EXPECT_LE(client.GetAnswer()[0].GetTTL(), 45);
		EXPECT_EQ(client.GetAnswer()[0].GetData(), "192.0.2.1");
		EXPECT_EQ(memcmp(original.data(), packet->data, original.size()), 0);
	}
}

TEST_F(Cache, PrefetchReplacementEvictsWhenPacketGrows)
{
	ASSERT_EQ(dns_timer_init(), 0);
	Defer
	{
		dns_timer_destroy();
	};
	constexpr long limit = 2 * (sizeof(struct dns_cache) + sizeof(struct dns_cache_data)) + 512;
	ASSERT_EQ(dns_cache_init(100, limit, nullptr), 0);
	Defer
	{
		dns_cache_destroy();
	};
	struct dns_cache_key oldest = {"oldest.test", DNS_T_A, "", 0};
	struct dns_cache_key refreshed = {"refreshed.test", DNS_T_A, "", 0};
	unsigned char small[16] = {}, large[640] = {};
	for (auto *key : {&oldest, &refreshed}) {
		ASSERT_EQ(dns_cache_insert(key, DNS_RC_NOERROR, 60, -1, 60, dns_cache_new_data_packet(small, sizeof(small))),
				  0);
	}
	ASSERT_EQ(
		dns_cache_replace(&refreshed, DNS_RC_NOERROR, 60, -1, 60, 1, dns_cache_new_data_packet(large, sizeof(large))),
		0);
	EXPECT_EQ(dns_cache_total_num(), 1);
	EXPECT_EQ(dns_cache_total_memsize(), sizeof(struct dns_cache) + sizeof(struct dns_cache_data) + sizeof(large));
	auto *entry = dns_cache_lookup(&refreshed);
	ASSERT_NE(entry, nullptr);
	dns_cache_release(entry);
}


TEST_F(Cache, ShutdownWaitsForCheckpointWithinItsDeadline)
{
	for (bool expired : {false, true}) {
		smartdns::TempFile marker;
		ASSERT_TRUE(marker.Write(""));
		const auto path = marker.GetPath();
		ASSERT_EQ(unlink(path.c_str()), 0);
		pid_t writer = fork();
		ASSERT_GE(writer, 0);
		if (writer == 0) {
			usleep(300000);
			int fd = open(path.c_str(), O_WRONLY | O_CREAT, 0600);
			_exit(fd < 0 ? EXIT_FAILURE : EXIT_SUCCESS);
		}
		::server.cache_save_pid = writer;
		::server.cache_save_time = time(nullptr) - (expired ? 31 : 0);
		_dns_server_cache_wait_checkpoint();
		EXPECT_EQ(::server.cache_save_pid, 0);
		EXPECT_EQ(access(path.c_str(), F_OK) == 0, !expired);
		EXPECT_EQ(waitpid(writer, nullptr, WNOHANG), -1);
		EXPECT_EQ(errno, ECHILD);
	}
}

TEST_F(Cache, CheckpointPreservesFileMode)
{
	smartdns::TempFile snapshot;
	ASSERT_TRUE(snapshot.Write(""));
	ASSERT_EQ(chmod(snapshot.GetPath().c_str(), 0600), 0);
	ASSERT_EQ(dns_cache_init(100, 0, nullptr), 0);
	Defer { dns_cache_destroy(); };
	struct stat before = {};
	ASSERT_EQ(stat(snapshot.GetPath().c_str(), &before), 0);
	ASSERT_EQ(dns_cache_save(snapshot.GetPath().c_str(), 0), 0);
	struct stat info = {};
	ASSERT_EQ(stat(snapshot.GetPath().c_str(), &info), 0);
	EXPECT_EQ(info.st_mode & 0777, 0600);
	EXPECT_NE(info.st_ino, before.st_ino);
}

static thread_local pid_t stuck_checkpoint;
static thread_local bool tried_blocking_wait;

extern "C" pid_t __real_waitpid(pid_t, int *, int);
extern "C" pid_t __wrap_waitpid(pid_t pid, int *status, int options)
{
	if (stuck_checkpoint > 0 && pid == stuck_checkpoint) {
		tried_blocking_wait |= (options & WNOHANG) == 0;
		return 0;
	}
	return __real_waitpid(pid, status, options);
}

TEST_F(Cache, ExpiredCheckpointNeverUsesBlockingWait)
{
	pid_t writer = fork();
	ASSERT_GE(writer, 0);
	if (writer == 0) {
		pause();
		_exit(0);
	}
	Defer
	{
		kill(writer, SIGKILL);
		__real_waitpid(writer, nullptr, 0);
		::server.cache_save_pid = 0;
	};
	::server.cache_save_pid = writer;
	::server.cache_save_time = time(nullptr) - 31;
	tried_blocking_wait = false;
	stuck_checkpoint = writer;
	auto start = std::chrono::steady_clock::now();
	_dns_server_cache_wait_checkpoint();
	stuck_checkpoint = 0;
	EXPECT_FALSE(tried_blocking_wait);
	EXPECT_EQ(::server.cache_save_pid, writer);
	EXPECT_LT(std::chrono::steady_clock::now() - start, std::chrono::seconds(3));
}

static thread_local const char *no_temp_file_in;
extern "C" int __real_mkstemp(char *);
extern "C" int __wrap_mkstemp(char *path)
{
	if (no_temp_file_in && strncmp(path, no_temp_file_in, strlen(no_temp_file_in)) == 0) {
		/* The isolated suite has CAP_DAC_OVERRIDE in its user namespace. */
		errno = EACCES;
		return -1;
	}
	return __real_mkstemp(path);
}

TEST_F(Cache, CheckpointUpdatesWritableFileInReadOnlyDirectory)
{
	char directory[] = "/tmp/smartdns-cache-test.XXXXXX";
	ASSERT_NE(mkdtemp(directory), nullptr);
	std::string path = std::string(directory) + "/cache";
	Defer
	{
		chmod(directory, 0700);
		unlink(path.c_str());
		rmdir(directory);
	};
	int fd = open(path.c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0600);
	ASSERT_GE(fd, 0);
	ASSERT_EQ(close(fd), 0);
	struct stat before = {};
	ASSERT_EQ(stat(path.c_str(), &before), 0);
	ASSERT_EQ(chmod(directory, 0500), 0);

	ASSERT_EQ(dns_cache_init(100, 0, nullptr), 0);
	Defer
	{
		dns_cache_destroy();
	};
	no_temp_file_in = geteuid() == 0 ? directory : nullptr;
	int ret = dns_cache_save(path.c_str(), 0);
	no_temp_file_in = nullptr;
	ASSERT_EQ(ret, 0);
	struct stat after = {};
	ASSERT_EQ(stat(path.c_str(), &after), 0);
	EXPECT_EQ(after.st_ino, before.st_ino);
	EXPECT_EQ(after.st_mode & 0777, 0600);
	EXPECT_GT(after.st_size, 0);
	EXPECT_EQ(dns_cache_load(path.c_str()), 0);
}
