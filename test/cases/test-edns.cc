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
#include "smartdns/util.h"
#include "gtest/gtest.h"
#include <arpa/inet.h>
#include <atomic>
#include <fstream>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "dns_client/packet.h"

class EDNS : public ::testing::Test
{
  protected:
	virtual void SetUp() {}
	virtual void TearDown() {}
};

TEST_F(EDNS, client)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;
	struct dns_opt_ecs ecs;

	server_upstream.Start("udp://0.0.0.0:61053", [&](struct smartdns::ServerRequestContext *request) {
		int rr_count = 0;
		int i = 0;
		int ret = 0;
		struct dns_rrs *rrs = NULL;
		rrs = dns_get_rrs_start(request->packet, DNS_RRS_OPT, &rr_count);
		if (rr_count > 0) {
			for (i = 0; i < rr_count && rrs; i++, rrs = dns_get_rrs_next(request->packet, rrs)) {
				switch (rrs->type) {
				case DNS_OPT_T_ECS: {
					memset(&ecs, 0, sizeof(ecs));
					ret = dns_get_OPT_ECS(rrs, &ecs);
					if (ret != 0) {
						continue;
					}

					dns_add_OPT_ECS(request->response_packet, &ecs);

				} break;
				default:
					break;
				}
			}
		}
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 700);
			return smartdns::SERVER_REQUEST_OK;
		} else if (request->qtype == DNS_T_AAAA) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "64:ff9b::102:304", 700);
			return smartdns::SERVER_REQUEST_OK;
		}

		return smartdns::SERVER_REQUEST_SOA;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053 
speed-check-mode none
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com A +subnet=2.2.2.2/24", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	ASSERT_EQ(client.GetOpt().size(), 2);
	EXPECT_EQ(client.GetOpt()[1], "CLIENT-SUBNET: 2.2.2.0/24/0");
	EXPECT_EQ(ecs.family, 1);
	EXPECT_EQ(ecs.source_prefix, 24);
	EXPECT_EQ(ecs.scope_prefix, 0);
	unsigned char edns_addr[4] = {2, 2, 2, 0};
	EXPECT_EQ(memcmp(ecs.addr, &edns_addr, 4), 0);
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 700);
	EXPECT_EQ(client.GetAnswer()[0].GetType(), "A");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(EDNS, keepalive_only_repack_preserves_query_ecs)
{
	struct dns_server_info upstream = {};
	upstream.flags.tcp_keepalive = 42;
	struct dns_query_struct query = {};
	safe_strncpy(query.domain, "a.com", sizeof(query.domain));
	query.qtype = DNS_T_A;
	query.ecs.enable = true;
	query.ecs.ecs.family = 1;
	query.ecs.ecs.source_prefix = 24;
	const unsigned char address[] = {192, 0, 2, 0};
	memcpy(query.ecs.ecs.addr, address, sizeof(address));

	unsigned char packet_buffer[DNS_PACKSIZE];
	auto *packet = reinterpret_cast<struct dns_packet *>(packet_buffer);
	struct dns_head head = {};
	ASSERT_EQ(dns_packet_init(packet, sizeof(packet_buffer), &head), 0);
	ASSERT_EQ(dns_add_domain(packet, query.domain, query.qtype, DNS_C_IN), 0);
	dns_set_OPT_payload_size(packet, DNS_IN_PACKSIZE);
	ASSERT_EQ(dns_add_OPT_ECS(packet, &query.ecs.ecs), 0);
	unsigned char default_packet[DNS_IN_PACKSIZE];
	int default_len = dns_encode(default_packet, sizeof(default_packet), packet);
	ASSERT_GT(default_len, 0);

	unsigned char repacked[DNS_IN_PACKSIZE];
	void *data = nullptr;
	int len = 0;
	ASSERT_EQ(_dns_client_setup_server_packet(&upstream, &query, default_packet, default_len, repacked, &data, &len),
			  0);
	ASSERT_EQ(data, repacked);
	ASSERT_EQ(dns_decode(packet, sizeof(packet_buffer), repacked, len), 0);

	int count = 0;
	struct dns_rrs *rrs = dns_get_rrs_start(packet, DNS_RRS_OPT, &count);
	ASSERT_EQ(count, 2);
	ASSERT_NE(rrs, nullptr);
	ASSERT_EQ(rrs->type, DNS_OPT_T_TCP_KEEPALIVE);
	unsigned short timeout = 0;
	EXPECT_EQ(dns_get_OPT_TCP_KEEPALIVE(rrs, &timeout), 0);
	EXPECT_EQ(timeout, 42);

	rrs = dns_get_rrs_next(packet, rrs);
	ASSERT_NE(rrs, nullptr);
	ASSERT_EQ(rrs->type, DNS_OPT_T_ECS);
	struct dns_opt_ecs ecs = {};
	ASSERT_EQ(dns_get_OPT_ECS(rrs, &ecs), 0);
	EXPECT_EQ(ecs.family, 1);
	EXPECT_EQ(ecs.source_prefix, 24);
	EXPECT_EQ(memcmp(ecs.addr, address, sizeof(address)), 0);
}

TEST_F(EDNS, server)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;
	struct dns_opt_ecs ecs;

	server_upstream.Start("udp://0.0.0.0:61053", [&](struct smartdns::ServerRequestContext *request) {
		int rr_count = 0;
		int i = 0;
		int ret = 0;
		struct dns_rrs *rrs = NULL;
		rrs = dns_get_rrs_start(request->packet, DNS_RRS_OPT, &rr_count);
		if (rr_count > 0) {
			for (i = 0; i < rr_count && rrs; i++, rrs = dns_get_rrs_next(request->packet, rrs)) {
				switch (rrs->type) {
				case DNS_OPT_T_ECS: {
					memset(&ecs, 0, sizeof(ecs));
					ret = dns_get_OPT_ECS(rrs, &ecs);
					if (ret != 0) {
						continue;
					}

					dns_add_OPT_ECS(request->response_packet, &ecs);

				} break;
				default:
					break;
				}
			}
		}
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 700);
			return smartdns::SERVER_REQUEST_OK;
		} else if (request->qtype == DNS_T_AAAA) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "64:ff9b::102:304", 700);
			return smartdns::SERVER_REQUEST_OK;
		}

		return smartdns::SERVER_REQUEST_SOA;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053 -subnet=2.2.2.0/24
speed-check-mode none
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com A", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(ecs.family, 1);
	EXPECT_EQ(ecs.source_prefix, 24);
	EXPECT_EQ(ecs.scope_prefix, 0);
	unsigned char edns_addr[4] = {2, 2, 2, 0};
	EXPECT_EQ(memcmp(ecs.addr, &edns_addr, 4), 0);
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 700);
	EXPECT_EQ(client.GetAnswer()[0].GetType(), "A");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(EDNS, server_v6)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;
	struct dns_opt_ecs ecs;

	server_upstream.Start("udp://0.0.0.0:61053", [&](struct smartdns::ServerRequestContext *request) {
		int rr_count = 0;
		int i = 0;
		int ret = 0;
		struct dns_rrs *rrs = NULL;
		rrs = dns_get_rrs_start(request->packet, DNS_RRS_OPT, &rr_count);
		if (rr_count > 0) {
			for (i = 0; i < rr_count && rrs; i++, rrs = dns_get_rrs_next(request->packet, rrs)) {
				switch (rrs->type) {
				case DNS_OPT_T_ECS: {
					memset(&ecs, 0, sizeof(ecs));
					ret = dns_get_OPT_ECS(rrs, &ecs);
					if (ret != 0) {
						continue;
					}

					dns_add_OPT_ECS(request->response_packet, &ecs);

				} break;
				default:
					break;
				}
			}
		}
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 700);
			return smartdns::SERVER_REQUEST_OK;
		} else if (request->qtype == DNS_T_AAAA) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "64:ff9b::102:304", 700);
			return smartdns::SERVER_REQUEST_OK;
		}

		return smartdns::SERVER_REQUEST_SOA;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053 -subnet=64:ff9b::/96
speed-check-mode none
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com A", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(ecs.family, 2);
	EXPECT_EQ(ecs.source_prefix, 96);
	EXPECT_EQ(ecs.scope_prefix, 0);
	unsigned char edns_addr[16] = {00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
	EXPECT_EQ(memcmp(ecs.addr, &edns_addr, 16), 0);
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 700);
	EXPECT_EQ(client.GetAnswer()[0].GetType(), "A");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(EDNS, edns_client_subnet)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;
	struct dns_opt_ecs ecs;

	server_upstream.Start("udp://0.0.0.0:61053", [&](struct smartdns::ServerRequestContext *request) {
		int rr_count = 0;
		int i = 0;
		int ret = 0;
		struct dns_rrs *rrs = NULL;
		rrs = dns_get_rrs_start(request->packet, DNS_RRS_OPT, &rr_count);
		if (rr_count > 0) {
			for (i = 0; i < rr_count && rrs; i++, rrs = dns_get_rrs_next(request->packet, rrs)) {
				switch (rrs->type) {
				case DNS_OPT_T_ECS: {
					memset(&ecs, 0, sizeof(ecs));
					ret = dns_get_OPT_ECS(rrs, &ecs);
					if (ret != 0) {
						continue;
					}

					dns_add_OPT_ECS(request->response_packet, &ecs);

				} break;
				default:
					break;
				}
			}
		}
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 700);
			return smartdns::SERVER_REQUEST_OK;
		} else if (request->qtype == DNS_T_AAAA) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "64:ff9b::102:304", 700);
			return smartdns::SERVER_REQUEST_OK;
		}

		return smartdns::SERVER_REQUEST_SOA;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053 
speed-check-mode none
edns-client-subnet 2.2.2.2/24
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com A", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(ecs.family, 1);
	EXPECT_EQ(ecs.source_prefix, 24);
	EXPECT_EQ(ecs.scope_prefix, 0);
	unsigned char edns_addr[4] = {2, 2, 2, 0};
	EXPECT_EQ(memcmp(ecs.addr, &edns_addr, 4), 0);
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 700);
	EXPECT_EQ(client.GetAnswer()[0].GetType(), "A");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(EDNS, edns_client_subnet_v6)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;
	struct dns_opt_ecs ecs;

	server_upstream.Start("udp://0.0.0.0:61053", [&](struct smartdns::ServerRequestContext *request) {
		int rr_count = 0;
		int i = 0;
		int ret = 0;
		struct dns_rrs *rrs = NULL;
		rrs = dns_get_rrs_start(request->packet, DNS_RRS_OPT, &rr_count);
		if (rr_count > 0) {
			for (i = 0; i < rr_count && rrs; i++, rrs = dns_get_rrs_next(request->packet, rrs)) {
				switch (rrs->type) {
				case DNS_OPT_T_ECS: {
					memset(&ecs, 0, sizeof(ecs));
					ret = dns_get_OPT_ECS(rrs, &ecs);
					if (ret != 0) {
						continue;
					}

					dns_add_OPT_ECS(request->response_packet, &ecs);

				} break;
				default:
					break;
				}
			}
		}
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 700);
			return smartdns::SERVER_REQUEST_OK;
		} else if (request->qtype == DNS_T_AAAA) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "64:ff9b::102:304", 700);
			return smartdns::SERVER_REQUEST_OK;
		}

		return smartdns::SERVER_REQUEST_SOA;
	});

	server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053 
speed-check-mode none
edns-client-subnet 64:ff9b::/96
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com A", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(ecs.family, 2);
	EXPECT_EQ(ecs.source_prefix, 96);
	EXPECT_EQ(ecs.scope_prefix, 0);
	unsigned char edns_addr[16] = {00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
	EXPECT_EQ(memcmp(ecs.addr, &edns_addr, 16), 0);
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 700);
	EXPECT_EQ(client.GetAnswer()[0].GetType(), "A");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST_F(EDNS, tcp_keepalive_capped_by_idle_time)
{
	smartdns::Server server;
	ASSERT_TRUE(server.Start(R"""(bind-tcp [::]:60053
address /a.com/1.2.3.4
tcp-idle-time 2
log-level error
)"""));
	usleep(100000);

	int fd = socket(AF_INET, SOCK_STREAM, 0);
	ASSERT_GE(fd, 0);
	struct sockaddr_in sa = {};
	sa.sin_family = AF_INET;
	sa.sin_port = htons(60053);
	ASSERT_EQ(inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr), 1);
	ASSERT_EQ(connect(fd, (struct sockaddr *)&sa, sizeof(sa)), 0);

	unsigned char packet_buff[DNS_PACKSIZE];
	struct dns_packet *packet = (struct dns_packet *)packet_buff;
	struct dns_head head = {};
	head.id = 0x1234;
	head.qr = DNS_QR_QUERY;
	head.opcode = DNS_OP_QUERY;
	head.rd = 1;
	ASSERT_EQ(dns_packet_init(packet, sizeof(packet_buff), &head), 0);
	ASSERT_EQ(dns_add_domain(packet, "a.com", DNS_T_A, DNS_C_IN), 0);
	ASSERT_EQ(dns_add_OPT_TCP_KEEPALIVE(packet, 65535), 0);

	unsigned char wire[DNS_PACKSIZE + 2];
	int encoded_len = dns_encode(wire + 2, DNS_PACKSIZE, packet);
	ASSERT_GT(encoded_len, 0);
	wire[0] = (encoded_len >> 8) & 0xff;
	wire[1] = encoded_len & 0xff;
	ASSERT_EQ(send(fd, wire, 2 + encoded_len, 0), 2 + encoded_len);

	/* Read DNS TCP response */
	struct pollfd pfd = {fd, POLLIN, 0};
	ASSERT_GT(poll(&pfd, 1, 2000), 0);
	unsigned char resp[512];
	ssize_t resp_len = recv(fd, resp, sizeof(resp), 0);
	ASSERT_GT(resp_len, 2);

	unsigned char resp_pkt_buf[DNS_PACKSIZE];
	struct dns_packet *resp_pkt = (struct dns_packet *)resp_pkt_buf;
	ASSERT_EQ(dns_decode(resp_pkt, sizeof(resp_pkt_buf), resp + 2, resp_len - 2), 0);
	int rr_count = 0;
	int found_keepalive = 0;
	unsigned short keepalive_val = 0;
	for (struct dns_rrs *rrs = dns_get_rrs_start(resp_pkt, DNS_RRS_OPT, &rr_count);
		 rrs != NULL && rr_count > 0; rrs = dns_get_rrs_next(resp_pkt, rrs), rr_count--) {
		if (rrs->type == DNS_OPT_T_TCP_KEEPALIVE) {
			ASSERT_EQ(dns_get_OPT_TCP_KEEPALIVE(rrs, &keepalive_val), 0);
			found_keepalive = 1;
		}
	}
	EXPECT_EQ(found_keepalive, 1);
	EXPECT_EQ(keepalive_val, 20);

	/* Server must still close the idle connection around tcp-idle-time (2s), not 6553s */
	ASSERT_GT(poll(&pfd, 1, 4000), 0);
	EXPECT_EQ(recv(fd, resp, sizeof(resp), 0), 0);
	close(fd);
}

TEST_F(EDNS, tcp_keepalive_zero_req_and_udp_ignored)
{
	smartdns::Server server;
	ASSERT_TRUE(server.Start(R"""(bind [::]:60053
bind-tcp [::]:60053
address /a.com/1.2.3.4
tcp-idle-time 2
log-level error
)"""));
	usleep(100000);

	/* 1. TCP request with length=0 keepalive option (timeout=0) should reply with server timeout (20 = 2s) */
	int tcp_fd = socket(AF_INET, SOCK_STREAM, 0);
	ASSERT_GE(tcp_fd, 0);
	struct sockaddr_in sa = {};
	sa.sin_family = AF_INET;
	sa.sin_port = htons(60053);
	ASSERT_EQ(inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr), 1);
	ASSERT_EQ(connect(tcp_fd, (struct sockaddr *)&sa, sizeof(sa)), 0);

	unsigned char packet_buff[DNS_PACKSIZE];
	struct dns_packet *packet = (struct dns_packet *)packet_buff;
	struct dns_head head = {};
	head.id = 0x2234;
	head.qr = DNS_QR_QUERY;
	head.opcode = DNS_OP_QUERY;
	head.rd = 1;
	ASSERT_EQ(dns_packet_init(packet, sizeof(packet_buff), &head), 0);
	ASSERT_EQ(dns_add_domain(packet, "a.com", DNS_T_A, DNS_C_IN), 0);
	ASSERT_EQ(dns_add_OPT_TCP_KEEPALIVE(packet, 0), 0);

	unsigned char wire[DNS_PACKSIZE + 2];
	int encoded_len = dns_encode(wire + 2, DNS_PACKSIZE, packet);
	ASSERT_GT(encoded_len, 0);
	wire[0] = (encoded_len >> 8) & 0xff;
	wire[1] = encoded_len & 0xff;
	ASSERT_EQ(send(tcp_fd, wire, 2 + encoded_len, 0), 2 + encoded_len);

	struct pollfd pfd = {tcp_fd, POLLIN, 0};
	ASSERT_GT(poll(&pfd, 1, 2000), 0);
	unsigned char resp[512];
	ssize_t resp_len = recv(tcp_fd, resp, sizeof(resp), 0);
	ASSERT_GT(resp_len, 2);

	unsigned char resp_pkt_buf[DNS_PACKSIZE];
	struct dns_packet *resp_pkt = (struct dns_packet *)resp_pkt_buf;
	ASSERT_EQ(dns_decode(resp_pkt, sizeof(resp_pkt_buf), resp + 2, resp_len - 2), 0);
	int rr_count = 0;
	int found_keepalive = 0;
	unsigned short keepalive_val = 0;
	for (struct dns_rrs *rrs = dns_get_rrs_start(resp_pkt, DNS_RRS_OPT, &rr_count);
		 rrs != NULL && rr_count > 0; rrs = dns_get_rrs_next(resp_pkt, rrs), rr_count--) {
		if (rrs->type == DNS_OPT_T_TCP_KEEPALIVE) {
			ASSERT_EQ(dns_get_OPT_TCP_KEEPALIVE(rrs, &keepalive_val), 0);
			found_keepalive = 1;
		}
	}
	EXPECT_EQ(found_keepalive, 1);
	EXPECT_EQ(keepalive_val, 20);
	close(tcp_fd);

	/* 2. UDP request with keepalive option must be ignored (no keepalive option in reply) */
	int udp_fd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_GE(udp_fd, 0);
	ASSERT_EQ(sendto(udp_fd, wire + 2, encoded_len, 0, (struct sockaddr *)&sa, sizeof(sa)), encoded_len);

	struct pollfd udp_pfd = {udp_fd, POLLIN, 0};
	ASSERT_GT(poll(&udp_pfd, 1, 2000), 0);
	resp_len = recv(udp_fd, resp, sizeof(resp), 0);
	ASSERT_GT(resp_len, 0);
	ASSERT_EQ(dns_decode(resp_pkt, sizeof(resp_pkt_buf), resp, resp_len), 0);
	rr_count = 0;
	found_keepalive = 0;
	for (struct dns_rrs *rrs = dns_get_rrs_start(resp_pkt, DNS_RRS_OPT, &rr_count);
		 rrs != NULL && rr_count > 0; rrs = dns_get_rrs_next(resp_pkt, rrs), rr_count--) {
		if (rrs->type == DNS_OPT_T_TCP_KEEPALIVE) {
			found_keepalive = 1;
		}
	}
	EXPECT_EQ(found_keepalive, 0);
	close(udp_fd);
}

/* An answer cached for a TCP client that sent the option is given to UDP clients without it. */
TEST_F(EDNS, tcp_keepalive_is_not_cached)
{
	smartdns::MockServer upstream;
	std::atomic<int> queries{0};
	upstream.Start("udp://0.0.0.0:61053", [&](struct smartdns::ServerRequestContext *request) {
		if (request->qtype != DNS_T_A) {
			return smartdns::SERVER_REQUEST_SOA;
		}
		queries++;
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 600);
		return smartdns::SERVER_REQUEST_OK;
	});
	smartdns::Server server;
	ASSERT_TRUE(server.Start(R"""(bind [::]:60053
bind-tcp [::]:60053
server 127.0.0.1:61053
speed-check-mode none
cache-persist no
tcp-idle-time 2
)"""));

	struct sockaddr_in sa = {};
	sa.sin_family = AF_INET;
	sa.sin_port = htons(60053);
	ASSERT_EQ(inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr), 1);
	for (int type : {SOCK_STREAM, SOCK_DGRAM}) {
		int prefix = type == SOCK_STREAM ? 2 : 0;
		int fd = socket(AF_INET, type, 0);
		ASSERT_GE(fd, 0);
		ASSERT_EQ(connect(fd, (struct sockaddr *)&sa, sizeof(sa)), 0);

		unsigned char packet_buff[DNS_PACKSIZE];
		struct dns_packet *packet = (struct dns_packet *)packet_buff;
		struct dns_head head = {};
		head.id = 0x3234;
		head.qr = DNS_QR_QUERY;
		head.opcode = DNS_OP_QUERY;
		head.rd = 1;
		ASSERT_EQ(dns_packet_init(packet, sizeof(packet_buff), &head), 0);
		ASSERT_EQ(dns_add_domain(packet, "cached.example", DNS_T_A, DNS_C_IN), 0);
		ASSERT_EQ(dns_add_OPT_TCP_KEEPALIVE(packet, 0), 0);
		unsigned char wire[DNS_PACKSIZE + 2];
		int len = dns_encode(wire + 2, DNS_PACKSIZE, packet);
		ASSERT_GT(len, 0);
		wire[0] = len >> 8;
		wire[1] = len & 0xff;
		ASSERT_EQ(send(fd, wire + 2 - prefix, len + prefix, 0), len + prefix);

		struct pollfd pfd = {fd, POLLIN, 0};
		ASSERT_GT(poll(&pfd, 1, 3000), 0);
		len = recv(fd, wire, sizeof(wire), 0);
		close(fd);
		ASSERT_GT(len, prefix);
		ASSERT_EQ(dns_decode(packet, sizeof(packet_buff), wire + prefix, len - prefix), 0);
		int count = 0;
		dns_get_rrs_start(packet, DNS_RRS_AN, &count);
		EXPECT_EQ(count, 1);
		int found = 0;
		int options = 0;
		struct dns_rrs *rrs = dns_get_rrs_start(packet, DNS_RRS_OPT, &options);
		for (int i = 0; i < options && rrs != NULL; i++, rrs = dns_get_rrs_next(packet, rrs)) {
			found += rrs->type == DNS_OPT_T_TCP_KEEPALIVE;
		}
		EXPECT_EQ(found, type == SOCK_STREAM ? 1 : 0);
	}
	EXPECT_EQ(queries.load(), 1);
}
