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
#include "gtest/gtest.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <sys/socket.h>

static bool cert_has_san(const char *path, int type, const char *value)
{
	BIO *bio = BIO_new_file(path, "r");
	if (bio == nullptr) {
		return false;
	}

	X509 *cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
	BIO_free(bio);
	if (cert == nullptr) {
		return false;
	}

	GENERAL_NAMES *names = (GENERAL_NAMES *)X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr);
	bool found = false;
	if (names != nullptr) {
		for (int i = 0; i < sk_GENERAL_NAME_num(names) && !found; i++) {
			const GENERAL_NAME *name = sk_GENERAL_NAME_value(names, i);
			if (name->type != type) {
				continue;
			}

			if (type == GEN_DNS) {
				const ASN1_IA5STRING *dns = name->d.dNSName;
				found = ASN1_STRING_length(dns) == (int)strlen(value) &&
						memcmp(ASN1_STRING_get0_data(dns), value, strlen(value)) == 0;
			} else if (type == GEN_IPADD) {
				unsigned char addr[16] = {0};
				int addr_len = inet_pton(AF_INET, value, addr) == 1 ? 4 : inet_pton(AF_INET6, value, addr) == 1 ? 16 : 0;
				const ASN1_OCTET_STRING *ip = name->d.iPAddress;
				found = addr_len > 0 && ASN1_STRING_length(ip) == addr_len &&
						memcmp(ASN1_STRING_get0_data(ip), addr, addr_len) == 0;
			}
		}
		GENERAL_NAMES_free(names);
	}

	X509_free(cert);
	return found;
}

TEST(Bind, tls)
{
	Defer
	{
		unlink("/tmp/smartdns-cert.pem");
		unlink("/tmp/smartdns-key.pem");
	};

	smartdns::Server server_wrap;
	smartdns::Server server;

	server.Start(R"""(bind [::]:61053
server-tls 127.0.0.1:60053 -no-check-certificate
)""");
	server_wrap.Start(R"""(bind-tls [::]:60053
address /example.com/1.2.3.4
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("example.com", 61053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST(Bind, https)
{
	Defer
	{
		unlink("/tmp/smartdns-cert.pem");
		unlink("/tmp/smartdns-key.pem");
	};

	smartdns::Server server_wrap;
	smartdns::Server server;

	server.Start(R"""(bind [::]:61053
server https://127.0.0.1:60053 -no-check-certificate
)""");
	server_wrap.Start(R"""(bind-https [::]:60053
address /example.com/1.2.3.4
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("example.com", 61053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST(Bind, tls_invalid_ca_file_fail_closed)
{
	Defer
	{
		unlink("/tmp/smartdns-cert.pem");
		unlink("/tmp/smartdns-key.pem");
	};

	smartdns::Server server_wrap;
	smartdns::Server server;

	ASSERT_TRUE(server_wrap.Start(R"""(
bind-tls [::]:60053
address /example.com/1.2.3.4
)"""));
	if (server.Start(R"""(
bind [::]:61053
ca-file /nonexistent/smartdns-test-ca.pem
server-tls 127.0.0.1:60053
)""") == false) {
		return;
	}

	smartdns::Client client;
	ASSERT_FALSE(client.Query("example.com +time=1", 61053));
}

TEST(Bind, cert_auto_generate_explicit_path)
{
	const char *cert = "/tmp/smartdns-bind-auto-cert.pem";
	const char *key = "/tmp/smartdns-bind-auto-key.pem";
	const char *root_key = "/tmp/smartdns-bind-auto-root-key.pem";

	Defer
	{
		unlink(cert);
		unlink(key);
		unlink(root_key);
	};

	unlink(cert);
	unlink(key);
	unlink(root_key);

	smartdns::Server server;
	ASSERT_TRUE(server.Start(R"""(
bind-cert-generate yes
bind-cert-san router.lan 192.168.1.1
bind-cert-file /tmp/smartdns-bind-auto-cert.pem
bind-cert-key-file /tmp/smartdns-bind-auto-key.pem
bind-cert-root-key-file /tmp/smartdns-bind-auto-root-key.pem
bind-tls [::]:60053
)"""));

	EXPECT_EQ(access(cert, F_OK), 0);
	EXPECT_EQ(access(key, F_OK), 0);
	EXPECT_EQ(access(root_key, F_OK), 0);
	EXPECT_TRUE(cert_has_san(cert, GEN_DNS, "router.lan"));
	EXPECT_TRUE(cert_has_san(cert, GEN_IPADD, "192.168.1.1"));
}

TEST(Bind, cert_explicit_path_without_auto_generate_skips_generation)
{
	const char *cert = "/tmp/smartdns-bind-manual-cert.pem";
	const char *key = "/tmp/smartdns-bind-manual-key.pem";

	Defer
	{
		unlink(cert);
		unlink(key);
	};

	unlink(cert);
	unlink(key);

	smartdns::Server server;
	ASSERT_TRUE(server.Start(R"""(
bind-cert-file /tmp/smartdns-bind-manual-cert.pem
bind-cert-key-file /tmp/smartdns-bind-manual-key.pem
bind-tls [::]:60053
)"""));
	EXPECT_NE(access(cert, F_OK), 0);
	EXPECT_NE(access(key, F_OK), 0);
}

TEST(Bind, udp_tcp)
{
	smartdns::MockServer server_upstream;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		unsigned char addr[4] = {1, 2, 3, 4};
		dns_add_A(request->response_packet, DNS_RRS_AN, request->domain.c_str(), 611, addr);
		request->response_packet->head.rcode = DNS_RC_NOERROR;
		return smartdns::SERVER_REQUEST_OK;
	});

	server.Start(R"""(
bind [::]:60053
bind-tcp [::]:60053
server 127.0.0.1:61053
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com +tcp", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 3);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");

	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_GE(client.GetAnswer()[0].GetTTL(), 609);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST(Bind, self)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:62053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4");
			return smartdns::SERVER_REQUEST_OK;
		}
		return smartdns::SERVER_REQUEST_SOA;
	});

	server.Start(R"""(
bind [::]:60053 -group self
server 127.0.0.1:61053 -group self
bind [::]:61053 -group upstream  
server 127.0.0.1:62053 -group upstream
)""");
	smartdns::Client client;

	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_LT(client.GetQueryTime(), 100);
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 3);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST(Bind, nocache)
{
	smartdns::MockServer server_upstream;
	smartdns::MockServer server_upstream2;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		unsigned char addr[4] = {1, 2, 3, 4};
		usleep(15 * 1000);
		dns_add_A(request->response_packet, DNS_RRS_AN, request->domain.c_str(), 611, addr);
		request->response_packet->head.rcode = DNS_RC_NOERROR;
		return smartdns::SERVER_REQUEST_OK;
	});

	server.Start(R"""(
bind [::]:60053 --no-cache
bind-tcp [::]:60053
server 127.0.0.1:61053
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 611);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");

	ASSERT_TRUE(client.Query("a.com", 60053));
	EXPECT_GT(client.GetQueryTime(), 10);
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 611);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST(Bind, device)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:62053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4");
			return smartdns::SERVER_REQUEST_OK;
		}
		return smartdns::SERVER_REQUEST_SOA;
	});

	server.Start(R"""(
bind [::]:60053@lo
server 127.0.0.1:62053
)""");
	smartdns::Client client;

	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_LT(client.GetQueryTime(), 100);
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 3);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST(Bind, malformed_packet)
{
	smartdns::MockServer server_upstream;
	smartdns::Server server;

	server_upstream.Start("udp://0.0.0.0:62053", [](struct smartdns::ServerRequestContext *request) {
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4");
			return smartdns::SERVER_REQUEST_OK;
		}
		return smartdns::SERVER_REQUEST_SOA;
	});

	server.Start(R"""(
bind [::]:60053@lo
server 127.0.0.1:62053
log-level info
)""");

	int sockfd = socket(AF_INET, SOCK_DGRAM, 0);
	ASSERT_NE(sockfd, -1);
	Defer
	{
		close(sockfd);
	};

	struct sockaddr_in server_addr;
	server_addr.sin_family = AF_INET;
	server_addr.sin_port = htons(60053);
	server_addr.sin_addr.s_addr = inet_addr("127.0.0.1");

	for (int i = 0; i < 100000; i++) {
		char buf[4096];
		int len = random() % 4096;
		if (len <= 0) {
			len = 1;
		}

		RAND_bytes((unsigned char *)buf, len);
		sendto(sockfd, buf, len, 0, (struct sockaddr *)&server_addr, sizeof(server_addr));
	}

	smartdns::Client client;

	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_LT(client.GetQueryTime(), 100);
	EXPECT_EQ(client.GetAnswer()[0].GetTTL(), 3);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}

TEST(Bind, group)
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

	server.Start(R"""(bind [::]:60053
bind [::]:60153 -group g1
bind [::]:60253 -group g2
server 127.0.0.1:61053
server 127.0.0.1:62053 -group g1 -exclude-default-group
server 127.0.0.1:63053 -group g2 -exclude-default-group
)""");
	smartdns::Client client;
	ASSERT_TRUE(client.Query("a.com", 60053));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "9.10.11.12");

	ASSERT_TRUE(client.Query("a.com", 60153));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");

	ASSERT_TRUE(client.Query("a.com", 60253));
	std::cout << client.GetResult() << std::endl;
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	EXPECT_EQ(client.GetAnswer()[0].GetName(), "a.com");
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "5.6.7.8");
}

TEST(Bind, Get)
{
    smartdns::Server server;

	int ret = system("which curl > /dev/null 2>&1");
	if (ret != 0) {
		GTEST_SKIP() << "curl not found, skip test";
	}

    // Start server with bind-https and logging to file
    server.Start(R"""(bind-https [::]:60053 -alpn h2
address /example.com/1.2.3.4
log-level debug
)""");

    // Send GET request using curl
    std::string cmd = "curl -k --http2 'https://127.0.0.1:60053/dns-query?dns=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE=' > /dev/null 2>&1";
    ret = system(cmd.c_str());
    ASSERT_EQ(ret, 0);
}

TEST(Bind, tls_session_resumption)
{
	Defer
	{
		unlink("/tmp/smartdns-cert.pem");
		unlink("/tmp/smartdns-key.pem");
	};

	smartdns::Server server;
	ASSERT_TRUE(server.Start(R"""(bind-tls [::]:60053
address /example.com/1.2.3.4
log-level error
)"""));
	usleep(100000);

	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
	ASSERT_NE(ctx, nullptr);
	SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
	SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
	SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT);

	auto connect_tcp = []() -> int {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0) {
			return -1;
		}
		struct sockaddr_in sa = {};
		sa.sin_family = AF_INET;
		sa.sin_port = htons(60053);
		inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
		if (connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
			close(fd);
			return -1;
		}
		return fd;
	};

	int fd1 = connect_tcp();
	ASSERT_GE(fd1, 0);
	SSL *ssl1 = SSL_new(ctx);
	ASSERT_NE(ssl1, nullptr);
	SSL_set_fd(ssl1, fd1);
	ASSERT_EQ(SSL_connect(ssl1), 1);
	SSL_SESSION *sess = SSL_get1_session(ssl1);
	ASSERT_NE(sess, nullptr);
	SSL_shutdown(ssl1);
	SSL_free(ssl1);
	close(fd1);

	int fd2 = connect_tcp();
	ASSERT_GE(fd2, 0);
	SSL *ssl2 = SSL_new(ctx);
	ASSERT_NE(ssl2, nullptr);
	SSL_set_fd(ssl2, fd2);
	ASSERT_EQ(SSL_set_session(ssl2, sess), 1);
	ASSERT_EQ(SSL_connect(ssl2), 1);
	EXPECT_EQ(SSL_session_reused(ssl2), 1);

	SSL_shutdown(ssl2);
	SSL_free(ssl2);
	close(fd2);
	SSL_SESSION_free(sess);
	SSL_CTX_free(ctx);
}

TEST(Bind, tls_inflight_handshake_limit)
{
	Defer
	{
		unlink("/tmp/smartdns-cert.pem");
		unlink("/tmp/smartdns-key.pem");
	};

	smartdns::Server server;
	ASSERT_TRUE(server.Start(R"""(bind [::]:60053
bind-tls [::]:60053
address /example.com/1.2.3.4
log-level error
)"""));
	usleep(100000);

	auto connect_tcp = [](const char *source) -> int {
		int fd = socket(AF_INET, SOCK_STREAM, 0);
		if (fd < 0) {
			return -1;
		}
		struct sockaddr_in local = {};
		local.sin_family = AF_INET;
		inet_pton(AF_INET, source, &local.sin_addr);
		struct sockaddr_in sa = {};
		sa.sin_family = AF_INET;
		sa.sin_port = htons(60053);
		inet_pton(AF_INET, "127.0.0.1", &sa.sin_addr);
		if (bind(fd, (struct sockaddr *)&local, sizeof(local)) != 0 ||
			connect(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
			close(fd);
			return -1;
		}
		return fd;
	};

	std::vector<int> fds;
	for (int i = 0; i < 128; i++) {
		int fd = connect_tcp("127.0.0.1");
		ASSERT_GE(fd, 0);
		fds.push_back(fd);
	}
	usleep(50000);

	/* 129th connection should be rejected immediately by server */
	int extra_fd = connect_tcp("127.0.0.1");
	ASSERT_GE(extra_fd, 0);
	struct pollfd pfd = {extra_fd, POLLIN, 0};
	ASSERT_GT(poll(&pfd, 1, 1000), 0);
	char buf[16];
	EXPECT_EQ(recv(extra_fd, buf, sizeof(buf), 0), 0);
	close(extra_fd);

	/* Another client is not affected by the handshakes the first one holds */
	signal(SIGPIPE, SIG_IGN);
	SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
	ASSERT_NE(ctx, nullptr);
	int other_fd = connect_tcp("127.0.0.2");
	ASSERT_GE(other_fd, 0);
	SSL *other_ssl = SSL_new(ctx);
	ASSERT_NE(other_ssl, nullptr);
	SSL_set_fd(other_ssl, other_fd);
	EXPECT_EQ(SSL_connect(other_ssl), 1);
	SSL_shutdown(other_ssl);
	SSL_free(other_ssl);
	close(other_fd);

	/* UDP 60053 still responds normally */
	smartdns::Client client;
	ASSERT_TRUE(client.Query("example.com", 60053));
	EXPECT_EQ(client.GetStatus(), "NOERROR");
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");

	/* Release held handshakes and verify TLS accepts new connections again */
	for (int fd : fds) {
		close(fd);
	}
	usleep(50000);

	int ok_fd = connect_tcp("127.0.0.1");
	ASSERT_GE(ok_fd, 0);
	SSL *ssl = SSL_new(ctx);
	ASSERT_NE(ssl, nullptr);
	SSL_set_fd(ssl, ok_fd);
	EXPECT_EQ(SSL_connect(ssl), 1);
	SSL_shutdown(ssl);
	SSL_free(ssl);
	close(ok_fd);
	SSL_CTX_free(ctx);
}
