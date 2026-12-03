#include "gtest/gtest.h"
#include "include/utils.h"
#include "smartdns/proxy.h"

#include <arpa/inet.h>
#include <cstring>
#include <unistd.h>

TEST(UpstreamProxy, ConnectionKeepsEndpointAfterRemoval)
{
	int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
	ASSERT_GE(listener, 0);
	Defer { close(listener); };
	struct sockaddr_in address = {};
	address.sin_family = AF_INET;
	address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ASSERT_EQ(bind(listener, reinterpret_cast<struct sockaddr *>(&address), sizeof(address)), 0);
	ASSERT_EQ(listen(listener, 1), 0);
	socklen_t length = sizeof(address);
	ASSERT_EQ(getsockname(listener, reinterpret_cast<struct sockaddr *>(&address), &length), 0);

	ASSERT_EQ(proxy_init(), 0);
	Defer { proxy_exit(); };
	struct proxy_info info = {};
	info.type = PROXY_SOCKS5;
	info.port = ntohs(address.sin_port);
	strcpy(info.server, "127.0.0.1");
	ASSERT_EQ(proxy_add("ephemeral", &info), 0);
	auto *conn = proxy_conn_new("ephemeral", "127.0.0.1", 53, 0, 0);
	ASSERT_NE(conn, nullptr);
	Defer { proxy_conn_free(conn); };
	ASSERT_EQ(proxy_remove("ephemeral"), 0);
	EXPECT_EQ(proxy_conn_new("ephemeral", "127.0.0.1", 53, 0, 0), nullptr);
	EXPECT_EQ(proxy_conn_connect(conn), 0);
}
