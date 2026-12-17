#include "gtest/gtest.h"
#include "include/utils.h"
#include "smartdns/proxy.h"

#include <arpa/inet.h>
#include <cstring>
#include <sys/eventfd.h>
#include <unistd.h>

extern thread_local int (*override_socket)(int, int, int);
extern thread_local int (*override_connect)(int, const struct sockaddr *, socklen_t);
static constexpr uint16_t proxy_test_port = 12345;
static thread_local bool track_proxy_removal_free;
static thread_local bool freed_during_proxy_removal;

extern "C" void __real_free(void *);
extern "C" void __wrap_free(void *allocation)
{
	if (track_proxy_removal_free && allocation != nullptr) {
		freed_during_proxy_removal = true;
	}
	__real_free(allocation);
}

TEST(UpstreamProxy, ConnectionKeepsEndpointAfterRemoval)
{
	override_socket = [](int domain, int type, int) {
		EXPECT_EQ(domain, AF_INET);
		EXPECT_EQ(type, SOCK_STREAM | SOCK_CLOEXEC);
		return eventfd(0, EFD_CLOEXEC);
	};
	override_connect = [](int fd, const struct sockaddr *addr, socklen_t length) {
		EXPECT_GE(fd, 0);
		EXPECT_EQ(length, sizeof(struct sockaddr_in));
		EXPECT_EQ(addr->sa_family, AF_INET);
		auto *ipv4 = reinterpret_cast<const struct sockaddr_in *>(addr);
		EXPECT_EQ(ipv4->sin_addr.s_addr, htonl(INADDR_LOOPBACK));
		EXPECT_EQ(ntohs(ipv4->sin_port), proxy_test_port);
		return 0;
	};
	Defer
	{
		override_socket = nullptr;
		override_connect = nullptr;
	};

	ASSERT_EQ(proxy_init(), 0);
	Defer { proxy_exit(); };
	struct proxy_info info = {};
	info.type = PROXY_SOCKS5;
	info.port = proxy_test_port;
	strcpy(info.server, "127.0.0.1");
	ASSERT_EQ(proxy_add("ephemeral", &info), 0);
	auto *conn = proxy_conn_new("ephemeral", "127.0.0.1", 53, 0, 0);
	ASSERT_NE(conn, nullptr);
	Defer { proxy_conn_free(conn); };
	freed_during_proxy_removal = false;
	track_proxy_removal_free = true;
	int removed = proxy_remove("ephemeral");
	track_proxy_removal_free = false;
	ASSERT_EQ(removed, 0);
	ASSERT_FALSE(freed_during_proxy_removal);
	EXPECT_EQ(proxy_conn_new("ephemeral", "127.0.0.1", 53, 0, 0), nullptr);
	EXPECT_EQ(proxy_conn_connect(conn), 0);
}
