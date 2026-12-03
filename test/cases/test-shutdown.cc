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
#include "gtest/gtest.h"
#include <future>
#include <string>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/wait.h>
#include <thread>
#include <vector>

#include "dns_server/connection.h"

extern thread_local void (*observe_mutex_lock)(pthread_mutex_t *);
static thread_local std::promise<void> *shutdown_lock_reached;

TEST(Shutdown, HoldsConnectionListLockBeforeRemovingListeners)
{
	ASSERT_EXIT(
		{
			int poll_fd = epoll_create1(EPOLL_CLOEXEC);
			int listener_fd = eventfd(0, EFD_CLOEXEC);
			if (poll_fd < 0 || listener_fd < 0) {
				_exit(2);
			}
			struct epoll_event event = {};
			event.events = EPOLLOUT;
			if (epoll_ctl(poll_fd, EPOLL_CTL_ADD, listener_fd, &event) != 0) {
				_exit(2);
			}
			struct dns_server_conn_head listener = {};
			_dns_server_conn_head_init(&listener, listener_fd, DNS_CONN_TYPE_UDP_SERVER);
			atomic_set(&listener.refcnt, 2);

			pthread_mutexattr_t attr;
			pthread_mutexattr_init(&attr);
			pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
			memset(&::server.conn_list_lock, 0, sizeof(::server.conn_list_lock));
			pthread_mutex_init(&::server.conn_list_lock, &attr);
			pthread_mutexattr_destroy(&attr);
			::server.epoll_fd = poll_fd;
			INIT_LIST_HEAD(&::server.conn_list);
			list_add(&listener.list, &::server.conn_list);
			pthread_mutex_lock(&::server.conn_list_lock);

			std::promise<void> reached;
			auto before_lock = reached.get_future();
			std::thread shutdown([&] {
				shutdown_lock_reached = &reached;
				observe_mutex_lock = [](pthread_mutex_t *mutex) {
					if (mutex == &::server.conn_list_lock && shutdown_lock_reached != nullptr) {
						shutdown_lock_reached->set_value();
						shutdown_lock_reached = nullptr;
					}
				};
				_dns_server_close_socket_server();
			});
			if (before_lock.wait_for(std::chrono::seconds(2)) != std::future_status::ready) {
				_exit(2);
			}
			int ready = epoll_wait(poll_fd, &event, 1, 0);
			pthread_mutex_unlock(&::server.conn_list_lock);
			shutdown.join();
			_exit(ready == 1 && list_empty(&::server.conn_list) ? 0 : 1);
		},
		::testing::ExitedWithCode(0), "");
}

/*
 * Exit with upstream queries still pending (dns_client_exit completes them into the server/cache)
 * while short-TTL cache entries keep the cache timers firing.
 */
TEST(Shutdown, ExitWithPendingQueriesAndExpiringCache)
{
	smartdns::MockServer server_upstream;

	server_upstream.Start("udp://0.0.0.0:61053", [](struct smartdns::ServerRequestContext *request) {
		if (request->domain.rfind("slow", 0) == 0) {
			return smartdns::SERVER_REQUEST_NO_RESPONSE;
		}
		if (request->qtype == DNS_T_A) {
			smartdns::MockServer::AddIP(request, request->domain.c_str(), "1.2.3.4", 1);
			return smartdns::SERVER_REQUEST_OK;
		}
		return smartdns::SERVER_REQUEST_SOA;
	});

	for (int round = 0; round < 3; round++) {
		smartdns::Server server;
		ASSERT_TRUE(server.Start(R"""(bind [::]:60053
server 127.0.0.1:61053
prefetch-domain yes
serve-expired yes
serve-expired-ttl 2
rr-ttl-max 1
speed-check-mode none
log-level error
)"""));

		for (int i = 0; i < 20; i++) {
			smartdns::Client client;
			ASSERT_TRUE(client.Query("fast" + std::to_string(i) + ".com A", 60053));
		}

		/* let cache entries expire so timer callbacks are running around shutdown */
		usleep(1100 * 1000);

		std::vector<std::thread> pending;
		for (int i = 0; i < 10; i++) {
			pending.emplace_back([i]() {
				smartdns::Client client;
				client.Query("slow" + std::to_string(i) + ".com A +time=2", 60053);
			});
		}
		usleep(300 * 1000);

		server.Stop();
		for (auto &t : pending) {
			t.join();
		}

		int status = server.GetWaitStatus();
		ASSERT_TRUE(WIFEXITED(status)) << "round " << round << " status " << status;
		EXPECT_EQ(WEXITSTATUS(status), 0) << "round " << round;
	}
}
