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
#include "server.h"
#include "gtest/gtest.h"
#include <chrono>
#include <mutex>
#include <vector>

/* The client thread sleeps for up to a second when idle; the retry of a query sent during that sleep must not wait
 * for its end. */
TEST(ClientRetry, RetryAfterIdleIsOnTime)
{
	smartdns::MockServer upstream;
	smartdns::Server server;
	std::mutex lock;
	std::vector<std::chrono::steady_clock::time_point> arrivals;
	ASSERT_TRUE(upstream.Start("udp://127.0.0.1:24895", [&](smartdns::ServerRequestContext *request) {
		std::lock_guard<std::mutex> guard(lock);
		arrivals.push_back(std::chrono::steady_clock::now());
		if (arrivals.size() < 2) {
			return smartdns::SERVER_REQUEST_NO_RESPONSE;
		}
		smartdns::MockServer::AddIP(request, request->domain.c_str(), "192.0.2.1", 300);
		return smartdns::SERVER_REQUEST_OK;
	}));
	ASSERT_TRUE(server.Start(R"(bind 127.0.0.1:24894
server 127.0.0.1:24895
speed-check-mode none
dualstack-ip-selection no
)"));

	/* Start the queries at different points of the idle second. */
	for (int i = 0; i < 5; i++) {
		usleep((1000 + i * 200) * 1000);
		{
			std::lock_guard<std::mutex> guard(lock);
			arrivals.clear();
		}
		smartdns::Client client;
		ASSERT_TRUE(client.Query("retry" + std::to_string(i) + ".test A", 24894));
		std::lock_guard<std::mutex> guard(lock);
		ASSERT_GE(arrivals.size(), 2u);
		auto delay = std::chrono::duration_cast<std::chrono::milliseconds>(arrivals[1] - arrivals[0]).count();
		EXPECT_GE(delay, 400);
		EXPECT_LT(delay, 800);
	}
}
