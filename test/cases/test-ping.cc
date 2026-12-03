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
#include "smartdns/fast_ping.h"
#include "include/utils.h"
#include "server.h"
#include "smartdns/tlog.h"
#include "gtest/gtest.h"

#include "fast_ping/ping_host.h"
#include "fast_ping/notify_event.h"
#include "smartdns/dns_client.h"

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <fcntl.h>
#include <future>
#include <iterator>
#include <sys/epoll.h>

using namespace std::chrono_literals;

static std::mutex ping_batch_mutex;
static std::condition_variable ping_batch_cv;
static std::atomic<bool> pause_ping_batch{false};
static bool ping_batch_ready;
static thread_local int wake_registration_fd = -1;
static thread_local bool check_wake_registration;
static thread_local bool wake_registration_before_threads;
static thread_local int fail_ping_thread;
static thread_local int wall_clock_offset_seconds;
static thread_local bool reject_ping_registration;
static thread_local bool drop_ping_registration;

extern "C" int __real_epoll_wait(int, struct epoll_event *, int, int);
extern "C" int __wrap_epoll_wait(int fd, struct epoll_event *events, int max_events, int timeout)
{
	int count = __real_epoll_wait(fd, events, max_events, timeout);
	if (pause_ping_batch && fd == ping.epoll_fd) {
		for (int i = 0; i < count; i++) {
			if (events[i].data.ptr != nullptr) {
				std::unique_lock<std::mutex> lock(ping_batch_mutex);
				ping_batch_ready = true;
				ping_batch_cv.notify_all();
				ping_batch_cv.wait(lock, [] { return !pause_ping_batch; });
				break;
			}
		}
	}
	return count;
}

extern "C" int __real_epoll_ctl(int, int, int, struct epoll_event *);
extern "C" int __wrap_epoll_ctl(int epoll_fd, int op, int fd, struct epoll_event *event)
{
	if (op == EPOLL_CTL_ADD && epoll_fd == ping.epoll_fd) {
		if (check_wake_registration && event->data.ptr == nullptr) {
			wake_registration_fd = fd;
			wake_registration_before_threads = !ping.tid && !ping.notify_tid;
			/* On the old ordering, leave the workers a wake fd so the test can clean up. */
			if (fail_ping_thread == 0 && wake_registration_before_threads) {
				errno = EINVAL;
				return -1;
			}
		}
		if (drop_ping_registration && event->data.ptr != nullptr) {
			return 0;
		}
		if (reject_ping_registration && event->data.ptr != nullptr) {
			EXPECT_EQ(fd, STDIN_FILENO);
			errno = EIO;
			return -1;
		}
	}
	return __real_epoll_ctl(epoll_fd, op, fd, event);
}

extern "C" int __real_pthread_create(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
extern "C" int __wrap_pthread_create(pthread_t *tid, const pthread_attr_t *attr, void *(*start)(void *), void *arg)
{
	if (check_wake_registration && wake_registration_fd >= 0 && --fail_ping_thread == 0) {
		return EAGAIN;
	}
	return __real_pthread_create(tid, attr, start, arg);
}

extern "C" int __real_gettimeofday(struct timeval *, void *);
extern "C" int __wrap_gettimeofday(struct timeval *tv, void *tz)
{
	int ret = __real_gettimeofday(tv, tz);
	if (ret == 0 && tv != nullptr) {
		tv->tv_sec += wall_clock_offset_seconds;
	}
	return ret;
}

struct PingMeasurement {
	FAST_PING_RESULT result;
	int seq;
	long elapsed_us;
};

static void CapturePing(struct ping_host_struct *, const char *, FAST_PING_RESULT result, struct sockaddr *, socklen_t,
						int seq, int, struct timeval *tv, int, void *data)
{
	if (result == PING_RESULT_RESPONSE || result == PING_RESULT_TIMEOUT) {
		auto *measurement = static_cast<std::promise<PingMeasurement> *>(data);
		measurement->set_value({result, seq, tv->tv_sec * 1000000L + tv->tv_usec});
	}
}

class Ping : public ::testing::Test
{
  protected:
	virtual void SetUp()
	{
		EXPECT_EQ(fast_ping_init(), 0);
		loglevel = tlog_getlevel();
		tlog_setlevel(TLOG_DEBUG);
	}
	virtual void TearDown()
	{
		fast_ping_exit();
		tlog_setlevel(loglevel);
	}

  private:
	tlog_level loglevel;
};

void ping_result_callback(struct ping_host_struct *ping_host, const char *host, FAST_PING_RESULT result,
						  struct sockaddr *addr, socklen_t addr_len, int seqno, int ttl, struct timeval *tv, int error,
						  void *userptr)
{
	int *count = (int *)userptr;
	if (result == PING_RESULT_RESPONSE) {
		*count = 1;
		tlog(TLOG_INFO, "ping to %s succeeded, seq=%d, ttl=%d", host, seqno, ttl);
	}
}

TEST_F(Ping, icmp)
{
	struct ping_host_struct *ping_host;
	int count = 0;
	
	if (smartdns::IsICMPAvailable() == false) {
		tlog(TLOG_INFO, "ICMP is not available, skip this test.");
		GTEST_SKIP();
		return;
	}

	ping_host = fast_ping_start(PING_TYPE_ICMP, "127.0.0.1", 1, 1, 200, ping_result_callback, &count);
	ASSERT_NE(ping_host, nullptr);
	usleep(10000);
	fast_ping_stop(ping_host);
	EXPECT_EQ(count, 1);
}

TEST_F(Ping, tcp)
{
	struct ping_host_struct *ping_host;
	int count = 0;
	ping_host = fast_ping_start(PING_TYPE_TCP, "127.0.0.1:1", 1, 1, 200, ping_result_callback, &count);
	ASSERT_NE(ping_host, nullptr);
	usleep(10000);
	fast_ping_stop(ping_host);
	EXPECT_EQ(count, 1);
}

TEST_F(Ping, tcp_syn)
{
	struct ping_host_struct *ping_host;
	int count = 0;
	
	/* Test TCP SYN ping - may not work in all environments */
	ping_host = fast_ping_start(PING_TYPE_TCP_SYN, "127.0.0.1:53", 5, 1000, 1000, ping_result_callback, &count);
	if (ping_host == nullptr) {
		tlog(TLOG_INFO, "TCP SYN ping not available (need root/CAP_NET_RAW), skip this test.");
		GTEST_SKIP();
		return;
	}
	
	usleep(10000);
	fast_ping_stop(ping_host);
	
	EXPECT_GT(count, 0);
}

TEST_F(Ping, tcp_syn_v6)
{
	struct ping_host_struct *ping_host;
	int count = 0;

	/* Test TCP SYN ping - may not work in all environments */
	ping_host = fast_ping_start(PING_TYPE_TCP_SYN, "[::1]:443", 2, 1000, 1000, ping_result_callback, &count);
	if (ping_host == nullptr) {
		tlog(TLOG_INFO, "TCP SYN ping not available (need root/CAP_NET_RAW), skip this test.");
		GTEST_SKIP();
		return;
	}
	
	usleep(1000000);
	fast_ping_stop(ping_host);
	
	EXPECT_GT(count, 0);
}

TEST_F(Ping, tcp_syn_concurrent)
{
	struct ping_host_struct *ping_host1;
	struct ping_host_struct *ping_host2;
	int count1 = 0, count2 = 0;
	
	/* Test concurrent TCP SYN pings to different servers */
	ping_host1 = fast_ping_start(PING_TYPE_TCP_SYN, "127.0.0.1:22", 1, 1, 500, ping_result_callback, &count1);
	if (ping_host1 == nullptr) {
		tlog(TLOG_INFO, "TCP SYN ping not available, skip this test.");
		GTEST_SKIP();
		return;
	}
	
	tlog(TLOG_INFO, "First ping started, now starting second...");
	
	/* Use Alibaba DNS server (accessible in China) */
	ping_host2 = fast_ping_start(PING_TYPE_TCP_SYN, "127.0.0.2:53", 1, 1, 500, ping_result_callback, &count2);
	ASSERT_NE(ping_host2, nullptr);
	
	tlog(TLOG_INFO, "Both pings started, waiting 200ms...");
	usleep(200000); /* Wait 200ms for responses */
	
	tlog(TLOG_INFO, "Wait complete, stopping pings...");
	fast_ping_stop(ping_host1);
	fast_ping_stop(ping_host2);
	usleep(50000); /* Brief wait for cleanup */
	
	tlog(TLOG_INFO, "TCP SYN concurrent ping test completed, count1=%d, count2=%d", count1, count2);
	
	/* At least one should succeed (localhost SSH should be reachable) */
	EXPECT_GE(count1 + count2, 1);
}

void fake_ping_result_callback(struct ping_host_struct *ping_host, const char *host, FAST_PING_RESULT result,
							   struct sockaddr *addr, socklen_t addr_len, int seqno, int ttl, struct timeval *tv,
							   int error, void *userptr)
{
	if (result == PING_RESULT_RESPONSE) {
		int *count = (int *)userptr;
		double rtt = tv->tv_sec * 1000.0 + tv->tv_usec / 1000.0;
		tlog(TLOG_INFO, "from %15s: seq=%d ttl=%d time=%.3f\n", host, seqno, ttl, rtt);
		*count = (int)rtt;
	}
}

TEST_F(Ping, fake_icmp)
{
	struct ping_host_struct *ping_host;
	int count = 0;
	fast_ping_fake_ip_add(PING_TYPE_ICMP, "1.2.3.4", 60, 5);
	ping_host = fast_ping_start(PING_TYPE_ICMP, "1.2.3.4", 1, 1000, 200, fake_ping_result_callback, &count);
	ASSERT_NE(ping_host, nullptr);
	usleep(100000);
	fast_ping_stop(ping_host);
	EXPECT_GE(count, 5);
}

TEST_F(Ping, StopKeepsSocketAndReferenceUntilEpollBatchFinishes)
{
	ping_batch_ready = false;
	pause_ping_batch = true;
	auto *host = fast_ping_start(
		PING_TYPE_TCP, "127.0.0.1:1", 1, 1, 500,
		[](struct ping_host_struct *, const char *, FAST_PING_RESULT, struct sockaddr *, socklen_t, int, int,
		   struct timeval *, int, void *) {},
		nullptr);
	{
		std::unique_lock<std::mutex> lock(ping_batch_mutex);
		EXPECT_NE(host, nullptr);
		if (host != nullptr && ping_batch_cv.wait_for(lock, 2s, [] { return ping_batch_ready; })) {
			int fd = host->fd;
			_fast_ping_host_get(host);
			fast_ping_stop(host);
			EXPECT_EQ(atomic_read(&host->ref), 2);
			EXPECT_GE(fcntl(fd, F_GETFD), 0);
		} else {
			ADD_FAILURE() << "No TCP event reached the worker";
			fast_ping_stop(host);
			host = nullptr;
		}
		pause_ping_batch = false;
	}
	ping_batch_cv.notify_all();
	fast_ping_exit();
	if (host != nullptr) {
		EXPECT_EQ(host->fd, -1);
		EXPECT_EQ(atomic_read(&host->ref), 1);
		_fast_ping_host_put(host);
	}
}

TEST_F(Ping, ClosesDescriptorZeroOnSubmissionFailureAndRetirement)
{
	ASSERT_EQ(fast_ping_fake_ip_add(PING_TYPE_ICMP, "192.0.2.1", 60, 1000), 0);
	fast_ping_result ignore_result = [](struct ping_host_struct *, const char *, FAST_PING_RESULT, struct sockaddr *,
										socklen_t, int, int, struct timeval *, int, void *) {};

	int saved_stdin = dup(STDIN_FILENO);
	close(STDIN_FILENO);
	reject_ping_registration = true;
	auto *tcp = fast_ping_start(PING_TYPE_TCP, "127.0.0.1:1", 1, 0, 200, ignore_result, nullptr);
	reject_ping_registration = false;
	EXPECT_EQ(tcp, nullptr);
	fast_ping_stop(tcp);
	EXPECT_EQ(fcntl(STDIN_FILENO, F_GETFD), -1);
	EXPECT_EQ(errno, EBADF);
	close(STDIN_FILENO);

	auto *fake = fast_ping_start(PING_TYPE_ICMP, "192.0.2.1", 1, 0, 1000, ignore_result, nullptr);
	EXPECT_NE(fake, nullptr);
	if (fake != nullptr) {
		EXPECT_EQ(fake->fake_time_fd, STDIN_FILENO);
	}
	fast_ping_stop(fake);
	fast_ping_exit();
	EXPECT_EQ(fcntl(STDIN_FILENO, F_GETFD), -1);
	EXPECT_EQ(errno, EBADF);
	close(STDIN_FILENO);
	if (saved_stdin >= 0) {
		EXPECT_EQ(dup2(saved_stdin, STDIN_FILENO), STDIN_FILENO);
		close(saved_stdin);
	}
}

TEST(FastPingInit, WakeupRegistrationPrecedesThreadsAndClosesOnFailure)
{
	for (int fail_at : {0, 1, 2}) {
		SCOPED_TRACE(fail_at);
		wake_registration_fd = -1;
		fail_ping_thread = fail_at;
		check_wake_registration = true;
		int ret = fast_ping_init();
		check_wake_registration = false;

		EXPECT_EQ(ret, -1);
		EXPECT_TRUE(wake_registration_before_threads);
		if (ret == 0) {
			fast_ping_exit();
		}
		ASSERT_GE(wake_registration_fd, 0);
		EXPECT_EQ(fcntl(wake_registration_fd, F_GETFD), -1);
		EXPECT_EQ(errno, EBADF);
		ASSERT_EQ(fast_ping_init(), 0);
		fast_ping_exit();
	}
}

TEST_F(Ping, WallClockJumpsDoNotChangeRttOrTimeout)
{
	ASSERT_EQ(fast_ping_fake_ip_add(PING_TYPE_ICMP, "192.0.2.1", 60, 5), 0);
	std::promise<PingMeasurement> measurements[4];
	int attempt = 0;
	for (int offset : {-86400, 86400}) {
		for (bool timeout : {false, true}) {
			SCOPED_TRACE(offset);
			SCOPED_TRACE(timeout);
			auto &measurement = measurements[attempt++];
			auto result = measurement.get_future();
			wall_clock_offset_seconds = offset;
			drop_ping_registration = timeout;
			auto *host =
				fast_ping_start(timeout ? PING_TYPE_TCP : PING_TYPE_ICMP, timeout ? "127.0.0.1:1" : "192.0.2.1", 1, 0,
								200, CapturePing, &measurement);
			wall_clock_offset_seconds = 0;
			drop_ping_registration = false;
			EXPECT_NE(host, nullptr);
			auto status = result.wait_for(1s);
			fast_ping_stop(host);
			EXPECT_EQ(status, std::future_status::ready);
			if (status == std::future_status::ready) {
				auto sample = result.get();
				EXPECT_EQ(sample.result, timeout ? PING_RESULT_TIMEOUT : PING_RESULT_RESPONSE);
				EXPECT_GE(sample.elapsed_us, timeout ? 200000 : 0);
				EXPECT_LT(sample.elapsed_us, 1000000);
			}
		}
	}
	fast_ping_exit();
}

TEST_F(Ping, LegacyUpstreamTtlFlagDoesNotStartPeriodicProbe)
{
	ASSERT_EQ(fast_ping_fake_ip_add(PING_TYPE_DNS, "127.0.0.1", 60, 1000), 0);
	ASSERT_EQ(dns_client_init(), 0);
	struct client_dns_server_flags flags = {};
	flags.result_flag = 1U << 3; /* Legacy UDP TTL flag used by compiled callers. */
	EXPECT_EQ(dns_client_add_server("127.0.0.1", 61392, DNS_SERVER_UDP, &flags), 0);
	pthread_mutex_lock(&ping.map_lock);
	bool idle = __hash_empty(ping.addrmap, std::size(ping.addrmap));
	pthread_mutex_unlock(&ping.map_lock);
	EXPECT_TRUE(idle);
	dns_client_exit();
}

TEST_F(Ping, EndIsDeliveredWhenResultAllocationFails)
{
	using namespace std::chrono_literals;
	struct Completion {
		std::promise<void> end;
		int results = 0;
	};
	Completion completed;
	ASSERT_EQ(fast_ping_fake_ip_add(PING_TYPE_ICMP, "192.0.2.1", 60, 5), 0);
	fast_ping_test_set_notify_alloc_failure(1);
	auto *host = fast_ping_start(
		PING_TYPE_ICMP, "192.0.2.1", 1, 1, 200,
		[](struct ping_host_struct *host, const char *, FAST_PING_RESULT result, struct sockaddr *, socklen_t, int, int,
		   struct timeval *, int, void *data) {
			auto *completed = static_cast<Completion *>(data);
			if (result == PING_RESULT_END) {
				fast_ping_stop(host);
				completed->end.set_value();
			} else {
				completed->results++;
			}
		},
		&completed);
	EXPECT_NE(host, nullptr);
	EXPECT_EQ(completed.end.get_future().wait_for(2s), std::future_status::ready);
	fast_ping_exit();
	EXPECT_EQ(completed.results, 0);
	fast_ping_test_set_notify_alloc_failure(0);
}
