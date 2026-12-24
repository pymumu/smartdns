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

/*
 * The DHCP plugin against real packets: the server side of a veth pair in the
 * test's network namespace, the clients in another one. Nothing is sent unless
 * the test runs isolated (run_isolated.sh).
 */

#include "client.h"
#include "include/utils.h"
#include "server.h"
#include "gtest/gtest.h"

#include "dhcp-lan.h"

#include <algorithm>
#include <fstream>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <random>
#include <sys/mman.h>

using namespace dhcptest;

/*
 * The plugin takes time() from this binary (-rdynamic), so a test can move the
 * wall clock of a running server. The page is shared with the forked server.
 */
static time_t *clock_offset;

extern "C" time_t time(time_t *now) noexcept
{
	struct timespec spec = {};
	clock_gettime(CLOCK_REALTIME, &spec);
	time_t value = spec.tv_sec + (clock_offset != nullptr ? *clock_offset : 0);
	if (now != nullptr) {
		*now = value;
	}
	return value;
}

namespace
{

/* the lease file is rewritten by the server's thread */
bool WaitFor(const std::function<bool()> &done)
{
	for (int i = 0; i < 150 && !done(); i++) {
		usleep(20000);
	}

	return done();
}

class DHCP : public ::testing::Test
{
  protected:
	void SetUp() override
	{
		if (!Isolated()) {
			GTEST_SKIP() << "needs the network namespace of run_isolated.sh";
		}
		plugin = PluginPath();
		if (plugin.empty()) {
			GTEST_SKIP() << "dhcp_server.so is not built";
		}
		ASSERT_TRUE(lan.Start());
		lease_file = leases.GetPath();
	}

	/* parallel shards share the namespace, a query must not reach the server of another one */
	static int DnsPort()
	{
		const char *shard = getenv("GTEST_SHARD_INDEX");
		return 60700 + (shard != nullptr ? atoi(shard) : 0);
	}

	std::string Config(const std::string &extra = "", const std::string &range = "10.66.0.100-10.66.0.150")
	{
		return "bind [::]:" + std::to_string(DnsPort()) + "\nplugin " + plugin + "\ndnsmasq-lease-file " + lease_file +
			   "\ndhcp_server.enable yes\ndhcp_server.interface " + lan.server_if + "\ndhcp_server.lease-file " +
			   lease_file + "\n" + (range.empty() ? "" : "dhcp_server.ipv4.range " + range + "\n") + extra;
	}

	std::string LeaseFile()
	{
		std::ifstream in(lease_file);
		return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
	}

	bool LeaseFileHas(const std::string &text)
	{
		return WaitFor([&] { return LeaseFile().find(text) != std::string::npos; });
	}

	smartdns::TempFile leases;
	Lan lan;
	smartdns::Server server;
	std::string plugin;
	std::string lease_file;
};

/* What dnsmasq 2.90 offers these hardware addresses: server 192.168.0.1/22, range 192.168.0.10-192.168.2.200. */
const struct {
	const char *mac;
	const char *ip;
} DNSMASQ_VECTORS[] = {
#include "dnsmasq-vectors.inc"
};

} // namespace

TEST_F(DHCP, offer_request_ack_and_lease_line)
{
	ASSERT_TRUE(server.Start(Config("dhcp_server.ipv4.domain-name lan\ndhcp_server.lease-time 600\n")));
	DhcpClient client(lan);
	Request request = Client(1, "laptop");
	request.clid = {1, 2, 0, 0, 0, 0, 1};

	Message offer = client.Exchange(request);
	ASSERT_EQ(offer.type, 2);
	EXPECT_EQ(offer.Option(54), SERVER_IP);
	EXPECT_EQ(offer.Option(3), SERVER_IP);
	EXPECT_EQ(offer.Option(6), SERVER_IP);
	EXPECT_EQ(offer.Option(1), "255.255.255.0");
	EXPECT_EQ(offer.options[51], (Bytes{0, 0, 2, 88}));
	EXPECT_EQ(offer.options[58], (Bytes{0, 0, 1, 44}));
	EXPECT_EQ(offer.options[59], (Bytes{0, 0, 2, 13}));
	/* an offer records nothing */
	EXPECT_EQ(LeaseFile(), "");

	request.type = 3;
	request.requested = offer.Address();
	request.server_id = SERVER_IP;
	Message ack = client.Exchange(request);
	ASSERT_EQ(ack.type, 5);
	EXPECT_EQ(ack.Address(), offer.Address());
	EXPECT_TRUE(LeaseFileHas(" 02:00:00:00:00:01 " + ack.Address() + " laptop 01:02:00:00:00:00:01\n")) << LeaseFile();

	/* renew, unicast from the leased address */
	ASSERT_TRUE(lan.InClient([&] { return Sh("ip addr add " + ack.Address() + "/24 dev " + lan.client_if); }));
	Request renew = Client(1);
	renew.type = 3;
	renew.ciaddr = ack.Address();
	renew.dest = SERVER_IP;
	renew.clid = request.clid;
	Message renewed = client.Exchange(renew);
	ASSERT_EQ(renewed.type, 5);
	EXPECT_EQ(renewed.Address(), ack.Address());
}

TEST_F(DHCP, offers_the_addresses_dnsmasq_offers)
{
	ASSERT_TRUE(
		Sh("ip addr del 10.66.0.1/24 dev " + lan.server_if + " && ip addr add 192.168.0.1/22 dev " + lan.server_if));
	ASSERT_TRUE(server.Start(Config("dhcp_server.ipv4.conflict-detect no\n", "192.168.0.10-192.168.2.200")));
	DhcpClient client(lan);

	for (const auto &vector : DNSMASQ_VECTORS) {
		Request request = Client(0);
		unsigned int mac[6];
		ASSERT_EQ(sscanf(vector.mac, "%x:%x:%x:%x:%x:%x", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]), 6);
		for (int i = 0; i < 6; i++) {
			request.mac[i] = mac[i];
		}
		EXPECT_EQ(client.Exchange(request).Address(), vector.ip) << vector.mac;
	}
}

TEST_F(DHCP, client_id_identifies_before_the_hardware_address)
{
	ASSERT_TRUE(server.Start(Config()));
	DhcpClient client(lan);
	Request first = Client(2);
	first.clid = {0, 'a'};
	std::string address = client.Lease(first);
	ASSERT_NE(address, "");

	/* without client-id the same hardware keeps its lease */
	Request plain = Client(2);
	EXPECT_EQ(client.Lease(plain), address);
	EXPECT_TRUE(LeaseFileHas(address + " * 00:61\n")) << LeaseFile();

	/* another client-id of that hardware is another client */
	Request second = Client(2);
	second.clid = {0, 'b'};
	std::string other = client.Lease(second);
	ASSERT_NE(other, "");
	EXPECT_NE(other, address);

	/* and the same client-id from other hardware is the same client */
	Request moved = Client(3);
	moved.clid = {0, 'a'};
	EXPECT_EQ(client.Lease(moved), address);
}

TEST_F(DHCP, discovers_do_not_use_up_the_range)
{
	ASSERT_TRUE(server.Start(Config("dhcp_server.ipv4.conflict-detect no\n", "10.66.0.100-10.66.0.102")));
	DhcpClient client(lan);
	for (int i = 100; i < 140; i++) {
		EXPECT_EQ(client.Exchange(Client(i)).type, 2);
	}
	EXPECT_NE(client.Lease(Client(1)), "");
}

TEST_F(DHCP, decline_and_release_only_of_the_own_lease)
{
	ASSERT_TRUE(server.Start(Config()));
	DhcpClient client(lan);
	std::string address = client.Lease(Client(1));
	ASSERT_NE(address, "");

	/* another client cannot blacklist or release it */
	Request decline = Client(2);
	decline.type = 4;
	decline.requested = address;
	decline.server_id = SERVER_IP;
	client.Send(decline);
	Request release = Client(2);
	release.type = 7;
	release.ciaddr = address;
	release.server_id = SERVER_IP;
	release.dest = "";
	client.Send(release);
	/* nor the owner without naming this server */
	release = Client(1);
	release.type = 7;
	release.ciaddr = address;
	client.Send(release);
	EXPECT_EQ(client.Exchange(Client(1)).Address(), address);
	EXPECT_TRUE(LeaseFileHas(address));

	release.server_id = SERVER_IP;
	client.Send(release);
	EXPECT_TRUE(WaitFor([&] { return LeaseFile().find(address) == std::string::npos; }));
}

TEST_F(DHCP, client_names_are_reduced_to_a_safe_label)
{
	ASSERT_TRUE(server.Start(Config()));
	DhcpClient client(lan);
	ASSERT_NE(client.Lease(Client(1, "evil\n0 02:00:00:00:00:99 10.66.0.1 x")), "");
	ASSERT_NE(client.Lease(Client(2, "www.example.com")), "");
	ASSERT_NE(client.Lease(Client(3, "wpad")), "");
	ASSERT_NE(client.Lease(Client(4, "a b")), "");
	ASSERT_TRUE(LeaseFileHas("02:00:00:00:00:04"));
	std::string file = LeaseFile();
	EXPECT_EQ(std::count(file.begin(), file.end(), '\n'), 4) << file;
	EXPECT_NE(file.find(" www *"), std::string::npos) << file;
	EXPECT_EQ(file.find("example"), std::string::npos) << file;
	EXPECT_EQ(file.find("wpad"), std::string::npos) << file;
	EXPECT_EQ(file.find("evil"), std::string::npos) << file;

	/* a name belongs to the newest client */
	ASSERT_NE(client.Lease(Client(5, "www")), "");
	ASSERT_TRUE(LeaseFileHas("02:00:00:00:00:05"));
	file = LeaseFile();
	EXPECT_EQ(file.find(" www "), file.rfind(" www ")) << file;
}

TEST_F(DHCP, reservations)
{
	ASSERT_TRUE(server.Start(Config("dhcp_server.ipv4.static-lease 02:00:00:00:00:07,10.66.0.50,nas;"
									"02:00:00:00:00:08,10.66.0.120\n")));
	DhcpClient client(lan);
	EXPECT_EQ(client.Lease(Client(7)), "10.66.0.50");
	EXPECT_TRUE(LeaseFileHas("10.66.0.50 nas *")) << LeaseFile();

	Request other = Client(9, "nas");
	other.type = 3;
	other.requested = "10.66.0.120";
	other.server_id = SERVER_IP;
	EXPECT_EQ(client.Exchange(other).type, 6);
	ASSERT_NE(client.Lease(Client(9, "nas")), "");
	EXPECT_EQ(LeaseFile().find(" nas "), LeaseFile().rfind(" nas "));
}

TEST_F(DHCP, replies_only_to_the_client_port)
{
	ASSERT_TRUE(server.Start(Config()));
	int fd = -1;
	ASSERT_TRUE(lan.InClient([&] {
		int on = 1;
		fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on));
		return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, lan.client_if.c_str(), lan.client_if.size() + 1) == 0;
	}));
	Bytes packet = Encode(Client(1), 7);
	struct sockaddr_in to = {};
	to.sin_family = AF_INET;
	to.sin_port = htons(67);
	to.sin_addr.s_addr = INADDR_BROADCAST;
	ASSERT_GT(sendto(fd, packet.data(), packet.size(), 0, (struct sockaddr *)&to, sizeof(to)), 0);

	struct pollfd wait = {fd, POLLIN, 0};
	EXPECT_EQ(poll(&wait, 1, 1000), 0) << "answered to the source port of the datagram";
	wait = {lan.v4, POLLIN, 0};
	EXPECT_EQ(poll(&wait, 1, 1000), 1);
	close(fd);
}

TEST_F(DHCP, malformed_and_relayed_packets)
{
	ASSERT_TRUE(server.Start(Config("dhcp_server.ipv4.conflict-detect no\n")));
	DhcpClient client(lan);
	Message message;

	Request relayed = Client(1);
	relayed.giaddr = inet_addr("10.66.0.77");
	client.Send(relayed);
	EXPECT_FALSE(client.Receive(message, 300));
	Request cookie = Client(1);
	cookie.cookie = 0;
	client.Send(cookie);
	EXPECT_FALSE(client.Receive(message, 300));
	Request hlen = Client(1);
	hlen.hlen = 200;
	client.Send(hlen);
	EXPECT_FALSE(client.Receive(message, 300));
	Request cut = Client(1);
	cut.extra = {12, 200, 'a'};
	client.Send(cut);
	EXPECT_FALSE(client.Receive(message, 300));

	std::mt19937 random(1);
	struct sockaddr_in to = {};
	to.sin_family = AF_INET;
	to.sin_port = htons(67);
	to.sin_addr.s_addr = INADDR_BROADCAST;
	for (int i = 0; i < 2000; i++) {
		Bytes packet = Encode(Client(i), i);
		for (int flip = 0; flip < 8; flip++) {
			packet[random() % packet.size()] = random();
		}
		packet.resize(1 + random() % packet.size());
		sendto(lan.v4, packet.data(), packet.size(), 0, (struct sockaddr *)&to, sizeof(to));
		if (i % 100 == 0) {
			usleep(10000);
		}
	}

	/* the server name may come in the "file" area (option overload) */
	usleep(200000);
	Request overload = Client(1);
	overload.type = 3;
	overload.requested = "10.66.0.150";
	overload.server_id = SERVER_IP;
	overload.extra = {52, 1, 1};
	Bytes packet = Encode(overload, 99);
	const Bytes name = {12, 4, 'o', 'v', 'e', 'r', 255};
	std::copy(name.begin(), name.end(), packet.begin() + 108);
	sendto(lan.v4, packet.data(), packet.size(), 0, (struct sockaddr *)&to, sizeof(to));
	EXPECT_TRUE(LeaseFileHas(" 10.66.0.150 over ")) << LeaseFile();
	ASSERT_TRUE(server.IsRunning());
	/* the replies to mutated requests fill the socket */
	usleep(300000);
	uint8_t drain[1600];
	while (recv(lan.v4, drain, sizeof(drain), MSG_DONTWAIT) > 0) {
	}
	EXPECT_NE(client.Lease(Client(5000)), "");
}

TEST_F(DHCP, address_in_use_is_not_offered)
{
	ASSERT_TRUE(server.Start(Config("", "10.66.0.100-10.66.0.101")));
	DhcpClient client(lan);
	std::string taken = client.Exchange(Client(1)).Address();
	ASSERT_TRUE(taken == "10.66.0.100" || taken == "10.66.0.101") << taken;
	server.Stop();

	ASSERT_TRUE(lan.InClient([&] { return Sh("ip addr add " + taken + "/24 dev " + lan.client_if); }));
	ASSERT_TRUE(server.Start(Config("", "10.66.0.100-10.66.0.101")));
	Message offer;
	client.Send(Client(1));
	ASSERT_TRUE(client.Receive(offer, 4000));
	EXPECT_NE(offer.Address(), taken);
}

TEST_F(DHCP, leases_and_dns_names_survive_a_restart)
{
	ASSERT_TRUE(server.Start(Config()));
	DhcpClient client(lan);
	std::string address = client.Lease(Client(1, "printer"));
	ASSERT_NE(address, "");
	ASSERT_TRUE(LeaseFileHas("printer"));
	server.Stop();
	ASSERT_TRUE(server.Start(Config()));

	EXPECT_EQ(client.Exchange(Client(1)).Address(), address);
	smartdns::Client dns;
	ASSERT_TRUE(dns.Query("printer A", DnsPort()));
	ASSERT_EQ(dns.GetAnswerNum(), 1) << dns.GetResult();
	EXPECT_EQ(dns.GetAnswer()[0].GetData(), address);
	std::string reverse = "-x " + address;
	ASSERT_TRUE(dns.Query(reverse, DnsPort()));
	ASSERT_EQ(dns.GetAnswerNum(), 1) << dns.GetResult();
	EXPECT_EQ(dns.GetAnswer()[0].GetData(), "printer.");
}

TEST_F(DHCP, lease_name_resolves_at_once)
{
	ASSERT_TRUE(server.Start(Config()));
	DhcpClient client(lan);
	sleep(2);
	std::string address = client.Lease(Client(1, "printer"));
	ASSERT_NE(address, "");
	usleep(1200 * 1000);
	smartdns::Client dns;
	ASSERT_TRUE(dns.Query("printer A", DnsPort()));
	ASSERT_EQ(dns.GetAnswerNum(), 1) << dns.GetResult();
	EXPECT_EQ(dns.GetAnswer()[0].GetData(), address);
}

TEST_F(DHCP, reads_dnsmasq_and_damaged_lease_files)
{
	{
		std::ofstream out(lease_file);
		out << "0 02:00:00:00:00:01 10.66.0.110 forever 01:02:00:00:00:00:01\n"
			<< "garbage\n4000000000 zz:zz 10.66.0.111 x *\n-1 02:00:00:00:00:09 10.66.0.111 x *\n"
			<< std::string(5000, 'a') << "\n"
			<< "4000000000 06-02:00:00:00:00:02 10.66.0.112 other *\n"
			<< "4000000000 02:00:00:00:00:03 10.66.0.113 last *\n"
			<< "4000000000 02:00:00:00:00:04 10.66.0.114 cut";
	}
	ASSERT_TRUE(server.Start(Config()));
	DhcpClient client(lan);
	Request first = Client(1);
	first.clid = {1, 2, 0, 0, 0, 0, 1};
	EXPECT_EQ(client.Lease(first), "10.66.0.110");
	EXPECT_EQ(client.Lease(Client(3)), "10.66.0.113");
	ASSERT_TRUE(LeaseFileHas("10.66.0.113"));
	std::string file = LeaseFile();
	EXPECT_NE(file.find("06-02:00:00:00:00:02 10.66.0.112 other *"), std::string::npos) << file;
	EXPECT_EQ(file.find("cut"), std::string::npos) << file;
}

TEST_F(DHCP, disabled_opens_nothing)
{
	ASSERT_TRUE(server.Start("bind [::]:" + std::to_string(DnsPort()) + "\nplugin " + plugin +
							 "\ndhcp_server.interface " + lan.server_if + "\n"));
	int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
	struct sockaddr_in addr = {};
	addr.sin_family = AF_INET;
	addr.sin_port = htons(67);
	/* tests of other shards serve their own interfaces meanwhile */
	setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, lan.server_if.c_str(), lan.server_if.size() + 1);
	EXPECT_EQ(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), 0);
	close(fd);
}

TEST_F(DHCP, wrong_setting_keeps_dns_running)
{
	ASSERT_TRUE(server.Start(Config("address /a.test/1.2.3.4\n", "10.66.0.150-10.66.0.100")));
	smartdns::Client dns;
	ASSERT_TRUE(dns.Query("a.test A", DnsPort()));
	EXPECT_EQ(dns.GetAnswerNum(), 1);
	DhcpClient client(lan);
	EXPECT_EQ(client.Exchange(Client(1)).type, 0);
}

namespace
{

class Dhcp6Client
{
  public:
	explicit Dhcp6Client(Lan &lan) : lan_(lan) {}

	/* type, transaction id, options; returns the reply */
	Bytes Exchange(uint8_t type, const Bytes &options, int timeout_ms = 1500)
	{
		Bytes packet = {type, 1, 2, ++xid_};
		packet.insert(packet.end(), options.begin(), options.end());
		struct sockaddr_in6 to = {};
		to.sin6_family = AF_INET6;
		to.sin6_port = htons(547);
		to.sin6_scope_id = lan_.client_index;
		inet_pton(AF_INET6, "ff02::1:2", &to.sin6_addr);
		sendto(lan_.v6, packet.data(), packet.size(), 0, (struct sockaddr *)&to, sizeof(to));

		struct pollfd wait = {lan_.v6, POLLIN, 0};
		while (poll(&wait, 1, timeout_ms) > 0) {
			Bytes reply(1500);
			ssize_t len = recv(lan_.v6, reply.data(), reply.size(), 0);
			if (len >= 4 && reply[3] == xid_) {
				reply.resize(len);
				return reply;
			}
		}
		return {};
	}

  private:
	Lan &lan_;
	uint8_t xid_{0};
};

void AddOption6(Bytes &out, uint16_t code, const Bytes &data)
{
	out.push_back(code >> 8);
	out.push_back(code & 0xff);
	out.push_back(data.size() >> 8);
	out.push_back(data.size() & 0xff);
	out.insert(out.end(), data.begin(), data.end());
}

Bytes Find6(const Bytes &data, size_t start, uint16_t code)
{
	for (size_t i = start; i + 4 <= data.size();) {
		uint16_t current = (data[i] << 8) | data[i + 1];
		size_t len = (data[i + 2] << 8) | data[i + 3];
		if (i + 4 + len > data.size()) {
			break;
		}
		if (current == code) {
			return Bytes(data.begin() + i + 4, data.begin() + i + 4 + len);
		}
		i += 4 + len;
	}
	return {};
}

const Bytes DUID = {0, 3, 0, 1, 2, 0x66, 0, 0, 0, 2};
const Bytes SERVER_DUID = {0, 3, 0, 1, 2, 0x66, 0, 0, 0, 1};

} // namespace

TEST_F(DHCP, v6_lease_name_release_and_advertisement)
{
	ASSERT_TRUE(server.Start(Config("dhcp_server.ipv6.enable yes\ndhcp_server.ipv6.range fd66::100-fd66::1ff\n")));
	ASSERT_TRUE(lan.InClient([&] { return Sh("sleep 2"); })); /* link local addresses leave DAD */
	Dhcp6Client client(lan);

	Bytes options;
	AddOption6(options, 1, DUID);
	AddOption6(options, 3, {0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0});
	AddOption6(options, 39, {0, 5, 'p', 'h', 'o', 'n', 'e'});
	AddOption6(options, 6, {0, 23});
	Bytes advertise = client.Exchange(1, options);
	ASSERT_GT(advertise.size(), 4u);
	EXPECT_EQ(advertise[0], 2);
	EXPECT_EQ(Find6(advertise, 4, 2), SERVER_DUID);

	AddOption6(options, 2, SERVER_DUID);
	Bytes reply = client.Exchange(3, options);
	ASSERT_GT(reply.size(), 4u);
	Bytes address = Find6(Find6(reply, 4, 3), 12, 5);
	ASSERT_EQ(address.size(), 24u);
	EXPECT_EQ(address[0], 0xfd);
	EXPECT_EQ(Find6(reply, 4, 23).size(), 16u) << "no DNS server with the address";
	EXPECT_TRUE(LeaseFileHas(" phone 00:03:00:01:02:66:00:00:00:02")) << LeaseFile();

	Bytes release = client.Exchange(8, options);
	ASSERT_GT(release.size(), 4u);
	EXPECT_TRUE(WaitFor([&] { return LeaseFile().find("phone") == std::string::npos; }));

	/* a router solicitation gets the managed flag and the prefix */
	Bytes advert;
	ASSERT_TRUE(lan.InClient([&] {
		int fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6);
		int hops = 255;
		setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, lan.client_if.c_str(), lan.client_if.size() + 1);
		setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));
		struct sockaddr_in6 to = {};
		to.sin6_family = AF_INET6;
		to.sin6_scope_id = lan.client_index;
		inet_pton(AF_INET6, "ff02::2", &to.sin6_addr);
		const uint8_t solicit[8] = {133, 0, 0, 0, 0, 0, 0, 0};
		sendto(fd, solicit, sizeof(solicit), 0, (struct sockaddr *)&to, sizeof(to));
		struct pollfd wait = {fd, POLLIN, 0};
		while (advert.empty() && poll(&wait, 1, 2000) > 0) {
			Bytes data(1500);
			ssize_t len = recv(fd, data.data(), data.size(), 0);
			if (len >= 16 && data[0] == 134) {
				data.resize(len);
				advert = data;
			}
		}
		close(fd);
		return !advert.empty();
	}));
	EXPECT_EQ(advert[5] & 0x80, 0x80);
}

TEST_F(DHCP, v6_answers_only_link_local_clients)
{
	ASSERT_TRUE(server.Start(Config("dhcp_server.ipv6.enable yes\ndhcp_server.ipv6.range fd66::100-fd66::1ff\n")));
	ASSERT_TRUE(
		lan.InClient([&] { return Sh("ip -6 addr add fd66::2/64 dev " + lan.client_if + " nodad && sleep 2"); }));
	int fd = -1;
	ASSERT_TRUE(lan.InClient([&] {
		struct sockaddr_in6 from = {};
		from.sin6_family = AF_INET6;
		from.sin6_port = htons(40000);
		inet_pton(AF_INET6, "fd66::2", &from.sin6_addr);
		fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
		return bind(fd, (struct sockaddr *)&from, sizeof(from)) == 0;
	}));
	Bytes packet = {11, 1, 2, 3};
	AddOption6(packet, 1, DUID);
	struct sockaddr_in6 to = {};
	to.sin6_family = AF_INET6;
	to.sin6_port = htons(547);
	inet_pton(AF_INET6, "fd66::1", &to.sin6_addr);
	ASSERT_GT(sendto(fd, packet.data(), packet.size(), 0, (struct sockaddr *)&to, sizeof(to)), 0);
	struct pollfd wait[2] = {{fd, POLLIN, 0}, {lan.v6, POLLIN, 0}};
	EXPECT_EQ(poll(wait, 2, 1000), 0);
	close(fd);

	/* mutated messages with nested options do not stop the service */
	Bytes message = {3, 1, 2, 3};
	AddOption6(message, 1, DUID);
	AddOption6(message, 2, SERVER_DUID);
	AddOption6(message, 3, {0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 24, 0xfd, 0x66, 0, 0,
							0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0,  0,    0,    0, 0});
	AddOption6(message, 25, {0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0});
	AddOption6(message, 39, {0, 3, 'p', 'c', 0});
	to.sin6_addr = {};
	inet_pton(AF_INET6, "ff02::1:2", &to.sin6_addr);
	to.sin6_scope_id = lan.client_index;
	std::mt19937 random(1);
	for (int i = 0; i < 4000; i++) {
		Bytes mutated = message;
		for (int flip = 0; flip < 4; flip++) {
			mutated[random() % mutated.size()] = random();
		}
		mutated[0] = 1 + random() % 11;
		if (i % 2) {
			mutated.resize(1 + random() % mutated.size());
		}
		sendto(lan.v6, mutated.data(), mutated.size(), 0, (struct sockaddr *)&to, sizeof(to));
		if (i % 100 == 0) {
			usleep(10000);
		}
	}
	usleep(300000);
	uint8_t drain[1600];
	while (recv(lan.v6, drain, sizeof(drain), MSG_DONTWAIT) > 0) {
	}
	ASSERT_TRUE(server.IsRunning());
	Dhcp6Client client(lan);
	Bytes options;
	AddOption6(options, 1, DUID);
	AddOption6(options, 3, {0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0});
	EXPECT_GT(client.Exchange(1, options).size(), 4u);
}

/* another interface of the router, such as the WAN side */
TEST_F(DHCP, other_interfaces_are_not_answered)
{
	Lan wan("w", "10.67.0");
	ASSERT_TRUE(wan.Start());
	ASSERT_TRUE(server.Start(Config("dhcp_server.ipv4.conflict-detect no\ndhcp_server.ipv6.enable yes\n"
									"dhcp_server.ipv6.range fd66::100-fd66::1ff\n")));
	ASSERT_TRUE(wan.InClient([&] { return Sh("sleep 2"); }));

	DhcpClient outside(wan);
	Message message;
	outside.Send(Client(1));
	EXPECT_FALSE(outside.Receive(message, 500));

	ASSERT_TRUE(wan.InClient([&] {
		int fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6);
		int hops = 255;
		setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, wan.client_if.c_str(), wan.client_if.size() + 1);
		setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));
		struct sockaddr_in6 to = {};
		to.sin6_family = AF_INET6;
		to.sin6_scope_id = wan.client_index;
		inet_pton(AF_INET6, "ff02::2", &to.sin6_addr);
		const uint8_t solicit[8] = {133, 0, 0, 0, 0, 0, 0, 0};
		sendto(fd, solicit, sizeof(solicit), 0, (struct sockaddr *)&to, sizeof(to));
		struct pollfd wait = {fd, POLLIN, 0};
		bool advertised = false;
		while (poll(&wait, 1, 1000) > 0) {
			uint8_t data[1500];
			advertised |= recv(fd, data, sizeof(data), 0) > 0 && data[0] == 134;
		}
		close(fd);
		return !advertised;
	}));

	DhcpClient inside(lan);
	EXPECT_NE(inside.Lease(Client(2)), "");
}

TEST_F(DHCP, follows_the_interface_when_it_changes)
{
	ASSERT_TRUE(server.Start(Config("dhcp_server.ipv4.conflict-detect no\n")));
	std::string address;
	{
		DhcpClient client(lan);
		address = client.Lease(Client(1));
		ASSERT_NE(address, "");
	}

	/* another address and mask of the router */
	ASSERT_TRUE(
		Sh("ip addr del 10.66.0.1/24 dev " + lan.server_if + " && ip addr add 10.66.0.2/16 dev " + lan.server_if));
	{
		DhcpClient client(lan);
		EXPECT_TRUE(WaitFor([&] {
			Message offer = client.Exchange(Client(1));
			return offer.type == 2 && offer.Option(54) == "10.66.0.2" && offer.Option(1) == "255.255.0.0" &&
				   offer.Option(3) == "10.66.0.2" && offer.Address() == address;
		}));
	}

	/* the interface is deleted and comes back later, as when the network restarts */
	lan.Remove();
	sleep(2);
	ASSERT_TRUE(lan.Start());
	DhcpClient client(lan);
	bool offered = false;
	for (int i = 0; i < 12 && !offered; i++) {
		Message offer = client.Exchange(Client(1));
		offered = offer.type == 2 && offer.Address() == address;
	}
	EXPECT_TRUE(offered);
}

TEST_F(DHCP, leases_survive_a_jump_of_the_wall_clock)
{
	clock_offset = (time_t *)mmap(nullptr, sizeof(time_t), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	ASSERT_NE(clock_offset, MAP_FAILED);
	ASSERT_TRUE(server.Start(
		Config("dhcp_server.ipv4.conflict-detect no\ndhcp_server.lease-time 600\n", "10.66.0.100-10.66.0.101")));
	DhcpClient client(lan);
	std::string first = client.Lease(Client(1));
	std::string second = client.Lease(Client(2));
	ASSERT_NE(first, "");
	ASSERT_NE(second, "");

	/* NTP sets the clock of a router without RTC */
	time_t before = std::stoll(LeaseFile());
	*clock_offset = 100000000;
	usleep(2500000);
	EXPECT_NE(LeaseFile().find(first), std::string::npos) << LeaseFile();
	EXPECT_EQ(client.Exchange(Client(3)).type, 0) << "an address in use was offered again";
	EXPECT_EQ(client.Exchange(Client(1)).Address(), first);
	ASSERT_TRUE(LeaseFile().size() > 0);
	EXPECT_NEAR((double)(std::stoll(LeaseFile()) - before), 100000000, 30);

	munmap(clock_offset, sizeof(time_t));
	clock_offset = nullptr;
}

namespace
{

/* what one IA of a reply holds */
struct Binding {
	bool answered{false};
	int status{0};
	/* address or prefix, and its lifetimes */
	std::map<std::string, std::pair<uint32_t, uint32_t>> items;

	/* the only item still valid */
	std::string Current() const
	{
		for (const auto &item : items) {
			if (item.second.second != 0) {
				return item.first;
			}
		}
		return "";
	}
};

uint32_t Get32(const Bytes &data, size_t at)
{
	return (uint32_t)data[at] << 24 | data[at + 1] << 16 | data[at + 2] << 8 | data[at + 3];
}

void Put32(Bytes &out, uint32_t value)
{
	for (int shift = 24; shift >= 0; shift -= 8) {
		out.push_back(value >> shift);
	}
}

Binding Ask(Dhcp6Client &client, uint8_t type, const Bytes &duid, bool pd = false, const std::string &item = "",
			int timeout_ms = 1500)
{
	Bytes ia;
	Put32(ia, 1);
	Put32(ia, 0);
	Put32(ia, 0);
	if (!item.empty()) {
		struct in6_addr addr = {};
		inet_pton(AF_INET6, item.substr(0, item.find('/')).c_str(), &addr);
		Bytes data;
		if (pd) {
			data = {0, 0, 0, 0, 0, 0, 0, 0, (uint8_t)std::stoi(item.substr(item.find('/') + 1))};
		}
		data.insert(data.end(), addr.s6_addr, addr.s6_addr + 16);
		if (!pd) {
			data.resize(24);
		}
		AddOption6(ia, pd ? 26 : 5, data);
	}

	Bytes options;
	AddOption6(options, 1, duid);
	if (type == 3 || type == 5 || type == 8 || type == 9) {
		AddOption6(options, 2, SERVER_DUID);
	}
	AddOption6(options, pd ? 25 : 3, ia);

	Binding result;
	Bytes reply = client.Exchange(type, options, timeout_ms);
	if (reply.size() < 4) {
		return result;
	}
	result.answered = true;
	Bytes status = Find6(reply, 4, 13);
	Bytes answer = Find6(reply, 4, pd ? 25 : 3);
	if (answer.size() >= 12) {
		Bytes inner = Find6(answer, 12, 13);
		status = inner.empty() ? status : inner;
		for (size_t i = 12; i + 4 <= answer.size(); i += 4 + (answer[i + 2] << 8 | answer[i + 3])) {
			Bytes data(answer.begin() + i + 4, answer.begin() + i + 4 + (answer[i + 2] << 8 | answer[i + 3]));
			char text[INET6_ADDRSTRLEN] = {0};
			if (answer[i + 1] == 5) {
				inet_ntop(AF_INET6, data.data(), text, sizeof(text));
				result.items[text] = {Get32(data, 16), Get32(data, 20)};
			} else if (answer[i + 1] == 26) {
				inet_ntop(AF_INET6, data.data() + 9, text, sizeof(text));
				result.items[std::string(text) + "/" + std::to_string(data[8])] = {Get32(data, 0), Get32(data, 4)};
			}
		}
	}
	result.status = status.size() >= 2 ? status[0] << 8 | status[1] : 0;
	return result;
}

/* receives a datagram and tells the address it was sent to */
ssize_t ReceiveTo(int fd, Bytes &data, struct in6_addr &to)
{
	char control[CMSG_SPACE(sizeof(struct in6_pktinfo))];
	struct iovec iov = {data.data(), data.size()};
	struct msghdr msg = {};
	msg.msg_iov = &iov;
	msg.msg_iovlen = 1;
	msg.msg_control = control;
	msg.msg_controllen = sizeof(control);
	ssize_t len = recvmsg(fd, &msg, 0);
	for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); len > 0 && cmsg != nullptr; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
		if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO) {
			to = ((struct in6_pktinfo *)CMSG_DATA(cmsg))->ipi6_addr;
		}
	}
	return len;
}

/* solicits and returns the router advertisement */
Bytes Advertisement(Lan &lan, int hops = 255)
{
	Bytes advert;
	lan.InClient([&] {
		int fd = socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6);
		setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, lan.client_if.c_str(), lan.client_if.size() + 1);
		setsockopt(fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops));
		struct sockaddr_in6 to = {};
		to.sin6_family = AF_INET6;
		to.sin6_scope_id = lan.client_index;
		inet_pton(AF_INET6, "ff02::2", &to.sin6_addr);
		int on = 1;
		setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on));
		const uint8_t solicit[8] = {133, 0, 0, 0, 0, 0, 0, 0};
		sendto(fd, solicit, sizeof(solicit), 0, (struct sockaddr *)&to, sizeof(to));
		struct pollfd wait = {fd, POLLIN, 0};
		while (advert.empty() && poll(&wait, 1, 2000) > 0) {
			Bytes data(1500);
			struct in6_addr to_addr = {};
			ssize_t len = ReceiveTo(fd, data, to_addr);
			if (len >= 16 && data[0] == 134 && !IN6_IS_ADDR_MULTICAST(&to_addr)) {
				data.resize(len);
				advert = data;
			}
		}
		close(fd);
		return true;
	});
	return advert;
}

/* prefix -> preferred and valid lifetime of the prefix options */
std::map<std::string, std::pair<uint32_t, uint32_t>> Prefixes(const Bytes &advert)
{
	std::map<std::string, std::pair<uint32_t, uint32_t>> found;
	for (size_t i = 16; i + 8 <= advert.size() && advert[i + 1] != 0; i += advert[i + 1] * 8) {
		if (advert[i] == 3 && i + 32 <= advert.size()) {
			char text[INET6_ADDRSTRLEN] = {0};
			inet_ntop(AF_INET6, &advert[i + 16], text, sizeof(text));
			found[text] = {Get32(advert, i + 8), Get32(advert, i + 4)};
		}
	}
	return found;
}

/* The interface id odhcpd 25.12 gives these client identifiers, with its default pool. */
const struct {
	const char *duid;
	const char *suffix;
} ODHCPD_VECTORS[] = {
#include "odhcpd-vectors.inc"
};

Bytes Hex(const std::string &text)
{
	Bytes data;
	for (size_t i = 0; i + 1 < text.size(); i += 2) {
		data.push_back(std::stoi(text.substr(i, 2), nullptr, 16));
	}
	return data;
}

const char *const MANAGED = "dhcp_server.ipv6.enable yes\ndhcp_server.ipv6.mode managed,pd\n";

/* both sides can send once duplicate detection of their link local addresses is over */
void WaitForLink(Lan &lan)
{
	auto usable = [](const std::string &ifname) {
		const std::string show = "ip -6 addr show dev " + ifname + " scope link";
		return Sh(show + " | grep -q inet6 && ! " + show + " tentative | grep -q inet6");
	};
	EXPECT_TRUE(WaitFor([&] { return usable(lan.server_if) && lan.InClient([&] { return usable(lan.client_if); }); }))
		<< "no link local address";
}

} // namespace

TEST_F(DHCP, v6_offers_the_interface_ids_odhcpd_offers)
{
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	Dhcp6Client client(lan);
	for (const auto &vector : ODHCPD_VECTORS) {
		EXPECT_EQ(Ask(client, 1, Hex(vector.duid)).Current(), std::string("fd66::") + vector.suffix) << vector.duid;
	}
}

TEST_F(DHCP, v6_keeps_the_interface_id_over_a_prefix_change)
{
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	Dhcp6Client client(lan);
	std::string address = Ask(client, 3, DUID).Current();
	ASSERT_EQ(address.rfind("fd66::", 0), 0u) << address;
	std::string suffix = address.substr(6);

	ASSERT_TRUE(Sh("ip -6 addr add fd68::1/64 dev " + lan.server_if + " nodad && ip -6 addr del fd66::1/64 dev " +
				   lan.server_if));
	usleep(500000);
	Binding renewed = Ask(client, 5, DUID, false, address);
	EXPECT_EQ(renewed.Current(), "fd68::" + suffix);
	ASSERT_EQ(renewed.items.count(address), 1u) << "the old address is not taken back";
	EXPECT_EQ(renewed.items[address].second, 0u);
	EXPECT_TRUE(LeaseFileHas(" fd68::" + suffix + " ")) << LeaseFile();

	/* hosts that configured themselves stop using the old prefix too */
	auto prefixes = Prefixes(Advertisement(lan));
	ASSERT_EQ(prefixes.count("fd66::"), 1u);
	EXPECT_EQ(prefixes["fd66::"].first, 0u);
	EXPECT_GT(prefixes["fd66::"].second, 0u);
	EXPECT_GT(prefixes["fd68::"].first, 0u);
}

/* RFC 8415 18.3.11: clients that accept it are told at once that a prefix is gone */
TEST_F(DHCP, v6_tells_clients_to_renew_after_a_prefix_change)
{
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	Dhcp6Client client(lan);
	Bytes ia;
	Put32(ia, 1);
	Put32(ia, 0);
	Put32(ia, 0);

	/* the digest of the longer message needs a block of padding more */
	Bytes long_duid = {0, 2};
	long_duid.resize(62, 7);
	std::map<Bytes, Bytes> keys;
	auto request = [&](uint8_t type, const Bytes &duid, bool accept) {
		Bytes options;
		AddOption6(options, 1, duid);
		if (type != 6) {
			AddOption6(options, 2, SERVER_DUID);
		}
		AddOption6(options, 3, ia);
		if (accept) {
			AddOption6(options, 20, {});
		}
		return Find6(client.Exchange(type, options), 4, 11);
	};
	for (const Bytes &duid : {DUID, long_duid}) {
		Bytes auth = request(3, duid, true);
		ASSERT_EQ(auth.size(), 28u);
		EXPECT_EQ(auth[0], 3);
		EXPECT_EQ(auth[11], 1);
		keys[duid] = Bytes(auth.begin() + 12, auth.end());
	}
	ASSERT_NE(keys[DUID], keys[long_duid]);
	Bytes silent = DUID;
	silent.back() = 9;
	EXPECT_TRUE(request(3, silent, false).empty()) << "a key for a client that does not accept it";

	auto reconfigured = [&](int timeout_ms) {
		std::map<Bytes, int> seen;
		struct pollfd wait = {lan.v6, POLLIN, 0};
		while (poll(&wait, 1, timeout_ms) > 0) {
			Bytes data(1500);
			ssize_t len = recv(lan.v6, data.data(), data.size(), 0);
			if (len < 4 || data[0] != 10) {
				continue;
			}
			data.resize(len);
			Bytes duid = Find6(data, 4, 1);
			seen[duid]++;
			EXPECT_EQ(Find6(data, 4, 2), SERVER_DUID);
			EXPECT_EQ(Find6(data, 4, 19), Bytes({5}));
			if (Find6(data, 4, 11).size() != 28 || keys.count(duid) == 0) {
				ADD_FAILURE() << "no authentication, or not a client that accepts it";
				continue;
			}
			Bytes digest(data.end() - 16, data.end());
			std::fill(data.end() - 16, data.end(), 0);
			Bytes expected(16);
			unsigned int size = 0;
			HMAC(EVP_md5(), keys[duid].data(), 16, data.data(), data.size(), expected.data(), &size);
			EXPECT_EQ(digest, expected);
		}
		return seen;
	};

	ASSERT_TRUE(Sh("ip -6 addr add fd68::1/64 dev " + lan.server_if + " nodad && ip -6 addr del fd66::1/64 dev " +
				   lan.server_if));
	auto seen = reconfigured(1500);
	EXPECT_EQ(seen.size(), 2u);
	EXPECT_EQ(seen.count(DUID), 1u);
	EXPECT_EQ(seen.count(long_duid), 1u);

	/* one renews, as odhcp6c without repeating that it accepts, and is left alone; the other is told again */
	EXPECT_TRUE(request(5, DUID, false).empty());
	seen = reconfigured(4500);
	EXPECT_EQ(seen.count(DUID), 0u);
	EXPECT_GE(seen[long_duid], 1);

	/* the next changes reach both again */
	for (const std::string change : {"add fd66::1/64", "del fd68::1/64"}) {
		ASSERT_TRUE(Sh("ip -6 addr " + change + " dev " + lan.server_if + (change[0] == 'a' ? " nodad" : "")));
		seen = reconfigured(1500);
		EXPECT_EQ(seen.count(DUID), 1u) << change;
		EXPECT_EQ(seen.count(long_duid), 1u) << change;
		request(5, DUID, false);
		request(6, long_duid, false);
	}
}

TEST_F(DHCP, v6_takes_addresses_back_when_no_prefix_is_left)
{
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	Dhcp6Client client(lan);
	std::string address = Ask(client, 3, DUID).Current();
	ASSERT_EQ(address.rfind("fd66::", 0), 0u) << address;

	ASSERT_TRUE(Sh("ip -6 addr del fd66::1/64 dev " + lan.server_if));
	usleep(500000);
	Binding renewed = Ask(client, 5, DUID, false, address);
	ASSERT_EQ(renewed.items.count(address), 1u) << "the old address is not taken back";
	EXPECT_EQ(renewed.items[address].first, 0u);
	EXPECT_EQ(renewed.items[address].second, 0u);
}

TEST_F(DHCP, v6_lifetimes_and_router_lifetime_follow_the_upstream)
{
	ASSERT_TRUE(Sh("ip -6 addr change fd66::1/64 dev " + lan.server_if + " preferred_lft 1000 valid_lft 2000"));
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	Dhcp6Client client(lan);

	Binding binding = Ask(client, 3, DUID);
	ASSERT_EQ(binding.items.size(), 1u);
	auto lifetimes = binding.items.begin()->second;
	EXPECT_NEAR(lifetimes.first, 1000, 10);
	EXPECT_NEAR(lifetimes.second, 2000, 10);

	Bytes advert = Advertisement(lan);
	ASSERT_GT(advert.size(), 16u);
	EXPECT_EQ(advert[6] << 8 | advert[7], 1800);
	EXPECT_NEAR(Prefixes(advert)["fd66::"].first, 1000, 10);

	/* without a default route this router leads nowhere */
	ASSERT_TRUE(Sh("ip -6 route del default"));
	usleep(1500000);
	advert = Advertisement(lan);
	Sh("ip -6 route add default dev sdtest0");
	ASSERT_GT(advert.size(), 16u);
	EXPECT_EQ(advert[6] << 8 | advert[7], 0);
}

/* OpenWrt gives the LAN a /60: hosts configure themselves in the /64 of the LAN, the rest is not on this link */
TEST_F(DHCP, v6_hosts_configure_themselves_with_a_larger_prefix)
{
	const std::string accept = "/proc/sys/net/ipv6/conf/" + lan.client_if;
	ASSERT_TRUE(Sh("ip -6 addr add fd69::1/60 dev " + lan.server_if + " nodad"));
	ASSERT_TRUE(server.Start(Config("dhcp_server.ipv6.enable yes\ndhcp_server.ipv6.mode hybrid,pd\n")));
	WaitForLink(lan);
	ASSERT_TRUE(
		lan.InClient([&] { return Sh("echo 2 > " + accept + "/accept_ra && echo 1 > " + accept + "/autoconf"); }));

	EXPECT_FALSE(Advertisement(lan).empty());
	const std::string dev = " dev " + lan.client_if;
	EXPECT_TRUE(WaitFor([&] {
		return lan.InClient([&] { return Sh("ip -6 addr show" + dev + " to fd69::/64 | grep -q '/64 .*dynamic'"); });
	})) << "no address configured from the advertisement";
	EXPECT_TRUE(lan.InClient([&] { return Sh("ip -6 route show" + dev + " | grep -q '^fd69::/64 '"); }));
	EXPECT_FALSE(lan.InClient([&] { return Sh("ip -6 route show" + dev + " | grep -q '^fd69::/60 '"); }));
}

TEST_F(DHCP, v6_delegated_prefixes_have_routes)
{
	ASSERT_TRUE(Sh("ip -6 addr add fd69::1/56 dev " + lan.server_if + " nodad"));
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	Dhcp6Client client(lan);
	const std::string routes = "ip -6 route show dev " + lan.server_if + " proto 212 | grep -q ";

	std::string prefix = Ask(client, 3, DUID, true).Current();
	ASSERT_EQ(prefix, "fd69:0:0:4::/62") << "not the first free block";
	EXPECT_TRUE(Sh(routes + prefix + " && " + routes + "via"));

	/* a free hint is honoured */
	Bytes other = DUID;
	other.back() = 9;
	EXPECT_EQ(Ask(client, 3, other, true, "fd69:0:0:40::/62").Current(), "fd69:0:0:40::/62");

	Ask(client, 8, other, true, "fd69:0:0:40::/62");
	EXPECT_TRUE(WaitFor([&] { return !Sh(routes + "fd69:0:0:40::/62"); }));

	/* the route is found again after a crash, and removed when its lease is gone meanwhile */
	server.Stop(false);
	EXPECT_TRUE(Sh(routes + prefix));
	std::ofstream(lease_file) << "";
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	EXPECT_TRUE(WaitFor([&] { return !Sh(routes + prefix); }));
}

/* prefixes of different lengths hold different parts of the subnet id */
TEST_F(DHCP, v6_delegation_routes_survive_a_restart)
{
	const std::string dev = " dev " + lan.server_if;
	ASSERT_TRUE(Sh("ip -6 addr add fd6a::1/60" + dev + " nodad && ip -6 addr add fd69:0:0:4::1/62" + dev + " nodad"));
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	Dhcp6Client client(lan);

	Binding first = Ask(client, 3, DUID, true);
	ASSERT_EQ(first.items.size(), 2u);
	auto routed = [&] {
		for (const auto &item : first.items) {
			if (!Sh("ip -6 route show" + dev + " proto 212 | grep -q '^" + item.first + " via'")) {
				return false;
			}
		}
		return true;
	};
	EXPECT_TRUE(WaitFor(routed));

	server.Stop();
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	usleep(1500000);
	EXPECT_TRUE(routed());
	Binding renewed = Ask(client, 5, DUID, true, first.items.begin()->first);
	for (const auto &item : first.items) {
		ASSERT_EQ(renewed.items.count(item.first), 1u) << item.first;
		EXPECT_GT(renewed.items[item.first].second, 0u) << item.first;
	}
}

TEST_F(DHCP, v6_delegated_prefixes_never_overlap)
{
	ASSERT_TRUE(Sh("ip -6 addr add fd69:0:12:ff00::1/56 dev " + lan.server_if + " nodad"));
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	Dhcp6Client client(lan);
	Bytes other = DUID;
	other.back() = 9;

	/* a lease read from the file keeps its block */
	EXPECT_EQ(Ask(client, 3, DUID, true, "fd69:0:12:ff14::/62").Current(), "fd69:0:12:ff14::/62");
	server.Stop(false);
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	EXPECT_EQ(Ask(client, 3, other, true, "fd69:0:12:ff14::/62").Current(), "fd69:0:12:ff04::/62");
	EXPECT_EQ(Ask(client, 5, other, true, "fd69:0:12:ff04::/62").Current(), "fd69:0:12:ff04::/62");

	/* both ids are the same block of a smaller parent */
	ASSERT_TRUE(Sh("ip -6 addr add fd6a::1/60 dev " + lan.server_if +
				   " nodad && ip -6 addr del fd69:0:12:ff00::1/56 dev " + lan.server_if));
	usleep(500000);
	std::string first = Ask(client, 5, DUID, true, "fd69:0:12:ff14::/62").Current();
	std::string second = Ask(client, 5, other, true, "fd69:0:12:ff04::/62").Current();
	EXPECT_EQ(first.rfind("fd6a:", 0), 0u) << first;
	EXPECT_EQ(second.rfind("fd6a:", 0), 0u) << second;
	EXPECT_NE(first, second);
}

TEST_F(DHCP, v6_renew_of_an_unknown_binding_and_confirm)
{
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	Dhcp6Client client(lan);

	Binding unknown = Ask(client, 5, DUID, false, "fd66::100");
	EXPECT_EQ(unknown.status, 3) << "not NoBinding";
	EXPECT_TRUE(unknown.items.empty());
	EXPECT_EQ(LeaseFile().find("fd66::"), std::string::npos);

	EXPECT_FALSE(Ask(client, 4, DUID, false, "", 500).answered) << "nothing to confirm";
	EXPECT_EQ(Ask(client, 4, DUID, false, "fd66::100").status, 0);
	EXPECT_TRUE(Ask(client, 4, DUID, false, "fd66::100").answered);
	EXPECT_EQ(Ask(client, 4, DUID, false, "fd99::100").status, 4) << "not NotOnLink";
}

TEST_F(DHCP, v6_declined_address_is_not_given_out_again)
{
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	Dhcp6Client client(lan);
	std::string address = Ask(client, 3, DUID).Current();
	ASSERT_NE(address, "");

	/* a client cannot decline for another one */
	Bytes other = DUID;
	other.back() = 9;
	Ask(client, 9, other, false, address);
	EXPECT_EQ(Ask(client, 5, DUID, false, address).Current(), address);

	Ask(client, 9, DUID, false, address);
	std::string next = Ask(client, 3, DUID).Current();
	EXPECT_NE(next, "");
	EXPECT_NE(next, address);
}

TEST_F(DHCP, v6_takes_over_odhcpd_and_dnsmasq_leases)
{
	smartdns::TempFile odhcpd;
	std::string later = std::to_string(time(nullptr) + 3600);
	std::ofstream(odhcpd.GetPath()) << "# " << lan.server_if << " 00030001026600000002 1 laptop " << later
									<< " 7ab 128 fd00::7ab/128\n"
									<< "# " << lan.server_if << " 00030001026600000009 1 - " << later
									<< " 8 62 fd00:0:0:8::/62\n"
									<< "# " << lan.server_if << " 00030001026600000003 1 - 0 123 128\n"
									<< "# other 00030001026600000004 1 - " << later << " 456 128\n"
									<< "# br-lan 02:00:00:00:00:01 ipv4 x -1 a420032 32 10.66.0.50/32\n"
									<< "# " << lan.server_if << " zz 1 - x y\ngarbage\n";
	ASSERT_TRUE(Sh("ip -6 addr add fd69::1/56 dev " + lan.server_if + " nodad"));
	ASSERT_TRUE(
		server.Start(Config(std::string(MANAGED) + "dhcp_server.ipv6.odhcpd-lease-file " + odhcpd.GetPath() + "\n")));
	WaitForLink(lan);
	Dhcp6Client client(lan);
	EXPECT_EQ(Ask(client, 5, DUID).items.count("fd66::7ab"), 1u);
	Bytes router = DUID;
	router.back() = 9;
	EXPECT_EQ(Ask(client, 5, router, true).items.count("fd69:0:0:8::/62"), 1u);
	Bytes expired = DUID;
	expired.back() = 3;
	EXPECT_EQ(Ask(client, 5, expired).status, 3);
	EXPECT_TRUE(LeaseFileHas("1 fd66::7ab laptop 00:03:00:01:02:66:00:00:00:02")) << LeaseFile();
	server.Stop(false);

	/* dnsmasq's lines: its server identity and leases stay */
	std::ofstream(lease_file) << "duid 00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:77\n"
							  << later << " 1 fd66::4242 phone 00:03:00:01:02:66:00:00:00:02\n";
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	Bytes options;
	AddOption6(options, 1, DUID);
	AddOption6(options, 3, {0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0});
	Bytes advertise = client.Exchange(1, options);
	EXPECT_EQ(Find6(advertise, 4, 2), Hex("00010001aabbccdd020000000077"));
	Bytes ia = Find6(advertise, 4, 3);
	ASSERT_GE(ia.size(), 12u + 4 + 24);
	EXPECT_EQ(ia[12 + 4 + 14] << 8 | ia[12 + 4 + 15], 0x4242);
	EXPECT_TRUE(LeaseFileHas("duid 00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:77\n")) << LeaseFile();
	EXPECT_TRUE(LeaseFileHas(" 1 fd66::4242 phone ")) << LeaseFile();
}

TEST_F(DHCP, list_lines_are_repeated)
{
	std::string lines;
	for (int i = 1; i <= 200; i++) {
		char line[128];
		snprintf(line, sizeof(line), "dhcp_server.ipv4.static-lease 02:00:00:00:01:%02x,10.66.0.%d\n", i, 20 + i);
		lines += line;
	}
	ASSERT_TRUE(server.Start(Config(lines)));
	DhcpClient client(lan);
	for (int i : {1, 200}) {
		Request request = Client(0);
		request.mac[4] = 1;
		request.mac[5] = i;
		EXPECT_EQ(client.Exchange(request).Address(), "10.66.0." + std::to_string(20 + i));
	}
}

TEST_F(DHCP, v6_router_solicitations_from_off_link_are_ignored)
{
	/* the kernel of the client solicits on its own too, and would be answered */
	ASSERT_TRUE(lan.InClient(
		[&] { return Sh("echo 0 > /proc/sys/net/ipv6/conf/" + lan.client_if + "/router_solicitations"); }));
	ASSERT_TRUE(server.Start(Config(MANAGED)));
	WaitForLink(lan);
	/* a hop limit below 255 means the packet went through a router */
	EXPECT_TRUE(Advertisement(lan, 64).empty());
	EXPECT_FALSE(Advertisement(lan).empty());
}
