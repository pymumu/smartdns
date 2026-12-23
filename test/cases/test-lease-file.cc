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

/* Changes of a DHCP lease file reach DNS, and plugin keys keep every line. */

/* before the smartdns headers: their max() macro breaks the standard library */
#include <cstdio>
#include <ctime>
#include <gtest/gtest.h>
#include <string>
#include <unistd.h>

#include "client.h"
#include "include/utils.h"
#include "server.h"
#include "smartdns/dns_conf.h"
#include "smartdns/dns_plugin.h"

namespace
{

/* dnsmasq keeps the file open and rewrites it where it is */
void WriteInPlace(const std::string &path, const std::string &content)
{
	FILE *file = fopen(path.c_str(), "w");
	ASSERT_NE(file, nullptr);
	fwrite(content.data(), 1, content.size(), file);
	fclose(file);
}

void WriteByRename(const std::string &path, const std::string &content)
{
	WriteInPlace(path + ".tmp", content);
	ASSERT_EQ(rename((path + ".tmp").c_str(), path.c_str()), 0);
}

std::string Lease(const std::string &ip, const std::string &name)
{
	return std::to_string(time(nullptr) + 3600) + " 02:00:00:00:00:01 " + ip + " " + name + " *\n";
}

std::string Address(const std::string &name, int port)
{
	smartdns::Client client;
	if (!client.Query(name + " A", port) || client.GetAnswerNum() != 1) {
		return "";
	}
	return client.GetAnswer()[0].GetData();
}

/* the tests run in parallel shards of one namespace: each has a port of its own */
class LeaseFile : public ::testing::Test
{
  protected:
	void Start(int port)
	{
		ASSERT_TRUE(server.Start("bind 127.0.0.1:" + std::to_string(port) +
								 "\nserver 127.0.0.1:61281\nlog-level error\ndnsmasq-lease-file " + leases.GetPath() +
								 "\n"));
	}

	void TearDown() override
	{
		server.Stop();
		unlink(leases.GetPath().c_str());
	}

	smartdns::TempFile leases;
	smartdns::Server server{smartdns::Server::CREATE_MODE_THREAD};
};

} // namespace

/* the query after the change comes from a server that sat idle meanwhile */
TEST_F(LeaseFile, a_replaced_file_is_read_within_a_second)
{
	Start(60281);
	sleep(2);
	WriteByRename(leases.GetPath(), Lease("192.0.2.10", "first"));
	usleep(1200 * 1000);
	EXPECT_EQ(Address("first", 60281), "192.0.2.10");

	sleep(2);
	WriteByRename(leases.GetPath(), Lease("192.0.2.11", "second"));
	usleep(1200 * 1000);
	EXPECT_EQ(Address("second", 60281), "192.0.2.11");
}

TEST_F(LeaseFile, a_file_written_in_place_is_read_once_it_settled)
{
	Start(60282);
	WriteByRename(leases.GetPath(), Lease("192.0.2.20", "alpha"));
	usleep(1200 * 1000);
	ASSERT_EQ(Address("alpha", 60282), "192.0.2.20");

	/* half a file: the writer has not finished */
	std::string next = Lease("192.0.2.21", "beta");
	WriteInPlace(leases.GetPath(), next.substr(0, next.size() - 8));
	dns_server_check_update_hosts();
	EXPECT_EQ(Address("alpha", 60282), "192.0.2.20");

	WriteInPlace(leases.GetPath(), next);
	sleep(3);
	EXPECT_EQ(Address("beta", 60282), "192.0.2.21");
}

TEST(PluginConfig, every_line_of_a_key_is_kept_and_a_reload_starts_over)
{
	smartdns::TempFile conf;
	ASSERT_TRUE(conf.Write("bind 127.0.0.1:60284\nx.list a\nx.other z\nx.list b\nx.list a\n"));

	for (int load = 0; load < 2; load++) {
		ASSERT_EQ(dns_server_load_conf(conf.GetPath().c_str()), 0);
		std::string values;
		for (int i = 0; smartdns_plugin_get_config_at("x.list", i) != nullptr; i++) {
			values += smartdns_plugin_get_config_at("x.list", i);
		}
		EXPECT_EQ(values, "aba");
		EXPECT_STREQ(smartdns_plugin_get_config("x.list"), "a");
		EXPECT_STREQ(smartdns_plugin_get_config("x.other"), "z");
		EXPECT_EQ(smartdns_plugin_get_config_at("x.list", -1), nullptr);
		EXPECT_EQ(smartdns_plugin_get_config("x.none"), nullptr);
		dns_server_load_exit();
	}
}
