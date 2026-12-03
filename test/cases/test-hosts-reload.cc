/* hosts-file reloads must preserve source priority and remove obsolete records. */
#include "include/utils.h"
#include "gtest/gtest.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <fstream>
#include <sys/stat.h>

#include "dns_conf/dhcp_lease_dnsmasq.h"
#include "dns_conf/dns_conf.h"
#include "dns_conf/host_file.h"
#include "dns_conf/ptr.h"

class HostsReload : public ::testing::Test
{
  protected:
	std::string dir, config, dnsmasq, odhcpd;
	std::vector<std::string> paths;
	bool loaded = false;

	std::string Write(const std::string &name, const std::string &data)
	{
		std::string path = dir + "/" + name;
		std::ofstream file(path);
		file << data;
		EXPECT_TRUE(file.good());
		paths.push_back(path);
		return path;
	}

	void Load(const std::string &extra)
	{
		if (loaded) {
			dns_server_load_exit();
		}
		config = Write("smartdns.conf", "bind 127.0.0.1:60053\nserver 127.0.0.1:61053\nlocal-domain -\n"
										"dnsmasq-lease-file " +
											dnsmasq + "\nodhcpd-lease-file " + odhcpd + "\n" + extra);
		loaded = true;
		ASSERT_EQ(dns_server_load_conf(config.c_str()), 0);
	}

	void SetUp() override
	{
		char path[] = "/tmp/smartdns_reload.XXXXXX";
		ASSERT_NE(mkdtemp(path), nullptr);
		dir = path;
		ASSERT_EQ(chmod(dir.c_str(), 0755), 0);
		dnsmasq = Write("dnsmasq", "");
		odhcpd = Write("odhcpd", "");
		Load("");
	}

	void TearDown() override
	{
		if (loaded) {
			dns_server_load_exit();
		}
		for (auto &path : paths) {
			unlink(path.c_str());
		}
		rmdir((dir + "/include").c_str());
		rmdir(dir.c_str());
	}

	struct dns_hosts *Host(const char *name, int type = DNS_T_A)
	{
		struct dns_hosts *host;
		for (auto &bucket : dns_hosts_table.hosts) {
			hlist_for_each_entry(host, &bucket, node)
			{
				if (host->dns_type == type && strcasecmp(host->domain, name) == 0) {
					return host;
				}
			}
		}
		return nullptr;
	}

	void ExpectIP(const char *name, const char *ip, int type = DNS_T_A)
	{
		auto host = Host(name, type);
		ASSERT_NE(host, nullptr) << name;
		ASSERT_FALSE(host->is_soa) << name;
		char address[INET6_ADDRSTRLEN];
		ASSERT_NE(inet_ntop(type == DNS_T_A ? AF_INET : AF_INET6, host->ipv6_addr, address, sizeof(address)), nullptr);
		EXPECT_STREQ(address, ip);
		EXPECT_GT(dns_hosts_record_num, 0);
	}

	std::string Ptr(const char *name)
	{
		struct dns_ptr *ptr;
		for (auto &bucket : dns_ptr_table.ptr) {
			hlist_for_each_entry(ptr, &bucket, node)
			{
				if (strcmp(ptr->ptr_domain, name) == 0) {
					return ptr->hostname;
				}
			}
		}
		return "";
	}

	void Age(const std::string &path)
	{
		struct timespec times[2] = {{time(nullptr) - 60, 0}, {time(nullptr) - 60, 0}};
		ASSERT_EQ(utimensat(AT_FDCWD, path.c_str(), times, 0), 0);
	}
};

TEST_F(HostsReload, UpdateAndRemoveAddressesAliasesAndPtr)
{
	auto file = Write("hosts", "192.0.2.1 old alias\n2001:db8::1 old\n");
	Load("local-domain lan\nhosts-file " + file + "\n");
	ExpectIP("alias", "192.0.2.1");
	EXPECT_EQ(Ptr("1.2.0.192.in-addr.arpa"), "old");
	EXPECT_EQ(_conf_hosts_file_update(time(nullptr) + 31), -1);

	Write("hosts", "192.0.2.2 new\n2001:db8::2 new\n");
	EXPECT_EQ(_conf_hosts_file_update(time(nullptr)), -1);
	ExpectIP("old", "192.0.2.1");
	ASSERT_EQ(_conf_hosts_file_update(time(nullptr) + 31), 0);
	ExpectIP("new", "192.0.2.2");
	ExpectIP("new.lan", "2001:db8::2", DNS_T_AAAA);
	EXPECT_EQ(Host("old"), nullptr);
	EXPECT_EQ(Host("old", DNS_T_AAAA), nullptr);
	EXPECT_EQ(Host("old.lan"), nullptr);
	EXPECT_EQ(Host("alias", DNS_T_AAAA), nullptr);
	EXPECT_TRUE(Ptr("1.2.0.192.in-addr.arpa").empty());
	EXPECT_EQ(Ptr("2.2.0.192.in-addr.arpa"), "new");

	Write("hosts", "");
	ASSERT_EQ(_conf_hosts_file_update(time(nullptr) + 31), 0);
	EXPECT_EQ(Host("new"), nullptr);
	EXPECT_EQ(Host("new.lan", DNS_T_AAAA), nullptr);
	EXPECT_TRUE(Ptr("2.2.0.192.in-addr.arpa").empty());
}

TEST_F(HostsReload, GlobCreationDeletionAndPreservedMtimeReplacement)
{
	Load("hosts-file " + dir + "/*.hosts\n");
	auto file = Write("a.hosts", "192.0.2.1 a.test\n");
	EXPECT_EQ(_conf_hosts_file_update(time(nullptr)), -1);
	ASSERT_EQ(_conf_hosts_file_update(time(nullptr) + 31), 0);
	ExpectIP("a.test", "192.0.2.1");

	struct stat st;
	ASSERT_EQ(stat(file.c_str(), &st), 0);
	auto replacement = Write("replacement", "192.0.2.2 b.test\n");
	struct timespec times[2] = {st.st_atim, st.st_mtim};
	ASSERT_EQ(utimensat(AT_FDCWD, replacement.c_str(), times, 0), 0);
	ASSERT_EQ(rename(replacement.c_str(), file.c_str()), 0);
	ASSERT_EQ(_conf_hosts_file_update(time(nullptr) + 31), 0);
	EXPECT_EQ(Host("a.test"), nullptr);
	ExpectIP("b.test", "192.0.2.2");

	ASSERT_EQ(unlink(file.c_str()), 0);
	ASSERT_EQ(_conf_hosts_file_update(time(nullptr) + 31), 0);
	EXPECT_EQ(Host("b.test"), nullptr);
	EXPECT_EQ(dns_hosts_record_num, 0);
}

TEST_F(HostsReload, MoreThan32FilesAndPatternsKeepConfigurationOrder)
{
	std::string conf;
	for (int i = 0; i < 40; i++) {
		auto path = Write(std::to_string(i) + ".hosts", "192.0.2.1 host" + std::to_string(i) + ".test\n");
		conf += "hosts-file " + path + "\n";
	}
	Load(conf);
	ExpectIP("host39.test", "192.0.2.1");
	Write("39.hosts", "192.0.2.2 host39.test\n");
	ASSERT_EQ(_conf_hosts_file_update(time(nullptr) + 31), 0);
	ExpectIP("host39.test", "192.0.2.2");

	Load("hosts-file " + dir + "/*.hosts\n");
	ExpectIP("host39.test", "192.0.2.2");
	Write("39.hosts", "192.0.2.3 host39.test\n");
	ASSERT_EQ(_conf_hosts_file_update(time(nullptr) + 31), 0);
	ExpectIP("host39.test", "192.0.2.3");
}

TEST_F(HostsReload, RelativePatternBelongsToIncludedConfiguration)
{
	ASSERT_EQ(mkdir((dir + "/include").c_str(), 0755), 0);
	Write("hosts", "192.0.2.9 wrong.test\n");
	Write("include/hosts", "192.0.2.1 right.test\n");
	auto included = Write("include/extra.conf", "hosts-file ./hosts\n");
	Load("conf-file " + included + "\n");
	ExpectIP("right.test", "192.0.2.1");
	Write("include/hosts", "192.0.2.2 right.test\n");
	ASSERT_EQ(_conf_hosts_file_update(time(nullptr) + 31), 0);
	ExpectIP("right.test", "192.0.2.2");
	EXPECT_EQ(Host("wrong.test"), nullptr);
}

TEST_F(HostsReload, FailedOpenPreservesRecordsAndRetries)
{
	auto first = Write("a.hosts", "192.0.2.1 a.test\n");
	auto second = Write("b.hosts", "192.0.2.2 b.test\n");
	Load("hosts-file " + dir + "/*.hosts\n");
	Write("a.hosts", "192.0.2.3 a.test\n");
	Write("b.hosts", "192.0.2.4 b.test\n");
	ASSERT_EQ(chmod(first.c_str(), 0644), 0);
	ASSERT_EQ(chmod(second.c_str(), 0600), 0);

	uid_t owner = geteuid();
	if (owner == 0) {
		ASSERT_EQ(seteuid(65534), 0);
	} else {
		ASSERT_EQ(chmod(second.c_str(), 0000), 0);
	}
	int result = _conf_hosts_file_update(time(nullptr) + 31);
	if (owner == 0) {
		ASSERT_EQ(seteuid(owner), 0);
	} else {
		ASSERT_EQ(chmod(second.c_str(), 0600), 0);
	}
	EXPECT_EQ(result, -1);
	ExpectIP("a.test", "192.0.2.1");
	ExpectIP("b.test", "192.0.2.2");
	ASSERT_EQ(_conf_hosts_file_update(time(nullptr) + 31), 0);
	ExpectIP("a.test", "192.0.2.3");
	ExpectIP("b.test", "192.0.2.4");
}

TEST_F(HostsReload, LeasesDoNotOverrideHostsOrBypassSettling)
{
	auto file = Write("hosts", "192.0.2.1 conflict.test\n2001:db8::1 conflict.test\n");
	Load("hosts-file " + file + "\ndnsmasq-lease-file " + dnsmasq + "\nodhcpd-lease-file " + odhcpd + "\n");
	Write("dnsmasq", "0 00:11:22:33:44:55 192.0.2.9 conflict.test *\n"
					 "0 00:11:22:33:44:56 192.0.2.1 lease.test *\n");
	Write("odhcpd", "# br-lan 1234 0 conflict.test 0 1 128 2001:db8::9/128\n");
	Age(dnsmasq);
	Age(odhcpd);
	ASSERT_EQ(dns_server_check_update_hosts(), 0);
	ExpectIP("conflict.test", "192.0.2.1");
	ExpectIP("conflict.test", "2001:db8::1", DNS_T_AAAA);
	EXPECT_EQ(Ptr("1.2.0.192.in-addr.arpa"), "conflict.test");

	Write("hosts", "192.0.2.2 conflict.test\n");
	Write("dnsmasq", "0 00:11:22:33:44:55 192.0.2.8 conflict.test *\n");
	// A different old mtime makes this lease eligible without waiting in the test.
	struct timespec times[2] = {{time(nullptr) - 120, 0}, {time(nullptr) - 120, 0}};
	ASSERT_EQ(utimensat(AT_FDCWD, dnsmasq.c_str(), times, 0), 0);
	ASSERT_EQ(dns_server_check_update_hosts(), 0);
	ExpectIP("conflict.test", "192.0.2.1");
	Age(file);
	ASSERT_EQ(dns_server_check_update_hosts(), 0);
	ExpectIP("conflict.test", "192.0.2.2");

	ASSERT_EQ(unlink(file.c_str()), 0);
	ASSERT_EQ(dns_server_check_update_hosts(), 0);
	ExpectIP("conflict.test", "192.0.2.8");
	ExpectIP("conflict.test", "2001:db8::9", DNS_T_AAAA);
}

TEST_F(HostsReload, ExplicitPtrAndNewConfigurationSurviveReload)
{
	auto file = Write("hosts", "192.0.2.1 hosts.test\n");
	Load("expand-ptr-from-address yes\naddress /fixed.test/192.0.2.1\nhosts-file " + file + "\n");
	EXPECT_EQ(Ptr("1.2.0.192.in-addr.arpa"), "fixed.test");
	Write("hosts", "192.0.2.1 changed.test\n");
	ASSERT_EQ(_conf_hosts_file_update(time(nullptr) + 31), 0);
	EXPECT_EQ(Ptr("1.2.0.192.in-addr.arpa"), "fixed.test");

	Load("");
	EXPECT_EQ(_conf_hosts_file_update(time(nullptr) + 31), -1);
	EXPECT_EQ(Host("changed.test"), nullptr);
	EXPECT_TRUE(Ptr("1.2.0.192.in-addr.arpa").empty());
}
