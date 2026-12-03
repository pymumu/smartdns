#include "gtest/gtest.h"
#include "include/utils.h"
#include "smartdns/dns_plugin.h"
#include <dlfcn.h>

TEST(StartupPolicy, PluginExitKeepsCallbackCodeMapped)
{
	const char *path = "./target/startup-plugin.so";
	ASSERT_EQ(dns_server_plugin_init(), 0);
	Defer { dns_server_plugin_exit(); };
	ASSERT_EQ(dns_plugin_add(path, 0, nullptr, 0), 0);
	dns_server_plugin_exit();

	void *handle = dlopen(path, RTLD_LAZY | RTLD_NOLOAD);
	ASSERT_NE(handle, nullptr);
	dlclose(handle);
}

TEST(StartupPolicy, PluginLoaderRejectsMalformedPackedArguments)
{
	const char *path = "./target/startup-plugin.so";
	const char unterminated[] = {'x', 'y'};
	const char extra[] = {'x', '\0', 'y', '\0'};
	ASSERT_EQ(dns_server_plugin_init(), 0);
	Defer { dns_server_plugin_exit(); };
	EXPECT_NE(dns_plugin_add(path, 1, unterminated, sizeof(unterminated)), 0);
	EXPECT_NE(dns_plugin_add(path, 1, extra, sizeof(extra)), 0);
	EXPECT_NE(dns_plugin_add(path, 33, "", 0), 0);
	EXPECT_EQ(dns_plugin_add(path, 1, "xy", sizeof("xy")), 0);
}
