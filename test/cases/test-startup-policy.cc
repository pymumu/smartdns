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
