#include "gtest/gtest.h"
#include "include/utils.h"
#include "smartdns/dns_plugin.h"
#include <dlfcn.h>
#include <sys/wait.h>
#include <unistd.h>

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


TEST(StartupPolicy, PluginExitFailureTerminatesProcess)
{
	pid_t child = fork();
	ASSERT_GE(child, 0);
	if (child == 0) {
		const char args[] = "fail-exit";
		if (dns_server_plugin_init() != 0 || dns_plugin_add("./target/startup-plugin.so", 1, args, sizeof(args)) != 0) {
			_exit(2);
		}
		dns_server_plugin_exit();
		_exit(0);
	}

	int status = 0;
	ASSERT_EQ(waitpid(child, &status, 0), child);
	ASSERT_TRUE(WIFEXITED(status));
	EXPECT_EQ(WEXITSTATUS(status), EXIT_FAILURE);
}
