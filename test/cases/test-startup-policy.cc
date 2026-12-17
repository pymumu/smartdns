#include "client.h"
#include "server.h"
#include "include/utils.h"
#include "gtest/gtest.h"
#include <stdlib.h>
#include <dlfcn.h>
#include <limits.h>
#include <sys/wait.h>
#include <unistd.h>

#include "dns_conf/plugin.h"
#include "smartdns/dns_conf.h"
#include "smartdns/dns_plugin.h"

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

TEST(StartupPolicy, PluginConfigRejectsPackedArgumentOverflow)
{
	_config_plugin_table_init();
	Defer
	{
		_config_plugin_table_destroy();
		_config_plugin_table_conf_destroy();
	};
	char directive[] = "plugin";
	char path[PATH_MAX];
	ASSERT_NE(realpath("./target/startup-plugin.so", path), nullptr);
	std::string overflowing(sizeof(dns_conf_plugin::args), 'x');
	char *args[] = {directive, path, &overflowing[0], nullptr};
	EXPECT_EQ(_config_plugin(nullptr, 3, args), -1);
	args[2] = nullptr;
	EXPECT_EQ(_config_plugin(nullptr, 2, args), 0);
}

static bool check_failed_plugin_at_logger_shutdown;
extern "C" void __real_tlog_exit(void);
extern "C" void __wrap_tlog_exit(void)
{
	if (check_failed_plugin_at_logger_shutdown && dns_plugin_remove("./target/startup-plugin.so") == 0) {
		_exit(3);
	}
	__real_tlog_exit();
}

TEST(StartupPolicy, FailedPluginExitKeepsArgumentsThroughLoggerShutdown)
{
	pid_t child = fork();
	ASSERT_GE(child, 0);
	if (child == 0) {
		const char args[] = "fail-exit";
		if (dns_server_plugin_init() != 0 || dns_plugin_add("./target/startup-plugin.so", 1, args, sizeof(args)) != 0) {
			_exit(2);
		}
		check_failed_plugin_at_logger_shutdown = true;
		dns_server_plugin_exit();
		_exit(0);
	}

	int status = 0;
	ASSERT_EQ(waitpid(child, &status, 0), child);
	ASSERT_TRUE(WIFEXITED(status));
	EXPECT_EQ(WEXITSTATUS(status), EXIT_FAILURE);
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

TEST(StartupPolicy, PluginConfiguredTwiceDoesNotStopStartup)
{
	char plugin[PATH_MAX];
	ASSERT_NE(realpath("./target/startup-plugin.so", plugin), nullptr);

	smartdns::Server server;
	const std::string line = std::string("plugin ") + plugin + "\n";
	ASSERT_TRUE(server.Start("bind [::]:60053\naddress /example.com/1.2.3.4\n" + line + line));

	smartdns::Client client;
	ASSERT_TRUE(client.Query("example.com", 60053));
	ASSERT_EQ(client.GetAnswerNum(), 1);
	EXPECT_EQ(client.GetAnswer()[0].GetData(), "1.2.3.4");
}
