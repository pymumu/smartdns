#include "smartdns/dns_plugin.h"

#include <string.h>

unsigned int dns_plugin_api_version(void)
{
	return SMARTDNS_PLUGIN_API_VERSION;
}

int dns_plugin_init(struct dns_plugin *plugin)
{
	return 0;
}

int dns_plugin_exit(struct dns_plugin *plugin)
{
	const char **argv = dns_plugin_get_argv(plugin);
	return dns_plugin_get_argc(plugin) == 1 && strcmp(argv[0], "fail-exit") == 0 ? -1 : 0;
}
