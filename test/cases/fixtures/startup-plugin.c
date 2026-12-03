#include "smartdns/dns_plugin.h"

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
	return 0;
}
