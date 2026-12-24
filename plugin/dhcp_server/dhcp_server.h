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

#ifndef SMART_DNS_PLUGIN_DHCP_SERVER_H
#define SMART_DNS_PLUGIN_DHCP_SERVER_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "smartdns/dns_plugin.h"
#include "smartdns/tlog.h"
#include "smartdns/util.h"

#include <net/if.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define DHCP_MAX_RANGES 16
#define DHCP_MAX_DNS 8
#define DHCP_MAX_NTP 8
/* Per address family, the default limit of dnsmasq. */
#define DHCP_MAX_LEASES 1000
#define DHCP_MAX_STATIC 1000
#define DHCP_NAME_LEN 64
#define DHCP_CLID_LEN 255
#define DHCP_DUID_LEN 128
#define DHCP_MIN_LEASE_TIME 120
#define DHCP_DECLINE_BACKOFF 600
/* A successful address probe is trusted this long; at most this many probes are sent in that time. */
#define DHCP_PING_CACHE_TIME 30
#define DHCP_PING_MAX 6
#define DHCP_PING_WAIT_MS 1000
/* a change of the wall clock by more than this many seconds is a jump */
#define DHCP_CLOCK_JUMP 5

#define DHCP_PORT_SERVER 67
#define DHCP_PORT_CLIENT 68
#define DHCPV6_PORT_SERVER 547
#define DHCPV6_PORT_CLIENT 546

#define DHCP_IPV6_F_SLAAC 0x01
#define DHCP_IPV6_F_MANAGED 0x02
#define DHCP_IPV6_F_OTHER_CONFIG 0x04
#define DHCP_IPV6_F_PD 0x08
#define DHCP_MAX_IPV6_PREFIXES 8
/* prefixes of the link, served and deprecated */
#define DHCP_MAX_PREFIXES 16
#define DHCP_DECLINE_TIME 3600
/* an advertised binding is held this long for the request */
#define DHCPV6_ADVERTISE_HOLD 60
/* marks the routes of delegations, so that they are found again after a restart */
#define DHCP_ROUTE_PROTO 212
#define DHCP_MAX_IPV6_DNS_SERVERS 8

/* configuration ---------------------------------------------------------- */

/* One configured value. A ';' separated smartdns.conf list gives one setting per item. */
struct dhcp_setting {
	int key;
	char *value;
};

struct dhcp_settings {
	struct dhcp_setting *items;
	int count;
};

struct dhcp_static_lease {
	uint8_t mac[6];
	uint32_t ip;
	char hostname[DHCP_NAME_LEN];
	time_t declined;
};

struct dhcp_static_lease6 {
	uint8_t mac[6];
	int has_mac;
	uint8_t duid[DHCP_DUID_LEN];
	int duid_len;
	uint32_t iaid;
	int has_iaid;
	struct in6_addr addr;
	int prefix_relative;
	char hostname[DHCP_NAME_LEN];
	struct dhcp_static_lease6 *next;
};

struct dhcp_static_pd {
	uint8_t duid[DHCP_DUID_LEN];
	int duid_len;
	uint32_t iaid;
	struct in6_addr prefix;
	int prefix_len;
	struct dhcp_static_pd *next;
};

struct dhcp_ipv4_range {
	uint32_t start; /* host byte order */
	uint32_t end;
};

struct dhcp_ipv6_prefix {
	struct in6_addr prefix;
	int len;
};

/* a prefix of the link with the monotonic times its lifetimes end */
struct dhcp_prefix {
	struct in6_addr prefix;
	int len;
	int64_t preferred_until; /* 0: deprecated */
	int64_t valid_until;
};

struct dhcp_ipv4_option {
	uint8_t code;
	uint8_t len;
	uint8_t data[255];
};

struct dhcp_conf {
	int enable;
	char ifname[IF_NAMESIZE];
	uint32_t lease_time;
	char lease_file[256];

	int enable_ip4;
	struct dhcp_ipv4_range ranges[DHCP_MAX_RANGES];
	int range_count;
	uint32_t subnet; /* network byte order, as are the addresses below */
	uint32_t gateway;
	uint32_t dns[DHCP_MAX_DNS];
	int dns_count;
	uint32_t ntp[DHCP_MAX_NTP];
	int ntp_count;
	char domain_name[256];
	char domain_search[256];
	struct dhcp_ipv4_option *options;
	int option_count;
	struct dhcp_static_lease *statics;
	int static_count;
	int conflict_detect;

	int enable_ip6;
	unsigned int ipv6_flags;
	int ipv6_range; /* the pool of interface ids is the one of this range */
	struct in6_addr range_start6;
	struct in6_addr range_end6;
	int ipv6_constructor; /* the range has no prefix of its own */
	struct dhcp_ipv6_prefix ipv6_prefixes[DHCP_MAX_IPV6_PREFIXES];
	int ipv6_prefix_count;
	int hostid_len;
	char odhcpd_lease_file[256];
	struct in6_addr dns_servers6[DHCP_MAX_IPV6_DNS_SERVERS];
	int dns_server6_count;
	struct dhcp_static_lease6 *static_leases6;
	struct dhcp_static_pd *static_pds;
	int static6_count;
	int ipv6_pd_prefix_len;
	uint32_t ra_mtu;
	uint8_t server_duid[DHCP_DUID_LEN];
	int server_duid_len;
	int server_duid_set; /* configured */
};

/* Option names, in the order of the DHCP_KEY_* values. */
extern const char *const dhcp_key_names[];
extern const int dhcp_key_count;
int dhcp_key_is_list(int key);
int dhcp_key_find(const char *name);

int dhcp_settings_add(struct dhcp_settings *settings, int key, const char *value);
void dhcp_settings_remove(struct dhcp_settings *settings, int index);
int dhcp_settings_copy(struct dhcp_settings *to, const struct dhcp_settings *from);
void dhcp_settings_free(struct dhcp_settings *settings);
int dhcp_settings_load(struct dhcp_settings *settings);

/* Parses and validates everything that does not depend on the interface. */
int dhcp_conf_parse(struct dhcp_conf *conf, const struct dhcp_settings *settings, char *err, size_t err_len);
/* Fills the defaults that come from the interface address and checks subnet membership. */
int dhcp_conf_apply_interface(struct dhcp_conf *conf, uint32_t addr, uint32_t mask, char *err, size_t err_len);
void dhcp_conf_free(struct dhcp_conf *conf);
char *dhcp_trim(char *str);
/* Keeps the first label of a client supplied name when it is a safe host name, else makes it empty. */
void dhcp_clean_name(char *name, size_t name_len, const void *data, size_t data_len);

/* state ------------------------------------------------------------------ */

struct dhcp_client {
	uint8_t htype;
	uint8_t hlen;
	uint8_t hwaddr[16];
	uint8_t clid[DHCP_CLID_LEN];
	int clid_len;
};

struct dhcp_lease {
	uint32_t ip;
	struct in6_addr ipv6;
	int is_ipv6;
	int is_pd;
	int prefix_len;
	uint64_t suffix;        /* interface id of an address */
	uint32_t subnet;        /* subnet id of a delegated prefix */
	struct in6_addr router; /* link local address of a delegating client, for its route */
	int active;             /* 0: only advertised (DHCPv6) */
	uint32_t routed;        /* prefixes the kernel has a route of this delegation for */
	uint32_t iaid;
	uint8_t htype;
	uint8_t hlen;
	uint8_t hwaddr[16];
	uint8_t *clid;
	int clid_len;
	uint8_t duid[DHCP_DUID_LEN];
	int duid_len;
	time_t expires; /* 0: never */
	int loaded;     /* expires is the stamp of an earlier run, read from the lease file */
	char hostname[DHCP_NAME_LEN];
	struct dhcp_lease *next;
};

struct dhcp_ping_result {
	uint32_t ip;
	time_t time;
};

struct dhcp_server {
	struct dhcp_conf conf;
	struct dhcp_lease *leases;
	uint32_t server_ip;
	struct in6_addr server_ip6; /* link local address of the interface */
	uint32_t addr_epoch[DHCP_MAX_RANGES];
	struct dhcp_prefix prefixes[DHCP_MAX_PREFIXES];
	int prefix_count;
	uint64_t pd_space; /* subnets of the longest parent prefix */
	int has_default_route;
	int routes_dirty;
	int leases_loaded; /* only then is a route without a lease a stale one */
	struct dhcp_ping_result pings[DHCP_PING_MAX];
	int leases_changed; /* address or name set changed: write now */
	int leases_touched; /* only expiry times changed: write later */
	time_t leases_saved;
	int sock4;
	int sock6;
	int ra_sock;
	int netlink_fd;
	int event_fd;
	int ifindex;
	uint32_t server_mask;
	int64_t clock_offset; /* wall clock minus monotonic clock */
	time_t last_ra_time;
	int ra_repeat; /* further advertisements of a change, sent soon */
	struct dhcpv6_reconf *reconfs;
	uint64_t reconf_replay;
};

void dhcp_leases_load(struct dhcp_server *srv);
void dhcp_leases_save(struct dhcp_server *srv);
/* Writes the lease file when needed; expiry only changes are coalesced. */
void dhcp_leases_flush(struct dhcp_server *srv);
void dhcp_leases_prune(struct dhcp_server *srv, time_t now);
void dhcp_leases_free(struct dhcp_server *srv);
/* Keeps the remaining time of what this process granted when the wall clock is set. */
void dhcp_leases_clock_jump(struct dhcp_server *srv, time_t delta);
struct dhcp_lease *dhcp_lease_new(struct dhcp_server *srv, int is_ipv6);
void dhcp_remove_lease(struct dhcp_server *srv, struct dhcp_lease *lease);
void dhcp_lease_set_name(struct dhcp_server *srv, struct dhcp_lease *lease, const char *name);

struct dhcp_lease *dhcp4_lease_by_client(struct dhcp_server *srv, const struct dhcp_client *client);
struct dhcp_lease *dhcp4_lease_by_ip(struct dhcp_server *srv, uint32_t ip);
struct dhcp_static_lease *dhcp4_static_by_client(struct dhcp_server *srv, const struct dhcp_client *client);
/* Address for a DISCOVER, 0 if none. requested is option 50 or 0. Records nothing. */
uint32_t dhcp4_offer(struct dhcp_server *srv, const struct dhcp_client *client, uint32_t requested);
/* Creates or renews the lease of addr. Returns NULL and the lease, or why the request is refused. */
const char *dhcp4_commit(struct dhcp_server *srv, const struct dhcp_client *client, uint32_t addr, int selecting,
						 uint32_t lease_time, const char *name, struct dhcp_lease **lease);
void dhcp4_decline(struct dhcp_server *srv, const struct dhcp_client *client, uint32_t addr);

/* Sends an echo request on the served interface, 1 when the address answers. */
int dhcp_ping(struct dhcp_server *srv, uint32_t addr);

/* DHCPv6 bindings -------------------------------------------------------- */

void dhcpv6_clear_host_bits(struct in6_addr *addr, int prefix_len);
int dhcpv6_addr_in_prefix(const struct in6_addr *addr, const struct in6_addr *prefix, int prefix_len);
uint64_t dhcpv6_suffix(const struct in6_addr *addr);
void dhcpv6_address(struct in6_addr *out, const struct in6_addr *prefix, uint64_t suffix);
/* The prefix of a delegation within a parent, -1 when the parent is too small. */
int dhcpv6_delegated(struct in6_addr *out, const struct dhcp_prefix *parent, const struct dhcp_lease *lease);
int dhcpv6_on_link(const struct dhcp_server *srv, const struct in6_addr *addr);

/* Lifetimes to hand out now, limited by the lease time. */
uint32_t dhcp_prefix_preferred(const struct dhcp_server *srv, const struct dhcp_prefix *prefix);
uint32_t dhcp_prefix_valid(const struct dhcp_server *srv, const struct dhcp_prefix *prefix);
int dhcp_prefixes_refresh(struct dhcp_server *srv);
/* Adds and removes the routes of delegated prefixes. */
void dhcp_routes_sync(struct dhcp_server *srv);

struct dhcp_lease *dhcpv6_find_lease(struct dhcp_server *srv, int is_pd, const uint8_t *duid, int duid_len,
									 uint32_t iaid);
struct dhcp_lease *dhcpv6_assign(struct dhcp_server *srv, int is_pd, const uint8_t *duid, int duid_len, uint32_t iaid,
								 const struct in6_addr *hint, int hint_len, int commit);
void dhcpv6_decline(struct dhcp_server *srv, struct dhcp_lease *lease);

int dhcpv6_parse_duid(const char *text, uint8_t *duid, int max);
void dhcpv6_write_leases(struct dhcp_server *srv, FILE *fp);
void dhcpv6_load_line(struct dhcp_server *srv, time_t expires, const char *iaid, char *address, const char *name,
					  const char *duid);
void dhcpv6_import_odhcpd(struct dhcp_server *srv, const char *path);

/* Reconfigure ------------------------------------------------------------ */

#define DHCPV6_RECONF_AUTH_LEN 28

/* A client gets a reply about its bindings; accept: it can be told to renew. Returns 0 and the data of the
 * authentication option with its key for the reply, else -1. */
int dhcpv6_reconf_answered(struct dhcp_server *srv, const uint8_t *duid, int duid_len, const struct in6_addr *addr,
						   int accept, uint8_t auth[DHCPV6_RECONF_AUTH_LEN]);
/* The client has renewed without saying whether it accepts: what it said before stays, it has been told. */
void dhcpv6_reconf_renewed(struct dhcp_server *srv, const uint8_t *duid, int duid_len, const struct in6_addr *addr);
/* The prefixes have changed: tells the clients to renew, until they do. */
void dhcpv6_reconf_start(struct dhcp_server *srv);
/* Sends what is due, called every second. */
void dhcpv6_reconf_run(struct dhcp_server *srv);
void dhcpv6_reconf_free(struct dhcp_server *srv);

/* protocol --------------------------------------------------------------- */

struct dhcp_packet {
	uint8_t op;
	uint8_t htype;
	uint8_t hlen;
	uint8_t hops;
	uint32_t xid;
	uint16_t secs;
	uint16_t flags;
	uint32_t ciaddr;
	uint32_t yiaddr;
	uint32_t siaddr;
	uint32_t giaddr;
	uint8_t chaddr[16];
	uint8_t sname[64];
	uint8_t file[128];
	uint32_t cookie;
	uint8_t options[];
};

struct dhcpv6_packet {
	uint8_t msg_type;
	uint8_t transaction_id[3];
	uint8_t options[];
};

/* dst is the destination address of the received datagram. */
void dhcp_handle_v4_packet(struct dhcp_server *srv, const void *buf, size_t len, uint32_t dst);
void dhcp_handle_v6_packet(struct dhcp_server *srv, const void *buf, size_t len, const struct sockaddr_in6 *from);
void dhcp_send_ra(struct dhcp_server *srv, const struct sockaddr_in6 *to);

/* service ---------------------------------------------------------------- */

/* Settings of the running service. */
const struct dhcp_settings *dhcp_service_settings(void);
/* Validates settings, then restarts the service with them. Leases are kept. */
int dhcp_service_apply(const struct dhcp_settings *settings, char *err, size_t err_len);

/* the header of an older core does not declare it */
unsigned int dns_plugin_api_version(void);

/* Only built where the core has a config provider interface. */
int dhcp_provider_init(void) __attribute__((weak));

#endif
