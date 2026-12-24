#include "include/utils.h"
#include "gtest/gtest.h"
#include <unistd.h>

TEST(OpenWrt, AutoUpdateRemovesOnlyItsExactCronEntry)
{
	smartdns::TempFile script;
	ASSERT_TRUE(script.Write(R"sh(
IPKG_INSTROOT="${1%/etc/init.d/smartdns}"
. "$1"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
SMARTDNS_CRONTAB="$root/crontab"
SMARTDNS_CRON_ENTRY_FILE="$root/managed"
restart_crond() { :; }
auto_update_day_time=5
auto_update_week_time='*'
cat > "$root/custom" <<'JOBS'
0 8 * * 2 /etc/init.d/smartdns updatefiles
0 5 * * * /etc/init.d/smartdns updatefiles && logger custom
# /etc/init.d/smartdns updatefiles
JOBS
cp "$root/custom" "$SMARTDNS_CRONTAB"
auto_update_cron_entry > "$SMARTDNS_CRON_ENTRY_FILE"
cat "$SMARTDNS_CRON_ENTRY_FILE" >> "$SMARTDNS_CRONTAB"
enable_auto_update
enable_auto_update
auto_update_day_time=9
enable_auto_update
cp "$root/custom" "$root/expected"
auto_update_cron_entry >> "$root/expected"
cmp "$root/expected" "$SMARTDNS_CRONTAB"
disable_auto_update
cmp "$root/custom" "$SMARTDNS_CRONTAB"
)sh"));
	const char *init = "../package/openwrt/files/etc/init.d/smartdns";
	if (access(init, R_OK) != 0) {
		init = "package/openwrt/files/etc/init.d/smartdns";
	}
	EXPECT_EQ(system(("sh -e " + script.GetPath() + " " + init).c_str()), 0);
}

TEST(OpenWrt, AutoUpdateReplacesLegacyCronEntryWithoutMarker)
{
	smartdns::TempFile script;
	ASSERT_TRUE(script.Write(R"sh(
IPKG_INSTROOT="${1%/etc/init.d/smartdns}"
. "$1"
root="$(mktemp -d)"
trap 'rm -rf "$root"' EXIT
SMARTDNS_CRONTAB="$root/crontab"
SMARTDNS_CRON_ENTRY_FILE="$root/managed"
restart_crond() { :; }
auto_update_day_time=9
auto_update_week_time='*'
cat > "$root/custom" <<'JOBS'
0 5 * * * /etc/init.d/smartdns updatefiles && logger custom
0 5 * * 1-5 /etc/init.d/smartdns updatefiles
0  5 * * * /etc/init.d/smartdns updatefiles
# /etc/init.d/smartdns updatefiles
JOBS
cp "$root/custom" "$SMARTDNS_CRONTAB"
legacy='15 * * * 2 /etc/init.d/smartdns updatefiles'
printf '%s\n' "$legacy" >> "$SMARTDNS_CRONTAB"
enable_auto_update
cp "$root/custom" "$root/expected"
auto_update_cron_entry >> "$root/expected"
cmp "$root/expected" "$SMARTDNS_CRONTAB"
disable_auto_update
cmp "$root/custom" "$SMARTDNS_CRONTAB"
printf '%s\n' "$legacy" >> "$SMARTDNS_CRONTAB"
disable_auto_update
cmp "$root/custom" "$SMARTDNS_CRONTAB"
)sh"));
	const char *init = "../package/openwrt/files/etc/init.d/smartdns";
	if (access(init, R_OK) != 0) {
		init = "package/openwrt/files/etc/init.d/smartdns";
	}
	EXPECT_EQ(system(("sh -e " + script.GetPath() + " " + init).c_str()), 0);
}
