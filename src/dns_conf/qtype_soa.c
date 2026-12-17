/*************************************************************************
 *
 * Copyright (C) 2018-2025 Ruilin Peng (Nick) <pymumu@gmail.com>.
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

#include "qtype_soa.h"
#include "dns_conf_group.h"
#include "smartdns/lib/stringutil.h"

static int _conf_qtype_soa(uint8_t *soa_table, int argc, char *argv[])
{
	if (argc <= 1) {
		return -1;
	}

	uint8_t candidate[MAX_QTYPE_NUM / 8 + 1];
	memcpy(candidate, soa_table, sizeof(candidate));
	int clear = strcmp(argv[1], "-") == 0 || strncmp(argv[1], "-,", 2) == 0;
	if (argc == 2 && strcmp(argv[1], "-") == 0) {
		memset(soa_table, 0, sizeof(candidate));
		return 0;
	}

	int parsed = 0;
	for (int i = 1; i < argc; i++) {
		char input[DNS_MAX_OPT_LEN];
		if (strlen(argv[i]) >= sizeof(input)) {
			return -1;
		}
		safe_strncpy(input, argv[i], sizeof(input));
		char *save = NULL;
		for (char *token = strtok_r(input, ",", &save); token != NULL; token = strtok_r(NULL, ",", &save)) {
			if (i == 1 && token == input && clear && strcmp(token, "-") == 0) {
				continue;
			}
			char *next;
			long first = strtol(token, &next, 10);
			if (next == token || first < 0 || first > MAX_QTYPE_NUM) {
				return -1;
			}
			long last = first;
			if (*next == '-') {
				const char *range_end = next + 1;
				last = strtol(range_end, &next, 10);
				if (next == range_end) {
					return -1;
				}
			}
			if (*next != '\0' || last < first) {
				return -1;
			}
			if (last > MAX_QTYPE_NUM) {
				last = MAX_QTYPE_NUM;
			}
			for (long qtype = first; qtype <= last; qtype++) {
				uint8_t bit = 1U << (qtype % 8);
				if (clear) {
					candidate[qtype / 8] &= ~bit;
				} else {
					candidate[qtype / 8] |= bit;
				}
			}
			parsed++;
		}
	}
	if (parsed == 0) {
		return -1;
	}
	memcpy(soa_table, candidate, sizeof(candidate));
	return 0;
}

int _config_qtype_soa(void *data, int argc, char *argv[])
{
	return _conf_qtype_soa(_config_current_rule_group()->soa_table, argc, argv);
}
