# Copyright (C) 2018-2026 Ruilin Peng (Nick) <pymumu@gmail.com>.
#
# smartdns is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# smartdns is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

BIN=dhcp_server.so
BUILD_DIR ?= .
SRCS=$(wildcard *.c)
OBJS=$(patsubst %.c,$(BUILD_DIR)/%.o,$(SRCS))
DESTDIR :=
PREFIX := /usr

# cflags
ifndef CFLAGS
 ifdef DEBUG
  CFLAGS = -g -DDEBUG
 else
  CFLAGS = -O2
 endif
 CFLAGS +=-Wall -Wstrict-prototypes -fno-omit-frame-pointer -Wstrict-aliasing -funwind-tables -Wmissing-prototypes -Wshadow -Wextra -Wno-unused-parameter -Wno-implicit-fallthrough
endif

override CFLAGS +=-fPIC -I../../src/include
override CFLAGS += -DBASE_FILE_NAME='"$(notdir $<)"'
override CFLAGS += $(EXTRA_CFLAGS)

override LDFLAGS += -lpthread -shared $(EXTRA_LDFLAGS)

.PHONY: all clean install

all: $(BUILD_DIR)/$(BIN)

$(BUILD_DIR)/%.o: %.c dhcp_server.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/$(BIN): $(OBJS)
	$(CC) $(OBJS) -o $@ $(LDFLAGS)

clean:
	$(RM) $(OBJS) $(BUILD_DIR)/$(BIN)

install: all
	install -v -m 0644 -D -t $(DESTDIR)$(PREFIX)/lib/smartdns $(BUILD_DIR)/$(BIN)
