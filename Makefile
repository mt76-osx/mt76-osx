# SPDX-License-Identifier: GPL-3.0-or-later
CC ?= clang
BUILD := build

ARCHFLAGS ?=
OPT ?= -O2
CFLAGS_COMMON := $(ARCHFLAGS) $(OPT) -g -std=gnu11 -mmacosx-version-min=14.0 -Wall -Wextra \
	-Wno-unused-parameter -MMD -MP

# Hardware layer: the only code that sees the Linux compatibility headers.
HW_INC := -Icompat -Ithird_party/mt76 -Ithird_party/mt76/mt76x2
# Upstream files are built unmodified, so their warnings are not ours to fix.
VENDOR_FLAGS := $(HW_INC) -Wno-format -Wno-sign-compare -Wno-missing-field-initializers

VENDOR_SRC := $(wildcard third_party/mt76/*.c) $(wildcard third_party/mt76/mt76x2/*.c)
VENDOR_OBJ := $(VENDOR_SRC:%.c=$(BUILD)/%.o)
HW_SRC := $(wildcard daemon/hw/*.c)
HW_OBJ := $(HW_SRC:%.c=$(BUILD)/%.o)
USB_OBJ := $(BUILD)/daemon/usb/mt_usb.o
WLAN_SRC := $(wildcard daemon/wlan/*.c)
WLAN_OBJ := $(WLAN_SRC:%.c=$(BUILD)/%.o)
NETIF_SRC := $(wildcard daemon/netif/*.c)
NETIF_OBJ := $(NETIF_SRC:%.c=$(BUILD)/%.o)
# The rest of daemon/wpa is compiled by scripts/build-wpa.sh, inside hostap.
GLUE_SRC := daemon/wpa/mt76_daemon.c daemon/wpa/rx_queue.c daemon/wpa/survey.c
GLUE_OBJ := $(GLUE_SRC:%.c=$(BUILD)/%.o)

# Everything of ours that gets linked into wpa_supplicant.
LIB := $(BUILD)/libmt76sta.a
SIM_LIB := $(BUILD)/sim/libmt76sta.a
SIM_OBJ := $(BUILD)/sim/sim_radio.o

USB_LIBS := -framework Foundation -framework IOKit -framework IOUSBHost

DRIVER_OBJ := $(VENDOR_OBJ) $(HW_OBJ) $(USB_OBJ)

# Changes when a flag does or when a source file comes or goes, and then
# everything is built again. The old objects go at once: macOS's make compares
# times in whole seconds, and would keep those just built.
CONFIG := $(BUILD)/config.stamp
CONFIG_TEXT := $(CC) $(CFLAGS_COMMON) $(VENDOR_FLAGS) $(DRIVER_OBJ) $(WLAN_OBJ) \
	$(NETIF_OBJ) $(GLUE_OBJ)
STALE := $(DRIVER_OBJ) $(WLAN_OBJ) $(NETIF_OBJ) $(GLUE_OBJ) $(SIM_OBJ) $(LIB) $(SIM_LIB) \
	$(BUILD)/tools/mt76probe.o $(BUILD)/tools/mt76txcheck.o \
	$(BUILD)/mt76probe $(BUILD)/mt76txcheck
$(shell mkdir -p $(BUILD); echo '$(CONFIG_TEXT)' | cmp -s - $(CONFIG) || \
	{ rm -f $(STALE); echo '$(CONFIG_TEXT)' > $(CONFIG); })
REBUILD := Makefile $(CONFIG)

.PHONY: all probe lib daemon app simlib simtest dext-project clean
all: probe daemon app
lib: $(LIB)

daemon: $(LIB)
	scripts/build-wpa.sh

simlib: $(SIM_LIB)

app:
	cd app && swift build -c release

simtest: app
	tests/sim/build.sh
	python3 tests/sim/run.py

dext-project:
	cd dext && MT76_VERSION="$$(tr -d ' \n' < ../VERSION)" xcodegen

probe: $(BUILD)/mt76probe $(BUILD)/mt76txcheck

$(BUILD)/mt76txcheck: $(BUILD)/tools/mt76txcheck.o $(DRIVER_OBJ)
	$(CC) $(ARCHFLAGS) -o $@ $^ $(USB_LIBS)

$(BUILD)/mt76probe: $(BUILD)/tools/mt76probe.o $(DRIVER_OBJ)
	$(CC) $(ARCHFLAGS) -o $@ $^ $(USB_LIBS)

$(BUILD)/third_party/%.o: third_party/%.c $(REBUILD)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(VENDOR_FLAGS) -c $< -o $@

$(BUILD)/daemon/hw/%.o: daemon/hw/%.c $(REBUILD)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) $(HW_INC) -Wno-missing-field-initializers -Wno-sign-compare -c $< -o $@

# The 802.11 layer sees only mt_dev.h, never the Linux compatibility headers.
$(BUILD)/daemon/wlan/%.o: daemon/wlan/%.c $(REBUILD)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) -Idaemon/hw -Idaemon/wlan -c $< -o $@

$(BUILD)/daemon/netif/%.o: daemon/netif/%.c $(REBUILD)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) -Idaemon/netif -Idext/Shared -c $< -o $@

$(BUILD)/daemon/wpa/%.o: daemon/wpa/%.c $(REBUILD)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) -Idaemon/hw -Idaemon/wlan -c $< -o $@

$(LIB): $(DRIVER_OBJ) $(WLAN_OBJ) $(NETIF_OBJ) $(GLUE_OBJ) $(CONFIG)
	@rm -f $@
	ar -rcs $@ $(filter %.o,$^)

# The same daemon on a simulated radio, tested against hostapd.
$(SIM_OBJ): tests/sim/sim_radio.c $(REBUILD)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) -Idaemon/usb -Idaemon/hw -Idaemon/wlan -c $< -o $@

$(SIM_LIB): $(SIM_OBJ) $(WLAN_OBJ) $(NETIF_OBJ) $(GLUE_OBJ) $(CONFIG)
	@rm -f $@
	ar -rcs $@ $(filter %.o,$^)

$(BUILD)/daemon/usb/%.o: daemon/usb/%.m $(REBUILD)
	@mkdir -p $(@D)
	$(CC) $(ARCHFLAGS) $(OPT) -g -fobjc-arc -mmacosx-version-min=14.0 -Wall -Wextra -Wno-unused-parameter -MMD -MP -c $< -o $@

$(BUILD)/tools/%.o: tools/%.c $(REBUILD)
	@mkdir -p $(@D)
	$(CC) $(CFLAGS_COMMON) -Icompat -Idaemon/hw -Idaemon/usb -Idaemon/wlan -c $< -o $@

# Host-only tests under sanitizers: the 802.11 layer against a fake radio, the
# frame descriptors, and the parts of the wpa_supplicant glue that stand alone.
TEST_FLAGS := -std=gnu11 -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all \
	-Wall -Wextra -Wno-unused-parameter -Idaemon/hw -Idaemon/wlan -Idaemon/wpa -Itests

TESTS := units wlan frame glue

.PHONY: test $(TESTS:%=test-%)
test: $(TESTS:%=test-%)

$(TESTS:%=test-%):
	@mkdir -p $(BUILD)/tests
	$(CC) $(TEST_FLAGS) $^ -o $(BUILD)/tests/test_$(@:test-%=%)
	$(BUILD)/tests/test_$(@:test-%=%)

test-units: tests/test_units.c $(WLAN_SRC) tests/fake_dev.c daemon/netif/netif_log.c
test-wlan: tests/test_wlan.c $(WLAN_SRC) tests/fake_dev.c
test-frame: TEST_FLAGS += $(VENDOR_FLAGS)
test-frame: tests/test_frame.c daemon/hw/mt_frame.c
test-glue: tests/test_glue.c daemon/wpa/rx_queue.c daemon/wpa/survey.c \
	$(WLAN_SRC) tests/fake_dev.c

clean:
	rm -rf $(BUILD)

-include $(shell find $(BUILD) -name '*.d' 2>/dev/null)
