#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds the simulation: our daemon on a simulated radio (build/sim/mt76wland)
# and, from the same hostap commit, hostapd with the matching AP driver
# (build/sim/hostapd).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SIM="$ROOT/build/sim"
SAN="-fsanitize=address,undefined -fno-sanitize-recover=undefined"

make -C "$ROOT" -s simlib
MT76_LIB="$SIM/libmt76sta.a" MT76_OUT="$SIM" MT76_EXTRA_CFLAGS="$SAN" \
	"$ROOT/scripts/build-wpa.sh"

OPENSSL="${OPENSSL_PREFIX:-$(brew --prefix openssl@3)}"
SRC="$SIM/hostapd-src"
if [ ! -d "$SRC/.git" ]; then
	git clone --quiet "$SIM/hostap" "$SRC"
fi
COMMIT="$(git -C "$SIM/hostap" rev-parse HEAD)"
git -C "$SRC" cat-file -e "$COMMIT^{commit}" 2>/dev/null ||
	git -C "$SRC" fetch --quiet origin HEAD
# As in scripts/build-wpa.sh.
[ "$(git -C "$SRC" rev-parse HEAD)" = "$COMMIT" ] || rm -rf "$SRC/build"
git -C "$SRC" checkout --quiet --force "$COMMIT"

cp "$ROOT/tests/sim/driver_sim.c" "$SRC/src/drivers/"
{
	echo
	echo 'ifdef CONFIG_DRIVER_SIM'
	echo 'DRV_CFLAGS += -DCONFIG_DRIVER_SIM -I$(MT76_ROOT)/daemon/wlan'
	echo 'DRV_AP_OBJS += ../src/drivers/driver_sim.o'
	echo 'DRV_AP_LIBS += $(MT76_ROOT)/build/daemon/wlan/crypto.o'
	echo 'endif'
} >> "$SRC/src/drivers/drivers.mak"
python3 "$ROOT/scripts/register-driver.py" "$SRC/src/drivers/drivers.c" sim
# The Linux-only librt is added unconditionally here, and so is a Linux packet
# socket backend that this driver never uses.
sed -i '' -e '/^LIBS.* += -lrt$/d' \
	-e 's/l2_packet_linux\.o/l2_packet_none.o/' "$SRC/hostapd/Makefile"

{
	echo 'CONFIG_DRIVER_SIM=y'
	echo 'CONFIG_L2_PACKET=none'
	echo 'CONFIG_OS=unix'
	echo 'CONFIG_ELOOP=eloop'
	echo 'CONFIG_CTRL_IFACE=unix'
	echo 'CONFIG_TLS=openssl'
	echo 'CONFIG_SAE=y'
	echo "CFLAGS += -I$OPENSSL/include -O1 -g"
} > "$SRC/hostapd/.config"

export MT76_ROOT="$ROOT"
export LDFLAGS="-L$ROOT/build/openssl-static"
rm -f "$SRC/hostapd/hostapd"
if ! make -C "$SRC/hostapd" -j"$(sysctl -n hw.ncpu)" hostapd hostapd_cli \
	> "$SIM/hostapd-build.log" 2>&1; then
	grep -E -B2 -A4 'error:|Error |Undefined|ld:' "$SIM/hostapd-build.log" |
		head -60 >&2
	echo "hostapd build failed; see $SIM/hostapd-build.log" >&2
	exit 1
fi
cp "$SRC/hostapd/hostapd" "$SRC/hostapd/hostapd_cli" "$SIM/"
echo "built $SIM/hostapd"
