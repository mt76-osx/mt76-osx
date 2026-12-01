#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds wpa_supplicant with the mt76 driver compiled in:
#   build/mt76wland  the daemon (wpa_supplicant)
#   build/mt76cli    its control tool (wpa_cli)
#
# HOSTAP_REPO may name another clone source, such as a local mirror.
# The tests set MT76_LIB, MT76_OUT and MT76_EXTRA_CFLAGS to build a variant
# that runs on a simulated radio.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
OUT="${MT76_OUT:-$BUILD}"
SRC="$OUT/hostap"
LIB="${MT76_LIB:-$BUILD/libmt76sta.a}"
HOSTAP_REPO="${HOSTAP_REPO:-https://git.w1.fi/hostap.git}"
# A hostap master snapshot with the security fixes made after the 2.11 release.
HOSTAP_COMMIT=0ddd2aa450b1d6ca226e7d6eb18cd78a427b218d

OPENSSL="${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || true)}"
if [ ! -f "$OPENSSL/lib/libcrypto.a" ]; then
	echo "OpenSSL 3 with static libraries is required: brew install openssl@3" >&2
	exit 1
fi
if [ ! -f "$LIB" ]; then
	echo "$LIB is missing: run 'make lib' first" >&2
	exit 1
fi
case "$ROOT" in
*[[:space:]]*) echo "the project path must not contain spaces" >&2; exit 1 ;;
esac

if [ ! -d "$SRC/.git" ]; then
	mkdir -p "$OUT"
	git clone --quiet "$HOSTAP_REPO" "$SRC"
fi
git -C "$SRC" cat-file -e "$HOSTAP_COMMIT^{commit}" 2>/dev/null ||
	git -C "$SRC" fetch --quiet origin
git -C "$SRC" checkout --quiet --force "$HOSTAP_COMMIT"

git -C "$SRC" apply "$ROOT/scripts/mt76-survey.patch"

cp "$ROOT/daemon/wpa/driver_mt76.c" "$SRC/src/drivers/"
cp "$ROOT/daemon/wpa/l2_packet_mt76.c" "$SRC/src/l2_packet/"
cp "$ROOT/daemon/wpa/mt76_daemon.h" "$SRC/src/drivers/"
cp "$ROOT/daemon/wpa/mt76_daemon.h" "$SRC/src/l2_packet/"

# Register the driver. The checkout above restored the pristine files.
cat >> "$SRC/src/drivers/drivers.mak" <<'EOF'

ifdef CONFIG_DRIVER_MT76
DRV_CFLAGS += -DCONFIG_DRIVER_MT76
DRV_CFLAGS += -I$(MT76_ROOT)/daemon/usb -I$(MT76_ROOT)/daemon/hw
DRV_CFLAGS += -I$(MT76_ROOT)/daemon/wlan -I$(MT76_ROOT)/daemon/netif
DRV_WPA_OBJS += ../src/drivers/driver_mt76.o
NEED_SME=y
DRV_WPA_LIBS += $(MT76_LIB) -lobjc
DRV_WPA_LIBS += -framework Foundation -framework IOKit -framework IOUSBHost
DRV_WPA_LIBS += -framework CoreFoundation
endif
EOF
python3 - "$SRC/src/drivers/drivers.c" <<'EOF'
import sys

path = sys.argv[1]
text = open(path).read()
anchor = "const struct wpa_driver_ops *const wpa_drivers[] =\n{\n"
if text.count(anchor) != 1:
    sys.exit("drivers.c: cannot find the driver table")
decl = ("#ifdef CONFIG_DRIVER_MT76\n"
        "extern const struct wpa_driver_ops wpa_driver_mt76_ops;\n"
        "#endif /* CONFIG_DRIVER_MT76 */\n\n")
entry = ("#ifdef CONFIG_DRIVER_MT76\n"
         "\t&wpa_driver_mt76_ops,\n"
         "#endif /* CONFIG_DRIVER_MT76 */\n")
open(path, "w").write(text.replace(anchor, decl + anchor + entry))
EOF

cat > "$SRC/wpa_supplicant/.config" <<EOF
CONFIG_DRIVER_MT76=y
CONFIG_L2_PACKET=mt76
CONFIG_OS=unix
CONFIG_OSX=y
CONFIG_ELOOP=eloop
CONFIG_CTRL_IFACE=unix
CONFIG_BACKEND=file
CONFIG_TLS=openssl
CONFIG_SAE=y
CONFIG_DEBUG_FILE=y
CFLAGS += -I$OPENSSL/include -O2 -g ${MT76_EXTRA_CFLAGS:-}
LDFLAGS += ${MT76_EXTRA_CFLAGS:-}
EOF

# A directory holding only the static archives makes the linker choose them.
mkdir -p "$BUILD/openssl-static"
ln -sf "$OPENSSL/lib/libssl.a" "$BUILD/openssl-static/libssl.a"
ln -sf "$OPENSSL/lib/libcrypto.a" "$BUILD/openssl-static/libcrypto.a"

# The same oldest macOS as the rest of the project.
export MACOSX_DEPLOYMENT_TARGET=14.0
export MT76_ROOT="$ROOT"
export MT76_LIB="$LIB"
export LDFLAGS="-L$BUILD/openssl-static"
# The library is not one of make's dependencies, so always relink.
rm -f "$SRC/wpa_supplicant/wpa_supplicant"
if ! make -C "$SRC/wpa_supplicant" -j"$(sysctl -n hw.ncpu)" \
	wpa_supplicant wpa_cli > "$OUT/wpa-build.log" 2>&1; then
	grep -E -B2 -A4 'error:|Error |Undefined|ld:' "$OUT/wpa-build.log" | head -60 >&2
	echo "wpa_supplicant build failed; see $OUT/wpa-build.log" >&2
	exit 1
fi

# Swapped in as new files: writing over a running program kills it.
cp "$SRC/wpa_supplicant/wpa_supplicant" "$OUT/mt76wland.new"
mv -f "$OUT/mt76wland.new" "$OUT/mt76wland"
cp "$SRC/wpa_supplicant/wpa_cli" "$OUT/mt76cli.new"
mv -f "$OUT/mt76cli.new" "$OUT/mt76cli"
echo "built $OUT/mt76wland and $OUT/mt76cli"
