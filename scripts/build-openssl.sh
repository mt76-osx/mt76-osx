#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds static OpenSSL libraries for macOS 14 and later in build/openssl, for
# release builds: Homebrew's libraries target the macOS they were built on.
# Then build with: OPENSSL_PREFIX="$PWD/build/openssl" make daemon
set -euo pipefail

VERSION=3.5.10
SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
URL="https://github.com/openssl/openssl/releases/download/openssl-$VERSION/openssl-$VERSION.tar.gz"

# The daemon runs as root and needs no configuration. OpenSSL would otherwise
# look for one where it was built, which on another Mac may be anyone's folder.
OPTIONS="no-shared no-tests no-docs no-apps no-module no-autoload-config
	--openssldir=/usr/local/mt76/ssl"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PREFIX="$ROOT/build/openssl"
WORK="$ROOT/build/openssl-src"
# Kept: scripts/source-bundle.sh ships it with each release.
TARBALL="$ROOT/build/downloads/openssl-$VERSION.tar.gz"

# What was built, and how, so that a change here builds it again.
STAMP="$VERSION $OPTIONS"
if [ -f "$PREFIX/lib/libcrypto.a" ] && [ -f "$TARBALL" ] &&
	[ "$(cat "$PREFIX/STAMP" 2>/dev/null)" = "$STAMP" ]; then
	echo "OpenSSL $VERSION already built in $PREFIX"
	exit 0
fi

rm -rf "$WORK" "$PREFIX"
mkdir -p "$WORK"
"$ROOT/scripts/fetch.sh" "$URL" "$SHA256" "$TARBALL"
tar -C "$WORK" -xzf "$TARBALL"
cd "$WORK/openssl-$VERSION"
export MACOSX_DEPLOYMENT_TARGET=14.0
# shellcheck disable=SC2086 # several words
./Configure darwin64-arm64-cc $OPTIONS \
	--prefix="$PREFIX" --libdir=lib -mmacosx-version-min=14.0 > "$WORK/configure.log"
make -j"$(sysctl -n hw.ncpu)" build_libs > "$WORK/build.log" 2>&1 || {
	tail -30 "$WORK/build.log" >&2
	exit 1
}
make install_dev > "$WORK/install.log" 2>&1
echo "$STAMP" > "$PREFIX/STAMP"
rm -rf "$WORK"
echo "built OpenSSL $VERSION in $PREFIX"
