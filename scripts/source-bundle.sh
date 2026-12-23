#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Packs the complete source of a release build into
# dist/mt76-osx-<version>-source.tar.gz: this project at HEAD, hostap at the
# pinned commit and the OpenSSL release tarball. Run after scripts/package.sh.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(tr -d ' \n' < "$ROOT/VERSION")"
NAME="mt76-osx-$VERSION-source"
DIST="$ROOT/dist"
WORK="$ROOT/build/source-bundle"
HOSTAP_COMMIT="$(sed -n 's/^HOSTAP_COMMIT=//p' "$ROOT/scripts/build-wpa.sh")"
OPENSSL_VERSION="$(sed -n 's/^VERSION=//p' "$ROOT/scripts/build-openssl.sh")"
OPENSSL_TARBALL="$ROOT/build/downloads/openssl-$OPENSSL_VERSION.tar.gz"

[ -f "$OPENSSL_TARBALL" ] || { echo "$OPENSSL_TARBALL is missing: run scripts/build-openssl.sh" >&2; exit 1; }
git -C "$ROOT/build/hostap" cat-file -e "$HOSTAP_COMMIT^{commit}" 2>/dev/null ||
	{ echo "build/hostap lacks $HOSTAP_COMMIT: run make daemon" >&2; exit 1; }

rm -rf "$WORK"
mkdir -p "$WORK/$NAME" "$DIST"
git -C "$ROOT" archive --format=tar --prefix=mt76-osx/ HEAD | tar -C "$WORK/$NAME" -xf -
git -C "$ROOT/build/hostap" archive --format=tar --prefix=hostap/ "$HOSTAP_COMMIT" |
	tar -C "$WORK/$NAME" -xf -
cp "$OPENSSL_TARBALL" "$WORK/$NAME/"
cat > "$WORK/$NAME/README" <<TXT
Complete source for mt76-osx $VERSION:
  mt76-osx/   this project ($(git -C "$ROOT" rev-parse HEAD))
  hostap/     wpa_supplicant, commit $HOSTAP_COMMIT
  openssl-$OPENSSL_VERSION.tar.gz
To build, see mt76-osx/README.md. To build the driver and mt76ctl without
network access, in mt76-osx/:
  mkdir -p build/downloads && cp ../openssl-$OPENSSL_VERSION.tar.gz build/downloads/
  scripts/build-openssl.sh
  HOSTAP_TREE="\$PWD/../hostap" OPENSSL_PREFIX="\$PWD/build/openssl" make daemon app
Only the packaged menu bar app (scripts/build-app.sh) needs a download more, the
Sparkle update framework.
TXT
COPYFILE_DISABLE=1 tar -C "$WORK" -czf "$DIST/$NAME.tar.gz" "$NAME"
rm -rf "$WORK"
cd "$DIST"
touch SHA256SUMS
sums="$(grep -v "  $NAME.tar.gz\$" SHA256SUMS || true)"
{
	[ -z "$sums" ] || echo "$sums"
	shasum -a 256 "$NAME.tar.gz"
} > SHA256SUMS
echo "packed $DIST/$NAME.tar.gz"
