#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Builds everything and packs a release in dist/:
#
#   mt76-osx-<version>.dmg, mt76-osx-latest.dmg   MT76.app to drag to Applications;
#                                                 it installs the driver itself
#   mt76-osx-macos-arm64.tar.gz                   the same app with install.sh,
#                                                 for installing from Terminal
#   SHA256SUMS
#
#   scripts/package.sh             build, then pack
#   scripts/package.sh --no-build  pack what build/ already holds
#
# Signing: with MACOS_SIGNING_IDENTITY set (a "Developer ID Application"
# identity in the keychain), every program is signed with the hardened
# runtime. With notarization credentials too (APPLE_API_KEY_PATH,
# APPLE_API_KEY_ID and APPLE_API_ISSUER), the app and the disk image are
# notarized and stapled. Without them: signed ad hoc, no disk image.
# scripts/release.env, if present, may set these (see release.env.example).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck disable=SC1091
[ -f "$ROOT/scripts/release.env" ] && . "$ROOT/scripts/release.env"
VERSION="$(tr -d ' \n' < "$ROOT/VERSION")"
NAME="mt76-osx-$VERSION"
DIST="$ROOT/dist"
STAGE="$DIST/$NAME"
IDENTITY="${MACOS_SIGNING_IDENTITY:-}"
KEYCHAIN_ARGS=()
[ -n "${MACOS_SIGNING_KEYCHAIN:-}" ] && KEYCHAIN_ARGS=(--keychain "$MACOS_SIGNING_KEYCHAIN")

say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
have_notary() {
	[ -n "${APPLE_API_KEY_PATH:-}" ] && [ -n "${APPLE_API_KEY_ID:-}" ] &&
		[ -n "${APPLE_API_ISSUER:-}" ] && [ -f "$APPLE_API_KEY_PATH" ]
}
notarize() {
	xcrun notarytool submit "$1" --key "$APPLE_API_KEY_PATH" \
		--key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER" \
		--wait --timeout 30m --output-format json > "$DIST/notary.json" || true
	if ! grep -q '"status" *: *"Accepted"' "$DIST/notary.json"; then
		cat "$DIST/notary.json" >&2
		id="$(sed -n 's/.*"id" *: *"\([^"]*\)".*/\1/p' "$DIST/notary.json" | head -1)"
		if [ -n "$id" ]; then
			xcrun notarytool log "$id" --key "$APPLE_API_KEY_PATH" \
				--key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER" >&2 || true
		fi
		echo "notarization of $1 failed" >&2
		exit 1
	fi
	rm -f "$DIST/notary.json"
}
sign() {
	if [ -n "$IDENTITY" ]; then
		codesign --force --sign "$IDENTITY" ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"} \
			--options runtime --timestamp "$@"
	else
		# No hardened runtime: it refuses libraries of another team, and
		# without an identity not even Sparkle and the app share one.
		codesign --force --sign - "$@"
	fi
}

cd "$ROOT"
if [ "${1:-}" != --no-build ]; then
	say "Build"
	# OpenSSL built for macOS 14, not the build machine's macOS.
	scripts/build-openssl.sh
	OPENSSL_PREFIX="$ROOT/build/openssl" make daemon app
	scripts/build-app.sh
fi
for f in build/mt76wland build/mt76cli app/.build/release/mt76ctl build/MT76.app; do
	[ -e "$f" ] || { echo "missing $f: build first" >&2; exit 1; }
done
# build/ may be older than VERSION, or made by a plain "make".
built="$(plutil -extract CFBundleShortVersionString raw build/MT76.app/Contents/Info.plist)"
if [ "$built" != "$VERSION" ]; then
	echo "build/MT76.app is version $built, not $VERSION: run scripts/build-app.sh" >&2
	exit 1
fi
if [ "$(cat build/mt76wland.openssl 2>/dev/null)" != "$ROOT/build/openssl" ]; then
	echo "build/mt76wland does not use the OpenSSL for macOS 14 in build/openssl:" \
		"run scripts/package.sh without --no-build" >&2
	exit 1
fi

say "Stage $NAME"
rm -rf "$DIST"
mkdir -p "$STAGE"
APP="$STAGE/MT76.app"
ditto build/MT76.app "$APP"
DRIVER="$APP/Contents/Resources/driver"
P="$DRIVER/payload"
mkdir -p "$P/bin" "$P/libexec" "$P/share/mt76/firmware"
install -m 755 build/mt76wland build/mt76cli "$P/libexec/"
install -m 755 app/.build/release/mt76ctl "$P/bin/mt76ctl"
install -m 755 scripts/mt76-up.sh "$P/bin/mt76-up"
install -m 644 firmware/*.bin firmware/UPSTREAM_COMMIT "$P/share/mt76/firmware/"
install -m 644 packaging/org.mt76osx.mt76d.plist packaging/org.mt76osx.menubar.plist \
	"$P/share/mt76/"
install -m 755 scripts/uninstall.sh "$P/share/mt76/uninstall.sh"
echo "$VERSION" > "$P/share/mt76/VERSION"
cp -R LICENSE LICENSES README.md "$P/share/mt76/"
install -m 755 scripts/install.sh "$DRIVER/"

say "Sign (${IDENTITY:-ad hoc})"
# Inside out: the programs first, then the app that seals them.
sign "$P/libexec/mt76wland" "$P/libexec/mt76cli" "$P/bin/mt76ctl"
FW="$APP/Contents/Frameworks/Sparkle.framework"
for item in "$FW/Versions/B/Autoupdate" "$FW/Versions/B/Updater.app" "$FW"/Versions/B/XPCServices/*.xpc; do
	[ -e "$item" ] && sign --preserve-metadata=entitlements "$item"
done
sign "$FW"
sign "$APP"
codesign --verify --strict --deep "$APP"

if [ -n "$IDENTITY" ] && have_notary; then
	say "Notarize the app (a few minutes)"
	ditto -c -k --keepParent "$APP" "$DIST/MT76-notarize.zip"
	notarize "$DIST/MT76-notarize.zip"
	rm -f "$DIST/MT76-notarize.zip"
	xcrun stapler staple "$APP"
	spctl -a -vv -t execute "$APP"
fi

say "Archive for Terminal installs"
install -m 755 scripts/install.sh scripts/uninstall.sh "$STAGE/"
cp -R LICENSE LICENSES README.md "$STAGE/"
# Archives made on macOS otherwise carry extended attributes as ._ files.
COPYFILE_DISABLE=1 tar -C "$DIST" -czf "$DIST/mt76-osx-macos-arm64.tar.gz" "$NAME"
SUMS=(mt76-osx-macos-arm64.tar.gz)

if [ -n "$IDENTITY" ] && have_notary; then
	say "Disk image"
	DMG="$DIST/$NAME.dmg"
	IMG="$DIST/dmg"
	mkdir -p "$IMG"
	ditto "$APP" "$IMG/MT76.app"
	ln -s /Applications "$IMG/Applications"
	hdiutil create -volname "MT76" -srcfolder "$IMG" -ov -format UDZO "$DMG" >/dev/null
	rm -rf "$IMG"
	codesign --force --sign "$IDENTITY" ${KEYCHAIN_ARGS[@]+"${KEYCHAIN_ARGS[@]}"} --timestamp "$DMG"
	notarize "$DMG"
	xcrun stapler staple "$DMG"

	say "Check the disk image as a downloader gets it"
	spctl -a -vv -t open --context context:primary-signature "$DMG"
	MNT="$(mktemp -d)"
	hdiutil attach "$DMG" -nobrowse -readonly -quiet -mountpoint "$MNT"
	spctl -a -vv -t execute "$MNT/MT76.app"
	xcrun stapler validate "$MNT/MT76.app"
	hdiutil detach "$MNT" -quiet
	rmdir "$MNT" 2>/dev/null || true
	cp "$DMG" "$DIST/mt76-osx-latest.dmg"
	SUMS+=("$NAME.dmg" mt76-osx-latest.dmg)
fi

(cd "$DIST" && shasum -a 256 "${SUMS[@]}" > SHA256SUMS)
say "Packed $VERSION"
cat "$DIST/SHA256SUMS"
