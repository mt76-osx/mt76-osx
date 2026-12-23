#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Installs the archive in dist/ into a staging folder and checks the result. No
# root needed, and nothing outside the staging folder changes.
#
#   tests/check-install.sh [--launch]
#
# --launch also opens the installed menu bar app for a moment (for CI: on a Mac
# with the driver installed, it may offer to update that).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
fail() { echo "check-install: $*" >&2; exit 1; }

mkdir "$stage/unpack"
tar -C "$stage/unpack" -xzf "$ROOT/dist/mt76-osx-macos-arm64.tar.gz"
release="$(echo "$stage"/unpack/mt76-osx-*)"
payload="$release/MT76.app/Contents/Resources/driver/payload"
# As a browser download leaves them: launchd refuses quarantined plists.
xattr -w -r com.apple.quarantine "0083;00000000;Safari;" "$stage/unpack"
# As someone may have left them who wants to change the service later.
chmod +a "everyone allow write,append" "$payload/bin/mt76-up"
chmod 4700 "$payload/libexec/mt76cli"
DESTDIR="$stage/root" "$release/install.sh"

prefix="$stage/root/usr/local/mt76"
daemon="$stage/root/Library/LaunchDaemons/org.mt76osx.mt76d.plist"
agent="$stage/root/Library/LaunchAgents/org.mt76osx.menubar.plist"
xattr -r "$stage/root" | grep com.apple.quarantine &&
	fail "installed files are still quarantined"
# shellcheck disable=SC2010 # only ls shows access control lists
ls -leR "$prefix" | grep -E '^ [0-9]+: ' && fail "installed files kept an access control list"
modes="$(find "$stage/root" -mindepth 1 ! -type l ! -perm 755 ! -perm 644)"
[ -z "$modes" ] || fail "installed files kept their own modes: $modes"
test -x "$prefix/libexec/mt76wland"
test -f "$prefix/share/mt76/firmware/mt7662.bin"
plutil -lint "$daemon" "$agent"
for plist in "$daemon" "$agent"; do
	program="$(plutil -extract ProgramArguments.0 raw "$plist")"
	test -x "$stage/root$program" || fail "$plist starts $program, which is not there"
done
"$prefix/bin/mt76ctl" --help >/dev/null
codesign --verify --strict --deep "$stage/root/Applications/MT76.app"
for b in libexec/mt76wland libexec/mt76cli bin/mt76ctl; do
	minos="$(vtool -show-build "$prefix/$b" | awk '/minos/ {print $2; exit}')"
	echo "$b: macOS $minos or later"
	[ "$minos" = 14.0 ] || fail "$b does not run on macOS 14"
done
# strings may stop reading early, so let grep see everything.
strings - "$prefix/libexec/mt76wland" > "$stage/strings"
grep -q '^/usr/local/mt76/ssl$' "$stage/strings" ||
	fail "mt76wland looks for the OpenSSL configuration somewhere else"

if [ "${1:-}" = --launch ]; then
	# Only next to a driver of its own version does the app ask launchd about
	# the service. A CI machine has none, so make it look installed there.
	installed=/usr/local/mt76/share/mt76/VERSION
	if [ -n "${CI:-}" ] && [ ! -e "$installed" ]; then
		sudo mkdir -p "$(dirname "$installed")"
		sudo cp "$ROOT/VERSION" "$installed"
	fi
	cmp -s "$ROOT/VERSION" "$installed" ||
		echo "note: the installed driver is another version, so this skips a part"
	for _ in 1 2 3; do
		# These settings hold for this run only. Otherwise it would offer
		# to update the driver, and note that in the settings of whoever
		# runs this, whose own app then no longer offers it.
		"$stage/root/Applications/MT76.app/Contents/MacOS/MT76" \
			-driverUpdateOfferedFor "$(cat "$ROOT/VERSION")" \
			-SUEnableAutomaticChecks NO &
		app=$!
		sleep 3
		kill -0 "$app" 2>/dev/null || fail "the menu bar app does not start"
		kill "$app"
		wait "$app" 2>/dev/null || true
	done
	echo "the menu bar app starts"
fi
"$ROOT/tests/check-names.sh"
echo "the installation is complete"
