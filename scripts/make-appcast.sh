#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Writes dist/appcast.xml, the feed MT76.app reads for updates, for the disk
# image scripts/package.sh made. Each release carries its own appcast.xml, and
# the app reads the latest release's, so publishing a release publishes the
# update.
#
# The item carries the Ed25519 signature of the disk image. That signature is
# the security model: Sparkle refuses any update that does not verify against
# the public key in the app (SUPublicEDKey), and any app not signed by the same
# Developer ID team as the running copy. The private key comes from
# SPARKLE_PRIVATE_KEY_FILE, or else from the login keychain (account mt76-osx).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(tr -d ' \n' < "$ROOT/VERSION")"
REPO_URL="https://github.com/mt76-osx/mt76-osx"
DMG="$ROOT/dist/mt76-osx-$VERSION.dmg"
SPARKLE="$("$ROOT/scripts/fetch-sparkle.sh")"
STAGE="$ROOT/build/appcast"

[ -f "$DMG" ] || { echo "no $DMG: run scripts/package.sh with signing first" >&2; exit 1; }
rm -rf "$STAGE"
mkdir -p "$STAGE"
cp "$DMG" "$STAGE/"

# The update alert shows this version's section of CHANGELOG.md.
"$ROOT/scripts/release-notes.sh" "$VERSION" > "$STAGE/mt76-osx-$VERSION.md"

if [ -n "${SPARKLE_PRIVATE_KEY_FILE:-}" ]; then
	KEY_ARGS=(--ed-key-file "$SPARKLE_PRIVATE_KEY_FILE")
else
	KEY_ARGS=(--account mt76-osx)
fi
"$SPARKLE/bin/generate_appcast" "${KEY_ARGS[@]}" \
	--download-url-prefix "$REPO_URL/releases/download/v$VERSION/" \
	--link https://mt76-osx.github.io \
	--embed-release-notes --maximum-deltas 0 \
	-o "$ROOT/dist/appcast.xml" "$STAGE"

# generate_appcast only warns about a key that does not match the app's, and
# then writes an item every copy refuses: check what it wrote.
grep -q 'sparkle:edSignature=' "$ROOT/dist/appcast.xml" ||
	{ echo "the appcast item is not signed" >&2; exit 1; }
grep -q "<sparkle:version>$VERSION</sparkle:version>" "$ROOT/dist/appcast.xml" ||
	{ echo "the app in $DMG is not version $VERSION" >&2; exit 1; }
# And that the signature checks out against the key, as a copy will check it.
sig="$(sed -n 's/.*sparkle:edSignature="\([^"]*\)".*/\1/p' "$ROOT/dist/appcast.xml" | head -1)"
"$SPARKLE/bin/sign_update" --verify "${KEY_ARGS[@]}" "$DMG" "$sig"
# The key must be the one whose public half is in the app.
pub_app="$(plutil -extract SUPublicEDKey raw "$ROOT/scripts/MT76-Info.plist")"
if [ -z "${SPARKLE_PRIVATE_KEY_FILE:-}" ]; then
	pub_key="$("$SPARKLE/bin/generate_keys" --account mt76-osx -p)"
	[ "$pub_key" = "$pub_app" ] ||
		{ echo "the keychain key is not the app's SUPublicEDKey" >&2; exit 1; }
fi
rm -rf "$STAGE"
echo "wrote $ROOT/dist/appcast.xml"
