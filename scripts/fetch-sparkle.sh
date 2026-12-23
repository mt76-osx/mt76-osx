#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Downloads the Sparkle update framework once, checks it against the pinned
# checksum, and prints the folder holding Sparkle.framework, bin/ and LICENSE.
set -euo pipefail

VERSION=2.11.1
SHA256=d1ab0b72bb04127d1bc3c530a65521a69399149c772d18937e4b5a18a73ade98
URL="https://github.com/sparkle-project/Sparkle/releases/download/$VERSION/Sparkle-$VERSION.tar.xz"

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DEST="$ROOT/build/sparkle-$VERSION"
TARBALL="$ROOT/build/downloads/Sparkle-$VERSION.tar.xz"

if [ ! -d "$DEST/Sparkle.framework" ]; then
	"$ROOT/scripts/fetch.sh" "$URL" "$SHA256" "$TARBALL"
	stage="$(mktemp -d "$DEST.partial.XXXXXX")"
	# Only what is shipped or run: the distribution also has a test app.
	tar -xf "$TARBALL" -C "$stage" ./Sparkle.framework ./bin ./LICENSE
	rm -rf "$DEST"
	mv "$stage" "$DEST"
fi
echo "$DEST"
