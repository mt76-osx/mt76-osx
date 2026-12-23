#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Downloads a file once and checks it against a pinned checksum:
#
#   scripts/fetch.sh URL SHA256 FILE
set -euo pipefail

url="$1" sha256="$2" file="$3"
matches() { echo "$sha256  $1" | shasum -a 256 -c - >/dev/null 2>&1; }

matches "$file" && exit 0
mkdir -p "$(dirname "$file")"
curl -fsSL "$url" -o "$file.part"
if ! matches "$file.part"; then
	rm -f "$file.part"
	echo "$url does not match its pinned checksum" >&2
	exit 1
fi
mv "$file.part" "$file"
