#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Prints the section of CHANGELOG.md for a version, or fails if it has none.
set -euo pipefail

version="$1"
notes="$(awk -v v="$version" '
	$0 ~ "^## " { if (found) exit; if ($2 == v) { found = 1; next } }
	found { print }
' "$(dirname "$0")/../CHANGELOG.md")"
if ! grep -q '[^[:space:]]' <<< "$notes"; then
	echo "CHANGELOG.md has no section for $version" >&2
	exit 1
fi
printf '%s\n' "$notes"
