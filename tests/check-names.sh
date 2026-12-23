#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Paths and service names are written down in shell, Swift, C and property
# lists. Checks that they agree with install.sh and mt76-up.sh.
set -euo pipefail
cd "$(dirname "$0")/.."

value() { sed -n "s/^[[:space:]]*$2=//p" "$1" | head -1; }
bad=0
mentions() {
	local text="$1" file
	shift
	[ -n "$text" ] || { echo "a name is missing" >&2; bad=1; return; }
	for file in "$@"; do
		grep -qF -- "$text" "$file" || { echo "$file does not have $text" >&2; bad=1; }
	done
}

app=app/Sources/MT76Bar/ServiceInstaller.swift
prefix="$(value scripts/install.sh PREFIX)"
label="$(value scripts/install.sh LABEL)"
agent="$(value scripts/install.sh AGENT)"
log="$(value scripts/mt76-up.sh LOG)"
status="$(value scripts/mt76-up.sh STATUS)"
state="$(value scripts/mt76-up.sh state)"
ctrl="$(value scripts/mt76-up.sh ctrl)"

mentions "PREFIX=$prefix" scripts/uninstall.sh
mentions "$prefix/bin/mt76-up<" "packaging/$label.plist"
mentions "\"$prefix/share/mt76/VERSION\"" "$app"
mentions "$prefix/ssl" scripts/build-openssl.sh
mentions "LABEL=$label" scripts/uninstall.sh
mentions "\"$label\"" "$app"
mentions ">$label<" "packaging/$label.plist"
mentions "$agent.plist" scripts/uninstall.sh "$app"
mentions ">$agent<" "packaging/$agent.plist"
mentions "$log" scripts/install.sh scripts/uninstall.sh README.md
mentions "$status" scripts/uninstall.sh
mentions "\"$status\"" "$app"
mentions "$state" scripts/install.sh scripts/uninstall.sh README.md
mentions "$ctrl " scripts/uninstall.sh
mentions "\"$ctrl/mt76\"" app/Sources/MT76Kit/Client.swift
mentions "$(sed -n 's/^#define RECORD.*"\(.*\)".*/\1/p' daemon/netif/netif_feth.c)" \
	scripts/uninstall.sh
[ "$bad" = 0 ] && echo "paths and names agree"
exit "$bad"
