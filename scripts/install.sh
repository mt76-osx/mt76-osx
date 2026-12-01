#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Installs mt76-osx from an unpacked release and starts it as a system service.
#
#   sudo ./install.sh              install, then start the service
#   sudo ./install.sh --no-start   install only
#   DESTDIR=/some/dir ./install.sh copy into a staging folder: no root needed,
#                                  nothing is started (used by the tests)
#
# The driver itself travels inside MT76.app (Contents/Resources/driver), and
# the app runs its copy of this script with --from-app to install or update
# the service without touching the app.
#
# Files: /usr/local/mt76 (programs and firmware), /usr/local/bin/mt76ctl,
# /Library/LaunchDaemons/org.mt76osx.mt76d.plist, /etc/newsyslog.d/mt76.conf,
# /Applications/MT76.app and /Library/LaunchAgents/org.mt76osx.menubar.plist
# (the menu bar app at every login). Saved networks go to /usr/local/etc/mt76.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PREFIX=/usr/local/mt76
LABEL=org.mt76osx.mt76d
AGENT=org.mt76osx.menubar
DESTDIR="${DESTDIR:-}"
start=1
from_app=0
app_arg=""

for arg in "$@"; do
	case "$arg" in
	--no-start) start=0 ;;
	--from-app) from_app=1 ;;
	--app=*) app_arg="${arg#--app=}" ;;
	-h | --help) sed -n '3,17p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
	*) echo "unknown option: $arg (see --help)" >&2; exit 64 ;;
	esac
done

fail() { echo "install: $*" >&2; exit 1; }

# Inside the app, payload/ is next to this script; in the release archive, it is
# inside the app next to it.
if [ "$from_app" = 1 ]; then
	PAYLOAD="$HERE/payload"
	APP_SRC=""
	# The app's own location: given by the app, which runs a checked copy of
	# itself from a temporary folder; otherwise Contents/Resources/driver -> app.
	app_dir="${app_arg:-$(cd "$HERE/../../.." && pwd)}"
else
	PAYLOAD="$HERE/MT76.app/Contents/Resources/driver/payload"
	APP_SRC="$HERE/MT76.app"
	app_dir=/Applications/MT76.app
fi
[ -d "$PAYLOAD" ] || fail "run this from an unpacked release ($PAYLOAD is missing)"
if [ -z "$DESTDIR" ]; then
	[ "$(id -u)" = 0 ] || fail "run it with sudo: sudo $0"
	[ "$(uname -m)" = arm64 ] || fail "this release is built for Apple silicon Macs"
	major="$(sw_vers -productVersion | cut -d. -f1)"
	[ "$major" -ge 14 ] || fail "macOS 14 or later is required"
	# The service runs as root, so nothing it runs may be writable by others.
	read -r owner mode < <(stat -f '%Su %Lp' /usr/local)
	if [ "$owner" != root ] || [ $((8#$mode & 8#022)) != 0 ]; then
		fail "/usr/local must belong to root and be writable only by root" \
			"(it is $owner, mode $mode)"
	fi
fi

dest() { echo "$DESTDIR$1"; }
owned() {
	# Files from a downloaded disk image keep its quarantine flag through every
	# copy, and launchd refuses a quarantined plist ("Bootstrap failed: 5").
	xattr -dr com.apple.quarantine "$@" 2>/dev/null || true
	# Installed files belong to root; a staging copy keeps its owner.
	[ -z "$DESTDIR" ] && chown -R root:wheel "$@"
	chmod -R go-w "$@"
}

if [ -z "$DESTDIR" ]; then
	if launchctl print "system/$LABEL" >/dev/null 2>&1; then
		echo "stopping the running service"
		launchctl bootout "system/$LABEL" 2>/dev/null || true
		# bootout returns before launchd has let go of the label.
		for _ in 1 2 3 4 5 6 7 8 9 10; do
			launchctl print "system/$LABEL" >/dev/null 2>&1 || break
			sleep 1
		done
	fi
	if pgrep -qf 'mt76wland -D mt76'; then
		fail "mt76wland is already running (started by hand?). Stop it first:" \
			"press Ctrl-C where it runs, or: sudo mt76ctl stop"
	fi
fi

echo "installing to $(dest $PREFIX)"
mkdir -p "$(dest /usr/local)"
rm -rf "$(dest $PREFIX).new"
ditto "$PAYLOAD" "$(dest $PREFIX).new"
owned "$(dest $PREFIX).new"
chmod 755 "$(dest $PREFIX).new"
rm -rf "$(dest $PREFIX).old"
[ -e "$(dest $PREFIX)" ] && mv "$(dest $PREFIX)" "$(dest $PREFIX).old"
mv "$(dest $PREFIX).new" "$(dest $PREFIX)"
rm -rf "$(dest $PREFIX).old"

mkdir -p "$(dest /usr/local/bin)"
ln -sfn "$PREFIX/bin/mt76ctl" "$(dest /usr/local/bin/mt76ctl)"

mkdir -p "$(dest /Library/LaunchDaemons)" "$(dest /etc/newsyslog.d)"
install -m 644 "$PAYLOAD/share/mt76/$LABEL.plist" \
	"$(dest /Library/LaunchDaemons/$LABEL.plist)"
install -m 644 "$PAYLOAD/share/mt76/mt76.newsyslog.conf" \
	"$(dest /etc/newsyslog.d/mt76.conf)"
owned "$(dest /Library/LaunchDaemons/$LABEL.plist)" "$(dest /etc/newsyslog.d/mt76.conf)"

if [ -n "$APP_SRC" ]; then
	mkdir -p "$(dest /Applications)"
	rm -rf "$(dest /Applications/MT76.app)"
	ditto "$APP_SRC" "$(dest /Applications/MT76.app)"
	owned "$(dest /Applications/MT76.app)"
fi
# The login item starts /Applications/MT76.app, so only when it is there.
if [ "$app_dir" = /Applications/MT76.app ]; then
	mkdir -p "$(dest /Library/LaunchAgents)"
	install -m 644 "$PAYLOAD/share/mt76/$AGENT.plist" \
		"$(dest /Library/LaunchAgents/$AGENT.plist)"
	owned "$(dest /Library/LaunchAgents/$AGENT.plist)"
fi

# Starts (or restarts, after an update) the menu bar app for whoever is
# logged in at the screen. Later logins start it through the agent.
start_menu_bar() {
	local user uid
	user="$(stat -f %Su /dev/console)"
	[ -n "$user" ] && [ "$user" != root ] && [ "$user" != loginwindow ] || return 0
	uid="$(id -u "$user")"
	launchctl bootout "gui/$uid/$AGENT" 2>/dev/null || true
	pkill -U "$uid" -f /Applications/MT76.app/Contents/MacOS/MT76 2>/dev/null || true
	launchctl bootstrap "gui/$uid" "/Library/LaunchAgents/$AGENT.plist" 2>/dev/null ||
		echo "open /Applications/MT76.app for the menu bar icon"
}

if [ -n "$DESTDIR" ] || [ "$start" = 0 ]; then
	echo "installed; not started"
	[ -n "$DESTDIR" ] && exit 0
	echo "start it with: sudo launchctl bootstrap system /Library/LaunchDaemons/$LABEL.plist"
	exit 0
fi

launchctl enable "system/$LABEL"
started=0
for _ in 1 2 3 4 5; do
	if why="$(launchctl bootstrap system "/Library/LaunchDaemons/$LABEL.plist" 2>&1)"; then
		started=1
		break
	fi
	launchctl print "system/$LABEL" >/dev/null 2>&1 && { started=1; break; }
	sleep 2
done
[ "$started" = 1 ] || fail "launchd would not start the service: $why" \
	"(see: sudo launchctl bootstrap system /Library/LaunchDaemons/$LABEL.plist)"
# Run from the app, the app is already showing; restarting it would end the
# process that asked for this installation.
if [ "$from_app" = 0 ] && [ -d /Applications/MT76.app ]; then
	start_menu_bar
fi
echo "started; it waits for the adapter and starts again after each boot"
cat <<EOF

Next:
  mt76ctl scan
  mt76ctl connect "Your network"    (asks for the password)
  mt76ctl status
or use the Wi-Fi icon that MT76 puts in the menu bar.
Log: /var/log/mt76.log    Remove: sudo $PREFIX/share/mt76/uninstall.sh
EOF
