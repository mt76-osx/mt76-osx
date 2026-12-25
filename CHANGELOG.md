# Changelog

## 0.1.4

Security: please update, the driver too (**Update Driver…** in the app's menu).

- Data still waiting in the adapter when a connection ends is now dropped. The
  adapter could have sent it without encryption.
- After a channel change the adapter could hold back what it had to send, or
  hear nothing at all. Rejoining a network around a scan could then take 20
  seconds, and a connection mostly stood still while a scan ran.
- On 5 GHz networks with a channel only 20 or 40 MHz wide and a strong signal,
  the adapter could stop hearing anything about a second after joining.
- Rejoining a network soon after a scan has started no longer tries it on the
  wrong channel.
- An access point that sends a goodbye before it answers no longer makes the
  driver give up and scan again.
- Scans while connected take about half as long.

## 0.1.3

Security: please update, the driver too (**Update Driver…** in the app's menu).

- Fixes a memory error while joining WPA3 networks. Anyone in radio range could
  set it off, without knowing the password. It was in hostap's wpa_supplicant,
  the part that joins networks, and is in all earlier versions of MT76.
- hostap is now release 2.12.2 instead of a development snapshot, OpenSSL is
  3.5.10 and Sparkle 2.11.1. The other security fixes in these concern parts
  that MT76 does not use, as far as we can tell.

## 0.1.2

- The menu bar app starts again on macOS 27.3, where 0.1.1 can crash every time
  it opens. It cannot update itself then: download this version and drag it to
  Applications, then choose **Update Driver…** in its menu.

Connections:

- Downloads no longer stall when the access point changes the encryption key.
- Traffic sent while the adapter scans other channels waits instead of getting
  lost.
- Uploads no longer get stuck at the slowest rate after a bad moment.
- One failed channel change no longer leaves Wi-Fi stuck. After several in a
  row the driver restarts and resets the adapter.
- A USB receive error no longer slows the adapter down until it is replugged.
- An adapter that macOS has not configured is set up instead of refused.
- The capabilities announced to access points match the Linux driver's.
- WPA3 is now tested on a real access point, no longer only on a simulated
  radio.
- An interface that a crashed driver left behind is removed at the next start.

Saved networks and `mt76ctl`:

- A mistyped password no longer erases the saved network, and Ctrl-C during
  `mt76ctl connect` no longer leaves the others turned off.
- `mt76ctl connect` joins a network without a password only with `--open`, and
  prefers the secured one of several networks with the same name.
- An open network no longer replaces a saved one that has a password and the
  same name, in the menu bar app as well.
- `mt76ctl status` shows names with accents and other scripts correctly.

Installation and service:

- The installer runs only from the very build of the app that asked for it,
  gives installed files no access rights but root's, and refuses to install
  where others could change what the service reads. A program marked to run as
  root inside the app is no longer installed that way.
- The log no longer goes silent after its first rotation, and only
  administrators can read it.
- The app dragged to Applications opens at the logins of whoever installed the
  driver, no longer at everybody's.
- The menu bar app says when the adapter does not respond, instead of asking to
  plug it in.

## 0.1.1

- Fixes installing from the downloaded disk image: the driver service did not
  start, because its files kept the download's quarantine flag and launchd
  refuses a quarantined service. Installing now clears the flag, waits for an
  old service to stop, and reports clearly if the service still won't start.
- The menu bar app tells "installed but not running" apart from "waiting for
  the adapter", and offers **Start Driver…** then. An install error is no longer
  hidden once the driver files are in place.
- No more blank space under the list of networks in the menu bar panel.

If 0.1.0 left the driver installed but not running: update MT76, then choose
**Update Driver…** in its menu.

## 0.1.0

First public release, for Apple silicon Macs with macOS 14 or later. Tested on
macOS 27.2.1 with an MT7612U adapter.

- Joins open, WPA2 and WPA3 networks. WPA2 is tested on real access points;
  WPA3 so far only against hostapd on a simulated radio.
- Gives macOS a real network interface (a `feth` pair) with DHCP from your
  router. Measured 275-363 Mbit/s down and 140-220 Mbit/s up on 5 GHz, 80 MHz.
- Runs as a system service that waits for the adapter and starts at boot.
- `mt76ctl` command and a menu bar app, which installs and updates the driver
  service itself. Signed with a Developer ID and notarized by Apple, and
  updates itself (Sparkle).
- Not yet tested: the adapter as the Mac's only connection, sleep and wake,
  unplugging while connected, joining on 2.4 GHz.
