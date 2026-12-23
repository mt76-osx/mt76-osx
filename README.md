# mt76-osx

A macOS driver for MediaTek MT7612U / MT76x2U USB Wi-Fi adapters, ported from
the Linux `mt76` driver. It runs on Apple silicon with System Integrity
Protection left on, and needs no kernel extension.

Website and full instructions: **https://mt76-osx.github.io**

## Install

On an Apple silicon Mac with macOS 14 or later:

1. Download [mt76-osx-latest.dmg](https://github.com/mt76-osx/mt76-osx/releases/latest/download/mt76-osx-latest.dmg)
   and drag **MT76** to Applications.
2. Open MT76 from Applications. A Wi-Fi icon appears in the menu bar.
3. Choose **Install Driver…** there and enter an administrator password.
4. Plug in the adapter, pick a network in the same menu.

The app and the disk image are signed with a Developer ID and notarized by
Apple. The app updates itself (Sparkle, checked daily, asking first); after an
update it asks for the password once more to bring the driver up to date.

Or from Terminal:

```sh
curl -fsSLO https://github.com/mt76-osx/mt76-osx/releases/latest/download/mt76-osx-macos-arm64.tar.gz
tar -xzf mt76-osx-macos-arm64.tar.gz
cd mt76-osx-*/ && sudo ./install.sh
```

Then plug in the adapter and:

```sh
mt76ctl scan
mt76ctl connect "My Network"     # asks for the password
mt76ctl status
```

A network without a password has to be asked for with `--open`: anyone can put
up a network with a name you know.

Either way, the installer puts the programs in `/usr/local/mt76` and `mt76ctl`
in `/usr/local/bin`, and starts a system service (`org.mt76osx.mt76d`) that
waits for the adapter and starts at every boot. The menu bar app is
`/Applications/MT76.app`. Dragged there, it opens at your own logins (see
System Settings, Login Items); installed from Terminal, at everybody's. The log
is `/var/log/mt76.log`, which administrators can read. To remove everything:
`sudo /usr/local/mt76/share/mt76/uninstall.sh` (add `--purge` to delete saved
networks too).

The rest of this file is about building and developing from source.

## Status

Developed on macOS 27.2 (arm64) with an MT7612U (`0e8d:7612`, Alfa
AWUS036ACM or similar).

| What | State |
|---|---|
| Open the adapter without root, load firmware, read the MAC address | **works on hardware** |
| Receive and scan on 2.4 and 5 GHz, write pcap | **works on hardware** |
| Transmit: probe requests that access points answer | **works on hardware** |
| Transmit at CCK, OFDM, HT 20/40 MHz and VHT 80 MHz, up to MCS9 on two streams | **works on hardware**: an access point acknowledged the frames |
| Join a WPA2 network on 5 GHz at 80 MHz: handshake, hardware CCMP, DHCP, 20 of 20 pings | **works on hardware** |
| Disconnect and rejoin that network, five times in a row | **works on hardware** |
| Back-to-back sessions without replugging | **works on hardware** |
| Join a WPA3 (SAE) network on 5 GHz at 80 MHz | **works on hardware** (one access point) |
| WPA2-SHA256, open networks; PMF; rekeying; access point restarts | work against real `hostapd` **on a simulated radio** only |
| Joining on 2.4 GHz | **not yet tested on hardware** |
| `mt76ctl` | works on hardware |
| Menu bar app | works against the daemon on a simulated radio |
| `feth` network interface as root: macOS gets a DHCP lease, 20 of 20 pings, clean removal | **works with real macOS networking** on the simulated radio |
| `feth` with the real radio: DHCP from the router, ping, DNS, HTTPS and 50 MB transfers through that interface | **works on hardware** |
| `feth` as the Mac's only or default connection | **not yet tested** |
| DriverKit extension | builds unsigned; **never loaded** (needs Apple provisioning) |
| Speed over `feth` to a public speed test server (two access points, short runs) | **275-363 Mbit/s down, 140-220 Mbit/s up** |
| Uploads without the driver dropping frames | **works on hardware** (0 drops; under 1% overflow in macOS's queue) |
| Networks that allow but do not require PMF | **works on hardware** (aggregation and disconnects were broken before) |
| Long runs | **not tested** |
| Release installer and system service: starts at boot, joins a saved network over `feth` | **works on hardware** |
| Unplugging and replugging the adapter while connected: rejoins by itself | **works on hardware** |
| Sleep/wake while running | written, **not yet tested** |

The simulated radio replaces `daemon/usb` and `daemon/hw`. Everything above
them, including wpa_supplicant, is the code that runs on the real adapter.

## How it fits together

```
 menu bar app / mt76ctl
          |  wpa_supplicant control socket
 +--------v---------------------------------------------+
 | mt76wland  (one user-space process)                  |
 |   wpa_supplicant  - SAE, 4-way handshake, roaming    |
 |   daemon/wpa      - driver glue                      |
 |   daemon/wlan     - station-only 802.11 layer        |
 |   daemon/hw       - mt76 hardware code on a shim     |
 |   daemon/usb      - IOUSBHost                        |
 |   daemon/netif    - where Ethernet frames go         |
 +------+------------------------+----------------------+
        | USB                    | feth pair, or shared memory
     MT7612U              macOS network stack  <- dext/ (optional)
```

The MT7612U is a "SoftMAC" chip: on Linux, `mac80211` does much of the work a
Wi-Fi chip would otherwise do. macOS has no public equivalent, so this project
has its own small one (`daemon/wlan`). USB devices can be driven from user
space with IOUSBHost, so nearly everything lives in one ordinary process. Only
the virtual network interface would benefit from a driver extension, and `feth`
can stand in for it.

The files in `third_party/mt76` are unmodified upstream sources
(see `UPSTREAM_COMMIT`), compiled against the headers in `compat/`.

## Build

Needs Xcode and Homebrew's `openssl@3`. The path to the project must not
contain spaces. The first build downloads hostap (a pinned commit).

```sh
make              # the daemon, the probe tool, mt76ctl
scripts/build-app.sh   # the menu bar app, build/MT76.app
scripts/package.sh     # a release archive in dist/, as the release workflow makes it
```

Homebrew's OpenSSL only runs on the macOS it was built for, so
`scripts/package.sh` first builds OpenSSL for macOS 14 (`scripts/build-openssl.sh`,
a pinned and checksummed release) and links against that.

To build the driver without network access, start from a release's source
bundle: its README has the commands.

## Releases

`.github/workflows/ci.yml` builds, tests, packs and test-installs every push.
To make a release, set the version in `VERSION`, add its section to
`CHANGELOG.md`, push to `main`, then push a release branch:

```sh
git push origin main:release/0.1.0
```

`.github/workflows/release.yml` then builds from scratch, signs everything with
a Developer ID and the hardened runtime, notarizes and staples the app and the
disk image, runs the same tests as every push, attests the files' provenance
and puts them on a draft GitHub release with a source bundle. Publish the draft
to ship it.
Check a download with `gh attestation verify mt76-osx-latest.dmg -R mt76-osx/mt76-osx`.

`scripts/package.sh` does the same locally: with `MACOS_SIGNING_IDENTITY` and an
App Store Connect API key in `scripts/release.env` (see
`scripts/release.env.example`) it signs and notarizes; without them it signs
ad hoc and makes no disk image. The driver travels inside the app, in
`MT76.app/Contents/Resources/driver`; the app runs `install.sh --from-app`
from there with administrator rights, after copying the app to a root-only
folder and checking that copy's signature against its own.

Updates: `scripts/make-appcast.sh` writes `appcast.xml`, signed with the
project's Ed25519 key (`SPARKLE_PRIVATE_KEY` in the release environment; the
keychain account `mt76-osx` on the release machine). Each release carries one,
and the app reads `releases/latest/download/appcast.xml`, so publishing a
release ships the update.

## Use

### 1. Without root: check that your network works

```sh
scripts/mt76-up.sh                      # terminal 1
app/.build/release/mt76ctl scan         # terminal 2
app/.build/release/mt76ctl connect "My Network"    # asks for the password
app/.build/release/mt76ctl status
```

Without root, the daemon uses the `test` backend. After joining, it asks the
router for a DHCP lease, pings it 20 times, and reports `link test PASSED` or
`FAILED`. macOS gets no network interface, and nothing on the Mac changes.

### 2. With root: a real network interface

```sh
sudo scripts/test-feth.sh        # once; needs "tests/sim/build.sh" first
sudo scripts/mt76-up.sh
app/.build/release/mt76ctl connect "My Network"
app/.build/release/mt76ctl status        # shows the interface, e.g. feth0
```

`mt76ctl status` and `build/mt76cli -p /var/run/mt76 -i mt76 status driver`
show counters; `host_queue_dropped` counts frames macOS sent faster than the
radio could take them. For programs that chart the networks in range,
`build/mt76cli -p /var/run/mt76 -i mt76 raw MT76_SURVEY PAGE 0` returns every
beacon heard, page by page (the format is in `daemon/wpa/survey.h`).

macOS runs DHCP on the `feth` interface. While another network is active, it
normally stays the default route; to try only the adapter, use for example
`curl --interface feth0 https://example.com`. Whether macOS makes `feth`
the primary route once Wi-Fi and Ethernet are off has not been tested.

`open build/MT76.app` gives the same controls in the menu bar.

The script restarts the daemon after the adapter is replugged or the Mac wakes.
`MT76_FIRMWARE_DIR` names another folder with the adapter's firmware.
Networks you join are saved in `/usr/local/etc/mt76/wpa_supplicant.conf`
(as root) or `~/Library/Application Support/MT76/` (otherwise). **The file
contains your passwords** and is readable only by its owner. As root, any
administrator account can control the daemon.

Running the daemon with `sudo` from this folder means that anyone who can write
to the folder can run code as root. That is acceptable for development, not for
an installation.

### Hardware tools

`build/mt76probe -f firmware` listens on every channel and lists networks. It
never transmits. `-c 5180` stays on one channel; `-w file.pcap` records.

`build/mt76txcheck -f firmware -c MHZ -b BSSID` checks transmission without
joining anything. It sends probe requests to that access point at each rate and
width it supports and counts acknowledgements, then sends hardware-encrypted
test frames to a made-up address. It transmits only after hearing the access
point's beacon. Use it with your own access point.

## The driver extension

`dext/` holds a NetworkingDriverKit extension that gives macOS a proper
Ethernet interface (`--netif dext`). It matches `IOUserResources`, not the USB
device, and exchanges frames with the daemon through two rings in shared
memory (`dext/Shared/mt76_dext_abi.h`).

```sh
make dext-project        # needs xcodegen; takes the version from VERSION
cd dext && xcodebuild -project MT76.xcodeproj -scheme MT76 CODE_SIGNING_ALLOWED=NO build
```

That checks that it compiles. To **load** it, macOS requires a signature with
DriverKit entitlements, which means:

1. a paid Apple developer account;
2. your own identifier prefix in `dext/project.yml` (`MT76_BUNDLE_PREFIX`);
3. App IDs with the DriverKit, DriverKit Networking and System Extension
   capabilities, and this Mac registered as a development device
   (Xcode's automatic signing can do both);
4. copying the app to `/Applications`, opening it, choosing *Install Driver*
   and approving it in System Settings.

None of this has been tried, and some capabilities may need Apple's approval.
Treat the extension as unproven. It also has the development entitlement
`allow-any-userclient-access`: any local process could connect to it and read
or inject the interface's traffic. Replace that before using it for real.

## Tests

```sh
make -j4 test   # 802.11 layer, crypto, frame formats, queues; with sanitizers
make simtest    # the daemon against hostapd on a simulated radio (13 scenarios)
tests/check-install.sh   # installs the archive in dist/ into a temporary folder
```

`make test` includes published CCMP and CMAC test vectors and a fuzz test of
received frames. `make simtest` builds `hostapd` from the same hostap commit
with a driver that talks to the simulated radio. Both sides do real
encryption, and a small router answers DHCP, ARP and ping.

## Limitations

- Station mode only; no access point or monitor mode in the daemon.
- CCMP pairwise keys only (TKIP only as a group cipher). No WPA-Enterprise,
  WEP, OWE or fast transition.
- No regulatory database. Transmit power is capped at 20 dBm, and channels
  12, 13 and the radar channels (52-144) are scanned passively.
- A channel switch announcement causes a reconnect.
- No power saving. Sleep ends the daemon; the script restarts it after wake.
- No block-ack requests are sent for lost aggregated frames.
- The app talks to wpa_supplicant's control socket, not to the driver
  extension over XPC.

## Troubleshooting

- **"the daemon keeps failing", or timeouts while loading firmware:** unplug the
  adapter and plug it back in.
- **Logs:** `scripts/mt76-up.sh --verbose` for wpa_supplicant's debug output.

## Licenses

This project is free software under the **GNU General Public License,
version 3 or later** (`LICENSE`). Each source file says so in its SPDX line.

Parts that come from elsewhere keep their own licenses, all compatible with
the GPL:

- `third_party/mt76`: unmodified Linux `mt76` sources under the BSD-3-Clause-Clear
  and ISC licenses named in each file (`LICENSES/mt76.LICENSE`).
  `compat/mt76.h` and `daemon/hw/mt_dev.c` contain code ported from them and
  carry both licenses.
- wpa_supplicant (hostap) is downloaded at build time and is BSD licensed.
  OpenSSL is Apache-2.0. Both are linked into `mt76wland`, which as a whole is
  distributed under the GPL.
- The app includes the Sparkle update framework (MIT, `LICENSES/Sparkle.LICENSE`).
- The firmware in `firmware/` comes from linux-firmware. It is not covered by
  the GPL and may be redistributed only under
  `LICENSES/LICENCE.ralink_a_mediatek_company_firmware`.

Each release includes a source bundle with this project, hostap and OpenSSL at
the exact versions the binaries were built from.
