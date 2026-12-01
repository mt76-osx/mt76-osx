#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""A stand-in for the daemon's control socket, with made-up networks, for
screenshots of the menu bar app that show no real network names.

    python3 -I packaging/screenshots/fake-daemon.py /tmp/mt76-demo.sock &
    MT76_CTRL=/tmp/mt76-demo.sock path/to/MT76.app/Contents/MacOS/MT76

It answers the few commands the app sends; anything else gets FAIL.
"""
import os
import socket
import sys

NETWORKS = [
    # bssid, MHz, dBm, flags, name
    ("02:00:5e:10:00:01", 5500, -47, "[WPA2-SAE-CCMP][ESS]", "Orchard"),
    ("02:00:5e:10:00:02", 2437, -52, "[WPA2-PSK-CCMP][ESS]", "Orchard 2.4"),
    ("02:00:5e:10:00:03", 5180, -61, "[WPA2-PSK-CCMP][ESS]", "Studio 5G"),
    ("02:00:5e:10:00:04", 2412, -68, "[ESS]", "Bluebird Café"),
    ("02:00:5e:10:00:05", 2462, -74, "[WPA2-PSK-CCMP][ESS]", "Fennel"),
    ("02:00:5e:10:00:06", 5745, -80, "[WPA2-PSK-CCMP][ESS]", "Lighthouse"),
]
CONNECTED = NETWORKS[0]

REPLIES = {
    "PING": "PONG\n",
    "ATTACH": "OK\n",
    "DETACH": "OK\n",
    "SCAN": "OK\n",
    "STATUS": f"bssid={CONNECTED[0]}\nfreq={CONNECTED[1]}\nssid={CONNECTED[4]}\n"
              "key_mgmt=SAE\nwpa_state=COMPLETED\n",
    "STATUS-DRIVER": f"freq={CONNECTED[1]}\nsignal={CONNECTED[2]}\ntx_kbps=650000\n"
                     "ifname=feth0\n",
    "SCAN_RESULTS": "bssid / frequency / signal level / flags / ssid\n" + "".join(
        f"{b}\t{f}\t{s}\t{fl}\t{n}\n" for b, f, s, fl, n in NETWORKS),
    "LIST_NETWORKS": f"network id / ssid / bssid / flags\n0\t{CONNECTED[4]}\tany\t[CURRENT]\n",
}


def main() -> None:
    path = sys.argv[1]
    if os.path.exists(path):
        os.unlink(path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    server.bind(path)
    try:
        while True:
            data, sender = server.recvfrom(4096)
            command = data.decode(errors="replace").strip()
            reply = REPLIES.get(command, "FAIL\n")
            if sender:
                server.sendto(reply.encode(), sender)
    finally:
        os.unlink(path)


if __name__ == "__main__":
    main()
