/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The text of "MT76_SURVEY PAGE n", for programs that chart the networks. */
#ifndef MT76_OSX_SURVEY_H
#define MT76_OSX_SURVEY_H

#include "wlan.h"

/*
 * Writes one page of the network table, starting at the entry whose decimal
 * number is in arg. The first line is "NEXT n", with 0 on the last page. Each
 * other line has, separated by tabs: BSSID, SSID in hex, the channel the
 * beacon names (0 if none), its signal in dBm, the frequency the radio was
 * tuned to and the beacon's age in ms. Returns the length, or -1.
 */
int survey_page(const wlan *w, const char *arg, uint64_t now_ms, char *reply,
		size_t size);

#endif
