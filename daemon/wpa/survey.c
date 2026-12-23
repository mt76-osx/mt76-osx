/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "survey.h"

#define PAGE_ENTRIES	16

int survey_page(const wlan *w, const char *arg, uint64_t now_ms, char *reply,
		size_t size)
{
	size_t used, index, end, count = wlan_bss_count(w);
	int n;

	if (!*arg || strspn(arg, "0123456789") != strlen(arg))
		return -1;
	index = strtoul(arg, NULL, 10);
	if (index > BSS_MAX)
		return -1;
	end = index + PAGE_ENTRIES < count ? index + PAGE_ENTRIES : count;
	n = snprintf(reply, size, "NEXT %zu\n", end < count ? end : 0);
	if (n < 0 || (size_t)n >= size)
		return -1;
	used = n;

	for (; index < end; index++) {
		const struct wlan_bss *b = wlan_bss_get(w, index);
		char hex[WLAN_MAX_SSID * 2 + 1] = "";
		const uint8_t *ssid, *a = b->bssid;
		uint8_t len;

		if (!b->beacon_ies)
			continue;
		ssid = ie_find(b->beacon_ies, b->beacon_ies_len, EID_SSID, &len);
		if (ssid && len <= WLAN_MAX_SSID)
			for (int i = 0; i < len; i++)
				snprintf(hex + 2 * i, 3, "%02x", ssid[i]);
		n = snprintf(reply + used, size - used,
			     "%02x:%02x:%02x:%02x:%02x:%02x\t%s\t%u\t%d\t%u\t%llu\n",
			     a[0], a[1], a[2], a[3], a[4], a[5], hex,
			     b->beacon_channel, b->beacon_signal,
			     b->beacon_rx_freq,
			     (unsigned long long)(now_ms - b->beacon_seen_ms));
		if (n < 0 || (size_t)n >= size - used)
			return -1;
		used += n;
	}
	return (int)used;
}
