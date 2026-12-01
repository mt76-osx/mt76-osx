/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The table of networks heard. */
#ifndef MT76_OSX_BSS_H
#define MT76_OSX_BSS_H

#include "ieee80211.h"

#define BSS_MAX		256

struct wlan_bss {
	uint8_t bssid[6];
	uint16_t freq;
	uint16_t beacon_int;
	uint16_t capab;
	int8_t signal;
	uint64_t tsf;
	uint64_t last_seen_ms;
	uint8_t ssid[WLAN_MAX_SSID];
	uint8_t ssid_len;
	uint8_t *ies;		/* probe response if one was heard */
	size_t ies_len;
	/* Last beacon only, independent of the station's probe-response cache. */
	uint64_t beacon_seen_ms;
	uint16_t beacon_rx_freq;
	uint8_t beacon_channel;
	int8_t beacon_signal;
	uint8_t *beacon_ies;
	size_t beacon_ies_len;
	bool have_probe_resp;
};

struct bss_table {
	struct wlan_bss e[BSS_MAX];
	size_t n;
};

/*
 * Records a beacon or probe response heard while tuned to rx_freq. Returns the
 * entry, or NULL if the frame is malformed.
 */
struct wlan_bss *bss_update(struct bss_table *t, const uint8_t *frame,
			    size_t len, int rx_freq, int signal,
			    uint64_t now_ms);
struct wlan_bss *bss_find(struct bss_table *t, const uint8_t *bssid,
			  const uint8_t *ssid, size_t ssid_len);
void bss_expire(struct bss_table *t, uint64_t older_than_ms,
		const uint8_t *keep_bssid);
void bss_clear(struct bss_table *t);

#endif
