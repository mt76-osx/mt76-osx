/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdlib.h>

#include "bss.h"

#define MAX_IES_LEN	2304

static void bss_free_entry(struct wlan_bss *b)
{
	free(b->ies);
	free(b->beacon_ies);
	memset(b, 0, sizeof(*b));
}

static bool set_ies(uint8_t **dst, size_t *dst_len, const uint8_t *src,
		    size_t len)
{
	uint8_t *p = malloc(len ? len : 1);

	if (!p)
		return false;
	memcpy(p, src, len);
	free(*dst);
	*dst = p;
	*dst_len = len;
	return true;
}

struct wlan_bss *bss_find(struct bss_table *t, const uint8_t *bssid,
			  const uint8_t *ssid, size_t ssid_len)
{
	struct wlan_bss *best = NULL;

	for (size_t i = 0; i < t->n; i++) {
		struct wlan_bss *b = &t->e[i];

		if (!addr_equal(b->bssid, bssid))
			continue;
		if (ssid && (b->ssid_len != ssid_len ||
			     memcmp(b->ssid, ssid, ssid_len)))
			continue;
		if (!best || b->last_seen_ms > best->last_seen_ms)
			best = b;
	}
	return best;
}

/* A slot for a new network: a free one, or the one heard least recently. */
static struct wlan_bss *bss_alloc(struct bss_table *t)
{
	struct wlan_bss *old = &t->e[0];

	if (t->n < BSS_MAX)
		return &t->e[t->n++];
	for (size_t i = 1; i < t->n; i++)
		if (t->e[i].last_seen_ms < old->last_seen_ms)
			old = &t->e[i];
	bss_free_entry(old);
	return old;
}

/*
 * The channel the frame says it was sent on, or 0. A radio also hears its
 * neighbours' channels, so this beats the one it was tuned to.
 */
static uint8_t advertised_channel(const uint8_t *ies, size_t len, bool is_5g)
{
	const uint8_t *e;
	uint8_t n, c;

	e = ie_find(ies, len, EID_DS_PARAMS, &n);
	if (!e || n != 1) {
		e = ie_find(ies, len, EID_HT_OPERATION, &n);
		if (!e || n < 22)
			return 0;
	}
	c = e[0];
	if (!is_5g)
		return c >= 1 && c <= 13 ? c : 0;
	return (c >= 36 && c <= 144 && c % 4 == 0) ||
	       (c >= 149 && c <= 177 && c % 4 == 1) ? c : 0;
}

struct wlan_bss *bss_update(struct bss_table *t, const uint8_t *frame,
			    size_t len, int rx_freq, int signal,
			    uint64_t now_ms)
{
	const uint8_t *bssid, *ies, *e;
	struct wlan_bss *b = NULL;
	size_t ies_len, ssid_len = 0;
	const uint8_t *ssid = NULL;
	bool probe_resp, hidden;
	bool is_5g = rx_freq > 3000;
	uint8_t elen, channel;

	if (len < WLAN_HDR_LEN + 12 ||
	    (frame[0] != FC0_BEACON && frame[0] != FC0_PROBE_RESP))
		return NULL;
	probe_resp = frame[0] == FC0_PROBE_RESP;
	bssid = frame + 16;
	if (addr_is_group(bssid))
		return NULL;
	ies = frame + WLAN_HDR_LEN + 12;
	ies_len = len - WLAN_HDR_LEN - 12;
	if (ies_len > MAX_IES_LEN)
		return NULL;

	/* Drop a trailing partial element so later parsers can trust the list. */
	{
		size_t ok = 0;

		while (ok + 2 <= ies_len && ok + 2 + ies[ok + 1] <= ies_len)
			ok += 2 + ies[ok + 1];
		ies_len = ok;
	}

	e = ie_find(ies, ies_len, EID_SSID, &elen);
	if (e && elen <= WLAN_MAX_SSID) {
		ssid = e;
		ssid_len = elen;
	}
	hidden = true;
	for (size_t i = 0; i < ssid_len; i++)
		if (ssid[i])
			hidden = false;

	channel = advertised_channel(ies, ies_len, is_5g);

	/*
	 * One BSSID has one entry, except that a hidden-SSID beacon must not
	 * erase the name learned from a probe response.
	 */
	b = bss_find(t, bssid, NULL, 0);
	if (!b) {
		b = bss_alloc(t);
		memcpy(b->bssid, bssid, 6);
		b->signal = -128;
	}

	/* Smooth the signal while the entry is fresh. */
	if (b->signal == -128 || now_ms - b->last_seen_ms > 5000)
		b->signal = signal;
	else
		b->signal = (b->signal * 3 + signal) / 4;
	b->last_seen_ms = now_ms;
	b->freq = channel ? channel_freq(is_5g, channel) : rx_freq;
	b->tsf = (uint64_t)get_le32(frame + WLAN_HDR_LEN) |
		 (uint64_t)get_le32(frame + WLAN_HDR_LEN + 4) << 32;
	b->beacon_int = get_le16(frame + WLAN_HDR_LEN + 8);
	b->capab = get_le16(frame + WLAN_HDR_LEN + 10);

	if (!hidden) {
		memcpy(b->ssid, ssid, ssid_len);
		b->ssid_len = ssid_len;
	}

	if (probe_resp) {
		if (set_ies(&b->ies, &b->ies_len, ies, ies_len))
			b->have_probe_resp = true;
	} else {
		if (set_ies(&b->beacon_ies, &b->beacon_ies_len, ies, ies_len)) {
			b->beacon_seen_ms = now_ms;
			b->beacon_rx_freq = rx_freq;
			b->beacon_signal = signal;
			b->beacon_channel = channel;
		}
		if (!b->have_probe_resp)
			set_ies(&b->ies, &b->ies_len, ies, ies_len);
	}
	return b;
}

void bss_expire(struct bss_table *t, uint64_t older_than_ms,
		const uint8_t *keep_bssid)
{
	for (size_t i = 0; i < t->n;) {
		if (t->e[i].last_seen_ms < older_than_ms &&
		    !(keep_bssid && addr_equal(t->e[i].bssid, keep_bssid))) {
			bss_free_entry(&t->e[i]);
			t->e[i] = t->e[--t->n];
			memset(&t->e[t->n], 0, sizeof(t->e[0]));
		} else {
			i++;
		}
	}
}

void bss_clear(struct bss_table *t)
{
	for (size_t i = 0; i < t->n; i++)
		bss_free_entry(&t->e[i]);
	t->n = 0;
}
