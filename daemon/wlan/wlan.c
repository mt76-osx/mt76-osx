/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Connection state: scanning, authentication, association, keys, timers. */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "wlan_priv.h"

#define SCAN_ACTIVE_DWELL_MS	80
#define SCAN_PASSIVE_DWELL_MS	130
#define SCAN_HOME_EVERY		2
#define SCAN_HOME_MS		80
#define SCAN_RESULT_MAX_AGE_MS	30000

#define AUTH_TIMEOUT_MS		400
#define ASSOC_TIMEOUT_MS	600
/* How long the supplicant may take to continue an SAE exchange. */
#define AUTH_IDLE_MS		5000
#define MGMT_TRIES		4

#define TXBA_START_DELAY_MS	500
#define ADDBA_TIMEOUT_MS	1000
#define ADDBA_TRIES		3
/* After a refusal or no answer, ask again later, like Linux does. */
#define TXBA_RETRY_MIN_MS	15000
#define TXBA_RETRY_MAX_MS	120000
/* After the access point ends a session that worked. */
#define TXBA_RESTART_MS		10000

/* Channel changes that fail in a row before the radio counts as broken. */
#define TUNE_FAILURES_MAX	5

uint64_t wlan_now(const wlan *w)
{
	return w->cb.now_ms(w->ctx);
}

void wlan_log(wlan *w, const char *fmt, ...)
{
	char line[256];
	va_list ap;

	if (!w->cb.log)
		return;
	va_start(ap, fmt);
	vsnprintf(line, sizeof(line), fmt, ap);
	va_end(ap);
	w->cb.log(w->ctx, line);
}

wlan *wlan_new(mt_dev *dev, const struct wlan_callbacks *cb, void *ctx)
{
	wlan *w = calloc(1, sizeof(*w));

	if (!w)
		return NULL;
	w->dev = dev;
	w->cb = *cb;
	w->ctx = ctx;
	mt_dev_macaddr(dev, w->mac);
	w->has_vht = mt_dev_has_vht(dev);
	return w;
}

void wlan_free(wlan *w)
{
	if (!w)
		return;
	w->scan.active = false;
	wlan_teardown(w);
	bss_clear(&w->bss);
	free(w->scan.extra_ies);
	free(w);
}

/* Parsing what the access point advertises */

static void parse_wmm(struct ap_info *ap, const uint8_t *e, size_t len)
{
	/* OUI, type, subtype, version, then information or parameters */
	if (len < 7)
		return;
	ap->wmm = true;
	if (e[4] != 1 || len < 24)
		return;
	ap->wmm_set = e[6] & 0x0f;
	for (int i = 0; i < 4; i++) {
		const uint8_t *r = e + 8 + 4 * i;
		struct wlan_wmm_ac *ac = &ap->ac[(r[0] >> 5) & 3];

		/* bit 7 of aifsn records "admission control mandatory" */
		ac->aifsn = (r[0] & 0x0f) | ((r[0] & 0x10) ? 0x80 : 0);
		ac->ecwmin = r[1] & 0x0f;
		ac->ecwmax = r[1] >> 4;
		ac->txop_32us = get_le16(r + 2);
	}
	ap->have_wmm_params = true;
}

/* The RSN capabilities follow the cipher and key management lists. */
static void parse_rsn(struct ap_info *ap, const uint8_t *e, size_t len)
{
	size_t off = 2 + 4;	/* version, group cipher */
	uint16_t count;

	for (int list = 0; list < 2; list++) {
		if (off + 2 > len)
			return;
		count = get_le16(e + off);
		off += 2 + 4 * (size_t)count;
	}
	if (off + 2 <= len)
		ap->rsn_mfpc = get_le16(e + off) & 0x0080;
	else
		ap->rsn_mfpc = false;
}

/* Fields whose element is absent keep their previous value. */
void wlan_parse_ap_ies(struct ap_info *ap, const uint8_t *ies, size_t len)
{
	const uint8_t *e;
	uint8_t n;

	e = ie_find(ies, len, EID_RSN, &n);
	if (e)
		parse_rsn(ap, e, n);

	e = ie_find_vendor(ies, len, OUI_TYPE_WMM, &n);
	if (e)
		parse_wmm(ap, e, n);
	e = ie_find(ies, len, EID_HT_CAP, &n);
	if (e && n >= 26) {
		ap->ht = true;
		ap->ht_cap = get_le16(e);
		ap->ampdu_params = e[2];
		ap->ht_mcs[0] = e[3];
		ap->ht_mcs[1] = e[4];
	}
	e = ie_find(ies, len, EID_HT_OPERATION, &n);
	if (e && n >= 22) {
		ap->has_ht_op = true;
		ap->ht_param = e[1];
		ap->ht_op_mode = get_le16(e + 2) & 0x7;
	}
	e = ie_find(ies, len, EID_VHT_CAP, &n);
	if (e && n >= 12) {
		ap->vht = ap->use_vht;
		ap->vht_cap = get_le32(e);
		ap->vht_rx_map = get_le16(e + 4);
	}
	e = ie_find(ies, len, EID_VHT_OPERATION, &n);
	if (e && n >= 3) {
		ap->has_vht_op = true;
		ap->vht_width = e[0];
		ap->vht_ccfs0 = e[1];
	}
	e = ie_find(ies, len, EID_ERP_INFO, &n);
	if (e && n >= 1)
		ap->erp = e[0];
}

static bool only_cck_rates(const uint8_t *ies, size_t len)
{
	const uint8_t *e;
	uint8_t n;

	if (ie_find(ies, len, EID_EXT_SUPP_RATES, &n))
		return false;
	e = ie_find(ies, len, EID_SUPP_RATES, &n);
	if (!e || !n)
		return false;
	for (int i = 0; i < n; i++) {
		int r = e[i] & 0x7f;

		if (r != 2 && r != 4 && r != 11 && r != 22)
			return false;
	}
	return true;
}

static bool have_channels(const wlan *w, int center, int width_mhz)
{
	for (int f = center - width_mhz / 2 + 10;
	     f <= center + width_mhz / 2 - 10; f += 20)
		if (mt_dev_find_channel(w->dev, f) < 0)
			return false;
	return true;
}

/* Picks the widest channel both sides support. */
static void choose_width(wlan *w)
{
	const struct ap_info *ap = &w->ap;
	int offset, center40, center80;

	w->width = MT_WIDTH_20;
	w->center_freq = w->freq;
	if (!ap->ht || !ap->wmm || !ap->has_ht_op || !(ap->ht_param & 0x04) ||
	    !(ap->ht_cap & 0x0002))
		return;
	offset = ap->ht_param & 0x03;
	if (offset != 1 && offset != 3)
		return;
	center40 = w->freq + (offset == 1 ? 10 : -10);
	if (!have_channels(w, center40, 40))
		return;
	w->width = MT_WIDTH_40;
	w->center_freq = center40;

	if (w->freq < 5000 || !ap->vht || !ap->has_vht_op || !ap->vht_width)
		return;
	/* For 160 MHz, CCFS0 is still the centre of the primary 80 MHz. */
	center80 = 5000 + 5 * ap->vht_ccfs0;
	if (abs(center80 - w->freq) > 30 || !have_channels(w, center80, 80))
		return;
	w->width = MT_WIDTH_80;
	w->center_freq = center80;
}

void wlan_apply_edca(wlan *w)
{
	/* the 802.11 defaults for a station, in enum mt_ac order */
	static const struct wlan_wmm_ac def[4] = {
		{ 3, 4, 10, 0 }, { 7, 4, 10, 0 },
		{ 2, 3, 4, 94 }, { 2, 2, 3, 47 },
	};
	const struct wlan_wmm_ac *ac =
		w->ap.have_wmm_params ? w->ap.ac : def;

	for (int i = 0; i < 4; i++)
		mt_dev_set_edca(w->dev, i, ac[i].aifsn & 0x0f, ac[i].ecwmin,
				ac[i].ecwmax, ac[i].txop_32us);
}

void wlan_apply_bss_params(wlan *w)
{
	bool is_5g = w->freq > 3000;

	mt_dev_set_bss_params(w->dev,
			      is_5g || (w->ap.capab & CAPAB_SHORT_SLOT),
			      !is_5g && (w->ap.capab & CAPAB_SHORT_PREAMBLE),
			      !is_5g && (w->ap.erp & 0x02),
			      w->ap.ht ? w->ap.ht_op_mode : 0);
}

/*
 * The only way to the tuner, so that tuned_freq always names the channel the
 * radio is on. It is 0 before the first change and after a failed one.
 * scanning leaves out the calibration, which takes over half a second.
 */
static int tune(wlan *w, int freq, enum mt_width width, int center_freq,
		bool scanning)
{
	int ret = mt_dev_set_channel(w->dev, freq, width, center_freq,
				     scanning);

	/* Frames from the last channel may still wait to be handled. */
	w->tuned_epoch = w->cb.new_rx_epoch(w->ctx);
	if (ret) {
		w->tuned_freq = 0;
		w->tune_failures++;
		wlan_log(w, "cannot tune to %d MHz (error %d)", freq, ret);
		return ret;
	}
	w->tuned_freq = freq;
	w->tune_failures = 0;
	return 0;
}

bool wlan_radio_failed(const wlan *w)
{
	return w->tune_failures >= TUNE_FAILURES_MAX;
}

static int radio_home(wlan *w, bool scanning)
{
	int ret = tune(w, w->freq, w->width, w->center_freq, scanning);

	if (!ret)
		mt_dev_set_gain(w->dev, w->signal);
	return ret;
}

bool wlan_off_channel(const wlan *w)
{
	return w->scan.active && w->scan.off_channel;
}

bool wlan_tx_held(const wlan *w)
{
	return w->state == WLAN_ASSOCIATED &&
	       (wlan_off_channel(w) || w->tuned_freq != w->freq);
}

/* Pauses a scan on the access point's channel, awake. */
static void scan_go_home(wlan *w)
{
	w->scan.off_channel = false;
	w->scan.since_home = 0;
	if (!radio_home(w, true) && w->state == WLAN_ASSOCIATED)
		wlan_tx_nullfunc(w, false);
	/* Only now: coming back takes about as long as the visit. */
	w->scan.deadline = wlan_now(w) + SCAN_HOME_MS;
}

int wlan_go_home(wlan *w)
{
	if (wlan_off_channel(w))
		scan_go_home(w);
	return w->tuned_freq == w->freq ? 0 : -EIO;
}

/* Connection teardown */

static void wipe_key(struct wlan_key *k)
{
	memset_s(k, sizeof(*k), 0, sizeof(*k));
}

void wlan_teardown(wlan *w)
{
	for (int tid = 0; tid < NUM_TIDS; tid++)
		wlan_stop_rx_ba(w, tid, false);
	if (w->state != WLAN_IDLE && !mt_dev_gone(w->dev)) {
		mt_dev_sta_remove(w->dev);
		mt_dev_set_bssid(w->dev, NULL);
	}
	w->state = WLAN_IDLE;
	w->pending_active = false;
	w->authorized = false;
	w->privacy = false;
	w->mfp = false;
	w->probing = false;
	memset(&w->txba, 0, sizeof(w->txba));
	wipe_key(&w->ptk);
	for (int i = 0; i < 4; i++)
		wipe_key(&w->gtk[i]);
	for (int i = 0; i < 2; i++)
		wipe_key(&w->igtk[i]);
}

void wlan_connection_lost(wlan *w, uint16_t reason, bool send_deauth)
{
	uint8_t bssid[6];

	if (w->state == WLAN_IDLE)
		return;
	memcpy(bssid, w->bssid, 6);
	if (send_deauth) {
		wlan_tx_deauth(w, reason);
		mt_dev_tx_flush(w->dev, 50);
	}
	wlan_teardown(w);
	w->cb.disconnected(w->ctx, bssid, reason, false, true, NULL, 0);
}

int wlan_deauthenticate(wlan *w, const uint8_t *bssid, uint16_t reason)
{
	if (w->state == WLAN_IDLE || (bssid && !addr_equal(bssid, w->bssid)))
		return 0;
	wlan_tx_deauth(w, reason);
	mt_dev_tx_flush(w->dev, 50);
	wlan_teardown(w);
	/* Last, or it would calibrate for the channel we are leaving. */
	wlan_scan_abort(w);
	return 0;
}

/* Scanning */

static void scan_finish(wlan *w, bool aborted)
{
	if (!w->scan.active)
		return;
	w->scan.active = false;
	if (!mt_dev_gone(w->dev)) {
		mt_dev_scan_done(w->dev);
		if (w->state != WLAN_IDLE && !radio_home(w, false) &&
		    w->scan.off_channel && w->state == WLAN_ASSOCIATED)
			wlan_tx_nullfunc(w, false);
	}
	w->scan.off_channel = false;
	w->last_rx_ap = wlan_now(w);
	w->cb.scan_done(w->ctx, aborted);
}

static void scan_step(wlan *w)
{
	struct mt_chan_info c;
	bool active;

	if (w->scan.pos >= w->scan.n) {
		scan_finish(w, false);
		return;
	}

	/* While connected, go back regularly so traffic keeps flowing. */
	if (w->state == WLAN_ASSOCIATED && w->scan.off_channel &&
	    w->scan.since_home >= SCAN_HOME_EVERY) {
		scan_go_home(w);
		return;
	}
	if (w->state == WLAN_ASSOCIATED && !w->scan.off_channel) {
		wlan_tx_nullfunc(w, true);
		mt_dev_tx_flush(w->dev, 20);
	}

	mt_dev_channel_info(w->dev, w->scan.chan[w->scan.pos++], &c);
	w->scan.off_channel = true;
	w->scan.since_home++;
	if (tune(w, c.freq, MT_WIDTH_20, c.freq, true)) {
		/*
		 * Go on with the next channel. Reporting the scan as aborted
		 * would tell the supplicant that somebody cancelled it, and it
		 * would never start another one.
		 */
		w->scan.deadline = wlan_now(w);
		return;
	}

	/* Radar and no-IR channels are only ever listened to. */
	active = w->scan.req.n_ssids && !c.radar && !c.no_ir;
	if (active) {
		static const uint8_t broadcast[6] = { 0xff, 0xff, 0xff,
						      0xff, 0xff, 0xff };

		for (size_t i = 0; i < w->scan.req.n_ssids; i++)
			wlan_tx_probe_req(w, broadcast,
					  w->scan.req.ssid[i].ssid,
					  w->scan.req.ssid[i].len, c.freq,
					  w->scan.extra_ies,
					  w->scan.req.extra_ies_len);
	}
	w->scan.deadline = wlan_now(w) + (active ? SCAN_ACTIVE_DWELL_MS :
						   SCAN_PASSIVE_DWELL_MS);
}

int wlan_scan(wlan *w, const struct wlan_scan_request *req)
{
	int count = mt_dev_channel_count(w->dev);
	uint64_t now = wlan_now(w);

	if (w->scan.active || w->state == WLAN_AUTHENTICATING ||
	    w->state == WLAN_ASSOCIATING)
		return -EBUSY;
	if (req->n_ssids > WLAN_SCAN_MAX_SSIDS)
		return -EINVAL;

	w->scan.n = 0;
	for (int i = 0; i < count && w->scan.n < MAX_SCAN_CHANNELS; i++) {
		struct mt_chan_info c;
		bool wanted = !req->freqs;

		mt_dev_channel_info(w->dev, i, &c);
		for (const int *f = req->freqs; f && *f; f++)
			if (*f == c.freq)
				wanted = true;
		if (wanted)
			w->scan.chan[w->scan.n++] = i;
	}
	if (!w->scan.n)
		return -EINVAL;

	free(w->scan.extra_ies);
	w->scan.extra_ies = NULL;
	w->scan.req = *req;
	w->scan.req.freqs = NULL;
	w->scan.req.extra_ies = NULL;
	if (req->extra_ies_len && req->extra_ies_len < 1024) {
		w->scan.extra_ies = malloc(req->extra_ies_len);
		if (!w->scan.extra_ies)
			return -ENOMEM;
		memcpy(w->scan.extra_ies, req->extra_ies, req->extra_ies_len);
	} else {
		w->scan.req.extra_ies_len = 0;
	}

	bss_expire(&w->bss,
		   now > SCAN_RESULT_MAX_AGE_MS ?
			   now - SCAN_RESULT_MAX_AGE_MS : 0,
		   w->state != WLAN_IDLE ? w->bssid : NULL);
	w->scan.active = true;
	w->scan.pos = 0;
	w->scan.off_channel = false;
	w->scan.since_home = 0;
	/* The first channel is tuned from wlan_poll(). */
	w->scan.deadline = now;
	return 0;
}

void wlan_scan_abort(wlan *w)
{
	scan_finish(w, true);
}

size_t wlan_bss_count(const wlan *w)
{
	return w->bss.n;
}

const struct wlan_bss *wlan_bss_get(const wlan *w, size_t i)
{
	return i < w->bss.n ? &w->bss.e[i] : NULL;
}

/* Authentication and association */

static int send_pending(wlan *w, uint32_t timeout_ms)
{
	w->pending_active = true;
	w->pending_deadline = wlan_now(w) + timeout_ms;
	return wlan_tx_mgmt(w, w->pending, w->pending_len, w->freq);
}

int wlan_authenticate(wlan *w, const struct wlan_auth_request *req)
{
	size_t n, extra;
	bool same;

	if (mt_dev_find_channel(w->dev, req->freq) < 0)
		return -EINVAL;
	if (req->alg != AUTH_ALG_OPEN && req->alg != AUTH_ALG_SAE)
		return -EOPNOTSUPP;
	if (req->alg == AUTH_ALG_SAE && req->auth_data_len < 4)
		return -EINVAL;
	extra = req->alg == AUTH_ALG_SAE ? req->auth_data_len : 4;
	if (WLAN_HDR_LEN + 2 + extra + req->ies_len > sizeof(w->pending))
		return -EMSGSIZE;

	/* An SAE exchange keeps its station entry between frames. */
	same = w->state != WLAN_IDLE && addr_equal(w->bssid, req->bssid) &&
	       w->freq == req->freq && w->state < WLAN_ASSOCIATED;
	if (!same && w->state != WLAN_IDLE)
		wlan_teardown(w);
	wlan_scan_abort(w);
	if (!same) {
		w->freq = req->freq;
		w->width = MT_WIDTH_20;
		w->center_freq = req->freq;
		memcpy(w->bssid, req->bssid, 6);
		w->signal = -60;
		if (radio_home(w, false))
			return -EIO;
		mt_dev_set_bssid(w->dev, w->bssid);
		mt_dev_sta_add(w->dev, w->bssid);
		w->last_mgmt_seqctl = 0;
	}
	memcpy(w->ssid, req->ssid, req->ssid_len);
	w->ssid_len = req->ssid_len;
	w->auth_alg = req->alg;

	n = wlan_mgmt_hdr(w->pending, FC0_AUTH, w->bssid, w->mac, w->bssid);
	put_le16_(w->pending + n, req->alg);
	n += 2;
	if (req->alg == AUTH_ALG_SAE) {
		memcpy(w->pending + n, req->auth_data, req->auth_data_len);
		n += req->auth_data_len;
	} else {
		put_le16_(w->pending + n, 1);
		put_le16_(w->pending + n + 2, STATUS_SUCCESS);
		n += 4;
	}
	if (req->ies_len)
		memcpy(w->pending + n, req->ies, req->ies_len);
	w->pending_len = n + req->ies_len;

	w->state = WLAN_AUTHENTICATING;
	w->last_rx_ap = wlan_now(w);
	w->tries = 1;
	send_pending(w, AUTH_TIMEOUT_MS);
	return 0;
}

void wlan_handle_auth(wlan *w, const uint8_t *body, size_t len)
{
	uint16_t alg, transaction, status;
	uint8_t bssid[6];

	if ((w->state != WLAN_AUTHENTICATING &&
	     w->state != WLAN_AUTHENTICATED) || len < 6)
		return;
	alg = get_le16(body);
	transaction = get_le16(body + 2);
	status = get_le16(body + 4);
	/* Open System answers with transaction 2; SAE uses 1 and 2. */
	if (alg != w->auth_alg || (alg == AUTH_ALG_OPEN && transaction != 2))
		return;

	w->pending_active = false;
	memcpy(bssid, w->bssid, 6);
	if (status == STATUS_SUCCESS &&
	    (alg == AUTH_ALG_OPEN || transaction == 2)) {
		w->state = WLAN_AUTHENTICATED;
	} else if (w->state == WLAN_AUTHENTICATING) {
		/*
		 * An SAE commit may be answered with success, a request for an
		 * anti-clogging token, or the hash-to-element and SAE-PK
		 * variants of success. Anything else ends the attempt.
		 */
		bool goes_on = status == STATUS_SUCCESS ||
			(alg == AUTH_ALG_SAE && transaction == 1 &&
			 (status == 76 || status == 126 || status == 127));

		if (goes_on)
			w->pending_deadline = wlan_now(w) + AUTH_IDLE_MS;
		else
			wlan_teardown(w);
	}

	w->cb.auth(w->ctx, bssid, alg, transaction, status, body + 6, len - 6);
}

int wlan_associate(wlan *w, const struct wlan_assoc_request *req)
{
	struct wlan_bss *b;
	struct ap_info ap = { .wmm_set = -1, .use_vht = w->has_vht };

	if (w->state < WLAN_AUTHENTICATED || !addr_equal(w->bssid, req->bssid))
		return -ENOTCONN;
	wlan_scan_abort(w);

	b = bss_find(&w->bss, req->bssid, req->ssid, req->ssid_len);
	if (!b)
		b = bss_find(&w->bss, req->bssid, NULL, 0);
	if (!b) {
		wlan_log(w, "no beacon heard from this access point yet");
		return -ENOENT;
	}
	ap.capab = b->capab;
	if (b->beacon_ies)
		wlan_parse_ap_ies(&ap, b->beacon_ies, b->beacon_ies_len);
	wlan_parse_ap_ies(&ap, b->ies, b->ies_len);
	ap.cck_only = w->freq < 3000 && only_cck_rates(b->ies, b->ies_len);
	w->ap = ap;
	w->beacon_int = b->beacon_int ? b->beacon_int : 100;
	w->signal = b->signal;
	w->privacy = req->privacy;
	/*
	 * The supplicant decides, from the RSN element it later verifies in
	 * the handshake. A beacon heard here is not authenticated, so it never
	 * turns protection off: that would let a forged one disable it.
	 */
	w->mfp = req->mfp;
	if (req->mfp && !ap.rsn_mfpc)
		wlan_log(w, "this beacon does not offer management frame "
			 "protection; using it anyway, as the supplicant asked");
	memcpy(w->ssid, req->ssid, req->ssid_len);
	w->ssid_len = req->ssid_len;
	choose_width(w);

	w->pending_len = wlan_build_assoc_req(w, req, w->pending,
					      sizeof(w->pending));
	w->state = WLAN_ASSOCIATING;
	w->tries = 1;
	send_pending(w, ASSOC_TIMEOUT_MS);
	return 0;
}

static void start_rate_control(wlan *w)
{
	const struct ap_info *ap = &w->ap;
	struct rc_caps c = {
		.cck_only = ap->cck_only,
		.ht = ap->ht && ap->wmm,
		.vht = ap->vht && ap->ht && ap->wmm && w->freq > 3000,
		.width = w->width,
		.ht_mcs = { ap->ht_mcs[0], ap->ht_mcs[1] },
		.nss = ap->ht_mcs[1] ? 2 : 1,
	};

	if (c.vht) {
		c.nss = 1;
		for (int i = 0; i < 2; i++) {
			int v = (ap->vht_rx_map >> (2 * i)) & 3;

			if (v == 3)
				break;
			c.vht_max_mcs[i] = 7 + v;
			c.nss = i + 1;
		}
		c.sgi = w->width == MT_WIDTH_80 ? (ap->vht_cap & 0x20) :
			w->width == MT_WIDTH_40 ? (ap->ht_cap & 0x40) :
						  (ap->ht_cap & 0x20);
	} else {
		c.sgi = w->width == MT_WIDTH_40 ? (ap->ht_cap & 0x40) :
						  (ap->ht_cap & 0x20);
	}
	rc_init(&w->rc, &c, w->signal, wlan_now(w));
}

void wlan_handle_assoc_resp(wlan *w, const uint8_t *frame, size_t len)
{
	const uint8_t *body = frame + WLAN_HDR_LEN;
	struct wlan_assoc_result r = {};
	struct wlan_bss *b;
	struct ap_info ap;
	uint8_t req_ies[MGMT_BUF_LEN];
	size_t req_off = WLAN_HDR_LEN + 4;

	if (w->state != WLAN_ASSOCIATING || len < WLAN_HDR_LEN + 6)
		return;
	w->pending_active = false;

	memcpy(r.bssid, w->bssid, 6);
	r.freq = w->freq;
	r.status = get_le16(body + 2);
	r.resp_ies = body + 6;
	r.resp_ies_len = len - WLAN_HDR_LEN - 6;
	r.resp_frame = frame;
	r.resp_frame_len = len;
	r.req_ies_len = w->pending_len - req_off;
	memcpy(req_ies, w->pending + req_off, r.req_ies_len);
	r.req_ies = req_ies;
	b = bss_find(&w->bss, w->bssid, NULL, 0);
	if (b) {
		r.beacon_ies = b->beacon_ies;
		r.beacon_ies_len = b->beacon_ies_len;
	}

	if (r.status != STATUS_SUCCESS) {
		w->state = WLAN_AUTHENTICATED;
		w->cb.assoc(w->ctx, &r);
		return;
	}

	/* The response is authoritative for what this association may use. */
	ap = w->ap;
	ap.capab = get_le16(body);
	ap.wmm = ap.ht = ap.vht = false;
	wlan_parse_ap_ies(&ap, r.resp_ies, r.resp_ies_len);
	w->ap = ap;
	choose_width(w);
	radio_home(w, false);
	wlan_apply_bss_params(w);
	wlan_apply_edca(w);
	start_rate_control(w);

	memset(w->seq, 0, sizeof(w->seq));
	memset(w->last_seqctl, 0, sizeof(w->last_seqctl));
	memset(w->ptk_rx_pn, 0, sizeof(w->ptk_rx_pn));
	memset(&w->txba, 0, sizeof(w->txba));
	w->txba.deadline = wlan_now(w) + TXBA_START_DELAY_MS;
	w->ptk_rx_mgmt_pn = 0;
	w->mgmt_tx_pn = 0;
	w->authorized = !w->privacy;
	w->state = WLAN_ASSOCIATED;
	w->last_rx_ap = wlan_now(w);
	w->probing = false;
	w->next_calib = wlan_now(w) + CALIB_INTERVAL_MS;
	w->next_txstat = wlan_now(w) + TXSTAT_INTERVAL_MS;

	wlan_log(w, "associated: %d MHz, %d MHz wide%s%s", w->freq,
		 20 << w->width, ap.vht ? ", VHT" : ap.ht ? ", HT" : "",
		 ap.wmm ? ", WMM" : "");
	w->cb.assoc(w->ctx, &r);
}

void wlan_set_authorized(wlan *w, bool authorized)
{
	if (w->state != WLAN_ASSOCIATED)
		return;
	if (authorized && !w->authorized) {
		w->txba.deadline = wlan_now(w) + TXBA_START_DELAY_MS;
		w->last_rx_ap = wlan_now(w);
	}
	w->authorized = authorized;
}

/* Keys */

static uint64_t seq_to_pn(const uint8_t *seq, size_t len)
{
	uint64_t pn = 0;

	for (size_t i = 0; i < len && i < 6; i++)
		pn |= (uint64_t)seq[i] << (8 * i);
	return pn;
}

/*
 * Reinstalling a key must not reset its packet numbers (CVE-2017-13077 and
 * following).
 */
static bool same_key(const struct wlan_key *k, enum wlan_key_alg alg,
		     const uint8_t *key, size_t len)
{
	return k->alg == alg && k->len == len && !memcmp(k->key, key, len);
}

static void store_key(wlan *w, struct wlan_key *k, enum wlan_key_alg alg,
		      const uint8_t *key, size_t len, uint64_t rx_pn)
{
	wipe_key(k);
	k->alg = alg;
	k->len = len;
	memcpy(k->key, key, len);
	k->rx_pn = rx_pn;
	/*
	 * Frames the adapter decrypted with the previous key may still be
	 * queued. Their packet numbers mean nothing for this one.
	 */
	k->rx_epoch = w->cb.new_rx_epoch(w->ctx);
}

static int remove_key(wlan *w, bool pairwise, int idx)
{
	if (pairwise) {
		if (w->ptk.alg != WLAN_KEY_NONE && idx == w->ptk_idx) {
			mt_dev_del_key(w->dev, true, idx);
			wipe_key(&w->ptk);
		}
	} else if (idx >= 0 && idx < 4) {
		if (w->gtk[idx].alg != WLAN_KEY_NONE) {
			mt_dev_del_key(w->dev, false, idx);
			wipe_key(&w->gtk[idx]);
		}
	} else if (idx == 4 || idx == 5) {
		wipe_key(&w->igtk[idx - 4]);
	}
	return 0;
}

int wlan_set_key(wlan *w, enum wlan_key_alg alg, bool pairwise,
		 const uint8_t *addr, int idx, const uint8_t *seq,
		 size_t seq_len, const uint8_t *key, size_t key_len)
{
	uint64_t rx_pn = seq ? seq_to_pn(seq, seq_len) : 0;
	int ret;

	if (alg == WLAN_KEY_NONE)
		return remove_key(w, pairwise, idx);
	if (w->state == WLAN_IDLE)
		return -ENOTCONN;

	if (alg == WLAN_KEY_BIP) {
		if (pairwise || (idx != 4 && idx != 5) || key_len != 16)
			return -EINVAL;
		if (!same_key(&w->igtk[idx - 4], alg, key, key_len))
			store_key(w, &w->igtk[idx - 4], alg, key, key_len,
				  rx_pn);
		return 0;
	}
	if (idx < 0 || idx > 3)
		return -EINVAL;

	if (pairwise) {
		if (!addr || !addr_equal(addr, w->bssid))
			return -EINVAL;
		/* TKIP is only supported as a group cipher. */
		if (alg != WLAN_KEY_CCMP || key_len != 16)
			return -EOPNOTSUPP;
		if (idx == w->ptk_idx && same_key(&w->ptk, alg, key, key_len))
			return 0;
		/* Frames already queued belong to the old key. */
		mt_dev_tx_flush(w->dev, 50);
		ret = mt_dev_set_key(w->dev, true, idx, MT_CIPHER_CCMP, key,
				     key_len, 1);
		if (ret)
			return ret;
		/*
		 * So do those waiting to be put in order. They cannot be
		 * delivered here: the supplicant may be on the stack.
		 */
		for (int tid = 0; tid < NUM_TIDS; tid++)
			reorder_discard(&w->reorder[tid]);
		store_key(w, &w->ptk, alg, key, key_len, 0);
		w->ptk_idx = idx;
		for (int i = 0; i <= NUM_TIDS; i++)
			w->ptk_rx_pn[i] = rx_pn;
		w->ptk_rx_mgmt_pn = 0;
		w->mgmt_tx_pn = 0;
		return 0;
	}

	if ((alg == WLAN_KEY_CCMP && key_len != 16) ||
	    (alg == WLAN_KEY_TKIP && key_len != 32))
		return -EINVAL;
	if (same_key(&w->gtk[idx], alg, key, key_len))
		return 0;
	ret = mt_dev_set_key(w->dev, false, idx,
			     alg == WLAN_KEY_TKIP ? MT_CIPHER_TKIP :
						    MT_CIPHER_CCMP,
			     key, key_len, 1);
	if (ret)
		return ret;
	store_key(w, &w->gtk[idx], alg, key, key_len, rx_pn);
	return 0;
}

/* Timers */

static void sooner(uint64_t *next, uint64_t t)
{
	if (t && t < *next)
		*next = t;
}

static void poll_pending(wlan *w, uint64_t now)
{
	uint8_t bssid[6];
	bool auth;

	auth = w->state == WLAN_AUTHENTICATING;
	/* With nothing pending, an authentication waits for the supplicant. */
	if ((!w->pending_active && !auth) || now < w->pending_deadline)
		return;
	if (w->pending_active && w->tries < MGMT_TRIES) {
		w->tries++;
		w->pending[1] |= FC1_RETRY;
		send_pending(w, auth ? AUTH_TIMEOUT_MS : ASSOC_TIMEOUT_MS);
		return;
	}
	memcpy(bssid, w->bssid, 6);
	wlan_log(w, "%s timed out", auth ? "authentication" : "association");
	wlan_teardown(w);
	if (auth)
		w->cb.auth_timeout(w->ctx, bssid);
	else
		w->cb.assoc_timeout(w->ctx, bssid);
}

static void poll_tx_status(wlan *w, uint64_t now)
{
	struct mt_tx_status st;

	if (now < w->next_txstat)
		return;
	w->next_txstat = now + TXSTAT_INTERVAL_MS;
	for (int i = 0; i < 32 && mt_dev_read_tx_status(w->dev, &st); i++) {
		if (st.wcid == 0xff && st.ack_required) {
			if (st.success)
				w->stats.mgmt_tx_acked++;
			else
				w->stats.mgmt_tx_unacked++;
		}
		if (st.wcid != MT_WCID_AP)
			continue;
		w->stats.tx_retries += st.retries;
		if (st.ack_required && !st.success)
			w->stats.tx_failed++;
		/* EAPOL and management frames use a fixed basic rate. */
		if (st.rate.phy >= rc_current(&w->rc)->phy ||
		    st.rate.phy >= MT_PHY_HT)
			rc_status(&w->rc, &st);
	}
	rc_update(&w->rc, now);
}

static void poll_beacon_loss(wlan *w, uint64_t now)
{
	uint64_t limit = (uint64_t)w->beacon_int * 10 * 1024 / 1000;

	if (limit < BEACON_LOSS_MIN_MS)
		limit = BEACON_LOSS_MIN_MS;

	if (!w->probing) {
		if (now <= w->last_rx_ap + limit)
			return;
		w->probing = true;
		w->probe_start = now;
		w->probe_deadline = now + PROBE_WAIT_MS;
		wlan_tx_probe_req(w, w->bssid, w->ssid, w->ssid_len, w->freq,
				  NULL, 0);
	} else if (now >= w->probe_deadline) {
		if (w->last_rx_ap >= w->probe_start) {
			w->probing = false;
			return;
		}
		wlan_log(w, "lost contact with the access point");
		wlan_connection_lost(w, REASON_INACTIVITY, true);
	}
}

void wlan_txba_failed(wlan *w)
{
	if (w->txba.retry_ms < TXBA_RETRY_MIN_MS)
		w->txba.retry_ms = TXBA_RETRY_MIN_MS;
	w->txba.state = TXBA_FAILED;
	w->txba.deadline = wlan_now(w) + w->txba.retry_ms;
	wlan_log(w, "transmit aggregation unavailable; trying again in %u s",
		 w->txba.retry_ms / 1000);
	w->txba.retry_ms *= 2;
	if (w->txba.retry_ms > TXBA_RETRY_MAX_MS)
		w->txba.retry_ms = TXBA_RETRY_MAX_MS;
}

void wlan_txba_ended(wlan *w)
{
	/* After a refusal, the pause that follows it still holds. */
	if (w->txba.state != TXBA_ACTIVE && w->txba.state != TXBA_PENDING)
		return;
	w->txba.state = TXBA_IDLE;
	w->txba.tries = 0;
	w->txba.deadline = wlan_now(w) + TXBA_RESTART_MS;
}

static void poll_tx_ba(wlan *w, uint64_t now)
{
	if (!w->authorized || !w->ap.ht || !w->ap.wmm ||
	    now < w->txba.deadline)
		return;
	if (w->txba.state == TXBA_FAILED) {
		w->txba.state = TXBA_IDLE;
		w->txba.tries = 0;
	}
	if (w->txba.state == TXBA_PENDING)
		w->txba.state = TXBA_IDLE;
	if (w->txba.state != TXBA_IDLE)
		return;
	if (w->txba.tries >= ADDBA_TRIES) {
		wlan_txba_failed(w);
		return;
	}
	w->txba.tries++;
	w->txba.state = TXBA_PENDING;
	w->txba.deadline = now + ADDBA_TIMEOUT_MS;
	wlan_tx_addba_request(w);
}

uint64_t wlan_poll(wlan *w)
{
	uint64_t now = wlan_now(w);
	uint64_t next = now + 1000;

	if (mt_dev_gone(w->dev))
		return next;

	if (w->scan.active && now >= w->scan.deadline) {
		scan_step(w);
		/* That takes a while, and sets times later than the old one. */
		now = wlan_now(w);
	}
	poll_pending(w, now);
	/* Try again if the radio did not make it back to the access point. */
	if (w->state != WLAN_IDLE && !wlan_off_channel(w) &&
	    w->tuned_freq != w->freq)
		radio_home(w, false);

	if (w->state == WLAN_ASSOCIATED) {
		for (int tid = 0; tid < NUM_TIDS; tid++)
			if (w->reorder[tid].active)
				sooner(&next,
				       reorder_expire(&w->reorder[tid], now));
	}
	if (w->state == WLAN_ASSOCIATED)
		poll_tx_status(w, now);
	if (w->state == WLAN_ASSOCIATED && !w->scan.active) {
		if (now >= w->next_calib) {
			w->next_calib = now + CALIB_INTERVAL_MS;
			mt_dev_calibrate(w->dev, w->signal);
		}
		poll_tx_ba(w, now);
		poll_beacon_loss(w, now);
	}
	if (now >= w->next_maccheck) {
		w->next_maccheck = now + MACCHECK_INTERVAL_MS;
		mt_dev_mac_check(w->dev);
	}

	if (w->scan.active)
		sooner(&next, w->scan.deadline);
	if (w->pending_active || w->state == WLAN_AUTHENTICATING)
		sooner(&next, w->pending_deadline);
	if (w->state == WLAN_ASSOCIATED) {
		sooner(&next, w->next_txstat);
		if (w->probing)
			sooner(&next, w->probe_deadline);
	}
	sooner(&next, w->next_maccheck);
	return next;
}

enum wlan_state wlan_get_state(const wlan *w)
{
	return w->state;
}

void wlan_get_status(const wlan *w, struct wlan_status *out)
{
	*out = w->stats;
	out->state = w->state;
	if (w->state == WLAN_IDLE)
		return;
	memcpy(out->bssid, w->bssid, 6);
	memcpy(out->ssid, w->ssid, w->ssid_len);
	out->ssid_len = w->ssid_len;
	out->freq = w->freq;
	out->center_freq = w->center_freq;
	out->width = w->width;
	out->signal = w->signal;
	if (w->state == WLAN_ASSOCIATED) {
		out->tx_rate = *rc_current(&w->rc);
		out->tx_kbps = rc_rate_kbps(&out->tx_rate);
		out->tx_ampdu = w->txba.state == TXBA_ACTIVE;
		out->txba_state = w->txba.state;
		for (int i = 0; i < NUM_TIDS; i++)
			out->rx_ba_sessions += w->reorder[i].active;
	}
}
