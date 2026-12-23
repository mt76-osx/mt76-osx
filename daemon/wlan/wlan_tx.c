/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Everything the station puts on the air. */
#include <errno.h>

#include "crypto.h"
#include "wlan_priv.h"

/* Rates in units of 500 kbit/s; the top bit marks the basic set. */
static const uint8_t rates_2g[] = { 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18,
				    0x24 };
static const uint8_t ext_rates_2g[] = { 0x30, 0x48, 0x60, 0x6c };
static const uint8_t rates_5g[] = { 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60,
				    0x6c };

/* Our capabilities, as upstream's mac80211.c advertises them for this chip. */
#define OUR_HT_CAP		0x01ef	/* LDPC, 40 MHz, SGI, STBC */
#define OUR_HT_CAP_40		0x0002
#define OUR_HT_AMPDU		0x03	/* 64 KiB, no minimum spacing */
#define OUR_VHT_CAP		0x318001b0u	/* 64 KiB aggregates as well */
#define OUR_VHT_MCS_MAP		0xfffa	/* two streams, MCS 0-9 */

bool wlan_mfp_active(const wlan *w)
{
	return w->mfp && w->ptk.alg == WLAN_KEY_CCMP;
}

static struct mt_rate basic_rate(int freq)
{
	struct mt_rate r = { .phy = freq < 3000 ? MT_PHY_CCK : MT_PHY_OFDM,
			     .mcs = 0, .nss = 1 };

	return r;
}

static int tx_counted(wlan *w, const uint8_t *frame, size_t len,
		      const struct mt_tx_params *p)
{
	int ret = mt_dev_tx(w->dev, frame, len, p);

	if (ret) {
		w->stats.tx_dropped++;
		return ret;
	}
	w->stats.tx_packets++;
	w->stats.tx_bytes += len;
	return 0;
}

size_t wlan_mgmt_hdr(uint8_t *out, uint8_t fc0, const uint8_t *da,
		     const uint8_t *sa, const uint8_t *bssid)
{
	memset(out, 0, WLAN_HDR_LEN);
	out[0] = fc0;
	memcpy(out + 4, da, 6);
	memcpy(out + 10, sa, 6);
	memcpy(out + 16, bssid, 6);
	return WLAN_HDR_LEN;
}

int wlan_tx_mgmt(wlan *w, const uint8_t *frame, size_t len, int freq)
{
	struct mt_tx_params p = {
		.ac = MT_AC_VO,
		.rate = basic_rate(freq),
		.assign_seq = true,
	};
	uint8_t out[MGMT_BUF_LEN + 16];
	uint8_t subtype;
	bool to_ap, robust;

	if (len < WLAN_HDR_LEN || len > MGMT_BUF_LEN)
		return -EINVAL;
	subtype = frame[0] & FC0_SUBTYPE_MASK;
	to_ap = w->state >= WLAN_AUTHENTICATED &&
		addr_equal(frame + 4, w->bssid);
	p.no_ack = addr_is_group(frame + 4);
	p.station = to_ap;

	robust = subtype == FC0_DEAUTH || subtype == FC0_DISASSOC ||
		 (subtype == FC0_ACTION && len > WLAN_HDR_LEN &&
		  action_is_robust(frame[WLAN_HDR_LEN]));
	if (robust && to_ap && wlan_mfp_active(w)) {
		size_t n = ccmp_protect(w->ptk.key, ++w->mgmt_tx_pn,
					w->ptk_idx, frame, len, WLAN_HDR_LEN,
					out);

		if (!n)
			return -EINVAL;
		/* Already encrypted: the hardware must not touch it. */
		p.station = false;
		return tx_counted(w, out, n, &p);
	}
	return tx_counted(w, frame, len, &p);
}

static size_t add_ie(uint8_t *buf, size_t off, size_t max, uint8_t id,
		     const void *data, size_t len)
{
	if (off + 2 + len > max || len > 255)
		return off;
	buf[off] = id;
	buf[off + 1] = len;
	memcpy(buf + off + 2, data, len);
	return off + 2 + len;
}

static size_t add_raw(uint8_t *buf, size_t off, size_t max, const void *data,
		      size_t len)
{
	if (!len || off + len > max)
		return off;
	memcpy(buf + off, data, len);
	return off + len;
}

static size_t add_rates(uint8_t *buf, size_t off, size_t max, int freq)
{
	if (freq < 3000) {
		off = add_ie(buf, off, max, EID_SUPP_RATES, rates_2g,
			     sizeof(rates_2g));
		return add_ie(buf, off, max, EID_EXT_SUPP_RATES, ext_rates_2g,
			      sizeof(ext_rates_2g));
	}
	return add_ie(buf, off, max, EID_SUPP_RATES, rates_5g,
		      sizeof(rates_5g));
}

static size_t add_ht_cap(uint8_t *buf, size_t off, size_t max, bool width40)
{
	uint8_t e[26] = {};
	uint16_t cap = OUR_HT_CAP;

	if (!width40)
		cap &= ~(OUR_HT_CAP_40 | 0x0040);
	put_le16_(e, cap);
	e[2] = OUR_HT_AMPDU;
	e[3] = 0xff;		/* MCS 0-7 */
	e[4] = 0xff;		/* MCS 8-15 */
	e[15] = 0x01;		/* transmit MCS set defined */
	return add_ie(buf, off, max, EID_HT_CAP, e, sizeof(e));
}

static size_t add_vht_cap(uint8_t *buf, size_t off, size_t max)
{
	uint8_t e[12] = {};

	put_le32_(e, OUR_VHT_CAP);
	put_le16_(e + 4, OUR_VHT_MCS_MAP);
	put_le16_(e + 8, OUR_VHT_MCS_MAP);
	return add_ie(buf, off, max, EID_VHT_CAP, e, sizeof(e));
}

int wlan_tx_probe_req(wlan *w, const uint8_t *da, const uint8_t *ssid,
		      size_t ssid_len, int freq, const uint8_t *extra,
		      size_t extra_len)
{
	uint8_t f[MGMT_BUF_LEN];
	size_t n = wlan_mgmt_hdr(f, FC0_PROBE_REQ, da, w->mac, da);

	n = add_ie(f, n, sizeof(f), EID_SSID, ssid, ssid_len);
	n = add_rates(f, n, sizeof(f), freq);
	if (freq < 3000) {
		uint8_t chan = (freq - 2407) / 5;

		n = add_ie(f, n, sizeof(f), EID_DS_PARAMS, &chan, 1);
	}
	n = add_ht_cap(f, n, sizeof(f), true);
	if (freq > 3000 && w->has_vht)
		n = add_vht_cap(f, n, sizeof(f));
	n = add_raw(f, n, sizeof(f), extra, extra_len);
	w->stats.tx_probe_requests++;
	return wlan_tx_mgmt(w, f, n, freq);
}

void wlan_tx_nullfunc(wlan *w, bool power_save)
{
	struct mt_tx_params p = {
		.ac = MT_AC_VO,
		.rate = basic_rate(w->freq),
		.station = true,
		.assign_seq = true,
	};
	uint8_t f[WLAN_HDR_LEN];

	wlan_mgmt_hdr(f, FC0_NULL, w->bssid, w->mac, w->bssid);
	f[1] = FC1_TODS | (power_save ? FC1_PWRMGT : 0);
	tx_counted(w, f, sizeof(f), &p);
}

void wlan_tx_deauth(wlan *w, uint16_t reason)
{
	uint8_t f[WLAN_HDR_LEN + 2];

	if (wlan_go_home(w))
		return;
	wlan_mgmt_hdr(f, FC0_DEAUTH, w->bssid, w->mac, w->bssid);
	put_le16_(f + WLAN_HDR_LEN, reason);
	wlan_tx_mgmt(w, f, sizeof(f), w->freq);
}

/* The 5 GHz channels we can tune, as (first, count) pairs 20 MHz apart. */
static size_t add_supported_channels(const wlan *w, uint8_t *buf, size_t off,
				     size_t max)
{
	uint8_t e[2 * 16];
	size_t n = 0;

	for (int i = 0; i < mt_dev_channel_count(w->dev); i++) {
		struct mt_chan_info c;

		mt_dev_channel_info(w->dev, i, &c);
		if (c.freq < 3000)
			continue;
		if (n && c.number == e[n - 2] + 4 * e[n - 1]) {
			e[n - 1]++;
		} else if (n < sizeof(e)) {
			e[n++] = c.number;
			e[n++] = 1;
		}
	}
	return add_ie(buf, off, max, EID_SUPPORTED_CHANNELS, e, n);
}

size_t wlan_build_assoc_req(wlan *w, const struct wlan_assoc_request *req,
			    uint8_t *out, size_t max)
{
	static const uint8_t wmm_info[] = { 0x00, 0x50, 0xf2, 0x02, 0x00,
					    0x01, 0x00 };
	const struct ap_info *ap = &w->ap;
	bool is_2g = req->freq < 3000;
	uint16_t capab = CAPAB_ESS;
	size_t n;

	n = wlan_mgmt_hdr(out, FC0_ASSOC_REQ, req->bssid, w->mac, req->bssid);

	if (req->privacy)
		capab |= CAPAB_PRIVACY;
	if (is_2g)
		capab |= CAPAB_SHORT_PREAMBLE |
			 (ap->capab & CAPAB_SHORT_SLOT);
	else
		capab |= ap->capab & CAPAB_SPECTRUM_MGMT;
	put_le16_(out + n, capab);
	put_le16_(out + n + 2, 10); /* listen interval */
	n += 4;

	n = add_ie(out, n, max, EID_SSID, req->ssid, req->ssid_len);
	n = add_rates(out, n, max, req->freq);
	if (capab & CAPAB_SPECTRUM_MGMT) {
		static const uint8_t power[] = { 0, MT_MAX_TX_POWER_DBM };

		n = add_ie(out, n, max, EID_PWR_CAPABILITY, power,
			   sizeof(power));
		n = add_supported_channels(w, out, n, max);
	}
	n = add_raw(out, n, max, req->ies, req->ies_len);
	if (ap->ht && ap->wmm) {
		n = add_ht_cap(out, n, max, !is_2g || w->width != MT_WIDTH_20 ||
			       (ap->ht_cap & OUR_HT_CAP_40));
		if (ap->vht && !is_2g)
			n = add_vht_cap(out, n, max);
	}
	if (ap->wmm)
		n = add_ie(out, n, max, EID_VENDOR, wmm_info,
			   sizeof(wmm_info));
	return n;
}

void wlan_tx_addba_request(wlan *w)
{
	uint8_t body[9];

	if (!++w->txba.token)
		w->txba.token = 1;
	body[0] = ACTION_BLOCK_ACK;
	body[1] = BA_ADDBA_REQ;
	body[2] = w->txba.token;
	w->txba.sent[w->txba.n_sent++ % TXBA_TOKENS] = w->txba.token;
	/* immediate block ack, TID 0, 64 frames */
	put_le16_(body + 3, 0x0002 | 64 << 6);
	put_le16_(body + 5, 0);
	put_le16_(body + 7, (w->seq[0] & 0x0fff) << 4);
	w->stats.addba_sent++;
	wlan_send_action(w, w->bssid, body, sizeof(body));
}

int wlan_send_action(wlan *w, const uint8_t *dst, const uint8_t *body,
		     size_t len)
{
	uint8_t f[MGMT_BUF_LEN];
	int ret;

	if (!len || len > sizeof(f) - WLAN_HDR_LEN)
		return -EINVAL;
	if (w->state == WLAN_IDLE)
		return -ENOTCONN;
	/* Not on a channel being scanned, which may have to stay silent. */
	ret = wlan_go_home(w);
	if (ret)
		return ret;
	wlan_mgmt_hdr(f, FC0_ACTION, dst, w->mac, w->bssid);
	memcpy(f + WLAN_HDR_LEN, body, len);
	return wlan_tx_mgmt(w, f, WLAN_HDR_LEN + len, w->freq);
}

static int send_data(wlan *w, const uint8_t *eth, size_t len, bool eapol)
{
	struct mt_tx_params p = {};
	uint8_t f[WLAN_MAX_MPDU];
	bool protect;
	int tid = 0;
	size_t n;

	if (w->state != WLAN_ASSOCIATED)
		return -ENOTCONN;
	/* A handshake cannot wait for a scan. Other frames should have. */
	if (eapol)
		wlan_go_home(w);
	if (wlan_tx_held(w)) {
		w->stats.tx_dropped++;
		return -EAGAIN;
	}
	protect = w->ptk.alg == WLAN_KEY_CCMP;
	if (!eapol && w->privacy && (!protect || !w->authorized))
		return -EACCES;
	if (!eapol && !w->authorized)
		return -EACCES;

	if (w->ap.wmm) {
		tid = eapol ? 6 : frame_classify_tid(eth, len);
		/* No admission control support: fall back to best effort. */
		if (w->ap.have_wmm_params &&
		    (w->ap.ac[frame_tid_to_ac(tid)].aifsn & 0x80))
			tid = 0;
	}
	n = frame_from_eth(eth, len, w->bssid, w->ap.wmm, tid, w->seq[tid],
			   protect, f);
	if (!n)
		return -EINVAL;

	p.ac = frame_tid_to_ac(tid);
	p.hw_encrypt = protect;
	/*
	 * A cleartext EAPOL frame is sent without a station entry, so that a
	 * pairwise key installed while it is still queued cannot apply to it.
	 */
	p.station = protect || !eapol;
	p.assign_seq = !w->ap.wmm;
	if (eapol) {
		p.rate = basic_rate(w->freq);
	} else {
		p.rate = *rc_current(&w->rc);
		p.ampdu = tid == 0 && w->txba.state == TXBA_ACTIVE;
		p.ampdu_factor = w->ap.ampdu_params & 3;
		p.ampdu_density = (w->ap.ampdu_params >> 2) & 7;
		p.ldpc = w->ap.vht ? (w->ap.vht_cap & 0x10) :
				     (w->ap.ht_cap & 0x0001);
		p.stbc = p.rate.nss == 1 && (w->ap.ht_cap & 0x0300);
	}

	if (w->ap.wmm)
		w->seq[tid] = (w->seq[tid] + 1) & 0x0fff;
	return tx_counted(w, f, n, &p);
}

int wlan_send_eapol(wlan *w, const uint8_t *dst, const uint8_t *data,
		    size_t len)
{
	uint8_t eth[ETH_MAX_LEN];

	if (len > sizeof(eth) - ETH_HDR_LEN)
		return -EMSGSIZE;
	memcpy(eth, dst, 6);
	memcpy(eth + 6, w->mac, 6);
	put_be16_(eth + 12, ETHERTYPE_EAPOL_);
	memcpy(eth + ETH_HDR_LEN, data, len);
	return send_data(w, eth, ETH_HDR_LEN + len, true);
}

int wlan_send_ethernet(wlan *w, const uint8_t *eth, size_t len)
{
	if (len < ETH_HDR_LEN || len > ETH_MAX_LEN) {
		w->stats.tx_dropped++;
		return -EINVAL;
	}
	/* Only the supplicant speaks EAPOL, and we cannot bridge. */
	if (get_be16(eth + 12) == ETHERTYPE_EAPOL_ ||
	    !addr_equal(eth + 6, w->mac))
		return -EINVAL;
	return send_data(w, eth, len, false);
}
