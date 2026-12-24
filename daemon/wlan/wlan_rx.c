/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The receive path: data frames, management frames and block-ack control. */
#include "crypto.h"
#include "wlan_priv.h"

/* Bits carried with a data frame through the reorder buffer. */
#define RXF_PROTECTED	0x01
#define RXF_GROUP	0x02
#define RXF_AMSDU	0x04
#define RXF_KEY_SHIFT	4

struct eth_ctx {
	wlan *w;
	uint8_t flags;
};

static void deliver_eth(void *ctx, const uint8_t *eth, size_t len)
{
	struct eth_ctx *c = ctx;
	wlan *w = c->w;
	bool protected = c->flags & RXF_PROTECTED;

	/* A callback earlier in this A-MSDU may have dropped the link. */
	if (w->state != WLAN_ASSOCIATED)
		return;

	if (get_be16(eth + 12) == ETHERTYPE_EAPOL_) {
		if (!addr_equal(eth, w->mac))
			return;
		/* Cleartext is for the first handshake only. */
		if (!protected && w->ptk.alg != WLAN_KEY_NONE) {
			w->stats.rx_dropped++;
			return;
		}
		w->cb.eapol(w->ctx, eth + 6, eth + ETH_HDR_LEN,
			    len - ETH_HDR_LEN);
		return;
	}

	if (w->privacy && (!protected || !w->authorized)) {
		w->stats.rx_dropped++;
		return;
	}
	w->stats.rx_packets++;
	w->stats.rx_bytes += len;
	w->cb.ethernet(w->ctx, eth, len);
}

/* Runs in sequence order: replay check, then conversion to Ethernet. */
static void deliver_mpdu(void *ctx, uint8_t *f, size_t len, uint64_t pn,
			 uint8_t flags)
{
	wlan *w = ctx;
	struct eth_ctx c = { w, flags };
	size_t hdrlen = frame_hdrlen(f, len);
	int tid = NONQOS_TID;

	if (!hdrlen || w->state != WLAN_ASSOCIATED)
		return;
	if (f[0] & FC0_DATA_QOS)
		tid = f[24] & QOS_TID_MASK;

	if (flags & RXF_PROTECTED) {
		uint64_t *last;

		if (flags & RXF_GROUP) {
			struct wlan_key *k =
				&w->gtk[(flags >> RXF_KEY_SHIFT) & 3];

			if (k->alg == WLAN_KEY_NONE) {
				w->stats.rx_dropped++;
				return;
			}
			last = &k->rx_pn;
		} else {
			if (w->ptk.alg == WLAN_KEY_NONE) {
				w->stats.rx_dropped++;
				return;
			}
			last = &w->ptk_rx_pn[tid];
		}
		if (pn <= *last) {
			w->stats.rx_replays++;
			return;
		}
		*last = pn;
	}

	if ((flags & RXF_AMSDU) && w->privacy && !(flags & RXF_PROTECTED)) {
		w->stats.rx_dropped++;
		return;
	}
	if (frame_to_eth(f, f + hdrlen, len - hdrlen, flags & RXF_AMSDU,
			 deliver_eth, &c) < 0)
		w->stats.rx_dropped++;
}

/*
 * Decrypts a protected frame, or checks what the adapter did with it. The
 * caller checks the packet number, for data only once it is back in order.
 */
static bool unprotect(wlan *w, const struct mt_rx_info *rx, size_t hdrlen,
		      uint32_t epoch, size_t *len, uint64_t *pn, int *key_idx)
{
	uint8_t *f = rx->frame;
	bool group = addr_is_group(f + 4);
	const struct wlan_key *k;
	size_t n;

	if (rx->bad_crypto)
		goto fail;
	if (rx->decrypted) {
		if (!rx->has_pn || rx->iv_present)
			goto fail;
		k = group ? &w->gtk[rx->key_idx & 3] : &w->ptk;
		if (epoch < k->rx_epoch) {
			/* decrypted with the key that this one replaced */
			w->stats.rx_dropped++;
			return false;
		}
		*pn = rx->pn;
		*key_idx = rx->key_idx & 3;
		return true;
	}

	if (*len < hdrlen + CCMP_HDR_LEN + CCMP_MIC_LEN)
		goto fail;
	*key_idx = f[hdrlen + 3] >> 6;
	k = group ? &w->gtk[*key_idx] : &w->ptk;
	if (k->alg != WLAN_KEY_CCMP)
		goto fail;
	n = ccmp_unprotect(k->key, f, *len, hdrlen, pn);
	if (!n)
		goto fail;
	*len = n;
	w->stats.rx_sw_decrypted++;
	return true;

fail:
	w->stats.rx_decrypt_errors++;
	return false;
}

static void rx_data(wlan *w, struct mt_rx_info *rx, uint32_t epoch)
{
	uint8_t *f = rx->frame;
	size_t len = rx->len, hdrlen;
	uint16_t seqctl;
	uint64_t pn = 0;
	uint8_t flags = 0;
	bool group, qos;
	int tid = NONQOS_TID;

	if (w->state != WLAN_ASSOCIATED || len < WLAN_HDR_LEN)
		return;
	if ((f[1] & (FC1_TODS | FC1_FROMDS)) != FC1_FROMDS ||
	    !addr_equal(f + 10, w->bssid))
		return;
	group = addr_is_group(f + 4);
	if (!group && !addr_equal(f + 4, w->mac))
		return;

	w->last_rx_ap = wlan_now(w);
	w->probing = false;
	if (!group) {
		w->signal = (w->signal * 7 + rx->signal) / 8;
		w->stats.rx_kbps = rc_rate_kbps(&rx->rate);
	}

	hdrlen = frame_hdrlen(f, len);
	if (!hdrlen || (f[0] & FC0_DATA_NO_BODY) || len == hdrlen)
		return;
	/* Our own multicast, echoed back by the access point. */
	if (group && addr_equal(f + 16, w->mac))
		return;

	qos = f[0] & FC0_DATA_QOS;
	if (!group) {
		if (qos)
			w->stats.rx_qos_data++;
		else
			w->stats.rx_nonqos_data++;
	}
	if (qos) {
		tid = f[24] & QOS_TID_MASK;
		if (f[24] & QOS_AMSDU)
			flags |= RXF_AMSDU;
	}
	seqctl = get_le16(f + 22);
	/* Fragments are not reassembled (see FragAttacks). */
	if ((f[1] & FC1_MOREFRAG) || (seqctl & 0x000f)) {
		w->stats.rx_dropped++;
		return;
	}
	/*
	 * With a pairwise key, nothing for us alone comes in the clear. Such a
	 * frame is forged, and must not get to move the reorder window.
	 */
	if (!group && !(f[1] & FC1_PROTECTED) &&
	    w->ptk.alg != WLAN_KEY_NONE) {
		w->stats.rx_dropped++;
		return;
	}
	if (!group && (f[1] & FC1_RETRY) &&
	    w->last_seqctl[tid] == (uint32_t)seqctl + 1)
		return;

	if (f[1] & FC1_PROTECTED) {
		int key_idx;

		if (!unprotect(w, rx, hdrlen, epoch, &len, &pn, &key_idx))
			return;
		flags |= RXF_PROTECTED | (key_idx << RXF_KEY_SHIFT);
	}
	if (!group)
		w->last_seqctl[tid] = (uint32_t)seqctl + 1;
	if (group)
		flags |= RXF_GROUP;

	if (qos && !group && w->reorder[tid].active)
		reorder_input(&w->reorder[tid], seqctl >> 4, f, len, pn,
			      flags, wlan_now(w));
	else
		deliver_mpdu(w, f, len, pn, flags);
}

void wlan_stop_rx_ba(wlan *w, int tid, bool flush)
{
	struct reorder *r = &w->reorder[tid];

	if (!r->active)
		return;
	if (flush)
		reorder_move(r, (r->head + r->size) & 0x0fff);
	reorder_stop(r);
	mt_dev_set_rx_ba(w->dev, tid, false);
}

static void handle_block_ack(wlan *w, const uint8_t *body, size_t len)
{
	if (w->state != WLAN_ASSOCIATED || len < 2)
		return;

	if (body[1] == BA_ADDBA_REQ && len >= 9) {
		uint16_t param = get_le16(body + 3);
		uint16_t ssn = get_le16(body + 7) >> 4;
		int tid = (param >> 2) & 0x0f;
		int size = param >> 6;
		uint16_t status = STATUS_SUCCESS;
		uint8_t resp[9];

		w->stats.addba_received++;
		if (!w->ap.ht || !(param & 0x0002) || tid > 7) {
			status = 37; /* request declined */
			w->stats.addba_declined++;
		}
		wlan_log(w, "receive aggregation for TID %d (parameters 0x%04x): %s",
			 tid, param, status ? "declined" : "accepted");

		if (status == STATUS_SUCCESS) {
			wlan_stop_rx_ba(w, tid, true);
			/* A frame it delivered may have ended the connection. */
			if (w->state != WLAN_ASSOCIATED)
				return;
			reorder_start(&w->reorder[tid], ssn, size,
				      deliver_mpdu, w);
			size = w->reorder[tid].size;
			mt_dev_set_rx_ba(w->dev, tid, true);
		}
		resp[0] = ACTION_BLOCK_ACK;
		resp[1] = BA_ADDBA_RESP;
		resp[2] = body[2];
		put_le16_(resp + 3, status);
		put_le16_(resp + 5, (param & 0x003f) | size << 6);
		put_le16_(resp + 7, 0);
		wlan_send_action(w, w->bssid, resp, sizeof(resp));
	} else if (body[1] == BA_ADDBA_RESP && len >= 9) {
		uint16_t status = get_le16(body + 3);
		bool current = w->txba.state == TXBA_PENDING &&
			       body[2] == w->txba.token;
		bool ours = false;

		for (unsigned int i = 0; i < TXBA_TOKENS && i < w->txba.n_sent; i++)
			ours |= w->txba.sent[i] == body[2];
		if (!ours) {
			w->stats.addba_unmatched++;
			wlan_log(w, "ignoring an aggregation answer to a request we did not send (token %u)",
				 body[2]);
			return;
		}
		if (w->txba.state == TXBA_ACTIVE)
			return;
		/*
		 * Accepting a late answer is safe: the access point keeps the
		 * session for the latest request it accepted, and the frames
		 * themselves carry the sequence numbers.
		 */
		if (status == STATUS_SUCCESS) {
			if (!current)
				w->stats.addba_late++;
			wlan_log(w, "transmit aggregation enabled%s",
				 current ? "" : " (late answer)");
			w->txba.state = TXBA_ACTIVE;
			w->txba.retry_ms = 0;
			w->stats.addba_accepted++;
		} else {
			w->stats.addba_refused++;
			wlan_log(w, "transmit aggregation refused (status %u)",
				 status);
			if (current)
				wlan_txba_failed(w);
		}
	} else if (body[1] == BA_DELBA && len >= 6) {
		uint16_t param = get_le16(body + 2);
		int tid = param >> 12;

		w->stats.delba_received++;
		wlan_log(w, "the access point ended aggregation for TID %d", tid);

		if (param & 0x0800) { /* sent by the originator */
			wlan_stop_rx_ba(w, tid, true);
		} else if (tid == 0) {
			wlan_txba_ended(w);
		}
	}
}

/* A beacon from our access point after association. */
static void check_beacon(wlan *w, const uint8_t *ies, size_t len)
{
	struct ap_info now = w->ap;
	const uint8_t *e;
	uint8_t elen;

	e = ie_find(ies, len, EID_CHANNEL_SWITCH, &elen);
	if (e && elen >= 3) {
		int freq = channel_freq(w->freq > 3000, e[1]);

		if (freq != w->freq) {
			/* Reconnecting is simpler than following along. */
			wlan_log(w, "access point is moving to channel %d",
				 e[1]);
			wlan_connection_lost(w, REASON_UNSPECIFIED, false);
			return;
		}
	}

	wlan_parse_ap_ies(&now, ies, len);
	if (now.erp != w->ap.erp || now.ht_op_mode != w->ap.ht_op_mode) {
		w->ap.erp = now.erp;
		w->ap.ht_op_mode = now.ht_op_mode;
		wlan_apply_bss_params(w);
	}
	if (now.wmm_set >= 0 && now.have_wmm_params &&
	    now.wmm_set != w->ap.wmm_set) {
		w->ap.wmm_set = now.wmm_set;
		memcpy(w->ap.ac, now.ac, sizeof(now.ac));
		w->ap.have_wmm_params = true;
		wlan_apply_edca(w);
	}
}

/*
 * Checks the BIP protection of a group-addressed robust management frame and
 * returns its length without the MIC element, or 0.
 */
static size_t check_bip(wlan *w, const uint8_t *f, size_t len)
{
	for (int i = 0; i < 2; i++) {
		struct wlan_key *k = &w->igtk[i];
		uint16_t key_id;
		uint64_t ipn;

		if (k->alg != WLAN_KEY_BIP)
			continue;
		if (!bip_verify(k->key, f, len, &key_id, &ipn) ||
		    key_id != 4 + i)
			continue;
		if (ipn <= k->rx_pn) {
			w->stats.rx_replays++;
			return 0;
		}
		k->rx_pn = ipn;
		return len - BIP_MMIE_LEN;
	}
	return 0;
}

static void handle_disconnect(wlan *w, const uint8_t *f, size_t len,
			      bool secure)
{
	bool disassoc = (f[0] & FC0_SUBTYPE_MASK) == FC0_DISASSOC;
	uint16_t reason = 0;
	uint8_t bssid[6], ies[256];
	size_t ies_len = 0;

	if (len >= WLAN_HDR_LEN + 2)
		reason = get_le16(f + WLAN_HDR_LEN);

	/*
	 * Nothing to disconnect yet. Access points send this to a station that
	 * they remember from before, and then answer its authentication anyway.
	 * If they mean it, that is refused or times out.
	 */
	if (w->state < WLAN_ASSOCIATING) {
		wlan_log(w, "ignoring %s before the association, reason %u",
			 disassoc ? "disassociation" : "deauthentication",
			 reason);
		return;
	}

	if (wlan_mfp_active(w)) {
		bool ok = secure;

		if (addr_is_group(f + 4)) {
			size_t n = check_bip(w, f, len);

			ok = n != 0;
			if (ok)
				len = n;
		}
		if (!ok) {
			wlan_log(w, "ignoring unprotected %s, reason %u",
				 disassoc ? "disassociation" :
					    "deauthentication", reason);
			w->cb.unprot_disconnect(w->ctx, f + 10, f + 4, reason,
						disassoc);
			return;
		}
	}

	if (len > WLAN_HDR_LEN + 2) {
		ies_len = len - WLAN_HDR_LEN - 2;
		if (ies_len > sizeof(ies))
			ies_len = 0;
		memcpy(ies, f + WLAN_HDR_LEN + 2, ies_len);
	}
	memcpy(bssid, w->bssid, 6);
	wlan_log(w, "%s by the access point, reason %u",
		 disassoc ? "disassociated" : "deauthenticated", reason);
	wlan_teardown(w);
	w->cb.disconnected(w->ctx, bssid, reason, disassoc, false, ies,
			   ies_len);
}

static void rx_mgmt(wlan *w, struct mt_rx_info *rx, uint32_t epoch)
{
	uint8_t *f = rx->frame;
	size_t len = rx->len;
	uint8_t subtype;
	bool secure = false;
	uint16_t seqctl;

	if (len < WLAN_HDR_LEN)
		return;
	subtype = f[0] & FC0_SUBTYPE_MASK;

	if (subtype == FC0_BEACON || subtype == FC0_PROBE_RESP) {
		if (subtype == FC0_PROBE_RESP && addr_equal(f + 4, w->mac))
			w->stats.rx_probe_responses++;
		/* One from before a channel change belongs to another channel. */
		if (w->tuned_freq && epoch >= w->tuned_epoch)
			bss_update(&w->bss, f, len, w->tuned_freq, rx->signal,
				   wlan_now(w));
		if (w->state != WLAN_IDLE && !wlan_off_channel(w) &&
		    addr_equal(f + 10, w->bssid) &&
		    addr_equal(f + 16, w->bssid)) {
			w->last_rx_ap = wlan_now(w);
			w->probing = false;
			w->signal = (w->signal * 7 + rx->signal) / 8;
			if (w->state == WLAN_ASSOCIATED &&
			    subtype == FC0_BEACON && len > WLAN_HDR_LEN + 12)
				check_beacon(w, f + WLAN_HDR_LEN + 12,
					     len - WLAN_HDR_LEN - 12);
		}
		return;
	}

	if (w->state == WLAN_IDLE || !addr_equal(f + 10, w->bssid) ||
	    !addr_equal(f + 16, w->bssid))
		return;
	if (!addr_equal(f + 4, w->mac) && !addr_is_broadcast(f + 4))
		return;
	w->last_rx_ap = wlan_now(w);
	w->probing = false;

	seqctl = get_le16(f + 22);
	if ((f[1] & FC1_RETRY) && w->last_mgmt_seqctl == (uint32_t)seqctl + 1)
		return;
	w->last_mgmt_seqctl = (uint32_t)seqctl + 1;
	if ((f[1] & FC1_MOREFRAG) || (seqctl & 0x000f))
		return;

	if (f[1] & FC1_PROTECTED) {
		uint64_t pn;
		int key_idx;

		if (addr_is_group(f + 4) || !wlan_mfp_active(w) ||
		    rx->bad_crypto) {
			w->stats.rx_mgmt_protected_dropped++;
			return;
		}
		if (!unprotect(w, rx, WLAN_HDR_LEN, epoch, &len, &pn, &key_idx))
			return;
		if (pn <= w->ptk_rx_mgmt_pn) {
			w->stats.rx_replays++;
			return;
		}
		w->ptk_rx_mgmt_pn = pn;
		f[1] &= ~FC1_PROTECTED;
		secure = true;
	}

	switch (subtype) {
	case FC0_AUTH:
		wlan_handle_auth(w, f + WLAN_HDR_LEN, len - WLAN_HDR_LEN);
		break;
	case FC0_ASSOC_RESP:
	case FC0_REASSOC_RESP:
		wlan_handle_assoc_resp(w, f, len);
		break;
	case FC0_DEAUTH:
	case FC0_DISASSOC:
		handle_disconnect(w, f, len, secure);
		break;
	case FC0_ACTION: {
		uint8_t category;

		if (len <= WLAN_HDR_LEN)
			return;
		category = f[WLAN_HDR_LEN];
		w->stats.rx_action++;
		w->stats.last_action_category = category;
		if (wlan_mfp_active(w) && action_is_robust(category)) {
			if (addr_is_group(f + 4)) {
				len = check_bip(w, f, len);
				if (len <= WLAN_HDR_LEN)
					return;
			} else if (!secure) {
				w->stats.rx_dropped++;
				return;
			}
		}
		if (category == ACTION_BLOCK_ACK) {
			size_t keep = len < sizeof(w->stats.last_ba_frame) ?
				      len : sizeof(w->stats.last_ba_frame);

			memcpy(w->stats.last_ba_frame, f, keep);
			w->stats.last_ba_len = len;
			handle_block_ack(w, f + WLAN_HDR_LEN,
					 len - WLAN_HDR_LEN);
		}
		else
			w->cb.action(w->ctx, f, len, rx->signal, w->freq);
		break;
	}
	default:
		break;
	}
}

static void rx_control(wlan *w, const struct mt_rx_info *rx)
{
	const uint8_t *f = rx->frame;
	int tid;

	if (w->state != WLAN_ASSOCIATED || rx->len < 20 || f[0] != FC0_BAR ||
	    !addr_equal(f + 4, w->mac) || !addr_equal(f + 10, w->bssid))
		return;
	tid = get_le16(f + 16) >> 12;
	reorder_move(&w->reorder[tid], get_le16(f + 18) >> 4);
}

void wlan_rx(wlan *w, uint8_t *buf, size_t len, uint32_t epoch)
{
	struct mt_rx_info rx;

	if (mt_dev_parse_rx(w->dev, buf, len, &rx) || rx.len < 10)
		return;

	switch (rx.frame[0] & FC0_TYPE_MASK) {
	case FC0_TYPE_MGMT:
		rx_mgmt(w, &rx, epoch);
		break;
	case FC0_TYPE_CTRL:
		rx_control(w, &rx);
		break;
	case FC0_TYPE_DATA:
		rx_data(w, &rx, epoch);
		break;
	}
}
