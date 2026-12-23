/* SPDX-License-Identifier: GPL-3.0-or-later AND BSD-3-Clause-Clear */
/*
 * Transmit and receive descriptors. Ported from upstream mt76x02_mac.c and
 * mt76x02_usb_core.c (BSD-3-Clause-Clear, Copyright (C) Felix Fietkau,
 * Lorenzo Bianconi, Stanislaw Gruszka).
 */
#include "mt76x02.h"
#include "mt76x02_dma.h"
#include "mt76x02_mac.h"

#include "mt_frame.h"
#include "mt_hdrlen.h"

#define TXWI_LEN	((int)sizeof(struct mt76x02_txwi))

static u16 rate_to_hw(const struct mt_rate *r)
{
	static const u8 hw_phy[] = {
		[MT_PHY_CCK] = MT_PHY_TYPE_CCK,
		[MT_PHY_OFDM] = MT_PHY_TYPE_OFDM,
		[MT_PHY_HT] = MT_PHY_TYPE_HT,
		[MT_PHY_VHT] = MT_PHY_TYPE_VHT,
	};
	u8 bw = r->bw;
	u16 val;

	if (r->phy == MT_PHY_CCK || r->phy == MT_PHY_OFDM)
		bw = 0;

	val = FIELD_PREP(MT_RXWI_RATE_INDEX, mt_rate_index(r)) |
	      FIELD_PREP(MT_RXWI_RATE_PHY, hw_phy[r->phy]) |
	      FIELD_PREP(MT_RXWI_RATE_BW, bw);
	if (r->sgi && (r->phy == MT_PHY_HT || r->phy == MT_PHY_VHT))
		val |= MT_RXWI_RATE_SGI;
	return val;
}

void mt_frame_rate(uint16_t val, struct mt_rate *r)
{
	u8 idx = FIELD_GET(MT_RXWI_RATE_INDEX, val);

	memset(r, 0, sizeof(*r));
	r->nss = 1;
	r->bw = FIELD_GET(MT_RXWI_RATE_BW, val);
	r->sgi = val & MT_RXWI_RATE_SGI;
	switch (FIELD_GET(MT_RXWI_RATE_PHY, val)) {
	case MT_PHY_TYPE_CCK:
		r->phy = MT_PHY_CCK;
		r->mcs = idx & 3;
		break;
	case MT_PHY_TYPE_OFDM:
		r->phy = MT_PHY_OFDM;
		r->mcs = idx & 7;
		break;
	case MT_PHY_TYPE_HT:
	case MT_PHY_TYPE_HT_GF:
		r->phy = MT_PHY_HT;
		r->mcs = idx;
		r->nss = 1 + (idx >> 3);
		break;
	default:
		r->phy = MT_PHY_VHT;
		r->mcs = idx & 0xf;
		r->nss = 1 + ((idx >> 4) & 3);
		break;
	}
}

int mt_frame_encode(const struct mt_frame_ctx *c, const uint8_t *frame,
		    size_t len, const struct mt_tx_params *p, uint8_t *buf)
{
	struct mt76x02_txwi txwi = {};
	size_t hdrlen = mt_hdrlen(frame, len);
	size_t pad, body, total;
	bool hwkey = p->hw_encrypt && p->station && c->pair_key;
	u16 flags = 0;
	u32 info;

	_Static_assert(MT_DMA_HDR_LEN + TXWI_LEN + 2 + MT_FRAME_MAX_MPDU + 3 +
		       4 <= MT_FRAME_BUF_LEN, "transfer buffer too small");

	if (!hdrlen || len > MT_FRAME_MAX_MPDU)
		return -EINVAL;
	/* Never put a frame that asked for encryption on the air in clear. */
	if (p->hw_encrypt && !hwkey)
		return -EACCES;

	/*
	 * Once the station entry holds a key, a frame that must stay in clear
	 * (or is already encrypted) may not refer to it.
	 */
	txwi.wcid = (p->station && (hwkey || !c->pair_key)) ?
		    MT_WCID_AP : 0xff;
	txwi.rate = cpu_to_le16(rate_to_hw(&p->rate));

	if (c->nstreams > 1 && c->rev >= MT76XX_REV_E4)
		txwi.txstream = 0x13;
	else if (c->nstreams > 1 && c->rev >= MT76XX_REV_E3 &&
		 p->rate.phy < MT_PHY_HT)
		txwi.txstream = 0x93;

	if (p->ldpc && p->rate.phy >= MT_PHY_HT)
		txwi.rate |= cpu_to_le16(MT_RXWI_RATE_LDPC);
	if (p->stbc && p->rate.phy >= MT_PHY_HT && p->rate.nss == 1)
		txwi.rate |= cpu_to_le16(MT_RXWI_RATE_STBC);
	if (!p->no_ack)
		txwi.ack_ctl |= MT_TXWI_ACK_CTL_REQ;
	if (p->assign_seq)
		txwi.ack_ctl |= MT_TXWI_ACK_CTL_NSEQ;
	if (p->ampdu && p->station) {
		int ba_size = (8 << p->ampdu_factor) - 1;
		u8 density = p->ampdu_density < 5 ? 5 : p->ampdu_density;

		txwi.ack_ctl |= FIELD_PREP(MT_TXWI_ACK_CTL_BA_WINDOW,
					   min(63, ba_size));
		flags |= MT_TXWI_FLAGS_AMPDU |
			 FIELD_PREP(MT_TXWI_FLAGS_MPDU_DENSITY, density);
	}
	txwi.flags = cpu_to_le16(flags);
	txwi.len_ctl = cpu_to_le16(len);
	/* 1 is "no skb"; with the rate flag the status entry names its rate. */
	txwi.pktid = MT_FRAME_PKTID_HAS_RATE | mt_rate_index(&p->rate) |
		     p->ac << 5;
	if (p->no_ack)
		txwi.pktid = 0;

	pad = (hdrlen % 4) ? 2 : 0;
	body = TXWI_LEN + len + pad;

	info = FIELD_PREP(MT_TXD_INFO_LEN, round_up(body, 4)) |
	       FIELD_PREP(MT_TXD_INFO_DPORT, WLAN_PORT) |
	       FIELD_PREP(MT_TXD_INFO_QSEL, MT_QSEL_EDCA) |
	       MT_TXD_INFO_80211;
	if (!hwkey)
		info |= MT_TXD_INFO_WIV;

	total = MT_DMA_HDR_LEN + round_up(body, 4) + 4;
	memset(buf, 0, total);
	put_unaligned_le32(info, buf);
	memcpy(buf + MT_DMA_HDR_LEN, &txwi, TXWI_LEN);
	memcpy(buf + MT_DMA_HDR_LEN + TXWI_LEN, frame, hdrlen);
	memcpy(buf + MT_DMA_HDR_LEN + TXWI_LEN + hdrlen + pad, frame + hdrlen,
	       len - hdrlen);

	return (int)total;
}

int mt_frame_decode(const struct mt_frame_ctx *c, uint8_t *buf, size_t n,
		    struct mt_rx_info *out)
{
	struct mt76x02_rxwi rxwi;
	size_t dma_len, avail, len, hdrlen, pad_len = 0;
	u32 rxinfo, ctl;
	u8 *frame;
	u8 pn_len;
	int signal = -128;

	memset(out, 0, sizeof(*out));

	if (n < MT_DMA_HDR_LEN + sizeof(rxwi) + MT_FCE_INFO_LEN)
		return -EINVAL;
	dma_len = get_unaligned_le16(buf);
	if (!dma_len || dma_len + MT_DMA_HDR_LEN > n || (dma_len & 3) ||
	    dma_len < sizeof(rxwi))
		return -EINVAL;

	memcpy(&rxwi, buf + MT_DMA_HDR_LEN, sizeof(rxwi));
	frame = buf + MT_DMA_HDR_LEN + sizeof(rxwi);
	avail = dma_len - sizeof(rxwi);

	rxinfo = le32_to_cpu(rxwi.rxinfo);
	ctl = le32_to_cpu(rxwi.ctl);

	if (rxinfo & MT_RXINFO_CRCERR)
		return -EBADMSG;
	if (rxinfo & MT_RXINFO_L2PAD)
		pad_len += 2;

	len = FIELD_GET(MT_RXWI_CTL_MPDU_LEN, ctl);
	hdrlen = mt_hdrlen(frame, avail);
	if (!hdrlen || len < hdrlen)
		return -EINVAL;

	out->decrypted = rxinfo & MT_RXINFO_DECRYPT;
	out->bad_crypto = rxinfo & (MT_RXINFO_ICVERR | MT_RXINFO_MICERR);

	pn_len = FIELD_GET(MT_RXINFO_PN_LEN, rxinfo);
	if (pn_len) {
		size_t offset = hdrlen + pad_len;
		const u8 *iv = frame + offset;
		enum mt_cipher cipher;

		if (offset + 8 > avail)
			return -EINVAL;

		/* Address 1 of a received frame says which key protected it. */
		cipher = (frame[4] & 1) ? c->group_cipher[iv[3] >> 6] :
					  c->pair_cipher;
		out->pn = (u64)iv[4] << 16 | (u64)iv[5] << 24 |
			  (u64)iv[6] << 32 | (u64)iv[7] << 40;
		if (cipher == MT_CIPHER_TKIP)
			out->pn |= (u64)iv[0] << 8 | iv[2];
		else
			out->pn |= (u64)iv[1] << 8 | iv[0];
		out->has_pn = true;
		out->key_idx = iv[3] >> 6;

		if (rxinfo & MT_RXINFO_FRAG) {
			out->iv_present = true;
		} else {
			if (len < (pn_len << 2) + hdrlen)
				return -EINVAL;
			pad_len += pn_len << 2;
			len -= pn_len << 2;
		}
	}

	if (pad_len + hdrlen > avail || pad_len + len > avail)
		return -EINVAL;
	if (pad_len) {
		memmove(frame + pad_len, frame, hdrlen);
		frame += pad_len;
	}

	for (int i = 0; i < c->nstreams && i < 2; i++) {
		int s = (s8)rxwi.rssi[i] + c->rssi_offset[i] - c->lna_gain;

		if (s > signal)
			signal = s;
	}

	mt_frame_rate(le16_to_cpu(rxwi.rate), &out->rate);
	out->frame = frame;
	out->len = len;
	out->signal = (s8)max(-128, min(0, signal));
	return 0;
}
