/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "frames.h"
#include "mt_hdrlen.h"

static const uint8_t rfc1042[6] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00 };
static const uint8_t bridge_tunnel[6] = { 0xaa, 0xaa, 0x03, 0x00, 0x00, 0xf8 };

size_t frame_hdrlen(const uint8_t *f, size_t len)
{
	size_t n = mt_hdrlen(f, len);

	return n && (f[0] & FC0_TYPE_MASK) != FC0_TYPE_CTRL ? n : 0;
}

int frame_classify_tid(const uint8_t *eth, size_t len)
{
	uint16_t type;
	int dscp = -1;

	if (len < ETH_HDR_LEN + 2)
		return 0;
	type = get_be16(eth + 12);
	if (type == ETHERTYPE_IPV4_)
		dscp = eth[ETH_HDR_LEN + 1] >> 2;
	else if (type == ETHERTYPE_IPV6_)
		dscp = ((eth[ETH_HDR_LEN] & 0x0f) << 2) |
		       (eth[ETH_HDR_LEN + 1] >> 6);
	else if (type == ETHERTYPE_EAPOL_)
		return 6;
	if (dscp < 0)
		return 0;
	if (dscp == 46) /* expedited forwarding: voice */
		return 6;
	return dscp >> 3;
}

int frame_tid_to_ac(int tid)
{
	static const uint8_t ac[8] = { 0, 1, 1, 0, 2, 2, 3, 3 };

	return ac[tid & 7];
}

size_t frame_from_eth(const uint8_t *eth, size_t ethlen, const uint8_t *bssid,
		      bool qos, int tid, uint16_t seq, bool protect,
		      uint8_t *out)
{
	size_t n = 0, payload;
	uint16_t type;

	if (ethlen < ETH_HDR_LEN || ethlen > ETH_MAX_LEN)
		return 0;
	type = get_be16(eth + 12);
	if (type < 0x0600)
		return 0;
	payload = ethlen - ETH_HDR_LEN;

	out[n++] = qos ? FC0_QOS_DATA : FC0_DATA;
	out[n++] = FC1_TODS | (protect ? FC1_PROTECTED : 0);
	out[n++] = 0; /* duration: filled by the hardware */
	out[n++] = 0;
	memcpy(out + n, bssid, 6);
	n += 6;
	memcpy(out + n, eth + 6, 6); /* SA */
	n += 6;
	memcpy(out + n, eth, 6); /* DA */
	n += 6;
	put_le16_(out + n, (seq & 0x0fff) << 4);
	n += 2;
	if (qos) {
		out[n++] = tid & QOS_TID_MASK;
		out[n++] = 0;
	}
	memcpy(out + n, (type == 0x8137 || type == 0x80f3) ? bridge_tunnel :
							     rfc1042, 6);
	n += 6;
	memcpy(out + n, eth + 12, 2);
	n += 2;
	memcpy(out + n, eth + ETH_HDR_LEN, payload);
	return n + payload;
}

/* One MSDU (LLC/SNAP and payload) to one Ethernet frame. */
static int msdu_to_eth(const uint8_t *da, const uint8_t *sa,
		       const uint8_t *msdu, size_t len, frame_eth_cb cb,
		       void *ctx)
{
	uint8_t eth[ETH_HDR_LEN + 2400];

	if (len < 8 || len - 8 > sizeof(eth) - ETH_HDR_LEN)
		return -1;
	if (memcmp(msdu, rfc1042, 6) && memcmp(msdu, bridge_tunnel, 6))
		return -1;
	if (get_be16(msdu + 6) < 0x0600)
		return -1;
	memcpy(eth, da, 6);
	memcpy(eth + 6, sa, 6);
	memcpy(eth + 12, msdu + 6, len - 6);
	cb(ctx, eth, ETH_HDR_LEN + len - 8);
	return 1;
}

int frame_to_eth(const uint8_t *hdr, const uint8_t *body, size_t len,
		 bool amsdu, frame_eth_cb cb, void *ctx)
{
	const uint8_t *da = hdr + 4;	/* A1 */
	const uint8_t *sa = hdr + 16;	/* A3 */
	int count = 0;
	size_t off = 0;

	if (!amsdu)
		return msdu_to_eth(da, sa, body, len, cb, ctx);

	/* An A-MSDU is never group addressed from an AP to a station. */
	if (addr_is_group(da) || len < ETH_HDR_LEN)
		return -1;
	/*
	 * CVE-2020-24588: the A-MSDU flag is not authenticated by older
	 * peers. A normal frame misread as an A-MSDU starts with the LLC/SNAP
	 * header where the first subframe's DA should be.
	 */
	if (!memcmp(body, rfc1042, 6))
		return -1;

	/* Validate the whole aggregate before delivering any of it. */
	while (off < len) {
		size_t sub;

		if (len - off < ETH_HDR_LEN)
			return -1;
		sub = get_be16(body + off + 12);
		if (sub > len - off - ETH_HDR_LEN)
			return -1;
		/* Subframes of a unicast A-MSDU must be for this station. */
		if (!addr_equal(body + off, da) &&
		    !addr_is_group(body + off))
			return -1;
		off += (ETH_HDR_LEN + sub + 3) & ~(size_t)3;
	}

	for (off = 0; off < len;) {
		size_t sub = get_be16(body + off + 12);
		int r = msdu_to_eth(body + off, body + off + 6,
				    body + off + ETH_HDR_LEN, sub, cb, ctx);

		if (r > 0)
			count += r;
		off += (ETH_HDR_LEN + sub + 3) & ~(size_t)3;
	}
	return count;
}
