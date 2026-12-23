/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * The descriptors around each frame on the USB pipes. No register access, so
 * the tests run this without an adapter.
 */
#ifndef MT76_OSX_FRAME_H
#define MT76_OSX_FRAME_H

#include "mt_dev.h"

/* The longest MPDU we send, and what its transfer needs at most. */
/* In a frame's tag, with mt_rate_index(): the send report repeats it. */
#define MT_FRAME_PKTID_HAS_RATE	0x80
#define MT_FRAME_MAX_MPDU	2400
#define MT_FRAME_BUF_LEN	(MT_FRAME_MAX_MPDU + 64)

/* What the descriptors depend on. */
struct mt_frame_ctx {
	uint16_t rev;			/* chip revision, as from mt76_rev() */
	int nstreams;
	bool pair_key;			/* the station entry holds a key */
	/* Installed ciphers; they decide how a received IV is laid out. */
	enum mt_cipher pair_cipher;
	enum mt_cipher group_cipher[4];
	int8_t rssi_offset[2];
	int8_t lna_gain;
};

/*
 * Writes the bulk OUT transfer for a frame (see mt_dev_tx) to buf, which holds
 * MT_FRAME_BUF_LEN bytes. Returns its length or a negative errno.
 */
int mt_frame_encode(const struct mt_frame_ctx *c, const uint8_t *frame,
		    size_t len, const struct mt_tx_params *p, uint8_t *buf);
/* Takes one bulk IN transfer apart, in place. Returns 0 or a negative errno. */
int mt_frame_decode(const struct mt_frame_ctx *c, uint8_t *buf, size_t n,
		    struct mt_rx_info *out);
/* From the rate field shared by receive descriptors and transmit reports. */
void mt_frame_rate(uint16_t hw_rate, struct mt_rate *r);

#endif
