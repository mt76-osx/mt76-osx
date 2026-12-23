/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Pure conversions between Ethernet frames and station data frames. */
#ifndef MT76_OSX_FRAMES_H
#define MT76_OSX_FRAMES_H

#include "ieee80211.h"

#define ETH_HDR_LEN	14
#define ETH_MAX_LEN	1518	/* with a VLAN tag; NETIF_FRAME_MAX */

/* Header length of a data or management frame, or 0 if it does not fit. */
size_t frame_hdrlen(const uint8_t *f, size_t len);

/* The traffic identifier for a host frame, from its IP precedence. */
int frame_classify_tid(const uint8_t *eth, size_t len);
/* The access category (as enum mt_ac: BE, BK, VI, VO) of a TID. */
int frame_tid_to_ac(int tid);

/*
 * Builds a ToDS data frame for an Ethernet frame. seq is the sequence number
 * (0-4095). out needs ethlen + 32 bytes. Returns the length or 0 if the frame
 * cannot be sent (too short, 802.3 length framing).
 */
size_t frame_from_eth(const uint8_t *eth, size_t ethlen, const uint8_t *bssid,
		      bool qos, int tid, uint16_t seq, bool protect,
		      uint8_t *out);

typedef void (*frame_eth_cb)(void *ctx, const uint8_t *eth, size_t len);

/*
 * Converts the body of a FromDS data frame (after the 802.11 header, already
 * decrypted) into one or more Ethernet frames. Returns the number delivered,
 * or -1 if the frame is malformed or looks like an A-MSDU injection.
 */
int frame_to_eth(const uint8_t *hdr, const uint8_t *body, size_t len,
		 bool amsdu, frame_eth_cb cb, void *ctx);

#endif
