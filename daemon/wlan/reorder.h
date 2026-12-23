/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Receive reorder buffer for one block-ack session. */
#ifndef MT76_OSX_REORDER_H
#define MT76_OSX_REORDER_H

#include "ieee80211.h"

#define REORDER_MAX_WINDOW	64
#define REORDER_TIMEOUT_MS	100

struct reorder_frame {
	uint8_t *data;
	size_t len;
	uint64_t pn;
	uint8_t flags;
	uint64_t queued_ms;
};

typedef void (*reorder_deliver_cb)(void *ctx, uint8_t *data, size_t len,
				   uint64_t pn, uint8_t flags);

struct reorder {
	bool active;
	uint16_t head;		/* next expected sequence number */
	uint16_t size;
	uint16_t stored;
	struct reorder_frame slot[REORDER_MAX_WINDOW];
	reorder_deliver_cb deliver;
	void *ctx;
};

void reorder_start(struct reorder *r, uint16_t ssn, uint16_t size,
		   reorder_deliver_cb deliver, void *ctx);
void reorder_stop(struct reorder *r);
/* Throws away the frames that wait, and goes on with the session. */
void reorder_discard(struct reorder *r);
/* Takes a copy of the frame if it has to wait. */
void reorder_input(struct reorder *r, uint16_t sn, uint8_t *data, size_t len,
		   uint64_t pn, uint8_t flags, uint64_t now_ms);
/* A BlockAckReq: everything before ssn will not be retransmitted. */
void reorder_move(struct reorder *r, uint16_t ssn);
/* Releases frames that waited too long. Returns the next deadline or 0. */
uint64_t reorder_expire(struct reorder *r, uint64_t now_ms);

#endif
