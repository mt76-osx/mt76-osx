/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <stdlib.h>

#include "reorder.h"

#define SEQ_MASK	0x0fff

/* Distance from b forwards to a, modulo the sequence space. */
static uint16_t seq_sub(uint16_t a, uint16_t b)
{
	return (a - b) & SEQ_MASK;
}

static bool seq_before(uint16_t a, uint16_t b)
{
	return seq_sub(a, b) > 0x7ff;
}

static void release_slot(struct reorder *r, uint16_t sn)
{
	struct reorder_frame *f = &r->slot[sn % r->size];
	struct reorder_frame out = *f;

	if (!out.data)
		return;
	f->data = NULL;
	r->stored--;
	r->deliver(r->ctx, out.data, out.len, out.pn, out.flags);
	free(out.data);
}

static void release_consecutive(struct reorder *r)
{
	while (r->active && r->slot[r->head % r->size].data) {
		release_slot(r, r->head);
		r->head = (r->head + 1) & SEQ_MASK;
	}
}

/* Advances the window to new_head, delivering what is stored on the way. */
static void advance(struct reorder *r, uint16_t new_head)
{
	uint16_t steps = seq_sub(new_head, r->head);

	/* Only the first window can hold anything. */
	for (uint16_t i = 0; i < steps && i < r->size && r->active; i++)
		release_slot(r, (r->head + i) & SEQ_MASK);
	r->head = new_head;
}

void reorder_start(struct reorder *r, uint16_t ssn, uint16_t size,
		   reorder_deliver_cb deliver, void *ctx)
{
	reorder_stop(r);
	if (!size || size > REORDER_MAX_WINDOW)
		size = REORDER_MAX_WINDOW;
	/*
	 * Slots are indexed by sn % size, which only stays unique across the
	 * 4096 wrap for a power of two.
	 */
	while (size & (size - 1))
		size &= size - 1;
	r->size = size;
	r->head = ssn & SEQ_MASK;
	r->deliver = deliver;
	r->ctx = ctx;
	r->active = true;
}

void reorder_discard(struct reorder *r)
{
	for (int i = 0; i < REORDER_MAX_WINDOW; i++) {
		free(r->slot[i].data);
		r->slot[i].data = NULL;
	}
	r->stored = 0;
}

void reorder_stop(struct reorder *r)
{
	reorder_discard(r);
	r->active = false;
}

void reorder_input(struct reorder *r, uint16_t sn, uint8_t *data, size_t len,
		   uint64_t pn, uint8_t flags, uint64_t now_ms)
{
	struct reorder_frame *f;

	sn &= SEQ_MASK;
	if (seq_before(sn, r->head))
		return; /* old or already delivered */
	if (seq_sub(sn, r->head) >= r->size) {
		advance(r, (sn - r->size + 1) & SEQ_MASK);
		release_consecutive(r);
		if (!r->active)
			return;
	}

	if (sn == r->head) {
		r->head = (r->head + 1) & SEQ_MASK;
		r->deliver(r->ctx, data, len, pn, flags);
		if (r->active)
			release_consecutive(r);
		return;
	}

	f = &r->slot[sn % r->size];
	if (f->data)
		return; /* duplicate */
	f->data = malloc(len ? len : 1);
	if (!f->data)
		return;
	memcpy(f->data, data, len);
	f->len = len;
	f->pn = pn;
	f->flags = flags;
	f->queued_ms = now_ms;
	r->stored++;
}

void reorder_move(struct reorder *r, uint16_t ssn)
{
	ssn &= SEQ_MASK;
	if (!r->active || seq_before(ssn, r->head))
		return;
	advance(r, ssn);
	release_consecutive(r);
}

uint64_t reorder_expire(struct reorder *r, uint64_t now_ms)
{
	while (r->active && r->stored) {
		uint64_t oldest = 0;
		int first = -1;

		for (int i = 0; i < r->size; i++) {
			uint16_t sn = (r->head + i) & SEQ_MASK;
			struct reorder_frame *f = &r->slot[sn % r->size];

			if (!f->data)
				continue;
			if (first < 0)
				first = sn;
			if (!oldest || f->queued_ms < oldest)
				oldest = f->queued_ms;
		}
		if (first < 0)
			break;
		if (now_ms < oldest + REORDER_TIMEOUT_MS)
			return oldest + REORDER_TIMEOUT_MS;
		/* Give up on the gap in front of the first stored frame. */
		r->head = first;
		release_consecutive(r);
	}
	return 0;
}
