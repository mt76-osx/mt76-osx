/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Carries received transfers from the USB queue to the event loop. */
#ifndef MT76_OSX_RX_QUEUE_H
#define MT76_OSX_RX_QUEUE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct rx_queue rx_queue;

rx_queue *rx_queue_new(void);
/* Nothing may push any more. */
void rx_queue_free(rx_queue *q);
/* Readable while transfers are waiting. */
int rx_queue_fd(const rx_queue *q);

/* Copies the transfer, or drops it if too many wait. Runs on any thread. */
void rx_queue_push(rx_queue *q, const uint8_t *data, size_t len);
/*
 * Later transfers get a new epoch number, which is returned. It tells those
 * received before some event from those received after it.
 */
uint32_t rx_queue_new_epoch(rx_queue *q);
unsigned long rx_queue_overflow(rx_queue *q);

/* Returns false to stop. */
typedef bool (*rx_queue_cb)(void *ctx, uint8_t *data, size_t len,
			    uint32_t epoch);
/*
 * Hands over up to max transfers, oldest first. If more are left, the
 * descriptor becomes readable again.
 */
void rx_queue_dispatch(rx_queue *q, int max, rx_queue_cb cb, void *ctx);

#endif
