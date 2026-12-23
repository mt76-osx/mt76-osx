/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <fcntl.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "rx_queue.h"

#define MAX_WAITING	2048

struct node {
	struct node *next;
	uint32_t epoch;
	size_t len;
	uint8_t data[];
};

struct rx_queue {
	pthread_mutex_t lock;	/* protects everything but the pipe */
	struct node *head, *tail;
	int count;
	uint32_t epoch;
	unsigned long overflow;
	int pipe[2];
};

rx_queue *rx_queue_new(void)
{
	rx_queue *q = calloc(1, sizeof(*q));

	if (!q)
		return NULL;
	if (pipe(q->pipe)) {
		free(q);
		return NULL;
	}
	fcntl(q->pipe[0], F_SETFL, O_NONBLOCK);
	fcntl(q->pipe[1], F_SETFL, O_NONBLOCK);
	pthread_mutex_init(&q->lock, NULL);
	return q;
}

static struct node *pop(rx_queue *q)
{
	struct node *n;

	pthread_mutex_lock(&q->lock);
	n = q->head;
	if (n) {
		q->head = n->next;
		if (!q->head)
			q->tail = NULL;
		q->count--;
	}
	pthread_mutex_unlock(&q->lock);
	return n;
}

void rx_queue_free(rx_queue *q)
{
	struct node *n;

	if (!q)
		return;
	while ((n = pop(q)))
		free(n);
	close(q->pipe[0]);
	close(q->pipe[1]);
	pthread_mutex_destroy(&q->lock);
	free(q);
}

int rx_queue_fd(const rx_queue *q)
{
	return q->pipe[0];
}

static void wake(rx_queue *q)
{
	if (write(q->pipe[1], "", 1) < 0) {
		/* the pipe is full, so a wakeup is already pending */
	}
}

void rx_queue_push(rx_queue *q, const uint8_t *data, size_t len)
{
	struct node *n = malloc(sizeof(*n) + len);
	bool was_empty;

	if (!n)
		return;
	n->next = NULL;
	n->len = len;
	memcpy(n->data, data, len);

	pthread_mutex_lock(&q->lock);
	if (q->count >= MAX_WAITING) {
		q->overflow++;
		pthread_mutex_unlock(&q->lock);
		free(n);
		return;
	}
	n->epoch = q->epoch;
	was_empty = !q->head;
	if (q->tail)
		q->tail->next = n;
	else
		q->head = n;
	q->tail = n;
	q->count++;
	pthread_mutex_unlock(&q->lock);

	if (was_empty)
		wake(q);
}

uint32_t rx_queue_new_epoch(rx_queue *q)
{
	uint32_t epoch;

	pthread_mutex_lock(&q->lock);
	epoch = ++q->epoch;
	pthread_mutex_unlock(&q->lock);
	return epoch;
}

unsigned long rx_queue_overflow(rx_queue *q)
{
	unsigned long n;

	pthread_mutex_lock(&q->lock);
	n = q->overflow;
	pthread_mutex_unlock(&q->lock);
	return n;
}

void rx_queue_dispatch(rx_queue *q, int max, rx_queue_cb cb, void *ctx)
{
	char tmp[64];
	bool more, go_on = true;

	while (read(q->pipe[0], tmp, sizeof(tmp)) > 0)
		;
	for (int i = 0; i < max && go_on; i++) {
		struct node *n = pop(q);

		if (!n)
			return;
		go_on = cb(ctx, n->data, n->len, n->epoch);
		free(n);
	}
	pthread_mutex_lock(&q->lock);
	more = q->head != NULL;
	pthread_mutex_unlock(&q->lock);
	if (more)
		wake(q);
}
