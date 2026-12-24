/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The receive queue between threads, and the survey report. */
#include <errno.h>
#include <poll.h>
#include <pthread.h>

#include "fake_dev.h"
#include "rx_queue.h"
#include "survey.h"
#include "test.h"

int test_checks, test_failures;

#define PUSHES	20000

struct seen {
	int n, limit;
	uint32_t next, epoch;
	bool ordered;
};

static bool readable(rx_queue *q)
{
	struct pollfd p = { .fd = rx_queue_fd(q), .events = POLLIN };

	return poll(&p, 1, 0) == 1;
}

static bool on_frame(void *ctx, uint8_t *data, size_t len, uint32_t epoch)
{
	struct seen *s = ctx;
	uint32_t v;

	memcpy(&v, data, sizeof(v));
	s->ordered &= len == sizeof(v) && v >= s->next && epoch >= s->epoch;
	s->next = v + 1;
	s->epoch = epoch;
	s->n++;
	return s->n != s->limit;
}

static void push(rx_queue *q, uint32_t v)
{
	rx_queue_push(q, (const uint8_t *)&v, sizeof(v));
}

static void test_queue(void)
{
	rx_queue *q = rx_queue_new();
	struct seen s = { .ordered = true };

	REQUIRE(q);
	CHECK(!readable(q));
	push(q, 0);
	push(q, 1);
	CHECK(rx_queue_new_epoch(q) == 1);
	push(q, 2);
	CHECK(readable(q));

	/* the rest of a batch makes the descriptor readable again */
	rx_queue_dispatch(q, 2, on_frame, &s);
	CHECK(s.n == 2 && s.epoch == 0 && readable(q));
	rx_queue_dispatch(q, 2, on_frame, &s);
	CHECK(s.n == 3 && s.epoch == 1 && s.ordered && !readable(q));

	/* so does stopping early */
	push(q, 3);
	push(q, 4);
	s.limit = 4;
	rx_queue_dispatch(q, 10, on_frame, &s);
	CHECK(s.n == 4 && readable(q));

	/* full: the newest are dropped and counted */
	for (uint32_t i = 5; i < 5 + 2048; i++)
		push(q, i);
	CHECK(rx_queue_overflow(q) == 1);
	rx_queue_free(q);	/* with frames still inside */
}

static void *pusher(void *q)
{
	for (uint32_t i = 0; i < PUSHES; i++)
		push(q, i);
	return NULL;
}

static void test_queue_threads(void)
{
	rx_queue *q = rx_queue_new();
	struct seen s = { .ordered = true };
	struct pollfd p;
	pthread_t t;

	REQUIRE(q);
	p = (struct pollfd){ .fd = rx_queue_fd(q), .events = POLLIN };
	pthread_create(&t, NULL, pusher, q);
	while (s.n + rx_queue_overflow(q) < PUSHES) {
		/* no wakeup may get lost */
		if (poll(&p, 1, 2000) != 1)
			break;
		rx_queue_dispatch(q, 16, on_frame, &s);
		if (!(s.n % 64))
			rx_queue_new_epoch(q);
	}
	pthread_join(t, NULL);
	CHECK(s.n + rx_queue_overflow(q) == PUSHES && s.ordered);
	rx_queue_free(q);
}

static uint64_t cb_now(void *c) { return 5000; }
static uint32_t cb_epoch(void *c) { return 1; }
static void cb_scan(void *c, bool aborted) {}

static void beacon(wlan *w, int n)
{
	struct {
		struct fake_rx_hdr h;
		uint8_t f[64];
	} b = { .h = { .signal = -50 } };
	uint8_t *f = b.f;

	f[0] = FC0_BEACON;
	memset(f + 4, 0xff, 6);
	f[10] = f[16] = 2;
	f[15] = f[21] = n;
	memcpy(f + 36, "\x00\x03" "a\tb" "\x03\x01\x06", 8);
	wlan_rx(w, (uint8_t *)&b, sizeof(b.h) + 44, cb_epoch(NULL));
}

static void test_survey(void)
{
	static const struct wlan_callbacks cb = {
		.now_ms = cb_now, .new_rx_epoch = cb_epoch, .scan_done = cb_scan,
	};
	struct wlan_scan_request req = {};
	char reply[4096];
	mt_dev dev;
	wlan *w;
	int n, lines = 0;

	fake_dev_init(&dev);
	w = wlan_new(&dev, &cb, NULL);
	n = survey_page(w, "0", 5000, reply, sizeof(reply));
	CHECK(n == 7 && !strcmp(reply, "NEXT 0\n"));

	CHECK(!wlan_scan(w, &req));
	wlan_poll(w);		/* tunes to 2412 MHz */
	for (int i = 0; i < 18; i++)
		beacon(w, i);
	n = survey_page(w, "0", 5250, reply, sizeof(reply));
	CHECK(n == (int)strlen(reply) && !strncmp(reply, "NEXT 16\n", 8));
	CHECK(strstr(reply, "\n02:00:00:00:00:03\t610962\t6\t-50\t2412\t250\n"));
	for (char *p = reply; (p = strchr(p, '\n')); p++)
		lines++;
	CHECK(lines == 17);
	n = survey_page(w, "16", 5250, reply, sizeof(reply));
	CHECK(n > 0 && !strncmp(reply, "NEXT 0\n", 7));

	CHECK(survey_page(w, "", 5250, reply, sizeof(reply)) < 0);
	CHECK(survey_page(w, "1x", 5250, reply, sizeof(reply)) < 0);
	CHECK(survey_page(w, "-1", 5250, reply, sizeof(reply)) < 0);
	CHECK(survey_page(w, "99999", 5250, reply, sizeof(reply)) < 0);
	CHECK(survey_page(w, "0", 5250, reply, 100) < 0);
	wlan_free(w);
}

int main(void)
{
	test_queue();
	test_queue_threads();
	test_survey();
	printf("glue: %d checks, %d failures\n", test_checks, test_failures);
	return test_failures != 0;
}
