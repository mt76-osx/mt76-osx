/* SPDX-License-Identifier: GPL-3.0-or-later */
#include <string.h>

#include "rate.h"

#define WINDOW_MS	100
#define WINDOW_SAMPLES	10
#define MIN_BACKOFF_MS	100
#define MAX_BACKOFF_MS	5000

uint32_t rc_rate_kbps(const struct mt_rate *r)
{
	static const uint32_t cck[] = { 1000, 2000, 5500, 11000 };
	static const uint32_t ofdm[] = {
		6000, 9000, 12000, 18000, 24000, 36000, 48000, 54000
	};
	/* one stream, 20 MHz, long guard interval */
	static const uint32_t mcs[] = {
		6500, 13000, 19500, 26000, 39000, 52000, 58500, 65000, 78000,
		86700
	};
	uint32_t v, nss = r->nss ? r->nss : 1;

	switch (r->phy) {
	case MT_PHY_CCK:
		return cck[r->mcs & 3];
	case MT_PHY_OFDM:
		return ofdm[r->mcs & 7];
	case MT_PHY_HT:
		v = mcs[r->mcs & 7];
		nss = 1 + (r->mcs >> 3);
		break;
	default:
		v = mcs[r->mcs > 9 ? 9 : r->mcs];
		break;
	}
	if (r->bw == MT_WIDTH_40)
		v = v * 108 / 52;
	else if (r->bw == MT_WIDTH_80)
		v = v * 234 / 52;
	if (r->sgi)
		v = v * 10 / 9;
	return v * nss;
}

/* Keeps the table sorted by speed, one entry per speed, fewest streams. */
static void add_rate(struct rc *rc, struct mt_rate r)
{
	uint32_t kbps = rc_rate_kbps(&r);
	int i = 0;

	while (i < rc->n && rc->kbps[i] < kbps)
		i++;
	if (i < rc->n && rc->kbps[i] == kbps) {
		if (r.nss < rc->rate[i].nss)
			rc->rate[i] = r;
		return;
	}
	if (rc->n == RC_MAX_RATES)
		return;
	memmove(&rc->rate[i + 1], &rc->rate[i], (rc->n - i) * sizeof(r));
	memmove(&rc->kbps[i + 1], &rc->kbps[i], (rc->n - i) * sizeof(kbps));
	rc->rate[i] = r;
	rc->kbps[i] = kbps;
	rc->n++;
}

void rc_init(struct rc *rc, const struct rc_caps *c, int signal,
	     uint64_t now_ms)
{
	struct mt_rate r = { .nss = 1 };
	int percent;

	memset(rc, 0, sizeof(*rc));
	rc->fallback = -1;
	rc->probe_backoff_ms = MIN_BACKOFF_MS;
	rc->window_start_ms = now_ms;

	if (c->vht) {
		for (int nss = 1; nss <= c->nss; nss++) {
			for (int m = 0; m <= c->vht_max_mcs[nss - 1]; m++) {
				/* MCS 9 does not exist at 20 MHz. */
				if (m == 9 && c->width == MT_WIDTH_20)
					continue;
				/* The low two-stream rates add nothing. */
				if (nss == 2 && m < 3)
					continue;
				r = (struct mt_rate){ MT_PHY_VHT, m, nss,
						      c->width, c->sgi };
				add_rate(rc, r);
			}
		}
	} else if (c->ht) {
		for (int m = 0; m < 8 * c->nss; m++) {
			if (!(c->ht_mcs[m / 8] & (1 << (m % 8))))
				continue;
			if (m >= 8 && m < 11)
				continue;
			r = (struct mt_rate){ MT_PHY_HT, m, 1 + m / 8,
					      c->width, c->sgi };
			add_rate(rc, r);
		}
	}
	if (!rc->n) {
		int count = c->cck_only ? 4 : 8;

		for (int m = 0; m < count; m++) {
			r = (struct mt_rate){
				c->cck_only ? MT_PHY_CCK : MT_PHY_OFDM, m, 1,
				MT_WIDTH_20, false
			};
			add_rate(rc, r);
		}
	}

	percent = signal > -50 ? 70 : signal > -60 ? 55 : signal > -70 ? 35 : 10;
	rc->cur = (rc->n - 1) * percent / 100;
}

const struct mt_rate *rc_current(const struct rc *rc)
{
	return &rc->rate[rc->cur];
}

void rc_status(struct rc *rc, const struct mt_tx_status *st)
{
	const struct mt_rate *cur = rc_current(rc);
	bool same = st->rate.phy == cur->phy && st->rate.mcs == cur->mcs &&
		    st->rate.nss == cur->nss;

	if (!st->ack_required)
		return;
	/*
	 * A frame that was in the queue when the rate changed says nothing
	 * about the current one. Counted as failures, such frames would end
	 * every probe while the queue is full, and a rate that once went down
	 * would never come up again.
	 */
	if (st->queued != mt_rate_index(cur))
		return;
	rc->attempts += 1 + st->retries;
	/* A slower final rate means the hardware gave up on this one. */
	if (st->success && same)
		rc->successes++;
}

void rc_update(struct rc *rc, uint64_t now_ms)
{
	uint32_t ratio;

	if (!rc->attempts ||
	    (rc->attempts < WINDOW_SAMPLES &&
	     now_ms - rc->window_start_ms < WINDOW_MS))
		return;
	ratio = rc->successes * 100 / rc->attempts;

	if (rc->fallback >= 0) {
		/* This window was the probe of a faster rate. */
		if (ratio < 55) {
			rc->cur = rc->fallback;
			rc->probe_backoff_ms *= 2;
			if (rc->probe_backoff_ms > MAX_BACKOFF_MS)
				rc->probe_backoff_ms = MAX_BACKOFF_MS;
		} else {
			rc->probe_backoff_ms = MIN_BACKOFF_MS;
		}
		rc->fallback = -1;
		rc->next_probe_ms = now_ms + rc->probe_backoff_ms;
	} else if (ratio < 35) {
		rc->cur = rc->cur > 2 ? rc->cur - 2 : 0;
		rc->next_probe_ms = now_ms + rc->probe_backoff_ms;
	} else if (ratio < 55) {
		rc->cur = rc->cur > 1 ? rc->cur - 1 : 0;
		rc->next_probe_ms = now_ms + rc->probe_backoff_ms;
	} else if (ratio >= 75 && now_ms >= rc->next_probe_ms &&
		   rc->cur + 1 < rc->n) {
		rc->fallback = rc->cur;
		rc->cur++;
	}

	rc->attempts = 0;
	rc->successes = 0;
	rc->window_start_ms = now_ms;
}
