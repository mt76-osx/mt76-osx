/* SPDX-License-Identifier: GPL-3.0-or-later */
/*
 * Checks the transmit side of the hardware without joining a network.
 *
 * 1. Probe requests addressed to one access point, at each rate and channel
 *    width it supports. An access point acknowledges every frame it can
 *    decode, so an acknowledgement at the requested rate proves that the radio
 *    produced that kind of signal. This is ordinary active-scanning traffic.
 * 2. A station entry with random keys for an address that does not exist, and
 *    hardware-encrypted and aggregated frames sent to it. Nobody can
 *    acknowledge them; the hardware must still take them and report back.
 *
 *   mt76txcheck -f firmware -c MHZ -b BSSID [-n frames]
 */
#include <errno.h>
#include <getopt.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ieee80211.h"
#include "mt_dev.h"
#include "mt_usb.h"

static const uint8_t nobody[6] = { 0x02, 0x00, 0x5e, 0x00, 0x53, 0x01 };

static struct {
	pthread_mutex_t lock;
	mt_dev *dev;
	uint8_t bssid[6], mac[6];
	uint8_t ies[1024];
	size_t ies_len;
	atomic_int beacons, responses;
} st = { .lock = PTHREAD_MUTEX_INITIALIZER };

static void on_rx(void *ctx, const uint8_t *data, size_t len)
{
	static uint8_t buf[65536];
	struct mt_rx_info rx;

	pthread_mutex_lock(&st.lock);
	if (st.dev && len <= sizeof(buf)) {
		memcpy(buf, data, len);
		if (!mt_dev_parse_rx(st.dev, buf, len, &rx) && rx.len > 36 &&
		    !memcmp(rx.frame + 10, st.bssid, 6)) {
			if (rx.frame[0] == 0x80) {
				size_t n = rx.len - 36;

				if (n <= sizeof(st.ies)) {
					memcpy(st.ies, rx.frame + 36, n);
					st.ies_len = n;
				}
				atomic_fetch_add(&st.beacons, 1);
			} else if (rx.frame[0] == 0x50 &&
				   !memcmp(rx.frame + 4, st.mac, 6)) {
				atomic_fetch_add(&st.responses, 1);
			}
		}
	}
	pthread_mutex_unlock(&st.lock);
}

struct tally {
	int sent, refused, reports, acked, first_try, retries;
};

/* Reads transmit reports for one station index. */
static void collect(uint8_t wcid, const struct mt_rate *want, struct tally *t)
{
	struct mt_tx_status s;

	for (int i = 0; i < 64 && mt_dev_read_tx_status(st.dev, &s); i++) {
		if (s.wcid != wcid)
			continue;
		t->reports++;
		t->retries += s.retries;
		if (!s.success)
			continue;
		t->acked++;
		if (!s.retries && s.rate.phy == want->phy &&
		    s.rate.mcs == want->mcs && s.rate.bw == want->bw &&
		    (want->phy != MT_PHY_VHT || s.rate.nss == want->nss))
			t->first_try++;
	}
}

static struct tally burst(const uint8_t *frame, size_t len,
			  const struct mt_tx_params *p, uint8_t wcid, int count)
{
	struct tally t = {};

	collect(wcid, &p->rate, &t);	/* discard stale reports */
	memset(&t, 0, sizeof(t));
	for (int i = 0; i < count; i++) {
		if (mt_dev_tx(st.dev, frame, len, p))
			t.refused++;
		else
			t.sent++;
		usleep(15000);
		collect(wcid, &p->rate, &t);
	}
	/* An unanswered frame is retried with growing pauses: allow for that. */
	for (int i = 0; i < 400 && t.reports < t.sent; i++) {
		usleep(10000);
		collect(wcid, &p->rate, &t);
	}
	return t;
}

static size_t probe_request(uint8_t *f)
{
	static const uint8_t ies[] = { 0, 0,	/* any name */
		1, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c };

	memset(f, 0, 24);
	f[0] = 0x40;
	memcpy(f + 4, st.bssid, 6);
	memcpy(f + 10, st.mac, 6);
	memcpy(f + 16, st.bssid, 6);
	memcpy(f + 24, ies, sizeof(ies));
	return 24 + sizeof(ies);
}

struct step {
	const char *name;
	struct mt_rate rate;
};

#define RATE(p, m, n, w) { .phy = p, .mcs = m, .nss = n, .bw = w }

static const struct step steps[] = {
	{ "CCK 1 Mbit/s",        RATE(MT_PHY_CCK, 0, 1, MT_WIDTH_20) },
	{ "OFDM 6 Mbit/s",       RATE(MT_PHY_OFDM, 0, 1, MT_WIDTH_20) },
	{ "OFDM 54 Mbit/s",      RATE(MT_PHY_OFDM, 7, 1, MT_WIDTH_20) },
	{ "HT20 MCS0",           RATE(MT_PHY_HT, 0, 1, MT_WIDTH_20) },
	{ "HT20 MCS7",           RATE(MT_PHY_HT, 7, 1, MT_WIDTH_20) },
	{ "HT20 MCS15 (2 str.)", RATE(MT_PHY_HT, 15, 2, MT_WIDTH_20) },
	{ "HT40 MCS0",           RATE(MT_PHY_HT, 0, 1, MT_WIDTH_40) },
	{ "HT40 MCS7",           RATE(MT_PHY_HT, 7, 1, MT_WIDTH_40) },
	{ "HT40 MCS15 (2 str.)", RATE(MT_PHY_HT, 15, 2, MT_WIDTH_40) },
	{ "VHT80 MCS0 1 str.",   RATE(MT_PHY_VHT, 0, 1, MT_WIDTH_80) },
	{ "VHT80 MCS7 1 str.",   RATE(MT_PHY_VHT, 7, 1, MT_WIDTH_80) },
	{ "VHT80 MCS7 2 str.",   RATE(MT_PHY_VHT, 7, 2, MT_WIDTH_80) },
	{ "VHT80 MCS9 2 str.",   RATE(MT_PHY_VHT, 9, 2, MT_WIDTH_80) },
};

static void keyed_frames(int freq, int count)
{
	uint8_t f[24 + 200] = {};
	uint8_t key[16], group[16];
	struct mt_tx_params p = {
		.ac = MT_AC_BE,
		.rate = RATE(MT_PHY_OFDM, 0, 1, MT_WIDTH_20),
		.station = true, .hw_encrypt = true, .assign_seq = true,
	};
	struct tally t;

	arc4random_buf(key, sizeof(key));
	arc4random_buf(group, sizeof(group));

	f[0] = 0x08;
	f[1] = 0x41;		/* to the access point, protected */
	memcpy(f + 4, nobody, 6);
	memcpy(f + 10, st.mac, 6);
	memcpy(f + 16, nobody, 6);

	mt_dev_set_bssid(st.dev, nobody);
	mt_dev_sta_add(st.dev, nobody);
	mt_dev_set_bss_params(st.dev, true, freq > 3000, false, 0);
	mt_dev_set_edca(st.dev, MT_AC_BE, 3, 4, 10, 0);

	/* Before there is a key, nothing may go out asking for one. */
	t = burst(f, sizeof(f), &p, MT_WCID_AP, 1);
	printf("  encrypted frame before any key:  %s\n",
	       t.refused == 1 ? "refused (correct)" : "SENT (wrong)");

	if (mt_dev_set_key(st.dev, true, 0, MT_CIPHER_CCMP, key, 16, 0) ||
	    mt_dev_set_key(st.dev, false, 1, MT_CIPHER_CCMP, group, 16, 0)) {
		printf("  installing keys failed\n");
		return;
	}
	t = burst(f, sizeof(f), &p, MT_WCID_AP, count);
	printf("  hardware-encrypted frames:       sent %d, reports %d, acknowledged %d, retries %d\n",
	       t.sent, t.reports, t.acked, t.retries);

	p.rate = (struct mt_rate)RATE(MT_PHY_HT, 7, 1, MT_WIDTH_20);
	p.ampdu = true;
	p.ampdu_factor = 3;
	p.ampdu_density = 5;
	f[0] = 0x88;		/* QoS data */
	t = burst(f, sizeof(f), &p, MT_WCID_AP, count);
	printf("  aggregation-flagged frames:      sent %d, reports %d, acknowledged %d, retries %d\n",
	       t.sent, t.reports, t.acked, t.retries);

	mt_dev_del_key(st.dev, true, 0);
	mt_dev_del_key(st.dev, false, 1);
	mt_dev_sta_remove(st.dev);
	mt_dev_set_bssid(st.dev, NULL);
	mt_dev_calibrate(st.dev, -50);
	mt_dev_mac_check(st.dev);
}

int main(int argc, char **argv)
{
	const char *firmware = "firmware";
	unsigned int b[6];
	int freq = 0, count = 20, opt, have_bssid = 0;
	int width40_centre = 0, width80_centre = 0, max_width = MT_WIDTH_20;
	const uint8_t *ht, *vht;
	uint8_t ie_len;
	uint8_t frame[128];
	size_t len;
	mt_usb *usb;
	mt_dev *dev;
	char err[256] = "";

	while ((opt = getopt(argc, argv, "f:c:b:n:")) != -1) {
		if (opt == 'f') {
			firmware = optarg;
		} else if (opt == 'c') {
			freq = atoi(optarg);
		} else if (opt == 'n') {
			count = atoi(optarg);
		} else if (opt == 'b' &&
			   sscanf(optarg, "%x:%x:%x:%x:%x:%x", &b[0], &b[1],
				  &b[2], &b[3], &b[4], &b[5]) == 6) {
			for (int i = 0; i < 6; i++)
				st.bssid[i] = b[i];
			have_bssid = 1;
		}
	}
	if (!freq || !have_bssid || count < 1 || count > 100) {
		fprintf(stderr, "usage: mt76txcheck -f firmware -c MHZ -b BSSID [-n frames]\n");
		return 64;
	}

	if (mt_usb_open(&usb, err, sizeof(err))) {
		fprintf(stderr, "USB: %s\n", err);
		return 1;
	}
	if (mt_dev_open(&dev, usb, firmware, on_rx, NULL, err, sizeof(err))) {
		fprintf(stderr, "%s\n", err);
		mt_usb_close(usb);
		return 1;
	}
	mt_dev_macaddr(dev, st.mac);
	pthread_mutex_lock(&st.lock);
	st.dev = dev;
	pthread_mutex_unlock(&st.lock);

	if (mt_dev_start(dev) ||
	    mt_dev_set_channel(dev, freq, MT_WIDTH_20, freq, false)) {
		fprintf(stderr, "cannot start the radio\n");
		goto out;
	}
	for (int i = 0; i < 300 && atomic_load(&st.beacons) < 3; i++)
		usleep(10000);
	/* Never transmit unless the access point is really there. */
	if (!atomic_load(&st.beacons)) {
		fprintf(stderr, "no beacon from that access point on %d MHz; nothing sent\n",
			freq);
		goto out;
	}

	pthread_mutex_lock(&st.lock);
	/* The same conditions as choose_width() in daemon/wlan/wlan.c. */
	ht = ie_find(st.ies, st.ies_len, EID_HT_OPERATION, &ie_len);
	if (ht && ie_len < 22)
		ht = NULL;
	if (ht && (ht[1] & 0x04) && ((ht[1] & 3) == 1 || (ht[1] & 3) == 3)) {
		width40_centre = freq + ((ht[1] & 3) == 1 ? 10 : -10);
		max_width = MT_WIDTH_40;
	}
	vht = ie_find(st.ies, st.ies_len, EID_VHT_OPERATION, &ie_len);
	if (vht && ie_len < 3)
		vht = NULL;
	if (width40_centre && vht && vht[0] && freq > 3000) {
		width80_centre = 5000 + 5 * vht[1];
		max_width = MT_WIDTH_80;
	}
	printf("access point heard on %d MHz: %s%s, up to %d MHz wide\n", freq,
	       ht ? "HT" : "legacy", vht ? "/VHT" : "", 20 << max_width);
	pthread_mutex_unlock(&st.lock);

	len = probe_request(frame);
	printf("\n  %-22s %5s %7s %6s %10s %7s %9s\n", "rate", "sent",
	       "reports", "acked", "1st try *", "retries", "responses");
	for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
		const struct step *s = &steps[i];
		struct mt_tx_params p = {
			.ac = MT_AC_BE, .rate = s->rate, .assign_seq = true,
		};
		int centre = freq, before;
		struct tally t;

		if (s->rate.bw > max_width ||
		    (s->rate.phy == MT_PHY_CCK && freq > 3000) ||
		    (s->rate.phy == MT_PHY_HT && !ht) ||
		    (s->rate.phy == MT_PHY_VHT && !vht))
			continue;
		if (s->rate.bw == MT_WIDTH_40)
			centre = width40_centre;
		else if (s->rate.bw == MT_WIDTH_80)
			centre = width80_centre;
		if (mt_dev_set_channel(dev, freq, s->rate.bw, centre, false)) {
			printf("  %-22s tuning failed\n", s->name);
			continue;
		}
		mt_dev_set_gain(dev, -60);
		usleep(30000);
		before = atomic_load(&st.responses);
		t = burst(frame, len, &p, 0xff, count);
		usleep(100000);
		printf("  %-22s %5d %7d %6d %10d %7d %9d\n", s->name, t.sent,
		       t.reports, t.acked, t.first_try, t.retries,
		       atomic_load(&st.responses) - before);
	}
	printf("  * acknowledged at exactly the requested rate without a retry\n\n");

	mt_dev_set_channel(dev, freq, MT_WIDTH_20, freq, false);
	printf("station entry and keys, for an address nobody has:\n");
	keyed_frames(freq, count);

	/* The transmit queue must still work after all that. */
	{
		struct mt_tx_params p = {
			.ac = MT_AC_BE,
			.rate = RATE(MT_PHY_OFDM, 0, 1, MT_WIDTH_20),
			.assign_seq = true,
		};
		int before = atomic_load(&st.responses);
		struct tally t = burst(frame, len, &p, 0xff, count);

		usleep(100000);
		printf("\nafterwards, OFDM 6 Mbit/s again:   sent %d, reports %d, acknowledged %d, responses %d\n",
		       t.sent, t.reports, t.acked,
		       atomic_load(&st.responses) - before);
	}
out:
	pthread_mutex_lock(&st.lock);
	st.dev = NULL;
	pthread_mutex_unlock(&st.lock);
	mt_dev_close(dev);
	mt_usb_close(usb);
	return 0;
}
