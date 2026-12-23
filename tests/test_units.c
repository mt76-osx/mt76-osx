/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Crypto, frame conversion, reorder buffer, rate control, scan parsing. */
#include "bss.h"
#include "crypto.h"
#include "frames.h"
#include "rate.h"
#include "reorder.h"
#include "test.h"
#include "../dext/Shared/mt76_dext_abi.h"
/* included whole, to give its reader a file in place of a BPF device */
#include "../daemon/netif/netif_feth.c"
#include <stdlib.h>
#include <string.h>

int test_checks, test_failures;

/* IEEE Std 802.11-2012, M.6.4 */
static void test_ccmp_vector(void)
{
	static const uint8_t tk[16] = {
		0xc9, 0x7c, 0x1f, 0x67, 0xce, 0x37, 0x11, 0x85,
		0x51, 0x4a, 0x8a, 0x19, 0xf2, 0xbd, 0xd5, 0x2f };
	static const uint8_t plain[] = {
		0x08, 0x48, 0xc3, 0x2c, 0x0f, 0xd2, 0xe1, 0x28,
		0xa5, 0x7c, 0x50, 0x30, 0xf1, 0x84, 0x44, 0x08,
		0xab, 0xae, 0xa5, 0xb8, 0xfc, 0xba, 0x80, 0x33,
		0xf8, 0xba, 0x1a, 0x55, 0xd0, 0x2f, 0x85, 0xae,
		0x96, 0x7b, 0xb6, 0x2f, 0xb6, 0xcd, 0xa8, 0xeb,
		0x7e, 0x78, 0xa0, 0x50 };
	static const uint8_t want[] = {
		0x08, 0x48, 0xc3, 0x2c, 0x0f, 0xd2, 0xe1, 0x28,
		0xa5, 0x7c, 0x50, 0x30, 0xf1, 0x84, 0x44, 0x08,
		0xab, 0xae, 0xa5, 0xb8, 0xfc, 0xba, 0x80, 0x33,
		0x0c, 0xe7, 0x00, 0x20, 0x76, 0x97, 0x03, 0xb5,
		0xf3, 0xd0, 0xa2, 0xfe, 0x9a, 0x3d, 0xbf, 0x23,
		0x42, 0xa6, 0x43, 0xe4, 0x32, 0x46, 0xe8, 0x0c,
		0x3c, 0x04, 0xd0, 0x19, 0x78, 0x45, 0xce, 0x0b,
		0x16, 0xf9, 0x76, 0x23 };
	uint8_t out[128];
	uint64_t pn = 0;
	size_t n;

	n = ccmp_protect(tk, 0xb5039776e70cULL, 0, plain, sizeof(plain), 24,
			 out);
	CHECK(n == sizeof(want));
	CHECK(!memcmp(out, want, sizeof(want)));

	n = ccmp_unprotect(tk, out, sizeof(want), 24, &pn);
	CHECK(n == sizeof(plain));
	CHECK(pn == 0xb5039776e70cULL);
	CHECK(!memcmp(out + 24, plain + 24, sizeof(plain) - 24));

	memcpy(out, want, sizeof(want));
	out[40] ^= 1;
	CHECK(!ccmp_unprotect(tk, out, sizeof(want), 24, &pn));
	/* The addresses are authenticated too. */
	memcpy(out, want, sizeof(want));
	out[5] ^= 1;
	CHECK(!ccmp_unprotect(tk, out, sizeof(want), 24, &pn));
	/* The retry bit is not. */
	memcpy(out, want, sizeof(want));
	out[1] ^= FC1_RETRY;
	CHECK(ccmp_unprotect(tk, out, sizeof(want), 24, &pn) == sizeof(plain));
}

/* RFC 4493 section 4 */
static void test_cmac_vectors(void)
{
	static const uint8_t key[16] = {
		0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
		0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c };
	static const uint8_t msg[64] = {
		0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
		0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
		0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
		0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
		0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
		0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
		0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
		0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10 };
	static const struct { size_t len; uint8_t mac[16]; } v[] = {
		{ 0, { 0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28,
		       0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75, 0x67, 0x46 } },
		{ 16, { 0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
			0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c } },
		{ 40, { 0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30,
			0x30, 0xca, 0x32, 0x61, 0x14, 0x97, 0xc8, 0x27 } },
		{ 64, { 0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92,
			0xfc, 0x49, 0x74, 0x17, 0x79, 0x36, 0x3c, 0xfe } },
	};

	for (size_t i = 0; i < sizeof(v) / sizeof(v[0]); i++) {
		uint8_t out[16];

		aes_cmac(key, msg, v[i].len, out);
		CHECK(!memcmp(out, v[i].mac, 16));
	}
}

static void test_bip(void)
{
	uint8_t key[16] = { 1, 2, 3 }, f[64] = { 0xc0, 0x00 };
	uint16_t id = 0;
	uint64_t ipn = 0;
	size_t n;

	memset(f + 4, 0xff, 6);
	f[24] = 7;
	n = bip_protect(key, 4, 0x0102030405ULL, f, 26);
	CHECK(n == 26 + BIP_MMIE_LEN);
	CHECK(bip_verify(key, f, n, &id, &ipn));
	CHECK(id == 4 && ipn == 0x0102030405ULL);
	f[24] ^= 1;
	CHECK(!bip_verify(key, f, n, &id, &ipn));
}

static uint8_t got[4][1600];
static size_t got_len[4];
static int n_got;

static void collect(void *ctx, const uint8_t *eth, size_t len)
{
	if (n_got < 4 && len <= sizeof(got[0])) {
		memcpy(got[n_got], eth, len);
		got_len[n_got] = len;
	}
	n_got++;
}

static const uint8_t us[6] = { 2, 0, 0, 0, 0, 1 };
static const uint8_t ap[6] = { 2, 0, 0, 0, 0, 2 };
static const uint8_t peer[6] = { 2, 0, 0, 0, 0, 3 };

static void test_frames(void)
{
	uint8_t eth[100], f[200], hdr[26] = { FC0_QOS_DATA, FC1_FROMDS };
	size_t n;

	memcpy(eth, peer, 6);
	memcpy(eth + 6, us, 6);
	put_be16_(eth + 12, 0x0800);
	for (int i = 14; i < 100; i++)
		eth[i] = i;
	eth[15] = 46 << 2; /* DSCP expedited forwarding */
	CHECK(frame_classify_tid(eth, sizeof(eth)) == 6);
	CHECK(frame_tid_to_ac(6) == MT_AC_VO);
	CHECK(frame_tid_to_ac(1) == MT_AC_BK);

	n = frame_from_eth(eth, sizeof(eth), ap, true, 5, 100, true, f);
	CHECK(n == 26 + 8 + 86);
	CHECK(f[0] == FC0_QOS_DATA && f[1] == (FC1_TODS | FC1_PROTECTED));
	CHECK(!memcmp(f + 4, ap, 6) && !memcmp(f + 10, us, 6) &&
	      !memcmp(f + 16, peer, 6));
	CHECK(get_le16(f + 22) == 100 << 4 && f[24] == 5);
	CHECK(frame_hdrlen(f, n) == 26);

	/* The same body coming back from the AP. */
	memcpy(hdr + 4, us, 6);
	memcpy(hdr + 10, ap, 6);
	memcpy(hdr + 16, peer, 6);
	n_got = 0;
	CHECK(frame_to_eth(hdr, f + 26, n - 26, false, collect, NULL) == 1);
	CHECK(n_got == 1 && got_len[0] == sizeof(eth));
	CHECK(!memcmp(got[0], us, 6) && !memcmp(got[0] + 6, peer, 6));
	CHECK(!memcmp(got[0] + 12, eth + 12, sizeof(eth) - 12));

	/* 802.3 length framing is refused. */
	put_be16_(eth + 12, 100);
	CHECK(!frame_from_eth(eth, sizeof(eth), ap, true, 0, 0, true, f));
}

static size_t add_subframe(uint8_t *p, const uint8_t *da, const uint8_t *sa,
			   int payload)
{
	size_t n = 14 + 8 + payload;

	memcpy(p, da, 6);
	memcpy(p + 6, sa, 6);
	put_be16_(p + 12, 8 + payload);
	memcpy(p + 14, "\xaa\xaa\x03\x00\x00\x00\x08\x00", 8);
	memset(p + 22, 0x5a, payload);
	while (n & 3)
		p[n++] = 0;
	return n;
}

static void test_amsdu(void)
{
	uint8_t hdr[26] = { FC0_QOS_DATA, FC1_FROMDS }, body[512];
	static const uint8_t snap[6] = { 0xaa, 0xaa, 3, 0, 0, 0 };
	size_t n;

	memcpy(hdr + 4, us, 6);
	n = add_subframe(body, us, peer, 31);
	n += add_subframe(body + n, us, peer, 40);
	n_got = 0;
	CHECK(frame_to_eth(hdr, body, n, true, collect, NULL) == 2);
	CHECK(n_got == 2 && got_len[0] == 45 && got_len[1] == 54);

	/* A subframe for somebody else rejects the whole aggregate. */
	n = add_subframe(body, us, peer, 31);
	n += add_subframe(body + n, ap, peer, 40);
	n_got = 0;
	CHECK(frame_to_eth(hdr, body, n, true, collect, NULL) == -1);
	CHECK(!n_got);

	/* CVE-2020-24588: first DA looks like an LLC/SNAP header. */
	n = add_subframe(body, snap, peer, 31);
	n_got = 0;
	CHECK(frame_to_eth(hdr, body, n, true, collect, NULL) == -1);

	/* A length running past the end. */
	n = add_subframe(body, us, peer, 31);
	put_be16_(body + 12, 400);
	CHECK(frame_to_eth(hdr, body, n, true, collect, NULL) == -1);

	/* Group-addressed A-MSDU */
	memset(hdr + 4, 0xff, 6);
	n = add_subframe(body, us, peer, 31);
	CHECK(frame_to_eth(hdr, body, n, true, collect, NULL) == -1);
}

static int order[256], n_order;

static void note_order(void *ctx, uint8_t *data, size_t len, uint64_t pn,
		       uint8_t flags)
{
	if (n_order < 256)
		order[n_order++] = pn;
}

static void feed(struct reorder *r, uint16_t sn, uint64_t now)
{
	uint8_t b = 0;

	reorder_input(r, sn, &b, 1, sn, 0, now);
}

static void test_reorder(void)
{
	struct reorder r = {};

	n_order = 0;
	reorder_start(&r, 4094, 64, note_order, NULL);
	feed(&r, 4095, 0);
	feed(&r, 1, 0);
	CHECK(n_order == 0);
	feed(&r, 4094, 0);
	CHECK(n_order == 2 && order[0] == 4094 && order[1] == 4095);
	feed(&r, 0, 0); /* across the wrap */
	CHECK(n_order == 4 && order[2] == 0 && order[3] == 1);
	feed(&r, 0, 0); /* old */
	CHECK(n_order == 4);

	/* A gap is abandoned after the timeout. */
	feed(&r, 4, 1000);
	feed(&r, 3, 1001);
	CHECK(reorder_expire(&r, 1050) == 1000 + REORDER_TIMEOUT_MS);
	CHECK(n_order == 4);
	CHECK(reorder_expire(&r, 1100) == 0);
	CHECK(n_order == 6 && order[4] == 3 && order[5] == 4);

	/* A frame far ahead moves the window and releases what it passes. */
	feed(&r, 7, 2000);
	feed(&r, 7 + 200, 2000);
	CHECK(n_order == 7 && order[6] == 7);
	CHECK(r.head == 207 - 64 + 1);

	/* BlockAckReq */
	reorder_move(&r, 208);
	CHECK(n_order == 8 && order[7] == 207);
	CHECK(r.head == 208);
	reorder_move(&r, 100); /* backwards: ignored */
	CHECK(r.head == 208);

	/* Odd window sizes are rounded down to a power of two. */
	reorder_start(&r, 0, 48, note_order, NULL);
	CHECK(r.size == 32);
	feed(&r, 5, 0);
	feed(&r, 5, 0); /* duplicate */
	CHECK(r.stored == 1);
	reorder_stop(&r);
}

static void test_rate(void)
{
	struct rc_caps c = {
		.ht = true, .vht = true, .nss = 2, .width = MT_WIDTH_80,
		.sgi = true, .vht_max_mcs = { 9, 9 },
	};
	struct rc rc;
	uint64_t now = 0;
	int start;

	rc_init(&rc, &c, -40, now);
	CHECK(rc.n > 8);
	for (int i = 1; i < rc.n; i++)
		CHECK(rc.kbps[i] > rc.kbps[i - 1]);
	CHECK(rc.kbps[rc.n - 1] > 850000 && rc.kbps[rc.n - 1] < 880000);

	/* Perfect delivery climbs to the top rate. */
	for (int i = 0; i < 200; i++) {
		struct mt_tx_status st = { .success = true,
					   .ack_required = true,
					   .rate = *rc_current(&rc),
					   .queued = mt_rate_index(
						   rc_current(&rc)) };

		now += 20;
		rc_status(&rc, &st);
		rc_update(&rc, now);
	}
	CHECK(rc.cur == rc.n - 1);

	/* Failure steps all the way down. */
	for (int i = 0; i < 600; i++) {
		struct mt_tx_status st = { .success = false,
					   .ack_required = true, .retries = 7,
					   .rate = *rc_current(&rc),
					   .queued = mt_rate_index(
						   rc_current(&rc)) };

		now += 20;
		rc_status(&rc, &st);
		rc_update(&rc, now);
	}
	CHECK(rc.cur == 0);

	c.vht = false;
	c.ht_mcs[0] = c.ht_mcs[1] = 0xff;
	c.width = MT_WIDTH_20;
	rc_init(&rc, &c, -80, now);
	start = rc.cur;
	CHECK(rc.rate[0].phy == MT_PHY_HT && start < rc.n / 3);

	memset(&c, 0, sizeof(c));
	c.cck_only = true;
	rc_init(&rc, &c, -60, now);
	CHECK(rc.n == 4 && rc.rate[0].phy == MT_PHY_CCK);
}

/*
 * Sends for a while through a queue, whose frames keep the rate they were given
 * when they entered it. Rates above best fail, and the hardware falls back.
 */
static void send_queued(struct rc *rc, int queue, int best, uint64_t *now)
{
	static int q[256];

	for (int i = 0; i < queue; i++)
		q[i] = rc->cur;
	for (int n = 0; n < 3000; n++) {
		int asked, used;
		struct mt_tx_status st = { .success = true,
					   .ack_required = true };

		q[(n + queue) % 256] = rc->cur;
		asked = q[n % 256];
		used = asked > best ? best : asked;
		st.rate = rc->rate[used];
		st.queued = mt_rate_index(&rc->rate[asked]);
		st.retries = 2 * (asked - used);
		rc_status(rc, &st);
		if (n % 16 == 15) {
			*now += 100;
			rc_update(rc, *now);
		}
	}
}

static void test_rate_queue(void)
{
	struct rc_caps c = {
		.ht = true, .vht = true, .nss = 2, .width = MT_WIDTH_80,
		.sgi = true, .vht_max_mcs = { 9, 9 },
	};
	uint64_t now = 0;
	struct rc rc;

	rc_init(&rc, &c, -50, now);
	for (int queue = 0; queue <= 128; queue += 32) {
		/* Up from the bottom on a good link, however full the queue. */
		rc.cur = 0;
		rc.fallback = -1;
		send_queued(&rc, queue, rc.n - 1, &now);
		CHECK(rc.cur == rc.n - 1);
		/* The link gets worse: down to what works, and no further. */
		send_queued(&rc, queue, 5, &now);
		CHECK(rc.cur >= 4 && rc.cur <= 6);
		/* And up again. */
		send_queued(&rc, queue, rc.n - 1, &now);
		CHECK(rc.cur == rc.n - 1);
	}
}

static size_t beacon(uint8_t *f, uint8_t subtype, const char *ssid,
		     int channel)
{
	size_t n = 36, len = strlen(ssid);

	memset(f, 0, 36);
	f[0] = subtype;
	memcpy(f + 10, ap, 6);
	memcpy(f + 16, ap, 6);
	put_le16_(f + 32, 100);
	put_le16_(f + 34, CAPAB_ESS);
	f[n++] = EID_SSID;
	f[n++] = len;
	memcpy(f + n, ssid, len);
	n += len;
	f[n++] = EID_DS_PARAMS;
	f[n++] = 1;
	f[n++] = channel;
	return n;
}

static void test_bss(void)
{
	static struct bss_table t;
	uint8_t f[128];
	struct wlan_bss *b;
	size_t n;

	n = beacon(f, FC0_BEACON, "", 6);
	b = bss_update(&t, f, n, 2412, -50, 100);
	CHECK(b && b->freq == 2437 && b->ssid_len == 0);
	n = beacon(f, FC0_PROBE_RESP, "hidden", 6);
	b = bss_update(&t, f, n, 2437, -50, 200);
	CHECK(b && b->ssid_len == 6 && b->have_probe_resp);
	CHECK(b->beacon_seen_ms == 100 && b->beacon_rx_freq == 2412);
	CHECK(b->beacon_signal == -50 && b->beacon_channel == 6);
	n = beacon(f, FC0_BEACON, "", 6);
	b = bss_update(&t, f, n, 2437, -50, 300);
	CHECK(t.n == 1 && b->ssid_len == 6);
	CHECK(b->ies_len > b->beacon_ies_len);
	/* A truncated element is cut off, not read past. */
	n = beacon(f, FC0_BEACON, "x", 6);
	f[n++] = 221;
	f[n++] = 200;
	b = bss_update(&t, f, n, 2437, -50, 400);
	CHECK(b && b->beacon_ies_len == 6);
	CHECK(!bss_update(&t, f, 20, 2437, -50, 400));
	bss_expire(&t, 1000, NULL);
	CHECK(t.n == 0);
	bss_clear(&t);
}

/* The rings shared with the driver extension. */
static void test_dext_rings(void)
{
	struct mt76_ring *r = calloc(1, sizeof(*r));
	const struct mt76_slot *out;
	struct mt76_slot *in;
	uint32_t len = 0;
	int bad = 0;

	CHECK(mt76_ring_empty(r) && !mt76_ring_peek(r, &len));

	/* Fill, overflow, drain in order, across the index wrap-around. */
	r->head = r->tail = UINT32_MAX - 100;
	for (uint32_t i = 0; i < MT76_RING_SLOTS; i++) {
		in = mt76_ring_reserve(r);
		if (!in) {
			bad++;
			break;
		}
		in->len = 60;
		memcpy(in->data, &i, sizeof(i));
		mt76_ring_commit(r);
	}
	CHECK(!bad && !mt76_ring_reserve(r));
	for (uint32_t i = 0; i < MT76_RING_SLOTS; i++) {
		uint32_t got;

		out = mt76_ring_peek(r, &len);
		if (!out || len != 60) {
			bad++;
			break;
		}
		memcpy(&got, out->data, sizeof(got));
		bad += got != i;
		mt76_ring_consume(r);
	}
	CHECK(!bad && mt76_ring_empty(r));

	/* Slots with impossible lengths are skipped. */
	{
		static const uint32_t lengths[] = { 0, 13, MT76_FRAME_MAX + 1,
						    UINT32_MAX, 14 };

		for (int i = 0; i < 5; i++) {
			in = mt76_ring_reserve(r);
			in->len = lengths[i];
			mt76_ring_commit(r);
		}
		out = mt76_ring_peek(r, &len);
		CHECK(out && len == 14);
		mt76_ring_consume(r);
		CHECK(mt76_ring_empty(r));
	}

	/* A producer index that cannot be right empties the ring. */
	r->tail = r->head + MT76_RING_SLOTS + 1;
	CHECK(!mt76_ring_peek(r, &len) && mt76_ring_empty(r));
	r->tail = r->head - 1;
	CHECK(!mt76_ring_peek(r, &len) && mt76_ring_empty(r));
	free(r);
}

struct feth_seen {
	int frames, wrong;
};

static void feth_count(void *ctx, const uint8_t *frame, size_t len)
{
	struct feth_seen *s = ctx;

	if (len != 100 || frame[0] != (uint8_t)s->frames)
		s->wrong++;
	s->frames++;
}

/*
 * One BPF read holds far more frames than the radio's queue: none of them may
 * be lost, and no call may hand on more than it was asked for.
 */
static void test_feth_batches(void)
{
	enum { FRAMES = 200, LEN = 100 };
	struct netif_feth f = { .buf_len = 64 * 1024 };
	struct feth_seen seen = {};
	FILE *file = tmpfile();
	int calls = 0, over = 0;
	bool more = true;

	for (int i = 0; i < FRAMES; i++) {
		uint8_t rec[BPF_WORDALIGN(sizeof(struct bpf_hdr) + LEN)] = {};
		struct bpf_hdr *h = (void *)rec;

		h->bh_hdrlen = sizeof(*h);
		h->bh_caplen = h->bh_datalen = LEN;
		rec[sizeof(*h)] = (uint8_t)i;
		fwrite(rec, sizeof(rec), 1, file);
	}
	rewind(file);
	f.bpf = fileno(file);
	f.buf = malloc(f.buf_len);

	CHECK(feth_read(&f.n, 0, feth_count, &seen));
	CHECK(seen.frames == 0);
	while (more && calls < FRAMES) {
		int before = seen.frames;

		more = feth_read(&f.n, 48, feth_count, &seen);
		if (seen.frames - before > 48)
			over++;
		calls++;
	}
	CHECK(seen.frames == FRAMES);
	CHECK(seen.wrong == 0);
	CHECK(over == 0);
	CHECK(calls == 5);
	CHECK(!feth_read(&f.n, 48, feth_count, &seen));
	CHECK(seen.frames == FRAMES);

	free(f.buf);
	fclose(file);
}

int main(void)
{
	test_feth_batches();
	test_dext_rings();
	test_ccmp_vector();
	test_cmac_vectors();
	test_bip();
	test_frames();
	test_amsdu();
	test_reorder();
	test_rate();
	test_rate_queue();
	test_bss();
	printf("units: %d checks, %d failures\n", test_checks, test_failures);
	return test_failures != 0;
}
